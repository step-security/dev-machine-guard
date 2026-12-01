package telemetry

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
)

// Checkpoint uploads. On the first scan of a container run whose backend
// returned the partial_uploads capability, the scan sends the normal upload
// early, at phase boundaries, holding every section finished so far. A
// container killed without warning mid-scan then leaves the backend its last
// checkpoint instead of nothing. The final upload follows as before, carrying
// the next checkpoint_seq and no partial flag.
//
// Checkpoints are full snapshots (payload_schema_version 0), never deltas.
// The delta protocol is built around one upload per scan: buildDeltaSnapshot
// marks every known project that discovery did not return as removed (so a
// checkpoint taken before node_scan or python_scan finished would report the
// whole inventory removed), it mutates the in-memory scan state on every call,
// and the refs it emits name the execution whose upload the backend holds,
// which a full checkpoint of node or python projects would replace. So a scan
// that may send checkpoints turns delta off for that scan, like any legacy
// run: the state file is invalidated before the first upload, the final
// upload is a full snapshot too, and nothing is committed. The next scan of
// the run starts a fresh delta baseline. A fresh container has no state, so
// it loses nothing; a restarted one sends one full snapshot instead of a
// delta. Checkpoints therefore never touch the delta state, and the final
// upload is correct whether every checkpoint failed or every one landed.

// Cadence defaults (spec Behavior 2). Each can be overridden from the
// environment, which the container worker's child inherits.
const (
	defaultCheckpointFirstAfter = 20 * time.Second
	defaultCheckpointInterval   = 60 * time.Second
	defaultCheckpointMax        = 4

	// envCheckpointFirstAfter: the first checkpoint goes at the first phase
	// boundary at least this long after the scan started. Go duration; "0"
	// means the first boundary.
	envCheckpointFirstAfter = "STEPSEC_CHECKPOINT_FIRST_AFTER"
	// envCheckpointInterval: later checkpoints wait at least this long after
	// the previous one finished. Go duration; "0" means every boundary.
	envCheckpointInterval = "STEPSEC_CHECKPOINT_INTERVAL"
	// envCheckpointMax caps checkpoints per scan; "0" turns them off.
	envCheckpointMax = "STEPSEC_CHECKPOINT_MAX"
)

// checkpointUploadBudget bounds one checkpoint upload, retries included, so a
// slow network costs the scan at most this much per checkpoint. The final
// upload keeps its own telemetry_upload budget.
const checkpointUploadBudget = 2 * time.Minute

// partialReasonCheckpoint is partial_reason on a checkpoint upload.
const partialReasonCheckpoint = "checkpoint"

// checkpointsAllowed reports whether this scan may send checkpoints: a
// container scan whose run has the partial_uploads capability, and the first
// scan of that run. Later scans of a long-lived run upload once, as before.
func checkpointsAllowed() bool {
	return partialUploadsAllowed() && os.Getenv(model.EnvContainerFirstScan) == "1"
}

// checkpointCadence is when checkpoints fire.
type checkpointCadence struct {
	firstAfter time.Duration
	interval   time.Duration
	max        int
}

// checkpointCadenceFromEnv resolves the cadence from the environment,
// falling back to the defaults. An unparseable or negative value is ignored,
// as with STEPSEC_MAX_SCAN_DURATION, so a typo cannot fail an unattended scan.
func checkpointCadenceFromEnv() checkpointCadence {
	c := checkpointCadence{
		firstAfter: checkpointDurationFromEnv(envCheckpointFirstAfter, defaultCheckpointFirstAfter),
		interval:   checkpointDurationFromEnv(envCheckpointInterval, defaultCheckpointInterval),
		max:        defaultCheckpointMax,
	}
	if v := strings.TrimSpace(os.Getenv(envCheckpointMax)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			c.max = n
		}
	}
	return c
}

func checkpointDurationFromEnv(name string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	if v == "0" {
		return 0
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < 0 {
		return def
	}
	return d
}

// checkpointer collects each finished section's results and sends a
// checkpoint at the phase boundaries the cadence allows. It runs on the scan
// goroutine, so a checkpoint finishes before the next phase starts and can
// never overlap the final upload. A nil checkpointer is valid and does
// nothing: host scans, later scans and scans without the capability hold nil,
// so their scan and payload are unchanged.
type checkpointer struct {
	log     *progress.Logger
	now     func() time.Time
	start   time.Time
	cadence checkpointCadence
	// header fills the fields that describe the upload rather than a
	// section: identity, status_info, execution_logs, start_id.
	header func(*Payload)
	// upload sends one payload; production uses uploadToS3.
	upload func(context.Context, *Payload) error

	acc      Payload  // section fields of every completed section
	sections []string // completed_sections, in completion order
	sent     int      // checkpoints attempted; also the last checkpoint_seq used
	last     time.Time
}

// complete records finished sections and their results, then sends a
// checkpoint when one is due. fill copies the sections' results into the
// accumulated payload; it is not called on a nil checkpointer, so a scan
// without checkpoints does no extra work. A checkpoint failure is logged and
// the scan continues.
func (c *checkpointer) complete(ctx context.Context, fill func(*Payload), sections ...string) {
	if c == nil {
		return
	}
	fill(&c.acc)
	c.sections = append(c.sections, sections...)
	if c.due() {
		c.send(ctx)
	}
}

func (c *checkpointer) due() bool {
	if c.sent >= c.cadence.max {
		return false
	}
	now := c.now()
	if c.sent == 0 {
		return now.Sub(c.start) >= c.cadence.firstAfter
	}
	return now.Sub(c.last) >= c.cadence.interval
}

// partialPayload is the accumulated payload marked partial, with the next
// checkpoint_seq. Section slices are shared with the scan, which does not
// modify a section after its phase has ended.
func (c *checkpointer) partialPayload(reason string) *Payload {
	c.sent++
	p := c.acc
	c.header(&p)
	p.Partial = true
	p.CompletedSections = slices.Clone(c.sections)
	p.PartialReason = reason
	p.CheckpointSeq = c.sent
	return &p
}

func (c *checkpointer) send(ctx context.Context) {
	// A cancelled scan (deadline, shutdown) is about to upload anyway; a
	// checkpoint now would only delay that.
	if ctx.Err() != nil {
		return
	}
	p := c.partialPayload(partialReasonCheckpoint)
	c.log.Progress("Checkpoint %d: uploading %d completed section(s) (%s)...",
		p.CheckpointSeq, len(p.CompletedSections), strings.Join(p.CompletedSections, ", "))
	upCtx, cancel := context.WithTimeout(ctx, checkpointUploadBudget)
	err := c.upload(upCtx, p)
	cancel()
	c.last = c.now()
	if err != nil {
		c.log.Warn("checkpoint %d upload failed, the scan continues: %v", p.CheckpointSeq, err)
		return
	}
	c.log.Progress("Checkpoint %d uploaded", p.CheckpointSeq)
}

// finalSeq is the checkpoint_seq of the final upload: one past the last
// checkpoint attempted, failed ones included, since a failed upload may still
// have landed. 0 (omitted) when the scan sends no checkpoints.
func (c *checkpointer) finalSeq() int {
	if c == nil {
		return 0
	}
	return c.sent + 1
}

// orEmpty returns s, or an empty slice when s is nil, matching how the final
// payload normalizes its collections.
func orEmpty[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
