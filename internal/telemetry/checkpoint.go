package telemetry

import (
	"context"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
)

// Checkpoint uploads. On the first scan of a container run whose backend
// returned the partial_uploads capability, the scan sends the normal upload
// early, at phase boundaries, holding every section finished so far. A
// container killed without warning mid-scan then leaves the backend its last
// checkpoint instead of nothing. The final upload follows as before, carrying
// the next checkpoint_seq and no partial flag, unless a phase budget or the
// scan deadline cut the scan short: it is then partial too, with reason
// scan_deadline and only the sections collected (see markTruncated). That
// holds for every scan of such a run, the later flush-only ones included.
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

// partialReasonScanDeadline is partial_reason on the final upload of a scan
// that a phase budget or the scan deadline cut short.
const partialReasonScanDeadline = "scan_deadline"

// phasesWithoutSection are scan phases that fill only the upload header
// (device facts, scheduler, WSL launch). A budget overrun in one of them
// leaves every payload section complete, so it does not make the final
// upload partial.
var phasesWithoutSection = []string{"scheduler_info", "device_info", "wsl_scan"}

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
// nothing: host scans and scans without the capability hold nil, so their
// scan and payload are unchanged.
//
// A later scan of the run holds a flush-only checkpointer: it sends no
// checkpoints and its final upload is unchanged, but it collects the
// finished sections so that a signal can upload them (see flush).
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
	// flushOnly marks a later scan of the run: no checkpoints, and the final
	// upload carries no checkpoint_seq, as before.
	flushOnly bool
	// withheld names sections that are never collected, because their
	// results in this scan are not a complete snapshot (see withhold).
	withheld []string
	// interrupted reports whether a section's phase ended with its context
	// cancelled or past its deadline (a phase budget, the scan deadline):
	// its results may be cut short, so it is never collected. nil means no
	// phase was interrupted.
	interrupted func(section string) bool

	// mu guards everything below between the scan goroutine and a signal
	// flush on the signal goroutine.
	mu       sync.Mutex
	acc      Payload  // section fields of every completed section
	sections []string // completed_sections, in completion order
	sent     int      // checkpoints attempted; also the last checkpoint_seq used
	last     time.Time
	// closed is set once the scan's last upload is taken, by a signal flush
	// or by the final upload, whichever comes first. Nothing is collected
	// or checkpointed after it.
	closed bool
}

// withhold keeps sections out of every partial upload of this scan. A delta
// scan lists only the node and python projects that changed since the last
// upload, so a full snapshot of them would make every unchanged project look
// removed. Call it before the scan's first phase.
func (c *checkpointer) withhold(sections ...string) {
	if c != nil {
		c.withheld = append(c.withheld, sections...)
	}
}

// complete records finished sections and their results, then sends a
// checkpoint when one is due. fill copies the sections' results into the
// accumulated payload; it is not called on a nil checkpointer, so a scan
// without checkpoints does no extra work. Sections are recorded only when
// every phase among them ran to its end: an interrupted one is skipped, with
// the others of the same call, so completed_sections never names a section
// whose results were cut short. A checkpoint failure is logged and the scan
// continues.
func (c *checkpointer) complete(ctx context.Context, fill func(*Payload), sections ...string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed || slices.ContainsFunc(sections, func(s string) bool {
		return slices.Contains(c.withheld, s) || (c.interrupted != nil && c.interrupted(s))
	}) {
		c.mu.Unlock()
		return
	}
	fill(&c.acc)
	c.sections = append(c.sections, sections...)
	var p *Payload
	// A cancelled scan (deadline, shutdown) is about to upload anyway; a
	// checkpoint now would only delay that.
	if c.due() && ctx.Err() == nil {
		p = c.partialPayload(partialReasonCheckpoint)
	}
	c.mu.Unlock()
	if p != nil {
		c.send(ctx, p)
	}
}

func (c *checkpointer) due() bool {
	if c.flushOnly || c.sent >= c.cadence.max {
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
// modify a section after its phase has ended; a section a later phase does
// modify (agent skills, see agentSkillsSection) is copied when it is
// recorded. The caller holds mu.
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

// send uploads one checkpoint on the scan goroutine.
func (c *checkpointer) send(ctx context.Context, p *Payload) {
	c.log.Progress("Checkpoint %d: uploading %d completed section(s) (%s)...",
		p.CheckpointSeq, len(p.CompletedSections), strings.Join(p.CompletedSections, ", "))
	upCtx, cancel := context.WithTimeout(ctx, checkpointUploadBudget)
	err := c.upload(upCtx, p)
	cancel()
	c.mu.Lock()
	c.last = c.now()
	c.mu.Unlock()
	if err != nil {
		c.log.Warn("checkpoint %d upload failed, the scan continues: %v", p.CheckpointSeq, err)
		return
	}
	c.log.Progress("Checkpoint %d uploaded", p.CheckpointSeq)
}

// flush takes the scan's last upload for a signal: it closes the
// checkpointer, so a phase interrupted by the signal is never listed as
// complete, and returns what was collected, marked partial with reason and
// the next checkpoint_seq. It returns nil when the final upload has already
// been claimed. Call it before cancelling the scan.
func (c *checkpointer) flush(reason string) *Payload {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.partialPayload(reason)
}

// claimFinal reports whether the final upload may go: false when a signal
// flush took the scan's last upload. A nil checkpointer always allows it.
func (c *checkpointer) claimFinal() bool {
	if c == nil {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.closed = true
	return true
}

// markTruncated marks p, the scan's final upload, partial with reason
// scan_deadline, listing only the sections that were collected: the phases
// that ran to their end and are not withheld. The backend then writes only
// those sections and keeps what it stores for the others, instead of reading
// a section cut short as a complete one (and its missing items as removed).
// A nil checkpointer does nothing and returns false: the scan has no backend
// that accepts partial uploads, and its final upload stays as before.
func (c *checkpointer) markTruncated(p *Payload) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	p.Partial = true
	p.CompletedSections = slices.Clone(c.sections)
	// Agent configuration is collected only for the final upload. A nil
	// report or an interrupted phase must leave the stored settings intact.
	if p.AgentConfig != nil && (c.interrupted == nil || !c.interrupted("agent_config_scan")) {
		p.CompletedSections = append(p.CompletedSections, "agent_config_scan")
	}
	p.PartialReason = partialReasonScanDeadline
	return true
}

// finalSeq is the checkpoint_seq of the final upload: one past the last
// checkpoint attempted, failed ones included, since a failed upload may still
// have landed. 0 (omitted) when the scan sends no checkpoints.
func (c *checkpointer) finalSeq() int {
	if c == nil || c.flushOnly {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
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
