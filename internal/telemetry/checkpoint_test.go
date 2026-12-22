package telemetry

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
)

// manualClock is a manually advanced clock, so cadence tests never sleep.
type manualClock struct{ t time.Time }

func (c *manualClock) now() time.Time          { return c.t }
func (c *manualClock) advance(d time.Duration) { c.t = c.t.Add(d) }

// sentCheckpoint is what the fake backend saw for one checkpoint upload.
type sentCheckpoint struct {
	at      time.Duration // since scan start
	payload Payload
}

// newTestCheckpointer returns a checkpointer on a fake clock whose uploads
// are recorded; fail decides, per checkpoint_seq, whether the upload fails.
func newTestCheckpointer(clock *manualClock, cadence checkpointCadence, fail func(seq int) bool) (*checkpointer, *[]sentCheckpoint) {
	var sent []sentCheckpoint
	start := clock.now()
	c := &checkpointer{
		log:     progress.NewNoop(),
		now:     clock.now,
		start:   start,
		cadence: cadence,
		header: func(p *Payload) {
			p.DeviceID = "test-device"
			p.StartID = testStartID
			p.ExecutionLogs = &ExecutionLogs{OutputBase64: "bG9n"}
		},
		upload: func(_ context.Context, p *Payload) error {
			sent = append(sent, sentCheckpoint{at: clock.now().Sub(start), payload: *p})
			if fail != nil && fail(p.CheckpointSeq) {
				return errors.New("upload refused")
			}
			return nil
		},
	}
	return c, &sent
}

var defaultCadence = checkpointCadence{firstAfter: defaultCheckpointFirstAfter, interval: defaultCheckpointInterval, max: defaultCheckpointMax}

// boundary finishes one section after advancing the clock by step.
func boundary(c *checkpointer, clock *manualClock, step time.Duration, name string) {
	clock.advance(step)
	c.complete(context.Background(), func(p *Payload) {
		p.IDEInstallations = append(p.IDEInstallations, model.IDE{IDEType: name})
	}, name)
}

func TestCheckpointCadence(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, sent := newTestCheckpointer(clock, defaultCadence, nil)

	// Boundaries every 10s for 6 minutes.
	for i := range 36 {
		boundary(c, clock, 10*time.Second, "s"+string(rune('a'+i%26)))
	}
	var at []time.Duration
	for _, s := range *sent {
		at = append(at, s.at)
	}
	// First at the first boundary >= 20s, then the first boundary >= 60s
	// after the previous one, capped at 4.
	want := []time.Duration{20 * time.Second, 80 * time.Second, 140 * time.Second, 200 * time.Second}
	if !slices.Equal(at, want) {
		t.Fatalf("checkpoints at %v, want %v", at, want)
	}
	for i, s := range *sent {
		if s.payload.CheckpointSeq != i+1 {
			t.Errorf("checkpoint %d has seq %d", i, s.payload.CheckpointSeq)
		}
	}
	if got := c.finalSeq(); got != 5 {
		t.Errorf("final seq %d, want 5", got)
	}
}

func TestCheckpointCadence_BoundariesOnly(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, sent := newTestCheckpointer(clock, defaultCadence, nil)
	// A long phase: nothing is sent between boundaries, however much time
	// passes, and the first boundary after 20s sends.
	boundary(c, clock, 5*time.Second, "ide_scan")
	boundary(c, clock, 14*time.Second, "extension_scan") // 19s
	if len(*sent) != 0 {
		t.Fatalf("checkpoint before 20s: %d sent", len(*sent))
	}
	boundary(c, clock, 3*time.Minute, "ai_tools_scan")
	if len(*sent) != 1 {
		t.Fatalf("want 1 checkpoint after a boundary past 20s, got %d", len(*sent))
	}
	// 59s later is too soon; 60s is not.
	boundary(c, clock, 59*time.Second, "syspkg_scan")
	if len(*sent) != 1 {
		t.Fatalf("checkpoint 59s after the previous: %d sent", len(*sent))
	}
	boundary(c, clock, time.Second, "node_scan")
	if len(*sent) != 2 {
		t.Fatalf("want a checkpoint 60s after the previous, got %d", len(*sent))
	}
}

func TestCheckpointCadence_Configured(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, sent := newTestCheckpointer(clock, checkpointCadence{firstAfter: 0, interval: 0, max: 2}, nil)
	for _, name := range []string{"a", "b", "c", "d"} {
		boundary(c, clock, 0, name)
	}
	if len(*sent) != 2 {
		t.Fatalf("max 2: %d sent", len(*sent))
	}
	off, offSent := newTestCheckpointer(clock, checkpointCadence{max: 0}, nil)
	boundary(off, clock, time.Hour, "a")
	if len(*offSent) != 0 || off.finalSeq() != 1 {
		t.Fatalf("max 0 sent %d checkpoints, final seq %d", len(*offSent), off.finalSeq())
	}
}

// Content is cumulative: each checkpoint holds every section finished so far,
// and completed_sections grows in completion order.
func TestCheckpointContentIsCumulative(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, sent := newTestCheckpointer(clock, checkpointCadence{firstAfter: 0, interval: 0, max: 4}, nil)
	ctx := context.Background()
	clock.advance(time.Second)
	c.complete(ctx, func(p *Payload) { p.IDEInstallations = []model.IDE{{IDEType: "vscode"}} }, "ide_scan")
	c.complete(ctx, func(p *Payload) { p.IDEExtensions = []model.Extension{{ID: "test.ext"}} }, "extension_scan")
	c.complete(ctx, func(p *Payload) {
		p.MCPConfigs = []model.MCPConfigEnterprise{{ConfigSource: "test"}}
		p.AgentPlugins = &model.AgentPlugins{}
	}, "mcp_config_scan", "agent_plugins_scan")

	if len(*sent) != 3 {
		t.Fatalf("sent %d checkpoints, want 3", len(*sent))
	}
	wantSections := [][]string{
		{"ide_scan"},
		{"ide_scan", "extension_scan"},
		{"ide_scan", "extension_scan", "mcp_config_scan", "agent_plugins_scan"},
	}
	for i, s := range *sent {
		p := s.payload
		if !p.Partial || p.PartialReason != partialReasonCheckpoint || p.CheckpointSeq != i+1 {
			t.Errorf("checkpoint %d: partial=%v reason=%q seq=%d", i, p.Partial, p.PartialReason, p.CheckpointSeq)
		}
		if !slices.Equal(p.CompletedSections, wantSections[i]) {
			t.Errorf("checkpoint %d sections %v, want %v", i, p.CompletedSections, wantSections[i])
		}
		if len(p.IDEInstallations) != 1 {
			t.Errorf("checkpoint %d lost the ide section", i)
		}
		if (len(p.IDEExtensions) == 1) != (i >= 1) {
			t.Errorf("checkpoint %d: extensions %v", i, p.IDEExtensions)
		}
		if (len(p.MCPConfigs) == 1) != (i >= 2) || (p.AgentPlugins != nil) != (i >= 2) {
			t.Errorf("checkpoint %d: mcp %v plugins %v", i, p.MCPConfigs, p.AgentPlugins)
		}
		if p.DeviceID != "test-device" || p.StartID != testStartID || p.ExecutionLogs == nil {
			t.Errorf("checkpoint %d: header not applied: %+v", i, p)
		}
	}
	// A sent checkpoint's sections are a snapshot, not the live list.
	if got := (*sent)[0].payload.CompletedSections; len(got) != 1 {
		t.Errorf("first checkpoint's sections changed afterwards: %v", got)
	}
	// The accumulator holds only sections: header and partial fields never
	// leak into it, so the next checkpoint starts clean.
	if c.acc.DeviceID != "" || c.acc.Partial || c.acc.CheckpointSeq != 0 || c.acc.ExecutionLogs != nil {
		t.Errorf("accumulator carries upload fields: %+v", c.acc)
	}
}

// A failed checkpoint is logged and the scan carries on: later checkpoints
// still go, the failed one still uses its seq (it may have landed), and the
// final upload takes the next one.
func TestCheckpointFailureDoesNotStopTheScan(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, sent := newTestCheckpointer(clock, checkpointCadence{firstAfter: 0, interval: 0, max: 4}, func(int) bool { return true })
	for _, name := range []string{"ide_scan", "extension_scan", "ai_tools_scan"} {
		boundary(c, clock, time.Second, name)
	}
	if len(*sent) != 3 {
		t.Fatalf("after failures, sent %d checkpoints, want 3", len(*sent))
	}
	if got := c.finalSeq(); got != 4 {
		t.Errorf("final seq %d, want 4", got)
	}
	if len(c.acc.IDEInstallations) != 3 || len(c.sections) != 3 {
		t.Errorf("failures changed the accumulated sections: %v %v", c.acc.IDEInstallations, c.sections)
	}
}

// A section whose phase was cut short by its budget, the scan deadline or a
// cancel is never collected: no later checkpoint or flush lists it, and the
// sections around it that finished still are.
func TestCheckpointSkipsInterruptedSections(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, sent := newTestCheckpointer(clock, checkpointCadence{max: 4}, nil)
	c.interrupted = func(section string) bool { return section == "extension_scan" || section == "agent_plugins_scan" }
	for _, name := range []string{"ide_scan", "extension_scan", "ai_tools_scan"} {
		boundary(c, clock, time.Second, name)
	}
	filled := false
	c.complete(context.Background(), func(*Payload) { filled = true }, "mcp_config_scan", "agent_plugins_scan")
	if filled {
		t.Error("a call naming an interrupted section was collected")
	}
	if len(*sent) != 2 {
		t.Fatalf("sent %d checkpoints, want 2 (no checkpoint for an interrupted section)", len(*sent))
	}
	if got := (*sent)[1].payload.CompletedSections; !slices.Equal(got, []string{"ide_scan", "ai_tools_scan"}) {
		t.Errorf("checkpoint sections %v, want [ide_scan ai_tools_scan]", got)
	}
	if got := len(c.acc.IDEInstallations); got != 2 {
		t.Errorf("accumulated %d section results, want 2", got)
	}
	p := c.flush("signal:SIGTERM")
	if got := p.CompletedSections; !slices.Equal(got, []string{"ide_scan", "ai_tools_scan"}) {
		t.Errorf("flush sections %v, want [ide_scan ai_tools_scan]", got)
	}
}

// endPhase records a phase as interrupted when its own budget or a parent
// deadline or cancel ended it, and not when it ran to its end.
func TestEndPhaseRecordsInterruptedPhases(t *testing.T) {
	tracker := NewPhaseTracker()
	log := progress.NewNoop()
	ctx, cancel := startPhase(context.Background(), tracker, "ide_scan")
	endPhase(ctx, cancel, tracker, log, "ide_scan")
	t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
	ctx, cancel = startPhase(context.Background(), tracker, "extension_scan")
	<-ctx.Done()
	endPhase(ctx, cancel, tracker, log, "extension_scan")
	parent, cancelParent := context.WithCancel(context.Background())
	cancelParent()
	ctx, cancel = startPhase(parent, tracker, "ai_tools_scan")
	endPhase(ctx, cancel, tracker, log, "ai_tools_scan")
	for name, want := range map[string]bool{"ide_scan": false, "extension_scan": true, "ai_tools_scan": true} {
		if got := tracker.wasInterrupted(name); got != want {
			t.Errorf("%s: interrupted %v, want %v", name, got, want)
		}
	}
}

// A cancelled scan (deadline or shutdown) sends no checkpoint and uses no seq.
func TestCheckpointSkippedOnCancelledScan(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, sent := newTestCheckpointer(clock, checkpointCadence{max: 4}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.complete(ctx, func(*Payload) {}, "ide_scan")
	if len(*sent) != 0 || c.finalSeq() != 1 {
		t.Fatalf("cancelled scan: sent %d, final seq %d", len(*sent), c.finalSeq())
	}
}

// The checkpoint upload runs under the scan context, bounded by its budget.
func TestCheckpointUploadUsesScanContext(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, _ := newTestCheckpointer(clock, checkpointCadence{max: 4}, nil)
	type key struct{}
	ctx := context.WithValue(context.Background(), key{}, "scan")
	var got context.Context
	c.upload = func(upCtx context.Context, _ *Payload) error { got = upCtx; return nil }
	c.complete(ctx, func(*Payload) {}, "ide_scan")
	if got == nil || got.Value(key{}) != "scan" {
		t.Fatal("checkpoint upload not derived from the scan context")
	}
	if dl, ok := got.Deadline(); !ok || time.Until(dl) > checkpointUploadBudget {
		t.Errorf("checkpoint upload deadline %v (set %v), want within %s", dl, ok, checkpointUploadBudget)
	}
}

// A nil checkpointer (host scan, later scan, no capability) does nothing:
// fill is never called and the final upload carries no seq.
func TestNilCheckpointerIsInert(t *testing.T) {
	var c *checkpointer
	called := false
	c.complete(context.Background(), func(*Payload) { called = true }, "ide_scan")
	if called {
		t.Error("nil checkpointer collected a section")
	}
	if c.finalSeq() != 0 {
		t.Errorf("nil checkpointer final seq %d, want 0", c.finalSeq())
	}
}

func TestCheckpointsAllowed(t *testing.T) {
	for _, tc := range []struct {
		name, startID, partial, first string
		want                          bool
	}{
		{"host scan", "", "", "", false},
		{"host scan with stray flags", "", "1", "1", false},
		{"container, no capability", testStartID, "", "1", false},
		{"container, later scan", testStartID, "1", "", false},
		{"container, first scan flag not 1", testStartID, "1", "true", false},
		{"container, first scan with capability", testStartID, "1", "1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(model.EnvContainerStartID, tc.startID)
			t.Setenv(model.EnvContainerPartialUploads, tc.partial)
			t.Setenv(model.EnvContainerFirstScan, tc.first)
			if got := checkpointsAllowed(); got != tc.want {
				t.Errorf("checkpointsAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCheckpointCadenceFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name, first, interval, max string
		want                       checkpointCadence
	}{
		{"defaults", "", "", "", defaultCadence},
		{"overrides", "5s", "2m", "2", checkpointCadence{5 * time.Second, 2 * time.Minute, 2}},
		{"zeros", "0", "0", "0", checkpointCadence{0, 0, 0}},
		{"garbage falls back", "soon", "-1m", "-3", defaultCadence},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envCheckpointFirstAfter, tc.first)
			t.Setenv(envCheckpointInterval, tc.interval)
			t.Setenv(envCheckpointMax, tc.max)
			if got := checkpointCadenceFromEnv(); got != tc.want {
				t.Errorf("cadence %+v, want %+v", got, tc.want)
			}
		})
	}
}

// The plugins phase writes each skill's Usage in place after the skills
// section is recorded, while a signal upload may be marshalling the
// accumulator on another goroutine. The recorded section must be a copy: run
// under -race, sharing the scan's array is reported as a data race.
func TestAgentSkillsSectionIsNotSharedWithTheScan(t *testing.T) {
	clock := &manualClock{t: time.Unix(1_700_000_000, 0)}
	c, _ := newTestCheckpointer(clock, checkpointCadence{max: 0}, nil)
	skills := make([]model.AgentSkill, 64)
	for i := range skills {
		skills[i].SkillName = "test-skill"
	}
	c.complete(context.Background(), func(p *Payload) { p.AgentSkills = agentSkillsSection(skills) }, "agent_skills_scan")

	marshalled := make(chan error, 1)
	go func() {
		p := c.flush("signal:SIGTERM")
		_, err := json.Marshal(p)
		marshalled <- err
	}()
	// What associateSkillUsage does, on the scan goroutine.
	for i := range skills {
		skills[i].Usage = &model.SkillUsage{Availability: "available"}
	}
	if err := <-marshalled; err != nil {
		t.Fatal(err)
	}
	if &c.acc.AgentSkills[0] == &skills[0] {
		t.Fatal("the recorded skills section shares the scan's array")
	}
}

// markTruncated lists the collected sections with reason scan_deadline; a
// nil checkpointer leaves the payload as it is.
func TestMarkTruncated(t *testing.T) {
	var p Payload
	var nilCP *checkpointer
	if nilCP.markTruncated(&p) || p.Partial || p.CompletedSections != nil || p.PartialReason != "" {
		t.Fatalf("nil checkpointer changed the payload: %+v", p)
	}
	c := &checkpointer{sections: []string{"ide_scan", "ai_tools_scan"}}
	if !c.markTruncated(&p) {
		t.Fatal("markTruncated returned false")
	}
	if !p.Partial || p.PartialReason != partialReasonScanDeadline ||
		!slices.Equal(p.CompletedSections, []string{"ide_scan", "ai_tools_scan"}) {
		t.Fatalf("payload not marked as a truncated final upload: %+v", p)
	}
	c.sections[0] = "changed"
	if p.CompletedSections[0] != "ide_scan" {
		t.Error("completed_sections shares the checkpointer's slice")
	}
}

func TestMarkTruncatedOmitsInterruptedAgentConfig(t *testing.T) {
	tr := NewPhaseTracker()
	tr.markInterrupted("agent_config_scan")
	c := &checkpointer{interrupted: tr.wasInterrupted}
	p := Payload{AgentConfig: &model.AgentConfigScan{}}
	c.markTruncated(&p)
	if slices.Contains(p.CompletedSections, "agent_config_scan") {
		t.Error("interrupted agent configuration listed as complete")
	}
}

// Only a phase that collects a section counts as cutting the scan short.
func TestInterruptedSectionPhase(t *testing.T) {
	tr := NewPhaseTracker()
	for _, p := range phasesWithoutSection {
		tr.markInterrupted(p)
	}
	if tr.interruptedSectionPhase() {
		t.Error("a header phase counted as a cut-short section")
	}
	tr.markInterrupted("node_scan")
	if !tr.interruptedSectionPhase() {
		t.Error("node_scan did not count as a cut-short section")
	}
}
