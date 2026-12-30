package telemetry

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/lock"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/paths"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/rungate"
)

// signalHarness replaces the scan's signal registration and process exit, and
// delivers one signal from the scan goroutine when a chosen phase ends. The
// scan goroutine then waits until the process would have exited, so what the
// backend holds at that moment is exactly what a real signal leaves behind.
type signalHarness struct {
	mu       sync.Mutex
	ch       chan<- os.Signal
	sentAt   time.Time
	exitedAt time.Time
	code     int
	exited   chan struct{}
	// uploadsAtExit and statusesAtExit are what the backend had received
	// when the process would have exited.
	uploadsAtExit  []map[string]json.RawMessage
	statusesAtExit []runStatusBody
}

func withSignalAfterPhase(t *testing.T, b *uploadBackend, phase string, sig os.Signal) *signalHarness {
	t.Helper()
	h := &signalHarness{code: -1, exited: make(chan struct{})}
	prevNotify, prevExit, prevHook := notifySignals, exitProcess, afterPhaseHook
	t.Cleanup(func() { notifySignals, exitProcess, afterPhaseHook = prevNotify, prevExit, prevHook })
	notifySignals = func(c chan<- os.Signal) func() {
		h.mu.Lock()
		h.ch = c
		h.mu.Unlock()
		return func() {}
	}
	exitProcess = func(code int) {
		h.mu.Lock()
		h.code, h.exitedAt = code, time.Now()
		h.uploadsAtExit = b.uploads()
		b.mu.Lock()
		h.statusesAtExit = slices.Clone(b.statuses)
		b.mu.Unlock()
		h.mu.Unlock()
		close(h.exited)
	}
	var once sync.Once
	afterPhaseHook = func(name string) {
		if name != phase {
			return
		}
		once.Do(func() {
			h.mu.Lock()
			h.sentAt = time.Now()
			ch := h.ch
			h.mu.Unlock()
			ch <- sig
			select {
			case <-h.exited:
			case <-time.After(20 * time.Second):
				t.Error("the signal never ended the scan")
			}
		})
	}
	return h
}

type signalScan struct {
	startID, partial, first string
	npmPython               bool // scan node and python too
	agentConfig             bool // give the agent configuration scan a settings file to read
	dir                     string
}

func (s *signalScan) run(t *testing.T) error {
	t.Helper()
	if s.dir == "" {
		s.dir = t.TempDir()
	}
	dir := s.dir
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("STEPSECURITY_HOME", dir)
	t.Setenv("STEPSEC_MAX_SCAN_DURATION", "30s")
	t.Setenv(model.EnvContainerStartID, s.startID)
	t.Setenv(model.EnvContainerPartialUploads, s.partial)
	t.Setenv(model.EnvContainerFirstScan, s.first)
	t.Setenv(envCheckpointFirstAfter, "0")
	t.Setenv(envCheckpointInterval, "0")
	t.Cleanup(rungate.SetStatePathForTest(filepath.Join(dir, "last-run.json")))
	device.ResetIDCache()
	t.Cleanup(device.ResetIDCache)
	t.Cleanup(lock.SetTargetForTest(filepath.Join(dir, "scanner.lock")))
	m := executor.NewMock()
	m.SetGOOS(model.PlatformLinux)
	m.SetUsername("test-user")
	m.SetHomeDir(dir)
	m.SetFile("/sys/class/dmi/id/product_serial", []byte("HW-123"))
	if s.agentConfig {
		// The local environment: the mock has no login-shell snapshot, which
		// would otherwise withhold the agent configuration.
		m.SetUsername("root")
		m.SetFile(filepath.Join(dir, ".claude.json"), []byte("{}"))
	}
	off, on := false, true
	npmPython := &off
	if s.npmPython {
		npmPython = &on
	}
	cfg := &cli.Config{SearchDirs: []string{dir}, EnableNPMScan: npmPython, EnableBrewScan: &off, EnablePythonScan: npmPython, DeltaScanEnabled: true}
	return Run(m, progress.NewNoop(), cfg)
}

// failedStatus is the one failed run-status among statuses, or nil.
func failedStatus(statuses []runStatusBody) *runStatusBody {
	var found *runStatusBody
	for i := range statuses {
		if statuses[i].Status == runStatusFailed {
			if found != nil {
				return nil
			}
			found = &statuses[i]
		}
	}
	return found
}

func str(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// A signalled first scan uploads what it has, marked partial with the reason
// and the next checkpoint_seq, reports the run cancelled, and exits 130,
// all within the flush budget. Only sections finished before the signal are
// listed, and nothing is uploaded after it.
func TestSignalFlushUploadsCompletedSections(t *testing.T) {
	for _, tc := range []struct {
		name       string
		sig        os.Signal
		reasonFile string // content of the worker's stop-reason file, "" for none
		wantReason string
		wantStatus string
	}{
		{"SIGTERM", syscall.SIGTERM, "", "signal:SIGTERM", "cancelled by user: terminated"},
		{"SIGINT", os.Interrupt, "", "signal:SIGINT", "cancelled by user: interrupt"},
		{"container stop", syscall.SIGTERM, "stop_command", "stop_command", "cancelled by user: terminated"},
		{"worker got SIGINT", syscall.SIGTERM, "signal:SIGINT", "signal:SIGINT", "cancelled by user: terminated"},
		{"garbage reason file", syscall.SIGTERM, "nonsense", "signal:SIGTERM", "cancelled by user: terminated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			b := &uploadBackend{}
			b.start(t)
			scan := &signalScan{startID: testStartID, partial: "1", first: "1", dir: t.TempDir()}
			if tc.reasonFile != "" {
				path := filepath.Join(scan.dir, "stop-reason")
				if err := os.WriteFile(path, []byte(tc.reasonFile+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				t.Setenv(model.EnvContainerStopReasonFile, path)
			}
			h := withSignalAfterPhase(t, b, "extension_scan", tc.sig)
			err := scan.run(t)
			if !errors.Is(err, errSignalFlushed) {
				t.Fatalf("Run = %v, want errSignalFlushed", err)
			}
			if h.code != 130 {
				t.Fatalf("exit code %d, want 130", h.code)
			}
			if took := h.exitedAt.Sub(h.sentAt); took > defaultFlushBudget {
				t.Errorf("signal to exit took %s, budget %s", took, defaultFlushBudget)
			}
			ups := h.uploadsAtExit
			// Checkpoint 1 after ide_scan, then the signal upload. The
			// signal arrives before extension_scan is recorded.
			if len(ups) != 2 {
				t.Fatalf("got %d uploads at exit, want checkpoint 1 and the signal upload", len(ups))
			}
			p := ups[1]
			if string(p["partial"]) != "true" || str(p["partial_reason"]) != tc.wantReason || string(p["checkpoint_seq"]) != "2" {
				t.Errorf("signal upload: partial=%s reason=%s seq=%s, want true %s 2", p["partial"], p["partial_reason"], p["checkpoint_seq"], tc.wantReason)
			}
			if got := sectionsOf(t, p); !slices.Equal(got, []string{"ide_scan"}) {
				t.Errorf("completed_sections %v, want [ide_scan]", got)
			}
			if str(p["start_id"]) != testStartID {
				t.Errorf("start_id %s", p["start_id"])
			}
			for _, key := range []string{"go_inventory", "npmrc_audit", "performance_metrics"} {
				if _, ok := p[key]; ok {
					t.Errorf("signal upload carries %s", key)
				}
			}
			// Nothing after exit: the scan did not go on to a final upload.
			if got := b.uploads(); len(got) != len(ups) {
				t.Errorf("%d uploads after exit", len(got)-len(ups))
			}
			if f := failedStatus(h.statusesAtExit); f == nil || f.ErrorMessage != tc.wantStatus || f.StartID != testStartID {
				t.Errorf("failed run-status %+v, want %q", f, tc.wantStatus)
			}
		})
	}
}

// A signal upload that never completes uses up only its own share of the
// flush budget: the cancellation is still reported, before the budget ends.
func TestSignalFlushReportsCancelledWhenUploadHangs(t *testing.T) {
	withFastBackoff(t)
	t.Setenv(model.EnvContainerFlushBudget, "1s")
	b := &uploadBackend{hangSeq: 2}
	b.start(t)
	h := withSignalAfterPhase(t, b, "extension_scan", syscall.SIGTERM)
	scan := &signalScan{startID: testStartID, partial: "1", first: "1"}
	if err := scan.run(t); !errors.Is(err, errSignalFlushed) {
		t.Fatalf("Run = %v, want errSignalFlushed", err)
	}
	if took := h.exitedAt.Sub(h.sentAt); took > time.Second {
		t.Errorf("signal to exit took %s, past the 1s budget", took)
	}
	if f := failedStatus(h.statusesAtExit); f == nil || f.ErrorMessage != "cancelled by user: terminated" || f.StartID != testStartID {
		t.Errorf("failed run-status %+v, want the cancellation reported", f)
	}
}

// A signal flush never lists a phase that hit its budget, while the phases
// before and after it that finished are listed.
func TestSignalFlushSkipsAPhaseThatHitItsBudget(t *testing.T) {
	withFastBackoff(t)
	t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
	t.Setenv(envCheckpointMax, "0")
	b := &uploadBackend{}
	b.start(t)
	// The signal lands as mcp_config_scan ends, after ai_tools_scan is recorded.
	h := withSignalAfterPhase(t, b, "mcp_config_scan", syscall.SIGTERM)
	scan := &signalScan{startID: testStartID, partial: "1", first: "1"}
	if err := scan.run(t); !errors.Is(err, errSignalFlushed) {
		t.Fatalf("Run = %v, want errSignalFlushed", err)
	}
	if len(h.uploadsAtExit) != 1 {
		t.Fatalf("got %d uploads at exit, want only the signal upload", len(h.uploadsAtExit))
	}
	if got := sectionsOf(t, h.uploadsAtExit[0]); !slices.Equal(got, []string{"ide_scan", "ai_tools_scan"}) {
		t.Errorf("completed_sections %v, want [ide_scan ai_tools_scan]", got)
	}
}

// A signal after the agent configuration phase sends the configuration and
// lists agent_config_scan, like any other completed section.
func TestSignalFlushCarriesCompletedAgentConfig(t *testing.T) {
	withFastBackoff(t)
	t.Setenv(envCheckpointMax, "0")
	b := &uploadBackend{}
	b.start(t)
	// The signal lands as agent_plugins_scan ends, before it is recorded.
	h := withSignalAfterPhase(t, b, "agent_plugins_scan", syscall.SIGTERM)
	scan := &signalScan{startID: testStartID, partial: "1", first: "1", agentConfig: true}
	if err := scan.run(t); !errors.Is(err, errSignalFlushed) {
		t.Fatalf("Run = %v, want errSignalFlushed", err)
	}
	if len(h.uploadsAtExit) != 1 {
		t.Fatalf("got %d uploads at exit, want only the signal upload", len(h.uploadsAtExit))
	}
	p := h.uploadsAtExit[0]
	sections := sectionsOf(t, p)
	if !slices.Contains(sections, "agent_config_scan") || slices.Contains(sections, "agent_plugins_scan") {
		t.Errorf("completed_sections %v, want agent_config_scan and not agent_plugins_scan", sections)
	}
	if len(p["agent_config"]) == 0 || string(p["agent_config"]) == "null" {
		t.Error("signal upload lists agent_config_scan without the configuration")
	}
}

// withSignalDuringFinalUpload delivers sig as the final upload's PUT
// arrives. The returned harness records the exit; unlike a real exit, the
// stub returns, so Run returns too.
func withSignalDuringFinalUpload(t *testing.T, b *uploadBackend, sig os.Signal) *signalHarness {
	t.Helper()
	h := &signalHarness{code: -1, exited: make(chan struct{})}
	prevNotify, prevExit := notifySignals, exitProcess
	t.Cleanup(func() { notifySignals, exitProcess = prevNotify, prevExit })
	notifySignals = func(c chan<- os.Signal) func() {
		h.mu.Lock()
		h.ch = c
		h.mu.Unlock()
		return func() {}
	}
	exitProcess = func(code int) {
		h.mu.Lock()
		h.code, h.exitedAt = code, time.Now()
		h.mu.Unlock()
		close(h.exited)
	}
	var once sync.Once
	b.onFinalPut = func() {
		once.Do(func() {
			h.mu.Lock()
			h.sentAt = time.Now()
			ch := h.ch
			h.mu.Unlock()
			ch <- sig
		})
	}
	return h
}

// A signal during a final upload that succeeds within the wait never reports
// the run cancelled, even when slow progress posts hold Run's teardown past
// the wait: the scan ends normally.
func TestSignalDuringSuccessfulFinalUploadIsNotCancelled(t *testing.T) {
	withFastBackoff(t)
	// Budget 5s: 4.5s after the margin, of which the wait gets 3.5s, ample
	// for the scan body to return after a 200ms upload. Each progress post
	// outlasts the client timeout on both attempts (about 6.5s), so joining
	// the progress worker in Run's teardown always takes longer than the wait.
	t.Setenv(model.EnvContainerFlushBudget, "5s")
	b := &uploadBackend{finalDelay: 200 * time.Millisecond, progressDelay: 10 * time.Second}
	b.start(t)
	h := withSignalDuringFinalUpload(t, b, syscall.SIGTERM)
	scan := &signalScan{startID: testStartID, partial: "1", first: "1"}
	if err := scan.run(t); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}
	h.mu.Lock()
	code, sent := h.code, !h.sentAt.IsZero()
	h.mu.Unlock()
	if !sent {
		t.Fatal("the signal was never sent")
	}
	if code != -1 {
		t.Errorf("exit code %d, want no exit: the final upload succeeded", code)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if f := failedStatus(b.statuses); f != nil {
		t.Errorf("failed run-status %+v after a successful final upload", f)
	}
}

// A final upload that outlasts the wait is reported cancelled, and when that
// upload then finishes while the slow cancellation report is in flight, Run
// does not return (and so the process does not exit) before the report lands.
func TestSignalDuringSlowFinalUploadWaitsForTheReport(t *testing.T) {
	withFastBackoff(t)
	// Budget 4s: 3.5s after the margin, of which the wait gets 2.625s and the
	// report the last 875ms. The report takes 500ms, from about 2.6s to
	// 3.1s, and the final upload finishes at about 2.8s, while it is in flight.
	t.Setenv(model.EnvContainerFlushBudget, "4s")
	b := &uploadBackend{finalDelay: 2800 * time.Millisecond, failedDelay: 500 * time.Millisecond}
	b.start(t)
	h := withSignalDuringFinalUpload(t, b, syscall.SIGTERM)
	scan := &signalScan{startID: testStartID, partial: "1", first: "1"}
	_ = scan.run(t) // the stub exit returns, so the scan carries on
	b.mu.Lock()
	statuses := slices.Clone(b.statuses)
	b.mu.Unlock()
	if f := failedStatus(statuses); f == nil || f.ErrorMessage != "cancelled by user: terminated" || f.StartID != testStartID {
		t.Errorf("failed run-status %+v when Run returned, want the cancellation reported", f)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.code != 130 {
		t.Errorf("exit code %d, want 130", h.code)
	}
	if took := h.exitedAt.Sub(h.sentAt); took > 3500*time.Millisecond {
		t.Errorf("signal to exit took %s, past the flush budget", took)
	}
}

func TestFlushStatusReserve(t *testing.T) {
	for total, want := range map[time.Duration]time.Duration{
		4500 * time.Millisecond:  time.Second,
		800 * time.Millisecond:   200 * time.Millisecond,
		14500 * time.Millisecond: time.Second,
	} {
		if got := flushStatusReserve(total); got != want {
			t.Errorf("%s: %s, want %s", total, got, want)
		}
	}
}

// A later scan of the run sends no checkpoints, but a signal still uploads
// its completed sections. It runs in delta mode, where node and python list
// only what changed, so those sections are withheld: the signal upload can
// never make an unchanged project look removed. The delta baseline is
// invalidated, since the backend now holds an upload it did not plan.
func TestSignalFlushOnLaterDeltaScanNeverRemoves(t *testing.T) {
	withFastBackoff(t)
	b := &uploadBackend{}
	b.start(t)
	scan := &signalScan{startID: testStartID, partial: "1", first: "", npmPython: true, dir: t.TempDir()}
	// A completed later scan first, so a delta baseline exists.
	if err := scan.run(t); err != nil {
		t.Fatal(err)
	}
	if ups := b.uploads(); len(ups) != 1 || string(ups[0]["payload_schema_version"]) == "" {
		t.Fatalf("baseline scan: %d uploads, want one delta upload", len(ups))
	}
	statePath := paths.ScanStateFile()
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("no delta baseline after the first scan: %v", err)
	}
	before := len(b.uploads())

	h := withSignalAfterPhase(t, b, "agent_skills_scan", syscall.SIGTERM)
	if err := scan.run(t); !errors.Is(err, errSignalFlushed) {
		t.Fatalf("Run = %v, want errSignalFlushed", err)
	}
	ups := h.uploadsAtExit[before:]
	if len(ups) != 1 {
		t.Fatalf("got %d uploads from the signalled scan, want 1", len(ups))
	}
	p := ups[0]
	if string(p["partial"]) != "true" || str(p["partial_reason"]) != "signal:SIGTERM" || string(p["checkpoint_seq"]) != "1" {
		t.Errorf("signal upload: partial=%s reason=%s seq=%s", p["partial"], p["partial_reason"], p["checkpoint_seq"])
	}
	sections := sectionsOf(t, p)
	if len(sections) == 0 || !slices.Contains(sections, "ide_scan") {
		t.Errorf("completed_sections %v, want the finished sections", sections)
	}
	for _, withheld := range []string{"node_scan", "python_scan"} {
		if slices.Contains(sections, withheld) {
			t.Errorf("delta scan lists %s in a signal upload: %v", withheld, sections)
		}
	}
	for key, raw := range p {
		if strings.Contains(key, "removed") || strings.Contains(key, "unchanged") || key == "payload_schema_version" {
			t.Errorf("signal upload of a delta scan carries %s", key)
		}
		// Unfinished and withheld sections arrive null, which the backend
		// never writes (only completed_sections may be written).
		if (strings.HasPrefix(key, "node_") || strings.HasPrefix(key, "python_")) && string(raw) != "null" {
			t.Errorf("signal upload of a delta scan carries %s = %s", key, raw)
		}
	}
	if _, err := os.Stat(statePath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("delta baseline not invalidated: %v", err)
	}
}

// A later scan that is not signalled is unchanged: one upload, no partial
// fields, no checkpoint_seq. (TestRun_NoCheckpointsOutsideFirstContainerScan
// covers the payload; this pins the flush-only checkpointer's final seq.)
func TestFlushOnlyCheckpointerKeepsFinalSeq(t *testing.T) {
	c := &checkpointer{flushOnly: true, cadence: checkpointCadence{max: 4}, now: time.Now}
	if c.finalSeq() != 0 || c.due() {
		t.Fatalf("flush-only: final seq %d, due %v", c.finalSeq(), c.due())
	}
}

// Outside container mode, and in a container without the capability, a
// signal reports the run failed and exits 130 with nothing uploaded, as
// before.
func TestSignalWithoutPartialUploadsUploadsNothing(t *testing.T) {
	for _, tc := range []struct{ name, startID, partial, first string }{
		{"host scan", "", "", ""},
		{"host scan with stray flags", "", "1", "1"},
		{"container without the capability", testStartID, "", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			b := &uploadBackend{}
			b.start(t)
			h := withSignalAfterPhase(t, b, "extension_scan", syscall.SIGTERM)
			scan := &signalScan{startID: tc.startID, partial: tc.partial, first: tc.first}
			_ = scan.run(t) // the stub exit returns, so the scan carries on
			if h.code != 130 {
				t.Fatalf("exit code %d, want 130", h.code)
			}
			if len(h.uploadsAtExit) != 0 {
				t.Fatalf("%d uploads before exit, want none", len(h.uploadsAtExit))
			}
			if f := failedStatus(h.statusesAtExit); f == nil || f.ErrorMessage != "cancelled by user: terminated" {
				t.Errorf("failed run-status %+v", f)
			}
		})
	}
}

func TestSignalReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "reason")
	t.Setenv(model.EnvContainerStopReasonFile, path)
	t.Setenv(model.EnvContainerStartID, "")
	if err := os.WriteFile(path, []byte("stop_command"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := signalReason(syscall.SIGTERM); got != "signal:SIGTERM" {
		t.Errorf("host scan read the worker's file: %s", got)
	}
	t.Setenv(model.EnvContainerStartID, testStartID)
	if got := signalReason(syscall.SIGTERM); got != "stop_command" {
		t.Errorf("container: %s", got)
	}
	_ = os.Remove(path)
	if got := signalReason(os.Interrupt); got != "signal:SIGINT" {
		t.Errorf("no file: %s", got)
	}
}

func TestFlushBudget(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want time.Duration
	}{
		{"", 4500 * time.Millisecond},
		{"10s", 9500 * time.Millisecond},
		{"1s", 800 * time.Millisecond},
		{"bogus", 4500 * time.Millisecond},
		{"-3s", 4500 * time.Millisecond},
	} {
		t.Setenv(model.EnvContainerFlushBudget, tc.env)
		if got := flushBudget(); got != tc.want {
			t.Errorf("%q: %s, want %s", tc.env, got, tc.want)
		}
	}
}
