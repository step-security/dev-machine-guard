package telemetry

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// uploadBackend is a fake backend plus S3 that records every payload PUT, in
// order, and can refuse the PUT of chosen checkpoints.
type uploadBackend struct {
	mu       sync.Mutex
	payloads []map[string]json.RawMessage
	// failSeq makes the S3 PUT of a partial upload with this checkpoint_seq
	// fail on every attempt. 0 fails nothing.
	failSeq int
	// onTruncatedPut observes each scan-deadline PUT and returns whether to fail it.
	onTruncatedPut func(map[string]json.RawMessage) bool
	// hangSeq makes the S3 PUT of a partial upload with this checkpoint_seq
	// hang until the client gives up. 0 hangs nothing.
	hangSeq int
	// statuses holds every run-status body posted, in order, each recorded
	// once its response is about to be written.
	statuses []runStatusBody
	// onFinalPut, when set, runs as the S3 PUT of the final (non-partial)
	// upload arrives; finalDelay then holds that PUT before it succeeds.
	onFinalPut func()
	finalDelay time.Duration
	// progressDelay holds every progress run-status post (one carrying
	// status_info); failedDelay holds every failed run-status post. Either
	// ends early when the client gives up.
	progressDelay, failedDelay time.Duration
}

func (b *uploadBackend) start(t *testing.T) {
	t.Helper()
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			t.Errorf("PUT body is not gzip: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var p map[string]json.RawMessage
		if err := json.NewDecoder(zr).Decode(&p); err != nil {
			t.Errorf("PUT body is not a payload: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		b.mu.Lock()
		fail := b.failSeq != 0 && string(p["partial"]) == "true" && string(p["checkpoint_seq"]) == jsonInt(b.failSeq)
		if b.onTruncatedPut != nil && string(p["partial_reason"]) == `"scan_deadline"` {
			fail = b.onTruncatedPut(p)
		}
		hang := b.hangSeq != 0 && string(p["partial"]) == "true" && string(p["checkpoint_seq"]) == jsonInt(b.hangSeq)
		if hang {
			b.mu.Unlock()
			<-r.Context().Done()
			return
		}
		if !fail {
			b.payloads = append(b.payloads, p)
		}
		final := string(p["partial"]) != "true"
		onFinal, finalDelay := b.onFinalPut, b.finalDelay
		b.mu.Unlock()
		if final && onFinal != nil {
			onFinal()
			time.Sleep(finalDelay)
		}
		if fail {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("x-amz-request-id", "TESTREQID000000")
		w.Header().Set("x-amz-id-2", "test-id-2")
	}))
	t.Cleanup(s3.Close)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/telemetry/upload-url"):
			_ = json.NewEncoder(w).Encode(map[string]string{"upload_url": s3.URL + "/put", "s3_key": "k"})
		case strings.HasSuffix(r.URL.Path, "/telemetry/process-uploaded"):
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "processed"})
		case strings.HasSuffix(r.URL.Path, "/telemetry/run-status"):
			var body runStatusBody
			_ = json.NewDecoder(r.Body).Decode(&body)
			b.mu.Lock()
			delay := b.progressDelay
			if body.StatusInfo == nil {
				delay = 0
				if body.Status == runStatusFailed {
					delay = b.failedDelay
				}
			}
			b.mu.Unlock()
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
			}
			b.mu.Lock()
			b.statuses = append(b.statuses, body)
			b.mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(backend.Close)
	withTestConfig(t, backend.URL)
}

func jsonInt(n int) string { b, _ := json.Marshal(n); return string(b) }

func (b *uploadBackend) uploads() []map[string]json.RawMessage {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.payloads)
}

// runContainerScan drives the production scan against a mock Linux machine
// with the given container environment, uploading to the fake backend.
func runContainerScan(t *testing.T, startID, partialUploads, firstScan string) error {
	t.Helper()
	m, cfg := setupContainerScan(t, startID, partialUploads, firstScan)
	return Run(m, progress.NewNoop(), cfg)
}

func setupContainerScan(t *testing.T, startID, partialUploads, firstScan string) (*executor.Mock, *cli.Config) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	t.Setenv("STEPSECURITY_HOME", dir)
	if os.Getenv("STEPSEC_MAX_SCAN_DURATION") == "" {
		t.Setenv("STEPSEC_MAX_SCAN_DURATION", "30s")
	}
	t.Setenv(model.EnvContainerStartID, startID)
	t.Setenv(model.EnvContainerPartialUploads, partialUploads)
	t.Setenv(model.EnvContainerFirstScan, firstScan)
	// Every boundary is due, so the cap decides how many go.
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
	off := false
	cfg := &cli.Config{SearchDirs: []string{dir}, EnableNPMScan: &off, EnableBrewScan: &off, EnablePythonScan: &off, DeltaScanEnabled: true}
	return m, cfg
}

func sectionsOf(t *testing.T, p map[string]json.RawMessage) []string {
	t.Helper()
	var s []string
	if raw, ok := p["completed_sections"]; ok {
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// The first scan of a container run with the capability sends up to 4
// cumulative checkpoints, then the final upload with the next seq.
func TestRun_FirstContainerScanSendsCheckpoints(t *testing.T) {
	withFastBackoff(t)
	b := &uploadBackend{}
	b.start(t)
	if err := runContainerScan(t, testStartID, "1", "1"); err != nil {
		t.Fatal(err)
	}
	ups := b.uploads()
	if len(ups) != defaultCheckpointMax+1 {
		t.Fatalf("got %d uploads, want %d checkpoints and the final", len(ups), defaultCheckpointMax)
	}
	var prev []string
	for i, p := range ups {
		if got := string(p["checkpoint_seq"]); got != jsonInt(i+1) {
			t.Errorf("upload %d: checkpoint_seq %s, want %d", i, got, i+1)
		}
		if got := string(p["start_id"]); got != `"`+testStartID+`"` {
			t.Errorf("upload %d: start_id %s", i, got)
		}
		// Delta is off for a checkpointing scan: every upload is a full snapshot.
		if _, ok := p["payload_schema_version"]; ok {
			t.Errorf("upload %d is a delta payload", i)
		}
		if string(p["device_id"]) == `""` || string(p["customer_id"]) != `"test-customer"` {
			t.Errorf("upload %d: identity device_id=%s customer_id=%s", i, p["device_id"], p["customer_id"])
		}
		final := i == len(ups)-1
		if final {
			for _, key := range []string{"partial", "completed_sections", "partial_reason"} {
				if _, ok := p[key]; ok {
					t.Errorf("final upload carries %s", key)
				}
			}
			continue
		}
		if string(p["partial"]) != "true" || string(p["partial_reason"]) != `"checkpoint"` {
			t.Errorf("checkpoint %d: partial=%s reason=%s", i, p["partial"], p["partial_reason"])
		}
		sections := sectionsOf(t, p)
		if len(sections) <= len(prev) || !slices.Equal(sections[:len(prev)], prev) {
			t.Errorf("checkpoint %d sections %v do not extend %v", i, sections, prev)
		}
		prev = sections
		// Cumulative content: every completed section is sent, and holds what
		// the final upload holds for it. On this mock machine the detectors
		// find nothing, so a section may be null, as in the final upload.
		for _, section := range sections {
			key := map[string]string{
				"ide_scan": "ide_installations", "extension_scan": "ide_extensions",
				"ai_tools_scan": "ai_agents", "syspkg_scan": "system_package_scans",
			}[section]
			if key == "" {
				continue
			}
			if raw, ok := p[key]; !ok || string(raw) != string(ups[len(ups)-1][key]) {
				t.Errorf("checkpoint %d lists %s: %s = %s, final has %s", i, section, key, raw, ups[len(ups)-1][key])
			}
		}
		// A section that has not finished is not sent.
		if !slices.Contains(sections, "go_scan") {
			if _, ok := p["go_inventory"]; ok {
				t.Errorf("checkpoint %d carries go_inventory before go_scan finished", i)
			}
		}
		if _, ok := p["execution_logs"]; !ok {
			t.Errorf("checkpoint %d has no execution_logs", i)
		}
	}
	if want := []string{"ide_scan", "extension_scan", "ai_tools_scan", "syspkg_scan"}; !slices.Equal(prev, want) {
		t.Errorf("last checkpoint sections %v, want %v", prev, want)
	}
}

// An ecosystem phase's configuration audit goes out with its section: a
// checkpoint that lists the phase carries the audit the final upload holds.
// The npm, pip, pnpm, bun and yarn audits belong to no phase and are sent only
// in the final upload.
func TestRun_CheckpointConfigAudits(t *testing.T) {
	withFastBackoff(t)
	t.Setenv(envCheckpointMax, "100") // a checkpoint at every boundary
	b := &uploadBackend{}
	b.start(t)
	if err := runContainerScan(t, testStartID, "1", "1"); err != nil {
		t.Fatal(err)
	}
	ups := b.uploads()
	final := ups[len(ups)-1]
	phaseAudits := map[string][]string{
		"go_scan": {"go_config_audit"}, "cargo_scan": {"cargo_config_audit"},
		"composer_scan": {"composer_config_audit"}, "nuget_scan": {"nuget_config_audit"},
		"ruby_scan": {"ruby_config_audit"}, "conda_scan": {"conda_config_audit"},
		"maven_scan": {"maven_config_audit", "gradle_config_audit"}, "swift_scan": {"swift_config_audit"},
	}
	standalone := []string{"npmrc_audit", "pip_audit", "pnpm_audit", "bun_audit", "yarn_audit"}
	for _, key := range standalone {
		if _, ok := final[key]; !ok {
			t.Errorf("final upload lacks %s", key)
		}
	}
	seen := map[string]bool{}
	for i, p := range ups[:len(ups)-1] {
		sections := sectionsOf(t, p)
		for phase, keys := range phaseAudits {
			listed := slices.Contains(sections, phase)
			for _, key := range keys {
				raw, ok := p[key]
				switch {
				case listed && (!ok || string(raw) != string(final[key])):
					t.Errorf("checkpoint %d lists %s: %s = %s, final has %s", i, phase, key, raw, final[key])
				case !listed && ok:
					t.Errorf("checkpoint %d carries %s before %s finished", i, key, phase)
				}
			}
			seen[phase] = seen[phase] || listed
		}
		for _, key := range standalone {
			if _, ok := p[key]; ok {
				t.Errorf("checkpoint %d carries %s", i, key)
			}
		}
	}
	for phase := range phaseAudits {
		if !seen[phase] {
			t.Errorf("no checkpoint listed %s", phase)
		}
	}
}

// Later scans, host scans and scans without the capability upload once, with
// no checkpoint field, exactly as before.
func TestRun_NoCheckpointsOutsideFirstContainerScan(t *testing.T) {
	for _, tc := range []struct {
		name, startID, partial, first string
	}{
		{"later scan of the run", testStartID, "1", ""},
		{"host scan", "", "", ""},
		{"host scan with stray flags", "", "1", "1"},
		{"container without the capability", testStartID, "", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			b := &uploadBackend{}
			b.start(t)
			if err := runContainerScan(t, tc.startID, tc.partial, tc.first); err != nil {
				t.Fatal(err)
			}
			ups := b.uploads()
			if len(ups) != 1 {
				t.Fatalf("got %d uploads, want 1", len(ups))
			}
			for _, key := range []string{"partial", "completed_sections", "partial_reason", "checkpoint_seq"} {
				if _, ok := ups[0][key]; ok {
					t.Errorf("upload carries %s", key)
				}
			}
			// The delta protocol is untouched: this run's backend opt-in still
			// produces a delta payload.
			if _, ok := ups[0]["payload_schema_version"]; !ok {
				t.Error("delta-enabled scan lost payload_schema_version")
			}
		})
	}
}

// A checkpoint whose upload fails does not fail the scan, and the final
// upload is complete and carries the next seq.
func TestRun_FailedCheckpointDoesNotFailTheScan(t *testing.T) {
	withFastBackoff(t)
	b := &uploadBackend{failSeq: 1}
	b.start(t)
	if err := runContainerScan(t, testStartID, "1", "1"); err != nil {
		t.Fatalf("scan failed after a failed checkpoint: %v", err)
	}
	ups := b.uploads()
	if len(ups) != defaultCheckpointMax {
		t.Fatalf("got %d stored uploads, want %d (checkpoint 1 refused)", len(ups), defaultCheckpointMax)
	}
	for i, p := range ups {
		if got := string(p["checkpoint_seq"]); got != jsonInt(i+2) {
			t.Errorf("upload %d: checkpoint_seq %s, want %d", i, got, i+2)
		}
	}
	final := ups[len(ups)-1]
	if _, ok := final["partial"]; ok {
		t.Error("final upload is partial")
	}
	for _, key := range []string{"ide_installations", "ide_extensions", "ai_agents", "mcp_configs", "system_package_scans", "go_inventory", "swift_inventory", "npmrc_audit"} {
		if _, ok := final[key]; !ok {
			t.Errorf("final upload lacks %s", key)
		}
	}
}

// A phase that hits its budget may hold partial results, so no checkpoint
// lists it; the phases before and after it that finished are listed. The
// final upload still carries the phase's section, as before.
func TestRun_CheckpointsSkipAPhaseThatHitItsBudget(t *testing.T) {
	withFastBackoff(t)
	t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
	b := &uploadBackend{}
	b.start(t)
	if err := runContainerScan(t, testStartID, "1", "1"); err != nil {
		t.Fatal(err)
	}
	ups := b.uploads()
	if len(ups) < 2 {
		t.Fatalf("got %d uploads, want checkpoints and the final", len(ups))
	}
	var last []string
	for i, p := range ups[:len(ups)-1] {
		last = sectionsOf(t, p)
		if slices.Contains(last, "extension_scan") {
			t.Errorf("checkpoint %d lists extension_scan, which hit its budget: %v", i, last)
		}
	}
	if !slices.Contains(last, "ide_scan") || !slices.Contains(last, "ai_tools_scan") {
		t.Errorf("last checkpoint sections %v, want ide_scan and ai_tools_scan", last)
	}
	if _, ok := ups[len(ups)-1]["ide_extensions"]; !ok {
		t.Error("final upload lost ide_extensions")
	}
}

// partialFields are the keys only a partial upload carries.
var partialFields = []string{"partial", "completed_sections", "partial_reason"}

// A scan of a run whose backend accepts partial uploads, cut short by a phase
// budget, sends its final upload as partial with reason scan_deadline: the
// phase that hit its budget is not listed, the phases before and after it
// that finished are, and the sequence continues the checkpoints'.
func TestRun_TruncatedContainerScanFinalUploadIsPartial(t *testing.T) {
	for _, tc := range []struct{ name, first string }{
		{"first scan of the run", "1"},
		{"later scan of the run", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
			b := &uploadBackend{}
			b.start(t)
			m, cfg := setupContainerScan(t, testStartID, "1", tc.first)
			// Use the local environment. The mock has no login-shell snapshot,
			// which would otherwise withhold the agent configuration.
			m.SetUsername("root")
			m.SetFile(filepath.Join(cfg.SearchDirs[0], ".claude.json"), []byte("{}"))
			if err := Run(m, progress.NewNoop(), cfg); err != nil {
				t.Fatal(err)
			}
			ups := b.uploads()
			if len(ups) == 0 {
				t.Fatal("no upload")
			}
			final := ups[len(ups)-1]
			if got := string(final["partial"]); got != "true" {
				t.Fatalf("final upload partial = %q, want true", got)
			}
			if got := string(final["partial_reason"]); got != `"`+partialReasonScanDeadline+`"` {
				t.Errorf("final upload partial_reason = %s, want %q", got, partialReasonScanDeadline)
			}
			sections := sectionsOf(t, final)
			if slices.Contains(sections, "extension_scan") {
				t.Errorf("final upload lists extension_scan, which hit its budget: %v", sections)
			}
			if len(final["agent_config"]) == 0 {
				t.Fatal("fixture did not collect agent configuration")
			}
			for _, want := range []string{"ide_scan", "ai_tools_scan", "mcp_config_scan", "agent_config_scan", "agent_plugins_scan", "go_scan", "swift_scan"} {
				if !slices.Contains(sections, want) {
					t.Errorf("final upload sections %v lack %s", sections, want)
				}
			}
			seq, hasSeq := final["checkpoint_seq"]
			if tc.first == "1" {
				// Checkpoints 1..n-1, then the final.
				if string(seq) != jsonInt(len(ups)) {
					t.Errorf("final checkpoint_seq = %s, want %d", seq, len(ups))
				}
			} else if hasSeq {
				t.Errorf("later scan's final upload carries checkpoint_seq %s", seq)
			}
		})
	}
}

// An agent configuration phase that hits its budget sends no configuration and
// is not listed, so the backend keeps the stored settings. The final upload is
// partial.
func TestRun_InterruptedAgentConfigIsNotListed(t *testing.T) {
	withFastBackoff(t)
	t.Setenv("STEPSEC_PHASE_BUDGET_AGENT_CONFIG_SCAN", "1ns")
	b := &uploadBackend{}
	b.start(t)
	m, cfg := setupContainerScan(t, testStartID, "1", "")
	m.SetUsername("root")
	m.SetFile(filepath.Join(cfg.SearchDirs[0], ".claude.json"), []byte("{}"))
	if err := Run(m, progress.NewNoop(), cfg); err != nil {
		t.Fatal(err)
	}
	ups := b.uploads()
	final := ups[len(ups)-1]
	if string(final["partial"]) != "true" || str(final["partial_reason"]) != partialReasonScanDeadline {
		t.Fatalf("final upload partial=%s reason=%s, want a scan_deadline partial upload", final["partial"], final["partial_reason"])
	}
	sections := sectionsOf(t, final)
	if slices.Contains(sections, "agent_config_scan") {
		t.Errorf("final upload lists agent_config_scan, which hit its budget: %v", sections)
	}
	if _, ok := final["agent_config"]; ok {
		t.Errorf("final upload carries agent_config from an interrupted phase: %s", final["agent_config"])
	}
	if !slices.Contains(sections, "agent_plugins_scan") {
		t.Errorf("final upload sections %v lack agent_plugins_scan", sections)
	}
}

// A scan that was not cut short, or whose only overrun was a phase that fills
// no section, uploads its final payload complete, as before.
func TestRun_UntruncatedContainerScanFinalUploadIsComplete(t *testing.T) {
	for _, tc := range []struct{ name, budgetEnv string }{
		{"no overrun", ""},
		{"header phase overrun", "STEPSEC_PHASE_BUDGET_SCHEDULER_INFO"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			if tc.budgetEnv != "" {
				t.Setenv(tc.budgetEnv, "1ns")
			}
			b := &uploadBackend{}
			b.start(t)
			if err := runContainerScan(t, testStartID, "1", "1"); err != nil {
				t.Fatal(err)
			}
			ups := b.uploads()
			final := ups[len(ups)-1]
			for _, key := range partialFields {
				if _, ok := final[key]; ok {
					t.Errorf("final upload carries %s", key)
				}
			}
		})
	}
}

// Scans without the partial_uploads capability (host scans, containers of an
// older backend) upload a truncated scan exactly as before: no partial field.
func TestRun_TruncatedScanWithoutCapabilityIsUnchanged(t *testing.T) {
	for _, tc := range []struct{ name, startID, partial string }{
		{"host scan", "", ""},
		{"container without the capability", testStartID, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
			b := &uploadBackend{}
			b.start(t)
			if err := runContainerScan(t, tc.startID, tc.partial, "1"); err != nil {
				t.Fatal(err)
			}
			ups := b.uploads()
			if len(ups) != 1 {
				t.Fatalf("got %d uploads, want 1", len(ups))
			}
			for _, key := range append(partialFields, "checkpoint_seq") {
				if _, ok := ups[0][key]; ok {
					t.Errorf("upload carries %s", key)
				}
			}
			if _, ok := ups[0]["ide_extensions"]; !ok {
				t.Error("upload lost ide_extensions")
			}
		})
	}
}

// A later scan of the run uses the delta protocol. When it is cut short its
// final upload is partial and leaves the delta sections out, so it must not
// become the next delta scan's baseline: the state file is not written. The
// same scan, not cut short, commits its baseline as before.
func TestRun_TruncatedScanDoesNotCommitDeltaState(t *testing.T) {
	for _, tc := range []struct {
		name      string
		truncated bool
	}{
		{"not cut short", false},
		{"cut short", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			if tc.truncated {
				t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
			}
			b := &uploadBackend{}
			b.start(t)
			if err := runContainerScan(t, testStartID, "1", ""); err != nil {
				t.Fatal(err)
			}
			final := b.uploads()[len(b.uploads())-1]
			if _, ok := final["payload_schema_version"]; !ok {
				t.Fatal("later scan did not use the delta protocol")
			}
			_, err := os.Stat(paths.ScanStateFile())
			committed := err == nil
			if committed == tc.truncated {
				t.Errorf("scan state committed = %v, want %v (stat: %v)", committed, !tc.truncated, err)
			}
		})
	}
}

// An omitted system-package section cannot acknowledge a Nix removal.
// The next processed upload that includes it must still send the empty scan.
func TestRun_TruncatedScanPreservesNixRemoval(t *testing.T) {
	withFastBackoff(t)
	b := &uploadBackend{}
	b.start(t)
	m, cfg := setupContainerScan(t, testStartID, "1", "")
	m.SetSymlinkError("/nix", &os.PathError{Op: "stat", Path: "/nix", Err: os.ErrNotExist})
	const id = "HW-123"
	if err := rungate.RecordNix(id, id, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STEPSEC_PHASE_BUDGET_SYSPKG_SCAN", "1ns")
	if err := Run(m, progress.NewNoop(), cfg); err != nil {
		t.Fatal(err)
	}
	partial := b.uploads()[0]
	if string(partial["partial"]) != "true" || slices.Contains(sectionsOf(t, partial), "syspkg_scan") {
		t.Fatal("expected a partial upload without syspkg_scan")
	}
	if !rungate.NixReported(id) {
		t.Error("unreported Nix removal was acknowledged")
	}

	t.Setenv("STEPSEC_PHASE_BUDGET_SYSPKG_SCAN", "")
	t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
	if err := Run(m, progress.NewNoop(), cfg); err != nil {
		t.Fatal(err)
	}
	next := b.uploads()[1]
	if !slices.Contains(sectionsOf(t, next), "syspkg_scan") {
		t.Fatal("next upload omitted the completed system package scan")
	}
	var scans []model.SystemPackageScanResult
	if err := json.Unmarshal(next["system_package_scans"], &scans); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(scans, func(s model.SystemPackageScanResult) bool {
		return s.ScanType == "nix" && s.Error == "" && len(s.Packages) == 0
	}) || rungate.NixReported(id) {
		t.Error("next upload did not send and acknowledge the empty Nix scan")
	}
}

// A failed PUT may still have landed. A cut-short scan must invalidate an
// existing baseline before its first PUT, regardless of the final response.
func TestRun_TruncatedScanInvalidatesExistingBaseline(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{{"processed", false}, {"failed", true}} {
		t.Run(tc.name, func(t *testing.T) {
			withFastBackoff(t)
			m, cfg := setupContainerScan(t, testStartID, "1", "")
			on := true
			cfg.EnableNPMScan = &on
			dir := cfg.SearchDirs[0]
			if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			m.SetFile(filepath.Join(dir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/fixture":{"version":"1.0.0"}}}`))
			statePath := paths.ScanStateFile()
			var sawPartial atomic.Bool
			b := &uploadBackend{onTruncatedPut: func(p map[string]json.RawMessage) bool {
				sawPartial.Store(true)
				if _, err := os.Stat(statePath); !os.IsNotExist(err) {
					t.Errorf("baseline still present at truncated PUT: %v", err)
				}
				if _, ok := p["node_projects_unchanged"]; !ok {
					t.Error("truncated scan did not start from a reusable project baseline")
				}
				return tc.fail
			}}
			b.start(t)
			scan := func() error { return Run(m, progress.NewNoop(), cfg) }
			if err := scan(); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(statePath); err != nil {
				t.Fatalf("missing initial baseline: %v", err)
			}
			t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "1ns")
			if err := scan(); (err != nil) != tc.fail || !sawPartial.Load() {
				t.Fatalf("truncated PUT observed = %v, scan error = %v, want failure = %v", sawPartial.Load(), err, tc.fail)
			}
			if _, err := os.Stat(statePath); !os.IsNotExist(err) {
				t.Errorf("baseline survived truncated scan: %v", err)
			}
			t.Setenv("STEPSEC_PHASE_BUDGET_EXTENSION_SCAN", "")
			if err := scan(); err != nil {
				t.Fatal(err)
			}
			ups := b.uploads()
			final := ups[len(ups)-1]
			var projects []model.NodeScanResult
			if err := json.Unmarshal(final["node_projects"], &projects); err != nil {
				t.Fatal(err)
			}
			if len(final["partial"]) != 0 || len(final["node_projects_unchanged"]) != 0 ||
				len(projects) != 1 || projects[0].ProjectPath != dir || len(projects[0].Packages) != 1 || projects[0].Packages[0].Name != "fixture" {
				t.Error("next complete scan did not resend the full project body")
			}
		})
	}
}

// The scan deadline passing after the last phase, while the npm, pip, pnpm,
// bun and yarn config audits run, cuts those audits short though no phase was
// interrupted: the final upload is partial and lists every phase.
func TestRun_ScanDeadlineAfterLastPhaseMakesFinalUploadPartial(t *testing.T) {
	withFastBackoff(t)
	const deadline = 2 * time.Second
	t.Setenv("STEPSEC_MAX_SCAN_DURATION", deadline.String())
	prev := afterPhaseHook
	t.Cleanup(func() { afterPhaseHook = prev })
	afterPhaseHook = func(name string) {
		if name == "swift_scan" {
			time.Sleep(deadline + 100*time.Millisecond)
		}
	}
	b := &uploadBackend{}
	b.start(t)
	if err := runContainerScan(t, testStartID, "1", "1"); err != nil {
		t.Fatal(err)
	}
	ups := b.uploads()
	final := ups[len(ups)-1]
	if got := string(final["partial"]); got != "true" {
		t.Fatalf("final upload partial = %q, want true", got)
	}
	sections := sectionsOf(t, final)
	for _, want := range []string{"ide_scan", "extension_scan", "go_scan", "swift_scan"} {
		if !slices.Contains(sections, want) {
			t.Errorf("final upload sections %v lack %s", sections, want)
		}
	}
}
