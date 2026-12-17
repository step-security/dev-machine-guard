package telemetry

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/lock"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
)

const testStartID = "0b6a8d6e-4f3c-4c1e-9a52-7d2f3e1a9c10"

// containerRunKeys are the top-level payload keys a host scan never sends.
var containerRunKeys = []string{"start_id", "partial", "completed_sections", "partial_reason", "checkpoint_seq"}

func TestPartialUploadsAllowed(t *testing.T) {
	for _, tc := range []struct {
		name, startID, flag string
		want                bool
	}{
		{"host scan", "", "", false},
		{"host scan with stray flag", "", "1", false},
		{"container, old backend", testStartID, "", false},
		{"container, flag not 1", testStartID, "true", false},
		{"container, capability returned", testStartID, "1", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(model.EnvContainerStartID, tc.startID)
			t.Setenv(model.EnvContainerPartialUploads, tc.flag)
			if got := partialUploadsAllowed(); got != tc.want {
				t.Errorf("partialUploadsAllowed() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPayload_ContainerRunFieldsOmittedWhenZero locks the host payload: the
// new fields are absent, not zero-valued, so its JSON is unchanged.
func TestPayload_ContainerRunFieldsOmittedWhenZero(t *testing.T) {
	b, err := json.Marshal(&Payload{DeviceID: "SER", SerialNumber: "SER"})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range containerRunKeys {
		if strings.Contains(string(b), `"`+key+`"`) {
			t.Errorf("host payload must not carry %s: %s", key, b)
		}
	}
}

func TestPayload_ContainerRunFieldsWireNames(t *testing.T) {
	b, err := json.Marshal(&Payload{
		StartID:           testStartID,
		Partial:           true,
		CompletedSections: []string{"ide_scan", "extension_scan"},
		PartialReason:     "checkpoint",
		CheckpointSeq:     2,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"start_id":"` + testStartID + `"`,
		`"partial":true`,
		`"completed_sections":["ide_scan","extension_scan"]`,
		`"partial_reason":"checkpoint"`,
		`"checkpoint_seq":2`,
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("payload missing %s: %s", want, b)
		}
	}
}

func captureRunStatus(t *testing.T) (*[]map[string]any, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/telemetry/run-status") {
			b, _ := io.ReadAll(r.Body)
			var raw map[string]any
			_ = json.Unmarshal(b, &raw)
			mu.Lock()
			bodies = append(bodies, raw)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(withEnterpriseConfig(t, srv.URL))
	return &bodies, &mu
}

func TestRunStatus_CarriesStartIDInContainerMode(t *testing.T) {
	for _, tc := range []struct {
		name, startID string
	}{
		{"container", testStartID},
		{"host", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(model.EnvContainerStartID, tc.startID)
			bodies, mu := captureRunStatus(t)
			log := progress.NewLogger(progress.LevelInfo)
			execID := "11111111-2222-4333-8444-555555555555"
			reportRunStatus(context.Background(), log, execID, "dev-1", runStatusStarted, "", InvocationInstall)
			reportRunStatus(context.Background(), log, execID, "dev-1", runStatusFailed, "boom", InvocationInstall)
			postProgress(context.Background(), log, execID, "dev-1", InvocationInstall, RunStatusInfo{CurrentPhase: "ide_scan"})

			mu.Lock()
			defer mu.Unlock()
			if len(*bodies) != 3 {
				t.Fatalf("got %d run-status posts, want 3", len(*bodies))
			}
			for i, body := range *bodies {
				got, present := body["start_id"]
				if tc.startID == "" {
					if present {
						t.Errorf("post %d: host run-status must omit start_id, got %v", i, got)
					}
					continue
				}
				if got != tc.startID {
					t.Errorf("post %d: start_id = %v, want %s", i, got, tc.startID)
				}
			}
		})
	}
}

// TestRun_PayloadCarriesStartIDInContainerMode drives the production scan
// and payload assembly to the local output file, once as a container scan
// and once as a host scan.
func TestRun_PayloadCarriesStartIDInContainerMode(t *testing.T) {
	var mu sync.Mutex
	var statusStartIDs []any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/telemetry/run-status") {
			b, _ := io.ReadAll(r.Body)
			var raw map[string]any
			_ = json.Unmarshal(b, &raw)
			mu.Lock()
			statusStartIDs = append(statusStartIDs, raw["start_id"])
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	withTestConfig(t, server.URL)
	previous := config.UserID
	t.Cleanup(func() { config.UserID = previous })

	for _, tc := range []struct {
		name, startID string
	}{
		{"container", testStartID},
		{"host", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			statusStartIDs = nil
			mu.Unlock()
			dir := t.TempDir()
			t.Setenv("HOME", dir)
			t.Setenv("USERPROFILE", dir)
			t.Setenv("STEPSECURITY_HOME", dir)
			t.Setenv("STEPSEC_MAX_SCAN_DURATION", "5s")
			t.Setenv(model.EnvContainerStartID, tc.startID)
			t.Setenv(model.EnvContainerPartialUploads, "1")
			config.UserID = "test-user"
			m := executor.NewMock()
			m.SetGOOS("linux")
			m.SetUsername("test-user")
			m.SetHomeDir(dir)
			m.SetFile("/sys/class/dmi/id/product_serial", []byte("HW-123"))
			disabled := false
			output := filepath.Join(dir, "telemetry.json")
			cfg := &cli.Config{TelemetryOutFile: output, SearchDirs: []string{dir}, EnableNPMScan: &disabled, EnableBrewScan: &disabled, EnablePythonScan: &disabled}
			device.ResetIDCache()
			t.Cleanup(device.ResetIDCache)
			defer lock.SetTargetForTest(filepath.Join(dir, "scanner.lock"))()
			if err := Run(m, progress.NewLogger(progress.LevelWarn), cfg); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(output)
			if err != nil {
				t.Fatal(err)
			}
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(data, &raw); err != nil {
				t.Fatal(err)
			}
			if tc.startID == "" {
				for _, key := range containerRunKeys {
					if _, ok := raw[key]; ok {
						t.Errorf("host payload carries %s", key)
					}
				}
			} else {
				if got := string(raw["start_id"]); got != `"`+tc.startID+`"` {
					t.Errorf("payload start_id = %s, want %q", got, tc.startID)
				}
				// The local dump never checkpoints (and this is not marked as
				// the run's first scan): only start_id is new.
				for _, key := range containerRunKeys[1:] {
					if _, ok := raw[key]; ok {
						t.Errorf("local dump carries %s", key)
					}
				}
			}

			mu.Lock()
			defer mu.Unlock()
			if len(statusStartIDs) == 0 {
				t.Fatal("scan posted no run-status")
			}
			for i, got := range statusStartIDs {
				if tc.startID == "" && got != nil {
					t.Errorf("host run-status %d carries start_id %v", i, got)
				}
				if tc.startID != "" && got != tc.startID {
					t.Errorf("run-status %d start_id = %v, want %s", i, got, tc.startID)
				}
			}
		})
	}
}
