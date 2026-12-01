//go:build linux

package containerlife

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
)

func startResponder(capabilities []string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		accepted := true
		_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{
			Accepted:     &accepted,
			Lifecycle:    model.ContainerLifecycle{Generation: 1},
			Capabilities: capabilities,
		})
	}
}

func TestStartCapabilitySetsScanEnv(t *testing.T) {
	for _, tc := range []struct {
		name         string
		capabilities []string
		wantPartial  string
	}{
		{"old backend", nil, ""},
		{"other capability", []string{"something_else"}, ""},
		{"partial uploads", []string{"something_else", model.CapabilityPartialUploads}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := reviewRuntime(t, startResponder(tc.capabilities))
			r.state.StartID = "test-start-id"
			if err := r.event("start"); err != nil {
				t.Fatal(err)
			}
			env := r.scanEnv(true)
			if env["STEPSEC_DEVICE_ID"] != r.state.DeviceID {
				t.Errorf("device id %q, want %q", env["STEPSEC_DEVICE_ID"], r.state.DeviceID)
			}
			if env[model.EnvContainerStartID] != "test-start-id" {
				t.Errorf("start id %q, want test-start-id", env[model.EnvContainerStartID])
			}
			partial, ok := env[model.EnvContainerPartialUploads]
			if !ok || partial != tc.wantPartial {
				t.Errorf("partial uploads = %q (set %v), want %q", partial, ok, tc.wantPartial)
			}
			if first, ok := env[model.EnvContainerFirstScan]; !ok || first != "1" {
				t.Errorf("first scan = %q (set %v), want 1", first, ok)
			}
			if first, ok := r.scanEnv(false)[model.EnvContainerFirstScan]; !ok || first != "" {
				t.Errorf("later scan: first scan = %q (set %v), want set and empty", first, ok)
			}
		})
	}
}

// TestScanChildReceivesRunEnv runs the worker loop against a fake scan binary
// and checks what each child actually sees, including that flags inherited
// from the container's environment are cleared: the partial flag when the
// backend is old, and the first-scan flag on every scan after the first.
func TestScanChildReceivesRunEnv(t *testing.T) {
	for _, tc := range []struct {
		name         string
		capabilities []string
		wantPartial  string
	}{
		{"old backend", nil, ""},
		{"partial uploads", []string{model.CapabilityPartialUploads}, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := reviewRuntime(t, startResponder(tc.capabilities))
			t.Setenv(model.EnvContainerPartialUploads, "1")
			t.Setenv(model.EnvContainerFirstScan, "1")
			// Scan every few milliseconds so the loop starts a second child.
			cfgBytes, err := os.ReadFile(r.configPath())
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg["scan_frequency_hours"] = "0.000001"
			if cfgBytes, err = json.Marshal(cfg); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(r.configPath(), cfgBytes, 0600); err != nil {
				t.Fatal(err)
			}
			result := filepath.Join(r.dir, "scan-result")
			t.Setenv("DMG_TEST_RESULT", result)
			r.binary = filepath.Join(r.dir, "scan")
			script := "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$STEPSEC_CONTAINER_START_ID\" \"$STEPSEC_CONTAINER_PARTIAL_UPLOADS\" \"$STEPSEC_CONTAINER_FIRST_SCAN\" >> \"$DMG_TEST_RESULT\"\n"
			if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			lines := func() []string {
				b, _ := os.ReadFile(result)
				all := strings.Split(string(b), "\n")
				return all[:len(all)-1] // complete lines only
			}
			done := make(chan error, 1)
			go func() { done <- r.run() }()
			waitForShutdownCondition(t, func() bool { return len(lines()) >= 2 })
			if err := r.control("stop", 5*time.Second); err != nil {
				t.Error(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("runtime did not stop")
			}
			for i, line := range lines() {
				fields := strings.Split(line, "|")
				if len(fields) != 3 {
					t.Fatalf("scan %d: malformed env line %q", i, line)
				}
				startID, partial, first := fields[0], fields[1], fields[2]
				if startID == "" || startID != r.state.StartID {
					t.Errorf("scan %d: start id %q, want lifecycle start id %q", i, startID, r.state.StartID)
				}
				if partial != tc.wantPartial {
					t.Errorf("scan %d: partial uploads %q, want %q", i, partial, tc.wantPartial)
				}
				wantFirst := ""
				if i == 0 {
					wantFirst = "1"
				}
				if first != wantFirst {
					t.Errorf("scan %d: first scan %q, want %q", i, first, wantFirst)
				}
			}
		})
	}
}
