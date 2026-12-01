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
			env := r.scanEnv()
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
		})
	}
}

// TestScanChildReceivesRunEnv runs the worker loop against a fake scan binary
// and checks what the child actually sees, including that a flag inherited
// from the container's environment is cleared when the backend is old.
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
			result := filepath.Join(r.dir, "scan-result")
			t.Setenv("DMG_TEST_RESULT", result)
			r.binary = filepath.Join(r.dir, "scan")
			script := "#!/bin/sh\nprintf '%s|%s' \"$STEPSEC_CONTAINER_START_ID\" \"$STEPSEC_CONTAINER_PARTIAL_UPLOADS\" > \"$DMG_TEST_RESULT.tmp\"\nmv \"$DMG_TEST_RESULT.tmp\" \"$DMG_TEST_RESULT\"\n"
			if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- r.run() }()
			waitForShutdownCondition(t, func() bool { _, err := os.Stat(result); return err == nil })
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
			b, err := os.ReadFile(result)
			if err != nil {
				t.Fatal(err)
			}
			startID, partial, _ := strings.Cut(string(b), "|")
			if startID == "" || startID != r.state.StartID {
				t.Errorf("scan start id %q, want lifecycle start id %q", startID, r.state.StartID)
			}
			if partial != tc.wantPartial {
				t.Errorf("scan partial uploads %q, want %q", partial, tc.wantPartial)
			}
		})
	}
}
