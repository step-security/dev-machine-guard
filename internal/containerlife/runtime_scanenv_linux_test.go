//go:build linux

package containerlife

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/config"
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
			env := scanEnv(r.scanIdentity(), true)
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
			if first, ok := scanEnv(r.scanIdentity(), false)[model.EnvContainerFirstScan]; !ok || first != "" {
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
			// Scan every few milliseconds so the loop starts a second child:
			// the 5 minute minimum interval at 100000 times real speed.
			fastScanClock(r, 100000)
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

// TestReenrolledScanIsFirstScanOfNewRun clones a worker's identity mid-run. The
// old run's backend has no partial_uploads capability, the new device's start
// returns it. Every scan after the re-enrolment must carry the new device ID
// and the new start ID together, the first of them must count as a first scan
// (the new device has no inventory), and the capability must come from the
// new start.
func TestReenrolledScanIsFirstScanOfNewRun(t *testing.T) {
	scanLog := filepath.Join(t.TempDir(), "scans")
	t.Setenv("DMG_TEST_SCAN_LOG", scanLog)
	rec := &recorder{}
	var original atomic.Value
	r := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
		var e model.ContainerLifecycleEvent
		_ = json.NewDecoder(req.Body).Decode(&e)
		rec.add(e)
		if e.Event == "start" && original.Load() == nil {
			original.Store(e.DeviceID)
		}
		if e.Event == "heartbeat" && e.DeviceID == original.Load().(string) {
			replyStale(w, competingWriter(e))
			return
		}
		var capabilities []string
		if e.Event == "start" && e.DeviceID != original.Load().(string) {
			capabilities = []string{model.CapabilityPartialUploads}
		}
		accepted := true
		_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{Accepted: &accepted, Lifecycle: model.ContainerLifecycle{Generation: 1}, Capabilities: capabilities})
	})
	r.binary = filepath.Join(r.dir, "scan")
	script := "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$STEPSEC_DEVICE_ID\" \"$STEPSEC_CONTAINER_START_ID\" \"$STEPSEC_CONTAINER_PARTIAL_UPLOADS\" \"$STEPSEC_CONTAINER_FIRST_SCAN\" >> \"$DMG_TEST_SCAN_LOG\"\n"
	if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	setScanFrequency(t, r, "0.1") // 6 minutes, every 180 ms at 2000 times real speed
	fastScanClock(r, 2000)
	lines := func() [][]string {
		b, _ := os.ReadFile(scanLog)
		var out [][]string
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if f := strings.Split(line, "|"); len(f) == 4 {
				out = append(out, f)
			}
		}
		return out
	}
	newStart := func() (device, start string) {
		for _, e := range rec.snapshot() {
			if e.Event == "start" && e.DeviceID != original.Load() {
				device, start = e.DeviceID, e.StartID
			}
		}
		return device, start
	}
	w := startWorker(t, r)
	waitFor(t, "two scans under the new identity", func() bool {
		device, _ := newStart()
		n := 0
		for _, l := range lines() {
			if device != "" && l[0] == device {
				n++
			}
		}
		return n >= 2
	})
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	device, start := newStart()
	var oldStart string
	for _, e := range rec.snapshot() {
		if e.Event == "start" && e.DeviceID == original.Load() {
			oldStart = e.StartID
		}
	}
	seenNew := 0
	for i, l := range lines() {
		switch l[0] {
		case original.Load():
			if seenNew > 0 {
				t.Fatalf("scan %d used the discarded device after the new one: %v", i, l)
			}
			if l[1] != oldStart || l[2] != "" || l[3] != map[bool]string{true: "1", false: ""}[i == 0] {
				t.Errorf("scan %d under the old run: %v (old start %s)", i, l, oldStart)
			}
		case device:
			if l[1] != start || start == oldStart {
				t.Errorf("scan %d: device %s with start %q, want new start %q", i, l[0], l[1], start)
			}
			if l[2] != "1" {
				t.Errorf("scan %d: partial uploads %q, want the new start's capability", i, l[2])
			}
			wantFirst := map[bool]string{true: "1", false: ""}[seenNew == 0]
			if l[3] != wantFirst {
				t.Errorf("scan %d (#%d under the new identity): first scan %q, want %q", i, seenNew, l[3], wantFirst)
			}
			seenNew++
		default:
			t.Fatalf("scan %d used unknown device: %v", i, l)
		}
	}
}

func setScanFrequency(t *testing.T, r *runtime, hours string) {
	t.Helper()
	var cfg config.ConfigFile
	b, err := os.ReadFile(r.configPath())
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ScanFrequencyHours = hours
	if b, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(r.configPath(), b, 0600); err != nil {
		t.Fatal(err)
	}
}
