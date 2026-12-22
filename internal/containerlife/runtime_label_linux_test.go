//go:build linux

package containerlife

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/model"
)

const labelWarning = "did not accept the environment label"

// labelBackend is a test backend that refuses starts the way a backend that
// does not know the environment value does. A start is answered with status
// when it carries an environment label, or on every start with always set. A
// refused start gets the backend's usual error text, which the agent must not
// depend on. Everything else is accepted with the partial-uploads capability.
// With clone set, heartbeats of the first device are answered as if another
// worker held its identity, so the worker re-enrols.
type labelBackend struct {
	rec      recorder
	status   int
	always   bool
	clone    bool
	original atomic.Value // device ID of the first start
}

func (b *labelBackend) handle(w http.ResponseWriter, req *http.Request) {
	var e model.ContainerLifecycleEvent
	_ = json.NewDecoder(req.Body).Decode(&e)
	b.rec.add(e)
	if e.Event == "start" {
		if b.original.Load() == nil {
			b.original.Store(e.DeviceID)
		}
		labelled := e.Metadata != nil && e.Metadata.Environment != ""
		if b.status != 0 && (b.always || labelled) {
			w.WriteHeader(b.status)
			_, _ = w.Write([]byte(`{"message":"environment must be docker, devcontainer or codespaces"}`))
			return
		}
	}
	if b.clone && e.Event == "heartbeat" && e.DeviceID == b.original.Load().(string) {
		replyStale(w, competingWriter(e))
		return
	}
	accepted := true
	_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{
		Accepted:     &accepted,
		Lifecycle:    model.ContainerLifecycle{Generation: 1},
		Capabilities: []string{model.CapabilityPartialUploads},
	})
}

// starts returns the start events the backend received, in order.
func (b *labelBackend) starts() (out []model.ContainerLifecycleEvent) {
	for _, e := range b.rec.snapshot() {
		if e.Event == "start" {
			out = append(out, e)
		}
	}
	return out
}

func labelRuntime(t *testing.T, b *labelBackend, provided map[string]string) *runtime {
	t.Helper()
	r := reviewRuntime(t, b.handle)
	if err := r.configureMetadata(provided); err != nil {
		t.Fatal(err)
	}
	return r
}

var fullMetadata = map[string]string{
	"workspace-name": "widgets",
	"repository-url": "https://github.com/example-org/widgets",
	"environment":    "microvm",
}

func wantMetadata(t *testing.T, what string, e model.ContainerLifecycleEvent, environment string) {
	t.Helper()
	want := model.ContainerMetadata{WorkspaceName: "widgets", RepositoryURL: "https://github.com/example-org/widgets", Environment: environment}
	if e.Metadata == nil || *e.Metadata != want {
		t.Errorf("%s: metadata = %+v, want %+v", what, e.Metadata, want)
	}
}

func TestStartDropsEnvironmentLabelTheBackendRefuses(t *testing.T) {
	scanLog := filepath.Join(t.TempDir(), "scans")
	t.Setenv("DMG_TEST_SCAN_LOG", scanLog)
	b := &labelBackend{status: http.StatusBadRequest}
	r := labelRuntime(t, b, fullMetadata)
	r.binary = filepath.Join(r.dir, "scan")
	script := "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$STEPSEC_DEVICE_ID\" \"$STEPSEC_CONTAINER_START_ID\" \"$STEPSEC_CONTAINER_FIRST_SCAN\" \"$STEPSEC_CONTAINER_PARTIAL_UPLOADS\" >> \"$DMG_TEST_SCAN_LOG\"\n"
	if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	w := startWorker(t, r)
	waitFor(t, "the first scan", func() bool { return len(scanRecords(scanLog, 4)) >= 1 })
	after := b.rec.ticks() + 3
	waitFor(t, "heartbeats after the start", func() bool { return b.rec.ticks() >= after })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}

	starts := b.starts()
	if len(starts) != 2 {
		t.Fatalf("%d start requests, want the refused one and one retry", len(starts))
	}
	wantMetadata(t, "first start", starts[0], "microvm")
	wantMetadata(t, "retry", starts[1], "")
	if starts[0].DeviceID != starts[1].DeviceID || starts[0].StartID != starts[1].StartID {
		t.Errorf("the retry changed identity: %s/%s then %s/%s", starts[0].DeviceID, starts[0].StartID, starts[1].DeviceID, starts[1].StartID)
	}
	if n := strings.Count(logText(r), labelWarning); n != 1 {
		t.Errorf("%d warnings in the runtime log, want 1:\n%s", n, logText(r))
	}
	if b.rec.count("heartbeat") == 0 || b.rec.count("stop") != 1 {
		t.Errorf("heartbeats %d, stops %d", b.rec.count("heartbeat"), b.rec.count("stop"))
	}
	scans := scanRecords(scanLog, 4)
	if want := []string{starts[1].DeviceID, starts[1].StartID, "1", "1"}; len(scans) != 1 || strings.Join(scans[0], "|") != strings.Join(want, "|") {
		t.Errorf("scan child env = %v, want one scan with %v", scans, want)
	}
	// The label stays on disk: a later worker start asks the backend again.
	m, err := readMetadata(r.dir)
	if err != nil || m == nil || m.Environment != "microvm" {
		t.Errorf("stored metadata = %+v (%v), want the environment kept", m, err)
	}
}

func TestStartKeepsEnvironmentLabelTheBackendAccepts(t *testing.T) {
	b := &labelBackend{}
	r := labelRuntime(t, b, fullMetadata)
	w := startWorker(t, r)
	after := b.rec.ticks() + 3
	waitFor(t, "heartbeats after the start", func() bool { return b.rec.ticks() >= after })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	starts := b.starts()
	if len(starts) != 1 {
		t.Fatalf("%d start requests, want 1", len(starts))
	}
	wantMetadata(t, "start", starts[0], "microvm")
	if strings.Contains(logText(r), labelWarning) {
		t.Errorf("unexpected warning:\n%s", logText(r))
	}
}

func TestStartOmitsMetadataWhenOnlyTheRefusedLabelWasSet(t *testing.T) {
	b := &labelBackend{status: http.StatusBadRequest}
	r := labelRuntime(t, b, map[string]string{"environment": "microvm"})
	w := startWorker(t, r)
	after := b.rec.ticks() + 2
	waitFor(t, "heartbeats after the start", func() bool { return b.rec.ticks() >= after })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	// A metadata object with no field left would decode as non-nil.
	starts := b.starts()
	if len(starts) != 2 || starts[0].Metadata == nil || starts[1].Metadata != nil {
		t.Fatalf("start metadata = %+v, want the label first and none on the retry", starts)
	}
}

func TestStartFailsAsBeforeWhenTheRetryIsRefusedToo(t *testing.T) {
	b := &labelBackend{status: http.StatusBadRequest, always: true}
	r := labelRuntime(t, b, fullMetadata)
	err := r.run()
	if err == nil || !strings.Contains(err.Error(), "lifecycle API returned HTTP 400") {
		t.Fatalf("run error = %v, want the lifecycle HTTP 400 error", err)
	}
	starts := b.starts()
	if len(starts) != 2 {
		t.Fatalf("%d start requests, want the refused one and a single retry", len(starts))
	}
	wantMetadata(t, "first start", starts[0], "microvm")
	wantMetadata(t, "retry", starts[1], "")
	if strings.Contains(logText(r), labelWarning) {
		t.Errorf("warned that the agent continues, but it did not:\n%s", logText(r))
	}
	if r.dropEnvironment {
		t.Error("the label is remembered as dropped although the retry failed")
	}
}

func TestStartDoesNotRetryOtherRefusals(t *testing.T) {
	for _, tc := range []struct {
		name     string
		status   int
		always   bool
		provided map[string]string
	}{
		{"401", http.StatusUnauthorized, false, fullMetadata},
		{"403", http.StatusForbidden, false, fullMetadata},
		{"404", http.StatusNotFound, false, fullMetadata},
		{"400 without an environment", http.StatusBadRequest, true, map[string]string{"workspace-name": "widgets"}},
		{"400 without metadata", http.StatusBadRequest, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &labelBackend{status: tc.status, always: tc.always}
			r := labelRuntime(t, b, tc.provided)
			err := r.run()
			if want := "lifecycle API returned HTTP " + strconv.Itoa(tc.status); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("run error = %v, want %q", err, want)
			}
			if n := len(b.starts()); n != 1 {
				t.Errorf("%d start requests, want 1", n)
			}
			if strings.Contains(logText(r), labelWarning) {
				t.Errorf("unexpected warning:\n%s", logText(r))
			}
		})
	}
}

// A worker that dropped the label must not send it again when it re-enrols
// under a new device, or the new start would take the same 400 first.
func TestReenrollDoesNotResendDroppedEnvironmentLabel(t *testing.T) {
	b := &labelBackend{status: http.StatusBadRequest, clone: true}
	r := labelRuntime(t, b, fullMetadata)
	w := startWorker(t, r)
	waitFor(t, "a start under a new device", func() bool {
		original, ok := b.original.Load().(string)
		if !ok {
			return false
		}
		for _, e := range b.starts() {
			if e.DeviceID != original {
				return true
			}
		}
		return false
	})
	after := b.rec.ticks() + 3
	waitFor(t, "heartbeats after the re-enrolment", func() bool { return b.rec.ticks() >= after })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	starts := b.starts()
	if len(starts) != 3 {
		t.Fatalf("%d start requests, want refused, retry, and one for the new device", len(starts))
	}
	original := b.original.Load().(string)
	wantMetadata(t, "first start", starts[0], "microvm")
	wantMetadata(t, "retry", starts[1], "")
	if starts[2].DeviceID == original {
		t.Fatalf("third start is for the original device %s", original)
	}
	wantMetadata(t, "start of the new device", starts[2], "")
	if n := strings.Count(logText(r), labelWarning); n != 1 {
		t.Errorf("%d warnings in the runtime log, want 1:\n%s", n, logText(r))
	}
}
