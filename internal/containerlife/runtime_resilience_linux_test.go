//go:build linux

package containerlife

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/model"
)

// recorder keeps every lifecycle event a test backend received.
type recorder struct {
	mu     sync.Mutex
	events []model.ContainerLifecycleEvent
}

func (c *recorder) add(e model.ContainerLifecycleEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func (c *recorder) snapshot() []model.ContainerLifecycleEvent {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]model.ContainerLifecycleEvent(nil), c.events...)
}

func (c *recorder) count(kind string) (n int) {
	for _, e := range c.snapshot() {
		if e.Event == kind {
			n++
		}
	}
	return n
}

func reply(w http.ResponseWriter, accepted bool) {
	_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{Accepted: &accepted, Lifecycle: model.ContainerLifecycle{Generation: 1}})
}

// worker is a runtime whose loop runs with a short heartbeat period.
type worker struct {
	r      *runtime
	ended  chan struct{}
	runErr error // valid once ended is closed
}

func startWorker(t *testing.T, r *runtime) *worker {
	t.Helper()
	r.heartbeatEvery = 20 * time.Millisecond
	w := &worker{r: r, ended: make(chan struct{})}
	go func() { w.runErr = r.run(); close(w.ended) }()
	t.Cleanup(func() { _ = w.stop() })
	return w
}

// stop asks the worker to stop and reports the stop request and run() errors.
func (w *worker) stop() error {
	stopErr := w.r.control("stop", 5*time.Second)
	select {
	case <-w.ended:
	case <-time.After(5 * time.Second):
		return errors.New("worker did not stop")
	}
	return errors.Join(stopErr, w.runErr)
}

func waitFor(t *testing.T, what string, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !ready() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func logText(r *runtime) string {
	b, _ := os.ReadFile(filepath.Join(r.dir, "runtime.log"))
	return string(b)
}

func TestHeartbeatSurvivesStateSaveFailure(t *testing.T) {
	var stateDir atomic.Value
	// A directory in the way of the temporary file fails every save, as a full
	// or read-only state directory would, and also for a root test runner.
	blocker := func() string { return filepath.Join(stateDir.Load().(string), "state.json.tmp") }
	rec := &recorder{}
	reached := make(chan struct{})
	r := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
		var e model.ContainerLifecycleEvent
		_ = json.NewDecoder(req.Body).Decode(&e)
		rec.add(e)
		if e.Event == "heartbeat" {
			switch e.Sequence {
			case 1, 5:
				if err := os.Mkdir(blocker(), 0700); err != nil {
					t.Error(err)
				}
			case 4:
				if err := os.Remove(blocker()); err != nil {
					t.Error(err)
				}
			case 8:
				close(reached)
			}
		}
		reply(w, true)
	})
	stateDir.Store(r.dir)
	w := startWorker(t, r)
	select {
	case <-reached:
	case <-w.ended:
		t.Fatalf("worker ended when the state save failed: %v", w.runErr)
	case <-time.After(15 * time.Second):
		t.Fatal("heartbeats stopped")
	}
	// The directory is unwritable again here: stop must still reach the backend.
	if err := w.stop(); err != nil {
		t.Fatalf("stop with failing saves: %v", err)
	}
	var want int64
	for _, e := range rec.snapshot() {
		if e.Event == "heartbeat" {
			want++
			if e.Sequence != want {
				t.Fatalf("heartbeat sequence %d, want %d: memory sequence lost during save failure", e.Sequence, want)
			}
		}
	}
	if rec.count("stop") != 1 {
		t.Fatalf("stop events = %d, want 1", rec.count("stop"))
	}
	// Failures 2 to 4 are one streak, 6 onward (and the stop) are a second one.
	if n := strings.Count(logText(r), "state save failed"); n != 2 {
		t.Fatalf("save failure logged %d times, want once per streak (2):\n%s", n, logText(r))
	}
}

func TestStaleRejectionCountsAndReenrolment(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pattern string // x = backend answers accepted:false, . = accepted; later heartbeats are accepted
		reenrol bool
	}{
		{"one stale rejection", "x", false},
		{"two stale rejections", "xx", false},
		{"two stale rejections then accepted ones", "xx....", false},
		{"three in a row", "xxx", true},
		{"accepted heartbeats do not reset the count", "x.x.x", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recorder{}
			var mu sync.Mutex
			var original string
			seen := 0
			r := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
				var e model.ContainerLifecycleEvent
				_ = json.NewDecoder(req.Body).Decode(&e)
				rec.add(e)
				mu.Lock()
				defer mu.Unlock()
				if original == "" {
					original = e.DeviceID
				}
				stale := false
				if e.Event == "heartbeat" && e.DeviceID == original {
					stale = seen < len(tc.pattern) && tc.pattern[seen] == 'x'
					seen++
				}
				reply(w, !stale)
			})
			w := startWorker(t, r)
			waitFor(t, "heartbeats", func() bool { return rec.count("heartbeat") >= len(tc.pattern)+4 })
			if err := w.stop(); err != nil {
				t.Fatal(err)
			}
			events := rec.snapshot()
			starts := rec.count("start")
			if tc.reenrol != (starts == 2) || starts > 2 {
				t.Fatalf("start events = %d, re-enrol wanted = %t", starts, tc.reenrol)
			}
			if !tc.reenrol {
				for _, e := range events {
					if e.DeviceID != events[0].DeviceID {
						t.Fatalf("identity changed without three stale rejections: %+v", e)
					}
				}
				if strings.Contains(logText(r), "cloned") {
					t.Fatal("clone logged without three stale rejections")
				}
			}
		})
	}
}

func TestClonedWorkerEnrolsAsNewDevice(t *testing.T) {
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
		reply(w, e.Event != "heartbeat" || e.DeviceID != original.Load().(string))
	})
	r.binary = filepath.Join(r.dir, "scan")
	if err := os.WriteFile(r.binary, []byte("#!/bin/sh\nprintf '%s\\n' \"$STEPSEC_DEVICE_ID\" >> \"$DMG_TEST_SCAN_LOG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	// Scan every 180 ms so a scan runs after the identity changes.
	var cfg config.ConfigFile
	b, err := os.ReadFile(r.configPath())
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ScanFrequencyHours = "0.00005"
	if b, err = json.Marshal(cfg); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(r.configPath(), b, 0600); err != nil {
		t.Fatal(err)
	}
	oldState, err := os.ReadFile(r.statePath())
	if err != nil {
		t.Fatal(err)
	}
	var before runtimeState
	if err = json.Unmarshal(oldState, &before); err != nil {
		t.Fatal(err)
	}

	w := startWorker(t, r)
	waitFor(t, "heartbeats under the new identity", func() bool {
		n := 0
		for _, e := range rec.snapshot() {
			if e.Event == "heartbeat" && e.DeviceID != before.DeviceID {
				n++
			}
		}
		return n >= 3
	})
	var newID string
	waitFor(t, "a scan under the new identity", func() bool {
		for _, e := range rec.snapshot() {
			if e.Event == "start" && e.DeviceID != before.DeviceID {
				newID = e.DeviceID
			}
		}
		b, _ := os.ReadFile(scanLog)
		lines := strings.Fields(string(b))
		return newID != "" && len(lines) > 0 && lines[len(lines)-1] == newID
	})
	if err = w.stop(); err != nil {
		t.Fatal(err)
	}

	events := rec.snapshot()
	// start, three stale heartbeats, a fresh start, then heartbeats under the new identity.
	if len(events) < 6 {
		t.Fatalf("too few events: %+v", events)
	}
	for i, kind := range []string{"start", "heartbeat", "heartbeat", "heartbeat", "start"} {
		if events[i].Event != kind {
			t.Fatalf("event %d = %s, want %s: %+v", i, events[i].Event, kind, events)
		}
		wantOld := i < 4
		if (events[i].DeviceID == before.DeviceID) != wantOld {
			t.Fatalf("event %d has device %q, original is %q", i, events[i].DeviceID, before.DeviceID)
		}
	}
	fresh := events[4]
	if fresh.DeviceID == "" || !strings.HasPrefix(fresh.DeviceID, "container-") || fresh.StartID == "" || fresh.StartID == events[0].StartID {
		t.Fatalf("fresh start did not get a new identity: %+v", fresh)
	}
	if fresh.Generation != 0 || fresh.Sequence != 0 {
		t.Fatalf("fresh start carries old counters: %+v", fresh)
	}
	for i, e := range events[5:] {
		if e.Event == "start" {
			t.Fatalf("second re-enrolment: %+v", e)
		}
		if e.DeviceID != fresh.DeviceID || e.StartID != "" {
			t.Fatalf("event after re-enrolment %d: %+v", i, e)
		}
	}
	if events[5].Event != "heartbeat" || events[5].Sequence != 1 {
		t.Fatalf("heartbeats did not restart under the new identity: %+v", events[5])
	}
	// The new identity, not the old one, is what survives a restart.
	var after runtimeState
	b, err = os.ReadFile(r.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &after); err != nil {
		t.Fatal(err)
	}
	if after.DeviceID != fresh.DeviceID || after.StartID != fresh.StartID || after.DeviceID == before.DeviceID {
		t.Fatalf("state not updated: before %+v after %+v", before, after)
	}
	if n := strings.Count(logText(r), "looks cloned"); n != 1 {
		t.Fatalf("clone logged %d times, want 1:\n%s", n, logText(r))
	}
	// Scans use the old identity until the switch and the new one afterwards.
	b, _ = os.ReadFile(scanLog)
	seenNew := false
	for _, id := range strings.Fields(string(b)) {
		switch id {
		case fresh.DeviceID:
			seenNew = true
		case before.DeviceID:
			if seenNew {
				t.Fatalf("scan used the discarded identity after the new one:\n%s", b)
			}
		default:
			t.Fatalf("scan used unknown identity %q", id)
		}
	}
}

func TestReenrolmentStartIsRetried(t *testing.T) {
	rec := &recorder{}
	var original atomic.Value
	var failedStarts atomic.Int32
	var acked atomic.Bool
	var heartbeatBeforeAck atomic.Bool
	r := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
		var e model.ContainerLifecycleEvent
		_ = json.NewDecoder(req.Body).Decode(&e)
		rec.add(e)
		if e.Event == "start" && original.Load() == nil {
			original.Store(e.DeviceID)
		}
		if e.DeviceID == original.Load().(string) {
			reply(w, e.Event != "heartbeat")
			return
		}
		switch e.Event {
		case "start":
			// One whole event() call is three attempts: fail the first call completely.
			if failedStarts.Add(1) <= 3 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			acked.Store(true)
		case "heartbeat":
			if !acked.Load() {
				heartbeatBeforeAck.Store(true)
			}
		}
		reply(w, true)
	})
	w := startWorker(t, r)
	waitFor(t, "heartbeats after the retried start", func() bool {
		n := 0
		for _, e := range rec.snapshot() {
			if e.Event == "heartbeat" && e.DeviceID != original.Load().(string) {
				n++
			}
		}
		return n >= 2
	})
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	if heartbeatBeforeAck.Load() {
		t.Fatal("heartbeat sent under the new identity before its start was acknowledged")
	}
	if !strings.Contains(logText(r), "container start:") {
		t.Fatalf("failed start not logged:\n%s", logText(r))
	}
}

func TestCountStaleResetsWithGeneration(t *testing.T) {
	r := runtime{}
	r.state.Generation = 1
	if a, b := r.countStale(), r.countStale(); a != 1 || b != 2 {
		t.Fatalf("counts %d, %d", a, b)
	}
	r.state.Generation = 2
	if a, b := r.countStale(), r.countStale(); a != 1 || b != 2 {
		t.Fatalf("counts after a new generation %d, %d", a, b)
	}
}
