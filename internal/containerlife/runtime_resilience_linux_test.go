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

// ticks counts distinct heartbeats: a retry of the same request is one tick.
func (c *recorder) ticks() int {
	type tick struct {
		device   string
		sequence int64
	}
	seen := map[tick]bool{}
	for _, e := range c.snapshot() {
		if e.Event == "heartbeat" {
			seen[tick{e.DeviceID, e.Sequence}] = true
		}
	}
	return len(seen)
}

func reply(w http.ResponseWriter, accepted bool) {
	_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{Accepted: &accepted, Lifecycle: model.ContainerLifecycle{Generation: 1}})
}

// replyStale answers accepted:false with the lifecycle the backend holds.
func replyStale(w http.ResponseWriter, current model.ContainerLifecycle) {
	accepted := false
	_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{Accepted: &accepted, Lifecycle: current})
}

// competingWriter is what the backend returns when another worker already
// moved the same generation past the heartbeat it just received.
func competingWriter(e model.ContainerLifecycleEvent) model.ContainerLifecycle {
	return model.ContainerLifecycle{Status: "active", Generation: e.Generation, Sequence: e.Sequence + 1}
}

// worker is a runtime whose loop runs with a short heartbeat period. The clone
// window is ten periods, so it is long enough to absorb scheduling stalls.
type worker struct {
	r      *runtime
	ended  chan struct{}
	runErr error // valid once ended is closed
}

func startWorker(t *testing.T, r *runtime) *worker {
	t.Helper()
	r.heartbeatEvery = 50 * time.Millisecond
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
	// The pattern is what the backend answers to the first heartbeats of the
	// original identity, one character per tick; later ticks are accepted.
	//   x  rejected on the first attempt: a competing writer moved the same generation past our sequence
	//   q  rejected on the first attempt: the backend holds exactly the sequence we sent
	//   e  our own retry: the first attempt lands and fails with a 503, the retry is answered
	//      accepted:false with the sequence we just wrote
	//   g  rejected: the backend holds a newer active generation
	//   s  rejected: the run is stopped
	//   o  rejected: the run is offline
	//   .  accepted
	for _, tc := range []struct {
		name    string
		pattern string
		reenrol bool
	}{
		{"one competing writer", "x", false},
		{"two competing writers", "xx", false},
		{"two competing writers then accepted ones", "xx....", false},
		{"three in a row", "xxx", true},
		{"accepted heartbeats do not reset the count", "x.x.x", true},
		{"own retry echoes are never evidence", "eeeeeeeeeeee", false},
		{"echoes do not count but do not reset either", "xexex", true},
		{"echoes and two writers", "xeexee", false},
		{"equal sequence on a first attempt is evidence", "qqq", true},
		{"two equal sequences on first attempts", "qq", false},
		{"first attempts count while retries do not", "qeqeqe", true},
		{"newer active generation is evidence", "ggg", true},
		{"two newer generations", "gg", false},
		{"every kind of evidence adds up", "xgq", true},
		{"stopped run is not counted", "ssss", false},
		{"offline run is not counted", "oooo", false},
		{"evidence older than the window is dropped", "xx" + strings.Repeat(".", 18) + "x", false},
		{"fresh evidence after the window adds up again", "xx" + strings.Repeat(".", 18) + "xxx", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recorder{}
			var mu sync.Mutex
			var original string
			seen := 0
			echoing := map[int64]bool{}
			r := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
				var e model.ContainerLifecycleEvent
				_ = json.NewDecoder(req.Body).Decode(&e)
				rec.add(e)
				mu.Lock()
				defer mu.Unlock()
				if original == "" {
					original = e.DeviceID
				}
				if e.Event != "heartbeat" || e.DeviceID != original {
					reply(w, true)
					return
				}
				if echoing[e.Sequence] {
					// The retry of an 'e' tick.
					replyStale(w, model.ContainerLifecycle{Status: "active", Generation: e.Generation, Sequence: e.Sequence})
					return
				}
				kind := byte('.')
				if seen < len(tc.pattern) {
					kind = tc.pattern[seen]
				}
				seen++
				switch kind {
				case 'x':
					replyStale(w, competingWriter(e))
				case 'q':
					replyStale(w, model.ContainerLifecycle{Status: "active", Generation: e.Generation, Sequence: e.Sequence})
				case 'e':
					echoing[e.Sequence] = true
					w.WriteHeader(http.StatusServiceUnavailable) // written, but the worker never sees the answer
				case 'g':
					replyStale(w, model.ContainerLifecycle{Status: "active", Generation: e.Generation + 1, Sequence: e.Sequence + 1})
				case 's':
					replyStale(w, model.ContainerLifecycle{Status: "stopped", Generation: e.Generation, Sequence: e.Sequence + 1})
				case 'o':
					replyStale(w, model.ContainerLifecycle{Status: "offline", Generation: e.Generation, Sequence: e.Sequence + 1})
				default:
					reply(w, true)
				}
			})
			w := startWorker(t, r)
			waitFor(t, "heartbeats", func() bool { return rec.ticks() >= len(tc.pattern)+4 })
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
						t.Fatalf("identity changed without enough clone evidence: %+v", e)
					}
				}
				if strings.Contains(logText(r), "cloned") {
					t.Fatal("clone logged without enough clone evidence")
				}
			}
		})
	}
}

// A heartbeat that lands but whose response is lost is retried by event(), and
// the backend then answers accepted:false with the sequence the worker itself
// just wrote. However often that happens it is not a clone.
func TestOwnRetryEchoNeverReenrols(t *testing.T) {
	rec := &recorder{}
	var mu sync.Mutex
	landed := map[int64]bool{}
	r := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
		var e model.ContainerLifecycleEvent
		_ = json.NewDecoder(req.Body).Decode(&e)
		rec.add(e)
		if e.Event != "heartbeat" {
			reply(w, true)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !landed[e.Sequence] {
			landed[e.Sequence] = true
			w.WriteHeader(http.StatusServiceUnavailable) // written, but the worker never sees the answer
			return
		}
		replyStale(w, model.ContainerLifecycle{Status: "active", Generation: e.Generation, Sequence: e.Sequence})
	})
	w := startWorker(t, r)
	waitFor(t, "heartbeats", func() bool { return rec.count("heartbeat") >= 30 })
	if err := w.stop(); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(logText(r), "rejected as stale"); n < 10 {
		t.Fatalf("echo path not exercised: %d stale rejections logged", n)
	}
	if rec.count("start") != 1 || strings.Contains(logText(r), "cloned") {
		t.Fatalf("own retry treated as a clone: %d starts\n%s", rec.count("start"), logText(r))
	}
}

// Two workers that copied one state send the same device ID, generation and
// sequence on every tick, in step with each other. The backend records the
// first and answers the second, on its first attempt, with the very sequence it
// sent. At least one of them must notice, they must end up with different
// device IDs, and neither may re-enrol twice.
func TestSamePhaseClonesSeparate(t *testing.T) {
	var mu sync.Mutex
	rows := map[string]*model.ContainerLifecycle{}
	rec := &recorder{}
	a := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
		var e model.ContainerLifecycleEvent
		_ = json.NewDecoder(req.Body).Decode(&e)
		rec.add(e)
		mu.Lock()
		defer mu.Unlock()
		row := rows[e.DeviceID]
		accepted := true
		switch {
		case e.Event == "start":
			// A copy of a running process never sends a second start, so a
			// start for a known device joins its run instead of opening a new one.
			if row == nil {
				row = &model.ContainerLifecycle{Status: "active", Generation: 1}
				rows[e.DeviceID] = row
			}
		case e.Event == "heartbeat" && row != nil && row.Status == "active" && e.Generation == row.Generation && e.Sequence > row.Sequence:
			row.Sequence = e.Sequence
		case e.Event == "heartbeat" && row != nil:
			accepted = false
		default:
			reply(w, true)
			return
		}
		_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{Accepted: &accepted, Lifecycle: *row})
	})
	b := &runtime{dir: t.TempDir(), client: a.client, binary: a.binary}
	for _, name := range []string{"state.json", "config.json"} {
		content, err := os.ReadFile(filepath.Join(a.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(b.dir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	original := a.state.DeviceID
	wa, wb := startWorker(t, a), startWorker(t, b)
	waitFor(t, "a worker to notice the clone", func() bool {
		return strings.Contains(logText(a)+logText(b), "looks cloned")
	})
	// Let both run on under whatever identities they now hold.
	after := rec.ticks() + 20
	waitFor(t, "heartbeats after the clone was noticed", func() bool { return rec.ticks() >= after })
	if err := wa.stop(); err != nil {
		t.Fatal(err)
	}
	if err := wb.stop(); err != nil {
		t.Fatal(err)
	}
	noticed := 0
	for name, r := range map[string]*runtime{"a": a, "b": b} {
		n := strings.Count(logText(r), "looks cloned")
		if n > 1 {
			t.Errorf("worker %s re-enrolled %d times:\n%s", name, n, logText(r))
		}
		noticed += n
	}
	if noticed < 1 {
		t.Fatal("no worker re-enrolled")
	}
	if a.state.DeviceID == b.state.DeviceID {
		t.Fatalf("both workers still use device %s", a.state.DeviceID)
	}
	if a.state.DeviceID == original && b.state.DeviceID == original {
		t.Fatal("neither worker left the shared identity")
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
		if e.Event == "heartbeat" && e.DeviceID == original.Load().(string) {
			replyStale(w, competingWriter(e))
			return
		}
		reply(w, true)
	})
	r.binary = filepath.Join(r.dir, "scan")
	if err := os.WriteFile(r.binary, []byte("#!/bin/sh\nprintf '%s\\n' \"$STEPSEC_DEVICE_ID\" >> \"$DMG_TEST_SCAN_LOG\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	// Scan every 180 ms so a scan runs after the identity changes: 6
	// minutes at 2000 times real speed.
	fastScanClock(r, 2000)
	var cfg config.ConfigFile
	b, err := os.ReadFile(r.configPath())
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.ScanFrequencyHours = "0.1"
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
			if e.Event == "heartbeat" {
				replyStale(w, competingWriter(e))
				return
			}
			reply(w, true)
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

func TestCountStaleWindowAndGeneration(t *testing.T) {
	r := runtime{heartbeatEvery: 30 * time.Second}
	window := staleWindow * r.heartbeatPeriod()
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r.state.Generation = 1
	for i, want := range []int{1, 2, 3} {
		if got := r.countStale(t0.Add(time.Duration(i) * window / 2)); got != want {
			t.Fatalf("evidence %d: count %d, want %d", i, got, want)
		}
	}
	// Evidence exactly one window old still counts; anything older is dropped.
	r = runtime{heartbeatEvery: 30 * time.Second}
	r.state.Generation = 1
	r.countStale(t0)
	if got := r.countStale(t0.Add(window)); got != 2 {
		t.Fatalf("evidence at the window edge: count %d, want 2", got)
	}
	if got := r.countStale(t0.Add(window + time.Second)); got != 2 {
		t.Fatalf("expired evidence kept: count %d, want 2", got)
	}
	// Rare rejections spread far apart never add up, however many there are.
	r = runtime{heartbeatEvery: 30 * time.Second}
	r.state.Generation = 1
	for i := 0; i < 100; i++ {
		if got := r.countStale(t0.Add(time.Duration(i) * 24 * time.Hour)); got != 1 {
			t.Fatalf("day %d: count %d, want 1", i, got)
		}
	}
	// A new generation starts again from zero.
	r = runtime{heartbeatEvery: 30 * time.Second}
	r.state.Generation = 1
	r.countStale(t0)
	r.countStale(t0)
	r.state.Generation = 2
	if got := r.countStale(t0); got != 1 {
		t.Fatalf("count after a new generation: %d, want 1", got)
	}
}

func TestCompetingWriterRule(t *testing.T) {
	active := func(generation, sequence int64) model.ContainerLifecycle {
		return model.ContainerLifecycle{Status: "active", Generation: generation, Sequence: sequence}
	}
	// Every case is judged for a heartbeat that sent generation 4, sequence 10.
	for _, tc := range []struct {
		name         string
		current      model.ContainerLifecycle
		first, retry bool // is it clone evidence on a first attempt, on a retry
	}{
		{"sequence ahead", active(4, 11), true, true},
		{"our own sequence", active(4, 10), true, false},
		{"behind us", active(4, 9), false, false},
		{"newer generation", active(5, 1), true, true},
		{"older generation", active(3, 99), false, false},
		{"newer generation but stopped", model.ContainerLifecycle{Status: "stopped", Generation: 5, Sequence: 1}, false, false},
		{"newer generation but offline", model.ContainerLifecycle{Status: "offline", Generation: 5, Sequence: 1}, false, false},
		{"stopped", model.ContainerLifecycle{Status: "stopped", Generation: 4, Sequence: 11}, false, false},
		{"offline", model.ContainerLifecycle{Status: "offline", Generation: 4, Sequence: 11}, false, false},
		{"no lifecycle in the response", model.ContainerLifecycle{}, false, false},
	} {
		for _, retry := range []bool{false, true} {
			want := tc.first
			if retry {
				want = tc.retry
			}
			rejection := &staleRejection{generation: 4, sequence: 10, retry: retry, current: tc.current}
			if got := rejection.competingWriter(); got != want {
				t.Errorf("%s (retry=%t): competingWriter = %t, want %t", tc.name, retry, got, want)
			}
		}
	}
}
