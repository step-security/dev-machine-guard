//go:build linux

package containerlife

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// timedRecorder keeps every lifecycle event with the time it arrived.
type timedRecorder struct {
	mu     sync.Mutex
	events []model.ContainerLifecycleEvent
	at     []time.Time
}

func (c *timedRecorder) handler(w http.ResponseWriter, req *http.Request) {
	var e model.ContainerLifecycleEvent
	_ = json.NewDecoder(req.Body).Decode(&e)
	c.mu.Lock()
	c.events = append(c.events, e)
	c.at = append(c.at, time.Now())
	c.mu.Unlock()
	accepted := true
	status := "active"
	if e.Event == "stop" {
		status = "stopped"
	}
	_ = json.NewEncoder(w).Encode(model.ContainerLifecycleResponse{
		Accepted:     &accepted,
		Lifecycle:    model.ContainerLifecycle{Generation: 1, Sequence: e.Sequence, Status: status},
		Capabilities: []string{model.CapabilityPartialUploads},
	})
}

// stops returns the stop events and when each arrived.
func (c *timedRecorder) stops() (events []model.ContainerLifecycleEvent, at []time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, e := range c.events {
		if e.Event == "stop" {
			events = append(events, e)
			at = append(at, c.at[i])
		}
	}
	return events, at
}

// flushScript is a fake scan child. It records the flush budget it was given
// and its pid, then idles. On SIGTERM it records the worker's stop reason and
// exits 130, as a flushing scan does; with ignore set it ignores SIGTERM and
// keeps running until killed. The tests take the pid file as readiness, so it
// is written last, once the trap and the budget file are in place, and renamed
// into place so it is never read half written.
func flushScript(ignore bool) string {
	onTerm := `trap 'cat "$STEPSEC_CONTAINER_STOP_REASON_FILE" > "$DMG_TEST_DIR/reason"; exit 130' TERM`
	if ignore {
		onTerm = `trap 'echo ignored >> "$DMG_TEST_DIR/ignored"' TERM`
	}
	return "#!/bin/sh\n" +
		onTerm + "\n" +
		`printf '%s' "$STEPSEC_CONTAINER_FLUSH_BUDGET" > "$DMG_TEST_DIR/budget"` + "\n" +
		`echo $$ > "$DMG_TEST_DIR/pid.tmp" && mv "$DMG_TEST_DIR/pid.tmp" "$DMG_TEST_DIR/pid"` + "\n" +
		`while :; do sleep 0.05; done` + "\n"
}

func flushRuntime(t *testing.T, script string) (*runtime, *timedRecorder, string) {
	t.Helper()
	rec := &timedRecorder{}
	r := reviewRuntime(t, rec.handler)
	dir := t.TempDir()
	t.Setenv("DMG_TEST_DIR", dir)
	t.Setenv(model.EnvContainerFlushBudget, "400ms")
	r.binary = filepath.Join(r.dir, "scan")
	if err := os.WriteFile(r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return r, rec, dir
}

func waitForFile(t *testing.T, path string) string {
	t.Helper()
	var b []byte
	waitFor(t, filepath.Base(path), func() bool {
		var err error
		b, err = os.ReadFile(path)
		return err == nil && len(b) > 0
	})
	return strings.TrimSpace(string(b))
}

func waitEnded(t *testing.T, w *worker) error {
	t.Helper()
	select {
	case <-w.ended:
		return w.runErr
	case <-time.After(10 * time.Second):
		t.Fatal("worker did not exit")
		return nil
	}
}

// SIGTERM, SIGINT and container stop each signal the running scan, give it
// the flush budget, then send stop with the reason, and the scan learns the
// same reason. The child here exits as soon as it is signalled, so stop goes
// out well inside the budget.
func TestStopFlushesRunningScan(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal syscall.Signal // 0: container stop command
		reason string
	}{
		{"SIGTERM", syscall.SIGTERM, "signal:SIGTERM"},
		{"SIGINT", syscall.SIGINT, "signal:SIGINT"},
		{"container stop", 0, "stop_command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rec, dir := flushRuntime(t, flushScript(false))
			w := startWorker(t, r)
			waitForFile(t, filepath.Join(dir, "pid"))
			sent := time.Now()
			if tc.signal != 0 {
				if err := syscall.Kill(os.Getpid(), tc.signal); err != nil {
					t.Fatal(err)
				}
				if err := waitEnded(t, w); err != nil {
					t.Fatal(err)
				}
			} else if err := w.stop(); err != nil {
				t.Fatal(err)
			}
			stops, at := rec.stops()
			if len(stops) != 1 || stops[0].Reason != tc.reason {
				t.Fatalf("stop events %+v, want one with reason %q", stops, tc.reason)
			}
			if took := at[0].Sub(sent); took > 400*time.Millisecond {
				t.Errorf("stop arrived %s after the signal; the scan exited at once", took)
			}
			if got := waitForFile(t, filepath.Join(dir, "reason")); got != tc.reason {
				t.Errorf("scan child read reason %q, want %q", got, tc.reason)
			}
			if got := waitForFile(t, filepath.Join(dir, "budget")); got != "400ms" {
				t.Errorf("scan child flush budget %q, want 400ms", got)
			}
			if _, err := os.Stat(r.stopReasonPath()); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("stop reason file left behind: %v", err)
			}
			var st runtimeState
			b, _ := os.ReadFile(r.statePath())
			if err := json.Unmarshal(b, &st); err != nil || !st.Stopped {
				t.Errorf("state not stopped: %s", b)
			}
		})
	}
}

// A scan that ignores SIGTERM is killed when the budget runs out, and stop is
// still sent, with its reason, shortly after.
func TestStopKillsScanPastBudget(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal syscall.Signal
		reason string
	}{
		{"SIGTERM", syscall.SIGTERM, "signal:SIGTERM"},
		{"container stop", 0, "stop_command"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, rec, dir := flushRuntime(t, flushScript(true))
			w := startWorker(t, r)
			pid, err := strconv.Atoi(waitForFile(t, filepath.Join(dir, "pid")))
			if err != nil {
				t.Fatal(err)
			}
			sent := time.Now()
			if tc.signal != 0 {
				if err := syscall.Kill(os.Getpid(), tc.signal); err != nil {
					t.Fatal(err)
				}
				if err := waitEnded(t, w); err != nil {
					t.Fatal(err)
				}
			} else if err := w.stop(); err != nil {
				t.Fatal(err)
			}
			stops, at := rec.stops()
			if len(stops) != 1 || stops[0].Reason != tc.reason {
				t.Fatalf("stop events %+v, want one with reason %q", stops, tc.reason)
			}
			took := at[0].Sub(sent)
			if took < 400*time.Millisecond || took > 400*time.Millisecond+flushExitGrace+time.Second {
				t.Errorf("stop arrived %s after the signal, want just past the 400ms budget", took)
			}
			if _, err := os.Stat(filepath.Join(dir, "ignored")); err != nil {
				t.Errorf("the scan never got SIGTERM: %v", err)
			}
			if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
				t.Errorf("scan child %d still exists after the worker exited: %v", pid, err)
			}
		})
	}
}

// With no scan running, a signal sends stop at once.
func TestSignalWithoutScanStopsPromptly(t *testing.T) {
	rec := &timedRecorder{}
	r := reviewRuntime(t, rec.handler)
	dir := t.TempDir()
	r.binary = filepath.Join(dir, "scan")
	if err := os.WriteFile(r.binary, []byte("#!/bin/sh\ntouch \"$0.done\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	w := startWorker(t, r) // the scan exits at once; the next is an hour away
	waitFor(t, "the scan to finish", func() bool {
		_, err := os.Stat(r.binary + ".done")
		return err == nil
	})
	time.Sleep(50 * time.Millisecond) // let the loop reach its wait
	sent := time.Now()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := waitEnded(t, w); err != nil {
		t.Fatal(err)
	}
	stops, at := rec.stops()
	if len(stops) != 1 || stops[0].Reason != "signal:SIGTERM" {
		t.Fatalf("stop events %+v", stops)
	}
	if took := at[0].Sub(sent); took > 200*time.Millisecond {
		t.Errorf("stop took %s with no scan running", took)
	}
}

func TestFlushBudgetFromEnv(t *testing.T) {
	for env, want := range map[string]time.Duration{
		"": 5 * time.Second, "2s": 2 * time.Second, "1m": maxFlushBudget, "0": 5 * time.Second, "nope": 5 * time.Second,
	} {
		t.Setenv(model.EnvContainerFlushBudget, env)
		if got := flushBudget(); got != want {
			t.Errorf("%q: %s, want %s", env, got, want)
		}
	}
}

// The longest shutdown, at the largest flush budget the environment can ask
// for, ends before "container stop" gives up on the worker's answer.
func TestShutdownWorstCaseFitsControlTimeout(t *testing.T) {
	t.Setenv(model.EnvContainerFlushBudget, "1h")
	worst := shutdownWorstCase(flushBudget())
	if limit := controlTimeout - controlReplyMargin; worst > limit {
		t.Fatalf("worst-case shutdown %s exceeds the %s shutdown deadline (control timeout %s)", worst, limit, controlTimeout)
	}
}

// A heartbeat hanging on the backend does not hold up a stop: it is abandoned
// when the stop is requested and the stop event goes out at once.
func TestStopAbandonsInFlightHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		name   string
		signal syscall.Signal // 0: container stop command
	}{
		{"container stop", 0},
		{"SIGTERM", syscall.SIGTERM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &timedRecorder{}
			hanging := make(chan struct{}, 1)
			r := reviewRuntime(t, func(w http.ResponseWriter, req *http.Request) {
				var e model.ContainerLifecycleEvent
				body, _ := io.ReadAll(req.Body)
				_ = json.Unmarshal(body, &e)
				if e.Event == "heartbeat" {
					select {
					case hanging <- struct{}{}:
					default:
					}
					<-req.Context().Done()
					return
				}
				req.Body = io.NopCloser(bytes.NewReader(body))
				rec.handler(w, req)
			})
			w := startWorker(t, r)
			select {
			case <-hanging:
			case <-time.After(5 * time.Second):
				t.Fatal("no heartbeat reached the backend")
			}
			sent := time.Now()
			if tc.signal != 0 {
				if err := syscall.Kill(os.Getpid(), tc.signal); err != nil {
					t.Fatal(err)
				}
				if err := waitEnded(t, w); err != nil {
					t.Fatal(err)
				}
			} else if err := w.stop(); err != nil {
				t.Fatal(err)
			}
			stops, at := rec.stops()
			if len(stops) != 1 {
				t.Fatalf("stop events %+v, want one", stops)
			}
			if took := at[0].Sub(sent); took > time.Second {
				t.Errorf("stop arrived %s after the request; the hanging heartbeat held it up", took)
			}
		})
	}
}

// The stop event is cut off at the shutdown deadline, and the flush wait
// leaves it room, so a backend that never answers cannot hold the worker
// past it.
func TestStopEventEndsAtDeadline(t *testing.T) {
	r := reviewRuntime(t, func(_ http.ResponseWriter, req *http.Request) {
		// Read the body first: the server notices the client going away only then.
		_, _ = io.Copy(io.Discard, req.Body)
		<-req.Context().Done()
	})
	scanDone := make(chan struct{}) // a scan that never exits
	start := time.Now()
	err := r.stop("stop_command", make(chan struct{}), scanDone, maxFlushBudget, start.Add(300*time.Millisecond))
	if err == nil {
		t.Fatal("stop reported success against a backend that never answered")
	}
	if took := time.Since(start); took > 300*time.Millisecond+500*time.Millisecond {
		t.Errorf("stop took %s, past its 300ms deadline", took)
	}
}
