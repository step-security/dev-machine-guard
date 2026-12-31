//go:build linux

package containerlife

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is a wall clock that moves only when the test moves it. reads
// counts calls, so a test can tell that the worker has begun a wait.
type fakeClock struct {
	mu    sync.Mutex
	t     time.Time
	reads int
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *fakeClock) readCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reads
}

// scheduleRig is a worker with a fake wall clock and a fake scan binary. Each
// scan appends "begin|<first-scan flag>" and "end|<exit code>" to the scan
// log, and exits with the code in the code file (0 when there is none). With
// the hold file present the scan waits after "begin" until it is removed.
type scheduleRig struct {
	t                       *testing.T
	r                       *runtime
	w                       *worker
	clk                     *fakeClock
	scanLog, codeFile, hold string
}

// gateSkip is what the code file holds to make the fake scan behave like a
// scan the run gate skips: it prints the gate line and exits 0.
const gateSkip = "skip"

func newScheduleRig(t *testing.T, hours string, jitter func(time.Duration) time.Duration) *scheduleRig {
	t.Helper()
	tmp := t.TempDir()
	g := &scheduleRig{t: t, clk: &fakeClock{t: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)},
		scanLog: filepath.Join(tmp, "scans"), codeFile: filepath.Join(tmp, "code"), hold: filepath.Join(tmp, "hold")}
	t.Setenv("DMG_TEST_SCAN_LOG", g.scanLog)
	t.Setenv("DMG_TEST_SCAN_CODE", g.codeFile)
	t.Setenv("DMG_TEST_SCAN_HOLD", g.hold)
	g.r = reviewRuntime(t, acceptReviewEvent)
	g.r.binary = filepath.Join(g.r.dir, "scan")
	script := "#!/bin/sh\n" +
		"printf 'begin|%s\\n' \"$STEPSEC_CONTAINER_FIRST_SCAN\" >> \"$DMG_TEST_SCAN_LOG\"\n" +
		"while [ -f \"$DMG_TEST_SCAN_HOLD\" ]; do sleep 0.01; done\n" +
		"code=$(cat \"$DMG_TEST_SCAN_CODE\" 2>/dev/null)\n" +
		"if [ \"$code\" = skip ]; then echo 'Run gate: skipping this run (not_due)' >&2; code=0; fi\n" +
		"printf 'end|%s\\n' \"${code:-0}\" >> \"$DMG_TEST_SCAN_LOG\"\n" +
		"exit \"${code:-0}\"\n"
	if err := os.WriteFile(g.r.binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	setScanFrequency(t, g.r, hours)
	g.r.now = g.clk.now
	g.r.scanCheckEvery = 2 * time.Millisecond
	if jitter == nil {
		jitter = func(time.Duration) time.Duration { return 0 }
	}
	g.r.jitter = jitter
	return g
}

// fastScanClock makes the worker's scan clock run factor times faster than
// real time, for tests that need several scans in a row.
func fastScanClock(r *runtime, factor int64) {
	start := time.Now()
	r.now = func() time.Time { return start.Add(time.Since(start) * time.Duration(factor)) }
	r.scanCheckEvery = time.Millisecond
	r.jitter = func(time.Duration) time.Duration { return 0 }
}

func (g *scheduleRig) start() { g.w = startWorker(g.t, g.r) }

// setOutcome sets how the next scans end: an exit code or gateSkip.
func (g *scheduleRig) setOutcome(code string) {
	g.t.Helper()
	if err := os.WriteFile(g.codeFile, []byte(code), 0600); err != nil {
		g.t.Fatal(err)
	}
}

// lines returns the scan log.
func (g *scheduleRig) lines() []string {
	b, _ := os.ReadFile(g.scanLog)
	return strings.Fields(string(b))
}

// begins returns the first-scan flag of each scan started so far.
func (g *scheduleRig) begins() []string {
	var out []string
	for _, l := range g.lines() {
		if flag, ok := strings.CutPrefix(l, "begin|"); ok {
			out = append(out, flag)
		}
	}
	return out
}

// scanEnded waits for scan n (counted from 1) to end and for the worker to
// begin its wait after it, so a clock change lands inside that wait.
func (g *scheduleRig) scanEnded(n int) {
	g.t.Helper()
	waitFor(g.t, "scan to end", func() bool { return strings.Count(strings.Join(g.lines(), "\n"), "end|") >= n })
	reads := g.clk.readCount()
	waitFor(g.t, "the wait after the scan", func() bool { return g.clk.readCount() > reads+1 })
}

// noNewScan checks that no scan begins over many clock checks.
func (g *scheduleRig) noNewScan(want int, why string) {
	g.t.Helper()
	time.Sleep(30 * time.Millisecond)
	if n := len(g.begins()); n != want {
		g.t.Fatalf("%s: %d scans, want %d (log %v)", why, n, want, g.lines())
	}
}

// nextScan moves the clock to one second before the wait should end, checks
// that no scan starts, then moves it the last second and waits for scan n+1
// to run to its end.
func (g *scheduleRig) nextScan(n int, wait time.Duration) {
	g.t.Helper()
	g.clk.advance(wait - time.Second)
	g.noNewScan(n, "one second before "+wait.String())
	g.clk.advance(time.Second)
	g.scanEnded(n + 1)
}

// S1: the next scan starts one interval after the previous one ended, and it
// is not a first scan.
func TestScheduleNextScanOneIntervalAfterEnd(t *testing.T) {
	g := newScheduleRig(t, "1", nil)
	g.start()
	g.scanEnded(1)
	g.nextScan(1, time.Hour)
	g.nextScan(2, time.Hour)
	if err := g.w.stop(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(g.begins(), ","); got != "1,," {
		t.Errorf("first-scan flags = %q, want only the first scan flagged", got)
	}
}

// S4: a failed scan is retried after 1, 2, 4, 8, 15, 15 minutes. A success
// resets the backoff and waits a full interval; so does a gate skip, which is
// not a failure. Retries of a failed first scan stay first scans, and a
// streak of failures logs one line.
func TestScheduleFailedScanBacksOff(t *testing.T) {
	g := newScheduleRig(t, "1", nil)
	g.setOutcome("1")
	g.start()
	g.scanEnded(1)
	n := 1
	for _, d := range []time.Duration{1, 2, 4, 8, 15, 15} {
		g.nextScan(n, d*time.Minute)
		n++
	}
	g.setOutcome("0")
	g.nextScan(n, 15*time.Minute) // succeeds
	n++
	g.setOutcome("1")
	g.nextScan(n, time.Hour) // fails after a success: backoff starts again
	n++
	g.setOutcome(gateSkip)
	g.nextScan(n, time.Minute) // skipped by the gate
	n++
	g.setOutcome("1")
	g.nextScan(n, time.Hour) // a skip waits a full interval
	n++
	g.nextScan(n, time.Minute) // and resets the backoff
	n++
	g.nextScan(n, 2*time.Minute)
	if err := g.w.stop(); err != nil {
		t.Fatal(err)
	}
	flags := g.begins()
	for i, f := range flags {
		if want := i <= 7; (f == "1") != want {
			t.Errorf("scan %d first-scan flag %q, want first=%v (flags %v)", i+1, f, want, flags)
		}
	}
	if c := strings.Count(logText(g.r), "container scan failed"); c != 3 {
		t.Errorf("%d failure lines, want one per streak (3):\n%s", c, logText(g.r))
	}
}

// The retry delay never exceeds the scan interval.
func TestScheduleRetryCappedAtInterval(t *testing.T) {
	g := newScheduleRig(t, "0.1", nil) // 6 minutes
	g.setOutcome("1")
	g.start()
	g.scanEnded(1)
	for n, d := range []time.Duration{1, 2, 4, 6, 6} {
		g.nextScan(n+1, d*time.Minute)
	}
	if got := retryDelay(100, time.Hour); got != maxRetryDelay {
		t.Errorf("retryDelay(100, 1h) = %s, want %s", got, maxRetryDelay)
	}
}

// S5: a wall clock that jumps past the due time during the wait (a suspend)
// starts the scan at the next check. A backward jump does not stall the loop:
// the scan starts at most one interval after the jump.
func TestScheduleCountsSuspendedTime(t *testing.T) {
	g := newScheduleRig(t, "1", nil)
	g.start()
	g.scanEnded(1)
	g.clk.advance(3 * time.Hour)
	g.scanEnded(2)
	g.clk.advance(-10 * time.Hour)
	g.noNewScan(2, "after a backward jump")
	g.nextScan(2, time.Hour)
}

// A backward jump mid-wait leaves no more than one interval from the jump.
func TestScheduleBackwardJumpMidWait(t *testing.T) {
	g := newScheduleRig(t, "1", nil)
	g.start()
	g.scanEnded(1)
	g.clk.advance(50 * time.Minute)
	g.noNewScan(1, "50 minutes into the wait")
	g.clk.advance(-24 * time.Hour)
	g.noNewScan(1, "after a backward jump")
	g.nextScan(1, time.Hour)
}

// S7: a scan that outlasts the interval is followed by one scan a full
// interval after it ended, never by a second one beside it.
func TestScheduleLongScanDoesNotOverlap(t *testing.T) {
	g := newScheduleRig(t, "1", nil)
	if err := os.WriteFile(g.hold, nil, 0600); err != nil {
		t.Fatal(err)
	}
	g.start()
	waitFor(t, "the first scan to begin", func() bool { return len(g.begins()) == 1 })
	g.clk.advance(3 * time.Hour)
	g.noNewScan(1, "while the first scan runs")
	if err := os.Remove(g.hold); err != nil {
		t.Fatal(err)
	}
	g.scanEnded(1)
	g.noNewScan(1, "right after the long scan")
	g.nextScan(1, time.Hour)
	if err := g.w.stop(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(g.lines(), " "); got != "begin|1 end|0 begin| end|0" {
		t.Errorf("scan log = %q, want two scans one after the other", got)
	}
}

// A scan frequency below five minutes is raised to five, logged once.
func TestScheduleIntervalFloor(t *testing.T) {
	g := newScheduleRig(t, "0.02", nil)
	g.start()
	g.scanEnded(1)
	g.nextScan(1, minScanInterval)
	g.nextScan(2, minScanInterval)
	if c := strings.Count(logText(g.r), "below the 5m0s minimum"); c != 1 {
		t.Errorf("%d floor lines, want 1:\n%s", c, logText(g.r))
	}
	for hours, want := range map[string]time.Duration{"": time.Hour, "x": time.Hour, "-1": time.Hour, "0.02": minScanInterval, "0.1": 6 * time.Minute, "4": 4 * time.Hour} {
		if got, _ := scanInterval(hours); got != want {
			t.Errorf("scanInterval(%q) = %s, want %s", hours, got, want)
		}
	}
}

// The jitter is added to the interval wait, within a tenth of the interval
// and at most five minutes; the retry wait has none.
func TestScheduleJitter(t *testing.T) {
	var bounds []time.Duration
	var mu sync.Mutex
	g := newScheduleRig(t, "1", func(bound time.Duration) time.Duration {
		mu.Lock()
		defer mu.Unlock()
		bounds = append(bounds, bound)
		return bound
	})
	g.start()
	g.scanEnded(1)
	g.nextScan(1, time.Hour+maxScanJitter)
	g.setOutcome("1")
	g.nextScan(2, time.Hour+maxScanJitter)
	g.nextScan(3, time.Minute)
	if err := g.w.stop(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bounds) != 2 || bounds[0] != maxScanJitter {
		t.Errorf("jitter bounds = %v, want two of %s", bounds, maxScanJitter)
	}
	for interval, want := range map[time.Duration]time.Duration{5 * time.Minute: 30 * time.Second, time.Hour: 5 * time.Minute, 24 * time.Hour: 5 * time.Minute} {
		if got := jitterBound(interval); got != want {
			t.Errorf("jitterBound(%s) = %s, want %s", interval, got, want)
		}
		for range 1000 {
			if j := randomJitter(want); j < 0 || j > want {
				t.Fatalf("randomJitter(%s) = %s", want, j)
			}
		}
	}
}

// Stop during an interval wait and during a retry wait ends promptly.
func TestScheduleStopDuringWaits(t *testing.T) {
	for _, outcome := range []string{"0", "1"} {
		t.Run("exit "+outcome, func(t *testing.T) {
			g := newScheduleRig(t, "1", nil)
			g.r.scanCheckEvery = time.Hour // nothing but the stop can end the wait
			g.setOutcome(outcome)
			g.start()
			waitFor(t, "the first scan to end", func() bool { return len(g.lines()) == 2 })
			time.Sleep(20 * time.Millisecond)
			began := time.Now()
			if err := g.w.stop(); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(began); took > 2*time.Second {
				t.Errorf("stop took %s", took)
			}
		})
	}
}
