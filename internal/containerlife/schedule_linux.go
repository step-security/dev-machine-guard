//go:build linux

package containerlife

import (
	"context"
	"math/rand/v2"
	"strconv"
	"time"
)

// Scan schedule of the container worker. Host installs schedule through
// systemd, launchd or Task Scheduler and do not use any of this.
const (
	defaultScanInterval = time.Hour
	// minScanInterval is the shortest interval the worker uses, whatever the
	// configured scan frequency says.
	minScanInterval = 5 * time.Minute
	// A failed scan is retried after firstRetryDelay, doubling on every
	// further failure up to maxRetryDelay, and never later than one interval.
	firstRetryDelay = time.Minute
	maxRetryDelay   = 15 * time.Minute
	// maxScanJitter caps the random delay added to each interval wait, which
	// is otherwise a tenth of the interval.
	maxScanJitter = 5 * time.Minute
	// scanCheckPeriod is how often a wait reads the wall clock. A Go timer
	// does not advance while the container is frozen or the VM is suspended,
	// so the wait cannot rely on one long timer.
	scanCheckPeriod = time.Minute
)

// scanInterval is the interval for the configured scan frequency in hours:
// one hour when it is missing or not a positive number, and never less than
// minScanInterval. clamped reports that the floor applied.
func scanInterval(hours string) (interval time.Duration, clamped bool) {
	interval = defaultScanInterval
	if h, err := strconv.ParseFloat(hours, 64); err == nil && h > 0 {
		interval = time.Duration(h * float64(time.Hour))
	}
	if interval < minScanInterval {
		return minScanInterval, true
	}
	return interval, false
}

// retryDelay is the wait after the failures-th failed scan in a row.
func retryDelay(failures int, interval time.Duration) time.Duration {
	d := firstRetryDelay
	for i := 1; i < failures && d < maxRetryDelay; i++ {
		d *= 2
	}
	return min(d, maxRetryDelay, interval)
}

// jitterBound is the largest random delay added to a wait of interval.
func jitterBound(interval time.Duration) time.Duration {
	return min(interval/10, maxScanJitter)
}

// randomJitter returns a uniform delay in [0, bound].
func randomJitter(bound time.Duration) time.Duration {
	if bound <= 0 {
		return 0
	}
	return time.Duration(rand.Int64N(int64(bound) + 1)) // #nosec G404 -- spreads scan times, not a secret
}

// clock is the wall-clock time without its monotonic reading, so that a
// comparison counts the time the container was frozen or suspended.
func (r *runtime) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now().Round(0)
}

func (r *runtime) scanCheckPeriod() time.Duration {
	if r.scanCheckEvery > 0 {
		return r.scanCheckEvery
	}
	return scanCheckPeriod
}

// scanJitter is the random delay added to an interval wait.
func (r *runtime) scanJitter(interval time.Duration) time.Duration {
	bound := jitterBound(interval)
	if r.jitter != nil {
		return r.jitter(bound)
	}
	return randomJitter(bound)
}

// waitForNextScan blocks until the next scan is due: delay has passed on the
// wall clock since the wait began, or a start was accepted for an identity
// other than the one the last scan ran under (a re-enrolment, see reenroll),
// which has no inventory yet. It reports false when the worker is shutting
// down. It runs only between scans, so a scan under the old identity has
// finished or failed on its own first.
//
// The wall clock is read at least every scanCheckPeriod, so time spent
// suspended counts. If the clock moves backwards, the wait ends no later than
// delay after the jump is noticed.
func (r *runtime) waitForNextScan(ctx context.Context, flush <-chan struct{}, delay time.Duration, lastStartID string) bool {
	last := r.clock()
	due := last.Add(delay)
	timer := time.NewTimer(min(delay, r.scanCheckPeriod()))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-flush:
			return false
		case <-timer.C:
			now := r.clock()
			if now.Before(last) && now.Add(delay).Before(due) {
				due = now.Add(delay)
			}
			last = now
			left := due.Sub(now)
			if left <= 0 {
				return true
			}
			timer.Reset(min(left, r.scanCheckPeriod()))
		case <-r.startAccepted:
			// The worker's own first start leaves a signal behind: ignore it
			// unless the accepted start is a new one.
			if id := r.scanIdentity(); id.started && id.startID != lastStartID {
				return true
			}
		}
	}
}
