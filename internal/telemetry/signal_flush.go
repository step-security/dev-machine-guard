package telemetry

import (
	"errors"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// Upload on a signal (spec Behavior 3). In container mode, when the run has
// the partial_uploads capability, a SIGTERM or SIGINT no longer ends the scan
// with nothing uploaded: the scan stops collecting, uploads the sections that
// finished as a partial upload whose partial_reason says why, reports the run
// cancelled as before, and exits 130. Everything has to fit in the flush
// budget, after which the worker kills the scan. Host scans and container
// scans without the capability keep the old behavior: report failed, exit
// 130, upload nothing.

// errSignalFlushed ends a scan whose last upload a signal took. In
// production the process exits before Run returns it.
var errSignalFlushed = errors.New("scan stopped by a signal after uploading the completed sections")

// defaultFlushBudget is the worker's default flush budget; the worker passes
// the value it uses in model.EnvContainerFlushBudget.
const defaultFlushBudget = 5 * time.Second

// flushMargin is kept back from the budget so the scan can report its run
// status and exit before the worker kills it.
const flushMargin = 500 * time.Millisecond

// maxFlushStatusReserve is the most of the flush budget held back for the
// cancellation run-status report; flushStatusReserve scales it down for a
// small budget.
const maxFlushStatusReserve = time.Second

// flushStatusReserve is the end slice of the scan's flush budget total that
// only the cancellation run-status report may use: a quarter of it, at most
// maxFlushStatusReserve.
func flushStatusReserve(total time.Duration) time.Duration {
	return min(maxFlushStatusReserve, total/4)
}

// Seams for tests. notifySignals registers c for the signals the scan
// handles and returns the function that unregisters it; exitProcess ends
// the process.
var (
	notifySignals = func(c chan<- os.Signal) func() {
		signal.Notify(c, os.Interrupt, syscall.SIGTERM)
		return func() { signal.Stop(c) }
	}
	exitProcess = os.Exit
	// afterPhaseHook, when set, runs on the scan goroutine after each
	// tracked phase ends. Tests use it to deliver a signal mid-scan.
	afterPhaseHook func(name string)
)

// signalName is the conventional name of sig, as used in partial_reason and
// the lifecycle stop reason: "SIGTERM", "SIGINT".
func signalName(sig os.Signal) string {
	switch sig {
	case os.Interrupt:
		return "SIGINT"
	case syscall.SIGTERM:
		return "SIGTERM"
	}
	return sig.String()
}

// signalReason is the partial_reason of an upload made because of sig. The
// container worker sends SIGTERM to the scan whatever made it stop and
// writes its own reason to the file named by model.EnvContainerStopReasonFile
// first, so a container stop command or a SIGINT to the worker is reported
// as such. Without a valid file the signal the scan received is the reason.
func signalReason(sig os.Signal) string {
	if path := os.Getenv(model.EnvContainerStopReasonFile); path != "" && containerStartID() != "" {
		if b, err := os.ReadFile(path); err == nil { // #nosec G304 G703 -- path set by the container worker that started this scan; only a fixed set of reasons is accepted
			reason := strings.TrimSpace(string(b))
			if reason == model.StopReasonCommand || (strings.HasPrefix(reason, model.StopReasonSignalPrefix) && len(reason) > len(model.StopReasonSignalPrefix) && len(reason) <= 32) {
				return reason
			}
		}
	}
	return model.StopReasonSignalPrefix + signalName(sig)
}

// flushBudget is how long the scan may spend uploading after a signal: the
// worker's budget less flushMargin. An unparseable or non-positive value
// falls back to the default, as with the checkpoint cadence.
func flushBudget() time.Duration {
	budget := defaultFlushBudget
	if v := strings.TrimSpace(os.Getenv(model.EnvContainerFlushBudget)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			budget = d
		}
	}
	if margin := min(flushMargin, budget/5); budget > margin {
		budget -= margin
	}
	return budget
}
