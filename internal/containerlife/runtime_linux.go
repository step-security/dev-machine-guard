//go:build linux

// Package containerlife owns the Linux container runtime and its local process/state boundary.
package containerlife

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"golang.org/x/sys/unix"
)

type runtimeState struct {
	DeviceID   string `json:"device_id"`
	StartID    string `json:"start_id"`
	Generation int64  `json:"generation"`
	Sequence   int64  `json:"sequence"`
	Stopped    bool   `json:"stopped"`
}

type runtime struct {
	dir, binary string
	state       runtimeState
	cfg         config.ConfigFile
	client      *http.Client
	metadata    *model.ContainerMetadata
	// dropEnvironment is set once the backend has refused a start because of
	// its environment label: later starts in this process leave the label out.
	// Not persisted, so the next worker start tries the label again. Only the
	// worker goroutine touches it.
	dropEnvironment bool
	logMu           sync.Mutex
	// idMu guards the scan identity (state.DeviceID, state.StartID,
	// partialUploads and runStarted) between the worker loop, the only writer, and the scan
	// goroutine. The loop reads them without the lock.
	idMu sync.RWMutex
	// partialUploads records whether the accepted start of the current run
	// returned model.CapabilityPartialUploads. Not persisted: every worker
	// start asks the backend again, and a re-enrolment clears it until its own
	// start is accepted.
	partialUploads bool
	// runStarted records that the backend accepted the current run's start.
	// No scan is launched before it, so a scan always knows the capability.
	runStarted bool
	// startAccepted wakes the scan loop when a start is accepted, so a scan under
	// a re-enrolled identity does not wait for the next scan interval. One slot,
	// sent without blocking; made by run before the first start.
	startAccepted chan struct{}
	// Worker loop bookkeeping. Only the loop goroutine touches these.
	heartbeatEvery  time.Duration // zero means 30s
	saveFailed      bool
	staleGeneration int64
	staleAt         []time.Time // clone evidence inside the window, oldest first
	// Scan schedule hooks for tests; zero values mean the wall clock, a check
	// every scanCheckPeriod and a random jitter. See schedule_linux.go.
	now            func() time.Time
	scanCheckEvery time.Duration
	jitter         func(bound time.Duration) time.Duration
}

const (
	// staleLimit is how many rejections that show a competing writer mark the
	// identity as cloned, when they fall inside staleWindow heartbeat intervals.
	staleLimit  = 3
	staleWindow = 10
)

// staleRejection is a heartbeat or stop that the backend refused, with what it
// held at the time. The backend answers accepted:false with its current row,
// so the rejection says who moved the lifecycle past us.
type staleRejection struct {
	generation, sequence int64 // what this worker sent
	retry                bool  // answered a retry of the same request, not its first attempt
	current              model.ContainerLifecycle
}

func (e *staleRejection) Error() string {
	return fmt.Sprintf("lifecycle event rejected as stale (sent generation %d sequence %d, backend holds generation %d sequence %d status %q)", e.generation, e.sequence, e.current.Generation, e.current.Sequence, e.current.Status)
}

// competingWriter reports whether the rejection is evidence of a second live
// worker. The backend must hold an active run that has moved past us:
//   - a newer generation: a newcomer sharing our device ID started, and our own
//     retries cannot produce that;
//   - the same generation with a sequence beyond the one we sent;
//   - the same generation with the very sequence we sent, but only on the first
//     attempt. A retry whose first attempt landed with its response lost is
//     answered with our own sequence, so equality proves nothing there. Every
//     tick sends a new sequence, so on a first attempt it cannot be our echo.
//
// A stopped or offline run is not counted.
func (e *staleRejection) competingWriter() bool {
	if e.current.Status != "active" {
		return false
	}
	switch {
	case e.current.Generation > e.generation:
		return true
	case e.current.Generation == e.generation && e.retry:
		return e.current.Sequence > e.sequence
	case e.current.Generation == e.generation:
		return e.current.Sequence >= e.sequence
	}
	return false
}

func Run(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: container setup|start|stop|scripts --output DIR")
	}
	fs := flag.NewFlagSet("container", flag.ContinueOnError)
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := fs.String("state-dir", filepath.Join(home, ".stepsecurity", "container"), "private per-container state directory")
	output := fs.String("output", "", "script output directory")
	workspace := fs.String("workspace-name", "", "workspace label (setup only)")
	repository := fs.String("repository-url", "", "HTTPS repository URL (setup only)")
	environment := fs.String("environment", "", "docker, devcontainer, codespaces or microvm (setup only)")
	if err = fs.Parse(args[1:]); err != nil {
		return err
	}
	provided := map[string]string{}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace-name":
			provided[f.Name] = *workspace
		case "repository-url":
			provided[f.Name] = *repository
		case "environment":
			provided[f.Name] = *environment
		}
	})
	if len(provided) > 0 && args[0] != "setup" {
		return fmt.Errorf("metadata flags are only supported by container setup")
	}
	if err := validateMetadata(model.ContainerMetadata{WorkspaceName: *workspace, RepositoryURL: *repository, Environment: *environment}); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments")
	}
	if args[0] == "scripts" {
		return WriteScripts(*output)
	}
	if args[0] != "setup" && args[0] != "start" && args[0] != "stop" && args[0] != "run" {
		return fmt.Errorf("unknown container command %q", args[0])
	}
	abs, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	binary, err := os.Executable()
	if err != nil {
		return err
	}
	r := runtime{dir: abs, binary: binary, client: &http.Client{Timeout: lifecycleRequestTimeout}}
	if args[0] == "stop" {
		return r.control("stop", controlTimeout)
	}
	if args[0] == "run" {
		return r.run()
	}
	if err = r.setup(); err != nil {
		return err
	}
	if args[0] == "setup" {
		return r.configureMetadata(provided)
	}
	if err = r.control("ping", time.Second); err == nil {
		return nil
	}
	if err = executor.NewReal().StartDetached(binary, "container", "run", "--state-dir", abs); err != nil {
		return err
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); {
		if r.control("ping", time.Second) == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("container agent did not become ready; check %s", filepath.Join(r.dir, "runtime.log"))
}

func (r *runtime) statePath() string  { return filepath.Join(r.dir, "state.json") }
func (r *runtime) configPath() string { return filepath.Join(r.dir, "config.json") }
func (r *runtime) socketPath() string { return filepath.Join(r.dir, "control.sock") }
func (r *runtime) save() error {
	b, err := json.Marshal(r.state)
	if err != nil {
		return err
	}
	tmp := r.statePath() + ".tmp"
	if err = os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, r.statePath())
}
func (r *runtime) load() error {
	b, err := os.ReadFile(r.statePath())
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, &r.state); err != nil {
		return err
	}
	b, err = os.ReadFile(r.configPath())
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &r.cfg); err != nil {
		return err
	}
	credentials := config.EffectiveCredentials(r.cfg)
	r.cfg.CustomerID, r.cfg.APIEndpoint, r.cfg.APIKey = credentials.CustomerID, credentials.APIEndpoint, credentials.APIKey
	return nil
}
func (r *runtime) acquire(name string) (*os.File, error) {
	root, err := os.OpenRoot(r.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	fd := f.Fd()
	if fd > uintptr(1<<(strconv.IntSize-1)-1) {
		_ = f.Close()
		return nil, fmt.Errorf("file descriptor exceeds platform integer range")
	}
	if err = unix.Flock(int(fd), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}
func (r *runtime) setup() error {
	if err := os.MkdirAll(r.dir, 0700); err != nil {
		return err
	}
	f, err := r.acquire("setup.lock")
	if err != nil {
		return fmt.Errorf("container setup busy: %w", err)
	}
	defer f.Close()
	if err = r.load(); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	var cfg config.ConfigFile
	b, err := os.ReadFile(config.ConfigFilePath())
	if err == nil {
		if err = json.Unmarshal(b, &cfg); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for key, dst := range map[string]*string{"DMG_CUSTOMER_ID": &cfg.CustomerID, "DMG_API_ENDPOINT": &cfg.APIEndpoint, "DMG_API_KEY": &cfg.APIKey} {
		if v := os.Getenv(key); v != "" {
			*dst = v
		}
	}
	credentials := config.EffectiveCredentials(cfg)
	cfg.CustomerID, cfg.APIEndpoint, cfg.APIKey = credentials.CustomerID, credentials.APIEndpoint, credentials.APIKey
	if cfg.CustomerID == "" || cfg.APIEndpoint == "" || cfg.APIKey == "" {
		return fmt.Errorf("configure DMG or provide DMG_CUSTOMER_ID, DMG_API_ENDPOINT and DMG_API_KEY")
	}
	if r.state.DeviceID == "" {
		r.state.DeviceID = newDeviceID()
	}
	cfg.DeviceID = r.state.DeviceID
	cfg.InstallDir = r.dir
	r.cfg = cfg
	b, err = json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err = os.WriteFile(r.configPath(), b, 0600); err != nil {
		return err
	}
	return r.save()
}
func (r *runtime) control(command string, timeout time.Duration) error {
	c, err := net.DialTimeout("unix", r.socketPath(), time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	if err = c.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err = fmt.Fprintln(c, command); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(c, 4096))
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(b)) != "ok" {
		return fmt.Errorf("container agent: %s", strings.TrimSpace(string(b)))
	}
	return nil
}
func (r *runtime) event(kind string) error { return r.eventContext(context.Background(), kind) }

// eventContext posts one lifecycle event that ctx can abandon, with its retries.
func (r *runtime) eventContext(ctx context.Context, kind string) error {
	return r.send(ctx, kind, "")
}

// lifecycleStatusError is a lifecycle API answer with an error status.
type lifecycleStatusError struct{ status int }

func (e *lifecycleStatusError) Error() string {
	return fmt.Sprintf("lifecycle API returned HTTP %d", e.status)
}

// startMetadata is the metadata a start carries. After the backend has refused
// the environment label it is sent without it; nothing is sent when no other
// field is left.
func (r *runtime) startMetadata() *model.ContainerMetadata {
	if r.metadata == nil || !r.dropEnvironment {
		return r.metadata
	}
	m := *r.metadata
	m.Environment = ""
	if m == (model.ContainerMetadata{}) {
		return nil
	}
	return &m
}

// send posts one lifecycle event. reason is sent only on a stop. A done ctx
// ends the request in flight and any retry still to come.
//
// The environment label is only a display label and must not keep a device
// from reporting. A start that carried it and got HTTP 400 is sent once more
// without it, so a backend that does not know the value still takes the start.
// The answer's text is not a contract, so the decision is the status and the
// label alone. If the second start is refused too, the label was not the cause
// and the failure is reported as for any other start.
func (r *runtime) send(ctx context.Context, kind, reason string) error {
	labelled := false
	if kind == "start" {
		m := r.startMetadata()
		labelled = m != nil && m.Environment != ""
	}
	err := r.post(ctx, kind, reason)
	var status *lifecycleStatusError
	if !labelled || !errors.As(err, &status) || status.status != http.StatusBadRequest {
		return err
	}
	environment := r.metadata.Environment
	r.dropEnvironment = true
	err = r.post(ctx, kind, reason)
	if err != nil && r.state.Generation < 1 {
		r.dropEnvironment = false
		return err
	}
	// Accepted: any error left is the state save.
	r.logError("container start: the backend did not accept the environment label %q (HTTP 400), continuing without it", environment)
	return err
}

// post sends one lifecycle event with its retries.
func (r *runtime) post(ctx context.Context, kind, reason string) error {
	req := model.ContainerLifecycleEvent{DeviceID: r.state.DeviceID, Event: kind, Generation: r.state.Generation, Sequence: r.state.Sequence}
	if kind == "stop" {
		req.Reason = reason
	}
	if kind == "start" {
		req.StartID = r.state.StartID
		req.Metadata = r.startMetadata()
		req.Hostname, _ = os.Hostname()
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	url := strings.TrimRight(r.cfg.APIEndpoint, "/") + "/v1/" + r.cfg.CustomerID + "/developer-mdm-agent/container-lifecycle"
	for attempt := 0; attempt < lifecycleAttempts; attempt++ {
		if attempt > 0 && ctx.Err() != nil {
			return errors.Join(err, ctx.Err())
		}
		request, e := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
		if e != nil {
			return e
		}
		request.Header.Set("Authorization", "Bearer "+r.cfg.APIKey)
		request.Header.Set("Content-Type", "application/json")
		response, e := r.client.Do(request)
		if e != nil {
			err = e
			continue
		}
		var result model.ContainerLifecycleResponse
		e = json.NewDecoder(io.LimitReader(response.Body, 65536)).Decode(&result)
		_ = response.Body.Close()
		if response.StatusCode >= 400 {
			err = &lifecycleStatusError{status: response.StatusCode}
			if response.StatusCode < 500 {
				return err
			}
			continue
		}
		if e != nil {
			return e
		}
		if kind == "start" {
			if result.Lifecycle.Generation < 1 {
				return fmt.Errorf("invalid lifecycle generation")
			}
			r.state.Generation = result.Lifecycle.Generation
			r.idMu.Lock()
			r.partialUploads = slices.Contains(result.Capabilities, model.CapabilityPartialUploads)
			r.runStarted = true
			r.idMu.Unlock()
			select {
			case r.startAccepted <- struct{}{}:
			default:
			}
			return r.save()
		}
		if kind == "stop" && result.Lifecycle.Status == "stopped" && result.Lifecycle.Generation == r.state.Generation && result.Lifecycle.Sequence == r.state.Sequence {
			return nil
		}
		if kind == "stop" && result.Accepted == nil {
			return fmt.Errorf("lifecycle stop was not acknowledged")
		}
		if result.Accepted != nil && !*result.Accepted {
			return &staleRejection{generation: req.Generation, sequence: req.Sequence, retry: attempt > 0, current: result.Lifecycle}
		}
		return nil
	}
	return err
}

// scanIdentity is what one scan child is launched under. It is read in one
// piece so that a re-enrolment in between cannot pair a new device ID with
// the old start ID or capability.
type scanIdentity struct {
	deviceID, startID string
	partialUploads    bool
	started           bool
}

// scanIdentity is safe to call from the scan goroutine while the worker loop may re-enrol.
func (r *runtime) scanIdentity() scanIdentity {
	r.idMu.RLock()
	defer r.idMu.RUnlock()
	return scanIdentity{deviceID: r.state.DeviceID, startID: r.state.StartID, partialUploads: r.partialUploads, started: r.runStarted}
}

// scanEnv is the environment the scan child runs with: the pinned device
// identity, the run's start_id, the partial-upload flag and the first-scan
// flag. Each flag is set to "" when off so that a value inherited from the
// container's own environment cannot turn it on.
func scanEnv(id scanIdentity, firstScan bool) map[string]string {
	partial := ""
	if id.partialUploads {
		partial = "1"
	}
	first := ""
	if firstScan {
		first = "1"
	}
	return map[string]string{
		"STEPSEC_DEVICE_ID":              id.deviceID,
		model.EnvContainerStartID:        id.startID,
		model.EnvContainerPartialUploads: partial,
		model.EnvContainerFirstScan:      first,
	}
}

// Shutdown timing. "container stop" waits controlTimeout for the worker's
// answer, and the worker holds the control connection open as long. The whole
// shutdown runs against one deadline, controlReplyMargin before that, so the
// answer is written before either side gives up: an in-flight heartbeat or
// start is abandoned as soon as a stop is requested, the flush wait leaves
// stopReportReserve for the stop event, and the stop event ends at the deadline.
const (
	controlTimeout          = 35 * time.Second
	controlReplyMargin      = 2 * time.Second
	lifecycleRequestTimeout = 5 * time.Second
	lifecycleAttempts       = 3
	// stopReportReserve is the longest the stop event takes with its retries.
	stopReportReserve = lifecycleAttempts * lifecycleRequestTimeout
)

// shutdownWorstCase is the longest a stop takes once the worker loop has it:
// the flush wait, then the stop event with every retry timing out.
func shutdownWorstCase(budget time.Duration) time.Duration {
	return budget + flushExitGrace + stopReportReserve
}

// Flush budget (spec Behavior 3): how long a scan child gets to upload what
// it collected after the worker is told to stop. Overridden like the
// checkpoint cadence, from the environment, and passed on to the child.
const (
	defaultFlushBudget = 5 * time.Second
	// maxFlushBudget keeps "container stop" inside controlTimeout:
	// shutdownWorstCase(maxFlushBudget) is 30.5s, inside the 33s deadline.
	maxFlushBudget = 15 * time.Second
	// flushExitGrace is how long past the budget the worker waits for the
	// killed child before it sends stop anyway.
	flushExitGrace = 500 * time.Millisecond
)

// flushBudget resolves the flush budget from the environment. An
// unparseable or non-positive value is ignored, as with the cadence.
func flushBudget() time.Duration {
	budget := defaultFlushBudget
	if v := strings.TrimSpace(os.Getenv(model.EnvContainerFlushBudget)); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			budget = d
		}
	}
	return min(budget, maxFlushBudget)
}

func (r *runtime) stopReasonPath() string { return filepath.Join(r.dir, "stop-reason") }

// signalReason is the stop reason for a signal: "signal:SIGTERM".
func signalReason(sig os.Signal) string {
	name := sig.String()
	if s, ok := sig.(unix.Signal); ok {
		name = unix.SignalName(s)
	}
	return model.StopReasonSignalPrefix + name
}
func (r *runtime) run() (runErr error) {
	f, err := r.acquire("runtime.lock")
	if err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil
		}
		r.logError("container runtime failed: %v", err)
		return err
	}
	defer f.Close()
	defer func() {
		if runErr != nil {
			r.logError("container runtime failed: %v", runErr)
		}
	}()
	if err = r.load(); err != nil {
		return err
	}
	if r.metadata, err = readMetadata(r.dir); err != nil {
		return err
	}
	r.startAccepted = make(chan struct{}, 1)
	if r.state.StartID == "" || r.state.Stopped || r.state.Generation > 0 {
		r.newRun()
		if err = r.save(); err != nil {
			return err
		}
	}
	if err = r.event("start"); err != nil {
		return err
	}
	// From here a SIGTERM or SIGINT flushes the scan and sends stop. Taken
	// before the control socket exists, so a worker that answers ping
	// handles signals.
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, unix.SIGTERM, unix.SIGINT)
	defer signal.Stop(signals)
	// stopRequested is done once a stop command or a signal arrives. A
	// heartbeat or start in flight on the loop is abandoned then, so the loop
	// reaches the stop without waiting out that request's retries.
	stopRequested, requestStop := context.WithCancel(context.Background())
	defer requestStop()
	signalWake := make(chan os.Signal, 1)
	signal.Notify(signalWake, unix.SIGTERM, unix.SIGINT)
	defer signal.Stop(signalWake)
	go func() {
		select {
		case <-signalWake:
			requestStop()
		case <-stopRequested.Done():
		}
	}()
	budget := flushBudget()
	_ = os.Remove(r.stopReasonPath())
	// Only the lock owner may replace a stale socket from a previous process.
	if err = os.Remove(r.socketPath()); err != nil && !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", r.socketPath())
	if err != nil {
		return err
	}
	// stopCommand is a "container stop" connection and the deadline its
	// shutdown has to finish by.
	type stopCommand struct {
		conn     net.Conn
		deadline time.Time
	}
	stop := make(chan stopCommand)
	listenerClosing := make(chan struct{})
	listenerDone := make(chan struct{})
	var connectionMu sync.Mutex
	var activeConnection net.Conn
	closing := false
	defer func() {
		close(listenerClosing)
		_ = listener.Close()
		connectionMu.Lock()
		closing = true
		if activeConnection != nil {
			_ = activeConnection.Close()
		}
		connectionMu.Unlock()
		<-listenerDone
	}()
	go func() {
		defer close(listenerDone)
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			// Listener.Close does not interrupt reads on an accepted connection.
			// Serialize registration with shutdown so no connection escapes cleanup.
			connectionMu.Lock()
			if closing {
				connectionMu.Unlock()
				_ = c.Close()
				return
			}
			activeConnection = c
			connectionMu.Unlock()
			deadline := time.Now().Add(controlTimeout)
			_ = c.SetDeadline(deadline)
			var cmd string
			_, e = fmt.Fscanln(c, &cmd)
			if e != nil {
				_ = c.Close()
				continue
			}
			if cmd == "stop" {
				requestStop()
				timer := time.NewTimer(time.Until(deadline))
				select {
				case stop <- stopCommand{conn: c, deadline: deadline.Add(-controlReplyMargin)}:
				case <-timer.C:
					_ = c.Close()
				case <-listenerClosing:
					_ = c.Close()
				}
				timer.Stop()
			} else {
				_, _ = fmt.Fprintln(c, "ok")
				_ = c.Close()
			}
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// flush is closed when the worker is told to stop: the running scan gets
	// SIGTERM and the flush budget to upload what it has, and no new scan
	// starts.
	flush := make(chan struct{})
	scanDone := make(chan struct{})
	go func() {
		defer close(scanDone)
		interval, clamped := scanInterval(r.cfg.ScanFrequencyHours)
		if clamped {
			r.logError("container scan frequency %q is below the %s minimum: scanning every %s", r.cfg.ScanFrequencyHours, minScanInterval, interval)
		}
		// Only the first scan of a run may send checkpoints; later scans of a
		// long-lived run upload once. A re-enrolment starts a new run under a
		// new device with no inventory, so its first scan is a first scan too.
		// A failed first scan uploaded nothing final, so its retry is still a
		// first scan: doneStartID is the run whose first scan has completed.
		lastStartID, doneStartID := "", ""
		failures := 0
		for {
			id := r.scanIdentity()
			if !id.started {
				// A re-enrolment whose start has not been accepted yet: wait
				// for it, so the first scan of the new run has its capability.
				select {
				case <-ctx.Done():
					return
				case <-flush:
					return
				case <-time.After(time.Second):
				}
				continue
			}
			firstScan := id.startID != doneStartID
			lastStartID = id.startID
			select {
			case <-flush:
				return
			default:
			}
			env := scanEnv(id, firstScan)
			env[model.EnvContainerFlushBudget] = budget.String()
			env[model.EnvContainerStopReasonFile] = r.stopReasonPath()
			_, stderr, code, e := executor.NewReal().RunWithTimeoutEnvGraceful(ctx, 30*time.Minute, env, flush, budget, r.binary, "send-telemetry", "--config", r.configPath())
			select {
			case <-flush:
				// Stopped by the worker: exit 130 after its upload is expected.
				return
			default:
			}
			// A scan the run gate skips exits 0, like a scan that uploads: both
			// wait a full interval. Any other exit is a failure and is retried
			// sooner, with one log line per streak of failures.
			var delay time.Duration
			if (e != nil || code != 0) && ctx.Err() == nil {
				failures++
				delay = retryDelay(failures, interval)
				if failures == 1 {
					r.logError("container scan failed (exit code %d): %v %s; retrying in %s, backing off to at most %s until a scan succeeds", code, e, stderr, delay, retryDelay(math.MaxInt, interval))
				}
			} else {
				failures = 0
				doneStartID = id.startID
				delay = interval + r.scanJitter(interval)
			}
			if !r.waitForNextScan(ctx, flush, delay, lastStartID) {
				return
			}
		}
	}()
	defer func() { cancel(); <-scanDone }()
	ticker := time.NewTicker(r.heartbeatPeriod())
	defer ticker.Stop()
	for {
		select {
		case cmd := <-stop:
			c := cmd.conn
			err = r.stop(model.StopReasonCommand, flush, scanDone, budget, cmd.deadline)
			if err != nil {
				_, _ = fmt.Fprintln(c, err)
			} else {
				_, _ = fmt.Fprintln(c, "ok")
			}
			_ = c.Close()
			return err
		case sig := <-signals:
			reason := signalReason(sig)
			r.logError("container worker stopping: %s", reason)
			return r.stop(reason, flush, scanDone, budget, time.Now().Add(controlTimeout-controlReplyMargin))
		case <-ticker.C:
			if r.state.Generation == 0 {
				// A re-enrolment whose start did not land: retry it before any heartbeat.
				r.sendStart(stopRequested)
				continue
			}
			r.state.Sequence++
			r.saveRunning()
			if err = r.eventContext(stopRequested, "heartbeat"); err != nil {
				if stopRequested.Err() != nil {
					// Abandoned for a stop; the stop event follows.
					continue
				}
				r.logError("container heartbeat: %v", err)
				var stale *staleRejection
				if errors.As(err, &stale) && stale.competingWriter() && r.countStale(time.Now()) >= staleLimit {
					r.reenroll(stopRequested)
				}
			}
		}
	}
}

// stop ends the run: the running scan, if any, gets SIGTERM and up to the
// flush budget to upload what it collected (the executor kills it after
// that), then the lifecycle stop goes out with reason. The reason is written
// for the scan child first, so its partial upload carries the same one.
//
// All of it ends by deadline: the flush wait leaves stopReportReserve for the
// stop event, and the stop event is cut off at the deadline.
func (r *runtime) stop(reason string, flush chan struct{}, scanDone <-chan struct{}, budget time.Duration, deadline time.Time) error {
	if err := os.WriteFile(r.stopReasonPath(), []byte(reason+"\n"), 0600); err != nil {
		r.logError("container stop: could not record the stop reason for the scan: %v", err)
	}
	close(flush)
	wait := min(budget+flushExitGrace, max(time.Until(deadline)-stopReportReserve, 0))
	timer := time.NewTimer(wait)
	select {
	case <-scanDone:
	case <-timer.C:
		r.logError("container stop: the scan did not exit within the %s flush budget; sending stop without it", budget)
	}
	timer.Stop()
	_ = os.Remove(r.stopReasonPath())
	r.state.Sequence++
	r.state.Stopped = true
	r.saveRunning()
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	return r.send(ctx, "stop", reason)
}

func newDeviceID() string { return "container-" + uuid.NewString() }

// newRun gives the worker a fresh start ID and an unstarted lifecycle.
func (r *runtime) newRun() {
	r.idMu.Lock()
	defer r.idMu.Unlock()
	r.newRunLocked()
}

// newRunLocked is newRun for a caller that holds idMu. The new run has no
// capability until its own start is accepted.
func (r *runtime) newRunLocked() {
	r.partialUploads = false
	r.runStarted = false
	r.state.StartID = uuid.NewString()
	r.state.Generation = 0
	r.state.Sequence = 0
	r.state.Stopped = false
}

func (r *runtime) heartbeatPeriod() time.Duration {
	if r.heartbeatEvery > 0 {
		return r.heartbeatEvery
	}
	return 30 * time.Second
}

// saveRunning saves state from the running loop. A full or read-only state
// directory must not end the worker: it carries on from memory and logs once
// per failure streak.
func (r *runtime) saveRunning() { r.saveResult(r.save()) }

func (r *runtime) saveResult(err error) {
	if err != nil && !r.saveFailed {
		r.logError("container state save failed, continuing from memory: %v", err)
	}
	r.saveFailed = err != nil
}

// sendStart sends a start from the running loop. Unlike the first start it
// never ends the worker: Generation stays 0 until the backend acknowledges,
// and the loop retries on its next tick.
func (r *runtime) sendStart(ctx context.Context) {
	err := r.eventContext(ctx, "start")
	if err != nil && r.state.Generation == 0 {
		if ctx.Err() == nil {
			r.logError("container start: %v", err)
		}
		return
	}
	// Acknowledged: event has already stored the generation, so any error is that save.
	r.saveResult(err)
}

// countStale records one piece of clone evidence in the current generation and
// returns how many fall inside the window. Older evidence is dropped, so rare
// rejections spread over days never add up.
func (r *runtime) countStale(at time.Time) int {
	if r.staleGeneration != r.state.Generation {
		r.staleGeneration, r.staleAt = r.state.Generation, nil
	}
	kept := r.staleAt[:0]
	for _, t := range r.staleAt {
		if at.Sub(t) <= staleWindow*r.heartbeatPeriod() {
			kept = append(kept, t)
		}
	}
	r.staleAt = append(kept, at)
	return len(r.staleAt)
}

// reenroll replaces the identity of a worker whose state was cloned: another
// live worker holds the same device ID and start ID, so the backend keeps
// rejecting this one as stale. A scan already running keeps the old identity
// and finishes or fails on its own; the next scan reads the new device ID and
// start ID together, counts as the first scan of the new run, and takes the
// capability from the new start once it is accepted. That acceptance wakes the
// scan loop, so the new device does not wait for the next scan interval.
func (r *runtime) reenroll(ctx context.Context) {
	r.logError("container identity looks cloned: %d stale lifecycle rejections showing another writer in generation %d within %d heartbeat intervals, discarding device %s and start %s to enrol as a new device", len(r.staleAt), r.state.Generation, staleWindow, r.state.DeviceID, r.state.StartID)
	r.idMu.Lock()
	r.state.DeviceID = newDeviceID()
	r.newRunLocked()
	r.idMu.Unlock()
	r.staleAt = nil
	r.saveRunning()
	r.sendStart(ctx)
}
