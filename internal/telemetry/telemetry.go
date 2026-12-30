package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/step-security/dev-machine-guard/internal/bgpriority"
	"github.com/step-security/dev-machine-guard/internal/buildinfo"
	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/detector"
	"github.com/step-security/dev-machine-guard/internal/detector/browserext"
	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
	"github.com/step-security/dev-machine-guard/internal/detector/credentials"
	"github.com/step-security/dev-machine-guard/internal/detector/rules"
	"github.com/step-security/dev-machine-guard/internal/detector/runtimeinv"
	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/featuregate"
	"github.com/step-security/dev-machine-guard/internal/identity"
	"github.com/step-security/dev-machine-guard/internal/lock"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/paths"
	"github.com/step-security/dev-machine-guard/internal/procusage"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/rungate"
	"github.com/step-security/dev-machine-guard/internal/schedinfo"
	"github.com/step-security/dev-machine-guard/internal/state"
	"github.com/step-security/dev-machine-guard/internal/tcc"
	"github.com/step-security/dev-machine-guard/internal/wslguest"
)

// s3UploadBackoffUnit is multiplied by attempt-number to compute the
// inter-attempt sleep on S3 PUT retries. Lifted to a package var so tests
// can shrink it; production code never mutates it.
var s3UploadBackoffUnit = 2 * time.Second

// s3PutAttemptTimeout bounds one S3 PUT. Kept well under the 10m
// telemetry_upload phase budget so a stalled attempt leaves room to retry.
// The presigned URL lives 35m, so retries can reuse it.
var s3PutAttemptTimeout = 3 * time.Minute

// CurrentPayloadSchemaVersion is bumped when the delta-protocol wire shape
// changes in a way the backend cares about. 0 = legacy agent.
const CurrentPayloadSchemaVersion = 1

// serialProbeTimeout bounds the pre-lock serial probe (macOS ioreg is the slow one).
const serialProbeTimeout = 10 * time.Second

// Payload is the enterprise telemetry JSON structure.
type Payload struct {
	UserIDMissing   bool `json:"user_id_missing"`
	DeviceIDMissing bool `json:"device_id_missing"`
	// PayloadSchemaVersion gates the delta-protocol sibling fields below
	// (NodeProjectsUnchanged etc.). Zero/absent = legacy snapshot, every
	// scanned project ships its full body in NodeProjects/PythonProjects.
	PayloadSchemaVersion int                    `json:"payload_schema_version,omitempty"`
	CustomerID           string                 `json:"customer_id"`
	DeviceID             string                 `json:"device_id"`
	SerialNumber         string                 `json:"serial_number"`
	DeviceIDSource       string                 `json:"device_id_source,omitempty"`   // env | config | serial | wsl_guest
	DeviceIDTemplate     string                 `json:"device_id_template,omitempty"` // the template in force when it carries a token; "" for serial or literal ids
	DeviceTag            string                 `json:"device_tag"`                   // config.json device_tag; always present so the backend can tell "cleared" from "older agent"
	Virtualization       *model.Virtualization  `json:"virtualization,omitempty"`
	UserIdentity         string                 `json:"user_identity"`
	UserToken            string                 `json:"user_token,omitempty"` // the signed-in user's token (short name + fingerprint); the backend files this upload under that user of the device. "" for a service account
	Hostname             string                 `json:"hostname"`
	Platform             string                 `json:"platform"`
	OSVersion            string                 `json:"os_version"`
	Resources            model.MachineResources `json:"resources"`
	WSL                  *model.WSLInfo         `json:"wsl,omitempty"`
	WSLGuest             *model.WSLGuest        `json:"wsl_guest,omitempty"`
	AgentVersion         string                 `json:"agent_version"`
	CollectedAt          int64                  `json:"collected_at"`
	NoUserLoggedIn       bool                   `json:"no_user_logged_in"`

	// InvocationMethod is "install" when the agent ran from an installed
	// launchd/systemd/schtasks unit, "one_time" for a manual CLI run.
	// Duplicated on this struct (also lives on the run-status row) so the
	// stored telemetry record is self-describing for backfills.
	InvocationMethod string `json:"invocation_method,omitempty"`

	// StatusInfo carries the final phase completion list and total elapsed
	// time the agent saw at upload time. Snapshot of the same RunStatusInfo
	// streamed via the run-status endpoint during the run.
	StatusInfo *RunStatusInfo `json:"status_info,omitempty"`

	// Container run fields. All are omitted on a host scan, so its payload is
	// unchanged. StartID links the upload to the container worker's run.
	// Partial marks a checkpoint upload, or the final upload of a scan cut
	// short by a deadline; CompletedSections (scan phase names
	// that finished) and PartialReason ("checkpoint", "signal:<NAME>",
	// "stop_command" or "scan_deadline") are read only when Partial is true.
	// CheckpointSeq starts at 1 and grows per upload within one execution.
	StartID           string   `json:"start_id,omitempty"`
	Partial           bool     `json:"partial,omitempty"`
	CompletedSections []string `json:"completed_sections,omitempty"`
	PartialReason     string   `json:"partial_reason,omitempty"`
	CheckpointSeq     int      `json:"checkpoint_seq,omitempty"`

	IDEExtensions        []model.Extension        `json:"ide_extensions"`
	IDEInstallations     []model.IDE              `json:"ide_installations"`
	NodePkgManagers      []model.PkgManager       `json:"node_package_managers"`
	NodeGlobalPackages   []model.NodeScanResult   `json:"node_global_packages"`
	NodeProjects         []model.NodeScanResult   `json:"node_projects"`
	BrewPkgManager       *model.PkgManager        `json:"brew_package_manager,omitempty"`
	BrewScans            []model.BrewScanResult   `json:"brew_scans"`
	BrewFormulae         []model.BrewPackage      `json:"brew_formulae,omitempty"`
	BrewCasks            []model.BrewPackage      `json:"brew_casks,omitempty"`
	PythonPkgManagers    []model.PkgManager       `json:"python_package_managers"`
	PythonGlobalPackages []model.PythonScanResult `json:"python_global_packages"`
	PythonProjects       []model.ProjectInfo      `json:"python_projects"`
	// Delta-protocol siblings (PayloadSchemaVersion >= 1). NodeProjects /
	// NodeGlobalPackages / PythonProjects / PythonGlobalPackages above carry
	// only the `changed` subset; everything else is here.
	NodeProjectsUnchanged   []model.UnchangedProjectRef     `json:"node_projects_unchanged,omitempty"`
	NodeProjectsRemoved     []model.RemovedProjectRef       `json:"node_projects_removed,omitempty"`
	NodeGlobalsUnchanged    []model.UnchangedGlobalRef      `json:"node_globals_unchanged,omitempty"`
	PythonProjectsUnchanged []model.UnchangedProjectRef     `json:"python_projects_unchanged,omitempty"`
	PythonProjectsRemoved   []model.RemovedProjectRef       `json:"python_projects_removed,omitempty"`
	PythonGlobalsUnchanged  []model.UnchangedGlobalRef      `json:"python_globals_unchanged,omitempty"`
	SystemPackageScans      []model.SystemPackageScanResult `json:"system_package_scans"`
	RuntimeScan             *model.RuntimeScanResult        `json:"runtime_scan,omitempty"` // nil = runtime inventory disabled
	AIAgents                []model.AITool                  `json:"ai_agents"`
	MCPConfigs              []model.MCPConfigEnterprise     `json:"mcp_configs"`
	NPMRCAudit              *model.NPMRCAudit               `json:"npmrc_audit,omitempty"`
	PipAudit                *model.PipAudit                 `json:"pip_audit,omitempty"`
	RuleScan                *model.RuleScan                 `json:"rule_scan,omitempty"`
	PnpmAudit               *model.PnpmAudit                `json:"pnpm_audit,omitempty"`
	BunAudit                *model.BunAudit                 `json:"bun_audit,omitempty"`
	YarnAudit               *model.YarnAudit                `json:"yarn_audit,omitempty"`
	AgentSkills             []model.AgentSkill              `json:"agent_skills,omitempty"`
	AgentSkillScan          *model.AgentSkillScanInfo       `json:"agent_skill_scan,omitempty"`
	AgentPlugins            *model.AgentPlugins             `json:"agent_plugins,omitempty"`
	AgentConfig             *model.AgentConfigScan          `json:"agent_config,omitempty"` // nil: unreported, stored state kept
	CredentialScan          *model.CredentialScanInfo       `json:"credential_scan,omitempty"`
	// Nil means the phase did not run, and that is the only signal a reader has
	// for it: a section carrying zero findings is the positive claim that this
	// machine's browsers hold no extensions.
	BrowserExtensionScan *model.BrowserExtensionScanInfo `json:"browser_extension_scan,omitempty"`
	// Full bounded snapshots on every run, independent of the npm/Python deltas.
	GoInventory         *model.GoInventory         `json:"go_inventory,omitempty"`
	GoConfigAudit       *model.GoConfigAudit       `json:"go_config_audit,omitempty"`
	CargoInventory      *model.CargoInventory      `json:"cargo_inventory,omitempty"`
	CargoConfigAudit    *model.CargoConfigAudit    `json:"cargo_config_audit,omitempty"`
	ComposerInventory   *model.ComposerInventory   `json:"composer_inventory,omitempty"`
	ComposerConfigAudit *model.ComposerConfigAudit `json:"composer_config_audit,omitempty"`
	NuGetInventory      *model.NuGetInventory      `json:"nuget_inventory,omitempty"`
	NuGetConfigAudit    *model.NuGetConfigAudit    `json:"nuget_config_audit,omitempty"`
	RubyInventory       *model.RubyInventory       `json:"ruby_inventory,omitempty"`
	RubyConfigAudit     *model.RubyConfigAudit     `json:"ruby_config_audit,omitempty"`
	CondaInventory      *model.CondaInventory      `json:"conda_inventory,omitempty"`
	CondaConfigAudit    *model.CondaConfigAudit    `json:"conda_config_audit,omitempty"`
	MavenInventory      *model.MavenInventory      `json:"maven_inventory,omitempty"`
	MavenConfigAudit    *model.MavenConfigAudit    `json:"maven_config_audit,omitempty"`
	GradleConfigAudit   *model.GradleConfigAudit   `json:"gradle_config_audit,omitempty"`
	SwiftInventory      *model.SwiftInventory      `json:"swift_inventory,omitempty"`
	SwiftConfigAudit    *model.SwiftConfigAudit    `json:"swift_config_audit,omitempty"`

	ExecutionLogs      *ExecutionLogs      `json:"execution_logs,omitempty"`
	PerformanceMetrics *PerformanceMetrics `json:"performance_metrics,omitempty"`
}

type ExecutionLogs struct {
	OutputBase64 string `json:"output_base64"`
	StartTime    int64  `json:"start_time"`
	EndTime      int64  `json:"end_time"`
	ExitCode     int    `json:"exit_code"`
	AgentVersion string `json:"agent_version"`
}

type PerformanceMetrics struct {
	ExtensionsCount       int   `json:"extensions_count"`
	NodePackagesScanMs    int64 `json:"node_packages_scan_ms"`
	NodeGlobalPkgsCount   int   `json:"node_global_packages_count"`
	NodeProjectsCount     int   `json:"node_projects_count"`
	BrewFormulaeCount     int   `json:"brew_formulae_count"`
	BrewCasksCount        int   `json:"brew_casks_count"`
	PythonGlobalPkgsCount int   `json:"python_global_packages_count"`
	PythonProjectsCount   int   `json:"python_projects_count"`
	SystemPackagesCount   int   `json:"system_packages_count"`
	RuntimesCount         int   `json:"runtimes_count"`
	AgentSkillsCount      int   `json:"agent_skills_count"`
	AgentPluginsCount     int   `json:"agent_plugins_count"`
}

// Run executes enterprise telemetry: scan, build payload, upload to S3.
// Output format matches the shell script's sample_log:
//
//	==========================================
//	StepSecurity Device Agent v1.9.1
//	==========================================
//	[scanning] Lock acquired (PID: 32560)
//	[scanning] Device ID (Serial): ...
//	...
func Run(exec executor.Executor, log *progress.Logger, cfg *cli.Config) (err error) {
	// runCtx is the cancel-only outer context used by the heartbeat
	// goroutine, the phase-post worker, and the final telemetry upload —
	// none of which should be subject to the optional scan deadline below.
	// The deferred cancelRun() is a safety net for early returns (lock
	// failure, etc.) that bail before the goroutines are even spawned;
	// double-cancel on the normal path is a no-op.
	runCtx, cancelRun := context.WithCancel(context.Background())
	defer cancelRun()

	// ctx is the scan body's working context. It carries the optional
	// global scan deadline so a single hung subprocess (Electron
	// --version, npm ls on a runaway monorepo) cannot hold the agent
	// open for the full 24h TTL window. Override via STEPSEC_MAX_SCAN_DURATION
	// (Go duration syntax: "45m", "2h"). Set to "0" to disable. The
	// telemetry upload below uses runCtx so partial data still ships when
	// the deadline trips mid-scan.
	ctx := runCtx
	if d := scanDeadlineFromEnv(defaultScanDeadline); d > 0 {
		var cancelDeadline context.CancelFunc
		ctx, cancelDeadline = context.WithTimeout(runCtx, d)
		defer cancelDeadline()
		log.Debug("scan deadline armed: %s", d)
	}
	// cancelScan stops the scan body when a signal flush takes over (see
	// signal_flush.go). The final upload roots on runCtx and is unaffected.
	ctx, cancelScan := context.WithCancel(ctx)
	defer cancelScan()

	startTime := time.Now()

	// Detect invocation method once at run start: "install" if the platform's
	// scheduler footprint is on disk, else "one_time". Threaded into every
	// run-status post and stamped on the final payload.
	invocationMethod := DetectInvocationMethod(exec, log)

	// Phase tracker accumulates per-analysis-section completions so the
	// backend can surface in-flight progress on the console. Reads from the
	// heartbeat goroutine are mutex-guarded inside Snapshot.
	tracker := NewPhaseTracker()

	// Generate a per-run execution ID up front so failures before device.Gather
	// can still be attributed. Fall back to a timestamp-derived ID if crypto/rand
	// errors (vanishingly unlikely) — reporting is best-effort and must never
	// block the scan itself.
	executionID, idErr := newExecutionID()
	if idErr != nil {
		executionID = fmt.Sprintf("nouuid-%d", time.Now().UnixNano())
		fmt.Fprintf(os.Stderr, "[warn] failed to generate execution id, using fallback: %v\n", idErr)
	}

	// Resource accounting for the run. Runs exactly once: normally at the
	// call site just before the execution-log snapshot, so the line lands
	// inside the ExecutionLogs payload we can download; the defer is the
	// fallback for runs that error out or trip the deadline before
	// reaching that point.
	//
	// It cannot be deferred alone. capture.Finalize() is deferred later in
	// this function, so LIFO makes it run FIRST — a deferred report would
	// write to already-restored stderr and never reach the payload.
	var usageReported atomic.Bool
	reportUsageOnce := func() {
		if !usageReported.CompareAndSwap(false, true) {
			return
		}
		snapshot := tracker.Snapshot()
		phases := make([]procusage.Phase, 0, len(snapshot.PhasesCompleted))
		for _, p := range snapshot.PhasesCompleted {
			phases = append(phases, procusage.Phase{
				Name: p.Name, DurationMs: p.DurationMs, CPUMs: p.CPUMs,
			})
		}
		procusage.Report(log, time.Since(startTime), procusage.Meta{
			Command:          cfg.Command,
			InvocationMethod: invocationMethod,
			ExecutionID:      executionID,
		}, phases)
	}
	defer reportUsageOnce()

	// deviceID is set from a cheap serial probe before the lock, then from
	// device.Gather; the closure below captures it by reference so failure
	// reports carry whatever is known at that point.
	var deviceID string

	// Ensures exactly one "failed" report lands per run. The signal handler
	// goroutine and the deferred recovery can both fire in quick succession
	// during cancellation — only the first one through should post.
	var reportedFailed atomic.Bool
	reportFailedOnce := func(errMsg string) {
		if reportedFailed.CompareAndSwap(false, true) {
			reportRunStatus(context.Background(), log, executionID, deviceID, runStatusFailed, errMsg, invocationMethod)
		}
	}
	fatalReporter.Store(&reportFailedOnce)
	defer fatalReporter.CompareAndSwap(&reportFailedOnce, nil)

	// Phase-boundary progress posts run on a dedicated worker so the scan
	// never blocks on HTTP at a call site. Buffer=1 + drop-oldest send
	// gives us two properties together:
	//   - Strict ordering: a single consumer means the backend can never
	//     see an older snapshot land after a newer one (which would cause
	//     the console UI to briefly regress on degraded networks).
	//   - Bounded resources: at most one pending snapshot is queued; a
	//     slow-network backlog can't grow across the 11+ inline call
	//     sites. The latest snapshot always wins, which matches what an
	//     operator watching progress actually cares about.
	//
	// Without this, blocking phase posts could add the per-call retry
	// budget (~6s: 2 attempts × 3s HTTP timeout + 500ms backoff) to each
	// call site, compounding to over a minute of added scan latency on a
	// degraded link for purely best-effort progress data.
	phaseCh := make(chan RunStatusInfo, 1)
	phaseDone := make(chan struct{})
	var phaseSendMu sync.Mutex // serialises drain+send so concurrent producers (main scan + heartbeat) don't race
	go func() {
		defer close(phaseDone)
		// process posts one snapshot using a Background-derived ctx with
		// a bounded per-post timeout. We deliberately do NOT chain off the
		// scan ctx here: the final phase-boundary post (which is the only
		// snapshot that includes "telemetry_upload" in phases_completed)
		// arrives at the worker *after* the function body returns and the
		// deferred cancelRun() fires. If we shared the scan ctx, that post
		// would always be cancelled mid-flight and the backend would never
		// learn the upload completed. The 10s budget covers postProgress's
		// own internal retry window (2×3s + 500ms backoff) with slack.
		process := func(snap RunStatusInfo) {
			postCtx, postCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer postCancel()
			postProgress(postCtx, log, executionID, deviceID, invocationMethod, snap)
		}
		for {
			select {
			case snap := <-phaseCh:
				process(snap)
			case <-runCtx.Done():
				// Drain any queued snapshot before exiting. Without this,
				// a naïve select on the next iteration would 50/50 between
				// the ready ctx.Done() and the ready phaseCh — dropping
				// the final post is exactly what the user reports as
				// "telemetry_upload missing from phases_completed".
				for {
					select {
					case snap := <-phaseCh:
						process(snap)
					default:
						return
					}
				}
			}
		}
	}()

	// tailEmitter is bound to the LogCapture initialized further down in
	// this function. It's declared as a nil pointer here so postPhase can
	// close over it; logTailEmitter.MaybeAttach is nil-safe, so the brief
	// window before StartCapture runs (lock acquisition, banner) just
	// produces snapshots without a log tail.
	var tailEmitter *logTailEmitter

	// sendSnapshot builds a progress snapshot, lets attach() decide the log
	// tail, and hands it to the phase-post worker (drop-oldest so the freshest
	// snapshot always lands).
	sendSnapshot := func(attach func(*RunStatusInfo)) {
		snap := tracker.Snapshot()
		attach(&snap)
		phaseSendMu.Lock()
		defer phaseSendMu.Unlock()
		// Drop any queued (older) snapshot so the freshest one always lands.
		select {
		case <-phaseCh:
		default:
		}
		// Always succeeds: buffer=1, just drained, single sender under the mutex.
		phaseCh <- snap
	}

	// postPhase is the convergence point for phase-boundary and heartbeat
	// progress updates. Captured here so the heartbeat goroutine and the
	// inline phase wrappers share a single call site. The log tail is
	// throttle-gated (MaybeAttach) so rapid phase boundaries don't each ship one.
	postPhase := func() { sendSnapshot(tailEmitter.MaybeAttach) }

	// postPhaseFinal is the single post emitted after the telemetry upload
	// completes. It FORCES a fresh tail (ForceAttach, bypassing the throttle)
	// so the run-status row's log tail includes the upload's own output and the
	// completion line — the final lines a throttled MaybeAttach would drop on a
	// short run.
	postPhaseFinal := func() { sendSnapshot(tailEmitter.ForceAttach) }

	// postPhaseInitial is the first upsert after device_info. Like postPhaseFinal
	// it FORCES the log tail (bypassing the 2-min throttle) so the run's opening
	// lines — loader setup, scheduler_info, device_info — reach the backend
	// right after device_info, even on a short run or one that fails right after.
	postPhaseInitial := func() { sendSnapshot(tailEmitter.ForceAttach) }

	// Catch SIGINT / SIGTERM so cancellation (Ctrl+C, launchd stop, kill)
	// still records a failure row and fires the Slack alert before exit.
	// Go's default signal disposition terminates the process without running
	// defers, which would silently drop the signal — we intercept it here.
	//
	// A container scan whose run has the partial_uploads capability first
	// uploads what it collected (flushCP is set once the scan knows that);
	// see signal_flush.go. Every other scan uploads nothing, as before.
	var flushCP atomic.Pointer[checkpointer]
	var flushInvalidatesDelta atomic.Bool
	// flushing is taken once, by whichever comes first: the signal goroutine
	// starting a flush, or Run's teardown. When the signal goroutine took it,
	// the teardown waits for flushDone, so the process cannot exit while a
	// signal upload or the cancellation report is still in flight.
	var flushing atomic.Bool
	// flushDone is closed when the flush lets the scan end normally, or when
	// exitProcess returns (tests).
	flushDone := make(chan struct{})
	sigCh := make(chan os.Signal, 1)
	stopSignals := notifySignals(sigCh)
	sigHandlerDone := make(chan struct{})
	// flushOnSignal uploads the collected sections within the flush budget,
	// then reports the run cancelled. It returns false when the final
	// upload was already under way and finished within the budget: the scan
	// then ends normally.
	flushOnSignal := func(fcp *checkpointer, sig os.Signal) bool {
		reason := signalReason(sig)
		// The run-status report has its own slice at the end of the budget:
		// the upload, or the wait for the final upload, stops short of it, so
		// a slow upload cannot leave the cancellation unreported.
		total := flushBudget()
		deadline := time.Now().Add(total)
		flushCtx, cancelFlush := context.WithDeadline(context.Background(), deadline.Add(-flushStatusReserve(total)))
		defer cancelFlush()
		// Close the checkpointer before cancelling, so a phase cut short by
		// the cancel is never listed as complete.
		p := fcp.flush(reason)
		cancelScan()
		if p == nil {
			fmt.Fprintf(os.Stderr, "\n[cancel] received %s during the final upload, waiting for it\n", signalName(sig))
			// runCtx is cancelled as soon as the scan body has returned,
			// before Run's teardown joins the progress worker, so a slow
			// progress post cannot make a finished upload look cut short.
			select {
			case <-runCtx.Done():
				return false
			case <-flushCtx.Done():
			}
		} else {
			fmt.Fprintf(os.Stderr, "\n[cancel] received %s, uploading %d completed section(s) (%s) before exit\n",
				signalName(sig), len(p.CompletedSections), reason)
			if flushInvalidatesDelta.Load() {
				// The delta baseline must not outlive an upload it did not plan.
				if err := state.Invalidate(paths.ScanStateFile()); err != nil {
					log.Warn("scan-state: could not invalidate before the signal upload (%v), proceeding", err)
				}
			}
			if err := fcp.upload(flushCtx, p); err != nil {
				log.Warn("signal upload %d failed: %v", p.CheckpointSeq, err)
			} else {
				log.Progress("Signal upload %d done", p.CheckpointSeq)
			}
		}
		if reportedFailed.CompareAndSwap(false, true) {
			statusCtx, cancelStatus := context.WithDeadline(context.Background(), deadline)
			defer cancelStatus()
			reportRunStatus(statusCtx, log, executionID, deviceID, runStatusFailed, fmt.Sprintf("%s: %s", runStatusCancelled, sig), invocationMethod)
		}
		return true
	}
	go func() {
		select {
		case sig := <-sigCh:
			if fcp := flushCP.Load(); fcp != nil {
				if !flushing.CompareAndSwap(false, true) {
					return // Run is already tearing down
				}
				if !flushOnSignal(fcp, sig) {
					close(flushDone)
					return
				}
			} else {
				fmt.Fprintf(os.Stderr, "\n[cancel] received %s, reporting failure before exit\n", sig)
				reportFailedOnce(fmt.Sprintf("%s: %s", runStatusCancelled, sig))
			}
			// The OS drops the instance lock on exit.
			exitProcess(130) // conventional exit code for SIGINT
			close(flushDone)
		case <-sigHandlerDone:
			return
		}
	}()

	// Global recovery + failure report. Runs on panic and on any non-nil error
	// return. Uses context.Background() because the original ctx may be the
	// source of the failure (e.g., context deadline exceeded). Success is
	// reported by the backend worker after it finishes processing the uploaded
	// telemetry — not here.
	defer func() {
		// Stop the signal goroutine so it doesn't leak between test runs /
		// subsequent invocations in long-running processes.
		stopSignals()
		close(sigHandlerDone)
		// A signal flush in flight ends the process itself, or lets the scan
		// end once the final upload has finished. Returning before it does
		// could exit before its upload or cancellation report lands.
		if !flushing.CompareAndSwap(false, true) {
			<-flushDone
		}

		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrPanic, r)
			reportFailedOnce(err.Error())
			return
		}
		if err != nil {
			reportFailedOnce(err.Error())
		}
	}()

	// Start capturing all stderr output for execution_logs.
	// Defer Finalize immediately to ensure stderr is always restored,
	// even on early returns (e.g., lock failure).
	capture := StartCapture()
	// Drop to background CPU/IO priority before the lock and the first phase
	// so the whole scan, and every child process it spawns, stays out of the
	// interactive user's way. After StartCapture so the line lands in the
	// downloadable execution log. Community scan.Run stays foreground.
	bgpriority.Apply(exec, log)
	defer capture.Finalize()

	// Fold THIS run's loader-script lines into the capture so the run-status log
	// tail and final payload include the script's setup — binary auto-update,
	// config write, version checks — under the same row, not just the binary's
	// own output. The loader appends them to .loader_log; we read and then delete
	// it, so it's scoped to the current run. Best-effort; see loader_log.go.
	seedLoaderLog(capture)

	// Echo the run-gate decision into the captured log so a downloaded
	// execution log shows the gate checked in and allowed this run. The gate
	// runs before StartCapture (in gateSkipsRun), so its live lines aren't
	// captured; this one is.
	if cfg != nil && cfg.GateProceedReason != "" {
		log.Progress("Run gate: checked scan cadence, proceeding with this scan (%s)", cfg.GateProceedReason)
	}

	// Bind the throttled log-tail emitter to the live capture so every
	// subsequent postPhase() can ship a recent stderr slice attached to
	// status_info on the throttle's cadence. See log_tail_emitter.go.
	tailEmitter = newLogTailEmitter(capture, logTailHeartbeatInterval)

	// Banner (matches shell script format)
	fmt.Fprintf(os.Stderr, "==========================================\n")
	fmt.Fprintf(os.Stderr, "StepSecurity Device Agent v%s\n", buildinfo.Version)
	fmt.Fprintf(os.Stderr, "==========================================\n\n")

	// Resolve the identity before the lock so a refused run is attributable
	// under the same id the scan would report (a configured identity, not
	// only the serial). An incomplete identity leaves it empty and the
	// lock_held beacon is skipped; the run gate reports that case. The
	// session's user token is recorded for every beacon of this run.
	serialCtx, serialCancel := context.WithTimeout(ctx, serialProbeTimeout)
	ident := device.ResolvedDeviceID(serialCtx, exec)
	serialCancel()
	setRunUserToken(ident.UserToken)
	probed := model.Device{SerialNumber: ident.Serial, DeviceID: ident.DeviceID, DeviceIDSource: ident.Source, IdentityIncomplete: ident.Incomplete}
	wslGuest := wslGuestFromConfig(cfg)
	if wslGuest != nil {
		deviceID = device.IDForGuest(probed, wslGuest.HostDeviceID, wslGuest.DistroID)
	} else {
		deviceID = device.ID(probed)
	}

	// Acquire lock
	lk, err := lock.Acquire(exec)
	if err != nil {
		// Lock acquisition failed — usually another instance already holds it,
		// but it can also be a permission/IO error creating the lock file; the
		// underlying err carries the specific cause (including the contention
		// message when that's it). Surface at info level (not Debug) so it's
		// visible in agent.log, and report the failed run right here — don't
		// wait for the deferred handler — so the backend records the failure.
		// reportFailedOnce is idempotent, so the deferred handler that also
		// fires on the error return is a no-op.
		log.Progress("Lock acquisition failed (PID %d): %v — exiting", os.Getpid(), err)
		if errors.Is(err, lock.ErrHeld) {
			reportFailedOnce(fmt.Sprintf("lock_held: %v", err))
		} else {
			reportFailedOnce(fmt.Sprintf("lock acquisition failed: %v", err))
		}
		return fmt.Errorf("acquiring lock: %w", err)
	}
	log.Debug("lock acquired (pid=%d)", os.Getpid())
	defer func() {
		lk.Release()
		log.Progress("Lock released (PID: %d)", os.Getpid())
	}()
	log.Progress("Lock acquired (PID: %d)", os.Getpid())

	// Scheduler info — first tracked phase. Gathers launchd/schtasks/systemd
	// state (interval, last/next run, RunAtLoad, last exit, missed runs) for
	// troubleshooting; see docs/launchd-troubleshooting.md. Best-effort —
	// schedinfo.Gather uses short per-query timeouts and never errors. Like
	// device_info it completes before the "started" post (so the first
	// heartbeat includes it), but postPhase() is intentionally NOT called
	// here: the backend has no run-status row to upsert into until that post,
	// so this phase's completion ships in the first postPhase() below.
	schedCtx, schedCancel := startPhase(ctx, tracker, "scheduler_info")
	log.Progress("Gathering scheduler information...")
	schedinfo.Log(schedinfo.Gather(schedCtx, exec), log)
	// Authoritative trigger for this run (same value uploaded as invocation_method
	// and shown as the Scheduled/Manual badge in the console) — logged here for
	// at-a-glance triage in agent.log.
	if invocationMethod == InvocationInstall {
		log.Progress("  This run: scheduler-triggered (invocation_method=install)")
	} else {
		log.Progress("  This run: manual (invocation_method=one_time)")
	}
	endPhase(schedCtx, schedCancel, tracker, log, "scheduler_info")

	// Device info — second tracked phase. Completes before the "started"
	// post so the first heartbeat already includes it in phases_completed.
	phaseCtx, phaseCancel := startPhase(ctx, tracker, "device_info")
	log.Progress("Gathering device information...")
	dev := device.Gather(phaseCtx, exec)
	dev.Virtualization = device.DetectVirtualization(phaseCtx, exec)
	dev.DeviceTag = config.DeviceTag
	// WSL detection (Windows host-side; feature-gated until the backend
	// consumes device.wsl). No-op off Windows.
	if featuregate.IsEnabled(featuregate.FeatureWSLDetection) {
		dev.WSL = device.GatherWSL(phaseCtx, exec)
	}
	// The run gate already refused an incomplete identity before any beacon;
	// this guards the paths that bypass it (kill switch, a direct run). No
	// "started" post has happened yet, so returning here leaves no trace.
	if dev.IdentityIncomplete {
		endPhase(phaseCtx, phaseCancel, tracker, log, "device_info")
		log.Progress("Device identity template %q cannot be completed on this machine — skipping this run", dev.DeviceIDTemplate)
		return nil
	}
	// A host that scans every signed-in session separately has nothing to
	// scan in a run with no signed-in user (SYSTEM, a device-context task):
	// its users' sessions report for themselves, and a SYSTEM-profile scan
	// would only file an empty inventory under the device. The run gate
	// refused it already; this guards the paths that bypass the gate.
	if dev.PerSessionScanning && dev.UserToken == "" && wslGuest == nil {
		endPhase(phaseCtx, phaseCancel, tracker, log, "device_info")
		log.Progress("Per-session scanning is on for this host and this run has no signed-in user (running as %q); the session tasks report per user — skipping this run", dev.UserIdentity)
		return nil
	}
	deviceID = device.ID(dev)
	if wslGuest != nil {
		deviceID = device.IDForGuest(dev, wslGuest.HostDeviceID, wslGuest.DistroID)
	}
	if deviceID == "" {
		// The device_info budget ran out before any source answered; retry on
		// the run's deadline rather than upload without an identity.
		dev.SerialNumber = device.SerialNumber(ctx, exec)
		device.AttachIdentity(exec, &dev)
		if deviceID = device.ID(dev); deviceID == "" {
			phaseCancel()
			return fmt.Errorf("device identity could not be determined")
		}
	}
	setRunUserToken(dev.UserToken)
	// Gather decided whether this is a developer session or a daemon context
	// (service accounts included); the user token applies the same rule, so
	// the warning, the Developer: line, the telemetry field and the token
	// agree.
	noUserLoggedIn := dev.NoUserLoggedIn
	if dev.DeviceIDSource == "" || dev.DeviceIDSource == device.IdentitySourceSerial {
		log.Progress("Device ID: %s", deviceID)
	} else {
		log.Progress("Device ID: %s (source %s)", deviceID, dev.DeviceIDSource)
	}
	log.Progress("Serial Number: %s", dev.SerialNumber)
	log.Progress("OS Version: %s", dev.OSVersion)
	if v := device.FormatVirtualization(dev.Virtualization); v != "" {
		log.Progress("Virtualization: %s", v)
	}
	if dev.DeviceTag != "" {
		log.Progress("Device tag: %s", dev.DeviceTag)
	}
	if noUserLoggedIn {
		log.Progress("Developer: (no user logged in)")
	} else {
		log.Progress("Developer: %s (user token %s)", dev.UserIdentity, dev.UserToken)
	}
	log.Debug("device gathered: hostname=%q platform=%q device_id=%q source=%q serial=%q user_identity=%q no_user=%v",
		dev.Hostname, dev.Platform, deviceID, dev.DeviceIDSource, dev.SerialNumber, dev.UserIdentity, noUserLoggedIn)
	if identity.MissingUser(dev.UserIdentity) {
		log.Warn(identity.MissingUserWarning)
	}
	if noUserLoggedIn {
		log.Warn("no real developer identity (UserIdentity=%q, root=%v) — telemetry will be marked no_user_logged_in", dev.UserIdentity, exec.IsRoot())
	}
	endPhase(phaseCtx, phaseCancel, tracker, log, "device_info")

	// Trigger a scan inside each running WSL distribution. Gated on the
	// tenant's wsl_directive (fetched by the run gate before this run) and on
	// the host having reported WSL at all, so a machine without it costs
	// nothing. Launch-only: the distros report their own findings, so this
	// phase never waits for a scan and cannot extend the run.
	if cfg != nil && cfg.WSLScanEnabled {
		wslCtx, wslCancel := startPhase(ctx, tracker, "wsl_scan")
		log.Progress("Triggering WSL distribution scans (%s)...", cfg.WSLScanReason)
		triggerWSLScans(wslCtx, exec, log, cfg, &dev)
		endPhase(wslCtx, wslCancel, tracker, log, "wsl_scan")
	}

	// Checkpoint uploads: only on the first scan of a container run whose
	// backend accepts partial uploads, and never in the local-dump dev mode.
	// A later scan of such a run gets a flush-only checkpointer, which sends
	// nothing unless a signal arrives. cp stays nil otherwise, and every cp
	// call below is then a no-op.
	var cp *checkpointer
	if partialUploadsAllowed() && cfg.TelemetryOutFile == "" {
		cpIdentity, cpIdentitySource := payloadIdentity(dev, wslGuest)
		cp = &checkpointer{
			log:     log,
			now:     time.Now,
			start:   startTime,
			cadence: checkpointCadenceFromEnv(),
			header: func(p *Payload) {
				statusInfo := tracker.Snapshot()
				now := time.Now()
				p.CustomerID = config.CustomerID
				p.DeviceIDSource = cpIdentitySource
				p.DeviceIDTemplate = dev.DeviceIDTemplate
				p.DeviceTag = dev.DeviceTag
				p.Virtualization = dev.Virtualization
				p.WSL = dev.WSL
				p.WSLGuest = wslGuest
				p.AgentVersion = buildinfo.Version
				p.CollectedAt = now.Unix()
				p.InvocationMethod = invocationMethod
				p.StatusInfo = &statusInfo
				p.StartID = containerStartID()
				capture.Sync()
				p.ExecutionLogs = &ExecutionLogs{
					OutputBase64: capture.SnapshotBase64(),
					StartTime:    startTime.Unix(),
					EndTime:      now.Unix(),
					AgentVersion: buildinfo.Version,
				}
				p.applyDevice(dev, deviceID, cpIdentity)
			},
			upload: func(ctx context.Context, p *Payload) error {
				ingest, err := uploadToS3(ctx, log, p, executionID, nil, capture)
				if err == nil && ingest == ingestRejected {
					log.Warn("checkpoint %d: backend rejected the payload", p.CheckpointSeq)
				}
				return err
			},
			flushOnly:   !checkpointsAllowed(),
			interrupted: tracker.wasInterrupted,
		}
		if cp.flushOnly {
			log.Debug("checkpoints off for a later scan of the run; a signal uploads the completed sections")
		} else {
			log.Debug("checkpoints armed: first after %s, then every %s, at most %d",
				cp.cadence.firstAfter, cp.cadence.interval, cp.cadence.max)
		}
	}

	// Delta requires this run's backend opt-in; there are no local overrides.
	// A scan that may send checkpoints sends full snapshots instead (see
	// checkpoint.go). A full checkpoint can replace the backend inventory the
	// delta baseline points at, so the baseline is invalidated before any
	// upload, as the final full upload below does for every legacy run.
	var scanState *state.State
	var scanStatePath string
	var scanStateFullSync bool
	if cp != nil && !cp.flushOnly {
		log.Debug("scan-state: checkpoints on, using full-snapshot uploads for this scan")
		if err := state.Invalidate(paths.ScanStateFile()); err != nil {
			log.Warn("scan-state: could not invalidate before checkpoint uploads (%v), proceeding", err)
		}
	} else if cfg.DeltaScanEnabled {
		scanStatePath = paths.ScanStateFile()
		if scanStatePath != "" {
			loaded, loadErr := state.Load(scanStatePath, buildinfo.Version)
			if loadErr != nil {
				log.Debug("scan-state: load fallback (%v) — treating as empty", loadErr)
			}
			scanState = loaded.ForDevice(deviceID, buildinfo.Version)
			scanStateFullSync = scanState.IsFullSyncDue(time.Now(), buildinfo.Version, state.DefaultFullSyncHorizon)
			log.Debug("scan-state: loaded from %s (npm=%d python=%d full_sync=%v)",
				scanStatePath, len(scanState.NPMProjects), len(scanState.PythonProjects), scanStateFullSync)
		}
	} else {
		log.Debug("scan-state: using legacy full-snapshot uploads")
	}
	if cp != nil && scanState != nil {
		// A delta scan lists only the node and python projects that changed
		// since the last upload, so a signal upload, which is a full snapshot,
		// must not carry them: the backend would take every unchanged project
		// as removed. The other sections are complete in either mode.
		cp.withhold("node_scan", "python_scan")
		flushInvalidatesDelta.Store(true)
	}
	flushCP.Store(cp)

	// Report "started" now that we have a device_id. Once the backend has
	// it, mark the bootstrap's run record (self-update health, spec §4).
	scanCheckpoint(log, "scan.before-started")
	if reportRunStatus(ctx, log, executionID, deviceID, runStatusStarted, "", invocationMethod) {
		if err := markRunStarted(); err != nil {
			log.Debug("run record: %v", err)
		}
	}
	scanCheckpoint(log, "scan.after-started")

	// First progress upsert: surfaces device_info completion immediately
	// without waiting for the 5-minute heartbeat, and FORCE-attaches the log
	// tail (bypassing the 2-min throttle) so the opening lines — loader setup,
	// scheduler_info, device_info — reach the backend right after device_info,
	// even on a short run or one that fails right after. Safe to call after the
	// "started" post because the backend now has a row to upsert into.
	postPhaseInitial()

	// Heartbeat goroutine: pushes status_info on a ticker so a long-running
	// phase (brew on a 200k-package macbook, syspkg on a fat dpkg machine)
	// still surfaces progress to the console between phase boundaries.
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(runStatusHeartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				postPhase()
			}
		}
	}()
	// Shut down both the heartbeat goroutine and the phase-post worker
	// cleanly on return. Order matters: cancel first so both goroutines
	// see ctx.Done() and exit, THEN wait for each to close its done
	// channel. Splitting these into separate `defer` statements would
	// deadlock — LIFO would block on the waits before cancel fires.
	defer func() {
		cancelRun()
		<-heartbeatDone
		<-phaseDone
	}()

	// Detect the logged-in user so package-manager commands run with that
	// user's PATH/env in both deployment modes: as root (LaunchDaemon / MDM
	// "Run Script") we sudo to them; as the user (LaunchAgent's periodic fire)
	// we already are them but still go through their login shell because
	// launchd hands a stripped PATH either way. Skip "root" — if LoggedInUser()
	// fell back to CurrentUser() and that is root, there's no user context to
	// adopt and delegating is pointless.
	loggedInUsername := ""
	if u, err := exec.LoggedInUser(); err == nil && u.Username != "root" {
		loggedInUsername = u.Username
		log.Debug("logged-in user detected: username=%q home=%q — commands will run through the user's login shell", u.Username, u.HomeDir)
	} else if err != nil {
		log.Warn("could not detect logged-in user (%v) — package manager commands will run as current user and may return different results", err)
	} else {
		log.Debug("LoggedInUser() returned root — not delegating")
	}

	// Create a user-aware executor that runs commands through the logged-in
	// user's login shell (rc files sourced for a full PATH). This ensures tools
	// like brew, pip3, npm etc. execute in the correct user context — launchd
	// strips PATH whether the agent runs as root or as the user, and many tools
	// refuse to run as root or return different results. File-based detectors
	// (IDE, extensions, MCP) use the original exec since file operations don't
	// need user delegation.
	userExec := executor.NewUserAwareExecutor(exec, loggedInUsername)

	// Resolve search dirs
	searchDirs := resolveSearchDirs(exec, cfg.SearchDirs)
	log.Debug("search directories resolved: %v", searchDirs)
	fmt.Fprintln(os.Stderr)

	// Build a TCC skipper so directory walks avoid macOS-protected dirs and
	// don't trigger system permission prompts when the agent runs without
	// Full Disk Access. Nil when --include-tcc-protected is set and network
	// volumes are walked (the default); every method is nil-safe.
	home := executor.ResolveHome(exec)
	tccSkipper := tcc.ForRun(home, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes, searchDirs...)
	if cands := tccSkipper.Candidates(); len(cands) > 0 {
		log.Debug("tcc skip list (%d): %v", len(cands), cands)
	}
	if vols := tccSkipper.NetworkVolumes(); len(vols) > 0 {
		log.Debug("tcc network volumes skipped (%d): %v", len(vols), vols)
	}

	// Detect IDEs
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "ide_scan")
	log.Progress("Detecting IDE and AI desktop app installations...")
	ideDetector := detector.NewIDEDetector(exec).WithSkipper(tccSkipper).WithLogger(log)
	ides := ideDetector.Detect(phaseCtx)
	for _, ide := range ides {
		log.Progress("  Found: %s (%s) v%s at %s", ideDisplayName(ide.IDEType), ide.Vendor, ide.Version, ide.InstallPath)
	}
	if len(ides) == 0 {
		log.Progress("  No IDEs or AI desktop apps found")
	}
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "ide_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.IDEInstallations = ides }, "ide_scan")

	// Collect extensions
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "extension_scan")
	log.Progress("Scanning extensions...")
	extDetector := detector.NewExtensionDetector(exec)
	extensions := extDetector.Detect(phaseCtx, searchDirs, ides)

	// Collect JetBrains plugins
	jbDetector := detector.NewJetBrainsPluginDetector(exec)
	jbPlugins := jbDetector.Detect(phaseCtx, ides)
	extensions = append(extensions, jbPlugins...)

	// On Windows, filter out bundled/platform plugins (e.g., Eclipse's 500+ OSGi
	// bundles) unless explicitly requested. macOS is unaffected.
	if exec.GOOS() == model.PlatformWindows && !cfg.IncludeBundledPlugins {
		extensions = model.FilterUserInstalledExtensions(extensions)
	}
	log.Progress("Found total of %d IDE extensions", len(extensions))
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "extension_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.IDEExtensions = extensions }, "extension_scan")

	// Detect AI tools — CLI + general agents + frameworks roll up into one
	// phase since they're all quick discovery passes against the same user
	// home and exec PATH.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "ai_tools_scan")
	log.Progress("Detecting AI agents and tools...")
	fmt.Fprintln(os.Stderr)

	log.Progress("Detecting AI CLI tools...")
	cliTools := detector.NewAICLIDetector(userExec).WithLogger(log).WithSkipper(tccSkipper).Detect(phaseCtx)
	for _, t := range cliTools {
		log.Progress("  Found: %s (%s) v%s at %s", t.Name, t.Vendor, t.Version, t.BinaryPath)
	}
	if len(cliTools) == 0 {
		log.Progress("  No AI CLI tools found")
	}
	fmt.Fprintln(os.Stderr)

	log.Progress("Detecting general-purpose AI agents...")
	agents := detector.NewAgentDetector(userExec).WithLogger(log).Detect(phaseCtx, searchDirs)
	for _, a := range agents {
		log.Progress("  Found: %s (%s) at %s", a.Name, a.Vendor, a.InstallPath)
	}
	if len(agents) == 0 {
		log.Progress("  No general-purpose AI agents found")
	}
	fmt.Fprintln(os.Stderr)

	log.Progress("Detecting AI frameworks and runtimes...")
	frameworks := detector.NewFrameworkDetector(userExec).WithLogger(log).Detect(phaseCtx)
	for _, f := range frameworks {
		running := "false"
		if f.IsRunning != nil && *f.IsRunning {
			running = "true"
		}
		log.Progress("  Found: %s v%s at %s (running: %s)", f.Name, f.Version, f.BinaryPath, running)
	}
	if len(frameworks) == 0 {
		log.Progress("  No AI frameworks found")
	}
	fmt.Fprintln(os.Stderr)

	allAI := append(append(cliTools, agents...), frameworks...)
	endPhase(phaseCtx, phaseCancel, tracker, log, "ai_tools_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.AIAgents = allAI }, "ai_tools_scan")

	// MCP configs
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "mcp_config_scan")
	log.Progress("Collecting MCP configuration files...")
	// One resolver serves the config scan and the plugin scan, so each sign-in
	// store is read once per run. The phases run in sequence.
	mcpAuth := detector.NewMCPAuthResolver(exec, userExec, home).WithSkipper(tccSkipper)
	mcpDetector := detector.NewMCPDetector(exec).WithSkipper(tccSkipper).WithPiEnvironment(userExec).WithAuth(mcpAuth)
	mcpConfigs := mcpDetector.DetectEnterprise(phaseCtx, searchDirs)
	for _, c := range mcpConfigs {
		log.Progress("  Found: %s config (%s)", c.ConfigSource, c.Vendor)
	}
	if len(mcpConfigs) == 0 {
		log.Progress("  No MCP config files found")
	}
	log.Debug("scan totals: ides=%d extensions=%d ai_cli=%d agents=%d frameworks=%d mcp_configs=%d",
		len(ides), len(extensions), len(cliTools), len(agents), len(frameworks), len(mcpConfigs))
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "mcp_config_scan")
	postPhase()
	// mcp_config_scan is not checkpointed yet: agent_plugins_scan removes the
	// configs a plugin owns, so its section is final only after that phase.

	// Malicious-file detection (enterprise only). Rules live only in the
	// backend: fetched at run start, evaluated against searchDirs. On any
	// fetch/parse failure the engine scans nothing this run — it never fails
	// the run. The phase is recorded ONLY when the engine actually runs (rules
	// were available), so its presence in StatusInfo is the backend's "device
	// was scanned" signal even on zero matches; when no rules are available we
	// deliberately do NOT record it. ruleScan stays nil ⇒ omitted from the
	// Payload ⇒ "not scanned". The explicit IsEnterpriseMode() check is defense
	// in depth (telemetry.Run is already enterprise-only).
	var ruleScan *model.RuleScan
	if config.IsEnterpriseMode() {
		var rs rules.RuleSet
		if cfg.RulesFile != "" {
			// Dev-only offline source; never set in production.
			rs = rules.LoadFileOrEmpty(cfg.RulesFile, log)
		} else {
			fetcher, _ := rules.NewHTTPFetcher(config.APIEndpoint, config.APIKey, nil)
			rs = rules.FetchOrEmpty(ctx, fetcher, config.CustomerID, deviceID, log)
		}
		if len(rs.Rules) == 0 {
			log.Progress("Malicious-file scan: no detection rules available — skipping")
		} else {
			phaseCtx, phaseCancel = startPhase(ctx, tracker, "malicious_file_scan")
			log.Progress("Scanning for malicious-file indicators (%d detection rule(s))...", len(rs.Rules))
			// File-based detector: uses the original exec (file reads need no
			// user delegation), consistent with the IDE/extension/MCP scans.
			eng := rules.NewEngine(exec, tccSkipper, rules.DefaultCaps(), log)
			scanStart := time.Now()
			scan := eng.Scan(phaseCtx, rs, searchDirs)
			ruleScan = &scan

			matchedFiles := 0
			for _, r := range scan.Results {
				matchedFiles += len(r.Files)
			}
			log.Progress("  Evaluated %d rule(s): %d file match(es) across %d rule(s) in %s (scan_complete=%v)",
				len(scan.EvaluatedRules), matchedFiles, len(scan.Results),
				time.Since(scanStart), scan.ScanComplete)
			fmt.Fprintln(os.Stderr)
			endPhase(phaseCtx, phaseCancel, tracker, log, "malicious_file_scan")
			postPhase()
			cp.complete(ctx, func(p *Payload) { p.RuleScan = ruleScan }, "malicious_file_scan")
		}
	}

	// Homebrew scanning
	brewEnabled := true
	if cfg.EnableBrewScan != nil {
		brewEnabled = *cfg.EnableBrewScan
	}

	var brewPkgMgr *model.PkgManager
	var brewScans []model.BrewScanResult
	var brewFormulae, brewCasks []model.BrewPackage

	if brewEnabled {
		phaseCtx, phaseCancel = startPhase(ctx, tracker, "brew_scan")
		log.Progress("Detecting Homebrew...")
		brewDetector := detector.NewBrewDetector(userExec)
		brewPkgMgr = brewDetector.DetectBrew(phaseCtx)
		log.Debug("brew detection: found=%v", brewPkgMgr != nil)
		if brewPkgMgr != nil {
			log.Progress("  Found: Homebrew v%s at %s", brewPkgMgr.Version, brewPkgMgr.Path)

			// Collect rich metadata (pre-parsed packages with desc/license/homepage)
			var formulaeErr, casksErr error
			brewFormulae, formulaeErr = brewDetector.ListFormulaeRich(phaseCtx)
			brewCasks, casksErr = brewDetector.ListCasksRich(phaseCtx)
			log.Progress("  Formulae: %d, Casks: %d (pre-parsed with metadata)", len(brewFormulae), len(brewCasks))

			// Also emit raw-format scans for backward compatibility with older backends.
			// Synthesized from the rich data above — avoids re-invoking `brew list`,
			// which can crash inside Homebrew on hosts with malformed cask metadata.
			brewScanner := detector.NewBrewScanner(userExec, log)
			brewScans = append(brewScans, brewScanner.FormulaeResult(brewFormulae, formulaeErr))
			brewScans = append(brewScans, brewScanner.CasksResult(brewCasks, casksErr))
			if formulaeErr != nil || casksErr != nil {
				// A server removes every stored package that a sent scan omits,
				// whatever the other scan says, so neither scan goes until both
				// listings complete. The rich lists still go; without scans the
				// server reconciles nothing.
				brewScans = nil
			}
			log.Progress("  Raw scans: %d (synthesized)", len(brewScans))
		} else {
			log.Progress("  Homebrew not found")
		}
		fmt.Fprintln(os.Stderr)
		endPhase(phaseCtx, phaseCancel, tracker, log, "brew_scan")
		postPhase()
		cp.complete(ctx, func(p *Payload) {
			p.BrewPkgManager, p.BrewScans = brewPkgMgr, orEmpty(brewScans)
			p.BrewFormulae, p.BrewCasks = brewFormulae, brewCasks
		}, "brew_scan")
	} else {
		log.Progress("Homebrew scanning is DISABLED")
		fmt.Fprintln(os.Stderr)
	}

	// Python scanning
	pythonEnabled := true
	if cfg.EnablePythonScan != nil {
		pythonEnabled = *cfg.EnablePythonScan
	}

	var pythonPkgManagers []model.PkgManager
	var pythonGlobalPkgs []model.PythonScanResult
	var pythonProjects []model.ProjectInfo
	var pythonDiscovered []string

	if pythonEnabled {
		phaseCtx, phaseCancel = startPhase(ctx, tracker, "python_scan")
		log.Progress("Detecting Python package managers...")
		pyDetector := detector.NewPythonPMDetector(userExec).WithLogger(log)
		pythonPkgManagers = pyDetector.DetectManagers(phaseCtx)
		for _, pm := range pythonPkgManagers {
			log.Progress("  Found: %s v%s at %s", pm.Name, pm.Version, pm.Path)
		}
		if len(pythonPkgManagers) == 0 {
			log.Progress("  No Python package managers found")
		}

		log.Progress("Scanning Python global packages...")
		pyScanner := detector.NewPythonScanner(userExec, log)
		// Stream per-PM sub-progress ("scanning pip3" / "scanning conda" /
		// "scanning uv") into the phase tracker so heartbeats surface where
		// inside the python phase a slow pip3 list is stuck.
		pyScanner.ProgressHook = func(detail string) { tracker.UpdateDetail(detail) }
		legacyPython := config.UseLegacyPythonScan && !detector.ElevatedInventory(exec)
		if legacyPython {
			pythonGlobalPkgs = pyScanner.ScanGlobalPackages(phaseCtx)
		} else {
			pythonGlobalPkgs = pyScanner.ScanGlobalPackagesFromDisk(phaseCtx, tccSkipper)
		}
		log.Progress("  Found %d Python global package source(s)", len(pythonGlobalPkgs))

		log.Progress("Searching for Python projects...")
		pyProjectDetector := detector.NewPythonProjectDetector(exec).WithSkipper(tccSkipper).WithLogger(log)
		if !legacyPython {
			pyProjectDetector = pyProjectDetector.WithDiskScan(
				detector.NewPythonDistDetector(exec).WithSkipper(tccSkipper).WithLogger(log))
		}
		var knownPython map[string]time.Time
		if scanState != nil && !scanStateFullSync {
			knownPython = make(map[string]time.Time, len(scanState.PythonProjects))
			for path, entry := range scanState.PythonProjects {
				knownPython[path] = entry.LastVerifiedAt
			}
		}
		pythonProjects, pythonDiscovered = pyProjectDetector.ListProjects(phaseCtx, searchDirs, knownPython)
		if phaseCtx.Err() != nil && scanState != nil {
			pythonDiscovered = withKnownPaths(pythonDiscovered, scanState.PythonProjects)
		}
		log.Progress("  Found %d Python projects", len(pythonProjects))
		fmt.Fprintln(os.Stderr)
		endPhase(phaseCtx, phaseCancel, tracker, log, "python_scan")
		postPhase()
		cp.complete(ctx, func(p *Payload) {
			p.PythonPkgManagers = orEmpty(pythonPkgManagers)
			p.PythonGlobalPackages = orEmpty(pythonGlobalPkgs)
			p.PythonProjects = orEmpty(pythonProjects)
		}, "python_scan")
	} else {
		log.Progress("Python scanning is DISABLED")
		fmt.Fprintln(os.Stderr)
	}

	// System package scanning: Linux (rpm, dpkg, pacman, apk, snap, flatpak),
	// Windows (ARP registry, choco, scoop, winget portable) and Nix on Linux
	// and macOS. The Nix scanner reads files only, so it takes the raw
	// executor.
	var systemPackageScans []model.SystemPackageScanResult
	browserTarget, _ := exec.LoggedInUser()
	nixReported := rungate.NixReported(deviceID)
	var nixPresent bool
	scanNix := func(ctx context.Context, existing map[string]bool) *model.SystemPackageScanResult {
		var scan *model.SystemPackageScanResult
		scan, nixPresent = detector.NewNixScanner(exec, log).Scan(ctx, browserTarget, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes, existing, nixReported)
		if scan != nil {
			systemPackageScans = append(systemPackageScans, *scan)
			log.Progress("  nix: %d packages in %dms", scan.PackagesCount, scan.ScanDurationMs)
		}
		return scan
	}

	if exec.GOOS() == model.PlatformLinux {
		phaseCtx, phaseCancel = startPhase(ctx, tracker, "syspkg_scan")
		log.Progress("Detecting system packages...")
		sysPkgDetector := detector.NewSystemPkgDetector(userExec)

		// Primary system PM (rpm, dpkg, pacman, or apk)
		primaryStart := time.Now()
		if pm, packages := sysPkgDetector.Detect(phaseCtx); pm != nil {
			log.Progress("  Found: %s v%s at %s", pm.Name, pm.Version, pm.Path)
			duration := time.Since(primaryStart).Milliseconds()
			if packages == nil {
				packages = []model.SystemPackage{}
			}
			systemPackageScans = append(systemPackageScans, model.SystemPackageScanResult{
				ScanType:       pm.Name,
				PackageManager: pm,
				Packages:       packages,
				PackagesCount:  len(packages),
				ScanDurationMs: duration,
			})
			log.Progress("  %s: %d packages in %dms", pm.Name, len(packages), duration)
		}

		// Additional PMs (snap, flatpak) — coexist with system PM
		for _, mgr := range sysPkgDetector.DetectAdditionalManagers(phaseCtx) {
			mgr := mgr
			log.Progress("  Found: %s v%s at %s", mgr.Name, mgr.Version, mgr.Path)
			start := time.Now()
			var packages []model.SystemPackage
			switch mgr.Name {
			case "snap":
				packages = sysPkgDetector.ListSnapPackages(phaseCtx)
			case "flatpak":
				packages = sysPkgDetector.ListFlatpakPackages(phaseCtx)
			}
			duration := time.Since(start).Milliseconds()
			if packages == nil {
				packages = []model.SystemPackage{}
			}
			systemPackageScans = append(systemPackageScans, model.SystemPackageScanResult{
				ScanType:       mgr.Name,
				PackageManager: &mgr,
				Packages:       packages,
				PackagesCount:  len(packages),
				ScanDurationMs: duration,
			})
			log.Progress("  %s: %d packages in %dms", mgr.Name, len(packages), duration)
		}

		if len(systemPackageScans) == 0 {
			log.Progress("  No system package managers found")
		}
		existing := map[string]bool{}
		for _, s := range systemPackageScans {
			for _, p := range s.Packages {
				existing[p.Name] = true
			}
		}
		scanNix(phaseCtx, existing)
		fmt.Fprintln(os.Stderr)
		endPhase(phaseCtx, phaseCancel, tracker, log, "syspkg_scan")
		postPhase()
		cp.complete(ctx, func(p *Payload) { p.SystemPackageScans = orEmpty(systemPackageScans) }, "syspkg_scan")
	} else if exec.GOOS() == model.PlatformWindows {
		phaseCtx, phaseCancel = startPhase(ctx, tracker, "syspkg_scan")
		log.Progress("Detecting system packages...")
		systemPackageScans = detector.NewWindowsPkgDetector(exec).Scan(phaseCtx)
		for _, s := range systemPackageScans {
			log.Progress("  %s: %d packages in %dms", s.ScanType, s.PackagesCount, s.ScanDurationMs)
		}
		fmt.Fprintln(os.Stderr)
		endPhase(phaseCtx, phaseCancel, tracker, log, "syspkg_scan")
		postPhase()
		cp.complete(ctx, func(p *Payload) { p.SystemPackageScans = orEmpty(systemPackageScans) }, "syspkg_scan")
	} else {
		// No phase here: the phase list is part of the payload, and a Mac
		// without Nix must upload what it did before.
		existing := map[string]bool{}
		for _, p := range brewFormulae {
			existing[p.Name] = true
		}
		for _, p := range brewCasks {
			existing[p.Name] = true
		}
		if scanNix(ctx, existing) == nil {
			log.Progress("System package scanning: skipped (macOS uses Homebrew)")
		}
		fmt.Fprintln(os.Stderr)
	}

	// Language runtime inventory (all platforms): every node/python/php/java/
	// go/ruby/deno/bun/dotnet install on disk, however it was installed.
	var runtimeScan *model.RuntimeScanResult
	if cfg.EnableRuntimeScan == nil || *cfg.EnableRuntimeScan {
		phaseCtx, phaseCancel = startPhase(ctx, tracker, "runtime_scan")
		log.Progress("Inventorying language runtimes...")
		runtimeScan = runtimeinv.ScanResult(phaseCtx, exec, tccSkipper)
		log.Progress("  Found %d runtime installs in %dms", runtimeScan.RuntimesCount, runtimeScan.ScanDurationMs)
		if runtimeScan.Truncated {
			log.Progress("  Runtime walk stopped early (entry budget or deadline); results are partial")
		}
		fmt.Fprintln(os.Stderr)
		endPhase(phaseCtx, phaseCancel, tracker, log, "runtime_scan")
		postPhase()
		cp.complete(ctx, func(p *Payload) { p.RuntimeScan = runtimeScan }, "runtime_scan")
	} else {
		log.Progress("Runtime inventory is DISABLED")
		fmt.Fprintln(os.Stderr)
	}

	// Node.js scanning
	npmEnabled := true
	if cfg.EnableNPMScan != nil {
		npmEnabled = *cfg.EnableNPMScan
	}

	var pkgManagers []model.PkgManager
	var globalPkgs []model.NodeScanResult
	var nodeProjects []model.NodeScanResult
	var nodeDiscovered []string
	var nodeScanMs int64

	if npmEnabled {
		phaseCtx, phaseCancel = startPhase(ctx, tracker, "node_scan")
		log.Progress("Node.js package scanning is ENABLED")

		log.Progress("Detecting Node.js package managers...")
		npmDetector := detector.NewNodePMDetector(userExec).WithLogger(log)
		pkgManagers = npmDetector.DetectManagers(phaseCtx)
		for _, pm := range pkgManagers {
			log.Progress("  Found: %s v%s at %s", pm.Name, pm.Version, pm.Path)
		}
		// Surface the empty-detector case explicitly. Previously this
		// printed nothing — a long blank between "Detecting Node.js
		// package managers..." and the next section, hiding the fact that
		// the per-project scans about to run would all ENOENT and produce
		// empty stdout records. The warning makes the root cause visible
		// at the agent level rather than requiring a diff of output.log
		// against a known-working device.
		if len(pkgManagers) == 0 {
			log.Warn("No Node.js package managers found on PATH — project discovery will still run but per-project package listing will be skipped")
		}
		fmt.Fprintln(os.Stderr)

		log.Progress("Scanning globally installed packages...")
		nodeScanner := detector.NewNodeScanner(exec, log, loggedInUsername).WithSkipper(tccSkipper)
		if !config.UseLegacyNodeScan {
			nodeScanner = nodeScanner.WithDiskScan(
				detector.NewNodeDistDetector(exec).WithSkipper(tccSkipper).WithLogger(log))
		}
		// Stream sub-progress so heartbeats show "project 12 of 47" /
		// "global: yarn" during the long-running node phase. Both
		// ScanGlobalPackages and ScanProjects share this hook.
		nodeScanner.ProgressHook = func(detail string) { tracker.UpdateDetail(detail) }
		globalPkgs = nodeScanner.ScanGlobalPackages(phaseCtx)
		log.Progress("  Found %d global package location(s)", len(globalPkgs))
		fmt.Fprintln(os.Stderr)

		log.Progress("Searching for Node.js projects...")
		scanStart := time.Now()
		var knownNPM map[string]time.Time
		if scanState != nil && !scanStateFullSync {
			knownNPM = make(map[string]time.Time, len(scanState.NPMProjects))
			for path, entry := range scanState.NPMProjects {
				knownNPM[path] = entry.LastVerifiedAt
			}
		}
		nodeProjects, nodeDiscovered = nodeScanner.ScanProjects(phaseCtx, searchDirs, knownNPM)
		if phaseCtx.Err() != nil && scanState != nil {
			nodeDiscovered = withKnownPaths(nodeDiscovered, scanState.NPMProjects)
		}
		nodeScanMs = time.Since(scanStart).Milliseconds()
		log.Progress("  Found %d Node.js projects", len(nodeProjects))
		log.Progress("  Scan duration: %dms", nodeScanMs)
		fmt.Fprintln(os.Stderr)
		endPhase(phaseCtx, phaseCancel, tracker, log, "node_scan")
		postPhase()
		cp.complete(ctx, func(p *Payload) {
			p.NodePkgManagers = pkgManagers
			p.NodeGlobalPackages = orEmpty(globalPkgs)
			p.NodeProjects = orEmpty(nodeProjects)
		}, "node_scan")
	} else {
		log.Progress("Node.js package scanning is DISABLED")
		fmt.Fprintln(os.Stderr)
	}

	if globalPkgs == nil {
		globalPkgs = []model.NodeScanResult{}
	}
	if nodeProjects == nil {
		nodeProjects = []model.NodeScanResult{}
	}
	if brewScans == nil {
		brewScans = []model.BrewScanResult{}
	}
	if pythonPkgManagers == nil {
		pythonPkgManagers = []model.PkgManager{}
	}
	if pythonGlobalPkgs == nil {
		pythonGlobalPkgs = []model.PythonScanResult{}
	}
	if pythonProjects == nil {
		pythonProjects = []model.ProjectInfo{}
	}
	if systemPackageScans == nil {
		systemPackageScans = []model.SystemPackageScanResult{}
	}

	// Collect skill and command metadata, hashes and recorded usage without
	// uploading definition contents. Scan info remains present for empty results.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "agent_skills_scan")
	log.Progress("Collecting AI agent skills...")
	skillsDetector := detector.NewSkillsDetector(userExec).WithSkipper(tccSkipper).WithAgentVersions(detector.AgentVersions(cliTools)).WithMCPAuth(mcpAuth).
		WithConfigAgents(detector.ConfigAgents(cliTools, ides))
	skillsResult := skillsDetector.DetectSkills(phaseCtx, collectProjectRoots(nodeProjects, pythonProjects), searchDirs)
	agentSkills, agentSkillScan := skillsResult.Skills, skillsResult.Info
	log.Progress("  Found %d agent skills across %d roots", len(agentSkills), len(agentSkillScan.RootsScanned))
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "agent_skills_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) {
		p.AgentSkills, p.AgentSkillScan = agentSkillsSection(agentSkills), agentSkillScan
	}, "agent_skills_scan")

	// Settings sources, posture keys and hooks per AI agent, read from the
	// project list the skills phase resolved.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "agent_config_scan")
	log.Progress("Collecting AI agent configuration...")
	skillsDetector.DetectAgentConfig(phaseCtx, &skillsResult)
	log.Progress("  Found configuration for %d agents", skillsResult.AgentConfig.AgentCount())
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "agent_config_scan")
	postPhase()
	// A nil report means the configuration was not read. It is never listed,
	// so the backend keeps the stored settings.
	if skillsResult.AgentConfig != nil {
		cp.complete(ctx, func(p *Payload) { p.AgentConfig = skillsResult.AgentConfig }, "agent_config_scan")
	}

	phaseCtx, phaseCancel = startPhase(ctx, tracker, "agent_plugins_scan")
	log.Progress("Collecting agent plugins...")
	if err := skillsDetector.DetectPlugins(phaseCtx, &skillsResult); err != nil {
		log.Warn("agent plugins scan failed: %v", err)
	}
	mcpConfigs = skillsResult.ReconcilePluginMCP(mcpConfigs)
	log.Progress("  Found %d agent plugins", skillsResult.Plugins.PluginCount())
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "agent_plugins_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) {
		p.MCPConfigs = mcpConfigs
		p.AgentPlugins = skillsResult.Plugins
		// The plugins phase set each skill's usage; uploads from here on carry
		// it, unless the skills phase itself was cut short.
		if !tracker.wasInterrupted("agent_skills_scan") {
			p.AgentSkills = agentSkillsSection(skillsResult.Skills)
		}
	}, "mcp_config_scan", "agent_plugins_scan")

	// Credential-location inventory — where this machine's developer tools keep
	// credentials, and how well guarded each location is. Exact paths and bounded
	// one-level listings only; project files come from the skills walk's own
	// listings, never a walk of its own; every read byte-capped. Full credentials
	// never leave the detector; tenant opt-in permits bounded key fragments.
	// A non-nil section always ships once the phase has run, because nil is the
	// only "did not run" signal a reader has
	// and a nil payload must never be readable as "this machine holds no
	// credentials".
	//
	// userExec (not exec): the account whose credentials this describes is the
	// logged-in developer, not the service profile an unattended deploy runs as.
	// The detector is built inside the callback so nothing is constructed when
	// the tenant has turned the phase off.
	credentialScan := collectCredentials(ctx, tracker, log, cfg.CredentialScanningDisabled,
		func(phaseCtx context.Context) *model.CredentialScanInfo {
			return credentials.New(userExec).WithSkipper(tccSkipper).
				WithProjects(skillsResult.CredentialCandidates).
				WithKeyFragments(cfg.CredentialKeyFragments).Detect(phaseCtx)
		}, postPhase)
	if !cfg.CredentialScanningDisabled {
		cp.complete(ctx, func(p *Payload) { p.CredentialScan = credentialScan }, "credentials_scan")
	}

	// Browser extension inventory — which extensions are installed in this
	// machine's browsers, whether they are enabled and why not, where they came
	// from, and what they are permitted to touch. The browsers' own state files
	// and nothing else: no browser is launched, no store is called, and the
	// browsers' databases (cookies, history, passwords) are never opened.
	//
	// The target account is passed explicitly and the phase declines when it is a
	// service identity: scanning the wrong home would find no browser and report
	// every one of them missing, which a reader honours by deleting the device's
	// real inventory. A nil section is that decline, and it must stay nil.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "browser_extensions_scan")
	log.Progress("Inventorying browser extensions...")
	browserExtensionScan := browserext.New(userExec).WithOSVersion(dev.OSVersion).WithSkipper(tccSkipper).Detect(phaseCtx, browserTarget)
	if browserExtensionScan == nil {
		log.Progress("  Skipped: no interactive user to describe")
	} else {
		log.Progress("  Found %d browser extensions across %d browsers",
			len(browserExtensionScan.Findings), len(browserExtensionScan.Browsers))
	}
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "browser_extensions_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.BrowserExtensionScan = browserExtensionScan }, "browser_extensions_scan")

	// Go modules and configuration, read statically: no go command, shell or
	// network. The raw executor is deliberate: UserAwareExecutor.Getenv sources
	// a login shell. browserTarget is reused so macOS-as-root does not probe
	// /dev/console again.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "go_scan")
	log.Progress("Collecting Go modules and configuration...")
	goInventory, goConfigAudit := detector.NewGoScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  Go: %d projects, %d cached modules, %d tools (inventory %s, config %s)",
		len(goInventory.Projects), len(goInventory.CachedModules), len(goInventory.InstalledTools), goInventory.Status, goConfigAudit.Status)
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "go_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.GoInventory, p.GoConfigAudit = goInventory, goConfigAudit }, "go_scan")

	// Rust packages and Cargo configuration, read statically the same way: no
	// cargo, rustc or git command, shell or network, and the raw executor.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "cargo_scan")
	log.Progress("Collecting Rust packages and Cargo configuration...")
	cargoInventory, cargoConfigAudit := detector.NewCargoScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  Rust: %d projects, %d packages (inventory %s, config %s)",
		len(cargoInventory.Projects), len(cargoInventory.Packages), cargoInventory.Status, cargoConfigAudit.Status)
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "cargo_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.CargoInventory, p.CargoConfigAudit = cargoInventory, cargoConfigAudit }, "cargo_scan")

	// Composer metadata uses the raw executor and the same developer as Go/Cargo.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "composer_scan")
	log.Progress("Collecting PHP packages and Composer configuration...")
	composerInventory, composerConfigAudit := detector.NewComposerScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  PHP: %d projects, %d package facts (inventory %s, config %s)", len(composerInventory.Projects), len(composerInventory.Packages), composerInventory.Status, composerConfigAudit.Status)
	endPhase(phaseCtx, phaseCancel, tracker, log, "composer_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.ComposerInventory, p.ComposerConfigAudit = composerInventory, composerConfigAudit }, "composer_scan")

	// NuGet metadata uses the raw executor and the same developer as Go/Cargo.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "nuget_scan")
	log.Progress("Collecting .NET packages and NuGet configuration...")
	nugetInventory, nugetConfigAudit := detector.NewNuGetScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  .NET: %d projects, %d package facts (inventory %s, config %s)", len(nugetInventory.Projects), len(nugetInventory.Packages), nugetInventory.Status, nugetConfigAudit.Status)
	endPhase(phaseCtx, phaseCancel, tracker, log, "nuget_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.NuGetInventory, p.NuGetConfigAudit = nugetInventory, nugetConfigAudit }, "nuget_scan")

	// Ruby metadata uses the raw executor and the same developer as Go/Cargo.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "ruby_scan")
	log.Progress("Collecting Ruby packages and RubyGems/Bundler configuration...")
	rubyInventory, rubyConfigAudit := detector.NewRubyScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  Ruby: %d projects, %d package facts (inventory %s, config %s)", len(rubyInventory.Projects), len(rubyInventory.Packages), rubyInventory.Status, rubyConfigAudit.Status)
	endPhase(phaseCtx, phaseCancel, tracker, log, "ruby_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.RubyInventory, p.RubyConfigAudit = rubyInventory, rubyConfigAudit }, "ruby_scan")

	// Conda metadata uses the raw executor and the same developer as Go/Cargo.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "conda_scan")
	log.Progress("Collecting Conda packages and configuration...")
	condaInventory, condaConfigAudit := detector.NewCondaScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  Conda: %d projects, %d package facts (inventory %s, config %s)", len(condaInventory.Projects), len(condaInventory.Packages), condaInventory.Status, condaConfigAudit.Status)
	endPhase(phaseCtx, phaseCancel, tracker, log, "conda_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.CondaInventory, p.CondaConfigAudit = condaInventory, condaConfigAudit }, "conda_scan")

	// Maven and Gradle metadata use the raw executor and the same developer as Go/Cargo.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "maven_scan")
	log.Progress("Collecting Java/JVM packages and configuration...")
	mavenInventory, mavenConfigAudit, gradleConfigAudit := detector.NewMavenScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  Java/JVM: %d projects, %d package facts (inventory %s, maven config %s, gradle config %s)", len(mavenInventory.Projects), len(mavenInventory.Packages), mavenInventory.Status, mavenConfigAudit.Status, gradleConfigAudit.Status)
	endPhase(phaseCtx, phaseCancel, tracker, log, "maven_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) {
		p.MavenInventory, p.MavenConfigAudit, p.GradleConfigAudit = mavenInventory, mavenConfigAudit, gradleConfigAudit
	}, "maven_scan")

	// SwiftPM and Xcode metadata use the raw executor and the same developer as Go/Cargo.
	phaseCtx, phaseCancel = startPhase(ctx, tracker, "swift_scan")
	log.Progress("Collecting Swift packages and configuration...")
	swiftInventory, swiftConfigAudit := detector.NewSwiftScanner(exec, log).Scan(phaseCtx, browserTarget, searchDirs, cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
	log.Progress("  Swift: %d projects, %d package facts (inventory %s, config %s)", len(swiftInventory.Projects), len(swiftInventory.Packages), swiftInventory.Status, swiftConfigAudit.Status)
	endPhase(phaseCtx, phaseCancel, tracker, log, "swift_scan")
	postPhase()
	cp.complete(ctx, func(p *Payload) { p.SwiftInventory, p.SwiftConfigAudit = swiftInventory, swiftConfigAudit }, "swift_scan")

	// npm + pip configuration audits — surface-only inventory of every
	// .npmrc and pip.conf on the host, plus the merged effective views
	// each tool would resolve. We use the user-aware executor so npm and
	// pip resolve through the logged-in user's PATH (catches nvm / fnm /
	// pyenv / asdf / brew installs that root's PATH wouldn't see).
	log.Progress("Auditing npm configuration...")
	npmrcLoggedIn, _ := exec.LoggedInUser()
	npmrcAudit := configaudit.NewNPMRCDetector(userExec).WithSkipper(tccSkipper).Detect(ctx, searchDirs, npmrcLoggedIn)
	log.Progress("  npm available: %v, files discovered: %d", npmrcAudit.Available, len(npmrcAudit.Files))
	fmt.Fprintln(os.Stderr)

	log.Progress("Auditing pip configuration...")
	pipAudit := configaudit.NewPipConfigDetector(userExec).Detect(ctx, npmrcLoggedIn)
	log.Progress("  pip available: %v, files discovered: %d, findings: %d", pipAudit.Available, len(pipAudit.Files), len(pipAudit.Findings))
	fmt.Fprintln(os.Stderr)

	log.Progress("Auditing pnpm configuration...")
	pnpmAudit := configaudit.NewPnpmDetector(userExec).WithSkipper(tccSkipper).Detect(ctx, searchDirs, npmrcLoggedIn)
	log.Progress("  pnpm available: %v, files discovered: %d", pnpmAudit.Available, len(pnpmAudit.Files))
	fmt.Fprintln(os.Stderr)

	log.Progress("Auditing bun configuration...")
	bunAudit := configaudit.NewBunDetector(userExec).WithSkipper(tccSkipper).WithLogger(log).Detect(ctx, searchDirs, npmrcLoggedIn)
	log.Progress("  bun available: %v, files discovered: %d", bunAudit.Available, len(bunAudit.Files))
	fmt.Fprintln(os.Stderr)

	log.Progress("Auditing yarn configuration...")
	yarnAudit := configaudit.NewYarnDetector(userExec).WithSkipper(tccSkipper).WithLogger(log).Detect(ctx, searchDirs, npmrcLoggedIn)
	log.Progress("  yarn available: %v (flavor=%s), files discovered: %d", yarnAudit.Available, yarnAudit.Flavor, len(yarnAudit.Files))
	fmt.Fprintln(os.Stderr)

	// Snapshot execution logs for the payload WITHOUT stopping capture, so the
	// upload that follows (and the completion lines) keep being recorded and
	// can ship in the final run-status log tail via postPhaseFinal below. The
	// payload itself can't contain the log of its own upload, so this snapshot
	// is "session so far" by design. The deferred capture.Finalize() does the
	// real teardown (restores os.Stderr) on return.
	//
	// Sync() first so lines logged right before this snapshot (the config-audit
	// block, ending at the yarn audit) are already in the ring — a fast run
	// otherwise outruns the async capture tee and truncates this log. The upload
	// path re-snapshots after the upload-intent lines (see uploadToS3); this drain
	// also covers the --telemetry-out dev dump below, which skips that re-snapshot.
	// Emit the resource-usage line before the snapshot so it ships inside
	// ExecutionLogs. This measures scan and audit work but not the upload
	// that follows — a payload cannot contain the log of its own upload.
	reportUsageOnce()
	// Logged before the execution log is captured so it reaches the
	// downloadable log; status_info carries the final value, which also
	// covers sleep during the upload itself.
	if s := tracker.Snapshot(); s.SleptMs > 0 {
		log.Progress("Note: system slept about %s during this run; reported durations exclude sleep",
			(time.Duration(s.SleptMs) * time.Millisecond).Round(time.Second))
	}

	capture.Sync()
	execLogsBase64 := capture.SnapshotBase64()
	endTime := time.Now()

	// Snapshot the final progress state right before we serialize. By this
	// point every analysis phase has been Finish()-ed so PhasesCompleted
	// holds the full list and CurrentPhase is empty — the upload itself
	// runs after this snapshot and is intentionally not tracked as a phase.
	finalStatusInfo := tracker.Snapshot()

	// Partition this run's scan output against state. When delta is enabled
	// (snap != nil), the payload below routes changed bodies to the legacy
	// slots and unchanged/removed projects to the new ref slots.
	snap := buildDeltaSnapshot(
		scanState, scanStateFullSync, npmEnabled, pythonEnabled,
		nodeProjects, nodeDiscovered, pythonProjects, pythonDiscovered,
		globalPkgs, pythonGlobalPkgs,
	)
	payloadNodeProjects := nodeProjects
	payloadNodeGlobals := globalPkgs
	payloadPythonProjects := pythonProjects
	payloadPythonGlobals := pythonGlobalPkgs
	schemaVersion := 0
	var npmUnchangedRefs []model.UnchangedProjectRef
	var npmRemovedRefs []model.RemovedProjectRef
	var npmGlobalsUnchangedRefs []model.UnchangedGlobalRef
	var pyUnchangedRefs []model.UnchangedProjectRef
	var pyRemovedRefs []model.RemovedProjectRef
	var pyGlobalsUnchangedRefs []model.UnchangedGlobalRef
	if snap != nil {
		schemaVersion = CurrentPayloadSchemaVersion
		payloadNodeProjects = snap.npmChanged
		payloadNodeGlobals = snap.npmGlobalsChanged
		payloadPythonProjects = snap.pyChanged
		payloadPythonGlobals = snap.pyGlobalsChanged
		npmUnchangedRefs = snap.npmUnchanged
		npmRemovedRefs = snap.npmRemoved
		npmGlobalsUnchangedRefs = snap.npmGlobalsUnchanged
		pyUnchangedRefs = snap.pyUnchanged
		pyRemovedRefs = snap.pyRemoved
		pyGlobalsUnchangedRefs = snap.pyGlobalsUnchanged
		log.Debug("delta payload: npm(changed=%d unchanged=%d removed=%d globals_changed=%d globals_unchanged=%d) python(changed=%d unchanged=%d removed=%d globals_changed=%d globals_unchanged=%d) full_sync=%v",
			len(payloadNodeProjects), len(npmUnchangedRefs), len(npmRemovedRefs), len(payloadNodeGlobals), len(npmGlobalsUnchangedRefs),
			len(payloadPythonProjects), len(pyUnchangedRefs), len(pyRemovedRefs), len(payloadPythonGlobals), len(pyGlobalsUnchangedRefs),
			scanStateFullSync)
	}

	// A run inside a WSL distro identifies itself by its host + distro pair.
	// Its own identity is unusable: the hostname is the Windows host's, and a
	// minimal or WSL1 distro has no machine-id, so dev.SerialNumber reads
	// "unknown" and every such distro would collide on one record.
	//
	// Otherwise device_id is the resolved identity (configured template or the
	// machine id) while serial_number stays the machine identity, so a rebuilt
	// virtual desktop that keeps its configured identity still reports the
	// hardware change.
	deviceIdentity, identitySource := payloadIdentity(dev, wslGuest)
	if wslGuest != nil {
		log.Progress("WSL guest: distro %s on host %s — device id %s",
			wslGuest.DistroID, wslGuest.HostDeviceID, deviceIdentity)
	}

	// Build payload
	payload := &Payload{
		PayloadSchemaVersion: schemaVersion,
		CustomerID:           config.CustomerID,
		DeviceIDSource:       identitySource,
		DeviceIDTemplate:     dev.DeviceIDTemplate,
		DeviceTag:            dev.DeviceTag,
		Virtualization:       dev.Virtualization,
		WSL:                  dev.WSL,
		WSLGuest:             wslGuest,
		AgentVersion:         buildinfo.Version,
		CollectedAt:          endTime.Unix(),

		InvocationMethod: invocationMethod,
		StatusInfo:       &finalStatusInfo,
		StartID:          containerStartID(),
		CheckpointSeq:    cp.finalSeq(),

		IDEExtensions:        extensions,
		IDEInstallations:     ides,
		NodePkgManagers:      pkgManagers,
		NodeGlobalPackages:   payloadNodeGlobals,
		NodeProjects:         payloadNodeProjects,
		BrewPkgManager:       brewPkgMgr,
		BrewScans:            brewScans,
		BrewFormulae:         brewFormulae,
		BrewCasks:            brewCasks,
		PythonPkgManagers:    pythonPkgManagers,
		PythonGlobalPackages: payloadPythonGlobals,
		PythonProjects:       payloadPythonProjects,

		NodeProjectsUnchanged:   npmUnchangedRefs,
		NodeProjectsRemoved:     npmRemovedRefs,
		NodeGlobalsUnchanged:    npmGlobalsUnchangedRefs,
		PythonProjectsUnchanged: pyUnchangedRefs,
		PythonProjectsRemoved:   pyRemovedRefs,
		PythonGlobalsUnchanged:  pyGlobalsUnchangedRefs,
		SystemPackageScans:      systemPackageScans,
		RuntimeScan:             runtimeScan,
		AIAgents:                allAI,
		MCPConfigs:              mcpConfigs,
		NPMRCAudit:              &npmrcAudit,
		PipAudit:                &pipAudit,
		RuleScan:                ruleScan,
		PnpmAudit:               &pnpmAudit,
		BunAudit:                &bunAudit,
		YarnAudit:               &yarnAudit,
		AgentSkills:             agentSkills,
		AgentSkillScan:          agentSkillScan,
		AgentPlugins:            skillsResult.Plugins,
		AgentConfig:             skillsResult.AgentConfig,
		CredentialScan:          credentialScan,
		BrowserExtensionScan:    browserExtensionScan,
		GoInventory:             goInventory,
		GoConfigAudit:           goConfigAudit,
		CargoInventory:          cargoInventory,
		CargoConfigAudit:        cargoConfigAudit,
		ComposerInventory:       composerInventory,
		ComposerConfigAudit:     composerConfigAudit,
		NuGetInventory:          nugetInventory,
		NuGetConfigAudit:        nugetConfigAudit,
		RubyInventory:           rubyInventory,
		RubyConfigAudit:         rubyConfigAudit,
		CondaInventory:          condaInventory,
		CondaConfigAudit:        condaConfigAudit,
		MavenInventory:          mavenInventory,
		MavenConfigAudit:        mavenConfigAudit,
		GradleConfigAudit:       gradleConfigAudit,
		SwiftInventory:          swiftInventory,
		SwiftConfigAudit:        swiftConfigAudit,

		ExecutionLogs: &ExecutionLogs{
			OutputBase64: execLogsBase64,
			StartTime:    startTime.Unix(),
			EndTime:      endTime.Unix(),
			ExitCode:     0,
			AgentVersion: buildinfo.Version,
		},

		PerformanceMetrics: &PerformanceMetrics{
			ExtensionsCount:       len(extensions),
			NodePackagesScanMs:    nodeScanMs,
			NodeGlobalPkgsCount:   len(globalPkgs),
			NodeProjectsCount:     len(nodeProjects),
			BrewFormulaeCount:     len(brewFormulae),
			BrewCasksCount:        len(brewCasks),
			PythonGlobalPkgsCount: len(pythonGlobalPkgs),
			PythonProjectsCount:   len(pythonProjects),
			SystemPackagesCount:   totalSystemPackagesCount(systemPackageScans),
			RuntimesCount:         runtimeScanCount(runtimeScan),
			AgentSkillsCount:      len(agentSkills),
			AgentPluginsCount:     skillsResult.Plugins.PluginCount(),
		},
	}

	// A scan cut short by a phase budget or the scan deadline still uploads
	// what it has. When the run's backend accepts partial uploads (cp is not
	// nil), the upload says so: partial, with only the sections that were
	// collected, so the backend keeps its stored copy of the others. Any
	// other scan uploads exactly as before.
	partialFinal := false
	if ctx.Err() != nil || tracker.interruptedSectionPhase() {
		partialFinal = cp.markTruncated(payload)
		if partialFinal {
			log.Warn("scan was cut short: uploading %d completed section(s) as a partial upload (%s)",
				len(payload.CompletedSections), partialReasonScanDeadline)
		}
	}

	// A legacy upload may replace the backend inventory that old delta refs
	// point at. Invalidate that baseline BEFORE uploading, including failed or
	// ambiguous uploads; the next delta run must establish a fresh baseline.
	// A file Invalidate can't touch is unwritable, and state.Load refuses
	// those, so this upload need not be withheld. A partial final upload
	// invalidates it too: it never carries the delta sections (see withhold),
	// so it is no baseline for the next delta scan.
	if snap == nil || partialFinal {
		if err := state.Invalidate(paths.ScanStateFile()); err != nil {
			log.Warn("scan-state: could not invalidate before full upload (%v) — proceeding", err)
		}
	}

	// Dev-only offline harness: dump the assembled Payload to a local
	// file and skip the upload + run-status notify entirely. This is exactly
	// the inner JSON process-uploaded sees after gunzip, so it doubles as a
	// backend ingestion fixture. Never set in production (zero impact when
	// the flag/env var is unset).
	payload.applyDevice(dev, deviceID, deviceIdentity)

	if cfg.TelemetryOutFile != "" {
		if err := writeTelemetryFile(cfg.TelemetryOutFile, payload); err != nil {
			log.Error("telemetry-out: %v", err)
			return err
		}
		log.Progress("telemetry written to %s (upload skipped)", cfg.TelemetryOutFile)
		// Treat a successful local dump as a successful upload for the
		// purposes of scan-state persistence so dev/stress-test runs
		// produce comparable second-run behavior to a real upload.
		if snap != nil {
			if err := commitDeltaSnapshot(scanState, snap, scanStatePath, executionID, buildinfo.Version); err != nil {
				log.Warn("scan-state: save failed (%v) — next run will full-sync", err)
			} else {
				log.Debug("scan-state: saved %s (telemetry-out mode)", scanStatePath)
			}
		}
		// Same rationale for the run-gate stamp: the dev harness should show
		// the same second-invocation gating behavior as a real upload.
		if err := rungate.StampLastFullRun(deviceID, dev.SerialNumber, time.Now()); err != nil {
			log.Debug("run-gate: could not stamp last full run: %v", err)
		}
		recordNix(log, deviceID, dev.SerialNumber, nixReported, nixPresent, ingestProcessed)
		return nil
	}

	// Upload to S3 — tracked as the final phase. The Payload's StatusInfo
	// above is intentionally snapshotted *before* this phase starts (the
	// payload can't describe its own upload), so this phase only appears
	// on the run-status row via heartbeats and the post-upload progress
	// post below.
	// Upload deliberately roots on runCtx (no scan deadline) so partial
	// data still ships when the scan deadline trips earlier. We still
	// apply the per-phase telemetry_upload budget on top so the upload
	// itself cannot wedge the agent indefinitely.
	if !cp.claimFinal() {
		// A signal took this scan's last upload; the signal goroutine ends
		// the process once it lands.
		<-flushDone
		return errSignalFlushed
	}
	phaseCtx, phaseCancel = startPhase(runCtx, tracker, "telemetry_upload")
	log.Progress("Requesting upload URL from backend...")
	ingest, uploadErr := uploadToS3(phaseCtx, log, payload, executionID, tracker, capture)
	// A failed upload is ingestUnknown: the payload may have landed before
	// the notify failed.
	// A partial upload cannot acknowledge a Nix change when the backend
	// keeps its previous system-package inventory.
	if !partialFinal || slices.Contains(payload.CompletedSections, "syspkg_scan") {
		recordNix(log, deviceID, dev.SerialNumber, nixReported, nixPresent, ingest)
	}
	if uploadErr != nil {
		endPhase(phaseCtx, phaseCancel, tracker, log, "telemetry_upload")
		// Force-attach a final tail capturing the upload-failure output before
		// returning. The deferred failure report carries no status_info (and so
		// can't ship a tail itself); this progress upsert lands the tail on the
		// row, which the subsequent "failed" transition preserves.
		postPhaseFinal()
		return fmt.Errorf("uploading telemetry: %w", uploadErr)
	}
	endPhase(phaseCtx, phaseCancel, tracker, log, "telemetry_upload")

	if snap != nil && ingest == ingestRejected {
		// Leaving scan-state uncommitted keeps our predecessor identity aligned
		// with what the backend actually holds, so the next run re-sends the same
		// refs rather than claiming an upload the backend discarded.
		log.Warn("scan-state: backend rejected the payload — not advancing scan state")
	} else if snap != nil && !partialFinal {
		if err := commitDeltaSnapshot(scanState, snap, scanStatePath, executionID, buildinfo.Version); err != nil {
			log.Warn("scan-state: save failed (%v) — next run will full-sync", err)
		} else {
			log.Debug("scan-state: saved %s", scanStatePath)
		}
	}

	// Record the completed full run for the run gate. Best-effort by
	// contract: a missing stamp only means the next gated invocation runs.
	if err := rungate.StampLastFullRun(deviceID, dev.SerialNumber, time.Now()); err != nil {
		log.Debug("run-gate: could not stamp last full run: %v", err)
	}

	fmt.Fprintln(os.Stderr)
	log.Progress("Telemetry collection completed successfully")
	tccSkipper.LogHits(log.Debug)

	// Final progress post — AFTER the upload and the completion lines above —
	// with a forced fresh tail (bypassing the throttle) so the run-status row's
	// log tail includes them. Without this the last lines after the upload are
	// skipped. Capture is still live; the deferred capture.Finalize() restores
	// os.Stderr on return, after the phase-post worker has drained this snapshot.
	postPhaseFinal()
	return nil
}

// payloadIdentity is the serial_number and device_id_source the payload
// carries. A run inside a WSL distro identifies itself by its host + distro
// pair; otherwise it is the machine identity and the resolved source.
func payloadIdentity(dev model.Device, wslGuest *model.WSLGuest) (identity, source string) {
	if wslGuest != nil {
		return wslguest.DeviceID(wslGuest.HostDeviceID, wslGuest.DistroID), "wsl_guest"
	}
	return dev.SerialNumber, dev.DeviceIDSource
}

// recordNix remembers whether this upload found Nix, in delta and
// full-snapshot runs alike, when that changed. Only a processed upload
// confirms a removal: a queued or failed one may not land, and a rejected one
// never did, so the empty nix scan is sent again next run. Any upload not
// rejected, failed ones included, records Nix as found, which at worst
// repeats one empty scan.
func recordNix(log *progress.Logger, deviceID, machineID string, reported, present bool, ingest ingestStatus) {
	if present == reported || ingest == ingestRejected || !present && ingest != ingestProcessed {
		return
	}
	if err := rungate.RecordNix(deviceID, machineID, present); err != nil {
		log.Debug("run-gate: could not record nix state: %v", err)
	}
}

// writeTelemetryFile marshals the assembled Payload to PATH as indented JSON
// (mode 0600). It backs the dev-only --telemetry-out flow: the file is
// exactly the inner JSON the backend's process-uploaded sees after gunzip, so
// it doubles as a backend ingestion fixture.
func writeTelemetryFile(path string, payload *Payload) error {
	out, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return fmt.Errorf("telemetry-out: marshal payload: %w", err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return fmt.Errorf("telemetry-out: write payload: %w", err)
	}
	return nil
}

// decodeBase64OrRaw returns the bytes decoded from a standard base64 string,
// falling back to the raw string bytes when the input isn't valid base64.
func decodeBase64OrRaw(s string) []byte {
	decoded, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return []byte(s)
	}
	return decoded
}

func runtimeScanCount(r *model.RuntimeScanResult) int {
	if r == nil {
		return 0
	}
	return r.RuntimesCount
}

func totalSystemPackagesCount(scans []model.SystemPackageScanResult) int {
	total := 0
	for _, s := range scans {
		total += s.PackagesCount
	}
	return total
}

// agentSkillsSection is the agent_skills_scan section as the checkpointer
// keeps it: a copy of the skill elements. The plugins phase that follows
// writes each skill's Usage in place (associateSkillUsage), while a signal
// upload may be marshalling the section on another goroutine.
func agentSkillsSection(skills []model.AgentSkill) []model.AgentSkill {
	return slices.Clone(skills)
}

// collectProjectRoots flattens the enterprise node and python project lists
// into a deduplicated []string of project roots for the skills detector's
// per-project discovery. NodeScanResult.ProjectPath is already a project root;
// python ProjectInfo.Path is the venv directory, so it is mapped up to its
// parent — skills live under <project>/.claude/skills, not <venv>/.claude/skills.
// Empties are dropped and first occurrence wins. The skills detector re-resolves,
// re-dedupes and sorts internally, so ordering here is immaterial.
func collectProjectRoots(nodeProjects []model.NodeScanResult, pythonProjects []model.ProjectInfo) []string {
	seen := map[string]bool{}
	var out []string
	add := func(p string) {
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, n := range nodeProjects {
		add(n.ProjectPath)
	}
	for _, p := range pythonProjects {
		// Guard the empty case: filepath.Dir("") == ".", which would inject a bogus
		// "." root. Non-empty venv paths map up one level to the project root.
		if p.Path == "" {
			continue
		}
		add(filepath.Dir(p.Path))
	}
	return out
}

// ingestStatus is what the backend's process-uploaded response claims about the
// payload we just handed it. The endpoint only enqueues, so "queued" proves
// nothing about persistence and must stay indistinguishable from no answer at
// all — a backend that never adopts the richer values keeps today's behaviour.
type ingestStatus int

const (
	// ingestUnknown = queued, absent, or unparseable. The payload may or may not
	// have been persisted.
	ingestUnknown ingestStatus = iota
	// ingestProcessed = the backend persisted the payload.
	ingestProcessed
	// ingestRejected = the backend will not persist the payload, so the snapshot
	// it describes was never stored.
	ingestRejected
)

// maxNotifyResponseBytes caps the notify body we read. It is a status envelope,
// not data.
const maxNotifyResponseBytes = 4 << 10

func parseIngestStatus(body []byte) ingestStatus {
	var resp struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return ingestUnknown
	}
	switch resp.Status {
	case "processed", "ingested":
		return ingestProcessed
	case "failed", "rejected":
		return ingestRejected
	default:
		return ingestUnknown
	}
}

type uploadURLResponse struct {
	UploadURL string `json:"upload_url"`
	S3Key     string `json:"s3_key"`
}

// uploadURLAttempts bounds retries of the upload-URL request. The endpoint
// only presigns a key, so repeating it is safe; without a retry one dropped
// connection discards the whole scan.
const uploadURLAttempts = 3

// requestUploadURL asks the backend for a presigned S3 URL, retrying transport
// errors, 5xx and unreadable bodies. A 4xx is terminal.
func requestUploadURL(ctx context.Context, log *progress.Logger, client *http.Client, endpoint string, reqBody []byte) (uploadURLResponse, error) {
	var lastErr error
	attempt := 1
	for ; attempt <= uploadURLAttempts; attempt++ {
		urlResp, retryable, err := requestUploadURLOnce(ctx, log, client, endpoint, reqBody)
		if err == nil {
			return urlResp, nil
		}
		lastErr = err
		if !retryable || attempt == uploadURLAttempts {
			break
		}
		backoff := time.Duration(attempt) * s3UploadBackoffUnit
		log.Warn("upload URL attempt %d/%d failed (%v); retrying in %s...", attempt, uploadURLAttempts, err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return uploadURLResponse{}, ctx.Err()
		}
	}
	return uploadURLResponse{}, fmt.Errorf("%w (attempt %d/%d)", lastErr, attempt, uploadURLAttempts)
}

func requestUploadURLOnce(ctx context.Context, log *progress.Logger, client *http.Client, endpoint string, reqBody []byte) (uploadURLResponse, bool, error) {
	var urlResp uploadURLResponse
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return urlResp, false, fmt.Errorf("creating upload URL request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+config.APIKey)
	req.Header.Set("X-Agent-Version", buildinfo.Version)

	resp, err := client.Do(req)
	if err != nil {
		return urlResp, ctx.Err() == nil, fmt.Errorf("requesting upload URL [%s]: %w", requestErrorCode(req, err), err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxNotifyResponseBytes))
		return urlResp, resp.StatusCode >= 500, fmt.Errorf("requesting upload URL [%s]: HTTP %d", httpStatusCode(resp.StatusCode), resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&urlResp); err != nil {
		return urlResp, true, fmt.Errorf("decoding upload URL response [%s]: %w", codeBadResponse, err)
	}

	log.Debug("upload URL response: status=%d s3_key=%q url_len=%d", resp.StatusCode, urlResp.S3Key, len(urlResp.UploadURL))

	if urlResp.UploadURL == "" {
		return urlResp, false, fmt.Errorf("empty upload URL in response [%s]", codeBadResponse)
	}
	return urlResp, true, nil
}

func uploadToS3(ctx context.Context, log *progress.Logger, payload *Payload, executionID string, tracker *PhaseTracker, capture *LogCapture) (ingestStatus, error) {
	// updateDetail forwards sub-progress to the heartbeat goroutine via the
	// tracker. Tolerates nil so the function stays callable from tests that
	// don't supply a tracker.
	updateDetail := func(detail string) {
		if tracker != nil {
			tracker.UpdateDetail(detail)
		}
	}

	updateDetail("compressing payload")
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return ingestUnknown, fmt.Errorf("marshaling payload: %w", err)
	}

	// Gzip-compress the payload before upload. The backend signals support by
	// honoring is_compressed=true on the upload-URL request and appending .gz
	// to the S3 key, which tells GetTelemetryFromS3 to decompress on read.
	compressedPayload, err := gzipBytes(payloadJSON)
	if err != nil {
		return ingestUnknown, fmt.Errorf("compressing payload: %w", err)
	}
	updateDetail("requesting upload URL")

	// Request upload URL
	reqBody, _ := json.Marshal(map[string]any{
		"device_id":     payload.DeviceID,
		"is_compressed": true,
	})

	uploadURLEndpoint := fmt.Sprintf("%s/v1/%s/developer-mdm-agent/telemetry/upload-url",
		config.APIEndpoint, config.CustomerID)

	client := &http.Client{Timeout: 30 * time.Second}
	urlResp, err := requestUploadURL(ctx, log, client, uploadURLEndpoint, reqBody)
	if err != nil {
		return ingestUnknown, err
	}

	// Upload payload to S3 with retry. Content-Type stays application/json to
	// match the presigned URL's signed headers — the body is gzipped JSON bytes.
	log.Progress("Uploading telemetry to S3 (%d bytes)...", len(compressedPayload))

	// Re-capture execution logs so the downloadable payload log includes the
	// upload-intent lines just logged ("Requesting upload URL...", "Uploading
	// telemetry to S3 (N bytes)..."). These are the last lines before the PUT;
	// the payload can't record its own PUT result, so capture stops here. Sync()
	// drains the async capture tee so those lines are already in the buffer when
	// we snapshot — a fast (disk-scan) run otherwise outruns the tee and the log
	// cuts off at the previous phase. Best-effort: a re-marshal error keeps the
	// original body so log capture never blocks the upload. The re-marshalled
	// body is a hair larger than the N just logged, which is cosmetic.
	if capture != nil && payload.ExecutionLogs != nil {
		capture.Sync()
		payload.ExecutionLogs.OutputBase64 = capture.SnapshotBase64()
		// The re-snapshot extends the log past the original end time (set at the
		// pre-upload payload build), so bump EndTime to match the last captured
		// byte — keeps execution_logs.end_time consistent with the embedded log
		// instead of trailing it by the upload-prep window.
		payload.ExecutionLogs.EndTime = time.Now().Unix()
		if rebuilt, mErr := json.Marshal(payload); mErr == nil {
			if regz, zErr := gzipBytes(rebuilt); zErr == nil {
				payloadJSON = rebuilt
				compressedPayload = regz
			}
		}
	}

	s3Client := &http.Client{Timeout: s3PutAttemptTimeout}
	const maxRetries = 3
	backoffUnit := s3UploadBackoffUnit
	uploaded := false
	var lastFailure string
	for attempt := 1; attempt <= maxRetries; attempt++ {
		updateDetail(fmt.Sprintf("uploading to S3 (attempt %d/%d, %d KiB)", attempt, maxRetries, len(compressedPayload)/1024))
		uploadStart := time.Now()
		putReq, reqErr := http.NewRequestWithContext(ctx, http.MethodPut, urlResp.UploadURL, bytes.NewReader(compressedPayload))
		if reqErr != nil {
			return ingestUnknown, fmt.Errorf("creating S3 PUT request: %w", reqErr)
		}
		putReq.Header.Set("Content-Type", "application/json")

		putResp, putErr := s3Client.Do(putReq)
		elapsed := time.Since(uploadStart)
		if putErr != nil {
			log.Debug("s3 PUT attempt %d/%d: error=%v elapsed=%s", attempt, maxRetries, putErr, elapsed)
			lastFailure = fmt.Sprintf("S3 PUT error [%s]: %v", requestErrorCode(putReq, putErr), putErr)
		} else {
			log.Debug("s3 PUT attempt %d/%d: status=%d elapsed=%s payload_bytes=%d", attempt, maxRetries, putResp.StatusCode, elapsed, len(payloadJSON))
		}

		if putErr == nil && putResp.StatusCode == http.StatusOK {
			// A real S3 PUT response always carries x-amz-request-id and
			// x-amz-id-2. If both are missing, the response did not
			// originate from AWS — typically a TLS-inspecting proxy or
			// outbound-filtering firewall has terminated the connection
			// and synthesized a success without forwarding the body. Ask
			// the backend whether the object actually landed in S3 before
			// trusting this 200.
			reqID := putResp.Header.Get("x-amz-request-id")
			id2 := putResp.Header.Get("x-amz-id-2")
			proxyHint := putResp.Header.Get("Server")
			_, _ = io.Copy(io.Discard, putResp.Body)
			_ = putResp.Body.Close()

			if reqID != "" || id2 != "" {
				log.Progress("Uploaded to S3 in %s", elapsed)
				uploaded = true
				break
			}

			log.Warn("S3 PUT returned 200 without AWS request id headers (Server=%q) — verifying with backend", proxyHint)
			result, reason := checkUploadInS3(ctx, log, client, urlResp.S3Key, payload.DeviceID)
			switch result {
			case uploadCheckConfirmed:
				log.Progress("Uploaded to S3 in %s (verified by backend)", elapsed)
				uploaded = true
			case uploadCheckUnsupported:
				// Backend predates confirm-upload — we can't verify, so
				// trust the 200 for compatibility. The notify endpoint's
				// own precheck is the remaining safety net.
				log.Debug("backend does not support confirm-upload; proceeding on the 200 alone")
				log.Progress("Uploaded to S3 in %s", elapsed)
				uploaded = true
			case uploadCheckMissing:
				lastFailure = fmt.Sprintf("backend confirmed the object is not in S3 (reason=%s)", reason)
			case uploadCheckIndeterminate:
				lastFailure = "backend could not verify the upload"
			}
			if uploaded {
				break
			}
		} else if putResp != nil {
			_, _ = io.Copy(io.Discard, putResp.Body)
			_ = putResp.Body.Close()
			lastFailure = fmt.Sprintf("S3 PUT returned status %d [%s]", putResp.StatusCode, httpStatusCode(putResp.StatusCode))
		}

		if attempt == maxRetries {
			break
		}

		backoff := time.Duration(attempt) * backoffUnit
		log.Warn("S3 upload attempt %d/%d failed (%s); retrying in %s...", attempt, maxRetries, lastFailure, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return ingestUnknown, ctx.Err()
		}
	}

	if !uploaded {
		return ingestUnknown, fmt.Errorf("telemetry upload failed after %d attempts: %s (payload: %d bytes) — the network may be intercepting outbound traffic to S3 (TLS-inspecting proxy, DLP appliance, or outbound firewall)",
			maxRetries, lastFailure, len(compressedPayload))
	}

	// Notify backend
	updateDetail("notifying backend")
	log.Progress("Notifying backend of upload...")
	notifyBody, _ := json.Marshal(map[string]string{
		"s3_key":       urlResp.S3Key,
		"device_id":    payload.DeviceID,
		"execution_id": executionID,
	})

	notifyEndpoint := fmt.Sprintf("%s/v1/%s/developer-mdm-agent/telemetry/process-uploaded",
		config.APIEndpoint, config.CustomerID)

	notifyStatus, notifyBodyBytes, err := notifyUploaded(ctx, log, client, notifyEndpoint, notifyBody)
	if err != nil {
		return ingestUnknown, err
	}
	status := parseIngestStatus(notifyBodyBytes)
	log.Progress("Backend processing initiated (HTTP %d)", notifyStatus)

	return status, nil
}

// notifyAttempts bounds the process-uploaded call: one retry on transport
// error or 5xx so a blip after a successful PUT doesn't discard the scan.
const notifyAttempts = 2

// notifyUploaded tells the backend the payload is in S3 and returns the
// response status and body.
func notifyUploaded(ctx context.Context, log *progress.Logger, client *http.Client, endpoint string, body []byte) (int, []byte, error) {
	for attempt := 1; ; attempt++ {
		code, respBody, retryable, err := notifyUploadedOnce(ctx, log, client, endpoint, body)
		if err == nil || !retryable || attempt == notifyAttempts {
			return code, respBody, err
		}
		backoff := time.Duration(attempt) * s3UploadBackoffUnit
		log.Warn("notify attempt %d/%d failed (%v); retrying in %s...", attempt, notifyAttempts, err, backoff)
		select {
		case <-time.After(backoff):
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		}
	}
}

func notifyUploadedOnce(ctx context.Context, log *progress.Logger, client *http.Client, endpoint string, body []byte) (int, []byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, false, fmt.Errorf("creating notify request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+config.APIKey)
	req.Header.Set("X-Agent-Version", buildinfo.Version)

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, ctx.Err() == nil, fmt.Errorf("notifying backend: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxNotifyResponseBytes))
	log.Debug("notify backend: status=%d body=%q", resp.StatusCode, respBody)

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return resp.StatusCode, nil, resp.StatusCode >= 500, fmt.Errorf("backend notification failed with status %d", resp.StatusCode)
	}
	return resp.StatusCode, respBody, false, nil
}

// uploadCheckResult is the four-valued answer the agent gets back when it
// asks the backend whether a PUT'd s3_key actually landed in S3.
type uploadCheckResult int

const (
	// uploadCheckConfirmed = backend HEAD'd the object and it exists.
	uploadCheckConfirmed uploadCheckResult = iota
	// uploadCheckMissing = backend HEAD'd the object and it does not exist.
	uploadCheckMissing
	// uploadCheckUnsupported = backend predates the confirm-upload route
	// (HTTP 404). We can't verify; for compatibility callers should trust
	// the original PUT response.
	uploadCheckUnsupported
	// uploadCheckIndeterminate = transient failure (5xx, transport error,
	// parse error). The answer is unknown; callers should retry.
	uploadCheckIndeterminate
)

// checkUploadInS3 calls the backend's /telemetry/confirm-upload endpoint
// and translates the response into a uploadCheckResult. On
// uploadCheckMissing the second return value carries the backend's
// reason string (e.g. "object_not_found").
func checkUploadInS3(ctx context.Context, log *progress.Logger, client *http.Client, s3Key, deviceID string) (uploadCheckResult, string) {
	log.Progress("Confirming upload reached S3...")

	body, _ := json.Marshal(map[string]string{
		"s3_key":    s3Key,
		"device_id": deviceID,
	})
	endpoint := fmt.Sprintf("%s/v1/%s/developer-mdm-agent/telemetry/confirm-upload",
		config.APIEndpoint, config.CustomerID)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		log.Warn("confirm-upload: request build failed: %v", err)
		return uploadCheckIndeterminate, ""
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+config.APIKey)
	req.Header.Set("X-Agent-Version", buildinfo.Version)

	resp, err := client.Do(req)
	if err != nil {
		log.Warn("confirm-upload: request failed: %v", err)
		return uploadCheckIndeterminate, ""
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		return uploadCheckUnsupported, ""
	}
	if resp.StatusCode != http.StatusOK {
		log.Warn("confirm-upload: HTTP %d", resp.StatusCode)
		_, _ = io.Copy(io.Discard, resp.Body)
		return uploadCheckIndeterminate, ""
	}

	var result struct {
		Uploaded  bool   `json:"uploaded"`
		SizeBytes int64  `json:"size_bytes"`
		Reason    string `json:"reason"`
		S3Key     string `json:"s3_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		log.Warn("confirm-upload: malformed response: %v", err)
		return uploadCheckIndeterminate, ""
	}

	if result.Uploaded {
		log.Debug("confirm-upload: backend reports object present (%d bytes)", result.SizeBytes)
		return uploadCheckConfirmed, ""
	}
	reason := result.Reason
	if reason == "" {
		reason = "unknown"
	}
	return uploadCheckMissing, reason
}

// gzipBytes returns a gzip-compressed copy of the input bytes.
func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(data); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func resolveSearchDirs(exec executor.Executor, dirs []string) []string {
	resolved := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d == "$HOME" {
			if u, err := exec.LoggedInUser(); err == nil {
				d = u.HomeDir
			} else if u, err := exec.CurrentUser(); err == nil {
				// No console user (issue #63): still expand to *some* home
				// or the literal "$HOME" would propagate downstream.
				d = u.HomeDir
			}
		}
		resolved = append(resolved, d)
	}
	return resolved
}

func ideDisplayName(ideType string) string {
	switch ideType {
	case "vscode":
		return "Visual Studio Code"
	case "cursor":
		return "Cursor"
	case "windsurf":
		return "Windsurf"
	case "antigravity":
		return "Antigravity"
	case "zed":
		return "Zed"
	case "claude_desktop":
		return "Claude"
	case "microsoft_copilot_desktop":
		return "Microsoft Copilot"
	case "intellij_idea":
		return "IntelliJ IDEA"
	case "intellij_idea_ce":
		return "IntelliJ IDEA CE"
	case "pycharm":
		return "PyCharm"
	case "pycharm_ce":
		return "PyCharm CE"
	case "webstorm":
		return "WebStorm"
	case "goland":
		return "GoLand"
	case "rider":
		return "Rider"
	case "phpstorm":
		return "PhpStorm"
	case "rubymine":
		return "RubyMine"
	case "clion":
		return "CLion"
	case "datagrip":
		return "DataGrip"
	case "fleet":
		return "Fleet"
	case "android_studio":
		return "Android Studio"
	case "eclipse":
		return "Eclipse"
	case "xcode":
		return "Xcode"
	default:
		return ideType
	}
}

// collectCredentials runs the credential-location phase, or nothing at all when
// the tenant has turned credential scanning off: no detector, no shell probe for
// relocating variables, no file opened, no phase recorded, and a nil result so
// the credential_scan key is absent from the upload. Other inventory is
// unaffected. detect is the detector call itself, passed in so the guard can be
// exercised without touching the filesystem.
func collectCredentials(ctx context.Context, tracker *PhaseTracker, log *progress.Logger, disabled bool,
	detect func(context.Context) *model.CredentialScanInfo, postPhase func()) *model.CredentialScanInfo {
	if disabled {
		return nil
	}
	phaseCtx, phaseCancel := startPhase(ctx, tracker, "credentials_scan")
	log.Progress("Inventorying credential locations...")
	result := detect(phaseCtx)
	log.Progress("  Found %d credential locations", len(result.Findings))
	fmt.Fprintln(os.Stderr)
	endPhase(phaseCtx, phaseCancel, tracker, log, "credentials_scan")
	postPhase()
	return result
}
