package schtasks

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/launcher"
	"github.com/step-security/dev-machine-guard/internal/paths"
	"github.com/step-security/dev-machine-guard/internal/progress"
)

const (
	taskName     = "StepSecurity Dev Machine Guard"
	launcherName = "stepsecurity-dev-machine-guard-task.exe"
)

// TaskName is the Windows scheduled task name. Exported so other packages
// (e.g. schedinfo) can query the task without re-deriving the constant.
const TaskName = taskName

// logonTaskName is the companion at-logon task. schtasks /create supports a
// single trigger, so the at-logon catch-up trigger lives in its own task
// alongside the hourly one. Both invoke `send-telemetry`; the singleton lock
// serializes an overlapping logon+hourly fire so they never scan concurrently.
const logonTaskName = taskName + " (Logon)"

// IsTaskRegistered reports whether the Windows scheduled task created by
// `dev-machine-guard install` is currently registered. Used by the
// telemetry package's invocation detector to distinguish a manual CLI run
// from a scheduler-triggered one. Any error or non-zero schtasks exit is
// treated as "not registered" so a transient Schedule-service hiccup
// degrades to "one_time" rather than erroring the run.
func IsTaskRegistered(ctx context.Context, exec executor.Executor) bool {
	// The executor suppresses child consoles even when the agent has no console.
	_, _, code, err := exec.RunWithTimeout(ctx, 3*time.Second, "schtasks", "/query", "/tn", taskName)
	return err == nil && code == 0
}

// Install configures Windows Task Scheduler for periodic scanning.
// If already installed, upgrades by removing and re-creating the task.
// maxExec is the agent's execution-watchdog duration (0 = disabled); the
// task's ExecutionTimeLimit is derived from it.
func Install(exec executor.Executor, log *progress.Logger, maxExec time.Duration) error {
	ctx := context.Background()

	binaryPath, err := executablePath()
	if err != nil {
		return fmt.Errorf("determining binary path: %w", err)
	}

	hours, _ := strconv.Atoi(config.ScanFrequencyHours)
	if hours <= 0 {
		hours = 4
	}

	logDir := resolveLogDir(exec)
	if err := prepareLogDirectory(ctx, exec, logDir); err != nil {
		return err
	}

	// Secure per-session state before removing existing tasks, so a failed
	// permission migration leaves the previous installation registered.
	if exec.IsRoot() {
		aclCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := hardenStateDirACLs(aclCtx, exec, logDir)
		cancel()
		if err != nil {
			return fmt.Errorf("secure per-session state directory: %w", err)
		}
	}

	// Check for existing installation and upgrade
	if isConfigured(ctx, exec) {
		log.Progress("Existing agent installation detected. Upgrading...")
		if err := doUninstall(ctx, exec, log); err != nil {
			log.Warn("failed to remove previous scheduled task: %v — continuing install anyway", err)
		}
		log.Progress("Previous installation removed. Installing new version...")
	}

	// Pass --install-dir to the task command. logDir already carries the
	// canonical resolution (admin → C:\ProgramData\StepSecurity,
	// non-admin → paths.Home() with a CurrentUser fallback, finally
	// ProgramData) so we reuse it as STEPSECURITY_HOME. Using paths.Home()
	// directly here would emit --install-dir="" when HOME/USERPROFILE
	// aren't resolvable, which the CLI treats as an explicit opt-out
	// (disables file logging).
	stepHome := logDir

	taskBinary := resolveTaskBinary(exec, binaryPath)
	hourlyArgs := buildCreateArgs(taskName, taskBinary, stepHome, scheduleFor(hours), exec.IsRoot())
	log.Debug("schtasks create: task_binary=%q agent=%q install_dir=%q hours=%d is_admin=%v", taskBinary, binaryPath, stepHome, hours, exec.IsRoot())

	_, stderr, exitCode, err := exec.Run(ctx, "schtasks", hourlyArgs...)
	log.Debug("schtasks /create %q: exit_code=%d err=%v", taskName, exitCode, err)
	if err != nil {
		return fmt.Errorf("failed to create scheduled task: %w", err)
	}
	if exitCode != 0 {
		return fmt.Errorf("failed to create scheduled task (exit code %d): %s", exitCode, stderr)
	}
	timeLimit := executionTimeLimit(maxExec)
	applyBatterySettings(ctx, exec, log, taskName, timeLimit)

	// Companion at-logon task: makes login a catch-up trigger so a device
	// that's been off/asleep scans on next sign-in rather than waiting for the
	// next hourly tick. The singleton lock serializes an overlapping logon+hourly
	// fire. Best-effort — a failure here leaves the hourly schedule fully functional.
	logonArgs := buildCreateArgs(logonTaskName, taskBinary, stepHome, []string{"/sc", "ONLOGON"}, exec.IsRoot())
	if _, lstderr, lexit, lerr := exec.Run(ctx, "schtasks", logonArgs...); lerr != nil || lexit != 0 {
		log.Warn("could not create at-logon catch-up task (%v, exit %d): %s — hourly schedule still active", lerr, lexit, strings.TrimSpace(lstderr))
	} else {
		applyBatterySettings(ctx, exec, log, logonTaskName, timeLimit)
	}

	// Self-update (MSI bootstrap layout): the SYSTEM update task. Best-effort
	// like the logon task — scans don't depend on it, and failing here would
	// roll back the whole MSI. msi-smoke asserts it exists.
	if root, ok := resolveBootstrapRoot(exec, binaryPath); ok && exec.IsRoot() {
		if err := installUpdateTask(ctx, exec, log, filepath.Join(root, launcher.BootstrapBinary), time.Now()); err != nil {
			log.Warn("could not create the self-update task %q: %v — scans are unaffected", updateTaskName, err)
		}
	}

	// Turn on Task Scheduler's operational history so every fire / miss /
	// failure is recorded in Event Viewer — the primary way to debug why a
	// scheduled scan didn't run. Best-effort (needs admin).
	enableTaskHistory(ctx, exec, log)

	log.Progress("Windows Task Scheduler configuration completed successfully")
	log.Progress("  Task: %s", taskName)
	log.Progress("  Logs: %s\\agent.log", logDir)
	log.Progress("Installation complete!")
	log.Progress("The agent will now run automatically every %d hours", hours)

	return nil
}

// RunNow asks Task Scheduler to fire the registered task immediately,
// using its configured principal (/ru INTERACTIVE for admin installs).
// Used by the install flow under LocalSystem to surface first-run
// telemetry under the logged-in user rather than scanning SYSTEM's
// empty profile inline.
//
// schtasks /run returns 0 once the scheduler has accepted the request;
// it does not wait for the task to complete and does not report whether
// an interactive session exists. If no user is logged in, the trigger
// silently no-ops and the task fires on its next hourly tick.
func RunNow(exec executor.Executor, log *progress.Logger) error {
	ctx := context.Background()
	_, stderr, exitCode, err := exec.Run(ctx, "schtasks", "/run", "/tn", taskName)
	log.Debug("schtasks /run: exit_code=%d err=%v", exitCode, err)
	if err != nil {
		return fmt.Errorf("failed to trigger scheduled task: %w", err)
	}
	if exitCode != 0 {
		return fmt.Errorf("failed to trigger scheduled task (exit code %d): %s", exitCode, stderr)
	}
	log.Progress("Triggered initial scan under the logged-in user")
	return nil
}

// RunUpdateNow asks Task Scheduler to fire the SYSTEM update task now. The
// MSI's install action uses it on a host installed with
// INSTALLONDEVICEFIREWALL=1, so the firewall starts within minutes rather
// than at the next hourly tick. Like RunNow it returns once the scheduler
// accepted the request. It is bounded (runUpdateNowTimeout): it runs from
// the MSI's deferred install action, which an unresponsive Task Scheduler
// must not hold up; the hourly tick installs the firewall then.
func RunUpdateNow(exec executor.Executor, log *progress.Logger) error {
	_, stderr, exitCode, err := exec.RunWithTimeout(context.Background(), runUpdateNowTimeout, "schtasks", "/run", "/tn", updateTaskName)
	log.Debug("schtasks /run %q: exit_code=%d err=%v", updateTaskName, exitCode, err)
	if err != nil {
		return fmt.Errorf("failed to trigger the update task: %w", err)
	}
	if exitCode != 0 {
		return fmt.Errorf("failed to trigger the update task (exit code %d): %s", exitCode, stderr)
	}
	return nil
}

// runUpdateNowTimeout bounds RunUpdateNow's schtasks call.
const runUpdateNowTimeout = 30 * time.Second

// ReconcileTaskSettings re-applies the scan tasks' settings to whatever is
// registered now: power and retry settings, the execution limit and, on a
// host that scans per session, MultipleInstancesPolicy=Parallel. The policy
// is decided at install time from what the host is then, but a host turns
// shared later (the sticky marker, a second established developer) and a
// self-update swaps binaries without touching the tasks, so such a host
// would keep IgnoreNew and drop a second session's scan while the first
// still runs. The SYSTEM updater calls this on every tick. Reports whether
// the host scans per session and whether the tasks were registered at all (a
// loader install or no install is a no-op).
func ReconcileTaskSettings(exec executor.Executor, log *progress.Logger, maxExec time.Duration) (perSession, registered bool) {
	ctx := context.Background()
	if !isConfigured(ctx, exec) {
		log.Debug("task settings reconcile: %q is not registered; nothing to do", taskName)
		return false, false
	}
	timeLimit := executionTimeLimit(maxExec)
	applyBatterySettings(ctx, exec, log, taskName, timeLimit)
	// Installs made before the least-privilege grants keep their blanket
	// Users:Modify until re-applied; the updater runs as SYSTEM, so every
	// tick re-applies the ACLs (idempotent, a handful of icacls calls).
	if exec.IsRoot() {
		if err := hardenStateDirACLs(ctx, exec, resolveLogDir(exec)); err != nil {
			log.Warn("could not secure the state directory for per-session scans: %v", err)
		}
	}
	if _, _, code, err := exec.Run(ctx, "schtasks", "/query", "/tn", logonTaskName); err == nil && code == 0 {
		applyBatterySettings(ctx, exec, log, logonTaskName, timeLimit)
	}
	return perSessionScanning(exec), true
}

// Uninstall removes the scheduled task. For an MSI bootstrap install it also
// removes the update task, stops running DMG processes and deletes the
// self-update state (see uninstallBootstrap).
func Uninstall(exec executor.Executor, log *progress.Logger) error {
	ctx := context.Background()

	if self, err := executablePath(); err == nil {
		if root, ok := resolveBootstrapRoot(exec, self); ok {
			return uninstallBootstrap(ctx, exec, log, root)
		}
	}

	if !isConfigured(ctx, exec) {
		log.Progress("Agent is not currently configured for periodic execution")
		return nil
	}

	return doUninstall(ctx, exec, log)
}

func doUninstall(ctx context.Context, exec executor.Executor, log *progress.Logger) error {
	// Stop running instances first: /delete removes the definition but
	// leaves a scan that is already running, and its upload would restore
	// the device right after `uninstall --retire` has retired it. Best
	// effort: "no running instance" is a non-zero exit, ignored.
	for _, name := range []string{taskName, logonTaskName} {
		if _, estderr, eexit, eerr := exec.Run(ctx, "schtasks", "/end", "/tn", name); eerr != nil || eexit != 0 {
			log.Debug("schtasks /end %q: exit_code=%d err=%v stderr=%q (ignored)", name, eexit, eerr, strings.TrimSpace(estderr))
		}
	}
	_, stderr, exitCode, err := exec.Run(ctx, "schtasks", "/delete", "/tn", taskName, "/f")
	log.Debug("schtasks /delete %q: exit_code=%d err=%v", taskName, exitCode, err)
	if err != nil {
		return fmt.Errorf("failed to delete scheduled task: %w", err)
	}
	if exitCode != 0 {
		return fmt.Errorf("failed to delete scheduled task (exit code %d): %s", exitCode, stderr)
	}

	// Remove the companion at-logon task. Best-effort: it won't exist when
	// upgrading from a version that predates it, and "not found" must not fail
	// the uninstall.
	if _, lstderr, lexit, lerr := exec.Run(ctx, "schtasks", "/delete", "/tn", logonTaskName, "/f"); lerr != nil || lexit != 0 {
		log.Debug("schtasks /delete %q: exit_code=%d err=%v stderr=%q (ignored)", logonTaskName, lexit, lerr, strings.TrimSpace(lstderr))
	}

	log.Progress("Removed scheduled task: %s", taskName)
	log.Progress("Windows Task Scheduler configuration removed successfully")
	return nil
}

func isConfigured(ctx context.Context, exec executor.Executor) bool {
	_, _, exitCode, _ := exec.Run(ctx, "schtasks", "/query", "/tn", taskName)
	return exitCode == 0
}

// resolveTaskBinary returns the path the scheduled task should invoke.
// When the GUI-subsystem launcher sits next to the agent (MSI install
// layout), the task points at it so Windows doesn't allocate a console
// for the agent under /ru INTERACTIVE. When the launcher isn't present
// (ad-hoc deploys of just the agent .exe), we fall back to the agent
// directly — subprocess flashes are still suppressed via winproc, only
// the agent's own console-flash mitigation is forfeited.
//
// An MSI bootstrap install (stepsecurity-dev-machine-guard-bootstrap.exe in
// the install root) wins: the action becomes `bootstrap.exe run
// send-telemetry …`, which resolves the self-update version at each run.
func resolveTaskBinary(exec executor.Executor, agentPath string) string {
	if root, ok := resolveBootstrapRoot(exec, agentPath); ok {
		return filepath.Join(root, launcher.BootstrapBinary)
	}
	launcherPath := filepath.Join(filepath.Dir(agentPath), launcherName)
	if exec.FileExists(launcherPath) {
		return launcherPath
	}
	return agentPath
}

// buildCreateArgs returns the schtasks /create arguments for a scan task
// with the given name and schedule spec (e.g. ["/sc","HOURLY","/mo","4"] or
// ["/sc","ONLOGON"]). The task action invokes the binary directly (no `cmd /c`
// wrapper) — env config and log routing both live in the binary now
// (--install-dir + filelog), and the wrapper was the source of a visible
// cmd.exe flash on every fire.
//
// When binaryPath is the bootstrap, the agent arguments go behind its `run`
// verb.
func buildCreateArgs(name, binaryPath, stepHome string, schedule []string, isAdmin bool) []string {
	verb := ""
	if launcher.IsBootstrapBinary(binaryPath) {
		verb = "run "
	}
	taskCmd := fmt.Sprintf(`"%s" %ssend-telemetry --install-dir="%s"`, binaryPath, verb, stepHome)
	args := []string{"/create", "/tn", name, "/tr", taskCmd}
	args = append(args, schedule...)
	args = append(args, "/f")
	if isAdmin {
		// /ru INTERACTIVE binds the task to the NT AUTHORITY\INTERACTIVE
		// well-known group (SID S-1-5-4) so it fires under the security
		// context of whoever is interactively logged on at trigger time —
		// picking up their HKCU, %USERPROFILE%, and PATH. /ru SYSTEM would
		// run as NT AUTHORITY\SYSTEM, which can't see any of the user-scoped
		// data the scanner depends on.
		args = append(args, "/ru", "INTERACTIVE")
	}
	return args
}

// scheduleFor maps a desired scan interval in hours to the schtasks schedule
// spec (the /sc + /mo flags) for the periodic task. schtasks caps the HOURLY
// modifier at 23: `/sc HOURLY /mo 24` is rejected with "Invalid value for /MO
// option", which rolls back MSI/Intune installs configured with the dashboard's
// daily "24". An interval of 24h or more is therefore emitted as a DAILY
// schedule with the interval floored to whole days (24→1, 48→2); a remainder is
// dropped since schtasks cannot express a mixed day+hour recurrence and MINUTE
// itself tops out at 1439 = 23h59m. Sub-24h intervals keep the original HOURLY
// behavior unchanged. /mo is clamped to each schedule's valid ceiling (HOURLY
// 23, DAILY 365) and floored at 1 so no scan-frequency value can ever produce
// an invalid /mo and fail the install.
func scheduleFor(hours int) []string {
	if hours >= 24 {
		return []string{"/sc", "DAILY", "/mo", strconv.Itoa(min(hours/24, 365))}
	}
	if hours < 1 {
		hours = 1
	}
	return []string{"/sc", "HOURLY", "/mo", strconv.Itoa(hours)}
}

func resolveLogDir(exec executor.Executor) string {
	if exec.IsRoot() {
		return `C:\ProgramData\StepSecurity`
	}
	if dir := paths.Home(); dir != "" {
		return dir
	}
	// paths.Home() resolves $HOME via os.UserHomeDir, which can fail on
	// systems where HOME/USERPROFILE aren't set; fall back to the
	// executor's known-good lookup before resorting to ProgramData.
	homeDir, _ := exec.CurrentUser()
	if homeDir != nil {
		return homeDir.HomeDir + `\.stepsecurity`
	}
	return `C:\ProgramData\StepSecurity`
}

// applyBatterySettings re-imports the named task's XML with the power /
// missed-run / retry settings that `schtasks /create` cannot set from the
// command line: DisallowStartIfOnBatteries=false, StopIfGoingOnBatteries=false,
// StartWhenAvailable=true, RestartOnFailure (15 min, 3 attempts) and
// ExecutionTimeLimit (watchdog + margin instead of the 72h default). The OS
// defaults (battery-restricted, no catch-up, 1-minute retry) otherwise leave a
// laptop on battery silently never firing the task and retry too aggressively.
// Flow: query the task's generated XML, force the Settings, and re-import via
// `schtasks /create /xml`. Pure schtasks.exe — no dependency on the PowerShell
// ScheduledTasks module (absent on Server Core). Best-effort: any failure
// leaves the task with default settings, which is still better than no task.
func applyBatterySettings(ctx context.Context, exec executor.Executor, log *progress.Logger, name, timeLimit string) {
	stdout, stderr, code, err := exec.Run(ctx, "schtasks", "/query", "/tn", name, "/xml")
	if err != nil || code != 0 {
		log.Warn("could not read XML for task %q (%v, exit %d): %s — keeping default battery settings", name, err, code, strings.TrimSpace(stderr))
		return
	}

	patched, changed := patchBatterySettings(decodeTaskXML(stdout), timeLimit, perSessionScanning(exec))
	if !changed {
		if bad := settingsMismatches(patched, timeLimit); len(bad) > 0 {
			log.Warn("could not patch settings for task %q (unrecognized task XML): %s", name, strings.Join(bad, ", "))
			return
		}
		log.Debug("task %q already has the desired battery settings", name)
		return
	}

	tmp, err := os.CreateTemp("", "stepsec-task-*.xml")
	if err != nil {
		log.Warn("could not create temp file to update task %q settings (%v) — keeping defaults", name, err)
		return
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	// schtasks /create /xml is happiest with UTF-16LE+BOM input across Windows
	// versions, which is also what /query /xml emits.
	_, werr := tmp.Write(encodeTaskXMLUTF16(patched))
	_ = tmp.Close()
	if werr != nil {
		log.Warn("could not write temp XML for task %q (%v) — keeping defaults", name, werr)
		return
	}

	// Log the exact XML being applied so a failed re-import (or an
	// unexpected-on-the-device result) can be inspected from agent.log.
	log.Debug("re-importing task %q with settings XML:\n%s", name, patched)

	if _, rstderr, rcode, rerr := exec.Run(ctx, "schtasks", "/create", "/tn", name, "/xml", tmpPath, "/f"); rerr != nil || rcode != 0 {
		log.Warn("could not re-import task %q with battery settings (%v, exit %d): %s — keeping defaults", name, rerr, rcode, strings.TrimSpace(rstderr))
		return
	}

	// Verify the import took: a silent no-op leaves laptops on battery never
	// firing and runs capped only by the 72h default.
	vout, _, vcode, verr := exec.Run(ctx, "schtasks", "/query", "/tn", name, "/xml")
	if verr != nil || vcode != 0 {
		log.Warn("could not re-query task %q to verify settings (%v, exit %d)", name, verr, vcode)
		return
	}
	if bad := settingsMismatches(decodeTaskXML(vout), timeLimit); len(bad) > 0 {
		log.Warn("task %q settings not applied after re-import: %s", name, strings.Join(bad, ", "))
		return
	}
	log.Debug("applied battery / StartWhenAvailable / retry settings to task %q", name)
}

// executionTimeLimitMargin pads the task's ExecutionTimeLimit past the agent's
// own watchdog so the watchdog, not Task Scheduler, ends an overlong run.
const (
	executionTimeLimitMargin = 30 * time.Minute
	executionTimeLimitNoWD   = "PT6H"
)

// executionTimeLimit renders the ISO-8601 ExecutionTimeLimit for a watchdog
// duration, rounded up to the minute. maxExec <= 0 (watchdog off) gets a cap.
func executionTimeLimit(maxExec time.Duration) string {
	if maxExec <= 0 {
		return executionTimeLimitNoWD
	}
	mins := int64((maxExec + executionTimeLimitMargin + time.Minute - 1) / time.Minute)
	return fmt.Sprintf("PT%dH%dM", mins/60, mins%60)
}

// settingsMismatches reports which forced settings xml does not carry.
func settingsMismatches(xml, timeLimit string) []string {
	var bad []string
	for _, kv := range [][2]string{
		{"DisallowStartIfOnBatteries", "false"},
		{"StopIfGoingOnBatteries", "false"},
		{"ExecutionTimeLimit", timeLimit},
	} {
		if got, ok := xmlElementValue(xml, kv[0]); !ok || got != kv[1] {
			bad = append(bad, fmt.Sprintf("%s=%q (want %q)", kv[0], got, kv[1]))
		}
	}
	return bad
}

// xmlElementValue returns the trimmed text of the first <tag>..</tag> in xml.
func xmlElementValue(xml, tag string) (string, bool) {
	open, closeTag := "<"+tag+">", "</"+tag+">"
	start := strings.Index(xml, open)
	if start < 0 {
		return "", false
	}
	rest := xml[start+len(open):]
	end := strings.Index(rest, closeTag)
	if end < 0 {
		return "", false
	}
	return strings.TrimSpace(rest[:end]), true
}

// enableTaskHistory turns on the Task Scheduler "All Tasks History" — the
// Microsoft-Windows-TaskScheduler/Operational event log — which ships disabled
// on many Windows builds. With it on, every run / miss / failure of our task is
// recorded in Event Viewer (e.g. event 102 = success, 103 = action failed,
// 329/332 = missed / condition-not-met), the primary way to diagnose why a
// scheduled scan didn't fire. Enabling the log needs elevation, so this is
// best-effort: a non-admin install skips it and logs the manual command.
func enableTaskHistory(ctx context.Context, exec executor.Executor, log *progress.Logger) {
	const opLog = "Microsoft-Windows-TaskScheduler/Operational"
	if !exec.IsRoot() {
		log.Debug("skipping Task Scheduler history enable (not elevated) — enable manually with: wevtutil set-log %q /enabled:true", opLog)
		return
	}
	_, stderr, code, err := exec.Run(ctx, "wevtutil", "set-log", opLog, "/enabled:true")
	if err != nil || code != 0 {
		log.Debug("could not enable Task Scheduler history (%v, exit %d): %s — task still works; history just stays off", err, code, strings.TrimSpace(stderr))
		return
	}
	log.Debug("enabled Task Scheduler operational history (%s)", opLog)
}

// retryInterval / retryCount control the on-failure retry: if a scheduled run
// exits non-zero, Task Scheduler retries it after retryInterval, up to
// retryCount times (vs the OS default of 1 minute). PT15M is ISO-8601 for 15
// minutes.
const (
	retryInterval = "PT15M"
	retryCount    = 3
)

// patchBatterySettings forces the power / missed-run settings (battery +
// StartWhenAvailable) and the on-failure retry policy to the values we want,
// inserting any the queried XML omitted. Returns the patched XML and whether
// anything changed. All edits are schema-safe: battery / StartWhenAvailable
// replace existing elements in place; RestartOnFailure is injected last in
// <Settings> (where Task Scheduler itself serializes it), so the result stays
// valid in a single re-import.
//
// perUser additionally sets MultipleInstancesPolicy=Parallel. The /ru
// INTERACTIVE task fires in every logged-on session; with the default
// IgnoreNew policy a second session's instance is dropped while the first
// user's scan is still running, so on a host that scans per session only one
// user would ever be scanned per tick. With shared scanning the default
// stays: the singleton lock already serialises overlaps.
func patchBatterySettings(xml, timeLimit string, perUser bool) (string, bool) {
	out := xml
	out = setXMLElement(out, "DisallowStartIfOnBatteries", "false")
	out = setXMLElement(out, "StopIfGoingOnBatteries", "false")
	out = setXMLElement(out, "StartWhenAvailable", "true")
	out = setXMLElement(out, "ExecutionTimeLimit", timeLimit)
	if perUser {
		out = setXMLElement(out, "MultipleInstancesPolicy", "Parallel")
	}
	out = setRestartOnFailure(out, retryInterval, retryCount)
	return out, out != xml
}

// perSessionScanning reports whether this host scans every signed-in
// session separately (device.PerSessionScanning: a multi-session edition, the
// RD Session Host role, the sticky marker, or two established developers
// under the users rule). The /ru INTERACTIVE task then fires in every
// logged-on session and needs MultipleInstancesPolicy=Parallel, or a second
// session's instance is dropped while the first user's scan is still running.
// With shared scanning the default stays: the singleton lock already
// serialises overlaps, and Parallel would spawn a lock-refused instance every
// tick a scan runs long. A host that becomes shared after install is caught
// by ReconcileTaskSettings on the next updater tick.
func perSessionScanning(exec executor.Executor) bool {
	on, _ := device.PerSessionScanning(exec)
	return on
}

// setRestartOnFailure forces <RestartOnFailure><Interval>..</Interval>
// <Count>..</Count></RestartOnFailure> in xml: it replaces an existing block or
// injects one just before </Settings> (RestartOnFailure is the trailing
// settings element in Task Scheduler's own XML, so last is the right spot).
func setRestartOnFailure(xml, interval string, count int) string {
	block := fmt.Sprintf("<RestartOnFailure><Interval>%s</Interval><Count>%d</Count></RestartOnFailure>", interval, count)
	if start := strings.Index(xml, "<RestartOnFailure>"); start >= 0 {
		if rel := strings.Index(xml[start:], "</RestartOnFailure>"); rel >= 0 {
			end := start + rel + len("</RestartOnFailure>")
			return xml[:start] + block + xml[end:]
		}
	}
	if i := strings.Index(xml, "</Settings>"); i >= 0 {
		return xml[:i] + "  " + block + "\n  " + xml[i:]
	}
	return xml
}

// setXMLElement sets <tag>value</tag> in xml: it replaces the element's current
// value if the element is present, otherwise injects the element just before
// </Settings>. Returns xml unchanged only if there's no </Settings> to inject
// into (no recognizable task XML).
func setXMLElement(xml, tag, value string) string {
	open, closeTag := "<"+tag+">", "</"+tag+">"
	if start := strings.Index(xml, open); start >= 0 {
		if rel := strings.Index(xml[start:], closeTag); rel >= 0 {
			end := start + rel + len(closeTag)
			return xml[:start] + open + value + closeTag + xml[end:]
		}
	}
	if i := strings.Index(xml, "</Settings>"); i >= 0 {
		return xml[:i] + "  " + open + value + closeTag + "\n  " + xml[i:]
	}
	return xml
}

// Byte-order marks (BOMs) that prefix `schtasks /query /xml` output and tell us
// how the bytes are encoded. A BOM is a fixed magic byte sequence at the very
// start of the data.
var (
	bomUTF16LE = []byte{0xFF, 0xFE}       // UTF-16, little-endian (the usual schtasks output)
	bomUTF8    = []byte{0xEF, 0xBB, 0xBF} // UTF-8
)

// decodeTaskXML converts the raw bytes emitted by `schtasks /query /xml` into a
// UTF-8 string, dispatching on the leading BOM:
//
//   - UTF-16LE BOM: each character is two bytes in little-endian order (low
//     byte first), so we rebuild each 16-bit code unit as low | high<<8 and let
//     utf16.Decode reassemble any surrogate pairs into runes. (i+1 < len guards
//     a stray trailing byte on malformed/odd-length input.)
//   - UTF-8 BOM: strip the 3-byte mark; the remainder is already UTF-8.
//   - no BOM but "<\x00" lead: BOM-less UTF-16LE, decoded as above.
//   - no BOM: the data is already UTF-8 / ASCII — return it unchanged.
func decodeTaskXML(raw string) string {
	b := []byte(raw)
	switch {
	case bytes.HasPrefix(b, bomUTF16LE) || bytes.HasPrefix(b, []byte{'<', 0}):
		body := bytes.TrimPrefix(b, bomUTF16LE)
		u16 := make([]uint16, 0, len(body)/2)
		for i := 0; i+1 < len(body); i += 2 {
			u16 = append(u16, uint16(body[i])|uint16(body[i+1])<<8)
		}
		return string(utf16.Decode(u16))
	case bytes.HasPrefix(b, bomUTF8):
		return string(b[len(bomUTF8):])
	default:
		return raw
	}
}

// encodeTaskXMLUTF16 serializes a UTF-8 string to UTF-16LE with a BOM, the
// form schtasks /create /xml accepts most reliably across Windows versions.
func encodeTaskXMLUTF16(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	out := make([]byte, 0, 2+len(u16)*2)
	out = append(out, 0xFF, 0xFE) // UTF-16LE BOM
	// AppendUint16 writes low-byte-then-high-byte (UTF-16LE); using the stdlib
	// encoder avoids a manual uint16->byte narrowing that gosec G115 flags.
	for _, u := range u16 {
		out = binary.LittleEndian.AppendUint16(out, u)
	}
	return out
}
