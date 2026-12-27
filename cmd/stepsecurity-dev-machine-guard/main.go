package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	aiagentscli "github.com/step-security/dev-machine-guard/internal/aiagents/cli"
	"github.com/step-security/dev-machine-guard/internal/aiagents/ingest"
	"github.com/step-security/dev-machine-guard/internal/aiagents/redact"
	"github.com/step-security/dev-machine-guard/internal/aiagents/state"
	"github.com/step-security/dev-machine-guard/internal/buildinfo"
	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/containerlife"
	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/devicepolicy"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/featuregate"
	"github.com/step-security/dev-machine-guard/internal/heartbeat"
	"github.com/step-security/dev-machine-guard/internal/launchd"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/output"
	"github.com/step-security/dev-machine-guard/internal/paths"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/progress/filelog"
	"github.com/step-security/dev-machine-guard/internal/retire"
	"github.com/step-security/dev-machine-guard/internal/rungate"
	"github.com/step-security/dev-machine-guard/internal/scan"
	"github.com/step-security/dev-machine-guard/internal/schtasks"
	"github.com/step-security/dev-machine-guard/internal/secureuserfile"
	"github.com/step-security/dev-machine-guard/internal/systemd"
	"github.com/step-security/dev-machine-guard/internal/tcc"
	"github.com/step-security/dev-machine-guard/internal/telemetry"
	"github.com/step-security/dev-machine-guard/internal/winproc"
	"github.com/step-security/dev-machine-guard/internal/wslguest"
)

// auditSkipper builds the TCC skipper for the focused *Only audits from the
// same two toggles the full scan uses (protected dirs, network volumes), so
// they don't accidentally prompt the user on macOS. Mirrors scan.Run /
// telemetry.Run; nil when neither class has anything to skip.
func auditSkipper(exec executor.Executor, cfg *cli.Config) *tcc.Skipper {
	return tcc.ForRun(executor.ResolveHome(exec), cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes)
}

// hookReconcileTimeout caps the entire reconcile step (fetch + cache
// write + install/uninstall). Generous because install can chown a
// handful of files under root; the actual GET cost is bounded by
// state.DefaultFetchTimeout.
const hookReconcileTimeout = 30 * time.Second

func main() {
	if len(os.Args) > 1 && os.Args[1] == "container" {
		if err := containerlife.Run(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	// Hook hot path. Agents invoke `_hook` on every event and any non-zero
	// exit is treated as a hook failure / block — so we MUST exit 0 even on
	// malformed args. Skip every line below this branch (CLI parsing,
	// executor construction, logger setup) to keep the runtime budget
	// realistic; the 15s hook cap has to absorb identity probes and a 5s
	// upload, every millisecond here is dead weight. RunHook owns its own
	// minimal config.Load (just enough for the upload gate) so this branch
	// stays free of the rest of main's setup work.
	if len(os.Args) >= 2 && os.Args[1] == "_hook" {
		// Gated: silently no-op so any pre-existing hook entry that points
		// at this binary stays harmless until the feature ships. Override
		// flows in via STEPSECURITY_OVERRIDE_GATE since Parse hasn't run.
		if !featuregate.IsEnabled(featuregate.FeatureAIAgentHooks) {
			os.Exit(0)
		}
		os.Exit(aiagentscli.RunHook(os.Stdin, os.Stdout, os.Stderr, os.Args[2:]))
	}

	// The policy hook decides from the stored signed policy alone, so it needs
	// no config and no feature gate: an installed hook always enforces.
	if len(os.Args) >= 2 && os.Args[1] == devicepolicy.PolicyHookVerb {
		os.Exit(devicepolicy.RunPolicyHook(os.Stdin, os.Stdout, os.Args[2:]))
	}

	// agent.prestart fault checkpoint and the Windows self-update verbs
	// (self-update --system, self-check); they exit here.
	runEarlyVerbs(os.Args[1:])

	// Load persisted config (config.json; config.readConfigDir documents where
	// it is looked up) before parsing CLI
	// --config must be honoured before Load(), which runs ahead of flag
	// parsing and keeps the first values it reads.
	if p := cli.ConfigPathFromArgs(os.Args[1:]); p != "" {
		config.SetFileOverride(p)
	}
	config.Load()

	cfg, err := cli.Parse(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %s\n", err)
		os.Exit(1)
	}

	if cfg.OverrideGate {
		featuregate.EnableOverride()
	}

	// Apply saved config values if CLI didn't explicitly override them.
	// CLI flags always win over config file values (same as the shell script).
	if !cfg.SearchDirsSet && len(config.SearchDirs) > 0 && len(cfg.SearchDirs) == 1 && cfg.SearchDirs[0] == "$HOME" {
		cfg.SearchDirs = config.SearchDirs
	}
	if cfg.EnableNPMScan == nil && config.EnableNPMScan != nil {
		cfg.EnableNPMScan = config.EnableNPMScan
	}
	// --legacy-node-scan / --disk-node-scan override the config-file value
	// (which config.Load already applied to config.UseLegacyNodeScan).
	if cfg.UseLegacyNodeScan != nil {
		config.UseLegacyNodeScan = *cfg.UseLegacyNodeScan
	}
	if cfg.EnableBrewScan == nil && config.EnableBrewScan != nil {
		cfg.EnableBrewScan = config.EnableBrewScan
	}
	if cfg.EnablePythonScan == nil && config.EnablePythonScan != nil {
		cfg.EnablePythonScan = config.EnablePythonScan
	}
	if cfg.EnableRuntimeScan == nil && config.EnableRuntimeScan != nil {
		cfg.EnableRuntimeScan = config.EnableRuntimeScan
	}
	// --legacy-python-scan / --disk-python-scan override the config-file value
	// (which config.Load already applied to config.UseLegacyPythonScan).
	if cfg.UseLegacyPythonScan != nil {
		config.UseLegacyPythonScan = *cfg.UseLegacyPythonScan
	}
	if cfg.IncludeTCCProtected == nil && config.IncludeTCCProtected != nil {
		cfg.IncludeTCCProtected = config.IncludeTCCProtected
	}
	if cfg.IncludeNetworkVolumes == nil && config.IncludeNetworkVolumes != nil {
		cfg.IncludeNetworkVolumes = config.IncludeNetworkVolumes
	}
	if cfg.ColorMode == "auto" && config.ColorMode != "" {
		cfg.ColorMode = config.ColorMode
	}
	if !cfg.OutputFormatSet && config.OutputFormat != "" {
		cfg.OutputFormat = config.OutputFormat
		// Note: do NOT set OutputFormatSet here — saved config is a default preference,
		// not an explicit CLI flag. Enterprise auto-detection should still work
		// when no CLI flags are passed.
		if config.OutputFormat == "html" && cfg.HTMLOutputFile == "" && config.HTMLOutputFile != "" {
			cfg.HTMLOutputFile = config.HTMLOutputFile
		}
	}

	exec := executor.NewReal()

	// Install dir resolution (see internal/paths.Home for the canonical
	// chain): --install-dir CLI flag > install_dir config field >
	// $STEPSECURITY_HOME env var > ~/.stepsecurity default. Config beats
	// env because config.json is the source of truth that the loader
	// scripts write to and operators hand-edit; the env var baked into
	// service unit files at install time can otherwise become stale.
	// An explicit `--install-dir=` (empty) routes through SetDisabled,
	// after which paths.Home() returns "" so EVERY on-disk consumer
	// (filelog, ai-agent hook errors, any future file) uniformly skips
	// — not just file logging. cli.Parse rejects the empty form when
	// paired with `install` / `uninstall`, where the platform installers
	// need a real on-disk path for unit files and the log directory.
	//
	// The capture is installed before the logger so every subsequent
	// stderr write — including the pipe-tee in
	// internal/telemetry/logcapture.go, which nests inside this one —
	// flows through to disk.
	if cfg.InstallDirSet {
		if cfg.InstallDir == "" {
			paths.SetDisabled()
		} else {
			paths.SetOverride(cfg.InstallDir)
		}
	}
	// Per-session state: on a host that scans every signed-in session
	// separately, the run-gate cache, delta scan state, node cache and run
	// metrics of a session live under <install dir>/users/<user token>, all
	// of them reporting under the one machine device. Set before the
	// heartbeat below stamps last-run.json. Probes nothing (no serial), so it
	// is free here.
	// A scan first records who is running it in the machine-wide state: a
	// second developer on the same host is what switches it to per-session
	// scanning under the users rule (device/multiuser.go), and that must be
	// known before the scope below is chosen.
	// `identity` must answer what that scan would do, so it assumes today's
	// visit here, before the per-session decision below is cached, without
	// recording it.
	switch cfg.Command {
	case "send-telemetry":
		device.RecordScanUser(exec)
	case "identity":
		device.ProspectiveScanUser(exec)
	}
	paths.SetUserScope(device.SessionScope(exec))
	installDir := paths.Home() // "" when SetDisabled or home unresolved
	logFilePath := ""
	if installDir != "" {
		logFilePath = filepath.Join(installDir, filelog.Filename)
		// Pre-rotate BOTH files unconditionally. In interactive mode the
		// stderr rotation is redundant with filelog.Start's own rotation
		// pass (Start re-checks and no-ops on a missing path); in service
		// mode StartIfEligible early-returns and Start never runs, so this
		// explicit call is the only thing keeping agent.error.log bounded
		// when the OS-level scheduler redirect is writing it. agent.log
		// has the same property — the agent never writes it directly, so
		// the only opportunity to cap it is at startup.
		filelog.RotateIfOverCap(logFilePath, filelog.DefaultMaxBytes)
		filelog.RotateIfOverCap(filepath.Join(installDir, filelog.StdoutFilename), filelog.DefaultMaxBytes)
	}
	capture, captureErr := filelog.StartIfEligible(logFilePath, filelog.DefaultMaxBytes)
	defer func() { _ = capture.Stop() }()

	// Log level resolution: default info → config file → CLI flag → --verbose → JSON override.
	level := progress.LevelInfo
	if config.LogLevel != "" {
		if l, ok := progress.ParseLevel(config.LogLevel); ok {
			level = l
		}
	}
	if cfg.LogLevel != "" {
		if l, ok := progress.ParseLevel(cfg.LogLevel); ok {
			level = l
		}
	}
	if cfg.Verbose {
		level = progress.LevelDebug
	}
	if cfg.OutputFormat == "json" {
		// Keep stdout clean for pipes: only errors on stderr.
		level = progress.LevelError
	}
	log := progress.NewLogger(level)
	device.SetLogger(log)
	if captureErr != nil {
		// Non-fatal: a read-only $HOME shouldn't block the run.
		log.Warn("file logging disabled: %v", captureErr)
	}
	if err := config.LoadError(); err != nil {
		log.Error("ignoring config: %v — re-run configure to repair it", err)
	}

	// Migration heads-up: if the operator has moved the install dir but
	// the legacy ~/.stepsecurity still has agent state, surface that so
	// they can decide whether to copy over old diagnostic files. Don't
	// auto-move — too risky for v1 (silent overwrites, races with other
	// processes, perms changes). Just point at the leftovers.
	legacy := paths.LegacyHome()
	if legacy != "" && installDir != "" && installDir != legacy {
		if leftovers := findLegacyLeftovers(legacy); len(leftovers) > 0 {
			log.Warn("install dir is %s but the legacy default %s still has files: %s — copy them over manually if you want their history.",
				installDir, legacy, strings.Join(leftovers, ", "))
		}
	}
	log.Debug("resolved log level: %s (config=%q cli=%q verbose=%v output=%s)",
		level, config.LogLevel, cfg.LogLevel, cfg.Verbose, cfg.OutputFormat)
	log.Debug("config loaded: path=%q enterprise=%v api_endpoint=%q scan_freq=%q search_dirs=%v log_level=%q",
		config.ConfigFilePath(), config.IsEnterpriseMode(), config.APIEndpoint, config.ScanFrequencyHours, config.SearchDirs, config.LogLevel)
	log.Debug("cli parsed: command=%q output_format=%q output_format_set=%v color=%s include_bundled=%v",
		cfg.Command, cfg.OutputFormat, cfg.OutputFormatSet, cfg.ColorMode, cfg.IncludeBundledPlugins)

	switch cfg.Command {
	case "configure":
		// Non-interactive path: any explicit config flag, an explicit
		// --non-interactive, OR the DMG_API_KEY env var route configure
		// through the no-prompt code path. This is how MSI/SCCM/Intune
		// custom actions drive configuration — they can't talk to stdin.
		opts := config.NonInteractiveOptions{
			FromFile: cfg.ConfigFromFile,
			Values:   cfg.ConfigValues,
		}
		if _, ok := opts.Values["api_key"]; !ok {
			// Env-var fallback keeps the secret off the msiexec command
			// line (which lands in AppEnforce.log on every endpoint).
			if key := os.Getenv("DMG_API_KEY"); key != "" {
				if opts.Values == nil {
					opts.Values = map[string]any{}
				}
				opts.Values["api_key"] = key
			}
		}
		// Turning the on-device firewall on where there is no firewall zip
		// to install (an MSI built without one) is dropped with a message.
		onlyFirewall := len(opts.Values) == 1 && opts.FromFile == ""
		if dropFirewallWithoutBundle(opts.Values, os.Stderr) && onlyFirewall {
			// Nothing else to change.
		} else if cfg.NonInteractive || opts.HasAny() {
			if err := config.RunConfigureNonInteractive(opts); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				// os.Exit skips defers; drain the stderr tee so configure errors are visible.
				_ = capture.Stop()
				os.Exit(1)
			}
		} else if cfg.ImageBuilder != nil {
			// `configure --image-builder` alone: the switch below is the
			// whole request, no prompts.
		} else {
			if err := config.RunConfigure(); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				// os.Exit skips defers; drain the stderr tee so configure errors are visible.
				_ = capture.Stop()
				os.Exit(1)
			}
		}

		// The master-image switch is a machine-bound marker, not a config
		// key (a bootstrap file travels into every clone, the switch must
		// not), so it is applied here after the config was written.
		if cfg.ImageBuilder != nil {
			if err := device.SetImageBuilder(exec, *cfg.ImageBuilder); err != nil {
				fmt.Fprintf(os.Stderr, "Error: %v\n", err)
				_ = capture.Stop()
				os.Exit(1)
			}
			if *cfg.ImageBuilder {
				fmt.Println("Image builder: scans are off on this machine; hosts built from its image scan normally")
			} else {
				fmt.Println("Image builder: scans are on again on this machine")
			}
		}

	case "configure show":
		config.ShowConfigure(resolvedIdentityLine(exec), imageBuilderLine(exec))

	case "identity":
		printIdentity(exec, cfg)

	case "send-telemetry":
		// Stamp the local heartbeat first — before the enterprise gate and
		// the singleton lock inside telemetry.Run — so even runs that bail at
		// the gate or die during startup leave an on-disk "I started" record.
		writeHeartbeat(exec, "send-telemetry", log)
		if !config.IsEnterpriseMode() {
			log.Error("Enterprise configuration not found. Run '%s configure' or download the script from your StepSecurity dashboard.", os.Args[0])
			os.Exit(1)
		}
		// The master-image builder never scans (gateSkipsRun refuses too,
		// for every entry point); checked here as well, ahead of the
		// bootstrap-fallback report, so nothing at all reaches the backend.
		// Clones carry another machine id and are not affected.
		if device.ImageBuilderActive(exec) {
			log.Progress("Image builder: scans are off on this machine (configure --image-builder=false to turn them back on)")
			return
		}
		reportBootstrapFallback()
		// Binary-scheduled macOS/Linux installs keep themselves current here,
		// ahead of the run gate and the scan: a release that breaks scans
		// still reaches the updater on its next tick, so a backend pin to
		// the previous version heals it. No-op on Windows (MSI updater).
		scheduledSelfUpdate(exec, log, cfg)
		// Server-driven run gate: exit 0 quietly when the backend says this
		// invocation isn't due (or another instance is mid-scan). Sits before
		// the watchdog and telemetry.Run so a skipped wakeup posts no beacon,
		// creates no run-status row, and also skips the post-run hook
		// reconcile + policy enforce below. Bypass: --force-scan.
		if gateSkipsRun(exec, log, cfg) {
			return
		}
		armExecutionWatchdog(telemetry.ExecutionDeadline(config.MaxExecutionDuration), log)
		telemetryErr := telemetry.Run(exec, log, cfg)
		targetExec, restoreTarget, targetOK := resolveDevicePolicyTarget(exec, log)
		// Package-config enforcement runs on every cycle, even one where telemetry
		// failed, so an emergency unassignment/offboarding directive is never
		// blocked by a telemetry outage — hence before the error-exit below.
		if targetOK {
			runPackageConfigEnforce(targetExec, log, cfg)
		}
		if telemetryErr == nil {
			runHookStateReconcile(exec, log, cfg)
		}
		if targetOK {
			// Also when telemetry failed, and after the observer hooks settle:
			// they share the client's hook list, and a hook's approval depends
			// on its position there.
			runAIAgentPolicyEnforce(targetExec, log, cfg)
		}
		if telemetryErr != nil {
			restoreTarget()
			log.Error("%v", telemetryErr)
			os.Exit(telemetry.ExitCode(telemetryErr))
		}
		if targetOK {
			runIDEExtensionEnforce(targetExec, log, cfg)
		}
		restoreTarget()

	case "install":
		_, _ = fmt.Fprintf(os.Stdout, "StepSecurity Dev Machine Guard v%s\n\n", buildinfo.Version)
		if !config.IsEnterpriseMode() {
			log.Error("Enterprise configuration not found. Run '%s configure' or download the script from your StepSecurity dashboard.", os.Args[0])
			os.Exit(1)
		}
		switch runtime.GOOS {
		case model.PlatformWindows:
			if err := schtasks.Install(exec, log, telemetry.ExecutionDeadline(config.MaxExecutionDuration)); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		case model.PlatformDarwin:
			if err := launchd.Install(exec, log); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		case model.PlatformLinux:
			if err := systemd.Install(exec, log); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		default:
			log.Error("Scheduled installation is not supported on %s", runtime.GOOS)
			os.Exit(1)
		}

		// Persist the loader-exported max-execution duration into config.json so
		// scheduler-fired runs (launchd/systemd/schtasks) — which invoke the
		// binary directly and never inherit the loader's exported env var — arm
		// the watchdog with the same value. Best-effort: a write failure just
		// means scheduled runs fall back to the binary's built-in default.
		if err := config.PersistMaxExecutionDuration(os.Getenv(telemetry.EnvMaxExecutionDuration)); errors.Is(err, config.ErrConfigInvalid) {
			log.Error("not persisting max execution duration, config left untouched: %v", err)
		} else if err != nil {
			log.Warn("failed to persist max execution duration to config (%v) — scheduled runs will use the built-in default", err)
		}

		// MSI deferred custom actions run as NT AUTHORITY\SYSTEM. A scan
		// from that context sees SYSTEM's profile (no IDEs, no AI agents,
		// no user dotfiles) and ships a near-empty payload as the first
		// data point — the symptom customers reported as "first run is
		// empty, subsequent runs are correct." Instead of scanning inline,
		// ask the scheduler to fire the just-registered task, which is
		// bound to /ru INTERACTIVE and runs under the logged-in user.
		// If no one is logged in (unattended SCCM deploys), the trigger
		// silently no-ops and the task fires on its next hourly tick;
		// either way, no SYSTEM-context telemetry ever ships.
		if runtime.GOOS == model.PlatformWindows && winproc.IsLocalSystem() {
			if err := schtasks.RunNow(exec, log); err != nil {
				log.Warn("could not trigger initial scan (%v) — the scheduled task will fire on its next interval", err)
			}
			startFirewallSoon(exec, log)
			runHookStateReconcile(exec, log, cfg)
			return
		}

		// On macOS, launchd.Install already loaded the plist, and RunAtLoad=true
		// runs the initial scan immediately under the user's GUI session. Don't
		// also scan inline here — that would double-scan at install (two TCC
		// rounds + two uploads), with the second run blocked on the singleton
		// lock. Mirrors the Windows-SYSTEM path above; the launchd-triggered
		// scan's output lands in agent.log.
		if runtime.GOOS == model.PlatformDarwin {
			runHookStateReconcile(exec, log, cfg)
			return
		}

		// Run gate on the inline install scan too. A fresh install is
		// unregistered (or long stale) so the backend answers "full" and
		// nothing changes; the skip only fires when a re-install lands on a
		// freshly-scanned device — where skipping the inline scan is exactly
		// right. The scheduler setup above already happened either way.
		var telemetryErr error
		if !gateSkipsRun(exec, log, cfg) {
			log.Progress("Sending initial telemetry...")
			fmt.Println()
			armExecutionWatchdog(telemetry.ExecutionDeadline(config.MaxExecutionDuration), log)
			telemetryErr = telemetry.Run(exec, log, cfg)
		}

		// On Linux, systemd.Install enabled the timer but did not start it.
		// Start it now that the inline scan above has released the singleton
		// lock, so the timer's first (Persistent=true catch-up) firing does
		// not race with that scan (issue #62). Run regardless of the
		// telemetry result — the install itself succeeded and the schedule
		// should activate; a failed initial telemetry run does not undo it.
		if runtime.GOOS == model.PlatformLinux {
			if err := systemd.StartTimer(exec, log); err != nil {
				log.Warn("timer start failed (%v) — scheduled scans will resume after the next user-systemd reload", err)
			}
		}

		// Package-config enforcement runs even if the initial telemetry failed
		// (before the error-exit below). Skipped on Windows at install time: an
		// elevated installer resolves the ADMINISTRATOR's home, not the developer's,
		// so let the first scheduled /ru INTERACTIVE firing do the first enforcement
		// (macOS root installs resolve the console user; Linux installs are user
		// mode, and the Windows-SYSTEM / macOS paths already returned above).
		targetExec, restoreTarget, targetOK := resolveDevicePolicyTarget(exec, log)
		if runtime.GOOS != model.PlatformWindows && targetOK {
			runPackageConfigEnforce(targetExec, log, cfg)
		}

		if telemetryErr != nil && cfg.IgnoreTelemetryError {
			// Opt-in tolerance for MSI/SCCM/Intune deployments: the
			// scheduled task is already registered and will retry
			// telemetry on its next firing, so a transient first-run
			// network hiccup shouldn't roll back the whole install.
			// Default (dev-workflow) behavior remains exit non-zero
			// to surface real misconfigurations during interactive use.
			log.Warn("initial telemetry failed (%v) — the scheduled task will retry on its next firing", telemetryErr)
			telemetryErr = nil
		}
		if telemetryErr == nil {
			runHookStateReconcile(exec, log, cfg)
		}
		if runtime.GOOS != model.PlatformWindows && targetOK {
			runAIAgentPolicyEnforce(targetExec, log, cfg)
		}
		if telemetryErr != nil {
			restoreTarget()
			log.Error("%v", telemetryErr)
			os.Exit(telemetry.ExitCode(telemetryErr))
		}
		if targetOK {
			runIDEExtensionEnforce(targetExec, log, cfg)
		}
		restoreTarget()

	case "uninstall":
		_, _ = fmt.Fprintf(os.Stdout, "StepSecurity Dev Machine Guard v%s\n\n", buildinfo.Version)
		// Collect the identities to retire while config.json and the
		// per-session state files are still on disk (the MSI removes nothing
		// before this custom action, but a teardown script may wipe the
		// install dir right after), tear the scheduler down so no scan can
		// start or finish reporting, and only then retire: a scan that
		// reported after the retire would have restored the device. A
		// failed teardown exits below and leaves the device registered,
		// since the agent is still in place. Best-effort by contract: a
		// dead network must never leave the scheduler job behind.
		retireIDs := retireCandidatesOnUninstall(exec, log, cfg)
		switch runtime.GOOS {
		case model.PlatformWindows:
			// The on-device firewall first (MSI layout only), while its
			// config and the update state are still in place. Its lock stays
			// held until the scheduled tasks are deleted and DMG's processes
			// are stopped, so an update tick (a CLI uninstall runs outside
			// msiexec) cannot install it again mid-teardown.
			releaseFirewall := removeFirewallOnUninstall(exec, log)
			err := schtasks.Uninstall(exec, log)
			releaseFirewall()
			if err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		case model.PlatformDarwin:
			if err := launchd.Uninstall(exec, log); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		case model.PlatformLinux:
			if err := systemd.Uninstall(exec, log); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		default:
			log.Error("Scheduled installation is not supported on %s", runtime.GOOS)
			os.Exit(1)
		}
		removeAIAgentPolicy(exec, log, cfg)
		// The scheduler is gone, but a scan already mid-flight (or one a
		// failed stop left behind) would report after the retire and
		// restore the device: wait for every instance lock on this host
		// and keep them while posting.
		if release, idle := holdScansForRetire(log, retireIDs); idle {
			retireDevicesOnUninstall(exec, log, retireIDs)
			release()
		}

	case "hooks install":
		if !featuregate.IsEnabled(featuregate.FeatureAIAgentHooks) {
			fmt.Fprintln(os.Stderr, featuregate.UnavailableMessage("hooks install"))
			os.Exit(1)
		}
		os.Exit(aiagentscli.RunInstall(context.Background(), exec, cfg.HooksAgent, os.Stdout, os.Stderr))

	case "hooks uninstall":
		if !featuregate.IsEnabled(featuregate.FeatureAIAgentHooks) {
			fmt.Fprintln(os.Stderr, featuregate.UnavailableMessage("hooks uninstall"))
			os.Exit(1)
		}
		os.Exit(aiagentscli.RunUninstall(context.Background(), exec, cfg.HooksAgent, os.Stdout, os.Stderr))

	default:
		// --npmrc and --pipconfig: focused, verbose pretty audits that
		// bypass everything else for a fast (~1s) deep dive.
		if cfg.NPMRCOnly {
			if !featuregate.IsEnabled(featuregate.FeatureNPMRCAudit) {
				fmt.Fprintln(os.Stderr, featuregate.UnavailableMessage("--npmrc"))
				os.Exit(1)
			}
			if err := runNPMRCOnly(exec, cfg); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
			return
		}
		if cfg.PipConfigOnly {
			if !featuregate.IsEnabled(featuregate.FeaturePipConfigAudit) {
				fmt.Fprintln(os.Stderr, featuregate.UnavailableMessage("--pipconfig"))
				os.Exit(1)
			}
			if err := runPipConfigOnly(exec, cfg); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
			return
		}
		if cfg.PnpmRCOnly {
			if !featuregate.IsEnabled(featuregate.FeaturePnpmConfigAudit) {
				fmt.Fprintln(os.Stderr, featuregate.UnavailableMessage("--pnpmrc"))
				os.Exit(1)
			}
			if err := runPnpmRCOnly(exec, cfg); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
			return
		}
		if cfg.BunfigOnly {
			if !featuregate.IsEnabled(featuregate.FeatureBunConfigAudit) {
				fmt.Fprintln(os.Stderr, featuregate.UnavailableMessage("--bunfig"))
				os.Exit(1)
			}
			if err := runBunfigOnly(exec, cfg); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
			return
		}
		if cfg.YarnRCOnly {
			if !featuregate.IsEnabled(featuregate.FeatureYarnConfigAudit) {
				fmt.Fprintln(os.Stderr, featuregate.UnavailableMessage("--yarnrc"))
				os.Exit(1)
			}
			if err := runYarnRCOnly(exec, cfg); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
			return
		}
		// Community mode or auto-detect enterprise
		switch {
		case cfg.OutputFormatSet || cfg.HTMLOutputFile != "":
			// Output format flag was explicitly set — community mode
			log.Debug("dispatch: community scan (output format flag set)")
			if err := scan.Run(exec, log, cfg); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		case config.IsEnterpriseMode():
			log.Debug("dispatch: enterprise telemetry (auto-detected)")
			if gateSkipsRun(exec, log, cfg) {
				return
			}
			armExecutionWatchdog(telemetry.ExecutionDeadline(config.MaxExecutionDuration), log)
			telemetryErr := telemetry.Run(exec, log, cfg)
			// Package-config enforcement runs on every enterprise cycle — including a
			// manually invoked one, and even when telemetry failed.
			targetExec, restoreTarget, targetOK := resolveDevicePolicyTarget(exec, log)
			if targetOK {
				runPackageConfigEnforce(targetExec, log, cfg)
				runAIAgentPolicyEnforce(targetExec, log, cfg)
			}
			restoreTarget()
			if telemetryErr != nil {
				log.Error("%v", telemetryErr)
				os.Exit(telemetry.ExitCode(telemetryErr))
			}
		default:
			log.Debug("dispatch: community scan (default)")
			if err := scan.Run(exec, log, cfg); err != nil {
				log.Error("%v", err)
				os.Exit(1)
			}
		}
	}
}

// runNPMRCOnly executes only the npmrc detector and renders the verbose
// pretty view (or JSON when --json is also passed). Skips IDE / AI / Brew /
// Python / Node / pip detection so the run is fast and the output is
// exclusively about npm configuration.
func runNPMRCOnly(exec executor.Executor, cfg *cli.Config) error {
	ctx := context.Background()
	dev := device.Gather(ctx, exec)
	loggedInUser, _ := exec.LoggedInUser()

	searchDirs := resolveScanSearchDirs(exec, cfg.SearchDirs)
	audit := configaudit.NewNPMRCDetector(exec).Detect(ctx, searchDirs, loggedInUser)

	if cfg.OutputFormat == "json" {
		return scanJSONEncoder(os.Stdout).Encode(audit)
	}
	output.PrettyNPMRC(os.Stdout, &audit, dev, cfg.ColorMode)
	return nil
}

// runPipConfigOnly executes only the pip-config detector and renders the
// verbose pretty view (or JSON when --json is also passed).
func runPipConfigOnly(exec executor.Executor, cfg *cli.Config) error {
	ctx := context.Background()
	dev := device.Gather(ctx, exec)
	loggedInUser, _ := exec.LoggedInUser()

	audit := configaudit.NewPipConfigDetector(exec).Detect(ctx, loggedInUser)

	if cfg.OutputFormat == "json" {
		return scanJSONEncoder(os.Stdout).Encode(audit)
	}
	output.PrettyPipConfig(os.Stdout, &audit, dev, cfg.ColorMode)
	return nil
}

// runPnpmRCOnly executes only the pnpm detector and renders the verbose
// pretty view (or JSON when --json is also passed).
func runPnpmRCOnly(exec executor.Executor, cfg *cli.Config) error {
	ctx := context.Background()
	dev := device.Gather(ctx, exec)
	loggedInUser, _ := exec.LoggedInUser()

	searchDirs := resolveScanSearchDirs(exec, cfg.SearchDirs)
	audit := configaudit.NewPnpmDetector(exec).WithSkipper(auditSkipper(exec, cfg)).Detect(ctx, searchDirs, loggedInUser)

	if cfg.OutputFormat == "json" {
		return scanJSONEncoder(os.Stdout).Encode(audit)
	}
	output.PrettyPnpm(os.Stdout, &audit, dev, cfg.ColorMode)
	return nil
}

// runBunfigOnly executes only the bun detector and renders the verbose
// pretty view (or JSON when --json is also passed).
func runBunfigOnly(exec executor.Executor, cfg *cli.Config) error {
	ctx := context.Background()
	dev := device.Gather(ctx, exec)
	loggedInUser, _ := exec.LoggedInUser()

	searchDirs := resolveScanSearchDirs(exec, cfg.SearchDirs)
	audit := configaudit.NewBunDetector(exec).WithSkipper(auditSkipper(exec, cfg)).Detect(ctx, searchDirs, loggedInUser)

	if cfg.OutputFormat == "json" {
		return scanJSONEncoder(os.Stdout).Encode(audit)
	}
	output.PrettyBun(os.Stdout, &audit, dev, cfg.ColorMode)
	return nil
}

// runYarnRCOnly executes only the yarn detector (covering both .yarnrc and
// .yarnrc.yml) and renders the verbose pretty view (or JSON when --json is
// also passed).
func runYarnRCOnly(exec executor.Executor, cfg *cli.Config) error {
	ctx := context.Background()
	dev := device.Gather(ctx, exec)
	loggedInUser, _ := exec.LoggedInUser()

	searchDirs := resolveScanSearchDirs(exec, cfg.SearchDirs)
	audit := configaudit.NewYarnDetector(exec).WithSkipper(auditSkipper(exec, cfg)).Detect(ctx, searchDirs, loggedInUser)

	if cfg.OutputFormat == "json" {
		return scanJSONEncoder(os.Stdout).Encode(audit)
	}
	output.PrettyYarn(os.Stdout, &audit, dev, cfg.ColorMode)
	return nil
}

// resolveScanSearchDirs expands `$HOME` to the logged-in user's home dir
// and leaves other entries unchanged. Mirrors the helper inside scan.Run
// so --npmrc walks the same project tree the full scan would.
func resolveScanSearchDirs(exec executor.Executor, dirs []string) []string {
	resolved := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d == "$HOME" {
			if u, err := exec.LoggedInUser(); err == nil {
				d = u.HomeDir
			}
		}
		resolved = append(resolved, d)
	}
	return resolved
}

// scanJSONEncoder returns a 2-space-indented JSON encoder that doesn't
// HTML-escape — same conventions as the standard scan output.
func scanJSONEncoder(w io.Writer) *json.Encoder {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc
}

// findLegacyLeftovers checks the legacy ~/.stepsecurity dir for agent
// files the operator may have moved (intentionally) to a new install
// dir. Returns basenames of present diagnostic files (config.json is
// excluded: the legacy copy is still the first place the agent reads, so
// its presence there is expected and not a leftover to migrate).
func findLegacyLeftovers(legacy string) []string {
	candidates := []string{
		"agent.error.log",
		"agent.error.log.prev",
		"agent.log",
		"agent.log.prev",
		"ai-agent-hook-errors.jsonl",
	}
	var found []string
	for _, name := range candidates {
		if _, err := os.Stat(filepath.Join(legacy, name)); err == nil {
			found = append(found, name)
		}
	}
	return found
}

// runHookStateReconcile polls agent-api for the desired AI-agent hook
// state and reconciles local hook installation to match. Silent no-op
// in community mode (enterprise config missing) — the existing scan
// path stays unaffected. Failures are logged but never crash main.
// gateSkipsRun consults the server-driven run gate. True means this
// invocation must exit 0 without scanning — the backend says the device isn't
// due yet, or another instance is already mid-scan. One Progress line is the
// skip's entire footprint: no beacon, no run-status row, no phases. Every
// gate failure returns false (fail-open), so this can never suppress a scan
// on error. The gate also resolves the tenant's credential settings; they are
// copied onto cfg so every managed entry point hands the same answer to
// telemetry.Run.
func gateSkipsRun(exec executor.Executor, log *progress.Logger, cfg *cli.Config) bool {
	// The master-image builder never scans, whichever path led here (the
	// default enterprise verb, the install-time scan, send-telemetry): an
	// image team signs in to update the image, and that session must not
	// register the imaging machine as a device. Before the check-in, so
	// nothing reaches the backend; --force-scan does not override it.
	if device.ImageBuilderActive(exec) {
		log.Progress("Image builder: scans are off on this machine (configure --image-builder=false to turn them back on)")
		return true
	}
	// A run inside a WSL distro gates under the identity its host gave it, not
	// under the distro's own (absent) serial.
	res := rungate.Evaluate(context.Background(), exec, log, cfg.ForceScan,
		wslguest.DeviceID(cfg.WSLHostSerial, cfg.WSLDistroID))
	cfg.CredentialScanningDisabled = res.CredentialScanningDisabled
	cfg.CredentialKeyFragments = res.CredentialKeyFragments
	cfg.DeltaScanEnabled = res.DeltaScanEnabled
	if !res.Skip {
		log.Progress("Run gate: proceeding with this run (%s)", res.Reason)
		// Carry the decision into telemetry.Run so it echoes a line inside the
		// captured execution log (the gate runs before log capture starts).
		cfg.GateProceedReason = res.Reason
		// Carry the tenant's WSL switch into the run. Only set on the proceed
		// path: a skipped run scans nothing at all.
		cfg.WSLScanEnabled = res.WSL.Enabled
		cfg.WSLScanReason = res.WSL.Reason
		return false
	}
	if res.Detail != "" {
		log.Progress("Run gate: skipping this run (%s) — %s", res.Reason, res.Detail)
	} else {
		log.Progress("Run gate: skipping this run (%s)", res.Reason)
	}
	return true
}

// writeHeartbeat stamps last-run.json with this run's start metadata. Wholly
// best-effort: a write failure (read-only home, disabled install dir) is
// logged at debug and never affects the run. The invocation method reuses the
// scheduler-footprint detection telemetry already does, so the heartbeat
// distinguishes a scheduled fire from a manual run.
func writeHeartbeat(exec executor.Executor, command string, log *progress.Logger) {
	if err := heartbeat.Write(paths.HeartbeatFile(), command, telemetry.DetectInvocationMethod(exec, log)); err != nil {
		log.Debug("heartbeat: failed to write %s: %v", paths.HeartbeatFile(), err)
	}
}

// resolvedIdentityLine renders "<id> (source: env|config|serial)" for
// `configure show`, or the reason the template cannot be completed here. It
// lives in main because the device package depends on config, so config
// cannot resolve the identity itself.
func resolvedIdentityLine(exec executor.Executor) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	id := device.ResolvedDeviceID(ctx, exec)
	if id.Incomplete {
		return fmt.Sprintf("(incomplete: template %q cannot be completed on this machine)", id.Template)
	}
	line := fmt.Sprintf("%s (source: %s)", id.DeviceID, id.Source)
	if id.Source == device.IdentitySourceEnv {
		line += " via " + device.EnvDeviceID
	}
	if id.PerSession {
		if id.UserToken == "" {
			line += "; per-session scanning is on and this context has no signed-in user, so a scan here is skipped"
		} else {
			line += fmt.Sprintf("; per-session scanning is on (%s), this session reports as user %s", device.PerSessionReason(exec), id.UserToken)
		}
	}
	if id.Issue != "" {
		line += " — " + id.Issue
	}
	return line
}

// identityView is the `identity --json` object: the id every backend call of
// a run uses, where it came from, and the session facts (whether this host
// scans per session and which user token this session reports). The loaders
// read it to report run failures under the same id as the agent.
type identityView struct {
	DeviceID     string `json:"device_id"`
	Source       string `json:"source"`
	Template     string `json:"template,omitempty"`
	PerSession   bool   `json:"per_session"`
	SessionScope string `json:"session_scope,omitempty"`
	UserToken    string `json:"user_token,omitempty"`
	Incomplete   bool   `json:"incomplete"`
	Serial       string `json:"serial,omitempty"`
	Issue        string `json:"issue,omitempty"`
	// ImageBuilder is true when the machine-bound master-image switch is on
	// here: scans exit before any beacon (configure --image-builder).
	ImageBuilder bool `json:"image_builder"`
}

// printIdentity is the `identity` verb. It exits 0 even for an incomplete
// identity: the output says so, and a caller that needs an id checks the
// field rather than the exit code.
func printIdentity(exec executor.Executor, cfg *cli.Config) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	// Today's prospective visit was taken at startup (before the scope was
	// chosen), so this resolves exactly what the next scan would.
	id := device.ResolvedDeviceID(ctx, exec)
	if cfg.OutputFormat == "json" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		_ = enc.Encode(identityView{DeviceID: id.DeviceID, Source: id.Source, Template: id.Template, PerSession: id.PerSession,
			SessionScope: id.SessionScope, UserToken: id.UserToken, Incomplete: id.Incomplete,
			Serial: id.Serial, Issue: id.Issue, ImageBuilder: device.ImageBuilderActive(exec)})
		return
	}
	fmt.Printf("%-16s %s\n", "Device ID:", resolvedIdentityLine(exec))
	fmt.Printf("%-16s %s\n", "Template:", displayOrNone(id.Template))
	fmt.Printf("%-16s %v\n", "Per session:", id.PerSession)
	fmt.Printf("%-16s %s\n", "Session scope:", displayOrNone(id.SessionScope))
	fmt.Printf("%-16s %s\n", "User token:", displayOrNone(id.UserToken))
	fmt.Printf("%-16s %s\n", "Serial:", displayOrNone(id.Serial))
	fmt.Printf("%-16s %v\n", "Image builder:", device.ImageBuilderActive(exec))
}

// imageBuilderLine is the `configure show` value of the master-image switch.
func imageBuilderLine(exec executor.Executor) string {
	if device.ImageBuilderActive(exec) {
		return "true (scans are off on this machine; hosts built from its image scan normally)"
	}
	return "false (default)"
}

func displayOrNone(v string) string {
	if v == "" {
		return "(none)"
	}
	return v
}

// retireCandidatesOnUninstall decides whether `uninstall` retires this device
// (`--retire` / `--no-retire`, else config.json's retire_on_uninstall, written
// at provisioning time so a plain `msiexec /x` needs no extra arguments) and
// collects every identity to retire while the state is still on disk: the
// resolved machine identity plus every id the cached run records on this
// host were written under (an older build's per-user ids included), so an
// MSI custom action running as SYSTEM leaves no row behind. Nil when nothing
// is to be retired.
func retireCandidatesOnUninstall(exec executor.Executor, log *progress.Logger, cfg *cli.Config) []string {
	retireWanted := cfg.UninstallRetire || (config.RetireOnUninstall && !cfg.UninstallNoRetire)
	if !retireWanted {
		return nil
	}
	if !config.IsEnterpriseMode() {
		log.Debug("retire: skipped (no enterprise config)")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), retire.TotalBudget)
	defer cancel()
	ids := retire.CollectIdentities(ctx, exec, log)
	if len(ids) == 0 {
		log.Warn("retire: no device id could be resolved; the device stays registered until it is retired from the dashboard or by inactivity")
	}
	return ids
}

// holdScansForRetire waits (bounded by retire.ScanHoldBudget) until no scan
// runs on this host and returns the lock release, or idle=false with a
// warning when one still runs: the retire is then skipped so a late upload
// cannot restore a device the dashboard just dropped. Nothing to retire
// means nothing to wait for.
func holdScansForRetire(log *progress.Logger, ids []string) (release func(), idle bool) {
	if len(ids) == 0 {
		return func() {}, true
	}
	ctx, cancel := context.WithTimeout(context.Background(), retire.ScanHoldBudget)
	defer cancel()
	release, idle = retire.HoldScans(ctx, log)
	if !idle {
		log.Warn("a scan is still running after %s; not retiring: the device stays registered until it is retired from the dashboard or by inactivity (run `uninstall --retire` once the scan has finished)", retire.ScanHoldBudget)
	}
	return release, idle
}

// retireDevicesOnUninstall posts the retire for each collected identity once
// the scheduler is gone, so nothing can report under them afterwards. A
// failure is a warning, never an exit code.
func retireDevicesOnUninstall(exec executor.Executor, log *progress.Logger, ids []string) {
	if len(ids) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), retire.BudgetFor(len(ids)))
	defer cancel()
	for _, id := range ids {
		status, err := retire.Post(ctx, config.APIEndpoint, config.APIKey, config.CustomerID, id, buildinfo.Version, exec.GOOS(), retire.ReasonUninstall)
		switch {
		case err == nil && status == retire.StatusOutOfScope:
			// The tenant limits retirement to chosen device tags (Settings,
			// Device activity) and this device is not among them.
			log.Progress("Device %s is outside the dashboard's retirement scope; left registered", id)
		case err == nil && status == retire.StatusUnknownDevice:
			log.Debug("retire: %s is not registered in the dashboard; nothing to retire", id)
		case err == nil:
			log.Progress("Retired device %s in the dashboard", id)
		case errors.Is(err, retire.ErrNotSupported):
			log.Warn("retire: the dashboard backend does not support device retirement yet; %s stays registered (retire it from the dashboard or let inactivity retire it)", id)
		default:
			log.Warn("retire %s: %v", id, err)
		}
	}
}

func runHookStateReconcile(exec executor.Executor, log *progress.Logger, runCfg *cli.Config) {
	if !featuregate.IsEnabled(featuregate.FeatureAIAgentHooks) {
		log.Debug("hook-state reconcile: skipped (feature gated)")
		return
	}
	cfg, ok := ingest.Snapshot()
	if !ok {
		log.Debug("hook-state reconcile: skipped (no enterprise config)")
		return
	}
	fetcher, ok := state.NewHTTPFetcher(cfg, nil)
	if !ok {
		log.Debug("hook-state reconcile: skipped (fetcher init refused config)")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), hookReconcileTimeout)
	defer cancel()

	dev := device.Gather(ctx, exec)
	deviceID := device.IDForGuest(dev, runCfg.WSLHostSerial, runCfg.WSLDistroID)
	if deviceID == "" || deviceID == "unknown" {
		log.Warn("hook-state reconcile: device identity unresolved; skipping")
		return
	}

	r := &state.Reconciler{
		Exec:        exec,
		Fetcher:     fetcher,
		CustomerID:  cfg.CustomerID,
		DeviceID:    deviceID,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
		InstallFn:   aiagentscli.RunInstall,
		UninstallFn: aiagentscli.RunUninstall,
	}
	if err := r.Reconcile(ctx); err != nil {
		log.Warn("hook-state reconcile: %v", err)
		aiagentscli.AppendError("reconcile", "reconcile_failed", err.Error(), "")
	}
}

// devicePolicyEnforceTimeout caps the entire IDE-extension enforcement step (fetch +
// managed-policy probe + settings.json write/readback + compliance report).
// The two network calls are each bounded by devicepolicy.DefaultHTTPTimeout; the
// rest is local file/registry I/O.
const devicePolicyEnforceTimeout = 30 * time.Second

func resolveDevicePolicyTarget(exec executor.Executor, log *progress.Logger) (executor.Executor, func(), bool) {
	targetExec, restore, err := devicepolicy.ConfigureCacheTarget(exec, log.Warn)
	if errors.Is(err, secureuserfile.ErrNoTargetUser) {
		log.Debug("device-policy enforce: no active target user; preserving user-scoped state")
		return nil, func() {}, false
	}
	if err != nil {
		log.Warn("device-policy enforce: target setup failed: %s", redact.String(err.Error()))
		return nil, func() {}, false
	}
	return targetExec, restore, true
}

// runIDEExtensionEnforce fetches the device's effective IDE-extension policy
// and converges the user-scope VS Code settings.json (extensions.allowed) to
// match, then reports compliance — all on the existing scheduled cycle and the
// existing agent auth channel. Windows, macOS, and Linux are all enforced this
// way; a device whose VS Code is already governed by a real MDM policy
// (registry / policy.json / managed preferences) is detected by the
// reconciler's probe and reported mdm_managed instead. Gated behind
// FeatureDevicePolicy and a silent no-op in community mode (enterprise
// config missing). Failures are logged but never crash main.
func runIDEExtensionEnforce(exec executor.Executor, log *progress.Logger, runCfg *cli.Config) {
	if !featuregate.IsEnabled(featuregate.FeatureDevicePolicy) {
		log.Debug("ide-extension enforce: skipped (feature gated)")
		return
	}
	writer, ok := devicepolicy.NewWriter(exec)
	if !ok {
		// No user-scope settings path (no home / %APPDATA%). The write path
		// no-ops on a nil Writer, but verify-only (MDM) mode owns nothing on
		// disk and must still probe and report — so continue, don't return.
		log.Debug("ide-extension enforce: no settings path; verify-only still runs if assigned")
	}
	cfg, ok := ingest.Snapshot()
	if !ok {
		log.Debug("ide-extension enforce: skipped (no enterprise config)")
		return
	}
	fetcher, ok := devicepolicy.NewHTTPFetcher(cfg, nil)
	if !ok {
		log.Debug("ide-extension enforce: skipped (fetcher init refused config)")
		return
	}
	reporter, ok := devicepolicy.NewHTTPReporter(cfg, nil)
	if !ok {
		log.Debug("ide-extension enforce: skipped (reporter init refused config)")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	defer cancel()

	dev := device.Gather(ctx, exec)
	deviceID := device.IDForGuest(dev, runCfg.WSLHostSerial, runCfg.WSLDistroID)
	if deviceID == "" || deviceID == "unknown" {
		log.Warn("ide-extension enforce: device identity unresolved; skipping")
		return
	}

	r := &devicepolicy.Reconciler{
		Fetcher:    fetcher,
		Reporter:   reporter,
		Writer:     writer,
		CustomerID: cfg.CustomerID,
		DeviceID:   deviceID,
		Platform:   dev.Platform,
		// Probe defaults to devicepolicy.ProbeManagedPolicy (per-OS) when nil.
		Logf:  func(format string, args ...any) { log.Debug(format, args...) },
		Warnf: log.Warn,
	}
	if err := r.Reconcile(ctx); err != nil {
		log.Warn("ide-extension enforce: %s", redact.String(err.Error()))
	}
}

// runAIAgentPolicyEnforce converges Claude Code and Codex to the signed MCP
// policy of the signed-in user. It runs only as that user: root, SYSTEM and
// service accounts never install a hook or fetch for a guessed identity.
// Failures never crash main.
func runAIAgentPolicyEnforce(exec executor.Executor, log *progress.Logger, runCfg *cli.Config) {
	if !featuregate.IsEnabled(featuregate.FeatureDevicePolicy) || !devicepolicy.AIAgentPolicyAvailable() {
		log.Debug("ai-agent policy: skipped (not available in this build)")
		return
	}
	cfg, ok := ingest.Snapshot()
	if !ok {
		log.Debug("ai-agent policy: skipped (no enterprise config)")
		return
	}
	if runtime.GOOS == model.PlatformWindows {
		// An uninstall there runs elevated and cannot take the hook out of a
		// user's settings, and a hook without its program blocks every MCP call.
		log.Debug("ai-agent policy: skipped (not supported on Windows)")
		return
	}
	if exec.IsRoot() {
		log.Debug("ai-agent policy: skipped (user_context_required: running elevated)")
		return
	}
	fetcher, fetchOK := devicepolicy.NewHTTPFetcher(cfg, nil)
	reporter, reportOK := devicepolicy.NewHTTPReporter(cfg, nil)
	if !fetchOK || !reportOK {
		log.Debug("ai-agent policy: skipped (client init refused config)")
		return
	}
	executable, err := aiagentscli.Resolve()
	if err != nil {
		log.Warn("ai-agent policy: %s", redact.String(err.Error()))
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	dev := device.Gather(ctx, exec)
	cancel()
	deviceID := device.IDForGuest(dev, runCfg.WSLHostSerial, runCfg.WSLDistroID)
	if deviceID == "" || deviceID == "unknown" {
		log.Warn("ai-agent policy: device identity unresolved; skipping")
		return
	}
	if dev.UserToken == "" {
		log.Debug("ai-agent policy: skipped (user_context_required: no signed-in user)")
		return
	}

	skipper := auditSkipper(exec, runCfg)
	for _, target := range devicepolicy.AIAgentTargets {
		r := &devicepolicy.AIAgentReconciler{
			Exec:       exec,
			Skipper:    skipper,
			Fetcher:    fetcher.ForUser(dev.UserToken),
			Reporter:   reporter,
			CustomerID: cfg.CustomerID,
			DeviceID:   deviceID,
			UserToken:  dev.UserToken,
			Platform:   dev.Platform,
			Target:     target,
			Executable: executable,
			Logf:       log.Debug,
			Warnf:      log.Warn,
		}
		ctx, cancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
		if err := r.Reconcile(ctx); err != nil {
			log.Warn("ai-agent policy: target=%s %s", target, redact.String(err.Error()))
		}
		cancel()
	}
}

// removeAIAgentPolicy takes the MCP policy out of the user's AI clients on
// uninstall, also in a build that can no longer verify one. An elevated
// uninstall leaves other users' settings alone.
func removeAIAgentPolicy(exec executor.Executor, log *progress.Logger, runCfg *cli.Config) {
	if exec.IsRoot() {
		if !devicepolicy.AIAgentPolicyAvailable() || runtime.GOOS == model.PlatformWindows {
			return
		}
		log.Warn("AI agent policy hooks in user profiles were not removed. A user with a policy must run uninstall from their own account, or their MCP calls stay blocked.")
		return
	}
	targetExec, restoreTarget, ok := resolveDevicePolicyTarget(exec, log)
	if !ok {
		return
	}
	defer restoreTarget()
	executable, err := aiagentscli.Resolve()
	if err != nil {
		log.Debug("ai-agent policy: %s", redact.String(err.Error())) // recorded hooks are still removed
	}
	ctx, cancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	defer cancel()
	if err := devicepolicy.RemoveAIAgentPolicy(ctx, targetExec, auditSkipper(targetExec, runCfg), executable); err != nil {
		log.Warn("AI agent policy was not fully removed: %s", redact.String(err.Error()))
	}
}

// runPackageConfigEnforce runs npm, PyPI, and Go independently after resolving their
// shared enterprise and device identity once. Failures never crash main.
func runPackageConfigEnforce(exec executor.Executor, log *progress.Logger, runCfg *cli.Config) {
	cfg, ok := ingest.Snapshot()
	if !ok {
		log.Debug("package-config enforce: skipped (no enterprise config)")
		return
	}
	fetcher, ok := devicepolicy.NewHTTPFetcher(cfg, nil)
	if !ok {
		log.Debug("package-config enforce: skipped (fetcher init refused config)")
		return
	}
	reporter, ok := devicepolicy.NewHTTPReporter(cfg, nil)
	if !ok {
		log.Debug("package-config enforce: skipped (reporter init refused config)")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	dev := device.Gather(ctx, exec)
	cancel()
	deviceID := device.IDForGuest(dev, runCfg.WSLHostSerial, runCfg.WSLDistroID)
	if deviceID == "" || deviceID == "unknown" {
		log.Warn("package-config enforce: device identity unresolved; skipping")
		return
	}
	runPackageConfigLanes(exec, log, fetcher, reporter, cfg.CustomerID, deviceID, dev.Platform)
}

func runPackageConfigLanes(exec executor.Executor, log *progress.Logger, fetcher devicepolicy.Fetcher, reporter devicepolicy.Reporter, customerID, serial, platform string) {
	npmCtx, npmCancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	npmErr := runNPMPackageConfigLane(npmCtx, exec, log, fetcher, reporter, customerID, serial, platform)
	npmCancel()
	if npmErr != nil {
		wrapped := fmt.Errorf("npm package-config enforce: %w", npmErr)
		log.Warn("%s", redact.String(wrapped.Error()))
	}

	pypiCtx, pypiCancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	pypiErr := runPyPIPackageConfigLane(pypiCtx, exec, log, fetcher, reporter, customerID, serial, platform)
	pypiCancel()
	if pypiErr != nil {
		wrapped := fmt.Errorf("PyPI package-config enforce: %w", pypiErr)
		log.Warn("%s", redact.String(wrapped.Error()))
	}

	goCtx, goCancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	goErr := runGoPackageConfigLane(goCtx, exec, log, fetcher, reporter, customerID, serial, platform)
	goCancel()
	if goErr != nil {
		wrapped := fmt.Errorf("go package-config enforce: %w", goErr)
		log.Warn("%s", redact.String(wrapped.Error()))
	}

	javaCtx, javaCancel := context.WithTimeout(context.Background(), devicePolicyEnforceTimeout)
	javaErr := runJavaPackageConfigLane(javaCtx, exec, log, fetcher, reporter, customerID, serial, platform)
	javaCancel()
	if javaErr != nil {
		wrapped := fmt.Errorf("java package-config enforce: %w", javaErr)
		log.Warn("%s", redact.String(wrapped.Error()))
	}
}

func runNPMPackageConfigLane(ctx context.Context, exec executor.Executor, log *progress.Logger, fetcher devicepolicy.Fetcher, reporter devicepolicy.Reporter, customerID, serial, platform string) error {
	var w *devicepolicy.NPMRCWriter
	r := &devicepolicy.Reconciler{
		Fetcher:    fetcher,
		Reporter:   reporter,
		CustomerID: customerID,
		DeviceID:   serial,
		Platform:   platform,
		Category:   devicepolicy.CategoryPackageConfig,
		Target:     devicepolicy.TargetNPM,
		Render: func(policy json.RawMessage) (string, error) {
			return devicepolicy.RenderNPMRCBlock(policy, serial)
		},
		OwnsByMarker:        true,
		OwnershipKey:        devicepolicy.NPMOwnedKey,
		OwnershipStateValue: devicepolicy.NPMOwnershipValue,
		Logf:                func(format string, args ...any) { log.Debug(format, args...) },
		Warnf:               log.Warn,
	}
	r.InitWriter = func() error {
		var err error
		w, err = devicepolicy.NewNPMRCWriter(exec)
		if err != nil {
			return err
		}
		w.SetLogf(func(format string, args ...any) { log.Debug(format, args...) })
		r.Writer = w
		r.Converged = w.Converged
		r.CompleteState = w.CompleteState
		r.PrepareClear = w.PrepareClear
		r.ProbeExpected = w.ProbeExpected
		r.RestoreSnapshot = w.RestoreSnapshot
		r.ProbeContent = w.ProbeContentNPM
		return nil
	}
	err := r.Reconcile(ctx)
	if w != nil {
		_ = w.Close()
	}
	return err
}

func runPyPIPackageConfigLane(ctx context.Context, exec executor.Executor, log *progress.Logger, fetcher devicepolicy.Fetcher, reporter devicepolicy.Reporter, customerID, serial, platform string) error {
	coordinator := &devicepolicy.PyPICoordinator{
		Fetcher:    fetcher,
		Reporter:   reporter,
		Exec:       exec,
		CustomerID: customerID,
		DeviceID:   serial,
		Platform:   platform,
		Logf:       func(format string, args ...any) { log.Debug(format, args...) },
		Warnf:      log.Warn,
	}
	return coordinator.Reconcile(ctx)
}

func runGoPackageConfigLane(ctx context.Context, exec executor.Executor, log *progress.Logger, fetcher devicepolicy.Fetcher, reporter devicepolicy.Reporter, customerID, serial, platform string) error {
	coordinator := &devicepolicy.GoCoordinator{
		Fetcher:    fetcher,
		Reporter:   reporter,
		Exec:       exec,
		CustomerID: customerID,
		DeviceID:   serial,
		Platform:   platform,
		Logf:       func(format string, args ...any) { log.Debug(format, args...) },
		Warnf:      log.Warn,
	}
	return coordinator.Reconcile(ctx)
}

func runJavaPackageConfigLane(ctx context.Context, exec executor.Executor, log *progress.Logger, fetcher devicepolicy.Fetcher, reporter devicepolicy.Reporter, customerID, serial, platform string) error {
	coordinator := &devicepolicy.JavaCoordinator{
		Fetcher:    fetcher,
		Reporter:   reporter,
		Exec:       exec,
		CustomerID: customerID,
		DeviceID:   serial,
		Platform:   platform,
		Logf:       func(format string, args ...any) { log.Debug(format, args...) },
		Warnf:      log.Warn,
	}
	return coordinator.Reconcile(ctx)
}
