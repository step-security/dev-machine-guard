package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/step-security/dev-machine-guard/internal/buildinfo"
	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/firewall"
	"github.com/step-security/dev-machine-guard/internal/launcher"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/schtasks"
	"github.com/step-security/dev-machine-guard/internal/selfupdate"
	"github.com/step-security/dev-machine-guard/internal/telemetry"
	"github.com/step-security/dev-machine-guard/internal/updatestate"
	"github.com/step-security/dev-machine-guard/internal/winproc"
)

// firewallMinBudget is how much of the bootstrap's update deadline must be
// left for the on-device firewall step to start; it then gets
// firewall.ReconcileTimeout. A step the bootstrap killed would count as an
// updater failure, so a long agent update skips it until the next tick.
const firewallMinBudget = 8 * time.Minute

// firewallStepAllowed reports whether the firewall step may run on this tick:
// as SYSTEM, with at least firewallMinBudget of the update deadline left.
func firewallStepAllowed(system bool, elapsed time.Duration) (bool, string) {
	if !system {
		return false, "not running as SYSTEM"
	}
	if left := launcher.DefaultUpdateDeadline - elapsed; left < firewallMinBudget {
		return false, "only " + left.Round(time.Second).String() + " of the update deadline left"
	}
	return true, ""
}

// runFirewallStep is the on-device firewall step of the SYSTEM update tick
// (MSI layout only: runSelfUpdate resolved it). It runs after the agent's own
// update, so a firewall problem never holds up agent updates, and it never
// changes the tick's exit code (the bootstrap counts that code toward the
// updater's failures). start is when this process began; stageFaults are
// the firewall zips the self-update could not stage on this tick.
func runFirewallStep(start time.Time, layout updatestate.Layout, selfExe string, hc *http.Client, deviceID func() string, stageFaults []firewall.StageFault, logf func(string, ...any)) {
	defer firewallGuard("update tick", logf, func(ctx context.Context, msg string) error {
		return telemetry.PostRunStatusFailed(ctx, hc, deviceID(), msg, firewall.InvocationMethod)
	})
	if ok, why := firewallStepAllowed(isLocalSystem(), time.Since(start)); !ok {
		logf("firewall: skipping the on-device firewall on this tick: %s", why)
		return
	}
	m := newFirewallManager(layout, selfExe, hc, deviceID, logf)
	m.StageFaults = stageFaults
	reconcileFirewall(m, logf)
}

// isLocalSystem is winproc.IsLocalSystem; tests replace it.
var isLocalSystem = winproc.IsLocalSystem

// reconcileFirewall runs m's Reconcile when the machine config exists.
func reconcileFirewall(m *firewall.Manager, logf func(string, ...any)) firewall.Outcome {
	if _, err := os.Stat(m.ConfigPath); err != nil {
		logf("firewall: skipping the on-device firewall: no machine config at %s", m.ConfigPath)
		return firewall.OutcomeNothing
	}
	ctx, cancel := context.WithTimeout(context.Background(), firewall.ReconcileTimeout)
	defer cancel()
	out := m.Reconcile(ctx)
	if out != firewall.OutcomeNothing {
		logf("firewall: on-device firewall step: %s", out)
	}
	return out
}

// firewallReportTimeout bounds firewallGuard's report.
const firewallReportTimeout = 30 * time.Second

// firewallGuard is deferred first in every on-device firewall call site
// (the update tick's firewall step, the MSI install and uninstall actions):
// a panic anywhere in it, including in building the manager or in the
// firewall package's own recovery, is logged and reported as
// on_device_firewall_unhandled_error (best-effort: report may be nil, and a
// panic in it is swallowed), and never reaches the caller, so it never
// changes the process's exit code (which the bootstrap counts, or msiexec
// acts on).
func firewallGuard(where string, logf func(string, ...any), report func(ctx context.Context, msg string) error) {
	r := recover()
	if r == nil {
		return
	}
	msg := fmt.Sprintf("%s: %v", where, r)
	func() {
		defer func() { _ = recover() }()
		logf("firewall: unhandled error in the on-device firewall (%s); continuing", msg)
	}()
	if report == nil {
		return
	}
	defer func() { _ = recover() }()
	ctx, cancel := context.WithTimeout(context.Background(), firewallReportTimeout)
	defer cancel()
	if err := report(ctx, firewall.CodeUnhandledError+": "+msg); err != nil {
		logf("firewall: %s not reported: %v", firewall.CodeUnhandledError, err)
	}
}

// firewallReporter posts a firewall run-status failure from the MSI's
// install or uninstall action, with the device id resolved as in
// removeFirewallOnUninstall.
func firewallReporter(exec executor.Executor, layout updatestate.Layout) func(ctx context.Context, msg string) error {
	return func(ctx context.Context, msg string) error {
		return telemetry.PostRunStatusFailed(ctx, selfupdate.NewHTTPClient(), firewallDeviceID(ctx, exec, layout)(), msg, firewall.InvocationMethod)
	}
}

// firewallDeviceID resolves the device id for a firewall report outside the
// update tick: as SYSTEM through device.SystemID (state\device-id), else
// the interactive resolution.
func firewallDeviceID(ctx context.Context, exec executor.Executor, layout updatestate.Layout) func() string {
	return sync.OnceValue(func() string {
		if winproc.IsLocalSystem() {
			return device.SystemID(ctx, exec, filepath.Join(layout.StateDir(), "device-id"), device.SystemProbeTimeout)
		}
		return resolveDeviceID(ctx)
	})
}

// firewallStageFault maps a self-update firewall staging failure to the
// on_device_firewall_* code the loaders report for the same failure.
func firewallStageFault(kind selfupdate.FirewallFault, err error) firewall.StageFault {
	code := firewall.CodeAppInstallFailed
	switch kind {
	case selfupdate.FirewallSignatureInvalid:
		code = firewall.CodeSignatureInvalid
	case selfupdate.FirewallChecksumMismatch:
		code = firewall.CodeChecksumMismatch
	case selfupdate.FirewallDownloadFailed:
		code = firewall.CodeDownloadFailed
	}
	return firewall.StageFault{Code: code, Msg: "staging the on-device firewall zip of an agent update: " + err.Error()}
}

// newFirewallManager wires firewall.Manager for an MSI layout: the machine
// config the SYSTEM tick read, the layout's protected state\ for staging and
// the report state, and the updater's proxy-aware client.
func newFirewallManager(layout updatestate.Layout, selfExe string, hc *http.Client, deviceID func() string, logf func(string, ...any)) *firewall.Manager {
	return &firewall.Manager{
		APIEndpoint: config.APIEndpoint, CustomerID: config.CustomerID, APIKey: config.APIKey,
		AgentVersion: buildinfo.Version, HTTP: hc, DeviceID: deviceID, Arch: selfupdate.NativeArch(),
		LagBehind: config.UpdateLagBehind, CooldownHours: config.UpdateCooldownHours,
		WantInstall: config.InstallOnDeviceFirewall != nil && *config.InstallOnDeviceFirewall,
		ConfigPath:  filepath.Join(layout.DataRoot, "config.json"),
		StateDir:    layout.StateDir(),
		BundleDirs:  bundleDirs(layout),
		SelfExe:     selfExe,
		Sys:         firewall.NewSystem(executor.NewReal()),
		Report: func(ctx context.Context, msg string) error {
			return telemetry.PostRunStatusFailed(ctx, hc, deviceID(), msg, firewall.InvocationMethod)
		},
		Logf: logf,
	}
}

// startFirewallSoon runs the SYSTEM update task once from the MSI's install
// action when the host is set to run the on-device firewall, so the firewall
// starts within minutes, not at the next hourly tick (up to about 75 min after
// msiexec). The tick it starts runs while the MSI transaction is still open,
// as an hourly tick sometimes already does: the updater does not adopt or
// stage from the seed while msiexec runs, a rollback stops DMG processes
// before restoring files (RunStopForMsiRollback), and the firewall step waits
// (bounded) for the transaction to end before it installs. If that wait runs
// out, the next hourly tick installs it. An install with no firewall zip to
// install (an MSI built without one) starts nothing and says so.
// Best-effort: a failure only means the firewall waits for that tick.
func startFirewallSoon(exec executor.Executor, log *progress.Logger) {
	var report func(ctx context.Context, msg string) error
	defer firewallGuard("install", log.Warn, func(ctx context.Context, msg string) error {
		if report == nil {
			return nil
		}
		return report(ctx, msg)
	})
	if config.InstallOnDeviceFirewall == nil || !*config.InstallOnDeviceFirewall {
		return
	}
	layout, err := ownLayout()
	if err != nil {
		return // not an MSI install: the loader owns the firewall
	}
	report = firewallReporter(exec, layout)
	if zip := firewallZipIn(bundleDirs(layout)); zip == "" {
		log.Warn("install_on_device_firewall is on, but this installation has no on-device firewall to install (no %s in %s): this MSI does not include it", updatestate.FirewallZipFile, strings.Join(bundleDirs(layout), " or "))
		return
	}
	if err := schtasks.RunUpdateNow(exec, log); err != nil {
		log.Warn("could not start the update task now (%v); it installs the on-device firewall on its next run", err)
		return
	}
	log.Progress("Started the update task: it installs the on-device firewall this MSI carries within minutes")
}

// msiLayout is ownLayout; tests replace it.
var msiLayout = ownLayout

// firewallZipIn is the first of dirs that holds the firewall zip, "" when
// none does.
func firewallZipIn(dirs []string) string {
	for _, d := range dirs {
		p := filepath.Join(d, updatestate.FirewallZipFile)
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// dropFirewallWithoutBundle removes install_on_device_firewall=true from
// configure's values on an MSI install that has no firewall zip to install
// (the MSI was built without one: no Windows firewall release was pinned
// for it, so INSTALLONDEVICEFIREWALL=1 is a no-op), and says why on w,
// which lands in the MSI log when the MSI's configure action runs it. It
// reports whether it removed it. Off an MSI layout, and for false, it does
// nothing.
func dropFirewallWithoutBundle(values map[string]any, w io.Writer) bool {
	if on, _ := values["install_on_device_firewall"].(bool); !on {
		return false
	}
	layout, err := msiLayout()
	if err != nil {
		return false
	}
	dirs := bundleDirs(layout)
	if firewallZipIn(dirs) != "" {
		return false
	}
	delete(values, "install_on_device_firewall")
	_, _ = fmt.Fprintf(w, "The on-device firewall was not turned on: this installation includes no on-device firewall to install (no %s in %s). This MSI does not include the on-device firewall; install_on_device_firewall is unchanged.\n",
		updatestate.FirewallZipFile, strings.Join(dirs, " or "))
	return true
}

// bundleDirs are where the firewall step looks for the bundled firewall zip:
// the confirmed version's dir (current, or previous while current is on
// probation: updatestate.ConfirmedVersion, the bootstrap's own pick rule),
// then the MSI's seed as a last resort. Never the running updater's own dir:
// the bootstrap runs the previous or the seed's updater during probation or
// after repeated updater failures, and installing from that dir would
// downgrade the firewall. A confirmed dir that is otherwise damaged keeps
// serving its zip: the zip is verified on its own (signature, sha256).
func bundleDirs(layout updatestate.Layout) []string {
	var dirs []string
	if d := layout.ConfirmedVersionDir(); d != "" {
		dirs = append(dirs, d)
	}
	if v, ok := layout.FindSeed(); ok {
		dirs = append(dirs, layout.SeedDir(v))
	}
	return dirs
}

// removeFirewallOnUninstall removes the on-device firewall in `uninstall`
// when this agent runs from an MSI layout (the MSI's uninstall action runs
// the seed agent): on MSI hosts the agent owns the firewall, and the firewall
// reads the config.json the uninstall leaves without an agent to manage it.
// On a loader install the loader removes it. Residue is logged and reported
// (on_device_firewall_uninstall_failed); it never fails the uninstall.
//
// It returns the firewall lock held (see firewall.Manager.Uninstall): call
// the returned func once the scheduled tasks are deleted and DMG's processes
// are stopped, so no update tick can install the firewall again mid-teardown.
// It is a no-op off an MSI layout.
func removeFirewallOnUninstall(exec executor.Executor, log *progress.Logger) (release func()) {
	release = func() {}
	var report func(ctx context.Context, msg string) error
	defer firewallGuard("uninstall", log.Warn, func(ctx context.Context, msg string) error {
		if report == nil {
			return nil
		}
		return report(ctx, msg)
	})
	selfExe, err := os.Executable()
	if err != nil {
		return release
	}
	layout, err := updatestate.ResolveLayout(selfExe)
	if err != nil {
		log.Debug("not an MSI layout (%v); the on-device firewall is left to the loader", err)
		return release
	}
	report = firewallReporter(exec, layout)
	ctx, cancel := context.WithTimeout(context.Background(), firewall.UninstallTimeout)
	defer cancel()
	deviceID := firewallDeviceID(ctx, exec, layout)
	m := newFirewallManager(layout, selfExe, selfupdate.NewHTTPClient(), deviceID, func(format string, args ...any) {
		log.Progress(format, args...)
	})
	left, release := m.Uninstall(ctx)
	if len(left) > 0 {
		log.Warn("the on-device firewall was not fully removed; still present: %s", strings.Join(left, ", "))
	}
	return release
}
