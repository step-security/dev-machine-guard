package firewall

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/step-security/dev-machine-guard/internal/updatestate"
)

// installRelease applies a downloaded release (test-key builds only, see
// testFirewallDownload): nothing when the installed exe is rel and the
// service runs it with this ConfigPath; otherwise download, verify and swap.
func (m *Manager) installRelease(ctx context.Context, rel release) Outcome {
	installed := m.exeVersionOf(ctx, m.exe())
	if installed.matches(rel) && m.serviceCurrent() {
		m.Logf("firewall: on-device firewall %s is up to date and running", rel)
		m.clearReports()
		return OutcomeUpToDate
	}
	return m.stageAndSwap(ctx, installed.String(), rel.String(), rel.key(), func(ctx context.Context) (string, string, bool) {
		return m.stage(ctx, rel)
	})
}

// installBundle installs or upgrades the firewall from the bundled zip, with
// no download: nothing when the installed exe is byte for byte the zip's and
// the service runs it with this ConfigPath; otherwise verify the zip and
// swap.
func (m *Manager) installBundle(ctx context.Context) Outcome {
	zip := m.findBundle()
	if zip == "" {
		msg := fmt.Sprintf("install_on_device_firewall is on, but no %s is in %s: the installed MSI either does not include the on-device firewall (see its release notes) or was installed without INSTALLONDEVICEFIREWALL=1; deploy an MSI that includes it, with INSTALLONDEVICEFIREWALL=1",
			updatestate.FirewallZipFile, strings.Join(m.BundleDirs, " or "))
		m.Logf("firewall: not installing the on-device firewall: %s", msg)
		m.fail(ctx, CodeBundleMissing, "", msg)
		return OutcomeFailed
	}
	if len(m.BundleDirs) > 1 && m.BundleDirs[0] != "" && !samePath(filepath.Dir(zip), m.BundleDirs[0]) {
		m.noteSeedFallback(ctx, m.BundleDirs[0], zip)
	}
	if want, err := zipExeSHA256(zip); err == nil {
		if got, err := updatestate.FileSHA256(m.exe()); err == nil && got == want && m.serviceCurrent() {
			m.Logf("firewall: the on-device firewall in %s is installed and running", zip)
			m.clearReports()
			return OutcomeUpToDate
		}
	}
	key, _ := updatestate.FileSHA256(zip)
	installed := m.exeVersionOf(ctx, m.exe())
	return m.stageAndSwap(ctx, installed.String(), "from "+zip, key, func(ctx context.Context) (string, string, bool) {
		return m.stageBundle(ctx, zip, key)
	})
}

// noteSeedFallback logs that the zip comes from the seed, not from the
// confirmed version's dir, and why. When that version's manifest lists a
// firewall zip that is gone (deleted, quarantined, replaced by a folder), it
// is also reported (on_device_firewall_bundle_fallback): the seed's zip may
// be older than the confirmed version's. A version staged while the
// firewall was off lists none: that is expected, and only logged.
func (m *Manager) noteSeedFallback(ctx context.Context, confirmed, zip string) {
	want := filepath.Join(confirmed, updatestate.FirewallZipFile)
	if man, err := updatestate.ReadManifest(confirmed); err != nil || man.Files[updatestate.FirewallZipFile] == "" {
		m.Logf("firewall: the confirmed version (%s) carries no firewall zip; installing the seed's %s", confirmed, zip)
		return
	}
	why := "is missing"
	if fi, err := os.Lstat(want); err == nil {
		why = "is not a regular file"
		if fi.Mode().IsRegular() {
			why = "cannot be used"
		}
	} else if !os.IsNotExist(err) {
		why = fmt.Sprintf("cannot be read (%v)", err)
	}
	msg := fmt.Sprintf("%s %s although its version lists it; installing the seed's %s instead", want, why, zip)
	m.Logf("firewall: %s", msg)
	m.keepError = true
	m.fail(ctx, CodeBundleFallback, "", msg)
}

// findBundle is the first BundleDirs entry that holds the firewall zip.
func (m *Manager) findBundle() string {
	for _, d := range m.BundleDirs {
		if d == "" {
			continue
		}
		if p := filepath.Join(d, updatestate.FirewallZipFile); fileExists(p) {
			return p
		}
	}
	return ""
}

// stageAndSwap stages with stage (what is left of ctx minus swapBudget), then
// swaps the staged exe in: copy it beside the old one (.next), stop the
// service (at most stopTimeout), keep the old exe (.old), move the new one in
// and run its `install --config <ConfigPath>`, which registers (or updates)
// and starts the service. When that fails the old exe comes back and is
// installed again. The loader's Install-OnDeviceFirewall. The swap, once
// started, runs to its end on its own budget: an install cancelled half-way
// would leave the service stopped.
func (m *Manager) stageAndSwap(ctx context.Context, from, to, key string, stage func(context.Context) (exe, dir string, ok bool)) Outcome {
	stageCtx := ctx
	if dl, has := ctx.Deadline(); has {
		var cancel context.CancelFunc
		stageCtx, cancel = context.WithDeadline(ctx, dl.Add(-swapBudget))
		defer cancel()
	}
	if stageCtx.Err() != nil {
		m.Logf("firewall: not enough time left on this tick to replace the on-device firewall; the next tick does it")
		return OutcomeBusy
	}
	staged, dir, ok := stage(stageCtx)
	if dir != "" {
		defer func() { _ = os.RemoveAll(dir) }()
	}
	if !ok {
		return OutcomeFailed
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), swapBudget)
	defer cancel()

	exe := m.exe()
	// Copy the new exe next to the old one while the old one still runs, so
	// a failed copy leaves the installed firewall untouched.
	next, old := exe+".next", exe+".old"
	if err := os.MkdirAll(m.Dir, 0o755); err != nil { // #nosec G301 -- Program Files: SYSTEM/Admins write, Users read
		m.appInstallFailed(ctx, key, fmt.Sprintf("Failed to create %s: %v", m.Dir, err))
		return OutcomeFailed
	}
	_ = os.Remove(next)
	if err := copyFile(staged, next); err != nil {
		_ = os.Remove(next)
		m.appInstallFailed(ctx, key, fmt.Sprintf("Failed to copy the on-device firewall to %s: %v", m.Dir, err))
		return OutcomeFailed
	}

	st, _ := m.Sys.Service.Status()
	hadService := st.Exists
	if hadService {
		m.Logf("firewall: stopping the installed on-device firewall %s...", from)
		if !m.stopAndWait(ctx) {
			_ = os.Remove(next)
			msg := fmt.Sprintf("Service %s still running %s after stop", ServiceName, stopTimeout)
			m.Logf("firewall: the on-device firewall service did not stop, not replacing it")
			m.fail(ctx, CodeStopFailed, key, msg)
			// Leave it running as it was.
			_ = m.Sys.Service.Start()
			return OutcomeFailed
		}
	}

	// Renames in one dir, so the exe is never left half copied.
	hasOld := false
	_ = os.Remove(old)
	err := func() error {
		if fileExists(exe) {
			if err := os.Rename(exe, old); err != nil {
				return err
			}
			hasOld = true
		}
		return os.Rename(next, exe)
	}()
	if err != nil {
		if hasOld && !fileExists(exe) {
			_ = os.Rename(old, exe)
		}
		_ = os.Remove(next)
		if hadService {
			_ = m.Sys.Service.Start()
		}
		m.appInstallFailed(ctx, key, fmt.Sprintf("Failed to install %s: %v", exe, err))
		return OutcomeFailed
	}

	if out, code, ierr := m.runExe(ctx, exe, "install", "--config", m.ConfigPath); ierr != nil || code != 0 {
		rolledBack := "no previous version"
		if hasOld {
			m.Logf("firewall: the on-device firewall's install failed (exit %d); restoring the previous version", code)
			rolledBack = m.rollback(ctx, exe, old)
		}
		msg := fmt.Sprintf("%s install failed for %s (exit %d): %s (%s)", exe, to, code, out, rolledBack)
		m.Logf("firewall: failed to install the on-device firewall service: %s", msg)
		m.fail(ctx, CodeServiceInstallFailed, key, msg)
		return OutcomeFailed
	}
	// Best effort: a leftover is removed by the next upgrade.
	if hasOld {
		_ = os.Remove(old)
	}
	m.Logf("firewall: on-device firewall %s installed and started", to)
	m.clearReports()
	return OutcomeInstalled
}

func (m *Manager) appInstallFailed(ctx context.Context, key, msg string) {
	m.Logf("firewall: failed to install the on-device firewall: %s", msg)
	m.fail(ctx, CodeAppInstallFailed, key, msg)
}

// rollback puts the previous exe back and installs it again; it returns
// what happened, for the failure report.
func (m *Manager) rollback(ctx context.Context, exe, old string) string {
	_ = m.stopAndWait(ctx)
	if err := os.Remove(exe); err != nil && !os.IsNotExist(err) {
		return fmt.Sprintf("previous version restore failed: %v", err)
	}
	if err := os.Rename(old, exe); err != nil {
		return fmt.Sprintf("previous version restore failed: %v", err)
	}
	if out, code, err := m.runExe(ctx, exe, "install", "--config", m.ConfigPath); err != nil || code != 0 {
		return "previous version restored, its install failed: " + out
	}
	return "previous version restored"
}

// runExe runs the firewall exe with exeCommandTimeout; out is its combined
// output, trimmed.
func (m *Manager) runExe(ctx context.Context, exe string, args ...string) (out string, code int, err error) {
	stdout, stderr, code, err := m.Sys.Run(ctx, exeCommandTimeout, exe, args...)
	out = strings.TrimSpace(strings.TrimSpace(stdout) + " " + strings.TrimSpace(stderr))
	if err != nil && out == "" {
		out = err.Error()
	}
	return out, code, err
}

// serviceCurrent reports the service running exactly the installed exe as
// `<exe> run ... --config <ConfigPath>`, comparing the parsed program and
// --config value, not substrings (an .exe.old or a config.json.backup is not
// a match). A config path that moved needs `install` again.
func (m *Manager) serviceCurrent() bool {
	st, err := m.Sys.Service.Status()
	if err != nil || !st.Exists || !st.Running {
		return false
	}
	args := splitCommandLine(st.BinaryPath)
	if len(args) < 2 || !samePath(args[0], m.exe()) || args[1] != "run" {
		return false
	}
	config := ""
	for i := 2; i < len(args); i++ {
		switch {
		case args[i] == "--config" && i+1 < len(args):
			config = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--config="):
			config = strings.TrimPrefix(args[i], "--config=")
		}
	}
	return config != "" && samePath(config, m.ConfigPath)
}

// samePath compares two Windows paths, case-insensitively, after cleaning.
func samePath(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// stopAndWait stops the service and waits until it has stopped and no
// process runs the installed exe, at most stopTimeout. True when nothing
// runs any more (or there is no service). Stopping runs the firewall's
// teardown, which removes its NRPT rule, so DNS falls back to normal.
func (m *Manager) stopAndWait(ctx context.Context) bool {
	st, err := m.Sys.Service.Status()
	if err == nil && !st.Exists {
		return !m.Sys.ImageRunning(m.exe())
	}
	if err == nil && !st.Stopped {
		if serr := m.Sys.Service.Stop(); serr != nil {
			m.Logf("firewall: stopping %s: %v", ServiceName, serr)
		}
	}
	deadline := m.Now().Add(stopTimeout)
	for {
		st, err := m.Sys.Service.Status()
		stopped := err == nil && (!st.Exists || st.Stopped)
		if stopped && !m.Sys.ImageRunning(m.exe()) {
			return true
		}
		if !m.Now().Before(deadline) {
			return false
		}
		if m.Sleep(ctx, residueCheckPeriod*2) != nil {
			return false
		}
	}
}

// removeOnRequest is latest-firewall's "uninstall": nothing to do (and
// nothing reported) when the firewall is absent; otherwise remove it, report
// residue as on_device_firewall_uninstall_failed, or, when all is gone, tell
// the API so the console shows the device as removed at once.
func (m *Manager) removeOnRequest(ctx context.Context) Outcome {
	if !m.present() {
		m.Logf("firewall: the on-device firewall is set to be removed and is not installed")
		return OutcomeNothing
	}
	m.Logf("firewall: removing the on-device firewall as requested by the console...")
	if left := m.remove(ctx); len(left) > 0 {
		what := strings.Join(left, ", ")
		m.Logf("firewall: on-device firewall removal incomplete; still present: %s", what)
		m.fail(ctx, CodeUninstallFailed, "", "Still present after removing the on-device firewall: "+what)
		return OutcomeFailed
	}
	m.Logf("firewall: the on-device firewall was removed as requested by the console")
	m.clearReports()
	m.sendRemoved(ctx)
	return OutcomeRemoved
}

// remove is the loader's Uninstall-OnDeviceFirewall: the firewall's own
// `uninstall` first, while the exe is intact (it stops and deletes the
// service and removes the NRPT rule), then the service as a fallback, then
// the install dir and the data dir. It returns what is left.
func (m *Manager) remove(ctx context.Context) []string {
	if !m.Sys.Elevated() {
		m.Logf("firewall: removing the on-device firewall needs an elevated run (administrator or SYSTEM)")
		return []string{fmt.Sprintf("on-device firewall (%s, service %s)", m.Dir, ServiceName)}
	}
	exe := m.exe()
	if fileExists(exe) {
		if out, code, err := m.runExe(ctx, exe, "uninstall"); err != nil || code != 0 {
			m.Logf("firewall: the on-device firewall's uninstall did not complete (exit %d): %s; continuing", code, out)
		}
	}
	if st, err := m.Sys.Service.Status(); err == nil && st.Exists {
		// Removing the exe under a running service would break its
		// teardown: keep both and report them as left behind.
		if !m.stopAndWait(ctx) {
			m.Logf("firewall: the on-device firewall service did not stop, leaving it installed")
			return []string{"service " + ServiceName, m.Dir}
		}
		if err := m.Sys.Service.Delete(); err != nil {
			m.Logf("firewall: deleting %s: %v", ServiceName, err)
		}
	}
	_ = os.RemoveAll(m.Dir)
	if m.DataDir != "" {
		_ = os.RemoveAll(m.DataDir)
	}
	var left []string
	// A deleted service disappears once its last handle closes.
	for i := 0; i < residueChecks; i++ {
		left = nil
		if st, err := m.Sys.Service.Status(); err != nil || st.Exists {
			left = append(left, "service "+ServiceName)
		}
		if _, err := os.Lstat(m.Dir); err == nil {
			left = append(left, m.Dir)
		}
		if m.DataDir != "" {
			if _, err := os.Lstat(m.DataDir); err == nil {
				left = append(left, m.DataDir)
			}
		}
		if len(left) == 0 || i == residueChecks-1 {
			break
		}
		if m.Sleep(ctx, residueCheckPeriod) != nil {
			break
		}
	}
	if len(left) == 0 {
		m.Logf("firewall: removed the on-device firewall")
	}
	return left
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- our staged exe
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755) // #nosec G302 G304 -- an exe beside the installed one
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
