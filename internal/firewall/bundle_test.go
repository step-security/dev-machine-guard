package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/fwpath"
	"github.com/step-security/dev-machine-guard/internal/updatestate"
)

// The bundled zip installs with no download: only latest-firewall is asked
// (for removal), the release download URL and the packages mirror never.
func TestReconcile_BundleInstallsWithoutDownload(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.bundle(1, "0.2.0", "42", false) // the seed only (no self-update yet)
	h.serve("0.9.0", "99", makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.9.0", "99", false)}), testSigned)
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
	}
	if v := h.installedVersion(); v != "0.2.0 (42)" {
		t.Errorf("installed %q, want the bundled 0.2.0", v)
	}
	for i, u := range h.api.requests {
		if !strings.HasSuffix(u.Path, "/latest-firewall") {
			t.Errorf("request %d to %s%s: only latest-firewall may be asked", i, h.api.hosts[i], u.Path)
		}
	}
	if len(h.verified) != 1 || !strings.HasSuffix(h.verified[0], "|"+h.m.SelfExe) {
		t.Errorf("Authenticode checks %v, want one against the agent", h.verified)
	}
	h.wantReports()
	h.wantNoStaging()

	// Byte-identical exe and the service running it: up to date, no work.
	if got := h.m.Reconcile(context.Background()); got != OutcomeUpToDate {
		t.Fatalf("second Reconcile = %s", got)
	}
	if h.svc.stops != 0 || len(h.verified) != 1 {
		t.Errorf("an up-to-date firewall was touched (stops %d, checks %d)", h.svc.stops, len(h.verified))
	}
}

// The running version's zip (self-update brought it) wins over the seed's.
func TestReconcile_BundlePrefersRunningVersion(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.bundle(1, "0.1.0", "41", false)
	h.bundle(0, "0.2.0", "42", false)
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s", got)
	}
	if v := h.installedVersion(); v != "0.2.0 (42)" {
		t.Errorf("installed %q, want the running version's 0.2.0", v)
	}
}

// Turned on with no zip anywhere: reported once a day, nothing downloaded.
func TestReconcile_BundleMissing(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.serveExe("0.2.0", "42", false)
	if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
		t.Fatalf("Reconcile = %s", got)
	}
	h.wantReports(CodeBundleMissing)
	if h.api.assetHits() != 0 {
		t.Error("downloaded the firewall with no bundle")
	}
	h.m.Reconcile(context.Background())
	h.wantReports(CodeBundleMissing)
}

// The bundled zip is verified like a download, with the loader's codes.
func TestReconcile_BundleChecks(t *testing.T) {
	exe := exeContent("0.2.0", "42", false)
	good := func(t *testing.T) []byte { return makeZip(t, map[string][]byte{fwpath.ExeName: exe}) }
	for _, tc := range []struct {
		name   string
		zip    func(t *testing.T) []byte
		sum    string // "" = the zip's; "-" = no .sha256
		sig    string
		sigErr error
		pubErr error
		code   string
	}{
		{"no signed checksum", good, "", "", nil, nil, CodeSignatureInvalid},
		{"undecodable signature", good, "", "%%%", nil, nil, CodeSignatureDecodeFailed},
		{"bad signature", good, "", testSigned, errors.New("bad"), nil, CodeSignatureInvalid},
		{"sha256 sidecar mismatch", good, strings.Repeat("0", 64), testSigned, nil, nil, CodeChecksumMismatch},
		{"wrong publisher", good, "", testSigned, nil, errors.New("signed by someone else"), CodeAuthenticodeFailed},
		{"extra entry", func(t *testing.T) []byte {
			return makeZip(t, map[string][]byte{fwpath.ExeName: exe, "readme.txt": []byte("x")})
		}, "", testSigned, nil, nil, CodeUnpackFailed},
		{"not a zip", func(*testing.T) []byte { return []byte("nope") }, "", testSigned, nil, nil, CodeUnpackFailed},
		{"exe without a version", func(t *testing.T) []byte {
			return makeZip(t, map[string][]byte{fwpath.ExeName: []byte("not json")})
		}, "", testSigned, nil, nil, CodeBuildMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			h.sigErr, h.pubErr = tc.sigErr, tc.pubErr
			z := tc.zip(t)
			sum := tc.sum
			switch sum {
			case "":
				sum = sha(z)
			case "-":
				sum = ""
			}
			h.bundleFiles(0, z, sum, tc.sig)
			if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
				t.Fatalf("Reconcile = %s", got)
			}
			h.wantReports(tc.code)
			if fileExists(h.m.exe()) {
				t.Error("an unverified exe was installed")
			}
			h.wantNoStaging()
		})
	}
}

// A .sha256 sidecar is optional; the signature is not.
func TestReconcile_BundleWithoutSumFile(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	z := makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.2.0", "42", false)})
	h.bundleFiles(0, z, "", testSigned)
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
	}
}

// After a reported failure, the next step that completes posts lifecycle
// "succeeded" once (clearing the console's firewall error); a healthy step
// posts nothing; an unanswered post keeps the marker for the next step.
func TestReconcile_ReportsSucceededAfterFailure(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	marker := filepath.Join(h.m.StateDir, errorReportedFile)

	h.bundle(0, "0.2.0", "42", true) // install fails
	h.m.Reconcile(context.Background())
	h.wantReports(CodeServiceInstallFailed)
	if !fileExists(marker) {
		t.Fatal("no marker after a reported failure")
	}
	if len(h.api.events) != 0 {
		t.Fatalf("events after a failure: %v", h.api.events)
	}

	// The API is down for lifecycle: the marker stays.
	h.api.lifeStatus = 503
	h.bundle(0, "0.2.1", "43", false)
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s", got)
	}
	if !fileExists(marker) || len(h.api.events) != lifecycleAttempts {
		t.Fatalf("marker %v, events %v", fileExists(marker), h.api.events)
	}

	h.api.lifeStatus = 0
	if got := h.m.Reconcile(context.Background()); got != OutcomeUpToDate {
		t.Fatalf("Reconcile = %s", got)
	}
	if fileExists(marker) {
		t.Error("marker kept after the API took the event")
	}
	last := h.api.events[len(h.api.events)-1]
	if last != "succeeded" || h.api.lifecycle[len(h.api.lifecycle)-1] != testDevice {
		t.Errorf("last event %q for %q", last, h.api.lifecycle[len(h.api.lifecycle)-1])
	}
	n := len(h.api.events)
	h.m.Reconcile(context.Background())
	if len(h.api.events) != n {
		t.Errorf("a healthy step posted %v", h.api.events[n:])
	}
}

// Nothing to do also counts as a completed step (the loader's rule).
func TestReconcile_SucceededWhenNothingToDo(t *testing.T) {
	h := newHarness(t, testEndpoint)
	must(t, os.WriteFile(filepath.Join(h.m.StateDir, errorReportedFile), nil, 0o600))
	if got := h.m.Reconcile(context.Background()); got != OutcomeNothing {
		t.Fatalf("Reconcile = %s", got)
	}
	if len(h.api.events) != 1 || h.api.events[0] != "succeeded" {
		t.Errorf("events %v", h.api.events)
	}
}

// A tick that finds msiexec running (the MSI's install action starts the
// update task inside its own transaction) waits for it to end, bounded.
func TestReconcile_WaitsForInstaller(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.bundle(0, "0.2.0", "42", false)
	polls := 0
	h.m.Sys.InstallerBusy = func() bool { polls++; return polls <= 3 }
	ctx, cancel := context.WithTimeout(context.Background(), ReconcileTimeout)
	defer cancel()
	if got := h.m.Reconcile(ctx); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s", got)
	}

	h = newHarness(t, testEndpoint)
	h.m.WantInstall = true
	h.bundle(0, "0.2.0", "42", false)
	h.busy = true
	start := h.now
	if got := h.m.Reconcile(ctx); got != OutcomeBusy {
		t.Fatalf("still busy: Reconcile = %s", got)
	}
	if waited := h.now.Sub(start); waited > installerWait+installerPoll {
		t.Errorf("waited %s, more than %s", waited, installerWait)
	}
	if len(h.api.requests) != 0 || len(h.reports) != 0 {
		t.Errorf("requests %d, reports %v while busy", len(h.api.requests), h.reports)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A removal that leaves the install or data dir behind is retried on the
// next tick and reported again; the console's error is not cleared while
// residue remains, and the agent's uninstall cleans it up later.
func TestReconcile_RemovalResidueRetried(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.installed("0.1.0", "41")
	h.api.latest = func() (int, any) { return 200, map[string]any{"action": "uninstall"} }
	// A file the removal cannot delete (see blockRemoval per OS).
	stuck := filepath.Join(h.m.DataDir, "logs")
	must(t, os.MkdirAll(stuck, 0o755))
	logFile := filepath.Join(stuck, "fw.log")
	must(t, os.WriteFile(logFile, []byte("x"), 0o644))
	release := blockRemoval(t, logFile, h.m.DataDir)

	if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
		t.Fatalf("first removal = %s", got)
	}
	h.wantReports(CodeUninstallFailed)
	if h.svc.exists || fileExists(h.m.exe()) {
		t.Fatal("exe or service left behind (test setup)")
	}
	// Next tick: the leftover data dir still counts as present.
	h.now = h.now.Add(25 * time.Hour)
	if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
		t.Fatalf("second tick = %s, want the removal retried", got)
	}
	h.wantReports(CodeUninstallFailed, CodeUninstallFailed)
	for _, ev := range h.api.events {
		if ev == "succeeded" {
			t.Error("succeeded reported while residue remains")
		}
	}
	// Once the leftover can go, the removal completes.
	release()
	if got := h.m.Reconcile(context.Background()); got != OutcomeRemoved {
		t.Fatalf("third tick = %s", got)
	}
	if _, err := os.Stat(h.m.DataDir); err == nil {
		t.Error("data dir still there")
	}
}

// The agent's uninstall also cleans up leftover dirs of an earlier removal.
func TestUninstall_LeftoverDirs(t *testing.T) {
	h := newHarness(t, testEndpoint)
	must(t, os.MkdirAll(h.m.Dir, 0o755))
	must(t, os.MkdirAll(h.m.DataDir, 0o755))
	if left := h.uninstall(); len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	for _, d := range []string{h.m.Dir, h.m.DataDir} {
		if _, err := os.Stat(d); err == nil {
			t.Errorf("%s left behind", d)
		}
	}
}

// The service is current only when its command line runs exactly the
// installed exe with `run` and exactly ConfigPath as --config: a neighbour
// such as .exe.old or config.json.backup is not a match.
func TestServiceCurrent_ExactCommandLine(t *testing.T) {
	h := newHarness(t, testEndpoint)
	exe, cfg := h.m.exe(), h.m.ConfigPath
	for _, tc := range []struct {
		name, cmd string
		want      bool
	}{
		{"exact", `"` + exe + `" run --config "` + cfg + `"`, true},
		{"equals form", `"` + exe + `" run --config="` + cfg + `"`, true},
		{"extra run flag", `"` + exe + `" run --policy-interval 300 --config "` + cfg + `"`, true},
		{"case differs", `"` + strings.ToUpper(exe) + `" run --config "` + strings.ToUpper(cfg) + `"`, true},
		{"other exe", `"` + exe + `.old" run --config "` + cfg + `"`, false},
		{"other config", `"` + exe + `" run --config "` + cfg + `.backup"`, false},
		{"config in another flag", `"` + exe + `" run --log "` + cfg + `" --config "` + cfg + `x"`, false},
		{"no config", `"` + exe + `" run`, false},
		{"not run", `"` + exe + `" status --config "` + cfg + `"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h.svc.exists, h.svc.running, h.svc.binPath = true, true, tc.cmd
			if got := h.m.serviceCurrent(); got != tc.want {
				t.Errorf("serviceCurrent(%s) = %v, want %v", tc.cmd, got, tc.want)
			}
		})
	}
}

// splitCommandLine follows the Windows rules syscall.EscapeArg writes for.
func TestSplitCommandLine(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []string
	}{
		{`"C:\Program Files\a.exe" run --config "C:\Program Data\c.json"`, []string{`C:\Program Files\a.exe`, "run", "--config", `C:\Program Data\c.json`}},
		{`C:\a.exe run`, []string{`C:\a.exe`, "run"}},
		{`"C:\a.exe" "C:\dir\\" x`, []string{`C:\a.exe`, `C:\dir\`, "x"}},
		{`"C:\a.exe" a\"b "c\\\"d"`, []string{`C:\a.exe`, `a"b`, `c\"d`}},
		{`"C:\a.exe"   a\\b  `, []string{`C:\a.exe`, `a\\b`}},
		{``, nil},
	} {
		got := splitCommandLine(tc.in)
		if strings.Join(got, "|") != strings.Join(tc.want, "|") || len(got) != len(tc.want) {
			t.Errorf("splitCommandLine(%s) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// exclusiveLock is a non-blocking lock shared by managers in one test, like
// the named mutex the uninstall and the update tick share.
type exclusiveLock struct {
	mu   sync.Mutex
	held bool
}

func (l *exclusiveLock) acquire() (func(), error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held {
		return nil, fmt.Errorf("%w: test", ErrLockHeld)
	}
	l.held = true
	return func() { l.mu.Lock(); l.held = false; l.mu.Unlock() }, nil
}

// The race a CLI uninstall had: the update tick ran its firewall step
// between the firewall's removal and the scheduled tasks' deletion and
// reinstalled it, and the teardown (which spares the firewall's process)
// left it running with no agent. Uninstall now returns the lock held until
// the teardown is done: a tick in that window skips.
func TestUninstall_HoldsLockAcrossTeardown(t *testing.T) {
	h := newHarness(t, testEndpoint)
	lk := &exclusiveLock{}
	h.m.Sys.Lock = lk.acquire
	h.installed("0.1.0", "41")
	h.bundle(0, "0.1.0", "41", false)
	// The update tick, sharing the machine and the lock.
	tick := *h.m
	tick.WantInstall = true

	// t1: uninstall removes the firewall and keeps the lock.
	left, release := h.m.Uninstall(context.Background())
	if len(left) != 0 || h.svc.exists || fileExists(h.m.exe()) {
		t.Fatalf("removal: left %v, service %v, exe %v", left, h.svc.exists, fileExists(h.m.exe()))
	}
	// t2: a tick reaches its firewall step while the tasks are being deleted.
	if got := tick.Reconcile(context.Background()); got != OutcomeBusy {
		t.Fatalf("tick during teardown = %s, want busy", got)
	}
	if h.svc.exists || fileExists(h.m.exe()) {
		t.Fatal("the tick reinstalled the firewall during the uninstall's teardown")
	}
	// t3: teardown done (tasks deleted, processes stopped), lock released.
	release()
	// What the lock prevented: a tick in that window would have installed it.
	if got := tick.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("tick after release = %s (the window the held lock closes)", got)
	}
}

// With no firewall present the lock is still taken, so a tick cannot install
// one mid-teardown either.
func TestUninstall_HoldsLockWhenAbsent(t *testing.T) {
	h := newHarness(t, testEndpoint)
	lk := &exclusiveLock{}
	h.m.Sys.Lock = lk.acquire
	h.bundle(0, "0.1.0", "41", false)
	tick := *h.m
	tick.WantInstall = true
	left, release := h.m.Uninstall(context.Background())
	if len(left) != 0 {
		t.Fatalf("left %v", left)
	}
	if got := tick.Reconcile(context.Background()); got != OutcomeBusy || h.svc.exists {
		t.Fatalf("tick during teardown = %s, service %v", got, h.svc.exists)
	}
	release()
}

// A tick already holding the lock is waited for (up to uninstallLockWait);
// the removal then runs under the lock.
func TestUninstall_WaitsForRunningTick(t *testing.T) {
	h := newHarness(t, testEndpoint)
	lk := &exclusiveLock{}
	h.m.Sys.Lock = lk.acquire
	h.installed("0.1.0", "41")
	tickRelease, err := lk.acquire() // the tick is mid-step
	must(t, err)
	sleeps := 0
	h.m.Sleep = func(ctx context.Context, d time.Duration) error {
		h.now = h.now.Add(d)
		if sleeps++; sleeps == 3 {
			tickRelease() // the tick finishes after ~3 s
		}
		return ctx.Err()
	}
	left, release := h.m.Uninstall(context.Background())
	defer release()
	if len(left) != 0 || h.svc.exists {
		t.Fatalf("left %v, service %v", left, h.svc.exists)
	}
	if sleeps < 3 {
		t.Errorf("did not wait for the running tick (%d sleeps)", sleeps)
	}
	if _, err := lk.acquire(); err == nil {
		t.Error("the lock is not held after Uninstall returned")
	}
}

// The confirmed version's zip gone (B1: it no longer invalidates the agent
// version): the seed's is used. The confirmed version's zip damaged: the
// failure is reported and nothing is installed from it or from the seed
// (an older seed zip would downgrade the firewall); the step returns, it
// never fails the tick.
func TestReconcile_ConfirmedZipMissingOrDamaged(t *testing.T) {
	t.Run("missing: the seed's", func(t *testing.T) {
		h := newHarness(t, testEndpoint)
		h.m.WantInstall = true
		h.bundle(1, "0.1.0", "41", false)
		must(t, os.MkdirAll(h.bundleDirs[0], 0o755)) // the confirmed dir, without its zip
		if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
			t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
		}
		if v := h.installedVersion(); v != "0.1.0 (41)" {
			t.Errorf("installed %q", v)
		}
	})
	t.Run("damaged: reported, nothing installed", func(t *testing.T) {
		h := newHarness(t, testEndpoint)
		h.m.WantInstall = true
		h.installed("0.2.0", "42")
		h.bundle(1, "0.1.0", "41", false)
		z := makeZip(t, map[string][]byte{fwpath.ExeName: exeContent("0.3.0", "43", false)})
		h.bundleFiles(0, z, sha(z), testSigned)
		must(t, os.WriteFile(filepath.Join(h.bundleDirs[0], "stepsecurity-ondevice-firewall.zip"), []byte("damaged"), 0o644))
		if got := h.m.Reconcile(context.Background()); got != OutcomeFailed {
			t.Fatalf("Reconcile = %s", got)
		}
		h.wantReports(CodeChecksumMismatch)
		if v := h.installedVersion(); v != "0.2.0 (42)" || !h.svc.running {
			t.Errorf("installed %q, running %v: the firewall was touched", v, h.svc.running)
		}
	})
}

// A firewall zip the self-update could not stage is reported on the
// firewall step of the same tick, which still installs from what is there,
// and does not report the firewall recovered on that tick: the console keeps
// the error until a tick without one.
func TestReconcile_ReportsStageFaults(t *testing.T) {
	h := newHarness(t, testEndpoint)
	h.m.WantInstall = true
	must(t, os.WriteFile(filepath.Join(h.m.StateDir, errorReportedFile), nil, 0o600))
	h.bundle(0, "0.2.0", "42", false)
	h.m.StageFaults = []StageFault{{Code: CodeChecksumMismatch, Msg: "zip sha256 differs"}}
	if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
		t.Fatalf("Reconcile = %s", got)
	}
	h.wantReports(CodeChecksumMismatch)
	if len(h.api.events) != 0 {
		t.Fatalf("reported recovered on a tick with a stage fault: %v", h.api.events)
	}
	h.m.StageFaults = nil
	if got := h.m.Reconcile(context.Background()); got != OutcomeUpToDate {
		t.Fatalf("Reconcile = %s", got)
	}
	if len(h.api.events) != 1 || h.api.events[0] != "succeeded" {
		t.Errorf("events %v", h.api.events)
	}
}

// When the confirmed version's manifest lists a firewall zip that is gone
// (deleted, or a folder in its place), the step installs the seed's and
// logs and reports which file was gone (on_device_firewall_bundle_fallback);
// that tick does not report the firewall recovered. A version that lists no
// zip (staged while the firewall was off) falls back with a log line only.
func TestReconcile_SeedFallbackIsLoggedAndReported(t *testing.T) {
	for _, tc := range []struct {
		name   string
		listed bool
		gone   func(t *testing.T, zip string)
		why    string
	}{
		{"listed, deleted", true, func(t *testing.T, zip string) { must(t, os.Remove(zip)) }, "is missing"},
		{"listed, a folder in its place", true, func(t *testing.T, zip string) {
			must(t, os.Remove(zip))
			must(t, os.Mkdir(zip, 0o755))
		}, "is not a regular file"},
		{"not listed", false, func(t *testing.T, zip string) { must(t, os.Remove(zip)) }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, testEndpoint)
			h.m.WantInstall = true
			must(t, os.WriteFile(filepath.Join(h.m.StateDir, errorReportedFile), nil, 0o600))
			h.bundle(1, "0.1.0", "41", false)
			h.bundle(0, "0.2.0", "42", false)
			man := updatestate.Manifest{Version: "1.20.0", Files: map[string]string{updatestate.AgentFile: "x"}}
			zip := filepath.Join(h.bundleDirs[0], updatestate.FirewallZipFile)
			if tc.listed {
				sum, err := updatestate.FileSHA256(zip)
				must(t, err)
				man.Files[updatestate.FirewallZipFile] = sum
			}
			must(t, updatestate.WriteManifest(h.bundleDirs[0], man))
			tc.gone(t, zip)
			if got := h.m.Reconcile(context.Background()); got != OutcomeInstalled {
				t.Fatalf("Reconcile = %s, reports %q", got, h.reports)
			}
			if v := h.installedVersion(); v != "0.1.0 (41)" {
				t.Errorf("installed %q, want the seed's 0.1.0", v)
			}
			logged := strings.Join(h.logs, "\n")
			if !strings.Contains(logged, h.bundleDirs[1]) {
				t.Errorf("no log line naming the seed's zip: %s", logged)
			}
			if !tc.listed {
				h.wantReports()
				return
			}
			h.wantReports(CodeBundleFallback)
			if !strings.Contains(h.reports[0], zip+" "+tc.why) {
				t.Errorf("report %q does not say %s %s", h.reports[0], zip, tc.why)
			}
			if len(h.api.events) != 0 {
				t.Errorf("reported recovered on the tick that fell back: %v", h.api.events)
			}
		})
	}
}
