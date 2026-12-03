package selfupdate

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/updatestate"
)

// A host that runs the on-device firewall stages the release's firewall zip
// with its sha256 and signed checksum, verified like the other files; a
// host that doesn't never downloads it; a release without one stages as
// before.
func TestStageFirewallZip(t *testing.T) {
	zip := []byte("firewall zip 1.20.0")
	for _, tc := range []struct {
		name          string
		want, carries bool
		wantZip       bool
	}{
		{"firewall host, release carries it", true, true, true},
		{"firewall host, release without it", true, false, false},
		{"host without the firewall", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.installVersion("1.19.0")
			e.writeState(baseState("1.19.0", ""))
			if tc.carries {
				e.api.addFirewall("1.20.0", testArch, zip)
			}
			d := e.deps()
			d.Client.Firewall = tc.want
			if code := Run(t.Context(), d); code != ExitOK {
				t.Fatalf("tick = %d", code)
			}
			v := mustV("1.20.0")
			dir := e.L.VersionDir(v)
			if err := updatestate.VerifyVersionDir(dir, v); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dir, updatestate.FirewallZipFile))
			if tc.wantZip != (err == nil) {
				t.Fatalf("zip staged = %v, want %v", err == nil, tc.wantZip)
			}
			hits := e.api.githubHits[firewallRemote("1.20.0", testArch)]
			if !tc.wantZip {
				if hits != 0 {
					t.Errorf("firewall zip downloaded %d times on a host that doesn't need it", hits)
				}
				return
			}
			if string(got) != string(zip) || hits != 1 {
				t.Errorf("zip %q, downloads %d", got, hits)
			}
			sumFile, _ := os.ReadFile(filepath.Join(dir, updatestate.FirewallSumFile))
			sigFile, _ := os.ReadFile(filepath.Join(dir, updatestate.FirewallSigFile))
			_, wantSig := e.api.assetFields("1.20.0", firewallRemote("1.20.0", testArch))
			if string(sumFile) != sum(zip) || string(sigFile) != wantSig {
				t.Errorf("sidecars: sha256 %q, sig %d bytes", sumFile, len(sigFile))
			}
			m, err := updatestate.ReadManifest(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range updatestate.OptionalVersionFiles {
				if m.Files[f] == "" {
					t.Errorf("manifest lacks %s", f)
				}
			}
		})
	}
}

// Staging the release's firewall zip is best-effort: whatever is wrong with
// it (signature, sha256, no source serves it), the agent updates exactly as
// it would without it, the fault is handed to Deps.FirewallFault, and the
// confirmed version's firewall files are carried forward instead.
func TestStageFirewallZipFaultsNeverBlockTheAgent(t *testing.T) {
	remote := firewallRemote("1.20.0", testArch)
	for _, tc := range []struct {
		name  string
		fault func(f *fakeAPI)
		want  FirewallFault
		hits  int
	}{
		{"bad signature", func(f *fakeAPI) { f.badSig[remote] = true }, FirewallSignatureInvalid, 0},
		{"checksum not a sha256", func(f *fakeAPI) { f.checksumOver[remote] = "not a sha256" }, FirewallSignatureInvalid, 0},
		{"checksum mismatch", func(f *fakeAPI) { f.checksumOver[remote] = sum([]byte("another zip")) }, FirewallChecksumMismatch, 1},
		{"not served", func(f *fakeAPI) { f.notServed[remote] = true }, FirewallDownloadFailed, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.installVersion("1.19.0")
			cur := e.L.VersionDir(mustV("1.19.0"))
			m, err := updatestate.ReadManifest(cur)
			must(t, err)
			for name, body := range map[string]string{
				updatestate.FirewallZipFile: "confirmed zip", updatestate.FirewallSumFile: "sum", updatestate.FirewallSigFile: "sig",
			} {
				must(t, os.WriteFile(filepath.Join(cur, name), []byte(body), 0o644))
				m.Files[name] = sum([]byte(body))
			}
			must(t, updatestate.WriteManifest(cur, *m))
			e.writeState(baseState("1.19.0", ""))
			e.api.addFirewall("1.20.0", testArch, []byte("new zip"))
			tc.fault(e.api)
			d := e.deps()
			d.Client.Firewall = true
			var faults []FirewallFault
			d.FirewallFault = func(k FirewallFault, err error) {
				if err == nil {
					t.Error("fault without an error")
				}
				faults = append(faults, k)
			}
			if code := Run(t.Context(), d); code != ExitOK {
				t.Fatalf("tick = %d", code)
			}
			wantEvents(t, e.events(), EventOK)
			if len(faults) != 1 || faults[0] != tc.want {
				t.Errorf("faults = %v, want [%v]", faults, tc.want)
			}
			if st := e.state(); st.Current != "1.20.0" {
				t.Fatalf("current = %q, want the agent updated to 1.20.0", st.Current)
			}
			dir := e.L.VersionDir(mustV("1.20.0"))
			if err := updatestate.VerifyVersionDir(dir, mustV("1.20.0")); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(dir, updatestate.FirewallZipFile))
			if err != nil || string(got) != "confirmed zip" {
				t.Errorf("zip %q %v, want the confirmed version's carried forward", got, err)
			}
			if n := e.api.githubHits[remote]; n != tc.hits {
				t.Errorf("firewall zip downloads = %d, want %d", n, tc.hits)
			}
		})
	}
}

// A firewall zip the running version already has is copied, not downloaded.
func TestStageFirewallZipReusesRunningCopy(t *testing.T) {
	zip := []byte("same firewall zip")
	e := newEnv(t)
	e.installVersion("1.19.0")
	cur := e.L.VersionDir(mustV("1.19.0"))
	must(t, os.WriteFile(filepath.Join(cur, updatestate.FirewallZipFile), zip, 0o644))
	e.writeState(baseState("1.19.0", ""))
	e.api.addFirewall("1.20.0", testArch, zip)
	d := e.deps()
	d.Client.Firewall = true
	if code := Run(t.Context(), d); code != ExitOK {
		t.Fatalf("tick = %d", code)
	}
	if n := e.api.githubHits[firewallRemote("1.20.0", testArch)]; n != 0 {
		t.Errorf("unchanged firewall zip downloaded %d times", n)
	}
	got, err := os.ReadFile(filepath.Join(e.L.VersionDir(mustV("1.20.0")), updatestate.FirewallZipFile))
	if err != nil || string(got) != string(zip) {
		t.Fatalf("zip %q %v", got, err)
	}
}

// A release without a firewall zip carries the running version's (verified)
// files forward, so the firewall never falls back to the seed's older zip.
func TestStageFirewallCarriedForward(t *testing.T) {
	e := newEnv(t)
	e.installVersion("1.19.0")
	cur := e.L.VersionDir(mustV("1.19.0"))
	m, err := updatestate.ReadManifest(cur)
	must(t, err)
	for name, body := range map[string]string{
		updatestate.FirewallZipFile: "running zip", updatestate.FirewallSumFile: "sum", updatestate.FirewallSigFile: "sig",
	} {
		must(t, os.WriteFile(filepath.Join(cur, name), []byte(body), 0o644))
		m.Files[name] = sum([]byte(body))
	}
	must(t, updatestate.WriteManifest(cur, *m))
	e.writeState(baseState("1.19.0", ""))
	d := e.deps()
	d.Client.Firewall = true
	if code := Run(t.Context(), d); code != ExitOK {
		t.Fatalf("tick = %d", code)
	}
	dir := e.L.VersionDir(mustV("1.20.0"))
	if err := updatestate.VerifyVersionDir(dir, mustV("1.20.0")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, updatestate.FirewallZipFile))
	if err != nil || string(got) != "running zip" {
		t.Fatalf("zip %q %v, want the running version's", got, err)
	}

	// Without the firewall on, nothing is carried.
	e2 := newEnv(t)
	e2.installVersion("1.19.0")
	cur2 := e2.L.VersionDir(mustV("1.19.0"))
	must(t, os.WriteFile(filepath.Join(cur2, updatestate.FirewallZipFile), []byte("zip"), 0o644))
	e2.writeState(baseState("1.19.0", ""))
	if code := e2.tick(); code != ExitOK {
		t.Fatalf("tick = %d", code)
	}
	if _, err := os.Stat(filepath.Join(e2.L.VersionDir(mustV("1.20.0")), updatestate.FirewallZipFile)); err == nil {
		t.Error("carried the firewall on a host that does not run it")
	}
}

// When the bootstrap runs the seed's updater (after repeated failures of
// current's), a release without a firewall zip still carries the confirmed
// version's zip forward: the seed has no manifest to carry from, and its zip
// is older.
func TestStageFirewallCarriedFromConfirmedNotUpdater(t *testing.T) {
	e := newEnv(t)
	e.installVersion("1.19.0")
	cur := e.L.VersionDir(mustV("1.19.0"))
	m, err := updatestate.ReadManifest(cur)
	must(t, err)
	for name, body := range map[string]string{
		updatestate.FirewallZipFile: "confirmed zip", updatestate.FirewallSumFile: "sum", updatestate.FirewallSigFile: "sig",
	} {
		must(t, os.WriteFile(filepath.Join(cur, name), []byte(body), 0o644))
		m.Files[name] = sum([]byte(body))
	}
	must(t, updatestate.WriteManifest(cur, *m))
	// The seed (the running updater) carries an older zip and no manifest.
	seed := e.L.SeedDir(mustV("1.19.0"))
	must(t, os.WriteFile(filepath.Join(seed, updatestate.FirewallZipFile), []byte("older seed zip"), 0o644))
	e.writeState(baseState("1.19.0", ""))
	d := e.deps()
	d.SelfExe = filepath.Join(seed, updatestate.AgentFile)
	d.Client.Firewall = true
	if code := Run(t.Context(), d); code != ExitOK {
		t.Fatalf("tick = %d", code)
	}
	got, err := os.ReadFile(filepath.Join(e.L.VersionDir(mustV("1.20.0")), updatestate.FirewallZipFile))
	if err != nil || string(got) != "confirmed zip" {
		t.Fatalf("zip %q %v, want the confirmed version's", got, err)
	}
}

// A version whose manifest lists the firewall zip stays a valid agent
// version when the zip is gone (an AV quarantine, INSTALLONDEVICEFIREWALL=0):
// on probation it is not rolled back, and as current it is not "invalid".
func TestFirewallZipLossKeepsAgentVersionValid(t *testing.T) {
	listZip := func(e *env, v string) {
		dir := e.L.VersionDir(mustV(v))
		m, err := updatestate.ReadManifest(dir)
		must(t, err)
		m.Files[updatestate.FirewallZipFile] = sum([]byte("zip"))
		must(t, updatestate.WriteManifest(dir, *m)) // listed, but the file is gone
	}

	t.Run("on probation", func(t *testing.T) {
		e := newEnv(t)
		e.installVersion("1.19.0")
		e.installVersion("1.20.0")
		listZip(e, "1.20.0")
		st := baseState("1.20.0", "1.19.0")
		st.Probation = &updatestate.Probation{Version: "1.20.0", Since: e.now}
		e.writeState(st)
		d := e.deps()
		d.Client.Firewall = true
		if code := Run(t.Context(), d); code != ExitOK {
			t.Fatalf("tick = %d", code)
		}
		if got := e.state(); got.Current != "1.20.0" || got.Probation == nil {
			t.Fatalf("a healthy version on probation was rolled back: current %s, quarantine %v", got.Current, got.Quarantine)
		}
	})

	t.Run("current", func(t *testing.T) {
		e := newEnv(t)
		e.installVersion("1.20.0")
		listZip(e, "1.20.0")
		e.writeState(baseState("1.20.0", ""))
		d := e.deps()
		d.Client.Firewall = true
		if code := Run(t.Context(), d); code != ExitOK {
			t.Fatalf("tick = %d, want ok (no invalid_current)", code)
		}
		for _, ev := range e.events() {
			t.Errorf("event %s: the current version was treated as invalid", ev)
		}
		if n := e.api.githubHits["stepsecurity-dev-machine-guard-1.20.0-windows_amd64.exe"]; n != 0 {
			t.Errorf("the current version was restaged (%d agent downloads)", n)
		}
	})
}

// A confirmed version whose manifest lists firewall files that are gone (an
// AV quarantine, INSTALLONDEVICEFIREWALL=0 on a seed-staged version) has
// nothing to carry: the agent stages and updates without any firewall
// files, and the firewall step falls back to the seed.
func TestStageFirewallCarryMissingFile(t *testing.T) {
	for _, gone := range updatestate.OptionalVersionFiles {
		t.Run(gone, func(t *testing.T) {
			e := newEnv(t)
			e.installVersion("1.19.0")
			cur := e.L.VersionDir(mustV("1.19.0"))
			m, err := updatestate.ReadManifest(cur)
			must(t, err)
			for _, name := range updatestate.OptionalVersionFiles {
				body := []byte("confirmed " + name)
				m.Files[name] = sum(body)
				if name != gone {
					must(t, os.WriteFile(filepath.Join(cur, name), body, 0o644))
				}
			}
			must(t, updatestate.WriteManifest(cur, *m))
			e.writeState(baseState("1.19.0", ""))
			d := e.deps()
			d.Client.Firewall = true
			for i := 0; i < 3; i++ {
				if code := Run(t.Context(), d); code != ExitOK {
					t.Fatalf("tick %d = %d", i, code)
				}
			}
			if st := e.state(); st.Current != "1.20.0" {
				t.Fatalf("current = %q, want the agent updated to 1.20.0", st.Current)
			}
			for _, ev := range e.events() {
				if ev != EventOK {
					t.Errorf("event %s", ev)
				}
			}
			dir := e.L.VersionDir(mustV("1.20.0"))
			nm, err := updatestate.ReadManifest(dir)
			must(t, err)
			for _, name := range updatestate.OptionalVersionFiles {
				if _, err := os.Stat(filepath.Join(dir, name)); err == nil || nm.Files[name] != "" {
					t.Errorf("%s carried although %s was gone", name, gone)
				}
			}
		})
	}
}

// firewall_checksum and signed_firewall_checksum are read on every Windows
// host. A value that is not a string (a number, an object, an array, null)
// reads as "" and never fails the check: the agent still updates, on hosts
// with and without the firewall, and no firewall zip is staged (a bad
// checksum means no firewall in the release; a bad signature fails only
// the zip's best-effort staging).
func TestLatestBinaryFirewallFieldsLenient(t *testing.T) {
	for _, field := range []string{"firewall_checksum", "signed_firewall_checksum"} {
		for name, val := range map[string]any{"number": 42, "object": map[string]any{"a": 1}, "array": []int{1}, "null": nil, "bool": true} {
			for _, fw := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/firewall=%v", field, name, fw), func(t *testing.T) {
					e := newEnv(t)
					e.installVersion("1.19.0")
					e.writeState(baseState("1.19.0", ""))
					e.api.addFirewall("1.20.0", testArch, []byte("zip"))
					e.api.metaOverride = map[string]any{field: val}
					d := e.deps()
					d.Client.Firewall = fw
					if code := Run(t.Context(), d); code != ExitOK {
						t.Fatalf("tick = %d", code)
					}
					wantEvents(t, e.events(), EventOK)
					if st := e.state(); st.Current != "1.20.0" {
						t.Fatalf("current = %q", st.Current)
					}
					if _, err := os.Stat(filepath.Join(e.L.VersionDir(mustV("1.20.0")), updatestate.FirewallZipFile)); err == nil {
						t.Error("staged a firewall zip from an unreadable checksum field")
					}
				})
			}
		}
	}
}

// On a host that runs the firewall, the free-space check counts the
// firewall zip it is about to stage (estimated from the confirmed
// version's): free space enough for the agent's files but not the zip
// stops the stage there, before anything is downloaded.
func TestFreeSpaceCountsFirewallZip(t *testing.T) {
	zip := make([]byte, 1<<20)
	for _, fw := range []bool{false, true} {
		t.Run(fmt.Sprintf("firewall=%v", fw), func(t *testing.T) {
			e := newEnv(t)
			e.installVersion("1.19.0")
			cur := e.L.VersionDir(mustV("1.19.0"))
			must(t, os.WriteFile(filepath.Join(cur, updatestate.FirewallZipFile), zip, 0o644))
			e.writeState(baseState("1.19.0", ""))
			e.api.addFirewall("1.20.0", testArch, zip)
			d := e.deps()
			d.Client.Firewall = fw
			var agent int64
			for _, f := range updatestate.VersionFiles {
				fi, err := os.Stat(filepath.Join(filepath.Dir(d.SelfExe), f))
				must(t, err)
				agent += fi.Size()
			}
			// Enough for 3x the agent's files and the margin, not for the zip.
			free := uint64(3*agent) + freeSpaceMargin + uint64(len(zip))
			d.FreeBytes = func(string) (uint64, error) { return free, nil }
			Run(t.Context(), d)
			if fw {
				wantEvents(t, e.events(), EventStageFailed)
			} else {
				wantEvents(t, e.events(), EventOK)
			}
		})
	}
}
