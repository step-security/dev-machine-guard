package updatestate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The firewall files are optional: a seed without them adopts as before, a
// seed with them carries them into versions\<v> and its manifest, and a
// listed optional file that is missing or changed fails verification.
func TestCopySeedVersionOptionalFirewallFiles(t *testing.T) {
	v, _ := ParseVersion("1.20.0")
	ok := func(string) error { return nil }

	t.Run("without", func(t *testing.T) {
		l := Layout{InstallRoot: t.TempDir(), DataRoot: t.TempDir()}
		writeSeedFiles(t, l, v)
		if _, err := l.CopySeedVersion(v, time.Now(), ok); err != nil {
			t.Fatal(err)
		}
		m, err := ReadManifest(l.VersionDir(v))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range OptionalVersionFiles {
			if _, listed := m.Files[f]; listed {
				t.Errorf("manifest lists absent %s", f)
			}
		}
		if err := VerifyVersionDir(l.VersionDir(v), v); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("with", func(t *testing.T) {
		l := Layout{InstallRoot: t.TempDir(), DataRoot: t.TempDir()}
		writeSeedFiles(t, l, v)
		for _, f := range OptionalVersionFiles {
			if err := os.WriteFile(filepath.Join(l.SeedDir(v), f), []byte("seed:"+f), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := l.CopySeedVersion(v, time.Now(), ok); err != nil {
			t.Fatal(err)
		}
		dir := l.VersionDir(v)
		m, err := ReadManifest(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range OptionalVersionFiles {
			b, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil || string(b) != "seed:"+f || m.Files[f] == "" {
				t.Errorf("%s not adopted: %q %v (manifest %q)", f, b, err, m.Files[f])
			}
		}
		if err := VerifyVersionDir(dir, v); err != nil {
			t.Fatal(err)
		}
		// The firewall files never decide the agent version's validity: a
		// changed or missing zip (an AV quarantine, INSTALLONDEVICEFIREWALL=0)
		// leaves the version valid; the firewall step verifies the zip itself.
		if err := os.WriteFile(filepath.Join(dir, FirewallZipFile), []byte("tampered"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := VerifyVersionDir(dir, v); err != nil {
			t.Errorf("a changed firewall zip made the version invalid: %v", err)
		}
		for _, f := range OptionalVersionFiles {
			if err := os.Remove(filepath.Join(dir, f)); err != nil {
				t.Fatal(err)
			}
		}
		if err := VerifyVersionDir(dir, v); err != nil {
			t.Errorf("missing firewall files made the version invalid: %v", err)
		}
		// The required files alone still make the dir complete.
		if err := VersionDirComplete(dir); err != nil {
			t.Errorf("optional file made the dir incomplete: %v", err)
		}
	})
}
