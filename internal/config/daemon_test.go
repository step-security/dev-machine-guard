//go:build !windows

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDaemonConfigScope(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	oldRoot, oldOverride := macRoot, fileOverride
	t.Cleanup(func() { macRoot, fileOverride = oldRoot, oldOverride })
	setExecutablePath(t, filepath.Join(home, "bin", "agent"))
	fileOverride = ""
	dir := filepath.Join(home, ".stepsecurity")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"api_endpoint":"https://user.invalid","install_dir":"/user-state","use_legacy_python_scan":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	macRoot = func() bool { return false }
	if cfg, err := readExisting(); err != nil || cfg.InstallDir != "/user-state" {
		t.Fatalf("user config: %+v, %v", cfg, err)
	}
	macRoot = func() bool { return true }
	for _, got := range []string{readConfigDir(), writeConfigDir(), LegacyDir()} {
		if got != "/var/root/.stepsecurity" {
			t.Errorf("daemon used %q", got)
		}
	}
	SetFileOverride(path)
	if _, err := readExisting(); err == nil {
		t.Error("accepted untrusted explicit configuration")
	}
	link := filepath.Join(home, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	SetFileOverride(link)
	if _, err := readExisting(); err == nil {
		t.Error("followed configuration symlink")
	}
}
