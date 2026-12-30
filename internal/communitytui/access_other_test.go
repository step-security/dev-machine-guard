//go:build !linux

package communitytui

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestACL(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS access lists")
	}
	for rule, want := range map[string]bool{"": false, "group:everyone deny delete": false, "group:everyone allow list,search": true} {
		dir := filepath.Join(t.TempDir(), "d")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if rule != "" {
			if out, err := exec.Command("/bin/chmod", "+a", rule, dir).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			t.Cleanup(func() { _ = exec.Command("/bin/chmod", "-N", dir).Run() }) // or it cannot be deleted
		}
		if got := aclAllows(dir); got != want {
			t.Errorf("%q: got %v, want %v", rule, got, want)
		}
	}
	if !aclAllows(filepath.Join(t.TempDir(), "missing")) {
		t.Error("an unknown folder must not count as closed")
	}
}
