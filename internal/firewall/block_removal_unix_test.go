//go:build !windows

package firewall

import (
	"os"
	"testing"
)

// blockRemoval keeps the file at path from being deleted until the
// returned release func runs: its directory is made read-only, so the
// entry cannot be unlinked.
func blockRemoval(t *testing.T, path string, dir string) (release func()) {
	t.Helper()
	must(t, os.Chmod(dir, 0o555))
	done := false
	release = func() {
		if !done {
			done = true
			_ = os.Chmod(dir, 0o755)
		}
	}
	t.Cleanup(release)
	return release
}
