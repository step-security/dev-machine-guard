//go:build windows

package firewall

import (
	"os"
	"testing"
)

// blockRemoval keeps the file at path from being deleted until the
// returned release func runs. Windows ignores a directory's read-only
// bit for deletion, but refuses to delete a file another handle holds
// open without delete sharing, which os.Open does not grant.
func blockRemoval(t *testing.T, path string, _ string) (release func()) {
	t.Helper()
	f, err := os.Open(path)
	must(t, err)
	done := false
	release = func() {
		if !done {
			done = true
			_ = f.Close()
		}
	}
	t.Cleanup(release)
	return release
}
