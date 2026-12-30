//go:build !linux

package communitytui

import (
	"context"
	"os"
	osexec "os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/winproc"
)

// closed reports whether only the owner can go through this folder.
func closed(dir string, fi os.FileInfo) bool {
	return fi.Mode().Perm()&0o011 == 0 && !aclAllows(dir)
}

// aclAllows reports whether a macOS access list lets someone in whom the mode
// keeps out, or whether that is unknown. Most home folders have a list that only
// denies. Elsewhere the mode already covers access lists.
func aclAllows(dir string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := osexec.CommandContext(ctx, "/bin/ls", "-lLde", dir) // #nosec G204 -- fixed program, absolute path as its one operand
	winproc.HideWindow(cmd)
	out, err := cmd.Output()
	return err != nil || strings.Contains(string(out), " allow ")
}
