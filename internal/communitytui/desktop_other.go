//go:build !linux && !windows

package communitytui

import (
	"context"
	"os"
	osexec "os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/executor"
)

// copyCommand is the program that puts its input on the clipboard, or nil where
// no such program comes with the system.
func copyCommand() []string {
	if runtime.GOOS == "darwin" {
		return []string{"/usr/bin/pbcopy"}
	}
	return nil
}

var canCopy = func() bool { return copyCommand() != nil }

var copyText = func(text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := copyCommand()
	cmd := osexec.CommandContext(ctx, c[0], c[1:]...) // #nosec G204 -- fixed program
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}

var canOpen = func() bool { return true }

// openURL opens the address in the browser. It returns when the program that
// opens it has ended.
func openURL(url string) error {
	cmd := osexec.Command("open", url) // #nosec G204 -- fixed program, address checked by trustedURL
	if cmd.Start() == nil {
		_ = cmd.Wait() // or it stays as a finished process until we quit
	}
	return nil // the screen gives the address too
}

// canDraw reports whether this terminal can show the screens.
func canDraw() bool { return true }

// plainSymbols reports whether this terminal shows only ASCII.
func plainSymbols() bool { return false }

// forPerson makes the scan look at the person at the keyboard. Here the executor
// finds that person itself.
func forPerson(exec executor.Executor) executor.Executor { return exec }

// managedElsewhere looks for an agent of a company that managedBy cannot see.
func managedElsewhere() (customer string, err error) { return "", nil }

// userHome is the home folder of the person at the keyboard.
func userHome() (string, error) { return os.UserHomeDir() }

// giveToPerson makes the person at the keyboard the owner of a file.
func giveToPerson(*os.File) error { return nil }
