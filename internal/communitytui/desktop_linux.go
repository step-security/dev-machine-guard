package communitytui

import (
	"errors"
	"os"
	osexec "os/exec"

	"github.com/step-security/dev-machine-guard/internal/executor"
)

var canCopy = func() bool { return false }

var copyText = func(string) error { return errors.New("no clipboard") }

var canOpen = func() bool { return true }

func openURL(url string) error {
	_ = osexec.Command("xdg-open", url).Run() // #nosec G204 -- fixed program, address checked by trustedURL
	return nil
}

func canDraw() bool { return true }

func plainSymbols() bool { return false }

func forPerson(exec executor.Executor) executor.Executor { return exec }

func managedElsewhere() (customer string, err error) { return "", nil }

func userHome() (string, error) { return os.UserHomeDir() }

func giveToPerson(*os.File) error { return nil }
