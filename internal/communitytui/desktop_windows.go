package communitytui

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/winproc"
)

// system32 is a program that comes with Windows, by its full path, so that a
// file with the same name in another folder never runs.
func system32(name string) string {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return name
	}
	return filepath.Join(dir, name)
}

var canCopy = func() bool { return true }

var copyText = func(text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := osexec.CommandContext(ctx, system32("clip.exe")) // #nosec G204 -- fixed program
	cmd.Stdin = bytes.NewReader(clipInput(text))
	winproc.HideWindow(cmd)
	return cmd.Run()
}

// clipInput is text as clip reads it whole. It takes anything but UTF-16 for
// text in the code page of the console.
func clipInput(text string) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, utf16.Encode([]rune(text)))
	return b.Bytes()
}

var canOpen = func() bool { return true }

// openURL opens the address in the browser.
func openURL(url string) error {
	return osexec.Command(system32("rundll32.exe"), "url.dll,FileProtocolHandler", url).Run() // #nosec G204 -- fixed program, address checked by trustedURL
}

// canDraw reports whether this console can show the screens. The one of older
// Windows versions, and the legacy mode of a newer one, know no colour codes.
func canDraw() bool {
	out := windows.Handle(os.Stdout.Fd())
	var mode uint32
	if windows.GetConsoleMode(out, &mode) != nil {
		return false
	}
	if windows.SetConsoleMode(out, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) != nil {
		return false
	}
	_ = windows.SetConsoleMode(out, mode)
	return true
}

// plainSymbols reports whether the font of this console lacks some of the signs
// on the screens. The console of Windows 11 24H2 finds them in other fonts, and
// so do the terminals that set one of these variables.
var plainSymbols = sync.OnceValue(func() bool {
	for _, name := range []string{"WT_SESSION", "TERM_PROGRAM", "TERM", "ConEmuANSI"} {
		if os.Getenv(name) != "" {
			return false
		}
	}
	_, _, build := windows.RtlGetNtVersionNumbers()
	return build < 26100
})

// consoleSigns has only signs that every console font on Windows knows.
var consoleSigns = strings.NewReplacer("✓", "√", "▸", "►", "╭", "┌", "╮", "┐", "╰", "└", "╯", "┘",
	"⠋", "|", "⠙", "/", "⠹", "-", "⠸", "\\", "⠼", "|", "⠴", "/", "⠦", "-", "⠧", "\\", "⠇", "/", "⠏", "-")

func init() { toPlain = consoleSigns.Replace }

func forPerson(exec executor.Executor) executor.Executor { return exec }

// managedElsewhere fails when there is a config file that cannot be read. It can
// be the one that says which company manages this machine.
func managedElsewhere() (customer string, err error) { return "", config.LoadError() }

func userHome() (string, error) { return os.UserHomeDir() }

// giveToPerson lets only this user, Windows and its administrators read a file.
// A new file takes the access list of its folder, whatever mode it is made with.
func giveToPerson(f *os.File) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(f.Name(), windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
