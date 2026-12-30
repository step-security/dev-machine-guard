package communitytui

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	osexec "os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/charmbracelet/lipgloss"
	"github.com/erikgeiser/coninput"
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
	cmd := osexec.Command(system32("rundll32.exe"), "url.dll,FileProtocolHandler", url) // #nosec G204 -- fixed program, address checked by trustedURL
	winproc.HideWindow(cmd)
	return cmd.Run()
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
	defer func() { _ = windows.SetConsoleMode(out, mode) }()
	lipgloss.SetHasDarkBackground(!lightBackground(out))
	return true
}

var backgroundColor = regexp.MustCompile(`\]11;rgb:([0-9a-fA-F]{2})[0-9a-fA-F]*/([0-9a-fA-F]{2})[0-9a-fA-F]*/([0-9a-fA-F]{2})`)

// lightBackground asks the terminal for its background, which the drawing library
// does not do on Windows. Without an answer, as from older consoles, it is dark.
func lightBackground(out windows.Handle) bool {
	m := backgroundColor.FindStringSubmatch(askTerminal(out, "\x1b]11;?\x1b\\"))
	if m == nil {
		return false
	}
	var sum int64
	for i, weight := range []int64{299, 587, 114} {
		n, _ := strconv.ParseInt(m[i+1], 16, 64)
		sum += n * weight
	}
	return sum > 128*1000
}

// askTerminal sends a question and returns the answer, or "". Every terminal
// answers the second question, so the wait is short where the first one is not
// known, and no late answer is taken for a key.
func askTerminal(out windows.Handle, question string) string {
	in, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return ""
	}
	defer func() { _ = in.Close() }()
	h := windows.Handle(in.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil || windows.SetConsoleMode(h, windows.ENABLE_VIRTUAL_TERMINAL_INPUT) != nil {
		return ""
	}
	defer func() { _ = windows.SetConsoleMode(h, mode) }()
	q := []byte(question + "\x1b[c")
	var n uint32
	if windows.WriteFile(out, q, &n, nil) != nil {
		return ""
	}
	var answer strings.Builder
	for end := time.Now().Add(time.Second); time.Now().Before(end); {
		events, err := coninput.PeekNConsoleInputs(h, 16)
		if err != nil {
			return ""
		}
		if len(events) == 0 {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if events, err = coninput.ReadNConsoleInputs(h, uint32(len(events))); err != nil { // #nosec G115 -- 16 at most
			return ""
		}
		for _, e := range events {
			if k, ok := e.Unwrap().(coninput.KeyEventRecord); ok && k.KeyDown && k.Char != 0 {
				answer.WriteRune(k.Char)
			}
		}
		if deviceAnswer.MatchString(answer.String()) {
			break
		}
	}
	return answer.String()
}

var deviceAnswer = regexp.MustCompile(`\x1b\[\?[0-9;]*c`)

// plainSymbols reports whether the font of this console lacks some of the signs
// on the screens. The console of Windows 11 and Server 2022 finds them in
// other fonts, and so do the terminals that set one of these variables.
var plainSymbols = sync.OnceValue(func() bool {
	for _, name := range []string{"WT_SESSION", "TERM_PROGRAM", "TERM", "ConEmuANSI"} {
		if os.Getenv(name) != "" {
			return false
		}
	}
	_, _, build := windows.RtlGetNtVersionNumbers()
	return build < 20348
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
