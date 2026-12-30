package communitytui

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/charmbracelet/x/term"
	"golang.org/x/sys/unix"

	"github.com/step-security/dev-machine-guard/internal/executor"
)

// --- where the person sits ---

// overSSH reports whether the person sits at another machine.
func overSSH() bool {
	remote := os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_TTY") != ""
	if os.Getenv("TMUX") != "" {
		// A tmux session outlives the connection that it was started from.
		out, err := command("tmux", "show-environment", "SSH_CONNECTION").Output()
		if err == nil {
			remote = strings.HasPrefix(string(out), "SSH_CONNECTION=")
		}
	}
	return remote
}

// display reports which screens of this machine the person looks at. Over SSH
// that is only an X display that SSH brings along, never the local one.
func display() (x, wayland bool) {
	d, remote := os.Getenv("DISPLAY"), overSSH()
	local := strings.HasPrefix(d, ":") || strings.HasPrefix(d, "unix:")
	return d != "" && !(remote && local), os.Getenv("WAYLAND_DISPLAY") != "" && !remote
}

// windowsProgram finds a program of the Windows that runs this WSL, or returns "".
func windowsProgram(name string) string {
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	if !strings.Contains(strings.ToLower(string(kernel)), "microsoft") {
		return ""
	}
	path, _ := osexec.LookPath(name)
	if path == "" { // WSL can be set not to add the Windows folders to PATH
		path, _ = osexec.LookPath("/mnt/c/Windows/System32/" + name)
	}
	return path
}

// command runs apart from this terminal: it cannot draw over the screens, and
// it stays when the window closes.
func command(name string, args ...string) *osexec.Cmd {
	cmd := osexec.Command(name, args...) // #nosec G204 -- fixed programs; the address is checked by trustedURL
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd
}

// --- clipboard ---

// copyWays are the ways to put text on the clipboard of the person, best first.
var copyWays = sync.OnceValue(func() (ways []func(string) error) {
	add := func(name string, args ...string) {
		if path, err := osexec.LookPath(name); err == nil {
			ways = append(ways, func(text string) error { return feed(text, path, args...) })
		}
	}
	if clip := windowsProgram("clip.exe"); clip != "" && !overSSH() {
		add(clip)
	}
	x, wayland := display()
	if wayland {
		add("wl-copy")
	}
	if x {
		add("xclip", "-selection", "clipboard")
		add("xsel", "--clipboard", "--input")
	}
	if len(ways) == 0 && terminalCopies() {
		ways = append(ways, func(text string) error {
			_, err := os.Stdout.WriteString("\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte(text)) + "\a")
			return err
		})
	}
	return ways
})

var canCopy = func() bool { return len(copyWays()) > 0 }

var copyText = func(text string) error {
	err := errors.New("no clipboard")
	for _, way := range copyWays() {
		if err = way(text); err == nil {
			return nil
		}
	}
	return err
}

// feed runs a program with text as its input.
func feed(text, name string, args ...string) error {
	cmd := command(name, args...)
	cmd.Stdin = strings.NewReader(text)
	if err := cmd.Start(); err != nil {
		return err
	}
	late := time.AfterFunc(5*time.Second, func() { _ = cmd.Process.Kill() })
	defer late.Stop()
	return cmd.Wait()
}

var deviceAttributes = regexp.MustCompile(`\x1b\[\?([0-9;]*)c`)

// terminalCopies asks the terminal whether it puts text on the clipboard for a
// program (OSC 52). It says so with the number 52 in its device attributes.
func terminalCopies() bool {
	if !term.IsTerminal(os.Stdout.Fd()) {
		return false
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer func() { _ = tty.Close() }()
	old, err := term.MakeRaw(tty.Fd())
	if err != nil {
		return false
	}
	defer func() { _ = term.Restore(tty.Fd(), old) }()
	if _, err := tty.WriteString("\x1b[c"); err != nil {
		return false
	}
	var got []byte
	for end := time.Now().Add(2 * time.Second); len(got) < 4096; {
		wait := time.Until(end)
		if wait <= 0 {
			return false
		}
		fds := []unix.PollFd{{Fd: int32(tty.Fd()), Events: unix.POLLIN}} // #nosec G115 -- a file descriptor
		if n, err := unix.Poll(fds, int(wait.Milliseconds())+1); errors.Is(err, unix.EINTR) {
			continue
		} else if err != nil || n == 0 {
			return false
		}
		b := make([]byte, 256)
		n, err := tty.Read(b)
		if err != nil || n == 0 {
			return false
		}
		got = append(got, b[:n]...)
		if slices.Contains(b[:n], 3) { // Ctrl-C
			_ = term.Restore(tty.Fd(), old)
			_ = unix.Kill(os.Getpid(), unix.SIGINT)
			return false
		}
		if m := deviceAttributes.FindSubmatch(got); m != nil {
			return slices.Contains(strings.Split(string(m[1]), ";"), "52")
		}
	}
	return false
}

// --- browser ---

// opener is the program that opens an address in the browser of the person, or nil.
var opener = sync.OnceValue(func() []string {
	if os.Getenv("SUDO_UID") != "" {
		return nil // sudo removes what a browser needs to find the desktop
	}
	if run := windowsProgram("rundll32.exe"); run != "" && !overSSH() {
		return []string{run, "url.dll,FileProtocolHandler"}
	}
	// Without a display, xdg-open starts a browser that draws in this terminal.
	if x, wayland := display(); x || wayland {
		if open, err := osexec.LookPath("xdg-open"); err == nil {
			return []string{open}
		}
	}
	return nil
})

var canOpen = func() bool { return opener() != nil }

// openURL opens the address in the browser. It returns when the program that
// opens it has ended.
func openURL(url string) error {
	o, start := opener(), time.Now()
	err := command(o[0], append(slices.Clone(o[1:]), url)...).Run()
	if time.Since(start) > 10*time.Second {
		return nil // it was the browser itself, and it did open
	}
	return err
}

// --- terminal ---

// canDraw reports whether this terminal can show the screens.
func canDraw() bool {
	if t := os.Getenv("TERM"); t == "" || t == "dumb" {
		return false
	}
	if !term.IsTerminal(os.Stdin.Fd()) {
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return false // nobody can press a key
		}
		_ = tty.Close()
	}
	// A serial line has no size. A new container gets its size a moment later.
	for range 20 {
		if w, h, err := term.GetSize(os.Stdout.Fd()); err == nil && w > 0 && h > 0 {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// plainSymbols reports whether this terminal shows only ASCII. The font of the
// Linux console lacks most of our signs.
func plainSymbols() bool {
	if os.Getenv("TERM") == "linux" {
		return true
	}
	for _, name := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := strings.ToLower(os.Getenv(name)); v != "" {
			return !strings.Contains(v, "utf-8") && !strings.Contains(v, "utf8")
		}
	}
	return true
}

// --- the person, also under sudo ---

// forPerson gives up the rights of root under sudo, for good, and goes on as the
// person who ran sudo. The scan starts programs that it finds in the home folder
// of that person, and none of them may run as root.
func forPerson(exec executor.Executor) executor.Executor {
	id := os.Getenv("SUDO_UID")
	if os.Geteuid() != 0 || id == "" || id == "0" {
		return exec
	}
	who, err := user.LookupId(id)
	if err == nil {
		err = become(who)
	}
	if err != nil {
		fmt.Println("This scan does not work with sudo here. Nothing was scanned. Run it again without sudo.")
		os.Exit(1)
	}
	if machine, ok := exec.(*executor.Real); ok {
		return &sudoExecutor{machine, who}
	}
	return exec
}

// become makes this process one of who.
func become(who *user.User) error {
	uid, err := strconv.Atoi(who.Uid)
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(who.Gid)
	if err != nil {
		return err
	}
	ids, err := who.GroupIds()
	if err != nil {
		return err
	}
	groups := []int{gid}
	for _, id := range ids {
		if n, err := strconv.Atoi(id); err == nil {
			groups = append(groups, n)
		}
	}
	// The user goes last: after that the others cannot change.
	if err := errors.Join(syscall.Setgroups(groups), syscall.Setgid(gid), syscall.Setuid(uid)); err != nil {
		return err
	}
	if os.Getuid() != uid || os.Geteuid() != uid || syscall.Setuid(0) == nil {
		return errors.New("still root")
	}
	if unix.Access(".", unix.R_OK|unix.X_OK) != nil {
		_ = os.Chdir(who.HomeDir) // some programs do not start in a folder that they cannot read
	}
	return errors.Join(os.Setenv("HOME", who.HomeDir), os.Setenv("USER", who.Username), os.Setenv("LOGNAME", who.Username))
}

// sudoExecutor knows who this is now. The system package remembers root.
type sudoExecutor struct {
	*executor.Real // all of it: the device id is kept with more than the interface has
	who            *user.User
}

func (e *sudoExecutor) CurrentUser() (*user.User, error) { return e.who, nil }

func (e *sudoExecutor) LoggedInUser() (*user.User, error) { return e.who, nil }

func (e *sudoExecutor) LoggedInUserContext(context.Context) (*user.User, error) { return e.who, nil }

func (e *sudoExecutor) GuardedFiles(roots []string, guard func(string) string, most int64) executor.Executor {
	return &sudoFiles{e.Real.GuardedFiles(roots, guard, most), e.who}
}

// sudoFiles is sudoExecutor with limits on the files that it reads.
type sudoFiles struct {
	executor.Executor
	who *user.User
}

func (e *sudoFiles) CurrentUser() (*user.User, error) { return e.who, nil }

func (e *sudoFiles) LoggedInUser() (*user.User, error) { return e.who, nil }

func (e *sudoFiles) LoggedInUserContext(context.Context) (*user.User, error) { return e.who, nil }

// userHome is the home folder of the person at the keyboard.
func userHome() (string, error) {
	if home, err := os.UserHomeDir(); err == nil {
		return home, nil
	}
	who, err := user.Current()
	if err != nil {
		return "", err
	}
	if who.HomeDir == "" {
		return "", errors.New("no home folder")
	}
	return who.HomeDir, nil
}

// giveToPerson has nothing to do: forPerson made this process one of the person.
func giveToPerson(*os.File) error { return nil }

// managedElsewhere looks for an agent of a company that managedBy cannot see:
// the one of the person who ran sudo, and on WSL the one of Windows. An error
// means that there is one, or that there can be one, and nobody knows whose.
func managedElsewhere() (customer string, err error) {
	var places []string
	if home, err := userHome(); err == nil && os.Getenv("SUDO_UID") != "" {
		places = append(places, filepath.Join(home, ".stepsecurity", "config.json"))
	}
	if run := windowsProgram("rundll32.exe"); run != "" { // <drive>/Windows/System32/rundll32.exe
		drive := filepath.Dir(filepath.Dir(filepath.Dir(run)))
		places = append(places, filepath.Join(drive, "ProgramData", "StepSecurity", "config.json"))
	}
	for _, path := range places {
		if customer, err := customerIn(path); err != nil || customer != "" {
			return customer, err
		}
	}
	return "", nil
}

// customerIn reads the customer id in the config of an agent, "" when there is none.
func customerIn(path string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0) // #nosec G304 -- fixed place of the agent
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil {
		return "", err
	}
	var cfg struct {
		CustomerID string `json:"customer_id"`
	}
	if err := json.Unmarshal([]byte(strings.TrimPrefix(string(data), "\ufeff")), &cfg); err != nil {
		return "", err
	}
	if strings.Contains(cfg.CustomerID, "{{") {
		return "", nil
	}
	return strings.TrimSpace(cfg.CustomerID), nil
}
