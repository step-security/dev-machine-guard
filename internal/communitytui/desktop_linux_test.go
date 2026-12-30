package communitytui

import (
	"context"
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/sys/unix"

	"github.com/step-security/dev-machine-guard/internal/executor"
)

func TestMain(m *testing.M) {
	// The screens depend on the terminal. The tests start from a usual one.
	for k, v := range map[string]string{"LC_ALL": "C.UTF-8", "TERM": "xterm-256color", "TMUX": "", "SSH_CONNECTION": "", "SSH_TTY": "", "SUDO_UID": os.Getenv("TUI_SUDO_TEST")} {
		_ = os.Setenv(k, v)
	}
	canOpen = func() bool { return true }
	os.Exit(m.Run())
}

func TestDisplay(t *testing.T) {
	for _, c := range []struct {
		x, wayland, ssh string
		wantX, wantW    bool
	}{
		{"", "", "", false, false},
		{":0", "wayland-0", "", true, true},
		{":0", "wayland-0", "192.0.2.1 1 192.0.2.2 22", false, false}, // the desktop of the remote machine
		{"localhost:10.0", "", "192.0.2.1 1 192.0.2.2 22", true, false},
	} {
		t.Setenv("DISPLAY", c.x)
		t.Setenv("WAYLAND_DISPLAY", c.wayland)
		t.Setenv("SSH_CONNECTION", c.ssh)
		if x, w := display(); x != c.wantX || w != c.wantW {
			t.Errorf("%+v: got %v %v", c, x, w)
		}
	}
	// tmux knows better than the environment that the shell started with.
	bin := t.TempDir()
	t.Setenv("PATH", bin)
	t.Setenv("TMUX", "/tmp/tmux-1000/default,1,0")
	t.Setenv("DISPLAY", ":0")
	for say, want := range map[string]bool{"SSH_CONNECTION=192.0.2.1 1 192.0.2.2 22": false, "-SSH_CONNECTION": true} {
		script(t, bin, "tmux", "echo '"+say+"'")
		if x, _ := display(); x != want {
			t.Errorf("tmux says %s: got %v", say, x)
		}
	}
}

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil { // #nosec G306 -- a program
		t.Fatal(err)
	}
	return path
}

func TestFeed(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := feed("ABC-DEF", script(t, dir, "copy", `/bin/cat >"$1"`), out); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(out); string(got) != "ABC-DEF" {
		t.Errorf("copied %q", got)
	}
	if feed("x", script(t, dir, "broken", "exit 1")) == nil {
		t.Error("a program that fails did not copy")
	}
}

func TestPlainSymbols(t *testing.T) {
	for _, c := range []struct {
		term, all, lang string
		want            bool
	}{
		{"xterm-256color", "", "en_US.UTF-8", false}, {"xterm-256color", "", "en_US.utf8", false},
		{"xterm-256color", "C", "en_US.UTF-8", true}, {"xterm-256color", "", "de_DE.ISO-8859-1", true},
		{"xterm-256color", "", "", true}, {"linux", "", "en_US.UTF-8", true},
	} {
		t.Setenv("TERM", c.term)
		t.Setenv("LC_ALL", c.all)
		t.Setenv("LC_CTYPE", "")
		t.Setenv("LANG", c.lang)
		if got := plainSymbols(); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

// With only ASCII, every screen keeps its shape and has no other character.
func TestPlainScreens(t *testing.T) {
	rich := map[phase]string{}
	for p := phScan; p <= phProblem; p++ {
		m := browsing("1", 80, 24)
		m.phase, m.account = p, "a…@example.com"
		m.res.AgentSkills[0].SkillName = "例え-é"
		m.sum = summarize(m.res)
		m.cur = 4
		rich[p] = m.View()
		t.Setenv("LC_ALL", "C")
		plain := m.View()
		t.Setenv("LC_ALL", "C.UTF-8")
		if i := strings.IndexFunc(plain, func(r rune) bool { return r >= 0x80 }); i >= 0 {
			t.Errorf("phase %d: not ASCII: %q", p, plain[i:min(len(plain), i+20)])
		}
		a, b := strings.Split(rich[p], "\n"), strings.Split(plain, "\n")
		for i := range a {
			if len(a) != len(b) || ansi.StringWidth(a[i]) != ansi.StringWidth(b[i]) {
				t.Fatalf("phase %d, line %d changed its width:\n%s\n%s", p, i, a[i], b[i])
			}
		}
	}
}

// Without a browser the person needs the address, whatever page waits for the code.
func TestNoBrowser(t *testing.T) {
	for _, linked := range []bool{false, true} {
		for _, size := range [][2]int{{minWidth, minHeight}, {100, 28}} {
			m := browsing("1", size[0], size[1])
			m.openReport()
			m.api.linked = linked
			m.Update(readyMsg{m.attempt, m.api, nil})
			if view := m.View(); linked == strings.Contains(view, m.api.page) || !strings.Contains(view, "Enter") {
				t.Errorf("linked %v, with a browser:\n%s", linked, view)
			}
			m.Update(openedMsg{errors.New("exit status 3")})
			if view := m.View(); !strings.Contains(view, m.api.page) || strings.Contains(view, "Enter") || !strings.Contains(view, m.api.code) || !strings.Contains(view, "Esc") {
				t.Errorf("linked %v, no browser:\n%s", linked, view)
			}
		}
	}
}

func TestCustomerIn(t *testing.T) {
	dir := t.TempDir()
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(file("target", `{}`), link); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, want string
		fails      bool
	}{
		{filepath.Join(dir, "missing"), "", false},
		{file("ok", "\ufeff"+`{"customer_id":"example","api_key":"x"}`), "example", false},
		{file("template", `{"customer_id":"{{CUSTOMER_ID}}"}`), "", false},
		{file("broken", `{`), "", true},
		{dir, "", true},
		{link, "", false},
	} {
		if got, err := customerIn(c.path); got != c.want || (err != nil) != c.fails {
			t.Errorf("%s: %q, %v", c.path, got, err)
		}
	}
}

// Under sudo nothing may run as root: the scan starts programs from the home
// folder of the person. The rights cannot come back, so this runs in a process
// of its own.
func TestSudo(t *testing.T) {
	if os.Getenv("TUI_SUDO_TEST") != "" {
		exec := forPerson(executor.NewReal())
		out, _, _, err := exec.Run(context.Background(), "id", "-u")
		home, _ := userHome()
		who, _ := exec.CurrentUser()
		customer, unread := managedElsewhere()
		fmt.Println("RESULT", strings.TrimSpace(out), err, home, executor.ResolveHome(exec.GuardedFiles(nil, nil, 1)), who.Uid, exec.IsRoot(), customer, unread)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	who, err := user.Lookup("nobody")
	if err != nil {
		t.Skip(err)
	}
	cmd := osexec.Command("/proc/self/exe", "-test.run=^TestSudo$")
	cmd.Env = append(os.Environ(), "TUI_SUDO_TEST="+who.Uid)
	out, err := cmd.CombinedOutput()
	want := fmt.Sprintf("RESULT %s <nil> %s %s %s false  <nil>", who.Uid, who.HomeDir, who.HomeDir, who.Uid)
	if err != nil || !strings.Contains(string(out), want) {
		t.Errorf("got %s, %v\nwant %s", out, err, want)
	}
	cmd = osexec.Command("/proc/self/exe", "-test.run=^TestSudo$")
	cmd.Env = append(os.Environ(), "TUI_SUDO_TEST=3999999")
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "Run it again without sudo.") {
		t.Errorf("an unknown person: %s, %v", out, err)
	}
}

func TestOwnGroup(t *testing.T) {
	const passwd, group = "root:x:0:0::/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/bob:/bin/sh\n", "root:x:0:\nalice:x:1000:\nbob:x:1001:\n"
	for name, c := range map[string]struct {
		passwd, group, nss, sssd string
		want                     bool
	}{
		"space, colon":     {passwd, group, "passwd : files extrausers\n", "", false},
		"no colon":         {passwd, group, "group files ldap\n", "", false},
		"alone":            {passwd, group, "passwd: files systemd\ngroup: files [SUCCESS=merge] systemd\nhosts: files dns\n", "", true},
		"no nsswitch":      {passwd, group, "", "", true},
		"names the owner":  {passwd, strings.Replace(group, "alice:x:1000:", "alice:x:1000:alice", 1), "", "", true},
		"other member":     {passwd, strings.Replace(group, "alice:x:1000:", "alice:x:1000:alice,bob", 1), "", "", false},
		"main group of b":  {strings.Replace(passwd, "1001:1001", "1001:1000", 1), group, "", "", false},
		"unknown group":    {passwd, "root:x:0:\n", "", "", false},
		"unknown owner":    {"root:x:0:0::/root:/bin/sh\n", group, "", "", false},
		"directory":        {passwd, group, "passwd: files ldap\n", "", false},
		"directory, +":     {passwd + "+::::::\n", group, "", "", false},
		"sss, not set up":  {passwd, group, "passwd: files systemd sss\n", "", true},
		"sss":              {passwd, group, "passwd: files sss\n", "[sssd]", false},
		"damaged database": {passwd + "x\n", group, "", "", false},
	} {
		root := t.TempDir()
		etc := filepath.Join(root, "etc")
		for file, text := range map[string]string{"passwd": c.passwd, "group": c.group, "nsswitch.conf": c.nss, "sssd/sssd.conf": c.sssd} {
			if text == "" {
				continue
			}
			path := filepath.Join(etc, file)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := ownGroup(1000, 1000, root); got != c.want {
			t.Errorf("%s: got %v", name, got)
		}
		if name == "alone" { // systemd can add a member that no file in /etc names
			for _, extra := range []string{"etc/userdb/bob:alice.membership", "run/systemd/userdb/io.systemd.Home"} {
				path := filepath.Join(root, extra)
				if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, nil, 0o600)); err != nil {
					t.Fatal(err)
				}
				if ownGroup(1000, 1000, root) {
					t.Errorf("closed in spite of %s", extra)
				}
				_ = os.Remove(path)
			}
		}
	}
}

// A folder that others can go through is never closed.
func TestClosedModes(t *testing.T) {
	home := t.TempDir()
	if err := os.Chmod(filepath.Dir(home), 0o755); err != nil { // #nosec G302 -- what the test is about
		t.Fatal(err)
	}
	for mode, want := range map[os.FileMode]bool{0o700: true, 0o740: true, 0o755: false, 0o701: false, 0o711: false} {
		dir := filepath.Join(home, mode.String())
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(dir)
		if got := closed(dir, fi); got != want {
			t.Errorf("%v: got %v", mode, got)
		}
	}
	if fi, _ := os.Stat("/proc"); closed("/proc", fi) {
		t.Error("/proc is closed")
	}
}

// A home folder with mode 0750 can still let in one more person.
func TestAccessList(t *testing.T) {
	dir := t.TempDir()
	if hasACL(dir) {
		t.Error("a new folder has no access list")
	}
	list := []byte{2, 0, 0, 0}
	for _, e := range [][2]byte{{0x01, 7}, {0x02, 5}, {0x04, 5}, {0x10, 5}, {0x20, 0}} { // owner, one user, group, mask, others
		id := []byte{0xff, 0xff, 0xff, 0xff}
		if e[0] == 0x02 {
			id = []byte{0xe9, 3, 0, 0} // 1001
		}
		list = append(append(list, e[0], 0, e[1], 0), id...)
	}
	if err := unix.Setxattr(dir, "system.posix_acl_access", list, 0); err != nil {
		t.Skip("no access lists here:", err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o750 || closed(dir, fi) {
		t.Errorf("a folder that lets one more person in counts as closed: %v %v", fi.Mode(), err)
	}
	if !hasACL(filepath.Join(dir, "missing")) {
		t.Error("an unknown folder must not count as closed")
	}
}
