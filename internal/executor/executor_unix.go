//go:build !windows

package executor

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// setupKillgroupOnCancel arranges for cmd's whole process group to be killed
// when ctx fires, and bounds how long Wait() will block on hung pipe copies.
//
// Without this, exec.CommandContext only SIGKILLs the immediate child PID on
// timeout. If that child has forked grandchildren that inherit stdout/stderr
// (Electron helpers, npm sandbox workers, bash backgrounded subprocesses),
// the pipes remain open from the surviving descendants and cmd.Wait() blocks
// forever — the deadline is effectively ignored. Seen in production as
// node_scan hangs averaging 3.6 min per project under a 30s per-call ceiling.
//
// Setsid: true makes cmd the leader of a new session with no controlling
// terminal, which covers two failure classes at once:
//   - it is its own process group leader, so kill(-pid, SIGKILL) reaches the
//     whole subtree;
//   - children can never read the agent's controlling TTY. Login shells that
//     source user rc files can hit prompts that read /dev/tty directly — zsh
//     compinit's "insecure directories ... continue [y] or abort [n]?" blocked
//     a `which claude` probe forever when send-telemetry ran from a terminal.
//     With no controlling terminal the open fails and zsh takes the
//     non-interactive default. (Under launchd there is no TTY, which is why
//     the hang only reproduced on manual runs.)
//
// cmd.Cancel runs on ctx cancel/deadline. WaitDelay bounds the pipe-copy wait
// independently of the kill — if a child somehow survives the group kill
// (e.g. PID reused), Wait still returns.
func setupKillgroupOnCancel(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setsid = true
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		// Negative PID targets the process group leader's group.
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
}

// runCommand runs cmd; the process-group kill is set up before Start.
func runCommand(cmd *exec.Cmd) error { return cmd.Run() }

// RunWithTimeoutEnvGraceful is RunWithTimeoutEnv for a child that can wind
// down. When stop is closed, the child's process group gets SIGTERM; a child
// still running grace later is killed exactly as on timeout or cancel (the
// whole group gets SIGKILL, and WaitDelay bounds the pipe wait).
func (r *Real) RunWithTimeoutEnvGraceful(ctx context.Context, timeout time.Duration, env map[string]string, stop <-chan struct{}, grace time.Duration, name string, args ...string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- argv from the caller, as in RunWithTimeoutEnv; no shell
	if len(env) > 0 {
		cmd.Env = os.Environ()
		for key, value := range env {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	setupKillgroupOnCancel(cmd)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return "", "", -1, err
	}
	exited := make(chan struct{})
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		select {
		case <-stop:
		case <-exited:
			return
		}
		// Setsid made the child its own process group leader.
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-timer.C:
			cancel()
		case <-exited:
		}
	}()
	err := cmd.Wait()
	close(exited)
	<-watched
	if ctx.Err() == context.DeadlineExceeded {
		return stdout.String(), stderr.String(), 124, fmt.Errorf("command timed out after %s", timeout)
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return stdout.String(), stderr.String(), exitErr.ExitCode(), nil
		}
		return stdout.String(), stderr.String(), -1, err
	}
	return stdout.String(), stderr.String(), 0, nil
}

func (r *Real) IsRoot() bool {
	return os.Geteuid() == 0
}

func (r *Real) DiskCapacityBytes(path string) uint64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0
	}
	// f_blocks is in units of f_frsize (fundamental block size) per POSIX.
	// f_bsize is the preferred I/O size, which can differ from f_frsize on
	// some Linux filesystems and would misreport capacity. Darwin's Statfs_t
	// has no Frsize field — statfsFragmentSize falls back to Bsize there.
	return uint64(stat.Blocks) * statfsFragmentSize(&stat)
}

// resolveUserShell returns the given user's configured login shell on macOS by
// consulting Directory Services (dscl). Returns "" on non-darwin platforms, if
// the lookup fails, or if the resolved path isn't an executable file — in which
// case callers should fall back to /bin/bash.
//
// Matters when
// the user's PATH (including npm/pnpm/yarn via nvm/fnm/homebrew) is configured
// only in zsh profile files (.zprofile/.zshrc) — bash -l on such a user sources
// nothing and runs with a stripped PATH, producing empty package scans.
func (r *Real) resolveUserShell(ctx context.Context, username string) string {
	if runtime.GOOS != "darwin" || username == "" {
		return ""
	}
	stdout, _, _, err := r.Run(ctx, "dscl", ".", "-read", "/Users/"+username, "UserShell")
	if err != nil {
		return ""
	}
	fields := strings.Fields(strings.TrimSpace(stdout))
	if len(fields) < 2 {
		return ""
	}
	shell := fields[1]
	info, err := os.Stat(shell)
	if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
		return ""
	}
	return shell
}

// sudoUnneeded reports whether root can run a command for username without
// sudo: the target is root itself and sudo is not installed, as in a minimal
// container image. Hosts that have sudo keep the sudo path, so the command
// environment there does not change.
func (r *Real) sudoUnneeded(username string) bool {
	current, err := r.CurrentUser()
	if err != nil || current == nil {
		return false
	}
	_, lookErr := r.LookPath("sudo")
	return targetIsCurrentWithoutSudo(current.Username, username, lookErr == nil)
}

func targetIsCurrentWithoutSudo(current, target string, sudoFound bool) bool {
	return !sudoFound && current != "" && current == target
}

func (r *Real) RunAsUser(ctx context.Context, username, command string) (string, error) {
	shell := r.resolveUserShell(ctx, username)
	if shell == "" {
		shell = "/bin/bash"
	}

	// Source the shell's interactive rc file for full PATH.
	// Login shells (-l) source .zprofile/.bash_profile but skip .zshrc/.bashrc,
	// where most users add PATH entries for nvm, n, fnm, bun, npm-global, etc.
	rcSource := "[ -f ~/.bashrc ] && . ~/.bashrc 2>/dev/null; "
	if strings.HasSuffix(shell, "zsh") {
		rcSource = "[ -f ~/.zshrc ] && . ~/.zshrc 2>/dev/null; "
	}

	var stdout, stderr string
	var exitCode int
	var err error
	if r.IsRoot() && !r.sudoUnneeded(username) {
		// Running as root (MDM "Run Script" / LaunchDaemon): drop to the target
		// user via sudo so the command runs in their environment. -H sets HOME so
		// ~ in rcSource resolves to the target user's home.
		stdout, stderr, exitCode, err = r.Run(ctx, "sudo", "-H", "-u", username, shell, "-l", "-c", rcSource+command)
	} else {
		// Already running as the user (the LaunchAgent's periodic fire). No sudo
		// needed, but launchd hands user agents a stripped PATH
		// (/usr/bin:/bin:/usr/sbin:/sbin), so we still go through the user's login
		// shell with rc sourced — otherwise nvm/fnm/homebrew-installed npm/yarn/pnpm
		// aren't on PATH and the bare exec fails with "executable not found"
		// (exit -1, empty output, version "unknown").
		stdout, stderr, exitCode, err = r.Run(ctx, shell, "-l", "-c", rcSource+command)
	}

	if err != nil {
		return strings.TrimSpace(stdout), err
	}
	if exitCode != 0 {
		// Fold the shell's stderr into the error. Callers record this — the
		// node scanner puts it in the telemetry Error field — so a failure
		// should explain itself ("zsh: command not found: npm", a missing
		// lockfile, an npm ELSPROBLEMS line) rather than surfacing as an
		// opaque "exited with code N". Previously stderr was discarded here
		// and the real reason was lost.
		if detail := stderrSnippet(stderr); detail != "" {
			return strings.TrimSpace(stdout), fmt.Errorf("command exited with code %d: %s", exitCode, detail)
		}
		return strings.TrimSpace(stdout), fmt.Errorf("command exited with code %d", exitCode)
	}
	return strings.TrimSpace(stdout), nil
}

// stderrSnippet trims and length-bounds shell stderr for embedding in an error
// message — enough to explain a failure (e.g. "zsh: command not found: npm")
// without bloating a telemetry Error field with a full npm/pnpm dependency dump.
func stderrSnippet(s string) string {
	s = strings.TrimSpace(s)
	const max = 200
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "..."
	}
	return s
}
