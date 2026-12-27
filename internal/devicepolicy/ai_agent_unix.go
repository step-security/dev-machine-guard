//go:build !windows

package devicepolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// codexControlSupported: the Codex daemon listens on a Unix socket this agent
// can check the owner of.
const codexControlSupported = true

func currentAccountID() (string, error) { return "uid:" + strconv.Itoa(os.Geteuid()), nil }

func openSharedFile(path string) (*os.File, error) {
	// #nosec G304 -- fixed names in the user's own agent directory.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

var errCodexSocket = errors.New("devicepolicy: no usable Codex control socket")

// dialCodexControl connects to the daemon that owns codexHome. It accepts the
// socket itself or the one link Codex creates to its shared socket directory,
// and only when every part belongs to this account. It never starts a daemon.
func dialCodexControl(codexHome string) (net.Conn, error) {
	path := filepath.Join(codexHome, "app-server-control", "app-server-control.sock")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, errNoCodexDaemon
	}
	parent := filepath.Dir(path)
	if !ownedBy(parent, os.ModeDir, 0o022) {
		return nil, errCodexSocket
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errCodexSocket, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		want, err := sharedCodexSocket(parent, filepath.Base(path))
		if err != nil {
			return nil, err
		}
		got, err := os.Readlink(path)
		if err != nil || got != want || !ownedBy(filepath.Dir(want), os.ModeDir, 0o077) {
			return nil, errCodexSocket
		}
		path = want
	}
	if !ownedBy(path, os.ModeSocket, 0o077) {
		return nil, errCodexSocket
	}
	conn, err := net.DialTimeout("unix", path, time.Second)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return nil, errNoCodexDaemon // left behind by one that ended
	}
	return conn, err
}

// sharedCodexSocket is where Codex places the socket for an advertised path.
func sharedCodexSocket(parent, name string) (string, error) {
	tmp, err := filepath.EvalSymlinks("/tmp")
	if err != nil {
		return "", err
	}
	if parent, err = filepath.EvalSymlinks(parent); err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(filepath.Join(parent, name)))
	return filepath.Join(tmp, "codex-daemon-"+strconv.Itoa(os.Geteuid()), hex.EncodeToString(sum[:])), nil
}

// ownedBy reports whether path is itself of type kind, belongs to this account,
// and has none of the forbidden permission bits.
func ownedBy(path string, kind, forbidden os.FileMode) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode().Type() != kind || info.Mode().Perm()&forbidden != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
