//go:build windows

package devicepolicy

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func currentAccountID() (string, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return "sid:" + u.User.Sid.String(), nil
}

// openSharedFile opens path with delete sharing, so a hook reading the state
// never makes a concurrent replacement fail. A reparse point is opened as
// itself and then refused as not regular.
func openSharedFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

// Pin Codex's private directory until the connected peer has been checked.
func openControlDirectory(parent string, sid *windows.SID) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, err
	}
	if err = checkControlDir(h, sid); err != nil {
		_ = windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// Codex creates a protected DACL with one inheritable full-access entry for the user.
func checkControlDir(h windows.Handle, sid *windows.SID) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return errors.New("devicepolicy: invalid control directory")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(sid) {
		return errors.New("devicepolicy: unexpected control directory owner")
	}
	c, _, err := sd.Control()
	if err != nil || c&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("devicepolicy: inherited control directory permissions")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount != 1 {
		return errors.New("devicepolicy: unexpected control directory permissions")
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if err = windows.GetAce(acl, 0, &ace); err != nil {
		return err
	}
	const fileAllAccess = 0x001f01ff
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		ace.Header.AceFlags != windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT ||
		ace.Mask != fileAllAccess || !(*windows.SID)(unsafe.Pointer(&ace.SidStart)).Equals(sid) {
		return errors.New("devicepolicy: unexpected control directory access rule")
	}
	return nil
}

func unelevatedSID(t windows.Token) (*windows.SID, error) {
	var elevated, got uint32
	if err := windows.GetTokenInformation(t, windows.TokenElevation, (*byte)(unsafe.Pointer(&elevated)), 4, &got); err != nil {
		return nil, err
	}
	if got != 4 || elevated != 0 {
		return nil, errors.New("devicepolicy: elevated or missing user token")
	}
	u, err := t.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return u.User.Sid, nil
}

// SIO_AF_UNIX_GETPEERPID identifies the process on this connection before any RPC.
func checkCodexPeer(c *net.UnixConn, sid *windows.SID) error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var pid, n uint32
	var ioctlErr error
	if err = raw.Control(func(fd uintptr) {
		const sioAFUnixGetPeerPID = 0x58000100
		ioctlErr = windows.WSAIoctl(windows.Handle(fd), sioAFUnixGetPeerPID, nil, 0, (*byte)(unsafe.Pointer(&pid)), 4, &n, nil, 0)
	}); err != nil {
		return err
	}
	if ioctlErr != nil {
		return ioctlErr
	}
	if pid == 0 {
		return errors.New("devicepolicy: missing Codex peer process")
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(p) }()
	var t windows.Token
	if err = windows.OpenProcessToken(p, windows.TOKEN_QUERY, &t); err != nil {
		return err
	}
	defer t.Close()
	peer, err := unelevatedSID(t)
	if err != nil {
		return err
	}
	if !sid.Equals(peer) {
		return errors.New("devicepolicy: Codex peer belongs to another user")
	}
	return nil
}

func dialCodexControl(home string) (net.Conn, error) {
	sid, err := unelevatedSID(windows.GetCurrentProcessToken())
	if err != nil {
		return nil, err
	}
	root, err := filepath.EvalSymlinks(home)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoCodexDaemon
	}
	if err != nil {
		return nil, err
	}
	parent := filepath.Join(root, "app-server-control")
	h, err := openControlDirectory(parent, sid)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoCodexDaemon
	}
	if err != nil {
		return nil, fmt.Errorf("devicepolicy: opening Codex control directory: %w", err)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	path := filepath.Join(parent, "app-server-control.sock")
	conn, err := net.DialTimeout("unix", path, time.Second)
	if errors.Is(err, windows.WSAECONNREFUSED) || errors.Is(err, os.ErrNotExist) {
		return nil, errNoCodexDaemon
	}
	if err != nil {
		return nil, err
	}
	if err = checkCodexPeer(conn.(*net.UnixConn), sid); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("devicepolicy: checking Codex peer: %w", err)
	}
	return conn, nil
}
