//go:build windows

package devicepolicy

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/windows"
)

// codexControlSupported: default Codex sessions on Windows have no shared
// daemon to verify a hook against.
const codexControlSupported = false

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

func dialCodexControl(string) (net.Conn, error) {
	return nil, errors.New("devicepolicy: no Codex control socket on Windows")
}
