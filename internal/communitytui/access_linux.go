package communitytui

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"golang.org/x/sys/unix"
)

// closed reports whether only the owner can go through this folder. It says no
// whenever it cannot be sure.
func closed(dir string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !modesCount(dir) || fi.Mode().Perm()&0o001 != 0 {
		return false
	}
	if fi.Mode().Perm()&0o010 == 0 {
		return true // with an access list, these bits are the most that it can allow
	}
	// Ubuntu makes home folders 0750, with a group that has only their owner in it.
	return !hasACL(dir) && ownGroup(st.Uid, st.Gid, "/")
}

// modesCount reports whether the modes of the folder decide who gets in. On a
// network share or a Windows drive (WSL), another system decides.
func modesCount(dir string) bool {
	var fs unix.Statfs_t
	if unix.Statfs(dir, &fs) != nil {
		return false
	}
	switch uint32(fs.Type) { // #nosec G115 -- 32 bits on every Linux; signed on some
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.TMPFS_MAGIC, unix.OVERLAYFS_SUPER_MAGIC,
		unix.F2FS_SUPER_MAGIC, unix.ECRYPTFS_SUPER_MAGIC, 0x2fc12fc1 /* ZFS */, 0xca451a4e /* bcachefs */ :
		return true
	}
	return false
}

// hasACL reports whether the folder has an access list, or whether that is unknown.
func hasACL(dir string) bool {
	_, err := unix.Getxattr(dir, "system.posix_acl_access", nil)
	return !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP)
}

// ownGroup reports whether nobody but uid is in the group gid. It reads the
// user database below root, and says no when people can come from elsewhere,
// for example from a company directory.
func ownGroup(uid, gid uint32, root string) bool {
	etc := filepath.Join(root, "etc")
	sw, err := os.ReadFile(filepath.Join(etc, "nsswitch.conf")) // #nosec G304 -- fixed place
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false
	}
	for l := range strings.Lines(string(sw)) {
		l, _, _ = strings.Cut(l, "#")
		// The C library takes the name up to a space or a colon.
		f := strings.FieldsFunc(l, func(r rune) bool { return r == ':' || unicode.IsSpace(r) })
		if len(f) == 0 || f[0] != "passwd" && f[0] != "group" && f[0] != "initgroups" {
			continue
		}
		for _, from := range f[1:] {
			switch {
			case from == "files", from == "compat", from == "[SUCCESS=merge]":
			case from == "sss" && !hasSSSD(etc): // Ubuntu names it, also when it is not set up
			case from == "systemd" && !hasUserDB(root):
			default:
				return false
			}
		}
	}
	name, found, mixed := "", false, false
	id, owner := strconv.FormatUint(uint64(gid), 10), strconv.FormatUint(uint64(uid), 10)
	okUsers := eachEntry(filepath.Join(etc, "passwd"), 4, func(f []string) {
		if f[2] == owner {
			name = f[0]
		} else if f[3] == id {
			mixed = true
		}
	})
	okGroups := eachEntry(filepath.Join(etc, "group"), 4, func(f []string) {
		if f[2] != id {
			return
		}
		found = true
		for _, member := range strings.Split(f[3], ",") {
			if member != "" && member != name {
				mixed = true
			}
		}
	})
	return okUsers && okGroups && name != "" && found && !mixed
}

// hasSSSD reports whether a company directory is set up, or whether that is unknown.
func hasSSSD(etc string) bool {
	_, err := os.Stat(etc + "/sssd/sssd.conf")
	more, moreErr := os.ReadDir(etc + "/sssd/conf.d")
	return !errors.Is(err, os.ErrNotExist) || len(more) > 0 || moreErr != nil && !errors.Is(moreErr, os.ErrNotExist)
}

// hasUserDB reports whether systemd knows people or members that the files in
// /etc do not name, or whether that is unknown.
func hasUserDB(root string) bool {
	for _, dir := range []string{"etc/userdb", "run/userdb", "run/host/userdb", "usr/local/lib/userdb", "usr/lib/userdb"} {
		if files, err := os.ReadDir(filepath.Join(root, dir)); len(files) > 0 || err != nil && !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	// These only pass on the files above, or name accounts of services and containers.
	known := []string{"io.systemd.DropIn", "io.systemd.DynamicUser", "io.systemd.Machine", "io.systemd.Multiplexer", "io.systemd.NameServiceSwitch"}
	services, err := os.ReadDir(filepath.Join(root, "run/systemd/userdb"))
	return err != nil && !errors.Is(err, os.ErrNotExist) ||
		slices.ContainsFunc(services, func(s os.DirEntry) bool { return !slices.Contains(known, s.Name()) })
}

// eachEntry calls f with the fields of every line, and reports whether all of
// the file was read and understood.
func eachEntry(path string, fields int, f func([]string)) bool {
	file, err := os.Open(path) // #nosec G304 -- the user database
	if err != nil {
		return false
	}
	defer func() { _ = file.Close() }()
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		l := strings.TrimSpace(lines.Text())
		if l == "" || l[0] == '#' {
			continue
		}
		parts := strings.Split(l, ":")
		if len(parts) < fields || l[0] == '+' || l[0] == '-' { // "+" adds people from a directory
			return false
		}
		f(parts)
	}
	return lines.Err() == nil
}
