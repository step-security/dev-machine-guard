package communitytui

import (
	"bufio"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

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
	return !hasList(dir, "system.posix_acl_access") && ownGroup(st.Uid, st.Gid, "/etc")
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
	case unix.NFS_SUPER_MAGIC:
		return !hasList(dir, "system.nfs4_acl")
	}
	return false
}

// hasList reports whether the folder has this kind of access list, or whether
// that is unknown.
func hasList(dir, kind string) bool {
	_, err := unix.Getxattr(dir, kind, nil)
	return !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP)
}

// ownGroup reports whether nobody but uid is in the group gid. etc is the
// folder with the user database.
func ownGroup(uid, gid uint32, etc string) bool {
	if sw, err := os.ReadFile(etc + "/nsswitch.conf"); err == nil { // #nosec G304 -- fixed place
		for l := range strings.Lines(string(sw)) {
			l, _, _ = strings.Cut(l, "#")
			db, from, _ := strings.Cut(strings.TrimSpace(l), ":")
			if db != "passwd" && db != "group" && db != "initgroups" {
				continue
			}
			for _, f := range strings.Fields(from) {
				if f == "sss" && !hasSSSD(etc) {
					continue // Ubuntu names it, also when it is not set up
				}
				if !slices.Contains([]string{"files", "compat", "systemd", "altfiles", "[SUCCESS=merge]"}, f) {
					return false // people from elsewhere, for example a company directory
				}
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	name, found, mixed := "", false, false
	id, owner := strconv.FormatUint(uint64(gid), 10), strconv.FormatUint(uint64(uid), 10)
	okUsers := eachEntry(etc+"/passwd", 4, func(f []string) {
		if f[2] == owner {
			name = f[0]
		} else if f[3] == id {
			mixed = true
		}
	})
	okGroups := eachEntry(etc+"/group", 4, func(f []string) {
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
