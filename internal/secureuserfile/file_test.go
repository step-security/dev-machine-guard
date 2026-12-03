package secureuserfile

import (
	"bytes"
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/executor"
)

func newSecureTestHome(t *testing.T, home string) *Home {
	t.Helper()
	u, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}
	u.HomeDir = home
	normalizeSecureTestUser(t, u)
	h, err := openHome(u)
	if err != nil {
		t.Fatalf("openHome: %v", err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

func openSecureTestFile(t *testing.T, h *Home, relativePath string) *File {
	t.Helper()
	f, err := h.Open(relativePath, ".dmg-", MaxBytes)
	if err != nil {
		t.Fatalf("open(%q): %v", relativePath, err)
	}
	return f
}

func TestOpenUserHome_RejectsNonInteractiveNonRoot(t *testing.T) {
	mock := executor.NewMock()
	mock.SetIsRoot(false)
	home, err := openUserHome(mock, func(executor.Executor) bool { return false })
	if home != nil {
		_ = home.Close()
	}
	if !errors.Is(err, ErrNoTargetUser) {
		t.Fatalf("openUserHome error = %v, want ErrNoTargetUser", err)
	}
}

func TestSecureUserFile_CreatesPinnedParentsAndCommits(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"nested parents", filepath.Join(".config", "tool", "config")},
		{"alternate parents", filepath.Join(".local", "tool", "settings")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			h := newSecureTestHome(t, home)
			if err := h.EnsureParent(tc.path); err != nil {
				t.Fatalf("ensureParent: %v", err)
			}
			f := openSecureTestFile(t, h, tc.path)
			if err := f.Commit([]byte("managed\n"), 0o600); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			got, existed, mode, err := f.Read()
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if !existed || string(got) != "managed\n" {
				t.Fatalf("Read = (%q, %v), want (%q, true)", got, existed, "managed\\n")
			}
			if enforcePOSIXMetadata && mode.Perm() != 0o600 {
				t.Fatalf("file mode = %v, want 0600", mode.Perm())
			}
			for dir := filepath.Dir(tc.path); dir != "."; dir = filepath.Dir(dir) {
				info, err := os.Stat(filepath.Join(home, dir))
				if err != nil {
					t.Fatalf("stat parent %q: %v", dir, err)
				}
				if enforcePOSIXMetadata && info.Mode().Perm() != 0o700 {
					t.Fatalf("parent %q mode = %v, want 0700", dir, info.Mode().Perm())
				}
			}
		})
	}
}

func TestSecureUserFile_ParentRefusals(t *testing.T) {
	tests := []struct {
		name string
		seed func(t *testing.T, home string)
		path string
	}{
		{
			name: "symlinked component",
			seed: func(t *testing.T, home string) {
				t.Helper()
				outside := t.TempDir()
				if err := os.Symlink(outside, filepath.Join(home, ".config")); err != nil {
					t.Fatalf("symlink: %v", err)
				}
			},
			path: filepath.Join(".config", "tool", "config"),
		},
		{
			name: "non-directory component",
			seed: func(t *testing.T, home string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(home, ".config"), []byte("x"), 0o600); err != nil {
					t.Fatalf("seed file: %v", err)
				}
			},
			path: filepath.Join(".config", "tool", "config"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			tc.seed(t, home)
			h := newSecureTestHome(t, home)
			if err := h.EnsureParent(tc.path); !errors.Is(err, ErrTargetUnusable) {
				t.Fatalf("ensureParent error = %v, want ErrTargetUnusable", err)
			}
		})
	}

	home := t.TempDir()
	h := newSecureTestHome(t, home)
	if err := h.EnsureParent(filepath.Join("..", "outside", "config")); !errors.Is(err, ErrTargetUnusable) {
		t.Fatalf("escaping path error = %v, want ErrTargetUnusable", err)
	}
}

func TestSecureUserFile_ParentHardeningFailureRemovesNewDirectory(t *testing.T) {
	home := t.TempDir()
	h := newSecureTestHome(t, home)
	h.applyMetadata = func(*Home, *os.File, os.FileMode, bool) error {
		return errors.New("hardening failed")
	}
	path := filepath.Join(".config", "tool", "config")
	if err := h.EnsureParent(path); err == nil {
		t.Fatal("ensureParent error = nil, want hardening failure")
	}
	if _, err := os.Stat(filepath.Join(home, ".config")); !os.IsNotExist(err) {
		t.Fatalf("unsafe created parent remains: %v", err)
	}
	if runtime.GOOS == "windows" {
		return // This retry requires an interactive Windows user.
	}
	h.applyMetadata = func(*Home, *os.File, os.FileMode, bool) error { return nil }
	if err := h.EnsureParent(path); err != nil {
		t.Fatalf("safe retry failed: %v", err)
	}
}

func TestSecureUserFile_ParentSwapDuringCreationRejected(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir()
	h := newSecureTestHome(t, home)
	h.afterParentCreate = func(relativePath string) {
		if relativePath != ".config" {
			return
		}
		if err := os.Rename(filepath.Join(home, relativePath), filepath.Join(home, ".config-original")); err != nil {
			t.Fatalf("rename created parent: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(home, relativePath)); err != nil {
			t.Fatalf("swap created parent: %v", err)
		}
	}
	if err := h.EnsureParent(filepath.Join(".config", "tool", "config")); !errors.Is(err, ErrTargetUnusable) {
		t.Fatalf("ensureParent error = %v, want ErrTargetUnusable", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "tool")); !os.IsNotExist(err) {
		t.Fatalf("escaped parent was modified, stat error = %v", err)
	}
}

func TestSecureUserFile_RemoveAndRestoreRelativeSymlinkTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("relative symlink setup requires elevated Windows privileges")
	}
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "credentials"), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "credentials", "auth")
	original := []byte("original credential\n")
	if err := os.WriteFile(target, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("credentials", "auth"), filepath.Join(home, "credential")); err != nil {
		t.Fatal(err)
	}

	file := openSecureTestFile(t, newSecureTestHome(t, home), "credential")
	if err := file.Remove(); err != nil {
		t.Fatal(err)
	}
	if err := file.RestoreSnapshot(); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatalf("restored bytes = %q, want %q", got, original)
	}
}

func TestSecureUserFile_RestoreRemovedSymlinkRejectsChangedChain(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("relative symlink setup requires elevated Windows privileges")
	}
	tests := []struct {
		name   string
		mutate func(t *testing.T, home, link, target string)
	}{
		{
			name: "retargeted",
			mutate: func(t *testing.T, home, link, _ string) {
				other := filepath.Join(home, "credentials", "other")
				if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join("credentials", "other"), link); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "leaf recreated",
			mutate: func(t *testing.T, _, _, target string) {
				if err := os.WriteFile(target, []byte("replacement"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "escape",
			mutate: func(t *testing.T, _, link, _ string) {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join("..", "outside"), link); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "link removed",
			mutate: func(t *testing.T, _, link, _ string) {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "same target through different chain",
			mutate: func(t *testing.T, home, link, _ string) {
				if err := os.Symlink(filepath.Join("credentials", "auth"), filepath.Join(home, "alternate")); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("alternate", link); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "link recreated",
			mutate: func(t *testing.T, _, link, _ string) {
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join("credentials", "auth"), link); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if err := os.Mkdir(filepath.Join(home, "credentials"), 0o700); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(home, "credentials", "auth")
			if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(home, "credential")
			if err := os.Symlink(filepath.Join("credentials", "auth"), link); err != nil {
				t.Fatal(err)
			}
			file := openSecureTestFile(t, newSecureTestHome(t, home), "credential")
			if err := file.Remove(); err != nil {
				t.Fatal(err)
			}
			tc.mutate(t, home, link, target)
			if err := file.RestoreSnapshot(); !errors.Is(err, ErrTargetUnusable) {
				t.Fatalf("RestoreSnapshot error = %v, want ErrTargetUnusable", err)
			}
		})
	}
}

func TestSecureUserFile_SymlinkPolicy(t *testing.T) {
	t.Run("relative in-home leaf", func(t *testing.T) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, "dotfiles"), 0o700); err != nil {
			t.Fatal(err)
		}
		leaf := filepath.Join(home, "dotfiles", "config")
		if err := os.WriteFile(leaf, []byte("before"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("dotfiles", "config"), filepath.Join(home, "config")); err != nil {
			t.Fatal(err)
		}
		f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
		if err := f.Commit([]byte("after"), 0o600); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		if got, err := os.ReadFile(leaf); err != nil || string(got) != "after" {
			t.Fatalf("resolved leaf = %q, %v, want after", got, err)
		}
		if info, err := os.Lstat(filepath.Join(home, "config")); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("original symlink not preserved: %v, %v", info, err)
		}
	})

	t.Run("relative in-home clear purges resolved backups", func(t *testing.T) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, "dotfiles"), 0o700); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(home, "dotfiles", "credentials")
		if err := os.WriteFile(target, []byte("before"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("dotfiles", "credentials"), filepath.Join(home, "credential")); err != nil {
			t.Fatal(err)
		}
		f := openSecureTestFile(t, newSecureTestHome(t, home), "credential")
		if err := f.Commit([]byte("managed"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := f.Remove(); err != nil {
			t.Fatal(err)
		}
		if err := f.PurgeBackups(); err != nil {
			t.Fatalf("PurgeBackups after symlink target removal: %v", err)
		}
		backups, err := filepath.Glob(target + ".dmg-*.bak")
		if err != nil || len(backups) != 0 {
			t.Fatalf("credential backups remain: %v, %v", backups, err)
		}
	})

	tests := []struct {
		name   string
		target string
	}{
		{"absolute", string(filepath.Separator) + filepath.Join("etc", "hosts")},
		{"escaping", filepath.Join("..", "outside")},
		{"dangling", "missing"},
		{"directory-shaped", "leaf" + string(filepath.Separator)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			if tc.name == "directory-shaped" {
				if err := os.WriteFile(filepath.Join(home, "leaf"), []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Symlink(tc.target, filepath.Join(home, "config")); err != nil {
				t.Fatal(err)
			}
			f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
			if _, _, _, err := f.Read(); !errors.Is(err, ErrTargetUnusable) {
				t.Fatalf("Read error = %v, want ErrTargetUnusable", err)
			}
		})
	}

	t.Run("deep chain", func(t *testing.T) {
		home := t.TempDir()
		for i := 0; i <= maxSymlinkDepth; i++ {
			from := filepath.Join(home, "link"+string(rune('a'+i)))
			to := "link" + string(rune('a'+i+1))
			if err := os.Symlink(to, from); err != nil {
				t.Fatal(err)
			}
		}
		f := openSecureTestFile(t, newSecureTestHome(t, home), "linka")
		if _, _, _, err := f.Read(); !errors.Is(err, ErrTargetUnusable) {
			t.Fatalf("Read error = %v, want ErrTargetUnusable", err)
		}
	})
}

func TestSecureUserFile_RejectsDirectoryAndOversize(t *testing.T) {
	t.Run("directory leaf", func(t *testing.T) {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, "config"), 0o700); err != nil {
			t.Fatal(err)
		}
		f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
		if _, _, _, err := f.Read(); !errors.Is(err, ErrTargetUnusable) {
			t.Fatalf("Read error = %v, want ErrTargetUnusable", err)
		}
	})

	t.Run("oversize leaf", func(t *testing.T) {
		home := t.TempDir()
		if err := os.WriteFile(filepath.Join(home, "config"), []byte(strings.Repeat("x", 17)), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := newSecureTestHome(t, home).Open("config", ".dmg-", 16)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := f.Read(); !errors.Is(err, ErrTargetUnusable) {
			t.Fatalf("Read error = %v, want ErrTargetUnusable", err)
		}
	})
}

func TestSecureUserFile_ExclusiveTempCollisionAndAtomicReplace(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config")
	if err := os.WriteFile(path, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// Windows resolves os.Stat file identity lazily from the path.
	if !os.SameFile(before, before) {
		t.Fatal("could not capture original file identity")
	}
	collision := filepath.Join(home, "config.dmg-tmp-collision")
	if err := os.WriteFile(collision, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newSecureTestHome(t, home)
	// The existing leaf is backed up first; the next name exercises the temp
	// collision and the final name proves the exclusive-create retry succeeds.
	names := []string{"backup", "collision", "unique"}
	h.randomSuffix = func() (string, error) {
		name := names[0]
		names = names[1:]
		return name, nil
	}
	f := openSecureTestFile(t, h, "config")
	if err := f.Commit([]byte("after"), 0o600); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if got, err := os.ReadFile(collision); err != nil || string(got) != "planted" {
		t.Fatalf("collision file = %q, %v, want planted", got, err)
	}
	after, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(before, after) {
		t.Fatal("Commit must atomically replace the leaf inode")
	}
	if _, err := os.Stat(filepath.Join(home, "config.dmg-tmp-unique")); !os.IsNotExist(err) {
		t.Fatalf("temporary file remains after commit: %v", err)
	}
}

func TestSecureUserFile_SnapshotBackupRotationAndCleanup(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config")
	if err := os.WriteFile(path, []byte("original"), 0o640); err != nil {
		t.Fatal(err)
	}
	f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
	if err := f.Commit([]byte("managed"), 0o600); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := f.RestoreSnapshot(); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "original" {
		t.Fatalf("restored file = %q, %v, want original", got, err)
	}
	if enforcePOSIXMetadata {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Fatalf("restored mode = %v, want 0640", info.Mode().Perm())
		}
	}
	if err := f.RestoreSnapshot(); err == nil {
		t.Fatal("second RestoreSnapshot must fail")
	}

	for i := 0; i < maxBackups+3; i++ {
		if err := f.Commit([]byte{byte('a' + i)}, 0o600); err != nil {
			t.Fatalf("Commit %d: %v", i, err)
		}
	}
	backups, err := filepath.Glob(path + ".dmg-*.bak")
	if err != nil {
		t.Fatal(err)
	}
	if len(backups) == 0 || len(backups) > maxBackups {
		t.Fatalf("backup count = %d, want 1..%d", len(backups), maxBackups)
	}
	for _, backup := range backups {
		if info, err := os.Stat(backup); err != nil {
			t.Fatal(err)
		} else if enforcePOSIXMetadata && info.Mode().Perm() != 0o600 {
			t.Fatalf("backup %q mode = %v, want 0600", backup, info.Mode().Perm())
		}
	}
	if err := f.PurgeBackups(); err != nil {
		t.Fatalf("PurgeBackups: %v", err)
	}
	if backups, err = filepath.Glob(path + ".dmg-*.bak"); err != nil || len(backups) != 0 {
		t.Fatalf("backups after purge = %v, %v, want none", backups, err)
	}
}

type rejectingMetadataReader struct{ metadataReader }

func (rejectingMetadataReader) secure(*os.File, *Home, os.FileMode) (bool, error) {
	return false, nil
}

func TestSecureUserFile_CommitRollsBackPostReplacementVerificationFailure(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config")
	f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
	if err := f.Commit([]byte("sibling-state"), FileMode); err != nil {
		t.Fatal(err)
	}
	f.home.metadata = rejectingMetadataReader{metadataReader: f.home.metadata}
	if err := f.Commit([]byte("replacement"), FileMode); err == nil {
		t.Fatal("Commit error = nil, want post-replacement verification failure")
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "sibling-state" {
		t.Fatalf("rollback content = %q, want sibling-state", got)
	}
}

func TestSecureUserFile_RemoveAndRestoreSnapshot(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "config")
	if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
	if err := f.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("removed file still exists: %v", err)
	}
	if err := f.RestoreSnapshot(); err != nil {
		t.Fatalf("RestoreSnapshot: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "original" {
		t.Fatalf("restored file = %q, %v, want original", got, err)
	}
}

// editingMetadataReader simulates another writer editing the leaf in place
// between this writer's commit and its first metadata check.
type editingMetadataReader struct {
	metadataReader
	path   string
	edited *bool
}

func (r editingMetadataReader) secure(f *os.File, h *Home, want os.FileMode) (bool, error) {
	if *r.edited {
		return r.metadataReader.secure(f, h, want)
	}
	*r.edited = true
	return false, os.WriteFile(r.path, []byte("later edit"), 0o600)
}

func TestSecureUserFile_SharedRollbackKeepsLaterEdit(t *testing.T) {
	tests := []struct {
		name       string
		shared     bool
		want       string
		unverified bool
	}{
		{"baseline restores snapshot", false, "original", false},
		{"shared keeps later edit", true, "later edit", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, "config")
			if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
				t.Fatal(err)
			}
			f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
			if tc.shared {
				f.SharedWithOtherWriters()
			}
			f.home.metadata = editingMetadataReader{metadataReader: f.home.metadata, path: path, edited: new(bool)}
			err := f.Commit([]byte("managed"), FileMode)
			if err == nil || errors.Is(err, ErrWriteUnverified) != tc.unverified {
				t.Fatalf("Commit error = %v, want unverified=%v", err, tc.unverified)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tc.want {
				t.Fatalf("file = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestSecureUserFile_SharedRestoreSnapshotRefusesInPlaceEdit(t *testing.T) {
	tests := []struct {
		name    string
		shared  bool
		edit    bool
		want    string
		wantErr bool
	}{
		{"baseline restores over in-place edit", false, true, "original", false},
		{"shared keeps in-place edit", true, true, "later edit", true},
		{"shared restores an untouched commit", true, false, "original", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, "config")
			if err := os.WriteFile(path, []byte("original"), 0o600); err != nil {
				t.Fatal(err)
			}
			f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
			if tc.shared {
				f.SharedWithOtherWriters()
			}
			if err := f.Commit([]byte("managed"), FileMode); err != nil {
				t.Fatalf("Commit: %v", err)
			}
			if tc.edit {
				if err := os.WriteFile(path, []byte("later edit"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.RestoreSnapshot(); (err != nil) != tc.wantErr {
				t.Fatalf("RestoreSnapshot error = %v, wantErr %v", err, tc.wantErr)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tc.want {
				t.Fatalf("file = %q, %v, want %q", got, err, tc.want)
			}
		})
	}
}

func TestSecureUserFile_SharedWriteKeepsEditMadeBeforeRename(t *testing.T) {
	tests := []struct {
		name    string
		seed    bool // the leaf exists before the commit
		edit    bool // edit during the commit
		restore bool // edit during the rollback instead
		want    string
	}{
		{"commit replaces an unchanged source", true, false, false, "managed"},
		{"commit keeps an in-place edit", true, true, false, "later edit"},
		{"commit keeps a file created meanwhile", false, true, false, "later edit"},
		{"rollback keeps an in-place edit", true, false, true, "later edit"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			path := filepath.Join(home, "config")
			var source []byte
			if tc.seed {
				source = []byte("original")
				if err := os.WriteFile(path, source, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			h := newSecureTestHome(t, home)
			// randomSuffix names the backup and the temp, so the edit lands after
			// the source was read and before the rename.
			armed := tc.edit
			next := h.randomSuffix
			h.randomSuffix = func() (string, error) {
				if armed {
					armed = false
					if err := os.WriteFile(path, []byte("later edit"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				return next()
			}
			f := openSecureTestFile(t, h, "config")
			f.SharedWithOtherWriters()
			if committed, err := f.CommitIfUnchanged(source, tc.seed, []byte("managed"), FileMode); err != nil || committed == tc.edit {
				t.Fatalf("CommitIfUnchanged = %v, %v, want %v, nil", committed, err, !tc.edit)
			}
			if tc.restore {
				armed = true
				if err := f.RestoreSnapshot(); err == nil {
					t.Fatal("RestoreSnapshot replaced an edit made before its rename")
				}
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tc.want {
				t.Fatalf("file = %q, %v, want %q", got, err, tc.want)
			}
			if temps, _ := filepath.Glob(path + ".dmg-tmp-*"); len(temps) != 0 {
				t.Fatalf("temp files remain: %v", temps)
			}
		})
	}
}

func TestSecureUserFile_PurgeTempsAndHasScratch(t *testing.T) {
	home := t.TempDir()
	f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
	if found, err := f.HasScratch(); err != nil || found {
		t.Fatalf("HasScratch on clean home = %v, %v, want false", found, err)
	}
	write := func(name string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(home, name), []byte("token"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stale := "config.dmg-tmp-0123456789abcdef"
	kept := []string{"config.dmg-tmp-collision", "config.dmg-tmp-ABCDEF0123456789", "other.dmg-tmp-0123456789abcdef", "config.dmg-backup.bak"}
	write(stale)
	for _, name := range kept {
		write(name)
	}
	if err := os.Mkdir(filepath.Join(home, "config.dmg-tmp-fedcba9876543210"), 0o700); err != nil {
		t.Fatal(err)
	}
	if found, err := f.HasScratch(); err != nil || !found {
		t.Fatalf("HasScratch = %v, %v, want true", found, err)
	}
	if err := f.PurgeTemps(); err != nil {
		t.Fatalf("PurgeTemps: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(home, stale)); !os.IsNotExist(err) {
		t.Fatalf("stale temp remains: %v", err)
	}
	for _, name := range append(kept, "config.dmg-tmp-fedcba9876543210") {
		if _, err := os.Lstat(filepath.Join(home, name)); err != nil {
			t.Fatalf("%s removed: %v", name, err)
		}
	}
	if found, err := f.HasScratch(); err != nil || !found {
		t.Fatalf("HasScratch with backup = %v, %v, want true", found, err)
	}
}

func TestSecureUserFile_SharedFilePurgesOnlyGeneratedBackups(t *testing.T) {
	home := t.TempDir()
	f := openSecureTestFile(t, newSecureTestHome(t, home), "config")
	f.SharedWithOtherWriters()
	generated, user := "config.dmg-0123456789abcdef.bak", "config.dmg-mine.bak"
	for _, name := range []string{generated, user} {
		if err := os.WriteFile(filepath.Join(home, name), []byte("token"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.PurgeBackups(); err != nil {
		t.Fatalf("PurgeBackups: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(home, generated)); !os.IsNotExist(err) {
		t.Fatalf("generated backup remains: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(home, user)); err != nil {
		t.Fatalf("user file removed: %v", err)
	}
}
