//go:build darwin

package tcc

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// statInfo is a listing stat result carrying the given BSD file flags.
type statInfo struct{ flags uint32 }

func (statInfo) Name() string       { return "a.ts" }
func (statInfo) Size() int64        { return 0 }
func (statInfo) Mode() os.FileMode  { return 0o644 }
func (statInfo) ModTime() time.Time { return time.Time{} }
func (statInfo) IsDir() bool        { return false }
func (i statInfo) Sys() any         { return &syscall.Stat_t{Flags: i.flags} }

func TestPlaceholder_Dataless(t *testing.T) {
	if !Placeholder(statInfo{flags: unix.SF_DATALESS}, "/Users/alice/a.ts") {
		t.Error("Placeholder(dataless) = false, want true")
	}
	if Placeholder(statInfo{flags: unix.UF_HIDDEN}, "/Users/alice/a.ts") {
		t.Error("Placeholder(hidden) = true, want false")
	}
}

func TestSkipper_ShouldSkip(t *testing.T) {
	home := "/Users/alice"
	s := New(home)

	tests := []struct {
		name     string
		path     string
		walkRoot string
		want     bool
	}{
		{"documents skipped", "/Users/alice/Documents", "/Users/alice", true},
		{"documents trailing slash", "/Users/alice/Documents/", "/Users/alice", true},
		{"downloads skipped", "/Users/alice/Downloads", "/Users/alice", true},
		{"desktop skipped", "/Users/alice/Desktop", "/Users/alice", true},
		{"library root skipped", "/Users/alice/Library", "/Users/alice", true},
		{"trash skipped", "/Users/alice/.Trash", "/Users/alice", true},
		{"random code dir not skipped", "/Users/alice/code", "/Users/alice", false},
		{"vscode dotdir not skipped", "/Users/alice/.vscode", "/Users/alice", false},
		{"walk root opt-in", "/Users/alice/Documents", "/Users/alice/Documents", false},
		{"walk root opt-in trailing slash", "/Users/alice/Documents", "/Users/alice/Documents/", false},
		{"timemachine prefix matched", "/Volumes/.timemachine.donottouch/2026-05-25", "/Volumes/MyDrive", true},
		{"timemachine exact prefix", "/Volumes/.timemachine", "/Volumes/MyDrive", true},
		{"timemachine subdir slash", "/Volumes/.timemachine/snap", "/Volumes/MyDrive", true},
		{"timemachine_backup not matched", "/Volumes/.timemachine_backup", "/Volumes/MyDrive", false},
		{"timemachineuser not matched", "/Volumes/.timemachineuser/foo", "/Volumes/MyDrive", false},
		{"other volume not matched", "/Volumes/MyDrive/code", "/Volumes/MyDrive", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := s.ShouldSkip(tc.path, tc.walkRoot)
			if got != tc.want {
				t.Errorf("ShouldSkip(%q, %q) = %v, want %v", tc.path, tc.walkRoot, got, tc.want)
			}
		})
	}
}

func TestSkipper_WithinProtected(t *testing.T) {
	home := "/Users/alice"
	s := New(home)

	tests := []struct {
		name string
		path string
		want bool
	}{
		{"protected dir itself", "/Users/alice/Documents", true},
		{"nested under protected dir", "/Users/alice/Documents/proj", true},
		{"deeply nested under protected dir", "/Users/alice/Documents/proj/.claude/skills", true},
		{"nested with trailing slash", "/Users/alice/Downloads/x/", true},
		{"library subtree", "/Users/alice/Library/Application Support/foo", true},
		{"timemachine prefix", "/Volumes/.timemachine.donottouch/snap", true},
		{"sibling of protected dir not matched", "/Users/alice/Documents-old", false},
		{"dotted sibling of protected dir not matched", "/Users/alice/Documents.backup", false},
		{"dotted sibling of library not matched", "/Users/alice/Library.old", false},
		{"dotted sibling of trash not matched", "/Users/alice/.Trash.tmp", false},
		{"safe dotdir not matched", "/Users/alice/.claude/skills", false},
		{"home itself not matched", "/Users/alice", false},
		{"unrelated path not matched", "/Users/alice/code/app", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := s.WithinProtected(tc.path); got != tc.want {
				t.Errorf("WithinProtected(%q) = %v, want %v", tc.path, got, tc.want)
			}
		})
	}
}

func TestSkipper_WithinProtectedNilAndEmptyHome(t *testing.T) {
	var nilS *Skipper
	if nilS.WithinProtected("/Users/alice/Documents/proj") {
		t.Error("nil Skipper WithinProtected should return false")
	}
	emptyHome := New("")
	if emptyHome.WithinProtected("/Users/alice/Documents/proj") {
		t.Error("empty-home Skipper should not match home-anchored paths")
	}
	if !emptyHome.WithinProtected("/Volumes/.timemachine.donottouch/snap") {
		t.Error("empty-home Skipper should still match absolute-prefix entries")
	}
}

func TestSkipper_NilSafe(t *testing.T) {
	var s *Skipper
	if s.ShouldSkip("/Users/alice/Documents", "/Users/alice") {
		t.Error("nil Skipper ShouldSkip should return false")
	}
	if s.Candidates() != nil {
		t.Error("nil Skipper Candidates should return nil")
	}
}

func TestSkipper_EmptyHome(t *testing.T) {
	s := New("")
	if s.ShouldSkip("/Users/alice/Documents", "/Users/alice") {
		t.Error("Skipper with empty home should not match home-anchored paths")
	}
	if !s.ShouldSkip("/Volumes/.timemachine.donottouch/snap", "/Volumes/MyDrive") {
		t.Error("Skipper with empty home should still match absolute-prefix entries")
	}
	if s.Candidates() != nil {
		t.Error("Skipper with empty home should have nil Candidates")
	}
}

func TestEnabled(t *testing.T) {
	trueVal := true
	falseVal := false

	tests := []struct {
		name     string
		override *bool
		want     bool
	}{
		{"nil override → skipper on (default skip)", nil, true},
		{"explicit include (true) → skipper off", &trueVal, false},
		{"explicit exclude (false) → skipper on", &falseVal, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Enabled(tc.override); got != tc.want {
				t.Errorf("Enabled(%v) = %v, want %v", tc.override, got, tc.want)
			}
		})
	}
}

// TestSkipper_RegressionAVFoundationMediaLibraryPrompt locks in the fix
// for the macOS 26.x (Tahoe) "Apple Music, your music and video activity,
// and your media library" prompt that fired when the project walker
// descended into ~/Library/Application Support/com.apple.avfoundation/
// looking for Python venvs / Node projects / .npmrc files. Without ~/Library
// being skipped wholesale, the walker reaches that subtree and macOS pops
// the kTCCServiceMediaLibrary prompt at the end user.
func TestSkipper_RegressionAVFoundationMediaLibraryPrompt(t *testing.T) {
	s := New("/Users/alice")
	if !s.ShouldSkip("/Users/alice/Library", "/Users/alice") {
		t.Fatal("~/Library must be skipped to prevent walker from descending into Apple-managed TCC subtrees (e.g. Library/Application Support/com.apple.avfoundation/ → kTCCServiceMediaLibrary)")
	}
}

// TestNetworkVolumeMounts exercises the real getfsstat enumeration. The
// mount set depends on the machine, so the assertions are the invariants
// every caller relies on: absolute, sorted, and never "/" — skipping the
// root volume would silently gut the whole scan.
func TestNetworkVolumeMounts(t *testing.T) {
	mounts := networkVolumeMounts()
	for i, m := range mounts {
		if m == "/" {
			t.Error("root volume must never be reported as a network volume")
		}
		if !filepath.IsAbs(m) {
			t.Errorf("mount %q is not absolute", m)
		}
		if m != filepath.Clean(m) {
			t.Errorf("mount %q is not cleaned", m)
		}
		if i > 0 && mounts[i-1] > m {
			t.Errorf("mounts not sorted: %q > %q", mounts[i-1], m)
		}
	}
}

func TestSkipper_CandidatesSorted(t *testing.T) {
	s := New("/Users/alice")
	cands := s.Candidates()
	if len(cands) == 0 {
		t.Fatal("expected non-empty candidates on darwin")
	}
	for i := 1; i < len(cands); i++ {
		if cands[i-1] > cands[i] {
			t.Errorf("candidates not sorted: %q > %q at index %d", cands[i-1], cands[i], i)
		}
	}
}
