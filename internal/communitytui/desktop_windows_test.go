package communitytui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"golang.org/x/sys/windows"

	"github.com/step-security/dev-machine-guard/internal/model"
)

func TestConsoleSigns(t *testing.T) {
	all := "✓▸╭╮╰╯" + strings.Join(frames, "")
	got := consoleSigns.Replace(all + "é日")
	if strings.ContainsAny(got, all) || !strings.HasSuffix(got, "é日") {
		t.Errorf("got %q", got)
	}
	if ansi.StringWidth(got) != ansi.StringWidth(all+"é日") {
		t.Error("a sign changed its width")
	}
}

func TestClipInput(t *testing.T) {
	if got := string(clipInput("aé")); got != "a\x00\xe9\x00" {
		t.Errorf("got %q", got)
	}
}

func TestSavedReportIsPrivate(t *testing.T) {
	t.Setenv("USERPROFILE", filepath.Join(t.TempDir(), "with space é"))
	path, err := saveReport("x")
	if err != nil {
		t.Fatal(err)
	}
	if path, err = saveReport("second"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "second" {
		t.Errorf("content: %q", b)
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if s := sd.String(); !strings.HasPrefix(s, "D:P") || strings.Count(s, "(") != 3 {
		t.Errorf("access list: %s", s)
	}
}

// A closed folder does not protect the files in it on Windows, because every
// account may pass through folders. Only the list of the file itself counts.
func TestFolderClosedSaysNothing(t *testing.T) {
	home := t.TempDir()
	if folderClosed(model.CredentialFinding{Location: `$HOME\.aws\credentials`}, home) {
		t.Error("the folder check gave an answer")
	}
}
