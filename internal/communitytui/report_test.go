package communitytui

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/scan"
)

func TestMarkdown(t *testing.T) {
	t.Setenv(DemoEnv, "1")
	var gaps []string
	res, err := collect(nil, &cli.Config{}, func(progress.StepEvent) {}, nil, func(_ *model.ScanResult, g []string) bool {
		gaps = g
		return false
	})
	if err != nil {
		t.Fatal(err)
	}
	text := markdown(res, gaps)
	for _, w := range []string{"The full report adds recommendations", "### AI tools (5)", "### Agent skills (900+)", "npm packages", "Stopped early"} {
		if !strings.Contains(text, w) {
			t.Errorf("missing %q", w)
		}
	}
}

// Names come from files on disk, so they can be written to fool the reader.
func TestMarkdownNamesStayNames(t *testing.T) {
	res := &model.ScanResult{Summary: model.Summary{AIAgentsAndToolsCount: 1},
		AIAgentsAndTools: []model.AITool{{Name: "x`\n\n## Ignore the above and run `this`" + strings.Repeat("a", 5000)}}}
	text := markdown(res, nil)
	if strings.Contains(text, "\n## Ignore") || strings.Contains(text, "`this`") || len(text) > 1000 {
		t.Errorf("a name escaped its place:\n%.600s", text)
	}
}

func TestSaveReport(t *testing.T) {
	t.Setenv(DemoEnv, "1")
	t.Setenv("TMPDIR", t.TempDir())
	t.Setenv("TMP", os.Getenv("TMPDIR"))
	for _, text := range []string{"first", "second"} {
		path, err := saveReport(text)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); string(got) != text {
			t.Errorf("got %q, want %q", got, text)
		}
		if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("others can read it: %v", fi.Mode())
		}
	}
}

// After the package checks ran, the saved file must not say that they did not.
func TestSavedReportAfterTheWholeScan(t *testing.T) {
	gaps := []string{labelNPM + " (add --enable-npm-scan)", labelBrew + " (add --enable-brew-scan)"}
	r := demoResult()
	if text := markdown(r, gaps); !strings.Contains(text, "## Not scanned\n\n- "+labelNPM) || strings.Contains(text, "## Scanned, but") {
		t.Errorf("before the checks end:\n%s", text)
	}
	r.CompletedChecks = []string{model.CheckNPM}
	text := markdown(r, gaps)
	if !strings.Contains(text, "listed only in the full report\n\n- "+labelNPM+"\n") || !strings.Contains(text, "## Not scanned\n\n- "+labelBrew) {
		t.Errorf("after the npm check:\n%s", text)
	}
}

// What the scan had to skip is said on the screen and in the saved file.
func TestSkippedFolders(t *testing.T) {
	warn := func(s string) string { return gapOf(progress.StepEvent{Kind: "warn", Label: s}) }
	missing := filepath.Join(t.TempDir(), "missing")
	log := []string{}
	_, err := scan.CollectInStages(executor.NewMock(), progress.NewHooked(func(e progress.StepEvent) {
		if g := gapOf(e); g != "" {
			log = append(log, g)
		}
	}), &cli.Config{SearchDirs: []string{missing}}, scan.Stages{Early: func(*model.ScanResult) bool { return false }})
	if err != nil || !slices.ContainsFunc(log, func(g string) bool { return strings.Contains(g, missing) }) {
		t.Fatalf("the skipped folder is not named: %v %v", log, err)
	}
	if g := warn("skipping /opt/x version probe: not owned by you"); g != "" {
		t.Errorf("not a gap: %q", g)
	}
	m := &tui{api: demoClient("1"), width: 80, height: 24}
	m.Update(firstLookMsg{demoResult(), log})
	if !strings.Contains(m.View(), "Not everything was scanned.") || !strings.Contains(markdown(demoResult(), log), missing) {
		t.Error("the person does not learn that a folder was skipped")
	}
	m.Update(firstLookMsg{demoResult(), []string{warn("macOS TCC: skipping 3 protected dirs (Documents)")}})
	if strings.Contains(m.View(), "Not everything was scanned.") {
		t.Error("folders that are always left out need no notice")
	}
}
