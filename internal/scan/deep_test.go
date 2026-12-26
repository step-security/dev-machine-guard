package scan

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/detector/rules"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func deep(t *testing.T, dir string, cfg *cli.Config, fileRules func(context.Context) rules.RuleSet) *model.ScanResult {
	t.Helper()
	off := false
	cfg.EnablePythonScan, cfg.EnableBrewScan = &off, &off // these read the real machine
	res := &model.ScanResult{}
	startDeepChecks(context.Background(), executor.NewReal(), cfg, []string{dir}, nil, fileRules, res)()
	return res
}

func TestDeepChecks(t *testing.T) {
	dir := t.TempDir()
	write(t, dir+"/app/package.json", `{"dependencies":{"left":"1.0.0"}}`)
	write(t, dir+"/app/node_modules/left/package.json", `{"name":"left","version":"1.0.0"}`)
	write(t, dir+"/app/node_modules/left/setup.js", "marker")
	rs := func(context.Context) rules.RuleSet {
		s := rules.RuleSet{Rules: []rules.Rule{{ID: "r", FileGlobs: []string{"**/setup.js"}, Groups: []rules.ConditionGroup{{ID: "g",
			Conditions: []rules.Condition{{ID: "c", Kind: "regex", Pattern: "marker", Mandatory: true}}}}}}}
		if err := s.Prepare(); err != nil {
			t.Error(err)
		}
		return s
	}
	res := deep(t, dir, &cli.Config{}, rs)
	if !slices.Contains(res.CompletedChecks, model.CheckNPM) || len(res.NodeProjects) != 1 || len(res.NodeProjects[0].Packages) != 1 {
		t.Errorf("npm check: %v %+v", res.CompletedChecks, res.NodeProjects)
	}
	if res.RuleScan == nil || !res.RuleScan.ScanComplete || len(res.RuleScan.Results) != 1 {
		t.Errorf("file check: %+v", res.RuleScan)
	}
}

// A check that did not run must not look like one that found nothing.
func TestDeepChecksLeftOut(t *testing.T) {
	off := false
	res := deep(t, t.TempDir(), &cli.Config{EnableNPMScan: &off}, func(context.Context) rules.RuleSet { return rules.RuleSet{} })
	if len(res.CompletedChecks) != 0 || res.RuleScan != nil || res.NodeGlobalPackages != nil {
		t.Errorf("checks were reported as done: %v %+v", res.CompletedChecks, res.RuleScan)
	}
}

// Checks start while later ones still add their place, so nothing may be shared.
// The race detector sees it when something is.
func TestDeepChecksDoNotShareTheirPlaces(t *testing.T) {
	on := true
	for range 20 {
		res := &model.ScanResult{}
		startDeepChecks(context.Background(), executor.NewReal(), &cli.Config{EnablePythonScan: &on, EnableBrewScan: &on}, []string{t.TempDir()}, nil, nil, res)()
		if len(res.CompletedChecks) != 3 {
			t.Fatalf("completed: %v", res.CompletedChecks)
		}
		if res.NodeProjects == nil {
			t.Fatal("no projects must be an empty list, not null in JSON")
		}
	}
}
