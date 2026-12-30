package scan

import (
	"context"
	"sync"
	"time"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/detector"
	"github.com/step-security/dev-machine-guard/internal/detector/rules"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

// Stages splits a scan in two: what a person sees first, and the slow rest.
type Stages struct {
	// Early gets everything the screens show. When it returns false the scan
	// stops there.
	Early func(*model.ScanResult) bool
	// FileRules returns the rules of the suspicious file check. It is called only
	// after Early returned true. Nil, or no rules, leaves the check out.
	FileRules func(context.Context) rules.RuleSet
}

// fileCheckBudget bounds the suspicious file check: a person waits for it. A
// check that is cut short says so (RuleScan.ScanComplete).
const fileCheckBudget = 45 * time.Second

// startDeepChecks looks for packages and suspicious files, side by side, while
// the caller goes on. A package scan that the flags turned on already ran, and
// one that they turned off stays off. The returned function waits and stores
// what was found; until then result is not touched.
func startDeepChecks(ctx context.Context, exec executor.Executor, cfg *cli.Config, dirs []string, skip *tcc.Skipper,
	fileRules func(context.Context) rules.RuleSet, result *model.ScanResult) (wait func()) {
	quiet := progress.NewNoop() // the checks overlap, so their steps cannot be shown in order
	var wg sync.WaitGroup
	var store []*func() // each check writes only to its own place
	check := func(name string, flag *bool, run func() func()) {
		if flag != nil {
			if *flag {
				done := func() { result.CompletedChecks = append(result.CompletedChecks, name) }
				store = append(store, &done)
			}
			return
		}
		place := new(func())
		store = append(store, place)
		wg.Go(func() {
			save := run()
			*place = func() { save(); result.CompletedChecks = append(result.CompletedChecks, name) }
		})
	}
	check(model.CheckNPM, cfg.EnableNPMScan, func() func() {
		dist := detector.NewNodeDistDetector(exec).WithSkipper(skip).WithLogger(quiet)
		projects := detector.NewNodeProjectDetector(exec).WithSkipper(skip).WithDiskScan(dist).ListProjects(dirs)
		return func() { result.NodeProjects, result.Summary.NodeProjectsCount = orEmpty(projects), len(projects) }
	})
	check(model.CheckPython, cfg.EnablePythonScan, func() func() {
		dist := detector.NewPythonDistDetector(exec).WithSkipper(skip).WithLogger(quiet)
		global := dist.ScanGlobalPackages(ctx)
		projects, _ := detector.NewPythonProjectDetector(exec).WithSkipper(skip).WithLogger(quiet).WithDiskScan(dist).ListProjects(ctx, dirs, nil)
		return func() {
			result.PythonPackages, result.PythonProjects, result.Summary.PythonProjectsCount = orEmpty(global), orEmpty(projects), len(projects)
		}
	})
	check(model.CheckHomebrew, cfg.EnableBrewScan, func() func() {
		brew := detector.NewBrewDetector(exec)
		if brew.DetectBrew(ctx) == nil {
			return func() {}
		}
		formulae, _ := brew.ListFormulaeRich(ctx)
		casks, _ := brew.ListCasksRich(ctx)
		return func() {
			result.BrewFormulae, result.BrewCasks = orEmpty(formulae), orEmpty(casks)
			result.Summary.BrewFormulaeCount, result.Summary.BrewCasksCount = len(formulae), len(casks)
		}
	})
	// Packages installed with -g live outside every project.
	var global []model.ProjectInfo
	if cfg.EnableNPMScan == nil || *cfg.EnableNPMScan {
		wg.Go(func() {
			user := ""
			if u, err := exec.LoggedInUser(); err == nil {
				user = u.Username
			}
			dist := detector.NewNodeDistDetector(exec).WithSkipper(skip).WithLogger(quiet)
			for _, r := range detector.NewNodeScanner(exec, quiet, user).WithSkipper(skip).WithDiskScan(dist).ScanGlobalPackages(ctx) {
				p := model.ProjectInfo{Path: r.ProjectPath, PackageManager: r.PackageManager}
				for _, k := range r.Packages {
					p.Packages = append(p.Packages, model.PackageDetail{Name: k.Name, Version: k.Version})
				}
				global = append(global, p)
			}
		})
	}
	var files *model.RuleScan
	if fileRules != nil {
		wg.Go(func() {
			rs := fileRules(ctx)
			if len(rs.Rules) == 0 {
				return
			}
			caps := rules.DefaultCaps()
			caps.PerRunBudget = fileCheckBudget
			found := rules.NewEngine(exec, skip, caps, quiet).Scan(ctx, rs, dirs)
			files = &found
		})
	}
	return func() {
		wg.Wait()
		for _, save := range store {
			(*save)()
		}
		result.NodeGlobalPackages, result.RuleScan = global, files
	}
}

// orEmpty keeps "nothing found" an empty list in JSON, not null.
func orEmpty[T any](list []T) []T {
	if list == nil {
		return []T{}
	}
	return list
}
