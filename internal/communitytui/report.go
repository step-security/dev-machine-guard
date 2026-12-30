package communitytui

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/detector/rules"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/scan"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

// The saved report: the results as one Markdown file that a person or an AI
// agent can read. There is one file, in the home folder, and each save replaces it.
const (
	labelNPM    = "npm packages and Node.js projects"
	labelBrew   = "Homebrew packages"
	labelPython = "Python packages and projects"
)

// There is no Homebrew for Windows, so the report does not talk about it there.
const hasBrew = runtime.GOOS != "windows"

const reportName = "stepsecurity-report.md"

// collect scans this machine. early gets the results as soon as everything on
// the screens is known, and returns whether to go on with the slow rest, which
// only the full report uses. gaps names what the scan left out, so that a
// reader does not take "not listed" for "not installed".
func collect(exec executor.Executor, cfg *cli.Config, hook func(progress.StepEvent), fileRules func(context.Context) rules.RuleSet, early func(res *model.ScanResult, gaps []string) bool) (*model.ScanResult, error) {
	var gaps []string
	off := func(b *bool) bool { return b == nil || !*b }
	if off(cfg.EnableNPMScan) {
		gaps = append(gaps, labelNPM+" (add --enable-npm-scan)")
	}
	if hasBrew && off(cfg.EnableBrewScan) {
		gaps = append(gaps, labelBrew+" (add --enable-brew-scan)")
	}
	if off(cfg.EnablePythonScan) {
		gaps = append(gaps, labelPython+" (add --enable-python-scan)")
	}
	log := progress.NewHooked(func(e progress.StepEvent) {
		if gap := gapOf(e); gap != "" {
			gaps = append(gaps, gap)
		}
		hook(e)
	})
	first := func(res *model.ScanResult) bool {
		if res.RuntimeScan == nil {
			gaps = append(gaps, labelRuntimes)
		}
		return early(res, gaps)
	}
	if demo := demoMode(); demo != "" {
		return demoCollect(demo, log, first)
	}
	if runtime.GOOS == "windows" && skipsOneDrive(executor.ResolveHome(exec), cfg.SearchDirs) {
		gaps = append(gaps, gapOneDrive)
	}
	res, err := scan.CollectInStages(exec, log, cfg, scan.Stages{Early: first, FileRules: fileRules})
	if err == nil && res.CredentialScan != nil {
		home := executor.ResolveHome(exec) // as the login file check does, also under sudo
		for i := range res.CredentialScan.Findings {
			f := &res.CredentialScan.Findings[i]
			f.FolderClosed = folderClosed(*f, home)
		}
	}
	return res, err
}

// skipsOneDrive reports whether the scan leaves out a OneDrive folder of this
// person, which it does so that it downloads nothing. Desktop and Documents are
// often in there.
func skipsOneDrive(home string, searchDirs []string) bool {
	skip := tcc.ForRun(home, nil, nil, searchDirs...)
	for _, name := range []string{"OneDrive", "OneDriveCommercial", "OneDriveConsumer"} {
		if dir := os.Getenv(name); dir != "" {
			if fi, err := os.Stat(dir); err == nil && fi.IsDir() && skip.SkipCloudPath(dir) { // #nosec G703 -- a folder that this person set, only looked up
				return true
			}
		}
	}
	return false
}

const (
	gapOneDrive = "OneDrive folders, which can hold Desktop and Documents (add --search-dirs and the folder)"
	gapFolder   = "A folder given with --search-dirs: "
	gapPlugins  = labelPlugins + ", because of an error"
)

// gapOf turns a warning into what the scan left out, or "" when the warning is
// about something else, such as a version that could not be read.
func gapOf(e progress.StepEvent) string {
	if e.Kind != "warn" {
		return ""
	}
	switch what, _, _ := strings.Cut(e.Label, " \u2014 "); {
	case strings.HasPrefix(what, "macOS TCC: skipping") && strings.Contains(what, "protected dirs"):
		return "Protected macOS folders, such as Documents and Downloads (add --include-tcc-protected)"
	case strings.HasPrefix(what, "macOS TCC: skipping") && strings.Contains(what, "network volume"):
		return "Network volumes (add --include-network-volumes)"
	case strings.HasPrefix(what, "search directory "):
		dir := strings.TrimPrefix(what, "search directory ")
		if runtime.GOOS == "windows" { // the warning quotes the folder, which doubles each backslash
			dir = strings.ReplaceAll(dir, `\\`, `\`)
		}
		return gapFolder + code(dir)
	case strings.HasPrefix(what, "agent plugins scan failed"):
		return gapPlugins
	}
	return ""
}

// unexpectedGap is a gap that the person did not choose and would not expect.
func unexpectedGap(gap string) bool {
	return gap == gapPlugins || strings.HasPrefix(gap, gapFolder)
}

// runPlain is the scan without the app. It asks nothing and sends nothing.
func runPlain(exec executor.Executor, cfg *cli.Config) error {
	fmt.Fprintln(os.Stderr, "Scanning this machine. This can take a minute.")
	defer clientFromEnv().report(stepStopped) // nobody is here to type a code
	var gaps []string
	res, err := collect(exec, cfg, func(progress.StepEvent) {}, nil, func(_ *model.ScanResult, g []string) bool {
		gaps = g
		return false // nothing after this is in the saved report
	})
	if err != nil {
		return err
	}
	text := markdown(res, gaps)
	path, err := saveReport(text)
	if err != nil {
		fmt.Print(text) // nowhere to keep it, so give all of it now
		return nil
	}
	intro, _, _ := strings.Cut(text, inventoryTitle)
	fmt.Print(intro + inventoryTitle + "\n")
	for _, c := range summarize(res).Categories {
		fmt.Printf("- %s: %s\n", c.Label, c.count())
	}
	fmt.Println("\nThe full list is in " + path)
	return nil
}

func reportPath() (string, error) {
	if demoMode() != "" {
		return filepath.Join(os.TempDir(), "dmg-demo", reportName), nil
	}
	home, err := userHome()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, reportName), nil
}

// saveReport replaces the saved report. Only this user can read it, because it
// says where logins are kept.
func saveReport(text string) (string, error) {
	path, err := reportPath()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), reportName+".*") // 0600
	if err != nil {
		return "", err
	}
	if err = giveToPerson(tmp); err == nil {
		_, err = tmp.WriteString(text)
	}
	err = errors.Join(err, tmp.Close())
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return path, nil
}

const inventoryTitle = "## On this machine\n"

func markdown(res *model.ScanResult, gaps []string) string {
	s := summarize(res)
	var b strings.Builder
	at := time.Now()
	if res.ScanTimestamp > 0 {
		at = time.Unix(res.ScanTimestamp, 0)
	}
	fmt.Fprintf(&b, "# StepSecurity scan of %s\n\n%s\n\n", code(s.Host), at.Format("2 January 2006, 15:04"))

	b.WriteString("This file lists what is on this machine. The full report adds recommendations, a check for known attacks (IoCs) " +
		"and a security score. To open it, a person runs this scan in a terminal and signs in.\n\n")

	b.WriteString(inventoryTitle)
	for _, c := range s.Categories {
		fmt.Fprintf(&b, "\n### %s (%s)\n\n", c.Label, c.count())
		for _, r := range c.Rows {
			b.WriteString("- " + code(r.Name))
			for _, n := range append(r.Notes, r.Path) {
				if n != "" {
					b.WriteString(", " + code(n))
				}
			}
			b.WriteString("\n")
		}
	}

	list := func(title string, items []string) {
		if len(items) > 0 {
			b.WriteString("\n## " + title + "\n\n- " + strings.Join(items, "\n- ") + "\n")
		}
	}
	// The package checks end after the first results. This file does not list
	// what they found, so it says that they ran.
	var ran []string
	for check, label := range map[string]string{model.CheckNPM: labelNPM, model.CheckHomebrew: labelBrew, model.CheckPython: labelPython} {
		if slices.Contains(res.CompletedChecks, check) && (hasBrew || label != labelBrew) {
			ran = append(ran, label)
			gaps = slices.DeleteFunc(slices.Clone(gaps), func(g string) bool { return strings.HasPrefix(g, label) })
		}
	}
	slices.Sort(ran)
	list("Scanned, but listed only in the full report", ran)
	list("Not scanned", gaps)
	var early []string
	for _, c := range s.Categories {
		if c.Min {
			early = append(early, c.Label)
		}
	}
	list("Stopped early, there can be more", early)
	return b.String()
}

// code shows text found on this machine as inline code of a sensible length. A
// file or skill can have any name, and none may turn into Markdown, or into
// something an AI agent reads as part of our own text.
func code(s string) string {
	return "`" + ansi.Truncate(strings.ReplaceAll(plain(s), "`", "'"), 200, "…") + "`"
}
