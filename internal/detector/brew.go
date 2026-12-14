package detector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
)

var brewExecutableCandidates = []string{
	"/opt/homebrew/bin/brew",
	"/usr/local/bin/brew",
	"/home/linuxbrew/.linuxbrew/bin/brew",
}

type brewExecutable struct {
	path    string
	command string
}

var brewVersionTagPattern = regexp.MustCompile(`^\d+\.\d+\.\d+(?:[-_A-Za-z0-9.]*)?$`)

// BrewDetector detects Homebrew installation and packages.
type BrewDetector struct {
	exec executor.Executor
}

func NewBrewDetector(exec executor.Executor) *BrewDetector {
	return &BrewDetector{exec: exec}
}

// DetectBrew checks if Homebrew is installed and returns its version info.
// Returns nil if Homebrew is not found.
func (d *BrewDetector) DetectBrew(ctx context.Context) *model.PkgManager {
	brew, err := resolveBrewExecutable(d.exec)
	if err != nil {
		return nil
	}

	return &model.PkgManager{
		Name:    "homebrew",
		Version: readBrewVersion(d.exec, brew.path),
		Path:    brew.path,
	}
}

// ListFormulae returns installed Homebrew formulae with versions.
func (d *BrewDetector) ListFormulae(ctx context.Context) ([]model.BrewPackage, error) {
	return d.listVersions(ctx, "--formula")
}

// ListCasks returns installed Homebrew casks with versions.
func (d *BrewDetector) ListCasks(ctx context.Context) ([]model.BrewPackage, error) {
	return d.listVersions(ctx, "--cask")
}

// listVersions runs `brew list <kind> --versions`. A failed run is an error, so
// callers can tell it apart from a Homebrew with nothing of that kind installed.
func (d *BrewDetector) listVersions(ctx context.Context, kind string) ([]model.BrewPackage, error) {
	stdout, err := d.brewList(ctx, kind)
	if err != nil {
		return nil, err
	}
	return parseBrewList(stdout), nil
}

// brewList returns the output of `brew list <kind> --versions`.
func (d *BrewDetector) brewList(ctx context.Context, kind string) (string, error) {
	brew, err := resolveBrewExecutable(d.exec)
	if err != nil {
		return "", err
	}
	stdout, _, exitCode, err := d.exec.RunWithTimeout(ctx, 30*time.Second, brew.command, "list", kind, "--versions")
	if err != nil {
		return "", err
	}
	if exitCode != 0 {
		return "", fmt.Errorf("brew list %s exited with code %d", kind, exitCode)
	}
	return stdout, nil
}

// addBrewListVersions adds every version on each `brew list --versions` line.
// The versions on a line come in no reliable order.
func addBrewListVersions(kegs map[string][]string, stdout string) {
	for line := range strings.SplitSeq(stdout, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		versions := kegs[fields[0]]
		for _, v := range fields[1:] {
			if !slices.Contains(versions, v) {
				versions = append(versions, v)
			}
		}
		kegs[fields[0]] = versions
	}
}

// parseBrewList parses "name version" lines from `brew list --versions` output.
func parseBrewList(stdout string) []model.BrewPackage {
	stdout = strings.TrimSpace(stdout)
	if stdout == "" {
		return nil
	}
	var packages []model.BrewPackage
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Format: "name version [version2 ...]"
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			packages = append(packages, model.BrewPackage{
				Name:    parts[0],
				Version: parts[1],
			})
		} else if len(parts) == 1 {
			packages = append(packages, model.BrewPackage{
				Name:    parts[0],
				Version: "unknown",
			})
		}
	}
	return packages
}

// ListFormulaeRich returns every installed formula once, at one installed
// version, with metadata.
//
// brew info --json=v2 supplies recipe metadata, but it silently drops kegs whose
// recipe no longer loads (an untrusted or removed tap). The installed kegs come
// from the Cellar, and `brew list` is the fallback when the Cellar cannot settle
// the list. When neither settles it, the usable rows come back with an error.
func (d *BrewDetector) ListFormulaeRich(ctx context.Context) ([]model.BrewPackage, error) {
	brew, err := resolveBrewExecutable(d.exec)
	if err != nil {
		return nil, err
	}

	stdout, _, exitCode, err := d.exec.RunWithTimeout(ctx, 60*time.Second,
		brew.command, "info", "--json=v2", "--installed", "--formula")
	var info brewInfoV2
	infoOK := err == nil && exitCode == 0 && json.Unmarshal([]byte(stdout), &info) == nil
	recipes := map[string]brewFormula{}
	reported := map[string][]string{} // installed versions, oldest first as Homebrew lists them
	if infoOK {
		for _, f := range info.Formulae {
			for _, keg := range f.Installed {
				reported[f.Name] = append(reported[f.Name], keg.Version)
			}
			if reported[f.Name] != nil {
				recipes[f.Name] = f
			}
		}
	}
	// Only an empty formulae array shows nothing is installed; {} or null does not.
	noneReported := infoOK && info.Formulae != nil && len(info.Formulae) == 0

	cellar := launcherCellar(brew.path)
	disk, settled, err := d.readCellar(cellar, reported)
	if disk == nil {
		// A wrapper may run another installation; ask the launcher for its Cellar.
		if c := d.commandCellar(ctx, brew.command); c != "" && c != cellar {
			cellar = c
			disk, settled, err = d.readCellar(cellar, reported)
		}
	}
	complete := settled || (errors.Is(err, fs.ErrNotExist) && noneReported)

	kegs := maps.Clone(reported)
	maps.Copy(kegs, disk)
	var listErr error
	if !complete {
		var out string
		if out, listErr = d.brewList(ctx, "--formula"); listErr == nil {
			addBrewListVersions(kegs, out)
		}
	}

	var pkgs []model.BrewPackage
	for _, name := range slices.Sorted(maps.Keys(kegs)) {
		pkgs = append(pkgs, d.formulaPackage(cellar, name, recipes[name], kegs[name], disk[name]))
	}
	if listErr != nil {
		return pkgs, fmt.Errorf("formula listing incomplete: %w", listErr)
	}
	return pkgs, nil
}

// launcherCellar returns <prefix>/Cellar for a launcher at <prefix>/bin/brew.
// Homebrew derives its prefix the same way, before resolving symlinks: the
// Linuxbrew launcher links into the repository, not the prefix. Any other
// location returns "".
func launcherCellar(brewPath string) string {
	bin := filepath.Dir(brewPath)
	if filepath.Base(bin) != "bin" {
		return ""
	}
	return filepath.Join(filepath.Dir(bin), "Cellar")
}

// commandCellar returns the Cellar that `brew --cellar` reports, or "" unless
// it is a single clean absolute path to a Cellar directory.
func (d *BrewDetector) commandCellar(ctx context.Context, command string) string {
	stdout, _, exitCode, err := d.exec.RunWithTimeout(ctx, 10*time.Second, command, "--cellar")
	cellar := strings.TrimSpace(stdout)
	if err != nil || exitCode != 0 || strings.ContainsAny(cellar, "\r\n") ||
		!filepath.IsAbs(cellar) || filepath.Clean(cellar) != cellar || filepath.Base(cellar) != "Cellar" {
		return ""
	}
	return cellar
}

// readCellar lists the installed kegs of every rack in cellar. It returns nil
// when cellar is unknown or cannot be listed, and when a readable rack lacks a
// keg that brew info reported: that Cellar belongs to another installation.
// settled reports that every rack was read.
func (d *BrewDetector) readCellar(cellar string, reported map[string][]string) (map[string][]string, bool, error) {
	if cellar == "" {
		return nil, false, nil
	}
	racks, err := d.exec.ReadDir(cellar)
	if err != nil {
		return nil, false, err
	}
	disk, unread := map[string][]string{}, map[string]bool{}
	for _, rack := range racks {
		name := rack.Name()
		if !rack.IsDir() || strings.HasPrefix(name, ".") {
			continue
		}
		kegs, err := d.exec.ReadDir(filepath.Join(cellar, name))
		if err != nil {
			unread[name] = true
			continue
		}
		for _, keg := range kegs {
			if keg.IsDir() && !strings.HasPrefix(keg.Name(), ".") {
				disk[name] = append(disk[name], keg.Name())
			}
		}
	}
	for name, versions := range reported {
		for _, v := range versions {
			if !unread[name] && !slices.Contains(disk[name], v) {
				return nil, false, nil
			}
		}
	}
	return disk, len(unread) == 0, nil
}

// formulaVersion picks one installed version: the linked keg, then the opt
// link, then Homebrew's newest listed keg, then a choice that does not depend
// on listing order. Links are read only for a rack the Cellar listed (onDisk).
// brew info names the linked keg after the link's target without checking its
// rack, so a link that can be read replaces that name; the name counts only
// when the link cannot be read.
func (d *BrewDetector) formulaVersion(cellar, name string, f brewFormula, kegs, onDisk []string) string {
	if len(kegs) == 0 {
		return "unknown"
	}
	linked, opt := f.LinkedKeg, ""
	if len(onDisk) > 0 {
		prefix, rack := filepath.Dir(cellar), filepath.Join(cellar, name)
		if v, ok := d.rackLink(filepath.Join(prefix, "var", "homebrew", "linked", name), rack); ok {
			linked = v
		}
		opt, _ = d.rackLink(filepath.Join(prefix, "opt", name), rack)
	}
	candidates := []string{linked, opt}
	for _, keg := range slices.Backward(f.Installed) {
		candidates = append(candidates, keg.Version)
	}
	for _, v := range candidates {
		if v != "" && slices.Contains(kegs, v) {
			return v
		}
	}
	return slices.Max(kegs)
}

// rackLink reads a Homebrew link. ok reports that the link could be read; the
// version is "" unless the link points directly into rack. The caller still
// requires an installed keg, so a dangling, stale or other-rack target never
// counts.
func (d *BrewDetector) rackLink(link, rack string) (version string, ok bool) {
	target, ok := linkTarget(d.exec, link)
	if !ok {
		return "", false
	}
	if filepath.Dir(filepath.Clean(target)) != rack {
		return "", true
	}
	return filepath.Base(target), true
}

// formulaPackage reports one keg of a formula, with install fields from that
// keg only. Disk paths are built only from racks and kegs the Cellar listed
// (onDisk), never from command output.
func (d *BrewDetector) formulaPackage(cellar, name string, f brewFormula, kegs, onDisk []string) model.BrewPackage {
	p := model.BrewPackage{
		Name:        name,
		Version:     d.formulaVersion(cellar, name, f, kegs, onDisk),
		Tap:         f.Tap,
		Description: f.Desc,
		License:     f.License,
		Homepage:    f.Homepage,
		Deprecated:  f.Deprecated,
	}
	var r brewReceipt
	for _, keg := range f.Installed {
		if keg.Version == p.Version {
			r = keg
		}
	}
	if slices.Contains(onDisk, p.Version) {
		p.InstallPath = filepath.Join(cellar, name, p.Version)
		if r.InstalledOnRequest == nil && r.InstalledAsDependency == nil {
			if receipt, ok := d.kegReceipt(p.InstallPath); ok {
				if r.Version == "" { // brew info did not list this keg
					r = receipt
				}
				r.InstalledOnRequest, r.InstalledAsDependency = receipt.InstalledOnRequest, receipt.InstalledAsDependency
				p.Tap = cmp.Or(p.Tap, receipt.Source.Tap)
			}
		}
	}
	p.InstallTimeUnix, p.PouredFromBottle = r.Time, r.PouredFromBottle
	switch {
	case r.InstalledOnRequest != nil:
		p.InstalledOnRequest = r.InstalledOnRequest
	case r.InstalledAsDependency != nil: // older receipts carry only this bit
		p.InstalledOnRequest = new(!*r.InstalledAsDependency)
	}
	p.InstalledAsDependency = p.InstalledOnRequest != nil && !*p.InstalledOnRequest
	return p
}

// kegReceipt reads a keg's own INSTALL_RECEIPT.json. A linked receipt could
// describe another keg, so it is skipped. A missing or invalid receipt leaves
// the keg without these fields.
func (d *BrewDetector) kegReceipt(keg string) (brewReceipt, bool) {
	path := filepath.Join(keg, "INSTALL_RECEIPT.json")
	var r brewReceipt
	if _, err := d.exec.Readlink(path); err == nil {
		return r, false
	}
	data, err := d.exec.ReadFile(path)
	ok := err == nil && json.Unmarshal(data, &r) == nil
	return r, ok
}

// ListCasksRich returns installed casks with metadata: brew info --json=v2,
// with `brew list` and the Caskroom receipts as the fallback.
func (d *BrewDetector) ListCasksRich(ctx context.Context) ([]model.BrewPackage, error) {
	brew, err := resolveBrewExecutable(d.exec)
	if err != nil {
		return nil, err
	}

	stdout, _, exitCode, err := d.exec.RunWithTimeout(ctx, 60*time.Second,
		brew.command, "info", "--json=v2", "--installed", "--cask")
	infoListed := false
	if err == nil && exitCode == 0 {
		pkgs, parseErr := parseBrewInfoJSON(stdout)
		if parseErr == nil && len(pkgs) > 0 {
			d.populateBrewInstallPaths(pkgs)
			return pkgs, nil
		}
		infoListed = parseErr == nil
	}

	pkgs, err := d.ListCasks(ctx)
	if err != nil && infoListed {
		// brew info already reported none installed; `brew list` fails when
		// the Cellar or Caskroom directory does not exist.
		return nil, nil
	}
	if err != nil || len(pkgs) == 0 {
		return nil, err
	}
	d.enrichFromReceipts(pkgs)
	d.populateBrewInstallPaths(pkgs)
	return pkgs, nil
}

// populateBrewInstallPaths fills in cask InstallPath as <prefix>/Caskroom/<token>.
func (d *BrewDetector) populateBrewInstallPaths(pkgs []model.BrewPackage) {
	prefix := d.brewPrefix()
	if prefix == "" {
		return
	}
	for i := range pkgs {
		if pkgs[i].InstallPath != "" {
			continue
		}
		pkgs[i].InstallPath = prefix + "/Caskroom/" + pkgs[i].Name
	}
}

// enrichFromReceipts reads each cask's INSTALL_RECEIPT.json and populates
// tap, install time, and dependency status. No subprocess needed.
func (d *BrewDetector) enrichFromReceipts(pkgs []model.BrewPackage) {
	prefix := d.brewPrefix()
	if prefix == "" {
		return
	}

	for i := range pkgs {
		// /opt/homebrew/Caskroom/{name}/.metadata/INSTALL_RECEIPT.json
		data, err := d.exec.ReadFile(prefix + "/Caskroom/" + pkgs[i].Name + "/.metadata/INSTALL_RECEIPT.json")
		if err != nil {
			continue
		}

		var receipt brewReceipt
		if json.Unmarshal(data, &receipt) != nil {
			continue
		}

		pkgs[i].Tap = receipt.Source.Tap
		pkgs[i].InstallTimeUnix = receipt.Time
		pkgs[i].InstalledAsDependency = receipt.InstalledAsDependency != nil && *receipt.InstalledAsDependency
		pkgs[i].PouredFromBottle = receipt.PouredFromBottle
	}
}

// brewPrefix returns the Homebrew prefix path.
func (d *BrewDetector) brewPrefix() string {
	// Standard locations
	for _, p := range []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"} {
		if d.exec.DirExists(p+"/Cellar") || d.exec.DirExists(p+"/Caskroom") {
			return p
		}
	}
	return ""
}

func resolveBrewExecutable(exec executor.Executor) (brewExecutable, error) {
	if path, err := exec.LookPath("brew"); err == nil {
		return brewExecutable{path: path, command: path}, nil
	}
	for _, path := range brewExecutableCandidates {
		if exec.FileExists(path) {
			return brewExecutable{path: path, command: path}, nil
		}
	}
	return brewExecutable{}, fmt.Errorf("brew not found in PATH or standard locations")
}

func readBrewVersion(exec executor.Executor, brewPath string) string {
	for _, repo := range brewRepositoryCandidates(exec, brewPath) {
		if version := readBrewVersionFromRepository(exec, repo); version != "" {
			return version
		}
	}
	return "unknown"
}

func brewRepositoryCandidates(exec executor.Executor, brewPath string) []string {
	var candidates []string
	add := func(path string) {
		path = filepath.Clean(path)
		if path == "." || path == "/" {
			return
		}
		for _, existing := range candidates {
			if existing == path {
				return
			}
		}
		candidates = append(candidates, path)
	}
	addFromBrewPath := func(path string) {
		if path == "" {
			return
		}
		binParent := filepath.Clean(filepath.Join(filepath.Dir(path), ".."))
		add(binParent)
		add(filepath.Join(binParent, "Homebrew"))
	}

	addFromBrewPath(brewPath)
	if resolved, err := exec.EvalSymlinks(brewPath); err == nil {
		addFromBrewPath(resolved)
	}
	for _, prefix := range []string{"/opt/homebrew", "/usr/local", "/home/linuxbrew/.linuxbrew"} {
		add(prefix)
		add(filepath.Join(prefix, "Homebrew"))
	}
	return candidates
}

func readBrewVersionFromRepository(exec executor.Executor, repo string) string {
	gitDir := filepath.Join(repo, ".git")
	if data, err := exec.ReadFile(gitDir); err == nil {
		if parsed, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:"); ok {
			gitDir = strings.TrimSpace(parsed)
			if !filepath.IsAbs(gitDir) {
				gitDir = filepath.Clean(filepath.Join(repo, gitDir))
			}
		}
	}

	revision := readGitRevision(exec, gitDir)
	if revision == "" {
		return ""
	}

	if data, err := exec.ReadFile(filepath.Join(gitDir, "describe-cache", revision)); err == nil {
		version := strings.TrimSpace(string(data))
		if version != "" && !strings.Contains(version, "-dirty") {
			// describe-cache may be a bare tag ("4.3.5") or a commits-past-tag
			// describe ("4.3.5-17-g<sha>"); keep the base tag so non-semver
			// noise never leaks into PkgManager.Version.
			if base, _, ok := strings.Cut(version, "-"); ok {
				version = base
			}
			if brewVersionTagPattern.MatchString(version) {
				return version
			}
		}
	}

	return readExactTagForRevision(exec, gitDir, revision)
}

func readGitRevision(exec executor.Executor, gitDir string) string {
	data, err := exec.ReadFile(filepath.Join(gitDir, "HEAD"))
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(data))
	if head == "" {
		return ""
	}
	ref, ok := strings.CutPrefix(head, "ref: ")
	if !ok {
		return head
	}
	ref = strings.TrimSpace(ref)
	if data, err := exec.ReadFile(filepath.Join(gitDir, filepath.FromSlash(ref))); err == nil {
		return strings.TrimSpace(string(data))
	}
	return readPackedRef(exec, gitDir, ref)
}

func readExactTagForRevision(exec executor.Executor, gitDir, revision string) string {
	data, err := exec.ReadFile(filepath.Join(gitDir, "packed-refs"))
	if err != nil {
		return ""
	}

	var annotatedTag string
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if peeled, ok := strings.CutPrefix(line, "^"); ok {
			if peeled == revision && brewVersionTagPattern.MatchString(annotatedTag) {
				return annotatedTag
			}
			annotatedTag = ""
			continue
		}

		fields := strings.Fields(line)
		if len(fields) != 2 {
			annotatedTag = ""
			continue
		}
		tag, ok := strings.CutPrefix(fields[1], "refs/tags/")
		if !ok {
			annotatedTag = ""
			continue
		}
		if fields[0] == revision && brewVersionTagPattern.MatchString(tag) {
			return tag
		}
		annotatedTag = tag
	}
	return ""
}

func readPackedRef(exec executor.Executor, gitDir, ref string) string {
	data, err := exec.ReadFile(filepath.Join(gitDir, "packed-refs"))
	if err != nil {
		return ""
	}
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == ref {
			return fields[0]
		}
	}
	return ""
}

// brewReceipt holds what Homebrew records for one installed keg, in its
// INSTALL_RECEIPT.json and in each brew info installed[] entry.
type brewReceipt struct {
	Version               string `json:"version"` // brew info entries only
	Time                  int64  `json:"time"`
	InstalledOnRequest    *bool  `json:"installed_on_request"`
	InstalledAsDependency *bool  `json:"installed_as_dependency"` // dropped from new receipts in Homebrew 5.1.9
	PouredFromBottle      bool   `json:"poured_from_bottle"`
	Source                struct {
		Tap string `json:"tap"`
	} `json:"source"`
}

// brewInfoV2 represents the top-level structure of `brew info --json=v2` output.
type brewInfoV2 struct {
	Formulae []brewFormula `json:"formulae"`
	Casks    []brewCask    `json:"casks"`
}

type brewFormula struct {
	Name       string `json:"name"`
	Tap        string `json:"tap"`
	Desc       string `json:"desc"`
	License    string `json:"license"`
	Homepage   string `json:"homepage"`
	Deprecated bool   `json:"deprecated"`
	LinkedKeg  string `json:"linked_keg"`
	// Installed lists every installed keg, oldest first.
	Installed []brewReceipt `json:"installed"`
}

type brewCask struct {
	Token         string   `json:"token"`
	Name          []string `json:"name"`
	Tap           string   `json:"tap"`
	Desc          string   `json:"desc"`
	Homepage      string   `json:"homepage"`
	Version       string   `json:"version"`
	Installed     string   `json:"installed"`
	InstalledTime int64    `json:"installed_time"`
	Deprecated    bool     `json:"deprecated"`
	AutoUpdates   bool     `json:"auto_updates"`
}

// parseBrewInfoJSON parses the casks in brew info --json=v2 output.
func parseBrewInfoJSON(stdout string) ([]model.BrewPackage, error) {
	var info brewInfoV2
	if err := json.Unmarshal([]byte(stdout), &info); err != nil {
		return nil, err
	}

	var packages []model.BrewPackage
	for _, c := range info.Casks {
		version := c.Installed
		if version == "" {
			version = c.Version
		}
		desc := c.Desc
		if desc == "" && len(c.Name) > 0 {
			desc = c.Name[0]
		}
		packages = append(packages, model.BrewPackage{
			Name:            c.Token,
			Version:         version,
			Tap:             c.Tap,
			Description:     desc,
			Homepage:        c.Homepage,
			InstallTimeUnix: c.InstalledTime,
			Deprecated:      c.Deprecated,
			AutoUpdates:     c.AutoUpdates,
		})
	}
	return packages, nil
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
