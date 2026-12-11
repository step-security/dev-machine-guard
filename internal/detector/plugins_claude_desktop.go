package detector

import (
	"encoding/json"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// Claude Desktop downloads plugins added on the account into its own data
// folder, apart from Claude Code. Newer releases keep them under id prefixes,
// older ones under the session folder:
//
//	<root>/rpm/<user prefix>/<org prefix>/<plugin>   plugin files, same format as Claude Code
//	<root>/local-agent-mode-sessions/<user>/<org>/rpm/<plugin>   the same, older layout
//	manifest.json beside the plugin folders   catalog identity per plugin folder
//	<root>/plugin-list/<user>/<org>/plugins.json   the plugins the app loads, with their enabled state
//
// A plugin removed from the account leaves plugins.json at once; its rpm folder
// stays until the app's next cleanup, so it is reported as not installed.
const (
	claudeDesktopPluginSource = "claude_desktop_plugin"
	claudeDesktopSessions     = "local-agent-mode-sessions"
	claudeDesktopRPM          = "rpm"
)

type claudeDesktopManifest struct {
	Plugins []struct {
		ID              string `json:"id"`
		Name            string `json:"name"`
		MarketplaceName string `json:"marketplaceName"`
	} `json:"plugins"`
}

type claudeDesktopPluginList struct {
	Plugins []struct {
		Enabled     *bool  `json:"enabled"`
		InstallPath string `json:"installPath"`
	} `json:"plugins"`
}

// claudeDesktopRoot is the folder that also holds claude_desktop_config.json.
// Claude Desktop is not available on Linux.
func (s *pluginScan) claudeDesktopRoot() string {
	switch s.goos {
	case model.PlatformDarwin:
		return filepath.Join(s.home, "Library", "Application Support", "Claude")
	case model.PlatformWindows:
		return resolveEnvPath(s.d.exec, "%APPDATA%/Claude")
	}
	return ""
}

// claudeDesktopPlugin is one downloaded plugin folder and what the app's list
// says about it.
type claudeDesktopPlugin struct {
	dir, nativeID, listPath string
	installed, enabled      *bool
}

// detectClaudeDesktop inventories Claude Desktop's account plugins, or returns
// nil when Claude Desktop has no data folder on this machine.
func (s *pluginScan) detectClaudeDesktop() *model.AgentPluginContext {
	root := s.claudeDesktopRoot()
	if root == "" {
		return nil
	}
	sessions := filepath.Join(root, claudeDesktopSessions)
	// The app's own data folder is a targeted read, like its MCP config. The
	// scan-wide guard refuses all of ~/Library on macOS, so there it is set
	// aside for this context only, unless the folder is a link into another
	// protected place; the plugin scan runs on one goroutine. Every read goes
	// through a reader confined to the data folder, so a link that leads out of
	// it is refused.
	if s.d.exec.GOOS() == model.PlatformDarwin {
		skipper := s.d.skipper
		// Read the link itself; resolving it would already enter the target.
		if target, err := s.d.exec.Readlink(root); err == nil {
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(root), target)
			}
			if skipper.WithinProtected(target) {
				return s.unresolvedContext(model.AgentClaudeDesktop, root, sessions)
			}
		}
		s.d.skipper = nil
		defer func() { s.d.skipper = skipper }()
	}
	gd := s.d.componentReader(root)
	if state, _, _ := s.stat(gd, root); state != fileDir {
		if state != fileAbsent {
			return s.unresolvedContext(model.AgentClaudeDesktop, root, sessions)
		}
		return nil
	}
	a := &claudeAdapter{s: s, gd: gd, configRoot: root, pluginRoot: sessions, desktop: true}
	a.c = s.newContext(model.AgentClaudeDesktop, root, sessions)
	// Plugin folders sit per account and organization in one of two layouts:
	// rpm/<account prefix>/<organization prefix> in newer releases, and
	// local-agent-mode-sessions/<account>/<organization>/rpm in older ones.
	// The plugin list keeps full ids in both. The newer layout goes first, so
	// a copy left behind in the older one never wins a tie.
	listRoot := filepath.Join(root, "plugin-list")
	lists := a.desktopDirs(listRoot)
	listFor := func(user, org string) string {
		for _, l := range lists {
			if strings.HasPrefix(l[0], user) && strings.HasPrefix(l[1], org) {
				user, org = l[0], l[1]
				break
			}
		}
		return filepath.Join(listRoot, user, org, "plugins.json")
	}
	var found []claudeDesktopPlugin
	for _, d := range a.desktopDirs(filepath.Join(root, claudeDesktopRPM)) {
		found = append(found, a.desktopPlugins(filepath.Join(root, claudeDesktopRPM, d[0], d[1]), listFor(d[0], d[1]))...)
	}
	for _, d := range a.desktopDirs(sessions) {
		found = append(found, a.desktopPlugins(filepath.Join(sessions, d[0], d[1], claudeDesktopRPM), listFor(d[0], d[1]))...)
	}
	// The same plugin can sit in several organization folders, and a folder
	// the app is not using keeps removed copies: an installed copy wins, then
	// one whose list was unreadable, then a removed one.
	rank := func(f claudeDesktopPlugin) int {
		switch {
		case f.installed == nil:
			return 1
		case *f.installed:
			return 0
		}
		return 2
	}
	sort.SliceStable(found, func(i, j int) bool { return rank(found[i]) < rank(found[j]) })
	seen := map[string]bool{}
	for _, f := range found {
		if seen[f.nativeID] {
			continue
		}
		seen[f.nativeID] = true
		p := newPlugin(f.nativeID, filepath.Base(f.dir), model.PluginInstallAccount, model.PluginScopeUser)
		p.InstallationEvidence = model.PluginEvidenceRemoteMarker
		p.Source = &model.SourceLocator{Kind: model.PluginSourceAccount, NativeKind: claudeDesktopRPM}
		p.RemotePluginID = f.nativeID
		p.FilesPresent, p.Installed = boolPtr(true), f.installed
		p.InstallPath = f.dir
		if f.enabled != nil {
			p.Enablement = []model.EnablementObservation{{Scope: model.PluginScopeUser, Enabled: *f.enabled, SourcePath: f.listPath}}
			p.ConfiguredEnabled, p.EffectiveEnabled = f.enabled, f.enabled
		}
		if a.s.addPlugin(a.c, p) {
			added := &a.c.Plugins[len(a.c.Plugins)-1]
			a.components(added, nil, nil)
			// Named by its manifest, as Claude Code plugins are.
			if n := added.ManifestName; n != "" && len(n) <= maxNameBytes {
				added.Name = n
			}
		}
	}
	return a.c
}

func (a *claudeAdapter) desktopFail(code, file string) {
	degrade(&a.c.InstallationStatus, model.AgentScanStatusPartial)
	scanError(&a.c.Errors, model.AgentScanError{Code: code, SourcePath: file})
}

// desktopDirs lists the <account>/<organization> folder pairs under base.
func (a *claudeAdapter) desktopDirs(base string) [][2]string {
	var out [][2]string
	users, code := a.s.listDir(a.gd, base)
	if code != "" {
		a.desktopFail(code, base)
		return nil
	}
	for _, user := range sortedEntryNames(users) {
		if strings.HasPrefix(user, ".") || !dirEntryByName(users, user).IsDir() {
			continue
		}
		orgs, code := a.s.listDir(a.gd, filepath.Join(base, user))
		if code != "" {
			a.desktopFail(code, filepath.Join(base, user))
			continue
		}
		for _, org := range sortedEntryNames(orgs) {
			if !strings.HasPrefix(org, ".") && dirEntryByName(orgs, org).IsDir() {
				out = append(out, [2]string{user, org})
			}
		}
	}
	return out
}

// desktopPlugins reads the plugin folders of one account and organization.
func (a *claudeAdapter) desktopPlugins(rpm, listPath string) []claudeDesktopPlugin {
	entries, code := a.s.listDir(a.gd, rpm)
	if code != "" {
		a.desktopFail(code, rpm)
		return nil
	}
	var folders []string
	for _, name := range sortedEntryNames(entries) {
		if !strings.HasPrefix(name, ".") && dirEntryByName(entries, name).IsDir() {
			folders = append(folders, name)
		}
	}
	if len(folders) == 0 {
		return nil
	}

	// The catalog identity of each folder. Without it a folder is skipped: a
	// stand-in id would report the same plugin twice across scans.
	manifestPath := filepath.Join(rpm, "manifest.json")
	var manifest claudeDesktopManifest
	data, absent, code := a.s.readMetadata(a.gd, manifestPath)
	switch {
	case code != "":
	case absent:
		code = model.AgentScanErrReadFailed
	case json.Unmarshal(data, &manifest) != nil:
		code = model.AgentScanErrParseFailed
	}
	if code != "" {
		a.desktopFail(code, manifestPath)
		return nil
	}
	ids := map[string]string{}
	for _, p := range manifest.Plugins {
		if p.ID != "" && p.Name != "" && p.MarketplaceName != "" {
			ids[p.ID] = p.Name + "@" + p.MarketplaceName
		}
	}

	// What the app loads, keyed by folder name: the list is already per account
	// and organization, and the app may spell the folder path differently.
	// Unreadable leaves installed and enabled unknown.
	var list claudeDesktopPluginList
	listed := map[string]*bool{}
	data, absent, code = a.s.readMetadata(a.gd, listPath)
	switch {
	case code != "":
	case absent:
		code = model.AgentScanErrReadFailed
	case json.Unmarshal(data, &list) != nil || list.Plugins == nil: // {} or null names no plugins, unlike []
		code = model.AgentScanErrParseFailed
	}
	listKnown := code == ""
	if listKnown {
		for _, p := range list.Plugins {
			if p.InstallPath != "" {
				listed[path.Base(a.s.hashPath(p.InstallPath))] = p.Enabled
			}
		}
	} else {
		a.desktopFail(code, listPath)
	}

	var out []claudeDesktopPlugin
	for _, folder := range folders {
		// The catalog names the app's plugins; its plugin.json may still be
		// missing, which the component parser reports.
		nativeID := ids[folder]
		if nativeID == "" {
			if a.hasManifest(a.gd, filepath.Join(rpm, folder)) {
				a.desktopFail(model.AgentScanErrParseFailed, manifestPath)
			}
			continue
		}
		f := claudeDesktopPlugin{dir: filepath.Join(rpm, folder), nativeID: nativeID, listPath: listPath}
		if listKnown {
			enabled, ok := listed[path.Base(a.s.hashPath(f.dir))]
			f.installed = boolPtr(ok)
			if ok {
				f.enabled = enabled
			}
		}
		out = append(out, f)
	}
	return out
}
