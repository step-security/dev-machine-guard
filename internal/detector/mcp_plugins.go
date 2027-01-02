package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/tcc"
	"github.com/step-security/dev-machine-guard/internal/versionmeta"
)

// mcpPluginManifest describes one agent's plugin-package layout: the manifest
// directory that marks a package root, and how a config found there is
// reported.
type mcpPluginManifest struct {
	dir        string
	sourceName string
	vendor     string
}

var mcpPluginManifests = []mcpPluginManifest{
	{".claude-plugin", "claude_plugin", "Anthropic"},
	{".codex-plugin", "codex_plugin", "OpenAI"},
	{".plugin", "copilot_plugin", "GitHub"},
	{".github/plugin", "copilot_plugin", "GitHub"},
}

// pluginMCPBasename is the only MCP surface a plugin package declares. Any
// other MCP-shaped file inside a package is vendored from the plugin's own
// repo, not a config the host agent loads.
const pluginMCPBasename = ".mcp.json"

// maxPluginRootLookup bounds the upward search for a package root.
const maxPluginRootLookup = 8

// classifyWalkedMCPConfig decides what a walked hit is. Plugin marketplaces are
// clones of a catalog repo that ship one package — and one template .mcp.json —
// per catalog entry, none of which any agent loads (issue #201). So a
// plugin-scoped config counts only when it is the package's own .mcp.json and
// the package is installed.
func classifyWalkedMCPConfig(path, root string) (sourceName, vendor string, keep bool) {
	dir := filepath.Dir(path)
	pluginRoot, manifest, isPlugin := pluginPackageRoot(dir, root)
	if !isPlugin {
		return "discovered_mcp", mcpVendorForPath(path), true
	}
	if filepath.Base(path) != pluginMCPBasename || dir != pluginRoot {
		return "", "", false // vendored inside the plugin payload
	}
	if !isInstalledPluginPath(pluginRoot) {
		return "", "", false // marketplace catalog template
	}
	return manifest.sourceName, manifest.vendor, true
}

// pluginPackageRoot walks up from dir looking for a plugin manifest, stopping at
// the walk root.
func pluginPackageRoot(dir, root string) (string, mcpPluginManifest, bool) {
	cleanRoot := filepath.Clean(root)
	for i := 0; i < maxPluginRootLookup; i++ {
		for _, m := range mcpPluginManifests {
			if info, err := os.Stat(filepath.Join(dir, m.dir, "plugin.json")); err == nil && !info.IsDir() {
				return dir, m, true
			}
		}
		parent := filepath.Dir(dir)
		if dir == cleanRoot || parent == dir {
			break
		}
		dir = parent
	}
	return "", mcpPluginManifest{}, false
}

// isInstalledPluginPath reports whether a plugin package sits in an agent's
// installed-plugin tree (<agent dir>/plugins/cache/...). Both Claude Code and
// Codex install there and keep their catalog clones elsewhere
// (~/.claude/plugins/marketplaces, ~/.codex/.tmp/plugins), so the segment pair
// separates installed packages from catalog entries for either agent without a
// per-vendor path list.
func isInstalledPluginPath(pluginRoot string) bool {
	p := pluginRoot
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	sep := string(filepath.Separator)
	return strings.Contains(p, sep+"plugins"+sep+"cache"+sep)
}

// MCPRegistration is one MCP server an agent is set up to load.
type MCPRegistration struct {
	Name string // the name the agent matches its own settings against
	// Plugin is the Codex settings key of the plugin that bundles the server.
	Plugin string
	// UserConfig means the user's own Codex config holds the whole server.
	UserConfig bool
}

// MCPCallback is an MCP tool that a Claude Code hook calls by itself.
type MCPCallback struct {
	Server, Tool string
}

// SkillIdentity includes both names because the clients resolve them differently.
type SkillIdentity struct {
	Folder, Name string
	Uncovered    bool
}

// AgentInventory is what one pass over an agent's own files found.
type AgentInventory struct {
	Skills    []SkillIdentity
	Servers   []MCPRegistration
	Callbacks []MCPCallback
	// Complete is false when any source could not be read, so a missing name
	// proves nothing.
	Complete bool
	// HooksOff means an administrator or the user turned the user's hooks off.
	// ProjectHooksOff means a known project does so for its own sessions. The
	// Codex feature flag in the user's config is in neither.
	HooksOff, ProjectHooksOff bool
	// Codex servers available in projects that disable user hooks.
	ServersInProjectsWithHooksOff []string

	agent string
}

// AgentConfigDir is the folder that holds the user's Claude Code or Codex settings.
func AgentConfigDir(exec executor.Executor, home, agent string) string {
	if agent == model.AgentCodex {
		return codexConfigDir(exec, home)
	}
	return claudeConfigDir(exec, home)
}

// InspectAgent lists the servers Claude Code or Codex would load for this user,
// from system, user, project and plugin sources, and settings that stop
// hooks or call MCP tools past them.
func InspectAgent(ctx context.Context, exec executor.Executor, skipper *tcc.Skipper, agent string) AgentInventory {
	return inspectClient(ctx, exec, skipper, agent, false)
}

// InspectSkillSources covers personal skills and the client’s known projects.
// It does not run the inventory usage or transcript collectors.
func InspectSkillSources(ctx context.Context, exec executor.Executor, skipper *tcc.Skipper, agent string) AgentInventory {
	return inspectClient(ctx, exec, skipper, agent, true)
}

func inspectClient(ctx context.Context, exec executor.Executor, skipper *tcc.Skipper, agent string, skills bool) AgentInventory {
	ctx, cancel := context.WithTimeout(ctx, pluginsPhaseBudget)
	defer cancel()
	s := &pluginScan{
		d: NewSkillsDetector(exec).WithSkipper(skipper), ctx: ctx, home: getHomeDir(exec), goos: exec.GOOS(), now: time.Now(),
		memo: map[string]*skillScan{}, definitions: new(int), evidence: newPluginEvidence(),
	}
	inv := AgentInventory{Complete: true, agent: agent}
	setProjects := func(paths []string) {
		var info model.AgentSkillScanInfo
		s.projects, _ = s.d.discoverProjects(paths, nil, maxProjects, &info)
		inv.Complete = inv.Complete && !info.Truncated && len(info.Errors) == 0
		for _, p := range paths {
			inv.Complete = inv.Complete && !skipper.WithinProtected(p)
		}
	}
	add := func(names map[string]json.RawMessage) {
		for _, name := range sortedMapKeys(names) {
			inv.Servers = append(inv.Servers, MCPRegistration{Name: name})
		}
	}

	var plugins *model.AgentPluginContext
	if agent == model.AgentClaudeCode {
		type config struct {
			MCPServers map[string]json.RawMessage `json:"mcpServers"`
			Projects   map[string]struct {
				MCPServers map[string]json.RawMessage `json:"mcpServers"`
			} `json:"projects"`
		}
		read := func(path string) (cfg config) {
			data, absent, code := s.readMetadata(s.guarded(filepath.Dir(path)), path)
			if absent {
				return cfg
			}
			if code != "" || json.Unmarshal(data, &cfg) != nil {
				inv.Complete = false
				return config{}
			}
			return cfg
		}
		// Claude moves its MCP registry even when CLAUDE_CONFIG_DIR explicitly
		// selects ~/.claude. Keep this separate from skill usage attribution.
		registryDir := s.home
		if dir := exec.Getenv("CLAUDE_CONFIG_DIR"); filepath.IsAbs(dir) {
			registryDir = dir
		}
		global := read(claudeGlobalConfigPath(exec, registryDir))
		setProjects(sortedMapKeys(global.Projects))
		if !skills {
			add(global.MCPServers)
			for _, p := range sortedMapKeys(global.Projects) {
				add(global.Projects[p].MCPServers)
			}
			for _, p := range s.projects {
				add(read(filepath.Join(p, pluginMCPBasename)).MCPServers)
			}
		}
		inv.readSettings(s)
		if !skills {
			plugins = s.detectClaude()
		}
	} else {
		type config struct {
			MCPServers map[string]map[string]any `toml:"mcp_servers"`
			Projects   map[string]struct {
				TrustLevel string `toml:"trust_level"`
			} `toml:"projects"`
		}
		read := func(path string, user bool) (cfg config) {
			data, absent, code := s.readMetadata(s.guarded(filepath.Dir(path)), path)
			if absent {
				return cfg
			}
			if code != "" || toml.Unmarshal(bytes.TrimPrefix(data, utf8BOM), &cfg) != nil {
				inv.Complete = false
				return config{}
			}
			for _, name := range sortedMapKeys(cfg.MCPServers) {
				server := cfg.MCPServers[name]
				whole := server["command"] != nil || server["url"] != nil
				inv.Servers = append(inv.Servers, MCPRegistration{Name: name, UserConfig: user && whole})
			}
			return cfg
		}
		var trusted []string
		cfg := read(filepath.Join(codexConfigDir(exec, s.home), codexConfigFile), true)
		for _, p := range sortedMapKeys(cfg.Projects) {
			if cfg.Projects[p].TrustLevel == "trusted" {
				trusted = append(trusted, p)
			}
		}
		setProjects(trusted)
		if !skills {
			system := read(s.codexSystemConfigPath(), false)
			for _, p := range s.projects {
				read(filepath.Join(p, ".codex", codexConfigFile), false)
			}
			inv.readSettings(s)
			if inv.ProjectHooksOff {
				// System registrations also apply in projects that disable user hooks.
				inv.ServersInProjectsWithHooksOff = append(inv.ServersInProjectsWithHooksOff, sortedMapKeys(system.MCPServers)...)
			}
			plugins = s.detectCodex()
		}
	}
	if skills {
		inv.collectSkillNames(s)
		return inv
	}
	if plugins == nil {
		inv.Complete = inv.Complete && ctx.Err() == nil
		return inv
	}
	inv.Complete = inv.Complete && plugins.InstallationStatus == model.AgentScanStatusComplete
	for _, p := range plugins.Plugins {
		if p.EffectiveEnabled != nil && !*p.EffectiveEnabled {
			continue
		}
		inv.Complete = inv.Complete && p.ComponentStatus == model.AgentScanStatusComplete
		for _, c := range p.Components {
			// A failed read can leave a component named after the file, not a server.
			if c.Kind != model.PluginComponentMCP || c.MCPConfig == nil {
				continue
			}
			server := MCPRegistration{Name: c.Name, Plugin: p.NativeID}
			if agent == model.AgentClaudeCode {
				namespace := p.ManifestName
				if namespace == "" {
					namespace = p.Name
				}
				server = MCPRegistration{Name: "plugin:" + namespace + ":" + c.Name}
			}
			inv.Servers = append(inv.Servers, server)
		}
	}
	inv.Complete = inv.Complete && ctx.Err() == nil
	return inv
}

var cliVersionRE = regexp.MustCompile(`\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?`)

// The native Codex npm packages append the platform to a stable release version.
var codexPlatformVersionRE = regexp.MustCompile(`^\d+\.\d+\.\d+-(?:linux|darwin|win32)-(?:arm64|x64)$`)

// AgentCLIVersion returns the version of one agent CLI, "" when it is not known,
// and whether the CLI is installed.
func AgentCLIVersion(ctx context.Context, exec executor.Executor, skipper *tcc.Skipper, agent string) (version string, installed bool) {
	d := NewAICLIDetector(exec).WithSkipper(skipper)
	for _, spec := range cliToolDefinitions {
		if spec.Name != agent {
			continue
		}
		if path, ok := d.findBinary(ctx, spec, getHomeDir(exec)); ok {
			v := d.getVersion(ctx, spec, path)
			if agent == model.AgentCodex && codexPlatformVersionRE.MatchString(v) && versionmeta.NPMPackageName(exec, path) == "@openai/codex" {
				v, _, _ = strings.Cut(v, "-")
			}
			return cliVersionRE.FindString(v), true
		}
	}
	return "", false
}

// VersionAtLeast compares two semantic versions; an unparseable one is never
// new enough.
func VersionAtLeast(version, floor string) bool {
	_, _, ok := parseSemver(version)
	return ok && compareVersionLabels(version, floor) >= 0
}

// Only inspect personal and known project roots of the selected CLI.
func (inv *AgentInventory) collectSkillNames(s *pluginScan) {
	var info model.AgentSkillScanInfo
	add := func(dir, scope, exclude string) {
		if s.ctx.Err() != nil || s.d.skipper.WithinProtected(dir) {
			inv.Complete = false
			return
		}
		fi, err := s.d.exec.Stat(dir)
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err != nil || !fi.IsDir() {
			inv.Complete = false
			return
		}
		root := skillsRoot{path: dir, scope: scope, agent: inv.agent, excludeName: exclude}
		for _, entry := range s.d.enumerateRoot(s.ctx, root, &info, s.memo) {
			skill := entry.rec
			inv.Skills = append(inv.Skills, SkillIdentity{Folder: skill.SkillSlug, Name: skill.SkillName,
				Uncovered: entry.isSymlink || strings.Contains(skill.RootRelPath, "/") || skill.FrontmatterError != ""})
		}
	}
	dir := AgentConfigDir(s.d.exec, s.home, inv.agent)
	if inv.agent == model.AgentCodex {
		add(filepath.Join(dir, "skills"), "global", ".system")
		add(filepath.Join(s.home, ".agents", "skills"), "global", "")
	} else {
		add(filepath.Join(dir, "skills"), "global", "")
	}
	for _, p := range s.projects {
		if inv.agent == model.AgentClaudeCode {
			add(filepath.Join(p, ".claude", "skills"), "project", "")
		} else {
			add(filepath.Join(p, ".codex", "skills"), "project", "")
			add(filepath.Join(p, ".agents", "skills"), "project", "")
		}
	}
	inv.Complete = inv.Complete && !info.Truncated && len(info.Errors) == 0 && s.ctx.Err() == nil
}
