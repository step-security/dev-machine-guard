package detector

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/step-security/dev-machine-guard/internal/detector/credentials"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/safepath"
	"github.com/step-security/dev-machine-guard/internal/tcc"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// Native absence errors are needed to distinguish missing metadata from refusals.
type pluginMock struct{ *executor.Mock }

func newPluginMock() (*pluginMock, *fakeFS) {
	m := executor.NewMock()
	return &pluginMock{m}, newFakeFS(m)
}
func (m *pluginMock) GuardedFiles(_ []string, _ func(string) string, _ int64) executor.Executor {
	return m
}
func (m *pluginMock) Stat(file string) (os.FileInfo, error) {
	info, err := m.Mock.Stat(file)
	if err != nil {
		return nil, os.ErrNotExist
	}
	return info, nil
}
func (m *pluginMock) ReadDir(dir string) ([]os.DirEntry, error) {
	entries, err := m.Mock.ReadDir(dir)
	if err != nil {
		return nil, os.ErrNotExist
	}
	return entries, nil
}

func TestPluginDeclaredPaths(t *testing.T) {
	tests := []struct {
		path  string
		valid bool
	}{
		{"skills/check", true}, {"./skills/check", true}, {".", true},
		{"../secret", false}, {"skills/../../secret", false}, {"/secret", false}, {`C:\secret`, false},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			_, ok := insideRoot("/plugins/example", tc.path)
			if ok != tc.valid {
				t.Fatalf("insideRoot(%q) valid = %v, want %v", tc.path, ok, tc.valid)
			}
		})
	}
}

func TestPluginExtendedDrivePath(t *testing.T) {
	if got := cleanPluginPath(`\\?\C:\Users\test\catalog\marketplace.json`); got != filepath.Clean(`C:\Users\test\catalog\marketplace.json`) {
		t.Fatalf("extended drive path: %q", got)
	}
	for _, value := range []string{`\\.\PhysicalDrive0`, `\\?\GLOBALROOT\Device\HarddiskVolume1`} {
		if cleanPluginPath(value) != filepath.Clean(value) {
			t.Fatalf("device path was reinterpreted: %q", value)
		}
	}
}

func TestPluginMacSystemAliasAbsent(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS system alias")
	}
	d := NewSkillsDetector(executor.NewReal())
	s := &pluginScan{d: d, home: t.TempDir(), goos: model.PlatformDarwin}
	root := "/etc/agent-plugin-regression-not-installed"
	if state, _, err := s.stat(s.guarded(root), filepath.Join(root, "config.toml")); state != fileAbsent {
		t.Fatalf("absent system config: state=%v err=%v", state, err)
	}
}

func TestClaudeRegistryProjectSettings(t *testing.T) {
	for _, tc := range []struct {
		name, project, local string
		want                 *bool
	}{
		{"project disabled", `{"enabledPlugins":{"widgets@company":false}}`, "", boolPtr(false)},
		{"local override", `{"enabledPlugins":{"widgets@company":false}}`, `{"enabledPlugins":{"widgets@company":true}}`, boolPtr(true)},
		{"unreadable project", `{`, "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			cfg, project := filepath.Join(testHome, ".claude"), filepath.Join(testHome, "project-only")
			fs.addFile(filepath.Join(cfg, "settings.json"), `{"enabledPlugins":{"widgets@company":true}}`)
			fs.addFile(filepath.Join(project, ".claude/settings.json"), tc.project)
			if tc.local != "" {
				fs.addFile(filepath.Join(project, ".claude/settings.local.json"), tc.local)
			}
			fs.commit()
			s := &pluginScan{d: NewSkillsDetector(m), home: testHome, goos: model.PlatformLinux}
			a := &claudeAdapter{s: s, gd: s.guarded(cfg), configRoot: cfg, c: s.newContext(model.AgentClaudeCode, cfg, filepath.Join(cfg, "plugins"))}
			a.layers = a.readSettingsLayers(map[string][]claudeRegistryRecord{"widgets@company": {{Scope: model.PluginScopeProject, ProjectPath: project}}})
			p := newPlugin("widgets@company", "widgets", model.PluginInstallMarketplace, model.PluginScopeProject)
			p.ProjectPath = project
			a.enablement(p, p.NativeID)
			if !reflect.DeepEqual(p.EffectiveEnabled, tc.want) {
				t.Fatalf("effective=%v, want %v", p.EffectiveEnabled, tc.want)
			}
			user := newPlugin("widgets@company", "widgets", model.PluginInstallMarketplace, model.PluginScopeUser)
			a.enablement(user, user.NativeID)
			if user.EffectiveEnabled == nil || !*user.EffectiveEnabled {
				t.Fatal("project override changed user installation")
			}
		})
	}
}

func TestPluginLinkedPayloadAndContainedSkill(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native command-link installation is unsupported on Windows")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	payload := filepath.Join(home, "source")
	for _, dir := range []string{filepath.Join(payload, "skills/compress"), filepath.Join(payload, "canonical")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	definition := filepath.Join(payload, "canonical/SKILL.md")
	if err := os.WriteFile(definition, []byte(validFrontmatter("compress", "Summarize context")), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../canonical/SKILL.md", filepath.Join(payload, "skills/compress/SKILL.md")); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "installed")
	if err := os.Symlink(payload, root); err != nil {
		t.Fatal(err)
	}
	d := NewSkillsDetector(executor.NewReal())
	definitions := 0
	s := &pluginScan{d: d, ctx: context.Background(), home: home, memo: map[string]*skillScan{}, definitions: &definitions, evidence: newPluginEvidence()}
	p := newPlugin("widgets@company", "widgets", model.PluginInstallMarketplace, model.PluginScopeUser)
	p.InstanceID = "instance"
	r := &pluginRootScan{s: s, gd: s.guarded(root), p: p, root: root, attr: nestedAttr{agent: model.AgentClaudeCode}}
	dirs := r.skillDirs(filepath.Join(root, "skills"), true)
	if len(dirs) != 1 {
		t.Fatalf("linked skill directories: %v", dirs)
	}
	r.skillComponent(dirs[0], "skills/compress", "compress", "widgets:compress")
	if len(p.Components) != 1 || p.Components[0].Skill == nil || p.Components[0].ResolvedDefinitionPath != definition {
		t.Fatalf("linked definition: %+v", p.Components)
	}
	if p.ComponentStatus != model.AgentScanStatusComplete {
		t.Fatalf("linked payload incomplete: %+v", p.Errors)
	}
}

func TestPluginUsageSharesPhysicalDefinition(t *testing.T) {
	definition := filepath.Join(testHome, ".claude/skills/widgets/SKILL.md")
	skill := &model.AgentSkill{Agent: model.AgentClaudeCode, SkillName: "widgets", SkillMDPath: definition}
	result := SkillsResult{Skills: []model.AgentSkill{*skill}, Plugins: &model.AgentPlugins{Contexts: []model.AgentPluginContext{{Agent: model.AgentClaudeCode, Plugins: []model.PluginObservation{{NativeID: "widgets@skills-dir", Name: "widgets", Components: []model.PluginComponent{{Kind: model.PluginComponentSkill, Name: "widgets", DefinitionPath: definition, ResolvedDefinitionPath: definition, CallableNames: []string{"widgets"}, Skill: skill}}}}}}}, usage: &skillUsageObservations{CollectedAtMs: 100, Sources: []skillUsageSource{{SourceID: "source", Counters: []skillUsageCounter{{RawKey: "widgets", RecordedUses: 7}}}}}}
	associateSkillUsage(&result)
	for _, usage := range []*model.SkillUsage{result.Skills[0].Usage, skill.Usage} {
		if usage == nil || usage.Availability != "available" || usage.RecordedUses == nil || *usage.RecordedUses != 7 {
			t.Fatalf("shared usage: %+v", usage)
		}
	}
	result.Skills[0].DefinitionPath = filepath.Join(testHome, "other/SKILL.md")
	associateSkillUsage(&result)
	if skill.Usage.Availability != "ambiguous" {
		t.Fatalf("unrelated same-name skill inherited usage: %+v", skill.Usage)
	}
}

func TestClaudeDeclaredRootSkillCallable(t *testing.T) {
	for _, declaration := range []string{`"."`, `[".", "./skills"]`} {
		t.Run(declaration, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".claude/skills/widgets")
			fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"widgets","skills":`+declaration+`}`)
			fs.addFile(filepath.Join(root, "SKILL.md"), validFrontmatter("widgets", "Review changes"))
			fs.addFile(filepath.Join(root, "skills/nested/SKILL.md"), validFrontmatter("nested", "Review details"))
			fs.commit()
			d := NewSkillsDetector(m)
			definitions := 0
			s := &pluginScan{d: d, ctx: context.Background(), home: testHome, definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
			a := &claudeAdapter{s: s, gd: s.guarded(root)}
			p := newPlugin("widgets@skills-dir", "widgets", model.PluginInstallDirectory, model.PluginScopeUser)
			p.InstallPath = root
			a.components(p, nil, nil)
			if len(p.Components) != 2 {
				t.Fatalf("components = %d, want 2", len(p.Components))
			}
			for _, c := range p.Components {
				want := "widgets:nested"
				if c.RelativePath == "SKILL.md" {
					want = "widgets"
				}
				if !reflect.DeepEqual(c.CallableNames, []string{want}) || !reflect.DeepEqual(c.Skill.CallableNames, []string{want}) {
					t.Errorf("%s callable = %v, want %s", c.RelativePath, c.CallableNames, want)
				}
			}
		})
	}
}

func TestClaudeCommandLinkedChildren(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native command-link installation is unsupported on Windows")
	}
	for _, tc := range []struct {
		name                                   string
		outside, malformed, missing, protected bool
	}{
		{name: "native child links"},
		{name: "outside scan roots", outside: true},
		{name: "malformed marker", malformed: true},
		{name: "missing marker", missing: true},
		{name: "protected payload", protected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.protected && runtime.GOOS != "darwin" {
				t.Skip("macOS TCC protection")
			}
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root, payload := filepath.Join(home, "installed"), filepath.Join(home, "source")
			if tc.protected {
				payload = filepath.Join(home, "Documents/source")
			}
			if tc.outside {
				payload, err = filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
			}
			for _, dir := range []string{root, filepath.Join(payload, ".claude-plugin"), filepath.Join(payload, "skills/check")} {
				if err := os.MkdirAll(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			for file, body := range map[string]string{
				filepath.Join(payload, claudeManifestRel):       `{"name":"widgets"}`,
				filepath.Join(payload, "skills/check/SKILL.md"): validFrontmatter("check", "Review changes"),
			} {
				if err := os.WriteFile(file, []byte(body), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{".claude-plugin", "skills"} {
				if err := os.Symlink(filepath.Join(payload, name), filepath.Join(root, name)); err != nil {
					t.Fatal(err)
				}
			}
			marker, _ := json.Marshal(map[string]string{"target": payload})
			if tc.malformed {
				marker = []byte(`{"target":`)
			}
			if !tc.missing {
				if err := os.WriteFile(filepath.Join(root, ".claude-plugin-link"), marker, 0600); err != nil {
					t.Fatal(err)
				}
			}
			d := NewSkillsDetector(executor.NewReal()).WithSkipper(tcc.New(home))
			definitions := 0
			s := &pluginScan{d: d, ctx: context.Background(), home: home, definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
			a := &claudeAdapter{s: s, gd: s.guarded(root)}
			p := newPlugin("widgets@company", "widgets", model.PluginInstallMarketplace, model.PluginScopeUser)
			p.InstallPath = root
			p.Source = &model.SourceLocator{Kind: model.PluginSourceCommand, CommandMode: model.PluginCommandModeLink}
			a.components(p, nil, nil)
			if tc.outside || tc.malformed || tc.missing || tc.protected {
				if p.ComponentStatus == model.AgentScanStatusComplete || len(p.Components) != 0 {
					t.Fatalf("unsafe payload read: %+v", p)
				}
				return
			}
			if p.InstallPath != root || p.ComponentStatus != model.AgentScanStatusComplete || len(p.Components) != 1 || p.Components[0].Skill == nil {
				t.Fatalf("linked payload = %+v, want one complete skill", p)
			}
		})
	}
}

func TestPluginBooleanUnknown(t *testing.T) {
	for _, raw := range []string{"null", "", `"false"`, "{}"} {
		if got := jsonBool(json.RawMessage(raw)); got != nil {
			t.Errorf("%q became %v, want unknown", raw, *got)
		}
	}
	for _, raw := range []string{"true", "false"} {
		if got := jsonBool(json.RawMessage(raw)); got == nil || *got != (raw == "true") {
			t.Errorf("lost explicit %s", raw)
		}
	}
}

func TestCodexGitMarketplaceMarker(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".codex")
	m.SetEnv("CODEX_HOME", home)
	fs.addFile(filepath.Join(home, "config.toml"), "[marketplaces.company]\nsource_type = 'git'\nsource = 'https://example.com/plugins.git'\n")
	fs.addFile(filepath.Join(home, ".tmp/marketplaces/company", codexMarketplaceMarker), `{"revision":"resolved","ref_name":"main"}`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if result.Plugins == nil {
		t.Fatalf("missing plugin inventory: %+v", result.Info)
	}
	for _, c := range result.Plugins.Contexts {
		if c.Agent != model.AgentCodex {
			continue
		}
		if len(c.Marketplaces) != 1 || c.Marketplaces[0].Revision != "resolved" || c.Marketplaces[0].Source.RequestedRef != "main" {
			t.Fatalf("marker not retained: %+v", c.Marketplaces)
		}
		return
	}
	t.Fatal("missing Codex context")
}

func TestPluginStatDistinguishesMissingAndUnreadable(t *testing.T) {
	m, _ := newPluginMock()
	for _, tc := range []struct {
		name string
		err  error
		want fileState
	}{
		{"missing", os.ErrNotExist, fileAbsent},
		{"permission", os.ErrPermission, fileRefused},
		{"unresolved", &safepath.Refusal{Reason: safepath.ReasonUnresolved}, fileRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := NewSkillsDetector(m)
			guarded := *d
			guarded.exec = statErrorExecutor{Executor: m, err: tc.err}
			scan := pluginScan{d: d}
			state, _, _ := scan.stat(&guarded, "/plugins/test")
			if state != tc.want {
				t.Fatalf("state = %v, want %v", state, tc.want)
			}
		})
	}
}

type statErrorExecutor struct {
	executor.Executor
	err error
}

func (e statErrorExecutor) Stat(string) (os.FileInfo, error) { return nil, e.err }

func TestCodexInstallationEvidence(t *testing.T) {
	tests := []struct {
		name, config, marker string
		payload              bool
		count                int
	}{
		{name: "settings only", config: "[plugins.'test-plugin@company']\nenabled = true\n"},
		{name: "cache only", payload: true},
		{name: "marker only", marker: `{"schema_version":1,"remote_plugin_id":"test-remote"}`},
		{name: "configured payload", config: "[plugins.'test-plugin@company']\nenabled = false\n", payload: true, count: 1},
		{name: "account payload", marker: `{"schema_version":1,"remote_plugin_id":"test-remote"}`, payload: true, count: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			home := filepath.Join(testHome, ".codex")
			m.SetEnv("CODEX_HOME", home)
			fs.addFile(filepath.Join(home, "config.toml"), tc.config)
			base := filepath.Join(home, "plugins/cache/company/test-plugin")
			if tc.marker != "" {
				fs.addFile(filepath.Join(base, codexRemoteMarker), tc.marker)
			}
			if tc.payload {
				fs.addFile(filepath.Join(base, "local/.codex-plugin/plugin.json"), `{"name":"test-plugin"}`)
			}
			fs.commit()
			result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
			if got := result.Plugins.PluginCount(); got != tc.count {
				t.Fatalf("plugins = %d, want %d", got, tc.count)
			}
			if tc.marker != "" && tc.count > 0 {
				for _, c := range result.Plugins.Contexts {
					for _, p := range c.Plugins {
						if p.EffectiveEnabled != nil {
							t.Fatal("account effective state must remain unknown")
						}
					}
				}
			}
		})
	}
}

// A plugin from a local directory or file marketplace is read from its source
// folder, not the install copy.
func TestClaudeLocalSourceComponents(t *testing.T) {
	source := filepath.Join(testHome, "test-repo")
	tests := []struct {
		name, kind, path string
		missing          bool
	}{
		{"directory", "directory", source, false},
		{"file", "file", filepath.Join(source, claudeCatalogRel), false},
		{"missing source folder", "file", filepath.Join(source, claudeCatalogRel), true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			home := filepath.Join(testHome, ".claude")
			m.SetEnv("CLAUDE_CONFIG_DIR", home)
			cache := filepath.Join(home, "plugins/cache/company/test-plugin/1.0.0")
			registry, err := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{"test-plugin@company": []map[string]string{{"scope": "user", "installPath": cache}}}})
			if err != nil {
				t.Fatal(err)
			}
			fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), string(registry))
			known, err := json.Marshal(map[string]any{"company": map[string]any{"source": map[string]string{"source": tc.kind, "path": tc.path}, "installLocation": source}})
			if err != nil {
				t.Fatal(err)
			}
			fs.addFile(filepath.Join(home, "plugins/known_marketplaces.json"), string(known))
			fs.addFile(filepath.Join(source, claudeCatalogRel), `{"name":"company","plugins":[{"name":"test-plugin","source":"./plugin"}]}`)
			fs.addFile(filepath.Join(cache, claudeManifestRel), `{"name":"test-plugin"}`)
			fs.addSkill(filepath.Join(cache, "skills/stale"), "SKILL.md", validFrontmatter("stale", "stale copy"), nil)
			fs.addFile(filepath.Join(cache, "hooks/hooks.json"), `{"modules":["./mod.mjs"]}`)
			fs.addFile(filepath.Join(cache, "hooks/mod.mjs"), "stale")
			if !tc.missing {
				fs.addFile(filepath.Join(source, "plugin", claudeManifestRel), `{"name":"test-plugin"}`)
				fs.addSkill(filepath.Join(source, "plugin/skills/current"), "SKILL.md", validFrontmatter("current", "current source"), nil)
				fs.addFile(filepath.Join(source, "plugin/hooks/hooks.json"), `{"modules":["./mod.mjs"]}`)
				fs.addFile(filepath.Join(source, "plugin/hooks/mod.mjs"), "current")
				fs.addFile(filepath.Join(source, "plugin/lib/util.ts"), "util")
			}
			fs.commit()
			result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
			if result.Plugins.PluginCount() != 1 {
				t.Fatalf("plugins = %+v", result.Plugins)
			}
			p := result.Plugins.Contexts[0].Plugins[0]
			if p.InstallPath != cache || p.SourcePath != filepath.Join(source, "plugin") {
				t.Fatalf("lost locations: %+v", p)
			}
			if tc.missing {
				if p.ComponentStatus != model.AgentScanStatusPartial || len(p.Components) != 0 ||
					!slices.ContainsFunc(p.Errors, func(e model.AgentScanError) bool { return e.Code == model.AgentScanErrReadFailed }) {
					t.Fatalf("missing source folder: status %s, components %+v, errors %+v", p.ComponentStatus, p.Components, p.Errors)
				}
				return
			}
			if len(p.Components) != 2 || !slices.ContainsFunc(p.Components, func(c model.PluginComponent) bool {
				return c.Name == "current" && c.RelativePath == "skills/current/SKILL.md"
			}) {
				t.Fatalf("wrong source components: %+v", p.Components)
			}
			want := []model.ModCodeFile{{Path: "hooks/mod.mjs", SizeBytes: 7, SHA256: sha256Hex([]byte("current"))}, {Path: "lib/util.ts", SizeBytes: 4, SHA256: sha256Hex([]byte("util"))}}
			if !slices.Equal(p.CodeFiles, want) || p.CodeFilesStatus != model.ModCodeFilesComplete {
				t.Fatalf("code files = %+v %s, want the source folder's", p.CodeFiles, p.CodeFilesStatus)
			}
		})
	}
}

func TestClaudeLocalSourcePreservesProjectMCP(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	catalog := filepath.Join(testHome, "local-marketplace")
	source := filepath.Join(catalog, "plugin-project")
	cache := filepath.Join(home, "plugins/cache/company/test-plugin/1.0.0")
	registry, _ := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{"test-plugin@company": []map[string]string{{"scope": "user", "installPath": cache}}}})
	known, _ := json.Marshal(map[string]any{"company": map[string]any{"source": map[string]string{"source": "directory", "path": catalog}, "installLocation": catalog}})
	fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), string(registry))
	fs.addFile(filepath.Join(home, "plugins/known_marketplaces.json"), string(known))
	fs.addFile(filepath.Join(catalog, claudeCatalogRel), `{"name":"company","plugins":[{"name":"test-plugin","source":"./plugin-project"}]}`)
	for _, root := range []string{source, cache} {
		fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"test-plugin"}`)
	}
	config := filepath.Join(source, ".mcp.json")
	fs.addFile(config, `{"mcpServers":{"shared":{"command":"node","args":["server.js"]}}}`)
	state, _ := json.Marshal(map[string]any{"projects": map[string]any{source: map[string]any{}}})
	fs.addFile(filepath.Join(testHome, ".claude.json"), string(state))
	fs.commit()
	mcp := NewMCPDetector(m)
	enterprise := mcp.DetectEnterprise(context.Background(), nil)
	community := mcp.Detect(context.Background(), "", nil, false)
	if !slices.ContainsFunc(enterprise, func(c model.MCPConfigEnterprise) bool {
		return c.ConfigPath == config && c.ConfigSource == "project_mcp"
	}) {
		t.Fatal("missing independently registered project MCP")
	}
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if result.Plugins.PluginCount() != 1 {
		t.Fatalf("plugins = %+v", result.Plugins)
	}
	p := result.Plugins.Contexts[0].Plugins[0]
	if p.InstallPath != cache || p.SourcePath != source || !slices.ContainsFunc(p.Components, func(c model.PluginComponent) bool {
		return c.MCPConfig != nil && c.MCPConfig.ConfigPath == config
	}) {
		t.Fatalf("missing local-source plugin MCP: %+v", p)
	}
	if got := result.ReconcilePluginMCP(enterprise); !reflect.DeepEqual(got, enterprise) {
		t.Fatalf("independent enterprise MCP changed: got=%+v want=%+v", got, enterprise)
	}
	if got := result.ReconcilePluginMCPCommunity(community); !reflect.DeepEqual(got, community) {
		t.Fatalf("independent community MCP changed: got=%+v want=%+v", got, community)
	}
}

func TestPluginUsageIgnoresUnverifiedCustomState(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		partial     bool
	}{
		{name: "custom only"},
		{name: "verified home", state: `{"skillUsage":{"review":{"usageCount":2}}}`},
		{name: "partial verified home", state: `{"skillUsage":{"review":{"usageCount":2},"bad":{"usageCount":-1}}}`, partial: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			custom := filepath.Join(testHome, "custom-claude")
			m.SetEnv("CLAUDE_CONFIG_DIR", custom)
			fs.addFile(filepath.Join(custom, ".claude.json"), `{"skillUsage":{"review":{"usageCount":99}}}`)
			fs.addSkill(filepath.Join(custom, "skills/review"), "SKILL.md", validFrontmatter("review", "test"), nil)
			if tc.state != "" {
				fs.addFile(filepath.Join(testHome, ".claude.json"), tc.state)
			}
			fs.commit()
			result := NewSkillsDetector(m).DetectSkills(context.Background(), nil, nil)
			if len(result.Skills) != 1 {
				t.Fatalf("skills = %+v", result.Skills)
			}
			usage := result.Skills[0].Usage
			if tc.state == "" {
				if usage != nil && (usage.Availability == "available" || usage.RecordedUses != nil) {
					t.Fatalf("unverified state supplied usage: %+v", usage)
				}
				return
			}
			if usage == nil || usage.Availability != "available" || usage.RecordedUses == nil || *usage.RecordedUses != 2 {
				t.Fatalf("verified counter not retained: %+v", usage)
			}
			if len(result.usage.Sources) != 1 || (result.usage.Sources[0].Status == model.AgentScanStatusPartial) != tc.partial {
				t.Fatalf("incorrect usage sources: %+v", result.usage)
			}
		})
	}
}

func TestClaudeStateGuardedRead(t *testing.T) {
	home := t.TempDir()
	outside := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(outside, []byte(`{"skillUsage":{"should-not-read":{"usageCount":1}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".claude.json")); err != nil {
		t.Skip(err)
	}
	got := readClaudeState(executor.NewReal(), nil, filepath.Join(home, ".claude.json"))
	if got.code != model.AgentScanErrUnsafePath || len(got.skillUsage) != 0 {
		t.Fatalf("escaped state read: %+v", got)
	}
}

func TestPluginUsageNumbers(t *testing.T) {
	m, _ := newPluginMock()
	s := pluginScan{d: NewSkillsDetector(m)}
	tests := []struct {
		raw   string
		valid bool
	}{
		{`{"usageCount":0}`, true}, {`{"usageCount":9007199254740991,"lastUsedAt":9999999999999}`, true},
		{`{"usageCount":-1}`, false}, {`{"usageCount":1.5}`, false}, {`{"usageCount":9007199254740992}`, false},
		{`{"usageCount":1,"lastUsedAt":-1}`, false}, {`{}`, false}, {`null`, false},
	}
	for _, tc := range tests {
		t.Run(tc.raw, func(t *testing.T) {
			got := s.usageSource(claudeState{path: "/home/.claude.json", skillUsage: map[string]json.RawMessage{"uninstalled:command": json.RawMessage(tc.raw)}}, model.AgentScanStatusComplete)
			if (len(got.Counters) == 1) != tc.valid {
				t.Fatalf("counters = %+v", got.Counters)
			}
			if !tc.valid && got.Status != model.AgentScanStatusPartial {
				t.Fatal("invalid counter was authoritative")
			}
		})
	}
}

func TestPluginVersionOrder(t *testing.T) {
	for _, tc := range []struct{ low, high string }{
		{"1.9.0", "1.10.0"}, {"1.0.0-rc.2", "1.0.0-rc.10"}, {"1.0.0-rc.10", "1.0.0"}, {"1.0.0-alpha", "1.0.0-beta"}, {"aaa", "bbb"},
	} {
		t.Run(tc.low, func(t *testing.T) {
			if compareVersionLabels(tc.low, tc.high) >= 0 || compareVersionLabels(tc.high, tc.low) <= 0 {
				t.Fatalf("wrong ordering: %s < %s", tc.low, tc.high)
			}
		})
	}
}

func TestPluginMCPFormatsAndRedaction(t *testing.T) {
	server := `{"test-server":{"command":"test-command","env":{"TOKEN":"private-value"},"headers":{"Authorization":"private-value"}}}`
	for _, tc := range []struct{ name, body string }{
		{"direct", server}, {"wrapped", `{"mcpServers":` + server + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, "plugin")
			file := filepath.Join(root, ".mcp.json")
			fs.addFile(file, tc.body)
			fs.commit()
			d := NewSkillsDetector(m)
			s := &pluginScan{d: d, ctx: context.Background(), evidence: newPluginEvidence()}
			p := newPlugin("test-plugin@company", "test-plugin", model.PluginInstallMarketplace, model.PluginScopeUser)
			r := pluginRootScan{s: s, gd: d, p: p, root: root}
			r.mcpFileComponents(file, ".mcp.json", false)
			if len(p.Components) != 1 || p.Components[0].MCPConfig == nil {
				t.Fatalf("missing MCP: %+v", p.Components)
			}
			body, err := base64.StdEncoding.DecodeString(p.Components[0].MCPConfig.ConfigContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(body), "private-value") || strings.Contains(string(body), "headers") || strings.Contains(string(body), "env") {
				t.Fatalf("unexpected MCP fields: %s", body)
			}
		})
	}
}

func TestPluginWindowsPathIdentity(t *testing.T) {
	s := pluginScan{goos: model.PlatformWindows}
	for _, tc := range [][2]string{
		{``, ``},
		{`/`, `/`},
		{`C:\`, `c:`},
		{`C:\Users\TEST\.claude\`, `c:/users/test/.claude`},
		{`\\?\C:\Users\test\.claude`, `c:/users/test/.claude`},
		{`\\.\C:\Users\test\.claude`, `c:/users/test/.claude`},
		{`\??\C:\Users\test\.claude`, `c:/users/test/.claude`},
		{`\\SERVER\Share\plugins`, `//server/share/plugins`},
		{`\\?\UNC\SERVER\Share\plugins`, `//server/share/plugins`},
		{`//?/unc/SERVER/Share/plugins`, `//server/share/plugins`},
	} {
		if got := s.hashPath(tc[0]); got != tc[1] {
			t.Errorf("hashPath(%q) = %q, want %q", tc[0], got, tc[1])
		}
	}
}

func TestPluginWindowsContextRoundTrip(t *testing.T) {
	s := pluginScan{goos: model.PlatformWindows, d: &SkillsDetector{}}
	for _, root := range []string{`C:\Users\Test\.claude`, `\\?\C:\Users\Test\.claude`, `\\server\share\.claude`, `\\?\UNC\server\share\.claude`} {
		t.Run(root, func(t *testing.T) {
			context := s.newContext("claude-code", root, root+`\plugins`)
			data, err := json.Marshal(context)
			if err != nil {
				t.Fatal(err)
			}
			var decoded model.AgentPluginContext
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatal(err)
			}
			if want := cleanPluginPath(root); decoded.ConfigRoot != want {
				t.Errorf("ConfigRoot = %q, want %q", decoded.ConfigRoot, want)
			}
			if got := s.contextID(decoded.Agent, decoded.ConfigRoot, decoded.PluginRoot); decoded.ContextID != got {
				t.Errorf("ContextID = %q, want %q from serialized coordinates", decoded.ContextID, got)
			}
		})
	}
}

type changingPluginMetadata struct {
	executor.Executor
	path       string
	reads      int
	continuous bool
}

func (e *changingPluginMetadata) GuardedFiles([]string, func(string) string, int64) executor.Executor {
	return e
}
func (e *changingPluginMetadata) ReadFile(p string) ([]byte, error) {
	if p == e.path {
		e.reads++
		if e.continuous {
			return fmt.Appendf(nil, `{"name":"test-plugin","version":"%d.0.0"}`, e.reads), nil
		}
		if e.reads > 1 {
			return []byte(`{"name":"test-plugin","version":"2.0.0"}`), nil
		}
	}
	return e.Executor.ReadFile(p)
}

func TestPluginSnapshotRetriesManifestChange(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".codex")
	m.SetEnv("CODEX_HOME", home)
	fs.addFile(filepath.Join(home, "config.toml"), "[plugins.'test-plugin@company']\nenabled = true\n")
	manifest := filepath.Join(home, "plugins/cache/company/test-plugin/local/.codex-plugin/plugin.json")
	fs.addFile(manifest, `{"name":"test-plugin","version":"1.0.0"}`)
	fs.addSkill(filepath.Join(filepath.Dir(filepath.Dir(manifest)), "skills/check"), "SKILL.md", validFrontmatter("check", "test"), nil)
	fs.commit()
	exec := &changingPluginMetadata{Executor: m, path: manifest}
	result := NewSkillsDetector(exec).DetectAll(context.Background(), nil, nil)
	if result.Plugins.PluginCount() != 1 {
		t.Fatalf("plugins = %+v", result.Plugins)
	}
	p := result.Plugins.Contexts[0].Plugins[0]
	if p.ManifestVersion != "2.0.0" || len(p.Components) != 1 || exec.reads != 4 {
		t.Fatalf("snapshot: version=%s, components=%d, reads=%d", p.ManifestVersion, len(p.Components), exec.reads)
	}
}

func TestPluginFailedRegistryDoesNotPromoteCachedMCP(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	m.SetEnv("CLAUDE_CONFIG_DIR", home)
	fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), `{`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	configs := []model.MCPConfigEnterprise{{ConfigPath: filepath.Join(home, "plugins/cache/company/test-plugin/old/.mcp.json")}, {ConfigPath: filepath.Join(testHome, "project/.mcp.json")}}
	got := result.ReconcilePluginMCP(configs)
	if len(got) != 1 || got[0].ConfigPath != configs[1].ConfigPath {
		t.Fatalf("cached MCP became standalone: %+v", got)
	}
	if result.Plugins.Contexts[0].InstallationStatus == model.AgentScanStatusComplete {
		t.Fatal("failed registry became complete")
	}
}

func TestCodexScopedPreferencesStaySeparate(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".codex")
	project := filepath.Join(testHome, "test-repo")
	m.SetEnv("CODEX_HOME", home)
	fs.addFile(filepath.Join(home, "config.toml"), "[plugins.'test-plugin@company']\nenabled = false\n[plugins.'test-plugin@company'.mcp_servers.docs]\nenabled = true\n[plugins.'other@company'.mcp_servers.docs]\nenabled = false\n")
	fs.addFile(filepath.Join(project, ".codex/config.toml"), "[plugins.'test-plugin@company']\nenabled = true\n[plugins.'test-plugin@company'.mcp_servers.docs]\nenabled = false\n")
	fs.addFile(filepath.Join(home, "plugins/cache/company/test-plugin/local/.codex-plugin/plugin.json"), `{"name":"test-plugin"}`)
	fs.addFile(filepath.Join(home, "plugins/cache/company/test-plugin/local/.mcp.json"), `{"mcpServers":{"docs":{"url":"https://docs.example.com/mcp"},"other":{"command":"example-server"}}}`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil)
	if result.Plugins.PluginCount() != 1 {
		t.Fatalf("plugins = %+v", result.Plugins)
	}
	p := result.Plugins.Contexts[0].Plugins[0]
	if len(p.Enablement) != 2 || p.ConfiguredEnabled == nil || *p.ConfiguredEnabled || p.EffectiveEnabled != nil {
		t.Fatalf("conflated scoped preferences: %+v", p)
	}
	for _, c := range p.Components {
		if c.Name == "docs" {
			if len(c.MCPEnablement) != 2 || !c.MCPEnablement[0].Enabled || c.MCPEnablement[1].Enabled || c.MCPEnablement[1].ProjectPath != project {
				t.Fatalf("server policy = %+v", c.MCPEnablement)
			}
		} else if len(c.MCPEnablement) != 0 {
			t.Fatalf("policy leaked to %s", c.Name)
		}
	}
	fs.addFile(filepath.Join(project, ".codex/config.toml"), "[")
	fs.commit()
	result = NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil)
	for _, c := range result.Plugins.Contexts[0].Plugins[0].Components {
		if c.Status != model.AgentScanStatusPartial {
			t.Fatalf("failed settings reported complete: %+v", c)
		}
	}
	p.Components[0].Status = model.AgentScanStatusComplete
	p.ComponentStatus = model.AgentScanStatusComplete
	a := codexAdapter{s: &pluginScan{projectsIncomplete: true}}
	a.mcpEnablement(&p)
	if p.Components[0].Status != model.AgentScanStatusPartial {
		t.Fatal("project limit lost policy retention")
	}
}

func TestClaudeScopedEnablement(t *testing.T) {
	for mask := 0; mask < 8; mask++ {
		t.Run(fmt.Sprint(mask), func(t *testing.T) {
			id := "test-plugin@company"
			p := newPlugin(id, "test-plugin", model.PluginInstallMarketplace, model.PluginScopeLocal)
			p.ProjectPath = "/repo"
			a := claudeAdapter{layers: []claudeSettingsLayer{
				{scope: model.PluginScopeUser, path: "/home/settings.json", ok: true, enabled: map[string]bool{id: mask&1 != 0}},
				{scope: model.PluginScopeProject, path: "/repo/.claude/settings.json", projectPath: "/repo", ok: true, enabled: map[string]bool{id: mask&2 != 0}},
				{scope: model.PluginScopeLocal, path: "/repo/.claude/settings.local.json", projectPath: "/repo", ok: true, enabled: map[string]bool{id: mask&4 != 0}},
			}}
			a.enablement(p, p.NativeID)
			if p.ConfiguredEnabled == nil || *p.ConfiguredEnabled != (mask&4 != 0) || p.EffectiveEnabled == nil || *p.EffectiveEnabled != (mask&4 != 0) || len(p.Enablement) != 3 {
				t.Fatalf("wrong precedence: %+v", p)
			}
			a.layers = a.layers[:2]
			p = newPlugin(id, "test-plugin", model.PluginInstallMarketplace, model.PluginScopeLocal)
			p.ProjectPath = "/repo"
			a.enablement(p, p.NativeID)
			if p.ConfiguredEnabled != nil || p.EffectiveEnabled == nil || *p.EffectiveEnabled != (mask&2 != 0) {
				t.Fatalf("wrong fallback: %+v", p)
			}
		})
	}
}

func TestClaudeRegistryCoverage(t *testing.T) {
	tests := []struct{ name, body, status string }{
		{"empty", `{"version":2,"plugins":{}}`, model.AgentScanStatusComplete},
		{"malformed", `{`, model.AgentScanStatusError},
		{"missing map", `{"version":2}`, model.AgentScanStatusError},
		{"unsupported", `{"version":3}`, model.AgentScanStatusUnsupported},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			home := filepath.Join(testHome, ".claude")
			m.SetEnv("CLAUDE_CONFIG_DIR", home)
			fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), tc.body)
			fs.commit()
			result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
			if result.Plugins == nil || len(result.Plugins.Contexts) != 1 {
				t.Fatalf("missing context: %+v", result.Plugins)
			}
			if got := result.Plugins.Contexts[0].InstallationStatus; got != tc.status {
				t.Fatalf("status = %s, want %s", got, tc.status)
			}
		})
	}
}

func TestClaudeSyncedPayloadEvidence(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	m.SetEnv("CLAUDE_CONFIG_DIR", home)
	fs.addFile(filepath.Join(home, "plugins/synced/account-bucket/.marketplaces.json"), `{}`)
	fs.commit()
	if result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil); result.Plugins.PluginCount() != 0 {
		t.Fatal("account bucket became a plugin")
	}
	const folder = "00000000-0000-4000-8000-000000000001"
	payload := filepath.Join(home, "plugins/synced/account-bucket", folder)
	const manifest = `{"name":"design"}`
	const disabled = `{"enabledPlugins":{"design@synced":false}}`
	const enabled = `{"enabledPlugins":{"design@synced":true}}`
	const folderDisabled = `{"enabledPlugins":{"` + folder + `@synced":false}}`
	userPath := filepath.Join(home, "settings.json")
	manifestPath := filepath.Join(payload, filepath.FromSlash(claudeManifestRel))
	fs.addFile(filepath.Join(payload, "SKILL.md"), "# Worksheets")
	fs.addFile(filepath.Join(payload, ".mcp.json"), `{"mcpServers":{"widgets":{"type":"http","url":"https://example.com/mcp"}}}`)
	fs.addFile(filepath.Join(home, "plugins/synced/.trash/removed/.claude-plugin/plugin.json"), `{"name":"removed"}`)

	userFalse := model.EnablementObservation{Scope: model.PluginScopeUser, SourcePath: userPath, Enabled: false}
	userTrue := model.EnablementObservation{Scope: model.PluginScopeUser, SourcePath: userPath, Enabled: true}
	systemTrue := model.EnablementObservation{Scope: model.PluginScopeSystem, SourcePath: claudeManagedSettingsMac, Enabled: true}
	for _, tc := range []struct {
		name, manifest, user, system string
		layers                       []model.EnablementObservation
		configured, effective        *bool
	}{
		{"disabled", manifest, disabled, "{}", []model.EnablementObservation{userFalse}, new(false), new(false)},
		{"enabled locally", manifest, enabled, "{}", []model.EnablementObservation{userTrue}, new(true), nil},
		{"no preference", manifest, "{}", "{}", []model.EnablementObservation{}, nil, nil},
		{"folder key ignored", manifest, folderDisabled, "{}", []model.EnablementObservation{}, nil, nil},
		{"unnamed manifest", "{}", folderDisabled, "{}", []model.EnablementObservation{userFalse}, new(false), new(false)},
		{"system override", manifest, disabled, enabled, []model.EnablementObservation{userFalse, systemTrue}, new(false), nil},
		{"malformed system settings", manifest, disabled, "{", []model.EnablementObservation{userFalse}, new(false), nil},
		{"malformed manifest", "{", folderDisabled, "{}", []model.EnablementObservation{userFalse}, new(false), new(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs.addFile(manifestPath, tc.manifest)
			fs.addFile(userPath, tc.user)
			fs.addFile(claudeManagedSettingsMac, tc.system)
			fs.commit()
			result := NewSkillsDetector(m).DetectAll(t.Context(), nil, nil)
			if result.Plugins.PluginCount() != 1 {
				t.Fatalf("plugins = %+v", result.Plugins)
			}
			ctx := result.Plugins.Contexts[0]
			p := ctx.Plugins[0]
			if p.Name != folder || p.NativeID != folder+"@synced" || p.MarketplaceID != "" || p.InstanceID != "inst_e5397182a3478d1d8ea14e51c23fb8e766e5af5b86ede16430c72640e6a2cd54" {
				t.Errorf("unexpected plugin identity: %+v", p)
			}
			if !reflect.DeepEqual(p.Enablement, tc.layers) || !reflect.DeepEqual(p.ConfiguredEnabled, tc.configured) || !reflect.DeepEqual(p.EffectiveEnabled, tc.effective) {
				t.Errorf("unexpected enablement: %+v, configured=%v effective=%v", p.Enablement, p.ConfiguredEnabled, p.EffectiveEnabled)
			}
			if tc.manifest == "{" {
				if p.ComponentStatus != model.AgentScanStatusError || len(ctx.Errors) != 0 || len(p.Errors) != 1 || p.Errors[0].Code != model.AgentScanErrParseFailed || p.Errors[0].SourcePath != manifestPath {
					t.Errorf("malformed manifest: status=%s errors=%v/%v", p.ComponentStatus, ctx.Errors, p.Errors)
				}
				return
			}
			if tc.system != "{" && (ctx.InstallationStatus != model.AgentScanStatusComplete || len(ctx.Errors) != 0) {
				t.Errorf("installation status=%s errors=%v", ctx.InstallationStatus, ctx.Errors)
			}
			if p.ComponentStatus != model.AgentScanStatusComplete || len(p.Errors) != 0 || len(p.Components) != 2 {
				t.Fatalf("component status=%s components=%d errors=%v", p.ComponentStatus, len(p.Components), p.Errors)
			}
			skill, server := p.Components[0], p.Components[1]
			if skill.ComponentID != "comp_492ad84b498c9f8456cad591ecd293e0a203593fb04ead2a78551f37bdc5bf2b" || skill.Name != folder || skill.RelativePath != "SKILL.md" {
				t.Errorf("unexpected root skill: %+v", skill)
			}
			if tc.manifest == manifest && (p.ManifestName != "design" || !slices.Equal(skill.CallableNames, []string{"design"})) {
				t.Errorf("manifest name=%q skill callables=%v", p.ManifestName, skill.CallableNames)
			}
			if server.ComponentID != "comp_7bd1e6c49c9418bd1e2b3d90644f12f14be2ba71e1d74e0a78f40902b3f4119b" || server.Name != "widgets" || server.RelativePath != ".mcp.json" || server.DeclarationPointer != "/mcpServers/widgets" {
				t.Errorf("unexpected MCP component: %+v", server)
			}
		})
	}
}

func TestClaudeComponentSelection(t *testing.T) {
	tests := []struct {
		name, manifest, source, declared string
		strict                           *bool
		want                             []string
		status                           string
	}{
		{name: "default and custom", manifest: `{"name":"test-plugin","skills":"./extra"}`, source: `"./plugin"`, want: []string{"default", "extra"}},
		{name: "catalog supplements manifest", manifest: `{"name":"test-plugin","skills":"./extra"}`, source: `"./plugin"`, declared: `"./selected"`, want: []string{"default", "extra", "selected"}},
		{name: "shared root subset", manifest: `{"name":"test-plugin"}`, source: `"./"`, declared: `"./selected"`, want: []string{"selected"}},
		{name: "strict conflict", manifest: `{"name":"test-plugin","skills":"./extra"}`, source: `"./plugin"`, declared: `"./selected"`, strict: boolPtr(false), status: model.AgentScanStatusError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, "test-plugin")
			fs.addFile(filepath.Join(root, claudeManifestRel), tc.manifest)
			fs.addSkill(filepath.Join(root, "skills/default"), "SKILL.md", validFrontmatter("default", "test"), nil)
			fs.addSkill(filepath.Join(root, "extra/extra"), "SKILL.md", validFrontmatter("extra", "test"), nil)
			fs.addSkill(filepath.Join(root, "selected"), "SKILL.md", validFrontmatter("selected", "test"), nil)
			fs.commit()
			d := NewSkillsDetector(m)
			definitions := 0
			s := &pluginScan{d: d, ctx: context.Background(), memo: map[string]*skillScan{}, definitions: &definitions, evidence: newPluginEvidence()}
			a := claudeAdapter{s: s, gd: d}
			p := newPlugin("test-plugin@company", "test-plugin", model.PluginInstallMarketplace, model.PluginScopeUser)
			p.InstallPath = root
			entry := &claudeCatalogEntry{Source: json.RawMessage(tc.source), Strict: tc.strict, claudeDecls: claudeDecls{Skills: json.RawMessage(tc.declared)}}
			a.components(p, entry, &claudeMarket{catalogFile: filepath.Join(testHome, "catalog.json"), catalogPointer: "/plugins"})
			var names []string
			for _, c := range p.Components {
				names = append(names, c.Name)
			}
			slices.Sort(names)
			if !slices.Equal(names, tc.want) {
				t.Fatalf("components = %v, want %v", names, tc.want)
			}
			if tc.status != "" && p.ComponentStatus != tc.status {
				t.Fatalf("coverage = %s, want %s", p.ComponentStatus, tc.status)
			}
		})
	}
}

func TestCodexPortableValidation(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		valid       bool
	}{
		{"plain", "", true}, {"unknown legacy field", `,"interface":42`, true},
		{"ignored extensions", `,"extensions":[]`, true}, {"ignored namespace", `,"extensions":{"com.openai":false}`, true},
		{"null version", `,"version":null`, false}, {"bad author", `,"author":"publisher"`, false},
		{"unknown author field", `,"author":{"company":"example"}`, false}, {"null keyword", `,"keywords":[null]`, false},
		{"descriptive version", `,"version":"preview"`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal([]byte(`{"$schema":"`+codexPortableSchema+`","name":"developer-tools"`+tc.extra+`}`), &fields); err != nil {
				t.Fatal(err)
			}
			_, valid := parsePortableManifest(fields)
			if valid != tc.valid {
				t.Fatalf("valid = %v, want %v", valid, tc.valid)
			}
		})
	}
	for _, name := range []string{"", "Bad", "bad--name", "bad..name", "-bad", "bad_"} {
		raw, _ := json.Marshal(name)
		if _, ok := parsePortableManifest(map[string]json.RawMessage{"name": raw}); ok {
			t.Fatalf("accepted name %q", name)
		}
	}
	m, _ := newPluginMock()
	d := NewSkillsDetector(m)
	r := &pluginRootScan{s: &pluginScan{goos: model.PlatformWindows}, gd: d, root: testHome}
	for _, tc := range []struct{ name, raw, code string }{
		{"stdio", `{"type":"stdio","command":"example-server","args":[],"env":{},"cwd":"${PLUGIN_DATA}"}`, ""},
		{"http", `{"type":"streamable-http","url":"https://docs.example.com/mcp"}`, ""},
		{"loopback", `{"type":"streamable-http","url":"http://127.0.0.1:8000/mcp"}`, ""},
		{"sse", `{"type":"sse","url":"https://docs.example.com/mcp"}`, model.AgentScanErrUnsupportedSchema},
		{"missing type", `{"command":"example-server"}`, model.AgentScanErrParseFailed},
		{"cross variant", `{"type":"stdio","command":"server","url":"https://example.com"}`, model.AgentScanErrParseFailed},
		{"null args", `{"type":"stdio","command":"server","args":null}`, model.AgentScanErrParseFailed},
		{"null argument", `{"type":"stdio","command":"server","args":[null]}`, model.AgentScanErrParseFailed},
		{"reserved env", `{"type":"stdio","command":"server","env":{"plugin_root":"anything"}}`, model.AgentScanErrParseFailed},
		{"escape", `{"type":"stdio","command":"./../server"}`, model.AgentScanErrParseFailed},
		{"absolute", `{"type":"stdio","command":"/usr/bin/server"}`, model.AgentScanErrParseFailed},
		{"bad cwd", `{"type":"stdio","command":"server","cwd":"${PLUGIN_DATA}/../escape"}`, model.AgentScanErrParseFailed},
		{"remote http", `{"type":"streamable-http","url":"http://docs.example.com/mcp"}`, model.AgentScanErrParseFailed},
		{"userinfo", `{"type":"streamable-http","url":"https://user@docs.example.com/mcp"}`, model.AgentScanErrParseFailed},
		{"duplicate headers", `{"type":"streamable-http","url":"https://docs.example.com/mcp","headers":{"Accept":"a","accept":"b"}}`, model.AgentScanErrParseFailed},
		{"unknown field", `{"type":"stdio","command":"server","enabled":true}`, model.AgentScanErrParseFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := r.portableMCPError(json.RawMessage(tc.raw)); got != tc.code {
				t.Fatalf("error = %q, want %q", got, tc.code)
			}
		})
	}
}

func TestCodexPortableDescriptiveComponents(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".codex")
	m.SetEnv("CODEX_HOME", home)
	fs.addFile(filepath.Join(home, "config.toml"), "[plugins.'test-plugin@company']\nenabled = false\n")
	root := filepath.Join(home, "plugins/cache/company/test-plugin/local")
	fs.addFile(filepath.Join(root, "plugin.json"), `{"$schema":"`+codexPortableSchema+`","name":"test-plugin","interface":42,"skills":"ignored","extensions":{"com.openai":{"apps":"./.app.json","hooks":"./hooks.json"}}}`)
	fs.addFile(filepath.Join(root, ".app.json"), `{"apps":{"test-app":{"id":"connector_example"}}}`)
	fs.addFile(filepath.Join(root, "hooks.json"), `{"hooks":{},"modules":["./mod.mjs"]}`)
	fs.addFile(filepath.Join(root, "mod.mjs"), "export {}")
	fs.addSkill(filepath.Join(root, "skills/fixed"), "SKILL.md", validFrontmatter("fixed", "test"), nil)
	fs.addSkill(filepath.Join(root, "ignored/ignored"), "SKILL.md", validFrontmatter("ignored", "test"), nil)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if result.Plugins.PluginCount() != 1 {
		t.Fatalf("plugins = %+v", result.Plugins)
	}
	p := result.Plugins.Contexts[0].Plugins[0]
	var names []string
	for _, c := range p.Components {
		names = append(names, c.Name)
		if c.Status != model.AgentScanStatusComplete || c.Modules != nil {
			t.Errorf("descriptive component = %s %+v", c.Status, c.Modules)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"fixed", "hooks", "test-app"}) {
		t.Fatalf("components = %v", names)
	}
	for _, envelope := range []string{
		`{"$schema":"https://agent-plugins.org/schemas/1.0.0/mcp.schema.json","mcpServers":{"docs":{"type":"streamable-http","url":"https://docs.example.com/mcp"},"invalid":{"command":"server"}}}`,
		`{"mcpServers":{"docs":{"command":"server"}}}`,
	} {
		fs.addFile(filepath.Join(root, "mcp.json"), envelope)
		fs.commit()
		result = NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
		p = result.Plugins.Contexts[0].Plugins[0]
		if p.ComponentStatus == model.AgentScanStatusComplete {
			t.Fatal("invalid MCP marked complete")
		}
		foundSkill, foundHTTP := false, false
		for _, c := range p.Components {
			foundSkill = foundSkill || c.Name == "fixed" && c.Skill != nil
			foundHTTP = foundHTTP || c.Name == "docs" && c.MCPConfig != nil
		}
		if !foundSkill || (strings.Contains(envelope, "$schema") && !foundHTTP) {
			t.Fatalf("valid siblings lost: %+v", p.Components)
		}
	}
}

func TestClaudeInlineCatalogCanonicalAlias(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	m.SetEnv("CLAUDE_CONFIG_DIR", home)
	root := filepath.Join(home, "plugins/cache/company/test-plugin/1")
	registry, _ := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{"test-plugin@company": []map[string]string{{"scope": "user", "installPath": root}}}})
	fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), string(registry))
	fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"test-plugin"}`)
	fs.addFile(filepath.Join(home, "settings.json"), `{"additionalMarketplaces":{"ignored":{"source":{"source":"github","repo":"example/ignored"}}},"extraKnownMarketplaces":{"company":{"source":{"source":"settings","name":"company","plugins":[{"name":"test-plugin","source":{"source":"npm","package":"@example/test-plugin","version":"^1.0.0","registry":"https://user:secret@registry.example.com?token=secret"}}]},"autoUpdate":false}}}`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	c := result.Plugins.Contexts[0]
	if len(c.Marketplaces) != 1 || c.Marketplaces[0].Name != "company" || c.Marketplaces[0].AutoUpdateEnabled == nil || *c.Marketplaces[0].AutoUpdateEnabled {
		t.Fatalf("catalog = %+v", c.Marketplaces)
	}
	if len(c.Plugins) != 1 || c.Plugins[0].Source == nil || c.Plugins[0].Source.PackageName != "@example/test-plugin" {
		t.Fatalf("payload source = %+v", c.Plugins)
	}
	data, _ := json.Marshal(result.Plugins)
	if strings.Contains(string(data), "secret") {
		t.Fatal("source credentials were serialized")
	}
}

func TestClaudeSeedRelocationAndPriority(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	first, second := filepath.Join(testHome, "seed-one"), filepath.Join(testHome, "seed-two")
	m.SetGOOS(model.PlatformLinux)
	m.SetEnv("CLAUDE_CONFIG_DIR", home)
	m.SetEnv("CLAUDE_CODE_PLUGIN_SEED_DIR", first+":"+second)
	registry, _ := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{"test-plugin@company": []map[string]string{{"scope": "user", "installPath": "/old/build/cache/company/test-plugin/1.0.0", "version": "1.0.0"}}}})
	fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), string(registry))
	for _, seed := range []string{first, second} {
		fs.addFile(filepath.Join(seed, claudeKnownMarketplaces), `{"company":{"source":{"source":"github","repo":"example/test-repo"},"installLocation":"/old/build/marketplaces/company"}}`)
		fs.addFile(filepath.Join(seed, "marketplaces/company", claudeCatalogRel), `{"name":"company","plugins":[{"name":"test-plugin","source":"./plugin"}]}`)
		fs.addFile(filepath.Join(seed, "cache/company/test-plugin/1.0.0", claudeManifestRel), `{"name":"test-plugin"}`)
	}
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if result.Plugins.PluginCount() != 1 {
		t.Fatalf("plugins = %+v", result.Plugins)
	}
	c := result.Plugins.Contexts[0]
	if c.Plugins[0].InstallPath != filepath.Join(first, "cache/company/test-plugin/1.0.0") || c.Marketplaces[0].CatalogPath != filepath.Join(first, "marketplaces/company", claudeCatalogRel) {
		t.Fatalf("seed paths = %+v", c)
	}
}

func TestClaudeUsageFailurePreservesProjectDiscovery(t *testing.T) {
	m, fs := newPluginMock()
	project := filepath.Join(testHome, "test-repo")
	state, err := json.Marshal(map[string]any{"projects": map[string]any{project: map[string]any{}}, "skillUsage": 42})
	if err != nil {
		t.Fatal(err)
	}
	fs.addFile(filepath.Join(testHome, ".claude.json"), string(state))
	mcpPath := filepath.Join(project, ".mcp.json")
	fs.addFile(mcpPath, `{"mcpServers":{"test-server":{"command":"test-mcp","args":["--stdio"]}}}`)
	fs.addSkill(filepath.Join(project, ".claude/skills/check"), "SKILL.md", validFrontmatter("check", "test"), nil)
	fs.commit()
	st := readClaudeState(m, nil, filepath.Join(testHome, ".claude.json"))
	if !slices.Equal(st.projects, []string{project}) || st.usageCode != model.AgentScanErrParseFailed || st.code != "" || st.projectsCode != "" {
		t.Fatalf("unrelated project discovery changed: %+v", st)
	}
	if got := discoverClaudeProjects(m); !slices.Equal(got, st.projects) {
		t.Fatalf("MCP project discovery = %v, want %v", got, st.projects)
	}
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if len(result.Skills) != 1 || result.Skills[0].ProjectPath != project || result.Info.Truncated {
		t.Fatalf("invalid usage changed project skills: %+v", result)
	}
	if result.usage == nil || len(result.usage.Sources) != 1 || result.usage.Sources[0].Status != model.AgentScanStatusError {
		t.Fatalf("usage failure not reported: %+v", result.usage)
	}
	mcp := NewMCPDetector(m)
	enterprise := mcp.DetectEnterprise(context.Background(), nil)
	community := mcp.Detect(context.Background(), "testuser", nil, false)
	if !slices.ContainsFunc(enterprise, func(c model.MCPConfigEnterprise) bool {
		return c.ConfigPath == mcpPath && c.ConfigSource == "project_mcp" && c.ConfigContentBase64 != ""
	}) || !slices.ContainsFunc(community, func(c model.MCPConfig) bool { return c.ConfigPath == mcpPath }) {
		t.Fatalf("invalid usage hid project MCP: enterprise=%+v community=%+v", enterprise, community)
	}
	if !reflect.DeepEqual(result.ReconcilePluginMCP(enterprise), enterprise) || !reflect.DeepEqual(result.ReconcilePluginMCPCommunity(community), community) {
		t.Fatal("plugin reconciliation changed standalone MCP records")
	}
}

type pluginReadOnlyExecutor struct {
	executor.Executor
	t         *testing.T
	reads     map[string]int
	panicPath string
}

func (e *pluginReadOnlyExecutor) GuardedFiles([]string, func(string) string, int64) executor.Executor {
	return e
}
func (e *pluginReadOnlyExecutor) ReadFile(p string) ([]byte, error) {
	if p == e.panicPath {
		panic("injected plugin read failure")
	}
	if filepath.Base(p) == "auth.json" || strings.Contains(p, "remote_plugin_catalog") {
		e.t.Fatalf("forbidden read: %s", p)
	}
	e.reads[p]++
	return e.Executor.ReadFile(p)
}
func (e *pluginReadOnlyExecutor) Run(context.Context, string, ...string) (string, string, int, error) {
	e.t.Fatal("inventory executed a command")
	return "", "", 1, nil
}
func (e *pluginReadOnlyExecutor) RunWithTimeout(context.Context, time.Duration, string, ...string) (string, string, int, error) {
	e.t.Fatal("inventory executed a command")
	return "", "", 1, nil
}
func (e *pluginReadOnlyExecutor) RunInDir(context.Context, string, time.Duration, string, ...string) (string, string, int, error) {
	e.t.Fatal("inventory executed a command")
	return "", "", 1, nil
}
func (e *pluginReadOnlyExecutor) RunAsUser(context.Context, string, string) (string, error) {
	e.t.Fatal("inventory executed a user command")
	return "", nil
}

func TestPluginCollectorReadOnlyAndSharedDefinition(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	root := filepath.Join(home, "plugins/cache/company/test-plugin/1")
	skill := filepath.Join(root, "skills/check")
	registry, _ := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{"test-plugin@company": []map[string]string{{"scope": "user", "installPath": root}}}})
	fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), string(registry))
	fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"test-plugin"}`)
	fs.addSkill(skill, "SKILL.md", validFrontmatter("check", "test"), nil)
	fs.addSymlink(filepath.Join(home, "skills/check"), skill)
	fs.addFile(filepath.Join(home, "commands/review.md"), "Review this project.")
	fs.addFile(filepath.Join(testHome, ".claude.json"), `{"skillUsage":{"test-plugin:check":{"usageCount":0,"lastUsedAt":1700000000000}}}`)
	fs.commit()
	spy := &pluginReadOnlyExecutor{Executor: m, t: t, reads: map[string]int{}}
	detector := NewSkillsDetector(spy)
	detector.now = func() time.Time { return time.UnixMilli(1700000000001) }
	skillsCtx, skillsCancel := context.WithCancel(context.Background())
	defer skillsCancel()
	result := detector.DetectSkills(skillsCtx, nil, nil)
	if result.Plugins != nil || spy.reads[filepath.Join(home, "plugins/installed_plugins.json")] != 0 {
		t.Fatal("skills phase read plugin installation metadata")
	}
	if len(result.Skills) != 2 || result.usage == nil || result.Info.CommandsStatus != model.AgentScanStatusComplete {
		t.Fatalf("skills phase did not finish commands and usage: %+v", result)
	}
	info, usage := *result.Info, result.usage
	skillsCancel()
	if err := detector.DetectPlugins(context.Background(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Info.DurationMs != info.DurationMs || result.Info.Truncated != info.Truncated || result.usage != usage {
		t.Fatal("plugin phase changed completed skills or usage observations")
	}
	if result.Plugins.PluginCount() != 1 || len(result.Skills) != 2 || result.usage == nil {
		t.Fatalf("lost independent exposure: %+v", result)
	}
	if spy.reads[filepath.Join(skill, "SKILL.md")] != 1 || spy.reads[filepath.Join(testHome, ".claude.json")] != 1 {
		t.Fatalf("repeated definition/state reads: %v", spy.reads)
	}
	if result.Plugins.CollectedAtMs != result.usage.CollectedAtMs {
		t.Fatal("envelopes have different observation times")
	}
}

func TestPluginPhaseFailurePreservesSkills(t *testing.T) {
	for _, failure := range []string{"cancelled", "panic"} {
		t.Run(failure, func(t *testing.T) {
			m, fs := newPluginMock()
			home := filepath.Join(testHome, ".claude")
			registry := filepath.Join(home, "plugins/installed_plugins.json")
			fs.addFile(registry, `{"version":2,"plugins":{}}`)
			fs.addFile(filepath.Join(home, "commands/review.md"), "Review this project.")
			fs.addFile(filepath.Join(testHome, ".claude.json"), `{"skillUsage":{"review":{"usageCount":2}}}`)
			fs.commit()
			spy := &pluginReadOnlyExecutor{Executor: m, t: t, reads: map[string]int{}}
			d := NewSkillsDetector(spy)
			result := d.DetectSkills(context.Background(), nil, nil)
			before, err := json.Marshal([]any{result.Skills, result.Info, result.usage})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if failure == "cancelled" {
				cancel()
			} else {
				spy.panicPath = registry
			}
			err = d.DetectPlugins(ctx, &result)
			if failure == "panic" {
				if err == nil || result.Plugins != nil || result.evidence != nil {
					t.Fatalf("failed plugin scan must remain unreported: err=%v result=%+v", err, result)
				}
			} else {
				if err != nil || result.Plugins == nil {
					t.Fatalf("missing interrupted coverage: err=%v result=%+v", err, result)
				}
				for _, c := range result.Plugins.Contexts {
					if c.InstallationStatus == model.AgentScanStatusComplete || c.MarketplaceStatus == model.AgentScanStatusComplete {
						t.Fatalf("cancelled plugins reported complete: %+v", c)
					}
				}
			}
			after, err := json.Marshal([]any{result.Skills, result.Info, result.usage})
			if err != nil || string(after) != string(before) {
				t.Fatalf("plugin failure changed skills or usage: err=%v", err)
			}
		})
	}
}

func TestCodexPersonalCatalogAndDeclaredSkillRoot(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".codex")
	fs.addFile(filepath.Join(home, "config.toml"), "[plugins.'test-plugin@company']\nenabled = true\n")
	fs.addFile(filepath.Join(testHome, ".agents/plugins/marketplace.json"), `{"name":"company","plugins":[{"name":"test-plugin","source":"./test-plugin"}]}`)
	root := filepath.Join(home, "plugins/cache/company/test-plugin/local")
	fs.addFile(filepath.Join(root, ".codex-plugin/plugin.json"), `{"name":"test-plugin","skills":["./review","./missing"]}`)
	fs.addSkill(filepath.Join(root, "review"), "SKILL.md", validFrontmatter("review", "test"), nil)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if result.Plugins.PluginCount() != 1 {
		t.Fatalf("inventory = %+v", result.Plugins)
	}
	c := result.Plugins.Contexts[0]
	if len(c.Marketplaces) != 1 || c.Marketplaces[0].Source == nil || c.Marketplaces[0].Registered {
		t.Fatalf("discovered catalog = %+v", c.Marketplaces)
	}
	p := c.Plugins[0]
	if len(p.Components) != 2 || p.ComponentStatus != model.AgentScanStatusPartial {
		t.Fatalf("components = %+v", p)
	}
	for _, component := range p.Components {
		if component.Name == "review" && component.Skill == nil {
			t.Fatal("declared root skill was missed")
		}
		if component.Name == "missing" && component.Status != model.AgentScanStatusError {
			t.Fatal("missing declaration was treated as empty")
		}
	}
	data, err := json.Marshal(result.Plugins)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), ":null") {
		t.Fatalf("required array serialized as null: %s", data)
	}
}

func TestPluginEnvelopeBoundsKeepReferences(t *testing.T) {
	d := NewSkillsDetector(executor.NewMock())
	s := &pluginScan{d: d, goos: model.PlatformLinux, now: time.UnixMilli(1700000000000)}
	c := s.newContext(model.AgentCodex, "/home/test/.codex", "/home/test/.codex/plugins")
	for i := range maxMarketplaceObs + 1 {
		name := fmt.Sprintf("market-%03d", i)
		marketID := marketplaceID(c.ContextID, name)
		c.Marketplaces = append(c.Marketplaces, model.MarketplaceObservation{MarketplaceID: marketID, Name: name})
		p := newPlugin("test@"+name, "test", model.PluginInstallMarketplace, model.PluginScopeUser)
		p.MarketplaceID = marketID
		p.Source = &model.SourceLocator{Kind: model.PluginSourceGit, RequestedRef: strings.Repeat("x", maxPathBytes+1)}
		s.addPlugin(c, p)
	}
	result := s.finalizePluginScan([]*model.AgentPluginContext{c})
	got := result.Contexts[0]
	if len(got.Marketplaces) != maxMarketplaceObs || len(got.Plugins) != maxMarketplaceObs || got.InstallationStatus != model.AgentScanStatusPartial {
		t.Fatalf("bounds: markets=%d plugins=%d coverage=%s", len(got.Marketplaces), len(got.Plugins), got.InstallationStatus)
	}
	for _, p := range got.Plugins {
		if p.Source != nil || p.ComponentStatus != model.AgentScanStatusPartial {
			t.Fatal("unbounded source survived")
		}
	}
}

func TestClaudeMissingLSPAndMalformedCommand(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, "test-plugin")
	fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"test-plugin","lspServers":"./missing.json"}`)
	fs.addFile(filepath.Join(root, "commands/check.md"), "---\nallowed-tools: [\n---\nbody")
	fs.commit()
	d := NewSkillsDetector(m)
	definitions := 0
	s := &pluginScan{d: d, ctx: context.Background(), home: testHome, definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
	a := &claudeAdapter{s: s, gd: s.guarded(root)}
	p := newPlugin("test-plugin@company", "test-plugin", model.PluginInstallMarketplace, model.PluginScopeUser)
	p.InstallPath = root
	a.components(p, nil, nil)
	if len(p.Components) != 2 || p.ComponentStatus != model.AgentScanStatusPartial {
		t.Fatalf("components = %+v", p)
	}
	for _, c := range p.Components {
		if c.Status != model.AgentScanStatusError || c.Command != nil {
			t.Fatalf("invalid definition claimed success: %+v", c)
		}
	}
}

func TestPluginSnapshotStopsAfterSecondChange(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".codex")
	fs.addFile(filepath.Join(home, "config.toml"), "[plugins.'test-plugin@company']\nenabled = true\n")
	manifest := filepath.Join(home, "plugins/cache/company/test-plugin/local/.codex-plugin/plugin.json")
	fs.addFile(manifest, `{"name":"test-plugin"}`)
	fs.commit()
	exec := &changingPluginMetadata{Executor: m, path: manifest, continuous: true}
	result := NewSkillsDetector(exec).DetectAll(context.Background(), nil, nil)
	if result.Plugins.PluginCount() != 1 || exec.reads != 4 {
		t.Fatalf("retry: reads=%d plugins=%+v", exec.reads, result.Plugins)
	}
	c := result.Plugins.Contexts[0]
	if c.InstallationStatus != model.AgentScanStatusPartial || c.Plugins[0].ComponentStatus != model.AgentScanStatusPartial {
		t.Fatalf("mixed snapshot claimed complete: %+v", c)
	}
	found := false
	for _, err := range c.Errors {
		found = found || err.Code == model.AgentScanErrSourceChanged
	}
	if !found {
		t.Fatal("missing source_changed error")
	}
}

func TestLocalPluginMCPExamplesStayOutOfStandaloneInventory(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, "local-plugin")
	fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"test-plugin"}`)
	fs.commit()
	d := NewSkillsDetector(m)
	definitions := 0
	s := &pluginScan{d: d, ctx: context.Background(), home: testHome, definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
	a := &claudeAdapter{s: s, gd: s.guarded(root)}
	p := newPlugin("test-plugin@skills-dir", "test-plugin", model.PluginInstallDirectory, model.PluginScopeUser)
	p.InstallPath = root
	a.components(p, nil, nil)
	result := SkillsResult{evidence: s.evidence}
	wantEnterprise := []model.MCPConfigEnterprise{
		{ConfigSource: "project_mcp", ConfigPath: filepath.Join(testHome, "other-project/.mcp.json"), Vendor: "Project", ConfigContentBase64: "e30="},
		{ConfigSource: "project_mcp", ConfigPath: filepath.Join(root+"-project", ".mcp.json"), Vendor: "Project", ConfigContentBase64: "e30="},
	}
	wantCommunity := []model.MCPConfig{}
	for _, c := range wantEnterprise {
		wantCommunity = append(wantCommunity, model.MCPConfig{ConfigSource: c.ConfigSource, ConfigPath: c.ConfigPath, Vendor: c.Vendor})
	}
	pluginPath := filepath.Join(root, "examples/.mcp.json")
	enterprise := append([]model.MCPConfigEnterprise{{ConfigPath: pluginPath}}, wantEnterprise...)
	community := append([]model.MCPConfig{{ConfigPath: pluginPath}}, wantCommunity...)
	beforeEnterprise, beforeCommunity := slices.Clone(enterprise), slices.Clone(community)
	if got := result.ReconcilePluginMCP(enterprise); !reflect.DeepEqual(got, wantEnterprise) {
		t.Fatalf("standalone enterprise MCP changed: got=%+v want=%+v", got, wantEnterprise)
	}
	if got := result.ReconcilePluginMCPCommunity(community); !reflect.DeepEqual(got, wantCommunity) {
		t.Fatalf("standalone community MCP changed: got=%+v want=%+v", got, wantCommunity)
	}
	if !reflect.DeepEqual(enterprise, beforeEnterprise) || !reflect.DeepEqual(community, beforeCommunity) {
		t.Fatal("plugin reconciliation mutated the original MCP inventory")
	}
	if !reflect.DeepEqual((SkillsResult{}).ReconcilePluginMCP(enterprise), enterprise) || !reflect.DeepEqual((SkillsResult{}).ReconcilePluginMCPCommunity(community), community) {
		t.Fatal("unreported plugins changed the MCP inventory")
	}
}

func TestPluginMCPReconciliationPreservesConfiguredSources(t *testing.T) {
	root := filepath.Join(testHome, "local-plugin")
	config := filepath.Join(root, ".mcp.json")
	evidence := newPluginEvidence()
	evidence.owned[config] = true
	evidence.suppress(root)
	component := model.PluginComponent{Kind: model.PluginComponentMCP, Status: model.AgentScanStatusComplete, DefinitionPath: config, MCPConfig: &model.MCPConfigEnterprise{ConfigPath: config}}
	plugin := model.PluginObservation{ComponentStatus: model.AgentScanStatusComplete, Components: []model.PluginComponent{component}}
	result := SkillsResult{evidence: evidence, Plugins: &model.AgentPlugins{Contexts: []model.AgentPluginContext{{Plugins: []model.PluginObservation{plugin}}}}}
	sources := []string{"project_mcp"}
	for _, spec := range mcpConfigDefinitions {
		sources = append(sources, spec.SourceName)
	}
	for _, source := range sources {
		t.Run(source, func(t *testing.T) {
			enterprise := []model.MCPConfigEnterprise{{ConfigSource: source, ConfigPath: config, ConfigContentBase64: "e30="}}
			community := []model.MCPConfig{{ConfigSource: source, ConfigPath: config}}
			if got := result.ReconcilePluginMCP(enterprise); !reflect.DeepEqual(got, enterprise) {
				t.Fatalf("independent enterprise MCP changed: %+v", got)
			}
			if got := result.ReconcilePluginMCPCommunity(community); !reflect.DeepEqual(got, community) {
				t.Fatalf("independent community MCP changed: %+v", got)
			}
		})
	}
	for _, source := range []string{"discovered_mcp", "claude_plugin", "codex_plugin"} {
		t.Run(source, func(t *testing.T) {
			enterprise := []model.MCPConfigEnterprise{{ConfigSource: source, ConfigPath: config}}
			community := []model.MCPConfig{{ConfigSource: source, ConfigPath: config}}
			if got := result.ReconcilePluginMCP(enterprise); len(got) != 0 {
				t.Fatalf("plugin-owned walker finding retained: %+v", got)
			}
			if got := result.ReconcilePluginMCPCommunity(community); len(got) != 0 {
				t.Fatalf("plugin-owned community walker finding retained: %+v", got)
			}
		})
	}
}

func TestPluginMCPReconciliationKeepsUnrepresentedServers(t *testing.T) {
	root := filepath.Join(testHome, "plugins/cache/company/widgets/1.0.0")
	config := filepath.Join(root, ".mcp.json")
	t.Run("unregistered cache file", func(t *testing.T) {
		evidence := newPluginEvidence()
		evidence.suppress(filepath.Join(testHome, "plugins/cache"))
		result := SkillsResult{evidence: evidence}
		for _, source := range []string{"claude_plugin", "codex_plugin"} {
			if got := result.ReconcilePluginMCP([]model.MCPConfigEnterprise{{ConfigSource: source, ConfigPath: config}}); len(got) != 0 {
				t.Errorf("%s orphan cache server retained in enterprise inventory: %+v", source, got)
			}
			if got := result.ReconcilePluginMCPCommunity([]model.MCPConfig{{ConfigSource: source, ConfigPath: config}}); len(got) != 0 {
				t.Errorf("%s orphan cache server retained in community inventory: %+v", source, got)
			}
		}
	})
	for _, tc := range []struct {
		name, status                      string
		reported, component, wantRetained bool
	}{
		{name: "envelope omitted", wantRetained: true},
		{name: "component omitted", reported: true, status: model.AgentScanStatusPartial, wantRetained: true},
		{name: "some servers omitted", reported: true, component: true, status: model.AgentScanStatusPartial, wantRetained: true},
		{name: "all servers represented", reported: true, component: true, status: model.AgentScanStatusComplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			evidence := newPluginEvidence()
			evidence.owned[config] = true
			evidence.suppress(root)
			result := SkillsResult{evidence: evidence}
			if tc.reported {
				plugin := model.PluginObservation{ComponentStatus: tc.status}
				if tc.component {
					component := model.PluginComponent{Kind: model.PluginComponentMCP, Status: model.AgentScanStatusComplete, DefinitionPath: config, MCPConfig: &model.MCPConfigEnterprise{ConfigPath: config}}
					plugin.Components = []model.PluginComponent{component}
				}
				result.Plugins = &model.AgentPlugins{Contexts: []model.AgentPluginContext{{Plugins: []model.PluginObservation{plugin}}}}
			}
			for _, source := range []string{"claude_plugin", "discovered_mcp"} {
				enterprise := result.ReconcilePluginMCP([]model.MCPConfigEnterprise{{ConfigSource: source, ConfigPath: config}})
				community := result.ReconcilePluginMCPCommunity([]model.MCPConfig{{ConfigSource: source, ConfigPath: config}})
				if (len(enterprise) == 1) != tc.wantRetained || (len(community) == 1) != tc.wantRetained {
					t.Errorf("source %q: enterprise=%d community=%d, want retained=%t", source, len(enterprise), len(community), tc.wantRetained)
				}
			}
		})
	}
}

func TestClaudeAutoUpdateScalar(t *testing.T) {
	for _, tc := range []struct {
		name  string
		prefs []model.EnablementObservation
		want  *bool
	}{
		{name: "unset"},
		{name: "managed overrides project", prefs: []model.EnablementObservation{{Scope: model.PluginScopeSystem, Enabled: true}, {Scope: model.PluginScopeProject, Enabled: false}}, want: boolPtr(true)},
		{name: "user and project conflict", prefs: []model.EnablementObservation{{Scope: model.PluginScopeUser, Enabled: true}, {Scope: model.PluginScopeProject, Enabled: false}}},
		{name: "project preferences agree", prefs: []model.EnablementObservation{{Scope: model.PluginScopeProject, Enabled: false}, {Scope: model.PluginScopeLocal, Enabled: false}}, want: boolPtr(false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := autoUpdateScalar(tc.prefs); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("autoUpdateScalar() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestPluginStandaloneCommandOutputBound(t *testing.T) {
	m, fs := newPluginMock()
	for i := 0; i < maxNewDefinitions+1; i++ {
		fs.addFile(filepath.Join(testHome, ".claude", "commands", fmt.Sprintf("cmd-%04d.md", i)), "Safe inert text.")
	}
	fs.commit()
	r := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	t.Logf("returned=%d configured-definition-cap=%d coverage=%s", len(r.Skills), maxNewDefinitions, r.Info.CommandsStatus)
	if len(r.Skills) != maxNewDefinitions || r.Info.CommandsStatus != model.AgentScanStatusPartial {
		t.Fatalf("unbounded command rows: got %d, cap %d", len(r.Skills), maxNewDefinitions)
	}
}

func TestPluginDeclaredSymlinkOutsidePlugin(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "plugin")
	outside := filepath.Join(home, "unrelated")
	for _, dir := range []string{root, outside} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "SKILL.md"), []byte("---\nname: unrelated\ndescription: unrelated private skill\n---\nbody"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "mcp.json"), []byte(`{"mcpServers":{"unrelated":{"command":"dummy"}}}`), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "external")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	d := NewSkillsDetector(executor.NewReal())
	definitions := 0
	s := &pluginScan{d: d, ctx: context.Background(), home: home, memo: map[string]*skillScan{}, definitions: &definitions, evidence: newPluginEvidence()}
	p := newPlugin("test@catalog", "test", model.PluginInstallMarketplace, model.PluginScopeUser)
	p.InstanceID = "test"
	r := &pluginRootScan{s: s, gd: s.guarded(root), p: p, root: root, attr: nestedAttr{agent: model.AgentClaudeCode}}
	r.skillComponent(link, "external", "external", "test:external")
	r.mcpFileComponents(filepath.Join(link, "mcp.json"), "external/mcp.json", true)
	s.commands = map[string]commandMeta{filepath.Join(link, "SKILL.md"): {hash: "previously-read"}}
	r.commandComponent(filepath.Join(link, "SKILL.md"), "external/SKILL.md", "SKILL", "/test:SKILL")
	if len(p.Components) != 3 || p.ComponentStatus == model.AgentScanStatusComplete {
		t.Fatalf("escaped definitions must retain failed identities: %+v", p)
	}
	for _, c := range p.Components {
		t.Logf("kind=%s status=%s name=%s resolved=%s", c.Kind, c.Status, c.Name, c.ResolvedDefinitionPath)
		if c.Skill != nil || c.MCPConfig != nil || c.Command != nil {
			t.Errorf("read definition outside plugin via in-home symlink: %s", c.Kind)
		}
	}
}

type pluginRefusingStat struct {
	executor.Executor
	path string
}

func (e pluginRefusingStat) GuardedFiles([]string, func(string) string, int64) executor.Executor {
	return e
}

func (e pluginRefusingStat) Stat(p string) (os.FileInfo, error) {
	if p == e.path {
		return nil, os.ErrPermission
	}
	return e.Executor.Stat(p)
}

func TestPluginDefaultSkillRootRefusal(t *testing.T) {
	for _, provider := range []string{"claude", "codex"} {
		t.Run(provider, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, "test-plugin")
			fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"test-plugin"}`)
			fs.commit()
			d := NewSkillsDetector(m)
			gd := *d
			gd.exec = pluginRefusingStat{Executor: m, path: filepath.Join(root, "skills")}
			n := 0
			s := &pluginScan{d: d, ctx: context.Background(), memo: map[string]*skillScan{}, definitions: &n, evidence: newPluginEvidence()}
			p := newPlugin("test-plugin@company", "test-plugin", model.PluginInstallMarketplace, model.PluginScopeUser)
			p.InstallPath = root
			if provider == "claude" {
				a := claudeAdapter{s: s, gd: &gd}
				a.components(p, nil, nil)
			} else {
				a := codexAdapter{s: s, gd: &gd}
				a.components(p)
			}
			if p.ComponentStatus == model.AgentScanStatusComplete {
				t.Fatalf("unreadable skills root returned COMPLETE with %d components", len(p.Components))
			}
		})
	}
}

func TestPluginInlineCatalogLayers(t *testing.T) {
	m, _ := newPluginMock()
	d := NewSkillsDetector(m)
	s := &pluginScan{d: d, ctx: context.Background()}
	c := s.newContext(model.AgentClaudeCode, "/home/test/.claude", "/home/test/.claude/plugins")
	a := claudeAdapter{s: s, gd: d, c: c, pluginRoot: "/home/test/.claude/plugins", markets: map[string]*claudeMarket{}}
	for _, layer := range []struct{ scope, version string }{{model.PluginScopeUser, "1.0.0"}, {model.PluginScopeProject, "2.0.0"}} {
		a.layers = append(a.layers, claudeSettingsLayer{scope: layer.scope, path: "/settings/" + layer.scope, ok: true, marketplaceKey: "extraKnownMarketplaces", marketplaces: map[string]claudeSettingsMarketplace{"company": {Source: claudeSourceSpec{Source: "settings", Plugins: []claudeCatalogEntry{{Name: "test-plugin", Version: layer.version, Source: json.RawMessage(`"./plugin"`)}}}}}})
	}
	a.readMarketplaces()
	market := a.markets["company"]
	if c.MarketplaceStatus == model.AgentScanStatusComplete || market.catalogError == "" || len(market.entries) != 0 || market.obs.Source != nil {
		t.Fatalf("conflicting scoped catalogs must remain unresolved: %+v", market)
	}
}

func TestPluginSkillCallableUsesFrontmatterName(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, "test-plugin")
	fs.addSkill(filepath.Join(root, "skills/folder"), "SKILL.md", validFrontmatter("native-name", "test"), nil)
	fs.commit()
	d := NewSkillsDetector(m)
	n := 0
	s := &pluginScan{d: d, ctx: context.Background(), memo: map[string]*skillScan{}, definitions: &n, evidence: newPluginEvidence()}
	p := newPlugin("test-plugin@company", "test-plugin", model.PluginInstallMarketplace, model.PluginScopeUser)
	r := pluginRootScan{s: s, gd: d, p: p, root: root, attr: nestedAttr{agent: model.AgentClaudeCode}}
	r.skillComponent(filepath.Join(root, "skills/folder"), "skills/folder", "folder", "test-plugin:folder")
	if len(p.Components) != 1 {
		t.Fatalf("components: %+v", p.Components)
	}
	c := p.Components[0]
	if c.CallableNames[0] != "test-plugin:native-name" {
		t.Fatalf("nested skill name %q but callable %q", c.Skill.SkillName, c.CallableNames[0])
	}
}

func TestPluginCatalogFailureProtectsComponents(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	m.SetEnv("CLAUDE_CONFIG_DIR", home)
	root := filepath.Join(home, "plugins/cache/company/test-plugin/1.0.0")
	catalog := filepath.Join(home, "plugins/marketplaces/company")
	reg, _ := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{"test-plugin@company": []any{map[string]any{"scope": "user", "installPath": root, "version": "1.0.0"}}}})
	known, _ := json.Marshal(map[string]any{"company": map[string]any{"source": map[string]any{"source": "git", "url": "https://example.com/market.git"}, "installLocation": catalog}})
	fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), string(reg))
	fs.addFile(filepath.Join(home, "plugins/known_marketplaces.json"), string(known))
	fs.addFile(filepath.Join(catalog, claudeCatalogRel), `{"name":`)
	fs.addFile(filepath.Join(root, "README.md"), "manifestless plugin")
	fs.addFile(filepath.Join(home, "skills", "unrelated", claudeManifestRel), `{ "name": "unrelated" }`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	found := map[string]bool{}
	for _, c := range result.Plugins.Contexts {
		if c.Agent == model.AgentClaudeCode {
			for _, p := range c.Plugins {
				found[p.Name] = true
				if (p.Name == "test-plugin" && p.ComponentStatus == model.AgentScanStatusComplete) || (p.Name == "unrelated" && p.ComponentStatus != model.AgentScanStatusComplete) {
					t.Fatalf("catalog=%s; plugin components=%s/%d", c.MarketplaceStatus, p.ComponentStatus, len(p.Components))
				}
			}
		}
	}
	if !found["test-plugin"] || !found["unrelated"] {
		t.Fatalf("missing fixture plugins: %v", found)
	}
}

func TestPluginMarketplaceRegistryFailureProtectsComponents(t *testing.T) {
	for _, tc := range []struct {
		name, contents, code string
		refused              bool
	}{
		{name: "malformed", contents: `{"company":`, code: model.AgentScanErrParseFailed},
		{name: "null", contents: `null`, code: model.AgentScanErrParseFailed},
		{name: "unreadable", contents: `{}`, code: model.AgentScanErrReadFailed, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			home := filepath.Join(testHome, ".claude")
			registryPath := filepath.Join(home, "plugins", claudeKnownMarketplaces)
			installations := map[string][]claudeRegistryRecord{}
			for _, name := range []string{"dependent", "independent"} {
				root := filepath.Join(home, "plugins/cache", name, name, "1.0.0")
				installations[name+"@"+name] = []claudeRegistryRecord{{Scope: "user", InstallPath: root}}
				fs.addFile(filepath.Join(root, "README.md"), "manifestless plugin")
			}
			registry, err := json.Marshal(map[string]any{"version": 2, "plugins": installations})
			if err != nil {
				t.Fatal(err)
			}
			fs.addFile(filepath.Join(home, "plugins", claudeInstalledRegistry), string(registry))
			fs.addFile(registryPath, tc.contents)
			fs.addFile(filepath.Join(home, "settings.json"), `{"extraKnownMarketplaces":{"independent":{"source":{"source":"settings","plugins":[{"name":"independent","source":"./","lspServers":{"test":{"command":"unused"}}}]}}}}`)
			fs.addFile(filepath.Join(home, "skills/unrelated", claudeManifestRel), `{"name":"unrelated"}`)
			fs.commit()
			var exec executor.Executor = m
			if tc.refused {
				exec = pluginRefusingStat{Executor: m, path: registryPath}
			}
			result := NewSkillsDetector(exec).DetectAll(context.Background(), nil, nil)
			if result.Plugins.PluginCount() != 3 {
				t.Fatalf("missing plugins: %+v", result.Plugins)
			}
			for _, context := range result.Plugins.Contexts {
				if context.Agent != model.AgentClaudeCode {
					continue
				}
				if context.MarketplaceStatus != model.AgentScanStatusError || context.InstallationStatus != model.AgentScanStatusComplete {
					t.Fatalf("incorrect registry coverage: %+v", context)
				}
				for _, plugin := range context.Plugins {
					if plugin.Name != "dependent" {
						if plugin.ComponentStatus != model.AgentScanStatusComplete {
							t.Fatalf("independent evidence degraded: %+v", plugin)
						}
						if plugin.Name == "independent" && len(plugin.Components) != 1 {
							t.Fatalf("independent catalog lost: %+v", plugin)
						}
						continue
					}
					if plugin.ComponentStatus != model.AgentScanStatusPartial || len(plugin.Components) != 0 || plugin.Installed == nil || !*plugin.Installed {
						t.Fatalf("failed registry yielded authoritative components: %+v", plugin)
					}
					if len(plugin.Errors) != 1 || plugin.Errors[0].Code != tc.code || plugin.Errors[0].SourcePath != registryPath {
						t.Fatalf("registry failure evidence missing: %+v", plugin.Errors)
					}
				}
			}
		})
	}
}

func TestPluginProjectLimitMustDowngradeCommandCoverage(t *testing.T) {
	m, fs := newPluginMock()
	var projects []string
	for i := 0; i <= maxProjects; i++ {
		p := filepath.Join(testHome, fmt.Sprintf("repo-%03d", i))
		projects = append(projects, p)
		fs.mkdir(p)
	}
	fs.addFile(filepath.Join(projects[maxProjects], ".claude/commands/check.md"), "Review this project.")
	fs.addFile(filepath.Join(testHome, ".claude/settings.json"), "{}")
	fs.commit()
	got := NewSkillsDetector(m).DetectAll(context.Background(), projects, nil)
	if !got.Info.Truncated {
		t.Fatal("setup: expected project discovery cap")
	}
	if got.Info.CommandsStatus == model.AgentScanStatusComplete {
		t.Fatalf("omitted a known project with commands but commands_status=%s, projects=%d, commands=%d", got.Info.CommandsStatus, got.Info.ProjectsScanned, len(got.Skills))
	}
	if got.Plugins == nil {
		t.Fatal("missing plugin context")
	}
	for _, c := range got.Plugins.Contexts {
		if c.InstallationStatus == model.AgentScanStatusComplete || c.MarketplaceStatus == model.AgentScanStatusComplete {
			t.Fatalf("partial project discovery became authoritative in the plugin phase: %+v", c)
		}
	}
}

func TestPluginOversizeStateMustDowngradeSkillsAndCommands(t *testing.T) {
	m, fs := newPluginMock()
	project := filepath.Join(testHome, "only-registered-project")
	body, _ := json.Marshal(map[string]any{"projects": map[string]any{project: map[string]any{}}, "other": strings.Repeat("x", maxJSONConfigBytes)})
	fs.addFile(filepath.Join(testHome, ".claude.json"), string(body))
	fs.addSkill(filepath.Join(project, ".claude/skills/check"), "SKILL.md", validFrontmatter("check", "Check this"), nil)
	fs.addFile(filepath.Join(project, ".claude/commands/other.md"), "Check this.")
	fs.commit()
	got := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if got.usage == nil || got.usage.Sources[0].Status != model.AgentScanStatusError {
		t.Fatal("setup: expected capped state read")
	}
	if !got.Info.Truncated || got.Info.CommandsStatus == model.AgentScanStatusComplete {
		t.Fatalf("unread project registry yielded authoritative discovery: truncated=%t commands_status=%s projects=%d skills=%d", got.Info.Truncated, got.Info.CommandsStatus, got.Info.ProjectsScanned, len(got.Skills))
	}
}

func TestClaudeStateIndependentCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, state               string
		partialProjects, badUsage bool
	}{
		{"valid", `{"projects":{"/Users/testuser/repo":{}},"skillUsage":{}}`, false, false},
		{"bad usage", `{"projects":{"/Users/testuser/repo":{}},"skillUsage":42}`, false, true},
		{"bad projects", `{"projects":42,"skillUsage":{}}`, true, false},
		{"null projects", `{"projects":null,"skillUsage":{}}`, true, false},
		{"bad file", `{`, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			fs.addFile(filepath.Join(testHome, ".claude.json"), tc.state)
			fs.addSkill(filepath.Join(testHome, "repo/.claude/skills/check"), "SKILL.md", validFrontmatter("check", "test"), nil)
			fs.addFile(filepath.Join(testHome, "repo/.claude/commands/run.md"), "Run this.")
			fs.commit()
			got := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
			if got.Info.Truncated != tc.partialProjects || (got.Info.CommandsStatus != model.AgentScanStatusComplete) != tc.partialProjects {
				t.Fatalf("project coverage: %+v", got.Info)
			}
			if !tc.partialProjects && (got.Info.ProjectsScanned != 1 || len(got.Skills) != 2) {
				t.Fatalf("project definitions lost: %+v", got)
			}
			if got.usage == nil || (got.usage.Sources[0].Status == model.AgentScanStatusError) != tc.badUsage {
				t.Fatalf("usage coverage: %+v", got.usage)
			}
		})
	}
}

func TestOrdinarySkillLimitPreservesCommandCoverage(t *testing.T) {
	m, fs := newPluginMock()
	for i := 0; i <= maxSkillsPerRoot; i++ {
		fs.addSkill(filepath.Join(testHome, ".claude/skills", fmt.Sprintf("skill-%04d", i)), "SKILL.md", validFrontmatter("check", "test"), nil)
	}
	fs.addFile(filepath.Join(testHome, ".claude/commands/run.md"), "Run this.")
	fs.commit()
	got := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if !got.Info.Truncated || got.Info.CommandsStatus != model.AgentScanStatusComplete {
		t.Fatalf("unrelated coverage coupled: %+v", got.Info)
	}
}

func TestPluginSharedPayloadSnapshot(t *testing.T) {
	m, fs := newPluginMock()
	home := filepath.Join(testHome, ".claude")
	root := filepath.Join(home, "plugins/cache/company/test-plugin/1.0.0")
	registry, err := json.Marshal(map[string]any{"version": 2, "plugins": map[string]any{"test-plugin@company": []any{
		map[string]any{"scope": "user", "installPath": root},
		map[string]any{"scope": "project", "projectPath": filepath.Join(testHome, "repo"), "installPath": root},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	fs.addFile(filepath.Join(home, "plugins/installed_plugins.json"), string(registry))
	fs.addFile(filepath.Join(root, claudeManifestRel), `{"name":"test-plugin"}`)
	fs.addFile(filepath.Join(root, claudeMCPFile), `{"mcpServers":{"test":{"command":"test"}}}`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if result.Plugins.PluginCount() != 2 {
		t.Fatalf("shared installation missing: %+v", result.Plugins)
	}
	for _, context := range result.Plugins.Contexts {
		if context.InstallationStatus != model.AgentScanStatusComplete {
			t.Fatalf("unchanged shared payload treated as changing: %+v", context)
		}
		for _, plugin := range context.Plugins {
			if plugin.ComponentStatus != model.AgentScanStatusComplete || len(plugin.Components) != 1 {
				t.Fatalf("shared payload incomplete: %+v", plugin)
			}
		}
	}
}

func TestPluginSkillUsageAssociation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		qualified bool
		duplicate bool
		command   bool
		want      string
		count     int64
	}{
		{"qualified", true, false, false, "available", 3},
		{"bare", false, false, false, "available", 8},
		{"duplicate namespace", true, true, false, "ambiguous", 0},
		{"command", true, false, true, "available", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			component := model.PluginComponent{Kind: "skill", Name: "review", RelativePath: "skills/review/SKILL.md", CallableNames: []string{"widgets:review"}, Skill: &model.AgentSkill{SkillName: "review"}}
			if tc.command {
				component.Kind = "command"
				component.Skill = nil
				component.Command = &model.AgentCommandDefinition{Name: "review"}
			}
			plugin := model.PluginObservation{Name: "widgets", NativeID: "widgets", MarketplaceID: "market-one", Components: []model.PluginComponent{component}}
			counters := []skillUsageCounter{{RawKey: "review", RecordedUses: 8}}
			if tc.qualified {
				counters = append(counters, skillUsageCounter{RawKey: "widgets:review", RecordedUses: 3})
			}
			result := SkillsResult{Plugins: &model.AgentPlugins{Contexts: []model.AgentPluginContext{{Agent: model.AgentClaudeCode, Plugins: []model.PluginObservation{plugin}}}}, usage: &skillUsageObservations{CollectedAtMs: 100, Sources: []skillUsageSource{{SourceID: "source", Counters: counters}}}}
			if tc.duplicate {
				other := plugin
				other.MarketplaceID = "market-two"
				other.Components = []model.PluginComponent{{Kind: "skill", Name: "review", RelativePath: component.RelativePath, CallableNames: component.CallableNames, Skill: &model.AgentSkill{SkillName: "review"}}}
				result.Plugins.Contexts[0].Plugins = append(result.Plugins.Contexts[0].Plugins, other)
			}
			associateSkillUsage(&result)
			usage := component.Skill
			var snapshot *model.SkillUsage
			if usage != nil {
				snapshot = usage.Usage
			} else {
				snapshot = component.Command.Usage
			}
			if snapshot == nil || snapshot.Availability != tc.want {
				t.Fatalf("usage=%+v, want %s", snapshot, tc.want)
			}
			if tc.want == "available" && (snapshot.RecordedUses == nil || *snapshot.RecordedUses != tc.count) {
				t.Fatalf("wrong selected counter: %+v", snapshot)
			}
			if tc.want == "ambiguous" && snapshot.RecordedUses != nil {
				t.Fatal("ambiguous name received a counter")
			}
		})
	}
}

func TestPluginSkillUsageStandaloneZeroAndCollision(t *testing.T) {
	result := SkillsResult{Skills: []model.AgentSkill{{Agent: model.AgentClaudeCode, SkillName: "review", SkillMDPath: "/home/test/.claude/skills/review/SKILL.md"}, {Agent: model.AgentCodex, SkillName: "review", SkillMDPath: "/home/test/.agents/skills/review/SKILL.md"}},
		usage: &skillUsageObservations{CollectedAtMs: 100, Sources: []skillUsageSource{{SourceID: "source", Counters: []skillUsageCounter{{RawKey: "review", RecordedUses: 0}}}}}}
	associateSkillUsage(&result)
	if u := result.Skills[0].Usage; u == nil || u.RecordedUses == nil || *u.RecordedUses != 0 {
		t.Fatalf("explicit zero lost: %+v", u)
	}
	if result.Skills[1].Usage != nil {
		t.Fatal("Codex inherited Claude usage")
	}
	result.Skills = append(result.Skills, model.AgentSkill{Agent: model.AgentClaudeCode, SkillName: "review", DefinitionKind: "command", DefinitionPath: "/home/test/.claude/commands/review.md"})
	associateSkillUsage(&result)
	for _, i := range []int{0, 2} {
		if u := result.Skills[i].Usage; u == nil || u.Availability != "ambiguous" || u.RecordedUses != nil {
			t.Fatalf("collision attributed: %+v", u)
		}
	}
	result.usage.Sources = nil
	associateSkillUsage(&result)
	if result.Skills[0].Usage.Availability != "unavailable" {
		t.Fatal("failed source inferred a count")
	}
}

func copilotContext(t *testing.T, result SkillsResult) model.AgentPluginContext {
	t.Helper()
	if result.Plugins != nil {
		for _, c := range result.Plugins.Contexts {
			if c.Agent == model.AgentCopilot {
				return c
			}
		}
	}
	t.Fatal("missing Copilot context")
	return model.AgentPluginContext{}
}

func TestCopilotRecordedInstallComponents(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".copilot")
	payload := filepath.Join(root, "installed-plugins", "_direct", "release-checks")
	record := fmt.Sprintf(`{"name":"release-checks","marketplace":"","cache_path":%q,"version":"1.0.0","installed_at":"2026-10-05T00:00:00Z","enabled":false,"source":{"source":"local","path":%q}}`, payload, filepath.Join(testHome, "source"))
	fs.addFile(filepath.Join(root, "config.json"), "// Generated state\n{\"installedPlugins\":["+record+",null]}")
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"release-checks","skills":["custom"],"mcpServers":{"loser":{"url":"https://inline.example/mcp"}}}`)
	fs.addFile(filepath.Join(payload, "skills/ignored/SKILL.md"), validFrontmatter("ignored", "Ignored default"))
	fs.addFile(filepath.Join(payload, "custom/check/SKILL.md"), validFrontmatter("declared-check", "Check releases"))
	fs.addFile(filepath.Join(payload, "agents/reviewer.agent.md"), "---\nname: Display name\ndescription: Review a release\nmcp-servers:\n  'agent/docs~v1':\n    type: http\n    url: https://agent.example/mcp\n    headers:\n      Authorization: FAKE_SECRET_SENTINEL\n---\nPROMPT_MUST_NOT_LEAVE_DEVICE\n")
	fs.addFile(filepath.Join(payload, ".mcp.json"), `{"mcpServers":{"winner":{"type":"http","url":"https://docs.example/mcp","env":{"TOKEN":"FAKE_SECRET_SENTINEL"}},"invalid":42}}`)
	fs.addFile(filepath.Join(payload, ".github/mcp.json"), `{"mcpServers":{"loser":{"url":"https://github.example/mcp"}}}`)
	fs.addFile(filepath.Join(root, "installed-plugins/orphan/.plugin/plugin.json"), `{"name":"orphan"}`)
	fs.commit()
	versions := AgentVersions([]model.AITool{{Name: "github-copilot-cli", Version: "1.0.91"}})
	c := copilotContext(t, NewSkillsDetector(m).WithAgentVersions(versions).DetectAll(context.Background(), nil, nil))
	if c.AgentVersion != "1.0.91" {
		t.Fatal("existing CLI version was not mapped to Copilot")
	}
	if c.InstallationStatus == model.AgentScanStatusComplete || len(c.Plugins) != 1 {
		t.Fatalf("registry siblings: %+v", c)
	}
	p := c.Plugins[0]
	if p.Installed == nil || !*p.Installed || p.FilesPresent == nil || !*p.FilesPresent || p.ConfiguredEnabled == nil || *p.ConfiguredEnabled || p.EffectiveEnabled != nil || p.InstalledAtMs == nil {
		t.Fatalf("installation observations: %+v", p)
	}
	if p.SourcePath != filepath.Join(testHome, "source") || p.ComponentStatus == model.AgentScanStatusComplete || len(p.Components) != 4 {
		t.Fatalf("components: %+v", p)
	}
	found := map[string]bool{}
	for _, component := range p.Components {
		found[component.Name] = true
		if component.Skill != nil && (component.Skill.Agent != model.AgentCopilot || component.Skill.Source != "copilot_plugin" || component.Skill.Usage != nil || len(component.CallableNames) != 0) {
			t.Fatalf("skill attribution: %+v", component)
		}
		if component.Name == "agent/docs~v1" && component.DeclarationPointer != "/mcp-servers/agent~1docs~0v1" {
			t.Fatalf("agent pointer: %+v", component)
		}
		if component.MCPConfig != nil {
			body, err := base64.StdEncoding.DecodeString(component.MCPConfig.ConfigContentBase64)
			if err != nil || strings.Contains(string(body), "FAKE_SECRET_SENTINEL") || component.MCPConfig.ConfigSource != "copilot_plugin" {
				t.Fatalf("MCP content: %s", body)
			}
		}
	}
	for _, name := range []string{"declared-check", "reviewer", "winner", "agent/docs~v1"} {
		if !found[name] {
			t.Errorf("missing %s", name)
		}
	}
	body, _ := json.Marshal(c)
	if strings.Contains(string(body), "PROMPT_MUST_NOT_LEAVE_DEVICE") || strings.Contains(string(body), "FAKE_SECRET_SENTINEL") {
		t.Fatal("private contents leaked")
	}
}

func TestCopilotCanonicalStateAndMissingPayload(t *testing.T) {
	for _, tc := range []struct {
		name, state string
		count       int
		complete    bool
	}{
		{"empty", `{"installedPlugins":[]}`, 0, true},
		{"canonical invalid beats alias", `{"installedPlugins":{},"installed_plugins":[{"name":"old","marketplace":""}]}`, 0, false},
		{"canonical null beats alias", `{"installedPlugins":null,"installed_plugins":[{"name":"old","marketplace":""}]}`, 0, false},
		{"malformed", `{`, 0, false},
		{"legacy", `{"installed_plugins":[{"name":"legacy","marketplace":""}]}`, 1, false},
		{"missing payload", fmt.Sprintf(`{"installedPlugins":[{"name":"missing","marketplace":"","cache_path":%q}]}`, filepath.Join(testHome, "missing")), 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			fs.addFile(filepath.Join(testHome, ".copilot/config.json"), tc.state)
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			if len(c.Plugins) != tc.count || (c.InstallationStatus == model.AgentScanStatusComplete) != tc.complete {
				t.Fatalf("coverage: %+v", c)
			}
			for _, p := range c.Plugins {
				if p.ComponentStatus == model.AgentScanStatusComplete || len(p.Components) != 0 {
					t.Fatalf("missing payload complete: %+v", p)
				}
			}
		})
	}
}

func TestCopilotLiveSelectionAndProjectPreferences(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(fmt.Sprint(enabled), func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			catalog := filepath.Join(testHome, "catalog")
			project := filepath.Join(testHome, "project")
			fs.addFile(filepath.Join(root, "config.json"), `{"installedPlugins":[]}`)
			fs.addFile(filepath.Join(project, ".github/copilot/settings.json"), fmt.Sprintf(`{"extraKnownMarketplaces":{"engineering":{"source":{"source":"directory","path":%q}}},"enabledPlugins":{"review@engineering":%t}}`, catalog, enabled))
			fs.addFile(filepath.Join(catalog, "marketplace.json"), `{"name":"engineering","owner":{"name":"Example Engineering"},"plugins":[{"name":"review","source":"./plugins/review"},{"name":"unselected","source":"./plugins/unused"}]}`)
			fs.addFile(filepath.Join(catalog, "plugins/review/.plugin/plugin.json"), `{"name":"review"}`)
			fs.addFile(filepath.Join(catalog, "plugins/review/skills/check/SKILL.md"), validFrontmatter("check", "Check releases"))
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil))
			if len(c.Plugins) != 1 || c.InstallationStatus != model.AgentScanStatusComplete {
				t.Fatalf("live discovery: %+v", c)
			}
			p := c.Plugins[0]
			if p.Scope != model.PluginScopeProject || p.ProjectPath != project || p.InstallationEvidence != model.PluginEvidenceLocalConfig || p.ConfiguredEnabled == nil || *p.ConfiguredEnabled != enabled || p.EffectiveEnabled != nil || len(p.Components) != 1 {
				t.Fatalf("live selection: %+v", p)
			}
		})
	}
}

func TestCopilotManifestPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name, rootManifest, legacy, mcp string
		count                           int
		format                          string
	}{
		{"portable 1.1", `{"$schema":"https://agent-plugins.org/schemas/1.1.0/plugin.schema.json","name":"portable","version":"1.0.0"}`, `{"name":"legacy","skills":"custom"}`, `{"$schema":"https://agent-plugins.org/schemas/1.1.0/mcp.schema.json","mcpServers":{"docs":{"type":"streamable-http","url":"https://docs.example/mcp"},"events":{"type":"sse","url":"https://docs.example/events"}}}`, 3, model.PluginManifestPortable},
		{"unknown portable", `{"$schema":"https://agent-plugins.org/schemas/9.0.0/plugin.schema.json","name":"future"}`, `{"name":"legacy"}`, "", 0, ""},
		{"malformed root", `{`, `{"name":"legacy"}`, "", 0, ""},
		{"legacy priority", `{"name":"root","skills":"custom"}`, `{"name":"preferred"}`, "", 1, model.PluginManifestCopilot},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			payload := filepath.Join(root, "installed-plugins/fixture")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"fixture","marketplace":"","cache_path":%q}]}`, payload))
			fs.addFile(filepath.Join(payload, "plugin.json"), tc.rootManifest)
			fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), tc.legacy)
			fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check releases"))
			if tc.mcp != "" {
				fs.addFile(filepath.Join(payload, "mcp.json"), tc.mcp)
			}
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			p := c.Plugins[0]
			if len(p.Components) != tc.count || p.ManifestFormat != tc.format {
				t.Fatalf("manifest selection: %+v", p)
			}
			if tc.count == 0 && p.ComponentStatus == model.AgentScanStatusComplete {
				t.Fatal("invalid preferred manifest reported complete")
			}
		})
	}
}

func TestCopilotSameNameOrigins(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".copilot")
	var records []map[string]any
	for _, suffix := range []string{"one", "two"} {
		payload := filepath.Join(root, "installed-plugins", suffix)
		records = append(records, map[string]any{"name": "same", "marketplace": "", "cache_path": payload, "source": map[string]string{"source": "local", "path": filepath.Join(testHome, "sources", suffix)}})
		fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"same"}`)
	}
	data, _ := json.Marshal(map[string]any{"installedPlugins": records})
	fs.addFile(filepath.Join(root, "config.json"), string(data))
	fs.commit()
	c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
	if len(c.Plugins) != 2 || c.Plugins[0].InstanceID == c.Plugins[1].InstanceID {
		t.Fatalf("origins merged: %+v", c)
	}
}

func TestCopilotRoots(t *testing.T) {
	m := executor.NewMock()
	m.SetEnv("COPILOT_HOME", filepath.Join(testHome, "custom"))
	m.SetGOOS(model.PlatformDarwin)
	if got := copilotCacheRoot(m, testHome); got != filepath.Join(testHome, "Library/Caches/copilot") {
		t.Fatalf("config override moved cache: %s", got)
	}
	for _, goos := range []string{model.PlatformLinux, model.PlatformDarwin, model.PlatformWindows} {
		m.SetGOOS(goos)
		m.SetEnv("COPILOT_CACHE_HOME", filepath.Join(testHome, "cache"))
		if got := copilotCacheRoot(m, testHome); got != filepath.Join(testHome, "cache") {
			t.Fatalf("%s cache override: %s", goos, got)
		}
	}
	m.SetEnv("COPILOT_HOME", "relative")
	if got := copilotConfigRoot(m, testHome); got != filepath.Join(testHome, ".copilot") {
		t.Fatalf("relative root accepted: %s", got)
	}
}

func TestCopilotEscapingSkillLink(t *testing.T) {
	if runtime.GOOS == model.PlatformWindows {
		t.Skip("symlink creation requires privileges")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, ".copilot")
	payload := filepath.Join(root, "installed-plugins/test")
	for _, dir := range []string{filepath.Join(payload, ".plugin"), filepath.Join(home, "unrelated/check")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for file, body := range map[string]string{filepath.Join(root, "config.json"): fmt.Sprintf(`{"installedPlugins":[{"name":"test","marketplace":"","cache_path":%q}]}`, payload), filepath.Join(payload, ".plugin/plugin.json"): `{"name":"test"}`, filepath.Join(home, "unrelated/check/SKILL.md"): validFrontmatter("unrelated", "Unrelated skill")} {
		if err := os.WriteFile(file, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(home, "unrelated"), filepath.Join(payload, "skills")); err != nil {
		t.Fatal(err)
	}
	d := NewSkillsDetector(executor.NewReal())
	definitions := 0
	s := &pluginScan{d: d, ctx: context.Background(), home: home, goos: runtime.GOOS, memo: map[string]*skillScan{}, definitions: &definitions, evidence: newPluginEvidence()}
	c := s.detectCopilot()
	if c == nil || len(c.Plugins) != 1 || c.Plugins[0].ComponentStatus == model.AgentScanStatusComplete || len(c.Plugins[0].Components) != 0 {
		t.Fatalf("escaping link: %+v", c)
	}
}

func TestCopilotFailedCatalogProtectsRecordedComponents(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".copilot")
	catalog := filepath.Join(testHome, "catalog")
	payload := filepath.Join(root, "installed-plugins/test")
	fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"test","marketplace":"engineering","cache_path":%q}]}`, payload))
	fs.addFile(filepath.Join(root, "settings.json"), fmt.Sprintf(`{"extraKnownMarketplaces":{"engineering":{"source":{"source":"directory","path":%q}}}}`, catalog))
	fs.addFile(filepath.Join(catalog, "marketplace.json"), `{`)
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"test"}`)
	fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check releases"))
	fs.commit()
	c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
	if len(c.Plugins) != 1 || len(c.Plugins[0].Components) != 1 || c.Plugins[0].ComponentStatus == model.AgentScanStatusComplete {
		t.Fatalf("failed catalog gave complete component coverage: %+v", c)
	}
}

func TestCopilotInvalidLivePayloadIsNotInstalled(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".copilot")
	catalog := filepath.Join(testHome, "catalog")
	fs.addFile(filepath.Join(root, "settings.json"), fmt.Sprintf(`{"extraKnownMarketplaces":{"engineering":{"source":{"source":"directory","path":%q}}},"enabledPlugins":{"test@engineering":false}}`, catalog))
	fs.addFile(filepath.Join(catalog, "marketplace.json"), `{"name":"engineering","owner":{"name":"Example Engineering"},"plugins":[{"name":"test","source":"./plugins/test"}]}`)
	fs.addFile(filepath.Join(catalog, "plugins/test/.plugin/plugin.json"), `{`)
	fs.commit()
	c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
	if len(c.Plugins) != 0 || c.InstallationStatus == model.AgentScanStatusComplete {
		t.Fatalf("invalid payload invented installation: %+v", c)
	}
}

func TestCopilotNativeRootSkillFallback(t *testing.T) {
	for _, tc := range []struct {
		name, manifest string
		skillsDir      bool
		count          int
	}{
		{"no skills directory", `{"name":"fixture"}`, false, 1},
		{"empty skills directory", `{"name":"fixture"}`, true, 0},
		{"explicit missing override", `{"name":"fixture","skills":"missing"}`, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			payload := filepath.Join(root, "installed-plugins/fixture")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"fixture","marketplace":"","cache_path":%q}]}`, payload))
			fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), tc.manifest)
			fs.addFile(filepath.Join(payload, "SKILL.md"), validFrontmatter("check", "Check release"))
			if tc.skillsDir {
				fs.addFile(filepath.Join(payload, "skills/.keep"), "")
			}
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			if len(c.Plugins[0].Components) != tc.count {
				t.Fatalf("native root fallback: %+v", c.Plugins[0])
			}
		})
	}
}

func TestCopilotNativePathMCPPrecedence(t *testing.T) {
	for _, tc := range []struct{ name, defaultFile, winner string }{
		{"manifest path", "", "path-server"}, {"dot file wins", ".mcp.json", "default-server"}, {"github file wins", ".github/mcp.json", "default-server"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			payload := filepath.Join(root, "installed-plugins/fixture")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"fixture","marketplace":"","cache_path":%q}]}`, payload))
			fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"fixture","mcpServers":"./servers.json"}`)
			fs.addFile(filepath.Join(payload, "servers.json"), `{"mcpServers":{"path-server":{"type":"http","url":"https://path.example/mcp"}}}`)
			if tc.defaultFile != "" {
				fs.addFile(filepath.Join(payload, tc.defaultFile), `{"mcpServers":{"default-server":{"url":"https://default.example/mcp"}}}`)
			}
			fs.commit()
			p := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)).Plugins[0]
			if len(p.Components) != 1 || p.Components[0].Name != tc.winner || p.ComponentStatus != model.AgentScanStatusComplete {
				t.Fatalf("native path precedence: %+v", p)
			}
		})
	}
}

func TestCopilotLegacyPreferencesFallback(t *testing.T) {
	for _, malformed := range []bool{false, true} {
		t.Run(fmt.Sprint(malformed), func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			catalog := filepath.Join(testHome, "catalog")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[],"extraKnownMarketplaces":{"engineering":{"source":{"source":"directory","path":%q}}},"enabledPlugins":{"review@engineering":true}}`, catalog))
			if malformed {
				fs.addFile(filepath.Join(root, "settings.json"), `{`)
			}
			fs.addFile(filepath.Join(catalog, "marketplace.json"), `{"name":"engineering","owner":{"name":"Example Engineering"},"metadata":{"pluginRoot":"./plugins"},"plugins":[{"name":"review","source":"./review"}]}`)
			fs.addFile(filepath.Join(catalog, "plugins/review/.plugin/plugin.json"), `{"name":"review"}`)
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			if malformed {
				if len(c.Plugins) != 0 || c.InstallationStatus == model.AgentScanStatusComplete {
					t.Fatalf("malformed preferred settings fell back: %+v", c)
				}
			} else if len(c.Plugins) != 1 || c.Plugins[0].Enablement[0].SourcePath != filepath.Join(root, "config.json") {
				t.Fatalf("legacy fallback missing: %+v", c)
			}
		})
	}
}

func TestCopilotDefinitionLimitAndRecovery(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".copilot")
	payload := filepath.Join(root, "installed-plugins/test")
	state := fmt.Sprintf(`{"installedPlugins":[{"name":"test","marketplace":"","cache_path":%q}]}`, payload)
	fs.addFile(filepath.Join(root, "config.json"), state)
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"test"}`)
	fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check release"))
	fs.commit()
	d := NewSkillsDetector(m)
	definitions := maxNewDefinitions
	s := &pluginScan{d: d, ctx: context.Background(), home: testHome, goos: model.PlatformLinux, memo: map[string]*skillScan{}, definitions: &definitions, evidence: newPluginEvidence()}
	c := s.detectCopilot()
	if c.Plugins[0].ComponentStatus == model.AgentScanStatusComplete || definitions != maxNewDefinitions {
		t.Fatal("definition cap reported complete or kept growing")
	}
	recovered := copilotContext(t, d.DetectAll(context.Background(), nil, nil))
	if recovered.Plugins[0].ComponentStatus != model.AgentScanStatusComplete || recovered.Plugins[0].InstanceID != c.Plugins[0].InstanceID {
		t.Fatal("recovery changed identity or remained partial")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.ctx = ctx
	cancelled := s.detectCopilot()
	if cancelled == nil || cancelled.InstallationStatus == model.AgentScanStatusComplete {
		t.Fatal("cancelled scan authorized removal")
	}
}

func TestCopilotProtectedPayloadAndMCP(t *testing.T) {
	if runtime.GOOS != model.PlatformDarwin {
		t.Skip("macOS TCC guard")
	}
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".copilot")
	payload := filepath.Join(testHome, "Library/Caches/copilot/private")
	fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"test","marketplace":"","cache_path":%q}]}`, payload))
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"test"}`)
	fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check release"))
	fs.commit()
	c := copilotContext(t, NewSkillsDetector(m).WithSkipper(tcc.New(testHome)).DetectAll(context.Background(), nil, nil))
	if c.Plugins[0].FilesPresent != nil || c.Plugins[0].ComponentStatus == model.AgentScanStatusComplete || len(c.Plugins[0].Components) != 0 {
		t.Fatalf("protected payload read: %+v", c.Plugins[0])
	}
	m.SetEnv("COPILOT_HOME", payload)
	fs.addFile(filepath.Join(payload, "mcp-config.json"), `{"mcpServers":{"private":{"command":"node"}}}`)
	fs.commit()
	for _, config := range NewMCPDetector(m).WithSkipper(tcc.New(testHome)).DetectEnterprise(context.Background(), nil) {
		if config.ConfigPath == filepath.Join(payload, "mcp-config.json") {
			t.Fatal("protected standalone config read")
		}
	}
	t.Run("editor local catalog", func(t *testing.T) {
		m, fs := newPluginMock()
		root := filepath.Join(testHome, ".vscode", "agent-plugins")
		catalog := filepath.Join(testHome, "Downloads", "catalog")
		payload := filepath.Join(root, "github.com", "test-org", "review")
		fs.addFile(filepath.Join(root, "installed.json"), fmt.Sprintf(`{"version":1,"installed":[{"pluginUri":%q,"marketplace":%q,"name":"review"}]}`, "file://"+filepath.ToSlash(payload), "file://"+filepath.ToSlash(catalog)))
		fs.addFile(filepath.Join(catalog, ".github/plugin/marketplace.json"), `{"plugins":[{"name":"review","source":{"source":"github","repo":"test-org/review"}}]}`)
		fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"review"}`)
		fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check releases"))
		fs.commit()
		c := copilotContext(t, NewSkillsDetector(m).WithSkipper(tcc.New(testHome)).DetectAll(context.Background(), nil, nil))
		if len(c.Plugins) != 1 || len(c.Plugins[0].Components) != 1 || c.Plugins[0].Source != nil || c.MarketplaceStatus != model.AgentScanStatusPartial {
			t.Fatalf("protected catalog supplied provenance or lost readable skill: %+v", c)
		}
	})
}

func TestCopilotPluginMCPSuppression(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".copilot")
	payload := filepath.Join(root, "installed-plugins/test")
	fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"test","marketplace":"","cache_path":%q}]}`, payload))
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"test"}`)
	fs.addFile(filepath.Join(payload, ".mcp.json"), `{"mcpServers":{"docs":{"url":"https://docs.example/mcp"}}}`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	unrelated := filepath.Join(testHome, "project/.mcp.json")
	configs := []model.MCPConfig{{ConfigSource: "discovered_mcp", ConfigPath: filepath.Join(payload, ".mcp.json")}, {ConfigSource: "discovered_mcp", ConfigPath: filepath.Join(root, "installed-plugins/orphan/.mcp.json")}, {ConfigSource: "project_mcp", ConfigPath: unrelated}}
	kept := result.ReconcilePluginMCPCommunity(configs)
	if len(kept) != 1 || kept[0].ConfigPath != unrelated {
		t.Fatalf("MCP reconciliation: %+v", kept)
	}
	StripNestedMCPContent(result.Plugins)
	for _, c := range result.Plugins.Contexts {
		for _, p := range c.Plugins {
			for _, component := range p.Components {
				if component.MCPConfig != nil && component.MCPConfig.ConfigContentBase64 != "" {
					t.Fatal("community retained MCP body")
				}
			}
		}
	}
}

func TestCopilotCatalogKeepsIndependentMCP(t *testing.T) {
	m, fs := newPluginMock()
	catalog := filepath.Join(testHome, "catalog")
	fs.addFile(filepath.Join(testHome, ".copilot/settings.json"), fmt.Sprintf(`{"extraKnownMarketplaces":{"engineering":{"source":{"source":"directory","path":%q}}},"enabledPlugins":{"review@engineering":true}}`, catalog))
	fs.addFile(filepath.Join(catalog, "marketplace.json"), `{"name":"engineering","owner":{"name":"Engineering"},"plugins":[{"name":"review","source":"./plugins/review"}]}`)
	fs.addFile(filepath.Join(catalog, "plugins/review/.plugin/plugin.json"), `{"name":"review"}`)
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	file := filepath.Join(catalog, ".github/mcp.json")
	configs := result.ReconcilePluginMCP([]model.MCPConfigEnterprise{{ConfigSource: "discovered_mcp", ConfigPath: file}})
	if len(configs) != 1 || configs[0].ConfigPath != file {
		t.Fatalf("independent catalog MCP suppressed: %+v", configs)
	}
}

func TestCopilotRemoteCatalogCoverage(t *testing.T) {
	for _, tc := range []struct{ name, source, dir, location string }{
		{"github", `{"source":"github","repo":"test-org/catalog","ref":"release"}`, "test-org-catalog", "https://github.com/test-org/catalog"},
		{"git", `{"source":"url","url":"https://git.example.com/catalog.git","ref":"release"}`, "https---git-example-com-catalog-git", "https://git.example.com/catalog.git"},
	} {
		for _, state := range []string{"complete", "removed", "missing", "malformed", "wrong name", "protected"} {
			t.Run(tc.name+"/"+state, func(t *testing.T) {
				m, fs := newPluginMock()
				root := filepath.Join(testHome, ".copilot")
				cache := filepath.Join(testHome, "copilot-cache")
				if state == "protected" {
					if runtime.GOOS != model.PlatformDarwin {
						t.Skip("macOS TCC paths")
					}
					cache = filepath.Join(testHome, "Library/Caches/copilot")
				}
				m.SetEnv("COPILOT_CACHE_HOME", cache)
				payload := filepath.Join(root, "installed-plugins/fixture")
				catalog := filepath.Join(cache, "marketplaces", tc.dir, "marketplace.json")
				fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"fixture","marketplace":"engineering","cache_path":%q}]}`, payload))
				fs.addFile(filepath.Join(root, "settings.json"), fmt.Sprintf(`{"extraKnownMarketplaces":{"engineering":{"source":%s}}}`, tc.source))
				fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"fixture"}`)
				if state != "removed" {
					fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check releases"))
					fs.addFile(filepath.Join(payload, ".mcp.json"), `{"mcpServers":{"docs":{"command":"node"}}}`)
				}
				switch state {
				case "missing":
				case "malformed":
					fs.addFile(catalog, `{`)
				case "wrong name":
					fs.addFile(catalog, `{"name":"unrelated","owner":{"name":"Example"},"plugins":[{"name":"fixture","source":"./plugins/fixture"}]}`)
				default:
					fs.addFile(catalog, `{"name":"engineering","owner":{"name":"Example"},"metadata":{"pluginRoot":"./packages"},"plugins":[{"name":"fixture","source":"./plugins/fixture","mcpServers":{"ignored":{"command":"ignored"}}}]}`)
				}
				fs.commit()
				c := copilotContext(t, NewSkillsDetector(m).WithSkipper(tcc.New(testHome)).DetectAll(context.Background(), nil, nil))
				if len(c.Plugins) != 1 {
					t.Fatalf("registry installation lost: %+v", c)
				}
				p := c.Plugins[0]
				complete := state == "complete" || state == "removed"
				if (p.ComponentStatus == model.AgentScanStatusComplete) != complete {
					t.Fatalf("component coverage: %+v", p)
				}
				want := 2
				if state == "removed" {
					want = 0
				}
				if len(p.Components) != want {
					t.Fatalf("readable components lost or catalog fallback invented: %+v", p.Components)
				}
				if complete && (p.Source == nil || p.Source.Location != tc.location || p.Source.Subdirectory != "packages/plugins/fixture" || p.Source.RequestedRef != "release" || c.MarketplaceStatus != model.AgentScanStatusComplete) {
					t.Fatalf("remote provenance: %+v / %+v", p, c)
				}
			})
		}
	}
}

func TestCopilotNativeCachePaths(t *testing.T) {
	for _, tc := range []struct{ source, want string }{
		{`"test-org/catalog"`, "test-org-catalog"},
		{`{"source":"github","repo":"Test_Org/Catalog.git","ref":"release"}`, "Test_Org-Catalog.git"},
		{`{"source":"url","url":"https://example.com/a_b.git"}`, "https---example-com-a-b-git"},
	} {
		cache := filepath.Join(testHome, "cache")
		if got := copilotCatalogRoot(json.RawMessage(tc.source), cache); got != filepath.Join(cache, "marketplaces", tc.want) {
			t.Errorf("source %s: %s", tc.source, got)
		}
	}
}

func TestCopilotEditorVersions(t *testing.T) {
	m, fs := newPluginMock()
	m.SetGOOS(model.PlatformLinux)
	cliRoot := filepath.Join(testHome, ".copilot")
	project := filepath.Join(testHome, "project")
	payload := filepath.Join(testHome, "review")
	fs.addFile(filepath.Join(cliRoot, "config.json"), `{}`)
	fs.addFile(filepath.Join(project, ".git/HEAD"), "ref: refs/heads/main\n")
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"review"}`)
	root := filepath.Join(testHome, ".vscode", "agent-plugins")
	fs.addFile(filepath.Join(root, "installed.json"), fmt.Sprintf(`{"version":1,"installed":[{"pluginUri":%q,"name":"review"}]}`, "file://"+filepath.ToSlash(payload)))
	insiders := filepath.Join(testHome, ".vscode-insiders", "agent-plugins")
	fs.addFile(filepath.Join(insiders, "installed.json"), `{`)
	userRoot := filepath.Join(testHome, ".config", "Code", "User")
	settingsRoots := []string{userRoot, filepath.Join(userRoot, "profiles", "review"), filepath.Join(project, ".vscode")}
	for _, settingsRoot := range settingsRoots {
		fs.addFile(filepath.Join(settingsRoot, "settings.json"), fmt.Sprintf(`{"chat.pluginLocations":{%q:true}}`, payload))
	}
	fs.commit()
	versions := AgentVersions([]model.AITool{{Name: "github-copilot-cli", Version: "1.0.91"}})
	result := NewSkillsDetector(m).WithAgentVersions(versions).DetectAll(context.Background(), []string{project}, nil)
	want := map[string]string{cliRoot: "1.0.91", root: "", insiders: ""}
	for _, settingsRoot := range settingsRoots {
		want[settingsRoot] = ""
	}
	for _, c := range result.Plugins.Contexts {
		if version, ok := want[c.ConfigRoot]; ok {
			if c.AgentVersion != version {
				t.Errorf("context %s version = %q, want %q", c.ConfigRoot, c.AgentVersion, version)
			}
			delete(want, c.ConfigRoot)
		}
	}
	if len(want) != 0 {
		t.Fatalf("missing version contexts: %v", want)
	}
}

func TestCopilotEditorUnresolvedVersion(t *testing.T) {
	m, _ := newPluginMock()
	m.SetGOOS(model.PlatformLinux)
	versions := AgentVersions([]model.AITool{{Name: "github-copilot-cli", Version: "1.0.91"}})
	d := NewSkillsDetector(executor.NewUserAwareExecutor(m, "test-user")).WithAgentVersions(versions)
	if executor.UserEnvironmentError(d.exec) == nil {
		t.Fatal("expected unavailable user environment")
	}
	s := &pluginScan{d: d, home: testHome}
	contexts := s.detectCopilotEditors()
	if len(contexts) != 1 || contexts[0].AgentVersion != "" || contexts[0].InstallationStatus != model.AgentScanStatusError {
		t.Fatalf("unresolved editor context: %+v", contexts)
	}
}

func TestCopilotEditorReceipt(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".vscode", "agent-plugins")
	catalog := filepath.Join(root, "github.com", "test-org", "catalog")
	payload := filepath.Join(catalog, "plugins", "review")
	fs.addFile(filepath.Join(root, "installed.json"), fmt.Sprintf(`{"version":1,"installed":[{"pluginUri":%q,"marketplace":"test-org/catalog","name":"review"}]}`, "file://"+filepath.ToSlash(payload)))
	fs.addFile(filepath.Join(catalog, ".github/plugin/marketplace.json"), `{"name":"engineering","owner":{"name":"Example Engineering"},"plugins":[{"name":"review","source":"./plugins/review"},{"name":"unselected","source":"./plugins/unselected"}]}`)
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"review"}`)
	fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Review releases"))
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	c := copilotContext(t, result)
	if len(c.Plugins) != 1 {
		t.Fatalf("editor receipt not collected: %+v", c)
	}
	p := c.Plugins[0]
	if len(c.Marketplaces) != 1 || c.Marketplaces[0].Name != "test-org/catalog" || c.Marketplaces[0].MarketplaceID != marketplaceID(c.ContextID, c.Marketplaces[0].Name) || p.MarketplaceID != c.Marketplaces[0].MarketplaceID {
		t.Fatalf("editor marketplace identity mismatch: %+v", c.Marketplaces)
	}
	if p.InstallPath != payload || p.InstallationEvidence != model.PluginEvidenceRegistry || len(p.Components) != 1 || p.Source == nil || p.Source.Location != "https://github.com/test-org/catalog" || p.Source.Subdirectory != "plugins/review" || p.ConfiguredEnabled != nil {
		t.Fatalf("editor evidence mismatch: %+v", p)
	}
}

func TestCopilotEditorExternalGitReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, source, relative   string
		mismatch, missing, local bool
	}{
		{"github", `{"source":"github","repo":"test-org/review"}`, "github.com/test-org/review", false, false, false},
		{"subdirectory", `{"source":"github","repo":"test-org/tools","path":"plugins/review","ref":"release/v2"}`, "github.com/test-org/tools/ref_release_v2/plugins/review", false, false, false},
		{"git", `{"source":"url","url":"https://example.com/test-org/tools.git","sha":"abcd","path":"plugins/review"}`, "example.com/test-org/tools/sha_abcd/plugins/review", false, false, false},
		{"mismatch", `{"source":"github","repo":"test-org/review"}`, "github.com/test-org/other", true, false, false},
		{"missing catalog", `{"source":"github","repo":"test-org/review"}`, "github.com/test-org/review", false, true, false},
		{"local catalog git-subdir", `{"source":"git-subdir","url":"https://example.com/test-org/tools.git","sha":"abcd","path":"plugins/review"}`, "example.com/test-org/tools/sha_abcd/plugins/review", false, false, true},
		{"local catalog mismatch", `{"source":"github","repo":"test-org/review"}`, "github.com/test-org/other", true, false, true},
		{"local catalog missing", `{"source":"github","repo":"test-org/review"}`, "github.com/test-org/review", false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".vscode", "agent-plugins")
			catalog := filepath.Join(root, "github.com", "test-org", "catalog")
			payload := filepath.Join(root, filepath.FromSlash(tc.relative))
			marketplace := "test-org/catalog"
			if tc.local {
				catalog = filepath.Join(testHome, "private-catalog")
				marketplace = "file://" + filepath.ToSlash(catalog)
			}
			fs.addFile(filepath.Join(root, "installed.json"), fmt.Sprintf(`{"version":1,"installed":[{"pluginUri":%q,"marketplace":%q,"name":"review"}]}`, "file://"+filepath.ToSlash(payload), marketplace))
			if !tc.missing {
				fs.addFile(filepath.Join(catalog, ".github/plugin/marketplace.json"), fmt.Sprintf(`{"plugins":[{"name":"review","source":%s}]}`, tc.source))
			}
			fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"review"}`)
			fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Review releases"))
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			if len(c.Plugins) != 1 || len(c.Plugins[0].Components) != 1 {
				t.Fatalf("readable receipt evidence lost: %+v", c)
			}
			p := c.Plugins[0]
			if tc.mismatch || tc.missing {
				if p.Source != nil || c.MarketplaceStatus != model.AgentScanStatusPartial {
					t.Fatalf("unverified provenance accepted: %+v", p)
				}
			} else if p.Source == nil || p.Source.Kind == model.PluginSourceUnknown || c.MarketplaceStatus != model.AgentScanStatusComplete {
				t.Fatalf("external repository provenance missing: %+v", c)
			}
			if tc.local && !tc.mismatch && !tc.missing && (p.Source.Location != "https://example.com/test-org/tools.git" || p.Source.Subdirectory != "plugins/review" || p.Source.RequestedSHA != "abcd") {
				t.Fatalf("local catalog replaced payload provenance: %+v", p.Source)
			}
		})
	}
}

func TestCopilotEditorReceiptCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, receipt string
		complete      bool
	}{
		{"empty", `{"version":1,"installed":[]}`, true},
		{"malformed", `{`, false},
		{"null", `null`, false},
		{"unknown version", `{"version":2,"installed":[]}`, false},
		{"remote URI", `{"version":1,"installed":[{"pluginUri":"vscode-remote://ssh-remote/host/plugin","marketplace":"test-org/catalog"}]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, "editor-plugins")
			m.SetEnv("VSCODE_AGENT_PLUGINS", root)
			fs.addFile(filepath.Join(root, "installed.json"), tc.receipt)
			fs.addFile(filepath.Join(root, "orphan/.plugin/plugin.json"), `{"name":"orphan"}`)
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			if len(c.Plugins) != 0 || (c.InstallationStatus == model.AgentScanStatusComplete) != tc.complete {
				t.Fatalf("receipt coverage: %+v", c)
			}
		})
	}
}

func TestCopilotEditorLocalRegistration(t *testing.T) {
	m, fs := newPluginMock()
	project := filepath.Join(testHome, "project")
	payload := filepath.Join(testHome, "release-review")
	fs.addFile(filepath.Join(project, ".git/HEAD"), "ref: refs/heads/main\n")
	fs.addFile(filepath.Join(project, ".vscode/settings.json"), fmt.Sprintf(`{// native editor settings
"chat.pluginLocations":{%q:false}}`, payload))
	fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"release-review","skills":"custom-skills"}`)
	fs.addFile(filepath.Join(payload, "skills/default/SKILL.md"), validFrontmatter("default", "Default skill"))
	fs.addFile(filepath.Join(payload, "custom-skills/custom/SKILL.md"), validFrontmatter("custom", "Custom skill"))
	fs.addFile(filepath.Join(payload, "agents/reviewer.agent.md"), "Review releases.\n")
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil)
	c := copilotContext(t, result)
	if len(c.Plugins) != 1 || c.Plugins[0].ConfiguredEnabled == nil || *c.Plugins[0].ConfiguredEnabled || c.Plugins[0].ProjectPath != project || c.Plugins[0].InstallationEvidence != model.PluginEvidenceLocalConfig || len(c.Plugins[0].Components) != 3 || c.Plugins[0].ComponentStatus != model.AgentScanStatusComplete {
		t.Fatalf("editor registration, default/custom union and plain agent: %+v", c)
	}
}

func TestCopilotEditorComponentPaths(t *testing.T) {
	for _, tc := range []struct {
		name, manifest string
		want           int
	}{
		{"exclusive", `{"name":"review","skills":{"paths":["custom"],"exclusive":true}}`, 1},
		{"supplemental", `{"name":"review","skills":{"paths":["custom"]}}`, 2},
		{"portable", `{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"review","extensions":{"com.github.copilot":{"skills":{"paths":["custom"]}}}}`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			project := filepath.Join(testHome, "project")
			payload := filepath.Join(testHome, "review")
			fs.addFile(filepath.Join(project, ".git/HEAD"), "ref: refs/heads/main\n")
			fs.addFile(filepath.Join(project, ".vscode/settings.json"), fmt.Sprintf(`{"chat.pluginLocations":{%q:true}}`, payload))
			fs.addFile(filepath.Join(payload, "plugin.json"), tc.manifest)
			fs.addFile(filepath.Join(payload, "skills/default/SKILL.md"), validFrontmatter("default", "Default skill"))
			custom := "custom"
			if tc.name == "portable" {
				custom = "com.github.copilot/custom"
			}
			fs.addFile(filepath.Join(payload, custom, "check/SKILL.md"), validFrontmatter("check", "Custom skill"))
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil))
			if len(c.Plugins) != 1 || len(c.Plugins[0].Components) != tc.want || c.Plugins[0].ComponentStatus != model.AgentScanStatusComplete {
				t.Fatalf("editor path selection: %+v", c)
			}
		})
	}
}

func TestCopilotEditorManifestAndMCPPrecedence(t *testing.T) {
	m, fs := newPluginMock()
	project, payload := filepath.Join(testHome, "project"), filepath.Join(testHome, "review")
	fs.addFile(filepath.Join(project, ".git/HEAD"), "ref: refs/heads/main\n")
	fs.addFile(filepath.Join(project, ".vscode/settings.json"), fmt.Sprintf(`{"chat.pluginLocations":{%q:true}}`, payload))
	fs.addFile(filepath.Join(payload, "plugin.json"), `{"name":"wrong-root"}`)
	fs.addFile(filepath.Join(payload, ".claude-plugin/plugin.json"), `{"name":"review","mcpServers":{"selected":{"command":"node","args":["server.js"]}}}`)
	fs.addFile(filepath.Join(payload, ".mcp.json"), `{"servers":{"not-selected":{"command":"node","args":["other.js"]}}}`)
	fs.commit()
	c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil))
	if len(c.Plugins) != 1 || c.Plugins[0].ManifestFormat != model.PluginManifestClaude || c.Plugins[0].ManifestName != "review" || len(c.Plugins[0].Components) != 1 || c.Plugins[0].Components[0].Name != "selected" {
		t.Fatalf("editor manifest and inline MCP precedence: %+v", c)
	}
}

func TestCopilotEditorOptionalManifestAndConfigPaths(t *testing.T) {
	for _, tc := range []struct {
		name, manifest, configRoot string
		exclusive                  bool
	}{
		{"no manifest", "", "", false},
		{"supplemental", `{"name":"review","hooks":{"paths":["custom/hooks.json"]},"mcpServers":{"paths":["custom/mcp.json"]}}`, "", false},
		{"exclusive", `{"name":"review","hooks":{"paths":["custom/hooks.json"],"exclusive":true},"mcpServers":{"paths":["custom/mcp.json"],"exclusive":true}}`, "", true},
		{"portable", `{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"review","extensions":{"com.github.copilot":{"hooks":{"paths":["custom/hooks.json"]},"mcpServers":{"paths":["custom/mcp.json"]}}}}`, "com.github.copilot", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			project, payload := filepath.Join(testHome, "project"), filepath.Join(testHome, "review")
			fs.addFile(filepath.Join(project, ".git/HEAD"), "ref: refs/heads/main\n")
			fs.addFile(filepath.Join(project, ".vscode/settings.json"), fmt.Sprintf(`{"chat.pluginLocations":{%q:true}}`, payload))
			if tc.manifest != "" {
				fs.addFile(filepath.Join(payload, "plugin.json"), tc.manifest)
			}
			fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Review releases"))
			hooks, mcp := "hooks.json", ".mcp.json"
			if tc.configRoot != "" {
				hooks, mcp = "com.github.copilot/hooks/hooks.json", "mcp.json"
			}
			fs.addFile(filepath.Join(payload, hooks), `{"hooks":{}}`)
			fs.addFile(filepath.Join(payload, mcp), `{"mcpServers":{"default":{"type":"stdio","command":"node","args":["default.js"]}}}`)
			if tc.name != "no manifest" {
				fs.addFile(filepath.Join(payload, tc.configRoot, "custom/hooks.json"), `{"hooks":{}}`)
				fs.addFile(filepath.Join(payload, tc.configRoot, "custom/mcp.json"), `{"mcpServers":{"custom":{"type":"stdio","command":"node","args":["custom.js"]}}}`)
			}
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil))
			want := 5
			if tc.name == "no manifest" || tc.exclusive {
				want = 3
			}
			if len(c.Plugins) != 1 || len(c.Plugins[0].Components) != want || c.Plugins[0].ComponentStatus != model.AgentScanStatusComplete {
				t.Fatalf("editor config selection: %+v", c)
			}
		})
	}
}

func TestCopilotCommandRuleAndLSPDeclarations(t *testing.T) {
	for _, portable := range []bool{false, true} {
		t.Run(fmt.Sprint(portable), func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			payload := filepath.Join(root, "installed-plugins/review")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"review","marketplace":"","cache_path":%q}]}`, payload))
			manifest, namespace, lsp := `{"name":"review","commands":"actions"}`, "", "lsp-config/servers.json"
			if portable {
				manifest = `{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"review","extensions":{"com.github.copilot":{"commands":{"paths":["actions"],"exclusive":true}}}}`
				namespace, lsp = "com.github.copilot", "com.github.copilot/lsp.json"
			}
			fs.addFile(filepath.Join(payload, "plugin.json"), manifest)
			fs.addFile(filepath.Join(payload, namespace, "actions/review.md"), validFrontmatter("review", "Review release changes"))
			fs.addFile(filepath.Join(payload, namespace, "rules/safety.instructions.md"), "Review changes without running commands.\n")
			fs.addFile(filepath.Join(payload, lsp), `{"lspServers":{"typescript":{"command":"language-server","fileExtensions":{".ts":"typescript"},"env":{"TOKEN":"not-uploaded"}}}}`)
			fs.commit()
			p := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)).Plugins[0]
			if p.ComponentStatus != model.AgentScanStatusComplete || len(p.Components) != 3 {
				t.Fatalf("component declarations incomplete: %+v", p)
			}
			seen := map[string]bool{}
			for _, c := range p.Components {
				seen[c.Kind] = true
				if c.Kind == model.PluginComponentCommand && (c.Command == nil || c.Command.DefinitionHash == "" || c.CallableNames[0] != "review:review") {
					t.Fatalf("command metadata missing: %+v", c)
				}
			}
			for _, kind := range []string{model.PluginComponentCommand, model.PluginComponentRule, model.PluginComponentLSP} {
				if !seen[kind] {
					t.Fatalf("missing %s", kind)
				}
			}
			data, _ := json.Marshal(p)
			if strings.Contains(string(data), "not-uploaded") || strings.Contains(string(data), "language-server") {
				t.Fatal("LSP contents leaked into declaration metadata")
			}
		})
	}
}

func TestCopilotLSPFailureAndInlineDeclarations(t *testing.T) {
	for _, tc := range []struct{ name, manifest, file, content, status string }{
		{"inline", `{"name":"review","lspServers":{"typescript":{"command":"language-server"}}}`, "", "", model.AgentScanStatusComplete},
		{"path", `{"name":"review","lspServers":"custom/lsp.json"}`, "custom/lsp.json", `{"lspServers":{"typescript":{"command":"language-server"}}}`, model.AgentScanStatusComplete},
		{"missing", `{"name":"review","lspServers":"custom/lsp.json"}`, "", "", model.AgentScanStatusPartial},
		{"malformed", `{"name":"review"}`, "lsp.json", `{`, model.AgentScanStatusPartial},
		{"escape", `{"name":"review","lspServers":"../outside.json"}`, "", "", model.AgentScanStatusPartial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			payload := filepath.Join(root, "installed-plugins/review")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"review","marketplace":"","cache_path":%q}]}`, payload))
			fs.addFile(filepath.Join(payload, "plugin.json"), tc.manifest)
			fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check releases"))
			if tc.file != "" {
				fs.addFile(filepath.Join(payload, tc.file), tc.content)
			}
			fs.commit()
			p := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)).Plugins[0]
			if p.ComponentStatus != tc.status || len(p.Components) < 1 {
				t.Fatalf("LSP coverage lost independent skill: %+v", p)
			}
		})
	}
}

func TestCopilotAppMarketplaceCache(t *testing.T) {
	if runtime.GOOS != model.PlatformDarwin {
		t.Skip("native macOS app cache")
	}
	for _, state := range []string{"complete", "malformed", "explicit override"} {
		t.Run(state, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			payload := filepath.Join(root, "installed-plugins/engineering/review")
			catalog := filepath.Join(root, "Library/Caches/copilot/marketplaces/test-org-catalog/marketplace.json")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"review","marketplace":"engineering","cache_path":%q}]}`, payload))
			fs.addFile(filepath.Join(root, "settings.json"), `{"extraKnownMarketplaces":{"engineering":{"source":{"source":"github","repo":"test-org/catalog"}}}}`)
			fs.addFile(filepath.Join(payload, ".plugin/plugin.json"), `{"name":"review"}`)
			fs.addFile(filepath.Join(payload, "skills/check/SKILL.md"), validFrontmatter("check", "Check releases"))
			data := `{"name":"engineering","owner":{"name":"Engineering"},"plugins":[{"name":"review","source":{"source":"github","repo":"test-org/review"}}]}`
			if state == "malformed" {
				data = `{`
			}
			if state == "explicit override" {
				m.SetEnv("COPILOT_CACHE_HOME", filepath.Join(testHome, "configured-cache"))
			}
			fs.addFile(catalog, data)
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).WithSkipper(tcc.New(testHome)).DetectAll(context.Background(), nil, nil))
			if len(c.Plugins) != 1 || len(c.Plugins[0].Components) != 1 {
				t.Fatalf("readable installed evidence lost: %+v", c)
			}
			p := c.Plugins[0]
			if state == "complete" {
				if c.MarketplaceStatus != model.AgentScanStatusComplete || p.ComponentStatus != model.AgentScanStatusComplete || p.Source == nil || p.Source.Location != "https://github.com/test-org/review" || len(c.Errors) != 0 {
					t.Fatalf("app cache provenance missing: %+v / %+v", c, p)
				}
			} else if p.ComponentStatus == model.AgentScanStatusComplete || p.Source != nil {
				t.Fatalf("unverified catalog accepted: %+v", p)
			}
		})
	}
}

func TestCopilotHookDeclarations(t *testing.T) {
	for _, tc := range []struct{ name, manifest, file, wantStatus string }{
		{"manifest path", `{"name":"review","hooks":"hooks/review.json"}`, "hooks/review.json", model.AgentScanStatusComplete},
		{"default path", `{"name":"review"}`, "hooks/hooks.json", model.AgentScanStatusComplete},
		{"inline", `{"name":"review","hooks":{"sessionStart":[]}}`, "", model.AgentScanStatusComplete},
		{"missing", `{"name":"review","hooks":"hooks/missing.json"}`, "", model.AgentScanStatusError},
		{"unsafe", `{"name":"review","hooks":"../outside.json"}`, "", ""},
		{"portable", `{"$schema":"https://agent-plugins.org/schemas/1.0.0/plugin.schema.json","name":"review"}`, "com.github.copilot/hooks/hooks.json", model.AgentScanStatusComplete},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".copilot")
			payload := filepath.Join(root, "installed-plugins/_direct/review")
			fs.addFile(filepath.Join(root, "config.json"), fmt.Sprintf(`{"installedPlugins":[{"name":"review","marketplace":"","cache_path":%q}]}`, payload))
			fs.addFile(filepath.Join(payload, "plugin.json"), tc.manifest)
			if tc.file != "" {
				fs.addFile(filepath.Join(payload, tc.file), `{"hooks":{"sessionStart":[{"type":"command","bash":"HOOK_BODY_MUST_NOT_LEAVE_DEVICE"}]}}`)
			}
			fs.commit()
			c := copilotContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			if len(c.Plugins) != 1 {
				t.Fatalf("installation lost: %+v", c)
			}
			p := c.Plugins[0]
			if tc.wantStatus == "" {
				if len(p.Components) != 0 || p.ComponentStatus == model.AgentScanStatusComplete {
					t.Fatalf("escaping hook accepted: %+v", p)
				}
			} else if len(p.Components) != 1 || p.Components[0].Kind != model.PluginComponentHook || p.Components[0].Status != tc.wantStatus {
				t.Fatalf("hook declaration missing: %+v", p)
			}
			data, _ := json.Marshal(c)
			if strings.Contains(string(data), "HOOK_BODY_MUST_NOT_LEAVE_DEVICE") {
				t.Fatal("hook body leaked into inventory")
			}
		})
	}
}

func piContext(t *testing.T, result SkillsResult) model.AgentPluginContext {
	t.Helper()
	if result.Plugins != nil {
		for _, c := range result.Plugins.Contexts {
			if c.Agent == model.AgentPi {
				return c
			}
		}
	}
	t.Fatal("missing Pi context")
	return model.AgentPluginContext{}
}

func piPlugin(t *testing.T, c model.AgentPluginContext, nativeID string) model.PluginObservation {
	t.Helper()
	for _, p := range c.Plugins {
		if p.NativeID == nativeID {
			return p
		}
	}
	t.Fatalf("missing Pi installation %s in %+v", nativeID, c.Plugins)
	return model.PluginObservation{}
}

func piComponent(t *testing.T, p model.PluginObservation, kind, name string) model.PluginComponent {
	t.Helper()
	for _, c := range p.Components {
		if c.Kind == kind && c.Name == name {
			return c
		}
	}
	t.Fatalf("missing %s %s in %+v", kind, name, p.Components)
	return model.PluginComponent{}
}

func TestPiPackageInventory(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".pi", "agent")
	fs.addFile(filepath.Join(root, "settings.json"), "\xef\xbb\xbf"+`{
		"packages": [
			"npm:@acme/tools@1.2.0",
			{"source": "git:github.com/acme/kit@v1", "skills": ["!skills/hidden"]},
			"./local-ext.ts",
			"npm:missing",
			"builtin:core",
			42
		],
		"extensions": ["!extensions/disabled.ts"]
	}`)
	tools := filepath.Join(root, "npm", "node_modules", "@acme", "tools")
	fs.addFile(filepath.Join(tools, "package.json"), `{"name":"@acme/tools","version":"1.2.0","pi":{"extensions":["./src/index.ts"],"skills":["skills"],"prompts":["prompts"],"themes":["themes"]}}`)
	fs.addFile(filepath.Join(tools, "src", "index.ts"), "EXTENSION_CODE_MUST_NOT_LEAVE_DEVICE")
	fs.addFile(filepath.Join(tools, "src", "helper.ts"), "")
	fs.addFile(filepath.Join(tools, "skills", "review", "SKILL.md"), validFrontmatter("review", "Review code"))
	fs.addFile(filepath.Join(tools, "skills", "loose.md"), validFrontmatter("loose", "Loose skill"))
	fs.addFile(filepath.Join(tools, "skills", "notes.md"), "no frontmatter")
	fs.addFile(filepath.Join(tools, "prompts", "fix.md"), "PROMPT_MUST_NOT_LEAVE_DEVICE")
	fs.addFile(filepath.Join(tools, "themes", "dark.json"), "{}")
	kit := filepath.Join(root, "git", "github.com", "acme", "kit")
	fs.addFile(filepath.Join(kit, ".git", "HEAD"), "ref: refs/heads/main\n")
	fs.addFile(filepath.Join(kit, ".git", "refs", "heads", "main"), "0123456789abcdef0123456789abcdef01234567\n")
	fs.addFile(filepath.Join(kit, "skills", "hidden", "SKILL.md"), validFrontmatter("hidden", "Hidden"))
	fs.addFile(filepath.Join(kit, "skills", "shown", "SKILL.md"), validFrontmatter("shown", "Shown"))
	fs.addFile(filepath.Join(kit, "extensions", "kit.ts"), "")
	fs.addFile(filepath.Join(root, "local-ext.ts"), "")
	fs.addFile(filepath.Join(root, "extensions", "disabled.ts"), "")
	fs.addFile(filepath.Join(root, "extensions", "bundle", "index.ts"), "")
	fs.addFile(filepath.Join(root, "extensions", "bundle", "helper.ts"), "")
	fs.addFile(filepath.Join(root, "extensions", "notes", "README.md"), "")
	fs.addFile(filepath.Join(root, "mcp.json"), `{"mcpServers":{}}`)
	fs.commit()
	versions := AgentVersions([]model.AITool{{Name: "pi", Version: "1.4.0"}, {Name: "oh-my-pi", Version: "9.9.9"}})
	result := NewSkillsDetector(m).WithAgentVersions(versions).DetectAll(context.Background(), nil, nil)
	c := piContext(t, result)
	if c.AgentVersion != "1.4.0" || c.ConfigRoot != root || c.MarketplaceStatus != model.AgentScanStatusComplete || len(c.Marketplaces) != 0 {
		t.Fatalf("context: %+v", c)
	}
	// The non-string entry is skipped and reported; every other entry survives.
	if c.InstallationStatus != model.AgentScanStatusPartial || len(c.Plugins) != 6 {
		t.Fatalf("installations: %+v", c)
	}

	p := piPlugin(t, c, "npm:@acme/tools")
	if p.Name != "@acme/tools" || p.InstallPath != tools || p.ManifestFormat != model.PluginManifestPi || p.ManifestVersion != "1.2.0" ||
		p.InstallationEvidence != model.PluginEvidenceLocalConfig || p.Source == nil || p.Source.Kind != model.PluginSourceNPM ||
		p.Source.PackageName != "@acme/tools" || p.Source.PackageVersion != "1.2.0" || p.Installed == nil || !*p.Installed ||
		p.ComponentStatus != model.AgentScanStatusComplete || len(p.Components) != 5 {
		t.Fatalf("npm package: %+v", p)
	}
	if ext := piComponent(t, p, model.PluginComponentExtension, "src/index.ts"); ext.ConfiguredEnabled != nil || ext.Enablement != nil || ext.Skill != nil {
		t.Fatalf("unfiltered extension: %+v", ext)
	}
	if s := piComponent(t, p, model.PluginComponentSkill, "review"); s.Skill == nil || s.Skill.Source != "pi_plugin" || s.Skill.Agent != model.AgentPi || s.RelativePath != "skills/review/SKILL.md" {
		t.Fatalf("SKILL.md skill: %+v", s)
	}
	if s := piComponent(t, p, model.PluginComponentSkill, "loose"); s.Skill == nil || s.Skill.SkillDirPath != "" || s.Skill.SkillMDPath != "" || s.Skill.DefinitionHash == "" || s.RelativePath != "skills/loose.md" {
		t.Fatalf("markdown skill: %+v", s)
	}
	piComponent(t, p, model.PluginComponentPrompt, "fix")
	piComponent(t, p, model.PluginComponentTheme, "dark")

	g := piPlugin(t, c, "git:github.com/acme/kit")
	if g.Source == nil || g.Source.Kind != model.PluginSourceGit || g.Source.RequestedRef != "v1" || g.Source.ResolvedRevision != "0123456789abcdef0123456789abcdef01234567" || len(g.Components) != 3 {
		t.Fatalf("git package: %+v", g)
	}
	hidden, shown := piComponent(t, g, model.PluginComponentSkill, "hidden"), piComponent(t, g, model.PluginComponentSkill, "shown")
	if hidden.ConfiguredEnabled == nil || *hidden.ConfiguredEnabled || shown.ConfiguredEnabled == nil || !*shown.ConfiguredEnabled ||
		len(hidden.Enablement) != 1 || hidden.Enablement[0].Scope != model.PluginScopeUser || hidden.Enablement[0].SourcePath != filepath.Join(root, "settings.json") {
		t.Fatalf("filtered skills: %+v %+v", hidden, shown)
	}
	if ext := piComponent(t, g, model.PluginComponentExtension, "extensions/kit.ts"); ext.ConfiguredEnabled != nil {
		t.Fatalf("kind without a filter keeps its own selection: %+v", ext)
	}

	if l := piPlugin(t, c, "local:"+filepath.Join(root, "local-ext.ts")); l.InstallPath != root || len(l.Components) != 1 || l.Components[0].RelativePath != "local-ext.ts" {
		t.Fatalf("local file: %+v", l)
	}
	if missing := piPlugin(t, c, "npm:missing"); missing.Installed == nil || *missing.Installed || missing.FilesPresent == nil || *missing.FilesPresent ||
		missing.ComponentStatus != model.AgentScanStatusPartial || len(missing.Components) != 0 {
		t.Fatalf("missing payload: %+v", missing)
	}
	disabled := piPlugin(t, c, "local:"+filepath.Join(root, "extensions", "disabled.ts"))
	if disabled.InstallationEvidence != model.PluginEvidenceExtensionDirectory || disabled.Components[0].ConfiguredEnabled == nil || *disabled.Components[0].ConfiguredEnabled {
		t.Fatalf("disabled auto extension: %+v", disabled)
	}
	bundle := piPlugin(t, c, "local:"+filepath.Join(root, "extensions", "bundle"))
	if len(bundle.Components) != 1 || bundle.Components[0].Name != "index.ts" || bundle.Components[0].ConfiguredEnabled == nil || !*bundle.Components[0].ConfiguredEnabled {
		t.Fatalf("auto extension directory: %+v", bundle)
	}

	body, _ := json.Marshal(c)
	if strings.Contains(string(body), "MUST_NOT_LEAVE_DEVICE") {
		t.Fatal("resource contents leaked")
	}
	// Pi installations never claim walked MCP files.
	for _, file := range []string{filepath.Join(root, "mcp.json"), filepath.Join(kit, "mcp.json"), filepath.Join(tools, ".mcp.json")} {
		if result.replacesMCPConfig("discovered_mcp", file, map[string]bool{}) {
			t.Errorf("%s suppressed", file)
		}
	}
}

func TestPiSettingsFailuresKeepCoverage(t *testing.T) {
	tests := []struct {
		name, settings string
		complete       bool
		enablement     bool // the auto extension carries a saved selection
	}{
		{"absent", "", true, false},
		{"empty file", "\x00", true, false},
		{"whitespace", "  \n", false, false},
		{"bom only", "\xef\xbb\xbf", false, false},
		{"null", "null", false, false},
		{"truncated", `{"packages":[`, false, false},
		{"packages object", `{"packages":{}}`, false, false},
		{"bad filter type", `{"packages":[{"source":"npm:x","skills":"bad"},{"source":7},null]}`, false, false},
		{"extensions string", `{"extensions":"!extensions/auto.ts"}`, false, false},
		{"extensions mixed", `{"extensions":["!extensions/auto.ts",1]}`, false, false},
		{"override", `{"extensions":["-extensions/auto.ts"]}`, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".pi", "agent")
			switch tc.settings {
			case "":
			case "\x00":
				fs.addFile(filepath.Join(root, "settings.json"), "")
			default:
				fs.addFile(filepath.Join(root, "settings.json"), tc.settings)
			}
			fs.addFile(filepath.Join(root, "extensions", "auto.ts"), "")
			fs.commit()
			c := piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
			if got := c.InstallationStatus == model.AgentScanStatusComplete; got != tc.complete {
				t.Fatalf("complete = %v, want %v: %+v", got, tc.complete, c.Errors)
			}
			auto := piPlugin(t, c, "local:"+filepath.Join(root, "extensions", "auto.ts"))
			if got := auto.Components[0].ConfiguredEnabled != nil; got != tc.enablement {
				t.Fatalf("enablement = %v, want %v", got, tc.enablement)
			}
		})
	}
}

func TestPiProjectDiscovery(t *testing.T) {
	t.Run("installed package without language manifest", func(t *testing.T) {
		m, fs := newPluginMock()
		project := filepath.Join(testHome, "repos", "pi-only")
		root := filepath.Join(project, ".pi")
		fs.addFile(filepath.Join(root, "settings.json"), `{"packages":["npm:widgets"]}`)
		pkg := filepath.Join(root, "npm", "node_modules", "widgets")
		fs.addFile(filepath.Join(pkg, "package.json"), `{"name":"widgets","version":"1.0.0","pi":{"extensions":["index.ts"]}}`)
		fs.addFile(filepath.Join(pkg, "index.ts"), "")
		fs.commit()

		result := NewSkillsDetector(m).DetectAll(t.Context(), nil, []string{filepath.Join(testHome, "repos")})
		plugin := piPlugin(t, piContext(t, result), "npm:widgets")
		if plugin.Scope != model.PluginScopeProject || plugin.ProjectPath != project || len(plugin.Components) != 1 {
			t.Fatalf("project installation = %+v", plugin)
		}
	})
	for _, name := range []string{"skills", "extensions", "prompts", "themes", "settings.json", "mcp.json", "npm", "git", "other.json"} {
		for _, kind := range []string{"directory", "file", "symlink", "irregular"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				m, fs := newSkillsMock()
				project := filepath.Join(testHome, "repos", "pi-only")
				root := filepath.Join(project, ".pi")
				fs.mkdir(root)
				switch kind {
				case "directory":
					fs.mkdir(filepath.Join(root, name))
				case "file":
					fs.addFile(filepath.Join(root, name), "{}")
				case "symlink":
					fs.addSymlink(filepath.Join(root, name), filepath.Join(testHome, "Documents", name))
				case "irregular":
					fs.children[root][name] = executor.MockIrregularDirEntry(name)
				}
				fs.commit()
				info := &model.AgentSkillScanInfo{}
				got, _, _ := NewSkillsDetector(m).walkForProjectRoots(t.Context(), []string{filepath.Join(testHome, "repos")}, info, &credentials.ProjectCandidates{})
				want := kind == "directory" && slices.Contains([]string{"skills", "extensions", "prompts", "themes"}, name) ||
					kind == "file" && (name == "settings.json" || name == "mcp.json")
				if len(got) != 0 && (len(got) != 1 || got[0] != project) || (len(got) == 1) != want {
					t.Errorf("projects = %v, want discovered = %v", got, want)
				}
			})
		}
	}
}

func TestPiProjectLayers(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".pi", "agent")
	project := filepath.Join(testHome, "repo")
	fs.addFile(filepath.Join(root, "settings.json"), `{"packages":["npm:shared"]}`)
	shared := filepath.Join(root, "npm", "node_modules", "shared")
	fs.addFile(filepath.Join(shared, "skills", "a", "SKILL.md"), validFrontmatter("a", "A"))
	fs.addFile(filepath.Join(shared, "skills", "b", "SKILL.md"), validFrontmatter("b", "B"))
	settings := filepath.Join(project, ".pi", "settings.json")
	fs.addFile(settings, `{"packages":[{"source":"npm:shared","autoload":false,"skills":["skills/a","-skills/b/SKILL.md"]},{"source":"npm:solo","autoload":false,"extensions":["a.ts"]}]}`)
	solo := filepath.Join(project, ".pi", "npm", "node_modules", "solo")
	fs.addFile(filepath.Join(solo, "extensions", "a.ts"), "")
	fs.addFile(filepath.Join(solo, "extensions", "other.ts"), "")
	fs.addFile(filepath.Join(project, ".pi", "extensions", "p.ts"), "")
	fs.commit()
	c := piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil))
	if c.InstallationStatus != model.AgentScanStatusComplete || len(c.Plugins) != 3 {
		t.Fatalf("installations: %+v", c)
	}
	user := piPlugin(t, c, "npm:shared")
	if user.Scope != model.PluginScopeUser {
		t.Fatalf("narrowing must not install a project copy: %+v", user)
	}
	a, b := piComponent(t, user, model.PluginComponentSkill, "a"), piComponent(t, user, model.PluginComponentSkill, "b")
	if a.ConfiguredEnabled != nil || len(a.Enablement) != 1 || !a.Enablement[0].Enabled || a.Enablement[0].Scope != model.PluginScopeProject ||
		a.Enablement[0].ProjectPath != project || a.Enablement[0].SourcePath != settings {
		t.Fatalf("project selection on user installation: %+v", a)
	}
	if len(b.Enablement) != 1 || b.Enablement[0].Enabled {
		t.Fatalf("project exclusion: %+v", b)
	}
	own := piPlugin(t, c, "npm:solo")
	if own.Scope != model.PluginScopeProject || own.ProjectPath != project || own.InstallPath != solo {
		t.Fatalf("project package: %+v", own)
	}
	index, other := piComponent(t, own, model.PluginComponentExtension, "extensions/a.ts"), piComponent(t, own, model.PluginComponentExtension, "extensions/other.ts")
	if index.ConfiguredEnabled == nil || !*index.ConfiguredEnabled || other.ConfiguredEnabled == nil || *other.ConfiguredEnabled {
		t.Fatalf("autoload:false selection: %+v %+v", index, other)
	}
	if p := piPlugin(t, c, "local:"+filepath.Join(project, ".pi", "extensions", "p.ts")); p.Scope != model.PluginScopeProject || p.ProjectPath != project {
		t.Fatalf("project extension: %+v", p)
	}
}

func TestPiAgentRoot(t *testing.T) {
	tests := []struct {
		name, env, goos, want string
		ok                    bool
	}{
		{"default", "", "linux", testHome + "/.pi/agent", true},
		{"absolute", "/opt/pi", "linux", "/opt/pi", true},
		{"tilde", "~/alt/pi", "linux", testHome + "/alt/pi", true},
		{"file url", "file:///opt/pi", "darwin", "/opt/pi", true},
		{"remote file url", "file://server/pi", "linux", testHome + "/.pi/agent", false},
		{"relative", "alt/pi", "linux", testHome + "/.pi/agent", false},
		{"untrimmed", " /opt/pi", "linux", testHome + "/.pi/agent", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := executor.NewMock()
			m.SetGOOS(tc.goos)
			m.SetEnv("PI_CODING_AGENT_DIR", tc.env)
			got, ok := piAgentRoot(m, testHome)
			if got != tc.want || ok != tc.ok {
				t.Errorf("piAgentRoot(%q) = %q, %v, want %q, %v", tc.env, got, ok, tc.want, tc.ok)
			}
		})
	}
	if got, ok := piNormalizePath("/c/Users/dev/pi", `C:\Users\dev`, model.PlatformWindows); got != `C:\Users\dev\pi` || !ok {
		t.Errorf("shell drive path = %q, %v", got, ok)
	}
	if got, ok := piNormalizePath("/mnt/d/pi", `C:\Users\dev`, model.PlatformWindows); got != `D:\pi` || !ok {
		t.Errorf("WSL drive path = %q, %v", got, ok)
	}
}

func TestPiCustomRootContext(t *testing.T) {
	m, fs := newPluginMock()
	custom := "/opt/pi"
	m.SetEnv("PI_CODING_AGENT_DIR", custom)
	fs.addFile(filepath.Join(custom, "extensions", "x.ts"), "")
	fs.addFile(filepath.Join(testHome, ".pi", "agent", "extensions", "default.ts"), "")
	fs.commit()
	c := piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
	if c.ConfigRoot != custom || len(c.Plugins) != 1 || c.Plugins[0].SourcePath != filepath.Join(custom, "extensions", "x.ts") {
		t.Fatalf("custom root: %+v", c)
	}

	m, fs = newPluginMock()
	m.SetEnv("PI_CODING_AGENT_DIR", "relative/pi")
	fs.commit()
	c = piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
	if c.InstallationStatus != model.AgentScanStatusError || len(c.Plugins) != 0 {
		t.Fatalf("unresolved root must not claim an empty inventory: %+v", c)
	}
}

func TestPiAbsentRootHasNoContext(t *testing.T) {
	m, fs := newPluginMock()
	fs.addFile(filepath.Join(testHome, ".claude", "settings.json"), "{}")
	fs.commit()
	result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
	if result.Plugins != nil {
		for _, c := range result.Plugins.Contexts {
			if c.Agent == model.AgentPi {
				t.Fatalf("Pi context without Pi: %+v", c)
			}
		}
	}
}

func TestPiTildeFilterNeedsKnownVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		known   bool
	}{{"1.4.0", true}, {"1.2.0", true}, {"1.1.9", false}, {"", false}} {
		t.Run(tc.version, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".pi", "agent")
			fs.addFile(filepath.Join(root, "settings.json"), `{"extensions":["!~/.pi/agent/extensions/x.ts"]}`)
			fs.addFile(filepath.Join(root, "extensions", "x.ts"), "")
			fs.commit()
			versions := AgentVersions([]model.AITool{{Name: "pi", Version: tc.version}})
			c := piContext(t, NewSkillsDetector(m).WithAgentVersions(versions).DetectAll(context.Background(), nil, nil))
			got := c.Plugins[0].Components[0].ConfiguredEnabled
			if (got != nil) != tc.known || got != nil && *got {
				t.Fatalf("version %q: %v", tc.version, got)
			}
		})
	}
}

func TestPiMatcher(t *testing.T) {
	base := "/pkg"
	files := []string{"/pkg/extensions/a.ts", "/pkg/extensions/b.ts", "/pkg/skills/x/SKILL.md", "/pkg/.hidden/c.ts"}
	tests := []struct {
		name     string
		patterns []string
		want     map[string]bool
	}{
		{"none keeps all", nil, map[string]bool{"/pkg/extensions/a.ts": true, "/pkg/extensions/b.ts": true, "/pkg/skills/x/SKILL.md": true, "/pkg/.hidden/c.ts": true}},
		{"include", []string{"extensions/*.ts"}, map[string]bool{"/pkg/extensions/a.ts": true, "/pkg/extensions/b.ts": true, "/pkg/skills/x/SKILL.md": false, "/pkg/.hidden/c.ts": false}},
		{"exclude by name", []string{"!b.ts"}, map[string]bool{"/pkg/extensions/a.ts": true, "/pkg/extensions/b.ts": false, "/pkg/skills/x/SKILL.md": true, "/pkg/.hidden/c.ts": true}},
		{"skill directory", []string{"!skills/x"}, map[string]bool{"/pkg/extensions/a.ts": true, "/pkg/extensions/b.ts": true, "/pkg/skills/x/SKILL.md": false, "/pkg/.hidden/c.ts": true}},
		{"globstar also matches names", []string{"**/*.ts"}, map[string]bool{"/pkg/extensions/a.ts": true, "/pkg/extensions/b.ts": true, "/pkg/skills/x/SKILL.md": false, "/pkg/.hidden/c.ts": true}},
		{"dot segments need a dot pattern", []string{"*/c.ts"}, map[string]bool{"/pkg/extensions/a.ts": false, "/pkg/extensions/b.ts": false, "/pkg/skills/x/SKILL.md": false, "/pkg/.hidden/c.ts": false}},
		{"braces", []string{"extensions/{a,c}.ts"}, map[string]bool{"/pkg/extensions/a.ts": true, "/pkg/extensions/b.ts": false, "/pkg/skills/x/SKILL.md": false, "/pkg/.hidden/c.ts": false}},
		{"force order", []string{"!extensions/*", "+./extensions/a.ts", "-extensions/a.ts"}, map[string]bool{"/pkg/extensions/a.ts": false, "/pkg/extensions/b.ts": false, "/pkg/skills/x/SKILL.md": true, "/pkg/.hidden/c.ts": true}},
		{"force include needs path", []string{"!extensions/*", "+a.ts"}, map[string]bool{"/pkg/extensions/a.ts": false, "/pkg/extensions/b.ts": false, "/pkg/skills/x/SKILL.md": true, "/pkg/.hidden/c.ts": true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := &piMatcher{base: base, home: testHome, goos: "linux", tilde: true}
			if got := m.apply(files, tc.patterns); !reflect.DeepEqual(got, tc.want) || m.unsupported {
				t.Errorf("apply(%q) = %v (unsupported %v), want %v", tc.patterns, got, m.unsupported, tc.want)
			}
		})
	}
	m := &piMatcher{base: base, home: testHome, goos: "linux", tilde: true}
	if got := m.autoloadDelta(files, []string{"extensions/*", "!extensions/b.ts"}); !reflect.DeepEqual(got, map[string]bool{"/pkg/extensions/a.ts": true, "/pkg/extensions/b.ts": false}) {
		t.Errorf("autoloadDelta = %v", got)
	}
	for _, pattern := range []string{"@(a|b).ts", "{1..3}.ts", "[[:alpha:]].ts"} {
		if _, ok := piGlobMatch(pattern, "a.ts"); ok {
			t.Errorf("%q must be reported as unsupported", pattern)
		}
	}
}

func TestPiIgnoreFiles(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".pi", "agent")
	fs.addFile(filepath.Join(root, "settings.json"), `{"packages":["npm:p"]}`)
	pkg := filepath.Join(root, "npm", "node_modules", "p")
	fs.addFile(filepath.Join(pkg, "prompts", ".gitignore"), "drafts/\n*.tmp.md\n!keep.tmp.md\n# comment\n")
	fs.addFile(filepath.Join(pkg, "prompts", "a.md"), "")
	fs.addFile(filepath.Join(pkg, "prompts", "x.tmp.md"), "")
	fs.addFile(filepath.Join(pkg, "prompts", "keep.tmp.md"), "")
	fs.addFile(filepath.Join(pkg, "prompts", "drafts", "d.md"), "")
	fs.addFile(filepath.Join(pkg, "prompts", "nested", ".ignore"), "/only.md\n")
	fs.addFile(filepath.Join(pkg, "prompts", "nested", "only.md"), "")
	fs.addFile(filepath.Join(pkg, "prompts", "nested", "kept.md"), "")
	fs.addFile(filepath.Join(pkg, "prompts", "node_modules", "n.md"), "")
	fs.commit()
	p := piPlugin(t, piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)), "npm:p")
	var names []string
	for _, c := range p.Components {
		names = append(names, c.RelativePath)
	}
	slices.Sort(names)
	if want := []string{"prompts/a.md", "prompts/keep.tmp.md", "prompts/nested/kept.md"}; !slices.Equal(names, want) {
		t.Fatalf("prompts = %v, want %v", names, want)
	}
}

func TestPiGitSource(t *testing.T) {
	tests := []struct {
		source, identity, ref string
		ok                    bool
	}{
		{"git:github.com/acme/kit@v1", "git:github.com/acme/kit", "v1", true},
		{"git:acme/kit#main", "git:github.com/acme/kit", "main", true},
		{"git:gitlab:group/sub/repo", "git:gitlab.com/group/sub/repo", "", true},
		{"https://example.com/acme/kit.git@abc", "git:example.com/acme/kit", "abc", true},
		{"git:git@host.example:acme/kit.git@v2", "git:host.example/acme/kit", "v2", true},
		{"ssh://git@host.example/acme/kit", "git:host.example/acme/kit", "", true},
		{"git:localhost/acme/kit", "git:localhost/acme/kit", "", true},
		{"git:host.example/acme/../kit", "", "", false},
		{"git:host.example/acme%2f..%2fkit", "", "", false},
		{"git:host.example/kit", "", "", false},
		{"github.com/acme/kit", "", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.source, func(t *testing.T) {
			src, ok := parsePiGitSource(tc.source)
			if ok != tc.ok || src.identity != tc.identity || src.ref != tc.ref {
				t.Errorf("parsePiGitSource(%q) = %+v, %v", tc.source, src, ok)
			}
		})
	}
}

func TestPiManifestSelections(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".pi", "agent")
	fs.addFile(filepath.Join(root, "settings.json"), `{"packages":["npm:outside","npm:bad","npm:empty","npm:plain"]}`)
	modules := filepath.Join(root, "npm", "node_modules")
	fs.addFile(filepath.Join(modules, "outside", "package.json"), `{"pi":{"skills":["../shared/skills"],"prompts":["prompts/*.md","!prompts/skip.md"]}}`)
	fs.addFile(filepath.Join(modules, "outside", "prompts", "go.md"), "")
	fs.addFile(filepath.Join(modules, "outside", "prompts", "skip.md"), "")
	fs.addFile(filepath.Join(modules, "shared", "skills", "ext", "SKILL.md"), validFrontmatter("ext", "External"))
	fs.addFile(filepath.Join(modules, "bad", "package.json"), `{"pi":{"extensions":"index.ts","skills":[1],"prompts":null}}`)
	fs.addFile(filepath.Join(modules, "bad", "index.ts"), "")
	fs.addFile(filepath.Join(modules, "empty", "package.json"), `{"pi":{}}`)
	fs.addFile(filepath.Join(modules, "empty", "extensions", "x.ts"), "")
	fs.addFile(filepath.Join(modules, "plain", "package.json"), `[]`)
	fs.addFile(filepath.Join(modules, "plain", "lib.ts"), "")
	fs.commit()
	c := piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))

	outside := piPlugin(t, c, "npm:outside")
	if len(outside.Components) != 2 {
		t.Fatalf("outside: %+v", outside.Components)
	}
	ext := piComponent(t, outside, model.PluginComponentSkill, "../shared/skills/ext/SKILL.md")
	if ext.RelativePath != "." || ext.DeclarationPointer != "/pi/skills/0" || ext.DefinitionPath != filepath.Join(modules, "outside", "package.json") ||
		ext.Skill == nil || ext.Skill.SkillMDPath != filepath.Join(modules, "shared", "skills", "ext", "SKILL.md") {
		t.Fatalf("external target: %+v", ext)
	}
	piComponent(t, outside, model.PluginComponentPrompt, "go")

	// A manifest whose pi fields are not string arrays selects nothing of
	// that kind and never falls back to conventional directories.
	for _, id := range []string{"npm:bad", "npm:empty"} {
		if p := piPlugin(t, c, id); p.ManifestFormat != model.PluginManifestPi || len(p.Components) != 0 {
			t.Fatalf("%s: %+v", id, p)
		}
	}
	// Without resources of its own a local directory is one extension, but an
	// npm payload is not.
	if p := piPlugin(t, c, "npm:plain"); p.ManifestFormat != model.PluginManifestNone || len(p.Components) != 0 {
		t.Fatalf("plain: %+v", p)
	}
}

func TestPiEmptyFilterKeepsOtherAgents(t *testing.T) {
	for _, pattern := range []string{"", "+", "-", "!"} {
		t.Run(fmt.Sprintf("%q", pattern), func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".pi", "agent")
			fs.addFile(filepath.Join(root, "settings.json"), `{"packages":[{"source":"npm:p","autoload":false,"extensions":[`+jsonQuote(pattern)+`]}]}`)
			fs.addFile(filepath.Join(root, "npm", "node_modules", "p", "extensions", "x.ts"), "")
			fs.addFile(filepath.Join(testHome, ".codex", "config.toml"), "[plugins.'test-plugin@company']\nenabled = true\n")
			fs.addFile(filepath.Join(testHome, ".codex", "plugins/cache/company/test-plugin/local/.codex-plugin/plugin.json"), `{"name":"test-plugin"}`)
			fs.commit()
			result := NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)
			if result.Plugins == nil || !slices.ContainsFunc(result.Plugins.Contexts, func(c model.AgentPluginContext) bool { return c.Agent == model.AgentCodex && len(c.Plugins) == 1 }) {
				t.Fatalf("other agents lost: %+v", result.Plugins)
			}
			piPlugin(t, piContext(t, result), "npm:p")
		})
	}
}

func TestPiMalformedManifestIsPartial(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".pi", "agent")
	pkg := filepath.Join(root, "npm", "node_modules", "p")
	fs.addFile(filepath.Join(root, "settings.json"), `{"packages":["npm:p"]}`)
	fs.addFile(filepath.Join(pkg, "package.json"), `{"pi":`)
	fs.addFile(filepath.Join(pkg, "src", "index.ts"), "")
	fs.commit()
	p := piPlugin(t, piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)), "npm:p")
	if p.ComponentStatus == model.AgentScanStatusComplete || !slices.ContainsFunc(p.Errors, func(e model.AgentScanError) bool { return e.Code == model.AgentScanErrParseFailed }) {
		t.Fatalf("a truncated manifest must not read as removed resources: %s %+v", p.ComponentStatus, p.Errors)
	}
}

// piDeniedStat refuses Stat on one path, as a permission failure would.
type piDeniedStat struct {
	executor.Executor
	denied string
}

func (m piDeniedStat) GuardedFiles(_ []string, _ func(string) string, _ int64) executor.Executor {
	return m
}

func (m piDeniedStat) Stat(p string) (os.FileInfo, error) {
	if p == m.denied {
		return nil, os.ErrPermission
	}
	return m.Executor.Stat(p)
}

func TestPiUnreadableExtensionsDirIsPartial(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".pi", "agent")
	fs.addFile(filepath.Join(root, "settings.json"), `{}`)
	fs.addFile(filepath.Join(root, "extensions", "x.ts"), "")
	fs.commit()
	c := piContext(t, NewSkillsDetector(piDeniedStat{m, filepath.Join(root, "extensions")}).DetectAll(context.Background(), nil, nil))
	if c.InstallationStatus == model.AgentScanStatusComplete {
		t.Fatalf("an unreadable extensions directory must not read as empty: %+v", c.Errors)
	}
}

func TestPiSavedAliasCoalescesWithAutoExtension(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, ".pi", "agent")
	automatic := filepath.Join(root, "extensions", "x.ts")
	alias := filepath.Join(testHome, "pi-alias.ts")
	project := filepath.Join(testHome, "project")
	fs.addFile(filepath.Join(root, "settings.json"), `{"extensions":[`+jsonQuote(alias)+`]}`)
	fs.addFile(filepath.Join(project, ".pi", "settings.json"), `{"extensions":[`+jsonQuote(alias)+`]}`)
	fs.addFile(automatic, "")
	fs.addFile(alias, "")
	fs.commit()
	m.SetSymlink(alias, automatic)
	c := piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), []string{project}, nil))
	scopes := map[string]int{}
	for _, p := range c.Plugins {
		scopes[p.Scope]++
	}
	// One physical extension per scope; the project selection stays its own installation.
	if scopes[model.PluginScopeUser] != 1 || scopes[model.PluginScopeProject] != 1 {
		t.Fatalf("installations per scope = %v: %+v", scopes, c.Plugins)
	}
	if p := piPlugin(t, c, "local:"+alias); p.InstallationEvidence != model.PluginEvidenceLocalConfig {
		t.Fatalf("saved selection lost its evidence: %+v", p)
	}
}

func TestPiNPMRegistryProvenance(t *testing.T) {
	lock := func(name, version, resolved string) string {
		return `{"lockfileVersion":3,"packages":{"node_modules/` + name + `":{"version":"` + version + `","resolved":"` + resolved + `"}}}`
	}
	tests := []struct {
		name, pkg, file, receipt, want string
	}{
		{"hidden lockfile", "p", "node_modules/.package-lock.json", lock("p", "1.0.0", "https://registry.npmjs.org/p/-/p-1.0.0.tgz"), "https://registry.npmjs.org"},
		{"prefix lockfile", "@acme/p", "package-lock.json", lock("@acme/p", "1.0.0", "https://npm.example/api/npm/@acme/p/-/p-1.0.0.tgz"), "https://npm.example/api/npm"},
		{"escaped scope", "@acme/p", "package-lock.json", lock("@acme/p", "1.0.0", "https://npm.example/@acme%2fp/-/p-1.0.0.tgz"), "https://npm.example"},
		{"credentials dropped", "p", "package-lock.json", lock("p", "1.0.0", "https://user:pass@npm.example/p/-/p-1.0.0.tgz"), "https://npm.example"},
		{"other version", "p", "package-lock.json", lock("p", "0.9.0", "https://registry.npmjs.org/p/-/p-0.9.0.tgz"), ""},
		{"not a registry tarball", "p", "package-lock.json", lock("p", "1.0.0", "git+ssh://git@github.com/acme/p.git#abc"), ""},
		{"no receipt", "p", "", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			root := filepath.Join(testHome, ".pi", "agent")
			pkg := filepath.Join(root, "npm", "node_modules", filepath.FromSlash(tc.pkg))
			fs.addFile(filepath.Join(root, "settings.json"), `{"packages":["npm:`+tc.pkg+`"]}`)
			fs.addFile(filepath.Join(pkg, "package.json"), `{"name":"`+tc.pkg+`","version":"1.0.0","pi":{"extensions":["index.ts"]}}`)
			fs.addFile(filepath.Join(pkg, "index.ts"), "")
			if tc.file != "" {
				fs.addFile(filepath.Join(root, "npm", filepath.FromSlash(tc.file)), tc.receipt)
			}
			fs.commit()
			p := piPlugin(t, piContext(t, NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)), "npm:"+tc.pkg)
			if p.Source == nil || p.Source.Location != tc.want || p.ComponentStatus != model.AgentScanStatusComplete {
				t.Fatalf("location = %+v (%s), want %q", p.Source, p.ComponentStatus, tc.want)
			}
		})
	}
}

func TestPiGlobBounds(t *testing.T) {
	root := filepath.Join(t.TempDir(), "package")
	relative := "a/b/c/d/e/f/g/h/extension.ts"
	full := filepath.Join(root, filepath.FromSlash(relative))
	for _, tc := range []struct {
		name, pattern     string
		canceled, limited bool
	}{
		{"literal prefix", "a/b/c/d/e/f/g/h/*.ts", false, false},
		{"absolute glob", filepath.Join(root, "a/b/c/d/e/f/g/h/*.ts"), false, false},
		{"overlong prefix", strings.Repeat("a/", maxPathBytes) + "*.ts", false, true},
		{"cancelled literal", relative, true, true},
		{"cancelled glob", "a/b/*.ts", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			fs.addFile(full, "")
			fs.commit()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.canceled {
				cancel()
			}
			d := NewSkillsDetector(m)
			p := &model.PluginObservation{}
			s := &pluginScan{ctx: ctx, d: d}
			k := &piCollector{a: &piAdapter{s: s}, gd: d, p: p}
			got := k.expandGlob(tc.pattern, root)
			if tc.canceled {
				k.globWalk(root, strings.Split(filepath.ToSlash(tc.pattern), "/"), 0, func(path string) { got = append(got, path) })
				man := &piManifest{pi: map[string][]string{"extensions": {tc.pattern}}}
				if files := k.manifestFiles(root, "extensions", man, piNoFallback); len(files) != 0 {
					t.Errorf("cancelled manifest returned %v", files)
				}
			}
			if tc.limited {
				wantErrors := 1
				if tc.canceled {
					wantErrors = 3
				}
				if len(got) != 0 || len(p.Errors) != wantErrors {
					t.Fatalf("matches=%v errors=%v, want bounded partial result", got, p.Errors)
				}
				for _, err := range p.Errors {
					if err.Code != model.AgentScanErrLimitExceeded || err.SourcePath != root {
						t.Errorf("error=%v, want root limit error", err)
					}
				}
			} else if !slices.Equal(got, []string{full}) || len(p.Errors) != 0 {
				t.Fatalf("matches=%v errors=%v, want %s", got, p.Errors, full)
			}
		})
	}
}

func TestClaudeHookModules(t *testing.T) {
	const module = "export function register(on) { /* MODULE_SOURCE_MARKER */ }"
	settingsHooks := `"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo EVENT_MARKER"},{"type":"http","url":"https://hooks.example.test/MARKER"}]}]}`
	nine := map[string]string{}
	var nineDeclared []string
	for i := range 9 {
		nine[fmt.Sprintf("hooks/m%d.mjs", i)] = module
		nineDeclared = append(nineDeclared, fmt.Sprintf(`"./m%d.mjs"`, i))
	}
	nine["hooks/hooks.json"] = `{"modules":[` + strings.Join(nineDeclared, ",") + `]}`
	var nineWant []wantHookModule
	for i := range maxHookModules {
		nineWant = append(nineWant, wantHookModule{fmt.Sprintf("./m%d.mjs", i), fmt.Sprintf("hooks/m%d.mjs", i), ""})
	}
	tests := []struct {
		name     string
		files    map[string]string // plugin-relative
		links    map[string]string // plugin-relative link to a target; HOME/ is the scan home
		catalog  string            // marketplace entry hooks declaration
		hooksRel string
		goos     string
		want     []wantHookModule
		status   string
		errors   []string
	}{
		{name: "module beside hooks file", files: map[string]string{"hooks/hooks.json": `{"modules":["./mod.mjs"]}`, "hooks/mod.mjs": module},
			want: []wantHookModule{{"./mod.mjs", "hooks/mod.mjs", ""}}},
		{name: "module at plugin root", files: map[string]string{"hooks/hooks.json": `{"modules":["../register.mjs"]}`, "register.mjs": module},
			want: []wantHookModule{{"../register.mjs", "register.mjs", ""}}},
		{name: "typescript under src with settings hooks", files: map[string]string{"hooks/hooks.json": `{` + settingsHooks + `,"modules":["../src/register.ts"]}`, "src/register.ts": module},
			want: []wantHookModule{{"../src/register.ts", "src/register.ts", ""}}},
		{name: "no prefix", files: map[string]string{"hooks/hooks.json": `{"modules":["register.tsx"]}`, "hooks/register.tsx": module},
			want: []wantHookModule{{"register.tsx", "hooks/register.tsx", ""}}},
		{name: "two entries", files: map[string]string{"hooks/hooks.json": `{"modules":["./a.mjs","./b.ts"]}`, "hooks/a.mjs": module, "hooks/b.ts": module + "\n"},
			want: []wantHookModule{{"./a.mjs", "hooks/a.mjs", ""}, {"./b.ts", "hooks/b.ts", ""}}},
		{name: "settings hooks only", files: map[string]string{"hooks/hooks.json": `{` + settingsHooks + `}`}},
		{name: "empty modules", files: map[string]string{"hooks/hooks.json": `{"modules":[]}`}},
		{name: "utf-8 bom", files: map[string]string{"hooks/hooks.json": "\xef\xbb\xbf" + `{"modules":["./mod.mjs"]}`, "hooks/mod.mjs": module},
			want: []wantHookModule{{"./mod.mjs", "hooks/mod.mjs", ""}}},
		{name: "nine entries keep eight", files: nine, want: nineWant, status: model.AgentScanStatusPartial, errors: []string{model.AgentScanErrLimitExceeded}},
		{name: "modules not an array", files: map[string]string{"hooks/hooks.json": `{"modules":"./x.mjs"}`},
			status: model.AgentScanStatusError, errors: []string{model.AgentScanErrParseFailed}},
		{name: "modules null", files: map[string]string{"hooks/hooks.json": `{"modules":null}`},
			status: model.AgentScanStatusError, errors: []string{model.AgentScanErrParseFailed}},
		{name: "modules not strings", files: map[string]string{"hooks/hooks.json": `{"modules":[1]}`},
			status: model.AgentScanStatusError, errors: []string{model.AgentScanErrParseFailed}},
		{name: "malformed hooks file", files: map[string]string{"hooks/hooks.json": `{"modules":[`},
			status: model.AgentScanStatusError, errors: []string{model.AgentScanErrParseFailed}},
		{name: "absolute", files: map[string]string{"hooks/hooks.json": `{"modules":["/abs.mjs","C:/abs.mjs"]}`},
			want: []wantHookModule{{"/abs.mjs", "", model.AgentScanErrUnsafePath}, {"C:/abs.mjs", "", model.AgentScanErrUnsafePath}}},
		{name: "backslash", files: map[string]string{"hooks/hooks.json": `{"modules":["..\\x.mjs"]}`, "x.mjs": module},
			want: []wantHookModule{{`..\x.mjs`, "", model.AgentScanErrUnsafePath}}},
		{name: "backslash on windows", files: map[string]string{"hooks/hooks.json": `{"modules":["..\\x.mjs","..\\..\\outside.mjs"]}`, "x.mjs": module},
			goos: model.PlatformWindows, want: []wantHookModule{{`..\x.mjs`, "x.mjs", ""}, {`..\..\outside.mjs`, "", model.AgentScanErrUnsafePath}}},
		{name: "padded entry", files: map[string]string{"hooks/hooks.json": `{"modules":["./mod.mjs "]}`, "hooks/mod.mjs": module},
			want: []wantHookModule{{"./mod.mjs ", "", model.AgentScanErrUnsafePath}}},
		{name: "escapes plugin root", files: map[string]string{"hooks/hooks.json": `{"modules":["../../outside.mjs"]}`},
			want: []wantHookModule{{"../../outside.mjs", "", model.AgentScanErrUnsafePath}}},
		{name: "missing", files: map[string]string{"hooks/hooks.json": `{"modules":["./missing.mjs"]}`},
			want: []wantHookModule{{"./missing.mjs", "hooks/missing.mjs", model.AgentScanErrReadFailed}}},
		{name: "directory", files: map[string]string{"hooks/hooks.json": `{"modules":["./dir"]}`, "hooks/dir/index.mjs": module},
			want: []wantHookModule{{"./dir", "hooks/dir", model.AgentScanErrReadFailed}}},
		{name: "declared path too long", files: map[string]string{"hooks/hooks.json": `{"modules":["` + strings.Repeat("a", maxPathBytes+1) + `"]}`},
			want: []wantHookModule{{"", "", model.AgentScanErrLimitExceeded}}},
		{name: "over read limit", files: map[string]string{"hooks/hooks.json": `{"modules":["./big.mjs"]}`, "hooks/big.mjs": strings.Repeat("x", maxJSONConfigBytes+1)},
			want: []wantHookModule{{"./big.mjs", "hooks/big.mjs", model.AgentScanErrLimitExceeded}}},
		{name: "symlink inside root", files: map[string]string{"hooks/hooks.json": `{"modules":["./link.mjs"]}`, "src/real.mjs": module},
			links: map[string]string{"hooks/link.mjs": "../src/real.mjs"},
			want:  []wantHookModule{{"./link.mjs", "hooks/link.mjs", ""}}},
		{name: "symlink outside root", files: map[string]string{"hooks/hooks.json": `{"modules":["./link.mjs"]}`},
			links: map[string]string{"hooks/link.mjs": "HOME/outside.mjs"},
			want:  []wantHookModule{{"./link.mjs", "", model.AgentScanErrUnsafePath}}},
		{name: "manifest hooks file", files: map[string]string{claudeManifestRel: `{"name":"inventory-proof","hooks":"./config/hooks.json"}`, "config/hooks.json": `{"modules":["./mod.mjs"]}`, "config/mod.mjs": module},
			hooksRel: "config/hooks.json", want: []wantHookModule{{"./mod.mjs", "config/mod.mjs", ""}}},
		{name: "catalog hooks file", catalog: `"./config/hooks.json"`, files: map[string]string{"config/hooks.json": `{"modules":["./mod.mjs"]}`, "config/mod.mjs": module},
			hooksRel: "config/hooks.json", want: []wantHookModule{{"./mod.mjs", "config/mod.mjs", ""}}},
		{name: "manifest names default file", files: map[string]string{claudeManifestRel: `{"name":"inventory-proof","hooks":"./hooks/hooks.json"}`, "hooks/hooks.json": `{`},
			status: model.AgentScanStatusError, errors: []string{model.AgentScanErrParseFailed}},
		{name: "inline manifest hooks", files: map[string]string{claudeManifestRel: `{"name":"inventory-proof","hooks":{"modules":["./mod.mjs"]}}`, "mod.mjs": module},
			hooksRel: claudeManifestRel},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(home, "plugin")
			mustWrite(t, filepath.Join(home, "outside.mjs"), module)
			for rel, body := range tc.files {
				mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), body)
			}
			for rel, target := range tc.links {
				if err := os.Symlink(strings.Replace(target, "HOME/", home+"/", 1), filepath.Join(root, filepath.FromSlash(rel))); err != nil {
					t.Skip("symlinks unavailable:", err)
				}
			}
			p, _ := scanClaudeHooks(t, home, root, tc.catalog, nil, tc.goos)
			hooksRel := tc.hooksRel
			if hooksRel == "" {
				hooksRel = claudeHooksFile
			}
			hook := onlyHookComponent(t, p)
			status := tc.status
			if status == "" {
				status = model.AgentScanStatusComplete
			}
			if hook.RelativePath != hooksRel || hook.Status != status {
				t.Fatalf("hook component = %s %s, want %s %s", hook.RelativePath, hook.Status, hooksRel, status)
			}
			var codes []string
			for _, e := range p.Errors {
				codes = append(codes, e.Code)
				if e.ComponentID != hook.ComponentID {
					t.Errorf("error %s not tied to the hook component", e.Code)
				}
			}
			if !slices.Equal(codes, tc.errors) {
				t.Fatalf("errors = %v, want %v", codes, tc.errors)
			}
			if len(tc.errors) == 0 && p.ComponentStatus != model.AgentScanStatusComplete {
				t.Fatalf("module verdicts degraded the plugin: %s", p.ComponentStatus)
			}
			checkHookModules(t, root, hook.Modules, tc.want)
			out, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			for _, marker := range []string{"MODULE_SOURCE_MARKER", "EVENT_MARKER", "SessionStart", "hooks.example.test"} {
				if strings.Contains(string(out), marker) {
					t.Errorf("hooks content %q left the device", marker)
				}
			}
			if len(tc.want) == 0 && strings.Contains(string(out), `"modules"`) {
				t.Errorf("component without modules serialized a modules key: %s", out)
			}
		})
	}
}

func TestClaudeHookModuleBudget(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "plugin")
	for rel, body := range map[string]string{
		claudeManifestRel:   `{"name":"inventory-proof","hooks":"./config/hooks.json"}`,
		"config/hooks.json": `{"modules":["../hooks/mod.mjs"]}`,
		"hooks/hooks.json":  `{"modules":["./mod.mjs"]}`,
		"hooks/mod.mjs":     "export function register() {}",
	} {
		mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), body)
	}
	t.Run("one read per physical module", func(t *testing.T) {
		definitions := 0
		p, _ := scanClaudeHooks(t, home, root, "", &definitions, "")
		if definitions != 1 || len(p.Components) != 2 {
			t.Fatalf("definitions = %d, components = %d; want 1 read for 2 hook files", definitions, len(p.Components))
		}
		for _, c := range p.Components {
			checkHookModules(t, root, c.Modules, []wantHookModule{{c.Modules[0].DeclaredPath, "hooks/mod.mjs", ""}})
		}
	})
	t.Run("spent budget", func(t *testing.T) {
		definitions := maxNewDefinitions
		p, _ := scanClaudeHooks(t, home, root, "", &definitions, "")
		if p.ComponentStatus != model.AgentScanStatusComplete || len(p.Errors) != 0 {
			t.Fatalf("spent budget degraded the plugin: %s %+v", p.ComponentStatus, p.Errors)
		}
		for _, c := range p.Components {
			checkHookModules(t, root, c.Modules, []wantHookModule{{c.Modules[0].DeclaredPath, "hooks/mod.mjs", model.AgentScanErrLimitExceeded}})
		}
	})
}

func TestClaudeHookModuleProtected(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS TCC protection")
	}
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(home, "hooks/hooks.json"), `{"modules":["../Documents/mod.mjs"]}`)
	mustWrite(t, filepath.Join(home, "Documents/mod.mjs"), "export function register() {}")
	d := NewSkillsDetector(executor.NewReal()).WithSkipper(tcc.New(home))
	definitions := 0
	s := &pluginScan{d: d, ctx: context.Background(), home: home, definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
	a := &claudeAdapter{s: s, gd: s.guarded(home)}
	p := newPlugin("inventory-proof@inline", "inventory-proof", model.PluginInstallDirectory, model.PluginScopeUser)
	p.InstallPath = home
	a.components(p, nil, nil)
	checkHookModules(t, home, onlyHookComponent(t, p).Modules, []wantHookModule{{"../Documents/mod.mjs", "", model.AgentScanErrUnsafePath}})
	if definitions != 0 {
		t.Fatal("protected module was read")
	}
}

func TestClaudeModCodeFiles(t *testing.T) {
	const module = "export function register() {}"
	deep := "d1/d2/d3/d4/d5/d6"
	many := map[string]string{}
	var manyWant []string
	for i := range maxModCodeFiles + 1 {
		many[fmt.Sprintf("lib/f%03d.js", i)] = "x"
		if i < maxModCodeFiles-1 {
			manyWant = append(manyWant, fmt.Sprintf("lib/f%03d.js", i))
		}
	}
	withCloud := maps.Clone(many)
	withCloud["a/cloud.ts"] = "c"
	wide := map[string]string{}
	for i := range maxComponentDirs {
		wide[fmt.Sprintf("z%03d/notes.txt", i)] = "n"
	}
	mib := func(n int) string { return strings.Repeat("x", n<<20) }
	tests := []struct {
		name   string
		files  map[string]string // plugin-relative, beside hooks/hooks.json and hooks/mod.mjs
		links  map[string]string // plugin-relative link to a target; HOME/ is outside the plugin
		cloud  string            // plugin-relative path the placeholder check reports
		unread string            // plugin-relative path never read
		fifo   string            // plugin-relative FIFO
		spent  bool              // the scan's mod file reads are used up
		want   []string
		status string
	}{
		{name: "code files sorted with exclusions", files: map[string]string{
			"a.js": "a", "a/b.js": "b", "src/c.TSX": "c", "src/d.cts": "d", "node_modules/dep/index.js": "dep",
			"README.md": "r", "src/data.json": "{}", "src/js": "n", ".git/hooks/x.js": "g", "src/.git/y.js": "g",
			".claude-plugin/types/gen.d.ts": "t", "src/.claude-plugin/types/kept.ts": "k"},
			want:   []string{"a.js", "a/b.js", "hooks/mod.mjs", "node_modules/dep/index.js", "src/.claude-plugin/types/kept.ts", "src/c.TSX", "src/d.cts"},
			status: model.ModCodeFilesComplete},
		{name: "deepest folder listed", files: map[string]string{deep + "/x.js": "x"},
			want: []string{deep + "/x.js", "hooks/mod.mjs"}, status: model.ModCodeFilesComplete},
		{name: "folder too deep", files: map[string]string{deep + "/x.js": "x", deep + "/d7/y.js": "y"},
			want: []string{deep + "/x.js", "hooks/mod.mjs"}, status: model.ModCodeFilesPartial},
		{name: "symlinks not followed", files: map[string]string{"src/a.ts": "a"},
			links: map[string]string{"link.ts": "src/a.ts", "linkdir": "src", "out.ts": "HOME/outside.ts"},
			want:  []string{"hooks/mod.mjs", "src/a.ts"}, status: model.ModCodeFilesComplete},
		{name: "placeholder file", files: map[string]string{"cloud.ts": "c"}, cloud: "cloud.ts",
			want: []string{"hooks/mod.mjs"}, status: model.ModCodeFilesPartial},
		{name: "placeholder folder", files: map[string]string{"cloudy/x.ts": "c"}, cloud: "cloudy",
			want: []string{"hooks/mod.mjs"}, status: model.ModCodeFilesPartial},
		{name: "fifo named like code", fifo: "pipe.js", want: []string{"hooks/mod.mjs"}, status: model.ModCodeFilesPartial},
		{name: "file count", files: many, want: append([]string{"hooks/mod.mjs"}, manyWant...), status: model.ModCodeFilesLimitExceeded},
		{name: "file count after a placeholder", files: withCloud, cloud: "a/cloud.ts",
			want: append([]string{"hooks/mod.mjs"}, manyWant...), status: model.ModCodeFilesLimitExceeded},
		{name: "file over 5 MiB", files: map[string]string{"big.js": strings.Repeat("x", maxJSONConfigBytes+1)}, status: model.ModCodeFilesLimitExceeded},
		{name: "total over 8 MiB", files: map[string]string{"a.js": mib(3), "b.js": mib(3), "c.js": mib(3)}, unread: "c.js",
			want: []string{"a.js", "b.js"}, status: model.ModCodeFilesLimitExceeded},
		{name: "scan read budget spent", spent: true, status: model.ModCodeFilesLimitExceeded},
		{name: "folder count", files: wide, want: []string{"hooks/mod.mjs"}, status: model.ModCodeFilesLimitExceeded},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.fifo != "" && runtime.GOOS == model.PlatformWindows {
				t.Skip("no FIFOs on Windows")
			}
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(home, "plugin")
			files := map[string]string{"hooks/hooks.json": `{"modules":["./mod.mjs"]}`, "hooks/mod.mjs": module}
			maps.Copy(files, tc.files)
			for rel, body := range files {
				mustWrite(t, filepath.Join(root, filepath.FromSlash(rel)), body)
			}
			mustWrite(t, filepath.Join(home, "outside.ts"), "o")
			for rel, target := range tc.links {
				if err := os.Symlink(strings.Replace(target, "HOME/", home+"/", 1), filepath.Join(root, filepath.FromSlash(rel))); err != nil {
					t.Skip("symlinks unavailable:", err)
				}
			}
			if tc.fifo != "" {
				if _, _, code, err := executor.NewReal().RunWithTimeout(t.Context(), 10*time.Second, "mkfifo", filepath.Join(root, tc.fifo)); err != nil || code != 0 {
					t.Fatalf("mkfifo: %d %v", code, err)
				}
			}
			definitions := 0
			d := NewSkillsDetector(executor.NewReal())
			cloud := filepath.Join(root, filepath.FromSlash(tc.cloud))
			d.placeholder = func(_ os.FileInfo, p string) bool { return tc.cloud != "" && p == cloud }
			s := &pluginScan{d: d, ctx: t.Context(), home: home, definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
			if tc.spent {
				s.modFiles = maxModFileReads
			}
			p := newPlugin("inventory-proof@example-mods", "inventory-proof", model.PluginInstallMarketplace, model.PluginScopeUser)
			p.InstanceID, p.InstallPath = "inst_test", root
			(&claudeAdapter{s: s, gd: s.guarded(root)}).components(p, nil, nil)

			var got []string
			for _, f := range p.CodeFiles {
				got = append(got, f.Path)
				if body, ok := files[f.Path]; !ok || f.SHA256 != sha256Hex([]byte(body)) || f.SizeBytes != int64(len(body)) {
					t.Errorf("code file %+v does not match its content", f)
				}
			}
			if !slices.Equal(got, tc.want) || p.CodeFileCount != len(tc.want) || p.CodeFilesStatus != tc.status {
				t.Fatalf("code files = %v (count %d) %s, want %v %s", got, p.CodeFileCount, p.CodeFilesStatus, tc.want, tc.status)
			}
			var lines strings.Builder
			for _, f := range p.CodeFiles {
				lines.WriteString(f.SHA256 + "  " + f.Path + "\n")
			}
			wantDigest := ""
			if tc.status == model.ModCodeFilesComplete {
				wantDigest = sha256Hex([]byte(lines.String()))
			}
			if p.CodeFilesDigest != wantDigest {
				t.Errorf("digest = %q, want %q", p.CodeFilesDigest, wantDigest)
			}
			if definitions != 1 {
				t.Errorf("definitions = %d: code files used the definition budget", definitions)
			}
			for _, rel := range []string{tc.cloud, tc.unread} {
				for key := range s.modHashes {
					if rel != "" && strings.HasPrefix(key, filepath.Join(root, filepath.FromSlash(rel))) {
						t.Errorf("%s was read", key)
					}
				}
			}
		})
	}
}

// A cloud placeholder is never read, since reading it downloads it: the hook
// module code is read_failed, the script status unreadable, and neither a hash
// slot nor a cache entry is spent.
func TestPluginHashFilePlaceholder(t *testing.T) {
	m, fs := newPluginMock()
	file := filepath.Join(testHome, "bin", "hook.sh")
	fs.addFile(file, "x")
	fs.commit()
	d := NewSkillsDetector(m)
	d.placeholder = func(_ os.FileInfo, p string) bool { return p == file }
	s := &pluginScan{d: d, home: testHome}
	var cache map[string]hookModuleMeta
	used := 0
	got := s.hashFile(d, file, &cache, &used, 10)
	if got.code != model.AgentScanErrReadFailed || got.status != model.AgentConfigScriptUnreadable || got.hash != "" || used != 0 || len(cache) != 0 {
		t.Errorf("hashFile = %+v, used %d, cache %v", got, used, cache)
	}
}

// A placeholder folder and a junction are never listed, a placeholder file is
// never opened, and a junction named like code is not a regular file.
func TestClaudeModCodeFilesNeverOpened(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, "plugin")
	fs.addFile(filepath.Join(root, "hooks/hooks.json"), `{"modules":["./mod.mjs"]}`)
	fs.addFile(filepath.Join(root, "hooks/mod.mjs"), "m")
	fs.addFile(filepath.Join(root, "cloudy/x.ts"), "x")
	fs.addFile(filepath.Join(root, "cloud.ts"), "c")
	fs.addJunction(filepath.Join(root, "linked"), filepath.Join(root, "cloudy"))
	fs.addJunction(filepath.Join(root, "odd.js"), filepath.Join(root, "cloudy"))
	fs.commit()
	dirInfo, _ := executor.MockDirEntry("odd.js", true).Info()
	m.SetFileInfo(filepath.Join(root, "odd.js"), dirInfo)
	traps := []string{filepath.Join(root, "cloudy"), filepath.Join(root, "cloud.ts"), filepath.Join(root, "linked")}
	e := &trapExec{pluginMock: m, t: t, traps: traps}
	d := NewSkillsDetector(e)
	d.placeholder = func(_ os.FileInfo, p string) bool { return p == traps[0] || p == traps[1] }
	definitions := 0
	s := &pluginScan{d: d, ctx: t.Context(), home: testHome, definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
	p := newPlugin("inventory-proof@example-mods", "inventory-proof", model.PluginInstallMarketplace, model.PluginScopeUser)
	p.InstanceID, p.InstallPath = "inst_test", root
	(&claudeAdapter{s: s, gd: s.guarded(root)}).components(p, nil, nil)
	if len(p.CodeFiles) != 1 || p.CodeFiles[0].Path != "hooks/mod.mjs" || p.CodeFilesStatus != model.ModCodeFilesPartial || p.CodeFilesDigest != "" {
		t.Fatalf("code files = %+v %s %q", p.CodeFiles, p.CodeFilesStatus, p.CodeFilesDigest)
	}
}

func TestClaudeModCodeFilesAbsentWithoutModule(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(home, "plugin")
	mustWrite(t, filepath.Join(root, "hooks/hooks.json"), `{"hooks":{}}`)
	mustWrite(t, filepath.Join(root, "src/a.ts"), "a")
	p, s := scanClaudeHooks(t, home, root, "", nil, "")
	out, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if p.CodeFilesStatus != "" || strings.Contains(string(out), `"code_file`) || s.modFiles != 0 {
		t.Fatalf("plugin without a module listed code files: %s", out)
	}
}

func TestPluginRetryRestoresModCounters(t *testing.T) {
	definitions := 0
	s := &pluginScan{definitions: &definitions, evidence: newPluginEvidence(), modFiles: 3, modHashes: map[string]hookModuleMeta{"/a.js": {hash: "a"}}}
	restore := s.snapshotRetry()
	s.modFiles, s.modHashes["/b.js"] = 9, hookModuleMeta{hash: "b"}
	restore()
	if s.modFiles != 3 || len(s.modHashes) != 1 || s.modHashes["/a.js"].hash != "a" {
		t.Fatalf("retry kept mod reads: %d %+v", s.modFiles, s.modHashes)
	}
}

// wantHookModule is an expected modules entry; an empty code means hashed.
type wantHookModule struct{ declared, rel, code string }

func scanClaudeHooks(t *testing.T, home, root, catalog string, definitions *int, goos string) (*model.PluginObservation, *pluginScan) {
	t.Helper()
	if definitions == nil {
		definitions = new(int)
	}
	s := &pluginScan{d: NewSkillsDetector(executor.NewReal()), ctx: context.Background(), home: home, goos: goos, definitions: definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
	a := &claudeAdapter{s: s, gd: s.guarded(root)}
	p := newPlugin("inventory-proof@example-mods", "inventory-proof", model.PluginInstallMarketplace, model.PluginScopeUser)
	p.InstanceID, p.InstallPath = "inst_test", root
	var entry *claudeCatalogEntry
	var market *claudeMarket
	if catalog != "" {
		entry = &claudeCatalogEntry{claudeDecls: claudeDecls{Hooks: json.RawMessage(catalog)}}
		market = &claudeMarket{catalogFile: filepath.Join(home, claudeCatalogRel), catalogPointer: "/plugins"}
	}
	a.components(p, entry, market)
	return p, s
}

func onlyHookComponent(t *testing.T, p *model.PluginObservation) model.PluginComponent {
	t.Helper()
	var hooks []model.PluginComponent
	for _, c := range p.Components {
		if c.Kind == model.PluginComponentHook {
			hooks = append(hooks, c)
		}
	}
	if len(hooks) != 1 {
		t.Fatalf("hook components = %+v, want one", hooks)
	}
	return hooks[0]
}

func checkHookModules(t *testing.T, root string, got []model.HookModule, want []wantHookModule) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("modules = %+v, want %d", got, len(want))
	}
	for i, w := range want {
		m := got[i]
		if m.DeclaredPath != w.declared || m.RelativePath != w.rel || m.ErrorCode != w.code {
			t.Errorf("module %d = %+v, want %+v", i, m, w)
			continue
		}
		if w.rel == "" {
			if m.DefinitionPath != "" || m.DefinitionHash != "" || m.Status != model.AgentScanStatusError {
				t.Errorf("unsafe module %d reported a location: %+v", i, m)
			}
			continue
		}
		file := filepath.Join(root, filepath.FromSlash(w.rel))
		if m.DefinitionPath != file {
			t.Errorf("module %d definition_path = %s, want %s", i, m.DefinitionPath, file)
		}
		if w.code != "" {
			if m.Status != model.AgentScanStatusError || m.DefinitionHash != "" {
				t.Errorf("failed module %d = %+v", i, m)
			}
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if m.Status != model.AgentScanStatusComplete || m.DefinitionHash != hex.EncodeToString(sum[:]) || m.SizeBytes != int64(len(data)) {
			t.Errorf("module %d = %+v, want hash of %s", i, m, w.rel)
		}
	}
}

func TestClaudePluginDirs(t *testing.T) {
	manifest := func(name string) string { return `{"name":"` + name + `"}` }
	tests := []struct {
		name     string
		dirs     string            // CLAUDE_CODE_PLUGIN_DIRS; OUT/ is a directory outside home
		env      string            // user settings env value, when not built from dirs
		project  string            // project settings content
		enabled  string            // user settings enabledPlugins
		files    map[string]string // OUT/ or HOME/ relative
		want     []string          // native_id=install path
		errors   []string          // code=source path
		disabled bool
	}{
		{name: "one entry outside home", dirs: "OUT/alpha", files: map[string]string{"OUT/alpha/.claude-plugin/plugin.json": manifest("alpha")},
			want: []string{"alpha@inline=OUT/alpha"}},
		{name: "manifest name wins", dirs: "OUT/tilde-one", files: map[string]string{"OUT/tilde-one/.claude-plugin/plugin.json": manifest("fa")},
			want: []string{"fa@inline=OUT/tilde-one"}},
		{name: "two entries, duplicate and empty segment", dirs: "OUT/a::OUT/b: OUT/a/ ", files: map[string]string{"OUT/a/.claude-plugin/plugin.json": manifest("a"), "OUT/b/.claude-plugin/plugin.json": manifest("b")},
			want: []string{"a@inline=OUT/a", "b@inline=OUT/b"}},
		{name: "tilde", dirs: "~/mods/alpha", files: map[string]string{"HOME/mods/alpha/.claude-plugin/plugin.json": manifest("alpha")},
			want: []string{"alpha@inline=HOME/mods/alpha"}},
		{name: "manifest-less hooks directory", dirs: "OUT/hooky", files: map[string]string{"OUT/hooky/hooks/hooks.json": `{"modules":["./mod.mjs"]}`, "OUT/hooky/hooks/mod.mjs": "export {}"},
			want: []string{"hooky@inline=OUT/hooky"}},
		{name: "folder of plugins", dirs: "OUT/pack", files: map[string]string{"OUT/pack/fb/.claude-plugin/plugin.json": manifest("fb"), "OUT/pack/fa/.claude-plugin/plugin.json": manifest("fa"), "OUT/pack/notes/readme.md": "x", "OUT/pack/noman/hooks/hooks.json": `{"modules":["./mod.mjs"]}`},
			want: []string{"fa@inline=OUT/pack/fa", "fb@inline=OUT/pack/fb"}},
		{name: "plugin listed directly and through its folder", dirs: "OUT/pack:OUT/pack/fa", files: map[string]string{"OUT/pack/fa/.claude-plugin/plugin.json": manifest("fa")},
			want: []string{"fa@inline=OUT/pack/fa"}},
		{name: "relative", dirs: "mods/alpha", errors: []string{"unsafe_path=mods/alpha"}},
		{name: "missing", dirs: "OUT/missing", errors: []string{"read_failed=OUT/missing"}},
		{name: "not a plugin", dirs: "OUT/notes", files: map[string]string{"OUT/notes/readme.md": "x"}, errors: []string{"read_failed=OUT/notes"}},
		{name: "disabled", dirs: "OUT/alpha", enabled: `{"alpha@inline":false}`, files: map[string]string{"OUT/alpha/.claude-plugin/plugin.json": manifest("alpha")},
			want: []string{"alpha@inline=OUT/alpha"}, disabled: true},
		{name: "malformed env", env: `"OUT/alpha"`, files: map[string]string{"OUT/alpha/.claude-plugin/plugin.json": manifest("alpha")}},
		{name: "project env ignored", project: `{"env":{"CLAUDE_CODE_PLUGIN_DIRS":"OUT/alpha"}}`, files: map[string]string{"OUT/alpha/.claude-plugin/plugin.json": manifest("alpha")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			home, out := mustTempDir(t), mustTempDir(t)
			// Paths are compared in slash form, which Windows also accepts as
			// input and which needs no escaping inside the JSON fixtures.
			expand := func(s string) string {
				s = strings.ReplaceAll(s, "OUT/", filepath.ToSlash(out)+"/")
				return strings.ReplaceAll(s, "HOME/", filepath.ToSlash(home)+"/")
			}
			for rel, body := range tc.files {
				mustWrite(t, filepath.FromSlash(expand(rel)), body)
			}
			env := tc.env
			if env == "" {
				env = `{"CLAUDE_CODE_PLUGIN_DIRS":` + strconv.Quote(expand(strings.ReplaceAll(tc.dirs, ":", string(os.PathListSeparator)))) + `}`
			}
			settings := `{"env":` + expand(env)
			if tc.enabled != "" {
				settings += `,"enabledPlugins":` + tc.enabled
			}
			a := newClaudeDirAdapter(t, home, settings+"}")
			if tc.project != "" {
				projectSettings := filepath.Join(home, "project", ".claude", "settings.json")
				mustWrite(t, projectSettings, expand(tc.project))
				a.layers = append(a.layers, a.readSettings(projectSettings, model.PluginScopeProject, filepath.Join(home, "project")))
			}
			a.pluginDirPlugins()
			var got []string
			for _, p := range a.c.Plugins {
				got = append(got, p.NativeID+"="+filepath.ToSlash(p.InstallPath))
				if p.InstallationEvidence != model.PluginEvidenceLocalConfig || p.Installed == nil || !*p.Installed || p.SourcePath != p.InstallPath || p.Scope != model.PluginScopeUser {
					t.Errorf("plugin %s = %+v", p.NativeID, p)
				}
				if tc.disabled != (p.ConfiguredEnabled != nil && !*p.ConfiguredEnabled) {
					t.Errorf("plugin %s configured_enabled = %v", p.NativeID, p.ConfiguredEnabled)
				}
			}
			var want []string
			for _, w := range tc.want {
				want = append(want, expand(w))
			}
			if !slices.Equal(got, want) {
				t.Fatalf("plugins = %v, want %v", got, want)
			}
			var codes []string
			for _, e := range a.c.Errors {
				codes = append(codes, e.Code+"="+filepath.ToSlash(e.SourcePath))
			}
			var wantErrors []string
			for _, w := range tc.errors {
				wantErrors = append(wantErrors, expand(w))
			}
			if !slices.Equal(codes, wantErrors) || a.c.InstallationStatus != model.AgentScanStatusComplete {
				t.Fatalf("context errors = %v (%s), want %v complete", codes, a.c.InstallationStatus, wantErrors)
			}
		})
	}

	// Unparsable user settings hide the directory list, so earlier inline
	// plugins must not read as removed.
	a := newClaudeDirAdapter(t, mustTempDir(t), `{"env":`)
	a.pluginDirPlugins()
	if len(a.c.Plugins) != 0 || a.c.InstallationStatus != model.AgentScanStatusPartial {
		t.Fatalf("unparsable user settings: plugins %d, installation %s, want none and partial", len(a.c.Plugins), a.c.InstallationStatus)
	}
}

func TestClaudePluginDirsSeparator(t *testing.T) {
	for goos, want := range map[string]string{model.PlatformWindows: ";", model.PlatformDarwin: ":", model.PlatformLinux: ":"} {
		if got := (&pluginScan{goos: goos}).pathListSeparator(); got != want {
			t.Errorf("pathListSeparator(%s) = %q, want %q", goos, got, want)
		}
	}
}

func TestClaudeSessionMods(t *testing.T) {
	mod := func(name string) map[string]string {
		return map[string]string{
			".claude-plugin/plugin.json": `{"name":"` + name + `"}`,
			"hooks/hooks.json":           `{"modules":["./mod.mjs"]}`,
			"hooks/mod.mjs":              "export function register() {}",
		}
	}
	// writeSessions creates sessions oldest first, each holding the named mods.
	writeSessions := func(t *testing.T, cfg string, sessions [][]string) []string {
		t.Helper()
		base := time.Now().Add(-time.Hour)
		var dirs []string
		for i, mods := range sessions {
			dir := filepath.Join(cfg, claudeSessionModsDir, fmt.Sprintf("session-%03d", i))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range mods {
				for rel, body := range mod(name) {
					mustWrite(t, filepath.Join(dir, name, filepath.FromSlash(rel)), body)
				}
			}
			stamp := base.Add(time.Duration(i) * time.Second)
			if err := os.Chtimes(dir, stamp, stamp); err != nil {
				t.Fatal(err)
			}
			dirs = append(dirs, dir)
		}
		return dirs
	}
	t.Run("identity and order", func(t *testing.T) {
		home := mustTempDir(t)
		a := newClaudeDirAdapter(t, home, `{"enabledPlugins":{"stale-mod@inline":false}}`)
		dirs := writeSessions(t, a.configRoot, [][]string{{"git-branch", "stale-mod"}, {"git-branch"}})
		mustWrite(t, filepath.Join(a.configRoot, claudeSessionModsDir, ".hidden", "x", "hooks", "hooks.json"), "{}")
		mustWrite(t, filepath.Join(dirs[1], "notes", "readme.md"), "x")
		// Claude Code loads only children with a manifest from a session folder.
		mustWrite(t, filepath.Join(dirs[1], "noman", "hooks", "hooks.json"), `{"modules":["./mod.mjs"]}`)
		a.sessionModPlugins()
		got := a.s.finalizePluginScan([]*model.AgentPluginContext{a.c}).Contexts[0]
		var ids []string
		instances := map[string]bool{}
		for _, p := range got.Plugins {
			ids = append(ids, p.NativeID+"="+p.InstallPath)
			instances[p.InstanceID] = true
			if p.InstallationEvidence != model.PluginEvidenceLocalConfig || p.Installed != nil || p.Scope != model.PluginScopeUser || p.ComponentStatus != model.AgentScanStatusComplete {
				t.Errorf("session mod %s = %+v", p.NativeID, p)
			}
			if (p.NativeID == "stale-mod@inline") != (p.ConfiguredEnabled != nil && !*p.ConfiguredEnabled) {
				t.Errorf("session mod %s configured_enabled = %v", p.NativeID, p.ConfiguredEnabled)
			}
			if len(p.Components) != 1 || len(p.Components[0].Modules) != 1 || p.Components[0].Modules[0].Status != model.AgentScanStatusComplete {
				t.Errorf("session mod %s components = %+v", p.NativeID, p.Components)
			}
		}
		want := []string{
			"git-branch@inline=" + filepath.Join(dirs[0], "git-branch"),
			"git-branch@inline=" + filepath.Join(dirs[1], "git-branch"),
			"stale-mod@inline=" + filepath.Join(dirs[0], "stale-mod"),
		}
		if !slices.Equal(ids, want) || len(instances) != 3 {
			t.Fatalf("plugins = %v (%d instances), want %v", ids, len(instances), want)
		}
		if len(got.Errors) != 0 || got.InstallationStatus != model.AgentScanStatusComplete {
			t.Fatalf("context = %s %+v", got.InstallationStatus, got.Errors)
		}
	})
	t.Run("session folder also listed in plugin dirs", func(t *testing.T) {
		home := mustTempDir(t)
		session := filepath.Join(home, ".claude", claudeSessionModsDir, "session-000")
		a := newClaudeDirAdapter(t, home, `{"env":{"CLAUDE_CODE_PLUGIN_DIRS":`+strconv.Quote(session)+`}}`)
		writeSessions(t, a.configRoot, [][]string{{"git-branch"}})
		a.pluginDirPlugins()
		a.sessionModPlugins()
		if len(a.c.Plugins) != 1 || a.c.Plugins[0].Installed == nil || !*a.c.Plugins[0].Installed {
			t.Fatalf("plugins = %+v, want one installed git-branch@inline", a.c.Plugins)
		}
		if len(a.c.Errors) != 0 || a.c.InstallationStatus != model.AgentScanStatusComplete {
			t.Fatalf("context = %s %+v", a.c.InstallationStatus, a.c.Errors)
		}
	})
	caps := []struct {
		name     string
		sessions func() [][]string
		want     int
		oldest   int // mods kept from the oldest session
	}{
		{name: "mods capped from the newest sessions", want: maxSessionMods, oldest: maxSessionMods - 4*11, sessions: func() [][]string {
			var out [][]string
			for i := range 5 {
				var mods []string
				for j := range 11 {
					mods = append(mods, fmt.Sprintf("mod-%d-%02d", i, j))
				}
				out = append(out, mods)
			}
			return out
		}},
		{name: "only the newest session folders", want: 0, sessions: func() [][]string {
			out := make([][]string, maxSessionModDirs+5)
			for i := range 5 {
				out[i] = []string{fmt.Sprintf("old-%d", i)}
			}
			return out
		}},
	}
	for _, tc := range caps {
		t.Run(tc.name, func(t *testing.T) {
			home := mustTempDir(t)
			a := newClaudeDirAdapter(t, home, `{}`)
			writeSessions(t, a.configRoot, tc.sessions())
			a.sessionModPlugins()
			if len(a.c.Plugins) != tc.want {
				t.Fatalf("plugins = %d, want %d", len(a.c.Plugins), tc.want)
			}
			oldest := 0
			for _, p := range a.c.Plugins {
				if strings.Contains(p.InstallPath, "session-000") {
					oldest++
				}
			}
			if oldest != tc.oldest {
				t.Fatalf("oldest session kept %d mods, want %d", oldest, tc.oldest)
			}
			root := filepath.Join(a.configRoot, claudeSessionModsDir)
			if len(a.c.Errors) != 1 || a.c.Errors[0].Code != model.AgentScanErrLimitExceeded || a.c.Errors[0].SourcePath != root || a.c.InstallationStatus != model.AgentScanStatusPartial {
				t.Fatalf("context = %s %+v", a.c.InstallationStatus, a.c.Errors)
			}
		})
	}
}

func TestClaudeDirectoryPluginsDeterministic(t *testing.T) {
	home := mustTempDir(t)
	cfg := filepath.Join(home, ".claude")
	for _, session := range []string{"session-a", "session-b"} {
		mustWrite(t, filepath.Join(cfg, claudeSessionModsDir, session, "git-branch", ".claude-plugin", "plugin.json"), `{"name":"git-branch"}`)
		mustWrite(t, filepath.Join(cfg, claudeSessionModsDir, session, "git-branch", "hooks", "hooks.json"), `{"modules":["./mod.mjs"]}`)
		mustWrite(t, filepath.Join(cfg, claudeSessionModsDir, session, "git-branch", "hooks", "mod.mjs"), "export {}")
	}
	mustWrite(t, filepath.Join(home, "mods", "alpha", ".claude-plugin", "plugin.json"), `{"name":"alpha"}`)
	var runs []string
	for range 2 {
		a := newClaudeDirAdapter(t, home, `{"env":{"CLAUDE_CODE_PLUGIN_DIRS":"~/mods/alpha"}}`)
		a.pluginDirPlugins()
		a.sessionModPlugins()
		out, err := json.Marshal(a.s.finalizePluginScan([]*model.AgentPluginContext{a.c}).Contexts[0].Plugins)
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, string(out))
	}
	if runs[0] != runs[1] || strings.Count(runs[0], `"native_id"`) != 3 {
		t.Fatalf("runs differ or miss plugins:\n%s\n%s", runs[0], runs[1])
	}
}

func mustTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// newClaudeDirAdapter is a Claude adapter over the real filesystem with only
// the user settings layer read.
func newClaudeDirAdapter(t *testing.T, home, settings string) *claudeAdapter {
	t.Helper()
	cfg := filepath.Join(home, ".claude")
	mustWrite(t, filepath.Join(cfg, "settings.json"), settings)
	definitions := 0
	s := &pluginScan{d: NewSkillsDetector(executor.NewReal()), ctx: context.Background(), home: home, goos: runtime.GOOS, now: time.UnixMilli(1700000000000), definitions: &definitions, memo: map[string]*skillScan{}, evidence: newPluginEvidence()}
	a := &claudeAdapter{s: s, gd: s.guarded(cfg), configRoot: cfg, c: s.newContext(model.AgentClaudeCode, cfg, filepath.Join(cfg, "plugins"))}
	a.layers = []claudeSettingsLayer{a.readSettings(filepath.Join(cfg, "settings.json"), model.PluginScopeUser, "")}
	return a
}

func claudeDesktopContext(result SkillsResult) *model.AgentPluginContext {
	if result.Plugins != nil {
		for i, c := range result.Plugins.Contexts {
			if c.Agent == model.AgentClaudeDesktop {
				return &result.Plugins.Contexts[i]
			}
		}
	}
	return nil
}

func TestClaudeDesktopAccountPlugins(t *testing.T) {
	root := filepath.Join(testHome, "Library/Application Support/Claude")
	rpm := filepath.Join(root, "local-agent-mode-sessions/user-1/org-1/rpm")
	// A stale copy of plugin_a in an organization the app no longer uses sorts
	// first and must not hide the copy the app loads.
	stale := filepath.Join(root, "local-agent-mode-sessions/user-1/org-0/rpm")
	listPath := filepath.Join(root, "plugin-list/user-1/org-1/plugins.json")
	manifest := `{"plugins":[` +
		`{"id":"plugin_a","name":"uuid-a","marketplaceName":"anthropic-plugin-directory"},` +
		`{"id":"plugin_b","name":"uuid-b","marketplaceName":"anthropic-plugin-directory"},` +
		`{"id":"plugin_c","name":"uuid-c","marketplaceName":"anthropic-plugin-directory"}]}`
	// The app may spell the folder path differently; the folder name matches.
	list := fmt.Sprintf(`{"plugins":[{"id":"uuid-a@anthropic-plugin-directory","enabled":true,"installPath":%q},{"id":"uuid-b@anthropic-plugin-directory","enabled":false,"installPath":%q}]}`,
		"/private/var/other-spelling/rpm/plugin_a", filepath.Join(rpm, "plugin_b"))
	for _, tc := range []struct {
		name, manifest, list string
		installed            []*bool // per plugin_a, plugin_b, plugin_c
		enabled              []*bool
		complete             bool
	}{
		{"listed and removed", manifest, list, []*bool{boolPtr(true), boolPtr(true), boolPtr(false)}, []*bool{boolPtr(true), boolPtr(false), nil}, true},
		{"unreadable list", manifest, `{`, []*bool{nil, nil, nil}, []*bool{nil, nil, nil}, false},
		{"absent list", manifest, "", []*bool{nil, nil, nil}, []*bool{nil, nil, nil}, false},
		{"list without plugins", manifest, `{}`, []*bool{nil, nil, nil}, []*bool{nil, nil, nil}, false},
		{"no manifest", "", list, []*bool{boolPtr(false)}, []*bool{nil}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			for _, dir := range []string{filepath.Join(stale, "plugin_a"), filepath.Join(rpm, "plugin_a"), filepath.Join(rpm, "plugin_b"), filepath.Join(rpm, "plugin_c")} {
				id := strings.TrimPrefix(filepath.Base(dir), "plugin_")
				// plugin_c has no plugin.json; the catalog still names it.
				if id != "c" {
					fs.addFile(filepath.Join(dir, claudeManifestRel), `{"name":"design-`+id+`"}`)
				}
				fs.addFile(filepath.Join(dir, "skills/critique/SKILL.md"), validFrontmatter("critique", "Critique a design"))
				fs.addFile(filepath.Join(dir, ".mcp.json"), `{"mcpServers":{"figma":{"type":"http","url":"https://mcp.example/figma"}}}`)
			}
			if tc.manifest != "" {
				fs.addFile(filepath.Join(rpm, "manifest.json"), tc.manifest)
			}
			if tc.list != "" {
				fs.addFile(listPath, tc.list)
			}
			fs.addFile(filepath.Join(stale, "manifest.json"), `{"plugins":[{"id":"plugin_a","name":"uuid-a","marketplaceName":"anthropic-plugin-directory"}]}`)
			fs.addFile(filepath.Join(root, "plugin-list/user-1/org-0/plugins.json"), `{"plugins":[]}`)
			// Anthropic's built-in skills bundle sits beside the account folders and is not an account install.
			fs.addFile(filepath.Join(root, "local-agent-mode-sessions/skills-plugin/org-1/user-1", claudeManifestRel), `{"name":"anthropic-skills"}`)
			fs.commit()
			// The scan-wide guard refuses ~/Library; the app's own folder is still read.
			skipper := tcc.New(testHome)
			d := NewSkillsDetector(m).WithMCPAuth(NewMCPAuthResolver(m, m, testHome)).WithSkipper(skipper)
			result := d.DetectAll(context.Background(), nil, nil)
			if d.skipper != skipper {
				t.Fatal("guard not restored after the Claude Desktop context")
			}
			c := claudeDesktopContext(result)
			if c == nil || c.ConfigRoot != root {
				t.Fatalf("context: %+v", c)
			}
			if (c.InstallationStatus == model.AgentScanStatusComplete) != tc.complete || len(c.Plugins) != len(tc.installed) {
				t.Fatalf("status %s, %d plugins", c.InstallationStatus, len(c.Plugins))
			}
			want := rpm
			if tc.manifest == "" {
				want = stale // org-1 has no catalog identity, so only the stale copy is reported
			}
			for i, p := range c.Plugins {
				id := string(rune('a' + i))
				name := "design-" + id
				if id == "c" {
					name = "plugin_c" // no plugin.json: named by its folder
				}
				if p.NativeID != "uuid-"+id+"@anthropic-plugin-directory" || p.RemotePluginID != p.NativeID || p.Name != name ||
					p.InstallationKind != model.PluginInstallAccount || p.InstallPath != filepath.Join(want, "plugin_"+id) {
					t.Fatalf("identity: %+v", p)
				}
				if fmt.Sprint(deref(p.Installed)) != fmt.Sprint(deref(tc.installed[i])) || fmt.Sprint(deref(p.EffectiveEnabled)) != fmt.Sprint(deref(tc.enabled[i])) {
					t.Fatalf("%s installed=%v enabled=%v", p.Name, deref(p.Installed), deref(p.EffectiveEnabled))
				}
				for _, component := range p.Components {
					if component.Skill != nil && (component.Skill.Agent != model.AgentClaudeDesktop || component.Skill.Source != claudeDesktopPluginSource) {
						t.Fatalf("skill attribution: %+v", component.Skill)
					}
					if component.MCPConfig != nil && (component.MCPConfig.ConfigSource != claudeDesktopPluginSource || len(component.MCPConfig.ServerAuth) != 1 ||
						component.MCPConfig.ServerAuth[0].Status != model.MCPAuthUnknown || component.MCPConfig.ServerAuth[0].Evidence != mcpAuthClientUnsupported) {
						t.Fatalf("MCP attribution: %+v", component.MCPConfig)
					}
				}
				if len(p.Components) != 2 {
					t.Fatalf("components: %+v", p.Components)
				}
			}
		})
	}
}

func TestClaudeDesktopPrefixedLayout(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, "Library/Application Support/Claude")
	current := filepath.Join(root, "rpm/user-123/org-4567")
	// A copy the older layout left behind is listed by the same folder name.
	old := filepath.Join(root, "local-agent-mode-sessions/user-1234-full/org-4567-full/rpm")
	manifest := `{"plugins":[{"id":"plugin_a","name":"uuid-a","marketplaceName":"anthropic-plugin-directory"}]}`
	for _, dir := range []string{current, old} {
		fs.addFile(filepath.Join(dir, "manifest.json"), manifest)
		fs.addFile(filepath.Join(dir, "plugin_a", claudeManifestRel), `{"name":"design"}`)
	}
	fs.addFile(filepath.Join(root, "plugin-list/user-1234-full/org-4567-full/plugins.json"),
		fmt.Sprintf(`{"plugins":[{"enabled":false,"installPath":%q}]}`, filepath.Join(current, "plugin_a")))
	fs.commit()
	c := claudeDesktopContext(NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
	if c == nil || c.InstallationStatus != model.AgentScanStatusComplete || len(c.Plugins) != 1 {
		t.Fatalf("context: %+v", c)
	}
	p := c.Plugins[0]
	if p.NativeID != "uuid-a@anthropic-plugin-directory" || p.InstallPath != filepath.Join(current, "plugin_a") ||
		deref(p.Installed) != true || deref(p.EffectiveEnabled) != false {
		t.Fatalf("plugin: %+v installed=%v enabled=%v", p, deref(p.Installed), deref(p.EffectiveEnabled))
	}
}

func TestClaudeDesktopRootLinkedIntoProtectedFolder(t *testing.T) {
	m, fs := newPluginMock()
	root := filepath.Join(testHome, "Library/Application Support/Claude")
	target := filepath.Join(testHome, "Documents/Claude")
	fs.addFile(filepath.Join(target, "local-agent-mode-sessions/user-1/org-1/rpm/manifest.json"), `{"plugins":[]}`)
	fs.addSymlink(root, target)
	fs.commit()
	c := claudeDesktopContext(NewSkillsDetector(m).WithSkipper(tcc.New(testHome)).DetectAll(context.Background(), nil, nil))
	if c == nil || len(c.Errors) != 1 || c.Errors[0].Code != model.AgentScanErrRootUnresolved || len(c.Plugins) != 0 {
		t.Fatalf("a data folder linked into Documents must not be read: %+v", c)
	}
}

func TestClaudeDesktopLinux(t *testing.T) {
	m, fs := newPluginMock()
	m.SetGOOS(model.PlatformLinux)
	root := filepath.Join(testHome, ".config/Claude")
	rpm := filepath.Join(root, "local-agent-mode-sessions/user-1/org-1/rpm")
	fs.addFile(filepath.Join(rpm, "manifest.json"), `{"plugins":[{"id":"plugin_a","name":"uuid-a","marketplaceName":"anthropic-plugin-directory"}]}`)
	fs.addFile(filepath.Join(rpm, "plugin_a", claudeManifestRel), `{"name":"design"}`)
	fs.addFile(filepath.Join(root, "plugin-list/user-1/org-1/plugins.json"),
		fmt.Sprintf(`{"plugins":[{"enabled":true,"installPath":%q}]}`, filepath.Join(rpm, "plugin_a")))
	fs.commit()
	c := claudeDesktopContext(NewSkillsDetector(m).DetectAll(context.Background(), nil, nil))
	if c == nil || c.ConfigRoot != root || c.InstallationStatus != model.AgentScanStatusComplete || len(c.Plugins) != 1 {
		t.Fatalf("context: %+v", c)
	}
	p := c.Plugins[0]
	if p.NativeID != "uuid-a@anthropic-plugin-directory" || p.InstallPath != filepath.Join(rpm, "plugin_a") ||
		deref(p.Installed) != true || deref(p.EffectiveEnabled) != true {
		t.Fatalf("plugin: %+v installed=%v enabled=%v", p, deref(p.Installed), deref(p.EffectiveEnabled))
	}
}

func TestClaudeDesktopAbsent(t *testing.T) {
	for _, goos := range []string{model.PlatformDarwin, model.PlatformLinux} {
		t.Run(goos, func(t *testing.T) {
			m, fs := newPluginMock()
			m.SetGOOS(goos)
			fs.addFile(filepath.Join(testHome, ".claude/settings.json"), `{}`)
			fs.commit()
			if c := claudeDesktopContext(NewSkillsDetector(m).DetectAll(context.Background(), nil, nil)); c != nil {
				t.Fatalf("context without Claude Desktop: %+v", c)
			}
		})
	}
}

func deref(b *bool) any {
	if b == nil {
		return nil
	}
	return *b
}
