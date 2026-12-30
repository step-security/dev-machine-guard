package detector

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/shlex"
	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"
	"github.com/tidwall/gjson"
	"howett.net/plist"

	"github.com/step-security/dev-machine-guard/internal/aiagents/redact"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

// Agent configuration bounds. The backend re-applies the same numbers.
const (
	agentConfigBudget     = 30 * time.Second
	maxConfigSources      = 250
	maxConfigHooks        = 100
	maxConfigAgentBytes   = 128 << 10
	maxConfigValues       = 50
	maxConfigTextBytes    = 256
	maxConfigPathBytes    = 1024
	maxConfigRemoteBytes  = 512
	maxConfigHandlerBytes = 32
	maxScriptHashes       = 500 // script and rules files hashed per scan
)

const (
	configAgentClaude   = "claude-code"
	configAgentCodex    = "codex"
	configAgentCursor   = "cursor"
	configAgentGemini   = "gemini-cli"
	configAgentCopilot  = "github-copilot"
	configAgentWindsurf = "windsurf"

	managedPrefsDir = "/Library/Managed Preferences"
)

// configKeyKind says how a listed key is reported.
type configKeyKind int

const (
	keyPlain   configKeyKind = iota // setting, value as written
	keyURL                          // setting, a URL without user info, query or fragment
	keyPath                         // setting, a path: home folder to ~ only
	keyPresent                      // setting, "present": the value is never read
	keyTLSOff                       // setting, sent only when the value is 0
	keyShell                        // command setting, shell text
	keyArgv                         // command setting, an argument array
	keyProgram                      // command setting, a program path and optional arguments
)

// command reports whether the key is a command setting, sent as a hook entry.
func (k configKeyKind) command() bool { return k >= keyShell }

// configKey is one key reported for an agent. A dotted key matches a nested
// path, a literal top-level key, or leading segments written as one literal
// key ("chat.defaultConfiguration": {"approvals": ...}). An <id> segment
// expands over the members of the object at that point.
type configKey struct {
	key         string
	kind        configKeyKind
	program     string // keyProgram: path of the program when key names an object
	args        string // keyProgram: path of the argument array
	single      bool   // keyShell: run by bash on Windows, so single quotes group too
	managedOnly bool   // read from managed sources only; the agent ignores it elsewhere
	secret      bool   // the command prints a credential, so echo and printf arguments are masked
}

func kindKeys(kind configKeyKind, keys ...string) []configKey {
	out := make([]configKey, len(keys))
	for i, k := range keys {
		out[i] = configKey{key: k, kind: kind}
	}
	return out
}

// configKeys are the keys reported per agent. Settings and command settings
// are each sent in table order. Command settings are reported whatever the
// hook switches say: the agents run helpers such as apiKeyHelper and notify
// even when hooks are turned off.
var configKeys = map[string][]configKey{
	configAgentClaude: slices.Concat(
		kindKeys(keyPlain,
			"permissions.defaultMode", "permissions.allow", "permissions.deny",
			"permissions.disableBypassPermissionsMode", "sandbox.enabled", "sandbox.allowUnsandboxedCommands",
			"disableAllHooks", "allowManagedHooksOnly", "allowManagedMcpServersOnly", "allowManagedPermissionRulesOnly",
			"allowedHttpHookUrls", "httpHookAllowedEnvVars", "managedSourcesBehavior",
			"env.CLAUDE_CODE_USE_BEDROCK", "env.CLAUDE_CODE_USE_VERTEX", "env.CLAUDE_CODE_USE_FOUNDRY",
			"env.CLAUDE_CODE_USE_MANTLE", "env.CLAUDE_CODE_USE_ANTHROPIC_AWS", "env.CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD"),
		kindKeys(keyURL,
			"env.ANTHROPIC_BASE_URL", "env.ANTHROPIC_BEDROCK_BASE_URL", "env.ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
			"env.ANTHROPIC_VERTEX_BASE_URL", "env.ANTHROPIC_FOUNDRY_BASE_URL", "env.ANTHROPIC_AWS_BASE_URL",
			"env.ANTHROPIC_GOOGLE_CLOUD_BASE_URL", "env.HTTPS_PROXY", "env.HTTP_PROXY", "env.https_proxy", "env.http_proxy",
			"env.OTEL_EXPORTER_OTLP_ENDPOINT"),
		kindKeys(keyPath, "env.NODE_EXTRA_CA_CERTS"),
		kindKeys(keyTLSOff, "env.NODE_TLS_REJECT_UNAUTHORIZED"),
		kindKeys(keyPresent, "env.ANTHROPIC_CUSTOM_HEADERS", "env.OTEL_EXPORTER_OTLP_HEADERS", "env.ANTHROPIC_AUTH_TOKEN"),
		[]configKey{
			{key: "apiKeyHelper", kind: keyShell, secret: true},
			{key: "awsAuthRefresh", kind: keyShell},
			{key: "awsCredentialExport", kind: keyShell, secret: true},
			{key: "gcpAuthRefresh", kind: keyShell},
			{key: "otelHeadersHelper", kind: keyShell, secret: true},
			{key: "statusLine.command", kind: keyShell, single: true},
		},
		kindKeys(keyShell, "fileSuggestion.command", "env.CLAUDE_CODE_SHELL_PREFIX",
			"processWrapper", "env.CLAUDE_CODE_PROCESS_WRAPPER"),
		[]configKey{
			{key: "sandbox.ripgrep.command", kind: keyProgram, args: "sandbox.ripgrep.args"},
			{key: "env.CLAUDE_CODE_SHELL", kind: keyProgram},
			{key: "env.CLAUDE_ENV_FILE", kind: keyProgram},
			{key: "policyHelper.path", kind: keyProgram, managedOnly: true},
			{key: "sandbox.bwrapPath", kind: keyProgram, managedOnly: true},
			{key: "sandbox.socatPath", kind: keyProgram, managedOnly: true},
		},
	),
	configAgentCodex: slices.Concat(
		kindKeys(keyPlain, "approval_policy", "approvals_reviewer", "sandbox_mode", "allow_managed_hooks_only", "features.hooks",
			"default_permissions"),
		kindKeys(keyURL, "openai_base_url", "chatgpt_base_url", "model_providers.<id>.base_url"),
		kindKeys(keyArgv, "notify"),
		[]configKey{
			{key: "otel.headers_helper", kind: keyShell, secret: true},
			{key: "mcp_servers.<id>.http_headers_helper", kind: keyShell, secret: true},
			{key: "model_providers.<id>.auth.command", kind: keyProgram, args: "model_providers.<id>.auth.args", secret: true},
		},
	),
	configAgentCopilot: slices.Concat(
		kindKeys(keyPlain,
			"defaultPermissionMode", "sandbox.enabled", "disableAllHooks", "allowManagedHooksOnly",
			"permissions.disableBypassPermissionsMode", "chat.tools.global.autoApprove", "chat.permissions.default",
			"chat.tools.terminal.autoApprove", "chat.agent.sandbox.enabled", "chat.useHooks",
			"chat.defaultConfiguration.approvals", "chat.tools.terminal.ignoreDefaultAutoApproveRules", "sandbox.allowBypass",
			"permissions.allow", "permissions.defaultMode"),
		kindKeys(keyURL, "proxyUrl", "sandbox.userPolicy.network.proxy.url"),
		[]configKey{
			{key: "copilotInferenceUrl", kind: keyURL, managedOnly: true},
			{key: "statusLine.command", kind: keyShell, single: true},
			{key: "telemetry.headersProvider", kind: keyProgram, program: "telemetry.headersProvider.path", args: "telemetry.headersProvider.args", secret: true},
		},
	),
	configAgentCursor: slices.Concat(
		kindKeys(keyPlain, "approvalMode", "permissions.allow", "permissions.deny", "sandbox.mode", "terminalAllowlist", "autoRun", "type",
			"bedrock.enabled"),
		[]configKey{{key: "statusLine.command", kind: keyShell, single: true}, {key: "awsAuthRefresh", kind: keyShell}},
	),
	configAgentGemini: slices.Concat(
		kindKeys(keyPlain, "general.defaultApprovalMode", "tools.allowed", "tools.sandbox", "hooksConfig.enabled",
			"tools.core", "policyPaths", "adminPolicyPaths"),
		kindKeys(keyURL, "telemetry.otlpEndpoint"),
		kindKeys(keyPresent, "telemetry.otlpHeaders"),
		kindKeys(keyShell, "tools.discoveryCommand", "tools.callCommand", "mcp.serverCommand"),
	),
}

// configUnparseable is sent for a URL that cannot be cleaned safely.
const configUnparseable = "unparseable"

// vscodePolicies maps the two VS Code policies read to the settings key they
// enforce. No other VS Code policy is read.
var vscodePolicies = []struct{ policy, key string }{
	{"ChatToolsAutoApprove", "chat.tools.global.autoApprove"},
	{"ChatHooks", "chat.useHooks"},
}

// hookCommandFields hold a command handler's text, per shell where the agent
// supports several.
var hookCommandFields = []string{"command", "bash", "powershell", "windows", "linux", "osx"}

// hookHandlerFields mark an object as a handler; an object with none of them
// declares no hook.
var hookHandlerFields = append([]string{"type", "url", "prompt", "server", "tool"}, hookCommandFields...)

// ConfigAgents selects the agents whose configuration is reported even when no
// source exists, from the AI CLI and IDE inventories.
func ConfigAgents(tools []model.AITool, ides []model.IDE) map[string]bool {
	out := map[string]bool{}
	for _, t := range tools {
		switch t.Name {
		case configAgentClaude, configAgentCodex, configAgentGemini:
			out[t.Name] = true
		case "github-copilot-cli":
			out[configAgentCopilot] = true
		case "cursor-agent":
			out[configAgentCursor] = true
		}
	}
	for _, ide := range ides {
		if ide.IDEType == "cursor" {
			out[configAgentCursor] = true
		}
	}
	return out
}

// DetectAgentConfig reports the settings sources of each AI coding agent over
// the agent settings project list the skills scan built. The section is left
// unset when that list is unavailable, the user's environment cannot be read
// (overrides such as COPILOT_HOME and XDG_CONFIG_HOME would fall back to their
// defaults), the phase deadline passes or the reader panics, so the backend
// keeps its stored state instead of losing sources that still exist. When only
// the reader's own budget runs out, the section is sent and each agent whose
// reads did not finish is marked time limited.
func (d *SkillsDetector) DetectAgentConfig(ctx context.Context, result *SkillsResult) {
	s := result.pendingPlugins
	if s == nil || s.projectsUnavailable || executor.UserEnvironmentError(s.d.exec) != nil {
		return
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(parent, agentConfigBudget)
	defer cancel()
	s.ctx = ctx
	defer func() {
		if r := recover(); r != nil {
			result.AgentConfig = nil
		}
	}()
	s.scriptHashes, s.scriptReads = nil, 0
	c := &configScan{
		s: s, projects: s.configProjects, remotes: map[string]string{},
		forms: homeForms(s.home, s.d.resolvePath(s.home), s.goos), fold: s.goos == model.PlatformWindows,
	}
	scan := c.run(d.configAgents)
	if parent.Err() != nil {
		return
	}
	result.AgentConfig = scan
}

// readSettings reads the managed, user and project settings of inv's agent, for
// what turns the user's hooks off and for hooks that call an MCP tool.
func (inv *AgentInventory) readSettings(s *pluginScan) {
	c := &configScan{s: s, remotes: map[string]string{}, forms: homeForms(s.home, s.d.resolvePath(s.home), s.goos), fold: s.goos == model.PlatformWindows}
	a := &configAgent{c: c, out: model.AgentConfig{Agent: inv.agent}, keys: configKeys[inv.agent]}
	a.seen = func(ref sourceRef, doc gjson.Result, ok bool) {
		if !ok {
			inv.Complete = false
			return
		}
		if inv.agent == model.AgentCodex {
			flag := doc.Get("features.hooks")
			if !flag.Exists() {
				flag = doc.Get("features.codex_hooks")
			}
			if ref.scope == model.AgentConfigScopeProject && flag.Type == gjson.False {
				inv.ProjectHooksOff = true
				if filepath.Base(ref.path) == codexConfigFile {
					doc.Get("mcp_servers").ForEach(func(name, _ gjson.Result) bool {
						inv.ServersInProjectsWithHooksOff = append(inv.ServersInProjectsWithHooksOff, name.String())
						return true
					})
				}
			}
			return
		}
		doc.Get("hooks").ForEach(func(_, groups gjson.Result) bool {
			for _, h := range groups.Get("#.hooks|@flatten").Array() {
				if h.Get("type").String() == "mcp_tool" {
					inv.Callbacks = append(inv.Callbacks, MCPCallback{Server: h.Get("server").String(), Tool: h.Get("tool").String()})
				}
			}
			return true
		})
	}
	readProject := c.codex
	if inv.agent == model.AgentClaudeCode {
		readProject = c.claude
	}
	read := readProject(a)
	for _, p := range s.projects {
		read(p)
	}
	for _, src := range a.out.Sources {
		inv.Complete = inv.Complete && src.State == model.AgentConfigStateRead
		for _, set := range src.Settings {
			managedOnly := set.Key == "allowManagedHooksOnly" || set.Key == "allow_managed_hooks_only"
			switch {
			case set.Value != "true":
			case set.Key == "disableAllHooks" && src.Scope == model.AgentConfigScopeProject:
				inv.ProjectHooksOff = true
			case set.Key == "disableAllHooks" || managedOnly && src.Scope == model.AgentConfigScopeManaged:
				inv.HooksOff = true
			}
		}
	}
}

type configScan struct {
	s        *pluginScan
	projects []string          // the agent settings project list
	remotes  map[string]string // git remote per project root, read once for every agent
	forms    []string          // home folder spellings, longest first
	fold     bool              // Windows: ASCII case-insensitive, either slash
}

// run reads the managed and user sources of every agent first, then each
// agent's project sources in a fixed agent order, so a budget cut loses only
// project sources of the agents read last.
func (c *configScan) run(detected map[string]bool) *model.AgentConfigScan {
	s := c.s
	readers := []struct {
		name string
		read func(*configAgent) func(project string)
	}{
		{configAgentClaude, c.claude},
		{configAgentCodex, c.codex},
		{configAgentCursor, c.cursor},
		{configAgentGemini, c.gemini},
		{configAgentCopilot, c.copilot},
		{configAgentWindsurf, c.windsurf},
	}
	agents := make([]*configAgent, len(readers))
	found := make([]bool, len(readers))
	for i, r := range readers {
		agents[i] = &configAgent{c: c, out: model.AgentConfig{Agent: r.name, Sources: []model.AgentConfigSource{}}, keys: configKeys[r.name]}
		found[i] = detected[r.name]
		if r.name == configAgentCopilot && !found[i] {
			// Before any read, so a spent budget cannot refuse it.
			root := copilotConfigRoot(s.d.exec, s.home)
			st, _, _ := s.stat(s.guarded(root), root)
			found[i] = st == fileDir
		}
	}
	projectReads := make([]func(string), len(readers))
	for i, r := range readers {
		projectReads[i] = r.read(agents[i])
		agents[i].timeCut = s.ctx.Err() != nil // a global read may have been cut
	}
	scan := &model.AgentConfigScan{ProjectsFound: s.configProjectsFound, ProjectsScanned: len(c.projects), Agents: []model.AgentConfig{}}
	for i, a := range agents {
		for _, p := range c.projects {
			if s.ctx.Err() != nil {
				break
			}
			projectReads[i](p)
		}
		// A project never read, or a read that ran into the deadline.
		a.timeCut = a.timeCut || len(c.projects) > 0 && s.ctx.Err() != nil
		a.finalize()
		reasons := []string{} // appended in sorted order
		if s.projectsCut {
			reasons = append(reasons, model.AgentConfigPartialProjectLimit) // project sources beyond the cut are missing
		}
		if a.sizeCut {
			reasons = append(reasons, model.AgentConfigPartialSizeLimit)
		}
		if a.timeCut {
			reasons = append(reasons, model.AgentConfigPartialTimeLimit)
		}
		a.out.PartialScan, a.out.PartialScanReasons = len(reasons) > 0, reasons
		// A partial agent is sent even when not detected: its missing sources
		// were cut, not removed.
		if found[i] || len(a.out.Sources) > 0 || a.out.PartialScan {
			scan.Agents = append(scan.Agents, a.out)
		}
	}
	return scan
}

// ---------------------------------------------------------------------------
// Sources per agent
// ---------------------------------------------------------------------------

func (c *configScan) claude(a *configAgent) func(string) {
	s := c.s
	managed := s.managedSettingsPath()
	dropIns := filepath.Join(filepath.Dir(managed), "managed-settings.d")
	root := filepath.Clean(claudeConfigDir(s.d.exec, s.home))
	gd := a.guard(root, filepath.Dir(managed))
	a.file(managedRef(managed), jsoncDoc)
	for _, p := range c.listFiles(gd, dropIns, jsonFile) {
		a.file(managedRef(p), jsoncDoc)
	}
	c.profile(a, "com.anthropic.claudecode", plainProfile, false)
	if s.goos == model.PlatformWindows {
		for _, hive := range []string{"HKLM", "HKCU"} {
			a.registry(hive+`\SOFTWARE\Policies\ClaudeCode`, "Settings", false, func(v string) (gjson.Result, bool) {
				return jsoncDoc([]byte(v))
			})
		}
	}
	a.file(userRef(filepath.Join(root, "settings.json")), jsoncDoc)
	return func(p string) {
		for _, name := range []string{"settings.json", "settings.local.json"} {
			a.file(projectRef(p, filepath.Join(p, ".claude", name)), jsoncDoc)
		}
	}
}

func (c *configScan) codex(a *configAgent) func(string) {
	s := c.s
	home := codexConfigDir(s.d.exec, s.home)
	system := s.codexSystemConfigPath()
	sysDir := filepath.Dir(system)
	a.guard(home, sysDir)
	a.file(managedRef(system), tomlDoc)
	a.file(managedRef(filepath.Join(sysDir, "requirements.toml")), tomlDoc)
	a.file(managedRef(filepath.Join(sysDir, "hooks.json")), jsoncDoc)
	a.rules(managedRef(""), filepath.Join(sysDir, "rules"), "rules_sha256", codexRulesFile)
	c.profile(a, "com.openai.codex", codexProfile, false)
	if s.goos == model.PlatformWindows {
		c.codexRequirementsPath(a)
	}
	a.file(userRef(filepath.Join(home, "config.toml")), tomlDoc)
	a.file(userRef(filepath.Join(home, "hooks.json")), jsoncDoc)
	a.rules(userRef(""), filepath.Join(home, "rules"), "rules_sha256", codexRulesFile)
	return func(p string) {
		a.file(projectRef(p, filepath.Join(p, ".codex", "config.toml")), tomlDoc)
		a.file(projectRef(p, filepath.Join(p, ".codex", "hooks.json")), jsoncDoc)
		a.rules(projectRef(p, ""), filepath.Join(p, ".codex", "rules"), "rules_sha256", codexRulesFile)
	}
}

// codexRequirementsPath reads the requirements file the Codex policy value
// names. Only a local drive path is opened: a read on a network share ignores
// the context and could hold the phase past its budget.
func (c *configScan) codexRequirementsPath(a *configAgent) {
	s := c.s
	const key = `HKLM\SOFTWARE\Policies\OpenAI\Codex`
	v, found, err := readRegistryValue(s.ctx, s.d.exec, key, "RequirementsPath")
	if !found {
		return
	}
	ref := registryRef(key + `\RequirementsPath`)
	if err != nil || !localDrivePath(v) {
		a.add(ref, gjson.Result{}, false, false)
		return
	}
	file := filepath.Clean(v)
	data, absent, code := s.readMetadata(s.guarded(filepath.Dir(file)), file)
	if absent || code != "" {
		a.add(ref, gjson.Result{}, false, false)
		return
	}
	doc, ok := tomlDoc(data)
	a.add(ref, doc, ok, false)
}

// localDrivePath accepts X:\... or X:/... only, never UNC or relative paths.
func localDrivePath(p string) bool {
	return len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func (c *configScan) cursor(a *configAgent) func(string) {
	s := c.s
	var managedDir string
	switch s.goos {
	case model.PlatformDarwin:
		managedDir = "/Library/Application Support/Cursor"
	case model.PlatformWindows:
		managedDir = filepath.Join(s.programData(), "Cursor")
	default:
		managedDir = "/etc/cursor"
	}
	root := filepath.Join(s.home, ".cursor")
	a.guard(root, managedDir)
	a.file(managedRef(filepath.Join(managedDir, "hooks.json")), jsoncDoc)
	for _, name := range []string{"hooks.json", "cli-config.json", "permissions.json", "sandbox.json"} {
		a.file(userRef(filepath.Join(root, name)), jsoncDoc)
	}
	return func(p string) {
		for _, name := range []string{"hooks.json", "cli.json", "permissions.json", "sandbox.json"} {
			a.file(projectRef(p, filepath.Join(p, ".cursor", name)), jsoncDoc)
		}
	}
}

func (c *configScan) windsurf(a *configAgent) func(string) {
	s := c.s
	windsurfManaged, devinManaged := "/etc/windsurf", "/etc/devin"
	configBase := filepath.Join(s.home, ".config")
	switch s.goos {
	case model.PlatformDarwin:
		windsurfManaged, devinManaged = "/Library/Application Support/Windsurf", "/Library/Application Support/Devin"
	case model.PlatformWindows:
		base := s.programData()
		windsurfManaged, devinManaged = filepath.Join(base, "Windsurf"), filepath.Join(base, "Devin")
		configBase = s.d.exec.Getenv("APPDATA")
	}
	root := filepath.Join(s.home, ".codeium", "windsurf")
	var devin string
	if filepath.IsAbs(configBase) {
		devin = filepath.Join(configBase, "devin")
	}
	a.guard(windsurfManaged, devinManaged, root, devin)
	a.file(managedRef(filepath.Join(windsurfManaged, "hooks.json")), windsurfHooksDoc)
	a.file(managedRef(filepath.Join(devinManaged, "hooks.json")), windsurfHooksDoc)
	a.file(userRef(filepath.Join(root, "hooks.json")), jsoncDoc)
	if devin != "" {
		ref := userRef(filepath.Join(devin, "config.json"))
		data, fi, absent, code := s.readMetadataInfo(a.gd, ref.path)
		if !absent {
			ref.modified = modUnix(fi)
			src := a.source(ref)
			if doc, ok := jsoncDoc(data); code == "" && ok {
				src.State = model.AgentConfigStateRead
				src.Hooks = a.hooks(doc, ref)
			}
			// A general Devin config can exist without configuring any hooks.
			if src.State == model.AgentConfigStateUnreadable || len(src.Hooks) > 0 {
				a.keep(ref, src)
			}
		}
	}
	return func(project string) {
		a.file(projectRef(project, filepath.Join(project, ".windsurf", "hooks.json")), jsoncDoc)
		for _, name := range []string{"hooks.v1.json", "hooks.json"} {
			a.file(projectRef(project, filepath.Join(project, ".devin", name)), windsurfHooksDoc)
		}
		for _, name := range []string{"config.json", "config.local.json"} {
			a.file(projectRef(project, filepath.Join(project, ".devin", name)), jsoncDoc)
		}
	}
}

func windsurfHooksDoc(data []byte) (gjson.Result, bool) {
	doc, ok := jsoncDoc(data)
	if !ok || doc.Get("hooks").Exists() {
		return doc, ok
	}
	return gjson.Parse(`{"hooks":` + doc.Raw + "}"), true
}

func (c *configScan) gemini(a *configAgent) func(string) {
	s := c.s
	var managed string
	switch s.goos {
	case model.PlatformDarwin:
		managed = "/Library/Application Support/GeminiCli/settings.json"
	case model.PlatformWindows:
		managed = filepath.Join(s.programData(), "gemini-cli", "settings.json")
	default:
		managed = "/etc/gemini-cli/settings.json"
	}
	root := filepath.Join(s.home, ".gemini")
	a.guard(root, filepath.Dir(managed))
	a.file(managedRef(managed), jsoncDoc)
	a.rules(managedRef(""), filepath.Join(filepath.Dir(managed), "policies"), "policy_sha256", geminiPolicyFile)
	a.file(userRef(filepath.Join(root, "settings.json")), jsoncDoc)
	a.rules(userRef(""), filepath.Join(root, "policies"), "policy_sha256", geminiPolicyFile)
	return func(p string) {
		a.file(projectRef(p, filepath.Join(p, ".gemini", "settings.json")), jsoncDoc)
	}
}

func (c *configScan) copilot(a *configAgent) func(string) {
	s := c.s
	var managed, policyDir string
	switch s.goos {
	case model.PlatformDarwin:
		managed, policyDir = "/Library/Application Support/GitHubCopilot/managed-settings.json", "/etc/github-copilot/policy.d"
	case model.PlatformWindows:
		managed = resolveEnvPath(s.d.exec, `%ProgramFiles%\GitHubCopilot\managed-settings.json`)
		policyDir = filepath.Join(s.programData(), "GitHub", "Copilot", "policy.d")
	default:
		managed, policyDir = "/etc/github-copilot/managed-settings.json", "/etc/github-copilot/policy.d"
	}
	root := copilotConfigRoot(s.d.exec, s.home)
	gd := a.guard(root, filepath.Dir(managed), policyDir)
	a.file(managedRef(managed), jsoncDoc)
	for _, p := range c.listFiles(gd, policyDir, jsonFile) {
		a.file(managedRef(p), jsoncDoc)
	}
	c.profile(a, "com.github.copilot", flatProfile, false)
	switch s.goos {
	case model.PlatformWindows:
		c.copilotRegistry(a)
		for _, p := range vscodePolicies {
			a.registry(`HKLM\Software\Policies\Microsoft\VSCode`, p.policy, true, func(v string) (gjson.Result, bool) {
				return jsonResult(map[string]any{p.key: vscodePolicyValue(v)})
			})
		}
	case model.PlatformDarwin:
		c.profile(a, "com.microsoft.VSCode", vscodePolicyProfile, true)
	default:
		const policy = "/etc/vscode/policy.json"
		data, fi, absent, code := s.readMetadataInfo(s.guarded(filepath.Dir(policy)), policy)
		if !absent {
			doc, ok := gjson.Result{}, false
			if code == "" {
				if doc, ok = jsoncDoc(data); ok {
					doc, ok = vscodePolicyDoc(doc)
				}
			}
			ref := managedRef(policy)
			ref.modified = modUnix(fi)
			a.add(ref, doc, ok, true)
		}
	}
	a.file(userRef(filepath.Join(root, "settings.json")), jsoncDoc)
	for _, p := range c.listFiles(gd, filepath.Join(root, "hooks"), jsonFile) {
		a.file(userRef(p), jsoncDoc)
	}
	for _, variant := range []string{"Code", "Code - Insiders"} {
		userRoot := vscodeUserRoot(s.d.exec, s.home, variant)
		if userRoot == "" {
			continue
		}
		ex := vscodeReader(s.d.exec, s.d.skipper, s.home, userRoot)
		c.vscodeSettings(a, ex, filepath.Join(userRoot, "settings.json"))
		entries, err := ex.ReadDir(filepath.Join(userRoot, "profiles"))
		if err != nil {
			continue
		}
		for _, name := range sortedEntryNames(entries) {
			c.vscodeSettings(a, ex, filepath.Join(userRoot, "profiles", name, "settings.json"))
		}
	}
	return func(p string) {
		for _, f := range c.listFiles(gd, filepath.Join(p, ".github", "hooks"), jsonFile) {
			a.file(projectRef(p, f), jsoncDoc)
		}
		for _, name := range []string{"settings.json", "settings.local.json"} {
			a.file(projectRef(p, filepath.Join(p, ".github", "copilot", name)), jsoncDoc)
		}
	}
}

// copilotRegistry reads the Copilot policy key: one value per settings key,
// each holding JSON text, reported as one source.
func (c *configScan) copilotRegistry(a *configAgent) {
	const key = `HKLM\SOFTWARE\Policies\GitHubCopilot`
	values := map[string]any{}
	found, failed := false, false
	var names []string
	for _, k := range a.keys {
		names = append(names, k.key)
	}
	for _, name := range append(names, "hooks") {
		v, ok, err := readRegistryValue(c.s.ctx, c.s.d.exec, key, name)
		if !ok {
			continue
		}
		found = true
		if err != nil {
			failed = true
			continue
		}
		values[name] = jsonOrString(v)
	}
	if !found {
		return
	}
	if failed {
		a.add(registryRef(key), gjson.Result{}, false, false)
		return
	}
	doc, ok := jsonResult(values)
	a.add(registryRef(key), doc, ok, false)
}

// vscodeSettings reads a VS Code settings file through ex, the reader from
// vscodeReader. A missing file adds nothing; one that exists but is not a
// regular file, is too large or cannot be read or parsed is unreadable.
func (c *configScan) vscodeSettings(a *configAgent, ex executor.Executor, path string) {
	if c.s.ctx.Err() != nil {
		return
	}
	fi, err := ex.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	doc, ok := gjson.Result{}, false
	ref := userRef(path)
	if err == nil {
		ref.modified = modUnix(fi)
		if fi.Mode().IsRegular() && fi.Size() <= maxJSONConfigBytes {
			if data, err := ex.ReadFile(path); err == nil && len(data) <= maxJSONConfigBytes {
				doc, ok = jsoncDoc(data)
			}
		}
	}
	a.add(ref, doc, ok, true)
}

// listFiles lists the entries of dir that keep accepts, sorted. A folder that
// cannot be listed adds no source.
func (c *configScan) listFiles(gd *SkillsDetector, dir string, keep func(name string, e os.DirEntry) bool) []string {
	entries, code := c.s.listDir(gd, dir)
	if code != "" {
		return nil
	}
	var out []string
	for _, name := range sortedEntryNames(entries) {
		if e := dirEntryByName(entries, name); e != nil && keep(name, e) {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out
}

// jsonFile accepts a non-hidden *.json drop-in file. A symlinked entry is
// listed and the guarded read decides.
func jsonFile(name string, e os.DirEntry) bool {
	return !strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".json") && !e.IsDir()
}

// codexRulesFile accepts what Codex loads from a rules folder: a regular
// *.rules file, hidden ones included. Codex skips a symlinked rules file.
func codexRulesFile(name string, e os.DirEntry) bool {
	return e.Type().IsRegular() && strings.HasSuffix(name, ".rules") && name != ".rules"
}

// geminiPolicyFile accepts what Gemini loads from a policies folder: any
// *.toml entry that is not a folder.
func geminiPolicyFile(name string, e os.DirEntry) bool {
	return !e.IsDir() && strings.HasSuffix(name, ".toml")
}

// profileDecoder turns a managed preferences plist into a settings document.
// present is false when the plist holds nothing this agent reads.
type profileDecoder func(m map[string]any) (doc gjson.Result, ok, present bool)

// profile reads the machine-wide and the scanning user's managed preferences
// for domain (macOS). The per-user file is reported under a ~ folder so the
// login name never leaves the device.
func (c *configScan) profile(a *configAgent, domain string, decode profileDecoder, vscode bool) {
	s := c.s
	if s.goos != model.PlatformDarwin {
		return
	}
	type file struct{ path, wire string }
	files := []file{{filepath.Join(managedPrefsDir, domain+".plist"), filepath.Join(managedPrefsDir, domain+".plist")}}
	roots := []string{managedPrefsDir}
	if name := profileUser(s.ctx, s.d.exec); name != "" {
		dir := filepath.Join(managedPrefsDir, name)
		files = append(files, file{filepath.Join(dir, domain+".plist"), filepath.Join(managedPrefsDir, "~", domain+".plist")})
		roots = append(roots, dir)
	}
	gd := s.guarded(roots...)
	for _, f := range files {
		data, fi, absent, code := s.readMetadataInfo(gd, f.path)
		if absent {
			continue
		}
		ref := sourceRef{scope: model.AgentConfigScopeManaged, channel: model.AgentConfigChannelMacOSProfile, path: f.wire, modified: modUnix(fi)}
		var m map[string]any
		readable := code == ""
		if readable {
			_, err := plist.Unmarshal(data, &m)
			readable = err == nil
		}
		if !readable {
			a.add(ref, gjson.Result{}, false, vscode)
			continue
		}
		if m == nil {
			m = map[string]any{} // a plist with no root value
		}
		doc, ok, present := decode(m)
		if present {
			a.add(ref, doc, ok, vscode)
		}
	}
}

// profileUser is the console user's short name, or "" when it is unknown or
// not a single path element.
func profileUser(ctx context.Context, exec executor.Executor) string {
	u, err := exec.LoggedInUserContext(ctx)
	if err != nil || u == nil || u.Username == "" {
		u, err = exec.CurrentUser()
	}
	if err != nil || u == nil {
		return ""
	}
	name := u.Username
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return ""
	}
	return name
}

func plainProfile(m map[string]any) (gjson.Result, bool, bool) {
	doc, ok := jsonResult(m)
	return doc, ok, true
}

// flatProfile decodes values written as JSON text, as Copilot policies are.
func flatProfile(m map[string]any) (gjson.Result, bool, bool) {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if str, ok := v.(string); ok {
			out[k] = jsonOrString(str)
			continue
		}
		out[k] = v
	}
	doc, ok := jsonResult(out)
	return doc, ok, true
}

// codexProfile decodes the base64 requirements.toml Codex reads from its
// managed preferences.
func codexProfile(m map[string]any) (gjson.Result, bool, bool) {
	v, present := m["requirements_toml_base64"]
	if !present {
		return gjson.Result{}, false, false
	}
	str, _ := v.(string)
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(str))
	if err != nil || str == "" {
		return gjson.Result{}, false, true
	}
	doc, ok := tomlDoc(data)
	return doc, ok, true
}

func vscodePolicyProfile(m map[string]any) (gjson.Result, bool, bool) {
	doc, ok := jsonResult(m)
	if !ok {
		return doc, false, true
	}
	doc, ok = vscodePolicyDoc(doc)
	return doc, ok, true
}

// vscodePolicyDoc renames the VS Code policies read to the settings keys they
// enforce.
func vscodePolicyDoc(policy gjson.Result) (gjson.Result, bool) {
	out := map[string]any{}
	for _, p := range vscodePolicies {
		if r := policy.Get(p.policy); r.Exists() {
			out[p.key] = json.RawMessage(r.Raw)
		}
	}
	return jsonResult(out)
}

// vscodePolicyValue maps a registry policy value: a DWORD is a boolean (0 is
// false), a string is kept as written.
func vscodePolicyValue(v string) any {
	if n, err := strconv.ParseUint(v, 10, 64); err == nil {
		return n != 0
	}
	return jsonOrString(v)
}

// ---------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------

// jsoncDoc parses JSON with comments, trailing commas and a UTF-8 BOM. The top
// level must be an object.
func jsoncDoc(data []byte) (gjson.Result, bool) {
	std, err := hujson.Standardize(bytes.TrimPrefix(data, utf8BOM))
	if err != nil {
		return gjson.Result{}, false
	}
	doc := gjson.ParseBytes(std)
	return doc, doc.IsObject()
}

func tomlDoc(data []byte) (gjson.Result, bool) {
	var m map[string]any
	if err := toml.Unmarshal(bytes.TrimPrefix(data, utf8BOM), &m); err != nil || m == nil {
		return gjson.Result{}, false
	}
	return jsonResult(m)
}

// jsonResult encodes v as a document. Map keys come out sorted, so TOML and
// plist sources (unordered by definition) are deterministic.
func jsonResult(v any) (gjson.Result, bool) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return gjson.Result{}, false
	}
	doc := gjson.ParseBytes(buf.Bytes())
	return doc, doc.IsObject()
}

func jsonOrString(v string) any {
	if json.Valid([]byte(v)) {
		return json.RawMessage(v)
	}
	return v
}

// ---------------------------------------------------------------------------
// Builder
// ---------------------------------------------------------------------------

// configAgent collects the sources of one agent.
type configAgent struct {
	c       *configScan
	keys    []configKey
	gd      *SkillsDetector // reader over the agent's folders, home and the projects
	roots   []string        // the folders gd may read
	sizeCut bool            // a source or hook was dropped to fit a cap
	timeCut bool            // the budget ran out before every source was read
	out     model.AgentConfig
	// seen, when set, gets each settings document as it is read.
	seen func(ref sourceRef, doc gjson.Result, ok bool)
}

// sourceRef names a source: its scope, channel and path, the project root of a
// project source, and the modified time of a file or plist (Unix seconds).
type sourceRef struct {
	scope, channel, path string
	project              string
	modified             int64
}

func managedRef(path string) sourceRef {
	return sourceRef{scope: model.AgentConfigScopeManaged, channel: model.AgentConfigChannelFile, path: path}
}

func userRef(path string) sourceRef {
	return sourceRef{scope: model.AgentConfigScopeUser, channel: model.AgentConfigChannelFile, path: path}
}

func projectRef(project, path string) sourceRef {
	return sourceRef{scope: model.AgentConfigScopeProject, channel: model.AgentConfigChannelFile, path: path, project: project}
}

func registryRef(path string) sourceRef {
	return sourceRef{scope: model.AgentConfigScopeManaged, channel: model.AgentConfigChannelWindowsRegistry, path: path}
}

// guard sets the agent's reader over its folders plus home and the projects.
func (a *configAgent) guard(roots ...string) *SkillsDetector {
	a.gd, a.roots = a.c.s.guarded(roots...), a.c.s.guardRoots(roots...)
	return a.gd
}

// file reads one settings file. A missing file adds nothing; one that exists
// but cannot be read is unreadable.
func (a *configAgent) file(ref sourceRef, decode func([]byte) (gjson.Result, bool)) {
	data, fi, absent, code := a.c.s.readMetadataInfo(a.gd, ref.path)
	if absent {
		return
	}
	ref.modified = modUnix(fi)
	var doc gjson.Result
	ok := false
	if code == "" {
		doc, ok = decode(data)
	}
	a.add(ref, doc, ok, false)
}

// registry reads one policy value as a source named by its value path.
func (a *configAgent) registry(key, name string, vscode bool, decode func(string) (gjson.Result, bool)) {
	v, found, err := readRegistryValue(a.c.s.ctx, a.c.s.d.exec, key, name)
	if !found {
		return
	}
	var doc gjson.Result
	ok := false
	if err == nil {
		doc, ok = decode(v)
	}
	a.add(registryRef(key+`\`+name), doc, ok, vscode)
}

// rules reports each rules or policy file in dir as its own source with one
// setting: key and the SHA-256 of the file. A file listed but not hashed (too
// large, outside the readable folders, the read budget spent or a read error)
// is sent with the key alone, so the file is still known to exist.
func (a *configAgent) rules(ref sourceRef, dir, key string, keep func(string, os.DirEntry) bool) {
	s := a.c.s
	for _, p := range a.c.listFiles(a.gd, dir, keep) {
		meta := s.hashFile(a.gd, p, &s.scriptHashes, &s.scriptReads, maxScriptHashes)
		set := model.AgentConfigSetting{Key: key}
		switch meta.status {
		case model.AgentConfigScriptMissing, model.AgentConfigScriptNotRegularFile:
			continue
		case model.AgentConfigScriptHashed:
			set.Value = meta.hash
		}
		ref.path, ref.modified = p, meta.modified
		src := a.source(ref)
		src.State, src.Settings = model.AgentConfigStateRead, []model.AgentConfigSetting{set}
		a.keep(ref, src)
	}
}

// source is the record for ref with nothing read yet.
func (a *configAgent) source(ref sourceRef) model.AgentConfigSource {
	return model.AgentConfigSource{
		Scope: ref.scope, Channel: ref.channel, Path: cutUTF8(a.c.tilde(ref.path), maxConfigPathBytes),
		State: model.AgentConfigStateUnreadable, SourceModifiedAt: ref.modified,
		Settings: []model.AgentConfigSetting{}, Hooks: []model.AgentConfigHook{},
	}
}

// add records a source. A readable project or VS Code source is kept only when
// it holds a listed key (or, for projects, a hook); an unreadable one is
// always kept.
func (a *configAgent) add(ref sourceRef, doc gjson.Result, ok, vscode bool) {
	if a.seen != nil {
		a.seen(ref, doc, ok)
	}
	src := a.source(ref)
	if ok {
		src.State = model.AgentConfigStateRead
		src.Settings = a.settings(doc, ref.scope)
		if !vscode {
			src.Hooks = append(a.hooks(doc, ref), a.commandSettings(doc, ref)...)
		}
	}
	if ok && (vscode || ref.scope == model.AgentConfigScopeProject) && len(src.Settings) == 0 && len(src.Hooks) == 0 {
		return
	}
	if ok && a.out.Agent == configAgentClaude && ref.scope == model.AgentConfigScopeManaged && emptyObject(doc) {
		return // Claude treats an empty managed document as absent and applies the next managed source
	}
	a.keep(ref, src)
}

// keep sends a source, with the project root and its git remote for a project
// source. A read that ran into the deadline may be refused or incomplete, so
// it is not sent and the agent is marked time limited.
func (a *configAgent) keep(ref sourceRef, src model.AgentConfigSource) {
	if ref.scope == model.AgentConfigScopeProject {
		src.ProjectPath = cutUTF8(a.c.tilde(ref.project), maxConfigPathBytes)
		src.GitRemoteURL = a.c.gitRemote(a.gd, ref.project)
	}
	if a.c.s.ctx.Err() != nil {
		a.timeCut = true
		return
	}
	a.out.Sources = append(a.out.Sources, src)
}

func emptyObject(doc gjson.Result) bool {
	empty := true
	doc.ForEach(func(_, _ gjson.Result) bool {
		empty = false
		return false
	})
	return empty
}

// lookup finds a dotted key: a.b.c is tried as a.b.c nested, then with the
// leading segments as one literal key ("a.b": {"c"}, then "a.b.c").
func lookup(doc gjson.Result, key string) gjson.Result {
	segs := strings.Split(key, ".")
	for i := 1; i <= len(segs); i++ {
		path := strings.Join(segs[:i], `\.`)
		if i < len(segs) {
			path += "." + strings.Join(segs[i:], ".")
		}
		if r := doc.Get(path); r.Exists() {
			return r
		}
	}
	return gjson.Result{}
}

// eachKey calls fn for each place key is written in doc: once, or for a key
// with an <id> segment once per member of the object at that point, in
// document order. name is the key with the id as written; get looks up one of
// the configKey's paths at that place.
func eachKey(doc gjson.Result, key string, fn func(name string, get func(path string) gjson.Result)) {
	prefix, rest, wild := strings.Cut(key, ".<id>.")
	if !wild {
		fn(key, func(p string) gjson.Result { return lookup(doc, p) })
		return
	}
	obj := lookup(doc, prefix)
	if !obj.IsObject() {
		return
	}
	obj.ForEach(func(id, member gjson.Result) bool {
		fn(prefix+"."+id.String()+"."+rest, func(p string) gjson.Result {
			_, sub, _ := strings.Cut(p, ".<id>.")
			return lookup(member, sub)
		})
		return true
	})
}

func (a *configAgent) settings(doc gjson.Result, scope string) []model.AgentConfigSetting {
	out := []model.AgentConfigSetting{}
	for _, k := range a.keys {
		if k.kind.command() || k.managedOnly && scope != model.AgentConfigScopeManaged {
			continue
		}
		eachKey(doc, k.key, func(name string, get func(string) gjson.Result) {
			r := get(k.key)
			if !r.Exists() || r.Type == gjson.Null || k.kind == keyTLSOff && r.String() != "0" {
				return
			}
			out = append(out, a.setting(k.kind, a.text(name), r))
		})
	}
	return out
}

func (a *configAgent) setting(kind configKeyKind, key string, r gjson.Result) model.AgentConfigSetting {
	set := model.AgentConfigSetting{Key: key}
	switch {
	case kind == keyPresent:
		set.Value = "present"
	case kind == keyTLSOff:
		set.Value = "0"
	case kind == keyURL:
		set.Value = configUnparseable
		if r.Type == gjson.String {
			set.Value = a.configURL(r.Str)
		}
	case kind == keyPath && r.Type == gjson.String:
		set.Value = cutUTF8(a.c.tilde(r.Str), maxConfigTextBytes)
	case r.IsArray():
		var values []string
		r.ForEach(func(_, v gjson.Result) bool {
			if v.Type == gjson.String {
				values = append(values, v.Str)
			} else {
				values = append(values, compactJSON(v.Raw))
			}
			return true
		})
		set.Values, set.ValuesCut = a.values(values)
	case r.IsObject():
		type entry struct{ k, v string }
		var entries []entry
		r.ForEach(func(k, v gjson.Result) bool {
			entries = append(entries, entry{k.String(), compactJSON(v.Raw)})
			return true
		})
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].k < entries[j].k })
		values := make([]string, 0, len(entries))
		for _, e := range entries {
			values = append(values, e.k+"="+e.v)
		}
		set.Values, set.ValuesCut = a.values(values)
	case r.Type == gjson.String:
		set.Value = a.text(r.Str)
	default:
		set.Value = a.text(r.Raw)
	}
	return set
}

// configURL is a traffic URL as sent: user info, query and fragment dropped.
// A value with no scheme, as proxies are often written, is read as http:// and
// sent without it. Parse errors are dropped unlogged: they echo the input.
func (a *configAgent) configURL(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	added := !strings.Contains(v, "://")
	if added {
		v = "http://" + v
	}
	out, ok := cleanURL(v)
	if !ok || out == "" || strings.Contains(out, "@") {
		return configUnparseable
	}
	if added {
		out = strings.TrimPrefix(out, "http://")
	}
	return a.text(out)
}

// cleanURL drops user info, query and fragment. ok is false when the cleaned
// host fails userHostMatches.
func cleanURL(raw string) (out string, ok bool) {
	out = sanitizeLocation(urlBase(raw))
	if out == "" {
		return "", true
	}
	u, err := url.Parse(out)
	return out, err == nil && userHostMatches(raw, u.Hostname())
}

// userHostMatches reports whether host is the text after the last @ of raw, up
// to the first /, :, ? or #. A password holding # or ? ends a URL parse early,
// and part of the password would be read as the host.
func userHostMatches(raw, host string) bool {
	at := strings.LastIndexByte(raw, '@')
	if at < 0 {
		return true
	}
	after := raw[at+1:]
	if i := strings.IndexAny(after, "/:?#"); i >= 0 {
		after = after[:i]
	}
	return strings.EqualFold(after, host)
}

// values sends the first maxConfigValues entries; cut reports that more were
// written.
func (a *configAgent) values(in []string) (out []string, cut bool) {
	if len(in) == 0 {
		return nil, false
	}
	if len(in) > maxConfigValues {
		in, cut = in[:maxConfigValues], true
	}
	out = make([]string, 0, len(in))
	for _, v := range in {
		out = append(out, a.text(v))
	}
	return out, cut
}

// text is a value as sent: home folder to ~, secrets redacted, then cut.
func (a *configAgent) text(v string) string {
	return cutUTF8(redact.String(a.c.tilde(v)), maxConfigTextBytes)
}

// hooks lists the hooks declared in doc in file order: hooks.<event>[] holds
// either groups (a matcher plus a hooks[] of handlers) or handlers directly.
// Event values that are not lists, such as Codex trust state, are skipped.
func (a *configAgent) hooks(doc gjson.Result, ref sourceRef) []model.AgentConfigHook {
	out := []model.AgentConfigHook{}
	doc.Get("hooks").ForEach(func(event, items gjson.Result) bool {
		if !items.IsArray() {
			return true
		}
		items.ForEach(func(_, item gjson.Result) bool {
			if !item.IsObject() {
				return true
			}
			handlers := item.Get("hooks")
			if !handlers.IsArray() {
				if isHookHandler(item) {
					out = append(out, a.hook(ref, event.String(), item.Get("matcher").String(), item))
				}
				return true
			}
			handlers.ForEach(func(_, h gjson.Result) bool {
				if h.IsObject() && isHookHandler(h) {
					out = append(out, a.hook(ref, event.String(), item.Get("matcher").String(), h))
				}
				return true
			})
			return true
		})
		return true
	})
	return out
}

// commandSettings lists the keys whose value is a command the agent runs, in
// table order, as hook entries.
func (a *configAgent) commandSettings(doc gjson.Result, ref sourceRef) []model.AgentConfigHook {
	var out []model.AgentConfigHook
	for _, k := range a.keys {
		if !k.kind.command() || k.managedOnly && ref.scope != model.AgentConfigScopeManaged {
			continue
		}
		eachKey(doc, k.key, func(name string, get func(string) gjson.Result) {
			if text, line, ok := k.commandText(get); ok {
				if k.secret {
					text = maskPrinted(text, line)
				}
				h := a.hookText(model.AgentConfigHookKindCommandSetting, name, "", "command", text)
				a.script(&h, ref, line)
				out = append(out, h)
			}
		})
	}
	return out
}

// commandText is a command setting's text: shell text as written, or an
// argument vector joined with its boundaries kept. line is the command as the
// agent runs it. A program key gives nothing unless its program is a non-empty
// string, so a provider turned off with false is not a command.
func (k configKey) commandText(get func(string) gjson.Result) (text string, line commandLine, ok bool) {
	switch k.kind {
	case keyShell:
		v := get(k.key)
		return v.Str, commandLine{text: v.Str, single: k.single}, v.Type == gjson.String && v.Str != ""
	case keyArgv:
		v := get(k.key)
		argv := argvOf(v)
		return joinArgv(argv), commandLine{argv: argv}, v.IsArray()
	case keyProgram:
		path := k.key
		if k.program != "" {
			path = k.program
		}
		p := get(path)
		if p.Type != gjson.String || p.Str == "" {
			return "", commandLine{}, false
		}
		argv := []string{p.Str}
		if k.args != "" {
			if args := get(k.args); args.IsArray() {
				argv = append(argv, argvOf(args)...)
				return joinArgv(argv), commandLine{argv: argv}, true
			}
		}
		return p.Str, commandLine{argv: argv}, true
	}
	return "", commandLine{}, false
}

// maskPrinted masks the arguments of an echo or printf command, which print a
// literal credential the patterns cannot recognize. Shell text is masked up to
// the first unquoted ;, |, & or newline, so a command after it stays visible.
func maskPrinted(text string, line commandLine) string {
	if line.argv != nil {
		if len(line.argv) > 1 && printsArgs(line.argv[0]) {
			return joinArgv(line.argv[:1]) + " " + redact.Placeholder
		}
		return text
	}
	lead := len(text) - len(strings.TrimLeft(text, " \t"))
	end := strings.IndexAny(text[lead:], " \t")
	if end < 0 || !printsArgs(text[lead:lead+end]) {
		return text
	}
	start := lead + end
	stop := len(text)
	var quote byte
scan:
	for i := start; i < len(text); i++ {
		switch ch := text[i]; {
		case quote != 0 && ch == quote:
			quote = 0
		case quote == '"' && ch == '\\':
			i++
		case quote != 0:
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '\\':
			i++
		case strings.IndexByte(";|&\n", ch) >= 0:
			stop = i
			break scan
		}
	}
	args := strings.TrimSpace(text[start:stop])
	if args == "" {
		return text
	}
	i := strings.Index(text[start:stop], args) + start
	return text[:i] + redact.Placeholder + text[i+len(args):]
}

// printsArgs reports a program that writes its arguments to its output.
func printsArgs(program string) bool {
	base := programBase(program)
	return base == "echo" || base == "printf"
}

// argvOf lists the elements of a JSON array as strings.
func argvOf(arr gjson.Result) []string {
	var out []string
	arr.ForEach(func(_, v gjson.Result) bool {
		out = append(out, v.String())
		return true
	})
	return out
}

// joinArgv joins an argument vector with quoteArg, so the text keeps the
// boundaries of the arguments the program receives.
func joinArgv(argv []string) string {
	out := make([]string, len(argv))
	for i, v := range argv {
		out[i] = quoteArg(v)
	}
	return strings.Join(out, " ")
}

// commandText is a handler's command text. A non-empty command string with an
// args array is exec form: the agent starts the program with those arguments
// and no shell, so each argument is kept whole. Any other command is used as
// written.
func commandText(h gjson.Result) string {
	cmd, args := h.Get("command"), h.Get("args")
	if cmd.Type != gjson.String || cmd.Str == "" || !args.IsArray() {
		return cmd.String()
	}
	return joinArgv(append([]string{cmd.Str}, argvOf(args)...))
}

// quoteArg single-quotes an argument that holds whitespace or a quote, so the
// joined command keeps its argument boundaries and redaction sees a whole
// multiword value. A --name=value argument keeps its name outside the quotes,
// where the redactor matches it.
func quoteArg(s string) string {
	const special = " \t\r\n\f'\""
	if s != "" && !strings.ContainsAny(s, special) {
		return s
	}
	quote := func(v string) string { return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'" }
	if name, value, ok := strings.Cut(s, "="); ok && name != "" && !strings.ContainsAny(name, special) {
		return name + "=" + quote(value)
	}
	return quote(s)
}

// urlBase drops the query and fragment, which are never sent, so a long query
// does not push the URL past the location length bound.
func urlBase(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}

func isHookHandler(h gjson.Result) bool {
	for _, f := range hookHandlerFields {
		if h.Get(f).Exists() {
			return true
		}
	}
	return false
}

func (a *configAgent) hook(ref sourceRef, event, matcher string, h gjson.Result) model.AgentConfigHook {
	handlerType := normalizeHandlerType(h.Get("type").String())
	var text string
	switch handlerType {
	case "command":
		var parts []string
		for _, f := range hookCommandFields {
			v := h.Get(f).String()
			if f == "command" {
				v = commandText(h)
			}
			if v != "" {
				parts = append(parts, v)
			}
		}
		text = strings.Join(parts, "\n")
	case "http":
		text = hookURL(h.Get("url").String())
	case "mcp_tool":
		if server, tool := h.Get("server").String(), h.Get("tool").String(); server != "" || tool != "" {
			text = server + "/" + tool
		}
	case "prompt", "agent":
		text = h.Get("prompt").String()
	default:
		text = commandText(h)
		if text == "" {
			text = hookURL(h.Get("url").String())
		}
		if text == "" {
			text = h.Get("prompt").String()
		}
	}
	out := a.hookText(model.AgentConfigHookKindHook, event, matcher, handlerType, text)
	if handlerType == "command" {
		a.script(&out, ref, a.hookLine(h))
	}
	return out
}

// hookLine is the command a command handler runs on the scanned OS: exec form
// when a non-empty command has an args array, else the first per-shell field
// the agent uses there.
func (a *configAgent) hookLine(h gjson.Result) commandLine {
	line := commandLine{shell: h.Get("shell").String(), single: true}
	cmd, args := h.Get("command"), h.Get("args")
	if cmd.Type == gjson.String && cmd.Str != "" && args.IsArray() {
		line.argv = append([]string{cmd.Str}, argvOf(args)...)
		return line
	}
	fields := []string{"bash", "linux", "command"}
	switch a.c.s.goos {
	case model.PlatformWindows:
		fields = []string{"powershell", "windows", "command"}
	case model.PlatformDarwin:
		fields[1] = "osx"
	}
	for _, f := range fields {
		if v := h.Get(f).String(); v != "" {
			line.text = v
			if f == "powershell" {
				line.shell = "powershell"
			}
			break
		}
	}
	return line
}

// hookURL is an HTTP hook URL as sent: user info, query and fragment dropped,
// or unparseable when the host check fails.
func hookURL(raw string) string {
	if out, ok := cleanURL(raw); ok {
		return out
	}
	return configUnparseable
}

// hookText builds the hook record. The hash covers the redacted text before
// the display cut, so a long command keeps one identity.
func (a *configAgent) hookText(kind, event, matcher, handlerType, text string) model.AgentConfigHook {
	text = redact.String(a.c.tilde(text))
	sum := sha256.Sum256([]byte(text))
	return model.AgentConfigHook{
		Kind:           kind,
		Event:          a.text(event),
		Matcher:        a.text(matcher),
		HandlerType:    handlerType,
		CommandDisplay: cutUTF8(text, maxConfigTextBytes),
		CommandSHA256:  hex.EncodeToString(sum[:]),
	}
}

// normalizeHandlerType normalizes a vendor handler type to [a-z0-9_]{1,32}, so a new
// type is reported rather than rejected.
func normalizeHandlerType(t string) string {
	if t == "" {
		return "command"
	}
	b := []byte(strings.ToLower(t))
	for i, ch := range b {
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '_' {
			b[i] = '_'
		}
	}
	return cutUTF8(string(b), maxConfigHandlerBytes)
}

// finalize orders the sources and applies the per-agent caps. Only project
// sources are dropped; a dropped source or hook marks the agent size limited.
func (a *configAgent) finalize() {
	rank := map[string]int{model.AgentConfigScopeManaged: 0, model.AgentConfigScopeUser: 1, model.AgentConfigScopeProject: 2}
	srcs := a.out.Sources
	sort.SliceStable(srcs, func(i, j int) bool {
		if rank[srcs[i].Scope] != rank[srcs[j].Scope] {
			return rank[srcs[i].Scope] < rank[srcs[j].Scope]
		}
		if srcs[i].Path != srcs[j].Path {
			return srcs[i].Path < srcs[j].Path
		}
		return srcs[i].Channel < srcs[j].Channel
	})
	for len(a.out.Sources) > maxConfigSources && a.dropLastProject() {
	}
	hooks := 0
	kept := a.out.Sources[:0]
	for _, src := range a.out.Sources {
		if room := maxConfigHooks - hooks; len(src.Hooks) > room {
			src.Hooks, a.sizeCut = src.Hooks[:room], true
		}
		hooks += len(src.Hooks)
		if src.Scope == model.AgentConfigScopeProject && src.State == model.AgentConfigStateRead &&
			len(src.Hooks) == 0 && len(src.Settings) == 0 {
			continue // emptied by the hook cap
		}
		kept = append(kept, src)
	}
	a.out.Sources = kept
	for encodedSize(a.out) > maxConfigAgentBytes && a.dropLastProject() {
	}
}

// dropLastProject removes the last project source without hooks, else the
// last project source, so the hooks survive a cap longest.
func (a *configAgent) dropLastProject() bool {
	drop := -1
	for i := len(a.out.Sources) - 1; i >= 0; i-- {
		src := a.out.Sources[i]
		if src.Scope != model.AgentConfigScopeProject {
			continue
		}
		if len(src.Hooks) == 0 {
			drop = i
			break
		}
		if drop < 0 {
			drop = i
		}
	}
	if drop < 0 {
		return false
	}
	a.out.Sources, a.sizeCut = slices.Delete(a.out.Sources, drop, drop+1), true
	return true
}

// ---------------------------------------------------------------------------
// Script files
// ---------------------------------------------------------------------------

// commandLine is a command as the agent runs it, before home to ~ and
// redaction: an argument vector started without a shell, or shell text.
type commandLine struct {
	argv   []string // program then arguments, each kept whole
	text   string   // shell text
	shell  string   // "powershell": a leading & or . runs the next token
	single bool     // Windows: single quotes group too (bash and PowerShell)
}

// script sets the script fields of a command entry when the command names a
// script file.
func (a *configAgent) script(h *model.AgentConfigHook, ref sourceRef, line commandLine) {
	path, ok := a.scriptPath(ref, line)
	if !ok {
		return
	}
	meta := a.readScript(ref, path)
	h.ScriptPath = cutUTF8(redact.String(a.c.tilde(path)), maxConfigPathBytes)
	h.ScriptStatus = meta.status
	switch meta.status {
	case model.AgentConfigScriptHashed:
		h.ScriptSHA256, h.ScriptSizeBytes = meta.hash, meta.size
	case model.AgentConfigScriptTooLarge:
		h.ScriptSizeBytes = meta.size
	}
}

// scriptPath names the script file a command runs: the file a known
// interpreter is given, else the program itself. Shell text that chains
// commands names none. A relative path names a file only in a project source,
// resolved against the project root, and a bare program name is a PATH lookup.
func (a *configAgent) scriptPath(ref sourceRef, line commandLine) (string, bool) {
	project := ref.scope == model.AgentConfigScopeProject
	tokens := line.argv
	if line.argv == nil {
		tokens = a.c.splitCommand(line)
	} else if project {
		tokens = make([]string, len(line.argv))
		for i, t := range line.argv {
			tokens[i] = strings.ReplaceAll(t, "${CLAUDE_PROJECT_DIR}", ref.project) // no shell expands an exec-form argument
		}
	}
	path, interpreted := scriptCandidate(programStart(tokens, line.argv == nil))
	if path == "" {
		return "", false
	}
	win := a.c.s.goos == model.PlatformWindows
	if line.argv == nil {
		path = a.c.expandPath(path, ref)
	}
	switch {
	case win && isAbsPath(path) || !win && strings.HasPrefix(path, "/"):
	case project && (interpreted || strings.ContainsRune(path, '/') || win && strings.ContainsRune(path, '\\')):
		path = filepath.Join(ref.project, path)
	default:
		return "", false
	}
	return filepath.Clean(path), true
}

// splitCommand splits shell text into tokens, or returns nil when the text
// chains commands; a newline inside the text runs a second command. Windows
// text splits on spaces and tabs with no escape character, so
// C:\Users\a\hook.ps1 stays whole.
func (c *configScan) splitCommand(line commandLine) []string {
	t := strings.TrimSpace(line.text)
	if strings.ContainsAny(t, ";|`\n") || strings.Contains(t, "&&") || strings.Contains(t, "$(") {
		return nil
	}
	var tokens []string
	if c.s.goos == model.PlatformWindows {
		tokens = splitWindows(t, line.single)
	} else if split, err := shlex.Split(t); err == nil {
		tokens = split
	} else {
		tokens = strings.Fields(t)
	}
	if line.shell == "powershell" && len(tokens) > 0 && (tokens[0] == "&" || tokens[0] == ".") {
		tokens = tokens[1:]
	}
	return tokens
}

// splitWindows splits on spaces and tabs. Double quotes group, and single
// quotes too when single is set; a backslash is a path separator.
func splitWindows(text string, single bool) []string {
	var out []string
	var b strings.Builder
	var quote byte
	in := false
	for i := 0; i < len(text); i++ {
		switch ch := text[i]; {
		case quote != 0 && ch == quote:
			quote = 0
		case quote != 0:
			b.WriteByte(ch)
		case ch == '"' || single && ch == '\'':
			quote, in = ch, true
		case ch == ' ' || ch == '\t':
			if in {
				out, in = append(out, b.String()), false
				b.Reset()
			}
		default:
			b.WriteByte(ch)
			in = true
		}
	}
	if in {
		out = append(out, b.String())
	}
	return out
}

// envAssignmentRE matches a NAME=value token that sets a variable for the
// program after it.
var envAssignmentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// programStart drops what runs before the program: leading NAME=value
// assignments in shell text, and env with the assignments after it. Exec form
// takes its first token as the program, so only env is dropped there. An env
// flag (-i, -S, ...) changes how the rest is read, so it gives no program.
func programStart(tokens []string, shell bool) []string {
	assignments := func() {
		for len(tokens) > 0 && envAssignmentRE.MatchString(tokens[0]) {
			tokens = tokens[1:]
		}
	}
	if shell {
		assignments()
	}
	if len(tokens) > 0 && programBase(tokens[0]) == "env" {
		tokens = tokens[1:]
		assignments()
		if len(tokens) > 0 && strings.HasPrefix(tokens[0], "-") {
			return nil
		}
	}
	return tokens
}

// scriptCandidate picks the script from a command's tokens. For a known
// interpreter it is the file the interpreter is given (interpreted is set),
// or none when the code is inline; otherwise it is the program itself.
func scriptCandidate(tokens []string) (path string, interpreted bool) {
	if len(tokens) == 0 {
		return "", false
	}
	args := tokens[1:]
	switch base := programBase(tokens[0]); base {
	case "pwsh", "powershell":
		for i, t := range args {
			f := strings.ToLower(strings.TrimLeft(t, "-"))
			switch {
			case !strings.HasPrefix(t, "-") || f == "":
			case strings.HasPrefix("file", f):
				if i+1 < len(args) {
					return args[i+1], true
				}
				return "", false
			case strings.HasPrefix("command", f) || f == "ec" || strings.HasPrefix("encodedcommand", f):
				return "", false
			}
		}
		for _, t := range args {
			if strings.HasSuffix(strings.ToLower(t), ".ps1") {
				return t, true
			}
		}
		return "", false
	case "sh", "bash", "zsh", "dash":
		return interpreterArg(args, true, func(t string) bool { return flagCluster(t, "c") }, "--rcfile", "--init-file")
	case "python", "python3", "py":
		return interpreterArg(args, false, func(t string) bool { return strings.HasPrefix(t, "-c") || strings.HasPrefix(t, "-m") },
			"-W", "-X")
	case "node", "deno", "bun":
		var valued []string
		switch base {
		case "node":
			valued = []string{"-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "--env-file-if-exists"}
		case "bun":
			valued = []string{"-r", "--preload", "--env-file"}
		case "deno":
			valued = []string{"-c", "--config"}
		}
		if base != "node" && len(args) > 0 && args[0] == "run" {
			args = args[1:]
		}
		return interpreterArg(args, false, func(t string) bool {
			name, _, _ := strings.Cut(t, "=")
			return t == "-e" || t == "-p" || name == "--eval" || name == "--print"
		}, valued...)
	case "ruby", "perl":
		return interpreterArg(args, false, func(t string) bool { return flagCluster(t, "eE") }, "-I", "-r")
	}
	return tokens[0], false
}

// interpreterArg is the first argument that is not a flag, or none when a flag
// that runs inline code comes first. A flag listed in valued, written as its
// own token, takes the next token as its value. shell reads flags as shells
// do: +x tokens are flags too, and a cluster ending in o or O (-o, -euo, +O)
// takes the next token as its option name.
func interpreterArg(args []string, shell bool, inline func(string) bool, valued ...string) (string, bool) {
	for i := 0; i < len(args); i++ {
		t := args[i]
		if !strings.HasPrefix(t, "-") && !(shell && strings.HasPrefix(t, "+")) {
			return t, true
		}
		if inline(t) {
			return "", false
		}
		if slices.Contains(valued, t) || shell && len(t) > 1 && t[1] != '-' && strings.ContainsAny(t[len(t)-1:], "oO") {
			i++
		}
	}
	return "", false
}

// flagCluster reports whether t is a single-dash flag cluster holding one of
// letters, such as -c, -lc or -ne.
func flagCluster(t, letters string) bool {
	return len(t) > 1 && t[0] == '-' && t[1] != '-' && strings.ContainsAny(t[1:], letters)
}

// programBase is a program's name without folder, .exe or letter case.
func programBase(t string) string {
	if i := strings.LastIndexAny(t, `/\`); i >= 0 {
		t = t[i+1:]
	}
	return strings.TrimSuffix(strings.ToLower(t), ".exe")
}

// expandPath rewrites what a shell expands at the start of a script path:
// the home folder, the project folder in a project source, and on Windows the
// Git Bash drive form /c/....
func (c *configScan) expandPath(p string, ref sourceRef) string {
	s := c.s
	win := s.goos == model.PlatformWindows
	type prefix struct {
		text, root string
		fold       bool
	}
	prefixes := []prefix{{"~", s.home, false}, {"$HOME", s.home, false}, {"${HOME}", s.home, false}}
	if win {
		prefixes = append(prefixes, prefix{"%USERPROFILE%", s.home, true}, prefix{"$env:USERPROFILE", s.home, true})
	}
	if ref.scope == model.AgentConfigScopeProject {
		prefixes = append(prefixes, prefix{"$CLAUDE_PROJECT_DIR", ref.project, false}, prefix{"${CLAUDE_PROJECT_DIR}", ref.project, false})
	}
	for _, pf := range prefixes {
		n := len(pf.text)
		if len(p) <= n || p[n] != '/' && !(win && p[n] == '\\') {
			continue
		}
		if p[:n] == pf.text || pf.fold && strings.EqualFold(p[:n], pf.text) {
			return pf.root + p[n:]
		}
	}
	if win && len(p) > 3 && p[0] == '/' && isASCIILetter(p[1]) && p[2] == '/' {
		return strings.ToUpper(p[1:2]) + `:\` + strings.ReplaceAll(p[3:], "/", `\`)
	}
	return p
}

// readScript hashes the script at path. A file inside the agent's readable
// folders is read through the agent's reader. A managed source may name a file
// elsewhere: it is read through a reader confined to the file's own folder,
// and on Windows only on a local drive, since a network read ignores the
// deadline. That reader resolves the folder itself, under the guard, so a link
// in the folder path into a protected folder is never followed. A user or
// project source naming a file elsewhere is not read.
func (a *configAgent) readScript(ref sourceRef, path string) hookModuleMeta {
	s := a.c.s
	if s.d.skipper.WithinProtected(path) {
		return hookModuleMeta{status: model.AgentConfigScriptUnreadable}
	}
	gd := a.gd
	if !slices.ContainsFunc(a.roots, func(root string) bool { return a.c.within(path, root) }) {
		switch {
		case ref.scope != model.AgentConfigScopeManaged:
			return hookModuleMeta{status: model.AgentConfigScriptOutsideAllowedRoots}
		case s.goos == model.PlatformWindows && !localDrivePath(path):
			return hookModuleMeta{status: model.AgentConfigScriptUnreadable}
		}
		own := *s.d
		own.exec = s.d.exec.GuardedFiles([]string{filepath.Dir(path)}, func(p string) string {
			if s.d.skipper.WithinProtected(p) {
				return "tcc_protected"
			}
			return ""
		}, maxJSONConfigBytes)
		gd = &own
	}
	return s.hashFile(gd, path, &s.scriptHashes, &s.scriptReads, maxScriptHashes)
}

// within reports whether path is root or lies below it, lexically.
func (c *configScan) within(path, root string) bool {
	if root == "" {
		return false
	}
	root = strings.TrimRight(root, `/\`)
	if len(path) < len(root) || !sameText(path[:len(root)], root, c.fold) {
		return false
	}
	return len(path) == len(root) || path[len(root)] == '/' || c.fold && path[len(root)] == '\\'
}

// ---------------------------------------------------------------------------
// Git remote
// ---------------------------------------------------------------------------

// gitTransportRE matches a git remote helper URL such as ext::cmd.
var gitTransportRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*::`)

// gitRemote is the origin URL of the git repository at root, read from its
// config file through gd, once per root. A .git file is followed to its git
// folder, and a worktree's commondir to the shared config; a hop outside the
// readable folders gives no remote.
func (c *configScan) gitRemote(gd *SkillsDetector, root string) string {
	if v, ok := c.remotes[root]; ok {
		return v
	}
	v := c.readGitRemote(gd, root)
	c.remotes[root] = v
	return v
}

func (c *configScan) readGitRemote(gd *SkillsDetector, root string) string {
	s := c.s
	gitDir := filepath.Join(root, ".git")
	switch st, _, _ := s.stat(gd, gitDir); st {
	case fileDir:
	case fileRegular:
		data, _, code := s.readMetadata(gd, gitDir)
		dir, ok := parseGitDirFile(data)
		if code != "" || !ok {
			return ""
		}
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(root, dir)
		}
		gitDir = filepath.Clean(dir)
	default:
		return ""
	}
	configDir := gitDir
	if data, absent, code := s.readMetadata(gd, filepath.Join(gitDir, "commondir")); !absent && code == "" {
		if common := strings.TrimSpace(string(data)); common != "" {
			if !filepath.IsAbs(common) {
				common = filepath.Join(gitDir, common)
			}
			configDir = filepath.Clean(common)
		}
	}
	data, absent, code := s.readMetadata(gd, filepath.Join(configDir, "config"))
	if absent || code != "" {
		return ""
	}
	if _, origins, ok := parseGitConfig(data); ok && len(origins) > 0 {
		return c.gitRemoteURL(origins[0])
	}
	return ""
}

// gitRemoteURL is a remote as sent. A scheme URL loses user info, query and
// fragment; the user@host:path form keeps host and path, and the user only
// when it is git; a local path is kept. A remote helper URL, a control byte,
// a host that fails userHostMatches or any other value holding @ (it can
// carry a password) gives no remote.
func (c *configScan) gitRemoteURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsFunc(raw, unicode.IsControl) || gitTransportRE.MatchString(raw) {
		return ""
	}
	out := raw
	if strings.Contains(raw, "://") {
		var ok bool
		if out, ok = cleanURL(raw); !ok {
			return ""
		}
	} else if m := scpLikeRE.FindStringSubmatch(raw); m != nil {
		if !userHostMatches(raw, m[1]) {
			return ""
		}
		out = sanitizeLocation(raw)
		if out != "" && strings.HasPrefix(raw, "git@") {
			out = "git@" + out
		}
	} else if strings.Contains(raw, "@") {
		return ""
	}
	if out == "" {
		return ""
	}
	return cutUTF8(redact.String(c.tilde(out)), maxConfigRemoteBytes)
}

// ---------------------------------------------------------------------------
// Text
// ---------------------------------------------------------------------------

// homeForms lists the spellings of the home folder to replace with ~, longest
// first: home, its resolved path, and on Windows the POSIX drive forms agents
// write in rules plus the JSON-escaped form found in compact object values.
func homeForms(home, resolved, goos string) []string {
	var base []string
	for _, h := range []string{home, resolved} {
		h = strings.TrimRight(h, `/\`)
		if len(h) > 1 && !(len(h) == 2 && h[1] == ':') {
			base = append(base, h)
		}
	}
	forms := append([]string{}, base...)
	if goos == model.PlatformWindows {
		for _, h := range base {
			if len(h) > 2 && isASCIILetter(h[0]) && h[1] == ':' {
				rest := strings.ReplaceAll(h[2:], `\`, "/")
				drive := strings.ToLower(h[:1])
				forms = append(forms, "/"+drive+rest, "//"+drive+rest)
			}
			if strings.Contains(h, `\`) {
				forms = append(forms, strings.ReplaceAll(h, `\`, `\\`))
			}
		}
	}
	sort.Slice(forms, func(i, j int) bool {
		if len(forms[i]) != len(forms[j]) {
			return len(forms[i]) > len(forms[j])
		}
		return forms[i] < forms[j]
	})
	out := forms[:0]
	for _, f := range forms {
		if len(out) == 0 || out[len(out)-1] != f {
			out = append(out, f)
		}
	}
	return out
}

// tilde replaces the home folder with ~ wherever the next byte cannot continue
// a file name, so /home/al is not replaced inside /home/alice.
func (c *configScan) tilde(v string) string { return tilde(v, c.forms, c.fold) }

func tilde(v string, forms []string, fold bool) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(v); i++ {
		n := homeAt(v, i, forms, fold)
		if n == 0 {
			continue
		}
		b.WriteString(v[last:i])
		b.WriteByte('~')
		i += n - 1
		last = i + 1
	}
	if last == 0 {
		return v
	}
	b.WriteString(v[last:])
	return b.String()
}

func homeAt(v string, i int, forms []string, fold bool) int {
	for _, f := range forms {
		end := i + len(f)
		if end > len(v) || !sameText(v[i:end], f, fold) {
			continue
		}
		if end < len(v) && nameByte(v[end]) {
			continue
		}
		return len(f)
	}
	return 0
}

func sameText(a, b string, fold bool) bool {
	if !fold {
		return a == b
	}
	for i := 0; i < len(a); i++ {
		x, y := lowerASCII(a[i]), lowerASCII(b[i])
		if x == '\\' {
			x = '/'
		}
		if y == '\\' {
			y = '/'
		}
		if x != y {
			return false
		}
	}
	return true
}

func nameByte(ch byte) bool {
	return isASCIILetter(ch) || ch >= '0' && ch <= '9' || ch == '.' || ch == '_' || ch == '-'
}

func lowerASCII(ch byte) byte {
	if ch >= 'A' && ch <= 'Z' {
		return ch + 'a' - 'A'
	}
	return ch
}

// cutUTF8 cuts v to at most n bytes on a rune boundary.
func cutUTF8(v string, n int) string {
	if len(v) <= n {
		return v
	}
	for n > 0 && !utf8.RuneStart(v[n]) {
		n--
	}
	return v[:n]
}

func compactJSON(raw string) string {
	var buf bytes.Buffer
	if json.Compact(&buf, []byte(raw)) != nil {
		return strings.TrimSpace(raw)
	}
	return buf.String()
}

// vscodeReader confines reads to home and the VS Code User folder. On macOS
// that folder sits in a protected tree, so the guard admits it, its contents
// and the folders on the way to it; a symlink into any other protected path
// or out of home is refused before it is followed.
func vscodeReader(exec executor.Executor, skipper *tcc.Skipper, home, userRoot string) executor.Executor {
	return exec.GuardedFiles([]string{home, userRoot}, func(p string) string {
		if skipper.WithinProtected(p) && p != userRoot && !goPathWithin(p, userRoot) && !goPathWithin(userRoot, p) {
			return "tcc_protected"
		}
		return ""
	}, maxJSONConfigBytes)
}

// programData is %ProgramData%, defaulting to the system drive's folder.
func (s *pluginScan) programData() string {
	if root := s.d.exec.Getenv("ProgramData"); root != "" {
		return root
	}
	return `C:\ProgramData`
}
