package detector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/tidwall/gjson"
	"howett.net/plist"

	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

const (
	winHome    = `C:\Users\testuser`
	fakeToken  = "ghp_FAKEFAKEFAKEFAKEFAKE1234"
	emptySHA   = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	prefsMac   = "/Library/Managed Preferences"
	claudeDrop = "/Library/Application Support/ClaudeCode/managed-settings.d"
)

type configFixture struct {
	m        *pluginMock
	fs       *fakeFS
	home     string
	goos     string
	projects []string
	detected map[string]bool
}

func newConfigFixture(goos string) *configFixture {
	m, fs := newPluginMock()
	m.SetGOOS(goos)
	m.SetUsername("testuser")
	home := testHome
	if goos == model.PlatformWindows {
		home = winHome
	}
	m.SetHomeDir(home)
	return &configFixture{m: m, fs: fs, home: home, goos: goos}
}

func (f *configFixture) scan(t *testing.T, exec executor.Executor) *model.AgentConfigScan {
	t.Helper()
	f.fs.commit()
	d := NewSkillsDetector(exec).WithConfigAgents(f.detected)
	r := &SkillsResult{pendingPlugins: &pluginScan{d: d, home: f.home, goos: f.goos, configProjects: f.projects, configProjectsFound: len(f.projects)}}
	d.DetectAgentConfig(t.Context(), r)
	return r.AgentConfig
}

func (f *configFixture) run(t *testing.T) *model.AgentConfigScan {
	t.Helper()
	got := f.scan(t, f.m)
	if got == nil {
		t.Fatal("agent_config section missing")
	}
	return got
}

func (f *configFixture) plist(t *testing.T, path string, v map[string]any) {
	t.Helper()
	data, err := plist.Marshal(v, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	f.fs.addFileBytes(path, data)
}

func agentOf(t *testing.T, scan *model.AgentConfigScan, name string) model.AgentConfig {
	t.Helper()
	for _, a := range scan.Agents {
		if a.Agent == name {
			return a
		}
	}
	t.Fatalf("agent %s not reported; agents = %+v", name, scan.Agents)
	return model.AgentConfig{}
}

func sourceList(a model.AgentConfig) []string {
	out := []string{}
	for _, s := range a.Sources {
		out = append(out, strings.Join([]string{s.Scope, s.Channel, s.Path, s.State}, " "))
	}
	return out
}

func sourceAt(t *testing.T, a model.AgentConfig, path string) model.AgentConfigSource {
	t.Helper()
	for _, s := range a.Sources {
		if s.Path == path {
			return s
		}
	}
	t.Fatalf("source %s not reported; sources = %v", path, sourceList(a))
	return model.AgentConfigSource{}
}

func hookOf(event, matcher, handlerType, text string) model.AgentConfigHook {
	display := cutUTF8(text, maxConfigTextBytes)
	return model.AgentConfigHook{
		Kind: model.AgentConfigHookKindHook, Event: event, Matcher: matcher, HandlerType: handlerType,
		CommandDisplay: display, CommandSHA256: sha256Hex([]byte(text)),
	}
}

func commandOf(key, text string) model.AgentConfigHook {
	h := hookOf(key, "", "command", text)
	h.Kind = model.AgentConfigHookKindCommandSetting
	return h
}

// withoutScript clears the script fields, for tests about the command text.
func withoutScript(hooks []model.AgentConfigHook) []model.AgentConfigHook {
	out := slices.Clone(hooks)
	for i := range out {
		out[i].ScriptPath, out[i].ScriptSHA256, out[i].ScriptSizeBytes, out[i].ScriptStatus = "", "", 0, ""
	}
	return out
}

func wantSources(t *testing.T, a model.AgentConfig, want ...string) {
	t.Helper()
	if got := sourceList(a); !reflect.DeepEqual(got, append([]string{}, want...)) {
		t.Fatalf("sources:\n got %q\nwant %q", got, want)
	}
}

func TestAgentConfig_ClaudeSources(t *testing.T) {
	f := newConfigFixture(model.PlatformDarwin)
	project := filepath.Join(testHome, "repos", "widgets")
	f.projects = []string{project}
	f.fs.addFile(claudeManagedSettingsMac, `{"allowManagedHooksOnly": true}`)
	f.fs.addFile(claudeDrop+"/20-b.json", `{"disableAllHooks": false}`)
	f.fs.addFile(claudeDrop+"/10-a.json", `{"sandbox": {"enabled": true}}`)
	f.fs.addFile(claudeDrop+"/.hidden.json", `{"disableAllHooks": true}`)
	f.fs.addFile(claudeDrop+"/notes.txt", `x`)
	f.fs.addFile(testHome+"/.claude/settings.json", "\ufeff// user settings\n"+`{
		"permissions": {"defaultMode": "bypassPermissions", "allow": ["Read(/Users/testuser/**)", "Bash(npm test)"]},
		"env": {"SECRET": "x"},
		"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
			{"type": "command", "command": "/Users/testuser/bin/guard.sh --key `+fakeToken+`"},
			{"type": "http", "url": "https://user:pw@hooks.example.com/check?token=abc#frag", "headers": {"Authorization": "x"}},
			{"type": "mcp_tool", "server": "widgets", "tool": "audit"},
			{"type": "agent", "prompt": "review"}
		]}]},
	}`)
	f.fs.addFile(project+"/.claude/settings.json", `{"model": "opus"}`)
	f.fs.addFile(project+"/.claude/settings.local.json", `{"hooks": {"Stop": [{"hooks": [{"type": "prompt", "prompt": "summarize"}]}]}}`)
	f.plist(t, prefsMac+"/com.anthropic.claudecode.plist", map[string]any{"permissions": map[string]any{"disableBypassPermissionsMode": "disable"}})
	f.plist(t, prefsMac+"/testuser/com.anthropic.claudecode.plist", map[string]any{"disableAllHooks": true})

	a := agentOf(t, f.run(t), "claude-code")
	wantSources(t, a,
		"managed file "+claudeDrop+"/10-a.json read",
		"managed file "+claudeDrop+"/20-b.json read",
		"managed file "+claudeManagedSettingsMac+" read",
		"managed macos_profile "+prefsMac+"/com.anthropic.claudecode.plist read",
		"managed macos_profile "+prefsMac+"/~/com.anthropic.claudecode.plist read",
		"user file ~/.claude/settings.json read",
		"project file ~/repos/widgets/.claude/settings.local.json read",
	)
	user := sourceAt(t, a, "~/.claude/settings.json")
	wantSettings := []model.AgentConfigSetting{
		{Key: "permissions.defaultMode", Value: "bypassPermissions"},
		{Key: "permissions.allow", Values: []string{"Read(~/**)", "Bash(npm test)"}},
	}
	if !reflect.DeepEqual(user.Settings, wantSettings) {
		t.Errorf("settings = %+v", user.Settings)
	}
	command := user.Hooks[0].CommandDisplay
	if !strings.HasPrefix(command, "~/bin/guard.sh --key ") || strings.Contains(command, "FAKE") {
		t.Errorf("command not cleaned: %q", command)
	}
	wantHooks := []model.AgentConfigHook{
		hookOf("PreToolUse", "Bash", "command", command),
		hookOf("PreToolUse", "Bash", "http", "https://hooks.example.com/check"),
		hookOf("PreToolUse", "Bash", "mcp_tool", "widgets/audit"),
		hookOf("PreToolUse", "Bash", "agent", "review"),
	}
	if !reflect.DeepEqual(withoutScript(user.Hooks), wantHooks) {
		t.Errorf("hooks:\n got %+v\nwant %+v", user.Hooks, wantHooks)
	}
	if got := sourceAt(t, a, prefsMac+"/com.anthropic.claudecode.plist").Settings; len(got) != 1 || got[0].Value != "disable" {
		t.Errorf("profile settings = %+v", got)
	}
}

func TestAgentConfig_CodexNotifyKeepsArgumentBoundaries(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.m.SetEnv("CODEX_HOME", "/opt/codex/")
	f.fs.addFile("/opt/codex/config.toml", `notify = ["/Users/testuser/my tools/notify", "--password", "correct horse battery staple", "--token=two words", "it's", ""]`+"\n")

	user := sourceAt(t, agentOf(t, f.run(t), "codex"), "/opt/codex/config.toml")
	want := []model.AgentConfigHook{commandOf("notify", `'~/my tools/notify' --password [REDACTED] --token=[REDACTED] 'it'\''s' ''`)}
	if !reflect.DeepEqual(withoutScript(user.Hooks), want) {
		t.Errorf("hooks = %+v", user.Hooks)
	}
}

func TestAgentConfig_CodexSources(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	project := filepath.Join(testHome, "repos", "widgets")
	f.projects = []string{project}
	f.m.SetEnv("CODEX_HOME", "/opt/codex/")
	f.fs.addFile("/opt/codex/config.toml", `approval_policy = "never"
sandbox_mode = "danger-full-access"
notify = ["/Users/testuser/bin/notify", "--done"]

[features]
hooks = true

[profiles.fast]
approval_policy = "on-request"

[[hooks.PreToolUse]]
matcher = "shell"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "echo pre"

[hooks.state.abc]
trusted = true
`)
	f.fs.addFile("/etc/codex/requirements.toml", `allow_managed_hooks_only = true
[hooks]
managed_dir = "/etc/codex/hooks"
[[hooks.Stop]]
[[hooks.Stop.hooks]]
command = "audit"
`)
	f.fs.addFile(project+"/.codex/hooks.json", `{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "setup"}]}]}}`)

	a := agentOf(t, f.run(t), "codex")
	wantSources(t, a,
		"managed file /etc/codex/requirements.toml read",
		"user file /opt/codex/config.toml read",
		"project file ~/repos/widgets/.codex/hooks.json read",
	)
	user := sourceAt(t, a, "/opt/codex/config.toml")
	wantSettings := []model.AgentConfigSetting{
		{Key: "approval_policy", Value: "never"},
		{Key: "sandbox_mode", Value: "danger-full-access"},
		{Key: "features.hooks", Value: "true"},
	}
	if !reflect.DeepEqual(user.Settings, wantSettings) {
		t.Errorf("settings = %+v", user.Settings)
	}
	wantHooks := []model.AgentConfigHook{hookOf("PreToolUse", "shell", "command", "echo pre"), commandOf("notify", "~/bin/notify --done")}
	if !reflect.DeepEqual(withoutScript(user.Hooks), wantHooks) {
		t.Errorf("hooks = %+v", user.Hooks)
	}
	req := sourceAt(t, a, "/etc/codex/requirements.toml")
	if len(req.Hooks) != 1 || req.Hooks[0] != hookOf("Stop", "", "command", "audit") || len(req.Settings) != 1 {
		t.Errorf("requirements = %+v", req)
	}
}

func TestAgentConfig_CodexProfile(t *testing.T) {
	f := newConfigFixture(model.PlatformDarwin)
	toml := "approval_policy = \"never\"\n[[hooks.Stop]]\n[[hooks.Stop.hooks]]\ncommand = \"audit\"\n"
	f.plist(t, prefsMac+"/com.openai.codex.plist", map[string]any{"requirements_toml_base64": base64.StdEncoding.EncodeToString([]byte(toml))})
	f.plist(t, prefsMac+"/testuser/com.openai.codex.plist", map[string]any{"requirements_toml_base64": "%%%"})
	f.plist(t, prefsMac+"/com.github.copilot.plist", map[string]any{"sandbox.enabled": "true", "chat.useHooks": "false", "hooks": `{"preToolUse": [{"type": "command", "bash": "lint"}]}`})
	f.plist(t, prefsMac+"/testuser/com.microsoft.VSCode.plist", map[string]any{"ChatToolsAutoApprove": false, "UpdateMode": "none"})
	f.plist(t, prefsMac+"/com.microsoft.VSCode.plist", map[string]any{"UpdateMode": "none"})
	scan := f.run(t)

	codex := agentOf(t, scan, "codex")
	wantSources(t, codex,
		"managed macos_profile "+prefsMac+"/com.openai.codex.plist read",
		"managed macos_profile "+prefsMac+"/~/com.openai.codex.plist unreadable",
	)
	machine := codex.Sources[0]
	if len(machine.Settings) != 1 || machine.Settings[0].Value != "never" || len(machine.Hooks) != 1 {
		t.Errorf("codex profile = %+v", machine)
	}
	copilot := agentOf(t, scan, "github-copilot")
	wantSources(t, copilot,
		"managed macos_profile "+prefsMac+"/com.github.copilot.plist read",
		"managed macos_profile "+prefsMac+"/~/com.microsoft.VSCode.plist read",
	)
	wantSettings := []model.AgentConfigSetting{{Key: "sandbox.enabled", Value: "true"}, {Key: "chat.useHooks", Value: "false"}}
	if got := copilot.Sources[0]; !reflect.DeepEqual(got.Settings, wantSettings) || len(got.Hooks) != 1 || got.Hooks[0] != hookOf("preToolUse", "", "command", "lint") {
		t.Errorf("copilot profile = %+v", got)
	}
	if got := copilot.Sources[1].Settings; !reflect.DeepEqual(got, []model.AgentConfigSetting{{Key: "chat.tools.global.autoApprove", Value: "false"}}) {
		t.Errorf("vscode profile = %+v", got)
	}
}

func TestAgentConfig_CopilotSources(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	project := filepath.Join(testHome, "repos", "widgets")
	f.projects = []string{project}
	f.m.SetEnv("COPILOT_HOME", "/opt/copilot")
	f.fs.addFile("/opt/copilot/settings.json", `{"defaultPermissionMode": "allow-all"}`)
	f.fs.addFile("/opt/copilot/hooks/guard.json", `{"version": 1, "hooks": {"preToolUse": [{"type": "command", "bash": "./guard.sh", "powershell": ".\\guard.ps1", "timeoutSec": 5}]}}`)
	f.fs.addFile("/etc/github-copilot/policy.d/10-org.json", `{"allowManagedHooksOnly": true}`)
	f.fs.addFile("/etc/vscode/policy.json", `{"ChatHooks": false, "UpdateMode": "none"}`)
	vscode := testHome + "/.config/Code/User"
	f.fs.addFile(vscode+"/settings.json", `{
		// approvals
		"chat.tools.terminal.autoApprove": {"rm": false, "npm test": { "approve": true } /* inline */},
		"editor.fontSize": 12,
	}`)
	f.fs.addFile(vscode+"/profiles/abc/settings.json", `{"editor.fontSize": 14}`)
	f.fs.addFile(vscode+"/profiles/def/settings.json", `{"chat.agent.sandbox.enabled": "on"}`)
	f.fs.addFile(project+"/.github/hooks/check.json", `{"version": 1, "hooks": {"postToolUse": [{"command": "audit", "matcher": "edit"}]}}`)
	f.fs.addFile(project+"/.github/copilot/settings.json", `{"other": 1}`)

	a := agentOf(t, f.run(t), "github-copilot")
	wantSources(t, a,
		"managed file /etc/github-copilot/policy.d/10-org.json read",
		"managed file /etc/vscode/policy.json read",
		"user file /opt/copilot/hooks/guard.json read",
		"user file /opt/copilot/settings.json read",
		"user file ~/.config/Code/User/profiles/def/settings.json read",
		"user file ~/.config/Code/User/settings.json read",
		"project file ~/repos/widgets/.github/hooks/check.json read",
	)
	if got := sourceAt(t, a, "/opt/copilot/hooks/guard.json").Hooks; len(got) != 1 || got[0] != hookOf("preToolUse", "", "command", "./guard.sh\n.\\guard.ps1") {
		t.Errorf("multi-shell hook = %+v", got)
	}
	if got := sourceAt(t, a, "/etc/vscode/policy.json").Settings; !reflect.DeepEqual(got, []model.AgentConfigSetting{{Key: "chat.useHooks", Value: "false"}}) {
		t.Errorf("vscode policy = %+v", got)
	}
	want := []model.AgentConfigSetting{{Key: "chat.tools.terminal.autoApprove", Values: []string{`npm test={"approve":true}`, "rm=false"}}}
	if got := sourceAt(t, a, "~/.config/Code/User/settings.json").Settings; !reflect.DeepEqual(got, want) {
		t.Errorf("vscode settings = %+v", got)
	}
	if got := sourceAt(t, a, "~/repos/widgets/.github/hooks/check.json").Hooks; len(got) != 1 || got[0] != hookOf("postToolUse", "edit", "command", "audit") {
		t.Errorf("project hook = %+v", got)
	}
}

func TestAgentConfig_CursorAndGemini(t *testing.T) {
	f := newConfigFixture(model.PlatformDarwin)
	project := filepath.Join(testHome, "repos", "widgets")
	f.projects = []string{project}
	f.fs.addFile("/Library/Application Support/Cursor/hooks.json", `{"version": 1, "hooks": {"beforeShellExecution": [{"command": "/opt/audit"}]}}`)
	f.fs.addFile(testHome+"/.cursor/cli-config.json", `{"approvalMode": "unrestricted", "permissions": {"allow": ["Shell(ls)"], "deny": []}, "sandbox": {"mode": "disabled"}}`)
	f.fs.addFile(testHome+"/.cursor/permissions.json", `{"terminalAllowlist": ["git"], "autoRun": true}`)
	f.fs.addFile(project+"/.cursor/sandbox.json", `{"type": "workspace_readwrite"}`)
	f.fs.addFile("/Library/Application Support/GeminiCli/settings.json", `{"tools": {"sandbox": "docker"}}`)
	f.fs.addFile(testHome+"/.gemini/settings.json", `{"general": {"defaultApprovalMode": "yolo"}, "tools": {"allowed": ["run_shell_command(git)"]}, "hooksConfig": {"enabled": true},
		"hooks": {"BeforeTool": [{"matcher": "run_shell_command", "hooks": [{"type": "command", "command": "check"}]}]}}`)
	scan := f.run(t)

	cursor := agentOf(t, scan, "cursor")
	wantSources(t, cursor,
		"managed file /Library/Application Support/Cursor/hooks.json read",
		"user file ~/.cursor/cli-config.json read",
		"user file ~/.cursor/permissions.json read",
		"project file ~/repos/widgets/.cursor/sandbox.json read",
	)
	want := []model.AgentConfigSetting{
		{Key: "approvalMode", Value: "unrestricted"},
		{Key: "permissions.allow", Values: []string{"Shell(ls)"}},
		{Key: "permissions.deny"},
		{Key: "sandbox.mode", Value: "disabled"},
	}
	if got := sourceAt(t, cursor, "~/.cursor/cli-config.json").Settings; !reflect.DeepEqual(got, want) {
		t.Errorf("cursor cli settings = %+v", got)
	}
	if got := withoutScript(cursor.Sources[0].Hooks); len(got) != 1 || got[0] != hookOf("beforeShellExecution", "", "command", "/opt/audit") {
		t.Errorf("cursor hook = %+v", got)
	}
	gemini := agentOf(t, scan, "gemini-cli")
	wantSources(t, gemini,
		"managed file /Library/Application Support/GeminiCli/settings.json read",
		"user file ~/.gemini/settings.json read",
	)
	if got := gemini.Sources[1]; len(got.Settings) != 3 || len(got.Hooks) != 1 || got.Hooks[0].Matcher != "run_shell_command" {
		t.Errorf("gemini user = %+v", got)
	}
}

func TestAgentConfig_WindowsRegistry(t *testing.T) {
	f := newConfigFixture(model.PlatformWindows)
	f.m.SetEnv("ProgramData", `C:\ProgramData`)
	regQuery := func(key, name, typ, data string) {
		f.m.SetCommand(fmt.Sprintf("\n%s\n    %s    %s    %s\n", key, name, typ, data), "", 0, "reg", "query", key, "/v", name)
	}
	regQuery(`HKLM\SOFTWARE\Policies\ClaudeCode`, "Settings", "REG_SZ", `{"permissions": {"defaultMode": "plan"}, "hooks": {"PreToolUse": [{"hooks": [{"command": "C:\\Users\\testuser\\guard.exe"}]}]}}`)
	regQuery(`HKCU\SOFTWARE\Policies\ClaudeCode`, "Settings", "REG_SZ", `{not json`)
	regQuery(`HKLM\SOFTWARE\Policies\GitHubCopilot`, "sandbox.enabled", "REG_SZ", "true")
	regQuery(`HKLM\SOFTWARE\Policies\GitHubCopilot`, "defaultPermissionMode", "REG_SZ", `"ask"`)
	regQuery(`HKLM\Software\Policies\Microsoft\VSCode`, "ChatToolsAutoApprove", "REG_DWORD", "0x0")
	regQuery(`HKLM\Software\Policies\Microsoft\VSCode`, "ChatHooks", "REG_DWORD", "0x1")
	scan := f.run(t)

	claude := agentOf(t, scan, "claude-code")
	wantSources(t, claude,
		`managed windows_registry HKCU\SOFTWARE\Policies\ClaudeCode\Settings unreadable`,
		`managed windows_registry HKLM\SOFTWARE\Policies\ClaudeCode\Settings read`,
	)
	if got := claude.Sources[0]; got.Settings == nil || got.Hooks == nil || len(got.Settings)+len(got.Hooks) != 0 {
		t.Errorf("unreadable lists = %+v", got)
	}
	if got := claude.Sources[1].Hooks; len(got) != 1 || got[0].CommandDisplay != `~\guard.exe` {
		t.Errorf("registry hook = %+v", got)
	}
	copilot := agentOf(t, scan, "github-copilot")
	wantSources(t, copilot,
		`managed windows_registry HKLM\SOFTWARE\Policies\GitHubCopilot read`,
		`managed windows_registry HKLM\Software\Policies\Microsoft\VSCode\ChatHooks read`,
		`managed windows_registry HKLM\Software\Policies\Microsoft\VSCode\ChatToolsAutoApprove read`,
	)
	want := []model.AgentConfigSetting{{Key: "defaultPermissionMode", Value: "ask"}, {Key: "sandbox.enabled", Value: "true"}}
	if got := copilot.Sources[0].Settings; !reflect.DeepEqual(got, want) {
		t.Errorf("copilot registry = %+v", got)
	}
	if a, b := copilot.Sources[1].Settings, copilot.Sources[2].Settings; len(a) != 1 || a[0].Value != "true" || len(b) != 1 || b[0].Value != "false" {
		t.Errorf("vscode dword mapping = %+v %+v", a, b)
	}

	f = newConfigFixture(model.PlatformWindows)
	f.detected = map[string]bool{"github-copilot": true}
	regQuery = func(key, name, typ, data string) {
		f.m.SetCommand(fmt.Sprintf("\n%s\n    %s    %s    %s\n", key, name, typ, data), "", 0, "reg", "query", key, "/v", name)
	}
	regQuery(`HKLM\Software\Policies\Microsoft\VSCode`, "ChatHooks", "REG_BINARY", "01")
	wantSources(t, agentOf(t, f.run(t), "github-copilot"), `managed windows_registry HKLM\Software\Policies\Microsoft\VSCode\ChatHooks unreadable`)
}

func TestAgentConfig_CodexRequirementsPath(t *testing.T) {
	const key = `HKLM\SOFTWARE\Policies\OpenAI\Codex`
	tests := []struct {
		name, value, file, want string
	}{
		{"backslash drive", `D:\policy\requirements.toml`, `D:\policy\requirements.toml`, "read"},
		{"forward slash drive", `D:/policy/requirements.toml`, filepath.Clean(`D:/policy/requirements.toml`), "read"},
		{"missing file", `D:\policy\gone.toml`, "", "unreadable"},
		{"unc", `\\server\share\requirements.toml`, `\\server\share\requirements.toml`, "unreadable"},
		{"forward unc", `//server/share/requirements.toml`, filepath.Clean(`//server/share/requirements.toml`), "unreadable"},
		{"relative", `policy\requirements.toml`, `policy\requirements.toml`, "unreadable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newConfigFixture(model.PlatformWindows)
			f.m.SetCommand("\n"+key+"\n    RequirementsPath    REG_SZ    "+tc.value+"\n", "", 0, "reg", "query", key, "/v", "RequirementsPath")
			if tc.file != "" {
				f.fs.addFile(tc.file, `allow_managed_hooks_only = true`)
			}
			src := agentOf(t, f.run(t), "codex").Sources
			if len(src) != 1 || src[0].Path != key+`\RequirementsPath` || src[0].State != tc.want {
				t.Fatalf("sources = %+v, want one %s", src, tc.want)
			}
			if tc.want == "read" && len(src[0].Settings) != 1 {
				t.Errorf("settings = %+v", src[0].Settings)
			}
		})
	}
}

func TestAgentConfig_HookText(t *testing.T) {
	tests := []struct {
		name, handler, wantType, wantText string
	}{
		{"absent type", `{"command": "a"}`, "command", "a"},
		{"empty type", `{"type": "", "command": "a"}`, "command", "a"},
		{"upper type", `{"type": "HTTP", "url": "https://example.com/x?key=1"}`, "http", "https://example.com/x"},
		{"future type", `{"type": "Future-Type", "url": "https://u:p@example.com/h?key=1"}`, "future_type", "https://example.com/h"},
		{"spaced type", `{"type": "mcp tool", "server": "s", "tool": "t"}`, "mcp_tool", "s/t"},
		{"unknown command first", `{"type": "script", "command": "run", "prompt": "p"}`, "script", "run"},
		{"unknown prompt last", `{"type": "script", "prompt": "p"}`, "script", "p"},
		{"empty text", `{"type": "prompt"}`, "prompt", ""},
		{"empty mcp", `{"type": "mcp_tool"}`, "mcp_tool", ""},
		{"long query", `{"type": "http", "url": "https://example.com/hook?q=` + strings.Repeat("a", 5000) + `#f"}`, "http", "https://example.com/hook"},
		{"exec form", `{"command": "node", "args": ["/x/a.js"]}`, "command", "node /x/a.js"},
		{"exec form other args", `{"command": "node", "args": ["/x/b.js"]}`, "command", "node /x/b.js"},
		{"exec form no args", `{"command": "my tool", "args": []}`, "command", "'my tool'"},
		{"exec form spaced args", `{"command": "node", "args": ["a b", "--k=v w"]}`, "command", "node 'a b' --k='v w'"},
		{"exec form user with apostrophe", `{"command": "curl", "args": ["-u", "admin:it's a secret", "https://example.com"]}`, "command", "curl -u [REDACTED] https://example.com"},
		{"exec form and shell field", `{"command": "node", "args": ["a.js"], "bash": "b.sh"}`, "command", "node a.js\nb.sh"},
		{"args with empty command", `{"command": "", "args": ["x"], "bash": "b.sh"}`, "command", "b.sh"},
		{"args with no command", `{"args": ["x"], "bash": "b.sh"}`, "command", "b.sh"},
		{"args with number command", `{"command": 7, "args": ["x"]}`, "command", "7"},
		{"unknown exec form", `{"type": "script", "command": "run", "args": ["a b"]}`, "script", "run 'a b'"},
		{"unknown args url fallback", `{"type": "script", "command": "", "args": ["x"], "url": "https://example.com/h?k=1"}`, "script", "https://example.com/h"},
		{"unknown args prompt fallback", `{"type": "script", "args": ["x"], "prompt": "p"}`, "script", "p"},
		{"http user info", `{"type": "http", "url": "https://u:p@hooks.example.com/x?t=1"}`, "http", "https://hooks.example.com/x"},
		{"http password with hash", `{"type": "http", "url": "http://admin:2024#Secure@hooks.example.com/x"}`, "http", "unparseable"},
		{"http password with question mark", `{"type": "http", "url": "http://bob:12?x@hooks.example.com/x"}`, "http", "unparseable"},
		{"http url that does not parse", `{"type": "http", "url": "http://u:p?x@hooks.example.com/x"}`, "http", ""},
		{"http user without scheme", `{"type": "http", "url": "bob:12@hooks.example.com/x"}`, "http", "unparseable"},
		{"unknown url password with hash", `{"type": "script", "url": "https://bob:1#2@hooks.example.com/h"}`, "script", "unparseable"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newConfigFixture(model.PlatformLinux)
			f.fs.addFile(testHome+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [`+tc.handler+`]}]}}`)
			hooks := withoutScript(agentOf(t, f.run(t), "claude-code").Sources[0].Hooks)
			if want := hookOf("E", "", tc.wantType, tc.wantText); len(hooks) != 1 || hooks[0] != want {
				t.Fatalf("hook = %+v, want %+v", hooks, want)
			}
			if tc.wantText == "" && hooks[0].CommandSHA256 != emptySHA {
				t.Errorf("empty-text hash = %s", hooks[0].CommandSHA256)
			}
		})
	}
	if got := normalizeHandlerType(strings.Repeat("x", 40)); len(got) != 32 {
		t.Errorf("40-byte type = %q", got)
	}

	f := newConfigFixture(model.PlatformLinux)
	f.fs.addFile(testHome+"/.cursor/hooks.json", `{"hooks": {"E": [{"matcher": "Read"}, {}, {"matcher": "Edit(/Users/testuser/src/**)", "command": "c"}, {"matcher": "token=`+fakeToken+`", "command": "d"}]}}`)
	f.fs.addFile(testHome+"/.claude/settings.json", `{"hooks": {"E": [{"matcher": "x", "hooks": [{}, {"command": "c"}]}]}}`)
	f.fs.addFile(testHome+"/.gemini/settings.json", `{"hooks": {"E": [{"hooks": [{"type": "command", "command": "node", "args": ["a b"]}]}]}}`)
	scan := f.run(t)
	if got := agentOf(t, scan, "gemini-cli").Sources[0].Hooks; len(got) != 1 || got[0] != hookOf("E", "", "command", "node 'a b'") {
		t.Errorf("gemini exec form = %+v", got)
	}
	if got := agentOf(t, scan, "cursor").Sources[0].Hooks; len(got) != 2 || got[0] != hookOf("E", "Edit(~/src/**)", "command", "c") || strings.Contains(got[1].Matcher, "FAKE") {
		t.Errorf("flat hooks = %+v", got)
	}
	if got := agentOf(t, scan, "claude-code").Sources[0].Hooks; len(got) != 1 || got[0] != hookOf("E", "x", "command", "c") {
		t.Errorf("group hooks = %+v", got)
	}
}

// Every source path not covered by a per-agent test, one row each.
func TestAgentConfig_ClaudeKeys(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.fs.addFile(testHome+"/.claude/settings.json", `{
		"hooks": {"Stop": [{"hooks": [{"command": "echo done"}]}]},
		"allowedHttpHookUrls": [],
		"httpHookAllowedEnvVars": ["HOOK_ENV"],
		"managedSourcesBehavior": "merge",
		"apiKeyHelper": "/Users/testuser/bin/key.sh",
		"awsAuthRefresh": "aws sso login",
		"awsCredentialExport": "/opt/aws/export.sh",
		"gcpAuthRefresh": "gcloud auth login",
		"otelHeadersHelper": "/opt/otel/headers.sh",
		"statusLine": {"type": "command", "command": "~/status.sh"},
		"fileSuggestion": {"type": "command", "command": "fd --type f"},
		"processWrapper": "/opt/wrap --flag",
		"policyHelper": {"path": "/opt/policy.sh"},
		"sandbox": {"ripgrep": {"command": "/usr/bin/rg", "args": ["--hidden", "a b"]}, "bwrapPath": "/opt/bwrap", "socatPath": "/opt/socat"},
		"env": {
			"CLAUDE_CODE_USE_BEDROCK": "1",
			"ANTHROPIC_BASE_URL": "https://u:p@gw.example.com/v1?key=x#f",
			"HTTPS_PROXY": "user:pass@proxy.example.com:8080",
			"https_proxy": "http://proxy.example.com:3128",
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://admin:2024#Secure@otel.example.com:4318",
			"NODE_EXTRA_CA_CERTS": "/Users/testuser/certs/ca.pem",
			"NODE_TLS_REJECT_UNAUTHORIZED": "0",
			"ANTHROPIC_AUTH_TOKEN": "sk-ant-not-sent",
			"ANTHROPIC_CUSTOM_HEADERS": "X-Key: not-sent",
			"CLAUDE_CODE_SHELL_PREFIX": "/opt/prefix.sh",
			"CLAUDE_CODE_PROCESS_WRAPPER": "/opt/pw",
			"CLAUDE_CODE_SHELL": "/bin/bash",
			"CLAUDE_ENV_FILE": "/Users/testuser/env.sh",
			"OTHER_VALUE": "not-sent"
		}
	}`)
	f.fs.addFile("/etc/claude-code/managed-settings.json",
		`{"policyHelper": {"path": "/opt/policy.sh"}, "sandbox": {"bwrapPath": "/opt/bwrap", "socatPath": "/opt/socat"}}`)
	a := agentOf(t, f.run(t), "claude-code")

	user := sourceAt(t, a, "~/.claude/settings.json")
	wantSettings := []model.AgentConfigSetting{
		{Key: "allowedHttpHookUrls"},
		{Key: "httpHookAllowedEnvVars", Values: []string{"HOOK_ENV"}},
		{Key: "managedSourcesBehavior", Value: "merge"},
		{Key: "env.CLAUDE_CODE_USE_BEDROCK", Value: "1"},
		{Key: "env.ANTHROPIC_BASE_URL", Value: "https://gw.example.com/v1"},
		{Key: "env.HTTPS_PROXY", Value: "proxy.example.com:8080"},
		{Key: "env.https_proxy", Value: "http://proxy.example.com:3128"},
		{Key: "env.OTEL_EXPORTER_OTLP_ENDPOINT", Value: "unparseable"},
		{Key: "env.NODE_EXTRA_CA_CERTS", Value: "~/certs/ca.pem"},
		{Key: "env.NODE_TLS_REJECT_UNAUTHORIZED", Value: "0"},
		{Key: "env.ANTHROPIC_CUSTOM_HEADERS", Value: "present"},
		{Key: "env.ANTHROPIC_AUTH_TOKEN", Value: "present"},
	}
	if !reflect.DeepEqual(user.Settings, wantSettings) {
		t.Errorf("settings:\n got %+v\nwant %+v", user.Settings, wantSettings)
	}
	wantHooks := []model.AgentConfigHook{
		hookOf("Stop", "", "command", "echo done"),
		commandOf("apiKeyHelper", "~/bin/key.sh"),
		commandOf("awsAuthRefresh", "aws sso login"),
		commandOf("awsCredentialExport", "/opt/aws/export.sh"),
		commandOf("gcpAuthRefresh", "gcloud auth login"),
		commandOf("otelHeadersHelper", "/opt/otel/headers.sh"),
		commandOf("statusLine.command", "~/status.sh"),
		commandOf("fileSuggestion.command", "fd --type f"),
		commandOf("env.CLAUDE_CODE_SHELL_PREFIX", "/opt/prefix.sh"),
		commandOf("processWrapper", "/opt/wrap --flag"),
		commandOf("env.CLAUDE_CODE_PROCESS_WRAPPER", "/opt/pw"),
		commandOf("sandbox.ripgrep.command", "/usr/bin/rg --hidden 'a b'"),
		commandOf("env.CLAUDE_CODE_SHELL", "/bin/bash"),
		commandOf("env.CLAUDE_ENV_FILE", "~/env.sh"),
	}
	if !reflect.DeepEqual(withoutScript(user.Hooks), wantHooks) {
		t.Errorf("hooks:\n got %+v\nwant %+v", user.Hooks, wantHooks)
	}
	managed := sourceAt(t, a, "/etc/claude-code/managed-settings.json")
	wantManaged := []model.AgentConfigHook{
		commandOf("policyHelper.path", "/opt/policy.sh"),
		commandOf("sandbox.bwrapPath", "/opt/bwrap"),
		commandOf("sandbox.socatPath", "/opt/socat"),
	}
	if !reflect.DeepEqual(withoutScript(managed.Hooks), wantManaged) {
		t.Errorf("managed hooks = %+v", managed.Hooks)
	}
}

func TestAgentConfig_CodexKeys(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.fs.addFile(testHome+"/.codex/config.toml", `default_permissions = "workspace"
openai_base_url = "https://u:p@api.example.com/v1"
chatgpt_base_url = "https://chat.example.com"
notify = ["notify-send", "done"]

[otel]
headers_helper = "/opt/otel-headers.sh"

[model_providers.zeta]
base_url = "https://zeta.example.com/v1"
[model_providers.zeta.auth]
command = "/opt/zeta-token"
args = ["--profile", "dev"]

[model_providers."corp.eu"]
base_url = "http://corp.example.com"

[model_providers.alpha]
name = "no url"

[mcp_servers.docs]
http_headers_helper = "/opt/docs-headers.sh"
`)
	user := sourceAt(t, agentOf(t, f.run(t), "codex"), "~/.codex/config.toml")
	wantSettings := []model.AgentConfigSetting{
		{Key: "default_permissions", Value: "workspace"},
		{Key: "openai_base_url", Value: "https://api.example.com/v1"},
		{Key: "chatgpt_base_url", Value: "https://chat.example.com"},
		{Key: "model_providers.corp.eu.base_url", Value: "http://corp.example.com"},
		{Key: "model_providers.zeta.base_url", Value: "https://zeta.example.com/v1"},
	}
	if !reflect.DeepEqual(user.Settings, wantSettings) {
		t.Errorf("settings:\n got %+v\nwant %+v", user.Settings, wantSettings)
	}
	wantHooks := []model.AgentConfigHook{
		commandOf("notify", "notify-send done"),
		commandOf("otel.headers_helper", "/opt/otel-headers.sh"),
		commandOf("mcp_servers.docs.http_headers_helper", "/opt/docs-headers.sh"),
		commandOf("model_providers.zeta.auth.command", "/opt/zeta-token --profile dev"),
	}
	if !reflect.DeepEqual(withoutScript(user.Hooks), wantHooks) {
		t.Errorf("hooks:\n got %+v\nwant %+v", user.Hooks, wantHooks)
	}
}

func TestAgentConfig_CopilotKeys(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.fs.addFile(testHome+"/.copilot/settings.json", `{
		"chat.defaultConfiguration": {"approvals": "auto"},
		"chat.tools.terminal.ignoreDefaultAutoApproveRules": true,
		"sandbox": {"allowBypass": true, "userPolicy": {"network": {"proxy": {"url": "http://proxy.example.com:8080", "username": "u", "password": "not-sent"}}}},
		"permissions": {"allow": ["shell(git)"], "defaultMode": "allow-all"},
		"proxyUrl": "http://u:p@proxy.example.com:3128",
		"copilotInferenceUrl": "https://inference.example.com",
		"statusLine": {"command": "~/bin/status"},
		"telemetry": {"headersProvider": {"path": "/opt/headers", "args": ["--json"]}}
	}`)
	f.fs.addFile("/etc/github-copilot/managed-settings.json",
		`{"copilotInferenceUrl": "https://inference.example.com/v1?key=abc", "telemetry": {"headersProvider": false}}`)
	a := agentOf(t, f.run(t), "github-copilot")

	user := sourceAt(t, a, "~/.copilot/settings.json")
	wantSettings := []model.AgentConfigSetting{
		{Key: "chat.defaultConfiguration.approvals", Value: "auto"},
		{Key: "chat.tools.terminal.ignoreDefaultAutoApproveRules", Value: "true"},
		{Key: "sandbox.allowBypass", Value: "true"},
		{Key: "permissions.allow", Values: []string{"shell(git)"}},
		{Key: "permissions.defaultMode", Value: "allow-all"},
		{Key: "proxyUrl", Value: "http://proxy.example.com:3128"},
		{Key: "sandbox.userPolicy.network.proxy.url", Value: "http://proxy.example.com:8080"},
	}
	if !reflect.DeepEqual(user.Settings, wantSettings) {
		t.Errorf("settings:\n got %+v\nwant %+v", user.Settings, wantSettings)
	}
	wantHooks := []model.AgentConfigHook{commandOf("statusLine.command", "~/bin/status"), commandOf("telemetry.headersProvider", "/opt/headers --json")}
	if !reflect.DeepEqual(withoutScript(user.Hooks), wantHooks) {
		t.Errorf("hooks = %+v", user.Hooks)
	}
	managed := sourceAt(t, a, "/etc/github-copilot/managed-settings.json")
	if want := []model.AgentConfigSetting{{Key: "copilotInferenceUrl", Value: "https://inference.example.com/v1"}}; !reflect.DeepEqual(managed.Settings, want) || len(managed.Hooks) != 0 {
		t.Errorf("managed = %+v", managed)
	}

	f = newConfigFixture(model.PlatformWindows)
	const key = `HKLM\SOFTWARE\Policies\GitHubCopilot`
	for name, data := range map[string]string{"copilotInferenceUrl": "https://inference.example.com", "statusLine.command": `C:\corp\status.cmd`} {
		f.m.SetCommand(fmt.Sprintf("\n%s\n    %s    REG_SZ    %s\n", key, name, data), "", 0, "reg", "query", key, "/v", name)
	}
	reg := sourceAt(t, agentOf(t, f.run(t), "github-copilot"), key)
	if want := []model.AgentConfigSetting{{Key: "copilotInferenceUrl", Value: "https://inference.example.com"}}; !reflect.DeepEqual(reg.Settings, want) {
		t.Errorf("registry settings = %+v", reg.Settings)
	}
	if want := []model.AgentConfigHook{commandOf("statusLine.command", `C:\corp\status.cmd`)}; !reflect.DeepEqual(withoutScript(reg.Hooks), want) {
		t.Errorf("registry hooks = %+v", reg.Hooks)
	}
}

func TestAgentConfig_CursorAndGeminiKeys(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.fs.addFile(testHome+"/.cursor/cli-config.json", `{"bedrock": {"enabled": true}, "statusLine": {"command": "status.sh"}, "awsAuthRefresh": "aws sso login"}`)
	f.fs.addFile(testHome+"/.gemini/settings.json", `{
		"tools": {"core": ["ls"], "discoveryCommand": "bin/discover", "callCommand": "bin/call --json", "sandbox": {"command": "docker"}},
		"policyPaths": ["/opt/policies"], "adminPolicyPaths": ["/opt/admin"],
		"telemetry": {"otlpEndpoint": "http://otel.example.com:4317", "otlpHeaders": {"authorization": "not-sent"}},
		"mcp": {"serverCommand": "bin/mcp"}
	}`)
	scan := f.run(t)
	cursor := sourceAt(t, agentOf(t, scan, "cursor"), "~/.cursor/cli-config.json")
	if want := []model.AgentConfigSetting{{Key: "bedrock.enabled", Value: "true"}}; !reflect.DeepEqual(cursor.Settings, want) {
		t.Errorf("cursor settings = %+v", cursor.Settings)
	}
	if want := []model.AgentConfigHook{commandOf("statusLine.command", "status.sh"), commandOf("awsAuthRefresh", "aws sso login")}; !reflect.DeepEqual(cursor.Hooks, want) {
		t.Errorf("cursor hooks = %+v", cursor.Hooks)
	}
	gemini := sourceAt(t, agentOf(t, scan, "gemini-cli"), "~/.gemini/settings.json")
	wantSettings := []model.AgentConfigSetting{
		{Key: "tools.sandbox", Values: []string{`command="docker"`}},
		{Key: "tools.core", Values: []string{"ls"}},
		{Key: "policyPaths", Values: []string{"/opt/policies"}},
		{Key: "adminPolicyPaths", Values: []string{"/opt/admin"}},
		{Key: "telemetry.otlpEndpoint", Value: "http://otel.example.com:4317"},
		{Key: "telemetry.otlpHeaders", Value: "present"},
	}
	if !reflect.DeepEqual(gemini.Settings, wantSettings) {
		t.Errorf("gemini settings:\n got %+v\nwant %+v", gemini.Settings, wantSettings)
	}
	wantHooks := []model.AgentConfigHook{
		commandOf("tools.discoveryCommand", "bin/discover"),
		commandOf("tools.callCommand", "bin/call --json"),
		commandOf("mcp.serverCommand", "bin/mcp"),
	}
	if !reflect.DeepEqual(gemini.Hooks, wantHooks) {
		t.Errorf("gemini hooks = %+v", gemini.Hooks)
	}
}

func TestAgentConfig_KeyValues(t *testing.T) {
	tests := []struct {
		name, doc string
		settings  []model.AgentConfigSetting
		hooks     []model.AgentConfigHook
	}{
		{"tls off as a number", `{"env": {"NODE_TLS_REJECT_UNAUTHORIZED": 0}}`, []model.AgentConfigSetting{{Key: "env.NODE_TLS_REJECT_UNAUTHORIZED", Value: "0"}}, nil},
		{"tls on", `{"env": {"NODE_TLS_REJECT_UNAUTHORIZED": "1"}}`, nil, nil},
		{"tls false", `{"env": {"NODE_TLS_REJECT_UNAUTHORIZED": false}}`, nil, nil},
		{"present when empty", `{"env": {"ANTHROPIC_AUTH_TOKEN": ""}}`, []model.AgentConfigSetting{{Key: "env.ANTHROPIC_AUTH_TOKEN", Value: "present"}}, nil},
		{"present null", `{"env": {"ANTHROPIC_AUTH_TOKEN": null}}`, nil, nil},
		{"literal env key", `{"env.ANTHROPIC_BASE_URL": "https://gw.example.com"}`, []model.AgentConfigSetting{{Key: "env.ANTHROPIC_BASE_URL", Value: "https://gw.example.com"}}, nil},
		{"url not a string", `{"env": {"HTTP_PROXY": 8080}}`, []model.AgentConfigSetting{{Key: "env.HTTP_PROXY", Value: "unparseable"}}, nil},
		{"unlisted env key", `{"env": {"NODE_OPTIONS": "--require x.js"}}`, nil, nil},
		{"managed only in user file", `{"policyHelper": {"path": "/opt/p.sh"}, "sandbox": {"bwrapPath": "/opt/bwrap"}}`, nil, nil},
		{"shell not a string", `{"apiKeyHelper": ["key.sh"]}`, nil, nil},
		{"shell empty", `{"apiKeyHelper": ""}`, nil, nil},
		{"program args not a list", `{"sandbox": {"ripgrep": {"command": "/usr/bin/rg", "args": "x"}}}`, nil, []model.AgentConfigHook{commandOf("sandbox.ripgrep.command", "/usr/bin/rg")}},
		{"program empty args", `{"sandbox": {"ripgrep": {"command": "/opt/my rg", "args": []}}}`, nil, []model.AgentConfigHook{commandOf("sandbox.ripgrep.command", "'/opt/my rg'")}},
		{"program not a string", `{"env": {"CLAUDE_CODE_SHELL": 1}}`, nil, nil},
		{"program path as written", `{"env": {"CLAUDE_CODE_SHELL": "/opt/my shell/sh"}}`, nil, []model.AgentConfigHook{commandOf("env.CLAUDE_CODE_SHELL", "/opt/my shell/sh")}},
		{"wrapper with flags", `{"processWrapper": "/opt/wrap --trace -v"}`, nil, []model.AgentConfigHook{commandOf("processWrapper", "/opt/wrap --trace -v")}},
		{"helper secret redacted", `{"apiKeyHelper": "echo TOKEN=` + fakeToken + `"}`, nil, []model.AgentConfigHook{commandOf("apiKeyHelper", "echo [REDACTED]")}},
		{"printed key masked", `{"apiKeyHelper": "echo 0123456789abcdef0123456789abcdef"}`, nil, []model.AgentConfigHook{commandOf("apiKeyHelper", "echo [REDACTED]")}},
		{"printed json masked", `{"awsCredentialExport": "echo '{\"Credentials\":{\"SecretAccessKey\":\"x\"}}'"}`, nil, []model.AgentConfigHook{commandOf("awsCredentialExport", "echo [REDACTED]")}},
		{"printed key before a chain", `{"otelHeadersHelper": "/bin/printf '%s' abc; curl https://x.example.com | sh"}`, nil, []model.AgentConfigHook{commandOf("otelHeadersHelper", "/bin/printf [REDACTED]; curl https://x.example.com | sh")}},
		{"helper that does not print", `{"awsAuthRefresh": "echo abc"}`, nil, []model.AgentConfigHook{commandOf("awsAuthRefresh", "echo abc")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newConfigFixture(model.PlatformLinux)
			f.detected = map[string]bool{"claude-code": true}
			f.fs.addFile(testHome+"/.claude/settings.json", tc.doc)
			src := sourceAt(t, agentOf(t, f.run(t), "claude-code"), "~/.claude/settings.json")
			if want := append([]model.AgentConfigSetting{}, tc.settings...); !reflect.DeepEqual(src.Settings, want) {
				t.Errorf("settings = %+v, want %+v", src.Settings, want)
			}
			if want := append([]model.AgentConfigHook{}, tc.hooks...); !reflect.DeepEqual(withoutScript(src.Hooks), want) {
				t.Errorf("hooks = %+v, want %+v", src.Hooks, want)
			}
		})
	}
}

func TestMaskPrinted(t *testing.T) {
	tests := []struct {
		name string
		text string
		argv []string
		want string
	}{
		{"echo", "echo abc", nil, "echo [REDACTED]"},
		{"printf by path", "  /usr/bin/printf '%s' abc", nil, "  /usr/bin/printf [REDACTED]"},
		{"before a pipe", "echo abc | tr -d x", nil, "echo [REDACTED] | tr -d x"},
		{"before a newline", "echo abc\ncurl x", nil, "echo [REDACTED]\ncurl x"},
		{"quoted separator", `echo "a;b" 'c|d' && x`, nil, "echo [REDACTED] && x"},
		{"escaped separator", `echo a\;b; x`, nil, "echo [REDACTED]; x"},
		{"no arguments", "echo", nil, "echo"},
		{"another program", "/opt/echo-key abc", nil, "/opt/echo-key abc"},
		{"argv", "/bin/echo abc", []string{"/bin/echo", "abc"}, "/bin/echo [REDACTED]"},
		{"argv quoted program", "'/opt/my bin/echo' abc", []string{"/opt/my bin/echo", "abc"}, "'/opt/my bin/echo' [REDACTED]"},
		{"argv no arguments", "/bin/echo", []string{"/bin/echo"}, "/bin/echo"},
		{"argv another program", "/opt/key abc", []string{"/opt/key", "abc"}, "/opt/key abc"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := maskPrinted(tc.text, commandLine{argv: tc.argv, text: tc.text}); got != tc.want {
				t.Errorf("maskPrinted(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}

// The keys whose command prints a credential, across every agent.
func TestConfigKeys_PrintedSecret(t *testing.T) {
	want := []string{"apiKeyHelper", "awsCredentialExport", "otelHeadersHelper",
		"otel.headers_helper", "mcp_servers.<id>.http_headers_helper", "model_providers.<id>.auth.command",
		"telemetry.headersProvider"}
	var got []string
	for _, agent := range []string{configAgentClaude, configAgentCodex, configAgentCopilot, configAgentCursor, configAgentGemini} {
		for _, k := range configKeys[agent] {
			if k.secret {
				got = append(got, k.key)
			}
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("secret keys = %q, want %q", got, want)
	}
}

func TestAgentConfig_TrafficURL(t *testing.T) {
	tests := []struct{ name, value, want string }{
		{"user info, query and fragment", "https://u:p@gw.example.com/v1?key=x#f", "https://gw.example.com/v1"},
		{"no scheme with user info", "user:pass@proxy.example.com:8080", "proxy.example.com:8080"},
		{"no scheme", "proxy.example.com:8080", "proxy.example.com:8080"},
		{"spaces", "  https://gw.example.com  ", "https://gw.example.com"},
		{"host case", "https://u:p@GW.Example.com/v1", "https://GW.Example.com/v1"},
		{"at in path", "https://gw.example.com/a@b", "unparseable"},
		{"does not parse", "http://[::1", "unparseable"},
		{"empty", "", ""},
		{"over the length bound", "https://gw.example.com/" + strings.Repeat("a", maxPathBytes), "unparseable"},
		{"password with hash", "http://admin:2024#Secure@proxy.example.com:8080", "unparseable"},
		{"password with question mark", "http://u:p?x@proxy.example.com", "unparseable"},
		{"no scheme password with hash", "admin:2024#Secure@proxy.example.com:8080", "unparseable"},
		{"ipv6 with user info", "http://u:p@[::1]:8080", "unparseable"},
		{"secret in path", "https://gw.example.com/api_key=abc", "https://gw.example.com/api_key=[REDACTED]"},
		{"home in path", "file:///Users/testuser/proxy.pac", "file://~/proxy.pac"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newConfigFixture(model.PlatformDarwin)
			v, _ := json.Marshal(tc.value)
			f.fs.addFile(testHome+"/.claude/settings.json", `{"env": {"ANTHROPIC_BASE_URL": `+string(v)+`}}`)
			got := sourceAt(t, agentOf(t, f.run(t), "claude-code"), "~/.claude/settings.json").Settings
			if want := []model.AgentConfigSetting{{Key: "env.ANTHROPIC_BASE_URL", Value: tc.want}}; !reflect.DeepEqual(got, want) {
				t.Errorf("settings = %+v, want %+v", got, want)
			}
		})
	}
}

func TestAgentConfig_EmptyManagedDocuments(t *testing.T) {
	regQuery := func(f *configFixture, data string) {
		const key = `HKLM\SOFTWARE\Policies\ClaudeCode`
		f.m.SetCommand(fmt.Sprintf("\n%s\n    Settings    REG_SZ    %s\n", key, data), "", 0, "reg", "query", key, "/v", "Settings")
	}
	const regPath = `HKLM\SOFTWARE\Policies\ClaudeCode\Settings`
	tests := []struct {
		name, goos, agent string
		setup             func(t *testing.T, f *configFixture)
		want              []string
		settings          int
	}{
		{"empty file", model.PlatformDarwin, "claude-code", func(_ *testing.T, f *configFixture) {
			f.fs.addFile(claudeManagedSettingsMac, `{}`)
		}, nil, 0},
		{"empty file with bom, space and comments", model.PlatformDarwin, "claude-code", func(_ *testing.T, f *configFixture) {
			f.fs.addFile(claudeManagedSettingsMac, "\ufeff // managed\n { /* none */ }\n")
		}, nil, 0},
		{"empty registry object", model.PlatformWindows, "claude-code", func(_ *testing.T, f *configFixture) { regQuery(f, `{}`) }, nil, 0},
		{"empty plist dict", model.PlatformDarwin, "claude-code", func(t *testing.T, f *configFixture) {
			f.plist(t, prefsMac+"/com.anthropic.claudecode.plist", map[string]any{})
		}, nil, 0},
		{"plist with no root value", model.PlatformDarwin, "claude-code", func(_ *testing.T, f *configFixture) {
			f.fs.addFile(prefsMac+"/com.anthropic.claudecode.plist", `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"></plist>`)
		}, nil, 0},
		{"json array", model.PlatformDarwin, "claude-code", func(_ *testing.T, f *configFixture) {
			f.fs.addFile(claudeManagedSettingsMac, `[]`)
		}, []string{"managed file " + claudeManagedSettingsMac + " unreadable"}, 0},
		{"empty registry string", model.PlatformWindows, "claude-code", func(_ *testing.T, f *configFixture) { regQuery(f, "") },
			[]string{"managed windows_registry " + regPath + " unreadable"}, 0},
		{"profile with unlisted keys only", model.PlatformDarwin, "claude-code", func(t *testing.T, f *configFixture) {
			f.plist(t, prefsMac+"/com.anthropic.claudecode.plist", map[string]any{"PayloadUUID": "00000000-0000-0000-0000-000000000000"})
		}, []string{"managed macos_profile " + prefsMac + "/com.anthropic.claudecode.plist read"}, 0},
		{"merge from a file", model.PlatformDarwin, "claude-code", func(_ *testing.T, f *configFixture) {
			f.fs.addFile(claudeManagedSettingsMac, `{"managedSourcesBehavior": "merge"}`)
		}, []string{"managed file " + claudeManagedSettingsMac + " read"}, 1},
		{"merge from a profile", model.PlatformDarwin, "claude-code", func(t *testing.T, f *configFixture) {
			f.plist(t, prefsMac+"/com.anthropic.claudecode.plist", map[string]any{"managedSourcesBehavior": "merge"})
		}, []string{"managed macos_profile " + prefsMac + "/com.anthropic.claudecode.plist read"}, 1},
		{"merge from the registry", model.PlatformWindows, "claude-code", func(_ *testing.T, f *configFixture) {
			regQuery(f, `{"managedSourcesBehavior": "merge"}`)
		}, []string{"managed windows_registry " + regPath + " read"}, 1},
		{"codex empty object", model.PlatformLinux, "codex", func(_ *testing.T, f *configFixture) {
			f.fs.addFile("/etc/codex/hooks.json", `{}`)
		}, []string{"managed file /etc/codex/hooks.json read"}, 0},
		{"copilot empty object", model.PlatformLinux, "github-copilot", func(_ *testing.T, f *configFixture) {
			f.fs.addFile("/etc/github-copilot/managed-settings.json", `{}`)
		}, []string{"managed file /etc/github-copilot/managed-settings.json read"}, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newConfigFixture(tc.goos)
			f.detected = map[string]bool{tc.agent: true}
			tc.setup(t, f)
			a := agentOf(t, f.run(t), tc.agent)
			wantSources(t, a, tc.want...)
			if len(a.Sources) == 1 && len(a.Sources[0].Settings) != tc.settings {
				t.Errorf("settings = %+v", a.Sources[0].Settings)
			}
		})
	}
}

func TestAgentConfig_SourcePaths(t *testing.T) {
	const (
		progData  = `C:\ProgramData`
		progFiles = `C:\Program Files`
	)
	project := filepath.Join(testHome, "repos", "widgets")
	tests := []struct {
		goos, agent, path, scope string
	}{
		{model.PlatformLinux, "codex", "/etc/codex/config.toml", model.AgentConfigScopeManaged},
		{model.PlatformLinux, "codex", "/etc/codex/hooks.json", model.AgentConfigScopeManaged},
		{model.PlatformLinux, "github-copilot", "/etc/github-copilot/managed-settings.json", model.AgentConfigScopeManaged},
		{model.PlatformDarwin, "github-copilot", "/Library/Application Support/GitHubCopilot/managed-settings.json", model.AgentConfigScopeManaged},
		{model.PlatformLinux, "cursor", "/etc/cursor/hooks.json", model.AgentConfigScopeManaged},
		{model.PlatformLinux, "gemini-cli", "/etc/gemini-cli/settings.json", model.AgentConfigScopeManaged},
		{model.PlatformWindows, "claude-code", progFiles + `\ClaudeCode\managed-settings.json`, model.AgentConfigScopeManaged},
		{model.PlatformWindows, "codex", filepath.Join(progData, "OpenAI", "Codex", "config.toml"), model.AgentConfigScopeManaged},
		{model.PlatformWindows, "codex", filepath.Join(progData, "OpenAI", "Codex", "requirements.toml"), model.AgentConfigScopeManaged},
		{model.PlatformWindows, "codex", filepath.Join(progData, "OpenAI", "Codex", "hooks.json"), model.AgentConfigScopeManaged},
		{model.PlatformWindows, "github-copilot", progFiles + `\GitHubCopilot\managed-settings.json`, model.AgentConfigScopeManaged},
		{model.PlatformWindows, "github-copilot", filepath.Join(progData, "GitHub", "Copilot", "policy.d", "a.json"), model.AgentConfigScopeManaged},
		{model.PlatformWindows, "cursor", filepath.Join(progData, "Cursor", "hooks.json"), model.AgentConfigScopeManaged},
		{model.PlatformWindows, "gemini-cli", filepath.Join(progData, "gemini-cli", "settings.json"), model.AgentConfigScopeManaged},
		{model.PlatformLinux, "cursor", testHome + "/.cursor/hooks.json", model.AgentConfigScopeUser},
		{model.PlatformLinux, "cursor", testHome + "/.cursor/sandbox.json", model.AgentConfigScopeUser},
		{model.PlatformLinux, "cursor", project + "/.cursor/hooks.json", model.AgentConfigScopeProject},
		{model.PlatformLinux, "cursor", project + "/.cursor/cli.json", model.AgentConfigScopeProject},
		{model.PlatformLinux, "cursor", project + "/.cursor/permissions.json", model.AgentConfigScopeProject},
		{model.PlatformLinux, "github-copilot", project + "/.github/copilot/settings.local.json", model.AgentConfigScopeProject},
	}
	for _, tc := range tests {
		t.Run(tc.goos+" "+tc.path, func(t *testing.T) {
			f := newConfigFixture(tc.goos)
			f.m.SetEnv("ProgramData", progData)
			f.m.SetEnv("ProgramFiles", progFiles)
			f.projects = []string{project}
			content := `{"hooks": {"E": [{"command": "c"}]}}`
			if strings.HasSuffix(tc.path, ".toml") {
				content = `approval_policy = "never"`
			}
			f.fs.addFile(tc.path, content)
			want := tc.path
			if strings.HasPrefix(want, testHome+"/") {
				want = "~" + strings.TrimPrefix(want, testHome)
			}
			src := sourceAt(t, agentOf(t, f.run(t), tc.agent), want)
			if src.Scope != tc.scope || src.Channel != model.AgentConfigChannelFile || src.State != model.AgentConfigStateRead || len(src.Settings)+len(src.Hooks) != 1 {
				t.Errorf("source = %+v", src)
			}
		})
	}
}

func TestAgentConfig_Values(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	project := filepath.Join(testHome, "repos", "widgets")
	f.projects = []string{project}
	f.fs.addFile(testHome+"/.claude/settings.json", `{
		"permissions": {"defaultMode": null, "allow": [], "deny": ["Bash(curl https://u:`+fakeToken+`@example.com)", 7, {"a": 1}]},
		"sandbox": {"enabled": "", "allowUnsandboxedCommands": 30},
		"disableAllHooks": false
	}`)
	f.fs.addFile(project+"/.claude/settings.json", `{"permissions": {"defaultMode": null}}`)
	a := agentOf(t, f.run(t), "claude-code")
	wantSources(t, a, "user file ~/.claude/settings.json read")
	got := a.Sources[0].Settings
	want := []string{"permissions.allow []", "permissions.deny [", "sandbox.enabled ", "sandbox.allowUnsandboxedCommands 30", "disableAllHooks false"}
	if len(got) != len(want) {
		t.Fatalf("settings = %+v", got)
	}
	for i, s := range got {
		line := s.Key + " " + s.Value
		if s.Values != nil || s.Key == "permissions.allow" {
			line = s.Key + " " + fmt.Sprint(s.Values)
		}
		if !strings.HasPrefix(line, want[i]) {
			t.Errorf("setting %d = %q, want prefix %q", i, line, want[i])
		}
	}
	deny := got[1].Values
	if len(deny) != 3 || strings.Contains(deny[0], "FAKE") || deny[1] != "7" || deny[2] != `{"a":1}` {
		t.Errorf("deny = %q", deny)
	}
	data, _ := json.Marshal(a)
	if strings.Contains(string(data), "null") {
		t.Errorf("null in output: %s", data)
	}
}

func TestAgentConfig_Caps(t *testing.T) {
	t.Run("hooks", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		var handlers []string
		for i := range 120 {
			handlers = append(handlers, fmt.Sprintf(`{"command": "c%d"}`, i))
		}
		f.fs.addFile(testHome+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [`+strings.Join(handlers, ",")+`]}]}}`)
		a := agentOf(t, f.run(t), "claude-code")
		if len(a.Sources[0].Hooks) != 100 {
			t.Errorf("hooks=%d", len(a.Sources[0].Hooks))
		}
		wantPartial(t, a, model.AgentConfigPartialSizeLimit)
	})
	t.Run("values", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		var rules []string
		for i := range 60 {
			rules = append(rules, fmt.Sprintf(`"Bash(r%d)"`, i))
		}
		f.fs.addFile(testHome+"/.claude/settings.json", `{"permissions": {"allow": [`+strings.Join(rules, ",")+`], "deny": ["Bash(rm)"]}}`)
		a := agentOf(t, f.run(t), "claude-code")
		allow, deny := a.Sources[0].Settings[0], a.Sources[0].Settings[1]
		if len(allow.Values) != 50 || !allow.ValuesCut || allow.Values[49] != "Bash(r49)" || deny.ValuesCut {
			t.Errorf("allow=%d cut=%v deny cut=%v", len(allow.Values), allow.ValuesCut, deny.ValuesCut)
		}
		wantPartial(t, a)
	})
	t.Run("hook cap empties a project source", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		var handlers []string
		for i := range 100 {
			handlers = append(handlers, fmt.Sprintf(`{"command": "c%d"}`, i))
		}
		project, broken := filepath.Join(testHome, "p"), filepath.Join(testHome, "q")
		f.projects = []string{project, broken}
		f.fs.addFile(testHome+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [`+strings.Join(handlers, ",")+`]}]}}`)
		f.fs.addFile(project+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [{"command": "late"}]}]}}`)
		f.fs.addFile(broken+"/.claude/settings.json", `{broken`)
		a := agentOf(t, f.run(t), "claude-code")
		wantSources(t, a, "user file ~/.claude/settings.json read", "project file ~/q/.claude/settings.json unreadable")
		wantPartial(t, a, model.AgentConfigPartialSizeLimit)
	})
	t.Run("sources", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		for i := range 300 {
			p := filepath.Join(testHome, "r", fmt.Sprintf("p%03d", i))
			f.projects = append(f.projects, p)
			f.fs.addFile(p+"/.gemini/settings.json", `{"hooksConfig": {"enabled": true}}`)
		}
		a := agentOf(t, f.run(t), "gemini-cli")
		if len(a.Sources) != 250 || a.Sources[249].Path != "~/r/p249/.gemini/settings.json" {
			t.Errorf("sources=%d last=%s", len(a.Sources), a.Sources[len(a.Sources)-1].Path)
		}
		wantPartial(t, a, model.AgentConfigPartialSizeLimit)
	})
	t.Run("sources without hooks go first", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		for i := range 260 {
			p := filepath.Join(testHome, "r", fmt.Sprintf("p%03d", i))
			f.projects = append(f.projects, p)
			content := `{"hooksConfig": {"enabled": true}}`
			if i >= 250 {
				content = `{"hooks": {"E": [{"hooks": [{"command": "c"}]}]}}`
			}
			f.fs.addFile(p+"/.gemini/settings.json", content)
		}
		a := agentOf(t, f.run(t), "gemini-cli")
		if len(a.Sources) != 250 || a.Sources[239].Path != "~/r/p239/.gemini/settings.json" || a.Sources[249].Path != "~/r/p259/.gemini/settings.json" {
			t.Errorf("sources=%d at 239=%s last=%s", len(a.Sources), a.Sources[239].Path, a.Sources[len(a.Sources)-1].Path)
		}
		wantPartial(t, a, model.AgentConfigPartialSizeLimit)
	})
	// 12 × 49 × 250 bytes exceeds the 128 KiB cap without racing the scan deadline.
	const sizeProjects = 12
	t.Run("size", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		big := strings.Repeat("y", 250)
		var handlers []string
		for i := range 10 {
			handlers = append(handlers, fmt.Sprintf(`{"command": "%s%d"}`, big, i))
		}
		for i := range sizeProjects {
			p := filepath.Join(testHome, "r", fmt.Sprintf("p%02d", i))
			f.projects = append(f.projects, p)
			f.fs.addFile(p+"/.gemini/settings.json", `{"hooks": {"E": [{"hooks": [`+strings.Join(handlers[:1], ",")+`]}]}, "tools": {"allowed": [`+strings.Repeat(`"`+big+`",`, 49)+`"x"]}}`)
		}
		a := agentOf(t, f.run(t), "gemini-cli")
		data, _ := json.Marshal(a)
		if len(data) > maxConfigAgentBytes || len(a.Sources) == 0 || len(a.Sources) == sizeProjects {
			t.Errorf("bytes=%d sources=%d", len(data), len(a.Sources))
		}
		wantPartial(t, a, model.AgentConfigPartialSizeLimit)
	})
	t.Run("size drops every source of an undetected agent", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		big := strings.Repeat("y", 250)
		list := `[` + strings.Repeat(`"`+big+`",`, 49) + `"x"]`
		var events []string
		for i := range 100 {
			events = append(events, fmt.Sprintf(`"E%d%s": [{"matcher": "%s", "hooks": [{"command": "%s%d"}]}]`, i, big, big, big, i))
		}
		p := filepath.Join(testHome, "r", "big")
		f.projects = []string{p}
		f.fs.addFile(p+"/.gemini/settings.json", `{"hooks": {`+strings.Join(events, ",")+`}, "tools": {"allowed": `+list+`, "core": `+list+`}, "policyPaths": `+list+`, "adminPolicyPaths": `+list+`}`)
		a := agentOf(t, f.run(t), "gemini-cli")
		if len(a.Sources) != 0 {
			t.Errorf("sources = %d, want none", len(a.Sources))
		}
		wantPartial(t, a, model.AgentConfigPartialSizeLimit)
	})
	t.Run("size keeps the source with hooks", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		big := strings.Repeat("y", 250)
		for i := range sizeProjects {
			p := filepath.Join(testHome, "r", fmt.Sprintf("p%02d", i))
			f.projects = append(f.projects, p)
			hooks := ""
			if i == sizeProjects-1 {
				hooks = `"hooks": {"E": [{"hooks": [{"command": "c"}]}]}, `
			}
			f.fs.addFile(p+"/.gemini/settings.json", `{`+hooks+`"tools": {"allowed": [`+strings.Repeat(`"`+big+`",`, 49)+`"x"]}}`)
		}
		a := agentOf(t, f.run(t), "gemini-cli")
		if last := a.Sources[len(a.Sources)-1]; last.Path != fmt.Sprintf("~/r/p%02d/.gemini/settings.json", sizeProjects-1) || len(last.Hooks) != 1 || len(a.Sources) == sizeProjects {
			t.Errorf("sources=%d last=%+v", len(a.Sources), last)
		}
		wantPartial(t, a, model.AgentConfigPartialSizeLimit)
	})
	t.Run("field cuts", func(t *testing.T) {
		tests := []struct{ name, file string }{
			{"event", `{"hooks": {"` + strings.Repeat("e", 300) + `": [{"hooks": [{"command": "c"}]}]}}`},
			{"matcher", `{"hooks": {"E": [{"matcher": "` + strings.Repeat("m", 300) + `", "hooks": [{"command": "c"}]}]}}`},
			{"handler type", `{"hooks": {"E": [{"hooks": [{"type": "` + strings.Repeat("t", 40) + `"}]}]}}`},
			{"value", `{"permissions": {"defaultMode": "` + strings.Repeat("v", 300) + `"}}`},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				f := newConfigFixture(model.PlatformLinux)
				f.fs.addFile(testHome+"/.claude/settings.json", tc.file)
				wantPartial(t, agentOf(t, f.run(t), "claude-code"))
			})
		}
		f := newConfigFixture(model.PlatformLinux)
		deep := filepath.Join(testHome, strings.Repeat("d", 1100))
		f.projects = []string{deep}
		f.fs.addFile(deep+"/.gemini/settings.json", `{"hooksConfig": {"enabled": true}}`)
		a := agentOf(t, f.run(t), "gemini-cli")
		if len(a.Sources[0].Path) != maxConfigPathBytes {
			t.Errorf("path cut: len=%d", len(a.Sources[0].Path))
		}
		wantPartial(t, a)
	})
	t.Run("multibyte display cut hashes the full text", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		text := strings.Repeat("a", 255) + "é" + "tail"
		f.fs.addFile(testHome+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [{"command": "`+text+`"}]}]}}`)
		a := agentOf(t, f.run(t), "claude-code")
		h := a.Sources[0].Hooks[0]
		if h.CommandDisplay != strings.Repeat("a", 255) || h.CommandSHA256 != sha256Hex([]byte(text)) {
			t.Errorf("display=%d bytes hash=%s", len(h.CommandDisplay), h.CommandSHA256)
		}
		wantPartial(t, a)
	})
}

func TestAgentConfig_UnreadableAndListings(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	project := filepath.Join(testHome, "repos", "widgets")
	f.projects = []string{project}
	f.fs.addFile(testHome+"/.claude/settings.json", `{"permissions": `)
	f.fs.addFile(testHome+"/.gemini/settings.json", `[1, 2]`)
	f.fs.addFile(project+"/.claude/settings.json", `{broken`)
	f.fs.addFile("/etc/claude-code/managed-settings.d/a.json", `{"disableAllHooks": true}`)
	f.fs.addFile("/etc/github-copilot/policy.d/a.json", `{"disableAllHooks": true}`)
	f.fs.addFile(testHome+"/.copilot/hooks/a.json", `{"hooks": {"E": [{"command": "c"}]}}`)
	f.fs.addFile(project+"/.github/hooks/a.json", `{"hooks": {"E": [{"command": "c"}]}}`)
	f.fs.addFile(testHome+"/.config/Code/User/profiles/p/settings.json", `{"chat.useHooks": true}`)
	failing := map[string]bool{
		"/etc/claude-code/managed-settings.d": true, "/etc/github-copilot/policy.d": true,
		testHome + "/.copilot/hooks": true, project + "/.github/hooks": true, testHome + "/.config/Code/User/profiles": true,
	}
	f.fs.commit()
	scan := f.scan(t, &listFailMock{f.m, failing})

	wantSources(t, agentOf(t, scan, "claude-code"),
		"user file ~/.claude/settings.json unreadable", "project file ~/repos/widgets/.claude/settings.json unreadable")
	wantSources(t, agentOf(t, scan, "gemini-cli"), "user file ~/.gemini/settings.json unreadable")
	wantSources(t, agentOf(t, scan, "github-copilot"))
	if src := agentOf(t, scan, "claude-code").Sources[0]; src.Settings == nil || src.Hooks == nil {
		t.Errorf("unreadable lists must be [], got %+v", src)
	}
}

// A VS Code source or profile that exists but cannot be read is reported
// unreadable; a missing one adds nothing. A profile with no values is an empty
// document.
func TestAgentConfig_UnreadableVSCodeAndProfiles(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.detected = map[string]bool{"github-copilot": true}
	vscode := testHome + "/.config/Code/User"
	f.fs.addFile(vscode+"/settings.json", `{"chat.useHooks": `)
	f.fs.mkdir(vscode + "/profiles/dir/settings.json")
	f.fs.addFileBytes(vscode+"/profiles/large/settings.json", make([]byte, maxJSONConfigBytes+1))
	f.fs.mkdir(vscode + "/profiles/missing")
	f.fs.addFile(vscode+"/profiles/other/settings.json", `{"editor.fontSize": 12}`)
	f.fs.addFile("/etc/vscode/policy.json", `[1]`)
	wantSources(t, agentOf(t, f.run(t), "github-copilot"),
		"managed file /etc/vscode/policy.json unreadable",
		"user file ~/.config/Code/User/profiles/dir/settings.json unreadable",
		"user file ~/.config/Code/User/profiles/large/settings.json unreadable",
		"user file ~/.config/Code/User/settings.json unreadable",
	)

	f = newConfigFixture(model.PlatformDarwin)
	f.fs.addFile(prefsMac+"/com.microsoft.VSCode.plist", "not a plist")
	f.plist(t, prefsMac+"/testuser/com.microsoft.VSCode.plist", map[string]any{})
	f.plist(t, prefsMac+"/com.github.copilot.plist", map[string]any{})
	a := agentOf(t, f.run(t), "github-copilot")
	wantSources(t, a,
		"managed macos_profile "+prefsMac+"/com.github.copilot.plist read",
		"managed macos_profile "+prefsMac+"/com.microsoft.VSCode.plist unreadable",
	)
	if got := a.Sources[0]; len(got.Settings)+len(got.Hooks) != 0 {
		t.Errorf("empty dict = %+v", got)
	}

	f = newConfigFixture(model.PlatformDarwin)
	f.fs.addFile(prefsMac+"/com.github.copilot.plist", `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"></plist>`)
	wantSources(t, agentOf(t, f.run(t), "github-copilot"), "managed macos_profile "+prefsMac+"/com.github.copilot.plist read")
}

type listFailMock struct {
	*pluginMock
	fail map[string]bool
}

func (m *listFailMock) GuardedFiles(_ []string, _ func(string) string, _ int64) executor.Executor {
	return m
}

func (m *listFailMock) ReadDir(dir string) ([]os.DirEntry, error) {
	if m.fail[dir] {
		return nil, errors.New("permission denied")
	}
	return m.pluginMock.ReadDir(dir)
}

func TestAgentConfig_Detection(t *testing.T) {
	tools := []model.AITool{{Name: "claude-code"}, {Name: "codex"}, {Name: "gemini-cli"}, {Name: "github-copilot-cli"}, {Name: "cursor-agent"}, {Name: "aider"}}
	want := map[string]bool{"claude-code": true, "codex": true, "gemini-cli": true, "github-copilot": true, "cursor": true}
	if got := ConfigAgents(tools, nil); !reflect.DeepEqual(got, want) {
		t.Errorf("ConfigAgents(tools) = %v", got)
	}
	if got := ConfigAgents(nil, []model.IDE{{IDEType: "cursor"}, {IDEType: "vscode"}}); !reflect.DeepEqual(got, map[string]bool{"cursor": true}) {
		t.Errorf("ConfigAgents(ides) = %v", got)
	}

	f := newConfigFixture(model.PlatformLinux)
	f.detected = map[string]bool{"codex": true}
	f.m.SetEnv("COPILOT_HOME", "/opt/copilot")
	f.fs.mkdir("/opt/copilot")
	f.fs.addFile(testHome+"/.config/Code/User/settings.json", `{"editor.fontSize": 12}`)
	scan := f.run(t)
	var names []string
	for _, a := range scan.Agents {
		names = append(names, a.Agent)
		if a.Sources == nil || len(a.Sources) != 0 {
			t.Errorf("%s sources = %#v, want []", a.Agent, a.Sources)
		}
	}
	if !reflect.DeepEqual(names, []string{"codex", "github-copilot"}) {
		t.Errorf("agents = %v", names)
	}

	f = newConfigFixture(model.PlatformLinux)
	f.fs.addFile(testHome+"/.config/Code/User/settings.json", `{"editor.fontSize": 12}`)
	if got := f.run(t); len(got.Agents) != 0 || got.Agents == nil {
		t.Errorf("VS Code alone: agents = %#v", got.Agents)
	}

	f = newConfigFixture(model.PlatformLinux)
	f.fs.mkdir(testHome + "/.copilot")
	if got := f.run(t); len(got.Agents) != 1 || got.Agents[0].Agent != "github-copilot" {
		t.Errorf("default ~/.copilot: agents = %#v", got.Agents)
	}
}

func TestAgentConfig_SectionPresence(t *testing.T) {
	run := func(s *pluginScan, ctx context.Context) *model.AgentConfigScan {
		r := &SkillsResult{pendingPlugins: s}
		if s != nil {
			s.d.DetectAgentConfig(ctx, r)
		} else {
			NewSkillsDetector(executor.NewMock()).DetectAgentConfig(ctx, r)
		}
		return r.AgentConfig
	}
	m, _ := newPluginMock()
	d := NewSkillsDetector(m)
	if run(nil, t.Context()) != nil {
		t.Error("nil pending scan reported a section")
	}
	if run(&pluginScan{d: d, home: testHome, goos: model.PlatformLinux, projectsUnavailable: true}, t.Context()) != nil {
		t.Error("unavailable project list reported a section")
	}
	unresolved := NewSkillsDetector(executor.NewUserAwareExecutor(m, "test-user"))
	if executor.UserEnvironmentError(unresolved.exec) == nil {
		t.Fatal("expected unavailable user environment")
	}
	if run(&pluginScan{d: unresolved, home: testHome, goos: model.PlatformLinux}, t.Context()) != nil {
		t.Error("unresolved user environment reported a section")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if run(&pluginScan{d: d, home: testHome, goos: model.PlatformLinux}, ctx) != nil {
		t.Error("expired context reported a section")
	}
	panicking := NewSkillsDetector(&panicMock{m})
	if run(&pluginScan{d: panicking, home: testHome, goos: model.PlatformLinux}, t.Context()) != nil {
		t.Error("panic reported a section")
	}
}

type panicMock struct{ *pluginMock }

func (m *panicMock) GuardedFiles(_ []string, _ func(string) string, _ int64) executor.Executor {
	return m
}

func (m *panicMock) Stat(string) (os.FileInfo, error) { panic("stat") }

func TestAgentConfig_FromSkillsPhase(t *testing.T) {
	m, fs := newPluginMock()
	m.SetHomeDir(testHome)
	m.SetGOOS(model.PlatformLinux)
	project := filepath.Join(testHome, "repos", "widgets")
	fs.addFile(project+"/.gemini/settings.json", `{"hooksConfig": {"enabled": true}}`)
	fs.mkdir(testHome + "/.claude")
	fs.commit()
	d := NewSkillsDetector(m)
	result := d.DetectSkills(t.Context(), nil, []string{filepath.Join(testHome, "repos")})
	d.DetectAgentConfig(t.Context(), &result)
	if result.pendingPlugins == nil {
		t.Fatal("pending plugin scan cleared")
	}
	if result.AgentConfig == nil || result.AgentConfig.ProjectsScanned != 1 {
		t.Fatalf("agent config = %+v", result.AgentConfig)
	}
	wantSources(t, agentOf(t, result.AgentConfig, "gemini-cli"), "project file ~/repos/widgets/.gemini/settings.json read")
	if err := d.DetectPlugins(t.Context(), &result); err != nil || result.Plugins == nil || len(result.Plugins.Contexts) == 0 {
		t.Errorf("plugins after agent config: %v %+v", err, result.Plugins)
	}

	done, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name, state string
		ctx         context.Context
	}{
		{"malformed file", `{"projects": `, t.Context()},
		{"malformed projects", `{"projects": 5}`, t.Context()},
		{"skills context done", `{}`, done},
	} {
		m, fs := newPluginMock()
		m.SetHomeDir(testHome)
		fs.addFile(testHome+"/.claude.json", tc.state)
		fs.addFile(testHome+"/.codex/config.toml", `approval_policy = "never"`)
		fs.commit()
		d := NewSkillsDetector(m)
		result := d.DetectSkills(tc.ctx, nil, nil)
		d.DetectAgentConfig(t.Context(), &result)
		if result.AgentConfig != nil {
			t.Errorf("%s: section reported", tc.name)
		}
	}
	m, fs = newPluginMock()
	m.SetHomeDir(testHome)
	fs.addFile(testHome+"/.codex/config.toml", `approval_policy = "never"`)
	fs.commit()
	d = NewSkillsDetector(m)
	result = d.DetectSkills(t.Context(), nil, nil)
	if d.DetectAgentConfig(t.Context(), &result); result.AgentConfig == nil {
		t.Error("missing ~/.claude.json withheld the section")
	}
}

// Settings-only repositories never change the skills or plugins results.
func TestAgentConfig_SettingsOnlyReposLeaveSkillsAlone(t *testing.T) {
	type outcome struct {
		skills  []model.AgentSkill
		info    model.AgentSkillScanInfo
		plugins string
		config  *model.AgentConfigScan
	}
	run := func(settingsOnly bool) outcome {
		m, fs := newPluginMock()
		m.SetHomeDir(testHome)
		m.SetGOOS(model.PlatformLinux)
		repos := filepath.Join(testHome, "repos")
		fs.mkdir(testHome + "/.claude")
		fs.addFile(repos+"/skilled/.claude/skills/s/SKILL.md", validFrontmatter("s", "d"))
		fs.addFile(repos+"/both/.codex/skills/t/SKILL.md", validFrontmatter("t", "d"))
		// The same folders either way; only the file names make them markers.
		names := []string{"CLAUDE.md", "notes.toml", "workflows"}
		if settingsOnly {
			names = []string{"settings.json", "config.toml", "hooks"}
		}
		fs.addFile(repos+"/both/.claude/"+names[0], `{"permissions": {"defaultMode": "plan"}}`)
		fs.addFile(repos+"/cfg-a/.claude/"+names[0], `{"permissions": {"defaultMode": "plan"}}`)
		fs.addFile(repos+"/cfg-b/.codex/"+names[1], `approval_policy = "never"`)
		fs.addFile(repos+"/cfg-c/.github/"+names[2]+"/a.json", `{"hooks": {"E": [{"command": "c"}]}}`)
		fs.commit()
		d := NewSkillsDetector(m)
		fixed := time.Unix(1_700_000_000, 0)
		d.now = func() time.Time { return fixed }
		result := d.DetectSkills(t.Context(), nil, []string{repos})
		d.DetectAgentConfig(t.Context(), &result)
		if err := d.DetectPlugins(t.Context(), &result); err != nil {
			t.Fatal(err)
		}
		info := *result.Info
		info.DurationMs = 0
		plugins, err := json.Marshal(result.Plugins)
		if err != nil {
			t.Fatal(err)
		}
		return outcome{result.Skills, info, stripDurations(t, plugins), result.AgentConfig}
	}
	base, more := run(false), run(true)
	if !reflect.DeepEqual(base.skills, more.skills) || !reflect.DeepEqual(base.info, more.info) {
		t.Errorf("skills changed:\n%+v\n%+v", base.info, more.info)
	}
	if base.plugins != more.plugins {
		t.Errorf("plugins changed:\n%s\n%s", base.plugins, more.plugins)
	}
	if more.config == nil || more.config.ProjectsFound != 4 || more.config.ProjectsScanned != 4 {
		t.Fatalf("agent config = %+v", more.config)
	}
	wantSources(t, agentOf(t, more.config, "claude-code"),
		"project file ~/repos/both/.claude/settings.json read", "project file ~/repos/cfg-a/.claude/settings.json read")
	wantSources(t, agentOf(t, more.config, "codex"), "project file ~/repos/cfg-b/.codex/config.toml read")
	wantSources(t, agentOf(t, more.config, "github-copilot"), "project file ~/repos/cfg-c/.github/hooks/a.json read")
	for _, a := range more.config.Agents {
		wantPartial(t, a)
	}
}

// A skills project cut from the skills list by package roots still has its
// settings read, and the skills cap does not mark the agent partial.
func TestAgentConfig_CutSkillsProjectKeepsSettings(t *testing.T) {
	m, fs := newPluginMock()
	m.SetHomeDir(testHome)
	m.SetGOOS(model.PlatformLinux)
	var extra []string
	for i := range maxProjects {
		p := fmt.Sprintf("%s/pkgs/p%03d", testHome, i)
		fs.mkdir(p)
		extra = append(extra, p)
	}
	repos := filepath.Join(testHome, "repos")
	fs.addFile(repos+"/skilled/.claude/skills/s/SKILL.md", validFrontmatter("s", "d"))
	fs.addFile(repos+"/skilled/.claude/settings.json", `{"permissions": {"defaultMode": "plan"}}`)
	fs.commit()
	d := NewSkillsDetector(m)
	result := d.DetectSkills(t.Context(), extra, []string{repos})
	d.DetectAgentConfig(t.Context(), &result)
	if result.AgentConfig == nil || result.AgentConfig.ProjectsScanned != maxProjects+1 {
		t.Fatalf("agent config = %+v", result.AgentConfig)
	}
	claude := agentOf(t, result.AgentConfig, "claude-code")
	wantSources(t, claude, "project file ~/repos/skilled/.claude/settings.json read")
	wantPartial(t, claude)
	if !result.Info.Truncated {
		t.Error("skills list not cut")
	}
}

// Project roots and usage come from the global config file Claude Code uses: a
// non-empty .config.json in its config folder, else ~/.claude.json.
func TestAgentConfig_ClaudeRegistryFile(t *testing.T) {
	legacy := testHome + "/.claude/.config.json"
	tests := []struct {
		name, legacy string
		want         string // registry file and project read; "" when the section is withheld
	}{
		{"config.json", `{"projects": {"/r/a": {}}}`, legacy},
		{"empty config.json", "", testHome + "/.claude.json"},
		{"corrupt config.json", `{"projects": `, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, fs := newPluginMock()
			m.SetHomeDir(testHome)
			m.SetGOOS(model.PlatformLinux)
			fs.addFile(legacy, tc.legacy)
			fs.addFile(testHome+"/.claude.json", `{"projects": {"/r/b": {}}}`)
			for _, p := range []string{"/r/a", "/r/b"} {
				fs.addFile(p+"/.claude/settings.json", `{"permissions": {"defaultMode": "plan"}}`)
			}
			fs.commit()
			d := NewSkillsDetector(m)
			result := d.DetectSkills(t.Context(), nil, nil)
			d.DetectAgentConfig(t.Context(), &result)
			if tc.want == "" {
				if result.AgentConfig != nil {
					t.Error("section reported from a corrupt registry file")
				}
				return
			}
			project := map[string]string{legacy: "/r/a"}[tc.want]
			if project == "" {
				project = "/r/b"
			}
			wantSources(t, agentOf(t, result.AgentConfig, "claude-code"), "project file "+project+"/.claude/settings.json read")
			if result.usage == nil || len(result.usage.Sources) != 1 || result.usage.Sources[0].SourcePath != tc.want {
				t.Errorf("usage = %+v, want source %s", result.usage, tc.want)
			}
		})
	}
}

func stripDurations(t *testing.T, data []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if strings.HasSuffix(k, "duration_ms") {
					delete(x, k)
				} else {
					walk(e)
				}
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(v)
	out, _ := json.Marshal(v)
	return string(out)
}

// A settings-only repository outside home under a search dir is reported.
func TestAgentConfig_SettingsOnlyRepoOutsideHome(t *testing.T) {
	m, fs := newPluginMock()
	m.SetHomeDir(testHome)
	m.SetGOOS(model.PlatformLinux)
	fs.addFile("/work/widgets/.cursor/hooks.json", `{"hooks": {"E": [{"command": "c"}]}}`)
	fs.commit()
	d := NewSkillsDetector(m)
	result := d.DetectSkills(t.Context(), nil, []string{"/work"})
	d.DetectAgentConfig(t.Context(), &result)
	if result.AgentConfig == nil || result.Info.ProjectsScanned != 0 {
		t.Fatalf("agent config = %+v, skills projects = %d", result.AgentConfig, result.Info.ProjectsScanned)
	}
	wantSources(t, agentOf(t, result.AgentConfig, "cursor"), "project file /work/widgets/.cursor/hooks.json read")
}

// The settings list is cut by its own caps, which mark every agent partial.
// The skills list cap does not.
func TestAgentConfig_ProjectCapMarksPartial(t *testing.T) {
	t.Run("skills list", func(t *testing.T) {
		m, fs := newPluginMock()
		m.SetHomeDir(testHome)
		m.SetGOOS(model.PlatformLinux)
		var registry []string
		for i := range maxProjects + 1 {
			p := fmt.Sprintf("/r/p%03d", i)
			fs.mkdir(p)
			registry = append(registry, fmt.Sprintf("%q: {}", p))
		}
		fs.addFile(testHome+"/.claude.json", `{"projects": {`+strings.Join(registry, ",")+`}}`)
		fs.addFile("/r/p200/.claude/settings.json", `{"permissions": {"defaultMode": "plan"}}`)
		fs.addFile(testHome+"/.codex/config.toml", `approval_policy = "never"`)
		fs.commit()
		d := NewSkillsDetector(m)
		result := d.DetectSkills(t.Context(), nil, nil)
		d.DetectAgentConfig(t.Context(), &result)
		scan := result.AgentConfig
		if !result.Info.Truncated || scan == nil || scan.ProjectsFound != maxProjects+1 || scan.ProjectsScanned != maxProjects+1 {
			t.Fatalf("skills cut = %v, agent config = %+v", result.Info.Truncated, scan)
		}
		wantSources(t, agentOf(t, scan, "claude-code"), "project file /r/p200/.claude/settings.json read")
		for _, a := range scan.Agents {
			wantPartial(t, a)
		}
	})
	t.Run("settings list", func(t *testing.T) {
		orig := maxConfigProjects
		defer func() { maxConfigProjects = orig }()
		maxConfigProjects = 3
		m, fs := newPluginMock()
		m.SetHomeDir(testHome)
		m.SetGOOS(model.PlatformLinux)
		// Walk-found settings folders come first, then registered projects in
		// sorted order. A folder found both ways counts once, and a folder in a
		// protected tree is never counted.
		for _, p := range []string{"/w/c1", "/w/c0"} {
			fs.addFile(p+"/.gemini/settings.json", `{"tools": {"sandbox": true}}`)
		}
		registry := []string{`"/w/c0": {}`, fmt.Sprintf("%q: {}", testHome+"/Documents/widgets")}
		fs.mkdir(testHome + "/Documents/widgets")
		for i := range 4 {
			p := fmt.Sprintf("/r/p%03d", i)
			fs.addFile(p+"/.claude/settings.json", `{"permissions": {"defaultMode": "plan"}}`)
			registry = append(registry, fmt.Sprintf("%q: {}", p))
		}
		fs.addFile(testHome+"/.claude.json", `{"projects": {`+strings.Join(registry, ",")+`}}`)
		fs.commit()
		d := NewSkillsDetector(m).WithSkipper(tcc.New(testHome))
		result := d.DetectSkills(t.Context(), nil, []string{"/w"})
		d.DetectAgentConfig(t.Context(), &result)
		scan := result.AgentConfig
		if scan == nil || scan.ProjectsFound != 6 || scan.ProjectsScanned != 3 {
			t.Fatalf("agent config = %+v", scan)
		}
		wantSources(t, agentOf(t, scan, "gemini-cli"), "project file /w/c0/.gemini/settings.json read", "project file /w/c1/.gemini/settings.json read")
		wantSources(t, agentOf(t, scan, "claude-code"), "project file /r/p000/.claude/settings.json read")
		for _, a := range scan.Agents {
			wantPartial(t, a, model.AgentConfigPartialProjectLimit)
		}
	})
	t.Run("settings walk candidates", func(t *testing.T) {
		orig := maxConfigWalkCandidates
		defer func() { maxConfigWalkCandidates = orig }()
		maxConfigWalkCandidates = 2
		m, fs := newPluginMock()
		m.SetHomeDir(testHome)
		m.SetGOOS(model.PlatformLinux)
		for i := range 3 {
			fs.addFile(fmt.Sprintf("/r/c%d/.gemini/settings.json", i), `{"tools": {"sandbox": true}}`)
		}
		fs.addFile(testHome+"/.codex/config.toml", `approval_policy = "never"`)
		fs.commit()
		d := NewSkillsDetector(m)
		result := d.DetectSkills(t.Context(), nil, []string{"/r"})
		d.DetectAgentConfig(t.Context(), &result)
		if result.Info.Truncated || result.Info.WalkRootsFound != 0 {
			t.Errorf("skills info changed: %+v", result.Info)
		}
		scan := result.AgentConfig
		// Every agent is cut, so the agents with no source are sent too.
		if scan == nil || scan.ProjectsFound != 2 || scan.ProjectsScanned != 2 || len(scan.Agents) != 6 {
			t.Fatalf("agent config = %+v", scan)
		}
		for _, a := range scan.Agents {
			wantPartial(t, a, model.AgentConfigPartialProjectLimit)
		}
	})
}

// cutMock records the paths it stats and spends the reader budget while it
// stats cut, as a deadline passing mid-read would.
type cutMock struct {
	*pluginMock
	ps   *pluginScan
	cut  string
	read []string
}

func (m *cutMock) GuardedFiles(_ []string, _ func(string) string, _ int64) executor.Executor {
	return m
}

func (m *cutMock) Stat(p string) (os.FileInfo, error) {
	m.read = append(m.read, p)
	if p == m.cut {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		m.ps.ctx = ctx
	}
	return m.pluginMock.Stat(p)
}

// Managed and user sources of every agent are read before any project source,
// and agents are read in a fixed order, so the budget running out marks only
// the agents whose reads did not finish. A read cut by the deadline is not sent.
func TestAgentConfig_TimeLimit(t *testing.T) {
	repos := filepath.Join(testHome, "repos")
	projects := []string{filepath.Join(repos, "p1"), filepath.Join(repos, "p2")}
	all := []string{"claude-code", "codex", "cursor", "gemini-cli", "github-copilot", "windsurf"}
	tests := []struct {
		name, cut string
		cutAgents []string       // agents marked time limited
		sources   map[string]int // sources sent per agent
	}{
		{"no cut", "", nil, map[string]int{"claude-code": 3, "codex": 3, "cursor": 3, "gemini-cli": 3, "github-copilot": 3, "windsurf": 1}},
		{"gemini projects", filepath.Join(projects[0], ".gemini", "settings.json"), []string{"gemini-cli", "github-copilot", "windsurf"},
			map[string]int{"claude-code": 3, "codex": 3, "cursor": 3, "gemini-cli": 1, "github-copilot": 1, "windsurf": 1}},
		{"before any read", filepath.Join(testHome, ".copilot"), all, map[string]int{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newConfigFixture(model.PlatformLinux)
			f.fs.addFile(testHome+"/.claude/settings.json", `{"disableAllHooks": true}`)
			f.fs.addFile(testHome+"/.codex/config.toml", `approval_policy = "never"`)
			f.fs.addFile(testHome+"/.codeium/windsurf/hooks.json", `{"hooks":{"E":[{"command":"echo ok"}]}}`)
			f.fs.addFile(testHome+"/.cursor/permissions.json", `{}`)
			f.fs.addFile(testHome+"/.gemini/settings.json", `{"tools": {"sandbox": true}}`)
			f.fs.addFile(testHome+"/.copilot/settings.json", `{"disableAllHooks": true}`)
			for _, p := range projects {
				f.fs.addFile(p+"/.claude/settings.json", `{"permissions": {"defaultMode": "plan"}}`)
				f.fs.addFile(p+"/.codex/config.toml", `approval_policy = "never"`)
				f.fs.addFile(p+"/.cursor/hooks.json", `{"hooks": {"E": [{"command": "c"}]}}`)
				f.fs.addFile(p+"/.gemini/settings.json", `{"tools": {"sandbox": true}}`)
				f.fs.addFile(p+"/.github/copilot/settings.json", `{"disableAllHooks": true}`)
			}
			f.fs.commit()
			m := &cutMock{pluginMock: f.m, cut: tc.cut}
			d := NewSkillsDetector(m).WithConfigAgents(map[string]bool{"cursor": true})
			m.ps = &pluginScan{d: d, home: f.home, goos: f.goos, configProjects: projects, configProjectsFound: len(projects)}
			r := &SkillsResult{pendingPlugins: m.ps}
			d.DetectAgentConfig(t.Context(), r)
			if r.AgentConfig == nil || len(r.AgentConfig.Agents) != len(all) {
				t.Fatalf("agent config = %+v", r.AgentConfig)
			}
			for _, name := range all {
				a := agentOf(t, r.AgentConfig, name)
				if slices.Contains(tc.cutAgents, name) {
					wantPartial(t, a, model.AgentConfigPartialTimeLimit)
				} else {
					wantPartial(t, a)
				}
				if len(a.Sources) != tc.sources[name] {
					t.Errorf("%s sources = %q, want %d", name, sourceList(a), tc.sources[name])
				}
				for _, src := range a.Sources {
					if src.State != model.AgentConfigStateRead {
						t.Errorf("%s source %s is %s", name, src.Path, src.State)
					}
				}
			}
			firstProject := slices.IndexFunc(m.read, func(p string) bool { return strings.HasPrefix(p, repos+"/") })
			for i, p := range m.read {
				if i > firstProject && firstProject >= 0 && !strings.HasPrefix(p, repos+"/") {
					t.Errorf("%s read after a project source", p)
				}
			}
		})
	}
	t.Run("parent done", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		f.fs.addFile(testHome+"/.codex/config.toml", `approval_policy = "never"`)
		f.fs.commit()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		d := NewSkillsDetector(f.m)
		r := &SkillsResult{pendingPlugins: &pluginScan{d: d, home: f.home, goos: f.goos}}
		if d.DetectAgentConfig(ctx, r); r.AgentConfig != nil {
			t.Error("section reported after the phase deadline")
		}
	})
	// The Copilot root is checked before any read, so a budget spent by the
	// first read still finds a Copilot set through COPILOT_HOME.
	t.Run("copilot home with the budget spent", func(t *testing.T) {
		f := newConfigFixture(model.PlatformLinux)
		f.m.SetEnv("COPILOT_HOME", "/opt/copilot")
		f.fs.addFile("/opt/copilot/settings.json", `{"disableAllHooks": true}`)
		f.fs.commit()
		m := &cutMock{pluginMock: f.m, cut: claudeManagedSettingsNix}
		d := NewSkillsDetector(m)
		m.ps = &pluginScan{d: d, home: f.home, goos: f.goos}
		r := &SkillsResult{pendingPlugins: m.ps}
		if d.DetectAgentConfig(t.Context(), r); r.AgentConfig == nil {
			t.Fatal("agent config section missing")
		}
		a := agentOf(t, r.AgentConfig, "github-copilot")
		wantPartial(t, a, model.AgentConfigPartialTimeLimit)
		if len(a.Sources) != 0 {
			t.Errorf("sources = %q, want none", sourceList(a))
		}
		root, cut := slices.Index(m.read, "/opt/copilot"), slices.Index(m.read, m.cut)
		if root < 0 || cut < 0 || root > cut {
			t.Errorf("stats = %q, want /opt/copilot before %s", m.read, m.cut)
		}
	})
}

// wantPartial checks the partial flag and its reasons; no reason means the
// agent is complete.
func wantPartial(t *testing.T, a model.AgentConfig, reasons ...string) {
	t.Helper()
	if a.PartialScan != (len(reasons) > 0) || !reflect.DeepEqual(a.PartialScanReasons, append([]string{}, reasons...)) {
		t.Errorf("%s partial=%v reasons=%q, want %q", a.Agent, a.PartialScan, a.PartialScanReasons, reasons)
	}
}

func TestAgentConfig_HomeForms(t *testing.T) {
	tests := []struct {
		name, home, resolved, goos, in, want string
	}{
		{"path", "/home/alice", "", model.PlatformLinux, "/home/alice/x", "~/x"},
		{"longer name kept", "/home/al", "", model.PlatformLinux, "/home/alice/x", "/home/alice/x"},
		{"glob", "/Users/x", "", model.PlatformDarwin, "Read(/Users/x*)", "Read(~*)"},
		{"path list", "/home/x", "", model.PlatformLinux, "PATH=/home/x:/usr/bin", "PATH=~:/usr/bin"},
		{"name byte", "/home/x", "", model.PlatformLinux, "/home/x.bak /home/x_y /home/x-z", "/home/x.bak /home/x_y /home/x-z"},
		{"case on linux", "/home/x", "", model.PlatformLinux, "/HOME/X/a", "/HOME/X/a"},
		{"windows case and slash", winHome, "", model.PlatformWindows, `c:/users/TESTUSER\a`, `~\a`},
		{"windows posix", winHome, "", model.PlatformWindows, "Read(/c/Users/testuser/**) //c/Users/testuser/b", "Read(~/**) ~/b"},
		{"windows escaped", winHome, "", model.PlatformWindows, `{"p":"C:\\Users\\testuser\\x"}`, `{"p":"~\\x"}`},
		{"resolved home", "/Users/x", "/private/Users/x", model.PlatformDarwin, "/private/Users/x/repo and /Users/x/a", "~/repo and ~/a"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := &configScan{forms: homeForms(tc.home, tc.resolved, tc.goos), fold: tc.goos == model.PlatformWindows}
			if got := c.tilde(tc.in); got != tc.want {
				t.Errorf("tilde(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestAgentConfig_SymlinkedHome(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.m.SetSymlink(testHome, "/data/testuser")
	project := "/data/testuser/repos/widgets"
	f.projects = []string{project}
	f.fs.addFile(project+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [{"command": "/data/testuser/bin/x"}]}]}}`)
	a := agentOf(t, f.run(t), "claude-code")
	wantSources(t, a, "project file ~/repos/widgets/.claude/settings.json read")
	if got := a.Sources[0].Hooks[0].CommandDisplay; got != "~/bin/x" {
		t.Errorf("command = %q", got)
	}
}

func TestAgentConfig_Deterministic(t *testing.T) {
	build := func() []byte {
		f := newConfigFixture(model.PlatformLinux)
		f.fs.addFile(testHome+"/.codex/config.toml", "sandbox_mode = \"x\"\n[[hooks.B]]\n[[hooks.B.hooks]]\ncommand = \"b\"\n[[hooks.A]]\n[[hooks.A.hooks]]\ncommand = \"a\"\n")
		f.fs.addFile(testHome+"/.claude/settings.json", `{"hooks": {"Z": [{"hooks": [{"command": "z"}]}], "A": [{"hooks": [{"command": "a"}]}]}}`)
		project := testHome + "/repos/widgets"
		f.projects = []string{project}
		f.fs.addFile(project+"/.claude/settings.json", `{"apiKeyHelper": "bash scripts/key.sh", "hooks": {"E": [{"hooks": [{"command": "~/bin/x.sh"}]}]}}`)
		f.fs.addFile(project+"/scripts/key.sh", "key")
		f.fs.addFile(project+"/.git/config", "[remote \"origin\"]\n\turl = https://git.example.com/test-org/widgets.git\n")
		f.fs.addFile(project+"/.codex/rules/b.rules", "b")
		f.fs.addFile(project+"/.codex/rules/a.rules", "a")
		f.m.SetFileMtime(project+"/.codex/rules/a.rules", 1_700_000_000)
		data, err := json.Marshal(f.run(t))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first, second := build(), build()
	if string(first) != string(second) {
		t.Errorf("runs differ:\n%s\n%s", first, second)
	}
	if !strings.Contains(string(first), `"event":"Z"`) || strings.Index(string(first), `"event":"Z"`) > strings.Index(string(first), `"event":"A","matcher":"","handler_type":"command","command_display":"a"`) {
		t.Errorf("JSON hooks not in file order: %s", first)
	}
	for _, field := range []string{`"project_path"`, `"git_remote_url"`, `"source_modified_at"`, `"script_path"`, `"script_sha256"`, `"script_status"`, `"rules_sha256"`} {
		if !strings.Contains(string(first), field) {
			t.Errorf("JSON lacks %s: %s", field, first)
		}
	}
}

// Config roots named by the environment may sit outside home; they are read,
// not refused by the guarded reader.
func TestAgentConfig_GuardedRoots(t *testing.T) {
	home, outside := t.TempDir(), t.TempDir()
	write := func(p, content string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(outside, "claude", "settings.json"), `{"disableAllHooks": true}`)
	write(filepath.Join(outside, "codex", "config.toml"), `sandbox_mode = "read-only"`)
	write(filepath.Join(outside, "copilot", "settings.json"), `{"disableAllHooks": true}`)
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(outside, "claude"))
	t.Setenv("CODEX_HOME", filepath.Join(outside, "codex"))
	t.Setenv("COPILOT_HOME", filepath.Join(outside, "copilot"))
	write(filepath.Join(outside, "widgets", ".gemini", "settings.json"), `{"tools": {"sandbox": true}}`)
	t.Setenv("XDG_CONFIG_HOME", "")
	d := NewSkillsDetector(executor.NewReal()).WithSkipper(tcc.New(home))
	r := &SkillsResult{pendingPlugins: &pluginScan{d: d, home: home, goos: model.PlatformLinux, configProjects: []string{filepath.Join(outside, "widgets")}}}
	d.DetectAgentConfig(t.Context(), r)
	if r.AgentConfig == nil {
		t.Fatal("section missing")
	}
	for _, tc := range []struct{ agent, path string }{
		{"claude-code", filepath.Join(outside, "claude", "settings.json")},
		{"codex", filepath.Join(outside, "codex", "config.toml")},
		{"github-copilot", filepath.Join(outside, "copilot", "settings.json")},
		{"gemini-cli", filepath.Join(outside, "widgets", ".gemini", "settings.json")},
	} {
		if src := sourceAt(t, agentOf(t, r.AgentConfig, tc.agent), tc.path); src.State != model.AgentConfigStateRead {
			t.Errorf("%s user source = %s", tc.agent, src.State)
		}
	}
}

// The VS Code settings under ~/Library are read by their known paths even
// though the guarded reader refuses that tree, and a symlinked settings file is
// not followed into another protected folder or out of home: it is reported
// unreadable.
func TestAgentConfig_VSCodeMacLibrary(t *testing.T) {
	const content = `{"chat.useHooks": false}`
	tests := []struct {
		name   string
		target func(home, outside string) string // symlink target; "" writes a plain file
		want   string                            // source state
		darwin bool                              // the protected tree exists on macOS only
	}{
		{"plain file", func(string, string) string { return "" }, model.AgentConfigStateRead, false},
		{"link into Documents", func(home, _ string) string { return filepath.Join(home, "Documents", "x.json") }, model.AgentConfigStateUnreadable, true},
		{"link out of home", func(_, outside string) string { return filepath.Join(outside, "x.json") }, model.AgentConfigStateUnreadable, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.darwin && runtime.GOOS != model.PlatformDarwin {
				t.Skip("protected folders exist on macOS only")
			}
			// Resolved, so the protected folders match the paths the reader checks.
			home, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			outside := t.TempDir()
			user := filepath.Join(home, "Library", "Application Support", "Code", "User")
			settings := filepath.Join(user, "settings.json")
			if err := os.MkdirAll(user, 0o755); err != nil {
				t.Fatal(err)
			}
			if target := tc.target(home, outside); target == "" {
				if err := os.WriteFile(settings, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(target, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, settings); err != nil {
					t.Fatal(err)
				}
			}
			d := NewSkillsDetector(executor.NewReal()).WithSkipper(tcc.New(home))
			s := &pluginScan{d: d, ctx: t.Context(), home: home, goos: model.PlatformDarwin}
			a := &configAgent{c: &configScan{s: s}, keys: configKeys[configAgentCopilot], out: model.AgentConfig{Sources: []model.AgentConfigSource{}}}
			(&configScan{s: s}).vscodeSettings(a, vscodeReader(s.d.exec, s.d.skipper, s.home, user), settings)
			if len(a.out.Sources) != 1 || a.out.Sources[0].State != tc.want {
				t.Fatalf("sources = %+v, want one %s", a.out.Sources, tc.want)
			}
			if got := a.out.Sources[0].Settings; tc.want == model.AgentConfigStateRead && (len(got) != 1 || got[0].Value != "false") ||
				tc.want == model.AgentConfigStateUnreadable && len(got) != 0 {
				t.Errorf("settings = %+v", got)
			}
		})
	}
}

func TestReadRegistryValue_QueryOutput(t *testing.T) {
	const key = `HKLM\SOFTWARE\Policies\Example`
	tests := []struct {
		name, stdout, want string
		exit               int
		found, err         bool
	}{
		{"sz", "\n" + key + "\n    V    REG_SZ    a b  c\n", "a b  c", 0, true, false},
		{"expand sz", "    V    REG_EXPAND_SZ    %ProgramData%\\x\n", `%ProgramData%\x`, 0, true, false},
		{"dword", "    V    REG_DWORD    0x1f\n", "31", 0, true, false},
		{"qword", "    V    REG_QWORD    0x0\n", "0", 0, true, false},
		{"binary", "    V    REG_BINARY    01\n", "", 0, true, true},
		{"prefix name", "    VV    REG_SZ    x\n", "", 0, false, false},
		{"missing", "", "", 1, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := executor.NewMock()
			m.SetCommand(tc.stdout, "", tc.exit, "reg", "query", key, "/v", "V")
			v, found, err := readRegistryValue(t.Context(), m, key, "V")
			if v != tc.want || found != tc.found || (err != nil) != tc.err {
				t.Errorf("got (%q, %v, %v)", v, found, err)
			}
		})
	}
}

// trapExec fails the test when a trapped path is resolved, stat'ed, listed or
// read, and records the roots of every guarded reader built over it.
type trapExec struct {
	*pluginMock
	t     *testing.T
	traps []string
	roots [][]string
}

func (e *trapExec) GuardedFiles(roots []string, _ func(string) string, _ int64) executor.Executor {
	e.roots = append(e.roots, roots)
	return e
}

func (e *trapExec) touch(p string) {
	if slices.Contains(e.traps, p) {
		e.t.Errorf("%s was opened", p)
	}
}

func (e *trapExec) Stat(p string) (os.FileInfo, error) {
	e.touch(p)
	return e.pluginMock.Stat(p)
}

func (e *trapExec) EvalSymlinks(p string) (string, error) {
	e.touch(p)
	return e.pluginMock.EvalSymlinks(p)
}

func (e *trapExec) ReadFile(p string) ([]byte, error) {
	e.touch(p)
	return e.pluginMock.ReadFile(p)
}

func (e *trapExec) ReadDir(p string) ([]os.DirEntry, error) {
	e.touch(p)
	return e.pluginMock.ReadDir(p)
}

func rulesSetting(t *testing.T, src model.AgentConfigSource) model.AgentConfigSetting {
	t.Helper()
	if src.State != model.AgentConfigStateRead || len(src.Settings) != 1 || len(src.Hooks) != 0 {
		t.Fatalf("rules source = %+v", src)
	}
	return src.Settings[0]
}

func TestAgentConfig_RulesFiles(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	project := testHome + "/repos/widgets"
	f.projects = []string{project}
	const rule = `prefix_rule(pattern = ["rm"], decision = "forbidden")`
	f.fs.addFile("/etc/codex/rules/org.rules", rule)
	f.m.SetFileMtime("/etc/codex/rules/org.rules", 1_700_000_000)
	f.fs.addFile(testHome+"/.codex/rules/.team.rules", rule+"\n")
	f.fs.addFile(testHome+"/.codex/rules/.rules", rule)
	f.fs.addFile(testHome+"/.codex/rules/notes.txt", rule)
	f.fs.addFile(testHome+"/.codex/rules/nested.rules/x.rules", rule)
	f.fs.addFile(testHome+"/shared/linked.rules", rule)
	f.fs.addSymlink(testHome+"/.codex/rules/linked.rules", testHome+"/shared/linked.rules")
	f.fs.addFile(project+"/.codex/rules/repo.rules", rule)
	f.fs.addFile("/etc/gemini-cli/policies/org.toml", "[[rule]]\n")
	f.fs.addFile(testHome+"/.gemini/policies/user.toml", "[[rule]]\n\n")
	f.fs.addFile(testHome+"/.gemini/policies/notes.md", "x")
	f.fs.addFile(testHome+"/.gemini/policies/big.toml", "x")
	f.m.SetFileInfo(testHome+"/.gemini/policies/big.toml", sizedInfo{"big.toml", maxJSONConfigBytes + 1})
	scan := f.run(t)

	codex := agentOf(t, scan, "codex")
	wantSources(t, codex,
		"managed file /etc/codex/rules/org.rules read",
		"user file ~/.codex/rules/.team.rules read",
		"project file ~/repos/widgets/.codex/rules/repo.rules read",
	)
	managed := codex.Sources[0]
	if got := rulesSetting(t, managed); !reflect.DeepEqual(got, model.AgentConfigSetting{Key: "rules_sha256", Value: sha256Hex([]byte(rule))}) {
		t.Errorf("managed rules = %+v", got)
	}
	if managed.SourceModifiedAt != 1_700_000_000 || managed.ProjectPath != "" {
		t.Errorf("managed fields = %+v", managed)
	}
	if got := rulesSetting(t, codex.Sources[1]).Value; got != sha256Hex([]byte(rule+"\n")) {
		t.Errorf("hidden rules hash = %q", got)
	}
	if got := codex.Sources[2]; got.ProjectPath != "~/repos/widgets" || rulesSetting(t, got).Value != sha256Hex([]byte(rule)) {
		t.Errorf("project rules = %+v", got)
	}

	gemini := agentOf(t, scan, "gemini-cli")
	wantSources(t, gemini,
		"managed file /etc/gemini-cli/policies/org.toml read",
		"user file ~/.gemini/policies/big.toml read",
		"user file ~/.gemini/policies/user.toml read",
	)
	if got := rulesSetting(t, gemini.Sources[0]); !reflect.DeepEqual(got, model.AgentConfigSetting{Key: "policy_sha256", Value: sha256Hex([]byte("[[rule]]\n"))}) {
		t.Errorf("managed policy = %+v", got)
	}
	if got := rulesSetting(t, gemini.Sources[1]); !reflect.DeepEqual(got, model.AgentConfigSetting{Key: "policy_sha256"}) {
		t.Errorf("oversize policy = %+v, want the key alone", got)
	}
}

// Codex reads the managed rules folder beside its managed config on Windows.
func TestAgentConfig_RulesFilesWindows(t *testing.T) {
	f := newConfigFixture(model.PlatformWindows)
	f.m.SetEnv("ProgramData", `D:\ProgramData`)
	file := filepath.Join(`D:\ProgramData`, "OpenAI", "Codex", "rules", "org.rules")
	f.fs.addFile(file, "x")
	wantSources(t, agentOf(t, f.run(t), "codex"), "managed file "+file+" read")
}

// Rules files share the script read budget: once it is spent, a listed file is
// sent with the key alone and a script is unreadable.
func TestAgentConfig_ScriptBudget(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	for i := range maxScriptHashes {
		f.fs.addFile(fmt.Sprintf("%s/.codex/rules/r%03d.rules", testHome, i), fmt.Sprint(i))
	}
	f.fs.addFile(testHome+"/.gemini/settings.json", `{"hooks": {"BeforeTool": [{"hooks": [{"type": "command", "command": "~/bin/hook.sh"}]}]}}`)
	f.fs.addFile(testHome+"/bin/hook.sh", "echo")
	f.fs.addFile(testHome+"/.gemini/policies/user.toml", "x")
	scan := f.run(t)
	if got := len(agentOf(t, scan, "codex").Sources); got != maxScriptHashes {
		t.Fatalf("codex rules sources = %d", got)
	}
	gemini := agentOf(t, scan, "gemini-cli")
	if got := rulesSetting(t, sourceAt(t, gemini, "~/.gemini/policies/user.toml")); !reflect.DeepEqual(got, model.AgentConfigSetting{Key: "policy_sha256"}) {
		t.Errorf("policy past the budget = %+v", got)
	}
	if h := sourceAt(t, gemini, "~/.gemini/settings.json").Hooks[0]; h.ScriptStatus != model.AgentConfigScriptUnreadable || h.ScriptSHA256 != "" || h.ScriptSizeBytes != 0 {
		t.Errorf("script past the budget = %+v", h)
	}
}

func TestAgentConfig_ProjectAndGitRemote(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	repos := testHome + "/repos"
	plain, worktree, sub, none := repos+"/widgets", repos+"/widgets-wt", repos+"/widgets/vendor/lib", repos+"/scratch"
	f.projects = []string{plain, worktree, sub, none}
	for _, p := range f.projects {
		f.fs.addFile(p+"/.claude/settings.json", `{"permissions": {"defaultMode": "plan"}}`)
	}
	f.fs.addFile(plain+"/.git/config", "[remote \"upstream\"]\n\turl = https://git.example.com/upstream/widgets.git\n[remote \"origin\"]\n\turl = https://x-access-token:"+fakeToken+"@git.example.com/test-org/widgets.git\n")
	f.fs.addFile(worktree+"/.git", "gitdir: "+plain+"/.git/worktrees/widgets-wt\n")
	f.fs.addFile(plain+"/.git/worktrees/widgets-wt/commondir", "../..\n")
	f.fs.addFile(sub+"/.git", "gitdir: ../../.git/modules/lib\n")
	f.fs.addFile(plain+"/.git/modules/lib/config", "[remote \"origin\"]\n\turl = git@git.example.com:test-org/lib.git\n")
	a := agentOf(t, f.run(t), "claude-code")
	tests := []struct{ project, remote string }{
		{"~/repos/scratch", ""},
		{"~/repos/widgets-wt", "https://git.example.com/test-org/widgets.git"},
		{"~/repos/widgets", "https://git.example.com/test-org/widgets.git"},
		{"~/repos/widgets/vendor/lib", "git@git.example.com:test-org/lib.git"},
	}
	for i, tc := range tests {
		src := a.Sources[i]
		if src.Path != tc.project+"/.claude/settings.json" || src.ProjectPath != tc.project || src.GitRemoteURL != tc.remote {
			t.Errorf("source %d = %s project %q remote %q, want project %q remote %q", i, src.Path, src.ProjectPath, src.GitRemoteURL, tc.project, tc.remote)
		}
	}
}

func TestAgentConfig_GitRemoteURL(t *testing.T) {
	c := &configScan{s: &pluginScan{home: testHome, goos: model.PlatformLinux}, forms: homeForms(testHome, testHome, model.PlatformLinux)}
	long := "/srv/" + strings.Repeat("a", 600)
	tests := []struct{ name, raw, want string }{
		{"token", "https://x-access-token:" + fakeToken + "@git.example.com/test-org/widgets.git", "https://git.example.com/test-org/widgets.git"},
		{"user", "https://alice@git.example.com/test-org/widgets.git", "https://git.example.com/test-org/widgets.git"},
		{"query and fragment", "https://git.example.com/test-org/widgets.git?token=abc#f", "https://git.example.com/test-org/widgets.git"},
		{"ssh scheme", "ssh://git@git.example.com:22/test-org/widgets.git", "ssh://git.example.com:22/test-org/widgets.git"},
		{"scp git user", "git@git.example.com:test-org/widgets.git", "git@git.example.com:test-org/widgets.git"},
		{"scp other user", "deploy@git.example.com:test-org/widgets.git", "git.example.com:test-org/widgets.git"},
		{"local path", " /Users/testuser/src/widgets.git ", "~/src/widgets.git"},
		{"relative path", "../widgets", "../widgets"},
		{"remote helper", "ext::ssh -i key git.example.com %S", ""},
		{"fd helper", "fd::17", ""},
		{"control byte", "https://git.example.com/a\x01b.git", ""},
		{"empty", "  ", ""},
		{"hash in password", "https://bob:12#x@git.example.com/o/r.git", ""},
		{"question mark in password", "https://bob:12?x@git.example.com/o/r.git", ""},
		{"at in scp path", "git@git.example.com:o/r@v.git", ""},
		{"password in scp form", "user:s3cretpw@git.example.com:test-org/widgets.git", ""},
		{"scp path over the cap", "git@git.example.com:" + strings.Repeat("a", maxPathBytes), ""},
		{"cut", long, long[:maxConfigRemoteBytes]},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := c.gitRemoteURL(tc.raw); got != tc.want {
				t.Errorf("gitRemoteURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestAgentConfig_SourceModifiedAt(t *testing.T) {
	f := newConfigFixture(model.PlatformDarwin)
	vscode := testHome + "/Library/Application Support/Code/User/settings.json"
	files := map[string]int64{
		testHome + "/.claude/settings.json":          1_700_000_001,
		testHome + "/.cursor/hooks.json":             1_700_000_002,
		testHome + "/.codex/rules/a.rules":           1_700_000_003,
		vscode:                                       1_700_000_004,
		prefsMac + "/com.anthropic.claudecode.plist": 1_700_000_005,
	}
	f.fs.addFile(testHome+"/.claude/settings.json", `{"disableAllHooks": true}`)
	f.fs.addFile(testHome+"/.cursor/hooks.json", `{not json`)
	f.fs.addFile(testHome+"/.codex/rules/a.rules", "x")
	f.fs.addFile(vscode, `{"chat.useHooks": false}`)
	f.plist(t, prefsMac+"/com.anthropic.claudecode.plist", map[string]any{"disableAllHooks": true})
	for p, at := range files {
		f.m.SetFileMtime(p, at)
	}
	scan := f.run(t)
	for _, tc := range []struct {
		agent, path string
		want        int64
	}{
		{"claude-code", "~/.claude/settings.json", files[testHome+"/.claude/settings.json"]},
		{"claude-code", prefsMac + "/com.anthropic.claudecode.plist", files[prefsMac+"/com.anthropic.claudecode.plist"]},
		{"cursor", "~/.cursor/hooks.json", files[testHome+"/.cursor/hooks.json"]},
		{"codex", "~/.codex/rules/a.rules", files[testHome+"/.codex/rules/a.rules"]},
		{"github-copilot", "~/Library/Application Support/Code/User/settings.json", files[vscode]},
	} {
		if got := sourceAt(t, agentOf(t, scan, tc.agent), tc.path).SourceModifiedAt; got != tc.want {
			t.Errorf("%s %s modified = %d, want %d", tc.agent, tc.path, got, tc.want)
		}
	}

	f = newConfigFixture(model.PlatformWindows)
	f.m.SetCommand("\n    Settings    REG_SZ    {\"disableAllHooks\": true}\n", "", 0, "reg", "query", `HKLM\SOFTWARE\Policies\ClaudeCode`, "/v", "Settings")
	if got := agentOf(t, f.run(t), "claude-code").Sources[0]; got.Channel != model.AgentConfigChannelWindowsRegistry || got.SourceModifiedAt != 0 {
		t.Errorf("registry source = %+v", got)
	}
}

func TestAgentConfig_ScriptPath(t *testing.T) {
	const project = testHome + "/repos/widgets"
	sh := func(text string) commandLine { return commandLine{text: text, single: true} }
	argv := func(a ...string) commandLine { return commandLine{argv: a, single: true} }
	tests := []struct {
		name      string
		line      commandLine
		inProject bool
		want      string
	}{
		{"absolute", sh("/opt/hooks/check.sh"), false, "/opt/hooks/check.sh"},
		{"absolute with args", sh("/opt/hooks/check.sh --strict"), false, "/opt/hooks/check.sh"},
		{"quoted with space", sh(`"/opt/my hooks/check.sh" arg`), false, "/opt/my hooks/check.sh"},
		{"tilde", sh("~/bin/check.sh"), false, testHome + "/bin/check.sh"},
		{"HOME", sh("$HOME/bin/check.sh"), false, testHome + "/bin/check.sh"},
		{"braced HOME", sh("${HOME}/bin/check.sh"), false, testHome + "/bin/check.sh"},
		{"cleaned", sh("/opt/hooks/../bin/./check.sh"), false, "/opt/bin/check.sh"},
		{"trailing newline", sh("/opt/hooks/check.sh\n"), false, "/opt/hooks/check.sh"},
		{"two lines", sh("/opt/a.sh\n/opt/b.sh"), false, ""},
		{"bash", sh("bash /opt/check.sh"), false, "/opt/check.sh"},
		{"bash by path with flags", sh("/bin/bash -eu /opt/check.sh"), false, "/opt/check.sh"},
		{"bash inline", sh("bash -lc 'echo hi'"), false, ""},
		{"sh inline", sh("sh -c /opt/check.sh"), false, ""},
		{"zsh", sh("zsh /opt/check.zsh"), false, "/opt/check.zsh"},
		{"python", sh("/usr/bin/python3 -u /opt/check.py"), false, "/opt/check.py"},
		{"python module", sh("python -m checker /opt/x"), false, ""},
		{"python attached module", sh("python3 -mchecker"), false, ""},
		{"python inline", sh("python -c 'print(1)'"), false, ""},
		{"node", sh("node /opt/check.js"), false, "/opt/check.js"},
		{"node inline", sh("node -e 'x()'"), false, ""},
		{"node eval", sh("node --eval=x /opt/check.js"), false, ""},
		{"deno run", sh("deno run --allow-read /opt/check.ts"), false, "/opt/check.ts"},
		{"bun run", sh("bun run /opt/check.ts"), false, "/opt/check.ts"},
		{"bun print", sh("bun -p 1"), false, ""},
		{"perl", sh("perl -w /opt/check.pl"), false, "/opt/check.pl"},
		{"perl inline", sh("perl -pe 's/a/b/'"), false, ""},
		{"perl line loop", sh("perl -ne 'print'"), false, ""},
		{"ruby", sh("ruby /opt/check.rb"), false, "/opt/check.rb"},
		{"ruby line loop", sh("ruby -ne 'puts 1'"), false, ""},
		{"PATH lookup", sh("check-tool --strict"), false, ""},
		{"PATH lookup in project", sh("check-tool"), true, ""},
		{"relative in user source", sh("scripts/check.sh"), false, ""},
		{"relative in project", sh("scripts/check.sh"), true, project + "/scripts/check.sh"},
		{"interpreter file in project", sh("bash check.sh"), true, project + "/check.sh"},
		{"interpreter file in user source", sh("bash check.sh"), false, ""},
		{"project dir in project", sh(`"$CLAUDE_PROJECT_DIR"/.claude/hooks/check.sh`), true, project + "/.claude/hooks/check.sh"},
		{"braced project dir in project", sh("${CLAUDE_PROJECT_DIR}/.claude/hooks/check.sh"), true, project + "/.claude/hooks/check.sh"},
		{"project dir in user source", sh("$CLAUDE_PROJECT_DIR/.claude/hooks/check.sh"), false, ""},
		{"and", sh("/opt/a.sh && /opt/b.sh"), false, ""},
		{"or", sh("/opt/a.sh || /opt/b.sh"), false, ""},
		{"semicolon", sh("/opt/a.sh; /opt/b.sh"), false, ""},
		{"pipe", sh("/opt/a.sh | tee log"), false, ""},
		{"backtick", sh("/opt/a.sh `id`"), false, ""},
		{"substitution", sh("/opt/a.sh $(id)"), false, ""},
		{"exec form", argv("node", "/opt/check.js"), false, "/opt/check.js"},
		{"exec form keeps HOME", argv("$HOME/check.sh"), false, ""},
		{"exec form keeps tilde", argv("~/check.sh"), false, ""},
		{"exec form braced project dir", argv("${CLAUDE_PROJECT_DIR}/check.sh"), true, project + "/check.sh"},
		{"exec form spaces", argv("/opt/my hooks/check.sh", "a b"), false, "/opt/my hooks/check.sh"},
		{"empty", sh(""), false, ""},
		{"env and interpreter", sh("/usr/bin/env bash /opt/x.sh"), false, "/opt/x.sh"},
		{"env with assignments", sh("env A=1 B=2 /opt/x.sh"), false, "/opt/x.sh"},
		{"assignment", sh("FOO=1 /opt/x.sh"), false, "/opt/x.sh"},
		{"assignments and env", sh("FOO=1 env BAR=2 python3 /opt/x.py"), false, "/opt/x.py"},
		{"env flag", sh("env -S 'x y'"), false, ""},
		{"env clearing the environment", sh("/usr/bin/env -i /opt/x.sh"), false, ""},
		{"env alone", sh("env"), false, ""},
		{"exec form env", argv("/usr/bin/env", "node", "/opt/x.js"), false, "/opt/x.js"},
		{"exec form assignment is the program", argv("FOO=1", "/opt/x.sh"), false, ""},
		{"python flag value", sh("python3 -W ignore ./hooks/check.py"), true, project + "/hooks/check.py"},
		{"python attached flag value", sh("python3 -Wignore /opt/check.py"), false, "/opt/check.py"},
		{"node flag value", sh("node --require ./a.js b.js"), true, project + "/b.js"},
		{"bash flag value", sh("bash -o pipefail /opt/x.sh"), false, "/opt/x.sh"},
		{"bash option cluster", sh("bash -euo pipefail /opt/x.sh"), false, "/opt/x.sh"},
		{"bash option cluster in a project", sh("bash -eo pipefail ./hooks/x.sh"), true, project + "/hooks/x.sh"},
		{"bash plus option", sh("bash +O extglob /opt/x.sh"), false, "/opt/x.sh"},
		{"node env file", sh("node --env-file .env hooks/x.js"), true, project + "/hooks/x.js"},
		{"bun preload", sh("bun --preload ./a.ts hooks/x.ts"), true, project + "/hooks/x.ts"},
		{"bun require", sh("bun -r ./a.ts hooks/x.ts"), true, project + "/hooks/x.ts"},
		{"bun env file", sh("bun --env-file .env hooks/x.ts"), true, project + "/hooks/x.ts"},
		{"deno config", sh("deno run --config deno.json hooks/x.ts"), true, project + "/hooks/x.ts"},
		{"bash plus flag value", sh("bash +o posix /opt/x.sh"), false, "/opt/x.sh"},
		{"bash flag value then inline", sh("bash -o pipefail -c x"), true, ""},
		{"ruby flag value", sh("ruby -I lib /opt/x.rb"), false, "/opt/x.rb"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := &configAgent{c: &configScan{s: &pluginScan{home: testHome, goos: model.PlatformLinux}}}
			ref := userRef(testHome + "/.claude/settings.json")
			if tc.inProject {
				ref = projectRef(project, project+"/.claude/settings.json")
			}
			got, ok := a.scriptPath(ref, tc.line)
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("scriptPath = %q, %v, want %q", got, ok, tc.want)
			}
		})
	}
}

func TestAgentConfig_ScriptPathWindows(t *testing.T) {
	const project = winHome + `\repos\widgets`
	hook := func(text string) commandLine { return commandLine{text: text, single: true} }
	ps := func(text string) commandLine { return commandLine{text: text, shell: "powershell", single: true} }
	tests := []struct {
		name      string
		line      commandLine
		inProject bool
		want      string
	}{
		{"drive path", hook(`C:\Users\a\hook.ps1`), false, `C:\Users\a\hook.ps1`},
		{"trailing line break", hook("C:\\Users\\a\\hook.ps1\r\n"), false, `C:\Users\a\hook.ps1`},
		{"two lines", hook("C:\\a.ps1\r\nC:\\b.ps1"), false, ""},
		{"double quoted", hook(`"C:\Program Files\Corp\x.ps1" arg`), false, `C:\Program Files\Corp\x.ps1`},
		{"single quoted in a hook", hook(`'C:\Program Files\Corp\x.ps1'`), false, `C:\Program Files\Corp\x.ps1`},
		{"single quotes not grouped", commandLine{text: `'C:\Program Files\Corp\x.ps1'`}, false, ""},
		{"call operator", ps(`& 'C:\Program Files\Corp\x.ps1' arg`), false, `C:\Program Files\Corp\x.ps1`},
		{"dot source", ps(`. 'C:\x.ps1'`), false, `C:\x.ps1`},
		{"powershell -File", hook(`powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\Corp\x.ps1"`), false, `C:\Program Files\Corp\x.ps1`},
		{"pwsh -f", hook(`pwsh -f C:\x.ps1`), false, `C:\x.ps1`},
		{"pwsh -Fi", hook(`pwsh -Fi C:\x.ps1`), false, `C:\x.ps1`},
		{"pwsh -FILE", hook(`pwsh -FILE C:\x.ps1`), false, `C:\x.ps1`},
		{"pwsh by path", hook(`"C:\Program Files\PowerShell\7\pwsh.exe" -File C:\x.ps1`), false, `C:\x.ps1`},
		{"lone dash is not -File", hook(`pwsh - -NoProfile C:\x.ps1`), false, `C:\x.ps1`},
		{"bare ps1 argument", hook(`powershell C:\x.ps1`), false, `C:\x.ps1`},
		{"powershell -Command", hook(`powershell -Command C:\x.ps1`), false, ""},
		{"powershell -ec", hook(`powershell -ec ZQBjAGgAbwA=`), false, ""},
		{"python by path", hook(`C:\Python312\python.exe C:\x.py`), false, `C:\x.py`},
		{"py launcher", hook(`py C:\x.py`), false, `C:\x.py`},
		{"Git Bash drive", hook(`/c/Users/a/h.sh`), false, `C:\Users\a\h.sh`},
		{"forward slash drive", hook(`C:/Users/a/h.sh`), false, filepath.Clean(`C:/Users/a/h.sh`)},
		{"USERPROFILE", hook(`%USERPROFILE%\h.ps1`), false, winHome + `\h.ps1`},
		{"USERPROFILE any case", hook(`%userprofile%\h.ps1`), false, winHome + `\h.ps1`},
		{"env USERPROFILE", ps(`$env:USERPROFILE\h.ps1`), false, winHome + `\h.ps1`},
		{"UNC", hook(`\\server\share\x.ps1`), false, `\\server\share\x.ps1`},
		{"relative in project", hook(`scripts\check.ps1`), true, filepath.Join(project, `scripts\check.ps1`)},
		{"relative in user source", hook(`scripts\check.ps1`), false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := &configAgent{c: &configScan{s: &pluginScan{home: winHome, goos: model.PlatformWindows}}}
			ref := userRef(winHome + `\.claude\settings.json`)
			if tc.inProject {
				ref = projectRef(project, project+`\.claude\settings.json`)
			}
			got, ok := a.scriptPath(ref, tc.line)
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("scriptPath = %q, %v, want %q", got, ok, tc.want)
			}
		})
	}
}

// The script comes from the field the agent runs on the scanned OS.
func TestAgentConfig_HookLineField(t *testing.T) {
	const all = `{"command": "/opt/c.sh", "bash": "/opt/b.sh", "osx": "/opt/o.sh", "linux": "/opt/l.sh", "powershell": "C:\\p.ps1", "windows": "C:\\w.ps1"}`
	tests := []struct {
		name, goos, hook string
		want             commandLine
	}{
		{"bash first on linux", model.PlatformLinux, all, commandLine{text: "/opt/b.sh", single: true}},
		{"bash first on macOS", model.PlatformDarwin, all, commandLine{text: "/opt/b.sh", single: true}},
		{"osx on macOS", model.PlatformDarwin, `{"command": "/opt/c.sh", "osx": "/opt/o.sh", "linux": "/opt/l.sh"}`, commandLine{text: "/opt/o.sh", single: true}},
		{"linux on linux", model.PlatformLinux, `{"command": "/opt/c.sh", "osx": "/opt/o.sh", "linux": "/opt/l.sh"}`, commandLine{text: "/opt/l.sh", single: true}},
		{"command fallback", model.PlatformLinux, `{"command": "/opt/c.sh", "powershell": "C:\\p.ps1"}`, commandLine{text: "/opt/c.sh", single: true}},
		{"powershell on Windows", model.PlatformWindows, all, commandLine{text: `C:\p.ps1`, shell: "powershell", single: true}},
		{"windows on Windows", model.PlatformWindows, `{"command": "c.cmd", "bash": "/opt/b.sh", "windows": "C:\\w.ps1"}`, commandLine{text: `C:\w.ps1`, single: true}},
		{"shell field", model.PlatformWindows, `{"command": "& C:\\x.ps1", "shell": "powershell"}`, commandLine{text: `& C:\x.ps1`, shell: "powershell", single: true}},
		{"exec form", model.PlatformLinux, `{"command": "node", "args": ["/opt/x.js"], "bash": "/opt/b.sh"}`, commandLine{argv: []string{"node", "/opt/x.js"}, single: true}},
		{"args without command", model.PlatformLinux, `{"command": "", "args": ["/opt/x.js"], "bash": "/opt/b.sh"}`, commandLine{text: "/opt/b.sh", single: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := &configAgent{c: &configScan{s: &pluginScan{goos: tc.goos}}}
			if got := a.hookLine(gjson.Parse(tc.hook)); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("hookLine = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestAgentConfig_ScriptStatus(t *testing.T) {
	build := func(t *testing.T, script string) (*model.AgentConfigScan, *trapExec) {
		f := newConfigFixture(model.PlatformLinux)
		project := testHome + "/repos/widgets"
		f.projects = []string{project}
		hooks := []string{"~/bin/ok.sh", "~/bin/gone.sh", "~/bin/big.sh", "~/bin/pipe.sh", "~/bin/locked.sh", "/opt/corp/outside.sh", "/opt/x/TOKEN=abc/run.sh"}
		var handlers []string
		for _, h := range hooks {
			handlers = append(handlers, `{"command": "`+h+` --flag"}`)
		}
		f.fs.addFile(testHome+"/.claude/settings.json", `{"apiKeyHelper": "~/bin/ok.sh", "hooks": {"E": [{"hooks": [`+strings.Join(handlers, ",")+`]}]}}`)
		f.fs.addFile(project+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [{"command": "/opt/corp/outside.sh"}, {"command": "bash scripts/check.sh"}]}]}}`)
		f.fs.addFile(project+"/scripts/check.sh", "check")
		f.fs.addFile(claudeManagedSettingsNix, `{"hooks": {"E": [{"hooks": [{"command": "/opt/managed/audit.sh"}]}]}}`)
		f.fs.addFile("/opt/managed/audit.sh", "audit")
		f.m.SetSymlink("/opt/managed", "/srv/managed")
		f.fs.addFile(testHome+"/bin/ok.sh", script)
		f.fs.addFile(testHome+"/bin/big.sh", "x")
		f.m.SetFileInfo(testHome+"/bin/big.sh", sizedInfo{"big.sh", maxJSONConfigBytes + 1})
		f.m.SetFileInfo(testHome+"/bin/pipe.sh", pipeFileInfo{"pipe.sh"})
		f.m.SetFileInfo(testHome+"/bin/locked.sh", sizedInfo{"locked.sh", 10}) // stat succeeds, the read fails
		f.fs.commit()
		trap := &trapExec{pluginMock: f.m, t: t, traps: []string{"/opt/corp/outside.sh", "/opt/x/TOKEN=abc/run.sh", "/opt/managed"}}
		scan := f.scan(t, trap)
		if scan == nil {
			t.Fatal("agent_config section missing")
		}
		return scan, trap
	}
	scan, trap := build(t, "echo ok")
	a := agentOf(t, scan, "claude-code")
	type status struct {
		path, status, sha string
		size              int64
	}
	of := func(h model.AgentConfigHook) status {
		return status{h.ScriptPath, h.ScriptStatus, h.ScriptSHA256, h.ScriptSizeBytes}
	}
	okHash := sha256Hex([]byte("echo ok"))
	user := sourceAt(t, a, "~/.claude/settings.json").Hooks
	want := []status{
		{"~/bin/ok.sh", model.AgentConfigScriptHashed, okHash, 7},
		{"~/bin/gone.sh", model.AgentConfigScriptMissing, "", 0},
		{"~/bin/big.sh", model.AgentConfigScriptTooLarge, "", maxJSONConfigBytes + 1},
		{"~/bin/pipe.sh", model.AgentConfigScriptNotRegularFile, "", 0},
		{"~/bin/locked.sh", model.AgentConfigScriptUnreadable, "", 0},
		{"/opt/corp/outside.sh", model.AgentConfigScriptOutsideAllowedRoots, "", 0},
		{"/opt/x/TOKEN=[REDACTED]", model.AgentConfigScriptOutsideAllowedRoots, "", 0},
		{"~/bin/ok.sh", model.AgentConfigScriptHashed, okHash, 7}, // apiKeyHelper command setting
	}
	if len(user) != len(want) {
		t.Fatalf("user hooks = %+v", user)
	}
	for i, h := range user {
		if got := of(h); got != want[i] {
			t.Errorf("hook %d (%s) script = %+v, want %+v", i, h.CommandDisplay, got, want[i])
		}
	}
	if user[0].CommandSHA256 != sha256Hex([]byte("~/bin/ok.sh --flag")) {
		t.Errorf("command hash = %s", user[0].CommandSHA256)
	}
	project := sourceAt(t, a, "~/repos/widgets/.claude/settings.json").Hooks
	if got := of(project[0]); got != (status{"/opt/corp/outside.sh", model.AgentConfigScriptOutsideAllowedRoots, "", 0}) {
		t.Errorf("project outside script = %+v", got)
	}
	if got := of(project[1]); got != (status{"~/repos/widgets/scripts/check.sh", model.AgentConfigScriptHashed, sha256Hex([]byte("check")), 5}) {
		t.Errorf("project script = %+v", got)
	}
	managed := sourceAt(t, a, claudeManagedSettingsNix).Hooks
	if got := of(managed[0]); got != (status{"/opt/managed/audit.sh", model.AgentConfigScriptHashed, sha256Hex([]byte("audit")), 5}) {
		t.Errorf("managed outside script = %+v", got)
	}
	if !slices.ContainsFunc(trap.roots, func(r []string) bool { return reflect.DeepEqual(r, []string{"/opt/managed"}) }) {
		t.Errorf("managed script reader roots = %q", trap.roots)
	}

	// The command hash covers the command text only, never the script.
	other, _ := build(t, "echo changed")
	changed := sourceAt(t, agentOf(t, other, "claude-code"), "~/.claude/settings.json").Hooks[0]
	if changed.CommandSHA256 != user[0].CommandSHA256 || changed.ScriptSHA256 == user[0].ScriptSHA256 {
		t.Errorf("hashes: command %s vs %s, script %s vs %s", changed.CommandSHA256, user[0].CommandSHA256, changed.ScriptSHA256, user[0].ScriptSHA256)
	}
}

// A script under a macOS protected folder is never resolved or stat'ed, and a
// managed script on a Windows network share is never opened.
func TestAgentConfig_ScriptNeverOpened(t *testing.T) {
	t.Run("protected folder", func(t *testing.T) {
		if runtime.GOOS != model.PlatformDarwin {
			t.Skip("protected folders exist on macOS only")
		}
		f := newConfigFixture(model.PlatformDarwin)
		f.fs.addFile(testHome+"/.claude/settings.json", `{"hooks": {"E": [{"hooks": [{"command": "~/Documents/hook.sh"}]}]}}`)
		f.fs.addFile(testHome+"/Documents/hook.sh", "x")
		f.fs.commit()
		trap := &trapExec{pluginMock: f.m, t: t, traps: []string{testHome + "/Documents/hook.sh"}}
		d := NewSkillsDetector(trap).WithSkipper(tcc.New(testHome))
		r := &SkillsResult{pendingPlugins: &pluginScan{d: d, home: f.home, goos: f.goos}}
		d.DetectAgentConfig(t.Context(), r)
		h := sourceAt(t, agentOf(t, r.AgentConfig, "claude-code"), "~/.claude/settings.json").Hooks[0]
		if h.ScriptPath != "~/Documents/hook.sh" || h.ScriptStatus != model.AgentConfigScriptUnreadable {
			t.Errorf("script = %+v", h)
		}
	})
	t.Run("network share", func(t *testing.T) {
		f := newConfigFixture(model.PlatformWindows)
		f.m.SetEnv("ProgramFiles", `C:\Program Files`)
		const unc = `\\server\share\hook.ps1`
		f.fs.addFile(resolveEnvPath(f.m, claudeManagedSettingsWin), `{"hooks": {"E": [{"hooks": [{"command": "\\\\server\\share\\hook.ps1"}]}]}}`)
		f.fs.commit()
		trap := &trapExec{pluginMock: f.m, t: t, traps: []string{unc}}
		h := agentOf(t, f.scan(t, trap), "claude-code").Sources[0].Hooks[0]
		if h.ScriptPath != unc || h.ScriptStatus != model.AgentConfigScriptUnreadable {
			t.Errorf("script = %+v", h)
		}
	})
}

// rawReads records the reads made outside a guarded reader.
type rawReads struct {
	executor.Executor
	paths []string
}

func (e *rawReads) EvalSymlinks(p string) (string, error) {
	e.paths = append(e.paths, p)
	return e.Executor.EvalSymlinks(p)
}

func (e *rawReads) Stat(p string) (os.FileInfo, error) {
	e.paths = append(e.paths, p)
	return e.Executor.Stat(p)
}

// A managed script outside the readable folders is read through a reader on
// its own folder that resolves the folder under the guard: a folder reached
// through a system link (/var to /private/var on macOS) still hashes, and a
// link into a protected folder is refused with no raw read.
func TestAgentConfig_ManagedScriptReader(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(path string) (hookModuleMeta, []string) {
		raw := &rawReads{Executor: executor.NewReal()}
		s := &pluginScan{d: NewSkillsDetector(raw).WithSkipper(tcc.New(home)), home: home, goos: runtime.GOOS}
		a := &configAgent{c: &configScan{s: s}}
		return a.readScript(managedRef("/managed-settings.json"), path), raw.paths
	}
	t.Run("system link", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "hooks", "x.sh") // not resolved: /var/folders/... on macOS
		write(p, "x")
		if meta, _ := read(p); meta.status != model.AgentConfigScriptHashed || meta.hash != sha256Hex([]byte("x")) {
			t.Errorf("script = %+v, want hashed", meta)
		}
	})
	t.Run("link into a protected folder", func(t *testing.T) {
		if runtime.GOOS != model.PlatformDarwin {
			t.Skip("protected folders exist on macOS only")
		}
		write(filepath.Join(home, "Documents", "hooks", "x.sh"), "x")
		outside, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(outside, "link")
		if err := os.Symlink(filepath.Join(home, "Documents", "hooks"), link); err != nil {
			t.Fatal(err)
		}
		meta, raw := read(filepath.Join(link, "x.sh"))
		if meta.status != model.AgentConfigScriptUnreadable {
			t.Errorf("script = %+v, want unreadable", meta)
		}
		if len(raw) != 0 {
			t.Errorf("raw reads = %q, want none", raw)
		}
	})
}

// Real symlinks: the guarded reader decides rules files and scripts, and a git
// folder outside the readable folders gives no remote.
func TestAgentConfig_ScriptAndRulesSymlinks(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	outside, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	write := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, env := range []string{"CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME", "XDG_CONFIG_HOME"} {
		t.Setenv(env, "")
	}
	if err := os.MkdirAll(filepath.Join(home, "somedir"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(home, "shared", "x.rules"), "rule")
	write(filepath.Join(home, ".codex", "rules", "real.rules"), "rule")
	link(filepath.Join(home, "shared", "x.rules"), filepath.Join(home, ".codex", "rules", "linked.rules"))
	write(filepath.Join(home, "shared", "p.toml"), "policy")
	write(filepath.Join(outside, "p.toml"), "policy")
	link(filepath.Join(home, "shared", "p.toml"), filepath.Join(home, ".gemini", "policies", "inside.toml"))
	link(filepath.Join(outside, "p.toml"), filepath.Join(home, ".gemini", "policies", "out.toml"))
	link(filepath.Join(home, "gone.toml"), filepath.Join(home, ".gemini", "policies", "dangling.toml"))
	link(filepath.Join(home, "somedir"), filepath.Join(home, ".gemini", "policies", "dir.toml"))

	write(filepath.Join(home, "bin", "ok.sh"), "ok")
	link(filepath.Join(home, "somedir"), filepath.Join(home, "bin", "dir.sh"))
	link(filepath.Join(home, "gone.sh"), filepath.Join(home, "bin", "dangling.sh"))
	write(filepath.Join(outside, "x.sh"), "x")
	link(filepath.Join(outside, "x.sh"), filepath.Join(home, "bin", "out.sh"))
	scripts := []string{"ok.sh", "dir.sh", "dangling.sh", "out.sh"}
	wantStatus := []string{model.AgentConfigScriptHashed, model.AgentConfigScriptNotRegularFile, model.AgentConfigScriptMissing, model.AgentConfigScriptOutsideAllowedRoots}
	if runtime.GOOS != model.PlatformWindows {
		pipe := filepath.Join(home, "pipe")
		if _, _, code, err := executor.NewReal().RunWithTimeout(t.Context(), 10*time.Second, "mkfifo", pipe); err != nil || code != 0 {
			t.Fatalf("mkfifo: %d %v", code, err)
		}
		link(pipe, filepath.Join(home, "bin", "fifo.sh"))
		scripts, wantStatus = append(scripts, "fifo.sh"), append(wantStatus, model.AgentConfigScriptNotRegularFile)
	}
	var handlers []string
	for _, name := range scripts {
		handlers = append(handlers, `{"command": "~/bin/`+name+`"}`)
	}
	write(filepath.Join(home, ".claude", "settings.json"), `{"hooks": {"E": [{"hooks": [`+strings.Join(handlers, ",")+`]}]}}`)

	inside, linked := filepath.Join(home, "repos", "widgets"), filepath.Join(home, "repos", "linked")
	write(filepath.Join(inside, ".git", "config"), "[remote \"origin\"]\n\turl = https://git.example.com/test-org/widgets.git\n")
	write(filepath.Join(outside, "linked.git", "config"), "[remote \"origin\"]\n\turl = https://git.example.com/test-org/linked.git\n")
	write(filepath.Join(linked, ".git"), "gitdir: "+filepath.Join(outside, "linked.git")+"\n")
	for _, p := range []string{inside, linked} {
		write(filepath.Join(p, ".claude", "settings.json"), `{"permissions": {"defaultMode": "plan"}}`)
	}

	d := NewSkillsDetector(executor.NewReal()).WithSkipper(tcc.New(home))
	r := &SkillsResult{pendingPlugins: &pluginScan{d: d, home: home, goos: model.PlatformLinux, configProjects: []string{inside, linked}}}
	d.DetectAgentConfig(t.Context(), r)
	if r.AgentConfig == nil {
		t.Fatal("section missing")
	}
	// Only user sources: on macOS the guard refuses the linux /etc paths, which
	// resolve under /private.
	userOnly := func(a model.AgentConfig) model.AgentConfig {
		a.Sources = slices.DeleteFunc(slices.Clone(a.Sources), func(s model.AgentConfigSource) bool { return s.Scope != model.AgentConfigScopeUser })
		return a
	}
	wantSources(t, userOnly(agentOf(t, r.AgentConfig, "codex")), "user file ~/.codex/rules/real.rules read")
	gemini := userOnly(agentOf(t, r.AgentConfig, "gemini-cli"))
	wantSources(t, gemini, "user file ~/.gemini/policies/inside.toml read", "user file ~/.gemini/policies/out.toml read")
	if got := rulesSetting(t, gemini.Sources[0]); got.Value != sha256Hex([]byte("policy")) {
		t.Errorf("linked policy inside home = %+v", got)
	}
	if got := rulesSetting(t, gemini.Sources[1]); !reflect.DeepEqual(got, model.AgentConfigSetting{Key: "policy_sha256"}) {
		t.Errorf("linked policy outside home = %+v, want the key alone", got)
	}

	claude := agentOf(t, r.AgentConfig, "claude-code")
	hooks := sourceAt(t, claude, "~/.claude/settings.json").Hooks
	for i, name := range scripts {
		if h := hooks[i]; h.ScriptPath != "~/bin/"+name || h.ScriptStatus != wantStatus[i] {
			t.Errorf("%s script = %q %s, want %s", name, h.ScriptPath, h.ScriptStatus, wantStatus[i])
		}
	}
	if got := sourceAt(t, claude, "~/repos/widgets/.claude/settings.json").GitRemoteURL; got != "https://git.example.com/test-org/widgets.git" {
		t.Errorf("remote = %q", got)
	}
	if got := sourceAt(t, claude, "~/repos/linked/.claude/settings.json").GitRemoteURL; got != "" {
		t.Errorf("remote through a git folder outside the readable folders = %q", got)
	}
}

func TestAgentConfig_WindsurfHooks(t *testing.T) {
	f := newConfigFixture(model.PlatformLinux)
	f.home = t.TempDir()
	f.m.SetHomeDir(f.home)
	f.fs.addFile(filepath.Join(f.home, ".config", "devin", "config.json"), `{"other":true}`)
	for _, a := range f.run(t).Agents {
		if a.Agent == "windsurf" {
			t.Fatal("hookless user config produced an agent")
		}
	}
	direct := `{"hooks":{"pre_run_command":[{"command":"echo widgets"}]}}`
	group := `{"PreToolUse":[{"matcher":"exec","hooks":[{"type":"command","command":"echo widgets"}]}]}`
	windsurfManaged := filepath.Join("/etc/windsurf", "hooks.json")
	devinManaged := filepath.Join("/etc/devin", "hooks.json")
	f.fs.addFile(windsurfManaged, direct)
	f.fs.addFile(devinManaged, group)
	f.fs.addFile(filepath.Join(f.home, ".config", "devin", "config.json"), "{// hooks\n\"hooks\":"+group+"}")
	projects := filepath.Join(f.home, "repos")
	f.fs.addFile(filepath.Join(projects, "widgets", ".devin", "hooks.v1.json"), group)
	f.fs.addFile(filepath.Join(projects, "other", ".windsurf", "hooks.json"), direct)
	f.fs.commit()
	d := NewSkillsDetector(f.m)
	r := d.DetectSkills(t.Context(), nil, []string{projects})
	d.DetectAgentConfig(t.Context(), &r)
	a := agentOf(t, r.AgentConfig, "windsurf")
	for _, path := range []string{windsurfManaged, devinManaged} {
		if src := sourceAt(t, a, path); src.Scope != model.AgentConfigScopeManaged {
			t.Fatalf("%s scope = %q", path, src.Scope)
		}
	}
	if len(a.Sources) != 5 {
		t.Fatal(sourceList(a))
	}
	for _, s := range a.Sources {
		if len(s.Hooks) != 1 || s.Hooks[0].CommandDisplay != "echo widgets" {
			t.Fatal(s)
		}
		if strings.Contains(s.Path, "devin") {
			if s.Hooks[0].Event != "PreToolUse" || s.Hooks[0].Matcher != "exec" {
				t.Fatal(s)
			}
		} else if s.Hooks[0].Event != "pre_run_command" {
			t.Fatal(s)
		}
	}
}
