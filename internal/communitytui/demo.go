package communitytui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
)

// DemoEnv runs the screens on a made-up scan: nothing is read from this
// machine, nothing is sent, and no browser is opened. Values:
//
//	1           the normal case
//	scanfail    the scan fails
//	offline     the dashboard cannot be reached
//	expired     the sign-in expires
//	uploadfail  sign-in works, the upload fails
//	managed     a company manages the machine
//	blocked     a company manages the machine and does not allow the scan
const DemoEnv = "DMG_TUI_DEMO"

func demoMode() string { return os.Getenv(DemoEnv) }

// demoHome is the home folder in the sample data.
func demoHome() string {
	switch runtime.GOOS {
	case "linux":
		return "/home/alice"
	case "windows":
		return `C:\Users\alice`
	}
	return "/Users/alice"
}

var demoFound = []progress.StepEvent{
	{Label: "ides", Count: 3}, {Label: "ai_tools", Count: 5}, {Label: "mcp_configs", Count: 8}, {Label: "ide_extensions", Count: 20},
	{Label: "runtimes", Count: 21}, {Label: "agent_skills", Count: 911, Min: true}, {Label: "agent_plugins", Count: 13},
	{Label: "credentials", Count: 8},
}

// demoCollect stands in for scan.CollectInStages. The part after the first
// look takes long enough to sign in before it ends.
func demoCollect(mode string, log *progress.Logger, early func(*model.ScanResult) bool) (*model.ScanResult, error) {
	for _, f := range demoFound {
		time.Sleep(350 * time.Millisecond)
		log.Found(f.Label, f.Count, f.Min)
	}
	if mode == "scanfail" {
		return nil, errors.New("open " + filepath.Join(demoHome(), ".config") + ": permission denied")
	}
	if early(demoResult()) {
		time.Sleep(12 * time.Second)
	}
	return demoResult(), nil
}

// demoAPI stands in for the dashboard: the person signs in and types the
// code three seconds after the session is created.
type demoAPI struct {
	mode    string
	created time.Time
}

func demoClient(mode string) *client {
	return &client{api: "https://app.example.com", id: "demo", code: "K7P-4QX", page: "https://app.example.com/me/device?scan=demo", demo: &demoAPI{mode: mode}}
}

func (d *demoAPI) do(method, path string, out any) error {
	time.Sleep(200 * time.Millisecond)
	switch {
	case path == "/v1/device-scans/check":
		return json.Unmarshal([]byte(fmt.Sprintf(`{"allowed":%t}`, d.mode != "blocked")), out)
	case path == "/v1/device-scans":
		if d.mode == "offline" {
			return errors.New("dial tcp: lookup app.example.com: no such host")
		}
		d.created = time.Now()
		return json.Unmarshal([]byte(`{"id":"demo","code":"K7P-4QX","page_url":"https://app.example.com/me/device?scan=demo"}`), out)
	case method == http.MethodDelete:
		return nil
	case strings.HasSuffix(path, "/complete"):
		time.Sleep(800 * time.Millisecond)
		if d.mode == "uploadfail" {
			return errors.New("service unavailable (HTTP 503)")
		}
		return nil
	}
	if time.Since(d.created) < 3*time.Second {
		return json.Unmarshal([]byte(`{"status":"created"}`), out)
	}
	if d.mode == "expired" {
		return errSessionGone
	}
	return json.Unmarshal([]byte(`{"status":"claimed","account":"alice@example.com"}`), out)
}

func demoResult() *model.ScanResult {
	r := &model.ScanResult{Device: model.Device{Hostname: "alice-laptop", Platform: runtime.GOOS, OSVersion: "27.0"}}
	for _, t := range [][3]string{
		{"Claude Code", "Anthropic", "2.1.0"}, {"Codex", "OpenAI", "0.90.0"}, {"Cursor Agent", "Cursor", "2.4.1"},
		{"GitHub Copilot CLI", "GitHub", "1.8.0"}, {"Gemini CLI", "Google", "0.31.0"},
	} {
		r.AIAgentsAndTools = append(r.AIAgentsAndTools, model.AITool{Name: t[0], Vendor: t[1], Version: t[2], Type: "cli_tool"})
	}
	for _, t := range [][3]string{{"vscode", "Microsoft", "1.118.0"}, {"cursor", "Cursor", "2.4.1"}, {"goland", "JetBrains", "2026.3"}} {
		r.IDEInstallations = append(r.IDEInstallations, model.IDE{IDEType: t[0], Vendor: t[1], Version: t[2], IsInstalled: true})
	}
	for i := 1; i <= 20; i++ {
		ide := "vscode"
		if i > 12 {
			ide = "cursor"
		}
		r.IDEExtensions = append(r.IDEExtensions, model.Extension{
			ID: fmt.Sprintf("example.extension-%02d", i), Name: fmt.Sprintf("extension-%02d", i),
			Publisher: "example", Version: fmt.Sprintf("1.%d.0", i), IDEType: ide, Source: "user_installed"})
	}
	for _, s := range []string{"claude_desktop", "claude_code", "cursor", "vscode", "codex", "gemini_cli", "windsurf", "zed"} {
		r.MCPConfigs = append(r.MCPConfigs, model.MCPConfig{ConfigSource: s, ConfigPath: filepath.Join(demoHome(), "."+s, "mcp.json"), Vendor: "example"})
	}
	r.AgentSkillScan = &model.AgentSkillScanInfo{SkillsFound: 911, Truncated: true}
	for i := range 911 {
		agent := []string{"claude-code", "codex", "shared"}[i%3]
		r.AgentSkills = append(r.AgentSkills, model.AgentSkill{SkillName: fmt.Sprintf("example-skill-%03d", i+1), Agent: agent})
	}
	plugins := model.AgentPluginContext{Agent: "claude-code"}
	for i := range 13 {
		plugins.Plugins = append(plugins.Plugins, model.PluginObservation{Name: fmt.Sprintf("example-plugin-%02d", i+1)})
	}
	r.AgentPlugins = &model.AgentPlugins{Contexts: []model.AgentPluginContext{plugins}}
	r.RuntimeScan = &model.RuntimeScanResult{RuntimesCount: 21}
	for i := range 21 {
		name := []string{"node", "python", "go"}[i%3]
		r.RuntimeScan.Runtimes = append(r.RuntimeScan.Runtimes, model.RuntimeInstall{Runtime: name, Version: fmt.Sprintf("%d.%d.0", 20+i%3, i), Source: "brew"})
	}
	r.Summary = model.Summary{
		AIAgentsAndToolsCount: 5, IDEInstallationsCount: 3, IDEExtensionsCount: 20, MCPConfigsCount: 8,
		AgentSkillsCount: 911, AgentPluginsCount: 13, RuntimesCount: 21,
	}
	return r
}
