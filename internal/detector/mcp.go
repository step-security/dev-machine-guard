package detector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/tailscale/hujson"

	"github.com/step-security/dev-machine-guard/internal/aiagents/redact"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

type mcpConfigSpec struct {
	SourceName      string
	ConfigPath      string // macOS/Unix path (~/... expanded)
	WinConfigPath   string // Windows path (%ENVVAR%/... expanded); empty means same as ConfigPath
	LinuxConfigPath string // Linux path (~/... expanded); empty means same as ConfigPath
	Vendor          string
}

var mcpConfigDefinitions = []mcpConfigSpec{
	{"claude_desktop", "~/Library/Application Support/Claude/claude_desktop_config.json", "%APPDATA%/Claude/claude_desktop_config.json", "~/.config/Claude/claude_desktop_config.json", "Anthropic"},
	{"claude_code", "~/.claude/settings.json", "", "", "Anthropic"},
	{"claude_code", "~/.claude.json", "", "", "Anthropic"},
	{"cursor", "~/.cursor/mcp.json", "", "", "Cursor"},
	{"kiro", "~/.kiro/settings/mcp.json", "", "", "Amazon"},
	{"windsurf_user", "~/Library/Application Support/Devin/User/mcp.json", "%APPDATA%/Devin/User/mcp.json", "~/.config/Devin/User/mcp.json", "Codeium"},
	{"windsurf", "~/.codeium/windsurf/mcp_config.json", "", "", "Codeium"},
	{"antigravity", "~/.gemini/config/mcp_config.json", "", "", "Google"},
	{"antigravity", "~/.gemini/antigravity/mcp_config.json", "", "", "Google"},
	{"gemini", "~/.gemini/settings.json", "", "", "Google"},
	// Devin CLI and Devin Desktop share this file.
	{"devin", "~/.config/devin/mcp_config.json", "%APPDATA%/devin/mcp_config.json", "", "Cognition"},
	{"zed", "~/.config/zed/settings.json", "", "", "Zed"},
	{"open_interpreter", "~/.openinterpreter/config.toml", "", "", "OpenSource"},
	{"codex", "~/.codex/config.toml", "", "", "OpenAI"},
	{"copilot", "~/.copilot/mcp-config.json", "", "", "GitHub"},
	// VS Code and VS Code-based editors keep user-level MCP servers in
	// <app-config>/User/mcp.json. These are targeted reads; on macOS the path
	// is under ~/Library, which the discovery walk deliberately never enters.
	{"vscode", "~/Library/Application Support/Code/User/mcp.json", "%APPDATA%/Code/User/mcp.json", "~/.config/Code/User/mcp.json", "Microsoft"},
	{"vscode_insiders", "~/Library/Application Support/Code - Insiders/User/mcp.json", "%APPDATA%/Code - Insiders/User/mcp.json", "~/.config/Code - Insiders/User/mcp.json", "Microsoft"},
	{"cursor_user", "~/Library/Application Support/Cursor/User/mcp.json", "%APPDATA%/Cursor/User/mcp.json", "~/.config/Cursor/User/mcp.json", "Cursor"},
	{"windsurf_user", "~/Library/Application Support/Windsurf/User/mcp.json", "%APPDATA%/Windsurf/User/mcp.json", "~/.config/Windsurf/User/mcp.json", "Codeium"},
	{"vscodium", "~/Library/Application Support/VSCodium/User/mcp.json", "%APPDATA%/VSCodium/User/mcp.json", "~/.config/VSCodium/User/mcp.json", "VSCodium"},
	// OpenCode uses the same ~/.config/opencode layout on every platform, so the
	// Windows and Linux fields stay empty and resolveConfigPath expands
	// ConfigPath against the resolved home. Both spellings are accepted by the
	// tool, so both are listed.
	{"opencode", "~/.config/opencode/opencode.json", "", "", "OpenCode"},
	{"opencode", "~/.config/opencode/opencode.jsonc", "", "", "OpenCode"},
}

// MCPDetector collects MCP configuration files.
type MCPDetector struct {
	exec    executor.Executor
	skipper *tcc.Skipper
	piEnv   executor.Executor
	piDir   string           // Pi's agent directory, resolved during discovery
	auth    *MCPAuthResolver // sign-in status per server; nil leaves it unset
}

func NewMCPDetector(exec executor.Executor) *MCPDetector {
	return &MCPDetector{exec: exec}
}

// WithSkipper attaches a TCC skipper so the discovery walk skips
// macOS-protected directories. A nil skipper is a no-op. Returns the detector
// for chaining.
func (d *MCPDetector) WithSkipper(s *tcc.Skipper) *MCPDetector {
	d.skipper = s
	return d
}

// WithPiEnvironment resolves Pi's agent directory from exec's environment,
// which can see the scanned user's PI_CODING_AGENT_DIR when this process
// cannot. Other sources keep the detector's own executor.
func (d *MCPDetector) WithPiEnvironment(exec executor.Executor) *MCPDetector {
	d.piEnv = exec
	return d
}

// WithAuth reports, for each server of an enterprise config, what its client
// stores about signing in. Returns the detector for chaining.
func (d *MCPDetector) WithAuth(r *MCPAuthResolver) *MCPDetector {
	d.auth = r
	return d
}

// piRoot is Pi's agent directory, or its default when an override cannot be
// resolved.
func (d *MCPDetector) piRoot(homeDir string) string {
	env := d.piEnv
	if env == nil {
		env = d.exec
	}
	root, _ := piAgentRoot(env, homeDir)
	return root
}

// Detect returns the MCP config locations found on the host as community-mode
// MCPConfig structs (path, source, and vendor only). It does not read config
// content — DetectEnterprise does that. The enterprise parameter is unused and
// kept only for call-site compatibility.
func (d *MCPDetector) Detect(ctx context.Context, userIdentity string, searchDirs []string, enterprise bool) []model.MCPConfig {
	homeDir := getHomeDir(d.exec)
	var results []model.MCPConfig
	for _, loc := range d.allConfigLocations(ctx, homeDir, searchDirs) {
		results = append(results, model.MCPConfig{
			ConfigSource: loc.SourceName,
			ConfigPath:   loc.ConfigPath,
			Vendor:       loc.Vendor,
		})
	}
	return results
}

// DetectEnterprise returns enterprise-mode MCP configs with base64 content.
func (d *MCPDetector) DetectEnterprise(ctx context.Context, searchDirs []string) []model.MCPConfigEnterprise {
	homeDir := getHomeDir(d.exec)
	var results []model.MCPConfigEnterprise

	for _, loc := range d.allConfigLocations(ctx, homeDir, searchDirs) {
		reader := d.exec
		if loc.SourceName == "codex" || loc.SourceName == "open_interpreter" || loc.SourceName == model.AgentCopilot || loc.SourceName == "pi" || loc.SourceName == "pi_project" || isPiMCPPath(loc.ConfigPath, d.piDir) || isCopilotProjectMCP(loc.ConfigPath) {
			roots := []string{filepath.Dir(loc.ConfigPath)}
			if isCopilotProjectMCP(loc.ConfigPath) {
				project := filepath.Dir(loc.ConfigPath)
				if filepath.Base(project) == ".github" {
					project = filepath.Dir(project)
				}
				roots = append(roots, homeDir, project)
				roots = append(roots, searchDirs...)
			}
			reader = reader.GuardedFiles(roots, func(path string) string {
				if d.skipper.WithinProtected(path) {
					return "tcc_protected"
				}
				return ""
			}, maxJSONConfigBytes)
		}
		if d.skipper.SkipCloudPath(loc.ConfigPath) {
			continue
		}
		content, err := reader.ReadFile(loc.ConfigPath)
		if err != nil || len(content) == 0 {
			continue
		}

		// Extract only MCP-relevant fields from supported formats.
		// If filtering fails, omit content
		// to avoid leaking secrets like env vars and auth headers.
		var contentBase64 string
		if filtered, ok := d.filterMCPContent(loc.SourceName, loc.ConfigPath, content); ok {
			contentBase64 = base64.StdEncoding.EncodeToString(filtered)
		}

		config := model.MCPConfigEnterprise{
			ConfigSource:        loc.SourceName,
			ConfigPath:          loc.ConfigPath,
			Vendor:              loc.Vendor,
			ConfigContentBase64: contentBase64,
		}
		// Without content the backend has no server to attach a status to.
		if contentBase64 != "" {
			config.ServerAuth = d.serverAuth(ctx, loc.SourceName, loc.ConfigPath, content)
		}
		results = append(results, config)
	}

	return results
}

// authSource is the source whose client stores answer for a config file. A
// walked Pi file, OpenCode project config or Copilot .github/mcp.json keeps its
// discovered label in the inventory, but its servers still sign in through that
// client. A walked .mcp.json stays unresolved: Claude and Copilot both read it.
func (d *MCPDetector) authSource(source, configPath string) string {
	if source != "discovered_mcp" {
		return source
	}
	switch {
	case isPiMCPPath(configPath, d.piDir):
		return "pi"
	case isOpenCodeConfigPath(configPath):
		return "opencode"
	case filepath.Base(configPath) == "mcp.json" && filepath.Base(filepath.Dir(configPath)) == ".github":
		return "copilot_project"
	}
	return source
}

// serverAuth resolves the statuses for one config file. A walked
// .github/mcp.json keeps the generic filter, so it can hold entries Copilot
// would not load; only the entries Copilot loads answer from its store. The
// Copilot filter only picks the names: its output drops the headers and env
// the static rules read.
func (d *MCPDetector) serverAuth(ctx context.Context, source, configPath string, content []byte) []model.MCPServerAuth {
	client := d.authSource(source, configPath)
	if client != "copilot_project" || client == source {
		return d.auth.resolveConfig(ctx, client, configPath, content)
	}
	auth := d.auth.resolveConfig(ctx, source, configPath, content)
	filtered, ok := filterCopilotMCP(content, true)
	var loaded struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	}
	if !ok || json.Unmarshal(filtered, &loaded) != nil {
		return auth
	}
	copilot := map[string]model.MCPServerAuth{}
	for _, a := range d.auth.resolveConfig(ctx, client, configPath, content) {
		if _, ok := loaded.MCPServers[a.ServerName]; ok {
			copilot[a.ServerName] = a
		}
	}
	for i, a := range auth {
		if c, ok := copilot[a.ServerName]; ok {
			auth[i] = c
		}
	}
	return auth
}

// discoverProjectMCPConfigs finds .mcp.json files in Claude Code's recorded projects.
func (d *MCPDetector) discoverProjectMCPConfigs() []mcpConfigSpec {
	var specs []mcpConfigSpec
	seen := make(map[string]bool)

	for _, projectPath := range discoverClaudeProjects(d.exec) {
		mcpPath := filepath.Join(projectPath, ".mcp.json")
		if seen[mcpPath] {
			continue
		}
		seen[mcpPath] = true

		if !d.exec.FileExists(mcpPath) {
			continue
		}

		specs = append(specs, mcpConfigSpec{
			SourceName: "project_mcp",
			ConfigPath: mcpPath,
			Vendor:     "Project",
		})
	}

	return specs
}

// resolveConfigPath returns the appropriate config path for the current platform.
func (d *MCPDetector) resolveConfigPath(spec mcpConfigSpec, homeDir string) string {
	if spec.SourceName == model.AgentCopilot {
		return filepath.Join(copilotConfigRoot(d.exec, homeDir), "mcp-config.json")
	}
	if spec.SourceName == "codex" {
		if root := d.exec.Getenv("CODEX_HOME"); filepath.IsAbs(root) {
			return filepath.Join(root, "config.toml")
		}
	}
	if spec.SourceName == "open_interpreter" {
		return filepath.Join(openInterpreterHome(d.exec, homeDir), "config.toml")
	}
	if spec.SourceName == "claude_code" && spec.ConfigPath == "~/.claude.json" {
		return claudeGlobalConfigPath(d.exec, homeDir)
	}
	if d.exec.GOOS() == model.PlatformWindows && spec.WinConfigPath != "" {
		return resolveEnvPath(d.exec, spec.WinConfigPath)
	}
	if d.exec.GOOS() != model.PlatformDarwin && spec.LinuxConfigPath != "" {
		return expandTilde(spec.LinuxConfigPath, homeDir)
	}
	return expandTilde(spec.ConfigPath, homeDir)
}

// filterMCPContent extracts MCP-relevant fields from a config file.
// Returns the filtered content and true on success, or nil and false if
// filtering failed (to avoid leaking secrets from raw fallback).
func (d *MCPDetector) filterMCPContent(sourceName, configPath string, content []byte) ([]byte, bool) {
	// Windows PowerShell 5.1 writes a BOM that neither parser accepts.
	content = bytes.TrimPrefix(content, utf8BOM)
	if isCodexTOML(sourceName, configPath) {
		var config struct {
			Servers map[string]any `toml:"mcp_servers"`
		}
		if toml.Unmarshal(content, &config) != nil || config.Servers == nil {
			return nil, false
		}
		raw, err := json.Marshal(config.Servers)
		if err != nil {
			return nil, false
		}
		filtered := filterServerFields(raw)
		if filtered == nil {
			return nil, false
		}
		out, err := toml.Marshal(map[string]any{"mcp_servers": filtered})
		return out, err == nil
	}
	if !strings.HasSuffix(configPath, ".json") && !strings.HasSuffix(configPath, ".jsonc") {
		return nil, false // Non-JSON formats cannot be safely filtered
	}

	if sourceName == model.AgentCopilot || sourceName == "copilot_project" {
		return filterCopilotMCP(content, sourceName != model.AgentCopilot)
	}

	// Pi's own files may start with a BOM and carry per-server enabled flags;
	// walked copies keep their label but get the same filter.
	if (sourceName == "pi" || sourceName == "pi_project" || sourceName == "discovered_mcp") && isPiMCPPath(configPath, d.piDir) {
		return filterPiMCP(content)
	}

	jsonInput := content

	// Zed and Gemini CLI accept comments in their settings.
	if sourceName == "zed" || sourceName == "gemini" {
		jsonInput = stripJSONCComments(jsonInput)
	}

	// OpenCode accepts JSONC under either spelling, and its own documented
	// examples carry trailing commas as well as comments. stripJSONCComments
	// removes the comments but leaves the commas, which json.Unmarshal then
	// rejects — dropping the content and losing the servers. hujson handles
	// both, and is already this repo's front door for real-world JSONC.
	if sourceName == "kiro" || isOpenCodeConfigPath(configPath) || isCopilotProjectMCP(configPath) {
		standard, err := hujson.Standardize(jsonInput)
		if err != nil {
			return nil, false
		}
		jsonInput = standard
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(jsonInput, &raw); err != nil {
		return nil, false // Can't parse; don't return raw content
	}

	if isCopilotProjectMCP(configPath) && raw["mcpServers"] == nil && raw["context_servers"] == nil && raw["servers"] == nil && raw["mcp"] == nil {
		return filterCopilotMCP(jsonInput, true)
	}

	filtered := d.extractMCPServers(raw)
	projectServers, _ := filtered["mcpServers"].(map[string]any)
	if isCopilotProjectMCP(configPath) && raw["mcpServers"] != nil && projectServers == nil {
		if data, ok := filterCopilotMCP(jsonInput, false); ok {
			var recovered map[string]any
			if json.Unmarshal(data, &recovered) == nil {
				if filtered == nil {
					filtered = make(map[string]any)
				}
				filtered["mcpServers"] = recovered["mcpServers"]
			}
		}
	}
	if filtered == nil {
		return nil, false // No MCP servers found
	}

	out, err := json.Marshal(filtered)
	if err != nil {
		return nil, false
	}
	return out, true
}

// isOpenCodeConfigPath reports whether a path is an OpenCode config, in either
// spelling. It tests the basename rather than the whole path on purpose: a
// substring test would relabel an ordinary .mcp.json as OpenCode merely because
// some ancestor directory is named "opencode" — a checkout of the tool itself,
// say — while claiming nothing the basename does not already name.
func isOpenCodeConfigPath(configPath string) bool {
	switch strings.ToLower(filepath.Base(configPath)) {
	case "opencode.json", "opencode.jsonc":
		return true
	}
	return false
}

// extractMCPServers extracts mcpServers/context_servers/servers/mcp, keeping only command/args/serverUrl/url.
// Also handles Claude Code's project-scoped mcpServers nested under projects → <path> → mcpServers.
func (d *MCPDetector) extractMCPServers(raw map[string]json.RawMessage) map[string]any {
	result := make(map[string]any)
	found := false

	// Try mcpServers (Cursor, Claude Desktop)
	if servers, ok := raw["mcpServers"]; ok {
		result["mcpServers"] = filterServerFields(servers)
		found = true
	}
	// Try context_servers (Zed)
	if servers, ok := raw["context_servers"]; ok {
		result["context_servers"] = filterServerFields(servers)
		found = true
	}
	// Try servers (VS Code mcp.json)
	if servers, ok := raw["servers"]; ok {
		result["servers"] = filterServerFields(servers)
		found = true
	}
	// Try mcp (OpenCode), entries tagged local or remote. The vendor's own key
	// is preserved on the wire: this pipeline filters fields, it never rewrites
	// another vendor's schema into mcpServers.
	//
	// Unlike the keys above, "mcp" is an ordinary enough word to show up as a
	// scalar flag in a config that keeps its real servers elsewhere. Emitting a
	// null for it would make the backend reject the whole document and drop the
	// valid mcpServers sitting beside it, so a value that isn't a map of servers
	// is skipped rather than emitted empty.
	if servers, ok := raw["mcp"]; ok {
		if filtered := filterServerFields(openCodeServers(servers)); filtered != nil {
			result["mcp"] = filtered
			found = true
		}
	}
	// Try project-scoped mcpServers (Claude Code ~/.claude.json)
	// Structure: { "projects": { "<path>": { "mcpServers": { ... } } } }
	if projectsRaw, ok := raw["projects"]; ok {
		filteredProjects := filterProjectScopedMCPServers(projectsRaw)
		if filteredProjects != nil {
			result["projects"] = filteredProjects
			found = true
		}
	}

	if !found {
		return nil
	}
	return result
}

// filterProjectScopedMCPServers extracts mcpServers from each project in the projects map.
// Returns only projects that have mcpServers, with server fields filtered.
func filterProjectScopedMCPServers(projectsRaw json.RawMessage) map[string]any {
	var projects map[string]map[string]json.RawMessage
	if err := json.Unmarshal(projectsRaw, &projects); err != nil {
		return nil
	}

	filtered := make(map[string]any)
	for path, projectConfig := range projects {
		serversRaw, ok := projectConfig["mcpServers"]
		if !ok {
			continue
		}
		serverFields := filterServerFields(serversRaw)
		if len(serverFields) > 0 {
			filtered[path] = map[string]any{"mcpServers": serverFields}
		}
	}

	if len(filtered) == 0 {
		return nil
	}
	return filtered
}

// filterServerFields keeps only command, args, serverUrl, url from each server
// entry. env and headers are dropped outright since those are the fields
// vendors document for credentials. But command/args/url/serverUrl are
// real-world credential locations too (a bearer token or API key in a query
// string, an --api-key flag baked into args), so the kept values still pass
// through redact.Value before being uploaded.
//
// An entry that is not an object is not a server and is skipped on its own.
// A map whose entries are all such values is not a server map, so it gives nil.
func filterServerFields(serversRaw json.RawMessage) map[string]any {
	var servers map[string]json.RawMessage
	if err := json.Unmarshal(serversRaw, &servers); err != nil {
		return nil
	}

	result := make(map[string]any)
	allowedKeys := map[string]bool{"command": true, "args": true, "serverUrl": true, "url": true}

	for name, raw := range servers {
		var serverConfig map[string]any
		if json.Unmarshal(raw, &serverConfig) != nil {
			continue
		}
		filtered := make(map[string]any)
		for k, v := range serverConfig {
			if allowedKeys[k] {
				filtered[k] = redact.Value(v)
			}
		}
		_, hasURL := serverConfig["url"]
		_, hasServerURL := serverConfig["serverUrl"]
		if u, ok := liftedServerURL(serverConfig); ok && !hasURL && !hasServerURL {
			filtered["url"] = redact.Value(u)
		}
		result[name] = filtered
	}
	if len(servers) > 0 && len(result) == 0 {
		return nil
	}
	return result
}

// liftedServerURL is the URL of a server that declares it under another name:
// Gemini CLI's httpUrl, else Cline's nested transport.url.
func liftedServerURL(server map[string]any) (any, bool) {
	if u, ok := server["httpUrl"]; ok {
		return u, true
	}
	transport, _ := server["transport"].(map[string]any)
	u, ok := transport["url"]
	return u, ok
}

// openCodeServers is the server map of an mcp value: OpenCode 2.x nests it
// under servers, 1.x keeps the servers directly under mcp. A 1.x server can
// itself be named servers; every 1.x entry carries a string type, a 2.x
// server map does not.
func openCodeServers(mcp json.RawMessage) json.RawMessage {
	var fields map[string]json.RawMessage
	if json.Unmarshal(mcp, &fields) != nil {
		return mcp
	}
	var servers map[string]json.RawMessage
	if json.Unmarshal(fields["servers"], &servers) != nil || servers == nil {
		return mcp
	}
	var entryType string
	if json.Unmarshal(servers["type"], &entryType) == nil && entryType != "" {
		return mcp
	}
	return fields["servers"]
}

// isCodexTOML reports a config in Codex's TOML format: Codex's own and Open
// Interpreter's, a Codex fork.
func isCodexTOML(sourceName, configPath string) bool {
	return (sourceName == "codex" || sourceName == "open_interpreter") && strings.HasSuffix(configPath, ".toml")
}

// openInterpreterHome is Open Interpreter's root: an absolute
// INTERPRETER_HOME, else ~/.openinterpreter. It does not read CODEX_HOME.
func openInterpreterHome(exec executor.Executor, home string) string {
	if root := exec.Getenv("INTERPRETER_HOME"); filepath.IsAbs(root) {
		return root
	}
	return filepath.Join(home, ".openinterpreter")
}

// stripJSONCComments removes // and /* */ comments from JSONC content,
// respecting quoted strings (won't strip // inside "https://...").
func stripJSONCComments(input []byte) []byte {
	var out []byte
	i := 0
	for i < len(input) {
		// Skip over strings — don't modify content inside quotes
		if input[i] == '"' {
			out = append(out, input[i])
			i++
			for i < len(input) {
				out = append(out, input[i])
				if input[i] == '\\' && i+1 < len(input) {
					i++
					out = append(out, input[i])
				} else if input[i] == '"' {
					break
				}
				i++
			}
			i++
			continue
		}
		// Block comment
		if i+1 < len(input) && input[i] == '/' && input[i+1] == '*' {
			i += 2
			for i+1 < len(input) && (input[i] != '*' || input[i+1] != '/') {
				i++
			}
			i += 2 // skip */
			continue
		}
		// Line comment
		if i+1 < len(input) && input[i] == '/' && input[i+1] == '/' {
			i += 2
			for i < len(input) && input[i] != '\n' {
				i++
			}
			continue
		}
		out = append(out, input[i])
		i++
	}
	return out
}

// isCopilotProjectMCP limits bare-map parsing to documented project files.
func isCopilotProjectMCP(file string) bool {
	return filepath.Base(file) == ".mcp.json" || filepath.Base(file) == "mcp.json" && filepath.Base(filepath.Dir(file)) == ".github"
}

func filterCopilotMCP(content []byte, allowBare bool) ([]byte, bool) {
	data, err := hujson.Standardize(content)
	var doc map[string]json.RawMessage
	if err != nil || json.Unmarshal(data, &doc) != nil || doc == nil {
		return nil, false
	}
	var servers map[string]json.RawMessage
	if raw, ok := doc["mcpServers"]; ok {
		if json.Unmarshal(raw, &servers) != nil || servers == nil {
			return nil, false
		}
	} else if allowBare {
		servers = doc
	} else {
		return nil, false
	}
	filtered := map[string]any{}
	for _, name := range sortedMapKeys(servers) {
		if !validCopilotMCP(servers[name]) {
			continue
		}
		one, _ := json.Marshal(map[string]json.RawMessage{name: servers[name]})
		for key, value := range filterServerFields(one) {
			filtered[key] = value
		}
	}
	out, err := json.Marshal(map[string]any{"mcpServers": filtered})
	return out, err == nil
}

func validCopilotMCP(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	typ := ""
	if raw, ok := fields["type"]; ok && !decodePortableValue(raw, &typ) {
		return false
	}
	switch typ {
	case "", "local", "stdio":
		if command := jsonString(fields["command"]); command != "" {
			if args, ok := fields["args"]; ok {
				var values []string
				if !decodePortableValue(args, &values) {
					return false
				}
			}
			return true
		}
		return typ == "" && jsonString(fields["url"]) != ""
	case "http", "streamable-http", "sse":
		return jsonString(fields["url"]) != ""
	default:
		return false
	}
}
