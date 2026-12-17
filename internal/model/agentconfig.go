package model

// AI agent configuration wire types. Each settings source an agent reads is
// reported with the allowlisted posture keys and the hooks written in it. The
// scan reports file contents only: it never says whether a hook runs, whether a
// source is trusted, or which of several values the agent applies.

// Source scopes.
const (
	AgentConfigScopeManaged = "managed"
	AgentConfigScopeUser    = "user"
	AgentConfigScopeProject = "project"
)

// Source channels: how the agent receives the source.
const (
	AgentConfigChannelFile            = "file"
	AgentConfigChannelMacOSProfile    = "macos_profile"
	AgentConfigChannelWindowsRegistry = "windows_registry"
)

// Source states. An unreadable source exists but could not be read or parsed;
// its settings and hooks are empty.
const (
	AgentConfigStateRead       = "read"
	AgentConfigStateUnreadable = "unreadable"
)

// Partial scan reasons: why an agent's sources may be incomplete.
const (
	AgentConfigPartialProjectLimit = "project_limit" // project discovery or the project list was cut
	AgentConfigPartialSizeLimit    = "size_limit"    // sources, hooks or encoded size over the cap
	AgentConfigPartialTimeLimit    = "time_limit"    // the read budget ran out before every source was read
)

// Hook entry kinds. A command setting is a settings key whose value is a
// command the agent runs, such as an API key helper or a status line.
const (
	AgentConfigHookKindHook           = "hook"
	AgentConfigHookKindCommandSetting = "command_setting"
)

// Script statuses: what happened to the script file a command runs.
const (
	AgentConfigScriptHashed              = "hashed"
	AgentConfigScriptMissing             = "missing"
	AgentConfigScriptTooLarge            = "too_large"
	AgentConfigScriptNotRegularFile      = "not_regular_file"
	AgentConfigScriptOutsideAllowedRoots = "outside_allowed_roots" // not read: outside the folders the scan may read
	AgentConfigScriptUnreadable          = "unreadable"            // includes protected folders and the read budget
)

// AgentConfigScan lists, per AI coding agent, the settings sources found on
// the device with the posture keys and hooks written in them. It reports file
// contents only: it does not say whether a hook runs or which value applies.
type AgentConfigScan struct {
	ProjectsFound   int           `json:"projects_found"`   // project folders found before the cap
	ProjectsScanned int           `json:"projects_scanned"` // project folders read
	Agents          []AgentConfig `json:"agents"`
}

// AgentCount is the number of agents reported; zero for a nil scan.
func (s *AgentConfigScan) AgentCount() int {
	if s == nil {
		return 0
	}
	return len(s.Agents)
}

type AgentConfig struct {
	Agent              string              `json:"agent"`
	PartialScan        bool                `json:"partial_scan"`
	PartialScanReasons []string            `json:"partial_scan_reasons"` // sorted; [] when not partial
	Sources            []AgentConfigSource `json:"sources"`
}

type AgentConfigSource struct {
	Scope            string               `json:"scope"`                        // managed | user | project
	Channel          string               `json:"channel"`                      // file | macos_profile | windows_registry
	Path             string               `json:"path"`                         // home folder shown as ~
	State            string               `json:"state"`                        // read | unreadable
	ProjectPath      string               `json:"project_path,omitempty"`       // project sources: the project root
	GitRemoteURL     string               `json:"git_remote_url,omitempty"`     // project sources: origin URL without user info
	SourceModifiedAt int64                `json:"source_modified_at,omitempty"` // file and plist channels, Unix seconds
	Settings         []AgentConfigSetting `json:"settings"`
	Hooks            []AgentConfigHook    `json:"hooks"`
}

// AgentConfigSetting holds one allowlisted key as written. Scalars use Value;
// lists and objects use Values.
type AgentConfigSetting struct {
	Key       string   `json:"key"`
	Value     string   `json:"value,omitempty"`
	Values    []string `json:"values,omitempty"`
	ValuesCut bool     `json:"values_cut,omitempty"` // more than 50 entries; the rest are not sent
}

type AgentConfigHook struct {
	Kind           string `json:"kind"` // hook | command_setting
	Event          string `json:"event"`
	Matcher        string `json:"matcher"`
	HandlerType    string `json:"handler_type"` // lower-cased, [a-z0-9_]: command, http, mcp_tool, prompt, agent, ...
	CommandDisplay string `json:"command_display"`
	CommandSHA256  string `json:"command_sha256"` // of the redacted text before the display cut
	// The script file the command runs, when one can be named. Its hash never
	// enters CommandSHA256.
	ScriptPath      string `json:"script_path,omitempty"`
	ScriptSHA256    string `json:"script_sha256,omitempty"`     // only when hashed
	ScriptSizeBytes int64  `json:"script_size_bytes,omitempty"` // hashed or too_large
	ScriptStatus    string `json:"script_status,omitempty"`
}
