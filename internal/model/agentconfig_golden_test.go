package model

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Shared wire fixture with Agent API.
const agentConfigGoldenPath = "testdata/agent_config_v1_golden.json"

type agentConfigGolden struct {
	AgentConfig *AgentConfigScan `json:"agent_config"`
}

func loadAgentConfigGolden(t *testing.T) ([]byte, *AgentConfigScan) {
	t.Helper()
	raw, err := os.ReadFile(agentConfigGoldenPath)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	var doc agentConfigGolden
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("golden payload does not fit the model: %v", err)
	}
	if doc.AgentConfig == nil {
		t.Fatal("golden has no agent_config")
	}
	return raw, doc.AgentConfig
}

func TestAgentConfigGolden_RoundTripsWithNoDroppedField(t *testing.T) {
	raw, scan := loadAgentConfigGolden(t)
	encoded, err := json.Marshal(agentConfigGolden{AgentConfig: scan})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if got, want := decodeGeneric(t, encoded), decodeGeneric(t, raw); !reflect.DeepEqual(got, want) {
		t.Errorf("round trip changed the payload\n got: %s\nwant: %s", encoded, raw)
	}
}

func TestAgentConfigGolden_CoversTheVocabulary(t *testing.T) {
	_, scan := loadAgentConfigGolden(t)
	seen := map[string]bool{}
	for _, a := range scan.Agents {
		seen["agent:"+a.Agent] = true
		if !a.PartialScan {
			seen["complete"] = true
		}
		for _, r := range a.PartialScanReasons {
			seen["reason:"+r] = true
		}
		if len(a.PartialScanReasons) > 1 {
			seen["two reasons"] = true
		}
		if len(a.Sources) == 0 {
			seen["no sources"] = true
		}
		for _, s := range a.Sources {
			seen["scope:"+s.Scope], seen["channel:"+s.Channel], seen["state:"+s.State] = true, true, true
			seen[s.Scope+" "+s.State] = true
			if s.ProjectPath != "" {
				seen["project path"] = true
			}
			if s.GitRemoteURL != "" {
				seen["git remote"] = true
			}
			if s.SourceModifiedAt != 0 {
				seen["modified"] = true
			}
			for _, set := range s.Settings {
				if set.Value == "" && len(set.Values) == 0 {
					seen["key only"] = true
				}
				if set.ValuesCut {
					seen["values cut"] = true
				}
				if set.Key == "rules_sha256" || set.Key == "policy_sha256" {
					seen["rules file"] = true
				}
			}
			for _, h := range s.Hooks {
				seen["handler:"+h.HandlerType], seen["kind:"+h.Kind] = true, true
				if h.ScriptStatus != "" {
					seen["script:"+h.ScriptStatus] = true
				}
			}
		}
	}
	for _, want := range []string{
		"agent:claude-code", "agent:codex", "agent:cursor", "agent:gemini-cli", "agent:github-copilot", "agent:windsurf",
		"scope:" + AgentConfigScopeManaged, "scope:" + AgentConfigScopeUser, "scope:" + AgentConfigScopeProject,
		"channel:" + AgentConfigChannelFile, "channel:" + AgentConfigChannelMacOSProfile, "channel:" + AgentConfigChannelWindowsRegistry,
		"state:" + AgentConfigStateRead, "state:" + AgentConfigStateUnreadable,
		"handler:command", "handler:http", "handler:prompt", "no sources", "key only", "values cut",
		"kind:" + AgentConfigHookKindHook, "kind:" + AgentConfigHookKindCommandSetting,
		"project " + AgentConfigStateUnreadable, "complete", "two reasons",
		"reason:" + AgentConfigPartialProjectLimit, "reason:" + AgentConfigPartialSizeLimit, "reason:" + AgentConfigPartialTimeLimit,
		"project path", "git remote", "modified", "rules file",
		"script:" + AgentConfigScriptHashed, "script:" + AgentConfigScriptMissing, "script:" + AgentConfigScriptTooLarge,
		"script:" + AgentConfigScriptNotRegularFile, "script:" + AgentConfigScriptOutsideAllowedRoots, "script:" + AgentConfigScriptUnreadable,
	} {
		if !seen[want] {
			t.Errorf("golden does not cover %s", want)
		}
	}
}

var (
	handlerTypeRE = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
	sha256HexRE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	loginRE       = regexp.MustCompile(`(?i)/Users/|/home/|C:\\\\Users\\\\`)
)

// The invariants the reader guarantees and the backend relies on.
func TestAgentConfigGolden_Invariants(t *testing.T) {
	raw, scan := loadAgentConfigGolden(t)
	if strings.Contains(string(raw), "null") {
		t.Error("golden holds a null list")
	}
	if loginRE.Match(raw) {
		t.Error("golden holds a home folder")
	}
	if scan.ProjectsScanned > scan.ProjectsFound {
		t.Errorf("projects scanned %d over found %d", scan.ProjectsScanned, scan.ProjectsFound)
	}
	reasons := []string{AgentConfigPartialProjectLimit, AgentConfigPartialSizeLimit, AgentConfigPartialTimeLimit}
	statuses := []string{AgentConfigScriptHashed, AgentConfigScriptMissing, AgentConfigScriptTooLarge,
		AgentConfigScriptNotRegularFile, AgentConfigScriptOutsideAllowedRoots, AgentConfigScriptUnreadable}
	rank := map[string]int{AgentConfigScopeManaged: 0, AgentConfigScopeUser: 1, AgentConfigScopeProject: 2}
	if !slices.IsSortedFunc(scan.Agents, func(a, b AgentConfig) int { return strings.Compare(a.Agent, b.Agent) }) {
		t.Error("agents not sorted")
	}
	for _, a := range scan.Agents {
		if a.PartialScan != (len(a.PartialScanReasons) > 0) || !slices.IsSorted(a.PartialScanReasons) ||
			len(slices.Compact(slices.Clone(a.PartialScanReasons))) != len(a.PartialScanReasons) {
			t.Errorf("%s: partial=%v reasons=%q", a.Agent, a.PartialScan, a.PartialScanReasons)
		}
		for _, r := range a.PartialScanReasons {
			if !slices.Contains(reasons, r) {
				t.Errorf("%s: unknown reason %q", a.Agent, r)
			}
		}
		hooks := 0
		if len(a.Sources) > 250 {
			t.Errorf("%s: %d sources", a.Agent, len(a.Sources))
		}
		for i, s := range a.Sources {
			if i > 0 {
				p := a.Sources[i-1]
				if rank[p.Scope] > rank[s.Scope] || rank[p.Scope] == rank[s.Scope] && p.Path > s.Path {
					t.Errorf("%s: %s before %s", a.Agent, p.Path, s.Path)
				}
			}
			if len(s.Path) > 1024 || len(s.ProjectPath) > 1024 || len(s.GitRemoteURL) > 512 {
				t.Errorf("%s: path over the cap", a.Agent)
			}
			if project := s.Scope == AgentConfigScopeProject; project != (s.ProjectPath != "") || !project && s.GitRemoteURL != "" {
				t.Errorf("%s: %s project fields %q %q", a.Agent, s.Path, s.ProjectPath, s.GitRemoteURL)
			}
			if s.SourceModifiedAt < 0 || s.Channel == AgentConfigChannelWindowsRegistry && s.SourceModifiedAt != 0 {
				t.Errorf("%s: %s modified at %d", a.Agent, s.Path, s.SourceModifiedAt)
			}
			if s.State == AgentConfigStateUnreadable && len(s.Settings)+len(s.Hooks) != 0 {
				t.Errorf("%s: unreadable source with content", a.Agent)
			}
			for _, set := range s.Settings {
				if len(set.Value) > 256 || len(set.Values) > 50 || set.ValuesCut && len(set.Values) != 50 {
					t.Errorf("%s: setting %s over the cap", a.Agent, set.Key)
				}
				if (set.Key == "rules_sha256" || set.Key == "policy_sha256") && set.Value != "" && !sha256HexRE.MatchString(set.Value) {
					t.Errorf("%s: %s = %q", a.Agent, set.Key, set.Value)
				}
			}
			hooks += len(s.Hooks)
			for _, h := range s.Hooks {
				if !handlerTypeRE.MatchString(h.HandlerType) || !sha256HexRE.MatchString(h.CommandSHA256) {
					t.Errorf("%s: hook %+v", a.Agent, h)
				}
				switch h.Kind {
				case AgentConfigHookKindHook:
				case AgentConfigHookKindCommandSetting:
					if h.Matcher != "" || h.HandlerType != "command" {
						t.Errorf("%s: command setting %+v", a.Agent, h)
					}
				default:
					t.Errorf("%s: unknown hook kind %q", a.Agent, h.Kind)
				}
				if len(h.Event) > 256 || len(h.Matcher) > 256 || len(h.CommandDisplay) > 256 || len(h.ScriptPath) > 1024 {
					t.Errorf("%s: hook field over the cap", a.Agent)
				}
				hashed := h.ScriptStatus == AgentConfigScriptHashed
				if h.ScriptStatus != "" && (h.HandlerType != "command" || !slices.Contains(statuses, h.ScriptStatus)) ||
					(h.ScriptPath == "") != (h.ScriptStatus == "") || hashed != sha256HexRE.MatchString(h.ScriptSHA256) ||
					h.ScriptSHA256 != "" && !hashed || h.ScriptSizeBytes != 0 && !hashed && h.ScriptStatus != AgentConfigScriptTooLarge {
					t.Errorf("%s: script fields %+v", a.Agent, h)
				}
				sum := sha256.Sum256([]byte(h.CommandDisplay))
				if len(h.CommandDisplay) < 256 && h.CommandSHA256 != hex.EncodeToString(sum[:]) {
					t.Errorf("%s: hash of %q does not match", a.Agent, h.CommandDisplay)
				}
			}
		}
		if hooks > 100 {
			t.Errorf("%s: %d hooks", a.Agent, hooks)
		}
	}
}

func TestIDESettingsGolden(t *testing.T) {
	raw, err := os.ReadFile("testdata/ide_settings_v1_golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		IDEs []IDE `json:"ide_installations"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.IDEs) != 3 {
		t.Fatal("missing IDE rows")
	}
	for _, ide := range doc.IDEs {
		s := ide.Settings
		if s == nil || s.Values == nil || s.Policies == nil || s.TrustedFolders == nil {
			t.Fatalf("missing settings fields for %s", ide.IDEType)
		}
	}
	var encoded bytes.Buffer
	enc := json.NewEncoder(&encoded)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(encoded.Bytes(), raw) {
		t.Fatalf("IDE golden differs from encoded JSON:\n%s", encoded.Bytes())
	}
}
