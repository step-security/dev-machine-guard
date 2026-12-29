package devicepolicy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tidwall/gjson"

	"github.com/step-security/dev-machine-guard/internal/model"
)

const (
	CategoryAIAgent  = "ai_agent"
	TargetClaudeCode = model.AgentClaudeCode
	TargetCodex      = model.AgentCodex
)

// AIAgentTargets are the clients of the ai_agent category.
var AIAgentTargets = []string{TargetClaudeCode, TargetCodex}

// policyVerificationKeys pins the Ed25519 public keys that may sign an AI agent
// policy, as comma-separated id=base64 pairs. It is set at build time only.
// Empty means this build has no key, so the category is unavailable.
var policyVerificationKeys string

// AIAgentPolicyAvailable reports whether this build can verify a policy.
func AIAgentPolicyAvailable() bool { return policyVerificationKeys != "" }

const (
	aiModeBlock = "blocklist"
	aiModeAllow = "allowlist"

	aiReportingCounts = "counts"
	aiReportingOff    = "off"

	aiClearUnassigned     = "unassigned"
	aiClearConsentRevoked = "consent_revoked"

	maxAIServers    = 64
	maxAIToolGroups = 64
	maxAIToolNames  = 128
	maxAIPayload    = 512 << 10
)

// aiSignedPolicy is the signed object exactly as delivered. The signature
// covers the decoded payload bytes, so the payload is stored and never rebuilt.
type aiSignedPolicy struct {
	KeyID     string `json:"key_id"`
	Payload   string `json:"payload"`
	Signature string `json:"signature"`
}

// aiPolicy is the signed payload: rules to apply, or a clear with a reason.
type aiPolicy struct {
	Version    int      `json:"version"`
	CustomerID string   `json:"customer_id"`
	DeviceID   string   `json:"device_id"`
	UserToken  string   `json:"user_token"`
	Category   string   `json:"category"`
	Target     string   `json:"target"`
	Clear      bool     `json:"clear"`
	IssuedAt   int64    `json:"issued_at"` // Unix milliseconds
	ProfileID  string   `json:"profile_id"`
	PolicyID   string   `json:"policy_id"`
	Hash       string   `json:"hash"`
	GrantID    string   `json:"grant_id"`
	Rules      *aiRules `json:"rules"`
	Reason     string   `json:"reason"`
}

type aiRules struct {
	Version   int           `json:"version"`
	Mode      string        `json:"mode"`
	Servers   []string      `json:"servers"`
	Tools     []aiToolRules `json:"tools"`
	Reporting string        `json:"reporting"`
}

type aiToolRules struct {
	Server string   `json:"server"`
	Mode   string   `json:"mode"`
	Names  []string `json:"names"`
}

var (
	errAIPolicyInvalid = errors.New("devicepolicy: invalid AI agent policy")

	aiFieldRE = regexp.MustCompile(`^[a-z_]+$`)
	aiTokenRE = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
	aiHashRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	// Codex appends a hash to a name when two registrations share a label.
	codexSuffixRE = regexp.MustCompile(`_[0-9a-f]{12}$`)
)

// openAIPolicy decodes a delivered object and opens it.
func openAIPolicy(raw json.RawMessage) (signed aiSignedPolicy, p *aiPolicy, err error) {
	if err = decodeStrict(raw, &signed); err == nil {
		p, err = signed.open()
	}
	return signed, p, err
}

// open authenticates the object against the pinned keys and only then decodes
// and validates the payload.
func (s aiSignedPolicy) open() (*aiPolicy, error) {
	key := verificationKey(s.KeyID)
	payload, err := decodeBase64(s.Payload)
	signature, serr := decodeBase64(s.Signature)
	if key == nil || err != nil || serr != nil || !ed25519.Verify(key, payload, signature) {
		return nil, errAIPolicyInvalid
	}
	p := new(aiPolicy)
	if decodeStrict(payload, p) != nil || !p.valid() {
		return nil, errAIPolicyInvalid
	}
	return p, nil
}

// decodeBase64 accepts only the one standard padded spelling of the bytes. The
// decoder alone also skips line breaks.
func decodeBase64(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errAIPolicyInvalid
	}
	return base64.StdEncoding.Strict().DecodeString(s)
}

func verificationKey(id string) ed25519.PublicKey {
	for pair := range strings.SplitSeq(policyVerificationKeys, ",") {
		name, value, _ := strings.Cut(pair, "=")
		if name == "" || name != id {
			continue
		}
		if key, err := base64.StdEncoding.DecodeString(value); err == nil && len(key) == ed25519.PublicKeySize {
			return key
		}
	}
	return nil
}

// decodeStrict rejects unknown and repeated fields, nulls and trailing data.
// The standard decoder alone accepts repeats, including ones that differ only
// in case.
func decodeStrict(data []byte, out any) error {
	if len(data) > maxAIPayload || !gjson.ValidBytes(data) || !uniqueFields(gjson.ParseBytes(data)) {
		return errAIPolicyInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return errAIPolicyInvalid
	}
	return nil
}

func uniqueFields(v gjson.Result) bool {
	ok := !v.IsObject() || uniqueNames(v)
	v.ForEach(func(_, child gjson.Result) bool {
		ok = ok && child.Type != gjson.Null && (!child.IsObject() && !child.IsArray() || uniqueFields(child))
		return ok
	})
	return ok
}

// routedOnce reports whether a run-config body holds at most one policy, whose
// envelope repeats no field and names exactly the requested category and target.
func routedOnce(body []byte, category, target string) bool {
	if !gjson.ValidBytes(body) {
		return false
	}
	var policy gjson.Result
	found := 0
	gjson.ParseBytes(body).ForEach(func(k, v gjson.Result) bool {
		if strings.EqualFold(k.String(), "policy") {
			policy = v
			found++
		}
		return true
	})
	if found == 0 || found == 1 && policy.Type == gjson.Null {
		return true // no directive
	}
	return found == 1 && policy.IsObject() && uniqueNames(policy) &&
		policy.Get("category").String() == category && policy.Get("target").String() == target
}

// uniqueNames refuses repeated names and any spelling other than lower case,
// which the standard decoder would take for the same field.
func uniqueNames(object gjson.Result) bool {
	seen, ok := map[string]bool{}, true
	object.ForEach(func(k, _ gjson.Result) bool {
		name := k.String()
		ok = aiFieldRE.MatchString(name) && !seen[name]
		seen[name] = true
		return ok
	})
	return ok
}

func (p *aiPolicy) valid() bool {
	if p.Version != 1 || p.IssuedAt <= 0 || p.CustomerID == "" || p.DeviceID == "" || p.UserToken == "" ||
		p.Category != CategoryAIAgent || !slices.Contains(AIAgentTargets, p.Target) {
		return false
	}
	if p.Clear {
		return p.ProfileID == "" && p.PolicyID == "" && p.Hash == "" && p.GrantID == "" && p.Rules == nil &&
			(p.Reason == aiClearUnassigned || p.Reason == aiClearConsentRevoked)
	}
	return p.ProfileID != "" && p.PolicyID != "" && p.GrantID != "" && p.Reason == "" &&
		aiHashRE.MatchString(p.Hash) && p.Rules != nil && p.Rules.valid(p.Target)
}

func (r *aiRules) valid(target string) bool {
	if r.Version != 1 || (r.Mode != aiModeBlock && r.Mode != aiModeAllow) || r.Servers == nil ||
		(r.Reporting != aiReportingCounts && r.Reporting != aiReportingOff) ||
		len(r.Servers) > maxAIServers || len(r.Tools) > maxAIToolGroups ||
		(r.Mode == aiModeBlock && len(r.Servers) == 0 && len(r.Tools) == 0) {
		return false
	}
	// The hook denies a name with Codex's collision suffix, so allowing it is void.
	suffixed := func(name string) bool {
		return target == TargetCodex && codexSuffixRE.MatchString(mcpLabel(target, name))
	}
	listed := map[string]bool{}
	labels := map[string]string{} // label -> the one name that may use it
	for _, s := range r.Servers {
		if !validServerName(target, s) || labels[mcpLabel(target, s)] != "" || r.Mode == aiModeAllow && suffixed(s) {
			return false
		}
		listed[s], labels[mcpLabel(target, s)] = true, s
	}
	names, groups := 0, map[string]bool{}
	for _, g := range r.Tools {
		label := mcpLabel(target, g.Server)
		other := labels[label]
		// A group on a server the list already denies could never apply.
		if !validServerName(target, g.Server) || groups[label] || (other != "" && other != g.Server) ||
			listed[g.Server] != (r.Mode == aiModeAllow) || g.Mode == aiModeAllow && suffixed(g.Server) ||
			(g.Mode != aiModeBlock && (g.Mode != aiModeAllow || target == TargetClaudeCode)) || len(g.Names) == 0 {
			return false
		}
		groups[label] = true
		tools := map[string]bool{}
		for _, n := range g.Names {
			if !validToolName(target, n) || tools[mcpLabel(target, n)] {
				return false
			}
			// An allowed tool must reach the hook under exactly this name.
			if g.Mode == aiModeAllow && (mcpLabel(target, n) != n || strings.Contains(n, "__") || suffixed(n)) {
				return false
			}
			tools[mcpLabel(target, n)] = true
		}
		names += len(g.Names)
	}
	return names <= maxAIToolNames
}

func validServerName(target, name string) bool {
	parts := []string{name}
	if rest, ok := strings.CutPrefix(name, "plugin:"); ok && target == TargetClaudeCode {
		if parts = strings.Split(rest, ":"); len(parts) != 2 {
			return false
		}
	}
	for _, p := range parts {
		if !aiTokenRE.MatchString(p) || strings.Contains(p, "__") {
			return false
		}
	}
	label := mcpLabel(target, name)
	return target != TargetCodex || !strings.Contains(label, "__") && !strings.HasSuffix(label, "_")
}

// validToolName refuses, like validServerName, a Codex name whose label would
// extend the separator: in mcp__a___b nothing tells server "a_" from tool "_b".
func validToolName(target, name string) bool {
	return aiTokenRE.MatchString(name) && (target != TargetCodex || !strings.HasPrefix(mcpLabel(target, name), "_"))
}

// mcpLabel is how a client spells a server or method inside mcp__server__tool.
// Claude Code keeps hyphens. Codex may replace them too, so distinct names can
// share one Codex label.
func mcpLabel(target, name string) string {
	return strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' && target == TargetClaudeCode {
			return c
		}
		return '_'
	}, name)
}

// admitsServer decides a server. An allowance needs the exact name. Claude Code
// always gives it. Codex gives only a label, so there a denial covers every
// name that shares the label.
func (r *aiRules) admitsServer(target, server string) bool {
	if r.Mode == aiModeAllow {
		return slices.Contains(r.Servers, server)
	}
	return !slices.ContainsFunc(r.Servers, func(s string) bool { return sameServer(target, s, server) })
}

func sameServer(target, a, b string) bool {
	return a == b || target == TargetCodex && mcpLabel(target, a) == mcpLabel(target, b)
}

// admits decides one call. The server list wins, then the optional tool list.
func (r *aiRules) admits(target, server, tool string) bool {
	if !r.admitsServer(target, server) {
		return false
	}
	g := r.toolRules(target, server)
	switch {
	case g == nil:
		return true
	case g.Mode == aiModeAllow:
		return slices.Contains(g.Names, tool)
	}
	return !containsLabel(target, g.Names, tool)
}

func (r *aiRules) toolRules(target, server string) *aiToolRules {
	for i := range r.Tools {
		if sameServer(target, r.Tools[i].Server, server) {
			return &r.Tools[i]
		}
	}
	return nil
}

func containsLabel(target string, names []string, name string) bool {
	return slices.ContainsFunc(names, func(n string) bool { return mcpLabel(target, n) == mcpLabel(target, name) })
}

// aiAgentState is one client's record: the last accepted signed object, the
// account it belongs to, and what the agent changed in the client's settings.
type aiAgentState struct {
	Receipt   aiSignedPolicy `json:"receipt"`
	AccountID string         `json:"account_id"`
	Owned     []ownedEdit    `json:"owned,omitempty"`
	// CreatedFiles lists settings files that did not exist before this agent
	// wrote them, relative to the user's home.
	CreatedFiles []string `json:"created_files,omitempty"`
	// Labeled lists registrations whose Codex label differs from their name,
	// matches a server in the rules, and stood for no other registration in the
	// last complete inventory. Codex reports only the label.
	Labeled []string `json:"labeled,omitempty"`
	// ReloadPending is set before a Codex settings change and unset once the
	// running daemon has loaded it.
	ReloadPending bool `json:"reload_pending,omitempty"`
	// OwnershipLost means we found our hook without the record of prior native
	// settings. An existing restriction may belong to the user.
	OwnershipLost bool `json:"ownership_lost,omitempty"`
	// HookConflict suspends counting until the unrecorded hook and disputed totals are gone.
	HookConflict bool `json:"hook_conflict,omitempty"`
	// Cleared is set once cleanup finished and the backend accepted its result.
	Cleared bool `json:"cleared,omitempty"`
}

// policyFor returns the stored policy if it was accepted for this account and
// client and still verifies, else nil.
func (s *aiAgentState) policyFor(account, target string) *aiPolicy {
	if s == nil || s.AccountID != account {
		return nil
	}
	p, err := s.Receipt.open()
	if err != nil || p.Target != target {
		return nil
	}
	return p
}

// updateAIAgentState replaces target's record with what fn returns, under the
// state lock. fn gets nil when there is no record. An unchanged record is not
// written.
func updateAIAgentState(target string, fn func(*aiAgentState) (*aiAgentState, error)) error {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	return withStateLock(func() error {
		f, status, err := readPreparedStateFile()
		switch status {
		case stateUnreadable:
			return err
		case stateFuture:
			return errFutureSchema
		}
		old := f.Categories[CategoryAIAgent].Targets[target].AIAgent
		next, err := fn(old)
		if err != nil || reflect.DeepEqual(old, next) {
			return err
		}
		if f.Categories == nil {
			f.Categories = map[string]AppliedCategoryState{}
		}
		cat := f.Categories[CategoryAIAgent]
		if cat.Targets == nil {
			cat.Targets = map[string]AppliedTargetState{}
		}
		cat.Targets[target] = AppliedTargetState{AIAgent: next, FetchedAt: time.Now().UTC()}
		f.Categories[CategoryAIAgent] = cat
		return persistStateFile(f)
	})
}

// aiStateFolder is the folder of the state file. One that is a link is refused:
// writes and permission changes would land wherever it points.
func aiStateFolder() (string, error) {
	path := CachePath()
	if path == "" {
		return "", errNoHomeDir
	}
	dir := filepath.Dir(path)
	if info, err := os.Lstat(dir); err == nil && !info.IsDir() || err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("devicepolicy: the agent state folder is not a real directory")
	}
	return dir, nil
}

// check reports a record that must not be acted on.
func (s *aiAgentState) check(target string) error {
	if s != nil && (slices.ContainsFunc(s.Owned, func(e ownedEdit) bool { return !e.valid(target) }) ||
		slices.ContainsFunc(s.CreatedFiles, func(rel string) bool { return !isClientFile(target, rel) })) {
		return errors.New("devicepolicy: the record of client settings changes is damaged")
	}
	return nil
}

// readAIAgentState returns the record for target, nil when there is none. A
// state file that exists but cannot be read is an error, never "no record".
func readAIAgentState(target string) (*aiAgentState, error) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	f, status, err := readRepairedStateFile()
	switch status {
	case stateUnreadable:
		return nil, err
	case stateFuture:
		return nil, errFutureSchema
	}
	return f.Categories[CategoryAIAgent].Targets[target].AIAgent, nil
}
