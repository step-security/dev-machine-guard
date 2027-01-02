package devicepolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tidwall/gjson"
)

const (
	hookPolicyProbe  = "--policy-format"
	hookPolicyFormat = "mcp-sha256-v1"
	maxHookInput     = 5 << 20
	maxHookState     = 4 << 20
	maxActivityFile  = 64 << 10
	// maxActivityCount is the largest integer a JSON number holds exactly.
	maxActivityCount = 1<<53 - 1
	// Only the hook is on the client's critical path. Leave scheduled
	// reporting and consent revocation time to wait for other writers.
	hookCountWait    = 25 * time.Millisecond
	activityLockWait = time.Second

	activityFilename = "agent-activity.json"

	policyDenyResponse = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Blocked by your organization’s MCP policy."}}` + "\n"
)

// RunPolicyHook decides one covered operation before a client runs it, from the
// cached policy alone: no network, no subprocess, no logging. A pass prints
// nothing, so the client's own permission checks still apply. Anything that
// cannot be decided is denied.
func RunPolicyHook(stdin io.Reader, stdout io.Writer, args []string) (code int) {
	deny := func() int {
		response := policyDenyResponse
		if len(args) == 2 && args[0] == TargetClaudeSkills {
			response = skillDenial(args[1])
		}
		if _, err := io.WriteString(stdout, response); err != nil {
			return 2 // both clients treat 2 as a block
		}
		return 0
	}
	defer func() {
		if recover() != nil {
			code = deny()
		}
	}()
	if len(args) == 1 && args[0] == hookPolicyProbe {
		if _, err := io.WriteString(stdout, hookPolicyFormat); err != nil {
			return 2
		}
		return 0
	}
	if len(args) == 2 && args[0] == TargetClaudeSkills {
		if !allowSkillEvent(stdin, args[1]) {
			return deny()
		}
		return 0
	}
	if len(args) != 2 || (args[0] != TargetClaudeMCP && args[0] != TargetCodexMCP) {
		return deny()
	}
	if args[1] != preToolUseEvent {
		return 0
	}
	data, err := io.ReadAll(io.LimitReader(stdin, maxHookInput+1))
	if err != nil || len(data) > maxHookInput {
		return deny()
	}
	call, ok := parseHookCall(data)
	if !ok || call.event != args[1] || call.tool == "" {
		return deny()
	}
	if !strings.HasPrefix(call.tool, "mcp__") {
		return 0
	}
	target := args[0]
	path := CachePath()
	if path == "" {
		return deny()
	}
	snapshot, err := readSharedFile(path, maxHookState)
	if err != nil {
		return deny()
	}
	state, policy := storedPolicy(target, snapshot)
	if policy == nil {
		return deny()
	}
	if policy.Clear {
		return 0
	}
	server, tool, ok := call.identify(target)
	if target == TargetCodexMCP {
		server = state.registeredName(server)
	}
	passed := ok && policy.Rules.admits(target, server, tool)
	if state.canCount(policy) {
		_ = countDecision(target, policy.GrantID, passed, snapshot)
	}
	if !passed {
		return deny()
	}
	return 0
}

// hookCall is all that is kept of a hook event.
type hookCall struct {
	event, tool, server string
}

func parseHookCall(data []byte) (c hookCall, ok bool) {
	if !gjson.ValidBytes(data) {
		return c, false
	}
	root := gjson.ParseBytes(data)
	var eventOK, toolOK bool
	c.event, eventOK = stringMember(root, "hook_event_name")
	c.tool, toolOK = stringMember(root, "tool_name")
	server, ok := member(root, "mcp_server")
	if server.Exists() && ok {
		c.server, ok = stringMember(server, "name")
	}
	return c, eventOK && toolOK && ok
}

// member finds an object's member. A repeated one is refused, because clients
// could disagree on which one counts.
func member(obj gjson.Result, name string) (v gjson.Result, ok bool) {
	ok = obj.IsObject()
	obj.ForEach(func(k, m gjson.Result) bool {
		if k.String() == name {
			ok = ok && !v.Exists()
			v = m
		}
		return ok
	})
	return v, ok
}

// stringMember is member for a string, "" when absent. Any other type is refused.
func stringMember(obj gjson.Result, name string) (string, bool) {
	v, ok := member(obj, name)
	return v.String(), ok && (!v.Exists() || v.Type == gjson.String)
}

// identify splits mcp__server__tool. Claude Code also names the registration,
// which must agree with the label. Codex gives only the label, so one that
// could stand for several registrations, or be split in two places, is refused.
func (c hookCall) identify(target string) (server, tool string, ok bool) {
	rest := strings.TrimPrefix(c.tool, "mcp__")
	if target == TargetClaudeMCP {
		label := mcpLabel(target, c.server)
		tool, ok = strings.CutPrefix(rest, label+"__")
		if !ok && strings.HasPrefix(c.server, "claude.ai ") {
			// Account connectors have runs of separators collapsed.
			label = strings.Join(strings.FieldsFunc(label, func(r rune) bool { return r == '_' }), "_")
			tool, ok = strings.CutPrefix(rest, label+"__")
		}
		return c.server, tool, ok && c.server != "" && tool != ""
	}
	server, tool, ok = strings.Cut(rest, "__")
	return server, tool, ok && server != "" && tool != "" && !strings.Contains(tool, "__") && !strings.HasPrefix(tool, "_") &&
		!codexSuffixRE.MatchString(server) && !codexSuffixRE.MatchString(tool)
}

// registeredName returns the one registration a Codex label stands for, or the
// label itself when none was verified.
func (s *aiAgentState) registeredName(label string) string {
	for _, name := range s.Labeled {
		if mcpLabel(TargetCodexMCP, name) == label {
			return name
		}
	}
	return label
}

// storedPolicy verifies the last accepted policy for this account,
// nil when there is none that can be trusted.
func storedPolicy(target string, data []byte) (*aiAgentState, *aiPolicy) {
	var file AppliedStateFile
	if json.Unmarshal(data, &file) != nil || file.SchemaVersion > CacheSchemaVersion {
		return nil, nil
	}
	account, err := currentAccountID()
	if err != nil {
		return nil, nil
	}
	state := file.Categories[CategoryAIAgent].Targets[target].AIAgent
	policy := state.policyFor(account, target)
	if policy == nil {
		return nil, nil
	}
	return state, policy
}

var errUnusableSharedFile = errors.New("devicepolicy: unusable file")

// readSharedFile reads a regular file without following a link at its name and
// without blocking another process from replacing it.
func readSharedFile(path string, limit int64) ([]byte, error) {
	f, err := openSharedFile(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errUnusableSharedFile
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("devicepolicy: file grew during read")
	}
	return data, err
}

// activityFile holds running decision totals: one fixed group per client, never
// a row per call or per day.
type activityFile struct {
	SchemaVersion int                       `json:"schema_version"`
	Targets       map[string]*activityCount `json:"targets"`
}

type activityCount struct {
	GrantID     string          `json:"grant_id"`
	MCPCounts   *DecisionCounts `json:"mcp_counts,omitempty"`
	SkillCounts *DecisionCounts `json:"skill_counts,omitempty"`
}

// totals returns the counters and whether they already existed for this grant.
func (f *activityFile) totals(target, grant string, incomplete bool) (*DecisionCounts, bool) {
	if c := f.Targets[target]; c != nil && c.GrantID == grant {
		if skillTarget(target) && c.SkillCounts != nil {
			return c.SkillCounts, true
		}
		if !skillTarget(target) && c.MCPCounts != nil {
			return c.MCPCounts, true
		}
	}
	totals := &DecisionCounts{Incomplete: incomplete}
	c := &activityCount{GrantID: grant}
	if skillTarget(target) {
		c.SkillCounts = totals
	} else {
		c.MCPCounts = totals
	}
	f.Targets[target] = c
	return totals, false
}

// updateActivity runs fn on the totals under their own short lock and replaces
// the file when fn reports a change. lost is true when the file was there but
// unusable, so earlier decisions may be missing.
func updateActivity(wait time.Duration, fn func(f *activityFile, lost bool) (changed bool)) error {
	dir, err := aiStateFolder()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, activityFilename)
	if stateLockSupported {
		// #nosec G304 -- fixed name beside the state file.
		lock, err := os.OpenFile(path+stateLockSuffix, os.O_CREATE|os.O_RDWR, cacheFileMode)
		if err != nil {
			return err
		}
		release, err := lockOrSkip(waitForStateLock(lock, path, wait))
		if err != nil {
			return err
		}
		defer release()
	}
	var f activityFile
	data, err := readSharedFile(path, maxActivityFile)
	// A read failure can hide recoverable totals for either client.
	lost := errors.Is(err, errUnusableSharedFile)
	if err != nil && !lost && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && (json.Unmarshal(data, &f) != nil || f.SchemaVersion != 1) {
		lost = true
	}
	if lost || f.Targets == nil {
		f = activityFile{SchemaVersion: 1, Targets: map[string]*activityCount{}}
	}
	for target, c := range f.Targets {
		if c == nil || (target != TargetClaudeMCP && target != TargetCodexMCP && target != TargetClaudeSkills) || (c.MCPCounts != nil && c.SkillCounts != nil) {
			delete(f.Targets, target)
			continue
		}
		// Impossible or missing totals are dropped, and start again as incomplete.
		field := "mcp_counts"
		if skillTarget(target) {
			field = "skill_counts"
		}
		raw := gjson.GetBytes(data, "targets."+target+"."+field)
		if !validTotal(raw.Get("passed")) || !validTotal(raw.Get("denied")) || !raw.Get("incomplete").IsBool() {
			delete(f.Targets, target)
		}
	}
	if !fn(&f, lost) {
		return nil
	}
	if data, err = json.Marshal(f); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+activityFilename+".tmp-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(data)
	if err := errors.Join(werr, tmp.Close()); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return nil
}

func validTotal(v gjson.Result) bool {
	return v.Type == gjson.Number && v.Int() >= 0 && v.Int() <= maxActivityCount
}

func (s *aiAgentState) canCount(p *aiPolicy) bool {
	return p != nil && !p.Clear && p.Target != TargetCodexSkills && !s.HookConflict && p.Rules.Reporting == aiReportingCounts
}

// reportingAllowed runs under the activity lock. A hook can reuse the
// exact bytes it verified in this process. A scheduled or manual update
// can race with revocation too, so it checks the grant before writing.
func reportingAllowed(target, grant string, verified []byte) bool {
	current, err := readSharedFile(CachePath(), maxHookState)
	if err != nil {
		return false
	}
	if verified != nil && bytes.Equal(current, verified) {
		return true
	}
	s, p := storedPolicy(target, current)
	return s.canCount(p) && p.GrantID == grant
}

func countDecision(target, grant string, passed bool, snapshot []byte) error {
	return updateActivity(hookCountWait, func(f *activityFile, _ bool) bool {
		if !reportingAllowed(target, grant, snapshot) {
			return false
		}
		totals, _ := f.totals(target, grant, true)
		n := &totals.Denied
		if passed {
			n = &totals.Passed
		}
		if *n >= maxActivityCount {
			totals.Incomplete = true
		} else {
			*n++
		}
		return true
	})
}

// activityCounts returns the totals for a grant, starting them when the grant
// is new. Totals that should exist and do not are restarted as incomplete.
func activityCounts(target, grant string, newGrant bool) (*DecisionCounts, error) {
	var out *DecisionCounts
	err := updateActivity(activityLockWait, func(f *activityFile, lost bool) bool {
		if !reportingAllowed(target, grant, nil) {
			return false
		}
		var known bool
		out, known = f.totals(target, grant, lost || !newGrant)
		return !known
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// purgeActivity drops a client's totals, and the file with the last of them.
func purgeActivity(target string, uninstall bool) error {
	statePath := CachePath()
	if statePath == "" {
		return errNoHomeDir
	}
	path := filepath.Join(filepath.Dir(statePath), activityFilename)
	// The first writer creates the lock before checking consent. If it
	// exists, wait even when the writer hasn't published its totals yet.
	if _, err := os.Lstat(path + stateLockSuffix); errors.Is(err, os.ErrNotExist) {
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return nil
		}
	}
	return updateActivity(activityLockWait, func(f *activityFile, lost bool) bool {
		c, known := f.Targets[target]
		// A later run may have already started a new grant.
		if !uninstall && known && reportingAllowed(target, c.GrantID, nil) {
			return false
		}
		delete(f.Targets, target)
		if len(f.Targets) == 0 {
			err := os.Remove(path)
			return err != nil && !errors.Is(err, os.ErrNotExist)
		}
		return known || lost
	})
}
