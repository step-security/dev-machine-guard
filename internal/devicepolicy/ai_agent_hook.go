package devicepolicy

import (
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
	maxHookInput    = 5 << 20
	maxHookState    = 4 << 20
	maxActivityFile = 64 << 10
	// maxActivityCount is the largest integer a JSON number holds exactly.
	maxActivityCount = 1<<53 - 1
	// activityLockWait stays far below the hook's own timeout.
	activityLockWait = time.Second

	activityFilename = "agent-activity.json"

	policyDenyResponse = `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Blocked by your organization’s MCP policy."}}` + "\n"
)

// RunPolicyHook decides one MCP call before a client runs it, from the stored
// signed policy alone: no network, no subprocess, no logging. A pass prints
// nothing, so the client's own permission checks still apply. Anything that
// cannot be decided is denied.
func RunPolicyHook(stdin io.Reader, stdout io.Writer, args []string) (code int) {
	deny := func() int {
		if _, err := io.WriteString(stdout, policyDenyResponse); err != nil {
			return 2 // both clients treat 2 as a block
		}
		return 0
	}
	defer func() {
		if recover() != nil {
			code = deny()
		}
	}()
	data, err := io.ReadAll(io.LimitReader(stdin, maxHookInput+1))
	if err != nil || len(data) > maxHookInput || len(args) != 1 {
		return deny()
	}
	call, ok := parseHookCall(data)
	if !ok || call.event == "" || call.event == "PreToolUse" && call.tool == "" {
		return deny()
	}
	if call.event != "PreToolUse" || !strings.HasPrefix(call.tool, "mcp__") {
		return 0
	}
	target := args[0]
	state, policy := storedPolicy(target)
	if policy == nil {
		return deny()
	}
	if policy.Clear {
		return 0
	}
	server, tool, ok := call.identify(target)
	if target == TargetCodex {
		server = state.registeredName(server)
	}
	passed := ok && policy.Rules.admits(target, server, tool)
	if policy.Rules.Reporting == aiReportingCounts {
		_ = countDecision(target, policy.GrantID, passed)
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
	if target == TargetClaudeCode {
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
		if mcpLabel(TargetCodex, name) == label {
			return name
		}
	}
	return label
}

// storedPolicy loads and re-verifies the last accepted policy for this account,
// nil when there is none that can be trusted.
func storedPolicy(target string) (*aiAgentState, *aiPolicy) {
	path := CachePath()
	if path == "" {
		return nil, nil
	}
	data, err := readSharedFile(path, maxHookState)
	if err != nil {
		return nil, nil
	}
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
		return nil, errors.New("devicepolicy: unusable file")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = errors.New("devicepolicy: unusable file")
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
	GrantID string `json:"grant_id"`
	AIAgentCounts
}

// updateActivity runs fn on the totals under their own short lock and replaces
// the file when fn reports a change. lost is true when the file was there but
// unusable, so earlier decisions may be missing.
func updateActivity(fn func(f *activityFile, lost bool) (changed bool)) error {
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
		release, err := lockOrSkip(waitForStateLock(lock, path, activityLockWait))
		if err != nil {
			return err
		}
		defer release()
	}
	var f activityFile
	data, err := readSharedFile(path, maxActivityFile)
	lost := err != nil && !errors.Is(err, os.ErrNotExist)
	if err == nil && (json.Unmarshal(data, &f) != nil || f.SchemaVersion != 1) {
		lost = true
	}
	if lost || f.Targets == nil {
		f = activityFile{SchemaVersion: 1, Targets: map[string]*activityCount{}}
	}
	for target := range f.Targets {
		// Impossible or missing totals are dropped, and start again as incomplete.
		raw := gjson.GetBytes(data, "targets."+target)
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

// countDecision adds one decision to the current grant's totals. The grant is
// read again under the lock, so a call that started before a removal cannot
// bring the removed totals back.
func countDecision(target, grant string, passed bool) error {
	return updateActivity(func(f *activityFile, _ bool) bool {
		_, p := storedPolicy(target)
		if p == nil || p.Clear || p.GrantID != grant || p.Rules.Reporting != aiReportingCounts {
			return false
		}
		c := f.Targets[target]
		if c == nil || c.GrantID != grant {
			c = &activityCount{GrantID: grant, AIAgentCounts: AIAgentCounts{Incomplete: true}}
			f.Targets[target] = c
		}
		n := &c.Denied
		if passed {
			n = &c.Passed
		}
		if *n >= maxActivityCount {
			c.Incomplete = true
		} else {
			*n++
		}
		return true
	})
}

// activityCounts returns the totals for a grant, starting them when the grant
// is new. Totals that should exist and do not are restarted as incomplete.
func activityCounts(target, grant string, newGrant bool) (*AIAgentCounts, error) {
	var out AIAgentCounts
	err := updateActivity(func(f *activityFile, lost bool) bool {
		c := f.Targets[target]
		known := c != nil && c.GrantID == grant
		if !known {
			c = &activityCount{GrantID: grant, AIAgentCounts: AIAgentCounts{Incomplete: lost || !newGrant}}
			f.Targets[target] = c
		}
		out = c.AIAgentCounts
		return !known
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// purgeActivity drops a client's totals, and the file with the last of them.
func purgeActivity(target string) error {
	statePath := CachePath()
	if statePath == "" {
		return errNoHomeDir
	}
	path := filepath.Join(filepath.Dir(statePath), activityFilename)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return updateActivity(func(f *activityFile, lost bool) bool {
		_, known := f.Targets[target]
		delete(f.Targets, target)
		if len(f.Targets) == 0 {
			return os.Remove(path) != nil
		}
		return known || lost
	})
}
