package devicepolicy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/tidwall/gjson"

	"github.com/step-security/dev-machine-guard/internal/detector"
	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
)

const (
	userPromptExpansionEvent = "UserPromptExpansion"
	maxSkillNames            = 128
)

var skillName = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")

func validSkillNames(names []string, limit int) bool {
	if len(names) == 0 || len(names) > limit {
		return false
	}
	for i, name := range names {
		if !skillName.MatchString(name) || i > 0 && names[i-1] >= name {
			return false
		}
	}
	return true
}

func skillDenial(event string) string {
	if event == userPromptExpansionEvent {
		return `{"decision":"block","reason":"Blocked by your organization’s skill policy."}` + "\n"
	}
	return `{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Blocked by your organization’s skill policy."}}` + "\n"
}

// The client can supply prompts and arguments even to a scoped command hook.
// Keep only the selected identity, and never open the transcript or manifest.
func allowSkillEvent(stdin io.Reader, event string) bool {
	data, err := io.ReadAll(io.LimitReader(stdin, maxHookInput+1))
	if err != nil || len(data) > maxHookInput || !gjson.ValidBytes(data) {
		return false
	}
	root := gjson.ParseBytes(data)
	if got, ok := stringMember(root, "hook_event_name"); !ok || got != event {
		return false
	}
	var name string
	var ok bool
	count := true
	switch event {
	case userPromptExpansionEvent:
		kind, valid := stringMember(root, "expansion_type")
		if !valid {
			return false
		}
		if kind == "mcp_prompt" {
			return true
		}
		if kind != "slash_command" {
			return false
		}
		name, ok = stringMember(root, "command_name")
	case preToolUseEvent:
		tool, valid := stringMember(root, "tool_name")
		input, unique := member(root, "tool_input")
		if !valid || !unique || !input.IsObject() {
			return false
		}
		switch tool {
		case "Skill":
			name, ok = stringMember(input, "skill")
		case "Read":
			path, valid := stringMember(input, "file_path")
			if !valid || !filepath.IsAbs(path) {
				return false
			}
			// macOS and Windows usually ignore case, so a path can reach the same
			// manifest in a different case than the rule.
			path = configaudit.GoPathKey(runtime.GOOS, path)
			manifest := configaudit.GoPathKey(runtime.GOOS, "SKILL.md")
			dir := filepath.Dir(path)
			skills := filepath.Dir(dir)
			if filepath.Base(path) != manifest || filepath.Base(skills) != "skills" || filepath.Base(filepath.Dir(skills)) != ".claude" {
				return true
			}
			name, ok, count = filepath.Base(dir), true, false
		default:
			return true
		}
	default:
		return false
	}
	if !ok || name == "" {
		return false
	}
	snapshot, err := readSharedFile(CachePath(), maxHookState)
	if err != nil {
		return false
	}
	state, p := storedPolicy(TargetClaudeSkills, snapshot)
	if p == nil {
		return false
	}
	if p.Clear {
		return true
	}
	// Only a blocklist names denials directly. An allowlist is resolved at scan time.
	allowed := !slices.Contains(state.SkillNames, name) && (p.Rules.Mode != aiModeBlock || !slices.Contains(p.Rules.Skills, name))
	if count && state.canCount(p) {
		_ = countDecision(p.Target, p.GrantID, allowed, snapshot)
	}
	return allowed
}

func skillReadRule(name string) string {
	return "Read(//**/.claude/skills/" + name + "/SKILL.md)"
}

func skillHandler(exe, event, matcher, condition string) string {
	h := map[string]any{"type": "command", "command": exe, "args": []string{HookVerb, TargetClaudeSkills, event}, "timeout": policyHookTimeout, "onFailure": "block"}
	if condition != "" {
		h["if"] = condition
	}
	group, _ := json.Marshal(map[string]any{"matcher": matcher, "hooks": []any{h}})
	return string(group)
}

// Only recognize an exact group we emit, even when a settings receipt was lost.
func isSkillHandler(group, event, exe string) bool {
	item := gjson.Parse(group)
	cmd := item.Get("hooks.0.command").String()
	if cmd == "" || exe != "" && exe != cmd {
		return false
	}
	matcher := item.Get("matcher").String()
	condition := item.Get("hooks.0.if").String()
	switch {
	case event == preToolUseEvent && matcher == "^Skill$":
		if condition != "" {
			return false
		}
	case event == preToolUseEvent && matcher == "^Read$":
		name := strings.TrimSuffix(strings.TrimPrefix(condition, "Read(//**/.claude/skills/"), "/SKILL.md)")
		if !skillName.MatchString(name) || condition != skillReadRule(name) {
			return false
		}
	case event == userPromptExpansionEvent:
		names := strings.Split(strings.TrimSuffix(strings.TrimPrefix(matcher, "^("), ")$"), "|")
		if condition != "" || !validSkillNames(names, maxSkillNames) || matcher != expansionMatcher(names) {
			return false
		}
	default:
		return false
	}
	return group == skillHandler(cmd, event, matcher, condition)
}

// Names are confined to the policy alphabet, which excludes regex operators.
func expansionMatcher(names []string) string { return "^(" + strings.Join(names, "|") + ")$" }

func (r *AIAgentReconciler) skillHandlers(names []string) []settingsEdit {
	var edits []settingsEdit
	for _, event := range []string{preToolUseEvent, userPromptExpansionEvent} {
		e := settingsEdit{path: []string{"hooks", event}, owns: func(entry string) bool { return isSkillHandler(entry, event, r.Executable) }}
		if len(names) > 0 {
			if event == userPromptExpansionEvent {
				e.add = []string{skillHandler(r.Executable, event, expansionMatcher(names), "")}
			} else {
				e.add = []string{skillHandler(r.Executable, event, "^Skill$", "")}
				for _, name := range names {
					e.add = append(e.add, skillHandler(r.Executable, event, "^Read$", skillReadRule(name)))
				}
			}
		}
		edits = append(edits, e)
	}
	return edits
}

func (r *AIAgentReconciler) inspectSkillHandlers() (found policyHandlers) {
	file, err := r.openFile(r.handlerFile())
	if err != nil {
		found.unrecorded = r.state != nil && r.state.HookConflict
		return found
	}
	for _, edit := range r.skillHandlers(nil) {
		raw, err := file.doc.get(edit.path)
		if err != nil {
			continue
		}
		groups, err := file.doc.entries(raw)
		if err != nil {
			continue
		}
		for _, group := range groups {
			if edit.owns(group) {
				found.current = true
				continue
			}
			if !isSkillHandler(group, edit.path[1], "") {
				continue
			}
			if r.state != nil && slices.ContainsFunc(r.state.Owned, func(o ownedEdit) bool { return o.at(file.rel, edit.path) && slices.Contains(o.Added, group) }) {
				found.previous = true
			} else {
				found.unrecorded = true
			}
		}
	}
	return found
}

func (r *AIAgentReconciler) applySkills(ctx context.Context, rules *aiRules, version string) bool {
	client := AIClient(r.Target)
	if !detector.VersionAtLeast(version, aiClientFloor[client]) {
		r.fail(aiReasonUnsupportedClient, nil)
		return false
	}
	inv := detector.InspectSkillSources(ctx, r.Exec, r.Skipper, client)
	names, matched := r.resolveSkillNames(rules, inv)
	if err := r.save(func(s *aiAgentState) { s.SkillNames = names }); err != nil {
		r.fail(aiReasonWriteFailed, err)
		return false
	}
	if r.Target == TargetCodexSkills {
		// Codex skill compliance covers only the native settings and reload.
		_, _, err := r.edit(filepath.Join(r.dir, "config.toml"), []settingsEdit{{path: codexSkillPath, add: names}})
		if err != nil {
			r.fail(aiReasonWriteFailed, err)
		}
		if err := r.refreshCodex(ctx); err != nil {
			r.fail(aiReasonReloadUnverified, err)
		}
		return matched
	}
	if inv.HooksOff || inv.ProjectHooksOff {
		r.fail(aiReasonManagedConflict, nil)
	}
	if filepath.Base(r.dir) != ".claude" {
		r.fail(aiReasonUnsupportedSource, nil)
	}
	edits := r.planClaudeSkills(names, inv.HooksOff)
	if _, _, err := r.edit(r.handlerFile(), edits); err != nil {
		r.fail(aiReasonWriteFailed, err)
	}
	return matched
}

func (r *AIAgentReconciler) planClaudeSkills(names []string, hooksOff bool) []settingsEdit {
	var edits []settingsEdit
	var deny []string
	for _, name := range names {
		edits = append(edits, settingsEdit{path: []string{"skillOverrides", name}, replace: func(string) (string, error) { return `"off"`, nil }})
		deny = append(deny, jsonString("Skill("+name+")"), jsonString(skillReadRule(name)))
	}
	edits = append(edits, settingsEdit{path: []string{"permissions", "deny"}, add: deny})
	if !hooksOff {
		edits = append(edits, r.skillHandlers(names)...)
	}
	return edits
}

func (r *AIAgentReconciler) resolveSkillNames(rules *aiRules, inv detector.AgentInventory) ([]string, bool) {
	var names []string
	if rules.Mode == aiModeBlock {
		// Block a listed name even before the skill is installed.
		names = slices.Clone(rules.Skills)
	}
	matched := false
	add := func(name string) {
		if slices.Contains(names, name) {
			return
		}
		if len(names) >= maxSkillNames || !skillName.MatchString(name) {
			r.fail(aiReasonUnsupportedSource, nil)
			return
		}
		names = append(names, name)
	}
	for _, skill := range inv.Skills {
		listed := slices.Contains(rules.Skills, skill.Folder) || slices.Contains(rules.Skills, skill.Name)
		if listed == (rules.Mode == aiModeAllow) {
			continue
		}
		matched = true
		if skill.Uncovered {
			r.fail(aiReasonUnsupportedSource, nil)
		}
		add(skill.Name)
		add(skill.Folder)
	}
	if !inv.Complete {
		r.fail(aiReasonUnsupportedSource, nil)
		// Only a missing source warrants carrying denials between scans.
		// A known but unsupported skill must not keep unrelated names blocked.
		for _, n := range r.state.SkillNames {
			if rules.Mode == aiModeAllow && slices.Contains(rules.Skills, n) {
				continue
			}
			add(n)
		}
	}
	slices.Sort(names)
	return names, matched
}

var errSkillSetting = errors.New("devicepolicy: unsupported skill setting")

func validOverride(value string) bool {
	switch value {
	case `"off"`, `"on"`, `"name-only"`, `"user-invocable-only"`:
		return true
	}
	return false
}

func (e ownedEdit) validSkillEdit(target string) bool {
	if len(e.Path) != 2 {
		return false
	}
	if target == TargetCodexSkills {
		return slices.Equal(e.Path, codexSkillPath) && e.Prior == "" && e.Written == "" && validSkillNames(e.Added, maxSkillNames)
	}
	key := e.Path[1]
	if e.Path[0] == "skillOverrides" {
		return skillName.MatchString(key) && e.Written == `"off"` && (e.Prior == "" || validOverride(e.Prior)) && len(e.Added) == 0
	}
	if e.Written != "" || e.Prior != "" && e.Prior != "[]" || len(e.Added) == 0 {
		return false
	}
	for _, entry := range e.Added {
		if !json.Valid([]byte(entry)) {
			return false
		}
		switch {
		case e.Path[0] == "hooks" && (key == preToolUseEvent || key == userPromptExpansionEvent):
			if !isSkillHandler(entry, key, "") {
				return false
			}
		case e.Path[0] == "permissions" && key == "deny":
			rule := gjson.Parse(entry).String()
			name := strings.TrimSuffix(strings.TrimPrefix(rule, "Skill("), ")")
			if strings.HasPrefix(rule, "Read(") {
				name = strings.TrimSuffix(strings.TrimPrefix(rule, "Read(//**/.claude/skills/"), "/SKILL.md)")
			}
			if !skillName.MatchString(name) || rule != "Skill("+name+")" && rule != skillReadRule(name) {
				return false
			}
		default:
			return false
		}
	}
	return true
}
