package devicepolicy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/tidwall/gjson"

	"github.com/step-security/dev-machine-guard/internal/aiagents/configedit"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/secureuserfile"
)

var errClientFileChanged = errors.New("devicepolicy: client settings changed while being updated")

const aiBackupPrefix = ".dmg-policy-"

// ownedEdit records one change to a client settings file, with just enough to
// undo it. Values are the raw text of the one key, never the rest of the file.
type ownedEdit struct {
	File string   `json:"file"` // relative to the user's home
	Path []string `json:"path"`
	// Added are the list entries this agent put in, as compact JSON.
	Added []string `json:"added,omitempty"`
	// Prior and Written are the value before and after a replacement. Prior is
	// restored exactly while the file still holds Written. A list this agent
	// only added to can hold the user's own commands, so for it Prior says no
	// more than "[]" (there was a list) or "" (there was none).
	Prior   string `json:"prior,omitempty"`
	Written string `json:"written,omitempty"`
	// Created counts the enclosing objects or tables added for this key.
	Created int `json:"created,omitempty"`
}

// valid checks a stored record before anything is changed on its word: only a
// setting this agent edits, in a file of that client under the user's home,
// with values of the kind this agent writes.
func (e ownedEdit) valid(target string) bool {
	if !isClientFile(target, e.File) || e.Created < 0 || e.Created >= len(e.Path) {
		return false
	}
	if skillTarget(target) {
		return e.validSkillEdit(target)
	}
	leaf := e.Path[len(e.Path)-1]
	var entry func(string) bool // recognizes a list entry of this agent
	switch path := strings.Join(e.Path, "\x00"); {
	case strings.HasSuffix(e.File, ".toml"):
		server := len(e.Path) == 3 && e.Path[0] == "mcp_servers" ||
			len(e.Path) == 5 && e.Path[0] == "plugins" && e.Path[2] == "mcp_servers"
		if server && leaf == "disabled_tools" {
			entry = func(s string) bool { return aiTokenRE.MatchString(gjson.Parse(s).String()) }
			break
		}
		return (e.isApproval() || server && leaf != "trusted_hash") && len(e.Added) == 0 &&
			(e.Prior == "" || plainTOML(leaf, e.Prior)) && plainTOML(leaf, e.Written)
	case path == "hooks\x00PreToolUse":
		entry = func(s string) bool { return isPolicyHandler(target, s) }
	case target == TargetClaudeCode && path == "deniedMcpServers":
		entry = func(s string) bool { return s == serverEntry(gjson.Get(s, "serverName").String()) }
	case target == TargetClaudeCode && path == "permissions\x00deny":
		entry = func(s string) bool { return strings.HasPrefix(gjson.Parse(s).String(), "mcp__") }
	default:
		return false
	}
	return e.Written == "" && (e.Prior == "" || e.Prior == "[]") &&
		!slices.ContainsFunc(e.Added, func(s string) bool { return !json.Valid([]byte(s)) || !entry(s) })
}

// isClientFile reports whether rel can be a settings file of target's client.
func isClientFile(target, rel string) bool {
	names := []string{"settings.json"}
	switch target {
	case TargetCodexSkills:
		names = []string{"config.toml"}
	case TargetCodex:
		names = []string{"hooks.json", "config.toml"}
	}
	return filepath.IsLocal(rel) && slices.Contains(names, filepath.Base(rel))
}

var trustedHashRE = regexp.MustCompile(`^["']sha256:[0-9a-f]{64}["']$`)

// plainTOML reports whether raw is a value this agent may store to put back
// later: the expected kind, and nothing a user could have written beside it.
func plainTOML(key, raw string) bool {
	switch key {
	case "enabled":
		return raw == "true" || raw == "false"
	case "trusted_hash":
		return trustedHashRE.MatchString(raw)
	}
	return false
}

func (e ownedEdit) at(file string, path []string) bool {
	return e.File == file && slices.Equal(e.Path, path)
}

// settingsEdit is a wanted change to one key: entries to add to a list, or a
// function from the user's own value to the restricted one.
type settingsEdit struct {
	path    []string
	add     []string
	replace func(base string) (string, error)
	// owns recognizes this agent's own entry when its record was lost.
	owns func(entry string) bool
}

// settingsDoc is one JSON or TOML settings file held in memory.
type settingsDoc struct {
	toml bool
	data []byte
}

func (d *settingsDoc) get(path []string) (string, error) {
	if d.toml {
		return configedit.TOMLKey(d.data, path[:len(path)-1], path[len(path)-1])
	}
	return gjson.GetBytes(d.data, configedit.Path(path...)).Raw, nil
}

func (d *settingsDoc) has(path []string) bool {
	if d.toml {
		var doc map[string]any
		if toml.Unmarshal(d.data, &doc) != nil {
			return false
		}
		for _, p := range path {
			next, ok := doc[p].(map[string]any)
			if !ok {
				return false
			}
			doc = next
		}
		return true
	}
	return gjson.GetBytes(d.data, configedit.Path(path...)).Exists()
}

// missing counts the objects or tables around path that are not there yet.
func (d *settingsDoc) missing(path []string) (n int) {
	for n < len(path)-1 && !d.has(path[:len(path)-1-n]) {
		n++
	}
	return n
}

// set writes raw at path, or deletes the key when raw is empty, together with
// the created parents this leaves empty. On an error nothing changes.
func (d *settingsDoc) set(path []string, raw string, created int) (err error) {
	parent, data := path[:len(path)-1], d.data
	switch {
	case d.toml:
		data, err = configedit.SetTOMLKey(data, parent, path[len(path)-1], raw)
	case raw != "":
		data, err = configedit.SetRaw(data, configedit.Path(path...), raw)
	default:
		data, err = configedit.Delete(data, configedit.Path(path...))
	}
	for i := 0; raw == "" && i < created && err == nil; i++ {
		outer := parent[:len(parent)-i]
		if d.toml {
			data, err = configedit.CutTOMLTable(data, outer)
		} else if left := gjson.GetBytes(data, configedit.Path(outer...)); left.IsObject() && len(left.Map()) == 0 {
			data, err = configedit.Delete(data, configedit.Path(outer...))
		}
	}
	if err == nil {
		d.data = data
	}
	return err
}

// entries returns a raw list's elements as compact JSON.
func (d *settingsDoc) entries(raw string) ([]string, error) {
	var items []any
	if raw != "" {
		var err error
		if d.toml {
			var doc struct {
				V []any `toml:"v"`
			}
			err = toml.Unmarshal([]byte("v = "+raw), &doc)
			items = doc.V
		} else {
			err = json.Unmarshal([]byte(raw), &items)
		}
		if err != nil {
			return nil, errors.New("devicepolicy: client setting is not a list")
		}
	}
	out := make([]string, len(items))
	for i, item := range items {
		b, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		out[i] = string(b)
	}
	return out, nil
}

// addText returns a raw list with entries added at its end, leaving the user's
// own text and comments as they are where it can.
func (d *settingsDoc) addText(raw string, have, add []string) string {
	want := slices.Concat(have, add)
	if raw == "" {
		return configedit.RawArray(want)
	}
	joined := strings.Join(add, ",")
	head := raw[:len(raw)-1]
	body := strings.TrimRight(head, " \t\r\n")
	return d.firstEqual(want, body+","+joined+raw[len(body):], body+joined+raw[len(body):], head+","+joined+"]", head+joined+"]")
}

// cutText is the reverse of addText.
func (d *settingsDoc) cutText(raw string, added, want []string) string {
	joined := strings.Join(added, ",")
	return d.firstEqual(want, strings.Replace(raw, ","+joined, "", 1), strings.Replace(raw, joined, "", 1))
}

// firstEqual returns the first text that parses to exactly want, or a compact
// list when none does.
func (d *settingsDoc) firstEqual(want []string, texts ...string) string {
	for _, text := range texts {
		if got, err := d.entries(text); err == nil && slices.Equal(got, want) {
			return text
		}
	}
	return configedit.RawArray(want)
}

// base returns the user's own value at path: the current one with this agent's
// recorded change taken out.
func (d *settingsDoc) base(current string, owned []ownedEdit, owns func(string) bool) (string, error) {
	var added []string
	hadList := false
	for _, o := range owned {
		if o.Written != "" && current == o.Written {
			return o.Prior, nil
		}
		added = append(added, o.Added...)
		hadList = hadList || o.Prior != ""
	}
	if len(added) == 0 && owns == nil || current == "" {
		return current, nil
	}
	items, err := d.entries(current)
	if err != nil {
		return "", err
	}
	var mine, rest []string
	for _, item := range items {
		if slices.Contains(added, item) || owns != nil && owns(item) {
			mine = append(mine, item)
		} else {
			rest = append(rest, item)
		}
	}
	switch {
	case len(mine) == 0:
		return current, nil
	case len(rest) == 0 && !hadList:
		return "", nil
	}
	return d.cutText(current, mine, rest), nil
}

// apply brings one key to its wanted value and returns the new record, nil when
// the user's own value already satisfies the edit.
func (d *settingsDoc) apply(file string, e settingsEdit, owned []ownedEdit) (*ownedEdit, error) {
	if d.toml && slices.Equal(e.path, codexSkillPath) {
		return d.editSkills(file, e.add, owned)
	}
	current, err := d.get(e.path)
	if err != nil {
		return nil, err
	}
	base, err := d.base(current, owned, e.owns)
	if err != nil {
		return nil, err
	}
	record := &ownedEdit{File: file, Path: e.path, Created: max(createdBy(owned), d.missing(e.path))}
	var next string
	if e.replace != nil {
		if next, err = e.replace(base); err != nil {
			return nil, err
		}
		if leaf := e.path[len(e.path)-1]; next != base && base != "" && !plainTOML(leaf, base) && !(e.path[0] == "skillOverrides" && validOverride(base)) {
			return nil, fmt.Errorf("devicepolicy: %s holds a value that cannot be kept for later", leaf)
		}
		record.Prior, record.Written = base, next
	} else {
		have, err := d.entries(base)
		if err != nil {
			return nil, err
		}
		for _, item := range e.add {
			if !slices.Contains(have, item) && !slices.Contains(record.Added, item) {
				record.Added = append(record.Added, item)
			}
		}
		if base != "" {
			record.Prior = "[]"
		}
		if next = base; len(record.Added) > 0 {
			next = d.addText(base, have, record.Added)
		}
		// Entries already in place keep their position: moving a hook changes
		// the identity a client approved it under.
		now, err := d.entries(current)
		if err != nil {
			return nil, err
		}
		if current != "" && next != "" && sameEntries(now, slices.Concat(have, record.Added)) {
			next = current
		}
	}
	if next != current {
		if err := d.set(e.path, next, record.Created); err != nil {
			return nil, err
		}
	}
	if e.replace != nil && next == base || e.replace == nil && len(record.Added) == 0 {
		return nil, nil
	}
	return record, nil
}

func createdBy(owned []ownedEdit) (n int) {
	for _, o := range owned {
		n = max(n, o.Created)
	}
	return n
}

func sameEntries(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

// revert takes this agent's change out of one key.
func (d *settingsDoc) revert(owned []ownedEdit) error {
	path := owned[0].Path
	if d.toml && slices.Equal(path, codexSkillPath) {
		_, err := d.editSkills("", nil, owned)
		return err
	}
	current, err := d.get(path)
	if err != nil {
		return err
	}
	base, err := d.base(current, owned, nil)
	if err != nil {
		return err
	}
	if base == current {
		return nil // removed or replaced by the user since
	}
	return d.set(path, base, createdBy(owned))
}

// clientFile is a client settings file opened under the user's home.
type clientFile struct {
	*secureuserfile.File
	rel     string
	doc     settingsDoc
	source  []byte
	existed bool
}

func openClientFile(home *secureuserfile.Home, path string) (*clientFile, error) {
	rel, err := filepath.Rel(home.Path(), path)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("devicepolicy: client settings are outside the user home: %w", secureuserfile.ErrTargetUnusable)
	}
	f, err := home.Open(rel, aiBackupPrefix, secureuserfile.MaxBytes)
	if err != nil {
		return nil, err
	}
	f.SharedWithOtherWriters()
	f.WithoutBackups()
	c := &clientFile{File: f, rel: rel}
	return c, c.load()
}

func (c *clientFile) load() (err error) {
	present, err := c.ParentPresent()
	if err != nil {
		return err
	}
	c.source, c.existed = nil, false
	if present {
		if c.source, c.existed, _, err = c.Read(); err != nil {
			return err
		}
	}
	c.doc = settingsDoc{toml: strings.HasSuffix(c.rel, ".toml"), data: bytes.Clone(c.source)}
	if c.doc.toml {
		c.doc.data = stripUTF8BOM(c.doc.data)
	} else {
		c.doc.data, err = configedit.NormalizeJSONObject(c.doc.data)
	}
	return err
}

// update applies edits to the document in memory, reverts recorded changes that
// are no longer wanted, and returns this file's new records. An edit that the
// document's own form does not allow is skipped: it keeps its record, the rest
// still apply, and the error is returned with them.
func (c *clientFile) update(edits []settingsEdit, owned []ownedEdit) (out []ownedEdit, err error) {
	recorded := func(path []string) (match []ownedEdit) {
		for _, o := range owned {
			if o.at(c.rel, path) {
				match = append(match, o)
			}
		}
		return match
	}
	for i, o := range owned {
		wanted := slices.ContainsFunc(edits, func(e settingsEdit) bool { return o.at(c.rel, e.path) })
		first := !slices.ContainsFunc(owned[:i], func(p ownedEdit) bool { return p.at(c.rel, o.Path) })
		if o.File != c.rel || wanted || !first {
			continue
		}
		if rerr := c.doc.revert(recorded(o.Path)); rerr != nil {
			err = errors.Join(err, rerr)
			out = append(out, recorded(o.Path)...)
		}
	}
	for _, e := range edits {
		record, aerr := c.doc.apply(c.rel, e, recorded(e.path))
		if aerr != nil {
			err = errors.Join(err, aerr)
			out = append(out, recorded(e.path)...)
		} else if record != nil {
			out = append(out, *record)
		}
	}
	// On Claude the last key removed from a new object can differ
	// from the one that created it. Keep that fact with every sibling.
	if !c.doc.toml {
		created := map[string]bool{}
		for _, edits := range [][]ownedEdit{owned, out} {
			for _, o := range edits {
				if o.Created == 1 {
					created[o.Path[0]] = true
				}
			}
		}
		for i, o := range out {
			if len(o.Path) == 2 && created[o.Path[0]] {
				out[i].Created = 1
			}
		}
	}
	return out, err
}

// blank reports whether the document holds no setting.
func (c *clientFile) blank() bool {
	text := string(bytes.TrimSpace(c.doc.data))
	return text == "" || !c.doc.toml && text == "{}"
}

func (c *clientFile) changed() bool {
	source := c.source
	if c.doc.toml {
		source = stripUTF8BOM(source)
	}
	if len(bytes.TrimSpace(source)) == 0 && c.blank() {
		return false // nothing to say in a file that says nothing
	}
	return !bytes.Equal(c.doc.data, source)
}

// commit replaces the file unless another program changed it since load.
func (c *clientFile) commit() error {
	data := c.doc.data
	// Codex accepts a UTF-8 BOM. Preserve it outside the TOML editor.
	if c.doc.toml && bytes.HasPrefix(c.source, []byte("\ufeff")) {
		data = slices.Concat([]byte("\ufeff"), data)
	}
	return c.write(data)
}

func (c *clientFile) write(data []byte) error {
	if err := c.EnsureParent(); err != nil {
		return err
	}
	ok, err := c.CommitIfUnchanged(c.source, c.existed, data, cacheFileMode)
	if err != nil {
		return err
	}
	if !ok {
		return errClientFileChanged
	}
	c.source, c.existed = bytes.Clone(data), true
	return nil
}

// remove deletes the file unless another program changed it since load.
func (c *clientFile) remove() error {
	seen := c.source
	if err := c.load(); err != nil {
		return err
	}
	if !bytes.Equal(c.source, seen) {
		return errClientFileChanged
	}
	return c.Remove()
}

// policyHandler is this agent's hook group for one client.
func policyHandler(target, exe string) (group, command string) {
	handler := map[string]any{"type": "command", "timeout": policyHookTimeout, "onFailure": "block"}
	if command = exe; target == TargetClaudeCode {
		handler["args"] = hookArgs(target)
	} else {
		// PowerShell needs the call operator to execute a quoted path.
		if runtime.GOOS == model.PlatformWindows {
			command = "& '" + strings.ReplaceAll(exe, "'", "''") + "'"
		} else {
			command = "'" + strings.ReplaceAll(exe, "'", `'\''`) + "'"
		}
		command += " " + strings.Join(hookArgs(target), " ")
	}
	handler["command"] = command
	b, _ := json.Marshal(map[string]any{"matcher": policyHookMatcher, "hooks": []any{handler}})
	return string(b), command
}

// HookVerb is the hidden entry point for client callbacks.
const HookVerb = "_hook"

func hookArgs(target string) []string { return []string{HookVerb, target, policyHookEvent} }

const (
	policyHookEvent   = "PreToolUse"
	policyHookMatcher = "^mcp__.*"
	policyHookTimeout = 5
)

// isPolicyHandler reports whether a hook group is exactly what this agent writes
// for the program the group names.
func isPolicyHandler(target, group string) bool {
	exe := gjson.Get(group, "hooks.0.command").String()
	if target == TargetCodex {
		exe = strings.TrimSuffix(exe, " "+strings.Join(hookArgs(target), " "))
		if runtime.GOOS == model.PlatformWindows {
			exe = strings.TrimSuffix(strings.TrimPrefix(exe, "& '"), "'")
			exe = strings.ReplaceAll(exe, "''", "'")
		} else {
			exe = strings.TrimSuffix(strings.TrimPrefix(exe, "'"), "'")
			exe = strings.ReplaceAll(exe, `'\''`, "'")
		}
	}
	own, _ := policyHandler(target, exe)
	return group == own
}

// serverEntry is Claude Code's form of a server in a server list.
func serverEntry(name string) string { return `{"serverName":` + jsonString(name) + `}` }

// approvalPath is where Codex keeps the user's approval of one hook.
func approvalPath(hookKey string) []string {
	return []string{"hooks", "state", hookKey, "trusted_hash"}
}

func (e ownedEdit) isApproval() bool {
	return len(e.Path) == 4 && slices.Equal(e.Path, approvalPath(e.Path[2]))
}

var handlerPath = []string{"hooks", policyHookEvent}

// handlerEdit adds group, this agent's current hook entry, or takes it out. Other
// entries are this agent's only when its record lists them.
func handlerEdit(group string, install bool) settingsEdit {
	e := settingsEdit{path: handlerPath, owns: func(entry string) bool { return entry == group }}
	if install {
		e.add = []string{group}
	}
	return e
}
