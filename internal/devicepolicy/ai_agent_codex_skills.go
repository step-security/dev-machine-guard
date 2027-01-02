package devicepolicy

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/step-security/dev-machine-guard/internal/aiagents/configedit"
)

const skillBlockMarker = "# StepSecurity skill policy"

func hasSkillBlock(data []byte) bool { return bytes.Contains(data, []byte(skillBlockMarker)) }

var codexSkillPath = []string{"skills", "config"}

type skillConfig struct {
	Skills struct {
		Config []struct {
			Name    string
			Enabled *bool
		}
	}
}

// Codex accepts both [[skills.config]] and a config array inside [skills].
// Keep existing entries byte-for-byte. A later rule wins, so put denials last.
func (d *settingsDoc) editSkills(file string, names []string, owned []ownedEdit) (*ownedEdit, error) {
	input := bytes.Clone(d.data)
	raw, err := configedit.TOMLKey(input, []string{"skills"}, "config")
	if err != nil {
		return nil, err
	}
	inline := raw != ""
	var before skillConfig
	if err := toml.Unmarshal(input, &before); err != nil {
		return nil, errSkillSetting
	}
	// A pending write and the last successful write can both have receipts.
	// Codex removes individual tables, but leaves inline arrays together.
	found := make(map[string]bool)
	for _, o := range owned {
		if inline {
			block := inlineSkills(o.Added)
			for _, newline := range []string{"\n", "\r\n"} {
				body := strings.ReplaceAll(block, "\n", newline)
				// A comma on the marker line is ours. Preserve an existing trailing comma.
				part := newline + body
				if strings.Contains(raw, ", "+body) {
					part = ", " + body
				} else if !strings.Contains(raw, part) {
					continue
				}
				raw = strings.Replace(raw, part, "", 1)
				for _, name := range o.Added {
					found[name] = true
				}
				break
			}
			continue
		}
		for _, name := range o.Added {
			if updated, ok := removeSkillTable(input, name); ok {
				input = updated
				found[name] = true
			}
		}
	}
	// A formatted or unrecorded block cannot be safely removed or shadowed.
	if inline && strings.Contains(raw, skillBlockMarker) || !inline && hasSkillBlock(input) {
		return nil, errSkillSetting
	}
	// A write interrupted before commit can leave a receipt alone.
	// An unmarked denial still present is ambiguous. Keep its receipt.
	for _, entry := range before.Skills.Config {
		if !found[entry.Name] && entry.Enabled != nil && !*entry.Enabled && slices.ContainsFunc(owned, func(o ownedEdit) bool { return slices.Contains(o.Added, entry.Name) }) {
			return nil, errSkillSetting
		}
	}
	var record *ownedEdit
	if len(names) > 0 {
		record = &ownedEdit{File: file, Path: codexSkillPath, Added: names}
		if inline {
			block := inlineSkills(names)
			if !strings.HasSuffix(raw, "]") {
				return nil, errSkillSetting
			}
			head := strings.TrimSuffix(raw, "]")
			add := head + "\n" + block + "]"
			if _, err := d.entries(add); err != nil {
				add = head + ", " + block + "]"
			}
			raw = add
		} else {
			for _, name := range names {
				input = append(input, skillTable(name)...)
			}
		}
	}
	if inline {
		input, err = configedit.SetTOMLKey(input, []string{"skills"}, "config", raw)
		if err != nil {
			return nil, err
		}
	}
	var cfg skillConfig
	if err := toml.Unmarshal(input, &cfg); err != nil {
		return nil, errSkillSetting
	}
	rules := cfg.Skills.Config
	// A block inside a multiline string is user text, not a rule.
	if len(rules) < len(names) || len(rules) != len(before.Skills.Config)-len(found)+len(names) {
		return nil, errSkillSetting
	}
	for i, name := range names {
		entry := rules[len(rules)-len(names)+i]
		if entry.Name != name || entry.Enabled == nil || *entry.Enabled {
			return nil, errSkillSetting
		}
	}
	d.data = input
	return record, nil
}

func skillTable(name string) string {
	return fmt.Sprintf("\n%s\n[[skills.config]]\nname = %q\nenabled = false\n", skillBlockMarker, name)
}

func removeSkillTable(input []byte, name string) ([]byte, bool) {
	table := skillTable(name)
	for _, part := range []string{table, strings.ReplaceAll(table, "\n", "\r\n")} {
		start := bytes.Index(input, []byte(part))
		if start < 0 {
			continue
		}
		end := start + len(part)
		// Leave disputed tables marked. Removing the header could move a user's key.
		rest := bytes.TrimLeft(input[end:], " \t\r\n")
		for len(rest) > 0 && rest[0] == '#' {
			_, rest, _ = bytes.Cut(rest, []byte("\n"))
			rest = bytes.TrimLeft(rest, " \t\r\n")
		}
		if len(rest) > 0 && rest[0] != '[' {
			break
		}
		return slices.Delete(input, start, end), true
	}
	return input, false
}

func inlineSkills(names []string) string {
	var b strings.Builder
	b.WriteString(skillBlockMarker + "\n")
	for i, name := range names {
		if i > 0 {
			b.WriteString(",\n")
		}
		fmt.Fprintf(&b, `{name = %q, enabled = false}`, name)
	}
	b.WriteByte('\n')
	return b.String()
}
