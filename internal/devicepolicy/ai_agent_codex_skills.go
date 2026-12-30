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
	removed := 0
	// A pending write and the last successful write can both have receipts.
	// Remove only the exact generated block, never a user's unmarked rule.
	for _, o := range owned {
		block := codexSkillBlock(o.Added, inline)
		crlf := strings.ReplaceAll(block, "\n", "\r\n")
		for _, part := range []string{block, crlf} {
			// Only tolerate a trimmed blank line at EOF. In the middle
			// of a file it may be the prefix of a longer pending write.
			if !inline {
				trimmed := strings.TrimSuffix(part, "\n")
				trimmed = strings.TrimSuffix(trimmed, "\r")
				if bytes.HasSuffix(input, []byte(trimmed)) {
					part = trimmed
				}
			}
			if inline && !strings.Contains(raw, part) || !inline && !bytes.Contains(input, []byte(part)) {
				continue
			}
			removed += len(o.Added)
			if inline {
				if strings.Contains(raw, ","+part) {
					raw = strings.Replace(raw, ","+part, "", 1)
				} else {
					raw = strings.Replace(raw, part, "", 1)
				}
			} else {
				input = bytes.Replace(input, []byte(part), nil, 1)
			}
		}
	}
	// A formatted or unrecorded block cannot be safely removed or shadowed.
	if inline && strings.Contains(raw, skillBlockMarker) || !inline && hasSkillBlock(input) {
		return nil, errSkillSetting
	}
	// A write interrupted before commit can leave a receipt alone.
	// An unmarked denial still present is ambiguous. Keep its receipt.
	if removed == 0 {
		for _, entry := range before.Skills.Config {
			if entry.Enabled != nil && !*entry.Enabled && slices.ContainsFunc(owned, func(o ownedEdit) bool { return slices.Contains(o.Added, entry.Name) }) {
				return nil, errSkillSetting
			}
		}
	}
	var record *ownedEdit
	if len(names) > 0 {
		record = &ownedEdit{File: file, Path: codexSkillPath, Added: names}
		block := codexSkillBlock(names, inline)
		if inline {
			if !strings.HasSuffix(raw, "]") {
				return nil, errSkillSetting
			}
			head := strings.TrimSuffix(raw, "]")
			add := head + block + "]"
			if _, err := d.entries(add); err != nil {
				add = head + "," + block + "]"
			}
			raw = add
		} else {
			input = append(input, block...)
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
	if len(rules) < len(names) || len(rules) != len(before.Skills.Config)-removed+len(names) {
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

func codexSkillBlock(names []string, inline bool) string {
	var b strings.Builder
	b.WriteString("\n" + skillBlockMarker + "\n")
	for i, name := range names {
		if inline {
			if i > 0 {
				b.WriteString(",\n")
			}
			fmt.Fprintf(&b, `{name = %q, enabled = false}`, name)
		} else {
			fmt.Fprintf(&b, "[[skills.config]]\nname = %q\nenabled = false\n", name)
		}
	}
	b.WriteByte('\n')
	return b.String()
}
