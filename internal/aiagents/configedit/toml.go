package configedit

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	"github.com/pelletier/go-toml/v2/unstable"
)

// EnsureCodexHooksFlag returns the input bytes with `[features].hooks
// = true` ensured. All bytes outside the touched line/section are
// preserved exactly. The boolean is true when the input changed.
//
// Behavior:
//   - If `hooks = true` already exists under [features], no change.
//   - If `hooks = false` exists under [features], only the value
//     token is rewritten to `true`.
//   - If [features] exists without the key, `hooks = true` is
//     inserted on its own line immediately after the table header.
//   - If [features] does not exist, a new `[features]` table is appended
//     at the end of the file with `hooks = true`.
//
// A pre-existing deprecated `codex_hooks` line is left untouched; the
// user can clean it up. Codex CLI accepts both keys today but warns on
// the old one — see https://developers.openai.com/codex/config-basic#feature-flags.
//
// Multi-line strings (`"""..."""`, `”'...”'`) and comments are masked
// before pattern matching so that user content cannot trick the
// scanner into treating the literal text `[features]` or `hooks =
// true` inside a string as a real table header or key.
//
// The patched output is validated by go-toml/v2 before return; if the
// rewrite produces invalid TOML the original bytes are returned with
// an error so the caller can abort the install with the file untouched.
func EnsureCodexHooksFlag(data []byte) ([]byte, bool, error) {
	masked := maskNonStructural(data)
	start, end, headerEnd := findFeaturesSection(masked)

	var (
		out     []byte
		changed bool
	)
	if start < 0 {
		// Append a new [features] table at end of file.
		var b bytes.Buffer
		b.Write(data)
		if len(data) > 0 && data[len(data)-1] != '\n' {
			b.WriteByte('\n')
		}
		if len(data) > 0 {
			b.WriteByte('\n')
		}
		b.WriteString("[features]\nhooks = true\n")
		out, changed = b.Bytes(), true
	} else if loc := codexHooksLineRE.FindSubmatchIndex(masked[start:end]); loc != nil {
		valStart := start + loc[4]
		valEnd := start + loc[5]
		if string(data[valStart:valEnd]) == "true" {
			return data, false, nil
		}
		var b bytes.Buffer
		b.Write(data[:valStart])
		b.WriteString("true")
		b.Write(data[valEnd:])
		out, changed = b.Bytes(), true
	} else {
		// Insert hooks = true immediately after the [features] header line.
		var b bytes.Buffer
		b.Write(data[:headerEnd])
		b.WriteString("hooks = true\n")
		b.Write(data[headerEnd:])
		out, changed = b.Bytes(), true
	}

	if changed {
		probe := map[string]any{}
		if err := toml.Unmarshal(out, &probe); err != nil {
			return data, false, fmt.Errorf("configedit: patched TOML is invalid: %w", err)
		}
	}
	return out, changed, nil
}

// CodexHooksEnabled reports whether the bytes contain
// `[features].hooks = true`. Multi-line strings and comments are
// masked so a literal containing the same text in a docstring is not
// misread as the real flag.
func CodexHooksEnabled(data []byte) bool {
	masked := maskNonStructural(data)
	start, end, _ := findFeaturesSection(masked)
	if start < 0 {
		return false
	}
	loc := codexHooksLineRE.FindSubmatchIndex(masked[start:end])
	if loc == nil {
		return false
	}
	return string(data[start+loc[4]:start+loc[5]]) == "true"
}

// CodexHooksDisabled reports an explicit `[features].hooks = false`, in any
// TOML spelling. Codex reads the deprecated `codex_hooks` when `hooks` is absent.
// With neither, the client default applies, so nothing is disabled.
func CodexHooksDisabled(data []byte) (bool, error) {
	var cfg struct {
		Features map[string]any `toml:"features"`
	}
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return false, fmt.Errorf("configedit: invalid TOML: %w", err)
	}
	flag, ok := cfg.Features["hooks"]
	if !ok {
		flag = cfg.Features["codex_hooks"]
	}
	return flag == false, nil
}

// TOMLKey returns the raw text of a boolean, string or array key inside the
// standard table named by path, or "" when the table or key is not there.
func TOMLKey(data []byte, path []string, key string) (string, error) {
	at, err := locateTOMLKey(data, path, key)
	if err != nil || at.keyStart < 0 {
		return "", err
	}
	return at.value(data)
}

// tomlKeyLocation holds byte offsets, -1 when absent.
type tomlKeyLocation struct {
	headerStart, headerEnd int // the table's header line
	keyStart               int
	valStart, valEnd       int
	valKind                unstable.Kind
	keys                   int // keys directly in the table
}

func locateTOMLKey(data []byte, path []string, key string) (tomlKeyLocation, error) {
	at := tomlKeyLocation{headerStart: -1, headerEnd: -1, keyStart: -1}
	var p unstable.Parser
	p.Reset(data)
	inTable := false
	for p.NextExpression() {
		e := p.Expression()
		var parts []string
		start, end := -1, -1
		for it := e.Key(); it.Next(); {
			n := it.Node()
			parts = append(parts, string(n.Data))
			if start < 0 {
				start = int(n.Raw.Offset)
			}
			end = int(n.Raw.Offset + n.Raw.Length)
		}
		switch e.Kind {
		case unstable.Table, unstable.ArrayTable:
			inTable = e.Kind == unstable.Table && slices.Equal(parts, path)
			if inTable {
				at.headerStart = bytes.LastIndexByte(data[:start], '\n') + 1
				at.headerEnd = len(data)
				if i := bytes.IndexByte(data[end:], '\n'); i >= 0 {
					at.headerEnd = end + i + 1
				}
			}
		case unstable.KeyValue:
			if !inTable {
				continue
			}
			at.keys++
			if len(parts) == 1 && parts[0] == key {
				at.keyStart, at.valKind = start, e.Value().Kind
				at.valEnd = int(e.Raw.Offset + e.Raw.Length)
				at.valStart = end + bytes.IndexByte(data[end:], '=') + 1
				for data[at.valStart] == ' ' || data[at.valStart] == '\t' {
					at.valStart++
				}
			}
		}
	}
	if err := p.Error(); err != nil {
		return at, fmt.Errorf("configedit: invalid TOML: %w", err)
	}
	return at, nil
}

// CutTOMLTable removes the header of the standard table named by path, with one
// blank line before it, unless the table still has keys.
func CutTOMLTable(data []byte, path []string) ([]byte, error) {
	at, err := locateTOMLKey(data, path, "")
	if err != nil || at.headerStart < 0 || at.keys > 0 {
		return data, err
	}
	start := at.headerStart
	if bytes.HasSuffix(data[:start], []byte("\n\n")) {
		start--
	}
	return slices.Concat(data[:start], data[at.headerEnd:]), nil
}

// value returns the key's raw text. Only a boolean, an array or a single-line
// string is supported.
func (at tomlKeyLocation) value(data []byte) (string, error) {
	raw := string(data[at.valStart:at.valEnd])
	switch at.valKind {
	case unstable.Bool, unstable.Array:
		return raw, nil
	case unstable.String:
		if !strings.HasPrefix(raw, `"""`) && !strings.HasPrefix(raw, "'''") {
			return raw, nil
		}
	}
	return "", errors.New("configedit: unsupported TOML value")
}

// SetTOMLKey sets one boolean, string or array key inside the standard table
// named by path, or removes it when raw is empty. Only the touched value (or
// line) changes. A missing table is added. When the table is spelled inline or
// dotted, that addition is invalid TOML and is refused.
func SetTOMLKey(data []byte, path []string, key, raw string) ([]byte, error) {
	at, err := locateTOMLKey(data, path, key)
	if err != nil {
		return nil, err
	}
	headerStart, headerEnd, keyStart := at.headerStart, at.headerEnd, at.keyStart

	var out []byte
	switch {
	case headerStart < 0 && raw == "":
		return data, nil
	case headerStart < 0:
		quoted := make([]string, len(path))
		for i, part := range path {
			quoted[i] = strconv.Quote(part)
		}
		out = bytes.Clone(data)
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
		if len(out) > 0 {
			out = append(out, '\n')
		}
		out = fmt.Appendf(out, "[%s]\n%s = %s\n", strings.Join(quoted, "."), key, raw)
	case keyStart < 0 && raw == "":
		return data, nil
	case keyStart < 0:
		line := key + " = " + raw + "\n"
		if data[headerEnd-1] != '\n' {
			line = "\n" + line
		}
		out = slices.Concat(data[:headerEnd], []byte(line), data[headerEnd:])
	default:
		if _, err := at.value(data); err != nil {
			return nil, err
		}
		valStart, valEnd := at.valStart, at.valEnd
		if raw != "" {
			out = slices.Concat(data[:valStart], []byte(raw), data[valEnd:])
			break
		}
		// Drop the whole line unless something else shares it.
		lineStart := bytes.LastIndexByte(data[:keyStart], '\n') + 1
		lineEnd := len(data)
		if i := bytes.IndexByte(data[valEnd:], '\n'); i >= 0 {
			lineEnd = valEnd + i + 1
		}
		if len(bytes.TrimSpace(data[valEnd:lineEnd])) == 0 {
			keyStart, valEnd = lineStart, lineEnd
		}
		out = slices.Concat(data[:keyStart], data[valEnd:])
	}
	if err := toml.Unmarshal(out, &map[string]any{}); err != nil {
		return nil, fmt.Errorf("configedit: patched TOML is invalid: %w", err)
	}
	return out, nil
}

var (
	featuresHeaderRE = regexp.MustCompile(`(?m)^[ \t]*\[[ \t]*features[ \t]*\][ \t]*(#.*)?$`)
	anyHeaderRE      = regexp.MustCompile(`(?m)^[ \t]*\[\[?[^\]\n]+\]\]?[ \t]*(#.*)?$`)
	codexHooksLineRE = regexp.MustCompile(`(?m)^([ \t]*hooks[ \t]*=[ \t]*)(true|false)([ \t]*(?:#.*)?)$`)
)

// findFeaturesSection scans masked TOML bytes and returns:
//   - start: byte offset of the `[features]` header line, or -1 if absent.
//   - end: byte offset of the byte AFTER the section.
//   - headerEnd: byte offset right after the newline that terminates the
//     `[features]` header line (so callers can splice in a new key
//     directly after the header).
//
// masked must be the output of maskNonStructural so multi-line strings
// and comments cannot match the regexes.
func findFeaturesSection(masked []byte) (start, end, headerEnd int) {
	loc := featuresHeaderRE.FindIndex(masked)
	if loc == nil {
		return -1, len(masked), -1
	}
	start = loc[0]
	headerEnd = loc[1]
	if headerEnd < len(masked) && masked[headerEnd] == '\n' {
		headerEnd++
	}
	rest := masked[headerEnd:]
	if next := anyHeaderRE.FindIndex(rest); next != nil {
		return start, headerEnd + next[0], headerEnd
	}
	return start, len(masked), headerEnd
}

// maskNonStructural returns a copy of data with every byte that is part
// of a comment or a string literal (including triple-quoted multi-line
// strings) replaced with a space, EXCEPT newline bytes which are kept so
// `(?m)` line anchors still work. Structural bytes (whitespace,
// brackets, bare keys, equals, true/false/numbers) are preserved.
//
// This is not a full TOML parser; it is just enough to keep our two
// regexes honest. Triple-quoted strings, single-line basic and literal
// strings, comments, and escape sequences in basic strings are
// recognized; everything else is treated as structural.
func maskNonStructural(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	pos := 0
	for pos < len(data) {
		switch data[pos] {
		case '#':
			for pos < len(data) && data[pos] != '\n' {
				out[pos] = ' '
				pos++
			}
		case '"':
			if pos+3 <= len(data) && data[pos+1] == '"' && data[pos+2] == '"' {
				pos = maskMultilineString(data, out, pos, []byte(`"""`))
			} else {
				pos = maskSingleString(data, out, pos, '"', true)
			}
		case '\'':
			if pos+3 <= len(data) && data[pos+1] == '\'' && data[pos+2] == '\'' {
				pos = maskMultilineString(data, out, pos, []byte(`'''`))
			} else {
				pos = maskSingleString(data, out, pos, '\'', false)
			}
		default:
			pos++
		}
	}
	return out
}

func maskMultilineString(data, out []byte, pos int, delim []byte) int {
	out[pos] = ' '
	out[pos+1] = ' '
	out[pos+2] = ' '
	pos += 3
	for pos < len(data) {
		if pos+3 <= len(data) && data[pos] == delim[0] && data[pos+1] == delim[1] && data[pos+2] == delim[2] {
			out[pos] = ' '
			out[pos+1] = ' '
			out[pos+2] = ' '
			return pos + 3
		}
		if data[pos] != '\n' {
			out[pos] = ' '
		}
		pos++
	}
	return pos
}

func maskSingleString(data, out []byte, pos int, quote byte, allowEscape bool) int {
	out[pos] = ' '
	pos++
	for pos < len(data) {
		if data[pos] == '\n' {
			// Unterminated string; leave the newline structural. Bail.
			return pos
		}
		if allowEscape && data[pos] == '\\' && pos+1 < len(data) {
			out[pos] = ' '
			out[pos+1] = ' '
			pos += 2
			continue
		}
		if data[pos] == quote {
			out[pos] = ' '
			return pos + 1
		}
		out[pos] = ' '
		pos++
	}
	return pos
}
