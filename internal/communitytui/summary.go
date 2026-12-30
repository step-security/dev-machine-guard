package communitytui

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// The scan screen and the results use the same names.
const (
	labelAITools    = "AI tools"
	labelMCP        = "MCP config files"
	labelExtensions = "IDE extensions"
	labelIDEs       = "IDEs and apps"
	labelSkills     = "Agent skills"
	labelPlugins    = "Agent plugins"
	labelRuntimes   = "Language runtimes"
)

// row is one thing found on the machine.
type row struct {
	Name  string
	Notes []string // short facts, most useful first; the last ones go when space is short
	Path  string
}

// category is one entry of "On this machine". Rows is empty when the scan
// holds only a count.
type category struct {
	Label string
	About string
	N     int
	Min   bool // the check stopped early, so N is a lower bound
	Rows  []row
}

func (c category) count() string { return atLeast(c.N, c.Min) }

// atLeast shows a lower bound as a round number: 911 becomes "900+".
func atLeast(n int, lower bool) string {
	if !lower {
		return strconv.Itoa(n)
	}
	if n >= 100 {
		n -= n % 100
	} else if n >= 10 {
		n -= n % 10
	}
	return fmt.Sprintf("%d+", n)
}

// summary is what the screens show, derived from one scan result.
type summary struct {
	Host       string
	Categories []category
}

func summarize(r *model.ScanResult) summary {
	s := summary{
		Host: plain(r.Device.Hostname),
	}
	n := r.Summary
	all := []category{
		{Label: labelAITools, N: n.AIAgentsAndToolsCount, About: "Assistants and agents that can read and change your code."},
		{Label: labelMCP, N: n.MCPConfigsCount, About: "They connect your AI tools to other apps and data."},
		{Label: labelExtensions, N: n.IDEExtensionsCount, About: "Add-ons that run inside your editor."},
		{Label: labelIDEs, N: n.IDEInstallationsCount, About: "Editors and AI desktop apps."},
		{Label: labelSkills, N: n.AgentSkillsCount, Min: r.AgentSkillScan != nil && r.AgentSkillScan.Truncated,
			About: "Instructions your AI agents can load and follow."},
		{Label: labelPlugins, N: n.AgentPluginsCount, About: "Add-ons for your AI agents."},
		{Label: labelRuntimes, N: n.RuntimesCount, About: "Node.js, Python, Go and others that run code here."},
		{Label: "Node.js projects", N: n.NodeProjectsCount, About: "Folders with a Node.js project."},
		{Label: "Python projects", N: n.PythonProjectsCount, About: "Folders with a Python project."},
		{Label: "Homebrew packages", N: n.BrewFormulaeCount + n.BrewCasksCount, About: "Software installed with Homebrew."},
		{Label: "System packages", N: n.SystemPackagesCount + n.SnapPackagesCount + n.FlatpakPackagesCount,
			About: "Software installed with the system package manager."},
	}
	for _, t := range r.AIAgentsAndTools {
		all[0].Rows = append(all[0].Rows, row{Name: displayName(t.Name), Notes: []string{version(t.Version)}})
	}
	for _, m := range r.MCPConfigs {
		all[1].Rows = append(all[1].Rows, row{Name: displayName(m.ConfigSource), Path: tilde(m.ConfigPath)})
	}
	for _, e := range r.IDEExtensions {
		id := e.ID
		if id == "" {
			id = e.Name
		}
		all[2].Rows = append(all[2].Rows, row{Name: plain(id), Notes: []string{version(e.Version), displayName(e.IDEType)}})
	}
	for _, i := range r.IDEInstallations {
		all[3].Rows = append(all[3].Rows, row{Name: displayName(i.IDEType), Notes: []string{version(i.Version)}})
	}
	for _, k := range r.AgentSkills {
		all[4].Rows = append(all[4].Rows, row{Name: plain(k.SkillName), Notes: []string{displayName(k.Agent)}})
	}
	if r.AgentPlugins != nil {
		for _, c := range r.AgentPlugins.Contexts {
			for _, p := range c.Plugins {
				all[5].Rows = append(all[5].Rows, row{Name: plain(p.Name), Notes: []string{displayName(c.Agent)}})
			}
		}
	}
	if r.RuntimeScan != nil {
		for _, t := range r.RuntimeScan.Runtimes {
			from := t.Source
			if t.BundledBy != "" {
				from = "inside " + t.BundledBy
			}
			all[6].Rows = append(all[6].Rows, row{Name: displayName(t.Runtime), Notes: []string{version(t.Version), plain(from)}})
		}
	}
	for i := range all {
		if l := all[i].Label; l == labelSkills || l == labelPlugins || l == labelRuntimes {
			all[i].Rows = foldCopies(all[i].Rows)
		}
	}
	for _, c := range all {
		if c.N > 0 {
			s.Categories = append(s.Categories, c)
		}
	}
	return s
}

// foldCopies sorts rows by name and shows equal ones once, with how many there
// are: a skill copied into 20 projects is one line, not 20.
func foldCopies(rows []row) (out []row) {
	key := func(r row) string { return strings.ToLower(r.Name) + "\x00" + strings.Join(r.Notes, "\x00") }
	slices.SortStableFunc(rows, func(a, b row) int { return strings.Compare(key(a), key(b)) })
	for i := 0; i < len(rows); {
		n := 1
		for i+n < len(rows) && key(rows[i+n]) == key(rows[i]) {
			n++
		}
		r, copies := rows[i], ""
		if n > 1 {
			copies = fmt.Sprintf("%d copies", n)
		}
		r.Notes = append(slices.Clone(r.Notes), copies)
		out = append(out, r)
		i += n
	}
	return out
}

func version(v string) string {
	if v == "unknown" {
		return ""
	}
	return plain(v)
}

// plain removes control characters, so a name or path found on disk cannot
// move the cursor or change the screen.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)
}

// tilde shortens a path in the home folder to "~/...".
func tilde(path string) string {
	home, _ := os.UserHomeDir()
	if demoMode() != "" {
		home = "/Users/alice" // the sample's home folder
	}
	path = plain(path)
	for _, h := range []string{"$HOME", home} {
		if rest, ok := strings.CutPrefix(path, h); ok && h != "" && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
			return "~" + rest
		}
	}
	return path
}

var displayNames = map[string]string{
	"vscode": "VS Code", "goland": "GoLand", "pycharm": "PyCharm", "pycharm_ce": "PyCharm CE", "webstorm": "WebStorm",
	"phpstorm": "PhpStorm", "rubymine": "RubyMine", "clion": "CLion", "datagrip": "DataGrip", "intellij_idea": "IntelliJ IDEA",
	"intellij_idea_ce": "IntelliJ IDEA CE", "gemini_cli": "Gemini CLI", "opencode": "OpenCode",
	"node": "Node.js", "php": "PHP", "dotnet": ".NET", "opencode-cli": "OpenCode", "github-copilot-cli": "GitHub Copilot CLI",
	"copilot": "GitHub Copilot", "gemini-cli": "Gemini CLI", "shared": "All agents",
	"project_mcp": "Project", "discovered_mcp": "Other",
}

// displayName turns a scan id into words: "claude_desktop" and "claude-desktop"
// are "Claude Desktop".
func displayName(id string) string {
	if n, ok := displayNames[id]; ok {
		return n
	}
	words := strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(plain(id)))
	for i, w := range words {
		r := []rune(w)
		words[i] = string(unicode.ToUpper(r[0])) + string(r[1:])
	}
	return strings.Join(words, " ")
}
