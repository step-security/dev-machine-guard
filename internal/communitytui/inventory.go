package communitytui

import (
	"slices"
	"strings"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// Inventory is "On this machine" as the terminal shows it, plus the packages
// that the rest of the scan found, for the test report page.
func Inventory(r *model.ScanResult) any {
	out := summarize(r).Categories
	out = slices.DeleteFunc(out, func(c category) bool {
		return strings.HasSuffix(c.Label, " projects") || c.Label == "Homebrew packages"
	})
	add := func(label, about string, rows []row) {
		if len(rows) > 0 {
			rows = foldCopies(rows)
			out = append(out, category{Label: label, About: about, N: len(rows), Rows: rows})
		}
	}
	add("npm packages", "Packages your Node.js projects and tools use.", packageRows(slices.Concat(r.NodeProjects, r.NodeGlobalPackages)))
	py := packageRows(r.PythonProjects)
	for _, p := range r.PythonPackages {
		py = append(py, row{Name: plain(p.Name), Notes: []string{version(p.Version)}})
	}
	add("Python packages", "Packages your Python projects and tools use.", py)
	var brew []row
	for _, b := range slices.Concat(r.BrewFormulae, r.BrewCasks) {
		brew = append(brew, row{Name: plain(b.Name), Notes: []string{version(b.Version)}})
	}
	add("Homebrew packages", "Software installed with Homebrew.", brew)
	return out
}

func packageRows(projects []model.ProjectInfo) (rows []row) {
	for _, p := range projects {
		for _, k := range p.Packages {
			rows = append(rows, row{Name: plain(k.Name), Notes: []string{version(k.Version)}})
		}
	}
	return rows
}
