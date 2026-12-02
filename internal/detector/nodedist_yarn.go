package detector

import (
	"strings"

	"github.com/step-security/dev-machine-guard/internal/model"
)

// parseYarnLock extracts installed packages from a yarn.lock (Yarn Classic v1
// and Yarn Berry v2+). The format is a custom indented block list:
//
//	"lodash@^4.17.0":            # header: one or more "name@range" descriptors
//	  version "4.17.21"          #   classic: version is a quoted field
//	"@scope/pkg@npm:^1.0.0":     # berry: protocol-qualified descriptor
//	  version: 1.2.3             #   berry: version is a bare YAML scalar
//
// The header describes the requested dependencies (including aliases). Berry's
// resolution field identifies the actual package. Collect the whole entry so
// name and version can appear in either order.
func (d *NodeDistDetector) parseYarnLock(data []byte, directNames map[string]struct{}) []model.NodePackage {
	var out []model.NodePackage
	var pkg model.NodePackage
	flush := func() {
		if pkg.Name != "" && pkg.Version != "" && pkg.Version != "0.0.0-use.local" {
			out = append(out, pkg)
		}
	}

	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			flush()
			pkg = model.NodePackage{}
			header, ok := strings.CutSuffix(line, ":")
			if !ok || header == "__metadata" {
				continue
			}
			for descriptor := range strings.SplitSeq(header, ", ") {
				name, _ := yarnIdentAndReference(strings.Trim(descriptor, `"`))
				if pkg.Name == "" {
					pkg.Name = name // Classic entries have no resolution field.
				}
				if _, direct := directNames[name]; direct {
					pkg.IsDirect = true
				}
			}
			continue
		}
		// Entry fields are indented two spaces. A nested dependency may
		// itself be named "version" or "resolution".
		field, ok := strings.CutPrefix(line, "  ")
		if !ok || pkg.Name == "" {
			continue
		}
		switch {
		case strings.HasPrefix(field, "version:"), strings.HasPrefix(field, "version "):
			value := strings.TrimPrefix(strings.TrimPrefix(field, "version"), ":")
			pkg.Version = strings.Trim(strings.TrimSpace(value), `"`)
		case strings.HasPrefix(field, "resolution:"):
			value := strings.TrimSpace(strings.TrimPrefix(field, "resolution:"))
			name, reference := yarnIdentAndReference(strings.Trim(value, `"`))
			if name != "" && strings.HasPrefix(reference, "npm:") {
				pkg.Name = name
			}
		}
	}
	flush()
	return out
}

// yarnIdentAndReference splits a descriptor or locator at the first @ after
// the package name, preserving the leading @ of a scoped name.
func yarnIdentAndReference(value string) (name, reference string) {
	start := 0
	if strings.HasPrefix(value, "@") {
		start = 1
	}
	name, reference, _ = strings.Cut(value[start:], "@")
	return value[:start] + name, reference
}
