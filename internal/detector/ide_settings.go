package detector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"howett.net/plist"

	"github.com/step-security/dev-machine-guard/internal/detector/credentials"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

var ideValueNames = []string{"security.workspace.trust.enabled", "task.allowAutomaticTasks", "extensions.autoUpdate", "extensions.autoUpdateDelay", "extensions.installCooldownHours", "extensions.verifySignature"}
var idePolicyNames = []string{"ExtensionsAutoUpdate", "ExtensionsAutoUpdateDelay", "WorkspaceTrustEnabled"}

const (
	maxIDEScalarBytes     = 64
	maxTrustedFolderBytes = 512
	maxTrustedFolders     = 25
)

// Stage completed blocks so a failed settings pass cannot lose installation rows.
func (d *IDEDetector) readSettings(parent context.Context, rows []model.IDE) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	defer func() {
		if recover() != nil {
			d.log.Debug("IDE settings: reader_panic")
		}
	}()
	var home string
	var forms []string
	blocks := make([]*model.IDESettings, len(rows))
	for i, row := range rows {
		if ctx.Err() != nil {
			break
		}
		for _, spec := range ideDefinitions {
			if spec.IDEType != row.IDEType || len(spec.SettingsDirs) == 0 {
				continue
			}
			if forms == nil {
				home = getHomeDir(d.exec)
				if ctx.Err() != nil {
					break
				}
				resolved, _ := d.exec.EvalSymlinks(home)
				forms = homeForms(home, resolved, d.exec.GOOS())
			}
			block := d.settingsForIDE(ctx, spec, home, forms)
			if ctx.Err() == nil {
				blocks[i] = block
			}
			break
		}
	}
	for i, block := range blocks {
		rows[i].Settings = block
	}
}

func (d *IDEDetector) settingsForIDE(ctx context.Context, spec ideSpec, home string, forms []string) *model.IDESettings {
	out := &model.IDESettings{Values: map[string]string{}, Policies: map[string]string{}, TrustedFolders: []string{}}
	var databases []string
	for _, variant := range spec.SettingsDirs {
		if ctx.Err() != nil {
			return out
		}
		root := vscodeUserRoot(d.exec, home, variant)
		if root == "" {
			continue
		}
		reader := vscodeReader(d.exec, d.skipper, home, root)
		fi, err := reader.Stat(root)
		if errors.Is(err, fs.ErrNotExist) || err == nil && !fi.IsDir() {
			continue
		}
		if err != nil {
			out.Unreadable = true
			break
		}
		databases = append(databases, filepath.Join(root, "globalStorage", "state.vscdb"))
		data, err := ideFile(ctx, reader, filepath.Join(root, "settings.json"))
		if err == nil {
			doc, ok := jsoncDoc(data)
			out.Unreadable = !ok
			if ok {
				readIDEScalars(doc, ideValueNames, out.Values)
			}
		} else {
			out.Unreadable = !errors.Is(err, fs.ErrNotExist)
		}
		break
	}
	if spec.SharedStateDir != "" {
		databases = append(databases, filepath.Join(home, spec.SharedStateDir, "sharedStorage", "state.vscdb"))
	}
	d.idePolicies(ctx, spec, home, out.Policies)
	seen := map[string]bool{}
	for _, db := range databases {
		if ctx.Err() != nil {
			return out
		}
		items, err := credentials.ReadEditorItems(ctx, d.skipper, home, db, vscodeItemQuery, "content.trust.model.key")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			d.log.Debug("IDE trust database: %s", readCode(err))
		}
		for _, item := range items {
			if !collectTrustedFolders(item.Value, forms, d.exec.GOOS(), seen) {
				d.log.Debug("IDE trust database: invalid_trust_model")
			}
		}
	}
	sorted := slices.SortedFunc(maps.Keys(seen), func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) })
	out.TrustedFolders = append(out.TrustedFolders, sorted[:min(len(sorted), maxTrustedFolders)]...)
	return out
}

func ideFile(ctx context.Context, reader executor.Executor, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fi, err := reader.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxJSONConfigBytes || tcc.Placeholder(fi, path) {
		return nil, fs.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	data, err := reader.ReadFile(path)
	if len(data) > maxJSONConfigBytes {
		return nil, fs.ErrInvalid
	}
	return data, err
}

func readIDEScalars(doc gjson.Result, names []string, out map[string]string) {
	for _, name := range names {
		v := doc.Get(strings.ReplaceAll(name, ".", `\.`))
		var text string
		switch v.Type {
		case gjson.String:
			text = v.Str
		case gjson.True, gjson.False, gjson.Number:
			text = v.Raw
		default:
			continue
		}
		if len(text) <= maxIDEScalarBytes {
			out[name] = text
		}
	}
}

func (d *IDEDetector) idePolicies(ctx context.Context, spec ideSpec, home string, out map[string]string) {
	if ctx.Err() != nil {
		return
	}
	read := func(path string) ([]byte, bool) {
		reader := d.exec.GuardedFiles([]string{filepath.Dir(path)}, func(p string) string {
			if d.skipper.WithinProtected(p) {
				return "tcc_protected"
			}
			return ""
		}, maxJSONConfigBytes)
		data, err := ideFile(ctx, reader, path)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			d.log.Debug("IDE policy: %s", readCode(err))
		}
		return data, err == nil
	}
	switch d.exec.GOOS() {
	case model.PlatformLinux:
		if spec.PolicyLinux == "" {
			return
		}
		if data, ok := read(expandTilde(spec.PolicyLinux, home)); ok {
			if doc, ok := jsoncDoc(data); ok {
				readIDEScalars(doc, idePolicyNames, out)
			} else {
				d.log.Debug("IDE policy: invalid_json")
			}
		}
	case model.PlatformWindows:
		if spec.PolicyWindows == "" {
			return
		}
		for _, name := range idePolicyNames {
			for _, hive := range []string{`HKLM\`, `HKCU\`} {
				if ctx.Err() != nil {
					return
				}
				v, found, err := readRegistryValue(ctx, d.exec, hive+spec.PolicyWindows, name)
				if found {
					if err != nil {
						d.log.Debug("IDE policy: registry_read_failed")
					} else if len(v) <= maxIDEScalarBytes {
						out[name] = v
					}
					break
				}
			}
		}
	case model.PlatformDarwin:
		if spec.PolicyDarwin == "" {
			return
		}
		dirs := []string{managedPrefsDir}
		if user := profileUser(ctx, d.exec); user != "" {
			dirs = append(dirs, filepath.Join(managedPrefsDir, user))
		}
		claimed := map[string]bool{}
		for _, dir := range dirs {
			data, ok := read(filepath.Join(dir, spec.PolicyDarwin+".plist"))
			if !ok {
				continue
			}
			var values map[string]any
			if _, err := plist.Unmarshal(data, &values); err != nil {
				d.log.Debug("IDE policy: invalid_plist")
				continue
			}
			for _, name := range idePolicyNames {
				v, exists := values[name]
				if !exists || claimed[name] {
					continue
				}
				claimed[name] = true
				switch n := v.(type) {
				case string, bool, int64, uint64:
				case float32:
					if math.IsNaN(float64(n)) || math.IsInf(float64(n), 0) {
						continue
					}
				case float64:
					if math.IsNaN(n) || math.IsInf(n, 0) {
						continue
					}
				default:
					continue
				}
				if text := fmt.Sprint(v); len(text) <= maxIDEScalarBytes {
					out[name] = text
				}
			}
		}
	}
}

func collectTrustedFolders(raw string, forms []string, goos string, seen map[string]bool) bool {
	if !json.Valid([]byte(raw)) {
		return false
	}
	entries := gjson.Get(raw, "uriTrustInfo")
	if !entries.IsArray() {
		return false
	}
	win := goos == model.PlatformWindows
	entries.ForEach(func(_, entry gjson.Result) bool {
		authority := entry.Get("uri.authority")
		path := entry.Get("uri.path")
		if entry.Get("trusted").Type != gjson.True || entry.Get("uri.scheme").Str != "file" || authority.Exists() && (authority.Type != gjson.String || authority.Str != "") || path.Type != gjson.String {
			return true
		}
		p := path.Str
		if win {
			p = strings.TrimPrefix(p, "/")
			if !localDrivePath(p) {
				return true
			}
			p = strings.ReplaceAll(p, "/", `\`)
		} else if !strings.HasPrefix(p, "/") {
			return true
		}
		p = tilde(p, forms, win)
		if len(p) <= maxTrustedFolderBytes {
			seen[p] = true
		}
		return true
	})
	return true
}
