package detector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"howett.net/plist"

	"github.com/step-security/dev-machine-guard/internal/detector/credentials"
	"github.com/step-security/dev-machine-guard/internal/model"
)

var ideValueNames = []string{"security.workspace.trust.enabled", "task.allowAutomaticTasks", "extensions.autoUpdate", "extensions.autoUpdateDelay", "extensions.installCooldownHours", "extensions.verifySignature", "update.mode"}
var idePolicyNames = []string{"ExtensionsAutoUpdate", "ExtensionsAutoUpdateDelay", "UpdateMode", "WorkspaceTrustEnabled"}

const (
	maxIDEScalarBytes     = 64
	maxTrustedFolderBytes = 512
	maxTrustedFolders     = 25
)

func (d *IDEDetector) readSettings(parent context.Context, rows []model.IDE) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	defer func() {
		if recover() != nil {
			d.log.Debug("IDE settings: reader_panic")
		}
	}()
	home := getHomeDir(d.exec)
	resolved, _ := d.exec.EvalSymlinks(home)
	forms := homeForms(home, resolved, d.exec.GOOS())
	for i, row := range rows {
		if ctx.Err() != nil {
			break
		}
		for _, spec := range ideDefinitions {
			if spec.IDEType != row.IDEType || len(spec.SettingsDirs) == 0 {
				continue
			}
			block := d.settingsForIDE(ctx, spec, home, forms)
			if ctx.Err() == nil {
				rows[i].Settings = block
			}
			break
		}
	}
}

func (d *IDEDetector) settingsForIDE(ctx context.Context, spec ideSpec, home string, forms []string) *model.IDESettings {
	out := &model.IDESettings{Values: map[string]string{}, Policies: map[string]string{}, TrustedFolders: []string{}}
	var databases []string
	for _, variant := range spec.SettingsDirs {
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
		data, err := reader.ReadFile(filepath.Join(root, "settings.json"))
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
		items, err := credentials.ReadEditorItems(ctx, d.skipper, home, db, vscodeItemQuery, "content.trust.model.key")
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			d.log.Debug("IDE trust database: %s", readCode(err))
		}
		for _, item := range items {
			collectTrustedFolders(item.Value, forms, d.exec.GOOS(), seen)
		}
	}
	sorted := slices.SortedFunc(maps.Keys(seen), func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b)) })
	out.TrustedFolders = append(out.TrustedFolders, sorted[:min(len(sorted), maxTrustedFolders)]...)
	return out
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
	read := func(path string) ([]byte, bool) {
		reader := d.exec.GuardedFiles([]string{filepath.Dir(path)}, func(p string) string {
			if d.skipper.WithinProtected(p) {
				return "tcc_protected"
			}
			return ""
		}, maxJSONConfigBytes)
		data, err := reader.ReadFile(path)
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
			}
		}
	case model.PlatformWindows:
		if spec.PolicyWindows == "" {
			return
		}
		for _, name := range idePolicyNames {
			for _, hive := range []string{`HKLM\`, `HKCU\`} {
				v, found, err := readRegistryValue(ctx, d.exec, hive+spec.PolicyWindows, name)
				if found {
					if err == nil && len(v) <= maxIDEScalarBytes {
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
				continue
			}
			for _, name := range idePolicyNames {
				v, exists := values[name]
				if !exists || claimed[name] {
					continue
				}
				claimed[name] = true
				switch v.(type) {
				case string, bool, int64, uint64, float32, float64:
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

func collectTrustedFolders(raw string, forms []string, goos string, seen map[string]bool) {
	entries := gjson.Get(raw, "uriTrustInfo")
	if !entries.IsArray() {
		return
	}
	win := goos == model.PlatformWindows
	entries.ForEach(func(_, entry gjson.Result) bool {
		authority := entry.Get("uri.authority")
		path := entry.Get("uri.path")
		if entry.Get("trusted").Type != gjson.True || entry.Get("uri.scheme").Str != "file" || authority.String() != "" {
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
}
