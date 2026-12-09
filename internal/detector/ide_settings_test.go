package detector

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"howett.net/plist"
)

func TestIDESettingsSources(t *testing.T) {
	const name = "extensions.autoUpdateDelay"
	for _, tc := range []struct {
		os, body         string
		values, policies map[string]string
		unreadable       bool
	}{
		{"linux", "\ufeff" + `{/*comment*/"extensions.autoUpdateDelay":1.20e+2,"security.workspace.trust.enabled":false,"task.allowAutomaticTasks":"on","extensions.autoUpdate":[],"extensions.verifySignature":null,"extensions.installCooldownHours":"` + strings.Repeat("w", 65) + `","extensions":{"autoUpdate":true},"update.mode":"none","other":true,}`, map[string]string{name: "1.20e+2", "security.workspace.trust.enabled": "false", "task.allowAutomaticTasks": "on", "update.mode": "none"}, map[string]string{"ExtensionsAutoUpdateDelay": "48", "UpdateMode": "manual"}, false},
		{"darwin", "{", map[string]string{}, map[string]string{"WorkspaceTrustEnabled": "true", "ExtensionsAutoUpdateDelay": "48"}, true},
		{"windows", `{}`, map[string]string{}, map[string]string{"WorkspaceTrustEnabled": "1", "ExtensionsAutoUpdateDelay": "48"}, false},
	} {
		t.Run(tc.os, func(t *testing.T) {
			if tc.os == "windows" && runtime.GOOS == "windows" {
				t.Skip("reg query fixture exercises the non-Windows registry twin")
			}
			home := t.TempDir()
			m, fs := newPluginMock()
			m.SetGOOS(tc.os)
			m.SetHomeDir(home)
			m.SetUsername("widgets")
			m.SetEnv("APPDATA", home)
			spec := ideDefinitions[0]
			fs.addFile(filepath.Join(vscodeUserRoot(m, home, "Code"), "settings.json"), tc.body)
			switch tc.os {
			case "linux":
				fs.addFile(spec.PolicyLinux, `{"ExtensionsAutoUpdateDelay":48,"UpdateMode":"manual","other":true}`)
			case "darwin":
				for dir, vals := range map[string]map[string]any{managedPrefsDir: {"WorkspaceTrustEnabled": true}, filepath.Join(managedPrefsDir, "widgets"): {"WorkspaceTrustEnabled": false, "ExtensionsAutoUpdateDelay": 48}} {
					b, err := plist.Marshal(vals, plist.XMLFormat)
					if err != nil {
						t.Fatal(err)
					}
					fs.addFileBytes(filepath.Join(dir, spec.PolicyDarwin+".plist"), b)
				}
			case "windows":
				for _, r := range []struct{ hive, name, value string }{{"HKLM", "WorkspaceTrustEnabled", "REG_DWORD 0x1"}, {"HKCU", "WorkspaceTrustEnabled", "REG_DWORD 0x0"}, {"HKCU", "ExtensionsAutoUpdateDelay", "REG_QWORD 0x30"}} {
					m.SetCommand(r.name+"    "+r.value, "", 0, "reg", "query", r.hive+`\`+spec.PolicyWindows, "/v", r.name)
				}
			}
			fs.commit()
			out := NewIDEDetector(m).settingsForIDE(t.Context(), spec, home, nil)
			if !maps.Equal(out.Values, tc.values) || !maps.Equal(out.Policies, tc.policies) || out.Unreadable != tc.unreadable {
				t.Fatalf("settings = %+v", out)
			}
		})
	}
}

func TestIDEDetectRenamedApps(t *testing.T) {
	for _, tc := range []struct{ app, kind, vendor, settingsDir string }{
		{"/Applications/Devin.app", "windsurf", "Codeium", "Devin"},
		{"/Applications/Grok Build.app", "cursor", "Cursor", "Cursor"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			home := t.TempDir()
			m, fs := newPluginMock()
			m.SetGOOS("darwin")
			m.SetHomeDir(home)
			m.SetDir(tc.app)
			fs.addFile(filepath.Join(tc.app, "Contents", "Resources", "app", "package.json"), `{"version":"1.2.3"}`)
			for _, dir := range []string{"Devin", "Windsurf", "Cursor"} {
				fs.addFile(filepath.Join(vscodeUserRoot(m, home, dir), "settings.json"), `{"extensions.autoUpdate":"`+dir+`"}`)
			}
			fs.commit()
			rows := NewIDEDetector(m).Detect(t.Context())
			if len(rows) != 1 || rows[0].IDEType != tc.kind || rows[0].Vendor != tc.vendor || rows[0].Version != "1.2.3" || rows[0].Settings == nil || rows[0].Settings.Values["extensions.autoUpdate"] != tc.settingsDir {
				t.Fatalf("rows = %+v", rows)
			}
		})
	}
}

func TestIDETrustedFolders(t *testing.T) {
	m, fs := newPluginMock()
	home := t.TempDir()
	m.SetGOOS("windows")
	m.SetEnv("APPDATA", home)
	spec := ideDefinitions[0]
	spec.PolicyWindows = ""
	user := vscodeUserRoot(m, home, "Code")
	fs.mkdir(user)
	fs.commit()
	entries := []map[string]any{}
	for _, tc := range []struct {
		scheme, authority, path string
		trusted                 bool
	}{
		{"file", "", "/c:/Users/WIDGETS/code", true}, {"file", "", "/c:/", true}, {"file", "", "/c:/bad", false}, {"file", "host", "/c:/net", true}, {"remote", "", "/c:/other", true}, {"file", "", "/c:/" + strings.Repeat("x", 513), true},
	} {
		entries = append(entries, map[string]any{"trusted": tc.trusted, "uri": map[string]string{"scheme": tc.scheme, "authority": tc.authority, "path": tc.path}})
	}
	write := func(db string) {
		t.Helper()
		b, err := json.Marshal(map[string]any{"uriTrustInfo": entries})
		if err != nil {
			t.Fatal(err)
		}
		writeItemTable(t, db, map[string]string{"content.trust.model.key": string(b)})
	}
	write(filepath.Join(user, "globalStorage", "state.vscdb"))
	forms := homeForms(`C:\Users\widgets`, "", "windows")
	got := NewIDEDetector(m).settingsForIDE(t.Context(), spec, home, forms)
	want := []string{`c:\`, `~\code`}
	if !slices.Equal(got.TrustedFolders, want) {
		t.Fatal(got.TrustedFolders)
	}
	for i := 29; i >= 0; i-- {
		entries = append(entries, map[string]any{"trusted": true, "uri": map[string]string{"scheme": "file", "path": fmt.Sprintf("/c:/widgets/%02d", i)}})
	}
	write(filepath.Join(home, spec.SharedStateDir, "sharedStorage", "state.vscdb"))
	for i := range 23 {
		want = append(want, fmt.Sprintf(`c:\widgets\%02d`, i))
	}
	got = NewIDEDetector(m).settingsForIDE(t.Context(), spec, home, forms)
	if !slices.Equal(got.TrustedFolders, want) {
		t.Fatal(got.TrustedFolders)
	}
}

type idePanicReader struct{ *pluginMock }

func (m idePanicReader) GuardedFiles([]string, func(string) string, int64) executor.Executor {
	return m
}
func (m idePanicReader) Stat(path string) (os.FileInfo, error) {
	if filepath.Base(filepath.Dir(path)) == "Cursor" {
		panic("reader")
	}
	return m.pluginMock.Stat(path)
}

func TestIDESettingsIsolation(t *testing.T) {
	m, _ := newPluginMock()
	m.SetGOOS("linux")
	m.SetHomeDir(t.TempDir())
	rows := []model.IDE{{IDEType: "vscode"}, {IDEType: "cursor"}}
	NewIDEDetector(idePanicReader{m}).readSettings(t.Context(), rows)
	if rows[0].IDEType != "vscode" || rows[1].IDEType != "cursor" || rows[0].Settings == nil || rows[1].Settings != nil {
		t.Fatal(rows)
	}
}
