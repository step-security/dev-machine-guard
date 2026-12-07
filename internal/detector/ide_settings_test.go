package detector

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
		{"linux", "\ufeff" + `{/*comment*/"extensions.autoUpdateDelay":1.20e+2,"security.workspace.trust.enabled":false,"task.allowAutomaticTasks":"on","extensions.autoUpdate":[],"extensions.verifySignature":null,"extensions.installCooldownHours":"` + strings.Repeat("w", 65) + `","extensions":{"autoUpdate":true},"other":true,}`, map[string]string{name: "1.20e+2", "security.workspace.trust.enabled": "false", "task.allowAutomaticTasks": "on"}, map[string]string{"ExtensionsAutoUpdateDelay": "48"}, false},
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
				fs.addFile(spec.PolicyLinux, `{"ExtensionsAutoUpdateDelay":48,"other":true}`)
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

func TestIDEUserLocations(t *testing.T) {
	for _, osName := range []string{"darwin", "linux", "windows"} {
		t.Run(osName, func(t *testing.T) {
			home := t.TempDir()
			m, fs := newPluginMock()
			m.SetGOOS(osName)
			m.SetHomeDir(home)
			spec := ideDefinitions[0]
			switch osName {
			case "windows":
				spec.PolicyWindows = ""
			case "darwin":
				spec = ideDefinitions[2]
				m.SetDir("/Applications/Devin.app")
				fs.addFile(filepath.Join("/Applications/Devin.app", "Contents", "Resources", "app", "package.json"), `{"version":"1.141.2"}`)
				for _, dir := range spec.SettingsDirs {
					fs.addFile(filepath.Join(vscodeUserRoot(m, home, dir), "settings.json"), `{"extensions.autoUpdate":"`+dir+`"}`)
				}
				fs.commit()
				rows := NewIDEDetector(m).Detect(t.Context())
				if len(rows) != 1 || rows[0].Vendor != "Codeium" || rows[0].IDEType != "windsurf" || rows[0].Version != "1.141.2" || rows[0].Settings == nil || rows[0].Settings.Values["extensions.autoUpdate"] != "Devin" {
					t.Fatalf("rows = %+v", rows)
				}
				return
			case "linux":
				fs.addFile(spec.PolicyLinux, `{"WorkspaceTrustEnabled":true}`)
				writeItemTable(t, filepath.Join(home, spec.SharedStateDir, "sharedStorage", "state.vscdb"), map[string]string{"content.trust.model.key": `{"uriTrustInfo":[{"uri":{"scheme":"file","path":"/widgets"},"trusted":true}]}`})
			}
			fs.commit()
			got := NewIDEDetector(m).settingsForIDE(t.Context(), spec, home, nil)
			if got.Unreadable || len(got.Values) != 0 {
				t.Fatal(got)
			}
			if osName == "linux" && (got.Policies["WorkspaceTrustEnabled"] != "true" || !slices.Equal(got.TrustedFolders, []string{"/widgets"})) {
				t.Fatal(got)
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

type ideInterruptedReader struct {
	*pluginMock
	interrupt func()
}

func (m ideInterruptedReader) GuardedFiles([]string, func(string) string, int64) executor.Executor {
	return m
}
func (m ideInterruptedReader) Stat(path string) (os.FileInfo, error) {
	if filepath.Base(filepath.Dir(path)) == "Cursor" {
		m.interrupt()
	}
	return m.pluginMock.Stat(path)
}

func TestIDESettingsIsolation(t *testing.T) {
	for _, failure := range []string{"timeout", "panic"} {
		t.Run(failure, func(t *testing.T) {
			m, _ := newPluginMock()
			m.SetGOOS("linux")
			m.SetHomeDir(t.TempDir())
			rows := []model.IDE{{IDEType: "vscode"}, {IDEType: "cursor"}}
			synctest.Test(t, func(t *testing.T) {
				interrupt := func() { panic("reader") }
				if failure == "timeout" {
					interrupt = func() { time.Sleep(16 * time.Second) }
				}
				NewIDEDetector(ideInterruptedReader{m, interrupt}).readSettings(t.Context(), rows)
				if rows[0].IDEType != "vscode" || rows[1].IDEType != "cursor" || (rows[0].Settings != nil) != (failure == "timeout") || rows[1].Settings != nil {
					t.Fatal(rows)
				}
			})
		})
	}
}

func TestIDEInventoryRenamedRoots(t *testing.T) {
	for _, tc := range []struct{ os, path, kind, vendor string }{
		{"darwin", "/Applications/Grok Build.app", "cursor", "Cursor"},
		{"linux", "/usr/share/devin-desktop", "windsurf", "Codeium"},
		{"windows", filepath.Join(t.TempDir(), "Programs", "Devin"), "windsurf", "Codeium"},
	} {
		t.Run(tc.os, func(t *testing.T) {
			m, fs := newPluginMock()
			m.SetGOOS(tc.os)
			m.SetHomeDir(t.TempDir())
			spec := ideDefinitions[2]
			m.SetDir(tc.path)
			var row model.IDE
			var ok bool
			switch tc.os {
			case "darwin":
				spec = ideDefinitions[1]
				fs.addFile(filepath.Join(tc.path, "Contents", "Resources", "app", "package.json"), `{"version":"3.33.23"}`)
				row, ok = NewIDEDetector(m).detectDarwin(t.Context(), spec)
			case "windows":
				base := filepath.Dir(filepath.Dir(tc.path))
				m.SetEnv("LOCALAPPDATA", base)
				p := resolveEnvPath(m, spec.WinPaths[len(spec.WinPaths)-1])
				m.SetDir(p)
				fs.addFile(filepath.Join(p, "resources", "app", "package.json"), `{"version":"1.141.2"}`)
				row, ok = NewIDEDetector(m).detectWindows(t.Context(), spec)
			case "linux":
				fs.addFile(filepath.Join(tc.path, "resources", "app", "package.json"), `{"version":"1.141.2"}`)
				row, ok = NewIDEDetector(m).detectLinux(t.Context(), spec)
			}
			if !ok || row.IDEType != tc.kind || row.Vendor != tc.vendor || row.Version == "unknown" {
				t.Fatalf("row = %+v, found %v", row, ok)
			}
		})
	}
}

func TestExtensionDirectoryPriority(t *testing.T) {
	home := t.TempDir()
	m, fs := newPluginMock()
	m.SetHomeDir(home)
	m.SetGOOS("linux")
	for _, dir := range []string{".vscode", ".cursor", ".devin", ".windsurf", ".antigravity", ".kiro"} {
		fs.mkdir(filepath.Join(home, dir, "extensions", "test-org.widgets-1.2.3"))
	}
	fs.mkdir(filepath.Join(home, ".antigravity-ide", "extensions"))
	fs.commit()
	got := NewExtensionDetector(m).Detect(t.Context(), nil, nil)
	want := map[string]string{"vscode": ".vscode", "cursor": ".cursor", "windsurf": ".devin", "kiro": ".kiro"}
	if len(got) != len(want) {
		t.Fatal(got)
	}
	for _, ext := range got {
		dir, ok := want[ext.IDEType]
		if !ok || ext.ID != "test-org.widgets" || ext.Version != "1.2.3" || ext.InstallPath != filepath.Join(home, dir, "extensions", "test-org.widgets-1.2.3") {
			t.Fatal(ext)
		}
		delete(want, ext.IDEType)
	}
}

func TestKiroMCPConfig(t *testing.T) {
	m, _ := newPluginMock()
	home := t.TempDir()
	m.SetHomeDir(home)
	dir := filepath.Join(home, ".kiro", "settings")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "mcp.json")
	content := []byte(`{// widgets
 "mcpServers":{"widgets":{"command":"widgets"},},"powers":{"mcpServers":{"extra":{"command":"extra"}}}}`)
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	m.SetFile(path, content)
	configs := NewMCPDetector(m).DetectEnterprise(t.Context(), []string{dir})
	if len(configs) != 1 || configs[0].ConfigSource != "kiro" {
		t.Fatal(configs)
	}
	b, err := base64.StdEncoding.DecodeString(configs[0].ConfigContentBase64)
	if err != nil || !strings.Contains(string(b), "widgets") || strings.Contains(string(b), "extra") {
		t.Fatalf("content %s, err %v", b, err)
	}
	if ds := mcpDeclarations("kiro", path, content); len(ds) != 1 || ds[0].name != "widgets" {
		t.Fatal(ds)
	}
}

func TestJetBrainsLinuxPluginsDir(t *testing.T) {
	home := t.TempDir()
	for _, base := range []string{"", "relative", filepath.Join(home, "xdg")} {
		m, _ := newPluginMock()
		m.SetGOOS("linux")
		m.SetHomeDir(home)
		m.SetEnv("XDG_DATA_HOME", base)
		m.SetFile(filepath.Join(home, "ide", "product-info.json"), []byte(`{"dataDirectoryName":"widgets","productVendor":"test-org"}`))
		got := NewJetBrainsPluginDetector(m).resolvePluginsDir(model.IDE{InstallPath: filepath.Join(home, "ide")})
		if !filepath.IsAbs(base) {
			base = filepath.Join(home, ".local", "share")
		}
		if want := filepath.Join(base, "test-org", "widgets"); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}
