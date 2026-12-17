package detector

import (
	"context"
	"io/fs"
	"os"
	"testing"

	"github.com/step-security/dev-machine-guard/internal/executor"
)

// absentCellar reports every directory as missing, as the OS does when the
// Homebrew Cellar does not exist.
type absentCellar struct{ *executor.Mock }

func (absentCellar) ReadDir(path string) ([]os.DirEntry, error) {
	return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
}

func TestBrewDetector_ListFormulaeRich_InfoFields(t *testing.T) {
	jsonData := `{
		"formulae": [
			{
				"name": "curl",
				"tap": "homebrew/core",
				"desc": "Get a file from an HTTP, HTTPS or FTP server",
				"license": "curl",
				"homepage": "https://curl.se",
				"deprecated": false,
				"installed": [
					{
						"version": "8.4.0",
						"time": 1700000000,
						"installed_as_dependency": false,
						"poured_from_bottle": true
					}
				]
			},
			{
				"name": "openssl@3",
				"tap": "homebrew/core",
				"desc": "Cryptography and SSL/TLS Toolkit",
				"license": "Apache-2.0",
				"homepage": "https://openssl.org",
				"deprecated": false,
				"installed": [
					{
						"version": "3.2.0",
						"time": 1700000100,
						"installed_as_dependency": true,
						"poured_from_bottle": true
					}
				]
			},
			{
				"name": "unused-formula",
				"tap": "homebrew/core",
				"desc": "Not installed",
				"license": "MIT",
				"homepage": "https://example.com",
				"deprecated": false,
				"installed": []
			}
		],
		"casks": []
	}`

	mock := executor.NewMock()
	mock.SetPath("brew", "/opt/homebrew/bin/brew")
	mock.SetCommand(jsonData, "", 0, "/opt/homebrew/bin/brew", "info", "--json=v2", "--installed", "--formula")
	mock.SetDirEntries("/opt/homebrew/Cellar", []os.DirEntry{executor.MockDirEntry("curl", true), executor.MockDirEntry("openssl@3", true)})
	mock.SetDirEntries("/opt/homebrew/Cellar/curl", []os.DirEntry{executor.MockDirEntry("8.4.0", true)})
	mock.SetDirEntries("/opt/homebrew/Cellar/openssl@3", []os.DirEntry{executor.MockDirEntry("3.2.0", true)})

	pkgs, err := NewBrewDetector(mock).ListFormulaeRich(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(pkgs) != 2 {
		t.Fatalf("expected 2 formulae (skipping uninstalled), got %d", len(pkgs))
	}

	curl := pkgs[0]
	if curl.Name != "curl" {
		t.Errorf("expected name curl, got %s", curl.Name)
	}
	if curl.Version != "8.4.0" {
		t.Errorf("expected version 8.4.0, got %s", curl.Version)
	}
	if curl.Tap != "homebrew/core" {
		t.Errorf("expected tap homebrew/core, got %s", curl.Tap)
	}
	if curl.Description != "Get a file from an HTTP, HTTPS or FTP server" {
		t.Errorf("unexpected description: %s", curl.Description)
	}
	if curl.License != "curl" {
		t.Errorf("expected license curl, got %s", curl.License)
	}
	if curl.Homepage != "https://curl.se" {
		t.Errorf("expected homepage https://curl.se, got %s", curl.Homepage)
	}
	if curl.InstallTimeUnix != 1700000000 {
		t.Errorf("expected install time 1700000000, got %d", curl.InstallTimeUnix)
	}
	if curl.InstalledAsDependency {
		t.Error("expected curl not installed as dependency")
	}
	if !curl.PouredFromBottle {
		t.Error("expected curl poured from bottle")
	}
	if curl.InstallPath != "/opt/homebrew/Cellar/curl/8.4.0" {
		t.Errorf("expected curl install path in the launcher's Cellar, got %q", curl.InstallPath)
	}
	if curl.InstalledOnRequest == nil || !*curl.InstalledOnRequest {
		t.Errorf("expected the legacy dependency bit false to mean installed on request, got %v", curl.InstalledOnRequest)
	}

	openssl := pkgs[1]
	if !openssl.InstalledAsDependency {
		t.Error("expected openssl installed as dependency")
	}
	if openssl.InstalledOnRequest == nil || *openssl.InstalledOnRequest {
		t.Errorf("expected openssl not installed on request, got %v", openssl.InstalledOnRequest)
	}
}

func TestParseBrewInfoJSON_Casks(t *testing.T) {
	jsonData := `{
		"formulae": [],
		"casks": [
			{
				"token": "firefox",
				"name": ["Mozilla Firefox"],
				"tap": "homebrew/cask",
				"desc": "Web browser",
				"homepage": "https://www.mozilla.org/firefox/",
				"version": "120.0",
				"installed": "120.0",
				"installed_time": 1700000200,
				"deprecated": false,
				"auto_updates": true
			},
			{
				"token": "visual-studio-code",
				"name": ["Microsoft Visual Studio Code"],
				"tap": "homebrew/cask",
				"desc": "Open-source code editor",
				"homepage": "https://code.visualstudio.com/",
				"version": "1.85.0",
				"installed": "",
				"installed_time": 1700000300,
				"deprecated": false,
				"auto_updates": true
			}
		]
	}`

	pkgs, err := parseBrewInfoJSON(jsonData)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(pkgs) != 2 {
		t.Fatalf("expected 2 casks, got %d", len(pkgs))
	}

	ff := pkgs[0]
	if ff.Name != "firefox" {
		t.Errorf("expected name firefox, got %s", ff.Name)
	}
	if ff.Version != "120.0" {
		t.Errorf("expected version 120.0 (from installed field), got %s", ff.Version)
	}
	if ff.Description != "Web browser" {
		t.Errorf("unexpected description: %s", ff.Description)
	}

	// When installed field is empty, falls back to version field
	vscode := pkgs[1]
	if vscode.Version != "1.85.0" {
		t.Errorf("expected version 1.85.0 (fallback from version field), got %s", vscode.Version)
	}
}

func TestParseBrewInfoJSON_InvalidJSON(t *testing.T) {
	_, err := parseBrewInfoJSON("not json")
	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestBrewDetector_ListFormulaeRich_JSONPath(t *testing.T) {
	mock := executor.NewMock()
	mock.SetPath("brew", "/usr/local/bin/brew")

	jsonData := `{
		"formulae": [
			{
				"name": "curl",
				"tap": "homebrew/core",
				"desc": "Get a file from an HTTP, HTTPS or FTP server",
				"license": "curl",
				"homepage": "https://curl.se",
				"deprecated": false,
				"installed": [{"version": "8.4.0", "time": 1700000000, "installed_as_dependency": false, "poured_from_bottle": true}]
			},
			{
				"name": "glib",
				"tap": "homebrew/core",
				"linked_keg": null,
				"installed": [{"version": "2.88.3", "installed_on_request": false}, {"version": "2.90.2", "installed_on_request": true}]
			}
		],
		"casks": []
	}`
	mock.SetCommand(jsonData, "", 0, "/usr/local/bin/brew", "info", "--json=v2", "--installed", "--formula")
	mock.SetCommand("/opt/homebrew/Cellar\n", "", 0, "/usr/local/bin/brew", "--cellar")
	// terraform is installed but missing from brew info, as when its tap is untrusted.
	mock.SetDirEntries("/opt/homebrew/Cellar", []os.DirEntry{
		executor.MockDirEntry("curl", true), executor.MockDirEntry("glib", true), executor.MockDirEntry("terraform", true),
	})
	mock.SetDirEntries("/opt/homebrew/Cellar/curl", []os.DirEntry{executor.MockDirEntry("8.4.0", true)})
	mock.SetDirEntries("/opt/homebrew/Cellar/glib", []os.DirEntry{executor.MockDirEntry("2.88.3", true), executor.MockDirEntry("2.90.2", true)})
	mock.SetDirEntries("/opt/homebrew/Cellar/terraform", []os.DirEntry{executor.MockDirEntry("1.12.2", true)})
	mock.SetSymlink("/opt/homebrew/opt/glib", "../Cellar/glib/2.88.3")
	mock.SetFile("/opt/homebrew/Cellar/terraform/1.12.2/INSTALL_RECEIPT.json", []byte(`{"time": 1750000000, "installed_on_request": true, "source": {"tap": "hashicorp/tap"}}`))

	det := NewBrewDetector(mock)
	pkgs, err := det.ListFormulaeRich(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(pkgs) != 3 {
		t.Fatalf("expected curl, glib and terraform, got %+v", pkgs)
	}
	if pkgs[0].Name != "curl" {
		t.Errorf("expected curl, got %s", pkgs[0].Name)
	}
	if pkgs[0].Description != "Get a file from an HTTP, HTTPS or FTP server" {
		t.Errorf("unexpected description: %s", pkgs[0].Description)
	}
	if pkgs[0].License != "curl" {
		t.Errorf("expected license curl, got %s", pkgs[0].License)
	}
	if glib := pkgs[1]; glib.Name != "glib" || glib.Version != "2.88.3" || !glib.InstalledAsDependency {
		t.Errorf("expected glib at its opt-linked dependency keg, got %+v", glib)
	}
	if tf := pkgs[2]; tf.Name != "terraform" || tf.Version != "1.12.2" || tf.Tap != "hashicorp/tap" || tf.InstalledOnRequest == nil || !*tf.InstalledOnRequest {
		t.Errorf("expected terraform recovered from the Cellar with its receipt, got %+v", tf)
	}
}

func TestBrewDetector_ListFormulaeRich_FallbackToReceipts(t *testing.T) {
	mock := executor.NewMock()
	mock.SetPath("brew", "/opt/homebrew/bin/brew")

	// Make the JSON command fail so it falls back
	mock.SetCommand("", "error", 1, "/opt/homebrew/bin/brew", "info", "--json=v2", "--installed", "--formula")

	// Set up Cellar directory and receipts
	mock.SetDirEntries("/opt/homebrew/Cellar", []os.DirEntry{executor.MockDirEntry("curl", true), executor.MockDirEntry("git", true)})
	mock.SetDirEntries("/opt/homebrew/Cellar/curl", []os.DirEntry{executor.MockDirEntry("8.4.0", true)})
	mock.SetDirEntries("/opt/homebrew/Cellar/git", []os.DirEntry{executor.MockDirEntry("2.43.0", true)})
	mock.SetFile("/opt/homebrew/Cellar/curl/8.4.0/INSTALL_RECEIPT.json", []byte(`{
		"time": 1700000000,
		"installed_as_dependency": false,
		"poured_from_bottle": true,
		"source": {"tap": "homebrew/core"}
	}`))
	mock.SetFile("/opt/homebrew/Cellar/git/2.43.0/INSTALL_RECEIPT.json", []byte(`{
		"time": 1700000100,
		"installed_as_dependency": true,
		"poured_from_bottle": false,
		"source": {"tap": "homebrew/core"}
	}`))

	det := NewBrewDetector(mock)
	pkgs, err := det.ListFormulaeRich(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(pkgs) != 2 {
		t.Fatalf("expected 2 formulae, got %d", len(pkgs))
	}

	// curl should be enriched from receipt
	if pkgs[0].Tap != "homebrew/core" {
		t.Errorf("expected tap homebrew/core, got %s", pkgs[0].Tap)
	}
	if pkgs[0].InstallTimeUnix != 1700000000 {
		t.Errorf("expected install time 1700000000, got %d", pkgs[0].InstallTimeUnix)
	}
	if pkgs[0].InstalledAsDependency {
		t.Error("expected curl not installed as dependency")
	}

	// git should be enriched as dependency
	if !pkgs[1].InstalledAsDependency {
		t.Error("expected git installed as dependency")
	}
	if pkgs[1].PouredFromBottle {
		t.Error("expected git not poured from bottle")
	}
	if pkgs[1].InstalledOnRequest == nil || *pkgs[1].InstalledOnRequest {
		t.Errorf("expected the legacy dependency bit to mean git was not installed on request, got %v", pkgs[1].InstalledOnRequest)
	}
}

func TestBrewDetector_ListFormulaeRich_FailedVersusEmpty(t *testing.T) {
	mock := executor.NewMock()
	mock.SetPath("brew", "/opt/homebrew/bin/brew")
	mock.SetCommand("", "error", 1, "/opt/homebrew/bin/brew", "info", "--json=v2", "--installed", "--formula")
	mock.SetCommand("", "error", 1, "/opt/homebrew/bin/brew", "list", "--formula", "--versions")
	pkgs, err := NewBrewDetector(mock).ListFormulaeRich(context.Background())
	if err == nil || pkgs != nil {
		t.Fatalf("both commands failed: want an error, got %v, %v", pkgs, err)
	}
	if scan := NewBrewScanner(mock, newTestLogger()).FormulaeResult(pkgs, err); scan.Error == "" {
		t.Fatal("both commands failed: want the error on the scan")
	}

	// With nothing installed, brew list exits 1 when the Cellar directory is missing.
	mock.SetCommand(`{"formulae": [], "casks": []}`, "", 0, "/opt/homebrew/bin/brew", "info", "--json=v2", "--installed", "--formula")
	if pkgs, err := NewBrewDetector(absentCellar{mock}).ListFormulaeRich(context.Background()); err != nil || pkgs != nil {
		t.Fatalf("no formulae installed: want no packages and no error, got %v, %v", pkgs, err)
	}
	// A missing formulae array is no evidence that nothing is installed.
	for _, info := range []string{`{}`, `null`} {
		mock.SetCommand(info, "", 0, "/opt/homebrew/bin/brew", "info", "--json=v2", "--installed", "--formula")
		if _, err := NewBrewDetector(absentCellar{mock}).ListFormulaeRich(context.Background()); err == nil {
			t.Fatalf("brew info %s with no Cellar and a failed list: want an error", info)
		}
	}
}

func TestBrewDetector_ListCasksRich_JSONPath(t *testing.T) {
	mock := executor.NewMock()
	mock.SetPath("brew", "/opt/homebrew/bin/brew")

	jsonData := `{
		"formulae": [],
		"casks": [
			{
				"token": "firefox",
				"name": ["Mozilla Firefox"],
				"tap": "homebrew/cask",
				"desc": "Web browser",
				"homepage": "https://www.mozilla.org/firefox/",
				"version": "120.0",
				"installed": "120.0",
				"installed_time": 1700000200,
				"deprecated": false,
				"auto_updates": true
			}
		]
	}`
	mock.SetCommand(jsonData, "", 0, "/opt/homebrew/bin/brew", "info", "--json=v2", "--installed", "--cask")

	det := NewBrewDetector(mock)
	pkgs, err := det.ListCasksRich(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(pkgs) != 1 {
		t.Fatalf("expected 1 cask, got %d", len(pkgs))
	}
	if pkgs[0].Name != "firefox" {
		t.Errorf("expected firefox, got %s", pkgs[0].Name)
	}
	if pkgs[0].Description != "Web browser" {
		t.Errorf("unexpected description: %s", pkgs[0].Description)
	}
	if pkgs[0].InstallTimeUnix != 1700000200 {
		t.Errorf("expected install time 1700000200, got %d", pkgs[0].InstallTimeUnix)
	}
}

func TestBrewDetector_ListCasksRich_FallbackToReceipts(t *testing.T) {
	mock := executor.NewMock()
	mock.SetPath("brew", "/opt/homebrew/bin/brew")

	// JSON command fails
	mock.SetCommand("", "error", 1, "/opt/homebrew/bin/brew", "info", "--json=v2", "--installed", "--cask")

	// Basic list output
	mock.SetCommand("firefox 120.0\n", "", 0, "/opt/homebrew/bin/brew", "list", "--cask", "--versions")

	// Caskroom directory and receipt
	mock.SetDir("/opt/homebrew/Caskroom")
	mock.SetFile("/opt/homebrew/Caskroom/firefox/.metadata/INSTALL_RECEIPT.json", []byte(`{
		"time": 1700000200,
		"installed_as_dependency": false,
		"poured_from_bottle": false,
		"source": {"tap": "homebrew/cask"}
	}`))

	det := NewBrewDetector(mock)
	pkgs, err := det.ListCasksRich(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	if len(pkgs) != 1 {
		t.Fatalf("expected 1 cask, got %d", len(pkgs))
	}
	if pkgs[0].Tap != "homebrew/cask" {
		t.Errorf("expected tap homebrew/cask, got %s", pkgs[0].Tap)
	}
	if pkgs[0].InstallTimeUnix != 1700000200 {
		t.Errorf("expected install time 1700000200, got %d", pkgs[0].InstallTimeUnix)
	}
}

func TestBrewDetector_BrewPrefix_UsesDirExists(t *testing.T) {
	mock := executor.NewMock()

	// Only set directory (not file) — this verifies DirExists is used
	mock.SetDir("/opt/homebrew/Cellar")

	det := NewBrewDetector(mock)
	prefix := det.brewPrefix()

	if prefix != "/opt/homebrew" {
		t.Errorf("expected /opt/homebrew, got %q", prefix)
	}
}

func TestBrewDetector_BrewPrefix_CaskroomOnly(t *testing.T) {
	mock := executor.NewMock()

	// Only Caskroom exists (no Cellar) — should still find the prefix
	mock.SetDir("/opt/homebrew/Caskroom")

	det := NewBrewDetector(mock)
	prefix := det.brewPrefix()

	if prefix != "/opt/homebrew" {
		t.Errorf("expected /opt/homebrew, got %q", prefix)
	}
}

func TestBrewDetector_BrewPrefix_NotFound(t *testing.T) {
	mock := executor.NewMock()
	det := NewBrewDetector(mock)
	prefix := det.brewPrefix()

	if prefix != "" {
		t.Errorf("expected empty prefix, got %q", prefix)
	}
}
