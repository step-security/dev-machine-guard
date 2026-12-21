package detector

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/step-security/dev-machine-guard/internal/execguard"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/tcc"
	"github.com/step-security/dev-machine-guard/internal/versionmeta"
	"howett.net/plist"
)

type ideSpec struct {
	AppName      string
	IDEType      string
	Vendor       string
	AppPath      string   // macOS: /Applications/X.app
	AppPathAlts  []string // macOS: alternate bundle paths (vendor renames, e.g. "Antigravity.app" → "Antigravity IDE.app")
	BinaryPath   string   // macOS: relative to AppPath
	WinPaths     []string // Windows: candidate install dirs (may contain %ENVVAR% and glob patterns)
	WinBinary    string   // Windows: binary relative to install dir
	LinuxPaths   []string // Linux: candidate install dirs (may contain ~ and glob patterns)
	LinuxBinary  string   // Linux: binary name to search in PATH (LookPath)
	VersionFlag  string
	RegistryName string // Windows: override for registry search if DisplayName differs from AppName

	SettingsDirs   []string // User-data directory names in lookup order
	SharedStateDir string   // Shared storage root relative to home
	PolicyDarwin   string   // macOS managed preferences domain
	PolicyWindows  string   // Windows policy subkey under HKLM and HKCU
	PolicyLinux    string   // Linux policy file path, which may start with ~

	// ResolveFunc, when set, owns discovery, identity and version for this
	// IDE; the generic per-platform ladder never runs for it.
	ResolveFunc func(ctx context.Context, exec executor.Executor, spec ideSpec, home string) (model.IDE, bool)
}

// registrySearchName returns the name to use for registry searches.
func (s ideSpec) registrySearchName() string {
	if s.RegistryName != "" {
		return s.RegistryName
	}
	return s.AppName
}

var ideDefinitions = []ideSpec{
	{
		AppName: "Visual Studio Code", IDEType: "vscode", Vendor: "Microsoft",
		SettingsDirs: []string{"Code"}, SharedStateDir: ".vscode-shared",
		PolicyDarwin: "com.microsoft.VSCode", PolicyWindows: `Software\Policies\Microsoft\VSCode`, PolicyLinux: "/etc/vscode/policy.json",
		AppPath: "/Applications/Visual Studio Code.app", BinaryPath: "Contents/Resources/app/bin/code",
		WinPaths: []string{`%PROGRAMFILES%\Microsoft VS Code`, `%LOCALAPPDATA%\Programs\Microsoft VS Code`}, WinBinary: `bin\code.cmd`,
		LinuxPaths: []string{"/usr/share/code", "/usr/lib/code", "/snap/code/current/usr/share/code"}, LinuxBinary: "code",
		VersionFlag: "--version",
	},
	{
		AppName: "Cursor", IDEType: "cursor", Vendor: "Cursor",
		SettingsDirs: []string{"Cursor"},
		PolicyDarwin: "com.todesktop.230313mzl4w4u92", PolicyWindows: `Software\Policies\Microsoft\Cursor`, PolicyLinux: "~/.cursor/policy.json",
		AppPath: "/Applications/Cursor.app", AppPathAlts: []string{"/Applications/Grok Build.app"}, BinaryPath: "Contents/Resources/app/bin/cursor",
		// Use the .cmd console wrapper, not Cursor.exe (GUI binary that briefly opens a window)
		WinPaths: []string{`%LOCALAPPDATA%\Programs\cursor`}, WinBinary: `resources\app\bin\cursor.cmd`,
		LinuxPaths: []string{"/usr/share/cursor", "/opt/Cursor", "~/.local/share/cursor"}, LinuxBinary: "cursor",
		VersionFlag: "--version",
	},
	{
		AppName: "Windsurf", IDEType: "windsurf", Vendor: "Codeium",
		SettingsDirs: []string{"Devin", "Windsurf"}, SharedStateDir: ".devin-shared",
		AppPath: "/Applications/Windsurf.app", AppPathAlts: []string{"/Applications/Devin.app"}, BinaryPath: "Contents/Resources/app/bin/windsurf",
		// macOS BinaryPath points at the CLI shim (Contents/Resources/app/bin/windsurf),
		// NOT the GUI binary Contents/MacOS/Windsurf, matching VS Code and Cursor — the
		// shim prints --version and exits without opening a window. resolveDarwinVersion
		// reads package.json before ever reaching the shim, so it's only a safe fallback.
		// Windows uses the .cmd console wrapper for the same reason.
		WinPaths: []string{`%LOCALAPPDATA%\Programs\Windsurf`, `%LOCALAPPDATA%\Programs\Devin`}, WinBinary: `resources\app\bin\windsurf.cmd`,
		LinuxPaths: []string{"/opt/Windsurf", "/usr/share/windsurf", "~/.local/share/windsurf", "/usr/share/devin-desktop", "/opt/Devin"}, LinuxBinary: "windsurf",
		VersionFlag: "--version",
	},
	{
		AppName: "Antigravity", IDEType: "antigravity", Vendor: "Google",
		SettingsDirs: []string{"Antigravity IDE", "Antigravity"},
		// Google shipped this as "Antigravity.app" (the Coveo build) and later
		// renamed it "Antigravity IDE.app" (bundle id com.google.antigravity-ide,
		// CLI shim bin/antigravity-ide) — both verified in the field, so match both.
		AppPath:     "/Applications/Antigravity IDE.app",
		AppPathAlts: []string{"/Applications/Antigravity.app"},
		// BinaryPath is the CLI shim, NOT the GUI binary Contents/MacOS/Electron.
		// Exec'ing the GUI binary boots the app and hangs (verified: --version on the
		// real bundle initialized the onboarding server and never returned) — the
		// Coveo incident. The shim prints --version in ~1s and exits. resolveDarwinVersion
		// reads package.json first anyway, so the shim is only a safe fallback.
		BinaryPath: "Contents/Resources/app/bin/antigravity-ide",
		// Windows: the per-user install folder was renamed "Antigravity" →
		// "Antigravity IDE" (%LOCALAPPDATA%\Programs\Antigravity IDE\Antigravity IDE.exe);
		// system-wide installs land in %PROGRAMFILES%\Google\Antigravity. Legacy folder
		// kept for older installs. The Phase-2 registry fallback already matches via
		// case-insensitive substring on "Antigravity", so RegistryName stays unset.
		// The .cmd shim follows the macOS rename; package.json fast-path resolves the
		// version regardless, so the shim is only a fallback. (Verified from Google's
		// docs/forums, not a live Windows box.)
		WinPaths:  []string{`%LOCALAPPDATA%\Programs\Antigravity IDE`, `%PROGRAMFILES%\Google\Antigravity`, `%LOCALAPPDATA%\Programs\Antigravity`},
		WinBinary: `resources\app\bin\antigravity-ide.cmd`,
		// Linux: tarball/helper installs land under /opt/antigravity-ide or
		// ~/Applications/antigravity-ide; the CLI is on PATH as "antigravity-ide"
		// (symlinked into /usr/local/bin or ~/.local/bin). Legacy paths kept.
		// (Verified from Google's docs + AUR/community installers, not a live Linux box.)
		LinuxPaths:  []string{"/opt/antigravity-ide/Antigravity-IDE", "/opt/antigravity-ide", "~/Applications/antigravity-ide", "/opt/Antigravity", "/usr/share/antigravity"},
		LinuxBinary: "antigravity-ide",
		VersionFlag: "--version",
	},
	{
		AppName: "Kiro", IDEType: "kiro", Vendor: "Amazon",
		SettingsDirs: []string{"Kiro"}, SharedStateDir: ".kiro-shared",
		// VS Code fork whose name prefixes "Kiro CLI"; resolveKiroIDE proves
		// identity from bundle/package metadata at fixed roots. Never launched.
		AppPath: "/Applications/Kiro.app", BinaryPath: "Contents/Resources/app/bin/code",
		WinPaths: []string{`%LOCALAPPDATA%\Programs\Kiro`}, WinBinary: `Kiro.exe`,
		LinuxPaths: []string{"/usr/share/kiro"}, LinuxBinary: "kiro",
		ResolveFunc: resolveKiroIDE,
	},
	{
		AppName: "Zed", IDEType: "zed", Vendor: "Zed",
		AppPath: "/Applications/Zed.app", BinaryPath: "Contents/MacOS/zed",
		WinPaths: []string{`%LOCALAPPDATA%\Zed`}, WinBinary: "zed.exe",
		LinuxPaths:  []string{"~/.local/zed.app", "/usr/lib/zed"},
		LinuxBinary: "zed",
	},
	{
		AppName: "Microsoft Copilot", IDEType: "microsoft_copilot_desktop", Vendor: "Microsoft",
		AppPath:  "/Applications/Copilot.app",
		WinPaths: []string{`%LOCALAPPDATA%\Programs\Copilot`},
	},
	// JetBrains IDEs — version extracted via product-info.json (macOS + Windows + Linux)
	// or Info.plist fallback (macOS) or registry fallback (Windows).
	// Windows paths use glob patterns because folder names include the version
	// (e.g., "IntelliJ IDEA 2024.3.2").
	// Linux paths include /opt (manual tar.gz), /snap (snap), and Toolbox locations.
	{
		AppName: "IntelliJ IDEA", IDEType: "intellij_idea", Vendor: "JetBrains",
		AppPath:     "/Applications/IntelliJ IDEA.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\IntelliJ IDEA 2*`},
		LinuxPaths:  []string{"/opt/idea-IU-*", "/snap/intellij-idea-ultimate/current", "~/.local/share/JetBrains/Toolbox/apps/IDEA-U/ch-0/*"},
		LinuxBinary: "idea",
	},
	{
		AppName: "IntelliJ IDEA CE", IDEType: "intellij_idea_ce", Vendor: "JetBrains",
		AppPath:     "/Applications/IntelliJ IDEA CE.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\IntelliJ IDEA Community Edition *`},
		LinuxPaths:  []string{"/opt/idea-IC-*", "/snap/intellij-idea-community/current", "~/.local/share/JetBrains/Toolbox/apps/IDEA-C/ch-0/*"},
		LinuxBinary: "idea",
	},
	{
		AppName: "PyCharm", IDEType: "pycharm", Vendor: "JetBrains",
		AppPath:     "/Applications/PyCharm.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\PyCharm 2*`},
		LinuxPaths:  []string{"/opt/pycharm-*", "/snap/pycharm-professional/current", "~/.local/share/JetBrains/Toolbox/apps/PyCharm-P/ch-0/*"},
		LinuxBinary: "pycharm",
	},
	{
		AppName: "PyCharm CE", IDEType: "pycharm_ce", Vendor: "JetBrains",
		AppPath:     "/Applications/PyCharm CE.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\PyCharm Community Edition *`},
		LinuxPaths:  []string{"/opt/pycharm-community-*", "/snap/pycharm-community/current", "~/.local/share/JetBrains/Toolbox/apps/PyCharm-C/ch-0/*"},
		LinuxBinary: "pycharm",
	},
	{
		AppName: "WebStorm", IDEType: "webstorm", Vendor: "JetBrains",
		AppPath:     "/Applications/WebStorm.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\WebStorm *`},
		LinuxPaths:  []string{"/opt/webstorm-*", "/snap/webstorm/current", "~/.local/share/JetBrains/Toolbox/apps/WebStorm/ch-0/*"},
		LinuxBinary: "webstorm",
	},
	{
		AppName: "GoLand", IDEType: "goland", Vendor: "JetBrains",
		AppPath:     "/Applications/GoLand.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\GoLand *`},
		LinuxPaths:  []string{"/opt/goland-*", "/snap/goland/current", "~/.local/share/JetBrains/Toolbox/apps/GoLand/ch-0/*"},
		LinuxBinary: "goland",
	},
	{
		AppName: "Rider", IDEType: "rider", Vendor: "JetBrains",
		AppPath:      "/Applications/Rider.app",
		WinPaths:     []string{`%PROGRAMFILES%\JetBrains\JetBrains Rider *`},
		RegistryName: "JetBrains Rider",
		LinuxPaths:   []string{"/opt/rider-*", "/snap/rider/current", "~/.local/share/JetBrains/Toolbox/apps/Rider/ch-0/*"},
		LinuxBinary:  "rider",
	},
	{
		AppName: "PhpStorm", IDEType: "phpstorm", Vendor: "JetBrains",
		AppPath:     "/Applications/PhpStorm.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\PhpStorm *`},
		LinuxPaths:  []string{"/opt/phpstorm-*", "/snap/phpstorm/current", "~/.local/share/JetBrains/Toolbox/apps/PhpStorm/ch-0/*"},
		LinuxBinary: "phpstorm",
	},
	{
		AppName: "RubyMine", IDEType: "rubymine", Vendor: "JetBrains",
		AppPath:     "/Applications/RubyMine.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\RubyMine *`},
		LinuxPaths:  []string{"/opt/rubymine-*", "/snap/rubymine/current", "~/.local/share/JetBrains/Toolbox/apps/RubyMine/ch-0/*"},
		LinuxBinary: "rubymine",
	},
	{
		AppName: "CLion", IDEType: "clion", Vendor: "JetBrains",
		AppPath:     "/Applications/CLion.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\CLion *`},
		LinuxPaths:  []string{"/opt/clion-*", "/snap/clion/current", "~/.local/share/JetBrains/Toolbox/apps/CLion/ch-0/*"},
		LinuxBinary: "clion",
	},
	{
		AppName: "DataGrip", IDEType: "datagrip", Vendor: "JetBrains",
		AppPath:     "/Applications/DataGrip.app",
		WinPaths:    []string{`%PROGRAMFILES%\JetBrains\DataGrip *`},
		LinuxPaths:  []string{"/opt/datagrip-*", "/snap/datagrip/current", "~/.local/share/JetBrains/Toolbox/apps/DataGrip/ch-0/*"},
		LinuxBinary: "datagrip",
	},
	{
		AppName: "Fleet", IDEType: "fleet", Vendor: "JetBrains",
		AppPath:     "/Applications/Fleet.app",
		LinuxPaths:  []string{"~/.local/share/JetBrains/Toolbox/apps/Fleet/ch-0/*"},
		LinuxBinary: "fleet",
	},
	{
		AppName: "Android Studio", IDEType: "android_studio", Vendor: "Google",
		AppPath:     "/Applications/Android Studio.app",
		WinPaths:    []string{`%PROGRAMFILES%\Android\Android Studio`},
		LinuxPaths:  []string{"/opt/android-studio", "/usr/local/android-studio", "~/.local/share/JetBrains/Toolbox/apps/AndroidStudio/ch-0/*"},
		LinuxBinary: "studio.sh",
	},
	// Other IDEs
	{
		AppName: "Eclipse", IDEType: "eclipse", Vendor: "Eclipse Foundation",
		AppPath:     "/Applications/Eclipse.app",
		WinPaths:    []string{`%PROGRAMFILES%\eclipse`, `C:\eclipse`, `%USERPROFILE%\eclipse\*\eclipse`},
		LinuxPaths:  []string{"/opt/eclipse", "/usr/lib/eclipse", "/snap/eclipse/current", "~/eclipse/*/eclipse"},
		LinuxBinary: "eclipse",
	},
	{AppName: "Xcode", IDEType: "xcode", Vendor: "Apple", AppPath: "/Applications/Xcode.app"},
}

// IDEDetector detects installed IDEs and AI desktop apps.
type IDEDetector struct {
	skipper *tcc.Skipper
	log     *progress.Logger
	exec    executor.Executor
}

func NewIDEDetector(exec executor.Executor) *IDEDetector {
	return &IDEDetector{exec: exec, log: progress.NewNoop()}
}

func (d *IDEDetector) WithSkipper(s *tcc.Skipper) *IDEDetector { d.skipper = s; return d }

func (d *IDEDetector) WithLogger(log *progress.Logger) *IDEDetector { d.log = log; return d }

func (d *IDEDetector) Detect(ctx context.Context) []model.IDE {
	var results []model.IDE
	var darwinHome string
	if d.exec.GOOS() == model.PlatformDarwin {
		darwinHome = getHomeDir(d.exec)
	}

	for _, spec := range ideDefinitions {
		if spec.ResolveFunc != nil {
			if ide, ok := spec.ResolveFunc(ctx, d.exec, spec, darwinHome); ok {
				results = append(results, ide)
			}
			continue
		}
		switch d.exec.GOOS() {
		case model.PlatformWindows:
			if ide, ok := d.detectWindows(ctx, spec); ok {
				results = append(results, ide)
			}
		case model.PlatformDarwin:
			if ide, ok := d.detectDarwin(ctx, spec, darwinHome); ok {
				results = append(results, ide)
			}
		default: // linux and other unix
			if ide, ok := d.detectLinux(ctx, spec); ok {
				results = append(results, ide)
			}
		}
	}

	// Classic Visual Studio (Windows-only): discovered via VS setup instance
	// data, not a fixed install path, so it isn't part of ideDefinitions.
	results = append(results, d.detectVisualStudio()...)

	d.readSettings(ctx, results)

	return results
}

func (d *IDEDetector) detectDarwin(ctx context.Context, spec ideSpec, home string) (model.IDE, bool) {
	appPath, system := d.resolveDarwinAppPath(spec, home)
	if appPath == "" {
		return model.IDE{}, false
	}
	return model.IDE{
		IDEType: spec.IDEType, Version: d.resolveDarwinVersion(ctx, spec, appPath, system), InstallPath: appPath,
		Vendor: spec.Vendor, IsInstalled: true,
	}, true
}

// resolveDarwinAppPath prefers all system bundle names, including older names,
// before checking the user's Applications folder. The bool identifies a system bundle.
func (d *IDEDetector) resolveDarwinAppPath(spec ideSpec, home string) (string, bool) {
	paths := append([]string{spec.AppPath}, spec.AppPathAlts...)
	for _, path := range paths {
		if d.exec.DirExists(path) {
			return path, true
		}
	}
	for _, path := range paths {
		userPath := filepath.Join(home, path)
		if linkFreeUnder(d.exec, filepath.Dir(userPath), filepath.Base(userPath)) && d.exec.DirExists(userPath) {
			return userPath, false
		}
	}
	return "", false
}

// resolveDarwinVersion tries package.json, product-info.json, Info.plist,
// and finally the binary --version in that order, all relative to the
// resolved appPath. The static-first order is critical because some IDEs'
// BinaryPath historically pointed at Contents/MacOS/<App> (a GUI binary) —
// invoking that flashes a window and, on a real Antigravity install,
// initializes the app and hangs (the Coveo incident). Apple-signed apps
// always carry CFBundleShortVersionString in Info.plist, so the exec path
// is a last-ditch fallback for bundles missing both package.json and the
// plist key. Mirrors resolveWindowsVersionFromDir's package.json fast-path.
func (d *IDEDetector) resolveDarwinVersion(ctx context.Context, spec ideSpec, appPath string, system bool) string {
	reader := d.exec
	if !system {
		reader = d.exec.GuardedFiles([]string{appPath}, nil, maxJSONConfigBytes)
	}
	// 1. package.json — covers Electron IDEs (VS Code, Cursor, Windsurf, Antigravity, and any future Electron-based IDE).
	if v := readJSONVersion(reader, filepath.Join(appPath, "Contents", "Resources", "app", "package.json")); v != "unknown" {
		return v
	}
	// 2. product-info.json — JetBrains IDEs.
	if v := readJSONVersion(reader, filepath.Join(appPath, "Contents", "Resources", "product-info.json")); v != "unknown" {
		return v
	}
	// 3. Info.plist — every signed .app carries CFBundleShortVersionString
	//    (Zed, Claude.app, Copilot.app, Xcode, Eclipse on macOS, …).
	plistPath := filepath.Join(appPath, "Contents", "Info.plist")
	if !system {
		// A privileged scan must never run a user's bundle to learn its version.
		if _, v, ok := readBundleInfo(reader, plistPath); ok && v != "" {
			return v
		}
		return "unknown"
	}
	if v := readPlistVersion(ctx, d.exec, plistPath); v != "unknown" {
		return v
	}
	// 4. Last-resort binary exec. Every IDE's BinaryPath is a CLI shim
	//    (VS Code/Cursor/Windsurf/Antigravity → Contents/Resources/app/bin/<name>),
	//    never a Contents/MacOS/<App> GUI binary, so even this fallback can't
	//    flash a window. In practice it's rarely reached: package.json (Electron
	//    forks) or Info.plist (everything else) resolves first. Zed reaches here
	//    only in theory — it has no VersionFlag, so the guard below is false and
	//    it resolves purely from Info.plist.
	if spec.BinaryPath != "" && spec.VersionFlag != "" {
		binaryFull := filepath.Join(appPath, spec.BinaryPath)
		if d.exec.FileExists(binaryFull) {
			return runVersionCmd(ctx, d.exec, binaryFull, spec.VersionFlag)
		}
	}
	return "unknown"
}

func (d *IDEDetector) detectLinux(ctx context.Context, spec ideSpec) (model.IDE, bool) {
	homeDir := getHomeDir(d.exec)

	// Phase 1: Check known install directories
	for _, linuxPath := range spec.LinuxPaths {
		resolved := expandTilde(linuxPath, homeDir)
		installDir, ok := d.resolveInstallDir(resolved)
		if !ok {
			continue
		}

		version := d.resolveLinuxVersion(ctx, spec, installDir)
		return model.IDE{
			IDEType: spec.IDEType, Version: version, InstallPath: installDir,
			Vendor: spec.Vendor, IsInstalled: true,
		}, true
	}

	// Phase 2: PATH fallback — find the binary via LookPath
	if spec.LinuxBinary != "" {
		binPath, err := d.exec.LookPath(spec.LinuxBinary)
		if err == nil {
			version := d.resolveLinuxVersionFromBinary(ctx, spec, binPath)
			return model.IDE{
				IDEType: spec.IDEType, Version: version, InstallPath: binPath,
				Vendor: spec.Vendor, IsInstalled: true,
			}, true
		}
	}

	// Phase 3: .desktop file fallback — discovers IDEs installed at non-standard paths.
	// Equivalent to Windows registry lookup: .desktop files are registered by package
	// managers, snap, flatpak, and even manual installs that add app launcher entries.
	if spec.LinuxBinary != "" {
		if installDir, ok := d.discoverViaDesktopFile(spec, homeDir); ok {
			version := d.resolveLinuxVersion(ctx, spec, installDir)
			return model.IDE{
				IDEType: spec.IDEType, Version: version, InstallPath: installDir,
				Vendor: spec.Vendor, IsInstalled: true,
			}, true
		}
	}

	return model.IDE{}, false
}

// resolveLinuxVersion determines the IDE version on Linux.
// Prefers the binary within installDir to avoid version mismatch with a different
// install found via PATH. Falls back to PATH lookup, then metadata files.
func (d *IDEDetector) resolveLinuxVersion(ctx context.Context, spec ideSpec, installDir string) string {
	// Static-first (mirrors macOS resolveDarwinVersion and Windows
	// resolveWindowsVersionFromDir): read package.json before exec'ing any
	// binary, so an Electron IDE whose in-dir binary is the GUI app rather
	// than a CLI shim can't flash a window or hang on --version. Electron
	// forks keep the version in resources/app/package.json; JetBrains/Eclipse
	// have none there and fall through to the existing logic unchanged.
	if v := readJSONVersion(d.exec, filepath.Join(installDir, "resources", "app", "package.json")); v != "unknown" {
		return v
	}

	// product-info.json at the root of the install dir (JetBrains, some Electron apps)
	if v := readJSONVersion(d.exec, filepath.Join(installDir, "product-info.json")); v != "unknown" {
		return v
	}

	// .eclipseproduct at the root (Eclipse)
	if v := readEclipseProductVersion(d.exec, filepath.Join(installDir, ".eclipseproduct")); v != "unknown" {
		return v
	}

	// Exec last, and only the CLI shim. `<installDir>/<LinuxBinary>` is the
	// Electron GUI binary for every VS Code fork (/opt/Cursor/cursor launches
	// Cursor; the CLI is bin/cursor), so it is no longer a candidate.
	if spec.LinuxBinary != "" && spec.VersionFlag != "" {
		localBin := filepath.Join(installDir, "bin", spec.LinuxBinary)
		if d.exec.FileExists(localBin) {
			if v := runVersionCmd(ctx, d.exec, localBin, spec.VersionFlag); v != "unknown" {
				return v
			}
		}

		// Fall back to PATH (may be a different install, but better than unknown)
		if binPath, err := d.exec.LookPath(spec.LinuxBinary); err == nil {
			if v := runVersionCmd(ctx, d.exec, binPath, spec.VersionFlag); v != "unknown" {
				return v
			}
		}
	}

	return "unknown"
}

// resolveLinuxVersionFromBinary versions an IDE found only as a name on
// $PATH, where no install directory matched and so no metadata path is known
// up front. It recovers one by walking up to the install root, and execs only
// if that finds nothing — previously it went straight to `<binary> --version`,
// the same launch-it-sight-unseen shape as the LM Studio bug.
func (d *IDEDetector) resolveLinuxVersionFromBinary(ctx context.Context, spec ideSpec, binPath string) string {
	if root, ok := d.linuxInstallRootFromBinary(binPath); ok {
		return d.resolveLinuxVersion(ctx, spec, root)
	}
	if spec.VersionFlag == "" {
		return "unknown"
	}
	return runVersionCmd(ctx, d.exec, binPath, spec.VersionFlag)
}

// linuxInstallRootFromBinary walks up from a resolved binary looking for the
// directory carrying an IDE's version metadata: /usr/bin/code symlinks to
// /usr/share/code/bin/code, two levels below its resources/app/package.json.
// Bounded, so a binary outside any install tree costs a handful of stats.
func (d *IDEDetector) linuxInstallRootFromBinary(binPath string) (string, bool) {
	resolved, err := d.exec.EvalSymlinks(binPath)
	if err != nil || resolved == "" {
		resolved = binPath
	}
	dir := filepath.Dir(resolved)
	for i := 0; i < maxLinuxInstallRootDepth; i++ {
		if dir == "" || dir == "/" || dir == "." {
			return "", false
		}
		for _, marker := range []string{
			filepath.Join(dir, "resources", "app", "package.json"),
			filepath.Join(dir, "product-info.json"),
			filepath.Join(dir, ".eclipseproduct"),
		} {
			if d.exec.FileExists(marker) {
				return dir, true
			}
		}
		dir = filepath.Dir(dir)
	}
	return "", false
}

func (d *IDEDetector) detectWindows(ctx context.Context, spec ideSpec) (model.IDE, bool) {
	// Phase 1: Try hardcoded paths (fast, no registry)
	for _, winPath := range spec.WinPaths {
		resolved := resolveEnvPath(d.exec, winPath)

		installDir, ok := d.resolveInstallDir(resolved)
		if !ok {
			continue
		}

		version := d.resolveWindowsVersion(ctx, spec, installDir)
		return model.IDE{
			IDEType: spec.IDEType, Version: version, InstallPath: installDir,
			Vendor: spec.Vendor, IsInstalled: true,
		}, true
	}

	// Phase 2: Registry fallback — discover install path from Uninstall keys.
	// Catches IDEs installed at non-standard paths (e.g., D:\Tools\VSCode).
	if installDir, version, ok := d.discoverViaRegistry(ctx, spec); ok {
		return model.IDE{
			IDEType: spec.IDEType, Version: version, InstallPath: installDir,
			Vendor: spec.Vendor, IsInstalled: true,
		}, true
	}

	return model.IDE{}, false
}

// resolveWindowsVersion determines the IDE version using multiple strategies.
func (d *IDEDetector) resolveWindowsVersion(ctx context.Context, spec ideSpec, installDir string) string {
	version := d.resolveWindowsVersionFromDir(ctx, spec, installDir)
	if version == "unknown" {
		version = readRegistryVersion(ctx, d.exec, spec.registrySearchName())
	}
	return version
}

// resolveWindowsVersionFromDir tries package.json, the binary,
// product-info.json, and .eclipseproduct in that order. The
// package.json fast-path covers VS Code-derived Electron IDEs (VS
// Code, Cursor, Windsurf, Antigravity) so we don't shell out to the
// bin\*.cmd shim — that shim spawns cmd.exe, which flashes a console
// under Task Scheduler. JetBrains and Zed have no package.json at
// that path and fall through unchanged. Registry lookup is the
// caller's final fallback.
func (d *IDEDetector) resolveWindowsVersionFromDir(ctx context.Context, spec ideSpec, installDir string) string {
	if v := readJSONVersion(d.exec, filepath.Join(installDir, "resources", "app", "package.json")); v != "unknown" {
		return v
	}

	version := "unknown"

	if spec.WinBinary != "" && spec.VersionFlag != "" {
		binaryFull := filepath.Join(installDir, spec.WinBinary)
		if d.exec.FileExists(binaryFull) {
			version = runVersionCmd(ctx, d.exec, binaryFull, spec.VersionFlag)
		}
	}

	if version == "unknown" {
		version = readJSONVersion(d.exec, filepath.Join(installDir, "product-info.json"))
	}

	if version == "unknown" {
		version = readEclipseProductVersion(d.exec, filepath.Join(installDir, ".eclipseproduct"))
	}

	return version
}

// discoverViaRegistry attempts to find an IDE's install location from Windows
// Uninstall registry keys. This is a fallback for IDEs installed at non-standard paths.
func (d *IDEDetector) discoverViaRegistry(ctx context.Context, spec ideSpec) (string, string, bool) {
	info := readRegistryInstallInfo(ctx, d.exec, spec.registrySearchName())

	if info.InstallLocation == "" {
		return "", "", false
	}

	if !d.exec.DirExists(info.InstallLocation) {
		return "", "", false
	}

	// Resolve version from the discovered directory
	version := d.resolveWindowsVersionFromDir(ctx, spec, info.InstallLocation)

	// Use registry DisplayVersion as final fallback (avoids redundant registry query)
	if version == "unknown" && info.Version != "" {
		version = info.Version
	}

	return info.InstallLocation, version, true
}

// resolveInstallDir resolves a Windows path to an install directory.
// Supports glob patterns (e.g., "C:\Program Files\JetBrains\GoLand *")
// for IDEs that embed version numbers in folder names.
// When multiple matches exist, returns the most recently modified directory
// (more reliable than lexicographic sort which fails for "2024.9" vs "2024.10").
func (d *IDEDetector) resolveInstallDir(resolved string) (string, bool) {
	if !strings.ContainsAny(resolved, "*?[") {
		if d.exec.DirExists(resolved) {
			return resolved, true
		}
		return "", false
	}

	matches, err := d.exec.Glob(resolved)
	if err != nil || len(matches) == 0 {
		return "", false
	}

	// Filter to directories and pick the most recently modified one
	var newest string
	var newestTime int64
	for _, m := range matches {
		if !d.exec.DirExists(m) {
			continue
		}
		info, err := d.exec.Stat(m)
		if err != nil {
			// Can't stat — still consider it as a candidate
			if newest == "" {
				newest = m
			}
			continue
		}
		mtime := info.ModTime().Unix()
		if mtime > newestTime {
			newestTime = mtime
			newest = m
		}
	}

	if newest == "" {
		return "", false
	}
	return newest, true
}

// maxLinuxInstallRootDepth covers the deepest real layout
// (/usr/share/code/bin/code -> /usr/share/code is two, Toolbox one more).
const maxLinuxInstallRootDepth = 3

// runVersionCmd runs a binary with a version flag and extracts the first line.
// Guarded by execguard — every spec in this table names a desktop application,
// so on Linux it refuses an Electron app's entry point and on macOS a
// Gatekeeper-rejected quarantined binary.
func runVersionCmd(ctx context.Context, exec executor.Executor, binary, flag string) string {
	if ElevatedInventory(exec) {
		return "unknown"
	}
	if safe, _ := execguard.SafeToExec(ctx, exec, binary); !safe {
		return "unknown"
	}
	stdout, _, _, err := exec.RunWithTimeout(ctx, 10*time.Second, binary, flag)
	if err != nil {
		return "unknown"
	}
	lines := strings.SplitN(stdout, "\n", 2)
	if len(lines) > 0 {
		v := strings.TrimSpace(lines[0])
		if v != "" {
			return v
		}
	}
	return "unknown"
}

// readJSONVersion reads the top-level "version" field from a JSON file.
// Used for both JetBrains product-info.json and the VS Code-family
// resources/app/package.json — both expose the same shape. Returns
// "unknown" if the file does not exist or cannot be parsed.
func readJSONVersion(exec executor.Executor, filePath string) string {
	data, err := exec.ReadFile(filePath)
	if err != nil {
		return "unknown"
	}
	var info struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &info); err != nil || info.Version == "" {
		return "unknown"
	}
	return info.Version
}

// readEclipseProductVersion reads the "version" property from an .eclipseproduct file.
// The file uses Java properties format (key=value per line).
func readEclipseProductVersion(exec executor.Executor, filePath string) string {
	data, err := exec.ReadFile(filePath)
	if err != nil {
		return "unknown"
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "version=") {
			v := strings.TrimPrefix(line, "version=")
			if v != "" {
				return v
			}
		}
	}
	return "unknown"
}

// readPlistVersion reads CFBundleShortVersionString from an Info.plist (macOS).
func readPlistVersion(ctx context.Context, exec executor.Executor, plistPath string) string {
	if !exec.FileExists(plistPath) {
		return "unknown"
	}
	stdout, _, _, err := exec.Run(ctx, "/usr/libexec/PlistBuddy", "-c", "Print :CFBundleShortVersionString", plistPath)
	if err == nil {
		v := strings.TrimSpace(stdout)
		if v != "" {
			return v
		}
	}
	return "unknown"
}

// readBundleInfo reads CFBundleIdentifier and CFBundleShortVersionString from
// an .app's Info.plist in-process (XML or binary), so proving a bundle's
// identity launches nothing. ok is false when the file is missing, over 1 MiB,
// or unparsable. Either field may be absent.
func readBundleInfo(exec executor.Executor, plistPath string) (bundleID, shortVersion string, ok bool) {
	if !regularFileWithin(exec, plistPath, 1<<20) {
		return "", "", false
	}
	data, err := exec.ReadFile(plistPath)
	if err != nil {
		return "", "", false
	}
	var info struct {
		BundleID     string `plist:"CFBundleIdentifier"`
		ShortVersion string `plist:"CFBundleShortVersionString"`
	}
	if _, err := plist.Unmarshal(data, &info); err != nil {
		return "", "", false
	}
	return info.BundleID, info.ShortVersion, true
}

// resolveKiroIDE is the Kiro IDE's ResolveFunc. Kiro's name prefixes "Kiro
// CLI", so the generic ladder (PATH names, .desktop files, Windows Uninstall
// DisplayName substrings) could return the wrong product; instead only the
// fixed root per platform is accepted, and only once its own metadata names
// Kiro. Every path touched is first proven link-free from the root down, so
// nothing is ever followed into a location the fixed root does not own.
// Nothing here is exec'd.
func resolveKiroIDE(_ context.Context, exec executor.Executor, spec ideSpec, home string) (model.IDE, bool) {
	root, binary, meta := spec.LinuxPaths[0], spec.LinuxBinary, "resources/app/package.json"
	switch exec.GOOS() {
	case model.PlatformDarwin:
		binary, meta = spec.BinaryPath, "Contents/Info.plist"
		if ide, ok := readKiroIDE(exec, spec, spec.AppPath, binary, meta); ok {
			return ide, true
		}
		root = filepath.Join(home, spec.AppPath)
		if _, err := exec.Readlink(filepath.Dir(root)); err == nil {
			return model.IDE{}, false
		}
		exec = exec.GuardedFiles([]string{root}, nil, maxJSONConfigBytes)
	case model.PlatformWindows:
		root, binary = resolveEnvPath(exec, spec.WinPaths[0]), spec.WinBinary
	}
	return readKiroIDE(exec, spec, root, binary, meta)
}

func readKiroIDE(exec executor.Executor, spec ideSpec, root, binary, meta string) (model.IDE, bool) {
	if !linkFreeUnder(exec, root, binary) || !linkFreeUnder(exec, root, meta) {
		return model.IDE{}, false
	}
	if !exec.FileExists(filepath.Join(root, binary)) {
		return model.IDE{}, false
	}

	var version string
	if exec.GOOS() == model.PlatformDarwin {
		id, shortVersion, ok := readBundleInfo(exec, filepath.Join(root, meta))
		if !ok || id != "dev.kiro.desktop" {
			return model.IDE{}, false
		}
		version = shortVersion
	} else if name, v := readNPMManifest(exec, filepath.Join(root, "resources", "app"), siblingManifestMaxBytes); name == "Kiro" {
		version = v
	} else {
		return model.IDE{}, false
	}
	if !versionmeta.IsVersionLike(version) {
		version = "unknown"
	}
	return model.IDE{
		IDEType: spec.IDEType, Version: version, InstallPath: root,
		Vendor: spec.Vendor, IsInstalled: true,
	}, true
}

// linkFreeUnder reports whether root and each component of rel beneath it is
// not a symlink or junction, checked top-down with Readlink — which does not
// follow its final component — so a link is seen before anything is resolved
// through it. Absent components pass (Readlink fails on them too); the caller's
// own Stat decides existence afterwards, on a path now known to be plain.
func linkFreeUnder(exec executor.Executor, root, rel string) bool {
	p := root
	if _, err := exec.Readlink(p); err == nil {
		return false
	}
	for _, part := range splitPathAny(rel) {
		p = filepath.Join(p, part)
		if _, err := exec.Readlink(p); err == nil {
			return false
		}
	}
	return true
}

// registryInstallInfo holds version and install path from Windows Uninstall registry keys.
type registryInstallInfo struct {
	Version         string
	InstallLocation string
}

// readRegistryInstallInfo and readRegistryVersion are implemented in
// registry_windows.go (native API) and registry_other.go (stub).

// discoverViaDesktopFile searches XDG .desktop files for an IDE's install location.
// This is the Linux equivalent of the Windows registry fallback — .desktop files are
// created by package managers, snap, flatpak, and manual installs with app launcher entries.
// Each file contains an Exec= line pointing to the real binary path.
func (d *IDEDetector) discoverViaDesktopFile(spec ideSpec, homeDir string) (string, bool) {
	desktopDirs := []string{
		"/usr/share/applications",
		"/usr/local/share/applications",
		filepath.Join(homeDir, ".local", "share", "applications"),
		"/var/lib/flatpak/exports/share/applications",
		"/var/lib/snapd/desktop/applications",
	}

	desktopName := spec.LinuxBinary + ".desktop"

	for _, dir := range desktopDirs {
		desktopPath := filepath.Join(dir, desktopName)
		data, err := d.exec.ReadFile(desktopPath)
		if err != nil {
			continue
		}

		execPath := parseDesktopExec(string(data))
		if execPath == "" {
			continue
		}

		// Resolve the install directory: walk up from the binary to find the app root.
		// e.g., /usr/share/code/bin/code -> /usr/share/code
		// e.g., /opt/Windsurf/bin/windsurf -> /opt/Windsurf
		installDir := resolveInstallDirFromBinary(execPath)
		if d.exec.DirExists(installDir) {
			return installDir, true
		}
	}

	return "", false
}

// parseDesktopExec extracts the binary path from the first Exec= line in a .desktop file.
// Handles wrapper commands like "env VAR=val /snap/bin/code %U" by scanning tokens
// for the first absolute path.
func parseDesktopExec(content string) string {
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Exec=") {
			continue
		}
		execValue := strings.TrimPrefix(line, "Exec=")
		parts := strings.Fields(execValue)

		// Find the first token that looks like an absolute path
		for _, token := range parts {
			// Skip field codes (%F, %U, etc.) and flags (--foo)
			if strings.HasPrefix(token, "%") || strings.HasPrefix(token, "-") {
				continue
			}
			// Skip env var assignments (VAR=val)
			if strings.Contains(token, "=") && !strings.HasPrefix(token, "/") {
				continue
			}
			if strings.HasPrefix(token, "/") {
				return token
			}
		}
	}
	return ""
}

// resolveInstallDirFromBinary walks up from a binary path to find the app root directory.
// Handles two common layouts:
//   - /usr/share/code/bin/code           -> /usr/share/code
//   - /usr/share/cursor/resources/app/bin/cursor -> /usr/share/cursor
func resolveInstallDirFromBinary(binPath string) string {
	dir := filepath.Dir(binPath)
	base := filepath.Base(dir)

	if base != "bin" {
		return dir
	}

	parent := filepath.Dir(dir)

	// Check for resources/app/bin layout (Electron apps like Cursor)
	// /usr/share/cursor/resources/app/bin/cursor -> /usr/share/cursor
	if filepath.Base(parent) == "app" && filepath.Base(filepath.Dir(parent)) == "resources" {
		return filepath.Dir(filepath.Dir(parent))
	}

	// Simple /bin/ layout: /usr/share/code/bin/code -> /usr/share/code
	return parent
}
