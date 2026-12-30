package model

// ScanResult is the community-mode JSON output structure.
type ScanResult struct {
	AgentVersion      string          `json:"agent_version"`
	AgentURL          string          `json:"agent_url"`
	ScanTimestamp     int64           `json:"scan_timestamp"`
	ScanTimestampISO  string          `json:"scan_timestamp_iso"`
	Device            Device          `json:"device"`
	AIAgentsAndTools  []AITool        `json:"ai_agents_and_tools"`
	IDEInstallations  []IDE           `json:"ide_installations"`
	IDEExtensions     []Extension     `json:"ide_extensions"`
	MCPConfigs        []MCPConfig     `json:"mcp_configs"`
	NodePkgManagers   []PkgManager    `json:"node_package_managers"`
	NodePackages      []any           `json:"node_packages"`
	NodeProjects      []ProjectInfo   `json:"node_projects"`
	BrewPkgManager    *PkgManager     `json:"brew_package_manager,omitempty"`
	BrewFormulae      []BrewPackage   `json:"brew_formulae"`
	BrewCasks         []BrewPackage   `json:"brew_casks"`
	PythonPkgManagers []PkgManager    `json:"python_package_managers"`
	PythonPackages    []PythonPackage `json:"python_packages"`
	PythonProjects    []ProjectInfo   `json:"python_projects"`
	SystemPkgManager  *PkgManager     `json:"system_package_manager,omitempty"`
	SystemPackages    []SystemPackage `json:"system_packages"`
	SnapPkgManager    *PkgManager     `json:"snap_package_manager,omitempty"`
	SnapPackages      []SystemPackage `json:"snap_packages"`
	FlatpakPkgManager *PkgManager     `json:"flatpak_package_manager,omitempty"`
	FlatpakPackages   []SystemPackage `json:"flatpak_packages"`

	// WindowsPackageScans holds the Windows system package sources (arp,
	// choco, scoop, winget); Windows only.
	WindowsPackageScans []SystemPackageScanResult `json:"windows_package_scans,omitempty"`
	// RuntimeScan is the language runtime inventory; nil when disabled.
	RuntimeScan *RuntimeScanResult `json:"runtime_scan,omitempty"`

	NPMRCAudit *NPMRCAudit `json:"npmrc_audit,omitempty"`
	PipAudit   *PipAudit   `json:"pip_audit,omitempty"`
	PnpmAudit  *PnpmAudit  `json:"pnpm_audit,omitempty"`
	BunAudit   *BunAudit   `json:"bun_audit,omitempty"`
	YarnAudit  *YarnAudit  `json:"yarn_audit,omitempty"`

	// AgentSkills is the flat list of discovered AI agent skills. AgentSkillScan
	// is the phase summary; its non-nil presence is the "scan ran" sentinel (a
	// nil section must never cause the backend to delete skill state).
	AgentSkills    []AgentSkill        `json:"agent_skills,omitempty"`
	AgentSkillScan *AgentSkillScanInfo `json:"agent_skill_scan,omitempty"`

	// CredentialScan is the credential-location inventory. Nil means the phase
	// did not run, which is the only "no information" signal a reader has — a
	// non-nil section with zero findings means it ran and found nothing.
	CredentialScan *CredentialScanInfo `json:"credential_scan,omitempty"`

	// BrowserExtensionScan is the browser extension inventory. Nil means the
	// phase did not run — the only "no information" signal a reader has, and the
	// difference between it and a section carrying zero findings is what keeps a
	// skipped scan from erasing a device's extensions.
	BrowserExtensionScan *BrowserExtensionScanInfo `json:"browser_extension_scan,omitempty"`

	// Nil plugin coverage means unreported, not an empty inventory.
	AgentPlugins *AgentPlugins `json:"agent_plugins,omitempty"`

	// Nil agent configuration means unreported; the backend keeps stored state.
	AgentConfig *AgentConfigScan `json:"agent_config,omitempty"`

	// NodeGlobalPackages are packages installed with -g, per global folder.
	NodeGlobalPackages []ProjectInfo `json:"node_global_packages,omitempty"`
	// CompletedChecks names the package checks that ran in a staged scan. A check
	// that is not named did not run, which is not the same as nothing found.
	CompletedChecks []string `json:"completed_checks,omitempty"`
	// RuleScan is the suspicious file check. Nil means that it did not run.
	RuleScan *RuleScan `json:"rule_scan,omitempty"`

	Summary Summary `json:"summary"`
}

// Names in ScanResult.CompletedChecks.
const (
	CheckNPM      = "npm_packages"
	CheckPython   = "python_packages"
	CheckHomebrew = "homebrew_packages"
)

type Device struct {
	// NoUserLoggedIn is the OS session state, independent of attribution: a
	// provisioned user_id keeps UserIdentity while the session has no user.
	NoUserLoggedIn bool   `json:"-"`
	Hostname       string `json:"hostname"`
	// SerialNumber is the probed hardware serial. DeviceID is the identity
	// every backend call uses: the same value unless a device identity template
	// is configured (STEPSEC_DEVICE_ID / config.json device_id), in which case
	// it is the expanded, sanitized template and DeviceIDSource says where it
	// came from ("env" | "config" | "serial"). See internal/device/identity.go.
	SerialNumber   string `json:"serial_number"`
	DeviceID       string `json:"device_id,omitempty"`
	DeviceIDSource string `json:"device_id_source,omitempty"`
	// DeviceIDTemplate is the identity template in force when it carries a
	// token ("{hostname}"), so the dashboard can tell a host-name identity
	// from a hardware one. Empty for the hardware serial and for a literal id.
	DeviceIDTemplate string `json:"device_id_template,omitempty"`
	// UserToken names the signed-in user this run scanned for: the account's
	// short name plus a fingerprint of the full principal (device.UserToken),
	// the same value that scopes per-session state on a shared host. Empty
	// for a service account. The backend files the upload under this user of
	// the device.
	UserToken string `json:"user_token,omitempty"`
	// DeviceTag is the admin-set label from the agent configuration
	// (config.json device_tag); empty when none is configured.
	DeviceTag string `json:"device_tag,omitempty"`
	// IdentityIncomplete: a token expanded empty ({serial} with no usable
	// serial); DeviceID is "" and the run must not upload.
	// PerSessionScanning: this host scans every signed-in session separately
	// (device/multiuser.go); a run with no signed-in user is skipped there.
	IdentityIncomplete bool             `json:"-"`
	PerSessionScanning bool             `json:"-"`
	OSVersion          string           `json:"os_version"`
	Platform           string           `json:"platform"`
	UserIdentity       string           `json:"user_identity"`
	Resources          MachineResources `json:"resources"`
	// WSL reports Windows Subsystem for Linux on a Windows host. Nil on every
	// other platform, and nil on Windows unless the WSL-detection feature gate
	// is on — so `omitempty` drops it entirely rather than emitting a zero
	// value that a reader could mistake for "scanned, no WSL".
	WSL *WSLInfo `json:"wsl,omitempty"`
	// Virtualization says whether this machine is a virtual machine and on
	// which hypervisor or cloud. Nil when detection did not run (community
	// output before the probe, a Device built by hand).
	Virtualization *Virtualization `json:"virtualization,omitempty"`
}

// Virtualization types. A machine can be proven virtual (a hypervisor vendor
// showed up in SMBIOS/DMI, the cloud metadata service answered, or the OS
// says so), never proven physical: "physical" means no hypervisor was
// detected by any source, "unknown" means no source could be read.
const (
	VirtualizationVirtual  = "virtual"
	VirtualizationPhysical = "physical"
	VirtualizationUnknown  = "unknown"
)

// Virtualization is the hypervisor classification reported with device info.
// Vendor is one of azure | aws | gcp | hyperv | vmware | kvm | qemu | xen |
// parallels | virtualbox | apple | other, empty for a physical machine.
// Source names the evidence: imds (cloud metadata service) | smbios | dmi |
// sysctl | cpuinfo | systemd.
type Virtualization struct {
	Type   string `json:"type"`
	Vendor string `json:"vendor,omitempty"`
	Source string `json:"source,omitempty"`
}

// WSL presence is tri-state. A probe that cannot read the registry (e.g. a
// SYSTEM-context run whose target user's hive is not loaded) reports
// WSLPresenceUnknown, never a false WSLPresenceNo.
const (
	WSLPresenceYes     = "yes"
	WSLPresenceNo      = "no"
	WSLPresenceUnknown = "unknown"
)

// WSLInfo reports Windows Subsystem for Linux on a Windows host: whether it is
// present, whether a distribution is currently running, the installed WSL
// package version, and the registered distributions. Populated only by the
// Windows agent (WSL detection is a host-side concern — the Linux binary runs
// *inside* a distro and identifies itself separately).
type WSLInfo struct {
	Presence  string      `json:"presence"`  // WSLPresence* — yes | no | unknown
	Installed bool        `json:"installed"` // WSL runtime service (WslService/LxssManager) present
	Active    bool        `json:"active"`    // at least one distribution running right now
	Version   string      `json:"version"`   // installed WSL package version; "unknown" if undeterminable
	Distros   []WSLDistro `json:"distros,omitempty"`
}

// WSLGuest identifies this agent as running INSIDE a WSL distribution and names
// the Windows host it belongs to. Set only from the flags the host passes at
// trigger time (--wsl-host-serial / --wsl-distro-id): a distro cannot discover
// either value for itself without depending on Windows interop.
//
// It exists because a distro has no usable identity of its own — it inherits the
// host's hostname, and a minimal or WSL1 distro has no /etc/machine-id at all.
// The backend pairs on DistroID against the host's own reported distro list.
type WSLGuest struct {
	HostDeviceID string `json:"host_device_id"`
	DistroID     string `json:"distro_id"`
}

// WSLDistro is one registered WSL distribution.
type WSLDistro struct {
	Name string `json:"name"`
	// DistroID is the distribution's registry key name, a GUID, and the only
	// stable per-distro identifier. It survives restarts and renames (renaming
	// rewrites DistributionName only — this WSL build has no `--rename` command
	// at all) and changes on unregister/re-import, which genuinely is a new
	// environment. Never derive it from BasePath: only store-installed distros
	// carry the GUID in their path, an imported one reads e.g. C:\wsl1\Alpine.
	DistroID string `json:"distro_id,omitempty"`
	// WSLVersion is 1 or 2 (0 if undeterminable), derived from the registry
	// Flags 0x8 bit — the per-distro Version DWORD is unreliable (it reads 2 on
	// WSL1 distros). Measured on both: WSL1 → Flags 0x7 → v1, WSL2 → Flags 0xF
	// → v2 (microsoft/WSL#4251; verified on the metal WSL2 test VM).
	WSLVersion int    `json:"wsl_version"`
	Running    bool   `json:"running"`
	Default    bool   `json:"default"`
	OwnerSID   string `json:"owner_sid,omitempty"`
	BasePath   string `json:"base_path,omitempty"`
	// DefaultUID is the uid `wsl -d <name>` runs as, read from the registry
	// DefaultUid value. Distinguishing 0 from absent matters: 0 means the
	// distro has no non-root user, so its home holds nothing worth scanning,
	// whereas nil means we could not read the value. Never scan as root
	// explicitly — root's home is empty and would read as a clean machine.
	DefaultUID *uint32 `json:"default_uid,omitempty"`
}

// MachineResources captures the static hardware capacity of the machine —
// what's there, not what's currently in use. Answers "how much resource
// does this machine have?".
type MachineResources struct {
	CPUModel        string `json:"cpu_model"`        // e.g. "Apple M3 Pro", "Intel(R) Core(TM) i9-13900K"
	CPUArchitecture string `json:"cpu_architecture"` // "arm64", "amd64"
	PhysicalCores   int    `json:"physical_cores"`   // 0 if undeterminable
	LogicalCores    int    `json:"logical_cores"`    // includes SMT/hyperthreads
	MemoryBytes     uint64 `json:"memory_bytes"`     // total installed RAM
	DiskTotalBytes  uint64 `json:"disk_total_bytes"` // capacity of the system/root volume
}

// AITool represents a detected AI agent, CLI tool, framework, or general agent.
// Fields are conditionally present based on type (cli_tool, general_agent, framework).
type AITool struct {
	Name        string `json:"name"`
	Vendor      string `json:"vendor"`
	Type        string `json:"type"`
	Version     string `json:"version"`
	BinaryPath  string `json:"binary_path,omitempty"`
	InstallPath string `json:"install_path,omitempty"`
	ConfigDir   string `json:"config_dir,omitempty"`
	IsRunning   *bool  `json:"is_running,omitempty"`
}

type IDE struct {
	IDEType     string       `json:"ide_type"`
	Version     string       `json:"version"`
	InstallPath string       `json:"install_path"`
	Vendor      string       `json:"vendor"`
	IsInstalled bool         `json:"is_installed"`
	Settings    *IDESettings `json:"settings,omitempty"`
}

// IDESettings reports security settings as written on disk.
type IDESettings struct {
	Unreadable     bool              `json:"unreadable,omitempty"`
	Values         map[string]string `json:"values"`
	Policies       map[string]string `json:"policies"`
	TrustedFolders []string          `json:"trusted_folders"`
}

type Extension struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallPath string `json:"install_path,omitempty"`
	InstallDate int64  `json:"install_date"`
	IDEType     string `json:"ide_type"`
	Source      string `json:"source,omitempty"` // "bundled" or "user_installed"
}

// MCPConfig represents a detected MCP server configuration (community mode).
type MCPConfig struct {
	ConfigSource string `json:"config_source"`
	ConfigPath   string `json:"config_path"`
	Vendor       string `json:"vendor"`
}

// MCPConfigEnterprise includes base64-encoded content for enterprise mode.
type MCPConfigEnterprise struct {
	ConfigSource        string `json:"config_source"`
	ConfigPath          string `json:"config_path"`
	Vendor              string `json:"vendor"`
	ConfigContentBase64 string `json:"config_content_base64,omitempty"`
	// ServerAuth holds one entry per server name declared in the file, sorted
	// by name. Absent when the content above is absent, since the backend then
	// has no server to attach a status to.
	ServerAuth []MCPServerAuth `json:"server_auth,omitempty"`
}

// MCPServerAuth is what one MCP client stores about signing in to one server
// it is configured with. Status and Evidence are closed codes. Nothing read
// from a credential store is carried here.
type MCPServerAuth struct {
	ServerName string `json:"server_name"` // the server's key in the config file
	Status     string `json:"status"`      // one of the MCPAuth* values
	Evidence   string `json:"evidence"`    // fixed per-status code; for unknown, the reason
}

// MCP sign-in status values. A status describes stored client state, not
// whether the server works, whether the sign-in is still valid, or whether
// anyone uses the server.
const (
	MCPAuthNeedsAuth        = "needs_auth"        // the client tried and holds no usable sign-in
	MCPAuthCredentialSaved  = "credential_saved"  //#nosec G101 -- a status code: the client holds a stored sign-in
	MCPAuthStaticCredential = "static_credential" //#nosec G101 -- a status code: the config itself supplies a credential
	MCPAuthNotApplicable    = "not_applicable"    // local stdio server with no credential input
	MCPAuthUnknown          = "unknown"           // no evidence either way; evidence is the reason
)

type PkgManager struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Path    string `json:"path"`
}

type Summary struct {
	AIAgentsAndToolsCount int `json:"ai_agents_and_tools_count"`
	IDEInstallationsCount int `json:"ide_installations_count"`
	IDEExtensionsCount    int `json:"ide_extensions_count"`
	MCPConfigsCount       int `json:"mcp_configs_count"`
	NodeProjectsCount     int `json:"node_projects_count"`
	BrewFormulaeCount     int `json:"brew_formulae_count"`
	BrewCasksCount        int `json:"brew_casks_count"`
	PythonProjectsCount   int `json:"python_projects_count"`
	SystemPackagesCount   int `json:"system_packages_count"`
	SnapPackagesCount     int `json:"snap_packages_count"`
	FlatpakPackagesCount  int `json:"flatpak_packages_count"`
	RuntimesCount         int `json:"runtimes_count"`
	AgentSkillsCount      int `json:"agent_skills_count"`
	AgentPluginsCount     int `json:"agent_plugins_count"`
}

// UnchangedProjectRef tells the backend a project is unchanged since the
// last successful upload. Backend bumps LastSeenAt on every package row
// whose ProjectPaths contains Path.
type UnchangedProjectRef struct {
	Path                    string `json:"path"`
	ScanOutputHash          string `json:"scan_output_hash"`
	LastUploadedExecutionID string `json:"last_uploaded_execution_id,omitempty"`
}

// RemovedProjectRef tells the backend a project has disappeared from disk.
// Backend drops Path from every matching row's ProjectPaths and bumps
// RecordUpdatedAt but not LastSeenAt.
type RemovedProjectRef struct {
	Path                    string `json:"path"`
	LastUploadedExecutionID string `json:"last_uploaded_execution_id,omitempty"`
}

// UnchangedGlobalRef tells the backend a PM's global package set is unchanged.
// Keyed by PM name (globals are PM-scoped, not path-scoped).
type UnchangedGlobalRef struct {
	PackageManager          string `json:"package_manager"`
	ScanOutputHash          string `json:"scan_output_hash"`
	LastUploadedExecutionID string `json:"last_uploaded_execution_id,omitempty"`
}

// NodeScanResult holds one project's (or one global root's) scan output for
// enterprise telemetry. Used for both global packages and per-project scans.
//
// Two mutually-exclusive shapes flow through this struct depending on how the
// scan was produced:
//   - Legacy (command) path: RawStdoutBase64 carries the raw `npm ls`/`yarn`/
//     `pnpm`/`bun` output; the backend parses it into packages on ingest.
//   - Disk-parse path: Packages is populated directly and RawStdoutBase64 is
//     left empty. The backend's ParseNodeProjects passes a project through
//     untouched when RawStdoutBase64 == "", so pre-parsed packages reach
//     storage with no backend change. Never set both: a non-empty
//     RawStdoutBase64 makes the backend re-parse and overwrite Packages.
//
// JSON tags match agent-api's ddbmodels.NodeProject so the payload
// deserializes server-side without a schema change.
type NodeScanResult struct {
	ProjectPath      string        `json:"project_path"`
	PackageManager   string        `json:"package_manager"`
	PMVersion        string        `json:"package_manager_version"`
	WorkingDirectory string        `json:"working_directory"`
	RawStdoutBase64  string        `json:"raw_stdout_base64,omitempty"`
	RawStderrBase64  string        `json:"raw_stderr_base64,omitempty"`
	Packages         []NodePackage `json:"packages,omitempty"`
	PackagesCount    int           `json:"packages_count"`
	Error            string        `json:"error"`
	ExitCode         int           `json:"exit_code"`
	ScanDurationMs   int64         `json:"scan_duration_ms"`
}

// NodePackage is one installed Node package discovered by disk parsing.
//
// Fields are intentionally limited to what the backend persists today
// (name, version, direct-vs-transitive) — see DeviceNPMPackageUsageInfo. The
// agent-api NodePackage additionally declares InstallPath and Dependencies,
// but both are parsed-then-discarded server-side and are omitted here on
// purpose. JSON tags match ddbmodels.NodePackage.
type NodePackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// IsDirect marks a top-level dependency (declared in the project's
	// package.json) versus a transitive one pulled in by another package.
	// Derived from lockfile structure, not from running the package manager.
	IsDirect bool `json:"is_direct,omitempty"`
}

// PackageDetail represents a single package name and version.
type PackageDetail struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	InstallPaths []string `json:"install_paths,omitempty"`
}

// ProjectInfo represents a detected project directory with its packages.
type ProjectInfo struct {
	Path           string          `json:"path"`
	PackageManager string          `json:"package_manager,omitempty"`
	Packages       []PackageDetail `json:"packages,omitempty"`
}

// SystemPackage represents a package installed via the system package manager
// (rpm, dpkg, pacman, apk, snap, flatpak; on Windows: ARP, choco, scoop, winget).
type SystemPackage struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Arch            string `json:"arch,omitempty"`              // CPU architecture: x86_64, amd64, noarch, arm64, etc.
	Source          string `json:"source,omitempty"`            // Origin: source RPM, dpkg source, snap publisher, flatpak remote
	InstallPath     string `json:"install_path,omitempty"`      // On-disk install root. Populated for snap (/snap/<name>/current) and flatpak (~/.local/share/flatpak/app/<id> or /var/lib/flatpak/app/<id>). Not applicable for rpm/dpkg/pacman/apk (file collections).
	InstallTimeUnix int64  `json:"install_time_unix,omitempty"` // Unix epoch seconds when installed (rpm, dpkg, pacman)
	Scope           string `json:"scope,omitempty"`             // Windows: "machine" (HKLM, ProgramData) or "user" (HKCU, user profile)

	// Provenance & trust signals
	Vendor        string `json:"vendor,omitempty"`          // Distributor: rpm VENDOR, dpkg Origin
	Maintainer    string `json:"maintainer,omitempty"`      // Packager identity: rpm PACKAGER, dpkg Maintainer, apk maintainer, pacman Packager
	URL           string `json:"url,omitempty"`             // Upstream project URL
	License       string `json:"license,omitempty"`         // SPDX license expression
	Section       string `json:"section,omitempty"`         // dpkg Section category (e.g. "libs", "non-free/libs")
	Signature     string `json:"signature,omitempty"`       // Signature info: rpm SIGPGP/RSAHEADER, pacman Validated By
	BuildTimeUnix int64  `json:"build_time_unix,omitempty"` // Unix epoch when package was built (rpm, apk, pacman)

	// Size
	InstalledSize int64 `json:"installed_size,omitempty"` // Installed size in bytes (rpm SIZE, dpkg Installed-Size * 1024)

	// Sandboxing / confinement (snap, flatpak)
	Confinement string `json:"confinement,omitempty"` // snap: strict/classic/devmode
	Channel     string `json:"channel,omitempty"`     // snap tracking channel, flatpak branch
	Runtime     string `json:"runtime,omitempty"`     // flatpak runtime ref

	// Source control
	CommitHash string `json:"commit_hash,omitempty"` // apk commit, flatpak active commit
}

// RuntimeInstall is one language runtime install found on disk (node, python,
// java, …), independent of how it was installed.
type RuntimeInstall struct {
	Runtime         string `json:"runtime"`                     // node, python, php, java, go, ruby, deno, bun, dotnet
	Version         string `json:"version"`                     // "unknown" when no strategy yielded one
	VersionSource   string `json:"version_source"`              // file, pe, pkg, binary, path, unknown
	ExecutablePath  string `json:"executable_path"`             // symlink-resolved path of the binary
	InstallRoot     string `json:"install_root,omitempty"`      // runtime home (parent of bin/, or the exe dir)
	Source          string `json:"source"`                      // nvm, fnm, volta, brew, scoop, pyenv, sdkman, system, installer, manual, …
	Scope           string `json:"scope"`                       // user (under the user's home) or machine
	Vendor          string `json:"vendor,omitempty"`            // distribution vendor where known (java IMPLEMENTOR)
	BundledBy       string `json:"bundled_by,omitempty"`        // app that ships this runtime privately; empty for standalone installs
	Arch            string `json:"arch,omitempty"`              // from the binary header: amd64, arm64, 386, universal
	InstallTimeUnix int64  `json:"install_time_unix,omitempty"` // executable mtime
}

// RuntimeScanResult holds the runtime inventory for enterprise telemetry.
type RuntimeScanResult struct {
	Runtimes       []RuntimeInstall `json:"runtimes"`
	RuntimesCount  int              `json:"runtimes_count"`
	Truncated      bool             `json:"truncated,omitempty"`       // walk stopped early (entry cap or deadline)
	TruncatedRoots []string         `json:"truncated_roots,omitempty"` // set only when every truncation was a per-root budget hit: installs outside these roots are complete
	Error          string           `json:"error,omitempty"`
	ScanDurationMs int64            `json:"scan_duration_ms"`
}

// BrewPackage represents a single installed Homebrew formula or cask.
type BrewPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`

	// Metadata (populated from brew info --json=v2)
	Tap                   string `json:"tap,omitempty"`                     // Source tap: "homebrew/core", "homebrew/cask", or custom
	Description           string `json:"description,omitempty"`             // Package description
	License               string `json:"license,omitempty"`                 // SPDX license (formulae only)
	Homepage              string `json:"homepage,omitempty"`                // Upstream project URL
	InstallPath           string `json:"install_path,omitempty"`            // On-disk install path: <prefix>/Cellar/<name>/<version> (formulae) or <prefix>/Caskroom/<token> (casks)
	InstallTimeUnix       int64  `json:"install_time_unix,omitempty"`       // Unix epoch when installed
	InstalledAsDependency bool   `json:"installed_as_dependency,omitempty"` // true if pulled in by another package
	InstalledOnRequest    *bool  `json:"installed_on_request,omitempty"`    // formulae: true if requested, false if installed as a dependency; absent when unknown
	Deprecated            bool   `json:"deprecated,omitempty"`              // true if package is deprecated upstream
	PouredFromBottle      bool   `json:"poured_from_bottle,omitempty"`      // true if installed from pre-built binary
	AutoUpdates           bool   `json:"auto_updates,omitempty"`            // cask: app handles its own updates
}

// PythonPackage represents a single installed Python package.
type PythonPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// SystemPackageScanResult holds parsed system package data for enterprise telemetry.
// Unlike BrewScanResult (which sends raw base64), this sends pre-parsed packages
// since syspkg.go already handles the format-specific parsing edge cases.
type SystemPackageScanResult struct {
	ScanType       string          `json:"scan_type"` // "rpm", "dpkg", "pacman", "apk", "snap", "flatpak", "nix" (also macOS); Windows: "arp", "choco", "scoop", "winget"
	PackageManager *PkgManager     `json:"package_manager,omitempty"`
	Packages       []SystemPackage `json:"packages"`
	PackagesCount  int             `json:"packages_count"`
	Error          string          `json:"error,omitempty"`
	ScanDurationMs int64           `json:"scan_duration_ms"`
}

// BrewScanResult holds raw Homebrew scan output for enterprise telemetry.
type BrewScanResult struct {
	ScanType        string `json:"scan_type"` // "formulae" or "casks"
	RawStdoutBase64 string `json:"raw_stdout_base64"`
	RawStderrBase64 string `json:"raw_stderr_base64"`
	Error           string `json:"error"`
	ExitCode        int    `json:"exit_code"`
	ScanDurationMs  int64  `json:"scan_duration_ms"`
	LineCount       int    `json:"line_count"`
}

// PythonScanResult holds raw Python scan output for enterprise telemetry.
type PythonScanResult struct {
	PackageManager  string `json:"package_manager"`
	PMVersion       string `json:"package_manager_version"`
	BinaryPath      string `json:"binary_path"` // Resolved path to the package manager binary
	RawStdoutBase64 string `json:"raw_stdout_base64"`
	RawStderrBase64 string `json:"raw_stderr_base64"`
	Error           string `json:"error"`
	ExitCode        int    `json:"exit_code"`
	ScanDurationMs  int64  `json:"scan_duration_ms"`
}

// FilterUserInstalledExtensions removes bundled/platform extensions,
// keeping only user-installed, marketplace, and dropins extensions.
func FilterUserInstalledExtensions(exts []Extension) []Extension {
	var filtered []Extension
	for _, ext := range exts {
		if ext.Source != "bundled" {
			filtered = append(filtered, ext)
		}
	}
	return filtered
}

// --- npmrc audit -------------------------------------------------------------
//
// Surface-only inventory of every .npmrc on the host plus the merged
// effective view npm itself would resolve. Drift detection (snapshot/diff
// across runs) and per-project effective overrides are intentionally out
// of scope for this iteration; see .plans/0005-npmrc-audit.md for the
// extension points.

// NPMRCAudit is the top-level structure produced by the npmrc detector.
type NPMRCAudit struct {
	Available      bool            `json:"npm_available"`
	NPMVersion     string          `json:"npm_version,omitempty"`
	NPMPath        string          `json:"npm_path,omitempty"`
	Files          []NPMRCFile     `json:"files"`
	Effective      *NPMRCEffective `json:"effective,omitempty"`
	Env            []NPMRCEnvVar   `json:"env"`
	DiscoveryError string          `json:"discovery_error,omitempty"`
	// ConfigAuditVersion is absent on legacy payloads.
	ConfigAuditVersion int `json:"config_audit_version,omitempty"`
}

// NPMRCFile is a single .npmrc file. Metadata is best-effort: fields that
// could not be determined (e.g. owner_name on Windows) are omitted.
type NPMRCFile struct {
	Path        string       `json:"path"`
	Scope       string       `json:"scope"` // builtin | global | user | project
	Exists      bool         `json:"exists"`
	Readable    bool         `json:"readable"`
	SizeBytes   int64        `json:"size_bytes,omitempty"`
	ModTimeUnix int64        `json:"mtime_unix,omitempty"`
	Mode        string       `json:"mode,omitempty"`
	OwnerUID    int          `json:"owner_uid,omitempty"`
	OwnerName   string       `json:"owner_name,omitempty"`
	GroupGID    int          `json:"group_gid,omitempty"`
	GroupName   string       `json:"group_name,omitempty"`
	SHA256      string       `json:"sha256,omitempty"`
	SymlinkTo   string       `json:"symlink_target,omitempty"`
	InGitRepo   bool         `json:"in_git_repo,omitempty"`
	GitTracked  bool         `json:"git_tracked,omitempty"`
	Entries     []NPMRCEntry `json:"entries,omitempty"`
	ParseError  string       `json:"parse_error,omitempty"`
	Format      string       `json:"format,omitempty"` // ini | yaml
	// RuntimeApplicability says whether the installed manager reads this
	// file at all (applicable | ignored | unknown), not whether it wins.
	RuntimeApplicability string `json:"runtime_applicability,omitempty"`
}

// NPMRCEntry is one parsed line of a .npmrc file. DisplayValue is always
// safe to print: auth values are redacted to ***last4 (or *** when the
// secret is short). The raw value is never stored — ValueSHA256 is the
// only fingerprint kept.
type NPMRCEntry struct {
	Key          string   `json:"key"`
	DisplayValue string   `json:"display_value"`
	LineNum      int      `json:"line_num"`
	IsArray      bool     `json:"is_array,omitempty"`
	IsAuth       bool     `json:"is_auth,omitempty"`
	IsEnvRef     bool     `json:"is_env_ref,omitempty"`
	EnvRefVars   []string `json:"env_ref_vars,omitempty"`
	ValueSHA256  string   `json:"value_sha256,omitempty"`
	Quoted       bool     `json:"quoted,omitempty"`
	// HasLiteralAuth is true when an auth-bearing value carries literal
	// credential material, even beside an env reference.
	HasLiteralAuth bool `json:"has_literal_auth,omitempty"`
}

// NPMRCEffective mirrors the merged-config view emitted by
// `npm config ls -l --json`. Auth values are returned by npm as
// "(protected)" — that's what we surface.
type NPMRCEffective struct {
	SourceByKey map[string]string `json:"source_by_key,omitempty"`
	Config      map[string]any    `json:"config,omitempty"`
	Error       string            `json:"error,omitempty"`
	// CaptureDirectory is the working directory the capture actually ran in.
	CaptureDirectory string `json:"capture_directory,omitempty"`
}

// NPMRCEnvVar is a single npm-relevant process environment variable.
// Set=false records are kept so the audit shape stays stable across hosts.
type NPMRCEnvVar struct {
	Name         string `json:"name"`
	Set          bool   `json:"set"`
	DisplayValue string `json:"display_value,omitempty"`
	ValueSHA256  string `json:"value_sha256,omitempty"`
}

// PnpmAudit reuses NPMRCFile/NPMRCEnvVar — pnpm reads the same .npmrc syntax
// as npm. Only the effective view and env list diverge.
type PnpmAudit struct {
	Available          bool           `json:"pnpm_available"`
	PnpmVersion        string         `json:"pnpm_version,omitempty"`
	PnpmPath           string         `json:"pnpm_path,omitempty"`
	Files              []NPMRCFile    `json:"files"`
	Effective          *PnpmEffective `json:"effective,omitempty"`
	Env                []NPMRCEnvVar  `json:"env"`
	DiscoveryError     string         `json:"discovery_error,omitempty"`
	ConfigAuditVersion int            `json:"config_audit_version,omitempty"`
}

// PnpmEffective mirrors `pnpm config list --json`. SourceByKey is kept on
// the struct for renderer parity with npm but is typically empty — pnpm
// doesn't emit per-key source attribution.
type PnpmEffective struct {
	SourceByKey map[string]string `json:"source_by_key,omitempty"`
	Config      map[string]any    `json:"config,omitempty"`
	Error       string            `json:"error,omitempty"`
	// CaptureDirectory is the working directory the capture actually ran in.
	CaptureDirectory string `json:"capture_directory,omitempty"`
}

// BunAudit has no Effective field — bun has no `config list` equivalent.
// Consumers render the union of parsed files. NPMRCFiles carries any .npmrc
// bun would read for auth.
type BunAudit struct {
	Available          bool            `json:"bun_available"`
	BunVersion         string          `json:"bun_version,omitempty"`
	BunPath            string          `json:"bun_path,omitempty"`
	Files              []BunConfigFile `json:"files"`
	NPMRCFiles         []NPMRCFile     `json:"npmrc_files"`
	Env                []NPMRCEnvVar   `json:"env"`
	DiscoveryError     string          `json:"discovery_error,omitempty"`
	ContextDirectory   string          `json:"context_directory,omitempty"`
	ConfigAuditVersion int             `json:"config_audit_version,omitempty"`
}

// BunConfigFile is a single bunfig.toml. Scope: user | user-xdg | project.
type BunConfigFile struct {
	Path                 string       `json:"path"`
	Scope                string       `json:"scope"`
	Exists               bool         `json:"exists"`
	Readable             bool         `json:"readable"`
	SizeBytes            int64        `json:"size_bytes,omitempty"`
	ModTimeUnix          int64        `json:"mtime_unix,omitempty"`
	Mode                 string       `json:"mode,omitempty"`
	OwnerUID             int          `json:"owner_uid,omitempty"`
	OwnerName            string       `json:"owner_name,omitempty"`
	GroupGID             int          `json:"group_gid,omitempty"`
	GroupName            string       `json:"group_name,omitempty"`
	SHA256               string       `json:"sha256,omitempty"`
	SymlinkTo            string       `json:"symlink_target,omitempty"`
	InGitRepo            bool         `json:"in_git_repo,omitempty"`
	GitTracked           bool         `json:"git_tracked,omitempty"`
	Sections             []BunSection `json:"sections,omitempty"`
	ParseError           string       `json:"parse_error,omitempty"`
	RuntimeApplicability string       `json:"runtime_applicability,omitempty"`
}

// BunSection groups NPMRCEntry by dotted section path (e.g. "install",
// "install.scopes.@step-security"). Entry LineNum is always 0 — go-toml/v2
// doesn't cheaply expose per-key positions.
type BunSection struct {
	Name    string       `json:"name"`
	Entries []NPMRCEntry `json:"entries"`
}

// YarnAudit covers both classic (v1.x, .yarnrc) and berry (v2+, .yarnrc.yml).
// Top-level Flavor reflects the binary's major; per-file Flavor reflects the
// file's own syntax — the renderer flags mismatches.
type YarnAudit struct {
	Available          bool             `json:"yarn_available"`
	YarnVersion        string           `json:"yarn_version,omitempty"`
	YarnPath           string           `json:"yarn_path,omitempty"`
	Flavor             string           `json:"flavor,omitempty"` // "classic" | "berry" | "unknown"
	Files              []YarnConfigFile `json:"files"`
	NPMRCFiles         []NPMRCFile      `json:"npmrc_files"` // auth side-channel
	Env                []NPMRCEnvVar    `json:"env"`
	DiscoveryError     string           `json:"discovery_error,omitempty"`
	ContextDirectory   string           `json:"context_directory,omitempty"`
	ConfigAuditVersion int              `json:"config_audit_version,omitempty"`
}

// YarnConfigFile is a discovered .yarnrc (classic) or .yarnrc.yml (berry).
type YarnConfigFile struct {
	Path                 string      `json:"path"`
	Scope                string      `json:"scope"`  // "user" | "project"
	Flavor               string      `json:"flavor"` // "classic" | "berry"
	Exists               bool        `json:"exists"`
	Readable             bool        `json:"readable"`
	SizeBytes            int64       `json:"size_bytes,omitempty"`
	ModTimeUnix          int64       `json:"mtime_unix,omitempty"`
	Mode                 string      `json:"mode,omitempty"`
	OwnerUID             int         `json:"owner_uid,omitempty"`
	OwnerName            string      `json:"owner_name,omitempty"`
	GroupGID             int         `json:"group_gid,omitempty"`
	GroupName            string      `json:"group_name,omitempty"`
	SHA256               string      `json:"sha256,omitempty"`
	SymlinkTo            string      `json:"symlink_target,omitempty"`
	InGitRepo            bool        `json:"in_git_repo,omitempty"`
	GitTracked           bool        `json:"git_tracked,omitempty"`
	Entries              []YarnEntry `json:"entries,omitempty"`
	ParseError           string      `json:"parse_error,omitempty"`
	RuntimeApplicability string      `json:"runtime_applicability,omitempty"`
}

// YarnEntry is a parsed key/value from either flavor. Berry nested maps
// flatten to dotted keys (e.g. `npmScopes.@step-security.npmAuthToken`) so
// the same slice carries both flavors.
type YarnEntry struct {
	Key            string   `json:"key"`
	DisplayValue   string   `json:"display_value"`
	LineNum        int      `json:"line_num,omitempty"`
	IsAuth         bool     `json:"is_auth,omitempty"`
	IsEnvRef       bool     `json:"is_env_ref,omitempty"`
	EnvRefVars     []string `json:"env_ref_vars,omitempty"`
	ValueSHA256    string   `json:"value_sha256,omitempty"`
	Quoted         bool     `json:"quoted,omitempty"`
	HasLiteralAuth bool     `json:"has_literal_auth,omitempty"`
}

// --- pip configuration audit -------------------------------------------------
//
// Mirrors NPMRCAudit but reflects pip-specific realities: real INI
// sections, no env-var interpolation, and a fixed finding catalog
// (pip-001 .. pip-024) instead of free-form classification.

// PipAudit is the top-level pip audit object.
type PipAudit struct {
	Available      bool            `json:"pip_available"`
	Invocation     string          `json:"pip_invocation,omitempty"` // "pip" | "pip3" | "python3 -m pip"
	Version        string          `json:"pip_version,omitempty"`
	Path           string          `json:"pip_path,omitempty"`
	Files          []PipConfigFile `json:"files"`
	EnvVars        []PipEnvVar     `json:"env_vars"`
	Effective      *PipEffective   `json:"effective,omitempty"`
	Netrc          *PipNetrcStatus `json:"netrc,omitempty"`
	Findings       []PipFinding    `json:"findings"`
	DiscoveryError string          `json:"discovery_error,omitempty"`
}

// PipConfigFile is one pip.conf / pip.ini discovered on disk. Layer is the
// precedence layer pip itself assigns.
type PipConfigFile struct {
	Path        string       `json:"path"`
	Layer       string       `json:"layer"` // global | user | user-legacy | site | PIP_CONFIG_FILE
	Exists      bool         `json:"exists"`
	Readable    bool         `json:"readable"`
	SizeBytes   int64        `json:"size_bytes,omitempty"`
	ModTimeUnix int64        `json:"mtime_unix,omitempty"`
	Mode        string       `json:"mode,omitempty"`
	OwnerName   string       `json:"owner_name,omitempty"`
	GroupName   string       `json:"group_name,omitempty"`
	SHA256      string       `json:"sha256,omitempty"`
	InGitRepo   bool         `json:"in_git_repo,omitempty"`
	GitTracked  bool         `json:"git_tracked,omitempty"`
	Sections    []PipSection `json:"sections,omitempty"`
	ParseError  string       `json:"parse_error,omitempty"`
}

// PipSection is one [section] block in a pip config file.
type PipSection struct {
	Name    string        `json:"name"` // "global", "install", "freeze", "wheel", "list", "hash", ...
	LineNum int           `json:"line_num"`
	Entries []PipKeyValue `json:"entries"`
}

// PipKeyValue is a single key/value (or key/multi-value) entry inside a
// section. Repeatable options surface as multiple Values.
type PipKeyValue struct {
	Key string `json:"key"`
	// Values holds the raw, un-redacted parsed values. Used internally by
	// the findings engine (URL.User parsing, http-scheme detection, etc.)
	// — NEVER serialized to JSON or pretty output, since for keys like
	// `extra-index-url` it can hold a literal `user:pass@host` URL. Use
	// Display for any user-visible rendering.
	Values  []string `json:"-"`
	Display string   `json:"display,omitempty"` // human-readable single-line rendering, with creds redacted
	LineNum int      `json:"line_num"`
}

// PipEnvVar captures one PIP_* environment variable. Display is the
// finding-grade safe-to-print form (creds redacted in URLs). Unset vars
// are kept (Set=false) so the audit shape stays stable across hosts and a
// future change-tracking layer can detect newly-set vars between runs.
type PipEnvVar struct {
	Name    string `json:"name"`
	Set     bool   `json:"set"`
	Value   string `json:"-"` // raw; never serialized
	Display string `json:"display,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// PipEffective is the merged-config view from `pip config list -v`. The
// SourceByKey map keys are "<section>.<key>" to disambiguate the same key
// appearing in multiple sections.
type PipEffective struct {
	SourceByKey map[string]string `json:"source_by_key,omitempty"`
	Config      map[string]string `json:"config,omitempty"`
	Error       string            `json:"error,omitempty"`
}

// PipFinding is one detection from the rule catalog (pip-001 .. pip-024).
// ValueShown is always pre-redacted; the raw value never leaves the
// detector.
type PipFinding struct {
	ID          string `json:"id"`       // "pip-001" etc.
	Severity    string `json:"severity"` // CRITICAL | HIGH | MEDIUM | LOW | INFO
	Category    string `json:"category"`
	Source      string `json:"source"`            // file path or env var name
	Section     string `json:"section,omitempty"` // "global" / "install" / "" for env vars
	Key         string `json:"key,omitempty"`
	ValueShown  string `json:"value_shown,omitempty"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// PipNetrcStatus is informational: pip falls back to ~/.netrc for
// credentials, so its presence + permissions matter even though we don't
// parse the contents (.netrc is shared with curl/wget/twine/etc.; auditing
// its content is a separate concern).
type PipNetrcStatus struct {
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
	Mode   string `json:"mode,omitempty"` // empty on Windows
}

// --- Malicious-file detection (rule_scan) ---
//
// These types are the agent → backend wire contract for the malicious-file
// detection engine (internal/detector/rules). They are emitted on the
// telemetry Payload as the additive `rule_scan` field. The agent never sends
// file content: a finding is a path, a whole-file hash, per-condition
// booleans, and file metadata.

// RuleScan is the top-level result of one malicious-file scan. It carries the
// scan-level completeness flag, every rule the engine evaluated (even those
// with zero matches), and the per-rule match results. ScanComplete is false
// when a global file/time budget cut the walk short, which suppresses backend
// auto-resolution for the whole run.
type RuleScan struct {
	ScanComplete   bool            `json:"scan_complete"`
	EvaluatedRules []EvaluatedRule `json:"evaluated_rules"`
	Results        []RuleResult    `json:"results"`
}

// EvaluatedRule records one rule the engine ran this scan, including rules
// that matched nothing. Complete is false if the rule hit its per-rule match
// cap (matches_truncated) or wasn't fully walked. RuleRevision is the opaque
// revision echoed back for backend audit/drift detection.
type EvaluatedRule struct {
	RuleID       string `json:"rule_id"`
	RuleRevision string `json:"rule_revision,omitempty"`
	Complete     bool   `json:"complete"`
}

// RuleResult is one rule that matched at least one file. MatchesTruncated is
// true when more than the per-rule cap (200) of files matched; the Files
// slice is capped and the corresponding EvaluatedRule.Complete is false.
type RuleResult struct {
	RuleID           string          `json:"rule_id"`
	RuleRevision     string          `json:"rule_revision,omitempty"`
	MatchesTruncated bool            `json:"matches_truncated,omitempty"`
	Files            []RuleFileMatch `json:"files"`
}

// RuleFileMatch is one candidate file reported for a rule. SizeExceeded is set
// when the file was larger than the rule's size guard: it is reported but not
// read, so FileSHA256 and Groups are empty. FileAttrs (Stat-only metadata) is
// always present.
type RuleFileMatch struct {
	Path         string        `json:"path"`
	MatchedGlob  string        `json:"matched_glob"`
	FileSHA256   string        `json:"file_sha256,omitempty"`
	SizeExceeded bool          `json:"size_exceeded,omitempty"`
	Groups       []GroupResult `json:"groups,omitempty"`
	FileAttrs    FileAttrs     `json:"file_attrs"`
}

// GroupResult reports one condition group. FullMatch is true when every
// condition in the group matched (after applying negation).
type GroupResult struct {
	GroupID    string            `json:"group_id"`
	FullMatch  bool              `json:"full_match"`
	Conditions []ConditionResult `json:"conditions"`
}

// ConditionResult reports the boolean outcome of one condition. No matched
// text is ever captured — only whether the condition matched.
type ConditionResult struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"` // "regex" | "sha256"
	Matched bool   `json:"matched"`
}

// FileAttrs is file metadata only, never content. Times are unix seconds UTC,
// 0 when unavailable on the platform.
type FileAttrs struct {
	SizeBytes  int64 `json:"size_bytes"`
	ModifiedAt int64 `json:"modified_at"` // mtime
	CreatedAt  int64 `json:"created_at"`  // birth time (best-effort)
	ChangedAt  int64 `json:"changed_at"`  // ctime
}

// AgentSkill represents one discovered agent skill: a physical SKILL.md
// directory, optionally enriched with skills.sh lock provenance. Symlink shadows
// of the same physical dir are collapsed into one record (the linked roots
// listed in SymlinkSources). Never carries file content — identity, provenance,
// hashes, and census counts only.
type AgentSkill struct {
	Usage *SkillUsage `json:"usage,omitempty"`
	// Identity
	SkillSlug    string   `json:"skill_slug"`              // directory basename
	SkillName    string   `json:"skill_name"`              // frontmatter name, else slug
	Description  string   `json:"description,omitempty"`   // frontmatter description, ≤1024 runes (standard max)
	Version      string   `json:"version,omitempty"`       // frontmatter version (or metadata.version fallback)
	License      string   `json:"license,omitempty"`       // standard frontmatter license, ≤128 runes
	AllowedTools []string `json:"allowed_tools,omitempty"` // normalized from space/comma string or YAML list

	// Behavior/risk flags (frontmatter + body scan)
	DisableModelInvocation bool   `json:"disable_model_invocation,omitempty"`
	UserInvocableDisabled  bool   `json:"user_invocable_disabled,omitempty"` // frontmatter user-invocable: false
	ContextFork            bool   `json:"context_fork,omitempty"`            // context: fork (runs in subagent)
	ModelOverride          string `json:"model_override,omitempty"`          // frontmatter model
	HasHooks               bool   `json:"has_hooks,omitempty"`               // hooks key present in frontmatter
	HasShellInjection      bool   `json:"has_shell_injection,omitempty"`     // body has !`cmd` / ```! load-time exec

	// Attribution
	Agent  string `json:"agent"`  // "claude-code"|"codex"|"opencode"|"cursor"|"pi"|"factory"|"amp"|"copilot"|"gemini-cli"|"aider"|"grok-build"|"kimi-code"|"muse-code"|"hermes-agent"|"oh-my-pi"|"shared"
	Source string `json:"source"` // atomic attribution key. "claude_user"|"claude_project"|
	//                              // "agents_user"|"agents_project"|"codex_user"|"codex_system"|"codex_admin"|
	//                              // "opencode_user"|"opencode_project"|"cursor_user"|"cursor_project"|"pi_user"|
	//                              // "pi_project"|"factory_user"|"factory_project"|"factory_agent_project"|
	//                              // "factory_agent_user"|"amp_user"|"copilot_user"|"github_project"|
	//                              // "gemini_user"|"gemini_project"|"aider_project"|"grok_user"|"grok_project"|
	//                              // "kimi_user"|"kimi_project"|"muse_user"|"hermes_user"|"hermes_project"|
	//                              // "omp_user"|"omp_managed_user"|"omp_project"
	Scope       string `json:"scope"`                  // "global" | "project" | "system"
	ProjectPath string `json:"project_path,omitempty"` // project root for project scope
	PluginName  string `json:"plugin_name,omitempty"`  // owning plugin, from skills.sh lock pluginName

	// Location
	SkillDirPath   string   `json:"skill_dir_path,omitempty"` // absolute, symlink-resolved dir of the physical skill (the collapse group key)
	RootRelPath    string   `json:"root_rel_path,omitempty"`  // skill dir relative to its root, forward-slash ("frontend-design", "apps/web/frontend-design")
	SkillMDPath    string   `json:"skill_md_path,omitempty"`
	SymlinkSources []string `json:"symlink_sources,omitempty"` // sorted, deduped source labels that symlink to this physical skill dir; every entry is a symlink by definition

	// Content identity
	SkillMDHash string `json:"skill_md_hash,omitempty"` // hex(sha256(SKILL.md)) — identity/drift key

	// Empty DefinitionKind denotes SKILL.md. Commands use DefinitionPath and
	// DefinitionHash; their SKILL.md fields and directory census remain empty.
	DefinitionKind string `json:"definition_kind,omitempty"` // "" | AgentDefinitionSkill | AgentDefinitionCommand
	DefinitionPath string `json:"definition_path,omitempty"`
	DefinitionHash string `json:"definition_hash,omitempty"` // hex(sha256(raw definition bytes))
	// How the agent invokes this definition. A command takes its name from its
	// path under commands/, not from frontmatter.
	CallableNames []string `json:"callable_names,omitempty"`

	// File census (all stat-derived — no file bytes read)
	FileCount         int   `json:"file_count,omitempty"`
	CodeFileCount     int   `json:"code_file_count,omitempty"`
	SymlinkCount      int   `json:"symlink_count,omitempty"`
	TotalSizeBytes    int64 `json:"total_size_bytes,omitempty"`
	HasCode           bool  `json:"has_code,omitempty"`
	HasPluginManifest bool  `json:"has_plugin_manifest,omitempty"` // .claude-plugin/plugin.json in skill dir
	LastModified      int64 `json:"last_modified,omitempty"`       // unix, max mtime in dir

	// Frontmatter health
	HasFrontmatter   bool   `json:"has_frontmatter"`
	FrontmatterError string `json:"frontmatter_error,omitempty"` // "" | "invalid_yaml" | "missing_name" | "missing_description" | "file_too_large" | "unreadable"

	// skills.sh lock provenance (empty when unmanaged)
	ManagedBy          string `json:"managed_by,omitempty"`  // "skills.sh" | ""
	SourceSlug         string `json:"source_slug,omitempty"` // "vercel-labs/agent-skills" (alias only for sourceType=local)
	SourceType         string `json:"source_type,omitempty"` // "github"|"mintlify"|"huggingface"|"local"|"well-known"
	SourceURL          string `json:"source_url,omitempty"`
	Ref                string `json:"ref,omitempty"`                  // branch|tag|sha as recorded
	SkillPath          string `json:"skill_path,omitempty"`           // subdir within upstream repo
	UpstreamFolderHash string `json:"upstream_folder_hash,omitempty"` // GitHub tree SHA from lock (NOT sha256)
	InstalledAt        string `json:"installed_at,omitempty"`         // ISO8601 from lock
	UpdatedAt          string `json:"updated_at,omitempty"`           // ISO8601 from lock
	LockFilePath       string `json:"lock_file_path,omitempty"`
}

// AgentSkillScanInfo summarizes the skills phase. Its presence in the payload
// is the "scan ran" sentinel: a nil section means the scan did not run (no
// information), while a non-nil section with zero skills means "scan ran,
// nothing installed".
type AgentSkillScanInfo struct {
	RootsScanned    []string `json:"roots_scanned"` // absolute root paths probed AND existing
	ProjectsScanned int      `json:"projects_scanned"`
	LockFilesParsed int      `json:"lock_files_parsed"`
	SkillsFound     int      `json:"skills_found"`
	Truncated       bool     `json:"truncated,omitempty"`         // any cap hit (roots/projects/skills/home-walk)
	Errors          []string `json:"errors,omitempty"`            // bounded: ≤50 entries, each ≤256 chars
	WalkDirsVisited int      `json:"walk_dirs_visited,omitempty"` // home-walk ReadDir count
	WalkRootsFound  int      `json:"walk_roots_found,omitempty"`  // project-root candidates the home walk emitted (pre-union)
	// CommandsStatus covers standalone command roots. Empty means unreported;
	// only complete coverage permits removal of unseen commands.
	CommandsStatus string `json:"commands_status,omitempty"`
	DurationMs     int64  `json:"duration_ms"`
}

// GoInventorySchemaVersion versions the go_inventory and go_config_audit
// sections independently of the outer payload_schema_version.
const GoInventorySchemaVersion = 1

// Go inventory source kinds.
const (
	GoSourceProjectSearchRoot = "project_search_root"
	GoSourceProjectManifest   = "project_manifest"
	GoSourceAlternateManifest = "alternate_manifest"
	GoSourceWorkspace         = "workspace"
	GoSourceVendorRoot        = "vendor_root"
	GoSourceCacheRoot         = "cache_root"
	GoSourceBinRoot           = "bin_root"
	GoSourceBinary            = "binary"
	GoSourceChecksumFile      = "checksum_file"
)

// Go section and source statuses. A section is complete or partial; a source
// may also be skipped (never read).
const (
	GoStatusComplete = "complete"
	GoStatusPartial  = "partial"
	GoStatusSkipped  = "skipped"
)

// Go source presence. Only a permitted, successful lookup may report absent;
// a refusal or failure is unknown.
const (
	GoPresencePresent = "present"
	GoPresenceAbsent  = "absent"
	GoPresenceUnknown = "unknown"
)

// Go cache artifact kinds and statuses.
const (
	GoArtifactExtractedSource = "extracted_source"
	GoArtifactArchivePresent  = "archive_present"

	GoArtifactPresent    = "present"
	GoArtifactPartial    = "partial" // in-progress extraction, missing completion marker or capped check
	GoArtifactUnreadable = "unreadable"
)

// Go replacement kinds and version statuses.
const (
	GoReplaceModule = "module"
	GoReplaceLocal  = "local"

	GoVersionKnown   = "known"
	GoVersionUnknown = "unknown" // missing or (devel); the version is omitted, never invented
)

// Go recorded-checksum vocabulary. Checksums are recorded metadata, never
// verified by DMG.
const (
	GoChecksumRecorded      = "recorded"
	GoChecksumAbsent        = "absent"
	GoChecksumPartial       = "partial"
	GoChecksumUnreadable    = "unreadable"
	GoChecksumInvalid       = "invalid"
	GoChecksumUnsupported   = "unsupported"
	GoChecksumSkipped       = "skipped"
	GoChecksumNotApplicable = "not_applicable"

	GoChecksumKindModuleContent = "module_content"
	GoChecksumKindGoMod         = "go_mod"

	GoChecksumSourceProjectGoSum       = "project_go_sum" // go.sum or an alternate modfile's .sum
	GoChecksumSourceWorkspaceGoWorkSum = "workspace_go_work_sum"
	GoChecksumSourceCacheZiphash       = "cache_ziphash"
	GoChecksumSourceBinaryBuildInfo    = "binary_buildinfo"

	GoChecksumNotVerified = "not_verified"
)

// Go config-audit file scopes and statuses.
const (
	GoConfigScopeUser      = "user"      // the user go/env file
	GoConfigScopeToolchain = "toolchain" // GOROOT/go.env
	GoConfigScopeProcess   = "process"   // DMG's own verified process environment

	GoConfigPresent          = "present"
	GoConfigAbsent           = "absent"
	GoConfigDisabled         = "disabled" // GOENV=off
	GoConfigSkippedProtected = "skipped_protected"
	GoConfigUnreadable       = "unreadable"
	GoConfigInvalid          = "invalid"
	GoConfigUnsupported      = "unsupported"
)

// Go reason codes, shared by both sections.
const (
	GoReasonUserUnresolved              = "user_unresolved"
	GoReasonSkippedProtected            = "skipped_protected"
	GoReasonRefusedNetworkVolume        = "refused_network_volume"
	GoReasonOutsideApprovedRoots        = "outside_approved_roots"
	GoReasonPathUnresolved              = "path_unresolved"
	GoReasonPermissionDenied            = "permission_denied"
	GoReasonSizeLimit                   = "size_limit"
	GoReasonEntryLimit                  = "entry_limit"
	GoReasonDepthLimit                  = "depth_limit"
	GoReasonRecordLimit                 = "record_limit"
	GoReasonOutputSizeLimit             = "output_size_limit"
	GoReasonDeadlineExceeded            = "deadline_exceeded"
	GoReasonParseError                  = "parse_error"
	GoReasonUnsupportedEntry            = "unsupported_entry"
	GoReasonRootRedirectUnknown         = "root_redirect_unknown"
	GoReasonVendorMismatch              = "vendor_mismatch"
	GoReasonMemberNotDiscovered         = "member_not_discovered"
	GoReasonBuildInfoUnusable           = "build_info_unusable"
	GoReasonChangedDuringScan           = "changed_during_scan"
	GoReasonExtractionIncomplete        = "extraction_incomplete" // .partial present or completion metadata missing
	GoReasonAlternateManifestUnresolved = "alternate_manifest_unresolved"
	GoReasonProcessContextUnverified    = "process_context_unverified"
	GoReasonCarriageReturn              = "carriage_return"
	GoReasonDuplicateKey                = "duplicate_key"
	GoReasonMalformedChecksumLine       = "malformed_checksum_line"
	GoReasonUnsupportedChecksumScheme   = "unsupported_checksum_scheme"
	GoReasonChecksumLineTooLong         = "checksum_line_too_long"
	GoReasonChecksumLineLimit           = "checksum_line_limit"
	GoReasonUnsupportedModfileName      = "unsupported_modfile_name"
)

// GoInventory is the enterprise go_inventory section: a full bounded snapshot
// of statically read Go evidence. Nil means the phase did not run.
type GoInventory struct {
	SchemaVersion   int                `json:"schema_version"`
	Status          string             `json:"status"`  // GoStatusComplete | GoStatusPartial
	Reasons         []string           `json:"reasons"` // global reasons plus those of every incomplete source
	Sources         []GoSource         `json:"sources"`
	Projects        []GoProject        `json:"projects"`
	Workspaces      []GoWorkspace      `json:"workspaces"`
	VendoredModules []GoVendoredModule `json:"vendored_modules"`
	CachedModules   []GoCachedModule   `json:"cached_modules"`
	InstalledTools  []GoInstalledTool  `json:"installed_tools"`
}

// GoSource is one thing the collector looked at. Its ID hashes the developer
// identity, kind and absolute logical path, so it survives content edits.
type GoSource struct {
	SourceID string   `json:"source_id"`
	Kind     string   `json:"kind"` // GoSource*
	Path     string   `json:"path"` // absolute logical path
	Status   string   `json:"status"`
	Presence string   `json:"presence"`
	Reasons  []string `json:"reasons"`
	// ParentSourceID names the discovery source that owns this one.
	ParentSourceID string `json:"parent_source_id,omitempty"`
	// DiscoveredSources lists every child found, including unreadable ones.
	DiscoveredSources []string `json:"discovered_sources"`
}

// GoChecksumEvidence is optional recorded-checksum metadata for the exact
// module path and version of the record that embeds it.
type GoChecksumEvidence struct {
	ChecksumStatus    string               `json:"checksum_status,omitempty"` // GoChecksum* status
	RecordedChecksums []GoRecordedChecksum `json:"recorded_checksums,omitempty"`
}

// GoRecordedChecksum is one recorded h1 value and the file or binary that held it.
type GoRecordedChecksum struct {
	Kind         string `json:"kind"`   // GoChecksumKind*
	Value        string `json:"value"`  // canonical h1:
	Source       string `json:"source"` // GoChecksumSource*
	SourceID     string `json:"source_id"`
	SourcePath   string `json:"source_path"`
	Verification string `json:"verification"` // always GoChecksumNotVerified
}

// GoProject is one parsed go.mod (default or alternate manifest). Requirements
// are declarations, not the selected build list.
type GoProject struct {
	SourceID       string            `json:"source_id"`
	Path           string            `json:"path"` // module directory
	ManifestPath   string            `json:"manifest_path"`
	ModulePath     string            `json:"module_path,omitempty"`
	GoVersion      string            `json:"go_version,omitempty"`
	Toolchain      string            `json:"toolchain,omitempty"`
	Requirements   []GoRequirement   `json:"requirements"`
	Replacements   []GoReplacement   `json:"replacements"`
	Exclusions     []GoModuleVersion `json:"exclusions"`
	Tools          []string          `json:"tools"`           // tool directive package paths
	WorkspacePaths []string          `json:"workspace_paths"` // go.work files that name this module
}

type GoRequirement struct {
	ModulePath       string `json:"module_path"`
	RequestedVersion string `json:"requested_version"` // a minimum, not the selected version
	Indirect         bool   `json:"indirect"`
	GoChecksumEvidence
}

// GoReplacement keeps the logical module and its provider apart; a local
// path is never a module identity.
type GoReplacement struct {
	FromPath     string `json:"from_path"`
	FromVersion  string `json:"from_version,omitempty"`
	Kind         string `json:"kind"` // GoReplaceModule | GoReplaceLocal
	ToModulePath string `json:"to_module_path,omitempty"`
	ToVersion    string `json:"to_version,omitempty"`
	ToLocalPath  string `json:"to_local_path,omitempty"` // as declared
	GoChecksumEvidence
}

type GoModuleVersion struct {
	ModulePath string `json:"module_path"`
	Version    string `json:"version"`
}

// GoWorkspace is one parsed go.work. Path is the go.work file.
type GoWorkspace struct {
	SourceID     string              `json:"source_id"`
	Path         string              `json:"path"`
	GoVersion    string              `json:"go_version,omitempty"`
	Toolchain    string              `json:"toolchain,omitempty"`
	Members      []GoWorkspaceMember `json:"members"`
	Replacements []GoReplacement     `json:"replacements"`
}

type GoWorkspaceMember struct {
	DeclaredPath    string `json:"declared_path"`
	ResolvedPath    string `json:"resolved_path,omitempty"`
	ProjectSourceID string `json:"project_source_id,omitempty"`
	Reason          string `json:"reason,omitempty"` // why ProjectSourceID is missing
}

// GoVendoredModule is a vendor/modules.txt module with at least one package
// directory corroborated on disk.
type GoVendoredModule struct {
	SourceID        string         `json:"source_id"` // the vendor_root source
	ModulePath      string         `json:"module_path"`
	ObservedVersion string         `json:"observed_version,omitempty"`
	Replacement     *GoReplacement `json:"replacement,omitempty"`
	VendorRoot      string         `json:"vendor_root"`
	PackagePaths    []string       `json:"package_paths"`
	GoChecksumEvidence
}

// GoCachedModule is one module version in a module cache root, merging its
// extracted source and archive evidence.
type GoCachedModule struct {
	SourceID        string            `json:"source_id"` // the cache_root source
	ModulePath      string            `json:"module_path"`
	ObservedVersion string            `json:"observed_version"`
	Root            string            `json:"root"`
	Artifacts       []GoCacheArtifact `json:"artifacts"`
	GoChecksumEvidence
}

type GoCacheArtifact struct {
	Kind   string `json:"kind"` // GoArtifactExtractedSource | GoArtifactArchivePresent
	Path   string `json:"path"`
	Status string `json:"status"` // GoArtifactPresent | GoArtifactPartial | GoArtifactUnreadable
}

// GoInstalledTool is a Go binary in the resolved install bin directory, from
// its embedded BuildInfo. Checksum fields describe the main module.
type GoInstalledTool struct {
	SourceID        string               `json:"source_id"` // the binary source
	BinaryPath      string               `json:"binary_path"`
	MainPackagePath string               `json:"main_package_path"`
	MainModulePath  string               `json:"main_module_path,omitempty"`
	ObservedVersion string               `json:"observed_version,omitempty"`
	VersionStatus   string               `json:"version_status"`
	Replacement     *GoReplacement       `json:"replacement,omitempty"`
	Dependencies    []GoBinaryDependency `json:"dependencies"`
	GoChecksumEvidence
}

// GoBinaryDependency inherits its binary's source ID.
type GoBinaryDependency struct {
	ModulePath      string         `json:"module_path"`
	ObservedVersion string         `json:"observed_version,omitempty"`
	VersionStatus   string         `json:"version_status"`
	Replacement     *GoReplacement `json:"replacement,omitempty"`
	GoChecksumEvidence
}

// GoConfigAudit is the enterprise go_config_audit section: observed Go
// settings per source, sanitized on the device, with no effective verdict.
type GoConfigAudit struct {
	SchemaVersion int               `json:"schema_version"`
	Status        string            `json:"status"`
	Reasons       []string          `json:"reasons"`
	Files         []GoConfigFile    `json:"files"`
	Findings      []GoConfigFinding `json:"findings"`
}

// GoConfigFile is one configuration source. The process scope has no path.
type GoConfigFile struct {
	SourceID    string            `json:"source_id"`
	Scope       string            `json:"scope"` // GoConfigScope*
	DefaultPath string            `json:"default_path,omitempty"`
	Path        string            `json:"path,omitempty"`
	Status      string            `json:"status"` // GoConfig* status
	Reasons     []string          `json:"reasons"`
	Settings    []GoConfigSetting `json:"settings"`
}

// GoConfigSetting is an allowlisted key with a sanitized display value.
// Redacted marks that credentials, query values or arguments were removed.
type GoConfigSetting struct {
	Key      string `json:"key"`
	Display  string `json:"display"`
	Redacted bool   `json:"redacted,omitempty"`
	SourceID string `json:"source_id"`
}

// GoConfigFinding is a stable-coded observation tied to the source where the
// value was seen. Detail never contains a value.
type GoConfigFinding struct {
	Code     string `json:"code"`     // go-001 …
	Severity string `json:"severity"` // CRITICAL | HIGH | MEDIUM | LOW | INFO
	SourceID string `json:"source_id"`
	Key      string `json:"key"`
	Detail   string `json:"detail"`
}

// CargoInventorySchemaVersion versions the cargo_inventory and
// cargo_config_audit sections independently of the outer payload_schema_version.
const CargoInventorySchemaVersion = 1

// Cargo inventory source kinds.
const (
	CargoSourceProjectSearchRoot = "project_search_root"
	CargoSourceManifest          = "manifest"
	CargoSourceLockfile          = "lockfile"
	CargoSourceRegistryCache     = "registry_cache"    // <cargo home>/registry
	CargoSourceGitCheckoutRoot   = "git_checkout_root" // <cargo home>/git/checkouts
	CargoSourceDirectorySource   = "directory_source"
	CargoSourceLocalRegistry     = "local_registry"
	CargoSourceInstallRoot       = "install_root"
)

// Cargo section and source statuses. A source that was refused or could not
// be read is partial with a reason, never absent.
const (
	CargoStatusComplete = "complete"
	CargoStatusPartial  = "partial"
)

// Cargo presence, for sources, artifacts and installed bins. Only a permitted
// lookup that found nothing is absent.
const (
	CargoPresencePresent = "present"
	CargoPresenceAbsent  = "absent"
	CargoPresenceUnknown = "unknown"
	// CargoBinUnreadable is a bin whose lookup failed; bins alone use it in
	// place of unknown.
	CargoBinUnreadable = "unreadable"
)

// Cargo package evidence kinds; each is owned by exactly one source kind.
const (
	CargoEvidenceDeclaredRequirement = "declared_requirement" // manifest
	CargoEvidenceLockedPackage       = "locked_package"       // lockfile
	CargoEvidenceCachedPackage       = "cached_package"       // registry_cache or local_registry
	CargoEvidenceGitCachedPackage    = "git_cached_package"   // git_checkout_root
	CargoEvidenceVendoredPackage     = "vendored_package"     // directory_source
	CargoEvidenceInstalledTool       = "installed_tool"       // install_root
)

// Cargo package attributes.
const (
	CargoRelationDirect  = "direct" // declared_requirement only
	CargoRelationUnknown = "unknown"

	CargoVersionKnown   = "known" // an exact version from lock, manifest, archive or receipt
	CargoVersionUnknown = "unknown"

	CargoIdentityMetadata         = "metadata"
	CargoIdentityFilenameInferred = "filename_inferred" // cache file name only; its metadata could not be read

	CargoDependencyNormal = "normal"
	CargoDependencyDev    = "dev"
	CargoDependencyBuild  = "build"
)

// Cargo origin kinds. The *_unknown kinds carry the scope that bounds them
// (project, lockfile, cache or directory) instead of a guessed URL.
const (
	CargoOriginRegistry        = "registry"
	CargoOriginGit             = "git"
	CargoOriginLocal           = "local"
	CargoOriginLocalUnknown    = "local_unknown"    // path is the lockfile, not a package directory
	CargoOriginRegistryUnknown = "registry_unknown" // registry alias whose index was not observed
	CargoOriginCacheUnknown    = "cache_unknown"    // opaque registry cache directory
	CargoOriginGitUnknown      = "git_unknown"      // Git checkout with no recorded repository URL
	CargoOriginVendorUnknown   = "vendor_unknown"   // directory source or local registry
)

// Cargo artifact kinds and installation statuses.
const (
	CargoArtifactArchive     = "archive"
	CargoArtifactExtracted   = "extracted"
	CargoArtifactVendor      = "vendor"
	CargoArtifactGitCheckout = "git_checkout"

	CargoInstallComplete    = "complete"     // every recorded bin is present
	CargoInstallPartial     = "partial"      // some bins present or unreadable
	CargoInstallReceiptOnly = "receipt_only" // tracked receipt, every bin absent
)

// Cargo recorded-checksum vocabulary. A recorded checksum is metadata, never
// an integrity verdict.
const (
	CargoChecksumAbsent     = "absent"
	CargoChecksumRecorded   = "recorded"
	CargoChecksumUnreadable = "unreadable"
	CargoChecksumPartial    = "partial" // conflicting or invalid values were recorded

	CargoChecksumSHA256 = "sha256"

	CargoChecksumSourceLockfile       = "lockfile"
	CargoChecksumSourceVendorChecksum = "vendor_checksum" // .cargo-checksum.json package value

	CargoChecksumNotVerified = "not_verified"
)

// Cargo config-audit scopes, file statuses and context selection statuses.
const (
	CargoConfigScopeUser     = "user"     // Cargo home config
	CargoConfigScopeProject  = "project"  // <dir>/.cargo config
	CargoConfigScopeProcess  = "process"  // DMG's own verified process environment
	CargoConfigScopeIncluded = "included" // loaded through an include

	CargoConfigPresent          = "present"
	CargoConfigAbsent           = "absent"
	CargoConfigSkippedProtected = "skipped_protected"
	CargoConfigUnreadable       = "unreadable"
	CargoConfigInvalid          = "invalid"
	CargoConfigUnsupported      = "unsupported"

	CargoSelectionObserved = "observed"
	CargoSelectionPartial  = "partial"
)

// Cargo reason codes, shared by both sections. Spellings shared with Go are
// aliases so the two vocabularies cannot drift apart.
const (
	CargoReasonUserUnresolved          = GoReasonUserUnresolved
	CargoReasonPathUnresolved          = GoReasonPathUnresolved
	CargoReasonSkippedProtected        = GoReasonSkippedProtected
	CargoReasonOutsideApprovedRoots    = GoReasonOutsideApprovedRoots
	CargoReasonRefusedNetworkVolume    = GoReasonRefusedNetworkVolume
	CargoReasonPermissionDenied        = GoReasonPermissionDenied
	CargoReasonUnreadable              = "unreadable"
	CargoReasonChangedDuringScan       = GoReasonChangedDuringScan
	CargoReasonUnsupportedEntry        = GoReasonUnsupportedEntry
	CargoReasonDeadlineExceeded        = GoReasonDeadlineExceeded
	CargoReasonParseError              = GoReasonParseError
	CargoReasonSizeLimit               = GoReasonSizeLimit
	CargoReasonEntryLimit              = GoReasonEntryLimit
	CargoReasonDepthLimit              = GoReasonDepthLimit
	CargoReasonRecordLimit             = GoReasonRecordLimit
	CargoReasonOutputSizeLimit         = GoReasonOutputSizeLimit
	CargoReasonExtractionIncomplete    = GoReasonExtractionIncomplete
	CargoReasonUnsupportedFormat       = "unsupported_format"
	CargoReasonWorkspaceUnresolved     = "workspace_unresolved"
	CargoReasonConfigIncludeUnresolved = "config_include_unresolved"
	CargoReasonOriginUnresolved        = "origin_unresolved"
	CargoReasonChecksumInvalid         = "checksum_invalid"
	CargoReasonChecksumMismatch        = "checksum_mismatch"
)

// CargoInventory is the enterprise cargo_inventory section: a full bounded
// snapshot of statically read Rust package evidence. Nil means the phase did
// not run.
type CargoInventory struct {
	SchemaVersion int              `json:"schema_version"`
	Status        string           `json:"status"`  // CargoStatusComplete | CargoStatusPartial
	Reasons       []string         `json:"reasons"` // global reasons plus those of every partial source
	Sources       []CargoSource    `json:"sources"`
	Projects      []CargoProject   `json:"projects"`
	Workspaces    []CargoWorkspace `json:"workspaces"`
	Packages      []CargoPackage   `json:"packages"`
}

// CargoSource is one thing the collector looked at. Its ID hashes the
// developer identity, kind and absolute logical path.
type CargoSource struct {
	SourceID string   `json:"source_id"`
	Kind     string   `json:"kind"` // CargoSource*
	Path     string   `json:"path"`
	Status   string   `json:"status"`   // CargoStatus*
	Presence string   `json:"presence"` // CargoPresence*
	Reasons  []string `json:"reasons"`
	// ParentSourceID names the discovery source or referencing manifest.
	ParentSourceID string `json:"parent_source_id,omitempty"`
	// DiscoveredSources lists every child, including unreadable ones.
	DiscoveredSources []string `json:"discovered_sources"`
}

// CargoProject is one parsed Cargo.toml. A virtual workspace root has no
// package name. Lock contents are carried once, by the lockfile's packages.
type CargoProject struct {
	ManifestSourceID      string   `json:"manifest_source_id"`
	ManifestPath          string   `json:"manifest_path"`
	ProjectPath           string   `json:"project_path"`
	PackageName           string   `json:"package_name,omitempty"`
	PackageVersion        string   `json:"package_version,omitempty"`
	WorkspaceManifestPath string   `json:"workspace_manifest_path,omitempty"`
	LockfilePaths         []string `json:"lockfile_paths"` // lockfiles selected from this project's context
}

// CargoWorkspace is a manifest with a [workspace] table. It is context, not a
// package dependency.
type CargoWorkspace struct {
	ManifestSourceID string                 `json:"manifest_source_id"`
	ManifestPath     string                 `json:"manifest_path"`
	RootPackageName  string                 `json:"root_package_name,omitempty"`
	Members          []CargoWorkspaceMember `json:"members"`
}

type CargoWorkspaceMember struct {
	ManifestPath string `json:"manifest_path"`
	Status       string `json:"status"`           // CargoStatus*
	Reason       string `json:"reason,omitempty"` // why the member is partial
}

// CargoPackage is one evidence fact about a package. SourceID is the source
// that owns the evidence; the same package seen by two sources is two records.
type CargoPackage struct {
	SourceID           string                  `json:"source_id"`
	Evidence           string                  `json:"evidence"` // CargoEvidence*
	PackageName        string                  `json:"package_name"`
	DependencyRelation string                  `json:"dependency_relation"` // CargoRelation*
	Reasons            []string                `json:"reasons"`             // record-level attribution notes
	RequestedVersion   string                  `json:"requested_version,omitempty"`
	ObservedVersion    string                  `json:"observed_version,omitempty"`
	VersionStatus      string                  `json:"version_status"`  // CargoVersion*
	IdentityStatus     string                  `json:"identity_status"` // CargoIdentity*
	Origin             CargoOrigin             `json:"origin"`
	SourcePath         string                  `json:"source_path"`
	ProjectPath        string                  `json:"project_path,omitempty"`
	WorkspacePath      string                  `json:"workspace_path,omitempty"`
	Declaration        *CargoDeclaration       `json:"declaration,omitempty"` // declared_requirement only
	Artifacts          []CargoArtifact         `json:"artifacts"`
	Installation       *CargoInstallation      `json:"installation,omitempty"` // installed_tool only
	ChecksumStatus     string                  `json:"checksum_status"`        // CargoChecksum* status
	RecordedChecksums  []CargoRecordedChecksum `json:"recorded_checksums"`
}

// CargoOrigin is where a package comes from, as far as local metadata shows.
// URLs are sanitized; unknown kinds keep their scoping root instead of a URL.
type CargoOrigin struct {
	Kind             string `json:"kind"` // CargoOrigin*
	URL              string `json:"url,omitempty"`
	RegistryName     string `json:"registry_name,omitempty"` // contextual alias, not identity
	Path             string `json:"path,omitempty"`
	CacheRoot        string `json:"cache_root,omitempty"`
	CacheID          string `json:"cache_id,omitempty"`
	Branch           string `json:"branch,omitempty"`
	Tag              string `json:"tag,omitempty"`
	Rev              string `json:"rev,omitempty"`
	ResolvedRevision string `json:"resolved_revision,omitempty"` // full commit, only from recorded metadata
	IsLocal          bool   `json:"is_local,omitempty"`
}

// CargoDeclaration is a dependency entry as written in its manifest.
type CargoDeclaration struct {
	DeclaredName       string   `json:"declared_name"`
	DependencyKind     string   `json:"dependency_kind"` // CargoDependency*
	Target             string   `json:"target,omitempty"`
	Optional           bool     `json:"optional,omitempty"`
	DefaultFeatures    *bool    `json:"default_features,omitempty"` // set only when written
	Features           []string `json:"features"`
	WorkspaceInherited bool     `json:"workspace_inherited"`
	PublishingRegistry string   `json:"publishing_registry,omitempty"` // registry fallback of a Git dependency
}

type CargoArtifact struct {
	Kind     string   `json:"kind"` // CargoArtifact*
	Path     string   `json:"path"`
	Presence string   `json:"presence"` // CargoPresence*
	Status   string   `json:"status"`   // CargoStatus*
	Reasons  []string `json:"reasons"`
}

// CargoInstallation is what the install receipts record for one package.
type CargoInstallation struct {
	RootPath          string     `json:"root_path"`
	Bins              []CargoBin `json:"bins"`
	Status            string     `json:"status"` // CargoInstall*
	VersionReq        string     `json:"version_req,omitempty"`
	Features          []string   `json:"features,omitempty"`
	AllFeatures       *bool      `json:"all_features,omitempty"`
	NoDefaultFeatures *bool      `json:"no_default_features,omitempty"`
	Target            string     `json:"target,omitempty"`
	Profile           string     `json:"profile,omitempty"`
	Rustc             string     `json:"rustc,omitempty"` // receipt text
}

// CargoBin is one recorded binary.
type CargoBin struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Presence string `json:"presence"` // present, absent or CargoBinUnreadable
}

// CargoRecordedChecksum is one recorded SHA-256 value. SourceID is the
// evidence owner; SourcePath is the file that held the value.
type CargoRecordedChecksum struct {
	Algorithm    string `json:"algorithm"` // CargoChecksumSHA256
	Value        string `json:"value"`     // 64 lowercase hex
	SourceKind   string `json:"source_kind"`
	SourcePath   string `json:"source_path"`
	SourceID     string `json:"source_id"`
	Verification string `json:"verification"` // always CargoChecksumNotVerified
}

// CargoConfigAudit is the enterprise cargo_config_audit section: observed
// Cargo settings per source, sanitized on the device, with per-context source
// order and no device-wide effective verdict.
type CargoConfigAudit struct {
	SchemaVersion   int                   `json:"schema_version"`
	Status          string                `json:"status"`
	Reasons         []string              `json:"reasons"`
	Files           []CargoConfigFile     `json:"files"`
	Findings        []CargoConfigFinding  `json:"findings"`
	Contexts        []CargoConfigContext  `json:"contexts"`
	CredentialFiles []CargoCredentialFile `json:"credential_files"`
}

// CargoConfigFile is one configuration source. The process scope has no path.
type CargoConfigFile struct {
	SourceID string               `json:"source_id"`
	Scope    string               `json:"scope"` // CargoConfigScope*
	Path     string               `json:"path,omitempty"`
	Status   string               `json:"status"` // CargoConfig* status
	Reasons  []string             `json:"reasons"`
	Settings []CargoConfigSetting `json:"settings"`
	// ShadowedBy names the legacy .cargo/config that wins over this file.
	ShadowedBy string `json:"shadowed_by,omitempty"`
	// IncludeParentSourceID names the file whose include loaded this one.
	IncludeParentSourceID string `json:"include_parent_source_id,omitempty"`
}

// CargoConfigSetting is an allowlisted key with a sanitized display value.
// Redacted marks that a credential, query, argument or custom command was removed.
type CargoConfigSetting struct {
	Key      string `json:"key"`
	Display  string `json:"display"`
	SourceID string `json:"source_id"`
	Redacted bool   `json:"redacted"`
}

// CargoConfigFinding is a stable-coded observation tied to the source where
// the value was seen. Detail never contains a value.
type CargoConfigFinding struct {
	Code     string `json:"code"`     // cargo-001 …
	Severity string `json:"severity"` // CRITICAL | HIGH | MEDIUM | LOW | INFO
	SourceID string `json:"source_id"`
	Key      string `json:"key"`
	Detail   string `json:"detail"`
}

// CargoConfigContext is the config sources Cargo would load when invoked in
// ProjectPath, highest precedence first. It does not describe CLI flags or
// other shells. The Cargo-home context has no paths.
type CargoConfigContext struct {
	ProjectPath     string   `json:"project_path,omitempty"`
	WorkspacePath   string   `json:"workspace_path,omitempty"`
	ConfigSourceIDs []string `json:"config_source_ids"`
	SelectionStatus string   `json:"selection_status"` // CargoSelection*
}

// CargoCredentialFile reports only whether a credentials file exists; its
// contents are never read.
type CargoCredentialFile struct {
	Path     string `json:"path"`
	Status   string `json:"status"`   // CargoConfig* status
	Presence string `json:"presence"` // CargoPresence*
}

// ComposerInventorySchemaVersion versions the static Composer sections.
const ComposerInventorySchemaVersion = 1

// ComposerSource shares Cargo's source ownership and coverage contract.
type ComposerSource = CargoSource

// ComposerInventory keeps declarations, lock snapshots and receipts independent.
// Directory presence belongs to a receipt, not to source completeness.
type ComposerInventory struct {
	SchemaVersion int               `json:"schema_version"`
	Status        string            `json:"status"`
	Reasons       []string          `json:"reasons"`
	Sources       []ComposerSource  `json:"sources"`
	Projects      []ComposerProject `json:"projects"`
	Packages      []ComposerPackage `json:"packages"`
}

type ComposerProject struct {
	ManifestSourceID string `json:"manifest_source_id"`
	ManifestPath     string `json:"manifest_path"`
	ProjectPath      string `json:"project_path"`
	Scope            string `json:"scope"` // project | global
	PackageName      string `json:"package_name,omitempty"`
	PackageVersion   string `json:"package_version,omitempty"`
	VendorPath       string `json:"vendor_path,omitempty"`
	SelectionStatus  string `json:"selection_status"` // observed | partial
	LockfilePath     string `json:"lockfile_path"`
}

// ComposerPackage is one fact owned by a manifest, lockfile or installed receipt.
// Exact metadata versions are not normalized or inferred from constraints.
type ComposerPackage struct {
	SourceID           string                     `json:"source_id"`
	Evidence           string                     `json:"evidence"` // declared_requirement | locked_package | installed_package
	PackageName        string                     `json:"package_name"`
	SourcePath         string                     `json:"source_path"`
	ProjectPath        string                     `json:"project_path,omitempty"`
	Scope              string                     `json:"scope"` // project | global | unknown
	Reasons            []string                   `json:"reasons"`
	VersionStatus      string                     `json:"version_status"` // known | unknown
	Version            string                     `json:"version,omitempty"`
	VersionNormalized  string                     `json:"version_normalized,omitempty"`
	RequestedVersion   string                     `json:"requested_version,omitempty"`
	DependencyKind     string                     `json:"dependency_kind"`     // require | require_dev | unknown
	DependencyRelation string                     `json:"dependency_relation"` // direct | unknown
	PackageType        string                     `json:"package_type,omitempty"`
	Origin             ComposerOrigin             `json:"origin"`
	Source             *ComposerDescriptor        `json:"source,omitempty"`
	Dist               *ComposerDescriptor        `json:"dist,omitempty"`
	Installation       *ComposerInstallation      `json:"installation,omitempty"`
	ChecksumStatus     string                     `json:"checksum_status"` // absent | recorded | partial | unreadable
	RecordedChecksums  []ComposerRecordedChecksum `json:"recorded_checksums"`
}

type ComposerOrigin struct {
	Kind string `json:"kind"` // source | dist | local | unknown; never inferred registry provenance
	Type string `json:"type,omitempty"`
	URL  string `json:"url,omitempty"`
	Path string `json:"path,omitempty"`
}

type ComposerDescriptor struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Reference string `json:"reference,omitempty"`
}

type ComposerInstallation struct {
	Path       string `json:"path,omitempty"`
	PathStatus string `json:"path_status"` // resolved | inferred | unresolved | not_applicable
	Presence   string `json:"presence"`    // present | absent | unknown | not_applicable
}

// ComposerRecordedChecksum records dist.shasum without claiming file verification.
type ComposerRecordedChecksum struct {
	Algorithm    string `json:"algorithm"` // sha1
	Value        string `json:"value"`
	SourceID     string `json:"source_id"`
	SourceKind   string `json:"source_kind"` // lockfile | installed_metadata
	SourcePath   string `json:"source_path"`
	Verification string `json:"verification"` // not_verified
}

type ComposerConfigAudit struct {
	SchemaVersion   int                     `json:"schema_version"`
	Status          string                  `json:"status"`
	Reasons         []string                `json:"reasons"`
	Files           []ComposerConfigFile    `json:"files"`
	Contexts        []ComposerConfigContext `json:"contexts"`
	CredentialFiles []CargoCredentialFile   `json:"credential_files"`
	Findings        []CargoConfigFinding    `json:"findings"`
}

type ComposerConfigFile struct {
	SourceID string               `json:"source_id"`
	Scope    string               `json:"scope"` // user | project | process
	Path     string               `json:"path,omitempty"`
	Status   string               `json:"status"`
	Reasons  []string             `json:"reasons"`
	Settings []CargoConfigSetting `json:"settings"`
}

type ComposerConfigContext struct {
	ProjectPath     string   `json:"project_path"`
	ConfigSourceIDs []string `json:"config_source_ids"` // highest precedence first
	SelectionStatus string   `json:"selection_status"`  // observed | partial
}

// NuGetInventorySchemaVersion versions the static .NET/NuGet sections.
const NuGetInventorySchemaVersion = 1

// NuGetSource shares Cargo's source ownership and coverage contract. Kinds:
// project_search_root, project_manifest, central_versions, project_assets,
// lockfile, legacy_manifest, script_manifest, package_cache, package_archive,
// tool_manifest, tool_store, tool_resolver_cache, template_receipt,
// binary_metadata.
type NuGetSource = CargoSource

// NuGetInventory keeps declarations, locks, restored graphs, caches, tools,
// templates and build manifests as independent evidence.
type NuGetInventory struct {
	SchemaVersion int            `json:"schema_version"`
	Status        string         `json:"status"`
	Reasons       []string       `json:"reasons"`
	Sources       []NuGetSource  `json:"sources"`
	Projects      []NuGetProject `json:"projects"`
	Packages      []NuGetPackage `json:"packages"`
}

// NuGetProject is one declaration context. Target frameworks are the literal
// project values; an unresolvable value leaves the selection partial.
type NuGetProject struct {
	ManifestSourceID string   `json:"manifest_source_id"`
	ManifestPath     string   `json:"manifest_path"`
	ProjectPath      string   `json:"project_path"`
	ProjectKind      string   `json:"project_kind"` // msbuild | legacy | file_based | fsharp_script | tool_manifest
	TargetFrameworks []string `json:"target_frameworks"`
	SelectionStatus  string   `json:"selection_status"` // resolved | partial | unresolved
	AssetsPath       string   `json:"assets_path,omitempty"`
	LockfilePath     string   `json:"lockfile_path,omitempty"`
	PackagesPath     string   `json:"packages_path,omitempty"` // legacy packages directory
}

// NuGetPackage is one fact owned by a single source. A declaration keeps its
// requested range; exact versions come only from resolved or receipt metadata.
type NuGetPackage struct {
	SourceID              string                  `json:"source_id"`
	Evidence              string                  `json:"evidence"`               // declared_requirement | locked_package | restored_package | cached_package | installed_tool | installed_template | binary_dependency
	PackageName           string                  `json:"package_name"`           // lowercase canonical ID
	DisplayName           string                  `json:"display_name,omitempty"` // ID as written
	SourcePath            string                  `json:"source_path"`
	ProjectPath           string                  `json:"project_path,omitempty"`
	Scope                 string                  `json:"scope"` // project | user | custom | unknown
	Reasons               []string                `json:"reasons"`
	VersionStatus         string                  `json:"version_status"` // known | unknown
	Version               string                  `json:"version,omitempty"`
	VersionNormalized     string                  `json:"version_normalized,omitempty"` // lowercase prerelease identity
	RequestedVersion      string                  `json:"requested_version,omitempty"`
	DependencyRelation    string                  `json:"dependency_relation"` // direct | transitive | unknown
	DevelopmentDependency *bool                   `json:"development_dependency,omitempty"`
	PrivateAssets         string                  `json:"private_assets,omitempty"`
	IncludeAssets         string                  `json:"include_assets,omitempty"`
	ExcludeAssets         string                  `json:"exclude_assets,omitempty"`
	FrameworkAlias        string                  `json:"framework_alias,omitempty"`
	TargetFramework       string                  `json:"target_framework,omitempty"`
	RuntimeIdentifier     string                  `json:"runtime_identifier,omitempty"`
	Conditional           bool                    `json:"conditional,omitempty"` // declared under an MSBuild Condition
	AllowedVersions       string                  `json:"allowed_versions,omitempty"`
	DeclarationKind       string                  `json:"declaration_kind,omitempty"`     // package_reference | global_package_reference | package_download | msbuild_sdk
	LockDependencyType    string                  `json:"lock_dependency_type,omitempty"` // Direct | Transitive | CentralTransitive
	ToolCommands          []string                `json:"tool_commands,omitempty"`
	Origin                NuGetOrigin             `json:"origin"`
	Installation          *NuGetInstallation      `json:"installation,omitempty"`
	ChecksumStatus        string                  `json:"checksum_status"` // recorded | not_recorded | partial
	RecordedChecksums     []NuGetRecordedChecksum `json:"recorded_checksums"`
}

// NuGetOrigin is an observed download source, never a configured candidate.
type NuGetOrigin struct {
	Kind string `json:"kind"` // feed | local | unknown
	URL  string `json:"url,omitempty"`
	Path string `json:"path,omitempty"`
}

type NuGetInstallation struct {
	Path       string `json:"path,omitempty"`
	PathStatus string `json:"path_status"` // resolved | unresolved
	Presence   string `json:"presence"`    // present | absent | unreadable | unknown | not_applicable
}

// NuGetRecordedChecksum distinguishes NuGet's package-content hash from the
// archive byte hash; the two differ for signed packages.
type NuGetRecordedChecksum struct {
	Kind         string `json:"kind"`      // content | archive
	Algorithm    string `json:"algorithm"` // sha512
	Value        string `json:"value"`     // base64
	SourceID     string `json:"source_id"`
	SourceKind   string `json:"source_kind"`
	SourcePath   string `json:"source_path"`
	Verification string `json:"verification"` // recorded
}

// NuGetConfigAudit follows Composer's observed-source model. Credentials are
// inline in NuGet.Config, so presence flags replace a credential-file list.
// The endpoint lists and counts are derived from the read files; the backend
// recomputes them and treats the producer's values as informational.
type NuGetConfigAudit struct {
	SchemaVersion         int                  `json:"schema_version"`
	Status                string               `json:"status"` // complete | partial
	Reasons               []string             `json:"reasons"`
	Files                 []NuGetConfigFile    `json:"files"`
	Contexts              []NuGetConfigContext `json:"contexts"`
	Findings              []CargoConfigFinding `json:"findings"`
	ObservedRegistries    []string             `json:"observed_registries"`
	ObservedProxies       []string             `json:"observed_proxies"`
	SourceCount           int                  `json:"source_count"`
	ObservedRegistryCount int                  `json:"observed_registry_count"`
	ObservedProxyCount    int                  `json:"observed_proxy_count"`
	FindingCount          int                  `json:"finding_count"`
	FindingCodeCounts     map[string]int       `json:"finding_code_counts"`
	FindingCounts         map[string]int       `json:"finding_counts"` // by uppercase severity
}

// NuGetConfigFile is one configuration source. The process source has no
// path; a source that was not read carries no current settings.
type NuGetConfigFile struct {
	SourceID string               `json:"source_id"`
	Scope    string               `json:"scope"` // user | machine | project | process
	Path     string               `json:"path,omitempty"`
	Status   string               `json:"status"` // read | not_found | unreadable | unsupported
	Reasons  []string             `json:"reasons"`
	Settings []CargoConfigSetting `json:"settings"`
}

// NuGetConfigContext is an ambient config chain for a project directory, or
// the config input an assets file recorded for one restore.
type NuGetConfigContext struct {
	ProjectPath         string   `json:"project_path"`
	ContextKind         string   `json:"context_kind"` // ambient | restore
	Status              string   `json:"status"`       // complete | partial
	Reasons             []string `json:"reasons"`
	ConfigSourceIDs     []string `json:"config_source_ids"` // highest precedence first
	RestoreMetadataPath string   `json:"restore_metadata_path,omitempty"`
}

// RubyInventorySchemaVersion versions ruby_inventory and ruby_config_audit.
const RubyInventorySchemaVersion = 1

// RubySource reuses the Cargo source shape. Kinds: project_search_root |
// gem_home | manifest | gemspec | lockfile | installed_metadata |
// bundler_checkout | cache_root | cache_archive | cached_metadata.
type RubySource = CargoSource

// RubyRecordedChecksum is a lock-recorded SHA-256, never a verification.
type RubyRecordedChecksum = ComposerRecordedChecksum

// RubyCredentialFile reports existence only; contents are never read.
type RubyCredentialFile = CargoCredentialFile

// RubyInventory covers RubyGems and Bundler from passive metadata reads; no
// Ruby, gem, bundle or Git command runs. Declarations, locks, installed
// receipts and caches stay separate evidence.
type RubyInventory struct {
	SchemaVersion int           `json:"schema_version"`
	Status        string        `json:"status"` // complete | partial
	Reasons       []string      `json:"reasons"`
	Sources       []RubySource  `json:"sources"`
	Projects      []RubyProject `json:"projects"`
	Packages      []RubyPackage `json:"packages"`
}

// RubyProject is a Gemfile, gems.rb or standalone gemspec project. Partial
// selection means its active lock or declarations are not established.
type RubyProject struct {
	ManifestSourceID string   `json:"manifest_source_id"`
	ManifestPath     string   `json:"manifest_path"`
	ProjectPath      string   `json:"project_path"`
	SelectionStatus  string   `json:"selection_status"` // observed | partial
	LockfilePaths    []string `json:"lockfile_paths"`
	PackageName      string   `json:"package_name,omitempty"`
	PackageVersion   string   `json:"package_version,omitempty"`
}

// RubyPackage is one observation. Names and versions keep their exact
// spelling; platform is the exact artifact platform, never a Gemfile selector.
type RubyPackage struct {
	SourceID      string   `json:"source_id"`
	SourcePath    string   `json:"source_path"`
	PackageName   string   `json:"package_name"`
	Evidence      string   `json:"evidence"` // declared_requirement | locked_package | installed_package | cached_package
	ProjectPath   string   `json:"project_path,omitempty"`
	Scope         string   `json:"scope"` // project | user | system | unknown
	Reasons       []string `json:"reasons"`
	VersionStatus string   `json:"version_status"` // known | unknown (declarations)
	Version       string   `json:"version,omitempty"`
	Platform      string   `json:"platform,omitempty"`
	// RequestedVersions is present, possibly [], on declarations only.
	RequestedVersions  *[]string              `json:"requested_versions,omitempty"`
	Groups             []string               `json:"groups,omitempty"`
	DeclaredPlatforms  []string               `json:"declared_platforms,omitempty"`
	DependencyRelation string                 `json:"dependency_relation"` // direct | transitive | unknown
	DependencyKind     string                 `json:"dependency_kind"`     // runtime | development | unknown
	Origin             RubyOrigin             `json:"origin"`
	Revision           string                 `json:"revision,omitempty"`     // recorded Git revision, lock evidence only
	Installation       *RubyInstallation      `json:"installation,omitempty"` // installed evidence only
	ChecksumStatus     string                 `json:"checksum_status"`        // absent | recorded | partial
	RecordedChecksums  []RubyRecordedChecksum `json:"recorded_checksums"`
}

// RubyOrigin is observed provenance. Receipts and caches are always unknown;
// a configured default registry is never assumed.
type RubyOrigin struct {
	Kind string `json:"kind"` // registry | git | path | unknown
	URL  string `json:"url,omitempty"`
	Path string `json:"path,omitempty"`
}

// RubyInstallation is directory presence, separate from receipt lifecycle.
// Default gems can live in Ruby's own library and have no package directory.
type RubyInstallation struct {
	Path       string `json:"path,omitempty"`
	PathStatus string `json:"path_status"` // resolved | unresolved | not_applicable
	Presence   string `json:"presence"`    // present | absent | unknown | not_applicable
	DefaultGem bool   `json:"default_gem"`
}

// RubyConfigAudit follows Composer's observed-source model with a manager on
// each file and context. The backend derives endpoint summaries and counts.
type RubyConfigAudit struct {
	SchemaVersion   int                  `json:"schema_version"`
	Status          string               `json:"status"` // complete | partial
	Reasons         []string             `json:"reasons"`
	Files           []RubyConfigFile     `json:"files"`
	Contexts        []RubyConfigContext  `json:"contexts"`
	CredentialFiles []RubyCredentialFile `json:"credential_files"`
	Findings        []CargoConfigFinding `json:"findings"`
}

// RubyConfigFile is one configuration source. Process sources have no path; a
// source that is not present carries no current settings.
type RubyConfigFile struct {
	SourceID string               `json:"source_id"`
	Manager  string               `json:"manager"` // rubygems | bundler
	Scope    string               `json:"scope"`   // system | user | project | process
	Path     string               `json:"path,omitempty"`
	Status   string               `json:"status"` // present | absent | skipped_protected | unreadable | invalid | unsupported
	Reasons  []string             `json:"reasons"`
	Settings []CargoConfigSetting `json:"settings"`
}

// RubyConfigContext is one manager's observed precedence chain, not a claim
// of a single effective configuration. Ambient contexts have no project.
type RubyConfigContext struct {
	Manager         string   `json:"manager"`
	ProjectPath     string   `json:"project_path,omitempty"`
	ConfigSourceIDs []string `json:"config_source_ids"` // highest precedence first
	SelectionStatus string   `json:"selection_status"`  // observed | partial
}

// CondaInventorySchemaVersion versions conda_inventory and conda_config_audit.
const CondaInventorySchemaVersion = 1

// CondaSource reuses the Cargo source shape. Kinds: project_search_root |
// environment_root | environment | manifest | lockfile | installed_metadata |
// cache_root | cached_metadata. A cached_metadata path is the distribution's
// info directory, whichever metadata file inside it was readable.
type CondaSource = CargoSource

// CondaRecordedChecksum is a recorded artifact digest (sha256 or md5), never
// a hash DMG computed or verified.
type CondaRecordedChecksum = ComposerRecordedChecksum

// CondaCredentialFile reports existence only; contents are never read.
type CondaCredentialFile = CargoCredentialFile

// CondaConfigFile reuses the Ruby file shape with manager "conda" and scope
// system | user | environment | project | process.
type CondaConfigFile = RubyConfigFile

// CondaInventory covers Conda, Mamba, Micromamba and Pixi prefixes from
// passive metadata reads; no conda, mamba, python or shell runs. Packages are
// language-independent. Declarations, locks, prefix receipts and extracted
// caches stay separate evidence; an environment is its source plus each
// installed package's environment_path, never a separate array.
type CondaInventory struct {
	SchemaVersion int            `json:"schema_version"`
	Status        string         `json:"status"` // complete | partial
	Reasons       []string       `json:"reasons"`
	Sources       []CondaSource  `json:"sources"`
	Projects      []CondaProject `json:"projects"`
	Packages      []CondaPackage `json:"packages"`
}

// CondaProject is one recognized environment manifest. Conda has no
// manifest-to-lock linkage, so LockfilePaths lists the supported locks found
// beside it; a standalone lock has no project.
type CondaProject struct {
	ManifestSourceID string   `json:"manifest_source_id"`
	ManifestPath     string   `json:"manifest_path"`
	ProjectPath      string   `json:"project_path"`
	SelectionStatus  string   `json:"selection_status"` // observed | partial
	LockfilePaths    []string `json:"lockfile_paths"`
}

// CondaPackage is one observation. Name is lowercase with separators kept
// distinct; version and build are opaque; subdir is the recorded artifact
// platform (noarch is real), never the scanning host.
type CondaPackage struct {
	SourceID        string   `json:"source_id"`
	SourcePath      string   `json:"source_path"`
	PackageName     string   `json:"package_name"`
	Evidence        string   `json:"evidence"` // declared_requirement | locked_package | installed_package | cached_package
	ProjectPath     string   `json:"project_path,omitempty"`
	EnvironmentPath string   `json:"environment_path,omitempty"` // installed evidence: the prefix
	Scope           string   `json:"scope"`                      // project | user | system | unknown
	Reasons         []string `json:"reasons"`
	VersionStatus   string   `json:"version_status"` // known | unknown (declarations)
	Version         string   `json:"version,omitempty"`
	Build           string   `json:"build,omitempty"`
	Subdir          string   `json:"subdir,omitempty"`
	BuildNumber     *int64   `json:"build_number,omitempty"` // zero is a recorded value
	// LockEnvironment and TargetPlatform are a lock's selection labels and
	// part of occurrence identity; neither claims installation.
	LockEnvironment    string                  `json:"lock_environment,omitempty"`
	TargetPlatform     string                  `json:"target_platform,omitempty"`
	RequestedSpecs     []string                `json:"requested_specs"`     // sanitized, always an array
	DependencyRelation string                  `json:"dependency_relation"` // direct | unknown
	Origin             CondaOrigin             `json:"origin"`
	ArtifactURL        string                  `json:"artifact_url,omitempty"` // sanitized download URL, distinct from the channel
	ChecksumStatus     string                  `json:"checksum_status"`        // absent | recorded | partial
	RecordedChecksums  []CondaRecordedChecksum `json:"recorded_checksums"`
	Installation       *CondaInstallation      `json:"installation,omitempty"` // installed evidence only
}

// CondaOrigin is a safely established channel. A bare label without a
// trustworthy recorded artifact mapping stays unknown rather than being
// rewritten with today's channel_alias.
type CondaOrigin struct {
	Kind string `json:"kind"` // channel | local | unknown
	URL  string `json:"url,omitempty"`
	Path string `json:"path,omitempty"`
}

// CondaInstallation is prefix presence from the receipt observation, not
// payload integrity; Conda has no package-specific directory.
type CondaInstallation struct {
	Path       string `json:"path"`
	PathStatus string `json:"path_status"` // resolved
	Presence   string `json:"presence"`    // present | absent | unknown
}

// CondaConfigAudit follows the Ruby observed-source model: per-file settings
// with ordered applicable source IDs per context, never one effective view.
type CondaConfigAudit struct {
	SchemaVersion   int                   `json:"schema_version"`
	Status          string                `json:"status"` // complete | partial
	Reasons         []string              `json:"reasons"`
	Files           []CondaConfigFile     `json:"files"`
	Contexts        []CondaConfigContext  `json:"contexts"`
	CredentialFiles []CondaCredentialFile `json:"credential_files"`
	Findings        []CargoConfigFinding  `json:"findings"`
}

// CondaConfigContext is the precedence chain for one target: the ambient
// chain has neither path, a discovered prefix has EnvironmentPath, and a
// recognized manifest's declared channels have ProjectPath.
type CondaConfigContext struct {
	Manager         string   `json:"manager"` // conda
	EnvironmentPath string   `json:"environment_path,omitempty"`
	ProjectPath     string   `json:"project_path,omitempty"`
	ConfigSourceIDs []string `json:"config_source_ids"` // highest precedence first
	SelectionStatus string   `json:"selection_status"`  // observed | partial
}

// MavenInventorySchemaVersion versions maven_inventory, maven_config_audit and
// gradle_config_audit.
const MavenInventorySchemaVersion = 1

// MavenSource reuses the Cargo source shape. Kinds: project_search_root |
// project | manifest | version_catalog | lockfile | verification_metadata |
// maven_repository | gradle_cache | artifact_directory | cached_artifact.
type MavenSource = CargoSource

// MavenRecordedChecksum is an expected digest from verification metadata,
// never a hash DMG computed or verified.
type MavenRecordedChecksum = ComposerRecordedChecksum

// MavenCredentialFile reports existence only; contents are never read.
type MavenCredentialFile = CargoCredentialFile

// MavenOrigin reuses the Ruby origin shape with kind unknown | repository |
// local. Cache layout and current settings are not historical provenance.
type MavenOrigin = RubyOrigin

// MavenConfigAudit and GradleConfigAudit reuse the Ruby observed-source model
// with manager maven or gradle and scope system | user | project | process.
type (
	MavenConfigAudit  = RubyConfigAudit
	GradleConfigAudit = RubyConfigAudit
)

// MavenInventory covers Maven and Gradle from passive metadata reads; no
// Maven, Gradle, wrapper, plugin or script runs. Declarations, locks, cached
// files and verification references stay separate evidence.
type MavenInventory struct {
	SchemaVersion int            `json:"schema_version"`
	Status        string         `json:"status"` // complete | partial
	Reasons       []string       `json:"reasons"`
	Sources       []MavenSource  `json:"sources"`
	Projects      []MavenProject `json:"projects"`
	Packages      []MavenPackage `json:"packages"`
}

// MavenProject is a directory whose listing holds a POM, .mvn configuration,
// or a Gradle build, lock, catalog, verification, wrapper or properties file.
type MavenProject struct {
	ProjectPath string `json:"project_path"`
	SourceID    string `json:"source_id"`
	Tool        string `json:"tool"` // maven | gradle | unknown
}

// MavenPackage is one observation of a case-sensitive group:artifact.
// Declarations never carry a version; their raw text is requested_specs.
type MavenPackage struct {
	SourceID          string                  `json:"source_id"`
	SourcePath        string                  `json:"source_path"`
	PackageName       string                  `json:"package_name"`
	GroupID           string                  `json:"group_id"`
	ArtifactID        string                  `json:"artifact_id"`
	Evidence          string                  `json:"evidence"` // declared_dependency | locked_package | cached_artifact | verification_reference
	ProjectPath       string                  `json:"project_path,omitempty"`
	Tool              string                  `json:"tool"`           // maven | gradle | unknown
	Scope             string                  `json:"scope"`          // project | user | system | custom | unknown
	VersionStatus     string                  `json:"version_status"` // known | unknown
	Version           string                  `json:"version,omitempty"`
	RequestedSpecs    []string                `json:"requested_specs"`
	Configurations    []string                `json:"configurations"`    // Gradle lock configurations
	RepositoryFormat  string                  `json:"repository_format"` // maven | ivy | unknown
	Origin            MavenOrigin             `json:"origin"`
	RecordedChecksums []MavenRecordedChecksum `json:"recorded_checksums"`
	Reasons           []string                `json:"reasons"`
	// Declaration-only context; maven_scope is the declared Maven scope, not file placement.
	DeclarationRole    string         `json:"declaration_role,omitempty"`    // direct | managed | bom_import | parent | plugin | managed_plugin | plugin_dependency | extension | catalog_entry
	DeclarationContext string         `json:"declaration_context,omitempty"` // plugin:<g>:<a> | managed_plugin:<g>:<a> | catalog:<alias>
	ProfileID          string         `json:"profile_id,omitempty"`
	MavenScope         string         `json:"maven_scope,omitempty"`
	DeclaredType       string         `json:"declared_type,omitempty"`
	DeclaredClassifier *string        `json:"declared_classifier,omitempty"` // nil = not declared
	Optional           *bool          `json:"optional,omitempty"`
	Artifact           *MavenArtifact `json:"artifact,omitempty"`
}

// MavenArtifact names one file. Cached files carry path, role and size; a
// verification reference has only the filename.
type MavenArtifact struct {
	Filename                  string  `json:"filename"`
	Path                      string  `json:"path,omitempty"`
	ArtifactRole              string  `json:"artifact_role,omitempty"` // metadata | payload
	SizeBytes                 int64   `json:"size_bytes,omitempty"`
	Extension                 string  `json:"extension,omitempty"`
	Classifier                *string `json:"classifier,omitempty"` // nil = unknown, "" = unclassified
	BaseVersion               string  `json:"base_version,omitempty"`
	FileVersion               string  `json:"file_version,omitempty"` // timestamped snapshot file
	ContentKey                string  `json:"content_key,omitempty"`  // Gradle cache directory, not a computed digest
	LocalInstallMarkerPresent bool    `json:"local_install_marker_present,omitempty"`
}

// SwiftInventorySchemaVersion versions swift_inventory and swift_config_audit.
const SwiftInventorySchemaVersion = 1

// SwiftSource has the Cargo source shape. Kinds: project_search_root |
// project | manifest | lockfile | workspace_state | cache_root |
// cached_repository | cached_registry_package.
type SwiftSource struct {
	SourceID string   `json:"source_id"`
	Kind     string   `json:"kind"`
	Path     string   `json:"path"`
	Status   string   `json:"status"`   // complete | partial
	Presence string   `json:"presence"` // present | absent | unknown
	Reasons  []string `json:"reasons"`
	// ParentSourceID names the discovery source.
	ParentSourceID string `json:"parent_source_id,omitempty"`
	// DiscoveredSources is omitted unless every listing of this source
	// completed; an empty list is a completed listing with no children.
	DiscoveredSources []string `json:"discovered_sources,omitzero"`
}

// SwiftOrigin reuses the Ruby origin shape with kind git | registry | path |
// unknown. A path origin has no URL and a network origin has no path.
type SwiftOrigin = RubyOrigin

// SwiftInstallation is a managed or artifact path and its presence:
// path_status resolved | unresolved, presence present | absent | unknown.
type SwiftInstallation = NuGetInstallation

// SwiftRecordedChecksum is an artifact's recorded sha256, never verified.
type SwiftRecordedChecksum = ComposerRecordedChecksum

// SwiftConfigAudit reuses the Ruby observed-source model with manager
// swiftpm and scope user | project | process.
type SwiftConfigAudit = RubyConfigAudit

// SwiftCredentialFile reports existence only; contents are never read.
type SwiftCredentialFile = CargoCredentialFile

// SwiftInventory covers SwiftPM and Xcode package metadata from passive
// reads; no Swift, Git or Xcode runs and no manifest is evaluated.
type SwiftInventory struct {
	SchemaVersion int            `json:"schema_version"`
	Status        string         `json:"status"` // complete | partial
	Reasons       []string       `json:"reasons"`
	Sources       []SwiftSource  `json:"sources"`
	Projects      []SwiftProject `json:"projects"`
	Packages      []SwiftPackage `json:"packages"`
}

// SwiftProject is a Swift package directory, an .xcodeproj bundle or a
// standalone .xcworkspace bundle.
type SwiftProject struct {
	SourceID    string `json:"source_id"`
	ProjectPath string `json:"project_path"`
	Tool        string `json:"tool"` // swiftpm | xcode
}

// SwiftPackage is one observation of a lowercased SwiftPM identity. Lock,
// workspace, cache and artifact evidence stay independent.
type SwiftPackage struct {
	SourceID      string `json:"source_id"`
	SourcePath    string `json:"source_path"`
	ProjectPath   string `json:"project_path,omitempty"`
	PackageName   string `json:"package_name"`
	Evidence      string `json:"evidence"`       // locked_package | managed_dependency | cached_repository | cached_registry_package | artifact_reference
	Tool          string `json:"tool"`           // swiftpm | xcode | unknown
	Scope         string `json:"scope"`          // project | user | system | custom | unknown
	VersionStatus string `json:"version_status"` // known | unknown
	Version       string `json:"version,omitempty"`
	Revision      string `json:"revision,omitempty"`
	Branch        string `json:"branch,omitempty"`
	// ManagedState is checkout | registry | filesystem | edited | custom, on
	// managed_dependency only.
	ManagedState string `json:"managed_state,omitempty"`
	// OriginalLocation is the recorded SCM location a registry mapping replaced.
	OriginalLocation string `json:"original_location,omitempty"`
	// BasedOn is an edited dependency's historical state; it never sets Version.
	BasedOn           *SwiftBasedOn           `json:"based_on,omitempty"`
	Origin            SwiftOrigin             `json:"origin"`
	Installation      *SwiftInstallation      `json:"installation,omitempty"`
	Artifact          *SwiftArtifact          `json:"artifact,omitempty"`
	RecordedChecksums []SwiftRecordedChecksum `json:"recorded_checksums"`
	Reasons           []string                `json:"reasons"`
}

type SwiftBasedOn struct {
	Version  string `json:"version,omitempty"`
	Revision string `json:"revision,omitempty"`
	Branch   string `json:"branch,omitempty"`
}

// SwiftArtifact is a package-owned binary target. URL is the recorded
// download URL, not the package origin.
type SwiftArtifact struct {
	TargetName string `json:"target_name"`
	Kind       string `json:"kind"` // xcframework | artifact_archive | unknown
	URL        string `json:"url,omitempty"`
}
