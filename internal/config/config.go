package config

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"

	"github.com/step-security/dev-machine-guard/internal/atomicfile"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/identity"
)

// Default placeholders (replaced by backend for enterprise installation scripts).
var (
	DeviceID            string // Optional device identity: a literal id or a template over {serial} {hostname}; empty uses the machine serial. STEPSEC_DEVICE_ID overrides it (read by the device package).
	CustomerID          = "{{CUSTOMER_ID}}"
	APIEndpoint         = "{{API_ENDPOINT}}"
	APIKey              = "{{API_KEY}}" //#nosec G101 -- build-time placeholder substituted by the backend installer; the literal is not a real credential.
	ScanFrequencyHours  = "{{SCAN_FREQUENCY_HOURS}}"
	SearchDirs          []string
	EnableNPMScan       *bool // nil=auto
	EnableBrewScan      *bool // nil=auto
	EnablePythonScan    *bool // nil=auto
	EnableRuntimeScan   *bool // nil=auto (on)
	IncludeTCCProtected *bool // nil or false = skip macOS TCC-protected dirs (default); true = walk them. The scan as a whole runs in both cases; only reads inside the TCC-protected subtrees themselves (Documents, Mail, etc.) need the agent to have Full Disk Access (PPPC or manual grant) — without that, those walks return EACCES per entry while the rest of the scan completes normally. See docs/macos-tcc-permissions.md.
	// IncludeNetworkVolumes defaults the OTHER way from IncludeTCCProtected:
	// nil or true = walk macOS network volumes (default); false = skip them.
	// Container runtimes (OrbStack, Docker Desktop, Colima) expose the guest
	// filesystem as a network volume, so walking them is what inventories
	// packages inside dev containers — and what fires a one-time
	// SystemPolicyNetworkVolumes prompt on machines with no PPPC
	// pre-approval. Fleets that cannot pre-approve trade that coverage away
	// by setting this to false. See docs/macos-tcc-permissions.md.
	// On Linux and Windows nil means skip remote mounts (a dead server can
	// hang the walk); only an explicit true walks them.
	IncludeNetworkVolumes *bool
	ColorMode             string // "" means auto
	OutputFormat          string // "" means default (pretty)
	HTMLOutputFile        string // "" means not set
	LogLevel              string // "" means default (info); one of error/warn/info/debug
	InstallDir            string // "" means default (~/.stepsecurity); non-empty makes the agent put all its files (logs, hook errors, future state) under this directory. Bootstrap config.json itself stays at the legacy location. Per-run opt-out is the CLI flag --install-dir=. Resolution: --install-dir flag > STEPSECURITY_HOME env > this field > default — see internal/paths.

	// UseLegacyNodeScan, when true, reverts Node.js package discovery to the
	// command-based path (`npm ls` / `yarn list` / `pnpm ls` / `bun pm ls`,
	// shipped as raw output for the backend to parse). Defaults to false: Node
	// packages are read from on-disk lockfiles (and node_modules as a fallback)
	// with no package-manager subprocess. Set use_legacy_node_scan=true in
	// config.json (or --legacy-node-scan) to opt back into the command path.
	//
	// Independent of the package upload protocol selected by backend run-config.
	UseLegacyNodeScan = false

	// UseLegacyPythonScan, when true, reverts Python package discovery to the
	// command-based path (`pip list` per venv and `pip3`/`conda`/`uv list`
	// for globals). Defaults to false: Python packages are read from on-disk
	// install metadata (*.dist-info/METADATA, *.egg-info/PKG-INFO) with no
	// package-manager subprocess. Set use_legacy_python_scan=true in
	// config.json (or --legacy-python-scan) to opt back into the pip path.
	// Unix root scans always use disk metadata.
	UseLegacyPythonScan = false
)

// MaxExecutionDuration is the whole-process execution-watchdog limit
// (STEPSEC_MAX_EXECUTION_DURATION). Persisted into config.json at install time
// so scheduler-fired runs (launchd/systemd/schtasks) — which invoke the binary
// directly and never inherit the loader-exported env var — resolve the same
// value the loader configured. "" means fall back to the binary's built-in
// default (4h). Declared in its own var block (not the placeholder group
// above) because it carries no build-time {{...}} placeholder. See
// telemetry.ExecutionDeadline.
var MaxExecutionDuration string

// RetireOnUninstall makes `uninstall` tell the backend to retire this device
// before removing the scheduler job (config.json `retire_on_uninstall`).
// Written once at provisioning time (bootstrap.json / MSI RETIREONUNINSTALL)
// so a later `msiexec /x` needs no extra arguments. `uninstall --retire` /
// `--no-retire` override it per invocation.
var RetireOnUninstall bool

// MultiUserDetection selects how a Windows host decides it is shared by
// several people and scans every signed-in session separately
// (device/multiuser.go): "edition" (the default) trusts only the multi-session
// editions and the RD Session Host role; "users" also counts developers seen
// scanning on two different days, two of whom switch the host; "off" never
// switches (one shared scan per tick, as on a single-user machine). The device
// identity is the machine's in every mode. config.json multi_user_detection,
// `configure --multi-user-detection`.
var MultiUserDetection string

// MultiUserDetection values.
const (
	MultiUserDetectionEdition = "edition"
	MultiUserDetectionUsers   = "users"
	MultiUserDetectionOff     = "off"
)

// ValidMultiUserDetection reports whether s is a multi_user_detection value.
func ValidMultiUserDetection(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case MultiUserDetectionEdition, MultiUserDetectionUsers, MultiUserDetectionOff:
		return true
	}
	return false
}

// MultiUserDetectionMode returns the multi_user_detection mode in force:
// "edition" unless a valid other value is configured.
func MultiUserDetectionMode() string {
	switch strings.ToLower(strings.TrimSpace(MultiUserDetection)) {
	case MultiUserDetectionUsers:
		return MultiUserDetectionUsers
	case MultiUserDetectionOff:
		return MultiUserDetectionOff
	}
	return MultiUserDetectionEdition
}

// DeviceTag is the optional label an admin sets in the agent configuration
// only (config.json `device_tag`, MSI DEVICETAG, bootstrap.json,
// `configure --device-tag`); the dashboard displays it and never changes it.
// The dashboard's retirement scope (Settings, Device activity) can limit
// retirement (on uninstall, by inactivity, from the dashboard) to devices
// carrying chosen tags, so a fleet's laptops are never retired by a feature
// meant for its pooled virtual desktops.
// Reported as device_tag in every upload. See
// docs/deploying-on-virtual-desktops.md.
var DeviceTag string

// maxDeviceTagLen bounds device_tag; the charset keeps a tag safe as a query
// value, an export cell and a command-line argument.
const maxDeviceTagLen = 64

// ValidDeviceTag reports whether s is an acceptable device_tag: 1 to 64
// characters from letters, digits, '.', '_', ':', '/' and '-'. Spaces are
// rejected so a tag pasted into an MSI property line is never silently split.
func ValidDeviceTag(s string) bool {
	if s == "" || len(s) > maxDeviceTagLen {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.', r == '_', r == ':', r == '/', r == '-':
		default:
			return false
		}
	}
	return true
}

func deviceTagError(s string) error {
	return fmt.Errorf("device tag %q is not valid: use 1 to %d characters from letters, digits, '.', '_', ':', '/' and '-'", s, maxDeviceTagLen)
}

// UserID is attribution, independent of the OS execution account.
var UserID string

// Windows self-update settings (internal/selfupdate), read from the
// machine config the SYSTEM updater trusts. AutoUpdate nil means the
// default (on for MSI installs); `configure --auto-update=false` (the MSI
// AUTOUPDATE=0 property) turns it off. The other three mirror the loader's
// update-policy knobs and optional HTTPS packages mirror.
var (
	AutoUpdate          *bool
	UpdateMirrorURL     string
	UpdateLagBehind     int
	UpdateCooldownHours int
)

// InstallOnDeviceFirewall opts a Windows MSI install into the on-device
// firewall (config.json install_on_device_firewall, set by the MSI's
// INSTALLONDEVICEFIREWALL property, a bootstrap.json key or `configure
// --install-on-device-firewall`). The SYSTEM update tick then installs and
// upgrades it (internal/firewall). Off (nil or false) installs nothing, but a
// firewall already present still follows a removal requested in the console.
var InstallOnDeviceFirewall *bool

// ConfigFile is the JSON structure persisted to config.json (see
// readConfigDir for where that file lives).
type ConfigFile struct {
	UserID                string   `json:"user_id,omitempty"`
	DeviceID              string   `json:"device_id,omitempty"`
	DeviceTag             string   `json:"device_tag,omitempty"`
	MultiUserDetection    string   `json:"multi_user_detection,omitempty"`
	CustomerID            string   `json:"customer_id,omitempty"`
	APIEndpoint           string   `json:"api_endpoint,omitempty"`
	APIKey                string   `json:"api_key,omitempty"`
	ScanFrequencyHours    string   `json:"scan_frequency_hours,omitempty"`
	SearchDirs            []string `json:"search_dirs,omitempty"`
	EnableNPMScan         *bool    `json:"enable_npm_scan,omitempty"`
	EnableBrewScan        *bool    `json:"enable_brew_scan,omitempty"`
	EnablePythonScan      *bool    `json:"enable_python_scan,omitempty"`
	EnableRuntimeScan     *bool    `json:"enable_runtime_scan,omitempty"`
	IncludeTCCProtected   *bool    `json:"include_tcc_protected,omitempty"`
	IncludeNetworkVolumes *bool    `json:"include_network_volumes,omitempty"`
	ColorMode             string   `json:"color_mode,omitempty"`
	OutputFormat          string   `json:"output_format,omitempty"`
	HTMLOutputFile        string   `json:"html_output_file,omitempty"`
	LogLevel              string   `json:"log_level,omitempty"`
	InstallDir            string   `json:"install_dir,omitempty"`
	MaxExecutionDuration  string   `json:"max_execution_duration,omitempty"`
	UseLegacyNodeScan     *bool    `json:"use_legacy_node_scan,omitempty"`
	UseLegacyPythonScan   *bool    `json:"use_legacy_python_scan,omitempty"`
	RetireOnUninstall     *bool    `json:"retire_on_uninstall,omitempty"`
	AutoUpdate            *bool    `json:"auto_update,omitempty"`
	UpdateMirrorURL       string   `json:"update_mirror_url,omitempty"`
	UpdateLagBehind       int      `json:"update_lag_behind,omitempty"`
	UpdateCooldownHours   int      `json:"update_cooldown_hours,omitempty"`
	// InstallOnDeviceFirewall: see the variable of the same name.
	InstallOnDeviceFirewall *bool `json:"install_on_device_firewall,omitempty"`

	// extra keeps keys this build doesn't know, so a save never drops what
	// a newer agent or the admin wrote.
	extra map[string]json.RawMessage
}

// knownConfigKeys are ConfigFile's JSON keys.
var knownConfigKeys = func() map[string]bool {
	keys := map[string]bool{}
	t := reflect.TypeOf(ConfigFile{})
	for i := 0; i < t.NumField(); i++ {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}()

// retiredConfigKeys are keys earlier builds wrote that are dropped on load.
var retiredConfigKeys = map[string]bool{"use_legacy_package_scan": true}

// UnmarshalJSON decodes into c field by field: keys absent from data leave
// c's values as they are (configure --from-file relies on this to merge),
// and unknown keys are kept for MarshalJSON.
func (c *ConfigFile) UnmarshalJSON(data []byte) error {
	fields, err := explicitIdentities(data, false, false)
	if err != nil {
		return err
	}
	type plain ConfigFile
	if err := json.Unmarshal(data, (*plain)(c)); err != nil {
		return err
	}
	if id, present := fields["user"]; present {
		c.UserID = id
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(data, &all); err != nil {
		return err
	}
	for k, v := range all {
		if knownConfigKeys[k] || retiredConfigKeys[k] || strings.EqualFold(k, "user_id") || strings.EqualFold(k, "device_id") {
			continue
		}
		if c.extra == nil {
			c.extra = map[string]json.RawMessage{}
		}
		c.extra[k] = v
	}
	return nil
}

// MarshalJSON writes the known fields plus any unknown keys read earlier.
func (c ConfigFile) MarshalJSON() ([]byte, error) {
	type plain ConfigFile
	b, err := json.Marshal(plain(c))
	if err != nil || len(c.extra) == 0 {
		return b, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for k, v := range c.extra {
		if _, ok := m[k]; !ok {
			m[k] = v
		}
	}
	return json.Marshal(m)
}

// MachineInstallDir returns the machine-wide install directory an elevated
// Windows install uses (C:\ProgramData\StepSecurity), or "" on other
// platforms. Exported for callers that must find per-user state written by
// scheduled runs when they themselves run as SYSTEM (uninstall --retire).
func MachineInstallDir() string {
	return machineConfigDir()
}

// macRoot is a test seam for the launchd configuration policy.
var macRoot = func() bool { return runtime.GOOS == "darwin" && isElevated() }

// AgentHomeDir resolves configuration and state independently of the
// inventory target. Old root plists set HOME to the console user's home.
func AgentHomeDir() (string, error) {
	if macRoot() {
		return "/var/root", nil
	}
	return os.UserHomeDir()
}

func userConfigDir() string {
	home, _ := AgentHomeDir()
	return filepath.Join(home, ".stepsecurity")
}

// machineConfigDir returns the machine-wide config dir on Windows (and ""
// elsewhere). Defined in config_windows.go / config_other.go.
//
// On Windows, MSI custom actions run as SYSTEM and the scheduled task runs
// as the logged-in user — the two never share a $HOME, so config has to
// live somewhere both can read. C:\ProgramData is that place.

// readConfigDir returns the directory we should READ config from.
// Where config.json is read from, in order: the --config override; the
// Windows machine-wide directory when a config exists there (so an
// MSI-deployed install is visible even when the scanner runs as an
// unprivileged user); the per-user legacy directory when it holds a config;
// then the binary's install tree (see installTreeConfigDir); and finally the
// per-user directory, which is also where a fresh configure writes. The
// legacy file wins over the install tree on purpose: every loader still
// refreshes that copy, so a stale file left in an old install dir can never
// shadow a rotated key.
//
// fileOverride, when set, is the exact config.json the process must read,
// bypassing every lookup. Set from --config.
//
// It exists for one case that has no other answer: an agent running inside a
// WSL distribution. Neither STEPSECURITY_HOME nor --install-dir redirects
// config.json, so without this a distro scan needs the tenant key copied
// into every distro's home. With it the key stays on the Windows host and is
// read over /mnt/c.
var fileOverride string

// SetFileOverride pins the config file path. Called before Load(), from a
// pre-scan of argv — Load() runs before flag parsing, and its
// already-set-wins semantics make a second Load() a no-op.
func SetFileOverride(path string) { fileOverride = strings.TrimSpace(path) }

func readConfigDir() string {
	if mcd := machineConfigDir(); mcd != "" {
		if _, err := os.Stat(filepath.Join(mcd, "config.json")); !os.IsNotExist(err) {
			return mcd
		}
	}
	ucd := userConfigDir()
	if legacyConfigPresent(ucd) {
		return ucd
	}
	if itd := installTreeConfigDir(); itd != "" {
		return itd
	}
	return ucd
}

// legacyConfigPresent reports whether the per-user config.json should keep
// precedence: it exists, or it could not be checked for any reason other
// than not existing (a permission error must surface as ErrConfigInvalid
// from readExisting, never let a stale install-tree copy take over).
func legacyConfigPresent(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, "config.json"))
	return !errors.Is(err, fs.ErrNotExist)
}

// executablePath is a seam for tests; production value is os.Executable.
var executablePath = os.Executable

// installTreeMaxConfigBytes bounds how much of a candidate config.json is
// read while deciding whether it is ours.
const installTreeMaxConfigBytes = 1 << 20

// installTreeConfigDir returns the directory of a config.json that lives in
// the running binary's install tree: the binary's own directory, or its
// parent when the binary sits in a bin directory (the loader layout is
// <install_dir>/bin/<binary> with config.json at <install_dir>). It is the
// fallback for installs whose per-user legacy copy is gone, such as a
// system-wide install under a custom directory. Empty when the lookup is
// not allowed in this context (installTreeLookupAllowed), when neither
// location holds a file that looks like ours (isAgentConfigFile), or when
// the executable path cannot be resolved. Symlinks on the executable are
// resolved so a symlinked binary still finds its real install tree.
func installTreeConfigDir() string {
	if !installTreeLookupAllowed() {
		return ""
	}
	exe, err := executablePath()
	if err != nil || exe == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	exeDir := filepath.Dir(exe)
	candidates := []string{exeDir}
	if filepath.Base(exeDir) == "bin" {
		candidates = append(candidates, filepath.Dir(exeDir))
	}
	for _, dir := range candidates {
		if _, ok := isAgentConfigFile(filepath.Join(dir, "config.json")); ok {
			return dir
		}
	}
	return ""
}

// fromInstallTree reports whether path was resolved through the install-tree
// lookup rather than the override, the machine-wide or the per-user
// directory.
func fromInstallTree(path string) bool {
	if fileOverride != "" || path == "" {
		return false
	}
	dir := filepath.Dir(path)
	if mcd := machineConfigDir(); mcd != "" && dir == mcd {
		return false
	}
	return dir != userConfigDir()
}

// readTrustedConfig checks and reads the same descriptor. Explicit and
// default files can be partial, unlike install-tree discovery candidates.
func readTrustedConfig(path string) ([]byte, error) {
	if macRoot() {
		if filepath.Clean(path) != path {
			return nil, errors.New("non-canonical daemon configuration path")
		}
		if err := checkDaemonDir(filepath.Dir(path)); err != nil {
			return nil, err
		}
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !installTreeFileTrusted(info) {
		return nil, errors.New("untrusted configuration file")
	}
	if info.Size() > installTreeMaxConfigBytes {
		return nil, errors.New("configuration too large")
	}
	data, err := io.ReadAll(io.LimitReader(f, installTreeMaxConfigBytes+1))
	if len(data) > installTreeMaxConfigBytes {
		return nil, errors.New("configuration too large")
	}
	return data, err
}

// isAgentConfigFile reports whether path is a config.json this agent wrote
// and returns the bytes it validated: a regular file opened without
// following symlinks, checked on the open descriptor (so nothing can be
// swapped in between the check and the read), trusted for this context
// (installTreeFileTrusted), small, valid JSON, and carrying both customer_id
// and api_endpoint. "api_key" alone is not enough: it is a common key name
// in other tools' config.json files, and a binary dropped into ~/bin or
// /usr/local/bin must never adopt and later overwrite one of those.
func isAgentConfigFile(path string) ([]byte, bool) {
	data, err := readTrustedConfig(path)
	if err != nil {
		return nil, false
	}
	var probe struct {
		CustomerID  string `json:"customer_id"`
		APIEndpoint string `json:"api_endpoint"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, false
	}
	if strings.TrimSpace(probe.CustomerID) == "" || strings.TrimSpace(probe.APIEndpoint) == "" {
		return nil, false
	}
	return data, true
}

// Write where we read. Elevated/admin/SYSTEM context writes machine-wide
// (Windows only), which is what makes `configure` invoked from an MSI custom
// action put the config where the scheduled task can later read it. Then
// the per-user directory when it already holds a config; then the install
// tree when the read resolved there, so configure and persist updates never
// fork a second copy at the legacy path that the next read would not see.
func writeConfigDir() string {
	if isElevated() {
		if mcd := machineConfigDir(); mcd != "" {
			return mcd
		}
	}
	ucd := userConfigDir()
	if legacyConfigPresent(ucd) {
		return ucd
	}
	if itd := installTreeConfigDir(); itd != "" {
		return itd
	}
	return ucd
}

// ConfigFilePath returns the path to the config file (read-preferred).
func ConfigFilePath() string {
	if fileOverride != "" {
		return fileOverride
	}
	return filepath.Join(readConfigDir(), "config.json")
}

// WriteConfigFilePath returns the path config would be written to under
// the current process's privilege level. Surfaced so `configure show` /
// install messages can name the exact file the next save will touch.
func WriteConfigFilePath() string {
	return filepath.Join(writeConfigDir(), "config.json")
}

// LegacyDirName is the basename of the per-user agent directory under
// $HOME. config.json always lives here so the agent can bootstrap;
// other files (logs, hook errors, the binary) may be relocated via the
// resolved install dir — see internal/paths.
const LegacyDirName = ".stepsecurity"

// LegacyDir returns the per-user agent directory (~/.stepsecurity), used
// as the reference point for the install-dir migration warning in main:
// if the operator has moved the install dir but this directory still
// holds diagnostic files, the agent surfaces a heads-up. Returns "" when
// $HOME can't be resolved.
//
// Distinct from ConfigFilePath / WriteConfigFilePath above: those follow
// the machine-vs-user resolution that lets MSI-deployed installs share
// config with a scheduled task running as a logged-in user. LegacyDir is
// scoped to the account running the agent.
func LegacyDir() string {
	return userConfigDir()
}

// ErrConfigInvalid marks a config.json that exists but can't be read or parsed.
var ErrConfigInvalid = errors.New("config file unreadable or corrupt")

var (
	loadErrMu sync.Mutex
	loadErr   error
)

// LoadError returns why the last Load ignored an existing config file, if it did.
// Load runs before the logger exists, so main reports it.
func LoadError() error {
	loadErrMu.Lock()
	defer loadErrMu.Unlock()
	return loadErr
}

// Load reads the config file and applies values to the package-level variables.
// Values already set (not placeholders) are not overridden — build-time values take precedence.
func Load() {
	cfgPtr, err := readExisting()
	loadErrMu.Lock()
	loadErr = err
	loadErrMu.Unlock()
	if err != nil {
		return
	}
	cfg := *cfgPtr
	if UserID == "" && cfg.UserID != "" {
		UserID = cfg.UserID
	}

	if id := strings.TrimSpace(cfg.DeviceID); id != "" && DeviceID == "" {
		DeviceID = id
	}
	// An invalid tag is ignored rather than fatal: a bad config value must
	// never stop a scan, and `configure` rejects it where it can be fixed.
	if tag := strings.TrimSpace(cfg.DeviceTag); tag != "" && DeviceTag == "" && ValidDeviceTag(tag) {
		DeviceTag = tag
	}
	// An invalid mode falls back to the default rather than stopping a scan.
	if mode := strings.TrimSpace(cfg.MultiUserDetection); mode != "" && MultiUserDetection == "" && ValidMultiUserDetection(mode) {
		MultiUserDetection = strings.ToLower(mode)
	}
	credentials := EffectiveCredentials(cfg)
	if cfg.CustomerID != "" && (CustomerID == "" || isPlaceholder(CustomerID)) {
		CustomerID = credentials.CustomerID
	}
	if cfg.APIEndpoint != "" && (APIEndpoint == "" || isPlaceholder(APIEndpoint)) {
		APIEndpoint = credentials.APIEndpoint
	}
	if cfg.APIKey != "" && (APIKey == "" || isPlaceholder(APIKey)) {
		APIKey = credentials.APIKey
	}
	if cfg.ScanFrequencyHours != "" && isPlaceholder(ScanFrequencyHours) {
		ScanFrequencyHours = cfg.ScanFrequencyHours
	}
	if len(cfg.SearchDirs) > 0 {
		SearchDirs = cfg.SearchDirs
	}
	if cfg.EnableNPMScan != nil && EnableNPMScan == nil {
		EnableNPMScan = cfg.EnableNPMScan
	}
	if cfg.EnableBrewScan != nil && EnableBrewScan == nil {
		EnableBrewScan = cfg.EnableBrewScan
	}
	if cfg.EnablePythonScan != nil && EnablePythonScan == nil {
		EnablePythonScan = cfg.EnablePythonScan
	}
	if cfg.EnableRuntimeScan != nil && EnableRuntimeScan == nil {
		EnableRuntimeScan = cfg.EnableRuntimeScan
	}
	if cfg.IncludeTCCProtected != nil && IncludeTCCProtected == nil {
		IncludeTCCProtected = cfg.IncludeTCCProtected
	}
	if cfg.IncludeNetworkVolumes != nil && IncludeNetworkVolumes == nil {
		IncludeNetworkVolumes = cfg.IncludeNetworkVolumes
	}
	if cfg.ColorMode != "" && ColorMode == "" {
		ColorMode = cfg.ColorMode
	}
	if cfg.OutputFormat != "" && OutputFormat == "" {
		OutputFormat = cfg.OutputFormat
	}
	if cfg.HTMLOutputFile != "" && HTMLOutputFile == "" {
		HTMLOutputFile = cfg.HTMLOutputFile
	}
	if cfg.LogLevel != "" && LogLevel == "" {
		LogLevel = cfg.LogLevel
	}
	if cfg.InstallDir != "" && InstallDir == "" {
		InstallDir = cfg.InstallDir
	}
	if cfg.MaxExecutionDuration != "" && MaxExecutionDuration == "" {
		MaxExecutionDuration = cfg.MaxExecutionDuration
	}

	if cfg.UseLegacyNodeScan != nil {
		UseLegacyNodeScan = *cfg.UseLegacyNodeScan
	}
	if cfg.UseLegacyPythonScan != nil {
		UseLegacyPythonScan = *cfg.UseLegacyPythonScan
	}
	if cfg.RetireOnUninstall != nil {
		RetireOnUninstall = *cfg.RetireOnUninstall
	}
	if cfg.AutoUpdate != nil && AutoUpdate == nil {
		AutoUpdate = cfg.AutoUpdate
	}
	if cfg.UpdateMirrorURL != "" && UpdateMirrorURL == "" {
		UpdateMirrorURL = cfg.UpdateMirrorURL
	}
	if cfg.UpdateLagBehind > 0 && UpdateLagBehind == 0 {
		UpdateLagBehind = cfg.UpdateLagBehind
	}
	if cfg.UpdateCooldownHours > 0 && UpdateCooldownHours == 0 {
		UpdateCooldownHours = cfg.UpdateCooldownHours
	}
	if cfg.InstallOnDeviceFirewall != nil && InstallOnDeviceFirewall == nil {
		InstallOnDeviceFirewall = cfg.InstallOnDeviceFirewall
	}
}

// IsEnterpriseMode returns true if valid enterprise credentials are configured.
func IsEnterpriseMode() bool {
	return APIKey != "" && !strings.Contains(APIKey, "{{")
}

// RunConfigure interactively prompts for config values and saves to the config file.
func RunConfigure() error {
	reader := bufio.NewReader(os.Stdin)

	// Load existing config to show current values
	release, err := lockConfig()
	if err != nil {
		return err
	}
	defer release()
	existing, err := readExistingStrict()
	if err != nil {
		return err
	}

	fmt.Println("StepSecurity Dev Machine Guard — Configuration")
	fmt.Println()
	fmt.Println("Enter new values or press Enter to keep the current value.")
	fmt.Println("To clear a value, enter a single dash (-).")
	fmt.Println()

	// A literal id, or a template over {serial} {hostname}: a pooled virtual
	// desktop fleet rebuilt under stable host names uses "{hostname}" so a
	// rebuilt host keeps its record. See docs/deploying-on-virtual-desktops.md.
	deviceID := promptValue(reader, "Device ID (optional; default = machine serial; tokens {serial} {hostname})", existing.DeviceID)
	if deviceID != existing.DeviceID {
		// A dash explicitly resets the optional override to machine identity.
		if deviceID != "" {
			deviceID, err = identity.NormalizeDevice(deviceID)
			if err != nil {
				return err
			}
		}
		existing.DeviceID = deviceID
	}
	// A dashboard label (host pool, team, lifecycle group); the dashboard's
	// retirement scope can select devices by it.
	existing.DeviceTag = strings.TrimSpace(promptValue(reader, "Device tag (optional; dashboard label, selectable by the retirement scope)", existing.DeviceTag))
	if existing.DeviceTag != "" && !ValidDeviceTag(existing.DeviceTag) {
		return deviceTagError(existing.DeviceTag)
	}
	existing.CustomerID = promptValue(reader, "Customer ID", existing.CustomerID)
	existing.APIEndpoint = promptValue(reader, "API Endpoint", existing.APIEndpoint)
	existing.APIKey = promptSecret(reader, "API Key", existing.APIKey)
	existing.ScanFrequencyHours = promptValue(reader, "Scan Frequency (hours)", existing.ScanFrequencyHours)
	// Whole-process execution watchdog. A Go duration string ("2h", "30m"),
	// "off"/"0" to disable, or blank for the built-in 4h default. See
	// telemetry.ExecutionDeadline.
	existing.MaxExecutionDuration = promptValue(reader, "Max Execution Duration (e.g. 2h, 30m; 'off' to disable; blank = default 4h)", existing.MaxExecutionDuration)

	// Search dirs
	currentDirs := ""
	if len(existing.SearchDirs) > 0 {
		currentDirs = strings.Join(existing.SearchDirs, ", ")
	}
	dirsInput := promptValue(reader, "Search Directories (comma-separated)", currentDirs)
	if dirsInput != "" {
		dirs := strings.Split(dirsInput, ",")
		existing.SearchDirs = nil
		for _, d := range dirs {
			d = strings.TrimSpace(d)
			if d != "" {
				existing.SearchDirs = append(existing.SearchDirs, d)
			}
		}
	} else {
		existing.SearchDirs = nil
	}

	// Enable npm scan
	currentNPM := "auto"
	if existing.EnableNPMScan != nil {
		if *existing.EnableNPMScan {
			currentNPM = "true"
		} else {
			currentNPM = "false"
		}
	}
	npmInput := promptValue(reader, "Enable NPM Scan (auto/true/false)", currentNPM)
	switch strings.ToLower(npmInput) {
	case "true":
		v := true
		existing.EnableNPMScan = &v
	case "false":
		v := false
		existing.EnableNPMScan = &v
	default:
		existing.EnableNPMScan = nil // auto
	}

	// Enable brew scan
	currentBrew := "auto"
	if existing.EnableBrewScan != nil {
		if *existing.EnableBrewScan {
			currentBrew = "true"
		} else {
			currentBrew = "false"
		}
	}
	brewInput := promptValue(reader, "Enable Homebrew Scan (auto/true/false)", currentBrew)
	switch strings.ToLower(brewInput) {
	case "true":
		v := true
		existing.EnableBrewScan = &v
	case "false":
		v := false
		existing.EnableBrewScan = &v
	default:
		existing.EnableBrewScan = nil
	}

	// Enable python scan
	currentPython := "auto"
	if existing.EnablePythonScan != nil {
		if *existing.EnablePythonScan {
			currentPython = "true"
		} else {
			currentPython = "false"
		}
	}
	pythonInput := promptValue(reader, "Enable Python Scan (auto/true/false)", currentPython)
	switch strings.ToLower(pythonInput) {
	case "true":
		v := true
		existing.EnablePythonScan = &v
	case "false":
		v := false
		existing.EnablePythonScan = &v
	default:
		existing.EnablePythonScan = nil
	}

	// Include macOS TCC-protected dirs (Documents, Downloads, ~/Library/Mail,
	// …). Default is to skip them so the agent never triggers permission
	// prompts; opt in only after granting Full Disk Access (PPPC profile or
	// System Settings). See docs/macos-tcc-permissions.md. Stored only when
	// enabled — anything but "true" clears it back to the default skip.
	currentTCC := "false"
	if existing.IncludeTCCProtected != nil && *existing.IncludeTCCProtected {
		currentTCC = "true"
	}
	tccInput := promptValue(reader, "Scan macOS TCC-protected dirs — Documents, Downloads, … (true/false)", currentTCC)
	if strings.EqualFold(strings.TrimSpace(tccInput), "true") {
		v := true
		existing.IncludeTCCProtected = &v
	} else {
		existing.IncludeTCCProtected = nil
	}

	// Walk macOS network volumes — container-runtime mounts (OrbStack,
	// Docker Desktop, Colima) among them. Default is to walk them, so this
	// one is stored only when DISABLED; anything but "false" clears it back
	// to the default. See docs/macos-tcc-permissions.md.
	currentVolumes := "true"
	if existing.IncludeNetworkVolumes != nil && !*existing.IncludeNetworkVolumes {
		currentVolumes = "false"
	}
	volumesInput := promptValue(reader, "Scan macOS network volumes — container mounts; false suppresses the TCC prompt (true/false)", currentVolumes)
	if strings.EqualFold(strings.TrimSpace(volumesInput), "false") {
		v := false
		existing.IncludeNetworkVolumes = &v
	} else {
		existing.IncludeNetworkVolumes = nil
	}

	// Color mode
	currentColor := existing.ColorMode
	if currentColor == "" {
		currentColor = "auto"
	}
	colorInput := promptValue(reader, "Color Mode (auto/always/never)", currentColor)
	switch strings.ToLower(colorInput) {
	case "always", "never":
		existing.ColorMode = strings.ToLower(colorInput)
	default:
		existing.ColorMode = "" // auto (omit from config)
	}

	// Output format
	currentFormat := existing.OutputFormat
	if currentFormat == "" {
		currentFormat = "pretty"
	}
	formatInput := promptValue(reader, "Output Format (pretty/json/html)", currentFormat)
	switch strings.ToLower(formatInput) {
	case "json", "html":
		existing.OutputFormat = strings.ToLower(formatInput)
	default:
		existing.OutputFormat = "" // pretty is the default (omit from config)
	}

	// HTML output file (only relevant when output_format is html)
	if existing.OutputFormat == "html" {
		existing.HTMLOutputFile = promptValue(reader, "HTML Output File", existing.HTMLOutputFile)
	}

	// Log level
	currentLevel := existing.LogLevel
	if currentLevel == "" {
		currentLevel = "info"
	}
	levelInput := promptValue(reader, "Log Level (error/warn/info/debug)", currentLevel)
	switch strings.ToLower(strings.TrimSpace(levelInput)) {
	case "error", "warn", "warning", "info", "debug":
		existing.LogLevel = strings.ToLower(strings.TrimSpace(levelInput))
		if existing.LogLevel == "warning" {
			existing.LogLevel = "warn"
		}
	default:
		existing.LogLevel = "info"
	}

	// Install directory override (empty = ~/.stepsecurity). All
	// non-bootstrap files live under this directory: agent.log,
	// agent.error.log (+ .prev rotation), ai-agent-hook-errors.jsonl,
	// and the binary itself when placed via the loader script.
	// Bootstrap config.json keeps living at the legacy ~/.stepsecurity
	// path so the agent can always find it. To temporarily override
	// for one run, pass --install-dir=PATH or set $STEPSECURITY_HOME.
	existing.InstallDir = promptValue(reader, "Install Directory (blank = default)", existing.InstallDir)

	// Retire on uninstall: `uninstall` tells the dashboard to retire this
	// device before removing the scheduler job. Stored only when enabled.
	currentRetire := "false"
	if existing.RetireOnUninstall != nil && *existing.RetireOnUninstall {
		currentRetire = "true"
	}
	retireInput := promptValue(reader, "Retire device on uninstall (true/false)", currentRetire)
	if strings.EqualFold(strings.TrimSpace(retireInput), "true") {
		v := true
		existing.RetireOnUninstall = &v
	} else {
		existing.RetireOnUninstall = nil
	}

	// Save
	if err := save(existing); err != nil {
		return fmt.Errorf("saving configuration: %w", err)
	}

	fmt.Println()
	fmt.Printf("Configuration saved to %s\n", ConfigFilePath())
	return nil
}

// promptSecret shows a masked current value but keeps the real value on Enter.
func promptSecret(reader *bufio.Reader, label, current string) string {
	masked := maskSecret(current)
	if masked != "(not set)" {
		fmt.Printf("  %s [%s]: ", label, masked)
	} else {
		fmt.Printf("  %s: ", label)
	}

	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(line)

	if line == "-" {
		return "" // clear value
	}
	if line == "" {
		return current // keep real value
	}
	return line
}

func promptValue(reader *bufio.Reader, label, current string) string {
	if current != "" {
		fmt.Printf("  %s [%s]: ", label, current)
	} else {
		fmt.Printf("  %s: ", label)
	}

	line, _ := reader.ReadString('\n')
	line = strings.TrimSpace(line)

	if line == "-" {
		return "" // clear value
	}
	if line == "" {
		return current // keep existing
	}
	return line
}

// stripUTF8BOM drops a leading UTF-8 byte-order mark from a config or
// bootstrap file. PowerShell 5.1's Set-Content and Out-File -Encoding UTF8
// write one, encoding/json rejects it, and a bootstrap.json an admin wrote
// that way failed the MSI install (error 1603) with the cause only in the
// installer log.
func stripUTF8BOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
}

// readExisting returns an empty config when the file is absent, and
// ErrConfigInvalid when it exists but can't be read or parsed.
func readExisting() (*ConfigFile, error) {
	path := ConfigFilePath()
	var data []byte
	if fromInstallTree(path) {
		// Read through the same validated, no-follow open as the lookup, so
		// the bytes loaded are bytes that passed the checks on their own
		// descriptor; a file swapped in since reads as absent.
		d, ok := isAgentConfigFile(path)
		if !ok {
			return &ConfigFile{}, nil
		}
		data = d
	} else if macRoot() {
		var err error
		data, err = readTrustedConfig(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && fileOverride == "" {
				return &ConfigFile{}, nil
			}
			return &ConfigFile{}, fmt.Errorf("%w: %s: %v", ErrConfigInvalid, path, err)
		}
	} else {
		var err error
		// #nosec G304 -- path is the agent's own config location, not user input.
		data, err = os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				return &ConfigFile{}, nil
			}
			return &ConfigFile{}, fmt.Errorf("%w: %s: %v", ErrConfigInvalid, path, err)
		}
	}
	data = stripUTF8BOM(data)
	var cfg ConfigFile
	if err := json.Unmarshal(data, &cfg); err != nil {
		return &ConfigFile{}, fmt.Errorf("%w: %s: %v", ErrConfigInvalid, path, err)
	}
	return &cfg, nil
}

func loadExisting() *ConfigFile {
	cfg, _ := readExisting()
	return cfg
}

// NormalizeAPIEndpoint strips trailing slashes and surrounding whitespace
// from an API endpoint URL. Every callsite in the agent composes URLs as
// fmt.Sprintf("%s/v1/...", APIEndpoint, ...) — a trailing slash on the
// configured value would compose to "//v1/..." and some gateways respond
// with 403/500 instead of normalizing. Normalising once at the config
// boundary keeps every consumer simple.
func NormalizeAPIEndpoint(s string) string {
	return strings.TrimRight(strings.TrimSpace(s), "/")
}

func save(cfg *ConfigFile) error {
	cfg.APIEndpoint = NormalizeAPIEndpoint(cfg.APIEndpoint)
	dir := writeConfigDir()

	// File-mode bits below ARE meaningful on POSIX (per-user community installs
	// on macOS/Linux); on Windows they're ignored by the OS — access is
	// controlled exclusively by ACLs. We set the mode for POSIX correctness
	// and harden Windows access separately via hardenMachineConfigACL below.
	dirMode := os.FileMode(0o700)
	fileMode := os.FileMode(0o600)
	machineWide := isElevated() && machineConfigDir() != "" && dir == machineConfigDir()
	if machineWide {
		// Machine-wide install: the scheduled task fires under a less-privileged
		// logged-in user account (see schtasks.go's /ru INTERACTIVE), so the
		// file must be READABLE by that user — but should not be writable by
		// non-admins. hardenMachineConfigACL handles the Windows-specific ACL.
		dirMode = 0o755
		fileMode = 0o644
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		return err
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}

	configPath := filepath.Join(dir, "config.json")
	return writeAtomic(configPath, data, atomicfile.PickMode(configPath, fileMode), machineWide)
}

// ShowConfigure prints the current configuration to stdout. resolvedIdentity,
// when non-empty, is printed under the Device ID line ("<id> (source:
// env|config|serial)"); main supplies it via device.ResolvedDeviceID because
// the device package depends on this one, not the other way round.
func ShowConfigure(resolvedIdentity, imageBuilder string) {
	cfg, err := readExisting()
	if err != nil {
		fmt.Printf("Warning: %v\n\n", err)
	}

	fmt.Printf("Configuration (%s):\n\n", ConfigFilePath())
	fmt.Printf("  %-24s %s\n", "User ID:", displayValue(cfg.UserID))
	fmt.Printf("  %-24s %s\n", "Device ID:", displayDeviceID(cfg.DeviceID))
	if resolvedIdentity != "" {
		fmt.Printf("  %-24s %s\n", "  resolves now to:", resolvedIdentity)
	}
	fmt.Printf("  %-24s %s\n", "Device Tag:", displayDeviceTag(cfg.DeviceTag))
	fmt.Printf("  %-24s %s\n", "Multi-User Detection:", displayMultiUserDetection(cfg.MultiUserDetection))
	fmt.Printf("  %-24s %s\n", "Customer ID:", displayValue(cfg.CustomerID))
	fmt.Printf("  %-24s %s\n", "API Endpoint:", displayValue(cfg.APIEndpoint))
	fmt.Printf("  %-24s %s\n", "API Key:", maskSecret(cfg.APIKey))
	fmt.Printf("  %-24s %s\n", "Scan Frequency:", displayFrequency(cfg.ScanFrequencyHours))
	fmt.Printf("  %-24s %s\n", "Max Execution Duration:", displayMaxExecution(cfg.MaxExecutionDuration))
	fmt.Printf("  %-24s %s\n", "Search Directories:", displayDirs(cfg.SearchDirs))
	fmt.Printf("  %-24s %s\n", "Enable NPM Scan:", displayBoolScan(cfg.EnableNPMScan))
	fmt.Printf("  %-24s %s\n", "Legacy Node Scan:", displayBoolScan(cfg.UseLegacyNodeScan))
	fmt.Printf("  %-24s %s\n", "Enable Brew Scan:", displayBoolScan(cfg.EnableBrewScan))
	fmt.Printf("  %-24s %s\n", "Enable Python Scan:", displayBoolScan(cfg.EnablePythonScan))
	fmt.Printf("  %-24s %s\n", "Enable Runtime Scan:", displayBoolScan(cfg.EnableRuntimeScan))
	fmt.Printf("  %-24s %s\n", "Legacy Python Scan:", displayBoolScan(cfg.UseLegacyPythonScan))
	fmt.Printf("  %-24s %s\n", "Scan TCC-Protected Dirs:", displayTCC(cfg.IncludeTCCProtected))
	fmt.Printf("  %-24s %s\n", "Scan Network Volumes:", displayNetworkVolumes(cfg.IncludeNetworkVolumes))
	fmt.Printf("  %-24s %s\n", "Color Mode:", displayColorMode(cfg.ColorMode))
	fmt.Printf("  %-24s %s\n", "Output Format:", displayOutputFormat(cfg.OutputFormat))
	if cfg.OutputFormat == "html" {
		fmt.Printf("  %-24s %s\n", "HTML Output File:", displayValue(cfg.HTMLOutputFile))
	}
	fmt.Printf("  %-24s %s\n", "Log Level:", displayLogLevel(cfg.LogLevel))
	fmt.Printf("  %-24s %s\n", "Install Directory:", displayInstallDir(cfg.InstallDir))
	fmt.Printf("  %-24s %s\n", "Retire On Uninstall:", displayRetireOnUninstall(cfg.RetireOnUninstall))
	fmt.Printf("  %-24s %s\n", "On-Device Firewall:", displayInstallOnDeviceFirewall(cfg.InstallOnDeviceFirewall))
	if imageBuilder != "" {
		fmt.Printf("  %-24s %s\n", "Image Builder:", imageBuilder)
	}
}

func displayInstallOnDeviceFirewall(v *bool) string {
	if v != nil && *v {
		return "install (Windows MSI installs install and upgrade it)"
	}
	return "not installed by this agent (default)"
}

func displayRetireOnUninstall(v *bool) string {
	if v != nil && *v {
		return "true (uninstall retires this device in the dashboard)"
	}
	return "false (default)"
}

func displayDeviceTag(v string) string {
	if v = strings.TrimSpace(v); v == "" {
		return "(not set)"
	}
	return v
}

func displayMultiUserDetection(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case MultiUserDetectionUsers:
		return "users (per-session scanning on multi-session editions, or once two developers were seen on two days each)"
	case MultiUserDetectionOff:
		return "off (one shared scan per tick, never per session)"
	}
	return "edition (default: per-session scanning on multi-session editions and the RD Session Host role)"
}

func displayDeviceID(v string) string {
	if v = strings.TrimSpace(v); v == "" {
		return "hardware serial (default)"
	}
	return v
}

func displayValue(v string) string {
	if v == "" {
		return "(not set)"
	}
	return v
}

func maskSecret(v string) string {
	if v == "" {
		return "(not set)"
	}
	if len(v) <= 6 {
		return "***"
	}
	return "***" + v[len(v)-4:]
}

func displayFrequency(v string) string {
	if v == "" {
		return "(not set)"
	}
	if v == "1" {
		return v + " hour"
	}
	return v + " hours"
}

func displayDirs(dirs []string) string {
	if len(dirs) == 0 {
		return "(not set — defaults to $HOME)"
	}
	return strings.Join(dirs, ", ")
}

func displayBoolScan(v *bool) string {
	if v == nil {
		return "auto"
	}
	if *v {
		return "true"
	}
	return "false"
}

func displayColorMode(v string) string {
	if v == "" {
		return "auto"
	}
	return v
}

func displayOutputFormat(v string) string {
	if v == "" {
		return "pretty"
	}
	return v
}

func displayLogLevel(level string) string {
	if level == "" {
		return "info (default)"
	}
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "error", "warn", "warning", "info", "debug":
		return level
	default:
		return fmt.Sprintf("%s (invalid — using info)", level)
	}
}

func displayInstallDir(v string) string {
	if v == "" {
		return "~/.stepsecurity (default)"
	}
	return v
}

// displayMaxExecution renders the execution-watchdog setting. Empty falls back
// to the built-in 4h default; "0"/"off" disables the watchdog; any other value
// is a Go duration string echoed as-is (validated at run time by
// telemetry.ExecutionDeadline).
func displayMaxExecution(v string) string {
	switch v {
	case "":
		return "4h (default)"
	case "0", "off":
		return "off (watchdog disabled)"
	default:
		return v
	}
}

// displayTCC renders the macOS TCC opt-in. nil/false both mean the default
// (skip TCC-protected dirs to avoid permission prompts); true means scan them.
func displayTCC(v *bool) string {
	if v != nil && *v {
		return "true (scanning TCC-protected dirs)"
	}
	return "false (default — TCC-protected dirs skipped)"
}

// displayNetworkVolumes renders the macOS network-volume toggle. nil/true
// both mean the default (walk them — container mounts stay in the
// inventory); false means skip them to suppress the TCC prompt.
func displayNetworkVolumes(v *bool) string {
	if v != nil && !*v {
		return "false (network volumes skipped — no TCC prompt, no container inventory)"
	}
	return "true (default — network volumes scanned)"
}

func isPlaceholder(v string) bool {
	return strings.Contains(v, "{{")
}

// NonInteractiveOptions captures every input the non-interactive configure
// path accepts. Populated by main.go from cli.Config plus the DMG_API_KEY
// env var fallback. Keys absent from Values preserve the existing on-disk
// value (merge semantics — same as the interactive prompt's "press Enter
// to keep").
type NonInteractiveOptions struct {
	FromFile string         // path to a ConfigFile JSON; Values override it
	Values   map[string]any // config.json key -> value, from the CLI flags
}

// HasAny reports whether the caller supplied any inline value. Used by
// main.go to decide whether `configure` was invoked non-interactively
// even without the explicit --non-interactive flag (e.g. an MSI that only
// passes --from-file).
func (o NonInteractiveOptions) HasAny() bool {
	return o.FromFile != "" || len(o.Values) > 0
}

// preferencesOnly reports whether o only changes settings other than the
// enterprise credentials. A bare --non-interactive (e.g. an MSI whose
// credential properties were empty) and --from-file are bootstraps.
func (o NonInteractiveOptions) preferencesOnly() bool {
	if o.FromFile != "" || len(o.Values) == 0 {
		return false
	}
	for _, k := range []string{"customer_id", "api_endpoint", "api_key"} {
		if _, ok := o.Values[k]; ok {
			return false
		}
	}
	return true
}

// RunConfigureNonInteractive applies the supplied options to the existing
// on-disk config and saves. Designed for MSI custom actions, CI, and any
// orchestrator that can't drive stdin prompts. Always writes to
// writeConfigDir() — so an MSI running as SYSTEM lands config under
// C:\ProgramData\StepSecurity where the scheduled task (running as the
// logged-in user) can read it.
func RunConfigureNonInteractive(opts NonInteractiveOptions) error {
	return runConfigureNonInteractive(opts, executor.NewReal())
}
func runConfigureNonInteractive(opts NonInteractiveOptions, exec executor.Executor) error {
	release, err := lockConfig()
	if err != nil {
		return err
	}
	defer release()
	existing, err := readExistingStrict()
	if err != nil {
		return err
	}
	storedID := existing.UserID
	var valuesData []byte
	var requestedID string
	var explicitID bool
	identityOnlyImport := false
	var inlineIDs map[string]string
	if len(opts.Values) > 0 {
		valuesData, err = json.Marshal(opts.Values)
		if err != nil {
			return fmt.Errorf("encoding configure flags: %w", err)
		}
		inlineIDs, err = explicitIdentities(valuesData, true, false)
		if err != nil {
			return fmt.Errorf("applying configure flags: %w", err)
		}
		requestedID, explicitID = inlineIDs["user"]
	}

	// --from-file merges: keys the file carries override the existing
	// config (credential rotation), keys it omits are kept (an AUTOUPDATE=0
	// opt-out, unknown keys). Inline flags still override individual keys
	// below, so customers can ship a base config via the file and inject
	// the per-tenant API key via an env var on the command line.
	if opts.FromFile != "" {
		data, err := os.ReadFile(opts.FromFile)
		if err != nil {
			return fmt.Errorf("reading --from-file %q: %w", opts.FromFile, err)
		}
		data = stripUTF8BOM(data)
		var fromFile ConfigFile
		if err := json.Unmarshal(data, &fromFile); err != nil {
			return fmt.Errorf("parsing --from-file %q: %w", opts.FromFile, err)
		}
		ids, err := explicitIdentities(data, true, true)
		if err != nil {
			return fmt.Errorf("parsing --from-file %q: %w", opts.FromFile, err)
		}
		if id, present := ids["user"]; present {
			if explicitID && requestedID != id {
				return fmt.Errorf("conflicting user IDs in --user-id and --from-file")
			}
			requestedID, explicitID = id, true
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
		identityOnlyImport = explicitID && len(fields) == 1 && fromFile.UserID != ""
		if err := json.Unmarshal(data, existing); err != nil {
			return fmt.Errorf("parsing --from-file %q: %w", opts.FromFile, err)
		}
		// Restore the trusted original until the immutable-ID transition is checked.
		existing.UserID = storedID
		if id, present := ids["device"]; present {
			existing.DeviceID = id
		}
	}

	// Validate identities before merging flags, then check the immutable transition.
	if len(valuesData) > 0 {
		if err := json.Unmarshal(valuesData, existing); err != nil {
			return fmt.Errorf("applying configure flags: %w", err)
		}
		existing.UserID = storedID
		if id, present := inlineIDs["device"]; present {
			existing.DeviceID = id
		}
	}

	if explicitID {
		if storedID != "" {
			if requestedID != storedID {
				return fmt.Errorf("User ID is already set and cannot be changed. Existing configuration was preserved.") //nolint:staticcheck // ST1005: preserve the approved CLI diagnostic.
			}
		} else if !identity.MissingUser(identity.DetectUser(exec)) {
			return fmt.Errorf("A user identity was already detected; --user-id can only be used when no user identity is available.") //nolint:staticcheck // ST1005: preserve the approved CLI diagnostic.
		}
		existing.UserID = requestedID
	}
	onlyUserFlags := len(opts.Values) == 0 || (len(opts.Values) == 1 && inlineIDs["user"] != "")
	idOnly := explicitID && (opts.FromFile == "" || identityOnlyImport) && onlyUserFlags
	if idOnly && storedID == requestedID {
		fmt.Println("User ID is already configured with this value; no changes made.")
		return nil
	}

	// Settings with a shape the JSON merge cannot check. The identity
	// template is trimmed, the tag must satisfy ValidDeviceTag (the agent
	// ignores an invalid one at load time, so reject it where it can be
	// fixed), and a false retire_on_uninstall is the default, so the key is
	// dropped to keep the file minimal.
	existing.DeviceID = strings.TrimSpace(existing.DeviceID)
	if existing.DeviceTag = strings.TrimSpace(existing.DeviceTag); existing.DeviceTag != "" && !ValidDeviceTag(existing.DeviceTag) {
		return deviceTagError(existing.DeviceTag)
	}
	if existing.RetireOnUninstall != nil && !*existing.RetireOnUninstall {
		existing.RetireOnUninstall = nil
	}

	// Validation: an MSI deploy with no creds is almost certainly a bug.
	// Fail loud so the MSI transaction rolls back instead of silently
	// installing a half-configured agent. A preference-only update
	// (`configure --color=never`) needs no credentials, so a community
	// install can use it.
	if !idOnly && !opts.preferencesOnly() {
		if existing.APIKey == "" {
			return fmt.Errorf("api_key is required (pass --api-key, --from-file, or DMG_API_KEY env var)")
		}
		if existing.CustomerID == "" {
			return fmt.Errorf("customer_id is required (pass --customer-id or --from-file)")
		}
		if existing.APIEndpoint == "" {
			return fmt.Errorf("api_endpoint is required (pass --api-endpoint or --from-file)")
		}
	}

	if err := save(existing); err != nil {
		return fmt.Errorf("saving configuration: %w", err)
	}

	fmt.Printf("Configuration saved to %s\n", WriteConfigFilePath())
	return nil
}

// PersistMaxExecutionDuration records the STEPSEC_MAX_EXECUTION_DURATION value
// the loader exported into config.json at install time. Scheduler-fired runs
// (launchd/systemd/schtasks) invoke the binary directly and never inherit the
// loader's exported env var, so without this they fall back to the built-in 4h
// default regardless of the loader's MAX_EXECUTION_DURATION_HOURS. Persisting
// it lets telemetry.ExecutionDeadline pick it up on every scheduled run.
// Read-modify-write so the loader-written customer_id/api_key/etc. survive.
// No-op when value is empty (a direct binary install with no loader-configured
// value keeps the built-in default). Refuses (ErrConfigInvalid) rather than
// overwrite a config file it can't parse.
func PersistMaxExecutionDuration(value string) error {
	if value == "" {
		return nil
	}
	release, err := lockConfig()
	if err != nil {
		return err
	}
	defer release()
	existing, err := readExistingStrict()
	if err != nil {
		return err
	}
	if existing.MaxExecutionDuration == value {
		return nil
	}
	existing.MaxExecutionDuration = value
	return save(existing)
}
