package scan

import (
	"context"
	"os"
	"time"

	"github.com/step-security/dev-machine-guard/internal/buildinfo"
	"github.com/step-security/dev-machine-guard/internal/cli"
	"github.com/step-security/dev-machine-guard/internal/config"
	"github.com/step-security/dev-machine-guard/internal/detector"
	"github.com/step-security/dev-machine-guard/internal/detector/browserext"
	"github.com/step-security/dev-machine-guard/internal/detector/configaudit"
	"github.com/step-security/dev-machine-guard/internal/detector/credentials"
	"github.com/step-security/dev-machine-guard/internal/detector/runtimeinv"
	"github.com/step-security/dev-machine-guard/internal/device"
	"github.com/step-security/dev-machine-guard/internal/executor"
	"github.com/step-security/dev-machine-guard/internal/featuregate"
	"github.com/step-security/dev-machine-guard/internal/identity"
	"github.com/step-security/dev-machine-guard/internal/model"
	"github.com/step-security/dev-machine-guard/internal/output"
	"github.com/step-security/dev-machine-guard/internal/procusage"
	"github.com/step-security/dev-machine-guard/internal/progress"
	"github.com/step-security/dev-machine-guard/internal/tcc"
)

// Run executes a community-mode scan and outputs results.
func Run(exec executor.Executor, log *progress.Logger, cfg *cli.Config) error {
	result, err := Collect(exec, log, cfg)
	if err != nil {
		return err
	}
	switch cfg.OutputFormat {
	case "json":
		return output.JSON(os.Stdout, result)
	case "html":
		return output.HTML(cfg.HTMLOutputFile, result)
	default:
		return output.Pretty(os.Stdout, result, cfg.ColorMode)
	}
}

// Collect executes a community-mode scan and returns the result without
// writing it anywhere.
func Collect(exec executor.Executor, log *progress.Logger, cfg *cli.Config) (*model.ScanResult, error) {
	return CollectInStages(exec, log, cfg, Stages{})
}

// CollectInStages is Collect with a first look. With Stages.Early set, it gets
// everything but the package manager config audits, which take most of the time,
// and the package and file checks that Collect leaves out by default.
func CollectInStages(exec executor.Executor, log *progress.Logger, cfg *cli.Config, st Stages) (*model.ScanResult, error) {
	ctx := context.Background()

	// Resource accounting for the run, on every exit path including the
	// output-write errors below. No phase list here: phase tracking is
	// enterprise-only (telemetry.PhaseTracker).
	runStart := time.Now()
	defer func() {
		procusage.Report(log, time.Since(runStart), procusage.Meta{Command: cfg.Command}, nil)
	}()

	// Resolve search directories
	searchDirs := resolveSearchDirs(exec, cfg.SearchDirs)
	log.Debug("search directories resolved: %v", searchDirs)

	// Build the TCC skipper so directory walks avoid macOS-protected dirs
	// (Documents, Downloads, ~/Library/Mail, ...) and don't trigger system
	// permission prompts. Nil when --include-tcc-protected is set and
	// network volumes are walked (the default); every Skipper method is
	// nil-safe so downstream callers don't branch.
	tccSkipper := tcc.ForRun(executor.ResolveHome(exec), cfg.IncludeTCCProtected, cfg.IncludeNetworkVolumes, searchDirs...)
	for _, d := range searchDirs {
		if tccSkipper.SkipCloudPath(d) {
			continue
		}
		if info, err := os.Stat(d); err != nil {
			log.Warn("search directory %q is not accessible: %v — it will be skipped", d, err)
		} else if !info.IsDir() {
			log.Warn("search directory %q is not a directory — it will be skipped", d)
		}
	}
	if cands := tccSkipper.Candidates(); len(cands) > 0 {
		log.Warn("macOS TCC: skipping %d protected dirs (Documents, Downloads, ~/Library/Mail, ...) to avoid permission prompts. Pass --include-tcc-protected to scan them.", len(cands))
		log.Debug("tcc skip list: %v", cands)
	}
	if vols := tccSkipper.NetworkVolumes(); len(vols) > 0 {
		log.Warn("macOS TCC: skipping %d network volume(s) — packages inside container mounts will not be inventoried. Pass --include-network-volumes to scan them: %v", len(vols), vols)
	}

	// Gather device info
	log.StepStart("Gathering device information")
	start := time.Now()
	dev := device.Gather(ctx, exec)
	dev.Virtualization = device.DetectVirtualization(ctx, exec)
	if identity.MissingUser(dev.UserIdentity) {
		log.Warn(identity.MissingUserWarning)
	}
	log.StepDone(time.Since(start))

	// WSL detection — host-side "is WSL present and actively used" on Windows.
	// Feature-gated until the backend consumes device.wsl; GatherWSL is a no-op
	// (nil) off Windows. Populates dev.WSL in place so it flows through Device.
	if featuregate.IsEnabled(featuregate.FeatureWSLDetection) {
		log.StepStart("Detecting WSL")
		start = time.Now()
		dev.WSL = device.GatherWSL(ctx, exec)
		log.StepDone(time.Since(start))
	}

	// Detect IDE installations
	log.StepStart("Detecting IDE installations")
	start = time.Now()
	ideDetector := detector.NewIDEDetector(exec).WithSkipper(tccSkipper).WithLogger(log)
	ides := ideDetector.Detect(ctx)
	log.Found("ides", len(ides), false)
	log.StepDone(time.Since(start))

	// Detect AI agents and tools
	log.StepStart("Detecting AI agents and tools")
	start = time.Now()
	cliDetector := detector.NewAICLIDetector(exec).WithLogger(log).WithSkipper(tccSkipper)
	cliTools := cliDetector.Detect(ctx)
	agentDetector := detector.NewAgentDetector(exec).WithLogger(log)
	agents := agentDetector.Detect(ctx, searchDirs)
	fwDetector := detector.NewFrameworkDetector(exec).WithLogger(log)
	frameworks := fwDetector.Detect(ctx)
	aiTools := mergeAITools(cliTools, agents, frameworks)
	log.Found("ai_tools", len(aiTools), false)
	log.StepDone(time.Since(start))

	// Collect MCP configurations
	log.StepStart("Collecting MCP configurations")
	start = time.Now()
	mcpDetector := detector.NewMCPDetector(exec).WithSkipper(tccSkipper)
	mcpConfigs := mcpDetector.Detect(ctx, dev.UserIdentity, searchDirs, false)
	log.Found("mcp_configs", len(mcpConfigs), false)
	log.StepDone(time.Since(start))

	// Collect IDE extensions
	log.StepStart("Collecting IDE extensions")
	start = time.Now()
	extDetector := detector.NewExtensionDetector(exec)
	extensions := extDetector.Detect(ctx, searchDirs, ides)

	// Collect JetBrains plugins
	jbDetector := detector.NewJetBrainsPluginDetector(exec)
	jbPlugins := jbDetector.Detect(ctx, ides)
	extensions = append(extensions, jbPlugins...)

	// On Windows, filter out bundled/platform plugins (e.g., Eclipse's 500+ OSGi
	// bundles) unless explicitly requested. macOS detection doesn't produce bundled
	// plugins in significant volume, so this filter is Windows-only.
	if exec.GOOS() == model.PlatformWindows && !cfg.IncludeBundledPlugins {
		before := len(extensions)
		extensions = model.FilterUserInstalledExtensions(extensions)
		log.Debug("windows bundled-plugin filter: %d → %d extensions", before, len(extensions))
	}
	log.Found("ide_extensions", len(extensions), false)
	log.StepDone(time.Since(start))

	// Node.js scanning (community mode defaults to off, explicit flag overrides)
	npmEnabled := false
	npmSource := "default (off)"
	if cfg.EnableNPMScan != nil {
		npmEnabled = *cfg.EnableNPMScan
		npmSource = "cli/config"
	}
	log.Debug("npm scan: enabled=%v source=%s", npmEnabled, npmSource)
	// auto: disabled in community mode

	var pkgManagers []model.PkgManager
	var nodeProjects []model.ProjectInfo

	if npmEnabled {
		log.StepStart("Detecting package managers")
		start = time.Now()
		npmDetector := detector.NewNodePMDetector(exec).WithLogger(log)
		pkgManagers = npmDetector.DetectManagers(ctx)
		log.StepDone(time.Since(start))

		log.StepStart("Scanning Node.js projects")
		start = time.Now()
		projectDetector := detector.NewNodeProjectDetector(exec).WithSkipper(tccSkipper)
		if !config.UseLegacyNodeScan {
			projectDetector = projectDetector.WithDiskScan(
				detector.NewNodeDistDetector(exec).WithSkipper(tccSkipper).WithLogger(log))
		}
		nodeProjects = projectDetector.ListProjects(searchDirs)
		log.StepDone(time.Since(start))
	} else {
		log.StepStart("Node.js package scanning")
		log.StepSkip("disabled (use --enable-npm-scan to enable)")
	}

	// Homebrew scanning (community mode defaults to off, explicit flag overrides)
	brewEnabled := false
	brewSource := "default (off)"
	if cfg.EnableBrewScan != nil {
		brewEnabled = *cfg.EnableBrewScan
		brewSource = "cli/config"
	}
	log.Debug("brew scan: enabled=%v source=%s", brewEnabled, brewSource)

	var brewPkgManager *model.PkgManager
	var brewFormulae []model.BrewPackage
	var brewCasks []model.BrewPackage

	if brewEnabled {
		log.StepStart("Detecting Homebrew packages")
		start = time.Now()
		brewDetector := detector.NewBrewDetector(exec)
		brewPkgManager = brewDetector.DetectBrew(ctx)
		if brewPkgManager != nil {
			brewFormulae, _ = brewDetector.ListFormulaeRich(ctx)
			brewCasks, _ = brewDetector.ListCasksRich(ctx)
		}
		log.StepDone(time.Since(start))
	} else {
		log.StepStart("Homebrew package scanning")
		log.StepSkip("disabled (use --enable-brew-scan to enable)")
	}

	// System package managers: Linux (rpm/dpkg/pacman/apk + snap + flatpak)
	// and Windows (ARP registry, choco, scoop, winget portable).
	var systemPkgManager *model.PkgManager
	var systemPackages []model.SystemPackage
	var snapPkgManager, flatpakPkgManager *model.PkgManager
	var snapPackages, flatpakPackages []model.SystemPackage

	if exec.GOOS() == model.PlatformLinux {
		log.StepStart("Detecting system packages")
		start = time.Now()
		sysPkgDetector := detector.NewSystemPkgDetector(exec)
		systemPkgManager, systemPackages = sysPkgDetector.Detect(ctx)

		// Snap and flatpak coexist with the system PM
		for _, mgr := range sysPkgDetector.DetectAdditionalManagers(ctx) {
			mgr := mgr
			switch mgr.Name {
			case "snap":
				snapPkgManager = &mgr
				snapPackages = sysPkgDetector.ListSnapPackages(ctx)
			case "flatpak":
				flatpakPkgManager = &mgr
				flatpakPackages = sysPkgDetector.ListFlatpakPackages(ctx)
			}
		}
		log.StepDone(time.Since(start))
	}
	var windowsPackageScans []model.SystemPackageScanResult
	windowsPackagesCount := 0
	if exec.GOOS() == model.PlatformWindows {
		log.StepStart("Detecting system packages")
		start = time.Now()
		windowsPackageScans = detector.NewWindowsPkgDetector(exec).Scan(ctx)
		for _, s := range windowsPackageScans {
			windowsPackagesCount += s.PackagesCount
		}
		log.StepDone(time.Since(start))
	}

	// Language runtime inventory (on unless disabled)
	var runtimeScan *model.RuntimeScanResult
	if cfg.EnableRuntimeScan == nil || *cfg.EnableRuntimeScan {
		log.StepStart("Inventorying language runtimes")
		start = time.Now()
		runtimeScan = runtimeinv.ScanResult(ctx, exec, tccSkipper)
		log.StepDone(time.Since(start))
	} else {
		log.StepStart("Language runtime inventory")
		log.StepSkip("disabled (use --enable-runtime-scan to enable)")
	}
	runtimesCount := 0
	if runtimeScan != nil {
		runtimesCount = runtimeScan.RuntimesCount
		log.Found("runtimes", runtimesCount, false)
	}

	// Python scanning (community mode defaults to off, explicit flag overrides)
	pythonEnabled := false
	pythonSource := "default (off)"
	if cfg.EnablePythonScan != nil {
		pythonEnabled = *cfg.EnablePythonScan
		pythonSource = "cli/config"
	}
	log.Debug("python scan: enabled=%v source=%s", pythonEnabled, pythonSource)

	var pythonPkgManagers []model.PkgManager
	var pythonPackages []model.PythonPackage
	var pythonProjects []model.ProjectInfo

	if pythonEnabled {
		log.StepStart("Detecting Python package managers")
		start = time.Now()
		pyDetector := detector.NewPythonPMDetector(exec).WithLogger(log)
		pythonPkgManagers = pyDetector.DetectManagers(ctx)
		log.StepDone(time.Since(start))

		log.StepStart("Listing Python packages")
		start = time.Now()
		legacyPython := config.UseLegacyPythonScan && !detector.ElevatedInventory(exec)
		if legacyPython {
			pythonPackages = pyDetector.ListPackages(ctx)
		} else {
			pythonPackages = detector.NewPythonDistDetector(exec).WithSkipper(tccSkipper).WithLogger(log).ScanGlobalPackages(ctx)
		}
		log.StepDone(time.Since(start))

		log.StepStart("Scanning Python projects")
		start = time.Now()
		pyProjectDetector := detector.NewPythonProjectDetector(exec).WithSkipper(tccSkipper).WithLogger(log)
		if !legacyPython {
			pyProjectDetector = pyProjectDetector.WithDiskScan(
				detector.NewPythonDistDetector(exec).WithSkipper(tccSkipper).WithLogger(log))
		}
		pythonProjects, _ = pyProjectDetector.ListProjects(ctx, searchDirs, nil)
		log.StepDone(time.Since(start))
	} else {
		log.StepStart("Python package scanning")
		log.StepSkip("disabled (use --enable-python-scan to enable)")
	}

	// Collect skill and command metadata, hashes and recorded usage without
	// including definition contents in the output.
	log.StepStart("Collecting AI agent skills")
	start = time.Now()
	skillsDetector := detector.NewSkillsDetector(exec).WithSkipper(tccSkipper).WithAgentVersions(detector.AgentVersions(cliTools)).
		WithConfigAgents(detector.ConfigAgents(cliTools, ides))
	skillsResult := skillsDetector.DetectSkills(ctx, detector.CollectProjectRoots(nodeProjects, pythonProjects), searchDirs)
	agentSkills, agentSkillScan := skillsResult.Skills, skillsResult.Info
	log.Found("agent_skills", len(agentSkills), agentSkillScan != nil && agentSkillScan.Truncated)
	log.StepDone(time.Since(start))

	log.StepStart("Collecting AI agent configuration")
	start = time.Now()
	skillsDetector.DetectAgentConfig(ctx, &skillsResult)
	log.StepDone(time.Since(start))

	log.StepStart("Collecting agent plugins")
	start = time.Now()
	if err := skillsDetector.DetectPlugins(ctx, &skillsResult); err != nil {
		log.Warn("agent plugins scan failed: %v", err)
	}
	mcpConfigs = skillsResult.ReconcilePluginMCPCommunity(mcpConfigs)
	detector.StripNestedMCPContent(skillsResult.Plugins)
	log.Found("agent_plugins", skillsResult.Plugins.PluginCount(), false)
	log.Found("mcp_configs", len(mcpConfigs), false) // plugins can bring their own
	log.StepDone(time.Since(start))

	// Credential-location inventory — where this machine's developer tools keep
	// credentials, and how well guarded each location is. Exact paths and bounded
	// one-level listings only; project files come from the skills walk's own
	// listings, never a walk of its own; every read byte-capped; nothing about the
	// credential itself leaves the detector. A nil result means the phase did not
	// run, which is the only signal a reader has for that, so the pointer is
	// passed through untouched.
	log.StepStart("Inventorying credential locations")
	start = time.Now()
	// Its own deadline: a slow database or network home stops this phase, not
	// the scan.
	credentialCtx, cancelCredentials := context.WithTimeout(ctx, time.Minute)
	credentialScan := credentials.New(exec).WithSkipper(tccSkipper).
		WithProjects(skillsResult.CredentialCandidates).Detect(credentialCtx)
	cancelCredentials()
	if credentialScan != nil {
		log.Found("credentials", len(credentialScan.Findings), !credentialScan.ScanComplete)
	}
	log.StepDone(time.Since(start))

	// Browser extension inventory — which extensions the machine's browsers hold,
	// whether they are enabled and why not, where they came from, and what they
	// can touch. The browsers' own state files only: nothing is executed and the
	// browsers' databases are never opened. A nil result means the phase declined,
	// which is what a service context or a root caller produces, so the pointer is
	// passed through untouched.
	log.StepStart("Inventorying browser extensions")
	start = time.Now()
	browserTarget, _ := exec.LoggedInUser()
	browserExtensionScan := browserext.New(exec).WithOSVersion(dev.OSVersion).WithSkipper(tccSkipper).Detect(ctx, browserTarget)
	log.StepDone(time.Since(start))

	// Ensure no nil slices (JSON must emit [] not null)
	if aiTools == nil {
		aiTools = []model.AITool{}
	}
	if ides == nil {
		ides = []model.IDE{}
	}
	if extensions == nil {
		extensions = []model.Extension{}
	}
	if pkgManagers == nil {
		pkgManagers = []model.PkgManager{}
	}
	if nodeProjects == nil {
		nodeProjects = []model.ProjectInfo{}
	}
	if pythonPkgManagers == nil {
		pythonPkgManagers = []model.PkgManager{}
	}
	if pythonProjects == nil {
		pythonProjects = []model.ProjectInfo{}
	}
	if brewFormulae == nil {
		brewFormulae = []model.BrewPackage{}
	}
	if brewCasks == nil {
		brewCasks = []model.BrewPackage{}
	}
	if pythonPackages == nil {
		pythonPackages = []model.PythonPackage{}
	}
	if systemPackages == nil {
		systemPackages = []model.SystemPackage{}
	}
	if snapPackages == nil {
		snapPackages = []model.SystemPackage{}
	}
	if flatpakPackages == nil {
		flatpakPackages = []model.SystemPackage{}
	}

	// Build result
	now := time.Now()
	result := &model.ScanResult{
		AgentVersion:      buildinfo.Version,
		AgentURL:          buildinfo.AgentURL,
		ScanTimestamp:     now.Unix(),
		ScanTimestampISO:  now.UTC().Format(time.RFC3339),
		Device:            dev,
		AIAgentsAndTools:  aiTools,
		IDEInstallations:  ides,
		IDEExtensions:     extensions,
		MCPConfigs:        mcpConfigsToCommunity(mcpConfigs),
		NodePkgManagers:   pkgManagers,
		NodePackages:      []any{},
		NodeProjects:      nodeProjects,
		BrewPkgManager:    brewPkgManager,
		BrewFormulae:      brewFormulae,
		BrewCasks:         brewCasks,
		PythonPkgManagers: pythonPkgManagers,
		PythonPackages:    pythonPackages,
		PythonProjects:    pythonProjects,
		SystemPkgManager:  systemPkgManager,
		SystemPackages:    systemPackages,
		SnapPkgManager:    snapPkgManager,
		SnapPackages:      snapPackages,
		FlatpakPkgManager: flatpakPkgManager,
		FlatpakPackages:   flatpakPackages,
		AgentSkills:       agentSkills,
		AgentSkillScan:    agentSkillScan,
		AgentPlugins:      skillsResult.Plugins,
		AgentConfig:       skillsResult.AgentConfig,
		CredentialScan:    credentialScan,

		WindowsPackageScans: windowsPackageScans,
		RuntimeScan:         runtimeScan,

		BrowserExtensionScan: browserExtensionScan,
		Summary: model.Summary{
			AIAgentsAndToolsCount: len(aiTools),
			IDEInstallationsCount: len(ides),
			IDEExtensionsCount:    len(extensions),
			MCPConfigsCount:       len(mcpConfigs),
			NodeProjectsCount:     len(nodeProjects),
			BrewFormulaeCount:     len(brewFormulae),
			BrewCasksCount:        len(brewCasks),
			PythonProjectsCount:   len(pythonProjects),
			SystemPackagesCount:   len(systemPackages) + windowsPackagesCount,
			SnapPackagesCount:     len(snapPackages),
			FlatpakPackagesCount:  len(flatpakPackages),
			RuntimesCount:         runtimesCount,
			AgentSkillsCount:      len(agentSkills),
			AgentPluginsCount:     skillsResult.Plugins.PluginCount(),
		},
	}

	finishDeepChecks := func() {}
	if st.Early != nil {
		view := *result // a copy: the checks below still write to result
		if !st.Early(&view) {
			return result, nil
		}
		finishDeepChecks = startDeepChecks(ctx, exec, cfg, searchDirs, tccSkipper, st.FileRules, result)
	}

	// npm config audit — surface-only inventory of every .npmrc on the host
	// plus the merged effective view npm itself would resolve. The audit is
	// cheap (a few stat calls and at most two npm invocations) but stays
	// inert until the feature ships; zero-value structs flow through to the
	// output so JSON/HTML keep emitting the audit shape.
	loggedInUser, _ := exec.LoggedInUser()
	var npmrcAudit model.NPMRCAudit
	if featuregate.IsEnabled(featuregate.FeatureNPMRCAudit) {
		log.StepStart("Auditing npm configuration")
		start = time.Now()
		npmrcAudit = configaudit.NewNPMRCDetector(exec).WithSkipper(tccSkipper).Detect(ctx, searchDirs, loggedInUser)
		log.StepDone(time.Since(start))
	}

	// pip config audit — same shape: every pip.conf / pip.ini discovered,
	// merged effective view, env-var snapshot, and a fixed finding catalog.
	var pipAudit model.PipAudit
	if featuregate.IsEnabled(featuregate.FeaturePipConfigAudit) {
		log.StepStart("Auditing pip configuration")
		start = time.Now()
		pipAudit = configaudit.NewPipConfigDetector(exec).Detect(ctx, loggedInUser)
		log.StepDone(time.Since(start))
	}

	// pnpm/bun/yarn config audits — pointers stay nil unless the
	// corresponding feature gate ran the detector, so JSON `omitempty`
	// drops the field entirely instead of emitting a zero-valued struct.
	var pnpmAudit *model.PnpmAudit
	if featuregate.IsEnabled(featuregate.FeaturePnpmConfigAudit) {
		log.StepStart("Auditing pnpm configuration")
		start = time.Now()
		a := configaudit.NewPnpmDetector(exec).WithSkipper(tccSkipper).Detect(ctx, searchDirs, loggedInUser)
		pnpmAudit = &a
		log.StepDone(time.Since(start))
	}

	var bunAudit *model.BunAudit
	if featuregate.IsEnabled(featuregate.FeatureBunConfigAudit) {
		log.StepStart("Auditing bun configuration")
		start = time.Now()
		a := configaudit.NewBunDetector(exec).WithSkipper(tccSkipper).WithLogger(log).Detect(ctx, searchDirs, loggedInUser)
		bunAudit = &a
		log.StepDone(time.Since(start))
	}

	var yarnAudit *model.YarnAudit
	if featuregate.IsEnabled(featuregate.FeatureYarnConfigAudit) {
		log.StepStart("Auditing yarn configuration")
		start = time.Now()
		a := configaudit.NewYarnDetector(exec).WithSkipper(tccSkipper).WithLogger(log).Detect(ctx, searchDirs, loggedInUser)
		yarnAudit = &a
		log.StepDone(time.Since(start))
	}

	finishDeepChecks()
	result.NPMRCAudit, result.PipAudit = &npmrcAudit, &pipAudit
	result.PnpmAudit, result.BunAudit, result.YarnAudit = pnpmAudit, bunAudit, yarnAudit
	now = time.Now()
	result.ScanTimestamp, result.ScanTimestampISO = now.Unix(), now.UTC().Format(time.RFC3339)

	log.Debug("scan complete: ais=%d ides=%d extensions=%d mcp=%d node_projects=%d brew_formulae=%d brew_casks=%d python_projects=%d agent_skills=%d",
		len(aiTools), len(ides), len(extensions), len(mcpConfigs), len(nodeProjects), len(brewFormulae), len(brewCasks), len(pythonProjects), len(agentSkills))
	tccSkipper.LogHits(log.Warn)

	return result, nil
}

func resolveSearchDirs(exec executor.Executor, dirs []string) []string {
	resolved := make([]string, 0, len(dirs))
	for _, d := range dirs {
		if d == "$HOME" {
			if u, err := exec.LoggedInUser(); err == nil {
				d = u.HomeDir
			} else if u, err := exec.CurrentUser(); err == nil {
				// No console user (issue #63): we still need *some* home
				// to expand $HOME against, otherwise the literal "$HOME"
				// goes downstream and search misses everything.
				d = u.HomeDir
			}
		}
		resolved = append(resolved, d)
	}
	return resolved
}

func mergeAITools(cli, agents, frameworks []model.AITool) []model.AITool {
	result := make([]model.AITool, 0, len(cli)+len(agents)+len(frameworks))
	result = append(result, cli...)
	result = append(result, agents...)
	result = append(result, frameworks...)
	return result
}

func mcpConfigsToCommunity(configs []model.MCPConfig) []model.MCPConfig {
	if configs == nil {
		return []model.MCPConfig{}
	}
	return configs
}
