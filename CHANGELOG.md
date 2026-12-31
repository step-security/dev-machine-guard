# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

See [VERSIONING.md](VERSIONING.md) for why the version starts at 1.8.1.

## [Unreleased]

### Fixed

- A container start no longer fails when the backend does not accept the `--environment` label (for example `microvm` on an older backend). The agent sends the start once more without the label, logs one warning, and keeps the label for the next worker start.
- A device with no PyPI package policy no longer logs `PyPI package-config enforce: ... netrc: no trusted managed host: npmrc: target unusable` on every run. The backend sends a clear to every device that has no policy, and when the agent never wrote a PyPI credential there is nothing to clear. A clear that cannot remove a credential the agent recorded still fails and is logged. The shared "target unusable" error no longer names `.npmrc` when another file caused it.
- PyPI and Go package policies apply when the agent runs as root in an image without `sudo` (minimal containers and MicroVMs). The agent now runs the user-environment check directly when the target user is root itself and `sudo` is not installed. Before, the policy was not applied, the device reported `verification_failed`, and the log showed `exec: "sudo": executable file not found`.
- **A container scan cut short by a deadline no longer reports the missing items as removed.** When a section exceeds its time budget or the scan exceeds `STEPSEC_MAX_SCAN_DURATION`, and the lifecycle start response carried the `partial_uploads` capability, the final upload is partial (`partial_reason` `scan_deadline`) and lists only the sections that finished, so the backend keeps its stored copy of the others. Such a scan does not save a delta baseline. Host scans, and scans that finish within their deadlines, upload as before.
- A failed container scan (network or backend not available, crash, timeout) is retried after 1 minute, then 2, 4 and 8, up to 15 minutes and never later than the scan frequency, instead of one full scan frequency later. A scan that the run gate skips is not a failure. A successful or skipped scan resets the backoff. The worker logs one line for each streak of failures.
- The container worker counts the time that the container is frozen or its virtual machine is suspended. It now compares the wall clock with the due time at least once a minute, so the next scan no longer comes late by the suspended time. If the clock moves backwards, the wait ends no later than one scan frequency after the change.

### Changed

- The container worker uses a scan frequency of at least 5 minutes and logs once when the configured value is lower. The `configure --scan-frequency` validation and host installs do not change.
- The container worker adds a random delay of up to a tenth of the scan frequency, at most 5 minutes, to each wait after a completed scan, so that containers that start together do not check in at the same time. Retries after a failed scan do not get this delay.

## [1.20.0] - 2026-12-18

### Added

- Scans now inventory Nix packages on Linux and macOS (#307) and detect Claude Code mods (#308).
- Enterprise inventory covers AI tool and MCP credentials (#294), AI agent hooks and approval settings (#311), GitHub CLI token families and declared accounts (#320), and IDE security settings (#321).
- Device policies can manage Maven settings for Java packages (#314).
- Linux container lifecycle setup/start/stop commands and generated integration scripts, with optional workspace, repository and environment metadata reported per run.
- **Short-lived containers keep the results of an interrupted scan.** Scans started by the container worker send the run's `start_id` with run-status and the upload, so the dashboard links each scan to its container run. When the lifecycle start response carries the `partial_uploads` capability, the first scan of each run sends checkpoint uploads of its finished sections (first after 20 s, then at most every 60 s, at most 4; `STEPSEC_CHECKPOINT_FIRST_AFTER`, `STEPSEC_CHECKPOINT_INTERVAL`, `STEPSEC_CHECKPOINT_MAX`), and `container stop`, or a SIGTERM or SIGINT the worker receives, uploads the finished sections within `STEPSEC_CONTAINER_FLUSH_BUDGET` (default 5 s, at most 15 s) before the stop is reported. The stop event carries its reason (`stop_command` or `signal:<NAME>`). Without the capability the agent behaves as before. See [docs/devcontainers/README.md](docs/devcontainers/README.md).
- **Container worker resilience.** A failed state save no longer ends the container worker; it keeps heartbeating from memory and logs once per failure streak. Two containers running from the same copied state no longer share a device: after 3 rejected heartbeats that show another writer within 10 heartbeat intervals, one of them enrols as a new device and scans as soon as the backend accepts it.
- **Windows MSI: the agent manages the on-device firewall, with no runtime download.** Each release's MSIs carry the Windows firewall release pinned in `packaging/windows/firewall-version` (byte for byte, with its `.sha256` and `.sha256.sig`; the release notes name its version) and copy it into `seed\<version>\` only when installed with `INSTALLONDEVICEFIREWALL=1`. The choice is remembered (`HKLM\Software\StepSecurity` `InstallOnDeviceFirewall`), so later repairs and upgrades without the property keep it; `INSTALLONDEVICEFIREWALL=0` drops it. The SYSTEM update task installs and upgrades the firewall (the `StepSecurityOnDeviceFirewall` service in `%ProgramFiles%\StepSecurity\OnDeviceFirewall`) from that local zip, verified in every environment (the checksum signed with the release key, sha256, a zip holding only the exe, the agent's own Authenticode publisher, and the version the exe reports), stages it privately, swaps it in with the previous exe kept for rollback, and runs its `install`. The MSI's install action starts the update task so the firewall runs within minutes. Firewall upgrades travel with self-update: on hosts that run the firewall each release's firewall zip (`stepsecurity-ondevice-firewall-<version>-windows_<arch>.zip`, also attached to the release) is downloaded from the DMG release or `update_mirror_url` and verified like the other files; other hosts never download it. A firewall zip that fails verification or cannot be downloaded never holds up the agent's own update: the version is staged without it, keeping the previous version's firewall zip, and the failure is reported. A removal requested in the console removes it (and reports `removed`); `msiexec /x` removes it too. Failures are reported as `on_device_firewall_*` run-status errors at most once a day, and the next step that completes reports `succeeded` so the console clears the error. It installs only on hosts whose MSI is at least this release (`on_device_firewall_msi_too_old` otherwise), so every such host can remove it on uninstall. See `packaging/windows/README.md`.
- **MCP server sign-in status.** Enterprise uploads add `server_auth` to each MCP config entry and each plugin MCP component. For each declared server it reports whether the client holds a saved sign-in (`credential_saved`), needs one (`needs_auth`), gets a credential from the config itself (`static_credential`), runs locally with no credential input (`not_applicable`) or cannot tell (`unknown`), with a closed evidence code. Claude Code, Codex, GitHub Copilot CLI, Pi, OpenCode, Cursor, the VS Code family and mcp-remote are covered from their own files. Nothing is run, no credential store or server is contacted, and no token or anything derived from one is sent. Community output carries no status. Open Interpreter, Gemini CLI and Devin are covered as well; Antigravity reports its encrypted store.
- **MCP config coverage.** Gemini CLI (`~/.gemini/settings.json`), Devin (`~/.config/devin/mcp_config.json`, `%APPDATA%\devin\mcp_config.json`), the current Antigravity file (`~/.gemini/config/mcp_config.json`) and Open Interpreter's `~/.openinterpreter/config.toml` (replacing a YAML path that never held MCP servers) are read. Claude Code's legacy `~/.claude/.config.json` is read when Claude Code uses it. OpenCode 2.x `mcp.servers` files, files with a UTF-8 byte order mark and files with one malformed server entry no longer lose their servers, and Gemini `httpUrl` and Cline `transport.url` are sent as `url`.
- **macOS and Linux self-update.** On installs where launchd or systemd runs the binary directly (`auto_update: true`, written by the current loader), every scheduled run first checks `latest-binary` for the tenant's target, verifies the SSHSIG over its checksum before downloading, stages the release next to the binary, runs its `self-check`, and swaps it in with one rename; the new version takes effect on the next scheduled run and confirms itself then. Targets below the macOS/Linux floor are refused, a version that fails its smoke test is quarantined for a week, and every outcome is reported as an update event (`install_channel` `loader`). Kill switch: `STEPSEC_DISABLE_SELF_UPDATE=1` or `auto_update: false`. See [docs/macos-linux-self-update.md](docs/macos-linux-self-update.md).
- **Enterprise scans run at background priority.** Every `send-telemetry` run drops itself, and on macOS and Linux every child process it starts, into the operating system's background band before the first phase: macOS `PRIO_DARWIN_BG` (the Time Machine tier), Linux nice 19 plus best-effort ionice best-effort class 7 (not the starvable idle class), Windows below-normal priority with background I/O and memory mode. Every tier is throttled but guaranteed progress; the phase budgets and the run deadline still bound the worst case. `STEPSEC_DISABLE_BACKGROUND_PRIORITY=1` keeps a run at normal priority. Community `scan` is unchanged.
- **config.json is found in the install tree when the per-user file is absent.** The agent still reads `~/.stepsecurity/config.json` (and the Windows machine-wide file) first; when neither exists it looks beside its own binary, or one level up when the binary sits in a `bin` directory, for a `config.json` that carries `customer_id` and `api_endpoint`, and then writes configuration changes back to that same file. A system-wide install under a custom directory can therefore carry its configuration with it instead of depending on a per-user copy. Symlinked files are ignored, an elevated Windows run never uses the lookup, and a root run only trusts a root-owned file nobody else can write.

### Changed

- Windows scans skip OneDrive folders and offline files (#309). Package scanners now handle protected folders and report skip reasons consistently (#322).
- **MSI install, repair, upgrade and uninstall no longer kill the on-device firewall.** The MSI's `stop-for-msi` step and the agent's MSI uninstall leave processes under `%ProgramFiles%\StepSecurity\OnDeviceFirewall\` running (the uninstall removes the firewall through its own `uninstall` first). The step runs the previously installed MSI's helper, so a host is protected from the operation after its first MSI with this change.

### Fixed

- Yarn Berry npm aliases now report the resolved package (#315).
- macOS scans now detect apps installed in `~/Applications` (#324).

## [1.19.1] - 2026-11-13

### Fixed

- **Windows: per-user run records under the hardened state-dir ACLs.** The 1.19.0 ACL hardening left standard users no access to `runs\`, so scheduled scans wrote no run records and every update probation waited out its 72 h window to a smoke-only confirm. Each user now writes `runs\<version>.<owner>.json`, `runs\` lets users create files they alone own, and the updater judges probation from every run file of the version (#297).
- **Probation no longer counts stray files.** A file such as `backup.json` in `runs\` counted toward the probation; only files with the version prefix do now.
- **Bootstrap files with an empty `device_id` are accepted again.** 1.19.0 rejected `"device_id": ""` in `configure --from-file` and the MSI's from-file action, which 1.18.1 accepted. An empty value clears the override and `null` leaves it; non-empty values are still validated (#298).
- **A duplicate identity key after a null one is rejected.** `{"device_id":null,"Device_ID":"x"}` slipped past the duplicate check while the reverse order was rejected.
- **The updater resolves the same device id as the scan.** With the machine-wide `STEPSEC_DEVICE_ID` override, update checks and events used to report under the hardware serial while scans reported under the template's id (#299).
- **A literal device id no longer overwrites the SYSTEM hardware-id cache.** Only hardware results are cached; a configured id is recomputed on every call.
- **Self-update defers the version switch while any session scan runs.** On per-session hosts the updater now takes the machine-wide lock and every session's lock before switching, so it no longer switches under a running session scan; session scopes listed before the `users\` bounds are kept and over-long entries are skipped (#300).

## [1.19.0] - 2026-11-11

### Added

- Passive Conda package inventory and configuration audit: environment receipts, manifests, explicit files, conda-lock and pixi locks, plus channel, proxy and security settings. Installed, declared and locked evidence remains distinct; Conda and project scripts are not executed.
- Passive Java/JVM package inventory and separate Maven and Gradle configuration audits: project declarations, dependency locks, version catalogs, Maven local repositories, Gradle caches and verification metadata. Artifact classifiers and recorded checksums are preserved. Maven, Gradle, wrappers and project code are not executed.
- Passive Swift package inventory and SwiftPM configuration audit: Package.resolved pins, workspace state, package caches, registry downloads, binary artifact records and Xcode project/workspace locations. Mirrors, registries and security settings are sanitized; Package.swift and build tools are not executed.
- Pi package and extension inventory from recorded package installations, project settings and supported extension paths, including Windows junctions. Collection is bounded and does not execute extension code.
- **A device is the machine; the people who sign in are reported inside it.** Every upload and run-status beacon carries `user_token` next to `user_identity`: the account's short name plus a twelve-character fingerprint of the full account name (`jdoe-8c4e2c054b47` for `CONTOSO\JDoe`), so two accounts that share a short name (`CORP\alice` and `HOST\alice`) never share a token; absent for a service account. The run-config request sends it as the `user_token` query parameter, so the dashboard keeps one row per machine with each user's inventory, findings and scan cadence inside it.
- **Device identity templates for virtual desktops.** `device_id` (config.json, MSI `DEVICEID`, bootstrap.json, `configure --device-id`) now also accepts a template over `{serial}` and `{hostname}`, and the `STEPSEC_DEVICE_ID` environment variable overrides it at run time: `{hostname}` lets a rebuilt pooled host (Azure Virtual Desktop, Citrix, Horizon) keep its device and history. Template expansions are sanitized for the backend's key formats; a literal id and the hardware serial are byte-identical to before. An unknown token logs a warning and falls back to the hardware serial. `device_id_source` in the payload says where the id came from, and `device_id_template` reports the template in force when it carries a token (absent for the hardware serial and for a literal id). `configure show` prints what the template resolves to right now. See `docs/deploying-on-virtual-desktops.md`.
- **`{hostname}` falls back to the machine identity.** A host with no usable name (empty, `unknown`, `localhost`) expands `{hostname}` to its hardware serial, so nameless hosts never collide. The loaders apply the same rule.
- **Per-session scanning on shared Windows hosts.** On a multi-session edition (Windows 10/11 Enterprise multi-session, Server RDSH) or a host with the RD Session Host role, every signed-in session runs its own scan with its own run-gate cache, delta scan state, Node scan cache and run metrics under `<install dir>\users\<user token>\`, its own single-instance lock and the scheduled task's `MultipleInstancesPolicy=Parallel`, and all of them report under the machine's device. A run with no signed-in user on such a host (SYSTEM, a device-context task) is skipped (`no_session_user`) instead of filing an empty inventory under the device. The decision is sticky (`multi-user.json` in `C:\ProgramData\StepSecurity`). Windows-only.
- **`multi_user_detection`.** config.json key (`configure --multi-user-detection edition|users|off`) choosing how a Windows host decides it is shared: `edition` (default) trusts only the multi-session editions and the RD Session Host role, `users` also counts two developers seen scanning on two different days, `off` keeps one shared scan per tick.
- **`identity` command.** `stepsecurity-dev-machine-guard identity [--json]` prints the device identity the machine reports under, its source, whether it is complete, whether per-session scanning is on and this session's scope (`per_session`, `session_scope`) and whether the image-builder switch names this machine; the loaders read it to report run failures under the same id as the agent.
- **Master-image builder switch.** `configure --image-builder` (MSI `IMAGEBUILDER=1`) writes a marker bound to the machine's hardware id; while it names the machine, enterprise scans exit before any run-config request, beacon or upload on every entry point (a scheduled scan, a run without a verb, the install-time scan; `--force-scan` does not override it), so an image team can sign in to the imaging machine without registering it as a device. Hosts built from the image carry another hardware id, ignore the marker and scan normally. The switch is deliberately not a bootstrap.json key. `identity --json` reports `image_builder`, `configure show` prints it, `--image-builder=false` empties the marker in place.
- **Device tag.** `device_tag` (config.json, MSI `DEVICETAG`, bootstrap.json, `configure --device-tag`, install wizard) labels the device in the dashboard, for example with its host pool. The dashboard's retirement scope can limit retirement on uninstall, by inactivity and from the dashboard to devices carrying chosen tags; the agent reports the backend's verdict (retired, unknown device, outside the scope) instead of assuming success. The tag is set in the agent configuration only and reported as `device_tag` in every upload; `configure show` prints it.
- **Virtualization detection.** Every scan reports whether the machine is virtual, physical or unknown, the hypervisor or cloud (azure, aws, gcp, hyperv, vmware, kvm, qemu, xen, parallels, virtualbox, apple) and the evidence (cloud metadata service, SMBIOS/DMI, sysctl, systemd-detect-virt, cpuinfo) as `virtualization` in the payload and a line in the pretty output. The cloud metadata service is only asked when the firmware already names that cloud's hypervisor; the CPUID hypervisor bit is not used because Hyper-V and VBS hosts set it too.
- **Retire on uninstall.** `uninstall --retire`, or `retire_on_uninstall: true` in config (MSI `RETIREONUNINSTALL=1`, bootstrap.json), posts a best-effort retire to the dashboard once the scheduler job is removed and no scan can report any more, so a torn-down virtual desktop leaves the device list and the license count. A scan lock that cannot be inspected is never taken as proof that no scan runs: the retire waits and then leaves the device registered. `--no-retire` suppresses it, a major upgrade skips the uninstall step entirely (so it never retires), and a failure (offline machine, older backend) is a warning that never blocks the uninstall.
- **Sleep-spanning runs are reported.** When the machine sleeps during a scan, every run-status beacon and the uploaded payload now carry `slept_ms` for the run and for each completed phase, measured as wall-clock time minus awake time (the monotonic clock on macOS and Linux, `QueryUnbiasedInterruptTime` on Windows). Phase and run durations count awake time only, so a scan that paused for a lid close reports its real work time and the dashboard's Slept annotation has a producer. Divergence under a minute (clock corrections) is not reported.
- **Every config setting can be set non-interactively.** `configure` gains `--device-id`, `--max-execution-duration`, `--update-mirror-url`, `--update-lag-behind` and `--update-cooldown-hours`, and now saves the scan, output, color, log-level and install-dir flags (`--enable-npm-scan`, `--json`, `--color=never`, `--log-level=info`, …) to config.json, the way it already saved `--search-dirs`. Passing any of them selects the no-prompt path, so an MDM or MSI deploy no longer needs a `--from-file` JSON for settings beyond the credentials.
- One-time `configure --user-id` provisioning when no usable user identity is detected, with the same persisted attribution for scans and hooks. IDs use 1–256 ASCII letters, digits, or `@ . _ + -`; explicit device-ID inputs follow the same format.
- Explicit `user_id_missing` and `device_id_missing` telemetry fields, independent of OS login detection.
- **Update checks identify the device.** The Windows updater's `latest-binary` requests now send `device_id`, `current` (the installed version) and `reason` (why the tick checked: `invalid_current`, `first_check`, `clock_skew`, `probation_closed` or `interval`) with a `dmg/<version> (updater)` user agent, so the backend can tell devices and their update activity apart. Older backends ignore the extra parameters (#285).

### Changed

- npm, pnpm, Yarn and Bun configuration audits follow each tool's configuration paths and formats. Includes pnpm native rc/YAML/auth files, custom Yarn rc names and ancestor files, Bun global/XDG selection, and explicit runtime-context and applicability fields so unavailable effective values are distinguishable from observed file settings.
- **A host cloned from an image keeps its own identity.** `multi-user.json`, `seen-users.txt` and the run-gate records in `last-run.json` name the machine they were written on; a marker, visit history or run record from another machine (the image builder) is ignored, so the clone decides per-session scanning for itself, and `uninstall --retire` skips cached records another machine wrote. A non-elevated run reports a hardware serial it can read over a stale machine-wide `device-id` file instead of the file (the next elevated run rewrites it). Nothing is deleted from an image automatically; `docs/deploying-on-virtual-desktops.md` describes the Sysprep path and the optional pre-capture cleanup.
- **`uninstall --retire` retires every id the host reported under.** Up to 100 device ids recorded in the host's cached run records are retired within a budget that grows with their number (10 s plus one attempt per extra id, capped at 60 s); rows beyond that are left to the dashboard's auto-retire. A host upgraded from a pre-release build that reported under several ids leaves no row behind.
- Configuration mutations use a process lock and atomic replacement. Unreadable or corrupt configuration now blocks configure instead of being replaced, preventing accidental loss of an assigned user ID. Imports preserve existing settings and reject conflicting or invalid identity inputs.
- Global Python package telemetry includes each discovered installation directory, keeping multiple locations of the same package version apart; a path change triggers a delta upload (#269).
- **Not shipped:** pre-release builds offered a `{user}` identity token and an automatic per-user identity on shared hosts (`device_id_source: auto`, `identity_changed` retirement). Neither is in this release: `configure --device-id` rejects `{user}`, and a template that still carries it logs a warning naming the two supported tokens and falls back to the hardware serial.

### Fixed

- Protect the Windows machine-data directory against replacement by ordinary users while preserving log rotation and shared/per-user state writes. Installation, repair and upgrade replace the previous broad directory grant; permission-setting failures stop task setup.
- Package-manager registry overrides are read from the developer login shell during scheduled scans.
- Package configuration audits redact credentials in effective settings, URLs, mixed environment-reference values and inline private keys. Parse failures report safe error text instead of copying file contents into telemetry.
- Conda channel labels containing token paths are redacted even without a URL scheme, and Swift URL-like values are validated before Windows-path handling.
- Yarn ancestor configuration discovery respects protected-directory checks. Pi manifest glob expansion checks input bounds and cancellation before recursive work.
- Maven and Gradle scans preserve partial project coverage when child folders cannot be read, retain repository evidence from unsupported profile labels, exclude resolved cache-home aliases from project discovery, and reject malformed trailing XML in POM, Ivy and settings files.
- **Conda artifact URLs with a one-character scheme are cleaned.** A record `url` or `channel` such as `X://host/t/<token>/...` was read as a Windows drive path, which skipped the token and userinfo redaction; a drive-letter path never carries `://`, so such a value is now sanitized as a URL (found by the Conda metadata fuzzer).
- **Scans fired under a Windows service account are flagged `no_user_logged_in`.** Only an empty or unknown user and `root` were recognised before, so a SYSTEM-context run reported `NT AUTHORITY\SYSTEM` as the developer and overwrote the device's real user in the dashboard.
- **Least-privilege ACLs on the Windows state directory.** An admin install no longer grants Users Modify on the whole of `C:\ProgramData\StepSecurity`, which let any signed-in user replace the configuration, the identity files and the updater state the SYSTEM tasks trust. Users may list and read the tree, create files and their own session directory under `users\` (theirs through CREATOR OWNER), read what SYSTEM writes there later (an inherit-only read grant, so a marker published after the grants is readable at once), and Modify the shared logs (`agent.error.log`, `agent.log` and their `.prev` rotations), the visit file and the per-run state an unscoped scan keeps under the root (`last-run.json`, `scan-state.json`, `node-scan-cache.json`, `run-metrics.jsonl`); the configuration, bootstrap, identity and marker files and `state\` are SYSTEM and Administrators only. Each path's ACL is reset before it is granted (a plain re-grant left the old blanket Modify in place) and the directories, shared files and protected files become SYSTEM-owned, so a file a user created earlier cannot be reopened through ownership; the markers a user must not be able to plant (`image-builder.json`, `multi-user.json`, `device-id`) are created empty when absent, and an empty marker reads as none. Nothing is reached through a link: a junction or symbolic link planted at any of these paths fails the operation before any change, and icacls never follows one. The SYSTEM updater re-applies the grants on every tick, so existing installs are fixed without a reinstall.
- **Shared files on a Windows host are rewritten in place.** The error and stdout logs rotate by copying into `.prev` and truncating (not by rename), and the seen-users visit file is rewritten under its lock rather than replaced, so the SYSTEM-owned files every session may modify but not replace keep working for every user after one session rotates or rewrites them.
- **Bootstrap and config files with a byte-order mark.** `configure --from-file` and config.json accept a UTF-8 BOM, which PowerShell 5.1's `Set-Content` and `Out-File -Encoding UTF8` write; a bootstrap.json written that way used to fail the MSI install with error 1603 and the cause only in the installer log.
- **WSL scans no longer open a console window.** On a Windows host with a running WSL distro, every scan opened a visible `wsl.exe` terminal streaming the guest agent's scan log. The relay now starts with a hidden console and still outlives the agent run (#271).
- **Self-update survives antivirus and EDR holds.** A version-directory rename blocked by an open handle (an AV/EDR scanning the freshly written executables) is retried for up to 60 s, and the updater copies the MSI's seed version before downloading, so an MSI upgrade no longer ends with no `state.json` and an updater that fails the same way every hour (#279). When the MSI's adopt-seed step leaves no usable state, the `update_pointer_invalid` error now carries its last log lines, so the reason reaches the dashboard instead of only the local log (#281). `docs/windows-self-update-admin.md` lists the antivirus/EDR exclusions (#282).
- **A CLI uninstall of an MSI install finishes and retires.** `uninstall` run from the `versions\<v>\` agent failed on its own running image with a sharing violation and exited before the retire step, leaving the host without tasks or update state and the device registered. It now removes everything except its own image, says so, and retires the device; `msiexec /x` was unaffected (#287).
- **Managed package settings are repaired when edited.** A missing or commented-out `GOPROXY` inside an intact DMG-managed block, and incomplete login or password lines in the DMG-managed credential entry shared by PyPI and Go, are restored and reported as drift; MDM-owned and unowned entries keep the existing strict validation (#295).

## [1.18.1] - 2026-10-26

### Fixed

- **Windows self-update now accepts real releases.** Trusted Signing embeds the signing certificate twice in every signature, and the 1.18.0 updater counted the copy as a second, ambiguous signer. Every release failed verification (`update_verify_failed`, "signer certificate is ambiguous"), and the MSI's own seed was never adopted. Identical copies now count once; two different certificates matching the signer are still rejected (#265).

### Changed

- **1.18.1 is the first self-updating Windows release.** 1.18.0 was published only as a release candidate. Devices on an older MSI need one final push of the 1.18.1 (or newer) MSI, and the self-update floor is now 1.18.1, so a device never takes 1.18.0 as a target.

## [1.18.0] - 2026-10-26

### Added

- **Language runtime inventory on every platform.** A new `runtime_scan` phase finds every install of node, python, php, java, go, ruby, deno, bun and dotnet — version managers, package managers, zips and runtimes bundled inside other apps (Xcode, JetBrains JBR, VS Code Server, Electron apps, snap bases) — not just the one on `PATH`. Versions come from files the install ships, the Windows PE resource, the Linux package database, the version string embedded in the binary, or the install path, reported as `version_source`; no runtime is executed. Shims and launchers are dropped, each install carries its source, scope and `bundled_by`, and the walk is budgeted per root and reports `truncated_roots`. On by default; `--disable-runtime-scan` / `enable_runtime_scan` turns it off.
- **Windows system packages.** `system_package_scans` now covers Windows with `scan_type` arp, choco, scoop and winget: Programs and Features uninstall keys (HKLM 64/32-bit and HKCU), Chocolatey nuspecs, Scoop manifests and winget portable dirs, from registry and file reads only. `SystemPackage` gains `scope`.
- **Windows MSI installs update themselves.** The MSI now installs a stable bootstrap, a seed copy of the agent and a SYSTEM `StepSecurity Dev Machine Guard (Update)` task. The task follows the tenant's `latest-binary` target. It verifies each release's SSH-signed checksums, sha256 and Authenticode publisher (it must match the running agent), stages it as an immutable `versions\<v>` directory, smoke-tests it as SYSTEM and switches only when no scan is running. A new version is on probation until a scan reaches the backend; two crashes roll it back and quarantine it on that device. Every outcome is reported as a `run-status` event with `status: "update"`. The MSI never downgrades a self-updated device, and repairs keep the current version. `AUTOUPDATE=0` opts out (the device still reports `update_disabled`). Devices on older MSIs need one final MSI push. See `docs/windows-self-update.md`, and `docs/windows-self-update-admin.md` for SCCM/Intune admins (network and proxy requirements, the safe repair command, verifying devices and troubleshooting by update event).
- Optional `device_id` in config.json for a stable custom device identity across telemetry, run cadence, hooks, and managed policies. The hardware serial remains separate, and changing identity resets cached cadence and incremental inventory. WSL guests continue deriving separate IDs from the host and distro.
- Passive Go module inventory and Go configuration audit (`go_inventory`, `go_config_audit`): projects and workspaces, vendored modules, the module cache, installed tools via `debug/buildinfo` and recorded checksums, plus an allowlist of Go env settings. No Go toolchain is needed or executed.
- Passive Rust/Cargo package inventory and Cargo configuration audit (`cargo_inventory`, `cargo_config_audit`) in a new `cargo_scan` phase: manifests and workspaces, `Cargo.lock`, the registry cache and installed binaries, with credentials reported as presence only.
- Passive PHP/Composer package inventory and configuration audit for developer machines. Collects project and global declarations, lockfiles and installed receipts, with redacted settings and configuration findings. PHP, Composer, plugins and scripts are never executed.
- Passive .NET/NuGet package inventory and NuGet.Config audit (`nuget_inventory`, `nuget_config_audit`): SDK-style and legacy project references, central package versions, restored, locked and cached packages, .NET tools and templates, and NuGet.Config settings across project, user, machine and process scopes. Credentials and proxy secrets are reported as presence only.
- Passive Ruby package inventory and RubyGems/Bundler configuration audit (`ruby_inventory`, `ruby_config_audit`) in a new `ruby_scan` phase: Gemfiles and gemspecs, lockfiles, installed and cached gems across rbenv, RVM, asdf, mise, chruby, Homebrew, system and RubyInstaller rubies, and allowlisted gemrc/Bundler settings. Credentials are reported as configured only.
- GitHub Copilot plugin inventory for the CLI, standalone app and VS Code. Collects recorded installations and live directory-marketplace selections, supplied skills, custom agents, command/rule/hook/LSP declarations, and sanitized plugin/user/project MCP definitions. Collection is file-only; uncertain formats report incomplete coverage. Runtime activation is not inferred. No Copilot usage or credential collection is added.

### Changed

- **One run at a time is enforced by an OS lock, not a PID file.** The PID lockfile could block every later run for good: a root run that died left a root-owned file user runs could neither read nor delete, a recycled PID counted as a live holder, and SYSTEM and user runs on Windows never excluded each other. Unix now uses `flock` on `/tmp/stepsecurity-dev-machine-guard.flock` and Windows a `Global\StepSecurityDevMachineGuard` mutex; the kernel releases either on any exit. A refused run reports `lock_held` with its device ID.
- **Remote mounts are skipped on Linux and Windows**, matching macOS: network filesystems from `/proc/self/mountinfo`, network drives and OneDrive recall-on-access placeholders are not walked. `include_network_volumes: true` opts back in; a configured search root is still walked.
- **Linux systemd timers use a calendar schedule.** `OnUnitActiveSec` pauses in suspend and ignores `Persistent=true`, so a laptop awake about an hour a day waited days per interval. The timer now uses `OnCalendar` with `Persistent=true` to catch up missed runs and `RandomizedDelaySec=15min` to spread the fleet.

### Fixed

- **WSL distributions are scanned on installs that did not come from the MSI.** The WSL scan runs a Linux agent binary (`dmg-linux`) that must sit next to the Windows agent, and only the MSI put it there, so tenants who enabled WSL scanning got no WSL telemetry from PowerShell-loader or binary-only installs. When a running distribution is about to be scanned and no Linux agent is present, the Windows agent now downloads the `linux_<arch>` release asset for its own version from GitHub (the machine's native arch, so an emulated amd64 agent on Windows on Arm still gets `linux_arm64`) and installs it as `dmg-linux` only if its checksum carries a valid release signature (the same Ed25519 key and namespace the loaders verify). A copy installed by the MSI or a loader is used as is; a copy the agent installed is tracked by a `dmg-linux.fetched` marker and replaced when the agent version changes. The marker is claimed before the binary moves into place, so an interrupted install is finished on the next run instead of being mistaken for an installer's copy. The download is skipped when no distribution is running, is bounded to 90s inside the `wsl_scan` phase, and a failure only skips the WSL scan for that run. This adds `github.com` as an egress destination for the agent itself on WSL hosts.
- **macOS hostname no longer flips with the network.** The agent reported `kern.hostname`, which macOS rewrites from DHCP or reverse DNS whenever `HostName` is unset, so a Mac on a VPN resolving through AWS showed up as `ip-…ec2.internal` on some scans and its real name on others. It now reports the configured `HostName` when set, else `LocalHostName`, read from the SystemConfiguration preferences plist with `scutil --get` as the fallback, and only then the kernel hostname. Existing Macs will show a new name once.
- **One stable device ID across root and user runs.** Machine identity is resolved once per process and used for telemetry, cadence, enforcers and WSL. Root/SYSTEM publishes it in a machine-wide file for user runs, placeholder serials shared by unrelated machines are rejected on every OS, and a generated UUID is persisted when every source fails. On Linux, a device keeps whichever of the DMI serial or `/etc/machine-id` it already reported, and new installs use machine-id so root and user runs agree. Devices that were reporting a placeholder serial get a new identity once.
- **Scans finish within their deadline.** Node, Python, MCP and config-audit directory walks now stop when the run is cancelled, instead of running until the 4h watchdog killed the run before upload. Windows command timeouts kill the whole process tree, a panicking Node project worker no longer crashes the run, and the Windows watchdog reports the failed run before exiting.
- **A bad or locked file no longer stops a device reporting.** `config.json` is written atomically and is never rewritten from a copy that failed to parse (a truncated config used to be saved back without its `api_key`). A scan-state file that cannot be deleted no longer aborts a full upload, the process-uploaded notify retries once, each S3 PUT attempt is capped at 3m so a stall leaves time to retry, a backwards clock change no longer makes the offline cache skip runs, and file logging survives a broken stderr.
- **Scheduled scans stay registered.** launchd upgrades wait for the old job to unload and retry bootstrap on errors 5/37 instead of leaving the job unloaded until reboot. Windows tasks get an explicit execution time limit, are re-queried after import with a warning if battery or time-limit settings did not stick, and BOM-less UTF-16 task XML is decoded. Detached WSL guest scans are no longer killed when the host run ends.
- **Device-policy state written by older agents on Windows is repaired** instead of rejected: a correctly owned state file with inherited permissions has its DACL tightened in place, so reads, writes and clears work again. A marker-based clear stops before changing configuration if the state cannot be prepared.
- **IDE settings device policy** validates against the supported settings and gallery URL format.
- **Homebrew installs of Pi, GitHub Copilot CLI and Amp are detected.** The `pi-coding-agent` formula, the `copilot-cli` cask and the `ampcode` formula previously produced no agent row. No binary is launched on the newly accepted paths.
- **Copilot CLI is found behind a VS Code launcher that cannot find it.** VS Code 1.143.0 can place its Copilot launcher ahead of the real CLI on `PATH`; after rejecting it, detection now tries the remaining known locations.
- Glob matching in rules handles newlines and Unicode correctly.

## [1.17.0] - 2026-09-24

### Added

- **WSL distributions are scanned, not just counted.** The Windows agent already reported registered distributions and whether one was running under `device.wsl`; each distro now also carries its Lxss GUID and `DefaultUid`, and a new `wsl_scan` phase runs the Linux agent inside every *running* distribution over `/mnt/c`, so the packages, configs and credentials inside a developer's Linux environment land as their own device record. A guest is identified by `uuidv5(host serial | distro id)` because a distro's own identity is unusable — it inherits the host's hostname and a minimal or WSL1 distro has no `/etc/machine-id`, so every such distro on a fleet would collide onto one record — and it gates on the tenant's cadence like any other device. A stopped distro is never started, a root-only distro (`DefaultUid` 0) is skipped, and the host never waits for results: the guest owns its own upload. The Linux binary ships as a third MSI component beside the agent, per architecture (Windows on ARM runs an aarch64 WSL2 kernel), costing ~11-12 MB per MSI on machines that may have no WSL; Windows never executes it. Distro scanning is tenant-wide and **fails closed** — it stays off unless the run-config check-in returns `wsl_directive.enabled`, and an absent block, an older backend, a failed check-in or a `--force-scan` bypass all leave it off. `STEPSEC_FORCE_WSL_SCAN=1` is the only local escape. Host-side detection is unchanged and stays on.
- **Insomnia credentials in the credential-location inventory**: a new `insomnia` source (category `api_clients`) reads the fixed set of Insomnia database files under the platform data root, or under `INSOMNIA_DATA_PATH`, and reports one finding per file. It counts credential material across every retained JSON-line record — request, folder and websocket auth fields, credential headers, gRPC metadata, environment variables under credential names, secret-typed variables classified by their storage envelope, OAuth tokens, client-certificate passphrases and gzip-compressed request history — plus Insomnia's own account and provider stores. Deleted and superseded records count too, because their bytes stay in the file until compaction, and per-file record and expansion bounds report as capped.
- **Nine more AI tools in the inventory**: Grok Build, Kimi Code, Muse Code, Hermes Agent and Oh My Pi as agent CLIs, and Kiro (Amazon) as an IDE, a CLI and a skills root. Every one shares its binary name with an unrelated tool, so identity is proven per install channel before a row is reported — npm manifest, vendor install directory, Homebrew keg or cask, winget, pacman, mise, a uv or pipx venv, the `dev.kiro.desktop` bundle id, `HKCU\SOFTWARE\Kiro\CLI` — and versions come only from on-disk evidence. Nothing is executed, and no agent config, auth, session or log file is read. The matching skills roots and project markers are registered alongside, and Windows directory junctions now fold like symlinks so a linked corroborator is rejected rather than followed. `SCAN_COVERAGE.md` records the layouts deliberately left out.
- **Agent Plugins inventory for Claude Code and Codex**: reads installed plugins and marketplaces from local state, including local, Git, hosted and account-managed sources. Reports installation and enablement separately, source and version metadata, and supplied skills, commands and MCP servers. Standalone Claude commands and Claude's recorded skill-use counts are included. The scanner does not run either CLI, and incomplete reads do not claim that a plugin was removed.
- **PyPI secure-registry device policy**: a `package_config#pypi` lane points pip and uv at the tenant's secure registry — `index-url` in every trusted user-tier pip config path pip itself would read, the index in `uv.toml`, and one `.netrc` entry carrying the device token for both. Like the npm lane it runs both enforcement channels (`dmg` writes and verifies, `mdm` only observes), reports an effective status that names the override when an environment variable (`PIP_INDEX_URL`, `UV_INDEX*`, `NETRC`, …) outranks the file, and never puts a token in a report or a log.
- **Go secure-registry device policy**: the same lane for `package_config#go`, managing `GOPROXY` in the resolved user's Go env file plus the shared `.netrc` credential. Ownership markers record which channel wrote the block, so a `dmg` run refuses a target an MDM already owns instead of fighting it, and CRLF and Windows `_netrc` spellings round-trip unchanged.
- **Managed npm settings in device policy**: the `package_config#npm` lane now accepts a settings map alongside — or instead of — the StepSecurity registry pair, rendering sorted `key=value` lines into the managed block and treating `registry` as an ordinary last-wins setting. A settings-only policy restores any user registry line the lane had previously prefixed, and reports carry a `settings_status`. A StepSecurity-only policy still writes byte-identically to before.
- **Tenant switch for credential scanning**: the run-config check-in now carries `scanners.credentials.enabled`, and a device whose tenant has turned it off skips the phase entirely — no detector is built, no environment probe or file read happens, no phase is recorded, and `credential_scan` is absent from the upload. The last explicit answer is cached in `last-run.json`; a missing, malformed or failed response keeps it, and with no usable cache the agent scans. `--force-scan`, `STEPSEC_FORCE_SCAN` and `STEPSEC_DISABLE_RUN_GATE` now bypass cadence only — the check-in still runs, so a forced run cannot defeat a tenant's off.
- **macOS network-volume scan toggle and PPPC pre-approval path** (#177): container runtimes expose the guest filesystem through mounts macOS classifies as *network volumes* (OrbStack's `~/OrbStack`, Docker Desktop and Colima shares), so the first scan that walks one fires a `SystemPolicyNetworkVolumes` prompt naming a process the developer doesn't recognize. That walk stays **on by default** — it is what inventories npm and Python packages inside dev containers, supply-chain surface nothing else covers — but MDM fleets now have both ways out. `include_network_volumes: false` (config) or `--no-include-network-volumes` (CLI) skips every non-local mount, enumerated from the kernel mount table via `getfsstat` rather than a hard-coded path list, so a newly installed runtime is covered without an agent change; the run then logs exactly which mounts it gave up. Alternatively `packaging/macos/stepsecurity-dev-machine-guard-tcc.mobileconfig` pre-answers the prompt for the whole fleet (allow *or* deny) alongside the existing Full Disk Access grant — that route needs a fixed system-wide install path, since PPPC identifiers can't express `$HOME`, and `docs/macos-tcc-permissions.md` now carries the migration steps for a fleet already deployed per-user.
- **`execguard` now answers on Linux, not just macOS.** It was a macOS-only gate, so every Linux exec fallback ran unguarded. On Linux it now refuses a binary that is a packaged Electron app's entry point, decided from stats alone: an Electron bundle ships `resources/app.asar` and the Chromium runtime beside its executable, and nothing else does. Only the binary's own directory is examined, which is what separates the app from its CLI — `/usr/share/code/code` sits beside `libffmpeg.so` and is refused, while the shim at `/usr/share/code/bin/code` does not and is allowed. Checking the parent too, as the macOS quarantine probe must because cask installs mark whole trees, would have rejected exactly the shims we need. Electron-only is deliberate: a GTK or Qt app on `$PATH` would need its own signal. macOS and Windows behavior are unchanged. The IDE detector now consults the guard too — it was the one version-probe path that never did.
- **Three static version sources for Linux**, so fewer tools reach an exec at all. **dpkg**: the version of the package that owns the binary, proved from the package's own file manifest rather than assumed from a matching name, so a stale `foo` package cannot lend its version to a hand-installed `/usr/local/bin/foo`; purged packages are rejected. **snap**: the `version` field of `/snap/<name>/current/meta/snap.yaml`, which no path rule could reach since `/snap/bin/<name>` symlinks to the snap wrapper. **AppImage**: the version in the filename, the only static source a single-file install has; the tool-name prefix must match. All three are plain file reads, mirroring the existing static pacman-database reads.
- **Per-run CPU and memory profiling**: both dispatch paths now log what a run cost (`resource usage: wall=… cpu=… cpu_pct=… peak_rss=…`) at info level and append one JSON record per run to `run-metrics.jsonl` in the install dir, capped at the newest 200. Enterprise runs also log a per-phase CPU breakdown, and emit both lines before the execution-log snapshot so they ship inside the `ExecutionLogs` payload rather than only appearing on a local terminal. Subprocess CPU is included on Linux and macOS via `getrusage(RUSAGE_CHILDREN)`; Windows has no equivalent, so its records set `children_attributed: false` rather than silently reporting a smaller number.

### Changed

- **The scan-state delta upload protocol ships behind tenant authorization.** A run uploads full npm and Python package bodies only for projects whose inventory hash changed, ships refs for the unchanged and removed ones, and re-asserts the whole picture on a full sync — weekly, or after an agent-version change. It stays off unless the run-config check-in returns `package_scan.delta_enabled`; missing, null and false all select legacy full-snapshot reporting, so a backend that does not understand `payload_schema_version` 1 never receives a delta payload. There is no local switch — the `use_legacy_package_scan` config flag and the scan-state environment overrides are gone. Measured on Ubuntu 24.04 at 2000 npm plus 600 Python packages: the npm and Python inventory drops out of a settled payload entirely, taking the whole payload down 27.5% (22.7% gzipped). Scan time is unchanged — the scan still walks everything, so the saving is upload bytes, not runtime, and `system_package_scans` caps it.
- **Managed user files are written through one hardened resolver.** The npm lane's `os.Root` handling is now `internal/secureuserfile`, shared by every lane: operations are pinned beneath the resolved user's home, symlink chains are resolved and re-checked after open, ownership and mode (0600/0700, mapped ACL rights on Windows) are verified on the handle rather than by path, and a write that cannot be verified is rolled back from a bounded backup. npm's behavior is unchanged.
- **The malicious-file walk pre-filters by glob filename.** Relative globs are indexed by their fixed final path component, so a file whose name has no candidate is skipped before any relative path is computed or any regex runs. A glob with a wildcard in its final segment disables the index and keeps the original matcher loop, leaving matcher order and `matched_glob` selection unchanged. On a 200k-file Ubuntu corpus the walk went from 33.98s to 0.21s with byte-for-byte identical output.
- Reduce malicious-file scan CPU and allocations by checking mandatory conditions before optional evidence and constructing paths only for directories and candidate files. Retain filename indexes with wildcard rules, prune disjoint literal prefixes, reuse bounded file reads and metadata, and retire truncated rules. Detection coverage, rule ordering, and reported evidence are preserved.

### Fixed

- **The upload-URL request is retried.** It was a single attempt, so one dropped connection or TLS handshake timeout behind a flaky proxy discarded a finished scan, even though the S3 PUT after it already retried. It now makes up to three attempts with the same backoff, retrying transport errors, 5xx and unreadable bodies; a 4xx still fails at once.
- **Upload failures carry a cause code.** Upload-URL and S3 PUT errors in run-status now include a stable code — `[net_dns]`, `[net_proxy]`, `[net_connect]`, `[net_timeout]`, `[net_tls]`, `[net_cert]`, `[net_conn_dropped]`, `[http_4xx]`, `[http_5xx]`, `[http_other]`, `[bad_response]` or `[net_other]` — the same set the loader scripts report, so failures group by cause instead of by raw Go error text.
- Skip protected browser profile reads on macOS 27 when protected-directory scanning is disabled, while preserving browser extension inventory on macOS 26.
- Suppress Windows scheduler-registration probe console flashes during heartbeat, telemetry initialization, and scheduler diagnostics; bound each probe to three seconds.
- **Plugin-catalog templates are no longer counted as MCP servers.** The MCP walk matches on basename anywhere under `$HOME`, and an agent plugin marketplace is a clone of a catalog repo where every entry ships a template `.mcp.json` — on one machine that turned 7 real configs into 53, and in enterprise mode 36 of them carried an `mcpServers` block, so the backend recorded stripe, slack, gmail and notion as servers on a device that had installed none of them. A hit inside a plugin package (marked by a `.claude-plugin`/`.codex-plugin` manifest) is now classified rather than guessed at: the package's own `.mcp.json` is kept when the package is installed, while catalog entries and MCP-shaped files vendored elsewhere in a payload are dropped. Configs outside a plugin package are untouched. Fixes #201.
- **Globally installed packages report the directory they live in.** The disk-based global scan built its result without a project path, and that field is the only place the backend learns where a global package lives, so since 1.13.0 every globally installed package reached the dashboard with a blank "Project Paths" column — a customer triaging the compromised `chalk`/`ansi-*` versions had no directory to go clean up. The scan now emits one result per global root, reporting the `node_modules` directory it actually read (exact even for pnpm's content-addressed store), so a package installed under two prefixes lists both. Roots are deduplicated on package manager and directory, and a root that has emptied is still emitted, so its packages are retracted instead of standing forever.
- **Global Node package roots follow the developer's home on macOS**, resolved from the console user rather than the service account, so a root LaunchDaemon no longer looks for nvm, pnpm and yarn globals under `/var/root`. Windows keeps `USERPROFILE` and Linux keeps `HOME`.
- **The scan no longer opens LM Studio's window on Linux.** `lm-studio` names the desktop application's launcher, not a CLI (LM Studio's CLI is a separate binary, `lms`), and a packaged Electron app does not implement `--version`, so the flag was ignored and the app booted. An Ubuntu 22.04 customer running the agent from a systemd timer had LM Studio appear on their desktop mid-scan, with the probe of `/usr/bin/lm-studio` sitting on the full 10s exec deadline before being killed. Framework specs now carry a per-tool `GUIApp` flag that suppresses the `--version` fallback, so a GUI entry point is reported as installed with whatever on-disk metadata yields and `unknown` otherwise. The flag is opt-in per entry: ollama, LocalAI and Text Generation WebUI are real CLIs and are still exec'd exactly as before.
- **IDE version probes on Linux are static-first and shim-only.** `<installDir>/<LinuxBinary>` was an exec candidate ahead of `product-info.json` and `.eclipseproduct` — and for every VS Code fork that path is the Electron GUI binary, not the CLI (`/opt/Cursor/cursor` launches Cursor; the CLI is `bin/cursor`), so an install whose `package.json` had moved would launch the app. It is no longer a candidate. Separately, an IDE found only as a name on `$PATH` went straight to `<binary> --version`; it now resolves the symlink and walks up to the install root's `package.json`/`product-info.json` first, which also yields a better version than the shim prints.
- **README download instructions.** Release assets carry the version in their filename, so the documented `releases/latest/download/…` URLs resolved to nothing; the snippets now look up the latest tag first, and macOS is one universal binary rather than two per-arch downloads.

## [1.16.0] - 2026-08-20

### Added

- **Credential-location inventory**: a new `credentials_scan` phase reports which developer tools on this machine hold credentials, where, and how well guarded each location is — locations and protection only, never the credential itself. Thirteen sources across cloud (AWS, GCP), source control (SSH keys, git credential store, `.netrc`, GitHub CLI hosts), package registries (`.npmrc`, `.pypirc`), containers (Docker, kubeconfig) and infrastructure (Terraform, Vault). Every location is an exact path rather than a root to walk, every read is byte-capped, and a capped or uninterpretable read is recorded as incomplete rather than clean — so a credential sitting past the cap can never render as "read, empty, complete". Paths come from the OS user record rather than the agent's own environment, which belongs to root or SYSTEM, and every read goes through a new resolver that refuses a symlink leaving the user's roots, checks TCC consent before each syscall, and cannot be hung by a FIFO planted in a credential path. A nil section means the phase did not run; zero findings is the positive assertion that no known location holds one.
- **OpenCode MCP server configs**: OpenCode keeps servers under a top-level `mcp` key rather than `mcpServers`, accepts the config as both `opencode.json` and `opencode.jsonc`, and documents examples carrying comments and trailing commas — so its servers were invisible to the MCP inventory. Global configs are now read from `~/.config/opencode/opencode.{json,jsonc}`, resolved against the developer's home rather than the service account's, and project configs are found by the existing bounded walk. The secret allowlist is unchanged and still deny-by-default, so OpenCode's `environment` and `headers` blocks are never collected.
- **Pi, Factory Droid and Amp in the AI agent inventory**: all three already appeared under `agent_skills` but were missing from `ai_agents_and_tools`, so a machine running them looked like a machine that wasn't. They cannot be added by binary name — `pi`, `amp` and `droid` each collide with a popular same-name tool, and because resolution takes the first candidate that exists, a collider winning the `$PATH` race would hide a genuine install elsewhere on the machine. Each agent is now proven from an on-disk artifact instead: an npm or Bun manifest naming the package, the installer's anchor directory, a Homebrew cask root as opposed to the collider's formula root, winget's publisher-qualified package directory, or a pacman file manifest claiming the path — searched across the prefixes a global install actually lands in, including the per-version trees of nvm, fnm, mise, volta and asdf. Amp and Pi skip the `--version` exec, which was measured to make Gatekeeper prompt; their versions come from disk or read `unknown`.
- **Two new agent-skills roots**: `~/.config/amp/skills` (`amp_user`) and `~/.agent/skills` (`factory_agent_user`) — singular `.agent`, distinct from the `~/.agents` convention.
- **Copilot CLI installs that never land on PATH**: `gh copilot` downloads the same `@github/copilot` CLI into gh's own data directory, which never reaches `$PATH`, so users who let gh install Copilot for them read as having no Copilot CLI at all. Seven home-relative anchors are now tried after a `LookPath` miss, covering the `gh copilot` download on both platform spellings, the non-root install-script path, the WinGet and npm global shims, and the `gh-copilot` extension. Bare names stay first, so machines that already resolve `copilot` through `$PATH` are unaffected. Two limits are documented in `SCAN_COVERAGE.md` rather than worked around: a non-default `$XDG_DATA_HOME` is not followed, because the scan runs as a root daemon and does not have the user's value, and WinGet's hashed payload directory needs globbing that binary-name resolution does not do, so only its `Links` shim is covered.

### Changed

- **The macOS TCC skipper is wired into AI CLI detection.** The new resolution ladders stat candidates directly instead of descending a walk, so the walk-level skip could not protect them; consent is now checked before every stat and again on every resolved symlink. The pnpm and fnm trees under `~/Library` are exempted, since the coarse `~/Library` skip that is correct for a walk would otherwise drop both macOS channels silently.
- **CI: release publishing is gated on verification.** A new `publish-release.yml` runs the verification suite as a reusable workflow and publishes the draft release, marking it latest, only if every check passes — signed checksums, Windows Authenticode, macOS notarization — replacing the manual `gh release edit --draft=false --latest` step. Verification now also requires a valid out-of-band Ed25519 `.sha256.sig` for the `x64` and `arm64` `.intunewin` packages, so every distributable artifact is covered. Because those checksums are created outside the repository, a compromised repository alone cannot ship a release that customers' loaders will accept.

## [1.15.0] - 2026-08-03

### Added

- **Server-driven scan cadence (run gating)**: on every invocation the agent asks the backend's new `run-directive` endpoint whether a full scan is due and exits quietly when it isn't, with no run-status row, no phases, and a single log line. The scan frequency lives in the StepSecurity dashboard (per tenant, minutes granularity, with a temporary override that auto-reverts at a set time and a per-device "re-scan now" request), so fleets deployed via an external MDM (for example JAMF's hourly cadence) get their real cadence from the backend with no MDM scheduling changes. Run gating is controlled entirely from the backend: the agent always makes the check-in call, and the backend decides. It is gated by a per-environment backend flag so it can be enabled for one environment at a time; while the flag is off the backend answers "scan" every time and the agent behaves exactly as before. Once enabled, gating applies to every device (a 4-hour default when a tenant has not set its own cadence). Any check-in failure fails open to a scan (with a cached-interval fallback so offline machines don't scan every wakeup), and an invocation that lands while another scan is running backs off quietly instead of reporting a failed run. Bypass for debugging: `--force-scan` / `STEPSEC_FORCE_SCAN=1`; per-device kill switch: `STEPSEC_DISABLE_RUN_GATE=1`.
- **npm secure-registry device policy**: a new `package_config#npm` enforcement lane converges a StepSecurity-owned block in the console user's `~/.npmrc` so npm — and the pnpm, yarn v1, and bun tools that read the same file — resolve packages through the tenant's secure registry. Because the agent may touch a user-controlled home as root (macOS LaunchDaemon), every file operation goes through `os.Root` with explicit symlink-chain resolution, post-open identity re-checks, and metadata changes on open handles rather than by path. The INI classifier mirrors npm's own key/value parsing and fails closed on the forms it cannot safely reason about (sections, bare CRs, `key[]=` array-append on a managed key, coercible quoted keys). Writes are transactional with snapshot rollback and bounded, identity-checked backups; the lane runs unconditionally but stays dormant until the backend returns a `package_config` policy — an absent policy is a no-op, never a wipe.
- **VS Code private marketplace URL enforcement**: an optional `extensions.gallery.serviceUrl` is written into user-scope `settings.json` beside `extensions.allowed` in a single atomic multi-key write. The agent owns both keys: a set is authoritative, removal is ownership-gated so a user-configured value is never deleted, and drift, convergence, selective clear, and post-write rollback all cover both. An allowlist-only policy writes byte-identically to before.
- **MDM verify-only enforcement channel**: device policy now selects an enforcement channel per cycle for both the IDE-extension and npm lanes. `dmg` (or empty) is the existing write-and-verify path; `mdm` is verify-only — the agent reads the OS-managed VS Code policy (Windows registry, macOS managed-preferences plist, `/etc/vscode/policy.json`) or the effective `~/.npmrc` and reports what it observed, never writing, patching, or clearing, because an external MDM owns the policy. Compliance reports carry the observed values plus the canonical channel the cycle actually ran, so the backend can diff like-for-like. Unknown channels fail safe to the write path. The npm reader never returns or logs a token, hash, or fingerprint, and reports an observed plaintext `http://` registry as drift evidence rather than discarding the most security-relevant signal the channel exists to catch.

### Changed

- **Device policy ownership is tracked in one locked state file**: every category now records what the agent has written in `device-policy-state.json` keyed by (category, target), replacing the npm lane's separate per-uid store. Lost updates are prevented by a cross-process advisory lock (`flock` on POSIX, `LockFileEx` on Windows) held only for the read-modify-write, instead of by splitting the file. Acquisition fails closed — a lock that cannot be taken fails the operation and the next cycle retries — with a single waiver for filesystems that do not implement locking at all, where no peer can hold a lock either. An unreadable state file is no longer treated as absent: a present-but-unreadable file returns an error rather than letting one category's clear silently drop another's ownership record.
- **Run-config device policy is keyed by setting id**: the policy payload is now a settings map (setting id → compiled value) instead of a bare `extensions.allowed` object plus a sibling `gallery_service_url` field, and the hash covers the whole map. Enforce and clear are driven entirely by the map and the recorded ownership with no per-key special-casing, so a new managed setting needs no agent change. This is a breaking run-config wire change (pre-GA) and requires the backend to emit the settings-map shape.
- **Managed `settings.json` writes preserve a leading UTF-8 BOM**, which PowerShell 5.1's `Set-Content -Encoding UTF8` and editors set to `utf8bom` emit. Previously a seeded file carrying one parsed as invalid and stayed permanently unenforceable.

### Fixed

- **Homebrew installed outside PATH is now detected**: the brew executable is resolved from the standard install locations (`/opt/homebrew`, `/usr/local`, `/home/linuxbrew`) when it is not on PATH, and the version is read from the Homebrew git repo metadata instead of by shelling out to `brew --version`. Detection and formula/cask listing now work for scans run without the user's interactive PATH.
- **Credential masking in malformed multi-`@` index URLs**: `redactCredsInValue` split userinfo at the first `@`, so a value with several `user:pass@host` runs concatenated before the real host (a mangled pip index-url, in one real case carrying a live PAT) shipped the trailing credential verbatim into effective-config telemetry. Userinfo is now taken up to the *last* `@` within the URL authority, and a userinfo run that itself contains an extra `@` is masked whole.
- **Device policy clears report a removal only when something was removed.** An unassigned device announced "cleared managed block" on every cycle forever, which read in fleet logs as a device being remediated repeatedly when it had been clean for weeks.

## [1.14.0] - 2026-07-17

### Added

- **AI agent skills inventory**: a new scanner discovers AI agent "skills" across the machine — walking home directories and both registered and unregistered project trees, recognizing a broader set of executable script types (`has_code`), collapsing symlink shadows, honoring macOS TCC-protected directories, and hardened against partial or hostile inputs. Claude Code plugin trees are intentionally excluded from skills discovery.
- **Gatekeeper pre-exec guard (macOS)**: before any version-probe exec fallback, the agent checks the resolved binary (and its containing directory) for the `com.apple.quarantine` attribute; quarantined binaries are then assessed silently with `spctl --assess --type execute`, and Gatekeeper-rejected ones are skipped (version reported as `unknown`) instead of executed. This removes the main scan-triggered path to the macOS "could not verify … free of malware" dialog for tools whose install layout carries no readable version metadata. It is not a blanket guarantee: the assessment covers the launched binary itself, so a Gatekeeper-accepted binary that loads a separately quarantined, un-notarized plugin at runtime could still prompt — metadata-first resolution (which avoids the exec entirely) remains the primary defense. Unquarantined binaries (e.g. Homebrew formulae) are unaffected.

### Changed

- **Metadata-first version detection**: tool version probes (AI CLIs, AI agents, AI frameworks, Node and Python package managers) now resolve versions from on-disk metadata — npm `package.json` manifests, `<tool>/versions/<v>` install layouts, Homebrew Cellar/Caskroom paths, and macOS app bundles — before falling back to executing `<tool> --version`. Executing third-party binaries could trigger macOS Gatekeeper "could not verify" popups when a tool ships un-notarized native code (e.g. cursor-agent's `merkle-tree-napi.darwin-arm64.node`); the exec fallback is unchanged, so tools without metadata are still detected exactly as before. Each remaining exec fallback is logged to stderr (`exec fallback: running <binary> ...`) so rollouts can track which tools still get executed.
- **MCP configuration discovery broadened**: MCP server configs are now recognized by filename in addition to known locations, with VS Code support, a vendor heuristic for unrecognized clients, and de-duplication on Windows.
- **Python package discovery via filesystem walk**: installed Python packages are now discovered by walking the filesystem and recognizing on-disk install layouts (complementing 1.13.0's `dist-info` reading); root-run scans resolve the console user's home directory instead of root's.
- **Claude Desktop reclassification**: Claude Desktop is no longer reported as an IDE; it is captured as a cowork agent only.

### Fixed

- **Downloaded execution logs**: upload-intent log lines are now included in the execution logs available for download.

## [1.13.0] - 2026-07-08

### Added

- **Device policy enforcement**: the agent now applies device policy profiles fetched from run-config, including OS-native enforcement of a VS Code extension allowlist. Policy identity is target-aware (category + target) and on-device state is keyed by category; state files written by a newer schema version are rejected. Generally available and enabled by default for all enterprise customers.
- **Classic Visual Studio detection**: scans now discover classic Visual Studio installs and their extensions.
- **Disk-based package scanning**: npm packages are discovered by parsing lockfiles and Python packages by reading `dist-info` metadata on disk, so package inventory no longer depends solely on invoking the package manager.
- **Run-on-login scheduling and scheduler diagnostics**: scans can be scheduled to run on login, Windows Task Scheduler history is enabled, and a new scheduler-info subsystem reports cross-platform scheduling state for troubleshooting.
- **Last-run heartbeat**: a `last-run.json` heartbeat is written at the start of telemetry send, and this run's loader-script logs are included in telemetry.
- **Scan-state delta upload protocol**: infrastructure to upload only package add/remove deltas between runs (opt-in; disabled by default).

### Changed

- **Legacy package scan remains the default**: the scan-state delta protocol is gated off by default; `use_legacy_package_scan` controls the legacy full-inventory path.
- **schtasks frequencies of 24h+ now use a DAILY schedule** instead of a minute-interval trigger.
- **Go toolchain bumped to 1.26.**
- **Lock-acquisition contention** is now logged and reported at info level.

### Fixed

- **Node package-manager version resolution**: PM versions are resolved via default install paths, and `NodeScanner.pmAvailability` access is guarded by a mutex.
- **Scan cap and delta gating**: disk-discovered packages now count toward the scan cap, and delta upload is gated on a resolved PM version.
- **Lock failures** are no longer assumed to indicate contention.
- **IDE policy under SYSTEM**: the installer no longer enforces IDE policy inline when running as SYSTEM.
- **Device policy source**: policy is fetched from run-config; the removed effective-policy endpoint is no longer called.
- **scan-state persistence**: scan-state is written to the `--telemetry-out` path when specified.

## [1.12.0] - 2026-06-09

### Added

- **Malicious-file detection**: new rules-engine scanner that flags suspicious files as IOCs and wires the results into scan telemetry. The detector streams one file at a time to keep scan memory bounded regardless of repository size.
- **pnpm configuration inventory**: scans now surface the contents of pnpm configuration.
- **bun configuration inventory**: scans now surface `bunfig.toml` configuration.
- **yarn configuration inventory**: scans now surface both yarn classic and yarn berry configuration.

### Changed

- **pnpm/bun/yarn audits enabled by default**: the agent now runs all three audits on every scan and emits `pnpm_audit`, `bun_audit`, and `yarn_audit` on the wire payload (gated via rc-config feature gates).
- **npm and pip rc-config scanning enabled by default**.
- **macOS service management**: the agent now uses `launchctl bootstrap`/`bootout` instead of the deprecated `load`/`unload`.

### Fixed

- **pnpm path resolution**: corrected pnpm path handling on both Linux and Windows.
- **Package-manager resolution under launchd**: package managers are now resolved correctly under the LaunchAgent's stripped `PATH`.
- **Shell quoting in `RunAsUser`**: command and argument quoting is now handled correctly when executing as the target user.
- **Windows empty payloads**: empty payloads are handled gracefully when npm is not present.
- **launchd failures surfaced**: `bootstrap`/`bootout` failures are now reported instead of silently swallowed.
- **brew raw scan output**: raw scan output is now synthesized from the rich brew data.

## [1.11.7] - 2026-05-31

### Added

- **Antigravity IDE detection**: scans now recognize the Antigravity editor.
- **Bounded scan execution**: scans are now capped by a global deadline (60m default; override via `STEPSEC_MAX_SCAN_DURATION`, or `0` to disable) plus per-phase deadlines, so a single stuck phase no longer hangs the whole run. Subprocesses are killed by process group on cancel, preventing forked grandchildren (Electron `--version`, npm/yarn/pnpm `ls`) from blocking on inherited file descriptors.
- **Log tail in heartbeat**: heartbeats now carry a gzipped+base64 tail of recent stderr (throttled), and log capture uses a bounded ring buffer to cap memory on long runs, surfacing where a scan is stuck.

### Fixed

- **`api_endpoint` trailing slash**: configured `api_endpoint` values are now normalized to strip trailing slashes at the config boundary, avoiding malformed `//v1/...` URLs that some gateways reject with 403/500.
- **pip detection triggering CLT install dialog**: pip detection no longer invokes a command that could pop the macOS Command Line Tools install dialog.
- **macOS IDE pop-ups and stuck processes**: macOS scans are further hardened against IDE permission pop-ups and processes that never exit.
- **Execution-watchdog limit via config**: the execution-watchdog limit is now delivered through `config.json`.

## [1.11.6] - 2026-05-27

### Fixed

- **macOS Tahoe Media Library prompt**: the project walker now skips `~/Library` wholesale instead of curating individual TCC-protected subpaths. This prevents new TCC prompts (e.g. `kTCCServiceMediaLibrary` from `~/Library/Application Support/com.apple.avfoundation/`) from firing after each macOS release adds Apple-managed subtrees behind new TCC services. Targeted detectors that read specific files under `~/Library` (JetBrains plugins, Claude desktop MCP config, pip global config) keep working unchanged.

## [1.11.5] - 2026-05-27

### Added

- **macOS TCC-protected directory skipping**: scanners now skip TCC-protected paths (Photos, Media Library, App Management, etc.) by default when running under launchd, avoiding spurious permission prompts and noisy denials. Hits are logged so operators can see which paths were skipped.
- **PPPC configuration guide**: new docs explain how to grant the agent the necessary TCC permissions via a PPPC profile for environments that want full coverage.
- **`verify-msi.ps1` script**: client-side PowerShell script for verifying the integrity and Authenticode signature of distributed MSI artifacts.

### Fixed

- **Empty `--install-dir` rejected**: install/uninstall commands now reject an empty `--install-dir` value instead of silently falling back to a default, preventing accidental installs to the wrong location.
- **`install_dir` config field is authoritative**: the configured `install_dir` is now treated as the source of truth across install/uninstall paths, resolving inconsistencies when the field disagreed with runtime defaults.

## [1.11.4] - 2026-05-26

### Added

- **Authenticode-signed Windows binaries and MSIs**: release artifacts are now signed via Azure Trusted Signing, so installs no longer trip SmartScreen/EDR unsigned-binary heuristics on Windows.
- **Feature gate for selective scanning**: new feature-gate mechanism allows disabling or enabling individual scanners at runtime, giving operators a way to scope what a deployment reports without rebuilding.
- **Invocation method + in-flight status reporting**: telemetry now records how the agent was invoked (launchd / systemd / scheduled task / interactive) and emits structured per-phase status info while a scan is running.
- **`$HOME` expansion in configured paths**: path-style config values now expand `$HOME` (and `~`) consistently across platforms.

### Fixed

- **Windows console window flashes during scheduled scans**: the scheduled task no longer pops a visible console window on each run.
- **Telemetry post-phase is non-blocking**: post-phase telemetry submission can no longer stall scan completion if the backend is slow or unreachable; sandbox invocation tests added to cover the path.
- **Canonicalised `$HOME`/`~` expansion**: path expansion now goes through `filepath.Join` so the resulting paths are normalised across `/`-vs-`\` and trailing-separator edge cases.

### Changed

- **Per-phase telemetry sub-progress incl. upload phase**: progress reporting now tracks sub-progress within each phase and adds an explicit upload phase, giving the dashboard finer-grained visibility into long-running scans.
- **CI: on-demand test-binary + MSI workflow** added so non-release builds can be produced from a PR without cutting a tag.
- **CI: msi-smoke workflow hardened** following StepSecurity best-practice review.

## [1.11.3] - 2026-05-21

### Added

- **AI agent hook state polling**: agents periodically check the StepSecurity backend for desired hook enable/disable state and reconcile local installation to match. Silent no-op in community mode; failures are logged but never crash the scanner.
- **Static machine resource info in device payload**: each scan now reports CPU model and count, total RAM, and disk capacity for the scanned host, giving the dashboard a clearer picture of the endpoint context.
- **Configurable install directory + persistent stderr logs**: new `--install-dir` flag (and matching env var/config field) relocates all non-bootstrap agent state, and stderr is now captured to a rotated `agent.error.log` under the install dir so MDM/service deployments have durable diagnostics (#88).

### Fixed

- **Auto-update signing**: fixed a signing regression in the previous 1.11.2 release that prevented auto-update from working. v1.11.2 has been removed; install or upgrade to 1.11.3 directly.
- **Windows scheduled task user context**: the scheduled task now runs under the logged-in user via `/ru INTERACTIVE` instead of `SYSTEM`, so the scanner can read `HKCU`, `%USERPROFILE%`, and the user's `PATH` — fixing a class of missed detections for tools installed in user scope.
- **Windows agent log directory permissions**: `C:\ProgramData\StepSecurity` now grants `BUILTIN\Users` Modify rights so the scheduled task (running as the logged-in user) can append to `agent.log` instead of failing with Access Denied.
- **AI agent hook command path on Windows**: hook entries written into agent config files now use forward-slash paths, avoiding Windows shell quoting issues that could prevent the hook from firing.
- **pnpm v11 global scan regression**: globally installed pnpm packages were missing from the npm scan output on pnpm v11; detection logic updated for the new layout.
- **Linux/macOS lock contention race**: an edge case where the singleton-lock check could misidentify the console user on systems with no active interactive session is fixed.

### Changed

- **CI: gosec SAST scan** added to the workflow set, with a corresponding badge in the README.
- **CI: cross-platform build + vet/fmt/tidy** checks added to the Tests workflow, surfacing platform-specific compile errors at PR time instead of at release time.

## [1.11.1] - 2026-05-05

### Added

- **Install path in scan output**: Installed packages and IDE extensions now report their on-disk install location alongside name and version. Covers Homebrew formulae and casks, JetBrains/Eclipse/Xcode/VS Code-family extensions, and Linux snap and flatpak system packages.

### Fixed

- **IDE and AI CLI detection through symlinks**: Tools installed or invoked via symlinks (for example, Homebrew shims or user-managed aliases) are now resolved to their real install path so they are detected and reported correctly instead of being missed or duplicated.
- **Windows AI CLI detection on relative PATH entries**: AI CLI detection on Windows no longer fails when `PATH` contains relative directory entries — these are resolved before the binary probe runs.

## [1.11.0] - 2026-04-29

### Added

- **Linux support**: Cross-platform scanning on Linux with feature parity for the core workflow — IDE/extension/AI tool/MCP/Node.js/Python detection plus the device, telemetry, and locking subsystems.
  - **systemd scheduling**: LaunchDaemon/LaunchAgent equivalent on Linux, using systemd timers/services to run scheduled scans.
  - **Native Linux package detection**: rpm, deb, snap, and flatpak packages enumerated and reported.
  - **JetBrains IDE detection on Linux**.
  - **BIOS serial number** used for device identification on Linux when system serial is unavailable.
- **Linux distro-native release artifacts**: Release workflow now produces `.deb` and `.rpm` packages alongside the raw Linux binaries, packaged via goreleaser.
- **System package metadata + security context**: Brew formulae/casks (macOS) and system packages (Linux: rpm/deb/snap/flatpak) now report rich metadata — name, version, vendor, install date, and per-package security context (signature/signing-key information where available) — in the telemetry payload.
- **Telemetry run status reporting**: Agent reports run start/success/failure status to telemetry separately from scan results, so backend can track agent health independently of scan content.
- **Gzip compression for telemetry uploads**: Telemetry payload upload to S3 is now gzip-compressed, reducing transfer size on slow networks.
- **Log level configuration**: New `--log-level` flag and config option replace hard-coded logging; progress and component logs honor the configured level throughout the application.
- **Cursor Agent CLI detection**: `cursor-agent` (Cursor's agent CLI, installed via `curl https://cursor.com/install`) is now detected as a distinct AI CLI tool, separate from the existing Cursor IDE record. Machines with both installed will now report two artifacts.

### Changed

- **Legacy shell script removed**: The original `stepsecurity-dev-machine-guard.sh` (and its accompanying shellcheck CI workflow and shell smoke tests) has been removed. The Go binary, introduced in 1.9.0, is now the only entry point.
- **UUID generation**: Replaced custom UUID generator with the `google/uuid` library for telemetry IDs.

### Fixed

- **Python project detection**: Virtual-environment path discovery now handles venvs created without pip, and project detection inside such venvs no longer skips them.
- **GitHub Copilot CLI detection**: Detector rejects non-zero exit codes from the version probe (previously yielded false positives) and correctly parses the Copilot CLI's version output format.

## [1.10.2] - 2026-04-22

### Added

- **Windows Eclipse plugin detection**: Multi-stage detection pipeline using detected IDE install paths (registry-aware), well-known path probes (Oomph installer, vendor variants like STS/MyEclipse, D:-Z: drive scanning), and install validation to eliminate false positives.
- **Eclipse p2 director integration**: Uses `eclipsec.exe -listInstalledRoots` for authoritative marketplace plugin identification. Falls back to `bundles.info` parsing if unavailable.
- **`--include-bundled-plugins` flag**: Bundled/platform plugins (e.g., Eclipse's 500+ OSGi bundles) are now filtered out by default to reduce noise and payload size (~124KB → ~21KB). Use the flag to include them.
- **Sigstore signing retry logic**: Release workflow retries artifact signing with Sigstore on transient failures.

### Changed

- **Quiet mode now defaults to `false`**: Progress output is shown by default in community mode, matching the behavior already documented in the README. `configure` prompt and `configure show` now display `false` when the value is unset.
- **S3 telemetry upload timeout increased from 60 seconds to 10 minutes**: Large scan payloads on slower networks were exhausting the previous 60 s budget and forcing the retry loop to redo the entire upload.

## [1.10.1] - 2026-04-21

### Added

- **Glob-based Windows path matching**: `detectWindows` supports wildcard patterns in `WinPaths` for JetBrains IDEs that embed version numbers in folder names. Picks the newest installation when multiple versions are present.
- **`product-info.json` version extraction**: Reads JetBrains `product-info.json` for accurate marketing version numbers on Windows (avoids registry build numbers).
- **`.eclipseproduct` version extraction**: Reads Eclipse's `.eclipseproduct` properties file for version detection on Windows.
- **JetBrains plugin detection enhancements**: Reads `productVendor` from `product-info.json` for correct config paths (handles Android Studio's `Google` vendor). Checks `idea.plugins.path` override in `idea.properties`.

### Fixed

- **Windows project package scanning**: Added `RunInDir` to Executor interface to bypass `cmd.exe` quote escaping issues. Fixes project-level NPM packages not being collected on Windows.
- `RunAsUser` now sources `~/.zshrc` (or `~/.bashrc`) for full PATH resolution when running as root. Tools installed via nvm, n, fnm, bun, or npm-global were invisible in LaunchDaemon/IRU contexts because the login shell skipped `.zshrc`.
- `RunAsUser` now propagates non-zero exit codes as errors instead of silently returning nil.
- `LookPath` validates that `which` output is an absolute path, preventing zsh's "not found" stdout messages from being treated as valid binary paths.
- `UserAwareExecutor.Run` now extracts actual exit codes from `RunAsUser` errors, fixing `isProcessRunning` false positives for AI frameworks.

## [1.10.0] - 2026-04-20

### Added

- Windows support: cross-platform detection for IDEs, extensions, AI tools, frameworks, MCP configs, and Node.js scanning on Windows.
- Homebrew scanning: detects formulae and casks with raw output capture for enterprise telemetry.
- Python scanning: detects package managers, global packages, and projects with virtual environments.
- User-aware executor: commands like `brew`, `pip3`, and `npm` now run in the logged-in user's context when the agent runs as root.
- IDE plugin detection: JetBrains IDEs, Xcode Source Editor extensions, and Eclipse plugins with bundled/user-installed source tagging.
- Project-level MCP configuration discovery and filtering.
- S3 upload retry mechanism with exponential backoff and extended timeout for large payloads.
- Enhanced user shell resolution for macOS `RunAsUser`.

### Fixed

- Populated missing performance metrics fields (brew formulae/cask counts, Python global packages/project counts).
- S3 retry logging now includes the actual error value for easier debugging.
- Retry backoff respects context cancellation during shutdown.

## [1.9.2] - 2026-04-15

### Fixed

- LaunchDaemon now sets `HOME` in the plist environment so `configDir()` resolves correctly at runtime (fixes "Enterprise configuration not found" error in periodic scans).
- Progress and error log lines now include timestamps for easier debugging.

## [1.9.1] - 2026-04-07

### Fixed

- Config `quiet: false` now correctly shows progress (was ignored previously).
- Enterprise auto-detect mode respects the configured quiet setting instead of overriding it.
- Release now produces a single universal macOS binary (amd64 + arm64).

## [1.9.0] - 2026-04-03

Migrated from shell script to a compiled Go binary. All existing scanning features, detection logic, CLI flags, output formats, and enterprise telemetry are preserved — this release changes the implementation, not the functionality.

### Added

- **Go binary**: Single compiled binary (`stepsecurity-dev-machine-guard`) replaces the shell script. Zero external dependencies, no runtime required.
- **`configure` / `configure show` commands**: Interactive setup and display of enterprise credentials, search directories, and preferences. Saved to `~/.stepsecurity/config.json`.

## [1.8.2] - 2026-03-17

### Added

- `--search-dirs DIR [DIR...]` flag to scan specific directories instead of `$HOME` (replaces default; repeatable)
  - Accepts multiple directories in a single flag: `--search-dirs /tmp /opt /var`
  - Supports repeated use: `--search-dirs /tmp --search-dirs /opt`
  - Quoted paths with spaces work: `--search-dirs "/path/with spaces"`

## [1.8.1] - 2026-03-10

First open-source release. The scanning engine was previously an internal enterprise tool (v1.0.0-v1.8.1) running in production. This release adds community mode for local-only scanning while keeping the enterprise codebase intact.

### Added

- **Community mode** with three output formats: pretty terminal, JSON, and HTML report
- **AI agent and CLI tool detection**: Claude Code, Codex, Gemini CLI, Kiro, Aider, OpenCode, and more
- **General-purpose AI agent detection**: OpenClaw, ClawdBot, GPT-Engineer, Claude Cowork
- **AI framework detection**: Ollama, LM Studio, LocalAI, Text Generation WebUI
- **MCP server config auditing** across Claude Desktop, Claude Code, Cursor, Windsurf, Antigravity, Zed, Open Interpreter, and Codex
- **IDE extension scanning** for VS Code and Cursor (with publisher, version, and install date)
- **Node.js package scanning** for npm, yarn, pnpm, and bun (opt-in in community mode)
- CLI flags: `--pretty`, `--json`, `--html FILE`, `--verbose`, `--enable-npm-scan`, `--color=WHEN`
- Documentation: community mode guide, enterprise mode guide, MCP audit guide, adding detections guide, reading scan results guide
- GitHub issue templates for bugs, feature requests, and new detections
- ShellCheck CI workflow with Harden-Runner

### Changed

- Enterprise config variables are now clearly labeled and placed below the community-facing header
- Progress messages suppressed by default in community mode (enable with `--verbose`)
- Node.js scanning off by default in community mode (enable with `--enable-npm-scan`)

### Enterprise (unchanged from v1.8.1)

- `install`, `uninstall`, and `send-telemetry` commands
- Launchd scheduling (LaunchDaemon for root, LaunchAgent for user)
- S3 presigned URL upload with backend notification
- Execution log capture and base64 encoding
- Instance locking to prevent concurrent runs

[1.20.0]: https://github.com/step-security/dev-machine-guard/compare/v1.19.1...v1.20.0
[1.19.1]: https://github.com/step-security/dev-machine-guard/compare/v1.19.0...v1.19.1
[1.19.0]: https://github.com/step-security/dev-machine-guard/compare/v1.18.1...v1.19.0
[1.18.1]: https://github.com/step-security/dev-machine-guard/compare/v1.18.0...v1.18.1
[1.18.0]: https://github.com/step-security/dev-machine-guard/compare/v1.17.0...v1.18.0
[1.17.0]: https://github.com/step-security/dev-machine-guard/compare/v1.16.0...v1.17.0
[1.16.0]: https://github.com/step-security/dev-machine-guard/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/step-security/dev-machine-guard/compare/v1.14.0...v1.15.0
[1.14.0]: https://github.com/step-security/dev-machine-guard/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/step-security/dev-machine-guard/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/step-security/dev-machine-guard/compare/v1.11.7...v1.12.0
[1.11.7]: https://github.com/step-security/dev-machine-guard/compare/v1.11.6...v1.11.7
[1.11.6]: https://github.com/step-security/dev-machine-guard/compare/v1.11.5...v1.11.6
[1.11.5]: https://github.com/step-security/dev-machine-guard/compare/v1.11.4...v1.11.5
[1.11.4]: https://github.com/step-security/dev-machine-guard/compare/v1.11.3...v1.11.4
[1.11.3]: https://github.com/step-security/dev-machine-guard/compare/v1.11.1...v1.11.3
[1.11.1]: https://github.com/step-security/dev-machine-guard/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/step-security/dev-machine-guard/compare/v1.10.2...v1.11.0
[1.10.2]: https://github.com/step-security/dev-machine-guard/compare/v1.10.1...v1.10.2
[1.10.1]: https://github.com/step-security/dev-machine-guard/compare/v1.10.0...v1.10.1
[1.10.0]: https://github.com/step-security/dev-machine-guard/compare/v1.9.2...v1.10.0
[1.9.2]: https://github.com/step-security/dev-machine-guard/compare/v1.9.1...v1.9.2
[1.9.1]: https://github.com/step-security/dev-machine-guard/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/step-security/dev-machine-guard/compare/v1.8.2...v1.9.0
[1.8.2]: https://github.com/step-security/dev-machine-guard/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/step-security/dev-machine-guard/releases/tag/v1.8.1
