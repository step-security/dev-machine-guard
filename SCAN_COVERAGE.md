# StepSecurity Dev Machine Guard — Scan Coverage

This document catalogs everything Dev Machine Guard detects. Contributions to expand coverage are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

## IDEs & AI Desktop Apps

Detection uses platform-specific paths: `/Applications/*.app` then `~/Applications/*.app` on macOS, `%LOCALAPPDATA%`/`%PROGRAMFILES%` on Windows, `/opt`/`/usr/share`/`/snap` and `.desktop` file discovery on Linux. Version is extracted from the CLI binary (`--version`), `Info.plist` (macOS), `product-info.json` (JetBrains), `.eclipseproduct` (Eclipse), or the Windows Registry.

| Application            | Vendor             | macOS Detection                          | Windows Detection                                                | Linux Detection                          |
|------------------------|--------------------|------------------------------------------|------------------------------------------------------------------|------------------------------------------|
| Visual Studio Code     | Microsoft          | `/Applications/Visual Studio Code.app`   | `%PROGRAMFILES%\Microsoft VS Code`                               | `/usr/share/code`, `/snap/code`, LookPath |
| Cursor                 | Cursor             | `/Applications/Cursor.app`, `/Applications/Grok Build.app` | `%LOCALAPPDATA%\Programs\cursor`                                 | LookPath, `.desktop` files               |
| Windsurf               | Codeium            | `/Applications/Windsurf.app`, `/Applications/Devin.app` | `%LOCALAPPDATA%\Programs\Windsurf`, `%LOCALAPPDATA%\Programs\Devin` | `/usr/share/devin-desktop`, `/opt/Devin`, Windsurf install paths, LookPath and `.desktop` files |
| Antigravity            | Google             | `/Applications/Antigravity.app`          | `%LOCALAPPDATA%\Programs\Antigravity`                            | LookPath, `.desktop` files               |
| Kiro                   | Amazon             | `/Applications/Kiro.app`‡                | `%LOCALAPPDATA%\Programs\Kiro`‡                                  | `/usr/share/kiro`‡                              |
| Zed                    | Zed                | `/Applications/Zed.app`                  | `%LOCALAPPDATA%\Zed`                                             | LookPath, `.desktop` files               |
| Claude Desktop         | Anthropic          | `/Applications/Claude.app`               | `%LOCALAPPDATA%\Programs\Claude`                                 | LookPath, `.desktop` files               |
| Microsoft Copilot      | Microsoft          | `/Applications/Copilot.app`              | `%LOCALAPPDATA%\Programs\Copilot`                                | LookPath, `.desktop` files               |
| IntelliJ IDEA Ultimate | JetBrains          | `/Applications/IntelliJ IDEA.app`        | `%PROGRAMFILES%\JetBrains\IntelliJ IDEA <ver>`                  | `/opt/idea-IU-*`, LookPath              |
| IntelliJ IDEA CE       | JetBrains          | `/Applications/IntelliJ IDEA CE.app`     | `%PROGRAMFILES%\JetBrains\IntelliJ IDEA Community Edition <ver>` | `/opt/idea-IC-*`, LookPath              |
| PyCharm Professional   | JetBrains          | `/Applications/PyCharm.app`              | `%PROGRAMFILES%\JetBrains\PyCharm <ver>`                         | `/opt/pycharm-*`, LookPath              |
| PyCharm CE             | JetBrains          | `/Applications/PyCharm CE.app`           | `%PROGRAMFILES%\JetBrains\PyCharm Community Edition <ver>`       | `/opt/pycharm-community-*`, LookPath    |
| WebStorm               | JetBrains          | `/Applications/WebStorm.app`             | `%PROGRAMFILES%\JetBrains\WebStorm <ver>`                        | `/opt/webstorm-*`, LookPath             |
| GoLand                 | JetBrains          | `/Applications/GoLand.app`               | `%PROGRAMFILES%\JetBrains\GoLand <ver>`                          | `/opt/goland-*`, LookPath               |
| PhpStorm               | JetBrains          | `/Applications/PhpStorm.app`             | `%PROGRAMFILES%\JetBrains\PhpStorm <ver>`                        | `/opt/phpstorm-*`, LookPath             |
| CLion                  | JetBrains          | `/Applications/CLion.app`                | `%PROGRAMFILES%\JetBrains\CLion <ver>`                           | `/opt/clion-*`, LookPath                |
| Rider                  | JetBrains          | `/Applications/Rider.app`                | `%PROGRAMFILES%\JetBrains\JetBrains Rider <ver>`                | `/opt/rider-*`, LookPath                |
| RubyMine               | JetBrains          | `/Applications/RubyMine.app`             | `%PROGRAMFILES%\JetBrains\RubyMine <ver>`                       | `/opt/rubymine-*`, LookPath             |
| DataGrip               | JetBrains          | `/Applications/DataGrip.app`             | `%PROGRAMFILES%\JetBrains\DataGrip <ver>`                       | `/opt/datagrip-*`, LookPath             |
| Fleet                  | JetBrains          | `/Applications/Fleet.app`                | `%LOCALAPPDATA%\Programs\Fleet`                                  | LookPath, `.desktop` files               |
| Android Studio         | Google             | `/Applications/Android Studio.app`       | `%PROGRAMFILES%\Android\Android Studio`                          | `/opt/android-studio`, LookPath         |
| Eclipse IDE            | Eclipse Foundation | `/Applications/Eclipse.app`              | `%PROGRAMFILES%\eclipse`, `C:\eclipse`, `%USERPROFILE%\eclipse`  | LookPath, `.desktop` files               |

VS Code, Cursor, Windsurf, Antigravity and Kiro installations report an optional `settings` object. The scanner reads seven literal keys from the first existing user settings folder. They cover workspace trust, automatic tasks, extension updates, update delay, install cooldown, signature verification and app updates (`update.mode`). Devin precedes Windsurf, and Antigravity IDE precedes Antigravity. A file that cannot be read or parsed sets `unreadable`.

VS Code and Cursor also report `ExtensionsAutoUpdate`, `ExtensionsAutoUpdateDelay`, `UpdateMode` and `WorkspaceTrustEnabled` from managed preferences on macOS, the registry on Windows and the policy JSON file on Linux. Machine policy takes precedence per name. Settings and policy values are strings of up to 64 bytes. Local trusted folders come from the editor's trust record in global storage and, for VS Code, Devin and Kiro, shared storage. The scan replaces the user's home with `~`, drops paths over 512 bytes, and keeps up to 25 unique folders, shortest first.

JetBrains Windows paths use glob patterns to match version-numbered directories (e.g., `IntelliJ IDEA 2024.3.2`). On Linux, IDEs are also discovered via `.desktop` files in XDG directories (`~/.local/share/applications`, `/usr/share/applications`, etc.).

## AI CLI Tools

Detection is cross-platform — binaries are located via `$PATH` lookup and home-relative config directories.

| Tool                  | Vendor    | Binary Names                | Config Directories              |
|-----------------------|-----------|-----------------------------|---------------------------------|
| Claude Code           | Anthropic | `claude`                    | `~/.claude`                     |
| Codex                 | OpenAI    | `codex`                     | `~/.codex`                      |
| Gemini CLI            | Google    | `gemini`                    | `~/.gemini`                     |
| Kiro CLI              | Amazon    | `kiro-cli`, `kiro`, `q`§    | `~/.q`, `~/.kiro`, `~/.aws/q`  |
| GitHub Copilot CLI    | Microsoft | `copilot`, `gh-copilot`†    | `~/.config/github-copilot`, `~/.copilot` |
| Microsoft AI Shell    | Microsoft | `aish`, `ai`                | `~/.aish`                       |
| Aider                 | OpenSource| `aider`                     | `~/.aider`                      |
| OpenCode              | OpenSource| `opencode`                  | `~/.config/opencode`            |
| Cursor Agent          | Cursor    | `cursor-agent`              | `~/.cursor`                     |
| Pi                    | Earendil  | `pi`                        | `~/.pi/agent`                   |
| Factory Droid         | Factory   | `droid`                     | `~/.factory`                    |
| Amp                   | Sourcegraph| `amp`                      | `~/.config/amp`                 |
| Grok Build            | xAI       | `grok`                      | `~/.grok`                       |
| Kimi Code             | Moonshot  | `kimi`                      | `~/.kimi-code`                  |
| Muse Code             | Meta      | `muse`                      | `~/.config/muse`                |
| Hermes Agent          | Nous Research | `hermes`                | `~/AppData/Local/hermes`, `~/.hermes` |
| Oh My Pi              | Stencil   | `omp`                       | `~/.omp/agent`                  |

‡ Kiro IDE is detected only at those exact roots, and only when the root itself proves it is Kiro: macOS requires the bundle identifier `dev.kiro.desktop` in `Info.plist` (read in-process) plus the shipped CLI shim `Contents/Resources/app/bin/code`, with the version from `CFBundleShortVersionString`; Windows and Linux require `Kiro.exe` / `kiro` in the root plus `resources/app/package.json` naming `Kiro`, with the version from that manifest. A missing or malformed version is reported as `unknown`. Every path the resolver touches is first checked, component by component from the root down, for a symlink or junction before anything is followed; a link anywhere on it (the root, an intermediate directory, the metadata file, the binary) makes the install undetected rather than resolved. Also not detected: portable Linux trees reachable only through `$PATH` or `.desktop` files, Windows installs at custom paths, and installs known only from Windows Uninstall registry rows — that registry is never consulted for Kiro, since its DisplayName match is a substring and "Kiro" matches the "Kiro CLI" row. Nothing Kiro ships is ever launched.

§ Kiro CLI (reported as `amazon-q-cli`) is identified passively, per platform, and never launched — earlier releases ran every `kiro-cli`/`kiro`/`q` on `$PATH` with `--version` to read its banner. macOS: the candidate must resolve into `Kiro CLI.app/Contents/MacOS/kiro-cli` and the bundle's `Info.plist` must carry `com.amazon.codewhisperer` (read in-process); the version is `CFBundleShortVersionString`. Windows: the candidate must be `kiro-cli.exe` inside the `InstallPath` recorded at `HKCU\SOFTWARE\Kiro\CLI`, which also supplies `ProductVersion` (`2.21.1.0`-style) and is probed directly for non-default install locations; HKCU only, since scans run as the interactive user. Linux: either the `kiro-cli` dpkg package owns the binary (its version is reported), or the binary is `kiro-cli` with the installer's `kiro-cli-chat` and `kiro-cli-term` beside it (version `unknown`). The IDE's `kiro` launcher and the `q` shell wrapper are rejected. Not covered: the AppImage build, pre-rename Amazon Q layouts, and Windows installs whose key lives in another user's hive.

† `gh copilot` launches this same `@github/copilot` CLI, downloading it into gh's own data directory when it isn't already on `$PATH` — so that install never lands on `$PATH`. After the two binary names miss or fail verification, Copilot is also looked for at `~/.local/share/gh/copilot/copilot`, `~/.local/bin/copilot`, `~/AppData/Local/GitHub CLI/copilot/copilot`, `~/AppData/Local/Microsoft/WinGet/Links/copilot.exe`, `~/AppData/Roaming/npm/copilot.cmd`, and the `gh-copilot` extension directory under both `~/.local/share/gh/extensions` and `~/AppData/Local/GitHub CLI/extensions`. A non-default `$XDG_DATA_HOME` is not followed, and WinGet's hashed `Packages\GitHub.Copilot_<hash>\` payload directory is not globbed — only its `Links` shim. On macOS the Homebrew `copilot-cli` cask ships a quarantined binary that Gatekeeper rejects, so it is accepted statically from its exact `Caskroom/copilot-cli/<version>/copilot` layout with the cask version and is never launched; AWS's unrelated `Cellar/copilot-cli` formula and the VS Code extension shim get no such bypass and stay on the ordinary verification path.

Pi, Factory Droid, Amp, Grok Build, Kimi Code, Muse Code, Hermes Agent and Oh My Pi share their binary names with unrelated popular tools, so a `$PATH` hit alone does not report them — each is confirmed from an on-disk artifact (a package manifest, an installer anchor directory plus a corroborating sidecar, virtualenv or size floor, a Homebrew Cellar or cask root, a winget or pacman package entry), and is searched for in the common global-install prefixes (including mise's Oh My Pi install tree and the Homebrew `opt/` anchors of the Pi and Amp formulae, which catch installed-but-unlinked kegs) as well as on `$PATH`. Pi's Homebrew formula is identified from the package manifest at the fixed `libexec` path inside its keg: the `bin/pi` wrapper is never parsed, `libexec/bin/pi` is never followed, and a symlink anywhere on the manifest path rejects the keg. Amp's vendor `ampcode` formula is accepted from its exact `Cellar/ampcode/<version>/bin/amp` layout, while `Cellar/amp` remains the unrelated amp.rs editor. Of these eight, all but Factory Droid are never executed — macOS Gatekeeper prompts on their binaries — so their versions come from disk (a manifest, a versioned filename, a Python `dist-info` directory name, a Homebrew version segment) or are reported as `unknown`. Every winget-installed one reports `unknown`. No agent's config, auth, session or log files are read.

## General-Purpose AI Agents

Detection is cross-platform — home-relative paths and `$PATH` lookups work on macOS, Windows, and Linux.

| Agent                 | Vendor    | Detection Paths             |
|-----------------------|-----------|-----------------------------|
| OpenClaw              | OpenSource| `~/.openclaw`               |
| ClawdBot              | OpenSource| `~/.clawdbot`               |
| MoltBot               | OpenSource| `~/.moltbot`                |
| MoldBot               | OpenSource| `~/.moldbot`                |
| GPT-Engineer          | OpenSource| `~/.gpt-engineer`           |
| Claude Cowork         | Anthropic | Claude Desktop v0.7.0+      |

## AI Frameworks & Runtimes

Binaries are found via `$PATH` lookup (cross-platform). LM Studio is additionally detected as a GUI application.

| Framework             | Binary     | Notes                                                                           |
|-----------------------|------------|---------------------------------------------------------------------------------|
| Ollama                | `ollama`   | Checks if process is running                                                    |
| LocalAI               | `local-ai` | Checks if process is running                                                    |
| LM Studio             | `lm-studio`| GUI: `/Applications/LM Studio.app` then `~/Applications/LM Studio.app` (macOS), `%LOCALAPPDATA%\Programs\LM Studio` (Windows), `~/.local/share/LM Studio` or `/opt/LM Studio` (Linux). Never executed for its version |
| Text Generation WebUI | `textgen`  | Checks if process is running                                                    |

### Version probes never launch a desktop app

`lm-studio` names the desktop application's launcher, not a CLI (LM Studio's CLI is a
separate binary, `lms`). A packaged Electron app does not implement `--version`, so probing
it that way opens the app's window instead of printing a version. Its version therefore comes
only from on-disk metadata — the macOS bundle `Info.plist`, the Windows uninstall registry, or
on Linux the dpkg entry for the `.deb`, the snap manifest, or the version in an AppImage
filename — and reads `unknown` when none of those resolve. The tool is still reported as
installed either way.

This is also enforced generically: before any version probe execs a binary, the agent checks
whether it is a packaged Electron app's entry point, which is visible on disk
(`resources/app.asar` and the Chromium runtime sit beside the executable; a CLI shim's
directory holds neither). On macOS the equivalent check is Gatekeeper quarantine assessment.
A refused probe reports `unknown`. Only Electron apps are detected — a GTK or Qt application
on `$PATH` is not.

## MCP Configuration Sources

On Windows, `~` refers to the user's home directory (`%USERPROFILE%`). Claude Desktop uses a Windows-specific path via `%APPDATA%`.

| Source             | macOS / Linux Path                                               | Windows Path (if different)                    | Vendor    |
|--------------------|------------------------------------------------------------------|------------------------------------------------|-----------|
| Claude Desktop     | `~/Library/Application Support/Claude/claude_desktop_config.json`| `%APPDATA%/Claude/claude_desktop_config.json`  | Anthropic |
| Claude Code        | `~/.claude/settings.json`                                        | _(same)_                                       | Anthropic |
| Claude Code        | `~/.claude.json`, or the legacy `~/.claude/.config.json` (or `$CLAUDE_CONFIG_DIR/.config.json`) when it is not empty, as Claude Code itself chooses | _(same)_ | Anthropic |
| Cursor             | `~/.cursor/mcp.json`                                             | _(same)_                                       | Cursor    |
| Windsurf           | `~/.codeium/windsurf/mcp_config.json`                            | _(same)_                                       | Codeium   |
| Windsurf and Devin desktop | `~/Library/Application Support/{Windsurf,Devin}/User/mcp.json` on macOS, `~/.config/{Windsurf,Devin}/User/mcp.json` on Linux | `%APPDATA%/{Windsurf,Devin}/User/mcp.json` | Codeium |
| Kiro | `~/.kiro/settings/mcp.json` (top-level `mcpServers`, comments allowed) | _(same)_ | Amazon |
| Antigravity        | `~/.gemini/config/mcp_config.json` and the older `~/.gemini/antigravity/mcp_config.json` | _(same)_          | Google    |
| Gemini CLI         | `~/.gemini/settings.json` (`mcpServers`)                         | _(same)_                                       | Google    |
| Devin              | `~/.config/devin/mcp_config.json`                                | `%APPDATA%/devin/mcp_config.json`              | Cognition |
| Zed                | `~/.config/zed/settings.json`                                    | _(same)_                                       | Zed       |
| Open Interpreter   | `~/.openinterpreter/config.toml` (or `$INTERPRETER_HOME/config.toml`) | _(same)_                                  | OpenSource|
| Codex              | `~/.codex/config.toml`                                           | _(same)_                                       | OpenAI    |
| OpenCode           | `~/.config/opencode/opencode.json` (and `.jsonc`); OpenCode 2.x `mcp.servers` is sent in the 1.x `mcp` shape | _(same)_ | OpenCode  |
| OpenCode (project) | `opencode.json` / `opencode.jsonc` in a project directory        | _(same)_                                       | OpenCode  |
| Pi                 | `~/.pi/agent/mcp.json` (or `$PI_CODING_AGENT_DIR/mcp.json`)      | _(same)_                                       | Pi        |
| Pi (project)       | `.pi/mcp.json` in a project directory                            | _(same)_                                       | Pi        |

Both desktop MCP files count when a Devin migration leaves a Windsurf copy. Kiro workspace and power-provided servers are outside this inventory.

A file that starts with a UTF-8 byte order mark is read. A server entry that is not an object is skipped without dropping the other servers of its file. A server URL written as Gemini CLI's `httpUrl` or as Cline's nested `transport.url` is sent as `url`.

## MCP Sign-in Status

Enterprise uploads add `server_auth` to each MCP config entry and each plugin MCP component. It has one row per declared server: a `status` (`needs_auth`, `credential_saved`, `static_credential`, `not_applicable` or `unknown`) and an `evidence` code that names the file or rule that gave it. Only these codes are sent. No token, token length, hash or fingerprint leaves the agent. No client is run, no OS credential store is opened and no server is contacted. The status is not controlled by `scanners.credentials.enabled`.

| Client | What is read |
|---|---|
| Every source | The config itself: a credential header, a header helper, Codex `bearer_token_env_var` or a credential-named `env` key of a stdio server gives `static_credential`. A stdio server with none of these gives `not_applicable`. |
| Claude Code | `mcp-needs-auth-cache.json`; off macOS, also the `mcpOAuth` records of `.credentials.json` |
| Codex | `$CODEX_HOME/.credentials.json`, which Codex writes only when the OS credential store cannot be used |
| GitHub Copilot CLI | Registration, verifier and token files in `mcp-oauth-config/` |
| Pi | `mcp-auth.json` |
| OpenCode | `mcp-auth.json` and the MCP rows of the OpenCode databases |
| Cursor | MCP key names in the editor `state.vscdb`, and the CLI `~/.cursor/projects/*/mcp-auth.json` files |
| VS Code, Insiders, VSCodium | The provider list, grant rows and token key names in the `globalStorage/state.vscdb` beside the user `mcp.json` |
| mcp-remote | The token and client files for the wrapper's key in `~/.mcp-auth/mcp-remote-v1/` (or `MCP_REMOTE_CONFIG_DIR`) |
| Open Interpreter | `.credentials.json` in its root, the same format and rule as Codex |
| Gemini CLI | `~/.gemini/mcp-oauth-tokens.json` |
| Devin | The server's own token file in `~/.local/share/devin/mcp/oauth/` (`%APPDATA%\devin\mcp\oauth\` on Windows) |

Limits: Claude Code on macOS keeps sign-ins in the Keychain, so a server the needs-auth cache does not name reports `unknown`/`encrypted_store`. Codex and Open Interpreter use the OS credential store by default, and Antigravity always keeps sign-ins in an encrypted store, with the same result. A VS Code sign-in through a built-in provider (GitHub, Microsoft) reports `no_record`. A remote server of any other client reports `client_not_supported`. Editor databases under `~/Library` are opened by exact path only, and no other file in a macOS protected folder is read.

## AI Tool and MCP Credential Locations

The credential-location inventory reports which files hold credential material, with a count, the file's protection and its location. Values are parsed on the device and never sent. Two categories cover AI tools:

| Category | Sources |
|----------|---------|
| `ai_tools` | Claude Code and Anthropic config (`~/.claude`, `$CLAUDE_CONFIG_DIR`, `~/.claude.json`, `credentials/*.json` under the Anthropic config directory), Codex (`$CODEX_HOME` or `~/.codex`), OpenCode (data directory `auth.json` and databases, config directory `opencode.json`/`.jsonc`, `$OPENCODE_CONFIG`, `opencode.json`/`.jsonc` under `$OPENCODE_CONFIG_DIR`, `$OPENCODE_DB`), Pi (`auth.json`, `models.json`), Hermes Agent (each profile's `.env`, `config.yaml`, `auth.json` and the shared auth directory), Copilot CLI (`config.json`, `providers.json`, `$COPILOT_PROVIDERS_CONFIG`), Cursor (editor state databases), VS Code (`chatLanguageModels.json`) |
| `mcp_servers` | MCP declarations and OAuth state of the same tools (`.claude.json`, Codex `config.toml` and MCP OAuth files, OpenCode `mcp-auth.json` and MCP rows, Pi `mcp.json`/`mcp-auth.json`, Hermes `mcp_servers` and `mcp-tokens`, Copilot CLI `mcp-config.json`, `mcp-oauth-config` and `mcp-secrets`, Cursor `mcp.json` and MCP rows, VS Code `mcp.json` and cached MCP inputs), plus the shared project `.mcp.json` |

Project files (`.claude/settings.json`, `.codex/config.toml`, `opencode.json`, `.pi/mcp.json`, `.github/mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `*.code-workspace`, `.mcp.json`) come from the projects inside the home that the skills walk already lists; the inventory runs no walk of its own. Directory listings are bounded per directory and in total, editor and OpenCode databases are opened read-only with fixed queries and a read budget, and an encrypted store is reported as unsupported rather than decrypted.

When the tenant opts in, a finding for a recognized API key format (OpenAI, Anthropic, OpenRouter, GitHub personal access tokens) also carries a hint: the provider prefix with three more characters and the last four characters, grouped with an occurrence count and capped per finding and per scan. OAuth tokens, passwords and client secrets never produce a hint, except a GitHub OAuth access token in the GitHub CLI's hosts file (see [Credential classification](#credential-classification)). A hint can match more than one key, so it is never a unique identifier.

## AI Agent Skills
Dev Machine Guard inventories every installed **agent skill** — a directory containing a `SKILL.md` manifest — across Claude Code, Codex, OpenCode, Cursor, Gemini CLI, GitHub Copilot, Pi, Factory, Amp, Grok Build (`~/.grok/skills`, `.grok/skills`), Kimi Code (`~/.kimi-code/skills`, `.kimi-code/skills`), Muse Code (`~/.config/muse/skills`), Hermes Agent (`~/.hermes/skills` or `%LOCALAPPDATA%\hermes\skills`, `.hermes/skills`), Oh My Pi (`~/.omp/agent/skills`, `~/.omp/agent/managed-skills`, `.omp/skills`), Kiro (IDE and CLI, one shared root), Windsurf, Antigravity, OpenClaw, the cross-agent `~/.agents` convention, and skills installed via [skills.sh](https://skills.sh). It probes each agent's global, system, project, and plugin skill directories; skills.sh lock files add upstream provenance (joined by symlink-resolved path). Detection is pure filesystem reads (no subprocesses), bounded by a 60-second budget and per-root caps.

Roots added for the Kiro/Windsurf/Antigravity/OpenClaw conventions: `~/.kiro/skills` and `<project>/.kiro/skills`; `~/.codeium/windsurf/skills`, `<project>/.windsurf/skills`, and the managed root (`/Library/Application Support/Windsurf/skills`, `/etc/windsurf/skills`, `%ProgramData%\Windsurf\skills`); `~/.gemini/config/skills` and `~/.gemini/antigravity/skills`; `~/.openclaw/skills` and the default `~/.openclaw/workspace/skills` (named `workspace-<agentId>` and relocated workspaces are not discovered); and `<project>/.codex/skills`. JetBrains AI Assistant's embedded-agent cache roots are not scanned. The singular `.agent/skills` roots keep their `factory_agent_*` source labels but are attributed to the shared agent, since Factory and Antigravity both read them.

A skill reached through several roots is one record: symlinks and, on Windows, the directory junctions skills.sh creates in place of symlinks are folded into the physical skill's record, with each linking root listed in `symlink_sources`. Linked skill targets are resolved component by component with `safepath`, guarding ancestor-link destinations before traversal; directory and metadata reads use its verified opens. Targets must stay within the scanned user's home, the declared skills root, or its project root. Unrelated external targets are skipped. This protects linked-skill access, not every scanner discovery path, and is not a scanner-wide no-prompt guarantee. On Windows, junction targets that name a volume by GUID, a `UNC\` path or a `\\server\share` are skipped; off Windows a target is taken literally, so no Windows spelling is applied to it. The Kiro CLI's bundle `Info.plist` and installer siblings are rejected when they are links rather than followed.

**Privacy: only metadata and a single SHA-256 hash of each `SKILL.md` are collected — no other file is ever read, and file contents are never transmitted.** The file census (counts, sizes, timestamps) comes entirely from directory listings and `stat`. For skills installed from a local path, the on-disk source path is never serialized — only the skill's alias.

Per skill, the scan records identity and frontmatter (name, description, version, license, allowed tools), capability flags (load-time shell execution, hooks, plugin manifest, subagent context), a stat-only file census, the `SKILL.md` hash, and — when lock-managed — upstream provenance.

## Agent Plugins, Commands and Recorded Skill Use

Claude Code, Claude Desktop, Codex, GitHub Copilot and Pi plugin inventory runs in its own `agent_plugins_scan` phase after `agent_skills_scan`, with no feature gate. Standalone commands and recorded usage remain in the skills phase. Both phases reuse project discovery and parsed definitions, with separate deadlines and progress. Plugin collection reads native registration/configuration, selected materialized payloads and manifests. Installed, files present, configured enabled and effective enabled are separate observations; an unavailable value remains unknown. An old cache directory alone is not an installation.

- **Claude Code:** scoped version-2 installation records, registered and settings-declared catalogs, visible seed roots, manifest-bearing skill directories and synced payloads. Local directory and file catalogs use the original source folder. Skills, legacy commands, MCP servers, agents, hooks, LSP servers and declared apps retain their supplying plugin. Directories named by `CLAUDE_CODE_PLUGIN_DIRS` in user settings (`@inline`, including a folder of plugins) and session mods under `dev-mods/<session>/<mod>` (`@skills-dir`, newest 200 sessions, 50 mods) are installations. A hooks file's `modules` entries (mods) are reported per hook component with path, size and SHA-256 of the entry file; the module is never executed or parsed. A plugin with a mod also lists its code files (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.mts`, `.cts`; `node_modules` included, `.git` and `.claude-plugin/types` left out, symlinks not followed, six folders deep) with path, size and SHA-256, and `code_files_digest` over the list when it is complete. `code_files_status` is `complete`, `limit_exceeded`, or `partial` when a folder was too deep or could not be listed, time ran out, or a code file was a cloud placeholder, not a regular file or unreadable.
- **Claude Desktop:** plugins added to the Claude account and downloaded by Claude Desktop into its own data folder (`~/Library/Application Support/Claude` on macOS, `%APPDATA%\Claude` on Windows, `~/.config/Claude` on Linux), under `local-agent-mode-sessions/<user>/<org>/rpm`. Each plugin is an account installation identified by its catalog id from `rpm/manifest.json`; a folder without an entry there is skipped. Installed and enabled come from the list the app loads (`plugin-list/<user>/<org>/plugins.json`): a folder the list does not name is a plugin removed from the account and not yet cleaned up, reported as not installed. Components are read as for Claude Code and attributed to Claude Desktop; plugin MCP servers use the `claude_desktop_plugin` config source, and remote ones report sign-in status `unknown` because Claude Desktop signs them in at the account level. Anthropic's built-in skills bundle, plugins loaded from a local folder and copies inside Cowork sessions are not inventoried.
- **Codex:** configured local/Git marketplaces, personal and discovered-project catalogs, selected versioned store payloads and recognized account markers. Portable manifests take precedence over compatible manifests. Portable skills and MCP roots are fixed; supported apps/hooks remain descriptive metadata. Account effective enablement remains unknown.
- **GitHub Copilot:** CLI and standalone-app recorded installations and selected live directory-marketplace payloads, including disabled selections. VS Code and Insiders use separate installed receipts and user/profile/project `chat.pluginLocations` registrations. Collects skills, custom agents, commands, rules, hooks, LSP declarations and shared/agent MCP declarations. Portable 1.0/1.1 and native legacy manifests use their own precedence; editor component selection follows its own defaults and settings. User `mcp-config.json` and discovered-project `.mcp.json`/`.github/mcp.json` retain sanitized standalone declarations. Runtime activation, credentials and usage are outside this extension. Native editor Disable/Enable state stored in SQLite is not read; JSON registration preferences do not prove effective activation. Editor versions remain unknown rather than inheriting the CLI version. Root-only skill fallback and path-valued MCP declarations follow pinned native fixtures. Unavailable or unverified catalog evidence remains incomplete.
- **Pi:** packages (npm, Git and local) and saved extension paths from the user `settings.json` and discovered-project `.pi/settings.json`, plus extensions auto-discovered in `extensions/` directories. Installed payloads are resolved under the agent root (`npm/node_modules`, `git/<host>/<path>`) without running npm or Git; a configured package with no payload is reported as not installed. Collects extensions, skills (including root-level markdown skills), prompt templates and themes, following Pi's manifest, convention-directory, ignore-file and filter rules, with saved per-resource enablement for each scope. Filters starting with `~` are evaluated only when the installed Pi version is known to be 1.2 or newer. Built-in extensions are skipped. Project settings are reported as configuration whether or not Pi trusts the project. Pi's `mcp.json` files keep each server's sanitized command, args, URL and `enabled` flag; entries that only override another server are dropped, and entries Pi itself rejects are kept because extensions such as pi-mcp-adapter read the same file. Sessions, `auth.json` and logs are not read; `mcp-auth.json` is read only for the [MCP sign-in status](#mcp-sign-in-status).
- **Standalone Claude commands:** user and discovered-project `commands/**/*.md` files retain their own paths and raw-byte hashes, independently of ordinary `SKILL.md` definitions.
- **Recorded skill use:** Claude's `skillUsage` keys, cumulative counts (including zero) and native millisecond timestamps. Selected snapshots are attached to uniquely matching standalone or plugin definitions, including shared skills exposed through Claude symlinks. Ambiguous and unavailable usage is not zero; aliases and installation scopes are not summed. Unmatched counters are not uploaded separately.

The collector never executes plugins, hooks, scripts, agent CLIs or network requests. MCP content uses the existing field allowlist and redaction. Plugin metadata and definition hashes are reported; instruction bodies, commands, credentials and complete settings files are not uploaded. Plugin-owned and stale-cache MCP declarations are excluded from ordinary MCP results, while unrelated MCP configurations retain existing coverage.

Reads are guarded and bounded: 5 MiB metadata, 1 MiB definitions, 1,024 plugin observations, 4,096 components, 2,000 new parsed definitions and hashed modules (5 MiB each, 8 per hooks file), mod code files (256 files and 8 MiB per plugin, 2,000 per scan, 5 MiB each), 10,000 inspected native usage counters and an 8 MiB plugin envelope. Malformed, unreadable, unsupported or truncated scopes report incomplete coverage independently. `CLAUDE_CODE_PLUGIN_DIRS` set in the process environment or a non-user settings layer, `--plugin-dir` and `--plugin-url` sessions, SDK-supplied plugins and built-in mods are not inventoried, and a listed mod is not proof it loaded. Visible `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_PLUGIN_CACHE_DIR`, `CLAUDE_CODE_PLUGIN_SEED_DIR`, `CODEX_HOME`, `COPILOT_HOME`, independent `COPILOT_CACHE_HOME` and `PI_CODING_AGENT_DIR` overrides are respected (`PI_CODING_AGENT_DIR` also moves the Pi user skills root); overrides hidden from the scanning process cannot be discovered. Project presence does not prove session trust or activation. Native Windows project-plugin activation and account-synced delivery lifecycle remain outside the completed fixture validation.

## AI Agent Configuration

The `agent_config_scan` phase runs after `agent_skills_scan` and reports, per AI coding agent, every settings source found on the device with its allowlisted posture, command and traffic settings and the hooks declared in it. It reports file contents only: it does not decide whether a hook runs, whether a project is trusted, or which of several values the agent applies.

Projects come from their own list of up to 2,000 folders, which never changes the skills and plugins results. Folders the home walk finds with agent settings, hook or rules files come first (`.claude/settings*.json`, `.codex/{hooks.json,config.toml}` or a `.codex/rules` folder, `.cursor/{hooks,cli,permissions,sandbox}.json`, `.gemini/settings.json`, `.github/hooks/`, `.github/copilot/`, `.windsurf/hooks.json` and `.devin/{hooks.v1,hooks,config,config.local}.json`; a symlinked settings file counts, a symlinked folder does not), up to 2,000 of them; the Claude project registry and the other discovered project roots follow. The Claude project registry is the file Claude Code itself uses: `~/.claude.json`, or a non-empty `.config.json` in the Claude config folder. `projects_found` counts the folders before the cap and `projects_scanned` the folders read.

| Agent | Managed | User | Project |
| --- | --- | --- | --- |
| Claude Code | `managed-settings.json` and `managed-settings.d/*.json`; macOS profile `com.anthropic.claudecode`; registry `HKLM`/`HKCU\SOFTWARE\Policies\ClaudeCode` value `Settings` | `settings.json` (`CLAUDE_CONFIG_DIR` respected) | `.claude/settings.json`, `.claude/settings.local.json` |
| Codex | system `config.toml`, `requirements.toml`, `hooks.json` and `rules/*.rules`; macOS profile `com.openai.codex` key `requirements_toml_base64`; the local file named by `HKLM\SOFTWARE\Policies\OpenAI\Codex` value `RequirementsPath` | `config.toml` (keys, `[hooks]`, `notify`), `hooks.json` and `rules/*.rules` (`CODEX_HOME` respected) | `.codex/config.toml`, `.codex/hooks.json`, `.codex/rules/*.rules` |
| GitHub Copilot | `managed-settings.json`, `policy.d/*.json`; macOS profile `com.github.copilot`; registry `HKLM\SOFTWARE\Policies\GitHubCopilot`; VS Code policies `ChatToolsAutoApprove` and `ChatHooks` (`/etc/vscode/policy.json`, macOS profile `com.microsoft.VSCode`, `HKLM\Software\Policies\Microsoft\VSCode`) | `settings.json` and `hooks/*.json` (`COPILOT_HOME` respected); VS Code and Insiders user and profile `settings.json` | `.github/hooks/*.json`, `.github/copilot/settings*.json` |
| Cursor | `hooks.json` in the system folder | `~/.cursor/{hooks,cli-config,permissions,sandbox}.json` | `.cursor/{hooks,cli,permissions,sandbox}.json` |
| Gemini CLI | system `settings.json` and `policies/*.toml` beside it | `~/.gemini/settings.json` and `~/.gemini/policies/*.toml` | `.gemini/settings.json` |
| Windsurf and Devin | `hooks.json` under `/Library/Application Support/{Windsurf,Devin}` on macOS, `/etc/{windsurf,devin}` on Linux, or `%ProgramData%/{Windsurf,Devin}` on Windows | `~/.codeium/windsurf/hooks.json` and the `hooks` key in `~/.config/devin/config.json` (`%APPDATA%/devin/config.json` on Windows) | `.windsurf/hooks.json`, `.devin/{hooks.v1,hooks,config,config.local}.json` |

Both project hook files count when both exist.

macOS profiles are read machine-wide and for the console user; the per-user file is reported under `/Library/Managed Preferences/~/`.

**Posture settings:** Claude permission mode, allow/deny rules, bypass and sandbox switches, hook and managed-only switches, the HTTP hook URL and environment allowlists, `managedSourcesBehavior` and the cloud provider switches in `env`; Codex `approval_policy`, `approvals_reviewer`, `sandbox_mode`, `default_permissions`, `allow_managed_hooks_only`, `features.hooks`; Copilot permission mode and rules, sandbox, bypass and hook switches and the VS Code chat auto-approve, default approvals, permission, terminal auto-approve, sandbox and hook settings; Cursor approval mode, permission rules, sandbox mode, terminal allowlist, auto-run and Bedrock switch; Gemini approval mode, allowed and core tools, sandbox, hooks switch and policy paths. Codex `[profiles.*]` keys are not read.

**Traffic settings:** Claude base URLs, proxies, the OTLP endpoint and `NODE_EXTRA_CA_CERTS` in `env`; Codex `openai_base_url`, `chatgpt_base_url` and each `model_providers.<id>.base_url`; Copilot `proxyUrl`, the sandbox proxy URL and, from managed sources only, `copilotInferenceUrl`; Gemini `telemetry.otlpEndpoint`. A URL loses user info, query and fragment, and a URL that cannot be cleaned safely is sent as `unparseable`. `NODE_TLS_REJECT_UNAUTHORIZED` is sent only when it is `0`. Header and token keys (`ANTHROPIC_CUSTOM_HEADERS`, `OTEL_EXPORTER_OTLP_HEADERS`, `ANTHROPIC_AUTH_TOKEN`, Gemini `telemetry.otlpHeaders`) are sent as `present`, never with their value. Values are reported as written, not as in effect.

**Command settings** are sent in `hooks` with `kind` `command_setting` and the key as the event: Claude `apiKeyHelper`, the AWS and GCP auth helpers, `otelHeadersHelper`, `statusLine.command`, `fileSuggestion.command`, `processWrapper`, the ripgrep command, the shell, shell prefix, process wrapper and env file in `env`, and, from managed sources only, `policyHelper.path`, `sandbox.bwrapPath` and `sandbox.socatPath`; Codex `notify`, `otel.headers_helper`, each MCP server's `http_headers_helper` and each model provider's `auth.command`; Copilot `statusLine.command` and `telemetry.headersProvider`; Cursor `statusLine.command` and `awsAuthRefresh`; Gemini `tools.discoveryCommand`, `tools.callCommand` and `mcp.serverCommand`.

**Hooks** (`kind` `hook`) report their event and matcher (home folder shown as `~` and secrets redacted, like permission rules), handler type and command text (URL for HTTP hooks, `server/tool` for MCP tool hooks, prompt for prompt and agent hooks). A handler with a `command` and an `args` array is shown as one quoted command line.

**Scripts:** for each command hook and command setting, the scan finds the script the command runs and sends its path, size, SHA-256 and a `script_status` (`hashed`, `missing`, `too_large`, `not_regular_file`, `outside_allowed_roots`, `unreadable`). The script is the first word of the command, or the script after an interpreter such as `sh`, `bash`, `python`, `node`, `pwsh`, `ruby` or `perl`. Inline code (`-c`, `-e`, `-Command`), commands that chain or pipe (`;`, `&&`, `||`, `|`, `$(`, backticks) and a bare program name found on `PATH` have no script. A script named in a user or project source is read only inside the home folder and the scanned project and search folders; a script named in a managed source is read from its own folder. A script is never run, and no file under a macOS protected folder is opened.

**Rules files:** each Codex `.rules` file (regular files only, hidden ones included) and Gemini policy `.toml` file is one source with its SHA-256 as `rules_sha256` or `policy_sha256`. A file that is too large or cannot be read is sent with the key and no value.

**Source details:** a project source carries its `project_path` and, when the project is a git repository, the `origin` remote as `git_remote_url` (user info, query and fragment removed; `git@` is kept only in the `git@host:path` form; worktrees and submodules report their own remote). File and macOS profile sources carry `source_modified_at`; registry sources do not.

**Privacy:** the home folder is replaced with `~` in every path, value and command; secrets are redacted before anything is hashed or sent; URLs, HTTP hook URLs included, lose user info, query and fragment. Only the listed `env` entries are read; header values, tokens, timeouts and trust state are never sent. A source that cannot be read is sent with `state` `unreadable` for every scope. A readable project or VS Code source is sent only when it holds a listed key or hook, and a managed Claude document with no key (`{}`) is not a source.

**Bounds per agent:** 250 sources, 100 `hooks` entries (hooks and command settings together), 50 values per key, 256-byte values and command text (the hash covers the full redacted text), 1,024-byte paths, 512-byte remotes and 128 KiB of JSON. Project sources with no `hooks` entry are dropped first. Up to 500 scripts and rules files are hashed per scan, 5 MiB each. A cut sets `partial_scan` with its reasons in `partial_scan_reasons`:

| Reason | Cause |
| --- | --- |
| `project_limit` | The project list was cut: 2,000 walk folders, 2,000 projects, the walk's folder cap or a search folder that could not be listed. |
| `size_limit` | A source or hook was dropped by the source, hook or JSON bound. |
| `time_limit` | The 30-second read budget ran out before the agent's reads finished. |

More than 50 values set `values_cut` on that setting only, and a shortened string sets nothing. The managed and user sources of every agent are read first, then project sources agent by agent in the order Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot and Windsurf. An agent with `partial_scan` is sent even when it was not detected, so a cut is not read as a removal. Managed and user sources are never dropped by these bounds, so on their own they can exceed 250 sources or 128 KiB; the backend applies its own caps. The section is left out when the project list could not be built, the scanned user's environment could not be read or the phase deadline passed, so stored sources are kept; a device where that environment can never be read reports no agent configuration.

Not covered: Copilot policy subkeys under `HKLM\Software\Policies\GitHub\Copilot`, Codex `config_toml_base64` and `managed_config.toml`, VS Code `HKCU` policy, the Insiders policy domain and project `.vscode/settings.json`, Gemini system settings path overrides and `system-defaults.json`, Cursor `$XDG_CONFIG_HOME/cursor/cli-config.json`, and a VS Code `settings.json` that links into a macOS protected folder (such as `~/Documents`) or outside the home folder, which is skipped so the scan never triggers a permission prompt.

## IDE Extensions & Plugins

### VS Code-Family Extensions

Extension directories are cross-platform (`~` is the user's home directory on all platforms). Extensions are parsed from directory names in `publisher.name-version` format. Obsolete extensions (listed in `.obsolete`) are excluded.

| IDE          | Extensions Directory              |
|--------------|-----------------------------------|
| VS Code      | `~/.vscode/extensions`            |
| Cursor       | `~/.cursor/extensions`            |
| Windsurf     | `~/.devin/extensions`, then `~/.windsurf/extensions` |
| Antigravity  | `~/.antigravity-ide/extensions`, then `~/.antigravity/extensions` |
| Kiro         | `~/.kiro/extensions` |

For IDEs with two paths, the first existing directory wins, including an empty directory.

Each extension entry includes: ID, name, version, publisher, install date, and IDE type.

### JetBrains Plugins

JetBrains plugin detection reads `product-info.json` from the IDE install path to resolve the `dataDirectoryName` (e.g., `GoLand2025.1`), then scans user-installed plugins. Plugin metadata is extracted from `META-INF/plugin.xml` (or from JAR files in the `lib/` directory).

| Platform | User Plugin Config Path                                          |
|----------|------------------------------------------------------------------|
| macOS    | `~/Library/Application Support/JetBrains/<dataDir>/plugins/`     |
| Windows  | `%APPDATA%\JetBrains\<dataDir>\plugins\`                        |
| Linux    | `$XDG_DATA_HOME/JetBrains/<dataDir>/` if `XDG_DATA_HOME` is absolute, otherwise `~/.local/share/JetBrains/<dataDir>/`                         |

Android Studio uses the same mechanism with a different config path: `~/Library/Application Support/Google/AndroidStudio*/plugins/` (macOS), `%APPDATA%\Google\AndroidStudio*\plugins\` (Windows).

Only user-installed plugins are reported by default. Use `--include-bundled-plugins` to include bundled plugins.

### Eclipse Plugins

| Platform | Detection Method                                                                |
|----------|---------------------------------------------------------------------------------|
| macOS    | Scans `features/` and `dropins/` within the Eclipse app bundle                  |
| Windows  | Multi-stage: detected IDE paths, well-known paths, registry, drive letter probes; validates with `.ini` + `plugins/` + `configuration/`; uses p2 director and `bundles.info` for feature lists |

Plugins are classified as `bundled`, `marketplace`, or `dropins` based on their location and bundle ID prefix.

### Xcode Extensions (macOS only)

Discovered via `pluginkit -mAD -p com.apple.dt.Xcode.extension.source-editor`. Returns bundle ID, version, and publisher for Xcode Source Editor extensions.

## Browser Extensions

Extensions are read from the browsers' own state files under the logged-in user's home directory. On Linux, Firefox is also scanned under its snap and flatpak roots, and Edge under its flatpak root. A browser installed anywhere other than the paths below, including under a packaging not listed here or with a custom data directory, is reported as not present.

| Browser        | Engine   | macOS                                          | Windows                                  | Linux                   |
|----------------|----------|------------------------------------------------|------------------------------------------|-------------------------|
| Google Chrome  | Chromium | `~/Library/Application Support/Google/Chrome`   | `%LOCALAPPDATA%\Google\Chrome\User Data`  | `~/.config/google-chrome` |
| Microsoft Edge | Chromium | `~/Library/Application Support/Microsoft Edge`  | `%LOCALAPPDATA%\Microsoft\Edge\User Data` | `~/.config/microsoft-edge` |
| Mozilla Firefox | Gecko   | `~/Library/Application Support/Firefox`         | `%APPDATA%\Mozilla\Firefox`               | `~/.mozilla/firefox`    |

Per extension, the scan records identity (id, name, version, manifest version), enabled state and why it is disabled, where it was installed from, its store and listing status, signature state, and the permissions the browser is currently honouring for it.

**Privacy: only these state files are read. Browsing history, cookies, saved passwords, page content, and profile names are never collected.** No browser is launched and no extension store is contacted.

## Node.js Package Scanning (Optional)

| Package Manager | Global Packages | Project Packages              |
|-----------------|-----------------|-------------------------------|
| npm             | `npm list -g`   | `npm ls --json` per project   |
| yarn            | `yarn global list` | `yarn list --json` per project |
| pnpm            | `pnpm list -g`  | `pnpm ls --json` per project  |
| bun             | N/A             | `bun pm ls` per project       |

Node.js scanning is **off by default** in community mode (it can be slow). Enable with `--enable-npm-scan`.

**Projects inside dev containers are covered on macOS.** Container runtimes (OrbStack, Docker Desktop, Colima) expose the guest filesystem through a mount under `$HOME` — `~/OrbStack`, for example — so a project living inside a running container is walked like any other. macOS classifies those mounts as *network volumes* and gates the first access behind a TCC prompt; the agent walks them anyway, because that inventory is not reachable any other way. Fleets that would rather not see the prompt turn the walk off with `include_network_volumes: false`, or pre-approve it via PPPC — see [macos-tcc-permissions.md](docs/macos-tcc-permissions.md).

## Homebrew Package Scanning (Optional)

Homebrew scanning detects installed formulae and casks with rich metadata. Enable with `--enable-brew-scan`.

| Data           | Source                                          |
|----------------|-------------------------------------------------|
| Formulae       | Check the Cellar reported by `brew --cellar` for installed kegs, including formulae whose recipes no longer load. If the command fails, use the launcher prefix. Use `brew list --formula --versions` when the directory listing is incomplete. Read metadata from `brew info --json=v2 --installed` and the selected keg's `INSTALL_RECEIPT.json` as needed. |
| Casks          | `brew info --json=v2 --installed` (preferred), fallback to `INSTALL_RECEIPT.json` in Caskroom |

**Metadata per package:** name, version, tap (source), description, license, homepage, install time, installed-as-dependency and installed-on-request flags (formulae), deprecated flag, poured-from-bottle flag, auto-updates (casks).

Each formula is reported once, at its linked keg, else the keg its `opt` link names, else the newest keg Homebrew lists. If either listing is incomplete, enterprise telemetry sends no raw Homebrew scans for that run, so the server keeps the stored packages.

## Python Package Scanning (Optional)

Python scanning detects installed packages and project virtual environments. Enable with `--enable-python-scan`. **No Python interpreter or package manager is executed** — packages are read from on-disk install metadata (`*.dist-info/METADATA` and `*.egg-info/PKG-INFO`, per PEP 376/627), so scanning never triggers a macOS install prompt. (The pre-1.13 command-based path is still available via `--legacy-python-scan` / `use_legacy_python_scan`.)

### Global / system packages

Discovered by walking a bounded set of Python **install trees** and recognizing package metadata anywhere beneath them. This is **independent of `search_dirs`**:

- **Frameworks (macOS):** Command Line Tools, Xcode, and python.org (`/Library/Frameworks/Python*.framework/…`). The `/usr/bin/python3` wrapper does not resolve into these, so they are found structurally.
- **Homebrew:** `/opt/homebrew/lib/python*`, `/opt/homebrew/Cellar/python*`.
- **System:** `/usr/local/lib/python*`; Linux `/usr/lib/python*`, `/usr/lib64/python*`.
- **Version managers:** pyenv, asdf, uv, rye, conda/mamba (base + named envs), pipx. Conda environments are also inventoried as Conda packages, independently of their Python metadata; see [Conda Packages](#conda-packages).
- **User site:** `~/.local/lib/python*`, and `~/Library/Python/*` on macOS.

### Project virtual environments

Discovered by scanning the **search directories** for virtual environments (`pyvenv.cfg`) and reading each venv's installed metadata. The default search directory is the user's **`$HOME`**; override with `--search-dirs` or the `search_dirs` config key.

### Coverage and limitations

**Covered by default:** global installs in the trees above (regardless of `search_dirs`), and project venvs anywhere under `$HOME` that is not TCC-protected.

**Not covered by default:**

- **TCC-protected user directories** — the project/venv walk skips `~/Documents`, `~/Desktop`, `~/Downloads`, and `~/Library` to avoid macOS permission prompts. (The macOS global user-site `~/Library/Python/*` is the exception: it is scanned as its own explicit global root, so global user-site packages are still covered.) A **project virtual environment** kept under one of these directories is missed unless `include_tcc_protected: true` is set **and** the agent has Full Disk Access (see [macos-tcc-permissions.md](docs/macos-tcc-permissions.md)).
- **Locations outside `$HOME`** — e.g. `/opt`, `/srv`, `/data`, `/Users/Shared`, or a separate repos volume. Add them via `search_dirs`.
- **macOS network volumes when a fleet opts out** — venvs under a container-runtime mount (`~/OrbStack`, Docker Desktop / Colima shares) *are* covered by default; they're missed only where an admin set `include_network_volumes: false` to suppress the TCC prompt. The mounts given up are named in the run's warning log.
- **Global interpreters at non-standard prefixes** not under any tree listed above. Add the prefix (or a parent) via `search_dirs`.

The set of global install roots scanned is logged once per scan at info level (full paths at debug), so field logs show exactly where the agent looked.

## Go Modules

Enterprise telemetry reports Go module evidence for the logged-in developer as two sections, `go_inventory` and `go_config_audit`. Everything is read statically: **no `go` command, shell, or network call is ever run**, and a root or service account is never scanned in the developer's place.

| Evidence | Source |
|----------|--------|
| Project declarations | `go.mod` files found under the search directories: module path, `go`/`toolchain`, requirements (direct and `// indirect`), replacements, exclusions, `tool` directives. Declarations, not the selected build list. |
| Alternate manifest | An absolute `-modfile` from `GOFLAGS`, read alongside the default `go.mod`. |
| Workspaces | `go.work` members and replacements; a member links to a project only when its `go.mod` was discovered inside the search directories. |
| Vendored modules | `vendor/modules.txt`, counted only when a package directory exists on disk. |
| Module cache | `GOMODCACHE` (default `~/go/pkg/mod`): extracted `module@version` directories and `cache/download` archives, never unpacked. |
| Installed tools | Executables directly in `GOBIN` (default `~/go/bin`), from their embedded Go build info. Build settings are never read. |
| Recorded checksums | `go.sum`, `go.work.sum`, the alternate `.sum`, cache `.ziphash`, and binary build info, attached only to modules already found above and marked `not_verified`. |
| Go configuration | The user `go/env` file, the verified process environment, and `GOROOT/go.env`: an allowlist of module-security settings (`GOPROXY`, `GOSUMDB`, `GOPRIVATE`, `GONOPROXY`, `GONOSUMDB`, `GOINSECURE`, `GOVCS`, `GOAUTH`, `GOFLAGS`, paths), with findings `go-001`…`go-006`. |

**Scope.** Only the developer's home and the configured search directories are read. `node_modules`, `.git`, `.hg`, `.svn`, `vendor` next to a manifest, and the module cache are not walked as projects, and directory symlinks are not followed. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped. The exact macOS default `~/Library/Application Support/go/env` file is read either way. The process environment counts only when the agent runs as the developer.

**Bounded.** Reads, directory listings, walk depth, record count and output size are capped. Any cap, refusal, or failure makes the affected source and section `partial` with a reason code, never silently incomplete.

**Privacy: URL credentials, query strings, and fragments are removed from proxy and checksum-database URLs on the device, `GOAUTH` arguments and non-module `GOFLAGS` are dropped, and non-allowlisted environment values, `.netrc` content, and build settings are never collected.**

## Rust Packages

Enterprise telemetry reports Rust package evidence managed by Cargo for the logged-in developer as two sections, `cargo_inventory` and `cargo_config_audit`. Everything is read statically: **no `cargo`, `rustc` or `git` command, shell, or network call is ever run**, and a root or service account is never scanned in the developer's place. Each evidence kind is reported separately; none of them means a package was compiled or executed.

| Evidence | Source |
|----------|--------|
| Declared requirements | `Cargo.toml` files found under the search directories: normal, dev, build and target-specific dependencies with aliases, requirement text, features, optional and explicit `default-features`, and registry, Git or path selectors. Workspace inheritance is applied; unused `workspace.dependencies` entries are not reported. |
| Workspaces | `[workspace]` members (literal paths and single-level globs), `exclude`, in-root path dependencies and explicit `package.workspace`. Membership that cannot be established is reported as `workspace_unresolved`. |
| Locked packages | `Cargo.lock` formats 1 to 4, once per workspace root, including a custom `resolver.lockfile-path`. Format 1 checksums, kept in `[metadata]`, are not read. Other formats are `unsupported_format`. Unused patches are not reported. |
| Cached packages | Every `registry/cache/<id>/*.crate` and `registry/src/<id>/<name>-<version>/` in the default `~/.cargo` and an effective `CARGO_HOME`, merged into one record per registry ID, name and version. Archives are never unpacked; only their `Cargo.toml` member is read when no extracted copy establishes the identity. |
| Git checkouts | Package manifests in `git/checkouts/<repo>/<rev>/`, with the full commit from the checkout's `.git/HEAD` when recorded. |
| Vendored packages | Packages in directories holding `.cargo-checksum.json`, found by the walk or configured as `source.<name>.directory`, and `.crate` archives in a configured `local-registry`. |
| Installed tools | `.crates.toml` receipts (enriched by `.crates2.json`) in each Cargo home, `install.root` and `CARGO_INSTALL_ROOT`, with each recorded bin checked by presence alone. |
| Recorded checksums | Lockfile and `.cargo-checksum.json` package SHA-256 values, marked `not_verified`. |
| Cargo configuration | `.cargo/config` and `.cargo/config.toml` of each project and its ancestors inside the search directories, the Cargo home config, included files, and the verified process environment: an allowlist of registry, source-replacement, network, install-root and lockfile-path settings, per invocation context, with findings `cargo-001`…`cargo-004`. Credentials files are checked for presence only. |

**Scope.** The home and configured search directories are walked; `.git`, `.hg`, `.svn`, `node_modules`, `target`, `.rustup` and Cargo's own `registry` and `git` directories are not walked as projects, and directory symlinks are not followed. Paths a manifest or config names exactly (workspace members, path dependencies, includes, lockfile paths, Cargo homes, install roots, configured source directories) are read as targeted files, one level deep for source directories. `.cargo` configs above the search directories are not probed, and a workspace root above them is not found. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped. The process environment counts only when the agent runs as the developer.

**Origins.** Registry cache directory names are opaque, so cached packages carry `cache_unknown` origin scoped to their Cargo home and cache ID. Git checkouts carry `git_unknown`, vendored and local-registry packages `vendor_unknown`, and a lockfile entry without a source that matches no single known manifest `local_unknown`, scoped to its lockfile.

**Bounded.** Reads, directory listings, walk depth, archive headers and decompressed bytes, config includes, record count and output size are capped. Any cap, refusal, or failure makes the affected source and section `partial` with a reason code, never silently incomplete.

**Privacy: URL credentials, query strings, and fragments are removed on the device, registry tokens are reported only as configured, custom credential providers are shown as `custom` with their arguments dropped, and non-allowlisted settings, credentials-file contents, and binary contents are never collected.**

## PHP Packages

Enterprise telemetry emits `composer_inventory` and `composer_config_audit` for the resolved developer. Collection is static: PHP, Composer, plugins, scripts and generated PHP metadata are never executed or parsed.

| Evidence | Source and meaning |
|---|---|
| Declared requirements | Root `composer.json` require/require-dev maps, preserving literal constraints. Platform requirements and dependency manifests inside vendor trees are excluded. |
| Locked packages | `composer.lock` packages/packages-dev snapshots, including transitive packages. A lock does not prove installation. |
| Installed packages | Composer 1 array or Composer 2 object `composer/installed.json` receipts. Package-directory presence is a separate guarded check; metapackages need no directory. |
| Global packages | Default and safely resolved custom Composer homes, using their own manifests and receipts. |
| Configuration | Selected global config, project manifests and verified process overrides, with allowlisted TLS, plugin, path, repository and policy settings. Auth files are checked for presence only. |

**Discovery.** Uses the existing selected search roots, including hidden projects, with protected-path and network-volume guards. Observed vendor/cache paths and known build/VCS directories are pruned. Absolute verified alternate manifests and custom vendor paths receive targeted reads. Orphan receipts have unknown project scope. Directory symlinks are not walked; referenced package paths are resolved through the guard. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped.

**Meaning.** Declared constraints, locked versions and installed versions remain independent when they disagree. Receipt presence does not verify package contents. A valid `dist.shasum` is recorded SHA-1 evidence, marked `not_verified`. Source and dist URLs are observed origins, never inferred registry identity. Missing package directories do not erase receipts.

**Limits and privacy.** Each JSON input is capped at 2 MiB; discovery at 100,000 entries per root and depth 128; inventory at 50,000 records; audit at 256 KiB; combined sections at 16 MiB. Failures and limits carry partial coverage. URL credentials, queries and fragments are removed before telemetry. Auth objects become presence flags; arbitrary config, headers, scripts and auth-file contents are not collected. Standalone caches, PHARs, copied PHP without supported receipts, historical shell overrides and `installed.php`-only metadata are outside v1 coverage. Native VM and live API acceptance is tracked separately from local parser tests.

## .NET Packages

Enterprise telemetry emits `nuget_inventory` and `nuget_config_audit` for the resolved developer. Collection is static: `dotnet`, `nuget`, MSBuild, credential providers, scripts and discovered binaries are never executed, and no feed is contacted.

| Evidence | Source and meaning |
|---|---|
| Declared requirements | `PackageReference`, `PackageDownload` and versioned `Sdk` items in `.csproj`/`.fsproj`/`.vbproj` files, with versions from the nearest `Directory.Packages.props` when central management applies; `packages.config` entries; `dotnet-tools.json` tools; `#:package`/`#:sdk` directives in file-based C# apps and `#r "nuget:"` in F# scripts. Conditional items are flagged. Build-time imports, property functions and `global.json` are not evaluated; a project that needs them is `partial`. |
| Locked packages | `packages.lock.json` formats 1–3, with the direct/transitive dependency type and recorded content hash. A lock does not prove a restore. |
| Restored packages | `project.assets.json` v3/v4 libraries and per-framework targets, including orphan assets whose project is unresolved. Each restored package is joined to the cache it was restored from for presence and origin; a `packages.config` package counts as restored only when its directory exists under the repository path. |
| Cached packages | `<id>/<version>/` entries in the global packages folder, configured fallback and custom folders: `.nuspec` identity (loose or read from the `.nupkg` without unpacking), `.nupkg.metadata` content hash and source, `.nupkg.sha512` archive hash. Missing markers or a mismatched identity are reported, never guessed. |
| Installed tools | Global tool store receipts, `DotnetToolSettings.xml` commands and shim presence; local manifests upgraded through the tool resolver cache. |
| Installed templates | The template engine `packages.json` receipt. |
| Binary dependencies | `*.deps.json` package libraries with their recorded hash, attributed to the owning project when one is found. |
| Configuration | Project and ancestor `NuGet.Config` files inside the search roots, user and additional user configs, machine-wide configs and the verified process environment, with allowlisted package source, mapping, fallback folder, path, proxy, TLS, signer, audit and lock settings per ambient and restore context, and findings `nuget-001`…`nuget-004`. Credentials and API keys are recorded as configured only. |

**Discovery.** Uses the selected search roots with protected-path and network-volume guards. VCS, `node_modules` and cache directories, conventional NuGet homes and directories holding `.nupkg` files are pruned from the project walk; `bin`/`obj` are walked so receipts are found by name. Directory symlinks are not followed. Paths named by configuration or restore metadata are resolved through the guard. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped.

**Meaning.** Declared, locked, restored and cached evidence stay independent when they disagree. Recorded SHA-512 values are reported as `recorded` and never verified. A feed origin comes only from a restore marker that names the source; everything else is `local` or `unknown`. Effective sources are not computed from `<clear/>` order.

**Limits and privacy.** Each metadata file is capped at 2 MiB and each `.nupkg` read at 32 MiB; discovery at 100,000 entries per root and depth 128; inventory at 50,000 records; audit at 256 KiB; combined sections at 16 MiB. Failures and limits carry partial coverage. URL credentials, queries and fragments are removed before telemetry; `ClearTextPassword`, `Password`, API keys and credential-provider arguments are never collected, and an environment-variable reference is not reported as a stored password. `project.json`, `.ridpackage.json`, `#i` script sources and `global.json` SDK resolution are outside v1 coverage.

## Ruby Packages

Enterprise telemetry emits `ruby_inventory` and `ruby_config_audit` for the resolved developer. Collection is static: `ruby`, `gem`, `bundle`, Git, plugins, binstubs, Gemfiles and gemspecs are never executed, and no source is contacted.

| Evidence | Source and meaning |
|---|---|
| Declared requirements | `gem` statements in `gems.rb` or `Gemfile` (with `eval_gemfile` and `gemspec` references) and dependency calls in project gemspecs, with literal requirements, groups, platforms and `source`/`git`/`path` origins. Only literal Ruby is read: a file with conditionals, interpolation, heredocs or other dynamic code is `unsupported_format`, and its lock is still read. |
| Locked packages | `Gemfile.lock`/`gems.locked` GEM, GIT and PATH specs with platform, Git revision, direct/transitive relation from `DEPENDENCIES` and recorded `CHECKSUMS` SHA-256 values. A lock no project selects is still reported, and its directory's project selection is `partial`. |
| Installed packages | `# stub:` headers of `specifications/*.gemspec` in each gem home, with package-directory presence; default gems (`specifications/default`) and Bundler Git checkouts. |
| Cached packages | Identity from `metadata.gz` (or `metadata`) inside `.gem` archives in gem-home caches, project `vendor/cache` and the Bundler user cache, without extracting files or decompressing `data.tar.gz`; serialized checkout gemspecs in `vendor/cache`. |
| Configuration | `GEMRC` files, `~/.gemrc` (or its XDG fallback), `/etc/gemrc` and interpreter `etc/gemrc` for RubyGems; process, global, project-local and manifest settings for Bundler, with allowlisted source, mirror, path, cache, lock, proxy, TLS and checksum settings per ambient and project context, and findings `ruby-001`…`ruby-004`. `~/.gem/credentials` is checked for existence only. Credentials are recorded as configured only. |

**Discovery.** Gem homes come from rbenv, RVM, asdf, mise and chruby rubies, macOS system Ruby, Homebrew (macOS and Linux) and distribution prefixes (including multiarch RubyGems integration roots), Windows RubyInstaller paths, `~/.gem`, the XDG data directory, verified `GEM_HOME`/`GEM_PATH` and gemrc `gemhome`/`gempath`. Projects come from the selected search roots with protected-path and network-volume guards, plus a verified `BUNDLE_GEMFILE`, which replaces the default manifest in its directory. A project's Bundler `path` follows Bundler's local, environment, global precedence. Gem homes, caches, `.bundle` and VCS directories are pruned from the walk; directory symlinks are not followed. An interpreter prefix that cannot be fully listed leaves the configuration audit partial, so an `etc/gemrc` it may hide keeps its history. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped.

**Meaning.** Declared, locked, installed and cached evidence stay independent when they disagree. Recorded checksums are never verified. Installed and cached records have `unknown` origin; a lock origin is a single GEM remote, a Git remote or a resolved path, otherwise `unknown`. A missing package directory changes presence only. An evaluated Gemfile or gemspec shared by several projects stays `partial` while any possible consumer is unread, unsupported or outside the walk.

**Limits and privacy.** Each metadata file is capped at 2 MiB and each `.gem` read at 32 MiB; discovery at 100,000 entries per root and depth 128; inventory at 50,000 records; audit at 256 KiB; combined sections at 16 MiB. Failures and limits carry partial coverage. YAML tags and aliases are never instantiated, and a relevant Bundler config line that Bundler's line reader interprets differently from YAML (a comment after a quoted value, escapes, extra spacing) makes the file `unsupported`. URL credentials, queries and fragments are removed before telemetry; API keys, S3 secrets, host credential values and command option strings are never collected, and arbitrary `BUNDLE_*` variables are not read. Plugin sources, Homebrew formula inventory and other users' homes are outside v1 coverage.

## Conda Packages

Enterprise telemetry emits `conda_inventory` and `conda_config_audit` for the resolved developer. Collection is static: `conda`, `mamba`, `micromamba`, `pixi`, Python and shells are never executed, no activation script or plugin runs, no channel is contacted and nothing is solved. Conda packages are language-independent, so every receipt is reported whatever it contains; Python metadata inside the same environment stays with the Python scan.

| Evidence | Source and meaning |
|---|---|
| Declared requirements | `dependencies` entries of `environment.yml`, `environment.yaml`, `env.yml`, `env.yaml` and `environment.json`, with the literal spec kept and an origin only from a URL or local `channel::` qualifier. `pip:` blocks are Python, not Conda, and are ignored. Bracket, namespace and wildcard specs, `sel()` mappings and `# [selector]` comments are `unsupported_format` and leave the project `partial`. `prefix:` never claims an installation. |
| Locked packages | `@EXPLICIT` lists (`explicit.txt` and any `conda-*.lock` whose header proves it) with the `# platform:` comment and `#md5`/`#sha256` fragments; conda-lock v1 `conda-lock.yml`/`.yaml` `conda` rows per platform; pixi/rattler v6 and v7 `pixi.lock` `conda` rows per environment and platform. Wheel rows and `pypi` rows are reported as unsupported coverage, never as Conda packages. Every lock beside a manifest is listed on that project. |
| Installed packages | `conda-meta/<name>-<version>-<build>.json` receipts in installation roots, `envs/*`, `~/.conda/environments.txt` prefixes, project `.conda` and `.pixi/envs/*` prefixes, verified `CONDA_PREFIX`, `CONDA_ROOT`, `MAMBA_ROOT_PREFIX` and configured `envs_dirs`. The filename must agree with the identity inside (`identity_mismatch` otherwise), and `requested_specs` make the relation `direct`. A prefix without its `history` (or `pixi`) marker keeps its receipts and is `extraction_incomplete`. |
| Cached packages | `info/repodata_record.json` (download record) or `info/index.json` (archive index) of extracted packages in `pkgs` caches and configured `pkgs_dirs`, including Micromamba's nested `pkgs/https/…` layout. Archives are never opened: an archive with no extracted directory beside it is `unsupported_format`, and `urls.txt`, `cache/` and lock files are never read. |
| Configuration | `/etc/conda`, `/var/lib/conda`, `C:\ProgramData\conda`, `$CONDA_ROOT` and every installation root (system); `$XDG_CONFIG_HOME/conda`, `~/.config/conda`, `~/.conda` and `~/.condarc` (user); `$CONDA_PREFIX` and each discovered prefix, with `conda-meta/state` saved variables (environment); `$CONDARC` and `CONDA_*` / proxy process variables (process); manifest `channels` (project). `.condarc`, `condarc` and `condarc.d/*.yml|yaml` are read in loader order with allowlisted channel, alias, directory, proxy, TLS, offline, priority, safety-check and `exclude_newer` settings, and findings `conda-001`…`conda-004`. `~/.netrc` (`_netrc` on Windows) and the anaconda-client token store are checked for existence only. Credentials are recorded as configured only. |

**Discovery.** Installation roots come from `~/miniconda3`, `~/anaconda3`, `~/miniforge3`, `~/mambaforge`, `~/micromamba`, `~/.conda`, `/opt/conda`, `/opt/anaconda3`, `/opt/miniconda3`, `/opt/miniforge3`, Homebrew casks, `%LOCALAPPDATA%\conda\conda` and `C:\ProgramData\{miniconda3,anaconda3,miniforge3}`, plus verified process prefixes, configured `envs_dirs`/`pkgs_dirs` and the registry `~/.conda/environments.txt`. Projects come from the selected search roots with protected-path and network-volume guards; a directory holding `conda-meta` is an environment wherever it lives, and one holding `envs` and `pkgs` is a root. Roots, prefixes, caches, `node_modules`, `.cache`, `__pycache__` and VCS directories are pruned from the walk; directory symlinks are not followed. A root that cannot be listed is reported with unknown presence, and its configuration contexts stay partial. An arbitrary project `.condarc` is not applied: only the loader's search path, `$CONDARC` and discovered prefixes are configuration sources. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped.

**Meaning.** Declared, locked, installed and cached evidence stay independent when they disagree. Recorded MD5 and SHA-256 values are never verified. Origin is a channel only from a channel URL or a download URL that carries one; a bare label such as `conda-forge` without a URL is `unknown`, `file://` channels are `local`. Installed and cached records are `unknown` dependency relation unless a request spec was recorded. A relative explicit path is `path_unresolved` because the format anchors it to the invoking directory, not the file. When more than one installation root holds configuration and `CONDA_ROOT` is unset, the ambient context is `partial`.

**Limits and privacy.** Each metadata file is capped at 2 MiB (receipt `files` and `paths_data` are never decoded); discovery at 100,000 entries per root, depth 128 and cache depth 8; inventory at 50,000 records; `requested_specs` at 32 per package; audit at 256 KiB; combined sections at 16 MiB. Failures and limits carry partial coverage, and admitted records are kept when collection stops. YAML anchors, aliases, tags and merge keys are never instantiated. Anaconda `/t/<token>` path components, URL credentials, queries and fragments are removed before telemetry, a percent-encoded token redacts the whole URL, manifest `variables` and state values are never collected, and arbitrary `CONDA_*` variables are not read. Archive-only caches, rattler's own cache, `.mambarc`/`MAMBARC`, Pixi configuration, `pixi.toml` manifests, wheel-only lock rows, unquoted date scalars in `.condarc` and other users' homes are outside v1 coverage.

## Java / JVM Packages

Enterprise telemetry emits `maven_inventory`, `maven_config_audit` and `gradle_config_audit` for the resolved developer. Collection is static: Maven, Gradle, wrappers, plugins, `build.gradle`, `settings.gradle` and init scripts are never executed or evaluated, no effective POM is built and no repository is contacted.

| Evidence | Source and meaning |
|---|---|
| Declared dependencies | Literal `pom.xml` declarations: `parent`, `dependencies`, `dependencyManagement` (scope `import` with type `pom` is a BOM import), `build/plugins` and `pluginManagement` (an omitted plugin group is `org.apache.maven.plugins`), plugin dependencies, `build/extensions` and the same sections inside each `profile` with its ID. `gradle/libs.versions.toml` `[libraries]` entries, with `version.ref` and rich `require`/`strictly`/`prefer`/`reject`/`rejectAll` versions. Requested versions are kept as written; inheritance, interpolation and profile activation are not applied, so a declaration has no resolved version. |
| Locked packages | `gradle.lockfile`, `buildscript-gradle.lockfile` and `settings-gradle.lockfile` entries with their configurations, and legacy `gradle/dependency-locks/*.lockfile` files. A modern lockfile replaces legacy state only for the configurations it names. |
| Cached artifacts | `.jar`, `.aar`, `.pom` and `.module` files in Maven-layout repositories (`~/.m2/repository` and other local repositories), with classifier, timestamped snapshot version and the `_remote.repositories` local-install marker. Gradle `caches/modules-2/files-2.1` files under `~/.gradle` and `GRADLE_USER_HOME`, with their content-key directory, and `ivy-<version>.xml` descriptors. Empty files, checksum sidecars, `.lastUpdated` markers, `maven-metadata*` and other extensions are not artifacts. |
| Verification references | `gradle/verification-metadata.xml` component artifacts with their expected `md5`/`sha1`/`sha256`/`sha512` values, including `also-trust`. |
| Configuration | Maven: `~/.m2/settings.xml` and settings named by `-s` (user), `$MAVEN_HOME`/`$M2_HOME` `conf/settings.xml` and settings named by `-gs` (system), POM repositories, `.mvn/maven.config`, `.mvn/jvm.config` and `.mvn/wrapper/maven-wrapper.properties` (project), and allowlisted `-D` options from `MAVEN_ARGS`/`MAVEN_OPTS` (process). Gradle: `~/.gradle` and `$GRADLE_USER_HOME` `gradle.properties` (user), `$GRADLE_HOME/gradle.properties` (system), project `gradle.properties`, `gradle/wrapper/gradle-wrapper.properties` and verification policy (project). Findings `maven-001`…`maven-005` and `gradle-001`…`gradle-005`. `settings-security.xml` and `settings-security4.xml` are checked for existence only. Credentials are recorded as configured only. |

**Discovery.** Projects come from the selected search roots with protected-path and network-volume guards: a directory with `pom.xml`, `.mvn` configuration, Gradle build, settings or lock files, `gradle.properties`, a version catalog, verification metadata or wrapper properties is a project. Repository roots come from `~/.m2/repository`, `settings.xml` `localRepository` and absolute `-Dmaven.repo.local` values in `.mvn/maven.config`, `.mvn/jvm.config` and the scanner's own `MAVEN_ARGS`/`MAVEN_OPTS` when its user is the developer; other processes are never inspected. Gradle caches come from `~/.gradle` and a verified `GRADLE_USER_HOME`. Repository and cache roots are scanned once per physical path, are not owned by the project that named them, and are pruned from the project walk together with `target`, `node_modules`, `.cache` and VCS directories; inside a project, `build` output is not walked, and `.mvn` and `gradle` are read with the project instead of walked. Directory symlinks are not followed. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped.

**Meaning.** Declared, locked, cached and verification evidence stay independent when they disagree. Recorded checksums are never verified and cached files are never hashed. Origin is always `unknown`: cache layout and current settings are not provenance. Repository format is `maven` for files in a validated Maven-layout repository and for a Gradle-cache POM whose own coordinates match its path, `ivy` for a matching Ivy descriptor, and `unknown` otherwise; a descriptor's format never passes to the JAR or AAR beside it. A version-specific location in a local repository does not prove the artifact came from a remote repository.

**Limits and privacy.** Each metadata file is capped at 2 MiB; discovery at 100,000 entries per root and depth 128; inventory at 50,000 records; requested specs, configurations and checksums at 32 per package; each audit at 256 KiB; combined sections at 16 MiB. Failures and limits carry partial coverage, and admitted records are kept when collection stops, so a large Maven or Gradle cache is expected to end with `output_size_limit`. A coordinate holding a property expression is `unresolved_coordinate`, and a requested version that could carry a URL, path or token is replaced with `[redacted]`. Relative or variable root paths are `path_unresolved`. A split local repository (`aether.lrm.enhanced.split` or `aether.enhancedLocalRepository.split` set to `true`) and a `cached/` or `installed/` branch without a matching POM are `unsupported_layout`, with no identities taken from them. A version whose readable POM names other literal coordinates is `identity_mismatch` and is not emitted. Build-script dependencies, custom Resolver local-repository managers, WAR/ZIP and other packaging types, Maven wrapper distributions and other users' homes are outside v1 coverage. URL credentials, queries and fragments are removed before telemetry, and passwords, passphrases, private keys and master passwords are never collected.

## Swift Packages

Enterprise telemetry emits `swift_inventory` and `swift_config_audit` for the resolved developer. Collection is static: Swift, `swift package`, `xcodebuild`, Xcode and Git are never executed, `Package.swift` manifests are never read or evaluated, and no registry or repository is contacted.

| Evidence | Source and meaning |
|---|---|
| Locked packages | `Package.resolved` versions 1–3 beside a `Package.swift` or `Package@swift-*.swift` manifest, and in `<X>.xcodeproj/project.xcworkspace/xcshareddata/swiftpm` and `<W>.xcworkspace/xcshareddata/swiftpm`. Each pin keeps its version, revision or branch and its `originalLocation` when recorded. |
| Managed dependencies | `workspace-state.json` versions 4–7 in a package's `.build`, in Xcode DerivedData `<name>-<hash>/SourcePackages`, in a scratch directory found under a search root and in a verified `SWIFTPM_BUILD_DIR`. Each dependency keeps its state (`checkout`, `registry`, `edited`, `filesystem`, `custom`), the state an edited package was based on, and whether its checkout or download directory is present. |
| Artifact references | Binary targets recorded in the same `workspace-state.json`, with the target name, `xcframework`/`artifact_archive`/`unknown` kind, remote URL and recorded SHA-256 checksum. |
| Cached repositories | Bare Git repositories in the SwiftPM cache `repositories/` directory. Identity comes from the `origin` URL in the repository `config`, never from the directory name. |
| Cached registry packages | `registry/downloads/<scope>/<name>/<version>` and `registry/downloads/<registry-key>/<scope>/<name>/<version>` directories in the SwiftPM cache that hold a `Package.swift` marker and a `.registry-metadata` receipt. The receipt supplies the registry URL. |
| Configuration | `configuration/mirrors.json` and `configuration/registries.json` for the user, legacy `mirrors.json`/`registries.json` (and the project `.swiftpm/config` mirror file) when present, project `.swiftpm/configuration` files and the file named by a verified `SWIFTPM_MIRROR_CONFIG`. Registries keep scope, URL, authentication type and signing policy; login API paths and credentials are not recorded. `~/.netrc` is checked for existence only. Findings: `swift-001` (HTTP registry or mirror), `swift-002` (credential in a configured URL), `swift-003` (registry signing warnings set to `silentAllow`). |

**Discovery.** Projects come from the selected search roots with protected-path and network-volume guards: a directory holding a package manifest is a SwiftPM project, and each `.xcodeproj` or `.xcworkspace` bundle is an Xcode project. The walk does not descend into bundles, `.build`, `.swiftpm`, `Packages` or scratch directories, nor into the SwiftPM cache and configuration roots, which are scanned once per physical path instead. Shared roots are, on macOS, `~/Library/Caches/org.swift.swiftpm`, `~/Library/org.swift.swiftpm` and `~/Library/Developer/Xcode/DerivedData`; on Linux, `~/.cache/org.swift.swiftpm`, a verified `$XDG_CACHE_HOME/org.swift.swiftpm` and `~/.swiftpm` or a verified `$XDG_CONFIG_HOME/swiftpm`; on Windows, `AppData/Local/Temp/org.swift.swiftpm` and `.swiftpm` in the user's home. A `~/.swiftpm` alias is followed only when it resolves inside one of those roots. On macOS the rest of `~/Library` stays protected: only those three roots are read, through fixed paths and bounded listings, and the scan never lists the rest of `~/Library`, reads `security/` state, or enters DerivedData `Build`, `Logs` or index directories. An Xcode DerivedData entry is attached to a project only when its `info.plist` `WorkspacePath` names a project the walk found. Environment paths are used only when the scanner runs as the developer and the path is absolute; they are leads, not proof that a build used them. Directory symlinks are not followed. On macOS, `include_tcc_protected` and search directories inside protected folders apply as described in [macos-tcc-permissions.md](docs/macos-tcc-permissions.md); with the setting on, `~/Library`, `~/.Trash`, Pictures, Movies and Music stay skipped.

**Meaning.** Locked, managed, artifact and cache evidence stay independent when they disagree. Origin is `git`, `registry` or `path` only when a lock pin, workspace record, repository `config` or registry receipt states it, and `unknown` otherwise; a registry pin in `Package.resolved` names no registry. Recorded checksums are never verified and cached files are never hashed. An edited package's location is resolved only from a recorded path or from a package's own `.build`; elsewhere it is `unresolved`.

**Limits and privacy.** Each metadata file is capped at 2 MiB; discovery at 100,000 entries per root and depth 128; listings at 10,000 entries; inventory at 50,000 records; the audit at 256 KiB; combined sections at 16 MiB. Failures and limits carry partial coverage, and admitted records are kept when collection stops. `Package.resolved` versions other than 1–3, `workspace-state.json` versions other than 4–7 and registry download layouts that are not `<scope>/<name>/<SemVer>` are `unsupported_format` or `unsupported_layout`. A version-1 `Package.resolved` derives identity from the recorded URL, so a mirror whose last path component differs from the original yields a different identity there than in `workspace-state.json`. Not covered: paths given only on a command line (`--scratch-path`, `-derivedDataPath`, `-clonedSourcePackagesDirPath`), root-package binary artifacts and SwiftPM prebuilts, CocoaPods, Carthage and other users' homes. URL credentials, queries and fragments are removed before telemetry, and the Keychain, `.netrc` contents, `SWIFTPM_*` token, login and password variables and signing material are never collected.

## System Package Scanning (Linux)

System package scanning is **automatic on Linux** — no opt-in flag required. Multiple package managers can coexist.

| Package Manager | Distributions                          | Rich Metadata                                                                 |
|-----------------|----------------------------------------|-------------------------------------------------------------------------------|
| rpm             | Fedora, RHEL, CentOS, SUSE, Amazon    | Name, version, arch, install time, source RPM, vendor, packager, URL, license, build time, size, signature |
| dpkg            | Debian, Ubuntu, Mint, Pop!_OS          | Package, version, arch, source, maintainer, origin, section, installed size   |
| pacman          | Arch, Manjaro, EndeavourOS             | Name, version, arch, URL, license, packager, build/install date, size, validation |
| apk             | Alpine Linux                           | Name, version, arch, URL, license, origin, maintainer, build time, commit hash, size |

### Snap Packages

Detected if `snap` is installed. Metadata: name, version, revision, tracking channel, publisher, confinement (strict/classic/devmode).

### Flatpak Packages

Detected if `flatpak` is installed. Metadata: app ID, name, version, arch, branch, origin, active commit, runtime.

### Nix Packages (Linux and macOS, enterprise)

Read from disk only: Nix is never run and no expression is evaluated. Metadata: name, version (`unknown` when not recorded) and store path.

| Source | Read |
|--------|------|
| `/nix/var/nix/profiles/default`, `~/.local/state/nix/profiles/*`, `/nix/var/nix/profiles/per-user/<user>/*`, `~/.nix-profile` | `manifest.json` (versions 1 to 3) or the literal subset of `manifest.nix` |
| NixOS / nix-darwin system (`/run/current-system/sw`) and `/etc/profiles/per-user/<user>` | direct members of the environment |
| Home Manager (`home-path` of a profile generation) | direct members of the environment |

One row per name: the lowest version, then store path, by byte order. A name that another package source reports in the same run (Linux package managers above, macOS Homebrew) is not sent again as Nix. A host without `/nix` sends no `nix` scan. After an upload that found Nix, a run that finds `/nix` gone sends an empty scan on every run until the backend reports one processed, which confirms the removal. A source that cannot be read in full marks the scan `incomplete nix inventory` and keeps what was read.

Limits: environment members are the links of the environment, so a package referenced only from a generated file is not listed. A service account reads the machine sources only. A macOS run with no console user (the login window) reads the machine sources and marks the scan incomplete, so user rows are kept. If `/nix` exists but the Nix store volume is not mounted when the agent runs, a user whose only profile is the default profile gets a complete empty scan until the volume is back; an empty `/nix` left by an uninstall is treated the same way, which is how that removal is confirmed. No custom store or state directory, no `NIX_PROFILES`, and no community-mode Nix.

## WSL Detection (Windows)

Host-side detection of Windows Subsystem for Linux, reported by the **Windows agent** under `device.wsl`. Answers "is WSL present, and is a distribution actively running right now?" so a fleet dashboard can flag machines with WSL environments that the Linux agent has not yet scanned. It does **not** mount or scan distro filesystems — run the Linux binary inside a distro for that.

| Signal | Source | Notes |
|--------|--------|-------|
| Registered distros | `HKU\<SID>\...\CurrentVersion\Lxss` (all loaded user hives) | Enumerating HKU (not just HKCU) lets a SYSTEM-context scan still see a signed-in user's distros. Name, WSL version, default flag, owning SID, base path. |
| Distro ID | the Lxss subkey name (a GUID) | The only stable per-distro identifier: survives restarts and renames, changes on unregister/re-import. **Not** derivable from the base path — imported distros have no GUID in theirs. |
| Default user | per-distro `DefaultUid` | The uid `wsl -d <name>` runs as. `0` means the distro has no non-root user; absent means unreadable, and the two are kept distinct. |
| WSL version per distro | registry `Flags & 0x8` | The per-distro `Version` DWORD is unreliable (reads 2 on WSL1). Flags `0x7` → WSL1, `0xF` → WSL2 — both measured (WSL1 EC2 box + WSL2 metal VM). |
| Installed | `WslService` (Store/MSI) or `LxssManager` (legacy) service key | `System32\wsl.exe` is **not** a signal — it ships with stock Windows even when WSL is disabled. |
| Package version | `Uninstall\...` `DisplayVersion` for "Windows Subsystem for Linux" | Floors to `unknown`. |
| Actively used | `wsl.exe --list --running --quiet` | The only subprocess; UTF-16LE output decoded defensively. Registry carries no runtime state. Skipped entirely unless a WSL service is *running* (native SCM query, no process) — that probe **starts** `WslService` when stopped, so on an idle machine it would wake a service to learn nothing. |

Presence is tri-state (`yes` / `no` / `unknown`): a probe that cannot read the registry reports `unknown` rather than a false `no`. Gated behind the `wsl-detection` feature flag until the backend consumes the payload. Limitation: users whose hive is not loaded (never signed in this boot) are not counted.

---

## Adding New Detections

Want to add detection for a new tool, IDE, or framework? See [docs/adding-detections.md](docs/adding-detections.md) or open a [Feature Request issue](.github/ISSUE_TEMPLATE/feature_request.yml).

## Credential classification

The eight AI-tool credential sources report per-file counts of API keys, recognized tool-account credentials and other secrets. Classification uses known storage fields and provider semantics, independently of the optional key-fragment setting. It does not establish which credential a tool uses, whether an account has a paid subscription, or how requests are billed. Other credential and MCP counts are unchanged. Raw one-hop reference files remain classified as other when their purpose is ambiguous.

The GitHub CLI's `hosts.yml` counts one per host that holds a token or declares an account. Its kinds sort each host's distinct plaintext tokens by shape into classic PATs (`ghp_`), fine-grained PATs (`github_pat_`), OAuth access tokens (`gho_`) and other. Each expiring login record (`refreshable_oauth_token`) counts once as `expiring_oauth`. Each declared account with no token in the file counts as `not_in_file`. Its token is in an OS store or no longer exists, and neither gh nor the store is asked which, so a file with only such accounts is reported protected. When the tenant opts in, the file's GitHub tokens carry hints. An expiring record's hint comes from its access token only, never from its refresh token.

Cursor account discovery reads only `cursorAuth/accessToken` and `cursorAuth/refreshToken` alongside the existing provider-key slots in the known `state.vscdb` files. A readable access/refresh pair counts once. Protected account envelopes remain opaque and make coverage incomplete; they are not decrypted or counted from their presence. Account credentials never emit key fragments.
