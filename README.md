# CheaterEater

By **Frisky** (Discord: `axolot_officialyt`).

Free and open-source software under the [MIT license](LICENSE). Contributions welcome.

Local, read-only review tool for Minecraft installations and running game processes.
Built for checking whether a machine/instance is running injected or mod-based cheats.

No network access. No files are modified. Everything is written to
`%TEMP%\mc-integrity-scanner\<timestamp>\`.

> **Consent:** run this only on machines you own or are explicitly permitted to
> inspect. It reads game files, process memory and disk metadata (recycle bin,
> USN journal, `$MFT`, Prefetch). Nothing is uploaded anywhere.

## Running

Double-click `Run.bat`, or:

```
powershell -STA -ExecutionPolicy Bypass -File MCCheatScan.ps1
```

For deleted-file recovery run the shell **as administrator** first — otherwise
the NTFS checks are disabled and only the recycle bin is read.

## Building from source

Requirements: Windows 10/11 with Windows PowerShell 5.1 and the .NET Framework
compiler (both ship with Windows).

```
powershell.exe -ExecutionPolicy Bypass -File build\Build-Exe.ps1
```

This produces `dist\CheaterEater.exe` — a single-file launcher that unpacks the
scripts once and then **hosts the Windows PowerShell engine in-process** (no
child `powershell.exe`, no runtime `-ExecutionPolicy` switch, no hidden window).

> Build the release with **Windows PowerShell 5.1**, not PowerShell 7 — the
> launcher links against the Windows PowerShell engine assembly.

## What it checks

### Supported launchers

| Launcher | Looks in |
|---|---|
| Minecraft Launcher | `%APPDATA%\.minecraft` (+ `versions\*` that contain mods/logs) |
| PrismLauncher | `%APPDATA%\PrismLauncher\instances\*` |
| MultiMC | `%APPDATA%\MultiMC\instances\*` |
| CurseForge | `%USERPROFILE%\curseforge\minecraft\Instances\*` (+ legacy `Documents\Curse`) |
| Modrinth App | `%APPDATA%\com.modrinth.theseus\profiles\*` |
| GDLauncher | `%APPDATA%\gdlauncher_next\instances\*` |
| ATLauncher | `%APPDATA%\ATLauncher\instances\*` |
| Technic | `%APPDATA%\.technic\modpacks\*` |
| Lunar Client | `%USERPROFILE%\.lunarclient\offline\*` |
| Custom folder | any folder you pick that contains `logs\` and `mods\` |

Only launchers whose folder actually exists are listed, plus Custom.

### Target selection
- **Launcher** — auto-detects the vanilla launcher, PrismLauncher, MultiMC,
  CurseForge, Modrinth App, GDLauncher, ATLauncher, Technic and Lunar Client.
- **Instance / version** — pick an instance, or type a path.
- **Running process** — lists live `java.exe` / `javaw.exe` with the version,
  loader and `--gameDir`. Selecting one fills the game directory automatically.

### Game directory
- `latest.log`, the three newest rotated `.log.gz`, and recent crash reports:
  - Fabric/Quilt mod list, Forge `Found mod file` lines
  - `Picked up JAVA_TOOL_OPTIONS`, `-javaagent`, `EnableDynamicAgentLoading`,
    `Premain-Class`
  - known cheat names, obfuscated `Package\Class` identifiers
- Every jar in `mods\`:
  - name signatures, jars that disguise themselves as `fabric-*` / `forge-*`
  - `Premain-Class` / `Agent-Class` in the manifest (java agent)
  - `fabric.mod.json`, `mods.toml`, `mcmod.info` ids — unknown ids are flagged
  - jars with no mod metadata at all
  - cheat packages and obfuscated classes inside the archive
  - nested payload jars outside `META-INF/jars`
- Cheat config folders (`wurst`, `meteor-client`, `baritone`, `rusherhack`, …)
- Resource / texture packs (`resourcepacks\`, `server-resource-packs\`):
  - pack name or `pack.mcmeta` description advertising xray / wallhack
  - suspicious block textures — many block PNGs that are flat or 4x4 or smaller
  - a `.jar` in the pack folder, or a pack containing `fabric.mod.json`
- `versions\<v>\<v>.json` JVM args and libraries
- `libraries\` jar names

### Live process
- Command line: `-javaagent`, `-agentpath`, `-agentlib`,
  `-XX:+EnableDynamicAgentLoading`, `--tweakClass`, classpath entries
- `JAVA_TOOL_OPTIONS` / `_JAVA_OPTIONS` overrides
- Loaded modules: anything not from Windows, the Java runtime, GPU drivers,
  LWJGL natives or a known overlay is flagged; a module whose backing file no
  longer exists is treated as reflective injection (Critical)
- `jcmd` layer (when a JDK is available):
  - `VM.command_line` — authoritative JVM args
  - `VM.system_properties` — classpath, `java.home`, launch command
  - `VM.classloader_stats` — every classloader and its class count
  - `VM.class_hierarchy` — every loaded class, grouped by its defining loader
  - `Thread.print` — thread names and classes on active stacks
  - optional `GC.class_histogram`
- Raw heap scan: cheat keywords in ASCII and UTF-16, plus optional
  obfuscated-identifier detection (`Deep memory strings`)

### Classloader analysis (works after self-destruct)

A cheat that wipes itself from disk cannot unload classes it already loaded.
The JVM keeps a classloader table for the life of the process, so the scanner
compares it against what a normal client has (boot, platform, app, plus
Fabric/Forge loaders) and looks for:

- a classloader whose name contains control characters or garbage bytes
- a loader not in the allowed set carrying 200+ classes
- a loader where a large share of class names contain control characters
  (generated/obfuscated packages such as `u<TAB>.gyik2afxobgisazxx`)

Any of those is reported as `Injected agent classloader`, Critical. Evidence
includes the loader name, class count, junk ratio and sample class names.


### Deleted files / execution history
- `$Recycle.Bin` — original path, deletion time, size
- USN journal — deleted and renamed file names with timestamps
- `$MFT` — deleted record names, resolved back to full paths where the parent
  record still exists (`Full $MFT scan` reads more records)
- Prefetch — `.pf` history, last run time, cheat / random executable names
- Downloads, `%TEMP%`, Desktop — dropped `.jar/.zip/.exe/.dll/.ps1` files,
  archive contents, unsigned executables

## Reading the results

`Severity` is derived from evidence weight:

| Weight | Severity |
|--------|----------|
| ≥ 85   | Critical |
| ≥ 60   | High     |
| ≥ 30   | Medium   |
| < 30   | Info     |

The overall risk is the highest single finding, not a sum — one confirmed cheat
client is enough.

## Code signing

Release binaries can be signed through [SignPath Foundation](https://signpath.org/),
which provides free code signing for open-source projects. The signing step in
`.github/workflows/build.yml` is **inactive** until the project is approved and
the following are added to the repository (Settings -> Secrets and variables ->
Actions):

| Kind | Name | Meaning |
|---|---|---|
| Variable | `SIGNPATH_ORGANIZATION_ID` | SignPath organization id |
| Variable | `SIGNPATH_PROJECT_SLUG` | project slug (setting this is what turns signing on) |
| Variable | `SIGNPATH_SIGNING_POLICY` | signing policy slug |
| Variable | `SIGNPATH_ARTIFACT_CONFIG` | artifact configuration slug |
| Secret | `SIGNPATH_API_TOKEN` | SignPath REST API token |

With none of them set, CI builds an unsigned binary exactly as before.

## Known limits

- **External cheats** (Vape, Entropy, DMA, hardware) do not inject into the JVM
  and leave almost no trace. Memory/mod scanning cannot prove absence.
- `$MFT` is read sequentially from its start cluster; heavily fragmented MFTs
  may hide some records.
- Obfuscated identifiers are a heuristic — legitimate mods that ship ProGuard
  output can trigger it. Treat those as "review", not "confirmed".
- `jcmd` is missing from Mojang's bundled runtime; install a JDK or set
  `JAVA_HOME` to enable the JVM introspection layer.
- Reading another user's processes needs administrator rights and the same
  session.
- Findings are advisory. This is a triage tool, not an anti-cheat verdict.

## Extending

Signature lists live at the top of `lib\Common.ps1`:

- `$global:CheatBrands` — name → regex → weight
- `$global:CheatConfigDirs` — config folders
- `$global:LegitModRx` — allowlisted real mod ids
- `$global:AllowedDllRx` — modules that are expected inside a game process
- `$global:BenignExeRx` — executables that should never be flagged in prefetch

## Files

```
MCCheatScan.ps1        WPF host, scan job orchestration
Run.bat                launcher
ui\MainWindow.xaml     interface
lib\Common.ps1         signatures, findings bus, heuristics
lib\Targets.ps1        launcher / instance / process discovery
lib\ScanInstance.ps1   logs, mods, config dirs, version JSON
lib\ScanProcess.ps1    command line, modules, jcmd, memory scan
lib\ScanFiles.ps1      recycle bin, prefetch, dropped files, USN + $MFT
lib\Runner.ps1         runs the selected modules, writes the summary
build\Build-Exe.ps1    single-file exe builder (in-process host)
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The most useful contributions are new
cheat signatures (add them to `$global:CheatBrands` / `$global:CheatConfigDirs`
in `lib\Common.ps1`) and false-positive reports.

## Security

This tool reads sensitive local data and, by design, runs with whatever rights
the user grants it. If you find a vulnerability in the scanner itself, please
report it privately — see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Frisk. Not affiliated with Mojang or Microsoft.
