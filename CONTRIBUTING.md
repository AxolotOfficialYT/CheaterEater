# Contributing to CheaterEater

Thanks for helping! This is a small, focused tool — please keep changes in that spirit.

## Ground rules

- **Never add network access.** CheaterEater must never phone home, upload results,
  or download anything. PRs that add network calls will be rejected.
- **Read-only.** Don't modify anything outside `%TEMP%\mc-integrity-scanner\`.
- Stay **Windows PowerShell 5.1 compatible** (no PowerShell 7-only syntax).
- Be ethical: this is for checking machines you own or are allowed to inspect.

## Building

```powershell
powershell.exe -ExecutionPolicy Bypass -File build\Build-Exe.ps1
```

Crack open `dist\CheaterEater.exe` and run a scan (instance + live process)
before opening a PR.

## Adding cheat signatures

Most useful contributions are new detections. They live at the top of
`lib\Common.ps1`:

- `$global:CheatBrands` — `Id`, `Rx` (regex), `Name`, `Cat`, `W` (weight), `Mem` (memory needles)
- `$global:CheatConfigDirs` — config folders a cheat creates
- `$global:LegitModRx` — allowlisted real mod ids (to reduce false positives)
- `$global:AllowedDllRx` / `$global:AllowedModulePathRx` — modules expected in a game process
- `$global:BenignExeRx` — executables that should never be flagged in Prefetch

Weights: `>=85` Critical, `>=60` High, `>=30` Medium, `<30` Info.

Include an example (file/name/memory string) in your PR so reviewers can verify.

## Reducing false positives

If you hit a false positive, open an issue with the **evidence line** and what
the file actually is. False-positive fixes are as valuable as new detections.

## Pull request checklist

- [ ] `build\Build-Exe.ps1` succeeds
- [ ] The exe launches and a scan runs end-to-end
- [ ] No network calls, no writes outside the temp bus
- [ ] PowerShell 5.1 compatible
- [ ] README / signature docs updated if behavior changed

By contributing you agree your changes are licensed under the project's MIT license.
