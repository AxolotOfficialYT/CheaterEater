<#
    Targets.ps1 - launcher / instance / process discovery used by the GUI.
#>

function Get-McLaunchers {
    $list = New-Object System.Collections.Generic.List[object]
    $add = {
        param($Id, $Label, $Root)
        if ($Root -and (Test-Path -LiteralPath $Root)) {
            $list.Add([pscustomobject]@{ Id = $Id; Label = $Label; Root = $Root })
        }
    }
    $add.Invoke('vanilla', 'Minecraft Launcher (.minecraft)', (Join-Path $env:APPDATA '.minecraft'))
    $add.Invoke('prism', 'PrismLauncher', (Join-Path $env:APPDATA 'PrismLauncher\instances'))
    $add.Invoke('multimc', 'MultiMC', (Join-Path $env:APPDATA 'MultiMC\instances'))
    $add.Invoke('curseforge', 'CurseForge', (Join-Path $env:USERPROFILE 'curseforge\minecraft\Instances'))
    $add.Invoke('modrinth', 'Modrinth App', (Join-Path $env:APPDATA 'com.modrinth.theseus\profiles'))
    $add.Invoke('gdlauncher', 'GDLauncher', (Join-Path $env:APPDATA 'gdlauncher_next\instances'))
    $add.Invoke('atlauncher', 'ATLauncher', (Join-Path $env:APPDATA 'ATLauncher\instances'))
    $add.Invoke('technic', 'Technic', (Join-Path $env:APPDATA '.technic\modpacks'))
    $add.Invoke('lunar', 'Lunar Client', (Join-Path $env:USERPROFILE '.lunarclient'))
    $list.Add([pscustomobject]@{ Id = 'custom'; Label = 'Custom folder...'; Root = '' })
    return $list
}

function Get-McInstances {
    param([string]$LauncherId)

    $out = New-Object System.Collections.Generic.List[object]
    $seen = @{}

    $addInstance = {
        param([string]$Name, [string]$Dir, [string]$Launcher)
        if (-not $Dir) { return }
        if (-not (Test-Path -LiteralPath $Dir)) { return }
        $key = $Dir.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { return }
        $seen[$key] = $true
        $out.Add([pscustomobject]@{
            Name     = $Name
            Path     = $Dir
            Launcher = $Launcher
        })
    }

    if ($LauncherId -eq 'vanilla') {
        $mc = Join-Path $env:APPDATA '.minecraft'
        $addInstance.Invoke('default', $mc, 'vanilla')
        $vdir = Join-Path $mc 'versions'
        if (Test-Path $vdir) {
            Get-ChildItem $vdir -Directory -ErrorAction SilentlyContinue | Where-Object {
                (Test-Path (Join-Path $_.FullName 'mods')) -or (Test-Path (Join-Path $_.FullName 'logs'))
            } | ForEach-Object {
                $addInstance.Invoke($_.Name, $_.FullName, 'vanilla')
            }
        }
        return $out
    }

    $launcher = (Get-McLaunchers | Where-Object Id -eq $LauncherId | Select-Object -First 1)
    if (-not $launcher) { return $out }

    $root = $launcher.Root
    if (-not $root -or -not (Test-Path -LiteralPath $root)) { return $out }

    if ($LauncherId -eq 'curseforge') {
        # %USERPROFILE%\curseforge\minecraft\Instances\<name>\  (also legacy Documents\Curse)
        Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $addInstance.Invoke($_.Name, $_.FullName, 'curseforge')
        }
        $legacy = Join-Path $env:USERPROFILE 'Documents\Curse\Minecraft\Instances'
        if (Test-Path $legacy) {
            Get-ChildItem $legacy -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $addInstance.Invoke($_.Name, $_.FullName, 'curseforge')
            }
        }
        return $out
    }

    if ($LauncherId -eq 'lunar') {
        $off = Join-Path $root 'offline'
        if (Test-Path $off) {
            Get-ChildItem $off -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $addInstance.Invoke($_.Name, $_.FullName, 'lunar')
            }
        }
        return $out
    }

    Get-ChildItem $root -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $inst = $_
        # Prism/MultiMC/ATLauncher keep the game dir one level down.
        foreach ($sub in @('minecraft', '.minecraft')) {
            $p = Join-Path $inst.FullName $sub
            if (Test-Path $p) { $addInstance.Invoke($inst.Name, $p, $LauncherId); return }
        }
        if ((Test-Path (Join-Path $inst.FullName 'mods')) -or (Test-Path (Join-Path $inst.FullName 'logs'))) {
            $addInstance.Invoke($inst.Name, $inst.FullName, $LauncherId)
        }
    }
    return $out
}

function Get-McProcesses {
    $out = New-Object System.Collections.Generic.List[object]
    $procs = Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        $cmd = $p.CommandLine
        if (-not $cmd) { continue }
        $gameDir = $null
        $version = $null
        if ($cmd -match '--gameDir\s+"?([^"]+)"?') { $gameDir = $Matches[1].Trim() }
        if (-not $gameDir -and $cmd -match '-Djava\.library\.path=["]?([^";]+)') {
            $lp = $Matches[1].Trim()
            if ($lp -match '^(.*)[\\/]natives$') { $gameDir = $Matches[1] }
        }
        if ($gameDir -and (Test-Path (Join-Path $gameDir 'minecraft'))) { $gameDir = Join-Path $gameDir 'minecraft' }
        if ($cmd -match '--version\s+"?([^"]+)"?') { $version = $Matches[1].Trim() }
        if (-not $version -and $cmd -match 'minecraft-([\w.\-]+)-client\.jar') { $version = $Matches[1] }
        if (-not $version -and $cmd -match '--fml\.(?:mcVersion|forgeVersion)\s+"?([^"]+)"?') { $version = $Matches[1] }
        $loader = 'Vanilla'
        if ($cmd -match 'net\.fabricmc\.loader|fabric-loader') { $loader = 'Fabric' }
        elseif ($cmd -match 'cpw\.mods|net\.neoforged|net\.minecraftforge') { $loader = 'Forge/NeoForge' }
        elseif ($cmd -match 'org\.quiltmc') { $loader = 'Quilt' }
        $shownVersion = $version
        if (-not $shownVersion) { $shownVersion = 'unknown' }
        $out.Add([pscustomobject]@{
            Pid     = [int]$p.ProcessId
            Name    = $p.Name
            Command = $cmd
            GameDir = $gameDir
            Version = $shownVersion
            Loader  = $loader
            Title   = ("PID {0} - {1} - {2}" -f $p.ProcessId, $shownVersion, $loader)
        })
    }
    return $out
}
