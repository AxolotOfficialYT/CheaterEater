<#
    ScanInstance.ps1 - game directory analysis: logs, mods, version json, config dirs.
#>

function Scan-Instance {
    param([string]$Dir)

    if (-not (Test-Path -LiteralPath $Dir)) {
        Send-Log "Instance path missing: $Dir" 'warn'
        return
    }

    Send-Log "-- Instance: $Dir"
    $dirName = Split-Path $Dir -Leaf

    # ------------------------------------------------------------ log files
    $logs = New-Object System.Collections.Generic.List[string]
    $latest = Join-Path $Dir 'logs\latest.log'
    if (Test-Path $latest) { $logs.Add($latest) }
    $logDir = Join-Path $Dir 'logs'
    if (Test-Path $logDir) {
        Get-ChildItem $logDir -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like '*.log.gz' } |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 3 |
            ForEach-Object { $logs.Add($_.FullName) }
    }
    $crashDir = Join-Path $Dir 'crash-reports'
    if (Test-Path $crashDir) {
        Get-ChildItem $crashDir -File -Filter '*.txt' -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 4 |
            ForEach-Object { $logs.Add($_.FullName) }
    }

    $modIds = New-Object System.Collections.Generic.List[string]
    $modCount = 0
    $loader = 'Vanilla'
    $seenBrand = @{}

    foreach ($log in $logs) {
        Send-Log ("Parsing {0} ({1})" -f (Split-Path $log -Leaf), (Format-Size (New-Object System.IO.FileInfo($log)).Length))
        $text = Read-TextFile $log
        if (-not $text) { continue }

        # ---- startup profile
        if ($text -match '\(FabricLoader/GameProvider\)\s*Loading (\d+) mods:') {
            $loader = 'Fabric'
            $modCount = [int]$Matches[1]
        }
        if ($text -match 'Loading (\d+) mods:') {
            $inList = $false
            foreach ($line in ($text -split "`r?`n")) {
                if (-not $inList) {
                    if ($line -match 'Loading (\d+) mods:') { $inList = $true }
                    continue
                }
                if ($line -match '^\s*-\s+(\S+)(?:\s+(.*))?$') {
                    $id = $Matches[1]
                    $modIds.Add($id) | Out-Null
                    if (-not (Test-LegitModName $id)) {
                        $hits = Find-BrandHits $id
                        foreach ($h in $hits) {
                            Add-Finding -Category 'Mod' -Weight $h.W -Title ("Loaded mod: " + $h.Name) -Evidence $line.Trim() -Path $log -Source $dirName
                        }
                        if ($hits.Count -eq 0) {
                            Add-Finding -Category 'Mod' -Weight 20 -Title "Unrecognised mod id: $id" -Evidence (Clean-Text $line) -Path $log -Source $dirName
                        }
                    }
                } elseif ($line.Trim() -ne '') {
                    $inList = $false
                }
            }
        }
        if ($text -match 'cpw\.mods|net\.neoforged|net\.minecraftforge') { $loader = 'Forge/NeoForge' }
        if ($text -match 'org\.quiltmc') { $loader = 'Quilt' }
        if ($text -match 'FabricLoader|fabric-loader|fabricmc') { if ($loader -eq 'Vanilla') { $loader = 'Fabric' } }

        # ---- Forge / NeoForge jar discovery
        foreach ($m in [regex]::Matches($text, 'Found mod file (\S+\.jar)')) {
            $jarName = $m.Groups[1].Value
            $hits = Find-BrandHits $jarName
            foreach ($h in $hits) {
                Add-Finding -Category 'Mod' -Weight $h.W -Title ("Forge loaded mod: " + $h.Name) -Evidence $m.Value -Path $log -Source $dirName
            }
        }

        # ---- per-line signatures (dedupe by brand id, across all logs)
        $seen = $seenBrand
        foreach ($line in ($text -split "`r?`n")) {
            if ($line.Length -lt 4) { continue }

            if ($line -match 'Picked up (_JAVA_OPTIONS|JAVA_TOOL_OPTIONS|JDK_JAVA_OPTIONS):\s*(.+)') {
                Add-Finding -Category 'Injection' -Weight 60 -Title "JVM env override: $($Matches[1])" -Evidence $Matches[2] -Path $log -Source $dirName
            }
            if ($line -match '(?i)-javaagent:([^\s"]+)') {
                Add-Finding -Category 'Agent' -Weight 80 -Title 'javaagent on log line' -Evidence $line -Path $log -Source $dirName
            }
            if ($line -match 'EnableDynamicAgentLoading') {
                Add-Finding -Category 'Agent' -Weight 45 -Title 'Dynamic agent loading enabled' -Evidence $line -Path $log -Source $dirName
            }
            if ($line -match 'Premain-Class') {
                Add-Finding -Category 'Agent' -Weight 75 -Title 'Premain-Class referenced in log' -Evidence $line -Path $log -Source $dirName
            }
            if ($line -match "It's all close now, write to the chat") {
                Add-Finding -Category 'Log' -Weight 88 -Title 'ThunderHack UnHook panic message' -Evidence (Clean-Text $line) -Path $log -Source $dirName
            }

            $hits = Find-BrandHits $line
            foreach ($h in $hits) {
                if ($seen.ContainsKey($h.Id)) { continue }
                $seen[$h.Id] = $true
                Add-Finding -Category 'Log' -Weight $h.W -Title ("Log mentions " + $h.Name) -Evidence (Clean-Text $line) -Path $log -Source $dirName
            }

            if ($line -match '(?i)(exception|error).{0,80}\b(net\.minecraft\.|java\.|net\.fabricmc\.)') { continue }
            foreach ($m in [regex]::Matches($line, '[A-Za-z0-9_$]{6,24}[\\/][A-Za-z0-9_$]{6,24}')) {
                if (Test-SuspiciousToken $m.Value) {
                    if (-not $seen.ContainsKey('__rnd')) {
                        $seen['__rnd'] = $true
                        Add-Finding -Category 'Log' -Weight 30 -Title 'Obfuscated identifier in log' -Evidence $m.Value -Path $log -Source $dirName
                    }
                }
            }
        }
    }

    if ($logs.Count -eq 0) { Send-Log "No logs found in instance" 'warn' }

    # ------------------------------------------------------------ mods folder
    $modsDir = Join-Path $Dir 'mods'
    $jarsNow = 0
    if (Test-Path $modsDir) {
        $jars = @(Get-ChildItem $modsDir -File -Filter '*.jar' -ErrorAction SilentlyContinue)
        $jarsNow = $jars.Count
        Send-Log ("Scanning {0} jar(s) in mods\" -f $jars.Count)
        foreach ($jar in $jars) {
            Scan-JarFile -Path $jar.FullName -Source $dirName -Weight 1.0
        }
        if ($jars.Count -eq 0) { Send-Log 'mods folder is empty' }
    }

    # a wipe leaves the mods folder empty while the logs still name the mods
    $extraIds = @($modIds | Where-Object { $_ -notmatch '^(fabric|fabric-api|fabricloader|minecraft|java|quilt|quilted|forge|neoforge)$' })
    if ($jarsNow -eq 0 -and $extraIds.Count -gt 0) {
        Add-Finding -Category 'Mod' -Weight 70 -Title 'Logs list mods but mods folder is empty' -Evidence ("log listed: " + (($extraIds | Select-Object -First 8) -join ', ')) -Path $modsDir -Source $dirName
    }

    # Fabric keeps remapped copies of every mod outside mods\
    $remap = Join-Path $Dir '.fabric\remappedJars'
    if (Test-Path -LiteralPath $remap) {
        $remapJars = @(Get-ChildItem $remap -Recurse -File -Filter '*.jar' -ErrorAction SilentlyContinue)
        if ($remapJars.Count -gt 0) { Send-Log ("Fabric remap cache: {0} jar(s)" -f $remapJars.Count) }
        foreach ($rj in $remapJars) {
            $hits = Find-BrandHits $rj.Name
            foreach ($h in $hits) {
                Add-Finding -Category 'Mod' -Weight ([Math]::Min(90, $h.W)) -Title ("Fabric remap cache: " + $h.Name) -Evidence $rj.FullName -Path $rj.FullName -Source $dirName
            }
            if ($hits.Count -eq 0 -and (Test-SuspiciousToken ([System.IO.Path]::GetFileNameWithoutExtension($rj.Name)))) {
                Add-Finding -Category 'Mod' -Weight 35 -Title 'Obfuscated jar in Fabric remap cache' -Evidence $rj.FullName -Path $rj.FullName -Source $dirName
            }
        }
    }

    # also catch jars sitting loose in the game dir (dropped payloads)
    Get-ChildItem $Dir -File -Filter '*.jar' -ErrorAction SilentlyContinue | ForEach-Object {
        Add-Finding -Category 'Mod' -Weight 55 -Title 'Loose jar in game directory' -Evidence $_.Name -Path $_.FullName -Source $dirName
        Scan-JarFile -Path $_.FullName -Source $dirName -Weight 1.0
    }

    # ------------------------------------------------------------ resource packs
    Scan-ResourcePacks -Dir $Dir -Source $dirName

    # ------------------------------------------------------------ config dirs
    foreach ($c in $global:CheatConfigDirs) {
        $p = Join-Path $Dir $c.Dir
        if (Test-Path -LiteralPath $p) {
            Add-Finding -Category 'Config' -Weight $c.W -Title ("Cheat config folder: " + $c.Name) -Evidence $p -Path $p -Source $dirName
        }
    }

    # ThunderHack's UnHook renames its config folder to look like a Xaero backup
    Get-ChildItem $Dir -Directory -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match '(?i)^xaero[a-z0-9_]*backup\d{4,}$'
    } | ForEach-Object {
        Add-Finding -Category 'Config' -Weight 92 -Title 'Disguised cheat config (ThunderHack UnHook)' -Evidence ("renamed to look like a Xaero backup: " + $_.Name) -Path $_.FullName -Source $dirName
    }

    # ------------------------------------------------------------ version json
    $verDir = Join-Path $Dir 'versions'
    $versionJsons = @()
    if (Test-Path $verDir) {
        $versionJsons = @(Get-ChildItem $verDir -Recurse -File -Filter '*.json' -Depth 1 -ErrorAction SilentlyContinue)
    }
    $selfName = Split-Path $Dir -Leaf
    $selfJson = Join-Path $Dir "$selfName.json"
    if (Test-Path $selfJson) { $versionJsons += (Get-Item $selfJson) }

    foreach ($vj in $versionJsons) {
        try { $json = Get-Content -LiteralPath $vj.FullName -Raw -ErrorAction Stop | ConvertFrom-Json } catch { continue }
        $jvm = @()
        if ($json.arguments -and $json.arguments.jvm) { $jvm = @($json.arguments.jvm) | Where-Object { $_ -is [string] } }

        foreach ($arg in $jvm) {
            if ($arg -match '-javaagent:?(.+)') {
                Add-Finding -Category 'Agent' -Weight 80 -Title 'javaagent in version JSON' -Evidence $arg -Path $vj.FullName -Source $dirName
            }
            if ($arg -match 'EnableDynamicAgentLoading|instrument') {
                Add-Finding -Category 'Agent' -Weight 40 -Title 'Instrumentation flag in version JSON' -Evidence $arg -Path $vj.FullName -Source $dirName
            }
            $hits = Find-BrandHits $arg
            foreach ($h in $hits) {
                Add-Finding -Category 'Agent' -Weight $h.W -Title ("JVM arg references " + $h.Name) -Evidence $arg -Path $vj.FullName -Source $dirName
            }
        }
        if ($json.libraries) {
            foreach ($lib in $json.libraries) {
                $ln = $lib.name
                if (-not $ln) { continue }
                $hits = Find-BrandHits $ln
                foreach ($h in $hits) {
                    Add-Finding -Category 'Mod' -Weight $h.W -Title ("Version JSON library: " + $h.Name) -Evidence $ln -Path $vj.FullName -Source $dirName
                }
            }
        }
    }

    # ------------------------------------------------------------ libraries
    $libDir = Join-Path $Dir 'libraries'
    if (Test-Path $libDir) {
        Get-ChildItem $libDir -Recurse -File -Filter '*.jar' -ErrorAction SilentlyContinue | ForEach-Object {
            $hits = Find-BrandHits $_.Name
            foreach ($h in $hits) {
                Add-Finding -Category 'Mod' -Weight $h.W -Title ("Library folder contains " + $h.Name) -Evidence $_.FullName -Path $_.FullName -Source $dirName
            }
        }
    }

    # ------------------------------------------------------------ crash dumps
    $hsFiles = New-Object System.Collections.Generic.List[object]
    foreach ($scanDir in @($Dir, (Join-Path $Dir 'logs'))) {
        if (Test-Path -LiteralPath $scanDir) {
            Get-ChildItem $scanDir -File -Filter 'hs_err_pid*.log' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending | Select-Object -First 3 |
                ForEach-Object { $hsFiles.Add($_) }
        }
    }
    foreach ($hs in $hsFiles) {
        $ht = Read-TextFile $hs.FullName 4000000
        if (-not $ht) { continue }
        $prob = ''
        if ($ht -match '(?m)^#\s+Problematic frame:\s*(.+)$') { $prob = $Matches[1].Trim() }
        Add-Finding -Category 'Crash' -Weight 45 -Title ("JVM fatal error dump: " + $hs.Name) -Evidence (Clean-Text ("problematic frame: " + $prob) 200) -Path $hs.FullName -Source $dirName

        $hsSeen = @{}
        $dllSeen = 0
        foreach ($line in ($ht -split "`r?`n")) {
            if ($line.Length -lt 6) { continue }

            if ($line -match '(?i)([A-Za-z]:\\[^"\s]+\.dll)') {
                $dll = $Matches[1]
                $leaf = Split-Path $dll -Leaf
                $skip = $false
                if ($global:AllowedDllRx -and $leaf -match $global:AllowedDllRx) { $skip = $true }
                if ($global:AllowedModulePathRx -and $dll -match $global:AllowedModulePathRx) { $skip = $true }
                if ($dll -match '^[A-Za-z]:\\Windows\\') { $skip = $true }
                if ($dll -match '^[A-Za-z]:\\Program Files') { $skip = $true }
                if (-not $skip) {
                    $dllSeen++
                    if ($dllSeen -le 6) {
                        Add-Finding -Category 'Module' -Weight 55 -Title ("Suspicious module in crash dump: " + $leaf) -Evidence $dll -Path $dll -Source 'hs_err'
                    }
                }
            }

            if ($line -notmatch '^\s+at |^\s*#|function:|libjvm|\.jar!|\.jar:') { continue }
            foreach ($h in (Find-BrandHits $line)) {
                if ($hsSeen.ContainsKey($h.Id)) { continue }
                $hsSeen[$h.Id] = $true
                Add-Finding -Category 'Crash' -Weight ([Math]::Min(90, $h.W)) -Title ("Crash dump mentions " + $h.Name) -Evidence (Clean-Text $line 180) -Path $hs.FullName -Source $dirName
            }
        }
        if ($hsSeen.Count -gt 0) { Send-Log ("Crash dump {0}: {1} signature hit(s)" -f $hs.Name, $hsSeen.Count) }
    }

    # ------------------------------------------------------------ summary
    if ($loader -eq 'Vanilla' -and $global:McState.DetectedJarLoader) { $loader = $global:McState.DetectedJarLoader }
    $summary = "Loader: $loader"
    if ($modsDir) { $summary += "; mods: " + (@(Get-ChildItem $modsDir -File -Filter '*.jar' -ErrorAction SilentlyContinue).Count) }
    if ($modCount -gt 0) { $summary += "; loader reported $modCount mods" }
    Add-Finding -Category 'Info' -Weight 0 -Title 'Instance profile' -Evidence $summary -Path $Dir -Source $dirName
    Send-Log $summary
}

# --------------------------------------------------------------------------
# Resource / texture packs - xray / transparency style packs
# --------------------------------------------------------------------------
function Get-PngDimensions {
    param($Entry)
    try {
        $s = $Entry.Open()
        try {
            $b = New-Object byte[] 24
            $n = $s.Read($b, 0, 24)
            if ($n -lt 24) { return $null }
            $w = ($b[16] * 16777216) + ($b[17] * 65536) + ($b[18] * 256) + $b[19]
            $h = ($b[20] * 16777216) + ($b[21] * 65536) + ($b[22] * 256) + $b[23]
            return @($w, $h)
        } finally { $s.Dispose() }
    } catch { return $null }
}

function Scan-ResourcePacks {
    param([string]$Dir, [string]$Source)

    $folders = @(
        (Join-Path $Dir 'resourcepacks'),
        (Join-Path $Dir 'server-resource-packs')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }

    if (-not $folders) { return }

    $checked = 0
    foreach ($rp in $folders) {
        $packs = @(Get-ChildItem -LiteralPath $rp -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in @('.zip', '.jar') })
        if ($packs.Count -gt 0) { Send-Log ("Scanning {0} pack(s) in {1}" -f $packs.Count, (Split-Path $rp -Leaf)) }

        foreach ($f in $packs) {
            $checked++
            $base = [System.IO.Path]::GetFileNameWithoutExtension($f.Name)

            if ($f.Extension -eq '.jar') {
                Add-Finding -Category 'ResourcePack' -Weight 45 -Title 'Jar file in resource packs folder' -Evidence $f.Name -Path $f.FullName -Source $Source
            }
            if ($base -match '(?i)x.?ray|wallhack|noclip|see.?through') {
                Add-Finding -Category 'ResourcePack' -Weight 80 -Title "Suspicious pack name: $base" -Evidence $f.Name -Path $f.FullName -Source $Source
            }
            foreach ($h in (Find-BrandHits $base)) {
                Add-Finding -Category 'ResourcePack' -Weight $h.W -Title ("Cheat pack: " + $h.Name) -Evidence $f.Name -Path $f.FullName -Source $Source
            }

            $zip = Open-Zip $f.FullName
            if (-not $zip) { continue }
            try {
                $names = @($zip.Entries | ForEach-Object { $_.FullName })
                if (@($names | Where-Object { $_ -eq 'fabric.mod.json' -or $_ -eq 'META-INF/mods.toml' }).Count -gt 0) {
                    Add-Finding -Category 'ResourcePack' -Weight 60 -Title 'Mod disguised as a resource pack' -Evidence $f.Name -Path $f.FullName -Source $Source
                }

                $mcmeta = Get-ZipEntryText $zip 'pack.mcmeta'
                if ($mcmeta -and $mcmeta -match '(?i)"description"\s*:\s*"([^"]*)"') {
                    $desc = $Matches[1]
                    if ($desc -match '(?i)x.?ray|wallhack|noclip|see.?through') {
                        Add-Finding -Category 'ResourcePack' -Weight 78 -Title 'Suspicious pack description' -Evidence ("$($f.Name): $desc") -Path $f.FullName -Source $Source
                    }
                    foreach ($h in (Find-BrandHits $desc)) {
                        Add-Finding -Category 'ResourcePack' -Weight $h.W -Title ("Pack description: " + $h.Name) -Evidence $desc -Path $f.FullName -Source $Source
                    }
                }

                $blocks = @($zip.Entries | Where-Object { $_.FullName -like 'assets/minecraft/textures/block/*.png' })
                if ($blocks.Count -ge 8) {
                    $flat = 0
                    $tiny = 0
                    $sampled = 0
                    foreach ($e in $blocks) {
                        if ($sampled -ge 150) { break }
                        $sampled++
                        if ($e.Length -lt 200) { $flat++ }
                        $dim = Get-PngDimensions $e
                        if ($dim -and $dim[0] -le 4 -and $dim[1] -le 4) { $tiny++ }
                    }
                    if ($flat -ge 20 -or $tiny -ge 20) {
                        Add-Finding -Category 'ResourcePack' -Weight 78 -Title 'Suspicious block textures' `
                            -Evidence ("{0}: {1}/{2} block textures are flat (<200 B), {3} are 4x4 or smaller" -f $f.Name, $flat, $sampled, $tiny) `
                            -Path $f.FullName -Source $Source
                    } elseif ($flat -ge 8 -or $tiny -ge 8) {
                        Add-Finding -Category 'ResourcePack' -Weight 45 -Title 'Unusually flat block textures' `
                            -Evidence ("{0}: {1}/{2} flat, {3} tiny" -f $f.Name, $flat, $sampled, $tiny) `
                            -Path $f.FullName -Source $Source
                    }
                }
            } finally { $zip.Dispose() }
        }

        # unzipped pack folders
        foreach ($d in (Get-ChildItem -LiteralPath $rp -Directory -ErrorAction SilentlyContinue)) {
            $checked++
            $mcmeta = Join-Path $d.FullName 'pack.mcmeta'
            if (-not (Test-Path -LiteralPath $mcmeta)) { continue }
            $desc = ''
            try { if ((Get-Content -LiteralPath $mcmeta -Raw) -match '(?i)"description"\s*:\s*"([^"]*)"') { $desc = $Matches[1] } } catch { }
            if ($desc -match '(?i)x.?ray|wallhack|noclip') {
                Add-Finding -Category 'ResourcePack' -Weight 78 -Title 'Suspicious pack description' -Evidence ("$($d.Name): $desc") -Path $d.FullName -Source $Source
            }
            $blockDir = Join-Path $d.FullName 'assets\minecraft\textures\block'
            if (Test-Path -LiteralPath $blockDir) {
                $pngs = @(Get-ChildItem -LiteralPath $blockDir -File -Filter '*.png' -ErrorAction SilentlyContinue)
                if ($pngs.Count -ge 8) {
                    $flat = @($pngs | Where-Object { $_.Length -lt 200 }).Count
                    if ($flat -ge 20) {
                        Add-Finding -Category 'ResourcePack' -Weight 78 -Title 'Suspicious block textures' -Evidence ("{0}: {1}/{2} block textures are flat" -f $d.Name, $flat, $pngs.Count) -Path $d.FullName -Source $Source
                    }
                }
            }
        }
    }
    if ($checked -gt 0) { Send-Log "Resource packs: checked $checked" }
}

# --------------------------------------------------------------------------
# Jar analysis
# --------------------------------------------------------------------------
function Scan-JarFile {
    param([string]$Path, [string]$Source = '', [double]$Weight = 1.0)

    $leaf = Split-Path $Path -Leaf
    $size = 0
    try { $size = (New-Object System.IO.FileInfo($Path)).Length } catch { return }

    # name based signatures
    $hits = Find-BrandHits $leaf
    foreach ($h in $hits) {
        Add-Finding -Category 'Mod' -Weight $h.W -Title ("Cheat jar name: " + $h.Name) -Evidence ("$leaf ($(Format-Size $size))") -Path $Path -Source $Source
    }
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($leaf)
    if ($hits.Count -eq 0 -and (Test-SuspiciousToken $baseName)) {
        Add-Finding -Category 'Mod' -Weight 40 -Title 'Suspicious jar name' -Evidence $leaf -Path $Path -Source $Source
    }
    # fake library name: looks like a known artifact but is not a real one
    if ($baseName -match '^(fabric|forge|neoforge|quilt|minecraft)[-_]' -and -not (Test-LegitModName $baseName) -and $hits.Count -eq 0) {
        Add-Finding -Category 'Mod' -Weight 45 -Title 'Jar disguises as a core library' -Evidence $leaf -Path $Path -Source $Source
    }

    $zip = Open-Zip $Path
    if (-not $zip) {
        Add-Finding -Category 'Mod' -Weight 30 -Title 'Unreadable jar in mods folder' -Evidence $leaf -Path $Path -Source $Source
        return
    }

    try {
        $names = @($zip.Entries | ForEach-Object { $_.FullName })

        # manifest
        $mf = Get-ZipEntryText $zip 'META-INF/MANIFEST.MF'
        if ($mf) {
            if ($mf -match '(?im)^Premain-Class:\s*(\S+)') {
                Add-Finding -Category 'Agent' -Weight 85 -Title 'Java agent jar (Premain-Class)' -Evidence ("$leaf -> " + $Matches[1]) -Path $Path -Source $Source
            }
            if ($mf -match '(?im)^(Agent-Class|Launcher-Agent-Class):\s*(\S+)') {
                Add-Finding -Category 'Agent' -Weight 85 -Title 'Java agent jar (Agent-Class)' -Evidence ("$leaf -> " + $Matches[2]) -Path $Path -Source $Source
            }
        }

        # mod metadata
        $hasMeta = $false
        $modId = $null
        $fj = Get-ZipEntryText $zip 'fabric.mod.json'
        if ($fj) {
            $hasMeta = $true
            $global:McState.DetectedJarLoader = 'Fabric'
            if ($fj -match '"id"\s*:\s*"([^"]+)"') { $modId = $Matches[1] }
        }
        if (-not $hasMeta) {
            foreach ($cand in @('META-INF/mods.toml', 'META-INF/neoforge.mods.toml', 'mcmod.info', 'quilt.mod.json')) {
                $t = Get-ZipEntryText $zip $cand
                if ($t) {
                    $hasMeta = $true
                    $global:McState.DetectedJarLoader = 'Forge/NeoForge'
                    if ($t -match '(?m)^\s*modId\s*=\s*"([^"]+)"') { $modId = $Matches[1] }
                    elseif ($t -match '"modid"\s*:\s*"([^"]+)"') { $modId = $Matches[1] }
                    break
                }
            }
        }

        if ($modId) {
            $mh = Find-BrandHits $modId
            foreach ($h in $mh) {
                Add-Finding -Category 'Mod' -Weight $h.W -Title ("Cheat mod id: " + $h.Name) -Evidence ("$leaf -> modId=$modId") -Path $Path -Source $Source
            }
            if ($mh.Count -eq 0 -and -not (Test-LegitModName $modId)) {
                Add-Finding -Category 'Mod' -Weight 20 -Title "Unknown mod id: $modId" -Evidence $leaf -Path $Path -Source $Source
            }
        } elseif (-not $hasMeta) {
            Add-Finding -Category 'Mod' -Weight 55 -Title 'Jar in mods folder has no mod metadata' -Evidence ("$leaf ($(Format-Size $size))") -Path $Path -Source $Source
        }

        # entry names: brand packages and obfuscated namespaces
        $checked = 0
        $randomSeen = 0
        foreach ($n in $names) {
            $checked++
            if ($checked -gt 6000) { break }
            $bh = Find-BrandHits $n
            foreach ($h in $bh) {
                Add-Finding -Category 'Mod' -Weight $h.W -Title ("Cheat package inside jar: " + $h.Name) -Evidence ("$leaf -> $n") -Path $Path -Source $Source
                $checked = 6001
                break
            }
            if ($randomSeen -lt 1 -and $n -match '\.class$') {
                $seg = ($n -replace '\.class$', '') -split '[/\\]' | Select-Object -Last 1
                if (Test-SuspiciousToken $seg) {
                    $randomSeen++
                    Add-Finding -Category 'Mod' -Weight 22 -Title 'Obfuscated class in jar' -Evidence ("$leaf -> $n") -Path $Path -Source $Source
                }
            }
        }

        # nested payload jar outside META-INF/jars
        foreach ($n in $names) {
            if ($n -match '\.jar$' -and $n -notmatch '^META-INF/jars/') {
                Add-Finding -Category 'Mod' -Weight 45 -Title 'Nested jar payload' -Evidence ("$leaf -> $n") -Path $Path -Source $Source
            }
        }
    } finally {
        $zip.Dispose()
    }
}
