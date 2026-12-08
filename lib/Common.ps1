<#
    Common.ps1 - signature database, findings bus, shared helpers.
    Dot-sourced by both the GUI host and the scan job.
#>

# ---------------------------------------------------------------- signature DB

$global:CheatBrands = @(
    @{ Id='wurst';        Rx='wurst';                                      Name='Wurst Client';        Cat='Cheat client'; W=95; Mem=@('wurstclient','wurst') }
    @{ Id='meteor';       Rx='meteor[-\s]?client|meteordevelopment[./]meteorclient'; Name='Meteor Client'; Cat='Cheat client'; W=95; Mem=@('meteorclient') }
    @{ Id='liquidbounce'; Rx='liquidbounce|ccbluex';                       Name='LiquidBounce';        Cat='Cheat client'; W=95; Mem=@('liquidbounce','ccbluex') }
    @{ Id='baritone';     Rx='cabaletta|baritone';                         Name='Baritone (pathing bot)'; Cat='Pathing bot'; W=45; Mem=@('baritone','cabaletta') }
    @{ Id='aristois';     Rx='aristois';                                   Name='Aristois';            Cat='Cheat client'; W=95; Mem=@('aristois') }
    @{ Id='impact';       Rx='impactclient|impact[-\s]client';             Name='Impact';              Cat='Cheat client'; W=90; Mem=@('impactclient') }
    @{ Id='sigma';        Rx='sigmaclient|sigma[-\s]client|sigma-java';    Name='Sigma';               Cat='Cheat client'; W=90; Mem=@('sigmaclient') }
    @{ Id='future';       Rx='futureclient|future[-\s]client';             Name='Future';              Cat='Cheat client'; W=90; Mem=@('futureclient') }
    @{ Id='kami';         Rx='kamiblue|zeroeightysix|\bkami\b';            Name='KAMI Blue';           Cat='Cheat client'; W=85; Mem=@('kamiblue','zeroeightysix') }
    @{ Id='ares';         Rx='aresclient|ares[-\s]client';                 Name='Ares';                Cat='Cheat client'; W=85; Mem=@('aresclient') }
    @{ Id='rusherhack';   Rx='rusherhack';                                 Name='RusherHack';          Cat='Cheat client'; W=95; Mem=@('rusherhack') }
    @{ Id='konas';        Rx='\bkonas\b';                                  Name='Konas';               Cat='Cheat client'; W=90; Mem=@('konas') }
    @{ Id='astolfo';      Rx='astolfo';                                    Name='Astolfo';             Cat='Cheat client'; W=90; Mem=@('astolfo') }
    @{ Id='novo';         Rx='novoclient|novo[-\s]client';                 Name='Novo';                Cat='Cheat client'; W=85; Mem=@('novoclient') }
    @{ Id='raven';        Rx='ravenclient|raven[-\s]client|ravenbs';       Name='Raven BS';            Cat='Cheat client'; W=85; Mem=@('ravenclient','ravenbs') }
    @{ Id='pandora';      Rx='pandoraclient';                              Name='Pandora';             Cat='Cheat client'; W=85; Mem=@('pandoraclient') }
    @{ Id='prodigy';      Rx='prodigyclient';                              Name='Prodigy';             Cat='Cheat client'; W=85; Mem=@('prodigyclient') }
    @{ Id='tenacity';     Rx='tenacityclient|tenacity[-\s]client';         Name='Tenacity';            Cat='Cheat client'; W=85; Mem=@('tenacityclient') }
    @{ Id='doomsday';     Rx='doomsday';                                   Name='Doomsday';            Cat='Cheat client'; W=95; Mem=@('doomsday') }
    @{ Id='moon';         Rx='moonclient|moon[-\s]client';                 Name='Moon';                Cat='Cheat client'; W=80; Mem=@('moonclient') }
    @{ Id='lambda';       Rx='lambdaclient|lambda[-\s]client';             Name='Lambda';              Cat='Cheat client'; W=85; Mem=@('lambdaclient') }
    @{ Id='seppuku';      Rx='seppuku';                                    Name='Seppuku';             Cat='Cheat client'; W=85; Mem=@('seppuku') }
    @{ Id='phobos';       Rx='phobos';                                     Name='Phobos';              Cat='Cheat client'; W=80; Mem=@('phobos') }
    @{ Id='bleachhack';   Rx='bleachhack';                                 Name='BleachHack';          Cat='Cheat client'; W=85; Mem=@('bleachhack') }
    @{ Id='entropy';      Rx='entropyclient|entropy[-\s]client';           Name='Entropy';             Cat='Cheat client'; W=85; Mem=@('entropyclient') }
    @{ Id='vape';         Rx='vape\.gg|vapeclient|vape[-\s]client';        Name='Vape';                Cat='Cheat client'; W=95; Mem=@('vapeclient','vape.gg') }
    @{ Id='thunderhack';  Rx='thunderhack|thunder\.hack';                  Name='ThunderHack';         Cat='Cheat client'; W=90; Mem=@('thunderhack') }
    @{ Id='catlean';      Rx='catlean';                                    Name='CatLean';             Cat='Cheat client'; W=90; Mem=@('catlean') }
    @{ Id='ventura';      Rx='venturaclient|ventura[-\s]client|ventura\.wtf'; Name='Ventura';          Cat='Cheat client'; W=90; Mem=@('venturaclient') }
    @{ Id='grimclient';   Rx='grimclient|grim[-\s]client';                 Name='Grim Client';         Cat='Cheat client'; W=85; Mem=@('grimclient') }
)

# Config / data folders that only cheat clients create inside a game directory.
$global:CheatConfigDirs = @(
    @{ Name='wurst';        Dir='wurst';          W=90 }
    @{ Name='.wurst';       Dir='.wurst';         W=90 }
    @{ Name='meteor-client';Dir='meteor-client';  W=90 }
    @{ Name='.meteor';      Dir='.meteor';        W=90 }
    @{ Name='liquidbounce'; Dir='liquidbounce';   W=90 }
    @{ Name='baritone';     Dir='baritone';       W=40 }
    @{ Name='aristois';     Dir='aristois';       W=90 }
    @{ Name='.impact';      Dir='.impact';        W=90 }
    @{ Name='sigma';        Dir='sigma';          W=85 }
    @{ Name='rusherhack';   Dir='rusherhack';     W=90 }
    @{ Name='konas';        Dir='konas';          W=85 }
    @{ Name='astolfo';      Dir='astolfo';        W=85 }
    @{ Name='kami';         Dir='kami';           W=80 }
    @{ Name='ares';         Dir='ares';           W=80 }
    @{ Name='raven';        Dir='raven';          W=80 }
    @{ Name='novo';         Dir='novo';           W=80 }
    @{ Name='tenacity';     Dir='tenacity';       W=80 }
    @{ Name='pandora';      Dir='pandora';        W=80 }
    @{ Name='prodigy';      Dir='prodigy';        W=80 }
    @{ Name='seppuku';      Dir='seppuku';        W=80 }
    @{ Name='phobos';       Dir='phobos';         W=75 }
    @{ Name='doomsday';     Dir='doomsday';       W=90 }
    @{ Name='thunderhack';  Dir='thunderhack';    W=90 }
    @{ Name='catlean';      Dir='catlean';        W=90 }
    @{ Name='ventura';      Dir='ventura';        W=85 }
    @{ Name='grim';         Dir='grim';           W=80 }
)

# Real mod ids. Anything in mods\ that is not here and carries no mod metadata
# is treated as suspicious.
$global:LegitModRx = '^(fabric|fabric-api|fabricloader|forge|neoforge|quilt|quilted|minecraft|mc[a-z]*|mod[a-z]*|lib[a-z]*|api[a-z]*|optifine|sodium|sodium-extra|iris|oculus|rubidium|embeddium|lithium|krypton|indium|ferritecore|cloth-config|architectury|reach-entity-attributes|fabric-api-base|fabric-loader|rei|roughlyenoughitems|jei|xaeros?[a-z]*|journeymap|appleskin|patchouli|curios|trinkets|geckolib|creativecore|placebo|iceberg|puzzles-lib|yacl|modmenu|modernfix|immediatelyfast|entityculling|c2me|noisium|badoptimizations|distanthorizons|waystones|balm|bookshelf|collective|configured|corpse|darkmodeeverywhere|fallingleaves|ftb[a-z-]*|libraryferret|cofh[a-z]*|tconstruct|mantle|create|flywheel|epicfight|alexsmobs|citadel|terrablender|biomesoplenty|byg|oh-the-biomes|twilightforest|aether|farmersdelight|sereneseasons|sophisticated[a-z]*|storagedrawers|jade|wthit|hwyla|invtweaks|emi|emi[a-z]*|continuity|indium|lambdabettergrass|lambda[a-z]*|fabric-language-kotlin|kotlinforforge|owo-lib|trinkets|fzzy[a-z]*|satin|smoothboot|starlight|lazydfu|ferrite|memoryleakfix|debugify|fabric-rendering[a-z-]*|fabric-[a-z-]+|minecraft-[a-z-]+|forge-[a-z-]+|neoforge-[a-z-]+)'

# Overlay / GPU / AV modules that legitimately live inside a game process.
$global:AllowedDllRx = '^(jvm|java|zip|net|nio|management|instrument|sunec|jsvml|verify|dt_shmem|dt_socket|attach|jawt|awt|fontmanager|lcms|freetype|harfbuzz|prism|javafx[a-z0-9_]*|jimage|jli|jpackage|w2k_lsa_auth|management_agent|rmi|unpack|extnet|j2pcsc|jaccessinspector|jaccesswalker|jna[0-9]*|lwjgl[a-z0-9_]*|jemalloc|openal|sdl[23]?|spirv-cross|shaderc|glfw|tracy|zstd|libc\+\+|libunwind|nvoglv64|nvcuda|nvwgf2umx|nvapi64|nvngx[a-z0-9_]*|ig[0-9a-z]+icd64|amdxc64|amdvlk64|opengl32|glu32|atio6axx|atiu9pag|gameoverlayrenderer64|DiscordHook64|DiscordHook|RTSSHooks64|RTSSHooks|NahimicOSD|Nahimic2OSD|Overlay|xinput1_3|xinput9_1_0|d3dcompiler_[0-9]+|d3d11|d3d9|d3d12|dxgi|dwmapi|textshaping|medal-hook64|graphics-hook64|we-graphics-hook64|MpOav|MpClient|mpengine)\.dll$'

# Paths that are normal places for a game process to load native libraries from.
$global:AllowedModulePathRx = '(?i)\\lwjgl_[^\\]+\\|\\obs-studio-hook\\|\\Medal\\HookDLL\\|\\Windows Defender\\|\\AppData\\Local\\Temp\\jna-[0-9]+\\|\\NVIDIA\\|\\AMD\\|\\Intel\\|\\WindowsApps\\|\\Microsoft\\EdgeWebView\\|\\Discord\\|\\Overwolf\\|\\RivaTuner|\\Nahimic\\|\\ProgramData\\Microsoft\\Windows Defender\\'

# Classloaders that are normal in a Minecraft JVM.
$global:LoaderAllowRx = '<boot|ClassLoaders\$(App|Platform)ClassLoader|^jdk\.|^sun\.|^com\.sun\.|^java\.|Knot|Launch|FML|ModLauncher|TransformingClassLoader|DelegatingClassLoader|URLClassLoader|SecureClassLoader|BuiltinClassLoader|fabric|quilt|forge|neoforged|Mixin|^net\.minecraft|cpw\.mods|org\.spongepowered'

$global:BenignExeRx = '^(msedge|chrome|firefox|opera|brave|vivaldi|java|javaw|javaws|jcmd|jstack|jps|explorer|cmd|powershell|pwsh|conhost|csrss|wininit|winlogon|services|lsass|svchost|smartscreen|searchhost|shellexperiencehost|startmenuexperiencehost|textinputhost|applicationframehost|runtimebroker|dllhost|taskhostw|ctfmon|sihost|systemsettings|msmpeng|securityhealthservice|msiexec|trustedinstaller|setup|install|unins\d*|update|updater|discord|spotify|steam|steamwebhelper|epicgameslauncher|galaxyclient|battle\.net|obs64|obs32|code|devenv|notepad|notepad\+\+|7zfm|winrar|winrar|winzip|everything|processhacker|systeminformer|autoruns|procexp|procmon|tcpview|psiphon3|v2ray|clash|nekoray)'

# ---------------------------------------------------------------- findings bus

if (-not $global:McState) {
    $global:McState = @{
        BusPath   = $null
        Findings  = (New-Object System.Collections.Generic.List[object])
        Admin     = $false
        StartedAt = (Get-Date)
    }
}
function Write-BusLine {
    param([string]$File, [string]$Line)
    if (-not $global:McState.BusPath) { return }
    $p = Join-Path $global:McState.BusPath $File
    try {
        $enc = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::AppendAllText($p, $Line + "`n", $enc)
    } catch { }
}

function Send-Log {
    param([string]$Text, [string]$Level = 'info')
    if (-not $global:McState.BusPath) {
        if ($Level -eq 'error' -or $Level -eq 'warn') { Write-Host "[$($Level.ToUpper())] $Text" -ForegroundColor DarkYellow }
        return
    }
    Write-BusLine 'run.log' ("[{0}] {1}" -f $Level.ToUpper(), $Text)
}

function Send-Finding {
    param($Finding)
    if (-not $global:McState.BusPath) { return }
    Write-BusLine 'findings.jsonl' ($Finding | ConvertTo-Json -Compress -Depth 4)
}

function Get-SeverityFromWeight {
    param([int]$Weight)
    if ($Weight -ge 85) { return 'Critical' }
    if ($Weight -ge 60) { return 'High' }
    if ($Weight -ge 30) { return 'Medium' }
    return 'Info'
}

function Clean-Text {
    param([string]$Text, [int]$Max = 300)
    if (-not $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    return $t
}

function Add-Finding {
    param(
        [string]$Category,
        [int]$Weight,
        [string]$Title,
        [string]$Evidence = '',
        [string]$Path = '',
        [string]$Source = ''
    )
    if (-not $global:McState.Seen) { $global:McState.Seen = @{} }
    $key = "$Category|$Title|$Path"
    if ($global:McState.Seen.ContainsKey($key)) { return }
    $global:McState.Seen[$key] = $true

    $f = [pscustomobject]@{
        Time     = (Get-Date).ToString('HH:mm:ss')
        Severity = (Get-SeverityFromWeight $Weight)
        Weight   = [int]$Weight
        Category = $Category
        Title    = $Title
        Evidence = (Clean-Text $Evidence)
        Path     = $Path
        Source   = $Source
    }
    $global:McState.Findings.Add($f) | Out-Null
    Send-Finding $f
}

# ---------------------------------------------------------------- heuristics

function Find-BrandHits {
    param([string]$Text)
    $out = New-Object System.Collections.Generic.List[object]
    if ([string]::IsNullOrWhiteSpace($Text)) { return ,$out }
    $low = $Text.ToLowerInvariant()
    foreach ($b in $global:CheatBrands) {
        if ($low -match $b.Rx) { $out.Add($b) }
    }
    return ,$out
}

function Get-ShannonEntropy {
    param([string]$Text)
    if (-not $Text) { return 0 }
    $counts = @{}
    foreach ($c in $Text.ToCharArray()) {
        $k = [string]$c
        if ($counts.ContainsKey($k)) { $counts[$k]++ } else { $counts[$k] = 1 }
    }
    $len = [double]$Text.Length
    $e = 0.0
    foreach ($v in $counts.Values) {
        $p = $v / $len
        $e -= $p * [Math]::Log($p, 2)
    }
    return [Math]::Round($e, 3)
}

# Detects obfuscated / generated identifiers such as CoUOaw or ZWXnmEj.
function Test-SuspiciousToken {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $core = $Name.Trim()
    if ($core -match '[./\\]') { $core = ($core -split '[./\\]')[-1] }
    # anonymous / inner classes: Outer$1, Outer$Inner -> Outer
    if ($core -match '\$') { $core = ($core -split '\$')[0] }
    if ($core.Length -lt 6 -or $core.Length -gt 40) { return $false }
    if ($core -notmatch '^[A-Za-z0-9_]+$') { return $false }
    if ($core -match '^[A-Z]{2,}[A-Z][a-z]+$') { return $false }   # HTTPServer
    if ($core -match '^[A-Z][a-z]+[A-Z][a-z]+$') { return $false }  # ClassName
    if ($core -match '^[a-z0-9_]+$') { return $false }              # lowercase_pkg
    $letters = ([regex]::Matches($core, '[A-Za-z]')).Count
    if ($letters -lt 5) { return $false }
    $upper = ([regex]::Matches($core, '[A-Z]')).Count
    if ($upper -lt 2) { return $false }
    $trans = 0
    for ($i = 1; $i -lt $core.Length; $i++) {
        if ([char]::IsUpper($core[$i - 1]) -ne [char]::IsUpper($core[$i])) { $trans++ }
    }
    $vowels = ([regex]::Matches($core, '[aeiouAEIOU]')).Count
    $vowelRatio = $vowels / [double]$letters
    $maxCons = 0; $run = 0
    foreach ($ch in $core.ToCharArray()) {
        if ($ch -match '[b-df-hj-np-tv-xzB-DF-HJ-NP-TV-XZ]') { $run++; if ($run -gt $maxCons) { $maxCons = $run } } else { $run = 0 }
    }
    $score = 0
    if ($trans -ge 3) { $score += 2 }
    if ($trans -ge 3 -and ($trans / [double]$core.Length) -ge 0.45) { $score += 2 }
    if ($vowelRatio -lt 0.3) { $score += 2 }
    if ($maxCons -ge 4) { $score += 2 }
    if ($vowelRatio -gt 0.62) { $score += 1 }
    if ($core -match '\d') { $score += 1 }
    return ($score -ge 4)
}

function Test-LegitModName {
    param([string]$Name)
    if (-not $Name) { return $false }
    $n = ($Name.ToLowerInvariant() -replace '[-_. ]v?\d[\d._\-]*$', '')
    if ($global:LegitModRx -and $n -match $global:LegitModRx) { return $true }
    return $false
}

# ---------------------------------------------------------------- file helpers

function Read-TextFile {
    param([string]$Path, [int]$MaxBytes = 8388608)
    try {
        if ($Path -like '*.gz') {
            $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
            try {
                $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionMode]::Decompress)
                try {
                    $sr = New-Object System.IO.StreamReader($gz)
                    try { return $sr.ReadToEnd() } finally { $sr.Dispose() }
                } finally { $gz.Dispose() }
            } finally { $fs.Dispose() }
        }
        $len = (New-Object System.IO.FileInfo($Path)).Length
        if ($len -le $MaxBytes) {
            return [System.IO.File]::ReadAllText($Path)
        }
        $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $buf = New-Object byte[] $MaxBytes
            $n = $fs.Read($buf, 0, $MaxBytes)
            return [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
        } finally { $fs.Dispose() }
    } catch { return $null }
}

function Get-FileSha256 {
    param([string]$Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
            try {
                $hash = $sha.ComputeHash($fs)
                return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
            } finally { $fs.Dispose() }
        } finally { $sha.Dispose() }
    } catch { return $null }
}

function Open-Zip {
    param([string]$Path)
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        return [System.IO.Compression.ZipFile]::OpenRead($Path)
    } catch { return $null }
}

function Get-ZipEntryText {
    param($Zip, [string]$EntryName)
    $e = $Zip.Entries | Where-Object { $_.FullName -eq $EntryName } | Select-Object -First 1
    if (-not $e) { return $null }
    try {
        $s = $e.Open()
        try {
            $r = New-Object System.IO.StreamReader($s)
            try { return $r.ReadToEnd() } finally { $r.Dispose() }
        } finally { $s.Dispose() }
    } catch { return $null }
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N1} KB' -f ($Bytes / 1KB)) }
    return "$Bytes B"
}
