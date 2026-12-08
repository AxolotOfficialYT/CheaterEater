#Requires -Version 5.1
<#
    Minecraft Integrity Scanner - WPF front end.

    Run with:  powershell -STA -File MCCheatScan.ps1
    or just double-click Run.bat / launch CheaterEater.exe
#>
[CmdletBinding()]
param(
    [switch]$SelfTest
)

$ErrorActionPreference = 'Stop'
$script:Root = if ($PSScriptRoot) { $PSScriptRoot } elseif ($env:CHEATEREATER_DIR) { $env:CHEATEREATER_DIR } else { (Get-Location).Path }

# ---------------------------------------------------------------- STA guard
if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    Write-Error 'MCCheatScan.ps1 must run in an STA thread. Launch CheaterEater.exe or use Run.bat.'
    return
}

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase
Add-Type -AssemblyName System.Xaml
Add-Type -AssemblyName System.Windows.Forms

$ErrorActionPreference = 'Continue'

foreach ($libFile in (Get-ChildItem (Join-Path $script:Root 'lib') -Filter '*.ps1' | Sort-Object Name)) {
    . ([scriptblock]::Create([System.IO.File]::ReadAllText($libFile.FullName)))
}

# ---------------------------------------------------------------- state
$script:Job = $null
$script:Bus = $null
$script:BusRoot = Join-Path $env:TEMP 'mc-integrity-scanner'
$script:Findings = New-Object System.Collections.ArrayList
$script:LogSeen = 0
$script:FindSeen = 0
$script:Suppress = $false
$script:CustomPath = ''
$script:LastGoodLauncher = ''

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$script:IsAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$global:McState.Admin = $script:IsAdmin

function Brush([string]$hex) {
    $c = [Windows.Media.Color]::FromRgb(
        [Convert]::ToByte($hex.Substring(1, 2), 16),
        [Convert]::ToByte($hex.Substring(3, 2), 16),
        [Convert]::ToByte($hex.Substring(5, 2), 16))
    return New-Object Windows.Media.SolidColorBrush($c)
}

$script:BrushCritical = Brush '#FBEAE7'
$script:BrushHigh     = Brush '#FDF4E3'
$script:BrushMedium   = Brush '#F8F6EC'

# ---------------------------------------------------------------- window
$xamlPath = Join-Path $script:Root 'ui\MainWindow.xaml'
$xml = [xml](Get-Content -LiteralPath $xamlPath -Raw)
$reader = New-Object System.Xml.XmlNodeReader $xml
$window = [Windows.Markup.XamlReader]::Load($reader)

function Get-Ctl([string]$name) {
    $c = $window.FindName($name)
    if (-not $c) { throw "Control '$name' not found in XAML" }
    return $c
}

$LauncherBox   = Get-Ctl 'LauncherBox'
$InstanceBox   = Get-Ctl 'InstanceBox'
$PathBox       = Get-Ctl 'PathBox'
$BrowseBtn     = Get-Ctl 'BrowseBtn'
$ProcessBox    = Get-Ctl 'ProcessBox'
$RefreshProc   = Get-Ctl 'RefreshProcBtn'
$ChkInstance   = Get-Ctl 'ChkInstance'
$ChkProcess    = Get-Ctl 'ChkProcess'
$ChkMemory     = Get-Ctl 'ChkMemory'
$ChkDeep       = Get-Ctl 'ChkDeep'
$ChkHistogram  = Get-Ctl 'ChkHistogram'
$ChkNtfs       = Get-Ctl 'ChkNtfs'
$ChkFullMft    = Get-Ctl 'ChkFullMft'
$ChkPrefetch   = Get-Ctl 'ChkPrefetch'
$ChkLoose      = Get-Ctl 'ChkLoose'
$ScanBtn       = Get-Ctl 'ScanBtn'
$CancelBtn     = Get-Ctl 'CancelBtn'
$OpenFolderBtn = Get-Ctl 'OpenFolderBtn'
$ExportBtn     = Get-Ctl 'ExportBtn'
$RiskBadge     = Get-Ctl 'RiskBadge'
$RiskText      = Get-Ctl 'RiskText'
$CountText     = Get-Ctl 'CountText'
$FilterBox     = Get-Ctl 'FilterBox'
$FindingsGrid  = Get-Ctl 'FindingsGrid'
$ActivityBox   = Get-Ctl 'ActivityBox'
$StatusText    = Get-Ctl 'StatusText'
$BusyBar       = Get-Ctl 'BusyBar'
$AdminBadge    = Get-Ctl 'AdminBadge'
$AdminText     = Get-Ctl 'AdminText'

# ---------------------------------------------------------------- chrome
if ($script:IsAdmin) {
    $AdminText.Text = 'Elevated - NTFS enabled'
    $AdminBadge.Background = Brush '#EAF4EC'
    $AdminBadge.BorderBrush = Brush '#BFDCC6'
    $AdminText.Foreground = Brush '#24603A'
} else {
    $AdminText.Text = 'Not elevated - NTFS off'
    $ChkNtfs.IsChecked = $false
    $ChkNtfs.IsEnabled = $false
    $ChkFullMft.IsEnabled = $false
}

$FindingsGrid.add_LoadingRow({
    param($sender, $e)
    $item = $e.Row.Item
    if (-not $item) { return }
    try {
        switch ([string]$item.Severity) {
            'Critical' { $e.Row.Background = $script:BrushCritical }
            'High'     { $e.Row.Background = $script:BrushHigh }
            'Medium'   { $e.Row.Background = $script:BrushMedium }
            default    { $e.Row.Background = [Windows.Media.Brushes]::White }
        }
        if ($item.Path) { $e.Row.ToolTip = [string]$item.Path }
    } catch { }
})

# ---------------------------------------------------------------- launchers
try {
    foreach ($l in (Get-McLaunchers)) { [void]$LauncherBox.Items.Add($l) }
    $LauncherBox.DisplayMemberPath = 'Label'
} catch { }

$InstanceBox.DisplayMemberPath = 'Name'
$ProcessBox.DisplayMemberPath = 'Title'

function Select-McFolder {
    param([string]$Initial)
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    $dlg.Description = 'Select the Minecraft game directory - the folder that contains logs\ and mods\'
    $dlg.ShowNewFolderButton = $false
    if ($Initial -and (Test-Path -LiteralPath $Initial)) { $dlg.SelectedPath = $Initial }
    if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { return $dlg.SelectedPath }
    return $null
}

function Update-Instances {
    if ($script:Suppress) { return }
    $script:Suppress = $true
    try {
        $InstanceBox.Items.Clear()
        $sel = $LauncherBox.SelectedItem
        if ($sel -and $sel.Id -eq 'custom') {
            if ($script:CustomPath -and (Test-Path -LiteralPath $script:CustomPath)) {
                [void]$InstanceBox.Items.Add([pscustomobject]@{
                    Name     = (Split-Path $script:CustomPath -Leaf)
                    Path     = $script:CustomPath
                    Launcher = 'custom'
                })
                $InstanceBox.SelectedIndex = 0
            }
        } elseif ($sel) {
            foreach ($i in (Get-McInstances -LauncherId $sel.Id)) { [void]$InstanceBox.Items.Add($i) }
            if ($InstanceBox.Items.Count -gt 0) {
                $InstanceBox.SelectedIndex = 0
                $script:LastGoodLauncher = $sel.Id
            }
        }
    } finally { $script:Suppress = $false }
    $picked = $InstanceBox.SelectedItem
    if ($picked -and $picked.Path) { $PathBox.Text = $picked.Path }
}

function Update-Processes {
    $script:Suppress = $true
    try {
        $ProcessBox.Items.Clear()
        foreach ($p in (Get-McProcesses)) { [void]$ProcessBox.Items.Add($p) }
    } finally { $script:Suppress = $false }
}

$LauncherBox.add_SelectionChanged({
    $sel = $LauncherBox.SelectedItem
    if ($sel -and $sel.Id -eq 'custom') {
        # show the picker after the dropdown has closed, otherwise it fights the popup
        $window.Dispatcher.BeginInvoke([Action]{
            $folder = Select-McFolder -Initial $script:CustomPath
            if ($folder) {
                $script:CustomPath = $folder
                Update-Instances
                $StatusText.Text = "Custom game directory: $folder"
            } elseif ($script:CustomPath) {
                Update-Instances
                $StatusText.Text = "Custom game directory: $($script:CustomPath)"
            } else {
                $InstanceBox.Items.Clear()
                $PathBox.Text = ''
                $prev = $script:LastGoodLauncher
                if ($prev) {
                    for ($i = 0; $i -lt $LauncherBox.Items.Count; $i++) {
                        if ($LauncherBox.Items[$i].Id -eq $prev) { $LauncherBox.SelectedIndex = $i; break }
                    }
                }
                $StatusText.Text = 'Custom: press Browse to pick the folder that contains logs\ and mods\'
            }
        }) | Out-Null
        return
    }
    Update-Instances
})

$InstanceBox.add_SelectionChanged({
    if ($script:Suppress) { return }
    $sel = $InstanceBox.SelectedItem
    if ($sel -and $sel.Path) { $PathBox.Text = $sel.Path }
})

$InstanceBox.Add_DropDownClosed({
    if ($script:Suppress) { return }
    $sel = $InstanceBox.SelectedItem
    if ($sel -and $sel.Path) { $PathBox.Text = $sel.Path }
})

$InstanceBox.Add_LostFocus({
    if ($script:Suppress) { return }
    $sel = $InstanceBox.SelectedItem
    if ($sel -and $sel.Path) { $PathBox.Text = $sel.Path; return }
    $t = [string]$InstanceBox.Text
    if (-not $t) { return }
    $t = $t.Trim()
    if (Test-Path -LiteralPath $t) { $PathBox.Text = (Resolve-Path -LiteralPath $t).Path; return }
    $l = $LauncherBox.SelectedItem
    if ($l -and $l.Root) {
        $cand = Join-Path $l.Root $t
        if (Test-Path -LiteralPath $cand) { $PathBox.Text = (Resolve-Path -LiteralPath $cand).Path }
    }
})

$BrowseBtn.add_Click({
    $folder = Select-McFolder -Initial $PathBox.Text
    if ($folder) {
        $script:CustomPath = $folder
        $PathBox.Text = $folder
        if ($LauncherBox.SelectedItem -and $LauncherBox.SelectedItem.Id -eq 'custom') { Update-Instances }
        $StatusText.Text = "Game directory: $folder"
    }
})

$RefreshProc.add_Click({
    Update-Processes
    $StatusText.Text = "Found $($ProcessBox.Items.Count) java process(es)"
})

$ProcessBox.add_SelectionChanged({
    if ($script:Suppress) { return }
    $p = $ProcessBox.SelectedItem
    if ($p -and $p.GameDir) {
        if (Test-Path -LiteralPath $p.GameDir) { $PathBox.Text = $p.GameDir }
        $StatusText.Text = "Targeting PID $($p.Pid)"
    }
})

$OpenFolderBtn.add_Click({
    if (-not (Test-Path $script:BusRoot)) { New-Item -ItemType Directory -Path $script:BusRoot -Force | Out-Null }
    Start-Process explorer.exe $script:BusRoot
})

$ExportBtn.add_Click({
    if ($script:Findings.Count -eq 0) {
        [System.Windows.MessageBox]::Show('Nothing to export yet.', 'Export', 'OK', 'Information') | Out-Null
        return
    }
    try {
        if (-not (Test-Path $script:BusRoot)) { New-Item -ItemType Directory -Path $script:BusRoot -Force | Out-Null }
        $out = Join-Path $script:BusRoot ("report-{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $script:Findings | Select-Object Time, Severity, Weight, Category, Title, Evidence, Path, Source |
            Export-Csv -LiteralPath $out -NoTypeInformation -Encoding UTF8
        Start-Process notepad.exe $out
    } catch {
        [System.Windows.MessageBox]::Show($_.Exception.Message, 'Export failed', 'OK', 'Warning') | Out-Null
    }
})

# ---------------------------------------------------------------- results
function Test-FilterPass {
    param($f)
    $rank = @{ 'Critical' = 3; 'High' = 2; 'Medium' = 1; 'Info' = 0 }
    $sev = [string]$f.Severity
    $r = 0
    if ($rank.ContainsKey($sev)) { $r = $rank[$sev] }
    switch ($FilterBox.SelectedIndex) {
        1 { return ($r -ge 1) }   # medium and worse
        2 { return ($r -ge 2) }   # high and worse
        3 { return ($r -ge 3) }   # critical only
        4 { return ($r -eq 0) }   # info only
        default { return $true }
    }
}

function Rebuild-Grid {
    $FindingsGrid.Items.Clear()
    $sorted = $script:Findings | Sort-Object -Property @{ Expression = { [int]$_.Weight }; Descending = $true }
    foreach ($f in $sorted) {
        if (Test-FilterPass $f) { [void]$FindingsGrid.Items.Add($f) }
    }
}

function Add-UiFinding {
    param($f)
    [void]$script:Findings.Add($f)
    if (Test-FilterPass $f) {
        [void]$FindingsGrid.Items.Add($f)
        $FindingsGrid.ScrollIntoView($f)
    }
}

$FilterBox.add_SelectionChanged({ Rebuild-Grid })

function Set-Risk {
    param([string]$risk, [int]$score)
    $bg = '#F2F4F7'; $fg = '#101828'
    switch ($risk) {
        'Critical' { $bg = '#FBEAE7'; $fg = '#9B2C1F' }
        'High'     { $bg = '#FDF4E3'; $fg = '#8A4B08' }
        'Medium'   { $bg = '#F4F1DE'; $fg = '#6B5B1E' }
        'Clean'    { $bg = '#EAF4EC'; $fg = '#24603A' }
    }
    $RiskBadge.Background = Brush $bg
    $RiskText.Foreground = Brush $fg
    $RiskText.Text = "$risk ($score)"
}

# ---------------------------------------------------------------- bus I/O
function Read-NewLog {
    if (-not $script:Bus) { return }
    $p = Join-Path $script:Bus 'run.log'
    if (-not (Test-Path -LiteralPath $p)) { return }
    try { $lines = @([System.IO.File]::ReadAllLines($p)) } catch { return }
    if ($lines.Count -le $script:LogSeen) { return }
    $new = @($lines[$script:LogSeen..($lines.Count - 1)])
    $script:LogSeen = $lines.Count
    foreach ($line in $new) {
        if ($line.Trim()) { $ActivityBox.AppendText($line + "`r`n") }
    }
    $ActivityBox.ScrollToEnd()
    if ($new.Count -gt 0) {
        $last = $new[$new.Count - 1]
        if ($last) { $StatusText.Text = $last }
    }
}

function Read-NewFindings {
    if (-not $script:Bus) { return }
    $p = Join-Path $script:Bus 'findings.jsonl'
    if (-not (Test-Path -LiteralPath $p)) { return }
    try { $lines = @([System.IO.File]::ReadAllLines($p)) } catch { return }
    while ($script:FindSeen -lt $lines.Count) {
        $line = $lines[$script:FindSeen]
        if (-not $line.Trim()) { $script:FindSeen++; continue }
        try { $obj = $line | ConvertFrom-Json }
        catch { break }
        $script:FindSeen++
        Add-UiFinding $obj
    }
}

# ---------------------------------------------------------------- scan
function Resolve-Target {
    $t = $PathBox.Text
    if ($t -and (Test-Path -LiteralPath $t)) { return (Resolve-Path -LiteralPath $t).Path }
    return $null
}

function Complete-Scan {
    param([string]$Reason)

    $timer.Stop()
    $BusyBar.Visibility = 'Collapsed'
    $ScanBtn.IsEnabled = $true
    $CancelBtn.IsEnabled = $false

    if ($script:Job) {
        $jobState = $script:Job.State
        try { Receive-Job -Job $script:Job -ErrorAction SilentlyContinue | Out-Null } catch { }
        try { Remove-Job -Job $script:Job -Force -ErrorAction SilentlyContinue } catch { }
        $script:Job = $null
        if ($jobState -eq 'Failed') { $StatusText.Text = 'Scan job failed - see Activity tab' }
    }

    Read-NewLog
    Read-NewFindings
    Rebuild-Grid

    $summaryPath = Join-Path $script:Bus 'summary.json'
    if (Test-Path -LiteralPath $summaryPath) {
        try {
            $s = Get-Content -LiteralPath $summaryPath -Raw | ConvertFrom-Json
            Set-Risk -risk $s.Risk -score ([int]$s.Score)
            $CountText.Text = ("{0} findings - {1} critical - {2} high - {3} medium - {4}s" -f $s.Total, $s.Critical, $s.High, $s.Medium, $s.Seconds)
        } catch { }
    } else {
        $CountText.Text = "$($script:Findings.Count) finding(s)"
        Set-Risk -risk 'Unknown' -score 0
    }
    if ($Reason) { $StatusText.Text = $Reason }
}

$ScanBtn.add_Click({
    $instanceDir = Resolve-Target
    $proc = $ProcessBox.SelectedItem
    $procId = 0
    if ($proc) { $procId = [int]$proc.Pid }

    if (-not $instanceDir -and $procId -eq 0) {
        [System.Windows.MessageBox]::Show('Pick a game directory or a running Minecraft process first.', 'Nothing to scan', 'OK', 'Information') | Out-Null
        return
    }

    $options = @{
        Instance    = [bool]$ChkInstance.IsChecked
        Process     = ([bool]$ChkProcess.IsChecked) -and ($procId -gt 0)
        Memory      = [bool]$ChkMemory.IsChecked
        DeepStrings = [bool]$ChkDeep.IsChecked
        Histogram   = [bool]$ChkHistogram.IsChecked
        Deleted     = $true
        Ntfs        = [bool]$ChkNtfs.IsChecked
        FullMft     = [bool]$ChkFullMft.IsChecked
        Prefetch    = [bool]$ChkPrefetch.IsChecked
        LooseFiles  = [bool]$ChkLoose.IsChecked
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $script:Bus = Join-Path $script:BusRoot $stamp
    New-Item -ItemType Directory -Path $script:Bus -Force | Out-Null

    $script:Findings.Clear()
    $FindingsGrid.Items.Clear()
    $ActivityBox.Clear()
    $script:LogSeen = 0
    $script:FindSeen = 0
    $CountText.Text = 'Scanning...'
    Set-Risk -risk 'Running' -score 0
    $RiskText.Text = 'scanning'

    $ScanBtn.IsEnabled = $false
    $CancelBtn.IsEnabled = $true
    $BusyBar.Visibility = 'Visible'
    $StatusText.Text = 'Starting scan...'

    try {
        $script:Job = Start-McScanJob -Root $script:Root -InstanceDir $instanceDir -ProcessId $procId -Options $options -BusPath $script:Bus -IsAdmin $script:IsAdmin
    } catch {
        $StatusText.Text = "Could not start job: $($_.Exception.Message)"
        $ScanBtn.IsEnabled = $true
        $CancelBtn.IsEnabled = $false
        $BusyBar.Visibility = 'Collapsed'
        return
    }
    $timer.Start()
})

$CancelBtn.add_Click({
    if ($script:Job) { try { Stop-Job -Job $script:Job } catch { } }
    Complete-Scan -Reason 'Scan cancelled'
})

# ---------------------------------------------------------------- timer
$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(400)
$timer.Add_Tick({
    Read-NewLog
    Read-NewFindings
    if ($script:Job -and $script:Job.State -ne 'Running') {
        Complete-Scan -Reason 'Scan complete'
    }
})

$window.Add_Closing({
    if ($script:Job) { try { Stop-Job -Job $script:Job } catch { } }
})

# ---------------------------------------------------------------- start
try { Update-Instances } catch { }
try { Update-Processes } catch { }

if ($LauncherBox.Items.Count -gt 0) { $LauncherBox.SelectedIndex = 0 }

$CountText.Text = 'Ready - no scan yet'
$StatusText.Text = if ($script:IsAdmin) { 'Ready (elevated)' } else { 'Ready (limited - run as administrator for NTFS recovery)' }

if ($SelfTest) {
    $firstProc = ''
    if ($ProcessBox.Items.Count -gt 0) { $firstProc = $ProcessBox.Items[0].Title }
    Write-Output ("SELFTEST OK launchers={0} instances={1} processes={2} path='{3}' proc='{4}'" -f `
        $LauncherBox.Items.Count, $InstanceBox.Items.Count, $ProcessBox.Items.Count, $PathBox.Text, $firstProc)
    $window.Close()
    return
}

[void]$window.ShowDialog()
