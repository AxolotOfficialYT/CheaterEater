<#
    Runner.ps1 - orchestrates a scan. Runs inside a background job.
    Emits progress/log to run.log and findings to findings.jsonl in the bus folder.
#>

function Invoke-McScan {
    param(
        [string]$InstanceDir,
        [int]$ProcessId,
        [hashtable]$Options,
        [string]$BusPath
    )

    $global:McState.BusPath = $BusPath
    $global:McState.Findings.Clear()
    $started = Get-Date

    Send-Log "Scan started $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    if ($global:McState.Admin) { Send-Log 'Elevated: NTFS recovery available' }
    else { Send-Log 'Not elevated: NTFS recovery disabled' 'warn' }

    if ($Options.Instance -and $InstanceDir) {
        try { Scan-Instance -Dir $InstanceDir }
        catch { Send-Log ("Instance scan failed: " + $_.Exception.Message) 'error' }
    }

    if ($Options.Process -and $ProcessId -gt 0) {
        try {
            Scan-Process -ProcessId $ProcessId `
                -DeepStrings:([bool]$Options.DeepStrings) `
                -ClassHistogram:([bool]$Options.Histogram) `
                -NoMemory:(-not [bool]$Options.Memory)
        } catch { Send-Log ("Process scan failed: " + $_.Exception.Message) 'error' }
    }

    if ($Options.Deleted) {
        try { Scan-RecycleBin } catch { Send-Log ("Recycle bin scan failed: " + $_.Exception.Message) 'error' }
    }

    if ($Options.Prefetch) {
        try { Scan-Prefetch } catch { Send-Log ("Prefetch scan failed: " + $_.Exception.Message) 'error' }
    }

    if ($Options.LooseFiles) {
        try { Scan-LooseFiles } catch { Send-Log ("File scan failed: " + $_.Exception.Message) 'error' }
    }

    if ($Options.Ntfs) {
        try { Scan-NtfsDeleted -FullMft:([bool]$Options.FullMft) }
        catch { Send-Log ("NTFS scan failed: " + $_.Exception.Message) 'error' }
    }

    $all = $global:McState.Findings.ToArray()
    $sum = 0
    foreach ($f in $all) { if ($f.Weight -gt 0) { $sum += $f.Weight } }
    $score = [Math]::Min(100, $sum)

    $risk = 'Clean'
    if (@($all | Where-Object { $_.Weight -ge 85 }).Count -gt 0) { $risk = 'Critical' }
    elseif (@($all | Where-Object { $_.Weight -ge 60 }).Count -gt 0) { $risk = 'High' }
    elseif (@($all | Where-Object { $_.Weight -ge 30 }).Count -gt 0) { $risk = 'Medium' }

    $summary = [pscustomobject]@{
        Total    = $all.Count
        Critical = @($all | Where-Object Severity -eq 'Critical').Count
        High     = @($all | Where-Object Severity -eq 'High').Count
        Medium   = @($all | Where-Object Severity -eq 'Medium').Count
        Info     = @($all | Where-Object Severity -eq 'Info').Count
        Score    = $score
        Risk     = $risk
        Seconds  = [int]((Get-Date) - $started).TotalSeconds
    }

    try { $summary | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $BusPath 'summary.json') -Encoding ASCII } catch { }
    Send-Log ("Scan finished in {0}s - {1} finding(s), risk: {2}" -f $summary.Seconds, $summary.Total, $risk) 'done'
    return $summary
}

function Start-McScanJob {
    param(
        [string]$Root,
        [string]$InstanceDir,
        [int]$ProcessId,
        [hashtable]$Options,
        [string]$BusPath,
        [bool]$IsAdmin = $false
    )

    $script = {
        param($Root, $InstanceDir, $ProcessId, $Options, $BusPath, $IsAdmin)

        $ErrorActionPreference = 'Continue'
        $global:McState = @{
            BusPath   = $BusPath
            Findings  = (New-Object System.Collections.Generic.List[object])
            Admin     = $false
            StartedAt = (Get-Date)
        }

        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        $localAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

        foreach ($libFile in (Get-ChildItem (Join-Path $Root 'lib') -Filter '*.ps1' | Sort-Object Name)) {
            . ([scriptblock]::Create([System.IO.File]::ReadAllText($libFile.FullName)))
        }

        # libs must be loaded first - Common.ps1 initialises McState
        $global:McState.Admin = ([bool]$IsAdmin -or $localAdmin)
        Send-Log ("elevation: ui={0} job={1} -> using {2} ({3})" -f [bool]$IsAdmin, $localAdmin, $global:McState.Admin, $identity.Name)

        try {
            Invoke-McScan -InstanceDir $InstanceDir -ProcessId $ProcessId -Options $Options -BusPath $BusPath
        } catch {
            Send-Log ("Fatal: " + $_.Exception.Message) 'error'
            if ($_.ScriptStackTrace) { Send-Log $_.ScriptStackTrace 'error' }
        }
    }

    return Start-Job -ScriptBlock $script -ArgumentList $Root, $InstanceDir, $ProcessId, $Options, $BusPath, ([bool]$IsAdmin)
}
