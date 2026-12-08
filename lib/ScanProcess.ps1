<#
    ScanProcess.ps1 - live process analysis: command line, loaded modules,
    JVM internals (jcmd) and a raw heap string scan.
#>

# --------------------------------------------------------------------------
# Raw memory scanner (native, single pass, first-byte bucket filter)
# --------------------------------------------------------------------------
if (-not ('McMemScan' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

public static class McMemScan
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int VirtualQueryEx(IntPtr h, IntPtr addr, out MEMORY_BASIC_INFORMATION mbi, int len);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, [Out] byte[] buf, IntPtr size, out IntPtr read);

    [StructLayout(LayoutKind.Sequential)]
    public struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    private const uint MEM_COMMIT = 0x1000;
    private const uint PAGE_NOACCESS = 0x01;
    private const uint PAGE_GUARD = 0x100;

    public static string[] Scan(int pid, string[] words, long maxBytes, int maxSeconds, bool collectRandom)
    {
        var output = new List<string>();
        IntPtr h = OpenProcess(0x0010 | 0x0400, false, pid);
        if (h == IntPtr.Zero)
        {
            output.Add("ERR\t" + Marshal.GetLastWin32Error().ToString());
            return output.ToArray();
        }

        var pats = new List<KeyValuePair<byte[], string>>();
        var byFirst = new Dictionary<byte, List<int>>();

        for (int w = 0; w < words.Length; w++)
        {
            string word = words[w];
            if (string.IsNullOrEmpty(word) || word.Length < 3) continue;
            AddPattern(pats, byFirst, word, word);
            AddPattern(pats, byFirst, word.ToLowerInvariant(), word);
            AddPattern(pats, byFirst, word.ToUpperInvariant(), word);
            if (word.Length > 1)
                AddPattern(pats, byFirst, char.ToUpperInvariant(word[0]) + word.Substring(1).ToLowerInvariant(), word);
            AddPatternBytes(pats, byFirst, Encoding.Unicode.GetBytes(word), word);
            AddPatternBytes(pats, byFirst, Encoding.Unicode.GetBytes(word.ToLowerInvariant()), word);
        }

        var counts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var rnd = new Dictionary<string, int>(StringComparer.Ordinal);
        var stopwatch = Stopwatch.StartNew();
        long total = 0;
        var buffer = new byte[1 << 20];
        var mbi = new MEMORY_BASIC_INFORMATION();
        int mbiSize = Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION));
        long addr = 0;

        try
        {
            while (VirtualQueryEx(h, new IntPtr(addr), out mbi, mbiSize) != 0)
            {
                long regionBase = mbi.BaseAddress.ToInt64();
                long regionSize = (long)mbi.RegionSize.ToUInt64();
                if (regionSize <= 0) break;

                bool readable = mbi.State == MEM_COMMIT
                                && (mbi.Protect & PAGE_NOACCESS) == 0
                                && (mbi.Protect & PAGE_GUARD) == 0;

                if (readable)
                {
                    long off = 0;
                    while (off < regionSize)
                    {
                        if (total >= maxBytes || stopwatch.Elapsed.TotalSeconds > maxSeconds) goto done;
                        int want = (int)Math.Min((long)buffer.Length, regionSize - off);
                        IntPtr read;
                        if (!ReadProcessMemory(h, new IntPtr(regionBase + off), buffer, new IntPtr(want), out read)) break;
                        int got = (int)read.ToInt64();
                        if (got <= 0) break;
                        total += got;

                        for (int i = 0; i < got; i++)
                        {
                            List<int> cands;
                            if (!byFirst.TryGetValue(buffer[i], out cands)) continue;
                            for (int c = 0; c < cands.Count; c++)
                            {
                                byte[] p = pats[cands[c]].Key;
                                if (i + p.Length > got) continue;
                                bool ok = true;
                                for (int k = 0; k < p.Length; k++)
                                {
                                    if (buffer[i + k] != p[k]) { ok = false; break; }
                                }
                                if (ok)
                                {
                                    string canon = pats[cands[c]].Value;
                                    int n;
                                    counts.TryGetValue(canon, out n);
                                    counts[canon] = n + 1;
                                    i += p.Length - 1;
                                    break;
                                }
                            }
                        }

                        if (collectRandom) ScanChunkRandom(buffer, got, rnd);
                        off += got;
                    }
                }

                long next = regionBase + regionSize;
                if (next <= addr) break;
                addr = next;
            }
        }
        finally { CloseHandle(h); }

        done:
        foreach (KeyValuePair<string, int> kv in counts) output.Add("KW\t" + kv.Key + "\t" + kv.Value);
        if (collectRandom)
            foreach (KeyValuePair<string, int> kv in rnd) output.Add("RND\t" + kv.Key + "\t" + kv.Value);
        output.Add("STATS\t" + total.ToString());
        return output.ToArray();
    }

    private static void AddPattern(List<KeyValuePair<byte[], string>> pats,
                                   Dictionary<byte, List<int>> byFirst,
                                   string variant, string canonical)
    {
        if (string.IsNullOrEmpty(variant)) return;
        AddPatternBytes(pats, byFirst, Encoding.ASCII.GetBytes(variant), canonical);
    }

    private static void AddPatternBytes(List<KeyValuePair<byte[], string>> pats,
                                        Dictionary<byte, List<int>> byFirst,
                                        byte[] bytes, string canonical)
    {
        if (bytes == null || bytes.Length < 3) return;
        int idx = pats.Count;
        pats.Add(new KeyValuePair<byte[], string>(bytes, canonical));
        List<int> list;
        if (!byFirst.TryGetValue(bytes[0], out list))
        {
            list = new List<int>();
            byFirst[bytes[0]] = list;
        }
        list.Add(idx);
    }

    private static readonly char[] Separators = new char[] { '\\', '/', '.', ':', ';', ',', ' ', '(', ')', '[', ']', '<', '>', '=', '-', '"', '\'' };

    private static void ScanChunkRandom(byte[] buf, int len, Dictionary<string, int> rnd)
    {
        var sb = new StringBuilder(64);
        int start = -1;
        for (int i = 0; i <= len; i++)
        {
            byte b = i < len ? buf[i] : (byte)0;
            bool printable = i < len && b >= 0x20 && b <= 0x7E;
            if (printable)
            {
                if (start < 0) start = i;
                if (sb.Length < 96) sb.Append((char)b);
            }
            else
            {
                if (start >= 0)
                {
                    EvaluateRun(sb.ToString(), rnd);
                    sb.Length = 0;
                    start = -1;
                }
            }
        }
    }

    private static void EvaluateRun(string run, Dictionary<string, int> rnd)
    {
        string[] parts = run.Split(Separators);
        for (int p = 0; p < parts.Length; p++)
        {
            string s = parts[p];
            if (!LooksRandom(s)) continue;
            if (rnd.Count > 400) return;
            int n;
            rnd.TryGetValue(s, out n);
            rnd[s] = n + 1;
        }
    }

    private static bool LooksRandom(string s)
    {
        if (s == null || s.Length < 6 || s.Length > 40) return false;
        int upper = 0, letters = 0, vowels = 0, trans = 0, maxCons = 0, run = 0, digits = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (!(char.IsLetterOrDigit(c) || c == '_' || c == '$')) return false;
            if (char.IsDigit(c)) { digits++; run = 0; continue; }
            letters++;
            if (char.IsUpper(c)) upper++;
            bool isVowel = "aeiouAEIOU".IndexOf(c) >= 0;
            if (isVowel) { vowels++; run = 0; }
            else { run++; if (run > maxCons) maxCons = run; }
            if (i > 0 && char.IsLetter(s[i - 1]) && char.IsUpper(s[i - 1]) != char.IsUpper(c)) trans++;
        }
        if (letters < 5 || upper < 2) return false;
        double vr = (double)vowels / letters;
        int score = 0;
        if (trans >= 3) score += 2;
        if (trans >= 3 && (double)trans / s.Length >= 0.45) score += 2;
        if (vr < 0.30) score += 2;
        if (maxCons >= 4) score += 2;
        if (vr > 0.62) score += 1;
        if (digits > 0) score += 1;
        if (System.Text.RegularExpressions.Regex.IsMatch(s, "^[A-Z]{2,}[A-Z][a-z]+$")) return false;
        if (System.Text.RegularExpressions.Regex.IsMatch(s, "^[A-Z][a-z]+[A-Z][a-z]+$")) return false;
        return score >= 4;
    }
}
'@
}

function Get-MemoryNeedles {
    $set = New-Object System.Collections.Generic.List[string]
    foreach ($b in $global:CheatBrands) {
        if (-not $b.Mem) { continue }
        foreach ($m in $b.Mem) {
            if ($m.Length -ge 5 -and -not $set.Contains($m)) { $set.Add($m) | Out-Null }
        }
    }
    foreach ($extra in @('javaagent', 'EnableDynamicAgentLoading', 'Premain-Class')) {
        if (-not $set.Contains($extra)) { $set.Add($extra) | Out-Null }
    }
    return $set.ToArray()
}

# --------------------------------------------------------------------------
# jcmd helpers
# --------------------------------------------------------------------------
function Find-Jcmd {
    param([string]$ProcessPath)
    if ($ProcessPath) {
        $bin = Split-Path $ProcessPath -Parent
        foreach ($cand in @((Join-Path $bin 'jcmd.exe'), (Join-Path (Split-Path $bin -Parent) 'bin\jcmd.exe'))) {
            if (Test-Path -LiteralPath $cand) { return $cand }
        }
    }
    $cmd = Get-Command jcmd.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    if ($env:JAVA_HOME) {
        $cand = Join-Path $env:JAVA_HOME 'bin\jcmd.exe'
        if (Test-Path $cand) { return $cand }
    }
    return $null
}

function Invoke-Jcmd {
    param([string]$Jcmd, [int]$ProcessId, [string]$Command, [int]$TimeoutSec = 30)
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Jcmd
        $psi.Arguments = "-J-Dfile.encoding=UTF-8 $ProcessId $Command"
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        $null = $proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutSec * 1000)) {
            try { $proc.Kill() } catch { }
            return $null
        }
        return ($outTask.Result + "`n" + $errTask.Result)
    } catch {
        return $null
    }
}

# --------------------------------------------------------------------------
# JVM internals: VM args, classpath, classloaders, class hierarchy, threads
# --------------------------------------------------------------------------
function Unescape-JcmdText {
    param([string]$Text)
    if (-not $Text) { return $Text }
    $t = $Text -replace '\\\\', '\'
    $t = $t -replace '\\:', ':'
    return $t
}

function ConvertTo-Printable {
    param([string]$Text, [int]$Max = 80)
    if (-not $Text) { return '' }
    $t = $Text -replace '[\x00-\x1F\x7F]', '?'
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    return $t
}

function Scan-JvmInternals {
    param([string]$Jcmd, [int]$ProcessId, [switch]$ClassHistogram)

    # ---------------------------------------------------------- VM arguments
    $cl = Invoke-Jcmd -Jcmd $Jcmd -ProcessId $ProcessId -Command 'VM.command_line' -TimeoutSec 25
    if (-not $cl) {
        Send-Log 'jcmd attach failed (no VM.command_line)' 'warn'
        return
    }
    if ($cl -match '(?m)^jvm_args:\s*(.+)$') {
        $jvmArgs = $Matches[1]
        Send-Log ("jvm_args: " + (Clean-Text $jvmArgs 300))
        if ($jvmArgs -match '-javaagent:?\s*"?([^\s"]+)') {
            Add-Finding -Category 'Agent' -Weight 95 -Title 'javaagent in VM arguments' -Evidence $Matches[1] -Path $Matches[1] -Source 'jcmd/cmdline'
        }
        if ($jvmArgs -match '-agentpath:?\s*"?([^\s"]+)|-agentlib:?\s*"?([^\s"]+)') {
            $what = $Matches[1]; if (-not $what) { $what = $Matches[2] }
            Add-Finding -Category 'Agent' -Weight 90 -Title 'Native agent in VM arguments' -Evidence $what -Source 'jcmd/cmdline'
        }
        if ($jvmArgs -match 'EnableDynamicAgentLoading') {
            Add-Finding -Category 'Agent' -Weight 55 -Title 'Dynamic agent loading enabled' -Evidence '-XX:+EnableDynamicAgentLoading' -Source 'jcmd/cmdline'
        }
        if ($jvmArgs -match '-Xbootclasspath') {
            Add-Finding -Category 'Agent' -Weight 85 -Title 'Custom boot classpath' -Evidence (Clean-Text $jvmArgs 200) -Source 'jcmd/cmdline'
        }
    }

    # ---------------------------------------------------------- properties
    $sys = Invoke-Jcmd -Jcmd $Jcmd -ProcessId $ProcessId -Command 'VM.system_properties' -TimeoutSec 25
    if ($sys) {
        $sysU = Unescape-JcmdText $sys
        if ($sysU -match '(?m)^java\.class\.path=(.+)$') { Check-Classpath $Matches[1].Trim() -InstanceDir $null }
        if ($sysU -match '(?m)^java\.home=(.+)$') { Send-Log ("java.home = " + $Matches[1].Trim()) }
        if ($sysU -match '(?m)^sun\.java\.command=(.+)$') { Send-Log ("java command = " + (Clean-Text $Matches[1] 200)) }
    }

    # ---------------------------------------------------------- classloaders
    Send-Log 'Reading classloader table...'
    $stats = Invoke-Jcmd -Jcmd $Jcmd -ProcessId $ProcessId -Command 'VM.classloader_stats' -TimeoutSec 30
    $loaders = New-Object System.Collections.Generic.List[object]
    if ($stats) {
        foreach ($line in ($stats -split "`r?`n")) {
            $m = [regex]::Match($line, '^\s*(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\d+)\s+\d+\s+\d+\s+(.*)$')
            if (-not $m.Success) { continue }
            $rawName = $m.Groups[5].Value.Trim()
            $display = $rawName -replace '/0x[0-9a-f]+$', ''
            $loaders.Add([pscustomobject]@{
                Addr    = $m.Groups[1].Value
                Cld     = $m.Groups[3].Value
                Classes = [int]$m.Groups[4].Value
                Name    = $display
                Raw     = $rawName
            }) | Out-Null
        }
    }
    Send-Log ("classloaders: " + $loaders.Count)

    # ------------------------------------------------ classes per classloader
    Send-Log 'Reading class hierarchy...'
    $hier = Invoke-Jcmd -Jcmd $Jcmd -ProcessId $ProcessId -Command 'VM.class_hierarchy -i -s java.lang.Object' -TimeoutSec 90
    $counts = @{}
    $junk = @{}
    $samples = @{}
    $lineCount = 0
    if ($hier) {
        foreach ($line in ($hier -split "`r?`n")) {
            $lineCount++
            if ($lineCount -gt 400000) { break }
            $i = $line.LastIndexOf('/0x')
            if ($i -lt 0) { continue }
            $laddr = $line.Substring($i + 1)
            $sp = $laddr.IndexOf(' ')
            if ($sp -gt 0) { $laddr = $laddr.Substring(0, $sp) }
            if ($laddr.Length -lt 4) { continue }

            $nm = $line.Substring(0, $i)
            $k = $nm.LastIndexOf('--')
            if ($k -ge 0) {
                $nm = $nm.Substring($k + 2)
            } else {
                $k = $nm.LastIndexOf('implements ')
                if ($k -ge 0) { $nm = $nm.Substring($k + 11) }
            }
            $nm = $nm.Trim()
            if ($nm.Length -eq 0) { continue }

            if (-not $counts.ContainsKey($laddr)) {
                $counts[$laddr] = 0
                $junk[$laddr] = 0
                $samples[$laddr] = New-Object System.Collections.Generic.List[string]
            }
            $counts[$laddr]++
            if ($nm -match '[\x00-\x1F\x7F]') {
                $junk[$laddr]++
                if ($samples[$laddr].Count -lt 6) { $samples[$laddr].Add($nm) }
            } elseif ($samples[$laddr].Count -lt 3) {
                $samples[$laddr].Add($nm)
            }
        }
    }
    Send-Log ("hierarchy lines: $lineCount, loaders with classes: $($counts.Count)")

    # ---------------------------------------------------------- verdict
    $flagged = 0
    foreach ($l in $loaders) {
        $addr = $l.Cld
        $total = 0
        if ($counts.ContainsKey($addr)) { $total = $counts[$addr] }
        $bad = 0
        if ($junk.ContainsKey($addr)) { $bad = $junk[$addr] }
        $ratio = 0.0
        if ($total -gt 0) { $ratio = $bad / [double]$total }

        $control = ($l.Name -match '[\x00-\x1F\x7F]')
        $allowed = ($l.Name -match $global:LoaderAllowRx)
        $isInjected = $control -or ($ratio -ge 0.05) -or ((-not $allowed) -and $total -ge 200)
        if (-not $isInjected) { continue }

        $weight = 70
        $title = 'Non-standard classloader'
        if ($control -or $ratio -ge 0.2) { $weight = 95; $title = 'Injected agent classloader (obfuscated names)' }
        elseif ($ratio -ge 0.05) { $weight = 90; $title = 'Classloader with obfuscated class names' }

        $sample = ''
        if ($samples.ContainsKey($addr) -and $samples[$addr].Count -gt 0) {
            $sample = (($samples[$addr] | ForEach-Object { ConvertTo-Printable $_ 48 }) -join ' | ')
        }
        $ev = "loader '{0}' - {1} classes, {2} with control characters ({3:P0}); sample: {4}" -f `
            (ConvertTo-Printable $l.Name 48), $total, $bad, $ratio, (Clean-Text $sample 220)
        Add-Finding -Category 'Injection' -Weight $weight -Title $title -Evidence $ev -Source 'jcmd/classloader'
        $flagged++
    }
    if ($flagged -gt 0) { Send-Log "classloader check: $flagged suspicious loader(s)" }
    else { Send-Log 'classloader check: nothing unusual' }

    # ---------------------------------------------------------- thread stacks
    $threads = Invoke-Jcmd -Jcmd $Jcmd -ProcessId $ProcessId -Command 'Thread.print' -TimeoutSec 30
    if ($threads) {
        # thread names are cheap and cheats often name their own threads
        $tseen = @{}
        foreach ($m in [regex]::Matches($threads, '(?m)^"([^"]{1,80})"')) {
            $tn = $m.Groups[1].Value
            if ($tn -match '[\x00-\x1F\x7F]') {
                Add-Finding -Category 'Injection' -Weight 80 -Title 'Thread with non-printable name' -Evidence (ConvertTo-Printable $tn 60) -Source 'jcmd/threads'
                continue
            }
            $tnHits = Find-BrandHits $tn
            foreach ($h in $tnHits) {
                if ($tseen.ContainsKey($h.Id)) { continue }
                $tseen[$h.Id] = $true
                Add-Finding -Category 'Injection' -Weight ([Math]::Min($h.W, 90)) -Title ("Thread name: " + $h.Name) -Evidence $tn -Source 'jcmd/threads'
            }
        }

        $seen = @{}
        $checked = 0
        foreach ($m in [regex]::Matches($threads, 'at\s+([A-Za-z0-9_$.]+)\.[A-Za-z0-9_$<>]+\(|L([A-Za-z0-9_/$]+);')) {
            $cls = $m.Groups[1].Value
            if (-not $cls) { $cls = $m.Groups[2].Value }
            if (-not $cls) { continue }
            $checked++
            if ($checked -gt 20000) { break }
            $hits = Find-BrandHits $cls
            foreach ($h in $hits) {
                if ($seen.ContainsKey($h.Id)) { continue }
                $seen[$h.Id] = $true
                Add-Finding -Category 'Memory' -Weight $h.W -Title ("Live class: " + $h.Name) -Evidence (ConvertTo-Printable $cls 120) -Source 'jcmd/threads'
            }
            $last = ($cls -split '\.')[-1]
            if (-not $seen.ContainsKey('__rnd') -and (Test-SuspiciousToken $last)) {
                $seen['__rnd'] = $true
                Add-Finding -Category 'Memory' -Weight 35 -Title 'Obfuscated class on thread stack' -Evidence (ConvertTo-Printable $cls 120) -Source 'jcmd/threads'
            }
        }
    }

    # ---------------------------------------------------------- histogram
    if ($ClassHistogram) {
        Send-Log 'Running class histogram (may take a while)...'
        $hist = Invoke-Jcmd -Jcmd $Jcmd -ProcessId $ProcessId -Command 'GC.class_histogram' -TimeoutSec 120
        if ($hist) {
            $seen2 = @{}
            foreach ($line in ($hist -split "`r?`n")) {
                if ($line -notmatch '^\s*\d+:') { continue }
                $cls = ($line -split '\s+')[-1]
                $hits = Find-BrandHits $cls
                foreach ($h in $hits) {
                    if ($seen2.ContainsKey($h.Id)) { continue }
                    $seen2[$h.Id] = $true
                    Add-Finding -Category 'Memory' -Weight $h.W -Title ("Loaded class: " + $h.Name) -Evidence (Clean-Text $line.Trim() 160) -Source 'jcmd/histogram'
                }
            }
        }
    }
}

# --------------------------------------------------------------------------
# Process scan
# --------------------------------------------------------------------------
function Scan-Process {
    param([int]$ProcessId, [switch]$DeepStrings, [switch]$ClassHistogram, [switch]$NoMemory)

    $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $p) {
        Add-Finding -Category 'Process' -Weight 0 -Title 'Process not found' -Evidence "PID $ProcessId is not running" -Source 'live'
        return
    }
    $procName = $p.ProcessName
    Send-Log "-- Process: $procName (PID $ProcessId)"

    # ---------------------------------------------------------- command line
    $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcessId" -ErrorAction SilentlyContinue
    $cmd = $null
    if ($cim) { $cmd = $cim.CommandLine }
    $exePath = $null
    try { $exePath = $p.Path } catch { }

    if ($cmd) {
        Add-Finding -Category 'Info' -Weight 0 -Title 'Command line' -Evidence (Clean-Text $cmd 500) -Source 'cmdline'

        if ($cmd -match '-javaagent:?\s*"?([^\s"]+)') {
            Add-Finding -Category 'Agent' -Weight 90 -Title 'javaagent attached at launch' -Evidence $Matches[1] -Path $Matches[1] -Source 'cmdline'
        }
        if ($cmd -match '-agentpath:?\s*"?([^\s"]+)|-agentlib:?\s*"?([^\s"]+)') {
            $what = $Matches[1]; if (-not $what) { $what = $Matches[2] }
            Add-Finding -Category 'Agent' -Weight 85 -Title 'Native agent library attached' -Evidence $what -Source 'cmdline'
        }
        if ($cmd -match 'EnableDynamicAgentLoading') {
            Add-Finding -Category 'Agent' -Weight 45 -Title 'Dynamic agent loading enabled' -Evidence '-XX:+EnableDynamicAgentLoading' -Source 'cmdline'
        }
        if ($cmd -match '--tweakClass\s+(\S+)') {
            $tw = $Matches[1]
            $hits = Find-BrandHits $tw
            if ($hits.Count -gt 0) {
                foreach ($h in $hits) { Add-Finding -Category 'Mod' -Weight $h.W -Title ("Launch tweaker: " + $h.Name) -Evidence $tw -Source 'cmdline' }
            }
        }
        if ($cmd -match '(?i)([A-Za-z]:\\[^"]*?\\[^"\\]*\.jar)') {
            foreach ($jar in ([regex]::Matches($cmd, '(?i)[A-Za-z]:\\[^"]*?\.jar') | ForEach-Object { $_.Value })) {
                $hits = Find-BrandHits $jar
                foreach ($h in $hits) { Add-Finding -Category 'Mod' -Weight $h.W -Title ("Classpath jar: " + $h.Name) -Evidence $jar -Path $jar -Source 'cmdline' }
            }
        }
        $cp = $null
        if ($cmd -match '-cp\s+"([^"]+)"') { $cp = $Matches[1] }
        elseif ($cmd -match '-classpath\s+"([^"]+)"') { $cp = $Matches[1] }
        elseif ($cmd -match '(?:^|\s)-cp\s+([^"\s]+)') { $cp = $Matches[1] }
        elseif ($cmd -match '(?:^|\s)-classpath\s+([^"\s]+)') { $cp = $Matches[1] }
        if ($cp) { Check-Classpath $cp -InstanceDir $null }
    }

    # env overrides
    foreach ($v in @('JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS')) {
        $val = [Environment]::GetEnvironmentVariable($v)
        if ($val) {
            Add-Finding -Category 'Injection' -Weight 60 -Title "Environment override: $v" -Evidence $val -Source 'env'
        }
    }

    # ---------------------------------------------------------- loaded modules
    Send-Log 'Enumerating loaded modules...'
    $javaHome = $null
    $modules = @()
    try { $modules = @($p.Modules) } catch { Send-Log 'Module list not accessible (elevation required)' 'warn' }

    foreach ($m in $modules) {
        if ($m.ModuleName -and $m.ModuleName.ToLowerInvariant() -eq 'jvm.dll') {
            $d = Split-Path $m.FileName -Parent
            $javaHome = Split-Path (Split-Path $d -Parent) -Parent
            break
        }
    }

    $suspicious = 0
    $isJava = ($procName -eq 'java' -or $procName -eq 'javaw')
    foreach ($m in $modules) {
        $file = $null
        try { $file = $m.FileName } catch { continue }
        if (-not $file) { continue }
        $leaf = Split-Path $file -Leaf
        if ($leaf -notmatch '\.dll$') { continue }

        if (-not (Test-Path -LiteralPath $file)) {
            Add-Finding -Category 'Module' -Weight 95 -Title "Module has no file on disk: $leaf" -Evidence 'mapped module whose backing file is gone - reflective injection' -Path $file -Source 'modules'
            continue
        }
        if ($global:AllowedModulePathRx -and $file -match $global:AllowedModulePathRx) { continue }
        if ($file -match '^[A-Za-z]:\\Windows\\') { continue }
        if ($javaHome -and $file.ToLowerInvariant().StartsWith($javaHome.ToLowerInvariant())) { continue }

        $sig = 'unknown'
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop
            $sig = $s.Status.ToString()
        } catch { }

        # signed binaries installed under Program Files are normal
        if ($file -match '^[A-Za-z]:\\Program Files( \(x86\))?\\' -and $sig -eq 'Valid') { continue }

        $base = [System.IO.Path]::GetFileNameWithoutExtension($leaf)
        $randomName = Test-SuspiciousToken $base
        $hot = ($file -match '(?i)\\(Temp|tmp)\\|\\Downloads\\')

        # outside java.exe a shell extension in AppData is normal - only report hot paths
        if (-not $isJava -and -not $hot -and -not $randomName) { continue }

        $weight = 40
        $where = 'unexpected location'
        if ($file -match '(?i)\\(Temp|tmp)\\|\\AppData\\Local\\Temp\\') { $weight = 65; $where = 'loaded from temp' }
        elseif ($file -match '(?i)\\Downloads\\') { $weight = 60; $where = 'loaded from Downloads' }
        elseif ($file -match '(?i)\\AppData\\Roaming\\') { $weight = 50; $where = 'loaded from AppData' }

        if ($randomName) { $weight += 10; $where += ', obfuscated name' }
        if ($sig -ne 'Valid') { $weight += 5 }

        if ($suspicious -lt 12) {
            Add-Finding -Category 'Module' -Weight ([Math]::Min($weight, 88)) -Title "Injected module: $leaf" -Evidence ("$where; signature: $sig") -Path $file -Source 'modules'
        }
        $suspicious++
    }
    if ($suspicious -gt 12) { Send-Log "$($suspicious - 12) more unexpected modules suppressed" 'warn' }

    # ---------------------------------------------------------- jcmd layer
    $jcmd = Find-Jcmd -ProcessPath $exePath
    if ($jcmd) {
        Send-Log "jcmd found: $jcmd"
        Scan-JvmInternals -Jcmd $jcmd -ProcessId $ProcessId -ClassHistogram:$ClassHistogram
    } else {
        Send-Log 'jcmd not available for this runtime; raw memory scan only' 'warn'
    }

    # ---------------------------------------------------------- heap scan
    if ($NoMemory) { return }
    Send-Log 'Scanning process memory for cheat signatures...'
    $needles = Get-MemoryNeedles
    $maxBytes = 1536MB
    $maxSeconds = 120
    $started = Get-Date
    $res = $null
    try {
        $res = [McMemScan]::Scan($ProcessId, $needles, [long]$maxBytes, $maxSeconds, [bool]$DeepStrings.IsPresent)
    } catch {
        Send-Log ("Memory scan failed: " + $_.Exception.Message) 'error'
        return
    }
    if (-not $res) { return }

    $scanned = 0
    foreach ($line in $res) {
        $parts = $line -split "`t"
        if ($parts[0] -eq 'ERR') {
            Add-Finding -Category 'Memory' -Weight 0 -Title 'Memory scan blocked' -Evidence ("OpenProcess error " + $parts[1] + " - run as administrator / same integrity level") -Source 'memory'
            return
        }
        if ($parts[0] -eq 'STATS') { $scanned = [long]$parts[1]; continue }
        if ($parts[0] -eq 'KW') {
            if ($parts.Count -lt 3) { continue }
            $word = $parts[1]
            $count = [int]$parts[2]
            if ([string]::IsNullOrWhiteSpace($word)) { continue }
            if ($word.Length -le 7 -and $count -lt 2) { continue }
            $hits = Find-BrandHits $word
            if ($count -lt 5 -and $word -notmatch 'javaagent|Premain|EnableDynamicAgentLoading') { continue }
            $weight = 55
            $title = "Heap contains '$word'"
            if ($hits.Count -gt 0) {
                $title = "Heap contains " + $hits[0].Name
                $weight = 55
            }
            if ($count -ge 5) { $weight += 10 }
            if ($word -match 'javaagent|Premain|EnableDynamicAgentLoading') { $weight = 55; $title = "Heap contains agent marker '$word'" }
            Add-Finding -Category 'Memory' -Weight $weight -Title $title -Evidence ("found $count time(s) in process memory - a string can also come from a file path or URL") -Source 'memory'
        }
        elseif ($parts[0] -eq 'RND') {
            if ($parts[2] -lt 1) { continue }
            Add-Finding -Category 'Memory' -Weight 32 -Title 'Obfuscated identifier in heap' -Evidence ("$($parts[1]) (x$($parts[2]))") -Source 'memory'
        }
    }
    $elapsed = [int]((Get-Date) - $started).TotalSeconds
    Send-Log ("Memory scan: {0} scanned in {1}s" -f (Format-Size $scanned), $elapsed)

    if ($scanned -lt 32MB) {
        Send-Log 'Very little memory readable - the game may run at higher integrity (admin required)' 'warn'
    }
}

function Check-Classpath {
    param([string]$Classpath, [string]$InstanceDir)
    if (-not $Classpath) { return }
    $parts = $Classpath -split ';'
    $outside = 0
    foreach ($entry in $parts) {
        if (-not $entry) { continue }
        $entry = (Unescape-JcmdText $entry).Trim()
        if ($entry -notmatch '\.jar$') { continue }
        $norm = $entry -replace '/', '\'
        $lower = $norm.ToLowerInvariant()

        $hits = Find-BrandHits $entry
        foreach ($h in $hits) {
            Add-Finding -Category 'Mod' -Weight $h.W -Title ("Classpath jar: " + $h.Name) -Evidence $entry -Path $entry -Source 'classpath'
        }

        $expected = $false
        if ($lower -match '\\libraries\\' -or $lower -match '\\versions\\' -or $lower -match '\\assets\\') { $expected = $true }
        if ($lower -match '\\prismlauncher\\jars\\' -or $lower -match '\\multimc\\jars\\') { $expected = $true }
        if ($InstanceDir -and $lower.StartsWith($InstanceDir.ToLowerInvariant())) { $expected = $true }
        if ($expected) { continue }

        $outside++
        if ($outside -le 6) {
            Add-Finding -Category 'Mod' -Weight 40 -Title 'Classpath jar outside libraries' -Evidence $entry -Path $entry -Source 'classpath'
        }
    }
}
