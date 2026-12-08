<#
    ScanFiles.ps1 - on-disk artefacts: recycle bin, prefetch, downloads/temp,
    archives, executables and NTFS deleted-file recovery (USN journal + $MFT).
#>

# --------------------------------------------------------------------------
# Native NTFS reader
# --------------------------------------------------------------------------
if (-not ('McNtfs' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class McNtfs
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 0x00000001;
    private const uint FILE_SHARE_WRITE = 0x00000002;
    private const uint OPEN_EXISTING = 3;
    private const uint FILE_FLAG_OVERLAPPED = 0x40000000;
    private const uint FSCTL_GET_NTFS_VOLUME_DATA = 0x00090064;
    private const uint FSCTL_READ_USN_JOURNAL = 0x000900BB;
    private const int ERROR_IO_PENDING = 997;

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr templ);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(IntPtr h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadFile(IntPtr h, byte[] buf, int count, out int read, ref OVERLAPPED ov);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetOverlappedResult(IntPtr h, ref OVERLAPPED ov, out int transferred, bool wait);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateEvent(IntPtr attr, bool manual, bool initial, IntPtr name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [StructLayout(LayoutKind.Sequential)]
    private struct OVERLAPPED
    {
        public IntPtr Internal;
        public IntPtr InternalHigh;
        public int OffsetLow;
        public int OffsetHigh;
        public IntPtr hEvent;
    }

    private static IntPtr OpenVolume(char drive, bool overlapped)
    {
        string path = @"\\.\" + drive + ":";
        IntPtr h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               IntPtr.Zero, OPEN_EXISTING,
                               overlapped ? FILE_FLAG_OVERLAPPED : 0, IntPtr.Zero);
        return h;
    }

    private static bool IsBad(IntPtr h)
    {
        return h == IntPtr.Zero || h.ToInt64() == -1;
    }

    private static bool ReadAt(IntPtr h, long offset, byte[] buf, int count, out int got)
    {
        got = 0;
        OVERLAPPED ov = new OVERLAPPED();
        ov.OffsetLow = (int)(offset & 0xFFFFFFFF);
        ov.OffsetHigh = (int)((offset >> 32) & 0xFFFFFFFF);
        ov.hEvent = CreateEvent(IntPtr.Zero, true, false, IntPtr.Zero);
        try
        {
            int n;
            bool ok = ReadFile(h, buf, count, out n, ref ov);
            if (!ok)
            {
                int err = Marshal.GetLastWin32Error();
                if (err != ERROR_IO_PENDING) return false;
                if (!GetOverlappedResult(h, ref ov, out n, true)) return false;
            }
            got = n;
            return true;
        }
        finally
        {
            if (ov.hEvent != IntPtr.Zero) CloseHandle(ov.hEvent);
        }
    }

    // ---------------------------------------------------------------- USN
    public static string[] ReadUsn(char drive, int maxRecords, int maxSeconds)
    {
        var list = new List<string>();
        IntPtr h = OpenVolume(drive, false);
        if (IsBad(h)) { CloseHandle(h); return new string[] { "ERR\t" + Marshal.GetLastWin32Error() }; }
        try
        {
            var req = new byte[32];
            BitConverter.GetBytes((long)0).CopyTo(req, 0);              // StartUsn
            BitConverter.GetBytes((uint)0xFFFFFFFF).CopyTo(req, 8);     // ReasonMask
            BitConverter.GetBytes((uint)0).CopyTo(req, 12);             // ReturnOnlyOnClose
            BitConverter.GetBytes((long)0).CopyTo(req, 16);             // Timeout
            BitConverter.GetBytes((long)0).CopyTo(req, 24);             // BytesToWaitFor

            long startUsn = 0;
            int total = 0;
            DateTime t0 = DateTime.UtcNow;
            var buf = new byte[1 << 20];
            for (int pass = 0; pass < 512; pass++)
            {
                if (total >= maxRecords || (DateTime.UtcNow - t0).TotalSeconds > maxSeconds) break;
                BitConverter.GetBytes(startUsn).CopyTo(req, 0);
                int returned;
                if (!DeviceIoControl(h, FSCTL_READ_USN_JOURNAL, req, req.Length, buf, buf.Length, out returned, IntPtr.Zero)) break;
                if (returned <= 8) break;

                long next = BitConverter.ToInt64(buf, 0);
                int off = 8;
                while (off + 60 <= returned && total < maxRecords)
                {
                    int recLen = BitConverter.ToInt32(buf, off);
                    if (recLen <= 0 || off + recLen > returned) break;
                    uint reason = BitConverter.ToUInt32(buf, off + 40);
                    long ts = BitConverter.ToInt64(buf, off + 32);
                    int nameLen = BitConverter.ToUInt16(buf, off + 56);
                    int nameOff = BitConverter.ToUInt16(buf, off + 58);
                    if ((reason & 0x200) != 0 || (reason & 0x1000) != 0)
                    {
                        string name = Encoding.Unicode.GetString(buf, off + nameOff, nameLen);
                        long fileRef = BitConverter.ToInt64(buf, off + 8) & 0xFFFFFFFFFFFFL;
                        long parentRef = BitConverter.ToInt64(buf, off + 16) & 0xFFFFFFFFFFFFL;
                        DateTime when = DateTime.FromFileTimeUtc(ts).ToLocalTime();
                        string kind = (reason & 0x200) != 0 ? "del" : "ren";
                        list.Add(kind + "\t" + when.ToString("yyyy-MM-dd HH:mm:ss") + "\t" + fileRef + "\t" + parentRef + "\t" + name);
                        total++;
                    }
                    off += recLen;
                }
                if (next == 0 || next == startUsn) break;
                startUsn = next;
            }
        }
        finally { CloseHandle(h); }
        return list.ToArray();
    }

    // ---------------------------------------------------------------- MFT
    public static string[] ReadMft(char drive, int maxRecords, int maxSeconds)
    {
        var list = new List<string>();
        IntPtr h = OpenVolume(drive, true);
        if (IsBad(h)) { CloseHandle(h); return new string[] { "ERR\t" + Marshal.GetLastWin32Error() }; }

        try
        {
            var vd = new byte[128];
            int ret;
            IntPtr hIo = OpenVolume(drive, false);
            if (IsBad(hIo)) { CloseHandle(hIo); return new string[] { "ERR\t" + Marshal.GetLastWin32Error() }; }
            bool ioOk;
            try
            {
                ioOk = DeviceIoControl(hIo, FSCTL_GET_NTFS_VOLUME_DATA, null, 0, vd, vd.Length, out ret, IntPtr.Zero);
            }
            finally { CloseHandle(hIo); }
            if (!ioOk) return new string[] { "ERR\t" + Marshal.GetLastWin32Error() };

            int bytesPerRecord = (int)BitConverter.ToUInt32(vd, 48);
            int bytesPerCluster = (int)BitConverter.ToUInt32(vd, 44);
            int bytesPerSector = (int)BitConverter.ToUInt32(vd, 40);
            long mftValid = BitConverter.ToInt64(vd, 56);
            long mftLcn = BitConverter.ToInt64(vd, 64);
            if (bytesPerRecord <= 0 || bytesPerRecord > 4096) bytesPerRecord = 1024;
            if (bytesPerCluster <= 0) bytesPerCluster = 4096;
            if (bytesPerSector <= 0) bytesPerSector = 512;
            if (mftValid <= 0) mftValid = (long)maxRecords * bytesPerRecord;

            long limit = Math.Min(mftValid, (long)maxRecords * bytesPerRecord);
            int recsPerChunk = Math.Max(8, 1048576 / bytesPerRecord);
            byte[] chunk = new byte[recsPerChunk * bytesPerRecord];

            var names = new Dictionary<long, string>();
            var parents = new Dictionary<long, long>();
            var deleted = new List<long[]>();
            var delNames = new Dictionary<long, string>();
            var delTimes = new Dictionary<long, long>();
            var delSizes = new Dictionary<long, long>();

            long offset = 0;
            DateTime t0 = DateTime.UtcNow;
            while (offset < limit)
            {
                if ((DateTime.UtcNow - t0).TotalSeconds > maxSeconds) break;
                int want = (int)Math.Min((long)chunk.Length, limit - offset);
                int got;
                if (!ReadAt(h, mftLcn * bytesPerCluster + offset, chunk, want, out got)) break;
                if (got <= 0) break;

                for (int r = 0; r + bytesPerRecord <= got; r += bytesPerRecord)
                {
                    long refNum = (offset + r) / bytesPerRecord;
                    byte[] rec = new byte[bytesPerRecord];
                    Buffer.BlockCopy(chunk, r, rec, 0, bytesPerRecord);
                    if (rec[0] != (byte)'F' || rec[1] != (byte)'I' || rec[2] != (byte)'L' || rec[3] != (byte)'E') continue;

                    ApplyFixup(rec, bytesPerSector);

                    bool inUse = (BitConverter.ToUInt16(rec, 0x16) & 0x01) != 0;
                    int attrOff = BitConverter.ToUInt16(rec, 0x14);
                    if (attrOff <= 0 || attrOff >= bytesPerRecord) continue;

                    string bestName = null;
                    long bestParent = 0;
                    long bestTime = 0;
                    long bestSize = 0;

                    while (attrOff + 4 <= bytesPerRecord)
                    {
                        uint type = BitConverter.ToUInt32(rec, attrOff);
                        if (type == 0xFFFFFFFF) break;
                        int alen = BitConverter.ToInt32(rec, attrOff + 4);
                        if (alen <= 0 || attrOff + alen > bytesPerRecord) break;

                        if (type == 0x30 && rec[attrOff + 8] == 0)
                        {
                            int contentOff = BitConverter.ToUInt16(rec, attrOff + 0x14);
                            int b = attrOff + contentOff;
                            if (b + 66 <= bytesPerRecord)
                            {
                                long parent = BitConverter.ToInt64(rec, b) & 0xFFFFFFFFFFFFL;
                                long mftChange = BitConverter.ToInt64(rec, b + 24);
                                long realSize = BitConverter.ToInt64(rec, b + 48);
                                int nameLen = rec[b + 64];
                                int ns = rec[b + 65];
                                if (nameLen > 0 && b + 66 + nameLen * 2 <= bytesPerRecord && ns != 2)
                                {
                                    string nm = Encoding.Unicode.GetString(rec, b + 66, nameLen * 2);
                                    if (ns == 1 || ns == 3 || bestName == null)
                                    {
                                        bestName = nm;
                                        bestParent = parent;
                                        bestTime = mftChange;
                                        bestSize = realSize;
                                    }
                                }
                            }
                        }
                        attrOff += alen;
                    }

                    if (bestName != null && bestName != "." && bestName != "..")
                    {
                        if (inUse)
                        {
                            names[refNum] = bestName;
                            parents[refNum] = bestParent;
                        }
                        else
                        {
                            deleted.Add(new long[] { refNum, bestParent });
                            delNames[refNum] = bestName;
                            delTimes[refNum] = bestTime;
                            delSizes[refNum] = bestSize;
                        }
                    }
                }
                offset += got;
            }

            // resolve paths for deleted entries
            foreach (long[] d in deleted)
            {
                long refNum = d[0];
                long parent = d[1];
                var parts = new List<string>();
                parts.Add(delNames[refNum]);
                int guard = 0;
                while (parent > 0 && parent != 5 && guard < 24)
                {
                    string pn;
                    if (!names.TryGetValue(parent, out pn))
                    {
                        parts.Add("$Orphan");
                        break;
                    }
                    parts.Add(pn);
                    long gp;
                    if (!parents.TryGetValue(parent, out gp)) break;
                    parent = gp;
                    guard++;
                }
                parts.Reverse();
                string full = drive + ":\\" + string.Join("\\", parts.ToArray());

                long t = delTimes[refNum];
                string when = "-";
                if (t > 0)
                {
                    try { when = DateTime.FromFileTimeUtc(t).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"); }
                    catch { when = "-"; }
                }
                list.Add("del\t" + when + "\t" + delSizes[refNum].ToString() + "\t" + full);
            }
        }
        finally { CloseHandle(h); }
        return list.ToArray();
    }

    private static void ApplyFixup(byte[] rec, int sectorSize)
    {
        try
        {
            int usaOff = BitConverter.ToUInt16(rec, 4);
            int usaCount = BitConverter.ToUInt16(rec, 6);
            if (usaCount <= 1 || usaOff <= 0) return;
            if (sectorSize <= 0) sectorSize = 512;
            for (int i = 1; i < usaCount; i++)
            {
                int pos = i * sectorSize - 2;
                if (pos + 1 >= rec.Length) break;
                int src = usaOff + i * 2;
                if (src + 1 >= rec.Length) break;
                rec[pos] = rec[src];
                rec[pos + 1] = rec[src + 1];
            }
        }
        catch { }
    }
}
'@
}

# --------------------------------------------------------------------------
# $Recycle.Bin
# --------------------------------------------------------------------------
function Scan-RecycleBin {
    Send-Log 'Reading recycle bin metadata...'
    $found = 0
    foreach ($drive in (Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
        $rb = "$($drive.Name):\`$Recycle.Bin"
        if (-not (Test-Path -LiteralPath $rb)) { continue }
        Get-ChildItem -LiteralPath $rb -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $sidDir = $_.FullName
            Get-ChildItem -LiteralPath $sidDir -File -Force -Filter '$I*' -ErrorAction SilentlyContinue | ForEach-Object {
                try {
                    $bytes = [System.IO.File]::ReadAllBytes($_.FullName)
                    if ($bytes.Length -lt 28) { return }
                    $size = [BitConverter]::ToInt64($bytes, 8)
                    $ft = [BitConverter]::ToInt64($bytes, 16)
                    $nameLen = [BitConverter]::ToInt32($bytes, 24)
                    if ($nameLen -le 0 -or 28 + $nameLen * 2 -gt $bytes.Length) { return }
                    $orig = [System.Text.Encoding]::Unicode.GetString($bytes, 28, $nameLen * 2).TrimEnd([char]0)
                    $when = $null
                    try { $when = [DateTime]::FromFileTime($ft) } catch { }
                    $leaf = Split-Path $orig -Leaf
                    $ext = [System.IO.Path]::GetExtension($leaf).ToLowerInvariant()

                    $interesting = $false
                    if ($ext -in @('.jar', '.zip', '.exe', '.dll', '.bat', '.cmd', '.ps1', '.scr')) { $interesting = $true }
                    $hits = Find-BrandHits $orig
                    if ($hits.Count -gt 0) { $interesting = $true }
                    if (Test-SuspiciousToken ([System.IO.Path]::GetFileNameWithoutExtension($leaf))) { $interesting = $true }
                    if (-not $interesting) { return }

                    $weight = 30
                    $title = "Deleted file in recycle bin: $leaf"
                    if ($hits.Count -gt 0) { $weight = [Math]::Max(85, $hits[0].W); $title = "Recycled cheat artefact: " + $hits[0].Name }
                    elseif ($ext -in @('.exe', '.dll', '.bat', '.cmd', '.ps1', '.scr')) { $weight = 45 }

                    $ev = "deleted $($when); $(Format-Size $size)"
                    Add-Finding -Category 'DeletedFile' -Weight $weight -Title $title -Evidence $ev -Path $orig -Source 'recyclebin'
                    $found++
                } catch { }
            }
        }
    }
    Send-Log ("Recycle bin: $found interesting item(s)")
}

# --------------------------------------------------------------------------
# Prefetch (execution history)
# --------------------------------------------------------------------------
function Scan-Prefetch {
    $dir = Join-Path $env:SystemRoot 'Prefetch'
    if (-not (Test-Path $dir)) { Send-Log 'Prefetch directory not present' 'warn'; return }
    Send-Log 'Reading prefetch execution history...'
    $files = @()
    try { $files = @(Get-ChildItem $dir -File -Filter '*.pf' -ErrorAction Stop) } catch {
        Send-Log 'Prefetch not readable (needs elevation)' 'warn'
        return
    }
    $hits = 0
    foreach ($f in $files) {
        $leaf = $f.Name
        $base = ($leaf -replace '\.pf$', '')
        $exe = ($base -replace '-[0-9A-F]{8}$', '')
        if ($exe -match '^(.*)\.EXE$') { $exe = $Matches[1] }

        $brands = Find-BrandHits $exe
        $sus = Test-SuspiciousToken $exe
        $benign = $global:BenignExeRx -and ($exe.ToLowerInvariant() -match $global:BenignExeRx)
        if ($brands.Count -eq 0 -and -not $sus) { continue }
        if ($benign -and $brands.Count -eq 0) { continue }

        $lastRun = $null
        try {
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            if ($bytes.Length -ge 0x90) {
                $ver = [BitConverter]::ToUInt32($bytes, 0)
                $base2 = 0x78
                if ($ver -ge 23) { $base2 = 0x80 }
                for ($i = 0; $i -lt 8; $i++) {
                    $ft = [BitConverter]::ToInt64($bytes, $base2 + $i * 8)
                    if ($ft -gt 0) { $lastRun = [DateTime]::FromFileTime($ft); break }
                }
            }
        } catch { }

        $weight = 35
        $title = "Executed: $exe.exe"
        if ($brands.Count -gt 0) { $weight = [Math]::Max(80, $brands[0].W); $title = "Executed cheat: " + $brands[0].Name }
        elseif ($sus) { $weight = 45 }

        if ($lastRun) { $ev = "last run $lastRun" } else { $ev = 'last run unknown' }
        Add-Finding -Category 'Prefetch' -Weight $weight -Title $title -Evidence $ev -Path $f.FullName -Source 'prefetch'
        $hits++
    }
    Send-Log ("Prefetch: scanned $($files.Count) entries, $hits flagged")
}

# --------------------------------------------------------------------------
# Downloads / Temp / Desktop
# --------------------------------------------------------------------------
function Scan-LooseFiles {
    Send-Log 'Scanning Downloads / Temp / Desktop for dropped artefacts...'
    $roots = @(
        (Join-Path $env:USERPROFILE 'Downloads'),
        $env:TEMP,
        (Join-Path $env:USERPROFILE 'Desktop')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } |
        ForEach-Object { (Resolve-Path -LiteralPath $_).Path } |
        Select-Object -Unique

    $cutoff = (Get-Date).AddDays(-180)
    $count = 0
    foreach ($root in $roots) {
        $files = @()
        try {
            $files = @(Get-ChildItem -LiteralPath $root -Recurse -Depth 2 -File -ErrorAction SilentlyContinue |
                Where-Object { $_.LastWriteTime -gt $cutoff } |
                Where-Object { $_.Extension.ToLowerInvariant() -in @('.jar', '.zip', '.exe', '.dll', '.bat', '.cmd', '.ps1', '.scr', '.msi') })
        } catch { continue }

        foreach ($f in $files) {
            $count++
            if ($count -gt 900) { break }
            $leaf = $f.Name
            $base = [System.IO.Path]::GetFileNameWithoutExtension($leaf)
            $ext = $f.Extension.ToLowerInvariant()

            $brands = Find-BrandHits $leaf
            foreach ($h in $brands) {
                $w = [Math]::Max(85, $h.W)
                Add-Finding -Category 'File' -Weight $w -Title ("Dropped " + $h.Name + " " + $ext) -Evidence ("$($f.DirectoryName) - $(Format-Size $f.Length)") -Path $f.FullName -Source 'files'
            }

            if ($brands.Count -eq 0 -and (Test-SuspiciousToken $base)) {
                $w = 40
                $title = "Randomly named $ext"
                if ($ext -in @('.exe', '.dll', '.scr')) { $w = 50; $title = 'Randomly named executable' }
                Add-Finding -Category 'File' -Weight $w -Title $title -Evidence ("$leaf - $(Format-Size $f.Length) - modified $($f.LastWriteTime)") -Path $f.FullName -Source 'files'
            }

            if ($ext -eq '.exe' -and $brands.Count -eq 0) {
                if ($f.Length -lt 5MB -and $f.DirectoryName -match '(?i)\\Temp($|\\)') {
                    $sig = 'unknown'
                    try { $sig = (Get-AuthenticodeSignature -LiteralPath $f.FullName).Status.ToString() } catch { }
                    if ($sig -ne 'Valid') {
                        Add-Finding -Category 'Executable' -Weight 30 -Title 'Unsigned executable in temp' -Evidence ("$leaf - signature $sig - $(Format-Size $f.Length)") -Path $f.FullName -Source 'files'
                    }
                }
            }

            if (($ext -eq '.zip' -or $ext -eq '.jar') -and $f.Length -lt 200MB) {
                Inspect-Archive -Path $f.FullName
            }
        }
    }
    Send-Log "Loose files: checked $count file(s)"
}

function Inspect-Archive {
    param([string]$Path)
    $leaf = Split-Path $Path -Leaf
    $zip = $null
    if ($Path -like '*.jar') { $zip = Open-Zip $Path }
    else {
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
        } catch { return }
    }
    if (-not $zip) { return }
    try {
        $i = 0
        $reported = $false
        foreach ($e in $zip.Entries) {
            if ($reported) { break }
            $i++
            if ($i -gt 4000) { break }
            $n = $e.FullName
            $hits = Find-BrandHits $n
            foreach ($h in $hits) {
                Add-Finding -Category 'Archive' -Weight $h.W -Title ("Archive contains " + $h.Name) -Evidence ("$leaf -> $n") -Path $Path -Source 'archive'
                $reported = $true
                break
            }
            if (-not $reported -and $n -match '\.(jar|exe|dll)$') {
                $bn = [System.IO.Path]::GetFileNameWithoutExtension((Split-Path $n -Leaf))
                if (Test-SuspiciousToken $bn) {
                    Add-Finding -Category 'Archive' -Weight 42 -Title 'Archive contains randomly named payload' -Evidence ("$leaf -> $n") -Path $Path -Source 'archive'
                    $reported = $true
                }
            }
        }
    } finally { $zip.Dispose() }
}

# --------------------------------------------------------------------------
# NTFS deleted entries via USN journal + $MFT
# --------------------------------------------------------------------------
function Test-InterestingDeletedName {
    param([string]$Name)
    $leaf = Split-Path $Name -Leaf
    if (-not $leaf) { return $null }
    $ext = [System.IO.Path]::GetExtension($leaf).ToLowerInvariant()
    $hits = Find-BrandHits $leaf
    if ($hits.Count -gt 0) { return @{ Weight = [Math]::Max(85, $hits[0].W); Why = "name matches " + $hits[0].Name } }
    if ($ext -in @('.jar', '.zip', '.exe', '.dll', '.bat', '.cmd', '.ps1', '.scr')) {
        if (Test-SuspiciousToken ([System.IO.Path]::GetFileNameWithoutExtension($leaf))) {
            return @{ Weight = 40; Why = 'randomly named artefact' }
        }
        return @{ Weight = 22; Why = "deleted $ext" }
    }
    return $null
}

function Scan-NtfsDeleted {
    param([switch]$FullMft)

    if (-not $global:McState.Admin) {
        Send-Log 'NTFS recovery needs elevation - skipping (run as administrator)' 'warn'
        return
    }

    $drives = Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue | Where-Object {
        $_.Root -match '^[A-Za-z]:\\$'
    }

    foreach ($d in $drives) {
        $letter = $d.Name
        $fs = $null
        try { $fs = (Get-Volume -DriveLetter $letter -ErrorAction Stop).FileSystem } catch { }
        if ($fs -ne 'NTFS') { continue }

        Send-Log "-- NTFS $($letter): (USN journal)"
        $usn = $null
        try { $usn = [McNtfs]::ReadUsn([char]$letter, 400000, 60) } catch { Send-Log ("USN read failed: " + $_.Exception.Message) 'error' }
        if ($usn) {
            $seen = @{}
            $n = 0
            foreach ($line in $usn) {
                $parts = $line -split "`t"
                if ($parts[0] -eq 'ERR') { Send-Log ("USN error " + $parts[1]) 'warn'; break }
                if ($parts.Count -lt 5) { continue }
                $when = $parts[1]
                $name = $parts[4]
                $key = "$name|$when"
                if ($seen.ContainsKey($key)) { continue }
                $seen[$key] = $true
                $info = Test-InterestingDeletedName $name
                if (-not $info) { continue }
                Add-Finding -Category 'DeletedFile' -Weight $info.Weight -Title "Deleted: $name" -Evidence ("$when - " + $info.Why) -Path $name -Source 'usn'
                $n++
                if ($n -ge 200) { break }
            }
            Send-Log "USN journal: $($usn.Count) delete/rename records, $n reported"
        }

        Send-Log "-- NTFS $($letter): `$MFT $(if($FullMft){'(full)'}else{'(recent records)'})"
        $limit = 200000
        if ($FullMft) { $limit = 2000000 }
        $mft = $null
        try { $mft = [McNtfs]::ReadMft([char]$letter, $limit, 150) } catch { Send-Log ("MFT read failed: " + $_.Exception.Message) 'error' }
        if ($mft) {
            $seen2 = @{}
            $n2 = 0
            foreach ($line in $mft) {
                $parts = $line -split "`t"
                if ($parts[0] -eq 'ERR') { Send-Log ("MFT error " + $parts[1]) 'warn'; break }
                if ($parts.Count -lt 4) { continue }
                $when = $parts[1]
                $size = 0
                [long]::TryParse($parts[2], [ref]$size) | Out-Null
                $path = $parts[3]
                $leaf = Split-Path $path -Leaf
                $key = $path.ToLowerInvariant()
                if ($seen2.ContainsKey($key)) { continue }
                $seen2[$key] = $true
                $info = Test-InterestingDeletedName $leaf
                if (-not $info) { continue }
                $w = $info.Weight
                if ($w -gt 25) { $w = [int]($w * 0.9) }
                Add-Finding -Category 'DeletedFile' -Weight $w -Title ("Recovered name: $leaf") -Evidence ("$when - $(Format-Size $size) - " + $info.Why) -Path $path -Source 'mft'
                $n2++
                if ($n2 -ge 300) { break }
            }
            Send-Log "MFT: $($mft.Count) deleted records, $n2 reported"
        }
    }
}
