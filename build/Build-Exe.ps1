<#
    Build-Exe.ps1 - bundles the app into a single self-extracting .exe.

    The exe embeds every script and the XAML as base64, extracts them to
    %LOCALAPPDATA%\McIntegrityScanner\<build> on first run, then launches
    MCCheatScan.ps1 with a hidden console.

    Usage:  powershell -ExecutionPolicy Bypass -File build\Build-Exe.ps1
#>
[CmdletBinding()]
param(
    [string]$Output
)

$ErrorActionPreference = 'Stop'

$root = Split-Path $PSScriptRoot -Parent
if (-not $Output) { $Output = Join-Path $root 'dist\CheaterEater.exe' }

$objDir = Join-Path $PSScriptRoot 'obj'
if (-not (Test-Path $objDir)) { New-Item -ItemType Directory -Path $objDir -Force | Out-Null }

# ---------------------------------------------------------------- collect files
$files = New-Object System.Collections.Generic.List[string]
$files.Add('MCCheatScan.ps1')
foreach ($f in (Get-ChildItem (Join-Path $root 'lib') -Filter '*.ps1' | Sort-Object Name)) { $files.Add("lib\$($f.Name)") }
foreach ($f in (Get-ChildItem (Join-Path $root 'ui') -Filter '*.xaml' | Sort-Object Name)) { $files.Add("ui\$($f.Name)") }

$entries = New-Object System.Collections.Generic.List[object]
$total = 0
foreach ($rel in $files) {
    $full = Join-Path $root $rel
    if (-not (Test-Path -LiteralPath $full)) { continue }
    $bytes = [System.IO.File]::ReadAllBytes($full)
    $total += $bytes.Length
    $entries.Add([pscustomobject]@{
        Path = $rel
        B64  = [Convert]::ToBase64String($bytes)
    })
}

$version = Get-Date -Format 'yyyyMMddHHmmss'
Write-Host ("Bundling {0} files ({1:N0} bytes), build {2}" -f $entries.Count, $total, $version)

# ---------------------------------------------------------------- icon
$icoPath = Join-Path $objDir 'app.ico'
try {
    Add-Type -AssemblyName System.Drawing
    $size = 256
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $r = 52
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc(6, 6, $r, $r, 180, 90)
    $path.AddArc($size - 6 - $r, 6, $r, $r, 270, 90)
    $path.AddArc($size - 6 - $r, $size - 6 - $r, $r, $r, 0, 90)
    $path.AddArc(6, $size - 6 - $r, $r, $r, 90, 90)
    $path.CloseFigure()
    $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 27, 31, 36))
    $g.FillPath($brush, $path)

    $font = New-Object System.Drawing.Font 'Segoe UI', 132, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Pixel)
    $fmt = New-Object System.Drawing.StringFormat
    $fmt.Alignment = [System.Drawing.StringAlignment]::Center
    $fmt.LineAlignment = [System.Drawing.StringAlignment]::Center
    $rect = New-Object System.Drawing.RectangleF 0, 10, $size, $size
    $g.DrawString('M', $font, [System.Drawing.Brushes]::White, $rect, $fmt)
    $g.Dispose()

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $png = $ms.ToArray()
    $bmp.Dispose(); $ms.Dispose()

    $fs = [System.IO.File]::Create($icoPath)
    try {
        $bw = New-Object System.IO.BinaryWriter $fs
        $bw.Write([uint16]0)          # reserved
        $bw.Write([uint16]1)          # type = icon
        $bw.Write([uint16]1)          # image count
        $bw.Write([byte]0)            # width 256
        $bw.Write([byte]0)            # height 256
        $bw.Write([byte]0)            # palette
        $bw.Write([byte]0)            # reserved
        $bw.Write([uint16]1)          # planes
        $bw.Write([uint16]32)         # bpp
        $bw.Write([uint32]$png.Length)
        $bw.Write([uint32]22)         # offset
        $bw.Write($png)
        $bw.Flush()
    } finally { $fs.Dispose() }
    Write-Host 'Generated icon'
} catch {
    Write-Host ("Icon generation skipped: " + $_.Exception.Message) 'warn'
    $icoPath = $null
}

# ---------------------------------------------------------------- manifest
$manifestPath = Join-Path $objDir 'app.manifest'
$manifest = @'
<?xml version="1.0" encoding="utf-8"?>
<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">
  <assemblyIdentity version="1.0.0.0" name="MinecraftIntegrityScanner"/>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v2">
    <security>
      <requestedPrivileges xmlns="urn:schemas-microsoft-com:asm.v3">
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">permonitorv2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
'@
[System.IO.File]::WriteAllText($manifestPath, $manifest, (New-Object System.Text.UTF8Encoding($false)))

# ---------------------------------------------------------------- generate C#
$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine(@'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Management.Automation;
using System.Management.Automation.Runspaces;

[assembly: AssemblyTitle("CheaterEater")]
[assembly: AssemblyProduct("CheaterEater")]
[assembly: AssemblyDescription("Local Minecraft artefact, process and memory review")]
[assembly: AssemblyVersion("1.0.0.0")]
[assembly: AssemblyFileVersion("1.0.0.0")]
[assembly: AssemblyInformationalVersion("@VERSION@")]

public sealed class BundleEntry
{
    public string Path;
    public string Data;
    public BundleEntry(string path, string data) { Path = path; Data = data; }
}

public static class Program
{
    private const string AppVersion = "@VERSION@";

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBoxW(IntPtr hWnd, string text, string caption, uint type);

    private static readonly BundleEntry[] Files = new BundleEntry[]
    {
'@)

foreach ($e in $entries) {
    [void]$sb.AppendLine('        new BundleEntry(@"' + $e.Path + '", @"' + $e.B64 + '"),')
}

[void]$sb.AppendLine(@'
    };

    [STAThread]
    public static int Main(string[] args)
    {
        string root = null;
        try
        {
            root = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "CheaterEater");
            string dir = Path.Combine(root, AppVersion);
            string mainScript = Path.Combine(dir, "MCCheatScan.ps1");

            // Unpack the scripts next to the launcher on first run, then reuse them.
            if (!File.Exists(mainScript))
            {
                Directory.CreateDirectory(dir);
                for (int i = 0; i < Files.Length; i++)
                {
                    string target = Path.Combine(dir, Files[i].Path);
                    string parent = Path.GetDirectoryName(target);
                    if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
                    File.WriteAllBytes(target, Convert.FromBase64String(Files[i].Data));
                }
            }

            // drop older extracted builds
            try
            {
                string[] old = Directory.GetDirectories(root);
                for (int i = 0; i < old.Length; i++)
                {
                    if (!string.Equals(old[i], dir, StringComparison.OrdinalIgnoreCase))
                    {
                        try { Directory.Delete(old[i], true); } catch { }
                    }
                }
            }
            catch { }

            bool selfTest = false;
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i] == null ? "" : args[i];
                if (string.Equals(a, "--selftest", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(a, "-selftest", StringComparison.OrdinalIgnoreCase))
                {
                    selfTest = true;
                }
            }

            Environment.SetEnvironmentVariable("CHEATEREATER_DIR", dir);
            try { Environment.CurrentDirectory = dir; } catch { }

            RunInProcess(mainScript, selfTest, root);
            return 0;
        }
        catch (Exception ex)
        {
            try { if (root != null) WriteLog(root, ex.ToString()); } catch { }
            MessageBoxW(IntPtr.Zero, ex.ToString(), "CheaterEater", 0x00000010u);
            return 1;
        }
    }

    // Hosts Windows PowerShell inside this process. No powershell.exe child
    // process, no -ExecutionPolicy Bypass flag, no hidden window: it behaves
    // like a normal desktop app rather than a script dropper.
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RunInProcess(string mainScript, bool selfTest, string root)
    {
        // Run the script as an in-memory scriptblock: no child process, no
        // execution-policy switch, and $PSScriptRoot-independent (the launcher
        // exports CHEATEREATER_DIR for path resolution).
        string scriptText = File.ReadAllText(mainScript);

        using (Runspace runspace = RunspaceFactory.CreateRunspace())
        {
            runspace.ThreadOptions = PSThreadOptions.UseCurrentThread;
            runspace.Open();

            using (PowerShell ps = PowerShell.Create())
            {
                ps.Runspace = runspace;
                ps.AddScript(scriptText);
                if (selfTest) { ps.AddParameter("SelfTest", true); }
                ps.Invoke();

                if (ps.HadErrors)
                {
                    var sb = new StringBuilder();
                    foreach (ErrorRecord er in ps.Streams.Error) { sb.AppendLine(er.ToString()); }
                    WriteLog(root, "UI reported errors:" + Environment.NewLine + sb.ToString());
                }
            }
        }
    }

    private static void WriteLog(string root, string text)
    {
        try
        {
            Directory.CreateDirectory(root);
            File.WriteAllText(Path.Combine(root, "launcher.log"), text);
        }
        catch { }
    }
}
'@)

$source = $sb.ToString().Replace('@VERSION@', $version)
$csPath = Join-Path $objDir 'Launcher.cs'
[System.IO.File]::WriteAllText($csPath, $source, (New-Object System.Text.UTF8Encoding($false)))

# ---------------------------------------------------------------- compile
$outDir = Split-Path $Output -Parent
if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir -Force | Out-Null }
if (Test-Path -LiteralPath $Output) { Remove-Item -LiteralPath $Output -Force }

# Locate the Windows PowerShell engine assembly so the launcher can host it in-process.
$smaPath = Join-Path $env:WINDIR 'Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation\v4.0_3.0.0.0__31bf3856ad364e35\System.Management.Automation.dll'
if (-not (Test-Path -LiteralPath $smaPath)) {
    try { $smaPath = [psobject].Assembly.Location } catch { $smaPath = $null }
}
if (-not $smaPath -or -not (Test-Path -LiteralPath $smaPath)) {
    throw 'System.Management.Automation.dll not found. Build from Windows PowerShell 5.1: powershell.exe -ExecutionPolicy Bypass -File build\Build-Exe.ps1'
}

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) {
    $csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'
}

if (Test-Path -LiteralPath $csc) {
    Write-Host "Compiling with $csc"
    Write-Host "PowerShell engine: $smaPath"
    $cscArgs = @('/nologo', '/target:winexe', '/optimize+', "/out:$Output", "/reference:$smaPath")
    if ($icoPath -and (Test-Path -LiteralPath $icoPath)) { $cscArgs += "/win32icon:$icoPath" }
    if (Test-Path -LiteralPath $manifestPath) { $cscArgs += "/win32manifest:$manifestPath" }
    $cscArgs += $csPath
    & $csc $cscArgs | ForEach-Object { Write-Host $_ }
    if ($LASTEXITCODE -ne 0) { throw "csc failed with exit code $LASTEXITCODE" }
} else {
    Write-Host 'csc.exe not found - falling back to Add-Type (no icon/manifest)'
    Add-Type -TypeDefinition $source -OutputAssembly $Output -OutputType WindowsApplication -Language CSharp -ReferencedAssemblies $smaPath
}

$info = Get-Item -LiteralPath $Output
Write-Host ("Built {0} ({1:N0} bytes)" -f $info.FullName, $info.Length) -ForegroundColor Green
Write-Host ("Build id: {0}" -f $version)
