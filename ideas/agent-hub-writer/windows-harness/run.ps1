# QorHub writer Windows harness launcher (T-0089).
# No prompts. Does not install packages. Does not touch any machine but the one
# where it is started. This script does not delete the results directory itself.
# It does not delete outside that directory except that the existing suites and
# repros it starts will create and remove their own temp trees (typically under
# %TEMP%) and may write __pycache__ under the --repo checkout. run.py may also
# unlink its own ready/stop flags under the results work\ directory.
#
# From a checkout of qor-loop (repo root):
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\ideas\agent-hub-writer\windows-harness\run.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\ideas\agent-hub-writer\windows-harness\run.ps1 -OutRoot $env:USERPROFILE\qor-loop-wintest
#
# -OutRoot defaults to D:\qor-loop-wintest (a confined subdirectory, not a
# drive root). If that drive (or the drive of a custom root) is missing, or if
# -OutRoot resolves to a sensitive path (drive root, Windows, Program Files,
# the user profile root itself, the Users directory root, or a QorCap path),
# the launcher exits 2 with a clear message and does not write results.

param(
    [string]$OutRoot = "D:\qor-loop-wintest"
)

$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()

function Get-NormalizedFullPath {
    param([Parameter(Mandatory = $true)][string]$Path)
    $raw = $Path.Trim()
    if ($raw.StartsWith("\\?\UNC\", [System.StringComparison]::OrdinalIgnoreCase)) {
        $raw = "\\" + $raw.Substring(8)
    } elseif ($raw -match '^\\\\[\?\.]\\([A-Za-z]:\\.*)$') {
        $raw = $Matches[1]
    }
    $full = [System.IO.Path]::GetFullPath($raw)
    # Keep drive roots such as C:\ ; trim trailing slashes on longer paths.
    if ($full.Length -gt 3) {
        $full = $full.TrimEnd("\")
    }
    return $full
}

function Test-PathEquals {
    param([string]$Left, [string]$Right)
    if ([string]::IsNullOrWhiteSpace($Right)) { return $false }
    $a = Get-NormalizedFullPath $Left
    $b = Get-NormalizedFullPath $Right
    return [string]::Equals($a, $b, [System.StringComparison]::OrdinalIgnoreCase)
}

function Test-PathEqualsOrUnder {
    param([string]$Candidate, [string]$Root)
    if ([string]::IsNullOrWhiteSpace($Root)) { return $false }
    $c = Get-NormalizedFullPath $Candidate
    $r = Get-NormalizedFullPath $Root
    if ([string]::Equals($c, $r, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
    $prefix = if ($r.EndsWith("\")) { $r } else { $r + "\" }
    return $c.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)
}

function Resolve-LocalMappedPath {
    param([Parameter(Mandatory = $true)][string]$RawPath)
    $p = $RawPath.Replace("/", "\").Trim()
    if ($p.StartsWith("\\?\UNC\", [System.StringComparison]::OrdinalIgnoreCase)) {
        $p = "\\" + $p.Substring(8)
    } elseif ($p -match '^\\\\[\?\.]\\([A-Za-z]:\\.*)$') {
        $p = $Matches[1]
    } elseif ($p.StartsWith("\\?\") -or $p.StartsWith("\\.\")) {
        return @{ Error = "it uses an unmappable device path '$RawPath'" }
    }

    if ($p.StartsWith("\\")) {
        $segs = @($p.Substring(2).Split([char]"\", [System.StringSplitOptions]::RemoveEmptyEntries))
        if ($segs.Count -lt 2) {
            return @{ Error = "it is an incomplete UNC path '$RawPath'" }
        }
        $server = $segs[0].ToLowerInvariant()
        $share = $segs[1]
        $tailParts = New-Object 'System.Collections.Generic.List[string]'
        for ($i = 2; $i -lt $segs.Count; $i++) {
            $seg = $segs[$i]
            if ($seg -eq ".") { continue }
            if ($seg -eq "..") {
                if ($tailParts.Count -eq 0) {
                    return @{ Error = "it uses '..' traversal escaping UNC share root '$RawPath'" }
                }
                $tailParts.RemoveAt($tailParts.Count - 1)
            } else {
                $tailParts.Add($seg)
            }
        }
        $tail = ($tailParts.ToArray() -join "\")
        $comp = if ($env:COMPUTERNAME) { $env:COMPUTERNAME.ToLowerInvariant() } else { "" }
        $isLocal = ($server -in @("localhost", "127.0.0.1", "::1", "[::1]", ".")) -or ($comp -and $server -eq $comp)
        if (-not $isLocal) {
            return @{ Error = "it is a remote UNC path '$RawPath'" }
        }
        if ($share -ieq "admin$") {
            $winBase = if ($env:SystemRoot) { $env:SystemRoot } elseif ($env:windir) { $env:windir } else { "C:\Windows" }
            $mapped = if ($tail) { Join-Path $winBase $tail } else { $winBase }
            return @{ Path = (Get-NormalizedFullPath $mapped) }
        }
        if ($share -match '^([A-Za-z])\$$') {
            $driveBase = $Matches[1].ToUpperInvariant() + ":\"
            $mapped = if ($tail) { Join-Path $driveBase $tail } else { $driveBase }
            return @{ Path = (Get-NormalizedFullPath $mapped) }
        }
        return @{ Error = "it is an unmappable UNC share '$RawPath'" }
    }

    if ($p -match '^[A-Za-z]:$') {
        return @{ Path = ($p.ToUpperInvariant() + "\") }
    }

    return @{ Path = (Get-NormalizedFullPath $p) }
}

function Resolve-ReparseAncestorTarget {
    param([Parameter(Mandatory = $true)][string]$NormPath)
    $hops = New-Object 'System.Collections.Generic.List[string]'
    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $curNorm = $NormPath
    for ($hop = 0; $hop -lt 32; $hop++) {
        if (-not $visited.Add($curNorm)) {
            return @{ Hops = $hops.ToArray(); Error = "it traverses a circular junction/reparse point '$curNorm'" }
        }
        $driveRoot = [System.IO.Path]::GetPathRoot($curNorm)
        if (-not $driveRoot -or -not $curNorm.StartsWith($driveRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $rel = $curNorm.Substring($driveRoot.Length).Trim("\")
        if (-not $rel) {
            break
        }
        $segs = @($rel.Split([char]"\"))
        $cur = $driveRoot.TrimEnd("\")
        $foundReparse = $false
        for ($i = 0; $i -lt $segs.Count; $i++) {
            $nextPath = if ($cur.EndsWith(":")) { $cur + "\" + $segs[$i] } else { Join-Path $cur $segs[$i] }
            $item = Get-Item -LiteralPath $nextPath -Force -ErrorAction SilentlyContinue
            if ($null -eq $item) {
                break
            }
            $isReparse = [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
            if ($isReparse) {
                $target = $item.Target
                if ($target -is [array] -and $target.Count -gt 0) { $target = [string]$target[0] }
                $targetStr = [string]$target
                if ($targetStr.StartsWith("\??\")) { $targetStr = $targetStr.Substring(4) }
                if ([string]::IsNullOrWhiteSpace($targetStr)) {
                    return @{ Hops = $hops.ToArray(); Error = "it traverses an unresolvable junction/reparse point '$nextPath'" }
                }
                if (-not [System.IO.Path]::IsPathRooted($targetStr)) {
                    $parentDir = Split-Path -Parent $nextPath
                    $targetStr = Join-Path $parentDir $targetStr
                }
                if (-not (Test-Path -LiteralPath $targetStr)) {
                    return @{ Hops = $hops.ToArray(); Error = "it traverses a dangling junction/reparse point '$nextPath'" }
                }
                $suffix = if ($i + 1 -lt $segs.Count) { ($segs[($i + 1)..($segs.Count - 1)] -join "\") } else { "" }
                $combined = if ($suffix) { Join-Path $targetStr $suffix } else { $targetStr }
                $mapped = Resolve-LocalMappedPath $combined
                if ($mapped.Error) { return @{ Hops = $hops.ToArray(); Error = $mapped.Error } }
                $hops.Add($mapped.Path)
                $curNorm = $mapped.Path
                $foundReparse = $true
                break
            }
            $cur = $nextPath
        }
        if (-not $foundReparse) {
            return @{ Hops = $hops.ToArray(); Error = $null }
        }
    }
    return @{ Hops = $hops.ToArray(); Error = "it exceeded maximum reparse hops from '$NormPath'" }
}

function Test-NormalizedSensitiveReason {
    param([Parameter(Mandatory = $true)][string]$Norm)
    $driveRoot = [System.IO.Path]::GetPathRoot($Norm)
    if ($driveRoot -and (Test-PathEquals $Norm $driveRoot)) {
        return "it is the drive root '$driveRoot'"
    }
    $winList = @($env:SystemRoot, $env:windir) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    if ($winList.Count -eq 0) { $winList = @("C:\Windows") }
    foreach ($win in $winList) {
        if (Test-PathEqualsOrUnder $Norm $win) {
            return "it is under the Windows directory '$win'"
        }
    }
    $pfList = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramW6432) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    if ($pfList.Count -eq 0) { $pfList = @("C:\Program Files", "C:\Program Files (x86)") }
    foreach ($pf in $pfList) {
        if (Test-PathEqualsOrUnder $Norm $pf) {
            return "it is under Program Files '$pf'"
        }
    }
    if ($env:USERPROFILE -and (Test-PathEquals $Norm $env:USERPROFILE)) {
        return "it is the user profile root itself (a subdirectory such as '`$env:USERPROFILE\qor-loop-wintest' is allowed)"
    }
    if ($env:USERPROFILE) {
        $usersDir = Split-Path -Parent $env:USERPROFILE
        if ($usersDir -and (Test-PathEquals $Norm $usersDir)) {
            return "it is the Users directory root '$usersDir'"
        }
    }
    $parts = @($Norm.Split([char]"\", [System.StringSplitOptions]::RemoveEmptyEntries))
    if ($parts.Count -ge 2 -and ($parts[0] -match '^[A-Za-z]:$') -and ($parts[1] -ieq "Users")) {
        if ($parts.Count -eq 2) {
            return "it is the Users directory root '$($parts[0])\Users'"
        }
        if ($parts.Count -eq 3) {
            return "it is a user profile root (a subdirectory is allowed)"
        }
    }
    foreach ($part in $parts) {
        if ($part -ieq "QorCap") {
            return "it is a QorCap path"
        }
    }
    foreach ($qc in @("C:\QorCap", "D:\QorCap")) {
        if (Test-PathEqualsOrUnder $Norm $qc) {
            return "it is a QorCap path '$qc'"
        }
    }
    return $null
}

function Get-SensitiveOutRootReason {
    param([Parameter(Mandatory = $true)][string]$FullPath)
    $mapped = Resolve-LocalMappedPath $FullPath
    if ($mapped.Error) { return $mapped.Error }
    $norm = $mapped.Path
    $r1 = Test-NormalizedSensitiveReason $norm
    if ($r1) { return $r1 }
    $rep = Resolve-ReparseAncestorTarget $norm
    if ($rep.Hops) {
        foreach ($hopPath in $rep.Hops) {
            $rh = Test-NormalizedSensitiveReason $hopPath
            if ($rh) { return $rh }
        }
    }
    if ($rep.Error) { return $rep.Error }
    return $null
}

function Get-OsBuildInfo {
    $info = [ordered]@{
        VersionString = [Environment]::OSVersion.VersionString
        Version       = [Environment]::OSVersion.Version.ToString()
    }
    try {
        $key = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
        foreach ($name in @("ProductName", "DisplayVersion", "CurrentBuild", "CurrentBuildNumber", "UBR", "BuildLabEx", "EditionID")) {
            if ($null -ne $key.$name) { $info[$name] = [string]$key.$name }
        }
    } catch {
        $info["RegistryError"] = $_.Exception.Message
    }
    return $info
}

function Write-StoppedResults {
    param(
        [Parameter(Mandatory = $true)][string]$OutDir,
        [Parameter(Mandatory = $true)][string]$Reason,
        [string]$Python = ""
    )
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $payload = [ordered]@{
        schema             = "qorhub.windows-harness.v1"
        windows_run        = $true
        stopped_before_run = $true
        stop_reason        = $Reason
        python             = $Python
        os                 = $script:Os
        rows               = @()
        counts             = @{ PASS = 0; FAIL = 0; UNKNOWN = 0 }
    }
    $jsonPath = Join-Path $OutDir "results.json"
    $mdPath = Join-Path $OutDir "summary.md"
    $payload | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $jsonPath -Encoding utf8
    @"
# QorHub writer Windows harness — stopped

The launcher stopped before the Python checks ran.

Reason: $Reason

Python: $(if ($Python) { $Python } else { "not found" })

No PASS/FAIL/UNKNOWN rows were recorded. Nothing was installed, and nothing was deleted.
"@ | Set-Content -LiteralPath $mdPath -Encoding utf8
    Write-Host $Reason
    Write-Host "Wrote $jsonPath"
    Write-Host "Wrote $mdPath"
}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..\..\..")).Path
$WriterMarker = Join-Path $RepoRoot "ideas\agent-hub-writer\qorhub_write\writer.py"
if (-not (Test-Path -LiteralPath $WriterMarker)) {
    [Console]::Error.WriteLine("This script must live under a qor-loop checkout; writer not found at $WriterMarker")
    exit 2
}

$script:Os = Get-OsBuildInfo
$OsJson = ($script:Os | ConvertTo-Json -Compress)

try {
    $sensitive = Get-SensitiveOutRootReason -FullPath $OutRoot
    if ($sensitive) {
        [Console]::Error.WriteLine("Refusing -OutRoot '$OutRoot' because $sensitive. The default is D:\qor-loop-wintest. A subdirectory under the user profile is allowed (for example: -OutRoot `$env:USERPROFILE\qor-loop-wintest). Drive roots, Windows, Program Files, any user profile root, the Users directory root, remote/unmappable UNC shares, and QorCap paths are not.")
        exit 2
    }
    $mappedRoot = Resolve-LocalMappedPath $OutRoot
    $OutRootFull = if ($mappedRoot.Path) { $mappedRoot.Path } else { [System.IO.Path]::GetFullPath($OutRoot) }
} catch {
    [Console]::Error.WriteLine("Cannot resolve -OutRoot '$OutRoot': $($_.Exception.Message)")
    exit 2
}
$OutDrive = [System.IO.Path]::GetPathRoot($OutRootFull)
if (-not $OutDrive -or -not (Test-Path -LiteralPath $OutDrive)) {
    [Console]::Error.WriteLine("The drive for -OutRoot '$OutRootFull' is not available (root '$OutDrive'). Pass an existing subdirectory, for example: -OutRoot `$env:USERPROFILE\qor-loop-wintest")
    exit 2
}

$python = $null
$pythonArgs = @()
foreach ($candidate in @(
        @{ Cmd = "py"; Args = @("-3") },
        @{ Cmd = "python"; Args = @() },
        @{ Cmd = "python3"; Args = @() }
    )) {
    $cmd = Get-Command $candidate.Cmd -ErrorAction SilentlyContinue
    if ($null -eq $cmd) { continue }
    try {
        $verOut = & $cmd.Source @($candidate.Args + @("-c", "import sys; print(sys.version)")) 2>$null
        if ($LASTEXITCODE -eq 0 -and $verOut) {
            $python = $cmd.Source
            $pythonArgs = $candidate.Args
            $script:pythonVersion = ($verOut | Out-String).Trim()
            break
        }
    } catch {
        continue
    }
}

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$OutDir = Join-Path $OutRootFull $stamp
$n = 2
while (Test-Path -LiteralPath $OutDir) {
    $OutDir = Join-Path $OutRootFull ($stamp + "-" + $n)
    $n++
}

$runPy = Join-Path $ScriptDir "run.py"
if ($python) {
    $checkArgs = @()
    $checkArgs += $pythonArgs
    $checkArgs += @($runPy, "--check-out", $OutDir)
    & $python @checkArgs
    if ($LASTEXITCODE -ne 0) {
        [Console]::Error.WriteLine("Refusing -OutRoot '$OutRoot' (candidate '$OutDir' failed Python guard check; no writes performed).")
        exit 2
    }
}

if (-not $python) {
    New-Item -ItemType Directory -Force -Path $OutRootFull | Out-Null
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "work") | Out-Null
    Write-StoppedResults -OutDir $OutDir -Reason "Python 3 was not found on this machine (tried py -3, python, python3). Nothing was installed, and the checks did not run."
    exit 2
}

New-Item -ItemType Directory -Force -Path $OutRootFull | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $OutDir "work") | Out-Null
$osFile = Join-Path $OutDir "os-info.json"
$utf8NoBom = New-Object System.Text.UTF8Encoding $false
[System.IO.File]::WriteAllText($osFile, $OsJson, $utf8NoBom)
Write-Host "Results directory: $OutDir"
Write-Host "Python: $python $($pythonArgs -join ' ') ($script:pythonVersion)"

$allArgs = @()
$allArgs += $pythonArgs
$allArgs += @(
    $runPy,
    "--repo", $RepoRoot,
    "--out", $OutDir,
    "--os-info-file", $osFile
)

& $python @allArgs
$rc = $LASTEXITCODE
Write-Host "Python harness exit: $rc"
Write-Host "Results: $(Join-Path $OutDir 'summary.md')"
exit $rc
