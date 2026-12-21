# Asking the antivirus on this PC about one file, through Windows' own scan interface (AMSI).
# It works with whatever antivirus is registered with Windows, needs no account and sends
# nothing off the PC. HaltLaunch never installs or starts an antivirus.
#
# A "not flagged" is only believed after the antivirus has flagged the standard antivirus test
# text in this session: an interface with nothing behind it would otherwise look like a pass.
# That text is put together at run time. No file of HaltLaunch may hold it in one piece: an
# antivirus blocks a file that does (tests\LocalScan.Tests.ps1 checks this).

$script:AmsiAnswering = $null

function Get-HLAmsiProviderCount {
    <#
    .SYNOPSIS
        How many antivirus products are registered with Windows' scan interface. 0 when the list cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param()

    try { @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers' -ErrorAction Stop).Count }
    catch { 0 }
}

function Invoke-HLAmsiScanBuffer {
    <#
    .SYNOPSIS
        Hands bytes to Windows' scan interface and returns Hr (0 is success) and Result
        (32768 and up: malicious; 16384 to 20479: blocked by a policy; lower: not flagged).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [byte[]]$Bytes,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    if (-not ('HaltLaunch.NativeScan' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace HaltLaunch {
    public static class NativeScan {
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
        public static extern int AmsiInitialize(string appName, out IntPtr context);
        [DllImport("amsi.dll")]
        public static extern void AmsiUninitialize(IntPtr context);
        [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
        public static extern int AmsiScanBuffer(IntPtr context, byte[] buffer, uint length, string contentName, IntPtr session, out int result);
    }
}
'@
    }
    $context = [IntPtr]::Zero
    $hr = [HaltLaunch.NativeScan]::AmsiInitialize('HaltLaunch', [ref]$context)
    if ($hr -ne 0) { return [pscustomobject]@{ Hr = $hr; Result = 0 } }
    try {
        $result = 0
        $hr = [HaltLaunch.NativeScan]::AmsiScanBuffer($context, $Bytes, [uint32]$Bytes.Length, $Name, [IntPtr]::Zero, [ref]$result)
        [pscustomobject]@{ Hr = $hr; Result = $result }
    }
    finally { [HaltLaunch.NativeScan]::AmsiUninitialize($context) }
}

function Test-HLAmsiAnswering {
    <#
    .SYNOPSIS
        True when an antivirus really answers through the scan interface: it flags the standard
        antivirus test text. Asked once per session.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($null -ne $script:AmsiAnswering) { return $script:AmsiAnswering }
    $answering = $false
    try {
        $text = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-' + 'STANDARD-ANTI' + 'VIRUS-TEST-FILE!$H+H*'
        $answer = Invoke-HLAmsiScanBuffer -Bytes ([Text.Encoding]::ASCII.GetBytes($text)) -Name 'haltlaunch-self-test'
        $answering = ($null -ne $answer -and [int]$answer.Hr -eq 0 -and [int]$answer.Result -ge 32768)
    }
    catch { Write-Verbose "The antivirus could not be asked a test question: $($_.Exception.Message)" }
    $script:AmsiAnswering = $answering
    $answering
}

function Invoke-HLAntivirusFileScan {
    <#
    .SYNOPSIS
        Asks the antivirus on this PC about one file. Status is Flagged, NotFlagged or
        NotScanned (with Reason). Nothing leaves the PC; the file is only read.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [long]$MaxBytes = 268435456
    )

    $no = { param($why) [pscustomobject]@{ Status = 'NotScanned'; Reason = $why } }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return & $no 'the file was not found' }
    $file = Get-Item -LiteralPath $Path
    if ($file.Length -eq 0) { return & $no 'the file is empty' }
    if ($file.Length -gt $MaxBytes) { return & $no ('the file is bigger than {0} MB' -f [long][math]::Floor($MaxBytes / 1MB)) }
    if ((Get-HLAmsiProviderCount) -lt 1) { return & $no 'no antivirus on this PC is registered with Windows'' scan interface' }
    if (-not (Test-HLAmsiAnswering)) { return & $no 'no antivirus on this PC answered a test question' }

    try { $answer = Invoke-HLAmsiScanBuffer -Bytes ([IO.File]::ReadAllBytes($file.FullName)) -Name $file.Name }
    catch { return & $no 'the scan interface failed' }
    if ($null -eq $answer -or [int]$answer.Hr -ne 0) { return & $no 'the scan interface failed' }
    $result = [int]$answer.Result
    if ($result -ge 32768) { return [pscustomobject]@{ Status = 'Flagged'; Reason = '' } }
    if ($result -ge 16384 -and $result -le 20479) { return & $no 'a policy on this PC blocked the question' }
    [pscustomobject]@{ Status = 'NotFlagged'; Reason = '' }
}

function Read-HLFileStart {
    <#
    .SYNOPSIS
        Opens a file for reading only and reads up to its first megabyte. Returns how many bytes
        were read; throws what Windows throws. An antivirus that guards files acts at this point.
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $stream = New-Object IO.FileStream ($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
    try {
        $buffer = New-Object byte[] 65536
        [long]$total = 0
        while ($total -lt 1MB) {
            $count = $stream.Read($buffer, 0, $buffer.Length)
            if ($count -le 0) { break }
            $total += $count
        }
        $total
    }
    finally { $stream.Dispose() }
}

function Test-HLFileRead {
    <#
    .SYNOPSIS
        Whether a file can still be read. Status: Ok; Removed (it is not there); Blocked (Windows
        refused the read and said the file contains a virus or unwanted software); Unreadable
        (refused for another reason, in Reason).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return [pscustomobject]@{ Status = 'Removed'; Reason = 'the file is not there' } }
    try {
        $null = Read-HLFileStart -Path $Path
        return [pscustomobject]@{ Status = 'Ok'; Reason = '' }
    }
    catch {
        $inner = $_.Exception.GetBaseException()
        # 225 and 226: "the file contains a virus or potentially unwanted software" (and "... was deleted").
        if ($inner.HResult -in -2147024671, -2147024670) { return [pscustomobject]@{ Status = 'Blocked'; Reason = 'Windows said the file contains a virus or unwanted software' } }
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return [pscustomobject]@{ Status = 'Removed'; Reason = 'the file is not there any more' } }
        return [pscustomobject]@{ Status = 'Unreadable'; Reason = 'Windows refused to open the file' }
    }
}

function Get-HLDefenderProgram {
    <#
    .SYNOPSIS
        The path of Microsoft Defender's command-line program (the newest platform folder, else
        the one in Program Files), or '' when it is not on this PC.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $platform = Join-Path -Path $env:ProgramData -ChildPath 'Microsoft\Windows Defender\Platform'
    try {
        $newest = Get-ChildItem -LiteralPath $platform -Directory -ErrorAction Stop |
            Sort-Object -Property @{ Expression = { try { [version]($_.Name -replace '-.*$', '') } catch { [version]'0.0' } } } -Descending |
            ForEach-Object { Join-Path -Path $_.FullName -ChildPath 'MpCmdRun.exe' } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($newest) { return [string]$newest }
    }
    catch { Write-Verbose "No Defender platform folder: $($_.Exception.Message)" }
    $fixed = Join-Path -Path $env:ProgramFiles -ChildPath 'Windows Defender\MpCmdRun.exe'
    if (Test-Path -LiteralPath $fixed -PathType Leaf) { return $fixed }
    ''
}

function Invoke-HLDefenderFileScan {
    <#
    .SYNOPSIS
        Asks Microsoft Defender's command-line scan about one file, as the normal user, and asks
        it to remove nothing (-DisableRemediation). Status is Flagged (exit code 2, with the Name
        Defender gave when it is plain text, and only when its output names a threat),
        NotFlagged (exit code 0) or NotScanned (anything else: the program is missing, Defender
        is switched off, a normal user may not run it, or it did not finish).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $no = { param($why) [pscustomobject]@{ Status = 'NotScanned'; Reason = $why; Name = '' } }
    $program = Get-HLDefenderProgram
    if (-not $program) { return & $no "Microsoft Defender's command-line program is not on this PC" }
    try { $run = Invoke-HLNative -FilePath $program -ArgumentList @('-Scan', '-ScanType', '3', '-File', $Path, '-DisableRemediation') -TimeoutSeconds 300 }
    catch { return & $no "Microsoft Defender's command-line scan did not run" }
    if ($null -eq $run -or $run.TimedOut) { return & $no "Microsoft Defender's command-line scan did not finish in time" }
    $said = [string]$run.StdOut + "`n" + [string]$run.StdErr
    # With Defender switched off the program fails, and it uses exit code 2 for that as well as
    # for a detection. Its own words decide: a failure is never read as an answer.
    if ($said -match '(?i)CmdTool:\s*Failed|Failed with hr') { return & $no "Microsoft Defender's command-line scan did not run (Defender may be switched off)" }
    if ([int]$run.ExitCode -eq 0) { return [pscustomobject]@{ Status = 'NotFlagged'; Reason = ''; Name = '' } }
    if ([int]$run.ExitCode -eq 2 -and $said -match '(?im)^\s*Threat\s*:|found\s+[1-9][0-9]*\s+threat') {
        $name = ''
        if ([string]$run.StdOut -match '(?m)^\s*Threat\s*:\s*(\S+)\s*$') {
            $given = [string]$Matches[1]
            if ($given -match '^[A-Za-z0-9:._/!-]{1,120}$') { $name = $given }
        }
        return [pscustomobject]@{ Status = 'Flagged'; Reason = ''; Name = $name }
    }
    & $no "Microsoft Defender's command-line scan did not run for a normal user here"
}
