#Requires -Version 5.1
<#
.SYNOPSIS
    Sets up the optional "Antivirus scan (ClamAV)" add-on for your account, updates its virus
    definitions, or removes it again.

.DESCRIPTION
    Run as your NORMAL user. Never run this in an admin window: nothing here needs one.

    ClamAV is a free antivirus scanner made by Cisco Talos. HaltLaunch does not ship it. This
    script lists what it would download and asks before each step:

      1. ClamAV itself: winget downloads the pinned version (HaltLaunch\Data\prerequisites.json)
         from ClamAV's own GitHub releases and checks its fingerprint. About 225 MB. It is
         unpacked into your HaltLaunch data folder (clamav\bin). It is not installed for the
         whole PC and is not listed under Windows' installed apps.
      2. Its virus definitions: ClamAV's own updater (freshclam) fetches them from
         database.clamav.net into clamav\database in the same folder. About 110 MB.
      3. Whether HaltLaunch should use ClamAV for the antivirus scan (the AntivirusScan setting).

    If you already installed ClamAV yourself (C:\Program Files\ClamAV), step 1 is skipped and
    that copy is used. Other versions: https://www.clamav.net/downloads

    What you give up: about 335 MB of disk space, and your PC asks ClamAV's server for new
    definitions when you update them. Your own antivirus may flag the definition files, because
    they hold the patterns of known malware.

.PARAMETER UpdateDefinitions
    Only fetch new virus definitions, with ClamAV's own updater (freshclam). It is started at
    most once a day. Do this about once a week; a result says NOT CHECKED when they are more
    than 7 days old.

.PARAMETER Remove
    Delete HaltLaunch's ClamAV folder (the program and the definitions) and set the
    AntivirusScan setting back to the antivirus on this PC. A ClamAV you installed yourself
    is not touched.

.EXAMPLE
    .\setup\Install-ClamAv.ps1 -WhatIf
    Shows the plan and changes nothing.

.EXAMPLE
    .\setup\Install-ClamAv.ps1 -UpdateDefinitions
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Install')]
param(
    [Parameter(ParameterSetName = 'Update', Mandatory = $true)]
    [switch]$UpdateDefinitions,

    [Parameter(ParameterSetName = 'Remove', Mandatory = $true)]
    [switch]$Remove
)

Set-StrictMode -Version Latest

# ---- Small wrappers, so a test can stand in for the real program ----------
function Invoke-Winget { param([string[]]$Arguments) & winget @Arguments | Out-Host; $LASTEXITCODE }
function Invoke-Unpack {
    param([string]$Msi, [string]$Target)
    $process = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') -ArgumentList '/a', "`"$Msi`"", '/qn', "TARGETDIR=`"$Target`"" -Wait -PassThru
    $process.ExitCode
}
function Invoke-Freshclam {
    # ClamAV's own updater is the only thing that ever fetches definitions. Returns its exit code and what it printed.
    param([string]$Program, [string]$Config, [string]$Database)
    $lines = @(& $Program "--config-file=$Config" "--datadir=$Database" 2>&1 | ForEach-Object { [string]$_ })
    $lines | Out-Host
    [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($lines -join "`n") }
}

function Test-ClamFolder {
    # Only ever delete the exact folder HaltLaunch made: <data folder>\clamav.
    param([string]$Path, [string]$DataRoot)
    $expected = Join-Path $DataRoot 'clamav'
    [IO.Path]::GetFullPath($Path).TrimEnd('\') -ieq [IO.Path]::GetFullPath($expected).TrimEnd('\')
}

function Install-ClamProgram {
    # Downloads the pinned ClamAV with winget (which checks the fingerprint) and unpacks it into <ClamRoot>\bin.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([bool])]
    param([Parameter(Mandatory = $true)] $Pin, [Parameter(Mandatory = $true)] [string]$ClamRoot)

    $bin = Join-Path $ClamRoot 'bin'
    # Only a clear yes goes on. A question that cannot be asked (no console) is a no.
    $yes = $false
    try { $yes = [bool]$PSCmdlet.ShouldProcess($bin, "Download ClamAV $($Pin.version) with winget (fingerprint checked) and unpack it") } catch { $yes = $false; Write-Warning 'The question could not be asked in this window, so nothing was changed.' }
    if (-not $yes) { return $false }
    $work = Join-Path $ClamRoot 'download'
    $unpack = Join-Path $ClamRoot 'unpack'
    foreach ($folder in $work, $unpack) {
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
        $null = New-Item -ItemType Directory -Path $folder -Force
    }
    try {
        $architecture = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
        $code = Invoke-Winget -Arguments @('download', '--id', $Pin.wingetId, '--exact', '--version', $Pin.version, '--source', 'winget',
            '--architecture', $architecture, '--download-directory', $work, '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity')
        $msi = @(Get-ChildItem -LiteralPath $work -Filter '*.msi' -ErrorAction SilentlyContinue) | Select-Object -First 1
        if ($code -ne 0 -or $null -eq $msi) { throw "winget could not download ClamAV $($Pin.version) (code $code). Nothing was unpacked." }
        $code = Invoke-Unpack -Msi $msi.FullName -Target $unpack
        $program = Join-Path $unpack 'ClamAV'
        if ($code -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $program 'clamscan.exe') -PathType Leaf)) { throw "ClamAV could not be unpacked (code $code)." }
        if (Test-Path -LiteralPath $bin) { Remove-Item -LiteralPath $bin -Recurse -Force }
        Move-Item -LiteralPath $program -Destination $bin
    }
    finally {
        foreach ($folder in $work, $unpack) {
            if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }
    $true
}

function Update-ClamDefinition {
    # Has ClamAV's own updater (freshclam) fetch the definitions into <ClamRoot>\database. True when they are
    # up to date. The updater is started at most once a day, whatever its answer was, and never again in the
    # same run: ClamAV's server blocks a PC that asks too often.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([bool])]
    param([AllowEmptyString()] [string]$Freshclam, [Parameter(Mandatory = $true)] [string]$ClamRoot, [datetime]$Now = (Get-Date))

    if (-not $Freshclam) {
        Write-Information 'ClamAV is not set up yet, so there is nothing to update. Run this script without -UpdateDefinitions first.' -InformationAction Continue
        return $false
    }
    $database = Join-Path $ClamRoot 'database'
    $stamp = Join-Path $ClamRoot 'last-update.txt'
    $last = $null
    if (Test-Path -LiteralPath $stamp -PathType Leaf) {
        try { $last = [datetime]::ParseExact(([IO.File]::ReadAllText($stamp)).Trim(), 'yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } catch { $last = $null }
    }
    if ($null -ne $last -and $Now -lt $last.AddHours(24) -and $Now -ge $last) {
        $have = (Test-Path -LiteralPath (Join-Path $database 'daily.cvd')) -or (Test-Path -LiteralPath (Join-Path $database 'daily.cld'))
        Write-Information "ClamAV's updater already ran at $($last.ToString('yyyy-MM-dd HH:mm')). HaltLaunch starts it at most once a day, because ClamAV's server blocks a PC that asks too often. It may run again after $($last.AddHours(24).ToString('yyyy-MM-dd HH:mm'))." -InformationAction Continue
        return [bool]$have
    }
    # Only a clear yes goes on. A question that cannot be asked (no console) is a no.
    $yes = $false
    try { $yes = [bool]$PSCmdlet.ShouldProcess($database, 'Have ClamAV''s own updater (freshclam) download the virus definitions from database.clamav.net (about 110 MB the first time)') } catch { $yes = $false; Write-Warning 'The question could not be asked in this window, so nothing was changed.' }
    if (-not $yes) { return $false }
    $null = New-Item -ItemType Directory -Path $database -Force
    $config = Join-Path $ClamRoot 'freshclam.conf'
    [IO.File]::WriteAllText($config, "DatabaseMirror database.clamav.net`n", (New-Object Text.UTF8Encoding $false))
    # The time is noted before the updater starts, so even a run that breaks is not repeated the same day.
    [IO.File]::WriteAllText($stamp, $Now.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), (New-Object Text.UTF8Encoding $false))
    $run = Invoke-Freshclam -Program $Freshclam -Config $config -Database $database
    $refused = ''
    if ([string]$run.Text -match '(?i)(?:HTTP|response|error)[^\r\n]{0,40}\b(403|429)\b') { $refused = $Matches[1] }
    if ($refused) {
        Write-Information "ClamAV's server refused the update (error $refused): this PC or network asked too often, or is blocked for now. HaltLaunch will not try again; run this again tomorrow at the earliest. If it keeps happening, see https://docs.clamav.net/faq/faq-freshclam.html" -InformationAction Continue
        return $false
    }
    if ([int]$run.Code -ne 0) {
        Write-Information "The definitions could not be fetched (freshclam ended with code $($run.Code)). Check your connection. The updater is started at most once a day, so run this again tomorrow: .\setup\Install-ClamAv.ps1 -UpdateDefinitions" -InformationAction Continue
        return $false
    }
    Write-Information 'ClamAV''s virus definitions are up to date.' -InformationAction Continue
    $true
}

# ---- The script itself ---------------------------------------------------------------------
# An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
$elevated = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
if ($elevated) {
    throw 'This is an elevated (admin) window. Close it and run this script as your normal user.'
}

$projectRoot = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $projectRoot 'HaltLaunch\HaltLaunch.psd1') -Force
$module = Get-Module HaltLaunch
$pin = (Get-Content -Raw -LiteralPath (Join-Path $projectRoot 'HaltLaunch\Data\prerequisites.json') | ConvertFrom-Json).clamAv
$dataRoot = & $module { Get-HLDataRoot }
$clamRoot = & $module { Get-HLClamAvRoot }
$onWindows = [bool](& $module { Test-HLWindows })

if ($Remove) {
    Write-Output "This removes HaltLaunch's ClamAV folder: $clamRoot"
    if ($onWindows) { Write-Output 'A ClamAV you installed yourself (C:\Program Files\ClamAV) is not touched.' }
    else { Write-Output 'ClamAV itself came from your package manager and is not touched. To remove it too, use your package manager.' }
    if (-not (Test-Path -LiteralPath $clamRoot)) { Write-Output 'There is no such folder, so nothing was removed.' }
    elseif (-not (Test-ClamFolder -Path $clamRoot -DataRoot $dataRoot)) { throw "Refusing to delete $clamRoot : it is not HaltLaunch's ClamAV folder." }
    elseif ($PSCmdlet.ShouldProcess($clamRoot, 'Delete ClamAV and its virus definitions')) {
        Remove-Item -LiteralPath $clamRoot -Recurse -Force
        Write-Output 'Removed.'
    }
    if ((& $module { Get-HLSetting -Name AntivirusScan }) -eq 'ClamAV' -and $PSCmdlet.ShouldProcess('the AntivirusScan setting', 'Set it back to Installed (the antivirus on this PC)')) {
        & $module { Set-HLSettingValue -Name AntivirusScan -Value 'Installed' } | Out-Null
        Write-Output 'The antivirus scan now asks the antivirus on this PC again.'
    }
    return
}

if ($UpdateDefinitions) {
    $null = Update-ClamDefinition -Freshclam ([string](& $module { Get-HLClamAvProgram -Name freshclam })) -ClamRoot $clamRoot
    return
}

if (-not $onWindows) {
    # Linux and macOS: the program comes from the system's package manager, with a command the person runs.
    Write-Output 'ClamAV, a free antivirus scanner by Cisco Talos.'
    Write-Output "  Program:      from your system's package manager, with a command you run yourself"
    Write-Output "  Definitions:  about 110 MB from database.clamav.net, into $(Join-Path $clamRoot 'database')"
    Write-Output ''
    $scanner = [string](& $module { Get-HLClamAvProgram -Name clamscan })
    $updater = [string](& $module { Get-HLClamAvProgram -Name freshclam })
    if (-not $scanner -or -not $updater) {
        $line = & $module { Get-HLSystemPackageLine -Package @{ Default = 'clamav'; apt = 'clamav clamav-freshclam'; dnf = 'clamav clamav-update' } }
        Write-Output 'ClamAV is not on this computer yet. Install it yourself, then run this script again:'
        if ($null -ne $line) { Write-Output "  $($line.Line)" }
        else { Write-Output '  No package manager HaltLaunch knows was found. See https://www.clamav.net/downloads' }
        Write-Output 'HaltLaunch does not run this for you. Nothing was changed.'
        return
    }
    Write-Output "ClamAV is already here: $scanner"
    $version = & $module { Get-HLClamAvVersion }
    if ($null -ne $version -and $version -lt [version][string]$pin.oldestSupported) {
        Write-Output "It is version $version, which is older than $($pin.oldestSupported), the oldest release that still gets new definitions. Update it with your package manager when you can."
    }
    if (-not (Update-ClamDefinition -Freshclam $updater -ClamRoot $clamRoot)) { return }
    if ((& $module { Get-HLSetting -Name AntivirusScan }) -ne 'ClamAV') {
        if ($PSCmdlet.ShouldProcess('the AntivirusScan setting', 'Use ClamAV for the antivirus scan in check-installer and scan-repo')) {
            & $module { Set-HLSettingValue -Name AntivirusScan -Value 'ClamAV' } | Out-Null
            Write-Output 'HaltLaunch now uses ClamAV for the antivirus scan.'
        }
        else { Write-Output "ClamAV is set up but not chosen. To choose it later: pwsh -NoProfile -File '$(Join-Path $PSScriptRoot 'Set-HaltLaunchSettings.ps1')' -Name AntivirusScan -Value ClamAV" }
    }
    Write-Output "Done. Update the definitions about once a week: pwsh -NoProfile -File '$PSCommandPath' -UpdateDefinitions"
    return
}

Write-Output "ClamAV $($pin.version), a free antivirus scanner by Cisco Talos. Source: $($pin.source)."
Write-Output "  Program:      about 225 MB, unpacked into $(Join-Path $clamRoot 'bin') (no administrator, not installed for the whole PC)"
Write-Output "  Definitions:  about 110 MB from database.clamav.net, into $(Join-Path $clamRoot 'database')"
Write-Output '  Other versions: https://www.clamav.net/downloads'
Write-Output ''

$existing = & $module { Get-HLClamAvProgram -Name clamscan }
if ($existing) { Write-Output "ClamAV is already here: $existing" }
else {
    if (-not (Get-Command winget -CommandType Application -ErrorAction SilentlyContinue)) {
        throw 'winget was not found. It comes with Windows 10 and 11 (App Installer in the Microsoft Store). Or install ClamAV yourself from https://www.clamav.net/downloads and run this script again.'
    }
    if (-not (Install-ClamProgram -Pin $pin -ClamRoot $clamRoot)) {
        Write-Output 'ClamAV was not downloaded.'
        return
    }
    Write-Output "ClamAV $($pin.version) is unpacked in $(Join-Path $clamRoot 'bin')"
}

if (-not (Update-ClamDefinition -Freshclam ([string](& $module { Get-HLClamAvProgram -Name freshclam })) -ClamRoot $clamRoot)) { return }

if ((& $module { Get-HLSetting -Name AntivirusScan }) -ne 'ClamAV') {
    if ($PSCmdlet.ShouldProcess('the AntivirusScan setting', 'Use ClamAV for the antivirus scan in check-installer and scan-repo (instead of the antivirus on this PC)')) {
        & $module { Set-HLSettingValue -Name AntivirusScan -Value 'ClamAV' } | Out-Null
        Write-Output 'HaltLaunch now uses ClamAV for the antivirus scan.'
    }
    else { Write-Output 'ClamAV is set up but not chosen. To choose it later: .\setup\Set-HaltLaunchSettings.ps1 -Name AntivirusScan -Value ClamAV' }
}
Write-Output 'Done. Update the definitions about once a week: .\setup\Install-ClamAv.ps1 -UpdateDefinitions'
