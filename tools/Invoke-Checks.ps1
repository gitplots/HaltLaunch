#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the Pester 5 tests and PSScriptAnalyzer for the whole project.
.EXAMPLE
    .\tools\Invoke-Checks.ps1
#>
[CmdletBinding()]
param(
    # Run only these test files (the lint still covers everything). Default: every test.
    [string[]]$Path = @()
)

Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot

# On Windows, PowerShell 7 does not look in the folder where Windows PowerShell 5.1 keeps the
# modules one person installed. Pester and PSScriptAnalyzer installed there work in both, so
# that folder is added for this run when PowerShell 7 has no Pester 5 of its own.
if ($PSVersionTable.PSVersion.Major -ge 6 -and [System.IO.Path]::DirectorySeparatorChar -eq '\' -and
    -not (Get-Module -ListAvailable Pester | Where-Object { $_.Version.Major -eq 5 })) {
    $shared = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules'
    if (Test-Path -LiteralPath $shared -PathType Container) { $env:PSModulePath = $env:PSModulePath + ';' + $shared }
}

# Other Pester versions can be installed next to 5.x; force 5.x.
Get-Module Pester | Remove-Module -Force
Import-Module Pester -MinimumVersion 5.0.0 -MaximumVersion 5.99.99 -ErrorAction Stop
Import-Module PSScriptAnalyzer -ErrorAction Stop

# The tests must never read or write the real per-user data folder (overrides, sandbox mode,
# secrets): for this run it points at a folder that does not exist. The real value is put back after.
$realLocalAppData = $env:LOCALAPPDATA
$noDataName = 'haltlaunch-no-data-' + [guid]::NewGuid().ToString('N')
$noDataFolder = Join-Path ([IO.Path]::GetTempPath()) $noDataName
$env:LOCALAPPDATA = $noDataFolder
# The same on Linux, where the data folder is under the XDG data home.
$realXdgData = $env:XDG_DATA_HOME
if ([System.IO.Path]::DirectorySeparatorChar -eq '/') { $env:XDG_DATA_HOME = $noDataFolder }
# Tests that describe Linux or macOS also run on Windows, where they ask for HOME. Not every Windows
# has one, so for this run only it is the user profile. The real value is put back after.
$realHome = $env:HOME
if ([System.IO.Path]::DirectorySeparatorChar -eq '\' -and [string]::IsNullOrWhiteSpace($env:HOME)) { $env:HOME = $env:USERPROFILE }
# Every test written for a PC with every add-on set up sees exactly that: the probes say "complete".
# (Only while the Pester module is loaded, and only ever stricter: a complete add-on relaxes nothing.)
# tests\Addons.Tests.ps1 and tests\Coverage.Tests.ps1 mock this off per test.
$realTestAddons = $env:HALTLAUNCH_TEST_ADDONS
$env:HALTLAUNCH_TEST_ADDONS = 'all-complete'

$config = New-PesterConfiguration
$config.Run.Path = if ($Path.Count -gt 0) { @($Path | ForEach-Object { (Resolve-Path -LiteralPath (Join-Path $root $_)).Path }) } else { Join-Path $root 'tests' }
# The desktop app is a Windows program (WPF), so its tests run on Windows only. Said in the summary.
$windowsOnly = @()
if ([System.IO.Path]::DirectorySeparatorChar -eq '/' -and $Path.Count -eq 0) {
    $windowsOnly = @(Get-ChildItem -LiteralPath (Join-Path $root 'tests') -Filter 'App.*.Tests.ps1' | ForEach-Object { $_.FullName })
    if ($windowsOnly.Count -gt 0) { $config.Run.ExcludePath = $windowsOnly }
}
$config.Run.PassThru = $true
$config.Output.Verbosity = 'Normal'
try { $pester = Invoke-Pester -Configuration $config }
finally {
    $env:LOCALAPPDATA = $realLocalAppData
    if ([System.IO.Path]::DirectorySeparatorChar -eq '/') { $env:XDG_DATA_HOME = $realXdgData }
    if ([System.IO.Path]::DirectorySeparatorChar -eq '\' -and [string]::IsNullOrWhiteSpace($realHome)) { Remove-Item -LiteralPath Env:\HOME -ErrorAction SilentlyContinue }
    if ($null -eq $realTestAddons) { Remove-Item -LiteralPath Env:\HALTLAUNCH_TEST_ADDONS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_ADDONS = $realTestAddons }
    # Remove only the exact folder this run named, and only if it still has that name.
    if ((Split-Path -Leaf $noDataFolder) -ceq $noDataName -and $noDataName -match '^haltlaunch-no-data-[0-9a-f]{32}$' -and (Test-Path -LiteralPath $noDataFolder -PathType Container)) {
        Remove-Item -LiteralPath $noDataFolder -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# The lint must really run: a folder it could not read is counted, and makes the run fail, so
# "0 issues" is never printed for a lint that did not happen. (The name is not $path on purpose:
# that is this script's -Path parameter, a list, under another spelling.)
$lintFailed = New-Object System.Collections.Generic.List[string]
$lint = @(
    foreach ($folder in @('HaltLaunch', 'app', 'setup', 'tools', 'tests')) {
        $lintFolder = Join-Path $root $folder
        if (Test-Path -LiteralPath $lintFolder) {
            try {
                Invoke-ScriptAnalyzer -Path $lintFolder -Recurse -Settings (Join-Path $root 'PSScriptAnalyzerSettings.psd1') -ErrorAction Stop |
                    Where-Object { $_.ScriptPath -notmatch '[\\/]tests[\\/]fixtures[\\/]' }
            }
            catch { $lintFailed.Add("${folder}: $($_.Exception.Message)") }
        }
    }
)

Write-Output ''
Write-Output ("PowerShell {0} ({1})" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)
Write-Output ("Pester {0}: {1} passed, {2} failed, {3} skipped" -f (Get-Module Pester).Version, $pester.PassedCount, $pester.FailedCount, $pester.SkippedCount)
if ($windowsOnly.Count -gt 0) { Write-Output ("Not run here: {0} test files of the Windows desktop app (App.*.Tests.ps1)" -f $windowsOnly.Count) }
if ($lintFailed.Count -gt 0) {
    Write-Output ("PSScriptAnalyzer {0}: DID NOT RUN on {1} folder(s), so this is not a clean lint" -f (Get-Module PSScriptAnalyzer).Version, $lintFailed.Count)
    $lintFailed | ForEach-Object { Write-Output ("  " + $_) }
}
else {
    Write-Output ("PSScriptAnalyzer {0}: {1} issue(s)" -f (Get-Module PSScriptAnalyzer).Version, $lint.Count)
}
# A test file that could not be loaded at all runs no tests, so it must count as a failure.
if ($pester.FailedContainersCount -gt 0) {
    Write-Output ("TEST FILES THAT DID NOT LOAD: {0}" -f $pester.FailedContainersCount)
    $pester.FailedContainers | ForEach-Object { Write-Output ("  " + $_.Item) }
}
if ($lint.Count -gt 0) {
    $lint | Format-Table -AutoSize RuleName, Severity, ScriptName, Line, Message | Out-String -Width 220 | Write-Output
}

if ($pester.FailedCount -gt 0 -or $pester.FailedContainersCount -gt 0 -or $lint.Count -gt 0 -or $lintFailed.Count -gt 0) {
    exit 1
}
exit 0
