#Requires -Version 5.1
<#
.SYNOPSIS
    Runs PSScriptAnalyzer on the PowerShell files staged for the next commit.
.DESCRIPTION
    Used by .githooks/pre-commit. Same settings and same folders as tools\Invoke-Checks.ps1
    (HaltLaunch, app, setup, tools and tests), and test fixtures are left out the same way. It reads each file as it is on disk, which is what was staged unless the
    file was changed again after git add.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

# As in tools\Invoke-Checks.ps1: on Windows, PowerShell 7 does not look in the folder where
# Windows PowerShell 5.1 keeps one person's modules, so it is added for this run when needed.
if ($PSVersionTable.PSVersion.Major -ge 6 -and [System.IO.Path]::DirectorySeparatorChar -eq '\' -and
    -not (Get-Module -ListAvailable PSScriptAnalyzer)) {
    $shared = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'WindowsPowerShell\Modules'
    if (Test-Path -LiteralPath $shared -PathType Container) { $env:PSModulePath = $env:PSModulePath + ';' + $shared }
}
Import-Module PSScriptAnalyzer -ErrorAction Stop

$staged = @(git -C $root diff --cached --name-only --diff-filter=ACMR -- '*.ps1' '*.psm1' '*.psd1' |
    Where-Object { $_ -and $_ -match '^(HaltLaunch|app|setup|tools|tests)/' -and $_ -notmatch '(^|/)tests/fixtures/' })
if ($staged.Count -eq 0) { exit 0 }

$settings = Join-Path $root 'PSScriptAnalyzerSettings.psd1'
$issues = @(
    foreach ($file in $staged) {
        Invoke-ScriptAnalyzer -Path (Join-Path $root $file) -Settings $settings -ErrorAction Stop
    }
)
if ($issues.Count -gt 0) {
    $issues | Format-Table -AutoSize RuleName, Severity, ScriptName, Line, Message | Out-String -Width 220 | Write-Output
    Write-Output ("pre-commit: PSScriptAnalyzer found {0} issue(s) in the staged files. Fix them, or skip once with git commit --no-verify." -f $issues.Count)
    exit 1
}
Write-Output ("pre-commit: PSScriptAnalyzer, {0} staged file(s), no issues" -f $staged.Count)
exit 0
