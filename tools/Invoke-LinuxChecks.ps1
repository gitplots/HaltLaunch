#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the tests and the lint on Linux, in a container on this PC (Docker is needed).
.DESCRIPTION
    Builds the test image from tools\linux-test\Dockerfile when it is not there (that downloads
    Microsoft's .NET SDK image, pinned by digest, and Pester and PSScriptAnalyzer, pinned by
    version), then runs tools/Invoke-Checks.ps1 inside it: as a normal user, with no network,
    on a copy of the project, so nothing in the project folder is changed.
.PARAMETER Path
    Run only these test files (paths under the project, such as tests/Json.Tests.ps1).
.EXAMPLE
    .\tools\Invoke-LinuxChecks.ps1
#>
[CmdletBinding()]
param(
    [string[]]$Path = @(),

    [string]$Image = 'haltlaunch.local/linux-test:ubuntu'
)

Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot

$null = & docker image inspect $Image 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Output "Building $Image (first run only)..."
    & docker build -q -t $Image (Join-Path $PSScriptRoot 'linux-test')
    if ($LASTEXITCODE -ne 0) { throw 'The Linux test image could not be built. Is Docker running?' }
}

$inside = 'cp -r /src /home/tester/work && cd /home/tester/work && pwsh -NoProfile -File tools/Invoke-Checks.ps1'
foreach ($item in $Path) {
    if ($item -notmatch '^[A-Za-z0-9_./\\-]+$') { throw "Not a test file path: $item" }
    $inside += ' -Path ' + ($item -replace '\\', '/')
}
& docker run --rm --network none --volume "${root}:/src:ro" $Image bash -c $inside
exit $LASTEXITCODE
