#Requires -Version 5.1
<#
.SYNOPSIS
    Records the SHA-256 of tools\safe-chain-hook.js in HaltLaunch\Data\hook-hash.json.
.DESCRIPTION
    Run this after you change the hook script on purpose, then commit both files.
    lockdown-audit goes red when the script no longer matches the recorded hash.
    Writes one file inside the project and nothing else.
.EXAMPLE
    .\tools\Update-HookHash.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$script = Join-Path $root 'tools\safe-chain-hook.js'
$target = Join-Path $root 'HaltLaunch\Data\hook-hash.json'

$hash = (Get-FileHash -LiteralPath $script -Algorithm SHA256).Hash.ToUpperInvariant()
$json = "{`r`n    ""file"": ""tools/safe-chain-hook.js"",`r`n    ""sha256"": ""$hash""`r`n}`r`n"

if ($PSCmdlet.ShouldProcess($target, "Record SHA-256 $hash")) {
    [IO.File]::WriteAllText($target, $json, (New-Object Text.UTF8Encoding $false))
    Write-Information "Recorded $hash in $target. Commit it together with the hook script." -InformationAction Continue
}
