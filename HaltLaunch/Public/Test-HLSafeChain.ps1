function Test-HLSafeChain {
    <#
    .SYNOPSIS
        Checks that Aikido Safe Chain is installed, is the pinned version, actually works,
        and whether it is switched on in PowerShell and Git Bash. Read-only.
    .DESCRIPTION
        Returns findings (Green / Amber / Red). Used by lockdown-audit.
        "Works" is tested by running "safe-chain npm safe-chain-verify" and
        "safe-chain pip safe-chain-verify" directly.
    .PARAMETER SkipVerify
        Do not run the two verify commands.
    .EXAMPLE
        Test-HLSafeChain | Format-List
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [switch]$SkipVerify
    )

    $source = 'Safe Chain'
    $path = Get-HLSafeChainPath
    if (-not $path) {
        return New-HLFinding -Severity Red -Source $source -Title 'Package protection is not working: Aikido Safe Chain is not installed' `
            -Detail 'Nothing is checking npm or pip installs for known malware.' `
            -Advice (Get-HLAddonAdvice -Id 'package-protection') | Set-HLAddonNeed -Addon 'package-protection'
    }

    $pinned = (Get-HLPinnedVersion).safeChain.version
    $versionText = (Invoke-HLNative -FilePath $path -ArgumentList @('--version') -TimeoutSeconds 60).StdOut
    $version = if ($versionText -match '(\d+\.\d+\.\d+)') { $Matches[1] } else { 'unknown' }

    if ($version -eq $pinned) {
        New-HLFinding -Severity Green -Source $source -Title "Safe Chain $version is installed (matches the pinned version)" -Detail $path
    }
    else {
        New-HLFinding -Severity Amber -Source $source -Title "Safe Chain version is $version, but HaltLaunch pins $pinned" `
            -Detail $path -Advice ((Get-HLSafeChainRepairAdvice -Step Install) + ' Or update the pin in HaltLaunch\Data\prerequisites.json on purpose.')
    }

    if (-not $SkipVerify) {
        foreach ($tool in @('npm', 'pip')) {
            $verify = Invoke-HLNative -FilePath $path -ArgumentList @($tool, 'safe-chain-verify') -TimeoutSeconds 120
            if ($verify.ExitCode -eq 0 -and $verify.StdOut -match 'OK: Safe-chain works') {
                New-HLFinding -Severity Green -Source $source -Title "Safe Chain works for $tool" -Detail "safe-chain $tool safe-chain-verify: OK"
            }
            else {
                $detail = (($verify.StdOut + ' ' + $verify.StdErr).Trim() -replace '\s+', ' ')
                if ($detail.Length -gt 300) { $detail = $detail.Substring(0, 300) }
                New-HLFinding -Severity Red -Source $source -Title "Safe Chain verify FAILED for $tool" `
                    -Detail "Exit code $($verify.ExitCode). $detail" `
                    -Advice (Get-HLSafeChainRepairAdvice -Step Install)
            }
        }
        # "python -m pip" is a separate route into pip, so it is tested as well.
        Get-HLSafeChainPythonFinding -Path $path
    }
    else {
        New-HLFinding -Severity Gap -Source $source -Title 'The live Safe Chain tests were skipped (-SkipVerify): whether it works was NOT checked' `
            -Detail 'The npm, pip and python -m pip checks and the PowerShell wrapper test did not run.' -Advice 'Run lockdown-audit again without -SkipSafeChainVerify.'
    }

    $files = Get-HLShellStartupFile
    $shells = @(
        @{ Name = 'PowerShell'; File = $files.PowerShell; Pattern = '^\s*\.\s+["'']?.*init-pwsh\.ps1' }
        @{ Name = 'Git Bash'; File = $files.GitBash; Pattern = '^\s*source\s+.*init-posix\.sh' }
    )
    foreach ($shell in $shells) {
        $active = $false
        if (Test-Path -LiteralPath $shell.File) {
            $active = [bool](Get-Content -LiteralPath $shell.File | Where-Object { $_ -match $shell.Pattern } | Select-Object -First 1)
        }
        if ($active) {
            New-HLFinding -Severity Green -Source $source -Title "Safe Chain is switched on in $($shell.Name)" -Detail $shell.File
            if ($shell.Name -eq 'PowerShell' -and -not $SkipVerify) { Get-HLSafeChainWrapperFinding }
        }
        else {
            New-HLFinding -Severity Amber -Source $source -Title "Safe Chain is installed but NOT switched on in $($shell.Name)" `
                -Detail "npm / pip commands typed in $($shell.Name) are not checked. (HaltLaunch's own installs still go through Safe Chain.)" `
                -Advice ((Get-HLSafeChainRepairAdvice -Step SetupShell) + ' Undo it with "safe-chain teardown".')
        }
    }
}
