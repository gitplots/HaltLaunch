function Get-HLPinnedVersion {
    <#
    .SYNOPSIS
        Reads the pinned tool versions from Data\prerequisites.json.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    Get-Content -Raw -LiteralPath (Join-Path $script:ModuleRoot 'Data\prerequisites.json') | ConvertFrom-HLJson
}

function Get-HLSafeChainPath {
    <#
    .SYNOPSIS
        Full path of safe-chain.cmd, or $null when Safe Chain is not installed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $command = Get-Command -Name 'safe-chain' -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($null -ne $command) {
        return $command.Source
    }
    # npm's own folder for one person's programs on Windows; elsewhere npm puts them on PATH.
    if (-not (Test-HLWindows)) { return $null }
    $fallback = Join-Path (Get-HLEnvironmentValue -Name 'APPDATA') 'npm\safe-chain.cmd'
    if (Test-Path -LiteralPath $fallback) {
        return $fallback
    }
    return $null
}

function Get-HLShellStartupFile {
    <#
    .SYNOPSIS
        The startup files "safe-chain setup" writes to on this PC.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Test-HLWindows)) {
        # PowerShell 7 keeps its profile under ~/.config on both systems. The everyday shell is bash on Linux and zsh on macOS.
        return [pscustomobject]@{
            PowerShell = Join-HLHomePath -ChildPath '.config/powershell/Microsoft.PowerShell_profile.ps1'
            GitBash    = Join-HLHomePath -ChildPath $(if (Test-HLMacOS) { '.zshrc' } else { '.bashrc' })
        }
    }
    $documents = [Environment]::GetFolderPath('MyDocuments')
    [pscustomobject]@{
        PowerShell = Join-Path $documents 'WindowsPowerShell\Microsoft.PowerShell_profile.ps1'
        GitBash    = Join-HLHomePath -ChildPath '.bashrc'
    }
}

function ConvertFrom-HLSafeChainOutput {
    <#
    .SYNOPSIS
        Reads Safe Chain's console output and returns what it blocked and why.
    .DESCRIPTION
        Reason is one of:
          MalwareFeed   - the package is on Aikido's malware list.
          AgeBlock      - a direct download of a version newer than the minimum age.
          AgeSuppressed - too-new versions were hidden during resolution (nothing was
                          blocked outright; an older version was used or none matched).
        Message formats come from safe-chain 1.5.31 (src/scanning/index.js,
        src/registryProxy/registryProxy.js, src/main.js).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()]
        [AllowNull()]
        [string]$Text
    )

    if (-not $Text) { return }

    $clean = $Text -replace "$([char]27)\[[0-9;]*[A-Za-z]", ''
    $mode = ''

    foreach ($line in ($clean -split "\r?\n")) {
        if ($line -match 'Malicious changes detected' -or $line -match 'blocked \d+ malicious package download') {
            $mode = 'MalwareFeed'
            continue
        }
        if ($line -match 'blocked \d+ direct package download request\(s\) due to minimum package age') {
            $mode = 'AgeBlock'
            continue
        }
        if ($line -match 'versions were suppressed .* due to minimum package age') {
            [pscustomobject]@{
                Package     = ''
                Version     = ''
                Reason      = 'AgeSuppressed'
                Url         = ''
                Explanation = 'Age rule: one or more versions newer than the minimum age (48 hours by default) were hidden, so an older version was used.'
            }
            continue
        }

        if ($mode -and $line -match '^\s*-\s+(?<name>@?[^@\s]+)@(?<version>\S+)(?:\s+\((?<url>[^)]*)\))?\s*$') {
            $explanation = if ($mode -eq 'MalwareFeed') {
                'Malware feed: this package version is on Aikido''s known-malware list. Do not install it.'
            }
            else {
                'Age block: this version is newer than the minimum age (48 hours by default). It is not known to be bad; it is just too new to trust yet.'
            }
            [pscustomobject]@{
                Package     = $Matches['name']
                Version     = $Matches['version']
                Reason      = $mode
                Url         = [string]$Matches['url']
                Explanation = $explanation
            }
            continue
        }

        if ($line.Trim()) {
            $mode = ''
        }
    }
}

function Invoke-HLSafeChain {
    <#
    .SYNOPSIS
        Runs a package manager through Safe Chain (e.g. npm install) and returns the exit
        code, the output, and a parsed list of anything Safe Chain blocked.
    .DESCRIPTION
        Calls safe-chain directly, so HaltLaunch's own installs are protected even when
        the shell integration ("safe-chain setup") has not been turned on.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('npm', 'npx', 'pnpm', 'yarn', 'pip', 'pip3', 'uv')]
        [string]$Tool,

        [AllowEmptyCollection()]
        [string[]]$ArgumentList = @(),

        [string]$WorkingDirectory = '',

        [int]$TimeoutSeconds = 600
    )

    $safeChain = Get-HLSafeChainPath
    if (-not $safeChain) {
        throw "Aikido Safe Chain is not installed. $(Get-HLAddonAdvice -Id 'package-protection')"
    }

    $result = Invoke-HLNative -FilePath $safeChain -ArgumentList (@($Tool) + $ArgumentList) `
        -WorkingDirectory $WorkingDirectory -TimeoutSeconds $TimeoutSeconds
    $output = ($result.StdOut + "`n" + $result.StdErr)

    [pscustomobject]@{
        ExitCode = $result.ExitCode
        TimedOut = $result.TimedOut
        Output   = $output
        Blocks   = @(ConvertFrom-HLSafeChainOutput -Text $output)
    }
}

function Get-HLSafeChainPythonFinding {
    <#
    .SYNOPSIS
        Does "python -m pip" reach pip through Safe Chain? Runs only "--version": nothing is
        downloaded. (Safe Chain's own "safe-chain-verify" exists for npm and pip, not for
        "python -m pip".)
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $source = 'Safe Chain'
    if ($null -eq (Get-Command -Name python -CommandType Application -ErrorAction SilentlyContinue)) {
        return New-HLFinding -Severity Info -Source $source -Title 'python -m pip was not tested: Python is not on PATH'
    }
    $run = Invoke-HLNative -FilePath $Path -ArgumentList @('python', '-m', 'pip', '--version') -TimeoutSeconds 120
    if ($run.ExitCode -eq 0 -and $run.StdOut -match '(?m)^pip \d') {
        New-HLFinding -Severity Green -Source $source -Title 'Safe Chain works for python -m pip' -Detail 'safe-chain python -m pip --version: OK'
    }
    else {
        New-HLFinding -Severity Red -Source $source -Id 'safe-chain-python-pip-failed' -Title 'Safe Chain FAILED for python -m pip' `
            -Detail "Exit code $($run.ExitCode). $(ConvertTo-HLShortText -Text ((($run.StdOut + ' ' + $run.StdErr).Trim()) -replace '\s+', ' ') -Length 300)" `
            -Advice 'Until this works, install with plain "pip install ..." (which Safe Chain does check), not "python -m pip".'
    }
}

function Get-HLSafeChainWrapperScriptPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-HLHomePath -ChildPath '.safe-chain\scripts\init-pwsh.ps1'
}

function Get-HLSafeChainWrapperFinding {
    <#
    .SYNOPSIS
        Tests Safe Chain's PowerShell wrapper (the functions it defines for npm, pip, python...)
        in a separate PowerShell, without running any package manager:
          * is "python" wrapped at all (so "python -m pip" is checked), and
          * does the wrapper keep to its own command when more follows on the same line?
        Safe Chain 1.5.31 passes everything after ";" to the first command as well, so
        "python -m pip install X; python -m pip --version" fails with "no such option: -m".
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Safe Chain'
    $init = Get-HLSafeChainWrapperScriptPath
    if (-not (Test-Path -LiteralPath $init -PathType Leaf)) {
        return New-HLFinding -Severity Gap -Source $source -Title 'Safe Chain''s PowerShell wrapper was NOT tested: its script is missing' -Detail $init `
            -Advice (Get-HLSafeChainRepairAdvice -Step SetupShell)
    }
    $probe = @(
        ". '$($init.Replace("'", "''"))'"
        "'PYTHON=' + [bool](Get-Command python -CommandType Function -ErrorAction SilentlyContinue)"
        "'ARGS=' + ((Get-ReconstructedArguments 'python -m pip --version; Write-Output HLPROBE' 1) -join ' ')"
    ) -join '; '
    $shell = Get-HLShellProgram
    $run = Invoke-HLNative -FilePath $shell -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', $probe) -TimeoutSeconds 60
    $text = [string]$run.StdOut

    if ($text -notmatch '(?m)^PYTHON=(True|False)') {
        return New-HLFinding -Severity Gap -Source $source -Title 'Safe Chain''s PowerShell wrapper could NOT be tested' `
            -Detail (ConvertTo-HLShortText -Text ((($run.StdOut + ' ' + $run.StdErr).Trim()) -replace '\s+', ' ') -Length 300)
    }
    if ($Matches[1] -eq 'True') {
        New-HLFinding -Severity Green -Source $source -Title 'In PowerShell, "python -m pip" goes through Safe Chain' `
            -Detail 'Only the bare word python (or python3) is covered. "python.exe", "py" and a full path to python.exe skip Safe Chain.'
    }
    else {
        New-HLFinding -Severity Amber -Source $source -Id 'safe-chain-python-not-wrapped' -Title 'In PowerShell, "python -m pip" does NOT go through Safe Chain' `
            -Detail 'This Safe Chain version does not wrap the python command.' -Advice 'Use "pip install ..." or "safe-chain python -m pip install ...".'
    }

    if ($text -match '(?m)^ARGS=(.*)$') {
        if ($Matches[1] -match 'HLPROBE') {
            New-HLFinding -Severity Amber -Source $source -Id 'safe-chain-wrapper-rest-of-line' `
                -Title 'Safe Chain''s PowerShell wrapper passes the REST OF THE LINE to npm / pip when commands are joined with ";"' `
                -Detail 'Example: "python -m pip install --upgrade pip; python -m pip --version" runs pip with "-m pip --version" added to the install, and pip stops with "no such option: -m". With npm or pip install, the words after ";" can be taken as extra package names. The same happens inside { }. This is a bug in Safe Chain''s own wrapper script (not in your profile); installs are still scanned.' `
                -Advice 'Put each npm / pip / python command on a line of its own, or call Safe Chain yourself: safe-chain python -m pip install ...  It can be accepted once you know: lockdown-audit -Accept safe-chain-wrapper-rest-of-line -Reason "<why>".'
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title 'Safe Chain''s PowerShell wrapper keeps to its own command when more follows on the line'
        }
    }
    else {
        New-HLFinding -Severity Gap -Source $source -Title 'Safe Chain''s PowerShell wrapper has changed inside, so the ";" test could not be run'
    }
}
