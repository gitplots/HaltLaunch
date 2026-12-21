# lockdown-audit check for the Claude Code hook that refuses bare package installs
# (tools\safe-chain-hook.js, registered in %USERPROFILE%\.claude\settings.json). Read-only.

function Get-HLClaudeSettingsPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-HLHomePath -ChildPath '.claude\settings.json'
}

function Get-HLHookHashPath {
    <#
    .SYNOPSIS
        The file in the project that records the SHA-256 of the committed hook script.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path $script:ModuleRoot 'Data\hook-hash.json'
}

function Get-HLExpectedHookHash {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $path = Get-HLHookHashPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return '' }
    try {
        $doc = Get-Content -LiteralPath $path -Raw | ConvertFrom-HLJson
        $value = [string]($doc | Select-Object -ExpandProperty sha256 -ErrorAction SilentlyContinue)
        if ($value -match '^[0-9A-Fa-f]{64}$') { return $value.ToUpperInvariant() }
    }
    catch {
        Write-Verbose "Could not read ${path}: $($_.Exception.Message)"
    }
    ''
}

function Get-HLClaudeHookEntry {
    <#
    .SYNOPSIS
        Finds the Safe Chain hook in a Claude Code settings.json. Returns one object per
        PreToolUse hook that runs safe-chain-hook.js, with its matcher and script path.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$Settings
    )

    if (-not $Settings.ContainsKey('hooks') -or $Settings['hooks'] -isnot [System.Collections.IDictionary]) { return }
    $events = $Settings['hooks']
    if (-not $events.ContainsKey('PreToolUse')) { return }

    foreach ($group in @($events['PreToolUse'])) {
        if ($group -isnot [System.Collections.IDictionary]) { continue }
        $matcher = if ($group.ContainsKey('matcher')) { [string]$group['matcher'] } else { '' }
        if (-not $group.ContainsKey('hooks')) { continue }
        foreach ($hook in @($group['hooks'])) {
            if ($hook -isnot [System.Collections.IDictionary]) { continue }
            $parts = @()
            if ($hook.ContainsKey('command')) { $parts += [string]$hook['command'] }
            if ($hook.ContainsKey('args')) { $parts += @($hook['args'] | ForEach-Object { [string]$_ }) }
            $scriptPath = ''
            foreach ($part in $parts) {
                if ($part -match '(?<path>(?:[A-Za-z]:[\\/]|/)[^"''|<>]*safe-chain-hook\.js)') {
                    $scriptPath = $Matches['path'] -replace '/', '\'
                    break
                }
            }
            if (-not $scriptPath -and -not (($parts -join ' ') -match 'safe-chain-hook\.js')) { continue }
            [pscustomobject]@{
                Matcher    = $matcher
                ScriptPath = $scriptPath
            }
        }
    }
}

function Test-HLClaudeCodePresent {
    <#
    .SYNOPSIS
        $true when Claude Code is on this PC: its folder (%USERPROFILE%\.claude) exists or the
        claude command is found. Without Claude Code its hook cannot be missing from it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if (Test-Path -LiteralPath (Join-HLHomePath -ChildPath '.claude') -PathType Container) { return $true }
    Test-HLCommandFound -Name 'claude'
}

function Get-HLClaudeHookFinding {
    <#
    .SYNOPSIS
        Is the Safe Chain hook still registered with Claude Code, does its script exist, and is
        the script the one that was committed (SHA-256 match)?
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Claude Code hook'
    $settingsPath = Get-HLClaudeSettingsPath
    $howTo = 'See docs\reference\claude-code-hook.md for the exact block to put back in settings.json.'
    $gap = 'Without it, npm/pip installs that Claude Code runs are not checked by Safe Chain.'

    if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
        $missing = New-HLFinding -Severity Amber -Source $source -Title 'Safe Chain hook is not installed in Claude Code (no settings.json)' `
            -Detail "$settingsPath does not exist. $gap" -Advice $howTo
        # No Claude Code on this PC (no .claude folder and no claude command): nothing is missing from it.
        if (-not (Test-HLClaudeCodePresent)) { $missing.Severity = 'Info' }
        return $missing | Set-HLAddonNeed -Addon 'package-protection'
    }

    $settings = $null
    try {
        $settings = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $settingsPath -Raw -ErrorAction Stop)
    }
    catch {
        return New-HLFinding -Severity Amber -Source $source -Title 'Claude Code settings.json could not be read, so the Safe Chain hook is not active' `
            -Detail "$settingsPath is not valid JSON ($($_.Exception.Message)). Claude Code ignores a broken settings file, including its hooks." `
            -Advice 'Fix the file, or restore your backup of it.'
    }
    if ($settings -isnot [System.Collections.IDictionary]) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Safe Chain hook is not in Claude Code settings.json' -Detail $gap -Advice $howTo |
            Set-HLAddonNeed -Addon 'package-protection'
    }

    $entries = @(Get-HLClaudeHookEntry -Settings $settings)
    if ($entries.Count -eq 0) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Safe Chain hook is not in Claude Code settings.json' `
            -Detail "No PreToolUse hook in $settingsPath runs safe-chain-hook.js. $gap" -Advice $howTo |
            Set-HLAddonNeed -Addon 'package-protection'
    }

    if ($settings.ContainsKey('disableAllHooks') -and $settings['disableAllHooks'] -eq $true) {
        New-HLFinding -Severity Amber -Source $source -Title 'Claude Code hooks are switched off (disableAllHooks is true)' `
            -Detail "The Safe Chain hook is listed but will not run. $gap" `
            -Advice "Remove ""disableAllHooks"": true from $settingsPath when you are done."
    }

    # Which tools the hook is attached to. An empty matcher or * means every tool.
    $covered = @{}
    foreach ($entry in $entries) {
        if ([string]::IsNullOrWhiteSpace($entry.Matcher) -or $entry.Matcher -eq '*') {
            $covered['Bash'] = $true; $covered['PowerShell'] = $true
        }
        foreach ($name in ($entry.Matcher -split '\|')) { $covered[$name.Trim()] = $true }
    }
    $missingTools = @(@('Bash', 'PowerShell') | Where-Object { -not $covered.ContainsKey($_) })
    if ($missingTools.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Title "Safe Chain hook does not cover Claude Code's $($missingTools -join ' and ') tool" `
            -Detail "Its matcher should be ""Bash|PowerShell"". $gap" -Advice $howTo
    }

    $scriptPath = ($entries | Where-Object { $_.ScriptPath } | Select-Object -First 1 -ExpandProperty ScriptPath)
    if (-not $scriptPath) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Safe Chain hook is listed, but its script path could not be worked out' `
            -Detail 'Expected a full path to safe-chain-hook.js in the hook''s "args".' -Advice $howTo
    }
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Safe Chain hook script is missing' `
            -Detail "$scriptPath does not exist, so the hook lets every command through. $gap" `
            -Advice 'Restore it (git checkout -- tools/safe-chain-hook.js), or correct the path in settings.json if the project folder moved.'
    }

    $expected = Get-HLExpectedHookHash
    if (-not $expected) {
        return New-HLFinding -Severity Gap -Source $source -Title 'Safe Chain hook script cannot be verified (no recorded hash)' `
            -Detail "$(Get-HLHookHashPath) is missing or does not hold a SHA-256." `
            -Advice 'Restore it: git checkout -- HaltLaunch/Data/hook-hash.json'
    }
    $actual = (Get-FileHash -LiteralPath $scriptPath -Algorithm SHA256).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
        return New-HLFinding -Severity Red -Source $source -Title 'Safe Chain hook script has been CHANGED (its fingerprint no longer matches the recorded one)' `
            -Detail "$scriptPath runs before every command Claude Code executes. Recorded: $expected. Found: $actual." `
            -Advice 'If you did not change it, do not use Claude Code until you have looked: git diff tools/safe-chain-hook.js, then git checkout -- tools/safe-chain-hook.js to restore it. If the change is yours, run .\tools\Update-HookHash.ps1 and commit both files.'
    }

    if ($missingTools.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title 'Safe Chain hook is installed in Claude Code and its script matches the recorded SHA-256' `
            -Detail $scriptPath
    }
}
