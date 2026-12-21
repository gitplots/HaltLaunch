# The optional "What a program can do" add-on: capa (by Mandiant's FLARE team) reads a program's
# code without running it and names the abilities it finds. HaltLaunch works with capa; it does
# not include it. setup\Install-Capa.ps1 downloads the pinned release into the data folder.
#
# Most abilities are information. The few on the list in Data\risky-abilities.json are a caution.

function ConvertTo-HLCapaSlug {
    <#
    .SYNOPSIS
        A capa rule name the way the capa-rules project names its files: lower case, every run
        of characters other than letters, digits and "_" turned into one hyphen.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Name
    )

    ([regex]::Replace($Name.ToLowerInvariant(), '[^a-z0-9_]+', '-')).Trim('-')
}

function Get-HLCapaRiskyAbility {
    <#
    .SYNOPSIS
        The abilities that count as a caution, from Data\risky-abilities.json: Id, Plain (the
        plain words shown) and Rules (the capa rules that stand for it).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $document = Get-Content -Raw -LiteralPath (Join-Path -Path (Join-Path -Path $script:ModuleRoot -ChildPath 'Data') -ChildPath 'risky-abilities.json') | ConvertFrom-HLJson
    foreach ($entry in @($document.abilities)) {
        [pscustomobject]@{ Id = [string]$entry.id; Plain = [string]$entry.plain; Rules = @($entry.rules | ForEach-Object { [string]$_ }) }
    }
}

function Get-HLProgramKind {
    <#
    .SYNOPSIS
        What kind of compiled program a file is, by its first bytes: 'Windows' (.exe, .dll and
        the like), 'Linux' (ELF), 'Mac' (Mach-O), or '' when it is not a compiled program
        (a script, a document, an archive, an installer package).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $head = New-Object byte[] 4
    try {
        $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try { $read = $stream.Read($head, 0, 4) } finally { $stream.Dispose() }
    }
    catch { return '' }
    if ($read -ge 2 -and $head[0] -eq 0x4D -and $head[1] -eq 0x5A) { return 'Windows' }
    if ($read -lt 4) { return '' }
    $magic = ('{0:x2}{1:x2}{2:x2}{3:x2}' -f $head[0], $head[1], $head[2], $head[3])
    if ($magic -eq '7f454c46') { return 'Linux' }
    if ($magic -in 'feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', 'cafebabe') { return 'Mac' }
    ''
}

function Invoke-HLCapaScan {
    <#
    .SYNOPSIS
        Has capa read one program. Returns Status (Scanned, Unsupported, TimedOut or Failed),
        Reason and Abilities (Name, Slug, Namespace), without capa's helper rules. Only the
        path of the program is on capa's command line.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [ValidateRange(5, 7200)] [int]$TimeoutSeconds = 120
    )

    $answer = { param($Status, $Reason, $Abilities) [pscustomobject]@{ Status = $Status; Reason = [string]$Reason; Abilities = @($Abilities) } }
    $program = Get-HLReleaseToolProgram -Name Capa
    if (-not $program) { return & $answer 'Failed' 'capa is not installed' @() }
    $run = Invoke-HLNative -FilePath $program -ArgumentList @('--quiet', '--json', $Path) -TimeoutSeconds $TimeoutSeconds
    if ($run.TimedOut) { return & $answer 'TimedOut' "capa did not finish within $TimeoutSeconds seconds" @() }
    $errors = [string]$run.StdErr
    if ($errors -match 'does not appear to be a supported' -or $run.ExitCode -eq 16) { return & $answer 'Unsupported' 'capa cannot read this kind of program' @() }
    if ($run.ExitCode -ne 0) {
        # capa draws a box around its messages: keep the words.
        $words = (@($errors -split "`r?`n" | Where-Object { $_ -match 'ERROR' } | ForEach-Object { ($_ -replace '\s+\S+\.py:\d+\s*$', '') -replace '^\s*ERROR\s+capa:\s*', '' } | Where-Object { $_ -match '[A-Za-z]' }) | Select-Object -First 3) -join ' '
        return & $answer 'Failed' "capa ended with exit code $($run.ExitCode)$(if ($words) { ": $((ConvertTo-HLSafeText -Text $words -MaxLength 300 -SingleLine).TrimEnd(':', '.', ' '))" })" @()
    }
    try { $document = [string]$run.StdOut | ConvertFrom-HLJson }
    catch { return & $answer 'Failed' 'capa gave an answer HaltLaunch could not read' @() }
    if ($null -eq $document -or $null -eq $document.PSObject.Properties['rules'] -or $null -eq $document.PSObject.Properties['meta']) {
        return & $answer 'Failed' 'capa gave an answer HaltLaunch could not read' @()
    }
    $abilities = New-Object System.Collections.Generic.List[object]
    if ($null -ne $document.rules) {
        foreach ($rule in @($document.rules.PSObject.Properties)) {
            $meta = $rule.Value.meta
            $helper = $false
            try { $helper = [bool]$meta.lib -or [bool]$meta.is_subscope_rule } catch { $helper = $false }
            if ($helper) { continue }
            $namespace = ''
            try { $namespace = [string]$meta.namespace } catch { $namespace = '' }
            $abilities.Add([pscustomobject]@{
                    Name      = ConvertTo-HLSafeText -Text ([string]$rule.Name) -MaxLength 120 -SingleLine
                    Slug      = ConvertTo-HLCapaSlug -Name ([string]$rule.Name)
                    Namespace = ConvertTo-HLSafeText -Text $namespace -MaxLength 120 -SingleLine
                })
        }
    }
    & $answer 'Scanned' '' $abilities.ToArray()
}

function Get-HLCapaFinding {
    <#
    .SYNOPSIS
        The findings of capa for one file. Nothing at all for a file that is not a compiled
        program. Amber: an ability on the risky list. Info: the other abilities, in capa's own
        plain rule names. NOT CHECKED: a kind of program capa cannot read, an error, a timeout
        (the ProgramAbilitiesSeconds setting), or capa gone after it was set up. Left out, and
        named under the verdict, while the add-on is not set up.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    if (Test-HLAddonToolSkipped) { return }
    $kind = Get-HLProgramKind -Path $Path
    if (-not $kind) { return }
    $source = 'Program abilities'
    if (-not (Get-HLReleaseToolProgram -Name Capa)) {
        New-HLFinding -Severity Gap -Source $source -Id 'program-abilities-not-set-up' -Title 'What this program can do was NOT looked at: capa is not installed' `
            -Detail "capa is not part of HaltLaunch: the What a program can do add-on downloads it from its maker. If you set the add-on up before, its folder has gone missing since ($((Get-HLReleaseTool -Name Capa).Folder)); set the add-on up again. HaltLaunch never asks an antivirus to leave a folder alone." `
            -Advice (Get-HLAddonAdvice -Id 'program-abilities') | Set-HLAddonNeed -Addon 'program-abilities'
        return
    }
    if ($kind -eq 'Mac') {
        New-HLFinding -Severity Gap -Source $source -Id 'program-abilities-unsupported' -Title 'What this program can do was NOT looked at: capa cannot read Mac programs' `
            -Detail 'capa reads Windows programs (.exe, .dll, .NET) and Linux programs. This file is a Mac program (Mach-O).' -Advice (Get-HLNotCheckedHint)
        return
    }

    $seconds = 120
    try { $seconds = [int](Get-HLSetting -Name ProgramAbilitiesSeconds) } catch { $seconds = 120 }
    $scan = Invoke-HLCapaScan -Path $Path -TimeoutSeconds $seconds
    switch ($scan.Status) {
        'Scanned' { }
        'Unsupported' {
            New-HLFinding -Severity Gap -Source $source -Id 'program-abilities-unsupported' -Title 'What this program can do was NOT looked at: capa cannot read this kind of program' `
                -Detail 'The file starts like a program, but capa could not read it. That happens with damaged, unusual or heavily packed programs.' -Advice (Get-HLNotCheckedHint)
            return
        }
        'TimedOut' {
            New-HLFinding -Severity Gap -Source $source -Id 'program-abilities-timeout' -Title "What this program can do was NOT looked at: $($scan.Reason)" `
                -Detail 'capa reads every function of a program, which takes long for a large one. The limit is the ProgramAbilitiesSeconds setting.' `
                -Advice "To give it longer: $(Get-HLSetupCommandLine -Script 'Set-HaltLaunchSettings.ps1' -Arguments '-Name ProgramAbilitiesSeconds -Value 600')"
            return
        }
        default {
            New-HLFinding -Severity Gap -Source $source -Id 'program-abilities-failed' -Title 'What this program can do was NOT looked at: capa failed' `
                -Detail "$($scan.Reason)." -Advice (Get-HLNotCheckedHint)
            return
        }
    }

    $abilities = @($scan.Abilities)
    $how = 'capa read the code of the program on this PC without running it. Nothing left the PC.'
    $risky = New-Object System.Collections.Generic.List[object]
    foreach ($entry in @(Get-HLCapaRiskyAbility)) {
        $found = @($abilities | Where-Object { $entry.Rules -contains $_.Slug })
        if ($found.Count -gt 0) { $risky.Add([pscustomobject]@{ Plain = $entry.Plain; Names = @($found | ForEach-Object { $_.Name } | Select-Object -Unique) }) }
    }
    if ($risky.Count -gt 0) {
        $plain = (@($risky | ForEach-Object { $_.Plain })) -join '; '
        $because = (@($risky | ForEach-Object { "$($_.Plain) (capa: $((@($_.Names | Select-Object -First 4)) -join ', '))" })) -join '; '
        New-HLFinding -Severity Amber -Source $source -Id 'program-abilities-risky' -Title "This program can do things that deserve a second look: $plain" `
            -Detail "$because. $how An ordinary tool can have such an ability for a good reason (a password manager reads passwords, a debugger puts code into other programs), so this is a caution, not proof of harm." `
            -Advice 'Ask yourself whether a program of this kind should need that. If not, do not run it, or run it in a container or Windows Sandbox first (run-isolated).'
    }
    if ($abilities.Count -eq 0) {
        New-HLFinding -Severity Info -Source $source -Id 'program-abilities-list' -Title 'What this program can do (capa): capa found nothing it has a rule for' `
            -Detail "$how That is common for a very small program and for a packed one, whose real code capa cannot see. It is not proof of safe."
        return
    }
    $names = @($abilities | ForEach-Object { $_.Name } | Sort-Object -Unique)
    $list = (@($names | Select-Object -First 30)) -join ', '
    if ($names.Count -gt 30) { $list += ", and $($names.Count - 30) more" }
    $count = if ($names.Count -eq 1) { '1 ability' } else { "$($names.Count) abilities" }
    New-HLFinding -Severity Info -Source $source -Id 'program-abilities-list' -Title "What this program can do (capa): $count found" `
        -Detail "$list. $how This is information: most programs read files, use the network or encode data. Only the few abilities on HaltLaunch's caution list change the result."
}
