function Confirm-HLContinue {
    <#
    .SYNOPSIS
        Asks the user a yes/no question. The default answer is always No.
    .DESCRIPTION
        Used for "this looks risky, continue?" and for every change HaltLaunch offers.
        Pass -GivesUp to state what saying yes costs. If there is no interactive
        console (scheduled task, piped run) the answer is No.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Question,

        [string]$GivesUp = ''
    )

    if (Test-HLUnattended) {
        # Watcher or weekly task: nobody is there to answer, so nothing is changed.
        Write-Verbose "Unattended run; treating as No: $Question"
        return $false
    }

    # A program without a console (the desktop app) shows the question itself. Only an
    # answer that is exactly $true is a yes; anything else, or an error, is No. The third
    # argument is the phrase to type; it is '' for a yes/no question.
    $handler = Get-Variable -Name HLConfirmHandler -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    if ($null -ne $handler) {
        try {
            $reply = @(& $handler $Question $GivesUp '')
            return ($reply.Count -eq 1 -and $reply[0] -is [bool] -and $reply[0])
        }
        catch {
            Write-Verbose "The question could not be shown; treating as No. $($_.Exception.Message)"
            return $false
        }
    }

    $message = $Question
    if ($GivesUp) {
        $message = "$Question`nWhat you give up: $GivesUp"
    }

    $choices = [System.Management.Automation.Host.ChoiceDescription[]]@(
        (New-Object System.Management.Automation.Host.ChoiceDescription '&Yes', 'Go ahead.'),
        (New-Object System.Management.Automation.Host.ChoiceDescription '&No', 'Do nothing.')
    )

    try {
        $answer = $Host.UI.PromptForChoice('HaltLaunch', $message, $choices, 1)
    }
    catch {
        Write-Verbose "No interactive prompt available; treating as No. $($_.Exception.Message)"
        return $false
    }

    return ($answer -eq 0)
}

function Confirm-HLTypedPhrase {
    <#
    .SYNOPSIS
        Asks the user to type an exact phrase to say yes. Anything else is No.
    .DESCRIPTION
        For the few questions where a single keypress is too easy: overriding a STOP finding,
        turning on sandbox mode. The phrase is compared after Trim(), ignoring case. A
        program without a console (the desktop app) shows the question itself through the
        handler set with Set-HLConfirmHandler, which is called with the question, what is
        given up and the phrase. Only a reply that is exactly one string equal to the phrase
        is a yes; $true is not. An old two-argument handler cannot reply with the phrase, so
        it is No. In an unattended run the answer is No without asking. Any error is No.
        The typed answer is never logged.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Question,

        [Parameter(Mandatory = $true)]
        [string]$GivesUp,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Phrase
    )

    if (Test-HLUnattended) {
        Write-Verbose 'Unattended run; a typed question is No.'
        return $false
    }

    $handler = Get-Variable -Name HLConfirmHandler -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    try {
        if ($null -ne $handler) {
            $reply = @(& $handler $Question $GivesUp $Phrase)
        }
        else {
            $Host.UI.WriteLine($Question)
            if ($GivesUp) { $Host.UI.WriteLine("What you give up: $GivesUp") }
            $reply = @(Read-Host -Prompt "Type exactly: $Phrase")
        }
    }
    catch {
        Write-Verbose 'The question could not be shown; treating as No.'
        return $false
    }

    if ($reply.Count -ne 1 -or $reply[0] -isnot [string]) { return $false }
    return ([string]$reply[0]).Trim() -ieq $Phrase.Trim()
}

function Get-HLFindingTitleList {
    # "title; title; title, and N more" for up to three findings, as clean single-line text.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings
    )

    $titles = @($Findings | Where-Object { $null -ne $_ } | ForEach-Object { (ConvertTo-HLSafeText -Text ([string]$_.Title) -SingleLine) })
    $named = ($titles | Select-Object -First 3) -join '; '
    if ($titles.Count -gt 3) { $named += ", and $($titles.Count - 3) more" }
    $named
}

function Confirm-HLInstallDespiteStop {
    <#
    .SYNOPSIS
        The question asked before an install when a STOP finding stands in the way.
    .DESCRIPTION
        Returns Proceed, Note (an Info finding for the caller to add, or $null) and Asked.
        Sandbox mode off:
        - any Red finding that is not overridden: Proceed is $false and nothing is asked. The
          Note is the refusal sentence the command has always given (-RefusedTitle and
          -RefusedDetail set its text).
        - only Overridden findings: one yes/no question naming up to three of them. Yes gives
          Proceed $true, Yes $true and the note "You said yes to installing despite your override of: ...".
          The note says only what the user answered; the caller says what really happened (see
          Get-HLInstallOutcomeFinding).
          No, or nobody to ask (an unattended run), gives Proceed $false.
        - nothing Red or Overridden: Proceed $true, no Note, nothing asked.
        Sandbox mode on, with a Red finding:
        - a Red that is known malware is only ever offered on a virtual machine or Windows
          Sandbox. On a Physical or Unknown machine nothing is asked: Proceed is $false and the
          Note says why.
        - one yes/no question per run naming the Reds that are not known malware (and any
          overridden findings). Yes gives the note "You said yes to installing in SANDBOX MODE
          despite: ...".
        - then one separate typed question per known-malware finding (the phrase "install known
          malware in this sandbox"). The install still goes through Safe Chain, which may block it.
        - any No stops the install; an unattended run is always No.
        -ShowHeading: when given, the findings are shown under that heading just before the first
        question (so it is asked with the reasons on screen); Asked then tells the caller they
        were shown. The NOT CHECKED question is not asked here; the caller asks it after.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [Parameter(Mandatory = $true)]
        [string]$What,

        [string]$ShowHeading = '',

        [string]$RefusedTitle = 'Nothing was installed because there are red findings',

        [string]$RefusedDetail = 'Deal with the red findings first.'
    )

    $list = @($Findings | Where-Object { $null -ne $_ })
    $red = @($list | Where-Object { $_.Severity -eq 'Red' })
    $overridden = @($list | Where-Object { $_.Severity -eq 'Overridden' })
    $result = { param($proceed, $note, $asked, $yes = $false) [pscustomobject]@{ Proceed = $proceed; Note = $note; Asked = $asked; Yes = $yes } }
    $refused = New-HLFinding -Severity Info -Source $What -Title $RefusedTitle -Detail $RefusedDetail

    if ($red.Count -eq 0 -and $overridden.Count -eq 0) { return (& $result $true $null $false) }
    $sandbox = $null
    if ($red.Count -gt 0) {
        $sandbox = Get-HLSandboxMode
        if (-not $sandbox.Active) { return (& $result $false $refused $false) }
    }
    if (Test-HLUnattended) {
        # Nobody is there to answer: a STOP always means No.
        if ($red.Count -gt 0) { return (& $result $false $refused $false) }
        return (& $result $false (New-HLFinding -Severity Info -Source $What -Title 'Nothing was installed because you did not confirm the overridden STOP finding(s) (you answered No, or nobody could be asked)') $false)
    }

    $shown = $false

    if ($red.Count -eq 0) {
        # Only Overridden findings: the user already said so for each; ask once more before installing.
        if ($ShowHeading) { Show-HLResult -Heading $ShowHeading -Findings $list }
        $named = Get-HLFindingTitleList -Findings $overridden
        $yes = Confirm-HLContinue -Question "These STOP findings are overridden by you: $named. Install anyway?" `
            -GivesUp 'You told HaltLaunch to accept a risk it said to stop for. If the finding was right, installing now can run harmful code on this PC. The answer is No unless you say yes.'
        if ($yes) {
            return (& $result $true (New-HLFinding -Severity Info -Source $What -Title "You said yes to installing despite your override of: $named") $true $true)
        }
        return (& $result $false (New-HLFinding -Severity Info -Source $What -Title 'Nothing was installed because you did not confirm the overridden STOP finding(s) (you answered No, or nobody could be asked)') $true)
    }

    # Sandbox mode is on and a STOP finding stands in the way.
    $malware = @($red | Where-Object { $null -ne $_.PSObject.Properties['KnownMalware'] -and [bool]$_.KnownMalware })
    $plain = @($red | Where-Object { $malware -notcontains $_ })
    if ($malware.Count -gt 0) {
        $machine = Get-HLMachineKind
        if ($machine.Kind -notin 'WindowsSandbox', 'VirtualMachine') {
            $looks = if ($machine.Kind -eq 'Unknown') { 'the kind of machine could not be read' } else { 'this looks like a normal PC' }
            $note = New-HLFinding -Severity Info -Source $What `
                -Title "Nothing was installed: known malware was found, and sandbox mode only offers that inside a virtual machine or Windows Sandbox ($looks)" `
                -Detail ([string]$machine.Evidence) `
                -Advice 'Known malware is refused outside a virtual machine or Windows Sandbox. run-isolated is the place to look at something untrusted.'
            return (& $result $false $note $false)
        }
    }

    $asked = $false
    $despite = Get-HLFindingTitleList -Findings $red
    if ($plain.Count -gt 0 -or $overridden.Count -gt 0) {
        if ($ShowHeading -and -not $shown) { Show-HLResult -Heading $ShowHeading -Findings $list }
        $shown = $true
        $asked = $true
        $shownTitles = Get-HLFindingTitleList -Findings @($plain + $overridden)
        $question = "SANDBOX MODE is on. These STOP findings would normally stop the install: $shownTitles. Install anyway?"
        $givesUp = 'HaltLaunch says STOP for a reason. If a finding is right, installing now can run harmful code on this machine. Every verdict and finding is still shown and reported. The answer is No unless you say yes.'
        if (-not (Confirm-HLContinue -Question $question -GivesUp $givesUp)) {
            return (& $result $false (New-HLFinding -Severity Info -Source $What -Title 'Nothing was installed because you did not confirm the STOP finding(s) in SANDBOX MODE (you answered No, or nobody could be asked)') $asked)
        }
    }

    foreach ($finding in $malware) {
        if ($ShowHeading -and -not $shown) { Show-HLResult -Heading $ShowHeading -Findings $list }
        $shown = $true
        $asked = $true
        $title = ConvertTo-HLSafeText -Text ([string]$finding.Title) -SingleLine
        $question = "SANDBOX MODE: this is KNOWN MALWARE, not only a risky finding: $title. Install it anyway in this sandbox? Aikido Safe Chain still runs for the install and may block it; HaltLaunch never turns it off."
        $givesUp = 'Known malware is software known to be harmful. If Safe Chain does not block it, installing it can damage this machine and anything it can reach. Only say yes inside a virtual machine or Windows Sandbox that you can throw away.'
        if (-not (Confirm-HLTypedPhrase -Question $question -GivesUp $givesUp -Phrase 'install known malware in this sandbox')) {
            return (& $result $false (New-HLFinding -Severity Info -Source $What -Title "Nothing was installed because you did not confirm the known malware in SANDBOX MODE: $title") $asked)
        }
    }

    $detail = ''
    if ($malware.Count -gt 0) { $detail = 'Known malware was among them. The install still goes through Safe Chain, which may block it.' }
    $note = New-HLFinding -Severity Info -Source $What -Title "You said yes to installing in SANDBOX MODE despite: $despite" -Detail $detail
    & $result $true $note $asked $true
}
function Confirm-HLInstallAfterNotChecked {
    <#
    .SYNOPSIS
        The one question asked before an install when some checks could not run.
    .DESCRIPTION
        Names up to three of the NOT CHECKED findings. The answer is No by default, and No
        when nobody can be asked (Confirm-HLContinue decides that).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Gaps
    )

    $titles = @($Gaps | ForEach-Object { (ConvertTo-HLSafeText -Text ([string]$_.Title) -SingleLine) })
    $named = ($titles | Select-Object -First 3) -join '; '
    if ($titles.Count -gt 3) { $named += ", and $($titles.Count - 3) more" }
    Confirm-HLContinue -Question "Some checks could not run: $named. Install anyway?" `
        -GivesUp 'The checks marked NOT CHECKED did not look at this. If one of them would have found a problem, you will not have been warned.'
}


function Get-HLInstallOutcomeFinding {
    <#
    .SYNOPSIS
        After the user said yes to a STOP question, says what really happened to the install.
    .DESCRIPTION
        -Stage is every finding the install step produced (the NOT CHECKED answer, the install's
        own question and result, errors). Returns $null when the user did not say yes, or when
        the install ran and nothing in -Stage says it failed. When Safe Chain blocked packages
        the finding is "You said yes; Safe Chain still blocked <package>". Any other failure that
        does not already carry a "Nothing was installed" finding gets one that says why.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$What,

        [bool]$Yes,

        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Stage
    )

    if (-not $Yes) { return $null }
    $stage = @($Stage | Where-Object { $null -ne $_ })

    $packages = New-Object System.Collections.Generic.List[string]
    foreach ($f in $stage) {
        $title = [string]$f.Title
        if ($title -match '^Safe Chain BLOCKED (.+?): ') { $packages.Add($Matches[1]) }
        elseif ($title -match '^Safe Chain blocked (this|the) install') {
            foreach ($part in ([string]$f.Detail -split ';')) {
                $name = ($part -split ':')[0].Trim()
                if ($name) { $packages.Add($name) }
            }
        }
    }
    if ($packages.Count -gt 0) {
        $named = (@($packages | Select-Object -Unique | ForEach-Object { ConvertTo-HLSafeText -Text $_ -SingleLine }) -join ', ')
        return (New-HLFinding -Severity Info -Source $What -Title "You said yes; Safe Chain still blocked $named" -Detail 'Nothing was installed.')
    }

    $said = @($stage | Where-Object { ([string]$_.Title) -match '^(Nothing was installed|Dependencies were not installed)' })
    if ($said.Count -gt 0) { return $null }
    $failed = @($stage | Where-Object { $_.Severity -in @('Red', 'Amber', 'Gap') })
    if ($failed.Count -eq 0 -and $stage.Count -gt 0) { return $null }
    $why = if ($failed.Count -gt 0) { ConvertTo-HLSafeText -Text ([string]$failed[0].Title) -SingleLine } else { 'the install did not run' }
    New-HLFinding -Severity Info -Source $What -Title "Nothing was installed after your yes: $why"
}
