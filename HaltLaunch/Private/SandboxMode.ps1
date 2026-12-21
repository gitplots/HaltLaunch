# Sandbox mode: the user declares that this machine is a throwaway sandbox. It changes one
# thing: where HaltLaunch refuses an install because of a STOP finding, it asks first instead.
# It never changes a verdict and never hides a finding. The declaration is JSON protected with
# DPAPI (Protect-HLText), bound to this computer and this account, so a copied file or a plain
# text file does nothing. Nothing here is shown or logged except through ConvertTo-HLSafeText.

$script:SandboxMaxDays = 30

function Get-HLSandboxModePath {
    <#
    .SYNOPSIS
        The sandbox-mode declaration: sandbox-mode.dpapi in the data folder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'sandbox-mode.dpapi'
}

function Read-HLSandboxModeFile {
    # Exists, Usable, Problem, Made, Expires. Never throws.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $none = { param($exists, $usable, $problem) [pscustomobject]@{ Exists = $exists; Usable = $usable; Problem = $problem; Made = $null; Expires = $null } }
    $path = Get-HLSandboxModePath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return (& $none $false $true '') }

    try { $protected = [string](Get-Content -LiteralPath $path -Raw -ErrorAction Stop) }
    catch { return (& $none $true $false 'The sandbox-mode file could not be read, so sandbox mode is off.') }
    $json = Unprotect-HLText -Protected $protected
    if ([string]::IsNullOrWhiteSpace($json)) {
        return (& $none $true $false 'The sandbox-mode file cannot be read by this account, so sandbox mode is off.')
    }
    try { $data = $json | ConvertFrom-HLJson -ErrorAction Stop }
    catch { return (& $none $true $false 'The sandbox-mode file is damaged, so sandbox mode is off.') }

    $names = @($data.PSObject.Properties.Name)
    foreach ($required in 'computer', 'userSid', 'made', 'expires') {
        if ($names -notcontains $required) { return (& $none $true $false 'The sandbox-mode file is damaged, so sandbox mode is off.') }
    }
    if ([string]$data.computer -ine (Get-HLComputerName)) {
        return (& $none $true $false 'The sandbox-mode file was made on another computer, so sandbox mode is off.')
    }
    if ([string]$data.userSid -ine (Get-HLCurrentUserSid)) {
        return (& $none $true $false 'The sandbox-mode file was made for another account, so sandbox mode is off.')
    }
    try {
        $style = [Globalization.DateTimeStyles]::RoundtripKind
        $made = [datetime]::Parse([string]$data.made, [Globalization.CultureInfo]::InvariantCulture, $style).ToUniversalTime()
        $expires = [datetime]::Parse([string]$data.expires, [Globalization.CultureInfo]::InvariantCulture, $style).ToUniversalTime()
    }
    catch { return (& $none $true $false 'The sandbox-mode file is damaged, so sandbox mode is off.') }

    [pscustomobject]@{ Exists = $true; Usable = $true; Problem = ''; Made = $made; Expires = $expires }
}

function Get-HLSandboxMode {
    <#
    .SYNOPSIS
        Whether sandbox mode is on for this machine and this account. Returns Active, Made,
        Expires, MachineKind and Problem.
    .DESCRIPTION
        Active only when the declaration decrypts for this account, was made on this computer
        for this account, has not expired, was Made no more than five minutes from now, and
        lasts no more than 30 days. Otherwise Active is $false, with Problem saying why when the
        file is unusable ('' when there is no file or it has simply run out). MachineKind is the
        Get-HLMachineKind result, read only while sandbox mode is active; '' otherwise.
        Never throws.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $off = { param($problem, $made, $expires) [pscustomobject]@{ Active = $false; Made = $made; Expires = $expires; MachineKind = ''; Problem = $problem } }
    $file = Read-HLSandboxModeFile
    if (-not $file.Usable) { return (& $off $file.Problem $null $null) }
    if (-not $file.Exists) { return (& $off '' $null $null) }

    $nowUtc = $Now.ToUniversalTime()
    if ($file.Made -gt $nowUtc.AddMinutes(5)) { return (& $off 'The sandbox-mode file says it was made in the future, so sandbox mode is off.' $file.Made $file.Expires) }
    if ($nowUtc -ge $file.Expires) { return (& $off '' $file.Made $file.Expires) }
    if ($file.Expires -gt $file.Made.AddDays($script:SandboxMaxDays)) { return (& $off 'The sandbox-mode file lasts longer than 30 days, so sandbox mode is off.' $file.Made $file.Expires) }

    $kind = ''
    try { $kind = [string](Get-HLMachineKind).Kind } catch { $kind = 'Unknown' }
    [pscustomobject]@{ Active = $true; Made = $file.Made; Expires = $file.Expires; MachineKind = $kind; Problem = '' }
}

function Enable-HLSandboxMode {
    <#
    .SYNOPSIS
        Turns sandbox mode on after the typed phrase "this machine is a throwaway sandbox".
        Returns $true when it was turned on.
    .DESCRIPTION
        Refuses in an unattended run. Says what is given up. On a machine that does not look like
        a virtual machine or Windows Sandbox (Physical or Unknown) it says "This looks like a
        normal PC with your real files" and asks for the phrase a second time; it is a warning,
        not a lock. Sandbox mode lasts SandboxDays (default 7). Nothing changes on a refusal or a
        wrong phrase.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Asks the typed-phrase question first; only a person at an interactive run can say yes.')]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $phrase = 'this machine is a throwaway sandbox'
    if (Test-HLUnattended) {
        Write-Warning 'Sandbox mode was not turned on: nobody is there to answer. It can only be turned on by a person at an interactive run. Nothing changed.'
        return $false
    }

    $days = [int](Get-HLSetting -Name SandboxDays)
    $givesUp = "While sandbox mode is on, HaltLaunch asks (default No) before an install that a STOP finding would have refused, instead of refusing. Every verdict and finding is still shown, and NOT CHECKED rules do not change. On a virtual machine or Windows Sandbox it can also ask about known malware. It lasts $days day(s) or until you turn it off. If this is your real PC, a yes to one of those questions can put harmful code on it."
    if (-not (Confirm-HLTypedPhrase -Question 'Declare that this machine is a throwaway sandbox?' -GivesUp $givesUp -Phrase $phrase)) {
        Write-Warning 'Sandbox mode was not turned on: the phrase was not typed exactly. Nothing changed.'
        return $false
    }

    $machine = Get-HLMachineKind
    if ($machine.Kind -notin 'WindowsSandbox', 'VirtualMachine') {
        $evidence = ConvertTo-HLSafeText -Text ([string]$machine.Evidence) -SingleLine -MaxLength 300
        $second = "This looks like a normal PC with your real files. $evidence Are you sure this machine is a throwaway sandbox?"
        if (-not (Confirm-HLTypedPhrase -Question $second -GivesUp 'Your real files and accounts are on this PC. Sandbox mode lets you say yes to an install that HaltLaunch would have refused.' -Phrase $phrase)) {
            Write-Warning 'Sandbox mode was not turned on: the phrase was not typed a second time. Nothing changed.'
            return $false
        }
    }

    $made = $Now.ToUniversalTime()
    $path = Get-HLSandboxModePath
    $folder = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $document = [ordered]@{
        computer = (Get-HLComputerName)
        userSid  = (Get-HLCurrentUserSid)
        made     = $made.ToString('o')
        expires  = $made.AddDays($days).ToString('o')
    }
    $temp = "$path.tmp"
    [IO.File]::WriteAllText($temp, (Protect-HLText -Text ($document | ConvertTo-Json -Compress)), (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $temp -Destination $path -Force
    Write-Information "SANDBOX MODE is on until $($made.AddDays($days).ToLocalTime().ToString('yyyy-MM-dd'))." -InformationAction Continue
    return $true
}

function Disable-HLSandboxMode {
    <#
    .SYNOPSIS
        Turns sandbox mode off (removes the declaration, whatever state it is in). Returns $true
        when a declaration was removed. Turning it off only makes HaltLaunch stricter.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Turning sandbox mode off only makes HaltLaunch stricter.')]
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $path = Get-HLSandboxModePath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
    Remove-Item -LiteralPath $path -Force
    return $true
}

function Get-HLSandboxLine {
    <#
    .SYNOPSIS
        "SANDBOX MODE until <date>" while sandbox mode is on, else ''. The plain line printed
        under a result's heading, in the text report and in the alert emails.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $mode = Get-HLSandboxMode
    if (-not $mode.Active) { return '' }
    "SANDBOX MODE until $($mode.Expires.ToLocalTime().ToString('yyyy-MM-dd'))"
}

function Get-HLSandboxStampFinding {
    <#
    .SYNOPSIS
        The Info finding (source 'Sandbox mode') that marks every result while sandbox mode is
        on. Info, never Amber: sandbox mode must not turn GO into CAUTION. Nothing when off.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $mode = Get-HLSandboxMode
    if (-not $mode.Active) { return }
    $until = $mode.Expires.ToLocalTime().ToString('yyyy-MM-dd')
    New-HLFinding -Severity Info -Source 'Sandbox mode' -Title "SANDBOX MODE is on for this machine until $until" `
        -Detail 'You declared this machine a throwaway sandbox. HaltLaunch asks before an install that a STOP finding would have refused. No verdict is changed and no finding is hidden.' `
        -Advice 'To turn it off: setup\Set-HaltLaunchSettings.ps1 -SandboxMode Off'
}
