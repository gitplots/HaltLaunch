# Per-finding overrides: one Red finding, for one piece of content, for a limited time.
# The store is JSON protected with DPAPI (Protect-HLText), bound to this computer and this
# account. An override counts only while the whole file is usable and the entry is in date.
# Nothing here is shown or logged except through ConvertTo-HLSafeText.

$script:OverrideMaxDays = 90
$script:OverrideTextMax = 300

function Get-HLOverridePath {
    <#
    .SYNOPSIS
        The override store: overrides.dpapi in the data folder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'overrides.dpapi'
}

function Read-HLOverrideStore {
    <#
    .SYNOPSIS
        Reads the store. Returns Exists, Usable, Problem and Entries (raw, not yet checked).
        Never throws.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $none = { param($exists, $usable, $problem) [pscustomobject]@{ Exists = $exists; Usable = $usable; Problem = $problem; Entries = @() } }
    $path = Get-HLOverridePath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return (& $none $false $true '') }

    try { $protected = [string](Get-Content -LiteralPath $path -Raw -ErrorAction Stop) }
    catch { return (& $none $true $false 'The override file could not be read, so no override counts.') }

    $json = Unprotect-HLText -Protected $protected
    if ([string]::IsNullOrWhiteSpace($json)) {
        return (& $none $true $false 'The override file cannot be read by this account, so no override counts.')
    }
    try { $data = $json | ConvertFrom-HLJson -ErrorAction Stop }
    catch { return (& $none $true $false 'The override file is damaged, so no override counts.') }

    $names = @($data.PSObject.Properties.Name)
    if ($names -notcontains 'computer' -or $names -notcontains 'userSid' -or $names -notcontains 'entries') {
        return (& $none $true $false 'The override file is damaged, so no override counts.')
    }
    if ([string]$data.computer -ine (Get-HLComputerName)) {
        return (& $none $true $false 'The override file was made on another computer, so no override counts.')
    }
    if ([string]$data.userSid -ine (Get-HLCurrentUserSid)) {
        return (& $none $true $false 'The override file was made for another account, so no override counts.')
    }

    [pscustomobject]@{ Exists = $true; Usable = $true; Problem = ''; Entries = @($data.entries) }
}

function ConvertTo-HLOverrideEntry {
    # One stored entry to the shape callers see, or $null when it is not well formed.
    [CmdletBinding()]
    param([object]$Raw)

    if ($null -eq $Raw) { return $null }
    try {
        $id = [string]$Raw.id
        $fingerprint = [string]$Raw.fingerprint
        if ([string]::IsNullOrWhiteSpace($id) -or [string]::IsNullOrWhiteSpace($fingerprint) -or $fingerprint -eq 'unreadable') { return $null }
        $style = [Globalization.DateTimeStyles]::RoundtripKind
        $made = [datetime]::Parse([string]$Raw.made, [Globalization.CultureInfo]::InvariantCulture, $style).ToUniversalTime()
        $expires = [datetime]::Parse([string]$Raw.expires, [Globalization.CultureInfo]::InvariantCulture, $style).ToUniversalTime()
    }
    catch { return $null }

    $clean = { param($text) ConvertTo-HLSafeText -Text ([string]$text) -SingleLine -MaxLength $script:OverrideTextMax }
    [pscustomobject]@{
        Id          = $id
        Fingerprint = $fingerprint
        Command     = (& $clean $Raw.command)
        Target      = (& $clean $Raw.target)
        Title       = (& $clean $Raw.title)
        Reason      = (& $clean $Raw.reason)
        Made        = $made
        Expires     = $expires
    }
}

function Get-HLOverride {
    <#
    .SYNOPSIS
        The overrides that count now (or, with -All, every well-formed entry in a usable file).
    .DESCRIPTION
        An entry counts only when the file decrypts for this account, was made on this
        computer for this account, was Made no more than a day from now, has not Expired, and
        lasts no more than 90 days. An unusable file gives no entries and never an error.
        Returns Id, Fingerprint, Command, Target, Title, Reason, Made and Expires.
    #>
    [CmdletBinding()]
    param(
        [datetime]$Now = (Get-Date),

        [switch]$All
    )

    $store = Read-HLOverrideStore
    if (-not $store.Usable) { return @() }
    $nowUtc = $Now.ToUniversalTime()
    $found = New-Object System.Collections.Generic.List[object]
    foreach ($raw in $store.Entries) {
        $entry = ConvertTo-HLOverrideEntry -Raw $raw
        if ($null -eq $entry) { continue }
        if (-not $All) {
            if ($entry.Made -gt $nowUtc.AddDays(1)) { continue }
            if ($nowUtc -ge $entry.Expires) { continue }
            if ($entry.Expires -gt $entry.Made.AddDays($script:OverrideMaxDays)) { continue }
        }
        $found.Add($entry)
    }
    $found.ToArray()
}

function Get-HLOverrideProblem {
    <#
    .SYNOPSIS
        '' when there is no override file or it is usable; otherwise one sentence saying why
        no override counts.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $store = Read-HLOverrideStore
    [string]$store.Problem
}

function Save-HLOverrideEntry {
    # Writes the whole store (atomic replace). $Entries are stored-form hashtables.
    [CmdletBinding()]
    param([object[]]$Entries)

    $path = Get-HLOverridePath
    $folder = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    $document = [ordered]@{
        computer = (Get-HLComputerName)
        userSid  = (Get-HLCurrentUserSid)
        entries  = @($Entries)
    }
    $text = Protect-HLText -Text ($document | ConvertTo-Json -Depth 5 -Compress)
    $temp = "$path.tmp"
    [IO.File]::WriteAllText($temp, $text, (New-Object System.Text.UTF8Encoding $false))
    Move-Item -LiteralPath $temp -Destination $path -Force
}

function Get-HLStoredEntry {
    # The entries of a usable file in stored form, or none when the file is unusable.
    [CmdletBinding()]
    param()

    $store = Read-HLOverrideStore
    if (-not $store.Usable) { return @() }
    @($store.Entries | Where-Object { $null -ne (ConvertTo-HLOverrideEntry -Raw $_) })
}

function Set-HLOverride {
    <#
    .SYNOPSIS
        Records an override for one Red finding and its content. Returns the entry.
    .DESCRIPTION
        Refuses (throws) a finding that is not Red, has no id, has no fingerprint or an
        unreadable one, is known malware, or has no reason. The expiry is fixed here:
        Now plus OverrideDays. Same id and fingerprint replaces the old entry; a different
        fingerprint under the same id is kept as its own entry. An unusable store is
        replaced by a fresh one. This function does not ask anything: the caller must have
        asked already.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'The caller asks the typed-phrase question before this is called.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Finding,

        [Parameter(Mandatory = $true)]
        [string]$Command,

        [Parameter(Mandatory = $true)]
        [string]$Target,

        [Parameter(Mandatory = $true)]
        [string]$Reason,

        [datetime]$Now = (Get-Date)
    )

    $id = Get-HLPropertyText -InputObject $Finding -Name 'Id'
    $fingerprint = Get-HLPropertyText -InputObject $Finding -Name 'Fingerprint'
    $severity = Get-HLPropertyText -InputObject $Finding -Name 'Severity'
    $malware = $false
    if ($null -ne $Finding.PSObject.Properties['KnownMalware']) { $malware = [bool]$Finding.KnownMalware }
    if ($severity -ne 'Red') { throw 'Only a STOP finding can be overridden.' }
    if ([string]::IsNullOrWhiteSpace($id)) { throw 'This finding has no id, so it cannot be overridden.' }
    if ([string]::IsNullOrWhiteSpace($fingerprint) -or $fingerprint -eq 'unreadable') {
        throw 'The content of this finding could not be fingerprinted, so it cannot be overridden.'
    }
    if ($malware) { throw 'This is known malware and can never be overridden.' }
    if ([string]::IsNullOrWhiteSpace($Reason)) { throw 'A reason is required.' }

    $max = $script:OverrideTextMax
    $clean = { param($text) ConvertTo-HLSafeText -Text ([string]$text).Trim() -SingleLine -MaxLength $max }
    $days = [int](Get-HLSetting -Name OverrideDays)
    $made = $Now.ToUniversalTime()
    $entry = [ordered]@{
        id          = $id
        fingerprint = $fingerprint
        command     = (& $clean $Command)
        target      = (& $clean $Target)
        title       = (& $clean (Get-HLPropertyText -InputObject $Finding -Name 'Title'))
        reason      = (& $clean $Reason)
        made        = $made.ToString('o')
        expires     = $made.AddDays($days).ToString('o')
    }

    $nowUtc = $made
    $kept = @(Get-HLStoredEntry | Where-Object {
            $parsed = ConvertTo-HLOverrideEntry -Raw $_
            -not ($parsed.Id -ceq $id -and $parsed.Fingerprint -ceq $fingerprint) -and $parsed.Expires -gt $nowUtc
        })
    Save-HLOverrideEntry -Entries (@($kept) + @($entry))

    ConvertTo-HLOverrideEntry -Raw ([pscustomobject]$entry)
}

function Remove-HLOverride {
    <#
    .SYNOPSIS
        Removes the override(s) for an id (only the one with this fingerprint when given).
        Returns $true when something was removed.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Removing an override only makes HaltLaunch stricter; the caller says what it did.')]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [string]$Fingerprint
    )

    $entries = @(Get-HLStoredEntry)
    $keep = @($entries | Where-Object {
            $parsed = ConvertTo-HLOverrideEntry -Raw $_
            -not ($parsed.Id -ceq $Id -and ([string]::IsNullOrEmpty($Fingerprint) -or $parsed.Fingerprint -ceq $Fingerprint))
        })
    if ($keep.Count -eq $entries.Count) { return $false }
    Save-HLOverrideEntry -Entries $keep
    return $true
}

function Set-HLKnownMalware {
    <#
    .SYNOPSIS
        Marks a finding as known malware (on a malware feed, or flagged by many antivirus
        engines). Such a finding can never be overridden. The mark is kept in the JSON report.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$Finding
    )

    process {
        $Finding | Add-Member -NotePropertyName KnownMalware -NotePropertyValue $true -Force
        $Finding
    }
}

function Get-HLFileHashText {
    <#
    .SYNOPSIS
        SHA-256 of a file as lower-case hex, or 'unreadable' when it cannot be read (an
        override is never possible for content that cannot be hashed).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    try { (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
    catch { 'unreadable' }
}

function Add-HLFileFingerprint {
    <#
    .SYNOPSIS
        Gives a finding a fingerprint that is a hash of one file's content (see
        Add-HLFindingFingerprint). The fingerprint changes when the file changes, and is
        'unreadable' when the file cannot be hashed.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$Finding,

        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    process {
        $Finding | Add-HLFindingFingerprint -Parts @(Get-HLFileHashText -Path $Path)
    }
}

function Get-HLRepoFindingId {
    <#
    .SYNOPSIS
        repo-<rule>-<first 12 hex of the SHA-256 of the lower-cased relative path>. It ties to
        the place in the repo, never to the folder the repo is in.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Rule,
        [Parameter(Mandatory = $true)] [string]$Relative
    )

    $hash = (Get-HLTextHash -Text $Relative.Replace('/', '\').ToLowerInvariant()).Substring(0, 12)
    ConvertTo-HLFindingId -Prefix "repo-$Rule" -Name $hash
}

function Get-HLOverrideLine {
    <#
    .SYNOPSIS
        "Overridden by you on <date> until <date>: <reason>" for an Overridden finding, as
        clean single-line text. '' for any other finding.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object]$Finding
    )

    if ($null -eq $Finding -or (Get-HLPropertyText $Finding 'Severity') -ne 'Overridden') { return '' }
    $made = Get-HLPropertyText $Finding 'OverrideMade'
    $until = Get-HLPropertyText $Finding 'OverrideExpires'
    $reason = Get-HLPropertyText $Finding 'OverrideReason'
    $line = 'Overridden by you'
    if ($made) { $line += " on $made" }
    if ($until) { $line += " until $until" }
    $line += ": $reason"
    ConvertTo-HLSafeText -Text $line.TrimEnd(' ', ':') -SingleLine -MaxLength 700
}

function Resolve-HLOverriddenFinding {
    <#
    .SYNOPSIS
        Marks the Red findings that an active override covers as Overridden. Everything else
        passes through unchanged.
    .DESCRIPTION
        A finding is overridden only when it is Red, has an id and a fingerprint that is not
        '' or 'unreadable', is not known malware, and an active entry has the same id and the
        same fingerprint. The entry must still be in date (Made no more than a day ahead,
        not expired, lasting at most 90 days): this is checked again here, whatever the caller
        passed. The finding is copied; the caller's object is not changed. The copy gets
        Severity Overridden, OverrideReason, OverrideMade and OverrideExpires (dates as
        yyyy-MM-dd). With no -Overrides, the stored overrides are used.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Overrides,

        [datetime]$Now = (Get-Date)
    )

    if (-not $PSBoundParameters.ContainsKey('Overrides')) { $Overrides = @(Get-HLOverride -Now $Now) }
    $nowUtc = $Now.ToUniversalTime()
    $entries = @($Overrides | Where-Object {
            $null -ne $_ -and -not [string]::IsNullOrWhiteSpace((Get-HLPropertyText $_ 'Id')) -and
            -not [string]::IsNullOrWhiteSpace((Get-HLPropertyText $_ 'Fingerprint')) -and
            ([datetime]$_.Made).ToUniversalTime() -le $nowUtc.AddDays(1) -and
            $nowUtc -lt ([datetime]$_.Expires).ToUniversalTime() -and
            ([datetime]$_.Expires).ToUniversalTime() -le ([datetime]$_.Made).ToUniversalTime().AddDays($script:OverrideMaxDays)
        })

    foreach ($finding in @($Findings | Where-Object { $null -ne $_ })) {
        $id = Get-HLFindingId -Finding $finding
        $fingerprint = Get-HLPropertyText $finding 'Fingerprint'
        $malware = $false
        if ($null -ne $finding.PSObject.Properties['KnownMalware']) { $malware = [bool]$finding.KnownMalware }
        $hit = @()
        if ((Get-HLPropertyText $finding 'Severity') -eq 'Red' -and $id -and -not $malware -and
            $fingerprint -and $fingerprint -ne 'unreadable') {
            $hit = @($entries | Where-Object { $_.Id -ceq $id -and $_.Fingerprint -ceq $fingerprint } |
                    Sort-Object -Property Made -Descending)
        }
        if ($hit.Count -eq 0) { $finding; continue }

        $copy = $finding.PSObject.Copy()
        $copy.Severity = 'Overridden'
        $copy | Add-Member -NotePropertyName OverrideReason -NotePropertyValue (ConvertTo-HLSafeText -Text (Get-HLPropertyText $hit[0] 'Reason') -SingleLine -MaxLength $script:OverrideTextMax) -Force
        $copy | Add-Member -NotePropertyName OverrideMade -NotePropertyValue (([datetime]$hit[0].Made).ToLocalTime().ToString('yyyy-MM-dd')) -Force
        $copy | Add-Member -NotePropertyName OverrideExpires -NotePropertyValue (([datetime]$hit[0].Expires).ToLocalTime().ToString('yyyy-MM-dd')) -Force
        $copy
    }
}

function Get-HLOverrideInvocation {
    <#
    .SYNOPSIS
        The start of a command line the user can paste to run the same command on the same
        target: scan-repo "C:\my repo", check-pip demo==1.0.0, check-installer -WingetId Git.Git.
        The target is shown through the safe-text helper and put in double quotes when it has a
        space (scan-repo and check-installer always quote a file or folder path).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$CommandName,

        [string]$Target = ''
    )

    $safe = ConvertTo-HLSafeText -Text $Target -SingleLine -MaxLength 300
    if ([string]::IsNullOrWhiteSpace($safe)) { return $CommandName }
    $quote = { param($text) '"' + ($text -replace '"', "'") + '"' }
    if ($CommandName -eq 'check-installer' -and $safe -match '^winget:(.+)$') {
        $id = $Matches[1]
        return "check-installer -WingetId $(if ($id -match '\s') { & $quote $id } else { $id })"
    }
    if ($CommandName -eq 'check-model' -and $safe -match '^all Ollama models \(\d+\)$') { return 'check-model -All' }
    if ($CommandName -eq 'check-model' -and $safe -match '^([A-Za-z]:[\\/]|\\\\|/)') { return "check-model -Path $(& $quote $safe)" }
    $isPath = $CommandName -in 'scan-repo', 'check-installer'
    if ($isPath -or $safe -match '\s') { return "$CommandName $(& $quote $safe)" }
    "$CommandName $safe"
}

function Invoke-HLOverrideCreation {
    # The -Override half of Resolve-HLOverrideRequest. Returns nothing; says what happened.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Asks the typed-phrase question first; only a person at an interactive run can say yes.')]
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [Parameter(Mandatory = $true)] [string]$CommandName,
        [string]$Target = '',
        [Parameter(Mandatory = $true)] [string]$Id,
        [string]$Reason = ''
    )

    $refuse = { param($why) Write-Warning "Nothing was overridden: $why Nothing changed." }
    if (Test-HLUnattended) {
        & $refuse 'nobody is there to answer. An override can only be made by a person at an interactive run, never by a scheduled task.'
        return
    }
    if ([string]::IsNullOrWhiteSpace($Reason)) {
        & $refuse "say why you accept the risk: $CommandName -Override $Id -Reason ""<why>""."
        return
    }
    $same = @($Findings | Where-Object { $null -ne $_ -and (Get-HLFindingId -Finding $_) -ceq $Id })
    $red = @($same | Where-Object { $_.Severity -eq 'Red' })
    if ($red.Count -eq 0) {
        if (@($same | Where-Object { $_.Severity -eq 'Gap' }).Count -gt 0) {
            & $refuse "'$Id' is a NOT CHECKED item (a check that could not run), and a NOT CHECKED item can never be overridden. Run $CommandName again; if it keeps failing, find out why."
            return
        }
        $ids = @($Findings | Where-Object { $null -ne $_ -and $_.Severity -eq 'Red' -and (Get-HLFindingId -Finding $_) } |
                ForEach-Object { Get-HLFindingId -Finding $_ } | Select-Object -Unique)
        $names = if ($ids.Count) { $ids -join ', ' } else { 'none' }
        & $refuse "No STOP finding with the id '$Id' is in this run. STOP findings you could override right now: $names."
        return
    }
    if (@($red | Where-Object { $null -ne $_.PSObject.Properties['KnownMalware'] -and [bool]$_.KnownMalware }).Count -gt 0) {
        & $refuse "'$Id' is known malware and can never be overridden."
        return
    }
    $prints = @($red | ForEach-Object { Get-HLPropertyText $_ 'Fingerprint' } | Select-Object -Unique)
    if (@($prints | Where-Object { [string]::IsNullOrWhiteSpace($_) -or $_ -eq 'unreadable' }).Count -gt 0) {
        & $refuse "the content of '$Id' could not be fingerprinted, so there is nothing to tie an override to."
        return
    }
    if ($prints.Count -gt 1) {
        & $refuse "'$Id' matches several different contents in this run ($($red.Count) items), so it cannot be overridden as one. Deal with the copy you do not want first."
        return
    }

    $finding = $red[0]
    $days = [int](Get-HLSetting -Name OverrideDays)
    $title = ConvertTo-HLSafeText -Text ([string]$finding.Title) -SingleLine
    $detail = ConvertTo-HLSafeText -Text ([string]$finding.Detail) -SingleLine -MaxLength 600
    $why = ConvertTo-HLSafeText -Text $Reason.Trim() -SingleLine -MaxLength $script:OverrideTextMax
    $question = "Override this STOP finding at your own risk?`n[$Id] $title"
    if ($detail) { $question += "`n$detail" }
    $question += "`nYour reason: $why"
    $givesUp = "HaltLaunch says STOP for a reason. If you override it, this result shows CAUTION instead of STOP and HaltLaunch will let you go on after one more question. If the finding is right, you can be harmed. It lasts $days day(s), or until this content changes, and you can end it with: $CommandName -RemoveOverride $Id"
    if (-not (Confirm-HLTypedPhrase -Question $question -GivesUp $givesUp -Phrase 'I accept the risk')) {
        Write-Warning 'Nothing was overridden: the phrase was not typed exactly. Nothing changed.'
        return
    }
    try {
        $entry = Set-HLOverride -Finding $finding -Command $CommandName -Target $Target -Reason $Reason
        Write-Information "Overridden by you: $Id until $($entry.Expires.ToLocalTime().ToString('yyyy-MM-dd')). The finding is still shown, and this result can be CAUTION at best." -InformationAction Continue
    }
    catch {
        Write-Warning "Nothing was overridden: $($_.Exception.Message) Nothing changed."
    }
}

function Resolve-HLOverrideRequest {
    <#
    .SYNOPSIS
        The -Override / -Reason / -RemoveOverride handling shared by the five commands: makes or
        removes one override when asked, then marks the Red findings an active override covers
        as Overridden and adds the "how to override" or "how to end it" advice.
    .DESCRIPTION
        Call it after the checks and before any install gate. Returns the findings.
        -Override refuses (a warning, no change) when the run is unattended, there is no
        reason, no Red finding with that id is in this run, the finding is NOT CHECKED or known
        malware, it has no usable fingerprint, or the id matches several contents. Otherwise
        the typed phrase "I accept the risk" is asked. Removal needs no question: it only makes
        HaltLaunch stricter. Overrides that already exist are honoured with no switch, also in
        a scheduled run.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creating an override asks the typed-phrase question; removing one only makes HaltLaunch stricter.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [Parameter(Mandatory = $true)]
        [string]$CommandName,

        [string]$Target = '',

        [string]$Override = '',

        [string]$Reason = '',

        [string]$RemoveOverride = ''
    )

    if ($Override -and $RemoveOverride) {
        throw '-Override and -RemoveOverride cannot be used together.'
    }
    if ($Reason -and -not $Override) {
        throw '-Reason only works together with -Override <id>.'
    }
    $list = @($Findings | Where-Object { $null -ne $_ })

    if ($RemoveOverride) {
        $here = @($list | Where-Object { (Get-HLFindingId -Finding $_) -ceq $RemoveOverride })
        $prints = @($here | ForEach-Object { Get-HLPropertyText $_ 'Fingerprint' } | Where-Object { $_ } | Select-Object -Unique)
        $removed = $false
        if ($prints.Count -gt 0) {
            # The finding is in this run: end only the override for the content seen now.
            foreach ($print in $prints) { if (Remove-HLOverride -Id $RemoveOverride -Fingerprint $print) { $removed = $true } }
        }
        else { $removed = Remove-HLOverride -Id $RemoveOverride }
        if ($removed) { Write-Information "No longer overridden: $RemoveOverride" -InformationAction Continue }
        else { Write-Warning "'$RemoveOverride' had no override for this. Nothing changed." }
    }
    if ($Override) {
        Invoke-HLOverrideCreation -Findings $list -CommandName $CommandName -Target $Target -Id $Override -Reason $Reason
    }

    foreach ($finding in @(Resolve-HLOverriddenFinding -Findings $list)) {
        $id = Get-HLFindingId -Finding $finding
        $malware = ($null -ne $finding.PSObject.Properties['KnownMalware'] -and [bool]$finding.KnownMalware)
        $print = Get-HLPropertyText $finding 'Fingerprint'
        $extra = ''
        $invocation = Get-HLOverrideInvocation -CommandName $CommandName -Target $Target
        if ($finding.Severity -eq 'Overridden') { $extra = "To end it: $invocation -RemoveOverride $id" }
        elseif ($finding.Severity -eq 'Red') {
            if ($malware) { $extra = 'This is known malware and cannot be overridden.' }
            elseif (-not $id -or [string]::IsNullOrWhiteSpace($print) -or $print -eq 'unreadable') { $extra = 'This finding cannot be overridden.' }
            else { $extra = "Or, at your own risk: $invocation -Override $id -Reason ""<why>""" }
        }
        if ($extra) { $finding.Advice = ("$($finding.Advice) $extra").Trim() }
        $finding
    }
}

function Get-HLOverrideReviewFinding {
    <#
    .SYNOPSIS
        One Info finding (source 'Overrides') for every active override: id, command, target and
        the day it ends. Used by the weekly review. Creates nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    foreach ($entry in @(Get-HLOverride -Now $Now)) {
        $until = $entry.Expires.ToLocalTime().ToString('yyyy-MM-dd')
        $title = "Override active: $($entry.Id) ($($entry.Command) $($entry.Target)) until $until"
        New-HLFinding -Severity Info -Source 'Overrides' -Title (ConvertTo-HLSafeText -Text $title -SingleLine -MaxLength 600) `
            -Detail "Reason you gave: $($entry.Reason)" -Advice "To end it: $(Get-HLOverrideInvocation -CommandName $entry.Command -Target $entry.Target) -RemoveOverride $($entry.Id)"
    }
}

function Get-HLOverrideProblemFinding {
    <#
    .SYNOPSIS
        One Amber finding (source 'Overrides') when an override file exists but cannot be used,
        saying that no override counts. Nothing when there is no file or it is usable.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $problem = Get-HLOverrideProblem
    if ([string]::IsNullOrWhiteSpace($problem)) { return }
    New-HLFinding -Severity Amber -Source 'Overrides' -Title (ConvertTo-HLSafeText -Text $problem -SingleLine -MaxLength 300) `
        -Detail 'A STOP finding you overrode earlier counts as STOP again until the file is usable.' `
        -Advice 'Delete overrides.dpapi in the HaltLaunch data folder, then override again if you still want to.'
}