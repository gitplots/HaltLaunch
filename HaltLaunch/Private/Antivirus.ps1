# Which antivirus advice text names. Every place that used to say one product's name asks
# here. The AntivirusName setting decides; Auto asks Windows which product is registered.
# This is advice text only: nothing in HaltLaunch checks, starts or talks to the product.

$script:AntivirusCache = $null

function Get-HLAntivirusProduct {
    <#
    .SYNOPSIS
        The antivirus products registered with Windows Security Center: rows with Name and
        Enabled (the 0x1000 bit of productState) and UpToDate (the 0x10 bit is not set). The
        only CIM call of this feature; it throws when Windows cannot answer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    # Only Windows keeps a list of registered antivirus products. Elsewhere there is none to name,
    # so the advice speaks of "your antivirus".
    if (-not (Test-HLWindows)) { return }
    foreach ($item in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop)) {
        [pscustomobject]@{
            Name     = [string]$item.displayName
            Enabled  = ((([long]$item.productState) -band 0x1000) -ne 0)
            UpToDate = ((([long]$item.productState) -band 0x10) -eq 0)
        }
    }
}

function Get-HLAntivirusKindFromName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()]
        [string]$Name
    )

    if ($Name -match 'Bitdefender') { return 'Bitdefender' }
    if ($Name -match '^(Windows|Microsoft) Defender') { return 'Windows Defender' }
    return 'Other'
}

function Get-HLAntivirus {
    <#
    .SYNOPSIS
        The antivirus in effect: Kind (Bitdefender, Windows Defender, Other or None), Name
        (safe text; the product name for Other found by Windows, else '') and From (Setting,
        Windows or NotFound). With the AntivirusName setting not Auto, that kind. With Auto:
        an enabled product that is not Windows Defender, else an enabled Windows Defender,
        else any registered product that is not Windows Defender, else None. A failed lookup
        gives None/NotFound. Windows is asked once per process.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '',
        Justification = 'Antivirus is the product category, not a plural; the name is fixed by the build plan.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $choice = [string](Get-HLSetting -Name AntivirusName)
    if ($choice -cne 'Auto') {
        return [pscustomobject]@{ Kind = $choice; Name = ''; From = 'Setting' }
    }

    if ($null -eq $script:AntivirusCache) {
        $rows = @()
        $failed = $false
        try { $rows = @(Get-HLAntivirusProduct) }
        catch { $failed = $true }
        $script:AntivirusCache = [pscustomobject]@{ Rows = $rows; Failed = $failed }
    }
    $rows = @($script:AntivirusCache.Rows | Where-Object { $null -ne $_ })
    $isDefender = { (Get-HLAntivirusKindFromName -Name ([string]$_.Name)) -eq 'Windows Defender' }
    $pick = $null
    $pick = @($rows | Where-Object { $_.Enabled -and -not (& $isDefender) }) | Select-Object -First 1
    if ($null -eq $pick) { $pick = @($rows | Where-Object { $_.Enabled -and (& $isDefender) }) | Select-Object -First 1 }
    if ($null -eq $pick) { $pick = @($rows | Where-Object { -not (& $isDefender) }) | Select-Object -First 1 }
    if ($null -eq $pick) {
        return [pscustomobject]@{ Kind = 'None'; Name = ''; From = 'NotFound' }
    }
    $kind = Get-HLAntivirusKindFromName -Name ([string]$pick.Name)
    $shown = ''
    if ($kind -eq 'Other') { $shown = ConvertTo-HLSafeText -Text ([string]$pick.Name) -MaxLength 60 -SingleLine }
    [pscustomobject]@{ Kind = $kind; Name = $shown; From = 'Windows' }
}

function Get-HLAntivirusSource {
    <#
    .SYNOPSIS
        The Source (and check name) for findings about the antivirus: Bitdefender, Windows
        Defender, else Antivirus.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    switch ((Get-HLAntivirus).Kind) {
        'Bitdefender' { return 'Bitdefender' }
        'Windows Defender' { return 'Windows Defender' }
    }
    'Antivirus'
}

function Get-HLAntivirusLabel {
    <#
    .SYNOPSIS
        The antivirus as an adjective: Bitdefender, Windows Defender, the product name Windows
        gave, else 'antivirus' ("a full <label> scan").
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $av = Get-HLAntivirus
    switch ($av.Kind) {
        'Bitdefender' { return 'Bitdefender' }
        'Windows Defender' { return 'Windows Defender' }
    }
    if ($av.Kind -eq 'Other' -and $av.Name) { return $av.Name }
    'antivirus'
}

function Get-HLAntivirusQuarantineName {
    <#
    .SYNOPSIS
        How a sentence names the quarantine: "Bitdefender Quarantine", else "the quarantine of
        <antivirus>".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ((Get-HLAntivirus).Kind -eq 'Bitdefender') { return 'Bitdefender Quarantine' }
    'the quarantine of ' + (Get-HLAntivirusText -Topic Name)
}

function ConvertTo-HLSentenceStart {
    <#
    .SYNOPSIS
        The text with its first letter in upper case (for a name that starts a sentence).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Text.Substring(0, 1).ToUpperInvariant() + $Text.Substring(1)
}

function Get-HLAntivirusText {
    <#
    .SYNOPSIS
        Advice words for the antivirus in effect. Topics: ScanFile and ScanFolder (need
        -Path), QuickScan, FullScan, Quarantine (the menu path, to follow "Open"), Firewall
        ("<product>'s firewall decides") and Name. Bitdefender gets the exact words used
        before; Windows Defender gets its own steps; anything else a general sentence.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('ScanFile', 'ScanFolder', 'QuickScan', 'FullScan', 'Quarantine', 'Firewall', 'Name')]
        [string]$Topic,

        [string]$Path
    )

    if ($Topic -in 'ScanFile', 'ScanFolder' -and [string]::IsNullOrWhiteSpace($Path)) {
        throw "Get-HLAntivirusText -Topic $Topic needs -Path."
    }
    $av = Get-HLAntivirus
    $shownPath = ''
    if ($Path) { $shownPath = ConvertTo-HLSafeText -Text $Path -MaxLength 300 -SingleLine }
    $what = if ($Topic -eq 'ScanFolder') { 'folder' } else { 'file' }

    switch ($av.Kind) {
        'Bitdefender' {
            switch ($Topic) {
                { $_ -in 'ScanFile', 'ScanFolder' } { return "In File Explorer, right-click the $what ($shownPath) > Bitdefender > Scan with Bitdefender." }
                'QuickScan' { return 'Open Bitdefender > Protection > Antivirus > Scans > Quick Scan (or System Scan for everything). If it finds something, it shows under Notifications.' }
                'FullScan' { return 'Open Bitdefender > Protection > Antivirus > Scans > System Scan.' }
                'Quarantine' { return 'Bitdefender > Protection > Antivirus > Quarantine' }
                'Firewall' { return "Bitdefender's firewall decides" }
                'Name' { return 'Bitdefender' }
            }
        }
        'Windows Defender' {
            switch ($Topic) {
                { $_ -in 'ScanFile', 'ScanFolder' } { return "In File Explorer, right-click the $what ($shownPath) > Scan with Microsoft Defender." }
                'QuickScan' { return 'Open Windows Security > Virus & threat protection > Quick scan (or Scan options > Full scan for everything). If it finds something, it shows under Protection history.' }
                'FullScan' { return 'Open Windows Security > Virus & threat protection > Scan options > Full scan.' }
                'Quarantine' { return 'Windows Security > Virus & threat protection > Protection history' }
                'Firewall' { return 'Windows Firewall decides' }
                'Name' { return 'Windows Defender' }
            }
        }
        default {
            $name = 'your antivirus'
            if ($av.Kind -eq 'Other' -and $av.Name) { $name = $av.Name }
            switch ($Topic) {
                { $_ -in 'ScanFile', 'ScanFolder' } { return "In File Explorer, right-click the $what ($shownPath) and choose the scan entry of your antivirus (on Windows 11 it can be under 'Show more options'). Scan the $what with your antivirus before you run it." }
                'QuickScan' { return 'Run a quick scan (or a full scan for everything) in your antivirus. If it finds something, look at its alerts or history.' }
                'FullScan' { return 'Run a full scan in your antivirus.' }
                'Quarantine' { return "the quarantine or history of your antivirus" }
                'Firewall' { return 'your firewall decides' }
                'Name' { return $name }
            }
        }
    }
}

function Get-HLAntivirusChoiceLabel {
    <#
    .SYNOPSIS
        The friendly name of a value of the AntivirusScan setting.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string]$Value
    )

    switch ($Value) {
        'ClamAV' { return 'ClamAV (the free add-on)' }
        'Installed' { return 'My installed antivirus' }
        'None' { return 'None' }
    }
    $Value
}

function Get-HLAntivirusStatus {
    <#
    .SYNOPSIS
        What the app and the setup show about the antivirus: Choice (the AntivirusScan setting),
        ChoiceLabel, Asked (Windows answered), Products (Name, On, UpToDate; UpToDate is $null
        when Windows did not say) and Lines (plain sentences). Windows is asked afresh each
        time. HaltLaunch works with the antivirus on the PC; it does not start or change it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $choice = [string](Get-HLSetting -Name AntivirusScan)
    $asked = $true
    $rows = @()
    try { $rows = @(Get-HLAntivirusProduct | Where-Object { $null -ne $_ }) }
    catch { $asked = $false }

    $lines = New-Object 'System.Collections.Generic.List[string]'
    $products = foreach ($row in $rows) {
        $name = ConvertTo-HLSafeText -Text ([string]$row.Name) -MaxLength 60 -SingleLine
        if (-not $name) { $name = 'An antivirus with no name' }
        $on = [bool]$row.Enabled
        $fresh = $null
        $property = $row.PSObject.Properties['UpToDate']
        if ($null -ne $property -and $null -ne $property.Value) { $fresh = [bool]$property.Value }
        $words = @($(if ($on) { 'on' } else { 'off' }))
        if ($null -ne $fresh) { $words += $(if ($fresh) { 'up to date' } else { 'not up to date' }) }
        $lines.Add("${name}: $($words -join ', ')")
        [pscustomobject]@{ Name = $name; On = $on; UpToDate = $fresh }
    }
    $products = @($products)
    if (-not $asked) { $lines.Add('Windows could not be asked which antivirus is on this PC.') }
    elseif ($products.Count -eq 0) { $lines.Add('Windows names no antivirus on this PC. Microsoft Defender is built in and free: turn it on in Windows Security.') }
    elseif ($choice -eq 'Installed' -and @($products | Where-Object { $_.On }).Count -eq 0) {
        $lines.Add('No antivirus on this PC is switched on, so a file you check is not scanned. Turn one on, or choose ClamAV.')
    }
    if ($choice -eq 'ClamAV') {
        if (-not (Get-HLClamAvProgram -Name clamscan)) { $lines.Add('ClamAV: not set up. Set it up with the add-on "Antivirus scan (ClamAV)".') }
        else {
            $definition = Get-HLClamAvDefinition
            if (-not $definition.Present) { $lines.Add('ClamAV: set up, but it has no virus definitions yet.') }
            else { $lines.Add("ClamAV: set up, definitions $([int]$definition.AgeDays) day(s) old") }
        }
    }
    [pscustomobject]@{
        Choice      = $choice
        ChoiceLabel = Get-HLAntivirusChoiceLabel -Value $choice
        Asked       = $asked
        Products    = $products
        Lines       = $lines.ToArray()
    }
}

function Add-HLShowInExplorer {
    <#
    .SYNOPSIS
        Marks a finding with the file or folder the app may show, selected, in File Explorer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)] [pscustomobject]$Finding,
        [Parameter(Mandatory = $true)] [string]$Path
    )

    process {
        $Finding | Add-Member -NotePropertyName ShowInExplorer -NotePropertyValue $Path -Force
        $Finding
    }
}

function Get-HLFileGoneFinding {
    <#
    .SYNOPSIS
        Red finding: the file was there and is gone. Not known malware: nobody named it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    New-HLFinding -Severity Red -Source (Get-HLAntivirusSource) -Id 'antivirus-removed' -Title 'The file disappeared while HaltLaunch was checking it' `
        -Detail 'HaltLaunch only reads a file; it never deletes one. An antivirus usually does this when it calls a file malicious.' `
        -Advice ('Do not restore the file unless you are sure. To see why it was removed, open ' + (Get-HLAntivirusText -Topic Quarantine) + '.')
}

function Get-HLAntivirusFileFinding {
    <#
    .SYNOPSIS
        Asks an antivirus about one file, as the AntivirusScan setting says. First the start of
        the file is read: when Windows refuses that because of a virus, or the file is gone, that
        is the (Red) finding, whatever the setting. Then: ClamAV, nothing, or the antivirus on
        this PC (Microsoft Defender's own command-line scan when Defender is the antivirus, else
        Windows' scan interface). Red and known malware when it flags the file, Info when it does
        not (a clean answer never makes a verdict better). When it could not be asked, the Info
        finding that says how to scan the file by hand, with the reason.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $read = Test-HLFileRead -Path $Path
    if ($read.Status -eq 'Removed') { return Get-HLFileGoneFinding }
    if ($read.Status -eq 'Blocked') {
        return New-HLFinding -Severity Red -Source (Get-HLAntivirusSource) -Id 'antivirus-blocked' -Title 'Windows blocked this file: an antivirus on this PC calls it malicious' `
            -Detail 'When HaltLaunch tried to read the file, Windows refused and said the file contains a virus or unwanted software. That answer comes from the antivirus on this PC.' `
            -Advice 'Do not run it. Delete the file, or let your antivirus remove it.' | Set-HLKnownMalware
    }

    $finding = Get-HLAntivirusFileAnswer -Path $Path
    $red = @($finding | Where-Object { $null -ne $_ -and [string]$_.Severity -eq 'Red' }).Count -gt 0
    if (-not $red -and (Test-HLFileRead -Path $Path).Status -eq 'Removed') { return Get-HLFileGoneFinding }
    $finding
}

function Get-HLAntivirusFileAnswer {
    <#
    .SYNOPSIS
        The finding of the antivirus scan itself (see Get-HLAntivirusFileFinding).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $mode = [string](Get-HLSetting -Name AntivirusScan)
    if ($mode -eq 'ClamAV') { return Get-HLClamAvFinding -Path $Path }
    if ($mode -eq 'None') {
        return New-HLFinding -Severity Info -Source 'Antivirus' -Id 'antivirus-scan-off' -Title 'Antivirus scan: switched off (the AntivirusScan setting)' `
            -Detail 'No antivirus was asked about this file.' -Advice (Get-HLAntivirusText -Topic ScanFile -Path $Path) | Add-HLShowInExplorer -Path $Path
    }
    $av = Get-HLAntivirus
    $label = Get-HLAntivirusLabel
    $source = Get-HLAntivirusSource
    $scan = $null
    $how = 'HaltLaunch handed the file to the antivirus on this PC'
    if ($av.Kind -eq 'Windows Defender') {
        # Defender has a command-line scan a normal user can usually run; it is asked to remove nothing.
        try { $scan = Invoke-HLDefenderFileScan -Path $Path }
        catch { Write-Verbose "Microsoft Defender's command-line scan failed: $($_.Exception.Message)" }
        if ($null -ne $scan -and [string]$scan.Status -ne 'NotScanned') { $how = "HaltLaunch asked Microsoft Defender's own command-line scan about the file" }
        else { $scan = $null }
    }
    if ($null -eq $scan) {
        try { $scan = Invoke-HLAntivirusFileScan -Path $Path }
        catch { Write-Verbose "The antivirus could not be asked: $($_.Exception.Message)" }
    }
    $status = if ($null -ne $scan) { [string]$scan.Status } else { 'NotScanned' }
    if ($status -eq 'Flagged') {
        $named = ''
        $property = $scan.PSObject.Properties['Name']
        if ($null -ne $property -and $property.Value) { $named = " It names it: $([string]$property.Value)." }
        return New-HLFinding -Severity Red -Source $source -Id 'antivirus-flagged' -Title "$(ConvertTo-HLSentenceStart $label) calls this file malicious" `
            -Detail "$how, and it answered that the file is malicious.$named Nothing left the PC." `
            -Advice 'Do not run it. Delete the file, or let your antivirus remove it.' | Set-HLKnownMalware
    }
    if ($status -eq 'NotFlagged') {
        return New-HLFinding -Severity Info -Source $source -Id 'antivirus-not-flagged' -Title "$(ConvertTo-HLSentenceStart $label) scan: the antivirus on this PC did not flag this file" `
            -Detail "$how. Nothing left the PC and no account was needed. Not flagged is not proof of safe: brand-new malware is often not known yet."
    }
    $reason = if ($null -ne $scan -and $scan.Reason) { [string]$scan.Reason } else { 'the scan did not finish' }
    $detail = switch ($av.Kind) {
        'Bitdefender' { 'This Bitdefender version has no command-line scanner that a normal user can call. Its on-access protection still checks the file when it is opened.' }
        default { 'HaltLaunch does not start your antivirus. Its real-time protection, if it is on, still checks the file when it is opened.' }
    }
    $detail = "HaltLaunch could not ask the antivirus on this PC about this file ($reason). If no antivirus is switched on, turn on Microsoft Defender in Windows Security: it is built in and free. $detail"
    New-HLFinding -Severity Info -Source $source -Id 'antivirus-by-hand' -Title "$(ConvertTo-HLSentenceStart $label) scan: do this by hand before you run the file" `
        -Detail $detail -Advice (Get-HLAntivirusText -Topic ScanFile -Path $Path) | Add-HLShowInExplorer -Path $Path
}

function Get-HLAntivirusScanFinding {
    <#
    .SYNOPSIS
        The antivirus scan of a folder (scan-repo): ClamAV when that is the choice, else an Info
        finding that says how to scan the folder by hand with the antivirus in effect.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $mode = [string](Get-HLSetting -Name AntivirusScan)
    if ($mode -eq 'ClamAV') { return Get-HLClamAvFinding -Path $Path -Folder }
    if ($mode -eq 'None') {
        return New-HLFinding -Severity Info -Source 'Antivirus' -Id 'antivirus-scan-off' -Title 'Antivirus folder scan: switched off (the AntivirusScan setting)' `
            -Detail 'No antivirus was asked about this folder.' -Advice (Get-HLAntivirusText -Topic ScanFolder -Path $Path) | Add-HLShowInExplorer -Path $Path
    }
    $av = Get-HLAntivirus
    $label = Get-HLAntivirusLabel
    $detail = switch ($av.Kind) {
        'Bitdefender' { 'This Bitdefender version has no command-line scanner that a normal user can call. Its on-access protection still checks files as they are opened.' }
        default { 'HaltLaunch does not start your antivirus. Its real-time protection, if it is on, still checks files as they are opened.' }
    }
    $advice = Get-HLAntivirusText -Topic ScanFolder -Path $Path
    New-HLFinding -Severity Info -Source (Get-HLAntivirusSource) -Id 'antivirus-by-hand' -Title "$(ConvertTo-HLSentenceStart $label) folder scan: not run (it cannot be started from a script here)" `
        -Detail $detail -Advice ('Do it by hand: ' + $advice.Substring(0, 1).ToLowerInvariant() + $advice.Substring(1)) | Add-HLShowInExplorer -Path $Path
}

function Get-HLAntivirusSystemScanFinding {
    <#
    .SYNOPSIS
        Info finding: how to start a scan of the whole PC by hand with the antivirus in effect.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $av = Get-HLAntivirus
    $label = Get-HLAntivirusLabel
    $detail = switch ($av.Kind) {
        'Bitdefender' { 'This Bitdefender version cannot be started from a script by a normal user, so post-run-check cannot start the scan for you.' }
        default { 'HaltLaunch does not start your antivirus, so post-run-check cannot start the scan for you.' }
    }
    New-HLFinding -Severity Info -Source (Get-HLAntivirusSource) -Title "$(ConvertTo-HLSentenceStart $label) scan: start it by hand now" `
        -Detail $detail -Advice (Get-HLAntivirusText -Topic QuickScan)
}
