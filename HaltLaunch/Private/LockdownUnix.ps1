Set-StrictMode -Version Latest

# lockdown-audit's two parts that have no Windows registry or event log to read on Linux and
# macOS: programs in your own folders that nothing vouches for, and whether the system's log
# is kept at all, for how long, and what goes into it.

function Get-HLUserProgramPlace {
    <#
    .SYNOPSIS
        The folders of your own where programs usually sit on Linux and macOS.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    @((Join-HLHomePath -ChildPath '.local/bin'), (Join-HLHomePath -ChildPath 'bin'), (Join-HLHomePath -ChildPath 'Applications'))
}

function Get-HLUserProgramOrigin {
    <#
    .SYNOPSIS
        Which of your own tools put this program in your folder: 'pipx', 'pip', 'npm', or ''
        when nothing says. Read from where a link points and from the file's first lines.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [System.IO.FileSystemInfo]$Item
    )

    $target = ''
    try { $target = [string]$Item.LinkTarget } catch { $target = '' }
    if ($target -match '[\\/]pipx[\\/]') { return 'pipx' }
    if ($target -match '[\\/]node_modules[\\/]') { return 'npm' }
    if ($Item.PSIsContainer) { return '' }
    $head = ''
    try {
        $reader = New-Object System.IO.StreamReader($Item.FullName)
        try { $buffer = New-Object char[] 600; $count = $reader.Read($buffer, 0, 600); $head = New-Object string ($buffer, 0, $count) } finally { $reader.Dispose() }
    }
    catch { return '' }
    if ($head -match '^#!.*[\\/]pipx[\\/]') { return 'pipx' }
    # The small starter pip writes for a package's command.
    if ($head -match '^#!.*python' -and $head -match 'sys\.exit\(' -and $head -match '(?m)^from \S+ import \S+') { return 'pip' }
    ''
}

function Get-HLUnixAppFolderFinding {
    <#
    .SYNOPSIS
        Programs in your own folders (~/.local/bin, ~/bin, ~/Applications) that nothing vouches
        for: not the package manager or code signature, and not pip, pipx or npm either.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [int]$MaxListed = 15
    )

    $source = 'App folders'
    $known = New-Object System.Collections.Generic.List[string]
    $orphans = New-Object System.Collections.Generic.List[string]
    $unreadable = New-Object System.Collections.Generic.List[string]
    $total = 0
    $places = @(Get-HLUserProgramPlace)
    foreach ($place in $places) {
        if (-not (Test-Path -LiteralPath $place -PathType Container)) { continue }
        $listFailed = $null
        $items = @(Get-ChildItem -LiteralPath $place -Force -ErrorAction SilentlyContinue -ErrorVariable listFailed)
        if ($listFailed) { $unreadable.Add($place) }
        foreach ($item in $items) {
            $isApp = ($item.PSIsContainer -and $item.Extension -eq '.app')
            if ($item.PSIsContainer -and -not $isApp) { continue }
            if (-not $isApp -and -not (Test-HLProgramFile -File $item)) { continue }
            $total++
            $origin = Get-HLUserProgramOrigin -Item $item
            if ($origin) { $known.Add("$($item.Name) ($origin)"); continue }
            $vouch = $null
            try { $vouch = Get-HLFileVouch -Path $item.FullName } catch { $vouch = $null }
            if ($null -ne $vouch -and $vouch.Status -eq 'Valid') { $known.Add("$($item.Name) ($($vouch.Name))"); continue }
            $orphans.Add($item.FullName)
        }
    }
    foreach ($path in $unreadable) {
        New-HLFinding -Severity Gap -Source $source -Title "Not checked: $path could not be listed"
    }
    if ($orphans.Count -gt 0) {
        $words = Get-HLVouchWording
        New-HLFinding -Severity Amber -Source $source -Id 'user-app-folders-unknown' -Title "$($orphans.Count) program(s) in your own folders that nothing vouches for" `
            -Detail "$((@($orphans | Select-Object -First $MaxListed) -join '; '))$(if ($orphans.Count -gt $MaxListed) { "; and $($orphans.Count - $MaxListed) more" }). For each: $($words.Why), and it was not put there by pip, pipx or npm either." `
            -Advice 'Expected for tools you downloaded or built yourself. For one you do not recognise: check-installer <path> looks at the file, and scan-system -Full looks its fingerprint up.'
    }
    New-HLFinding -Severity $(if ($orphans.Count -eq 0 -and $unreadable.Count -eq 0) { 'Green' } else { 'Info' }) -Source $source `
        -Title "$total program(s) in your own program folders; $($orphans.Count) that nothing vouches for" `
        -Detail "Folders looked at: $($places -join '; ').$(if ($known.Count -gt 0) { " Known: $((@($known | Select-Object -First 25) -join ', '))$(if ($known.Count -gt 25) { ', ...' })." })"
}

function ConvertTo-HLByteCount {
    <#
    .SYNOPSIS
        A size as systemd writes it ("500M", "2G", "1048576") in bytes, or -1 when it is not one.
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param(
        [AllowEmptyString()] [string]$Text
    )

    if ($Text.Trim() -notmatch '^(\d+)\s*([KMGT]?)') { return -1 }
    $factor = switch ($Matches[2]) { 'K' { 1KB } 'M' { 1MB } 'G' { 1GB } 'T' { 1TB } default { 1 } }
    [long]$Matches[1] * $factor
}

function Get-HLJournalSetting {
    <#
    .SYNOPSIS
        Linux: the journal's settings as the last file that sets each one says (journald.conf
        and its drop-in folders). Gives a table of name and value; unset names are missing.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [string[]]$File = @('/usr/lib/systemd/journald.conf', '/etc/systemd/journald.conf'),
        [string[]]$Folder = @('/usr/lib/systemd/journald.conf.d', '/run/systemd/journald.conf.d', '/etc/systemd/journald.conf.d')
    )

    $files = New-Object System.Collections.Generic.List[string]
    foreach ($path in $File) { if (Test-Path -LiteralPath $path -PathType Leaf) { $files.Add($path) } }
    foreach ($place in $Folder) {
        if (-not (Test-Path -LiteralPath $place -PathType Container)) { continue }
        foreach ($item in @(Get-ChildItem -LiteralPath $place -File -Filter '*.conf' -ErrorAction Stop | Sort-Object Name)) { $files.Add($item.FullName) }
    }
    $settings = @{}
    foreach ($path in $files) {
        foreach ($line in @(Get-Content -LiteralPath $path -ErrorAction Stop)) {
            if ($line -match '^\s*([A-Za-z]+)\s*=\s*(.*?)\s*$') { $settings[$Matches[1]] = $Matches[2] }
        }
    }
    $settings
}

function Get-HLUnixLogKeepFinding {
    <#
    .SYNOPSIS
        Linux: is the system's log kept across restarts, how much may it keep, and is a record
        of which programs ran (auditd) switched on? macOS: named as not checked.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateRange(1, 4096)] [int]$MinimumSizeMB = 128,
        [string]$KeptFolder = '/var/log/journal',
        [string]$RestartFolder = '/run/log/journal'
    )

    $source = 'Event logs'
    if (Test-HLMacOS) {
        New-HLSystemGapFinding -Source $source -What 'how much the system log keeps, and what the system records in it' -Id 'security-log'
        return
    }
    if (-not (Test-HLCommandFound -Name 'journalctl')) {
        New-HLFinding -Severity Gap -Source $source -Id 'journal-not-found' -Title 'Not checked: how much the system log keeps (this computer has no journal program)' `
            -Detail 'HaltLaunch reads the systemd journal''s settings. Another log program (rsyslog, syslog-ng) has its own, which are not read here.'
        return
    }
    $settings = Get-HLJournalSetting
    $storage = if ($settings.ContainsKey('Storage')) { [string]$settings['Storage'] } else { 'auto' }
    $kept = Test-Path -LiteralPath $KeptFolder -PathType Container
    # The folder alone does not say the journal is running: it must hold a journal file somewhere.
    $anyJournal = Test-HLJournalPresent -Folder @($KeptFolder, $RestartFolder)
    if ($storage -ne 'none' -and -not $anyJournal) {
        New-HLFinding -Severity Amber -Source $source -Id 'journal-not-kept' -Title 'The system log is not being kept at all' `
            -Detail "No journal file was found in $KeptFolder or $RestartFolder, so nothing is being recorded that post-run-check could read." `
            -Advice 'The journal service may be switched off or not installed. To see it yourself: systemctl status systemd-journald. HaltLaunch never changes this for you.'
    }
    elseif ($storage -eq 'none') {
        New-HLFinding -Severity Amber -Source $source -Id 'journal-off' -Title 'The system log is switched off (Storage=none)' `
            -Detail 'Nothing is recorded, so post-run-check has nothing to read after an install.' `
            -Advice 'To see it yourself: systemd-analyze cat-config systemd/journald.conf. An administrator can set Storage=persistent in /etc/systemd/journald.conf.'
    }
    elseif ($storage -eq 'volatile' -or ($storage -eq 'auto' -and -not $kept)) {
        $nowhere = (-not $kept -and -not (Test-Path -LiteralPath $RestartFolder -PathType Container))
        New-HLFinding -Severity Amber -Source $source -Id 'journal-not-kept' -Title $(if ($nowhere) { 'The system log is not being kept at all' } else { 'The system log is lost at every restart' }) `
            -Detail "Storage=$storage, and the folder $KeptFolder $(if ($kept) { 'is there' } else { 'is not there' }). What happened before the last restart cannot be looked at afterwards." `
            -Advice "An administrator can keep it with: sudo mkdir -p $KeptFolder  and then  sudo systemctl restart systemd-journald. HaltLaunch never does this for you."
    }
    else {
        $limit = if ($settings.ContainsKey('SystemMaxUse')) { [string]$settings['SystemMaxUse'] } else { '' }
        $bytes = ConvertTo-HLByteCount -Text $limit
        if ($limit -and $bytes -ge 0 -and $bytes -lt ($MinimumSizeMB * 1MB)) {
            New-HLFinding -Severity Amber -Source $source -Id 'journal-small' -Title "The system log may keep only $limit" `
                -Detail "SystemMaxUse=$limit is under $MinimumSizeMB MB, so older entries are thrown away quickly." `
                -Advice 'An administrator can raise SystemMaxUse in /etc/systemd/journald.conf.'
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title "The system log is kept across restarts$(if ($limit) { " (it may use up to $limit)" } else { ' (with the usual size limit: a tenth of the disk, at most 4 GB)' })"
        }
    }
    # What goes in: sign-ins and sudo are recorded by default. Which programs ran is recorded only by auditd.
    $audit = $null
    if (Test-HLCommandFound -Name 'systemctl') {
        try { $audit = Invoke-HLNative -FilePath 'systemctl' -ArgumentList @('is-active', 'auditd.service') -TimeoutSeconds 30 } catch { $audit = $null }
    }
    $state = if ($null -ne $audit) { ([string]$audit.StdOut).Trim() } else { '' }
    if ($state -eq 'active') {
        New-HLFinding -Severity Green -Source $source -Title 'The audit record is switched on (auditd is running)' `
            -Detail 'Which of its rules are in force can only be read by an administrator and was not looked at.'
    }
    else {
        New-HLFinding -Severity Info -Source $source -Id 'auditd-not-running' -Title 'Sign-ins and use of administrator rights are recorded; which programs ran is not' `
            -Detail "The audit record (auditd) is $(if ($state) { $state } else { 'not there or could not be asked' }). That is the usual state on a desktop." `
            -Advice 'If you want a record of which programs ran, an administrator can install and switch on auditd.'
    }
}
