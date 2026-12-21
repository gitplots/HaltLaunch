# User settings: %LOCALAPPDATA%\HaltLaunch\settings.json holds only what the user changed.
# HaltLaunch\Data\settings-defaults.json lists every setting with its default, allowed range
# and which direction makes a check weaker. A bad value never weakens anything: the default
# is used and an Amber finding says which setting was ignored.

$script:SettingsCache = $null
$script:SettingDefinitionCache = $null

function Get-HLSettingPath {
    <#
    .SYNOPSIS
        The user's settings file: settings.json in the HaltLaunch data folder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'settings.json'
}

function Get-HLDriveType {
    <#
    .SYNOPSIS
        The drive type (Fixed, Network, Removable, ...) of the drive a path is on, or 'Unknown'.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    try {
        if (-not (Test-HLWindows)) {
            # Linux and macOS have one tree: the folder's type is that of the mount it sits on.
            $full = [System.IO.Path]::GetFullPath($Path).TrimEnd('/') + '/'
            $best = $null
            foreach ($drive in [System.IO.DriveInfo]::GetDrives()) {
                $name = ([string]$drive.Name).TrimEnd('/') + '/'
                if ($full.StartsWith($name, [System.StringComparison]::Ordinal) -and ($null -eq $best -or $name.Length -gt $best.Name.Length)) { $best = $drive }
            }
            if ($null -eq $best) { return 'Unknown' }
            $type = [string]$best.DriveType
            # A folder kept in memory (tmpfs) is on this computer, like one on a fixed disk.
            if ($type -eq 'Ram') { return 'Fixed' }
            return $type
        }
        $root = [System.IO.Path]::GetPathRoot($Path)
        if ([string]::IsNullOrEmpty($root)) { return 'Unknown' }
        return [string](New-Object System.IO.DriveInfo -ArgumentList $root).DriveType
    }
    catch { return 'Unknown' }
}

function Get-HLSettingDefinition {
    <#
    .SYNOPSIS
        The settings listed in Data\settings-defaults.json: Name, Group, Type, Default, Min,
        Max, Choices, Weaker and Description. Folder defaults are expanded under the user profile.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Name = ''
    )

    if ($null -eq $script:SettingDefinitionCache) {
        $path = Join-Path -Path $script:ModuleRoot -ChildPath 'Data\settings-defaults.json'
        $raw = (Get-Content -LiteralPath $path -Raw -Encoding UTF8).TrimStart([char]0xFEFF)
        $list = New-Object 'System.Collections.Generic.List[object]'
        foreach ($item in @((ConvertFrom-HLJson -InputObject $raw).settings)) {
            $default = $item.default
            if ($item.type -eq 'folder') { $default = Join-HLHomePath -ChildPath ([string]$default) }
            $list.Add([pscustomobject]@{
                    Name        = [string]$item.name
                    Group       = [string]$item.group
                    Type        = [string]$item.type
                    Default     = $default
                    Min         = $item.min
                    Max         = $item.max
                    Choices     = if ($null -ne $item.choices) { @($item.choices | ForEach-Object { [string]$_ }) } else { @() }
                    Weaker      = [string]$item.weaker
                    Description = [string]$item.description
                })
        }
        $script:SettingDefinitionCache = $list.ToArray()
    }
    foreach ($definition in $script:SettingDefinitionCache) {
        if (-not $Name -or $definition.Name -eq $Name) { $definition }
    }
}

function Format-HLSettingValue {
    <#
    .SYNOPSIS
        A setting value as short text for messages: on/off for booleans, plain text otherwise.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object]$Value
    )

    if ($null -eq $Value) { return 'null' }
    if ($Value -is [bool]) { if ($Value) { return 'on' } else { return 'off' } }
    if ($Value -is [string] -or $Value -is [ValueType]) { return [string]$Value }
    try { return (ConvertTo-Json -InputObject $Value -Compress -Depth 3) } catch { return [string]$Value }
}

function Get-HLSettingAllowedText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Definition
    )

    switch ($Definition.Type) {
        'int' { return "a whole number from $($Definition.Min) to $($Definition.Max)" }
        'choice' { return ('one of: ' + ($Definition.Choices -join ', ')) }
        'bool' { return 'true or false' }
        'folder' { return 'the full path of an existing folder on a local drive (not a network path)' }
        'host' { return 'a host name such as smtp.example.org' }
    }
    return 'a valid value'
}

function Test-HLSettingValue {
    <#
    .SYNOPSIS
        Checks one value from the settings file against its definition. Returns an object with
        Ok (bool) and Value (the value to use; the default when not Ok).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Definition,

        [AllowNull()]
        [object]$Value
    )

    $bad = [pscustomobject]@{ Ok = $false; Value = $Definition.Default }
    switch ($Definition.Type) {
        'int' {
            if ($Value -is [int] -or $Value -is [long]) {
                $number = [long]$Value
                if ($number -ge [long]$Definition.Min -and $number -le [long]$Definition.Max) {
                    return [pscustomobject]@{ Ok = $true; Value = [int]$number }
                }
            }
            return $bad
        }
        'bool' {
            if ($Value -is [bool]) { return [pscustomobject]@{ Ok = $true; Value = $Value } }
            return $bad
        }
        'choice' {
            if ($Value -is [string]) {
                foreach ($choice in $Definition.Choices) {
                    if ($choice -eq $Value) { return [pscustomobject]@{ Ok = $true; Value = $choice } }
                }
            }
            return $bad
        }
        'host' {
            if ($Value -is [string] -and $Value.Length -le 253 -and $Value -match '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$') {
                return [pscustomobject]@{ Ok = $true; Value = $Value }
            }
            return $bad
        }
        'folder' {
            if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value)) { return $bad }
            if ($Value.StartsWith('\\') -or $Value.StartsWith('//')) { return $bad }
            if (Test-HLWindows) { if ($Value -notmatch '^[A-Za-z]:[\\/]') { return $bad } }
            elseif (-not $Value.StartsWith('/')) { return $bad }
            if ($Value.IndexOfAny([System.IO.Path]::GetInvalidPathChars()) -ge 0) { return $bad }
            if (-not (Test-Path -LiteralPath $Value -PathType Container)) { return $bad }
            if ((Get-HLDriveType -Path $Value) -ne 'Fixed') { return $bad }
            return [pscustomobject]@{ Ok = $true; Value = $Value }
        }
    }
    return $bad
}

function Test-HLSettingWeaker {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Definition,

        [AllowNull()]
        [object]$Value
    )

    switch -CaseSensitive ($Definition.Weaker) {
        'lower' { return ([long]$Value -lt [long]$Definition.Default) }
        'higher' { return ([long]$Value -gt [long]$Definition.Default) }
        'off' { return ($Value -is [bool] -and -not $Value) }
        'none' { return $false }
        # Free-form values (a folder, a server, a port): any change from the default counts.
        'any' { return ([string]$Value -ne [string]$Definition.Default) }
        default {
            # A choice value (case-sensitive: 'None' is a real antivirus choice, 'none' is not).
            return ($Definition.Type -eq 'choice' -and [string]$Value -ceq $Definition.Weaker)
        }
    }
}

function Read-HLSettingFile {
    <#
    .SYNOPSIS
        Reads the settings file. Returns Status ('Missing', 'Ok' or 'Bad'), Root (the parsed
        object) and Message (why it is bad).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return [pscustomobject]@{ Status = 'Missing'; Root = $null; Message = '' }
    }
    try {
        $text = [System.IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding $false)).TrimStart([char]0xFEFF)
    }
    catch {
        return [pscustomobject]@{ Status = 'Bad'; Root = $null; Message = 'settings.json could not be read, so every setting uses its default.' }
    }
    if ([string]::IsNullOrWhiteSpace($text)) {
        return [pscustomobject]@{ Status = 'Bad'; Root = $null; Message = 'settings.json is empty, so every setting uses its default.' }
    }
    try {
        $root = ConvertFrom-HLJson -InputObject $text -ErrorAction Stop
    }
    catch {
        return [pscustomobject]@{ Status = 'Bad'; Root = $null; Message = 'settings.json is not valid JSON, so every setting uses its default.' }
    }
    if ($null -eq $root -or $root.GetType().FullName -ne 'System.Management.Automation.PSCustomObject') {
        return [pscustomobject]@{ Status = 'Bad'; Root = $null; Message = 'settings.json must be one JSON object of name and value pairs, so every setting uses its default.' }
    }
    [pscustomobject]@{ Status = 'Ok'; Root = $root; Message = '' }
}

function Get-HLSettingState {
    <#
    .SYNOPSIS
        The effective settings. Returns Values (hashtable name -> value), Changed (Name, Value,
        Default, Weaker) and Problems (plain sentences). Read once per file version: cached on
        the file's path, length and last-write time.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $path = Get-HLSettingPath
    $key = "$path|missing"
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $info = Get-Item -LiteralPath $path -Force
        $key = "$path|$($info.Length)|$($info.LastWriteTimeUtc.Ticks)"
    }
    if ($null -ne $script:SettingsCache -and $script:SettingsCache.Key -eq $key) {
        return $script:SettingsCache.State
    }

    $definitions = @(Get-HLSettingDefinition)
    $values = @{}
    foreach ($definition in $definitions) { $values[$definition.Name] = $definition.Default }
    $problems = New-Object 'System.Collections.Generic.List[string]'

    $file = Read-HLSettingFile -Path $path
    if ($file.Status -eq 'Bad') {
        $problems.Add($file.Message)
    }
    elseif ($file.Status -eq 'Ok') {
        foreach ($property in $file.Root.PSObject.Properties) {
            $definition = $definitions | Where-Object { $_.Name -eq $property.Name } | Select-Object -First 1
            $shownName = ConvertTo-HLSafeText -Text $property.Name -MaxLength 60 -SingleLine
            if ($null -eq $definition) {
                $problems.Add("'$shownName' is not a HaltLaunch setting and was ignored.")
                continue
            }
            $check = Test-HLSettingValue -Definition $definition -Value $property.Value
            if ($check.Ok) {
                $values[$definition.Name] = $check.Value
            }
            else {
                $shown = ConvertTo-HLSafeText -Text (Format-HLSettingValue -Value $property.Value) -MaxLength 60 -SingleLine
                $problems.Add("$($definition.Name): '$shown' is not allowed (it must be $(Get-HLSettingAllowedText -Definition $definition)), so the default $(Format-HLSettingValue -Value $definition.Default) is used.")
            }
        }

        # Two numbers that depend on each other are checked together.
        if ($values['VirusTotalPerScan'] -gt $values['VirusTotalPerDay']) {
            $perScan = Get-HLSettingDefinition -Name VirusTotalPerScan
            $perDay = Get-HLSettingDefinition -Name VirusTotalPerDay
            $problems.Add("VirusTotalPerScan ($($values['VirusTotalPerScan'])) is higher than VirusTotalPerDay ($($values['VirusTotalPerDay'])), so both use their defaults ($($perScan.Default) and $($perDay.Default)).")
            $values['VirusTotalPerScan'] = $perScan.Default
            $values['VirusTotalPerDay'] = $perDay.Default
        }
    }

    $changed = New-Object 'System.Collections.Generic.List[object]'
    foreach ($definition in $definitions) {
        $value = $values[$definition.Name]
        if ($value -is [string]) { if ($value -ceq [string]$definition.Default) { continue } }
        elseif ($value -eq $definition.Default) { continue }
        $changed.Add([pscustomobject]@{
                Name    = $definition.Name
                Value   = $value
                Default = $definition.Default
                Weaker  = (Test-HLSettingWeaker -Definition $definition -Value $value)
            })
    }

    $state = [pscustomobject]@{ Values = $values; Changed = $changed.ToArray(); Problems = $problems.ToArray() }
    $script:SettingsCache = [pscustomobject]@{ Key = $key; State = $state }
    $state
}

function Get-HLSetting {
    <#
    .SYNOPSIS
        The effective value of one setting. Throws on a name that is not in the defaults file
        (a programming error).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $state = Get-HLSettingState
    if (-not $state.Values.ContainsKey($Name)) { throw "Unknown setting '$Name'." }
    $state.Values[$Name]
}

function Get-HLSettingFinding {
    <#
    .SYNOPSIS
        Zero to three findings (Source 'Settings'): the changed-settings line (Info, or Amber with
        an id and a fingerprint when a changed setting makes a check weaker) and one Amber for
        values in settings.json that were ignored, and one Amber (no id, so it cannot be accepted)
        when a mail password is stored for a different mail server than MailServer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Return the weaker-settings finding as it is, without checking it against the accepted
        # list (lockdown-audit does that itself, together with its own findings).
        [switch]$Unresolved
    )

    $state = Get-HLSettingState
    $changed = @($state.Changed)
    if ($changed.Count -gt 0) {
        $line = ($changed | ForEach-Object { "$($_.Name)=$(Format-HLSettingValue -Value $_.Value)" }) -join ', '
        $title = "Settings changed from the defaults: $line"
        $weaker = @($changed | Where-Object { $_.Weaker })
        if ($weaker.Count -eq 0) {
            New-HLFinding -Severity Info -Title $title -Source 'Settings' `
                -Detail 'These settings in settings.json differ from the defaults. None of them makes a check weaker.'
        }
        else {
            $pairs = @($weaker | ForEach-Object { "$($_.Name)=$(Format-HLSettingValue -Value $_.Value)" } | Sort-Object { $_ } )
            [array]::Sort($pairs, [System.StringComparer]::Ordinal)
            $detail = 'These settings make a check weaker than the default: ' +
            (($weaker | ForEach-Object { "$($_.Name)=$(Format-HLSettingValue -Value $_.Value) (default $(Format-HLSettingValue -Value $_.Default))" }) -join '; ') + '.'
            $finding = New-HLFinding -Severity Amber -Title $title -Source 'Settings' -Id 'settings-weakened' -Detail $detail `
                -Advice 'Set them back to the defaults in settings.json, or accept this finding if you meant it: lockdown-audit -Accept settings-weakened -Reason "<why>"'
            $finding = Add-HLFindingFingerprint -Finding $finding -Parts @($pairs -join "`n")
            if ($Unresolved) { $finding }
            else { @(Resolve-HLAcceptedFinding -Findings @($finding) -Accepted @(Get-HLAcceptedFinding)) }
        }
    }

    $problems = @($state.Problems)
    if ($problems.Count -gt 0) {
        New-HLFinding -Severity Amber -Source 'Settings' -Title "$($problems.Count) setting(s) in settings.json were ignored" `
            -Detail ($problems -join "`n") `
            -Advice 'Fix or remove the named entries in settings.json (the default is used until you do).'
    }

    # The stored mail password is only ever sent to the server it was entered for. The record of
    # that server is a separate file, so it is read on every call (not through the settings cache).
    try {
        if (Test-HLSecret -Name GmailAppPassword) {
            $bound = [string](Get-HLSecretServer -Name GmailAppPassword)
            $server = [string](Get-HLSetting -Name MailServer)
            if ([string]::IsNullOrEmpty($bound) -or $bound -ine $server) {
                $old = if ($bound) { ConvertTo-HLSafeText -Text $bound -MaxLength 80 -SingleLine } else { 'a server that cannot be read from its record' }
                $new = ConvertTo-HLSafeText -Text $server -MaxLength 80 -SingleLine
                New-HLFinding -Severity Amber -Source 'Settings' -Title 'Alert emails are OFF until you enter the mail password again' `
                    -Detail "The stored mail password was entered for $old, but the MailServer setting is now $new. HaltLaunch will not send that password to a different server, so no alert email is sent." `
                    -Advice ('Enter the mail password again for the server now set. ' + (Get-HLAddonAdvice -Id 'email-alerts'))
            }
        }
    }
    catch {
        Write-Verbose "The mail password record could not be checked: $($_.Exception.Message)"
    }
}

function Add-HLSettingFinding {
    <#
    .SYNOPSIS
        The findings of a run plus the findings every result carries, so every result shows them:
        the settings findings (source 'Settings'), the SANDBOX MODE stamp (source 'Sandbox mode',
        only while sandbox mode is on) and the unusable-override-file Amber (source 'Overrides',
        only when an override file exists and cannot be used). Each is added once: nothing of a
        source is added when the list already has a finding from that source. Inside a nested
        run nothing is added (the outer command adds them once).
        It also ends with the coverage rule, the one place it is applied: findings that exist only
        because an add-on is not set up are left out (Resolve-HLAddonFinding), and one notice
        (source 'Coverage', id 'basic-check') names the add-ons, once. The list passed in is not
        changed; the install questions keep reading it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        # The command the findings came from (names what the notice says is left out).
        [string]$Command = ''
    )

    $list = @($Findings | Where-Object { $null -ne $_ })
    if (Test-HLNestedRun) { return $list }
    $has = { param($source) @($list | Where-Object { (Get-HLPropertyText $_ 'Source') -eq $source }).Count -gt 0 }
    $extra = New-Object System.Collections.Generic.List[object]
    if (-not (& $has 'Settings')) { foreach ($finding in @(Get-HLSettingFinding)) { if ($null -ne $finding) { $extra.Add($finding) } } }
    if (-not (& $has 'Sandbox mode')) { foreach ($finding in @(Get-HLSandboxStampFinding)) { if ($null -ne $finding) { $extra.Add($finding) } } }
    if (-not (& $has 'Overrides')) { foreach ($finding in @(Get-HLOverrideProblemFinding)) { if ($null -ne $finding) { $extra.Add($finding) } } }
    $combined = if ($extra.Count -eq 0) { $list } else { $list + $extra.ToArray() }
    $resolved = @(Resolve-HLAddonFinding -Findings $combined)
    if (@($resolved | Where-Object { (Get-HLPropertyText $_ 'Source') -eq 'Coverage' }).Count -eq 0) {
        $notice = Get-HLCoverageFinding -Findings $resolved -Command $Command
        if ($null -ne $notice) { $resolved += $notice }
    }
    $resolved
}

function Get-HLSettingLimitNote {
    <#
    .SYNOPSIS
        " This limit is the <Name> setting." when the setting is not at its default, else ''.
        Added to the advice of a NOT CHECKED finding that a limit caused, so the person knows
        where the number comes from.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $definition = Get-HLSettingDefinition -Name $Name
    if ($null -eq $definition) { throw "Unknown setting '$Name'." }
    if ((Get-HLSetting -Name $Name) -eq $definition.Default) { return '' }
    " This limit is the $Name setting."
}

function ConvertTo-HLSettingValue {
    <#
    .SYNOPSIS
        Turns what a person typed (text from the command line) into the setting's own type: a
        whole number for a number setting, true or false for on/off/true/false, the spelling
        from the list for a choice (any case), the text itself for a folder or a host name.
        Returns the converted value, or throws a plain sentence when the text cannot be one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Definition,

        [AllowNull()]
        [object]$Value
    )

    $fail = { throw "$($Definition.Name): '$(ConvertTo-HLSafeText -Text (Format-HLSettingValue -Value $Value) -MaxLength 60 -SingleLine)' is not allowed. It must be $(Get-HLSettingAllowedText -Definition $Definition)." }
    switch ($Definition.Type) {
        'int' {
            if ($Value -is [int] -or $Value -is [long]) { return [int]$Value }
            if ($Value -is [string] -and $Value.Trim() -match '^[+-]?\d{1,9}$') { return [int]$Value.Trim() }
            & $fail
        }
        'bool' {
            if ($Value -is [bool]) { return $Value }
            if ($Value -is [string]) {
                switch ($Value.Trim().ToLowerInvariant()) {
                    { $_ -in 'on', 'true' } { return $true }
                    { $_ -in 'off', 'false' } { return $false }
                }
            }
            & $fail
        }
        'choice' {
            if ($Value -is [string]) {
                foreach ($choice in $Definition.Choices) { if ($choice -ieq $Value.Trim()) { return $choice } }
            }
            & $fail
        }
        default {
            if ($Value -is [string]) { return $Value.Trim() }
            & $fail
        }
    }
}

function Read-HLSettingFileForWrite {
    # The entries now in settings.json as an ordered table, or throws when the file is there
    # but cannot be read (it is never overwritten then, so a hand-made file is not lost).
    [CmdletBinding()]
    param()

    $table = [ordered]@{}
    $file = Read-HLSettingFile -Path (Get-HLSettingPath)
    if ($file.Status -eq 'Bad') {
        throw "$($file.Message -replace ', so every setting uses its default\.$', '.') Nothing was changed. Fix or delete the file first."
    }
    if ($file.Status -eq 'Ok') { foreach ($property in $file.Root.PSObject.Properties) { $table[$property.Name] = $property.Value } }
    $table
}

function Save-HLSettingTable {
    # Writes the table through a temp file, then replaces settings.json. An empty table removes
    # the file (no file means every setting is its default). UTF-8 without a byte order mark.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.Specialized.OrderedDictionary]$Table
    )

    $path = Get-HLSettingPath
    if ($Table.Count -eq 0) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
    }
    else {
        $folder = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        $temp = "$path.tmp"
        [System.IO.File]::WriteAllText($temp, ((ConvertTo-Json -InputObject $Table -Depth 3) + "`r`n"), (New-Object System.Text.UTF8Encoding $false))
        Move-Item -LiteralPath $temp -Destination $path -Force
    }
    $script:SettingsCache = $null
}

function Set-HLSettingValue {
    <#
    .SYNOPSIS
        Changes one setting in settings.json. Returns Name, Value (as stored), Default and
        Changed ($false when the value is the default, so nothing is kept in the file).
    .DESCRIPTION
        The value may be the text a person typed ("50", "off", "stop"); it is turned into the
        setting's type and checked like a value read from the file. Throws a plain sentence,
        and writes nothing, for an unknown name, a wrong type, a value out of range, a folder
        that does not exist, or a settings file that cannot be read. Only values that differ from
        the default are kept. The caller asks the person first when the change is weaker.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'The caller (setup\Set-HaltLaunchSettings.ps1) asks first when a change makes a check weaker.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [AllowNull()]
        [object]$Value
    )

    $definition = @(Get-HLSettingDefinition | Where-Object { $_.Name -ieq $Name.Trim() }) | Select-Object -First 1
    if ($null -eq $definition) {
        $shown = ConvertTo-HLSafeText -Text $Name -MaxLength 60 -SingleLine
        throw "'$shown' is not a HaltLaunch setting."
    }
    $converted = ConvertTo-HLSettingValue -Definition $definition -Value $Value
    $check = Test-HLSettingValue -Definition $definition -Value $converted
    if (-not $check.Ok) {
        throw "$($definition.Name): '$(ConvertTo-HLSafeText -Text (Format-HLSettingValue -Value $converted) -MaxLength 60 -SingleLine)' is not allowed. It must be $(Get-HLSettingAllowedText -Definition $definition)."
    }

    $table = Read-HLSettingFileForWrite
    $isDefault = if ($check.Value -is [string]) { $check.Value -ceq [string]$definition.Default } else { $check.Value -eq $definition.Default }
    if ($isDefault) { $table.Remove($definition.Name) } else { $table[$definition.Name] = $check.Value }

    # Two numbers that depend on each other are checked together; the pair is never written.
    $perScan = if ($table.Contains('VirusTotalPerScan')) { $table['VirusTotalPerScan'] } else { (Get-HLSettingDefinition -Name VirusTotalPerScan).Default }
    $perDay = if ($table.Contains('VirusTotalPerDay')) { $table['VirusTotalPerDay'] } else { (Get-HLSettingDefinition -Name VirusTotalPerDay).Default }
    if ([long]$perScan -gt [long]$perDay) {
        throw "VirusTotalPerScan ($perScan) may not be higher than VirusTotalPerDay ($perDay). Nothing was changed."
    }

    Save-HLSettingTable -Table $table
    [pscustomobject]@{ Name = $definition.Name; Value = $check.Value; Default = $definition.Default; Changed = (-not $isDefault) }
}

function Test-HLSettingWeakerThanNow {
    <#
    .SYNOPSIS
        Is the new value weaker than the default AND not a step back towards stricter from a
        value that is already weaker? (Going from 20 to 30 when the default is 50 is still below
        the default, but it makes nothing weaker than it is now, so it needs no question.)
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Definition,

        [AllowNull()]
        [object]$Now,

        [AllowNull()]
        [object]$New
    )

    if (-not (Test-HLSettingWeaker -Definition $Definition -Value $New)) { return $false }
    if (Test-HLSettingWeaker -Definition $Definition -Value $Now) {
        if ($Definition.Weaker -ceq 'lower' -and [long]$New -gt [long]$Now) { return $false }
        if ($Definition.Weaker -ceq 'higher' -and [long]$New -lt [long]$Now) { return $false }
    }
    $true
}

function Get-HLSettingChangePlan {
    <#
    .SYNOPSIS
        What a change to one setting would do, decided in one place and written nowhere. The
        settings script and the app both call it, then (after a Yes when GivesUp is not empty)
        Set-HLSettingValue.
    .DESCRIPTION
        Returns Ok, Problem (a plain sentence when not Ok), Name (as the file spells it), Definition,
        Now (the value in force), Value (the typed text turned into the setting's type; $null
        when not Ok), Same (the value is the one in force), Weaker (weaker than the value in
        force), GivesUp (not empty: ask first, and this is what is given up) and Notes (objects
        with Kind 'Note' or 'Warning' and Text: the ReportFolder and MailServer notes and the
        port 465 warning). It writes nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [AllowNull()]
        [AllowEmptyString()]
        [string]$Text
    )

    $plan = [ordered]@{
        Ok = $false; Problem = ''; Name = $Name; Definition = $null; Now = $null; Value = $null
        Same = $false; Weaker = $false; GivesUp = ''; Notes = @()
    }
    $definition = @(Get-HLSettingDefinition | Where-Object { $_.Name -ieq $Name.Trim() }) | Select-Object -First 1
    if ($null -eq $definition) {
        $shown = ConvertTo-HLSafeText -Text $Name -MaxLength 60 -SingleLine
        $plan.Problem = "'$shown' is not a HaltLaunch setting."
        return [pscustomobject]$plan
    }
    $plan.Name = $definition.Name
    $plan.Definition = $definition
    $plan.Now = Get-HLSetting -Name $definition.Name
    try {
        $converted = ConvertTo-HLSettingValue -Definition $definition -Value $Text
        $check = Test-HLSettingValue -Definition $definition -Value $converted
        if (-not $check.Ok) {
            $plan.Problem = "$($definition.Name): '$(ConvertTo-HLSafeText -Text (Format-HLSettingValue -Value $converted) -MaxLength 60 -SingleLine)' is not allowed. It must be $(Get-HLSettingAllowedText -Definition $definition)."
            return [pscustomobject]$plan
        }
    }
    catch {
        $plan.Problem = $_.Exception.Message
        return [pscustomobject]$plan
    }
    $plan.Ok = $true
    $plan.Value = $check.Value
    $plan.Same = if ($check.Value -is [string]) { $check.Value -ceq [string]$plan.Now } else { $check.Value -eq $plan.Now }
    if ($plan.Same) { return [pscustomobject]$plan }

    $notes = New-Object System.Collections.Generic.List[object]
    $risky = $false
    $givesUp = ''
    if ($definition.Name -eq 'ReportFolder') {
        $notes.Add([pscustomobject]@{ Kind = 'Note'; Text = 'new reports go to the new folder. Old reports stay where they are and are no longer shown by the dashboard, the weekly review or the app.' })
    }
    if ($definition.Name -eq 'MailServer') {
        $notes.Add([pscustomobject]@{ Kind = 'Note'; Text = 'the mail password is remembered together with the server it was entered for. After this change the mail password must be entered again for the new server (.\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword). No alert email is sent until then.' })
    }
    if ($definition.Name -eq 'MailPort' -and [int]$check.Value -eq 465) {
        $notes.Add([pscustomobject]@{ Kind = 'Warning'; Text = 'Port 465 will not work: HaltLaunch starts TLS after it connects (the usual port is 587). Port 465 expects TLS from the first byte (implicit TLS), so alert emails would fail.' })
        $risky = $true
        $givesUp = 'Alert emails would stop working until the port is changed back.'
    }
    if (Test-HLSettingWeakerThanNow -Definition $definition -Now $plan.Now -New $check.Value) {
        $plan.Weaker = $true
        $risky = $true
        $givesUp = Get-HLSettingGivesUpText -Definition $definition
    }
    if ($risky) { $plan.GivesUp = $givesUp }
    $plan.Notes = $notes.ToArray()
    [pscustomobject]$plan
}

function Remove-HLSettingValue {
    <#
    .SYNOPSIS
        Puts one setting back to its default (removes it from settings.json), or every setting
        with -All (removes the file). Returns $true when something was removed. "Weaker" is measured against
        the default, so going back to it is never a weaker setting and needs no question.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Going back to the defaults only makes checks stricter or the same; the caller says what it did.')]
    [CmdletBinding(DefaultParameterSetName = 'One')]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'One')]
        [string]$Name,

        [Parameter(Mandatory = $true, ParameterSetName = 'All')]
        [switch]$All
    )

    if ($All) {
        $path = Get-HLSettingPath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
        Remove-Item -LiteralPath $path -Force
        $script:SettingsCache = $null
        return $true
    }

    $definition = @(Get-HLSettingDefinition | Where-Object { $_.Name -ieq $Name.Trim() }) | Select-Object -First 1
    if ($null -eq $definition) {
        $shown = ConvertTo-HLSafeText -Text $Name -MaxLength 60 -SingleLine
        throw "'$shown' is not a HaltLaunch setting."
    }
    $table = Read-HLSettingFileForWrite
    if (-not $table.Contains($definition.Name)) { return $false }
    $table.Remove($definition.Name)
    Save-HLSettingTable -Table $table
    return $true
}

function Get-HLSettingGivesUpText {
    <#
    .SYNOPSIS
        One or two plain sentences saying what a weaker value gives up, for the question the
        settings script asks before it writes one.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Definition
    )

    $special = @{
        OllamaCheck          = 'HaltLaunch stops checking whether Ollama can be reached from the network, so an exposed Ollama would go unnoticed.'
        PackageCooldownHours = 'A brand-new package version is no longer flagged as too new, and new versions are where most attacks on installs happen.'
        AlertEmailLevel      = 'Fewer results send you an alert email, so a CAUTION result may only be seen when you look.'
        DesktopNotices       = 'Desktop notices are not shown, so you only learn of a problem when you open a report.'
        WatchFolder          = 'The download watcher looks at a different folder, so downloads in the usual folder are no longer checked.'
        CodeFolder           = 'Checks that look in your code folder look in a different one, so projects in the usual folder are no longer looked at.'
        MailServer           = 'Alert emails go through another server, and the stored mail password is not sent there until you enter it again, so no alert emails are sent until then.'
        OllamaPort           = 'The Ollama check looks at a different port, so Ollama listening on the usual port would no longer be checked.'
        OverrideDays         = 'An override of a STOP finding lasts longer before it runs out by itself.'
        SandboxDays          = 'Sandbox mode lasts longer before it turns itself off.'
        OverdueDays          = 'A check can go unrun for longer before HaltLaunch calls it overdue.'
        VirusTotalPerScan    = 'Fewer files are looked up on VirusTotal in one scan, and the rest are shown as not checked.'
        VirusTotalPerDay     = 'Fewer files are looked up on VirusTotal each day, and the rest are shown as not checked.'
        WeeklyReviewDays     = 'The weekly review looks back fewer days, so older events are not read.'
        AntivirusName        = 'HaltLaunch names a different antivirus in its advice.'
        AntivirusScan        = 'No antivirus is asked about a file you check, so known malware is only caught by the other checks.'
        UpdateCheck          = 'HaltLaunch no longer asks GitHub once a day whether a newer version exists, so you only learn of an update when you run check-update or look at the releases page.'
    }
    if ($special.ContainsKey($Definition.Name)) { return $special[$Definition.Name] }
    'This check looks at less than before, so a problem could go unseen. Whatever it does not look at is shown as NOT CHECKED, and every result says the setting was changed.'
}
