# The task catalog and how a filled-in screen becomes a function call.
# A call is always a function name plus a parameter table that is splatted. Nothing typed
# by the user is ever made part of a command line or run as code.

function Get-HLATaskCatalog {
    <#
    .SYNOPSIS
        Every task the app can run, read from Data\tasks.psd1, with every property filled in.
        A task that names an add-on (Needs) the add-on catalog does not have is an error.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Path = (Join-Path -Path $script:AppRoot -ChildPath 'Data\tasks.psd1')
    )

    $data = Import-PowerShellDataFile -LiteralPath $Path
    $known = @(Get-HLAAddonRecord | ForEach-Object { [string]$_.id })
    foreach ($task in @($data.Tasks)) {
        $needs = @(@($task['Needs']) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        # When the add-on catalog cannot be read there is nothing to compare with; the banner then shows nothing.
        if ($known.Count -gt 0) {
            foreach ($need in $needs) {
                if ($known -notcontains $need) { throw "The task '$($task['Id'])' needs the add-on '$need', which is not in the add-on catalog." }
            }
        }
        $inputs = @(
            foreach ($in in @($task['Inputs'] | Where-Object { $null -ne $_ })) {
                $choices = @(
                    foreach ($choice in @($in['Choices'] | Where-Object { $null -ne $_ })) {
                        [pscustomobject]@{
                            Value      = [string]$choice['Value']
                            Label      = [string]$choice['Label']
                            Parameters = $(if ($choice['Parameters']) { $choice['Parameters'] } else { @{} })
                        }
                    }
                )
                [pscustomobject]@{
                    Name      = [string]$in['Name']
                    Label     = [string]$in['Label']
                    Help      = [string]$in['Help']
                    Kind      = [string]$in['Kind']
                    Parameter = [string]$in['Parameter']
                    Required  = [bool]$in['Required']
                    Default   = $in['Default']
                    DefaultSetting = [string]$in['DefaultSetting']
                    Min       = $in['Min']
                    Max       = $in['Max']
                    Choices   = $choices
                    When      = [string]$in['When']
                    Suggest   = [string]$in['Suggest']
                }
            }
        )
        [pscustomobject]@{
            Id          = [string]$task['Id']
            Screen      = [string]$task['Screen']
            Title       = [string]$task['Title']
            Description = [string]$task['Description']
            Function    = [string]$task['Function']
            LocalOnly   = [bool]$task['LocalOnly']
            Needs       = $needs
            Coverage    = $(if ($task['Coverage']) { [string]$task['Coverage'] } else { [string]$task['Id'] })
            # The systems the task is for (empty = all of them). The console menu leaves out a task that is not for this one.
            Systems     = @(@($task['Systems']) | Where-Object { $_ } | ForEach-Object { [string]$_ })
            Fixed       = $(if ($task['Fixed']) { $task['Fixed'] } else { @{} })
            Inputs      = $inputs
        }
    }
}

function Get-HLASettingNumber {
    <#
    .SYNOPSIS
        The whole number a HaltLaunch setting has now (the value in force), or $null when it cannot be read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Name
    )

    try {
        $module = Get-Module -Name HaltLaunch
        if ($null -eq $module) { return $null }
        $value = & $module { param($n) Get-HLSetting -Name $n } $Name
        if ($value -is [int] -or $value -is [long]) { return [int]$value }
    }
    catch { Write-Verbose "The setting $Name could not be read: $($_.Exception.Message)" }
    $null
}

function Test-HLAInputActive {
    <#
    .SYNOPSIS
        Does this field count, given what the other fields say? (Its "When" rule.)
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$TaskInput,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [hashtable]$Values
    )

    if (-not $TaskInput.When) { return $true }
    $name, $wanted = $TaskInput.When -split '=', 2
    return ([string]$Values[$name] -eq $wanted)
}

function ConvertTo-HLATaskCall {
    <#
    .SYNOPSIS
        Turns the values of a task's fields into the function to call and its parameters.
    .OUTPUTS
        Object with TaskId, Function and Parameters (a hashtable to splat).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task,
        [AllowEmptyCollection()] [hashtable]$Values = @{}
    )

    $parameters = @{}
    foreach ($key in $Task.Fixed.Keys) { $parameters[$key] = $Task.Fixed[$key] }

    foreach ($in in $Task.Inputs) {
        if (-not (Test-HLAInputActive -TaskInput $in -Values $Values)) { continue }
        $raw = $Values[$in.Name]
        switch ($in.Kind) {
            'Switch' {
                if ($raw -is [bool] -and $raw) { $parameters[$in.Parameter] = $true }
            }
            'Choice' {
                $choice = $in.Choices | Where-Object { $_.Value -eq [string]$raw } | Select-Object -First 1
                if ($null -eq $choice) {
                    if ($in.Required) { throw "$($in.Label) is needed." }
                    continue
                }
                foreach ($key in $choice.Parameters.Keys) { $parameters[$key] = $choice.Parameters[$key] }
            }
            'Number' {
                $text = ([string]$raw).Trim()
                if (-not $text) {
                    if ($in.Required) { throw "$($in.Label) is needed." }
                    continue
                }
                $number = 0
                if (-not [int]::TryParse($text, [ref]$number)) { throw "$($in.Label) must be a whole number." }
                if ($null -ne $in.Min -and $number -lt $in.Min) { throw "$($in.Label) must be at least $($in.Min)." }
                if ($null -ne $in.Max -and $number -gt $in.Max) { throw "$($in.Label) must be at most $($in.Max)." }
                # A box left at the setting it follows is not passed: the command reads that setting itself.
                if ($in.DefaultSetting -and $number -eq (Get-HLASettingNumber -Name $in.DefaultSetting)) { continue }
                $parameters[$in.Parameter] = $number
            }
            default {
                # Text, Folder, File: one line of plain text, passed on exactly as typed.
                $text = ([string]$raw).Trim()
                if ($text -match '[\r\n]') { throw "$($in.Label) must be one line." }
                if (-not $text) {
                    if ($in.Required) { throw "$($in.Label) is needed." }
                    continue
                }
                $parameters[$in.Parameter] = $text
            }
        }
    }

    $command = Get-Command -Name $Task.Function -CommandType Function -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $command -and $command.Parameters.ContainsKey('PassThru')) { $parameters['PassThru'] = $true }

    [pscustomobject]@{
        TaskId     = $Task.Id
        Function   = $Task.Function
        Parameters = $parameters
    }
}

function Get-HLAFindingAction {
    <#
    .SYNOPSIS
        What the result view may offer for a finding: 'Accept' for an amber finding with an
        id, 'Unaccept' for an accepted one, '' otherwise or when the task cannot accept.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task,
        [Parameter(Mandatory = $true)] $Finding
    )

    $command = Get-Command -Name $Task.Function -CommandType Function -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $command) { return '' }
    $canAccept = $command.Parameters.ContainsKey('Accept') -and $command.Parameters.ContainsKey('Unaccept')
    $canOverride = $command.Parameters.ContainsKey('Override') -and $command.Parameters.ContainsKey('Reason') -and $command.Parameters.ContainsKey('RemoveOverride')
    if (-not $canAccept -and -not $canOverride) { return '' }
    $id = $Finding.PSObject.Properties['Id']
    if ($null -eq $id -or [string]::IsNullOrWhiteSpace([string]$id.Value)) { return '' }
    switch ([string]$Finding.Severity) {
        'Amber' { if ($canAccept) { return 'Accept' } return '' }
        'Accepted' { if ($canAccept) { return 'Unaccept' } return '' }
        'Red' {
            # Only a STOP finding that is tied to one piece of content, and is not known malware. The
            # command checks all of this again before it stores anything.
            if (-not $canOverride) { return '' }
            $malware = $Finding.PSObject.Properties['KnownMalware']
            if ($null -ne $malware -and [bool]$malware.Value) { return '' }
            $print = $Finding.PSObject.Properties['Fingerprint']
            if ($null -eq $print -or [string]::IsNullOrWhiteSpace([string]$print.Value) -or [string]$print.Value -eq 'unreadable') { return '' }
            return 'Override'
        }
        'Overridden' { if ($canOverride) { return 'RemoveOverride' } return '' }
        default { return '' }
    }
}

function ConvertTo-HLAFindingActionCall {
    <#
    .SYNOPSIS
        The call that accepts a finding (with the user's reason) or stops accepting it. The
        command decides whether the finding may be accepted at all.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task,
        [Parameter(Mandatory = $true)] $Finding,
        [Parameter(Mandatory = $true)] [ValidateSet('Accept', 'Unaccept', 'Override', 'RemoveOverride')] [string]$Action,
        [AllowEmptyString()] [string]$Reason = '',
        # The call that made the result (Override and RemoveOverride repeat it).
        [pscustomobject]$Call
    )

    if ($Action -in 'Override', 'RemoveOverride') {
        if ($null -eq $Call -or [string]$Call.Function -ne [string]$Task.Function) { throw 'There is no earlier run of this task to repeat, so run it again first.' }
        $parameters = @{}
        foreach ($key in $Call.Parameters.Keys) { $parameters[$key] = $Call.Parameters[$key] }
        # What the earlier call asked of the command about findings is not repeated.
        foreach ($key in 'Accept', 'Unaccept', 'Reason', 'Override', 'RemoveOverride') { $parameters.Remove($key) }
        # Overriding a finding and installing are two separate decisions: the repeated call never installs.
        $dropped = New-Object System.Collections.Generic.List[string]
        foreach ($key in @($parameters.Keys)) {
            if ($key -like 'Install*') { $dropped.Add([string]$key); $parameters.Remove($key) }
        }
        if ($dropped -contains 'Install') { $parameters.Remove('Venv') }
        $parameters['PassThru'] = $true
        if ($Action -eq 'Override') {
            $text = $Reason.Trim()
            if (-not $text) { throw 'A reason is needed.' }
            if ($text -match '[\r\n]') { throw 'The reason must be one line.' }
            $parameters['Override'] = [string]$Finding.Id
            $parameters['Reason'] = $text
        }
        else { $parameters['RemoveOverride'] = [string]$Finding.Id }
        $note = ''
        if ($dropped.Count -gt 0) {
            $note = "The earlier run was set to install ($($dropped -join ', ')). This run will not install anything: overriding a finding and installing are two separate decisions. Run the check again with the install step if you still want it."
        }
        return [pscustomobject]@{ TaskId = $Task.Id; Function = $Task.Function; Parameters = $parameters; Note = $note }
    }

    $parameters = @{ PassThru = $true }
    if ($Action -eq 'Accept') {
        $text = $Reason.Trim()
        if (-not $text) { throw 'A reason is needed.' }
        if ($text -match '[\r\n]') { throw 'The reason must be one line.' }
        $parameters['Accept'] = [string]$Finding.Id
        $parameters['Reason'] = $text
    }
    else {
        $parameters['Unaccept'] = [string]$Finding.Id
    }
    [pscustomobject]@{ TaskId = $Task.Id; Function = $Task.Function; Parameters = $parameters; Note = '' }
}
