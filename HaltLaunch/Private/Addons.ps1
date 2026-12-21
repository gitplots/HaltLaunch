# Add-ons: the catalog (Data\addons.json), "is it set up on this PC?", and the rule that decides
# which checks count. An add-on is IN FORCE (its checks behave exactly as they always did) when
# its own part is found, a trace of it is found, it was turned on, or HaltLaunch has seen it work.
# It is "not set up" only when none of those is true.

$script:AddonCatalogCache = $null

function Get-HLAddon {
    <#
    .SYNOPSIS
        The add-on catalog (HaltLaunch\Data\addons.json), with the pinned versions from
        prerequisites.json filled in as installs.version. One entry with -Id, else all of them
        in catalog order.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Id
    )

    # One catalog per system: an add-on can say something else on Linux and macOS (its "unix" part),
    # and an add-on can be for some systems only (its "systems" part).
    $platform = Get-HLPlatform
    if ($null -eq $script:AddonCatalogCache) { $script:AddonCatalogCache = @{} }
    if (-not $script:AddonCatalogCache.ContainsKey($platform)) {
        $raw = Get-Content -Raw -LiteralPath (Join-Path $script:ModuleRoot 'Data\addons.json') -Encoding UTF8
        $catalog = @(foreach ($entry in @((ConvertFrom-HLJson -InputObject $raw).addons)) {
                $systems = $entry.PSObject.Properties['systems']
                if ($null -ne $systems -and @($systems.Value) -notcontains $platform) { continue }
                $unix = $entry.PSObject.Properties['unix']
                if ($null -ne $unix -and $platform -ne 'Windows') {
                    foreach ($property in $unix.Value.PSObject.Properties) { $entry | Add-Member -NotePropertyName $property.Name -NotePropertyValue $property.Value -Force }
                }
                foreach ($name in 'unix', 'systems') { if ($null -ne $entry.PSObject.Properties[$name]) { $entry.PSObject.Properties.Remove($name) } }
                $entry
            })
        $pins = $null
        foreach ($addon in $catalog) {
            if ($null -eq $addon.installs) { continue }
            if ($null -eq $pins) { $pins = Get-HLPinnedVersion }
            $pin = $pins.PSObject.Properties[[string]$addon.installs.pin]
            $version = ''
            if ($null -ne $pin) {
                $version = (@($pin.Value) | ForEach-Object {
                        $v = [string]$_.version
                        if ($_.PSObject.Properties['name']) { "$($_.name) $v" } else { $v }
                    }) -join ', '
            }
            $addon.installs | Add-Member -NotePropertyName version -NotePropertyValue $version -Force
        }
        $script:AddonCatalogCache[$platform] = $catalog
    }
    if ($Id) {
        $found = @($script:AddonCatalogCache[$platform] | Where-Object { $_.id -eq $Id })
        if ($found.Count -eq 0) { throw "Unknown add-on '$Id'." }
        return $found[0]
    }
    $script:AddonCatalogCache[$platform]
}

function Test-HLAddonAssumeComplete {
    <#
    .SYNOPSIS
        $true only inside a test run (the environment variable HALTLAUNCH_TEST_ADDONS is
        'all-complete' AND the Pester module is loaded): every add-on then probes as complete, so
        the tests written for a fully set-up PC see what they always saw. Complete means every
        check stays in force, so this can only make a result stricter, never looser.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($env:HALTLAUNCH_TEST_ADDONS -cne 'all-complete') { return $false }
    return ($null -ne (Get-Module -Name Pester))
}

function Test-HLCommandFound {
    <#
    .SYNOPSIS
        $true when a program of that name is on PATH.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $null -ne (Get-Command -Name $Name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1)
}

function Get-HLSafeChainHome {
    <#
    .SYNOPSIS
        Safe Chain's own folder, %USERPROFILE%\.safe-chain.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-HLHomePath -ChildPath '.safe-chain'
}

function Get-HLHaltLaunchTaskCount {
    <#
    .SYNOPSIS
        How many scheduled tasks are registered under \HaltLaunch\ (0 when none or when they cannot be listed).
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param()

    # Linux and macOS: the files of this account's own background tasks that are there.
    if (-not (Test-HLWindows)) {
        try { return @(Get-HLUserTaskState | Where-Object { $_.State -ne 'missing' }).Count } catch { return 0 }
    }
    try { @(Get-ScheduledTask -TaskPath '\HaltLaunch\*' -ErrorAction Stop).Count }
    catch { 0 }
}

function Get-HLHyperVGroupState {
    <#
    .SYNOPSIS
        Does the Hyper-V Administrators group (S-1-5-32-578) exist, and is it in this sign-in's token?
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $sid = 'S-1-5-32-578'
    $exists = $false
    try { $null = Get-LocalGroup -SID $sid -ErrorAction Stop; $exists = $true }
    catch { Write-Verbose "The Hyper-V Administrators group was not found: $($_.Exception.Message)" }
    $inToken = $false
    try {
        $inToken = @([Security.Principal.WindowsIdentity]::GetCurrent().Groups | Where-Object { $_.Value -eq $sid }).Count -gt 0
    }
    catch { Write-Verbose "This sign-in's groups could not be read: $($_.Exception.Message)" }
    [pscustomobject]@{ Exists = $exists; InToken = $inToken }
}

function Get-HLAddonProbe {
    <#
    .SYNOPSIS
        The only place that looks at the PC to see whether an add-on is set up. Cheap: no
        docker call, no network. Returns Complete (its own part is all there), Trace (some of it
        is there: a half install) and Missing (plain sentences about what was not found).
        A prerequisite (Node.js, Python) is never a trace.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id
    )

    if (Test-HLAddonAssumeComplete) {
        return [pscustomobject]@{ Complete = $true; Trace = $true; Missing = @() }
    }

    $missing = New-Object System.Collections.Generic.List[string]
    $complete = $false
    $trace = $false
    switch ($Id) {
        'basic' { $complete = $true }
        'known-problem-lookups' {
            $complete = -not [string]::IsNullOrEmpty([string](Get-HLOsvScannerPath))
            if (-not $complete) { $missing.Add('OSV-Scanner is not installed.') }
            $trace = $complete
        }
        'package-protection' {
            $complete = -not [string]::IsNullOrEmpty([string](Get-HLSafeChainPath))
            if (-not $complete) { $missing.Add('Aikido Safe Chain is not installed.') }
            if (Test-Path -LiteralPath (Get-HLSafeChainHome)) { $trace = $true }
            if (-not $trace) {
                $files = Get-HLShellStartupFile
                foreach ($file in @($files.PowerShell, $files.GitBash)) {
                    if (-not $file -or -not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
                    try {
                        if ((Get-Content -LiteralPath $file -Raw -ErrorAction Stop) -match '\.safe-chain[\\/]+scripts[\\/]+init') { $trace = $true }
                    }
                    catch { Write-Verbose "Could not read ${file}: $($_.Exception.Message)" }
                }
            }
            if (-not $trace) {
                $settingsPath = Get-HLClaudeSettingsPath
                if (Test-Path -LiteralPath $settingsPath -PathType Leaf) {
                    try {
                        $settings = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $settingsPath -Raw -ErrorAction Stop)
                        if ($settings -is [System.Collections.IDictionary] -and @(Get-HLClaudeHookEntry -Settings $settings).Count -gt 0) { $trace = $true }
                    }
                    catch { Write-Verbose "Claude Code settings could not be read: $($_.Exception.Message)" }
                }
            }
            if ($complete) { $trace = $true }
        }
        'python-tools' {
            $audit = -not [string]::IsNullOrEmpty([string](Get-HLPipAuditPath))
            $scan = Test-Path -LiteralPath (Get-HLModelScanPath) -PathType Leaf
            $complete = $audit -and $scan
            if (-not $audit) { $missing.Add('pip-audit is not installed.') }
            if (-not $scan) { $missing.Add('ModelScan is not installed.') }
            $trace = $audit -or $scan -or (Test-Path -LiteralPath (Join-Path (Join-Path (Get-HLDataRoot) 'venv') 'pyvenv.cfg') -PathType Leaf)
        }
        'online-lookups' {
            $vt = Test-HLSecret -Name VirusTotalApiKey
            $socket = Test-HLSecret -Name SocketApiKey
            $complete = [bool]$vt
            if (-not $vt) { $missing.Add('No VirusTotal key is stored.') }
            $trace = [bool]$vt -or [bool]$socket
        }
        'email-alerts' {
            $mail = Get-HLAlertSetting
            $complete = (@($mail.Missing).Count -eq 0) -and [bool]$mail.ServerMatches
            foreach ($line in @($mail.Missing)) { $missing.Add("Not set yet: $line") }
            if (@($mail.Missing).Count -eq 0 -and -not $mail.ServerMatches) { $missing.Add('The stored mail password was entered for a different mail server.') }
            $trace = [bool]$mail.Sender -or [bool]$mail.Recipient -or [bool]$mail.HasPassword
        }
        'background-watching' {
            if (-not (Test-HLWindows)) {
                # Linux and macOS: this account's own background tasks. The admin audit is a separate choice.
                $tasks = @(Get-HLUserTaskState)
                $there = @($tasks | Where-Object { $_.State -ne 'missing' })
                $complete = ($tasks.Count -gt 0 -and $there.Count -eq $tasks.Count)
                if (-not $complete) { $missing.Add("$($tasks.Count - $there.Count) of the $($tasks.Count) background task file(s) are not in place.") }
                $trace = ($there.Count -gt 0)
                break
            }
            $audit = Get-HLAdminAuditPath
            $hasAudit = Test-Path -LiteralPath $audit -PathType Leaf
            $hasList = $null -ne (Get-HLAdminTaskList)
            $complete = $hasAudit -and $hasList
            if (-not $hasAudit) { $missing.Add('The weekly admin task has left no results.') }
            if (-not $hasList) { $missing.Add('The list of scheduled tasks that only SYSTEM can see is missing.') }
            $folder = Split-Path -Parent (Split-Path -Parent $audit)
            $trace = ($folder -and (Test-Path -LiteralPath $folder -PathType Container)) -or ((Get-HLHaltLaunchTaskCount) -gt 0)
        }
        'safe-box' {
            if (-not (Test-HLWindows)) {
                $complete = Test-HLCommandFound -Name 'docker'
                if (-not $complete) { $missing.Add('Docker was not found.') }
                $trace = $complete
                break
            }
            $complete = (Test-HLCommandFound -Name 'docker') -or (Test-Path -LiteralPath (Get-HLSandboxProgramPath) -PathType Leaf)
            if (-not $complete) { $missing.Add('Neither Docker nor Windows Sandbox was found.') }
            $trace = $complete
        }
        'clamav' {
            $program = -not [string]::IsNullOrEmpty([string](Get-HLClamAvProgram -Name clamscan))
            $definitions = [bool](Get-HLClamAvDefinition).Present
            $complete = $program -and $definitions
            if (-not $program) { $missing.Add('ClamAV is not installed. Get it from https://www.clamav.net/downloads or set this add-on up.') }
            if (-not $definitions) { $missing.Add('ClamAV has no virus definitions yet.') }
            $trace = $program -or (Test-Path -LiteralPath (Get-HLClamAvRoot))
        }
        'malware-patterns' {
            $program = -not [string]::IsNullOrEmpty([string](Get-HLReleaseToolProgram -Name YaraX))
            $rules = [bool](Get-HLYaraRuleInfo).Present
            $complete = $program -and $rules
            if (-not $program) { $missing.Add('YARA-X is not installed.') }
            if (-not $rules) { $missing.Add('The YARA Forge rule file is not there.') }
            $trace = $program -or (Test-Path -LiteralPath (Get-HLReleaseTool -Name YaraX).Folder) -or (Test-Path -LiteralPath (Get-HLYaraRuleFolder))
        }
        'program-abilities' {
            $complete = -not [string]::IsNullOrEmpty([string](Get-HLReleaseToolProgram -Name Capa))
            if (-not $complete) { $missing.Add('capa is not installed.') }
            $trace = $complete -or (Test-Path -LiteralPath (Get-HLReleaseTool -Name Capa).Folder)
        }
        'image-scan' {
            $program = -not [string]::IsNullOrEmpty([string](Get-HLReleaseToolProgram -Name Grype))
            $database = [bool](Test-HLGrypeDatabase)
            $complete = $program -and $database
            if (-not $program) { $missing.Add('Grype is not installed.') }
            if (-not $database) { $missing.Add('Grype has no vulnerability database yet.') }
            $trace = $program -or (Test-Path -LiteralPath (Get-HLReleaseTool -Name Grype).Folder) -or (Test-Path -LiteralPath (Get-HLGrypeDatabaseFolder))
        }
        'virtual-machines' {
            $group = Get-HLHyperVGroupState
            $complete = [bool]$group.Exists -and [bool]$group.InToken
            if (-not $group.Exists) { $missing.Add('The Hyper-V Administrators group was not found.') }
            elseif (-not $group.InToken) { $missing.Add('This sign-in is not in the Hyper-V Administrators group yet (sign out and in again).') }
            $trace = [bool]$group.Exists
        }
        default { throw "Unknown add-on '$Id'." }
    }
    [pscustomobject]@{ Complete = [bool]$complete; Trace = [bool]($trace -or $complete); Missing = $missing.ToArray() }
}

function Get-HLAddonStatePath {
    <#
    .SYNOPSIS
        addons.json in the per-user data folder: what the person turned on and what HaltLaunch has seen work.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'addons.json'
}

function Get-HLAddonChoice {
    <#
    .SYNOPSIS
        A hashtable: add-on id -> @{ turnedOn; seen }. A missing, unreadable or garbled file is
        "no record" (an empty table); it never throws and never stops a check.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $table = @{}
    try {
        $path = Get-HLAddonStatePath
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $table }
        $doc = Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-HLJson -ErrorAction Stop
        if ($doc -isnot [pscustomobject]) { return $table }
        foreach ($property in $doc.PSObject.Properties) {
            $entry = $property.Value
            if ($entry -isnot [pscustomobject]) { continue }
            $on = $entry.PSObject.Properties['turnedOn']
            $seen = $entry.PSObject.Properties['seen']
            $removed = $entry.PSObject.Properties['removed']
            $table[[string]$property.Name] = @{
                turnedOn = ($null -ne $on -and $on.Value -is [bool] -and $on.Value)
                seen     = ($null -ne $seen -and $seen.Value -is [bool] -and $seen.Value)
                removed  = ($null -ne $removed -and $removed.Value -is [bool] -and $removed.Value)
            }
        }
    }
    catch {
        Write-Verbose "The add-on record could not be read: $($_.Exception.Message)"
        return @{}
    }
    $table
}

function Save-HLAddonChoice {
    <#
    .SYNOPSIS
        Writes the table through a temp file. Returns $true when written, $false on any error.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Called only from Set-HLAddonChoice and Set-HLAddonSeen, which are the confirmed writers.')]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Table
    )

    $temp = $null
    try {
        $path = Get-HLAddonStatePath
        $folder = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop }
        $doc = [ordered]@{}
        foreach ($key in ($Table.Keys | Sort-Object)) {
            $entry = [ordered]@{ turnedOn = [bool]$Table[$key].turnedOn; seen = [bool]$Table[$key].seen }
            # Written only when true, so a file without it reads the same as before.
            if ($Table[$key].ContainsKey('removed') -and [bool]$Table[$key].removed) { $entry['removed'] = $true }
            $doc[$key] = $entry
        }
        $temp = "$path.$([guid]::NewGuid().ToString('N')).tmp"
        $json = $doc | ConvertTo-Json -Depth 4
        [IO.File]::WriteAllText($temp, $json, (New-Object System.Text.UTF8Encoding $false))
        Move-Item -LiteralPath $temp -Destination $path -Force -ErrorAction Stop
        return $true
    }
    catch {
        Write-Verbose "The add-on record could not be written: $($_.Exception.Message)"
        if ($temp -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
        return $false
    }
}

function Set-HLAddonChoice {
    <#
    .SYNOPSIS
        Records that the person turned an add-on on (-TurnedOn $true) or off (-TurnedOn $false,
        which also forgets that it was seen working). Returns $true when the record was written.
        Never throws.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [Parameter(Mandatory = $true)]
        [bool]$TurnedOn
    )

    if (@(Get-HLAddon | Where-Object { $_.id -eq $Id }).Count -eq 0) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Id, 'Record the add-on choice')) { return $false }
    $table = Get-HLAddonChoice
    if ($TurnedOn) {
        $seen = $table.ContainsKey($Id) -and $table[$Id].seen
        $table[$Id] = @{ turnedOn = $true; seen = [bool]$seen; removed = $false }
    }
    else {
        # An explicit removal: whatever is left of it afterwards does not bring it back (Get-HLAddonState).
        $table[$Id] = @{ turnedOn = $false; seen = $false; removed = $true }
    }
    Save-HLAddonChoice -Table $table
}

function Set-HLAddonSeen {
    <#
    .SYNOPSIS
        Records that HaltLaunch saw an add-on working on this account, so it stays in force if it
        later breaks. Returns $true when written. Never throws.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id
    )

    if (@(Get-HLAddon | Where-Object { $_.id -eq $Id }).Count -eq 0) { return $false }
    if (-not $PSCmdlet.ShouldProcess($Id, 'Record that the add-on was seen working')) { return $false }
    $table = Get-HLAddonChoice
    $on = $table.ContainsKey($Id) -and $table[$Id].turnedOn
    $table[$Id] = @{ turnedOn = [bool]$on; seen = $true; removed = $false }
    Save-HLAddonChoice -Table $table
}

function Get-HLAddonState {
    <#
    .SYNOPSIS
        Id, Name, State, InForce, Missing, NeedsMissing for each add-on (all, or the ids given).
        Ready = complete. NeedsAttention = not complete, and a trace was found or it was turned
        on or it was seen working. NotSetUp otherwise, and also when the person explicitly removed
        it (a trace that is left behind does not bring it back until they set it up again). InForce = State is not NotSetUp.
        A probe that throws is read as NeedsAttention (in force, so nothing is relaxed).
        NeedsMissing: the add-on's prerequisite (Node.js, Python, Docker) is not on this PC.
        Pure: writes nothing.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string[]]$Id
    )

    $choice = Get-HLAddonChoice
    $catalog = @(Get-HLAddon)
    if ($Id) { $catalog = @($Id | ForEach-Object { Get-HLAddon -Id $_ }) }
    foreach ($addon in $catalog) {
        $probe = $null
        $failed = $false
        try { $probe = Get-HLAddonProbe -Id $addon.id }
        catch {
            $failed = $true
            Write-Verbose "The $($addon.id) add-on could not be checked: $($_.Exception.Message)"
        }
        $record = if ($choice.ContainsKey($addon.id)) { $choice[$addon.id] } else { @{ turnedOn = $false; seen = $false; removed = $false } }
        $missing = @()
        if ($failed -or $null -eq $probe) {
            $state = 'NeedsAttention'
            $missing = @("The $($addon.name) add-on could not be checked.")
        }
        else {
            $missing = @($probe.Missing)
            if ($probe.Complete) { $state = 'Ready' }
            # Explicitly removed by the person: left-over traces do not bring it back until they set it up again.
            elseif ($record.ContainsKey('removed') -and [bool]$record.removed) { $state = 'NotSetUp' }
            elseif ($probe.Trace -or $record.turnedOn -or $record.seen) { $state = 'NeedsAttention' }
            else { $state = 'NotSetUp' }
        }
        $needsMissing = $false
        if ($null -ne $addon.needs -and $addon.needs.command) {
            try { $needsMissing = -not (Test-HLCommandFound -Name ([string]$addon.needs.command)) }
            catch { $needsMissing = $false }
        }
        [pscustomobject]@{
            Id           = [string]$addon.id
            Name         = [string]$addon.name
            State        = $state
            InForce      = ($state -ne 'NotSetUp')
            Missing      = $missing
            NeedsMissing = [bool]$needsMissing
        }
    }
}

function Get-HLAddonAdvice {
    <#
    .SYNOPSIS
        One sentence saying how to set an add-on up.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id
    )

    $addon = Get-HLAddon -Id $Id
    $line = Get-HLSetupCommandLine -Script 'Start-HaltLaunchSetup.ps1' -Arguments "-Addon $Id"
    "Set up the $($addon.name) add-on: open HaltLaunch > Set up, or run: $line (see $($addon.page))"
}

function Get-HLSetupCommandLine {
    <#
    .SYNOPSIS
        One line that runs a script of the setup folder from any PowerShell window:
        powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<full path>' <arguments>.
        The folder is the one this module was loaded from (never a fixed path). -Admin puts the
        sentence "In an ADMIN window you open yourself: " in front. Nothing is run.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Script,

        [string]$Arguments = '',

        [switch]$Admin
    )

    $name = if ($Script -match '\.ps1$') { $Script } else { "$Script.ps1" }
    if ($name -notmatch '^[A-Za-z0-9-]+\.ps1$') { throw "That is not a script of HaltLaunch's setup folder: $Script" }
    $path = Join-Path -Path (Join-Path -Path (Split-Path -Parent $script:ModuleRoot) -ChildPath 'setup') -ChildPath $name
    # Single quotes (an apostrophe in the path is doubled): a $ or ` in a folder name stays literal when pasted.
    # Windows: Windows PowerShell with scripts allowed for that one window. Elsewhere: PowerShell 7, which has no such block.
    $shell = if (Test-HLWindows) { 'powershell.exe -NoProfile -ExecutionPolicy RemoteSigned' } else { 'pwsh -NoProfile' }
    $line = "$shell -File '$($path.Replace("'", "''"))'"
    if ($Arguments) { $line += " $Arguments" }
    if ($Admin) { $line = 'In an ADMIN window you open yourself: ' + $line }
    $line
}

function Get-HLAdminTaskRepairAdvice {
    <#
    .SYNOPSIS
        The line that registers the Background watching tasks again (an administrator step; it lists
        what it will do and asks first). For a finding where the tasks exist but are old or broken.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    "Run the Background watching admin step again, which replaces the SYSTEM script with the current version and runs it once. $(Get-HLSetupCommandLine -Script 'Register-HaltLaunchTasks.ps1' -Admin)"
}

function Get-HLSafeChainRepairAdvice {
    <#
    .SYNOPSIS
        The line that repairs Safe Chain where it is installed but not working: -Install installs
        the pinned version again, -SetupShell switches it on in the shells again. It asks first.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [ValidateSet('Install', 'SetupShell')]
        [string]$Step = 'Install'
    )

    $arguments = if ($Step -eq 'SetupShell') { '-Only SafeChain -SetupShell' } else { '-Only SafeChain' }
    $what = if ($Step -eq 'SetupShell') { 'Switch it on again' } else { 'Install the pinned version again' }
    "${what}: $(Get-HLSetupCommandLine -Script 'Install-Prerequisites.ps1' -Arguments $arguments) (it shows the change and asks first)."
}

# ---- The coverage rule: one place decides which checks count -------------------------------

function Set-HLAddonNeed {
    <#
    .SYNOPSIS
        Marks a finding as one that exists only because an add-on is not set up (its tool or key
        is absent). The mark is the Addon property. Resolve-HLAddonFinding turns such a finding
        into a plain Info line while that add-on is not set up. Never put it on a "present but
        failed" finding, and a known-malware finding is never relaxed even if it is marked.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes an in-memory object only.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$Finding,

        [Parameter(Mandatory = $true)]
        [string]$Addon
    )

    process {
        $Finding | Add-Member -NotePropertyName Addon -NotePropertyValue $Addon -Force
        $Finding
    }
}

function Test-HLAddonInForce {
    <#
    .SYNOPSIS
        $true when the add-on's checks stay in force. Anything unexpected (an unknown id, a
        probe or state lookup that throws) reads as in force, so nothing is ever relaxed by mistake.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id
    )

    try {
        $state = @(Get-HLAddonState -Id $Id)
        if ($state.Count -eq 0 -or $null -eq $state[0]) { return $true }
        return [bool]$state[0].InForce
    }
    catch {
        Write-Verbose "The $Id add-on could not be checked, so it counts as in force: $($_.Exception.Message)"
        return $true
    }
}

function Resolve-HLAddonFinding {
    <#
    .SYNOPSIS
        The coverage rule. A finding marked with an add-on (Addon property), of severity Red, Gap,
        Amber or Info, that is not known malware, whose add-on is NotSetUp, becomes an Info line:
        Severity Info, WasSeverity (what it was), LeftOut $true, the title "Not part of this check
        (<name> is not set up): <old title>" and the add-on's set-up advice. A finding already
        LeftOut passes through, so this is safe to call twice. Overridden, Accepted and Green
        findings are never changed. The findings passed in are not modified: a changed finding is
        a copy, so the install questions can keep reading the original list.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings
    )

    $inForce = @{}
    foreach ($finding in @($Findings | Where-Object { $null -ne $_ })) {
        $id = Get-HLPropertyText $finding 'Addon'
        if (-not $id) { $finding; continue }
        if ((Get-HLPropertyText $finding 'LeftOut') -eq 'True') { $finding; continue }
        if ([string]$finding.Severity -notin @('Red', 'Gap', 'Amber', 'Info')) { $finding; continue }
        if ((Get-HLPropertyText $finding 'KnownMalware') -eq 'True') { $finding; continue }
        if (-not $inForce.ContainsKey($id)) { $inForce[$id] = Test-HLAddonInForce -Id $id }
        if ($inForce[$id]) { $finding; continue }

        $name = (Get-HLAddon -Id $id).name
        $copy = $finding.PSObject.Copy()
        $was = [string]$finding.Severity
        $copy | Add-Member -NotePropertyName WasSeverity -NotePropertyValue $was -Force
        $copy | Add-Member -NotePropertyName LeftOut -NotePropertyValue $true -Force
        $copy.Severity = 'Info'
        $copy.Title = "Not part of this check ($name is not set up): $([string]$finding.Title)"
        $copy | Add-Member -NotePropertyName Advice -NotePropertyValue (Get-HLAddonAdvice -Id $id) -Force
        $copy
    }
}

function Join-HLNameList {
    <#
    .SYNOPSIS
        "A", "A and B", "A, B and C".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()]
        [string[]]$Name
    )

    $names = @($Name)
    if ($names.Count -le 1) { return ($names -join '') }
    ($names[0..($names.Count - 2)] -join ', ') + ' and ' + $names[-1]
}

function Get-HLCoverageCommand {
    <#
    .SYNOPSIS
        The command itself and every command it runs inside itself (scan-system runs check-model, scan-repo,
        audit-extensions and audit-mcp; weekly-review runs lockdown-audit, the Security log read of post-run-check
        and scan-system). Lower case, no duplicates. Used to say before a run which add-ons the whole run depends on.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([string]$Command = '')

    $nested = @{
        'scan-system'   = @('check-model', 'scan-repo', 'audit-extensions', 'audit-mcp')
        'weekly-review' = @('lockdown-audit', 'post-run-check', 'scan-system')
    }
    $result = New-Object System.Collections.Generic.List[string]
    $queue = New-Object System.Collections.Generic.Queue[string]
    if ($Command) { $queue.Enqueue($Command.ToLowerInvariant()) }
    while ($queue.Count -gt 0) {
        $next = $queue.Dequeue()
        if ($result -contains $next) { continue }
        $result.Add($next)
        if ($nested.ContainsKey($next)) { foreach ($inner in $nested[$next]) { $queue.Enqueue($inner) } }
    }
    $result.ToArray()
}

function Test-HLRunningAsAdmin {
    <#
    .SYNOPSIS
        $true when this PowerShell window is running with administrator rights. Only reads; never asks for them.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try { return [bool](Test-HLElevated) }
    catch { return $false }
}

function Get-HLCoverage {
    <#
    .SYNOPSIS
        What a check will leave out, as plain words.
        Before a run (no -Findings): the add-ons that are not set up and have a catalog "checks"
        row for -Command. After a run (-Findings): the add-ons of the findings that were left out
        (and of accepted findings that depend on an add-on that is not set up).
        Returns IsBasic (the check leaves something out for certain), Addons (Id, Name, Adds,
        When), Notice and Short ('basic check'). -AddonState hands over states already read.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Command = '',

        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        # The add-on states, when the caller has just read them (the app does, once for a whole screen).
        # Used only before a run; without it the states are read here.
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$AddonState
    )

    $rows = New-Object System.Collections.Generic.List[object]
    $catalog = @(Get-HLAddon)
    if ($PSBoundParameters.ContainsKey('Findings')) {
        $ids = New-Object System.Collections.Generic.List[string]
        foreach ($finding in @($Findings | Where-Object { $null -ne $_ })) {
            $id = Get-HLPropertyText $finding 'Addon'
            if (-not $id -or $ids -contains $id) { continue }
            $left = ((Get-HLPropertyText $finding 'LeftOut') -eq 'True')
            $acceptedGone = ([string]$finding.Severity -eq 'Accepted' -and -not (Test-HLAddonInForce -Id $id))
            if ($left -or $acceptedGone) { $ids.Add($id) }
        }
        foreach ($addon in $catalog) {
            if ($ids -notcontains [string]$addon.id) { continue }
            $check = @($addon.checks | Where-Object { $Command -and $_.command -ieq $Command }) | Select-Object -First 1
            $adds = if ($null -ne $check) { [string]$check.adds } else { "the checks that need the $($addon.name) add-on" }
            $rows.Add([pscustomobject]@{ Id = [string]$addon.id; Name = [string]$addon.name; Adds = $adds; When = 'always' })
        }
    }
    else {
        $states = @{}
        try {
            $given = if ($PSBoundParameters.ContainsKey('AddonState')) { @($AddonState | Where-Object { $null -ne $_ }) } else { @(Get-HLAddonState) }
            foreach ($state in $given) { $states[[string]$state.Id] = $state }
        }
        catch { Write-Verbose "The add-ons could not be checked: $($_.Exception.Message)" }
        # A command that runs other checks inside itself depends on the add-ons of those checks too.
        $commands = @(Get-HLCoverageCommand -Command $Command)
        foreach ($addon in $catalog) {
            if (-not $states.ContainsKey([string]$addon.id) -or $states[[string]$addon.id].State -ne 'NotSetUp') { continue }
            foreach ($check in @($addon.checks | Where-Object { $commands -contains [string]$_.command })) {
                # Something an administrator window can read for itself is not left out when this window is one.
                if ($null -ne $check.PSObject.Properties['adminCanRead'] -and [bool]$check.adminCanRead -and (Test-HLRunningAsAdmin)) { continue }
                $plain = if ($null -ne $check.PSObject.Properties['plain']) { [string]$check.plain } else { '' }
                $rows.Add([pscustomobject]@{ Id = [string]$addon.id; Name = [string]$addon.name; Adds = [string]$check.adds; When = [string]$check.when; Plain = $plain })
            }
        }
    }

    $always = @($rows | Where-Object { $_.When -eq 'always' })
    $sometimes = @($rows | Where-Object { $_.When -ne 'always' })
    $notice = ''
    if ($always.Count -gt 0) {
        $notice = "BASIC CHECK - these add-ons are not set up: $((@($always | ForEach-Object { $_.Name }) | Select-Object -Unique) -join ', '). This check will NOT look at: $((@($always | ForEach-Object { $_.Adds }) | Select-Object -Unique) -join '; ')."
        if ($sometimes.Count -gt 0) {
            $notice += " If what you check has them, it will also NOT look at: $((@($sometimes | ForEach-Object { "$($_.Adds) ($($_.Name) add-on)" })) -join '; ')."
        }
    }
    elseif ($sometimes.Count -gt 0) {
        # Each row reads on its own: a row with a plain sentence (what simply will not happen) uses it; any other
        # row says what this run will not include, where it applies to what is being checked.
        $names = @($sometimes | ForEach-Object { $_.Name } | Select-Object -Unique)
        $verb = if ($names.Count -eq 1) { 'is' } else { 'are' }
        $plainRows = @($sometimes | Where-Object { $_.PSObject.Properties['Plain'] -and $_.Plain })
        $otherRows = @($sometimes | Where-Object { -not ($_.PSObject.Properties['Plain'] -and $_.Plain) })
        $parts = @()
        if ($otherRows.Count -gt 0) { $parts += "this run will NOT include, where it applies to what you check: $((@($otherRows | ForEach-Object { $_.Adds }) | Select-Object -Unique) -join '; ')" }
        if ($plainRows.Count -gt 0) { $parts += @($plainRows | ForEach-Object { $_.Plain } | Select-Object -Unique) }
        $notice = "NOTE - $(Join-HLNameList -Name $names) $verb not set up, so $($parts -join '; and ')."
    }
    [pscustomobject]@{
        IsBasic = ($always.Count -gt 0)
        Addons  = $rows.ToArray()
        Notice  = $notice
        Short   = 'basic check'
    }
}

function Get-HLCoverageFinding {
    <#
    .SYNOPSIS
        $null, or one Info finding (source Coverage, id basic-check, the notice as its title, the
        add-on ids in CoverageAddons) when the findings show that a check was left out.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory object only; changes nothing.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [string]$Command = ''
    )

    $coverage = Get-HLCoverage -Command $Command -Findings @($Findings)
    if (-not $coverage.IsBasic) { return $null }
    $finding = New-HLFinding -Severity Info -Source 'Coverage' -Id 'basic-check' -Title $coverage.Notice
    $finding | Add-Member -NotePropertyName CoverageAddons -NotePropertyValue @($coverage.Addons | ForEach-Object { $_.Id }) -Force
    $finding
}

function Write-HLCoverageNotice {
    <#
    .SYNOPSIS
        Says, as the first thing a command prints, what its check will leave out because an add-on
        is not set up (one yellow line, before any check runs). Prints nothing inside a nested run,
        and nothing when every add-on the command uses is in force. It also records, for each
        add-on of the command that is complete, that HaltLaunch saw it working (once; that record
        is the only write). It never throws and never slows a check.
    #>
    [CmdletBinding()]
    [OutputType([void])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Command,

        # Print nothing (the record of what was seen working is still made). Used when the person has
        # switched off the very checks the notice would announce (scan-repo -SkipOnline): they know.
        [switch]$NoNotice
    )

    if (Test-HLNestedRun) { return }
    try {
        $coverage = Get-HLCoverage -Command $Command
        if ($coverage.Notice -and -not $NoNotice) {
            $message = New-Object System.Management.Automation.HostInformationMessage
            $message.Message = ConvertTo-HLSafeText -Text ([string]$coverage.Notice) -MaxLength 2000 -SingleLine
            $message.ForegroundColor = [ConsoleColor]::Yellow
            Write-Information -MessageData $message -InformationAction Continue
        }
    }
    catch { Write-Verbose "The notice could not be worked out: $($_.Exception.Message)" }

    # What the test switch calls "set up" was not seen working, so it is never recorded.
    try {
        if (Test-HLAddonAssumeComplete) { return }
        $ids = @(Get-HLAddon | Where-Object { @($_.checks | Where-Object { $_.command -ieq $Command }).Count -gt 0 } | ForEach-Object { [string]$_.id })
        if ($ids.Count -eq 0) { return }
        $choice = Get-HLAddonChoice
        $pending = @($ids | Where-Object { -not ($choice.ContainsKey($_) -and $choice[$_].seen) })
        if ($pending.Count -eq 0) { return }
        foreach ($state in @(Get-HLAddonState -Id $pending)) {
            if ($state.State -eq 'Ready') { $null = Set-HLAddonSeen -Id ([string]$state.Id) }
        }
    }
    catch { Write-Verbose "The add-ons seen working could not be recorded: $($_.Exception.Message)" }
}
