Set-StrictMode -Version Latest

# baseline / post-run-check on Linux and macOS: the same lists Windows gives (services, scheduled
# jobs, startup items, accounts, administrators), read the way these systems keep them. Everything
# here only reads, as the signed-in user, and never asks for a password. What only an administrator
# can read (other accounts' scheduled jobs, the sudo rules) is left to the admin audit.
# A folder that is not there holds nothing. A folder or file that is there and cannot be read
# stops the list, so the snapshot marks that part "could not be read" and never saves it as empty.

function Get-HLUnixSnapshotPlace {
    <#
    .SYNOPSIS
        Where Linux or macOS keeps what the snapshot reads. One place, so a test can point it at
        a folder of its own.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    $profileFile = @(
        foreach ($name in '.profile', '.bash_profile', '.bash_login', '.bashrc', '.zshenv', '.zprofile', '.zshrc', '.zlogin', '.config/fish/config.fish') {
            Join-HLHomePath -ChildPath $name
        }
        '/etc/profile', '/etc/bash.bashrc', '/etc/zshenv', '/etc/zprofile', '/etc/zshrc', '/etc/environment'
    )
    if (Test-HLMacOS) {
        return @{
            SystemUnitFolder = @()
            UserUnitFolder   = @()
            EnabledFolder    = @()
            InitFolder       = @('/Library/StartupItems')
            LaunchFolder     = @('/Library/LaunchDaemons', '/Library/LaunchAgents', (Join-HLHomePath -ChildPath 'Library/LaunchAgents'))
            CronFile         = @('/etc/crontab')
            CronFolder       = @()
            CronScriptFolder = @('/etc/periodic/daily', '/etc/periodic/weekly', '/etc/periodic/monthly')
            AutostartFolder  = @()
            ProfileFile      = $profileFile
            ProfileFolder    = @()
            PasswdFile       = ''
            GroupFile        = ''
            AdminGroup       = @('admin')
        }
    }
    $systemUnit = New-Object System.Collections.Generic.List[string]
    foreach ($folder in '/etc/systemd/system', '/usr/local/lib/systemd/system', '/usr/lib/systemd/system') { $systemUnit.Add($folder) }
    # On most systems /lib is a link to /usr/lib; where it is a folder of its own it is read too.
    $lib = Get-Item -LiteralPath '/lib' -Force -ErrorAction SilentlyContinue
    if ($null -ne $lib -and -not ($lib.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { $systemUnit.Add('/lib/systemd/system') }
    $userUnit = @((Join-HLHomePath -ChildPath '.config/systemd/user'), '/etc/systemd/user', '/usr/lib/systemd/user')
    @{
        SystemUnitFolder = $systemUnit.ToArray()
        UserUnitFolder   = $userUnit
        # A unit is switched on by a link in a ".wants" or ".requires" folder under one of these.
        EnabledFolder    = @('/etc/systemd/system', (Join-HLHomePath -ChildPath '.config/systemd/user'), '/etc/systemd/user')
        InitFolder       = @('/etc/init.d')
        LaunchFolder     = @()
        CronFile         = @('/etc/crontab')
        CronFolder       = @('/etc/cron.d')
        CronScriptFolder = @('/etc/cron.hourly', '/etc/cron.daily', '/etc/cron.weekly', '/etc/cron.monthly')
        AutostartFolder  = @((Join-HLHomePath -ChildPath '.config/autostart'), '/etc/xdg/autostart')
        ProfileFile      = $profileFile
        ProfileFolder    = @('/etc/profile.d')
        PasswdFile       = '/etc/passwd'
        GroupFile        = '/etc/group'
        AdminGroup       = @('sudo', 'wheel', 'admin')
    }
}

function Get-HLUnixFolderFile {
    <#
    .SYNOPSIS
        The files directly in a folder (nothing for a folder that is not there). Throws when the
        folder is there and cannot be listed.
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileSystemInfo])]
    param(
        [AllowEmptyString()] [string]$Folder,
        [string]$Filter = '*'
    )

    if (-not $Folder -or -not (Test-Path -LiteralPath $Folder -PathType Container)) { return }
    # A link to a file is a file here; a folder (such as "multi-user.target.wants") is not.
    Get-ChildItem -LiteralPath $Folder -Filter $Filter -Force -ErrorAction Stop |
        Where-Object { -not $_.PSIsContainer -or -not (Test-Path -LiteralPath $_.FullName -PathType Container) } | Sort-Object Name
}

function Read-HLUnixTextLine {
    <#
    .SYNOPSIS
        The lines of a small text file, with a line that ends in "\" joined to the next. Nothing
        for a link that points nowhere (a switched-off systemd unit points at /dev/null).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
    $text = [System.IO.File]::ReadAllText($Path)
    $text = $text -replace "\\\r?\n", ' '
    @($text -split "\r?\n")
}

function Get-HLUnixUnitValue {
    <#
    .SYNOPSIS
        Every value of one setting in a systemd unit file ("ExecStart=..." can be there more than once).
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [AllowEmptyCollection()] [AllowNull()] [string[]]$Line,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    foreach ($one in @($Line | Where-Object { $null -ne $_ })) {
        if ($one -match ('^\s*' + [regex]::Escape($Name) + '\s*=\s*(.*?)\s*$') -and $Matches[1]) { $Matches[1] }
    }
}

function Get-HLUnixEnabledUnitName {
    <#
    .SYNOPSIS
        The names of the units that are switched on: the links in the ".wants" and ".requires" folders.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param(
        [AllowEmptyCollection()] [string[]]$Folder
    )

    $names = @{}
    foreach ($root in @($Folder | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) })) {
        foreach ($sub in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop | Where-Object { $_.Name -match '\.(wants|requires)$' })) {
            foreach ($link in @(Get-ChildItem -LiteralPath $sub.FullName -Force -ErrorAction Stop)) { $names[[string]$link.Name] = $true }
        }
    }
    $names
}

function Get-HLUnixUnit {
    <#
    .SYNOPSIS
        Every systemd unit file of one kind ('service' or 'timer') with what it runs, whether it
        is switched on, and the account it names.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('service', 'timer')] [string]$Kind,
        [Parameter(Mandatory = $true)] [hashtable]$Place
    )

    $enabled = Get-HLUnixEnabledUnitName -Folder @($Place.EnabledFolder)
    $system = @($Place.SystemUnitFolder)
    foreach ($folder in @($system + @($Place.UserUnitFolder))) {
        foreach ($file in @(Get-HLUnixFolderFile -Folder $folder -Filter "*.$Kind")) {
            $lines = @(Read-HLUnixTextLine -Path $file.FullName)
            $run = @(Get-HLUnixUnitValue -Line $lines -Name 'ExecStart' | ForEach-Object { $_ -replace '^[-@:+!]+', '' })
            $user = @(Get-HLUnixUnitValue -Line $lines -Name 'User') | Select-Object -Last 1
            [pscustomobject]@{
                Path    = [string]$file.FullName
                Name    = [string]$file.Name
                Run     = ($run -join ' ; ')
                Lines   = $lines
                Enabled = $enabled.ContainsKey([string]$file.Name)
                Account = $(if ($user) { [string]$user } elseif ($system -contains $folder) { 'root' } else { '' })
            }
        }
    }
}

function Get-HLUnixLaunchItem {
    <#
    .SYNOPSIS
        macOS: what one launchd file starts. The file is read with the system's own plutil, which
        only prints it. Throws when the file cannot be read, so the list is never quietly short.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $result = Invoke-HLNative -FilePath 'plutil' -ArgumentList @('-convert', 'json', '-o', '-', '--', $Path) -TimeoutSeconds 30
    $item = $null
    if ($result.ExitCode -eq 0 -and -not $result.TimedOut) {
        try { $item = ConvertFrom-HLJson -InputObject ([string]$result.StdOut) } catch { $item = $null }
    }
    if ($null -eq $item) {
        # A file with a date or raw data in it cannot be printed whole; its two start settings still can.
        $program = Invoke-HLNative -FilePath 'plutil' -ArgumentList @('-extract', 'Program', 'json', '-o', '-', '--', $Path) -TimeoutSeconds 30
        $arguments = Invoke-HLNative -FilePath 'plutil' -ArgumentList @('-extract', 'ProgramArguments', 'json', '-o', '-', '--', $Path) -TimeoutSeconds 30
        $words = @()
        if ($arguments.ExitCode -eq 0) { $words = @(ConvertFrom-HLJson -InputObject ([string]$arguments.StdOut) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
        $one = ''
        if ($program.ExitCode -eq 0) { $one = [string](ConvertFrom-HLJson -InputObject ([string]$program.StdOut)) }
        if (-not $one -and $words.Count -eq 0) { throw "The start-up file $Path could not be read." }
        return [pscustomobject]@{ Command = $(if ($words.Count -gt 0) { $words -join ' ' } else { $one }); Start = 'not known'; Account = '' }
    }
    $words = @(Get-HLJsonValue $item 'ProgramArguments' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $command = if ($words.Count -gt 0) { $words -join ' ' } else { [string](Get-HLJsonValue $item 'Program') }
    $start = if ([string](Get-HLJsonValue $item 'Disabled') -eq 'True') { 'switched off' }
    elseif ([string](Get-HLJsonValue $item 'RunAtLoad') -eq 'True') { 'at start' }
    else { 'when needed' }
    [pscustomobject]@{ Command = $command; Start = $start; Account = [string](Get-HLJsonValue $item 'UserName') }
}

function Get-HLUnixServiceRow {
    <#
    .SYNOPSIS
        Services: systemd service files and init scripts on Linux, launchd files on macOS.
        Apple's own files under /System are not listed: the system protects them from change.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $place = Get-HLUnixSnapshotPlace
    foreach ($unit in @(Get-HLUnixUnit -Kind service -Place $place)) {
        [pscustomobject]@{
            Key     = $unit.Path
            Name    = $unit.Name
            Command = $unit.Run
            Start   = $(if ($unit.Enabled) { 'switched on' } else { 'not switched on' })
            Account = $unit.Account
        }
    }
    foreach ($folder in @($place.InitFolder)) {
        foreach ($file in @(Get-HLUnixFolderFile -Folder $folder)) {
            [pscustomobject]@{ Key = [string]$file.FullName; Name = [string]$file.Name; Command = [string]$file.FullName; Start = 'start-up script'; Account = 'root' }
        }
    }
    foreach ($folder in @($place.LaunchFolder)) {
        foreach ($file in @(Get-HLUnixFolderFile -Folder $folder -Filter '*.plist')) {
            $item = Get-HLUnixLaunchItem -Path $file.FullName
            [pscustomobject]@{ Key = [string]$file.FullName; Name = [string]$file.Name; Command = $item.Command; Start = $item.Start; Account = $item.Account }
        }
    }
}

function ConvertFrom-HLCrontabLine {
    <#
    .SYNOPSIS
        One line of a cron table as Schedule, User and Command, or nothing for a comment, an
        empty line or a setting such as PATH=...
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [AllowNull()] [string]$Line,
        # The system-wide tables name the account between the times and the command.
        [switch]$HasUser
    )

    $text = ([string]$Line).Trim()
    if (-not $text -or $text.StartsWith('#') -or $text -match '^[A-Za-z_][A-Za-z0-9_]*\s*=') { return }
    $times = 5
    if ($text -match '^@[a-z]+\s') { $times = 1 }
    $parts = @($text -split '\s+', ($times + $(if ($HasUser) { 2 } else { 1 })))
    if ($parts.Count -lt ($times + $(if ($HasUser) { 2 } else { 1 }))) { return }
    [pscustomobject]@{
        Schedule = (@($parts[0..($times - 1)]) -join ' ')
        User     = $(if ($HasUser) { [string]$parts[$times] } else { '' })
        Command  = [string]$parts[-1]
    }
}

function Get-HLUnixOwnCrontab {
    <#
    .SYNOPSIS
        The signed-in account's own cron table, as lines. Nothing when there is none, or when
        this computer has no cron at all. Throws when cron is there and will not answer.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    try { $result = Invoke-HLNative -FilePath 'crontab' -ArgumentList @('-l') -TimeoutSeconds 30 }
    catch {
        if ($_.Exception.Message -like 'Program not found*') { return }
        throw
    }
    if ($result.TimedOut) { throw 'The cron table did not answer in time.' }
    if ($result.ExitCode -ne 0) {
        if ("$($result.StdErr)$($result.StdOut)" -match '(?i)no crontab for') { return }
        throw "The cron table could not be read (crontab -l ended with $($result.ExitCode))."
    }
    @([string]$result.StdOut -split "\r?\n")
}

function Get-HLUnixTaskRow {
    <#
    .SYNOPSIS
        Scheduled jobs: cron tables and cron script folders, and systemd timers on Linux. Other
        accounts' cron tables are readable by an administrator only, so they are not here.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $place = Get-HLUnixSnapshotPlace
    $seen = @{}
    $row = {
        param([string]$Source, [pscustomobject]$Entry)
        $key = "$Source|$($Entry.Command)"
        # The same command twice in one table: both are kept apart.
        $n = 1
        while ($seen.ContainsKey($key)) { $n++; $key = "$Source|$($Entry.Command)|$n" }
        $seen[$key] = $true
        [pscustomobject]@{ Key = $key; Name = (ConvertTo-HLShortText -Text $Entry.Command -Length 60); Command = $Entry.Command; Start = $Entry.Schedule; Account = $Entry.User }
    }

    foreach ($line in @(Get-HLUnixOwnCrontab)) {
        $entry = ConvertFrom-HLCrontabLine -Line $line
        if ($null -ne $entry) { & $row 'your cron table' $entry }
    }
    $tables = @(@($place.CronFile | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }) +
        @(foreach ($folder in @($place.CronFolder)) { Get-HLUnixFolderFile -Folder $folder | ForEach-Object { [string]$_.FullName } }))
    foreach ($table in $tables) {
        foreach ($line in @(Read-HLUnixTextLine -Path $table)) {
            $entry = ConvertFrom-HLCrontabLine -Line $line -HasUser
            if ($null -ne $entry) { & $row $table $entry }
        }
    }
    foreach ($folder in @($place.CronScriptFolder)) {
        foreach ($file in @(Get-HLUnixFolderFile -Folder $folder)) {
            if ($file.Name -eq '.placeholder') { continue }
            [pscustomobject]@{ Key = [string]$file.FullName; Name = [string]$file.Name; Command = [string]$file.FullName; Start = (Split-Path -Leaf $folder); Account = 'root' }
        }
    }

    $services = @{}
    $timers = @(Get-HLUnixUnit -Kind timer -Place $place)
    if ($timers.Count -gt 0) {
        foreach ($service in @(Get-HLUnixUnit -Kind service -Place $place)) { if (-not $services.ContainsKey($service.Name)) { $services[$service.Name] = $service } }
    }
    foreach ($timer in $timers) {
        $target = @(Get-HLUnixUnitValue -Line $timer.Lines -Name 'Unit') | Select-Object -Last 1
        if (-not $target) { $target = ($timer.Name -replace '\.timer$', '.service') }
        $when = @(foreach ($name in 'OnCalendar', 'OnBootSec', 'OnStartupSec', 'OnUnitActiveSec', 'OnUnitInactiveSec', 'OnActiveSec') {
                foreach ($value in @(Get-HLUnixUnitValue -Line $timer.Lines -Name $name)) { "$name=$value" }
            })
        $service = if ($services.ContainsKey([string]$target)) { $services[[string]$target] } else { $null }
        [pscustomobject]@{
            Key     = $timer.Path
            Name    = $timer.Name
            Command = $(if ($null -ne $service -and $service.Run) { $service.Run } else { "starts $target" })
            Start   = (@($when) + @($(if ($timer.Enabled) { 'switched on' } else { 'not switched on' }))) -join ', '
            Account = $(if ($null -ne $service) { $service.Account } else { $timer.Account })
        }
    }
}

function Get-HLUnixStartupRow {
    <#
    .SYNOPSIS
        What runs when you sign in: the desktop's autostart files, and the shell's start-up
        files (listed with a fingerprint of their text, so a change to one shows up).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $place = Get-HLUnixSnapshotPlace
    foreach ($folder in @($place.AutostartFolder)) {
        foreach ($file in @(Get-HLUnixFolderFile -Folder $folder -Filter '*.desktop')) {
            $lines = @(Read-HLUnixTextLine -Path $file.FullName)
            $run = @(Get-HLUnixUnitValue -Line $lines -Name 'Exec') | Select-Object -First 1
            $off = (@(Get-HLUnixUnitValue -Line $lines -Name 'Hidden') -contains 'true') -or (@(Get-HLUnixUnitValue -Line $lines -Name 'X-GNOME-Autostart-enabled') -contains 'false')
            [pscustomobject]@{ Key = [string]$file.FullName; Name = [string]$file.Name; Command = [string]$run; Start = $(if ($off) { 'autostart, switched off' } else { 'autostart' }); Account = '' }
        }
    }
    $files = @(@($place.ProfileFile | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }) +
        @(foreach ($folder in @($place.ProfileFolder)) { Get-HLUnixFolderFile -Folder $folder | ForEach-Object { [string]$_.FullName } }))
    foreach ($file in $files) {
        $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
        [pscustomobject]@{ Key = $file; Name = (Split-Path -Leaf $file); Command = "its text has the fingerprint $($hash.Substring(0, 16))"; Start = 'shell start-up file'; Account = '' }
    }
}

function Get-HLUnixAccount {
    <#
    .SYNOPSIS
        The accounts this computer knows itself, as Name, Id, Group (the number of its main
        group) and SignIn. Linux: /etc/passwd. macOS: the directory service's own list.
        Accounts that come from a company directory are not in these lists.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Place
    )

    if ($Place.PasswdFile) {
        foreach ($line in @([System.IO.File]::ReadAllLines([string]$Place.PasswdFile))) {
            if (-not $line.Trim() -or $line.StartsWith('#')) { continue }
            $part = @($line -split ':')
            if ($part.Count -lt 7 -or -not $part[0]) { continue }
            [pscustomobject]@{ Name = [string]$part[0]; Id = [string]$part[2]; Group = [string]$part[3]; SignIn = ($part[6] -notmatch '(nologin|false)\s*$') }
        }
        return
    }
    $result = Invoke-HLNative -FilePath 'dscl' -ArgumentList @('.', '-list', '/Users', 'UniqueID') -TimeoutSeconds 30
    if ($result.ExitCode -ne 0 -or $result.TimedOut) { throw 'The list of accounts could not be read (dscl gave no answer).' }
    foreach ($line in @([string]$result.StdOut -split "\r?\n")) {
        if ($line -match '^(\S+)\s+(-?\d+)\s*$') {
            # macOS keeps its own service accounts under a name that starts with "_".
            [pscustomobject]@{ Name = $Matches[1]; Id = $Matches[2]; Group = ''; SignIn = (-not $Matches[1].StartsWith('_')) }
        }
    }
}

function Get-HLUnixUserRow {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    foreach ($account in @(Get-HLUnixAccount -Place (Get-HLUnixSnapshotPlace))) {
        [pscustomobject]@{ Key = $account.Name; Name = $account.Name; Command = ''; Start = $(if ($account.SignIn) { 'can sign in' } else { 'cannot sign in' }); Account = '' }
    }
}

function Get-HLUnixAdminRow {
    <#
    .SYNOPSIS
        Who can act as administrator: every account with user id 0, and the members of the
        administrator groups (sudo, wheel or admin). Rules written straight into the sudo
        settings are readable by an administrator only, so they are not here.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $place = Get-HLUnixSnapshotPlace
    $accounts = @(Get-HLUnixAccount -Place $place)
    foreach ($account in @($accounts | Where-Object { $_.Id -eq '0' })) {
        [pscustomobject]@{ Key = "user id 0:$($account.Name)"; Name = $account.Name; Command = ''; Start = 'user id 0'; Account = '' }
    }
    $wanted = @($place.AdminGroup)
    if ($place.GroupFile) {
        foreach ($line in @([System.IO.File]::ReadAllLines([string]$place.GroupFile))) {
            $part = @($line -split ':')
            if ($part.Count -lt 4 -or $wanted -notcontains $part[0]) { continue }
            $members = @(@($part[3] -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) +
                @($accounts | Where-Object { $_.Group -eq $part[2] } | ForEach-Object { $_.Name })) | Sort-Object -Unique
            foreach ($member in $members) {
                [pscustomobject]@{ Key = "$($part[0]):$member"; Name = $member; Command = ''; Start = "group $($part[0])"; Account = '' }
            }
        }
        return
    }
    foreach ($group in $wanted) {
        $result = Invoke-HLNative -FilePath 'dscl' -ArgumentList @('.', '-read', "/Groups/$group", 'GroupMembership') -TimeoutSeconds 30
        if ($result.ExitCode -ne 0 -or $result.TimedOut) { throw "The members of the group $group could not be read (dscl gave no answer)." }
        $text = (([string]$result.StdOut) -replace '^\s*GroupMembership:\s*', '').Trim()
        foreach ($member in @($text -split '\s+' | Where-Object { $_ } | Sort-Object -Unique)) {
            [pscustomobject]@{ Key = "${group}:$member"; Name = $member; Command = ''; Start = "group $group"; Account = '' }
        }
    }
}
