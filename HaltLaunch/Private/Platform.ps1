# The platform layer: the ONE file that asks which system and which PowerShell this is.
# Everything else calls these functions, so a check can be written once and a test can pretend
# to be on another system by mocking Get-HLPlatform. tests\Platform.Tests.ps1 refuses a
# system test anywhere else.

function Get-HLPlatform {
    <#
    .SYNOPSIS
        The system HaltLaunch runs on: 'Windows', 'Linux' or 'MacOS'. Found by itself; the
        user is never asked.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    # Windows PowerShell 5.1 exists on Windows only and has no $IsWindows.
    if ($PSVersionTable.PSVersion.Major -lt 6) { return 'Windows' }
    $info = [System.Runtime.InteropServices.RuntimeInformation]
    $os = [System.Runtime.InteropServices.OSPlatform]
    if ($info::IsOSPlatform($os::Windows)) { return 'Windows' }
    if ($info::IsOSPlatform($os::OSX)) { return 'MacOS' }
    'Linux'
}

function Test-HLWindows {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    (Get-HLPlatform) -eq 'Windows'
}

function Test-HLLinux {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    (Get-HLPlatform) -eq 'Linux'
}

function Test-HLMacOS {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    (Get-HLPlatform) -eq 'MacOS'
}

function Test-HLDesktopEdition {
    <#
    .SYNOPSIS
        True in Windows PowerShell 5.1, false in PowerShell 7.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $PSVersionTable.PSVersion.Major -lt 6
}

function Get-HLEnvironmentValue {
    <#
    .SYNOPSIS
        One environment variable as text ('' when it is not set).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true, Position = 0)] [string]$Name
    )

    [string][Environment]::GetEnvironmentVariable($Name)
}

function Get-HLHomeFolder {
    <#
    .SYNOPSIS
        The signed-in person's own folder: the user profile on Windows, HOME on Linux and macOS.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $name = if (Test-HLWindows) { 'USERPROFILE' } else { 'HOME' }
    $folder = Get-HLEnvironmentValue -Name $name
    if ([string]::IsNullOrWhiteSpace($folder)) { throw "This system does not say where your home folder is ($name is not set)." }
    $folder
}

function Join-HLHomePath {
    <#
    .SYNOPSIS
        A path under the home folder. The child may be written with \ or /; the result uses
        the separator of the system HaltLaunch runs on.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$ChildPath
    )

    $base = Get-HLHomeFolder
    if (Test-HLWindows) { return (Join-Path -Path $base -ChildPath ($ChildPath -replace '/', '\')) }
    $base.TrimEnd('/') + '/' + ($ChildPath -replace '\\', '/').TrimStart('/')
}

function Get-HLDataRoot {
    <#
    .SYNOPSIS
        HaltLaunch's per-user data folder. Windows: %LOCALAPPDATA%\HaltLaunch. Linux: the XDG
        data home (~/.local/share unless XDG_DATA_HOME names a full path) plus haltlaunch.
        macOS: ~/Library/Application Support/HaltLaunch.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $platform = Get-HLPlatform
    if ($platform -eq 'Windows') {
        return (Join-Path -Path (Get-HLEnvironmentValue -Name 'LOCALAPPDATA') -ChildPath 'HaltLaunch')
    }
    if ($platform -eq 'MacOS') {
        return ((Get-HLHomeFolder).TrimEnd('/') + '/Library/Application Support/HaltLaunch')
    }
    $xdg = Get-HLEnvironmentValue -Name 'XDG_DATA_HOME'
    # The XDG rules say a path that is not a full path must be ignored.
    if ($xdg -and $xdg.StartsWith('/', [System.StringComparison]::Ordinal)) { return ($xdg.TrimEnd('/') + '/haltlaunch') }
    (Get-HLHomeFolder).TrimEnd('/') + '/.local/share/haltlaunch'
}

function Get-HLComputerName {
    <#
    .SYNOPSIS
        This computer's name, as the system gives it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    [string][Environment]::MachineName
}

function Get-HLUnixUserNumber {
    <#
    .SYNOPSIS
        The numeric id of the signed-in account on Linux and macOS (0 is root), or $null when
        the system does not say.
    #>
    [CmdletBinding()]
    param()

    try { $result = Invoke-HLNative -FilePath 'id' -ArgumentList @('-u') -TimeoutSeconds 15 }
    catch { return $null }
    $text = ([string]$result.StdOut).Trim()
    if ($result.ExitCode -ne 0 -or $result.TimedOut -or $text -notmatch '^\d+$') { return $null }
    [long]$text
}

function Get-HLCurrentUserSid {
    <#
    .SYNOPSIS
        The id of the signed-in account, which HaltLaunch stores with anything that must count
        for this account only. Windows: the SID. Linux and macOS: 'uid:' and the numeric user id.
        Throws when the system does not say.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (Test-HLWindows) { return [string][Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    $number = Get-HLUnixUserNumber
    if ($null -eq $number) { throw 'This system did not say which account is signed in.' }
    "uid:$number"
}

function Test-HLElevated {
    <#
    .SYNOPSIS
        True when this PowerShell runs with admin rights: an elevated window on Windows, root on
        Linux and macOS. HaltLaunch's own commands are meant to run without them.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if (Test-HLWindows) {
        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        return [bool]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    (Get-HLUnixUserNumber) -eq 0
}

function Get-HLShellProgram {
    <#
    .SYNOPSIS
        The PowerShell program HaltLaunch starts for its own helpers and background tasks, as a
        full path. Windows: Windows PowerShell, which every Windows has. Linux and macOS: the
        PowerShell 7 that is running now.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (Test-HLWindows) {
        return (Join-Path -Path (Get-HLEnvironmentValue -Name 'SystemRoot') -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe')
    }
    [string][System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
}

function Get-HLSystemName {
    <#
    .SYNOPSIS
        The system's name as people write it: Windows, Linux or macOS.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $platform = Get-HLPlatform
    if ($platform -eq 'MacOS') { return 'macOS' }
    $platform
}

function Assert-HLWindowsOnly {
    <#
    .SYNOPSIS
        Stops, with a plain sentence, a reader that exists for Windows only. The command that
        called it turns the stop into a NOT CHECKED line, so a part HaltLaunch cannot look at
        on this system is named and never counts as clean.
    #>
    [CmdletBinding()]
    param(
        # What could not be looked at, as the start of a sentence: 'The Windows event logs'.
        [Parameter(Mandatory = $true)] [string]$What
    )

    if (Test-HLWindows) { return }
    throw "$What cannot be read on $(Get-HLSystemName): HaltLaunch has no check for this part on this system yet."
}

function New-HLSystemGapFinding {
    <#
    .SYNOPSIS
        The NOT CHECKED finding for a check HaltLaunch does not have on this system yet.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory object only; changes nothing.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Source,
        # What was not checked, as it reads after "Not checked: ".
        [Parameter(Mandatory = $true)] [string]$What,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[a-z0-9][a-z0-9-]*$')] [string]$Id
    )

    $system = Get-HLSystemName
    New-HLFinding -Severity Gap -Id "no-check-on-this-system-$Id" -Source $Source -Title "Not checked: $What (no check for $system yet)" `
        -Detail "HaltLaunch has this check for Windows only so far. On $system it is listed as not checked, so the result is never shown as clean because of it."
}

function Get-HLSystemDataRoot {
    <#
    .SYNOPSIS
        The machine-wide folder only an administrator can write, where the admin audit leaves
        its results. Windows: %ProgramData%\HaltLaunch. Linux: /var/lib/haltlaunch.
        macOS: /Library/Application Support/HaltLaunch.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $platform = Get-HLPlatform
    if ($platform -eq 'Windows') { return (Join-Path -Path (Get-HLEnvironmentValue -Name 'ProgramData') -ChildPath 'HaltLaunch') }
    if ($platform -eq 'MacOS') { return '/Library/Application Support/HaltLaunch' }
    '/var/lib/haltlaunch'
}

function Get-HLAppSettingRoot {
    <#
    .SYNOPSIS
        The folder where programs keep their per-user settings. Windows: %APPDATA%. macOS:
        ~/Library/Application Support. Linux: the XDG config home (~/.config unless
        XDG_CONFIG_HOME names a full path). With -Local on Windows: %LOCALAPPDATA%.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [switch]$Local
    )

    $platform = Get-HLPlatform
    if ($platform -eq 'Windows') { return (Get-HLEnvironmentValue -Name $(if ($Local) { 'LOCALAPPDATA' } else { 'APPDATA' })) }
    if ($platform -eq 'MacOS') { return ((Get-HLHomeFolder).TrimEnd('/') + '/Library/Application Support') }
    $xdg = Get-HLEnvironmentValue -Name 'XDG_CONFIG_HOME'
    if ($xdg -and $xdg.StartsWith('/', [System.StringComparison]::Ordinal)) { return $xdg.TrimEnd('/') }
    (Get-HLHomeFolder).TrimEnd('/') + '/.config'
}

function Join-HLAppSettingPath {
    <#
    .SYNOPSIS
        A path under the per-user settings folder. The child may be written with \ or /.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$ChildPath,
        [switch]$Local
    )

    $base = Get-HLAppSettingRoot -Local:$Local
    if (Test-HLWindows) { return (Join-Path -Path $base -ChildPath ($ChildPath -replace '/', '\')) }
    $base.TrimEnd('/') + '/' + ($ChildPath -replace '\\', '/').TrimStart('/')
}

function Get-HLNetworkListener {
    <#
    .SYNOPSIS
        What this computer is listening on: rows with Protocol (TCP or UDP), LocalAddress,
        LocalPort and OwningProcess (the process id; 0 when the system does not say). Windows
        answers through its own network commands; Linux and macOS through .NET, which reads
        the system's tables and needs no extra program. Throws when the system cannot answer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateSet('TCP', 'UDP')] [string[]]$Protocol = @('TCP', 'UDP'),
        # 0 = every port.
        [ValidateRange(0, 65535)] [int]$Port = 0
    )

    if (Test-HLWindows) {
        if ($Protocol -contains 'TCP') {
            $query = @{ State = 'Listen' }
            if ($Port -gt 0) { $query['LocalPort'] = $Port; $query['ErrorAction'] = 'SilentlyContinue' } else { $query['ErrorAction'] = 'Stop' }
            foreach ($c in @(Get-NetTCPConnection @query)) {
                [pscustomobject]@{ Protocol = 'TCP'; LocalAddress = [string]$c.LocalAddress; LocalPort = [int]$c.LocalPort; OwningProcess = [int]$c.OwningProcess }
            }
        }
        if ($Protocol -contains 'UDP') {
            $query = @{}
            if ($Port -gt 0) { $query['LocalPort'] = $Port; $query['ErrorAction'] = 'SilentlyContinue' } else { $query['ErrorAction'] = 'Stop' }
            foreach ($u in @(Get-NetUDPEndpoint @query)) {
                [pscustomobject]@{ Protocol = 'UDP'; LocalAddress = [string]$u.LocalAddress; LocalPort = [int]$u.LocalPort; OwningProcess = [int]$u.OwningProcess }
            }
        }
        return
    }
    $properties = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $found = @{ TCP = { $properties.GetActiveTcpListeners() }; UDP = { $properties.GetActiveUdpListeners() } }
    foreach ($kind in 'TCP', 'UDP') {
        if ($Protocol -notcontains $kind) { continue }
        foreach ($endpoint in @(& $found[$kind])) {
            if ($Port -gt 0 -and [int]$endpoint.Port -ne $Port) { continue }
            [pscustomobject]@{ Protocol = $kind; LocalAddress = [string]$endpoint.Address; LocalPort = [int]$endpoint.Port; OwningProcess = 0 }
        }
    }
}

function Protect-HLPrivatePath {
    <#
    .SYNOPSIS
        Makes a folder or file of HaltLaunch's own readable by this account only. Returns
        $true when it is, $false when that could not be done or the path is not there.
    .DESCRIPTION
        Linux and macOS: chmod 700 for a folder, 600 for a file. Windows: nothing is changed,
        because the data folder is inside the user profile, which other accounts cannot read.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    if (Test-HLWindows) { return $true }
    $mode = if (Test-Path -LiteralPath $Path -PathType Container) { '700' } else { '600' }
    try { $result = Invoke-HLNative -FilePath 'chmod' -ArgumentList @($mode, $Path) -TimeoutSeconds 15 }
    catch { return $false }
    ($result.ExitCode -eq 0 -and -not $result.TimedOut)
}

function Get-HLBroadFolderKind {
    <#
    .SYNOPSIS
        'Drive' for a whole drive (or the root of the tree), 'Whole' for a folder far too broad to
        share with a container (the home folder, the system's own folders), '' for anything else.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Folder
    )

    if (Test-HLWindows) {
        $name = $Folder.TrimEnd('\')
        if ($name -match '^[A-Za-z]:$') { return 'Drive' }
        foreach ($broad in @((Get-HLHomeFolder), (Get-HLEnvironmentValue -Name 'SystemRoot'), (Get-HLEnvironmentValue -Name 'ProgramFiles'))) {
            if ($broad -and $name -ieq ([string]$broad).TrimEnd('\')) { return 'Whole' }
        }
        return ''
    }
    $name = $Folder.TrimEnd('/')
    if ($name -eq '') { return 'Drive' }
    $system = @('/home', '/Users', '/root', '/etc', '/usr', '/var', '/bin', '/sbin', '/lib', '/opt', '/boot', '/dev', '/proc', '/sys', '/run',
        '/System', '/Library', '/Applications', '/private', '/Volumes', '/mnt', '/media')
    foreach ($broad in @(@(Get-HLHomeFolder) + $system)) {
        if ($broad -and $name -ceq ([string]$broad).TrimEnd('/')) { return 'Whole' }
    }
    return ''
}

function Get-HLPrivateProgramPath {
    <#
    .SYNOPSIS
        The full path of a program in HaltLaunch's private Python folder (venv in the data
        folder): venv\Scripts\<name>.exe on Windows, venv/bin/<name> on Linux and macOS.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9._-]+$')] [string]$Name
    )

    $venv = Join-Path -Path (Get-HLDataRoot) -ChildPath 'venv'
    if (Test-HLWindows) { return Join-Path -Path (Join-Path -Path $venv -ChildPath 'Scripts') -ChildPath "$Name.exe" }
    Join-Path -Path (Join-Path -Path $venv -ChildPath 'bin') -ChildPath $Name
}

function Get-HLToolFolder {
    <#
    .SYNOPSIS
        The folder in HaltLaunch's data folder for the programs HaltLaunch downloaded from
        their makers' releases (OSV-Scanner on Linux and macOS; YARA-X, capa and Grype everywhere).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'tools'
}

function Get-HLMachineArchitecture {
    <#
    .SYNOPSIS
        The kind of processor, as the makers of downloaded programs name it: 'amd64' (Intel and
        AMD, 64-bit), 'arm64', or '' for anything else or when it cannot be told.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $name = ''
    if (Test-HLWindows) {
        # A 32-bit PowerShell on a 64-bit PC keeps the real kind in the first of these.
        $name = Get-HLEnvironmentValue 'PROCESSOR_ARCHITEW6432'
        if (-not $name) { $name = Get-HLEnvironmentValue 'PROCESSOR_ARCHITECTURE' }
    }
    else {
        try { $name = [string](Invoke-HLNative -FilePath uname -ArgumentList @('-m') -TimeoutSeconds 10).StdOut }
        catch { $name = '' }
    }
    switch -Regex (([string]$name).Trim()) {
        '^(?i)(x86_64|amd64)$' { return 'amd64' }
        '^(?i)(aarch64|arm64)$' { return 'arm64' }
    }
    ''
}

function Get-HLSystemPackageLine {
    <#
    .SYNOPSIS
        Linux and macOS: the one line a person types to install a program with the package
        manager this computer has, as an object with Manager and Line. Nothing when no known
        package manager is found. Nothing is run: a line with sudo is always typed by the person.
    .PARAMETER Package
        The package name per manager, for example @{ apt = 'clamav'; dnf = 'clamav clamav-update' }.
        A manager that is not named uses the Default entry.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [hashtable]$Package
    )

    $managers = @(
        @{ Name = 'brew'; Command = 'brew'; Line = 'brew install {0}' }
        @{ Name = 'apt'; Command = 'apt-get'; Line = 'sudo apt-get install {0}' }
        @{ Name = 'dnf'; Command = 'dnf'; Line = 'sudo dnf install {0}' }
        @{ Name = 'pacman'; Command = 'pacman'; Line = 'sudo pacman -S {0}' }
        @{ Name = 'zypper'; Command = 'zypper'; Line = 'sudo zypper install {0}' }
    )
    # Linux asks its own package manager first; Homebrew first only on macOS.
    if (-not (Test-HLMacOS)) { $managers = @($managers | Select-Object -Skip 1) + @($managers[0]) }
    foreach ($manager in $managers) {
        if (-not (Test-HLCommandFound -Name $manager.Command)) { continue }
        $name = if ($Package.ContainsKey($manager.Name)) { [string]$Package[$manager.Name] } elseif ($Package.ContainsKey('Default')) { [string]$Package['Default'] } else { '' }
        if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9+._ -]*$') { continue }
        return [pscustomobject]@{ Manager = $manager.Name; Line = ($manager.Line -f $name) }
    }
}
