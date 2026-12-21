# The platform layer: the one file that knows which system HaltLaunch runs on. Everything else
# asks it. The tests pretend to be on each system by mocking Get-HLPlatform and the
# environment reader, so they run anywhere.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    function Use-TestPlatform([string]$Name, [hashtable]$Environment = @{}) {
        $script:TestPlatform = $Name
        $script:TestEnvironment = $Environment
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { param($Name) [string]$script:TestEnvironment[$Name] }
    }
}

Describe 'Get-HLPlatform' {
    It 'names the system this test runs on, as one of three words' {
        InModuleScope HaltLaunch { Get-HLPlatform } | Should -BeIn @('Windows', 'Linux', 'MacOS')
    }
    It 'says Windows where the folder separator is a backslash' {
        if ([IO.Path]::DirectorySeparatorChar -ne '\') { Set-ItResult -Skipped -Because 'this is not Windows'; return }
        InModuleScope HaltLaunch { Get-HLPlatform } | Should -Be 'Windows'
        InModuleScope HaltLaunch { Test-HLWindows } | Should -BeTrue
        InModuleScope HaltLaunch { Test-HLLinux } | Should -BeFalse
        InModuleScope HaltLaunch { Test-HLMacOS } | Should -BeFalse
    }
    It 'the three yes/no questions follow the platform name' {
        Use-TestPlatform 'Linux'
        InModuleScope HaltLaunch { Test-HLLinux } | Should -BeTrue
        InModuleScope HaltLaunch { Test-HLWindows } | Should -BeFalse
        Use-TestPlatform 'MacOS'
        InModuleScope HaltLaunch { Test-HLMacOS } | Should -BeTrue
        InModuleScope HaltLaunch { Test-HLLinux } | Should -BeFalse
    }
    It 'knows which PowerShell edition it is in' {
        InModuleScope HaltLaunch { Test-HLDesktopEdition } | Should -Be ($PSVersionTable.PSVersion.Major -lt 6)
    }
}

Describe 'Get-HLHomeFolder' {
    It 'is the user profile on Windows' {
        Use-TestPlatform 'Windows' @{ USERPROFILE = 'C:\Users\someone' }
        InModuleScope HaltLaunch { Get-HLHomeFolder } | Should -Be 'C:\Users\someone'
    }
    It 'is HOME on Linux and macOS' {
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone' }
        InModuleScope HaltLaunch { Get-HLHomeFolder } | Should -Be '/home/someone'
        Use-TestPlatform 'MacOS' @{ HOME = '/Users/someone' }
        InModuleScope HaltLaunch { Get-HLHomeFolder } | Should -Be '/Users/someone'
    }
    It 'throws a plain message when the system gives no home folder' {
        Use-TestPlatform 'Linux' @{}
        { InModuleScope HaltLaunch { Get-HLHomeFolder } } | Should -Throw '*home folder*'
    }
}

Describe 'Join-HLHomePath and the default report folder' {
    AfterEach { InModuleScope HaltLaunch { $script:SettingDefinitionCache = $null } }
    It 'joins a folder written the Windows way under the home folder of each system' {
        if ([IO.Path]::DirectorySeparatorChar -eq '\') {
            Use-TestPlatform 'Windows' @{ USERPROFILE = 'C:\Users\someone' }
            InModuleScope HaltLaunch { Join-HLHomePath -ChildPath 'Documents\SecurityReviews' } | Should -Be 'C:\Users\someone\Documents\SecurityReviews'
        }
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone/' }
        InModuleScope HaltLaunch { Join-HLHomePath -ChildPath 'Documents\SecurityReviews' } | Should -Be '/home/someone/Documents/SecurityReviews'
        InModuleScope HaltLaunch { Join-HLHomePath -ChildPath '.claude/settings.json' } | Should -Be '/home/someone/.claude/settings.json'
    }
    It 'the report folder default is under the home folder on Linux and macOS' {
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone' }
        InModuleScope HaltLaunch { $script:SettingDefinitionCache = $null; (Get-HLSettingDefinition -Name ReportFolder).Default } | Should -Be '/home/someone/Documents/SecurityReviews'
        Use-TestPlatform 'MacOS' @{ HOME = '/Users/someone' }
        InModuleScope HaltLaunch { $script:SettingDefinitionCache = $null; (Get-HLSettingDefinition -Name ReportFolder).Default } | Should -Be '/Users/someone/Documents/SecurityReviews'
    }
    It 'the report folder default is under the user profile on Windows' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-TestPlatform 'Windows' @{ USERPROFILE = 'C:\Users\someone' }
        InModuleScope HaltLaunch { $script:SettingDefinitionCache = $null; (Get-HLSettingDefinition -Name ReportFolder).Default } | Should -Be 'C:\Users\someone\Documents\SecurityReviews'
    }
}

Describe 'Get-HLDataRoot' {
    It 'is %LOCALAPPDATA%\HaltLaunch on Windows' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-TestPlatform 'Windows' @{ LOCALAPPDATA = 'C:\Users\someone\AppData\Local' }
        InModuleScope HaltLaunch { Get-HLDataRoot } | Should -Be 'C:\Users\someone\AppData\Local\HaltLaunch'
    }
    It 'is the XDG data home on Linux when that is set to a full path' {
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone'; XDG_DATA_HOME = '/data/someone/' }
        InModuleScope HaltLaunch { Get-HLDataRoot } | Should -Be '/data/someone/haltlaunch'
    }
    It 'is ~/.local/share/haltlaunch on Linux when the XDG data home is not set, or is not a full path' {
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone' }
        InModuleScope HaltLaunch { Get-HLDataRoot } | Should -Be '/home/someone/.local/share/haltlaunch'
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone'; XDG_DATA_HOME = 'relative/place' }
        InModuleScope HaltLaunch { Get-HLDataRoot } | Should -Be '/home/someone/.local/share/haltlaunch'
    }
    It 'is ~/Library/Application Support/HaltLaunch on macOS, whatever XDG says' {
        Use-TestPlatform 'MacOS' @{ HOME = '/Users/someone'; XDG_DATA_HOME = '/elsewhere' }
        InModuleScope HaltLaunch { Get-HLDataRoot } | Should -Be '/Users/someone/Library/Application Support/HaltLaunch'
    }
}

Describe 'Get-HLComputerName' {
    It 'is never empty on the system this test runs on' {
        InModuleScope HaltLaunch { Get-HLComputerName } | Should -Not -BeNullOrEmpty
    }
}

Describe 'Who is signed in, and with which rights' {
    It 'gives the Windows account id (a SID) and a yes/no for an admin window on Windows' {
        if ([IO.Path]::DirectorySeparatorChar -ne '\') { Set-ItResult -Skipped -Because 'this is not Windows'; return }
        InModuleScope HaltLaunch { Get-HLCurrentUserSid } | Should -Match '^S-1-\d+(-\d+)+$'
        InModuleScope HaltLaunch { Test-HLElevated } | Should -BeOfType [bool]
    }
    It 'gives the numeric user id on Linux and macOS, and says elevated only for root' {
        foreach ($platform in 'Linux', 'MacOS') {
            Use-TestPlatform $platform
            Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = "1000`n"; StdErr = ''; TimedOut = $false } } -ParameterFilter { $FilePath -eq 'id' }
            InModuleScope HaltLaunch { Get-HLCurrentUserSid } | Should -Be 'uid:1000'
            InModuleScope HaltLaunch { Test-HLElevated } | Should -BeFalse
            Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = "0`n"; StdErr = ''; TimedOut = $false } } -ParameterFilter { $FilePath -eq 'id' }
            InModuleScope HaltLaunch { Get-HLCurrentUserSid } | Should -Be 'uid:0'
            InModuleScope HaltLaunch { Test-HLElevated } | Should -BeTrue
        }
    }
    It 'throws when the system will not say who is signed in (so nothing is stored for the wrong account)' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'no'; TimedOut = $false } } -ParameterFilter { $FilePath -eq 'id' }
        { InModuleScope HaltLaunch { Get-HLCurrentUserSid } } | Should -Throw
        InModuleScope HaltLaunch { Test-HLElevated } | Should -BeFalse
    }
}

Describe 'Get-HLShellProgram and HaltLaunch''s own background tasks' {
    It 'is Windows PowerShell under the Windows folder on Windows' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-TestPlatform 'Windows' @{ SystemRoot = 'C:\Windows' }
        InModuleScope HaltLaunch { Get-HLShellProgram } | Should -Be 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
    }
    It 'is the PowerShell that is running on Linux and macOS, as a full path to a file that exists' {
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone' }
        $shell = InModuleScope HaltLaunch { Get-HLShellProgram }
        [IO.Path]::IsPathRooted($shell) | Should -BeTrue
        Test-Path -LiteralPath $shell -PathType Leaf | Should -BeTrue
    }
    It 'lists the three Windows scheduled tasks on Windows only' {
        if ([IO.Path]::DirectorySeparatorChar -eq '\') {
            Use-TestPlatform 'Windows' @{ SystemRoot = 'C:\Windows'; ProgramData = 'C:\ProgramData'; USERNAME = 'someone' }
            @(InModuleScope HaltLaunch { Get-HLOwnTaskDefinition }).Count | Should -Be 3
        }
        Use-TestPlatform 'Linux' @{ HOME = '/home/someone' }
        @(InModuleScope HaltLaunch { Get-HLOwnTaskDefinition }).Count | Should -Be 0
    }
}

Describe 'Protect-HLPrivatePath' {
    BeforeEach {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        Mock -ModuleName HaltLaunch Invoke-HLNative { $script:Calls.Add([pscustomobject]@{ File = $FilePath; Arguments = @($ArgumentList) }); [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = ''; TimedOut = $false } }
    }
    It 'starts nothing on Windows (the profile folder is already private to the account)' {
        Use-TestPlatform 'Windows'
        $folder = Join-Path $TestDrive 'w'; $null = New-Item -ItemType Directory $folder
        InModuleScope HaltLaunch -Parameters @{ P = $folder } { param($P) Protect-HLPrivatePath -Path $P } | Should -BeTrue
        $script:Calls.Count | Should -Be 0
    }
    It 'gives a folder mode 700 and a file mode 600 on Linux and macOS' {
        foreach ($platform in 'Linux', 'MacOS') {
            $script:Calls.Clear()
            Use-TestPlatform $platform
            $folder = Join-Path $TestDrive "u-$platform"; $null = New-Item -ItemType Directory $folder
            $file = Join-Path $folder 'secret.txt'; Set-Content -LiteralPath $file -Value 'x'
            InModuleScope HaltLaunch -Parameters @{ P = $folder } { param($P) Protect-HLPrivatePath -Path $P } | Should -BeTrue
            InModuleScope HaltLaunch -Parameters @{ P = $file } { param($P) Protect-HLPrivatePath -Path $P } | Should -BeTrue
            $script:Calls.Count | Should -Be 2
            $script:Calls[0].File | Should -Be 'chmod'
            $script:Calls[0].Arguments | Should -Be @('700', $folder)
            $script:Calls[1].Arguments | Should -Be @('600', $file)
        }
    }
    It 'says no when the mode could not be set, or the path is not there' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'no'; TimedOut = $false } }
        $folder = Join-Path $TestDrive 'bad'; $null = New-Item -ItemType Directory $folder
        InModuleScope HaltLaunch -Parameters @{ P = $folder } { param($P) Protect-HLPrivatePath -Path $P } | Should -BeFalse
        InModuleScope HaltLaunch -Parameters @{ P = (Join-Path $TestDrive 'missing') } { param($P) Protect-HLPrivatePath -Path $P } | Should -BeFalse
    }
}

Describe 'Only the platform layer asks which system this is' {
    It 'no other file in the module, the app or the setup scripts tests the system or the edition itself' {
        $root = Split-Path -Parent $PSScriptRoot
        $pattern = '\$Is(Windows|Linux|MacOS|CoreCLR)\b|\$env:OS\b|RuntimeInformation|PSVersionTable\.(Platform|PSEdition|OS)\b|\$PSEdition\b|OSVersion\.Platform'
        # The two scripts that run as root load nothing from the project (root must not run code a normal
        # account can change), so they cannot use the platform layer. Each may ask once, on one line.
        $rootScripts = @('Register-HaltLaunchAdminAudit.ps1', 'Write-HaltLaunchUnixAdminAudit.ps1')
        $hits = foreach ($folder in 'HaltLaunch', 'app', 'setup') {
            Get-ChildItem -LiteralPath (Join-Path $root $folder) -Recurse -File -Include *.ps1, *.psm1 | Where-Object { $_.Name -ne 'Platform.ps1' } | ForEach-Object {
                $name = $_.Name; $n = 0; $own = 0
                foreach ($line in [IO.File]::ReadAllLines($_.FullName)) {
                    $n++
                    if ($line -match '^\s*#' -or $line -notmatch $pattern) { continue }
                    if ($name -in $rootScripts -and $own -eq 0) { $own++; continue }
                    "${name}:$n"
                }
            }
        }
        @($hits) | Should -BeNullOrEmpty
    }
}

Describe 'Get-HLBroadFolderKind' {
    It 'names a drive, the home folder and the system folders on Windows, and lets a project folder through' {
        InModuleScope HaltLaunch {
            Mock Get-HLPlatform { 'Windows' }
            Mock Get-HLHomeFolder { 'C:\Users\someone' }
            Mock Get-HLEnvironmentValue { if ($Name -eq 'SystemRoot') { 'C:\Windows' } elseif ($Name -eq 'ProgramFiles') { 'C:\Program Files' } }
            Get-HLBroadFolderKind -Folder 'D:\' | Should -Be 'Drive'
            Get-HLBroadFolderKind -Folder 'c:\users\SOMEONE\' | Should -Be 'Whole'
            Get-HLBroadFolderKind -Folder 'C:\Windows' | Should -Be 'Whole'
            Get-HLBroadFolderKind -Folder 'C:\Users\someone\Projects\demo' | Should -Be ''
        }
    }
    It 'names the root, the home folder and the system folders on Linux and macOS' {
        InModuleScope HaltLaunch {
            Mock Get-HLPlatform { 'Linux' }
            Mock Get-HLHomeFolder { '/home/someone' }
            Get-HLBroadFolderKind -Folder '/' | Should -Be 'Drive'
            Get-HLBroadFolderKind -Folder '/home/someone/' | Should -Be 'Whole'
            Get-HLBroadFolderKind -Folder '/home' | Should -Be 'Whole'
            Get-HLBroadFolderKind -Folder '/etc' | Should -Be 'Whole'
            Get-HLBroadFolderKind -Folder '/Users' | Should -Be 'Whole'
            Get-HLBroadFolderKind -Folder '/home/someone/code/demo' | Should -Be ''
        }
    }
}
