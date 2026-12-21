# What each system gets from the checks that began on Windows: the same check done the system's
# own way where HaltLaunch has one, and a named NOT CHECKED line where it does not yet. Never a
# crash, and never a clean result for something that was not looked at. The tests pretend to be
# on each system by mocking Get-HLPlatform, so they run anywhere.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    function Use-TestPlatform([string]$Name) {
        $script:TestPlatform = $Name
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
    }
}

Describe 'Naming the system' {
    It 'writes <Name> as <Shown>' -ForEach @(
        @{ Name = 'Windows'; Shown = 'Windows' }, @{ Name = 'Linux'; Shown = 'Linux' }, @{ Name = 'MacOS'; Shown = 'macOS' }
    ) {
        Use-TestPlatform $Name
        InModuleScope HaltLaunch { Get-HLSystemName } | Should -BeExactly $Shown
    }
}

Describe 'A reader that exists for Windows only' {
    It 'goes on, on Windows' {
        Use-TestPlatform 'Windows'
        { InModuleScope HaltLaunch { Assert-HLWindowsOnly -What 'The Windows event logs' } } | Should -Not -Throw
    }
    It 'stops with a plain sentence that names what and the system on <_>' -ForEach 'Linux', 'MacOS' {
        Use-TestPlatform $_
        $shown = if ($_ -eq 'MacOS') { 'macOS' } else { $_ }
        { InModuleScope HaltLaunch { Assert-HLWindowsOnly -What 'The Windows event logs' } } | Should -Throw "The Windows event logs cannot be read on ${shown}:*"
    }
    It 'the NOT CHECKED finding is a gap with its own id, and says it is not a clean result' {
        Use-TestPlatform 'Linux'
        $f = InModuleScope HaltLaunch { New-HLSystemGapFinding -Source 'Event logs' -What 'the security log' -Id 'security-log' }
        $f.Severity | Should -Be 'Gap'
        $f.Id | Should -Be 'no-check-on-this-system-security-log'
        $f.Title | Should -Be 'Not checked: the security log (no check for Linux yet)'
        $f.Detail | Should -Match 'never shown as clean'
        (InModuleScope HaltLaunch -Parameters @{ F = $f } { param($F) Get-HLVerdict -Findings @($F) }).Verdict | Should -Be 'Incomplete'
    }
}

Describe 'The machine-wide folder for the admin audit' {
    It 'is under ProgramData on Windows' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-TestPlatform 'Windows'
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { 'C:\ProgramData' } -ParameterFilter { $Name -eq 'ProgramData' }
        InModuleScope HaltLaunch { Get-HLSystemDataRoot } | Should -Match '^C:\\ProgramData[\\/]HaltLaunch$'
    }
    It 'is /var/lib/haltlaunch on Linux and under /Library on macOS' {
        Use-TestPlatform 'Linux'
        InModuleScope HaltLaunch { Get-HLSystemDataRoot } | Should -Be '/var/lib/haltlaunch'
        Use-TestPlatform 'MacOS'
        InModuleScope HaltLaunch { Get-HLSystemDataRoot } | Should -Be '/Library/Application Support/HaltLaunch'
    }
    It 'the admin audit results file is in its out folder' {
        Mock -ModuleName HaltLaunch Get-HLSystemDataRoot { Join-Path $TestDrive 'machine' }
        $path = InModuleScope HaltLaunch { Get-HLAdminAuditPath }
        $path | Should -Be (Join-Path (Join-Path (Join-Path $TestDrive 'machine') 'out') 'admin-audit.json')
    }
}

Describe 'Get-HLNetworkListener' {
    BeforeAll {
        $script:Socket = New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Loopback, 0)
        $script:Socket.Start()
        $script:Port = [int]$script:Socket.LocalEndpoint.Port
    }
    AfterAll { $script:Socket.Stop() }

    It 'finds a real listening port on this computer, the way this system answers' {
        $rows = @(InModuleScope HaltLaunch -Parameters @{ P = $script:Port } { param($P) Get-HLNetworkListener -Protocol TCP -Port $P })
        $rows.Count | Should -Be 1
        $rows[0].Protocol | Should -Be 'TCP'
        $rows[0].LocalAddress | Should -Be '127.0.0.1'
        $rows[0].LocalPort | Should -Be $script:Port
    }
    It 'finds the same port the Linux and macOS way (through .NET), and gives 0 for the process it cannot name' {
        Use-TestPlatform 'Linux'
        $rows = @(InModuleScope HaltLaunch -Parameters @{ P = $script:Port } { param($P) Get-HLNetworkListener -Protocol TCP -Port $P })
        $rows.Count | Should -Be 1
        $rows[0].LocalAddress | Should -Be '127.0.0.1'
        $rows[0].OwningProcess | Should -Be 0
    }
    It 'lists every port when none is named, and only the protocol asked for' {
        Use-TestPlatform 'MacOS'
        $rows = @(InModuleScope HaltLaunch { Get-HLNetworkListener -Protocol TCP })
        @($rows | Where-Object { $_.LocalPort -eq $script:Port }).Count | Should -Be 1
        @($rows | Where-Object { $_.Protocol -ne 'TCP' }).Count | Should -Be 0
    }
    It 'gives nothing for a port nobody listens on' {
        $script:Socket.Stop()
        try {
            @(InModuleScope HaltLaunch -Parameters @{ P = $script:Port } { param($P) Get-HLNetworkListener -Protocol TCP -Port $P }).Count | Should -Be 0
        }
        finally { $script:Socket.Start() }
    }
}

Describe 'lockdown-audit on Linux and macOS' {
    Context 'device discovery (UPnP / SSDP)' {
        It 'is green on <_> when nothing listens on UDP port 1900, and asks for that port only' -ForEach 'Linux', 'MacOS' {
            Use-TestPlatform $_
            Mock -ModuleName HaltLaunch Get-HLNetworkListener { }
            $f = @(InModuleScope HaltLaunch { Get-HLDiscoveryServiceFinding })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Green'
            Should -Invoke -ModuleName HaltLaunch Get-HLNetworkListener -Times 1 -Exactly -Scope It -ParameterFilter { $Port -eq 1900 -and ($Protocol -join ',') -eq 'UDP' }
        }
        It 'is green when the only listener is on this computer itself' {
            Use-TestPlatform 'Linux'
            Mock -ModuleName HaltLaunch Get-HLNetworkListener { [pscustomobject]@{ Protocol = 'UDP'; LocalAddress = '127.0.0.1'; LocalPort = 1900; OwningProcess = 0 } }
            @(InModuleScope HaltLaunch { Get-HLDiscoveryServiceFinding })[0].Severity | Should -Be 'Green'
        }
        It 'is amber on <System> when a program listens to the network, with a command the user runs, and what is given up' -ForEach @(
            @{ System = 'Linux'; Look = "sudo ss -lunp 'sport = :1900'" }, @{ System = 'MacOS'; Look = 'sudo lsof -nP -iUDP:1900' }
        ) {
            Use-TestPlatform $System
            Mock -ModuleName HaltLaunch Get-HLNetworkListener { [pscustomobject]@{ Protocol = 'UDP'; LocalAddress = '0.0.0.0'; LocalPort = 1900; OwningProcess = 0 } }
            $f = @(InModuleScope HaltLaunch { Get-HLDiscoveryServiceFinding })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Id | Should -Be 'discovery-udp-1900'
            $f[0].Title | Should -Match '0\.0\.0\.0'
            $f[0].Advice | Should -BeLike "*$Look*"
            $f[0].Advice | Should -Match 'What you give up'
        }
    }
    Context 'the security log' {
        It 'is NOT CHECKED on macOS, by name, and nothing else is reported for it' {
            Use-TestPlatform 'MacOS'
            $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Gap'
            $f[0].Id | Should -Be 'no-check-on-this-system-security-log'
        }
    }
    Context 'Ollama' {
        It 'reads the one OLLAMA_HOST of this session, and reports an exposed one as red' {
            Use-TestPlatform 'Linux'
            Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { '0.0.0.0:11434' } -ParameterFilter { $Name -eq 'OLLAMA_HOST' }
            Mock -ModuleName HaltLaunch Get-HLNetworkListener { }
            Mock -ModuleName HaltLaunch Get-HLSetting { if ($Name -eq 'OllamaCheck') { $true } else { 11434 } }
            $f = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding })
            ($f | Where-Object Severity -eq 'Red').Title | Should -Match 'OLLAMA_HOST is set to 0\.0\.0\.0:11434'
        }
        It 'has nothing to report from the setting when it is not set' {
            Use-TestPlatform 'MacOS'
            Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { '' }
            @(InModuleScope HaltLaunch { @(Get-HLOllamaHostSetting) | Where-Object { $_ } }).Count | Should -Be 0
        }
    }
}

Describe 'The Windows event logs on Linux and macOS' {
    It '<Reader> stops with the plain sentence instead of answering "no events"' -ForEach @(
        @{ Reader = 'Test-HLEventLogReadable' }, @{ Reader = 'Test-HLEventLogEmpty' }
    ) {
        Use-TestPlatform 'Linux'
        { InModuleScope HaltLaunch -Parameters @{ R = $Reader } { param($R) & $R -LogName 'Security' } } | Should -Throw '*cannot be read on Linux*'
    }
    It 'Get-HLEventRecord stops the same way' {
        Use-TestPlatform 'MacOS'
        { InModuleScope HaltLaunch { Get-HLEventRecord -LogName 'System' -Id 7045 -Since (Get-Date).AddHours(-1) -Until (Get-Date) } } | Should -Throw '*cannot be read on macOS*'
    }
}

Describe 'The antivirus named in advice, on Linux and macOS' {
    BeforeEach { InModuleScope HaltLaunch { $script:AntivirusCache = $null } }
    AfterAll { InModuleScope HaltLaunch { $script:AntivirusCache = $null } }
    It 'asks nothing of Windows and names no product' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Get-HLSetting { 'Auto' } -ParameterFilter { $Name -eq 'AntivirusName' }
        @(InModuleScope HaltLaunch { Get-HLAntivirusProduct }).Count | Should -Be 0
        $av = InModuleScope HaltLaunch { Get-HLAntivirus }
        $av.Kind | Should -Be 'None'
        $av.From | Should -Be 'NotFound'
    }
}

Describe 'Where programs keep their settings' {
    It 'is %APPDATA% on Windows, and %LOCALAPPDATA% when asked for the local one' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Use-TestPlatform 'Windows'
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'APPDATA') { 'C:\Users\someone\AppData\Roaming' } elseif ($Name -eq 'LOCALAPPDATA') { 'C:\Users\someone\AppData\Local' } }
        InModuleScope HaltLaunch { Join-HLAppSettingPath -ChildPath 'Code\User\settings.json' } | Should -Be 'C:\Users\someone\AppData\Roaming\Code\User\settings.json'
        InModuleScope HaltLaunch { Join-HLAppSettingPath -Local -ChildPath 'Microsoft/WinGet/Packages' } | Should -Be 'C:\Users\someone\AppData\Local\Microsoft\WinGet\Packages'
    }
    It 'is ~/Library/Application Support on macOS' {
        Use-TestPlatform 'MacOS'
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'HOME') { '/Users/someone' } }
        InModuleScope HaltLaunch { Join-HLAppSettingPath -ChildPath 'Claude\claude_desktop_config.json' } | Should -Be '/Users/someone/Library/Application Support/Claude/claude_desktop_config.json'
    }
    It 'is ~/.config on Linux, or XDG_CONFIG_HOME when that names a full path' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'HOME') { '/home/someone' } }
        InModuleScope HaltLaunch { Join-HLAppSettingPath -ChildPath 'Code\User\mcp.json' } | Should -Be '/home/someone/.config/Code/User/mcp.json'
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'HOME') { '/home/someone' } elseif ($Name -eq 'XDG_CONFIG_HOME') { '/data/config/' } }
        InModuleScope HaltLaunch { Join-HLAppSettingPath -ChildPath 'Code/User/mcp.json' } | Should -Be '/data/config/Code/User/mcp.json'
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'HOME') { '/home/someone' } elseif ($Name -eq 'XDG_CONFIG_HOME') { 'relative/path' } }
        InModuleScope HaltLaunch { Get-HLAppSettingRoot } | Should -Be '/home/someone/.config'
    }
    It 'the MCP config list and the VS Code settings file use it on <_>' -ForEach 'Linux', 'MacOS' {
        Use-TestPlatform $_
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'HOME') { '/home/someone' } }
        $files = @(InModuleScope HaltLaunch { Get-HLMcpConfigFile })
        @($files | Where-Object { $_ -like '*/Claude/claude_desktop_config.json' }).Count | Should -Be 1
        @($files | Where-Object { $_ -like '*/Code/User/mcp.json' }).Count | Should -Be 1
        # Only the two programs' own settings folders are meant: the list also holds files of the folder
        # the command is run in, whose path may itself contain "claude" or "code".
        @($files | Where-Object { $_ -cmatch '(^|/)(Claude|Code)/' -and $_ -match '\\' }).Count | Should -Be 0
        InModuleScope HaltLaunch { Get-HLVSCodeSettingsPath } | Should -BeLike '/home/someone/*Code/User/settings.json'
    }
}

Describe 'The shell start-up files Safe Chain writes to' {
    It 'never builds a path from an empty folder name on <System>' -ForEach @(
        @{ System = 'Linux'; Shell = '/home/someone/.bashrc' }, @{ System = 'MacOS'; Shell = '/home/someone/.zshrc' }
    ) {
        Use-TestPlatform $System
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'HOME') { '/home/someone' } }
        $files = InModuleScope HaltLaunch { Get-HLShellStartupFile }
        $files.PowerShell | Should -Be '/home/someone/.config/powershell/Microsoft.PowerShell_profile.ps1'
        $files.GitBash | Should -Be $Shell
    }
    It 'lets the Package protection add-on be looked at on Linux, so "not set up" is not taken for "in force"' -Skip:([IO.Path]::DirectorySeparatorChar -eq '\') {
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }
        Mock -ModuleName HaltLaunch Get-HLSafeChainHome { Join-Path $TestDrive 'no-safe-chain' }
        Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { Join-Path $TestDrive 'no-settings.json' }
        Mock -ModuleName HaltLaunch Get-HLAddonChoice { @{} }
        { InModuleScope HaltLaunch { Get-HLAddonProbe -Id 'package-protection' } } | Should -Not -Throw
    }
}
