# Task 1 of the easy-setup plan: the add-on catalog and "is it set up?".
# Nothing here touches the real PC: every place the probes look is mocked, and the state file
# is a file under $TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:StateFile = Join-Path $TestDrive 'addons.json'

    function Initialize-NothingFound {
        $script:Nothing = Join-Path $TestDrive 'nothing'
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { '' }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }
        Mock -ModuleName HaltLaunch Get-HLSafeChainHome { Join-Path $script:Nothing '.safe-chain' }
        Mock -ModuleName HaltLaunch Get-HLShellStartupFile { [pscustomobject]@{ PowerShell = (Join-Path $script:Nothing 'ps.ps1'); GitBash = (Join-Path $script:Nothing '.bashrc') } }
        Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { Join-Path $script:Nothing 'settings.json' }
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $script:Nothing 'data' }
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { '' }
        Mock -ModuleName HaltLaunch Get-HLModelScanPath { Join-Path $script:Nothing 'data\venv\Scripts\modelscan.exe' }
        Mock -ModuleName HaltLaunch Test-HLSecret { $false }
        Mock -ModuleName HaltLaunch Get-HLAlertSetting { [pscustomobject]@{ Sender = ''; Recipient = ''; HasPassword = $false; Server = 'smtp.gmail.com'; Port = 587; ServerMatches = $true; Missing = @('x') } }
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { Join-Path $script:Nothing 'ProgramData\HaltLaunch\out\admin-audit.json' }
        Mock -ModuleName HaltLaunch Get-HLAdminTaskList { $null }
        Mock -ModuleName HaltLaunch Get-HLHaltLaunchTaskCount { 0 }
        Mock -ModuleName HaltLaunch Get-HLSandboxProgramPath { Join-Path $script:Nothing 'WindowsSandbox.exe' }
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        Mock -ModuleName HaltLaunch Get-HLHyperVGroupState { [pscustomobject]@{ Exists = $false; InToken = $false } }
        Mock -ModuleName HaltLaunch Get-HLClamAvSystemFolder { Join-Path $script:Nothing 'ClamAV' }
    }
    function Initialize-TestFile([string]$Path, [string]$Text = 'x') {
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
        [IO.File]::WriteAllText($Path, $Text)
        $Path
    }
    function Get-Probe([string]$Id) { InModuleScope HaltLaunch -Parameters @{ Id = $Id } { Get-HLAddonProbe -Id $Id } }
    function Get-State([string]$Id) { InModuleScope HaltLaunch -Parameters @{ Id = $Id } { Get-HLAddonState -Id $Id } }
    # These tests describe the Windows shape of the add-ons. The Linux and macOS shape is in AddonsUnix.Tests.ps1.
    Mock -ModuleName HaltLaunch Get-HLPlatform { 'Windows' }
}

Describe 'The add-on catalog' {
    It 'has the thirteen add-ons, in order' {
        $ids = InModuleScope HaltLaunch { @(Get-HLAddon).Id }
        $ids | Should -Be @('basic', 'known-problem-lookups', 'package-protection', 'python-tools', 'online-lookups', 'clamav', 'malware-patterns', 'program-abilities', 'safe-box', 'image-scan', 'email-alerts', 'background-watching', 'virtual-machines')
    }

    It 'marks the one add-on whose service is for free, non-commercial use only' {
        $marked = @(InModuleScope HaltLaunch { Get-HLAddon } | Where-Object { $null -ne $_.PSObject.Properties['freeUseOnly'] })
        @($marked.id) | Should -Be @('online-lookups')
        $marked[0].freeUseOnly | Should -Match 'non-commercial'
        $marked[0].freeUseOnly | Should -Match 'VirusTotal'
    }
    It 'keeps the VirusTotal lookup in one file of its own' {
        $root = Split-Path -Parent $PSScriptRoot
        $files = @(foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools') { Get-ChildItem -LiteralPath (Join-Path $root $folder) -Recurse -File -Include *.ps1, *.psm1 })
        $asking = @($files | Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'virustotal\.com/api' } | ForEach-Object { $_.Name })
        $asking | Should -Be @('VirusTotal.ps1')
        $defining = @($files | Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'function Get-HLVirusTotalFinding' } | ForEach-Object { $_.Name })
        $defining | Should -Be @('VirusTotal.ps1')
    }

    It 'gives every entry every field' {
        $fields = 'id', 'name', 'partOfBasic', 'lets', 'installs', 'needs', 'admin', 'restart', 'setup', 'remove', 'givesUp', 'page', 'checks'
        foreach ($addon in (InModuleScope HaltLaunch { Get-HLAddon })) {
            foreach ($field in $fields) { $addon.PSObject.Properties.Name | Should -Contain $field -Because "$($addon.id) needs '$field'" }
            $addon.name | Should -Not -BeNullOrEmpty
            $addon.lets | Should -Not -BeNullOrEmpty
            $addon.givesUp | Should -Not -BeNullOrEmpty
            $addon.page | Should -Be "docs\addons\$($addon.id).md"
            @($addon.setup).Count | Should -BeGreaterThan 0 -Because "$($addon.id) can be set up"
            @($addon.remove).Count | Should -BeGreaterThan 0 -Because "$($addon.id) can be removed"
            foreach ($step in @($addon.setup) + @($addon.remove)) {
                $step.PSObject.Properties.Name | Should -Contain 'command'
                $step.PSObject.Properties.Name | Should -Contain 'admin'
            }
            foreach ($check in @($addon.checks)) {
                $check.when | Should -BeIn 'always', 'sometimes'
                $check.command | Should -Not -BeNullOrEmpty
                $check.adds | Should -Not -BeNullOrEmpty
            }
        }
    }

    It 'names a real script in setup\ in every command that runs a script' {
        foreach ($addon in (InModuleScope HaltLaunch { Get-HLAddon })) {
            foreach ($step in @($addon.setup) + @($addon.remove)) {
                if ($step.command -match '^\.\\setup\\(?<name>[A-Za-z0-9.-]+\.ps1)') {
                    Join-Path $script:Root "setup\$($Matches['name'])" | Should -Exist -Because "$($addon.id): $($step.command)"
                }
            }
        }
    }

    It 'matches the plan: what sets each add-on up and what needs an admin window' {
        $byId = @{}
        foreach ($addon in (InModuleScope HaltLaunch { Get-HLAddon })) { $byId[$addon.id] = $addon }
        $byId['basic'].setup[0].command | Should -Match 'Install-HaltLaunchApp\.ps1'
        $byId['basic'].remove[0].command | Should -Match 'Install-HaltLaunchApp\.ps1 -Uninstall'
        $byId['known-problem-lookups'].partOfBasic | Should -BeTrue
        $byId['known-problem-lookups'].setup[0].command | Should -Match '-Only OsvScanner'
        $byId['package-protection'].setup[0].command | Should -Match '-Only SafeChain'
        $byId['package-protection'].setup[1].command | Should -Match '-SetupShell'
        $byId['python-tools'].setup[0].command | Should -Match '-Only PythonTools'
        $byId['online-lookups'].setup[0].command | Should -Match 'VirusTotalApiKey,SocketApiKey'
        $byId['email-alerts'].setup[0].command | Should -Match 'GmailAppPassword'
        $byId['background-watching'].setup[0].admin | Should -BeTrue
        $byId['background-watching'].remove[0].command | Should -Match '-Unregister'
        $byId['virtual-machines'].setup | ForEach-Object { $_.admin | Should -BeTrue }
        $byId['safe-box'].restart | Should -BeTrue
        $byId['basic'].partOfBasic | Should -BeTrue
        foreach ($id in 'package-protection', 'python-tools', 'online-lookups', 'safe-box', 'email-alerts', 'background-watching', 'virtual-machines') { $byId[$id].partOfBasic | Should -BeFalse }
    }

    It 'fills the pinned versions in from prerequisites.json and never repeats them in the catalog file' {
        $raw = Get-Content -LiteralPath (Join-Path $script:Root 'HaltLaunch\Data\addons.json') -Raw
        $raw | Should -Not -Match '\d+\.\d+\.\d+'
        $pins = InModuleScope HaltLaunch { Get-HLPinnedVersion }
        $byId = @{}
        foreach ($addon in (InModuleScope HaltLaunch { Get-HLAddon })) { $byId[$addon.id] = $addon }
        $byId['package-protection'].installs.version | Should -Be $pins.safeChain.version
        $byId['known-problem-lookups'].installs.version | Should -Be $pins.osvScanner.version
        $byId['python-tools'].installs.version | Should -Match 'modelscan'
        $byId['python-tools'].installs.version | Should -Match ([regex]::Escape(@($pins.pythonTools)[0].version))
        $byId['email-alerts'].installs | Should -BeNullOrEmpty
    }

    It 'models Safe box as two ways, either of which is enough, with no hard need' {
        $box = InModuleScope HaltLaunch { Get-HLAddon -Id 'safe-box' }
        $box.needs | Should -BeNullOrEmpty
        @($box.ways).Count | Should -Be 2
        (@($box.ways | ForEach-Object { $_.name })) | Should -Be @('Docker Desktop', 'Windows Sandbox')
        (@($box.ways | ForEach-Object { $_.kind })) | Should -Be @('program', 'admin')
        $box.ways[0].link | Should -Be 'https://www.docker.com/products/docker-desktop/'
        @($box.setup | Where-Object { -not $_.admin }).Count | Should -Be 0
        foreach ($way in $box.ways) { $way.gives | Should -Not -BeNullOrEmpty }
        foreach ($other in (InModuleScope HaltLaunch { Get-HLAddon } | Where-Object id -ne 'safe-box')) { $other.PSObject.Properties.Name | Should -Not -Contain 'ways' }
    }

    It 'returns one entry with -Id and fails plainly for an unknown id' {
        (InModuleScope HaltLaunch { Get-HLAddon -Id 'safe-box' }).name | Should -Be 'Safe box'
        { InModuleScope HaltLaunch { Get-HLAddon -Id 'nope' } } | Should -Throw '*nope*'
    }

    It 'says where to set an add-on up in one sentence' {
        $text = InModuleScope HaltLaunch { Get-HLAddonAdvice -Id 'package-protection' }
        $text | Should -Match 'Set up the Package protection add-on'
        $text | Should -Match 'HaltLaunch > Set up'
        $text | Should -Match 'Start-HaltLaunchSetup\.ps1'' -Addon package-protection'
        $text | Should -Match 'docs\\addons\\package-protection\.md'
    }
}

Describe 'Get-HLAddonProbe' {
    # The shared "every add-on is set up" test switch is turned off: these tests look at the real probe.
    BeforeAll { Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false } }
    BeforeEach { Initialize-NothingFound }

    It 'known-problem-lookups: complete only with the scanner, no trace short of it' {
        $none = Get-Probe 'known-problem-lookups'
        $none.Complete | Should -BeFalse
        $none.Trace | Should -BeFalse
        @($none.Missing).Count | Should -BeGreaterThan 0
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { 'C:\tools\osv-scanner.exe' }
        $done = Get-Probe 'known-problem-lookups'
        $done.Complete | Should -BeTrue
        @($done.Missing).Count | Should -Be 0
    }

    It 'clamav: complete only with the program and its definitions; the program or its folder alone is a trace' {
        $none = Get-Probe 'clamav'
        $none.Complete | Should -BeFalse
        $none.Trace | Should -BeFalse
        @($none.Missing) | Should -Be @('ClamAV is not installed. Get it from https://www.clamav.net/downloads or set this add-on up.', 'ClamAV has no virus definitions yet.')
        Initialize-TestFile (Join-Path $script:Nothing 'data\clamav\bin\clamscan.exe')
        $half = Get-Probe 'clamav'
        $half.Complete | Should -BeFalse
        $half.Trace | Should -BeTrue
        @($half.Missing) | Should -Be @('ClamAV has no virus definitions yet.')
        Initialize-TestFile (Join-Path $script:Nothing 'data\clamav\database\main.cvd')
        Initialize-TestFile (Join-Path $script:Nothing 'data\clamav\database\daily.cld')
        $done = Get-Probe 'clamav'
        $done.Complete | Should -BeTrue
        @($done.Missing).Count | Should -Be 0
    }

    It 'package-protection: Safe Chain is complete; each trace counts; Node.js alone is nothing' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }
        $nodeOnly = Get-Probe 'package-protection'
        $nodeOnly.Complete | Should -BeFalse
        $nodeOnly.Trace | Should -BeFalse
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'C:\npm\safe-chain.cmd' }
        (Get-Probe 'package-protection').Complete | Should -BeTrue
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { $null }

        $null = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'home\.safe-chain') -Force
        Mock -ModuleName HaltLaunch Get-HLSafeChainHome { Join-Path $TestDrive 'home\.safe-chain' }
        $folder = Get-Probe 'package-protection'
        $folder.Complete | Should -BeFalse
        $folder.Trace | Should -BeTrue
    }

    It 'package-protection: the init line in a startup file is a trace, other text is not' {
        $profileFile = Initialize-TestFile (Join-Path $TestDrive 'p\profile.ps1') "Write-Host hi`r`n"
        Mock -ModuleName HaltLaunch Get-HLShellStartupFile { [pscustomobject]@{ PowerShell = (Join-Path $TestDrive 'p\profile.ps1'); GitBash = (Join-Path $TestDrive 'p\none') } }
        (Get-Probe 'package-protection').Trace | Should -BeFalse
        [IO.File]::WriteAllText($profileFile, '. "$env:USERPROFILE\.safe-chain\scripts\init-pwsh.ps1"')
        (Get-Probe 'package-protection').Trace | Should -BeTrue
    }

    It 'package-protection: a Claude Code hook entry is a trace' {
        $hook = '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"node C:/x/safe-chain-hook.js"}]}]}}'
        $settings = Initialize-TestFile (Join-Path $TestDrive 'claude\settings.json') $hook
        Mock -ModuleName HaltLaunch Get-HLClaudeSettingsPath { Join-Path $TestDrive 'claude\settings.json' }
        (Get-Probe 'package-protection').Trace | Should -BeTrue
        [IO.File]::WriteAllText($settings, '{"theme":"dark"}')
        (Get-Probe 'package-protection').Trace | Should -BeFalse
        [IO.File]::WriteAllText($settings, 'not json {{')
        (Get-Probe 'package-protection').Trace | Should -BeFalse
    }

    It 'python-tools: both files is complete, either file or the venv is a trace' {
        $scan = Initialize-TestFile (Join-Path $TestDrive 'py\venv\Scripts\modelscan.exe')
        Mock -ModuleName HaltLaunch Get-HLModelScanPath { Join-Path $TestDrive 'py\venv\Scripts\modelscan.exe' }
        $one = Get-Probe 'python-tools'
        $one.Complete | Should -BeFalse
        $one.Trace | Should -BeTrue
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { 'C:\py\pip-audit.exe' }
        (Get-Probe 'python-tools').Complete | Should -BeTrue
        Remove-Item -LiteralPath $scan
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { '' }
        $null = Initialize-TestFile (Join-Path $TestDrive 'dr\venv\pyvenv.cfg')
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'dr' }
        $venv = Get-Probe 'python-tools'
        $venv.Complete | Should -BeFalse
        $venv.Trace | Should -BeTrue
    }

    It 'online-lookups: the VirusTotal key is complete; either key is a trace' {
        (Get-Probe 'online-lookups').Trace | Should -BeFalse
        Mock -ModuleName HaltLaunch Test-HLSecret { $Name -eq 'SocketApiKey' }
        $socket = Get-Probe 'online-lookups'
        $socket.Complete | Should -BeFalse
        $socket.Trace | Should -BeTrue
        Mock -ModuleName HaltLaunch Test-HLSecret { $Name -eq 'VirusTotalApiKey' }
        (Get-Probe 'online-lookups').Complete | Should -BeTrue
    }

    It 'email-alerts: nothing missing and the server matching is complete; any one part is a trace' {
        (Get-Probe 'email-alerts').Trace | Should -BeFalse
        Mock -ModuleName HaltLaunch Get-HLAlertSetting { [pscustomobject]@{ Sender = 'a@x.org'; Recipient = ''; HasPassword = $false; Server = 's'; Port = 587; ServerMatches = $true; Missing = @('r', 'p') } }
        $part = Get-Probe 'email-alerts'
        $part.Complete | Should -BeFalse
        $part.Trace | Should -BeTrue
        Mock -ModuleName HaltLaunch Get-HLAlertSetting { [pscustomobject]@{ Sender = 'a@x.org'; Recipient = 'b@x.org'; HasPassword = $true; Server = 's'; Port = 587; ServerMatches = $false; Missing = @() } }
        (Get-Probe 'email-alerts').Complete | Should -BeFalse
        Mock -ModuleName HaltLaunch Get-HLAlertSetting { [pscustomobject]@{ Sender = 'a@x.org'; Recipient = 'b@x.org'; HasPassword = $true; Server = 's'; Port = 587; ServerMatches = $true; Missing = @() } }
        (Get-Probe 'email-alerts').Complete | Should -BeTrue
    }

    It 'background-watching: the audit file and a readable task list is complete; the folder or a task is a trace' {
        (Get-Probe 'background-watching').Trace | Should -BeFalse
        $audit = Join-Path $TestDrive 'pd\HaltLaunch\out\admin-audit.json'
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { Join-Path $TestDrive 'pd\HaltLaunch\out\admin-audit.json' }
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $audit) -Force
        $folder = Get-Probe 'background-watching'
        $folder.Complete | Should -BeFalse
        $folder.Trace | Should -BeTrue
        [IO.File]::WriteAllText($audit, '{}')
        (Get-Probe 'background-watching').Complete | Should -BeFalse
        Mock -ModuleName HaltLaunch Get-HLAdminTaskList { [pscustomobject]@{ Complete = $true; Tasks = @() } }
        (Get-Probe 'background-watching').Complete | Should -BeTrue
        Remove-Item -LiteralPath (Join-Path $TestDrive 'pd') -Recurse -Force
        Mock -ModuleName HaltLaunch Get-HLAdminTaskList { $null }
        Mock -ModuleName HaltLaunch Get-HLHaltLaunchTaskCount { 2 }
        $task = Get-Probe 'background-watching'
        $task.Complete | Should -BeFalse
        $task.Trace | Should -BeTrue
    }

    It 'safe-box: the docker command or the Windows Sandbox program is complete' {
        $none = Get-Probe 'safe-box'
        $none.Complete | Should -BeFalse
        $none.Trace | Should -BeFalse
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $Name -eq 'docker' }
        (Get-Probe 'safe-box').Complete | Should -BeTrue
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        $null = Initialize-TestFile (Join-Path $TestDrive 'sb\WindowsSandbox.exe')
        Mock -ModuleName HaltLaunch Get-HLSandboxProgramPath { Join-Path $TestDrive 'sb\WindowsSandbox.exe' }
        (Get-Probe 'safe-box').Complete | Should -BeTrue
    }

    It 'virtual-machines: complete when the group exists and is in this sign-in token; the group alone is a trace' {
        (Get-Probe 'virtual-machines').Trace | Should -BeFalse
        Mock -ModuleName HaltLaunch Get-HLHyperVGroupState { [pscustomobject]@{ Exists = $true; InToken = $false } }
        $group = Get-Probe 'virtual-machines'
        $group.Complete | Should -BeFalse
        $group.Trace | Should -BeTrue
        Mock -ModuleName HaltLaunch Get-HLHyperVGroupState { [pscustomobject]@{ Exists = $true; InToken = $true } }
        (Get-Probe 'virtual-machines').Complete | Should -BeTrue
    }

    It 'basic is always complete (it is the app that is running)' {
        (Get-Probe 'basic').Complete | Should -BeTrue
    }

    It 'says everything is complete only when the test switch is on (a stricter result, never a looser one)' {
        Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $true }
        foreach ($id in (InModuleScope HaltLaunch { @(Get-HLAddon).Id })) {
            (Get-Probe $id).Complete | Should -BeTrue -Because $id
        }
    }
}

Describe 'Test-HLAddonAssumeComplete' {
    It 'is false unless the test environment variable is set to its value and Pester is loaded' {
        $old = $env:HALTLAUNCH_TEST_ADDONS
        try {
            Remove-Item Env:\HALTLAUNCH_TEST_ADDONS -ErrorAction SilentlyContinue
            InModuleScope HaltLaunch { Test-HLAddonAssumeComplete } | Should -BeFalse
            $env:HALTLAUNCH_TEST_ADDONS = 'yes'
            InModuleScope HaltLaunch { Test-HLAddonAssumeComplete } | Should -BeFalse
            $env:HALTLAUNCH_TEST_ADDONS = 'all-complete'
            InModuleScope HaltLaunch { Test-HLAddonAssumeComplete } | Should -BeTrue
        }
        finally {
            if ($null -eq $old) { Remove-Item Env:\HALTLAUNCH_TEST_ADDONS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_ADDONS = $old }
        }
    }
}

Describe 'Get-HLAddonState' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLAddonStatePath { $script:StateFile }
        Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
    }
    BeforeEach {
        Initialize-NothingFound
        if (Test-Path -LiteralPath $script:StateFile) { Remove-Item -LiteralPath $script:StateFile -Force }
    }

    It 'is Ready when complete' {
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { 'C:\osv-scanner.exe' }
        $s = Get-State 'known-problem-lookups'
        $s.State | Should -Be 'Ready'
        $s.InForce | Should -BeTrue
        $s.Name | Should -Be 'Known-problem lookups'
    }

    It 'is NeedsAttention with a trace only' {
        Mock -ModuleName HaltLaunch Test-HLSecret { $Name -eq 'SocketApiKey' }
        $s = Get-State 'online-lookups'
        $s.State | Should -Be 'NeedsAttention'
        $s.InForce | Should -BeTrue
        @($s.Missing).Count | Should -BeGreaterThan 0
    }

    It 'is NeedsAttention when turned on with nothing found' {
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'online-lookups' -TurnedOn $true | Out-Null }
        $s = Get-State 'online-lookups'
        $s.State | Should -Be 'NeedsAttention'
        $s.InForce | Should -BeTrue
    }

    It 'is NeedsAttention when it was seen working and is gone now' {
        InModuleScope HaltLaunch { Set-HLAddonSeen -Id 'package-protection' | Out-Null }
        $s = Get-State 'package-protection'
        $s.State | Should -Be 'NeedsAttention'
        $s.InForce | Should -BeTrue
    }

    It 'is NotSetUp with nothing at all' {
        $s = Get-State 'package-protection'
        $s.State | Should -Be 'NotSetUp'
        $s.InForce | Should -BeFalse
    }

    It 'is NotSetUp when the person removed it, even if a trace of it is left, until they set it up again' {
        Mock -ModuleName HaltLaunch Get-HLSafeChainHome { Join-Path $TestDrive 'left-over-safe-chain' }
        $null = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'left-over-safe-chain') -Force
        # A trace and no explicit removal still counts (as it always did).
        (Get-State 'package-protection').State | Should -Be 'NeedsAttention'
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'package-protection' -TurnedOn $true | Out-Null }
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'package-protection' -TurnedOn $false | Out-Null }
        $s = Get-State 'package-protection'
        $s.State | Should -Be 'NotSetUp'
        $s.InForce | Should -BeFalse
        # Turned on again: the leftovers count again.
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'package-protection' -TurnedOn $true | Out-Null }
        (Get-State 'package-protection').State | Should -Be 'NeedsAttention'
    }

    It 'a removed add-on that is complete again (found working) is Ready, not hidden' {
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'known-problem-lookups' -TurnedOn $false | Out-Null }
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { 'C:\osv-scanner.exe' }
        (Get-State 'known-problem-lookups').State | Should -Be 'Ready'
    }

    It 'treats Node.js without Safe Chain as NotSetUp, and says the prerequisite is there' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }
        $s = Get-State 'package-protection'
        $s.State | Should -Be 'NotSetUp'
        $s.NeedsMissing | Should -BeFalse
    }

    It 'says when a prerequisite is missing' {
        (Get-State 'package-protection').NeedsMissing | Should -BeTrue
        (Get-State 'python-tools').NeedsMissing | Should -BeTrue
        (Get-State 'email-alerts').NeedsMissing | Should -BeFalse
    }

    It 'returns every add-on without -Id, in catalog order, and only the named ones with -Id' {
        $all = InModuleScope HaltLaunch { Get-HLAddonState }
        @($all).Count | Should -Be 13
        $all[0].Id | Should -Be 'basic'
        $two = InModuleScope HaltLaunch { Get-HLAddonState -Id 'safe-box', 'python-tools' }
        @($two.Id) | Should -Be @('safe-box', 'python-tools')
    }

    It 'writes nothing' {
        $null = InModuleScope HaltLaunch { Get-HLAddonState }
        $script:StateFile | Should -Not -Exist
    }

    It 'reads a probe that throws as in force, never as quietly not set up' {
        Mock -ModuleName HaltLaunch Get-HLAddonProbe { throw 'probe broke' }
        $s = Get-State 'package-protection'
        $s.InForce | Should -BeTrue
        $s.State | Should -Be 'NeedsAttention'
        ($s.Missing -join ' ') | Should -Match 'could not be checked'
    }
}

Describe 'Get-HLAddonStatePath' {
    It 'points at addons.json in the data folder' {
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'nodata' }
        (InModuleScope HaltLaunch { Get-HLAddonStatePath }) | Should -Be (Join-Path (Join-Path $TestDrive 'nodata') 'addons.json')
    }
}

Describe 'The add-on choice file' {
    BeforeAll { Mock -ModuleName HaltLaunch Get-HLAddonStatePath { $script:StateFile } }
    BeforeEach {
        if (Test-Path -LiteralPath $script:StateFile) { Remove-Item -LiteralPath $script:StateFile -Force }
    }

    It 'has no record when there is no file' {
        $choice = InModuleScope HaltLaunch { Get-HLAddonChoice }
        $choice.Count | Should -Be 0
    }

    It 'records turned on and seen, and reads them back' {
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'safe-box' -TurnedOn $true | Out-Null; Set-HLAddonSeen -Id 'safe-box' | Out-Null; Set-HLAddonSeen -Id 'python-tools' | Out-Null }
        $choice = InModuleScope HaltLaunch { Get-HLAddonChoice }
        $choice['safe-box'].turnedOn | Should -BeTrue
        $choice['safe-box'].seen | Should -BeTrue
        $choice['python-tools'].turnedOn | Should -BeFalse
        $choice['python-tools'].seen | Should -BeTrue
        (Get-ChildItem -LiteralPath $TestDrive -Filter 'addons*.tmp*') | Should -BeNullOrEmpty
    }

    It '-TurnedOn $false records an explicit removal, and turning it on again clears that' {
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'safe-box' -TurnedOn $false | Out-Null }
        (InModuleScope HaltLaunch { Get-HLAddonChoice })['safe-box'].removed | Should -BeTrue
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'safe-box' -TurnedOn $true | Out-Null }
        (InModuleScope HaltLaunch { Get-HLAddonChoice })['safe-box'].removed | Should -BeFalse
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'safe-box' -TurnedOn $false | Out-Null; Set-HLAddonSeen -Id 'safe-box' | Out-Null }
        (InModuleScope HaltLaunch { Get-HLAddonChoice })['safe-box'].removed | Should -BeFalse
    }

    It '-TurnedOn $false clears seen too' {
        InModuleScope HaltLaunch { Set-HLAddonChoice -Id 'safe-box' -TurnedOn $true | Out-Null; Set-HLAddonSeen -Id 'safe-box' | Out-Null; Set-HLAddonChoice -Id 'safe-box' -TurnedOn $false | Out-Null }
        $choice = InModuleScope HaltLaunch { Get-HLAddonChoice }
        $choice['safe-box'].turnedOn | Should -BeFalse
        $choice['safe-box'].seen | Should -BeFalse
    }

    It 'treats a garbage file as no record and no error' {
        [IO.File]::WriteAllText($script:StateFile, 'this is {{ not json')
        { InModuleScope HaltLaunch { Get-HLAddonChoice } } | Should -Not -Throw
        (InModuleScope HaltLaunch { Get-HLAddonChoice }).Count | Should -Be 0
        [IO.File]::WriteAllText($script:StateFile, '[1,2,3]')
        (InModuleScope HaltLaunch { Get-HLAddonChoice }).Count | Should -Be 0
        [IO.File]::WriteAllText($script:StateFile, '{"safe-box":"yes","python-tools":{"turnedOn":"maybe"}}')
        $choice = InModuleScope HaltLaunch { Get-HLAddonChoice }
        ($choice['safe-box'] -and $choice['safe-box'].turnedOn) | Should -BeFalse
    }

    It 'never throws when the file cannot be written' {
        Mock -ModuleName HaltLaunch Get-HLAddonStatePath { 'Q:\no\such\drive\addons.json' }
        $result = InModuleScope HaltLaunch { Set-HLAddonSeen -Id 'safe-box' }
        $result | Should -BeFalse
    }

    It 'ignores an unknown id' {
        $result = InModuleScope HaltLaunch { Set-HLAddonSeen -Id 'no-such-addon' }
        $result | Should -BeFalse
        $script:StateFile | Should -Not -Exist
    }
}
