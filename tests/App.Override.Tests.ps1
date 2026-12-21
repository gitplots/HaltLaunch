BeforeDiscovery {
    function Get-RedFinding {
        param([string]$Id = 'test-red-1', [string]$Fingerprint = 'abc123', [string]$Severity = 'Red')
        $f = [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = 'a red'; Detail = 'd'; Advice = ''; Source = 'README' }
        if ($null -ne $Fingerprint) { $f | Add-Member -NotePropertyName Fingerprint -NotePropertyValue $Fingerprint }
        $f
    }
}

# Task 9 of the easy-setup plan, the "Override at my own risk" button: which findings get it, the
# call it makes (the task's last call plus -Override and -Reason, never an install), and that a
# closed or wrong typed dialog stores nothing. Nothing here shows a window that waits, starts a
# process, installs anything or touches the real data folder.

BeforeAll {
    function Get-RedFinding {
        param([string]$Id = 'test-red-1', [string]$Fingerprint = 'abc123', [string]$Severity = 'Red')
        $f = [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = 'a red'; Detail = 'd'; Advice = ''; Source = 'README' }
        if ($null -ne $Fingerprint) { $f | Add-Member -NotePropertyName Fingerprint -NotePropertyValue $Fingerprint }
        $f
    }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force

        $script:Reports = Join-Path $TestDrive 'reports'
        $script:OverrideFile = Join-Path $TestDrive 'data\overrides.dpapi'
        Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
        InModuleScope HaltLaunch { $script:AntivirusCache = $null }
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { Join-Path $TestDrive 'accepted.json' }
        Mock -ModuleName HaltLaunch Get-HLSettingPath { Join-Path $TestDrive 'settings.json' }
        Mock -ModuleName HaltLaunch Get-HLOverridePath { $script:OverrideFile }
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data' }
        Mock -ModuleName HaltLaunch Get-HLComputerName { 'TESTPC' }
        Mock -ModuleName HaltLaunch Get-HLCurrentUserSid { 'S-1-5-21-1-2-3-1001' }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
        Mock -ModuleName HaltLaunch Get-HLAntivirusScanFinding { }
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { }
        Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { }
        Mock -ModuleName HaltLaunch Get-HLPipAuditFinding { }
        Mock -ModuleName HaltLaunch Install-HLRepoDependency { [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'install step ran'; Detail = ''; Advice = ''; Source = 'Install dependencies' } }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'safe-chain-stand-in' }
        Mock -ModuleName HaltLaunch Invoke-HLSafeChain { throw 'Safe Chain must not run in these tests' }
        Mock -ModuleName HaltLaunch Get-HLReadmeFinding {
            InModuleScope HaltLaunch {
                New-HLFinding -Severity Red -Source 'README' -Title 'a test red' -Id 'test-red-1' | Add-HLFindingFingerprint -Parts @('one')
            }
        }
        $script:Typed = New-Object System.Collections.Generic.List[string]
        $script:Answer = ''
        $script:Handler = {
            $Phrase = $args[2]
            if ($Phrase) { $script:Typed.Add($Phrase); return $script:Answer }
            return $false
        }
        $script:Repo = Join-Path $TestDrive 'repo'
        $null = New-Item -ItemType Directory -Path $script:Repo -Force
        [IO.File]::WriteAllText((Join-Path $script:Repo 'a.txt'), 'x')
        [IO.File]::WriteAllText((Join-Path $script:Repo 'package.json'), '{}')

    function Get-Task {
        param([string]$Id)
        $task = Get-HLATaskCatalog | Where-Object { $_.Id -eq $Id }
        if (-not $task) { throw "No catalog entry '$Id'" }
        $task
    }

    function Get-ButtonText {
        param($Task, $Findings, $Call, [bool]$Remote = $false)
        InModuleScope HaltLaunchApp -Parameters @{ Task = $Task; Findings = $Findings; Call = $Call; Remote = $Remote } {
            param($Task, $Findings, $Call, $Remote)
            $view = Import-HLAXaml -Name 'ResultView'
            $host1 = New-Object System.Windows.Controls.ContentControl
            $host1.Tag = @{ Task = $Task; Call = $Call }
            $result = [pscustomobject]@{ Verdict = 'Stop'; Summary = 's'; JsonPath = ''; TextPath = ''; Findings = @($Findings) }
            $outcome = [pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Remote = $Remote; Result = $result; Error = '' }
            Set-HLAResultView -View $view -Outcome $outcome -Task $Task -ResultHost $host1
            $panel = Get-HLAControl -Root $view -Name 'FindingsPanel'
            foreach ($row in $panel.Children) {
                foreach ($child in $row.Tag.Panel.Children) {
                    if ($child -is [System.Windows.Controls.Button]) { [string]$child.Content }
                }
            }
        }
    }
}

Describe 'Which findings get the Override button' {
    It 'offers Override for a Red finding with an id and a fingerprint, on each of the five commands' {
        foreach ($id in 'check-repo', 'scan-repo', 'check-model', 'check-installer', 'check-pip') {
            Get-HLAFindingAction -Task (Get-Task $id) -Finding (Get-RedFinding) | Should -Be 'Override' -Because $id
        }
    }

    It 'offers Remove for an overridden finding on those commands' {
        foreach ($id in 'check-repo', 'scan-repo', 'check-model', 'check-installer', 'check-pip') {
            Get-HLAFindingAction -Task (Get-Task $id) -Finding (Get-RedFinding -Severity 'Overridden') | Should -Be 'RemoveOverride' -Because $id
        }
    }

    It 'offers nothing for <Name>' -ForEach @(
        @{ Name = 'a Red finding with no id'; Finding = (Get-RedFinding -Id '') }
        @{ Name = 'a Red finding with no fingerprint at all'; Finding = (Get-RedFinding -Fingerprint $null) }
        @{ Name = 'a Red finding with an empty fingerprint'; Finding = (Get-RedFinding -Fingerprint '') }
        @{ Name = 'a Red finding with a blank fingerprint'; Finding = (Get-RedFinding -Fingerprint '   ') }
        @{ Name = 'a Red finding whose fingerprint is unreadable'; Finding = (Get-RedFinding -Fingerprint 'unreadable') }
        @{ Name = 'a NOT CHECKED (Gap) finding'; Finding = (Get-RedFinding -Severity 'Gap') }
        @{ Name = 'an Info finding'; Finding = (Get-RedFinding -Severity 'Info') }
        @{ Name = 'a Green finding'; Finding = (Get-RedFinding -Severity 'Green') }
    ) {
        Get-HLAFindingAction -Task (Get-Task 'scan-repo') -Finding $Finding | Should -BeNullOrEmpty
    }

    It 'offers nothing for known malware' {
        $f = Get-RedFinding
        $f | Add-Member -NotePropertyName KnownMalware -NotePropertyValue $true
        Get-HLAFindingAction -Task (Get-Task 'scan-repo') -Finding $f | Should -BeNullOrEmpty
    }

    It 'still offers Override when KnownMalware is present and false' {
        $f = Get-RedFinding
        $f | Add-Member -NotePropertyName KnownMalware -NotePropertyValue $false
        Get-HLAFindingAction -Task (Get-Task 'scan-repo') -Finding $f | Should -Be 'Override'
    }

    It 'offers nothing on a task whose command has no -Override' {
        foreach ($id in 'lockdown-audit', 'audit-mcp', 'scan-system', 'baseline', 'safe-chain') {
            Get-HLAFindingAction -Task (Get-Task $id) -Finding (Get-RedFinding) | Should -BeNullOrEmpty -Because $id
            Get-HLAFindingAction -Task (Get-Task $id) -Finding (Get-RedFinding -Severity 'Overridden') | Should -BeNullOrEmpty -Because $id
        }
    }

    It 'leaves Accept and Stop accepting as they were' {
        $amber = [pscustomobject]@{ Id = 'x'; Severity = 'Amber'; Title = 't' }
        Get-HLAFindingAction -Task (Get-Task 'lockdown-audit') -Finding $amber | Should -Be 'Accept'
        Get-HLAFindingAction -Task (Get-Task 'scan-repo') -Finding $amber | Should -Be 'Accept'
        Get-HLAFindingAction -Task (Get-Task 'check-installer') -Finding $amber | Should -BeNullOrEmpty -Because 'check-installer cannot accept'
        Get-HLAFindingAction -Task (Get-Task 'lockdown-audit') -Finding ([pscustomobject]@{ Id = 'x'; Severity = 'Accepted' }) | Should -Be 'Unaccept'
    }
}

Describe 'The call the Override button makes' {
    It 'repeats the last call and adds -Override and -Reason' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\code\repo'; SkipOnline = $true }
        $call = ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding) -Action Override -Reason 'I read it' -Call $last
        $call.Function | Should -Be 'Invoke-HLRepositoryScan'
        $call.Parameters.Keys | Sort-Object | Should -Be @('Override', 'PassThru', 'Path', 'Reason', 'SkipOnline')
        $call.Parameters.Path | Should -Be 'C:\code\repo'
        $call.Parameters.SkipOnline | Should -BeTrue
        $call.Parameters.Override | Should -Be 'test-red-1'
        $call.Parameters.Reason | Should -Be 'I read it'
        $call.Note | Should -Be ''
    }

    It 'does not change the call it repeats' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\code\repo'; InstallDependencies = $true }
        $before = ($last.Parameters.Keys | Sort-Object) -join ','
        $null = ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding) -Action Override -Reason 'r' -Call $last
        ($last.Parameters.Keys | Sort-Object) -join ',' | Should -Be $before
        $last.Parameters.InstallDependencies | Should -BeTrue
    }

    It 'never adds an install switch the original call did not have' {
        foreach ($id in 'scan-repo', 'check-pip') {
            $values = if ($id -eq 'scan-repo') { @{ Path = 'C:\r' } } else { @{ Name = 'requests'; Install = $false; Venv = 'C:\v' } }
            $last = ConvertTo-HLATaskCall -Task (Get-Task $id) -Values $values
            $call = ConvertTo-HLAFindingActionCall -Task (Get-Task $id) -Finding (Get-RedFinding) -Action Override -Reason 'r' -Call $last
            @($call.Parameters.Keys | Where-Object { $_ -match '^Install' }).Count | Should -Be 0 -Because $id
            $call.Note | Should -Be ''
        }
    }

    It 'drops -InstallDependencies and says so: overriding and installing are two decisions' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r'; InstallDependencies = $true }
        $call = ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding) -Action Override -Reason 'r' -Call $last
        $call.Parameters.ContainsKey('InstallDependencies') | Should -BeFalse
        $call.Parameters.Path | Should -Be 'C:\r'
        $call.Note | Should -Match 'not install'
        $call.Note | Should -Match 'InstallDependencies|install'
    }

    It 'drops -Install and its -Venv for check-pip, and says so' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'check-pip') -Values @{ Name = 'requests==2.32.0'; Install = $true; Venv = 'C:\v' }
        $last.Parameters.Install | Should -BeTrue
        $call = ConvertTo-HLAFindingActionCall -Task (Get-Task 'check-pip') -Finding (Get-RedFinding) -Action Override -Reason 'r' -Call $last
        $call.Parameters.Keys | Sort-Object | Should -Be @('Name', 'Override', 'PassThru', 'Reason')
        $call.Note | Should -Match 'not install'
    }

    It 'builds the remove call from the last call without an old -Override or -Reason' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r' }
        $withOverride = ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding) -Action Override -Reason 'r' -Call $last
        $remove = ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding -Severity Overridden) -Action RemoveOverride -Call $withOverride
        $remove.Parameters.Keys | Sort-Object | Should -Be @('PassThru', 'Path', 'RemoveOverride')
        $remove.Parameters.RemoveOverride | Should -Be 'test-red-1'
    }

    It 'needs a one-line reason and a call to repeat' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r' }
        { ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding) -Action Override -Reason '  ' -Call $last } | Should -Throw 'A reason is needed.'
        { ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding) -Action Override -Reason "a`nb" -Call $last } | Should -Throw '*one line*'
        { ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding (Get-RedFinding) -Action Override -Reason 'r' } | Should -Throw '*earlier*'
    }

    It 'keeps the accept call exactly as it was' {
        $accept = ConvertTo-HLAFindingActionCall -Task (Get-Task 'audit-mcp') -Finding ([pscustomobject]@{ Id = 'x'; Severity = 'Amber' }) -Action Accept -Reason 'I use it'
        $accept.Parameters.Keys | Sort-Object | Should -Be @('Accept', 'PassThru', 'Reason')
    }
}

Describe 'The Override button in the result view' {
    BeforeAll { $script:Last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r' } }

    It 'is there for a Red finding that can be overridden, with the words the plan names' {
        @(Get-ButtonText (Get-Task 'scan-repo') @((Get-RedFinding)) $script:Last) | Should -Be @('Override at my own risk...')
    }

    It 'says Stop overriding for an overridden finding' {
        @(Get-ButtonText (Get-Task 'scan-repo') @((Get-RedFinding -Severity Overridden)) $script:Last) | Should -Be @('Remove the override')
    }

    It 'is not there for a result from a virtual machine' {
        @(Get-ButtonText (Get-Task 'scan-repo') @((Get-RedFinding)) $script:Last $true).Count | Should -Be 0
    }

    It 'is not there when there is no earlier call to repeat' {
        @(Get-ButtonText (Get-Task 'scan-repo') @((Get-RedFinding)) $null).Count | Should -Be 0
    }

    It 'is not there for a finding without a usable fingerprint, and a Gap never gets one' {
        @(Get-ButtonText (Get-Task 'scan-repo') @((Get-RedFinding -Fingerprint 'unreadable'), (Get-RedFinding -Severity Gap)) $script:Last).Count | Should -Be 0
    }

    It 'is not there on a command without -Override' {
        @(Get-ButtonText (Get-Task 'lockdown-audit') @((Get-RedFinding)) $script:Last).Count | Should -Be 0
    }
}

Describe 'Pressing the Override button' {
    BeforeEach {
        Mock -ModuleName HaltLaunchApp Invoke-HLAUiTask { }
        Mock -ModuleName HaltLaunchApp Show-HLAReasonDialog { 'I read it' }
        Mock -ModuleName HaltLaunchApp Get-HLATarget { '' }
        Mock -ModuleName HaltLaunchApp Set-HLAStatus { }
    }
    BeforeAll {
        function Invoke-Press {
            param($Last, [string]$Action = 'Override')
            InModuleScope HaltLaunchApp -Parameters @{ Last = $Last; Action = $Action } {
                param($Last, $Action)
                $task = Get-HLATaskCatalog | Where-Object Id -eq 'scan-repo'
                $f = [pscustomobject]@{ Id = 'test-red-1'; Severity = $(if ($Action -eq 'Override') { 'Red' } else { 'Overridden' }); Title = 'a red'; Fingerprint = 'abc' }
                $resultHost = New-Object System.Windows.Controls.ContentControl
                $resultHost.Tag = @{ Task = $task; Call = $Last }
                Invoke-HLAFindingButton -Target @{ Task = $task; Finding = $f; Action = $Action; ResultHost = $resultHost }
            }
        }
    }

    It 'asks for the reason, then runs the repeated call with -Override and -Reason' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r'; SkipOnline = $true }
        Invoke-Press $last
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAReasonDialog -Times 1 -Exactly
        Should -Invoke -ModuleName HaltLaunchApp Invoke-HLAUiTask -Times 1 -Exactly -ParameterFilter {
            $Call.Function -eq 'Invoke-HLRepositoryScan' -and $Call.Parameters.Override -eq 'test-red-1' -and $Call.Parameters.Reason -eq 'I read it' -and $Call.Parameters.Path -eq 'C:\r' -and $Call.Parameters.SkipOnline
        }
    }

    It 'stores and runs nothing when the reason box is cancelled' {
        Mock -ModuleName HaltLaunchApp Show-HLAReasonDialog { '' }
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r' }
        Invoke-Press $last
        Should -Invoke -ModuleName HaltLaunchApp Invoke-HLAUiTask -Times 0 -Exactly
    }

    It 'tells the person, before they commit, that the install step is left out' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r'; InstallDependencies = $true }
        Invoke-Press $last
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAReasonDialog -Times 1 -Exactly -ParameterFilter { $GivesUp -match 'not install' }
        Should -Invoke -ModuleName HaltLaunchApp Invoke-HLAUiTask -Times 1 -Exactly -ParameterFilter { -not $Call.Parameters.ContainsKey('InstallDependencies') }
        Should -Invoke -ModuleName HaltLaunchApp Set-HLAStatus -ParameterFilter { $Text -match 'not install' }
    }

    It 'refuses while "Run on" names a virtual machine' {
        Mock -ModuleName HaltLaunchApp Get-HLATarget { 'dev-vm' }
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r' }
        Invoke-Press $last
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAReasonDialog -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunchApp Invoke-HLAUiTask -Times 0 -Exactly
    }

    It 'removes an override without asking for a reason' {
        $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = 'C:\r' }
        Invoke-Press $last 'RemoveOverride'
        Should -Invoke -ModuleName HaltLaunchApp Show-HLAReasonDialog -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunchApp Invoke-HLAUiTask -Times 1 -Exactly -ParameterFilter { $Call.Parameters.RemoveOverride -eq 'test-red-1' }
    }
}

Describe 'The repeated call, run for real: only a typed phrase stores an override' {
    BeforeEach {
        if (Test-Path -LiteralPath $script:OverrideFile) { Remove-Item -LiteralPath $script:OverrideFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $script:Typed.Clear()
        $script:Answer = ''
        Set-HLConfirmHandler -Handler $script:Handler
    }
    AfterAll { Set-HLConfirmHandler -Handler $null }

    BeforeAll {
        function Get-OverrideCall {
            param([switch]$WithInstall)
            $values = @{ Path = $script:Repo; SkipOnline = $true; InstallDependencies = [bool]$WithInstall }
            $last = ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values $values
            $firstParameters = $last.Parameters
            $first = Invoke-HLRepositoryScan @firstParameters 3>$null 6>$null
            $red = @($first.Findings | Where-Object Severity -eq 'Red')[0]
            ConvertTo-HLAFindingActionCall -Task (Get-Task 'scan-repo') -Finding $red -Action Override -Reason 'I read it' -Call $last
        }
    }

    It 'stores nothing when the typed dialog is closed (it answers an empty text)' {
        $call = Get-OverrideCall
        $parameters = $call.Parameters
        $out = Invoke-HLRepositoryScan @parameters 3>$null 6>$null
        $script:Typed.Count | Should -Be 1
        $script:Typed[0] | Should -Be 'I accept the risk'
        Test-Path -LiteralPath $script:OverrideFile | Should -BeFalse
        $out.Verdict | Should -Be 'Stop'
    }

    It 'stores nothing for the wrong text' {
        $script:Answer = 'I do not accept'
        $call = Get-OverrideCall
        $parameters = $call.Parameters
        $null = Invoke-HLRepositoryScan @parameters 3>$null 6>$null
        Test-Path -LiteralPath $script:OverrideFile | Should -BeFalse
    }

    It 'stores the override only when the exact phrase is typed' {
        $script:Answer = 'I accept the risk'
        $call = Get-OverrideCall
        $parameters = $call.Parameters
        $out = Invoke-HLRepositoryScan @parameters 3>$null 6>$null
        Test-Path -LiteralPath $script:OverrideFile | Should -BeTrue
        $out.Verdict | Should -Not -Be 'Stop' -Because 'the STOP finding is overridden (SkipOnline leaves a NOT CHECKED item, so the verdict is Incomplete)'
        @($out.Findings | Where-Object Severity -eq 'Red').Count | Should -Be 0
        @($out.Findings | Where-Object Severity -eq 'Overridden').Count | Should -Be 1
    }

    It 'never installs: the original call asked to install, the repeated call does not' {
        $script:Answer = 'I accept the risk'
        $call = Get-OverrideCall -WithInstall
        $call.Parameters.ContainsKey('InstallDependencies') | Should -BeFalse
        $parameters = $call.Parameters
        $null = Invoke-HLRepositoryScan @parameters 3>$null 6>$null
        Should -Invoke -ModuleName HaltLaunch Install-HLRepoDependency -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0 -Exactly
    }
}
