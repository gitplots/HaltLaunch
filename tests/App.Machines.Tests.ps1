BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:SetupScript = Join-Path $PSScriptRoot '..\setup\Enable-VMAccess.ps1'

    function Get-TestCredential {
        $secure = New-Object System.Security.SecureString
        foreach ($c in 'not-a-real-one'.ToCharArray()) { $secure.AppendChar($c) }
        New-Object System.Management.Automation.PSCredential('vmuser', $secure)
    }
}

Describe 'Test-HLAVMAccess and the Machines model' {
    It 'says Hyper-V is not installed when the Hyper-V commands are missing' {
        InModuleScope HaltLaunchApp {
            Mock Test-HLAHyperVInstalled { $false }
            $a = Test-HLAVMAccess
            $a.HyperV | Should -BeFalse
            $a.Text | Should -Match 'Hyper-V is not installed'
            $a.Text | Should -Match '-File ''[^'']*setup\\Enable-Isolation\.ps1'' -IncludeHyperV'
        }
    }

    It 'checks the Hyper-V Administrators group by its SID in the current token' {
        InModuleScope HaltLaunchApp {
            Mock Test-HLAHyperVInstalled { $true }
            Mock Get-HLATokenGroupSid { @('S-1-5-32-545') }
            (Test-HLAVMAccess).InGroup | Should -BeFalse
            Mock Get-HLATokenGroupSid { @('S-1-5-32-545', 'S-1-5-32-578') }
            (Test-HLAVMAccess).InGroup | Should -BeTrue
        }
    }

    It 'not in the group: shows the admin script line and asks Hyper-V nothing' {
        InModuleScope HaltLaunchApp {
            Mock Test-HLAHyperVInstalled { $true }
            Mock Get-HLATokenGroupSid { @('S-1-5-32-545') }
            Mock Get-HLAHyperVVMName { throw 'must not be asked' }
            Mock New-HLAVMSession { throw 'must not be called' }
            Mock Get-HLAAppConfigPath { Join-Path $TestDrive 'none\app.json' }
            $state = Get-HLAMachineState
            $state.Access.InGroup | Should -BeFalse
            $state.Access.Text | Should -Match '-File ''[^'']*setup\\Enable-VMAccess\.ps1'''
            @($state.Available).Count | Should -Be 0
            Should -Invoke New-HLAVMSession -Times 0 -Exactly
        }
    }

    It 'in the group: offers the VM names Hyper-V lists' {
        InModuleScope HaltLaunchApp {
            Mock Test-HLAHyperVInstalled { $true }
            Mock Get-HLATokenGroupSid { @('S-1-5-32-578') }
            Mock Get-HLAHyperVVMName { @('Dev VM (1)', 'Win11-Test') }
            Mock Get-HLAAppConfigPath { Join-Path $TestDrive 'none\app.json' }
            (Get-HLAMachineState).Available | Should -Be @('Dev VM (1)', 'Win11-Test')
        }
    }

    It 'has the admin step with what it gives up' {
        $step = @(Get-HLAAdminStep -Area Machines)
        $step.Count | Should -Be 2
        $full = "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '" + (Join-Path (Split-Path -Parent $PSScriptRoot) 'setup\Enable-VMAccess.ps1') + "'"
        $step[0].Command | Should -Be $full
        $step[1].Command | Should -Be "$full -Remove"
        $step[0].GivesUp | Should -Match 'every virtual machine'
    }
}

Describe 'The machine list (app.json)' {
    It 'stores names only: no user name, no password' {
        InModuleScope HaltLaunchApp {
            $path = Join-Path $TestDrive 'cfg\app.json'
            Mock Get-HLAAppConfigPath { $path }
            @(Get-HLAMachine).Count | Should -Be 0
            Add-HLAMachine -VMName 'Dev VM (1)'
            Add-HLAMachine -VMName 'Win11-Test'
            Add-HLAMachine -VMName 'dev vm (1)'
            Get-HLAMachine | Should -Be @('Dev VM (1)', 'Win11-Test')
            $text = Get-Content -LiteralPath $path -Raw
            $text | Should -Not -Match '(?i)password|credential|username|vmuser|secret'
            (ConvertFrom-Json $text).PSObject.Properties.Name | Should -Be @('Machines')
            Remove-HLAMachine -VMName 'Dev VM (1)'
            Get-HLAMachine | Should -Be @('Win11-Test')
        }
    }

    It 'refuses an empty or odd name and survives a broken file' {
        InModuleScope HaltLaunchApp {
            $path = Join-Path $TestDrive 'cfg2\app.json'
            Mock Get-HLAAppConfigPath { $path }
            { Add-HLAMachine -VMName '   ' } | Should -Throw
            { Add-HLAMachine -VMName "bad`nname" } | Should -Throw
            { Add-HLAMachine -VMName ('x' * 101) } | Should -Throw
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force
            Set-Content -LiteralPath $path -Value '{ not json'
            @(Get-HLAMachine).Count | Should -Be 0
            Set-Content -LiteralPath $path -Value '{"Machines":[{"a":1},"Good",5,""]}'
            Get-HLAMachine | Should -Be @('Good')
        }
    }
}

Describe 'Get-HLAMachineReportRoot' {
    It 'is a folder beside the reports folder, with a safe name' {
        InModuleScope HaltLaunchApp {
            Get-HLAMachineReportRoot -VMName 'Dev VM (1)' -Base 'C:\Users\u\Documents\SecurityReviews' | Should -Be 'C:\Users\u\Documents\SecurityReviews_Dev_VM__1_'
            Get-HLAMachineReportRoot -VMName '..\..\Windows' -Base 'C:\r\SecurityReviews' | Should -Be 'C:\r\SecurityReviews_.._.._Windows'
            Get-HLAMachineReportRoot -VMName 'x' | Should -Be (Join-Path $env:USERPROFILE 'Documents\SecurityReviews_x')
        }
    }
}

Describe 'Invoke-HLARemoteTask' {
    BeforeAll {
        $script:Root = Join-Path $TestDrive 'SecurityReviews_VM1'
        function Invoke-TestRemote {
            param([string]$Function = 'Get-HLExtensionAudit', [hashtable]$Parameters = @{ PassThru = $true })
            InModuleScope HaltLaunchApp -Parameters @{ F = $Function; P = $Parameters; C = (Get-TestCredential); R = $script:Root } {
                Invoke-HLARemoteTask -VMName 'VM1' -Credential $C -Function $F -Parameters $P -AllowedFunction @('Get-HLExtensionAudit') -MachineRoot $R
            }
        }
    }

    BeforeEach {
        Mock -ModuleName HaltLaunchApp New-HLAVMSession { 'session-1' }
        Mock -ModuleName HaltLaunchApp Remove-HLAVMSession { }
        Mock -ModuleName HaltLaunchApp Test-HLASessionElevated { $false }
        Mock -ModuleName HaltLaunchApp Copy-HLAVMFile { Set-Content -LiteralPath $Destination -Value 'copied' }
        Mock -ModuleName HaltLaunchApp Invoke-HLAVMCommand {
            [pscustomobject]@{ Verdict = 'Caution'; Summary = 's'; Findings = @()
                JsonPath = 'C:\Users\vmuser\Documents\SecurityReviews\2026-12-13\101500-audit-extensions.json'
                TextPath = 'C:\Users\vmuser\Documents\SecurityReviews\2026-12-13\101500-audit-extensions.txt' }
        }
    }

    It 'refuses a function that is not in the list before any session is opened' {
        { Invoke-TestRemote -Function 'Remove-Item' } | Should -Throw '*not a task that can run on a VM*'
        { Invoke-TestRemote -Function 'Invoke-HLIsolatedRun' } | Should -Throw '*not a task that can run on a VM*'
        Should -Invoke -ModuleName HaltLaunchApp New-HLAVMSession -Times 0 -Exactly -Scope It
    }

    It 'refuses an administrator session: nothing is invoked, the session is removed' {
        Mock -ModuleName HaltLaunchApp Test-HLASessionElevated { $true }
        { Invoke-TestRemote } | Should -Throw 'This VM account is an administrator, so everything would run elevated. Sign in with a standard account in the VM.'
        Should -Invoke -ModuleName HaltLaunchApp Invoke-HLAVMCommand -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunchApp Remove-HLAVMSession -Times 1 -Exactly -Scope It
    }

    It 'runs the task and copies both reports under the machine folder, never under SecurityReviews\' {
        $r = Invoke-TestRemote
        $r.Verdict | Should -Be 'Caution'
        $r.JsonPath | Should -Be (Join-Path $script:Root '2026-12-13\101500-audit-extensions.json')
        $r.TextPath | Should -Be (Join-Path $script:Root '2026-12-13\101500-audit-extensions.txt')
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunchApp Copy-HLAVMFile -Times 2 -Exactly -Scope It -ParameterFilter {
            $Destination.StartsWith($script:Root + '\') -and $Destination -notmatch '\\SecurityReviews\\'
        }
        Should -Invoke -ModuleName HaltLaunchApp Invoke-HLAVMCommand -Times 1 -Exactly -Scope It -ParameterFilter {
            $ArgumentList[0] -eq 'Get-HLExtensionAudit' -and $ArgumentList[1].PassThru -eq $true
        }
        Should -Invoke -ModuleName HaltLaunchApp Remove-HLAVMSession -Times 1 -Exactly -Scope It
    }

    It 'does not let the VM choose where a report lands on this PC, or what kind of file it is' {
        Mock -ModuleName HaltLaunchApp Invoke-HLAVMCommand {
            [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @()
                JsonPath = 'C:\x\..\..\..\Windows\evil.exe'
                TextPath = 'C:\Users\vmuser\Documents\SecurityReviews\..\..\..\up\1-a.txt' }
        }
        $r = Invoke-TestRemote
        $r.JsonPath | Should -Be ''
        $r.TextPath | Should -Match ([regex]::Escape($script:Root) + '\\\d{4}-\d{2}-\d{2}\\1-a\.txt$')
        Should -Invoke -ModuleName HaltLaunchApp Copy-HLAVMFile -Times 1 -Exactly -Scope It
    }

    It 'removes the session when the remote call throws' {
        Mock -ModuleName HaltLaunchApp Invoke-HLAVMCommand { throw 'remote boom' }
        { Invoke-TestRemote } | Should -Throw '*remote boom*'
        Should -Invoke -ModuleName HaltLaunchApp Remove-HLAVMSession -Times 1 -Exactly -Scope It
    }

    It 'keeps the result when a report cannot be copied back' {
        Mock -ModuleName HaltLaunchApp Copy-HLAVMFile { throw 'copy failed' }
        $r = Invoke-TestRemote
        $r.Verdict | Should -Be 'Caution'
        $r.TextPath | Should -Be ''
    }

    It 'the fixed remote script loads HaltLaunch from the install folder and calls only a named HaltLaunch function' {
        $text = InModuleScope HaltLaunchApp { (Get-HLARemoteScript).ToString() }
        $text | Should -Match ([regex]::Escape('Programs\HaltLaunch\HaltLaunch\HaltLaunch.psd1'))
        $text | Should -Not -Match 'Invoke-Expression|iex |Set-HLConfirmHandler'
        $text | Should -Match 'ModuleName'
    }
}

Describe 'The runner with a VM' {
    It 'refuses a task that cannot run on a VM, with a plain message, and stays usable' {
        $runner = New-HLARunner -ModulePath (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1')
        try {
            $call = [pscustomobject]@{ TaskId = 'x'; Function = 'Invoke-HLIsolatedRun'; Parameters = @{} }
            Start-HLATask -Runner $runner -Call $call -VMName 'VM1' -Credential (Get-TestCredential) -AllowedFunction @('Get-HLExtensionAudit') -MachineRoot (Join-Path $TestDrive 'r')
            $done = $null
            $deadline = (Get-Date).AddSeconds(20)
            while ($null -eq $done -and (Get-Date) -lt $deadline) {
                $done = @(Get-HLARunnerEvent -Runner $runner) | Where-Object { $_.Kind -eq 'Done' }
                Start-Sleep -Milliseconds 50
            }
            $done.Succeeded | Should -BeFalse
            $done.Remote | Should -BeTrue
            $done.Error | Should -Match 'not a task that can run on a VM'
        }
        finally { Close-HLARunner -Runner $runner }
    }

    It 'needs a credential and the list of allowed functions for a VM' {
        $runner = [pscustomobject]@{ Current = $null; Bridge = @{}; Runspace = $null; ModuleNames = @(); InitError = '' }
        $call = [pscustomobject]@{ TaskId = 'x'; Function = 'Get-HLExtensionAudit'; Parameters = @{} }
        { Start-HLATask -Runner $runner -Call $call -VMName 'VM1' } | Should -Throw '*credential*'
    }
}

Describe 'What can run on a VM' {
    It 'local-only tasks are not available with a VM selected; the others are' {
        $catalog = Get-HLATaskCatalog
        foreach ($task in $catalog) {
            Test-HLATaskAvailable -Task $task -Target '' | Should -BeTrue
            Test-HLATaskAvailable -Task $task -Target 'VM1' | Should -Be (-not $task.LocalOnly)
        }
        @($catalog | Where-Object { $_.Screen -in 'Isolate', 'Automation', 'Settings' -and -not $_.LocalOnly }).Count | Should -Be 0
    }

    It 'the functions allowed on a VM are those of the tasks that are not local-only' {
        $names = InModuleScope HaltLaunchApp { Get-HLARemoteFunctionName }
        $names | Should -Contain 'Get-HLExtensionAudit'
        $names | Should -Not -Contain 'Invoke-HLIsolatedRun'
        $names | Should -Not -Contain 'Start-HLWatcher'
        $names | Should -Not -Contain 'Show-HLDashboard'
    }

    It 'asks for the VM account once per app session and keeps it in memory only' {
        InModuleScope HaltLaunchApp {
            $script:HLAState = @{ Credentials = @{} }
            try {
                $secure = New-Object System.Security.SecureString
                $secure.AppendChar('x')
                Mock Read-HLACredential { New-Object System.Management.Automation.PSCredential('vmuser', $secure) }
                (Get-HLAMachineCredential -VMName 'VM1').UserName | Should -Be 'vmuser'
                (Get-HLAMachineCredential -VMName 'VM1').UserName | Should -Be 'vmuser'
                Should -Invoke Read-HLACredential -Times 1 -Exactly
                Mock Read-HLACredential { $null }
                Get-HLAMachineCredential -VMName 'VM2' | Should -BeNullOrEmpty
                $script:HLAState.Credentials.ContainsKey('VM2') | Should -BeFalse
            }
            finally { $script:HLAState = $null }
        }
    }
}

Describe 'The result view after a VM run' {
    It 'says that questions were answered No on the VM' {
        $text = InModuleScope HaltLaunchApp {
            Initialize-HLAApplication
            $view = Import-HLAXaml -Name 'ResultView'
            $result = [pscustomobject]@{ Verdict = 'Go'; Summary = 'fine'; Findings = @(); JsonPath = ''; TextPath = '' }
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Remote = $true; Result = $result; Error = '' })
            $view.FindName('SummaryText').Text
        }
        $text | Should -Match 'Questions were answered No on the VM\.'
        $local = InModuleScope HaltLaunchApp {
            $view = Import-HLAXaml -Name 'ResultView'
            $result = [pscustomobject]@{ Verdict = 'Go'; Summary = 'fine'; Findings = @(); JsonPath = ''; TextPath = '' }
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Remote = $false; Result = $result; Error = '' })
            $view.FindName('SummaryText').Text
        }
        $local | Should -Be 'fine'
    }
}

Describe 'The Machines screen' {
    It 'loads without Hyper-V access and shows the admin step' {
        $text = InModuleScope HaltLaunchApp {
            Mock Test-HLAHyperVInstalled { $true }
            Mock Get-HLATokenGroupSid { @('S-1-5-32-545') }
            Mock Get-HLAAppConfigPath { Join-Path $TestDrive 'scr\app.json' }
            Initialize-HLAApplication
            $screen = New-HLAMachinesScreen
            $found = New-Object System.Collections.Generic.List[string]
            $queue = New-Object System.Collections.Queue
            $queue.Enqueue($screen)
            while ($queue.Count -gt 0) {
                $item = $queue.Dequeue()
                if ($item -is [System.Windows.Controls.TextBlock] -or $item -is [System.Windows.Controls.TextBox]) { $found.Add($item.Text) }
                if ($item -is [System.Windows.DependencyObject]) { foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) } }
            }
            $found -join "`n"
        }
        $text | Should -Match 'Enable-VMAccess\.ps1'
        $text | Should -Match 'standard account'
    }
}

Describe 'setup\Enable-VMAccess.ps1' {
    BeforeAll {
        $script:Text = Get-Content -LiteralPath $script:SetupScript -Raw
        # The same script without the "must be admin" line, so its logic can run here with mocks.
        $script:Body = [scriptblock]::Create(($script:Text -replace '(?m)^#Requires -RunAsAdministrator\s*$', ''))
    }

    BeforeEach {
        Mock Get-LocalGroup { [pscustomobject]@{ Name = 'Hyper-V Administrators' } }
        Mock Get-LocalGroupMember { }
        Mock Add-LocalGroupMember { }
        Mock Remove-LocalGroupMember { }
    }

    It 'parses, must be run as administrator, and supports -WhatIf' {
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($script:Text, [ref]$null, [ref]$errors)
        @($errors).Count | Should -Be 0
        $script:Text | Should -Match '(?m)^#Requires -RunAsAdministrator'
        $script:Text | Should -Match 'SupportsShouldProcess'
        $script:Text | Should -Match 'S-1-5-32-578'
        $script:Text | Should -Not -Match 'Start-Process|-Verb\s+RunAs|Invoke-Expression'
    }

    It 'changes nothing with -WhatIf' {
        $null = & $script:Body -UserName 'PC\someone' -WhatIf
        $null = & $script:Body -UserName 'PC\someone' -Remove -WhatIf
        Should -Invoke Add-LocalGroupMember -Times 0 -Exactly -Scope It
        Should -Invoke Remove-LocalGroupMember -Times 0 -Exactly -Scope It
    }

    It 'adds the named account to the group by SID after a yes' {
        $out = & $script:Body -UserName 'PC\someone' -Confirm:$false
        Should -Invoke Add-LocalGroupMember -Times 1 -Exactly -Scope It -ParameterFilter { "$SID" -eq 'S-1-5-32-578' -and "$Member" -eq 'PC\someone' }
        ($out -join "`n") | Should -Match 'sign out'
    }

    It 'does nothing when the account is already a member, and removes with -Remove' {
        Mock Get-LocalGroupMember { [pscustomobject]@{ Name = 'PC\someone' } }
        $null = & $script:Body -UserName 'PC\someone' -Confirm:$false
        Should -Invoke Add-LocalGroupMember -Times 0 -Exactly -Scope It
        $null = & $script:Body -UserName 'PC\someone' -Remove -Confirm:$false
        Should -Invoke Remove-LocalGroupMember -Times 1 -Exactly -Scope It -ParameterFilter { "$SID" -eq 'S-1-5-32-578' -and "$Member" -eq 'PC\someone' }
    }

    It 'explains what to do when the group does not exist (Hyper-V not installed)' {
        Mock Get-LocalGroup { }
        $out = & $script:Body -UserName 'PC\someone' -Confirm:$false 3>&1
        ($out -join "`n") | Should -Match 'Enable-Isolation\.ps1 -IncludeHyperV'
        Should -Invoke Add-LocalGroupMember -Times 0 -Exactly -Scope It
    }
}

Describe 'A result that came from a VM' {
    BeforeAll {
        function Get-AcceptCount {
            param([bool]$Remote)
            InModuleScope HaltLaunchApp -Parameters @{ Remote = $Remote } {
                Initialize-HLAApplication
                $task = Get-HLATaskCatalog | Where-Object { $_.Id -eq 'lockdown-audit' }
                $finding = [pscustomobject]@{ Id = 'from-somewhere-1'; Severity = 'Amber'; Title = 'A finding'; Detail = ''; Advice = '' }
                $result = [pscustomobject]@{ Verdict = 'Caution'; Summary = 's'; Findings = @($finding); JsonPath = ''; TextPath = '' }
                $view = Import-HLAXaml -Name 'ResultView'
                Set-HLAResultView -View $view -Task $task -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Remote = $Remote; Result = $result; Error = '' })
                $count = 0
                $queue = New-Object System.Collections.Queue
                $queue.Enqueue($view)
                while ($queue.Count -gt 0) {
                    $item = $queue.Dequeue()
                    if ($item -is [System.Windows.Controls.Button] -and [string]$item.Content -eq 'Accept this finding...') { $count++ }
                    if ($item -is [System.Windows.DependencyObject]) { foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) } }
                }
                $count
            }
        }
    }

    It 'never gets an Accept button, even when "Run on" was switched back to this PC meanwhile' {
        Get-AcceptCount -Remote $false | Should -Be 1
        Get-AcceptCount -Remote $true | Should -Be 0
    }

    It '"Run on" cannot be changed while a task runs' {
        InModuleScope HaltLaunchApp {
            $script:HLAState = @{
                Busy = $false; Target = ''; StopButton = (New-Object System.Windows.Controls.Button)
                RunButtons = (New-Object System.Collections.Generic.List[object]); RunOn = (New-Object System.Windows.Controls.ComboBox)
            }
            try {
                Set-HLABusy -Busy $true
                $script:HLAState.RunOn.IsEnabled | Should -BeFalse
                Set-HLABusy -Busy $false
                $script:HLAState.RunOn.IsEnabled | Should -BeTrue
            }
            finally { $script:HLAState = $null }
        }
    }

    It 'the Hyper-V admin step says plainly that it is close to administrator rights on this PC' {
        (Get-HLAAdminStep -Area Machines)[0].GivesUp | Should -Match 'administrator rights on this PC'
        (Get-Content -LiteralPath $script:SetupScript -Raw) | Should -Match 'administrator rights on this PC'
    }
}
