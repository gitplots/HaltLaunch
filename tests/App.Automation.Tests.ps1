BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
}

Describe 'Get-HLAAutomationState' {
    BeforeEach {
        $script:LogFile = Join-Path $TestDrive ([guid]::NewGuid().ToString('N') + '.log')
        Mock -ModuleName HaltLaunchApp Get-HLAAutomationLogPath { $LogFile }
        Mock -ModuleName HaltLaunchApp Test-HLAWatcherRunning { $false }
        Mock -ModuleName HaltLaunchApp Get-HLAScheduledTaskRow { [pscustomobject]@{ Found = $false; State = ''; LastRun = ''; LastResult = '' } }
    }

    It 'lists the three tasks as not registered, with the script that registers them' {
        $state = Get-HLAAutomationState
        @($state.Tasks | ForEach-Object { $_.Name }) | Should -Be @('HaltLaunch Watcher', 'HaltLaunch Weekly Review', 'HaltLaunch Admin Audit')
        $state.Tasks | ForEach-Object { $_.Registered | Should -BeExactly $false }
        $state.SetupCommand | Should -Be "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$(Join-Path (Split-Path -Parent $PSScriptRoot) 'setup\Register-HaltLaunchTasks.ps1')'"
        $state.WatcherRunning | Should -BeFalse
        @($state.LogTail).Count | Should -Be 0
    }

    It 'shows a registered task with its state and last run, and then needs no setup command' {
        Mock -ModuleName HaltLaunchApp Get-HLAScheduledTaskRow { [pscustomobject]@{ Found = $true; State = 'Ready'; LastRun = '2026-12-13 10:00'; LastResult = 'OK (0)' } }
        $state = Get-HLAAutomationState
        $state.Tasks[1].Registered | Should -BeExactly $true
        $state.Tasks[1].State | Should -Be 'Ready'
        $state.Tasks[1].LastRun | Should -Be '2026-12-13 10:00'
        $state.SetupCommand | Should -Be ''
    }

    It 'says unknown, not "not registered", for a task that cannot be looked at' {
        Mock -ModuleName HaltLaunchApp Get-HLAScheduledTaskRow { throw 'Access is denied.' }
        $state = Get-HLAAutomationState
        $state.Tasks | ForEach-Object { $_.Registered | Should -Be 'unknown' }
        $state.SetupCommand | Should -Be ''
    }

    It 'gives the last 30 lines of the automation log' {
        1..45 | ForEach-Object { "line $_" } | Set-Content -LiteralPath $LogFile -Encoding UTF8
        $tail = @((Get-HLAAutomationState).LogTail)
        $tail.Count | Should -Be 30
        $tail[0] | Should -Be 'line 16'
        $tail[-1] | Should -Be 'line 45'
    }

    It 'turns "Check Downloads now" off while the watcher runs, and says why' {
        Mock -ModuleName HaltLaunchApp Test-HLAWatcherRunning { $true }
        $state = Get-HLAAutomationState
        $state.WatcherRunning | Should -BeTrue
        $state.WatchNow.Enabled | Should -BeFalse
        $state.WatchNow.Text | Should -Be 'The watcher is running and looks every 30 seconds.'
    }

    It 'leaves "Check Downloads now" on when no watcher runs' {
        (Get-HLAAutomationState).WatchNow.Enabled | Should -BeTrue
    }
}

Describe 'Get-HLAAdminStep' {
    It 'only names scripts in setup\, for the user to run; it starts nothing itself' {
        $steps = @(Get-HLAAdminStep)
        $steps.Count | Should -BeGreaterOrEqual 4
        foreach ($step in $steps) {
            $step.Command | Should -Match '^powershell\.exe -NoProfile -ExecutionPolicy RemoteSigned -File ''[^'']+\\setup\\[A-Za-z-]+\.ps1''( -[A-Za-z]+)*$'
            $step.Command | Should -Not -Match '(?<![A-Za-z])\.\\setup\\'
            $step.Command | Should -Not -Match 'Start-Process|RunAs'
            $step.Title | Should -Not -BeNullOrEmpty
            $step.What | Should -Not -BeNullOrEmpty
            $step.GivesUp | Should -Not -BeNullOrEmpty
        }
        $setup = Join-Path (Split-Path -Parent $PSScriptRoot) 'setup'
        $head = "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "
        @($steps | ForEach-Object { $_.Command }) | Should -Contain "${head}'$setup\Register-HaltLaunchTasks.ps1'"
        @($steps | ForEach-Object { $_.Command }) | Should -Contain "${head}'$setup\Register-HaltLaunchTasks.ps1' -Unregister"
        @($steps | ForEach-Object { $_.Command }) | Should -Contain "${head}'$setup\Enable-Isolation.ps1'"
        @($steps | ForEach-Object { $_.Command }) | Should -Contain "${head}'$setup\Enable-Isolation.ps1' -IncludeHyperV"
    }

    It 'names only scripts that exist' {
        foreach ($step in Get-HLAAdminStep) {
            Test-Path -LiteralPath (Join-Path (Join-Path $PSScriptRoot '..\setup') $step.Script) | Should -BeTrue
        }
    }

    It 'the app code never starts an elevated process' {
        $code = Get-ChildItem (Join-Path $PSScriptRoot '..\app') -Recurse -Include *.ps1, *.psm1 | Get-Content -Raw
        ($code -join "`n") | Should -Not -Match '(?i)-Verb\s+RunAs|ExecutionPolicy\s+Bypass|Invoke-Expression|\biex\b'
    }
}

Describe 'Get-HLASettingsState' {
    BeforeEach {
        $script:SecretFolder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $SecretFolder -Force
        Mock -ModuleName HaltLaunchApp Get-HLASecretFolder { $SecretFolder }
    }

    It 'lists the secrets by name with stored yes or no, and holds no value' {
        Set-Content -LiteralPath (Join-Path $SecretFolder 'GmailAppPassword.dpapi') -Value 'TOP-SECRET-BYTES'
        $state = Get-HLASettingsState
        @($state.Secrets | ForEach-Object { $_.Name }) | Should -Be @('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')
        ($state.Secrets | Where-Object Name -eq 'GmailAppPassword').Stored | Should -BeExactly $true
        ($state.Secrets | Where-Object Name -eq 'VirusTotalApiKey').Stored | Should -BeExactly $false
        foreach ($secret in $state.Secrets) {
            @($secret.PSObject.Properties | ForEach-Object { $_.Name }) | Sort-Object | Should -Be @('Name', 'Stored', 'UsedFor')
        }
        ($state | ConvertTo-Json -Depth 6) | Should -Not -Match 'TOP-SECRET-BYTES'
    }

    It 'never reads a secret file' {
        Mock -ModuleName HaltLaunchApp Get-Content { throw 'a file was read' }
        { Get-HLASettingsState } | Should -Not -Throw
    }

    It 'says whether Safe Chain is installed and which version is pinned, and lists the tools' {
        $state = Get-HLASettingsState
        $state.SafeChain.Pinned | Should -Match '^\d+\.\d+\.\d+$'
        $state.SafeChain.Installed | Should -BeOfType [bool]
        @($state.Prerequisites | ForEach-Object { $_.Name }) | Should -Contain 'Docker'
        $state.Prerequisites | ForEach-Object { $_.Found | Should -BeOfType [bool] }
    }
}

Describe 'The automation and settings tasks' {
    BeforeAll {
        function Get-Task {
            param([string]$Id)
            Get-HLATaskCatalog | Where-Object { $_.Id -eq $Id }
        }
    }

    It 'check Downloads now is one look, never the endless watcher' {
        $call = ConvertTo-HLATaskCall -Task (Get-Task 'watch-once') -Values @{}
        $call.Function | Should -Be 'Start-HLWatcher'
        $call.Parameters.Once | Should -BeExactly $true
    }

    It 'the weekly review sends no email unless the box is unticked' {
        $task = Get-Task 'weekly-review'
        ($task.Inputs | Where-Object Name -eq 'NoEmail').Default | Should -BeTrue
        (ConvertTo-HLATaskCall -Task $task -Values @{ Days = '7'; NoEmail = $true }).Parameters.NoEmail | Should -BeTrue
        (ConvertTo-HLATaskCall -Task $task -Values @{ Days = '7'; NoEmail = $false }).Parameters.ContainsKey('NoEmail') | Should -BeFalse
    }

    It 'has the test alert and the Safe Chain test' {
        (Get-Task 'test-alert').Function | Should -Be 'Send-HLTestAlert'
        (Get-Task 'safe-chain').Function | Should -Be 'Test-HLSafeChain'
        (ConvertTo-HLATaskCall -Task (Get-Task 'safe-chain') -Values @{}).Parameters.ContainsKey('PassThru') | Should -BeFalse
    }
}

Describe 'The automation and settings screens' {
    BeforeAll {
        function Get-ShownText {
            param($Root)
            $found = New-Object System.Collections.Generic.List[string]
            $queue = New-Object System.Collections.Queue
            $queue.Enqueue($Root)
            while ($queue.Count -gt 0) {
                $item = $queue.Dequeue()
                if ($item -is [System.Windows.Controls.TextBlock] -or $item -is [System.Windows.Controls.TextBox]) { $found.Add($item.Text) }
                elseif ($item -is [System.Windows.Controls.Button]) { $found.Add([string]$item.Content) }
                if ($item -is [System.Windows.DependencyObject]) {
                    foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) }
                }
            }
            $found.ToArray()
        }
    }

    It 'the automation screen shows the tasks, the register command and the watcher note' {
        $screen = InModuleScope HaltLaunchApp {
            Mock Get-HLAAutomationLogPath { Join-Path $TestDrive 'none.log' }
            Mock Test-HLAWatcherRunning { $true }
            Mock Get-HLAScheduledTaskRow { [pscustomobject]@{ Found = $false; State = ''; LastRun = ''; LastResult = '' } }
            Initialize-HLAApplication
            New-HLAAutomationScreen
        }
        $text = Get-ShownText $screen
        $text | Should -Contain 'HaltLaunch Watcher'
        $text | Should -Contain 'Not registered'
        $text | Should -Contain ("powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '" + (Join-Path (Split-Path -Parent $PSScriptRoot) 'setup\Register-HaltLaunchTasks.ps1') + "'")
        $text | Should -Contain 'The watcher is running and looks every 30 seconds.'
        $text | Should -Contain 'Copy'
    }

    It 'the settings screen shows secrets by name and the admin steps' {
        $screen = InModuleScope HaltLaunchApp {
            Mock Get-HLASecretFolder { $TestDrive }
            Initialize-HLAApplication
            New-HLASettingsScreen
        }
        $text = Get-ShownText $screen
        $text | Should -Contain 'GmailAppPassword'
        $text | Should -Contain 'Set or change secrets...'
        $text | Should -Contain ("powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '" + (Join-Path (Split-Path -Parent $PSScriptRoot) 'setup\Enable-Isolation.ps1') + "'")
    }
}

Describe 'A task that returns findings without a verdict' {
    It 'is shown as findings under the worst colour, not as plain DONE' {
        $view = InModuleScope HaltLaunchApp {
            Initialize-HLAApplication
            $view = Import-HLAXaml -Name 'ResultView'
            $result = @(
                [pscustomobject]@{ Severity = 'Green'; Title = 'fine'; Detail = ''; Advice = ''; Source = 'Safe Chain' }
                [pscustomobject]@{ Severity = 'Red'; Title = 'verify FAILED'; Detail = ''; Advice = ''; Source = 'Safe Chain' }
            )
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Result = $result; Error = '' })
            $view
        }
        $view.FindName('VerdictWord').Text | Should -Be 'STOP'
        $view.FindName('FindingsPanel').Children.Count | Should -Be 2
    }
}
