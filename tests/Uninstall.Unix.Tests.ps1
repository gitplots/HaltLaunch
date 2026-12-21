# setup/Uninstall-HaltLaunch.ps1 on Linux and macOS. As in Uninstall.Tests.ps1 nothing real is
# removed: the script's functions are cut out and run against stand-ins for the other setup
# scripts, the questions and the password store, with every folder under $TestDrive.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Path = Join-Path $script:Root (Join-Path 'setup' 'Uninstall-HaltLaunch.ps1')
    $tokens = $null; $errors = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$tokens, [ref]$errors)
    $script:Text = Get-Content -LiteralPath $script:Path -Raw
    $functions = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
    $script:FunctionFile = Join-Path $TestDrive 'uninstall-functions.ps1'
    Set-Content -LiteralPath $script:FunctionFile -Value (($functions | ForEach-Object { $_.Extent.Text }) -join "`r`n`r`n") -Encoding UTF8
}

Describe 'the guided uninstaller on Linux and macOS' {
    BeforeAll { . $script:FunctionFile }
    BeforeEach {
        $script:Base = Join-Path $TestDrive "run-$([guid]::NewGuid().ToString('N'))"
        $script:Project = Join-Path $script:Base 'project'
        $script:Share = Join-Path $script:Base 'share'
        $script:Data = Join-Path $script:Share 'haltlaunch'
        $script:Reports = Join-Path (Join-Path $script:Base 'Documents') 'SecurityReviews'
        $script:AdminFolder = Join-Path (Join-Path $script:Base 'var') 'haltlaunch'
        foreach ($folder in (Join-Path $script:Project 'setup'), (Join-Path $script:Data 'secrets'), (Join-Path $script:Data 'tools'), $script:Reports, $script:AdminFolder) { $null = New-Item -ItemType Directory -Path $folder -Force }
        Set-Content -LiteralPath (Join-Path $script:Project 'README.md') -Value 'project'
        Set-Content -LiteralPath (Join-Path $script:Reports 'report.txt') -Value 'report'
        Set-Content -LiteralPath (Join-Path $script:Data 'settings.json') -Value '{}'
        Set-Content -LiteralPath (Join-Path $script:Data 'install.json') -Value '{ "root": "/somewhere", "mode": "Copy" }'
        Set-Content -LiteralPath (Join-Path (Join-Path $script:Data 'secrets') 'VirusTotalApiKey.sealed') -Value 'x'
        $script:Context = @{
            SetupFolder = (Join-Path $script:Project 'setup'); ProjectRoot = $script:Project; LocalAppData = $script:Share; DataRoot = $script:Data
            RegistryPath = ''; ProgramDataFolder = $script:AdminFolder; System = 'Linux'; RecordPath = (Join-Path $script:Data 'install.json')
        }
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:Yes = @()
        $script:KeyCleared = 0
        $script:KeyGoes = $true
        $script:SecretsStop = $false
        Mock Invoke-SetupScript {
            $script:Calls.Add("$Name $(($Arguments.Keys | Sort-Object | ForEach-Object { "-$_" + ':' + ($Arguments[$_] -join ',') }) -join ' ')")
            if ($Name -eq 'Install-HaltLaunchApp.ps1' -and $Arguments.ContainsKey('WhatIf')) { 'Uninstall HaltLaunch (the menu entry and the haltlaunch command) - this would be removed:'; '  file       /home/someone/.local/bin/haltlaunch'; 'Nothing was changed.' }
            # The secrets script, doing its job: the named secrets are gone afterwards (unless a test says it stops).
            if ($Name -eq 'Set-HaltLaunchSecrets.ps1' -and $Arguments.ContainsKey('Remove')) {
                if ($script:SecretsStop) { throw 'the secrets script stopped' }
                Get-ChildItem -LiteralPath (Join-Path $script:Data 'secrets') -File | Remove-Item -Force
            }
            if ($Name -eq 'Register-HaltLaunchUserTasks.ps1' -and $Arguments.ContainsKey('Status')) { 'watcher        in place  /home/someone/.config/systemd/user/haltlaunch-watcher.service'; 'weekly review  missing   /home/someone/.config/systemd/user/haltlaunch-weekly.timer' }
        }
        Mock Read-YesNo { $script:Asked.Add($Question); [bool]@($script:Yes | Where-Object { $Question -match $_ }).Count }
        Mock Clear-StoreKey { $script:KeyCleared++; $script:KeyGoes }
        Mock Get-HaltLaunchTaskName { throw 'the Windows task list must not be asked here' }
        Mock Test-HyperVAdministrator { throw 'the Windows group must not be asked here' }
        function Get-Snapshot { @(Get-ChildItem -LiteralPath $script:Base -Recurse -Force | ForEach-Object { $_.FullName } | Sort-Object) }
        function Invoke-Flow([switch]$PlanOnly) { Invoke-HaltLaunchUninstall -Context $script:Context -PlanOnly:$PlanOnly 6>$null }
    }

    It 'asks about its parts in order, and never about Windows Sandbox or Hyper-V' {
        $null = Invoke-Flow
        $script:Asked[0] | Should -Be 'Remove them?'
        $script:Asked[1] | Should -Match 'Switch them off and remove them'
        $script:Asked[2] | Should -Match 'remove it \(by running that line yourself\)'
        $script:Asked[3] | Should -Match 'Delete stored secrets'
        $script:Asked[4] | Should -Match 'Delete the saved settings and data'
        $script:Asked[5] | Should -Match 'add-on tools'
        $script:Asked.Count | Should -Be 6
        @($script:Asked | Where-Object { $_ -match 'undo them|Hyper-V|Sandbox' }).Count | Should -Be 0
    }
    It 'removes nothing when every answer is No' {
        $before = Get-Snapshot
        $r = Invoke-Flow
        Get-Snapshot | Should -Be $before
        @($script:Calls | Where-Object { $_ -notmatch '-WhatIf|-Status' }).Count | Should -Be 0
        $r.Removed.Count | Should -Be 0
        $r.AdminSteps.Count | Should -Be 0
        $script:KeyCleared | Should -Be 0
    }
    It 'with -WhatIf asks nothing, changes nothing and lists every part in this system''s words' {
        $before = Get-Snapshot
        $said = Invoke-HaltLaunchUninstall -Context $script:Context -PlanOnly 6>&1 | Out-String
        $script:Asked.Count | Should -Be 0
        Get-Snapshot | Should -Be $before
        foreach ($part in 'a\. The menu entry and the haltlaunch command', 'b\. Background tasks', 'c\. Stored secrets', 'd\. Saved settings', 'e\. Add-on tools', 'Nothing was changed') { $said | Should -Match $part }
        $said | Should -Not -Match 'f\. Isolation|Installed apps|admin window|ProgramData|the ZIP|Documents\\SecurityReviews'
        $said | Should -Match 'Documents/SecurityReviews'
        $said | Should -Match 'watcher\s+in place'
        $said | Should -Not -Match 'weekly review\s+missing' -Because 'a task that is not there is not listed for removal'
    }
    It 'removes your own background tasks itself, with the task script''s own -Unregister' {
        $script:Yes = @('Switch them off')
        $r = Invoke-Flow
        $script:Calls | Should -Contain 'Register-HaltLaunchUserTasks.ps1 -Confirm:False -Unregister:True'
        $r.Removed | Should -Contain 'Your own background tasks (the watcher and the weekly review)'
        $r.AdminSteps.Count | Should -Be 0
    }
    It 'only prints the sudo line for the admin audit: it is in the summary and nothing is run' {
        $script:Yes = @('remove it \(by running')
        # Line by line: Out-String would wrap the long line at the window's width.
        $said = @(Invoke-HaltLaunchUninstall -Context $script:Context 6>&1 | ForEach-Object { [string]$_ }) -join "`n"
        $line = "sudo pwsh -NoProfile -File '$(Join-Path (Join-Path $script:Project 'setup') 'Register-HaltLaunchAdminAudit.ps1')' -Unregister"
        $said | Should -Match ([regex]::Escape($line))
        $said | Should -Match 'never asks for your password'
        $said | Should -Match 'Still needs an admin step \(run each line yourself in a terminal\)'
        @($script:Calls | Where-Object { $_ -match 'Register-HaltLaunchAdminAudit' }).Count | Should -Be 0
        Test-Path -LiteralPath $script:AdminFolder | Should -BeTrue
    }
    It 'says the admin audit is not set up when its folder is not there' {
        Remove-Item -LiteralPath $script:AdminFolder -Recurse -Force
        $r = Invoke-Flow
        $r.Kept | Should -Contain 'The admin audit: it is not set up'
        @($script:Asked | Where-Object { $_ -match 'by running that line' }).Count | Should -Be 0
    }
    It 'never runs sudo or asks for a password itself' {
        $commands = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        $commands | Should -Not -Contain 'sudo'
        $commands | Should -Not -Contain 'su'
        $script:Text | Should -Not -Match 'AsSecureString|Get-Credential'
    }

    Context 'the key in the password store' {
        It 'is kept, without a question, while anything it locks is kept' {
            $script:Yes = @('Delete stored secrets')
            $said = Invoke-HaltLaunchUninstall -Context $script:Context 6>&1 | Out-String
            $said | Should -Match 'key in your password store is kept, because things it locks are being kept'
            @($script:Asked | Where-Object { $_ -match 'key' }).Count | Should -Be 0
            $script:KeyCleared | Should -Be 0
        }
        It 'is offered when the secrets and the data both go, and removed on a yes' {
            $script:Yes = @('Delete stored secrets', 'Delete the saved settings', 'Take that key out')
            $r = Invoke-Flow
            $script:KeyCleared | Should -Be 1
            $r.Removed | Should -Contain "HaltLaunch's key in your password store"
            Test-Path -LiteralPath $script:Data | Should -BeFalse -Because 'with the secrets and the data gone, the empty data folder goes too'
        }
        It 'is kept on a no' {
            $script:Yes = @('Delete stored secrets', 'Delete the saved settings')
            $r = Invoke-Flow
            $script:KeyCleared | Should -Be 0
            $r.Kept | Should -Contain "HaltLaunch's key in your password store"
        }
        It 'stays when a secret is still there after all (the secrets step stopped, or you kept one)' {
            $script:SecretsStop = $true
            $script:Yes = @('Delete stored secrets', 'Delete the saved settings', 'Take that key out')
            $r = Invoke-Flow
            $script:KeyCleared | Should -Be 0 -Because 'without the key the secret that is left could never be read again'
            $r.Kept | Should -Contain "HaltLaunch's key in your password store (something it locks is still there)"
            Test-Path -LiteralPath (Join-Path (Join-Path $script:Data 'secrets') 'VirusTotalApiKey.sealed') | Should -BeTrue
        }
        It 'says how to delete it by hand when the store does not let it go' {
            $script:KeyGoes = $false
            $script:Yes = @('Delete stored secrets', 'Delete the saved settings', 'Take that key out')
            $said = Invoke-HaltLaunchUninstall -Context $script:Context 6>&1 | Out-String
            $said | Should -Match 'could not be taken out of the password store\. You can delete it there yourself'
        }
    }

    It 'empties the data folder on a yes, and only that folder' {
        $script:Yes = @('Delete the saved settings')
        $null = Invoke-Flow
        Test-Path -LiteralPath (Join-Path $script:Data 'settings.json') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path (Join-Path $script:Data 'secrets') 'VirusTotalApiKey.sealed') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:Reports 'report.txt') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:Project 'README.md') | Should -BeTrue
    }
    It 'refuses to empty a folder that is not the data folder' {
        $script:Context.DataRoot = $script:Reports
        $script:Yes = @('Delete the saved settings')
        $r = Invoke-Flow
        Test-Path -LiteralPath (Join-Path $script:Reports 'report.txt') | Should -BeTrue
        @($r.Kept | Where-Object { $_ -match 'could not be removed' }).Count | Should -Be 1
    }
    It 'when HaltLaunch was copied, asks that the sudo line is run before the copied folder goes' {
        $script:Yes = @('^Remove them', 'remove it \(by running')
        $said = Invoke-HaltLaunchUninstall -Context $script:Context 6>&1 | Out-String
        $said | Should -Match 'The sudo line above uses a script in the copied HaltLaunch folder'
        $script:Asked | Should -Contain 'Have you run it?'
        @($script:Calls | Where-Object { $_ -match 'Install-HaltLaunchApp.ps1 -Confirm:False -Uninstall:True' }).Count | Should -Be 0 -Because 'the answer to "Have you run it?" was no'
    }
    It 'removes the menu entry and the command with the app installer''s own -Uninstall' {
        $script:Yes = @('^Remove them')
        $r = Invoke-Flow
        $script:Calls | Should -Contain 'Install-HaltLaunchApp.ps1 -Confirm:False -Uninstall:True'
        $r.Removed | Should -Contain 'The menu entry and the haltlaunch command'
    }
    It 'on macOS the words are the same' {
        $script:Context.System = 'MacOS'
        $said = Invoke-HaltLaunchUninstall -Context $script:Context -PlanOnly 6>&1 | Out-String
        $said | Should -Match 'a\. The menu entry and the haltlaunch command'
        $said | Should -Not -Match 'f\. Isolation'
    }
}
