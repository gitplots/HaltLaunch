BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force

    function Get-Task {
        param([string]$Id)
        $task = Get-HLATaskCatalog | Where-Object { $_.Id -eq $Id }
        if (-not $task) { throw "No catalog entry '$Id'" }
        $task
    }
}

Describe 'Get-HLATaskCatalog' {
    It 'has check-repo, which calls Test-HLRepository' {
        (Get-Task 'check-repo').Function | Should -Be 'Test-HLRepository'
    }

    It 'only names functions and parameters that exist in the HaltLaunch module' {
        foreach ($task in Get-HLATaskCatalog) {
            $command = Get-Command -Name $task.Function -Module HaltLaunch -ErrorAction SilentlyContinue
            $command | Should -Not -BeNullOrEmpty -Because "$($task.Id) names $($task.Function)"
            foreach ($in in $task.Inputs) {
                foreach ($name in @($in.Parameter) + @($in.Choices | ForEach-Object { $_.Parameters.Keys })) {
                    if ($name) { $command.Parameters.Keys | Should -Contain $name -Because "$($task.Id) input $($in.Name)" }
                }
            }
            foreach ($name in $task.Fixed.Keys) { $command.Parameters.Keys | Should -Contain $name }
        }
    }

    It 'gives every entry an id, a screen, a title and a description' {
        foreach ($task in Get-HLATaskCatalog) {
            $task.Id | Should -Match '^[a-z][a-z0-9-]*$'
            $task.Screen | Should -BeIn @('Check', 'Isolate', 'Audit', 'BeforeAfter', 'Automation', 'Settings')
            $task.Title | Should -Not -BeNullOrEmpty
            $task.Description | Should -Not -BeNullOrEmpty
        }
    }

    It 'has an entry for every command alias of the module, calling the function the alias stands for' {
        $manifest = Import-PowerShellDataFile (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1')
        # check-update is not a task card: it has its own Updates card on the Settings screen (tests\App.Update.Tests.ps1).
        foreach ($alias in @($manifest.AliasesToExport | Where-Object { $_ -notin 'run-isolated', 'check-update' })) {
            (Get-Task $alias).Function | Should -Be (Get-Alias -Name $alias).Definition
        }
    }

    It 'has no two entries with the same id' {
        $ids = @(Get-HLATaskCatalog | ForEach-Object { $_.Id })
        @($ids | Select-Object -Unique).Count | Should -Be $ids.Count
    }
}

Describe 'ConvertTo-HLATaskCall' {
    It 'builds the call for check-repo from the Url field' {
        $call = ConvertTo-HLATaskCall -Task (Get-Task 'check-repo') -Values @{ Url = 'owner/repo' }
        $call.Function | Should -Be 'Test-HLRepository'
        $call.Parameters.Keys | Sort-Object | Should -Be @('PassThru', 'Url')
        $call.Parameters.Url | Should -Be 'owner/repo'
        $call.Parameters.PassThru | Should -BeTrue
    }

    It 'says which field is missing' {
        { ConvertTo-HLATaskCall -Task (Get-Task 'check-repo') -Values @{ Url = '  ' } } | Should -Throw 'Repository address is needed.'
    }

    It 'trims the ends of typed text and nothing else' {
        (ConvertTo-HLATaskCall -Task (Get-Task 'check-repo') -Values @{ Url = "  a/b`t" }).Parameters.Url | Should -Be 'a/b'
    }

    It 'refuses a value with a line break' {
        { ConvertTo-HLATaskCall -Task (Get-Task 'check-repo') -Values @{ Url = "a/b`ncalc" } } | Should -Throw '*one line*'
    }
}

Describe 'The calls the screens make' {
    It 'check-model for every model passes only -All' {
        $p = (ConvertTo-HLATaskCall -Task (Get-Task 'check-model') -Values @{ Mode = 'All'; Name = 'left over'; Path = 'C:\left\over' }).Parameters
        $p.Keys | Sort-Object | Should -Be @('All', 'PassThru')
    }

    It 'check-model by name needs the name' {
        { ConvertTo-HLATaskCall -Task (Get-Task 'check-model') -Values @{ Mode = 'Name'; Name = '' } } | Should -Throw 'Model name is needed.'
        (ConvertTo-HLATaskCall -Task (Get-Task 'check-model') -Values @{ Mode = 'Name'; Name = 'llama3' }).Parameters.Name | Should -Be 'llama3'
    }

    It 'check-installer for a winget id passes no file' {
        $p = (ConvertTo-HLATaskCall -Task (Get-Task 'check-installer') -Values @{ Source = 'Winget'; Path = 'C:\x.exe'; WingetId = 'Git.Git'; NoSandboxOffer = $true }).Parameters
        $p.Keys | Sort-Object | Should -Be @('PassThru', 'WingetId')
        $p.WingetId | Should -Be 'Git.Git'
    }

    It 'check-installer for a file passes the file and the sandbox choice' {
        $p = (ConvertTo-HLATaskCall -Task (Get-Task 'check-installer') -Values @{ Source = 'File'; Path = 'C:\x.exe'; WingetId = 'left over'; NoSandboxOffer = $true }).Parameters
        $p.Keys | Sort-Object | Should -Be @('NoSandboxOffer', 'PassThru', 'Path')
    }

    It 'passes <Name> on as one unchanged piece of text' -ForEach @(
        @{ Name = 'quotes and shell characters'; Text = 'C:\a b\it''s; $(calc) & x | y `z "q"' }
        @{ Name = 'letters outside ASCII'; Text = ('C:\M' + [char]0xFC + 'ller\' + [char]0xF1 + [char]0x4E2D) }
    ) {
        $p = (ConvertTo-HLATaskCall -Task (Get-Task 'scan-repo') -Values @{ Path = $Text; SkipOnline = $true }).Parameters
        $p.Path | Should -BeOfType [string]
        $p.Path | Should -BeExactly $Text
        $p.SkipOnline | Should -BeTrue
        $p.ContainsKey('InstallDependencies') | Should -BeFalse
    }

    It 'check-pip with Install needs the virtual environment folder, and without Install ignores it' {
        { ConvertTo-HLATaskCall -Task (Get-Task 'check-pip') -Values @{ Name = 'requests'; Install = $true; Venv = '' } } | Should -Throw 'Virtual environment folder is needed.'
        $p = (ConvertTo-HLATaskCall -Task (Get-Task 'check-pip') -Values @{ Name = 'requests==2.32.0'; Install = $false; Venv = 'C:\v' }).Parameters
        $p.Keys | Sort-Object | Should -Be @('Name', 'PassThru')
    }

    It 'scan-system quick passes no lookup count, full passes it' {
        (ConvertTo-HLATaskCall -Task (Get-Task 'scan-system') -Values @{ Depth = 'Quick'; MaxVirusTotalLookups = '60' }).Parameters.Keys | Should -Be @('PassThru')
        $p = (ConvertTo-HLATaskCall -Task (Get-Task 'scan-system') -Values @{ Depth = 'Full'; MaxVirusTotalLookups = '60'; ShowAll = $true }).Parameters
        $p.Full | Should -BeTrue
        $p.MaxVirusTotalLookups | Should -Be 60
        $p.ShowAll | Should -BeTrue
        { ConvertTo-HLATaskCall -Task (Get-Task 'scan-system') -Values @{ Depth = 'Full'; MaxVirusTotalLookups = '201' } } | Should -Throw '*at most 200*'
    }

    It 'post-run-check passes the time window as typed' {
        (ConvertTo-HLATaskCall -Task (Get-Task 'post-run-check') -Values @{ Since = '2026-12-13 20:00' }).Parameters.Since | Should -Be '2026-12-13 20:00'
    }
}

Describe 'Accepting a finding from the result view' {
    BeforeAll {
        $script:Amber = [pscustomobject]@{ Id = 'package-manager-scoop'; Severity = 'Amber'; Title = 't' }
    }

    It 'offers Accept only for an amber finding with an id, on a task that can accept' {
        Get-HLAFindingAction -Task (Get-Task 'lockdown-audit') -Finding $Amber | Should -Be 'Accept'
        Get-HLAFindingAction -Task (Get-Task 'lockdown-audit') -Finding ([pscustomobject]@{ Id = 'x'; Severity = 'Accepted' }) | Should -Be 'Unaccept'
        Get-HLAFindingAction -Task (Get-Task 'lockdown-audit') -Finding ([pscustomobject]@{ Id = 'x'; Severity = 'Red' }) | Should -BeNullOrEmpty
        Get-HLAFindingAction -Task (Get-Task 'lockdown-audit') -Finding ([pscustomobject]@{ Id = ''; Severity = 'Amber' }) | Should -BeNullOrEmpty
        Get-HLAFindingAction -Task (Get-Task 'check-repo') -Finding $Amber | Should -BeNullOrEmpty
    }

    It 'needs a reason to accept' {
        { ConvertTo-HLAFindingActionCall -Task (Get-Task 'audit-mcp') -Finding $Amber -Action Accept -Reason '  ' } | Should -Throw 'A reason is needed.'
    }

    It 'builds the accept and the unaccept call' {
        $accept = ConvertTo-HLAFindingActionCall -Task (Get-Task 'audit-mcp') -Finding $Amber -Action Accept -Reason 'I use it'
        $accept.Function | Should -Be 'Get-HLMcpAudit'
        $accept.Parameters.Keys | Sort-Object | Should -Be @('Accept', 'PassThru', 'Reason')
        $accept.Parameters.Accept | Should -Be 'package-manager-scoop'
        $accept.Parameters.Reason | Should -Be 'I use it'
        $un = ConvertTo-HLAFindingActionCall -Task (Get-Task 'audit-mcp') -Finding $Amber -Action Unaccept
        $un.Parameters.Keys | Sort-Object | Should -Be @('PassThru', 'Unaccept')
    }
}
