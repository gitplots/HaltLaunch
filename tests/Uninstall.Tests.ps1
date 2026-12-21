# setup\Uninstall-HaltLaunch.ps1, the guided uninstaller. Nothing real is removed here: the
# script is parsed, its functions are cut out and run against stand-ins for the other setup
# scripts, the questions and the scheduled tasks, with every folder under $TestDrive.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Path = Join-Path $script:Root 'setup\Uninstall-HaltLaunch.ps1'
    $tokens = $null; $errors = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$tokens, [ref]$errors)
    $script:ParseErrors = @($errors).Count
    $script:Text = Get-Content -LiteralPath $script:Path -Raw
    $functions = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
    $script:FunctionFile = Join-Path $TestDrive 'uninstall-functions.ps1'
    Set-Content -LiteralPath $script:FunctionFile -Value (($functions | ForEach-Object { $_.Extent.Text }) -join "`r`n`r`n") -Encoding UTF8
}

Describe 'Uninstall-HaltLaunch.ps1 as a file' {
    It 'parses, and supports -WhatIf' {
        $script:ParseErrors | Should -Be 0
        $script:Ast.ParamBlock.Attributes.Extent.Text -join ' ' | Should -Match 'SupportsShouldProcess = \$true'
    }
    It 'refuses an admin window, before anything else happens' {
        $script:Text | Should -Match 'This is an elevated \(admin\) window'
        $script:Text | Should -Not -Match '#Requires -RunAsAdministrator'
        $at = $script:Text.IndexOf('if (Test-ElevatedWindow)')
        $at | Should -BeGreaterThan 0
        $script:Text.IndexOf('$null = Invoke-HaltLaunchUninstall') | Should -BeGreaterThan $at
    }
    It 'refuses when the window is elevated: nothing is listed, asked or removed' {
        $copy = Join-Path $TestDrive 'elevated-run.ps1'
        # The same script with the elevation test answering yes.
        $patched = $script:Text -replace '(?s)function Test-ElevatedWindow \{.*?\r?\n\}', 'function Test-ElevatedWindow { $true }'
        $patched | Should -Not -Be $script:Text
        Set-Content -LiteralPath $copy -Value $patched -Encoding UTF8
        { & $copy 6>$null } | Should -Throw '*elevated (admin) window*'
    }
    It 'never elevates, never starts an admin script and never changes the execution policy' {
        $script:Text | Should -Not -Match '(?i)-Verb\s+RunAs|Start-Process|Invoke-Expression|\biex\b|Set-ExecutionPolicy|bypass'
        foreach ($admin in 'Register-HaltLaunchTasks.ps1', 'Enable-Isolation.ps1', 'Enable-VMAccess.ps1') {
            $calls = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Invoke-SetupScript', '&' -and $n.Extent.Text -match [regex]::Escape($admin) }, $true) |
                    Where-Object { $_.GetCommandName() -ne 'Get-AdminCommandLine' })
            $calls.Count | Should -Be 0 -Because $admin
        }
    }
    It 'has no removal code of its own outside the data folder' {
        $removals = @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in 'Remove-Item', 'Unregister-ScheduledTask', 'Remove-ItemProperty', 'Remove-LocalGroupMember', 'Disable-WindowsOptionalFeature' }, $true))
        foreach ($removal in $removals) {
            $owner = $removal.Parent
            while ($null -ne $owner -and $owner -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) { $owner = $owner.Parent }
            $owner.Name | Should -Be 'Remove-DataFolderContent'
        }
        $removals.Count | Should -BeGreaterThan 0
    }
}

Describe 'The guided flow' {
    BeforeAll { . $script:FunctionFile }
    BeforeEach {
        $script:Base = Join-Path $TestDrive "run-$([guid]::NewGuid().ToString('N'))"
        $script:Project = Join-Path $script:Base 'project'
        $script:Local = Join-Path $script:Base 'local'
        $script:Data = Join-Path $script:Local 'HaltLaunch'
        $script:Reports = Join-Path $script:Base 'Documents\SecurityReviews'
        $script:ProgramData = Join-Path $script:Base 'ProgramData\HaltLaunch'
        foreach ($folder in (Join-Path $script:Project 'setup'), (Join-Path $script:Data 'secrets'), (Join-Path $script:Data 'clamav'), $script:Reports, $script:ProgramData) { $null = New-Item -ItemType Directory -Path $folder -Force }
        Set-Content -LiteralPath (Join-Path $script:Project 'README.md') -Value 'project'
        Set-Content -LiteralPath (Join-Path $script:Project 'setup\Register-HaltLaunchTasks.ps1') -Value '# stand-in'
        Set-Content -LiteralPath (Join-Path $script:Reports 'report.txt') -Value 'report'
        Set-Content -LiteralPath (Join-Path $script:Data 'settings.json') -Value '{}'
        Set-Content -LiteralPath (Join-Path $script:Data 'secrets\VirusTotalApiKey.dpapi') -Value 'x'
        Set-Content -LiteralPath (Join-Path $script:Data 'secrets\GmailAppPassword.dpapi') -Value 'x'
        $script:Context = @{
            SetupFolder = (Join-Path $script:Project 'setup'); ProjectRoot = $script:Project; LocalAppData = $script:Local; DataRoot = $script:Data
            RegistryPath = 'HKCU:\Software\HaltLaunchTests\none'; ProgramDataFolder = $script:ProgramData
        }
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:Yes = @()
        Mock Invoke-SetupScript {
            $script:Calls.Add("$Name $(($Arguments.Keys | Sort-Object | ForEach-Object { "-$_" + ':' + ($Arguments[$_] -join ',') }) -join ' ')")
            if ($Name -eq 'Install-HaltLaunchApp.ps1' -and $Arguments.ContainsKey('WhatIf')) { 'Uninstall HaltLaunch app - this would be removed:'; '  shortcut   C:\x\HaltLaunch.lnk'; 'Nothing was changed.' }
        }
        Mock Read-YesNo { $script:Asked.Add($Question); [bool]@($script:Yes | Where-Object { $Question -match $_ }).Count }
        Mock Get-HaltLaunchTaskName { @('HaltLaunch Watcher', 'HaltLaunch Weekly Review') }
        Mock Test-HyperVAdministrator { $false }
        function Get-Snapshot { @(Get-ChildItem -LiteralPath $script:Base -Recurse -Force | ForEach-Object { $_.FullName } | Sort-Object) }
        function Invoke-Flow([switch]$PlanOnly) { Invoke-HaltLaunchUninstall -Context $script:Context -PlanOnly:$PlanOnly 6>$null }
    }

    It 'asks about the six parts in order' {
        $null = Invoke-Flow
        $script:Asked.Count | Should -Be 6
        $script:Asked[0] | Should -Match 'Remove the app'
        $script:Asked[1] | Should -Match 'remove them'
        $script:Asked[2] | Should -Match 'Delete stored secrets'
        $script:Asked[3] | Should -Match 'Delete the saved settings and data'
        $script:Asked[4] | Should -Match 'add-on tools'
        $script:Asked[5] | Should -Match 'undo them'
    }
    It 'removes nothing when every answer is No' {
        $before = Get-Snapshot
        $r = Invoke-Flow
        Get-Snapshot | Should -Be $before
        @($script:Calls | Where-Object { $_ -notmatch '-WhatIf' }).Count | Should -Be 0
        $r.Removed.Count | Should -Be 0
        $r.AdminSteps.Count | Should -Be 0
        $r.Kept.Count | Should -Be 6
    }
    It 'with -WhatIf asks nothing, changes nothing and still lists every part' {
        $before = Get-Snapshot
        $said = Invoke-HaltLaunchUninstall -Context $script:Context -PlanOnly 6>&1 | Out-String
        $script:Asked.Count | Should -Be 0
        Get-Snapshot | Should -Be $before
        @($script:Calls | Where-Object { $_ -notmatch '-WhatIf' }).Count | Should -Be 0
        foreach ($part in 'a\. The app', 'b\. Scheduled tasks', 'c\. Stored secrets', 'd\. Saved settings', 'e\. Add-on tools', 'f\. Isolation', 'Nothing was changed') { $said | Should -Match $part }
        $said | Should -Match 'VirusTotalApiKey'
    }
    It 'only prints the admin step for the tasks: it is in the summary and nothing is run' {
        $script:Yes = @('remove them')
        $r = Invoke-Flow
        $r.AdminSteps.Count | Should -Be 1
        $r.AdminSteps[0] | Should -Be "& '$(Join-Path $script:Project 'setup\Register-HaltLaunchTasks.ps1')' -Unregister"
        @($script:Calls | Where-Object { $_ -match 'Register-HaltLaunchTasks' }).Count | Should -Be 0
        Test-Path -LiteralPath $script:ProgramData | Should -BeTrue
    }
    It 'only prints the admin steps for isolation and virtual-machine access' {
        $script:Yes = @('undo them')
        $r = Invoke-Flow
        ($r.AdminSteps -join "`n") | Should -Match 'Enable-Isolation\.ps1'' -Remove'
        ($r.AdminSteps -join "`n") | Should -Match 'Enable-VMAccess\.ps1'' -Remove'
        @($script:Calls | Where-Object { $_ -match 'Enable-' }).Count | Should -Be 0
    }
    It 'says there is nothing when no task is registered and the folder is not there' {
        Mock Get-HaltLaunchTaskName { @() }
        Remove-Item -LiteralPath $script:ProgramData -Recurse -Force
        $r = Invoke-Flow
        $script:Asked.Count | Should -Be 5
        ($r.Kept -join "`n") | Should -Match 'Scheduled tasks: none are registered'
    }
    It 'removes the app with the app installer''s own -Uninstall' {
        $script:Yes = @('Remove the app')
        $r = Invoke-Flow
        $script:Calls | Should -Contain 'Install-HaltLaunchApp.ps1 -Confirm:False -Uninstall:True'
        ($r.Removed -join "`n") | Should -Match 'The app'
    }
    It 'does not ask about an app that is not installed' {
        Mock Invoke-SetupScript { '  nothing: the app is not installed for this account.' }
        $null = Invoke-Flow
        @($script:Asked | Where-Object { $_ -match 'Remove the app' }).Count | Should -Be 0
    }
    It 'hands the stored secrets, by name, to the secrets script' {
        $script:Yes = @('Delete stored secrets')
        $null = Invoke-Flow
        $script:Calls | Should -Contain 'Set-HaltLaunchSecrets.ps1 -Name:GmailAppPassword,VirusTotalApiKey -Remove:True'
        Test-Path -LiteralPath (Join-Path $script:Data 'secrets\VirusTotalApiKey.dpapi') | Should -BeTrue
    }
    It 'hands the add-on tools to the scripts that set them up, which ask per item' {
        $script:Yes = @('add-on tools')
        $null = Invoke-Flow
        $script:Calls | Should -Contain 'Install-Prerequisites.ps1 -Remove:True'
        $script:Calls | Should -Contain 'Install-ClamAv.ps1 -Remove:True'
    }
    It 'hands each downloaded add-on program that is there to its own setup script' {
        foreach ($folder in 'yara-rules', 'grype-db') { $null = New-Item -ItemType Directory -Path (Join-Path (Join-Path $script:Data 'tools') $folder) -Force }
        $script:Yes = @('add-on tools')
        $null = Invoke-Flow
        $script:Calls | Should -Contain 'Install-YaraX.ps1 -Remove:True'
        $script:Calls | Should -Contain 'Install-Grype.ps1 -Remove:True'
        $script:Calls | Should -Not -Contain 'Install-Capa.ps1 -Remove:True'
    }
    It 'leaves the downloaded add-on programs to the data folder when that is deleted anyway' {
        $null = New-Item -ItemType Directory -Path (Join-Path (Join-Path $script:Data 'tools') 'capa') -Force
        $script:Yes = @('add-on tools', 'Delete the saved settings and data')
        $null = Invoke-Flow
        $script:Calls | Should -Not -Contain 'Install-Capa.ps1 -Remove:True'
        Test-Path -LiteralPath (Join-Path $script:Data 'tools') | Should -BeFalse
    }
    It 'empties the data folder on a yes, and keeps the secrets when they were kept' {
        $script:Yes = @('Delete the saved settings and data')
        $r = Invoke-Flow
        Test-Path -LiteralPath (Join-Path $script:Data 'settings.json') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:Data 'clamav') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:Data 'secrets\VirusTotalApiKey.dpapi') | Should -BeTrue
        ($r.Removed -join "`n") | Should -Match 'Saved settings and data'
    }
    It 'never touches the project folder or the reports, even when every answer is Yes' {
        $script:Yes = @('.')
        $project = @(Get-ChildItem -LiteralPath $script:Project -Recurse -Force | ForEach-Object { $_.FullName })
        $null = Invoke-Flow
        @(Get-ChildItem -LiteralPath $script:Project -Recurse -Force | ForEach-Object { $_.FullName }) | Should -Be $project
        Test-Path -LiteralPath (Join-Path $script:Reports 'report.txt') | Should -BeTrue
        Test-Path -LiteralPath $script:ProgramData | Should -BeTrue
    }
    It 'refuses to empty any folder that is not the data folder' {
        { Remove-DataFolderContent -DataRoot $script:Project -LocalAppData $script:Local -Confirm:$false } | Should -Throw '*not HaltLaunch''s data folder*'
        { Remove-DataFolderContent -DataRoot $script:Local -LocalAppData $script:Local -Confirm:$false } | Should -Throw
        Test-Path -LiteralPath (Join-Path $script:Project 'README.md') | Should -BeTrue
    }
    It 'goes on, and says what was kept, when one of the other scripts stops' {
        $script:Yes = @('add-on tools', 'Delete the saved settings and data')
        Mock Invoke-SetupScript { if ($Name -eq 'Install-Prerequisites.ps1') { throw 'it broke' } }
        $r = Invoke-Flow
        ($r.Kept -join "`n") | Should -Match 'Install-Prerequisites\.ps1 stopped'
        ($r.Removed -join "`n") | Should -Match 'Saved settings and data'
    }
    It 'ends with a summary: removed, kept, and still needs an admin step' {
        $script:Yes = @('remove them')
        $said = Invoke-HaltLaunchUninstall -Context $script:Context 6>&1 | Out-String
        $said | Should -Match '(?s)Summary.*Removed:.*Kept:.*Still needs an admin step.*Register-HaltLaunchTasks'
        $said | Should -Match 'Not touched: the project folder'
    }
    It 'Yes is only y or yes' {
        Mock Read-Host { $script:Typed }
        foreach ($case in @(@('y', $true), @('YES', $true), @(' y ', $true), @('', $false), @('n', $false), @('yep', $false), @('ok', $false))) {
            $script:Typed = $case[0]
            & (Get-Command Read-YesNo -CommandType Function) -Question 'q' | Should -Be $case[1]
        }
    }
}

Describe 'The Installed apps entry' {
    It 'the app installer points Windows at the guided uninstaller' {
        $installer = Get-Content -LiteralPath (Join-Path $script:Root 'setup\Install-HaltLaunchApp.ps1') -Raw
        $installer | Should -Match "setup\\Uninstall-HaltLaunch\.ps1'\)"
        $installer | Should -Match '-File "\{1\}" -Pause'
    }
}
