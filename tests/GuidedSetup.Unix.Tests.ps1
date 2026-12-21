# The guided setup on Linux and macOS. As in GuidedSetup.Tests.ps1 the script is loaded with a dot
# and every place it reaches the computer is a stand-in: nothing is installed, no sudo is run, and
# no file outside $TestDrive is touched.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:ScriptPath = Join-Path $script:Root (Join-Path 'setup' 'Start-HaltLaunchSetup.ps1')
    Import-Module (Join-Path $script:Root (Join-Path 'HaltLaunch' 'HaltLaunch.psd1')) -Force
    Mock -ModuleName HaltLaunch Get-HLPlatform { 'Linux' }
    # The real catalog as Linux reads it.
    $script:Catalog = @(& (Get-Module HaltLaunch) { Get-HLAddon })
    . $script:ScriptPath
    Mock Get-SetupUpdateLine { '' }
    Mock Test-SetupWindows { $false }

    function Get-FakeAddonState {
        param([hashtable]$State = @{}, [string[]]$NeedsMissing = @())
        foreach ($addon in $script:Catalog) {
            $value = if ($State.ContainsKey($addon.id)) { $State[$addon.id] } else { 'Ready' }
            [pscustomobject]@{ Id = [string]$addon.id; Name = [string]$addon.name; State = $value; InForce = ($value -ne 'NotSetUp'); Missing = @(); NeedsMissing = ($NeedsMissing -contains $addon.id) }
        }
    }
}

Describe 'the guided setup on Linux and macOS' {
    BeforeEach {
        $script:Answers = New-Object System.Collections.Generic.Queue[string]
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:States = @(Get-FakeAddonState)
        $script:DockerFound = $false
        $script:Report = $null
        Mock Get-SetupCatalog { $script:Catalog }
        Mock Get-SetupState { if ($Id) { @($script:States | Where-Object { $_.Id -eq $Id }) } else { $script:States } }
        Mock Test-SetupAppInstalled { $false }
        Mock Get-SetupInstallInfo { $null }
        Mock Test-SetupProgramFound { $script:DockerFound }
        Mock Get-SetupHasTrace { $true }
        Mock Read-SetupAnswer { $script:Asked.Add($Question); if ($script:Answers.Count -gt 0) { $script:Answers.Dequeue() } else { '' } }
        Mock Invoke-SetupScript { $script:Calls.Add("script $Command") }
        Mock Invoke-SetupChoice { $script:Calls.Add("choice $Id $TurnedOn") }
        Mock Get-SetupAppLink { '' }
        Mock Open-SetupLink { $script:Calls.Add("open $Path") }
        Mock Get-SetupAdminReport { $script:Report }
        Mock Select-SetupRoot { }
    }

    It 'the list has no Windows-only add-on and names Docker, not Docker Desktop' {
        $out = @(Invoke-HaltLaunchSetup -Status) -join "`n"
        $out | Should -Not -Match 'Virtual machines|Docker Desktop|app shortcuts'
        $out | Should -Match '(?m)^\s+Basic \(the menu entry\)\s+not found'
        $out | Should -Match '(?m)^\s+Docker\s+not found\s+\(one way to get Safe box\)'
    }
    It 'offers the applications-menu entry and the haltlaunch command, never the Windows shortcuts' {
        $script:Answers.Enqueue('y')
        $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
        $out | Should -Match '(?m)^The menu: Use the menu,'
        $out | Should -Not -Match 'Start menu|Desktop'
        $script:Asked[0] | Should -Be 'Add HaltLaunch to your applications menu, with a haltlaunch command? (y/N)'
        $script:Calls[0] | Should -Be 'script .\setup\Install-HaltLaunchApp.ps1'
    }
    It 'a no to that question installs nothing' {
        $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
        @($script:Calls | Where-Object { $_ -match 'Install-HaltLaunchApp' }).Count | Should -Be 0
        $out | Should -Match 'The menu entry was left as it is'
    }
    It 'at the end it offers to open the menu, and opens it after the last line of the setup' {
        Mock Test-SetupAppInstalled { $true }
        Mock Open-SetupMenu { $script:Calls.Add('menu') }
        $script:States = @(Get-FakeAddonState -State @{ 'email-alerts' = 'NotSetUp' })
        Mock Read-SetupAnswer { $script:Asked.Add($Question); if ($Question -match '^Open HaltLaunch now') { 'y' } else { '' } }
        $out = @(Invoke-HaltLaunchSetup) -join "`n"
        $script:Asked[-1] | Should -Be 'Open HaltLaunch now? (y/N)'
        $script:Calls | Should -Contain 'menu'
        @($script:Calls | Where-Object { $_ -match '^open ' }).Count | Should -Be 0 -Because 'there is no shortcut to open'
        $out | Should -Match 'Setup is finished'
    }
    It 'with -NoApp (how the menu calls it) it never offers to open the menu' {
        Mock Test-SetupAppInstalled { $true }
        Mock Open-SetupMenu { $script:Calls.Add('menu') }
        $null = @(Invoke-HaltLaunchSetup -NoApp)
        @($script:Asked | Where-Object { $_ -match 'Open HaltLaunch' }).Count | Should -Be 0
        $script:Calls | Should -Not -Contain 'menu'
    }
    It 'Background watching runs the normal-account task script here, and prints no administrator step' {
        $script:States = @(Get-FakeAddonState -State @{ 'background-watching' = 'NotSetUp' })
        $script:Answers.Enqueue('y')
        $out = @(Invoke-HaltLaunchSetup -Addon 'background-watching') -join "`n"
        $script:Calls[0] | Should -Be 'script .\setup\Register-HaltLaunchUserTasks.ps1'
        $out | Should -Not -Match 'administrator window|sudo pwsh'
        $out | Should -Match 'which you start yourself with sudo' -Because 'what it gives up names the separate admin audit'
    }
    It 'Safe box is a program the person installs: it shows the maker''s link, asks nothing and runs nothing' {
        $script:States = @(Get-FakeAddonState -State @{ 'safe-box' = 'NotSetUp' })
        $out = @(Invoke-HaltLaunchSetup -Addon 'safe-box') -join "`n"
        $out | Should -Match 'Safe box is had in one way:'
        $out | Should -Match 'https://docs\.docker\.com/'
        $out | Should -Match 'HaltLaunch has no step of its own for Safe box'
        $out | Should -Not -Match 'Windows Sandbox|restart'
        $script:Asked.Count | Should -Be 0
        $script:Calls.Count | Should -Be 0
    }
    It 'removing Safe box says there is nothing of HaltLaunch''s to remove' {
        $out = @(Invoke-HaltLaunchSetup -Remove 'safe-box') -join "`n"
        $out | Should -Match 'it is a program you installed yourself'
        $script:Calls.Count | Should -Be 0
    }
    It 'an administrator step is printed as a sudo line the person runs, never started' {
        $out = @(Show-AdminStep -Command '.\setup\Register-HaltLaunchAdminAudit.ps1 -KeepUpdated') -join "`n"
        $out | Should -Match "sudo pwsh -NoProfile -File '.*Register-HaltLaunchAdminAudit\.ps1' -KeepUpdated"
        $out | Should -Match 'HaltLaunch never asks for your password and never runs sudo for you'
        $out | Should -Not -Match 'powershell\.exe|Run as administrator|ExecutionPolicy'
    }

    Context 'the Admin checks choice' {
        It 'is asked after the add-ons, with Skip as the default, and skipping prints no command' {
            $out = @(Invoke-HaltLaunchSetup) -join "`n"
            $out | Should -Match '(?m)^\s+1\. Skip \(the default\)'
            $out | Should -Match '(?m)^\s+2\. Run once now'
            $out | Should -Match '(?m)^\s+3\. Keep updated'
            $out | Should -Match 'Admin checks were skipped'
            $out | Should -Not -Match 'sudo pwsh'
            $out | Should -Match 'HaltLaunch never asks for your password'
        }
        It 'answer <Answer> prints the line with <Switch>, runs nothing itself, and waits for Enter' -ForEach @(
            @{ Answer = '2'; Switch = '-Once' }, @{ Answer = '3'; Switch = '-KeepUpdated' }
        ) {
            $script:Answers.Enqueue($Answer)
            $out = @(Invoke-SetupAdminCheck) -join "`n"
            $out | Should -Match "(?m)^\s+sudo pwsh -NoProfile -File '.*Register-HaltLaunchAdminAudit\.ps1' $Switch$"
            $script:Asked[-1] | Should -Match '^Press Enter when it has finished'
            $script:Calls.Count | Should -Be 0
            Should -Invoke Invoke-SetupScript -Times 0 -Exactly
            $out | Should -Match 'No new report from the admin audit was found, so those parts stay named as not checked'
        }
        It 'says the parts are now checked only when a newer report is there afterwards' {
            $script:Answers.Enqueue('2')
            $script:Seen = 0
            Mock Get-SetupAdminReport { $script:Seen++; if ($script:Seen -gt 1) { [datetime]'2031-03-04 09:30' } }
            $out = @(Invoke-SetupAdminCheck) -join "`n"
            $out | Should -Match 'The admin audit left its report on 2031-03-04 09:30\. Those parts are now checked\.'
        }
        It 'anything but 2 or 3 is a skip' -ForEach @(@{ Answer = '' }, @{ Answer = '1' }, @{ Answer = 'yes' }, @{ Answer = '23' }) {
            $script:Answers.Enqueue($Answer)
            $out = @(Invoke-SetupAdminCheck) -join "`n"
            $out | Should -Match 'Admin checks were skipped'
            $out | Should -Not -Match 'sudo pwsh'
        }
        It 'when everything is set up it asks nothing, and says how to get to the choice' {
            Mock Test-SetupAppInstalled { $true }
            $out = @(Invoke-HaltLaunchSetup) -join "`n"
            $out | Should -Match 'Everything is already set up'
            $out | Should -Match 'The admin audit has not run, so the parts that need administrator rights are named as not checked\. To choose .* run this setup with -AdminChecks\.'
            $script:Asked.Count | Should -Be 0
        }
        It '-AdminChecks goes straight to the choice' {
            $script:Answers.Enqueue('2')
            $out = @(Invoke-HaltLaunchSetup -AdminChecks) -join "`n"
            $out | Should -Match "sudo pwsh -NoProfile -File '.*Register-HaltLaunchAdminAudit\.ps1' -Once"
            $out | Should -Not -Match 'What is on this PC'
        }
        It 'with -WhatIf it asks nothing' {
            $out = @(Invoke-HaltLaunchSetup -DryRun) -join "`n"
            $out | Should -Match 'Would ask: 1, 2 or 3\?'
            $script:Asked.Count | Should -Be 0
        }
        It 'is not part of the setup on Windows, where it belongs to Background watching' {
            Mock Test-SetupWindows { $true }
            Mock Test-SetupAppInstalled { $true }
            $script:States = @(Get-FakeAddonState -State @{ 'email-alerts' = 'NotSetUp' })
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            $out | Should -Not -Match 'Admin checks'
        }
    }
}
