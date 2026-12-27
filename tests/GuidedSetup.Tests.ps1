# Task 6 of the easy-setup plan: setup\Start-HaltLaunchSetup.ps1, the guided setup. Nothing is
# run for real here: the script is loaded with a dot (only its functions are defined) and every
# place it reaches the PC - the add-on states, the questions, the scripts it runs, the choice file,
# the shortcut - is a small function that these tests replace with a stand-in. Nothing is installed,
# removed, elevated or started, and no file outside $TestDrive is touched.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:ScriptPath = Join-Path $script:Root 'setup\Start-HaltLaunchSetup.ps1'
    Import-Module (Join-Path $script:Root 'HaltLaunch\HaltLaunch.psd1') -Force
    # These tests describe the Windows shape of the add-ons. The Linux and macOS shape is in AddonsUnix.Tests.ps1.
    Mock -ModuleName HaltLaunch Get-HLPlatform { 'Windows' }
    # The real catalog, as data (read-only).
    $script:Catalog = @(& (Get-Module HaltLaunch) { Get-HLAddon })
    . $script:ScriptPath
    # The update check at the end of the setup never goes online in these tests.
    Mock Get-SetupUpdateLine { '' }
    # These tests describe the setup on Windows. Linux and macOS are in GuidedSetup.Unix.Tests.ps1.
    Mock Test-SetupWindows { $true }
    # The clipboard of the PC that runs the tests is never touched. The real function is kept for its own tests.
    $script:RealCopySetupLine = (Get-Command Copy-SetupLine).ScriptBlock
    Mock Copy-SetupLine { $true }

    function Get-FakeAddonState {
        param([hashtable]$State = @{}, [string[]]$NeedsMissing = @(), [hashtable]$Missing = @{})
        foreach ($addon in $script:Catalog) {
            $value = if ($State.ContainsKey($addon.id)) { $State[$addon.id] } else { 'Ready' }
            [pscustomobject]@{
                Id           = [string]$addon.id
                Name         = [string]$addon.name
                State        = $value
                InForce      = ($value -ne 'NotSetUp')
                Missing      = @($(if ($Missing.ContainsKey($addon.id)) { $Missing[$addon.id] } else { @() }))
                NeedsMissing = ($NeedsMissing -contains $addon.id)
            }
        }
    }
}

# Windows paths are joined here, so these run on Windows only.
Describe 'the administrator line of the guided setup (Windows)' -Skip:([System.IO.Path]::DirectorySeparatorChar -ne '\') {
    AfterEach { $script:SetupRoot = $script:ProjectRoot; $script:DryRun = $false }

    It 'has no quotes when the folder needs none, so a lost last character cannot break it' {
        $script:SetupRoot = 'C:\Apps_2\some-one\Halt.Launch'
        $out = @(Show-AdminStep -Command '.\setup\Register-HaltLaunchTasks.ps1')
        $out | Should -Contain '     powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\Apps_2\some-one\Halt.Launch\setup\Register-HaltLaunchTasks.ps1'
    }
    It 'keeps the arguments after a path without quotes' {
        $script:SetupRoot = 'C:\Tools\HaltLaunch'
        $out = @(Show-AdminStep -Command '.\setup\Enable-Isolation.ps1 -Remove -HyperVOnly')
        $out | Should -Contain '     powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\Tools\HaltLaunch\setup\Enable-Isolation.ps1 -Remove -HyperVOnly'
    }
    It 'keeps the quotes for a folder with <Why>' -ForEach @(
        @{ Why = 'a space'; Folder = 'C:\My Apps\HaltLaunch'; Shown = "'C:\My Apps\HaltLaunch\setup\Register-HaltLaunchTasks.ps1'" }
        @{ Why = 'an apostrophe'; Folder = "C:\Apps\O'Neil\HaltLaunch"; Shown = "'C:\Apps\O''Neil\HaltLaunch\setup\Register-HaltLaunchTasks.ps1'" }
        @{ Why = 'a bracket'; Folder = 'C:\Apps (x86)\HaltLaunch'; Shown = "'C:\Apps (x86)\HaltLaunch\setup\Register-HaltLaunchTasks.ps1'" }
        @{ Why = 'an ampersand'; Folder = 'C:\A&B\HaltLaunch'; Shown = "'C:\A&B\HaltLaunch\setup\Register-HaltLaunchTasks.ps1'" }
        @{ Why = 'a dollar sign'; Folder = 'C:\$data\HaltLaunch'; Shown = "'C:\`$data\HaltLaunch\setup\Register-HaltLaunchTasks.ps1'" }
    ) {
        $script:SetupRoot = $Folder
        $out = @(Show-AdminStep -Command '.\setup\Register-HaltLaunchTasks.ps1')
        $out | Should -Contain "     powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $Shown"
    }
    It 'puts exactly the printed line on the clipboard and says so' {
        $script:SetupRoot = 'C:\Tools\HaltLaunch'
        $out = @(Show-AdminStep -Command '.\setup\Register-HaltLaunchTasks.ps1')
        Should -Invoke Copy-SetupLine -Times 1 -Exactly -ParameterFilter { $Text -ceq 'powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File C:\Tools\HaltLaunch\setup\Register-HaltLaunchTasks.ps1' }
        ($out -join "`n") | Should -Match '(?i)also on the clipboard'
        ($out -join "`n") | Should -Match 'Ctrl\+V'
    }
    It 'says nothing about the clipboard when the line could not be put there' {
        Mock Copy-SetupLine { $false }
        $script:SetupRoot = 'C:\Tools\HaltLaunch'
        $out = @(Show-AdminStep -Command '.\setup\Register-HaltLaunchTasks.ps1') -join "`n"
        $out | Should -Not -Match '(?i)clipboard'
        $out | Should -Match 'RemoteSigned -File C:\\Tools\\HaltLaunch'
    }
    It 'leaves the clipboard alone in a dry run' {
        $script:DryRun = $true
        $script:SetupRoot = 'C:\Tools\HaltLaunch'
        $out = @(Show-AdminStep -Command '.\setup\Register-HaltLaunchTasks.ps1') -join "`n"
        Should -Invoke Copy-SetupLine -Times 0 -Exactly
        $out | Should -Not -Match '(?i)clipboard'
    }
}

Describe 'Test-SetupAppInstalled (Windows)' {
    It 'is false when the Installed apps entry points at a folder that no longer holds the app' {
        $gone = Join-Path $TestDrive 'old-install'
        $null = New-Item -ItemType Directory -Path $gone -Force
        Mock Get-SetupInstallInfo { [pscustomobject]@{ Root = (Join-Path $TestDrive 'old-install'); Mode = 'InPlace' } }
        Test-SetupAppInstalled | Should -BeFalse
    }
    It 'is false when the entry names a folder that does not exist' {
        Mock Get-SetupInstallInfo { [pscustomobject]@{ Root = (Join-Path $TestDrive 'never-there'); Mode = 'Copy' } }
        Test-SetupAppInstalled | Should -BeFalse
    }
    It 'is true when the folder of the entry holds the app' {
        $there = Join-Path $TestDrive 'good-install'
        $null = New-Item -ItemType Directory -Path (Join-Path $there 'app') -Force
        Set-Content -LiteralPath (Join-Path $there 'app\Start-HaltLaunchApp.ps1') -Value '# stand-in'
        Mock Get-SetupInstallInfo { [pscustomobject]@{ Root = (Join-Path $TestDrive 'good-install'); Mode = 'Copy' } }
        Test-SetupAppInstalled | Should -BeTrue
    }
    It 'is false when there is no entry' {
        Mock Get-SetupInstallInfo { $null }
        Test-SetupAppInstalled | Should -BeFalse
    }
}

Describe 'Copy-SetupLine' {
    It 'answers false and does not throw when the clipboard cannot be written' {
        Mock Set-Clipboard { throw 'no clipboard here' }
        & $script:RealCopySetupLine -Text 'a line' | Should -BeFalse
    }
    It 'answers true when the line was handed to the clipboard, as it is' {
        Mock Set-Clipboard { }
        & $script:RealCopySetupLine -Text 'a line' | Should -BeTrue
        Should -Invoke Set-Clipboard -Times 1 -Exactly -ParameterFilter { $Value -ceq 'a line' }
    }
}

Describe 'setup\Start-HaltLaunchSetup.ps1 as a file' {
    BeforeAll {
        $script:Text = Get-Content -LiteralPath $script:ScriptPath -Raw
        $script:Command = Get-Command -Name $script:ScriptPath
    }

    It 'parses, is plain ASCII with Windows line endings, and has help' {
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($script:Text, [ref]$null, [ref]$errors)
        @($errors).Count | Should -Be 0
        $bytes = [System.IO.File]::ReadAllBytes($script:ScriptPath)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        ([regex]::Matches([System.Text.Encoding]::ASCII.GetString($bytes), "(?<!`r)`n")).Count | Should -Be 0
        $script:Text | Should -Match '(?s)^#Requires -Version 5\.1\s*<#\s*\.SYNOPSIS'
    }

    It 'has the parameters the plan names' {
        $script:Command.Parameters.Keys | Should -Contain 'Addon'
        $script:Command.Parameters.Keys | Should -Contain 'Remove'
        $script:Command.Parameters.Keys | Should -Contain 'Status'
        $script:Command.Parameters.Keys | Should -Contain 'NoApp'
        $script:Command.Parameters.Keys | Should -Contain 'WhatIf'
        $script:Command.Parameters['Addon'].ParameterType | Should -Be ([string[]])
        $script:Command.Parameters['Remove'].ParameterType | Should -Be ([string])
        $script:Command.Parameters['Status'].SwitchParameter | Should -BeTrue
        $script:Command.Parameters['NoApp'].SwitchParameter | Should -BeTrue
        $script:Text | Should -Not -Match '#Requires -RunAsAdministrator'
    }

    It 'refuses an administrator window and never starts a process, elevates or changes the policy' {
        $script:Text | Should -Match 'This is an elevated \(admin\) window'
        $script:Text | Should -Not -Match '(?i)Bypass|Unrestricted|Set-ExecutionPolicy|-Verb\s+RunAs|runas|Invoke-Expression|HKLM:'
        foreach ($flag in [regex]::Matches($script:Text, '(?i)-ExecutionPolicy\s+(\S+)')) { $flag.Groups[1].Value | Should -Be 'RemoteSigned' }
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$tokens, [ref]$errors)
        $names = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        $names | Should -Not -Contain 'Start-Process'
        $names | Should -Not -Contain 'Invoke-Expression'
        $names | Should -Not -Contain 'iex'
    }

    It 'never asks for or prints a secret: secrets stay with Set-HaltLaunchSecrets.ps1''s hidden prompts' {
        $script:Text | Should -Not -Match '(?i)-AsSecureString|ConvertFrom-SecureString|Get-Credential|Set-HLSecret'
    }
}

Describe 'the guided setup' {
    BeforeEach {
        $script:Answers = New-Object System.Collections.Generic.Queue[string]
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:Installed = $true
        $script:States = @(Get-FakeAddonState)
        $script:LinkExists = $true

        Mock Get-SetupCatalog { $script:Catalog }
        Mock Get-SetupState {
            if ($Id) { @($script:States | Where-Object { $_.Id -eq $Id }) } else { $script:States }
        }
        Mock Test-SetupAppInstalled { $script:Installed }
        $script:InstallInfo = $null
        $script:DockerFound = $false
        $script:Traces = @{}
        Mock Get-SetupInstallInfo { $script:InstallInfo }
        Mock Test-SetupProgramFound { $script:DockerFound }
        Mock Get-SetupHasTrace { -not ($script:Traces.ContainsKey($Id) -and -not $script:Traces[$Id]) }
        Mock Read-SetupAnswer {
            $script:Asked.Add($Question)
            if ($script:Answers.Count -gt 0) { $script:Answers.Dequeue() } else { '' }
        }
        Mock Invoke-SetupScript { $script:Calls.Add("script $Command") }
        Mock Invoke-SetupChoice { $script:Calls.Add("choice $Id $TurnedOn") }
        Mock Get-SetupAppLink { if ($script:LinkExists) { 'TestDrive:\HaltLaunch.lnk' } else { '' } }
        Mock Open-SetupLink { $script:Calls.Add("open $Path") }
    }

    Context 'on a PC where everything is set up' {
        It 'says so, calls nothing, asks nothing and writes no file' {
            $before = @(Get-ChildItem -LiteralPath $TestDrive -Recurse -Force | ForEach-Object { $_.FullName })
            $out = @(Invoke-HaltLaunchSetup) -join "`n"
            $out | Should -Match '(?i)everything is already set up'
            $out | Should -Match '(?i)nothing was changed'
            $script:Calls.Count | Should -Be 0
            $script:Asked.Count | Should -Be 0
            Should -Invoke Invoke-SetupScript -Times 0 -Exactly
            Should -Invoke Invoke-SetupChoice -Times 0 -Exactly
            @(Get-ChildItem -LiteralPath $TestDrive -Recurse -Force | ForEach-Object { $_.FullName }).Count | Should -Be $before.Count
        }
    }

    Context 'the opening and the list' {
        BeforeEach { $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp' }) }

        It 'says in three short sentences what HaltLaunch is and that nothing changes without a yes' {
            $out = @(Invoke-HaltLaunchSetup -NoApp)
            $out[0] | Should -Match 'HaltLaunch'
            ($out[0..2] -join ' ') | Should -Match '(?i)without your yes'
            foreach ($line in $out[0..2]) { $line.Length | Should -BeLessThan 120 }
        }

        It 'shows what is found and what is not found, with the programs the add-ons need' {
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp'; 'safe-box' = 'NotSetUp' } -NeedsMissing @('safe-box'))
            $out = @(Invoke-HaltLaunchSetup -Status) -join "`n"
            $out | Should -Match '(?m)^\s+Package protection\s+not found'
            $out | Should -Match '(?m)^\s+Python and model scans\s+found'
            $out | Should -Match '(?m)^\s+Docker Desktop\s+not found'
            $out | Should -Match '(?m)^\s+Node\.js\s+found'
        }

        It 'offers only what is missing, as a numbered list with what each lets you do, none chosen' {
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp'; 'email-alerts' = 'NotSetUp' })
            $out = @(Invoke-HaltLaunchSetup -NoApp)
            $numbered = @($out | Where-Object { $_ -match '^\s+\d+\.\s' })
            $numbered.Count | Should -Be 2
            $numbered[0] | Should -Match '1\. Package protection'
            $numbered[0] | Should -Match 'Block known-bad npm and Python packages'
            $numbered[1] | Should -Match '2\. Email alerts'
            ($out -join "`n") | Should -Match '(?i)none are chosen|nothing is chosen'
            ($out -join "`n") | Should -Not -Match '\d+\. Python and model scans'
            $script:Calls.Count | Should -Be 0
        }

        It 'says the add-ons can be added later, from the app''s Set up screen or by running this setup again' {
            ((@(Invoke-HaltLaunchSetup -NoApp)) -join "`n") | Should -Match '(?i)add any of these later from the app''s Set up screen, or by running this setup again'
        }
    }

    Context 'when no choice is typed' {
        BeforeEach { $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp'; 'online-lookups' = 'NotSetUp' }) }

        It 'an empty answer, a No, a word, a number off the list and a closed prompt select nothing' -ForEach @(
            @{ Answer = '' }, @{ Answer = 'n' }, @{ Answer = 'no' }, @{ Answer = '0' }, @{ Answer = '9' }, @{ Answer = 'x' }, @{ Answer = '-1' }
        ) {
            $script:Answers.Enqueue($Answer)
            $null = Invoke-HaltLaunchSetup -NoApp
            $script:Calls.Count | Should -Be 0
            Should -Invoke Invoke-SetupChoice -Times 0 -Exactly
            Should -Invoke Invoke-SetupScript -Times 0 -Exactly
        }
    }

    Context 'when an add-on is chosen' {
        BeforeEach { $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp'; 'online-lookups' = 'NotSetUp' }) }

        It 'asks again with what it gives up, records the choice, then runs the catalog steps in order' {
            $script:Answers.Enqueue('1')   # the number
            $script:Answers.Enqueue('y')   # the yes for that add-on
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            $out | Should -Match 'It changes your PowerShell and Git Bash startup files'
            # Recorded only after the steps ran, and only because something of it was then found.
            $script:Calls.ToArray() | Should -Be @(
                'script .\setup\Install-Prerequisites.ps1 -Only SafeChain',
                'script .\setup\Install-Prerequisites.ps1 -Only SafeChain -SetupShell',
                'choice package-protection True'
            )
        }

        It 'a No after the number records nothing and runs nothing' {
            $script:Answers.Enqueue('1')
            $script:Answers.Enqueue('n')
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            $script:Calls.Count | Should -Be 0
            $out | Should -Match '(?i)left as it is'
        }

        It 'a step that stops ends that add-on and runs no later step of it' {
            Mock Invoke-SetupScript { $script:Calls.Add("script $Command"); throw 'it broke' }
            $script:Answers.Enqueue('1')
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            @($script:Calls | Where-Object { $_ -like 'script *' }).Count | Should -Be 1
            $out | Should -Match 'it broke'
        }

        It 'the last screen names each add-on that was not chosen with the checks it leaves out' {
            $script:Answers.Enqueue('')
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            $out | Should -Match 'Package protection'
            $out | Should -Match 'whether Safe Chain is installed and working'
            $out | Should -Match 'Online lookups'
            $out | Should -Match "a VirusTotal lookup of the installer's fingerprint"
            $out | Should -Match 'a VirusTotal lookup of the archive''s fingerprint'
            $out | Should -Not -Match '(?i)Python and model scans: '
        }

        It 'the last screen says what an add-on without checks would have let you do' {
            $script:States = @(Get-FakeAddonState -State @{ 'safe-box' = 'NotSetUp' })
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            $out | Should -Match '(?i)Safe box.*run something risky sealed off from the rest of the PC'
        }

        It 'offers settings and then the app, each after its own yes, and opens the app by its shortcut' {
            $script:Answers.Enqueue('')    # no add-on
            $script:Answers.Enqueue('y')   # settings
            $script:Answers.Enqueue('y')   # the app
            $null = Invoke-HaltLaunchSetup
            $script:Calls.ToArray() | Should -Be @('script .\setup\Set-HaltLaunchSettings.ps1', 'open TestDrive:\HaltLaunch.lnk')
        }

        It 'does not ask about the app with -NoApp, and says how to start it when there is no shortcut' {
            $script:Answers.Enqueue('')
            $script:Answers.Enqueue('n')
            $null = Invoke-HaltLaunchSetup -NoApp
            @($script:Asked | Where-Object { $_ -match 'Open HaltLaunch' }).Count | Should -Be 0

            $script:Answers.Clear(); $script:Asked.Clear(); $script:LinkExists = $false
            $script:Answers.Enqueue('')
            $script:Answers.Enqueue('n')
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup) -join "`n"
            Should -Invoke Open-SetupLink -Times 0 -Exactly
            $out | Should -Match 'Start-HaltLaunchApp\.ps1'
        }

        It 'with no icon: says there is nothing to click, shows the folder, the line to open the app and how to get the icons' {
            $script:LinkExists = $false
            $script:Answers.Enqueue('')
            $script:Answers.Enqueue('n')
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup) -join "`n"
            Should -Invoke Open-SetupLink -Times 0 -Exactly
            $script:Calls.ToArray() | Should -Be @()
            $out | Should -Match '(?i)no HaltLaunch icon on your Desktop or in the Start menu'
            $out | Should -Match ([regex]::Escape("HaltLaunch is in this folder: $script:Root"))
            $out | Should -Match '(?i)it was not opened'
            $out | Should -Match 'double-click "Open HaltLaunch\.cmd" in that folder'
            $out | Should -Match ([regex]::Escape((Join-Path $script:Root 'app\Start-HaltLaunchApp.ps1')))
            $out | Should -Match 'Add HaltLaunch to your Desktop and Start menu'
        }
    }

    Context 'the app itself' {
        BeforeEach { $script:Installed = $false }

        It 'is offered when it is not installed, and runs the installer only after a yes' {
            $script:Answers.Enqueue('n')
            $null = Invoke-HaltLaunchSetup -NoApp
            $script:Calls.Count | Should -Be 0
            @($script:Asked | Where-Object { $_ -match '(?i)shortcut|Start menu' }).Count | Should -BeGreaterThan 0

            $script:Answers.Clear()
            $script:Answers.Enqueue('y')
            $null = Invoke-HaltLaunchSetup -NoApp
            $script:Calls.ToArray() | Should -Contain 'script .\setup\Install-HaltLaunchApp.ps1'
        }

        It 'is skipped when it is found' {
            $script:Installed = $true
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp' })
            $null = Invoke-HaltLaunchSetup -NoApp
            @($script:Calls | Where-Object { $_ -match 'Install-HaltLaunchApp' }).Count | Should -Be 0
        }
    }

    Context 'running from the extracted folder (the later steps must not depend on it)' {
        BeforeEach {
            $script:Installed = $false
            $script:States = @(Get-FakeAddonState -State @{ 'background-watching' = 'NotSetUp'; 'online-lookups' = 'NotSetUp' })
            $script:Inst = Join-Path $TestDrive 'Programs\HaltLaunch'
            $null = New-Item -ItemType Directory -Path (Join-Path $script:Inst 'setup') -Force
            Set-Content -LiteralPath (Join-Path $script:Inst 'setup\Start-HaltLaunchSetup.ps1') -Value '# stand-in'
            $script:Roots = New-Object System.Collections.Generic.List[string]
            Mock Invoke-SetupScript {
                $script:Calls.Add("script $Command")
                $script:Roots.Add($Root)
                if ($Command -match 'Install-HaltLaunchApp') { $script:InstallInfo = [pscustomobject]@{ Root = $script:Inst; Mode = 'Copy' } }
            }
        }

        It 'after a copy install every later step and printed admin line uses the installed copy, and one line says so' {
            $script:Answers.Enqueue('y')    # the app
            $script:Answers.Enqueue('1 2') # online-lookups and background-watching
            $script:Answers.Enqueue('y')   # online-lookups
            $script:Answers.Enqueue('y')   # background-watching
            $script:Answers.Enqueue('')    # Enter after the admin window
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            $out | Should -Match ([regex]::Escape("HaltLaunch is now installed in $script:Inst. You can delete the folder you extracted."))
            $out | Should -Match ([regex]::Escape((Join-Path $script:Inst 'setup\Register-HaltLaunchTasks.ps1')))
            $out | Should -Not -Match ([regex]::Escape((Join-Path $script:Root 'setup\Register-HaltLaunchTasks.ps1')))
            $out | Should -Not -Match 'Keep this folder'
            # The install itself ran from the folder that was extracted; the step after it from the copy.
            $script:Roots[0] | Should -Be $script:Root
            $script:Roots[-1] | Should -Be $script:Inst
        }

        It 'a No to the app keeps this folder and says to keep it' {
            $script:Answers.Enqueue('n')
            $script:Answers.Enqueue('1')
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -NoApp) -join "`n"
            $out | Should -Match 'Keep this folder: HaltLaunch runs from it\.'
            $out | Should -Not -Match 'now installed in'
            $script:Roots[-1] | Should -Be $script:Root
        }

        It 'an installed copy that already exists is used from the first step when this is a different folder' {
            $script:Installed = $true
            $script:InstallInfo = [pscustomobject]@{ Root = $script:Inst; Mode = 'Copy' }
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -Addon 'background-watching') -join "`n"
            $out | Should -Match 'HaltLaunch is now installed in'
            $out | Should -Match ([regex]::Escape((Join-Path $script:Inst 'setup\Register-HaltLaunchTasks.ps1')))
        }

        It 'an in-place install (a git checkout) or running from the installed copy changes nothing' {
            $script:Installed = $true
            $script:InstallInfo = [pscustomobject]@{ Root = $script:Root; Mode = 'InPlace' }
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -Addon 'background-watching') -join "`n"
            $out | Should -Not -Match 'now installed in'
            $out | Should -Match ([regex]::Escape((Join-Path $script:Root 'setup\Register-HaltLaunchTasks.ps1')))
            $script:InstallInfo = [pscustomobject]@{ Root = $script:Root; Mode = 'Copy' }
            $out = @(Invoke-HaltLaunchSetup -Addon 'background-watching') -join "`n"
            $out | Should -Not -Match 'now installed in'
        }
    }

    Context 'OSV-Scanner' {
        It 'is installed with its own yes when it is not found, and skipped when found' {
            $script:States = @(Get-FakeAddonState -State @{ 'known-problem-lookups' = 'NotSetUp' })
            $script:Answers.Enqueue('y')
            $null = Invoke-HaltLaunchSetup -NoApp
            $script:Calls.ToArray() | Should -Contain 'choice known-problem-lookups True'
            $script:Calls.ToArray() | Should -Contain 'script .\setup\Install-Prerequisites.ps1 -Only OsvScanner'

            $script:Calls.Clear()
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp' })
            $null = Invoke-HaltLaunchSetup -NoApp
            @($script:Calls | Where-Object { $_ -match 'OsvScanner' }).Count | Should -Be 0
        }

        It 'a No leaves it alone and records nothing' {
            $script:States = @(Get-FakeAddonState -State @{ 'known-problem-lookups' = 'NotSetUp' })
            $script:Answers.Enqueue('n')
            $null = Invoke-HaltLaunchSetup -NoApp
            $script:Calls.Count | Should -Be 0
        }
    }

    Context '-Addon' {
        It 'sets up that add-on only, after a yes' {
            $script:States = @(Get-FakeAddonState -State @{ 'python-tools' = 'NotSetUp'; 'package-protection' = 'NotSetUp' })
            $script:Answers.Enqueue('y')
            $null = Invoke-HaltLaunchSetup -Addon 'python-tools'
            $script:Calls.ToArray() | Should -Be @('script .\setup\Install-Prerequisites.ps1 -Only PythonTools', 'choice python-tools True')
        }

        It 'an add-on that is already set up says so and, on the default answer, changes nothing' {
            $out = @(Invoke-HaltLaunchSetup -Addon 'python-tools') -join "`n"
            $script:Calls.Count | Should -Be 0
            $out | Should -Match '(?i)already set up'
            $script:Asked | Should -Contain 'Run its setup steps again to repair it? (y/N)'
        }

        It 'an add-on that is already set up runs its steps again after a yes to the repair question' {
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -Addon 'package-protection') -join "`n"
            $script:Calls.ToArray() | Should -Be @(
                'script .\setup\Install-Prerequisites.ps1 -Only SafeChain',
                'script .\setup\Install-Prerequisites.ps1 -Only SafeChain -SetupShell',
                'choice package-protection True'
            )
            $out | Should -Match 'package-protection|Package protection is set up'
        }

        It 'a repair of an add-on with an administrator step prints the line, never runs it' {
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -Addon 'background-watching') -join "`n"
            @($script:Calls | Where-Object { $_ -like 'script *' }).Count | Should -Be 0
            $out | Should -Match 'Register-HaltLaunchTasks\.ps1'
        }

        It '-WhatIf on an add-on that is already set up only says it would ask' {
            $out = @(Invoke-HaltLaunchSetup -Addon 'python-tools' -DryRun) -join "`n"
            $out | Should -Match '(?i)would ask: Run its setup steps again'
            $script:Calls.Count | Should -Be 0
            $script:Asked.Count | Should -Be 0
        }

        It 'says which ids exist when the name is not one' {
            $out = @(Invoke-HaltLaunchSetup -Addon 'nonsense') -join "`n"
            $script:Calls.Count | Should -Be 0
            $out | Should -Match 'nonsense'
            $out | Should -Match 'package-protection'
        }

        It 'a missing need stops before any call: it says what is missing and where to get it, and records nothing' {
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp' } -NeedsMissing @('package-protection'))
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -Addon 'package-protection') -join "`n"
            $script:Calls.Count | Should -Be 0
            $script:Asked.Count | Should -Be 0
            $out | Should -Match 'Node\.js is not installed'
            $out | Should -Match ([regex]::Escape('https://nodejs.org/en/download'))
            $out | Should -Match '(?i)nothing was changed'
        }

        It 'Safe box has no hard need: it shows both ways, with the maker''s link, and offers the Windows Sandbox step even without Docker' {
            $script:States = @(Get-FakeAddonState -State @{ 'safe-box' = 'NotSetUp' })
            $script:Answers.Enqueue('y')   # the yes
            $script:Answers.Enqueue('')    # Enter after the admin window
            $out = @(Invoke-HaltLaunchSetup -Addon 'safe-box') -join "`n"
            $out | Should -Match 'Either one is enough'
            $out | Should -Match '1\. Docker Desktop'
            $out | Should -Match '2\. Windows Sandbox'
            $out | Should -Match ([regex]::Escape('https://www.docker.com/products/docker-desktop/'))
            $out | Should -Match '(?i)HaltLaunch does not install it'
            $script:Asked | Should -Contain 'Set up Safe box with Windows Sandbox? (y/N)'
            $out | Should -Match 'Enable-Isolation\.ps1'
            @($script:Calls | Where-Object { $_ -like 'script *' }).Count | Should -Be 0
        }

        It 'Safe box says Docker is on this PC when it is found' {
            $script:DockerFound = $true
            $script:States = @(Get-FakeAddonState -State @{ 'safe-box' = 'NotSetUp' })
            $out = @(Invoke-HaltLaunchSetup -Addon 'safe-box' -DryRun) -join "`n"
            $out | Should -Match 'It is on this PC'
        }

        It 'prints an administrator step as the exact line, never starts it, waits for Enter and checks again' {
            $script:States = @(Get-FakeAddonState -State @{ 'background-watching' = 'NotSetUp' })
            $script:Answers.Enqueue('y')   # the yes
            $script:Answers.Enqueue('')    # Enter after the admin window
            $script:Traces['background-watching'] = $false   # nothing of it is on the PC after the window
            $out = @(Invoke-HaltLaunchSetup -Addon 'background-watching') -join "`n"
            # Nothing is run in this window, and nothing is recorded: the admin step did not set anything up.
            $script:Calls.ToArray() | Should -Be @()
            $out | Should -Match 'Nothing was set up for Background watching'
            $out | Should -Match '(?i)Start, type PowerShell, right-click'
            $out | Should -Match '(?i)Run as administrator'
            $full = Join-Path $script:Root 'setup\Register-HaltLaunchTasks.ps1'
            $shown = if ($full -match '^[A-Za-z0-9_.:\\-]+$') { $full } else { "'" + $full.Replace("'", "''") + "'" }
            $out | Should -Match ([regex]::Escape("powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File $shown") + '(\r?\n|$)')
            @($script:Asked | Where-Object { $_ -match '(?i)Enter' }).Count | Should -Be 1
            Should -Invoke Get-SetupState -Times 2
            $out | Should -Match '(?i)not complete yet|still not set up|needs attention'
        }

        It 'records the choice only after the step, and only when the add-on now shows a trace (a No inside the called script records nothing)' {
            $script:States = @(Get-FakeAddonState -State @{ 'online-lookups' = 'NotSetUp' })
            $script:Traces['online-lookups'] = $false
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -Addon 'online-lookups') -join "`n"
            @($script:Calls | Where-Object { $_ -like 'choice *' }).Count | Should -Be 0
            $out | Should -Match 'Nothing was set up for Online lookups'
            $out | Should -Match 'Free use only: A free VirusTotal key is for your own, non-commercial use'

            $script:Calls.Clear()
            $script:Traces['online-lookups'] = $true
            $script:Answers.Enqueue('y')
            $null = Invoke-HaltLaunchSetup -Addon 'online-lookups'
            $script:Calls[-1] | Should -Be 'choice online-lookups True'
        }

        It 'prints each administrator step of an add-on with two, with its switches' {
            $script:States = @(Get-FakeAddonState -State @{ 'virtual-machines' = 'NotSetUp' })
            $script:Answers.Enqueue('y')
            $out = @(Invoke-HaltLaunchSetup -Addon 'virtual-machines') -join "`n"
            $out | Should -Match "Enable-Isolation\.ps1'? -HyperVOnly"
            $out | Should -Match "Enable-VMAccess\.ps1'?(\r?\n|$)"
            @($script:Calls | Where-Object { $_ -like 'script *' }).Count | Should -Be 0
            $out | Should -Match '(?i)restart'
        }

        It 'a normal step is run here by the existing script, which asks its own questions' {
            $script:States = @(Get-FakeAddonState -State @{ 'online-lookups' = 'NotSetUp' })
            $script:Answers.Enqueue('y')
            $null = Invoke-HaltLaunchSetup -Addon 'online-lookups'
            $script:Calls.ToArray() | Should -Be @('script .\setup\Set-HaltLaunchSecrets.ps1 -Name VirusTotalApiKey,SocketApiKey', 'choice online-lookups True')
        }
    }

    Context '-Remove' {
        It 'runs the remove commands after a yes, then records that it was turned off' {
            $script:Answers.Enqueue('y')
            $null = Invoke-HaltLaunchSetup -Remove 'package-protection'
            $script:Calls.ToArray() | Should -Be @('script .\setup\Install-Prerequisites.ps1 -Only SafeChain -Remove', 'choice package-protection False')
        }

        It 'a No removes nothing and records nothing' {
            $script:Answers.Enqueue('n')
            $null = Invoke-HaltLaunchSetup -Remove 'package-protection'
            $script:Calls.Count | Should -Be 0
        }

        It 'an add-on that is not set up has nothing to remove' {
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp' })
            $out = @(Invoke-HaltLaunchSetup -Remove 'package-protection') -join "`n"
            $script:Calls.Count | Should -Be 0
            $out | Should -Match '(?i)nothing to remove'
        }

        It 'prints an administrator removal step and never starts it' {
            $script:Answers.Enqueue('y')
            $script:Answers.Enqueue('')
            $out = @(Invoke-HaltLaunchSetup -Remove 'safe-box') -join "`n"
            $out | Should -Match "Enable-Isolation\.ps1'? -Remove"
            @($script:Calls | Where-Object { $_ -like 'script *' }).Count | Should -Be 0
        }

        It 'cannot be combined with -Addon' {
            { Invoke-HaltLaunchSetup -Remove 'safe-box' -Addon 'safe-box' } | Should -Throw '*not both*'
        }
    }

    Context '-Status and -WhatIf' {
        It '-Status only lists: no question, no call' {
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp' })
            $out = @(Invoke-HaltLaunchSetup -Status) -join "`n"
            $out | Should -Match 'Package protection'
            $script:Asked.Count | Should -Be 0
            $script:Calls.Count | Should -Be 0
        }

        It '-WhatIf asks nothing and calls nothing, in every mode' {
            $script:Installed = $false
            $script:States = @(Get-FakeAddonState -State @{ 'package-protection' = 'NotSetUp'; 'background-watching' = 'NotSetUp'; 'known-problem-lookups' = 'NotSetUp' })
            foreach ($mode in @{}, @{ Addon = 'package-protection' }, @{ Addon = 'background-watching' }, @{ Remove = 'python-tools' }) {
                $script:Answers.Clear()
                foreach ($yes in 1..6) { $script:Answers.Enqueue('y') }
                $out = @(Invoke-HaltLaunchSetup @mode -DryRun) -join "`n"
                $script:Calls.Count | Should -Be 0 -Because ($mode.Keys -join ',')
                $script:Asked.Count | Should -Be 0
                $out | Should -Match '(?i)would'
            }
        }
    }
}

Describe 'the parts that reach the PC' {
    It 'Read-SetupAnswer trims, and a closed or refused prompt is an empty answer' {
        Mock Read-Host { '  yes ' }
        Read-SetupAnswer -Question 'Q?' | Should -Be 'yes'
        Mock Read-Host { throw 'PowerShell is in NonInteractive mode.' }
        Read-SetupAnswer -Question 'Q?' | Should -Be ''
        Mock Read-Host { $null }
        Read-SetupAnswer -Question 'Q?' | Should -Be ''
    }

    It 'Test-SetupAgreed is true only for y or yes' {
        foreach ($answer in 'y', 'Y', 'yes', 'YES') { Test-SetupAgreed -Answer $answer | Should -BeTrue }
        foreach ($answer in '', 'n', 'no', 'yep', 'ok', '1', ' ') { Test-SetupAgreed -Answer $answer | Should -BeFalse }
    }

    It 'ConvertTo-SetupArgument turns a catalog command into a script name and named arguments' {
        $parsed = ConvertTo-SetupArgument -Command '.\setup\Set-HaltLaunchSecrets.ps1 -Name VirusTotalApiKey,SocketApiKey -Remove'
        $parsed.Script | Should -Be 'setup\Set-HaltLaunchSecrets.ps1'
        $parsed.Arguments['Name'] | Should -Be @('VirusTotalApiKey', 'SocketApiKey')
        $parsed.Arguments['Remove'] | Should -BeTrue
        (ConvertTo-SetupArgument -Command '.\setup\Install-HaltLaunchApp.ps1').Arguments.Count | Should -Be 0
        (ConvertTo-SetupArgument -Command '.\setup\Install-Prerequisites.ps1 -Only SafeChain -SetupShell').Arguments['Only'] | Should -Be 'SafeChain'
    }

    It 'only runs a script of HaltLaunch''s own setup folder' {
        foreach ($bad in '.\tools\New-HaltLaunchZip.ps1', 'C:\Windows\x.ps1', '..\setup\x.ps1', '.\setup\..\evil.ps1', 'calc.exe', '.\setup\Missing-Script.ps1') {
            { Invoke-SetupScript -Command $bad } | Should -Throw
        }
    }

    It 'runs a setup script of the folder with its named arguments, in this window' {
        $fake = Join-Path $TestDrive 'proj\setup'
        $null = New-Item -ItemType Directory -Path $fake -Force
        Set-Content -LiteralPath (Join-Path $fake 'Echo-Args.ps1') -Value 'param([string[]]$Name, [switch]$Remove) "name=$($Name -join "+") remove=$($Remove.IsPresent)"'
        Invoke-SetupScript -Command '.\setup\Echo-Args.ps1 -Name A,B -Remove' -Root (Join-Path $TestDrive 'proj') | Should -Be 'name=A+B remove=True'
    }
}

Describe 'The update line at the end of the setup' {
    BeforeAll {
        $script:Module = Get-Module HaltLaunch
        function Get-RealUpdateLine { & (Get-Command Get-SetupUpdateLine -CommandType Function).ScriptBlock }
    }
    It 'says a newer version is available, with the message of check-update' {
        Mock -ModuleName HaltLaunch Test-HLUpdate { [pscustomobject]@{ Status = 'NewerAvailable'; Message = 'HaltLaunch 0.3.0 is available. Nothing was downloaded.' } }
        Get-RealUpdateLine | Should -Be 'HaltLaunch 0.3.0 is available. Nothing was downloaded.'
        Should -Invoke -ModuleName HaltLaunch Test-HLUpdate -Times 1 -Exactly -ParameterFilter { $IfDue }
    }
    It 'says nothing for <Status>' -ForEach @(@{ Status = 'UpToDate' }, @{ Status = 'CouldNotCheck' }, @{ Status = 'NotChecked' }) {
        Mock -ModuleName HaltLaunch Test-HLUpdate { [pscustomobject]@{ Status = $Status; Message = 'not shown' } }
        Get-RealUpdateLine | Should -Be ''
    }
    It 'says nothing, and does not stop the setup, when the check breaks' {
        Mock -ModuleName HaltLaunch Test-HLUpdate { throw 'it broke' }
        Get-RealUpdateLine | Should -Be ''
    }
    It 'the setup prints the line just before it says it is finished' {
        Mock Get-SetupUpdateLine { 'HaltLaunch 0.3.0 is available. Nothing was downloaded.' }
        Mock Get-SetupState { Get-FakeAddonState -State @{ 'online-lookups' = 'NotSetUp' } }
        Mock Read-SetupConsent { $false }
        Mock Read-SetupAnswer { '' }
        Mock Test-SetupAppInstalled { $true }
        Mock Select-SetupRoot { }
        $out = @(Invoke-HaltLaunchSetup -NoApp)
        $out[-1] | Should -Match '^Setup is finished'
        $out[-3] | Should -Be 'HaltLaunch 0.3.0 is available. Nothing was downloaded.'
    }
    It 'the setup prints the line when everything is already set up' {
        Mock Get-SetupUpdateLine { 'HaltLaunch 0.3.0 is available. Nothing was downloaded.' }
        Mock Get-SetupState { Get-FakeAddonState }
        Mock Test-SetupAppInstalled { $true }
        Mock Select-SetupRoot { }
        $out = @(Invoke-HaltLaunchSetup -NoApp)
        $out[-1] | Should -Be 'HaltLaunch 0.3.0 is available. Nothing was downloaded.'
        $out[-3] | Should -Be 'Everything is already set up. Nothing was changed.'
    }
    It 'a dry run only says what it would ask' {
        Mock Get-SetupState { Get-FakeAddonState }
        Mock Test-SetupAppInstalled { $true }
        Mock Select-SetupRoot { }
        $out = @(Invoke-HaltLaunchSetup -NoApp -DryRun) -join "`n"
        $out | Should -Match 'Would ask GitHub whether a newer HaltLaunch has been released \(nothing is downloaded\)'
        Should -Invoke Get-SetupUpdateLine -Times 0 -Exactly
    }
}
