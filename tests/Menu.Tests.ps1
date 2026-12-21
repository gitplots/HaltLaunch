# app/Start-HaltLaunchMenu.ps1, the menu in the terminal. The script is loaded with a dot and every
# place it reaches the person or the computer (the questions, the commands, the setup scripts) is
# a stand-in. No check is run and nothing is changed.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:MenuPath = Join-Path $script:Root (Join-Path 'app' 'Start-HaltLaunchMenu.ps1')
    Import-Module (Join-Path $script:Root (Join-Path 'HaltLaunch' 'HaltLaunch.psd1')) -Force
    . $script:MenuPath
    $script:Module = Get-Module HaltLaunch
    $script:AppRoot = Join-Path $script:Root 'app'
    . (Join-Path (Join-Path $script:AppRoot 'Private') 'Catalog.ps1')
}

Describe 'the menu as a file' {
    It 'parses, never starts a process, never runs sudo and never asks for a password' {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:MenuPath, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
        @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('Start-Process', 'Invoke-Expression', 'iex', 'sudo', 'su', 'pkexec', 'Get-Credential') }, $true)).Count | Should -Be 0
        (Get-Content -LiteralPath $script:MenuPath -Raw) | Should -Not -Match 'AsSecureString|-Verb\s+RunAs'
    }
    It 'refuses to run as root' {
        (Get-Content -LiteralPath $script:MenuPath -Raw) | Should -Match "UserName -eq 'root'"
    }
}

Describe 'the screens are the app''s screens' {
    It 'has the same keys, titles and order as the app, without Machines (Hyper-V is part of Windows)' {
        $shell = Get-Content -LiteralPath (Join-Path (Join-Path $script:AppRoot 'Private') 'Shell.ps1') -Raw
        $app = @([regex]::Matches($shell, "@\{ Key = '(?<k>[A-Za-z]+)'; Title = '(?<t>[^']+)'; Intro = ") | ForEach-Object { "$($_.Groups['k'].Value)|$($_.Groups['t'].Value)" })
        $app.Count | Should -BeGreaterThan 7
        $menu = @(Get-MenuScreen | ForEach-Object { "$($_.Key)|$($_.Title)" })
        $menu | Should -Be @($app | Where-Object { $_ -notlike 'Machines|*' })
    }
    It 'every task screen of the task list is on the menu' {
        $keys = @(Get-MenuScreen | ForEach-Object { $_.Key })
        foreach ($screen in @(Get-HLATaskCatalog | ForEach-Object { $_.Screen } | Sort-Object -Unique)) { $keys | Should -Contain $screen }
    }
}

Describe 'the tasks are the app''s tasks' {
    It 'lists a screen''s tasks in the task list''s order, with the app''s titles' {
        Mock Get-MenuSystem { 'Windows' }
        @(Get-MenuTask -Screen 'Check' | ForEach-Object { $_.Id }) | Should -Be @('check-repo', 'scan-repo', 'check-model', 'check-installer', 'check-pip', 'scan-system')
        @(Get-MenuTask -Screen 'Isolate' | ForEach-Object { $_.Id }) | Should -Be @('run-isolated', 'build-image', 'run-sandbox')
    }
    It 'leaves out a task that is not for this system (Windows Sandbox on <System>)' -ForEach @(@{ System = 'Linux' }, @{ System = 'MacOS' }) {
        $script:System = $System
        Mock Get-MenuSystem { $script:System }
        @(Get-MenuTask -Screen 'Isolate' | ForEach-Object { $_.Id }) | Should -Be @('run-isolated', 'build-image')
    }
}

Describe 'running a task' {
    BeforeEach {
        $script:Answers = New-Object System.Collections.Generic.Queue[string]
        $script:Asked = New-Object System.Collections.Generic.List[string]
        $script:Said = New-Object System.Collections.Generic.List[string]
        $script:Called = New-Object System.Collections.Generic.List[object]
        Mock Get-MenuSystem { 'Linux' }
        Mock Read-MenuAnswer { $script:Asked.Add($Question); if ($script:Answers.Count -gt 0) { $script:Answers.Dequeue() } else { '' } }
        Mock Write-MenuLine { $script:Said.Add($Text) }
        Mock Invoke-MenuCommand { $script:Called.Add([pscustomobject]@{ Function = $Function; Parameters = $Parameters }); [pscustomobject]@{ Verdict = 'Go'; TextPath = '/reports/x.txt' } }
        Mock Invoke-MenuScript { $script:Called.Add([pscustomobject]@{ Function = "script $Name"; Parameters = $Arguments }) }
        Mock Get-MenuAddonState { [pscustomobject]@{ Id = $Id; Name = 'Safe box'; State = 'Ready'; InForce = $true } }
        $script:Tasks = @(Get-HLATaskCatalog)
        function Get-TestTask([string]$Id) { $script:Tasks | Where-Object { $_.Id -eq $Id } }
    }

    It 'asks for the task''s field, calls the command with it, and says where the report is' {
        $script:Answers.Enqueue('someone/project')
        Invoke-MenuTask -Task (Get-TestTask 'check-repo')
        $script:Called.Count | Should -Be 1
        $script:Called[0].Function | Should -Be 'Test-HLRepository'
        $script:Called[0].Parameters['Url'] | Should -Be 'someone/project'
        $script:Called[0].Parameters['PassThru'] | Should -BeTrue
        ($script:Said -join "`n") | Should -Match 'The report is saved in: /reports/x\.txt'
    }
    It 'runs nothing when a needed field is left empty three times' {
        Invoke-MenuTask -Task (Get-TestTask 'check-repo')
        $script:Called.Count | Should -Be 0
        @($script:Asked | Where-Object { $_ -eq 'Repository address' }).Count | Should -Be 3
        ($script:Said -join "`n") | Should -Match 'Repository address is needed\.'
        $script:Said[-1] | Should -Be 'Left as it is. Nothing was run.'
    }
    It 'a switch is off unless the answer is yes' {
        $script:Answers.Enqueue('/some/folder'); $script:Answers.Enqueue(''); $script:Answers.Enqueue('y')
        Invoke-MenuTask -Task (Get-TestTask 'scan-repo')
        $p = $script:Called[0].Parameters
        $p['Path'] | Should -Be '/some/folder'
        $p.ContainsKey('SkipOnline') | Should -BeFalse
        $p['InstallDependencies'] | Should -BeTrue
    }
    It 'a choice is picked by number, Enter takes the marked one, and only the fields of that choice are asked' {
        $script:Answers.Enqueue('3'); $script:Answers.Enqueue('/models/one')
        Invoke-MenuTask -Task (Get-TestTask 'check-model')
        $script:Called[0].Parameters['Path'] | Should -Be '/models/one'
        $script:Called[0].Parameters.ContainsKey('Name') | Should -BeFalse
        $script:Asked | Should -Not -Contain 'Model name'
        ($script:Said -join "`n") | Should -Match '1\. An Ollama model on this PC\s+\(Enter for this one\)'
    }
    It 'does not run a task whose add-on is not set up, and says where to set it up' {
        Mock Get-MenuAddonState { [pscustomobject]@{ Id = $Id; Name = 'Safe box'; State = 'NotSetUp'; InForce = $false } }
        Invoke-MenuTask -Task (Get-TestTask 'run-isolated')
        $script:Called.Count | Should -Be 0
        $script:Asked.Count | Should -Be 0
        $script:Said[-1] | Should -Be "This task needs the Safe box add-on, which is not set up. Choose 'Set up' in the main menu. Nothing was run."
    }
    It 'says so in plain words when the command stops, and goes on' {
        Mock Invoke-MenuCommand { throw 'the address is not a GitHub address' }
        $script:Answers.Enqueue('nonsense')
        { Invoke-MenuTask -Task (Get-TestTask 'check-repo') } | Should -Not -Throw
        $script:Said[-1] | Should -Be 'It stopped: the address is not a GitHub address'
    }
    It 'drops control characters from what it says' {
        ConvertTo-MenuText -Text "a$([char]27)[31mb$([char]7)c" | Should -Be 'a[31mbc'
        (Get-Content -LiteralPath $script:MenuPath -Raw) | Should -Match 'WriteLine\(\(ConvertTo-MenuText'
    }

    Context 'the main menu' {
        It 'leaves on Enter without running anything' {
            Invoke-HaltLaunchMenu
            $script:Called.Count | Should -Be 0
            ($script:Said -join "`n") | Should -Match 'HaltLaunch: checks it before you run it\.'
        }
        It 'Set up and Settings open HaltLaunch''s own scripts, and nothing else' {
            $script:Answers.Enqueue('7'); $script:Answers.Enqueue('8'); $script:Answers.Enqueue(''); $script:Answers.Enqueue('q')
            Invoke-HaltLaunchMenu
            @($script:Called | ForEach-Object { $_.Function }) | Should -Be @('script Start-HaltLaunchSetup.ps1', 'script Set-HaltLaunchSettings.ps1')
            $script:Called[0].Parameters['NoApp'] | Should -BeTrue -Because 'the setup must not offer to open the menu it was started from'
        }
        It 'Settings offers the Admin checks choice on Linux and macOS, and a yes opens the setup at that choice' {
            $script:Answers.Enqueue('y')
            Invoke-HaltLaunchMenu -Screen 'Settings'
            $script:Called[-1].Function | Should -Be 'script Start-HaltLaunchSetup.ps1'
            $script:Called[-1].Parameters['AdminChecks'] | Should -BeTrue
        }
        It 'Settings does not offer the Admin checks choice on Windows' {
            Mock Get-MenuSystem { 'Windows' }
            Invoke-HaltLaunchMenu -Screen 'Settings'
            @($script:Asked | Where-Object { $_ -match 'Admin checks' }).Count | Should -Be 0
        }
        It 'a number that is not on the list runs nothing and says so' {
            $script:Answers.Enqueue('99')
            Invoke-HaltLaunchMenu
            $script:Called.Count | Should -Be 0
            ($script:Said -join "`n") | Should -Match "'99' is not on the list\."
        }
        It 'with -Screen it opens that screen once' {
            $script:Answers.Enqueue('1'); $script:Answers.Enqueue('n')
            Invoke-HaltLaunchMenu -Screen 'Audit'
            $script:Called.Count | Should -Be 1
            $script:Called[0].Function | Should -Be 'Invoke-HLLockdownAudit'
        }
        It 'the dashboard screen builds the page without opening a browser' {
            Mock Invoke-MenuCommand { $script:Called.Add([pscustomobject]@{ Function = $Function; Parameters = $Parameters }); [pscustomobject]@{ Headline = 'h'; Red = 1; Gap = 2; Amber = 3; Notes = @('a note'); Path = '/r/dashboard.html' } }
            Invoke-HaltLaunchMenu -Screen 'Dashboard'
            $script:Called[0].Function | Should -Be 'Show-HLDashboard'
            $script:Called[0].Parameters['NoOpen'] | Should -BeTrue
            ($script:Said -join "`n") | Should -Match 'Red: 1   Not checked: 2   To check: 3'
        }
    }
}

Describe 'the only scripts the menu can run' {
    It 'refuses anything that is not a plain script name in the setup folder' {
        { Invoke-MenuScript -Name '..\evil.ps1' } | Should -Throw
        { Invoke-MenuScript -Name 'sub/evil.ps1' } | Should -Throw
        { Invoke-MenuScript -Name 'No-Such-Script.ps1' } | Should -Throw '*missing*'
    }
}
