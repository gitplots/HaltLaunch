# Task 4 of the easy-setup plan: the setup scripts can take an add-on away again (-Remove), say plainly
# when npm, winget or Python is missing, and Enable-Isolation can act on Hyper-V alone. Nothing is run
# for real here: the scripts are parsed, and their functions are cut out of them (by syntax tree) and
# run against stand-ins for npm, winget, python, safe-chain and the Windows features. Nothing is installed,
# removed, elevated or started. The data folder is a folder in $TestDrive.

BeforeDiscovery {
    $script:SetupRoot = Join-Path (Split-Path -Parent $PSScriptRoot) 'setup'
}

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:SetupRoot = Join-Path $script:Root 'setup'
    $script:PrereqPath = Join-Path $script:Root 'setup\Install-Prerequisites.ps1'
    $script:IsolationPath = Join-Path $script:Root 'setup\Enable-Isolation.ps1'

    # The named functions of a script, as text (never the script's own top-level code).
    function Get-ScriptFunctionText([string]$Path, [string[]]$Name) {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
        $found = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
        $text = foreach ($fn in $found) { if (-not $Name -or $Name -contains $fn.Name) { $fn.Extent.Text } }
        $text -join "`r`n`r`n"
    }
    $script:PrereqFunctions = Join-Path $TestDrive 'prereq-functions.ps1'
    Set-Content -LiteralPath $script:PrereqFunctions -Value (Get-ScriptFunctionText -Path $script:PrereqPath) -Encoding UTF8
    $script:IsolationFunctions = Join-Path $TestDrive 'isolation-functions.ps1'
    Set-Content -LiteralPath $script:IsolationFunctions -Value (Get-ScriptFunctionText -Path $script:IsolationPath) -Encoding UTF8
}

Describe 'The admin scripts stay admin scripts that never start anything elevated' {
    It '<File> starts with #Requires -RunAsAdministrator and has no Start-Process or RunAs' -ForEach @(
        @{ File = 'Enable-Isolation.ps1' }, @{ File = 'Enable-VMAccess.ps1' }, @{ File = 'Register-HaltLaunchTasks.ps1' }
    ) {
        $path = Join-Path $script:SetupRoot $File
        $lines = @(Get-Content -LiteralPath $path)
        @($lines | Select-Object -First 3) -join "`n" | Should -Match '#Requires -RunAsAdministrator'
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('Start-Process', 'Invoke-Expression', 'iex') }, $true)).Count | Should -Be 0
        (Get-Content -LiteralPath $path -Raw) | Should -Not -Match '(?i)-Verb\s+RunAs'
    }

    It 'Install-Prerequisites.ps1 still refuses an elevated window and never starts a process' {
        $text = Get-Content -LiteralPath $script:PrereqPath -Raw
        $text | Should -Not -Match '#Requires -RunAsAdministrator'
        $text | Should -Match 'This is an elevated \(admin\) window'
        $text | Should -Not -Match '(?i)Start-Process|-Verb\s+RunAs|ExecutionPolicy|Invoke-Expression'
    }
}

Describe 'Install-Prerequisites.ps1 parameters' {
    BeforeAll { $script:Command = Get-Command -Name $script:PrereqPath }

    It 'has -Remove, and it cannot be combined with -SetupShell' {
        $script:Command.Parameters.ContainsKey('Remove') | Should -BeTrue
        $sets = @($script:Command.ParameterSets)
        $withRemove = @($sets | Where-Object { $_.Parameters.Name -contains 'Remove' })
        $withShell = @($sets | Where-Object { $_.Parameters.Name -contains 'SetupShell' })
        $withRemove.Count | Should -BeGreaterThan 0
        $withShell.Count | Should -BeGreaterThan 0
        @($withRemove | Where-Object { $_.Parameters.Name -contains 'SetupShell' }).Count | Should -Be 0
    }

    It '-Only still works with -Remove, and Install is the default set' {
        @($script:Command.ParameterSets | Where-Object { $_.Parameters.Name -contains 'Remove' } | Where-Object { $_.Parameters.Name -contains 'Only' }).Count | Should -BeGreaterThan 0
        ($script:Command.ParameterSets | Where-Object { $_.IsDefault }).Name | Should -Be 'Install'
    }
}

Describe 'Install-Prerequisites.ps1 functions' {
    BeforeAll {
        . $script:PrereqFunctions
        $script:Pins = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'HaltLaunch\Data\prerequisites.json') | ConvertFrom-Json
        $script:Calls = New-Object System.Collections.Generic.List[string]
    }
    BeforeEach {
        $script:Calls.Clear()
        Mock Invoke-Npm { $script:Calls.Add("npm $($Arguments -join ' ')"); $global:LASTEXITCODE = 0 }
        Mock Invoke-Winget { $script:Calls.Add("winget $($Arguments -join ' ')"); $global:LASTEXITCODE = 0 }
        Mock Invoke-Python { $script:Calls.Add("python $($Arguments -join ' ')"); $global:LASTEXITCODE = 0 }
        Mock Invoke-SafeChainTeardown { $script:Calls.Add('safe-chain teardown'); $global:LASTEXITCODE = 0 }
        Mock Set-AddonOff { $script:Calls.Add("addon off $Id") }
        # These tests describe the Windows installs. The Linux and macOS ones are in SetupScripts.Unix.Tests.ps1.
        Mock Test-OnWindows { $true }
        Mock Test-ToolOnPath { $true }
        Mock Confirm-Removal { $true }
    }

    Context 'Test-RemovableVenv and Remove-HaltLaunchVenv' {
        It 'is true only for <Case>' -ForEach @(
            @{ Case = 'the venv folder under the data root that holds pyvenv.cfg'; Sub = 'venv'; Cfg = $true; Expected = $true }
            @{ Case = 'nothing: no pyvenv.cfg'; Sub = 'venv'; Cfg = $false; Expected = $false }
            @{ Case = 'nothing: a different folder name'; Sub = 'venv2'; Cfg = $true; Expected = $false }
        ) {
            $data = Join-Path $TestDrive "data-$([guid]::NewGuid().ToString('N'))"
            $folder = Join-Path $data $Sub
            $null = New-Item -ItemType Directory -Path $folder -Force
            if ($Cfg) { Set-Content -LiteralPath (Join-Path $folder 'pyvenv.cfg') -Value 'home = x' }
            Test-RemovableVenv -Venv $folder -DataRoot $data | Should -Be $Expected
        }

        It 'is false for a path outside the data root, a parent of it, a drive root and an empty path' {
            $data = Join-Path $TestDrive 'data-outside'
            $other = Join-Path $TestDrive 'elsewhere\venv'
            $null = New-Item -ItemType Directory -Path $data -Force
            $null = New-Item -ItemType Directory -Path $other -Force
            Set-Content -LiteralPath (Join-Path $other 'pyvenv.cfg') -Value 'home = x'
            Set-Content -LiteralPath (Join-Path $data 'pyvenv.cfg') -Value 'home = x'
            Test-RemovableVenv -Venv $other -DataRoot $data | Should -BeFalse
            Test-RemovableVenv -Venv $data -DataRoot $data | Should -BeFalse
            Test-RemovableVenv -Venv (Join-Path $data 'venv\..') -DataRoot $data | Should -BeFalse
            Test-RemovableVenv -Venv 'C:\' -DataRoot 'C:\' | Should -BeFalse
            Test-RemovableVenv -Venv '' -DataRoot $data | Should -BeFalse
        }

        It 'removes the venv folder (and only it) when it is the HaltLaunch venv' {
            $data = Join-Path $TestDrive 'data-remove'
            $folder = Join-Path $data 'venv'
            $null = New-Item -ItemType Directory -Path (Join-Path $folder 'Scripts') -Force
            Set-Content -LiteralPath (Join-Path $folder 'pyvenv.cfg') -Value 'home = x'
            Set-Content -LiteralPath (Join-Path $data 'keep.json') -Value '{}'
            Remove-HaltLaunchVenv -Venv $folder -DataRoot $data | Should -BeTrue
            Test-Path -LiteralPath $folder | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $data 'keep.json') | Should -BeTrue
        }

        It 'removes nothing without pyvenv.cfg' {
            $data = Join-Path $TestDrive 'data-nocfg'
            $folder = Join-Path $data 'venv'
            $null = New-Item -ItemType Directory -Path $folder -Force
            Set-Content -LiteralPath (Join-Path $folder 'precious.txt') -Value 'mine'
            Remove-HaltLaunchVenv -Venv $folder -DataRoot $data | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $folder 'precious.txt') | Should -BeTrue
        }
    }

    Context 'Invoke-RemoveFlow' {
        BeforeEach {
            $script:Data = Join-Path $TestDrive "flow-$([guid]::NewGuid().ToString('N'))"
            $script:VenvFolder = Join-Path $script:Data 'venv'
            $null = New-Item -ItemType Directory -Path $script:VenvFolder -Force
            Set-Content -LiteralPath (Join-Path $script:VenvFolder 'pyvenv.cfg') -Value 'home = x'
            Mock Get-InstalledSafeChainVersion { '1.5.31' }
            Mock Get-InstalledOsvScannerVersion { '2.7.1' }
            Mock Test-SafeChainShellLine { $true }
        }

        It 'lists what it will remove first, then removes only what you say yes to (exact commands)' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
            Mock Confirm-Removal { $Question -match 'Safe Chain' }
            $out = @(Invoke-RemoveFlow -Pins $script:Pins -Only @('SafeChain', 'OsvScanner', 'PythonTools') -Venv $script:VenvFolder -DataRoot $script:Data)
            ($out -join "`n") | Should -Match 'Aikido Safe Chain'
            $script:Calls | Should -Contain 'safe-chain teardown'
            $script:Calls | Should -Contain 'npm uninstall -g @aikidosec/safe-chain'
            $script:Calls | Should -Contain 'addon off package-protection'
            @($script:Calls | Where-Object { $_ -like 'winget*' }).Count | Should -Be 0
            Test-Path -LiteralPath $script:VenvFolder | Should -BeTrue
            @($script:Calls | Where-Object { $_ -like 'addon off*' }).Count | Should -Be 1
            $script:Calls.IndexOf('safe-chain teardown') | Should -BeLessThan $script:Calls.IndexOf('npm uninstall -g @aikidosec/safe-chain')
            Should -Invoke Confirm-Removal -Times 3 -Exactly
        }

        It 'after Safe Chain is removed it lists exactly what is left and how to remove each by hand, and deletes none of it' {
            Mock Get-SafeChainLeftover {
                [pscustomobject]@{ What = 'the folder X'; How = 'delete X yourself' }
                [pscustomobject]@{ What = 'a Safe Chain line in P'; How = 'edit P' }
            }
            $out = @(Invoke-RemoveFlow -Pins $script:Pins -Only @('SafeChain') -Venv $script:VenvFolder -DataRoot $script:Data) -join "`n"
            $out | Should -Match 'Still on this PC'
            $out | Should -Match 'the folder X\. To remove it: delete X yourself'
            $out | Should -Match 'a Safe Chain line in P\. To remove it: edit P'
            $script:Calls | Should -Contain 'addon off package-protection'
        }

        It 'says nothing about leftovers when nothing is left' {
            Mock Get-SafeChainLeftover { }
            $out = @(Invoke-RemoveFlow -Pins $script:Pins -Only @('SafeChain') -Venv $script:VenvFolder -DataRoot $script:Data) -join "`n"
            $out | Should -Not -Match 'Still on this PC'
        }

        It 'Get-SafeChainLeftover finds the folder, the shell lines and the hook, and changes nothing' {
            $home1 = Join-Path $TestDrive 'sc-home'
            $null = New-Item -ItemType Directory -Path $home1 -Force
            $rc = Join-Path $TestDrive 'rc.ps1'
            Set-Content -LiteralPath $rc -Value '. "C:\Users\x\.safe-chain\scripts\init-pwsh.ps1"'
            Mock Test-SafeChainShellLine { $File -contains $rc }
            Mock Get-ClaudeHookLeftover { 'C:\fake\settings.json' }
            $left = @(Get-SafeChainLeftover -SafeChainHome $home1 -ShellFile @($rc, (Join-Path $TestDrive 'clean.ps1')))
            $left.Count | Should -Be 3
            ($left.What -join '|') | Should -Match 'sc-home'
            ($left.What -join '|') | Should -Match 'rc\.ps1'
            ($left.What -join '|') | Should -Match 'install hook'
            Test-Path -LiteralPath $home1 | Should -BeTrue
            Mock Get-ClaudeHookLeftover { '' }
            Remove-Item -LiteralPath $home1 -Recurse -Force
            @(Get-SafeChainLeftover -SafeChainHome $home1 -ShellFile @((Join-Path $TestDrive 'clean.ps1'))).Count | Should -Be 0
        }

        It 'the winget line is exact: --id, --exact, user scope, no questions' {
            Mock Confirm-Removal { $true }
            $null = Invoke-RemoveFlow -Pins $script:Pins -Only @('OsvScanner') -Venv $script:VenvFolder -DataRoot $script:Data
            $script:Calls | Should -Contain 'winget uninstall --id Google.OSVScanner --exact --scope user --disable-interactivity'
            $script:Calls | Should -Contain 'addon off known-problem-lookups'
        }

        It 'removes the venv for PythonTools and turns the add-on off' {
            $null = Invoke-RemoveFlow -Pins $script:Pins -Only @('PythonTools') -Venv $script:VenvFolder -DataRoot $script:Data
            Test-Path -LiteralPath $script:VenvFolder | Should -BeFalse
            $script:Calls | Should -Contain 'addon off python-tools'
        }

        It 'a venv that is not the HaltLaunch venv is not removed and the add-on is not turned off' {
            $other = Join-Path $TestDrive 'not-ours\venv'
            $null = New-Item -ItemType Directory -Path $other -Force
            Set-Content -LiteralPath (Join-Path $other 'pyvenv.cfg') -Value 'home = x'
            $out = @(Invoke-RemoveFlow -Pins $script:Pins -Only @('PythonTools') -Venv $other -DataRoot $script:Data)
            Test-Path -LiteralPath $other | Should -BeTrue
            $script:Calls | Should -Not -Contain 'addon off python-tools'
            ($out -join "`n") | Should -Match 'not HaltLaunch'
        }

        It 'answering no removes nothing and changes no choice' {
            Mock Confirm-Removal { $false }
            $null = Invoke-RemoveFlow -Pins $script:Pins -Only @('SafeChain', 'OsvScanner', 'PythonTools') -Venv $script:VenvFolder -DataRoot $script:Data
            $script:Calls.Count | Should -Be 0
            Test-Path -LiteralPath $script:VenvFolder | Should -BeTrue
        }

        It 'with -WhatIf it lists and calls nothing and never asks' {
            $out = @(Invoke-RemoveFlow -Pins $script:Pins -Only @('SafeChain', 'OsvScanner', 'PythonTools') -Venv $script:VenvFolder -DataRoot $script:Data -WhatIf)
            $script:Calls.Count | Should -Be 0
            Test-Path -LiteralPath $script:VenvFolder | Should -BeTrue
            Should -Invoke Confirm-Removal -Times 0 -Exactly
            ($out -join "`n") | Should -Match 'OSV-Scanner'
        }

        It 'says nothing is installed when nothing is there, and asks nothing' {
            Mock Get-InstalledSafeChainVersion { $null }
            Mock Get-InstalledOsvScannerVersion { $null }
            Mock Test-SafeChainShellLine { $false }
            Remove-Item -LiteralPath $script:VenvFolder -Recurse -Force
            $out = @(Invoke-RemoveFlow -Pins $script:Pins -Only @('SafeChain', 'OsvScanner', 'PythonTools') -Venv $script:VenvFolder -DataRoot $script:Data)
            ($out -join "`n") | Should -Match 'Nothing to remove'
            $script:Calls.Count | Should -Be 0
            Should -Invoke Confirm-Removal -Times 0 -Exactly
        }

        It 'a missing winget gives a plain message and no error' {
            Mock Test-ToolOnPath { $Name -ne 'winget' }
            $out = @(Invoke-RemoveFlow -Pins $script:Pins -Only @('OsvScanner') -Venv $script:VenvFolder -DataRoot $script:Data -ErrorAction Stop)
            ($out -join "`n") | Should -Match 'winget \(App Installer\) is not on this PC'
            @($script:Calls | Where-Object { $_ -like 'winget*' }).Count | Should -Be 0
            $script:Calls | Should -Not -Contain 'addon off known-problem-lookups'
        }
    }

    Context 'the install steps when a tool is missing' {
        It 'winget missing: the exact message, no install call, no error' {
            Mock Test-ToolOnPath { $Name -ne 'winget' }
            $out = @(Install-OsvScanner -Pins $script:Pins -ErrorAction Stop -Confirm:$false)
            ($out -join "`n") | Should -Be 'winget (App Installer) is not on this PC, so OSV-Scanner was not installed. HaltLaunch works without it: a project check is then a basic check. Get App Installer from the Microsoft Store, then run this again.'
            $script:Calls.Count | Should -Be 0
        }

        It 'npm missing: a plain message naming nodejs.org, no install call, no error' {
            Mock Test-ToolOnPath { $Name -ne 'npm' }
            Mock Test-Cooldown { $true }
            $out = @(Install-SafeChain -Pins $script:Pins -ErrorAction Stop -Confirm:$false)
            ($out -join "`n") | Should -Match 'npm \(Node.js\) is not on this PC, so Aikido Safe Chain was not installed\..*nodejs\.org.*run this again\.$'
            $script:Calls.Count | Should -Be 0
        }

        It 'python missing: a plain message naming python.org, no venv, no pip, no error' {
            Mock Test-ToolOnPath { $Name -ne 'python' }
            Mock Test-Cooldown { $true }
            $data = Join-Path $TestDrive 'no-python'
            $rows = @([pscustomobject]@{ Item = 'modelscan'; Pinned = '0.8.8'; Key = 'PythonTools' })
            $out = @(Install-PythonTool -Row $rows -Venv (Join-Path $data 'venv') -ErrorAction Stop -Confirm:$false)
            ($out -join "`n") | Should -Match 'Python is not on this PC.*python\.org.*run this again\.$'
            $script:Calls.Count | Should -Be 0
            Test-Path -LiteralPath (Join-Path $data 'venv') | Should -BeFalse
        }

        It 'with the tool present and -WhatIf, nothing is called' {
            $null = Install-OsvScanner -Pins $script:Pins -WhatIf
            $script:Calls.Count | Should -Be 0
        }

        It 'with the tool present and a yes, the pinned winget install is what runs' {
            $null = Install-OsvScanner -Pins $script:Pins -Confirm:$false
            $script:Calls.Count | Should -Be 1
            $script:Calls[0] | Should -Match '^winget install --id Google\.OSVScanner --version 2\.7\.1 --source winget --scope user --exact --disable-interactivity'
        }
    }
}

Describe 'Enable-Isolation.ps1' {
    BeforeAll {
        . $script:IsolationFunctions
        $script:Command = Get-Command -Name $script:IsolationPath
    }

    It 'has -Remove, -HyperVOnly and -IncludeHyperV' {
        foreach ($name in 'Remove', 'HyperVOnly', 'IncludeHyperV') { $script:Command.Parameters.ContainsKey($name) | Should -BeTrue }
    }

    It 'features: <Case>' -ForEach @(
        @{ Case = 'default is Windows Sandbox only'; Params = @{}; Expected = @('Containers-DisposableClientVM') }
        @{ Case = '-IncludeHyperV adds Hyper-V'; Params = @{ IncludeHyperV = $true }; Expected = @('Containers-DisposableClientVM', 'Microsoft-Hyper-V-All') }
        @{ Case = '-HyperVOnly is Hyper-V alone'; Params = @{ HyperVOnly = $true }; Expected = @('Microsoft-Hyper-V-All') }
        @{ Case = '-Remove is Windows Sandbox alone'; Params = @{ Remove = $true }; Expected = @('Containers-DisposableClientVM') }
        @{ Case = '-Remove -HyperVOnly is Hyper-V alone'; Params = @{ Remove = $true; HyperVOnly = $true }; Expected = @('Microsoft-Hyper-V-All') }
        @{ Case = '-Remove -IncludeHyperV is both'; Params = @{ Remove = $true; IncludeHyperV = $true }; Expected = @('Containers-DisposableClientVM', 'Microsoft-Hyper-V-All') }
    ) {
        $got = @(Get-IsolationFeature @Params)
        $got | Should -Be $Expected
        if ($Params.ContainsKey('HyperVOnly')) { $got | Should -Not -Contain 'Containers-DisposableClientVM' -Because '-HyperVOnly never touches the Sandbox feature' }
    }

    It '-HyperVOnly with -IncludeHyperV is refused with a plain sentence' {
        { Get-IsolationFeature -HyperVOnly -IncludeHyperV } | Should -Throw '*not both*'
    }

    It 'the removal says first: a restart is needed, virtual machines are kept but will not start, Docker Desktop on WSL2 is not affected' {
        $text = (Get-RemoveNotice -Feature @('Containers-DisposableClientVM', 'Microsoft-Hyper-V-All')) -join "`n"
        $text | Should -Match 'restart'
        $text | Should -Match 'not deleted'
        $text | Should -Match 'will not start'
        $text | Should -Match 'Docker Desktop on WSL2 is not affected'
        ((Get-RemoveNotice -Feature @('Containers-DisposableClientVM')) -join "`n") | Should -Not -Match 'virtual machines'
    }

    It 'the restart message names what was switched on: Hyper-V alone does not talk about Windows Sandbox' -ForEach @(
        @{ Features = @('Microsoft-Hyper-V-All'); Match = 'before Hyper-V works'; NoMatch = 'Sandbox' }
        @{ Features = @('Containers-DisposableClientVM'); Match = 'before Windows Sandbox works'; NoMatch = 'Hyper-V' }
        @{ Features = @('Containers-DisposableClientVM', 'Microsoft-Hyper-V-All'); Match = 'before Windows Sandbox and Hyper-V work'; NoMatch = 'zzz' }
    ) {
        $text = Get-EnableRestartNotice -Feature $Features
        $text | Should -Match $Match
        $text | Should -Not -Match $NoMatch
        $text | Should -Match 'does not restart the PC'
    }

    It 'the script only disables features with -NoRestart and only the ones Get-IsolationFeature names' {
        $text = Get-Content -LiteralPath $script:IsolationPath -Raw
        $text | Should -Match 'Disable-WindowsOptionalFeature -Online -FeatureName \$name -NoRestart'
        $text | Should -Not -Match 'Disable-WindowsOptionalFeature[^\r\n]*-FeatureName\s+[''"]'
        $text | Should -Not -Match 'Restart-Computer'
    }
}

Describe 'The app lists the removal steps (shown with Copy, never run)' {
    BeforeAll { Import-Module (Join-Path $script:Root 'app\HaltLaunchApp.psd1') -Force }

    It 'has the three Enable-Isolation removal rows with what they do and give up' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $steps = @(Get-HLAAdminStep)
        foreach ($command in '.\setup\Enable-Isolation.ps1 -Remove', '.\setup\Enable-Isolation.ps1 -Remove -HyperVOnly', '.\setup\Enable-Isolation.ps1 -Remove -IncludeHyperV') {
            $script = ($command -split ' ')[0] -replace '^\.\\setup\\', ''
            $rest = $command.Substring(($command -split ' ')[0].Length)
            $shell = if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'powershell.exe -NoProfile -ExecutionPolicy RemoteSigned' } else { 'pwsh -NoProfile' }
            $full = "$shell -File '" + (Join-Path (Join-Path $script:Root 'setup') $script) + "'" + $rest
            $row = @($steps | Where-Object { $_.Command -eq $full })
            $row.Count | Should -Be 1 -Because $command
            $row[0].What | Should -Not -BeNullOrEmpty
            $row[0].GivesUp | Should -Not -BeNullOrEmpty
            $row[0].What | Should -Match 'restart'
        }
    }
}
