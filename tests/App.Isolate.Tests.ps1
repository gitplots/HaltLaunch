BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force

    function Get-Task {
        param([string]$Id)
        Get-HLATaskCatalog | Where-Object { $_.Id -eq $Id }
    }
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

Describe 'The container task' {
    It 'maps its fields to the run-isolated parameters' {
        $values = @{ Path = 'C:\Repos\demo'; Command = 'npm test'; Install = 'NpmCi'; MemoryGB = '6'; TimeoutMinutes = '45'; AllowNetwork = $false }
        $call = ConvertTo-HLATaskCall -Task (Get-Task 'run-isolated') -Values $values
        $call.Function | Should -Be 'Invoke-HLIsolatedRun'
        $call.Parameters.Keys | Sort-Object | Should -Be @('Command', 'InstallStep', 'MemoryGB', 'PassThru', 'Path', 'TimeoutMinutes')
        $call.Parameters.InstallStep | Should -Be 'npm ci'
        $call.Parameters.MemoryGB | Should -Be 6
        $call.Parameters.TimeoutMinutes | Should -Be 45
    }

    It 'offers only install steps the command accepts' {
        $accepted = ((Get-Command Invoke-HLIsolatedRun).Parameters['InstallStep'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }).ValidValues
        $offered = @((Get-Task 'run-isolated').Inputs | Where-Object Name -eq 'Install' | ForEach-Object { $_.Choices } | Where-Object { $_.Parameters -and $_.Parameters.Count -gt 0 } | ForEach-Object { $_.Parameters['InstallStep'] })
        $offered.Count | Should -Be 3
        $offered | ForEach-Object { $accepted | Should -Contain $_ }
    }

    It 'passes no install step and no network by default' {
        $call = ConvertTo-HLATaskCall -Task (Get-Task 'run-isolated') -Values @{ Path = 'C:\r'; Command = 'x'; Install = 'None'; MemoryGB = '4'; TimeoutMinutes = '30'; AllowNetwork = $false }
        $call.Parameters.ContainsKey('InstallStep') | Should -BeFalse
        $call.Parameters.ContainsKey('AllowNetwork') | Should -BeFalse
        ((Get-Task 'run-isolated').Inputs | Where-Object Name -eq 'Install').Default | Should -Be 'None'
    }

    It 'network for the whole run is passed only without an install step' {
        $base = @{ Path = 'C:\r'; Command = 'x'; MemoryGB = '4'; TimeoutMinutes = '30'; AllowNetwork = $true }
        (ConvertTo-HLATaskCall -Task (Get-Task 'run-isolated') -Values ($base + @{ Install = 'None' })).Parameters.AllowNetwork | Should -BeTrue
        (ConvertTo-HLATaskCall -Task (Get-Task 'run-isolated') -Values ($base + @{ Install = 'Pip' })).Parameters.ContainsKey('AllowNetwork') | Should -BeFalse
    }

    It 'needs the folder and the command' {
        { ConvertTo-HLATaskCall -Task (Get-Task 'run-isolated') -Values @{ Path = ''; Command = 'x'; Install = 'None' } } | Should -Throw '*is needed.'
        { ConvertTo-HLATaskCall -Task (Get-Task 'run-isolated') -Values @{ Path = 'C:\r'; Command = ''; Install = 'None' } } | Should -Throw '*is needed.'
    }

    It 'build image passes only -BuildImage' {
        $call = ConvertTo-HLATaskCall -Task (Get-Task 'build-image') -Values @{}
        $call.Function | Should -Be 'Invoke-HLIsolatedRun'
        $call.Parameters.Keys | Sort-Object | Should -Be @('BuildImage', 'PassThru')
    }
}

Describe 'Get-HLAIsolateState' {
    It 'explains, in amber, when Docker is not installed, and asks Docker nothing more' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLADockerState { [pscustomobject]@{ Installed = $false; Running = $false; Version = '' } }
            Mock Get-HLALocalImageState { throw 'must not be asked' }
            $state = Get-HLAIsolateState
            $state.Docker.Ready | Should -BeFalse
            $state.Docker.Level | Should -Be 'Caution'
            $state.Docker.Text | Should -Match 'Docker is not installed'
            @($state.Images).Count | Should -Be 0
        }
    }

    It 'explains, in amber, when Docker is not running' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLADockerState { [pscustomobject]@{ Installed = $true; Running = $false; Version = '' } }
            Mock Get-HLALocalImageState { throw 'must not be asked' }
            $state = Get-HLAIsolateState
            $state.Docker.Ready | Should -BeFalse
            $state.Docker.Level | Should -Be 'Caution'
            $state.Docker.Text | Should -Match 'Start Docker Desktop'
        }
    }

    It 'says for each image whether Safe Chain is inside or it must be built' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLADockerState { [pscustomobject]@{ Installed = $true; Running = $true; Version = '29.0.0' } }
            Mock Get-HLALocalImageState {
                if ($Kind -eq 'node') { [pscustomobject]@{ Usable = $true; Reason = ''; Name = 'haltlaunch.local/node:x'; Record = [pscustomobject]@{ Built = '2026-12-12 09:00'; SafeChainVersion = '1.5.31' } } }
                else { [pscustomobject]@{ Usable = $false; Reason = 'it has not been built on this PC yet'; Name = 'haltlaunch.local/python:x'; Record = $null } }
            }
            $state = Get-HLAIsolateState
            $state.Docker.Ready | Should -BeTrue
            $state.Docker.Level | Should -Be 'Go'
            ($state.Images | Where-Object Kind -eq 'node').Text | Should -Match 'Safe Chain 1\.5\.31 inside'
            ($state.Images | Where-Object Kind -eq 'python').Text | Should -Match 'not built'
        }
    }

    It 'does not crash when Docker cannot be asked at all' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLADockerState { throw 'docker exploded' }
            $state = Get-HLAIsolateState
            $state.Docker.Ready | Should -BeFalse
            $state.Docker.Text | Should -Match 'docker exploded'
        }
    }
}

Describe 'The shell button' {
    It 'keeps the folder out of the command text: it travels in an environment variable' {
        InModuleScope HaltLaunchApp {
            $folder = Join-Path $TestDrive "it's; `$(calc) & x"
            $null = New-Item -ItemType Directory -Path $folder -Force
            $start = Get-HLAShellStart -Folder $folder
            $start.Environment['HLA_FOLDER'] | Should -BeExactly $folder
            $start.Arguments | Should -Not -Match 'calc'
            $start.Arguments | Should -Match 'run-isolated -Path \$env:HLA_FOLDER'
            $start.Arguments | Should -Match '^-NoProfile -NoExit -ExecutionPolicy RemoteSigned -Command '
            $start.Arguments | Should -Not -Match '(?i)bypass|runas|encodedcommand'
            $start.FilePath | Should -Match 'powershell\.exe$'
            Test-Path -LiteralPath $start.Environment['HLA_MODULE'] | Should -BeTrue
        }
    }

    It 'refuses something that is not a folder' {
        InModuleScope HaltLaunchApp {
            { Get-HLAShellStart -Folder (Join-Path $TestDrive 'nope') } | Should -Throw '*folder*'
            { Get-HLAShellStart -Folder '' } | Should -Throw
        }
    }
}

Describe 'The Isolate screen' {
    It 'loads with Docker missing: amber explanation, the fields, and both buttons' {
        $screen = InModuleScope HaltLaunchApp {
            Mock Get-HLADockerState { [pscustomobject]@{ Installed = $false; Running = $false; Version = '' } }
            Initialize-HLAApplication
            New-HLAIsolateScreen
        }
        $text = Get-ShownText $screen
        ($text -join "`n") | Should -Match 'Docker is not installed'
        $text | Should -Contain 'Run a folder in a throwaway container'
        $text | Should -Contain 'Open a shell instead...'
        $text | Should -Contain 'Build the container images with Safe Chain inside'
    }

    It 'has a field for every input of the container task' {
        $names = InModuleScope HaltLaunchApp {
            Mock Get-HLADockerState { [pscustomobject]@{ Installed = $false; Running = $false; Version = '' } }
            Initialize-HLAApplication
            $screen = New-HLAIsolateScreen
            @($screen.Tag.RunCard.Tag.Form.Tag.Controls.Keys)
        }
        $names | Sort-Object | Should -Be @('AllowNetwork', 'Command', 'Install', 'MemoryGB', 'Path', 'TimeoutMinutes')
    }
}
