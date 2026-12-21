# Review fix B1: every administrator line the app shows or copies is the full working line
# (powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<full path>' <arguments>), built from
# where the app and module really are, never a bare .\setup\ line that fails in an admin window.

BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Exact = '^powershell\.exe -NoProfile -ExecutionPolicy RemoteSigned -File ''[^'']*(''''[^'']*)*[A-Za-z-]+\.ps1''( -[A-Za-z]+( [A-Za-z,]+)?)*$'
}

Describe 'Get-HLASetupLine' {
    It 'turns a catalog line into the full line from the project folder' {
        $line = InModuleScope HaltLaunchApp { Get-HLASetupLine -Command '.\setup\Enable-Isolation.ps1 -Remove -HyperVOnly' }
        $path = Join-Path $script:Root 'setup\Enable-Isolation.ps1'
        $line | Should -Be "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '$path' -Remove -HyperVOnly"
    }

    It 'quotes a folder with a space and an apostrophe so it survives a paste' {
        InModuleScope HaltLaunch -Parameters @{ Base = (Join-Path $TestDrive "It's here\HaltLaunch") } {
            param($Base)
            $saved = $script:ModuleRoot
            try {
                $script:ModuleRoot = $Base
                $line = Get-HLSetupCommandLine -Script 'Enable-VMAccess.ps1' -Arguments '-Remove'
            }
            finally { $script:ModuleRoot = $saved }
            $line | Should -Be ("powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '" + (Join-Path (Split-Path -Parent $Base) 'setup\Enable-VMAccess.ps1').Replace("'", "''") + "' -Remove")
            $line | Should -Match "It''s here"
        }
    }

    It 'refuses anything that is not a script of the setup folder' {
        { InModuleScope HaltLaunchApp { Get-HLASetupLine -Command 'calc.exe' } } | Should -Throw
        { InModuleScope HaltLaunchApp { Get-HLASetupLine -Command '.\setup\..\x.ps1' } } | Should -Throw
    }
}

Describe 'every administrator line the app shows' {
    It 'Get-HLAAdminStep: each copied command is the full line, none is a bare .\setup\ line' {
        $steps = @(Get-HLAAdminStep)
        $steps.Count | Should -BeGreaterOrEqual 9
        foreach ($step in $steps) {
            $step.Command | Should -Match $script:Exact
            $step.Command | Should -Not -Match '(?<![A-Za-z])\.\\setup\\'
            Test-Path -LiteralPath (Join-Path $script:Root ('setup\' + $step.Script)) | Should -BeTrue
        }
    }

    It 'the Set up screen: an add-on with an admin step gets full lines for Setup and Remove' {
        $row = [pscustomobject]@{
            Name = 'Background watching'; Lets = 'x'; GivesUp = 'y'; Restart = $false
            SetupCommands  = @([pscustomobject]@{ Command = '.\setup\Register-HaltLaunchTasks.ps1'; Admin = $true })
            RemoveCommands = @([pscustomobject]@{ Command = '.\setup\Register-HaltLaunchTasks.ps1 -Unregister'; Admin = $true })
        }
        foreach ($action in 'Setup', 'Remove') {
            $steps = @(InModuleScope HaltLaunchApp -Parameters @{ Row = $row; Action = $action } { param($Row, $Action) Get-HLASetupAdminStep -Row $Row -Action $Action })
            $steps.Count | Should -Be 1
            $steps[0].Command | Should -Match $script:Exact
        }
    }

    It 'the Automation screen: the register line is the full line' {
        InModuleScope HaltLaunchApp {
            Mock Test-HLAWatcherRunning { $false }
            Mock Get-HLAAutomationLogPath { Join-Path $TestDrive 'none.log' }
            Mock Get-HLAScheduledTaskRow { [pscustomobject]@{ Found = $false; State = ''; LastRun = ''; LastResult = '' } }
            (Get-HLAAutomationState).SetupCommand | Should -Match '^powershell\.exe -NoProfile -ExecutionPolicy RemoteSigned -File ''.*Register-HaltLaunchTasks\.ps1''$'
        }
    }

    It 'the Isolate, VM access and Settings texts carry the full line, not a bare one' {
        InModuleScope HaltLaunchApp {
            Mock Test-HLAHyperVInstalled { $false }
            (Test-HLAVMAccess).Text | Should -Match "-File '[^']*Enable-Isolation\.ps1' -IncludeHyperV"
            Mock Test-HLAHyperVInstalled { $true }
            Mock Get-HLATokenGroupSid { @('S-1-5-32-545') }
            (Test-HLAVMAccess).Text | Should -Match "-File '[^']*Enable-VMAccess\.ps1'"
        }
    }

    It 'no app source or view holds a bare .\setup\ line, except the catalog it converts' {
        $files = Get-ChildItem (Join-Path $script:Root 'app') -Recurse -Include *.ps1, *.psm1, *.xaml
        foreach ($file in $files) {
            $text = Get-Content -LiteralPath $file.FullName -Raw
            $text -split "`n" | Where-Object { $_ -match '\.\\setup\\' -and $_ -notmatch "Command\s*=\s*'\.\\setup\\|Get-HLASetupLine -Command|\^\\\.\\\\setup" } |
                Should -BeNullOrEmpty -Because $file.Name
        }
    }
}
