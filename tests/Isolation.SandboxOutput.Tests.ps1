BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:Now = Get-Date '2026-12-13T10:00:00'

    function Get-ConfigText {
        param([hashtable]$P)
        InModuleScope HaltLaunch -Parameters @{ P = $P } { Get-HLSandboxConfigText @P }
    }
    function Get-Problem {
        param([string]$Text)
        @(InModuleScope HaltLaunch -Parameters @{ T = $Text } { Test-HLSandboxConfigText -Text $T })
    }
    function Get-FolderXml {
        param([string]$ReadOnly, [string]$HostFolder = 'C:\x')
        "<MappedFolder><HostFolder>$HostFolder</HostFolder><ReadOnly>$ReadOnly</ReadOnly></MappedFolder>"
    }
}

Describe 'Get-HLSandboxConfigText with an output folder' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'is unchanged, byte for byte, without an output folder' {
        $expected = @(
            '<Configuration>'
            '  <Networking>Disable</Networking>'
            '  <vGPU>Disable</vGPU>'
            '  <ClipboardRedirection>Disable</ClipboardRedirection>'
            '  <PrinterRedirection>Disable</PrinterRedirection>'
            '  <AudioInput>Disable</AudioInput>'
            '  <VideoInput>Disable</VideoInput>'
            '  <MappedFolders>'
            '    <MappedFolder>'
            '      <HostFolder>C:\In &amp; put</HostFolder>'
            '      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\ToTest</SandboxFolder>'
            '      <ReadOnly>true</ReadOnly>'
            '    </MappedFolder>'
            '  </MappedFolders>'
            '</Configuration>'
        ) -join "`r`n"
        Get-ConfigText @{ HostFolder = 'C:\In & put' } | Should -BeExactly $expected
    }

    It 'adds one writable folder, after the read-only one, and keeps everything else switched off' {
        $text = Get-ConfigText @{ HostFolder = 'C:\In'; OutputHostFolder = 'C:\Out & more' }
        $xml = [xml]$text
        $folders = @($xml.Configuration.MappedFolders.MappedFolder)
        $folders.Count | Should -Be 2
        $folders[0].HostFolder | Should -Be 'C:\In'
        $folders[0].ReadOnly | Should -Be 'true'
        $folders[1].HostFolder | Should -Be 'C:\Out & more'
        $folders[1].SandboxFolder | Should -Be 'C:\Users\WDAGUtilityAccount\Desktop\Output'
        $folders[1].ReadOnly | Should -Be 'false'
        foreach ($name in 'vGPU', 'Networking', 'ClipboardRedirection', 'PrinterRedirection', 'AudioInput', 'VideoInput') {
            $xml.Configuration.$name | Should -Be 'Disable'
        }
        @(Get-Problem $text).Count | Should -Be 0
    }
}

Describe 'Test-HLSandboxConfigText: mapped folder rules' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'accepts one read-only folder, alone or with one writable folder' {
        @(Get-Problem "<Configuration><MappedFolders>$(Get-FolderXml true)</MappedFolders></Configuration>").Count | Should -Be 0
        @(Get-Problem "<Configuration><MappedFolders>$(Get-FolderXml true)$(Get-FolderXml false 'C:\y')</MappedFolders></Configuration>").Count | Should -Be 0
        @(Get-Problem (Get-ConfigText @{ HostFolder = 'C:\Staging' })).Count | Should -Be 0
    }

    It 'reports two writable folders' {
        $p = Get-Problem "<Configuration><MappedFolders>$(Get-FolderXml true)$(Get-FolderXml false 'C:\y')$(Get-FolderXml false 'C:\z')</MappedFolders></Configuration>"
        ($p -join ' ') | Should -Match 'more than one writable'
    }

    It 'reports no read-only folder, and a folder that leaves ReadOnly out (Windows then makes it writable)' {
        ((Get-Problem "<Configuration><MappedFolders>$(Get-FolderXml false)</MappedFolders></Configuration>") -join ' ') | Should -Match 'exactly one read-only'
        ((Get-Problem '<Configuration><MappedFolders><MappedFolder><HostFolder>C:\x</HostFolder></MappedFolder></MappedFolders></Configuration>') -join ' ') | Should -Match 'exactly one read-only'
    }

    It 'reports two read-only folders' {
        ((Get-Problem "<Configuration><MappedFolders>$(Get-FolderXml true)$(Get-FolderXml true 'C:\y')</MappedFolders></Configuration>") -join ' ') | Should -Match 'exactly one read-only'
    }
}

Describe 'Invoke-HLSandboxIsolatedRun with an output folder' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Data = Join-Path $TestDrive 'data'
        $script:Folder = Join-Path $TestDrive 'in repo'
        $null = New-Item -ItemType Directory -Path $script:Folder -Force
        Set-Content -LiteralPath (Join-Path $script:Folder 'index.js') -Value '// nothing'
        $script:SandboxExe = Join-Path $TestDrive 'WindowsSandbox.exe'
        Set-Content -LiteralPath $script:SandboxExe -Value 'placeholder'
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Start-HLSandbox { }
        function Invoke-TestSandbox {
            param([string]$Output)
            @(InModuleScope HaltLaunch -Parameters @{ Folder = $script:Folder; Out = $Output; Now = $script:Now } {
                    Invoke-HLSandboxIsolatedRun -Folder $Folder -OutputHostFolder $Out -Now $Now
                })
        }
    }

    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLSandboxProgramPath { $script:SandboxExe }
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { }
        Mock -ModuleName HaltLaunch Wait-HLSandboxStart { $true }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
    }

    It 'creates the output folder empty, maps it writable, and says what that gives up' {
        $out = Join-Path $TestDrive 'reports\2026-12-13\100000-sandbox-output'
        $f = Invoke-TestSandbox -Output $out
        Test-Path -LiteralPath $out -PathType Container | Should -BeTrue
        @(Get-ChildItem -LiteralPath $out -Force).Count | Should -Be 0
        $xml = [xml](Get-Content -LiteralPath (Join-Path $script:Data 'sandbox\20261213-100000\run.wsb') -Raw)
        $folders = @($xml.Configuration.MappedFolders.MappedFolder)
        $folders.Count | Should -Be 2
        $folders[0].HostFolder | Should -Be $script:Folder
        $folders[0].ReadOnly | Should -Be 'true'
        $folders[1].HostFolder | Should -Be $out
        $folders[1].ReadOnly | Should -Be 'false'
        $xml.Configuration.Networking | Should -Be 'Disable'
        $f[0].Title | Should -Match 'was opened'
        $f[0].Detail | Should -Match ([regex]::Escape($out))
        $f[0].Detail | Should -Match 'What you give up: programs in the sandbox can write files into that one folder\. Treat what appears there as untrusted and do not run it\.'
        $f[0].Detail | Should -Match 'ReadOnly: true'
        $f[0].Detail | Should -Match 'ReadOnly: false'
    }

    It 'refuses an output folder that is the input folder or inside it, and opens nothing' {
        foreach ($out in $script:Folder, (Join-Path $script:Folder 'out')) {
            $f = Invoke-TestSandbox -Output $out
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Title | Should -Match '^Nothing was opened'
        }
        Test-Path -LiteralPath (Join-Path $script:Folder 'out') | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'refuses an output folder that already has files in it' {
        $out = Join-Path $TestDrive 'used-output'
        $null = New-Item -ItemType Directory -Path $out -Force
        Set-Content -LiteralPath (Join-Path $out 'old.txt') -Value 'x'
        (Invoke-TestSandbox -Output $out)[0].Title | Should -Match '^Nothing was opened'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'maps only the one read-only folder when no output folder is asked for' {
        $null = Invoke-TestSandbox -Output ''
        @(([xml](Get-Content -LiteralPath (Join-Path $script:Data 'sandbox\20261213-100000\run.wsb') -Raw)).Configuration.MappedFolders.MappedFolder).Count | Should -Be 1
    }
}

Describe 'run-isolated -Sandbox -OutputFolder' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'rep'
        $script:Folder = Join-Path $TestDrive 'pub-repo'
        $null = New-Item -ItemType Directory -Path $script:Folder -Force
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Invoke-HLSandboxIsolatedRun {
            if ($OutputHostFolder) { $null = New-Item -ItemType Directory -Path $OutputHostFolder -Force }
            [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'sandbox mode'; Detail = "out=$OutputHostFolder"; Advice = ''; Source = 'Windows Sandbox' }
        }
    }

    It 'puts the output folder under the dated report folder and returns its path' {
        $r = Invoke-HLIsolatedRun $script:Folder -Sandbox -OutputFolder -PassThru
        $r.OutputFolder | Should -Match ([regex]::Escape($script:Reports) + '\\\d{4}-\d{2}-\d{2}\\\d{6}-sandbox-output$')
        Test-Path -LiteralPath $r.OutputFolder -PathType Container | Should -BeTrue
        $r.Findings[0].Detail | Should -Be "out=$($r.OutputFolder)"
    }

    It 'gives no output folder unless asked, and not for a container run' {
        $r = Invoke-HLIsolatedRun $script:Folder -Sandbox -PassThru
        $r.OutputFolder | Should -Be ''
        $r.Findings[0].Detail | Should -Be 'out='
        { Invoke-HLIsolatedRun $script:Folder -Command 'x' -OutputFolder } | Should -Throw
    }
}

Describe 'The sandbox button' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        function Get-Task {
            param([string]$Id)
            Get-HLATaskCatalog | Where-Object { $_.Id -eq $Id }
        }
    }

    It 'calls run-isolated -Sandbox with an output folder by default and no network' {
        $task = Get-Task 'run-sandbox'
        ($task.Inputs | Where-Object Name -eq 'OutputFolder').Default | Should -BeTrue
        ($task.Inputs | Where-Object Name -eq 'AllowNetwork').Default | Should -BeFalse
        $call = ConvertTo-HLATaskCall -Task $task -Values @{ Path = 'C:\Repos\demo'; OutputFolder = $true; AllowNetwork = $false }
        $call.Function | Should -Be 'Invoke-HLIsolatedRun'
        $call.Parameters.Keys | Sort-Object | Should -Be @('OutputFolder', 'PassThru', 'Path', 'Sandbox')
        $call.Parameters.Sandbox | Should -BeExactly $true
    }

    It 'says in amber when Windows Sandbox is not switched on, with the admin script to run' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLADockerState { [pscustomobject]@{ Installed = $false; Running = $false; Version = '' } }
            Mock Test-HLASandboxAvailable { $false }
            $state = Get-HLAIsolateState
            $state.Sandbox.Ready | Should -BeFalse
            $state.Sandbox.Level | Should -Be 'Caution'
            $state.Sandbox.Text | Should -Match 'not switched on'
            $state.Sandbox.Text | Should -Match '-File ''[^'']*setup\\Enable-Isolation\.ps1'''
        }
    }

    It 'opens an output folder only when it is a folder under the reports folder' {
        InModuleScope HaltLaunchApp {
            $root = Join-Path $TestDrive 'SecurityReviews'
            $good = Join-Path $root '2026-12-13\100000-sandbox-output'
            $null = New-Item -ItemType Directory -Path $good -Force
            Test-HLAOutputFolder -Path $good -ReportRoot $root | Should -BeTrue
            Test-HLAOutputFolder -Path (Join-Path $root '2026-12-13\missing') -ReportRoot $root | Should -BeFalse
            Test-HLAOutputFolder -Path $env:WINDIR -ReportRoot $root | Should -BeFalse
            Test-HLAOutputFolder -Path (Join-Path $good '..\..\..') -ReportRoot $root | Should -BeFalse
            Test-HLAOutputFolder -Path '' -ReportRoot $root | Should -BeFalse
        }
    }

    It 'shows Open output folder in the result when the run made one' {
        $buttons = InModuleScope HaltLaunchApp {
            Initialize-HLAApplication
            $view = Import-HLAXaml -Name 'ResultView'
            $result = [pscustomobject]@{ Verdict = 'Go'; Summary = 's'; Findings = @(); JsonPath = ''; TextPath = ''; OutputFolder = 'C:\somewhere\out' }
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Result = $result; Error = '' })
            $with = $view.FindName('OpenOutputButton').Visibility
            $result.OutputFolder = ''
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Result = $result; Error = '' })
            "$with|$($view.FindName('OpenOutputButton').Visibility)"
        }
        $buttons | Should -Be 'Visible|Collapsed'
    }
}
