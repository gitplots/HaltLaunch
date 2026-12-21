# Task 1 of the settings/overrides plan: the folder settings (ReportFolder, WatchFolder,
# CodeFolder) and the Ollama settings (OllamaCheck, OllamaPort) are wired in. Nothing here
# touches the real settings.json, the real report folder or a real Ollama: the settings path
# is mocked to a file under $TestDrive and the network query is mocked.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    # The app functions under test (Test-HLAReportPath, Get-HLAMachineReportRoot) are loaded
    # from the app folder; they ask the module for the report root.
    foreach ($file in (Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot '..\app\Private') -Filter '*.ps1' | Sort-Object Name)) {
        if ($file.Name -in 'ResultView.ps1', 'Remote.ps1') { . $file.FullName }
    }
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }

    function Initialize-TestSetting([string]$Json) {
        if ($Json) { [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false)) }
        elseif (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }
    function Get-TestFolder([string]$Name) {
        $path = Join-Path $TestDrive $Name
        $null = New-Item -ItemType Directory -Path $path -Force
        $path
    }
    function ConvertTo-JsonPath([string]$Path) { $Path.Replace('\', '\\') }
}

Describe 'ReportFolder' {
    BeforeEach { Initialize-TestSetting '' }

    It 'is Documents\SecurityReviews with no settings file' {
        InModuleScope HaltLaunch { Get-HLReportRoot } | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents\SecurityReviews')
    }
    It 'moves to the folder in settings.json' {
        $folder = Get-TestFolder 'my-reports'
        Initialize-TestSetting ('{"ReportFolder":"' + (ConvertTo-JsonPath $folder) + '"}')
        InModuleScope HaltLaunch { Get-HLReportRoot } | Should -Be $folder
    }
    It 'makes the test-run root follow the report root' {
        $folder = Get-TestFolder 'my-reports2'
        Initialize-TestSetting ('{"ReportFolder":"' + (ConvertTo-JsonPath $folder) + '"}')
        InModuleScope HaltLaunch { Get-HLTestRunReportRoot } | Should -Be ($folder + '_test-runs')
    }
    It 'falls back to the default for a network path or a missing folder, with the Amber problem' {
        $default = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents\SecurityReviews'
        foreach ($bad in '\\\\server\\share\\reports', ((ConvertTo-JsonPath (Join-Path $TestDrive 'does-not-exist')))) {
            Initialize-TestSetting ('{"ReportFolder":"' + $bad + '"}')
            InModuleScope HaltLaunch { Get-HLReportRoot } | Should -Be $default
            $amber = @(InModuleScope HaltLaunch { Get-HLSettingFinding } | Where-Object { $_.Severity -eq 'Amber' -and $_.Title -match 'ignored' })
            $amber.Count | Should -Be 1
            $amber[0].Detail | Should -Match 'ReportFolder'
        }
    }
    It 'the weekly review text names the effective folder, not a literal' {
        $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Public\Invoke-HLWeeklyReview.ps1') -Raw
        $text | Should -Not -Match 'Open Documents\\SecurityReviews'
        $text | Should -Match 'Open \$\(Get-HLReportRoot\)'
    }
    It 'the app asks the module: a file under the new root is accepted and one under the old is refused' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $new = Get-TestFolder 'app-reports'
        $old = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents\SecurityReviews'
        $newFile = Join-Path $new 'a.txt'
        Set-Content -LiteralPath $newFile -Value 'x'
        Initialize-TestSetting ('{"ReportFolder":"' + (ConvertTo-JsonPath $new) + '"}')
        Test-HLAReportPath -Path $newFile | Should -BeTrue
        # A path under the old default root is refused even if the file existed.
        Test-HLAReportPath -Path (Join-Path $old 'a.txt') | Should -BeFalse
        Get-HLAMachineReportRoot -VMName 'x' | Should -Be ($new + '_x')
    }
    It 'the app uses the default root when no setting is given' {
        Initialize-TestSetting ''
        Get-HLAMachineReportRoot -VMName 'x' | Should -Be ((Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Documents\SecurityReviews') + '_x')
    }
}

Describe 'WatchFolder' {
    BeforeEach { Initialize-TestSetting '' }

    It 'is Downloads with no settings file' {
        InModuleScope HaltLaunch { Get-HLSetting -Name WatchFolder } | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads')
    }
    It 'is the default of -DownloadsPath in Start-HLWatcher' {
        (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Public\Start-HLWatcher.ps1') -Raw) |
            Should -Match '\$DownloadsPath = \(Get-HLSetting -Name WatchFolder\)'
    }

    Context 'Invoke-HLWatchPass with a changed folder' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-thispc' }
            Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
            Mock -ModuleName HaltLaunch Get-HLOllamaModel { @() }
            Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
            Mock -ModuleName HaltLaunch Invoke-HLDownloadCheck {
                [pscustomobject]@{ Verdict = 'Go'; Summary = 'GO'; Findings = @(); JsonPath = ''; TextPath = '' }
            }
            function Invoke-TestPass([hashtable]$State, [string]$Folder) {
                , @(InModuleScope HaltLaunch -Parameters @{ S = $State; D = $Folder } { Invoke-HLWatchPass -State $S -DownloadsPath $D -Now (Get-Date '2026-12-13T10:00:00') })
            }
        }

        It 'does not check old files in a new folder on the first pass, then checks new ones' {
            $one = Get-TestFolder 'watch-one'
            $two = Get-TestFolder 'watch-two'
            Set-Content -LiteralPath (Join-Path $one 'a.exe') -Value 'x'
            Set-Content -LiteralPath (Join-Path $two 'old1.exe') -Value 'x'
            Set-Content -LiteralPath (Join-Path $two 'old2.exe') -Value 'x'
            $state = @{}
            $null = Invoke-TestPass $state $one
            $null = Invoke-TestPass $state $one
            $state['downloadsFolder'] | Should -Be $one
            # The folder changes: the old files in it are only remembered.
            (Invoke-TestPass $state $two).Count | Should -Be 0
            (Invoke-TestPass $state $two).Count | Should -Be 0
            Should -Invoke -ModuleName HaltLaunch Invoke-HLDownloadCheck -Times 0 -Exactly -Scope It
            $state['downloadsFolder'] | Should -Be $two
            Should -Invoke -ModuleName HaltLaunch Write-HLAutomationLog -Scope It -ParameterFilter { $Message -match 'watched folder changed' }
            # A file that appears afterwards is checked.
            Set-Content -LiteralPath (Join-Path $two 'new.exe') -Value 'x'
            $null = Invoke-TestPass $state $two
            (Invoke-TestPass $state $two).Count | Should -Be 1
        }
        It 'counts a state with no folder recorded as the default folder' {
            $default = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads'
            $two = Get-TestFolder 'watch-three'
            Set-Content -LiteralPath (Join-Path $two 'old.exe') -Value 'x'
            $state = @{ initialised = $true; downloads = @{}; downloadsPending = @{}; models = @{}; modelsPending = @{} }
            $null = Invoke-TestPass $state $two
            $null = Invoke-TestPass $state $two
            Should -Invoke -ModuleName HaltLaunch Invoke-HLDownloadCheck -Times 0 -Exactly -Scope It
            $state['downloadsFolder'] | Should -Be $two
            $default | Should -Not -Be $two
        }
        It 'keeps checking when the folder is unchanged and recorded' {
            $one = Get-TestFolder 'watch-four'
            $state = @{}
            $null = Invoke-TestPass $state $one
            Set-Content -LiteralPath (Join-Path $one 'new.exe') -Value 'x'
            $null = Invoke-TestPass $state $one
            (Invoke-TestPass $state $one).Count | Should -Be 1
        }
    }
}

Describe 'CodeFolder' {
    BeforeEach { Initialize-TestSetting '' }

    It 'is Projects with no settings file' {
        InModuleScope HaltLaunch { Get-HLSetting -Name CodeFolder } | Should -Be (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Projects')
    }
    Context 'scan-system -Full' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-code' }
            Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-code' }
            Mock -ModuleName HaltLaunch Show-HLResult { }
            Mock -ModuleName HaltLaunch Write-Information { }
            Mock -ModuleName HaltLaunch Get-HLSystemScanModelFinding { }
            Mock -ModuleName HaltLaunch Get-HLSystemScanHuggingFaceFinding { }
            Mock -ModuleName HaltLaunch Get-HLSystemScanRepoFinding { }
            Mock -ModuleName HaltLaunch Get-HLSystemScanProgramFinding { }
            Mock -ModuleName HaltLaunch Get-HLSystemScanAutostartFinding { }
            Mock -ModuleName HaltLaunch Get-HLSystemScanPackageFinding { }
            Mock -ModuleName HaltLaunch Get-HLSystemScanDockerFinding { }
            Mock -ModuleName HaltLaunch Get-HLExtensionAudit { [pscustomobject]@{ Verdict = 'Go'; Findings = @() } }
            Mock -ModuleName HaltLaunch Get-HLMcpAudit { [pscustomobject]@{ Verdict = 'Go'; Findings = @() } }
        }
        It 'scans the default folder with no settings file' {
            $null = Invoke-HLSystemScan -Full -SkipOnline -PassThru
            Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanRepoFinding -Times 1 -Exactly -Scope It -ParameterFilter { $Root -eq (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Projects') }
        }
        It 'scans the folder in settings.json' {
            $folder = Get-TestFolder 'my-code'
            Initialize-TestSetting ('{"CodeFolder":"' + (ConvertTo-JsonPath $folder) + '"}')
            $null = Invoke-HLSystemScan -Full -SkipOnline -PassThru
            Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanRepoFinding -Times 1 -Exactly -Scope It -ParameterFilter { $Root -eq $folder }
        }
        It 'lets an explicit -ProjectsRoot win over the setting' {
            $folder = Get-TestFolder 'my-code2'
            $explicit = Get-TestFolder 'explicit-code'
            Initialize-TestSetting ('{"CodeFolder":"' + (ConvertTo-JsonPath $folder) + '"}')
            $null = Invoke-HLSystemScan -Full -SkipOnline -PassThru -ProjectsRoot $explicit
            Should -Invoke -ModuleName HaltLaunch Get-HLSystemScanRepoFinding -Times 1 -Exactly -Scope It -ParameterFilter { $Root -eq $explicit }
        }
    }
}

Describe 'Get-HLProgramScanRoot' {
    BeforeEach { Initialize-TestSetting '' }

    It 'contains the real Downloads folder and adds the watch folder when it differs' {
        $watch = Get-TestFolder 'watch-roots'
        $downloads = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads'
        Initialize-TestSetting ('{"WatchFolder":"' + (ConvertTo-JsonPath $watch) + '"}')
        $roots = @(InModuleScope HaltLaunch { Get-HLProgramScanRoot })
        $roots | Should -Contain $watch
        if (Test-Path -LiteralPath $downloads -PathType Container) { $roots | Should -Contain $downloads }
        # The watch folder comes right after Downloads (most exposed first).
        if ($env:APPDATA) { $roots.IndexOf($watch) | Should -BeLessThan $roots.IndexOf($env:APPDATA) }
    }
    It 'lists a folder once when the watch folder is the default' {
        $roots = @(InModuleScope HaltLaunch { Get-HLProgramScanRoot })
        @($roots | Where-Object { $_ -eq (Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Downloads') }).Count | Should -BeLessOrEqual 1
    }
}

Describe 'Ollama settings' {
    BeforeEach { Initialize-TestSetting '' }

    It 'queries port 11434 with no settings file and says so' {
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 11434 } }
        $f = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding }) | Select-Object -Last 1
        $f.Severity | Should -Be 'Green'
        $f.Title | Should -Be 'Ollama only listens on this PC (127.0.0.1:11434)'
        Should -Invoke -ModuleName HaltLaunch Get-HLNetworkListener -Times 1 -Exactly -Scope It -ParameterFilter { $Port -eq 11434 }
    }
    It 'queries and names a non-default port' {
        Initialize-TestSetting '{"OllamaPort":12000}'
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 12000 } }
        $f = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding }) | Select-Object -Last 1
        Should -Invoke -ModuleName HaltLaunch Get-HLNetworkListener -Times 1 -Exactly -Scope It -ParameterFilter { $Port -eq 12000 }
        $f.Severity | Should -Be 'Red'
        $f.Title | Should -Match 'Port 12000 is open'
    }
    It 'names the port, and the setting off default, in the not-running Info' {
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { }
        $default = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding }) | Select-Object -Last 1
        $default.Severity | Should -Be 'Info'
        $default.Title | Should -Be 'Ollama is not running (nothing is listening on port 11434)'
        Initialize-TestSetting '{"OllamaPort":12000}'
        $other = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding }) | Select-Object -Last 1
        $other.Title | Should -Match 'port 12000'
        ($other.Title + $other.Detail + $other.Advice) | Should -Match 'OllamaPort setting'
    }
    It 'returns one Info and queries nothing when OllamaCheck is off, even with an exposed listener' {
        Initialize-TestSetting '{"OllamaCheck":false}'
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 11434 } }
        $f = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Be 'The Ollama exposure check is turned off (OllamaCheck setting)'
        Should -Invoke -ModuleName HaltLaunch Get-HLNetworkListener -Times 0 -Exactly -Scope It
        @($f | Where-Object Severity -eq 'Red').Count | Should -Be 0
        # The result still carries the Amber changed-settings line.
        $amber = @(InModuleScope HaltLaunch { Get-HLSettingFinding } | Where-Object { $_.Severity -eq 'Amber' -and $_.Id -eq 'settings-weakened' })
        $amber.Count | Should -Be 1
        $amber[0].Title | Should -Match 'OllamaCheck=off'
    }
}
