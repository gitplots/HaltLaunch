# The programs an add-on downloads from their makers' releases (YARA-X, capa, Grype): the pinned
# list, the unpacking and the install. Nothing is downloaded here: a stand-in writes the file.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'HaltLaunch\HaltLaunch.psd1') -Force
    . (Join-Path $PSScriptRoot 'fixtures\ArchiveHelpers.ps1')
    $script:PinFile = Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Data') 'prerequisites.json'
}

Describe 'The pinned list of downloaded programs' {
    It 'names a version, a GitHub release address and a SHA-256 for every file of <_>' -ForEach @('yaraX', 'capa', 'grype') {
        $pin = (Get-Content -Raw -LiteralPath $script:PinFile | ConvertFrom-Json).$_
        $pin.version | Should -Match '^\d+\.\d+\.\d+$'
        $pin.release.url | Should -Match '^https://github\.com/[^/]+/[^/]+/releases/download/v\{version\}/\{file\}$'
        $files = @($pin.release.files.PSObject.Properties)
        $files.Count | Should -BeGreaterThan 4
        foreach ($file in $files) {
            $file.Name | Should -Match '^(Windows|Linux|MacOS)-(amd64|arm64)$'
            $file.Value.sha256 | Should -Match '^[0-9a-f]{64}$'
            $file.Value.file | Should -Match ([regex]::Escape($pin.version))
            [int]$file.Value.mb | Should -BeGreaterThan 0
        }
    }
    It 'pins the rule file of YARA Forge the same way' {
        $rules = (Get-Content -Raw -LiteralPath $script:PinFile | ConvertFrom-Json).yaraX.rules
        $rules.version | Should -Match '^\d{8}$'
        $rules.sha256 | Should -Match '^[0-9a-f]{64}$'
        $rules.url | Should -Match '^https://github\.com/YARAHQ/yara-forge/releases/download/\{version\}/\{file\}$'
    }
    It 'has no capa and no Grype for Windows on ARM, where their makers publish none' {
        $pins = Get-Content -Raw -LiteralPath $script:PinFile | ConvertFrom-Json
        $pins.capa.release.files.PSObject.Properties['Windows-arm64'] | Should -BeNullOrEmpty
        $pins.grype.release.files.PSObject.Properties['Windows-arm64'] | Should -BeNullOrEmpty
    }
}

Describe 'Get-HLMachineArchitecture' {
    It 'reads <Text> as "<Want>" on Linux' -ForEach @(
        @{ Text = "x86_64`n"; Want = 'amd64' }, @{ Text = 'aarch64'; Want = 'arm64' }, @{ Text = 'arm64'; Want = 'arm64' }, @{ Text = 'riscv64'; Want = '' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ Text = $Text; Want = $Want } {
            Mock Test-HLWindows { $false }
            Mock Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = $Text; StdErr = ''; TimedOut = $false } }
            Get-HLMachineArchitecture | Should -Be $Want
        }
    }
    It 'reads <Text> as "<Want>" on Windows' -ForEach @(
        @{ Text = 'AMD64'; Want = 'amd64' }, @{ Text = 'ARM64'; Want = 'arm64' }, @{ Text = 'x86'; Want = '' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ Text = $Text; Want = $Want } {
            Mock Test-HLWindows { $true }
            Mock Get-HLEnvironmentValue { if ($Name -eq 'PROCESSOR_ARCHITECTURE') { $Text } else { '' } }
            Get-HLMachineArchitecture | Should -Be $Want
        }
    }
}

Describe 'Get-HLReleaseTool' {
    It 'gives the release file of <Name> for <System> <Arch>' -ForEach @(
        @{ Name = 'Grype'; System = 'Windows'; Arch = 'amd64'; File = 'grype_0.124.0_windows_amd64.zip'; Program = 'grype.exe' }
        @{ Name = 'Grype'; System = 'Linux'; Arch = 'arm64'; File = 'grype_0.124.0_linux_arm64.tar.gz'; Program = 'grype' }
        @{ Name = 'YaraX'; System = 'MacOS'; Arch = 'arm64'; File = 'yara-x-v1.25.0-aarch64-apple-darwin.tar.gz'; Program = 'yr' }
        @{ Name = 'Capa'; System = 'Linux'; Arch = 'amd64'; File = 'capa-v10.0.0-linux.zip'; Program = 'capa' }
    ) {
        InModuleScope HaltLaunch -Parameters $_ {
            Mock Get-HLPlatform { $System }
            Mock Test-HLWindows { $System -eq 'Windows' }
            Mock Get-HLMachineArchitecture { $Arch }
            Mock Get-HLDataRoot { Join-Path $TestDrive 'data' }
            $tool = Get-HLReleaseTool -Name $Name
            $tool.Available | Should -BeTrue
            $tool.File | Should -Be $File
            $tool.ProgramName | Should -Be $Program
            $tool.Uri | Should -Match "^https://github\.com/.+/releases/download/v[0-9.]+/$([regex]::Escape($File))$"
            $tool.Sha256 | Should -Match '^[0-9a-f]{64}$'
            $tool.Folder | Should -BeLike (Join-Path (Join-Path (Join-Path $TestDrive 'data') 'tools') '*')
        }
    }
    It 'says not available for <Name> on Windows ARM and on an unknown processor' -ForEach @(@{ Name = 'Capa' }, @{ Name = 'Grype' }) {
        InModuleScope HaltLaunch -Parameters $_ {
            Mock Get-HLPlatform { 'Windows' }
            Mock Test-HLWindows { $true }
            Mock Get-HLDataRoot { Join-Path $TestDrive 'data' }
            Mock Get-HLMachineArchitecture { 'arm64' }
            (Get-HLReleaseTool -Name $Name).Available | Should -BeFalse
            Mock Get-HLMachineArchitecture { '' }
            $tool = Get-HLReleaseTool -Name $Name
            $tool.Available | Should -BeFalse
            $tool.Uri | Should -Be ''
        }
    }
}

Describe 'Save-HLReleaseDownload' {
    It 'refuses <_>' -ForEach @(
        'http://github.com/a/b/releases/download/v1/x.zip', 'https://example.invalid/a/b/releases/download/v1/x.zip',
        'https://github.com/a/b/archive/main.zip', 'https://github.com/a/b/releases/download/../x.zip', 'https://github.com.example.invalid/a/b/releases/download/v1/x.zip'
    ) {
        InModuleScope HaltLaunch -Parameters @{ Uri = $_ } {
            Mock Invoke-WebRequest { }
            { Save-HLReleaseDownload -Uri $Uri -OutFile (Join-Path $TestDrive 'x.zip') } | Should -Throw '*Refusing to download*'
            Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        }
    }
    It 'asks for a file of a GitHub release' {
        InModuleScope HaltLaunch {
            Mock Invoke-WebRequest { }
            Save-HLReleaseDownload -Uri 'https://github.com/a-b/c.d/releases/download/v1.2.3/x_1.2.3.tar.gz' -OutFile (Join-Path $TestDrive 'x.tar.gz')
            Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://github.com/a-b/c.d/releases/download/v1.2.3/x_1.2.3.tar.gz' }
        }
    }
}

Describe 'Expand-HLReleaseArchive' {
    It 'unpacks a zip, folders included' {
        $zip = Join-Path $TestDrive 'a.zip'
        New-TestZip -Path $zip -Files @{ 'tool.exe' = 'program'; 'docs/LICENSE' = 'licence text' }
        $to = Join-Path $TestDrive 'zip-out'
        InModuleScope HaltLaunch -Parameters @{ Zip = $zip; To = $to } { Expand-HLReleaseArchive -Path $Zip -Destination $To } | Should -Be 2
        Get-Content -LiteralPath (Join-Path $to 'tool.exe') -Raw | Should -Be 'program'
        Get-Content -LiteralPath (Join-Path (Join-Path $to 'docs') 'LICENSE') -Raw | Should -Be 'licence text'
    }
    It 'unpacks a tar.gz: plain files only, a link is left out' {
        $tar = Join-Path $TestDrive 'a.tar.gz'
        $big = 'x' * 1300
        New-TestTarGz -Path $tar -Entries @(
            @{ Name = 'pack/'; Text = ''; Kind = '5' }, @{ Name = 'pack/tool'; Text = $big; Kind = '0' },
            @{ Name = 'pack/link'; Text = ''; Kind = '2' }, @{ Name = './README.md'; Text = 'read me'; Kind = '0' })
        $to = Join-Path $TestDrive 'tar-out'
        InModuleScope HaltLaunch -Parameters @{ Tar = $tar; To = $to } { Expand-HLReleaseArchive -Path $Tar -Destination $To } | Should -Be 2
        (Get-Content -LiteralPath (Join-Path (Join-Path $to 'pack') 'tool') -Raw) | Should -Be $big
        Get-Content -LiteralPath (Join-Path $to 'README.md') -Raw | Should -Be 'read me'
        Test-Path -LiteralPath (Join-Path (Join-Path $to 'pack') 'link') | Should -BeFalse
    }
    It 'stops at a name that points outside the folder: <_>' -ForEach @('../evil.txt', 'a/../../evil.txt', '/etc/evil.txt', 'C:/evil.txt') {
        $zip = Join-Path $TestDrive "bad-$([guid]::NewGuid().ToString('N')).zip"
        New-TestZip -Path $zip -Files ([ordered]@{ 'good.txt' = 'fine'; $_ = 'evil' })
        $to = Join-Path $TestDrive "bad-out-$([guid]::NewGuid().ToString('N'))"
        { InModuleScope HaltLaunch -Parameters @{ Zip = $zip; To = $to } { Expand-HLReleaseArchive -Path $Zip -Destination $To } } | Should -Throw '*points outside*'
        @(Get-ChildItem -LiteralPath $TestDrive -Recurse -File -Filter 'evil.txt').Count | Should -Be 0
        Test-Path -LiteralPath (Join-Path $to 'good.txt') | Should -BeFalse
        $tar = Join-Path $TestDrive "bad-$([guid]::NewGuid().ToString('N')).tar.gz"
        New-TestTarGz -Path $tar -Entries @(@{ Name = $_; Text = 'evil'; Kind = '0' })
        { InModuleScope HaltLaunch -Parameters @{ Tar = $tar; To = $to } { Expand-HLReleaseArchive -Path $Tar -Destination $To } } | Should -Throw '*points outside*'
        @(Get-ChildItem -LiteralPath $TestDrive -Recurse -File -Filter 'evil.txt').Count | Should -Be 0
    }
    It 'refuses a kind of file it does not know' {
        $file = Join-Path $TestDrive 'a.7z'; Set-Content -LiteralPath $file -Value 'x'
        { InModuleScope HaltLaunch -Parameters @{ File = $file } { Expand-HLReleaseArchive -Path $File -Destination (Join-Path $TestDrive 'no') } } | Should -Throw '*cannot unpack*'
    }
}

Describe 'Install-HLReleaseTool' {
    BeforeEach {
        $script:Data = Join-Path $TestDrive "data-$([guid]::NewGuid().ToString('N'))"
        $script:Zip = Join-Path $TestDrive "stand-in-$([guid]::NewGuid().ToString('N')).zip"
        New-TestZip -Path $script:Zip -Files @{ 'grype.exe' = 'stand-in program'; 'LICENSE' = 'licence' }
        $script:Hash = (Get-FileHash -LiteralPath $script:Zip -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    It 'checks the fingerprint, unpacks, writes the version down and cleans up' {
        InModuleScope HaltLaunch -Parameters @{ Data = $script:Data; Zip = $script:Zip; Hash = $script:Hash } {
            Mock Get-HLDataRoot { $Data }
            Mock Get-HLPlatform { 'Windows' }; Mock Test-HLWindows { $true }; Mock Get-HLMachineArchitecture { 'amd64' }
            Mock Get-HLPinnedVersion { New-TestToolPin -Key grype -File 'g_9.8.7.zip' -Sha256 $Hash }
            Mock Save-HLReleaseDownload { Copy-Item -LiteralPath $Zip -Destination $OutFile }
            $done = Install-HLReleaseTool -Name Grype
            $done.Version | Should -Be '9.8.7'
            $done.Program | Should -Be (Join-Path (Join-Path (Join-Path $Data 'tools') 'grype') 'grype.exe')
            Get-HLReleaseToolProgram -Name Grype | Should -Be $done.Program
            Get-HLReleaseToolInstalledVersion -Name Grype | Should -Be '9.8.7'
            Should -Invoke Save-HLReleaseDownload -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://github.com/o/r/releases/download/v9.8.7/g_9.8.7.zip' }
            @(Get-ChildItem -LiteralPath (Join-Path $Data 'tools')).Name | Should -Be @('grype')
        }
    }
    It 'installs nothing and keeps the old copy when the fingerprint is wrong' {
        InModuleScope HaltLaunch -Parameters @{ Data = $script:Data; Zip = $script:Zip } {
            Mock Get-HLDataRoot { $Data }
            Mock Get-HLPlatform { 'Windows' }; Mock Test-HLWindows { $true }; Mock Get-HLMachineArchitecture { 'amd64' }
            Mock Get-HLPinnedVersion { New-TestToolPin -Key grype -File 'g_9.8.7.zip' -Sha256 ('0' * 64) }
            Mock Save-HLReleaseDownload { Copy-Item -LiteralPath $Zip -Destination $OutFile }
            $old = Join-Path (Join-Path $Data 'tools') 'grype'
            $null = New-Item -ItemType Directory -Path $old -Force
            Set-Content -LiteralPath (Join-Path $old 'grype.exe') -Value 'the old copy'
            { Install-HLReleaseTool -Name Grype } | Should -Throw '*does not have the recorded fingerprint*'
            (Get-Content -LiteralPath (Join-Path $old 'grype.exe') -Raw).Trim() | Should -Be 'the old copy'
            @(Get-ChildItem -LiteralPath (Join-Path $Data 'tools')).Name | Should -Be @('grype')
        }
    }
    It 'says so when the maker has nothing for this kind of computer, and downloads nothing' {
        InModuleScope HaltLaunch -Parameters @{ Data = $script:Data } {
            Mock Get-HLDataRoot { $Data }
            Mock Get-HLPlatform { 'Windows' }; Mock Test-HLWindows { $true }; Mock Get-HLMachineArchitecture { 'arm64' }
            Mock Save-HLReleaseDownload { }
            { Install-HLReleaseTool -Name Capa } | Should -Throw '*publishes no program for this kind of computer*'
            Should -Invoke Save-HLReleaseDownload -Times 0 -Exactly
        }
    }
    It 'installs nothing when the download does not hold the program' {
        InModuleScope HaltLaunch -Parameters @{ Data = $script:Data; Zip = $script:Zip; Hash = $script:Hash } {
            Mock Get-HLDataRoot { $Data }
            Mock Get-HLPlatform { 'Windows' }; Mock Test-HLWindows { $true }; Mock Get-HLMachineArchitecture { 'amd64' }
            Mock Get-HLPinnedVersion { New-TestToolPin -Key capa -File 'c_9.8.7.zip' -Sha256 $Hash }
            Mock Save-HLReleaseDownload { Copy-Item -LiteralPath $Zip -Destination $OutFile }
            { Install-HLReleaseTool -Name Capa } | Should -Throw '*does not hold the program*'
            Get-HLReleaseToolProgram -Name Capa | Should -Be ''
        }
    }
}

Describe 'Clear-HLToolFolder' {
    It 'deletes one folder of downloaded programs and nothing beside it' {
        InModuleScope HaltLaunch {
            $data = Join-Path $TestDrive "clear-$([guid]::NewGuid().ToString('N'))"
            Mock Get-HLDataRoot { $data }
            $tools = Join-Path $data 'tools'
            $null = New-Item -ItemType Directory -Path (Join-Path $tools 'grype'), (Join-Path $tools 'capa') -Force
            Set-Content -LiteralPath (Join-Path (Join-Path $tools 'grype') 'grype') -Value 'x'
            Clear-HLToolFolder -Folder 'grype' | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $tools 'grype') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $tools 'capa') | Should -BeTrue
            Clear-HLToolFolder -Folder 'grype' | Should -BeFalse
        }
    }
    It 'takes a plain folder name only: "<_>"' -ForEach @('..', '../x', 'a/b', 'C:', '') {
        InModuleScope HaltLaunch -Parameters @{ Bad = $_ } { { Clear-HLToolFolder -Folder $Bad } | Should -Throw }
    }
}

Describe 'Invoke-HLNative -Environment' {
    It 'hands a value to that one program only' {
        InModuleScope HaltLaunch {
            $shell = (Get-Process -Id $PID).Path
            $result = Invoke-HLNative -FilePath $shell -ArgumentList @('-NoProfile', '-Command', '[Environment]::GetEnvironmentVariable(''HALTLAUNCH_TEST_VALUE'')') -Environment @{ HALTLAUNCH_TEST_VALUE = 'for-this-program' } -TimeoutSeconds 120
            $result.StdOut.Trim() | Should -Be 'for-this-program'
            [Environment]::GetEnvironmentVariable('HALTLAUNCH_TEST_VALUE') | Should -BeNullOrEmpty
        }
    }
}
