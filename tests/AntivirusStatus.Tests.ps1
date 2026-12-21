# The installed antivirus: its name, whether it is on and whether it is up to date (as Windows
# Security Center says), Microsoft Defender's own command-line scan, and the report when a file
# is removed or blocked while HaltLaunch reads it. Nothing here depends on this PC's antivirus:
# the calls into Windows (Get-CimInstance, Invoke-HLNative, Read-HLFileStart, the scan interface)
# are mocked. HaltLaunch never adds an exclusion and never drives another product.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLAmsiProviderCount { 1 }
    $script:File = Join-Path $TestDrive 'setup.exe'
    [IO.File]::WriteAllBytes($script:File, [byte[]](1..200))

    function Initialize-TestState([string]$Json = '', $Products = @()) {
        if ($Json) { [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false)) }
        elseif (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null; $script:AntivirusCache = $null; $script:AmsiAnswering = $null }
        $script:Products = @($Products)
        $script:ProductsThrow = $false
        Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { if ($script:ProductsThrow) { throw 'CIM is not available' }; $script:Products }
        # The scan interface answers, and passes every file.
        Mock -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer { [pscustomobject]@{ Hr = 0; Result = $(if ($Name -eq 'haltlaunch-self-test') { 32768 } else { 1 }) } }
        if (-not (Test-Path -LiteralPath $script:File)) { [IO.File]::WriteAllBytes($script:File, [byte[]](1..200)) }
    }
    function Get-TestProduct([string]$Name, [bool]$Enabled = $true, $UpToDate = $true) {
        [pscustomobject]@{ Name = $Name; Enabled = $Enabled; UpToDate = $UpToDate }
    }
    function Get-Status { InModuleScope HaltLaunch { Get-HLAntivirusStatus } }
    function Get-Finding([string]$Path = $script:File) {
        InModuleScope HaltLaunch -Parameters @{ P = $Path } { param($P) Get-HLAntivirusFileFinding -Path $P }
    }
}

Describe 'Get-HLAntivirusProduct' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'reads on and up to date from the state Windows Security Center gives (<State>)' -ForEach @(
        @{ State = 397568; On = $true; Fresh = $true }      # 0x061100
        @{ State = 397584; On = $true; Fresh = $false }     # 0x061110
        @{ State = 393472; On = $false; Fresh = $true }     # 0x060100
        @{ State = 393488; On = $false; Fresh = $false }    # 0x060110
    ) {
        $state = $State
        Mock -ModuleName HaltLaunch Get-CimInstance { [pscustomobject]@{ displayName = 'Some Antivirus'; productState = $state } }.GetNewClosure()
        $row = @(InModuleScope HaltLaunch { Get-HLAntivirusProduct })[0]
        $row.Name | Should -Be 'Some Antivirus'
        $row.Enabled | Should -Be $On
        $row.UpToDate | Should -Be $Fresh
    }
}

Describe 'Get-HLAntivirusStatus' {
    It 'names each antivirus Windows knows, with on and up to date' {
        Initialize-TestState -Products @((Get-TestProduct 'Some Antivirus'), (Get-TestProduct 'Windows Defender' $false $false))
        $s = Get-Status
        $s.Asked | Should -BeTrue
        @($s.Products).Count | Should -Be 2
        $s.Products[0].Name | Should -Be 'Some Antivirus'
        $s.Products[0].On | Should -BeTrue
        $s.Products[0].UpToDate | Should -BeTrue
        $s.Lines | Should -Contain 'Some Antivirus: on, up to date'
        $s.Lines | Should -Contain 'Windows Defender: off, not up to date'
    }
    It 'does not claim up to date when Windows did not say' {
        Initialize-TestState -Products @([pscustomobject]@{ Name = 'Some Antivirus'; Enabled = $true })
        (Get-Status).Lines | Should -Contain 'Some Antivirus: on'
    }
    It 'says so when Windows names no antivirus' {
        Initialize-TestState
        $s = Get-Status
        @($s.Products).Count | Should -Be 0
        $s.Lines | Should -Contain 'Windows names no antivirus on this PC. Microsoft Defender is built in and free: turn it on in Windows Security.'
    }
    It 'says so when Windows could not be asked, and does not throw' {
        Initialize-TestState
        $script:ProductsThrow = $true
        $s = Get-Status
        $s.Asked | Should -BeFalse
        $s.Lines | Should -Contain 'Windows could not be asked which antivirus is on this PC.'
    }
    It 'cleans a product name before it is shown' {
        Initialize-TestState -Products @((Get-TestProduct ("Bad`r`nName" + [char]0x202E + ('x' * 200))))
        $name = (Get-Status).Products[0].Name
        $name | Should -Not -Match "[`r`n]"
        $name.Contains([string][char]0x202E) | Should -BeFalse
        $name.Length | Should -BeLessOrEqual 60
    }
    It 'gives the choice in force and its friendly name (<Value>)' -ForEach @(
        @{ Value = 'Installed'; Label = 'My installed antivirus' }
        @{ Value = 'ClamAV'; Label = 'ClamAV (the free add-on)' }
        @{ Value = 'None'; Label = 'None' }
    ) {
        Initialize-TestState -Json "{`"AntivirusScan`":`"$Value`"}" -Products @((Get-TestProduct 'Some Antivirus'))
        Mock -ModuleName HaltLaunch Get-HLClamAvProgram { '' }
        $s = Get-Status
        $s.Choice | Should -Be $Value
        $s.ChoiceLabel | Should -Be $Label
    }
    It 'adds a line about ClamAV only when ClamAV is the choice' {
        Initialize-TestState -Json '{"AntivirusScan":"ClamAV"}' -Products @((Get-TestProduct 'Some Antivirus'))
        Mock -ModuleName HaltLaunch Get-HLClamAvProgram { '' }
        ((Get-Status).Lines -join "`n") | Should -Match 'ClamAV: not set up'
        Initialize-TestState -Products @((Get-TestProduct 'Some Antivirus'))
        ((Get-Status).Lines -join "`n") | Should -Not -Match 'ClamAV'
    }
    It 'warns when the choice is the installed antivirus and none is on' {
        Initialize-TestState -Products @((Get-TestProduct 'Some Antivirus' $false))
        ((Get-Status).Lines -join "`n") | Should -Match 'No antivirus on this PC is switched on'
    }
}

Describe 'Invoke-HLDefenderFileScan' {
    BeforeEach {
        Initialize-TestState
        $script:Exit = 0
        $script:Out = ''
        Mock -ModuleName HaltLaunch Get-HLDefenderProgram { 'C:\Fake\MpCmdRun.exe' }
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = $script:Exit; StdOut = $script:Out; StdErr = ''; TimedOut = $false } }
        function Get-Scan { InModuleScope HaltLaunch -Parameters @{ P = $script:File } { param($P) Invoke-HLDefenderFileScan -Path $P } }
    }
    It 'asks for a scan of that one file that removes nothing' {
        $null = Get-Scan
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'C:\Fake\MpCmdRun.exe' -and ($ArgumentList -join ' ') -match '^-Scan -ScanType 3 -File ' -and
            ($ArgumentList -join ' ').Contains($script:File) -and $ArgumentList -contains '-DisableRemediation'
        }
    }
    It 'never asks for an exclusion or a removal' {
        $null = Get-Scan
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly -ParameterFilter { ($ArgumentList -join ' ') -match '(?i)exclu|-Restore|-RemoveDefinitions|Add-MpPreference' }
    }
    It 'says NotFlagged for exit code 0' {
        (Get-Scan).Status | Should -Be 'NotFlagged'
    }
    It 'says Flagged for exit code 2, with the name Defender gave' {
        $script:Exit = 2
        $script:Out = "Scan starting...`r`nThreat                  : Virus:DOS/Example_Test_File`r`nResources               : 1 total"
        $r = Get-Scan
        $r.Status | Should -Be 'Flagged'
        $r.Name | Should -Be 'Virus:DOS/Example_Test_File'
    }
    It 'does not pass on a name that is not plain text' {
        $script:Exit = 2
        $script:Out = "Threat                  : Bad<script>" + [char]0x202E + "name"
        $r = Get-Scan
        $r.Status | Should -Be 'Flagged'
        $r.Name | Should -Be ''
    }
    It 'claims nothing when Defender is switched off: its program then fails with the same exit code as a detection' {
        # Seen live on a PC where another antivirus is on and Defender is off.
        $script:Exit = 2
        $script:Out = 'CmdTool: Failed with hr = 0x80004005. Check C:\Users\x\AppData\Local\Temp\MpCmdRun.log for more information'
        $r = Get-Scan
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Match 'did not run'
    }
    It 'claims nothing for exit code 2 with no threat in the output' {
        $script:Exit = 2
        $script:Out = 'Scan starting...'
        (Get-Scan).Status | Should -Be 'NotScanned'
    }
    It 'claims nothing for exit code 0 when the output says the program failed' {
        $script:Out = 'CmdTool: Failed with hr = 0x800106BA.'
        (Get-Scan).Status | Should -Be 'NotScanned'
    }
    It 'reads a detection from the summary line too' {
        $script:Exit = 2
        $script:Out = "Scanning C:\x\a.exe found 1 threats."
        (Get-Scan).Status | Should -Be 'Flagged'
    }
    It 'claims nothing for any other exit code (a normal user may not be allowed to run it)' {
        $script:Exit = -2147024891
        $r = Get-Scan
        $r.Status | Should -Be 'NotScanned'
        $r.Reason | Should -Match 'command-line scan did not run'
    }
    It 'claims nothing when the scan times out or cannot be started' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = -1; StdOut = ''; StdErr = ''; TimedOut = $true } }
        (Get-Scan).Status | Should -Be 'NotScanned'
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no' }
        (Get-Scan).Status | Should -Be 'NotScanned'
    }
    It 'claims nothing, and starts nothing, when the program is not on this PC' {
        Mock -ModuleName HaltLaunch Get-HLDefenderProgram { '' }
        (Get-Scan).Status | Should -Be 'NotScanned'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly
    }
}

Describe 'Get-HLAntivirusFileFinding with Microsoft Defender' {
    BeforeEach {
        Initialize-TestState -Products @((Get-TestProduct 'Windows Defender'))
        Mock -ModuleName HaltLaunch Read-HLFileStart { }
    }
    It 'uses Defender''s own scan: red and known malware for a detection' {
        Mock -ModuleName HaltLaunch Invoke-HLDefenderFileScan { [pscustomobject]@{ Status = 'Flagged'; Reason = ''; Name = 'Virus:DOS/Example_Test_File' } }
        $f = Get-Finding
        $f.Severity | Should -Be 'Red'
        $f.Id | Should -Be 'antivirus-flagged'
        $f.KnownMalware | Should -BeTrue
        $f.Detail | Should -Match 'Virus:DOS/Example_Test_File'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer -Times 0 -Exactly
    }
    It 'is information only when Defender does not flag the file' {
        Mock -ModuleName HaltLaunch Invoke-HLDefenderFileScan { [pscustomobject]@{ Status = 'NotFlagged'; Reason = ''; Name = '' } }
        $f = Get-Finding
        $f.Severity | Should -Be 'Info'
        $f.Id | Should -Be 'antivirus-not-flagged'
    }
    It 'falls back to Windows'' scan interface when the command-line scan cannot run' {
        Mock -ModuleName HaltLaunch Invoke-HLDefenderFileScan { [pscustomobject]@{ Status = 'NotScanned'; Reason = 'x'; Name = '' } }
        $f = Get-Finding
        $f.Id | Should -Be 'antivirus-not-flagged'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer -Times 1 -Exactly -ParameterFilter { $Name -eq 'setup.exe' }
    }
    It 'is not used for any other product: HaltLaunch does not drive it' {
        Initialize-TestState -Products @((Get-TestProduct 'Some Antivirus'))
        Mock -ModuleName HaltLaunch Invoke-HLDefenderFileScan { throw 'must not be called' }
        (Get-Finding).Id | Should -Be 'antivirus-not-flagged'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDefenderFileScan -Times 0 -Exactly
    }
}

Describe 'A file that is removed or blocked while HaltLaunch reads it' {
    BeforeEach { Initialize-TestState -Products @((Get-TestProduct 'Some Antivirus')) }

    It 'is red and known malware when Windows refuses the read because of a virus (<Code>)' -ForEach @(@{ Code = -2147024671 }, @{ Code = -2147024670 }) {
        $code = $Code
        Mock -ModuleName HaltLaunch Read-HLFileStart {
            $e = New-Object System.IO.IOException ('blocked', $code)
            throw $e
        }.GetNewClosure()
        $f = Get-Finding
        $f.Severity | Should -Be 'Red'
        $f.Id | Should -Be 'antivirus-blocked'
        $f.KnownMalware | Should -BeTrue
        $f.Title | Should -Be 'Windows blocked this file: an antivirus on this PC calls it malicious'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer -Times 0 -Exactly -ParameterFilter { $Name -eq 'setup.exe' }
    }
    It 'is red when the file is gone when HaltLaunch comes to read it' {
        $gone = Join-Path $TestDrive 'gone.exe'
        $f = Get-Finding -Path $gone
        $f.Severity | Should -Be 'Red'
        $f.Id | Should -Be 'antivirus-removed'
        $f.Title | Should -Be 'The file disappeared while HaltLaunch was checking it'
        $f.Detail | Should -Match 'An antivirus usually does this'
        @($f.PSObject.Properties.Name) | Should -Not -Contain 'KnownMalware'
    }
    It 'is red when the file disappears during the scan' {
        $victim = Join-Path $TestDrive 'victim.exe'
        [IO.File]::WriteAllBytes($victim, [byte[]](1..50))
        Mock -ModuleName HaltLaunch Invoke-HLAntivirusFileScan { Remove-Item -LiteralPath $Path -Force; [pscustomobject]@{ Status = 'NotFlagged'; Reason = '' } }
        (Get-Finding -Path $victim).Id | Should -Be 'antivirus-removed'
    }
    It 'reports it whatever the AntivirusScan setting is (<Value>)' -ForEach @(@{ Value = 'None' }, @{ Value = 'ClamAV' }) {
        Initialize-TestState -Json "{`"AntivirusScan`":`"$Value`"}" -Products @((Get-TestProduct 'Some Antivirus'))
        Mock -ModuleName HaltLaunch Get-HLClamAvFinding { throw 'must not be reached' }
        (Get-Finding -Path (Join-Path $TestDrive 'gone.exe')).Id | Should -Be 'antivirus-removed'
    }
    It 'goes on to the scan when the read fails for another reason' {
        Mock -ModuleName HaltLaunch Read-HLFileStart { throw (New-Object System.UnauthorizedAccessException 'no') }
        (Get-Finding).Id | Should -Be 'antivirus-not-flagged'
    }
    It 'reads only the start of the file, and only reads' {
        $big = Join-Path $TestDrive 'big.bin'
        [IO.File]::WriteAllBytes($big, (New-Object byte[] (3MB)))
        $read = InModuleScope HaltLaunch -Parameters @{ P = $big } { param($P) Read-HLFileStart -Path $P }
        $read | Should -Be 1MB
        (Get-Item -LiteralPath $big).Length | Should -Be 3MB
    }
}

Describe 'The by-hand advice' {
    BeforeEach {
        Initialize-TestState -Products @((Get-TestProduct 'Some Antivirus'))
        Mock -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer { [pscustomobject]@{ Hr = 0; Result = 0 } }
    }
    It 'gives the right-click steps and the file to show in File Explorer' {
        $f = Get-Finding
        $f.Id | Should -Be 'antivirus-by-hand'
        $f.Advice | Should -Match 'In File Explorer, right-click the file'
        $f.Advice | Should -Match 'Show more options'
        $f.ShowInExplorer | Should -Be $script:File
    }
    It 'gives the folder to show for scan-repo' {
        $f = InModuleScope HaltLaunch -Parameters @{ P = $TestDrive } { param($P) Get-HLAntivirusScanFinding -Path $P }
        $f.Id | Should -Be 'antivirus-by-hand'
        $f.Advice | Should -Match 'right-click the folder'
        $f.ShowInExplorer | Should -Be ([string]$TestDrive)
    }
    It 'says "works with", never "includes"' {
        $text = (Get-Finding).Detail + ' ' + ((Get-Status).Lines -join ' ')
        $text | Should -Not -Match '(?i)\bincludes\b'
    }
}

Describe 'The antivirus rules in the code' {
    It 'no file of HaltLaunch adds an antivirus exclusion' {
        $root = Split-Path -Parent $PSScriptRoot
        $hits = foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools') {
            Get-ChildItem -LiteralPath (Join-Path $root $folder) -Recurse -File -Include *.ps1, *.psm1, *.cmd |
                Where-Object { [IO.File]::ReadAllText($_.FullName) -match '(?i)Add-MpPreference|Set-MpPreference|-ExclusionPath|ExclusionProcess' } | ForEach-Object { $_.Name }
        }
        @($hits) | Should -BeNullOrEmpty
    }
}
