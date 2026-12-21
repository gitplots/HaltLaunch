# Task 2 of the settings/overrides plan: the antivirus named in advice text comes from the
# AntivirusName setting (or from what Windows reports), not from a fixed word. Nothing here
# depends on this PC's real antivirus: Get-HLAntivirusProduct (the only CIM call) is mocked
# and the settings path points at a file under $TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    $script:Products = @()
    $script:ProductsThrow = $false
    # Mocked per Describe (BeforeEach), so the first Describe can call the real function.
    function Initialize-ProductMock {
        $script:ProductsThrow = $false
        $script:Products = @()
        Mock -ModuleName HaltLaunch Get-HLAntivirusProduct {
            if ($script:ProductsThrow) { throw 'CIM is not available' }
            $script:Products
        }
    }

    function Initialize-TestSetting([string]$Json) {
        if ($Json) { [IO.File]::WriteAllText($script:SettingsFile, $Json, (New-Object Text.UTF8Encoding $false)) }
        elseif (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null; $script:AntivirusCache = $null }
    }
    function Get-TestProduct([string]$Name, [bool]$Enabled = $true) {
        [pscustomobject]@{ Name = $Name; Enabled = $Enabled }
    }
    function Get-TestAv { InModuleScope HaltLaunch { Get-HLAntivirus } }
    function Get-TestText([string]$Topic, [string]$Path = '') {
        InModuleScope HaltLaunch -Parameters @{ T = $Topic; P = $Path } {
            if ($P) { Get-HLAntivirusText -Topic $T -Path $P } else { Get-HLAntivirusText -Topic $T }
        }
    }
}

Describe 'Get-HLAntivirusProduct' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'turns productState into Enabled with the 0x1000 bit (Defender 393472 is off, Bitdefender 266240 is on)' {
        Mock -ModuleName HaltLaunch Get-CimInstance {
            @(
                [pscustomobject]@{ displayName = 'Windows Defender'; productState = 393472 }
                [pscustomobject]@{ displayName = 'Bitdefender Antivirus'; productState = 266240 }
            )
        }
        $rows = @(InModuleScope HaltLaunch { Get-HLAntivirusProduct })
        $rows.Count | Should -Be 2
        ($rows | Where-Object Name -eq 'Windows Defender').Enabled | Should -BeFalse
        ($rows | Where-Object Name -eq 'Bitdefender Antivirus').Enabled | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Get-CimInstance -Times 1 -Exactly -ParameterFilter { $Namespace -eq 'root/SecurityCenter2' -and $ClassName -eq 'AntiVirusProduct' }
    }
}

Describe 'Get-HLAntivirus' {
    BeforeEach {
        Initialize-ProductMock
        Initialize-TestSetting ''
    }

    Context 'AntivirusName is not Auto' {
        It 'gives the chosen kind even when Windows reports something else' -ForEach @(
            @{ Choice = 'Bitdefender'; Kind = 'Bitdefender' }
            @{ Choice = 'Windows Defender'; Kind = 'Windows Defender' }
            @{ Choice = 'Other'; Kind = 'Other' }
            @{ Choice = 'None'; Kind = 'None' }
        ) {
            $script:Products = @((Get-TestProduct 'Norton 360'))
            Initialize-TestSetting ('{"AntivirusName":"' + $Choice + '"}')
            $av = Get-TestAv
            $av.Kind | Should -Be $Kind
            $av.From | Should -Be 'Setting'
        }
        It 'does not ask Windows at all' {
            Initialize-TestSetting '{"AntivirusName":"Bitdefender"}'
            $null = Get-TestAv
            Should -Invoke -ModuleName HaltLaunch Get-HLAntivirusProduct -Times 0 -Exactly -Scope It
        }
    }

    Context 'Auto' {
        It 'prefers an enabled Bitdefender over a disabled Defender' {
            $script:Products = @((Get-TestProduct 'Windows Defender' $false), (Get-TestProduct 'Bitdefender Antivirus' $true))
            $av = Get-TestAv
            $av.Kind | Should -Be 'Bitdefender'
            $av.From | Should -Be 'Windows'
        }
        It 'prefers an enabled non-Defender product over an enabled Defender' {
            $script:Products = @((Get-TestProduct 'Windows Defender' $true), (Get-TestProduct 'Bitdefender Antivirus' $true))
            (Get-TestAv).Kind | Should -Be 'Bitdefender'
        }
        It 'uses an enabled Defender when it is the only enabled one' {
            $script:Products = @((Get-TestProduct 'Windows Defender' $true))
            $av = Get-TestAv
            $av.Kind | Should -Be 'Windows Defender'
            $av.From | Should -Be 'Windows'
        }
        It 'uses a registered but disabled non-Defender product when nothing is enabled' {
            $script:Products = @((Get-TestProduct 'Windows Defender' $false), (Get-TestProduct 'Bitdefender Antivirus' $false))
            (Get-TestAv).Kind | Should -Be 'Bitdefender'
        }
        It 'gives Other with the product name for an unknown product, and the name is safe text' {
            $script:Products = @((Get-TestProduct ("Evil" + [char]27 + "[31mAV`r`nName") $true))
            $av = Get-TestAv
            $av.Kind | Should -Be 'Other'
            $av.Name | Should -Not -Match '[\x00-\x1f]'
            $av.Name | Should -Match 'Evil'
        }
        It 'gives None/NotFound when Windows reports nothing' {
            $script:Products = @()
            $av = Get-TestAv
            $av.Kind | Should -Be 'None'
            $av.From | Should -Be 'NotFound'
        }
        It 'gives None/NotFound when only a disabled Defender is registered' {
            $script:Products = @((Get-TestProduct 'Windows Defender' $false))
            (Get-TestAv).Kind | Should -Be 'None'
        }
        It 'gives None/NotFound when the CIM call throws' {
            $script:ProductsThrow = $true
            $av = Get-TestAv
            $av.Kind | Should -Be 'None'
            $av.From | Should -Be 'NotFound'
        }
        It 'asks Windows once per process' {
            $script:Products = @((Get-TestProduct 'Bitdefender Antivirus' $true))
            $null = Get-TestAv
            $null = Get-TestAv
            Should -Invoke -ModuleName HaltLaunch Get-HLAntivirusProduct -Times 1 -Exactly -Scope It
        }
    }
}

Describe 'Get-HLAntivirusText' {
    BeforeEach {
        Initialize-ProductMock
        $script:Products = @((Get-TestProduct 'Bitdefender Antivirus' $true))
        Initialize-TestSetting ''
    }

    It 'gives Bitdefender the exact words used before, for every topic' {
        Get-TestText ScanFile 'C:\x\a.exe' | Should -Be 'In File Explorer, right-click the file (C:\x\a.exe) > Bitdefender > Scan with Bitdefender.'
        Get-TestText ScanFolder 'C:\x' | Should -Be 'In File Explorer, right-click the folder (C:\x) > Bitdefender > Scan with Bitdefender.'
        Get-TestText QuickScan | Should -Be 'Open Bitdefender > Protection > Antivirus > Scans > Quick Scan (or System Scan for everything). If it finds something, it shows under Notifications.'
        Get-TestText FullScan | Should -Be 'Open Bitdefender > Protection > Antivirus > Scans > System Scan.'
        Get-TestText Quarantine | Should -Be 'Bitdefender > Protection > Antivirus > Quarantine'
        Get-TestText Firewall | Should -Be "Bitdefender's firewall decides"
        Get-TestText Name | Should -Be 'Bitdefender'
    }
    It 'gives Windows Defender its own steps and never the Bitdefender menu' {
        Initialize-TestSetting '{"AntivirusName":"Windows Defender"}'
        foreach ($topic in 'ScanFile', 'ScanFolder', 'QuickScan', 'FullScan', 'Quarantine', 'Firewall', 'Name') {
            $text = Get-TestText $topic 'C:\x'
            $text | Should -Not -Match 'Bitdefender'
        }
        Get-TestText QuickScan | Should -Match 'Windows Security > Virus & threat protection'
        Get-TestText FullScan | Should -Match 'Windows Security > Virus & threat protection > Scan options > Full scan'
        Get-TestText ScanFile 'C:\x\a.exe' | Should -Match 'right-click the file \(C:\\x\\a\.exe\) > Scan with Microsoft Defender'
        Get-TestText Quarantine | Should -Match 'Protection history'
        Get-TestText Firewall | Should -Be 'Windows Firewall decides'
        Get-TestText Name | Should -Be 'Windows Defender'
    }
    It 'gives Other and None a general sentence with no product menu' {
        foreach ($choice in 'Other', 'None') {
            Initialize-TestSetting ('{"AntivirusName":"' + $choice + '"}')
            foreach ($topic in 'ScanFile', 'ScanFolder', 'QuickScan', 'FullScan', 'Quarantine', 'Firewall', 'Name') {
                $text = Get-TestText $topic 'C:\x'
                $text | Should -Not -Match 'Bitdefender|Windows Security'
                $text | Should -Not -BeNullOrEmpty
            }
            Get-TestText ScanFile 'C:\x\a.exe' | Should -Match 'right-click the file \(C:\\x\\a\.exe\) and choose the scan entry of your antivirus'
            Get-TestText Firewall | Should -Be 'your firewall decides'
            Get-TestText Name | Should -Be 'your antivirus'
        }
    }
    It 'shows the safe product name for an unknown product found by Windows' {
        $script:Products = @((Get-TestProduct 'Norton 360' $true))
        Initialize-TestSetting ''
        Get-TestText Name | Should -Be 'Norton 360'
        Get-TestText QuickScan | Should -Not -Match 'Bitdefender|Windows Security'
    }
    It 'follows the setting, not what Windows reports' {
        Initialize-TestSetting '{"AntivirusName":"Windows Defender"}'
        Get-TestText Name | Should -Be 'Windows Defender'
        Initialize-TestSetting '{"AntivirusName":"Bitdefender"}'
        $script:Products = @((Get-TestProduct 'Windows Defender' $true))
        Initialize-TestSetting '{"AntivirusName":"Bitdefender"}'
        Get-TestText Name | Should -Be 'Bitdefender'
    }
    It 'needs -Path for the scan topics' {
        { InModuleScope HaltLaunch { Get-HLAntivirusText -Topic ScanFile } } | Should -Throw
    }
}

Describe 'Advice text uses the antivirus in effect' {
    BeforeEach {
        Initialize-ProductMock
        $script:Products = @((Get-TestProduct 'Bitdefender Antivirus' $true))
        Initialize-TestSetting ''
        # The paths here are only words in advice text; no file is read.
        Mock -ModuleName HaltLaunch Test-HLFileRead { [pscustomobject]@{ Status = 'Ok'; Reason = '' } }
    }

    It 'the three Info findings keep their Bitdefender words and source' {
        $file = InModuleScope HaltLaunch { Get-HLAntivirusFileFinding -Path 'C:\x\a.exe' }
        $file.Source | Should -Be 'Bitdefender'
        $file.Severity | Should -Be 'Info'
        $file.Title | Should -Be 'Bitdefender scan: do this by hand before you run the file'
        $file.Advice | Should -Be 'In File Explorer, right-click the file (C:\x\a.exe) > Bitdefender > Scan with Bitdefender.'
        $scan = InModuleScope HaltLaunch { Get-HLAntivirusScanFinding -Path 'C:\x' }
        $scan.Source | Should -Be 'Bitdefender'
        $scan.Title | Should -Be 'Bitdefender folder scan: not run (it cannot be started from a script here)'
        $scan.Advice | Should -Be 'Do it by hand: in File Explorer, right-click the folder (C:\x) > Bitdefender > Scan with Bitdefender.'
        $sys = InModuleScope HaltLaunch { Get-HLAntivirusSystemScanFinding }
        $sys.Source | Should -Be 'Bitdefender'
        $sys.Title | Should -Be 'Bitdefender scan: start it by hand now'
        $sys.Advice | Should -Match '^Open Bitdefender > Protection > Antivirus > Scans > Quick Scan'
    }
    It 'with Windows Defender chosen, no finding names Bitdefender and the source is Windows Defender' {
        Initialize-TestSetting '{"AntivirusName":"Windows Defender"}'
        $all = @(InModuleScope HaltLaunch {
                Get-HLAntivirusFileFinding -Path 'C:\x\a.exe'
                Get-HLAntivirusScanFinding -Path 'C:\x'
                Get-HLAntivirusSystemScanFinding
            })
        $all.Count | Should -Be 3
        foreach ($f in $all) {
            $f.Source | Should -Be 'Windows Defender'
            ($f.Title + $f.Detail + $f.Advice) | Should -Not -Match 'Bitdefender'
        }
    }
    It 'with Other or None the source is Antivirus' {
        foreach ($choice in 'Other', 'None') {
            Initialize-TestSetting ('{"AntivirusName":"' + $choice + '"}')
            $f = InModuleScope HaltLaunch { Get-HLAntivirusSystemScanFinding }
            $f.Source | Should -Be 'Antivirus'
            ($f.Title + $f.Detail + $f.Advice) | Should -Not -Match 'Bitdefender'
        }
    }
    It 'the sandbox folder hints name the antivirus in effect' {
        $tmp = Join-Path $TestDrive 'missing-staging'
        $bd = InModuleScope HaltLaunch -Parameters @{ F = $tmp } { Get-HLSandboxFolderProblem -Folder $F }
        $bd | Should -Match 'Bitdefender may have removed it; check Quarantine\.'
        Initialize-TestSetting '{"AntivirusName":"Windows Defender"}'
        $wd = InModuleScope HaltLaunch -Parameters @{ F = $tmp } { Get-HLSandboxFolderProblem -Folder $F }
        $wd | Should -Match 'Windows Defender may have removed it'
        $wd | Should -Not -Match 'Bitdefender'
        Initialize-TestSetting '{"AntivirusName":"None"}'
        $none = InModuleScope HaltLaunch -Parameters @{ F = $tmp } { Get-HLSandboxFolderProblem -Folder $F }
        $none | Should -Match 'Your antivirus may have removed it'
    }
    It 'no file in the module names Bitdefender in advice outside Antivirus.ps1 and the defaults file' {
        $root = Join-Path $PSScriptRoot '..\HaltLaunch'
        $hits = @(Get-ChildItem -LiteralPath $root -Recurse -Filter '*.ps1' | Where-Object { $_.Name -ne 'Antivirus.ps1' } |
                Select-String -Pattern 'Bitdefender' | Where-Object { $_.Line -notmatch '^\s*#' } | ForEach-Object { "$($_.Path | Split-Path -Leaf):$($_.LineNumber)" })
        $hits | Should -BeNullOrEmpty
    }
}
