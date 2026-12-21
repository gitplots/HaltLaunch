BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }

    # No test opens Windows Sandbox. These check the settings (.wsb) text and the staging folder.
    function Get-ConfigProblem {
        param([string]$Text)
        , @(InModuleScope HaltLaunch -Parameters @{ Text = $Text } { Test-HLSandboxConfigText -Text $Text })
    }
    function Get-FileProblem {
        param([string]$Path)
        , @(InModuleScope HaltLaunch -Parameters @{ Path = $Path } { Test-HLSandboxConfigFile -Path $Path })
    }
    function Get-FolderProblem {
        param([string]$Folder, [string]$ExpectedFrom)
        InModuleScope HaltLaunch -Parameters @{ Folder = $Folder; From = $ExpectedFrom } {
            Get-HLSandboxFolderProblem -Folder $Folder -ExpectedFrom $From
        }
    }
    function Get-Wrapped {
        param([string]$Inner)
        "<Configuration>$Inner</Configuration>"
    }
}

Describe 'Test-HLSandboxConfigText (documented .wsb format)' {
    It 'accepts what check-installer and run-isolated generate' {
        $plain = InModuleScope HaltLaunch { Get-HLSandboxConfigText -HostFolder 'C:\Stage\a & b' }
        $net = InModuleScope HaltLaunch { Get-HLSandboxConfigText -HostFolder 'C:\Stage' -SandboxFolder 'C:\Users\WDAGUtilityAccount\Desktop\repo' -AllowNetwork }
        (Get-ConfigProblem $plain).Count | Should -Be 0
        (Get-ConfigProblem $net).Count | Should -Be 0
    }

    It 'uses the documented, case-sensitive setting names' {
        $text = InModuleScope HaltLaunch { Get-HLSandboxConfigText -HostFolder 'C:\Stage' }
        $text | Should -MatchExactly '<vGPU>Disable</vGPU>'
        (Get-ConfigProblem (Get-Wrapped '<VGpu>Disable</VGpu>'))[0] | Should -Match 'not a documented'
    }

    It 'accepts a well-formed logon command' {
        $ok = Get-Wrapped '<LogonCommand><Command>cmd.exe /c echo 1 &gt; C:\x.txt</Command></LogonCommand>'
        (Get-ConfigProblem $ok).Count | Should -Be 0
    }

    It 'rejects an element nested inside <Setting>' -ForEach @(
        @{ Setting = 'Networking'; Text = '<Networking><Configuration/></Networking>' }
        @{ Setting = 'ReadOnly'; Text = '<MappedFolders><MappedFolder><HostFolder>C:\a</HostFolder><ReadOnly><b>true</b></ReadOnly></MappedFolder></MappedFolders>' }
        @{ Setting = 'HostFolder'; Text = '<MappedFolders><MappedFolder><HostFolder>C:\a<x/></HostFolder></MappedFolder></MappedFolders>' }
        @{ Setting = 'SandboxFolder'; Text = '<MappedFolders><MappedFolder><HostFolder>C:\a</HostFolder><SandboxFolder><x/></SandboxFolder></MappedFolder></MappedFolders>' }
        @{ Setting = 'Command'; Text = '<LogonCommand><Command>powershell -Command "<Configuration><Networking>Disable</Networking></Configuration>.Name"</Command></LogonCommand>' }
    ) {
        $p = Get-ConfigProblem (Get-Wrapped $Text)
        $p.Count | Should -BeGreaterThan 0
        ($p -join ' | ') | Should -Match "<$Setting> must hold text only"
    }

    It 'rejects a wrong logon command structure' {
        (Get-ConfigProblem (Get-Wrapped '<LogonCommand>cmd.exe</LogonCommand>'))[0] | Should -Match 'exactly one <Command>'
        (Get-ConfigProblem (Get-Wrapped '<LogonCommand><Command>a</Command><Command>b</Command></LogonCommand>'))[0] | Should -Match 'exactly one <Command>'
    }

    It 'rejects wrong values' {
        (Get-ConfigProblem (Get-Wrapped '<Networking>Off</Networking>'))[0] | Should -Match 'Enable, Disable or Default'
        (Get-ConfigProblem (Get-Wrapped '<MappedFolders><MappedFolder><HostFolder>C:\a</HostFolder><ReadOnly>yes</ReadOnly></MappedFolder></MappedFolders>'))[0] |
            Should -Match 'true or false'
    }

    It 'rejects a mapped folder without a host folder, and an empty list' {
        (Get-ConfigProblem (Get-Wrapped '<MappedFolders><MappedFolder><ReadOnly>true</ReadOnly></MappedFolder></MappedFolders>'))[0] | Should -Match 'HostFolder'
        (Get-ConfigProblem (Get-Wrapped '<MappedFolders></MappedFolders>'))[0] | Should -Match 'holds no'
    }

    It 'rejects text that is not XML or has the wrong outer element' {
        (Get-ConfigProblem '<Configuration><Networking>Disable</Configuration>')[0] | Should -Match 'not valid XML'
        (Get-ConfigProblem '<Config/>')[0] | Should -Match 'outer element'
    }
}

Describe 'Test-HLSandboxConfigFile' {
    BeforeAll {
        $script:HostDir = Join-Path $TestDrive 'host'
        $null = New-Item -ItemType Directory -Path $script:HostDir -Force
        $script:Good = InModuleScope HaltLaunch -Parameters @{ H = $script:HostDir } { Get-HLSandboxConfigText -HostFolder $H }
    }

    It 'passes a file written by Write-HLSandboxConfig, which has no byte order mark' {
        $path = Join-Path $TestDrive 'good.wsb'
        InModuleScope HaltLaunch -Parameters @{ Path = $path; Text = $script:Good } { Write-HLSandboxConfig -Path $Path -Text $Text }
        [System.IO.File]::ReadAllBytes($path)[0] | Should -Be ([byte][char]'<')
        (Get-FileProblem $path).Count | Should -Be 0
    }

    It 'flags a byte order mark' {
        $path = Join-Path $TestDrive 'bom.wsb'
        [System.IO.File]::WriteAllText($path, $script:Good, (New-Object System.Text.UTF8Encoding($true)))
        $p = Get-FileProblem $path
        $p.Count | Should -Be 1
        $p[0] | Should -Match 'byte order mark'
    }

    It 'flags a folder that does not exist, and a missing file' {
        $path = Join-Path $TestDrive 'nofolder.wsb'
        $text = InModuleScope HaltLaunch -Parameters @{ H = (Join-Path $TestDrive 'nope') } { Get-HLSandboxConfigText -HostFolder $H }
        [System.IO.File]::WriteAllText($path, $text, (New-Object System.Text.UTF8Encoding($false)))
        (Get-FileProblem $path)[0] | Should -Match 'does not exist'
        (Get-FileProblem (Join-Path $TestDrive 'missing.wsb'))[0] | Should -Match 'missing'
    }
}

Describe 'Get-HLSandboxFolderProblem' {
    BeforeAll {
        $script:Source = Join-Path $TestDrive 'orig\setup.exe'
        $null = New-Item -ItemType Directory -Path (Split-Path $script:Source) -Force
        Set-Content -LiteralPath $script:Source -Value 'not a real program'
    }

    BeforeEach {
        $script:Stage = Join-Path $TestDrive ('stage-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:Stage -Force
    }

    It 'is fine when the copy is there and complete' {
        Copy-Item -LiteralPath $script:Source -Destination $script:Stage
        Get-FolderProblem -Folder $script:Stage -ExpectedFrom $script:Source | Should -BeNullOrEmpty
    }

    It 'names Bitdefender Quarantine when the staging folder is empty' {
        $p = Get-FolderProblem -Folder $script:Stage -ExpectedFrom $script:Source
        $p | Should -Match 'staging folder is empty'
        $p | Should -Match 'Bitdefender may have removed it; check Quarantine\.'
    }

    It 'notices when only the copied file is gone' {
        Set-Content -LiteralPath (Join-Path $script:Stage 'other.txt') -Value 'x'
        Get-FolderProblem -Folder $script:Stage -ExpectedFrom $script:Source | Should -Match 'copy is missing.*check Quarantine'
    }

    It 'notices a copy that was cut short' {
        Set-Content -LiteralPath (Join-Path $script:Stage 'setup.exe') -Value 'x'
        Get-FolderProblem -Folder $script:Stage -ExpectedFrom $script:Source | Should -Match 'bytes but the original'
    }

    It 'refuses an empty folder for run-isolated, and accepts one with files' {
        Get-FolderProblem -Folder $script:Stage | Should -Match 'is empty.*check Quarantine'
        Set-Content -LiteralPath (Join-Path $script:Stage 'a.txt') -Value 'x'
        Get-FolderProblem -Folder $script:Stage | Should -BeNullOrEmpty
    }
}
