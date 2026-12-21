# lockdown-audit on Linux and macOS: programs in your own folders that nothing vouches for, and
# whether the system's log is kept. Everything is made up: small files in $TestDrive and
# stand-ins for the system's tools.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    function Get-Native([int]$ExitCode = 0, [string]$StdOut = '', [string]$StdErr = '') {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $false }
    }
    function Use-TestPlatform([string]$Name) {
        $script:TestPlatform = $Name
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
    }
    function Add-TestProgram([string]$Folder, [string]$Name, [string]$Text = '') {
        $null = New-Item -ItemType Directory -Path $Folder -Force
        $path = Join-Path $Folder $Name
        if ($Text) { [IO.File]::WriteAllText($path, $Text) } else { [IO.File]::WriteAllBytes($path, [byte[]](0x7f, 0x45, 0x4c, 0x46, 1, 1)) }
        $path
    }
}

Describe 'Programs in your own folders (Linux)' {
    BeforeEach {
        Use-TestPlatform 'Linux'
        $script:Home2 = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Bin = Join-Path $script:Home2 'bin'
        Mock -ModuleName HaltLaunch Get-HLUserProgramPlace { @((Join-Path $script:Home2 'localbin'), $script:Bin, (Join-Path $script:Home2 'Applications')) }
        Mock -ModuleName HaltLaunch Get-HLFileVouch { [pscustomobject]@{ Status = 'NotSigned'; Name = ''; Kind = 'package' } }
        # A script counts as a program when it is marked runnable; here every "#!" file is.
        Mock -ModuleName HaltLaunch Test-HLFileRunnable { $true }
    }

    It 'is green when the folders are not there or hold no programs' {
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Be '0 program(s) in your own program folders; 0 that nothing vouches for'
        $null = New-Item -ItemType Directory -Path $script:Bin -Force
        Set-Content -LiteralPath (Join-Path $script:Bin 'notes.txt') -Value 'text'
        @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })[0].Severity | Should -Be 'Green'
    }
    It 'lists a program nothing vouches for as a caution, in the package manager''s words' {
        $path = Add-TestProgram $script:Bin 'mystery'
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'user-app-folders-unknown'
        $f[0].Title | Should -Be '1 program(s) in your own folders that nothing vouches for'
        $f[0].Detail | Should -BeLike "$path. For each: the system's package manager does not know this program*not put there by pip, pipx or npm either."
        $f[1].Severity | Should -Be 'Info'
    }
    It 'knows a command that pip put there by its starter text' {
        $null = Add-TestProgram $script:Bin 'demo-cli' "#!/usr/bin/python3`n# -*- coding: utf-8 -*-`nimport re`nimport sys`nfrom demo.cli import main`nif __name__ == '__main__':`n    sys.exit(main())`n"
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'Known: demo-cli \(pip\)'
    }
    It 'knows a command whose first line points into pipx' {
        $null = Add-TestProgram $script:Bin 'tool' "#!/home/someone/.local/share/pipx/venvs/tool/bin/python`nprint('x')`n"
        @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })[0].Detail | Should -Match 'Known: tool \(pipx\)'
    }
    It 'does not take an ordinary script of your own for one pip made' {
        $null = Add-TestProgram $script:Bin 'mine' "#!/usr/bin/python3`nprint('hello')`n"
        @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })[0].Severity | Should -Be 'Amber'
    }
    It 'counts a program the package manager knows as known' {
        $null = Add-TestProgram $script:Bin 'packaged'
        Mock -ModuleName HaltLaunch Get-HLFileVouch { [pscustomobject]@{ Status = 'Valid'; Name = 'package packaged'; Kind = 'package' } }
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'Known: packaged \(package packaged\)'
    }
    It 'treats "could not tell" as not vouched for' {
        $null = Add-TestProgram $script:Bin 'odd'
        Mock -ModuleName HaltLaunch Get-HLFileVouch { throw 'dpkg-query did not answer.' }
        @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })[0].Severity | Should -Be 'Amber'
    }
    It 'lists fifteen and says how many more there are' {
        1..18 | ForEach-Object { $null = Add-TestProgram $script:Bin "p$_" }
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f[0].Title | Should -Be '18 program(s) in your own folders that nothing vouches for'
        $f[0].Detail | Should -Match '; and 3 more\.'
    }
}

Describe 'Apps in your own Applications folder (macOS)' {
    It 'asks for the signature of an app as a whole, and lists an unsigned one' {
        Use-TestPlatform 'MacOS'
        $apps = Join-Path $TestDrive 'mac-apps'
        $null = New-Item -ItemType Directory -Path (Join-Path $apps 'Good.app') -Force
        $null = New-Item -ItemType Directory -Path (Join-Path $apps 'Odd.app') -Force
        $null = New-Item -ItemType Directory -Path (Join-Path $apps 'just-a-folder') -Force
        $script:Apps = $apps
        Mock -ModuleName HaltLaunch Get-HLUserProgramPlace { @($script:Apps) }
        Mock -ModuleName HaltLaunch Get-HLFileVouch {
            if ($Path -like '*Good.app') { return [pscustomobject]@{ Status = 'Valid'; Name = 'Developer ID Application: Example Ltd (ABCDE12345)'; Kind = 'signature' } }
            [pscustomobject]@{ Status = 'NotSigned'; Name = ''; Kind = 'signature' }
        }
        $f = @(InModuleScope HaltLaunch { Get-HLProgramsFolderFinding })
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Detail | Should -Match 'Odd\.app\. For each: the program is not signed'
        $f[1].Title | Should -Be '2 program(s) in your own program folders; 1 that nothing vouches for'
        $f[1].Detail | Should -Match 'Known: Good\.app \(Developer ID Application: Example Ltd'
    }
}

Describe 'A size as the journal writes it' {
    It 'reads "<Text>" as <Bytes> bytes' -ForEach @(
        @{ Text = '500M'; Bytes = 524288000 }, @{ Text = '2G'; Bytes = 2147483648 }, @{ Text = '64K'; Bytes = 65536 }
        @{ Text = '1048576'; Bytes = 1048576 }, @{ Text = ' 10M '; Bytes = 10485760 }, @{ Text = ''; Bytes = -1 }, @{ Text = 'lots'; Bytes = -1 }
    ) {
        InModuleScope HaltLaunch -Parameters @{ T = $Text } { param($T) ConvertTo-HLByteCount -Text $T } | Should -Be $Bytes
    }
}

Describe 'The journal''s settings' {
    It 'takes the last file that sets a name, and ignores lines that are switched off' {
        $main = Join-Path $TestDrive 'journald.conf'
        $drop = Join-Path $TestDrive 'journald.conf.d'
        $null = New-Item -ItemType Directory -Path $drop -Force
        Set-Content -LiteralPath $main -Value @('[Journal]', '#Storage=volatile', 'Storage=auto', 'SystemMaxUse=50M')
        Set-Content -LiteralPath (Join-Path $drop '10-first.conf') -Value @('[Journal]', 'SystemMaxUse=200M')
        Set-Content -LiteralPath (Join-Path $drop '20-second.conf') -Value @('[Journal]', 'SystemMaxUse = 1G')
        Set-Content -LiteralPath (Join-Path $drop 'notes.txt') -Value 'Storage=none'
        $s = InModuleScope HaltLaunch -Parameters @{ M = $main; D = $drop } { param($M, $D) Get-HLJournalSetting -File $M -Folder $D }
        $s['Storage'] | Should -Be 'auto'
        $s['SystemMaxUse'] | Should -Be '1G'
    }
    It 'gives an empty table when no file is there' {
        (InModuleScope HaltLaunch { Get-HLJournalSetting -File (Join-Path $TestDrive 'none.conf') -Folder (Join-Path $TestDrive 'none.d') }).Count | Should -Be 0
    }
}

Describe 'Is the system''s log kept (Linux)' {
    BeforeEach {
        Use-TestPlatform 'Linux'
        $script:Kept = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Restart = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Settings = @{}
        $script:Audit = 'inactive'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -in 'journalctl', 'systemctl' }
        Mock -ModuleName HaltLaunch Get-HLJournalSetting { $script:Settings }
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -ExitCode $(if ($script:Audit -eq 'active') { 0 } else { 3 }) -StdOut "$($script:Audit)`n" } -ParameterFilter { $FilePath -eq 'systemctl' }
        function Get-KeepFinding { , @(InModuleScope HaltLaunch -Parameters @{ K = $script:Kept; R = $script:Restart } { param($K, $R) Get-HLUnixLogKeepFinding -KeptFolder $K -RestartFolder $R }) }
    }

    It 'is green when the log is kept across restarts, and says the usual size limit applies' {
        $null = New-Item -ItemType Directory -Path $script:Kept
        Set-Content -LiteralPath (Join-Path $script:Kept 'system.journal') -Value 'x'
        $f = Get-KeepFinding
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Be 'The system log is kept across restarts (with the usual size limit: a tenth of the disk, at most 4 GB)'
    }
    It 'is a caution when the log is lost at every restart' {
        $null = New-Item -ItemType Directory -Path $script:Restart
        Set-Content -LiteralPath (Join-Path $script:Restart 'system.journal') -Value 'x'
        $f = Get-KeepFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'journal-not-kept'
        $f[0].Title | Should -Be 'The system log is lost at every restart'
        $f[0].Advice | Should -Match 'HaltLaunch never does this for you'
    }
    It 'is a caution when no log is being kept anywhere' {
        (Get-KeepFinding)[0].Title | Should -Be 'The system log is not being kept at all'
    }
    It 'is a caution when the folder is there but holds no journal: the journal is not running' {
        $null = New-Item -ItemType Directory -Path $script:Kept
        $f = Get-KeepFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Be 'The system log is not being kept at all'
    }
    It 'is a caution when the setting says volatile, even though the folder is there' {
        $null = New-Item -ItemType Directory -Path $script:Kept
        Set-Content -LiteralPath (Join-Path $script:Kept 'system.journal') -Value 'x'
        $script:Settings = @{ Storage = 'volatile' }
        (Get-KeepFinding)[0].Id | Should -Be 'journal-not-kept'
    }
    It 'is a caution when the log is switched off' {
        $script:Settings = @{ Storage = 'none' }
        (Get-KeepFinding)[0].Id | Should -Be 'journal-off'
    }
    It 'is a caution when it may keep less than 128 MB, and green at 128 MB or more' {
        $null = New-Item -ItemType Directory -Path $script:Kept
        Set-Content -LiteralPath (Join-Path $script:Kept 'system.journal') -Value 'x'
        $script:Settings = @{ Storage = 'persistent'; SystemMaxUse = '50M' }
        $small = Get-KeepFinding
        $small[0].Severity | Should -Be 'Amber'
        $small[0].Title | Should -Be 'The system log may keep only 50M'
        $script:Settings = @{ Storage = 'persistent'; SystemMaxUse = '1G' }
        (Get-KeepFinding)[0].Title | Should -Be 'The system log is kept across restarts (it may use up to 1G)'
    }
    It 'says, as information, that which programs ran is not recorded without auditd' {
        $null = New-Item -ItemType Directory -Path $script:Kept
        Set-Content -LiteralPath (Join-Path $script:Kept 'system.journal') -Value 'x'
        $f = Get-KeepFinding
        $f[1].Severity | Should -Be 'Info'
        $f[1].Id | Should -Be 'auditd-not-running'
        $script:Audit = 'active'
        $on = Get-KeepFinding
        $on[1].Severity | Should -Be 'Green'
        $on[1].Detail | Should -Match 'was not looked at'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Scope It -ParameterFilter { $FilePath -eq 'systemctl' -and (@($ArgumentList) -join ' ') -eq 'is-active auditd.service' }
    }
    It 'is "not checked" on a computer without the journal program' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false } -ParameterFilter { $Name -eq 'journalctl' }
        $f = Get-KeepFinding
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
    }
    It 'is what lockdown-audit''s log check gives on Linux' {
        $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
        @($f | Where-Object { $_.Id -like 'no-check-on-this-system*' }).Count | Should -Be 0
        $f[0].Source | Should -Be 'Event logs'
    }
}
