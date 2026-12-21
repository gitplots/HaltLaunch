# check-installer's signature part on Linux and macOS. The system's tools (codesign, pkgutil,
# rpm) are stand-ins with made-up answers, and the files are small made-up files in $TestDrive.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    function Get-Native([int]$ExitCode = 0, [string]$StdOut = '', [string]$StdErr = '') {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $false }
    }
    function Use-TestPlatform([string]$Name) {
        $script:TestPlatform = $Name
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
    }
    function Add-TestFile([string]$Name, [byte[]]$Bytes = [byte[]](0x7f, 0x45, 0x4c, 0x46, 1, 1)) {
        $path = Join-Path $TestDrive $Name
        [IO.File]::WriteAllBytes($path, $Bytes)
        $path
    }
    function Get-SignatureFinding([string]$Path) {
        , @(InModuleScope HaltLaunch -Parameters @{ P = $Path } { param($P) Get-HLSignatureFinding -Path $P })
    }
}

Describe 'check-installer on Linux: who made this file' {
    BeforeEach {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false } -ParameterFilter { $Name -eq 'rpm' }
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { throw 'must not be asked' }
    }

    It 'is a caution for <Name>: nothing proves who made it, and it never says "signed"' -ForEach @(
        @{ Name = 'tool.deb'; Bytes = [byte[]](0x21, 0x3c, 0x61, 0x72) }
        @{ Name = 'Tool.AppImage'; Bytes = [byte[]](0x7f, 0x45, 0x4c, 0x46) }
        @{ Name = 'install.sh'; Bytes = [byte[]][char[]]"#!/bin/sh`n" }
        @{ Name = 'plain-program'; Bytes = [byte[]](0x7f, 0x45, 0x4c, 0x46) }
        @{ Name = 'thing.rpm'; Bytes = [byte[]](0xed, 0xab, 0xee, 0xdb) }
    ) {
        $f = Get-SignatureFinding (Add-TestFile $Name $Bytes)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'installer-signature-missing'
        $f[0].Title | Should -Be 'Nothing proves who made this file'
        $f[0].Advice | Should -Match 'install it from there instead'
        $f[0].Advice | Should -Not -Match 'Windows'
    }
    It 'is information only for a file that is neither a program nor a package' {
        $f = Get-SignatureFinding (Add-TestFile 'notes.txt' ([byte[]][char[]]'some text'))
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Be 'This kind of file cannot carry a signature'
    }
    It 'reads rpm''s answer "<Said>" as <Severity> (<Id>)' -ForEach @(
        @{ Said = 'thing.rpm: digests signatures OK'; Exit = 0; Severity = 'Green'; Id = 'installer-signed' }
        @{ Said = 'thing.rpm: rsa sha1 (md5) pgp md5 OK'; Exit = 0; Severity = 'Green'; Id = 'installer-signed' }
        @{ Said = 'thing.rpm: digests OK'; Exit = 0; Severity = 'Amber'; Id = 'installer-signature-missing' }
        @{ Said = 'thing.rpm: sha1 md5 OK'; Exit = 0; Severity = 'Amber'; Id = 'installer-signature-missing' }
        @{ Said = 'thing.rpm: digests SIGNATURES NOT OK (MISSING KEYS: RSA#1234abcd)'; Exit = 1; Severity = 'Amber'; Id = 'installer-signature-bad' }
        @{ Said = 'thing.rpm: DIGESTS NOT OK'; Exit = 1; Severity = 'Red'; Id = 'installer-signature-bad' }
        @{ Said = 'thing.rpm: Header SHA256 digest: BAD'; Exit = 1; Severity = 'Red'; Id = 'installer-signature-bad' }
        @{ Said = 'thing.rpm: digests SIGNATURES NOT OK'; Exit = 1; Severity = 'Amber'; Id = 'installer-signature-bad' }
        @{ Said = 'thing.rpm: DIGESTS signatures NOT OK'; Exit = 1; Severity = 'Red'; Id = 'installer-signature-bad' }
        @{ Said = 'error: thing.rpm: not an rpm package'; Exit = 1; Severity = 'Gap'; Id = 'installer-signature-unread' }
    ) {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -eq 'rpm' }
        $script:RpmSaid = $Said; $script:RpmExit = $Exit
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -ExitCode $script:RpmExit -StdOut $script:RpmSaid } -ParameterFilter { $FilePath -eq 'rpm' }
        $path = Add-TestFile 'thing.rpm' ([byte[]](0xed, 0xab, 0xee, 0xdb))
        $f = Get-SignatureFinding $path
        $f[0].Severity | Should -Be $Severity
        $f[0].Id | Should -Be $Id
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -Scope It -ParameterFilter { $FilePath -eq 'rpm' -and (@($ArgumentList) -join ' ') -eq "-K -- $path" }
    }
}

Describe 'check-installer on macOS: the signature' {
    BeforeEach { Use-TestPlatform 'MacOS' }

    It 'is green for an installer package signed with a Developer ID, and names the signer' {
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            Get-Native -StdOut "Package `"Tool.pkg`":`n   Status: signed by a developer certificate issued by Apple for distribution`n   Certificate Chain:`n    1. Developer ID Installer: Example Ltd (ABCDE12345)`n       Expires: 2033-01-01`n    2. Developer ID Certification Authority`n"
        } -ParameterFilter { $FilePath -eq 'pkgutil' }
        $f = Get-SignatureFinding (Add-TestFile 'Tool.pkg' ([byte[]](0x78, 0x61, 0x72, 0x21)))
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Be 'Signed by: Developer ID Installer: Example Ltd (ABCDE12345) (signature is valid)'
        $f[0].Detail | Should -Match 'notarization\) was not looked at'
    }
    It 'is a caution for an installer package with no signature' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -ExitCode 1 -StdOut "Package `"Tool.pkg`":`n   Status: no signature`n" } -ParameterFilter { $FilePath -eq 'pkgutil' }
        $f = Get-SignatureFinding (Add-TestFile 'Tool.pkg' ([byte[]](0x78, 0x61, 0x72, 0x21)))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'installer-signature-missing'
    }
    It 'is a caution, naming the certificate, for a package macOS does not accept' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -ExitCode 1 -StdOut "Package `"Tool.pkg`":`n   Status: signed by an untrusted certificate`n   Certificate Chain:`n    1. Self Made`n" } -ParameterFilter { $FilePath -eq 'pkgutil' }
        $f = Get-SignatureFinding (Add-TestFile 'Tool.pkg' ([byte[]](0x78, 0x61, 0x72, 0x21)))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Be 'The file has a signature macOS does not accept (it names Self Made)'
    }
    It 'uses the code signature for a disk image and a program: <Status> is <Severity>' -ForEach @(
        @{ Status = 'Valid'; Severity = 'Green' }, @{ Status = 'NotSigned'; Severity = 'Amber' }, @{ Status = 'HashMismatch'; Severity = 'Red' }, @{ Status = 'UnknownError'; Severity = 'Amber' }
    ) {
        $script:Status = $Status
        Mock -ModuleName HaltLaunch Get-HLCodesignInfo { [pscustomobject]@{ Status = $script:Status; Name = 'Developer ID Application: Example Ltd (ABCDE12345)'; Kind = 'signature' } }
        (Get-SignatureFinding (Add-TestFile 'Tool.dmg' ([byte[]](1, 2, 3, 4))))[0].Severity | Should -Be $Severity
        (Get-SignatureFinding (Add-TestFile 'tool' ([byte[]](0xcf, 0xfa, 0xed, 0xfe))))[0].Severity | Should -Be $Severity
    }
    It 'is information only for a file that cannot be signed, and asks no tool' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'must not be asked' } -ParameterFilter { $FilePath -in 'codesign', 'pkgutil' }
        $f = Get-SignatureFinding (Add-TestFile 'notes.txt' ([byte[]][char[]]'some text'))
        $f[0].Severity | Should -Be 'Info'
    }
}
