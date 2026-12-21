BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests never ask the real antivirus on the PC that runs them (it would log a warning for
    # HaltLaunch's self-test each time): the scan interface here answers "nobody is listening".
    Mock -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer { [pscustomobject]@{ Hr = -1; Result = 0 } }
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-12T12:00:00'), 'Utc')
    $script:Hash = 'ab' * 32

    # A made-up key built at run time; nothing real is stored or sent, and no test here
    # touches the network: Invoke-HLRestMethod is always replaced.
    $script:FakeKey = New-Object securestring
    foreach ($char in ('vt-' + 'test-000').ToCharArray()) { $script:FakeKey.AppendChar($char) }

    # Canned VirusTotal answer in the shape of GET /api/v3/files/<sha256>.
    function Get-VirusTotalAnswer {
        param([int]$Malicious = 0, [int]$Suspicious = 0, [int]$Undetected = 60, [int]$Harmless = 10,
            [string]$FirstSeen = '2026-01-15T00:00:00Z', [string]$LastScan = '2026-12-10T00:00:00Z')
        $epoch = [datetime]::SpecifyKind((Get-Date '1970-01-01T00:00:00'), 'Utc')
        $toUnix = { param($text) [int64]([datetimeoffset]::Parse($text).UtcDateTime - $epoch).TotalSeconds }
        @{
            data = @{
                type       = 'file'
                id         = $script:Hash
                attributes = @{
                    first_submission_date = (& $toUnix $FirstSeen)
                    last_analysis_date    = (& $toUnix $LastScan)
                    last_analysis_stats   = @{
                        malicious = $Malicious; suspicious = $Suspicious; undetected = $Undetected; harmless = $Harmless
                        timeout = 0; 'type-unsupported' = 4; failure = 0
                    }
                }
            }
        } | ConvertTo-Json -Depth 6 | ConvertFrom-Json
    }

    function Get-SignatureInfo {
        param([string]$Status = 'Valid', [string]$Subject = 'CN="Example Software, Inc.", O="Example Software, Inc.", L=Town, C=US',
            [bool]$Timestamped = $true)
        [pscustomobject]@{
            Status = $Status; StatusMessage = "status is $Status."; Subject = $Subject
            Issuer = 'CN=Example Code Signing CA, O=Example Trust, C=US'; Timestamped = $Timestamped
        }
    }

    $script:WingetText = @(
        'Found Example Tool [Example.Tool]'
        'Version: 2.5.0'
        'Publisher: Example Software'
        'Publisher Url: https://example.com/'
        'Description:'
        '  A tool.'
        'Release Notes:'
        '  Publisher: Somebody Else'
        '  Installer SHA256: ' + ('00' * 32)
        'Installer:'
        '  Installer Type: inno'
        '  Installer Url: https://example.com/downloads/tool-2.5.0.exe?token=abc'
        '  Installer SHA256: ' + $script:Hash
        '  Release Date: 2026-11-30'
    ) -join "`r`n"
}

Describe 'Get-HLCertificateName' {
    It 'reads <Expected> from <Subject>' -ForEach @(
        @{ Subject = 'CN=Example Ltd, O=Example Ltd, C=GB'; Expected = 'Example Ltd' }
        @{ Subject = 'CN="Example Software, Inc.", O=X'; Expected = 'Example Software, Inc.' }
        @{ Subject = 'O=Only Org, C=US'; Expected = 'Only Org' }
        @{ Subject = ''; Expected = '' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ Subject = $Subject } { Get-HLCertificateName -Subject $Subject } | Should -Be $Expected
    }
}

Describe 'Get-HLSignatureFinding' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        function Get-SignatureFinding {
            @(InModuleScope HaltLaunch { Get-HLSignatureFinding -Path 'C:\x\setup.exe' })
        }
    }

    It 'is green for a valid signature and names the publisher' {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-SignatureInfo }
        $f = Get-SignatureFinding
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Match 'Signed by: Example Software, Inc\.'
        $f[0].Detail | Should -Match 'Example Code Signing CA'
    }

    It 'mentions a missing timestamp' {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-SignatureInfo -Timestamped $false }
        (Get-SignatureFinding)[0].Detail | Should -Match 'no timestamp'
    }

    It 'is amber for an unsigned file' {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-SignatureInfo -Status NotSigned -Subject '' }
        $f = Get-SignatureFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'installer-signature-missing'
    }

    It 'is red when the file was changed after signing' {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-SignatureInfo -Status HashMismatch }
        $f = Get-SignatureFinding
        $f[0].Severity | Should -Be 'Red'
        $f[0].Id | Should -Be 'installer-signature-bad'
    }

    It 'is amber for a signature Windows does not trust (<Status>)' -ForEach @(
        @{ Status = 'NotTrusted' }, @{ Status = 'UnknownError' }
    ) {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-SignatureInfo -Status $Status }
        $f = Get-SignatureFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'installer-signature-bad'
    }

    It 'reads a real unsigned file without help' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $file = Join-Path $TestDrive 'plain.exe'
        Set-Content -LiteralPath $file -Value 'not a real program'
        $f = @(InModuleScope HaltLaunch -Parameters @{ File = $file } { Get-HLSignatureFinding -Path $File })
        $f[0].Severity | Should -BeIn 'Amber', 'Info'
        $f[0].Id | Should -Match '^installer-signature-'
    }
}

Describe 'Get-HLDownloadMark' {
    BeforeAll {
        $script:Marked = Join-Path $TestDrive 'marked.bin'
        Set-Content -LiteralPath $script:Marked -Value 'not a real program'
    }

    It 'reads the real mark Windows keeps with the file' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Set-Content -LiteralPath $script:Marked -Stream 'Zone.Identifier' -Value @('[ZoneTransfer]', 'ZoneId=3', 'HostUrl=https://example.test/a.exe')
        $mark = InModuleScope HaltLaunch -Parameters @{ File = $script:Marked } { Get-HLDownloadMark -Path $File }
        $mark.Read | Should -BeTrue
        $mark.MarkedBy | Should -Be 'Windows'
        $mark.Lines | Should -Contain 'HostUrl=https://example.test/a.exe'
    }

    It 'reads the real origin attribute on Linux' -Skip:(-not (Get-Command setfattr -CommandType Application -ErrorAction SilentlyContinue)) {
        & setfattr -n user.xdg.origin.url -v 'https://example.test/b.bin' $script:Marked 2>$null
        if ($LASTEXITCODE -ne 0) { Set-ItResult -Skipped -Because 'this file system cannot hold extended attributes'; return }
        $mark = InModuleScope HaltLaunch -Parameters @{ File = $script:Marked } { Get-HLDownloadMark -Path $File }
        $mark.Read | Should -BeTrue
        $mark.Lines | Should -Be @('[ZoneTransfer]', 'ZoneId=3', 'HostUrl=https://example.test/b.bin')
    }

    Context 'on Linux' {
        BeforeEach { Mock -ModuleName HaltLaunch Get-HLPlatform { 'Linux' } }

        It 'turns the origin and referrer attributes into the same lines Windows uses' {
            Mock -ModuleName HaltLaunch Invoke-HLNative {
                $text = if ($ArgumentList -contains 'user.xdg.origin.url') { "https://example.test/x.run`n" } else { 'https://example.test/page' }
                [pscustomobject]@{ ExitCode = 0; StdOut = $text; StdErr = ''; TimedOut = $false }
            }
            $mark = InModuleScope HaltLaunch { Get-HLDownloadMark -Path '/tmp/x.run' }
            $mark.Lines | Should -Be @('[ZoneTransfer]', 'ZoneId=3', 'HostUrl=https://example.test/x.run', 'ReferrerUrl=https://example.test/page')
            Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -ParameterFilter { $FilePath -eq 'getfattr' -and $ArgumentList[-1] -eq '/tmp/x.run' -and $ArgumentList[-2] -eq '--' }
        }

        It 'gives no lines for a file without the attribute' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'No such attribute'; TimedOut = $false } }
            $mark = InModuleScope HaltLaunch { Get-HLDownloadMark -Path '/tmp/x.run' }
            $mark.Read | Should -BeTrue
            @($mark.Lines).Count | Should -Be 0
        }

        It 'says the mark was not read when getfattr is missing, and the finding is a gap, never silence' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'Program not found: getfattr' }
            $mark = InModuleScope HaltLaunch { Get-HLDownloadMark -Path '/tmp/x.run' }
            $mark.Read | Should -BeFalse
            $mark.Reason | Should -Match 'getfattr'
            $f = @(InModuleScope HaltLaunch { Get-HLDownloadOriginFinding -Path '/tmp/x.run' })
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Gap'
            $f[0].Title | Should -Match 'Not checked'
        }
    }

    Context 'on macOS' {
        BeforeEach { Mock -ModuleName HaltLaunch Get-HLPlatform { 'MacOS' } }

        It 'reads the quarantine mark and the recorded addresses' {
            Mock -ModuleName HaltLaunch Invoke-HLNative {
                if ($FilePath -eq 'xattr') { return [pscustomobject]@{ ExitCode = 0; StdOut = '0083;00000000;Browser;'; StdErr = ''; TimedOut = $false } }
                [pscustomobject]@{ ExitCode = 0; StdOut = "(`n    `"https://example.test/app.dmg`",`n    `"https://example.test/`"`n)"; StdErr = ''; TimedOut = $false }
            }
            $mark = InModuleScope HaltLaunch { Get-HLDownloadMark -Path '/tmp/app.dmg' }
            $mark.MarkedBy | Should -Be 'macOS'
            $mark.Lines | Should -Be @('[ZoneTransfer]', 'ZoneId=3', 'HostUrl=https://example.test/app.dmg', 'ReferrerUrl=https://example.test/')
        }

        It 'gives no lines for a file that is not quarantined, and does not ask for addresses' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'No such xattr'; TimedOut = $false } }
            $mark = InModuleScope HaltLaunch { Get-HLDownloadMark -Path '/tmp/app.dmg' }
            @($mark.Lines).Count | Should -Be 0
            Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -ParameterFilter { $FilePath -eq 'mdls' }
        }

        It 'still counts a quarantined file as an internet download when no address was recorded' {
            Mock -ModuleName HaltLaunch Invoke-HLNative {
                if ($FilePath -eq 'xattr') { return [pscustomobject]@{ ExitCode = 0; StdOut = '0083;'; StdErr = ''; TimedOut = $false } }
                [pscustomobject]@{ ExitCode = 0; StdOut = '(null)'; StdErr = ''; TimedOut = $false }
            }
            $f = @(InModuleScope HaltLaunch { Get-HLDownloadOriginFinding -Path '/tmp/app.dmg' })
            $f[0].Title | Should -Be 'macOS marked this file as downloaded from the internet (no address recorded)'
        }
    }
}

Describe 'Get-HLDownloadOriginFinding' {
    BeforeAll {
        function Get-OriginFinding {
            param([string[]]$Zone)
            $file = Join-Path $TestDrive ("dl-{0}.exe" -f [guid]::NewGuid().ToString('N'))
            Set-Content -LiteralPath $file -Value 'not a real program'
            # The mark is handed over as the platform reader would give it; reading it from the real
            # system is tested on its own below.
            $script:ZoneLines = @($Zone | Where-Object { $_ })
            Mock -ModuleName HaltLaunch Get-HLDownloadMark { [pscustomobject]@{ Read = $true; Lines = $script:ZoneLines; MarkedBy = 'Windows'; Reason = '' } }
            @(InModuleScope HaltLaunch -Parameters @{ File = $file } { Get-HLDownloadOriginFinding -Path $File })
        }
    }

    It 'says nothing for a file with no download mark' {
        @(Get-OriginFinding).Count | Should -Be 0
    }

    It 'shows the https address without its query string' {
        $f = @(Get-OriginFinding -Zone '[ZoneTransfer]', 'ZoneId=3', 'ReferrerUrl=https://example.com/page', 'HostUrl=https://example.com/files/setup.exe?sig=secret123')
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Be 'Downloaded from: https://example.com/files/setup.exe'
    }

    It 'is amber for a plain http download' {
        $f = @(Get-OriginFinding -Zone '[ZoneTransfer]', 'ZoneId=3', 'HostUrl=http://example.com/setup.exe')
        $f[0].Severity | Should -Be 'Amber'
    }

    It 'says the browser hid the address for HostUrl=about:internet (Brave), and still counts it as an internet download' {
        $f = @(Get-OriginFinding -Zone '[ZoneTransfer]', 'ZoneId=3', 'HostUrl=about:internet')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Be 'Downloaded from: the internet (browser hid the address)'
        "$($f[0].Title) $($f[0].Detail)" | Should -Not -Match 'about:internet'
    }

    It 'still shows a real referrer when only the host address is hidden' {
        $f = @(Get-OriginFinding -Zone '[ZoneTransfer]', 'ZoneId=3', 'ReferrerUrl=https://example.com/downloads', 'HostUrl=about:internet')
        $f[0].Title | Should -Be 'Downloaded from: https://example.com/downloads'
    }

    It 'handles a mark with no address' {
        $f = @(Get-OriginFinding -Zone '[ZoneTransfer]', 'ZoneId=3')
        $f[0].Severity | Should -Be 'Info'
    }
}

Describe 'Get-HLVirusTotalFinding (canned answers)' {
    BeforeAll {
        $script:Answer = $null
        Mock -ModuleName HaltLaunch Get-HLSecret { $script:FakeKey }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { $script:Answer }
        function Get-VtFinding {
            @(InModuleScope HaltLaunch -Parameters @{ Hash = $script:Hash; Now = $script:Now } {
                    Get-HLVirusTotalFinding -Sha256 $Hash -Now $Now
                })
        }
    }

    It 'is amber, and asks nothing, when no key is stored' {
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        $f = Get-VtFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'virustotal-not-checked'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It
    }

    It 'looks the hash up with GET, the key in a header, and the free rate limit' {
        $script:Answer = Get-VirusTotalAnswer
        $null = Get-VtFinding
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -Scope It -ParameterFilter {
            $Uri -eq "https://www.virustotal.com/api/v3/files/$($script:Hash)" -and
            $Headers['x-apikey'] -eq 'vt-test-000' -and
            $ThrottleKey -eq 'virustotal' -and $MinIntervalSeconds -ge 15 -and $NotFoundAsNull
        }
    }

    It 'is green with the count and first-seen date when nothing is detected' {
        $script:Answer = Get-VirusTotalAnswer
        $f = Get-VtFinding
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Be 'VirusTotal: 0 of 70 engines flag this file (first seen 2026-01-15)'
        $f[0].Detail | Should -Match 'last scanned 2026-12-10'
        ($f | ConvertTo-Json) | Should -Not -Match 'vt-test'
    }

    It 'treats "not found" as caution, not clean' {
        $script:Answer = $null
        $f = Get-VtFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'virustotal-unknown'
        $f[0].Advice | Should -Match 'Do not upload'
    }

    It 'is red at 3 or more malicious detections' {
        $script:Answer = Get-VirusTotalAnswer -Malicious 12 -Undetected 50 -Harmless 8
        $f = Get-VtFinding
        $f[0].Severity | Should -Be 'Red'
        $f[0].Title | Should -Match '12 of 70'
    }

    It 'is amber for <Malicious> malicious and <Suspicious> suspicious' -ForEach @(
        @{ Malicious = 1; Suspicious = 0 }, @{ Malicious = 2; Suspicious = 1 }, @{ Malicious = 0; Suspicious = 1 }
    ) {
        $script:Answer = Get-VirusTotalAnswer -Malicious $Malicious -Suspicious $Suspicious
        $f = Get-VtFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'virustotal-detections'
    }

    It 'is amber when a clean file was first seen under 48 hours ago' {
        $script:Answer = Get-VirusTotalAnswer -FirstSeen '2026-12-11T20:00:00Z'
        $f = Get-VtFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'virustotal-new'
    }

    It 'is amber when the answer has no scan results' {
        $script:Answer = '{"data":{"attributes":{}}}' | ConvertFrom-Json
        (Get-VtFinding)[0].Id | Should -Be 'virustotal-not-checked'
    }

    It 'is NOT CHECKED (gap, no id) and explains a <Code> error' -ForEach @(
        @{ Code = '401'; Hint = 'refused the stored key' }
        @{ Code = '429'; Hint = 'free limit' }
        @{ Code = '500'; Hint = 'NOT checked' }
    ) {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw "The remote server returned an error: ($Code)." }
        $f = Get-VtFinding
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Id | Should -BeNullOrEmpty
        "$($f[0].Title) $($f[0].Detail)" | Should -Match $Hint
    }

    It 'refuses anything that is not a SHA-256 hash' {
        { InModuleScope HaltLaunch { Get-HLVirusTotalFinding -Sha256 '../../users/me' } } | Should -Throw
    }
}

Describe 'winget' {
    BeforeAll {
        $script:Native = { [pscustomobject]@{ ExitCode = 0; StdOut = $script:WingetText; StdErr = ''; TimedOut = $false } }
        Mock -ModuleName HaltLaunch Invoke-HLNative { & $script:Native }
    }

    It 'reads the package fields and ignores look-alike lines inside free text' {
        $p = InModuleScope HaltLaunch { Get-HLWingetPackage -Id 'Example.Tool' }
        $p.Name | Should -Be 'Example Tool'
        $p.Version | Should -Be '2.5.0'
        $p.Publisher | Should -Be 'Example Software'
        $p.Source | Should -Be 'winget'
        $p.InstallerType | Should -Be 'inno'
        $p.InstallerSha256 | Should -Be $script:Hash
        $p.ReleaseDate | Should -Be '2026-11-30'
    }

    It 'only asks winget to show, with an exact id' {
        $null = InModuleScope HaltLaunch { Get-HLWingetPackage -Id 'Example.Tool' }
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -Scope It -ParameterFilter {
            $FilePath -eq 'winget' -and $ArgumentList[0] -eq 'show' -and $ArgumentList -contains '--exact' -and $ArgumentList -notcontains 'install'
        }
    }

    It 'returns nothing when no source has the id' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = -1978335212; StdOut = 'No package found matching input criteria.'; StdErr = ''; TimedOut = $false } }
        InModuleScope HaltLaunch { Get-HLWingetPackage -Id 'No.Such' } | Should -BeNullOrEmpty
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 2 -Exactly -Scope It
    }

    It 'refuses ids with odd characters' {
        { InModuleScope HaltLaunch { Get-HLWingetPackage -Id 'Git.Git; calc' } } | Should -Throw
    }

    It 'reports source, publisher and download address (without the query string)' {
        $f = @(InModuleScope HaltLaunch {
                $package = Get-HLWingetPackage -Id 'Example.Tool'
                Get-HLWingetFinding -Id 'Example.Tool' -Package $package
            })
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Match "publisher 'Example Software'"
        $f[1].Title | Should -Be 'winget would download the installer from: https://example.com/downloads/tool-2.5.0.exe'
        $f.Count | Should -Be 2
    }

    It 'is amber when the package does not exist' {
        $f = @(InModuleScope HaltLaunch { Get-HLWingetFinding -Id 'No.Such' -Package $null })
        $f[0].Severity | Should -Be 'Amber'
    }
}

Describe 'Windows Sandbox offer' {
    BeforeAll {
        $script:Data = Join-Path $TestDrive 'data'
        $script:SandboxExe = Join-Path $TestDrive 'WindowsSandbox.exe'
        Set-Content -LiteralPath $script:SandboxExe -Value 'placeholder'
        $script:Installer = Join-Path $TestDrive 'tool & setup.exe'
        Set-Content -LiteralPath $script:Installer -Value 'not a real program'
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Get-HLSandboxProgramPath { $script:SandboxExe }
        Mock -ModuleName HaltLaunch Start-HLSandbox { }
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { }
        Mock -ModuleName HaltLaunch Wait-HLSandboxStart { $true }
        Mock -ModuleName HaltLaunch Wait-HLStageSettle { }
        function Get-OfferFinding {
            @(InModuleScope HaltLaunch -Parameters @{ File = $script:Installer; Now = $script:Now } {
                    Invoke-HLInstallerSandboxOffer -Path $File -Now $Now
                })
        }
    }

    It 'builds a config with no network and a read-only folder' {
        $text = InModuleScope HaltLaunch { Get-HLSandboxConfigText -HostFolder 'C:\Stage\a & b' }
        $xml = [xml]$text
        $xml.Configuration.Networking | Should -Be 'Disable'
        $xml.Configuration.ClipboardRedirection | Should -Be 'Disable'
        $xml.Configuration.MappedFolders.MappedFolder.HostFolder | Should -Be 'C:\Stage\a & b'
        $xml.Configuration.MappedFolders.MappedFolder.ReadOnly | Should -Be 'true'
        $xml.Configuration.SelectSingleNode('LogonCommand') | Should -BeNullOrEmpty
    }

    It 'does nothing when you answer No' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $f = Get-OfferFinding
        $f[0].Title | Should -Match 'not started'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
        Test-Path -LiteralPath (Join-Path $script:Data 'sandbox') | Should -BeFalse
    }

    It 'says what you give up before asking' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $null = Get-OfferFinding
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter { $GivesUp -match 'no network' }
    }

    It 'stages a copy and opens the sandbox on Yes' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $f = Get-OfferFinding
        $stage = Join-Path $script:Data 'sandbox\20261212-120000'
        Test-Path -LiteralPath (Join-Path $stage 'files\tool & setup.exe') | Should -BeTrue
        ([xml](Get-Content -LiteralPath (Join-Path $stage 'test.wsb') -Raw)).Configuration.MappedFolders.MappedFolder.HostFolder |
            Should -Be (Join-Path $stage 'files')
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 1 -Exactly -Scope It -ParameterFilter { $ConfigPath -eq (Join-Path $stage 'test.wsb') }
        $f[0].Advice | Should -Match 'delete'
        $f[0].Detail | Should -Match 'tool & setup\.exe \(\d+ bytes\)'
        $f[0].Detail | Should -Match 'ReadOnly: true; Networking: Disable'
        [System.IO.File]::ReadAllBytes((Join-Path $stage 'test.wsb'))[0] | Should -Be ([byte][char]'<')
    }

    It 'refuses to open the sandbox when the staged copy has vanished, and points at Bitdefender Quarantine' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Wait-HLStageSettle {
            Get-ChildItem -LiteralPath (Join-Path $script:Data 'sandbox') -Recurse -File | Remove-Item -Force
        }
        $f = Get-OfferFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'was not opened'
        $f[0].Detail | Should -Match 'staging folder is empty'
        $f[0].Detail | Should -Match 'Bitdefender may have removed it; check Quarantine\.'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'does not stage or open anything while a leftover sandbox will not go away' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { [pscustomobject]@{ Name = 'vmmemWindowsSandbox' } }
        Mock -ModuleName HaltLaunch Wait-HLSandboxVmExit { $false }
        Mock -ModuleName HaltLaunch Get-HLSandboxRunningId { }
        $f = Get-OfferFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'no window'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'tells you to close the sandbox before deleting the staged copy' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        (Get-OfferFinding)[0].Advice | Should -Match 'Close the sandbox BEFORE you delete'
    }

    It 'refuses to open the sandbox when the settings file is not valid' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Get-HLSandboxConfigText { '<Configuration><Networking><x/></Networking></Configuration>' }
        $f = Get-OfferFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Detail | Should -Match 'not valid.*text only'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'is amber when the copy disappears after the sandbox opened' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Wait-HLSandboxStart {
            Get-ChildItem -LiteralPath (Join-Path $script:Data 'sandbox') -Recurse -File -Filter '*.exe' | Remove-Item -Force
            $true
        }
        $f = Get-OfferFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'has since disappeared'
        $f[0].Detail | Should -Match 'check Quarantine'
    }

    It 'points to Enable-Isolation.ps1 when Windows Sandbox is not switched on, and does not ask' {
        Mock -ModuleName HaltLaunch Get-HLSandboxProgramPath { Join-Path $TestDrive 'missing.exe' }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $f = Get-OfferFinding
        $f[0].Advice | Should -Match '-Addon safe-box'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }
}

Describe 'Test-HLInstaller (check-installer)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:File = Join-Path $TestDrive 'setup.exe'
        Set-Content -LiteralPath $script:File -Value 'not a real program'
        $script:FileHash = (Get-FileHash -LiteralPath $script:File -Algorithm SHA256).Hash.ToLowerInvariant()
        $script:Answer = $null
        $script:Signature = 'Valid'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLSecret { $script:FakeKey }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { $script:Answer }
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { Get-SignatureInfo -Status $script:Signature }
        # The file carries no download mark here (the mark has its own tests above).
        Mock -ModuleName HaltLaunch Get-HLDownloadMark { [pscustomobject]@{ Read = $true; Lines = @(); MarkedBy = 'Windows'; Reason = '' } }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer {
            [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'sandbox offered'; Detail = ''; Advice = ''; Source = 'Windows Sandbox' }
        }
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = $script:WingetText; StdErr = ''; TimedOut = $false } }
    }

    BeforeEach {
        $script:Answer = Get-VirusTotalAnswer
        $script:Signature = 'Valid'
    }

    It 'is exported with the check-installer alias' {
        (Get-Alias check-installer).Definition | Should -Be 'Test-HLInstaller'
    }

    It 'gives Go for a signed file VirusTotal knows as clean, without offering the sandbox' {
        $r = Test-HLInstaller $script:File -PassThru
        $r.Verdict | Should -Be 'Go' -Because (@($r.Findings | ForEach-Object { $_.Severity + ' ' + $_.Title }) -join ' | ')
        $r.Sha256 | Should -Be $script:FileHash
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 0 -Exactly -Scope It
        $saved = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
        $saved.command | Should -Be 'check-installer'
        (Get-Content -LiteralPath $r.JsonPath -Raw) | Should -Not -Match 'vt-test'
    }

    It 'reports a 0-byte file as information "empty file, cannot run", with no signature check and no VirusTotal lookup' {
        $emptyFile = Join-Path $TestDrive 'empty-setup.exe'
        $null = New-Item -ItemType File -Path $emptyFile -Force
        $script:Signature = 'UnknownError'
        $r = Test-HLInstaller $emptyFile -PassThru
        $hit = @($r.Findings | Where-Object Id -eq 'empty-file')
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Info'
        $hit[0].Title | Should -Be 'Empty file, cannot run: empty-setup.exe'
        $r.Verdict | Should -Be 'Go'
        @($r.Findings | Where-Object { $_.Source -in 'Signature', 'VirusTotal' }).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Get-HLAuthenticodeInfo -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 0 -Exactly -Scope It
    }

    It 'never asks VirusTotal about the hash of an empty file, whoever calls it' {
        $f = @(InModuleScope HaltLaunch { Get-HLVirusTotalFinding -Sha256 'E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855' })
        $f[0].Severity | Should -Be 'Info'
        $f[0].Id | Should -Be 'virustotal-empty-file'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It
    }

    It 'sends only the hash of the file to VirusTotal' {
        $null = Test-HLInstaller $script:File
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -Scope It -ParameterFilter {
            $Uri -eq "https://www.virustotal.com/api/v3/files/$($script:FileHash)"
        }
    }

    It 'always says how to start a Bitdefender scan' {
        $r = Test-HLInstaller $script:File -PassThru
        @($r.Findings | Where-Object { $_.Source -eq 'Bitdefender' }).Count | Should -Be 1
    }

    It 'gives Caution and offers the sandbox when VirusTotal does not know the file' {
        $script:Answer = $null
        $r = Test-HLInstaller $script:File -PassThru
        $r.Verdict | Should -Be 'Caution'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 1 -Exactly -Scope It
        $r.Findings[-1].Title | Should -Be 'sandbox offered'
    }

    It 'gives Caution and offers the sandbox for an unsigned file' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $script:Signature = 'NotSigned'
        $r = Test-HLInstaller $script:File -PassThru
        $r.Verdict | Should -Be 'Caution'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 1 -Exactly -Scope It
    }

    It 'gives Stop when engines call it malicious' {
        $script:Answer = Get-VirusTotalAnswer -Malicious 20
        (Test-HLInstaller $script:File -PassThru).Verdict | Should -Be 'Stop'
    }

    It 'gives Stop when the file was changed after signing' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $script:Signature = 'HashMismatch'
        (Test-HLInstaller $script:File -PassThru).Verdict | Should -Be 'Stop'
    }

    It 'never offers the sandbox with -NoSandboxOffer' {
        $script:Answer = $null
        $null = Test-HLInstaller $script:File -NoSandboxOffer
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 0 -Exactly -Scope It
    }

    It 'gives Incomplete, not Go, when a check cannot run' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { throw 'boom' }
        $r = Test-HLInstaller $script:File -PassThru -NoSandboxOffer
        $r.Verdict | Should -Be 'Incomplete'
        $hit = @($r.Findings | Where-Object { $_.Title -eq 'The Signature check could not run' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Gap'
        $hit[0].Id | Should -Be 'check-failed'
    }

    It 'offers the sandbox when a check could not run, and when the VirusTotal lookup failed' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { throw 'boom' }
        $null = Test-HLInstaller $script:File -PassThru
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 1 -Exactly -Scope It
    }

    It 'offers the sandbox when the VirusTotal lookup failed (Incomplete)' {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'The remote server returned an error: (500).' }
        $r = Test-HLInstaller $script:File -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 1 -Exactly -Scope It
    }

    It 'is Incomplete, with the id check-failed, when winget cannot be asked' {
        Mock -ModuleName HaltLaunch Get-HLWingetPackage { throw 'winget is not installed' }
        $r = Test-HLInstaller -WingetId Example.Tool -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        $hit = @($r.Findings | Where-Object { $_.Title -eq 'winget could not be asked' })
        $hit[0].Severity | Should -Be 'Gap'
        $hit[0].Id | Should -Be 'check-failed'
    }

    It 'leaves out the "To install" advice when a check could not finish (Incomplete)' {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'The remote server returned an error: (500).' }
        $r = Test-HLInstaller -WingetId Example.Tool -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        @($r.Findings | Where-Object { $_.Advice -match 'To install' }).Count | Should -Be 0
        $hint = InModuleScope HaltLaunch { Get-HLNotCheckedHint }
        @($r.Findings | Where-Object { $_.Advice -eq $hint }).Count | Should -BeGreaterThan 0
    }

    It 'still shows the "To install" advice on a clean run' {
        $r = Test-HLInstaller -WingetId Example.Tool -PassThru
        $r.Verdict | Should -Be 'Go'
        @($r.Findings | Where-Object { $_.Advice -match '^To install: winget install --id Example\.Tool' }).Count | Should -Be 1
    }

    It 'keeps the "To install" advice, as before, on a Stop result with no Gap (winget)' {
        $script:Answer = Get-VirusTotalAnswer -Malicious 20
        $r = Test-HLInstaller -WingetId Example.Tool -PassThru
        $r.Verdict | Should -Be 'Stop'
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' }).Count | Should -Be 0
        @($r.Findings | Where-Object { $_.Advice -like 'To install: winget install --id Example.Tool --exact*' }).Count | Should -Be 1
    }

    It 'fails clearly for a missing file' {
        { Test-HLInstaller (Join-Path $TestDrive 'nope.exe') } | Should -Throw '*File not found*'
    }

    It 'checks a winget package by the hash in its listing, without downloading it' {
        $r = Test-HLInstaller -WingetId Example.Tool -PassThru
        $r.Verdict | Should -Be 'Go'
        $r.Sha256 | Should -Be $script:Hash
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -Scope It -ParameterFilter {
            $Uri -eq "https://www.virustotal.com/api/v3/files/$($script:Hash)"
        }
        Should -Invoke -ModuleName HaltLaunch Invoke-HLInstallerSandboxOffer -Times 0 -Exactly -Scope It
        @($r.Findings | Where-Object { $_.Advice -like 'To install: winget install --id Example.Tool --exact*' }).Count | Should -Be 1
    }

    It 'gives Caution for a winget id that does not exist, and asks VirusTotal nothing' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = ''; TimedOut = $false } }
        $r = Test-HLInstaller -WingetId No.Such -PassThru
        $r.Verdict | Should -Be 'Caution'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It
    }
}
