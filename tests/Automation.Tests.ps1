BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests never ask the real antivirus on the PC that runs them (it would log a warning for
    # HaltLaunch's self-test each time): the scan interface here answers "nobody is listening".
    Mock -ModuleName HaltLaunch Invoke-HLAmsiScanBuffer { [pscustomobject]@{ Hr = -1; Result = 0 } }
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Now = Get-Date '2026-12-13T10:00:00'
    $script:ProjectRoot = Split-Path -Parent $PSScriptRoot

    # Nothing here touches the real Downloads folder, Ollama, the event logs, Task Scheduler,
    # the mail server or the network. Sample files are built in $TestDrive at run time and
    # contain only harmless text.
    function Get-TestFinding {
        param([string]$Severity = 'Green', [string]$Title = 'ok', [string]$Source = 'test')
        [pscustomobject]@{ Id = ''; Severity = $Severity; Title = $Title; Detail = ''; Advice = ''; Source = $Source }
    }
    function Get-TestResult {
        param([string]$Verdict = 'Go', [object[]]$Findings = @())
        [pscustomobject]@{ Verdict = $Verdict; Summary = "$($Verdict.ToUpper()): test"; Findings = $Findings; JsonPath = ''; TextPath = 'C:\reports\x.txt' }
    }
    function Get-ResultFor {
        param([string]$Verdict)
        switch ($Verdict) {
            'Stop' { Get-TestResult -Verdict Stop -Findings @((Get-TestFinding -Severity Red -Title 'red thing'), (Get-TestFinding -Severity Amber -Title 'amber thing')) }
            'Caution' { Get-TestResult -Verdict Caution -Findings @((Get-TestFinding -Severity Amber -Title 'amber thing')) }
            default { Get-TestResult -Verdict Go -Findings @((Get-TestFinding)) }
        }
    }
    function Add-ZipEntry {
        param([string]$ZipPath, [string[]]$Names)
        Add-Type -AssemblyName System.IO.Compression
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $stream = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Create)
        $zip = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($name in $Names) {
                $writer = New-Object System.IO.StreamWriter($zip.CreateEntry($name).Open())
                $writer.Write('harmless text')
                $writer.Dispose()
            }
        }
        finally { $zip.Dispose(); $stream.Dispose() }
    }
}

Describe 'Stage 11 commands' {
    It 'exports Start-HLWatcher and Invoke-HLWeeklyReview' {
        (Get-Command Start-HLWatcher -Module HaltLaunch).Name | Should -Be 'Start-HLWatcher'
        (Get-Command Invoke-HLWeeklyReview -Module HaltLaunch).Name | Should -Be 'Invoke-HLWeeklyReview'
    }

    It 'answers No to every question while unattended, and only then' {
        $r = InModuleScope HaltLaunch {
            Invoke-HLUnattended -Script { [pscustomobject]@{ Flag = (Test-HLUnattended); Answer = (Confirm-HLContinue -Question 'Change something?') } }
        }
        $r.Flag | Should -BeTrue
        $r.Answer | Should -BeFalse
        InModuleScope HaltLaunch { Test-HLUnattended } | Should -BeFalse
    }
}

Describe 'Get-HLDownloadKind' {
    BeforeAll {
        $script:Dl = Join-Path $TestDrive 'kinds'
        $null = New-Item -ItemType Directory -Force -Path $script:Dl, (Join-Path $script:Dl 'project'), (Join-Path $script:Dl 'photos'), (Join-Path $script:Dl 'weights')
        Set-Content -LiteralPath (Join-Path $script:Dl 'project\package.json') -Value '{}'
        Set-Content -LiteralPath (Join-Path $script:Dl 'weights\model.safetensors') -Value 'x'
        foreach ($name in 'setup.exe', 'tool.msi', 'run.ps1', 'stuff.zip', 'disk.iso', 'model.gguf', 'net.pkl', 'film.mp4.crdownload', 'Unconfirmed 1234', 'photo.png', 'paper.pdf') {
            Set-Content -LiteralPath (Join-Path $script:Dl $name) -Value 'x'
        }
    }

    It 'calls <Name> "<Expected>"' -ForEach @(
        @{ Name = 'setup.exe'; Expected = 'installer' }
        @{ Name = 'tool.msi'; Expected = 'installer' }
        @{ Name = 'run.ps1'; Expected = 'installer' }
        @{ Name = 'stuff.zip'; Expected = 'archive' }
        @{ Name = 'disk.iso'; Expected = 'archive' }
        @{ Name = 'model.gguf'; Expected = 'model' }
        @{ Name = 'net.pkl'; Expected = 'model' }
        @{ Name = 'film.mp4.crdownload'; Expected = 'partial' }
        @{ Name = 'Unconfirmed 1234'; Expected = 'partial' }
        @{ Name = 'photo.png'; Expected = '' }
        @{ Name = 'paper.pdf'; Expected = '' }
        @{ Name = 'project'; Expected = 'repo' }
        @{ Name = 'weights'; Expected = 'model' }
        @{ Name = 'photos'; Expected = '' }
    ) {
        $item = Get-Item -LiteralPath (Join-Path $script:Dl $Name)
        InModuleScope HaltLaunch -Parameters @{ I = $item } { Get-HLDownloadKind -Item $I } | Should -Be $Expected
    }
}

Describe 'Invoke-HLWatchPass' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-watch' }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        function Invoke-Pass {
            , @(InModuleScope HaltLaunch -Parameters @{ S = $script:State; D = $script:Dl; N = $script:Now } { Invoke-HLWatchPass -State $S -DownloadsPath $D -Now $N })
        }
    }

    BeforeEach {
        $script:Dl = Join-Path $TestDrive ('dl-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Force -Path $script:Dl
        $script:State = @{}
        $script:Verdict = 'Go'
        $script:ModelVerdict = 'Go'
        $script:Models = @()
        $script:MailWorks = $true
        Mock -ModuleName HaltLaunch Invoke-HLDownloadCheck { Get-ResultFor -Verdict $script:Verdict }
        Mock -ModuleName HaltLaunch Test-HLModel { Get-ResultFor -Verdict $script:ModelVerdict }
        Mock -ModuleName HaltLaunch Get-HLOllamaModel { $script:Models }
        Mock -ModuleName HaltLaunch Send-HLAlert {
            [pscustomobject]@{ Sent = $script:MailWorks; Sender = 'alerts@example.com'; Recipient = 'me@example.com'; Problem = $(if ($script:MailWorks) { '' } else { 'no connection' }) }
        }
    }

    It 'only remembers what is already there on its first pass' {
        Set-Content -LiteralPath (Join-Path $script:Dl 'old.exe') -Value 'x'
        (Invoke-Pass).Count | Should -Be 0
        (Invoke-Pass).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDownloadCheck -Times 0 -Exactly -Scope It
        $script:State['initialised'] | Should -BeTrue
    }

    It 'checks a new download once, after it looked the same on two passes' {
        $null = Invoke-Pass
        Set-Content -LiteralPath (Join-Path $script:Dl 'new.exe') -Value 'x'
        (Invoke-Pass).Count | Should -Be 0
        $rows = Invoke-Pass
        $rows.Count | Should -Be 1
        $rows[0].Kind | Should -Be 'installer'
        $rows[0].Verdict | Should -Be 'Go'
        (Invoke-Pass).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDownloadCheck -Times 1 -Exactly -Scope It -ParameterFilter { $Path -like '*new.exe' -and $Kind -eq 'installer' }
    }

    It 'waits while a download is still growing' {
        $null = Invoke-Pass
        $file = Join-Path $script:Dl 'big.zip'
        Set-Content -LiteralPath $file -Value 'part 1'
        $null = Invoke-Pass
        Add-Content -LiteralPath $file -Value 'part 2'
        (Invoke-Pass).Count | Should -Be 0
        (Invoke-Pass).Count | Should -Be 1
    }

    It 'checks a file again when it is replaced by a different one' {
        $file = Join-Path $script:Dl 'tool.exe'
        Set-Content -LiteralPath $file -Value 'version 1'
        $null = Invoke-Pass
        Set-Content -LiteralPath $file -Value 'version 2, longer'
        $null = Invoke-Pass
        (Invoke-Pass).Count | Should -Be 1
    }

    It 'ignores unfinished downloads and files it does not check' {
        $null = Invoke-Pass
        foreach ($name in 'film.crdownload', 'photo.png', 'notes.txt') { Set-Content -LiteralPath (Join-Path $script:Dl $name) -Value 'x' }
        $null = Invoke-Pass
        (Invoke-Pass).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDownloadCheck -Times 0 -Exactly -Scope It
    }

    It 'emails and shows a notice when a download is red' {
        $null = Invoke-Pass
        Set-Content -LiteralPath (Join-Path $script:Dl 'bad.exe') -Value 'x'
        $script:Verdict = 'Stop'
        $null = Invoke-Pass
        $rows = Invoke-Pass
        $rows[0].Verdict | Should -Be 'Stop'
        $rows[0].Email | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter {
            $Subject -match 'STOP' -and $Subject -match 'bad\.exe' -and $Body -match '\[RED\] red thing' -and $Body -notmatch 'amber thing'
        }
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It
    }

    It 'shows a notice but sends no email when a download is only amber, and neither when it is Go' {
        $null = Invoke-Pass
        Set-Content -LiteralPath (Join-Path $script:Dl 'odd.exe') -Value 'x'
        $script:Verdict = 'Caution'
        $null = Invoke-Pass
        $null = Invoke-Pass
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It
        Set-Content -LiteralPath (Join-Path $script:Dl 'fine.exe') -Value 'x'
        $script:Verdict = 'Go'
        $null = Invoke-Pass
        $null = Invoke-Pass
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
    }

    It 'says so when the alert email could not be sent' {
        $null = Invoke-Pass
        Set-Content -LiteralPath (Join-Path $script:Dl 'bad.exe') -Value 'x'
        $script:Verdict = 'Stop'
        $script:MailWorks = $false
        $null = Invoke-Pass
        $rows = Invoke-Pass
        $rows[0].Email | Should -BeFalse
        $rows[0].Problem | Should -Match 'could NOT be sent: no connection'
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { $Text -match 'could NOT be sent' }
    }

    It 'reports a check that failed as not checked, shows a notice, and does not loop on it' {
        Mock -ModuleName HaltLaunch Invoke-HLDownloadCheck { throw 'scanner broke' }
        $null = Invoke-Pass
        Set-Content -LiteralPath (Join-Path $script:Dl 'x.exe') -Value 'x'
        $null = Invoke-Pass
        $rows = Invoke-Pass
        $rows[0].Verdict | Should -Be 'NotChecked'
        $rows[0].Problem | Should -Match 'scanner broke'
        (Invoke-Pass).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { $Title -match 'could not check' }
    }

    It 'runs the checks unattended' {
        Mock -ModuleName HaltLaunch Invoke-HLDownloadCheck { $script:WasUnattended = InModuleScope HaltLaunch { Test-HLUnattended }; Get-ResultFor -Verdict 'Go' }
        $null = Invoke-Pass
        Set-Content -LiteralPath (Join-Path $script:Dl 'x.exe') -Value 'x'
        $null = Invoke-Pass
        $null = Invoke-Pass
        $script:WasUnattended | Should -BeTrue
    }

    It 'forgets downloads that are gone' {
        $file = Join-Path $script:Dl 'gone.exe'
        Set-Content -LiteralPath $file -Value 'x'
        $null = Invoke-Pass
        $script:State['downloads'].Count | Should -Be 1
        Remove-Item -LiteralPath $file
        $null = Invoke-Pass
        $script:State['downloads'].Count | Should -Be 0
    }

    It 'checks a new Ollama model and alerts (email and notice) when it is not Go' {
        $manifests = Join-Path $TestDrive ('manifests-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Force -Path $manifests
        Set-Content -LiteralPath (Join-Path $manifests 'old') -Value '{}'
        $script:Models = @([pscustomobject]@{ Name = 'old:latest'; Host = 'registry.ollama.ai'; Store = 'manifests'; ManifestPath = (Join-Path $manifests 'old') })
        (Invoke-Pass).Count | Should -Be 0

        Set-Content -LiteralPath (Join-Path $manifests 'new') -Value '{}'
        $script:Models += [pscustomobject]@{ Name = 'someone/new:7b'; Host = 'hf.co'; Store = 'manifests-v2'; ManifestPath = (Join-Path $manifests 'new') }
        $script:ModelVerdict = 'Caution'
        $null = Invoke-Pass
        $rows = Invoke-Pass
        $rows.Count | Should -Be 1
        $rows[0].Kind | Should -Be 'ollama-model'
        $rows[0].Verdict | Should -Be 'Caution'
        $rows[0].Email | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Test-HLModel -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'someone/new:7b' -and $PassThru }
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Subject -match 'CAUTION' -and $Body -match '\[AMBER\] amber thing' }
    }

    It 'checks a changed Ollama model again, and stays quiet when it is Go' {
        $manifest = Join-Path $TestDrive ('m-' + [guid]::NewGuid().ToString('N'))
        Set-Content -LiteralPath $manifest -Value '{}'
        $script:Models = @([pscustomobject]@{ Name = 'tool:latest'; Host = 'registry.ollama.ai'; Store = 'manifests'; ManifestPath = $manifest })
        $null = Invoke-Pass
        Set-Content -LiteralPath $manifest -Value '{"changed":true}'
        $null = Invoke-Pass
        (Invoke-Pass).Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 0 -Exactly -Scope It
    }
}

Describe 'Invoke-HLWatchItem with a hostile download name' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Send-HLFindingAlert { [pscustomobject]@{ Notice = $false; Email = $false; Problem = '' } }
        $script:BidiName = 'new download evil' + [char]0x202E + 'exe.txt'
    }

    It 'logs "Checked ..." with the name cleaned' {
        $null = InModuleScope HaltLaunch -Parameters @{ W = $script:BidiName } {
            Invoke-HLWatchItem -What $W -Path 'C:\x\a.exe' -Kind 'installer' -Check { [pscustomobject]@{ Verdict = 'Go'; Findings = @(); TextPath = '' } }
        }
        Should -Invoke -ModuleName HaltLaunch Write-HLAutomationLog -Times 1 -Exactly -Scope It -ParameterFilter {
            $Message -match '^Checked new download evil<U\+202E>exe\.txt' -and -not $Message.Contains([string][char]0x202E)
        }
    }

    It 'logs and shows "could not check ..." with the name cleaned' {
        $null = InModuleScope HaltLaunch -Parameters @{ W = $script:BidiName } {
            Invoke-HLWatchItem -What $W -Path 'C:\x\a.exe' -Kind 'installer' -Check { throw 'scanner broke' }
        }
        Should -Invoke -ModuleName HaltLaunch Write-HLAutomationLog -Times 1 -Exactly -Scope It -ParameterFilter {
            $Message -match '^COULD NOT CHECK new download evil<U\+202E>exe\.txt' -and -not $Message.Contains([string][char]0x202E)
        }
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter {
            $Title -match 'could not check new download evil<U\+202E>exe\.txt' -and -not $Title.Contains([string][char]0x202E)
        }
    }
}

Describe 'Invoke-HLDownloadCheck' {
    It 'uses <Command> for a <Kind>, and never offers the sandbox' -ForEach @(
        @{ Kind = 'installer'; Command = 'Test-HLInstaller' }
        @{ Kind = 'archive'; Command = 'Invoke-HLArchiveCheck' }
        @{ Kind = 'model'; Command = 'Test-HLModel' }
        @{ Kind = 'repo'; Command = 'Invoke-HLRepositoryScan' }
    ) {
        Mock -ModuleName HaltLaunch Test-HLInstaller { Get-TestResult }
        Mock -ModuleName HaltLaunch Invoke-HLArchiveCheck { Get-TestResult }
        Mock -ModuleName HaltLaunch Test-HLModel { Get-TestResult }
        Mock -ModuleName HaltLaunch Invoke-HLRepositoryScan { Get-TestResult }
        $null = InModuleScope HaltLaunch -Parameters @{ K = $Kind } { Invoke-HLDownloadCheck -Path 'C:\Downloads\thing' -Kind $K }
        Should -Invoke -ModuleName HaltLaunch $Command -Times 1 -Exactly -Scope It
        if ($Kind -eq 'installer') {
            Should -Invoke -ModuleName HaltLaunch Test-HLInstaller -Times 1 -Exactly -Scope It -ParameterFilter { $NoSandboxOffer -and $PassThru }
        }
        if ($Kind -eq 'repo') {
            Should -Invoke -ModuleName HaltLaunch Invoke-HLRepositoryScan -Times 1 -Exactly -Scope It -ParameterFilter { -not $InstallDependencies }
        }
    }
}

Describe 'Start-HLWatcher' {
    BeforeEach {
        $script:Data = Join-Path $TestDrive ('data-start-' + [guid]::NewGuid().ToString('N'))
        $script:MutexName = 'Local\HaltLaunchWatcherTest-' + [guid]::NewGuid().ToString('N')
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Get-HLWatcherMutexName { $script:MutexName }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Invoke-HLWatchPass { $State['initialised'] = $true; [pscustomobject]@{ Path = 'x'; Kind = 'installer'; Verdict = 'Go'; Email = $false; Problem = '' } }
    }

    It 'looks once with -Once, returns what was checked and saves its state' {
        $rows = @(Start-HLWatcher -Once -DownloadsPath (Join-Path $TestDrive 'none'))
        $rows.Count | Should -Be 1
        $saved = Get-Content -LiteralPath (Join-Path $script:Data 'automation\watch-state.json') -Raw | ConvertFrom-Json
        $saved.initialised | Should -BeTrue
        (Get-Content -LiteralPath (Join-Path $script:Data 'automation\automation.log') -Raw) | Should -Match 'Watcher started'
    }

    It 'does not start a second watcher' {
        $created = $false
        $held = New-Object System.Threading.Mutex($true, $script:MutexName, [ref]$created)
        try {
            @(Start-HLWatcher -Once).Count | Should -Be 0
            Should -Invoke -ModuleName HaltLaunch Invoke-HLWatchPass -Times 0 -Exactly -Scope It
        }
        finally { $held.ReleaseMutex(); $held.Dispose() }
    }
}

Describe 'Archives' {
    BeforeAll {
        $script:Zips = Join-Path $TestDrive 'zips'
        $null = New-Item -ItemType Directory -Force -Path $script:Zips
        function Get-ArchiveFinding {
            param([string]$Name, [string[]]$Entries)
            $path = Join-Path $script:Zips $Name
            if ($Entries) { Add-ZipEntry -ZipPath $path -Names $Entries }
            , @(InModuleScope HaltLaunch -Parameters @{ P = $path } { Get-HLArchiveFinding -Path $P })
        }
    }

    It 'is green for a zip with nothing that runs' {
        $f = Get-ArchiveFinding -Name 'docs.zip' -Entries 'readme.txt', 'pictures/cat.png'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Match '2 file\(s\)'
    }

    It 'is NOT CHECKED (gap, id check-failed) when one of the archive checks cannot run' {
        $path = Join-Path $script:Zips 'broken-check.zip'
        Add-ZipEntry -ZipPath $path -Names 'readme.txt'
        Mock -ModuleName HaltLaunch Get-HLArchiveFinding { throw 'cannot read' }
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-archive-failed' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding { }
        $r = InModuleScope HaltLaunch -Parameters @{ P = $path } { Invoke-HLArchiveCheck -Path $P }
        $hit = @($r.Findings | Where-Object { $_.Id -eq 'check-failed' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Gap'
        $r.Verdict | Should -Be 'Incomplete'
    }

    It 'is amber when the zip contains programs or scripts, and names them' {
        $f = Get-ArchiveFinding -Name 'tool.zip' -Entries 'tool/readme.txt', 'tool/setup.exe', 'tool/install.ps1'
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'archive-programs'
        $f[0].Detail | Should -Match 'tool/setup\.exe; tool/install\.ps1'
    }

    # The next two are judged from entry NAMES only. No such archive is created on disk:
    # antivirus rightly dislikes a zip that holds a disguised program name.
    It 'is red for a program disguised as a document' {
        $disguised = 'invoice.pdf' + '.ex' + 'e'
        $f = @(InModuleScope HaltLaunch -Parameters @{ N = $disguised } { Get-HLArchiveEntryFinding -ArchiveName 'invoice.zip' -EntryName $N })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Red'
        $f[0].Id | Should -Be 'archive-disguised'
    }

    It 'is red for an entry that would be written outside the extraction folder' {
        $f = @(InModuleScope HaltLaunch { Get-HLArchiveEntryFinding -ArchiveName 'escape.zip' -EntryName 'ok.txt', '../../outside.txt' })
        (@($f | Where-Object Id -eq 'archive-path-escape'))[0].Severity | Should -Be 'Red'
    }

    It 'points to scan-repo when the zip looks like a code project' {
        $f = Get-ArchiveFinding -Name 'repo.zip' -Entries 'repo-main/package.json', 'repo-main/index.txt'
        (@($f | Where-Object { $_.Title -match 'looks like a code project' }))[0].Advice | Should -Match 'scan-repo'
    }

    It 'says the contents were NOT looked at for other archive types and for an unreadable zip' {
        Set-Content -LiteralPath (Join-Path $script:Zips 'thing.7z') -Value 'x'
        $f = Get-ArchiveFinding -Name 'thing.7z'
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'archive-not-listed'
        Set-Content -LiteralPath (Join-Path $script:Zips 'broken.zip') -Value 'this is not a zip'
        $g = Get-ArchiveFinding -Name 'broken.zip'
        $g[0].Severity | Should -Be 'Amber'
        $g[0].Id | Should -Be 'archive-unreadable'
    }

    It 'never extracts anything' {
        $null = Get-ArchiveFinding -Name 'tool2.zip' -Entries 'setup.exe'
        @(Get-ChildItem -LiteralPath $script:Zips -Recurse -Filter 'setup.exe').Count | Should -Be 0
    }

    Context 'Invoke-HLArchiveCheck' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-archive' }
            Mock -ModuleName HaltLaunch Show-HLResult { }
            Mock -ModuleName HaltLaunch Get-HLDownloadOriginFinding { }
            Mock -ModuleName HaltLaunch Get-HLVirusTotalFinding { Get-TestFinding -Title 'VirusTotal: clean' -Source 'VirusTotal' }
        }

        It 'sends only the hash to VirusTotal and writes a check-download report' {
            $path = Join-Path $script:Zips 'checked.zip'
            Add-ZipEntry -ZipPath $path -Names 'readme.txt'
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            $r = InModuleScope HaltLaunch -Parameters @{ P = $path } { Invoke-HLArchiveCheck -Path $P }
            $r.Verdict | Should -Be 'Go'
            Should -Invoke -ModuleName HaltLaunch Get-HLVirusTotalFinding -Times 1 -Exactly -Scope It -ParameterFilter { $Sha256 -eq $hash }
            (Split-Path -Leaf $r.TextPath) | Should -Match 'check-download'
        }

        It 'treats an empty archive as "empty file" without a VirusTotal lookup' {
            $path = Join-Path $script:Zips 'empty.zip'
            $null = New-Item -ItemType File -Path $path -Force
            $r = InModuleScope HaltLaunch -Parameters @{ P = $path } { Invoke-HLArchiveCheck -Path $P }
            @($r.Findings | Where-Object Id -eq 'empty-file').Count | Should -Be 1
            Should -Invoke -ModuleName HaltLaunch Get-HLVirusTotalFinding -Times 0 -Exactly -Scope It
        }
    }
}

Describe 'Security log through the weekly admin task' {
    BeforeAll {
        $script:EventFile = Join-Path $TestDrive 'security-events.json'
        Mock -ModuleName HaltLaunch Test-HLEventLogReadable { $false }
        Mock -ModuleName HaltLaunch Get-HLAdminSecurityEventPath { $script:EventFile }
        Mock -ModuleName HaltLaunch Get-HLEventRecord { throw 'the real Security log must not be read here' }
        function Save-EventFile {
            param([datetime]$Collected, [int]$CoversDays = 8)
            $text = @{
                collected = $Collected.ToUniversalTime().ToString('o')
                from      = $Collected.AddDays(-$CoversDays).ToUniversalTime().ToString('o')
                problems  = @()
                events    = @(
                    @{ time = $Collected.AddDays(-2).ToUniversalTime().ToString('o'); id = 1102; data = @{ SubjectUserName = 'someone' } }
                    @{ time = $Collected.AddDays(-1).ToUniversalTime().ToString('o'); id = 4624; data = @{ LogonType = '10'; IpAddress = '192.0.2.7'; TargetUserName = 'user' } }
                    @{ time = $Collected.AddDays(-7.5).ToUniversalTime().ToString('o'); id = 4720; data = @{ TargetUserName = 'tooold'; SubjectUserName = 'x' } }
                )
            } | ConvertTo-Json -Depth 6
            Set-Content -LiteralPath $script:EventFile -Value $text -Encoding UTF8
        }
        function Get-SecurityFinding {
            , @(InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { Get-HLPostRunSecurityFinding -Since $N.AddDays(-7) -Until $N })
        }
    }

    It 'uses a recent copy that covers the time window' {
        Save-EventFile -Collected $script:Now.AddMinutes(-30)
        $f = Get-SecurityFinding
        (@($f | Where-Object { $_.Title -match 'read from the copy the weekly admin task made' }))[0].Severity | Should -Be 'Info'
        (@($f | Where-Object { $_.Title -eq 'The Security log was cleared' }))[0].Severity | Should -Be 'Red'
        (@($f | Where-Object { $_.Title -match '1 logon\(s\) from another device \(1 by Remote Desktop\)' }))[0].Severity | Should -Be 'Amber'
        @($f | Where-Object { $_.Title -match 'tooold' }).Count | Should -Be 0
        @($f | Where-Object Id -eq 'post-run-security-log-not-read').Count | Should -Be 0
    }

    It 'says NOT checked when the copy is old' {
        Save-EventFile -Collected $script:Now.AddDays(-3)
        $f = Get-SecurityFinding
        $f.Count | Should -Be 1
        $f[0].Id | Should -Be 'post-run-security-log-not-read'
        $f[0].Severity | Should -Be 'Amber'
    }

    It 'says NOT checked when the copy does not reach back far enough, or is missing' {
        Save-EventFile -Collected $script:Now.AddMinutes(-30) -CoversDays 2
        (Get-SecurityFinding)[0].Id | Should -Be 'post-run-security-log-not-read'
        Remove-Item -LiteralPath $script:EventFile
        (Get-SecurityFinding)[0].Id | Should -Be 'post-run-security-log-not-read'
    }
}

Describe 'Get-HLAdminTaskFreshnessFinding' {
    BeforeAll {
        $script:AuditFile = Join-Path $TestDrive 'admin-audit.json'
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { $script:AuditFile }
        function Get-Freshness { , @(InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { Get-HLAdminTaskFreshnessFinding -Now $N }) }
    }

    It 'is amber when the task has left nothing, and names the script to run' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $f = Get-Freshness
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Advice | Should -Match '-Addon background-watching'
    }

    It 'is green when the results are recent and amber when they are old' {
        Set-Content -LiteralPath $script:AuditFile -Value '{}'
        (Get-Item -LiteralPath $script:AuditFile).LastWriteTime = $script:Now.AddDays(-1)
        (Get-Freshness)[0].Severity | Should -Be 'Green'
        (Get-Item -LiteralPath $script:AuditFile).LastWriteTime = $script:Now.AddDays(-20)
        $f = Get-Freshness
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '20 days ago'
    }
}

Describe 'Invoke-HLWeeklyReview' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports-weekly' }
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-weekly' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Write-Information { }
    }

    BeforeEach {
        $script:Lockdown = 'Go'
        $script:Scan = 'Go'
        $script:MailWorks = $true
        Mock -ModuleName HaltLaunch Invoke-HLLockdownAudit { $script:LockdownUnattended = InModuleScope HaltLaunch { Test-HLUnattended }; Get-ResultFor -Verdict $script:Lockdown }
        Mock -ModuleName HaltLaunch Invoke-HLSystemScan { Get-ResultFor -Verdict $script:Scan }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { Get-TestFinding -Title 'system log quiet' }
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { Get-TestFinding -Title 'security log quiet' }
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { Get-TestFinding -Title 'other logs quiet' }
        Mock -ModuleName HaltLaunch Get-HLAdminTaskFreshnessFinding { Get-TestFinding -Title 'admin task ran' }
        Mock -ModuleName HaltLaunch Send-HLAlert {
            [pscustomobject]@{ Sent = $script:MailWorks; Sender = 'alerts@example.com'; Recipient = 'me@example.com'; Problem = $(if ($script:MailWorks) { '' } else { 'no connection' }) }
        }
    }

    It 'runs lockdown-audit, the event-log review for the last 7 days and the quick scan, unattended, and writes one report' {
        $r = Invoke-HLWeeklyReview -PassThru
        $r.Verdict | Should -Be 'Go'
        $script:LockdownUnattended | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Invoke-HLLockdownAudit -Times 1 -Exactly -Scope It -ParameterFilter { $PassThru -and -not $Fix }
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSystemScan -Times 1 -Exactly -Scope It -ParameterFilter { -not $Full }
        Should -Invoke -ModuleName HaltLaunch Get-HLPostRunSecurityFinding -Times 1 -Exactly -Scope It -ParameterFilter { [math]::Abs((($Until - $Since).TotalDays) - 7) -lt 0.01 }
        (Split-Path -Leaf $r.TextPath) | Should -Match 'weekly-review'
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
    }

    It 'sends no email when nothing is red, even with amber findings' {
        $script:Lockdown = 'Caution'
        $r = Invoke-HLWeeklyReview -PassThru
        $r.Verdict | Should -Be 'Caution'
        $r.EmailSent | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
        @($r.Findings | Where-Object { $_.Title -eq 'No email was sent: nothing is red' }).Count | Should -Be 1
    }

    It 'sends ONE email with only the red findings when something is red' {
        $script:Lockdown = 'Stop'
        $script:Scan = 'Stop'
        $r = Invoke-HLWeeklyReview -PassThru
        $r.Verdict | Should -Be 'Stop'
        $r.EmailSent | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter {
            $Subject -match 'STOP' -and $Subject -match '2 red' -and $Body -match '\[RED\] lockdown-audit: red thing' -and $Body -match '\[RED\] scan-system: red thing' -and $Body -notmatch 'amber thing'
        }
        @($r.Findings | Where-Object { $_.Title -match 'alert email with the red findings was sent to me@example.com' }).Count | Should -Be 1
    }

    It 'sends nothing with -NoEmail' {
        $script:Lockdown = 'Stop'
        $r = Invoke-HLWeeklyReview -NoEmail -PassThru
        $r.Verdict | Should -Be 'Stop'
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
    }

    It 'says so in the report and on screen when the email could not be sent' {
        $script:Lockdown = 'Stop'
        $script:MailWorks = $false
        $r = Invoke-HLWeeklyReview -PassThru
        $r.EmailSent | Should -BeFalse
        (@($r.Findings | Where-Object { $_.Title -match 'could NOT be sent' }))[0].Detail | Should -Match 'no connection'
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It
    }

    It 'is Incomplete, not clean, when part of the review fails' {
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { throw 'log broke' }
        Mock -ModuleName HaltLaunch Invoke-HLSystemScan { throw 'scan broke' }
        $r = Invoke-HLWeeklyReview -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' -and $_.Title -match 'Get-HLPostRunSystemFinding' }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' -and $_.Title -match 'scan-system: could NOT be checked' }).Count | Should -Be 1
    }
}

Describe 'Setup scripts for the scheduled tasks' {
    BeforeAll {
        $script:RegisterPath = Join-Path $script:ProjectRoot 'setup\Register-HaltLaunchTasks.ps1'
        $script:SystemPath = Join-Path $script:ProjectRoot 'setup\system\Write-HaltLaunchAdminAudit.ps1'
        $script:RegisterText = Get-Content -LiteralPath $script:RegisterPath -Raw
        $script:SystemText = Get-Content -LiteralPath $script:SystemPath -Raw
    }

    It '<Name> parses without errors and demands an admin window' -ForEach @(
        @{ Name = 'Register-HaltLaunchTasks.ps1'; Relative = 'setup\Register-HaltLaunchTasks.ps1' }
        @{ Name = 'Write-HaltLaunchAdminAudit.ps1'; Relative = 'setup\system\Write-HaltLaunchAdminAudit.ps1' }
    ) {
        $errors = $null
        $tokens = $null
        $path = Join-Path $script:ProjectRoot $Relative
        $null = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
        (Get-Content -LiteralPath $path -Raw) | Should -Match '(?m)^#Requires -RunAsAdministrator'
    }

    It 'runs only the ProgramData copy as SYSTEM, and the other two tasks not elevated' {
        $script:RegisterText | Should -Match "-File ``""\`$systemScript``"""
        $script:RegisterText | Should -Match "-UserId 'S-1-5-18' -LogonType ServiceAccount"
        @([regex]::Matches($script:RegisterText, '-RunLevel Limited')).Count | Should -Be 2
        @([regex]::Matches($script:RegisterText, '-RunLevel Highest')).Count | Should -Be 1
        $script:RegisterText | Should -Match 'SetAccessRuleProtection\(\$true, \$false\)'
        $script:RegisterText | Should -Match 'copyHash -ne \$sourceHash'
    }

    It 'asks before changing anything and can undo itself' {
        $script:RegisterText | Should -Match "ConfirmImpact = 'High'"
        @([regex]::Matches($script:RegisterText, 'ShouldProcess\(')).Count | Should -Be 2
        $script:RegisterText | Should -Match 'Unregister-ScheduledTask'
    }

    It 'does not switch off the execution policy or hold any secret' {
        foreach ($text in $script:RegisterText, $script:SystemText) {
            $text | Should -Not -Match '(?i)ExecutionPolicy\s+(Bypass|Unrestricted)'
            $text | Should -Not -Match '(?i)password\s*='
        }
    }

    It 'the SYSTEM script loads no module, starts nothing and uses no network' {
        $code = ($script:SystemText -replace '(?s)<#.*?#>', '')
        $code | Should -Not -Match '(?i)Import-Module|Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|Start-Process|Invoke-Expression|Set-ItemProperty|Register-ScheduledTask'
        $code | Should -Not -Match '(?i)\$env:USERPROFILE|\\Users\\'
    }
}

Describe 'Send-HLFindingAlert' {
    BeforeAll {
        function Invoke-Alert {
            param([pscustomobject]$Result, [string]$EmailFrom = 'Red')
            InModuleScope HaltLaunch -Parameters @{ R = $Result; E = $EmailFrom; N = $script:Now } {
                Send-HLFindingAlert -What 'setup.exe' -Result $R -EmailFrom $E -Now $N
            }
        }
        function Get-IncompleteResult {
            Get-TestResult -Verdict Incomplete -Findings @(
                (Get-TestFinding -Severity Gap -Title 'gap thing'),
                (Get-TestFinding -Severity Amber -Title 'amber thing'),
                (Get-TestFinding -Severity Red -Title 'red thing'))
        }
    }

    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLDataRoot { Join-Path $TestDrive 'data-alert' }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Sender = 'a@example.com'; Recipient = 'b@example.com'; Problem = '' } }
    }

    It 'Incomplete with -EmailFrom Red: no email, a notice, the word INCOMPLETE' {
        $r = Invoke-Alert -Result (Get-IncompleteResult) -EmailFrom Red
        $r.Email | Should -BeFalse
        $r.Notice | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { $Title -match 'INCOMPLETE' }
    }

    It 'Incomplete with -EmailFrom Amber: emails Red, NOT CHECKED and Amber findings' {
        $r = Invoke-Alert -Result (Get-IncompleteResult) -EmailFrom Amber
        $r.Email | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter {
            $Subject -match 'INCOMPLETE' -and $Body -match 'INCOMPLETE: setup\.exe' -and $Body -match '\[NOT CHECKED\] gap thing' -and $Body -match '\[AMBER\] amber thing' -and $Body -match '\[RED\] red thing'
        }
    }

    It 'a Gap is not listed when only Red is wanted' {
        $null = Invoke-Alert -Result (Get-TestResult -Verdict Stop -Findings @((Get-TestFinding -Severity Red -Title 'red thing'), (Get-TestFinding -Severity Gap -Title 'gap thing')))
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Subject -match 'STOP' -and $Body -match '\[RED\] red thing' -and $Body -notmatch 'NOT CHECKED' }
    }

    It 'Caution with -EmailFrom Amber is unchanged' {
        $null = Invoke-Alert -Result (Get-ResultFor -Verdict Caution) -EmailFrom Amber
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter { $Subject -match 'CAUTION' -and $Body -match 'CAUTION: setup\.exe' -and $Body -match '\[AMBER\] amber thing' }
    }

    It 'Caution with -EmailFrom Red: a notice and no email, as before' {
        $r = Invoke-Alert -Result (Get-ResultFor -Verdict Caution) -EmailFrom Red
        $r.Email | Should -BeFalse
        $r.Notice | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Show-HLDesktopNotice -Times 1 -Exactly -Scope It -ParameterFilter { $Title -match 'CAUTION' }
    }

    It 'Go: nothing happens' {
        $r = Invoke-Alert -Result (Get-ResultFor -Verdict Go)
        $r.Notice | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 0 -Exactly -Scope It
    }

    It 'keeps a finding title and the target out of the subject line breaks and cleans the body' {
        $esc = [string][char]0x1B
        $bidi = [string][char]0x202E
        $title = "bad${esc}title${bidi}`r`nBcc: x@example.com"
        $result = Get-TestResult -Verdict Stop -Findings @((Get-TestFinding -Severity Red -Title $title))
        $null = InModuleScope HaltLaunch -Parameters @{ R = $result; N = $script:Now; W = "name`r`nBcc: y@example.com" } {
            Send-HLFindingAlert -What $W -Result $R -Now $N
        }
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter {
            $Subject -notmatch "[\r\n]" -and $Body -match '<U\+001B>' -and $Body -match '<U\+202E>' -and $Body -notmatch [regex]::Escape($esc) -and $Body -notmatch [regex]::Escape($bidi)
        }
    }

    It 'cleans -What in the subject and the body line' {
        $esc = [string][char]0x1B
        $result = Get-TestResult -Verdict Stop -Findings @((Get-TestFinding -Severity Red -Title 'red thing'))
        $null = InModuleScope HaltLaunch -Parameters @{ R = $result; N = $script:Now; W = "a${esc}b`r`nc" } {
            Send-HLFindingAlert -What $W -Result $R -Now $N
        }
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -Scope It -ParameterFilter {
            $line = @($Body -split "`r`n" | Where-Object { $_ -like 'STOP: a*' })
            $Subject -notmatch "[\r\n]" -and $line.Count -eq 1 -and $line[0] -match 'a<U\+001B>b<CR><LF>c' -and $Body -notmatch [regex]::Escape($esc)
        }
    }
}
