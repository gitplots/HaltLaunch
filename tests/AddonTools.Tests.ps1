# The three add-ons that download a program (YARA-X, capa, Grype): nothing of the programs, their
# rules or their databases is in the project or in a download of HaltLaunch, and nothing is
# fetched around the one checked download path or around a tool's own updater.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path (Join-Path $script:Root 'tools') 'New-HaltLaunchZip.ps1')
    $script:Code = @(foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools') {
            Get-ChildItem -LiteralPath (Join-Path $script:Root $folder) -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.cmd', '.sh' }
        })
    $script:Download = '(?i)Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\bcurl(\.exe)?\b|\bwget\b|WebClient|HttpClient|HttpWebRequest|Start-BitsTransfer|bitsadmin|DownloadFile|DownloadString'
    # A program, a rule file or a database of one of the tools, by its name.
    $script:ToolFile = '(?i)(^|[\\/])(yr|capa|grype)(\.exe)?$|\.(yar|yara|yarc)$|vulnerability.*\.db$|(^|[\\/])(yara-x|yara-rules|grype-db)[\\/]|yara-forge|\.(zip|tar\.gz|tgz)$'
}

Describe 'Nothing of the add-on tools is in the project or its downloads' {
    It 'no file the project tracks is a tool, a rule file, a database or an archive' {
        $tracked = @(& git -C $script:Root ls-files)
        if ($LASTEXITCODE -ne 0 -or $tracked.Count -eq 0) { Set-ItResult -Skipped -Because 'this copy is not a git checkout'; return }
        # Test fixtures may hold small made-up archives; nothing else may.
        @($tracked | Where-Object { $_ -match $script:ToolFile -and $_ -notmatch '^tests/fixtures/' }) | Should -BeNullOrEmpty
    }
    It 'the <For> download holds none of them, and no file over 2 MB' -ForEach @(@{ For = 'Zip' }, @{ For = 'Tar' }) {
        $files = @(Get-HLZipFileList -SourceRoot $script:Root -For $For)
        $files.Count | Should -BeGreaterThan 50
        @($files | Where-Object { $_.Relative -match $script:ToolFile } | ForEach-Object { $_.Relative }) | Should -BeNullOrEmpty
        @($files | Where-Object { (Get-Item -LiteralPath $_.Source).Length -gt 2MB } | ForEach-Object { $_.Relative }) | Should -BeNullOrEmpty
    }
    It 'the data folder, where the tools are unpacked, is never inside the project' {
        $text = Get-Content -Raw -LiteralPath (Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Private') 'Platform.ps1')
        $text | Should -Match 'function Get-HLToolFolder'
        $text | Should -Match "Join-Path -Path \(Get-HLDataRoot\) -ChildPath 'tools'"
    }
    It 'every pinned program names a release of its maker on GitHub and a SHA-256 for each file' {
        $pins = Get-Content -Raw -LiteralPath (Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Data') 'prerequisites.json') | ConvertFrom-Json
        foreach ($name in 'yaraX', 'capa', 'grype') {
            $pin = $pins.$name
            $pin.version | Should -Match '^\d+\.\d+\.\d+$' -Because $name
            $pin.release.url | Should -Match '^https://github\.com/(VirusTotal/yara-x|mandiant/capa|anchore/grype)/releases/download/' -Because $name
            $files = @($pin.release.files.PSObject.Properties)
            $files.Count | Should -BeGreaterThan 3 -Because $name
            foreach ($file in $files) { $file.Value.sha256 | Should -Match '^[0-9a-f]{64}$' -Because "$name $($file.Name)" }
        }
        $pins.yaraX.rules.sha256 | Should -Match '^[0-9a-f]{64}$'
        $pins.yaraX.rules.url | Should -Match '^https://github\.com/YARAHQ/yara-forge/releases/download/'
    }
}

Describe 'No download goes around the checked path or a tool''s own updater' {
    It 'the add-on files and their setup scripts fetch nothing themselves' {
        foreach ($name in 'YaraX.ps1', 'Capa.ps1', 'Grype.ps1', 'Install-YaraX.ps1', 'Install-Capa.ps1', 'Install-Grype.ps1') {
            $file = @($script:Code | Where-Object { $_.Name -eq $name })
            $file.Count | Should -Be 1 -Because $name
            [IO.File]::ReadAllText($file[0].FullName) | Should -Not -Match $script:Download -Because $name
        }
    }
    It 'one function downloads a release file, and it is called only by the install that checks the SHA-256' {
        $defining = @($script:Code | Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'function Save-HLReleaseDownload' } | ForEach-Object { $_.Name })
        $defining | Should -Be @('ReleaseTool.ps1')
        $calling = @($script:Code | Where-Object { [IO.File]::ReadAllText($_.FullName) -match '(?m)^\s+Save-HLReleaseDownload ' } | ForEach-Object { $_.Name } | Sort-Object)
        $calling | Should -Be @('ReleaseTool.ps1', 'YaraX.ps1')
        foreach ($name in $calling) {
            $text = [IO.File]::ReadAllText(@($script:Code | Where-Object { $_.Name -eq $name })[0].FullName)
            # In both, the very next thing after the download is the fingerprint check.
            $text | Should -Match '(?s)Save-HLReleaseDownload -Uri \S+ -OutFile \$download\r?\n\s+\$actual = \(Get-FileHash -LiteralPath \$download -Algorithm SHA256\)' -Because $name
        }
    }
    It 'that function takes a GitHub release address only' {
        $text = [IO.File]::ReadAllText(@($script:Code | Where-Object { $_.Name -eq 'ReleaseTool.ps1' })[0].FullName)
        $text | Should -Match "\^https://github\\\.com/"
        $text | Should -Match 'releases/download'
    }
    It 'anywhere else, a line that fetches something names none of the tools, rules or databases' {
        foreach ($file in @($script:Code | Where-Object { $_.Name -ne 'ReleaseTool.ps1' })) {
            foreach ($line in ([IO.File]::ReadAllText($file.FullName) -split "`r?`n")) {
                if ($line -match $script:Download) { $line | Should -Not -Match '(?i)yara|capa\b|grype|anchore|vulnerability-db' -Because $file.Name }
            }
        }
    }
    It 'Grype''s database is fetched by Grype''s own updater only: its server is named only where the person is told about it' {
        $naming = @($script:Code | Where-Object { [IO.File]::ReadAllText($_.FullName) -match '(?i)anchore\.io' } | ForEach-Object { $_.Name })
        $naming | Should -Be @('Install-Grype.ps1')
        foreach ($line in @((Get-Content -LiteralPath (Join-Path (Join-Path $script:Root 'setup') 'Install-Grype.ps1')) | Where-Object { $_ -match '(?i)anchore\.io' })) {
            $line | Should -Match '^\s+grype\.anchore\.io into|^Write-Output "' -Because 'it is text for the person, not an address that is fetched'
        }
        $text = [IO.File]::ReadAllText(@($script:Code | Where-Object { $_.Name -eq 'Grype.ps1' })[0].FullName)
        $text | Should -Match "'db', 'update'"
        $text | Should -Match 'GRYPE_CHECK_FOR_APP_UPDATE'
        $text | Should -Match 'GRYPE_DB_AUTO_UPDATE'
    }
    It 'the rule file list comes from GitHub''s public list of releases, and nowhere else' {
        $text = [IO.File]::ReadAllText(@($script:Code | Where-Object { $_.Name -eq 'YaraX.ps1' })[0].FullName)
        @([regex]::Matches($text, 'https://[^"''\s)]+') | ForEach-Object { $_.Value } | Where-Object { $_ -notmatch '^https://api\.github\.com/repos/' }) | Should -BeNullOrEmpty
    }
    It 'each tool is started as a separate program with the path to read, never through a shell and never elevated' {
        foreach ($name in 'YaraX.ps1', 'Capa.ps1', 'Grype.ps1') {
            $text = [IO.File]::ReadAllText(@($script:Code | Where-Object { $_.Name -eq $name })[0].FullName)
            $text | Should -Match 'Invoke-HLNative -FilePath' -Because $name
            $text | Should -Not -Match '(?i)-Verb\s+RunAs|Invoke-Expression|\biex\b|cmd(\.exe)?\s+/c|\bsudo\b|Start-Process' -Because $name
            $text | Should -Not -Match '(?i)Add-MpPreference|Set-MpPreference|ExclusionPath|ExclusionProcess' -Because $name
        }
    }
}
