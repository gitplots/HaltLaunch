# The .tar.gz download for Linux and macOS (tools/New-HaltLaunchZip.ps1) and the web install
# script that fetches it (install.sh). The tar is written to $TestDrive and read back here, byte
# by byte; install.sh is only read, never run.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Root (Join-Path 'tools' 'New-HaltLaunchZip.ps1'))

    function Read-TestTar {
        # The entries of a .tar.gz: Name (with the prefix), Mode, Size, Text, SumOk.
        param([string]$Path)
        $in = [IO.File]::OpenRead($Path)
        $gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
        $all = New-Object IO.MemoryStream
        try { $gz.CopyTo($all) } finally { $gz.Dispose(); $in.Dispose() }
        $bytes = $all.ToArray()
        $ascii = [Text.Encoding]::ASCII
        $field = { param($at, $length) $ascii.GetString($bytes, $at, $length).Trim([char]0, ' ') }
        $at = 0
        while ($at + 512 -le $bytes.Length) {
            $name = [Text.Encoding]::UTF8.GetString($bytes, $at, 100).Trim([char]0)
            if (-not $name) { break }
            $prefix = [Text.Encoding]::UTF8.GetString($bytes, $at + 345, 155).Trim([char]0)
            $size = [Convert]::ToInt64((& $field ($at + 124) 12), 8)
            $sum = 0
            for ($i = 0; $i -lt 512; $i++) { $sum += $(if ($i -ge 148 -and $i -lt 156) { 32 } else { $bytes[$at + $i] }) }
            [pscustomobject]@{
                Name  = $(if ($prefix) { "$prefix/$name" } else { $name })
                Mode  = (& $field ($at + 100) 8)
                Size  = $size
                Magic = (& $field ($at + 257) 6)
                Owner = (& $field ($at + 265) 32)
                SumOk = ($sum -eq [Convert]::ToInt32((& $field ($at + 148) 8), 8))
                Text  = [Text.Encoding]::UTF8.GetString($bytes, $at + 512, [int]$size)
            }
            $at += 512 + [int]([math]::Ceiling($size / 512) * 512)
        }
    }
}

Describe 'the tar.gz download' {
    BeforeAll {
        $script:Src = Join-Path $TestDrive 'src'
        $deep = 'docs\reference\' + ('a-rather-long-folder-name-that-goes-on\' * 3) + 'a-page-with-a-long-name.md'
        $script:Files = foreach ($pair in @(@('README.md', 'read me'), @('start-haltlaunch.sh', "#!/bin/sh`n"), @('HaltLaunch\HaltLaunch.psd1', '@{}'), @('Start HaltLaunch.cmd', ('x' * 700)), @('Open HaltLaunch.cmd', 'open'), @($deep, 'deep'))) {
            $full = Join-Path $script:Src ($pair[0].Replace('\', [string][IO.Path]::DirectorySeparatorChar))
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force
            [IO.File]::WriteAllText($full, $pair[1])
            [pscustomobject]@{ Relative = $pair[0]; Source = $full }
        }
        $script:Tar = Join-Path $TestDrive 'out.tar.gz'
        New-HLTarArchive -Files $script:Files -OutFile $script:Tar -TopFolder 'HaltLaunch-1.2.3' -Confirm:$false
        $script:Entries = @(Read-TestTar -Path $script:Tar)
    }

    It 'holds every file once, under the one top folder, with forward slashes' {
        $script:Entries.Count | Should -Be 6
        foreach ($entry in $script:Entries) { $entry.Name | Should -Match '^HaltLaunch-1\.2\.3/[^\\]+$' }
        @($script:Entries | ForEach-Object { $_.Name }) | Should -Contain 'HaltLaunch-1.2.3/HaltLaunch/HaltLaunch.psd1'
    }
    It 'keeps each file''s bytes, and every header''s checksum is right' {
        ($script:Entries | Where-Object { $_.Name -like '*/README.md' }).Text | Should -Be 'read me'
        ($script:Entries | Where-Object { $_.Name -like '*/Start HaltLaunch.cmd' }).Size | Should -Be 700
        @($script:Entries | Where-Object { -not $_.SumOk }).Count | Should -Be 0
        @($script:Entries | Where-Object { $_.Magic -ne 'ustar' }).Count | Should -Be 0
    }
    It 'marks shell scripts executable and nothing else' {
        ($script:Entries | Where-Object { $_.Name -like '*.sh' }).Mode | Should -Be '0000755'
        @($script:Entries | Where-Object { $_.Name -notlike '*.sh' -and $_.Mode -ne '0000644' }).Count | Should -Be 0
    }
    It 'records no owner name' {
        @($script:Entries | Where-Object { $_.Owner }).Count | Should -Be 0
    }
    It 'keeps a path longer than 100 characters whole' {
        $long = @($script:Entries | Where-Object { $_.Name -like '*a-page-with-a-long-name.md' })
        $long.Count | Should -Be 1
        $long[0].Name.Length | Should -BeGreaterThan 100
        $long[0].Text | Should -Be 'deep'
    }
    It 'is read by the system''s own tar, when there is one' {
        $tar = Get-Command tar -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $tar) { Set-ItResult -Skipped -Because 'there is no tar command here'; return }
        $out = Join-Path $TestDrive 'unpacked'
        $null = New-Item -ItemType Directory -Path $out -Force
        # Relative names: one tar on Windows reads "C:" as the name of another computer.
        Push-Location -LiteralPath $TestDrive
        try { & $tar.Source -xzf 'out.tar.gz' -C 'unpacked' } finally { Pop-Location }
        $LASTEXITCODE | Should -Be 0
        Get-Content -LiteralPath (Join-Path $out (Join-Path 'HaltLaunch-1.2.3' 'README.md')) -Raw | Should -Be 'read me'
    }
    It 'with -WhatIf writes nothing' {
        $none = Join-Path $TestDrive 'none.tar.gz'
        New-HLTarArchive -Files $script:Files -OutFile $none -TopFolder 'HaltLaunch-1.2.3' -WhatIf
        Test-Path -LiteralPath $none | Should -BeFalse
    }
    It 'the tar list has start-haltlaunch.sh and not the .cmd; the ZIP list is the other way round' {
        $tarList = @(Get-HLZipFileList -SourceRoot $script:Src -For Tar | ForEach-Object { $_.Relative })
        $zipList = @(Get-HLZipFileList -SourceRoot $script:Src | ForEach-Object { $_.Relative })
        $tarList | Should -Contain 'start-haltlaunch.sh'
        $tarList | Should -Not -Contain 'Start HaltLaunch.cmd'
        $tarList | Should -Not -Contain 'Open HaltLaunch.cmd'
        $zipList | Should -Contain 'Start HaltLaunch.cmd'
        $zipList | Should -Contain 'Open HaltLaunch.cmd'
        $zipList | Should -Not -Contain 'start-haltlaunch.sh'
    }
    It 'the checksum file lists both downloads' {
        $text = Get-Content -LiteralPath (Join-Path $script:Root (Join-Path 'tools' 'New-HaltLaunchZip.ps1')) -Raw
        $text | Should -Match 'Write-HLChecksumFile -Files @\(\$OutFile, \$tarFile\)'
    }
}

Describe 'install.sh' {
    BeforeAll {
        $script:Text = [IO.File]::ReadAllText((Join-Path $script:Root 'install.sh'))
        $script:Code = @($script:Text -split "`n" | Where-Object { $_ -notmatch '^\s*#' }) -join "`n"
    }

    It 'is plain ASCII with Unix line endings, and starts with #!/bin/sh' {
        $script:Text | Should -Not -Match "`r"
        $script:Text | Should -Not -Match '[^\x00-\x7F]'
        @($script:Text -split "`n")[0] | Should -Be '#!/bin/sh'
    }
    It 'does its work inside main, called on the last line, so a download that was cut off runs nothing' {
        @($script:Text.TrimEnd() -split "`n")[-1] | Should -Be 'main "$@"'
        $script:Code | Should -Match '(?m)^main\(\) \{$'
        # Outside the functions there is only "set -eu" and that last line.
        $outside = @($script:Code -split "`n" | Where-Object { $_ -match '^\S' -and $_ -notmatch '^(say|stop|main|fetch|ask)\(\)' -and $_ -ne '}' })
        $outside | Should -Be @('set -eu', 'main "$@"')
    }
    It 'never uses sudo, eval or a second download tool, and refuses root' {
        $script:Code | Should -Not -Match '(?m)^\s*(sudo|su|eval|wget|bash|source)\b'
        $script:Code | Should -Not -Match '\|\s*(sh|bash)\b'
        $script:Code | Should -Match 'id -u\)" = "0"'
    }
    It 'downloads over https only, and only from the project''s own releases' {
        $script:Code | Should -Match "curl --proto '=https' --tlsv1\.2 -fsSL"
        @([regex]::Matches($script:Code, '\bcurl\b')).Count | Should -Be 2 -Because 'one is the "is curl installed" list, one is the download itself'
        @([regex]::Matches($script:Code, 'https?://[^\s"'']+') | ForEach-Object { $_.Value } | Sort-Object -Unique) | Should -Be @('https://github.com/$owner_repo', 'https://learn.microsoft.com/powershell/scripting/install/installing-powershell')
        $script:Code | Should -Match 'owner_repo="gitplots/HaltLaunch"'
    }
    It 'asks before it downloads the archive, on the terminal, and no terminal is a no' {
        $ask = $script:Code.IndexOf('ask "Download and unpack')
        $get = $script:Code.IndexOf('fetch "$tar_url"')
        $ask | Should -BeGreaterThan 0
        $get | Should -BeGreaterThan $ask
        $script:Code | Should -Match 'read -r answer </dev/tty'
        $script:Text | Should -Match 'There is no terminal to ask on, so the answer is no\.'
    }
    It 'checks the SHA-256 before it unpacks, and checks the archive''s paths' {
        $check = $script:Code.IndexOf('if [ "$actual" != "$expected" ]')
        $unpack = $script:Code.IndexOf('tar -xzf')
        $check | Should -BeGreaterThan 0
        $unpack | Should -BeGreaterThan $check
        $script:Code.IndexOf('holds something outside') | Should -BeLessThan $unpack
        $script:Code | Should -Match "path with '\.\.' in it"
    }
    It 'with --dry-run it stops before the question' {
        $script:Code.IndexOf('Dry run: nothing was downloaded') | Should -BeLessThan $script:Code.IndexOf('ask "Download and unpack')
    }
    It 'the README shows the two-line and the one-line command and says plainly what the one-liner does' {
        $readme = Get-Content -LiteralPath (Join-Path $script:Root 'README.md') -Raw
        $readme | Should -Match 'curl -fsSLO https://raw\.githubusercontent\.com/gitplots/HaltLaunch/main/install\.sh'
        $readme | Should -Match 'curl -fsSL https://raw\.githubusercontent\.com/gitplots/HaltLaunch/main/install\.sh \| sh'
        $readme | Should -Match 'never with `sudo`'
        $readme | Should -Match 'runs a script straight from the internet without you seeing it first'
        $readme | Should -Match 'have not been run on a Mac yet'
        (Get-Content -LiteralPath (Join-Path $script:Root (Join-Path 'docs' (Join-Path 'reference' 'install.md'))) -Raw) | Should -Match '(?m)^## On Linux and macOS'
    }
}
