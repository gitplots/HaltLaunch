BeforeAll {
    $script:ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:CmdPath = Join-Path $script:ProjectRoot 'Start HaltLaunch.cmd'
    $script:ZipTool = Join-Path $script:ProjectRoot 'tools\New-HaltLaunchZip.ps1'
    . $script:ZipTool

    function Test-Marked {
        param([string]$Path)
        [bool](Get-Item -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)
    }

    function Write-Mark {
        param([string]$Path)
        Set-Content -LiteralPath $Path -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
    }

    # Can this file system hold a Zone.Identifier stream at all?
    $script:StreamsWork = $false
    if ([IO.Path]::DirectorySeparatorChar -eq '\') {
        $probe = Join-Path $TestDrive 'stream-probe.txt'
        Set-Content -LiteralPath $probe -Value 'x'
        Write-Mark -Path $probe
        $script:StreamsWork = Test-Marked -Path $probe
    }
}

Describe 'Start HaltLaunch.cmd' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Text = Get-Content -LiteralPath $script:CmdPath -Raw
        $script:Lines = @(Get-Content -LiteralPath $script:CmdPath)
    }

    It 'is plain ASCII with Windows line endings' {
        $bytes = [System.IO.File]::ReadAllBytes($script:CmdPath)
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        $text = [System.Text.Encoding]::ASCII.GetString($bytes)
        ([regex]::Matches($text, "(?<!`r)`n")).Count | Should -Be 0
    }

    It 'starts with four comment lines that say what it does' {
        $script:Lines[0..3] | ForEach-Object { $_ | Should -Match '^@?rem ' }
        $head = $script:Lines[0..3] -join ' '
        $head | Should -Match '(?i)downloaded'
        $head | Should -Match 'HaltLaunch, app, setup'
        $head | Should -Match 'RemoteSigned'
        $head | Should -Match '(?i)policy'
    }

    It 'has the four steps in order' {
        # The two messages are at the bottom, reached by goto; the steps themselves run in this order.
        $markers = @(
            'set "HALTLAUNCH_ROOT=%~dp0"',
            'if not exist "%~dp0HaltLaunch\HaltLaunch.psd1" goto missing',
            'set "PSModulePath="',
            'Unblock-File',
            '-File "%~dp0setup\Start-HaltLaunchSetup.ps1"',
            'if errorlevel 1 goto failed',
            ':missing',
            'Extract the ZIP first',
            ':failed',
            'HaltLaunch could not start'
        )
        $at = -1
        foreach ($marker in $markers) {
            $index = $script:Text.IndexOf($marker, [System.StringComparison]::Ordinal)
            $index | Should -BeGreaterThan $at -Because "'$marker' must come after the one before it"
            $at = $index
        }
        $script:Text | Should -Match 'exit /b 1'
        $script:Text | Should -Match '(?m)^pause'
    }

    It 'says the two messages in plain words' {
        $script:Text | Should -Match 'Extract the ZIP first \(right-click, Extract All\), then double-click this file in the extracted folder\.'
        $script:Text | Should -Match 'HaltLaunch could not start\. If this PC is managed by an organisation, its script rules may forbid it\.'
    }

    It 'never bypasses the policy, changes it, elevates or touches the machine registry' {
        $script:Text | Should -Not -Match '(?i)Bypass|Unrestricted|Set-ExecutionPolicy|-Verb\s+RunAs|runas|HKLM:|Invoke-Expression'
        $code = ($script:Lines | Where-Object { $_ -notmatch '^@?rem ' }) -join "`n"
        $flags = @([regex]::Matches($code, '(?i)-ExecutionPolicy\s+(\S+)'))
        $flags.Count | Should -Be 2
        foreach ($flag in $flags) { $flag.Groups[1].Value | Should -Be 'RemoteSigned' }
    }

    It 'passes the folder through an environment variable, never in the command text' {
        $unblock = $script:Lines | Where-Object { $_ -match 'Unblock-File' }
        @($unblock).Count | Should -Be 1
        $unblock | Should -Not -Match '%~dp0|%HALTLAUNCH_ROOT%'
        $unblock | Should -Match '\$env:HALTLAUNCH_ROOT'
    }

    It 'only unmarks the four named folders, never the folder it sits in' {
        $unblock = $script:Lines | Where-Object { $_ -match 'Unblock-File' }
        $unblock | Should -Match "'HaltLaunch','app','setup','docs'"
        # Every path it reaches is a named folder joined to the root, never the root itself.
        $unblock | Should -Match 'Join-Path \$env:HALTLAUNCH_ROOT \$f'
        $unblock | Should -Not -Match 'Get-ChildItem -LiteralPath \$env:HALTLAUNCH_ROOT'
    }

    It 'runs the setup with the same flag, from the folder the file is in' {
        $setup = $script:Lines | Where-Object { $_ -match 'Start-HaltLaunchSetup\.ps1' -and $_ -match '-File' }
        @($setup).Count | Should -Be 1
        $setup | Should -Match '-NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0setup\\Start-HaltLaunchSetup\.ps1"'
    }

    Context 'the unblock command, run in this window against a test folder' {
        BeforeAll {
            $line = $script:Lines | Where-Object { $_ -match 'Unblock-File' }
            $script:Unblock = [regex]::Match($line, '-Command "(.*)"\s*$').Groups[1].Value

            function Invoke-UnblockStep {
                param([string]$Root)
                $before = $env:HALTLAUNCH_ROOT
                try {
                    $env:HALTLAUNCH_ROOT = $Root
                    & ([scriptblock]::Create($script:Unblock))
                }
                finally {
                    if ($null -eq $before) { Remove-Item -LiteralPath Env:\HALTLAUNCH_ROOT -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_ROOT = $before }
                }
            }

            function Write-MarkedTree {
                param([string]$Root)
                $inside = @('HaltLaunch\a.ps1', 'HaltLaunch\Private\b.ps1', 'app\c.ps1', 'setup\d.ps1', 'docs\addons\e.md')
                $outside = @('Start HaltLaunch.cmd', 'other\f.ps1', 'tools\g.ps1', 'download.zip', 'docs2\h.md')
                foreach ($relative in @($inside) + @($outside)) {
                    $path = Join-Path $Root $relative
                    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force
                    Set-Content -LiteralPath $path -Value 'x'
                    Write-Mark -Path $path
                }
                [pscustomobject]@{ Inside = $inside; Outside = $outside }
            }
        }

        It 'was taken from the file' {
            $script:Unblock | Should -Match '^foreach \(\$f in'
        }

        It 'clears the mark inside the four folders and nowhere else' {
            if (-not $script:StreamsWork) { Set-ItResult -Skipped -Because 'this test drive cannot hold a Zone.Identifier stream'; return }
            $root = Join-Path $TestDrive 'plain'
            $tree = Write-MarkedTree -Root $root
            Invoke-UnblockStep -Root ($root + '\')
            foreach ($relative in $tree.Inside) { Test-Marked (Join-Path $root $relative) | Should -BeFalse -Because "$relative is inside" }
            foreach ($relative in $tree.Outside) { Test-Marked (Join-Path $root $relative) | Should -BeTrue -Because "$relative is outside" }
        }

        It 'copes with a folder name that has spaces, &, quotes, % and brackets' {
            if (-not $script:StreamsWork) { Set-ItResult -Skipped -Because 'this test drive cannot hold a Zone.Identifier stream'; return }
            $root = Join-Path $TestDrive "my & 'odd' %PATH% (1) `$x"
            $tree = Write-MarkedTree -Root $root
            Invoke-UnblockStep -Root ($root + '\')
            foreach ($relative in $tree.Inside) { Test-Marked (Join-Path $root $relative) | Should -BeFalse -Because "$relative is inside" }
            foreach ($relative in $tree.Outside) { Test-Marked (Join-Path $root $relative) | Should -BeTrue -Because "$relative is outside" }
        }

        It 'skips a named folder that is not there' {
            $root = Join-Path $TestDrive 'partial'
            $null = New-Item -ItemType Directory -Path (Join-Path $root 'app') -Force
            Set-Content -LiteralPath (Join-Path $root 'app\x.ps1') -Value 'x'
            { Invoke-UnblockStep -Root ($root + '\') } | Should -Not -Throw
        }
    }
}

Describe 'tools\New-HaltLaunchZip.ps1' {
    It 'does nothing but define functions when it is loaded with a dot' {
        Test-Path -LiteralPath (Join-Path $script:ProjectRoot 'dist\zip-staging') | Should -BeFalse
        (Get-Command Get-HLZipFileList).CommandType | Should -Be 'Function'
        $text = Get-Content -LiteralPath $script:ZipTool -Raw
        $text | Should -Not -Match '(?i)-Verb\s+RunAs|Invoke-Expression|Set-ExecutionPolicy|Bypass'
    }

    It 'lists the program, the app, the setup, the add-on and reference pages, the README and the .cmd' {
        $relative = @(Get-HLZipFileList -SourceRoot $script:ProjectRoot | ForEach-Object { $_.Relative })
        $relative | Should -Contain 'Start HaltLaunch.cmd'
        $relative | Should -Contain 'Open HaltLaunch.cmd'
        $relative | Should -Contain 'README.md'
        $relative | Should -Contain 'LICENSE'
        $relative | Should -Contain 'NOTICE'
        $relative | Should -Contain 'THIRD-PARTY-NOTICES.md'
        $relative | Should -Contain 'HaltLaunch\HaltLaunch.psd1'
        $relative | Should -Contain 'app\Start-HaltLaunchApp.ps1'
        @($relative | Where-Object { $_ -notmatch '^(HaltLaunch|app|setup|docs\\addons|docs\\reference)\\' -and $_ -notin @('docs\glossary.md', 'README.md', 'LICENSE', 'NOTICE', 'THIRD-PARTY-NOTICES.md', 'SECURITY.md', 'THREAT_MODEL.md', 'CONTRIBUTING.md', 'Start HaltLaunch.cmd', 'Open HaltLaunch.cmd') }).Count | Should -Be 0
        @($relative | Where-Object { $_ -match '(^|\\)(\.git|dist|tests|tools|reports|\.superpowers|superpowers)(\\|$)' }).Count | Should -Be 0
        @($relative | Group-Object | Where-Object Count -gt 1).Count | Should -Be 0
    }

    It 'lists the same files as the ISO tool, apart from README-VM.txt' {
        $iso = Join-Path $script:ProjectRoot 'tools\New-HaltLaunchIso.ps1'
        $isoList = & { . $iso; @(Get-HLIsoFileList -SourceRoot $script:ProjectRoot | ForEach-Object { $_.Relative }) | Where-Object { $_ -ne 'README-VM.txt' } }
        $zipList = @(Get-HLZipFileList -SourceRoot $script:ProjectRoot | ForEach-Object { $_.Relative })
        ($isoList | Sort-Object) -join '|' | Should -Be (($zipList | Sort-Object) -join '|')
    }

    It 'writes a ZIP with the files at its top level and no accepted-findings list' {
        $out = Join-Path $TestDrive 'out\HaltLaunch-test.zip'
        $files = @(Get-HLZipFileList -SourceRoot $script:ProjectRoot)
        New-HLZipArchive -Files $files -OutFile $out -Confirm:$false
        Test-Path -LiteralPath $out | Should -BeTrue
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($out)
        try {
            $names = @($zip.Entries | ForEach-Object { $_.FullName })
            $names.Count | Should -Be $files.Count
            $names | Should -Contain 'Start HaltLaunch.cmd'
            $names | Should -Contain 'Open HaltLaunch.cmd'
            $names | Should -Contain 'HaltLaunch/HaltLaunch.psd1'
            @($names | Where-Object { $_ -match '\\' }).Count | Should -Be 0
            $zip.GetEntry('HaltLaunch/Data/accepted-findings.json') | Should -BeNullOrEmpty
        }
        finally { $zip.Dispose() }
    }

    It 'with -WhatIf writes nothing' {
        $out = Join-Path $TestDrive 'whatif\HaltLaunch-test.zip'
        $null = & $script:ZipTool -OutFile $out -WhatIf
        Test-Path -LiteralPath $out | Should -BeFalse
    }
}
