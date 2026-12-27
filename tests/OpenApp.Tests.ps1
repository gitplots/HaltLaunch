BeforeAll {
    $script:ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
    $script:CmdPath = Join-Path $script:ProjectRoot 'Open HaltLaunch.cmd'
}

Describe 'Open HaltLaunch.cmd' {
    BeforeAll {
        $script:Text = Get-Content -LiteralPath $script:CmdPath -Raw
        $script:Lines = @(Get-Content -LiteralPath $script:CmdPath)
        $script:Code = @($script:Lines | Where-Object { $_ -notmatch '^@?rem ' })
    }

    It 'has Windows line endings, so cmd.exe reads its labels' {
        ([regex]::Matches($script:Text, "(?<!`r)`n")).Count | Should -Be 0
        ([regex]::Matches($script:Text, "`r`n")).Count | Should -BeGreaterThan 5
    }

    It 'says at the top, in plain words, what it does and what it does not do' {
        $head = ($script:Lines | Where-Object { $_ -match '^@rem ' }) -join "`n"
        $head | Should -Match 'opens the HaltLaunch app'
        $head | Should -Match 'installs nothing and changes nothing'
        $head | Should -Match 'for that window only'
        $head | Should -Match 'Start HaltLaunch\.cmd'
    }

    It 'opens the app from the folder the file is in, with the same flags as the Desktop icon' {
        $open = @($script:Code | Where-Object { $_ -match 'Start-HaltLaunchApp\.ps1' -and $_ -match '-File' })
        $open.Count | Should -Be 1
        $open[0] | Should -Match '^"%SystemRoot%\\System32\\WindowsPowerShell\\v1\.0\\powershell\.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0app\\Start-HaltLaunchApp\.ps1"$'
    }

    It 'keeps its window visible, so a refusal can be read' {
        $script:Code -join "`n" | Should -Not -Match '(?i)-WindowStyle|start\s+"'
    }

    It 'never bypasses the policy, changes it, elevates, unmarks files or touches the machine registry' {
        $script:Text | Should -Not -Match '(?i)Bypass|Unrestricted|Set-ExecutionPolicy|-Verb\s+RunAs|runas|HKLM:|Invoke-Expression|Unblock-File|-Command|-EncodedCommand'
        $flags = @([regex]::Matches(($script:Code -join "`n"), '(?i)-ExecutionPolicy\s+(\S+)'))
        $flags.Count | Should -Be 1
        $flags[0].Groups[1].Value | Should -Be 'RemoteSigned'
    }

    It 'checks for the app first, then opens it, then says so when it could not' {
        $markers = @(
            '@echo off'
            'if not exist "%~dp0app\Start-HaltLaunchApp.ps1" goto missing'
            'set "PSModulePath="'
            'This window closes when you close HaltLaunch.'
            '-File "%~dp0app\Start-HaltLaunchApp.ps1"'
            'if errorlevel 1 goto failed'
            'exit /b 0'
            ':missing'
            ':failed'
        )
        $at = -1
        foreach ($marker in $markers) {
            $index = $script:Text.IndexOf($marker, [System.StringComparison]::Ordinal)
            $index | Should -BeGreaterThan $at -Because "'$marker' must come after the one before it"
            $at = $index
        }
        ([regex]::Matches($script:Text, '(?m)^pause')).Count | Should -Be 2
        ([regex]::Matches($script:Text, 'exit /b 1')).Count | Should -Be 2
    }

    It 'says the two messages in plain words, and points at the first start' {
        $script:Text | Should -Match 'The HaltLaunch app is not in this folder\. Extract the whole ZIP first \(right-click, Extract All\), then double-click this file in the extracted folder\.'
        $script:Text | Should -Match 'HaltLaunch did not open\. If you have not yet double-clicked "Start HaltLaunch\.cmd" in this folder, do that first\.'
        $script:Text | Should -Match 'If this PC is managed by an organisation, its script rules may forbid it\.'
    }

    It 'holds nothing about one person or one PC' {
        $script:Text | Should -Not -Match '(?i)C:\\Users\\|%USERPROFILE%|%USERNAME%|%COMPUTERNAME%'
    }
}

Describe 'Open HaltLaunch.cmd, run for real with a stand-in for the app' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    BeforeAll {
        $script:Folder = Join-Path $TestDrive 'with app'
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Folder 'app') -Force
        Copy-Item -LiteralPath $script:CmdPath -Destination (Join-Path $script:Folder 'Open HaltLaunch.cmd')
        $script:Seen = Join-Path $script:Folder 'seen.txt'
        # The stand-in writes down the module folders it was given and ends with the code in code.txt.
        Set-Content -LiteralPath (Join-Path $script:Folder 'app\Start-HaltLaunchApp.ps1') -Value @'
$here = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Content -LiteralPath (Join-Path $here 'seen.txt') -Value $env:PSModulePath
exit [int](Get-Content -LiteralPath (Join-Path $here 'code.txt'))
'@

        function Invoke-OpenCmd {
            param([int]$Code)
            Set-Content -LiteralPath (Join-Path $script:Folder 'code.txt') -Value $Code
            $before = $env:PSModulePath
            try {
                # What a PowerShell 7 window hands down: a module folder Windows PowerShell must not use.
                $env:PSModulePath = (Join-Path $TestDrive 'modules-of-another-powershell') + ';' + $before
                $out = '' | & "$env:SystemRoot\System32\cmd.exe" /d /c "`"$(Join-Path $script:Folder 'Open HaltLaunch.cmd')`"" 2>&1
                [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($out -join "`n") }
            }
            finally { $env:PSModulePath = $before }
        }
    }

    It 'opens the app with Windows PowerShell''s own module folders, whatever window it was started from' {
        $result = Invoke-OpenCmd -Code 0
        $result.Code | Should -Be 0
        $result.Text | Should -Match 'This window closes when you close HaltLaunch'
        $result.Text | Should -Not -Match 'did not open'
        $seen = Get-Content -LiteralPath $script:Seen -Raw
        $seen | Should -Not -Match 'modules-of-another-powershell'
        $seen | Should -Match '(?i)WindowsPowerShell\\v1\.0\\Modules'
    }

    It 'says so and ends with 1 when the app ends with an error' {
        $result = Invoke-OpenCmd -Code 1
        $result.Code | Should -Be 1
        $result.Text | Should -Match 'HaltLaunch did not open'
    }

    It 'leaves the module folders of the window it was started from as they were' {
        $before = $env:PSModulePath
        $null = Invoke-OpenCmd -Code 0
        $env:PSModulePath | Should -Be $before
    }
}

Describe 'Open HaltLaunch.cmd, run for real in a folder without the app' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'says the app is missing, starts nothing and ends with 1' {
        $folder = Join-Path $TestDrive 'no app here'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $copy = Join-Path $folder 'Open HaltLaunch.cmd'
        Copy-Item -LiteralPath $script:CmdPath -Destination $copy
        # "pause" reads the empty input and goes on.
        $out = '' | & "$env:SystemRoot\System32\cmd.exe" /d /c "`"$copy`"" 2>&1
        $LASTEXITCODE | Should -Be 1
        ($out -join "`n") | Should -Match 'The HaltLaunch app is not in this folder'
        ($out -join "`n") | Should -Not -Match 'This window closes'
    }
}
