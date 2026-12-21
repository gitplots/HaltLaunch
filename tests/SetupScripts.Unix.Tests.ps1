# setup\Install-Prerequisites.ps1 on Linux and macOS. Only the script's functions are loaded, and
# every place they reach the computer (the download, npm, python, chmod, the question) is a
# stand-in. Nothing is downloaded, installed or removed.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:PrereqPath = Join-Path $script:Root (Join-Path 'setup' 'Install-Prerequisites.ps1')
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:PrereqPath, [ref]$tokens, [ref]$errors)
    $functions = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
    $script:FunctionFile = Join-Path $TestDrive 'prereq-functions.ps1'
    Set-Content -LiteralPath $script:FunctionFile -Value (@($functions | ForEach-Object { $_.Extent.Text }) -join "`n`n") -Encoding UTF8
    . $script:FunctionFile
    $script:Pins = Get-Content -Raw -LiteralPath (Join-Path $script:Root (Join-Path 'HaltLaunch' (Join-Path 'Data' 'prerequisites.json'))) | ConvertFrom-Json
}

Describe 'The recorded OSV-Scanner release' {
    It 'names the maker''s own release, the pinned version, and one fingerprint for each system and processor' {
        $release = $script:Pins.osvScanner.release
        $release.url | Should -Be 'https://github.com/google/osv-scanner/releases/download/v{version}/{file}'
        @($release.sha256.PSObject.Properties.Name | Sort-Object) | Should -Be @('osv-scanner_darwin_amd64', 'osv-scanner_darwin_arm64', 'osv-scanner_linux_amd64', 'osv-scanner_linux_arm64')
        foreach ($p in $release.sha256.PSObject.Properties) { $p.Value | Should -MatchExactly '^[0-9a-f]{64}$' }
        @($release.sha256.PSObject.Properties.Value | Sort-Object -Unique).Count | Should -Be 4
    }
}

Describe 'Install-OsvScanner on Linux and macOS' {
    BeforeEach {
        Mock Test-OnWindows { $false }
        $script:Target = Join-Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 'osv-scanner'
        Mock Get-OsvScannerFile { $script:Target }
        Mock Get-OsvScannerAsset { 'osv-scanner_linux_amd64' }
        Mock Add-ProgramMode { }
        Mock Invoke-Winget { throw 'winget must not be used here' }
        $script:Body = 'the program'
        Mock Save-OsvScannerDownload { Set-Content -LiteralPath $OutFile -Value $script:Body -NoNewline }
        # Pins whose recorded fingerprint is the fingerprint of the stand-in download.
        $file = Join-Path $TestDrive "body-$([guid]::NewGuid().ToString('N'))"
        Set-Content -LiteralPath $file -Value 'the program' -NoNewline
        $script:TestPins = [pscustomobject]@{ osvScanner = [pscustomobject]@{ version = '9.8.7'; release = [pscustomobject]@{
                    url = 'https://example.invalid/v{version}/{file}'; sha256 = [pscustomobject]@{ 'osv-scanner_linux_amd64' = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() } } } }
    }

    It 'shows where it comes from and its fingerprint, downloads the pinned file, checks it, and only then puts it in place' {
        $out = Install-OsvScanner -Pins $script:TestPins -Confirm:$false 6>&1 3>&1 | Out-String
        $out | Should -Match 'from\s+https://example\.invalid/v9\.8\.7/osv-scanner_linux_amd64'
        $out | Should -Match 'SHA-256\s+[0-9a-f]{64}'
        $out | Should -Match 'the fingerprint matched'
        Test-Path -LiteralPath $script:Target -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath "$script:Target.download" | Should -BeFalse
        Should -Invoke Save-OsvScannerDownload -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://example.invalid/v9.8.7/osv-scanner_linux_amd64' }
        Should -Invoke Add-ProgramMode -Times 1 -Exactly
    }
    It 'installs nothing, and deletes the download, when the fingerprint is not the recorded one' {
        $script:Body = 'something else'
        $out = Install-OsvScanner -Pins $script:TestPins -Confirm:$false 6>&1 3>&1 | Out-String
        $out | Should -Match 'does not have the recorded fingerprint'
        $out | Should -Match 'nothing was installed'
        Test-Path -LiteralPath $script:Target | Should -BeFalse
        Test-Path -LiteralPath "$script:Target.download" | Should -BeFalse
        Should -Invoke Add-ProgramMode -Times 0 -Exactly
    }
    It 'leaves an older copy in place when the new download fails the check' {
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Target) -Force
        Set-Content -LiteralPath $script:Target -Value 'older copy' -NoNewline
        $script:Body = 'something else'
        $null = Install-OsvScanner -Pins $script:TestPins -Confirm:$false 6>&1 3>&1
        Get-Content -LiteralPath $script:Target -Raw | Should -Be 'older copy'
    }
    It 'installs nothing when the download itself fails' {
        Mock Save-OsvScannerDownload { throw 'no network' }
        $out = Install-OsvScanner -Pins $script:TestPins -Confirm:$false 6>&1 3>&1 | Out-String
        $out | Should -Match 'OSV-Scanner was not installed: no network'
        Test-Path -LiteralPath $script:Target | Should -BeFalse
    }
    It 'downloads nothing with -WhatIf' {
        $null = Install-OsvScanner -Pins $script:TestPins -WhatIf 6>&1 3>&1
        Should -Invoke Save-OsvScannerDownload -Times 0 -Exactly
        Test-Path -LiteralPath $script:Target | Should -BeFalse
    }
    It 'downloads nothing for a file HaltLaunch has no fingerprint for' {
        Mock Get-OsvScannerAsset { 'osv-scanner_linux_riscv64' }
        $out = Install-OsvScanner -Pins $script:TestPins -Confirm:$false 6>&1 3>&1 | Out-String
        $out | Should -Match 'no recorded fingerprint for osv-scanner_linux_riscv64'
        Should -Invoke Save-OsvScannerDownload -Times 0 -Exactly
    }
    It 'the real pins give the real address' {
        Mock Save-OsvScannerDownload { throw 'stop here' }
        $out = Install-OsvScanner -Pins $script:Pins -Confirm:$false 6>&1 3>&1 | Out-String
        $out | Should -Match ([regex]::Escape("https://github.com/google/osv-scanner/releases/download/v$($script:Pins.osvScanner.version)/osv-scanner_linux_amd64"))
    }
}

Describe 'The other installs on Linux and macOS' {
    BeforeEach {
        Mock Test-OnWindows { $false }
        Mock Test-Cooldown { $true }
        $script:Calls = New-Object System.Collections.Generic.List[string]
        Mock Invoke-Npm { $script:Calls.Add("npm $($Arguments -join ' ')"); $global:LASTEXITCODE = 0 }
        Mock Invoke-Python { $script:Calls.Add("python $($Arguments -join ' ')") }
    }

    It 'Safe Chain is the same pinned npm install, without install scripts' {
        Mock Test-ToolOnPath { $true }
        $null = Install-SafeChain -Pins $script:Pins -Confirm:$false 6>&1 3>&1
        $script:Calls | Should -Be @("npm install -g $($script:Pins.safeChain.package)@$($script:Pins.safeChain.version) --ignore-scripts")
    }
    It 'when npm may not write to its folder, it says how to give npm a folder of your own, and never says sudo is the way' {
        Mock Test-ToolOnPath { $true }
        Mock Invoke-Npm { $global:LASTEXITCODE = 243 }
        $out = Install-SafeChain -Pins $script:Pins -Confirm:$false 6>&1 3>&1 | Out-String
        $out | Should -Match 'do not use sudo'
        $out | Should -Match 'npm config set prefix'
    }
    It 'the Python tools look for python3, and say so in plain words when it is missing' {
        Mock Test-ToolOnPath { $Name -ne 'python3' }
        $rows = @([pscustomobject]@{ Item = 'pip-audit'; Pinned = '1.2.3' })
        $out = Install-PythonTool -Row $rows -Venv (Join-Path $TestDrive 'venv-none') -Confirm:$false 6>&1 3>&1 | Out-String
        $out | Should -Match 'Python \(python3\) is not on this computer'
        $script:Calls.Count | Should -Be 0
    }
    It 'says which package is missing when Python cannot make its private folder' {
        Mock Test-ToolOnPath { $true }
        $rows = @([pscustomobject]@{ Item = 'pip-audit'; Pinned = '1.2.3' })
        $venv = Join-Path $TestDrive 'venv-fails'
        $out = Install-PythonTool -Row $rows -Venv $venv -Confirm:$false 6>&1 3>&1 | Out-String
        $script:Calls | Should -Be @("python -m venv $venv")
        $out | Should -Match 'sudo apt-get install python3-venv'
    }
}

Describe 'Removal needs no Windows folder on Linux and macOS' {
    BeforeEach {
        Mock Test-OnWindows { $false }
        $script:SavedProfile = $env:USERPROFILE
        $env:USERPROFILE = $null
    }
    AfterEach { $env:USERPROFILE = $script:SavedProfile }

    It 'looks for Safe Chain''s line in the start-up files of PowerShell, bash, zsh and fish' {
        $files = @(Get-SafeChainShellFile)
        @($files | Where-Object { -not $_ }).Count | Should -Be 0
        ($files -join "`n") | Should -Match '\.bashrc'
        ($files -join "`n") | Should -Match '\.zshrc'
        ($files -join "`n") | Should -Match 'config\.fish'
    }
    It 'lists what it would remove without stopping (it stopped here on a real Linux run)' {
        Mock Get-InstalledSafeChainVersion { '' }
        Mock Get-InstalledOsvScannerVersion { '' }
        { Test-SafeChainShellLine } | Should -Not -Throw
        { Get-SafeChainLeftover } | Should -Not -Throw
        $out = Invoke-RemoveFlow -Pins $script:Pins -Only SafeChain, OsvScanner, PythonTools -Venv (Join-Path $TestDrive 'no-venv') -DataRoot $TestDrive -WhatIf 6>&1 3>&1 | Out-String
        $out | Should -Match 'HaltLaunch: remove'
    }
}

Describe 'Removing OSV-Scanner on Linux and macOS' {
    BeforeEach {
        Mock Test-OnWindows { $false }
        Mock Invoke-Winget { throw 'winget must not be used here' }
        Mock Set-AddonOff { }
        $script:Target = Join-Path (Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))) 'osv-scanner'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Target) -Force
        Set-Content -LiteralPath $script:Target -Value 'x'
        Mock Get-OsvScannerFile { $script:Target }
        Mock Get-InstalledOsvScannerVersion { '9.8.7' }
    }

    It 'says which file it will delete, and deletes only that file after a yes' {
        Mock Confirm-Removal { $true }
        $out = Invoke-RemoveFlow -Pins $script:Pins -Only OsvScanner -Venv (Join-Path $TestDrive 'v') -DataRoot $TestDrive 6>&1 3>&1 | Out-String
        $out | Should -Match ([regex]::Escape("delete the file $script:Target"))
        $out | Should -Match 'a copy you installed yourself somewhere else is left alone'
        Test-Path -LiteralPath $script:Target | Should -BeFalse
        Test-Path -LiteralPath (Split-Path -Parent $script:Target) | Should -BeTrue
    }
    It 'deletes nothing after a no' {
        Mock Confirm-Removal { $false }
        $null = Invoke-RemoveFlow -Pins $script:Pins -Only OsvScanner -Venv (Join-Path $TestDrive 'v') -DataRoot $TestDrive 6>&1 3>&1
        Test-Path -LiteralPath $script:Target | Should -BeTrue
    }
}

Describe 'A question that cannot be asked is a no' {
    It 'no setup script goes on after a question without either stopping on every error or catching the failed question' {
        $setup = Join-Path $script:Root 'setup'
        $bad = foreach ($file in Get-ChildItem -LiteralPath $setup -Recurse -File -Filter *.ps1) {
            $text = Get-Content -LiteralPath $file.FullName -Raw
            if ($text -notmatch 'if \(-not \$PSCmdlet\.ShouldProcess') { continue }
            if ($text -notmatch "(?m)^\`$ErrorActionPreference = 'Stop'") { $file.Name }
        }
        @($bad) | Should -BeNullOrEmpty -Because 'without a console the question throws, and the lines after it must not run'
    }
    It 'Install-OsvScanner downloads nothing when the question throws' {
        Mock Test-OnWindows { $false }
        Mock Get-OsvScannerFile { Join-Path $TestDrive 'never' }
        Mock Get-OsvScannerAsset { 'osv-scanner_linux_amd64' }
        Mock Save-OsvScannerDownload { }
        $text = Get-Content -LiteralPath $script:PrereqPath -Raw
        $text | Should -Match 'try \{ \$yes = \[bool\]\$PSCmdlet\.ShouldProcess\(\$target'
        $text | Should -Match "catch \{ \`$yes = \`$false; Write-Output 'The question could not be asked in this window, so nothing was downloaded\.' \}"
    }
}

Describe 'Text that PowerShell 7 reads differently' {
    It 'no text has a variable followed straight by a question mark (PowerShell 7 takes the ? into the name)' {
        # "Delete $name? (y/N)" asks about a variable called "name?" on PowerShell 7 and stops. Write "${name}?".
        $root = Split-Path -Parent $PSScriptRoot
        $files = @(foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools') { Get-ChildItem -LiteralPath (Join-Path $root $folder) -Recurse -File -Include '*.ps1', '*.psm1' }) + @(Get-Item -LiteralPath (Join-Path $root 'install.ps1'))
        $files.Count | Should -BeGreaterThan 50
        $hits = foreach ($file in $files) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            foreach ($text in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] }, $true)) {
                if ($text.Extent.Text -match '(?<!`)\$[A-Za-z_][A-Za-z0-9_]*\?') { "$($file.Name): $($text.Extent.Text)" }
            }
        }
        @($hits) | Should -Be @()
    }
    It 'the secrets script asks its removal question without that mistake' {
        $root = Split-Path -Parent $PSScriptRoot
        (Get-Content -LiteralPath (Join-Path $root (Join-Path 'setup' 'Set-HaltLaunchSecrets.ps1')) -Raw) | Should -Match 'Delete the stored \$\{secret\}\? \(y/N\)'
    }
}
