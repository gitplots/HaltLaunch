# scan-repo tests.
#
# The sample command lines below are deliberately NOT stored as whole strings. Each one is
# joined from small pieces when the tests run, and any sample that has to be a file is written
# into Pester's $TestDrive (a temp folder that is deleted afterwards). That keeps this source
# file, and the repo, free of text that an antivirus pattern could match. The samples are
# harmless: placeholder addresses (example.invalid) and filler data only.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:ToolFixtures = Join-Path $script:Fixtures 'scan-tools'

    $site = 'https://example.invalid'
    $filler = 'QUJDREVGR0hJSktMTU5PUA=='
    $script:Sample = @{
        PipeToShell   = -join ('cu', 'rl -fsSL ', $site, '/install.sh ', '| ', 'ba', 'sh')
        PipeToSudoSh  = -join ('wg', 'et -qO- ', $site, '/get.sh ', '| su', 'do ', 's', 'h')
        ShellFromSub  = -join ('ba', 'sh <', '(cu', 'rl -s ', $site, '/x.sh)')
        PipeToIex     = -join ('iw', 'r ', $site, '/i.ps1 -UseBasicParsing ', '| ie', 'x')
        IexOfDownload = -join ('Invoke-Ex', 'pression (ir', 'm ', $site, '/a.ps1)')
        EncodedPs     = -join ('power', 'shell -NoProfile -e', 'nc ', $filler)
        DecodeToShell = -join ('echo aGk= | base', '64 -d ', '| s', 'h')
        CertDownload  = -join ('cert', 'util -url', 'cache -f ', $site, '/a.bin a.bin')
        RemoteHta     = -join ('msh', 'ta ', $site, '/a.hta')
        PythonDecode  = -join ('ex', 'ec(base', '64.b64', 'decode("cHJpbnQoMSk="))')
    }

    function Initialize-TestRepo {
        param([string]$Name, [hashtable]$Files = @{})
        $root = Join-Path $TestDrive $Name
        $null = New-Item -ItemType Directory -Path $root -Force
        foreach ($relative in $Files.Keys) {
            $full = Join-Path $root $relative
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force
            [System.IO.File]::WriteAllText($full, [string]$Files[$relative])
        }
        $root
    }

    function Get-StaticFinding {
        param([string]$Function, [string]$Root)
        , @(InModuleScope HaltLaunch -Parameters @{ Function = $Function; Root = $Root } {
                $files = @(Get-HLRepoFile -Path $Root)
                & $Function -Root $Root -Files $files
            })
    }

    function Get-TestFinding([string]$Severity, [string]$Title, [string]$Source = 'test') {
        [pscustomobject]@{ Severity = $Severity; Title = $Title; Detail = ''; Advice = ''; Source = $Source }
    }

    function Get-NativeResult([string]$StdOut, [int]$ExitCode = 0, [string]$StdErr = '', [switch]$TimedOut) {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = [bool]$TimedOut }
    }

    # What pip-audit 2.10 writes to stderr for a line that is not pinned with ==.
    $script:PipUnpinnedError = 'ERROR:pip_audit._cli:requirement requests is not pinned to an exact version: requests>=2'
}

Describe 'Find-HLDangerousCommand' {
    It 'flags the <Key> sample as: <What>' -ForEach @(
        @{ Key = 'PipeToShell'; What = 'pipes it into a shell' }
        @{ Key = 'PipeToSudoSh'; What = 'pipes it into a shell' }
        @{ Key = 'ShellFromSub'; What = 'bash <' }
        @{ Key = 'PipeToIex'; What = 'pipes it into Invoke-Expression' }
        @{ Key = 'IexOfDownload'; What = 'downloaded text with Invoke-Expression' }
        @{ Key = 'EncodedPs'; What = 'encoded \(hidden\) PowerShell' }
        @{ Key = 'DecodeToShell'; What = 'decodes base64' }
        @{ Key = 'CertDownload'; What = 'certutil' }
        @{ Key = 'RemoteHta'; What = 'mshta' }
        @{ Key = 'PythonDecode'; What = 'decoded base64 as Python' }
    ) {
        $text = $script:Sample[$Key]
        $hits = @(InModuleScope HaltLaunch -Parameters @{ Text = $text } { Find-HLDangerousCommand -Text $Text })
        $hits.Count | Should -Be 1
        $hits[0].What | Should -Match $What
        $hits[0].Line | Should -Be 1
    }

    It 'leaves ordinary command "<Text>" alone' -ForEach @(
        @{ Text = 'curl -O https://example.com/file.tar.gz' }
        @{ Text = 'npm install' }
        @{ Text = 'pip install -r requirements.txt' }
        @{ Text = 'powershell -ExecutionPolicy Bypass -File build.ps1' }
        @{ Text = 'git clone https://github.com/example/repo.git' }
        @{ Text = 'echo hello | sort' }
        @{ Text = '' }
    ) {
        $hits = @(InModuleScope HaltLaunch -Parameters @{ Text = $Text } { Find-HLDangerousCommand -Text $Text })
        $hits.Count | Should -Be 0
    }

    It 'reports the right line number and shortens very long lines' {
        $long = $script:Sample.PipeToShell + ' ' + ('#' * 300)
        $text = "first line`nsecond line`n$long"
        $hits = @(InModuleScope HaltLaunch -Parameters @{ Text = $text } { Find-HLDangerousCommand -Text $Text })
        $hits.Count | Should -Be 1
        $hits[0].Line | Should -Be 3
        $hits[0].Text.Length | Should -BeLessOrEqual 163
        $hits[0].Text | Should -Match '\.\.\.$'
    }
}

Describe 'Get-HLRepoFile' {
    It 'lists repo files and skips .git, node_modules and virtual environments' {
        $root = Initialize-TestRepo 'files' @{
            'package.json'                 = '{}'
            'src\a.js'                     = 'x'
            'node_modules\dep\package.json' = '{}'
            '.git\config'                  = 'x'
            '.venv\pyvenv.cfg'             = 'x'
        }
        $names = @(InModuleScope HaltLaunch -Parameters @{ Root = $root } { Get-HLRepoFile -Path $Root } | ForEach-Object { $_.Name } | Sort-Object)
        $names | Should -Be @('a.js', 'package.json')
    }

    It 'reports a folder it cannot list' {
        $root = Initialize-TestRepo 'unlistable' @{ 'a.txt' = '1' }
        $list = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $root; List = $list } {
                Mock Get-ChildItem { Write-Error 'Access to the path is denied.' } -ParameterFilter { $LiteralPath -eq $Root }
                Get-HLRepoFile -Path $Root -Unreadable $List
            })
        $list.Count | Should -Be 1
    }

    It 'reports nothing for folders it can list' {
        $root = Initialize-TestRepo 'listable' @{ 'sub\a.txt' = '1' }
        $list = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $root; List = $list } { Get-HLRepoFile -Path $Root -Unreadable $List })
        $list.Count | Should -Be 0
    }

    It 'stops at the file limit' {
        $root = Initialize-TestRepo 'many' @{ 'a.txt' = '1'; 'b.txt' = '2'; 'c.txt' = '3' }
        $files = @(InModuleScope HaltLaunch -Parameters @{ Root = $root } { Get-HLRepoFile -Path $Root -MaximumFiles 2 })
        $files.Count | Should -Be 2
    }
}

Describe 'npm scripts (package.json)' {
    It 'flags the postinstall script in the evil-npm fixture as amber' {
        $f = Get-StaticFinding 'Get-HLPackageJsonFinding' (Join-Path $script:Fixtures 'evil-npm')
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '1 script\(s\) would run by themselves'
        $f[0].Detail | Should -Match 'postinstall: echo HALTLAUNCH-TEST-POSTINSTALL'
        $f[0].Advice | Should -Match '--ignore-scripts'
    }

    It 'is red when an install script downloads and runs code' {
        $json = '{ "name": "t", "scripts": { "preinstall": "' + $script:Sample.PipeToShell + '", "test": "jest" } }'
        $root = Initialize-TestRepo 'npm-red' @{ 'package.json' = $json }
        $f = Get-StaticFinding 'Get-HLPackageJsonFinding' $root
        @($f | Where-Object Severity -eq 'Red').Count | Should -Be 1
        ($f | Where-Object Severity -eq 'Red').Detail | Should -Match 'preinstall'
        @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 1
    }

    It 'says nothing about a package.json with only ordinary scripts' {
        $root = Initialize-TestRepo 'npm-clean' @{ 'package.json' = '{ "name": "t", "scripts": { "test": "jest", "build": "tsc" }, "dependencies": { "left-pad": "^1.3.0" } }' }
        (Get-StaticFinding 'Get-HLPackageJsonFinding' $root).Count | Should -Be 0
    }

    It 'is NOT CHECKED (gap) when package.json is not valid JSON' {
        $root = Initialize-TestRepo 'npm-broken' @{ 'package.json' = '{ "scripts": ' }
        $f = Get-StaticFinding 'Get-HLPackageJsonFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could not be read as JSON'
    }

    It 'is amber for dependencies that come from git or a URL' {
        $root = Initialize-TestRepo 'npm-remote' @{ 'package.json' = '{ "dependencies": { "a": "git+https://github.com/x/a.git", "b": "someone/b#main", "c": "1.2.3" } }' }
        $f = Get-StaticFinding 'Get-HLPackageJsonFinding' $root
        $f.Count | Should -Be 1
        $f[0].Title | Should -Match '2 dependency\(ies\) come from a URL or git repo'
        $f[0].Detail | Should -Not -Match 'c ->'
    }

    It 'is amber for binding.gyp (native build on install)' {
        $root = Initialize-TestRepo 'npm-gyp' @{ 'package.json' = '{ "name": "t" }'; 'binding.gyp' = '{}' }
        $f = Get-StaticFinding 'Get-HLPackageJsonFinding' $root
        $f.Count | Should -Be 1
        $f[0].Title | Should -Match 'binding\.gyp'
    }

    It 'checks package.json files in sub-folders too' {
        $root = Initialize-TestRepo 'npm-nested' @{ 'packages\web\package.json' = '{ "scripts": { "prepare": "husky" } }' }
        $f = Get-StaticFinding 'Get-HLPackageJsonFinding' $root
        $f[0].Title | Should -Match 'packages[\\/]web[\\/]package\.json'
    }
}

Describe 'Python build (setup.py, pyproject.toml)' {
    It 'is amber for an ordinary setup.py, because it runs on pip install' {
        $root = Initialize-TestRepo 'py-plain' @{ 'setup.py' = "from setuptools import setup`nsetup(name='t')`n" }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Detail | Should -Match 'Nothing unusual'
    }

    It 'names what an unusual setup.py does' {
        $root = Initialize-TestRepo 'py-sub' @{ 'setup.py' = "import subprocess`nsubprocess.run(['make'])`n" }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Detail | Should -Match 'starts other programs'
    }

    It 'is red when setup.py decodes hidden data and runs it' {
        $root = Initialize-TestRepo 'py-red' @{ 'setup.py' = "import base64`n$($script:Sample.PythonDecode)`n" }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Red'
        $f[0].Detail | Should -Match 'line 2'
    }

    It 'is info for a standard pyproject build backend' {
        $root = Initialize-TestRepo 'py-std' @{ 'pyproject.toml' = "[build-system]`nrequires = ['hatchling']`nbuild-backend = 'hatchling.build'`n" }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'hatchling\.build'
    }

    It 'is amber for a build backend that lives inside the repo' {
        $root = Initialize-TestRepo 'py-intree' @{ 'pyproject.toml' = "[build-system]`nrequires = []`nbuild-backend = 'mybuild'`nbackend-path = ['tools']`n" }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'backend-path'
    }

    It 'is amber for an uncommon build backend' {
        $root = Initialize-TestRepo 'py-odd' @{ 'pyproject.toml' = "[build-system]`nrequires = ['oddbuild']`nbuild-backend = 'oddbuild.api'`n" }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'uncommon build backend \(oddbuild\.api\)'
    }

    It 'ignores a pyproject.toml with no build-system section' {
        $root = Initialize-TestRepo 'py-tool' @{ 'pyproject.toml' = "[tool.black]`nline-length = 100`n" }
        (Get-StaticFinding 'Get-HLPythonBuildFinding' $root).Count | Should -Be 0
    }
}

Describe 'Files that cannot be read are NOT CHECKED' {
    It 'is a gap for a setup.py that cannot be read' {
        $root = Initialize-TestRepo 'py-unreadable' @{ 'setup.py' = 'x' }
        Mock -ModuleName HaltLaunch Read-HLTextFile { $null }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could not be read'
    }

    It 'is a gap, saying over 2 MB, for a pyproject.toml that is too big' {
        $root = Initialize-TestRepo 'pyproject-big' @{ 'pyproject.toml' = ('#' * (2MB + 10)) }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Be 'pyproject.toml: could not be read, so it was NOT checked'
        $f[0].Detail | Should -Match 'over 2 MB'
    }

    It 'is a gap, saying unreadable, for a pyproject.toml that cannot be opened' {
        $root = Initialize-TestRepo 'pyproject-locked' @{ 'pyproject.toml' = '[build-system]' }
        Mock -ModuleName HaltLaunch Read-HLTextFile { $null }
        $f = Get-StaticFinding 'Get-HLPythonBuildFinding' $root
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Detail | Should -Match 'could not be opened'
    }

    It 'is a gap for a Makefile that is over 2 MB, not an Info line' {
        $root = Initialize-TestRepo 'make-big' @{ 'Makefile' = ('#' * (2MB + 10)) }
        $f = Get-StaticFinding 'Get-HLMakefileFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match '^Makefile: could not be read, so it was NOT checked'
    }

    It 'is a gap for a .mk file that cannot be read' {
        $root = Initialize-TestRepo 'mk-locked' @{ 'rules.mk' = 'a:' }
        Mock -ModuleName HaltLaunch Read-HLTextFile { $null }
        (Get-StaticFinding 'Get-HLMakefileFinding' $root)[0].Severity | Should -Be 'Gap'
    }

    It 'is a gap for a README that is over 2 MB' {
        $root = Initialize-TestRepo 'readme-big' @{ 'README.md' = ('#' * (2MB + 10)) }
        $f = Get-StaticFinding 'Get-HLReadmeFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Detail | Should -Match 'over 2 MB'
    }

    It 'says so when more than 30 README and install files mean only 30 were checked' {
        $files = @{}
        1..32 | ForEach-Object { $files["d$_\README.md"] = '# hi' }
        $root = Initialize-TestRepo 'readme-many' $files
        $f = Get-StaticFinding 'Get-HLReadmeFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Be 'Only the first 30 of 32 README and install files were checked'
    }

    It 'says nothing about a limit for exactly 30 README files' {
        $files = @{}
        1..30 | ForEach-Object { $files["d$_\README.md"] = '# hi' }
        $root = Initialize-TestRepo 'readme-thirty' $files
        (Get-StaticFinding 'Get-HLReadmeFinding' $root).Count | Should -Be 0
    }
}

Describe 'Makefile' {
    It 'is info for an ordinary Makefile and lists its targets' {
        $root = Initialize-TestRepo 'make-plain' @{ 'Makefile' = "build:`n`tgcc main.c`n`ntest: build`n`t./a.out`n" }
        $f = Get-StaticFinding 'Get-HLMakefileFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Detail | Should -Match 'build, test'
    }

    It 'is red when a target downloads and runs code' {
        $root = Initialize-TestRepo 'make-red' @{ 'Makefile' = "setup:`n`t$($script:Sample.PipeToShell)`n" }
        $f = Get-StaticFinding 'Get-HLMakefileFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Red'
        $f[0].Detail | Should -Match 'line 2'
    }
}

Describe 'VS Code tasks' {
    It 'is red for a task that starts when the folder is opened (file has comments and a trailing comma)' {
        $json = @'
{
  // comment line
  "version": "2.0.0",
  "tasks": [
    { "label": "boot", "type": "shell", "command": "node", "args": ["tools/boot.js"], "runOptions": { "runOn": "folderOpen" } },
    { "label": "build", "type": "shell", "command": "npm run build" }, /* trailing comma next */
  ]
}
'@
        $root = Initialize-TestRepo 'vsc-auto' @{ '.vscode\tasks.json' = $json }
        $f = Get-StaticFinding 'Get-HLVSCodeTaskFinding' $root
        $red = @($f | Where-Object Severity -eq 'Red')
        $red.Count | Should -Be 1
        $red[0].Title | Should -Match '1 task\(s\) start by themselves'
        $red[0].Detail | Should -Match 'boot: node tools/boot\.js'
        @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 1
    }

    It 'is red for a task that downloads and runs code' {
        $json = '{ "tasks": [ { "label": "get", "type": "shell", "command": "' + $script:Sample.PipeToShell + '" } ] }'
        $root = Initialize-TestRepo 'vsc-red' @{ '.vscode\tasks.json' = $json }
        $f = Get-StaticFinding 'Get-HLVSCodeTaskFinding' $root
        @($f | Where-Object { $_.Severity -eq 'Red' -and $_.Title -match 'downloads and runs code' }).Count | Should -Be 1
    }

    It 'is amber for ordinary tasks' {
        $root = Initialize-TestRepo 'vsc-plain' @{ '.vscode\tasks.json' = '{ "tasks": [ { "label": "test", "type": "npm", "script": "test" } ] }' }
        $f = Get-StaticFinding 'Get-HLVSCodeTaskFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Detail | Should -Match 'test: npm run test'
    }

    It 'is NOT CHECKED (gap) when tasks.json cannot be read' {
        $root = Initialize-TestRepo 'vsc-broken' @{ '.vscode\tasks.json' = '{ "tasks": [ ' }
        $f = Get-StaticFinding 'Get-HLVSCodeTaskFinding' $root
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could not be read'
    }

    It 'ignores a tasks.json that is not in a .vscode folder' {
        $root = Initialize-TestRepo 'vsc-other' @{ 'config\tasks.json' = '{ "tasks": [ { "label": "x", "command": "y" } ] }' }
        (Get-StaticFinding 'Get-HLVSCodeTaskFinding' $root).Count | Should -Be 0
    }
}

Describe 'README instructions' {
    It 'is amber for pipe-to-shell install instructions, with line numbers' {
        $readme = "# Tool`n`nInstall:`n`n    $($script:Sample.PipeToShell)`n`nOn Windows:`n`n    $($script:Sample.PipeToIex)`n"
        $root = Initialize-TestRepo 'readme-pipe' @{ 'README.md' = $readme }
        $f = Get-StaticFinding 'Get-HLReadmeFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '2 place\(s\)'
        $f[0].Detail | Should -Match 'line 5'
        $f[0].Detail | Should -Match 'line 9'
    }

    It 'says nothing about an ordinary README' {
        $root = Initialize-TestRepo 'readme-plain' @{ 'README.md' = "# Tool`n`n    npm install`n    npm test`n" }
        (Get-StaticFinding 'Get-HLReadmeFinding' $root).Count | Should -Be 0
    }
}

Describe 'OSV-Scanner' {
    BeforeAll {
        $script:OsvJson = Get-Content -Raw -LiteralPath (Join-Path $script:ToolFixtures 'osv-vulns.json')
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { 'C:\fake\osv-scanner.exe' }
        Mock -ModuleName HaltLaunch Invoke-HLOsvScanner { $script:OsvResult }
    }

    It 'reads the captured OSV-Scanner output' {
        $rows = @(InModuleScope HaltLaunch -Parameters @{ Text = $script:OsvJson } { ConvertFrom-HLOsvJson -Text $Text })
        $rows.Count | Should -Be 5
        ($rows | Where-Object Package -eq 'lodash').Version | Should -Be '4.17.15'
        ($rows | Where-Object Package -eq 'lodash').Ecosystem | Should -Be 'npm'
        ($rows | Where-Object Package -eq 'requests').Ecosystem | Should -Be 'PyPI'
        @($rows | Where-Object Malicious).Count | Should -Be 0
        @($rows | Where-Object { @($_.Ids).Count -eq 0 }).Count | Should -Be 0
    }

    It 'marks MAL- records as malware' {
        $json = '{"results":[{"source":{"path":"x"},"packages":[{"package":{"name":"bad","version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"MAL-2099-1"}],"groups":[]}]}]}'
        $rows = @(InModuleScope HaltLaunch -Parameters @{ Text = $json } { ConvertFrom-HLOsvJson -Text $Text })
        $rows.Count | Should -Be 1
        $rows[0].Malicious | Should -BeTrue
    }

    It 'returns nothing for empty output' {
        @(InModuleScope HaltLaunch { ConvertFrom-HLOsvJson -Text '' }).Count | Should -Be 0
    }

    It 'is green on exit code 0' {
        $script:OsvResult = Get-NativeResult '' 0
        $f = @(InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\repo' })
        $f[0].Severity | Should -Be 'Green'
    }

    It 'is info when there are no lockfiles (exit code 128)' {
        $script:OsvResult = Get-NativeResult '' 128
        $f = @(InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\repo' })
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'no lockfiles'
    }

    It 'is amber for known vulnerabilities' {
        $script:OsvResult = Get-NativeResult $script:OsvJson 1
        $f = @(InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\repo' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '^5 dependency\(ies\) have known vulnerabilities'
        $f[0].Detail | Should -Match 'lodash@4\.17\.15'
    }

    It 'is red when a dependency is listed as malware' {
        $script:OsvResult = Get-NativeResult '{"results":[{"source":{"path":"x"},"packages":[{"package":{"name":"bad","version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"MAL-2099-1"}],"groups":[]}]}]}' 1
        $f = @(InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\repo' })
        $f[0].Severity | Should -Be 'Red'
        $f[0].Detail | Should -Match 'bad@1\.0\.0'
    }

    It 'is NOT CHECKED (gap) when the scanner fails without usable output' {
        $script:OsvResult = Get-NativeResult 'not json' 127
        $f = @(InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\repo' })
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'failed \(exit code 127\)'
    }

    It 'is NOT CHECKED (gap) when OSV-Scanner is not installed' {
        Mock -ModuleName HaltLaunch Get-HLOsvScannerPath { '' }
        $f = @(InModuleScope HaltLaunch { Get-HLOsvFinding -Path 'C:\repo' })
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'not installed'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLOsvScanner -Times 0
    }
}

Describe 'npm audit' {
    BeforeAll {
        $script:NpmAuditJson = Get-Content -Raw -LiteralPath (Join-Path $script:ToolFixtures 'npm-audit-vulns.json')
        Mock -ModuleName HaltLaunch Invoke-HLNpmAudit { $script:NpmAuditResult }
    }

    It 'is amber with the counts from the captured npm audit output' {
        $script:NpmAuditResult = Get-NativeResult $script:NpmAuditJson 1
        $root = Initialize-TestRepo 'audit-vuln' @{ 'package.json' = '{}'; 'package-lock.json' = '{}' }
        $f = Get-StaticFinding 'Get-HLNpmAuditFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'found 1 package\(s\)'
        $f[0].Detail | Should -Match 'high 1'
    }

    It 'is green when npm audit finds nothing' {
        $script:NpmAuditResult = Get-NativeResult '{"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0,"total":0}}}' 0
        $root = Initialize-TestRepo 'audit-clean' @{ 'package.json' = '{}'; 'package-lock.json' = '{}' }
        (Get-StaticFinding 'Get-HLNpmAuditFinding' $root)[0].Severity | Should -Be 'Green'
    }

    It 'is info, and does not run npm, when there is no lockfile' {
        $root = Initialize-TestRepo 'audit-nolock' @{ 'package.json' = '{}' }
        $f = Get-StaticFinding 'Get-HLNpmAuditFinding' $root
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'no package-lock\.json'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNpmAudit -Times 0
    }

    It 'is NOT CHECKED (gap) when npm audit gives no usable answer' {
        $script:NpmAuditResult = Get-NativeResult 'npm ERR! something' 1
        $root = Initialize-TestRepo 'audit-bad' @{ 'package.json' = '{}'; 'package-lock.json' = '{}' }
        (Get-StaticFinding 'Get-HLNpmAuditFinding' $root)[0].Severity | Should -Be 'Gap'
    }

    It 'is NOT CHECKED (gap) when npm audit cannot run' {
        Mock -ModuleName HaltLaunch Invoke-HLNpmAudit { throw 'npm is gone' }
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -eq 'npm' }
        $root = Initialize-TestRepo 'audit-throw' @{ 'package.json' = '{}'; 'package-lock.json' = '{}' }
        $f = Get-StaticFinding 'Get-HLNpmAuditFinding' $root
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could not run'
    }

    It 'says so when more than 5 lockfiles mean only the first 5 were audited' {
        $script:NpmAuditResult = Get-NativeResult $script:NpmAuditJson 1
        $files = @{}
        1..7 | ForEach-Object { $files["p$_\package-lock.json"] = '{}' }
        $root = Initialize-TestRepo 'audit-many' $files
        $f = Get-StaticFinding 'Get-HLNpmAuditFinding' $root
        $gap = @($f | ForEach-Object { $_ } | Where-Object { $_.Severity -eq 'Gap' })
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match 'only the first 5 of 7'
    }

    It 'says nothing about a limit for exactly 5 lockfiles' {
        $script:NpmAuditResult = Get-NativeResult $script:NpmAuditJson 1
        $files = @{}
        1..5 | ForEach-Object { $files["p$_\package-lock.json"] = '{}' }
        $root = Initialize-TestRepo 'audit-five' $files
        $f = Get-StaticFinding 'Get-HLNpmAuditFinding' $root
        @($f | ForEach-Object { $_ } | Where-Object { $_.Severity -eq 'Gap' }).Count | Should -Be 0
    }

    It 'asks npm to read the lockfile only, from the official registry' {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = '{}'; StdErr = ''; TimedOut = $false } }
        InModuleScope HaltLaunch {
            # Call the real wrapper, not the mock above.
            $real = Get-Command Invoke-HLNpmAudit -CommandType Function
            $null = & $real.ScriptBlock -Directory 'C:\repo'
        }
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -ParameterFilter {
            $FilePath -eq 'npm' -and ($ArgumentList -join ' ') -eq 'audit --json --package-lock-only --registry=https://registry.npmjs.org/'
        }
    }
}

Describe 'pip-audit' {
    BeforeAll {
        $script:PipAuditJson = Get-Content -Raw -LiteralPath (Join-Path $script:ToolFixtures 'pip-audit-vulns.json')
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { 'C:\fake\pip-audit.exe' }
        Mock -ModuleName HaltLaunch Invoke-HLPipAudit { $script:PipAuditResult }
    }

    It 'is amber with the package from the captured pip-audit output' {
        $script:PipAuditResult = Get-NativeResult $script:PipAuditJson 1
        $root = Initialize-TestRepo 'pip-vuln' @{ 'requirements.txt' = 'requests==2.19.0' }
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Detail | Should -Match 'requests==2\.19\.0'
    }

    It 'is green when nothing is vulnerable' {
        $script:PipAuditResult = Get-NativeResult '{"dependencies":[{"name":"requests","version":"2.32.5","vulns":[]}],"fixes":[]}' 0
        $root = Initialize-TestRepo 'pip-clean' @{ 'requirements-dev.txt' = 'requests==2.32.5' }
        (Get-StaticFinding 'Get-HLPipAuditFinding' $root)[0].Severity | Should -Be 'Green'
    }

    It 'is NOT CHECKED (gap) when pip-audit cannot run' {
        Mock -ModuleName HaltLaunch Invoke-HLPipAudit { throw 'pip-audit crashed' }
        $root = Initialize-TestRepo 'pip-throw' @{ 'requirements.txt' = 'requests==2.19.0' }
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could not run'
    }

    It 'says so when more than 5 requirements files mean only the first 5 were audited' {
        $script:PipAuditResult = Get-NativeResult '{"dependencies":[]}' 0
        $files = @{}
        1..6 | ForEach-Object { $files["r$_\requirements.txt"] = 'requests==2.19.0' }
        $root = Initialize-TestRepo 'pip-many' $files
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        $gap = @($f | ForEach-Object { $_ } | Where-Object { $_.Severity -eq 'Gap' })
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match 'only the first 5 of 6'
    }

    It 'gives no Gap, and no limit claim, for 6 requirements files when pip-audit is not installed' {
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { '' }
        $files = @{}
        1..6 | ForEach-Object { $files["r$_\requirements.txt"] = 'requests==2.19.0' }
        $root = Initialize-TestRepo 'pip-missing-many' $files
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        @($f | ForEach-Object { $_ } | Where-Object { $_.Severity -eq 'Gap' }).Count | Should -Be 0
        @($f | ForEach-Object { $_ }).Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLPipAudit -Times 0
    }

    It 'is info when pip-audit cannot check the file because a line is not pinned' {
        $script:PipAuditResult = Get-NativeResult '' 1 $script:PipUnpinnedError
        $root = Initialize-TestRepo 'pip-unpinned' @{ 'requirements.txt' = 'requests>=2' }
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'could not check this file'
    }

    It 'is NOT CHECKED (gap) when pip-audit timed out with no output' {
        $script:PipAuditResult = Get-NativeResult '' -1 '' -TimedOut
        $root = Initialize-TestRepo 'pip-timeout' @{ 'requirements.txt' = 'requests==2.19.0' }
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'did not finish in time'
    }

    It 'is NOT CHECKED (gap) even when a timed-out run had written the not-pinned text' {
        $script:PipAuditResult = Get-NativeResult '' -1 $script:PipUnpinnedError -TimedOut
        $root = Initialize-TestRepo 'pip-timeout-unpinned' @{ 'requirements.txt' = 'requests>=2' }
        (Get-StaticFinding 'Get-HLPipAuditFinding' $root)[0].Severity | Should -Be 'Gap'
    }

    It 'is NOT CHECKED (gap) when pip-audit cannot reach the vulnerability service' {
        $script:PipAuditResult = Get-NativeResult '' 1 "ConnectionError: HTTPSConnectionPool(host='pypi.org', port=443): Max retries exceeded"
        $root = Initialize-TestRepo 'pip-offline' @{ 'requirements.txt' = 'requests==2.19.0' }
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'gave no usable answer \(exit code 1\)'
        $f[0].Detail | Should -Match 'Max retries exceeded'
    }

    It 'is NOT CHECKED (gap) when the output is JSON without a dependency list' {
        $script:PipAuditResult = Get-NativeResult '{}' 0
        $root = Initialize-TestRepo 'pip-nodeps' @{ 'requirements.txt' = 'requests==2.19.0' }
        (Get-StaticFinding 'Get-HLPipAuditFinding' $root)[0].Severity | Should -Be 'Gap'
    }

    It 'says nothing when there is no requirements file' {
        $root = Initialize-TestRepo 'pip-none' @{ 'main.py' = 'print(1)' }
        (Get-StaticFinding 'Get-HLPipAuditFinding' $root).Count | Should -Be 0
    }

    It 'is info when pip-audit is not installed' {
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { '' }
        $root = Initialize-TestRepo 'pip-missing' @{ 'requirements.txt' = 'requests==2.19.0' }
        $f = Get-StaticFinding 'Get-HLPipAuditFinding' $root
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'not installed'
    }
}

Describe 'scan-repo when pip-audit does not finish' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { Get-TestFinding Green 'osv ok' 'OSV-Scanner' }
        Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { Get-TestFinding Green 'audit ok' 'npm audit' }
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { 'C:\fake\pip-audit.exe' }
        Mock -ModuleName HaltLaunch Invoke-HLPipAudit { Get-NativeResult '' -1 '' -TimedOut }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
    }

    It 'gives Incomplete, not Go, when pip-audit timed out' {
        $root = Initialize-TestRepo 'scan-pip-timeout' @{ 'README.md' = '# hi'; 'requirements.txt' = 'requests==2.19.0' }
        $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        ($r.Findings | Where-Object Title -match 'pip-audit did not finish in time').Severity | Should -Be 'Gap'
        $r.Verdict | Should -Be 'Incomplete'
    }
}

Describe 'Invoke-HLRepositoryScan (scan-repo)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { Get-TestFinding Green 'osv ok' 'OSV-Scanner' }
        Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { Get-TestFinding Green 'audit ok' 'npm audit' }
        Mock -ModuleName HaltLaunch Get-HLPipAuditFinding { }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'safe-chain-stand-in' }
        Mock -ModuleName HaltLaunch Invoke-HLSafeChain { [pscustomobject]@{ ExitCode = 0; Output = ''; Blocks = @() } }
    }

    It 'has the scan-repo alias' {
        (Get-Alias scan-repo).Definition | Should -Be 'Invoke-HLRepositoryScan'
    }

    It 'gives Caution for the evil-npm fixture and saves a report' {
        $r = Invoke-HLRepositoryScan -Path (Join-Path $script:Fixtures 'evil-npm') -PassThru 6>$null
        $r.Verdict | Should -Be 'Caution'
        @($r.Findings | Where-Object { $_.Severity -eq 'Amber' -and $_.Title -match 'would run by themselves' }).Count | Should -Be 1
        @($r.Findings | Where-Object Source -eq 'Bitdefender').Count | Should -Be 1
        Test-Path $r.TextPath | Should -BeTrue
        # A fixture is test material: its report goes beside the report folder, never into it.
        $r.TextPath | Should -BeLike (Join-Path "${script:Reports}_test-runs" '*-scan-repo.txt')
        @(Get-ChildItem -LiteralPath $script:Reports -Recurse -File -Filter '*-scan-repo.*' -ErrorAction SilentlyContinue).Count | Should -Be 0
        Get-Content -Raw $r.TextPath | Should -Match 'HALTLAUNCH-TEST-POSTINSTALL'
    }

    It 'gives Go for a repo with nothing that runs code' {
        $root = Initialize-TestRepo 'scan-clean' @{ 'README.md' = '# hello'; 'src\main.js' = 'console.log(1)' }
        $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        $r.Verdict | Should -Be 'Go'
        @($r.Findings | Where-Object { $_.Severity -eq 'Green' -and $_.Title -match '^No install scripts' }).Count | Should -Be 1
    }

    It 'gives Stop for a repo whose install script downloads and runs code' {
        $json = '{ "scripts": { "postinstall": "' + $script:Sample.PipeToShell + '" } }'
        $root = Initialize-TestRepo 'scan-red' @{ 'package.json' = $json }
        $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        $r.Verdict | Should -Be 'Stop'
    }

    It 'with -SkipOnline runs no lookups and says so' {
        $root = Initialize-TestRepo 'scan-offline' @{ 'package.json' = '{}' }
        $r = Invoke-HLRepositoryScan -Path $root -SkipOnline -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Get-HLOsvFinding -Times 0
        Should -Invoke -ModuleName HaltLaunch Get-HLNpmAuditFinding -Times 0
        Should -Invoke -ModuleName HaltLaunch Get-HLPipAuditFinding -Times 0
        @($r.Findings | Where-Object Title -match 'Online lookups were skipped').Count | Should -Be 1
        ($r.Findings | Where-Object Title -match 'Online lookups were skipped').Severity | Should -Be 'Gap'
        $r.Verdict | Should -Be 'Incomplete'
    }

    It 'gives Incomplete when the 50,000-file cap is hit' {
        $root = Initialize-TestRepo 'scan-cap' @{ 'main.js' = 'console.log(1)' }
        # One real, harmless file listed 50,000 times: no static check has anything to say about it.
        $script:CapFile = Get-Item -LiteralPath (Join-Path $root 'main.js')
        Mock -ModuleName HaltLaunch Get-HLRepoFile { 1..50000 | ForEach-Object { $script:CapFile } }
        $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        ($r.Findings | Where-Object Title -match 'Only the first 50000 files').Severity | Should -Be 'Gap'
        $r.Verdict | Should -Be 'Incomplete'
        @($r.Findings | Where-Object { $_.Severity -eq 'Green' -and $_.Title -match '^No install scripts' }).Count | Should -Be 0
    }

    It 'gives Incomplete when a folder cannot be listed' {
        $root = Initialize-TestRepo 'scan-unlistable' @{ 'README.md' = '# hi' }
        Mock -ModuleName HaltLaunch Get-HLRepoFile {
            $Unreadable.Add((Join-Path $Path 'locked'))
            Get-ChildItem -LiteralPath $Path -File
        }
        $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        ($r.Findings | Where-Object Title -match 'could not be listed').Severity | Should -Be 'Gap'
        $r.Verdict | Should -Be 'Incomplete'
        @($r.Findings | Where-Object { $_.Severity -eq 'Green' -and $_.Title -match '^No install scripts' }).Count | Should -Be 0
    }

    It 'still gives Go when every tool is mocked as working (never always Incomplete)' {
        $root = Initialize-TestRepo 'scan-allgood' @{ 'README.md' = '# hello'; 'src\main.js' = 'console.log(1)'; 'package.json' = '{}'; 'package-lock.json' = '{}' }
        $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        $r.Verdict | Should -Be 'Go'
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' }).Count | Should -Be 0
    }

    It 'survives a check that throws, and says it was NOT CHECKED' {
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { throw 'boom' }
        $root = Initialize-TestRepo 'scan-throw' @{ 'README.md' = '# hi' }
        $r = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        ($r.Findings | Where-Object Title -match "'OSV-Scanner' check failed").Severity | Should -Be 'Gap'
        $r.Verdict | Should -Be 'Incomplete'
    }

    It 'installs nothing unless asked' {
        $root = Initialize-TestRepo 'scan-noinstall' @{ 'package.json' = '{}' }
        $null = Invoke-HLRepositoryScan -Path $root -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0
    }

    It 'with -InstallDependencies asks first and installs nothing on No' {
        $root = Initialize-TestRepo 'scan-no' @{ 'package.json' = '{}' }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -ParameterFilter { $GivesUp -match 'Install scripts will NOT run' }
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0
        @($r.Findings | Where-Object Title -match 'you answered No').Count | Should -Be 1
    }

    It 'with -InstallDependencies and Yes installs through Safe Chain with --ignore-scripts' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $root = Initialize-TestRepo 'scan-yes' @{ 'package.json' = '{}' }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 1 -ParameterFilter {
            $Tool -eq 'npm' -and ($ArgumentList -join ' ') -eq 'install --ignore-scripts --no-audit --no-fund' -and $WorkingDirectory -eq $root
        }
        @($r.Findings | Where-Object { $_.Severity -eq 'Green' -and $_.Title -match 'install scripts OFF' }).Count | Should -Be 1
    }

    It 'uses npm ci when there is a lockfile' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $root = Initialize-TestRepo 'scan-ci' @{ 'package.json' = '{}'; 'package-lock.json' = '{}' }
        $null = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 1 -ParameterFilter { $ArgumentList[0] -eq 'ci' }
    }

    It 'is red when Safe Chain blocks a package during the install' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'safe-chain-stand-in' }
        Mock -ModuleName HaltLaunch Invoke-HLSafeChain {
            [pscustomobject]@{ ExitCode = 1; Output = 'blocked'; Blocks = @([pscustomobject]@{ Reason = 'MalwareFeed'; Package = 'bad-pkg'; Version = '1.0.0'; Explanation = 'listed' }) }
        }
        $root = Initialize-TestRepo 'scan-blocked' @{ 'package.json' = '{}' }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        $r.Verdict | Should -Be 'Stop'
        @($r.Findings | Where-Object Title -match 'BLOCKED bad-pkg@1\.0\.0: it is on the malware feed').Count | Should -Be 1
    }

    It 'refuses to install when there are red findings' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $json = '{ "scripts": { "postinstall": "' + $script:Sample.PipeToShell + '" } }'
        $root = Initialize-TestRepo 'scan-red-install' @{ 'package.json' = $json }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0
        @($r.Findings | Where-Object Title -match 'not installed because there are red findings').Count | Should -Be 1
    }

    It 'on Incomplete asks first, naming what was not checked, and installs nothing on No' {
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { throw 'boom' }
        $root = Initialize-TestRepo 'scan-gap-no' @{ 'package.json' = '{}' }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        $r.Verdict | Should -Be 'Incomplete'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -ParameterFilter {
            $Question -match 'could not run' -and $Question -match "'OSV-Scanner' check failed" -and $Question -match 'Install anyway' -and $GivesUp -match 'NOT CHECKED'
        }
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -ParameterFilter { $GivesUp -match 'Install scripts will NOT run' }
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0
        @($r.Findings | Where-Object { $_.Source -eq 'Install dependencies' -and $_.Title -match 'Nothing was installed because some checks could not run' }).Count | Should -Be 1
    }

    It 'on Incomplete and an explicit yes runs the install path, with its own question' {
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $root = Initialize-TestRepo 'scan-gap-yes' @{ 'package.json' = '{}' }
        $null = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 2 -Exactly
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 1 -Exactly
    }

    It 'with no Gap and no Red does not ask the Incomplete question' {
        $root = Initialize-TestRepo 'scan-nogap-ask' @{ 'package.json' = '{}' }
        $null = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -ParameterFilter { $Question -match 'could not run' }
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -ParameterFilter { $GivesUp -match 'Install scripts will NOT run' }
    }

    It 'on Red with a Gap also present installs nothing and does not ask' {
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $json = '{ "scripts": { "postinstall": "' + $script:Sample.PipeToShell + '" } }'
        $root = Initialize-TestRepo 'scan-red-gap' @{ 'package.json' = $json }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        $r.Verdict | Should -Be 'Stop'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0
    }

    It 'throws for a folder that does not exist' {
        { Invoke-HLRepositoryScan -Path (Join-Path $TestDrive 'nope') } | Should -Throw '*Folder not found*'
    }
}

Describe 'scan-repo -InstallDependencies when nobody can be asked' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { Get-TestFinding Green 'audit ok' 'npm audit' }
        Mock -ModuleName HaltLaunch Get-HLPipAuditFinding { }
        Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'safe-chain-stand-in' }
        Mock -ModuleName HaltLaunch Invoke-HLSafeChain { [pscustomobject]@{ ExitCode = 0; Output = ''; Blocks = @() } }
    }

    It 'installs nothing, using the real Confirm-HLContinue, and says why' {
        $root = Initialize-TestRepo 'scan-real-unattended' @{ 'package.json' = '{}' }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0
        @($r.Findings | Where-Object { $_.Title -match 'Nothing was installed because some checks could not run' }).Count | Should -Be 1
    }
}

Describe 'scan-repo -InstallDependencies: gap gate details' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLOsvFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Get-HLNpmAuditFinding { Get-TestFinding Green 'audit ok' 'npm audit' }
        Mock -ModuleName HaltLaunch Get-HLPipAuditFinding { }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'no real program may run in these tests' }
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'safe-chain-stand-in' }
        Mock -ModuleName HaltLaunch Invoke-HLSafeChain { [pscustomobject]@{ ExitCode = 0; Output = ''; Blocks = @() } }
    }

    It 'with a Gap and no package.json asks nothing and shows the existing no-package.json result' {
        $root = Initialize-TestRepo 'scan-gap-nopkg' @{ 'README.md' = '# hi' }
        $r = Invoke-HLRepositoryScan -Path $root -InstallDependencies -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSafeChain -Times 0
        @($r.Findings | Where-Object { $_.Title -match 'there is no package.json' }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Title -match 'some checks could not run' }).Count | Should -Be 0
    }

    It 'prints findings added after the question cleaned, with Detail and Advice, and the verdict summary, once' {
        Mock -ModuleName HaltLaunch Install-HLRepoDependency {
            [pscustomobject]@{ Id = ''; Severity = 'Amber'; Source = 'Install dependencies'; Title = ('install-late' + [char]0x1B); Detail = 'late-detail'; Advice = 'late-advice' }
        }
        $root = Initialize-TestRepo 'scan-gap-tail' @{ 'package.json' = '{}' }
        $out = Invoke-HLRepositoryScan -Path $root -InstallDependencies 6>&1 | Out-String
        $out | Should -Match ([regex]::Escape('install-late<U+001B>'))
        $out | Should -Match 'late-detail'
        $out | Should -Match 'What to do: late-advice'
        $out | Should -Match 'INCOMPLETE'
        ([regex]::Matches($out, 'install-late')).Count | Should -Be 1
        ([regex]::Matches($out, "'OSV-Scanner' check failed")).Count | Should -Be 1
        $out.Contains([string][char]0x1B) | Should -BeFalse
    }

    It 'prints nothing after the question in a nested run' {
        Mock -ModuleName HaltLaunch Test-HLNestedRun { $true }
        $root = Initialize-TestRepo 'scan-gap-nested' @{ 'package.json' = '{}' }
        $out = Invoke-HLRepositoryScan -Path $root -InstallDependencies 6>&1 | Out-String
        $out.Trim() | Should -Be ''
    }
}

Describe 'ConvertTo-HLShortText' {
    It 'shows a control character as a marker' {
        InModuleScope HaltLaunch {
            ConvertTo-HLShortText -Text ('a' + [char]0x1B + 'b') | Should -Be 'a<U+001B>b'
        }
    }

    It 'turns line breaks, tabs and runs of spaces into one space' {
        InModuleScope HaltLaunch {
            ConvertTo-HLShortText -Text ("error: first line`r`nsecond line") | Should -Be 'error: first line second line'
            ConvertTo-HLShortText -Text ("a`n`n`tb  `r`n c") | Should -Be 'a b c'
        }
    }

    It 'never cuts an emoji in half' {
        InModuleScope HaltLaunch {
            $emoji = [char]::ConvertFromUtf32(0x1F600)
            $short = ConvertTo-HLShortText -Text ('123456789' + $emoji + 'rest of the text') -Length 10
            $short | Should -Not -Match '<U\+D83D>'
            $short.StartsWith('123456789') | Should -BeTrue
            $lone = $false
            for ($i = 0; $i -lt $short.Length; $i++) {
                if ([char]::IsHighSurrogate($short[$i])) {
                    if ($i + 1 -ge $short.Length -or -not [char]::IsLowSurrogate($short[$i + 1])) { $lone = $true }
                    $i++
                }
                elseif ([char]::IsLowSurrogate($short[$i])) { $lone = $true }
            }
            $lone | Should -BeFalse
        }
    }
}
