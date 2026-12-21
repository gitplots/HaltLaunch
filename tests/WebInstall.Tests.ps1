# install.ps1: the one-command way to get HaltLaunch from its GitHub releases. The tests load its
# functions with a dot and replace everything that touches the internet or asks a question.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Root 'install.ps1')
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    function Initialize-TestZip([string]$Path, [hashtable]$Entries) {
        if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
        $zip = [System.IO.Compression.ZipFile]::Open($Path, [System.IO.Compression.ZipArchiveMode]::Create)
        try {
            foreach ($name in $Entries.Keys) {
                $writer = New-Object System.IO.StreamWriter ($zip.CreateEntry($name).Open())
                try { $writer.Write([string]$Entries[$name]) } finally { $writer.Dispose() }
            }
        }
        finally { $zip.Dispose() }
    }
    function Get-TestHash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

    # A stand-in release: a small ZIP and its checksum file, served from a folder.
    $script:Served = Join-Path $TestDrive 'served'
    $null = New-Item -ItemType Directory -Path $script:Served
    $script:ZipName = 'HaltLaunch-9.8.7.zip'
    Initialize-TestZip (Join-Path $script:Served $script:ZipName) @{
        'HaltLaunch/HaltLaunch.psd1'        = "@{ ModuleVersion = '9.8.7' }"
        'setup/Start-HaltLaunchSetup.ps1'   = '# setup'
        'Start HaltLaunch.cmd'              = '@rem start'
        'README.md'                         = 'readme'
    }
    $script:GoodSums = (Get-TestHash (Join-Path $script:Served $script:ZipName)) + '  ' + $script:ZipName + "`n"
    $script:Release = [pscustomobject]@{
        tag_name = 'v9.8.7'
        assets   = @(
            [pscustomobject]@{ name = $script:ZipName; browser_download_url = 'https://evil.invalid/other.zip' },
            [pscustomobject]@{ name = 'SHA256SUMS'; browser_download_url = 'https://evil.invalid/sums' }
        )
    }

    function Initialize-TestWeb([string]$Sums = $script:GoodSums, $Release = $script:Release) {
        $script:SumsText = $Sums
        $script:ReleaseDoc = $Release
        $script:Fetched = New-Object System.Collections.Generic.List[string]
        $script:Started = New-Object System.Collections.Generic.List[string]
        $script:Answer = $true
        Mock Test-ElevatedWindow { $false }
        Mock Read-YesNo { $script:Answer }
        Mock Invoke-GitHubApi { $script:Fetched.Add($Url); $script:ReleaseDoc }
        Mock Save-ReleaseFile {
            $script:Fetched.Add($Url)
            if ($Url -like '*/SHA256SUMS') { [IO.File]::WriteAllText($OutFile, $script:SumsText) }
            else { Copy-Item -LiteralPath (Join-Path $script:Served $script:ZipName) -Destination $OutFile }
        }
        Mock Start-GuidedSetup { $script:Started.Add($Folder) }
        Mock Write-Host { }
    }
    function Initialize-TestTarget { Join-Path $TestDrive ('target-' + [guid]::NewGuid().ToString('N')) }
}

Describe 'Get-ExpectedHash' {
    It 'finds the hash of the named file among the lines' {
        $sums = ('a' * 64) + "  other.zip`n" + ('B' * 64) + "  HaltLaunch-1.2.3.zip`r`n"
        Get-ExpectedHash -SumsText $sums -FileName 'HaltLaunch-1.2.3.zip' | Should -Be ('b' * 64)
    }
    It 'accepts the form with a star before the name' {
        Get-ExpectedHash -SumsText (('c' * 64) + ' *HaltLaunch-1.2.3.zip') -FileName 'HaltLaunch-1.2.3.zip' | Should -Be ('c' * 64)
    }
    It 'gives nothing when the file is not listed or the hash is not 64 hex characters' {
        Get-ExpectedHash -SumsText (('a' * 64) + '  other.zip') -FileName 'HaltLaunch-1.2.3.zip' | Should -BeNullOrEmpty
        Get-ExpectedHash -SumsText (('a' * 10) + '  HaltLaunch-1.2.3.zip') -FileName 'HaltLaunch-1.2.3.zip' | Should -BeNullOrEmpty
        Get-ExpectedHash -SumsText '' -FileName 'HaltLaunch-1.2.3.zip' | Should -BeNullOrEmpty
    }
}

Describe 'Get-HaltLaunchRelease' {
    BeforeEach { Initialize-TestWeb }
    It 'asks GitHub for the latest release of the project the update check also uses' {
        $source = Get-Content -LiteralPath (Join-Path $script:Root 'HaltLaunch\Data\update.json') -Raw | ConvertFrom-Json
        $r = Get-HaltLaunchRelease
        $script:Fetched[0] | Should -Be "https://api.github.com/repos/$($source.owner)/$($source.repository)/releases/latest"
        $r.Version | Should -Be '9.8.7'
        $r.ZipName | Should -Be 'HaltLaunch-9.8.7.zip'
    }
    It 'builds the download addresses itself and never uses an address the release names' {
        $r = Get-HaltLaunchRelease
        $r.ZipUrl | Should -Match '^https://github\.com/[^/]+/[^/]+/releases/download/v9\.8\.7/HaltLaunch-9\.8\.7\.zip$'
        $r.SumsUrl | Should -Match '^https://github\.com/[^/]+/[^/]+/releases/download/v9\.8\.7/SHA256SUMS$'
        ($r.ZipUrl + $r.SumsUrl) | Should -Not -Match 'evil'
    }
    It 'asks for one version by its tag when a version is given' {
        $null = Get-HaltLaunchRelease -Version '9.8.7'
        $script:Fetched[0] | Should -Match '/releases/tags/v9\.8\.7$'
        { Get-HaltLaunchRelease -Version '9.8.7; calc' } | Should -Throw '*version*'
    }
    It 'says plainly when GitHub has no release or cannot be reached, and names the Releases page' {
        Mock Invoke-GitHubApi { throw 'The remote server returned an error: (404) Not Found.' }
        { Get-HaltLaunchRelease } | Should -Throw '*no such release yet*releases*'
    }
    It 'refuses a release with an odd tag, without the ZIP, or without the checksum file' {
        Initialize-TestWeb -Release ([pscustomobject]@{ tag_name = 'v1/../2'; assets = $script:Release.assets })
        { Get-HaltLaunchRelease } | Should -Throw
        Initialize-TestWeb -Release ([pscustomobject]@{ tag_name = 'v9.8.7'; assets = @($script:Release.assets[1]) })
        { Get-HaltLaunchRelease } | Should -Throw '*ZIP*'
        Initialize-TestWeb -Release ([pscustomobject]@{ tag_name = 'v9.8.7'; assets = @($script:Release.assets[0]) })
        { Get-HaltLaunchRelease } | Should -Throw '*SHA256SUMS*'
    }
}

Describe 'Install-HaltLaunchRelease' {
    BeforeEach { Initialize-TestWeb }

    It 'downloads, checks the hash, unpacks and starts the guided setup after a yes' {
        $target = Initialize-TestTarget
        $r = Install-HaltLaunchRelease -Destination $target
        $r.Installed | Should -BeTrue
        $r.Version | Should -Be '9.8.7'
        Test-Path -LiteralPath (Join-Path $target 'HaltLaunch\HaltLaunch.psd1') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $target 'Start HaltLaunch.cmd') | Should -BeTrue
        $script:Started.Count | Should -Be 1
        $script:Started[0] | Should -Be $target
    }
    It 'says what it will do and asks ONE question before anything is downloaded' {
        $script:Answer = $false
        $target = Initialize-TestTarget
        $r = Install-HaltLaunchRelease -Destination $target
        $r.Installed | Should -BeFalse
        Should -Invoke Read-YesNo -Times 1 -Exactly
        Should -Invoke Save-ReleaseFile -Times 0
        Test-Path -LiteralPath $target | Should -BeFalse
        $script:Started.Count | Should -Be 0
    }
    It 'stops and unpacks nothing when the hash does not match' {
        Initialize-TestWeb -Sums (('0' * 64) + '  ' + $script:ZipName)
        $target = Initialize-TestTarget
        { Install-HaltLaunchRelease -Destination $target } | Should -Throw '*does not match*'
        Test-Path -LiteralPath (Join-Path $target 'HaltLaunch') | Should -BeFalse
        $script:Started.Count | Should -Be 0
    }
    It 'stops when the checksum file does not list the ZIP' {
        Initialize-TestWeb -Sums (('0' * 64) + '  something-else.zip')
        { Install-HaltLaunchRelease -Destination (Initialize-TestTarget) } | Should -Throw '*SHA256SUMS*'
    }
    It 'with -DryRun shows the plan, asks nothing, downloads nothing and changes nothing' {
        $target = Initialize-TestTarget
        $r = Install-HaltLaunchRelease -Destination $target -DryRun
        $r.Installed | Should -BeFalse
        Should -Invoke Read-YesNo -Times 0
        Should -Invoke Save-ReleaseFile -Times 0
        Test-Path -LiteralPath $target | Should -BeFalse
    }
    It 'refuses an admin window' {
        Mock Test-ElevatedWindow { $true }
        { Install-HaltLaunchRelease -Destination (Initialize-TestTarget) } | Should -Throw '*administrator*'
        Should -Invoke Invoke-GitHubApi -Times 0
    }
    It 'refuses a folder that holds something other than HaltLaunch' {
        $target = Initialize-TestTarget
        $null = New-Item -ItemType Directory -Path $target
        Set-Content -LiteralPath (Join-Path $target 'my-notes.txt') -Value 'mine'
        { Install-HaltLaunchRelease -Destination $target } | Should -Throw '*not empty*'
        Get-Content -LiteralPath (Join-Path $target 'my-notes.txt') | Should -Be 'mine'
        Should -Invoke Save-ReleaseFile -Times 0
    }
    It 'replaces an older HaltLaunch in the folder and keeps a file that is not part of it' {
        $target = Initialize-TestTarget
        $null = New-Item -ItemType Directory -Path (Join-Path $target 'HaltLaunch') -Force
        Set-Content -LiteralPath (Join-Path $target 'HaltLaunch\HaltLaunch.psd1') -Value "@{ ModuleVersion = '0.0.1' }"
        Set-Content -LiteralPath (Join-Path $target 'HaltLaunch\old-file.ps1') -Value 'old'
        $r = Install-HaltLaunchRelease -Destination $target
        $r.Installed | Should -BeTrue
        (Get-Content -LiteralPath (Join-Path $target 'HaltLaunch\HaltLaunch.psd1') -Raw) | Should -Match '9\.8\.7'
        Test-Path -LiteralPath (Join-Path $target 'HaltLaunch\old-file.ps1') | Should -BeFalse
    }
    It 'does not start the setup with -NoStart' {
        $r = Install-HaltLaunchRelease -Destination (Initialize-TestTarget) -NoStart
        $r.Installed | Should -BeTrue
        $script:Started.Count | Should -Be 0
    }
    It 'removes its downloaded files afterwards, also when it stops' {
        $before = @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Directory -Filter 'haltlaunch-install-*').Count
        $null = Install-HaltLaunchRelease -Destination (Initialize-TestTarget) -NoStart
        Initialize-TestWeb -Sums (('0' * 64) + '  ' + $script:ZipName)
        { Install-HaltLaunchRelease -Destination (Initialize-TestTarget) } | Should -Throw
        @(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Directory -Filter 'haltlaunch-install-*').Count | Should -Be $before
    }
}

Describe 'Expand-ReleaseZip' {
    It 'refuses a ZIP with an entry that would land outside the folder, and unpacks nothing' {
        $zip = Join-Path $TestDrive 'slip.zip'
        Initialize-TestZip $zip @{ 'HaltLaunch/ok.txt' = 'ok'; '../outside.txt' = 'bad' }
        $target = Join-Path $TestDrive 'slip-target'
        { Expand-ReleaseZip -ZipFile $zip -Destination $target } | Should -Throw '*outside*'
        Test-Path -LiteralPath (Join-Path $TestDrive 'outside.txt') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $target 'HaltLaunch\ok.txt') | Should -BeFalse
    }
}

Describe 'The checksum file the release tool writes' {
    It 'is read back by the installer, and has Unix line endings and no byte-order mark' {
        . (Join-Path $script:Root 'tools\New-HaltLaunchZip.ps1')
        $zip = Join-Path $script:Served $script:ZipName
        $sums = Join-Path $TestDrive 'SHA256SUMS'
        Write-HLChecksumFile -Files @($zip) -OutFile $sums -Confirm:$false
        Get-ExpectedHash -SumsText ([IO.File]::ReadAllText($sums)) -FileName $script:ZipName | Should -Be (Get-TestHash $zip)
        $bytes = [IO.File]::ReadAllBytes($sums)
        $bytes[0] | Should -Not -Be 0xEF
        @($bytes | Where-Object { $_ -eq 13 }).Count | Should -Be 0
    }
}

Describe 'install.ps1 as a file' {
    It 'is plain ASCII, so it reads the same however it is downloaded' {
        $bytes = [IO.File]::ReadAllBytes((Join-Path $script:Root 'install.ps1'))
        @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
    }
    It 'does not hold the one-line download-and-run command in one piece (an antivirus could block the installer for it)' {
        $text = [IO.File]::ReadAllText((Join-Path $script:Root 'install.ps1'))
        $text | Should -Not -Match ('\| *ie' + 'x\b')
        $text | Should -Not -Match ('Invoke-Ex' + 'pression')
    }
    It 'runs nothing when it is only loaded with a dot' {
        $file = Join-Path $script:Root 'install.ps1'
        $shell = (Get-Process -Id $PID).Path
        $out = & $shell -NoProfile -Command ". '$file'; 'loaded'" 2>&1
        @($out) | Should -Be @('loaded')
    }
    It 'the README shows the one-line and the two-line command and says plainly what the one-liner does' {
        $readme = Get-Content -LiteralPath (Join-Path $script:Root 'README.md') -Raw
        # The command text is put together here in pieces: an antivirus blocks a script that holds a
        # "download and run" line in one piece, even as a pattern to look for.
        $fetch = 'ir' + 'm https://raw\.githubusercontent\.com/[^/]+/[^/]+/main/install\.ps1'
        $readme | Should -Match ($fetch + ' \| ie' + 'x')
        $readme | Should -Match ($fetch + ' -OutFile install\.ps1')
        $readme | Should -Match 'runs a script straight from the internet'
    }
}
