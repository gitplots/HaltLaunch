#Requires -Version 5.1
# "About this item": the facts under a finding that is about a thing on this PC.
# Everything is built inside $TestDrive. No test reads the real npm folder, browser profiles or code folder,
# starts npm, or uses the network.
BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    function Initialize-TestJsonFile {
        param([string]$Path, [string]$Text)
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force
        [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
    }
    function Initialize-TestNpmPackage {
        param([string]$Root, [string]$Name, [string]$Json)
        $folder = Join-Path $Root ($Name -replace '/', '\')
        Initialize-TestJsonFile -Path (Join-Path $folder 'package.json') -Text $Json
        $folder
    }
    function Initialize-TestProject {
        param([string]$Code, [string]$Relative, [string]$Json)
        Initialize-TestJsonFile -Path (Join-Path $Code "$Relative\package.json") -Text $Json
    }
    function Get-TestLine {
        param($Facts, [string]$Label)
        @($Facts | Where-Object { $_.Label -ceq $Label })[0].Text
    }
    function Initialize-TestRoot {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $root
        $root
    }
}

Describe 'the helper file is read-only and offline' {
    It 'never calls the network, npm, a process or code from the item' {
        $text = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Private\ItemFacts.ps1') -Raw
        $text | Should -Not -Match 'Invoke-WebRequest|Invoke-RestMethod|Invoke-HLNative|Start-Process|Invoke-Expression|Import-Module|\bnpm (ls|list|root|view)'
        $text | Should -Not -Match '(?m)^\s*&\s'
    }
}

Describe 'ConvertTo-HLFactText' {
    It 'shows control characters, ANSI escapes and line breaks safely on one line, cut to the length' {
        $evil = "line one`r`nline two $([char]27)[31mRED$([char]27)[0m <script>alert(1)</script>"
        $t = InModuleScope HaltLaunch -Parameters @{ E = $evil } { param($E) ConvertTo-HLFactText -Value $E }
        $t | Should -Not -Match "[\x00-\x1f]"
        $t | Should -Match '<U\+001B>'
        $t | Should -Match 'line one line two'
        $t | Should -Match '<script>'   # kept as text: it is HTML-encoded where HTML is made
        $long = InModuleScope HaltLaunch { ConvertTo-HLFactText -Value ('x' * 5000) }
        $long.Length | Should -BeLessOrEqual 200
        $long | Should -Match ([string][char]0x2026 + '$')
    }

    It 'gives an empty string for a value that is not text' {
        InModuleScope HaltLaunch { ConvertTo-HLFactText -Value 42 } | Should -Be ''
        InModuleScope HaltLaunch { ConvertTo-HLFactText -Value $null } | Should -Be ''
    }
}

Describe 'Read-HLFactJson' {
    It 'reads a normal file, and gives $null for a missing, malformed, oversized or non-object file' {
        $root = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $root 'ok.json') '{"name":"a"}'
        Initialize-TestJsonFile (Join-Path $root 'bad.json') '{ not json'
        Initialize-TestJsonFile (Join-Path $root 'list.json') '[1,2]'
        Initialize-TestJsonFile (Join-Path $root 'big.json') ('{"x":"' + ('a' * 1200000) + '"}')
        $r = InModuleScope HaltLaunch -Parameters @{ R = $root } {
            param($R)
            @{
                Ok      = (Read-HLFactJson -Path (Join-Path $R 'ok.json'))
                Missing = (Read-HLFactJson -Path (Join-Path $R 'missing.json'))
                Bad     = (Read-HLFactJson -Path (Join-Path $R 'bad.json'))
                List    = (Read-HLFactJson -Path (Join-Path $R 'list.json'))
                Big     = (Read-HLFactJson -Path (Join-Path $R 'big.json'))
                Empty   = (Read-HLFactJson -Path '')
            }
        }
        $r.Ok['name'] | Should -Be 'a'
        foreach ($k in 'Missing', 'Bad', 'List', 'Big', 'Empty') { $r[$k] | Should -BeNullOrEmpty }
    }

    It 'does not read through a junction' {
        $root = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $root 'real\package.json') '{"name":"a"}'
        $null = New-Item -ItemType $(if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'Junction' } else { 'SymbolicLink' }) -Path (Join-Path $root 'link') -Target (Join-Path $root 'real')
        $r = InModuleScope HaltLaunch -Parameters @{ R = $root } { param($R) Read-HLFactJson -Path (Join-Path $R 'link\package.json') }
        $r | Should -BeNullOrEmpty
    }
}

Describe 'Get-HLCodeFolderIndex and Find-HLPackageUse' {
    BeforeAll {
        $script:Code = Initialize-TestRoot
        Initialize-TestProject $script:Code 'app-deps' '{"dependencies":{"Demo-Tool":"^1.0.0"}}'
        Initialize-TestProject $script:Code 'app-dev' '{"devDependencies":{"demo-tool":"1.0.0"}}'
        Initialize-TestProject $script:Code 'app-bin' '{"scripts":{"build":"tsc && demotool --fast","lint":"node .\\node_modules\\.bin\\demo-lint.cmd src"}}'
        Initialize-TestProject $script:Code 'other' '{"dependencies":{"left-pad":"1"},"scripts":{"test":"jest"}}'
        # Must be skipped: inside node_modules and inside .git.
        Initialize-TestProject $script:Code 'other\node_modules\inner' '{"dependencies":{"hidden-pkg":"1"}}'
        Initialize-TestProject $script:Code 'other\.git\x' '{"dependencies":{"hidden-pkg":"1"}}'
        # Depth: root is 0, so a\b\c\d is depth 4 (found) and a\b\c\d\e is depth 5 (not looked at).
        Initialize-TestProject $script:Code 'a\b\c\d' '{"dependencies":{"deep-four":"1"}}'
        Initialize-TestProject $script:Code 'a\b\c\d\e' '{"dependencies":{"deep-five":"1"}}'
        # A junction to a project that names a package: never followed.
        $outside = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $outside 'package.json') '{"dependencies":{"via-link":"1"}}'
        $null = New-Item -ItemType $(if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'Junction' } else { 'SymbolicLink' }) -Path (Join-Path $script:Code 'linked') -Target $outside
        Initialize-TestJsonFile (Join-Path $script:Code 'broken\package.json') '{ oops'
    }

    It 'finds a package named in dependencies, whatever the letter case, and in devDependencies' {
        $r = InModuleScope HaltLaunch -Parameters @{ C = $script:Code } { param($C) Find-HLPackageUse -Name 'demo-tool' -CodeFolder $C }
        $r.Status | Should -Be 'Used'
        $r.Projects | Should -Contain 'app-deps'
        $r.Projects | Should -Contain 'app-dev'
        $r.Text | Should -Match 'Named in the package.json of:'
        $r.Text | Should -Match ([regex]::Escape($script:Code))
    }

    It 'finds a package by one of its command (bin) names used in a script, including a .cmd under node_modules\.bin' {
        $r = InModuleScope HaltLaunch -Parameters @{ C = $script:Code } { param($C) Find-HLPackageUse -Name 'unrelated-name' -BinNames @('demotool') -CodeFolder $C }
        $r.Status | Should -Be 'Used'
        $r.Projects | Should -Be @('app-bin')
        $r2 = InModuleScope HaltLaunch -Parameters @{ C = $script:Code } { param($C) Find-HLPackageUse -Name 'x' -BinNames @('demo-lint') -CodeFolder $C }
        $r2.Projects | Should -Be @('app-bin')
    }

    It 'says "Nothing found in" and where it looked when nothing names the package' {
        $r = InModuleScope HaltLaunch -Parameters @{ C = $script:Code } { param($C) Find-HLPackageUse -Name 'zzz-not-used' -BinNames @('zzz') -CodeFolder $C }
        $r.Status | Should -Be 'NotFound'
        # The fixture has one junction (a linked folder), which is never followed, and the answer says so.
        $r.Text | Should -Be "Nothing found in $($script:Code) (1 linked or cloud folder(s) were not searched)"
    }

    It 'says nothing about skipped folders when none was skipped' {
        $plain = Initialize-TestRoot
        Initialize-TestProject $plain 'p1' '{"dependencies":{"left-pad":"1"}}'
        $r = InModuleScope HaltLaunch -Parameters @{ C = $plain } { param($C) Find-HLPackageUse -Name 'zzz-not-used' -CodeFolder $C }
        $r.Text | Should -Be "Nothing found in $plain"
    }

    It 'counts every linked folder that was passed over' {
        $many = Initialize-TestRoot
        $target = Initialize-TestRoot
        foreach ($n in 'l1', 'l2', 'l3') { $null = New-Item -ItemType $(if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'Junction' } else { 'SymbolicLink' }) -Path (Join-Path $many $n) -Target $target }
        $r = InModuleScope HaltLaunch -Parameters @{ C = $many } { param($C) Find-HLPackageUse -Name 'zzz-not-used' -CodeFolder $C }
        $r.Text | Should -Match '\(3 linked or cloud folder\(s\) were not searched\)'
    }

    It 'skips node_modules, .git and junctions, and a project with a broken package.json is not an error' {
        foreach ($name in 'hidden-pkg', 'via-link') {
            $r = InModuleScope HaltLaunch -Parameters @{ C = $script:Code; N = $name } { param($C, $N) Find-HLPackageUse -Name $N -CodeFolder $C }
            $r.Status | Should -Be 'NotFound'
        }
    }

    It 'looks four levels down and no further' {
        (InModuleScope HaltLaunch -Parameters @{ C = $script:Code } { param($C) Find-HLPackageUse -Name 'deep-four' -CodeFolder $C }).Status | Should -Be 'Used'
        (InModuleScope HaltLaunch -Parameters @{ C = $script:Code } { param($C) Find-HLPackageUse -Name 'deep-five' -CodeFolder $C }).Status | Should -Be 'NotFound'
    }

    It 'stops at the file cap and says so' {
        $r = InModuleScope HaltLaunch -Parameters @{ C = $script:Code } {
            param($C)
            $index = Get-HLCodeFolderIndex -CodeFolder $C -MaxFiles 2
            @{ Index = $index; Use = (Find-HLPackageUse -Name 'zzz-not-used' -Index $index) }
        }
        $r.Index.Stopped | Should -BeTrue
        $r.Use.Text | Should -Match '\(search stopped early\)$'
        $r.Use.Text | Should -Match '^Nothing found in '
    }

    It 'names at most five projects and counts the rest' {
        $many = Initialize-TestRoot
        1..8 | ForEach-Object { Initialize-TestProject $many "p$_" '{"dependencies":{"popular":"1"}}' }
        $r = InModuleScope HaltLaunch -Parameters @{ C = $many } { param($C) Find-HLPackageUse -Name 'popular' -CodeFolder $C }
        $r.Projects.Count | Should -Be 5
        $r.Text | Should -Match 'and 3 more'
    }

    It 'is "not known" when the code folder is missing, and says which folder' {
        $missing = Join-Path $TestDrive 'no-such-code-folder'
        $r = InModuleScope HaltLaunch -Parameters @{ C = $missing } { param($C) Find-HLPackageUse -Name 'x' -CodeFolder $C }
        $r.Status | Should -Be 'Unknown'
        $r.Text | Should -Be "not known (the code folder $missing could not be read)"
    }
}

Describe 'Get-HLNpmPackageFact' {
    BeforeAll {
        $script:Code2 = Initialize-TestRoot
        Initialize-TestProject $script:Code2 'uses-it' '{"scripts":{"go":"fancycli --run"}}'
        $script:Globals = Initialize-TestRoot
    }

    It 'gives the three facts in its own words, with the date, version and the project that uses it' {
        $folder = Initialize-TestNpmPackage $script:Globals 'fancy-pkg' '{"name":"fancy-pkg","version":"2.3.4","description":"Does fancy things","author":{"name":"Ann Author","email":"ann@example.com"},"homepage":"https://example.com/fancy","bin":{"fancycli":"bin/x.js"},"scripts":{"postinstall":"node setup.js"}}'
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $folder; C = $script:Code2 } { param($F, $C) Get-HLNpmPackageFact -PackagePath $F -CodeFolder $C })
        $facts.Count | Should -Be 3
        @($facts.Label) | Should -Be @('What it is', 'When it arrived', 'Is anything using it')
        $what = Get-TestLine $facts 'What it is'
        $what | Should -Match '^It describes itself as: Does fancy things\. '
        $what | Should -Match 'Author it names: Ann Author\.'
        $what | Should -Not -Match 'ann@example\.com'
        $what | Should -Match 'Home page it names \(shown as text, not opened\): https://example\.com/fancy\.'
        $what | Should -Match 'These are its own words and prove nothing\.'
        $what | Should -Match 'It declares an install script \(postinstall\)\.'
        $when = Get-TestLine $facts 'When it arrived'
        $when | Should -Be ("First appeared here on {0} (its folder was created then); version 2.3.4." -f (Get-Item -LiteralPath $folder).CreationTime.ToString('yyyy-MM-dd'))
        (Get-TestLine $facts 'Is anything using it') | Should -Be "Named in the package.json of: uses-it (looked in $($script:Code2))"
    }

    It 'does not call a package with no install script one that has one' {
        $folder = Initialize-TestNpmPackage $script:Globals 'quiet-pkg' '{"name":"quiet-pkg","version":"1.0.0","scripts":{"test":"jest"}}'
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $folder; C = $script:Code2 } { param($F, $C) Get-HLNpmPackageFact -PackagePath $F -CodeFolder $C })
        (Get-TestLine $facts 'What it is') | Should -Not -Match 'install script'
    }

    It 'says "not known" for each missing field and for a package.json with nothing in it' {
        $folder = Initialize-TestNpmPackage $script:Globals 'empty-pkg' '{}'
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $folder; C = $script:Code2 } { param($F, $C) Get-HLNpmPackageFact -PackagePath $F -Name 'empty-pkg' -CodeFolder $C })
        (Get-TestLine $facts 'What it is') | Should -Match '^It describes itself as: not known\. Author it names: not known\. Home page it names \(shown as text, not opened\): not known\.'
        (Get-TestLine $facts 'Is anything using it') | Should -Be "Nothing found in $($script:Code2)"
    }

    It 'says "not known" instead of failing for a malformed, oversized or missing package.json' {
        $bad = Initialize-TestNpmPackage $script:Globals 'bad-pkg' '{ not json'
        $big = Initialize-TestNpmPackage $script:Globals 'big-pkg' ('{"description":"' + ('a' * 1200000) + '"}')
        foreach ($folder in $bad, $big, (Join-Path $script:Globals 'gone-pkg'), '') {
            $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $folder; C = $script:Code2 } { param($F, $C) Get-HLNpmPackageFact -PackagePath $F -Name 'x-pkg' -CodeFolder $C })
            $facts.Count | Should -Be 3
            (Get-TestLine $facts 'What it is') | Should -Match '^not known \('
        }
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = (Join-Path $script:Globals 'gone-pkg') } { param($F) Get-HLNpmPackageFact -PackagePath $F -Name 'x-pkg' -CodeFolder 'C:\no\such\folder' })
        (Get-TestLine $facts 'When it arrived') | Should -Match '^not known'
        (Get-TestLine $facts 'Is anything using it') | Should -Match '^not known \(the code folder C:\\no\\such\\folder could not be read\)$'
    }

    It 'cleans a hostile description: escapes, script tags, line breaks, and 5,000 characters' {
        $desc = "bad $([char]27)[2J<script>alert(1)</script>`r`nsecond " + ('z' * 5000)
        $json = @{ name = 'evil-pkg'; version = '1.0.0'; description = $desc } | ConvertTo-Json
        $folder = Initialize-TestNpmPackage $script:Globals 'evil-pkg' $json
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $folder; C = $script:Code2 } { param($F, $C) Get-HLNpmPackageFact -PackagePath $F -CodeFolder $C })
        $what = Get-TestLine $facts 'What it is'
        $what | Should -Not -Match "[\x00-\x1f]"
        $what | Should -Match '<U\+001B>'
        $what.Length | Should -BeLessOrEqual 700
        ($what -split 'It describes itself as: ')[1].Split('.')[0].Length | Should -BeLessOrEqual 205
    }

    It 'gives "not known" for a package folder that is a junction' {
        $real = Initialize-TestNpmPackage $script:Globals 'real-pkg' '{"name":"real-pkg","description":"real"}'
        $link = Join-Path $script:Globals 'linked-pkg'
        $null = New-Item -ItemType $(if ([IO.Path]::DirectorySeparatorChar -eq '\') { 'Junction' } else { 'SymbolicLink' }) -Path $link -Target $real
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $link; C = $script:Code2 } { param($F, $C) Get-HLNpmPackageFact -PackagePath $F -Name 'linked-pkg' -CodeFolder $C })
        (Get-TestLine $facts 'What it is') | Should -Match '^not known \('
        (Get-TestLine $facts 'When it arrived') | Should -Match '^not known'
    }

    It 'puts the package name in front of every line when one finding describes several' {
        $folder = Initialize-TestNpmPackage $script:Globals 'prefixed-pkg' '{"name":"prefixed-pkg"}'
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $folder; C = $script:Code2 } { param($F, $C) Get-HLNpmPackageFact -PackagePath $F -CodeFolder $C -Prefix 'prefixed-pkg@1.0.0' })
        foreach ($f in $facts) { $f.Text | Should -Match '^prefixed-pkg@1\.0\.0: ' }
    }
}

Describe 'Get-HLUnknownNpmFact' {
    It 'describes each package, finds a scoped package in its scope folder, and counts the ones past the fifth' {
        $globals = Initialize-TestRoot
        $null = Initialize-TestNpmPackage $globals '@scope/tool' '{"name":"@scope/tool","description":"scoped"}'
        $packages = @(1..7 | ForEach-Object { [pscustomobject]@{ Name = "pkg$_"; Version = '1.0.0' } })
        $packages[0] = [pscustomobject]@{ Name = '@scope/tool'; Version = '3.0.0' }
        $code = Initialize-TestRoot
        $facts = @(InModuleScope HaltLaunch -Parameters @{ P = $packages; G = $globals; C = $code } { param($P, $G, $C) Get-HLUnknownNpmFact -Package $P -CodeFolder $C -GlobalRoot @($G) })
        $facts.Count | Should -Be 16
        $facts[0].Text | Should -Match '^@scope/tool@3\.0\.0: It describes itself as: scoped\.'
        $facts[3].Text | Should -Match '^pkg2@1\.0\.0: not known \(its package.json was not found'
        $facts[15].Text | Should -Be '2 more package(s) are listed above and are not described here.'
    }

    It 'a finding that covers exactly one package does not repeat its name at the start of every fact line' {
        $globals = Initialize-TestRoot
        $null = Initialize-TestNpmPackage $globals 'solo-pkg' '{"name":"solo-pkg","description":"alone"}'
        $code = Initialize-TestRoot
        $facts = @(InModuleScope HaltLaunch -Parameters @{ G = $globals; C = $code } { param($G, $C) Get-HLUnknownNpmFact -Package @([pscustomobject]@{ Name = 'solo-pkg'; Version = '3.2.6' }) -CodeFolder $C -GlobalRoot @($G) })
        $facts.Count | Should -Be 3
        $facts[0].Text | Should -Match '^It describes itself as: alone\.'
        foreach ($f in $facts) { $f.Text | Should -Not -Match 'solo-pkg' }
    }

    It 'does nothing, and searches nothing, when there is no package' {
        Mock -ModuleName HaltLaunch Get-HLCodeFolderIndex { }
        @(InModuleScope HaltLaunch { Get-HLUnknownNpmFact -Package @() -CodeFolder 'C:\x' -GlobalRoot @() }).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Get-HLCodeFolderIndex -Times 0 -Exactly
    }
}

Describe 'Get-HLExtensionFact' {
    It 'reads a VS Code extension: publisher, description from its own nls file, the date, and "not known" for use' {
        $folder = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $folder 'package.json') '{"name":"thing","publisher":"someone","version":"1.2.3","description":"%thing.desc%","homepage":"https://thing.example"}'
        Initialize-TestJsonFile (Join-Path $folder 'package.nls.json') '{"thing.desc":"Highlights things"}'
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $folder } { param($F) Get-HLExtensionFact -Path $F -Kind VSCode })
        @($facts.Label) | Should -Be @('What it is', 'When it arrived', 'Is anything using it')
        (Get-TestLine $facts 'What it is') | Should -Match '^It describes itself as: Highlights things\. Publisher it names: someone\. Home page it names \(shown as text, not opened\): https://thing\.example\.'
        (Get-TestLine $facts 'When it arrived') | Should -Be ("First appeared here on {0} (its folder was created then)." -f (Get-Date).ToString('yyyy-MM-dd'))
        (Get-TestLine $facts 'Is anything using it') | Should -Be 'not known (HaltLaunch does not read whether VS Code has it switched on)'
    }

    It 'reads a Brave extension: a __MSG__ description from the default locale, and whether it is switched on' {
        $profileDir = Initialize-TestRoot
        $version = Join-Path $profileDir 'abcdefghijklmnopabcdefghijklmnop\1.0.0_0'
        Initialize-TestJsonFile (Join-Path $version 'manifest.json') '{"name":"__MSG_n__","description":"__MSG_d__","default_locale":"fr","author":"Bob","version":"1.0.0"}'
        Initialize-TestJsonFile (Join-Path $version '_locales\fr\messages.json') '{"d":{"message":"Une description"},"n":{"message":"Nom"}}'
        $on = @(InModuleScope HaltLaunch -Parameters @{ V = $version; A = (Split-Path -Parent $version) } { param($V, $A) Get-HLExtensionFact -Path $V -Kind Brave -ArrivalPath $A -Enabled $true })
        (Get-TestLine $on 'What it is') | Should -Match '^It describes itself as: Une description\. Author it names: Bob\.'
        (Get-TestLine $on 'Is anything using it') | Should -Be 'It is switched on in Brave.'
        $off = @(InModuleScope HaltLaunch -Parameters @{ V = $version } { param($V) Get-HLExtensionFact -Path $V -Kind Brave -Enabled $false })
        (Get-TestLine $off 'Is anything using it') | Should -Be 'It is switched off in Brave.'
        $unk = @(InModuleScope HaltLaunch -Parameters @{ V = $version } { param($V) Get-HLExtensionFact -Path $V -Kind Brave })
        (Get-TestLine $unk 'Is anything using it') | Should -Match '^not known'
    }

    It 'says "not known" for an unresolvable placeholder, and for a malformed or oversized manifest' {
        $a = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $a 'manifest.json') '{"description":"__MSG_missing__"}'
        $b = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $b 'manifest.json') '{ nope'
        $c = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $c 'manifest.json') ('{"description":"' + ('a' * 1200000) + '"}')
        (Get-TestLine @(InModuleScope HaltLaunch -Parameters @{ P = $a } { param($P) Get-HLExtensionFact -Path $P -Kind Brave }) 'What it is') | Should -Match '^It describes itself as: not known\.'
        foreach ($p in $b, $c) {
            $facts = @(InModuleScope HaltLaunch -Parameters @{ P = $p } { param($P) Get-HLExtensionFact -Path $P -Kind Brave })
            $facts.Count | Should -Be 3
            (Get-TestLine $facts 'What it is') | Should -Match '^not known \('
        }
    }

    It 'gives nothing when it has no path' {
        @(InModuleScope HaltLaunch { Get-HLExtensionFact -Path '' }).Count | Should -Be 0
    }
}

Describe 'Get-HLUrlOrigin and the MCP fact for a remote server' {
    It 'keeps scheme, host and port only' -ForEach @(
        @{ In = 'https://u:SECRETUSER@Host.Example.invalid:8443/a/SECRETPATH?k=SECRETQUERY#SECRETFRAG'; Out = 'https://host.example.invalid:8443' }
        @{ In = 'http://127.0.0.1:9000/x'; Out = 'http://127.0.0.1:9000' }
        @{ In = 'https://mcp.example.invalid'; Out = 'https://mcp.example.invalid' }
        @{ In = 'https://mcp.example.invalid?key=SECRETQUERY'; Out = 'https://mcp.example.invalid' }
        @{ In = 'not an address'; Out = '(an address that is not a plain http or https address)' }
        @{ In = ''; Out = '' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ In = $In; Out = $Out } { param($In, $Out) Get-HLUrlOrigin -Url $In | Should -Be $Out }
    }

    It 'the fact for a remote server shows only scheme://host[:port], whatever the entry holds' {
        $server = [pscustomobject]@{ File = 'C:\x\.claude.json'; Command = ''; Arguments = @(); Package = ''; Url = 'https://mcp.example.invalid:8443/v1/SECRETPATH?key=SECRETQUERY' }
        $f = @(InModuleScope HaltLaunch -Parameters @{ S = $server } { param($S) Get-HLMcpFact -Server $S })
        $text = ($f | ForEach-Object { "$($_.Label) $($_.Text) $_" }) -join ' '
        $text | Should -Match ([regex]::Escape('https://mcp.example.invalid:8443'))
        $text | Should -Not -Match 'SECRETPATH|SECRETQUERY'
    }
}

Describe 'Get-HLMcpFact' {
    It 'names the program and the package, counts the arguments, and never shows an argument, an env value or a header' {
        $dir = Initialize-TestRoot
        $config = Join-Path $dir '.claude.json'
        Initialize-TestJsonFile $config '{"mcpServers":{"demo":{"command":"npx","args":["-y","demo-pkg","--token=ARGSECRET999"],"env":{"API_KEY":"ENVSECRET111"}},"remote":{"url":"https://api.example.com/mcp?key=URLSECRET222","headers":{"Authorization":"Bearer HEADERSECRET333"}}}}'
        $facts = @(InModuleScope HaltLaunch -Parameters @{ C = $config } {
                param($C)
                foreach ($server in @(Get-HLMcpServer -Path @($C))) { Get-HLMcpFact -Server $server }
            })
        $all = ($facts | ForEach-Object { $_.Label + ' ' + $_.Text }) -join "`n"
        foreach ($secret in 'ARGSECRET999', 'ENVSECRET111', 'URLSECRET222', 'HEADERSECRET333') { $all | Should -Not -Match $secret }
        $all | Should -Match 'It runs the program: npx, for the package demo-pkg\. It is started with 3 argument\(s\), not shown because arguments can hold keys\.'
        $all | Should -Match 'It is a remote service at https://api\.example\.com '
        $all | Should -Match "its config file last changed on $((Get-Date).ToString('yyyy-MM-dd'))"
        $all | Should -Match "Listed in the settings of Claude Code \($([regex]::Escape($config))\)"
    }

    It 'names the plugin when the server came from a plugin, and says "not known" for an unrecognised config file' {
        $dir = Initialize-TestRoot
        $file = Join-Path $dir 'whatever.json'
        Initialize-TestJsonFile $file '{}'
        $server = [pscustomobject]@{ File = $file; Scope = 'user'; Name = 'x'; Command = 'node'; Arguments = @('a.js'); Url = ''; Package = ''; PluginName = 'my-plugin' }
        $f = @(InModuleScope HaltLaunch -Parameters @{ S = $server } { param($S) Get-HLMcpFact -Server $S })
        (Get-TestLine $f 'Is anything using it') | Should -Match "^Listed in the settings of the Claude Code plugin 'my-plugin'"
        $server.PluginName = ''
        $g = @(InModuleScope HaltLaunch -Parameters @{ S = $server } { param($S) Get-HLMcpFact -Server $S })
        (Get-TestLine $g 'Is anything using it') | Should -Match '^not known \('
        $server.File = Join-Path $dir 'missing.json'
        $h = @(InModuleScope HaltLaunch -Parameters @{ S = $server } { param($S) Get-HLMcpFact -Server $S })
        (Get-TestLine $h 'When it arrived') | Should -Be 'not known (its config file could not be read)'
    }
}

Describe 'Get-HLFileFact' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'reads the description and company from the file itself, uses the signer the audit has, and says "not known" for the last run' {
        $facts = @(InModuleScope HaltLaunch { Get-HLFileFact -Path (Join-Path $env:SystemRoot 'System32\notepad.exe') -Signer 'Microsoft Windows' })
        @($facts.Label) | Should -Be @('What it is', 'When it arrived', 'Is anything using it')
        (Get-TestLine $facts 'What it is') | Should -Match '^It describes itself as: .+\. Company it names: Microsoft Corporation\. Signed by: Microsoft Windows\. These are its own words and prove nothing\.$'
        (Get-TestLine $facts 'When it arrived') | Should -Match '^The file first appeared here on \d{4}-\d{2}-\d{2}\.$'
        (Get-TestLine $facts 'Is anything using it') | Should -Be 'not known (HaltLaunch has no record of when it last ran)'
    }

    It 'shows a last run the audit already knows, as a date' {
        $facts = @(InModuleScope HaltLaunch { Get-HLFileFact -Path (Join-Path $env:SystemRoot 'System32\notepad.exe') -LastRun ([datetime]'2026-12-01T10:00:00') })
        (Get-TestLine $facts 'Is anything using it') | Should -Be 'It last ran on 2026-12-01.'
    }

    It 'says "not known" for a file with no version information, and gives nothing for a file that is not there' {
        $file = Join-Path (Initialize-TestRoot) 'plain.exe'
        Set-Content -LiteralPath $file -Value 'not a real program'
        $facts = @(InModuleScope HaltLaunch -Parameters @{ F = $file } { param($F) Get-HLFileFact -Path $F })
        (Get-TestLine $facts 'What it is') | Should -Match '^It describes itself as: not known\. Company it names: not known\. Signed by: not known'
        @(InModuleScope HaltLaunch { Get-HLFileFact -Path 'C:\no\such\file.exe' }).Count | Should -Be 0
    }
}

Describe 'Get-HLFileFactList' {
    It 'one file: its name does not start each line; two files: it does' {
        $dir = Initialize-TestRoot
        $a = Join-Path $dir 'solo.exe'; Set-Content -LiteralPath $a -Value 'x'
        $b = Join-Path $dir 'other.exe'; Set-Content -LiteralPath $b -Value 'x'
        $one = @(InModuleScope HaltLaunch -Parameters @{ I = @([pscustomobject]@{ Path = $a; Signer = '' }) } { param($I) Get-HLFileFactList -Item $I })
        $one.Count | Should -Be 3
        foreach ($f in $one) { $f.Text | Should -Not -Match 'solo\.exe' }
        $two = @(InModuleScope HaltLaunch -Parameters @{ I = @([pscustomobject]@{ Path = $a; Signer = '' }, [pscustomobject]@{ Path = $b; Signer = '' }) } { param($I) Get-HLFileFactList -Item $I })
        $two[0].Text | Should -Match '^solo\.exe: '
    }

    It 'describes the first five files by name and counts the rest, skipping files that are not there' {
        $dir = Initialize-TestRoot
        $items = @(1..7 | ForEach-Object {
                $file = Join-Path $dir "tool$_.exe"
                Set-Content -LiteralPath $file -Value 'x'
                [pscustomobject]@{ Path = $file; Signer = '' }
            })
        $items += [pscustomobject]@{ Path = (Join-Path $dir 'gone.exe'); Signer = '' }
        $facts = @(InModuleScope HaltLaunch -Parameters @{ I = $items } { param($I) Get-HLFileFactList -Item $I })
        $facts.Count | Should -Be 16
        $facts[0].Text | Should -Match '^tool1\.exe: It describes itself as: not known\.'
        $facts[15].Text | Should -Be '3 more program(s) are listed above and are not described here.'
        @(InModuleScope HaltLaunch { Get-HLFileFactList -Item @() }).Count | Should -Be 0
    }
}

Describe 'Add-HLItemFact' {
    BeforeAll {
        $script:Fact = @(
            [pscustomobject]@{ Label = 'What it is'; Text = 'a' }
            [pscustomobject]@{ Label = 'When it arrived'; Text = 'b' }
            [pscustomobject]@{ Label = 'Is anything using it'; Text = 'c' }
        )
    }

    It 'attaches About as an ordered list of Label and Text, and nothing else about the finding changes' {
        $r = InModuleScope HaltLaunch -Parameters @{ F = $script:Fact } {
            param($F)
            $plain = New-HLFinding -Severity Amber -Id 'npm-x' -Source 'npm' -Title 'T' -Detail 'D' -Advice 'A' | Add-HLFindingFingerprint -Version '1.0' -Parts @('p')
            $with = New-HLFinding -Severity Amber -Id 'npm-x' -Source 'npm' -Title 'T' -Detail 'D' -Advice 'A' | Add-HLFindingFingerprint -Version '1.0' -Parts @('p') | Add-HLItemFact -Fact $F
            @{ Plain = $plain; With = $with }
        }
        @($r.With.About.Label) | Should -Be @('What it is', 'When it arrived', 'Is anything using it')
        $r.Plain.PSObject.Properties['About'] | Should -BeNullOrEmpty
        foreach ($name in 'Id', 'Severity', 'Title', 'Detail', 'Advice', 'Source', 'Fingerprint', 'Version') { $r.With.$name | Should -Be $r.Plain.$name }
    }

    It 'adds nothing to a Green finding, ignores an unknown label and empty text, and keeps earlier facts' {
        $r = InModuleScope HaltLaunch -Parameters @{ F = $script:Fact } {
            param($F)
            $green = New-HLFinding -Severity Green -Title 'fine' | Add-HLItemFact -Fact $F
            $odd = New-HLFinding -Severity Amber -Title 'odd' | Add-HLItemFact -Fact @([pscustomobject]@{ Label = 'Danger'; Text = 'x' }, [pscustomobject]@{ Label = 'What it is'; Text = '' })
            $twice = New-HLFinding -Severity Amber -Title 'twice' | Add-HLItemFact -Fact $F | Add-HLItemFact -Fact $F
            @{ Green = $green; Odd = $odd; Twice = $twice }
        }
        $r.Green.PSObject.Properties['About'] | Should -BeNullOrEmpty
        $r.Odd.PSObject.Properties['About'] | Should -BeNullOrEmpty
        @($r.Twice.About).Count | Should -Be 6
    }

    It 'keeps the finding, with no facts, when the facts are empty' {
        $f = InModuleScope HaltLaunch { New-HLFinding -Severity Amber -Title 'x' | Add-HLItemFact -Fact @() }
        $f.Title | Should -Be 'x'
        $f.PSObject.Properties['About'] | Should -BeNullOrEmpty
    }
}

Describe 'Get-HLGlobalNpmFinding with facts' {
    BeforeAll {
        $script:GlobalsRoot = Initialize-TestRoot
        $script:CodeRoot = Initialize-TestRoot
        $null = Initialize-TestNpmPackage $script:GlobalsRoot 'zzz-unknown-tool' '{"name":"zzz-unknown-tool","version":"2.0.0","description":"A tool nobody listed","bin":{"zzz":"x.js"}}'
        Initialize-TestProject $script:CodeRoot 'my-app' '{"devDependencies":{"zzz-unknown-tool":"2.0.0"}}'
    }

    BeforeEach {
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = '{"dependencies":{"zzz-unknown-tool":{"version":"2.0.0"},"yyy-other-tool":{"version":"0.1.0"}}}'; StdErr = ''; TimedOut = $false } }
        Mock -ModuleName HaltLaunch Get-HLNpmGlobalRoot { @($script:GlobalsRoot) }
        Mock -ModuleName HaltLaunch Get-HLSetting { $script:CodeRoot } -ParameterFilter { $Name -eq 'CodeFolder' }
    }

    It 'adds facts per unknown package, and the Id, title, detail, advice and severity are the same as without them' {
        $with = InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }
        Mock -ModuleName HaltLaunch Get-HLUnknownNpmFact { }
        $without = InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }
        $without.PSObject.Properties['About'] | Should -BeNullOrEmpty
        foreach ($name in 'Id', 'Severity', 'Title', 'Detail', 'Advice', 'Source') { $with.$name | Should -Be $without.$name }
        $with.Id | Should -Be 'global-npm-unknown'
        $with.Severity | Should -Be 'Amber'
        $lines = @($with.About)
        $lines.Count | Should -Be 6
        $lines[0].Text | Should -Match '^zzz-unknown-tool@2\.0\.0: It describes itself as: A tool nobody listed\.'
        $lines[2].Text | Should -Be "zzz-unknown-tool@2.0.0: Named in the package.json of: my-app (looked in $($script:CodeRoot))"
        $lines[3].Text | Should -Match '^yyy-other-tool@0\.1\.0: not known \(its package\.json was not found'
        $lines[5].Text | Should -Be "yyy-other-tool@0.1.0: Nothing found in $($script:CodeRoot)"
    }

    It 'adds nothing and searches nothing when every package is on the known list' {
        $known = @((Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Data\known-global-npm.json') | ConvertFrom-Json) | ForEach-Object { $_ })[0]
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = ('{"dependencies":{"' + $known + '":{"version":"1.0.0"}}}'); StdErr = ''; TimedOut = $false } }
        Mock -ModuleName HaltLaunch Get-HLUnknownNpmFact { }
        Mock -ModuleName HaltLaunch Get-HLCodeFolderIndex { }
        $f = InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }
        $f.Severity | Should -Be 'Green'
        Should -Invoke -ModuleName HaltLaunch Get-HLUnknownNpmFact -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Get-HLCodeFolderIndex -Times 0 -Exactly
    }

    It 'still gives the finding, without facts, when the facts cannot be made' {
        Mock -ModuleName HaltLaunch Get-HLUnknownNpmFact { throw 'boom' }
        $f = InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }
        $f.Severity | Should -Be 'Amber'
        $f.Id | Should -Be 'global-npm-unknown'
        $f.PSObject.Properties['About'] | Should -BeNullOrEmpty
    }

    It 'an accepted finding stays accepted, and its facts are still there' {
        $accepted = [pscustomobject]@{ Id = 'global-npm-unknown'; Reason = 'mine'; Accepted = '2026-12-18'; Fingerprint = ''; Version = '' }
        $f = InModuleScope HaltLaunch -Parameters @{ A = $accepted } { param($A) @(Resolve-HLAcceptedFinding -Findings @(Get-HLGlobalNpmFinding) -Accepted @($A))[0] }
        $f.Severity | Should -Be 'Accepted'
        @($f.About).Count | Should -Be 6
    }
}

Describe 'The extension findings with facts' {
    BeforeAll {
        $script:VsFolder = Initialize-TestRoot
        Initialize-TestJsonFile (Join-Path $script:VsFolder 'package.json') '{"name":"thing","publisher":"evilco","version":"1.0.0","description":"Does a thing"}'
        $script:VsExtension = [pscustomobject]@{
            Id = 'evilco.thing'; DisplayName = 'Thing'; Publisher = 'evilco'; PublisherDisplay = ''; Version = '1.0.0'
            InstalledFrom = 'gallery'; RunsAtStartup = $false; ManifestHash = 'abc'; Path = $script:VsFolder
        }
        $script:BraveVersion = Join-Path (Initialize-TestRoot) 'abcdefghijklmnopabcdefghijklmnop\1.0.0_0'
        Initialize-TestJsonFile (Join-Path $script:BraveVersion 'manifest.json') '{"name":"Brave Thing","version":"1.0.0","description":"A browser thing"}'
        $script:BraveExtension = [pscustomobject]@{
            Id = 'abcdefghijklmnopabcdefghijklmnop'; Profile = 'Default'; Name = 'Brave Thing'; Version = '1.0.0'; Author = ''
            FromStore = $false; Enabled = $true; Permissions = @(); Sites = @(); RunsInBackground = $false
            Path = $script:BraveVersion; FolderPath = (Split-Path -Parent $script:BraveVersion)
        }
    }

    It 'VS Code: facts are added, and Id, Fingerprint, Title, Detail, Advice and severity are the same as without a path' {
        $r = InModuleScope HaltLaunch -Parameters @{ E = $script:VsExtension } {
            param($E)
            $bare = $E.PSObject.Copy()
            $bare.Path = ''
            @{ With = @(Get-HLVSCodeExtensionFinding -Extensions @($E) -KnownPublishers @('good')); Without = @(Get-HLVSCodeExtensionFinding -Extensions @($bare) -KnownPublishers @('good')) }
        }
        $r.With.Count | Should -Be 1
        $r.With[0].Severity | Should -Be 'Amber'
        $r.Without[0].PSObject.Properties['About'] | Should -BeNullOrEmpty
        foreach ($name in 'Id', 'Severity', 'Title', 'Detail', 'Advice', 'Source', 'Fingerprint', 'Version') { $r.With[0].$name | Should -Be $r.Without[0].$name }
        (Get-TestLine $r.With[0].About 'What it is') | Should -Match '^It describes itself as: Does a thing\.'
        (Get-TestLine $r.With[0].About 'Is anything using it') | Should -Match '^not known'
    }

    It 'VS Code: an already accepted extension stays accepted after facts were added' {
        $r = InModuleScope HaltLaunch -Parameters @{ E = $script:VsExtension } {
            param($E)
            $bare = $E.PSObject.Copy()
            $bare.Path = ''
            $before = @(Get-HLVSCodeExtensionFinding -Extensions @($bare) -KnownPublishers @('good'))[0]
            $entry = [pscustomobject]@{ Id = $before.Id; Reason = 'mine'; Accepted = '2026-12-01'; Fingerprint = $before.Fingerprint; Version = $before.Version }
            $after = @(Get-HLVSCodeExtensionFinding -Extensions @($E) -KnownPublishers @('good'))
            @(Resolve-HLAcceptedFinding -Findings $after -Accepted @($entry))[0]
        }
        $r.Severity | Should -Be 'Accepted'
        @($r.About).Count | Should -Be 3
    }

    It 'Brave: facts are added with the switched-on state, and Id, Fingerprint, Title and severity are unchanged' {
        $r = InModuleScope HaltLaunch -Parameters @{ E = $script:BraveExtension } {
            param($E)
            $bare = $E.PSObject.Copy()
            $bare.Path = ''
            @{ With = @(Get-HLBraveExtensionFinding -Extensions @($E) -BraveInstalled $true); Without = @(Get-HLBraveExtensionFinding -Extensions @($bare) -BraveInstalled $true) }
        }
        $r.With[0].Severity | Should -Be 'Amber'
        $r.Without[0].PSObject.Properties['About'] | Should -BeNullOrEmpty
        foreach ($name in 'Id', 'Severity', 'Title', 'Detail', 'Advice', 'Fingerprint', 'Version') { $r.With[0].$name | Should -Be $r.Without[0].$name }
        (Get-TestLine $r.With[0].About 'What it is') | Should -Match '^It describes itself as: A browser thing\.'
        (Get-TestLine $r.With[0].About 'Is anything using it') | Should -Be 'It is switched on in Brave.'
    }

    It 'Brave: a Green extension gets no facts' {
        $r = InModuleScope HaltLaunch -Parameters @{ E = $script:BraveExtension } {
            param($E)
            $store = $E.PSObject.Copy()
            $store.FromStore = $true
            @(Get-HLBraveExtensionFinding -Extensions @($store) -BraveInstalled $true)[0]
        }
        $r.Severity | Should -Be 'Green'
        $r.PSObject.Properties['About'] | Should -BeNullOrEmpty
    }

    It 'Get-HLBraveExtension records where each extension is, so the facts can be read' {
        $root = Initialize-TestRoot
        $id = 'abcdefghijklmnopabcdefghijklmnop'
        Initialize-TestJsonFile (Join-Path $root "Default\Extensions\$id\1.0.0_0\manifest.json") '{"name":"X","version":"1.0.0"}'
        $e = @(InModuleScope HaltLaunch -Parameters @{ R = $root } { param($R) Get-HLBraveExtension -Root $R })[0]
        $e.Path | Should -Be (Join-Path $root "Default\Extensions\$id\1.0.0_0")
        $e.FolderPath | Should -Be (Join-Path $root "Default\Extensions\$id")
    }
}

Describe 'The MCP server findings with facts' {
    It 'adds facts to a server finding, unchanged Id, Fingerprint, Title and severity, and no argument value is ever in them' {
        $dir = Initialize-TestRoot
        $file = Join-Path $dir '.claude.json'
        Initialize-TestJsonFile $file '{}'
        $server = [pscustomobject]@{ File = $file; Scope = 'user'; Name = 'demo'; Transport = 'stdio'; Command = 'npx'; Arguments = @('-y', 'demo-pkg', '--token=ARGSECRET999'); Url = ''; Runner = 'npx'; Package = 'demo-pkg'; Pinned = $false }
        $f = @(InModuleScope HaltLaunch -Parameters @{ S = $server } { param($S) Get-HLMcpServerFinding -Servers @($S) -SkipOnline })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'mcp-unpinned-demo'
        @($f[0].About).Count | Should -Be 3
        ($f[0] | ConvertTo-Json -Depth 5) | Should -Not -Match 'ARGSECRET999'
        (Get-TestLine $f[0].About 'What it is') | Should -Match 'It is started with 3 argument\(s\)'
        # The same finding without a readable file keeps everything but the date.
        $bare = $server.PSObject.Copy()
        $bare.File = Join-Path $dir 'gone.json'
        $g = @(InModuleScope HaltLaunch -Parameters @{ S = $bare } { param($S) Get-HLMcpServerFinding -Servers @($S) -SkipOnline })
        $g[0].Id | Should -Be $f[0].Id
        $g[0].Severity | Should -Be $f[0].Severity
    }

    It 'adds facts to the amber finding for an unknown remote host and keeps its fingerprint' {
        $dir = Initialize-TestRoot
        $file = Join-Path $dir '.claude.json'
        Initialize-TestJsonFile $file '{}'
        $server = [pscustomobject]@{ File = $file; Scope = 'user'; Name = 'remote'; Transport = 'http'; Command = ''; Arguments = @(); Url = 'https://unknown-host.example'; Runner = ''; Package = ''; Pinned = $null }
        $f = @(InModuleScope HaltLaunch -Parameters @{ S = $server } { param($S) Get-HLMcpServerFinding -Servers @($S) -SkipOnline })
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Fingerprint | Should -Match '^[0-9a-f]{64}$'
        (Get-TestLine $f[0].About 'What it is') | Should -Match '^It is a remote service at https://unknown-host\.example '
    }

    It 'gives a Green MCP finding no facts' {
        $dir = Initialize-TestRoot
        $file = Join-Path $dir '.claude.json'
        Initialize-TestJsonFile $file '{}'
        $server = [pscustomobject]@{ File = $file; Scope = 'user'; Name = 'good'; Transport = 'stdio'; Command = 'npx'; Arguments = @('-y', '@modelcontextprotocol/server-x@1.0.0'); Url = ''; Runner = 'npx'; Package = '@modelcontextprotocol/server-x@1.0.0'; Pinned = $true }
        $f = @(InModuleScope HaltLaunch -Parameters @{ S = $server } { param($S) Get-HLMcpServerFinding -Servers @($S) -SkipOnline })
        $f[0].Severity | Should -Be 'Green'
        $f[0].PSObject.Properties['About'] | Should -BeNullOrEmpty
    }
}

Describe 'scan-system with facts' {
    BeforeAll {
        $script:Prog = Join-Path (Initialize-TestRoot) 'Odd Tool\odd.exe'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $script:Prog) -Force
        Set-Content -LiteralPath $script:Prog -Value 'x'
    }

    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLSnapshotService { @() }
        Mock -ModuleName HaltLaunch Get-HLSnapshotStartup { @() }
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { @([pscustomobject]@{ Key = '\OddTask'; Name = 'OddTask'; Command = $script:Prog; Start = 'Ready'; Account = 'me' }) }
        Mock -ModuleName HaltLaunch Get-HLSystemScanTaskList { [pscustomobject]@{ Items = @($Live); Findings = @() } }
        Mock -ModuleName HaltLaunch Get-HLCommandRisk { [pscustomobject]@{ Severity = ''; Why = '' } }
        Mock -ModuleName HaltLaunch Get-HLAuthenticodeInfo { [pscustomobject]@{ Status = 'NotSigned'; StatusMessage = ''; Subject = ''; Issuer = ''; Timestamped = $false } }
    }

    It 'a scheduled task that runs an unsigned program gets facts from the program file; its title, severity and change key are the same' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $f = @(InModuleScope HaltLaunch { Get-HLSystemScanAutostartFinding } | Where-Object { $_.Title -eq 'Starts by itself (scheduled task): OddTask' })
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Amber'
        @($f[0].About.Label) | Should -Be @('What it is', 'When it arrived', 'Is anything using it')
        (Get-TestLine $f[0].About 'What it is') | Should -Match 'Signed by: not known \(not signed, or the audit has no signer\)'
        (Get-TestLine $f[0].About 'Is anything using it') | Should -Match '^not known'
        $keyWith = InModuleScope HaltLaunch -Parameters @{ F = $f[0] } { param($F) Get-HLSystemScanKey -Part 'autostart' -Finding $F }
        $plain = $f[0].PSObject.Copy()
        $plain.PSObject.Properties.Remove('About')
        $keyWithout = InModuleScope HaltLaunch -Parameters @{ F = $plain } { param($F) Get-HLSystemScanKey -Part 'autostart' -Finding $F }
        $keyWith | Should -Be $keyWithout
        $keyWith | Should -Be 'autostart|Scheduled tasks|Starts by itself (scheduled task): OddTask'
    }

    It 'a task whose program file is not there gets no facts' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { @([pscustomobject]@{ Key = '\Gone'; Name = 'Gone'; Command = 'C:\no\such\place\gone.exe'; Start = 'Ready'; Account = 'me' }) }
        Mock -ModuleName HaltLaunch Get-HLCommandRisk { [pscustomobject]@{ Severity = 'Amber'; Why = 'test' } }
        $f = @(InModuleScope HaltLaunch { Get-HLSystemScanAutostartFinding } | Where-Object { $_.Title -like 'Starts by itself*Gone' })
        $f[0].PSObject.Properties['About'] | Should -BeNullOrEmpty
    }

    It 'Copy-HLFinding keeps the facts when a title is changed (NEW: ..., STILL THERE: ...)' {
        $r = InModuleScope HaltLaunch {
            $f = New-HLFinding -Severity Amber -Source 's' -Title 'T' | Add-HLItemFact -Fact @([pscustomobject]@{ Label = 'What it is'; Text = 'kept' })
            Copy-HLFinding -Finding $f -Title 'NEW: T'
        }
        $r.Title | Should -Be 'NEW: T'
        $r.About[0].Text | Should -Be 'kept'
    }
}

Describe 'Showing the facts' {
    BeforeAll {
        $script:HostileFact = @(
            [pscustomobject]@{ Label = 'What it is'; Text = "It describes itself as: <script>alert(1)</script> $([char]27)[31mred" }
            [pscustomobject]@{ Label = 'When it arrived'; Text = 'First appeared here on 2026-10-01.' }
            [pscustomobject]@{ Label = 'Is anything using it'; Text = 'Nothing found in C:\code' }
        )
    }

    It 'the console prints them indented under the detail, before "What to do", and not for a Green finding' {
        $out = InModuleScope HaltLaunch -Parameters @{ F = $script:HostileFact } {
            param($F)
            $amber = New-HLFinding -Severity Amber -Source 's' -Title 'An item' -Detail 'its detail' -Advice 'do this' | Add-HLItemFact -Fact $F
            $green = New-HLFinding -Severity Green -Source 's' -Title 'All fine'
            $green | Add-Member -NotePropertyName About -NotePropertyValue $F -Force
            Show-HLResult -Heading 'test-x' -Findings @($amber, $green) 6>&1 | Out-String
        }
        $out | Should -Match '(?s)An item\r?\n\s+its detail\r?\n\s{9}What it is: It describes itself as: <script>alert\(1\)</script> <U\+001B>\[31mred\r?\n\s{9}When it arrived: First appeared here on 2026-10-01\.\r?\n\s{9}Is anything using it: Nothing found in C:\\code\r?\n\s+What to do: do this'
        ($out -split 'What it is:').Count | Should -Be 2   # printed once: the Green finding shows none
        $out | Should -Not -Match ([string][char]27)
    }

    It 'the .txt report has the lines after the detail, and the .json report has about only when there are facts' {
        $root = Join-Path $TestDrive 'reports'
        $r = InModuleScope HaltLaunch -Parameters @{ F = $script:HostileFact; Root = $root } {
            param($F, $Root)
            $with = New-HLFinding -Severity Amber -Source 's' -Id 'x-with' -Title 'With facts' -Detail 'detail one' -Advice 'advice' | Add-HLItemFact -Fact $F
            $without = New-HLFinding -Severity Amber -Source 's' -Id 'x-without' -Title 'Without facts' -Detail 'detail two'
            Write-HLReport -Command 'audit-test' -Target 'C:\x' -Findings @($with, $without) -ReportRoot $Root -Now (Get-Date '2026-12-18T10:11:12')
        }
        $text = Get-Content -LiteralPath $r.TextPath -Raw
        $text | Should -Match '(?s)\[AMBER\] With facts\r?\n    detail one\r?\n    What it is: It describes itself as: <script>alert\(1\)</script> <U\+001B>\[31mred\r?\n    When it arrived: First appeared here on 2026-10-01\.\r?\n    Is anything using it: Nothing found in C:\\code\r?\n    What to do: advice'
        $raw = Get-Content -LiteralPath $r.JsonPath -Raw
        $raw | Should -Match '"about"'
        $raw | Should -Not -CMatch '"About"'
        $json = $raw | ConvertFrom-Json
        $withJson = @($json.findings | Where-Object { $_.Id -eq 'x-with' })[0]
        $withoutJson = @($json.findings | Where-Object { $_.Id -eq 'x-without' })[0]
        @($withJson.about).Count | Should -Be 3
        $withJson.about[0].label | Should -Be 'What it is'
        $withJson.about[2].text | Should -Be 'Nothing found in C:\code'
        $withoutJson.PSObject.Properties['about'] | Should -BeNullOrEmpty
        $withoutJson.PSObject.Properties['About'] | Should -BeNullOrEmpty
        # The in-memory finding keeps its About for the caller.
    }

    It 'the dashboard shows them under the finding detail, HTML-encoded, with no script in the page' {
        $root = Join-Path $TestDrive 'dash'
        $null = New-Item -ItemType Directory -Path $root
        Mock -ModuleName HaltLaunch Start-Process { }
        Mock -ModuleName HaltLaunch Write-Information { }
        $ack = Join-Path $root 'state\ack.json'
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledgedPath { $ack }
        InModuleScope HaltLaunch -Parameters @{ F = $script:HostileFact; Root = $root } {
            param($F, $Root)
            $f = New-HLFinding -Severity Amber -Source 's' -Id 'x-dash' -Title 'Dash item' -Detail 'dash detail' | Add-HLItemFact -Fact $F
            $null = Write-HLReport -Command 'audit-test' -Target 'C:\x' -Findings @($f) -ReportRoot $Root -Now ((Get-Date).AddHours(-1))
        }
        $r = Show-HLDashboard -ReportRoot $root -NoOpen -PassThru
        $html = Get-Content -LiteralPath $r.Path -Raw
        $html | Should -Match 'dash detail</div><div class="d">What it is: It describes itself as: &lt;script&gt;alert\(1\)&lt;/script&gt; &lt;U\+001B&gt;\[31mred</div>'
        $html | Should -Match 'Is anything using it: Nothing found in C:\\code'
        $html | Should -Not -Match '<script'
    }

    It 'the app result view shows them under the detail' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
        Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
        $texts = InModuleScope HaltLaunchApp -Parameters @{ F = $script:HostileFact } {
            param($F)
            Initialize-HLAApplication
            $task = Get-HLATaskCatalog | Where-Object Id -eq 'lockdown-audit'
            $finding = [pscustomobject]@{ Id = 'x'; Severity = 'Amber'; Title = 'An item'; Detail = 'the detail'; Advice = 'do this'; Source = 's'; About = $F }
            $row = New-HLAFindingRow -Finding $finding -Task $task
            @(foreach ($child in $row.Child.Children) { if ($child -is [System.Windows.Controls.TextBlock] -or $child -is [System.Windows.Controls.TextBox]) { $child.Text } })
        }
        $at = [array]::IndexOf($texts, 'the detail')
        $texts[$at + 1] | Should -Be 'What it is: It describes itself as: <script>alert(1)</script> <U+001B>[31mred'
        $texts[$at + 2] | Should -Be 'When it arrived: First appeared here on 2026-10-01.'
        $texts[$at + 3] | Should -Be 'Is anything using it: Nothing found in C:\code'
        $texts[$at + 4] | Should -Be 'What to do: do this'
    }

    It 'the alert email does not carry them' {
        Mock -ModuleName HaltLaunch Send-HLAlert { [pscustomobject]@{ Sent = $true; Problem = '' } }
        Mock -ModuleName HaltLaunch Show-HLDesktopNotice { }
        InModuleScope HaltLaunch -Parameters @{ F = $script:HostileFact } {
            param($F)
            $f = New-HLFinding -Severity Red -Source 's' -Id 'x-mail' -Title 'Mail item' -Detail 'detail' | Add-HLItemFact -Fact $F
            $result = [pscustomobject]@{ Verdict = 'Stop'; Summary = 'STOP: 1'; Findings = @($f) }
            $null = Send-HLFindingAlert -What 'a test' -Result $result
        }
        Should -Invoke -ModuleName HaltLaunch Send-HLAlert -Times 1 -Exactly -ParameterFilter { $Body -match '\[RED\] Mail item' -and $Body -notmatch 'It describes itself|First appeared|Nothing found' }
    }

    It 'a result from a VM or another PC has its facts cleaned again, and an unknown label is dropped' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        $clean = @(InModuleScope HaltLaunchApp {
            $finding = [pscustomobject]@{ Severity = 'Amber'; Title = 't'; Detail = 'd'; Advice = 'a'; About = @(
                    [pscustomobject]@{ Label = 'What it is'; Text = "bad $([char]27)[2J text" }
                    [pscustomobject]@{ Label = 'Something else'; Text = 'dropped' }) }
            $item = ConvertTo-HLACleanRemoteItem -Item ([pscustomobject]@{ Verdict = 'Caution'; Summary = 's'; Target = 't'; Findings = @($finding) })
            @($item.Findings[0].About)
        })
        $clean.Count | Should -Be 1
        $clean[0].Text | Should -Be 'bad <U+001B>[2J text'
    }
}

Describe 'No network' {
    It 'the facts functions call no web, no npm and no process' {
        Mock -ModuleName HaltLaunch Invoke-WebRequest { }
        Mock -ModuleName HaltLaunch Invoke-RestMethod { }
        Mock -ModuleName HaltLaunch Invoke-HLNative { }
        Mock -ModuleName HaltLaunch Start-Process { }
        $globals = Initialize-TestRoot
        $folder = Initialize-TestNpmPackage $globals 'offline-pkg' '{"name":"offline-pkg","version":"1.0.0","homepage":"https://example.com","scripts":{"postinstall":"x"}}'
        $code = Initialize-TestRoot
        InModuleScope HaltLaunch -Parameters @{ F = $folder; C = $code; G = $globals } {
            param($F, $C, $G)
            $null = Get-HLNpmPackageFact -PackagePath $F -CodeFolder $C
            $null = Get-HLUnknownNpmFact -Package @([pscustomobject]@{ Name = 'offline-pkg'; Version = '1.0.0' }) -CodeFolder $C -GlobalRoot @($G)
            $null = Get-HLExtensionFact -Path $F -Kind VSCode
            $null = Get-HLMcpFact -Server ([pscustomobject]@{ File = ''; Command = 'node'; Arguments = @(); Url = ''; Package = '' })
            $null = Get-HLFileFact -Path (Get-Process -Id $PID).Path
        }
        Should -Invoke -ModuleName HaltLaunch Invoke-WebRequest -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Invoke-RestMethod -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly
        Should -Invoke -ModuleName HaltLaunch Start-Process -Times 0 -Exactly
    }
}
