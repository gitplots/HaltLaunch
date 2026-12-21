BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-12T12:00:00'), 'Utc')

    # Canned pypi.org answer in the shape of GET /pypi/<name>/json. No test touches the network.
    function Get-PyPiAnswer {
        param([string]$Name = 'demo-pkg', [hashtable]$Releases = @{ '1.0.0' = '2020-01-01T00:00:00Z'; '1.1.0' = '2026-06-01T00:00:00Z' },
            [string]$Latest = '1.1.0', [string[]]$Yanked = @(), [string[]]$SourceOnly = @())
        $all = @{}
        foreach ($version in $Releases.Keys) {
            $type = if ($SourceOnly -contains $version) { 'sdist' } else { 'bdist_wheel' }
            $all[$version] = @(@{ upload_time_iso_8601 = $Releases[$version]; packagetype = $type; yanked = ($Yanked -contains $version); yanked_reason = 'broken build' })
        }
        @{ info = @{ name = $Name; version = $Latest; summary = 'A demo package.' }; releases = $all } | ConvertTo-Json -Depth 6 | ConvertFrom-Json
    }

    function Get-AuditAnswer {
        param([string[]]$Vulns = @())
        $list = @($Vulns | ForEach-Object { @{ id = $_; fix_versions = @('9.9.9'); description = 'x' } })
        $json = @{ dependencies = @(@{ name = 'demo-pkg'; version = '1.1.0'; vulns = $list }); fixes = @() } | ConvertTo-Json -Depth 6
        [pscustomobject]@{ ExitCode = 0; StdOut = $json; StdErr = ''; TimedOut = $false }
    }

    function Get-PackageObject {
        param([object]$Answer)
        $script:Answer = $Answer
        InModuleScope HaltLaunch { Get-HLPyPiPackage -Name 'demo-pkg' }
    }
}

Describe 'ConvertTo-HLPipSpec' {
    It 'reads a plain name and an exact version' {
        $a = InModuleScope HaltLaunch { ConvertTo-HLPipSpec -Spec 'Requests' }
        $a.Name | Should -Be 'Requests'
        $a.Version | Should -Be ''
        $b = InModuleScope HaltLaunch { ConvertTo-HLPipSpec -Spec 'typing_extensions==4.12.2' }
        $b.Name | Should -Be 'typing_extensions'
        $b.Normalized | Should -Be 'typing-extensions'
        $b.Version | Should -Be '4.12.2'
    }

    It 'refuses <Spec>' -ForEach @(
        @{ Spec = 'https://example.invalid/pkg.whl' }, @{ Spec = 'git+https://example.invalid/x' }, @{ Spec = '.\local' },
        @{ Spec = 'requests>=2' }, @{ Spec = '--index-url x' }, @{ Spec = 'a b' }, @{ Spec = 'pkg==1.0; calc' }
    ) {
        { InModuleScope HaltLaunch -Parameters @{ Spec = $Spec } { ConvertTo-HLPipSpec -Spec $Spec } } | Should -Throw '*Not a PyPI package name*'
    }
}

Describe 'Get-HLEditDistance' {
    It 'counts <Expected> edit(s) between <A> and <B>' -ForEach @(
        @{ A = 'requests'; B = 'requests'; Expected = 0 }
        @{ A = 'reqeusts'; B = 'requests'; Expected = 1 }
        @{ A = 'request'; B = 'requests'; Expected = 1 }
        @{ A = 'requestss'; B = 'requests'; Expected = 1 }
        @{ A = 'kitten'; B = 'sitting'; Expected = 3 }
        @{ A = ''; B = 'abc'; Expected = 3 }
    ) {
        InModuleScope HaltLaunch -Parameters @{ A = $A; B = $B } { Get-HLEditDistance -First $A -Second $B } | Should -Be $Expected
    }
}

Describe 'Get-HLTyposquatMatch' {
    BeforeAll {
        function Get-Match {
            param([string]$Name)
            InModuleScope HaltLaunch -Parameters @{ Name = $Name } {
                Get-HLTyposquatMatch -Name $Name -Popular @('requests', 'numpy', 'python-dateutil', 'beautifulsoup4', 'pip', 'six')
            }
        }
    }

    It 'recognises a popular name, ignoring case and separators' {
        (Get-Match 'Requests').IsPopular | Should -BeTrue
        (Get-Match 'python_dateutil').IsPopular | Should -BeTrue
    }

    It 'says <Name> looks like <Like>' -ForEach @(
        @{ Name = 'reqeusts'; Like = 'requests' }
        @{ Name = 'requestss'; Like = 'requests' }
        @{ Name = 'nunpy'; Like = 'numpy' }
        @{ Name = 'pythondateutil'; Like = 'python-dateutil' }
        @{ Name = 'python-requests'; Like = 'requests' }
        @{ Name = 'requests3'; Like = 'requests' }
        @{ Name = 'beautifulsoup'; Like = 'beautifulsoup4' }
    ) {
        (Get-Match $Name).LooksLike | Should -Contain $Like
    }

    It 'does not cry wolf for unrelated or very short names' {
        (Get-Match 'my-internal-tool').LooksLike.Count | Should -Be 0
        (Get-Match 'pix').LooksLike.Count | Should -Be 0
        (Get-Match 'sax').LooksLike.Count | Should -Be 0
    }

    It 'ships a list of popular names that includes the usual suspects' {
        $names = InModuleScope HaltLaunch { Get-HLPopularPyPiName }
        $names.Count | Should -BeGreaterThan 200
        $names | Should -Contain 'requests'
        @($names | Where-Object { $_ -cne ($_.ToLowerInvariant() -replace '[-_.]+', '-') }).Count | Should -Be 0
    }
}

Describe 'Get-HLPyPiPackage' {
    BeforeAll { Mock -ModuleName HaltLaunch Invoke-HLRestMethod { $script:Answer } }

    It 'reads versions, first upload and wheels' {
        $p = Get-PackageObject (Get-PyPiAnswer -SourceOnly '1.0.0' -Yanked '1.0.0')
        $p.LatestVersion | Should -Be '1.1.0'
        $p.ReleaseCount | Should -Be 2
        $p.FirstUploadUtc.Year | Should -Be 2020
        $p.Versions['1.0.0'].HasWheel | Should -BeFalse
        $p.Versions['1.0.0'].Yanked | Should -BeTrue
        $p.Versions['1.1.0'].HasWheel | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -ParameterFilter { $Uri -eq 'https://pypi.org/pypi/demo-pkg/json' -and $NotFoundAsNull }
    }

    It 'returns nothing for a package PyPI does not have' {
        Get-PackageObject $null | Should -BeNullOrEmpty
    }
}

Describe 'check-pip findings' {
    BeforeAll {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { $script:Answer }
        function Get-NameFinding {
            param([string]$Name, [object]$Package)
            @(InModuleScope HaltLaunch -Parameters @{ Name = $Name; Package = $Package; Now = $script:Now } {
                    Get-HLPipNameFinding -Name $Name -Package $Package -Now $Now
                })
        }
        function Get-AgeFinding {
            param([object]$Package, [string]$Version)
            @(InModuleScope HaltLaunch -Parameters @{ Package = $Package; Version = $Version; Now = $script:Now } {
                    Get-HLPipAgeFinding -Package $Package -Version $Version -Now $Now
                })
        }
    }

    It 'is green for a well-known name' {
        (Get-NameFinding 'requests' (Get-PackageObject (Get-PyPiAnswer)))[0].Severity | Should -Be 'Green'
    }

    It 'is red for a look-alike that is new on PyPI' {
        $young = Get-PackageObject (Get-PyPiAnswer -Releases @{ '0.0.1' = '2026-11-20T00:00:00Z' } -Latest '0.0.1')
        $f = Get-NameFinding 'reqeusts' $young
        $f[0].Severity | Should -Be 'Red'
        $f[0].Title | Should -Match 'misspelling of: requests'
    }

    It 'is red for a look-alike that does not exist at all' {
        (Get-NameFinding 'reqeusts' $null)[0].Severity | Should -Be 'Red'
    }

    It 'is amber for a look-alike that has been around for years' {
        (Get-NameFinding 'reqeusts' (Get-PackageObject (Get-PyPiAnswer)))[0].Severity | Should -Be 'Amber'
    }

    It 'is info for a name that resembles nothing on the list' {
        (Get-NameFinding 'my-internal-tool' (Get-PackageObject (Get-PyPiAnswer)))[0].Severity | Should -Be 'Info'
    }

    It 'is green for an established package and an old version' {
        $f = Get-AgeFinding (Get-PackageObject (Get-PyPiAnswer)) '1.1.0'
        @($f | Where-Object { $_.Severity -ne 'Green' }).Count | Should -Be 0
        $f.Count | Should -Be 2
    }

    It 'is amber for a version under 48 hours old' {
        $p = Get-PackageObject (Get-PyPiAnswer -Releases @{ '1.0.0' = '2020-01-01T00:00:00Z'; '1.1.0' = '2026-12-12T02:00:00Z' })
        $hit = @(Get-AgeFinding $p '1.1.0' | Where-Object { $_.Id -eq 'pip-version-new' })
        $hit[0].Severity | Should -Be 'Amber'
        $hit[0].Title | Should -Match '10 hours ago'
    }

    It 'is amber for a brand-new package' {
        $p = Get-PackageObject (Get-PyPiAnswer -Releases @{ '0.1.0' = '2026-12-01T00:00:00Z' } -Latest '0.1.0')
        @(Get-AgeFinding $p '0.1.0' | Where-Object { $_.Title -like '*is a new package*' })[0].Severity | Should -Be 'Amber'
    }

    It 'is amber for a withdrawn version and for a source-only version' {
        $p = Get-PackageObject (Get-PyPiAnswer -Yanked '1.1.0' -SourceOnly '1.1.0')
        $f = Get-AgeFinding $p '1.1.0'
        @($f | Where-Object { $_.Title -like '*withdrawn*' -and $_.Detail -like '*broken build*' }).Count | Should -Be 1
        @($f | Where-Object { $_.Id -eq 'pip-no-wheel' -and $_.Severity -eq 'Amber' }).Count | Should -Be 1
    }
}

Describe 'Get-HLPipVulnerabilityFinding' {
    BeforeAll {
        $script:Audit = Get-AuditAnswer
        $script:AuditPath = 'C:\tools\pip-audit.exe'
        $script:Requirement = ''
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { $script:AuditPath }
        Mock -ModuleName HaltLaunch Invoke-HLPipAudit {
            $script:Requirement = Get-Content -LiteralPath $RequirementsFile -Raw
            $script:Audit
        }
        function Get-VulnFinding { @(InModuleScope HaltLaunch { Get-HLPipVulnerabilityFinding -Name 'demo-pkg' -Version '1.1.0' }) }
    }

    It 'asks about exactly one pinned line and cleans up after itself' {
        $script:Audit = Get-AuditAnswer
        (Get-VulnFinding)[0].Severity | Should -Be 'Green'
        $script:Requirement.Trim() | Should -Be 'demo-pkg==1.1.0'
        @(Get-ChildItem -LiteralPath ([System.IO.Path]::GetTempPath()) -Filter 'haltlaunch-req-*.txt').Count | Should -Be 0
    }

    It 'is amber with the advisory ids and fix versions' {
        $script:Audit = Get-AuditAnswer -Vulns 'PYSEC-2099-1', 'GHSA-xxxx-yyyy-zzzz'
        $f = Get-VulnFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '^pip-audit: 2 known'
        $f[0].Detail | Should -Match 'PYSEC-2099-1 \(fixed in 9\.9\.9\)'
    }

    It 'is NOT CHECKED (gap), not green, when pip-audit gives no usable answer' {
        $script:Audit = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'network down'; TimedOut = $false }
        $f = Get-VulnFinding
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'NOT checked'
    }

    It 'stays amber, as before, when pip-audit is not installed' {
        $script:AuditPath = ''
        $f = Get-VulnFinding
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'not installed'
        $script:AuditPath = 'C:\tools\pip-audit.exe'
    }
}

Describe 'Install-HLPipPackage' {
    BeforeAll {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        $script:Blocks = @()
        $script:DryExit = 0
        Mock -ModuleName HaltLaunch Get-HLSafeChainPath { 'safe-chain-stand-in' }
        Mock -ModuleName HaltLaunch Invoke-HLSafeChain {
            $script:Calls.Add(@{ Tool = $Tool; Args = @($ArgumentList) })
            $index = [array]::IndexOf($ArgumentList, '--report')
            if ($index -ge 0 -and $script:DryExit -eq 0) {
                Set-Content -LiteralPath $ArgumentList[$index + 1] -Value '{"install":[{"metadata":{"name":"demo-pkg","version":"1.1.0"}},{"metadata":{"name":"helper-lib","version":"3.2.1"}}]}'
            }
            $exit = if ($index -ge 0) { $script:DryExit } else { 0 }
            [pscustomobject]@{ ExitCode = $exit; TimedOut = $false; Output = 'pip output'; Blocks = @($script:Blocks) }
        }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            # Pretend "python -m venv <folder>" worked.
            $folder = $ArgumentList[2]
            $null = New-Item -ItemType Directory -Path (Join-Path $folder 'Scripts') -Force
            Set-Content -LiteralPath (Join-Path $folder 'pyvenv.cfg') -Value 'home = x'
            Set-Content -LiteralPath (Join-Path $folder 'Scripts\python.exe') -Value 'placeholder'
            [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = ''; TimedOut = $false }
        }
        function Add-TestVenv {
            $folder = Join-Path $TestDrive ("venv-{0}" -f [guid]::NewGuid().ToString('N'))
            $null = New-Item -ItemType Directory -Path (Join-Path $folder 'Scripts') -Force
            Set-Content -LiteralPath (Join-Path $folder 'pyvenv.cfg') -Value 'home = x'
            Set-Content -LiteralPath (Join-Path $folder 'Scripts\python.exe') -Value 'placeholder'
            $folder
        }
        function Invoke-TestInstall {
            param([string]$Venv)
            @(InModuleScope HaltLaunch -Parameters @{ Venv = $Venv } { Install-HLPipPackage -Name 'demo-pkg' -Version '1.1.0' -Venv $Venv })
        }
    }

    BeforeEach {
        $script:Calls.Clear()
        $script:Blocks = @()
        $script:DryExit = 0
    }

    It 'installs the exact version into the venv, through Safe Chain, with ready-built files only' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $venv = Add-TestVenv
        $f = Invoke-TestInstall $venv
        $f[0].Title | Should -Match '^Installed demo-pkg==1\.1\.0'
        $script:Calls.Count | Should -Be 2
        foreach ($call in $script:Calls) {
            $call.Tool | Should -Be 'pip'
            $call.Args[0] | Should -Be '--python'
            $call.Args[1] | Should -Be (Join-Path $venv 'Scripts\python.exe')
            $call.Args | Should -Contain '--only-binary=:all:'
            $call.Args[-1] | Should -Be 'demo-pkg==1.1.0'
        }
        $script:Calls[0].Args | Should -Contain '--dry-run'
        $script:Calls[1].Args | Should -Not -Contain '--dry-run'
    }

    It 'lists every package that would be installed before asking' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $f = Invoke-TestInstall (Add-TestVenv)
        $f[0].Title | Should -Match 'Nothing was installed'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter {
            $Question -match 'demo-pkg==1\.1\.0, helper-lib==3\.2\.1' -and $GivesUp -match '1 extra package'
        }
        @($script:Calls | Where-Object { $_.Args -notcontains '--dry-run' }).Count | Should -Be 0
    }

    It 'refuses a folder that is not a virtual environment' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $folder = Join-Path $TestDrive 'plain-folder'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $f = Invoke-TestInstall $folder
        $f[0].Title | Should -Match 'not a Python virtual environment'
        $script:Calls.Count | Should -Be 0
    }

    It 'asks before creating a new virtual environment' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $f = Invoke-TestInstall (Join-Path $TestDrive 'new-venv-no')
        $f[0].Title | Should -Match 'No to creating'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly -Scope It
    }

    It 'creates the virtual environment on Yes, then installs' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $f = Invoke-TestInstall (Join-Path $TestDrive 'new-venv-yes')
        $f[0].Title | Should -Match '^Installed'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -Exactly -Scope It -ParameterFilter {
            $FilePath -eq 'python' -and $ArgumentList[0] -eq '-m' -and $ArgumentList[1] -eq 'venv'
        }
    }

    It 'is red and installs nothing when Safe Chain blocks it' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $script:Blocks = @([pscustomobject]@{ Package = 'helper-lib'; Version = '3.2.1'; Reason = 'Malware' })
        $f = Invoke-TestInstall (Add-TestVenv)
        $f[0].Severity | Should -Be 'Red'
        $f[0].Detail | Should -Match 'helper-lib 3\.2\.1: Malware'
        $script:Calls.Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'installs nothing when pip cannot work the install out' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $script:DryExit = 1
        $f = Invoke-TestInstall (Add-TestVenv)
        $f[0].Severity | Should -Be 'Amber'
        $script:Calls.Count | Should -Be 1
    }
}

Describe 'Test-HLPipPackage (check-pip)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:Audit = Get-AuditAnswer
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { $script:Answer }
        Mock -ModuleName HaltLaunch Get-HLPipAuditPath { 'C:\tools\pip-audit.exe' }
        Mock -ModuleName HaltLaunch Invoke-HLPipAudit { $script:Audit }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Get-Date { $script:Now } -ParameterFilter { $PSBoundParameters.Count -eq 0 }
        Mock -ModuleName HaltLaunch Install-HLPipPackage {
            [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'install step ran'; Detail = ''; Advice = ''; Source = 'Install' }
        }
    }

    BeforeEach {
        $script:Answer = Get-PyPiAnswer -Name 'requests'
        $script:Audit = Get-AuditAnswer
    }

    It 'is exported with the check-pip alias' {
        (Get-Alias check-pip).Definition | Should -Be 'Test-HLPipPackage'
    }

    It 'checks the newest version when none is given, gives Go and saves a report' {
        $r = Test-HLPipPackage requests -PassThru
        $r.Verdict | Should -Be 'Go'
        $r.Version | Should -Be '1.1.0'
        (Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json).target | Should -Be 'requests==1.1.0'
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly -Scope It
    }

    It 'gives Stop for a package that is not on PyPI' {
        $script:Answer = $null
        (Test-HLPipPackage reqeusts -PassThru).Verdict | Should -Be 'Stop'
    }

    It 'gives Stop for a version that does not exist' {
        (Test-HLPipPackage requests==9.9.9 -PassThru).Verdict | Should -Be 'Stop'
    }

    It 'gives Caution for known vulnerabilities' {
        $script:Audit = Get-AuditAnswer -Vulns 'PYSEC-2099-1'
        (Test-HLPipPackage requests==1.1.0 -PassThru).Verdict | Should -Be 'Caution'
    }

    It 'gives Incomplete, not Go, when PyPI cannot be reached' {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'no network' }
        $r = Test-HLPipPackage requests -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        $r.Findings[0].Severity | Should -Be 'Gap'
        $r.Findings[0].Title | Should -Match 'NOT checked'
    }

    It 'gives Incomplete, not Go, when a check cannot run' {
        Mock -ModuleName HaltLaunch Get-HLPipNameFinding { throw 'name check broke' }
        $r = Test-HLPipPackage requests -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        $hit = @($r.Findings | Where-Object { $_.Title -eq 'The Name check check could not run' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Gap'
    }

    It 'says to run it again, not to install, when the result is Incomplete' {
        Mock -ModuleName HaltLaunch Get-HLPipNameFinding { throw 'name check broke' }
        $r = Test-HLPipPackage requests -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        Should -Invoke -ModuleName HaltLaunch Write-Information -Times 1 -Exactly -Scope It -ParameterFilter { "$MessageData" -eq 'Some checks could not run (marked NOT CHECKED above). Run this again before you rely on the result.' }
        Should -Invoke -ModuleName HaltLaunch Write-Information -Times 0 -Exactly -Scope It -ParameterFilter { "$MessageData" -like '*-Install -Venv*' }
    }

    It 'still prints the install hint on Go' {
        (Test-HLPipPackage requests -PassThru).Verdict | Should -Be 'Go'
        Should -Invoke -ModuleName HaltLaunch Write-Information -Times 1 -Exactly -Scope It -ParameterFilter { "$MessageData" -like '*check-pip requests==1.1.0 -Install -Venv <folder>' }
    }

    It 'never installs without a virtual environment' {
        { Test-HLPipPackage requests -Install } | Should -Throw '*never installs into global Python*'
    }

    It 'runs the install step only after clean checks' {
        $r = Test-HLPipPackage requests -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        $r.Findings[-1].Title | Should -Be 'install step ran'
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'requests' -and $Version -eq '1.1.0' }
    }

    It 'refuses to install when anything is red' {
        $script:Answer = Get-PyPiAnswer -Name 'reqeusts' -Releases @{ '0.0.1' = '2026-12-01T00:00:00Z' } -Latest '0.0.1'
        $r = Test-HLPipPackage reqeusts -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        $r.Verdict | Should -Be 'Stop'
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly -Scope It
    }

    It 'on Incomplete asks first, naming what was not checked, and installs nothing on No' {
        Mock -ModuleName HaltLaunch Get-HLPipVulnerabilityFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $r = Test-HLPipPackage requests -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter {
            $Question -match 'could not run' -and $Question -match 'pip-audit check could not run' -and $Question -match 'Install anyway' -and $GivesUp -match 'NOT CHECKED'
        }
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly -Scope It
        @($r.Findings | Where-Object { $_.Source -eq 'Install' -and $_.Title -match 'Nothing was installed because some checks could not run' }).Count | Should -Be 1
    }

    It 'on Incomplete installs once on an explicit yes' {
        Mock -ModuleName HaltLaunch Get-HLPipVulnerabilityFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $null = Test-HLPipPackage requests -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 1 -Exactly -Scope It -ParameterFilter { $Name -eq 'requests' -and $Version -eq '1.1.0' }
    }

    It 'on Incomplete with nobody to ask installs nothing' {
        Mock -ModuleName HaltLaunch Get-HLPipVulnerabilityFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Test-HLUnattended { $true }
        $r = Test-HLPipPackage requests -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly -Scope It
        @($r.Findings | Where-Object { $_.Title -match 'Nothing was installed because some checks could not run' }).Count | Should -Be 1
    }

    It 'on Go does not ask the Incomplete question' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $null = Test-HLPipPackage requests -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It -ParameterFilter { $Question -match 'could not run' }
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 1 -Exactly -Scope It
    }

    It 'on Red with a Gap also present installs nothing and does not ask' {
        Mock -ModuleName HaltLaunch Get-HLPipVulnerabilityFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $script:Answer = Get-PyPiAnswer -Name 'reqeusts' -Releases @{ '0.0.1' = '2026-12-01T00:00:00Z' } -Latest '0.0.1'
        $r = Test-HLPipPackage reqeusts -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        $r.Verdict | Should -Be 'Stop'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly -Scope It
        @($r.Findings | Where-Object { $_.Title -match 'because there are red findings' }).Count | Should -Be 1
    }

    It 'refuses to install a source-only version' {
        $script:Answer = Get-PyPiAnswer -Name 'requests' -SourceOnly '1.1.0'
        $r = Test-HLPipPackage requests -Install -Venv (Join-Path $TestDrive 'v') -PassThru
        $r.Findings[-1].Title | Should -Match 'no ready-built file'
        Should -Invoke -ModuleName HaltLaunch Install-HLPipPackage -Times 0 -Exactly -Scope It
    }

    It 'refuses things that are not plain package names' {
        { Test-HLPipPackage 'https://example.invalid/x.whl' } | Should -Throw '*Not a PyPI package name*'
    }
}
