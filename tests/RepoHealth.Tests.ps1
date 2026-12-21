BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-12T12:00:00'), 'Utc')

    # Canned API answers, keyed by a piece of the URL. The mock below serves them; no
    # test here touches the network.
    $script:Api = @{}

    function Get-ApiObject {
        param([hashtable]$Data)
        $Data | ConvertTo-Json -Depth 8 | ConvertFrom-Json
    }

    function Get-RepoAnswer {
        param([hashtable]$Change = @{})
        $data = @{
            full_name        = 'good/project'
            created_at       = '2020-01-01T00:00:00Z'
            pushed_at        = '2026-12-01T00:00:00Z'
            archived         = $false
            disabled         = $false
            fork             = $false
            stargazers_count = 1500
            forks_count      = 200
            license          = @{ spdx_id = 'MIT' }
        }
        foreach ($key in $Change.Keys) { $data[$key] = $Change[$key] }
        Get-ApiObject $data
    }

    function Initialize-Api {
        param([hashtable]$Repo = @{}, [string]$OwnerCreated = '2015-06-01T00:00:00Z', [string[]]$People = @('ann', 'bob', 'cy'))
        $script:Api = @{
            repo         = Get-RepoAnswer $Repo
            user         = Get-ApiObject @{ login = 'good'; type = 'Organization'; created_at = $OwnerCreated }
            contributors = @($People | ForEach-Object { Get-ApiObject @{ login = $_; contributions = 5 } })
        }
    }

    function Get-Finding {
        param([object[]]$Findings, [string]$Like)
        @($Findings | Where-Object { $_.Title -like $Like })
    }

    function Get-PackageFile {
        param([hashtable]$Package)
        $json = $Package | ConvertTo-Json
        Get-ApiObject @{ encoding = 'base64'; content = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)) }
    }

    Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
        switch -Regex ($Uri) {
            '/contributors' { return $script:Api['contributors'] }
            '/contents/package\.json$' { return $script:Api['package'] }
            'api\.github\.com/users/' { return $script:Api['user'] }
            'api\.github\.com/repos/[^/]+/[^/]+$' { return $script:Api['repo'] }
            'securityscorecards' { return $script:Api['scorecard'] }
            'registry\.npmjs\.org' { return $script:Api['registry'] }
            'api\.socket\.dev' { return $script:Api['socket'] }
        }
        throw "Unexpected URL in test: $Uri"
    }
}

Describe 'ConvertTo-HLGitHubRepo' {
    It 'reads <Url>' -ForEach @(
        @{ Url = 'https://github.com/expressjs/express' }
        @{ Url = 'https://github.com/expressjs/express.git' }
        @{ Url = 'https://github.com/expressjs/express/tree/master/lib' }
        @{ Url = 'github.com/expressjs/express' }
        @{ Url = 'git@github.com:expressjs/express.git' }
        @{ Url = 'expressjs/express' }
        @{ Url = '  https://www.github.com/expressjs/express/  ' }
    ) {
        $r = InModuleScope HaltLaunch -Parameters @{ Url = $Url } { ConvertTo-HLGitHubRepo -Url $Url }
        $r.Owner | Should -Be 'expressjs'
        $r.Repo | Should -Be 'express'
        $r.WebUrl | Should -Be 'https://github.com/expressjs/express'
    }

    It 'keeps dots in repo names' {
        $r = InModuleScope HaltLaunch { ConvertTo-HLGitHubRepo -Url 'https://github.com/vercel/next.js' }
        $r.Repo | Should -Be 'next.js'
    }

    It 'refuses <Url>' -ForEach @(
        @{ Url = 'https://gitlab.com/owner/repo' }
        @{ Url = 'https://github.com.evil.example/owner/repo' }
        @{ Url = 'https://github.com/owner' }
        @{ Url = 'owner/repo/../../x' }
        @{ Url = 'owner/..' }
        @{ Url = 'bad_owner!/repo' }
        @{ Url = 'C:\Users\someone\repo' }
    ) {
        { InModuleScope HaltLaunch -Parameters @{ Url = $Url } { ConvertTo-HLGitHubRepo -Url $Url } } | Should -Throw
    }
}

Describe 'Get-HLGitHubRepoFinding' {
    BeforeAll {
        function Get-GitHubFinding {
            @(InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } {
                    Get-HLGitHubRepoFinding -Owner good -Repo project -Now $Now
                })
        }
    }

    It 'is all green or info for an established, active project' {
        Initialize-Api
        $f = @(Get-GitHubFinding)
        @($f | Where-Object { $_.Severity -in 'Red', 'Amber' }).Count | Should -Be 0
        @(Get-Finding $f 'The repo has been around for 6 years*').Count | Should -Be 1
        @(Get-Finding $f 'Recent commits*').Count | Should -Be 1
        @(Get-Finding $f '3 contributors*').Count | Should -Be 1
        @(Get-Finding $f 'Owner: good (organization*').Count | Should -Be 1
    }

    It 'does not count stars as a good sign' {
        Initialize-Api
        (Get-Finding (Get-GitHubFinding) '1500 stars*')[0].Severity | Should -Be 'Info'
    }

    It 'is red when the repo does not exist, and asks nothing else' {
        Initialize-Api
        $script:Api['repo'] = $null
        $f = @(Get-GitHubFinding)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Red'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -Scope It
    }

    It 'is red for a repo created 5 days ago' {
        Initialize-Api -Repo @{ created_at = '2026-12-07T12:00:00Z' }
        $hit = Get-Finding (Get-GitHubFinding) 'The repo is brand new*'
        $hit[0].Severity | Should -Be 'Red'
        $hit[0].Title | Should -Match '5 day'
    }

    It 'is amber for a repo created 3 months ago' {
        Initialize-Api -Repo @{ created_at = '2026-09-12T12:00:00Z' }
        (Get-Finding (Get-GitHubFinding) 'The repo is young*')[0].Severity | Should -Be 'Amber'
    }

    It 'is amber when nothing was pushed for over a year' {
        Initialize-Api -Repo @{ pushed_at = '2024-06-01T00:00:00Z' }
        (Get-Finding (Get-GitHubFinding) 'No commits for*')[0].Severity | Should -Be 'Amber'
    }

    It 'flags archived, disabled and forked repos' {
        Initialize-Api -Repo @{ archived = $true; disabled = $true; fork = $true; parent = @{ full_name = 'real/project' } }
        $f = @(Get-GitHubFinding)
        (Get-Finding $f '*archived*')[0].Severity | Should -Be 'Amber'
        (Get-Finding $f '*disabled*')[0].Severity | Should -Be 'Red'
        $fork = Get-Finding $f 'This is a fork*'
        $fork[0].Severity | Should -Be 'Amber'
        $fork[0].Detail | Should -Match 'real/project'
    }

    It 'says so when the address leads to a renamed repo' {
        Initialize-Api -Repo @{ full_name = 'other/renamed' }
        (Get-Finding (Get-GitHubFinding) '*different repo: other/renamed')[0].Severity | Should -Be 'Amber'
    }

    It 'is amber for a repo with almost no stars' {
        Initialize-Api -Repo @{ stargazers_count = 2 }
        (Get-Finding (Get-GitHubFinding) 'Almost nobody uses*')[0].Severity | Should -Be 'Amber'
    }

    It 'is red for an owner account created 10 days ago' {
        Initialize-Api -OwnerCreated '2026-12-02T12:00:00Z'
        (Get-Finding (Get-GitHubFinding) 'The owner account good is brand new*')[0].Severity | Should -Be 'Red'
    }

    It 'is amber for a single maintainer' {
        Initialize-Api -People @('solo')
        $hit = Get-Finding (Get-GitHubFinding) 'One person maintains*'
        $hit[0].Severity | Should -Be 'Amber'
        $hit[0].Title | Should -Match 'solo'
    }

    It 'reports a missing contributor list as info, not green' {
        Initialize-Api
        $script:Api['contributors'] = $null
        (Get-Finding (Get-GitHubFinding) 'GitHub lists no contributors*')[0].Severity | Should -Be 'Info'
    }

    It 'is NOT CHECKED (gap) when the contributor list cannot be read' {
        Initialize-Api
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
            if ($Uri -match '/contributors') { throw 'The operation has timed out' }
            switch -Regex ($Uri) {
                'api\.github\.com/users/' { return $script:Api['user'] }
                default { return $script:Api['repo'] }
            }
        }
        $hit = Get-Finding (Get-GitHubFinding) 'Could not read the list of contributors*'
        $hit[0].Severity | Should -Be 'Gap'
    }

    It 'is NOT CHECKED (gap) when the owner account lookup throws' {
        Initialize-Api
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
            if ($Uri -match 'api\.github\.com/users/') { throw 'The operation has timed out' }
            if ($Uri -match '/contributors') { return $script:Api['contributors'] }
            $script:Api['repo']
        }
        (Get-Finding (Get-GitHubFinding) 'Could not read the owner account*')[0].Severity | Should -Be 'Gap'
    }

    It 'stays info when GitHub answers but the owner account has no creation date' {
        Initialize-Api
        $script:Api['user'] = Get-ApiObject @{ login = 'good'; type = 'Organization' }
        (Get-Finding (Get-GitHubFinding) 'Could not read the owner account*')[0].Severity | Should -Be 'Info'
    }
}

Describe 'Get-HLScorecardFinding' {
    BeforeAll {
        function Get-ScorecardFinding {
            @(InModuleScope HaltLaunch { Get-HLScorecardFinding -Owner good -Repo project })
        }
        function Set-ScorecardAnswer {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
            param([double]$Score, [hashtable]$Checks = @{})
            $list = @($Checks.Keys | ForEach-Object { @{ name = $_; score = $Checks[$_]; reason = "reason for $_" } })
            $script:Api['scorecard'] = Get-ApiObject @{ date = '2026-12-07T00:00:00Z'; score = $Score; checks = $list }
        }
    }

    It 'is info when the repo has no result' {
        $script:Api['scorecard'] = $null
        $f = @(Get-ScorecardFinding)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
    }

    It 'is green at 7 or more' {
        Set-ScorecardAnswer -Score 8.2 -Checks @{ Maintained = 10; 'Code-Review' = 9 }
        $f = @(Get-ScorecardFinding)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Match '8\.2 out of 10'
    }

    It 'is amber below 7 and names the weakest checks' {
        Set-ScorecardAnswer -Score 3.1 -Checks @{ Maintained = 0; 'Code-Review' = 2; License = 10; Fuzzing = -1 }
        $f = @(Get-ScorecardFinding)
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'low'
        $f[0].Detail | Should -Match 'Maintained 0/10'
        $f[0].Detail | Should -Not -Match 'Fuzzing'
        $f[0].Detail | Should -Not -Match 'License'
    }

    It 'flags a dangerous workflow, shipped binaries and open vulnerabilities even with a good score' {
        Set-ScorecardAnswer -Score 7.5 -Checks @{ 'Dangerous-Workflow' = 0; 'Binary-Artifacts' = 8; Vulnerabilities = 10 }
        $f = @(Get-ScorecardFinding)
        (Get-Finding $f "*'Dangerous-Workflow'*")[0].Severity | Should -Be 'Amber'
        (Get-Finding $f "*'Binary-Artifacts'*")[0].Severity | Should -Be 'Amber'
        @(Get-Finding $f "*'Vulnerabilities'*").Count | Should -Be 0
    }
}

Describe 'Get-HLRepoNpmFinding' {
    BeforeAll {
        function Get-NpmFinding {
            @(InModuleScope HaltLaunch -Parameters @{ Now = $script:Now } {
                    Get-HLRepoNpmFinding -Owner good -Repo project -Now $Now
                })
        }
        function Initialize-Npm {
            param([string]$Published = '2026-06-01T00:00:00.000Z', [string]$RepoUrl = 'git+https://github.com/good/project.git')
            $script:Api['package'] = Get-PackageFile @{ name = 'good-project'; version = '2.0.0' }
            $script:Api['registry'] = Get-ApiObject @{
                name        = 'good-project'
                'dist-tags' = @{ latest = '2.0.0' }
                time        = @{ '2.0.0' = $Published }
                repository  = @{ type = 'git'; url = $RepoUrl }
                maintainers = @(@{ name = 'ann' }, @{ name = 'bob' })
            }
            $script:Api['socket'] = $null
        }
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
    }

    It 'says nothing when the repo has no package.json' {
        $script:Api['package'] = $null
        @(Get-NpmFinding).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -Scope It
    }

    It 'does not look up private packages' {
        Initialize-Npm
        $script:Api['package'] = Get-PackageFile @{ name = 'internal'; private = $true }
        $f = @(Get-NpmFinding)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It -ParameterFilter { $Uri -match 'npmjs' }
    }

    It 'never puts a strange package name into a URL' {
        Initialize-Npm
        $script:Api['package'] = Get-PackageFile @{ name = '../../-/user/token' }
        $f = @(Get-NpmFinding)
        $f[0].Severity | Should -Be 'Amber'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It -ParameterFilter { $Uri -match 'npmjs' }
    }

    It 'is green for a published package that points back at the repo' {
        Initialize-Npm
        $f = @(Get-NpmFinding)
        @($f | Where-Object { $_.Severity -in 'Red', 'Amber' }).Count | Should -Be 0
        (Get-Finding $f 'npm package good-project@2.0.0 is*')[0].Severity | Should -Be 'Green'
        (Get-Finding $f 'npm maintainers*')[0].Title | Should -Match 'ann, bob'
        @(Get-Finding $f 'Socket.dev was not asked*').Count | Should -Be 1
    }

    It 'is amber when the newest version is under 48 hours old' {
        Initialize-Npm -Published '2026-12-12T02:00:00.000Z'
        $hit = Get-Finding (Get-NpmFinding) '*published only 10 hours ago'
        $hit[0].Severity | Should -Be 'Amber'
    }

    It 'is amber when npm points at <RepoUrl>' -ForEach @(
        @{ RepoUrl = 'git+https://github.com/real/project.git' }
        @{ RepoUrl = 'https://github.com/good/project-other' }
        @{ RepoUrl = '' }
    ) {
        Initialize-Npm -RepoUrl $RepoUrl
        (Get-Finding (Get-NpmFinding) '*does not point at this repo')[0].Severity | Should -Be 'Amber'
    }

    It 'is NOT CHECKED (gap) when the package.json cannot be decoded' {
        $script:Api['package'] = Get-ApiObject @{ encoding = 'base64'; content = '{{{ not base64 !!!' }
        $f = @(Get-NpmFinding)
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'could not be read'
    }

    It 'says so when the name is not on npm' {
        Initialize-Npm
        $script:Api['registry'] = $null
        $f = @(Get-NpmFinding)
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
    }
}

Describe 'Get-HLSocketFinding' {
    BeforeAll {
        function Get-SocketFinding {
            @(InModuleScope HaltLaunch { Get-HLSocketFinding -Name '@scope/pkg' -Version '1.2.3' })
        }
        function Set-SocketAnswer {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
            param([double]$Supply, [double]$Vulnerability = 1)
            $script:Api['socket'] = Get-ApiObject @{
                supplyChainRisk = @{ score = $Supply }
                vulnerability   = @{ score = $Vulnerability }
                maintenance     = @{ score = 0.8 }
                quality         = @{ score = 0.9 }
                license         = @{ score = 1 }
            }
        }
        # A made-up value built at run time; nothing real is stored or sent.
        $script:FakeKey = New-Object securestring
        foreach ($char in ('test-' + 'key-000').ToCharArray()) { $script:FakeKey.AppendChar($char) }
        Mock -ModuleName HaltLaunch Get-HLSecret { $script:FakeKey }
    }

    It 'is skipped with an explanation when no key is stored' {
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        $f = @(Get-SocketFinding)
        $f[0].Severity | Should -Be 'Info'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It
    }

    It 'sends the key as a Bearer header and encodes scoped names' {
        Set-SocketAnswer -Supply 0.9
        $null = Get-SocketFinding
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -Scope It -ParameterFilter {
            $Uri -eq 'https://api.socket.dev/v0/npm/@scope%2Fpkg/1.2.3/score' -and $Headers['Authorization'] -eq 'Bearer test-key-000'
        }
    }

    It 'is green for good scores, and never repeats the key' {
        Set-SocketAnswer -Supply 0.9
        $f = @(Get-SocketFinding)
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'supply chain 90'
        ($f | ConvertTo-Json) | Should -Not -Match 'test-key'
    }

    It 'is amber for a middling supply-chain score or a poor vulnerability score' {
        Set-SocketAnswer -Supply 0.5
        (Get-SocketFinding)[0].Severity | Should -Be 'Amber'
        Set-SocketAnswer -Supply 0.9 -Vulnerability 0.2
        (Get-SocketFinding)[0].Severity | Should -Be 'Amber'
    }

    It 'is red for a very low supply-chain score' {
        Set-SocketAnswer -Supply 0.1
        (Get-SocketFinding)[0].Severity | Should -Be 'Red'
    }

    It 'is info when Socket has no score, and NOT CHECKED (gap) when the lookup fails' {
        $script:Api['socket'] = $null
        (Get-SocketFinding)[0].Severity | Should -Be 'Info'
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'The remote server returned an error: (401) Unauthorized.' }
        $f = @(Get-SocketFinding)
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'failed'
    }

    It 'is NOT CHECKED (gap) when a key is stored but the version is too odd to ask about' {
        $f = @(InModuleScope HaltLaunch { Get-HLSocketFinding -Name 'pkg' -Version '1.0 && x' })
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'odd version'
    }
}

Describe 'Test-HLRepository (check-repo)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        Mock -ModuleName HaltLaunch Show-HLResult { }
    }

    BeforeEach {
        Initialize-Api
        $script:Api['scorecard'] = $null
        $script:Api['package'] = $null
    }

    It 'is exported with the check-repo alias' {
        (Get-Alias check-repo).Definition | Should -Be 'Test-HLRepository'
    }

    It 'gives Go for an established project and saves a report' {
        $r = Test-HLRepository https://github.com/good/project -PassThru
        $r.Verdict | Should -Be 'Go'
        Test-Path -LiteralPath $r.JsonPath | Should -BeTrue
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
        $saved = Get-Content -LiteralPath $r.JsonPath -Raw | ConvertFrom-Json
        $saved.command | Should -Be 'check-repo'
        $saved.target | Should -Be 'https://github.com/good/project'
    }

    It 'gives Caution for a single-maintainer project' {
        Initialize-Api -People @('solo')
        (Test-HLRepository good/project -PassThru).Verdict | Should -Be 'Caution'
    }

    It 'gives Stop for a brand-new repo' {
        Initialize-Api -Repo @{ created_at = '2026-12-10T00:00:00Z' }
        Mock -ModuleName HaltLaunch Get-Date { $script:Now } -ParameterFilter { $PSBoundParameters.Count -eq 0 }
        (Test-HLRepository good/project -PassThru).Verdict | Should -Be 'Stop'
    }

    It 'gives Stop for a repo that does not exist and skips the other lookups' {
        $script:Api['repo'] = $null
        $r = Test-HLRepository good/project -PassThru
        $r.Verdict | Should -Be 'Stop'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It -ParameterFilter { $Uri -match 'scorecard|contents' }
    }

    It 'gives Caution, not Go, when GitHub cannot be reached' {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'The remote name could not be resolved' }
        $r = Test-HLRepository good/project -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        $failed = @($r.Findings | Where-Object { $_.Title -like '*could not run' })
        $failed.Count | Should -Be 3
        @($failed | Where-Object { $_.Severity -ne 'Gap' }).Count | Should -Be 0
    }

    It 'says to run it again, not to clone, when the result is Incomplete' {
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'The remote name could not be resolved' }
        $out = @(Test-HLRepository good/project 6>&1 | ForEach-Object { "$_" })
        $out | Should -Contain 'Some checks could not run (marked NOT CHECKED above). Run this again before you rely on the result.'
        @($out | Where-Object { $_ -like '*git clone*' }).Count | Should -Be 0
    }

    It 'still prints the clone hint on Go' {
        $out = @(Test-HLRepository https://github.com/good/project 6>&1 | ForEach-Object { "$_" })
        @($out | Where-Object { $_ -like 'Next: git clone https://github.com/good/project*' }).Count | Should -Be 1
        @($out | Where-Object { $_ -like '*Run this again*' }).Count | Should -Be 0
    }

    It 'gives Incomplete, not Go, when only the Scorecard lookup fails' {
        $script:Api['scorecard'] = $null
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
            if ($Uri -match 'securityscorecards') { throw 'The remote server returned an error: (503) Server Unavailable.' }
            switch -Regex ($Uri) {
                '/contributors' { return $script:Api['contributors'] }
                '/contents/package\.json$' { return $null }
                'api\.github\.com/users/' { return $script:Api['user'] }
                default { return $script:Api['repo'] }
            }
        }
        $r = Test-HLRepository good/project -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        ($r.Findings | Where-Object Title -like 'The Scorecard check could not run').Severity | Should -Be 'Gap'
    }

    It 'does not give Incomplete just because no Socket key is stored' {
        Initialize-Api
        $script:Api['package'] = Get-PackageFile @{ name = 'good-project'; version = '2.0.0' }
        $script:Api['registry'] = Get-ApiObject @{
            name        = 'good-project'
            'dist-tags' = @{ latest = '2.0.0' }
            time        = @{ '2.0.0' = '2026-06-01T00:00:00.000Z' }
            repository  = @{ type = 'git'; url = 'git+https://github.com/good/project.git' }
            maintainers = @(@{ name = 'ann' }, @{ name = 'bob' })
        }
        $script:Api['socket'] = $null
        $r = Test-HLRepository good/project -PassThru
        @($r.Findings | Where-Object Title -like 'Socket.dev was not asked (no API key stored)*').Count | Should -Be 1
        $r.Verdict | Should -Not -Be 'Incomplete'
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' }).Count | Should -Be 0
    }

    It 'refuses an address that is not GitHub' {
        { Test-HLRepository https://example.com/owner/repo } | Should -Throw '*Not a GitHub repo address*'
    }

    It 'returns nothing without -PassThru' {
        Test-HLRepository good/project | Should -BeNullOrEmpty
    }
}
