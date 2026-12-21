# What must hold before HaltLaunch is published: no real person's details in a test fixture, one
# credit line for the tool some ideas resemble, the credits and trademark lines on the front page,
# the note on VirusTotal's terms, and where the list of popular Python packages came from.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    function Get-Page([string]$Relative) { [IO.File]::ReadAllText((Join-Path $script:Root $Relative)) }
    # Files that are not published (tools\New-PublicCopy.ps1 leaves them out).
    $script:NotShipped = '\\\.git\\|\\docs\\superpowers\\|\\docs\\owner-notes\.md$|\\docs\\build-prompt\.md$|\\(CLAUDE|HANDOFF|KICKOFF)\.md$|\\dist\\|\\\.superpowers\\|\\\.claude\\'
}

Describe 'Test fixtures hold nothing about a real person' {
    It 'no fixture holds an email address, other than made-up ones' {
        $allowed = '(?i)@(example\.(com|org|net)|[\w.-]+\.(test|invalid|example|localhost)|users\.noreply\.github\.com|noreply\.[\w.-]+)$|^noreply@|^git@'
        $hits = foreach ($file in Get-ChildItem -LiteralPath (Join-Path $script:Root 'tests\fixtures') -Recurse -File | Where-Object { $_.Length -lt 5MB }) {
            $text = try { [IO.File]::ReadAllText($file.FullName) } catch { '' }
            foreach ($m in [regex]::Matches($text, '[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}')) {
                if ($m.Value -notmatch $allowed) { "$($file.Name): $($m.Value.Substring(0, 2))..." }
            }
        }
        @($hits) | Should -BeNullOrEmpty
    }
    It 'the pip-audit fixture has short made-up descriptions, not copied advisory text' {
        $data = ConvertFrom-Json (Get-Page 'tests\fixtures\scan-tools\pip-audit-vulns.json')
        $descriptions = @($data.dependencies | ForEach-Object { $_.vulns } | ForEach-Object { [string]$_.description })
        $descriptions.Count | Should -BeGreaterThan 0
        foreach ($d in $descriptions) {
            $d | Should -Match '^Made-up test description \d+\.$'
        }
    }
}

Describe 'The credit for similar ideas' {
    BeforeAll { $script:Needle = 'git-' + 'bouncer' }
    It 'is this one line on the reports page' {
        $page = Get-Page 'docs\reference\reports-and-verdicts.md'
        $page.Contains("Similar ideas (an Incomplete verdict, and showing hidden characters as visible markers) appear in $($script:Needle) (https://github.com/ylove/$($script:Needle), Apache-2.0).") | Should -BeTrue
        $page | Should -Not -Match '\*\*Credit\.\*\*'
        $page | Should -Not -Match 'verdict\.js|sanitize\.js|inspired by'
    }
    It 'is named only there and in the third-party notices' {
        $pattern = '(?i)git[- ]?' + 'bouncer'
        $hits = foreach ($file in Get-ChildItem -LiteralPath $script:Root -Recurse -File | Where-Object { $_.FullName -notmatch $script:NotShipped -and $_.Length -lt 5MB }) {
            $text = try { [IO.File]::ReadAllText($file.FullName) } catch { '' }
            if ($text -match $pattern) { $file.FullName.Substring($script:Root.Length + 1).Replace('/', '\') }
        }
        @($hits | Sort-Object) | Should -Be @('docs\reference\reports-and-verdicts.md', 'THIRD-PARTY-NOTICES.md')
        ([regex]::Matches((Get-Page 'docs\reference\reports-and-verdicts.md'), $pattern)).Count | Should -Be 2
    }
}

Describe 'The front page credits and trademark line' {
    BeforeAll { $script:Readme = Get-Page 'README.md' }
    It 'has a Credits section that says what HaltLaunch was built with' {
        $script:Readme | Should -Match '(?m)^## Credits\s*$'
        $script:Readme.Contains('Built with Claude Code by Anthropic.') | Should -BeTrue
    }
    It 'says product names belong to their owners and nobody named endorses HaltLaunch, right beside it' {
        $at = $script:Readme.IndexOf('## Credits')
        $section = $script:Readme.Substring($at)
        $section | Should -Match 'belong to their owners'
        $section | Should -Match 'not affiliated with or endorsed by'
        $section | Should -Match 'Anthropic does not endorse or maintain HaltLaunch'
    }
}

Describe 'The online-lookups page' {
    It 'says the free VirusTotal key is for non-commercial use, and what to do at work' {
        $page = Get-Page 'docs\addons\online-lookups.md'
        $page.Contains("The free VirusTotal API key is for non-commercial use only, and it can't be used in commercial products or business workflows. If you'd run HaltLaunch at work, check VirusTotal's terms first or use a paid key. The free key allows 500 lookups a day, 4 per minute.") | Should -BeTrue
    }
}

Describe 'The list of popular Python packages' {
    It 'the check-pip page says where it came from' {
        $page = Get-Page 'docs\reference\check-pip.md'
        $page | Should -Match 'put together by hand for HaltLaunch'
        $page | Should -Match 'not a copy of a published list'
    }
}
