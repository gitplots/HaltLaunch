# Task 11 of the easy-setup plan: the documentation says only what the code has. Nothing is run here:
# the pages are read as text, the setup scripts are parsed (never started), and the add-on catalog is
# read from its file.

BeforeDiscovery {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Catalog = @((Get-Content -LiteralPath (Join-Path $script:Root 'HaltLaunch\Data\addons.json') -Raw | ConvertFrom-Json).addons)
    $script:AddonCases = @($script:Catalog | ForEach-Object { @{ Id = $_.id; Page = $_.page } })
    $script:Terms = @('lockfile', 'MCP server', 'container', 'hash', 'fingerprint', 'digest', 'pickle file', 'execution policy', 'admin window', 'add-on', 'basic check', 'override', 'sandbox mode')
    $script:TermCases = @($script:Terms | ForEach-Object { @{ Term = $_ } })
    $script:ReferencePages = @(
        'setup-scripts', 'settings', 'overrides', 'sandbox-mode', 'commands', 'check-repo', 'check-installer', 'check-model',
        'check-pip', 'audit-extensions', 'audit-mcp', 'run-isolated', 'baseline-and-post-run-check', 'scan-repo',
        'reports-and-verdicts', 'lockdown-audit', 'scan-system', 'automation', 'dashboard', 'accepted-findings',
        'known-gaps', 'claude-code-hook', 'desktop-app', 'tests', 'check-update', 'supported-systems'
    )
    $script:ReferenceCases = @($script:ReferencePages | ForEach-Object { @{ Name = $_ } })
}

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Catalog = @((Get-Content -LiteralPath (Join-Path $script:Root 'HaltLaunch\Data\addons.json') -Raw | ConvertFrom-Json).addons)
    $script:Terms = @('lockfile', 'MCP server', 'container', 'hash', 'fingerprint', 'digest', 'pickle file', 'execution policy', 'admin window', 'add-on', 'basic check', 'override', 'sandbox mode')
    $script:Readme = Join-Path $script:Root 'README.md'
    $script:Glossary = Join-Path $script:Root 'docs\glossary.md'
    $script:AddonPages = @(Get-ChildItem -LiteralPath (Join-Path $script:Root 'docs\addons') -Filter '*.md' -File -ErrorAction SilentlyContinue)
    $script:AllPages = @(
        Get-Item -LiteralPath $script:Readme
        $script:AddonPages
        Get-ChildItem -LiteralPath (Join-Path $script:Root 'docs\reference') -Filter '*.md' -File -ErrorAction SilentlyContinue
        Get-Item -LiteralPath $script:Glossary -ErrorAction SilentlyContinue
        Get-Item -LiteralPath (Join-Path $script:Root 'docs\owner-notes.md') -ErrorAction SilentlyContinue
    )
    $script:FrontPages = @(Get-Item -LiteralPath $script:Readme; $script:AddonPages; Get-Item -LiteralPath $script:Glossary -ErrorAction SilentlyContinue)

    # The names in a script's param block (read by syntax tree; the script is never started).
    function Get-ParamName([string]$Script) {
        $path = Join-Path $script:Root "setup\$Script"
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $names + @('WhatIf', 'Confirm', 'Verbose', 'Debug')
    }

    # Text that is code: fenced lines and inline `code`.
    function Get-CodeSpan([string]$Text) {
        $inFence = $false
        foreach ($line in ($Text -split "`r?`n")) {
            if ($line -match '^\s*```') { $inFence = -not $inFence; continue }
            if ($inFence) { $line; continue }
            foreach ($m in [regex]::Matches($line, '`([^`]+)`')) { $m.Groups[1].Value }
        }
    }
}

Describe 'Docs: add-on pages' {
    It 'every catalog page value is a file that exists: <Id>' -ForEach $script:AddonCases {
        Test-Path -LiteralPath (Join-Path $script:Root $Page) -PathType Leaf | Should -BeTrue
    }

    It 'has the six headings, in this order, and no others: <Id>' -ForEach $script:AddonCases {
        $text = Get-Content -LiteralPath (Join-Path $script:Root $Page) -Raw
        $headings = @(($text -split "`r?`n") | Where-Object { $_ -match '^## ' } | ForEach-Object { $_.Substring(3).Trim() })
        $headings | Should -Be @('What it lets you do', 'What it installs, and from where', 'What you need first', 'Set it up', 'Check it worked', 'Remove it')
    }

    It 'has a single title and a "Not proven live" line: <Id>' -ForEach $script:AddonCases {
        $text = Get-Content -LiteralPath (Join-Path $script:Root $Page) -Raw
        @(($text -split "`r?`n") | Where-Object { $_ -match '^# ' }).Count | Should -Be 1
        $text | Should -Match 'Not proven live'
    }

    It 'names the catalog setup and remove lines: <Id>' -ForEach $script:AddonCases {
        $text = Get-Content -LiteralPath (Join-Path $script:Root $Page) -Raw
        $entry = $script:Catalog | Where-Object { $_.id -eq $Id }
        foreach ($step in @($entry.setup) + @($entry.remove)) {
            # The page may spell the line as the catalog does, or inside a "powershell.exe ... -File" line.
            $script = ([string]$step.command -split '\s+')[0] -replace '^\.\\setup\\', ''
            $text | Should -Match ([regex]::Escape($script))
        }
    }

    It 'never writes a version number: <Id>' -ForEach $script:AddonCases {
        $text = Get-Content -LiteralPath (Join-Path $script:Root $Page) -Raw
        $text | Should -Not -Match '\b\d+\.\d+\.\d+\b'
    }

    It 'has a page for every file in docs\addons' {
        $ids = @($script:Catalog | ForEach-Object { Split-Path -Leaf $_.page })
        foreach ($file in $script:AddonPages) { $ids | Should -Contain $file.Name }
    }
}

Describe 'Docs: the front page' {
    It 'is a short front door' {
        @(Get-Content -LiteralPath $script:Readme).Count | Should -BeLessOrEqual 110
    }

    It 'has nothing about the owner or a build stage' {
        $text = Get-Content -LiteralPath $script:Readme -Raw
        $text | Should -Not -Match 'Stage'
        $text | Should -Not -Match 'C:\\Users\\'
    }

    It 'has nothing personal in the front page, the add-on pages or the glossary: <_>' -ForEach @('C:\\Users\\', 'Bitdefender', '[\w.+-]+@[\w-]+\.[\w.]+') {
        $pattern = $_
        foreach ($page in $script:FrontPages) {
            (Get-Content -LiteralPath $page.FullName -Raw) | Should -Not -Match $pattern -Because $page.Name
        }
    }

    It 'links only into the folders the ZIP carries' {
        $text = Get-Content -LiteralPath $script:Readme -Raw
        $targets = @([regex]::Matches($text, '\]\(([^)#]+)(#[^)]*)?\)') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notmatch '^https?:' })
        $targets.Count | Should -BeGreaterThan 5
        foreach ($target in $targets) { $target | Should -Match '^(docs/(addons/|reference/|glossary\.md$)|(LICENSE|NOTICE|THIRD-PARTY-NOTICES\.md|SECURITY\.md|THREAT_MODEL\.md|CONTRIBUTING\.md)$)' }
    }

    It 'names only aliases the module exports' {
        $manifest = Import-PowerShellDataFile -LiteralPath (Join-Path $script:Root 'HaltLaunch\HaltLaunch.psd1')
        $text = Get-Content -LiteralPath $script:Readme -Raw
        $table = @(($text -split "`r?`n") | Where-Object { $_ -match '^\|' -and $_ -match '\|\s*`' })
        $table.Count | Should -BeGreaterThan 6
        foreach ($row in $table) {
            $cells = @($row.Trim('|') -split '\|')
            $command = ($cells[-1] -replace '`', '').Trim()
            if ($command -match '^(check-|scan-|run-|audit-|lockdown-|baseline|post-run-)') {
                $first = ($command -split '\s+')[0]
                $manifest.AliasesToExport | Should -Contain $first
            }
        }
    }

    It 'has the "which check do I want?" table with the eight situations' {
        $text = Get-Content -LiteralPath $script:Readme -Raw
        $text | Should -Match '(?i)which check do I want'
        foreach ($situation in @('found a project on GitHub', 'downloaded an installer', 'downloaded a project folder', 'try an AI model', 'install a Python package', 'run something I do not trust', 'what is on this PC', 'installed something and want to see what it changed')) {
            $text | Should -Match ([regex]::Escape($situation))
        }
    }

    It 'says what GO (basic check) means and that no account is needed' {
        $text = Get-Content -LiteralPath $script:Readme -Raw
        $text | Should -Match ([regex]::Escape('GO (basic check)'))
        $text | Should -Match '(?i)no account'
        $text | Should -Match ([regex]::Escape('What it is'))
        $text | Should -Match ([regex]::Escape('When it arrived'))
        $text | Should -Match ([regex]::Escape('Is anything using it'))
    }
}

Describe 'Docs: setup scripts and switches' {
    It 'every setup script named in a page exists, and every switch after it is in its param block' {
        $checked = 0
        foreach ($page in @($script:FrontPages + $script:AddonPages | Sort-Object FullName -Unique)) {
            $text = Get-Content -LiteralPath $page.FullName -Raw
            foreach ($span in @(Get-CodeSpan -Text $text)) {
                foreach ($m in [regex]::Matches($span, 'setup\\([A-Za-z0-9-]+\.ps1)''?([^|;]*)')) {
                    $names = Get-ParamName -Script $m.Groups[1].Value
                    $names | Should -Not -BeNullOrEmpty -Because "$($page.Name) names setup\$($m.Groups[1].Value)"
                    foreach ($s in [regex]::Matches($m.Groups[2].Value, '(?<=^|\s)-([A-Za-z]+)')) {
                        $names | Should -Contain $s.Groups[1].Value -Because "$($page.Name): setup\$($m.Groups[1].Value) -$($s.Groups[1].Value)"
                        $checked++
                    }
                }
            }
        }
        $checked | Should -BeGreaterThan 10
    }

    It 'every setup script named anywhere in the pages exists' {
        foreach ($page in $script:AllPages) {
            $text = Get-Content -LiteralPath $page.FullName -Raw
            foreach ($m in [regex]::Matches($text, 'setup\\([A-Za-z0-9-]+\.ps1)')) {
                Test-Path -LiteralPath (Join-Path $script:Root "setup\$($m.Groups[1].Value)") | Should -BeTrue -Because "$($page.Name) names $($m.Value)"
            }
        }
    }
}

Describe 'Docs: plain text' {
    It 'every page is plain ASCII (no curly quotes or long dashes)' {
        foreach ($page in $script:AllPages) {
            $bytes = [System.IO.File]::ReadAllBytes($page.FullName)
            @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0 -Because $page.Name
        }
    }
}

Describe 'Docs: links' {
    It 'every relative link resolves' {
        $count = 0
        foreach ($page in $script:AllPages) {
            $text = Get-Content -LiteralPath $page.FullName -Raw
            foreach ($m in [regex]::Matches($text, '\]\(([^)\s]+)\)')) {
                $target = $m.Groups[1].Value
                if ($target -match '^(https?:|mailto:|#)') { continue }
                $path = ($target -split '#')[0]
                if (-not $path) { continue }
                $full = [System.IO.Path]::GetFullPath((Join-Path -Path (Split-Path -Parent $page.FullName) -ChildPath ($path -replace '/', '\')))
                Test-Path -LiteralPath $full | Should -BeTrue -Because "$($page.Name) links to $target"
                $count++
            }
        }
        $count | Should -BeGreaterThan 20
    }

    It 'no page says "see ... below" any more' {
        foreach ($page in $script:AllPages) {
            (Get-Content -LiteralPath $page.FullName -Raw) | Should -Not -Match '(?i)\bsee\b[^.\r\n]*\bbelow\b' -Because $page.Name
        }
    }
}

Describe 'Docs: the glossary' {
    It 'explains <Term>' -ForEach $script:TermCases {
        $text = Get-Content -LiteralPath $script:Glossary -Raw
        $text | Should -Match ('(?im)^\*\*[^*\r\n]*' + [regex]::Escape($Term) + '[^*\r\n]*\*\*')
    }

    It 'is linked from every add-on page that uses one of its terms' {
        $hits = 0
        foreach ($page in $script:AddonPages) {
            $text = Get-Content -LiteralPath $page.FullName -Raw
            $uses = @($script:Terms | Where-Object { $text -match ('(?i)\b' + [regex]::Escape($_) + '\b') })
            if ($uses.Count -gt 0) {
                $text | Should -Match '\]\(\.\./glossary\.md' -Because "$($page.Name) uses: $($uses -join ', ')"
                $hits++
            }
        }
        $hits | Should -BeGreaterThan 0
    }
}

Describe 'Docs: the reference pages' {
    It 'exists: <Name>' -ForEach $script:ReferenceCases {
        Test-Path -LiteralPath (Join-Path $script:Root "docs\reference\$Name.md") -PathType Leaf | Should -BeTrue
    }


    It 'has a front page that does not link to the owner-notes page' {
        (Get-Content -LiteralPath $script:Readme -Raw) | Should -Not -Match 'owner-notes'
    }

    It 'explains the basic check and the three facts about an item' {
        $text = Get-Content -LiteralPath (Join-Path $script:Root 'docs\reference\reports-and-verdicts.md') -Raw
        $text | Should -Match ([regex]::Escape('GO (basic check)'))
        $text | Should -Match ([regex]::Escape('About this item'))
        $text | Should -Match ([regex]::Escape('Is anything using it'))
    }

    It 'the hook page is the one code advice points at' {
        $hits = @(Get-ChildItem -LiteralPath (Join-Path $script:Root 'HaltLaunch') -Recurse -File -Include '*.ps1' |
                Select-String -Pattern 'docs\\reference\\[a-z0-9-]+\.md' -AllMatches |
                ForEach-Object { $_.Matches } | ForEach-Object { $_.Value } | Sort-Object -Unique)
        foreach ($ref in $hits) { Test-Path -LiteralPath (Join-Path $script:Root $ref) | Should -BeTrue -Because $ref }
    }
}
