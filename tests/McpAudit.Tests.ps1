BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-12T12:00:00'), 'Utc')

    # A pretend .claude folder is built inside $TestDrive; the real one is never read.
    function Add-TestPlugin {
        param([string]$Root, [string]$RelativePath, [hashtable]$Manifest = @{}, [switch]$Hooks, [hashtable]$Mcp = $null,
            [string[]]$Scripts = @(), [int]$Skills = 0)
        $folder = Join-Path $Root "plugins\$RelativePath"
        $null = New-Item -ItemType Directory -Path (Join-Path $folder '.claude-plugin') -Force
        $Manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $folder '.claude-plugin\plugin.json')
        if ($Hooks) {
            $null = New-Item -ItemType Directory -Path (Join-Path $folder 'hooks') -Force
            Set-Content -LiteralPath (Join-Path $folder 'hooks\hooks.json') -Value '{"hooks":{}}'
        }
        if ($Mcp) { $Mcp | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $folder '.mcp.json') }
        foreach ($name in $Scripts) { Set-Content -LiteralPath (Join-Path $folder $name) -Value '# placeholder' }
        for ($i = 1; $i -le $Skills; $i++) {
            $null = New-Item -ItemType Directory -Path (Join-Path $folder "skills\s$i") -Force
            Set-Content -LiteralPath (Join-Path $folder "skills\s$i\SKILL.md") -Value '# skill'
        }
        $folder
    }

    function Add-TestSkill {
        param([string]$Root, [string]$RelativePath, [string[]]$Scripts = @())
        $folder = Join-Path $Root "skills\$RelativePath"
        $null = New-Item -ItemType Directory -Path $folder -Force
        Set-Content -LiteralPath (Join-Path $folder 'SKILL.md') -Value '# skill'
        foreach ($name in $Scripts) { Set-Content -LiteralPath (Join-Path $folder $name) -Value '# placeholder' }
    }

    function Get-TestServer {
        param([string]$Name = 'demo', [string]$Url = '', [string]$Command = '', [string]$Runner = '', [string]$Package = '',
            [object]$Pinned = $null, [string]$Transport = 'stdio', [string]$File = 'C:\cfg\.claude.json', [string]$PluginName = '',
            [string[]]$Arguments = @())
        $server = [pscustomobject]@{ File = $File; Scope = 'user'; Name = $Name; Transport = $Transport; Command = $Command
            Arguments = $Arguments; Url = $Url; Runner = $Runner; Package = $Package; Pinned = $Pinned }
        if ($PluginName) { $server | Add-Member -NotePropertyName PluginName -NotePropertyValue $PluginName }
        $server
    }

    function Get-ServerFinding {
        param([object[]]$Servers, [switch]$SkipOnline)
        @(InModuleScope HaltLaunch -Parameters @{ Servers = $Servers; SkipOnline = [bool]$SkipOnline; Now = $script:Now } {
                Get-HLMcpServerFinding -Servers $Servers -SkipOnline:$SkipOnline -Now $Now
            })
    }
}

Describe 'Get-HLClaudePlugin' {
    BeforeAll {
        $script:Root = Join-Path $TestDrive 'claude-a'
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Root 'plugins') -Force
        @{
            'official' = @{ source = @{ source = 'github'; repo = 'anthropics/claude-plugins-official' } }
            'my-mods'  = @{ source = @{ source = 'directory'; path = 'C:\mods' } }
            'gitplace' = @{ source = @{ source = 'git'; url = 'https://example.invalid/repo.git?token=abc123' } }
        } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $script:Root 'plugins\known_marketplaces.json')

        $null = Add-TestPlugin -Root $script:Root -RelativePath 'cache\official\formatter\1.2.0' -Manifest @{ name = 'formatter'; version = '1.2.0'; author = @{ name = 'Anthropic' } } -Skills 2
        $null = Add-TestPlugin -Root $script:Root -RelativePath 'cache\my-mods\hooky\0.1.0' -Manifest @{ name = 'hooky'; version = '0.1.0' } -Hooks -Scripts 'run.py'
        $null = Add-TestPlugin -Root $script:Root -RelativePath 'cache\gitplace\other\1.0.0' -Manifest @{ name = 'other' }
        $null = Add-TestPlugin -Root $script:Root -RelativePath 'synced\acct\abc' -Manifest @{ name = 'legal'; version = '1.3.0'; author = 'Someone' } -Mcp @{ mcpServers = @{ box = @{ type = 'http'; url = 'https://mcp.example.com/mcp' } } }
        $null = Add-TestPlugin -Root $script:Root -RelativePath '.trash\gone' -Manifest @{ name = 'gone' }
        $null = Add-TestPlugin -Root $script:Root -RelativePath 'marketplaces\official\plugins\catalogue-entry' -Manifest @{ name = 'catalogue-entry' }
        $script:Found = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root } { Get-HLClaudePlugin -Root $Root })
    }

    It 'lists installed plugins and skips the trash and the marketplace catalogues' {
        @($script:Found.Name | Sort-Object) | Should -Be @('formatter', 'hooky', 'legal', 'other')
    }

    It 'reads version, author, source and contents of a marketplace plugin' {
        $p = $script:Found | Where-Object { $_.Name -eq 'formatter' }
        $p.Version | Should -Be '1.2.0'
        $p.Author | Should -Be 'Anthropic'
        $p.SourceKind | Should -Be 'github'
        $p.Repo | Should -Be 'anthropics/claude-plugins-official'
        $p.Skills | Should -Be 2
        $p.HasHooks | Should -BeFalse
        $p.Scripts | Should -Be 0
    }

    It 'recognises a local-folder marketplace, hooks and script files' {
        $p = $script:Found | Where-Object { $_.Name -eq 'hooky' }
        $p.SourceKind | Should -Be 'local'
        $p.Origin | Should -Match 'C:\\mods'
        $p.HasHooks | Should -BeTrue
        $p.Scripts | Should -Be 1
    }

    It 'recognises plugins synced from the account and their MCP definitions' {
        $p = $script:Found | Where-Object { $_.Name -eq 'legal' }
        $p.SourceKind | Should -Be 'synced'
        $p.Author | Should -Be 'Someone'
        $p.HasMcp | Should -BeTrue
    }

    It 'never copies the query part of a marketplace address (it can hold a token)' {
        $p = $script:Found | Where-Object { $_.Name -eq 'other' }
        $p.Version | Should -Be ''
        $p.Origin | Should -Match 'example\.invalid/repo\.git'
        $p.Origin | Should -Not -Match 'abc123'
    }

    It 'reports nothing as a problem for a plugins folder that reads fine' {
        $problems = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root; P = $problems } { Get-HLClaudePlugin -Root $Root -Problem $P })
        $problems.Count | Should -Be 0
    }

    It 'reports a known_marketplaces.json and a plugin.json that cannot be read' {
        $root = Join-Path $TestDrive 'claude-broken'
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'plugins') -Force
        Set-Content -LiteralPath (Join-Path $root 'plugins\known_marketplaces.json') -Value '{ not json'
        $folder = Add-TestPlugin -Root $root -RelativePath 'cache\x\broken\1.0.0' -Manifest @{ name = 'broken' }
        Set-Content -LiteralPath (Join-Path $folder '.claude-plugin\plugin.json') -Value '{ not json'
        $problems = New-Object System.Collections.Generic.List[string]
        $found = @(InModuleScope HaltLaunch -Parameters @{ Root = $root; P = $problems } { Get-HLClaudePlugin -Root $Root -Problem $P })
        $found.Count | Should -Be 1
        $problems.Count | Should -Be 2
        ($problems -join '|') | Should -Match 'known_marketplaces\.json'
        ($problems -join '|') | Should -Match 'plugin\.json'
    }

    It 'reports a plugin folder whose files cannot be listed' {
        $root = Join-Path $TestDrive 'claude-unlistable'
        $folder = Add-TestPlugin -Root $root -RelativePath 'cache\x\p\1.0.0' -Manifest @{ name = 'p' }
        $problems = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Folder = $folder; P = $problems } {
                Mock Get-ChildItem { Write-Error 'Access to the path is denied.' } -ParameterFilter { $LiteralPath -eq $Folder -and $File -and $Recurse }
                Get-HLRunnableFileCount -Path $Folder -Problem $P
            })
        $problems.Count | Should -Be 1
    }

    It 'returns nothing when there is no plugins folder' {
        @(InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'none') } { Get-HLClaudePlugin -Root $Root }).Count | Should -Be 0
    }
}

Describe 'Get-HLClaudeSkill' {
    It 'lists skills, marks synced ones, counts scripts and skips the trash' {
        $root = Join-Path $TestDrive 'claude-skills'
        Add-TestSkill -Root $root -RelativePath 'notes'
        Add-TestSkill -Root $root -RelativePath 'synced\acct\pdf' -Scripts 'fill.py', 'read.md'
        Add-TestSkill -Root $root -RelativePath '.trash\old'
        $found = @(InModuleScope HaltLaunch -Parameters @{ Root = $root } { Get-HLClaudeSkill -Root $Root })
        @($found.Name | Sort-Object) | Should -Be @('notes', 'pdf')
        ($found | Where-Object { $_.Name -eq 'pdf' }).Synced | Should -BeTrue
        ($found | Where-Object { $_.Name -eq 'pdf' }).Scripts | Should -Be 1
        ($found | Where-Object { $_.Name -eq 'notes' }).Synced | Should -BeFalse
    }
}

Describe 'Get-HLMcpServerFinding' {
    BeforeAll {
        $script:Age = [pscustomobject]@{ PublishedUtc = [datetime]'2026-01-01'; IsTooNew = $false; Note = '' }
        Mock -ModuleName HaltLaunch Get-HLPackageAge { $script:Age }
    }

    BeforeEach { $script:Age = [pscustomobject]@{ PublishedUtc = [datetime]'2026-01-01'; IsTooNew = $false; Note = '' } }

    It 'is green when no servers are configured' {
        (Get-ServerFinding @())[0].Severity | Should -Be 'Green'
    }

    It 'is NOT CHECKED (gap) for a config file that cannot be read' {
        $f = Get-ServerFinding @((Get-TestServer -Transport 'unreadable' -Name ''))
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Match 'NOT checked'
    }

    It 'is amber for an unpinned package, with an id that is not the accept kind' {
        $f = Get-ServerFinding @((Get-TestServer -Name 'files' -Command 'npx' -Runner 'npx' -Package '@modelcontextprotocol/server-filesystem' -Pinned $false))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'mcp-unpinned-files'
        $f[0].Title | Should -Match 'not pinned'
        Should -Invoke -ModuleName HaltLaunch Get-HLPackageAge -Times 0 -Exactly -Scope It
    }

    It 'is green for a pinned package from a known scope, with its publish date' {
        $f = Get-ServerFinding @((Get-TestServer -Name 'files' -Command 'npx' -Runner 'npx' -Package '@modelcontextprotocol/server-filesystem@2026.1.14' -Pinned $true))
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'Published 2026-01-01'
        Should -Invoke -ModuleName HaltLaunch Get-HLPackageAge -Times 1 -Exactly -Scope It -ParameterFilter {
            $Ecosystem -eq 'npm' -and $Name -eq '@modelcontextprotocol/server-filesystem' -and $Version -eq '2026.1.14'
        }
    }

    It 'is amber for a pinned package from an unknown publisher' {
        $f = Get-ServerFinding @((Get-TestServer -Name 'thing' -Command 'npx' -Runner 'npx' -Package 'random-mcp@1.0.0' -Pinned $true))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'mcp-server-thing'
        $f[0].Title | Should -Match 'not on HaltLaunch''s list of known sources'
    }

    It 'is amber for a pinned version under 48 hours old, even from a known scope' {
        $script:Age = [pscustomobject]@{ PublishedUtc = [datetime]'2026-12-12'; IsTooNew = $true; Note = '' }
        $f = Get-ServerFinding @((Get-TestServer -Name 'files' -Command 'npx' -Runner 'npx' -Package '@modelcontextprotocol/server-filesystem@9.9.9' -Pinned $true))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'under 48 hours old'
    }

    It 'asks PyPI for uvx packages' {
        $null = Get-ServerFinding @((Get-TestServer -Name 'py' -Command 'uvx' -Runner 'uvx' -Package 'mcp-server-git==2026.1.14' -Pinned $true))
        Should -Invoke -ModuleName HaltLaunch Get-HLPackageAge -Times 1 -Exactly -Scope It -ParameterFilter {
            $Ecosystem -eq 'pypi' -and $Name -eq 'mcp-server-git' -and $Version -eq '2026.1.14'
        }
    }

    It 'looks nothing up with -SkipOnline' {
        $null = Get-ServerFinding @((Get-TestServer -Command 'npx' -Runner 'npx' -Package 'random-mcp@1.0.0' -Pinned $true)) -SkipOnline
        Should -Invoke -ModuleName HaltLaunch Get-HLPackageAge -Times 0 -Exactly -Scope It
    }

    It 'stays a finding, not a crash, when the publish date cannot be looked up' {
        Mock -ModuleName HaltLaunch Get-HLPackageAge { throw 'no network' }
        $f = Get-ServerFinding @((Get-TestServer -Command 'npx' -Runner 'npx' -Package 'random-mcp@1.0.0' -Pinned $true))
        $f[0].Detail | Should -Match 'could not be looked up'
        $gap = @($f | Where-Object Severity -eq 'Gap')
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match 'publish date .* NOT checked'
    }

    It 'gives no gap for a publish date that was looked up, or when the registry answered without one' {
        $script:Age = [pscustomobject]@{ PublishedUtc = $null; IsTooNew = $false; Note = 'Version 1.0.0 not found on the npm registry.' }
        $f = Get-ServerFinding @((Get-TestServer -Command 'npx' -Runner 'npx' -Package 'random-mcp@1.0.0' -Pinned $true))
        @($f | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'is green for a remote server on a known host and amber for an unknown one' {
        (Get-ServerFinding @((Get-TestServer -Name 'gh' -Url 'https://api.githubcopilot.com' -Transport 'http')))[0].Severity | Should -Be 'Green'
        $f = Get-ServerFinding @((Get-TestServer -Name 'odd' -Url 'https://mcp.example.invalid' -Transport 'http'))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'mcp-server-odd'
    }

    It 'is amber for an unencrypted remote address but only info for one on this PC' {
        (Get-ServerFinding @((Get-TestServer -Name 'plain' -Url 'http://mcp.example.invalid' -Transport 'http')))[0].Title | Should -Match 'without encryption'
        (Get-ServerFinding @((Get-TestServer -Name 'mine' -Url 'http://127.0.0.1:8080' -Transport 'http')))[0].Severity | Should -Be 'Info'
    }

    It 'never shows the arguments of a local program (they can hold keys)' {
        $marker = 'sk-' + 'not-a-real-key'
        $f = Get-ServerFinding @((Get-TestServer -Name 'local' -Command 'python' -Arguments 'server.py', "--key=$marker"))
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'python'
        "$($f[0].Title) $($f[0].Detail) $($f[0].Advice)" | Should -Not -Match 'not-a-real-key'
        $f[0].Detail | Should -Match '2 argument'
    }

    It 'groups the remote connectors a plugin offers into one info line' {
        $f = Get-ServerFinding @(
            (Get-TestServer -Name 'slack' -Url 'https://mcp.slack.example.invalid' -Transport 'http' -PluginName 'legal')
            (Get-TestServer -Name 'box' -Url 'https://mcp.box.example.invalid' -Transport 'http' -PluginName 'legal')
            (Get-TestServer -Name 'gmail' -PluginName 'legal')
        )
        @($f).Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match "Plugin 'legal' offers 3 MCP connector"
        $f[0].Detail | Should -Match 'slack \(mcp\.slack\.example\.invalid\)'
        $f[0].Detail | Should -Match 'Placeholders with no program or address: gmail'
    }

    It 'still judges a package that a plugin downloads and runs' {
        $f = Get-ServerFinding @((Get-TestServer -Name 'tool' -Command 'npx' -Runner 'npx' -Package 'random-mcp' -Pinned $false -PluginName 'legal'))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Detail | Should -Match "Defined by plugin 'legal'"
    }

    It 'reports the same server once when two files define it identically' {
        $f = Get-ServerFinding @(
            (Get-TestServer -Name 'odd' -Url 'https://mcp.example.invalid' -Transport 'http' -File 'C:\a.json')
            (Get-TestServer -Name 'odd' -Url 'https://mcp.example.invalid' -Transport 'http' -File 'C:\b.json')
        )
        @($f).Count | Should -Be 1
    }
}

Describe 'Get-HLClaudePluginFinding' {
    BeforeAll {
        function Get-PluginFinding {
            param([object[]]$Plugins = @(), [object[]]$Skills = @())
            @(InModuleScope HaltLaunch -Parameters @{ Plugins = $Plugins; Skills = $Skills } {
                    Get-HLClaudePluginFinding -Plugins $Plugins -Skills $Skills
                })
        }
        function Get-TestPlugin {
            param([string]$Name = 'demo', [string]$Kind = 'synced', [string]$Repo = '', [bool]$Hooks = $false, [bool]$Mcp = $false,
                [int]$Scripts = 0, [string]$Version = '1.0.0')
            [pscustomobject]@{ Name = $Name; Version = $Version; Author = ''; SourceKind = $Kind; Repo = $Repo; Origin = "origin of $Name"
                Path = "C:\p\$Name"; Skills = 1; HasHooks = $Hooks; HasMcp = $Mcp; Scripts = $Scripts }
        }
        function Get-TestSkillObject {
            param([string]$Name = 'notes', [bool]$Synced = $false, [int]$Scripts = 0)
            [pscustomobject]@{ Name = $Name; Synced = $Synced; Path = "C:\s\$Name"; Scripts = $Scripts; Changed = (Get-Date '2026-12-01') }
        }
    }

    It 'is green when there is nothing' {
        (Get-PluginFinding)[0].Severity | Should -Be 'Green'
    }

    It 'is green for a plugin from a known marketplace, even with hooks' {
        $f = Get-PluginFinding -Plugins @((Get-TestPlugin -Kind 'github' -Repo 'anthropics/claude-plugins-official' -Hooks $true))
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Match '1\.0\.0'
    }

    It 'is amber for hooks or scripts from a source that is not on the list' {
        $f = Get-PluginFinding -Plugins @((Get-TestPlugin -Name 'Hooky Thing' -Hooks $true), (Get-TestPlugin -Name 'scripty' -Kind 'github' -Repo 'someone/else' -Scripts 3))
        @($f | Where-Object { $_.Severity -eq 'Amber' }).Count | Should -Be 2
        $f[0].Id | Should -Be 'claude-plugin-hooky-thing'
        $f[0].Detail | Should -Match 'hooks \(commands that run by themselves'
        $f[1].Detail | Should -Match '3 script or program file'
    }

    It 'lists instruction-only plugins in one info line, saying when no version is stated' {
        $f = Get-PluginFinding -Plugins @((Get-TestPlugin -Name 'words' -Version ''), (Get-TestPlugin -Name 'connectors' -Mcp $true))
        @($f).Count | Should -Be 1
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match '^2 plugin'
        $f[0].Detail | Should -Match 'words \(no version stated'
    }

    It 'is amber for a local skill with scripts, info for synced or text-only skills' {
        $f = Get-PluginFinding -Skills @((Get-TestSkillObject -Name 'mystery' -Scripts 2), (Get-TestSkillObject -Name 'pdf' -Synced $true -Scripts 8), (Get-TestSkillObject))
        $amber = @($f | Where-Object { $_.Severity -eq 'Amber' })
        $amber.Count | Should -Be 1
        $amber[0].Id | Should -Be 'claude-skill-mystery'
        $info = @($f | Where-Object { $_.Severity -eq 'Info' })
        $info[0].Title | Should -Match '^2 stand-alone skill'
        $info[0].Detail | Should -Match 'pdf \(synced from your claude\.ai account, 8 script file'
    }
}

Describe 'Get-HLMcpAudit (audit-mcp)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:AcceptedFile = Join-Path $TestDrive 'accepted-list.json'
        $script:Root = Join-Path $TestDrive 'claude-audit'
        $script:Config = Join-Path $TestDrive 'claude-audit.json'
        $script:Marker = 'ghp_' + 'placeholder-not-real'
        $null = Add-TestPlugin -Root $script:Root -RelativePath 'synced\acct\abc' -Manifest @{ name = 'legal'; version = '1.3.0' } -Mcp @{
            mcpServers = @{ box = @{ type = 'http'; url = 'https://mcp.box.example.invalid/mcp'; headers = @{ Authorization = "Bearer $($script:Marker)" } } }
        }
        $null = Add-TestPlugin -Root $script:Root -RelativePath 'cache\somewhere\hooky\0.1.0' -Manifest @{ name = 'hooky'; version = '0.1.0' } -Hooks
        Add-TestSkill -Root $script:Root -RelativePath 'notes'

        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
        Mock -ModuleName HaltLaunch Get-HLClaudeRoot { $script:Root }
        Mock -ModuleName HaltLaunch Get-HLMcpConfigFile { $script:Config }
        Mock -ModuleName HaltLaunch Get-HLPackageAge { [pscustomobject]@{ PublishedUtc = [datetime]'2026-01-01'; IsTooNew = $false; Note = '' } }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Write-Warning { }

        function Initialize-TestConfig {
            param([hashtable]$Servers)
            @{ mcpServers = $Servers } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:Config
        }
    }

    BeforeEach {
        if (Test-Path -LiteralPath $script:AcceptedFile) { Remove-Item -LiteralPath $script:AcceptedFile -Force }
        Initialize-TestConfig @{ files = @{ command = 'npx'; args = @('-y', '@modelcontextprotocol/server-filesystem@2026.1.14'); env = @{ API_TOKEN = $script:Marker } } }
    }

    It 'is exported with the audit-mcp alias' {
        (Get-Alias audit-mcp).Definition | Should -Be 'Get-HLMcpAudit'
    }

    It 'lists servers, plugin connectors, plugins and skills, and saves a report' {
        $r = Get-HLMcpAudit -PassThru
        $r.Verdict | Should -Be 'Caution'
        @($r.Findings | Where-Object { $_.Severity -eq 'Green' -and $_.Title -like "MCP server 'files'*pinned*" }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Title -like "Plugin 'legal' offers 1 MCP connector*" }).Count | Should -Be 1
        $amber = @($r.Findings | Where-Object { $_.Severity -eq 'Amber' })
        $amber.Count | Should -Be 1
        $amber[0].Advice | Should -Match 'audit-mcp -Accept claude-plugin-hooky -Reason'
        @($r.Findings | Where-Object { $_.Title -like '1 stand-alone skill*' }).Count | Should -Be 1
        Test-Path -LiteralPath $r.JsonPath | Should -BeTrue
    }

    It 'never writes tokens from config files into the report' {
        $r = Get-HLMcpAudit -PassThru
        Get-Content -LiteralPath $r.JsonPath -Raw | Should -Not -Match 'placeholder-not-real'
        Get-Content -LiteralPath $r.TextPath -Raw | Should -Not -Match 'placeholder-not-real'
    }

    It 'shows a remote server as scheme://host[:port] only: a key in the path, query or user part is in no text, json or title' {
        $secrets = 'SECRETUSER', 'SECRETPATH', 'SECRETQUERY'
        Initialize-TestConfig @{
            remote = @{ type = 'http'; url = 'https://SECRETUSER@mcp.example.invalid:8443/v1/SECRETPATH?key=SECRETQUERY' }
            plain  = @{ type = 'http'; url = 'http://mcp2.example.invalid/SECRETPATH?key=SECRETQUERY' }
            mine   = @{ type = 'http'; url = 'http://127.0.0.1:9000/SECRETPATH?key=SECRETQUERY' }
        }
        $r = Get-HLMcpAudit -PassThru
        $all = (Get-Content -LiteralPath $r.JsonPath -Raw) + (Get-Content -LiteralPath $r.TextPath -Raw) + ($r.Findings | ConvertTo-Json -Depth 6)
        foreach ($secret in $secrets) { $all | Should -Not -Match $secret }
        $remote = @($r.Findings | Where-Object { $_.Title -like "MCP server 'remote'*" })
        $remote.Count | Should -Be 1
        $remote[0].Title | Should -Match ([regex]::Escape('https://mcp.example.invalid:8443'))
        (@($r.Findings | Where-Object { $_.Title -like "MCP server 'plain' connects without encryption to http://mcp2.example.invalid *" -or $_.Title -like "MCP server 'plain' connects without encryption to http://mcp2.example.invalid" }).Count) | Should -Be 1
        (@($r.Findings | Where-Object { $_.Title -like "MCP server 'mine'*reached at http://127.0.0.1:9000" }).Count) | Should -Be 1
    }

    It 'keeps the finding id and fingerprint computed from the full address, so an acceptance still matches' {
        Initialize-TestConfig @{ remote = @{ type = 'http'; url = 'https://mcp.example.invalid/v1/a' } }
        $a = @((Get-HLMcpAudit -PassThru -SkipOnline).Findings | Where-Object { $_.Title -like "MCP server 'remote'*" })[0]
        Initialize-TestConfig @{ remote = @{ type = 'http'; url = 'https://mcp.example.invalid/v1/b' } }
        $b = @((Get-HLMcpAudit -PassThru -SkipOnline).Findings | Where-Object { $_.Title -like "MCP server 'remote'*" })[0]
        $a.Id | Should -Be 'mcp-server-remote'
        $b.Id | Should -Be $a.Id
        # Mcp.ps1 already cuts the address to scheme://host[:port] when it reads the config, so both are the same here.
        $a.Fingerprint | Should -Be $b.Fingerprint
    }

    It 'gives Go after the plugin is accepted, and Caution again after -Unaccept' {
        (Get-HLMcpAudit -Accept claude-plugin-hooky -Reason 'my own plugin' -PassThru).Verdict | Should -Be 'Go'
        (Get-HLMcpAudit -PassThru).Verdict | Should -Be 'Go'
        (Get-HLMcpAudit -Unaccept claude-plugin-hooky -PassThru).Verdict | Should -Be 'Caution'
    }

    It 'flags an unpinned server and does not offer to accept it' {
        Initialize-TestConfig @{ files = @{ command = 'npx'; args = @('-y', '@modelcontextprotocol/server-filesystem') } }
        $r = Get-HLMcpAudit -PassThru
        $hit = @($r.Findings | Where-Object { $_.Title -like '*not pinned*' })
        $hit.Count | Should -Be 1
        $hit[0].Severity | Should -Be 'Amber'
        $hit[0].Advice | Should -Not -Match '-Accept'
        { Get-HLMcpAudit -Accept mcp-unpinned-files -Reason 'x' } | Should -Throw '*cannot be accepted*'
    }

    It 'skips the lookups and says so with -SkipOnline' {
        $r = Get-HLMcpAudit -SkipOnline -PassThru
        $skipped = @($r.Findings | Where-Object { $_.Title -like 'Online lookups were skipped*' })
        $skipped.Count | Should -Be 1
        $skipped[0].Severity | Should -Be 'Gap'
        $r.Verdict | Should -Be 'Incomplete'
        Should -Invoke -ModuleName HaltLaunch Get-HLPackageAge -Times 0 -Exactly -Scope It
    }

    It 'is Incomplete, not Go, when a config file is broken or a check cannot run' {
        Set-Content -LiteralPath $script:Config -Value '{ not json'
        $r = Get-HLMcpAudit -PassThru
        @($r.Findings | Where-Object { $_.Title -like '*NOT checked*' -and $_.Severity -eq 'Gap' }).Count | Should -Be 1
        $r.Verdict | Should -Be 'Incomplete'
        Mock -ModuleName HaltLaunch Get-HLClaudePlugin { throw 'disk error' }
        @((Get-HLMcpAudit -PassThru).Findings | Where-Object { $_.Title -like '*could not be read*' -and $_.Severity -eq 'Gap' }).Count | Should -Be 1
    }

    It 'is Incomplete when a plugin check throws, and the skills folder cannot be read' {
        Mock -ModuleName HaltLaunch Get-HLClaudePluginFinding { throw 'plugin check broke' }
        @((Get-HLMcpAudit -PassThru).Findings | Where-Object { $_.Title -eq 'The Plugins and skills check could not run' -and $_.Severity -eq 'Gap' }).Count | Should -Be 1
        Mock -ModuleName HaltLaunch Get-HLClaudeSkill { throw 'skills broke' }
        @((Get-HLMcpAudit -PassThru).Findings | Where-Object { $_.Title -eq 'The skills folder could not be read' -and $_.Severity -eq 'Gap' }).Count | Should -Be 1
    }

    It 'says so (gap) when a plugin or skill file could not be read, and not when all read fine' {
        @((Get-HLMcpAudit -PassThru).Findings | Where-Object { $_.Severity -eq 'Gap' }).Count | Should -Be 0
        Mock -ModuleName HaltLaunch Get-HLClaudePlugin {
            $list = Get-Variable -Name Problem -ValueOnly -ErrorAction SilentlyContinue
            if ($null -ne $list) { $list.Add('known_marketplaces.json: not valid JSON') }
        }
        $r = Get-HLMcpAudit -PassThru
        $hit = @($r.Findings | Where-Object { $_.Severity -eq 'Gap' })
        $hit.Count | Should -Be 1
        $hit[0].Title | Should -Match 'could not be read, so they were NOT fully checked'
        $hit[0].Detail | Should -Match 'known_marketplaces\.json'
    }
}
