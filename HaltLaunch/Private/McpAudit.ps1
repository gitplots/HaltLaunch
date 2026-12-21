# audit-mcp: list Claude Code's MCP servers, plugins and skills with where they come from and
# whether they are pinned. Reads config files only. Environment variables, headers and
# command arguments in those files can hold tokens, so they are never copied into a report.

function Get-HLClaudeRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-HLHomePath -ChildPath '.claude'
}

function Get-HLRunnableFileCount {
    <#
    .SYNOPSIS
        How many script or program files a folder holds (things that could be run).
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        # Folders and files that could not be read are added here, so the caller can say the count is not complete.
        [System.Collections.Generic.List[string]]$Problem
    )

    $types = @('.py', '.sh', '.js', '.mjs', '.cjs', '.ts', '.ps1', '.psm1', '.bat', '.cmd', '.exe', '.dll', '.rb', '.pl')
    $count = 0
    $listFailed = $null
    $all = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable listFailed)
    if ($listFailed -and $null -ne $Problem) { $Problem.Add("${Path}: some folders could not be listed") }
    foreach ($file in $all) {
        if ($file.FullName -match '[\\/](node_modules|\.git|\.in_use)[\\/]') { continue }
        if ($types -contains $file.Extension.ToLowerInvariant()) { $count++; continue }
        if ($file.Extension -ne '' -or $file.Length -lt 2) { continue }
        # A file with no extension that starts with "#!" is a script too (for example hooks/session-start).
        try {
            $stream = [System.IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite')
            try { if ($stream.ReadByte() -eq 0x23 -and $stream.ReadByte() -eq 0x21) { $count++ } }
            finally { $stream.Dispose() }
        }
        catch {
            Write-Verbose "Could not read $($file.FullName): $($_.Exception.Message)"
            if ($null -ne $Problem) { $Problem.Add("$($file.FullName): could not be read") }
        }
    }
    $count
}

function Get-HLClaudePlugin {
    <#
    .SYNOPSIS
        Claude Code plugins on disk: every folder under <.claude>\plugins that has a
        .claude-plugin\plugin.json, except the trash and the marketplace catalogues.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Root = (Get-HLClaudeRoot),

        # Files and folders that could not be read are added here (the caller says so in a finding).
        [System.Collections.Generic.List[string]]$Problem
    )

    $plugins = Join-Path -Path $Root -ChildPath 'plugins'
    if (-not (Test-Path -LiteralPath $plugins -PathType Container)) { return }

    $marketplaces = @{}
    $known = Join-Path -Path $plugins -ChildPath 'known_marketplaces.json'
    if (Test-Path -LiteralPath $known -PathType Leaf) {
        try {
            $doc = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $known -Raw)
            foreach ($name in @($doc.Keys)) {
                $entry = $doc[$name]
                if ($entry -isnot [System.Collections.IDictionary] -or -not $entry.ContainsKey('source')) { continue }
                $from = $entry['source']
                if ($from -isnot [System.Collections.IDictionary]) { continue }
                $kind = if ($from.ContainsKey('source')) { [string]$from['source'] } else { '' }
                $where = ''
                foreach ($key in @('repo', 'url', 'path')) { if (-not $where -and $from.ContainsKey($key)) { $where = [string]$from[$key] } }
                # Keep only scheme + host + path of URLs: a query can carry a token.
                $marketplaces[$name] = [pscustomobject]@{ Kind = $kind; Where = ($where -split '[?#]')[0] }
            }
        }
        catch {
            Write-Verbose "known_marketplaces.json could not be read: $($_.Exception.Message)"
            if ($null -ne $Problem) { $Problem.Add("${known}: could not be read, so where the plugins came from is not known") }
        }
    }

    $manifests = @(Get-ChildItem -LiteralPath $plugins -Filter 'plugin.json' -File -Recurse -Force -Depth 8 -ErrorAction SilentlyContinue |
            Where-Object { $_.Directory.Name -eq '.claude-plugin' -and $_.FullName -notmatch '[\\/]\.trash[\\/]|[\\/]plugins[\\/]marketplaces[\\/]|[\\/]node_modules[\\/]' })
    foreach ($manifest in $manifests) {
        $folder = $manifest.Directory.Parent.FullName
        $parts = @($folder.Substring($plugins.Length).Trim('\', '/') -split '[\\/]')
        try { $doc = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $manifest.FullName -Raw -Encoding UTF8) }
        catch {
            $doc = @{}
            if ($null -ne $Problem) { $Problem.Add("$($manifest.FullName): could not be read, so its hooks and servers are not known") }
        }
        if ($doc -isnot [System.Collections.IDictionary]) { $doc = @{} }

        $name = if ($doc.ContainsKey('name') -and $doc['name']) { [string]$doc['name'] } else { Split-Path -Leaf $folder }
        $author = ''
        if ($doc.ContainsKey('author')) {
            if ($doc['author'] -is [System.Collections.IDictionary] -and $doc['author'].ContainsKey('name')) { $author = [string]$doc['author']['name'] }
            elseif ($doc['author'] -is [string]) { $author = $doc['author'] }
        }

        $origin = 'unknown'
        $sourceKind = 'other'
        $repo = ''
        if ($parts[0] -eq 'cache' -and $parts.Count -ge 2) {
            $market = $marketplaces[$parts[1]]
            if ($null -ne $market -and $market.Kind -eq 'github') {
                $sourceKind = 'github'; $repo = $market.Where; $origin = "marketplace '$($parts[1])' (GitHub: $repo)"
            }
            elseif ($null -ne $market -and $market.Kind -eq 'directory') {
                $sourceKind = 'local'; $origin = "a folder on this PC: $($market.Where)"
            }
            elseif ($null -ne $market) {
                $sourceKind = 'other'; $origin = "marketplace '$($parts[1])' ($($market.Kind): $($market.Where))"
            }
            else { $origin = "marketplace '$($parts[1])' (no longer on the marketplace list)" }
        }
        elseif ($parts[0] -eq 'synced') {
            $sourceKind = 'synced'; $origin = 'synced from your claude.ai account'
        }

        [pscustomobject]@{
            Name       = $name
            Version    = if ($doc.ContainsKey('version') -and $doc['version']) { [string]$doc['version'] } else { '' }
            Author     = $author
            SourceKind = $sourceKind
            Repo       = $repo
            Origin     = $origin
            Path       = $folder
            Skills     = @(Get-ChildItem -LiteralPath $folder -Filter 'SKILL.md' -File -Recurse -Force -ErrorAction SilentlyContinue).Count
            HasHooks   = ((Test-Path -LiteralPath (Join-Path $folder 'hooks\hooks.json')) -or $doc.ContainsKey('hooks'))
            HasMcp     = ((Test-Path -LiteralPath (Join-Path $folder '.mcp.json')) -or $doc.ContainsKey('mcpServers'))
            Scripts    = Get-HLRunnableFileCount -Path $folder -Problem $Problem
            Fingerprint = Get-HLFolderFingerprint -Path $folder
        }
    }
}

function Get-HLClaudeSkill {
    <#
    .SYNOPSIS
        Stand-alone Claude Code skills: folders with a SKILL.md under <.claude>\skills.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Root = (Get-HLClaudeRoot),

        # Folders that could not be read are added here (the caller says so in a finding).
        [System.Collections.Generic.List[string]]$Problem
    )

    $skills = Join-Path -Path $Root -ChildPath 'skills'
    if (-not (Test-Path -LiteralPath $skills -PathType Container)) { return }
    foreach ($file in @(Get-ChildItem -LiteralPath $skills -Filter 'SKILL.md' -File -Recurse -Force -Depth 5 -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -notmatch '[\\/]\.trash[\\/]' })) {
        $relative = $file.Directory.FullName.Substring($skills.Length).Trim('\', '/')
        [pscustomobject]@{
            Name    = $file.Directory.Name
            Synced  = ($relative -match '^synced([\\/]|$)')
            Path    = $file.Directory.FullName
            Scripts = Get-HLRunnableFileCount -Path $file.Directory.FullName -Problem $Problem
            Fingerprint = Get-HLFolderFingerprint -Path $file.Directory.FullName
            Changed = $file.LastWriteTime
        }
    }
}

function Get-HLMcpServerFinding {
    <#
    .SYNOPSIS
        One finding per MCP server: where it comes from and whether it is pinned.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Servers = @(),

        [switch]$SkipOnline,

        [datetime]$Now = (Get-Date)
    )

    $source = 'MCP servers'
    $known = Get-HLKnownSource
    $scopes = @($known.mcpNpmScopes)
    $hosts = @($known.mcpHosts)

    foreach ($server in @($Servers | Where-Object { $_.Transport -eq 'unreadable' })) {
        New-HLFinding -Severity Gap -Source $source -Title "Could not read $($server.File), so its MCP servers were NOT checked" `
            -Detail 'The file is not valid JSON.' -Advice 'Open the file and fix it, or run "claude mcp list".'
    }
    $real = @($Servers | Where-Object { $_.Transport -ne 'unreadable' })
    if ($real.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title 'No MCP servers are configured in the files HaltLaunch knows about'
        return
    }

    $seen = @{}
    $byPlugin = [ordered]@{}
    foreach ($server in @($real | Sort-Object Name, File)) {
        # A plugin's servers are tagged with the plugin's name by audit-mcp.
        $plugin = [string](Get-HLJsonValue $server 'PluginName')
        $key = "$($server.Name)|$($server.Url)|$($server.Command)|$($server.Package)|$plugin"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true

        $where = if ($plugin) { "Defined by plugin '$plugin' in $($server.File)." } else { "Defined in $($server.File) [$($server.Scope)]." }
        # What an acceptance of this server is tied to. Arguments are left out: they can hold keys.
        $print = @{ Version = [string]$server.Package; Parts = @([string]$server.Runner, [string]$server.Command, [string]$server.Url) }
        $id = ConvertTo-HLFindingId -Prefix 'mcp-server' -Name $server.Name
        if ($plugin -and -not $byPlugin.Contains($plugin)) {
            $byPlugin[$plugin] = @{ Remote = (New-Object System.Collections.Generic.List[string]); Empty = (New-Object System.Collections.Generic.List[string]) }
        }

        if (-not $server.Url -and -not $server.Command) {
            if ($plugin) { $byPlugin[$plugin].Empty.Add($server.Name) }
            else {
                New-HLFinding -Severity Info -Source $source -Title "MCP server '$($server.Name)' has no program or address in its entry" `
                    -Detail "$where It is a placeholder (for example for a claude.ai connector); nothing runs from this entry."
            }
            continue
        }

        if ($server.Url) {
            # What is SHOWN is scheme://host[:port] only (a key can sit in the path, query or user part);
            # the id, fingerprint and the tests below keep using the full value that was read.
            $shownUrl = Get-HLUrlOrigin -Url ([string]$server.Url)
            $shownHost = $shownUrl -replace '^https?://', ''
            $hostName = ($server.Url -replace '^https?://', '' -replace ':\d+$', '').ToLowerInvariant()
            $local = ($hostName -in 'localhost', '127.0.0.1', '[::1]')
            if ($plugin -and -not $local -and $server.Url -match '^https://') {
                # Listed once per plugin below: a plugin only offers these; none runs anything on this PC.
                $byPlugin[$plugin].Remote.Add("$($server.Name) ($shownHost)")
                continue
            }
            $knownHost = (@($hosts | Where-Object { $hostName -eq $_ -or $hostName.EndsWith(".$_") }).Count -gt 0)
            if ($server.Url -notmatch '^https://' -and -not $local) {
                New-HLFinding -Severity Amber -Source $source -Id $id -Title "MCP server '$($server.Name)' connects without encryption to $shownUrl" `
                    -Detail "$where Anything Claude sends it can be read or changed on the way." -Advice 'Use an https address, or remove the server.' |
                    Add-HLFindingFingerprint @print |
                    Add-HLItemFact -Fact @(Get-HLMcpFact -Server $server)
            }
            elseif ($local) {
                New-HLFinding -Severity Info -Source $source -Title "MCP server '$($server.Name)' is a program on this PC, reached at $shownUrl" -Detail $where |
                    Add-HLItemFact -Fact @(Get-HLMcpFact -Server $server)
            }
            elseif ($knownHost) {
                New-HLFinding -Severity Green -Source $source -Title "MCP server '$($server.Name)' is a remote service at $shownUrl (a known host)" `
                    -Detail "$where A remote server runs on the provider's computers; there is no version to pin."
            }
            else {
                New-HLFinding -Severity Amber -Source $source -Id $id -Title "MCP server '$($server.Name)' is a remote service at $shownUrl, which is not on HaltLaunch's list of known hosts" `
                    -Detail "$where A remote server sees whatever Claude sends to its tools, and what it sends back is read by Claude as trusted tool output." `
                    -Advice 'Check who runs that address. Remove the server if you do not use it.' | Add-HLFindingFingerprint @print |
                    Add-HLItemFact -Fact @(Get-HLMcpFact -Server $server)
            }
            continue
        }

        if ($null -eq $server.Pinned) {
            $program = if ($server.Command) { $server.Command } else { '(no command)' }
            New-HLFinding -Severity Info -Source $source -Title "MCP server '$($server.Name)' runs a program already on this PC: $program" `
                -Detail "$where It was started with $(@($server.Arguments).Count) argument(s), not shown because arguments can hold keys. Nothing is downloaded by name when it starts, so there is no version to pin; what it runs is whatever is in that program or script now." |
                Add-HLItemFact -Fact @(Get-HLMcpFact -Server $server)
            continue
        }

        $package = if ($server.Package) { $server.Package } else { '(could not tell which package)' }
        if (-not $server.Pinned) {
            New-HLFinding -Severity Amber -Source $source -Id (ConvertTo-HLFindingId -Prefix 'mcp-unpinned' -Name $server.Name) `
                -Title "MCP server '$($server.Name)' is not pinned: it downloads $package fresh every time it starts ($($server.Runner))" `
                -Detail "$where Whatever version is newest on the registry at that moment gets run, including a hijacked one." `
                -Advice "Pin an exact version in that file, for example $($server.Runner) -y <package>@1.2.3." |
                Add-HLItemFact -Fact @(Get-HLMcpFact -Server $server)
            continue
        }

        $name = $package
        $version = ''
        $ecosystem = 'npm'
        if ($server.Runner -in 'uvx', 'pipx') {
            $ecosystem = 'pypi'
            if ($package -match '^([^=@\[]+)(?:\[[^\]]*\])?(?:==|@)(.+)$') { $name = $Matches[1]; $version = $Matches[2] }
        }
        elseif ($package -match '^(.+)@([^@/]+)$') { $name = $Matches[1]; $version = $Matches[2] }

        $knownPackage = ($ecosystem -eq 'npm' -and $name -match '^(@[^/]+)/' -and $scopes -contains $Matches[1].ToLowerInvariant())
        $age = ''
        $tooNew = $false
        $lookupFailed = $false
        if (-not $SkipOnline -and $version) {
            try {
                $info = Get-HLPackageAge -Ecosystem $ecosystem -Name $name -Version $version -Now $Now
                if ($null -ne $info.PublishedUtc) { $age = " Published $($info.PublishedUtc.ToString('yyyy-MM-dd'))." }
                elseif ($info.Note) { $age = " $($info.Note)" }
                $tooNew = [bool]$info.IsTooNew
            }
            catch {
                $age = " Its publish date could not be looked up: $($_.Exception.Message)"
                $lookupFailed = $true
            }
        }
        if ($lookupFailed) {
            New-HLFinding -Severity Gap -Source $source -Title "MCP server '$($server.Name)': the publish date of $package could not be looked up, so its age was NOT checked" `
                -Detail $age.Trim() -Advice 'Run audit-mcp again when you are online.'
        }

        if ($tooNew) {
            $cooldown = [int](Get-HLSetting -Name PackageCooldownHours)
            $untilText = if ($cooldown -eq 48) { 'two days' } else { "$cooldown hours" }
            New-HLFinding -Severity Amber -Source $source -Id $id -Title "MCP server '$($server.Name)' is pinned to $package, which is under $cooldown hours old" `
                -Detail "$where$age" -Advice "Pin the previous version until this one is $untilText old.$(Get-HLSettingLimitNote -Name PackageCooldownHours)" | Add-HLFindingFingerprint @print |
                Add-HLItemFact -Fact @(Get-HLMcpFact -Server $server)
        }
        elseif ($knownPackage) {
            New-HLFinding -Severity Green -Source $source -Title "MCP server '$($server.Name)': $package ($ecosystem, pinned, known publisher scope)" -Detail "$where$age"
        }
        else {
            New-HLFinding -Severity Amber -Source $source -Id $id -Title "MCP server '$($server.Name)': $package is pinned, but its publisher is not on HaltLaunch's list of known sources" `
                -Detail "$where$age An MCP server runs as a program on this PC with your access, every time Claude Code starts it." `
                -Advice "Check who publishes it (https://www.npmjs.com/package/$name or https://pypi.org/project/$name). If you trust it, accept it." |
                Add-HLFindingFingerprint @print |
                Add-HLItemFact -Fact @(Get-HLMcpFact -Server $server)
        }
    }

    foreach ($plugin in $byPlugin.Keys) {
        $remote = $byPlugin[$plugin].Remote
        $empty = $byPlugin[$plugin].Empty
        if (($remote.Count + $empty.Count) -eq 0) { continue }
        $parts = New-Object System.Collections.Generic.List[string]
        if ($remote.Count -gt 0) { $parts.Add("Remote services over https: $($remote -join ', ').") }
        if ($empty.Count -gt 0) { $parts.Add("Placeholders with no program or address: $($empty -join ', ').") }
        New-HLFinding -Severity Info -Source $source -Title "Plugin '$plugin' offers $($remote.Count + $empty.Count) MCP connector(s); none of them runs a program on this PC" `
            -Detail "$($parts -join ' ') A remote connector does nothing until you sign in to it; after that it sees what Claude sends to its tools, and Claude reads what it sends back." `
            -Advice 'Only connect the services you use. Run "claude mcp list" or /mcp to see which are connected.'
    }
}

function Get-HLClaudePluginFinding {
    <#
    .SYNOPSIS
        Findings for Claude Code plugins and stand-alone skills.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Plugins = @(),

        [AllowEmptyCollection()]
        [object[]]$Skills = @()
    )

    $source = 'Plugins and skills'
    $repos = @((Get-HLKnownSource).pluginRepos)
    if ($Plugins.Count -eq 0 -and $Skills.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title 'No Claude Code plugins or stand-alone skills were found'
        return
    }

    $textOnly = New-Object System.Collections.Generic.List[string]
    foreach ($plugin in @($Plugins | Sort-Object Name, Version)) {
        $version = if ($plugin.Version) { $plugin.Version } else { 'no version stated' }
        $ships = New-Object System.Collections.Generic.List[string]
        if ($plugin.Skills -gt 0) { $ships.Add("$($plugin.Skills) skill(s)") }
        if ($plugin.HasHooks) { $ships.Add('hooks (commands that run by themselves on Claude Code events)') }
        if ($plugin.HasMcp) { $ships.Add('MCP server definitions') }
        if ($plugin.Scripts -gt 0) { $ships.Add("$($plugin.Scripts) script or program file(s)") }
        $contents = if ($ships.Count) { $ships -join ', ' } else { 'nothing HaltLaunch recognises' }
        $author = if ($plugin.Author) { $plugin.Author } else { 'not stated' }
        $detail = "Source: $($plugin.Origin). Author named in the plugin (not verified): $author. Contains: $contents. Folder: $($plugin.Path)"
        # MCP definitions are judged one by one under 'MCP servers'; here only hooks and scripts count.
        $canRun = ($plugin.HasHooks -or $plugin.Scripts -gt 0)

        if ($plugin.SourceKind -eq 'github' -and $repos -contains $plugin.Repo.ToLowerInvariant()) {
            New-HLFinding -Severity Green -Source $source -Title "Plugin '$($plugin.Name)' ($version) from a known marketplace: $($plugin.Repo)" -Detail $detail
        }
        elseif ($canRun) {
            New-HLFinding -Severity Amber -Source $source -Id (ConvertTo-HLFindingId -Prefix 'claude-plugin' -Name $plugin.Name) `
                -Title "Plugin '$($plugin.Name)' ($version) can run code and is not from a marketplace on HaltLaunch's known list" -Detail $detail `
                -Advice 'Check you installed it and know who wrote it. Hooks and scripts run with your access. Remove it with /plugin in Claude Code if not.' |
                Add-HLFindingFingerprint -Version $plugin.Version -Parts @([string](Get-HLJsonValue $plugin 'Fingerprint'))
        }
        else {
            $textOnly.Add("$($plugin.Name) ($version; $($plugin.Origin); author: $author)")
        }
    }
    if ($textOnly.Count -gt 0) {
        New-HLFinding -Severity Info -Source $source -Title "$($textOnly.Count) plugin(s) from sources not on the known list contain no hooks or scripts (instructions, and MCP definitions listed above)" `
            -Detail "$($textOnly -join '; '). Instructions cannot run by themselves, but Claude follows them when the skill is used, so they are still worth knowing about."
    }

    $plain = New-Object System.Collections.Generic.List[string]
    foreach ($skill in @($Skills | Sort-Object Name)) {
        $origin = if ($skill.Synced) { 'synced from your claude.ai account' } else { 'a folder on this PC, no source recorded' }
        if ($skill.Scripts -gt 0 -and $skill.Synced) {
            $plain.Add("$($skill.Name) ($origin, $($skill.Scripts) script file(s) that Claude may run when the skill is used, last changed $($skill.Changed.ToString('yyyy-MM-dd')))")
        }
        elseif ($skill.Scripts -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Id (ConvertTo-HLFindingId -Prefix 'claude-skill' -Name $skill.Name) `
                -Title "Skill '$($skill.Name)' comes with $($skill.Scripts) script or program file(s) and has no recorded source or version" `
                -Detail "Origin: $origin. Folder: $($skill.Path). Last changed $($skill.Changed.ToString('yyyy-MM-dd'))." `
                -Advice 'Read the scripts, or remove the skill folder if you do not know where it came from.' |
                Add-HLFindingFingerprint -Parts @([string](Get-HLJsonValue $skill 'Fingerprint'))
        }
        else {
            $plain.Add("$($skill.Name) ($origin, last changed $($skill.Changed.ToString('yyyy-MM-dd')))")
        }
    }
    if ($plain.Count -gt 0) {
        New-HLFinding -Severity Info -Source $source -Title "$($plain.Count) stand-alone skill(s): instructions only, or synced from your claude.ai account; skills carry no version" `
            -Detail ($plain -join '; ')
    }
}
