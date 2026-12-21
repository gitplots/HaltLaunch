function Get-HLMcpConfigFile {
    <#
    .SYNOPSIS
        The config files that can define MCP servers on this PC.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    @(
        (Join-HLHomePath -ChildPath '.claude.json')
        (Join-HLHomePath -ChildPath '.claude\settings.json')
        (Join-HLAppSettingPath -ChildPath 'Claude\claude_desktop_config.json')
        (Join-HLAppSettingPath -ChildPath 'Code\User\mcp.json')
        (Join-Path (Get-Location).Path '.mcp.json')
    )
}

function Get-HLPackageSpec {
    <#
    .SYNOPSIS
        Works out which package a launcher command (npx, uvx, ...) would download and
        whether it is pinned to an exact version.
    .OUTPUTS
        Object with Runner, Package, Pinned. Pinned is $null when the command does not
        download a package at start (node script, docker, a local exe).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()]
        [string]$Command = '',

        [AllowEmptyCollection()]
        [string[]]$ArgumentList = @()
    )

    $tokens = New-Object System.Collections.Generic.List[string]
    if ($Command) { $tokens.Add($Command) }
    foreach ($argument in $ArgumentList) { if ($null -ne $argument) { $tokens.Add([string]$argument) } }

    # "cmd /c npx ..." is the usual Windows wrapper; look through it.
    if ($tokens.Count -ge 2 -and $tokens[0] -match '(?i)(^|[\\/])cmd(\.exe)?$' -and $tokens[1] -match '(?i)^/c$') {
        $tokens.RemoveRange(0, 2)
    }

    $result = [pscustomobject]@{ Runner = ''; Package = ''; Pinned = $null }
    if ($tokens.Count -eq 0) { return $result }

    # The last part of the path, whichever way it is written: a config file made on Windows can be read elsewhere.
    $runner = [System.IO.Path]::GetFileNameWithoutExtension(@($tokens[0] -split '[\\/]')[-1]).ToLowerInvariant()
    $rest = @($tokens | Select-Object -Skip 1)
    $result.Runner = $runner

    $exactNpm = '^(@[^/@\s]+/)?[^@\s]+@\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$'
    $exactPy = '^[A-Za-z0-9._-]+(\[[^\]]*\])?(==|@)\d+(\.\d+)*([A-Za-z0-9.+!-]*)$'

    switch -Regex ($runner) {
        '^(npx|bunx|pnpx)$' {
            $package = ''
            for ($i = 0; $i -lt $rest.Count; $i++) {
                $token = $rest[$i]
                if ($token -in @('-p', '--package')) {
                    if ($i + 1 -lt $rest.Count) { $package = $rest[$i + 1] }
                    break
                }
                if ($token -match '^--package=(.+)$') { $package = $Matches[1]; break }
                if ($token -eq '--') { continue }
                if ($token.StartsWith('-')) { continue }
                $package = $token
                break
            }
            $result.Package = $package
            $result.Pinned = [bool]($package -match $exactNpm)
        }
        '^(uvx|pipx)$' {
            $package = ''
            $skipNext = $false
            foreach ($token in $rest) {
                if ($skipNext) { $skipNext = $false; continue }
                if ($token -eq 'run') { continue }
                if ($token -in @('--from', '--with', '--python', '-p', '--spec')) {
                    if ($token -in @('--from', '--spec')) { $package = '' }
                    $skipNext = ($token -notin @('--from', '--spec'))
                    continue
                }
                if ($token.StartsWith('-')) { continue }
                $package = $token
                break
            }
            $result.Package = $package
            $result.Pinned = [bool]($package -match $exactPy)
        }
        default {
            # node, python, docker, a local exe: nothing is downloaded by name at start.
            $result.Package = ''
            $result.Pinned = $null
        }
    }
    return $result
}

function Get-HLMcpServer {
    <#
    .SYNOPSIS
        Lists MCP servers from the known config files. Read-only.
    .DESCRIPTION
        Deliberately returns only the name, launcher and package. Environment variables
        and headers in these files can hold tokens, so they are never read into the result.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string[]]$Path = (Get-HLMcpConfigFile)
    )

    foreach ($file in $Path) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }

        $doc = $null
        try {
            $doc = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $file -Raw -ErrorAction Stop)
        }
        catch {
            [pscustomobject]@{
                File = $file; Scope = ''; Name = ''; Transport = 'unreadable'; Command = ''; Arguments = @()
                Url = ''; Runner = ''; Package = ''; Pinned = $null
            }
            continue
        }
        if ($doc -isnot [System.Collections.IDictionary]) { continue }

        $groups = New-Object System.Collections.Generic.List[object]
        foreach ($key in @('mcpServers', 'servers')) {
            if ($doc.ContainsKey($key) -and $doc[$key] -is [System.Collections.IDictionary]) {
                $groups.Add(@{ Scope = 'user'; Node = $doc[$key] })
            }
        }
        if ($doc.ContainsKey('projects') -and $doc['projects'] -is [System.Collections.IDictionary]) {
            foreach ($projectName in @($doc['projects'].Keys)) {
                $project = $doc['projects'][$projectName]
                if ($project -isnot [System.Collections.IDictionary]) { continue }
                if ($project.ContainsKey('mcpServers') -and $project['mcpServers'] -is [System.Collections.IDictionary]) {
                    $groups.Add(@{ Scope = "project: $projectName"; Node = $project['mcpServers'] })
                }
            }
        }

        if ($groups.Count -eq 0 -and $doc.Count -gt 0) {
            # Plugin .mcp.json files may list the servers at the top level, with no wrapper key.
            $flat = @($doc.Keys | Where-Object {
                    $doc[$_] -is [System.Collections.IDictionary] -and ($doc[$_].ContainsKey('command') -or $doc[$_].ContainsKey('url')) })
            if ($flat.Count -eq $doc.Count) { $groups.Add(@{ Scope = 'user'; Node = $doc }) }
        }

        foreach ($group in $groups) {
            foreach ($serverName in @($group.Node.Keys)) {
                $entry = $group.Node[$serverName]
                if ($entry -isnot [System.Collections.IDictionary]) { continue }

                $command = if ($entry.ContainsKey('command')) { [string]$entry['command'] } else { '' }
                $arguments = @()
                if ($entry.ContainsKey('args') -and $null -ne $entry['args']) {
                    $arguments = @($entry['args'] | ForEach-Object { [string]$_ })
                }
                $url = if ($entry.ContainsKey('url')) { [string]$entry['url'] } else { '' }
                $type = if ($entry.ContainsKey('type')) { [string]$entry['type'] } else { '' }
                # Keep only scheme + host of URLs: the path or query can carry a key.
                if ($url -match '^(https?://[^/?#]+)') { $url = $Matches[1] }

                $spec = Get-HLPackageSpec -Command $command -ArgumentList $arguments
                $transport = if ($type) { $type } elseif ($url) { 'http' } else { 'stdio' }

                [pscustomobject]@{
                    File      = $file
                    Scope     = $group.Scope
                    Name      = [string]$serverName
                    Transport = $transport
                    Command   = $command
                    Arguments = $arguments
                    Url       = $url
                    Runner    = $spec.Runner
                    Package   = $spec.Package
                    Pinned    = $spec.Pinned
                }
            }
        }
    }
}
