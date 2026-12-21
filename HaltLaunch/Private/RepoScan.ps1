# scan-repo, part 1: static checks. They only read files in the folder. Nothing from the
# repo is ever executed, imported or built.

$script:HLDangerPatterns = @(
    @{ Name = 'downloads a script and pipes it into a shell'
        Regex = '(?i)\b(curl|wget)\b[^\r\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b' }
    @{ Name = 'runs a downloaded script with bash <(...)'
        Regex = '(?i)\b(ba|z)?sh\s+<\(\s*(curl|wget)\b' }
    @{ Name = 'downloads a script and pipes it into Invoke-Expression'
        Regex = '(?i)\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b[^\r\n|]*\|\s*(iex|Invoke-Expression)\b' }
    @{ Name = 'runs downloaded text with Invoke-Expression'
        Regex = '(?i)\b(iex|Invoke-Expression)\b[^\r\n]{0,60}(\biwr\b|\birm\b|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile)' }
    @{ Name = 'runs an encoded (hidden) PowerShell command'
        Regex = '(?i)\b(powershell|pwsh)(\.exe)?\b[^\r\n]*\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}' }
    @{ Name = 'decodes base64 and pipes it into a shell'
        Regex = '(?i)base64\s+(-d|--decode|-D)\b[^\r\n]*\|\s*(ba|z)?sh\b' }
    @{ Name = 'downloads a file with certutil / bitsadmin'
        Regex = '(?i)(certutil[^\r\n]*-urlcache|bitsadmin[^\r\n]*/transfer)' }
    @{ Name = 'runs remote code with mshta / regsvr32'
        Regex = '(?i)(mshta(\.exe)?\s+["'']?(https?:|javascript:|vbscript:)|regsvr32[^\r\n]*/i:\s*https?:)' }
    @{ Name = 'runs decoded base64 as Python code'
        Regex = '(?i)\b(exec|eval)\s*\([^\r\n]{0,80}(b64decode|base64|fromhex|marshal\.loads|zlib\.decompress)' }
)

function Find-HLDangerousCommand {
    <#
    .SYNOPSIS
        Finds "download and run" style commands in text. Returns line number, what it is, and the line.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return }
    $number = 0
    foreach ($line in ($Text -split "`r?`n")) {
        $number++
        foreach ($pattern in $script:HLDangerPatterns) {
            if ($line -match $pattern.Regex) {
                $shown = $line.Trim()
                if ($shown.Length -gt 160) { $shown = $shown.Substring(0, 160) + '...' }
                [pscustomobject]@{ Line = $number; What = $pattern.Name; Text = $shown }
                break
            }
        }
    }
}

function Get-HLRepoFile {
    <#
    .SYNOPSIS
        Lists the files in a repo folder without following links, skipping folders that hold
        other people's code or build output (.git, node_modules, virtual environments).
    #>
    [CmdletBinding()]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        # The RepoFileLimit setting (default 50000).
        [int]$MaximumFiles = (Get-HLSetting -Name RepoFileLimit),

        # Receives the path of every folder that could not be listed (so the caller can say so).
        [System.Collections.Generic.List[string]]$Unreadable,

        # Receives the full path of every link (junction or symbolic link) that was not followed.
        [System.Collections.Generic.List[string]]$SkippedLink
    )

    $skip = @('.git', 'node_modules', '.venv', 'venv', '__pycache__', '.tox', '.mypy_cache', '.pytest_cache')
    $pending = New-Object System.Collections.Generic.Stack[string]
    $pending.Push((Resolve-Path -LiteralPath $Path).ProviderPath)
    $count = 0
    while ($pending.Count -gt 0 -and $count -lt $MaximumFiles) {
        $folder = $pending.Pop()
        $listError = $null
        $items = @(Get-ChildItem -LiteralPath $folder -Force -ErrorAction SilentlyContinue -ErrorVariable listError)
        if ($listError -and $null -ne $Unreadable) { $Unreadable.Add($folder) }
        foreach ($item in $items) {
            # Never follow junctions or symlinks: they can point outside the repo.
            if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                if ($null -ne $SkippedLink) { $SkippedLink.Add($item.FullName) }
                continue
            }
            if ($item.PSIsContainer) {
                if ($skip -notcontains $item.Name) { $pending.Push($item.FullName) }
            }
            else {
                $count++
                $item
                if ($count -ge $MaximumFiles) { break }
            }
        }
    }
}

function Get-HLRelativePath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [Parameter(Mandatory = $true)] [string]$FullName
    )

    $base = $Root.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if ($FullName.StartsWith($base, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $FullName.Substring($base.Length)
    }
    $FullName
}

function Read-HLTextFile {
    <#
    .SYNOPSIS
        Reads a text file, or returns $null if it is missing, unreadable or larger than the MaxFileSizeMB setting (default 2 MB).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    try {
        $info = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($info.Length -gt ([long](Get-HLSetting -Name MaxFileSizeMB) * 1MB)) { return $null }
        return [System.IO.File]::ReadAllText($info.FullName)
    }
    catch {
        return $null
    }
}

function New-HLUnreadableFileFinding {
    <#
    .SYNOPSIS
        The Gap finding for a file that was found but could not be read (or is over the MaxFileSizeMB limit),
        so its content was NOT checked.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds a finding in memory; changes nothing.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Source,
        [Parameter(Mandatory = $true)] [string]$Relative,
        [Parameter(Mandatory = $true)] [object]$File
    )

    $limitMB = [int](Get-HLSetting -Name MaxFileSizeMB)
    $tooBig = ($File.Length -gt ([long]$limitMB * 1MB))
    $why = if ($tooBig) { "It is over $limitMB MB, which is more than HaltLaunch reads." } else { 'It could not be opened or read.' }
    $note = if ($tooBig) { Get-HLSettingLimitNote -Name MaxFileSizeMB } else { '' }
    New-HLFinding -Severity Gap -Source $Source -Title "${Relative}: could not be read, so it was NOT checked" `
        -Detail $why -Advice ('Open the file and read it yourself before you run anything from this folder.' + $note)
}

function ConvertTo-HLShortText {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Text,
        [int]$Length = 140
    )

    # Line breaks, tabs and runs of spaces become one space first; other control characters
    # still become markers. The cut is ConvertTo-HLSafeText's, which never splits a pair.
    $flat = ([string]$Text -replace '[\r\n\t ]+', ' ').Trim()
    if ($flat -eq '') { return '' }
    ConvertTo-HLSafeText -Text $flat -SingleLine -MaxLength ([Math]::Max(1, $Length))
}

function Get-HLPackageJsonFinding {
    <#
    .SYNOPSIS
        Flags npm scripts that run by themselves during "npm install", native builds, and
        dependencies that do not come from the npm registry.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @()
    )

    $source = 'npm scripts'
    # Scripts npm runs on its own when you install in this folder.
    $automatic = @('preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare')

    foreach ($file in @($Files | Where-Object { $_.Name -eq 'package.json' })) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        $text = Read-HLTextFile -Path $file.FullName
        $doc = $null
        try { if ($text) { $doc = ConvertFrom-HLJsonText -Text $text } } catch { $doc = $null }
        if ($doc -isnot [System.Collections.IDictionary]) {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: could not be read as JSON" `
                -Detail 'Its scripts could not be checked.' -Advice 'Open the file and read the "scripts" section yourself before running npm install here.'
            continue
        }

        $scripts = @{}
        if ($doc.ContainsKey('scripts') -and $doc['scripts'] -is [System.Collections.IDictionary]) { $scripts = $doc['scripts'] }

        $auto = @()
        $dangerous = @()
        foreach ($name in @($scripts.Keys)) {
            $command = [string]$scripts[$name]
            $hit = @(Find-HLDangerousCommand -Text $command) | Select-Object -First 1
            if ($hit) { $dangerous += "$name ($($hit.What)): $(ConvertTo-HLShortText $command)" }
            if ($automatic -contains $name) { $auto += "${name}: $(ConvertTo-HLShortText $command)" }
        }

        if ($dangerous.Count -gt 0) {
            New-HLFinding -Severity Red -Source $source -Id (Get-HLRepoFindingId -Rule 'npm-script' -Relative $relative) -Title "${relative}: a script downloads and runs code" `
                -Detail ($dangerous -join ' | ') `
                -Advice 'Do not run npm install or npm run in this folder until you know what that download is.' |
                Add-HLFileFingerprint -Path $file.FullName
        }
        if ($auto.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: $($auto.Count) script(s) would run by themselves during npm install" `
                -Detail ($auto -join ' | ') `
                -Advice 'Read them. To install without running them: scan-repo <folder> -InstallDependencies (uses --ignore-scripts), or npm install --ignore-scripts.'
        }

        $folder = Split-Path -Parent $file.FullName
        $hasInstallScript = @($scripts.Keys | Where-Object { $_ -in @('preinstall', 'install') }).Count -gt 0
        if ((Test-Path -LiteralPath (Join-Path $folder 'binding.gyp') -PathType Leaf) -and -not $hasInstallScript) {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: has binding.gyp, so npm install compiles native code (node-gyp rebuild)" `
                -Detail 'npm runs "node-gyp rebuild" automatically when a package has binding.gyp and no install script.' `
                -Advice 'Install with --ignore-scripts and only build it once you trust the repo.'
        }

        $remote = @()
        foreach ($section in @('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies')) {
            if (-not $doc.ContainsKey($section) -or $doc[$section] -isnot [System.Collections.IDictionary]) { continue }
            foreach ($name in @($doc[$section].Keys)) {
                $spec = [string]$doc[$section][$name]
                if ($spec -match '^(git\+|git:|https?:|github:|gitlab:|bitbucket:|ssh:)' -or $spec -match '^[\w.-]+/[\w.-]+(#.*)?$') {
                    $remote += "$name -> $(ConvertTo-HLShortText $spec 80)"
                }
            }
        }
        if ($remote.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: $($remote.Count) dependency(ies) come from a URL or git repo, not the npm registry" `
                -Detail (($remote | Select-Object -First 10) -join ' | ') `
                -Advice 'Safe Chain and npm audit cannot vouch for these. Look at each source before installing.'
        }
    }
}

function Get-HLPythonBuildFinding {
    <#
    .SYNOPSIS
        Flags setup.py and pyproject.toml build hooks: code that runs during "pip install".
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @()
    )

    $source = 'Python build'
    $indicators = [ordered]@{
        'starts other programs'   = '\b(subprocess|os\.system|os\.popen|Popen|os\.exec[lv]p?e?)\b'
        'uses the network'        = '\b(urllib|urlopen|requests\.(get|post)|http\.client|socket\.|urlretrieve)\b'
        'runs text as code'       = '\b(exec|eval|compile)\s*\('
        'decodes hidden data'     = '\b(base64|b64decode|marshal|zlib\.decompress|codecs\.decode)\b'
        'custom install commands' = '\bcmdclass\b'
    }

    foreach ($file in @($Files | Where-Object { $_.Name -eq 'setup.py' })) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        $text = Read-HLTextFile -Path $file.FullName
        if ($null -eq $text) {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: runs during pip install, and could not be read to check it" `
                -Advice 'Read it yourself before running pip install on this folder.'
            continue
        }
        $seen = @()
        foreach ($name in $indicators.Keys) {
            if ($text -match $indicators[$name]) { $seen += $name }
        }
        $danger = @(Find-HLDangerousCommand -Text $text)
        $hidden = ($seen -contains 'runs text as code') -and (($seen -contains 'decodes hidden data') -or ($seen -contains 'uses the network'))
        if ($danger.Count -gt 0 -or $hidden) {
            $lines = @($danger | ForEach-Object { "line $($_.Line): $($_.What)" })
            New-HLFinding -Severity Red -Source $source -Id (Get-HLRepoFindingId -Rule 'python-build' -Relative $relative) -Title "${relative}: looks like it downloads or decodes code and runs it" `
                -Detail ((@($seen) + $lines) -join '; ') `
                -Advice 'Do not pip install this folder. Read setup.py first; legitimate packages very rarely do this.' |
                Add-HLFileFingerprint -Path $file.FullName
        }
        else {
            $what = if ($seen.Count) { "It $($seen -join ', ')." } else { 'Nothing unusual was spotted in it.' }
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: this code runs when you pip install the folder" `
                -Detail $what `
                -Advice 'Read it before installing. Install into a virtual environment only (check-pip, stage 8), never globally.'
        }
    }

    $standard = @('setuptools.build_meta', 'setuptools.build_meta:__legacy__', 'hatchling.build', 'flit_core.buildapi', 'flit.buildapi',
        'poetry.core.masonry.api', 'pdm.backend', 'pdm.pep517.api', 'maturin', 'scikit_build_core.build', 'mesonpy', 'uv_build')
    foreach ($file in @($Files | Where-Object { $_.Name -eq 'pyproject.toml' })) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        $text = Read-HLTextFile -Path $file.FullName
        if ($null -eq $text) {
            New-HLUnreadableFileFinding -Source $source -Relative $relative -File $file
            continue
        }
        if ($text -notmatch '(?m)^\s*\[build-system\]') { continue }

        $backend = ''
        if ($text -match '(?m)^\s*build-backend\s*=\s*["''](?<b>[^"'']+)["'']') { $backend = $Matches['b'] }
        $inTree = $text -match '(?m)^\s*backend-path\s*='
        $hooks = $text -match '(?m)^\s*\[tool\.(hatch\.build\.hooks|setuptools\.cmdclass|pdm\.build\.hooks|poetry\.build)'

        if ($inTree) {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: the build backend is code inside this repo (backend-path)" `
                -Detail "pip install runs it. Backend: $backend" `
                -Advice 'Find that code (the backend-path folder) and read it before installing.'
        }
        elseif ($hooks) {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: has custom build hooks that run during pip install" `
                -Detail "Backend: $backend" -Advice 'Read the build hook code named in pyproject.toml before installing.'
        }
        elseif ($backend -and ($standard -notcontains $backend)) {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: uses an uncommon build backend ($backend)" `
                -Detail 'pip downloads this backend and runs it to build the package.' `
                -Advice 'Check that backend package with check-pip (stage 8) before installing.'
        }
        else {
            $name = if ($backend) { $backend } else { 'setuptools (default)' }
            New-HLFinding -Severity Info -Source $source -Title "${relative}: builds with $name when you pip install the folder" `
                -Detail 'A standard build backend. pip downloads and runs it; that is normal.'
        }
    }
}

function Get-HLMakefileFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @()
    )

    $source = 'Makefile'
    foreach ($file in @($Files | Where-Object { $_.Name -in @('Makefile', 'makefile', 'GNUmakefile') -or $_.Extension -eq '.mk' })) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        $text = Read-HLTextFile -Path $file.FullName
        if ($null -eq $text) {
            New-HLUnreadableFileFinding -Source $source -Relative $relative -File $file
            continue
        }
        $danger = @(Find-HLDangerousCommand -Text $text)
        if ($danger.Count -gt 0) {
            New-HLFinding -Severity Red -Source $source -Id (Get-HLRepoFindingId -Rule 'make-target' -Relative $relative) -Title "${relative}: a make target downloads and runs code" `
                -Detail (($danger | Select-Object -First 5 | ForEach-Object { "line $($_.Line) ($($_.What)): $($_.Text)" }) -join ' | ') `
                -Advice 'Do not run make here until you know what that download is.' |
                Add-HLFileFingerprint -Path $file.FullName
            continue
        }
        $targets = @()
        if ($text) {
            $targets = @([regex]::Matches($text, '(?m)^(?<t>[A-Za-z0-9_][A-Za-z0-9_.-]*)\s*:(?!=)') | ForEach-Object { $_.Groups['t'].Value } |
                    Where-Object { $_ -ne 'PHONY' } | Select-Object -Unique -First 12)
        }
        New-HLFinding -Severity Info -Source $source -Title "${relative}: running make executes the commands in this file" `
            -Detail "Targets: $(if ($targets.Count) { $targets -join ', ' } else { 'none recognised' }). It only runs if you run make." `
            -Advice 'Read the target you are about to run first.'
    }
}

function Remove-HLJsonComment {
    <#
    .SYNOPSIS
        Strips // and /* */ comments and trailing commas from JSON-with-comments (VS Code files).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Works on a string in memory; changes nothing.')]
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string]$Text
    )

    $out = New-Object System.Text.StringBuilder
    $inString = $false
    $i = 0
    while ($i -lt $Text.Length) {
        $c = $Text[$i]
        $next = if ($i + 1 -lt $Text.Length) { $Text[$i + 1] } else { [char]0 }
        if ($inString) {
            $null = $out.Append($c)
            if ($c -eq '\' -and $i + 1 -lt $Text.Length) { $null = $out.Append($next); $i += 2; continue }
            if ($c -eq '"') { $inString = $false }
            $i++
            continue
        }
        if ($c -eq '"') { $inString = $true; $null = $out.Append($c); $i++; continue }
        if ($c -eq '/' -and $next -eq '/') {
            while ($i -lt $Text.Length -and $Text[$i] -ne "`n") { $i++ }
            continue
        }
        if ($c -eq '/' -and $next -eq '*') {
            $end = $Text.IndexOf('*/', $i + 2)
            $i = if ($end -lt 0) { $Text.Length } else { $end + 2 }
            continue
        }
        $null = $out.Append($c)
        $i++
    }
    $out.ToString() -replace ',(\s*[}\]])', '$1'
}

function Get-HLVSCodeTaskFinding {
    <#
    .SYNOPSIS
        Flags .vscode/tasks.json: tasks that start when the folder is opened (red) and other tasks (amber).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @()
    )

    $source = 'VS Code tasks'
    foreach ($file in @($Files | Where-Object { $_.Name -eq 'tasks.json' -and $_.Directory.Name -eq '.vscode' })) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        $text = Read-HLTextFile -Path $file.FullName
        $doc = $null
        try { if ($text) { $doc = ConvertFrom-HLJsonText -Text (Remove-HLJsonComment -Text $text) } } catch { $doc = $null }
        if ($doc -isnot [System.Collections.IDictionary]) {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: could not be read, so its tasks were not checked" `
                -Advice 'Open it and look for "runOn": "folderOpen" before opening this folder in VS Code.'
            continue
        }

        $tasks = @()
        if ($doc.ContainsKey('tasks')) { $tasks = @($doc['tasks'] | Where-Object { $_ -is [System.Collections.IDictionary] }) }
        $automatic = @()
        $dangerous = @()
        $other = @()
        foreach ($task in $tasks) {
            $label = if ($task.ContainsKey('label')) { [string]$task['label'] } else { '(no label)' }
            $parts = @()
            if ($task.ContainsKey('command')) { $parts += [string]$task['command'] }
            if ($task.ContainsKey('args')) { $parts += @($task['args'] | ForEach-Object { [string]$_ }) }
            if ($task.ContainsKey('script')) { $parts += "npm run $([string]$task['script'])" }
            $command = $parts -join ' '
            $entry = "${label}: $(ConvertTo-HLShortText $command)"

            $runOn = ''
            if ($task.ContainsKey('runOptions') -and $task['runOptions'] -is [System.Collections.IDictionary] -and $task['runOptions'].ContainsKey('runOn')) {
                $runOn = [string]$task['runOptions']['runOn']
            }
            if (@(Find-HLDangerousCommand -Text $command).Count -gt 0) { $dangerous += $entry }
            if ($runOn -eq 'folderOpen') { $automatic += $entry } else { $other += $entry }
        }

        if ($automatic.Count -gt 0) {
            New-HLFinding -Severity Red -Source $source -Id (Get-HLRepoFindingId -Rule 'vscode-autotask' -Relative $relative) -Title "${relative}: $($automatic.Count) task(s) start by themselves when the folder is opened in VS Code" `
                -Detail ($automatic -join ' | ') `
                -Advice 'Do not open this folder in VS Code as trusted. If asked "Allow automatic tasks?", say no. Open it in Restricted Mode to read it.' |
                Add-HLFileFingerprint -Path $file.FullName
        }
        if ($dangerous.Count -gt 0) {
            New-HLFinding -Severity Red -Source $source -Id (Get-HLRepoFindingId -Rule 'vscode-task' -Relative $relative) -Title "${relative}: a task downloads and runs code" -Detail ($dangerous -join ' | ') `
                -Advice 'Do not run this task.' |
                Add-HLFileFingerprint -Path $file.FullName
        }
        if ($other.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: $($other.Count) task(s) that run commands when started from VS Code" `
                -Detail (($other | Select-Object -First 10) -join ' | ') `
                -Advice 'They only run if you start them (or press the build shortcut). Read a task before running it.'
        }
    }
}

function Get-HLReadmeFinding {
    <#
    .SYNOPSIS
        Flags "curl | bash" and "iwr | iex" style install instructions in README and INSTALL files.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @()
    )

    $source = 'README'
    $allDocs = @($Files | Where-Object { $_.Name -match '^(README|INSTALL|GETTING[-_ ]?STARTED|QUICKSTART)' })
    $readmeLimit = [int](Get-HLSetting -Name ReadmeLimit)
    $docs = @($allDocs | Select-Object -First $readmeLimit)
    if ($allDocs.Count -gt $readmeLimit) {
        New-HLFinding -Severity Gap -Source $source -Title "Only the first $readmeLimit of $($allDocs.Count) README and install files were checked" `
            -Detail "$($allDocs.Count - $readmeLimit) file(s) were not looked at." `
            -Advice ('Read the other README and install files yourself before pasting any command from them.' + (Get-HLSettingLimitNote -Name ReadmeLimit))
    }
    foreach ($file in $docs) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        $text = Read-HLTextFile -Path $file.FullName
        if ($null -eq $text) {
            New-HLUnreadableFileFinding -Source $source -Relative $relative -File $file
            continue
        }
        $hits = @(Find-HLDangerousCommand -Text $text)
        if ($hits.Count -eq 0) { continue }
        New-HLFinding -Severity Amber -Source $source -Title "${relative}: tells you to download a script and run it straight away ($($hits.Count) place(s))" `
            -Detail (($hits | Select-Object -First 5 | ForEach-Object { "line $($_.Line): $($_.Text)" }) -join ' | ') `
            -Advice 'Do not paste these. Download the script to a file, read it, check it with check-installer (stage 6), and only then run it.'
    }
}
