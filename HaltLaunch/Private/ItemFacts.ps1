# "About this item": up to three plain facts under a finding that is about a THING on this PC
# (a global npm package, a browser or VS Code extension, an MCP server, a program that starts by
# itself), so the person can decide whether to keep it:
#   What it is            - the item's own words about itself (written by the item: proves nothing)
#   When it arrived       - the date its folder or file first appeared here
#   Is anything using it  - what is honestly knowable (npm: does a project in the code folder name it)
# Everything is read from local files. Nothing is run, loaded or looked up online, and npm is never
# started. A fact that cannot be found says "not known". Facts are never part of an Id, a
# fingerprint, a title, a severity or a scan-system change key: they are only shown.

function Get-HLAboutLabel {
    <#
    .SYNOPSIS
        The three labels an About fact may carry, in the order they are shown.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    @('What it is', 'When it arrived', 'Is anything using it')
}

function ConvertTo-HLFactText {
    <#
    .SYNOPSIS
        Text written by an item, made safe to show: one line, control and invisible characters shown
        as markers, cut to MaxLength. Anything that is not text gives ''.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object]$Value,
        [ValidateRange(1, 5000)] [int]$MaxLength = 200
    )

    if ($Value -isnot [string]) { return '' }
    $one = ($Value -replace '\s+', ' ').Trim()
    ConvertTo-HLSafeText -Text $one -MaxLength $MaxLength -SingleLine
}

function Format-HLFactLine {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('What it is', 'When it arrived', 'Is anything using it')] [string]$Label,
        [Parameter(Mandatory = $true)] [string]$Text,
        [string]$Prefix = ''
    )

    $line = if ($Prefix) { "${Prefix}: $Text" } else { $Text }
    [pscustomobject]@{ Label = $Label; Text = (ConvertTo-HLSafeText -Text $line -MaxLength 700 -SingleLine) }
}

function Read-HLFactJson {
    <#
    .SYNOPSIS
        A small JSON file (package.json, manifest.json) as a dictionary, or $null when it is missing,
        larger than 1 MB, a link or inside a link (junction), not valid JSON, not an object, or
        cannot be read. Never throws.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param(
        [AllowEmptyString()] [string]$Path = ''
    )

    try {
        if (-not $Path) { return $null }
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if ($item.PSIsContainer) { return $null }
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
        if ($null -ne $item.Directory -and ($item.Directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $null }
        if ($item.Length -gt 1MB) { return $null }
        $doc = ConvertFrom-HLJsonText -Text ([System.IO.File]::ReadAllText($item.FullName, [System.Text.Encoding]::UTF8))
        if ($doc -is [System.Collections.IDictionary]) { return $doc }
        return $null
    }
    catch {
        Write-Verbose "Could not read ${Path}: $($_.Exception.Message)"
        return $null
    }
}

function Get-HLFactString {
    # One text value of a parsed JSON object, or '' (a value that is not text is ignored).
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object]$Dictionary,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    $value = Get-HLDictionaryValue $Dictionary $Name
    if ($value -is [string]) { return $value }
    return ''
}

function Get-HLFactAuthor {
    # The author's name only (an e-mail address or a web address in the field is left out).
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [object]$Value
    )

    $text = ''
    if ($Value -is [string]) { $text = $Value }
    elseif ($Value -is [System.Collections.IDictionary]) { $text = Get-HLFactString $Value 'name' }
    ($text -replace '<[^>]*>', '' -replace '\([^)]*\)', '').Trim()
}

function Get-HLFactDate {
    <#
    .SYNOPSIS
        When a file or folder was created (Created) or last changed (Changed), as yyyy-MM-dd in local
        time; '' when it cannot be read. A link is not followed: its own date says nothing about the item.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string]$Path = '',
        [ValidateSet('Created', 'Changed')] [string]$Which = 'Created'
    )

    try {
        if (-not $Path) { return '' }
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return '' }
        $time = if ($Which -eq 'Created') { $item.CreationTime } else { $item.LastWriteTime }
        return $time.ToString('yyyy-MM-dd')
    }
    catch { return '' }
}

# ---- Is anything using it? (npm) ---------------------------------------------------------------

function Get-HLCodeFolderIndex {
    <#
    .SYNOPSIS
        What the package.json files under the code folder name, read once and bounded: node_modules,
        .git and links are skipped, at most MaxDepth levels below the folder, at most MaxFiles
        package.json files (and MaxFolders folders). Stopped is $true when a cap was hit.
        Readable is $false when the folder is missing or cannot be listed. Never throws.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [string]$CodeFolder = '',
        [ValidateRange(0, 10)] [int]$MaxDepth = 4,
        [ValidateRange(1, 100000)] [int]$MaxFiles = 2000,
        [ValidateRange(1, 1000000)] [int]$MaxFolders = 20000
    )

    $projects = New-Object System.Collections.Generic.List[object]
    $index = [pscustomobject]@{ Folder = $CodeFolder; Readable = $false; Stopped = $false; Skipped = 0; Projects = @() }
    try {
        if (-not $CodeFolder -or -not (Test-Path -LiteralPath $CodeFolder -PathType Container)) { return $index }
        $root = (Get-Item -LiteralPath $CodeFolder -Force -ErrorAction Stop).FullName
        $null = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction Stop)
        $index.Readable = $true

        $queue = New-Object System.Collections.Generic.Queue[object]
        $queue.Enqueue(@($root, 0))
        $folders = 0
        $files = 0
        while ($queue.Count -gt 0) {
            $entry = $queue.Dequeue()
            $dir = [string]$entry[0]
            $depth = [int]$entry[1]
            $folders++
            if ($folders -gt $MaxFolders) { $index.Stopped = $true; break }

            $manifest = Join-Path -Path $dir -ChildPath 'package.json'
            if (Test-Path -LiteralPath $manifest -PathType Leaf) {
                if ($files -ge $MaxFiles) { $index.Stopped = $true; break }
                $files++
                $doc = Read-HLFactJson -Path $manifest
                if ($null -ne $doc) {
                    $deps = New-Object 'System.Collections.Generic.HashSet[string]'
                    foreach ($section in @('dependencies', 'devDependencies')) {
                        $names = Get-HLDictionaryValue $doc $section
                        if ($names -is [System.Collections.IDictionary]) { foreach ($key in @($names.Keys)) { $null = $deps.Add(([string]$key).ToLowerInvariant()) } }
                    }
                    $tokens = New-Object 'System.Collections.Generic.HashSet[string]'
                    $scripts = Get-HLDictionaryValue $doc 'scripts'
                    if ($scripts -is [System.Collections.IDictionary]) {
                        foreach ($key in @($scripts.Keys)) {
                            if ($scripts[$key] -isnot [string]) { continue }
                            foreach ($word in @($scripts[$key] -split '[\s;&|()<>"''`,=]+')) {
                                $word = ($word -replace '^.*[\\/]', '' -replace '\.(cmd|ps1|exe)$', '').ToLowerInvariant()
                                if ($word) { $null = $tokens.Add($word) }
                            }
                        }
                    }
                    $projects.Add([pscustomobject]@{ Name = (Split-Path -Leaf $dir); Deps = $deps; Tokens = $tokens })
                }
            }

            if ($depth -ge $MaxDepth) { continue }
            foreach ($sub in @(Get-ChildItem -LiteralPath $dir -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($sub.Name -in @('node_modules', '.git')) { continue }
                # A linked or cloud folder (a junction, OneDrive) is never followed; it is counted so the answer can say so.
                if (($sub.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { $index.Skipped++; continue }
                $queue.Enqueue(@($sub.FullName, ($depth + 1)))
            }
        }
    }
    catch { Write-Verbose "The code folder could not be searched: $($_.Exception.Message)" }
    # A plain array: Windows PowerShell 5.1 cannot unroll a generic List held in a property of an object.
    $index.Projects = $projects.ToArray()
    $index
}

function Find-HLPackageUse {
    <#
    .SYNOPSIS
        Does any project under the code folder name this npm package in package.json (dependencies or
        devDependencies), or use its package name or one of its commands (bin names) in a script?
        Returns Status (Used, NotFound or Unknown), Projects and Text, the plain-words answer, which
        always says where it looked. Pass -Index to reuse one search for several packages.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name,
        [string[]]$BinNames = @(),
        [AllowEmptyString()] [string]$CodeFolder = '',
        [object]$Index = $null
    )

    if ($null -eq $Index) { $Index = Get-HLCodeFolderIndex -CodeFolder $CodeFolder }
    $where = ConvertTo-HLFactText -Value ([string]$Index.Folder) -MaxLength 300
    if (-not $Index.Readable) {
        return [pscustomobject]@{ Status = 'Unknown'; Projects = @(); Text = "not known (the code folder $where could not be read)" }
    }

    $needle = $Name.ToLowerInvariant()
    $words = @(@($needle) + @($BinNames | ForEach-Object { ([string]$_).ToLowerInvariant() }) | Where-Object { $_ } | Select-Object -Unique)
    $hits = New-Object System.Collections.Generic.List[string]
    foreach ($project in @($Index.Projects)) {
        $used = $project.Deps.Contains($needle)
        if (-not $used) { foreach ($word in $words) { if ($project.Tokens.Contains($word)) { $used = $true; break } } }
        if ($used -and -not $hits.Contains([string]$project.Name)) { $hits.Add([string]$project.Name) }
    }
    $stopped = if ($Index.Stopped) { ' (search stopped early)' } else { '' }
    $skippedCount = if ($null -ne $Index.PSObject.Properties['Skipped']) { [int]$Index.Skipped } else { 0 }
    $skipped = if ($skippedCount -gt 0) { " ($skippedCount linked or cloud folder(s) were not searched)" } else { '' }
    if ($hits.Count -eq 0) {
        return [pscustomobject]@{ Status = 'NotFound'; Projects = @(); Text = "Nothing found in $where$skipped$stopped" }
    }
    $shown = @($hits | Select-Object -First 5 | ForEach-Object { ConvertTo-HLFactText -Value $_ -MaxLength 80 })
    $more = if ($hits.Count -gt 5) { " and $($hits.Count - 5) more" } else { '' }
    [pscustomobject]@{ Status = 'Used'; Projects = $shown; Text = "Named in the package.json of: $($shown -join ', ')$more (looked in $where)$stopped" }
}

# ---- Global npm packages -------------------------------------------------------------------------

function Get-HLNpmGlobalRoot {
    <#
    .SYNOPSIS
        The folders global npm packages can be in on this PC, found without starting npm: the prefix
        in the environment or in the user's .npmrc, the default %APPDATA%\npm, and the folder Node.js
        itself is in. Only folders that exist are returned.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $prefixes = New-Object System.Collections.Generic.List[string]
    foreach ($name in @('npm_config_prefix', 'NPM_CONFIG_PREFIX')) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value) { $prefixes.Add($value) }
    }
    try {
        $rc = Join-HLHomePath -ChildPath '.npmrc'
        if (Test-Path -LiteralPath $rc -PathType Leaf) {
            $file = Get-Item -LiteralPath $rc -Force
            if ($file.Length -le 65536) {
                foreach ($line in @(Get-Content -LiteralPath $rc -ErrorAction Stop)) {
                    if ($line -match '^\s*prefix\s*=\s*(.+?)\s*$') { $prefixes.Add($Matches[1].Trim('"', "'")) }
                }
            }
        }
    }
    catch { Write-Verbose "The .npmrc could not be read: $($_.Exception.Message)" }
    if ((Test-HLWindows) -and (Get-HLAppSettingRoot)) { $prefixes.Add((Join-HLAppSettingPath -ChildPath 'npm')) }
    $node = Get-Command -Name 'node' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $node) { $prefixes.Add((Split-Path -Parent $node.Source)) }

    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($prefix in $prefixes) {
        try {
            $candidate = Join-Path -Path $prefix -ChildPath 'node_modules'
            if ((Test-Path -LiteralPath $candidate -PathType Container) -and -not $roots.Contains($candidate)) { $roots.Add($candidate) }
        }
        catch { Write-Verbose "Skipped $prefix" }
    }
    $roots.ToArray()
}

function Get-HLNpmPackageFact {
    <#
    .SYNOPSIS
        The three facts about one npm package, read from its own package.json and the code folder.
        An empty or missing PackagePath gives "not known" lines (the folder was not found).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [string]$PackagePath = '',
        [string]$Name = '',
        [string]$Version = '',
        [AllowEmptyString()] [string]$CodeFolder = '',
        [object]$Index = $null,
        # Put in front of each line when one finding describes several packages.
        [string]$Prefix = ''
    )

    try {
        $doc = $null
        $folderOk = $false
        if ($PackagePath) {
            $folder = Get-Item -LiteralPath $PackagePath -Force -ErrorAction SilentlyContinue
            $folderOk = ($null -ne $folder -and $folder.PSIsContainer -and ($folder.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)
            if ($folderOk) { $doc = Read-HLFactJson -Path (Join-Path -Path $PackagePath -ChildPath 'package.json') }
        }
        $own = if ($null -ne $doc) { Get-HLFactString $doc 'name' } else { '' }
        $packageName = if ($Name) { $Name } else { $own }
        $packageVersion = if ($Version) { $Version } elseif ($null -ne $doc) { Get-HLFactString $doc 'version' } else { '' }

        # 1. What it is: its own words.
        if ($null -eq $doc) {
            $what = 'not known (its package.json was not found, is too big, is a link, or could not be read)'
        }
        else {
            $description = ConvertTo-HLFactText -Value (Get-HLFactString $doc 'description') -MaxLength 200
            $author = ConvertTo-HLFactText -Value (Get-HLFactAuthor (Get-HLDictionaryValue $doc 'author')) -MaxLength 100
            $homePage = Get-HLFactString $doc 'homepage'
            if (-not $homePage) {
                $repository = Get-HLDictionaryValue $doc 'repository'
                $homePage = if ($repository -is [string]) { $repository } else { Get-HLFactString $repository 'url' }
            }
            $homePage = ConvertTo-HLFactText -Value $homePage -MaxLength 200
            $unknown = 'not known'
            $what = "It describes itself as: $(if ($description) { $description } else { $unknown }). Author it names: $(if ($author) { $author } else { $unknown }). Home page it names (shown as text, not opened): $(if ($homePage) { $homePage } else { $unknown }). These are its own words and prove nothing."
            $scripts = Get-HLDictionaryValue $doc 'scripts'
            if ($scripts -is [System.Collections.IDictionary]) {
                $install = @(@('preinstall', 'install', 'postinstall') | Where-Object { $scripts.ContainsKey($_) -and $scripts[$_] -is [string] -and $scripts[$_].Trim() })
                if ($install.Count -gt 0) { $what += " It declares an install script ($($install -join ', '))." }
            }
        }

        # 2. When it arrived: its folder's creation date.
        $date = if ($folderOk) { Get-HLFactDate -Path $PackagePath -Which Created } else { '' }
        $when = if ($date) { "First appeared here on $date (its folder was created then)$(if ($packageVersion) { "; version $(ConvertTo-HLFactText -Value $packageVersion -MaxLength 40)" })." }
        else { 'not known (its folder was not found or could not be read)' }

        # 3. Is anything using it: the code folder.
        if (-not $packageName) {
            $using = 'not known (the package name is not known)'
        }
        else {
            $bins = @()
            if ($null -ne $doc) {
                $bin = Get-HLDictionaryValue $doc 'bin'
                if ($bin -is [string]) { $bins = @(($packageName -replace '^.*/', '')) }
                elseif ($bin -is [System.Collections.IDictionary]) { $bins = @($bin.Keys | ForEach-Object { [string]$_ }) }
            }
            $using = (Find-HLPackageUse -Name $packageName -BinNames $bins -CodeFolder $CodeFolder -Index $Index).Text
        }

        Format-HLFactLine -Label 'What it is' -Text $what -Prefix $Prefix
        Format-HLFactLine -Label 'When it arrived' -Text $when -Prefix $Prefix
        Format-HLFactLine -Label 'Is anything using it' -Text $using -Prefix $Prefix
    }
    catch { Write-Verbose "No facts for ${PackagePath}: $($_.Exception.Message)" }
}

function Get-HLUnknownNpmFact {
    <#
    .SYNOPSIS
        The facts for the global npm packages a finding lists, per package (the first MaxItems; the rest
        are counted). Searches the code folder once, and only when there is a package to describe.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]]$Package = @(),
        [AllowEmptyString()] [string]$CodeFolder = '',
        [string[]]$GlobalRoot = @(Get-HLNpmGlobalRoot),
        [ValidateRange(1, 50)] [int]$MaxItems = 5
    )

    $list = @($Package | Where-Object { $null -ne $_ })
    if ($list.Count -eq 0) { return }
    try {
        $index = Get-HLCodeFolderIndex -CodeFolder $CodeFolder
        foreach ($item in @($list | Select-Object -First $MaxItems)) {
            $name = [string]$item.Name
            $path = ''
            foreach ($root in $GlobalRoot) {
                $candidate = Join-Path -Path $root -ChildPath ($name -replace '/', '\')
                if (Test-Path -LiteralPath $candidate -PathType Container) { $path = $candidate; break }
            }
            $label = if ($item.Version) { "$name@$($item.Version)" } else { $name }
            Get-HLNpmPackageFact -PackagePath $path -Name $name -Version ([string]$item.Version) -CodeFolder $CodeFolder -Index $index -Prefix $(if ($list.Count -ge 2) { ConvertTo-HLFactText -Value $label -MaxLength 120 } else { '' })
        }
        if ($list.Count -gt $MaxItems) {
            Format-HLFactLine -Label 'What it is' -Text "$($list.Count - $MaxItems) more package(s) are listed above and are not described here."
        }
    }
    catch { Write-Verbose "No npm facts: $($_.Exception.Message)" }
}

# ---- Extensions ----------------------------------------------------------------------------------

function Resolve-HLFactMessage {
    # "__MSG_name__" (browser) or "%name%" (VS Code) -> the text from the extension's own locale file; '' when not found.
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string]$Text = '',
        [Parameter(Mandatory = $true)] [string]$Folder,
        [AllowEmptyString()] [string]$DefaultLocale = ''
    )

    try {
        if ($Text -match '^__MSG_(.+)__$') {
            $key = $Matches[1]
            foreach ($locale in @($DefaultLocale, 'en', 'en_US', 'en_GB') | Where-Object { $_ -and $_ -match '^[A-Za-z_-]{1,12}$' } | Select-Object -Unique) {
                $messages = Read-HLFactJson -Path (Join-Path -Path $Folder -ChildPath "_locales\$locale\messages.json")
                if ($null -eq $messages) { continue }
                foreach ($name in @($messages.Keys)) {
                    if ($name -ieq $key -and $messages[$name] -is [System.Collections.IDictionary]) {
                        return (Get-HLFactString $messages[$name] 'message')
                    }
                }
            }
            return ''
        }
        if ($Text -match '^%(.+)%$') {
            $strings = Read-HLFactJson -Path (Join-Path -Path $Folder -ChildPath 'package.nls.json')
            if ($null -eq $strings) { return '' }
            $value = Get-HLDictionaryValue $strings $Matches[1]
            if ($value -is [string]) { return $value }
            if ($value -is [System.Collections.IDictionary]) { return (Get-HLFactString $value 'message') }
            return ''
        }
    }
    catch { Write-Verbose "A placeholder could not be resolved: $($_.Exception.Message)" }
    $Text
}

function Get-HLExtensionFact {
    <#
    .SYNOPSIS
        The three facts about one browser or VS Code extension, from its own manifest. Path is the folder
        that holds the manifest; ArrivalPath (default: Path) is the folder whose creation date is "when it
        arrived". Enabled is $true or $false when the audit already knows, else $null.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [string]$Path = '',
        [ValidateSet('VSCode', 'Brave')] [string]$Kind = 'VSCode',
        [AllowEmptyString()] [string]$ArrivalPath = '',
        [AllowNull()] [object]$Enabled = $null
    )

    if (-not $Path) { return }
    try {
        $fileName = if ($Kind -eq 'Brave') { 'manifest.json' } else { 'package.json' }
        $app = if ($Kind -eq 'Brave') { 'Brave' } else { 'VS Code' }
        $doc = Read-HLFactJson -Path (Join-Path -Path $Path -ChildPath $fileName)

        if ($null -eq $doc) {
            $what = "not known (its $fileName was not found, is too big, is a link, or could not be read)"
        }
        else {
            $locale = Get-HLFactString $doc 'default_locale'
            $description = Resolve-HLFactMessage -Text (Get-HLFactString $doc 'description') -Folder $Path -DefaultLocale $locale
            if ($description -match '^__MSG_|^%.+%$') { $description = '' }
            $description = ConvertTo-HLFactText -Value $description -MaxLength 200
            $authorText = if ($Kind -eq 'Brave') { Get-HLFactAuthor (Get-HLDictionaryValue $doc 'author') } else { Get-HLFactString $doc 'publisher' }
            $author = ConvertTo-HLFactText -Value $authorText -MaxLength 100
            $homePage = Get-HLFactString $doc 'homepage'
            if (-not $homePage) { $homePage = Get-HLFactString $doc 'homepage_url' }
            if (-not $homePage) {
                $repository = Get-HLDictionaryValue $doc 'repository'
                $homePage = if ($repository -is [string]) { $repository } else { Get-HLFactString $repository 'url' }
            }
            $homePage = ConvertTo-HLFactText -Value $homePage -MaxLength 200
            $unknown = 'not known'
            $what = "It describes itself as: $(if ($description) { $description } else { $unknown }). $(if ($Kind -eq 'Brave') { 'Author' } else { 'Publisher' }) it names: $(if ($author) { $author } else { $unknown }). Home page it names (shown as text, not opened): $(if ($homePage) { $homePage } else { $unknown }). These are its own words and prove nothing."
        }

        $date = Get-HLFactDate -Path $(if ($ArrivalPath) { $ArrivalPath } else { $Path }) -Which Created
        $when = if ($date) { "First appeared here on $date (its folder was created then)." } else { 'not known (its folder could not be read)' }

        $using = if ($Enabled -is [bool] -and $Enabled) { "It is switched on in $app." }
        elseif ($Enabled -is [bool]) { "It is switched off in $app." }
        else { "not known (HaltLaunch does not read whether $app has it switched on)" }

        Format-HLFactLine -Label 'What it is' -Text $what
        Format-HLFactLine -Label 'When it arrived' -Text $when
        Format-HLFactLine -Label 'Is anything using it' -Text $using
    }
    catch { Write-Verbose "No facts for ${Path}: $($_.Exception.Message)" }
}

# ---- MCP servers ---------------------------------------------------------------------------------

function Get-HLMcpFact {
    <#
    .SYNOPSIS
        The three facts about one MCP server from the entry audit-mcp already read. Arguments, environment
        values and headers are never shown (they can hold keys): only the program, the package it names, how
        many arguments there are and the host of a remote address.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object]$Server
    )

    if ($null -eq $Server) { return }
    try {
        $command = ConvertTo-HLFactText -Value (Get-HLPropertyText $Server 'Command') -MaxLength 200
        $package = ConvertTo-HLFactText -Value (Get-HLPropertyText $Server 'Package') -MaxLength 200
        $url = ConvertTo-HLFactText -Value (Get-HLUrlOrigin -Url (Get-HLPropertyText $Server 'Url')) -MaxLength 200
        $count = @((Get-HLJsonValue $Server 'Arguments')).Count
        if (-not (Get-HLJsonValue $Server 'Arguments')) { $count = 0 }
        if ($url -and -not $command) {
            $what = "It is a remote service at $url (the address is shown without its path, which can hold a key)."
        }
        elseif ($command) {
            $what = "It runs the program: $command$(if ($package) { ", for the package $package" }). It is started with $count argument(s), not shown because arguments can hold keys."
        }
        else { $what = 'not known (its entry names no program and no address)' }

        $file = Get-HLPropertyText $Server 'File'
        $date = Get-HLFactDate -Path $file -Which Changed
        $when = if ($date) { "not known for the server itself; its config file last changed on $date." } else { 'not known (its config file could not be read)' }

        $plugin = Get-HLPropertyText $Server 'PluginName'
        $name = if ($file) { Split-Path -Leaf $file } else { '' }
        $app = if ($plugin) { "the Claude Code plugin '$(ConvertTo-HLFactText -Value $plugin -MaxLength 80)'" }
        elseif ($file -match '(?i)claude_desktop_config\.json$') { 'Claude Desktop' }
        elseif ($file -match '(?i)[\\/]Code[\\/]User[\\/]mcp\.json$') { 'VS Code' }
        elseif ($file -match '(?i)[\\/]\.claude(\.json|[\\/]settings\.json)$') { 'Claude Code' }
        elseif ($name -ieq '.mcp.json') { 'a project folder (its .mcp.json)' }
        else { '' }
        $using = if ($app) { "Listed in the settings of $app ($(ConvertTo-HLFactText -Value $file -MaxLength 260)). HaltLaunch cannot see whether it is started." }
        else { 'not known (HaltLaunch does not know which program owns that config file)' }

        Format-HLFactLine -Label 'What it is' -Text $what
        Format-HLFactLine -Label 'When it arrived' -Text $when
        Format-HLFactLine -Label 'Is anything using it' -Text $using
    }
    catch { Write-Verbose "No MCP facts: $($_.Exception.Message)" }
}

# ---- Programs and files --------------------------------------------------------------------------

function Get-HLFileFact {
    <#
    .SYNOPSIS
        The three facts about one program file (a scheduled task's, a startup item's, an unsigned
        program): the description and company in the file's own version resource, the signer the audit
        already has, the file's creation date, and the last run if the audit already knows it.
        Nothing is run. A file that is not there gives no facts.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyString()] [string]$Path = '',
        [AllowEmptyString()] [string]$Signer = '',
        [AllowNull()] [object]$LastRun = $null,
        [string]$Prefix = ''
    )

    if (-not $Path) { return }
    try {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return }
        $description = ''
        $company = ''
        try {
            $versionInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo((Get-Item -LiteralPath $Path -Force).FullName)
            $description = ConvertTo-HLFactText -Value ([string]$versionInfo.FileDescription) -MaxLength 200
            $company = ConvertTo-HLFactText -Value ([string]$versionInfo.CompanyName) -MaxLength 100
        }
        catch { Write-Verbose "No version resource in ${Path}: $($_.Exception.Message)" }
        $signerText = ConvertTo-HLFactText -Value $Signer -MaxLength 100
        $unknown = 'not known'
        $what = "It describes itself as: $(if ($description) { $description } else { $unknown }). Company it names: $(if ($company) { $company } else { $unknown }). Signed by: $(if ($signerText) { $signerText } else { 'not known (not signed, or the audit has no signer)' }). These are its own words and prove nothing."

        $date = Get-HLFactDate -Path $Path -Which Created
        $when = if ($date) { "The file first appeared here on $date." } else { 'not known (the file date could not be read)' }

        $using = if ($LastRun -is [datetime] -and $LastRun.Year -gt 1999) { "It last ran on $($LastRun.ToString('yyyy-MM-dd'))." }
        else { 'not known (HaltLaunch has no record of when it last ran)' }

        Format-HLFactLine -Label 'What it is' -Text $what -Prefix $Prefix
        Format-HLFactLine -Label 'When it arrived' -Text $when -Prefix $Prefix
        Format-HLFactLine -Label 'Is anything using it' -Text $using -Prefix $Prefix
    }
    catch { Write-Verbose "No facts for ${Path}: $($_.Exception.Message)" }
}

function Get-HLFileFactList {
    <#
    .SYNOPSIS
        Get-HLFileFact for several program files (each item has Path and Signer): the first MaxItems, each
        line starting with the file name, and one line counting the rest.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()] [object[]]$Item = @(),
        [ValidateRange(1, 50)] [int]$MaxItems = 5
    )

    $list = @($Item | Where-Object { $null -ne $_ })
    foreach ($one in @($list | Select-Object -First $MaxItems)) {
        $path = Get-HLPropertyText $one 'Path'
        if (-not $path) { continue }
        # The file name starts each line only when the finding covers two or more files.
        Get-HLFileFact -Path $path -Signer (Get-HLPropertyText $one 'Signer') -Prefix $(if ($list.Count -ge 2) { ConvertTo-HLFactText -Value (Split-Path -Leaf $path) -MaxLength 100 } else { '' })
    }
    if ($list.Count -gt $MaxItems) {
        Format-HLFactLine -Label 'What it is' -Text "$($list.Count - $MaxItems) more program(s) are listed above and are not described here."
    }
}

# ---- Attaching and showing -----------------------------------------------------------------------

function Add-HLItemFact {
    <#
    .SYNOPSIS
        Attaches facts to a finding as the property About: an ordered list of Label and Text. Nothing is
        attached to a Green finding, and nothing changes in the finding's Id, Fingerprint, Title, Severity
        or text: the facts are for people to read and are never evidence. Facts already on the finding are
        kept and the new ones follow them. Returns the finding.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)] [AllowNull()] [object]$Finding,
        [AllowNull()] [AllowEmptyCollection()] [object[]]$Fact = @()
    )

    process {
        if ($null -eq $Finding) { return }
        try {
            if ([string]$Finding.Severity -ne 'Green') {
                $labels = Get-HLAboutLabel
                $new = @($Fact | Where-Object { $null -ne $_ -and $labels -ccontains (Get-HLPropertyText $_ 'Label') -and (Get-HLPropertyText $_ 'Text') } |
                        ForEach-Object { [pscustomobject]@{ Label = (Get-HLPropertyText $_ 'Label'); Text = (ConvertTo-HLSafeText -Text (Get-HLPropertyText $_ 'Text') -MaxLength 700 -SingleLine) } })
                if ($new.Count -gt 0) {
                    $old = @()
                    if ($null -ne $Finding.PSObject.Properties['About']) { $old = @($Finding.About) }
                    $Finding | Add-Member -NotePropertyName About -NotePropertyValue @($old + $new) -Force
                }
            }
        }
        catch { Write-Verbose "Facts could not be attached: $($_.Exception.Message)" }
        $Finding
    }
}

function Get-HLAboutLine {
    <#
    .SYNOPSIS
        The facts of a finding (property About, or about in a saved report) as clean Label and Text pairs:
        only the three known labels, text cleaned again, none for a Green finding or a finding without
        facts. Used by every place that shows them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object]$Finding
    )

    if ($null -eq $Finding) { return }
    if ((Get-HLPropertyText $Finding 'Severity') -eq 'Green') { return }
    $property = $Finding.PSObject.Properties['About']
    if ($null -eq $property) { $property = $Finding.PSObject.Properties['about'] }
    if ($null -eq $property -or $null -eq $property.Value) { return }
    $labels = Get-HLAboutLabel
    foreach ($entry in @($property.Value)) {
        if ($null -eq $entry) { continue }
        $label = Get-HLPropertyText $entry 'Label'
        $text = Get-HLPropertyText $entry 'Text'
        if (-not $text) { continue }
        $known = @($labels | Where-Object { $_ -ceq $label })
        if ($known.Count -eq 0) { continue }
        [pscustomobject]@{ Label = [string]$known[0]; Text = (ConvertTo-HLSafeText -Text $text -MaxLength 700 -SingleLine) }
    }
}
