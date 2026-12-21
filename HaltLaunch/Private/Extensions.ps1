# audit-extensions: list the VS Code and Brave extensions installed for this user, with who
# published them and what they are allowed to do. Reads files only; changes nothing.

function Get-HLKnownSource {
    <#
    .SYNOPSIS
        HaltLaunch's lists of known publishers and sources (HaltLaunch\Data\known-sources.json).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    Get-Content -LiteralPath (Join-Path -Path $script:ModuleRoot -ChildPath 'Data\known-sources.json') -Raw | ConvertFrom-HLJson
}

function Get-HLVSCodeExtensionRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-HLHomePath -ChildPath '.vscode\extensions'
}

function Get-HLDictionaryValue {
    # One value of a parsed JSON object (a dictionary), or $null when it is not there. Exact key.
    [CmdletBinding()]
    param(
        [AllowNull()] [object]$InputObject,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    if ($InputObject -is [System.Collections.IDictionary] -and $InputObject.ContainsKey($Name)) { return $InputObject[$Name] }
    return $null
}

function Get-HLVSCodeExtension {
    <#
    .SYNOPSIS
        The VS Code extensions installed for this user, from extensions.json and each
        extension's package.json.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Root = (Get-HLVSCodeExtensionRoot),

        # Files and folders that could not be read are added here (the caller says so in a finding).
        [System.Collections.Generic.List[string]]$Problem
    )

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return }

    $recorded = @{}
    $index = Join-Path -Path $Root -ChildPath 'extensions.json'
    if (Test-Path -LiteralPath $index -PathType Leaf) {
        try {
            # ConvertFrom-HLJsonText, not ConvertFrom-Json: Windows PowerShell 5.1 fails on keys that differ only by case.
            foreach ($entry in @(ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $index -Raw -Encoding UTF8))) {
                $folder = [string](Get-HLDictionaryValue $entry 'relativeLocation')
                if ($folder) { $recorded[$folder.ToLowerInvariant()] = $entry }
            }
        }
        catch {
            Write-Verbose "extensions.json could not be read: $($_.Exception.Message)"
            if ($null -ne $Problem) { $Problem.Add("${index}: could not be read, so which extensions are installed is not certain") }
        }
    }

    $listFailed = $null
    $folders = @(Get-ChildItem -LiteralPath $Root -Directory -ErrorAction SilentlyContinue -ErrorVariable listFailed)
    if ($listFailed -and $null -ne $Problem) { $Problem.Add("${Root}: could not be listed") }
    foreach ($folder in $folders) {
        $manifestPath = Join-Path -Path $folder.FullName -ChildPath 'package.json'
        if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { continue }
        # A folder that extensions.json no longer lists is a leftover from an uninstall or update.
        if ($recorded.Count -gt 0 -and -not $recorded.ContainsKey($folder.Name.ToLowerInvariant())) { continue }
        try { $manifest = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8) }
        catch {
            if ($null -ne $Problem) { $Problem.Add("${manifestPath}: could not be read") }
            continue
        }

        $publisher = [string](Get-HLDictionaryValue $manifest 'publisher')
        $name = [string](Get-HLDictionaryValue $manifest 'name')
        $entry = $recorded[$folder.Name.ToLowerInvariant()]
        $metadata = Get-HLDictionaryValue $entry 'metadata'
        $events = @(Get-HLDictionaryValue $manifest 'activationEvents' | ForEach-Object { $_ } | Where-Object { $_ })
        $origin = [string](Get-HLDictionaryValue $metadata 'source')
        [pscustomobject]@{
            Id               = "$publisher.$name".ToLowerInvariant()
            DisplayName      = [string](Get-HLDictionaryValue $manifest 'displayName')
            Publisher        = $publisher
            PublisherDisplay = [string](Get-HLDictionaryValue $metadata 'publisherDisplayName')
            Version          = [string](Get-HLDictionaryValue $manifest 'version')
            InstalledFrom    = if ($origin) { $origin } else { 'unknown' }
            RunsAtStartup    = (@($events | Where-Object { $_ -in '*', 'onStartupFinished' }).Count -gt 0)
            ManifestHash     = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
            Path             = $folder.FullName
        }
    }
}

function Get-HLExtensionProblemFinding {
    <#
    .SYNOPSIS
        One NOT CHECKED (gap) finding for the files and folders an extension list could not read.
        Nothing when there were none.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Source,
        [AllowEmptyCollection()] [System.Collections.Generic.List[string]]$Problem
    )

    if ($null -eq $Problem -or $Problem.Count -eq 0) { return }
    $shown = @($Problem | Select-Object -First 5)
    $more = if ($Problem.Count -gt 5) { " and $($Problem.Count - 5) more" } else { '' }
    New-HLFinding -Severity Gap -Source $Source -Title "$($Problem.Count) $Source extension file(s) or folder(s) could not be read, so those extensions were NOT checked" `
        -Detail "$($shown -join ' | ')$more" -Advice 'Check the permissions of the folder, or look at the extensions yourself.'
}

function Get-HLVSCodeExtensionFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Extensions = @(Get-HLVSCodeExtension),

        [string[]]$KnownPublishers = @((Get-HLKnownSource).vscodePublishers),

        # What could not be read while listing; when there is any, "none installed" is not said.
        [AllowEmptyCollection()] [System.Collections.Generic.List[string]]$Problem
    )

    $source = 'VS Code'
    if ($Extensions.Count -eq 0) {
        if ($null -eq $Problem -or $Problem.Count -eq 0) {
            New-HLFinding -Severity Green -Source $source -Title 'No VS Code extensions are installed for this user'
        }
        return
    }

    $fine = New-Object System.Collections.Generic.List[string]
    foreach ($extension in @($Extensions | Sort-Object Id)) {
        $reasons = New-Object System.Collections.Generic.List[string]
        if ($KnownPublishers -notcontains $extension.Publisher.ToLowerInvariant()) {
            $reasons.Add("its publisher '$($extension.Publisher)' is not on HaltLaunch's list of known publishers")
        }
        if ($extension.InstalledFrom -eq 'vsix') {
            $reasons.Add('it was installed from a file (.vsix), not from the Marketplace, so it gets no Marketplace checks or updates')
        }
        $startup = if ($extension.RunsAtStartup) { ' It starts by itself every time VS Code opens.' } else { '' }
        if ($reasons.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Id (ConvertTo-HLFindingId -Prefix 'vscode-extension' -Name $extension.Id) `
                -Title "VS Code extension $($extension.Id) $($extension.Version): $($reasons -join '; and ')" `
                -Detail "Name shown: $($extension.DisplayName). Publisher name shown: $(if ($extension.PublisherDisplay) { $extension.PublisherDisplay } else { '(not recorded)' }).$startup VS Code extensions have no permission system: every one can read your files, run programs and use the network." `
                -Advice 'Check the publisher on the Marketplace page (verified badge, install count). Remove it if you do not use it.' |
                Add-HLFindingFingerprint -Version $extension.Version -Parts @($extension.Publisher, $extension.InstalledFrom, [string](Get-HLJsonValue $extension 'ManifestHash')) |
                Add-HLItemFact -Fact @(Get-HLExtensionFact -Path (Get-HLPropertyText $extension 'Path') -Kind VSCode)
        }
        else {
            $fine.Add("$($extension.Id) $($extension.Version)$(if ($extension.RunsAtStartup) { ' (starts with VS Code)' } else { '' })")
        }
    }
    if ($fine.Count -gt 0) {
        New-HLFinding -Severity Green -Source $source -Title "$($fine.Count) VS Code extension(s) from known publishers, installed from the Marketplace" `
            -Detail ($fine -join ', ')
    }
}

function Get-HLBraveUserDataRoot {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    # Brave keeps its profiles in a differently named folder on each system.
    switch (Get-HLPlatform) {
        'MacOS' { return (Join-HLAppSettingPath -ChildPath 'BraveSoftware/Brave-Browser') }
        'Linux' { return (Join-HLAppSettingPath -ChildPath 'BraveSoftware/Brave-Browser') }
    }
    Join-HLAppSettingPath -Local -ChildPath 'BraveSoftware\Brave-Browser\User Data'
}

function Resolve-HLExtensionMessage {
    <#
    .SYNOPSIS
        Extension names are often "__MSG_appName__"; this looks the real text up in the
        extension's _locales folder.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()] [string]$Text = '',
        [Parameter(Mandatory = $true)] [string]$Folder,
        [AllowEmptyString()] [string]$DefaultLocale = ''
    )

    if ($Text -notmatch '^__MSG_(.+)__$') { return $Text }
    $key = $Matches[1]
    foreach ($locale in @($DefaultLocale, 'en', 'en_US', 'en_GB') | Where-Object { $_ } | Select-Object -Unique) {
        $file = Join-Path -Path $Folder -ChildPath "_locales\$locale\messages.json"
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
        try {
            $messages = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $file -Raw -Encoding UTF8)
            foreach ($name in @($messages.Keys)) {
                if ($name -ieq $key -and $messages[$name] -is [System.Collections.IDictionary] -and $messages[$name].ContainsKey('message')) {
                    return [string]$messages[$name]['message']
                }
            }
        }
        catch { Write-Verbose "Could not read ${file}: $($_.Exception.Message)" }
    }
    return $Text
}

function Get-HLBraveExtension {
    <#
    .SYNOPSIS
        The extensions installed in each Brave profile, from the Extensions folders and
        the profile's own record of where each one came from.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Root = (Get-HLBraveUserDataRoot),

        # Files and folders that could not be read are added here (the caller says so in a finding).
        [System.Collections.Generic.List[string]]$Problem
    )

    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { return }

    $listFailed = $null
    $profiles = @(Get-ChildItem -LiteralPath $Root -Directory -ErrorAction SilentlyContinue -ErrorVariable listFailed)
    if ($listFailed -and $null -ne $Problem) { $Problem.Add("${Root}: could not be listed") }
    foreach ($profileFolder in $profiles) {
        $extensionsFolder = Join-Path -Path $profileFolder.FullName -ChildPath 'Extensions'
        if (-not (Test-Path -LiteralPath $extensionsFolder -PathType Container)) { continue }

        # Only the "extensions.settings" part of the profile's preferences is looked at.
        $settings = @{}
        foreach ($fileName in @('Secure Preferences', 'Preferences')) {
            $file = Join-Path -Path $profileFolder.FullName -ChildPath $fileName
            if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { continue }
            try {
                $doc = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $file -Raw -Encoding UTF8)
                $node = $doc
                foreach ($step in @('extensions', 'settings')) {
                    if ($node -is [System.Collections.IDictionary] -and $node.ContainsKey($step)) { $node = $node[$step] } else { $node = $null }
                }
                if ($node -is [System.Collections.IDictionary]) {
                    foreach ($id in @($node.Keys)) { if (-not $settings.ContainsKey($id)) { $settings[$id] = $node[$id] } }
                }
            }
            catch {
                Write-Verbose "Could not read ${file}: $($_.Exception.Message)"
                if ($null -ne $Problem) { $Problem.Add("${file}: could not be read, so where its extensions came from is not known") }
            }
        }

        $listFailed = $null
        $extensionFolders = @(Get-ChildItem -LiteralPath $extensionsFolder -Directory -ErrorAction SilentlyContinue -ErrorVariable listFailed)
        if ($listFailed -and $null -ne $Problem) { $Problem.Add("${extensionsFolder}: could not be listed") }
        foreach ($extensionFolder in $extensionFolders) {
            if ($extensionFolder.Name -notmatch '^[a-p]{32}$') { continue }
            $versionFolder = Get-ChildItem -LiteralPath $extensionFolder.FullName -Directory -ErrorAction SilentlyContinue |
                Where-Object { Test-Path -LiteralPath (Join-Path $_.FullName 'manifest.json') -PathType Leaf } |
                Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($null -eq $versionFolder) { continue }
            try { $manifest = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath (Join-Path $versionFolder.FullName 'manifest.json') -Raw -Encoding UTF8) }
            catch {
                if ($null -ne $Problem) { $Problem.Add("$(Join-Path $versionFolder.FullName 'manifest.json'): could not be read") }
                continue
            }
            if ($manifest -isnot [System.Collections.IDictionary]) { continue }

            $text = { param($key) if ($manifest.ContainsKey($key) -and $null -ne $manifest[$key]) { [string]$manifest[$key] } else { '' } }
            $list = { param($key) if ($manifest.ContainsKey($key) -and $null -ne $manifest[$key]) { @($manifest[$key] | ForEach-Object { [string]$_ }) } else { @() } }

            $permissions = @(& $list 'permissions') + @(& $list 'optional_permissions')
            $hosts = @(& $list 'host_permissions')
            if ($manifest.ContainsKey('content_scripts') -and $null -ne $manifest['content_scripts']) {
                foreach ($script in @($manifest['content_scripts'])) {
                    if ($script -is [System.Collections.IDictionary] -and $script.ContainsKey('matches')) { $hosts += @($script['matches'] | ForEach-Object { [string]$_ }) }
                }
            }
            # Manifest version 2 mixes site patterns into "permissions".
            $hosts += @($permissions | Where-Object { $_ -match '://|^<all_urls>$' })
            $permissions = @($permissions | Where-Object { $_ -notmatch '://|^<all_urls>$' } | Sort-Object -Unique)

            $record = $settings[$extensionFolder.Name]
            $fromStore = $null
            $enabled = $true
            if ($record -is [System.Collections.IDictionary]) {
                if ($record.ContainsKey('from_webstore')) { $fromStore = [bool]$record['from_webstore'] }
                if ($record.ContainsKey('disable_reasons') -and @($record['disable_reasons']).Count -gt 0) { $enabled = $false }
                if ($record.ContainsKey('state') -and $null -ne $record['state'] -and [int]$record['state'] -eq 0) { $enabled = $false }
            }
            if ($null -eq $fromStore) { $fromStore = ((& $text 'update_url') -match '^https://clients2\.google\.com/service/update2/crx') }

            [pscustomobject]@{
                Id            = $extensionFolder.Name
                Profile       = $profileFolder.Name
                # Where its files are (the version folder, and the folder named by its id): for "about this item" only.
                Path          = $versionFolder.FullName
                FolderPath    = $extensionFolder.FullName
                Name          = Resolve-HLExtensionMessage -Text (& $text 'name') -Folder $versionFolder.FullName -DefaultLocale (& $text 'default_locale')
                Version       = (& $text 'version')
                Author        = (& $text 'author')
                FromStore     = $fromStore
                Enabled       = $enabled
                Permissions   = $permissions
                Sites         = @($hosts | Sort-Object -Unique)
                RunsInBackground = $manifest.ContainsKey('background')
            }
        }
    }
}

function Get-HLBraveExtensionFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Extensions = @(Get-HLBraveExtension),

        [bool]$BraveInstalled = (Test-Path -LiteralPath (Get-HLBraveUserDataRoot) -PathType Container),

        # What could not be read while listing; when there is any, "none installed" is not said.
        [AllowEmptyCollection()] [System.Collections.Generic.List[string]]$Problem
    )

    $source = 'Brave'
    if (-not $BraveInstalled) {
        New-HLFinding -Severity Info -Source $source -Title 'Brave has no profile on this PC, so there were no extensions to list'
        return
    }
    if ($Extensions.Count -eq 0) {
        if ($null -eq $Problem -or $Problem.Count -eq 0) {
            New-HLFinding -Severity Green -Source $source -Title 'No extensions are installed in Brave (its own built-in parts are not counted)'
        }
        return
    }

    $rules = Get-Content -LiteralPath (Join-Path -Path $script:ModuleRoot -ChildPath 'Data\risky-permissions.json') -Raw | ConvertFrom-HLJson
    $allSites = @($rules.allSites)
    foreach ($extension in @($Extensions | Sort-Object Profile, Name)) {
        $everywhere = (@($extension.Sites | Where-Object { $allSites -contains $_ }).Count -gt 0)
        $high = @($extension.Permissions | Where-Object { $null -ne (Get-HLJsonValue $rules.high $_) } | ForEach-Object { Get-HLJsonValue $rules.high $_ })
        $medium = @($extension.Permissions | Where-Object { $null -ne (Get-HLJsonValue $rules.medium $_) } | ForEach-Object { Get-HLJsonValue $rules.medium $_ })

        $reasons = New-Object System.Collections.Generic.List[string]
        if (-not $extension.FromStore) { $reasons.Add('it did not come from the Chrome Web Store (unknown publisher, no store review or updates)') }
        if ($everywhere) { $reasons.Add('it can read and change everything on every website you visit') }
        if ($high.Count -gt 0) { $reasons.Add("it can $($high -join ', ')") }

        $where = if ($extension.Profile -eq 'Default') { '' } else { " [profile $($extension.Profile)]" }
        $state = if ($extension.Enabled) { '' } else { ' (currently switched off)' }
        $sites = if ($everywhere) { 'all websites' } elseif ($extension.Sites.Count -gt 0) { (@($extension.Sites | Select-Object -First 6) -join ', ') } else { 'none listed' }
        $also = if ($medium.Count -gt 0) { " It can also $($medium -join ', ')." } else { '' }
        $background = if ($extension.RunsInBackground) { ' It has a background part that starts with the browser.' } else { '' }
        $author = if ($extension.Author) { $extension.Author } else { 'not stated (browser extensions do not have to name a publisher)' }
        $detail = "Id $($extension.Id). Author in its own file: $author. Sites: $sites.$also$background All permissions: $(if ($extension.Permissions.Count) { $extension.Permissions -join ', ' } else { 'none' })."

        if ($reasons.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Id (ConvertTo-HLFindingId -Prefix 'brave-extension' -Name $extension.Id) `
                -Title "Brave extension '$($extension.Name)' $($extension.Version)$where${state}: $($reasons -join '; ')" -Detail $detail `
                -Advice "If you installed it and need it, accept it. If not, remove it at brave://extensions. Store page: https://chromewebstore.google.com/detail/$($extension.Id)" |
                Add-HLFindingFingerprint -Version $extension.Version -Parts (@([string]$extension.FromStore, 'permissions') + @($extension.Permissions) + @('sites') + @($extension.Sites)) |
                Add-HLItemFact -Fact @(Get-HLExtensionFact -Path (Get-HLPropertyText $extension 'Path') -Kind Brave -ArrivalPath (Get-HLPropertyText $extension 'FolderPath') -Enabled $extension.Enabled)
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title "Brave extension '$($extension.Name)' $($extension.Version)$where${state}: from the Chrome Web Store, limited access" -Detail $detail
        }
    }
}
