Set-StrictMode -Version Latest

# Container images HaltLaunch builds on this PC: the pinned official Node and Python images
# with the pinned Aikido Safe Chain installed inside. A run uses one only while its image id
# still matches the id recorded when it was built (%LOCALAPPDATA%\HaltLaunch\images.json).

function Get-HLLocalImageSpec {
    <#
    .SYNOPSIS
        What the local image of one kind should be right now: its name, the pinned base image
        it is built from, the pinned Safe Chain version, and its Dockerfile.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('node', 'python')]
        [string]$Kind
    )

    $images = Get-Content -LiteralPath (Join-Path -Path $script:ModuleRoot -ChildPath 'Data\isolation-images.json') -Raw | ConvertFrom-HLJson
    $base = [string]$images.$Kind
    $reference = ConvertTo-HLImageReference -Image $base
    $safeChain = [string](Get-HLPinnedVersion).safeChain.version
    [pscustomobject]@{
        Kind             = $Kind
        Name             = "haltlaunch.local/${Kind}:$($reference.Tag)-sc$safeChain"
        Base             = $base
        SafeChainVersion = $safeChain
        Dockerfile       = Join-Path -Path $script:ModuleRoot -ChildPath "Data\images\$Kind.Dockerfile"
    }
}

function Get-HLLocalImagePath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'images.json'
}

function Get-HLLocalImageRecord {
    <#
    .SYNOPSIS
        The images recorded as built on this PC (all, or one kind). Nothing when none.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateSet('node', 'python')]
        [string]$Kind
    )

    $path = Get-HLLocalImagePath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    try { $items = @((Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-HLJson) | ForEach-Object { $_ }) }
    catch {
        Write-Warning "The record of locally built images was ignored because $path is not valid JSON: $($_.Exception.Message)"
        return
    }
    foreach ($item in $items) {
        $record = [pscustomobject]@{
            Kind             = Get-HLPropertyText $item 'kind'
            Name             = Get-HLPropertyText $item 'name'
            ImageId          = Get-HLPropertyText $item 'imageId'
            Base             = Get-HLPropertyText $item 'base'
            SafeChainVersion = Get-HLPropertyText $item 'safeChainVersion'
            Built            = Get-HLPropertyText $item 'built'
        }
        if (-not $record.Kind -or -not $record.Name -or -not $record.ImageId) { continue }
        if ($Kind -and $record.Kind -ne $Kind) { continue }
        $record
    }
}

function Save-HLLocalImageRecord {
    <#
    .SYNOPSIS
        Records one built image (replacing the earlier record of the same kind).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only called after the user said yes to building the images.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Record
    )

    $kept = @(Get-HLLocalImageRecord | Where-Object { $_.Kind -ne $Record.Kind })
    $rows = @(@($kept) + $Record | Sort-Object Kind | ForEach-Object {
            [ordered]@{ kind = $_.Kind; name = $_.Name; imageId = $_.ImageId; base = $_.Base; safeChainVersion = $_.SafeChainVersion; built = $_.Built }
        })
    $path = Get-HLLocalImagePath
    $folder = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $rows -Depth 3) + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
}

function Test-HLLocalImage {
    <#
    .SYNOPSIS
        May the locally built image of this kind be used? Only when it was recorded, the pins
        have not changed since, and the image on this PC still has the recorded id.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('node', 'python')]
        [string]$Kind
    )

    $spec = Get-HLLocalImageSpec -Kind $Kind
    $result = [pscustomobject]@{ Usable = $false; Reason = ''; Name = $spec.Name; Record = $null }
    $record = @(Get-HLLocalImageRecord -Kind $Kind | Where-Object { $null -ne $_ }) | Select-Object -First 1
    if ($null -eq $record) {
        $result.Reason = 'it has not been built on this PC yet'
        return $result
    }
    $result.Record = $record
    if ($record.Base -ne $spec.Base) {
        $result.Reason = "the pinned base image is now $($spec.Base), but the image was built from $($record.Base)"
        return $result
    }
    if ($record.SafeChainVersion -ne $spec.SafeChainVersion) {
        $result.Reason = "the pinned Safe Chain version is now $($spec.SafeChainVersion), but the image was built with $($record.SafeChainVersion)"
        return $result
    }
    if ($record.Name -ne $spec.Name) {
        $result.Reason = "the recorded name $($record.Name) is not the expected $($spec.Name)"
        return $result
    }
    $id = Get-HLDockerImageId -Image $record.Name
    if (-not $id) {
        $result.Reason = 'the image is no longer on this PC'
        return $result
    }
    if ($id -ne $record.ImageId) {
        $result.Reason = "its image id is now $id, not the id recorded when it was built ($($record.ImageId))"
        return $result
    }
    $result.Usable = $true
    $result
}

function Invoke-HLIsolationImageBuild {
    <#
    .SYNOPSIS
        Builds the two HaltLaunch container images (Node and Python, each with the pinned
        Safe Chain inside) after asking. Returns findings.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $source = 'Docker'
    $state = Get-HLDockerState
    if (-not $state.Installed) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was built: Docker is not installed (the docker command was not found)' -Advice (Get-HLAddonAdvice -Id 'safe-box')
    }
    if (-not $state.Running) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was built: Docker is installed but not running' `
            -Advice 'Start Docker Desktop from the Start menu, wait until it says it is running, then try again.'
    }

    $node = Get-HLLocalImageSpec -Kind node
    $python = Get-HLLocalImageSpec -Kind python
    $package = [string](Get-HLPinnedVersion).safeChain.package
    $version = $node.SafeChainVersion

    # The same cooldown (PackageCooldownHours, 48 hours by default) as everywhere else: a version published very recently is not installed.
    try { $age = Get-HLPackageAge -Ecosystem npm -Name $package -Version $version }
    catch {
        return New-HLFinding -Severity Amber -Source $source -Title "Nothing was built: the age of $package@$version could not be looked up" `
            -Detail $_.Exception.Message -Advice 'Check the internet connection and try again.'
    }
    if ($age.IsTooNew) {
        $cooldown = [int](Get-HLSetting -Name PackageCooldownHours)
        return New-HLFinding -Severity Amber -Source $source -Title "Nothing was built: $package@$version was published less than $cooldown hours ago" `
            -Detail "It is about $([int]$age.AgeHours) hour(s) old. New versions are where a hijacked package shows up first." -Advice "Try again when it is at least $cooldown hours old.$(Get-HLSettingLimitNote -Name PackageCooldownHours)"
    }

    $yes = Confirm-HLContinue -Question "Build the two HaltLaunch container images? This downloads $($node.Base) and $($python.Base) from Docker Hub and $package@$version from npm." `
        -GivesUp "Downloads from Docker Hub and npm (about 300 MB). The two images stay on this PC until you remove them with 'docker rmi'. Their ids are written to $(Get-HLLocalImagePath)."
    if (-not $yes) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was built: you answered No' `
            -Advice 'run-isolated still works with the official images; only the install step (-InstallStep) needs the built images.'
    }

    foreach ($spec in @($node, $python)) {
        Write-Information "Downloading $($spec.Base) ..." -InformationAction Continue
        $pull = Invoke-HLNative -FilePath docker -ArgumentList @('pull', $spec.Base) -TimeoutSeconds 1800
        if ($pull.ExitCode -ne 0) {
            return New-HLFinding -Severity Amber -Source $source -Title "Nothing was built: the base image $($spec.Base) could not be downloaded" `
                -Detail (ConvertTo-HLShortText "$($pull.StdErr) $($pull.StdOut)" 600)
        }
    }

    $context = Split-Path -Parent $node.Dockerfile
    foreach ($spec in @($node, $python)) {
        Write-Information "Building $($spec.Name) ..." -InformationAction Continue
        $arguments = @(
            'build', '--pull=false'
            '--build-arg', "NODE_IMAGE=$($node.Base)"
            '--build-arg', "PYTHON_IMAGE=$($python.Base)"
            '--build-arg', "SAFE_CHAIN_VERSION=$version"
            '--file', $spec.Dockerfile
            '--tag', $spec.Name
            $context
        )
        $build = Invoke-HLNative -FilePath docker -ArgumentList $arguments -TimeoutSeconds 1800
        $id = if ($build.ExitCode -eq 0) { Get-HLDockerImageId -Image $spec.Name } else { '' }
        if (-not $id) {
            $text = "$($build.StdErr) $($build.StdOut)".Trim()
            if ($text.Length -gt 1500) { $text = '[...] ' + $text.Substring($text.Length - 1500) }
            New-HLFinding -Severity Amber -Source $source -Title "The image $($spec.Name) could not be built" -Detail $text `
                -Advice 'Nothing was recorded for it, so run-isolated keeps using the official image.'
            continue
        }
        Save-HLLocalImageRecord -Record ([pscustomobject]@{
                Kind = $spec.Kind; Name = $spec.Name; ImageId = $id; Base = $spec.Base; SafeChainVersion = $version; Built = $Now.ToString('yyyy-MM-dd HH:mm')
            })
        New-HLFinding -Severity Green -Source $source -Title "Built $($spec.Name) with Safe Chain $version inside" `
            -Detail "From $($spec.Base). Image id $id. run-isolated uses it only while it still has this id."
    }
}
