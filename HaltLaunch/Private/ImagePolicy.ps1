Set-StrictMode -Version Latest

# Which container images run-isolated may use:
#   - Docker Official Images (docker.io/library/...) and images from a Docker Verified
#     Publisher are allowed.
#   - Images HaltLaunch built on this PC from those pinned official images
#     (run-isolated -BuildImage, names under haltlaunch.local/) are allowed while their
#     image id matches the id recorded when they were built.
#   - Anything else asks first, must be pinned by digest, and the yes is remembered for that
#     exact digest only (a different digest asks again).

function ConvertTo-HLImageReference {
    <#
    .SYNOPSIS
        Splits an image name into registry, namespace, repository, tag and digest.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Image
    )

    $rest = $Image.Trim()
    $digest = ''
    $tag = ''
    if ($rest -match '^(.*)@(sha256:[0-9a-f]{64})$') {
        $rest = $Matches[1]
        $digest = $Matches[2]
    }
    $lastSlash = $rest.LastIndexOf('/')
    $lastColon = $rest.LastIndexOf(':')
    if ($lastColon -gt $lastSlash) {
        $tag = $rest.Substring($lastColon + 1)
        $rest = $rest.Substring(0, $lastColon)
    }
    $parts = @($rest.Split('/') | Where-Object { $_ })
    if ($parts.Count -eq 0) { throw "Not an image name: $Image" }
    $registry = 'docker.io'
    if ($parts.Count -gt 1 -and ($parts[0] -match '[.:]' -or $parts[0] -eq 'localhost')) {
        $registry = $parts[0].ToLowerInvariant()
        $parts = @($parts | Select-Object -Skip 1)
    }
    if (@('index.docker.io', 'registry-1.docker.io', 'registry.hub.docker.com') -contains $registry) { $registry = 'docker.io' }
    $isHub = ($registry -eq 'docker.io')
    if ($isHub -and $parts.Count -eq 1) {
        $namespace = 'library'
        $repository = $parts[0]
    }
    elseif ($parts.Count -gt 1) {
        $namespace = $parts[0]
        $repository = (@($parts | Select-Object -Skip 1) -join '/')
    }
    else {
        $namespace = ''
        $repository = $parts[0]
    }
    [pscustomobject]@{
        Image       = $Image.Trim()
        Registry    = $registry
        Namespace   = $namespace
        Repository  = $repository
        Tag         = $tag
        Digest      = $digest
        IsDockerHub = $isHub
        FullName    = (@($registry, $namespace, $repository) | Where-Object { $_ }) -join '/'
    }
}

function Get-HLImagePublisher {
    <#
    .SYNOPSIS
        Who publishes an image: Official (Docker Official Image), Verified (Docker Verified
        Publisher, asked from Docker Hub), Other, or Unknown when Docker Hub could not be asked.
        Only the public namespace name is sent to Docker Hub.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [pscustomobject]$Reference
    )

    if (-not $Reference.IsDockerHub) {
        return [pscustomobject]@{ Kind = 'Other'; Text = "it comes from $($Reference.Registry), not Docker Hub, so there is no Official or Verified Publisher mark to check" }
    }
    if ($Reference.Namespace -eq 'library') {
        return [pscustomobject]@{ Kind = 'Official'; Text = 'Docker Official Image' }
    }
    if ($Reference.Namespace -notmatch '^[a-z0-9][a-z0-9_-]{1,254}$') {
        return [pscustomobject]@{ Kind = 'Other'; Text = "'$($Reference.Namespace)' is not a valid Docker Hub publisher name" }
    }
    try {
        $org = Invoke-HLRestMethod -Uri "https://hub.docker.com/v2/orgs/$($Reference.Namespace)/" -TimeoutSec 20 -NotFoundAsNull
    }
    catch {
        return [pscustomobject]@{ Kind = 'Unknown'; Text = "Docker Hub could not be asked about the publisher '$($Reference.Namespace)' ($($_.Exception.Message))" }
    }
    if ((Get-HLPropertyText $org 'badge') -eq 'verified_publisher') {
        return [pscustomobject]@{ Kind = 'Verified'; Text = "Docker Verified Publisher '$($Reference.Namespace)'" }
    }
    [pscustomobject]@{ Kind = 'Other'; Text = "the publisher '$($Reference.Namespace)' is not a Docker Verified Publisher (anyone can open such an account)" }
}

function Resolve-HLImagePolicy {
    <#
    .SYNOPSIS
        Applies the image policy. Returns Allowed, Text (for the report) and, when not allowed,
        the amber Finding that says why nothing was run.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Records an acceptance only after Confirm-HLContinue returned yes.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Image,

        [datetime]$Now = (Get-Date)
    )

    $source = 'Docker'
    $result = [pscustomobject]@{ Allowed = $false; Text = ''; Finding = $null }
    try { $reference = ConvertTo-HLImageReference -Image $Image }
    catch {
        $result.Finding = New-HLFinding -Severity Amber -Source $source -Title "Nothing was run: '$Image' is not a usable image name" -Detail $_.Exception.Message
        return $result
    }
    # Images HaltLaunch built on this PC: allowed only while the image id still matches the
    # id recorded at build time. Never asked about, and never accepted by digest.
    if ($reference.Registry -eq 'haltlaunch.local') {
        $local = $null
        if (@('node', 'python') -contains $reference.Repository -and -not $reference.Namespace -and -not $reference.Digest) {
            $local = Test-HLLocalImage -Kind $reference.Repository
        }
        if ($null -ne $local -and $local.Usable -and $local.Name -eq $reference.Image) {
            $result.Allowed = $true
            $result.Text = "Built on this PC by HaltLaunch from $($local.Record.Base); image id matches the one recorded on $($local.Record.Built)."
            return $result
        }
        $why = if ($null -eq $local) { 'it is not one of the two images HaltLaunch builds' }
        elseif ($local.Usable) { "the image HaltLaunch built is $($local.Name), not this name" }
        else { $local.Reason }
        $result.Finding = New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: the HaltLaunch image has changed since it was built' `
            -Detail "Image: $Image. Why it is not used: $why. An image under haltlaunch.local is only used while it is exactly the one recorded when HaltLaunch built it." `
            -Advice 'Build it again: run-isolated -BuildImage  (or leave out -Image and -InstallStep to use the official image).'
        return $result
    }

    $publisher = Get-HLImagePublisher -Reference $reference
    if (@('Official', 'Verified') -contains $publisher.Kind) {
        $result.Allowed = $true
        $result.Text = "Publisher: $($publisher.Text)."
        return $result
    }

    if (-not $reference.Digest) {
        $result.Finding = New-HLFinding -Severity Amber -Source $source `
            -Title "Nothing was run: the image $Image is not an Official or Verified Publisher image and is not pinned by digest" `
            -Detail "Why it is not on the allowed list: $($publisher.Text). Such an image is only used after you say yes to one exact digest, so that what you agreed to cannot be swapped later." `
            -Advice "Look up the digest without downloading anything:  docker buildx imagetools inspect $Image  - then run again with  -Image <name>@sha256:<digest>"
        return $result
    }

    $id = ConvertTo-HLFindingId -Prefix 'isolation-image' -Name $reference.FullName
    $accepted = @(Get-HLAcceptedFinding | Where-Object { $_.Id -eq $id -and $_.Fingerprint -eq $reference.Digest }) | Select-Object -First 1
    if ($accepted) {
        $result.Allowed = $true
        $result.Text = "Publisher: not Official or Verified ($($publisher.Text)); you accepted this exact digest on $($accepted.Accepted)."
        return $result
    }

    $short = $reference.Digest.Substring(0, 19)
    $yes = Confirm-HLContinue -Question "Use the container image $($reference.FullName) at digest $short...? It is not a Docker Official Image or from a Verified Publisher." `
        -GivesUp "Reason: $($publisher.Text). Nobody has vouched for who built this image or what is in it. It still runs with every run-isolated lock (no network unless you allow it, not root, read-only folder). Your yes is remembered for this exact digest only; any other digest of this image asks again."
    if (-not $yes) {
        $result.Finding = New-HLFinding -Severity Amber -Source $source -Title "Nothing was run: you answered No to using the image $($reference.FullName)" `
            -Detail "It is not a Docker Official Image or from a Verified Publisher: $($publisher.Text)." `
            -Advice 'Leave out -Image to use the default official image, or pick an Official or Verified Publisher image.'
        return $result
    }
    Set-HLAcceptedFinding -Id $id -Reason "Accepted at the run-isolated prompt: $($reference.FullName)" -Version $reference.Tag -Fingerprint $reference.Digest -Now $Now -Confirm:$false
    $result.Allowed = $true
    $result.Text = "Publisher: not Official or Verified ($($publisher.Text)); you accepted this exact digest just now."
    return $result
}
