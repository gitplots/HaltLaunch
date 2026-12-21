# check-repo: is a GitHub repo worth downloading at all? Everything here is a read-only
# lookup of public information. Only the repo's owner/name (and, for npm, the package
# name and version) are sent out.

function ConvertTo-HLGitHubRepo {
    <#
    .SYNOPSIS
        Turns a GitHub URL (https, ssh or "owner/repo") into Owner and Repo. Throws on
        anything that is not a GitHub repo address.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url
    )

    $text = $Url.Trim()
    $owner = $null
    $repo = $null
    if ($text -match '^(?:https?://)?(?:www\.)?github\.com/([^/\s?#]+)/([^/\s?#]+)') {
        $owner = $Matches[1]; $repo = $Matches[2]
    }
    elseif ($text -match '^(?:ssh://)?git@github\.com[:/]([^/\s]+)/([^/\s]+?)/?$') {
        $owner = $Matches[1]; $repo = $Matches[2]
    }
    elseif ($text -match '^([^/\s:@]+)/([^/\s:@]+)$') {
        $owner = $Matches[1]; $repo = $Matches[2]
    }
    else {
        throw "Not a GitHub repo address: $Url. Use https://github.com/<owner>/<repo> or <owner>/<repo>. Only GitHub is supported."
    }

    if ($repo -match '\.git$') {
        $repo = $repo.Substring(0, $repo.Length - 4)
    }
    if ($owner -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$' -or $repo -notmatch '^[A-Za-z0-9._-]{1,100}$' -or $repo -match '^\.+$') {
        throw "Not a valid GitHub owner/repo name: $Url"
    }

    [pscustomobject]@{
        Owner    = $owner
        Repo     = $repo
        FullName = "$owner/$repo"
        WebUrl   = "https://github.com/$owner/$repo"
    }
}

function Get-HLJsonValue {
    <#
    .SYNOPSIS
        One property of a parsed JSON object, or $null when it is missing (StrictMode-safe).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    if ($null -eq $InputObject) { return $null }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property) { return $null }
    return $property.Value
}

function Get-HLAgeDay {
    <#
    .SYNOPSIS
        Whole days between an ISO date (or DateTime) and now; $null when there is no date.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]
        [object]$Value,

        [Parameter(Mandatory = $true)]
        [datetime]$Now
    )

    if ($null -eq $Value -or [string]$Value -eq '') { return $null }
    $when = ConvertTo-HLUtcDateTime -Value $Value
    return [int][math]::Floor(($Now.ToUniversalTime() - $when).TotalDays)
}

function Format-HLAge {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [int]$Days
    )

    if ($Days -lt 0) { return 'in the future' }
    if ($Days -lt 60) { return "$Days day(s)" }
    if ($Days -lt 730) { return "$([int][math]::Floor($Days / 30.4)) months" }
    return "$([int][math]::Floor($Days / 365.25)) years"
}

function Get-HLGitHubRepoFinding {
    <#
    .SYNOPSIS
        Age, activity, owner and contributors of a GitHub repo, from GitHub's public API
        (no sign-in, 60 requests an hour).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Owner,

        [Parameter(Mandatory = $true)]
        [string]$Repo,

        [datetime]$Now = (Get-Date)
    )

    $source = 'GitHub'
    $api = "https://api.github.com/repos/$Owner/$Repo"
    $headers = @{ Accept = 'application/vnd.github+json' }

    $info = Invoke-HLRestMethod -Uri $api -Headers $headers -NotFoundAsNull
    if ($null -eq $info) {
        New-HLFinding -Severity Red -Source $source -Title "GitHub has no public repo called $Owner/$Repo" `
            -Detail 'It does not exist, is private, or was removed (GitHub takes down repos that spread malware).' `
            -Advice 'Check the address for typos. Do not download it from a mirror or a copy.'
        return
    }

    $fullName = [string](Get-HLJsonValue $info 'full_name')
    if ($fullName -and $fullName -ne "$Owner/$Repo") {
        New-HLFinding -Severity Amber -Source $source -Title "This address now leads to a different repo: $fullName" `
            -Detail "$Owner/$Repo was renamed or moved. The checks below are about $fullName." `
            -Advice 'Make sure that is the project you meant.'
    }

    if (Get-HLJsonValue $info 'disabled') {
        New-HLFinding -Severity Red -Source $source -Title 'GitHub has disabled this repo' -Advice 'Do not use it.'
    }
    if (Get-HLJsonValue $info 'archived') {
        New-HLFinding -Severity Amber -Source $source -Title 'The repo is archived (read-only)' `
            -Detail 'The owner has stopped working on it, so security problems will not be fixed.' -Advice 'Look for a maintained alternative.'
    }
    if (Get-HLJsonValue $info 'fork') {
        $parent = [string](Get-HLJsonValue (Get-HLJsonValue $info 'parent') 'full_name')
        $detail = 'A fork is a copy that someone else controls. Malware is often spread through forks that look like the original.'
        if ($parent) { $detail += " The original is $parent." }
        New-HLFinding -Severity Amber -Source $source -Title 'This is a fork, not the original project' -Detail $detail `
            -Advice 'Use the original unless you know why you want this copy.'
    }

    # Repo age
    $created = Get-HLJsonValue $info 'created_at'
    $ageDays = Get-HLAgeDay -Value $created -Now $Now
    if ($null -eq $ageDays) {
        New-HLFinding -Severity Info -Source $source -Title 'GitHub did not say when the repo was created'
    }
    else {
        $createdText = (ConvertTo-HLUtcDateTime -Value $created).ToString('yyyy-MM-dd')
        if ($ageDays -lt 30) {
            New-HLFinding -Severity Red -Source $source -Id 'repo-new' -Title "The repo is brand new: created $createdText ($ageDays day(s) ago)" `
                -Detail 'Repos made to spread malware are usually days or weeks old. Nobody has had time to review this one.' `
                -Advice 'Wait, or find an established project. If you must try it, use run-isolated only.' |
                Add-HLFindingFingerprint -Parts @("$Owner/$Repo", $createdText)
        }
        elseif ($ageDays -lt 180) {
            New-HLFinding -Severity Amber -Source $source -Title "The repo is young: created $createdText ($(Format-HLAge $ageDays) ago)" `
                -Detail 'It has little track record yet.' -Advice 'Run scan-repo after cloning and prefer run-isolated for the first run.'
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title "The repo has been around for $(Format-HLAge $ageDays) (created $createdText)"
        }
    }

    # Recent activity
    $pushed = Get-HLJsonValue $info 'pushed_at'
    $pushDays = Get-HLAgeDay -Value $pushed -Now $Now
    if ($null -eq $pushDays) {
        New-HLFinding -Severity Info -Source $source -Title 'GitHub did not say when the last commit was pushed'
    }
    else {
        $pushedText = (ConvertTo-HLUtcDateTime -Value $pushed).ToString('yyyy-MM-dd')
        if ($pushDays -gt 365) {
            New-HLFinding -Severity Amber -Source $source -Title "No commits for $(Format-HLAge $pushDays) (last push $pushedText)" `
                -Detail 'The project looks unmaintained, so known security problems are probably not fixed.' `
                -Advice 'Check the open issues, and look for a maintained alternative.'
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title "Recent commits: last push $pushedText ($(Format-HLAge $pushDays) ago)"
        }
    }

    # Popularity: easy to fake, so it can only lower trust, never raise it.
    $stars = Get-HLJsonValue $info 'stargazers_count'
    if ($null -ne $stars) {
        if ([int]$stars -lt 10) {
            New-HLFinding -Severity Amber -Source $source -Title "Almost nobody uses this repo ($stars star(s))" `
                -Detail 'Few users means few people who would have noticed something wrong.' -Advice 'Read the code or run it isolated first.'
        }
        else {
            $forks = Get-HLJsonValue $info 'forks_count'
            New-HLFinding -Severity Info -Source $source -Title "$stars stars, $forks forks" `
                -Detail 'Stars can be bought, so this is not counted as a good sign.'
        }
    }
    if ($null -eq (Get-HLJsonValue $info 'license')) {
        New-HLFinding -Severity Info -Source $source -Title 'The repo has no licence GitHub recognises'
    }

    # Owner account
    try {
        $account = Invoke-HLRestMethod -Uri "https://api.github.com/users/$Owner" -Headers $headers -NotFoundAsNull
        $accountCreated = Get-HLJsonValue $account 'created_at'
        $accountDays = Get-HLAgeDay -Value $accountCreated -Now $Now
        if ($null -eq $accountDays) {
            New-HLFinding -Severity Info -Source $source -Title "Could not read the owner account $Owner"
        }
        else {
            $kind = [string](Get-HLJsonValue $account 'type')
            if (-not $kind) { $kind = 'account' }
            $accountText = (ConvertTo-HLUtcDateTime -Value $accountCreated).ToString('yyyy-MM-dd')
            if ($accountDays -lt 30) {
                New-HLFinding -Severity Red -Source $source -Id 'repo-owner-new' -Title "The owner account $Owner is brand new (created $accountText)" `
                    -Detail 'Throwaway accounts are the usual way to publish malware.' -Advice 'Do not run this outside run-isolated.' |
                    Add-HLFindingFingerprint -Parts @("$Owner/$Repo", $accountText)
            }
            elseif ($accountDays -lt 180) {
                New-HLFinding -Severity Amber -Source $source -Title "The owner account $Owner is young (created $accountText)" `
                    -Detail 'It has little history to judge it by.'
            }
            else {
                New-HLFinding -Severity Green -Source $source -Title "Owner: $Owner ($($kind.ToLowerInvariant()), on GitHub for $(Format-HLAge $accountDays))"
            }
        }
    }
    catch {
        New-HLFinding -Severity Gap -Source $source -Title "Could not read the owner account $Owner" -Detail $_.Exception.Message
    }

    # Maintainers (people who have committed)
    try {
        $people = @(Invoke-HLRestMethod -Uri "$api/contributors?per_page=100" -Headers $headers -NotFoundAsNull | ForEach-Object { $_ } |
                Where-Object { $null -ne $_ })
        if ($people.Count -eq 0) {
            New-HLFinding -Severity Info -Source $source -Title 'GitHub lists no contributors for this repo'
        }
        elseif ($people.Count -eq 1) {
            $name = [string](Get-HLJsonValue $people[0] 'login')
            New-HLFinding -Severity Amber -Source $source -Title "One person maintains this repo ($name)" `
                -Detail 'Nobody else reviews what goes in, and one stolen password is enough to change it.' `
                -Advice 'Normal for small projects, but check what you download: scan-repo, then run-isolated.'
        }
        else {
            $count = "$($people.Count)"
            if ($people.Count -ge 100) { $count = '100 or more' }
            $top = @($people | Select-Object -First 3 | ForEach-Object { [string](Get-HLJsonValue $_ 'login') }) -join ', '
            New-HLFinding -Severity Green -Source $source -Title "$count contributors (most active: $top)"
        }
    }
    catch {
        New-HLFinding -Severity Gap -Source $source -Title 'Could not read the list of contributors' -Detail $_.Exception.Message
    }
}

function Get-HLScorecardFinding {
    <#
    .SYNOPSIS
        OpenSSF Scorecard result from the public API (no token). Only repos Scorecard
        already scans have one.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Owner,

        [Parameter(Mandatory = $true)]
        [string]$Repo
    )

    $source = 'Scorecard'
    $card = Invoke-HLRestMethod -Uri "https://api.securityscorecards.dev/projects/github.com/$Owner/$Repo" -NotFoundAsNull
    if ($null -eq $card) {
        New-HLFinding -Severity Info -Source $source -Title 'No OpenSSF Scorecard result for this repo' `
            -Detail 'Scorecard only scans well-known repos every week. No result is not a bad sign by itself, but it is one check fewer.'
        return
    }

    $score = Get-HLJsonValue $card 'score'
    $date = [string](Get-HLJsonValue $card 'date')
    if ($date.Length -ge 10) { $date = $date.Substring(0, 10) }
    $checks = @(Get-HLJsonValue $card 'checks' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $scored = @($checks | Where-Object { $null -ne (Get-HLJsonValue $_ 'score') -and [double](Get-HLJsonValue $_ 'score') -ge 0 })
    $weak = @($scored | Sort-Object { [double](Get-HLJsonValue $_ 'score') } | Select-Object -First 5 |
            Where-Object { [double](Get-HLJsonValue $_ 'score') -lt 5 } |
            ForEach-Object { '{0} {1}/10' -f (Get-HLJsonValue $_ 'name'), (Get-HLJsonValue $_ 'score') })
    $detail = "Scanned $date."
    if ($weak.Count -gt 0) { $detail += " Weakest checks: $($weak -join '; ')." }

    if ($null -eq $score) {
        New-HLFinding -Severity Info -Source $source -Title 'The Scorecard result has no overall score' -Detail $detail
    }
    elseif ([double]$score -ge 7) {
        New-HLFinding -Severity Green -Source $source -Title "OpenSSF Scorecard: $score out of 10" -Detail $detail
    }
    elseif ([double]$score -ge 4) {
        New-HLFinding -Severity Amber -Source $source -Title "OpenSSF Scorecard: $score out of 10 (middling)" -Detail $detail `
            -Advice "Details: https://scorecard.dev/viewer/?uri=github.com/$Owner/$Repo"
    }
    else {
        New-HLFinding -Severity Amber -Source $source -Title "OpenSSF Scorecard: $score out of 10 (low)" `
            -Detail "$detail The project follows few of the usual security practices." `
            -Advice "Details: https://scorecard.dev/viewer/?uri=github.com/$Owner/$Repo"
    }

    $specific = [ordered]@{
        'Dangerous-Workflow' = 'Its build automation has a pattern that lets outsiders run code in it, so releases could be tampered with.'
        'Binary-Artifacts'   = 'It ships ready-made programs inside the repo that cannot be reviewed as source code.'
        'Vulnerabilities'    = 'It has known vulnerabilities that are not fixed.'
    }
    foreach ($name in $specific.Keys) {
        $check = $scored | Where-Object { (Get-HLJsonValue $_ 'name') -eq $name } | Select-Object -First 1
        if ($null -ne $check -and [double](Get-HLJsonValue $check 'score') -lt 10) {
            New-HLFinding -Severity Amber -Source $source -Title "Scorecard check '$name': $(Get-HLJsonValue $check 'score') out of 10" `
                -Detail ("{0} Scorecard says: {1}" -f $specific[$name], (Get-HLJsonValue $check 'reason'))
        }
    }
}

function Get-HLRepoNpmFinding {
    <#
    .SYNOPSIS
        If the repo has a package.json, looks the package up on npm (age of the newest
        version, maintainers, whether npm points back at this repo) and, when a Socket.dev
        key is stored, asks Socket for its score.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Owner,

        [Parameter(Mandatory = $true)]
        [string]$Repo,

        [datetime]$Now = (Get-Date)
    )

    $source = 'npm'
    $file = Invoke-HLRestMethod -Uri "https://api.github.com/repos/$Owner/$Repo/contents/package.json" `
        -Headers @{ Accept = 'application/vnd.github+json' } -NotFoundAsNull
    $encoded = [string](Get-HLJsonValue $file 'content')
    if (-not $encoded) {
        return
    }

    try {
        $text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(($encoded -replace '\s', '')))
        $package = $text.TrimStart([char]0xFEFF) | ConvertFrom-HLJson
    }
    catch {
        New-HLFinding -Severity Gap -Source $source -Title 'The repo has a package.json that could not be read' -Detail $_.Exception.Message
        return
    }

    $name = [string](Get-HLJsonValue $package 'name')
    if (-not $name -or (Get-HLJsonValue $package 'private')) {
        New-HLFinding -Severity Info -Source $source -Title 'The repo has a package.json but is not published as an npm package' `
            -Detail 'It has no name or is marked private, so there is nothing to look up on npm.'
        return
    }
    if ($name -cnotmatch '^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$') {
        New-HLFinding -Severity Amber -Source $source -Title 'The package.json name is not a valid npm name' -Detail "Name: $name"
        return
    }

    $doc = Invoke-HLRestMethod -Uri ('https://registry.npmjs.org/' + $name.Replace('/', '%2F')) -NotFoundAsNull
    if ($null -eq $doc) {
        New-HLFinding -Severity Info -Source $source -Title "The package name '$name' is not on npm" `
            -Detail 'This repo is not installable with npm install by that name.'
        return
    }

    # Does npm's package point back at this repo? If not, the repo may be borrowing a known name.
    $registryRepo = Get-HLJsonValue $doc 'repository'
    $registryUrl = ''
    if ($registryRepo -is [string]) { $registryUrl = $registryRepo }
    else { $registryUrl = [string](Get-HLJsonValue $registryRepo 'url') }
    $pattern = '(?i)github\.com[:/]+' + [regex]::Escape($Owner) + '/' + [regex]::Escape($Repo) + '(\.git)?(/|#|$)'
    if ($registryUrl -notmatch $pattern) {
        $shown = $registryUrl
        if (-not $shown) { $shown = '(no repo listed)' }
        New-HLFinding -Severity Amber -Source $source -Title "npm's '$name' package does not point at this repo" `
            -Detail "npm says its source is: $shown. This repo may be a copy using a well-known package's name, or the package may be published from somewhere else." `
            -Advice "Compare with https://www.npmjs.com/package/$name before trusting either."
    }

    $latest = [string](Get-HLJsonValue (Get-HLJsonValue $doc 'dist-tags') 'latest')
    $stamp = $null
    if ($latest) { $stamp = Get-HLJsonValue (Get-HLJsonValue $doc 'time') $latest }
    if ($null -eq $stamp) {
        New-HLFinding -Severity Info -Source $source -Title "npm does not say when the newest version of '$name' was published"
    }
    else {
        $hours = [math]::Round(($Now.ToUniversalTime() - (ConvertTo-HLUtcDateTime -Value $stamp)).TotalHours, 1)
        $cooldown = [int](Get-HLSetting -Name PackageCooldownHours)
        if ($cooldown -eq 0) {
            New-HLFinding -Severity Info -Source $source -Title "npm package $name@$latest is $(Format-HLAge ([int][math]::Floor($hours / 24))) old; the too-new check is turned off (PackageCooldownHours=0)"
        }
        elseif ($hours -lt $cooldown) {
            New-HLFinding -Severity Amber -Source $source -Title "npm package $name@$latest was published only $hours hours ago" `
                -Detail 'New versions are where most supply-chain malware is caught, usually within two days.' `
                -Advice "Wait until it is $cooldown hours old, or install the previous version.$(Get-HLSettingLimitNote -Name PackageCooldownHours)"
        }
        else {
            New-HLFinding -Severity Green -Source $source -Title "npm package $name@$latest is $(Format-HLAge ([int][math]::Floor($hours / 24))) old (past the $cooldown-hour cooldown)"
        }
    }

    $maintainers = @(Get-HLJsonValue $doc 'maintainers' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($maintainers.Count -gt 0) {
        $names = @($maintainers | Select-Object -First 5 | ForEach-Object { [string](Get-HLJsonValue $_ 'name') }) -join ', '
        New-HLFinding -Severity Info -Source $source -Title "npm maintainers of '$name': $($maintainers.Count) ($names)"
    }

    if ($latest) {
        Get-HLSocketFinding -Name $name -Version $latest
    }
}

function Get-HLSocketFinding {
    <#
    .SYNOPSIS
        Socket.dev score for one npm package version. Only runs when a Socket API key is
        stored; otherwise says it was skipped.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [string]$Version
    )

    $source = 'Socket.dev'
    $key = Get-HLSecret -Name SocketApiKey
    if ($null -eq $key) {
        New-HLFinding -Severity Info -Source $source -Title 'Socket.dev was not asked (no API key stored)' `
            -Detail 'Optional. A free key adds a second opinion on npm packages.' `
            -Advice ('To add one: ' + (Get-HLAddonAdvice -Id 'online-lookups'))
        return
    }
    if ($Version -notmatch '^[A-Za-z0-9][A-Za-z0-9.+_-]*$') {
        New-HLFinding -Severity Gap -Source $source -Title "Socket.dev was not asked (odd version '$Version')"
        return
    }

    try {
        $uri = 'https://api.socket.dev/v0/npm/{0}/{1}/score' -f $Name.Replace('/', '%2F'), $Version
        $headers = @{ Authorization = 'Bearer ' + (ConvertFrom-HLSecureString -Value $key) }
        $result = Invoke-HLRestMethod -Uri $uri -Headers $headers -NotFoundAsNull
    }
    catch {
        New-HLFinding -Severity Gap -Source $source -Title 'The Socket.dev lookup failed' `
            -Detail "$($_.Exception.Message) (A 401 means the stored key was refused.)"
        return
    }
    if ($null -eq $result) {
        New-HLFinding -Severity Info -Source $source -Title "Socket.dev has no score for $Name@$Version"
        return
    }

    $labels = [ordered]@{
        supplyChainRisk = 'supply chain'
        vulnerability   = 'vulnerabilities'
        maintenance     = 'maintenance'
        quality         = 'quality'
        license         = 'licence'
    }
    $parts = New-Object System.Collections.Generic.List[string]
    $values = @{}
    foreach ($field in $labels.Keys) {
        $value = Get-HLJsonValue (Get-HLJsonValue $result $field) 'score'
        if ($null -ne $value) {
            $percent = [int][math]::Round([double]$value * 100)
            $values[$field] = $percent
            $parts.Add("$($labels[$field]) $percent")
        }
    }
    if ($parts.Count -eq 0) {
        New-HLFinding -Severity Info -Source $source -Title "Socket.dev's answer for $Name@$Version had no scores in it"
        return
    }

    $detail = "Scores out of 100 (higher is better): $($parts -join ', ')."
    $supply = $null
    if ($values.ContainsKey('supplyChainRisk')) { $supply = $values['supplyChainRisk'] }
    $vulnerable = ($values.ContainsKey('vulnerability') -and $values['vulnerability'] -lt 50)
    if ($null -ne $supply -and $supply -lt 30) {
        New-HLFinding -Severity Red -Source $source -Id 'repo-socket-risk' -Title "Socket.dev rates $Name@$Version as a high supply-chain risk ($supply out of 100)" `
            -Detail $detail -Advice "See https://socket.dev/npm/package/$Name before installing." |
            Add-HLFindingFingerprint -Parts @("$Name@$Version")
    }
    elseif (($null -ne $supply -and $supply -lt 60) -or $vulnerable) {
        New-HLFinding -Severity Amber -Source $source -Title "Socket.dev has concerns about $Name@$Version" `
            -Detail $detail -Advice "See https://socket.dev/npm/package/$Name for the reasons."
    }
    else {
        New-HLFinding -Severity Green -Source $source -Title "Socket.dev has no major concerns about $Name@$Version" -Detail $detail
    }
}
