# Accepted findings: amber findings the user has decided to live with, each with a reason.
# Stored per user, in <data root>\accepted-findings.json (%LOCALAPPDATA%\HaltLaunch), so what one person
# accepted is never silently accepted for the next person who uses the same copy of HaltLaunch.
# Only amber findings can be accepted. Red findings never can.

function Get-HLAcceptedFindingPath {
    <#
    .SYNOPSIS
        The accepted-findings file of this user: <data root>\accepted-findings.json.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLDataRoot) -ChildPath 'accepted-findings.json'
}

function Get-HLLegacyAcceptedFindingPath {
    <#
    .SYNOPSIS
        Where older versions kept the list: HaltLaunch\Data\accepted-findings.json in the module folder.
        Only read, once, to move its entries to the per-user file. Never written, never deleted.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path $script:ModuleRoot 'Data\accepted-findings.json'
}

function Move-HLLegacyAcceptedFinding {
    <#
    .SYNOPSIS
        The one-time move. Only when the per-user file does not exist yet and the old file holds at least
        one entry: the entries are copied to the per-user file and one line says so. The old file is left
        exactly as it is. Once the per-user file exists (even an empty list) this does nothing, so an entry
        the person removed never comes back from the old file. Never throws.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Called only from Get-HLAcceptedFinding; copies the person''s own earlier decisions into their own data folder, once.')]
    [CmdletBinding()]
    param()

    try {
        $path = Get-HLAcceptedFindingPath
        # Only into the standard place (a caller that points the list elsewhere gets nothing moved into it).
        if ($path -ine (Join-Path -Path (Get-HLDataRoot) -ChildPath 'accepted-findings.json')) { return }
        if (Test-Path -LiteralPath $path) { return }
        $legacy = Get-HLLegacyAcceptedFindingPath
        if (-not (Test-Path -LiteralPath $legacy -PathType Leaf)) { return }
        $text = [IO.File]::ReadAllText($legacy)
        $items = @((ConvertFrom-HLJson -InputObject $text -ErrorAction Stop) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        # Only entries that count (an id and a reason, as Get-HLAcceptedFinding reads them) are worth moving.
        $counted = @($items | Where-Object {
                -not [string]::IsNullOrWhiteSpace([string]($_ | Select-Object -ExpandProperty id -ErrorAction SilentlyContinue)) -and
                -not [string]::IsNullOrWhiteSpace([string]($_ | Select-Object -ExpandProperty reason -ErrorAction SilentlyContinue))
            })
        if ($counted.Count -eq 0) { return }
        $folder = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder -Force -ErrorAction Stop }
        [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding $false))
        Write-Information "Moved $($counted.Count) accepted finding(s) from $legacy to $path (your own list now). The old file was left as it was." -InformationAction Continue
    }
    catch { Write-Verbose "The old accepted-findings list could not be moved: $($_.Exception.Message)" }
}

function Get-HLAcceptedFinding {
    <#
    .SYNOPSIS
        Reads the accepted-findings file. Returns objects with Id, Reason and Accepted (date).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    Move-HLLegacyAcceptedFinding
    $path = Get-HLAcceptedFindingPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return }
    try {
        $items = @((Get-Content -LiteralPath $path -Raw | ConvertFrom-HLJson) | ForEach-Object { $_ })
    }
    catch {
        Write-Warning "Accepted findings were ignored because $path is not valid JSON: $($_.Exception.Message)"
        return
    }
    foreach ($item in $items) {
        if ($null -eq $item) { continue }
        $id = [string]($item | Select-Object -ExpandProperty id -ErrorAction SilentlyContinue)
        $reason = [string]($item | Select-Object -ExpandProperty reason -ErrorAction SilentlyContinue)
        # An entry without a reason does not count.
        if ([string]::IsNullOrWhiteSpace($id) -or [string]::IsNullOrWhiteSpace($reason)) { continue }
        [pscustomobject]@{
            Id       = $id
            Reason   = $reason
            Accepted = [string]($item | Select-Object -ExpandProperty accepted -ErrorAction SilentlyContinue)
            # What exactly was accepted (see Add-HLFindingFingerprint). Empty for findings that have no such thing.
            Version     = [string]($item | Select-Object -ExpandProperty version -ErrorAction SilentlyContinue)
            Fingerprint = [string]($item | Select-Object -ExpandProperty fingerprint -ErrorAction SilentlyContinue)
        }
    }
}

function Save-HLAcceptedFinding {
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Entries
    )

    $rows = @($Entries | Where-Object { $null -ne $_ } | Sort-Object Id, Fingerprint | ForEach-Object {
            $row = [ordered]@{ id = $_.Id; reason = $_.Reason; accepted = $_.Accepted }
            $version = (Get-HLPropertyText $_ 'Version')
            $fingerprint = (Get-HLPropertyText $_ 'Fingerprint')
            if ($version) { $row['version'] = $version }
            if ($fingerprint) { $row['fingerprint'] = $fingerprint }
            $row
        })
    $json = if ($rows.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $rows -Depth 3 }
    $target = Get-HLAcceptedFindingPath
    $folder = Split-Path -Parent $target
    if (-not (Test-Path -LiteralPath $folder -PathType Container)) { $null = New-Item -ItemType Directory -Path $folder -Force }
    [IO.File]::WriteAllText($target, $json + [Environment]::NewLine, (New-Object Text.UTF8Encoding $false))
}

function Set-HLAcceptedFinding {
    <#
    .SYNOPSIS
        Records (or updates) one accepted finding with its reason. Normally one entry per id (a new one
        replaces the old). With -AllowSeveral an entry is replaced only when it has the same id AND the same
        fingerprint, otherwise a new one is added: the same id can then be accepted for several different
        contents (the same path in several repos).
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Id,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Reason,

        [AllowEmptyString()]
        [string]$Version = '',

        [AllowEmptyString()]
        [string]$Fingerprint = '',

        [datetime]$Now = (Get-Date),

        [switch]$AllowSeveral
    )

    if ([string]::IsNullOrWhiteSpace($Reason)) { throw 'A reason is required to accept a finding.' }
    $entries = @(if ($AllowSeveral) {
        @(Get-HLAcceptedFinding | Where-Object { -not ($_.Id -eq $Id -and (Get-HLPropertyText $_ 'Fingerprint') -ceq $Fingerprint) })
    }
    else { @(Get-HLAcceptedFinding | Where-Object { $_.Id -ne $Id }) })
    $entries += [pscustomobject]@{
        Id = $Id; Reason = $Reason.Trim(); Accepted = $Now.ToString('yyyy-MM-dd'); Version = $Version; Fingerprint = $Fingerprint
    }
    if ($PSCmdlet.ShouldProcess((Get-HLAcceptedFindingPath), "Accept finding '$Id'")) {
        Save-HLAcceptedFinding -Entries $entries
    }
}

function Remove-HLAcceptedFinding {
    <#
    .SYNOPSIS
        Removes one accepted finding (every entry with that id, or, with -Fingerprint, only the entries that
        also have one of those fingerprints). Returns $true if there was one to remove.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [AllowEmptyString()]
        [string[]]$Fingerprint
    )

    $before = @(Get-HLAcceptedFinding)
    $only = $PSBoundParameters.ContainsKey('Fingerprint')
    $after = @($before | Where-Object { -not ($_.Id -eq $Id -and (-not $only -or @($Fingerprint) -ccontains (Get-HLPropertyText $_ 'Fingerprint'))) })
    if ($after.Count -eq $before.Count) { return $false }
    if ($PSCmdlet.ShouldProcess((Get-HLAcceptedFindingPath), "Stop accepting finding '$Id'")) {
        Save-HLAcceptedFinding -Entries $after
    }
    $true
}

function Get-HLFindingId {
    <#
    .SYNOPSIS
        The Id of a finding, or '' when it has none.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object]$Finding
    )

    if ($null -eq $Finding) { return '' }
    $property = $Finding.PSObject.Properties['Id']
    if ($null -eq $property) { return '' }
    [string]$property.Value
}

function Get-HLPropertyText {
    <#
    .SYNOPSIS
        A property of an object as text, or '' when the object does not have it (StrictMode-safe).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Position = 0)] [AllowNull()] [object]$InputObject,
        [Parameter(Mandatory = $true, Position = 1)] [string]$Name
    )

    if ($null -eq $InputObject) { return '' }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $property -or $null -eq $property.Value) { return '' }
    return [string]$property.Value
}

function Get-HLTextHash {
    <#
    .SYNOPSIS
        SHA-256 of a piece of text, as lower-case hex.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()]
        [string]$Text = ''
    )

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString('x2') }) -join '') }
    finally { $sha.Dispose() }
}

function Get-HLFolderFingerprint {
    <#
    .SYNOPSIS
        One SHA-256 that stands for every file in a folder (names and contents). Any file
        added, removed, renamed or changed gives a different value.
    .DESCRIPTION
        Skips only .git and .in_use (markers Claude Code rewrites every session). Returns
        'unreadable' when a file cannot be read: that never equals a stored value, so an
        accepted item whose files cannot be checked is flagged again rather than waved through.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    try {
        $root = (Get-Item -LiteralPath $Path -ErrorAction Stop).FullName.TrimEnd('\', '/')
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($file in @(Get-ChildItem -LiteralPath $root -File -Recurse -Force -ErrorAction Stop)) {
            $relative = $file.FullName.Substring($root.Length).TrimStart('\', '/').Replace('/', '\').ToLowerInvariant()
            if ($relative -match '(^|\\)(\.git|\.in_use)\\') { continue }
            $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            $lines.Add("$relative|$hash")
        }
        $sorted = $lines.ToArray()
        [array]::Sort($sorted, [System.StringComparer]::Ordinal)
        return Get-HLTextHash -Text ($sorted -join "`n")
    }
    catch {
        Write-Verbose "Could not fingerprint ${Path}: $($_.Exception.Message)"
        return 'unreadable'
    }
}

function Add-HLFindingFingerprint {
    <#
    .SYNOPSIS
        Ties a finding to the exact thing it is about: a version (shown to the user) and a
        fingerprint (a SHA-256 over the given parts). An acceptance only counts while the
        fingerprint is still the same.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true)]
        [object]$Finding,

        [AllowEmptyCollection()]
        [AllowEmptyString()]
        [string[]]$Parts = @(),

        [AllowEmptyString()]
        [string]$Version = ''
    )

    process {
        $value = if ($Parts -contains 'unreadable') { 'unreadable' } else { Get-HLTextHash -Text (@($Version) + @($Parts) -join "`n") }
        $Finding | Add-Member -NotePropertyName Fingerprint -NotePropertyValue $value -Force
        $Finding | Add-Member -NotePropertyName Version -NotePropertyValue $Version -Force
        $Finding
    }
}

function Resolve-HLAcceptedFinding {
    <#
    .SYNOPSIS
        Marks amber findings that are on the accepted list as Accepted (with the reason).
        Everything else, including every red finding, passes through unchanged.
    .DESCRIPTION
        A finding that carries a fingerprint (plugins, skills, extensions, MCP servers) is
        only accepted while that fingerprint equals the one recorded when it was accepted.
        If the version or any file has changed since, it stays amber and says so.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Accepted
    )

    # Several entries can share one id (the same path accepted in several repos, see -AllowSeveral).
    $byId = @{}
    foreach ($entry in @($Accepted | Where-Object { $null -ne $_ })) {
        if (-not $byId.ContainsKey($entry.Id)) { $byId[$entry.Id] = New-Object System.Collections.Generic.List[object] }
        $byId[$entry.Id].Add($entry)
    }

    foreach ($finding in @($Findings | Where-Object { $null -ne $_ })) {
        $id = Get-HLFindingId -Finding $finding
        if ($finding.Severity -eq 'Amber' -and $id -and $byId.ContainsKey($id)) {
            $entries = $byId[$id].ToArray()
            $now = (Get-HLPropertyText $finding 'Fingerprint')
            # The entry that matches this content, or else the most recent one (it is the one the message is about).
            $entry = @($entries | Sort-Object -Property Accepted -Descending)[0]
            if ($now) {
                $match = @($entries | Where-Object { (Get-HLPropertyText $_ 'Fingerprint') -eq $now })
                if ($match.Count -gt 0) { $entry = $match[0] }
                $then = (Get-HLPropertyText $entry 'Fingerprint')
                if ($now -ne $then) {
                    $oldVersion = (Get-HLPropertyText $entry 'Version')
                    $newVersion = (Get-HLPropertyText $finding 'Version')
                    $what = if (-not $then) { 'that was before HaltLaunch recorded the version and file hashes, so it cannot tell whether this is still what you accepted' }
                    elseif ($now -eq 'unreadable') { 'its files could not be read this time, so it cannot be compared with what you accepted' }
                    elseif ($oldVersion -ne $newVersion) { "it has changed since: version $(if ($oldVersion) { $oldVersion } else { '(none)' }) then, $(if ($newVersion) { $newVersion } else { '(none)' }) now" }
                    else { 'it has changed since: same version number, but its files or settings are different now' }
                    $label = if (-not $then) { 'ACCEPT AGAIN TO RECORD ITS FILES' } elseif ($now -eq 'unreadable') { 'COULD NOT BE COMPARED WITH WHAT YOU ACCEPTED' } else { 'CHANGED SINCE YOU ACCEPTED IT' }
                    $finding.Title = "$label - $($finding.Title)"
                    $finding.Detail = ("You accepted this on $($entry.Accepted) (""$($entry.Reason)""), but $what. $($finding.Detail)").Trim()
                    $finding | Add-Member -NotePropertyName AcceptanceStale -NotePropertyValue $true -Force
                    $finding
                    continue
                }
            }
            $finding.Severity = 'Accepted'
            $finding | Add-Member -NotePropertyName AcceptedReason -NotePropertyValue $entry.Reason -Force
            $finding | Add-Member -NotePropertyName AcceptedOn -NotePropertyValue $entry.Accepted -Force
        }
        $finding
    }
}

function Resolve-HLAuditAcceptance {
    <#
    .SYNOPSIS
        The -Accept / -Unaccept handling shared by audit-extensions and audit-mcp: records
        or removes one accepted finding, then marks accepted amber findings and adds the
        "how to accept" hint to the rest. Returns the findings.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes the accepted list only when the user passed -Accept or -Unaccept.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [Parameter(Mandatory = $true)]
        [string]$CommandName,

        [string]$Accept = '',

        [string]$Reason = '',

        [string]$Unaccept = '',

        # scan-repo: the same id can be accepted for several contents (see Set-HLAcceptedFinding -AllowSeveral).
        [switch]$AllowSeveral
    )

    if ($Accept -and [string]::IsNullOrWhiteSpace($Reason)) {
        throw "To accept a finding, say why: $CommandName -Accept <id> -Reason ""<why>"""
    }
    if ($Reason -and -not $Accept) {
        throw '-Reason only works together with -Accept <id>.'
    }
    $list = @($Findings | Where-Object { $null -ne $_ })

    if ($Unaccept) {
        $here = @($list | Where-Object { (Get-HLFindingId -Finding $_) -eq $Unaccept })
        if ($AllowSeveral -and $here.Count -gt 0) {
            # The finding is in this run: stop accepting only the content seen now; entries for other content stay.
            $prints = @($here | ForEach-Object { (Get-HLPropertyText $_ 'Fingerprint') } | Select-Object -Unique)
            if (Remove-HLAcceptedFinding -Id $Unaccept -Fingerprint $prints) {
                Write-Information "No longer accepted: $Unaccept (only the entry for what is in this run; entries for other content stay)" -InformationAction Continue
            }
            else {
                Write-Warning "'$Unaccept' was not on the accepted list for what is in this run. Nothing changed."
            }
        }
        elseif (Remove-HLAcceptedFinding -Id $Unaccept) {
            Write-Information "No longer accepted: $Unaccept" -InformationAction Continue
        }
        else {
            Write-Warning "'$Unaccept' was not on the accepted list. Nothing changed."
        }
    }
    if ($Accept) {
        # Only an amber finding that is present right now can be accepted (this also catches typos).
        $acceptable = @($list | Where-Object { $_.Severity -eq 'Amber' -and (Get-HLFindingId -Finding $_) } |
                ForEach-Object { Get-HLFindingId -Finding $_ })
        if ($acceptable -contains $Accept) {
            $target = @($list | Where-Object { $_.Severity -eq 'Amber' -and (Get-HLFindingId -Finding $_) -eq $Accept })
            $prints = @($target | ForEach-Object { (Get-HLPropertyText $_ 'Fingerprint') } | Select-Object -Unique)
            if ($prints.Count -gt 1) {
                throw "'$Accept' matches $($target.Count) different items in this run (same name, different content), so it cannot be accepted as one. Remove the copy you do not want first."
            }
            if ($prints -contains 'unreadable') {
                throw "'$Accept' cannot be accepted right now: its files could not be read, so there is nothing to tie the acceptance to."
            }
            $version = (Get-HLPropertyText $target[0] 'Version')
            Set-HLAcceptedFinding -Id $Accept -Reason $Reason -Version $version -Fingerprint ([string]$prints[0]) -AllowSeveral:$AllowSeveral
            Write-Information "Accepted: $Accept (saved in $(Get-HLAcceptedFindingPath))" -InformationAction Continue
        }
        elseif (@($list | Where-Object { $_.Severity -eq 'Gap' -and (Get-HLFindingId -Finding $_) -eq $Accept }).Count -gt 0) {
            Write-Warning "'$Accept' was not accepted: it is a NOT CHECKED item (a check that could not run), and a NOT CHECKED item cannot be accepted. Run $CommandName again; if it keeps failing, find out why."
        }
        else {
            $names = if ($acceptable.Count) { $acceptable -join ', ' } else { 'none' }
            Write-Warning "'$Accept' was not accepted: it is not an amber finding in this run. Red findings and findings without an id cannot be accepted. Amber findings that can be accepted right now: $names"
        }
    }

    $resolved = @(Resolve-HLAcceptedFinding -Findings $list -Accepted @(Get-HLAcceptedFinding))
    foreach ($finding in $resolved) {
        $id = Get-HLFindingId -Finding $finding
        if ($finding.Severity -eq 'Amber' -and $id) {
            $finding.Advice = ("$($finding.Advice) Or, to accept it as it is: $CommandName -Accept $id -Reason ""<why>""").Trim()
        }
        elseif ($finding.Severity -eq 'Accepted') {
            $finding.Advice = "To stop accepting it: $CommandName -Unaccept $id"
        }
        $finding
    }
}

function ConvertTo-HLFindingId {
    <#
    .SYNOPSIS
        Builds a finding id (lower case letters, digits and dashes) from a prefix and a name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Prefix,

        [AllowEmptyString()]
        [string]$Name = ''
    )

    $slug = ($Name.ToLowerInvariant() -replace '[^a-z0-9]+', '-').Trim('-')
    if (-not $slug) { $slug = 'unnamed' }
    return "$Prefix-$slug"
}
