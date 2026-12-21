# The optional "Malware patterns" add-on: YARA-X (by VirusTotal) reads a file or a project folder
# and says which YARA rules match. The rules are the "core" set of the YARA Forge project, used
# as they are. HaltLaunch works with both; it includes neither. setup\Install-YaraX.ps1 downloads
# the pinned program and rule file into the data folder.
#
# YARA-X ends with exit code 0 even when it could not open something, so what it writes to its
# error output decides whether a scan counts.

function Get-HLYaraRuleFolder {
    <#
    .SYNOPSIS
        Where the rule file is kept: <data folder>\tools\yara-rules. Beside the program's own
        folder, so a new version of the program does not throw the rules away.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Get-HLToolFolder) -ChildPath 'yara-rules'
}

function Get-HLYaraRuleInfo {
    <#
    .SYNOPSIS
        The rule file in use: Present, File (its full path), Version (the YARA Forge release it
        came from, a date such as 20270103) and Sha256 (of the downloaded archive).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $folder = Get-HLYaraRuleFolder
    $file = ''
    $version = ''
    $sha = ''
    if (Test-Path -LiteralPath $folder -PathType Container) {
        $found = @(Get-ChildItem -LiteralPath $folder -File -Filter '*.yar' -ErrorAction SilentlyContinue | Select-Object -First 1)
        if ($found.Count -gt 0) { $file = [string]$found[0].FullName }
        $note = Join-Path -Path $folder -ChildPath 'haltlaunch-rules.json'
        if (Test-Path -LiteralPath $note -PathType Leaf) {
            try {
                $record = Get-Content -Raw -LiteralPath $note -ErrorAction Stop | ConvertFrom-HLJson
                $version = [string]$record.version
                $sha = [string]$record.sha256
            }
            catch { $version = '' }
        }
    }
    [pscustomobject]@{ Present = [bool]$file; File = $file; Version = $version; Sha256 = $sha; Folder = $folder }
}

function Install-HLYaraRule {
    <#
    .SYNOPSIS
        Downloads one release of the YARA Forge core rule file, checks it against the SHA-256
        given, has YARA-X load it, and only then puts it in place of the one in use. Without
        -Version it is the release pinned in Data\prerequisites.json. Anything that goes wrong
        leaves the rule file in use as it was. The caller has asked.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidatePattern('^\d{8}$')] [string]$Version,
        [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$Sha256
    )

    $pin = (Get-HLPinnedVersion).yaraX.rules
    if (-not $Version) { $Version = [string]$pin.version; $Sha256 = [string]$pin.sha256 }
    if (-not $Sha256) { throw 'A rule file is only used with a SHA-256 to check it against.' }
    $program = Get-HLReleaseToolProgram -Name YaraX
    if (-not $program) { throw 'YARA-X is not installed, so a new rule file cannot be tested. Nothing was changed.' }
    $uri = ([string]$pin.url).Replace('{version}', $Version).Replace('{file}', [string]$pin.file)
    $tools = Get-HLToolFolder
    if (-not (Test-Path -LiteralPath $tools)) { $null = New-Item -ItemType Directory -Path $tools -Force }
    $download = Join-Path -Path $tools -ChildPath ('download-' + [string]$pin.file)
    $folder = Get-HLYaraRuleFolder
    $fresh = $folder + '.new'
    try {
        Save-HLReleaseDownload -Uri $uri -OutFile $download
        $actual = (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $Sha256.ToLowerInvariant()) {
            throw "The downloaded rule file does not have the expected fingerprint (it has $actual, expected $($Sha256.ToLowerInvariant())). It was deleted and the rules in use were not changed."
        }
        if (Test-Path -LiteralPath $fresh) { Remove-Item -LiteralPath $fresh -Recurse -Force }
        $unpacked = $fresh + '-unpack'
        if (Test-Path -LiteralPath $unpacked) { Remove-Item -LiteralPath $unpacked -Recurse -Force }
        try {
            $null = Expand-HLReleaseArchive -Path $download -Destination $unpacked
            $rules = @(Get-ChildItem -LiteralPath $unpacked -Recurse -File -Filter '*.yar')
            if ($rules.Count -ne 1) { throw "The download holds $($rules.Count) rule files where one was expected, so the rules in use were not changed." }
            $null = New-Item -ItemType Directory -Path $fresh -Force
            Copy-Item -LiteralPath $rules[0].FullName -Destination (Join-Path -Path $fresh -ChildPath 'yara-rules-core.yar')
        }
        finally { if (Test-Path -LiteralPath $unpacked) { Remove-Item -LiteralPath $unpacked -Recurse -Force } }

        # YARA-X must be able to load the rules. The compiled form is only a test and is deleted.
        $compiled = Join-Path -Path $fresh -ChildPath 'load-test.bin'
        $test = Invoke-HLNative -FilePath $program -ArgumentList @('compile', '--disable-warnings', 'yara-rules-core.yar', '-o', 'load-test.bin') -WorkingDirectory $fresh -TimeoutSeconds 600
        $loaded = (-not $test.TimedOut) -and $test.ExitCode -eq 0 -and (Test-Path -LiteralPath $compiled -PathType Leaf) -and ([string]$test.StdErr -notmatch '(?m)^error')
        if (Test-Path -LiteralPath $compiled) { Remove-Item -LiteralPath $compiled -Force }
        if (-not $loaded) { throw 'YARA-X could not load the downloaded rule file, so the rules in use were not changed.' }

        $record = [ordered]@{ version = $Version; sha256 = $Sha256.ToLowerInvariant(); source = [string]$pin.source }
        [System.IO.File]::WriteAllText((Join-Path -Path $fresh -ChildPath 'haltlaunch-rules.json'), ($record | ConvertTo-Json), (New-Object System.Text.UTF8Encoding $false))
        if (Test-Path -LiteralPath $folder) { Remove-Item -LiteralPath $folder -Recurse -Force }
        Move-Item -LiteralPath $fresh -Destination $folder
    }
    finally {
        if (Test-Path -LiteralPath $download) { Remove-Item -LiteralPath $download -Force }
        if (Test-Path -LiteralPath $fresh) { Remove-Item -LiteralPath $fresh -Recurse -Force }
    }
    [pscustomobject]@{ Version = $Version; File = (Get-HLYaraRuleInfo).File }
}

function Get-HLYaraRuleRelease {
    <#
    .SYNOPSIS
        The newest release of the YARA Forge project that may be used: a real release (not a
        draft), at least as old as the cooldown (the PackageCooldownHours setting), that holds
        the core rule file with a SHA-256 published by GitHub. Returns Version, Sha256 and
        Published, or $null when there is none. Asks GitHub's public list of releases only.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $pin = (Get-HLPinnedVersion).yaraX.rules
    $hours = 48
    try { $hours = [int](Get-HLSetting -Name PackageCooldownHours) } catch { $hours = 48 }
    # The list can arrive as one object that is itself the list, so it is opened up here.
    $list = @(Invoke-HLRestMethod -Uri "https://api.github.com/repos/$([string]$pin.repository)/releases?per_page=15" -TimeoutSec 30 | ForEach-Object { $_ } | ForEach-Object { $_ })
    foreach ($release in @($list | Where-Object { $null -ne $_ })) {
        if ([bool]$release.draft -or [bool]$release.prerelease) { continue }
        $tag = [string]$release.tag_name
        if ($tag -notmatch '^\d{8}$') { continue }
        # PowerShell 7 hands a date over as a date, Windows PowerShell as text.
        $published = [datetime]::MinValue
        if ($release.published_at -is [datetime]) { $published = ([datetime]$release.published_at).ToUniversalTime() }
        else {
            $read = [datetime]::TryParse([string]$release.published_at, [Globalization.CultureInfo]::InvariantCulture,
                ([Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal), [ref]$published)
            if (-not $read) { continue }
        }
        if (($Now.ToUniversalTime() - $published).TotalHours -lt $hours) { continue }
        $asset = @($release.assets | Where-Object { [string]$_.name -eq [string]$pin.file }) | Select-Object -First 1
        if ($null -eq $asset -or $null -eq $asset.PSObject.Properties['digest']) { continue }
        if ([string]$asset.digest -notmatch '^sha256:([0-9a-f]{64})$') { continue }
        return [pscustomobject]@{ Version = $tag; Sha256 = $Matches[1]; Published = $published }
    }
    $null
}

function Invoke-HLYaraRuleUpdate {
    <#
    .SYNOPSIS
        Looks for a newer rule file and puts it in place when it passes every test (see
        Get-HLYaraRuleRelease and Install-HLYaraRule). At most once a day. Returns Ran, Changed,
        Ok, Version and Reason. Until a newer file passes, the one in use stays.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [datetime]$Now = (Get-Date)
    )

    $answer = { param($Ran, $Changed, $Ok, $Version, $Reason) [pscustomobject]@{ Ran = $Ran; Changed = $Changed; Ok = $Ok; Version = [string]$Version; Reason = [string]$Reason } }
    $info = Get-HLYaraRuleInfo
    if (-not (Get-HLReleaseToolProgram -Name YaraX)) { return & $answer $false $false $false $info.Version 'YARA-X is not installed' }
    $stamp = Join-Path -Path (Get-HLToolFolder) -ChildPath 'yara-rules-last-check.txt'
    if ($info.Present -and (Test-Path -LiteralPath $stamp -PathType Leaf)) {
        $last = [datetime]::MinValue
        $text = ([string](Get-Content -LiteralPath $stamp -TotalCount 1 -ErrorAction SilentlyContinue)).Trim()
        $read = [datetime]::TryParseExact($text, 'yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$last)
        if ($read -and ($Now - $last).TotalHours -lt 24 -and $last -le $Now) { return & $answer $false $false $true $info.Version 'HaltLaunch looked for newer rules less than a day ago' }
    }
    try { $release = Get-HLYaraRuleRelease -Now $Now }
    catch { return & $answer $true $false $false $info.Version "The list of YARA Forge releases could not be read: $($_.Exception.Message)" }
    [System.IO.File]::WriteAllText($stamp, $Now.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), (New-Object System.Text.UTF8Encoding $false))
    if ($null -eq $release) { return & $answer $true $false $true $info.Version 'No release of YARA Forge is old enough yet and has a fingerprint published by GitHub' }
    if ($info.Present -and $info.Version -and [string]::CompareOrdinal($release.Version, $info.Version) -le 0) {
        return & $answer $true $false $true $info.Version "The rules in use ($($info.Version)) are the newest that may be used"
    }
    try { $null = Install-HLYaraRule -Version $release.Version -Sha256 $release.Sha256 }
    catch { return & $answer $true $false $false $info.Version $_.Exception.Message }
    & $answer $true $true $true $release.Version ''
}

function Invoke-HLYaraScan {
    <#
    .SYNOPSIS
        Has YARA-X read one file or one folder (with everything below it). Returns Status
        (Scanned, TimedOut or Failed), Reason, Hits (File, Rule, Author, Description, Source)
        and Unread (files it could not open). Only the path to scan is on its command line,
        besides the name of the rule file.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [switch]$Folder,
        [ValidateRange(10, 7200)] [int]$TimeoutSeconds = 600
    )

    $answer = { param($Status, $Reason, $Hits, $Unread) [pscustomobject]@{ Status = $Status; Reason = [string]$Reason; Hits = @($Hits); Unread = @($Unread) } }
    $program = Get-HLReleaseToolProgram -Name YaraX
    if (-not $program) { return & $answer 'Failed' 'YARA-X is not installed' @() @() }
    $rules = Get-HLYaraRuleInfo
    if (-not $rules.Present) { return & $answer 'Failed' 'The rule file is not there' @() @() }
    # The rule file is named without its folder: a colon in a path would be read as a rule namespace.
    $arguments = @('scan', '--disable-warnings', '--disable-console-logs', '--output-format', 'ndjson', '--print-meta')
    if ($Folder) { $arguments += '--recursive' }
    $arguments += @((Split-Path -Leaf $rules.File), $Path)
    $run = Invoke-HLNative -FilePath $program -ArgumentList $arguments -WorkingDirectory $rules.Folder -TimeoutSeconds $TimeoutSeconds
    if ($run.TimedOut) { return & $answer 'TimedOut' "YARA-X did not finish within $TimeoutSeconds seconds" @() @() }

    $unread = New-Object System.Collections.Generic.List[string]
    $fatal = ''
    foreach ($line in @(([string]$run.StdErr) -split "`r?`n" | Where-Object { $_ -match '^\s*error' })) {
        if ($line -match '^\s*error: scanning "(?<file>.+?)":') { $unread.Add($Matches['file']) }
        elseif (-not $fatal) { $fatal = ConvertTo-HLSafeText -Text $line -MaxLength 300 -SingleLine }
    }
    if ($run.ExitCode -ne 0) { return & $answer 'Failed' "YARA-X ended with exit code $($run.ExitCode)$(if ($fatal) { ": $fatal" })" @() @() }
    if ($fatal) { return & $answer 'Failed' "YARA-X reported: $fatal" @() @() }

    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($line in @(([string]$run.StdOut) -split "`r?`n" | Where-Object { $_ -match '\S' })) {
        try { $record = $line | ConvertFrom-HLJson }
        catch { return & $answer 'Failed' 'YARA-X gave an answer HaltLaunch could not read' @() @() }
        if ($null -eq $record -or $null -eq $record.PSObject.Properties['rules']) { return & $answer 'Failed' 'YARA-X gave an answer HaltLaunch could not read' @() @() }
        foreach ($rule in @($record.rules | Where-Object { $null -ne $_ })) {
            $meta = @{}
            foreach ($pair in @($rule.meta | Where-Object { $null -ne $_ })) {
                $both = @($pair)
                if ($both.Count -ge 2 -and -not $meta.ContainsKey([string]$both[0])) { $meta[[string]$both[0]] = [string]$both[1] }
            }
            $where = if ($meta['source_url']) { $meta['source_url'] } else { $meta['reference'] }
            $hits.Add([pscustomobject]@{
                    File        = [string]$record.path
                    Rule        = ConvertTo-HLSafeText -Text ([string]$rule.identifier) -MaxLength 120 -SingleLine
                    Author      = ConvertTo-HLSafeText -Text ([string]$meta['author']) -MaxLength 120 -SingleLine
                    Description = ConvertTo-HLSafeText -Text ([string]$meta['description']) -MaxLength 240 -SingleLine
                    Source      = ConvertTo-HLSafeText -Text ([string]$where) -MaxLength 300 -SingleLine
                })
        }
    }
    & $answer 'Scanned' '' $hits.ToArray() $unread.ToArray()
}

function Get-HLYaraFinding {
    <#
    .SYNOPSIS
        The findings of a YARA-X scan of a file or a folder. Red: a rule matches (with the
        rule's name, its author and where it comes from; one rule can be wrong, so it can be
        overridden). Info: no rule matches, which is never proof of safe. NOT CHECKED: the scan
        failed or timed out, a file could not be read, or the program or the rule file has gone
        missing. Left out, and named under the verdict, while the add-on is not set up.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [switch]$Folder
    )

    if (Test-HLAddonToolSkipped) { return }
    $source = 'Malware patterns'
    $what = if ($Folder) { 'folder' } else { 'file' }
    $gone = 'HaltLaunch never asks an antivirus to leave a folder alone.'
    if (-not (Get-HLReleaseToolProgram -Name YaraX)) {
        New-HLFinding -Severity Gap -Source $source -Id 'malware-patterns-not-set-up' -Title "This $what was NOT scanned for malware patterns: YARA-X is not installed" `
            -Detail "YARA-X is not part of HaltLaunch: the Malware patterns add-on downloads it from its maker. If you set the add-on up before, its folder has gone missing since ($((Get-HLReleaseTool -Name YaraX).Folder)); set the add-on up again. $gone" `
            -Advice (Get-HLAddonAdvice -Id 'malware-patterns') | Set-HLAddonNeed -Addon 'malware-patterns'
        return
    }
    $rules = Get-HLYaraRuleInfo
    if (-not $rules.Present) {
        New-HLFinding -Severity Gap -Source $source -Id 'malware-patterns-rules-missing' -Title "This $what was NOT scanned for malware patterns: the rule file is not there" `
            -Detail "YARA-X needs the YARA Forge rule file in $($rules.Folder). A rule file holds the patterns of known malware, so an antivirus may have removed it. $gone" `
            -Advice "Fetch it again: $(Get-HLSetupCommandLine -Script 'Install-YaraX.ps1')"
        return
    }

    $scan = Invoke-HLYaraScan -Path $Path -Folder:$Folder -TimeoutSeconds $(if ($Folder) { 1800 } else { 600 })
    if ($scan.Status -ne 'Scanned') {
        New-HLFinding -Severity Gap -Source $source -Id 'malware-patterns-failed' -Title "The malware pattern scan failed, so the $what was NOT scanned" `
            -Detail "$($scan.Reason)." -Advice (Get-HLNotCheckedHint)
        return
    }
    $set = if ($rules.Version) { "the YARA Forge core rules of $($rules.Version)" } else { 'the YARA Forge core rules' }
    $how = "YARA-X read the $what on this PC with $set. Nothing left the PC."
    $hits = @($scan.Hits)
    $byline = { param($Hit) if ($Hit.Author) { "$($Hit.Rule) by $($Hit.Author)" } else { [string]$Hit.Rule } }

    if ($hits.Count -gt 0) {
        if ($Folder) {
            $files = @($hits | Group-Object -Property File)
            $shown = @($files | Select-Object -First 10 | ForEach-Object {
                    $name = ConvertTo-HLSafeText -Text (Get-HLRelativePath -Root $Path -FullName ([string]$_.Name)) -MaxLength 160 -SingleLine
                    "$name ($((@($_.Group | Select-Object -First 3 | ForEach-Object { & $byline $_ })) -join ', '))"
                })
            $detail = $shown -join '; '
            if ($files.Count -gt 10) { $detail += "; and $($files.Count - 10) more" }
            $count = if ($files.Count -eq 1) { 'A malware pattern matches 1 file' } else { "Malware patterns match $($files.Count) files" }
            New-HLFinding -Severity Red -Source $source -Id 'malware-patterns-match' -Title "$count in this folder" `
                -Detail "$detail. $how Each rule keeps its own author and licence, named in the rule file. One rule can be wrong, so this finding can be overridden." `
                -Advice 'Do not run anything from this folder until you know why the pattern matches. Delete the folder, or ask an antivirus about the files named.'
        }
        else {
            $names = (@($hits | Select-Object -First 5 | ForEach-Object { & $byline $_ })) -join ', '
            $title = if ($hits.Count -eq 1) { "A malware pattern matches this file: $names" } else { "$($hits.Count) malware patterns match this file: $names" }
            $lines = @($hits | Select-Object -First 5 | ForEach-Object {
                    $text = "$($_.Rule): $(if ($_.Description) { $_.Description } else { 'no description in the rule' })"
                    if ($_.Source) { $text += " (from $($_.Source))" }
                    $text
                })
            $detail = $lines -join '; '
            if ($hits.Count -gt 5) { $detail += "; and $($hits.Count - 5) more" }
            New-HLFinding -Severity Red -Source $source -Id 'malware-patterns-match' -Title $title `
                -Detail "$detail. $how Each rule keeps its own author and licence, named in the rule file. One rule can be wrong, so this finding can be overridden." `
                -Advice 'Do not run it until you know why the pattern matches. Delete the file, or ask an antivirus about it.'
        }
    }
    if (@($scan.Unread).Count -gt 0) {
        $names = (@($scan.Unread | Select-Object -First 5 | ForEach-Object { ConvertTo-HLSafeText -Text (Split-Path -Leaf ([string]$_)) -MaxLength 120 -SingleLine })) -join ', '
        $count = if (@($scan.Unread).Count -eq 1) { '1 file' } else { "$(@($scan.Unread).Count) files" }
        New-HLFinding -Severity Gap -Source $source -Id 'malware-patterns-unread' -Title "YARA-X could not read $count, so $(if (@($scan.Unread).Count -eq 1) { 'it was' } else { 'they were' }) NOT scanned for malware patterns" `
            -Detail "$names$(if (@($scan.Unread).Count -gt 5) { ' and more' }). A file that cannot be opened (no permission, or in use) cannot be scanned." -Advice (Get-HLNotCheckedHint)
    }
    if ($hits.Count -eq 0) {
        $title = if ($Folder) { 'Malware patterns: no rule matches a file in this folder' } else { 'Malware patterns: no rule matches this file' }
        New-HLFinding -Severity Info -Source $source -Id 'malware-patterns-clean' -Title $title `
            -Detail "$how No match is not proof of safe: a rule exists only for malware that someone has already described."
    }
}
