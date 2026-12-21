# scan-repo, part 2: the outside tools (OSV-Scanner, npm audit, pip-audit, the antivirus advice).
# They read lockfiles and manifests and look package versions up online. None of them runs
# code from the repo. What leaves the PC: package names and versions only.

function Get-HLOsvScannerPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $command = Get-Command -Name 'osv-scanner' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($command) { return $command.Source }
    # Linux and macOS: the copy HaltLaunch downloaded from its maker, in the data folder.
    if (-not (Test-HLWindows)) {
        $own = Join-Path -Path (Get-HLToolFolder) -ChildPath 'osv-scanner'
        if (Test-Path -LiteralPath $own -PathType Leaf) { return $own }
        return ''
    }
    # winget (user scope) puts it here; a shell that was open during the install does not see it on PATH yet.
    $packages = Join-HLAppSettingPath -Local -ChildPath 'Microsoft\WinGet\Packages'
    if (Test-Path -LiteralPath $packages) {
        $found = Get-ChildItem -LiteralPath $packages -Directory -Filter 'Google.OSVScanner*' -ErrorAction SilentlyContinue |
            ForEach-Object { Join-Path $_.FullName 'osv-scanner.exe' } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if ($found) { return $found }
    }
    ''
}

function Invoke-HLOsvScanner {
    <#
    .SYNOPSIS
        Runs OSV-Scanner on a folder and returns exit code and JSON output.
    .DESCRIPTION
        --config points at an empty file in this module, because a repo can ship its own
        osv-scanner.toml that tells the scanner to ignore vulnerabilities. --no-ignore stops a
        repo's .gitignore from hiding lockfiles.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $exe = Get-HLOsvScannerPath
    if (-not $exe) { throw 'OSV-Scanner is not installed.' }
    $config = Join-Path $script:ModuleRoot 'Data\osv-scanner-empty.toml'
    Invoke-HLNative -FilePath $exe -TimeoutSeconds 600 -ArgumentList @(
        'scan', 'source', '--recursive', '--no-ignore', '--x-exclude', 'node_modules', '--x-exclude', '.git',
        '--config', $config, '--format', 'json', '--verbosity', 'error', $Path)
}

function ConvertFrom-HLOsvJson {
    <#
    .SYNOPSIS
        Turns OSV-Scanner JSON into one row per vulnerable package.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    $doc = ConvertFrom-HLJsonText -Text $Text
    if ($doc -isnot [System.Collections.IDictionary] -or -not $doc.ContainsKey('results')) { return }

    $seen = @{}
    foreach ($result in @($doc['results'])) {
        if ($result -isnot [System.Collections.IDictionary]) { continue }
        $sourcePath = ''
        if ($result.ContainsKey('source') -and $result['source'] -is [System.Collections.IDictionary] -and $result['source'].ContainsKey('path')) {
            $sourcePath = [string]$result['source']['path']
        }
        if (-not $result.ContainsKey('packages')) { continue }
        foreach ($entry in @($result['packages'])) {
            if ($entry -isnot [System.Collections.IDictionary] -or -not $entry.ContainsKey('package')) { continue }
            $package = $entry['package']
            $ids = @()
            if ($entry.ContainsKey('vulnerabilities')) {
                $ids = @($entry['vulnerabilities'] | Where-Object { $_ -is [System.Collections.IDictionary] -and $_.ContainsKey('id') } | ForEach-Object { [string]$_['id'] })
            }
            if ($ids.Count -eq 0) { continue }
            $max = 0.0
            if ($entry.ContainsKey('groups')) {
                foreach ($group in @($entry['groups'])) {
                    if ($group -is [System.Collections.IDictionary] -and $group.ContainsKey('max_severity')) {
                        $value = 0.0
                        if ([double]::TryParse([string]$group['max_severity'], [System.Globalization.NumberStyles]::Float,
                                [System.Globalization.CultureInfo]::InvariantCulture, [ref]$value) -and $value -gt $max) { $max = $value }
                    }
                }
            }
            $key = "$($package['ecosystem'])|$($package['name'])|$($package['version'])"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            [pscustomobject]@{
                Package     = [string]$package['name']
                Version     = [string]$package['version']
                Ecosystem   = [string]$package['ecosystem']
                Source      = $sourcePath
                Ids         = $ids
                MaxSeverity = $max
                # MAL- ids are OSV's "this package is malware" records.
                Malicious   = @($ids | Where-Object { $_ -like 'MAL-*' }).Count -gt 0
            }
        }
    }
}

function Get-HLOsvFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $source = 'OSV-Scanner'
    if (-not (Get-HLOsvScannerPath)) {
        return New-HLFinding -Severity Gap -Source $source -Title 'Known security problems in this project''s packages were NOT looked up (OSV-Scanner is not installed)' `
            -Advice (Get-HLAddonAdvice -Id 'known-problem-lookups') | Set-HLAddonNeed -Addon 'known-problem-lookups'
    }
    $result = Invoke-HLOsvScanner -Path $Path
    if ($result.TimedOut) {
        return New-HLFinding -Severity Gap -Source $source -Title 'OSV-Scanner did not finish in time' -Advice 'Run it again, or scan a smaller folder.'
    }
    switch ($result.ExitCode) {
        0 { return New-HLFinding -Severity Green -Source $source -Title 'OSV-Scanner found no known vulnerabilities in the listed dependencies' }
        128 {
            return New-HLFinding -Severity Info -Source $source -Title 'OSV-Scanner found no lockfiles or manifests to check' `
                -Detail 'Without a lockfile the exact dependency versions are unknown, so nothing could be looked up.'
        }
    }

    $rows = @()
    try { $rows = @(ConvertFrom-HLOsvJson -Text $result.StdOut) } catch { $rows = @() }
    if ($rows.Count -eq 0) {
        return New-HLFinding -Severity Gap -Source $source -Title "OSV-Scanner failed (exit code $($result.ExitCode))" `
            -Detail (ConvertTo-HLShortText "$($result.StdErr) $($result.StdOut)" 300)
    }

    $malicious = @($rows | Where-Object { $_.Malicious })
    if ($malicious.Count -gt 0) {
        New-HLFinding -Severity Red -Source $source -Id 'repo-osv-malware' -Title "$($malicious.Count) dependency(ies) are listed as MALWARE" `
            -Detail (($malicious | ForEach-Object { "$($_.Package)@$($_.Version) ($($_.Ecosystem)): $(($_.Ids | Where-Object { $_ -like 'MAL-*' }) -join ', ')" }) -join ' | ') `
            -Advice 'Do not install or run this repo.' |
            Add-HLFindingFingerprint -Parts @($malicious | ForEach-Object { "$($_.Package)@$($_.Version)" } | Sort-Object) |
            Set-HLKnownMalware
    }
    $vulnerable = @($rows | Where-Object { -not $_.Malicious } | Sort-Object MaxSeverity -Descending)
    if ($vulnerable.Count -gt 0) {
        $serious = @($vulnerable | Where-Object { $_.MaxSeverity -ge 7.0 }).Count
        New-HLFinding -Severity Amber -Source $source -Title "$($vulnerable.Count) dependency(ies) have known vulnerabilities ($serious rated high or critical)" `
            -Detail (($vulnerable | Select-Object -First 10 | ForEach-Object { "$($_.Package)@$($_.Version) ($($_.Ecosystem)), worst score $($_.MaxSeverity), $($_.Ids.Count) advisory(ies)" }) -join ' | ') `
            -Advice 'Known bugs, not malware. Decide whether they matter for how you will use this; prefer a newer release of the repo if there is one.'
    }
}

function Invoke-HLNpmAudit {
    <#
    .SYNOPSIS
        Runs "npm audit --json" in a folder that has a lockfile. Reads the lockfile only;
        the registry is fixed so a repo's .npmrc cannot send the dependency list elsewhere.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Directory
    )

    Invoke-HLNative -FilePath 'npm' -WorkingDirectory $Directory -TimeoutSeconds 300 `
        -ArgumentList @('audit', '--json', '--package-lock-only', '--registry=https://registry.npmjs.org/')
}

function Get-HLNpmAuditFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @()
    )

    $source = 'npm audit'
    $allLocks = @($Files | Where-Object { $_.Name -in @('package-lock.json', 'npm-shrinkwrap.json') })
    $lockLimit = [int](Get-HLSetting -Name LockfileLimit)
    $locks = @($allLocks | Select-Object -First $lockLimit)
    if ($allLocks.Count -gt $lockLimit) {
        New-HLFinding -Severity Gap -Source $source -Title "npm audit ran on only the first $lockLimit of $($allLocks.Count) lockfiles (the files that list exact package versions)" `
            -Detail "$($allLocks.Count - $lockLimit) lockfile(s) were not audited." `
            -Advice ('Run npm audit in the other folders yourself, or scan them separately.' + (Get-HLSettingLimitNote -Name LockfileLimit))
    }
    if ($locks.Count -eq 0) {
        if (@($Files | Where-Object { $_.Name -eq 'package.json' }).Count -gt 0) {
            New-HLFinding -Severity Info -Source $source -Title 'npm''s check for known problems was skipped: the project does not list exact package versions (no package-lock.json)' `
                -Detail 'Without a lockfile the exact versions npm would install are not known until install time. Safe Chain still checks them then.'
        }
        return
    }

    foreach ($lock in $locks) {
        $relative = Get-HLRelativePath -Root $Root -FullName $lock.FullName
        try {
            $result = Invoke-HLNpmAudit -Directory $lock.DirectoryName
        }
        catch {
            # npm itself is not on this PC: one finding for all the lockfiles, tied to the add-on that needs Node.js.
            # (npm is there but failed: that stays one "could not run" gap per lockfile, never tagged.)
            if (-not (Test-HLCommandFound -Name 'npm')) {
                New-HLFinding -Severity Gap -Source $source -Title "npm is not installed, so npm audit did not run on $($locks.Count) lockfile(s)" `
                    -Detail $_.Exception.Message -Advice (Get-HLAddonAdvice -Id 'package-protection') | Set-HLAddonNeed -Addon 'package-protection'
                break
            }
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: npm audit could not run" -Detail $_.Exception.Message
            continue
        }
        $counts = $null
        try {
            $doc = ConvertFrom-HLJsonText -Text $result.StdOut
            $counts = $doc['metadata']['vulnerabilities']
        }
        catch { $counts = $null }
        if ($counts -isnot [System.Collections.IDictionary]) {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: npm audit gave no usable answer (exit code $($result.ExitCode))" `
                -Detail (ConvertTo-HLShortText "$($result.StdErr) $($result.StdOut)" 300)
            continue
        }
        $total = [int]$counts['total']
        if ($total -eq 0) {
            New-HLFinding -Severity Green -Source $source -Title "${relative}: npm audit found no known vulnerabilities"
        }
        else {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: npm audit found $total package(s) with known vulnerabilities" `
                -Detail "critical $([int]$counts['critical']), high $([int]$counts['high']), moderate $([int]$counts['moderate']), low $([int]$counts['low'])" `
                -Advice 'Known bugs, not malware. For the list: run "npm audit" in that folder.'
        }
    }
}

function Get-HLPipAuditPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $path = Get-HLPrivateProgramPath -Name 'pip-audit'
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    ''
}

function Invoke-HLPipAudit {
    <#
    .SYNOPSIS
        Runs pip-audit on one requirements file.
    .DESCRIPTION
        --no-deps --disable-pip makes pip-audit read the file itself instead of asking pip to
        resolve it. Resolving can build packages, which would run their setup code.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$RequirementsFile
    )

    $exe = Get-HLPipAuditPath
    if (-not $exe) { throw 'pip-audit is not installed.' }
    Invoke-HLNative -FilePath $exe -TimeoutSeconds 300 `
        -ArgumentList @('-r', $RequirementsFile, '--no-deps', '--disable-pip', '--format', 'json', '--progress-spinner', 'off')
}

function Get-HLPipAuditFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @(),
        # Every line of the files is name==version (the global-packages list).
        [switch]$AllPinned
    )

    $source = 'pip-audit'
    $allRequirements = @($Files | Where-Object { $_.Name -match '^requirements.*\.txt$' })
    $requirementsLimit = [int](Get-HLSetting -Name RequirementsLimit)
    $requirements = @($allRequirements | Select-Object -First $requirementsLimit)
    if ($requirements.Count -eq 0) { return }
    if (-not (Get-HLPipAuditPath)) {
        return New-HLFinding -Severity Info -Source $source -Title 'Known security problems in this project''s Python packages were not looked up (pip-audit is not installed)' `
            -Advice (Get-HLAddonAdvice -Id 'python-tools') | Set-HLAddonNeed -Addon 'python-tools'
    }
    # Only now: the limit matters once pip-audit really runs on the limited set.
    if ($allRequirements.Count -gt $requirementsLimit) {
        New-HLFinding -Severity Gap -Source $source -Title "pip-audit ran on only the first $requirementsLimit of $($allRequirements.Count) requirements files" `
            -Detail "$($allRequirements.Count - $requirementsLimit) file(s) were not audited." `
            -Advice ('Run pip-audit on the other files yourself, or scan them separately.' + (Get-HLSettingLimitNote -Name RequirementsLimit))
    }

    foreach ($file in $requirements) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        try {
            $result = Invoke-HLPipAudit -RequirementsFile $file.FullName
        }
        catch {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: pip-audit could not run" -Detail $_.Exception.Message
            continue
        }
        if ($result.TimedOut) {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: pip-audit did not finish in time" `
                -Advice 'Run the scan again. If it keeps happening, run pip-audit on this file yourself.'
            continue
        }
        $vulnerable = $null
        try {
            $doc = ConvertFrom-HLJsonText -Text $result.StdOut
            if ($doc -is [System.Collections.IDictionary] -and $doc.ContainsKey('dependencies')) {
                $vulnerable = @($doc['dependencies'] | Where-Object {
                        $_ -is [System.Collections.IDictionary] -and $_.ContainsKey('vulns') -and @($_['vulns']).Count -gt 0 })
            }
        }
        catch { $vulnerable = $null }

        # The one failure that is not a gap: pip-audit refuses a line that is not pinned with ==
        # (it says "requirement X is not pinned"). The global-packages list is pinned line by
        # line, so there every failure is a gap.
        if ($null -eq $vulnerable -and -not $AllPinned -and "$($result.StdErr)" -match 'is not pinned') {
            New-HLFinding -Severity Info -Source $source -Title "${relative}: pip-audit could not check this file" `
                -Detail "It only checks exactly pinned lines (name==version) without running pip. $(ConvertTo-HLShortText $result.StdErr 240)" `
                -Advice 'OSV-Scanner (above) also covers requirements files.'
        }
        elseif ($null -eq $vulnerable) {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: pip-audit gave no usable answer (exit code $($result.ExitCode))" `
                -Detail (ConvertTo-HLShortText "$($result.StdErr) $($result.StdOut)" 300) `
                -Advice 'Run the scan again. If the network was down, run it again once it is back.'
        }
        elseif ($vulnerable.Count -eq 0) {
            New-HLFinding -Severity Green -Source $source -Title "${relative}: pip-audit found no known vulnerabilities in the pinned packages"
        }
        else {
            New-HLFinding -Severity Amber -Source $source -Title "${relative}: pip-audit found $($vulnerable.Count) package(s) with known vulnerabilities" `
                -Detail (($vulnerable | Select-Object -First 10 | ForEach-Object { "$($_['name'])==$($_['version']) ($(@($_['vulns']).Count) advisory(ies))" }) -join ' | ') `
                -Advice 'Known bugs, not malware. Only the packages named in the file were checked, not what they pull in; see the OSV-Scanner result for those.'
        }
    }
}

function Install-HLRepoDependency {
    <#
    .SYNOPSIS
        Installs npm dependencies in the repo folder through Safe Chain with --ignore-scripts.
        Asks first. Returns findings.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root
    )

    $source = 'Install dependencies'
    if (-not (Test-Path -LiteralPath (Join-Path $Root 'package.json') -PathType Leaf)) {
        return New-HLFinding -Severity Info -Source $source -Title 'Nothing was installed: there is no package.json in the top folder' `
            -Detail 'Python dependencies are not installed by scan-repo. Use check-pip (stage 8), which installs into a virtual environment.'
    }

    # Nothing is ever installed without Safe Chain: say so now, before the install question is asked.
    if (-not (Get-HLSafeChainPath)) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Dependencies could not be installed' `
            -Detail 'Aikido Safe Chain is not installed, so nothing was installed. HaltLaunch never installs packages without it.' `
            -Advice (Get-HLAddonAdvice -Id 'package-protection')
    }

    $hasLock = (Test-Path -LiteralPath (Join-Path $Root 'package-lock.json')) -or (Test-Path -LiteralPath (Join-Path $Root 'npm-shrinkwrap.json'))
    $verb = if ($hasLock) { 'ci' } else { 'install' }
    $yes = Confirm-HLContinue -Question "Install this repo's npm dependencies now? (runs: safe-chain npm $verb --ignore-scripts, in $Root)" `
        -GivesUp 'This downloads packages into node_modules in that folder. Install scripts will NOT run, so packages that need a build step will not work until you run "npm rebuild <name>" yourself (which does run their scripts). Undo: delete the node_modules folder.'
    if (-not $yes) {
        return New-HLFinding -Severity Info -Source $source -Title 'Dependencies were not installed (you answered No)'
    }

    try {
        $result = Invoke-HLSafeChain -Tool npm -ArgumentList @($verb, '--ignore-scripts', '--no-audit', '--no-fund') -WorkingDirectory $Root -TimeoutSeconds 1200
    }
    catch {
        return New-HLFinding -Severity Amber -Source $source -Title 'Dependencies could not be installed' -Detail $_.Exception.Message
    }

    foreach ($block in @($result.Blocks | Where-Object { $_.Reason -ne 'AgeSuppressed' })) {
        $why = if ($block.Reason -eq 'MalwareFeed') { 'it is on the malware feed' } else { 'it was published too recently (age block)' }
        # A malware-feed block is known malware and can never be overridden; an age block has no id.
        $blocked = New-HLFinding -Severity Red -Source $source -Title "Safe Chain BLOCKED $($block.Package)@$($block.Version): $why" `
            -Detail $block.Explanation `
            -Advice $(if ($block.Reason -eq 'MalwareFeed') { 'Do not use this repo with that package.' } else { 'Wait until the package is older than the cooldown, then try again.' })
        if ($block.Reason -eq 'MalwareFeed') { $blocked | Set-HLKnownMalware } else { $blocked }
    }
    if ($result.ExitCode -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "npm dependencies installed through Safe Chain with install scripts OFF (npm $verb --ignore-scripts)"
    }
    elseif (@($result.Blocks).Count -eq 0) {
        $tail = (($result.Output -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -Last 4) -join ' '
        New-HLFinding -Severity Amber -Source $source -Title "npm $verb failed (exit code $($result.ExitCode)); nothing was blocked by Safe Chain" `
            -Detail (ConvertTo-HLShortText $tail 300)
    }
}
