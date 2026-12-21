function Invoke-HLSystemScan {
    <#
    .SYNOPSIS
        scan-system: scans what is ALREADY on this PC.
    .DESCRIPTION
        Read-only: nothing is installed, nothing it finds is run, nothing is uploaded
        (VirusTotal is asked about SHA-256 hashes only).

        -Quick (the default) runs:
          1. every Ollama model (check-model)
          2. the Hugging Face cache (ModelScan on pickle files)
          5. services, scheduled tasks and startup items that are not Microsoft's
          7. browser / VS Code extensions and MCP servers (audit-extensions, audit-mcp)
        -Full also runs:
          3. every code folder under your Projects folder (scan-repo, no installs)
          4. programs in Downloads, AppData and Program Files: signature check, and a
             VirusTotal hash lookup for unsigned ones only (limited per run, resumes next run)
          6. global npm and Python packages, other package managers and app folders
          8. Docker images (only if Docker is already running)

        The first scan lists everything and saves what it saw under
        %LOCALAPPDATA%\HaltLaunch\scan-system. Later scans list only what is new or changed
        (red findings are always listed). -ShowAll lists everything again.

        It writes a report in Documents\SecurityReviews (by default) and its own state file; nothing else.
    .PARAMETER Quick
        The quick scan (parts 1, 2, 5, 7). This is the default.
    .PARAMETER Full
        All eight parts. Can take many minutes the first time.
    .PARAMETER ProjectsRoot
        Folder whose code folders are scanned in part 3. By default: Projects in your user folder (the CodeFolder setting).
    .PARAMETER SkipOnline
        No online lookups at all (OSV, VirusTotal, Docker Hub, package registries).
    .PARAMETER MaxVirusTotalLookups
        How many unsigned programs to look up on VirusTotal in this run (default 20, about
        5 minutes at the free limit of 4 a minute). The rest are named as skipped and wait
        for the next run. scan-system never makes more than 200 lookups a day in total.
    .PARAMETER ShowAll
        List every finding, not only what is new or changed since the last scan.
    .PARAMETER PassThru
        Return the result object as well as printing it.
    .EXAMPLE
        scan-system
    .EXAMPLE
        scan-system -Full
    .EXAMPLE
        scan-system -Full -ShowAll
    #>
    [CmdletBinding(DefaultParameterSetName = 'Quick')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(ParameterSetName = 'Quick')]
        [switch]$Quick,

        [Parameter(Mandatory = $true, ParameterSetName = 'Full')]
        [switch]$Full,

        [Parameter(ParameterSetName = 'Full')]
        [string]$ProjectsRoot = (Get-HLSetting -Name CodeFolder),

        [switch]$SkipOnline,

        [Parameter(ParameterSetName = 'Full')]
        [ValidateRange(0, 200)]
        [int]$MaxVirusTotalLookups = (Get-HLSetting -Name VirusTotalPerScan),

        [switch]$ShowAll,

        [switch]$PassThru
    )

    $null = $Quick
    Write-HLCoverageNotice -Command 'scan-system'
    $now = Get-Date
    $mode = if ($Full) { 'Full' } else { 'Quick' }
    $state = Read-HLSystemScanState
    $offline = [bool]$SkipOnline
    $lookupLimit = $MaxVirusTotalLookups
    $dailyLimit = [int](Get-HLSetting -Name VirusTotalPerDay)

    $parts = New-Object System.Collections.Generic.List[object]
    $parts.Add(@{ Part = 'models'; Name = 'Ollama models'; Run = { Get-HLSystemScanModelFinding } })
    $parts.Add(@{ Part = 'huggingface'; Name = 'Hugging Face cache'; Run = { Get-HLSystemScanHuggingFaceFinding } })
    if ($Full) {
        $parts.Add(@{ Part = 'repos'; Name = "code folders under $ProjectsRoot"; Run = { Get-HLSystemScanRepoFinding -Root $ProjectsRoot -SkipOnline:$offline } })
        $parts.Add(@{ Part = 'programs'; Name = 'programs on disk (signatures, VirusTotal hashes)'; Run = {
                    Get-HLSystemScanProgramFinding -State $state -SkipOnline:$offline -MaxVirusTotalLookups $lookupLimit -DailyVirusTotalLimit $dailyLimit -Now $now } })
    }
    $parts.Add(@{ Part = 'autostart'; Name = 'services, scheduled tasks and startup items'; Run = { Get-HLSystemScanAutostartFinding } })
    if ($Full) {
        $parts.Add(@{ Part = 'packages'; Name = 'global packages and package managers'; Run = { Get-HLSystemScanPackageFinding } })
    }
    $parts.Add(@{ Part = 'extensions'; Name = 'extensions'; Run = {
                Get-HLNestedFinding -Label 'Extensions' -Source 'Extensions' -Script { Get-HLExtensionAudit -PassThru } } })
    $parts.Add(@{ Part = 'mcp'; Name = 'MCP servers, plugins and skills'; Run = {
                Get-HLNestedFinding -Label 'MCP and plugins' -Source 'MCP and plugins' -ArgumentList @($offline) -Script {
                    param($Offline)
                    Get-HLMcpAudit -SkipOnline:$Offline -PassThru
                } } })
    if ($Full) {
        $parts.Add(@{ Part = 'docker'; Name = 'Docker images'; Run = { Get-HLSystemScanDockerFinding -SkipOnline:$offline -Now $now } })
    }

    $entries = New-Object System.Collections.Generic.List[object]
    $number = 0
    foreach ($part in $parts) {
        $number++
        Write-Information "[$number/$($parts.Count)] $($part.Name) ..." -InformationAction Continue
        try {
            foreach ($finding in @(& $part.Run)) {
                if ($null -ne $finding) { $entries.Add(@{ Part = $part.Part; Finding = $finding }) }
            }
        }
        catch {
            # A part that could not run is NOT CHECKED (a gap): "not scanned" must never read as clean.
            $entries.Add(@{ Part = $part.Part; Finding = (New-HLFinding -Severity Gap -Source 'scan-system' -Title "Could NOT scan: $($part.Name)" -Detail $_.Exception.Message) })
        }
    }

    $partsRun = @($parts | ForEach-Object { $_.Part })
    $change = Select-HLSystemScanChange -State $state -Entries $entries.ToArray() -PartsRun $partsRun -ShowAll:$ShowAll -Now $now
    $shown = New-Object System.Collections.Generic.List[object]
    foreach ($finding in @($change.Shown)) { $shown.Add($finding) }

    if ($change.FirstRun) {
        $shown.Add((New-HLFinding -Severity Info -Source 'scan-system' -Title 'This was the first scan: everything it saw is listed and saved as the starting point' `
                    -Detail 'From now on scan-system lists only what is new or changed (red findings are always listed).'))
    }
    if ($SkipOnline) {
        $shown.Add((New-HLFinding -Severity Gap -Source 'scan-system' -Title 'Online lookups were skipped (-SkipOnline): VirusTotal, Docker Hub and the other online checks did not run' `
                    -Advice 'Run scan-system again without -SkipOnline for the full result.'))
    }
    if (-not $Full) {
        $shown.Add((New-HLFinding -Severity Info -Source 'scan-system' -Title 'Quick scan: code folders, programs on disk, global packages and Docker images were not looked at' `
                    -Advice 'For those, run:  scan-system -Full  (takes much longer the first time).'))
    }
    $shown.Add((New-HLFinding -Severity Info -Source (Get-HLAntivirusSource) -Title "Reminder: run a full $(Get-HLAntivirusLabel) scan as well" `
                -Detail "scan-system looks at signatures, hashes and settings. It does not look inside files for malware the way an antivirus does, and it cannot start $(Get-HLAntivirusText -Topic Name) for you." `
                -Advice (Get-HLAntivirusText -Topic FullScan)))

    try { Save-HLSystemScanState -State $state }
    catch {
        $shown.Add((New-HLFinding -Severity Amber -Source 'scan-system' -Title 'What this scan saw could not be saved, so the next scan will list everything again' -Detail $_.Exception.Message))
    }

    $target = $mode.ToLowerInvariant()
    $report = Write-HLReport -Command 'scan-system' -Target $target -Findings $shown.ToArray()
    Show-HLResult -Heading "scan-system ($target)" -Findings $shown.ToArray() -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict      = $report.Verdict
            Summary      = $report.Summary
            Mode         = $mode
            Findings     = @(Add-HLSettingFinding -Findings $shown.ToArray() -Command 'scan-system')
            NewFindings  = @($shown | Where-Object { $_.PSObject.Properties['IsNew'] -and $_.IsNew })
            AllFindings  = @($entries | ForEach-Object { $_.Finding })
            FirstRun     = $change.FirstRun
            JsonPath     = $report.JsonPath
            TextPath     = $report.TextPath
        }
    }
}
