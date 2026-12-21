function Test-HLInstaller {
    <#
    .SYNOPSIS
        check-installer: look at an installer (.exe / .msi) or a winget package BEFORE you run it.
    .DESCRIPTION
        For a file:
          - Authenticode signature: is it signed, by whom, and is the signature intact
          - where Windows recorded it was downloaded from
          - VirusTotal: detection count and first-seen date for the file's SHA-256 hash
          - how to start a scan of it with your antivirus
          - if it is unsigned, or VirusTotal does not know it or flags it: offers to open it
            in Windows Sandbox first (asks; default No)

        For a winget package (-WingetId): shows the source, the listed publisher and the
        download address, and asks VirusTotal about the installer hash in the listing.

        The installer is never run and never uploaded. Only the SHA-256 hash goes to
        virustotal.com. "Not found" on VirusTotal is caution, not clean.
        Saves a report to Documents\SecurityReviews\<date> (by default).
    .PARAMETER Path
        The installer file.
    .PARAMETER WingetId
        An exact winget package id, for example Git.Git.
    .PARAMETER NoSandboxOffer
        Never ask about Windows Sandbox (used by the automatic Downloads watcher).
    .PARAMETER Override
        The id of a STOP (red) finding to override, at your own risk (printed in its "What to do"
        line). Needs -Reason, a person at the keyboard, and typing "I accept the risk". Known
        malware (a file many antivirus engines flag), NOT CHECKED items and findings with no id
        cannot be overridden.
    .PARAMETER Reason
        Why you accept the risk (with -Override).
    .PARAMETER RemoveOverride
        The id of an override to end.
    .PARAMETER PassThru
        Return the result object (verdict, findings, hash, report paths) as well as printing it.
    .EXAMPLE
        check-installer "$env:USERPROFILE\Downloads\setup.exe"
    .EXAMPLE
        check-installer -WingetId Git.Git
    .EXAMPLE
        check-installer .\setup.exe -Override <id> -Reason 'Built by me, hash matches'
        # Overrides one STOP finding, at your own risk: it is asked as a typed question and lasts the OverrideDays setting.
    #>
    [CmdletBinding(DefaultParameterSetName = 'File')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'File')]
        [string]$Path,

        [Parameter(Mandatory = $true, ParameterSetName = 'Winget')]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$')]
        [string]$WingetId,

        [Parameter(ParameterSetName = 'File')]
        [switch]$NoSandboxOffer,

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Override = '',

        [string]$Reason = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$RemoveOverride = '',

        [switch]$PassThru
    )

    Write-HLCoverageNotice -Command 'check-installer'
    $findings = New-Object System.Collections.Generic.List[object]
    $addCheck = {
        param([string]$Name, [scriptblock]$Check)
        try {
            foreach ($finding in @(& $Check)) {
                if ($null -ne $finding) { $findings.Add($finding) }
            }
        }
        catch {
            # A check that could not run is NOT CHECKED (a gap): it must never read as Go.
            $findings.Add((New-HLFinding -Severity Gap -Source $Name -Id 'check-failed' -Title "The $Name check could not run" -Detail $_.Exception.Message))
        }
    }

    $hash = ''
    if ($PSCmdlet.ParameterSetName -eq 'Winget') {
        $target = "winget:$WingetId"
        $heading = "check-installer -WingetId $WingetId"
        $package = $null
        $lookupFailed = $false
        try { $package = Get-HLWingetPackage -Id $WingetId }
        catch {
            $lookupFailed = $true
            $findings.Add((New-HLFinding -Severity Gap -Source 'winget' -Id 'check-failed' -Title 'winget could not be asked' -Detail $_.Exception.Message))
        }
        if (-not $lookupFailed) {
            & $addCheck 'winget' { Get-HLWingetFinding -Id $WingetId -Package $package }
        }
        if ($null -ne $package -and $package.InstallerSha256 -match '^[A-Fa-f0-9]{64}$') {
            $hash = $package.InstallerSha256.ToLowerInvariant()
            & $addCheck 'VirusTotal' { Get-HLVirusTotalFinding -Sha256 $hash }
            # A go-ahead line must not appear when a check could not finish (a Gap).
            $installAdvice = if (@($findings | Where-Object { $_.Severity -eq 'Gap' }).Count -gt 0) { Get-HLNotCheckedHint }
            else { "To install: winget install --id $WingetId --exact --source $($package.Source)" }
            $findings.Add((New-HLFinding -Severity Info -Source 'winget' -Title "Installer SHA-256 (from the listing): $hash" `
                        -Detail 'winget refuses a download that does not match this hash.' `
                        -Advice $installAdvice))
        }
    }
    else {
        if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            throw "File not found: $Path"
        }
        $file = Get-Item -LiteralPath (Resolve-Path -LiteralPath $Path).ProviderPath
        $full = $file.FullName
        $target = $full
        $heading = "check-installer $full"
        $hash = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()

        $findings.Add((New-HLFinding -Severity Info -Source 'File' -Title "SHA-256: $hash" `
                    -Detail ('{0}, {1:N1} MB, last changed {2}. Compare the hash with the one the publisher lists, if they list one.' -f $file.Name, ($file.Length / 1MB), $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))))
        if ($file.Length -eq 0) {
            # Nothing to sign, look up or run.
            $findings.Add((Get-HLEmptyFileFinding -Path $full))
            & $addCheck 'Download' { Get-HLDownloadOriginFinding -Path $full }
        }
        else {
            & $addCheck 'Signature' { Get-HLSignatureFinding -Path $full }
            & $addCheck 'Download' { Get-HLDownloadOriginFinding -Path $full }
            & $addCheck 'VirusTotal' { Get-HLVirusTotalFinding -Sha256 $hash }
            & $addCheck (Get-HLAntivirusSource) { Get-HLAntivirusFileFinding -Path $full }
            # Two optional add-ons. Each says so itself when it is not set up.
            & $addCheck 'Malware patterns' { Get-HLYaraFinding -Path $full }
            & $addCheck 'Program abilities' { Get-HLCapaFinding -Path $full }
        }
    }

    # -Override / -RemoveOverride, then mark the findings an active override covers.
    if ($Reason -and -not $Override) {
        throw '-Reason only works together with -Override <id>.'
    }
    $resolved = @(Resolve-HLOverrideRequest -Findings $findings.ToArray() -CommandName 'check-installer' -Target $target -Override $Override -Reason $Reason -RemoveOverride $RemoveOverride)
    $findings.Clear()
    foreach ($finding in $resolved) { $findings.Add($finding) }

    $offered = $false
    if ($PSCmdlet.ParameterSetName -eq 'File' -and -not $NoSandboxOffer) {
        $reasons = @('installer-signature-missing', 'installer-signature-bad', 'virustotal-unknown', 'virustotal-not-checked',
            'virustotal-detections', 'virustotal-new', 'check-failed')
        # A VirusTotal lookup that failed is a gap with no id: it counts too, like "not asked".
        $worrying = @($findings | Where-Object { ($_.Severity -in 'Amber', 'Red', 'Overridden', 'Gap' -and $reasons -contains $_.Id) -or ($_.Severity -eq 'Gap' -and $_.Source -eq 'VirusTotal') })
        if ($worrying.Count -gt 0) {
            # Show the findings first, so the question is asked with the reasons on screen.
            Show-HLResult -Heading $heading -Findings $findings.ToArray()
            $offered = $true
            & $addCheck 'Windows Sandbox' { Invoke-HLInstallerSandboxOffer -Path $full }
        }
    }

    $all = $findings.ToArray()
    $report = Write-HLReport -Command 'check-installer' -Target $target -Findings $all
    if ($offered) {
        $last = $all[-1]
        Write-Information ("{0}`r`nReport saved: {1}" -f $last.Title, $report.TextPath) -InformationAction Continue
    }
    else {
        Show-HLResult -Heading $heading -Findings $all -Report $report
    }

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Sha256   = $hash
            Findings = @(Add-HLSettingFinding -Findings $all -Command 'check-installer')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
