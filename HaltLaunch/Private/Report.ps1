function Get-HLReportRoot {
    <#
    .SYNOPSIS
        The folder all reports go under: by default <user profile>\Documents\SecurityReviews
        (the ReportFolder setting moves it).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    [string](Get-HLSetting -Name ReportFolder)
}

function Get-HLTestRunReportRoot {
    <#
    .SYNOPSIS
        Where reports of test runs go: by default <user profile>\Documents\SecurityReviews_test-runs.
        It sits beside the real report folder, so the dashboard and the weekly review never
        count a test run as a finding about this PC.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    (Get-HLReportRoot).TrimEnd('\', '/') + '_test-runs'
}

function Test-HLTestRunTarget {
    <#
    .SYNOPSIS
        $true when what was checked is test material: something under ...\Temp\claude (the
        scratch folder Claude Code works in) or under a tests\fixtures folder.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Target
    )

    if ([string]::IsNullOrWhiteSpace($Target)) { return $false }
    $path = $Target.Replace('/', '\')
    ($path -match '(?i)\\Temp\\claude(\\|$)') -or ($path -match '(?i)(^|\\)tests\\fixtures(\\|$)')
}

function Write-HLReport {
    <#
    .SYNOPSIS
        Saves a run's findings as JSON plus a plain-English text verdict.
    .OUTPUTS
        Object with Verdict, Summary, JsonPath and TextPath.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[a-z][a-z0-9-]*$')]
        [string]$Command,

        [string]$Target = '',

        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [string]$ReportRoot = (Get-HLReportRoot),

        [datetime]$Now = (Get-Date)
    )

    $all = @($Findings | Where-Object { $null -ne $_ })
    $verdict = Get-HLVerdict -Findings $all

    # Inside scan-system the commands it reuses do not write their own reports: one scan, one report.
    if (Test-HLNestedRun) {
        return [pscustomobject]@{ Verdict = $verdict.Verdict; Summary = $verdict.Summary; JsonPath = ''; TextPath = '' }
    }

    # Every report carries the settings findings (changed settings, ignored values), once.
    $all = @(Add-HLSettingFinding -Findings $all -Command $Command)
    $verdict = Get-HLVerdict -Findings $all

    # A test run (target under Temp\claude or tests\fixtures) never goes into the real report folder.
    if ((Test-HLTestRunTarget -Target $Target) -and ($ReportRoot.TrimEnd('\', '/') -ieq (Get-HLReportRoot).TrimEnd('\', '/'))) {
        $ReportRoot = Get-HLTestRunReportRoot
    }

    $folder = Join-Path -Path $ReportRoot -ChildPath $Now.ToString('yyyy-MM-dd')
    if (-not (Test-Path -LiteralPath $folder)) {
        $null = New-Item -ItemType Directory -Path $folder -Force
    }

    $base = '{0}-{1}' -f $Now.ToString('HHmmss'), $Command
    # Two runs in the same second must not overwrite each other's report.
    $stem = $base
    $number = 1
    while ((Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath "$base.json")) -or
        (Test-Path -LiteralPath (Join-Path -Path $folder -ChildPath "$base.txt"))) {
        $number++
        $base = "$stem-$number"
    }
    $jsonPath = Join-Path -Path $folder -ChildPath "$base.json"
    $textPath = Join-Path -Path $folder -ChildPath "$base.txt"

    # Cleaned copies go to the file; the caller's finding objects stay as they are.
    $cleanFindings = @($all | ForEach-Object {
            $clean = Get-HLCleanFinding -Finding $_
            # The add-on tag is written only on a finding that was left out (the file is what it always was otherwise).
            if ($null -ne $clean.PSObject.Properties['Addon'] -and (Get-HLPropertyText $clean 'LeftOut') -ne 'True') { $null = $clean.PSObject.Properties.Remove('Addon') }
            # The facts "about this item" go to the file as "about" (label and text), and only when there are some.
            if ($null -ne $clean.PSObject.Properties['About']) {
                $facts = @($clean.About)
                $null = $clean.PSObject.Properties.Remove('About')
                if ($facts.Count -gt 0) {
                    $clean | Add-Member -NotePropertyName about -NotePropertyValue @($facts | ForEach-Object { [pscustomobject]@{ label = [string]$_.Label; text = [string]$_.Text } })
                }
            }
            $clean
        })
    $safeTarget = ConvertTo-HLSafeText -Text $Target -SingleLine

    # A basic check (a check left something out because an add-on is not set up) says so in the files too.
    $coverage = $null
    $notice = ''
    if ($verdict.Basic) {
        $coverage = Get-HLCoverage -Command $Command -Findings $all
        $notice = ConvertTo-HLSafeText -Text ([string]$coverage.Notice) -MaxLength 2000 -SingleLine
    }

    $record = [ordered]@{
        command  = $Command
        target   = $safeTarget
        time     = $Now.ToString('s')
        computer = Get-HLComputerName
        verdict  = $verdict.Verdict
        summary  = $verdict.Summary
    }
    if ($verdict.Basic -and $notice) {
        $record['verdictLabel'] = $verdict.Label
        $record['coverage'] = [ordered]@{
            basic  = $true
            notice = $notice
            addons = @($coverage.Addons | ForEach-Object {
                    [ordered]@{
                        id   = [string]$_.Id
                        name = ConvertTo-HLSafeText -Text ([string]$_.Name) -MaxLength 200 -SingleLine
                        adds = ConvertTo-HLSafeText -Text ([string]$_.Adds) -MaxLength 500 -SingleLine
                    }
                })
        }
    }
    $record['findings'] = $cleanFindings
    $sandbox = Get-HLSandboxMode -Now $Now
    if ($sandbox.Active) {
        $record['sandboxMode'] = [ordered]@{ active = $true; until = $sandbox.Expires.ToLocalTime().ToString('yyyy-MM-dd') }
    }
    $record | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $jsonPath -Encoding UTF8

    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("HaltLaunch $Command")
    if ($notice) { $lines.Add($notice) }
    if ($safeTarget) { $lines.Add("Target: $safeTarget") }
    $lines.Add("When:   $($Now.ToString('yyyy-MM-dd HH:mm:ss'))")
    if ($sandbox.Active) { $lines.Add("SANDBOX MODE until $($sandbox.Expires.ToLocalTime().ToString('yyyy-MM-dd'))") }
    $lines.Add('')
    $lines.Add($verdict.Summary)
    if ($notice) { $lines.Add($notice) }
    $lines.Add('')
    foreach ($severity in Get-HLSeverityOrder) {
        $label = Get-HLSeverityLabel -Severity $severity
        foreach ($finding in @($cleanFindings | Where-Object { $_.Severity -eq $severity })) {
            $lines.Add(('[{0}] {1}' -f $label, $finding.Title))
            if ($finding.Detail) { $lines.Add("    $($finding.Detail)") }
            foreach ($fact in @(Get-HLAboutLine -Finding $finding)) { $lines.Add("    $($fact.Label): $($fact.Text)") }
            if ($severity -eq 'Accepted') {
                $lines.Add("    Accepted $($finding.AcceptedOn): $($finding.AcceptedReason)")
            }
            elseif ($finding.Advice) { $lines.Add("    What to do: $($finding.Advice)") }
            if ($severity -eq 'Overridden') { $lines.Add("    $(Get-HLOverrideLine -Finding $finding)") }
        }
    }
    $lines | Set-Content -LiteralPath $textPath -Encoding UTF8

    [pscustomobject]@{
        Verdict  = $verdict.Verdict
        Summary  = $verdict.Summary
        JsonPath = $jsonPath
        TextPath = $textPath
    }
}

function Test-HLNestedRun {
    <#
    .SYNOPSIS
        $true while scan-system is running another HaltLaunch command on its own behalf.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $flag = Get-Variable -Name HLNestedRun -Scope Script -ErrorAction SilentlyContinue
    return ($null -ne $flag -and [bool]$flag.Value)
}
