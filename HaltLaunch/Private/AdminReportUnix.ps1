Set-StrictMode -Version Latest

# Linux and macOS: reading the report the admin audit leaves (setup/system/
# Write-HaltLaunchUnixAdminAudit.ps1, run as root by you or by a weekly timer). It holds what a
# normal account cannot see: other accounts' cron tables, and the system log for a short list of
# programs. HaltLaunch only reads this file; it never runs the audit itself.

function Get-HLUnixAdminReport {
    <#
    .SYNOPSIS
        The admin audit's report as an object: Collected and From (local time), CronJobs,
        LogRead, LogLimited and Records (When, Program, Message). $null when there is no
        usable file.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $path = Get-HLAdminAuditPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    try {
        $file = ConvertFrom-HLJson -InputObject (Get-Content -LiteralPath $path -Raw -ErrorAction Stop)
        $collected = [string](Get-HLJsonValue $file 'collected')
        if (-not $collected) { return $null }
        $style = [System.Globalization.DateTimeStyles]::RoundtripKind
        $culture = [System.Globalization.CultureInfo]::InvariantCulture
        $records = New-Object System.Collections.Generic.List[object]
        foreach ($e in @(Get-HLJsonValue $file 'events')) {
            if ($null -eq $e) { continue }
            $records.Add([pscustomobject]@{
                    When    = [datetime]::Parse([string](Get-HLJsonValue $e 'when'), $culture, $style).ToLocalTime()
                    Program = [string](Get-HLJsonValue $e 'program')
                    Message = [string](Get-HLJsonValue $e 'message')
                })
        }
        $jobs = New-Object System.Collections.Generic.List[object]
        foreach ($j in @(Get-HLJsonValue $file 'cronJobs')) {
            if ($null -eq $j) { continue }
            $jobs.Add([pscustomobject]@{
                    Account  = [string](Get-HLJsonValue $j 'account')
                    File     = [string](Get-HLJsonValue $j 'file')
                    Schedule = [string](Get-HLJsonValue $j 'schedule')
                    Command  = [string](Get-HLJsonValue $j 'command')
                })
        }
        [pscustomobject]@{
            Collected  = [datetime]::Parse($collected, $culture, $style).ToLocalTime()
            From       = [datetime]::Parse([string](Get-HLJsonValue $file 'from'), $culture, $style).ToLocalTime()
            CronJobs   = @($jobs.ToArray())
            LogRead    = ([string](Get-HLJsonValue $file 'logRead') -eq 'True')
            LogLimited = ([string](Get-HLJsonValue $file 'logLimited') -eq 'True')
            Records    = @($records.ToArray())
        }
    }
    catch {
        Write-Verbose "Could not read ${path}: $($_.Exception.Message)"
        return $null
    }
}

function Get-HLUnixAdminCronRow {
    <#
    .SYNOPSIS
        Other accounts' cron jobs from the admin report, as rows like the other scheduled jobs
        (Key, Name, Command, Start, Account), each marked FromAdminList. The signed-in
        account's own jobs are left out: those are read directly.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [object]$Report,
        [string]$Self = [Environment]::UserName
    )

    $seen = @{}
    foreach ($job in @($Report.CronJobs)) {
        if ($job.Account -eq $Self) { continue }
        $executable = Get-HLCommandExecutable -Command $job.Command
        $key = "$($job.File)|$executable"
        if ($seen.ContainsKey($key)) { $seen[$key]++; $key = "$key|$($seen[$key])" } else { $seen[$key] = 1 }
        [pscustomobject]@{
            Key = $key; Name = @($executable -split '/')[-1]; Command = $job.Command; Start = $job.Schedule; Account = $job.Account; FromAdminList = $true
        }
    }
}

function Get-HLUnixAdminAuditCommand {
    <#
    .SYNOPSIS
        The one line a person types to run the admin audit once. Nothing is run.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $script = Join-Path -Path (Join-Path -Path (Split-Path -Parent $script:ModuleRoot) -ChildPath 'setup') -ChildPath 'Register-HaltLaunchAdminAudit.ps1'
    "sudo pwsh -NoProfile -File '$($script.Replace("'", "''"))'"
}
