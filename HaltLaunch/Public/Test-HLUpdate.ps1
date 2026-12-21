function Test-HLUpdate {
    <#
    .SYNOPSIS
        Asks GitHub whether a newer HaltLaunch has been released, and only tells.
    .DESCRIPTION
        Read-only. Asks api.github.com for the latest release of the project named in
        Data\update.json and compares its version with this copy. Nothing is downloaded,
        installed or opened, and nothing about you or this PC is sent.

        The answer has Status (UpToDate, NewerAvailable, CouldNotCheck or NotChecked),
        Installed, Latest, Published, ZipName, Url and a Message in plain words. It is
        remembered in the data folder so the app can show it without going online again.
    .PARAMETER IfDue
        The automatic check: asks GitHub only when the UpdateCheck setting is on and the
        last check is more than 24 hours old. Otherwise it answers from what it remembers.
    .EXAMPLE
        check-update
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [switch]$IfDue,

        [datetime]$Now = (Get-Date)
    )

    $installed = Get-HLInstalledVersion
    $nowUtc = $Now.ToUniversalTime()

    if ($IfDue) {
        if (-not [bool](Get-HLSetting -Name UpdateCheck)) {
            return New-HLUpdateResult -Installed $installed -SwitchedOff
        }
        $state = Read-HLUpdateState
        if ($null -ne $state) {
            $age = ($nowUtc - $state.Checked).TotalHours
            if ($age -ge 0 -and $age -lt 24) {
                # A known release is still the answer; a problem last time is only told when nothing is known.
                $problem = if ($state.Tag) { '' } else { $state.Problem }
                return New-HLUpdateResult -Installed $installed -Tag $state.Tag -Published $state.Published -ZipName $state.ZipName `
                    -Problem $problem -Checked $state.Checked -FromMemory
            }
        }
    }

    $tag = ''
    $published = ''
    $zip = ''
    $problem = ''
    try {
        $release = Invoke-HLRestMethod -Uri (Get-HLUpdateSource).ApiUrl -Headers @{ Accept = 'application/vnd.github+json' } -TimeoutSec 15 -NotFoundAsNull
        if ($null -eq $release) { $problem = 'no-release' }
        else {
            $tag = [string]($release | Select-Object -ExpandProperty tag_name -ErrorAction SilentlyContinue)
            if ($null -eq (ConvertTo-HLReleaseVersion -Tag $tag)) {
                $tag = ''
                $problem = 'bad-tag'
            }
            else {
                try {
                    $stamp = $release | Select-Object -ExpandProperty published_at -ErrorAction SilentlyContinue
                    if ($null -ne $stamp) { $published = (ConvertTo-HLUtcDateTime -Value $stamp).ToString('yyyy-MM-dd') }
                }
                catch { Write-Verbose "The release date could not be read: $($_.Exception.Message)" }
                foreach ($asset in @($release | Select-Object -ExpandProperty assets -ErrorAction SilentlyContinue)) {
                    $name = [string]($asset | Select-Object -ExpandProperty name -ErrorAction SilentlyContinue)
                    if ($name -cmatch $script:UpdateZipPattern) { $zip = $name; break }
                }
            }
        }
    }
    catch {
        Write-Verbose "The update check failed: $($_.Exception.Message)"
        $problem = 'unreachable'
    }

    if ($problem) {
        # Keep what an earlier check found: one failed try must not forget a known release.
        $before = Read-HLUpdateState
        if ($null -ne $before -and $before.Tag) {
            Save-HLUpdateState -Checked $nowUtc -Tag $before.Tag -Published $before.Published -ZipName $before.ZipName -Problem $problem
        }
        else { Save-HLUpdateState -Checked $nowUtc -Problem $problem }
    }
    else { Save-HLUpdateState -Checked $nowUtc -Tag $tag -Published $published -ZipName $zip }

    New-HLUpdateResult -Installed $installed -Tag $tag -Published $published -ZipName $zip -Problem $problem -Checked $nowUtc
}
