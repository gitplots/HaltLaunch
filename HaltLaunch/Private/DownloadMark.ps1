# The mark a system leaves on a file that came from the internet, read the same way everywhere.
# Windows keeps it in the file's Zone.Identifier stream, macOS in the quarantine attribute, and on
# Linux the program that downloaded the file may write the address into an extended attribute.
# The answer always has the shape of the Windows one, so one function can judge it.

function Get-HLDownloadMark {
    <#
    .SYNOPSIS
        Reads the download mark of a file. Read is $false when the mark could not be looked at at all.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $mark = [pscustomobject]@{ Read = $true; Lines = @(); MarkedBy = 'Windows'; Reason = '' }
    if (Test-HLWindows) {
        $mark.Lines = @(Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue)
        return $mark
    }

    $lines = New-Object System.Collections.Generic.List[string]
    try {
        if (Test-HLMacOS) {
            $mark.MarkedBy = 'macOS'
            $quarantine = Invoke-HLNative -FilePath 'xattr' -ArgumentList @('-p', 'com.apple.quarantine', $Path) -TimeoutSeconds 10
            if ($quarantine.ExitCode -ne 0) { return $mark }
            $lines.Add('[ZoneTransfer]')
            $lines.Add('ZoneId=3')
            $where = Invoke-HLNative -FilePath 'mdls' -ArgumentList @('-raw', '-name', 'kMDItemWhereFroms', $Path) -TimeoutSeconds 10
            if ($where.ExitCode -eq 0) {
                $addresses = @([regex]::Matches([string]$where.StdOut, '"([^"\r\n]{1,2000})"') | ForEach-Object { $_.Groups[1].Value })
                if ($addresses.Count -ge 1) { $lines.Add("HostUrl=$($addresses[0])") }
                if ($addresses.Count -ge 2) { $lines.Add("ReferrerUrl=$($addresses[1])") }
            }
        }
        else {
            $mark.MarkedBy = 'The program that downloaded it'
            foreach ($pair in @(@('user.xdg.origin.url', 'HostUrl'), @('user.xdg.referrer.url', 'ReferrerUrl'))) {
                $answer = Invoke-HLNative -FilePath 'getfattr' -ArgumentList @('--only-values', '--absolute-names', '-n', $pair[0], '--', $Path) -TimeoutSeconds 10
                if ($answer.ExitCode -ne 0) { continue }
                $value = @(([string]$answer.StdOut) -split "`r?`n")[0].Trim()
                if ($value.Length -gt 2000) { $value = $value.Substring(0, 2000) }
                if ($value) { $lines.Add("$($pair[1])=$value") }
            }
            if ($lines.Count -gt 0) {
                $lines.Insert(0, 'ZoneId=3')
                $lines.Insert(0, '[ZoneTransfer]')
            }
        }
    }
    catch {
        $mark.Read = $false
        $mark.Reason = if (Test-HLMacOS) { "macOS's own tools (xattr, mdls) could not be started." }
        else { "The program 'getfattr' is not installed (on most systems it is in the package 'attr')." }
        return $mark
    }
    $mark.Lines = @($lines)
    return $mark
}
