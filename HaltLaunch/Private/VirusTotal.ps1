# The VirusTotal lookup of the Online lookups add-on, and nothing else: this is the only file
# that talks to VirusTotal, so the lookup can be switched off or replaced here without touching
# any check. It asks about a file's SHA-256 only; a file is never sent anywhere.
#
# Free use only: a free VirusTotal key is for a person's own use. VirusTotal's terms do not allow
# it in a commercial product or service, or in a business's own workflows. The catalog says so
# (freeUseOnly in Data\addons.json), and the Set up screen and the add-on's page show it.

function Get-HLVirusTotalFinding {
    <#
    .SYNOPSIS
        Asks VirusTotal what it knows about a SHA-256 hash. Hash lookup only; never uploads.
    .DESCRIPTION
        Free API limits: 4 lookups a minute (calls are spaced 15 seconds apart) and 500 a day.
        "Not found" is caution, not clean: nobody has ever shown this exact file to VirusTotal.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Fa-f0-9]{64}$')]
        [string]$Sha256,

        [datetime]$Now = (Get-Date)
    )

    $source = 'VirusTotal'
    $hash = $Sha256.ToLowerInvariant()
    if ($hash -eq (Get-HLEmptyFileHash)) {
        # The hash of a 0-byte file says nothing about any program: never spend a lookup on it.
        return New-HLFinding -Severity Info -Source $source -Id 'virustotal-empty-file' -Title 'The known-malware lookup was skipped: the file is empty' `
            -Detail 'Every empty file has the same fingerprint (SHA-256), so a lookup would say nothing.'
    }
    $key = Get-HLSecret -Name VirusTotalApiKey
    if ($null -eq $key) {
        New-HLFinding -Severity Amber -Source $source -Id 'virustotal-not-checked' -Title 'The known-malware lookup was not done: no VirusTotal key is stored' `
            -Detail 'So this file has NOT been checked against antivirus engines.' `
            -Advice (Get-HLAddonAdvice -Id 'online-lookups') | Set-HLAddonNeed -Addon 'online-lookups'
        return
    }

    try {
        $headers = @{ 'x-apikey' = (ConvertFrom-HLSecureString -Value $key) }
        $answer = Invoke-HLRestMethod -Uri "https://www.virustotal.com/api/v3/files/$hash" -Headers $headers `
            -ThrottleKey 'virustotal' -MinIntervalSeconds 15 -NotFoundAsNull
    }
    catch {
        $message = $_.Exception.Message
        $hint = ''
        if ($message -match '401|403') { $hint = ' VirusTotal refused the stored key; store it again with .\setup\Set-HaltLaunchSecrets.ps1 -Name VirusTotalApiKey.' }
        elseif ($message -match '429') { $hint = ' The free limit (4 a minute, 500 a day) is used up; try again later.' }
        # No id: a lookup that failed is a gap, while "no key stored" keeps its id and stays amber.
        New-HLFinding -Severity Gap -Source $source -Title 'The VirusTotal lookup failed, so the file was NOT checked' `
            -Detail "$message$hint" -Advice 'Run check-installer again before you run the file.'
        return
    }

    if ($null -eq $answer) {
        New-HLFinding -Severity Amber -Source $source -Id 'virustotal-unknown' -Title 'VirusTotal has never seen this file' `
            -Detail 'That is not the same as clean. Popular installers are almost always known; an unknown one is brand new, rare, or made just for you.' `
            -Advice 'Do not upload it. Check you have the official download, wait a few days if it is a new release, or try it in Windows Sandbox first.'
        return
    }

    $attributes = Get-HLJsonValue (Get-HLJsonValue $answer 'data') 'attributes'
    $stats = Get-HLJsonValue $attributes 'last_analysis_stats'
    if ($null -eq $stats) {
        New-HLFinding -Severity Amber -Source $source -Id 'virustotal-not-checked' -Title 'VirusTotal''s answer had no scan results in it' `
            -Detail 'The file is known but there is nothing to judge it by.'
        return
    }

    $malicious = [int](Get-HLJsonValue $stats 'malicious')
    $suspicious = [int](Get-HLJsonValue $stats 'suspicious')
    $total = 0
    foreach ($name in @('malicious', 'suspicious', 'undetected', 'harmless')) { $total += [int](Get-HLJsonValue $stats $name) }

    $epoch = [datetime]::SpecifyKind((Get-Date '1970-01-01T00:00:00'), 'Utc')
    $firstSeen = $null
    $firstText = 'unknown'
    $first = Get-HLJsonValue $attributes 'first_submission_date'
    if ($null -ne $first) {
        $firstSeen = $epoch.AddSeconds([double]$first)
        $firstText = $firstSeen.ToString('yyyy-MM-dd')
    }
    $lastText = 'unknown'
    $last = Get-HLJsonValue $attributes 'last_analysis_date'
    if ($null -ne $last) { $lastText = $epoch.AddSeconds([double]$last).ToString('yyyy-MM-dd') }

    $detail = "Detections: $malicious malicious, $suspicious suspicious, out of $total engines. First seen $firstText, last scanned $lastText."
    $link = "Details: https://www.virustotal.com/gui/file/$hash"

    if ($malicious -ge 3) {
        New-HLFinding -Severity Red -Source $source -Id 'virustotal-detections' -Title "VirusTotal: $malicious of $total antivirus engines call this file malicious" `
            -Detail $detail -Advice "Do not run it. $link" |
            Set-HLKnownMalware
    }
    elseif ($malicious -gt 0 -or $suspicious -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Id 'virustotal-detections' -Title "VirusTotal: $($malicious + $suspicious) of $total engines flag this file" `
            -Detail "$detail One or two flags are often false alarms, but not always." -Advice "Look at which engines and why. $link"
    }
    elseif ($null -ne $firstSeen -and ($Now.ToUniversalTime() - $firstSeen).TotalHours -lt 48) {
        New-HLFinding -Severity Amber -Source $source -Id 'virustotal-new' -Title "VirusTotal: no detections, but it first saw this file under 48 hours ago ($firstText)" `
            -Detail "$detail Antivirus engines often need a day or two to recognise something new." -Advice 'Wait two days and check again, or try it in Windows Sandbox first.'
    }
    else {
        New-HLFinding -Severity Green -Source $source -Id 'virustotal-clean' -Title "VirusTotal: 0 of $total engines flag this file (first seen $firstText)" -Detail $detail
    }
}
