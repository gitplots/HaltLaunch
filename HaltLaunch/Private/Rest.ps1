function Invoke-HLRestMethod {
    <#
    .SYNOPSIS
        GET a JSON API over TLS 1.2+. Lookup only: this function never uploads a body.
    .PARAMETER ThrottleKey
        Name of a rate-limit bucket. With -MinIntervalSeconds, calls sharing the key are
        spaced out (used for the VirusTotal free limit).
    .PARAMETER NotFoundAsNull
        Return $null on HTTP 404 instead of throwing.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^https://')]
        [string]$Uri,

        [hashtable]$Headers = @{},

        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 30,

        [string]$ThrottleKey = '',

        [ValidateRange(0, 3600)]
        [double]$MinIntervalSeconds = 0,

        [switch]$NotFoundAsNull
    )

    if ($ThrottleKey -and $MinIntervalSeconds -gt 0) {
        if ($script:ThrottleState.ContainsKey($ThrottleKey)) {
            $wait = $MinIntervalSeconds - ((Get-Date) - $script:ThrottleState[$ThrottleKey]).TotalSeconds
            if ($wait -gt 0) {
                Write-Verbose ("Rate limit for {0}: waiting {1:N0}s" -f $ThrottleKey, $wait)
                Start-Sleep -Milliseconds ([int]($wait * 1000))
            }
        }
        $script:ThrottleState[$ThrottleKey] = Get-Date
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    try {
        Invoke-RestMethod -Uri $Uri -Method Get -Headers $Headers -TimeoutSec $TimeoutSec -UseBasicParsing -UserAgent 'HaltLaunch'
    }
    catch {
        $status = 0
        $response = $_.Exception | Select-Object -ExpandProperty Response -ErrorAction SilentlyContinue
        if ($null -ne $response) {
            $status = [int]$response.StatusCode
        }
        if ($NotFoundAsNull -and $status -eq 404) {
            return $null
        }
        throw
    }
}
