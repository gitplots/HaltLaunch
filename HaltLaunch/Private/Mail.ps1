# Email alerts through Gmail.
#   Sender    = the alert Gmail account. The stored app password belongs to it.
#   Recipient = where alerts are delivered (the user's main address). No password involved.
# Both addresses are plain settings in config.json; only the app password is a secret.

function Get-HLAlertSetting {
    <#
    .SYNOPSIS
        Who alerts are sent from and to, whether the app password is stored, and what is
        still missing. Never returns the password.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $config = Get-HLConfig
    $from = [string]($config | Select-Object -ExpandProperty AlertSender -ErrorAction SilentlyContinue)
    $to = [string]($config | Select-Object -ExpandProperty AlertRecipient -ErrorAction SilentlyContinue)
    $hasPassword = Test-HLSecret -Name GmailAppPassword
    $server = [string](Get-HLSetting -Name MailServer)
    # The stored password was entered for one mail server; it is only sent to that server.
    $serverMatches = $true
    if ($hasPassword) {
        $bound = Get-HLSecretServer -Name GmailAppPassword
        $serverMatches = (-not [string]::IsNullOrEmpty($bound)) -and ($bound -ieq $server)
    }

    $missing = @()
    if (-not $from) { $missing += 'AlertSender (the Gmail account alerts are sent from)' }
    if (-not $to) { $missing += 'AlertRecipient (the address alerts are delivered to)' }
    if (-not $hasPassword) { $missing += "GmailAppPassword (the sender account's app password)" }

    [pscustomobject]@{
        Sender      = $from
        Recipient   = $to
        HasPassword = [bool]$hasPassword
        Server      = $server
        Port        = [int](Get-HLSetting -Name MailPort)
        ServerMatches = [bool]$serverMatches
        Missing     = $missing
    }
}

function Send-HLMailMessage {
    <#
    .SYNOPSIS
        Sends one plain-text email through the MailServer and MailPort settings
        (smtp.gmail.com, port 587 by default), with TLS. The only place HaltLaunch talks to
        a mail server.
    #>
    [CmdletBinding()]
    param(
        [string]$Server = [string](Get-HLSetting -Name MailServer),
        [int]$Port = [int](Get-HLSetting -Name MailPort),
        [Parameter(Mandatory = $true)] [string]$From,
        [Parameter(Mandatory = $true)] [string]$To,
        [Parameter(Mandatory = $true)] [string]$Subject,
        [Parameter(Mandatory = $true)] [string]$Body,
        [Parameter(Mandatory = $true)] [pscredential]$Credential
    )

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $message = New-Object System.Net.Mail.MailMessage($From, $To, $Subject, $Body)
    $client = New-Object System.Net.Mail.SmtpClient($Server, $Port)
    try {
        $client.EnableSsl = $true
        $client.Timeout = 30000
        $client.Credentials = $Credential.GetNetworkCredential()
        $client.Send($message)
    }
    finally {
        $message.Dispose()
        $client.Dispose()
    }
}

function Send-HLAlert {
    <#
    .SYNOPSIS
        Sends an alert email from the alert account to the recipient. Returns what happened;
        does not throw, so a mail problem never stops a scan.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Subject,
        [Parameter(Mandatory = $true)] [string]$Body
    )

    $setting = Get-HLAlertSetting
    $result = [pscustomobject]@{ Sent = $false; Sender = $setting.Sender; Recipient = $setting.Recipient; Problem = ''; Findings = @() }
    if (-not $setting.ServerMatches) {
        $result.Findings = @(New-HLFinding -Severity Amber -Source 'Settings' `
                -Title "The stored mail password was not entered for the mail server now set ($(ConvertTo-HLSafeText -Text $setting.Server -MaxLength 80 -SingleLine))" `
                -Detail 'MailServer was changed after the mail password was stored, or the record of which server it belongs to cannot be read. HaltLaunch will not send that password to a different server, so no alert email is sent.' `
                -Advice ('Enter the mail password again for the server now set. ' + (Get-HLAddonAdvice -Id 'email-alerts')))
    }

    if (@($setting.Missing).Count -gt 0) {
        $result.Problem = "Not set yet: $($setting.Missing -join '; '). Run .\setup\Set-HaltLaunchSecrets.ps1"
        return $result
    }
    if (-not $setting.ServerMatches) {
        $result.Problem = 'The stored mail password was not entered for the mail server now set (MailServer), so it was not used. Enter the password again: .\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword'
        return $result
    }
    $password = Get-HLSecret -Name GmailAppPassword
    if ($null -eq $password) {
        $result.Problem = 'The stored Gmail app password could not be read by this Windows account. Run .\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword'
        return $result
    }

    try {
        $credential = New-Object System.Management.Automation.PSCredential($setting.Sender, $password)
        Send-HLMailMessage -Server $setting.Server -Port $setting.Port -From $setting.Sender -To $setting.Recipient -Subject $Subject -Body $Body -Credential $credential
        $result.Sent = $true
    }
    catch {
        $text = $_.Exception.Message
        if ($_.Exception.InnerException) { $text = "$text $($_.Exception.InnerException.Message)" }
        if ($text -match '5\.7\.\d|Authentication|Username and Password|not accepted') {
            if ($setting.Server -ieq 'smtp.gmail.com') {
                $text = "Gmail refused the sign-in for $($setting.Sender). The app password must have been created in that same account (with 2-Step Verification on), and AlertSender must be that account's address. Details: $text"
            }
            else {
                $text = "The mail server $($setting.Server) refused the sign-in for $($setting.Sender). The password must belong to that account, and AlertSender must be that account's address. Details: $text"
            }
        }
        $result.Problem = $text
    }
    $result
}
