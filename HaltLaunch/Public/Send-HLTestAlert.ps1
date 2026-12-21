function Send-HLTestAlert {
    <#
    .SYNOPSIS
        Sends ONE test email, to prove that alerts can reach you.
    .DESCRIPTION
        The email goes from the alert account (AlertSender, signed in with the stored Gmail
        app password) to your main address (AlertRecipient) through the mail server in the
        MailServer and MailPort settings (smtp.gmail.com:587 by default) with TLS. It contains only the PC name and the time. Nothing else is sent.

        Set the two addresses and the app password first: .\setup\Set-HaltLaunchSecrets.ps1
    .PARAMETER PassThru
        Return the result object (Sent, Sender, Recipient, Problem) as well as printing it.
    .EXAMPLE
        Send-HLTestAlert
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [switch]$PassThru
    )

    $now = Get-Date
    $subject = "HaltLaunch test alert from $(Get-HLComputerName)"
    $body = @(
        'This is a test. Nothing is wrong.'
        ''
        "HaltLaunch on $(Get-HLComputerName) sent this at $($now.ToString('yyyy-MM-dd HH:mm')) because Send-HLTestAlert was run."
        'Real alerts are sent only for red findings.'
    ) -join "`r`n"

    $result = Send-HLAlert -Subject $subject -Body $body

    if ($result.Sent) {
        Write-Information "Test email sent. From: $($result.Sender)  To: $($result.Recipient)" -InformationAction Continue
        Write-Information 'Check that inbox (and its spam folder). If it is not there within a few minutes, look in the Sent folder of the sender account.' -InformationAction Continue
    }
    else {
        Write-Warning "No test email was sent. $($result.Problem)"
    }

    if ($PassThru) { $result }
}
