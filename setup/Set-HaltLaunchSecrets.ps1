#Requires -Version 5.1
<#
.SYNOPSIS
    Stores HaltLaunch's secrets for your Windows account only. Run as your NORMAL user.

.DESCRIPTION
    You type each secret at a hidden prompt (nothing is echoed, nothing goes into command
    history). Each one is encrypted with Windows DPAPI and saved under
    %LOCALAPPDATA%\HaltLaunch\secrets. Only your Windows account on this PC can decrypt it.

    Never pass a secret as a parameter, and never paste one into a chat.

    Secrets:
      VirusTotalApiKey  - for check-installer hash lookups (lookup only; files are never uploaded).
                          Get one free: sign in at https://www.virustotal.com , click your
                          name (top right) > API key.
      GmailAppPassword  - lets HaltLaunch email you on red findings.
                          1. Turn on 2-Step Verification: https://myaccount.google.com/security
                          2. Create an app password: https://myaccount.google.com/apppasswords
                             (name it "HaltLaunch"). Google shows 16 letters once.
                          3. Type or paste those 16 letters at the hidden prompt here.
                          An app password can only send/read mail; it cannot change your
                          account, and you can revoke it on that same page at any time.
      SocketApiKey      - optional, for Socket.dev scores in check-repo.

    Also asks for two addresses (not secrets; saved in %LOCALAPPDATA%\HaltLaunch\config.json):
      AlertSender     - the Gmail account alerts are sent FROM. The app password above must
                        have been created in THIS account.
      AlertRecipient  - where alerts are delivered TO (your main address). It can be any
                        address; no password for it is needed or stored.
    Then check it with:  Send-HLTestAlert   (sends one test email)

.PARAMETER Name
    Only handle these secrets.

.PARAMETER Remove
    Delete the named stored secrets instead of setting them.

.PARAMETER Status
    Only show which secrets are stored. Changes nothing.

.EXAMPLE
    .\setup\Set-HaltLaunchSecrets.ps1 -Status

.EXAMPLE
    .\setup\Set-HaltLaunchSecrets.ps1

.EXAMPLE
    .\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword -Remove
#>
[CmdletBinding()]
param(
    [ValidateSet('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')]
    [string[]]$Name = @('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey'),

    [switch]$Remove,

    [switch]$Status
)

Set-StrictMode -Version Latest

# An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
$elevated = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
if ($elevated) {
    throw 'This is an elevated (admin) window. Close it and run this script as your normal user, or the secrets will not be readable by HaltLaunch.'
}

$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'HaltLaunch\HaltLaunch.psd1') -Force
$module = Get-Module HaltLaunch

# The mail server the alert password is for (the MailServer setting; smtp.gmail.com by default).
$mailServer = & $module { [string](Get-HLSetting -Name MailServer) }
$isGmail = ($mailServer -ieq 'smtp.gmail.com')

$about = @{
    VirusTotalApiKey = 'VirusTotal API key (64 letters/digits)'
    GmailAppPassword = $(if ($isGmail) { 'Gmail app password (16 letters; spaces are ignored)' } else { 'mail password for the account (stored exactly as typed)' }) + " on $mailServer (the MailServer setting)"
    SocketApiKey     = 'Socket.dev API key (optional)'
}

function Show-SecretStatus {
    foreach ($secret in @('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')) {
        $stored = & $module { param($n) Test-HLSecret -Name $n } $secret
        Write-Output ('  {0,-17} {1}' -f $secret, $(if ($stored) { 'stored' } else { 'not set' }))
    }
    $config = & $module { Get-HLConfig }
    foreach ($setting in @('AlertSender', 'AlertRecipient')) {
        $address = $config | Select-Object -ExpandProperty $setting -ErrorAction SilentlyContinue
        Write-Output ('  {0,-17} {1}' -f $setting, $(if ($address) { $address } else { 'not set' }))
    }
}

if (& $module { Test-HLWindows }) { Write-Output 'HaltLaunch secrets (encrypted for your Windows account only)' }
else { Write-Output 'HaltLaunch secrets (locked with a key that is kept in your password store)' }
Show-SecretStatus
if ($Status) { return }
Write-Output ''

if ($Remove) {
    foreach ($secret in $Name) {
        # The braces matter: PowerShell 7 reads "$secret?" as a variable named "secret?".
        $answer = Read-Host "Delete the stored ${secret}? (y/N)"
        if ($answer -match '^(y|yes)$') {
            & $module { param($n) Remove-HLSecret -Name $n -Confirm:$false } $secret
            Write-Output "  $secret deleted."
        }
    }
    return
}

foreach ($secret in $Name) {
    $stored = & $module { param($n) Test-HLSecret -Name $n } $secret
    $question = if ($stored) { "$secret is already stored. Replace it? (y/N)" } else { "Set $secret now? (y/N)" }
    $answer = Read-Host $question
    if ($answer -notmatch '^(y|yes)$') {
        Write-Output "  $secret left as it is."
        continue
    }

    $value = Read-Host -AsSecureString "Enter the $($about[$secret]) - input is hidden"
    if ($null -eq $value -or $value.Length -eq 0) {
        Write-Warning "  Nothing entered; $secret left as it is."
        continue
    }

    if ($secret -eq 'GmailAppPassword') {
        # Google shows app passwords as "abcd efgh ijkl mnop"; the spaces are dropped for Gmail only.
        # For any other mail server the password is stored exactly as typed.
        $value = & $module { param($v, $server) ConvertTo-HLMailPasswordValue -Value $v -Server $server } $value $mailServer
        if ($isGmail -and $value.Length -ne 16) {
            Write-Warning "  That has $($value.Length) characters; Gmail app passwords have 16. Storing it anyway - re-run this script if alerts fail."
        }
    }
    elseif ($secret -eq 'VirusTotalApiKey' -and $value.Length -ne 64) {
        Write-Warning "  That has $($value.Length) characters; VirusTotal keys have 64. Storing it anyway - re-run this script if lookups fail."
    }

    & $module { param($n, $v) Set-HLSecret -Name $n -Value $v -Confirm:$false } $secret $value
    Write-Output "  $secret stored."
}

if ($Name -contains 'GmailAppPassword') {
    $settings = [ordered]@{
        AlertSender    = 'Alert SENDER: the Gmail account that the app password belongs to'
        AlertRecipient = 'Alert RECIPIENT: where alerts are delivered (your main address)'
    }
    foreach ($setting in $settings.Keys) {
        $config = & $module { Get-HLConfig }
        $current = $config | Select-Object -ExpandProperty $setting -ErrorAction SilentlyContinue
        $prompt = if ($current) { "$($settings[$setting]) [$current] (Enter keeps it)" } else { "$($settings[$setting]) (Enter to skip)" }
        $address = (Read-Host $prompt).Trim()
        if (-not $address) { continue }
        if ($address -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') {
            Write-Warning "  That does not look like an email address; $setting not saved."
            continue
        }
        if ($isGmail -and $setting -eq 'AlertSender' -and $address -notmatch '@(gmail|googlemail)\.com$') {
            Write-Warning "  That is not a gmail.com address. Alerts go out through $mailServer, so this only works for a Google account (Google Workspace addresses are fine)."
        }
        & $module { param($n, $v) Set-HLConfigValue -Name $n -Value $v -Confirm:$false } $setting $address
        Write-Output "  $setting saved."
    }
    Write-Output '  To check it: Import-Module .\HaltLaunch\HaltLaunch.psd1 -Force; Send-HLTestAlert'
}

Write-Output ''
Write-Output 'Now stored:'
Show-SecretStatus
