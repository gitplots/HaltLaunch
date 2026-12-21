BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests are about what is stored and when, not about the system's password store. On Linux
    # and macOS a made-up key stands in for the one HaltLaunch keeps there, for the test only;
    # tests\SecretStore.Tests.ps1 covers the password store itself, and the refusal without one.
    Mock -ModuleName HaltLaunch Test-HLSecretStore { $true }
    Mock -ModuleName HaltLaunch Get-HLStoreKey { , ([byte[]](1..32)) }
    $script:DataRoot = Join-Path $TestDrive 'data'
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:DataRoot }
    # No test may reach a real mail server.
    Mock -ModuleName HaltLaunch Send-HLMailMessage { }

    $script:FakePassword = 'abcdefghijklmnop'

    function Set-TestMailServer {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; writes to TestDrive only.')]
        param([string]$Server)
        [IO.File]::WriteAllText($script:SettingFile, ('{ "MailServer": "' + $Server + '" }'))
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }

    function Set-TestAlertSetup {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper; writes to TestDrive only.')]
        param([string]$From, [string]$To, [switch]$Password)

        if (Test-Path -LiteralPath $script:DataRoot) { Remove-Item -LiteralPath $script:DataRoot -Recurse -Force }
        $secure = New-Object securestring
        foreach ($char in $script:FakePassword.ToCharArray()) { $secure.AppendChar($char) }
        InModuleScope HaltLaunch -Parameters @{ FromAddress = $From; ToAddress = $To; Password = [bool]$Password; Secure = $secure } {
            if ($FromAddress) { Set-HLConfigValue -Name AlertSender -Value $FromAddress -Confirm:$false }
            if ($ToAddress) { Set-HLConfigValue -Name AlertRecipient -Value $ToAddress -Confirm:$false }
            if ($Password) { Set-HLSecret -Name GmailAppPassword -Value $Secure -Confirm:$false }
        }
    }
}

Describe 'Get-HLAlertSetting' {
    It 'lists everything as missing on a fresh PC' {
        Set-TestAlertSetup
        $s = InModuleScope HaltLaunch { Get-HLAlertSetting }
        $s.Sender | Should -BeNullOrEmpty
        $s.Recipient | Should -BeNullOrEmpty
        $s.HasPassword | Should -BeFalse
        @($s.Missing).Count | Should -Be 3
    }

    It 'keeps sender and recipient apart and never returns the password' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        $s = InModuleScope HaltLaunch { Get-HLAlertSetting }
        $s.Sender | Should -Be 'alerts@example.com'
        $s.Recipient | Should -Be 'me@example.com'
        $s.HasPassword | Should -BeTrue
        @($s.Missing).Count | Should -Be 0
        ($s | ConvertTo-Json) | Should -Not -Match $script:FakePassword
    }
}

Describe 'Send-HLAlert' {
    It 'sends from the sender to the recipient, signing in as the sender' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeTrue
        $r.Problem | Should -BeNullOrEmpty
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 1 -Exactly -ParameterFilter {
            $From -eq 'alerts@example.com' -and $To -eq 'me@example.com' -and $Subject -eq 'S' -and $Body -eq 'B' -and
            $Credential.UserName -eq 'alerts@example.com' -and $Credential.GetNetworkCredential().Password -eq $script:FakePassword
        }
        ($r | ConvertTo-Json) | Should -Not -Match $script:FakePassword
    }

    It 'sends nothing and says what is missing: <Case>' -ForEach @(
        @{ Case = 'no sender'; From = ''; To = 'me@example.com'; Password = $true; Expect = 'AlertSender' }
        @{ Case = 'no recipient'; From = 'alerts@example.com'; To = ''; Password = $true; Expect = 'AlertRecipient' }
        @{ Case = 'no app password'; From = 'alerts@example.com'; To = 'me@example.com'; Password = $false; Expect = 'GmailAppPassword' }
    ) {
        Set-TestAlertSetup -From $From -To $To -Password:$Password
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeFalse
        $r.Problem | Should -Match $Expect
        $r.Problem | Should -Match 'Set-HaltLaunchSecrets'
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 0
    }

    It 'does not throw when the mail server refuses, and explains a sign-in failure' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        Mock -ModuleName HaltLaunch Send-HLMailMessage { throw 'The SMTP server requires a secure connection or the client was not authenticated. The server response was: 5.7.0 Authentication Required.' }
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeFalse
        $r.Problem | Should -Match 'Gmail refused the sign-in for alerts@example\.com'
        $r.Problem | Should -Not -Match $script:FakePassword
    }

    It 'reports other mail errors as they are' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        Mock -ModuleName HaltLaunch Send-HLMailMessage { throw 'The operation has timed out.' }
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeFalse
        $r.Problem | Should -Be 'The operation has timed out.'
    }
}

Describe 'Mail server setting' {
    BeforeEach {
        $script:SettingFile = Join-Path $TestDrive 'settings.json'
        if (Test-Path -LiteralPath $script:SettingFile) { Remove-Item -LiteralPath $script:SettingFile -Force }
        Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingFile }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }

    It 'sends to smtp.gmail.com port 587 by default' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        $s = InModuleScope HaltLaunch { Get-HLAlertSetting }
        $s.Server | Should -Be 'smtp.gmail.com'
        $s.Port | Should -Be 587
        $s.ServerMatches | Should -BeTrue
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeTrue
        @($r.Findings).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 1 -Exactly -ParameterFilter { $Server -eq 'smtp.gmail.com' -and $Port -eq 587 }
    }

    It 'sends nothing, never reads the password, and says so when the server changed after the password was stored' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        Set-TestMailServer 'mail.example.org'
        Mock -ModuleName HaltLaunch Get-HLSecret { throw 'must not be called' }
        $s = InModuleScope HaltLaunch { Get-HLAlertSetting }
        $s.Server | Should -Be 'mail.example.org'
        $s.ServerMatches | Should -BeFalse
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeFalse
        $r.Problem | Should -Match 'Set-HaltLaunchSecrets'
        $r.Problem | Should -Match 'again'
        @($r.Findings).Count | Should -Be 1
        $r.Findings[0].Severity | Should -Be 'Amber'
        $r.Findings[0].Source | Should -Be 'Settings'
        $r.Findings[0].Id | Should -BeNullOrEmpty
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 0
        Should -Invoke -ModuleName HaltLaunch Get-HLSecret -Times 0
        ($r | ConvertTo-Json -Depth 5) | Should -Not -Match $script:FakePassword
    }

    It 'sends to the new server once the password is stored again' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        Set-TestMailServer 'MAIL.example.org'
        $secure = New-Object securestring
        foreach ($char in $script:FakePassword.ToCharArray()) { $secure.AppendChar($char) }
        InModuleScope HaltLaunch -Parameters @{ Secure = $secure } { param($Secure) Set-HLSecret -Name GmailAppPassword -Value $Secure -Confirm:$false }
        Set-TestMailServer 'mail.example.org'
        (InModuleScope HaltLaunch { Get-HLAlertSetting }).ServerMatches | Should -BeTrue
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 1 -Exactly -ParameterFilter { $Server -eq 'mail.example.org' -and $Port -eq 587 }
    }

    It 'lets a legacy password with no binding work for Gmail but not for another server' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        InModuleScope HaltLaunch { Remove-Item -LiteralPath (Get-HLSecretServerPath -Name GmailAppPassword) -Force }
        (InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }).Sent | Should -BeTrue
        Set-TestMailServer 'mail.example.org'
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeFalse
        @($r.Findings).Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 1 -Exactly
    }

    It 'blocks when the binding cannot be read' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        InModuleScope HaltLaunch { Set-Content -LiteralPath (Get-HLSecretServerPath -Name GmailAppPassword) -Value 'garbage' -Encoding ASCII }
        $r = InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }
        $r.Sent | Should -BeFalse
        $r.Problem | Should -Match 'Set-HaltLaunchSecrets'
        @($r.Findings).Count | Should -Be 1
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 0
    }

    It 'Get-HLSettingFinding says alert emails are OFF when the password was entered for another server, without reading the password' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        Mock -ModuleName HaltLaunch Get-HLSecret { throw 'must not be called' }
        $quiet = @(InModuleScope HaltLaunch { Get-HLSettingFinding } | Where-Object { $_.Title -match 'Alert emails are OFF' })
        $quiet.Count | Should -Be 0
        Set-TestMailServer 'mail.example.org'
        $found = @(InModuleScope HaltLaunch { Get-HLSettingFinding } | Where-Object { $_.Title -match 'Alert emails are OFF' })
        $found.Count | Should -Be 1
        $found[0].Severity | Should -Be 'Amber'
        $found[0].Source | Should -Be 'Settings'
        $found[0].Id | Should -BeNullOrEmpty
        $found[0].Title | Should -Be 'Alert emails are OFF until you enter the mail password again'
        $found[0].Detail | Should -Match 'smtp\.gmail\.com'
        $found[0].Detail | Should -Match 'mail\.example\.org'
        $found[0].Advice | Should -Match '-Addon email-alerts'
        ($found[0] | ConvertTo-Json) | Should -Not -Match $script:FakePassword
        # The binding file changing must not be hidden by the settings cache.
        Set-TestMailServer 'smtp.gmail.com'
        @(InModuleScope HaltLaunch { Get-HLSettingFinding } | Where-Object { $_.Title -match 'Alert emails are OFF' }).Count | Should -Be 0
        Set-TestMailServer 'mail.example.org'
        InModuleScope HaltLaunch { Set-Content -LiteralPath (Get-HLSecretServerPath -Name GmailAppPassword) -Value 'garbage' -Encoding ASCII }
        @(InModuleScope HaltLaunch { Get-HLSettingFinding } | Where-Object { $_.Title -match 'Alert emails are OFF' }).Count | Should -Be 1
    }

    It 'Get-HLSettingFinding says nothing about the mail password when none is stored' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com'
        Set-TestMailServer 'mail.example.org'
        @(InModuleScope HaltLaunch { Get-HLSettingFinding } | Where-Object { $_.Title -match 'Alert emails are OFF' }).Count | Should -Be 0
    }

    It 'uses Gmail wording only for the Gmail server' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        Mock -ModuleName HaltLaunch Send-HLMailMessage { throw 'The server response was: 5.7.0 Authentication Required.' }
        (InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }).Problem | Should -Match 'Gmail refused'
        $secure = New-Object securestring
        foreach ($char in $script:FakePassword.ToCharArray()) { $secure.AppendChar($char) }
        Set-TestMailServer 'mail.example.org'
        InModuleScope HaltLaunch -Parameters @{ Secure = $secure } { param($Secure) Set-HLSecret -Name GmailAppPassword -Value $Secure -Confirm:$false }
        $p = (InModuleScope HaltLaunch { Send-HLAlert -Subject 'S' -Body 'B' }).Problem
        $p | Should -Not -Match 'Gmail'
        $p | Should -Match 'mail\.example\.org refused the sign-in for alerts@example\.com'
        $p | Should -Not -Match $script:FakePassword
    }
}

Describe 'Send-HLTestAlert' {
    It 'is exported' {
        (Get-Command -Module HaltLaunch).Name | Should -Contain 'Send-HLTestAlert'
    }

    It 'sends exactly one test email and says where it went' {
        Set-TestAlertSetup -From 'alerts@example.com' -To 'me@example.com' -Password
        $out = Send-HLTestAlert -PassThru 6>&1
        $r = $out | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }
        $r.Sent | Should -BeTrue
        ($out | Out-String) | Should -Match 'From: alerts@example\.com\s+To: me@example\.com'
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 1 -Exactly -ParameterFilter {
            $Subject -match 'HaltLaunch test alert' -and $Body -match 'This is a test' -and $To -eq 'me@example.com'
        }
    }

    It 'warns and sends nothing when the settings are missing' {
        Set-TestAlertSetup
        $r = Send-HLTestAlert -PassThru -WarningVariable warned -WarningAction SilentlyContinue
        $r.Sent | Should -BeFalse
        ($warned | Out-String) | Should -Match 'No test email was sent'
        Should -Invoke -ModuleName HaltLaunch Send-HLMailMessage -Times 0
    }
}

Describe 'Set-HaltLaunchSecrets.ps1' {
    It 'asks for sender and recipient separately and stores neither as a secret' {
        $text = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\setup\Set-HaltLaunchSecrets.ps1')
        $text | Should -Match 'AlertSender'
        $text | Should -Match 'AlertRecipient'
        $text | Should -Not -Match 'GmailAddress'
        $text | Should -Match "ValidateSet\('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey'\)"
    }

    It 'names the mail server in the prompt and warns about a non-gmail sender only for Gmail' {
        $text = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\setup\Set-HaltLaunchSecrets.ps1')
        $text | Should -Match 'MailServer'
        $text | Should -Match '\$mailServer'
        $text | Should -Not -Match "Alerts go out through smtp\.gmail\.com"
    }
}
