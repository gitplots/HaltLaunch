BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # These tests are about what is stored and when, not about the system's password store. On Linux
    # and macOS a made-up key stands in for the one HaltLaunch keeps there, for the test only;
    # tests\SecretStore.Tests.ps1 covers the password store itself, and the refusal without one.
    Mock -ModuleName HaltLaunch Test-HLSecretStore { $true }
    Mock -ModuleName HaltLaunch Get-HLStoreKey { , ([byte[]](1..32)) }
    $script:DataRoot = Join-Path $TestDrive 'data'
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:DataRoot }

    function ConvertTo-TestSecureString([string]$Text) {
        $secure = New-Object securestring
        foreach ($char in $Text.ToCharArray()) { $secure.AppendChar($char) }
        $secure
    }
}

Describe 'Secrets (kept for the current user only)' {
    It 'reports a secret that was never stored as missing' {
        InModuleScope HaltLaunch {
            Test-HLSecret -Name VirusTotalApiKey | Should -BeFalse
            Get-HLSecret -Name VirusTotalApiKey | Should -BeNullOrEmpty
        }
    }

    It 'round-trips a secret and never writes it in plain text' {
        $value = ConvertTo-TestSecureString 'not-a-real-key-123'
        InModuleScope HaltLaunch -Parameters @{ Value = $value } {
            param($Value)
            Set-HLSecret -Name VirusTotalApiKey -Value $Value -Confirm:$false
            Test-HLSecret -Name VirusTotalApiKey | Should -BeTrue

            $file = Get-HLSecretPath -Name VirusTotalApiKey
            $file | Should -BeLike "*secrets?VirusTotalApiKey.$(Get-HLSecretFileEnding)"
            (Get-Content -Raw $file) | Should -Not -Match 'not-a-real-key'

            $back = Get-HLSecret -Name VirusTotalApiKey
            $back | Should -BeOfType [securestring]
            ConvertFrom-HLSecureString -Value $back | Should -Be 'not-a-real-key-123'
        }
    }

    It 'refuses an empty secret' {
        InModuleScope HaltLaunch {
            { Set-HLSecret -Name GmailAppPassword -Value (New-Object securestring) -Confirm:$false } |
                Should -Throw '*empty*'
        }
    }

    It 'removes a secret' {
        $value = ConvertTo-TestSecureString 'abcdefghijklmnop'
        InModuleScope HaltLaunch -Parameters @{ Value = $value } {
            param($Value)
            Set-HLSecret -Name GmailAppPassword -Value $Value -Confirm:$false
            Remove-HLSecret -Name GmailAppPassword -Confirm:$false
            Test-HLSecret -Name GmailAppPassword | Should -BeFalse
        }
    }

    It 'returns null with a warning when the file cannot be decrypted' {
        InModuleScope HaltLaunch {
            $file = Get-HLSecretPath -Name SocketApiKey
            $null = New-Item -ItemType Directory -Path (Split-Path -Parent $file) -Force
            Set-Content -LiteralPath $file -Value 'garbage' -Encoding ASCII
            Get-HLSecret -Name SocketApiKey -WarningAction SilentlyContinue | Should -BeNullOrEmpty
        }
    }

    It 'only accepts the known secret names' {
        InModuleScope HaltLaunch {
            { Get-HLSecret -Name '..\..\evil' } | Should -Throw
        }
    }
}

Describe 'Config' {
    It 'saves the alert sender and recipient as separate settings' {
        InModuleScope HaltLaunch {
            Set-HLConfigValue -Name AlertSender -Value 'alerts@example.com' -Confirm:$false
            Set-HLConfigValue -Name AlertRecipient -Value 'me@example.com' -Confirm:$false
            (Get-HLConfig).AlertSender | Should -Be 'alerts@example.com'
            (Get-HLConfig).AlertRecipient | Should -Be 'me@example.com'
        }
    }

    It 'keeps addresses in config.json, not with the secrets' {
        InModuleScope HaltLaunch {
            Set-HLConfigValue -Name AlertRecipient -Value 'me@example.com' -Confirm:$false
            Get-Content -Raw (Join-Path (Get-HLDataRoot) 'config.json') | Should -Match 'me@example\.com'
            { Set-HLSecret -Name AlertRecipient -Value (New-Object securestring) } | Should -Throw
        }
    }

    It 'no longer has the single GmailAddress setting' {
        InModuleScope HaltLaunch {
            { Set-HLConfigValue -Name GmailAddress -Value 'x@example.com' -Confirm:$false } | Should -Throw
        }
    }
}

Describe 'setup scripts' {
    It '<_> parses without errors' -ForEach @(
        'Install-Prerequisites.ps1', 'Set-HaltLaunchSecrets.ps1', 'Enable-Isolation.ps1'
    ) {
        $errors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot "..\setup\$_"), [ref]$null, [ref]$errors)
        $errors | Should -BeNullOrEmpty
    }

    It 'contain no hard-coded secrets or web-script installs' {
        $text = Get-ChildItem (Join-Path $PSScriptRoot '..\setup') -Filter *.ps1 | Get-Content -Raw
        $text | Should -Not -Match '(?i)\|\s*(iex|Invoke-Expression)'
        $text | Should -Not -Match '(?i)-AsPlainText'
    }
}

Describe 'Protect-HLText and Unprotect-HLText' {
    It 'round-trips text and keeps it out of the protected form' {
        InModuleScope HaltLaunch {
            $p = Protect-HLText -Text 'smtp.example.org'
            $p | Should -BeOfType [string]
            $p | Should -Not -Match 'example'
            Unprotect-HLText -Protected $p | Should -BeExactly 'smtp.example.org'
        }
    }

    It 'refuses empty text' {
        InModuleScope HaltLaunch {
            { Protect-HLText -Text '' } | Should -Throw
        }
    }

    It 'returns null for garbage, empty and null input, without throwing' {
        InModuleScope HaltLaunch {
            Unprotect-HLText -Protected 'this is not protected text' | Should -BeNullOrEmpty
            Unprotect-HLText -Protected 'this is not protected text' | Should -BeNullOrEmpty
            $null -eq (Unprotect-HLText -Protected 'zz') | Should -BeTrue
            $null -eq (Unprotect-HLText -Protected '') | Should -BeTrue
            $null -eq (Unprotect-HLText -Protected $null) | Should -BeTrue
        }
    }
}

Describe 'The mail server a stored password belongs to' {
    BeforeEach {
        if (Test-Path -LiteralPath $script:DataRoot) { Remove-Item -LiteralPath $script:DataRoot -Recurse -Force }
        $script:SettingFile = Join-Path $TestDrive 'settings.json'
        if (Test-Path -LiteralPath $script:SettingFile) { Remove-Item -LiteralPath $script:SettingFile -Force }
        Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingFile }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
    }

    It 'binds a newly stored password to the current MailServer and removes the binding with it' {
        [IO.File]::WriteAllText($script:SettingFile, '{ "MailServer": "smtp.example.org" }')
        $value = ConvertTo-TestSecureString 'abcdefghijklmnop'
        InModuleScope HaltLaunch -Parameters @{ Value = $value } {
            param($Value)
            Set-HLSecret -Name GmailAppPassword -Value $Value -Confirm:$false
            $file = Join-Path (Split-Path -Parent (Get-HLSecretPath -Name GmailAppPassword)) "GmailAppPassword.server.$(Get-HLSecretFileEnding)"
            Test-Path -LiteralPath $file | Should -BeTrue
            (Get-Content -Raw $file) | Should -Not -Match 'example'
            Get-HLSecretServer -Name GmailAppPassword | Should -BeExactly 'smtp.example.org'
            Remove-HLSecret -Name GmailAppPassword -Confirm:$false
            Test-Path -LiteralPath $file | Should -BeFalse
        }
    }

    It 'treats a password with no binding file as a Gmail password' {
        $value = ConvertTo-TestSecureString 'abcdefghijklmnop'
        InModuleScope HaltLaunch -Parameters @{ Value = $value } {
            param($Value)
            Set-HLSecret -Name GmailAppPassword -Value $Value -Confirm:$false
            Remove-Item -LiteralPath (Join-Path (Split-Path -Parent (Get-HLSecretPath -Name GmailAppPassword)) "GmailAppPassword.server.$(Get-HLSecretFileEnding)") -Force
            Get-HLSecretServer -Name GmailAppPassword | Should -BeExactly 'smtp.gmail.com'
        }
    }

    It 'returns an empty string when the binding cannot be decrypted' {
        $value = ConvertTo-TestSecureString 'abcdefghijklmnop'
        InModuleScope HaltLaunch -Parameters @{ Value = $value } {
            param($Value)
            Set-HLSecret -Name GmailAppPassword -Value $Value -Confirm:$false
            Set-Content -LiteralPath (Join-Path (Split-Path -Parent (Get-HLSecretPath -Name GmailAppPassword)) "GmailAppPassword.server.$(Get-HLSecretFileEnding)") -Value 'garbage' -Encoding ASCII
            Get-HLSecretServer -Name GmailAppPassword | Should -BeExactly ''
        }
    }
}

Describe 'ConvertTo-HLMailPasswordValue' {
    It 'drops spaces for smtp.gmail.com, in any case' -ForEach @(
        @{ Server = 'smtp.gmail.com' }
        @{ Server = 'SMTP.Gmail.com' }
    ) {
        $secure = ConvertTo-TestSecureString 'abcd efgh ijkl mnop'
        $plain = InModuleScope HaltLaunch -Parameters @{ S = $secure; Srv = $Server } { param($S, $Srv) ConvertFrom-HLSecureString -Value (ConvertTo-HLMailPasswordValue -Value $S -Server $Srv) }
        $plain | Should -Be 'abcdefghijklmnop'
    }

    It 'stores the password exactly as typed for another server' {
        $secure = ConvertTo-TestSecureString 'pass word  with spaces '
        $plain = InModuleScope HaltLaunch -Parameters @{ S = $secure } { param($S) ConvertFrom-HLSecureString -Value (ConvertTo-HLMailPasswordValue -Value $S -Server 'mail.example.org') }
        $plain | Should -Be 'pass word  with spaces '
    }

    It 'is used by the setup script' {
        (Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\setup\Set-HaltLaunchSecrets.ps1')) | Should -Match 'ConvertTo-HLMailPasswordValue'
    }
}
