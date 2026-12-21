# The protected store on Linux and macOS: one random key of HaltLaunch's own in the system's
# password store (the keyring, the Keychain), and everything else locked with it. The tests use
# a pretend password store (a variable) in place of secret-tool and security, and made-up values,
# so they run on every system and touch no real keyring.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:DataRoot = Join-Path $TestDrive 'data'
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:DataRoot }
    Mock -ModuleName HaltLaunch Protect-HLPrivatePath { $true }

    function ConvertTo-TestSecureString([string]$Text) {
        $secure = New-Object securestring
        foreach ($char in $Text.ToCharArray()) { $secure.AppendChar($char) }
        $secure
    }
    function Get-Native([int]$ExitCode = 0, [string]$StdOut = '', [string]$StdErr = '') {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $false }
    }
    # The pretend password store. $script:Keyring is what it holds ('' = nothing yet);
    # $script:KeyringState: 'ok', 'unreachable' (no keyring running) or 'forgets' (takes a key and loses it).
    function Use-TestKeyring([string]$System, [string]$State = 'ok', [string]$Holds = '') {
        $script:TestPlatform = $System
        $script:KeyringState = $State
        $script:Keyring = $Holds
        $script:Calls = New-Object System.Collections.Generic.List[object]
        InModuleScope HaltLaunch { $script:StoreKeyCache = $null }
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -in 'secret-tool', 'security' }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            # Under strict mode a parameter that was not given cannot be read by name.
            $given = if ($PesterBoundParameters.ContainsKey('InputText')) { [string]$PesterBoundParameters['InputText'] } else { '' }
            $script:Calls.Add([pscustomobject]@{ File = $FilePath; Arguments = @($ArgumentList); Input = $given })
            $words = @($ArgumentList) -join ' '
            if ($script:KeyringState -eq 'unreachable') { return (Get-Native -ExitCode 1 -StdErr 'secret-tool: Cannot autolaunch D-Bus without X11 $DISPLAY') }
            if ($FilePath -eq 'secret-tool') {
                if ($words -like 'lookup *') { if ($script:Keyring) { return (Get-Native -StdOut $script:Keyring) } else { return (Get-Native -ExitCode 1) } }
                if ($words -like 'store *') { if ($script:KeyringState -ne 'forgets') { $script:Keyring = $given }; return (Get-Native) }
                if ($words -like 'clear *') { $script:Keyring = ''; return (Get-Native) }
            }
            if ($FilePath -eq 'security') {
                if ($words -like 'find-generic-password *') { if ($script:Keyring) { return (Get-Native -StdOut "$($script:Keyring)`n") } else { return (Get-Native -ExitCode 44 -StdErr 'The specified item could not be found in the keychain.') } }
                if ($words -eq '-i') {
                    if ($script:KeyringState -ne 'forgets' -and $given -match ' -w (\S+)\s*$') { $script:Keyring = $Matches[1] }
                    return (Get-Native)
                }
                if ($words -like 'delete-generic-password *') { $script:Keyring = ''; return (Get-Native) }
            }
            throw "unexpected program in a test: $FilePath $words"
        } -ParameterFilter { $FilePath -in 'secret-tool', 'security' }
    }
    $script:Key = [byte[]](101..132)
}

AfterAll { InModuleScope HaltLaunch { $script:StoreKeyCache = $null } }

Describe 'Locking text with the store key' {
    It 'gives the text back, and the locked form holds none of it' {
        $locked = InModuleScope HaltLaunch -Parameters @{ K = $script:Key } { param($K) Protect-HLTextWithKey -Text ("made-up-value-123 with $([char]0xFC)n$([char]0xEF)code") -Key $K }
        $locked | Should -Match '^hl1:[A-Za-z0-9+/=]+$'
        $locked | Should -Not -Match 'made-up'
        [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($locked.Substring(4))) | Should -Not -Match 'made-up'
        InModuleScope HaltLaunch -Parameters @{ K = $script:Key; L = $locked } { param($K, $L) Unprotect-HLTextWithKey -Protected $L -Key $K } | Should -BeExactly ("made-up-value-123 with $([char]0xFC)n$([char]0xEF)code")
    }
    It 'locks the same text differently each time' {
        $a = InModuleScope HaltLaunch -Parameters @{ K = $script:Key } { param($K) Protect-HLTextWithKey -Text 'same text' -Key $K }
        $b = InModuleScope HaltLaunch -Parameters @{ K = $script:Key } { param($K) Protect-HLTextWithKey -Text 'same text' -Key $K }
        $a | Should -Not -Be $b
    }
    It 'gives nothing for text locked with another key' {
        $locked = InModuleScope HaltLaunch -Parameters @{ K = $script:Key } { param($K) Protect-HLTextWithKey -Text 'made-up-value' -Key $K }
        InModuleScope HaltLaunch -Parameters @{ K = [byte[]](1..32); L = $locked } { param($K, $L) Unprotect-HLTextWithKey -Protected $L -Key $K } | Should -BeNullOrEmpty
    }
    It 'gives nothing when one character of the locked form was changed (position <_>)' -ForEach 6, 30, -3 {
        $locked = InModuleScope HaltLaunch -Parameters @{ K = $script:Key } { param($K) Protect-HLTextWithKey -Text 'made-up-value that is long enough to span blocks' -Key $K }
        $bytes = [Convert]::FromBase64String($locked.Substring(4))
        $at = if ($_ -lt 0) { $bytes.Length + $_ } else { $_ }
        $bytes[$at] = $bytes[$at] -bxor 1
        $changed = 'hl1:' + [Convert]::ToBase64String($bytes)
        InModuleScope HaltLaunch -Parameters @{ K = $script:Key; L = $changed } { param($K, $L) Unprotect-HLTextWithKey -Protected $L -Key $K } | Should -BeNullOrEmpty
    }
    It 'gives nothing, without an error, for "<_>"' -ForEach '', '   ', 'hl1:', 'hl1:not base64!', 'hl1:AAAA', 'plain text written by hand', '01000000d08c9ddf0115d1118c7a00c04fc297eb' {
        { InModuleScope HaltLaunch -Parameters @{ K = $script:Key; L = $_ } { param($K, $L) Unprotect-HLTextWithKey -Protected $L -Key $K } } | Should -Not -Throw
        InModuleScope HaltLaunch -Parameters @{ K = $script:Key; L = $_ } { param($K, $L) Unprotect-HLTextWithKey -Protected $L -Key $K } | Should -BeNullOrEmpty
    }
    It 'refuses a key that is not 32 bytes' {
        { InModuleScope HaltLaunch { Protect-HLTextWithKey -Text 'x' -Key ([byte[]](1..16)) } } | Should -Throw
    }
}

Describe 'The store key on Linux (the keyring, through secret-tool)' {
    It 'makes a random key the first time, hands it over on the input and never as an argument, and reads it back' {
        Use-TestKeyring 'Linux'
        $key = InModuleScope HaltLaunch { Get-HLStoreKey -Create }
        $key.Length | Should -Be 32
        $script:Keyring | Should -Be ([Convert]::ToBase64String($key))
        $store = @($script:Calls | Where-Object { $_.Arguments[0] -eq 'store' })
        $store.Count | Should -Be 1
        $store[0].Input | Should -Be $script:Keyring
        ($store[0].Arguments -join ' ') | Should -Be 'store --label HaltLaunch service haltlaunch account store-key'
        foreach ($call in $script:Calls) { ($call.Arguments -join ' ') | Should -Not -BeLike "*$($script:Keyring)*" }
        @($script:Calls | ForEach-Object { $_.Arguments[0] }) | Should -Be @('lookup', 'store', 'lookup')
    }
    It 'makes a different key on another computer' {
        Use-TestKeyring 'Linux'
        $first = [Convert]::ToBase64String((InModuleScope HaltLaunch { Get-HLStoreKey -Create }))
        Use-TestKeyring 'Linux'
        [Convert]::ToBase64String((InModuleScope HaltLaunch { Get-HLStoreKey -Create })) | Should -Not -Be $first
    }
    It 'uses the key that is already there, and asks the keyring once per session' {
        Use-TestKeyring 'Linux' -Holds ([Convert]::ToBase64String($script:Key))
        $one = InModuleScope HaltLaunch { Get-HLStoreKey -Create }
        $two = InModuleScope HaltLaunch { Get-HLStoreKey }
        [Convert]::ToBase64String($one) | Should -Be ([Convert]::ToBase64String($script:Key))
        [Convert]::ToBase64String($two) | Should -Be ([Convert]::ToBase64String($script:Key))
        $script:Calls.Count | Should -Be 1
    }
    It 'gives nothing, and makes no key, when only asked to read and there is none' {
        Use-TestKeyring 'Linux'
        InModuleScope HaltLaunch { Get-HLStoreKey } | Should -BeNullOrEmpty
        $script:Keyring | Should -Be ''
        @($script:Calls | Where-Object { $_.Arguments[0] -eq 'store' }).Count | Should -Be 0
    }
    It 'stops with "Nothing was saved" and what to do when no keyring is running' {
        Use-TestKeyring 'Linux' -State 'unreachable'
        { InModuleScope HaltLaunch { Get-HLStoreKey -Create } } | Should -Throw 'Nothing was saved.*Sign in to a desktop session*never saves a key or password unprotected.'
    }
    It 'stops when the keyring takes the key and does not keep it' {
        Use-TestKeyring 'Linux' -State 'forgets'
        { InModuleScope HaltLaunch { Get-HLStoreKey -Create } } | Should -Throw 'Nothing was saved.*did not keep*'
    }
    It 'stops when what the keyring holds is not a key' {
        Use-TestKeyring 'Linux' -Holds 'not-a-key'
        { InModuleScope HaltLaunch { Get-HLStoreKey -Create } } | Should -Throw 'Nothing was saved.*damaged*'
    }
    It 'stops with the install steps when secret-tool is not on this computer, and starts nothing' {
        Use-TestKeyring 'Linux'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false } -ParameterFilter { $Name -eq 'secret-tool' }
        InModuleScope HaltLaunch { Test-HLSecretStore } | Should -BeFalse
        { InModuleScope HaltLaunch { Get-HLStoreKey -Create } } | Should -Throw 'Nothing was saved.*sudo apt install libsecret-tools*'
        { InModuleScope HaltLaunch { Protect-HLText -Text 'x' } } | Should -Throw 'Nothing was saved.*secret-tool*'
        $script:Calls.Count | Should -Be 0
    }
    It 'takes the key out again for the uninstaller' {
        Use-TestKeyring 'Linux' -Holds ([Convert]::ToBase64String($script:Key))
        InModuleScope HaltLaunch { Remove-HLKeyringStoreKey -Confirm:$false } | Should -BeTrue
        $script:Keyring | Should -Be ''
        @($script:Calls | ForEach-Object { $_.Arguments -join ' ' }) | Should -Contain 'clear service haltlaunch account store-key'
        ($script:Calls[-1].Arguments -join ' ') | Should -Be 'lookup service haltlaunch account store-key' -Because 'the store is asked again: gone is what counts, not the tool''s exit code'
    }
    It 'counts a store with no key in it as done' {
        Use-TestKeyring 'Linux'
        InModuleScope HaltLaunch { Remove-HLKeyringStoreKey -Confirm:$false } | Should -BeTrue
    }
    It 'says no when the store cannot be asked' {
        Use-TestKeyring 'Linux' -State 'unreachable' -Holds ([Convert]::ToBase64String($script:Key))
        InModuleScope HaltLaunch { Remove-HLKeyringStoreKey -Confirm:$false } | Should -BeFalse
    }
}

Describe 'The store key on macOS (the Keychain, through security)' {
    It 'makes the key, hands it to "security -i" on its input and never as an argument, and reads it back' {
        Use-TestKeyring 'MacOS'
        $key = InModuleScope HaltLaunch { Get-HLStoreKey -Create }
        $text = [Convert]::ToBase64String($key)
        $script:Keyring | Should -Be $text
        $add = @($script:Calls | Where-Object { ($_.Arguments -join ' ') -eq '-i' })
        $add.Count | Should -Be 1
        $add[0].Input | Should -Be "add-generic-password -U -s haltlaunch -a store-key -l HaltLaunch -w $text`n"
        foreach ($call in $script:Calls) { ($call.Arguments -join ' ') | Should -Not -BeLike "*$text*" }
    }
    It 'reads "no such item" (44) as no key yet, and any other failure as a Keychain that cannot be used' {
        Use-TestKeyring 'MacOS'
        InModuleScope HaltLaunch { Get-HLStoreKey } | Should -BeNullOrEmpty
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-Native -ExitCode 36 -StdErr 'User interaction is not allowed.' } -ParameterFilter { $FilePath -eq 'security' }
        { InModuleScope HaltLaunch { Get-HLStoreKey -Create } } | Should -Throw 'Nothing was saved.*login Keychain*'
    }
}

Describe 'Secrets, overrides and other protected text on <_>' -ForEach 'Linux', 'MacOS' {
    BeforeEach {
        Use-TestKeyring $_
        if (Test-Path -LiteralPath $script:DataRoot) { Remove-Item -LiteralPath $script:DataRoot -Recurse -Force }
    }

    It 'stores a secret locked, never in plain text, and gives it back' {
        $value = ConvertTo-TestSecureString 'not-a-real-key-123'
        InModuleScope HaltLaunch -Parameters @{ V = $value } { param($V) Set-HLSecret -Name VirusTotalApiKey -Value $V -Confirm:$false }
        $file = InModuleScope HaltLaunch { Get-HLSecretPath -Name VirusTotalApiKey }
        $file | Should -BeLike '*VirusTotalApiKey.sealed'
        (Get-Content -LiteralPath $file -Raw).Trim() | Should -Match '^hl1:[A-Za-z0-9+/=]+$'
        (Get-Content -LiteralPath $file -Raw) | Should -Not -Match 'not-a-real-key'
        $back = InModuleScope HaltLaunch { ConvertFrom-HLSecureString -Value (Get-HLSecret -Name VirusTotalApiKey) }
        $back | Should -BeExactly 'not-a-real-key-123'
        foreach ($call in $script:Calls) { (($call.Arguments -join ' ') + $call.Input) | Should -Not -Match 'not-a-real-key' }
    }
    It 'makes the secrets folder and the file readable by this account only' {
        $value = ConvertTo-TestSecureString 'not-a-real-key-123'
        InModuleScope HaltLaunch -Parameters @{ V = $value } { param($V) Set-HLSecret -Name SocketApiKey -Value $V -Confirm:$false }
        Should -Invoke -ModuleName HaltLaunch Protect-HLPrivatePath -Times 1 -Exactly -Scope It -ParameterFilter { $Path -like '*SocketApiKey.sealed' }
        Should -Invoke -ModuleName HaltLaunch Protect-HLPrivatePath -Times 1 -Exactly -Scope It -ParameterFilter { (Split-Path -Leaf $Path) -eq 'secrets' }
    }
    It 'writes no file at all when the password store cannot be used' {
        $script:KeyringState = 'unreachable'
        $value = ConvertTo-TestSecureString 'not-a-real-key-123'
        { InModuleScope HaltLaunch -Parameters @{ V = $value } { param($V) Set-HLSecret -Name VirusTotalApiKey -Value $V -Confirm:$false } } | Should -Throw 'Nothing was saved.*'
        @(Get-ChildItem -LiteralPath $script:DataRoot -Recurse -File -Force -ErrorAction SilentlyContinue).Count | Should -Be 0
        InModuleScope HaltLaunch { Test-HLSecret -Name VirusTotalApiKey } | Should -BeFalse
    }
    It 'cannot read a secret after the key is gone from the password store, and says so without an error' {
        $value = ConvertTo-TestSecureString 'not-a-real-key-123'
        InModuleScope HaltLaunch -Parameters @{ V = $value } { param($V) Set-HLSecret -Name VirusTotalApiKey -Value $V -Confirm:$false }
        $null = InModuleScope HaltLaunch { Remove-HLKeyringStoreKey -Confirm:$false }
        InModuleScope HaltLaunch { Get-HLSecret -Name VirusTotalApiKey 3>$null } | Should -BeNullOrEmpty
    }
    It 'does not accept a file written by hand, or one in the Windows form' {
        $file = InModuleScope HaltLaunch { Get-HLSecretPath -Name SocketApiKey }
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $file) -Force
        Set-Content -LiteralPath $file -Value 'written-by-hand'
        InModuleScope HaltLaunch { Get-HLSecret -Name SocketApiKey 3>$null } | Should -BeNullOrEmpty
        InModuleScope HaltLaunch { Unprotect-HLText -Protected '01000000d08c9ddf0115d1118c7a00c04fc297eb' } | Should -BeNullOrEmpty
    }
    It 'protects and gives back other text (the override list, the mail server a password belongs to)' {
        $locked = InModuleScope HaltLaunch { Protect-HLText -Text '{"overrides":[]}' }
        $locked | Should -Match '^hl1:'
        InModuleScope HaltLaunch -Parameters @{ L = $locked } { param($L) Unprotect-HLText -Protected $L } | Should -BeExactly '{"overrides":[]}'
    }
}

Describe 'Handing text to a program on its input' {
    It 'reaches the program, and is not among its arguments' {
        $shell = (Get-Process -Id $PID).Path
        $r = InModuleScope HaltLaunch -Parameters @{ S = $shell } {
            param($S)
            Invoke-HLNative -FilePath $S -ArgumentList @('-NoProfile', '-NonInteractive', '-Command', '$t = [Console]::In.ReadToEnd(); "GOT:$($t.Length):$($t.Substring(0, 4))"; "ARGS:" + ([Environment]::GetCommandLineArgs() -join " ")') -InputText 'made-up-input-value' -TimeoutSeconds 120
        }
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match 'GOT:19:made'
        ($r.StdOut -split "`n" | Where-Object { $_ -like 'ARGS:*' }) | Should -Not -Match 'made-up-input-value'
    }
}
