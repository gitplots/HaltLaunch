Set-StrictMode -Version Latest

# The protected store on Linux and macOS. Windows has DPAPI, which locks text to this account on
# this PC. Linux and macOS have a password store instead (the keyring, the Keychain), so there
# HaltLaunch keeps ONE thing in it: a random key it made itself. Everything it has to protect
# (a VirusTotal key, a mail password, the override list) is locked with that key and saved in
# HaltLaunch's own data folder, readable by this account only. Without the password store
# nothing is saved at all: there is no unprotected way through this file.
#
# The key never goes on a command line (other programs can read those). It goes to the password
# store's own tool on that tool's input, and comes back on its output.

$script:StoreKeyCache = $null

function Get-HLKeyringTool {
    <#
    .SYNOPSIS
        The system's own program for its password store: secret-tool on Linux, security on macOS.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (Test-HLMacOS) { return 'security' }
    'secret-tool'
}

function Get-HLKeyringHelp {
    <#
    .SYNOPSIS
        What to do when the password store cannot be used, in plain words for this system.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [switch]$ToolMissing
    )

    if (Test-HLMacOS) {
        return 'Sign in to your Mac as usual, so the login Keychain is unlocked, and try again.'
    }
    if ($ToolMissing) {
        return 'Install the program secret-tool with your system''s package manager, then try again. Debian and Ubuntu: sudo apt install libsecret-tools. Fedora: sudo dnf install libsecret. Arch: sudo pacman -S libsecret.'
    }
    'Sign in to a desktop session, so the keyring is unlocked (GNOME Keyring or KWallet), and try again. On a computer without a desktop, HaltLaunch cannot keep secrets.'
}

function Read-HLKeyringStoreKey {
    <#
    .SYNOPSIS
        The store key as the password store holds it: text, or '' when there is none yet.
        Throws when the password store cannot be asked.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (Test-HLMacOS) {
        $result = Invoke-HLNative -FilePath 'security' -ArgumentList @('find-generic-password', '-s', 'haltlaunch', '-a', 'store-key', '-w') -TimeoutSeconds 60
        if ($result.TimedOut) { throw 'The Keychain did not answer in time.' }
        if ($result.ExitCode -eq 0) { return ([string]$result.StdOut).Trim() }
        # 44 is the Keychain's "there is no such item".
        if ($result.ExitCode -eq 44) { return '' }
        throw "The Keychain could not be read (security ended with $($result.ExitCode))."
    }
    $result = Invoke-HLNative -FilePath 'secret-tool' -ArgumentList @('lookup', 'service', 'haltlaunch', 'account', 'store-key') -TimeoutSeconds 60
    if ($result.TimedOut) { throw 'The keyring did not answer in time.' }
    if ($result.ExitCode -eq 0) { return ([string]$result.StdOut).Trim() }
    # No such item: secret-tool ends with 1 and says nothing. With a message, the keyring itself is not there.
    if (-not ([string]$result.StdErr).Trim()) { return '' }
    throw 'The keyring could not be reached.'
}

function Save-HLKeyringStoreKey {
    <#
    .SYNOPSIS
        Puts the store key into the password store, handing it over on the tool's input.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only called from Set-HLSecret and the stores, which ask first.')]
    [CmdletBinding()]
    param(
        # Base64 text: letters, digits, + / and = only.
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9+/=]+$')] [string]$KeyText
    )

    if (Test-HLMacOS) {
        # "security -i" reads its commands from its input, so the key is not among its arguments.
        $result = Invoke-HLNative -FilePath 'security' -ArgumentList @('-i') -TimeoutSeconds 60 `
            -InputText "add-generic-password -U -s haltlaunch -a store-key -l HaltLaunch -w $KeyText`n"
    }
    else {
        $result = Invoke-HLNative -FilePath 'secret-tool' -ArgumentList @('store', '--label', 'HaltLaunch', 'service', 'haltlaunch', 'account', 'store-key') -TimeoutSeconds 60 -InputText $KeyText
    }
    if ($result.TimedOut -or $result.ExitCode -ne 0) { throw 'The password store did not take the key.' }
}

function Remove-HLKeyringStoreKey {
    <#
    .SYNOPSIS
        Takes HaltLaunch's key out of the password store (for the uninstaller). After this,
        nothing HaltLaunch protected on this account can be read again. $true when it is gone.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([bool])]
    param()

    if (Test-HLWindows) { return $true }
    if (-not $PSCmdlet.ShouldProcess('the password store', 'Remove HaltLaunch''s key')) { return $false }
    $script:StoreKeyCache = $null
    try {
        if (Test-HLMacOS) {
            $result = Invoke-HLNative -FilePath 'security' -ArgumentList @('delete-generic-password', '-s', 'haltlaunch', '-a', 'store-key') -TimeoutSeconds 60
            return ($result.ExitCode -eq 0 -or $result.ExitCode -eq 44)
        }
        $null = Invoke-HLNative -FilePath 'secret-tool' -ArgumentList @('clear', 'service', 'haltlaunch', 'account', 'store-key') -TimeoutSeconds 60
        # What the tool's exit code says differs between versions, so the store is asked again:
        # gone is gone, also when there was no key to begin with. A store that cannot be asked is a no.
        return (-not (Read-HLKeyringStoreKey))
    }
    catch { return $false }
}

function ConvertTo-HLStoreKeyByte {
    <#
    .SYNOPSIS
        The 32 bytes of a store key written as Base64, or $null when the text is not one.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [AllowEmptyString()] [string]$KeyText
    )

    try { $bytes = [Convert]::FromBase64String($KeyText) } catch { return $null }
    if ($bytes.Length -ne 32) { return $null }
    , $bytes
}

function Get-HLStoreKey {
    <#
    .SYNOPSIS
        HaltLaunch's key from the system's password store, as 32 bytes. With -Create a new
        random key is made and stored when there is none. Throws, with what to do, when the
        password store cannot be used; without -Create and with no key yet, gives $null.
    #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [switch]$Create
    )

    if ($null -ne $script:StoreKeyCache) { return , $script:StoreKeyCache }
    $tool = Get-HLKeyringTool
    if (-not (Test-HLCommandFound -Name $tool)) {
        throw "Nothing was saved. HaltLaunch locks what it keeps with a key in your system's own password store, and the program for that ($tool) is not on this computer. $(Get-HLKeyringHelp -ToolMissing) HaltLaunch never saves a key or password unprotected."
    }
    try { $text = Read-HLKeyringStoreKey }
    catch {
        throw "Nothing was saved. HaltLaunch locks what it keeps with a key in your system's own password store, and that store could not be used: $($_.Exception.Message) $(Get-HLKeyringHelp) HaltLaunch never saves a key or password unprotected."
    }
    if ($text) {
        $bytes = ConvertTo-HLStoreKeyByte -KeyText $text
        if ($null -eq $bytes) { throw 'Nothing was saved. The key HaltLaunch keeps in your password store is damaged. Remove the item "HaltLaunch" from the password store, then store your secrets again.' }
        $script:StoreKeyCache = $bytes
        return , $bytes
    }
    if (-not $Create) { return $null }

    $bytes = New-Object byte[] 32
    $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $random.GetBytes($bytes) } finally { $random.Dispose() }
    $keyText = [Convert]::ToBase64String($bytes)
    try {
        Save-HLKeyringStoreKey -KeyText $keyText
        # Read it back: a key that did not really land would lock things nobody can open again.
        $back = Read-HLKeyringStoreKey
    }
    catch {
        throw "Nothing was saved. Your system's password store did not take HaltLaunch's key: $($_.Exception.Message) $(Get-HLKeyringHelp) HaltLaunch never saves a key or password unprotected."
    }
    if ($back -cne $keyText) {
        throw "Nothing was saved. Your system's password store did not keep HaltLaunch's key. $(Get-HLKeyringHelp) HaltLaunch never saves a key or password unprotected."
    }
    $script:StoreKeyCache = $bytes
    , $bytes
}

function Get-HLStoreSubKey {
    [CmdletBinding()]
    [OutputType([byte[]])]
    param(
        [Parameter(Mandatory = $true)] [byte[]]$Key,
        [Parameter(Mandatory = $true)] [ValidateSet('lock', 'seal')] [string]$Purpose
    )

    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, $Key)
    try { , $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("HaltLaunch store $Purpose")) }
    finally { $hmac.Dispose() }
}

function Protect-HLTextWithKey {
    <#
    .SYNOPSIS
        Locks text with the store key: AES-256 with a fresh random start value each time, then a
        seal (HMAC-SHA256) over the result, so a changed or hand-written file is refused.
        Returns 'hl1:' and Base64.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [string]$Text,
        [Parameter(Mandatory = $true)] [ValidateCount(32, 32)] [byte[]]$Key
    )

    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Key = Get-HLStoreSubKey -Key $Key -Purpose lock
        $aes.GenerateIV()
        $start = $aes.IV
        $plain = [System.Text.Encoding]::UTF8.GetBytes($Text)
        $encryptor = $aes.CreateEncryptor()
        try { $locked = $encryptor.TransformFinalBlock($plain, 0, $plain.Length) } finally { $encryptor.Dispose() }
    }
    finally { $aes.Dispose() }
    $body = New-Object byte[] ($start.Length + $locked.Length)
    [Array]::Copy($start, 0, $body, 0, $start.Length)
    [Array]::Copy($locked, 0, $body, $start.Length, $locked.Length)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, (Get-HLStoreSubKey -Key $Key -Purpose seal))
    try { $seal = $hmac.ComputeHash($body) } finally { $hmac.Dispose() }
    $all = New-Object byte[] ($body.Length + $seal.Length)
    [Array]::Copy($body, 0, $all, 0, $body.Length)
    [Array]::Copy($seal, 0, $all, $body.Length, $seal.Length)
    'hl1:' + [Convert]::ToBase64String($all)
}

function Unprotect-HLTextWithKey {
    <#
    .SYNOPSIS
        The text Protect-HLTextWithKey locked, or $null when it is not such text, was changed,
        or was locked with another key. Never throws.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Protected,
        [Parameter(Mandatory = $true)] [ValidateCount(32, 32)] [byte[]]$Key
    )

    $text = ([string]$Protected).Trim()
    if (-not $text.StartsWith('hl1:', [System.StringComparison]::Ordinal)) { return $null }
    try {
        $all = [Convert]::FromBase64String($text.Substring(4))
        # 16 bytes of start value, at least one 16-byte block, 32 bytes of seal.
        if ($all.Length -lt 64) { return $null }
        $body = New-Object byte[] ($all.Length - 32)
        [Array]::Copy($all, 0, $body, 0, $body.Length)
        $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, (Get-HLStoreSubKey -Key $Key -Purpose seal))
        try { $seal = $hmac.ComputeHash($body) } finally { $hmac.Dispose() }
        # Every byte is compared, so the time taken says nothing about where they differ.
        $difference = 0
        for ($i = 0; $i -lt 32; $i++) { $difference = $difference -bor ($seal[$i] -bxor $all[$body.Length + $i]) }
        if ($difference -ne 0) { return $null }
        $aes = [System.Security.Cryptography.Aes]::Create()
        try {
            $aes.Key = Get-HLStoreSubKey -Key $Key -Purpose lock
            $start = New-Object byte[] 16
            [Array]::Copy($body, 0, $start, 0, 16)
            $aes.IV = $start
            $decryptor = $aes.CreateDecryptor()
            try { $plain = $decryptor.TransformFinalBlock($body, 16, $body.Length - 16) } finally { $decryptor.Dispose() }
        }
        finally { $aes.Dispose() }
        return [System.Text.Encoding]::UTF8.GetString($plain)
    }
    catch { return $null }
}
