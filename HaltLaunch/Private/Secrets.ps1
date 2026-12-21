# Secrets are stored one per file, encrypted for the signed-in account only. Windows: DPAPI.
# Linux and macOS: locked with HaltLaunch's key from the system's password store (SecretStore.ps1).
# Nothing is ever written in plain text; where there is no protected store, nothing is written.

$script:SecretNames = @('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')

function Get-HLSecretPath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')]
        [string]$Name
    )

    Join-Path -Path (Join-Path -Path (Get-HLDataRoot) -ChildPath 'secrets') -ChildPath "$Name.$(Get-HLSecretFileEnding)"
}

function Get-HLSecretFileEnding {
    <#
    .SYNOPSIS
        How a stored secret's file name ends: dpapi on Windows (named after what protects it),
        sealed on Linux and macOS.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if (Test-HLWindows) { return 'dpapi' }
    'sealed'
}

function Test-HLSecretStore {
    <#
    .SYNOPSIS
        True when this system gives HaltLaunch a protected place for a secret. Windows always
        does (DPAPI). Linux and macOS do when the program for the system's password store is
        there (secret-tool, security); whether that store is unlocked shows when it is used.
        HaltLaunch never falls back to saving a secret unprotected.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if (Test-HLWindows) { return $true }
    Test-HLCommandFound -Name (Get-HLKeyringTool)
}

function Assert-HLSecretStore {
    <#
    .SYNOPSIS
        Stops before anything is written when there is no protected place for a secret.
    #>
    [CmdletBinding()]
    param()

    if (Test-HLSecretStore) { return }
    throw "Nothing was saved. HaltLaunch locks what it keeps with a key in your system's own password store, and the program for that ($(Get-HLKeyringTool)) is not on this computer. $(Get-HLKeyringHelp -ToolMissing) HaltLaunch never saves a key or password unprotected."
}

function Protect-HLText {
    <#
    .SYNOPSIS
        Encrypts short text with DPAPI for the current Windows user (the same mechanism as
        Set-HLSecret) and returns it as a hex string. Only this account on this PC can read it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$Text
    )

    Assert-HLSecretStore
    if (-not (Test-HLWindows)) { return (Protect-HLTextWithKey -Text $Text -Key (Get-HLStoreKey -Create)) }
    $secure = New-Object System.Security.SecureString
    foreach ($char in $Text.ToCharArray()) { $secure.AppendChar($char) }
    $secure.MakeReadOnly()
    ConvertFrom-SecureString -SecureString $secure
}

function Unprotect-HLText {
    <#
    .SYNOPSIS
        The text that Protect-HLText encrypted, or $null when it is empty, damaged or was
        protected by another account. Never throws and never logs.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Protected
    )

    if ([string]::IsNullOrWhiteSpace($Protected)) { return $null }
    # Without a protected store nothing HaltLaunch wrote can be here, so nothing is read as a secret.
    if (-not (Test-HLSecretStore)) { return $null }
    if (-not (Test-HLWindows)) {
        try { $key = Get-HLStoreKey } catch { return $null }
        if ($null -eq $key) { return $null }
        return (Unprotect-HLTextWithKey -Protected $Protected -Key $key)
    }
    try {
        $secure = ConvertTo-SecureString -String $Protected.Trim() -ErrorAction Stop
        return (ConvertFrom-HLSecureString -Value $secure)
    }
    catch {
        return $null
    }
}

function Get-HLSecretServerPath {
    <#
    .SYNOPSIS
        The file that records which mail server a stored mail password was entered for.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('GmailAppPassword')]
        [string]$Name
    )

    Join-Path -Path (Join-Path -Path (Get-HLDataRoot) -ChildPath 'secrets') -ChildPath "$Name.server.$(Get-HLSecretFileEnding)"
}

function Get-HLSecretServer {
    <#
    .SYNOPSIS
        The mail server the stored password was entered for. A password stored before this
        record existed belongs to smtp.gmail.com. Returns '' when the record cannot be read
        (or when no password is stored).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('GmailAppPassword')]
        [string]$Name
    )

    if (-not (Test-HLSecret -Name $Name)) { return '' }
    $path = Get-HLSecretServerPath -Name $Name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return 'smtp.gmail.com' }
    try {
        $text = Unprotect-HLText -Protected ([string](Get-Content -LiteralPath $path -Raw -ErrorAction Stop))
    }
    catch { return '' }
    if ([string]::IsNullOrWhiteSpace($text)) { return '' }
    $text.Trim()
}

function Test-HLSecret {
    <#
    .SYNOPSIS
        True when the named secret has been stored.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')]
        [string]$Name
    )

    Test-Path -LiteralPath (Get-HLSecretPath -Name $Name) -PathType Leaf
}

function Set-HLSecret {
    <#
    .SYNOPSIS
        Stores a secret, DPAPI-encrypted for the current user. Takes a SecureString only.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [securestring]$Value
    )

    if ($Value.Length -eq 0) {
        throw "Refusing to store an empty value for $Name."
    }
    Assert-HLSecretStore

    $path = Get-HLSecretPath -Name $Name
    if ($PSCmdlet.ShouldProcess($path, "Store encrypted secret $Name")) {
        $folder = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $folder)) {
            $null = New-Item -ItemType Directory -Path $folder -Force
        }
        if (Test-HLWindows) {
            # No -Key: ConvertFrom-SecureString uses DPAPI (current user, this PC).
            ConvertFrom-SecureString -SecureString $Value | Set-Content -LiteralPath $path -Encoding ASCII
        }
        else {
            # Locked first, written second: if the password store refuses, no file is made.
            $locked = Protect-HLText -Text (ConvertFrom-HLSecureString -Value $Value)
            $null = Protect-HLPrivatePath -Path $folder
            Set-Content -LiteralPath $path -Value $locked -Encoding ASCII
            $null = Protect-HLPrivatePath -Path $path
        }
        if ($Name -eq 'GmailAppPassword') {
            # Remember which mail server this password was entered for (see Send-HLAlert).
            Protect-HLText -Text ([string](Get-HLSetting -Name MailServer)) |
                Set-Content -LiteralPath (Get-HLSecretServerPath -Name $Name) -Encoding ASCII
        }
    }
}

function Remove-HLSecret {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')]
        [string]$Name
    )

    $path = Get-HLSecretPath -Name $Name
    if ((Test-Path -LiteralPath $path) -and $PSCmdlet.ShouldProcess($path, "Delete stored secret $Name")) {
        Remove-Item -LiteralPath $path -Force
        if ($Name -eq 'GmailAppPassword') {
            $serverFile = Get-HLSecretServerPath -Name $Name
            if (Test-Path -LiteralPath $serverFile) { Remove-Item -LiteralPath $serverFile -Force }
        }
    }
}

function Get-HLSecret {
    <#
    .SYNOPSIS
        Returns the named secret as a SecureString, or $null when it has not been stored
        (or cannot be decrypted by this account).
    #>
    [CmdletBinding()]
    [OutputType([securestring])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('VirusTotalApiKey', 'GmailAppPassword', 'SocketApiKey')]
        [string]$Name
    )

    $path = Get-HLSecretPath -Name $Name
    if (-not (Test-HLSecretStore)) { return $null }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return $null
    }
    try {
        $encrypted = (Get-Content -LiteralPath $path -Raw).Trim()
        if (-not (Test-HLWindows)) {
            $plain = Unprotect-HLText -Protected $encrypted
            if (-not $plain) { throw 'not readable' }
            $secure = New-Object System.Security.SecureString
            foreach ($char in $plain.ToCharArray()) { $secure.AppendChar($char) }
            $secure.MakeReadOnly()
            return $secure
        }
        return (ConvertTo-SecureString -String $encrypted -ErrorAction Stop)
    }
    catch {
        Write-Warning "The stored secret $Name could not be decrypted by this account. Run .\setup\Set-HaltLaunchSecrets.ps1 again."
        return $null
    }
}

function ConvertFrom-HLSecureString {
    <#
    .SYNOPSIS
        Plain text of a SecureString, for the moment it has to go into an HTTP header or
        SMTP login. Callers must not log, store or return the result.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [securestring]$Value
    )

    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
    try {
        return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
    }
    finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
    }
}

function Get-HLConfig {
    <#
    .SYNOPSIS
        Non-secret settings: AlertSender (the Gmail account alerts are sent from; the app
        password belongs to it) and AlertRecipient (the address alerts are delivered to).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $path = Join-Path -Path (Get-HLDataRoot) -ChildPath 'config.json'
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try {
            return (Get-Content -LiteralPath $path -Raw | ConvertFrom-HLJson)
        }
        catch {
            Write-Warning "Could not read $path; using defaults."
        }
    }
    return [pscustomobject]@{}
}

function Set-HLConfigValue {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('AlertSender', 'AlertRecipient')]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Value
    )

    $root = Get-HLDataRoot
    $path = Join-Path -Path $root -ChildPath 'config.json'
    if ($PSCmdlet.ShouldProcess($path, "Set $Name")) {
        if (-not (Test-Path -LiteralPath $root)) {
            $null = New-Item -ItemType Directory -Path $root -Force
        }
        $config = Get-HLConfig
        $config | Add-Member -NotePropertyName $Name -NotePropertyValue $Value -Force
        $config | ConvertTo-Json | Set-Content -LiteralPath $path -Encoding UTF8
    }
}

function ConvertTo-HLMailPasswordValue {
    <#
    .SYNOPSIS
        The mail password as it is stored. Gmail shows app passwords in groups of four with
        spaces ("abcd efgh ijkl mnop"), so the spaces are dropped for smtp.gmail.com only. For
        any other mail server the password is stored exactly as typed.
    #>
    [CmdletBinding()]
    [OutputType([securestring])]
    param(
        [Parameter(Mandatory = $true)]
        [securestring]$Value,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Server
    )

    if ($Server -ine 'smtp.gmail.com') { return $Value }
    $plain = ConvertFrom-HLSecureString -Value $Value
    $clean = New-Object securestring
    foreach ($char in $plain.ToCharArray()) { if ($char -ne ' ') { $clean.AppendChar($char) } }
    $clean.MakeReadOnly()
    $clean
}
