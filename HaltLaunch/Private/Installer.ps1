# check-installer: look at an installer before it is run. Nothing here runs the installer.
# VirusTotal is asked about the file's SHA-256 hash only; the file itself is never sent anywhere.

function Get-HLAuthenticodeInfo {
    <#
    .SYNOPSIS
        The file's Authenticode signature as plain values (kept separate so tests can replace it).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    Assert-HLWindowsOnly -What 'The signature of a program file'
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $certificate = $signature.SignerCertificate
    [pscustomobject]@{
        Status        = [string]$signature.Status
        StatusMessage = [string]$signature.StatusMessage
        Subject       = if ($null -ne $certificate) { [string]$certificate.Subject } else { '' }
        Issuer        = if ($null -ne $certificate) { [string]$certificate.Issuer } else { '' }
        Timestamped   = ($null -ne $signature.TimeStamperCertificate)
    }
}

function Get-HLCertificateName {
    <#
    .SYNOPSIS
        The CN (or, failing that, O) part of a certificate subject such as "CN=Example Ltd, O=...".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()]
        [string]$Subject = ''
    )

    foreach ($key in @('CN', 'O')) {
        if ($Subject -match "(?:^|,\s*)$key=(?:`"([^`"]+)`"|([^,]+))") {
            if ($Matches[1]) { return $Matches[1].Trim() }
            return $Matches[2].Trim()
        }
    }
    return $Subject
}

function Get-HLSignatureFinding {
    <#
    .SYNOPSIS
        Is the file signed, by whom, and is the signature intact?
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $source = 'Signature'
    if (-not (Test-HLWindows)) {
        Get-HLUnixSignatureFinding -Path $Path
        return
    }
    $info = Get-HLAuthenticodeInfo -Path $Path
    $publisher = Get-HLCertificateName -Subject $info.Subject
    $issuer = Get-HLCertificateName -Subject $info.Issuer

    switch ($info.Status) {
        'Valid' {
            $detail = "Certificate issued by $issuer."
            if (-not $info.Timestamped) { $detail += ' The signature has no timestamp, so it stops being valid when the certificate expires.' }
            New-HLFinding -Severity Green -Source $source -Id 'installer-signed' -Title "Signed by: $publisher (signature is valid)" `
                -Detail "$detail A valid signature says who made the file and that it was not changed. It does not say the publisher is trustworthy: check the name is the one you expect."
        }
        'NotSigned' {
            New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-missing' -Title 'The file is not signed' `
                -Detail 'Nothing proves who made it or that it was not changed on the way to you. Common for small open-source tools, and for malware.' `
                -Advice 'Download it only from the project''s own site or GitHub releases page, compare the SHA-256 below with the one the project publishes, and try it in Windows Sandbox first.'
        }
        'HashMismatch' {
            New-HLFinding -Severity Red -Source $source -Id 'installer-signature-bad' -Title "The file was changed after $publisher signed it" `
                -Detail 'The signature no longer matches the contents. The download is damaged or has been tampered with.' `
                -Advice 'Do not run it. Delete it and download it again from the official site.' |
                Add-HLFileFingerprint -Path $Path
        }
        'NotSupportedFileFormat' {
            New-HLFinding -Severity Info -Source $source -Id 'installer-signature-missing' -Title 'This kind of file cannot carry a signature' `
                -Detail 'Only programs, installers and scripts (.exe, .msi, .msix, .dll, .ps1 ...) can be signed.'
        }
        default {
            $who = if ($publisher) { " (it names $publisher)" } else { '' }
            New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-bad' -Title "The file has a signature Windows does not accept$who" `
                -Detail "Windows says: $($info.StatusMessage) Treat it as unsigned: anyone can make a certificate with any name on it." `
                -Advice 'Try it in Windows Sandbox first, or get it from the official source.'
        }
    }
}

function Get-HLPkgSignatureInfo {
    <#
    .SYNOPSIS
        macOS: the signature of an installer package (.pkg), as Status and Name like the other
        signature readers.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $answer = Invoke-HLNative -FilePath 'pkgutil' -ArgumentList @('--check-signature', $Path) -TimeoutSeconds 120
    $text = ([string]$answer.StdOut) + "`n" + ([string]$answer.StdErr)
    if ($answer.TimedOut) { return [pscustomobject]@{ Status = 'UnknownError'; Name = '' } }
    if ($text -match '(?im)^\s*Status:\s*no signature') { return [pscustomobject]@{ Status = 'NotSigned'; Name = '' } }
    $name = ''
    if ($text -match '(?m)^\s*1\.\s*(.+)$') { $name = $Matches[1].Trim() }
    if ($answer.ExitCode -eq 0 -and $text -match '(?im)^\s*Status:\s*signed by a (developer )?certificate (issued|trusted) by') {
        return [pscustomobject]@{ Status = 'Valid'; Name = $name }
    }
    # Signed, but not in a way macOS accepts: expired, revoked, or by a certificate it does not trust.
    [pscustomobject]@{ Status = 'UnknownError'; Name = $name }
}

function Get-HLRpmSignatureInfo {
    <#
    .SYNOPSIS
        Linux: what rpm says about a package file's signature. Status is 'Valid', 'NotSigned',
        'UnknownKey', 'HashMismatch' or 'UnknownError'.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $answer = Invoke-HLNative -FilePath 'rpm' -ArgumentList @('-K', '--', $Path) -TimeoutSeconds 120
    $text = (([string]$answer.StdOut) + ' ' + ([string]$answer.StdErr)).Trim()
    $status = 'UnknownError'
    if ($answer.TimedOut) { $status = 'UnknownError' }
    elseif ($text -match '(?i)missing key|NOKEY') { $status = 'UnknownKey' }
    # rpm writes the part that failed in capitals: "DIGESTS signatures NOT OK" is a damaged file,
    # "digests SIGNATURES NOT OK" is whole contents with a signature that does not fit.
    elseif ($text -match '(?i)\bBAD\b' -or ($text -cmatch 'DIGESTS' -and $text -match 'NOT OK')) { $status = 'HashMismatch' }
    elseif ($text -cmatch 'SIGNATURES' -and $text -match 'NOT OK') { $status = 'BadSignature' }
    elseif ($text -match '(?i)NOT OK') { $status = 'UnknownError' }
    elseif ($answer.ExitCode -eq 0 -and $text -match '(?i)digests signatures OK|\b(pgp|gpg|rsa|dsa)\b.*\bOK\b') { $status = 'Valid' }
    elseif ($answer.ExitCode -eq 0 -and $text -match '(?i)digests OK|(sha1|sha256|md5).*\bOK\b') { $status = 'NotSigned' }
    [pscustomobject]@{ Status = $status; Name = ''; Said = (ConvertTo-HLShortText -Text $text -Length 200) }
}

function Get-HLUnixSignatureFinding {
    <#
    .SYNOPSIS
        check-installer's signature part on Linux and macOS. macOS: the code signature of a
        program or disk image, or the signature of an installer package. Linux: a loose
        download carries no maker's signature the system checks (only an .rpm can), and the
        report says exactly that, as a caution, the same as an unsigned file on Windows.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $source = 'Signature'
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    $extension = $file.Extension.ToLowerInvariant()
    $tryFirst = 'Try it in a container first (run-isolated), or get it from the official source.'

    if (Test-HLMacOS) {
        $isPackage = ($extension -in '.pkg', '.mpkg')
        if (-not $isPackage -and $extension -ne '.dmg' -and $extension -ne '.app' -and -not (Test-HLProgramFile -File $file)) {
            New-HLFinding -Severity Info -Source $source -Id 'installer-signature-missing' -Title 'This kind of file cannot carry a signature' `
                -Detail 'Only programs, apps, disk images (.dmg) and installer packages (.pkg) can be signed.'
            return
        }
        $info = if ($isPackage) { Get-HLPkgSignatureInfo -Path $Path } else { Get-HLCodesignInfo -Path $Path }
        switch ($info.Status) {
            'Valid' {
                New-HLFinding -Severity Green -Source $source -Id 'installer-signed' -Title "Signed by: $($info.Name) (signature is valid)" `
                    -Detail 'A valid signature says who made the file and that it was not changed. It does not say the publisher is trustworthy: check the name is the one you expect. Whether Apple has also checked the file (notarization) was not looked at.'
            }
            'NotSigned' {
                New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-missing' -Title 'The file is not signed' `
                    -Detail 'Nothing proves who made it or that it was not changed on the way to you. Common for small open-source tools, and for malware. A signature anyone can make for themselves counts as none.' `
                    -Advice "Download it only from the project's own site or GitHub releases page, and compare the SHA-256 below with the one the project publishes. $tryFirst"
            }
            'HashMismatch' {
                New-HLFinding -Severity Red -Source $source -Id 'installer-signature-bad' -Title 'The file was changed after it was signed' `
                    -Detail 'The signature no longer matches the contents. The download is damaged or has been tampered with.' `
                    -Advice 'Do not run it. Delete it and download it again from the official site.' |
                    Add-HLFileFingerprint -Path $Path
            }
            default {
                $who = if ($info.Name) { " (it names $($info.Name))" } else { '' }
                New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-bad' -Title "The file has a signature macOS does not accept$who" `
                    -Detail 'Treat it as unsigned: anyone can make a certificate with any name on it.' -Advice $tryFirst
            }
        }
        return
    }

    $compare = "Compare the SHA-256 below with the one the project publishes; if the project also offers a signature file (.asc or .sig), check it with the project's key. $tryFirst"
    if ($extension -eq '.rpm' -and (Test-HLCommandFound -Name 'rpm')) {
        $info = Get-HLRpmSignatureInfo -Path $Path
        switch ($info.Status) {
            'Valid' {
                New-HLFinding -Severity Green -Source $source -Id 'installer-signed' -Title 'Signed with a key this system already trusts (signature is valid)' `
                    -Detail "rpm says: $($info.Said). The key is one of those imported for your software sources, so the package was not changed since its maker signed it. It does not say the maker is trustworthy."
            }
            'NotSigned' {
                New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-missing' -Title 'The package is not signed' `
                    -Detail "rpm says: $($info.Said). Its contents are whole, but nothing proves who made it." -Advice $compare
            }
            'UnknownKey' {
                New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-bad' -Title 'The package is signed with a key this system does not know' `
                    -Detail "rpm says: $($info.Said). Treat it as unsigned: anyone can make a key." -Advice $compare
            }
            'BadSignature' {
                New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-bad' -Title 'The package has a signature this system does not accept' `
                    -Detail "rpm says: $($info.Said). Treat it as unsigned." -Advice $compare
            }
            'HashMismatch' {
                New-HLFinding -Severity Red -Source $source -Id 'installer-signature-bad' -Title 'The package was changed after it was made' `
                    -Detail "rpm says: $($info.Said). The download is damaged or has been tampered with." `
                    -Advice 'Do not install it. Delete it and download it again from the official site.' |
                    Add-HLFileFingerprint -Path $Path
            }
            default {
                New-HLFinding -Severity Gap -Source $source -Id 'installer-signature-unread' -Title "Not checked: the package's signature" -Detail "rpm's answer could not be understood: $($info.Said)"
            }
        }
        return
    }
    $isInstallerKind = ($extension -in '.deb', '.rpm', '.appimage', '.run', '.sh', '.flatpakref', '.snap') -or (Test-HLProgramFile -File $file)
    if (-not $isInstallerKind) {
        New-HLFinding -Severity Info -Source $source -Id 'installer-signature-missing' -Title 'This kind of file cannot carry a signature' `
            -Detail 'On Linux no loose file carries a maker''s signature that the system checks; this one is not a program or a package either.'
        return
    }
    New-HLFinding -Severity Amber -Source $source -Id 'installer-signature-missing' -Title 'Nothing proves who made this file' `
        -Detail 'On Linux a downloaded program or package (.deb, .AppImage, a script, a plain program) carries no maker''s signature that the system checks. Software is vouched for when it comes through the package manager from a software source, not as a loose download.' `
        -Advice "If your system's own software sources offer this program, install it from there instead. Otherwise: $compare"
}

function Get-HLDownloadOriginFinding {
    <#
    .SYNOPSIS
        Where the system recorded the file was downloaded from (the "mark of the web" on Windows, the
        quarantine mark on macOS, the origin attribute on Linux), if anywhere.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $mark = Get-HLDownloadMark -Path $Path
    if (-not $mark.Read) {
        New-HLFinding -Severity Gap -Source 'Download' -Id 'download-origin-unread' -Title 'Not checked: where this file was downloaded from' `
            -Detail "$($mark.Reason) So HaltLaunch could not see whether the file carries a download mark." `
            -Advice 'Install that program and run the check again.'
        return
    }
    $lines = @($mark.Lines)
    if ($lines.Count -eq 0) {
        return
    }
    $by = [string]$mark.MarkedBy
    $origin = ''
    $hidden = $false
    foreach ($key in @('HostUrl', 'ReferrerUrl')) {
        $line = $lines | Where-Object { $_ -match "^$key=(.+)$" } | Select-Object -First 1
        if (-not $line) { continue }
        $value = ($line -replace "^$key=", '').Trim()
        # Brave (and private windows in other browsers) write "about:internet" instead of the address.
        if ($value -match '^about:') { $hidden = $true }
        elseif (-not $origin) { $origin = $value }
    }
    if (-not $origin -and $hidden) {
        # Still an internet download (ZoneId=3); only the address is unknown.
        New-HLFinding -Severity Info -Source 'Download' -Title 'Downloaded from: the internet (browser hid the address)' `
            -Detail "$by marked the file as coming from the internet, but the browser did not record which site. Some browsers, such as Brave, do this on purpose."
        return
    }
    if (-not $origin) {
        New-HLFinding -Severity Info -Source 'Download' -Title "$by marked this file as downloaded from the internet (no address recorded)"
        return
    }
    # Query strings can hold sign-in tokens; keep them out of the report.
    $shown = ($origin -split '[?#]')[0]
    if ($shown -match '^https://') {
        New-HLFinding -Severity Info -Source 'Download' -Title "Downloaded from: $shown" -Detail 'Check this is the publisher''s own site.'
    }
    else {
        New-HLFinding -Severity Amber -Source 'Download' -Title "Downloaded without encryption from: $shown" `
            -Detail 'A plain http (or other non-https) download can be swapped for another file on the way.' `
            -Advice 'Download it again over https from the official site.'
    }
}

function Get-HLEmptyFileHash {
    <#
    .SYNOPSIS
        The SHA-256 every empty (0-byte) file has.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
}

function Get-HLEmptyFileFinding {
    <#
    .SYNOPSIS
        The finding for a 0-byte file: information only, it cannot run.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [string]$Source = 'File'
    )

    New-HLFinding -Severity Info -Source $Source -Id 'empty-file' -Title "Empty file, cannot run: $(Split-Path -Leaf $Path)" `
        -Detail "$Path is 0 bytes. There is nothing in it to run, sign or look up, so the signature check and the VirusTotal lookup were skipped. Some programs leave such placeholders; a download that ends up empty has failed." `
        -Advice 'If this was meant to be an installer, download it again from the official source.'
}

function Get-HLWingetPackage {
    <#
    .SYNOPSIS
        Reads "winget show" for one exact package id. Returns $null when no source has it.
        Read-only: nothing is downloaded or installed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$')]
        [string]$Id
    )

    foreach ($sourceName in @('winget', 'msstore')) {
        $result = Invoke-HLNative -FilePath 'winget' -TimeoutSeconds 120 `
            -ArgumentList @('show', '--id', $Id, '--exact', '--source', $sourceName, '--disable-interactivity')
        if ($result.ExitCode -ne 0) { continue }

        $package = [ordered]@{
            Id = $Id; Source = $sourceName; Name = ''; Version = ''; Publisher = ''; PublisherUrl = ''
            InstallerType = ''; InstallerUrl = ''; InstallerSha256 = ''; ReleaseDate = ''
        }
        $top = @{ 'Version' = 'Version'; 'Publisher' = 'Publisher'; 'Publisher Url' = 'PublisherUrl' }
        $inner = @{ 'Installer Type' = 'InstallerType'; 'Installer Url' = 'InstallerUrl'; 'Installer SHA256' = 'InstallerSha256'; 'Release Date' = 'ReleaseDate' }
        $inInstaller = $false
        foreach ($line in ($result.StdOut -split "`r?`n")) {
            # Only un-indented "Key: value" lines are package fields; free text such as release
            # notes is indented and must not be able to fake a Publisher line.
            if ($line -match '^Found (.+) \[.+\]\s*$' -and -not $package.Name) { $package.Name = $Matches[1].Trim() }
            elseif ($line -match '^Installer:\s*$') { $inInstaller = $true }
            elseif ($line -match '^(\S[^:]*):\s*(.*)$') {
                $inInstaller = $false
                if ($top.ContainsKey($Matches[1]) -and -not $package[$top[$Matches[1]]]) { $package[$top[$Matches[1]]] = $Matches[2].Trim() }
            }
            elseif ($inInstaller -and $line -match '^\s{2}(\S[^:]*):\s*(.*)$') {
                if ($inner.ContainsKey($Matches[1]) -and -not $package[$inner[$Matches[1]]]) { $package[$inner[$Matches[1]]] = $Matches[2].Trim() }
            }
        }
        return [pscustomobject]$package
    }
    return $null
}

function Get-HLWingetFinding {
    <#
    .SYNOPSIS
        Findings about a winget package: which source it comes from, who the listed
        publisher is and where its installer is downloaded from.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Id,

        [AllowNull()]
        [object]$Package
    )

    $source = 'winget'
    if ($null -eq $Package) {
        New-HLFinding -Severity Amber -Source $source -Id 'winget-not-found' -Title "winget has no package with exactly the id '$Id'" `
            -Detail 'Looked in the winget community source and the Microsoft Store. Ids are exact, for example Git.Git.' `
            -Advice "Find the right id with: winget search <name>. Be careful with look-alike names."
        return
    }

    $publisher = if ($Package.Publisher) { $Package.Publisher } else { '(none listed)' }
    $where = if ($Package.Source -eq 'msstore') { 'the Microsoft Store' } else { 'the winget community source (manifests reviewed by Microsoft)' }
    New-HLFinding -Severity Green -Source $source -Title "winget package $($Package.Id) $($Package.Version): publisher '$publisher', from $where" `
        -Detail 'The publisher name comes from the package listing, which volunteers write. It is a label, not proof like a signature.'

    if ($Package.InstallerUrl) {
        $address = ($Package.InstallerUrl -split '[?#]')[0]
        if ($address -match '^https://') {
            $released = if ($Package.ReleaseDate) { " Released $($Package.ReleaseDate)." } else { '' }
            New-HLFinding -Severity Info -Source $source -Title "winget would download the installer from: $address" `
                -Detail "Installer type: $($Package.InstallerType).$released Check the address belongs to the publisher."
        }
        else {
            New-HLFinding -Severity Amber -Source $source -Title "winget would download the installer without encryption from: $address" `
                -Detail 'winget checks the download against the hash in the listing, which limits the risk, but https is expected.'
        }
    }
    if ($Package.InstallerSha256 -notmatch '^[A-Fa-f0-9]{64}$') {
        New-HLFinding -Severity Info -Source $source -Id 'winget-no-hash' -Title 'The listing has no installer hash, so VirusTotal could not be asked' `
            -Detail 'Normal for Microsoft Store packages, which the Store checks itself.'
    }
}

function Get-HLSandboxProgramPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsSandbox.exe'
}

function Get-HLSandboxConfigText {
    <#
    .SYNOPSIS
        A Windows Sandbox (.wsb) configuration: one folder shown read-only on the sandbox
        desktop, with networking, clipboard, printers, microphone, camera and the virtual
        GPU switched off. Optionally one more folder the sandbox may write to (Desktop\Output).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$HostFolder,

        [string]$SandboxFolder = 'C:\Users\WDAGUtilityAccount\Desktop\ToTest',

        # Only run-isolated -AllowNetwork sets this, after the user said yes.
        [switch]$AllowNetwork,

        # Only run-isolated -Sandbox -OutputFolder sets this: one folder the sandbox may write to.
        [string]$OutputHostFolder = ''
    )

    $lines = @(
        '<Configuration>'
        "  <Networking>$(if ($AllowNetwork) { 'Enable' } else { 'Disable' })</Networking>"
        '  <vGPU>Disable</vGPU>'
        '  <ClipboardRedirection>Disable</ClipboardRedirection>'
        '  <PrinterRedirection>Disable</PrinterRedirection>'
        '  <AudioInput>Disable</AudioInput>'
        '  <VideoInput>Disable</VideoInput>'
        '  <MappedFolders>'
        '    <MappedFolder>'
        "      <HostFolder>$([System.Security.SecurityElement]::Escape($HostFolder))</HostFolder>"
        "      <SandboxFolder>$([System.Security.SecurityElement]::Escape($SandboxFolder))</SandboxFolder>"
        '      <ReadOnly>true</ReadOnly>'
        '    </MappedFolder>'
    )
    if ($OutputHostFolder) {
        $lines += @(
            '    <MappedFolder>'
            "      <HostFolder>$([System.Security.SecurityElement]::Escape($OutputHostFolder))</HostFolder>"
            '      <SandboxFolder>C:\Users\WDAGUtilityAccount\Desktop\Output</SandboxFolder>'
            '      <ReadOnly>false</ReadOnly>'
            '    </MappedFolder>'
        )
    }
    $lines += @(
        '  </MappedFolders>'
        '</Configuration>'
    )
    return ($lines -join "`r`n")
}

function Start-HLSandbox {
    <#
    .SYNOPSIS
        Opens Windows Sandbox with a .wsb file (kept separate so tests can replace it).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only called after Confirm-HLContinue returned yes.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    Start-Process -FilePath (Get-HLSandboxProgramPath) -ArgumentList ('"{0}"' -f $ConfigPath)
}

function Start-HLInstallerSandboxTest {
    <#
    .SYNOPSIS
        Copies one file to a staging folder and opens Windows Sandbox with that folder shown
        read-only and no network. Does not ask: callers ask first. Refuses to open the sandbox
        when the staged copy is missing or the settings file is not valid; Problem says why.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only called after Confirm-HLContinue returned yes.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [datetime]$Now = (Get-Date)
    )

    $stage = Join-Path -Path (Join-Path -Path (Get-HLDataRoot) -ChildPath 'sandbox') -ChildPath $Now.ToString('yyyyMMdd-HHmmss')
    $files = Join-Path -Path $stage -ChildPath 'files'
    $config = Join-Path -Path $stage -ChildPath 'test.wsb'
    $result = [pscustomobject]@{ Stage = $stage; Files = $files; Config = $config; Launched = $false; Problem = ''; Summary = '' }

    $null = New-Item -ItemType Directory -Path $files -Force
    try { Copy-Item -LiteralPath $Path -Destination $files -ErrorAction Stop }
    catch {
        $result.Problem = "the file could not be copied to $files ($($_.Exception.Message)). $(ConvertTo-HLSentenceStart (Get-HLAntivirusText -Topic Name)) may have blocked it; check Quarantine."
        return $result
    }
    Wait-HLStageSettle
    $result.Problem = Get-HLSandboxFolderProblem -Folder $files -ExpectedFrom $Path
    if ($result.Problem) { return $result }

    Write-HLSandboxConfig -Path $config -Text (Get-HLSandboxConfigText -HostFolder $files)
    $bad = @(Test-HLSandboxConfigFile -Path $config)
    if ($bad.Count -gt 0) {
        $result.Problem = "the sandbox settings file $config is not valid: $($bad -join '; ')"
        return $result
    }
    $result.Summary = Get-HLSandboxLaunchSummary -Folder $files -ConfigPath $config
    Start-HLSandbox -ConfigPath $config
    $result.Launched = $true
    return $result
}

function Invoke-HLInstallerSandboxOffer {
    <#
    .SYNOPSIS
        Offers to open the installer in Windows Sandbox. Asks first; returns one finding
        saying what happened. The installer is not started: you start it inside the sandbox.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [datetime]$Now = (Get-Date)
    )

    $source = 'Windows Sandbox'
    if (-not (Test-Path -LiteralPath (Get-HLSandboxProgramPath) -PathType Leaf)) {
        return New-HLFinding -Severity Info -Source $source -Title 'A Windows Sandbox test run was not offered: Windows Sandbox is not switched on' `
            -Advice ((Get-HLAddonAdvice -Id 'safe-box') + ' The admin step is run in an ADMIN window you open yourself, then restart.')
    }

    $name = Split-Path -Leaf $Path
    $yes = Confirm-HLContinue -Question "Open Windows Sandbox with a copy of $name so you can test-run it there first?" `
        -GivesUp "A copy of the file is put in $(Join-Path (Get-HLDataRoot) 'sandbox') and stays there until you delete it. The sandbox has no network, so installers that download the real program will fail there. Nothing in the sandbox can change this PC, and everything in it is gone when you close its window."
    if (-not $yes) {
        return New-HLFinding -Severity Info -Source $source -Title 'Windows Sandbox test run: offered, not started (you answered No)'
    }

    $leftover = Resolve-HLSandboxLeftover
    if ($leftover.Blocked) {
        return New-HLFinding -Severity Amber -Source $source -Title "Windows Sandbox test run: not started, because $($leftover.Reason)" -Advice $leftover.Advice
    }
    $run = Start-HLInstallerSandboxTest -Path $Path -Now $Now
    $stage = $run.Stage
    if (-not $run.Launched) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Windows Sandbox was not opened: the test copy is not ready' `
            -Detail "Reason: $($run.Problem)" `
            -Advice "Nothing was started. Open $(Get-HLAntivirusText -Topic Quarantine) and look for $name. If it is there, $(Get-HLAntivirusText -Topic Name) judged the file to be harmful: do not run it. Staging folder: $stage"
    }
    if (-not (Wait-HLSandboxStart)) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Windows Sandbox was started but did not stay open' `
            -Detail "Staged copy on this PC: $stage" `
            -Advice ('If Windows showed an error about a missing feature or virtualization: ' + (Get-HLAddonAdvice -Id 'safe-box') + ' The admin step is run in an ADMIN window you open yourself, then restart.')
    }
    $gone = Get-HLSandboxFolderProblem -Folder $run.Files -ExpectedFrom $Path
    if ($gone) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Windows Sandbox opened, but the test copy has since disappeared' `
            -Detail "Reason: $gone The ToTest folder in the sandbox will be empty." `
            -Advice "Close the sandbox. Open $(Get-HLAntivirusText -Topic Quarantine) and look for $name. If it is there, do not run the file."
    }

    New-HLFinding -Severity Info -Source $source -Title 'Windows Sandbox was opened with a copy of the file' `
        -Detail ("The copy is in the ToTest folder on the sandbox desktop (read-only, no network). Start it there yourself and watch what it does. $($run.Summary) $($leftover.Note)".Trim()) `
        -Advice "A clean run in the sandbox is a good sign, not proof. Close the sandbox BEFORE you delete $stage - the sandbox shows that folder live, so deleting it first empties ToTest. If ToTest is empty and the folder is still there, check $(Get-HLAntivirusQuarantineName)."
}
