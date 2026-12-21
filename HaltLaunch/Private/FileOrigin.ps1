Set-StrictMode -Version Latest

# Who vouches for a program file? Windows: its Authenticode signature. macOS: its code
# signature (codesign). Linux has no signature inside a program, so the nearest honest answer is
# used: was this file put there by the system's own package manager (dpkg, rpm or pacman)?
# That says where the file came from. It does not prove the file is still what the package
# shipped; HaltLaunch does not claim that.
#
# Every answer has the same shape: Status ('Valid', 'NotSigned', 'HashMismatch' or
# 'UnknownError'), Name (the signer, or the package) and Kind ('signature' or 'package').

function Get-HLPackageOwnerTool {
    <#
    .SYNOPSIS
        The package manager this Linux system keeps its installed files in: dpkg-query, rpm or
        pacman, or '' when none of them is here.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    foreach ($tool in 'dpkg-query', 'rpm', 'pacman') {
        if (Test-HLCommandFound -Name $tool) { return $tool }
    }
    ''
}

function Get-HLPackageOwner {
    <#
    .SYNOPSIS
        The package that installed a file, or '' when the package manager does not know the file.
        Throws when the package manager cannot be asked.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [ValidateSet('dpkg-query', 'rpm', 'pacman')] [string]$Tool
    )

    # A path can never be read as an option: it is always a full path here.
    if (-not $Path.StartsWith('/', [System.StringComparison]::Ordinal)) { return '' }
    # /bin, /sbin and /lib are links into /usr on today's systems, and packages list either form.
    $tries = New-Object System.Collections.Generic.List[string]
    $tries.Add($Path)
    if ($Path -match '^/usr/(bin|sbin|lib|lib64)/') { $tries.Add($Path.Substring(4)) }
    elseif ($Path -match '^/(bin|sbin|lib|lib64)/') { $tries.Add("/usr$Path") }
    foreach ($try in $tries) {
        switch ($Tool) {
            'dpkg-query' {
                $answer = Invoke-HLNative -FilePath 'dpkg-query' -ArgumentList @('-S', '--', $try) -TimeoutSeconds 60
                # "bash: /usr/bin/bash", or "diversion by ..." lines, which name no owner.
                foreach ($line in @(([string]$answer.StdOut) -split "`r?`n")) {
                    if ($answer.ExitCode -eq 0 -and $line -notmatch '^diversion ' -and $line -match '^(.+?): /') { return (@($Matches[1] -split ',\s*')[0] -replace ':[a-z0-9]+$', '') }
                }
                if ($answer.TimedOut -or ($answer.ExitCode -ne 0 -and ([string]$answer.StdErr) -notmatch 'no path found matching')) {
                    throw "dpkg-query did not answer for $try."
                }
            }
            'rpm' {
                $answer = Invoke-HLNative -FilePath 'rpm' -ArgumentList @('-qf', '--queryformat', '%{NAME}\n', '--', $try) -TimeoutSeconds 60
                if ($answer.ExitCode -eq 0) { return @(([string]$answer.StdOut).Trim() -split "`r?`n")[0] }
                if ($answer.TimedOut -or (([string]$answer.StdOut) + ([string]$answer.StdErr)) -notmatch 'is not owned by any package|No such file') { throw "rpm did not answer for $try." }
            }
            'pacman' {
                $answer = Invoke-HLNative -FilePath 'pacman' -ArgumentList @('-Qoq', '--', $try) -TimeoutSeconds 60
                if ($answer.ExitCode -eq 0) { return @(([string]$answer.StdOut).Trim() -split "`r?`n")[0] }
                if ($answer.TimedOut -or ([string]$answer.StdErr) -notmatch 'No package owns|failed to (find|read)') { throw "pacman did not answer for $try." }
            }
        }
    }
    ''
}

function Get-HLCodesignInfo {
    <#
    .SYNOPSIS
        macOS: is the file's code signature valid, and who signed it? A signature anyone can
        make for themselves ("ad hoc") counts as not signed.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $verify = Invoke-HLNative -FilePath 'codesign' -ArgumentList @('--verify', '--strict', '--', $Path) -TimeoutSeconds 120
    $said = ([string]$verify.StdErr) + ([string]$verify.StdOut)
    if ($verify.TimedOut) { return [pscustomobject]@{ Status = 'UnknownError'; Name = ''; Kind = 'signature' } }
    if ($verify.ExitCode -ne 0) {
        $status = if ($said -match 'not signed at all') { 'NotSigned' }
        elseif ($said -match 'invalid signature|has been modified|sealed resource is missing or invalid|a file was (added|modified)') { 'HashMismatch' }
        else { 'UnknownError' }
        return [pscustomobject]@{ Status = $status; Name = ''; Kind = 'signature' }
    }
    $detail = Invoke-HLNative -FilePath 'codesign' -ArgumentList @('-dv', '--verbose=2', '--', $Path) -TimeoutSeconds 120
    $text = ([string]$detail.StdErr) + "`n" + ([string]$detail.StdOut)
    if ($text -match '(?m)^Signature=adhoc') { return [pscustomobject]@{ Status = 'NotSigned'; Name = ''; Kind = 'signature' } }
    $name = ''
    # The first Authority line is the signer itself; the ones after it are who issued the certificate.
    if ($text -match '(?m)^Authority=(.+)$') { $name = $Matches[1].Trim() }
    [pscustomobject]@{ Status = 'Valid'; Name = $name; Kind = 'signature' }
}

function Get-HLFileVouch {
    <#
    .SYNOPSIS
        Who vouches for this program file, in one shape on every system (see the top of this file).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    if (Test-HLWindows) {
        $info = Get-HLAuthenticodeInfo -Path $Path
        return [pscustomobject]@{ Status = [string]$info.Status; Name = (Get-HLCertificateName -Subject ([string]$info.Subject)); Kind = 'signature'; Subject = [string]$info.Subject }
    }
    if (Test-HLMacOS) {
        $info = Get-HLCodesignInfo -Path $Path
        return [pscustomobject]@{ Status = $info.Status; Name = $info.Name; Kind = 'signature'; Subject = $info.Name }
    }
    $tool = Get-HLPackageOwnerTool
    if (-not $tool) { return [pscustomobject]@{ Status = 'UnknownError'; Name = ''; Kind = 'package'; Subject = '' } }
    $owner = Get-HLPackageOwner -Path $Path -Tool $tool
    [pscustomobject]@{ Status = $(if ($owner) { 'Valid' } else { 'NotSigned' }); Name = $(if ($owner) { "package $owner" } else { '' }); Kind = 'package'; Subject = $owner }
}

function Get-HLVouchWording {
    <#
    .SYNOPSIS
        The words for "vouched for" and "not vouched for" on this system, so a report never
        says "signed" where there is no signature to look at.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    if (Test-HLLinux) {
        return @{
            Some       = 'programs from outside the package manager'
            Count      = '{0} program(s) from outside the package manager'
            Summary    = '{0} installed by the package manager, {1} from outside it'
            Those      = 'Of those'
            NotAccept  = '{0} program(s) the package manager could not be asked about'
            NotAcceptAdvice = 'They are treated as programs from outside the package manager. Run scan-system again; if it stays, the package manager''s own records may be damaged.'
            Why        = 'the system''s package manager does not know this program, so nothing says where it came from'
            WhyUnknown = 'the system''s package manager could not be asked about this program'
            Status     = 'Not from the package manager.'
            Fine       = 'Installed by the package manager and running from a normal program folder'
        }
    }
    $system = Get-HLSystemName
    @{
        Some       = 'unsigned programs'
        Count      = '{0} unsigned program(s)'
        Summary    = '{0} signed, {1} unsigned or badly signed'
        Those      = 'Of the unsigned ones'
        NotAccept  = "{0} program(s) have a signature $system does not accept"
        NotAcceptAdvice = 'Often an expired or self-made certificate. check-installer <path> shows the details for one file.'
        Why        = 'the program is not signed, so nothing says who made it'
        WhyUnknown = 'its signature is not valid'
        Status     = 'Signature: {0}.'
        Fine       = 'Signed by others and running from a normal program folder'
    }
}

function Test-HLProgramFile {
    <#
    .SYNOPSIS
        Linux and macOS: is this file a program? Yes for a compiled program (by its first
        bytes), for a script with a "#!" first line that is marked as runnable, and for the
        installer and package kinds people download.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [System.IO.FileInfo]$File
    )

    if ($File.Extension -in '.AppImage', '.appimage', '.deb', '.rpm', '.run', '.pkg', '.dmg') { return $true }
    $head = New-Object byte[] 4
    try {
        $stream = [System.IO.File]::Open($File.FullName, 'Open', 'Read', 'ReadWrite')
        try { $read = $stream.Read($head, 0, 4) } finally { $stream.Dispose() }
    }
    catch { return $false }
    if ($read -lt 2) { return $false }
    $magic = ('{0:x2}{1:x2}{2:x2}{3:x2}' -f $head[0], $head[1], $head[2], $head[3])
    # ELF (Linux); Mach-O in its four forms and the two-architecture wrapper (macOS).
    if ($read -eq 4 -and $magic -in '7f454c46', 'cffaedfe', 'cefaedfe', 'feedfacf', 'feedface', 'cafebabe') { return $true }
    if ($head[0] -eq 0x23 -and $head[1] -eq 0x21) {
        if ($File.Extension -eq '.sh') { return $true }
        return (Test-HLFileRunnable -Path $File.FullName)
    }
    $false
}

function Test-HLFileRunnable {
    <#
    .SYNOPSIS
        Linux and macOS: does anyone have the right to run this file?
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    try { return (([int][System.IO.File]::GetUnixFileMode($Path) -band 73) -ne 0) }
    catch { return $false }
}
