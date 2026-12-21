Set-StrictMode -Version Latest

# lockdown-audit: four questions about the computer itself, asked on Windows, Linux and macOS.
# Is the system disk encrypted, is a firewall on, is the built-in protection against bad programs
# on, and does the computer accept sign-ins from the network. Everything here only reads, from a
# normal account. An answer that cannot be had is "not checked", by name; it is never a pass.

# ---- The small readers. Each asks the system one thing, so the tests can stand in for it. ----

function Get-HLSystemDriveProtection {
    <#
    .SYNOPSIS
        Windows: what Explorer knows about BitLocker on the system drive, as a number
        (1 on, 2 off, 3 being encrypted, 4 being decrypted, 5 suspended, 6 and 7 on but
        locked). $null when Windows does not say. A normal account can ask this.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param()

    $drive = [string](Get-HLEnvironmentValue -Name 'SystemDrive')
    if (-not $drive) { return $null }
    $shell = New-Object -ComObject Shell.Application
    try {
        $item = $shell.NameSpace($drive)
        if ($null -eq $item) { return $null }
        $value = $item.Self.ExtendedProperty('System.Volume.BitLockerProtection')
        if ($null -eq $value) { return $null }
        return [int]$value
    }
    finally { $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
}

function Get-HLRootDiskLayer {
    <#
    .SYNOPSIS
        Linux: the layers under the system's root folder, from the mounted device down to the
        disk, as rows with Type and FileSystem (what lsblk calls TYPE and FSTYPE). Throws, with
        a plain sentence, when that cannot be found out.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    foreach ($tool in 'findmnt', 'lsblk') {
        if (-not (Test-HLCommandFound -Name $tool)) { throw "the program $tool is not installed" }
    }
    $mount = Invoke-HLNative -FilePath 'findmnt' -ArgumentList @('-n', '-o', 'SOURCE', '/') -TimeoutSeconds 15
    $device = (([string]$mount.StdOut) -split "`n" | Select-Object -First 1).Trim() -replace '\[.*\]$', ''
    if ($mount.ExitCode -ne 0 -or -not $device) { throw 'the system could not say which device holds its files' }
    if (-not $device.StartsWith('/dev/')) { throw "the system's files are on '$device', which is not a disk HaltLaunch can follow" }
    $layers = Invoke-HLNative -FilePath 'lsblk' -ArgumentList @('-s', '-n', '-r', '-o', 'TYPE,FSTYPE', $device) -TimeoutSeconds 15
    if ($layers.ExitCode -ne 0) { throw "lsblk could not describe $device" }
    foreach ($line in (([string]$layers.StdOut) -split "`n")) {
        $words = @($line.Trim() -split '\s+' | Where-Object { $_ })
        if ($words.Count -eq 0) { continue }
        [pscustomobject]@{ Type = [string]$words[0]; FileSystem = $(if ($words.Count -gt 1) { [string]$words[1] } else { '' }) }
    }
}

function Get-HLToolAnswer {
    <#
    .SYNOPSIS
        Runs one of the system's own read-only status programs and gives back what it said, as
        one line of text. Throws when the program is not there or did not answer.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$FilePath,
        [string[]]$ArgumentList = @()
    )

    $found = if ([System.IO.Path]::IsPathRooted($FilePath)) { Test-Path -LiteralPath $FilePath -PathType Leaf } else { Test-HLCommandFound -Name $FilePath }
    if (-not $found) { throw "the program $FilePath is not there" }
    $result = Invoke-HLNative -FilePath $FilePath -ArgumentList $ArgumentList -TimeoutSeconds 15
    if ($result.TimedOut) { throw "$FilePath did not answer in time" }
    (([string]$result.StdOut + "`n" + [string]$result.StdErr) -replace '\s+', ' ').Trim()
}

function Get-HLWindowsFirewallProfile {
    <#
    .SYNOPSIS
        Windows: the firewall's three profiles as rows with Name (Domain, Private, Public) and
        Enabled, as they are in force now. Throws when Windows cannot answer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    foreach ($item in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
        [pscustomobject]@{ Name = [string]$item.Name; Enabled = ([string]$item.Enabled -eq 'True') }
    }
}

function Get-HLFirewallProduct {
    <#
    .SYNOPSIS
        Windows: the firewalls other than Windows Firewall that are registered with Windows
        Security Center, as rows with Name and Enabled. None is an empty answer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    foreach ($item in @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'FirewallProduct' -ErrorAction Stop)) {
        [pscustomobject]@{ Name = [string]$item.displayName; Enabled = ((([long]$item.productState) -band 0x1000) -ne 0) }
    }
}

function Get-HLLinuxFirewallState {
    <#
    .SYNOPSIS
        Linux: which of the usual firewalls is switched on, as an object with Firewalld, Ufw and
        Nftables ($true, $false, or $null when it could not be told) and Asked (at least one of
        them could be told).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$UfwFile = '/etc/ufw/ufw.conf'
    )

    $firewalld = $null; $nftables = $null; $ufw = $null
    if ((Test-HLCommandFound -Name 'systemctl') -and (Test-Path -LiteralPath '/run/systemd/system' -PathType Container)) {
        $firewalld = ((Invoke-HLNative -FilePath 'systemctl' -ArgumentList @('is-active', 'firewalld') -TimeoutSeconds 15).StdOut -match '^\s*active\s*$')
        $nftables = ((Invoke-HLNative -FilePath 'systemctl' -ArgumentList @('is-active', 'nftables') -TimeoutSeconds 15).StdOut -match '^\s*active\s*$')
    }
    if (Test-Path -LiteralPath $UfwFile -PathType Leaf) {
        try { $ufw = [bool](@(Get-Content -LiteralPath $UfwFile -ErrorAction Stop) -match '^\s*ENABLED\s*=\s*"?yes"?\s*$') }
        catch { Write-Verbose "Could not read ${UfwFile}: $($_.Exception.Message)" }
    }
    [pscustomobject]@{ Firewalld = $firewalld; Ufw = $ufw; Nftables = $nftables; Asked = ($null -ne $firewalld -or $null -ne $ufw) }
}

function Get-HLKernelFlag {
    <#
    .SYNOPSIS
        Linux: the text of one of the kernel's small status files, trimmed, or $null when the
        file is not there or cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory = $true)] [string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try { return ([string](Get-Content -LiteralPath $Path -Raw -ErrorAction Stop)).Trim() }
    catch { return $null }
}

# ---- The four checks. ---------------------------------------------------------------------

function Get-HLDiskEncryptionFinding {
    <#
    .SYNOPSIS
        Is the disk the system runs from encrypted? BitLocker or device encryption on Windows,
        LUKS on Linux, FileVault on macOS.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Disk encryption'
    $why = 'Without it, anyone who takes this computer or its disk can read your files without your password.'
    $keep = 'HaltLaunch never changes this for you. What you give up: you need the recovery key (or the passphrase) if the disk cannot be unlocked, so keep it somewhere safe that is not this computer.'
    $gap = { param([string]$Reason) New-HLFinding -Severity Gap -Source $source -Id 'disk-encryption' -Title 'Disk encryption was NOT checked' -Detail "Reason: $Reason." -Advice 'Look yourself in the system''s own settings.' }

    if (Test-HLWindows) {
        $state = $null
        try { $state = Get-HLSystemDriveProtection } catch { return (& $gap $_.Exception.Message) }
        $drive = [string](Get-HLEnvironmentValue -Name 'SystemDrive')
        $where = 'Settings > Privacy & security > Device encryption, or search for "Manage BitLocker".'
        switch ($state) {
            1 { return New-HLFinding -Severity Green -Source $source -Title "The system drive ($drive) is encrypted" }
            3 { return New-HLFinding -Severity Info -Source $source -Title "The system drive ($drive) is being encrypted right now" -Detail 'It is not fully protected until that has finished.' }
            2 { return New-HLFinding -Severity Amber -Source $source -Id 'disk-not-encrypted' -Title "The system drive ($drive) is not encrypted" -Detail $why -Advice "To switch it on: $where $keep" }
            4 { return New-HLFinding -Severity Amber -Source $source -Id 'disk-not-encrypted' -Title "The system drive ($drive) is being decrypted" -Detail $why -Advice "To switch encryption back on: $where $keep" }
            5 { return New-HLFinding -Severity Amber -Source $source -Id 'disk-encryption-suspended' -Title "Encryption of the system drive ($drive) is suspended" -Detail 'The drive is encrypted, but the key is kept unprotected on it for now, so it can be read without your password. Windows does this during some updates and switches it back on after a restart.' -Advice "If it stays like this after a restart, switch it back on: $where" }
            { $_ -in 6, 7 } { return New-HLFinding -Severity Green -Source $source -Title "The system drive ($drive) is encrypted" }
            default { return (& $gap 'Windows did not say whether the system drive is encrypted') }
        }
    }
    if (Test-HLMacOS) {
        $said = ''
        try { $said = Get-HLToolAnswer -FilePath '/usr/bin/fdesetup' -ArgumentList @('status') } catch { return (& $gap $_.Exception.Message) }
        if ($said -match 'FileVault is On') { return New-HLFinding -Severity Green -Source $source -Title 'The system disk is encrypted (FileVault is on)' }
        if ($said -match 'FileVault is Off') {
            return New-HLFinding -Severity Amber -Source $source -Id 'disk-not-encrypted' -Title 'The system disk is not encrypted (FileVault is off)' -Detail $why `
                -Advice "To switch it on: System Settings > Privacy & Security > FileVault. $keep"
        }
        return (& $gap 'fdesetup gave an answer HaltLaunch does not know')
    }
    $layers = @()
    try { $layers = @(Get-HLRootDiskLayer) } catch { return (& $gap $_.Exception.Message) }
    if ($layers.Count -eq 0) { return (& $gap 'the system named no disk under its files') }
    if (@($layers | Where-Object { $_.Type -eq 'crypt' -or $_.FileSystem -eq 'crypto_LUKS' }).Count -gt 0) {
        return New-HLFinding -Severity Green -Source $source -Title 'The system disk is encrypted (LUKS)'
    }
    New-HLFinding -Severity Amber -Source $source -Id 'disk-not-encrypted' -Title 'The system disk is not encrypted' `
        -Detail "$why Looked at: the device that holds the system's files and every layer under it. Encryption inside the file system itself (ZFS, fscrypt) and an encrypted home folder are not looked at." `
        -Advice "Most systems can only encrypt the disk when they are installed. Your system's own guide says how. $keep"
}

function Get-HLFirewallFinding {
    <#
    .SYNOPSIS
        Is a firewall switched on? Windows Firewall (or another firewall Windows knows about),
        firewalld, ufw or the nftables service on Linux, the application firewall on macOS.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Firewall'
    $why = 'Without a firewall, every program on this computer that listens can be reached by every other device on the same network.'
    $gap = { param([string]$Reason) New-HLFinding -Severity Gap -Source $source -Id 'firewall' -Title 'The firewall was NOT checked' -Detail "Reason: $Reason." -Advice 'Look yourself in the system''s own settings.' }

    if (Test-HLWindows) {
        $profiles = @()
        try { $profiles = @(Get-HLWindowsFirewallProfile) } catch { return (& $gap "Windows could not be asked: $($_.Exception.Message)") }
        if ($profiles.Count -eq 0) { return (& $gap 'Windows named no firewall profile') }
        $off = @($profiles | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
        if ($off.Count -eq 0) { return New-HLFinding -Severity Green -Source $source -Title "Windows Firewall is on for every kind of network ($(@($profiles.Name) -join ', '))" }
        $others = @()
        try { $others = @(Get-HLFirewallProduct | Where-Object { $_.Enabled }) } catch { Write-Verbose "Other firewalls could not be listed: $($_.Exception.Message)" }
        if ($others.Count -gt 0) {
            $name = ConvertTo-HLSafeText -Text ([string]$others[0].Name) -MaxLength 60 -SingleLine
            return New-HLFinding -Severity Green -Source $source -Title "A firewall is on: $name" `
                -Detail "Windows Firewall is off for: $($off -join ', '). That is usual when another firewall is in charge. Windows says $name is switched on; HaltLaunch does not look inside it."
        }
        return New-HLFinding -Severity Amber -Source $source -Id 'firewall-off' -Title "Windows Firewall is off for: $($off -join ', ')" -Detail "$why Windows names no other firewall that is switched on." `
            -Advice 'To switch it on: Windows Security > Firewall & network protection. HaltLaunch never changes this for you. What you give up: a program that other devices connect to may need to be allowed there.'
    }
    if (Test-HLMacOS) {
        $said = ''
        try { $said = Get-HLToolAnswer -FilePath '/usr/libexec/ApplicationFirewall/socketfilterfw' -ArgumentList @('--getglobalstate') } catch { return (& $gap $_.Exception.Message) }
        if ($said -match 'State = [12]\b' -or $said -match 'Firewall is enabled') { return New-HLFinding -Severity Green -Source $source -Title 'The macOS firewall is on' }
        if ($said -match 'State = 0\b' -or $said -match 'Firewall is disabled') {
            return New-HLFinding -Severity Amber -Source $source -Id 'firewall-off' -Title 'The macOS firewall is off' -Detail $why `
                -Advice 'To switch it on: System Settings > Network > Firewall. HaltLaunch never changes this for you. What you give up: a program that other devices connect to will ask to be allowed.'
        }
        return (& $gap 'the firewall gave an answer HaltLaunch does not know')
    }
    $state = Get-HLLinuxFirewallState
    if ($state.Firewalld) { return New-HLFinding -Severity Green -Source $source -Title 'A firewall is on: firewalld' }
    if ($state.Ufw) { return New-HLFinding -Severity Green -Source $source -Title 'A firewall is on: ufw' }
    if ($state.Nftables) {
        return New-HLFinding -Severity Green -Source $source -Title 'A firewall is on: the nftables service' -Detail 'Its rules need administrator rights to read, so HaltLaunch does not look at what they allow.'
    }
    if (-not $state.Asked) { return (& $gap 'this computer does not run systemd and has no ufw settings file, so nothing could be asked') }
    New-HLFinding -Severity Amber -Source $source -Id 'firewall-off' -Title 'No firewall is switched on' `
        -Detail "$why Looked for: firewalld, ufw and the nftables service. Rules someone set by hand need administrator rights to read and are not counted." `
        -Advice 'To switch one on, run it yourself (asks for your password): sudo ufw enable   or   sudo systemctl enable --now firewalld, whichever your system has. HaltLaunch never does this for you. What you give up: a program that other devices connect to may need to be allowed there.'
}

function Get-HLMalwareProtectionFinding {
    <#
    .SYNOPSIS
        Is the system's built-in protection against bad programs switched on? The antivirus
        Windows knows about; Gatekeeper and System Integrity Protection on macOS; AppArmor or
        SELinux on Linux, which has no built-in scanner.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Malware protection'
    $gap = { param([string]$Id, [string]$What, [string]$Reason) New-HLFinding -Severity Gap -Source $source -Id $Id -Title "$What NOT checked" -Detail "Reason: $Reason." -Advice 'Look yourself in the system''s own settings.' }

    if (Test-HLWindows) {
        $rows = @()
        try { $rows = @(Get-HLAntivirusProduct | Where-Object { $null -ne $_ }) }
        catch { return (& $gap 'malware-protection' 'The antivirus was' "Windows could not be asked which antivirus is on this PC: $($_.Exception.Message)") }
        $on = @($rows | Where-Object { $_.Enabled })
        if ($on.Count -eq 0) {
            return New-HLFinding -Severity Amber -Source $source -Id 'antivirus-off' -Title 'No antivirus is switched on' `
                -Detail $(if ($rows.Count -eq 0) { 'Windows names no antivirus on this PC.' } else { "Windows names $($rows.Count) antivirus product(s), and none is switched on." }) `
                -Advice 'Microsoft Defender is built in and free: switch it on in Windows Security > Virus & threat protection. HaltLaunch never changes this for you.'
        }
        foreach ($row in $on) {
            $name = ConvertTo-HLSafeText -Text ([string]$row.Name) -MaxLength 60 -SingleLine
            if (-not $name) { $name = 'An antivirus with no name' }
            if ($row.UpToDate) { New-HLFinding -Severity Green -Source $source -Title "$name is switched on and up to date" }
            else {
                New-HLFinding -Severity Amber -Source $source -Id 'antivirus-out-of-date' -Title "$name is switched on, but Windows says it is not up to date" `
                    -Detail 'An antivirus with old definitions does not know recent malware.' -Advice "Open $name and let it update. HaltLaunch never changes this for you."
            }
        }
        return
    }
    if (Test-HLMacOS) {
        try {
            $said = Get-HLToolAnswer -FilePath '/usr/sbin/spctl' -ArgumentList @('--status')
            if ($said -match 'assessments enabled') { New-HLFinding -Severity Green -Source $source -Title 'Gatekeeper is on (macOS checks a downloaded program before it first runs)' }
            elseif ($said -match 'assessments disabled') {
                New-HLFinding -Severity Amber -Source $source -Id 'gatekeeper-off' -Title 'Gatekeeper is off' -Detail 'macOS no longer checks a downloaded program before it first runs.' `
                    -Advice 'To switch it back on, run it yourself (asks for your password): sudo spctl --global-enable. HaltLaunch never does this for you.'
            }
            else { & $gap 'gatekeeper' 'Gatekeeper was' 'spctl gave an answer HaltLaunch does not know' }
        }
        catch { & $gap 'gatekeeper' 'Gatekeeper was' $_.Exception.Message }
        try {
            $said = Get-HLToolAnswer -FilePath '/usr/bin/csrutil' -ArgumentList @('status')
            if ($said -match 'status:\s*enabled') { New-HLFinding -Severity Green -Source $source -Title 'System Integrity Protection is on' }
            elseif ($said -match 'status:\s*disabled') {
                New-HLFinding -Severity Amber -Source $source -Id 'sip-off' -Title 'System Integrity Protection is off' -Detail 'Programs with administrator rights can change macOS''s own files.' `
                    -Advice 'To switch it back on: start the Mac in Recovery, open Terminal there and run: csrutil enable. HaltLaunch never does this for you.'
            }
            else { & $gap 'system-integrity-protection' 'System Integrity Protection was' 'csrutil gave an answer HaltLaunch does not know' }
        }
        catch { & $gap 'system-integrity-protection' 'System Integrity Protection was' $_.Exception.Message }
        return
    }
    $note = 'Linux has no built-in malware scanner. This is the built-in protection that limits what each program may touch.'
    $selinux = Get-HLKernelFlag -Path '/sys/fs/selinux/enforce'
    $apparmor = Get-HLKernelFlag -Path '/sys/module/apparmor/parameters/enabled'
    if ($selinux -eq '1') { return New-HLFinding -Severity Green -Source $source -Title 'SELinux is on and enforcing' -Detail $note }
    if ($apparmor -eq 'Y') { return New-HLFinding -Severity Green -Source $source -Title 'AppArmor is on' -Detail $note }
    if ($selinux -eq '0') {
        return New-HLFinding -Severity Amber -Source $source -Id 'selinux-permissive' -Title 'SELinux is only watching (permissive), not stopping anything' -Detail $note `
            -Advice 'To have it enforce again, run it yourself (asks for your password): sudo setenforce 1, and set SELINUX=enforcing in /etc/selinux/config. HaltLaunch never does this for you. What you give up: a program that SELinux was only warning about will be stopped.'
    }
    New-HLFinding -Severity Amber -Source $source -Id 'no-program-confinement' -Title 'Neither AppArmor nor SELinux is switched on' -Detail $note `
        -Advice 'Your system''s own guide says how to switch on the one it ships with. HaltLaunch never does this for you.'
}

function Get-HLRemoteAccessFinding {
    <#
    .SYNOPSIS
        Does this computer accept sign-ins from the network? Looks at what listens on the usual
        ports for SSH, Remote Desktop, screen sharing and remote management, on addresses other
        devices can reach.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Remote access'
    $mac = Test-HLMacOS
    $windows = Test-HLWindows
    $ports = [ordered]@{
        '22' = @{ Name = $(if ($mac) { 'Remote Login (SSH)' } else { 'SSH' }); Off = $(if ($windows) { 'Settings > System > Optional features: remove "OpenSSH Server", or stop the service "OpenSSH SSH Server"' } elseif ($mac) { 'System Settings > General > Sharing > Remote Login' } else { 'run it yourself (asks for your password): sudo systemctl disable --now ssh   (the service is called sshd on some systems)' }) }
        '3389' = @{ Name = 'Remote Desktop'; Off = $(if ($windows) { 'Settings > System > Remote Desktop' } elseif ($mac) { 'close or remove the program that offers it' } else { 'your desktop''s Sharing settings, or run it yourself (asks for your password): sudo systemctl disable --now xrdp' }) }
        '5900' = @{ Name = $(if ($mac) { 'Screen Sharing' } else { 'screen sharing (VNC)' }); Off = $(if ($mac) { 'System Settings > General > Sharing > Screen Sharing' } elseif ($windows) { 'close or remove the screen-sharing program' } else { 'your desktop''s Sharing settings, or close the screen-sharing program' }) }
        '3283' = @{ Name = 'Remote Management'; Off = $(if ($mac) { 'System Settings > General > Sharing > Remote Management' } else { 'close or remove the program that offers it' }) }
        '5985' = @{ Name = 'Windows Remote Management'; Off = $(if ($windows) { 'an ADMIN PowerShell window (run it yourself): Disable-PSRemoting -Force; Stop-Service WinRM; Set-Service WinRM -StartupType Disabled' } else { 'close or remove the program that offers it' }) }
        '5986' = @{ Name = 'Windows Remote Management (encrypted)'; Off = $(if ($windows) { 'an ADMIN PowerShell window (run it yourself): Disable-PSRemoting -Force; Stop-Service WinRM; Set-Service WinRM -StartupType Disabled' } else { 'close or remove the program that offers it' }) }
    }
    $listeners = @()
    try { $listeners = @(Get-HLNetworkListener -Protocol TCP) }
    catch {
        return New-HLFinding -Severity Gap -Source $source -Id 'remote-access' -Title 'Remote access was NOT checked' -Detail "Reason: the system could not say what it is listening on: $($_.Exception.Message)." `
            -Advice 'Look yourself in the system''s own sharing and remote-access settings.'
    }
    $open = @($listeners | Where-Object { $ports.Contains([string][int]$_.LocalPort) -and ([string]$_.LocalAddress) -notmatch '^(127\.|::1$|\[::1\])' })
    $found = @($open | ForEach-Object { [int]$_.LocalPort } | Sort-Object -Unique)
    if ($found.Count -eq 0) {
        return New-HLFinding -Severity Green -Source $source -Title 'Nothing accepts remote sign-ins from the network' `
            -Detail 'Looked for: SSH (port 22), Remote Desktop (3389), screen sharing (5900), Remote Management (3283) and Windows Remote Management (5985, 5986), listening on an address other devices can reach.'
    }
    foreach ($port in $found) {
        $entry = $ports[[string]$port]
        New-HLFinding -Severity Amber -Source $source -Id "remote-access-$port" -Title "This computer accepts $($entry.Name) connections from the network (TCP port $port)" `
            -Detail 'Anyone who can reach this computer on the network can try to sign in that way. That is fine when you use it and it is a risk when you do not.' `
            -Advice "If you do not use it, switch it off: $($entry.Off). HaltLaunch never changes this for you. What you give up: connecting to this computer from another device that way."
    }
}
