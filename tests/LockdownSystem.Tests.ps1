# lockdown-audit: is the system disk encrypted, is a firewall on, is the built-in protection
# against bad programs on, and does the computer accept sign-ins from the network. Every answer
# the system would give is replaced here; nothing real is asked.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    function Use-TestPlatform([string]$Name) {
        $script:TestPlatform = $Name
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
    }
    function Get-Check([string]$Name) { , @(InModuleScope HaltLaunch -Parameters @{ N = $Name } { param($N) & $N }) }
}

Describe 'Disk encryption' {
    Context 'Windows' {
        BeforeEach {
            Use-TestPlatform 'Windows'
            Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { 'C:' } -ParameterFilter { $Name -eq 'SystemDrive' }
        }
        It 'answer <State> is <Severity>: <Title>' -ForEach @(
            @{ State = 1; Severity = 'Green'; Title = 'The system drive (C:) is encrypted'; Id = '' }
            @{ State = 6; Severity = 'Green'; Title = 'The system drive (C:) is encrypted'; Id = '' }
            @{ State = 3; Severity = 'Info'; Title = 'The system drive (C:) is being encrypted right now'; Id = '' }
            @{ State = 2; Severity = 'Amber'; Title = 'The system drive (C:) is not encrypted'; Id = 'disk-not-encrypted' }
            @{ State = 4; Severity = 'Amber'; Title = 'The system drive (C:) is being decrypted'; Id = 'disk-not-encrypted' }
            @{ State = 5; Severity = 'Amber'; Title = 'Encryption of the system drive (C:) is suspended'; Id = 'disk-encryption-suspended' }
        ) {
            $script:State = $State
            Mock -ModuleName HaltLaunch Get-HLSystemDriveProtection { $script:State }
            $f = Get-Check 'Get-HLDiskEncryptionFinding'
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be $Severity
            $f[0].Title | Should -Be $Title
            if ($Id) { (InModuleScope HaltLaunch -Parameters @{ F = $f[0] } { param($F) Get-HLFindingId -Finding $F }) | Should -Be $Id }
        }
        It 'is not checked, never green, when Windows <Why>' -ForEach @(
            @{ Why = 'does not say'; Answer = { $null } }
            @{ Why = 'gives a number HaltLaunch does not know'; Answer = { 0 } }
            @{ Why = 'cannot be asked'; Answer = { throw 'no shell' } }
        ) {
            Mock -ModuleName HaltLaunch Get-HLSystemDriveProtection $Answer
            $f = Get-Check 'Get-HLDiskEncryptionFinding'
            $f[0].Severity | Should -Be 'Gap'
            $f[0].Title | Should -Be 'Disk encryption was NOT checked'
        }
        It 'tells the person where to switch it on and what that gives up, and changes nothing itself' {
            Mock -ModuleName HaltLaunch Get-HLSystemDriveProtection { 2 }
            $f = Get-Check 'Get-HLDiskEncryptionFinding'
            $f[0].Advice | Should -Match 'Device encryption'
            $f[0].Advice | Should -Match 'HaltLaunch never changes this for you\. What you give up:'
        }
    }
    Context 'Linux' {
        BeforeEach { Use-TestPlatform 'Linux' }
        It 'is green when a layer under the system files is an encrypted one' {
            Mock -ModuleName HaltLaunch Get-HLRootDiskLayer {
                [pscustomobject]@{ Type = 'lvm'; FileSystem = 'ext4' }, [pscustomobject]@{ Type = 'crypt'; FileSystem = 'LVM2_member' }, [pscustomobject]@{ Type = 'part'; FileSystem = 'crypto_LUKS' }, [pscustomobject]@{ Type = 'disk'; FileSystem = '' }
            }
            $f = Get-Check 'Get-HLDiskEncryptionFinding'
            $f[0].Severity | Should -Be 'Green'
            $f[0].Title | Should -Be 'The system disk is encrypted (LUKS)'
        }
        It 'is a caution when no layer is encrypted, and says what was not looked at' {
            Mock -ModuleName HaltLaunch Get-HLRootDiskLayer { [pscustomobject]@{ Type = 'part'; FileSystem = 'ext4' }, [pscustomobject]@{ Type = 'disk'; FileSystem = '' } }
            $f = Get-Check 'Get-HLDiskEncryptionFinding'
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Title | Should -Be 'The system disk is not encrypted'
            $f[0].Detail | Should -Match 'ZFS, fscrypt'
        }
        It 'is not checked when the disk cannot be followed' {
            Mock -ModuleName HaltLaunch Get-HLRootDiskLayer { throw "the system's files are on 'overlay', which is not a disk HaltLaunch can follow" }
            $f = Get-Check 'Get-HLDiskEncryptionFinding'
            $f[0].Severity | Should -Be 'Gap'
            $f[0].Detail | Should -Match "on 'overlay'"
        }
        It 'reads the layers from findmnt and lsblk, and drops a btrfs subvolume mark' {
            Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }
            $script:Asked = @()
            Mock -ModuleName HaltLaunch Invoke-HLNative {
                $script:Asked += , (@($FilePath) + @($ArgumentList))
                if ($FilePath -eq 'findmnt') { return [pscustomobject]@{ ExitCode = 0; StdOut = "/dev/mapper/root[/@]`n"; StdErr = ''; TimedOut = $false } }
                [pscustomobject]@{ ExitCode = 0; StdOut = "crypt btrfs`npart crypto_LUKS`ndisk `n"; StdErr = ''; TimedOut = $false }
            }
            $layers = @(InModuleScope HaltLaunch { Get-HLRootDiskLayer })
            $layers.Count | Should -Be 3
            $layers[1].FileSystem | Should -Be 'crypto_LUKS'
            $layers[2].FileSystem | Should -Be ''
            $script:Asked[1][-1] | Should -Be '/dev/mapper/root'
        }
        It 'says so when the files are not on a disk it can follow' {
            Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }
            Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = "overlay`n"; StdErr = ''; TimedOut = $false } }
            { InModuleScope HaltLaunch { Get-HLRootDiskLayer } } | Should -Throw "*'overlay'*"
        }
    }
    Context 'macOS' {
        BeforeEach { Use-TestPlatform 'MacOS' }
        It 'FileVault "<Said>" is <Severity>' -ForEach @(
            @{ Said = 'FileVault is On.'; Severity = 'Green' }
            @{ Said = 'FileVault is Off.'; Severity = 'Amber' }
            @{ Said = 'something new'; Severity = 'Gap' }
        ) {
            $script:Said = $Said
            Mock -ModuleName HaltLaunch Get-HLToolAnswer { $script:Said }
            (Get-Check 'Get-HLDiskEncryptionFinding')[0].Severity | Should -Be $Severity
        }
        It 'is not checked when the tool is not there' {
            Mock -ModuleName HaltLaunch Get-HLToolAnswer { throw 'the program /usr/bin/fdesetup is not there' }
            (Get-Check 'Get-HLDiskEncryptionFinding')[0].Severity | Should -Be 'Gap'
        }
    }
}

Describe 'Firewall' {
    Context 'Windows' {
        BeforeEach { Use-TestPlatform 'Windows' }
        It 'is green when every profile is on' {
            Mock -ModuleName HaltLaunch Get-HLWindowsFirewallProfile { 'Domain', 'Private', 'Public' | ForEach-Object { [pscustomobject]@{ Name = $_; Enabled = $true } } }
            Mock -ModuleName HaltLaunch Get-HLFirewallProduct { throw 'must not be asked' }
            $f = Get-Check 'Get-HLFirewallFinding'
            $f[0].Severity | Should -Be 'Green'
            $f[0].Title | Should -Be 'Windows Firewall is on for every kind of network (Domain, Private, Public)'
        }
        It 'is a caution that names the profiles that are off, when no other firewall is on' {
            Mock -ModuleName HaltLaunch Get-HLWindowsFirewallProfile { [pscustomobject]@{ Name = 'Private'; Enabled = $true }, [pscustomobject]@{ Name = 'Public'; Enabled = $false } }
            Mock -ModuleName HaltLaunch Get-HLFirewallProduct { [pscustomobject]@{ Name = 'Example Firewall'; Enabled = $false } }
            $f = Get-Check 'Get-HLFirewallFinding'
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Title | Should -Be 'Windows Firewall is off for: Public'
            (InModuleScope HaltLaunch -Parameters @{ F = $f[0] } { param($F) Get-HLFindingId -Finding $F }) | Should -Be 'firewall-off'
        }
        It 'is green when Windows Firewall is off but Windows says another firewall is on, and says it does not look inside it' {
            Mock -ModuleName HaltLaunch Get-HLWindowsFirewallProfile { [pscustomobject]@{ Name = 'Public'; Enabled = $false } }
            Mock -ModuleName HaltLaunch Get-HLFirewallProduct { [pscustomobject]@{ Name = 'Example Firewall'; Enabled = $true } }
            $f = Get-Check 'Get-HLFirewallFinding'
            $f[0].Severity | Should -Be 'Green'
            $f[0].Title | Should -Be 'A firewall is on: Example Firewall'
            $f[0].Detail | Should -Match 'HaltLaunch does not look inside it'
        }
        It 'is still a caution when the list of other firewalls cannot be had' {
            Mock -ModuleName HaltLaunch Get-HLWindowsFirewallProfile { [pscustomobject]@{ Name = 'Public'; Enabled = $false } }
            Mock -ModuleName HaltLaunch Get-HLFirewallProduct { throw 'no answer' }
            (Get-Check 'Get-HLFirewallFinding')[0].Severity | Should -Be 'Amber'
        }
        It 'is not checked when Windows cannot be asked' {
            Mock -ModuleName HaltLaunch Get-HLWindowsFirewallProfile { throw 'access denied' }
            $f = Get-Check 'Get-HLFirewallFinding'
            $f[0].Severity | Should -Be 'Gap'
            $f[0].Title | Should -Be 'The firewall was NOT checked'
        }
    }
    Context 'Linux' {
        BeforeEach { Use-TestPlatform 'Linux' }
        It 'is <Severity> when the state is <Name>' -ForEach @(
            @{ Name = 'firewalld on'; State = @{ Firewalld = $true; Ufw = $null; Nftables = $false; Asked = $true }; Severity = 'Green'; Title = 'A firewall is on: firewalld' }
            @{ Name = 'ufw on'; State = @{ Firewalld = $false; Ufw = $true; Nftables = $false; Asked = $true }; Severity = 'Green'; Title = 'A firewall is on: ufw' }
            @{ Name = 'the nftables service on'; State = @{ Firewalld = $false; Ufw = $false; Nftables = $true; Asked = $true }; Severity = 'Green'; Title = 'A firewall is on: the nftables service' }
            @{ Name = 'all off'; State = @{ Firewalld = $false; Ufw = $false; Nftables = $false; Asked = $true }; Severity = 'Amber'; Title = 'No firewall is switched on' }
            @{ Name = 'nothing could be asked'; State = @{ Firewalld = $null; Ufw = $null; Nftables = $null; Asked = $false }; Severity = 'Gap'; Title = 'The firewall was NOT checked' }
        ) {
            $script:State = [pscustomobject]$State
            Mock -ModuleName HaltLaunch Get-HLLinuxFirewallState { $script:State }
            $f = Get-Check 'Get-HLFirewallFinding'
            $f[0].Severity | Should -Be $Severity
            $f[0].Title | Should -Be $Title
        }
        It 'says that rules set by hand are not counted' {
            Mock -ModuleName HaltLaunch Get-HLLinuxFirewallState { [pscustomobject]@{ Firewalld = $false; Ufw = $false; Nftables = $false; Asked = $true } }
            (Get-Check 'Get-HLFirewallFinding')[0].Detail | Should -Match 'Rules someone set by hand need administrator rights to read and are not counted'
        }
        It 'reads ufw''s own settings file: "<Line>" is <Expected>' -ForEach @(
            @{ Line = 'ENABLED=yes'; Expected = $true }, @{ Line = 'ENABLED="yes"'; Expected = $true }, @{ Line = 'ENABLED=no'; Expected = $false }, @{ Line = '# ENABLED=yes'; Expected = $false }
        ) {
            Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
            $file = Join-Path $TestDrive "ufw-$([guid]::NewGuid().ToString('N')).conf"
            Set-Content -LiteralPath $file -Value @('# ufw', $Line, 'LOGLEVEL=low')
            $s = InModuleScope HaltLaunch -Parameters @{ F = $file } { param($F) Get-HLLinuxFirewallState -UfwFile $F }
            $s.Ufw | Should -Be $Expected
            $s.Asked | Should -BeTrue
            $s.Firewalld | Should -BeNullOrEmpty
        }
        It 'could ask nothing without systemd and without a ufw file' {
            Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
            (InModuleScope HaltLaunch -Parameters @{ F = (Join-Path $TestDrive 'none.conf') } { param($F) Get-HLLinuxFirewallState -UfwFile $F }).Asked | Should -BeFalse
        }
    }
    Context 'macOS' {
        BeforeEach { Use-TestPlatform 'MacOS' }
        It '"<Said>" is <Severity>' -ForEach @(
            @{ Said = 'Firewall is enabled. (State = 1)'; Severity = 'Green' }
            @{ Said = 'Firewall is blocking all non-essential incoming connections. (State = 2)'; Severity = 'Green' }
            @{ Said = 'Firewall is disabled. (State = 0)'; Severity = 'Amber' }
            @{ Said = 'unexpected'; Severity = 'Gap' }
        ) {
            $script:Said = $Said
            Mock -ModuleName HaltLaunch Get-HLToolAnswer { $script:Said }
            (Get-Check 'Get-HLFirewallFinding')[0].Severity | Should -Be $Severity
        }
    }
}

Describe 'Malware protection' {
    Context 'Windows' {
        BeforeEach { Use-TestPlatform 'Windows' }
        It 'is green for an antivirus that is on and up to date' {
            Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Example Antivirus'; Enabled = $true; UpToDate = $true }, [pscustomobject]@{ Name = 'Windows Defender'; Enabled = $false; UpToDate = $true } }
            $f = Get-Check 'Get-HLMalwareProtectionFinding'
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Green'
            $f[0].Title | Should -Be 'Example Antivirus is switched on and up to date'
        }
        It 'is a caution when it is on but not up to date' {
            Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Example Antivirus'; Enabled = $true; UpToDate = $false } }
            $f = Get-Check 'Get-HLMalwareProtectionFinding'
            $f[0].Severity | Should -Be 'Amber'
            (InModuleScope HaltLaunch -Parameters @{ F = $f[0] } { param($F) Get-HLFindingId -Finding $F }) | Should -Be 'antivirus-out-of-date'
        }
        It 'is a caution when <Why>' -ForEach @(
            @{ Why = 'none is switched on'; Rows = { [pscustomobject]@{ Name = 'Example Antivirus'; Enabled = $false; UpToDate = $true } }; Detail = 'none is switched on' }
            @{ Why = 'Windows names none'; Rows = { }; Detail = 'Windows names no antivirus on this PC' }
        ) {
            Mock -ModuleName HaltLaunch Get-HLAntivirusProduct $Rows
            $f = Get-Check 'Get-HLMalwareProtectionFinding'
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Title | Should -Be 'No antivirus is switched on'
            $f[0].Detail | Should -Match $Detail
        }
        It 'is not checked when Windows cannot be asked' {
            Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { throw 'no answer' }
            (Get-Check 'Get-HLMalwareProtectionFinding')[0].Severity | Should -Be 'Gap'
        }
        It 'shows a product name as plain text only' {
            Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = "Bad$([char]27)[31mName`nsecond line"; Enabled = $true; UpToDate = $true } }
            (Get-Check 'Get-HLMalwareProtectionFinding')[0].Title | Should -Not -Match "$([char]27)|`n"
        }
    }
    Context 'macOS' {
        BeforeEach { Use-TestPlatform 'MacOS' }
        It 'gives one line for Gatekeeper and one for System Integrity Protection' {
            Mock -ModuleName HaltLaunch Get-HLToolAnswer { if ($FilePath -like '*spctl') { 'assessments enabled' } else { 'System Integrity Protection status: enabled.' } }
            $f = Get-Check 'Get-HLMalwareProtectionFinding'
            @($f.Severity) | Should -Be @('Green', 'Green')
            $f[0].Title | Should -Match '^Gatekeeper is on'
            $f[1].Title | Should -Be 'System Integrity Protection is on'
        }
        It 'is a caution for each one that is off' {
            Mock -ModuleName HaltLaunch Get-HLToolAnswer { if ($FilePath -like '*spctl') { 'assessments disabled' } else { 'System Integrity Protection status: disabled.' } }
            $f = Get-Check 'Get-HLMalwareProtectionFinding'
            @($f.Severity) | Should -Be @('Amber', 'Amber')
            @($f | ForEach-Object { InModuleScope HaltLaunch -Parameters @{ F = $_ } { param($F) Get-HLFindingId -Finding $F } }) | Should -Be @('gatekeeper-off', 'sip-off')
        }
        It 'one tool failing does not hide the other' {
            Mock -ModuleName HaltLaunch Get-HLToolAnswer { if ($FilePath -like '*spctl') { throw 'the program /usr/sbin/spctl is not there' } else { 'System Integrity Protection status: enabled.' } }
            $f = Get-Check 'Get-HLMalwareProtectionFinding'
            @($f.Severity) | Should -Be @('Gap', 'Green')
            $f[0].Title | Should -Be 'Gatekeeper was NOT checked'
        }
    }
    Context 'Linux' {
        BeforeEach { Use-TestPlatform 'Linux' }
        It 'is <Severity> with SELinux "<Se>" and AppArmor "<Aa>"' -ForEach @(
            @{ Se = '1'; Aa = ''; Severity = 'Green'; Title = 'SELinux is on and enforcing' }
            @{ Se = ''; Aa = 'Y'; Severity = 'Green'; Title = 'AppArmor is on' }
            @{ Se = '0'; Aa = ''; Severity = 'Amber'; Title = 'SELinux is only watching (permissive), not stopping anything' }
            @{ Se = '0'; Aa = 'Y'; Severity = 'Green'; Title = 'AppArmor is on' }
            @{ Se = ''; Aa = 'N'; Severity = 'Amber'; Title = 'Neither AppArmor nor SELinux is switched on' }
            @{ Se = ''; Aa = ''; Severity = 'Amber'; Title = 'Neither AppArmor nor SELinux is switched on' }
        ) {
            $script:Se = $Se; $script:Aa = $Aa
            Mock -ModuleName HaltLaunch Get-HLKernelFlag { $v = if ($Path -like '*selinux*') { $script:Se } else { $script:Aa }; if ($v) { $v } }
            $f = Get-Check 'Get-HLMalwareProtectionFinding'
            $f[0].Severity | Should -Be $Severity
            $f[0].Title | Should -Be $Title
            $f[0].Detail | Should -Match 'Linux has no built-in malware scanner'
        }
    }
}

Describe 'Remote access' {
    BeforeAll {
        function Get-TestListener([string]$Address, [int]$Port) { [pscustomobject]@{ Protocol = 'TCP'; LocalAddress = $Address; LocalPort = $Port; OwningProcess = 0 } }
    }
    It 'is green on <System> when nothing listens on those ports, or only for this computer itself' -ForEach @(@{ System = 'Windows' }, @{ System = 'Linux' }, @{ System = 'MacOS' }) {
        Use-TestPlatform $System
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { (Get-TestListener '127.0.0.1' 22), (Get-TestListener '::1' 5900), (Get-TestListener '0.0.0.0' 8080), (Get-TestListener '127.0.0.53' 3389) }
        $f = Get-Check 'Get-HLRemoteAccessFinding'
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Be 'Nothing accepts remote sign-ins from the network'
    }
    It 'is one caution per port that other devices can reach, with an id that can be accepted' {
        Use-TestPlatform 'Windows'
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { (Get-TestListener '0.0.0.0' 3389), (Get-TestListener '::' 3389), (Get-TestListener '192.0.2.10' 22) }
        $f = Get-Check 'Get-HLRemoteAccessFinding'
        @($f.Severity) | Should -Be @('Amber', 'Amber')
        $f[0].Title | Should -Be 'This computer accepts SSH connections from the network (TCP port 22)'
        $f[1].Title | Should -Be 'This computer accepts Remote Desktop connections from the network (TCP port 3389)'
        @($f | ForEach-Object { InModuleScope HaltLaunch -Parameters @{ F = $_ } { param($F) Get-HLFindingId -Finding $F } }) | Should -Be @('remote-access-22', 'remote-access-3389')
        $f[1].Advice | Should -Match 'Settings > System > Remote Desktop'
        $f[1].Advice | Should -Match 'HaltLaunch never changes this for you\. What you give up:'
    }
    It 'uses the system''s own names and places on <System>' -ForEach @(
        @{ System = 'MacOS'; Port = 22; Title = 'Remote Login \(SSH\)'; Advice = 'System Settings > General > Sharing > Remote Login' }
        @{ System = 'MacOS'; Port = 5900; Title = 'Screen Sharing'; Advice = 'Sharing > Screen Sharing' }
        @{ System = 'Linux'; Port = 22; Title = 'SSH'; Advice = 'sudo systemctl disable --now ssh' }
        @{ System = 'Windows'; Port = 5985; Title = 'Windows Remote Management'; Advice = 'ADMIN PowerShell window \(run it yourself\)' }
    ) {
        Use-TestPlatform $System
        $script:Port = $Port
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { Get-TestListener '0.0.0.0' $script:Port }
        $f = Get-Check 'Get-HLRemoteAccessFinding'
        $f[0].Title | Should -Match $Title
        $f[0].Advice | Should -Match $Advice
    }
    It 'is not checked when the system cannot say what it listens on' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Get-HLNetworkListener { throw 'no tables' }
        $f = Get-Check 'Get-HLRemoteAccessFinding'
        $f[0].Severity | Should -Be 'Gap'
        $f[0].Title | Should -Be 'Remote access was NOT checked'
    }
}

Describe 'lockdown-audit runs the four checks' {
    It 'lists a finding from each, and one that fails does not hide the others' {
        foreach ($name in 'Get-HLNpmIgnoreScriptsFinding', 'Get-HLMcpPinFinding', 'Get-HLGlobalNpmFinding', 'Get-HLWorkspaceTrustFinding', 'Get-HLDiscoveryServiceFinding', 'Get-HLSecurityLogFinding',
            'Test-HLSafeChain', 'Get-HLClaudeHookFinding', 'Get-HLPackageManagerFinding', 'Get-HLProgramsFolderFinding', 'Get-HLOllamaListenerFinding', 'Get-HLSettingFinding') {
            Mock -ModuleName HaltLaunch $name { }
        }
        Mock -ModuleName HaltLaunch Write-HLReport { [pscustomobject]@{ Verdict = 'x'; Summary = 'x'; JsonPath = ''; TextPath = '' } }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-HLCoverageNotice { }
        Mock -ModuleName HaltLaunch Get-HLDiskEncryptionFinding { InModuleScope HaltLaunch { New-HLFinding -Severity Green -Source 'Disk encryption' -Title 'disk ok' } }
        Mock -ModuleName HaltLaunch Get-HLFirewallFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Get-HLMalwareProtectionFinding { InModuleScope HaltLaunch { New-HLFinding -Severity Green -Source 'Malware protection' -Title 'av ok' } }
        Mock -ModuleName HaltLaunch Get-HLRemoteAccessFinding { InModuleScope HaltLaunch { New-HLFinding -Severity Amber -Source 'Remote access' -Id 'remote-access-22' -Title 'ssh' } }
        $r = Invoke-HLLockdownAudit -PassThru 6>$null
        $titles = @($r.Findings | ForEach-Object { $_.Title })
        $titles | Should -Contain 'disk ok'
        $titles | Should -Contain 'av ok'
        $titles | Should -Contain "The 'firewall' check failed to run"
        @($r.Findings | Where-Object { $_.Title -like 'ssh*' }).Count | Should -Be 1
    }
}
