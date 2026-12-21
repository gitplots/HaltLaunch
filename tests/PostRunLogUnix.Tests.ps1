# post-run-check's log part on Linux (the journal, the package manager's record) and macOS (the
# unified log). The system's tools are stand-ins and every log line is made up, so the tests run
# on every system and read no real log.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Since = [datetime]'2031-03-04 10:00:00'
    $script:Until = [datetime]'2031-03-04 11:00:00'

    function Get-Native([int]$ExitCode = 0, [string]$StdOut = '', [string]$StdErr = '') {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $false }
    }
    function Use-TestPlatform([string]$Name) {
        $script:TestPlatform = $Name
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
    }
    function Get-Entry([string]$Program, [string]$Message) {
        [pscustomobject]@{ When = [datetime]'2031-03-04 10:30:00'; Program = $Program; Message = $Message }
    }
    function Get-LogFinding([object[]]$Record, [switch]$Partial, [switch]$Limited) {
        # The comma keeps a single finding as a list of one.
        , @(InModuleScope HaltLaunch -Parameters @{ R = $Record; P = [bool]$Partial; L = [bool]$Limited } { param($R, $P, $L) Get-HLUnixLogFinding -Record $R -Partial:$P -Limited:$L })
    }
}

Describe 'Judging the log entries of a time window' {
    It 'is green, and says what was looked for, when nothing of note happened' {
        $f = Get-LogFinding @((Get-Entry 'systemd' 'Started Daily Cleanup.'), (Get-Entry 'cron' '(root) CMD (test -x /usr/sbin/anacron)'))
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Title | Should -Be 'System log: no new accounts, group or password changes, failed sign-ins or sign-ins from another device'
        $f[0].Detail | Should -Be '2 log entr(ies) looked at.'
    }
    It 'reports a new account as a caution' {
        $f = Get-LogFinding @(Get-Entry 'useradd' 'new user: name=svc-demo, UID=1001, GID=1001, home=/home/svc-demo, shell=/bin/sh, from=/dev/pts/0')
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Be 'An account was created: svc-demo'
        $f[0].Detail | Should -Be 'At 2031-03-04 10:30:00.'
    }
    It 'is red when an account is added to <Group>, and a caution for an ordinary group' -ForEach @(
        @{ Group = 'sudo'; Message = "add 'someone' to group 'sudo'"; Program = 'usermod' }
        @{ Group = 'wheel'; Message = 'user someone added by root to group wheel'; Program = 'gpasswd' }
        @{ Group = 'adm'; Message = "add 'someone' to shadow group 'adm'"; Program = 'usermod' }
    ) {
        $f = Get-LogFinding @(Get-Entry $Program $Message)
        $f[0].Severity | Should -Be 'Red'
        $f[0].Title | Should -Be "An account was added to the group '$Group'"
        $f[0].Detail | Should -Match 'Added: someone\. Members of that group can act as administrator'
        (Get-LogFinding @(Get-Entry 'usermod' "add 'someone' to group 'video'"))[0].Severity | Should -Be 'Amber'
    }
    It 'reports a changed password with the account, once' {
        $f = Get-LogFinding @((Get-Entry 'passwd' 'pam_unix(passwd:chauthtok): password changed for someone'), (Get-Entry 'passwd' 'pam_unix(passwd:chauthtok): password changed for someone'))
        $f[0].Title | Should -Be 'A password was changed (2 time(s))'
        $f[0].Detail | Should -Be 'Accounts: someone'
    }
    It 'counts failed sign-ins: information for a few, a caution from five' {
        $one = Get-LogFinding @(Get-Entry 'sshd' 'Failed password for someone from 192.0.2.7 port 51234 ssh2')
        $one[0].Severity | Should -Be 'Info'
        $one[0].Title | Should -Be '1 failed sign-in(s) or refused administrator request(s)'
        $many = Get-LogFinding @(1..4 | ForEach-Object { Get-Entry 'sshd' 'Failed password for invalid user admin from 192.0.2.7 port 51234 ssh2' }) + @(Get-Entry 'sudo' 'pam_unix(sudo:auth): authentication failure; logname=someone uid=1000')
        $many = Get-LogFinding (@(1..4 | ForEach-Object { Get-Entry 'sshd' 'Failed password for invalid user admin from 192.0.2.7 port 51234 ssh2' }) + @(Get-Entry 'sudo' 'pam_unix(sudo:auth): authentication failure; logname=someone uid=1000'))
        $many[0].Severity | Should -Be 'Amber'
        $many[0].Detail | Should -Be 'Most common: admin from 192.0.2.7 x4; sudo x1'
    }
    It 'reports a sign-in from another device as a caution' {
        $f = Get-LogFinding @(Get-Entry 'sshd' 'Accepted publickey for someone from 192.0.2.9 port 40000 ssh2: ED25519 SHA256:made-up')
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Be '1 sign-in(s) from another device (ssh)'
        $f[0].Detail | Should -Be 'Most common: someone from 192.0.2.9 x1'
    }
    It 'lists which programs ran with sudo, and never their arguments' {
        $f = Get-LogFinding @(
            Get-Entry 'sudo' ' someone : TTY=pts/0 ; PWD=/home/someone ; USER=root ; COMMAND=/usr/bin/apt install demo'
            Get-Entry 'sudo' ' someone : TTY=pts/0 ; PWD=/home/someone ; USER=root ; COMMAND=/usr/bin/tool --password made-up-value-1'
        )
        $info = @($f | Where-Object { $_.Title -like 'Administrator rights were used*' })
        $info[0].Severity | Should -Be 'Info'
        $info[0].Title | Should -Be 'Administrator rights were used 2 time(s) (sudo)'
        $info[0].Detail | Should -Match '/usr/bin/apt x1'
        ($f | ForEach-Object { $_.Title + $_.Detail }) -join ' ' | Should -Not -Match 'made-up-value|install demo'
        # Using sudo is not, by itself, something of note: the green line is still there.
        @($f | Where-Object Severity -eq 'Green').Count | Should -Be 1
    }
    It 'counts a refused sudo as a failure, not as a use' {
        $f = Get-LogFinding @(Get-Entry 'sudo' ' someone : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/someone ; USER=root ; COMMAND=/usr/bin/id')
        $f[0].Title | Should -Be '1 failed sign-in(s) or refused administrator request(s)'
        @($f | Where-Object { $_.Title -like 'Administrator rights were used*' }).Count | Should -Be 0
    }
    It 'says so, as a caution, when only this account''s own part of the log was read, and is then never green' {
        Mock -ModuleName HaltLaunch Test-HLMacOS { $false }   # the Linux wording; a Mac has its own
        $f = Get-LogFinding @(Get-Entry 'systemd' 'Started something.') -Partial
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'post-run-system-log-partly-read'
        $f[0].Advice | Should -Match 'HaltLaunch never does this for you'
        @($f | Where-Object Severity -eq 'Green').Count | Should -Be 0
        $f[-1].Title | Should -Match 'in the part that was read$'
    }
    It 'is "not checked" when there were more entries than it reads' {
        $f = Get-LogFinding @() -Limited
        $f.Count | Should -Be 1
        $f[0].Severity | Should -Be 'Gap'
    }
    It 'lists ten of a kind and says how many it left out' {
        $f = Get-LogFinding @(1..13 | ForEach-Object { Get-Entry 'useradd' "new user: name=u$_, UID=2000" })
        @($f | Where-Object { $_.Title -like 'An account was created:*' }).Count | Should -Be 10
        ($f | Where-Object Severity -eq 'Gap').Title | Should -Be '3 more new accounts were NOT listed'
    }
}

Describe 'Is there a journal on this computer' {
    It 'finds a journal file two folders down, and none in an empty or missing folder' {
        $root = Join-Path $TestDrive 'journal'
        $null = New-Item -ItemType Directory -Path (Join-Path $root 'abc123') -Force
        InModuleScope HaltLaunch -Parameters @{ R = $root; M = (Join-Path $TestDrive 'missing') } { param($R, $M) Test-HLJournalPresent -Folder $M, $R } | Should -BeFalse
        Set-Content -LiteralPath (Join-Path (Join-Path $root 'abc123') 'system.journal') -Value 'x'
        InModuleScope HaltLaunch -Parameters @{ R = $root; M = (Join-Path $TestDrive 'missing') } { param($R, $M) Test-HLJournalPresent -Folder $M, $R } | Should -BeTrue
    }
}

Describe 'Reading the journal (Linux)' {
    BeforeEach {
        Use-TestPlatform 'Linux'
        $script:Journal = Get-Native
        $script:Args = $null
        Mock -ModuleName HaltLaunch Invoke-HLNative { $script:Args = @($ArgumentList); $script:Journal } -ParameterFilter { $FilePath -eq 'journalctl' }
        Mock -ModuleName HaltLaunch Test-HLJournalPresent { $true }
    }

    It 'does not ask journalctl, and says there is no journal, when no journal file is on the computer' {
        Mock -ModuleName HaltLaunch Test-HLJournalPresent { $false }
        (InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U }).NoJournal | Should -BeTrue
        $script:Args | Should -BeNullOrEmpty
    }
    It 'keeps the journal''s own hints: it is not asked to be quiet' {
        $null = InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U }
        $script:Args | Should -Not -Contain '--quiet'
    }

    It 'asks for the time window, as text the journal reads in local time, and nothing more' {
        $null = InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U -MaxEvents 50 }
        $script:Args | Should -Contain '--since=2031-03-04 10:00:00'
        $script:Args | Should -Contain '--until=2031-03-04 11:00:00'
        $script:Args | Should -Contain '--lines=51'
        $script:Args | Should -Contain '--output=json'
        ($script:Args -join ' ') | Should -Not -Match 'sudo|--rotate|--vacuum|--flush'
    }
    It 'turns each line into the program and its message, and skips what is not text' {
        $script:Journal = Get-Native -StdOut (@(
                '{"__REALTIME_TIMESTAMP":"1930559400000000","SYSLOG_IDENTIFIER":"useradd","MESSAGE":"new user: name=svc-demo, UID=1001"}'
                '{"__REALTIME_TIMESTAMP":"1930559401000000","_COMM":"sshd","MESSAGE":"Accepted publickey for someone from 192.0.2.9 port 4 ssh2"}'
                '{"__REALTIME_TIMESTAMP":"1930559402000000","SYSLOG_IDENTIFIER":"thing","MESSAGE":[104,105]}'
                'not json at all'
            ) -join "`n")
        $log = InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U }
        @($log.Records).Count | Should -Be 2
        $log.Records[0].Program | Should -Be 'useradd'
        $log.Records[1].Program | Should -Be 'sshd'
        $log.Records[0].When.ToUniversalTime() | Should -Be ([datetime]'1970-01-01T00:00:00Z').ToUniversalTime().AddSeconds(1930559400)
        $log.Partial | Should -BeFalse
        $log.Limited | Should -BeFalse
    }
    It 'notices the journal''s hint that only this account''s entries were shown' {
        $script:Journal = Get-Native -StdErr 'Hint: You are currently not seeing messages from other users and the system.'
        (InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U }).Partial | Should -BeTrue
    }
    It 'says when there were more entries than it was allowed to read' {
        $script:Journal = Get-Native -StdOut (@(1..4 | ForEach-Object { '{"__REALTIME_TIMESTAMP":"1930559400000000","SYSLOG_IDENTIFIER":"x","MESSAGE":"m' + $_ + '"}' }) -join "`n")
        $log = InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U -MaxEvents 3 }
        $log.Limited | Should -BeTrue
        @($log.Records).Count | Should -Be 3
    }
    It 'reads "no journal files" as a computer that keeps no journal, and any other failure as a failure' {
        $script:Journal = Get-Native -ExitCode 1 -StdErr 'No journal files were found.'
        (InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U }).NoJournal | Should -BeTrue
        $script:Journal = Get-Native -ExitCode 1 -StdErr 'Failed to open journal: Permission denied'
        { InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLJournalRecord -Since $S -Until $U } } | Should -Throw '*could not be read*'
    }
}

Describe 'The package manager''s own record of installs (Linux)' {
    It 'reads dpkg''s log for the time window only' {
        $log = Join-Path $TestDrive 'dpkg.log'
        Set-Content -LiteralPath $log -Value @(
            '2031-03-04 09:59:59 install early:amd64 <none> 1.0'
            '2031-03-04 10:05:00 startup archives unpack'
            '2031-03-04 10:05:01 install demo-tool:amd64 <none> 2.1-1'
            '2031-03-04 10:05:02 status half-installed demo-tool:amd64 2.1-1'
            '2031-03-04 10:06:00 upgrade libthing:amd64 1.0 1.1'
            '2031-03-04 10:07:00 remove oldthing:all 0.9 <none>'
            '2031-03-04 11:00:01 install late:amd64 <none> 1.0'
        )
        $events = @(InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until; L = $log } { param($S, $U, $L) Get-HLPackageLogEvent -Since $S -Until $U -DpkgLog $L -PacmanLog (Join-Path $TestDrive 'none') })
        $events | Should -Be @('install demo-tool', 'upgrade libthing', 'remove oldthing')
    }
    It 'reads pacman''s log when there is no dpkg log' {
        $log = Join-Path $TestDrive 'pacman.log'
        Set-Content -LiteralPath $log -Value @(
            '[2031-03-04T10:10:00+0000] [PACMAN] Running ''pacman -S demo'''
            '[2031-03-04T10:10:05+0000] [ALPM] installed demo (1.2-1)'
            '[2031-01-01T10:10:05+0000] [ALPM] installed old (1.0-1)'
        )
        $events = @(InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until; L = $log } { param($S, $U, $L) Get-HLPackageLogEvent -Since $S -Until $U -DpkgLog (Join-Path $TestDrive 'none') -PacmanLog $L })
        $events | Should -Be @('installed demo')
    }
}

Describe 'Reading the system log (macOS)' {
    BeforeEach {
        Use-TestPlatform 'MacOS'
        $script:Log = Get-Native
        $script:Args = $null
        Mock -ModuleName HaltLaunch Invoke-HLNative { $script:Args = @($ArgumentList); $script:Log } -ParameterFilter { $FilePath -eq 'log' }
    }

    It 'only shows the log (never erases or collects it), for the window and the few programs it looks at' {
        $null = InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLMacLogRecord -Since $S -Until $U }
        $script:Args[0] | Should -Be 'show'
        ($script:Args -join '|') | Should -Match '--start\|2031-03-04 10:00:00\|--end\|2031-03-04 11:00:00'
        ($script:Args -join ' ') | Should -Match 'process IN \{"sudo", "sshd"'
        ($script:Args -join ' ') | Should -Not -Match 'erase|collect|config'
    }
    It 'gives the same kind of record as the Linux reader' {
        $script:Log = Get-Native -StdOut '{"timestamp":"2031-03-04 10:20:00.000000+0000","processImagePath":"/usr/bin/sudo","eventMessage":" someone : TTY=ttys000 ; PWD=/Users/someone ; USER=root ; COMMAND=/usr/sbin/installer -pkg x"}'
        $log = InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLMacLogRecord -Since $S -Until $U }
        $log.Records[0].Program | Should -Be 'sudo'
        $log.Records[0].Message | Should -Match 'COMMAND=/usr/sbin/installer'
    }
    It 'reads "needs an administrator" as only partly read, and any other failure as a failure' {
        $script:Log = Get-Native -ExitCode 1 -StdErr 'log: Must be admin to run ''show'' command'
        (InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLMacLogRecord -Since $S -Until $U }).Partial | Should -BeTrue
        $script:Log = Get-Native -ExitCode 64 -StdErr 'log: bad predicate'
        { InModuleScope HaltLaunch -Parameters @{ S = $script:Since; U = $script:Until } { param($S, $U) Get-HLMacLogRecord -Since $S -Until $U } } | Should -Throw '*could not be read*'
    }
}

Describe 'post-run-check on Linux and macOS: the log part as a whole' {
    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLLatestBaselinePath { '' }
        Mock -ModuleName HaltLaunch Get-HLReportRoot { Join-Path $TestDrive 'reports' }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-HLCoverageNotice { }
        Mock -ModuleName HaltLaunch Get-HLPostRunSystemFinding { throw 'must not be asked' }
        Mock -ModuleName HaltLaunch Get-HLPostRunSecurityFinding { throw 'must not be asked' }
        Mock -ModuleName HaltLaunch Get-HLPostRunOtherLogFinding { throw 'must not be asked' }
        Mock -ModuleName HaltLaunch Get-HLPackageLogEvent { }
    }

    It 'reads the journal on Linux, asks none of the Windows readers, and no longer says "no check on this system"' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -eq 'journalctl' }
        Mock -ModuleName HaltLaunch Get-HLJournalRecord { [pscustomobject]@{ Records = @([pscustomobject]@{ When = (Get-Date); Program = 'useradd'; Message = 'new user: name=svc-demo, UID=1001' }); Partial = $false; Limited = $false } }
        $r = Invoke-HLPostRunCheck -PassThru
        @($r.Findings | Where-Object { $_.Id -like 'no-check-on-this-system*' }).Count | Should -Be 0
        @($r.Findings | Where-Object { $_.Title -eq 'An account was created: svc-demo' }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Source -eq 'Event logs' -and $_.Title -like 'System log read from *' }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Source -eq 'Package log' }).Count | Should -Be 1
    }
    It 'is "not checked", by name, on a Linux computer without a journal' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false } -ParameterFilter { $Name -eq 'journalctl' }
        $r = Invoke-HLPostRunCheck -PassThru
        $gap = @($r.Findings | Where-Object { $_.Source -eq 'System log' -and $_.Severity -eq 'Gap' })
        $gap.Count | Should -Be 1
        $gap[0].Title | Should -Match 'journalctl was not found'
        $r.Verdict | Should -Be 'Incomplete'
    }
    It 'is "not checked", never green, on a computer that keeps no journal' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -eq 'journalctl' }
        Mock -ModuleName HaltLaunch Get-HLJournalRecord { [pscustomobject]@{ Records = @(); Partial = $false; Limited = $false; NoJournal = $true } }
        $r = Invoke-HLPostRunCheck -PassThru
        @($r.Findings | Where-Object { $_.Source -eq 'System log' }).Count | Should -Be 1
        ($r.Findings | Where-Object { $_.Source -eq 'System log' }).Severity | Should -Be 'Gap'
        ($r.Findings | Where-Object { $_.Source -eq 'System log' }).Title | Should -Match 'keeps no journal'
    }
    It 'is "not checked" when the journal fails, instead of quietly showing nothing' {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -eq 'journalctl' }
        Mock -ModuleName HaltLaunch Get-HLJournalRecord { throw 'The journal could not be read.' }
        $r = Invoke-HLPostRunCheck -PassThru
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' -and $_.Detail -match 'The journal could not be read' }).Count | Should -Be 1
        $r.Verdict | Should -Be 'Incomplete'
    }
    It 'reads the unified log on macOS' {
        Use-TestPlatform 'MacOS'
        Mock -ModuleName HaltLaunch Get-HLMacLogRecord { [pscustomobject]@{ Records = @(); Partial = $true; Limited = $false } }
        $r = Invoke-HLPostRunCheck -PassThru
        @($r.Findings | Where-Object { $_.Id -eq 'post-run-system-log-partly-read' }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Source -eq 'Package log' }).Count | Should -Be 0
    }
}
