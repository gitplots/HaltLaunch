# The admin audit for Linux and macOS: the small read-only script that runs as root, the script
# that sets it up, and the code that reads its report. The tests run the audit script as a
# normal account against made-up folders and a stand-in journal program; nothing real is read.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:ProjectRoot = Split-Path -Parent $PSScriptRoot
    $script:AuditScript = Join-Path $script:ProjectRoot (Join-Path 'setup' (Join-Path 'system' 'Write-HaltLaunchUnixAdminAudit.ps1'))
    $script:RegisterScript = Join-Path $script:ProjectRoot (Join-Path 'setup' 'Register-HaltLaunchAdminAudit.ps1')
    $script:OnUnix = ([IO.Path]::DirectorySeparatorChar -eq '/')
    $script:IsSeven = ($PSVersionTable.PSVersion.Major -ge 7)

    function Use-TestPlatform([string]$Name) {
        $script:TestPlatform = $Name
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
    }
    function Use-TestReport([hashtable]$Change = @{}) {
        $report = [ordered]@{
            time = '2031-03-04 09:30'; collected = '2031-03-04T09:30:00.0000000Z'; from = '2031-02-24T09:30:00.0000000Z'
            cronJobs = @(
                [ordered]@{ account = 'root'; file = '/var/spool/cron/crontabs/root'; schedule = '0 3 * * *'; command = '/usr/local/sbin/backup --all' }
                [ordered]@{ account = 'other'; file = '/var/spool/cron/crontabs/other'; schedule = '@reboot'; command = '/tmp/.x/run' }
                [ordered]@{ account = 'someone'; file = '/var/spool/cron/crontabs/someone'; schedule = '0 9 * * *'; command = '/home/someone/bin/mine' }
            )
            logRead = $true; logLimited = $false
            events = @([ordered]@{ when = '2031-03-04T08:00:00.0000000Z'; program = 'useradd'; message = 'new user: name=svc-demo, UID=1001' })
            problems = @()
        }
        foreach ($key in $Change.Keys) { $report[$key] = $Change[$key] }
        $script:ReportPath = Join-Path $TestDrive "report-$([guid]::NewGuid().ToString('N')).json"
        [IO.File]::WriteAllText($script:ReportPath, ($report | ConvertTo-Json -Depth 6))
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { $script:ReportPath }
    }
}

Describe 'The two scripts stay small, read-only and honest about root' {
    It 'the audit script parses, loads no module, and starts nothing but the log program' {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:AuditScript, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
        $text = Get-Content -LiteralPath $script:AuditScript -Raw
        $text | Should -Not -Match '(?m)^\s*\.\s+\S|\busing module\b' -Because 'it must not load code from anywhere'
        $names = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
        foreach ($banned in 'Import-Module', 'Invoke-Expression', 'iex', 'Start-Process', 'Invoke-WebRequest', 'Invoke-RestMethod', 'Remove-Item', 'Set-Content', 'Add-Content', 'Out-File', 'New-Item', 'Copy-Item', 'chmod', 'chown', 'sudo') {
            $names | Should -Not -Contain $banned
        }
        # One write, to the report file's own temporary name, then one move onto the report file.
        @([regex]::Matches($text, 'WriteAllText|Move-Item')).Count | Should -Be 2
        $text | Should -Not -Match '(?i)\bhttps?://'
    }
    It 'the set-up script parses, never elevates by itself, and says what it gives up' {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:RegisterScript, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
        @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('Start-Process', 'Invoke-Expression', 'iex', 'sudo', 'pkexec', 'su') }, $true)).Count | Should -Be 0
        $text = Get-Content -LiteralPath $script:RegisterScript -Raw
        $text | Should -Match 'What it gives up:'
        $text | Should -Match "ConfirmImpact = 'High'"
        $text | Should -Match 'Root must never run a program a normal account can replace'
        $text | Should -Not -Match '(?i)password\s*='
    }
    It 'the set-up script changes nothing and prints the sudo line when it is not root' -Skip:(-not ([IO.Path]::DirectorySeparatorChar -eq '/') -or [Environment]::UserName -eq 'root') {
        $out = & (Get-Process -Id $PID).Path -NoProfile -File $script:RegisterScript 2>&1 | Out-String
        $out | Should -Match 'has to run as root'
        $out | Should -Match 'sudo pwsh -NoProfile -File'
        $out | Should -Match 'Nothing was changed\.'
    }
}

Describe 'Running the audit script against made-up folders' -Skip:($PSVersionTable.PSVersion.Major -lt 7) {
    BeforeEach {
        $script:Work = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Out = Join-Path $script:Work 'out'
        $script:Cron = Join-Path $script:Work 'crontabs'
        $null = New-Item -ItemType Directory -Path $script:Out, $script:Cron -Force
        Set-Content -LiteralPath (Join-Path $script:Cron 'root') -Value @('# root''s table', 'MAILTO=""', '0 3 * * * /usr/local/sbin/backup --all', '', '@reboot /usr/local/sbin/up')
        Set-Content -LiteralPath (Join-Path $script:Cron 'other') -Value @('*/5 * * * * /home/other/poll.sh >/dev/null 2>&1', 'not a cron line')
        $script:Shell = (Get-Process -Id $PID).Path
    }

    It 'writes exactly one file, the report, and lists every account''s jobs' {
        $before = @(Get-ChildItem -LiteralPath $script:Work -Recurse -File | ForEach-Object FullName)
        $said = & $script:Shell -NoProfile -File $script:AuditScript -OutFolder $script:Out -CronFolder $script:Cron -JournalProgram (Join-Path $script:Work 'no-journal') 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 0
        $after = @(Get-ChildItem -LiteralPath $script:Work -Recurse -File | ForEach-Object FullName)
        @($after | Where-Object { $_ -notin $before }) | Should -Be @((Join-Path $script:Out 'admin-audit.json'))
        $report = Get-Content -LiteralPath (Join-Path $script:Out 'admin-audit.json') -Raw | ConvertFrom-Json
        @($report.cronJobs).Count | Should -Be 3
        @($report.cronJobs | ForEach-Object { "$($_.account)|$($_.schedule)|$($_.command)" }) | Should -Be @(
            'other|*/5 * * * *|/home/other/poll.sh >/dev/null 2>&1', 'root|0 3 * * *|/usr/local/sbin/backup --all', 'root|@reboot|/usr/local/sbin/up')
        $said | Should -Match 'Wrote .*admin-audit\.json \(3 cron job\(s\)'
    }
    It 'says the log was not read, in the report, when there is no journal program' {
        $null = & $script:Shell -NoProfile -File $script:AuditScript -OutFolder $script:Out -CronFolder $script:Cron -JournalProgram (Join-Path $script:Work 'no-journal') 2>&1
        $report = Get-Content -LiteralPath (Join-Path $script:Out 'admin-audit.json') -Raw | ConvertFrom-Json
        $report.logRead | Should -BeFalse
        ($report.problems -join ' ') | Should -Match 'System log:'
    }
    It 'stops, and writes nothing, when the output folder is not there' {
        $said = & $script:Shell -NoProfile -File $script:AuditScript -OutFolder (Join-Path $script:Work 'missing') -CronFolder $script:Cron 2>&1 | Out-String
        $LASTEXITCODE | Should -Not -Be 0
        $said | Should -Match 'does not exist'
        Test-Path -LiteralPath (Join-Path $script:Work 'missing') | Should -BeFalse
    }
    It 'keeps only the program sudo ran, asks the journal only for its short list of programs, and never for anything but reading' -Skip:(-not [bool](Get-Variable IsLinux -ValueOnly -ErrorAction Ignore)) {
        $fake = Join-Path $script:Work 'journalctl'
        $asked = Join-Path $script:Work 'asked.txt'
        Set-Content -LiteralPath $fake -Value @(
            '#!/bin/sh'
            "printf '%s\n' `"`$@`" > '$asked'"
            'cat <<''LINES'''
            '{"__REALTIME_TIMESTAMP":"1930559400000000","SYSLOG_IDENTIFIER":"sudo","MESSAGE":" someone : TTY=pts/0 ; PWD=/home/someone ; USER=root ; COMMAND=/usr/bin/tool --password made-up-value-1"}'
            '{"__REALTIME_TIMESTAMP":"1930559401000000","SYSLOG_IDENTIFIER":"useradd","MESSAGE":"new user: name=svc-demo, UID=1001"}'
            'LINES'
        )
        chmod 755 $fake
        $journal = Join-Path $script:Work 'journal'
        $null = New-Item -ItemType Directory -Path $journal
        Set-Content -LiteralPath (Join-Path $journal 'system.journal') -Value 'x'
        $null = & $script:Shell -NoProfile -File $script:AuditScript -OutFolder $script:Out -CronFolder $script:Cron -JournalProgram $fake -JournalFolder (Join-Path $script:Work 'empty') 2>&1
        (Get-Content -LiteralPath (Join-Path $script:Out 'admin-audit.json') -Raw | ConvertFrom-Json).logRead | Should -BeFalse -Because 'no journal file means nothing was read, whatever the program says'
        $null = & $script:Shell -NoProfile -File $script:AuditScript -OutFolder $script:Out -CronFolder $script:Cron -JournalProgram $fake -JournalFolder $journal 2>&1
        $text = Get-Content -LiteralPath (Join-Path $script:Out 'admin-audit.json') -Raw
        $text | Should -Not -Match 'made-up-value|--password'
        $report = $text | ConvertFrom-Json
        $report.logRead | Should -BeTrue
        @($report.events).Count | Should -Be 2
        $report.events[0].message | Should -Match 'COMMAND=/usr/bin/tool$'
        $words = @(Get-Content -LiteralPath $asked)
        $words | Should -Contain '--identifier=sudo'
        $words | Should -Contain '--identifier=useradd'
        ($words -join ' ') | Should -Not -Match 'rotate|vacuum|flush|sync'
    }
}

Describe 'Reading the admin report' {
    It 'gives the jobs, the log entries and when it was made' {
        Use-TestReport
        $r = InModuleScope HaltLaunch { Get-HLUnixAdminReport }
        @($r.CronJobs).Count | Should -Be 3
        $r.Records[0].Program | Should -Be 'useradd'
        $r.Collected.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') | Should -Be '2031-03-04 09:30'
        $r.From.ToUniversalTime().ToString('yyyy-MM-dd') | Should -Be '2031-02-24'
        $r.LogRead | Should -BeTrue
    }
    It 'gives nothing for a missing file, a damaged file, or a file from Windows' {
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { Join-Path $TestDrive 'none.json' }
        InModuleScope HaltLaunch { Get-HLUnixAdminReport } | Should -BeNullOrEmpty
        $bad = Join-Path $TestDrive 'bad.json'; Set-Content -LiteralPath $bad -Value '{ not json'
        $script:Bad = $bad
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { $script:Bad }
        InModuleScope HaltLaunch { Get-HLUnixAdminReport } | Should -BeNullOrEmpty
        Set-Content -LiteralPath $bad -Value '{ "time": "2031-03-04 09:30", "securityLogMaxBytes": 1 }'
        InModuleScope HaltLaunch { Get-HLUnixAdminReport } | Should -BeNullOrEmpty
    }
    It 'turns other accounts'' jobs into rows, and leaves out the signed-in account''s own' {
        Use-TestReport
        $rows = @(InModuleScope HaltLaunch { Get-HLUnixAdminCronRow -Report (Get-HLUnixAdminReport) -Self 'someone' })
        @($rows.Account) | Should -Be @('root', 'other')
        $rows[0].Key | Should -Be '/var/spool/cron/crontabs/root|/usr/local/sbin/backup'
        $rows[0].Name | Should -Be 'backup'
        $rows[1].Start | Should -Be '@reboot'
        $rows[0].FromAdminList | Should -BeTrue
    }
    It 'gives the one line that runs the audit once, with sudo typed by the person' {
        InModuleScope HaltLaunch { Get-HLUnixAdminAuditCommand } | Should -Match "^sudo pwsh -NoProfile -File '.*Register-HaltLaunchAdminAudit\.ps1'$"
    }
}

Describe 'scan-system: other accounts'' cron jobs from the admin report' {
    BeforeEach {
        Use-TestPlatform 'Linux'
        Mock -ModuleName HaltLaunch Get-HLSnapshotService { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotTask { }
        Mock -ModuleName HaltLaunch Get-HLSnapshotStartup { }
        Mock -ModuleName HaltLaunch Get-HLUserTaskState { }
        Mock -ModuleName HaltLaunch Get-HLFileFact { }
        Mock -ModuleName HaltLaunch Test-Path { $LiteralPath -in '/usr/local/sbin/backup', '/tmp/.x/run' } -ParameterFilter { $PathType -eq 'Leaf' -and $LiteralPath -like '/*' -and $LiteralPath -notlike '*.json' }
        Mock -ModuleName HaltLaunch Get-HLFileVouch { [pscustomobject]@{ Status = 'Valid'; Name = 'package example'; Kind = 'package' } }
    }

    It 'judges them like any other job, and says where they were read from' {
        Use-TestReport
        $f = @(InModuleScope HaltLaunch { Get-HLSystemScanAutostartFinding } | Where-Object Source -eq 'Scheduled tasks')
        $red = @($f | Where-Object Severity -eq 'Red')
        $red.Count | Should -Be 1
        $red[0].Title | Should -Be 'Starts by itself (scheduled job): run'
        $red[0].Detail | Should -Match "Runs as: other\. A normal window cannot see this job; it was read from the admin audit's report\."
        $f[-1].Detail | Should -Match "The cron tables of other accounts were read from the admin audit's report of \d{4}-\d{2}-\d{2} \d{2}:\d{2}: \d job\(s\)\."
        $f[-1].Detail | Should -Not -Match 'Not seen from a normal window'
    }
    It 'says they were not seen when there is no report' {
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { Join-Path $TestDrive 'none.json' }
        $f = @(InModuleScope HaltLaunch { Get-HLSystemScanAutostartFinding } | Where-Object Source -eq 'Scheduled tasks')
        $f[-1].Detail | Should -Match 'Not seen from a normal window: the cron tables of other accounts\.'
    }
}

Describe 'post-run-check: the log copy from the admin report' {
    BeforeEach {
        Use-TestPlatform 'Linux'
        $script:Partial = [pscustomobject]@{ Records = @(); Partial = $true; Limited = $false }
    }

    It 'uses the copy when it covers the whole time window and is recent, and says so' {
        Use-TestReport
        $out = @(InModuleScope HaltLaunch -Parameters @{ L = $script:Partial } { param($L) Join-HLAdminLogCopy -Log $L -Since ([datetime]'2031-03-04T07:00:00Z').ToLocalTime() -Until ([datetime]'2031-03-04T09:00:00Z').ToLocalTime() })
        $out.Count | Should -Be 2
        $out[0].Severity | Should -Be 'Info'
        $out[0].Title | Should -Match '^System log: read from the copy the admin audit made at '
        $out[1].Partial | Should -BeFalse
        @($out[1].Records).Count | Should -Be 1
        $out[1].Records[0].Message | Should -Match 'svc-demo'
    }
    It 'does not use a copy that <Why>' -ForEach @(
        @{ Why = 'starts after the window does'; Since = '2031-02-20T00:00:00Z'; Until = '2031-03-04T09:00:00Z'; Change = @{} }
        @{ Why = 'is more than a day older than the end of the window'; Since = '2031-03-04T07:00:00Z'; Until = '2031-03-06T09:00:00Z'; Change = @{} }
        @{ Why = 'could not read the log itself'; Since = '2031-03-04T07:00:00Z'; Until = '2031-03-04T09:00:00Z'; Change = @{ logRead = $false } }
    ) {
        Use-TestReport $Change
        $out = @(InModuleScope HaltLaunch -Parameters @{ L = $script:Partial; S = ([datetime]$Since).ToLocalTime(); U = ([datetime]$Until).ToLocalTime() } { param($L, $S, $U) Join-HLAdminLogCopy -Log $L -Since $S -Until $U })
        $out.Count | Should -Be 1
        $out[0].Partial | Should -BeTrue
    }
    It 'leaves a log that was read in full alone, and does not even look for a copy' {
        Mock -ModuleName HaltLaunch Get-HLUnixAdminReport { throw 'must not be asked' }
        $whole = [pscustomobject]@{ Records = @(); Partial = $false; Limited = $false }
        $out = @(InModuleScope HaltLaunch -Parameters @{ L = $whole } { param($L) Join-HLAdminLogCopy -Log $L -Since (Get-Date).AddHours(-1) -Until (Get-Date) })
        $out.Count | Should -Be 1
        $out[0].Partial | Should -BeFalse
    }
    It 'tells the person how to have the audit copy the log once, when only part was read' {
        $f = @(InModuleScope HaltLaunch { Get-HLUnixLogFinding -Record @() -Partial -AdminCommand })
        $f[0].Advice | Should -Match "sudo pwsh -NoProfile -File '.*Register-HaltLaunchAdminAudit\.ps1' -Once"
        $f[0].Advice | Should -Match 'it only reads'
    }
}

Describe 'The weekly review: has the admin audit run lately (Linux and macOS)' {
    BeforeEach { Use-TestPlatform 'Linux' }

    It 'is a caution with the sudo line when there is no report' {
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { Join-Path $TestDrive 'none.json' }
        $f = InModuleScope HaltLaunch { Get-HLAdminTaskFreshnessFinding }
        $f.Severity | Should -Be 'Amber'
        $f.Title | Should -Match "other accounts' scheduled jobs and the whole system log were NOT reviewed"
        $f.Advice | Should -Match "sudo pwsh -NoProfile -File '.*Register-HaltLaunchAdminAudit\.ps1' -KeepUpdated"
        $f.Advice | Should -Not -Match 'Task Scheduler|ADMIN window|Register-HaltLaunchTasks'
    }
    It 'is a caution when the report is old, and green when it is fresh' {
        Use-TestReport
        (Get-Item -LiteralPath $script:ReportPath).LastWriteTime = (Get-Date).AddDays(-60)
        $f = InModuleScope HaltLaunch { Get-HLAdminTaskFreshnessFinding }
        $f.Severity | Should -Be 'Amber'
        $f.Title | Should -Match '^The admin audit last ran \d+ days ago$'
        $f.Advice | Should -Not -Match 'Task Scheduler'
        (Get-Item -LiteralPath $script:ReportPath).LastWriteTime = (Get-Date).AddHours(-2)
        (InModuleScope HaltLaunch { Get-HLAdminTaskFreshnessFinding }).Severity | Should -Be 'Green'
    }
}
