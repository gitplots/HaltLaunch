BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    function Get-TestFinding([string]$Severity, [string]$Title, [string]$Id = '') {
        [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = $Title; Detail = 'detail text'; Advice = 'advice text'; Source = 'test' }
    }
}

Describe 'Accepted findings store' {
    BeforeEach {
        $script:AcceptedFile = Join-Path $TestDrive ("accepted-{0}.json" -f [guid]::NewGuid().ToString('N'))
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
    }

    It 'returns nothing when the file does not exist' {
        @(InModuleScope HaltLaunch { Get-HLAcceptedFinding }).Count | Should -Be 0
    }

    It 'saves an entry with its reason and date, and reads it back' {
        InModuleScope HaltLaunch { Set-HLAcceptedFinding -Id 'npm-ignore-scripts-off' -Reason 'Needed for Electron' -Now ([datetime]'2026-12-13') }
        $a = @(InModuleScope HaltLaunch { Get-HLAcceptedFinding })
        $a.Count | Should -Be 1
        $a[0].Id | Should -Be 'npm-ignore-scripts-off'
        $a[0].Reason | Should -Be 'Needed for Electron'
        $a[0].Accepted | Should -Be '2026-12-13'
        (Get-Content $script:AcceptedFile -Raw).Trim() | Should -Match '^\['
    }

    It 'updates the reason instead of adding a duplicate' {
        InModuleScope HaltLaunch {
            Set-HLAcceptedFinding -Id 'a-one' -Reason 'first'
            Set-HLAcceptedFinding -Id 'b-two' -Reason 'other'
            Set-HLAcceptedFinding -Id 'a-one' -Reason 'second'
        }
        $a = @(InModuleScope HaltLaunch { Get-HLAcceptedFinding })
        $a.Count | Should -Be 2
        ($a | Where-Object Id -eq 'a-one').Reason | Should -Be 'second'
    }

    It 'removes an entry and says whether there was one' {
        InModuleScope HaltLaunch { Set-HLAcceptedFinding -Id 'a-one' -Reason 'first' }
        InModuleScope HaltLaunch { Remove-HLAcceptedFinding -Id 'a-one' } | Should -BeTrue
        InModuleScope HaltLaunch { Remove-HLAcceptedFinding -Id 'a-one' } | Should -BeFalse
        @(InModuleScope HaltLaunch { Get-HLAcceptedFinding }).Count | Should -Be 0
    }

    It 'ignores entries without a reason' {
        Set-Content $script:AcceptedFile '[{"id":"a-one","reason":""},{"id":"b-two"},{"id":"c-three","reason":"ok","accepted":"2026-12-13"}]'
        $a = @(InModuleScope HaltLaunch { Get-HLAcceptedFinding })
        $a.Count | Should -Be 1
        $a[0].Id | Should -Be 'c-three'
    }

    It 'ignores a broken file with a warning rather than failing' {
        Set-Content $script:AcceptedFile '{ not json'
        @(InModuleScope HaltLaunch { Get-HLAcceptedFinding 3>$null }).Count | Should -Be 0
    }

    It 'refuses an empty reason' {
        { InModuleScope HaltLaunch { Set-HLAcceptedFinding -Id 'a-one' -Reason '' } } | Should -Throw
    }
}

Describe 'Resolve-HLAcceptedFinding' {
    BeforeAll {
        $script:Entry = [pscustomobject]@{ Id = 'npm-ignore-scripts-off'; Reason = 'Needed for Electron'; Accepted = '2026-12-13' }
    }

    It 'turns an accepted amber finding into Accepted and keeps it in the list' {
        $in = @((Get-TestFinding Amber 'npm ignore-scripts is OFF' 'npm-ignore-scripts-off'), (Get-TestFinding Amber 'other' 'other-id'))
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $in; A = @($script:Entry) } { Resolve-HLAcceptedFinding -Findings $F -Accepted $A })
        $out.Count | Should -Be 2
        $out[0].Severity | Should -Be 'Accepted'
        $out[0].AcceptedReason | Should -Be 'Needed for Electron'
        $out[0].AcceptedOn | Should -Be '2026-12-13'
        $out[1].Severity | Should -Be 'Amber'
    }

    It 'never accepts a red finding, even with a matching id' {
        $in = @(Get-TestFinding Red 'bad' 'npm-ignore-scripts-off')
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $in; A = @($script:Entry) } { Resolve-HLAcceptedFinding -Findings $F -Accepted $A })
        $out[0].Severity | Should -Be 'Red'
    }

    It 'never accepts a NOT CHECKED (gap) finding, even with a matching id' {
        $in = @(Get-TestFinding Gap 'could not be checked' 'npm-ignore-scripts-off')
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $in; A = @($script:Entry) } { Resolve-HLAcceptedFinding -Findings $F -Accepted $A })
        $out[0].Severity | Should -Be 'Gap'
        (InModuleScope HaltLaunch -Parameters @{ F = $out } { (Get-HLVerdict -Findings $F).Verdict }) | Should -Be 'Incomplete'
    }

    It 'still lets virustotal-not-checked (no API key) be accepted: Accepted, and the verdict is Go' {
        Mock -ModuleName HaltLaunch Get-HLSecret { $null }
        $real = @(InModuleScope HaltLaunch { Get-HLVirusTotalFinding -Sha256 ('a' * 64) -Now (Get-Date) })
        $real[0].Id | Should -Be 'virustotal-not-checked'
        $real[0].Severity | Should -Be 'Amber'
        $entry = [pscustomobject]@{ Id = 'virustotal-not-checked'; Reason = 'No key on purpose'; Accepted = '2026-12-15' }
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $real; A = @($entry) } { Resolve-HLAcceptedFinding -Findings $F -Accepted $A })
        $out[0].Severity | Should -Be 'Accepted'
        (InModuleScope HaltLaunch -Parameters @{ F = $out } { (Get-HLVerdict -Findings $F).Verdict }) | Should -Be 'Go'
    }

    It 'still lets admin-task-missing be accepted: Accepted, and the verdict is Go' {
        Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { Join-Path $TestDrive 'no-such-admin-audit.json' }
        $real = @(InModuleScope HaltLaunch { Get-HLAdminTaskFreshnessFinding })
        $real[0].Id | Should -Be 'admin-task-missing'
        $real[0].Severity | Should -Be 'Amber'
        $entry = [pscustomobject]@{ Id = 'admin-task-missing'; Reason = 'No admin task here'; Accepted = '2026-12-15' }
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $real; A = @($entry) } { Resolve-HLAcceptedFinding -Findings $F -Accepted $A })
        $out[0].Severity | Should -Be 'Accepted'
        (InModuleScope HaltLaunch -Parameters @{ F = $out } { (Get-HLVerdict -Findings $F).Verdict }) | Should -Be 'Go'
    }

    It 'leaves findings without an Id property alone' {
        $in = @([pscustomobject]@{ Severity = 'Amber'; Title = 't'; Detail = ''; Advice = ''; Source = 's' })
        $out = @(InModuleScope HaltLaunch -Parameters @{ F = $in; A = @($script:Entry) } { Resolve-HLAcceptedFinding -Findings $F -Accepted $A })
        $out[0].Severity | Should -Be 'Amber'
    }

    It 'does not count accepted findings towards the verdict' {
        $in = @((Get-TestFinding Accepted 'npm ignore-scripts is OFF' 'npm-ignore-scripts-off'), (Get-TestFinding Green 'fine'))
        $v = InModuleScope HaltLaunch -Parameters @{ F = $in } { Get-HLVerdict -Findings $F }
        $v.Verdict | Should -Be 'Go'
        $v.Accepted | Should -Be 1
        $v.Amber | Should -Be 0
        $v.Summary | Should -Match '1 accepted finding'
    }
}

Describe 'lockdown-audit with accepted findings' {
    BeforeEach {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:AcceptedFile = Join-Path $TestDrive ("accepted-{0}.json" -f [guid]::NewGuid().ToString('N'))
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLNpmIgnoreScriptsFinding { Get-TestFinding Amber 'npm ignore-scripts is OFF' 'npm-ignore-scripts-off' }
        Mock -ModuleName HaltLaunch Get-HLMcpPinFinding { Get-TestFinding Green 'mcp ok' }
        Mock -ModuleName HaltLaunch Get-HLGlobalNpmFinding { Get-TestFinding Green 'global ok' }
        Mock -ModuleName HaltLaunch Get-HLWorkspaceTrustFinding { Get-TestFinding Green 'trust ok' }
        Mock -ModuleName HaltLaunch Get-HLDiscoveryServiceFinding { Get-TestFinding Green 'svc ok' }
        foreach ($extra in 'Get-HLDiskEncryptionFinding', 'Get-HLFirewallFinding', 'Get-HLMalwareProtectionFinding', 'Get-HLRemoteAccessFinding') { Mock -ModuleName HaltLaunch $extra { } }
        Mock -ModuleName HaltLaunch Get-HLSecurityLogFinding { Get-TestFinding Green 'log ok' }
        Mock -ModuleName HaltLaunch Test-HLSafeChain { Get-TestFinding Green 'sc ok' }
        Mock -ModuleName HaltLaunch Get-HLClaudeHookFinding { Get-TestFinding Green 'hook ok' }
        Mock -ModuleName HaltLaunch Get-HLPackageManagerFinding { Get-TestFinding Green 'pm ok' }
        Mock -ModuleName HaltLaunch Get-HLProgramsFolderFinding { Get-TestFinding Green 'programs ok' }
        Mock -ModuleName HaltLaunch Get-HLOllamaListenerFinding { Get-TestFinding Red 'ollama exposed' 'ollama-exposed' }
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = ''; TimedOut = $false } }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
    }

    It 'is amber, with the id to accept it, before anything is accepted' {
        $r = Invoke-HLLockdownAudit -PassThru 6>$null
        $npm = $r.Findings | Where-Object Id -eq 'npm-ignore-scripts-off'
        $npm.Severity | Should -Be 'Amber'
        $npm.Advice | Should -Match 'lockdown-audit -Accept npm-ignore-scripts-off -Reason'
        Test-Path $script:AcceptedFile | Should -BeFalse
    }

    It '-Accept with -Reason saves it and shows the finding as [ACCEPTED], still in the report' {
        $r = Invoke-HLLockdownAudit -Accept npm-ignore-scripts-off -Reason 'Needed for Electron builds; covered by Safe Chain and scan-repo' -PassThru 6>$null
        $npm = $r.Findings | Where-Object Id -eq 'npm-ignore-scripts-off'
        $npm.Severity | Should -Be 'Accepted'
        @($r.Findings | Where-Object Severity -eq 'Amber').Count | Should -Be 0

        $text = Get-Content $r.TextPath -Raw
        $text | Should -Match '\[ACCEPTED\] npm ignore-scripts is OFF'
        $text | Should -Match 'Needed for Electron builds; covered by Safe Chain and scan-repo'
        $text | Should -Not -Match '\[AMBER\]'

        $json = Get-Content $r.JsonPath -Raw | ConvertFrom-Json
        $saved = $json.findings | Where-Object { $_.Id -eq 'npm-ignore-scripts-off' }
        $saved.Severity | Should -Be 'Accepted'
        $saved.AcceptedReason | Should -Match 'Electron builds'
    }

    It 'prints [ACCEPTED] with the reason on screen' {
        $out = (Invoke-HLLockdownAudit -Accept npm-ignore-scripts-off -Reason 'Needed for Electron' 6>&1 | Out-String)
        $out | Should -Match '\[ACCEPTED\] npm ignore-scripts is OFF'
        $out | Should -Match 'Needed for Electron'
        $out | Should -Not -Match '\[AMBER'
    }

    It 'stays accepted on later runs and comes back as amber after -Unaccept' {
        $null = Invoke-HLLockdownAudit -Accept npm-ignore-scripts-off -Reason 'Needed for Electron' -PassThru 6>$null
        $r = Invoke-HLLockdownAudit -PassThru 6>$null
        ($r.Findings | Where-Object Id -eq 'npm-ignore-scripts-off').Severity | Should -Be 'Accepted'
        $r = Invoke-HLLockdownAudit -Unaccept npm-ignore-scripts-off -PassThru 6>$null
        ($r.Findings | Where-Object Id -eq 'npm-ignore-scripts-off').Severity | Should -Be 'Amber'
    }

    It 'requires a reason' {
        { Invoke-HLLockdownAudit -Accept npm-ignore-scripts-off 6>$null } | Should -Throw '*say why*'
        Test-Path $script:AcceptedFile | Should -BeFalse
    }

    It 'will not accept a red finding' {
        $r = Invoke-HLLockdownAudit -Accept ollama-exposed -Reason 'I want it' -PassThru 6>$null 3>$null
        ($r.Findings | Where-Object Id -eq 'ollama-exposed').Severity | Should -Be 'Red'
        $r.Verdict | Should -Be 'Stop'
        Test-Path $script:AcceptedFile | Should -BeFalse
    }

    It 'will not accept an id that is not in this run' {
        $null = Invoke-HLLockdownAudit -Accept no-such-finding -Reason 'typo' -PassThru 6>$null 3>$null
        Test-Path $script:AcceptedFile | Should -BeFalse
    }

    It 'says plainly that a NOT CHECKED item cannot be accepted and the check should run again' {
        Mock -ModuleName HaltLaunch Get-HLGlobalNpmFinding { Get-TestFinding Gap 'global npm packages could NOT be listed' 'global-npm-not-listed' }
        $warnings = @(Invoke-HLLockdownAudit -Accept global-npm-not-listed -Reason 'fine' 6>$null 3>&1 | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object Message)
        $warnings.Count | Should -Be 1
        $warnings[0] | Should -Match 'NOT CHECKED'
        $warnings[0] | Should -Match 'cannot be accepted'
        $warnings[0] | Should -Match 'again'
        Test-Path $script:AcceptedFile | Should -BeFalse
    }

    It '-Fix does not offer the npm fix while the finding is accepted' {
        $null = Invoke-HLLockdownAudit -Accept npm-ignore-scripts-off -Reason 'Needed for Electron' -PassThru 6>$null
        $null = Invoke-HLLockdownAudit -Fix -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0
    }
}

Describe 'audit-extensions / audit-mcp acceptance of a NOT CHECKED item' {
    BeforeEach {
        $script:AcceptedFile = Join-Path $TestDrive ("accepted-{0}.json" -f [guid]::NewGuid().ToString('N'))
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
    }

    It 'says plainly that a NOT CHECKED item cannot be accepted and the check should run again' {
        $in = @(Get-TestFinding Gap 'list could not be read' 'mcp-list-unreadable')
        $warnings = @(InModuleScope HaltLaunch -Parameters @{ F = $in } {
                Resolve-HLAuditAcceptance -Findings $F -CommandName 'audit-mcp' -Accept 'mcp-list-unreadable' -Reason 'fine' 3>&1
            } | Where-Object { $_ -is [System.Management.Automation.WarningRecord] } | ForEach-Object Message)
        $warnings.Count | Should -Be 1
        $warnings[0] | Should -Match 'NOT CHECKED'
        $warnings[0] | Should -Match 'cannot be accepted'
        $warnings[0] | Should -Match 'audit-mcp again'
        Test-Path $script:AcceptedFile | Should -BeFalse
    }
}
