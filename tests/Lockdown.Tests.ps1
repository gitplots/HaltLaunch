BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:McpFixture = Join-Path $PSScriptRoot 'fixtures\mcp\claude.json'
    $script:McpBroken = Join-Path $PSScriptRoot 'fixtures\mcp\broken.json'

    function Get-TestFinding([string]$Severity, [string]$Title) {
        [pscustomobject]@{ Severity = $Severity; Title = $Title; Detail = ''; Advice = ''; Source = 'test' }
    }

    function Get-NativeResult([string]$StdOut, [int]$ExitCode = 0) {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = ''; TimedOut = $false }
    }
}

Describe 'Get-HLPackageSpec' {
    It 'npx <Arguments> -> package <Package>, pinned <Pinned>' -ForEach @(
        @{ Command = 'npx'; Arguments = @('-y', '@scope/pkg@1.2.3'); Package = '@scope/pkg@1.2.3'; Pinned = $true }
        @{ Command = 'npx'; Arguments = @('-y', 'pkg'); Package = 'pkg'; Pinned = $false }
        @{ Command = 'npx'; Arguments = @('pkg@latest'); Package = 'pkg@latest'; Pinned = $false }
        @{ Command = 'npx'; Arguments = @('pkg@^1.2.3'); Package = 'pkg@^1.2.3'; Pinned = $false }
        @{ Command = 'npx'; Arguments = @('--package', 'pkg@2.0.0', 'tool'); Package = 'pkg@2.0.0'; Pinned = $true }
        @{ Command = 'cmd'; Arguments = @('/c', 'npx', '-y', '@scope/pkg'); Package = '@scope/pkg'; Pinned = $false }
        @{ Command = 'C:\Program Files\nodejs\npx.cmd'; Arguments = @('-y', 'pkg@1.0.0-beta.1'); Package = 'pkg@1.0.0-beta.1'; Pinned = $true }
        @{ Command = 'uvx'; Arguments = @('mcp-server-git'); Package = 'mcp-server-git'; Pinned = $false }
        @{ Command = 'uvx'; Arguments = @('--from', 'mcp-server-fetch==2025.1.17', 'mcp-server-fetch'); Package = 'mcp-server-fetch==2025.1.17'; Pinned = $true }
    ) {
        $r = InModuleScope HaltLaunch -Parameters @{ C = $Command; A = $Arguments } {
            param($C, $A) Get-HLPackageSpec -Command $C -ArgumentList $A
        }
        $r.Package | Should -Be $Package
        $r.Pinned | Should -Be $Pinned
    }

    It 'does not judge commands that download nothing by name' {
        $r = InModuleScope HaltLaunch { Get-HLPackageSpec -Command 'node' -ArgumentList @('C:\x\server.js') }
        $r.Pinned | Should -BeNullOrEmpty
    }
}

Describe 'Get-HLMcpServer' {
    BeforeAll {
        $script:Servers = @(InModuleScope HaltLaunch -Parameters @{ P = @($script:McpFixture, $script:McpBroken, 'C:\does\not\exist.json') } {
                param($P) Get-HLMcpServer -Path $P
            })
    }

    It 'finds user and project servers' {
        ($script:Servers | Where-Object Name).Count | Should -Be 7
        ($script:Servers | Where-Object Name -eq 'uvx-unpinned').Scope | Should -Be 'project: C:/Users/x/proj'
    }

    It 'classifies pinning' {
        ($script:Servers | Where-Object Name -eq 'pinned-npx').Pinned | Should -BeTrue
        ($script:Servers | Where-Object Name -eq 'unpinned-npx').Pinned | Should -BeFalse
        ($script:Servers | Where-Object Name -eq 'latest-npx').Pinned | Should -BeFalse
        ($script:Servers | Where-Object Name -eq 'local-node').Pinned | Should -BeNullOrEmpty
        ($script:Servers | Where-Object Name -eq 'uvx-pinned').Pinned | Should -BeTrue
    }

    It 'never carries tokens, headers or URL keys into the result' {
        $dump = $script:Servers | ConvertTo-Json -Depth 6
        $dump | Should -Not -Match 'FAKE-TOKEN'
        $dump | Should -Not -Match 'FAKE-HEADER'
        $dump | Should -Not -Match 'FAKE-URL-KEY'
        ($script:Servers | Where-Object Name -eq 'remote').Url | Should -Be 'https://mcp.example.com'
    }

    It 'reports an unreadable file instead of failing' {
        ($script:Servers | Where-Object Transport -eq 'unreadable').File | Should -Be $script:McpBroken
    }
}

Describe 'Lockdown checks' {
    Context 'npm ignore-scripts' {
        It 'is green when on' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { Get-NativeResult "true`n" }
            (InModuleScope HaltLaunch { Get-HLNpmIgnoreScriptsFinding }).Severity | Should -Be 'Green'
        }
        It 'is amber when off, and says what the fix gives up' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { Get-NativeResult "false`n" }
            $f = InModuleScope HaltLaunch { Get-HLNpmIgnoreScriptsFinding }
            $f.Severity | Should -Be 'Amber'
            $f.Advice | Should -Match 'What you give up'
        }
        It 'is info when npm is missing' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'Program not found: npm' }
            (InModuleScope HaltLaunch { Get-HLNpmIgnoreScriptsFinding }).Severity | Should -Be 'Info'
        }
    }

    Context 'MCP pins' {
        It 'flags each unpinned launcher and nothing else' {
            Mock -ModuleName HaltLaunch Get-HLMcpConfigFile { @($script:McpFixture) }
            $f = @(InModuleScope HaltLaunch { Get-HLMcpPinFinding })
            $amber = @($f | Where-Object Severity -eq 'Amber')
            $amber.Count | Should -Be 3
            ($amber.Title -join '|') | Should -Match 'unpinned-npx'
            ($amber.Title -join '|') | Should -Match 'latest-npx'
            ($amber.Title -join '|') | Should -Match 'uvx-unpinned'
            ($f | ConvertTo-Json) | Should -Not -Match 'FAKE-'
        }
        It 'is NOT CHECKED (gap) for a config file that cannot be read' {
            Mock -ModuleName HaltLaunch Get-HLMcpConfigFile { @($script:McpBroken) }
            $gap = @((InModuleScope HaltLaunch { Get-HLMcpPinFinding }) | Where-Object Severity -eq 'Gap')
            $gap.Count | Should -Be 1
            $gap[0].Title | Should -Match '^Could not read'
        }
        It 'is green when there are no config files' {
            Mock -ModuleName HaltLaunch Get-HLMcpConfigFile { @('C:\does\not\exist.json') }
            (InModuleScope HaltLaunch { Get-HLMcpPinFinding }).Severity | Should -Be 'Green'
        }
    }

    Context 'global npm packages' {
        It 'is green when everything is known' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { Get-NativeResult '{"dependencies":{"npm":{"version":"11.0.0"},"@aikidosec/safe-chain":{"version":"1.5.31"}}}' }
            (InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }).Severity | Should -Be 'Green'
        }
        It 'is info, not a gap, when npm is missing for the global package list' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'Program not found: npm' }
            (InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }).Severity | Should -Be 'Info'
        }
        It 'is NOT CHECKED (gap) when the global npm packages cannot be listed for any other reason' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { Get-NativeResult 'not json at all' }
            (InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }).Severity | Should -Be 'Gap'
        }
        It 'lists unknown packages' {
            Mock -ModuleName HaltLaunch Invoke-HLNative { Get-NativeResult '{"dependencies":{"npm":{"version":"11.0.0"},"mystery-tool":{"version":"0.0.1"}}}' }
            $f = InModuleScope HaltLaunch { Get-HLGlobalNpmFinding }
            $f.Severity | Should -Be 'Amber'
            $f.Detail | Should -Be 'mystery-tool@0.0.1'
        }
    }

    Context 'VS Code Workspace Trust' {
        BeforeAll {
            $script:Settings = Join-Path $TestDrive 'settings.json'
            Mock -ModuleName HaltLaunch Get-HLVSCodeSettingsPath { $script:Settings }
        }
        It 'is green with no settings file (default is on)' {
            Remove-Item $script:Settings -ErrorAction SilentlyContinue
            (InModuleScope HaltLaunch { Get-HLWorkspaceTrustFinding }).Severity | Should -Be 'Green'
        }
        It 'is red when trust is disabled' {
            Set-Content $script:Settings "{`n  // a comment`n  `"security.workspace.trust.enabled`": false`n}"
            (InModuleScope HaltLaunch { Get-HLWorkspaceTrustFinding }).Severity | Should -Be 'Red'
        }
        It 'ignores a commented-out setting' {
            Set-Content $script:Settings "{`n  // `"security.workspace.trust.enabled`": false`n  `"editor.fontSize`": 14`n}"
            (InModuleScope HaltLaunch { Get-HLWorkspaceTrustFinding }).Severity | Should -Be 'Green'
        }
    }

    Context 'UPnP / SSDP services' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        It 'is amber when a service can run, with an admin command for the user' {
            Mock -ModuleName HaltLaunch Get-Service { [pscustomobject]@{ Name = $Name; Status = 'Running'; StartType = 'Manual' } }
            $f = @(InModuleScope HaltLaunch { Get-HLDiscoveryServiceFinding })
            $f.Count | Should -Be 2
            $f.Severity | Sort-Object -Unique | Should -Be 'Amber'
            $f[0].Advice | Should -Match 'ADMIN'
            $f[0].Advice | Should -Match 'What you give up'
        }
        It 'is green when disabled' {
            Mock -ModuleName HaltLaunch Get-Service { [pscustomobject]@{ Name = $Name; Status = 'Stopped'; StartType = 'Disabled' } }
            (@(InModuleScope HaltLaunch { Get-HLDiscoveryServiceFinding }).Severity | Sort-Object -Unique) | Should -Be 'Green'
        }
    }

    Context 'Security log and audit policy' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
        BeforeAll {
            $script:AdminFile = Join-Path $TestDrive 'admin-audit.json'
            Mock -ModuleName HaltLaunch Get-HLAdminAuditPath { $script:AdminFile }
            # What auditpol really answers in a normal (non-admin) window on this PC.
            Mock -ModuleName HaltLaunch Invoke-HLAuditPol {
                [pscustomobject]@{ ExitCode = 1314; StdOut = ''; TimedOut = $false
                    StdErr = "Error 0x00000522 occurred:`r`nA required privilege is not held by the client." }
            }
        }
        It 'says "not checked (needs admin)" rather than guessing' {
            Remove-Item $script:AdminFile -ErrorAction SilentlyContinue
            Mock -ModuleName HaltLaunch Get-WinEvent { throw 'unauthorized' }
            $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
            $f.Count | Should -Be 2
            $f.Severity | Sort-Object -Unique | Should -Be 'Info'
        }
        It 'is NOT CHECKED (gap), not "needs admin", when the admin task results file cannot be read' {
            Mock -ModuleName HaltLaunch Get-WinEvent { throw 'unauthorized' }
            Set-Content $script:AdminFile '{ not json'
            $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
            $size = @($f | Where-Object { $_.Title -match 'Security log size' })
            $size.Count | Should -Be 1
            $size[0].Severity | Should -Be 'Gap'
            $size[0].Title | Should -Match 'results could not be read'
            $size[0].Title | Should -Not -Match 'needs admin'
            Remove-Item $script:AdminFile -ErrorAction SilentlyContinue
        }
        It 'uses the admin task results when present' {
            Mock -ModuleName HaltLaunch Get-WinEvent { throw 'unauthorized' }
            Set-Content $script:AdminFile '{"time":"2026-12-12T03:00:00","securityLogMaxBytes":20971520,"auditPolicyNoAuditing":["Logon","Something Else"]}'
            $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
            $f[0].Severity | Should -Be 'Amber'
            $f[0].Title | Should -Match '20 MB'
            $f[1].Severity | Should -Be 'Amber'
            $f[1].Title | Should -Match 'Logon'
            $f[1].Title | Should -Not -Match 'Something Else'
        }
        It 'is not a Go on an older results file that cannot show whether Logon records failures' {
            Mock -ModuleName HaltLaunch Get-WinEvent { throw 'unauthorized' }
            Set-Content $script:AdminFile '{"time":"2026-12-12T03:00:00","securityLogMaxBytes":1073741824,"auditPolicyNoAuditing":[]}'
            $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
            $f[0].Severity | Should -Be 'Green'
            $f[1].Severity | Should -Be 'Amber'
            $f[1].Title | Should -Match 'could NOT be confirmed'
            $f[1].Advice | Should -Match 'Register-HaltLaunchTasks\.ps1'
        }

        Context 'results file with every setting (written by the SYSTEM script itself)' {
            BeforeAll {
                $script:AuditGoodText = Get-Content (Join-Path $PSScriptRoot 'fixtures\auditpol\good.txt') -Raw
                $systemText = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\setup\system\Write-HaltLaunchAdminAudit.ps1') -Raw
                $from = $systemText.IndexOf('# Audit lines to settings: begin')
                $to = $systemText.IndexOf('# Audit lines to settings: end')
                $script:ParseCode = $systemText.Substring($from, $to - $from)
                # Runs the SYSTEM script's own parsing lines on auditpol text and saves the file
                # the way that script does, so the test covers writer and reader together.
                function Save-AdminAudit {
                    param([string]$AuditText)
                    $lines = @($AuditText -split "`r?`n")
                    $noAuditing = $null
                    $auditSettings = $null
                    . ([scriptblock]::Create($script:ParseCode))
                    $value = [ordered]@{ time = '2026-12-14 09:30'; securityLogMaxBytes = 1073741824; problems = @()
                        auditPolicyNoAuditing = @($noAuditing); auditPolicy = @($auditSettings) }
                    [System.IO.File]::WriteAllText($script:AdminFile, ($value | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
                    $null = $lines
                }
            }
            BeforeEach {
                Mock -ModuleName HaltLaunch Get-WinEvent { throw 'unauthorized' }
            }

            It 'the SYSTEM script finds the parsing block and records all 41 settings' {
                $script:ParseCode.Length | Should -BeGreaterThan 100
                Save-AdminAudit -AuditText $script:AuditGoodText
                $saved = Get-Content -LiteralPath $script:AdminFile -Raw | ConvertFrom-Json
                @($saved.auditPolicy).Count | Should -Be 41
                (@($saved.auditPolicy) | Where-Object subcategory -eq 'Logon').setting | Should -Be 'Success and Failure'
                @($saved.auditPolicyNoAuditing) | Should -Contain 'Other Logon/Logoff Events'
            }

            It 'is green for a large log and a full audit policy' {
                Save-AdminAudit -AuditText $script:AuditGoodText
                $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
                $f.Count | Should -Be 2
                $f.Severity | Sort-Object -Unique | Should -Be 'Green'
                $f[1].Detail | Should -Match 'Logon: Success and Failure'
            }

            It 'is amber when Logon is "<Setting>" instead of Success and Failure' -ForEach @(
                @{ Setting = 'Success' }
                @{ Setting = 'Failure' }
                @{ Setting = 'No Auditing' }
            ) {
                Save-AdminAudit -AuditText ($script:AuditGoodText -replace '(?m)^(  Logon\s+)Success and Failure', "`$1$Setting")
                $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
                $f[1].Severity | Should -Be 'Amber'
                $f[1].Title | Should -Be "Audit policy (from the weekly admin task): Logon is ""$Setting"" (should be Success and Failure)"
                $f[1].Detail | Should -Match '4625'
                $f[1].Advice | Should -Match 'subcategory:"Logon"'
            }

            It 'is amber for "<Subcategory>" set to Failure only or No Auditing' -ForEach @(
                @{ Subcategory = 'Credential Validation' }
                @{ Subcategory = 'User Account Management' }
                @{ Subcategory = 'Security Group Management' }
                @{ Subcategory = 'Audit Policy Change' }
                @{ Subcategory = 'Process Creation' }
                @{ Subcategory = 'Other Object Access Events' }
            ) {
                foreach ($setting in @('Failure', 'No Auditing')) {
                    $text = $script:AuditGoodText -replace ('(?m)^(  ' + [regex]::Escape($Subcategory) + '\s{2,})(Success and Failure|Success)\s*$'), "`$1$setting"
                    $text | Should -Not -Be $script:AuditGoodText
                    Save-AdminAudit -AuditText $text
                    $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
                    $f[1].Severity | Should -Be 'Amber'
                    $f[1].Title | Should -Be "Audit policy (from the weekly admin task): $Subcategory is ""$setting"" (should be Success)"
                }
            }

            It 'is amber when a setting HaltLaunch relies on is missing from the file' {
                $text = ($script:AuditGoodText -split "`r?`n" | Where-Object { $_ -notmatch '^\s+Process Creation\s' }) -join "`r`n"
                Save-AdminAudit -AuditText $text
                $f = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding })
                $f[1].Severity | Should -Be 'Amber'
                $f[1].Title | Should -Match 'Process Creation is "not listed"'
            }

            It 'gives the same answer as the direct check for the same auditpol text' {
                $text = $script:AuditGoodText -replace '(?m)^(  Logon\s+)Success and Failure', '$1Success'
                Save-AdminAudit -AuditText $text
                $viaTask = @(InModuleScope HaltLaunch { Get-HLSecurityLogFinding } | Where-Object Severity -eq 'Amber')
                $script:DirectResult = [pscustomobject]@{ ExitCode = 0; StdOut = $text; StdErr = ''; TimedOut = $false }
                Mock -ModuleName HaltLaunch Invoke-HLAuditPol { $script:DirectResult }
                $direct = @(InModuleScope HaltLaunch { Get-HLAuditPolicyFinding } | Where-Object Severity -eq 'Amber')
                $viaTask.Count | Should -Be 1
                $direct.Count | Should -Be 1
                $viaTask[0].Title | Should -Match 'Logon is "Success" \(should be Success and Failure\)'
                $direct[0].Title | Should -Match 'Logon is "Success" \(should be Success and Failure\)'
            }
        }
    }

    Context 'Audit policy read with auditpol' {
        BeforeAll {
            $script:AuditGood = Get-Content (Join-Path $PSScriptRoot 'fixtures\auditpol\good.txt') -Raw
            function Get-AuditFinding {
                param([string]$StdOut, [int]$ExitCode = 0, [string]$StdErr = '')
                $script:AuditResult = [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $false }
                Mock -ModuleName HaltLaunch Invoke-HLAuditPol { $script:AuditResult }
                @(InModuleScope HaltLaunch { Get-HLAuditPolicyFinding })
            }
        }

        It 'parses categories, subcategories and settings' {
            $rows = @(InModuleScope HaltLaunch -Parameters @{ Text = $script:AuditGood } { ConvertFrom-HLAuditPolText -Text $Text })
            $rows.Count | Should -Be 41
            ($rows | Where-Object Subcategory -eq 'Logon').Category | Should -Be 'Logon/Logoff'
            ($rows | Where-Object Subcategory -eq 'Logon').Setting | Should -Be 'Success and Failure'
            ($rows | Where-Object Subcategory -eq 'Other Logon/Logoff Events').Setting | Should -Be 'No Auditing'
            ($rows | Where-Object Subcategory -eq 'Audit Policy Change').Category | Should -Be 'Policy Change'
        }

        It 'uses one shared list of 7 settings, including Process Creation and Other Object Access Events' {
            $rules = @(InModuleScope HaltLaunch { Get-HLAuditPolicyRule })
            ($rules | ForEach-Object { $_.Subcategory }) | Should -Be @('Logon', 'Credential Validation', 'User Account Management', 'Security Group Management', 'Audit Policy Change', 'Process Creation', 'Other Object Access Events')
        }

        It 'flags "<Subcategory>" set to No Auditing both when read directly and from the admin task' -ForEach @(
            @{ Subcategory = 'Logon'; Category = 'Logon/Logoff' }
            @{ Subcategory = 'Credential Validation'; Category = 'Account Logon' }
            @{ Subcategory = 'User Account Management'; Category = 'Account Management' }
            @{ Subcategory = 'Security Group Management'; Category = 'Account Management' }
            @{ Subcategory = 'Audit Policy Change'; Category = 'Policy Change' }
            @{ Subcategory = 'Process Creation'; Category = 'Detailed Tracking' }
            @{ Subcategory = 'Other Object Access Events'; Category = 'Object Access' }
        ) {
            $text = $script:AuditGood -replace ('(?m)^(  ' + [regex]::Escape($Subcategory) + '\s{2,})(Success and Failure|Success)\s*$'), '$1No Auditing'
            $text | Should -Not -Be $script:AuditGood
            $direct = @(Get-AuditFinding -StdOut $text | Where-Object Severity -eq 'Amber')
            $direct.Count | Should -Be 1
            $direct[0].Title | Should -Match ([regex]::Escape("Audit policy, ${Category}: $Subcategory is ""No Auditing"""))

            $script:AuditResult = [pscustomobject]@{ ExitCode = 5; StdOut = ''; StdErr = 'Access is denied.'; TimedOut = $false }
            Mock -ModuleName HaltLaunch Invoke-HLAuditPol { $script:AuditResult }
            $viaTask = @(InModuleScope HaltLaunch -Parameters @{ Names = @($Subcategory, 'File System') } { Get-HLAuditPolicyFinding -AdminTaskNoAuditing $Names })
            $viaTask.Count | Should -Be 1
            $viaTask[0].Severity | Should -Be 'Amber'
            $viaTask[0].Title | Should -Be "Audit policy does not record: $Subcategory (from the weekly admin task)"
        }

        It 'reports the six categories as green when run as admin with a good policy' {
            $f = @(Get-AuditFinding -StdOut $script:AuditGood)
            $f.Count | Should -Be 6
            ($f.Title -join '|') | Should -Match 'Detailed Tracking'
            ($f.Title -join '|') | Should -Match 'Object Access'
            $f.Severity | Sort-Object -Unique | Should -Be 'Green'
            ($f.Title -join '|') | Should -Match 'Logon/Logoff'
            ($f.Title -join '|') | Should -Match 'Account Logon'
            ($f.Title -join '|') | Should -Match 'Account Management'
            ($f.Title -join '|') | Should -Match 'Policy Change'
            ($f.Title -join '|') | Should -Not -Match 'needs admin'
        }

        It 'is amber when Logon is "<Setting>" instead of Success and Failure' -ForEach @(
            @{ Setting = 'Success' }
            @{ Setting = 'Failure' }
            @{ Setting = 'No Auditing' }
        ) {
            $text = $script:AuditGood -replace '(?m)^(  Logon\s+)Success and Failure', "`$1$Setting"
            $f = @(Get-AuditFinding -StdOut $text)
            $logon = $f | Where-Object Title -match 'Logon/Logoff'
            $logon.Severity | Should -Be 'Amber'
            $logon.Title | Should -Match 'should be Success and Failure'
            $logon.Advice | Should -Match 'auditpol /set /subcategory:"Logon" /success:enable /failure:enable'
            $logon.Advice | Should -Match 'ADMIN'
            $logon.Advice | Should -Match 'What you give up'
            @($f | Where-Object Severity -eq 'Amber').Count | Should -Be 1
        }

        It 'is amber for Account Management and Policy Change when nothing is recorded' {
            $text = $script:AuditGood -replace '(?m)^(  (User Account Management|Security Group Management|Audit Policy Change)\s+)Success\s*$', '$1No Auditing'
            $f = @(Get-AuditFinding -StdOut $text)
            ($f | Where-Object Title -match 'Account Management').Severity | Should -Be 'Amber'
            ($f | Where-Object Title -match 'Account Management').Title | Should -Match 'User Account Management'
            ($f | Where-Object Title -match 'Account Management').Title | Should -Match 'Security Group Management'
            ($f | Where-Object Title -match 'Policy Change').Severity | Should -Be 'Amber'
            ($f | Where-Object Title -match 'Logon/Logoff').Severity | Should -Be 'Green'
        }

        It 'says "needs admin" when auditpol returns access denied (<ExitCode>)' -ForEach @(
            @{ ExitCode = 1314; StdErr = "Error 0x00000522 occurred:`r`nA required privilege is not held by the client." }
            @{ ExitCode = 5; StdErr = "Error 0x00000005 occurred:`r`nAccess is denied." }
        ) {
            $f = @(Get-AuditFinding -StdOut '' -ExitCode $ExitCode -StdErr $StdErr)
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Info'
            $f[0].Title | Should -Be 'Audit policy: not checked (a normal window is not allowed to read it)'
        }

        It 'does not say "needs admin" for any other failure' {
            $f = @(Get-AuditFinding -StdOut '' -ExitCode 87 -StdErr 'Error 0x00000057 occurred: The parameter is incorrect.')
            $f.Count | Should -Be 1
            $f[0].Severity | Should -Be 'Gap'
            $f[0].Title | Should -Not -Match 'needs admin'
            $f[0].Detail | Should -Match '0x00000057'
        }

        It 'is NOT CHECKED (gap) for a category that is missing from the auditpol output' {
            $onlySystem = (($script:AuditGood -split "`r?`n") | Select-Object -First 8) -join "`n"
            $f = @(Get-AuditFinding -StdOut $onlySystem)
            $missing = @($f | Where-Object { $_.Title -match 'not found in the auditpol output' })
            $missing.Count | Should -BeGreaterThan 0
            @($missing | Where-Object Severity -ne 'Gap').Count | Should -Be 0
        }

        It 'does not say "needs admin" when the output cannot be understood' {
            $f = @(Get-AuditFinding -StdOut 'Systemueberwachungsrichtlinie')
            $f[0].Title | Should -Be 'Audit policy: could not be read'
            $f[0].Severity | Should -Be 'Gap'
        }
    }

    Context 'Ollama listener' {
        It 'is green on 127.0.0.1' {
            Mock -ModuleName HaltLaunch Get-HLNetworkListener { [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 11434 } }
            $f = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding })
            ($f | Where-Object Source -eq 'Ollama' | Select-Object -Last 1).Severity | Should -Be 'Green'
        }
        It 'is red on 0.0.0.0 and never offers to change it' {
            Mock -ModuleName HaltLaunch Get-HLNetworkListener { [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 11434 } }
            $f = @(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding }) | Select-Object -Last 1
            $f.Severity | Should -Be 'Red'
            $f.Advice | Should -Match 'will not change this'
        }
        It 'is info when Ollama is not running' {
            Mock -ModuleName HaltLaunch Get-HLNetworkListener { }
            (@(InModuleScope HaltLaunch { Get-HLOllamaListenerFinding }) | Select-Object -Last 1).Severity | Should -Be 'Info'
        }
    }
}

Describe 'Invoke-HLLockdownAudit' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        $script:NoAccepted = Join-Path $TestDrive 'no-accepted.json'
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:NoAccepted }
        Mock -ModuleName HaltLaunch Get-HLNpmIgnoreScriptsFinding { Get-TestFinding Amber 'npm ignore-scripts is OFF' }
        Mock -ModuleName HaltLaunch Get-HLMcpPinFinding { Get-TestFinding Green 'mcp ok' }
        Mock -ModuleName HaltLaunch Get-HLGlobalNpmFinding { throw 'boom' }
        Mock -ModuleName HaltLaunch Get-HLWorkspaceTrustFinding { Get-TestFinding Green 'trust ok' }
        Mock -ModuleName HaltLaunch Get-HLDiscoveryServiceFinding { Get-TestFinding Green 'svc ok' }
        foreach ($extra in 'Get-HLDiskEncryptionFinding', 'Get-HLFirewallFinding', 'Get-HLMalwareProtectionFinding', 'Get-HLRemoteAccessFinding') { Mock -ModuleName HaltLaunch $extra { } }
        Mock -ModuleName HaltLaunch Get-HLSecurityLogFinding { Get-TestFinding Info 'needs admin' }
        Mock -ModuleName HaltLaunch Test-HLSafeChain { Get-TestFinding Green 'sc ok' }
        Mock -ModuleName HaltLaunch Get-HLClaudeHookFinding { Get-TestFinding Green 'hook ok' }
        Mock -ModuleName HaltLaunch Get-HLOllamaListenerFinding { Get-TestFinding Green 'ollama ok' }
        Mock -ModuleName HaltLaunch Get-HLPackageManagerFinding { Get-TestFinding Green 'pm ok' }
        Mock -ModuleName HaltLaunch Get-HLProgramsFolderFinding { Get-TestFinding Green 'programs ok' }
        Mock -ModuleName HaltLaunch Invoke-HLNative { Get-NativeResult '' }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
    }

    It 'runs every check, survives a failing one, and saves a report' {
        $r = Invoke-HLLockdownAudit -PassThru 6>$null
        $r.Verdict | Should -Be 'Incomplete'
        $r.Findings.Count | Should -Be 11
        ($r.Findings | Where-Object Title -match "'global npm packages' check failed").Severity | Should -Be 'Gap'
        Test-Path $r.TextPath | Should -BeTrue
        $r.TextPath | Should -BeLike (Join-Path $script:Reports '*-lockdown-audit.txt')
    }

    It 'gives Go when every check ran, even though the Security log needs an admin window (an Info line, not a gap)' {
        Mock -ModuleName HaltLaunch Get-HLGlobalNpmFinding { Get-TestFinding Green 'npm ok' }
        Mock -ModuleName HaltLaunch Get-HLNpmIgnoreScriptsFinding { Get-TestFinding Green 'ignore-scripts on' }
        $r = Invoke-HLLockdownAudit -PassThru 6>$null
        $r.Verdict | Should -Be 'Go'
        @($r.Findings | Where-Object Severity -eq 'Gap').Count | Should -Be 0
    }

    It 'changes nothing without -Fix' {
        $null = Invoke-HLLockdownAudit -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0
    }

    It 'with -Fix asks first and changes nothing on No' {
        $null = Invoke-HLLockdownAudit -Fix -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -ParameterFilter { $GivesUp -match 'npm rebuild' }
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0
    }

    It 'with -Fix and Yes sets npm ignore-scripts' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $null = Invoke-HLLockdownAudit -Fix -PassThru 6>$null
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 1 -ParameterFilter {
            ($ArgumentList -join ' ') -eq 'config set ignore-scripts true'
        }
    }
}

Describe 'Show-HLResult' {
    It 'prints Gap findings after Red and before Amber, labelled NOT CHECKED' {
        $out = InModuleScope HaltLaunch {
            $f = @(
                (New-HLFinding -Severity Amber -Title 'amber-title')
                (New-HLFinding -Severity Gap -Title 'gap-title' -Advice 'try again')
                (New-HLFinding -Severity Red -Title 'red-title')
            )
            Show-HLResult -Heading 'h' -Findings $f 6>&1 | Out-String
        }
        $r = $out.IndexOf('red-title'); $g = $out.IndexOf('gap-title'); $a = $out.IndexOf('amber-title')
        $r | Should -BeGreaterThan -1
        $g | Should -BeGreaterThan $r
        $a | Should -BeGreaterThan $g
        $out | Should -Match '\[NOT CHECKED\] gap-title'
        $out | Should -Match 'What to do: try again'
        $out | Should -Match 'STOP'
    }

    It 'with -Skip prints no heading and only the later findings, cleaned, with Detail and Advice, and the whole verdict summary' {
        $out = InModuleScope HaltLaunch {
            $first = New-HLFinding -Severity Gap -Title 'first-gap'
            $later = New-HLFinding -Severity Amber -Title 'later' -Detail 'later-detail' -Advice 'later-advice'
            $later.Title = 'later' + [char]0x1B
            $all = @($first, $later)
            $shown = Show-HLResult -Heading 'the-heading' -Findings $all -Skip 1 -Report ([pscustomobject]@{ TextPath = 'C:\r.txt' }) 6>&1 | Out-String
            $shown + 'SUMMARY=' + (Get-HLVerdict -Findings $all).Summary
        }
        $out | Should -Not -Match 'the-heading'
        $out | Should -Not -Match 'first-gap'
        $out | Should -Match ([regex]::Escape('later<U+001B>'))
        $out | Should -Match 'later-detail'
        $out | Should -Match 'What to do: later-advice'
        $out | Should -Match 'Report saved: C:\\r\.txt'
        $out.Contains([string][char]0x1B) | Should -BeFalse
        $summary = ($out -split 'SUMMARY=')[1].Trim()
        $out | Should -Match ([regex]::Escape($summary))
    }

    It 'prints nothing in a nested run, with or without -Skip' {
        $out = InModuleScope HaltLaunch {
            Mock Test-HLNestedRun { $true }
            $f = @((New-HLFinding -Severity Amber -Title 'a'), (New-HLFinding -Severity Amber -Title 'b'))
            Show-HLResult -Heading 'h' -Findings $f -Skip 1 6>&1 | Out-String
        }
        $out.Trim() | Should -Be ''
    }

    It 'cleans a heading and a title changed after creation' {
        $bidi = [string][char]0x202E
        $out = InModuleScope HaltLaunch -Parameters @{ B = $bidi } {
            param($B)
            $f = New-HLFinding -Severity Amber -Title 'ok'
            $f.Title = 'bad' + $B
            Show-HLResult -Heading ('head' + [char]0x1B) -Findings @($f) 6>&1 | Out-String
        }
        $out | Should -Match ([regex]::Escape('bad<U+202E>'))
        $out | Should -Match ([regex]::Escape('head<U+001B>'))
        $out.Contains($bidi) | Should -BeFalse
        $out.Contains([string][char]0x1B) | Should -BeFalse
    }
}
