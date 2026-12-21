# One function per lockdown check. Each is read-only and returns findings.

function Get-HLNpmIgnoreScriptsFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'npm'
    try {
        $result = Invoke-HLNative -FilePath 'npm' -ArgumentList @('config', 'get', 'ignore-scripts') -TimeoutSeconds 60
    }
    catch {
        return New-HLFinding -Severity Info -Source $source -Title 'npm was not found, so its ignore-scripts setting was not checked' -Detail $_.Exception.Message
    }

    if ($result.StdOut.Trim() -eq 'true') {
        New-HLFinding -Severity Green -Source $source -Title 'npm ignore-scripts is ON' `
            -Detail 'Packages cannot run install scripts unless you allow it.'
    }
    else {
        New-HLFinding -Severity Amber -Id 'npm-ignore-scripts-off' -Source $source -Title 'npm ignore-scripts is OFF' `
            -Detail 'Any package you install (and all of its dependencies) can run code on this PC during "npm install".' `
            -Advice 'Run "lockdown-audit -Fix" to be offered the fix, or: npm config set ignore-scripts true. What you give up: packages that build native code at install (for example sharp or esbuild) need "npm rebuild <name>" afterwards.'
    }
}

function Get-HLMcpPinFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'MCP config'
    $servers = @(Get-HLMcpServer)

    foreach ($server in @($servers | Where-Object { $_.Transport -eq 'unreadable' })) {
        New-HLFinding -Severity Gap -Source $source -Title "Could not read $($server.File)" -Detail 'The file is not valid JSON, so its MCP servers were not checked.'
    }

    $launched = @($servers | Where-Object { $null -ne $_.Pinned })
    $unpinned = @($launched | Where-Object { -not $_.Pinned })

    foreach ($server in $unpinned) {
        $package = if ($server.Package) { $server.Package } else { '(could not tell which package)' }
        New-HLFinding -Severity Amber -Source $source `
            -Title "MCP server '$($server.Name)' downloads an unpinned package every time it starts: $($server.Runner) $package" `
            -Detail "$($server.File) [$($server.Scope)]. Whatever version is newest on the registry at that moment gets run, including a hijacked one." `
            -Advice "Pin an exact version in that file, for example $($server.Runner) -y <package>@1.2.3."
    }

    if ($unpinned.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "No unpinned npx/uvx packages in Claude Code or MCP configs ($($launched.Count) launcher-based server(s) checked)"
    }
}

function Get-HLGlobalNpmFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'npm'
    try {
        $result = Invoke-HLNative -FilePath 'npm' -ArgumentList @('ls', '-g', '--depth=0', '--json') -TimeoutSeconds 120
        $doc = $result.StdOut | ConvertFrom-HLJson -ErrorAction Stop
    }
    catch {
        # No npm at all is "nothing to check"; any other failure means the list was not looked at.
        if ($_.Exception.Message -match '^Program not found') {
            return New-HLFinding -Severity Info -Source $source -Title 'npm was not found, so there are no global npm packages to check' -Detail $_.Exception.Message
        }
        return New-HLFinding -Severity Gap -Source $source -Title 'Global npm packages could not be listed' -Detail $_.Exception.Message
    }

    # Windows PowerShell hands back a JSON array as one object; unroll it.
    $known = @((Get-Content -Raw -LiteralPath (Join-Path $script:ModuleRoot 'Data\known-global-npm.json') | ConvertFrom-HLJson) | ForEach-Object { $_ })
    $dependencies = $doc | Select-Object -ExpandProperty dependencies -ErrorAction SilentlyContinue
    $installed = @()
    if ($null -ne $dependencies) {
        $installed = @($dependencies.PSObject.Properties | ForEach-Object {
                $version = $_.Value | Select-Object -ExpandProperty version -ErrorAction SilentlyContinue
                [pscustomobject]@{ Name = $_.Name; Version = [string]$version }
            })
    }

    $unknown = @($installed | Where-Object { $known -notcontains $_.Name })
    if ($unknown.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "All $($installed.Count) global npm package(s) are on the known list"
    }
    else {
        $list = ($unknown | ForEach-Object { '{0}@{1}' -f $_.Name, $_.Version }) -join ', '
        $finding = New-HLFinding -Severity Amber -Id 'global-npm-unknown' -Source $source -Title "$($unknown.Count) global npm package(s) are not on the known list" `
            -Detail $list `
            -Advice 'If you installed these on purpose, add the names to HaltLaunch\Data\known-global-npm.json. If not: npm uninstall -g <name>.'
        # What each one says it is, when it arrived and whether a project names it: shown under the finding, never part of it.
        # Only ever for the packages that are not on the known list; a failure here leaves the finding as it is.
        try { $finding = Add-HLItemFact -Finding $finding -Fact @(Get-HLUnknownNpmFact -Package $unknown -CodeFolder ([string](Get-HLSetting -Name CodeFolder))) }
        catch { Write-Verbose "No facts about the unknown npm packages: $($_.Exception.Message)" }
        $finding
    }
}

function Get-HLVSCodeSettingsPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-HLAppSettingPath -ChildPath 'Code\User\settings.json'
}

function Get-HLWorkspaceTrustFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'VS Code'
    $path = Get-HLVSCodeSettingsPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return New-HLFinding -Severity Green -Source $source -Title 'VS Code Workspace Trust is ON (default; no user settings file)' -Detail $path
    }

    # settings.json allows // comments, so it is not strict JSON. Drop comment lines and look for the key.
    $lines = @(Get-Content -LiteralPath $path | Where-Object { $_ -notmatch '^\s*//' })
    $text = $lines -join "`n"

    if ($text -match '"security\.workspace\.trust\.enabled"\s*:\s*false') {
        New-HLFinding -Severity Red -Source $source -Title 'VS Code Workspace Trust is turned OFF' `
            -Detail "$path. Any folder you open can run its tasks and extensions' code straight away." `
            -Advice 'In VS Code: Settings > search "workspace trust" > tick "Security > Workspace > Trust: Enabled". What you give up: nothing but a prompt the first time you open a new folder.'
    }
    elseif ($text -match '"security\.workspace\.trust\.untrustedFiles"\s*:\s*"open"' -or
        $text -match '"security\.workspace\.trust\.startupPrompt"\s*:\s*"never"') {
        New-HLFinding -Severity Amber -Id 'vscode-trust-relaxed' -Source $source -Title 'VS Code Workspace Trust is on, but its prompts are relaxed' `
            -Detail "$path sets untrustedFiles=open or startupPrompt=never." `
            -Advice 'Consider resetting those two settings to their defaults.'
    }
    else {
        New-HLFinding -Severity Green -Source $source -Title 'VS Code Workspace Trust is ON' -Detail $path
    }
}

function Get-HLDiscoveryServiceFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Services'
    if (-not (Test-HLWindows)) {
        # Linux and macOS have no one service for this. What matters is the same: is anything on this
        # computer answering device discovery (SSDP, UDP port 1900) from the network?
        $open = @(Get-HLNetworkListener -Protocol UDP -Port 1900 | Where-Object { $_.LocalAddress -notin @('127.0.0.1', '::1') })
        if ($open.Count -eq 0) {
            New-HLFinding -Severity Green -Source $source -Title 'Nothing listens for device discovery (UPnP / SSDP, UDP port 1900)'
            return
        }
        $look = if (Test-HLMacOS) { 'sudo lsof -nP -iUDP:1900' } else { "sudo ss -lunp 'sport = :1900'" }
        New-HLFinding -Severity Amber -Id 'discovery-udp-1900' -Source $source -Title "A program listens for device discovery (UPnP / SSDP) on UDP port 1900 ($(@($open | ForEach-Object { $_.LocalAddress } | Sort-Object -Unique) -join ', '))" `
            -Detail 'This lets devices and programs on your network find each other, and some routers open ports for them automatically. Malware uses it too.' `
            -Advice "To see which program it is, run it yourself (asks for your password): $look. Close or remove that program if you do not need it. What you give up: automatic discovery of network devices (some casting, printers and media players)."
        return
    }
    $names = [ordered]@{ upnphost = 'UPnP Device Host'; SSDPSRV = 'SSDP Discovery' }

    foreach ($name in $names.Keys) {
        $service = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -eq $service) {
            New-HLFinding -Severity Green -Source $source -Title "$($names[$name]) service is not present"
            continue
        }

        $startType = [string]$service.StartType
        $status = [string]$service.Status
        if ($startType -eq 'Disabled' -and $status -ne 'Running') {
            New-HLFinding -Severity Green -Source $source -Title "$($names[$name]) ($name) is disabled"
        }
        else {
            New-HLFinding -Severity Amber -Id ("service-$name".ToLowerInvariant()) -Source $source -Title "$($names[$name]) ($name) is $status, start type $startType" `
                -Detail 'These let devices and programs on your network find each other and open router ports automatically. Malware uses them too.' `
                -Advice "Needs an ADMIN PowerShell window (run it yourself): Stop-Service $name -Force; Set-Service $name -StartupType Disabled. What you give up: automatic discovery of network devices (some casting, printers and game consoles) and automatic port forwarding. Undo: Set-Service $name -StartupType Manual."
        }
    }
}

function Get-HLAdminAuditPath {
    <#
    .SYNOPSIS
        Where the weekly SYSTEM task leaves the results of checks that need admin rights.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path (Join-Path -Path (Get-HLSystemDataRoot) -ChildPath 'out') -ChildPath 'admin-audit.json'
}

function Get-HLSecurityLogFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateRange(1, 4096)]
        [int]$MinimumSizeMB = 128
    )

    $source = 'Event logs'
    if (-not (Test-HLWindows)) {
        Get-HLUnixLogKeepFinding -MinimumSizeMB $MinimumSizeMB
        return
    }
    $sizeBytes = $null
    $auditLines = $null
    $auditSettings = $null
    $origin = ''

    try {
        $log = Get-WinEvent -ListLog Security -ErrorAction Stop
        $sizeBytes = [long]$log.MaximumSizeInBytes
        $origin = 'read directly'
    }
    catch {
        Write-Verbose "Security log not readable as this user: $($_.Exception.Message)"
    }

    $adminFile = Get-HLAdminAuditPath
    $adminUnreadable = $false
    if (Test-Path -LiteralPath $adminFile -PathType Leaf) {
        try {
            $admin = Get-Content -LiteralPath $adminFile -Raw | ConvertFrom-HLJson
            if ($null -eq $sizeBytes) {
                $value = $admin | Select-Object -ExpandProperty securityLogMaxBytes -ErrorAction SilentlyContinue
                if ($null -ne $value) {
                    $sizeBytes = [long]$value
                    $origin = "from the weekly admin task, $($admin.time)"
                }
            }
            $auditLines = @($admin | Select-Object -ExpandProperty auditPolicyNoAuditing -ErrorAction SilentlyContinue)
            if ($null -eq ($admin.PSObject.Properties['auditPolicyNoAuditing'])) { $auditLines = $null }
            # Newer admin-task files also carry every subcategory with its setting.
            if ($null -ne ($admin.PSObject.Properties['auditPolicy'])) {
                $auditSettings = @($admin.auditPolicy | Where-Object { $null -ne $_ } | ForEach-Object {
                        [pscustomobject]@{ Subcategory = [string](Get-HLPropertyText $_ 'subcategory'); Setting = [string](Get-HLPropertyText $_ 'setting') }
                    })
            }
        }
        catch {
            Write-Verbose "Could not read ${adminFile}: $($_.Exception.Message)"
            $adminUnreadable = $true
        }
    }

    if ($null -eq $sizeBytes -and $adminUnreadable) {
        New-HLFinding -Severity Gap -Source $source -Title 'Security log size: not checked (the weekly admin task''s results could not be read)' `
            -Detail "The file $adminFile exists but could not be read, so this is not simply a missing admin window." `
            -Advice ((Get-HLAdminTaskRepairAdvice) + ' It writes a fresh results file.')
    }
    elseif ($null -eq $sizeBytes) {
        New-HLFinding -Severity Info -Source $source -Title 'Security log size: not checked (a normal window is not allowed to read it)' `
            -Detail 'A normal user cannot read the Security log settings.' `
            -Advice ('To check it yourself, in an ADMIN window: (Get-WinEvent -ListLog Security).MaximumSizeInBytes / 1MB. The weekly admin task collects this automatically once the Background watching add-on is set up. ' + (Get-HLAddonAdvice -Id 'background-watching')) | Set-HLAddonNeed -Addon 'background-watching'
    }
    else {
        $sizeMB = [math]::Round($sizeBytes / 1MB)
        if ($sizeMB -ge $MinimumSizeMB) {
            New-HLFinding -Severity Green -Source $source -Title "Security log can hold $sizeMB MB ($origin)"
        }
        else {
            New-HLFinding -Severity Amber -Id 'security-log-small' -Source $source -Title "Security log is only $sizeMB MB ($origin)" `
                -Detail "It overwrites itself quickly, so evidence of a break-in can be gone within days. Aim for $MinimumSizeMB MB or more." `
                -Advice "Needs an ADMIN window (run it yourself): wevtutil sl Security /ms:$($MinimumSizeMB * 1MB). What you give up: up to $MinimumSizeMB MB of disk space."
        }
    }

    Get-HLAuditPolicyFinding -AdminTaskNoAuditing $auditLines -AdminTaskSetting $auditSettings
}

function Invoke-HLAuditPol {
    <#
    .SYNOPSIS
        Runs "auditpol /get /category:*" (read-only) and returns exit code and output.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $exe = Join-Path $env:SystemRoot 'System32\auditpol.exe'
    Invoke-HLNative -FilePath $exe -ArgumentList @('/get', '/category:*') -TimeoutSeconds 30
}

function ConvertFrom-HLAuditPolText {
    <#
    .SYNOPSIS
        Turns the text of "auditpol /get /category:*" into Category / Subcategory / Setting rows.
    .DESCRIPTION
        Category names start in column 1; subcategories are indented and followed by their setting.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return }
    $settings = 'Success and Failure|No Auditing|Success|Failure'
    $category = $null
    foreach ($line in ($Text -split "`r?`n")) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -match "^\s+(?<sub>\S.*?)\s{2,}(?<setting>$settings)\s*$") {
            if ($null -ne $category) {
                [pscustomobject]@{
                    Category    = $category
                    Subcategory = $Matches['sub'].Trim()
                    Setting     = $Matches['setting']
                }
            }
        }
        elseif ($line -match '^\S' -and $line -notmatch '^(System audit policy|Category/Subcategory)') {
            $category = $line.Trim()
        }
    }
}

function Get-HLAuditPolicyRule {
    <#
    .SYNOPSIS
        The ONE list of audit-policy settings HaltLaunch checks. Both ways of checking use it:
        reading auditpol directly (admin window) and reading the weekly admin task's results.
        Logon must be exactly "Success and Failure"; the others need at least Success.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param()

    @{ Category = 'Logon/Logoff'; Subcategory = 'Logon'; Need = 'Success and Failure'
        Why = 'Without it, failed sign-in attempts (4625) or successful network and RDP sign-ins (4624) are not recorded.' }
    @{ Category = 'Account Logon'; Subcategory = 'Credential Validation'; Need = 'Success'
        Why = 'Without it, password checks against local accounts (4776) are not recorded.' }
    @{ Category = 'Account Management'; Subcategory = 'User Account Management'; Need = 'Success'
        Why = 'Without it, new or changed user accounts (4720, 4722, 4738) are not recorded.' }
    @{ Category = 'Account Management'; Subcategory = 'Security Group Management'; Need = 'Success'
        Why = 'Without it, someone being added to Administrators (4732) is not recorded.' }
    @{ Category = 'Policy Change'; Subcategory = 'Audit Policy Change'; Need = 'Success'
        Why = 'Without it, someone switching auditing off (4719) is not recorded.' }
    @{ Category = 'Detailed Tracking'; Subcategory = 'Process Creation'; Need = 'Success'
        Why = 'Without it, programs being started (4688) are not recorded.' }
    @{ Category = 'Object Access'; Subcategory = 'Other Object Access Events'; Need = 'Success'
        Why = 'Without it, new or changed scheduled tasks (4698, 4702) are not recorded.' }
}

function Test-HLAuditPolicySetting {
    <#
    .SYNOPSIS
        True when a setting satisfies a rule from Get-HLAuditPolicyRule. Used by both ways of
        checking, so "Logon: Success only" is judged the same whoever read it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [hashtable]$Rule,
        [AllowNull()] [AllowEmptyString()] [string]$Setting
    )

    if ($Rule.Need -eq 'Success and Failure') { return ($Setting -eq 'Success and Failure') }
    $Setting -in @('Success', 'Success and Failure')
}

function Get-HLAuditPolicyFinding {
    <#
    .SYNOPSIS
        Reads the audit policy with auditpol and reports every category in
        Get-HLAuditPolicyRule (the same list the admin-task path uses).
    .DESCRIPTION
        Says "needs admin" only when auditpol itself answers access denied. In that case the
        results left by the weekly admin task are used, if there are any.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        # Subcategories the weekly admin task found set to "No Auditing"; $null = no such results.
        [AllowNull()]
        [string[]]$AdminTaskNoAuditing,

        # Every subcategory with its setting (Subcategory, Setting), as the weekly admin task
        # records it since 2026-12-14; $null = an older results file without them.
        [AllowNull()]
        [object[]]$AdminTaskSetting
    )

    $source = 'Event logs'
    $rules = @(Get-HLAuditPolicyRule)
    $setAdvice = 'Needs an ADMIN window (run it yourself): auditpol /set /subcategory:"{0}" /success:enable /failure:enable. What you give up: a busier Security log. Undo: the same command with /success:disable /failure:disable.'

    $result = $null
    $problem = ''
    try {
        $result = Invoke-HLAuditPol
    }
    catch {
        $problem = $_.Exception.Message
    }

    $rows = @()
    if ($null -ne $result -and $result.ExitCode -eq 0) {
        $rows = @(ConvertFrom-HLAuditPolText -Text $result.StdOut)
        if ($rows.Count -eq 0) { $problem = 'auditpol ran but its output was not understood (it may not be in English).' }
    }
    elseif ($null -ne $result) {
        $output = (("$($result.StdErr)`n$($result.StdOut)") -replace '\s+', ' ').Trim()
        # 5 = access denied, 1314 = a required privilege is not held: what a non-admin window gets.
        $denied = ($result.ExitCode -eq 5) -or ($result.ExitCode -eq 1314) -or
            ($output -match '0x00000005|0x00000522|Access is denied|required privilege is not held')
        if ($denied) {
            if ($null -ne $AdminTaskSetting -and @($AdminTaskSetting).Count -gt 0) {
                # Full settings: the same test as the direct check, so "Success only" is caught too.
                $bad = @()
                $why = @()
                $advice = @()
                foreach ($rule in $rules) {
                    $row = $AdminTaskSetting | Where-Object { $_.Subcategory -eq $rule.Subcategory } | Select-Object -First 1
                    $setting = if ($row) { [string]$row.Setting } else { 'not listed' }
                    if (-not (Test-HLAuditPolicySetting -Rule $rule -Setting $setting)) {
                        $bad += "$($rule.Subcategory) is ""$setting"" (should be $($rule.Need))"
                        $why += $rule.Why
                        $advice += ($setAdvice -f $rule.Subcategory)
                    }
                }
                if ($bad.Count -eq 0) {
                    New-HLFinding -Severity Green -Source $source -Title 'Audit policy records the events post-run-check relies on (from the weekly admin task)' `
                        -Detail (($rules | ForEach-Object { $name = $_.Subcategory; "${name}: $(($AdminTaskSetting | Where-Object { $_.Subcategory -eq $name } | Select-Object -First 1).Setting)" }) -join '; ')
                }
                else {
                    New-HLFinding -Severity Amber -Id 'audit-policy-admin-task' -Source $source -Title "Audit policy (from the weekly admin task): $($bad -join '; ')" `
                        -Detail ($why -join ' ') `
                        -Advice ($advice -join ' ')
                }
                return
            }
            if ($null -eq $AdminTaskNoAuditing) {
                New-HLFinding -Severity Info -Source $source -Title 'Audit policy: not checked (a normal window is not allowed to read it)' `
                    -Detail "auditpol answered access denied: $output" `
                    -Advice ('Run lockdown-audit in an ADMIN window to check it, or run: auditpol /get /category:*. The weekly admin task collects this automatically once the Background watching add-on is set up. ' + (Get-HLAddonAdvice -Id 'background-watching')) | Set-HLAddonNeed -Addon 'background-watching'
                return
            }
            $missingRules = @($rules | Where-Object { $AdminTaskNoAuditing -contains $_.Subcategory })
            $missing = @($missingRules | ForEach-Object { $_.Subcategory })
            if ($missing.Count -eq 0) {
                # An older results file only lists what is switched off completely. It cannot
                # tell "Logon: Success only" from "Success and Failure", so this is not a Go.
                New-HLFinding -Severity Amber -Id 'audit-policy-admin-task-old' -Source $source -Title 'Audit policy: nothing is switched off, but failed sign-ins could NOT be confirmed (older admin-task results)' `
                    -Detail 'The weekly admin task on this PC is an older version. It records only the settings that say "No Auditing", so it cannot show whether Logon records failures as well as successes.' `
                    -Advice ((Get-HLAdminTaskRepairAdvice) + ' Or run lockdown-audit in an admin window, which reads the policy directly.')
            }
            else {
                New-HLFinding -Severity Amber -Id 'audit-policy-admin-task' -Source $source -Title "Audit policy does not record: $($missing -join ', ') (from the weekly admin task)" `
                    -Detail (($missingRules | ForEach-Object { $_.Why }) -join ' ') `
                    -Advice ($setAdvice -f '<name>')
            }
            return
        }
        $problem = "auditpol failed with exit code $($result.ExitCode): $output"
    }

    if ($rows.Count -eq 0) {
        New-HLFinding -Severity Gap -Source $source -Title 'Audit policy: could not be read' `
            -Detail $problem `
            -Advice 'This is not a permissions problem. Run it yourself to see the error: auditpol /get /category:*'
        return
    }

    foreach ($category in @($rules | ForEach-Object { $_.Category } | Select-Object -Unique)) {
        $inCategory = @($rows | Where-Object { $_.Category -eq $category })
        if ($inCategory.Count -eq 0) {
            New-HLFinding -Severity Gap -Source $source -Title "Audit policy, ${category}: not found in the auditpol output" `
                -Advice 'Check it yourself: auditpol /get /category:*'
            continue
        }
        $detail = ($inCategory | ForEach-Object { "$($_.Subcategory): $($_.Setting)" }) -join '; '
        $bad = @()
        $why = @()
        $advice = @()
        foreach ($rule in ($rules | Where-Object { $_.Category -eq $category })) {
            $row = $inCategory | Where-Object { $_.Subcategory -eq $rule.Subcategory } | Select-Object -First 1
            $setting = if ($row) { $row.Setting } else { 'not listed' }
            if (-not (Test-HLAuditPolicySetting -Rule $rule -Setting $setting)) {
                $bad += "$($rule.Subcategory) is ""$setting"" (should be $($rule.Need))"
                $why += $rule.Why
                $advice += ($setAdvice -f $rule.Subcategory)
            }
        }
        if ($bad.Count -eq 0) {
            $checked = (($rules | Where-Object { $_.Category -eq $category }) | ForEach-Object { $_.Subcategory }) -join ', '
            New-HLFinding -Severity Green -Source $source -Title "Audit policy, ${category}: OK ($checked recorded)" -Detail $detail
        }
        else {
            New-HLFinding -Severity Amber -Id ('audit-policy-' + (($category -replace '[^A-Za-z]+', '-').ToLowerInvariant())) -Source $source -Title "Audit policy, ${category}: $($bad -join '; ')" `
                -Detail "$($why -join ' ') All settings: $detail" `
                -Advice ($advice -join ' ')
        }
    }
}

function Get-HLOllamaHostSetting {
    <#
    .SYNOPSIS
        Every OLLAMA_HOST value this account would start Ollama with. Windows keeps one for the
        user and one for the PC; Linux and macOS have the one in this session.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    if (Test-HLWindows) {
        [Environment]::GetEnvironmentVariable('OLLAMA_HOST', 'User')
        [Environment]::GetEnvironmentVariable('OLLAMA_HOST', 'Machine')
        return
    }
    Get-HLEnvironmentValue -Name 'OLLAMA_HOST'
}

function Get-HLOllamaListenerFinding {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $source = 'Ollama'
    if (-not [bool](Get-HLSetting -Name OllamaCheck)) {
        # Off is never shown as a pass: one Info says so (the weaker-settings Amber rides on the result).
        New-HLFinding -Severity Info -Source $source -Title 'The Ollama exposure check is turned off (OllamaCheck setting)'
        return
    }
    $port = [int](Get-HLSetting -Name OllamaPort)
    $portNote = ''
    if ($port -ne [int](Get-HLSettingDefinition -Name OllamaPort).Default) { $portNote = 'This port is the OllamaPort setting.' }
    $listeners = @(Get-HLNetworkListener -Protocol TCP -Port $port)
    $envHost = @(Get-HLOllamaHostSetting) | Where-Object { $_ }

    $exposedSetting = @($envHost | Where-Object { $_ -notmatch '^(http://)?(127\.0\.0\.1|localhost|\[?::1\]?)(:\d+)?/?$' })
    if ($exposedSetting.Count -gt 0) {
        New-HLFinding -Severity Red -Source $source -Title "OLLAMA_HOST is set to $($exposedSetting -join ', ')" `
            -Detail 'That tells Ollama to accept connections from other devices. Anyone on your network could use or replace your models.' `
            -Advice 'Turn OFF "Expose Ollama to the network" in Ollama''s settings, or remove the OLLAMA_HOST environment variable. HaltLaunch will not change this for you.'
    }

    if ($listeners.Count -eq 0) {
        New-HLFinding -Severity Info -Source $source -Title "Ollama is not running (nothing is listening on port $port)" -Detail $portNote
        return
    }

    $addresses = @($listeners | ForEach-Object { [string]$_.LocalAddress } | Sort-Object -Unique)
    $exposed = @($addresses | Where-Object { $_ -notin @('127.0.0.1', '::1') })
    if ($exposed.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "Ollama only listens on this PC ($($addresses -join ', '):$port)"
    }
    else {
        New-HLFinding -Severity Red -Source $source -Title "Port $port is open to the network (listening on $($exposed -join ', '))" `
            -Detail 'Other devices can reach Ollama. Anyone on your network could use or replace your models.' `
            -Advice 'Turn OFF "Expose Ollama to the network" in Ollama''s settings and restart Ollama. HaltLaunch will not change this for you.'
    }
}

function Show-HLResult {
    <#
    .SYNOPSIS
        Prints a run's verdict and findings for a person to read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Heading,

        [AllowEmptyCollection()]
        [AllowNull()]
        [object[]]$Findings,

        [pscustomobject]$Report,

        # The first N findings were already printed (before a question); print only the rest,
        # under the verdict of the whole list, with no heading.
        [ValidateRange(0, 1000000)]
        [int]$Skip = 0,

        # The command whose notice is shown; by default the first word of the heading.
        [string]$Command = ''
    )

    if (Test-HLNestedRun) { return }
    $all = @($Findings | Where-Object { $null -ne $_ })
    # The settings findings count towards the verdict. They are printed with the first part
    # only: with -Skip the first part (and so the settings line) was already shown.
    # The command is the first word of the heading ("scan-repo C:\x"): it says what the notice leaves out.
    $command = if ($Command) { $Command } else { ([string]$Heading -split '\s+')[0] }
    $withSettings = @(Add-HLSettingFinding -Findings $all -Command $command)
    $verdict = Get-HLVerdict -Findings $withSettings
    # The part printed after a question is shown the same way the whole list is: left-out findings as Info.
    $toPrint = if ($Skip -eq 0) { $withSettings } else { @(Resolve-HLAddonFinding -Findings $all) }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add('')
    if ($Skip -eq 0) {
        $lines.Add("== $(ConvertTo-HLSafeText -Text $Heading -SingleLine) ==")
        $sandboxLine = Get-HLSandboxLine
        if ($sandboxLine) { $lines.Add($sandboxLine) }
    }
    $lines.Add($verdict.Summary)
    # A basic check says so again under the verdict (the same sentence the command said first).
    if ($verdict.Basic) {
        $notice = (Get-HLCoverage -Command $command -Findings $withSettings).Notice
        if ($notice) { $lines.Add((ConvertTo-HLSafeText -Text ([string]$notice) -MaxLength 2000 -SingleLine)) }
    }
    # Text is cleaned again here: a title can change after New-HLFinding made it.
    $clean = @($toPrint | Select-Object -Skip $Skip | ForEach-Object { Get-HLCleanFinding -Finding $_ })
    foreach ($severity in Get-HLSeverityOrder) {
        $label = Get-HLSeverityLabel -Severity $severity
        foreach ($finding in @($clean | Where-Object { $_.Severity -eq $severity })) {
            $lines.Add(('[{0,-5}] {1}' -f $label, $finding.Title))
            if ($severity -eq 'Accepted') {
                if ($finding.Detail) { $lines.Add("         $($finding.Detail)") }
                foreach ($fact in @(Get-HLAboutLine -Finding $finding)) { $lines.Add("         $($fact.Label): $($fact.Text)") }
                $lines.Add("         Accepted $($finding.AcceptedOn): $($finding.AcceptedReason)")
            }
            elseif ($severity -ne 'Green') {
                if ($finding.Detail) { $lines.Add("         $($finding.Detail)") }
                foreach ($fact in @(Get-HLAboutLine -Finding $finding)) { $lines.Add("         $($fact.Label): $($fact.Text)") }
                if ($finding.Advice) { $lines.Add("         What to do: $($finding.Advice)") }
                if ($severity -eq 'Overridden') { $lines.Add("         $(Get-HLOverrideLine -Finding $finding)") }
            }
        }
    }
    if ($null -ne $Report) {
        $lines.Add('')
        $lines.Add("Report saved: $($Report.TextPath)")
    }
    Write-Information ($lines -join [Environment]::NewLine) -InformationAction Continue
}
