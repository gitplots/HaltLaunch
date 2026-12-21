BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force

    # Everything is built inside $TestDrive; no test reads the real VS Code or Brave folders.
    function Add-VSCodeExtension {
        param([string]$Root, [string]$Publisher, [string]$Name, [string]$Version = '1.0.0', [string]$From = 'gallery',
            [string[]]$Events = @(), [switch]$NotRecorded)
        $folderName = "$Publisher.$Name-$Version".ToLowerInvariant()
        $folder = Join-Path $Root $folderName
        $null = New-Item -ItemType Directory -Path $folder -Force
        @{ name = $Name; publisher = $Publisher; version = $Version; displayName = "Demo $Name"; activationEvents = $Events } |
            ConvertTo-Json | Set-Content -LiteralPath (Join-Path $folder 'package.json')
        if ($NotRecorded) { return }
        $index = Join-Path $Root 'extensions.json'
        $list = @()
        if (Test-Path -LiteralPath $index) { $list = @(Get-Content -LiteralPath $index -Raw | ConvertFrom-Json | ForEach-Object { $_ }) }
        $list += [pscustomobject]@{
            identifier = @{ id = "$Publisher.$Name" }; version = $Version; relativeLocation = $folderName
            metadata   = @{ source = $From; publisherDisplayName = "$Publisher Inc" }
        }
        ConvertTo-Json -InputObject @($list) -Depth 5 | Set-Content -LiteralPath $index
    }

    function Add-BraveExtension {
        param([string]$Root, [string]$Id, [hashtable]$Manifest, [string]$ProfileName = 'Default', [object]$Record = $null,
            [hashtable]$Messages = $null)
        $versionFolder = Join-Path $Root "$ProfileName\Extensions\$Id\1.0.0_0"
        $null = New-Item -ItemType Directory -Path $versionFolder -Force
        $Manifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $versionFolder 'manifest.json')
        if ($Messages) {
            $null = New-Item -ItemType Directory -Path (Join-Path $versionFolder '_locales\en') -Force
            $Messages | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $versionFolder '_locales\en\messages.json')
        }
        if ($null -ne $Record) {
            $file = Join-Path $Root "$ProfileName\Secure Preferences"
            $settings = @{}
            if (Test-Path -LiteralPath $file) {
                $old = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
                foreach ($p in $old.extensions.settings.PSObject.Properties) { $settings[$p.Name] = $p.Value }
            }
            $settings[$Id] = $Record
            @{ extensions = @{ settings = $settings } } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $file
        }
    }

    $script:IdA = 'a' * 32
    $script:IdB = 'b' * 32
    $script:IdC = 'c' * 32
}

Describe 'Get-HLVSCodeExtension' {
    BeforeAll {
        $script:Root = Join-Path $TestDrive 'vscode'
        Add-VSCodeExtension -Root $script:Root -Publisher 'ms-python' -Name 'python' -Version '2026.1.0'
        Add-VSCodeExtension -Root $script:Root -Publisher 'Some-Dev' -Name 'helper' -From 'vsix' -Events '*'
        Add-VSCodeExtension -Root $script:Root -Publisher 'old' -Name 'leftover' -NotRecorded
        $script:Found = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root } { Get-HLVSCodeExtension -Root $Root })
    }

    It 'lists the recorded extensions and skips leftover folders' {
        $script:Found.Count | Should -Be 2
        $script:Found.Id | Should -Contain 'ms-python.python'
        $script:Found.Id | Should -Not -Contain 'old.leftover'
    }

    It 'reads publisher, version, where it came from and whether it starts by itself' {
        $helper = $script:Found | Where-Object { $_.Id -eq 'some-dev.helper' }
        $helper.Publisher | Should -Be 'Some-Dev'
        $helper.Version | Should -Be '1.0.0'
        $helper.InstalledFrom | Should -Be 'vsix'
        $helper.RunsAtStartup | Should -BeTrue
        ($script:Found | Where-Object { $_.Id -eq 'ms-python.python' }).RunsAtStartup | Should -BeFalse
    }

    It 'reports nothing as a problem when every file reads fine' {
        $problems = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root; P = $problems } { Get-HLVSCodeExtension -Root $Root -Problem $P })
        $problems.Count | Should -Be 0
    }

    It 'reports an extensions.json and an extension package.json that cannot be read' {
        $root = Join-Path $TestDrive 'vscode-broken'
        Add-VSCodeExtension -Root $root -Publisher 'a' -Name 'good'
        Add-VSCodeExtension -Root $root -Publisher 'b' -Name 'bad'
        Set-Content -LiteralPath (Join-Path $root 'b.bad-1.0.0\package.json') -Value '{ not json'
        $problems = New-Object System.Collections.Generic.List[string]
        $found = @(InModuleScope HaltLaunch -Parameters @{ Root = $root; P = $problems } { Get-HLVSCodeExtension -Root $Root -Problem $P })
        $found.Count | Should -Be 1
        $problems.Count | Should -Be 1
        $problems[0] | Should -Match 'b\.bad-1\.0\.0'
        Set-Content -LiteralPath (Join-Path $root 'extensions.json') -Value '{ not json'
        $again = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $root; P = $again } { Get-HLVSCodeExtension -Root $Root -Problem $P })
        ($again -join '|') | Should -Match 'extensions\.json'
    }

    It 'reads a package.json whose keys differ only by case, with no problem and the right values' {
        $root = Join-Path $TestDrive 'vscode-case'
        Add-VSCodeExtension -Root $root -Publisher 'ms-python' -Name 'python' -Version '1.0.0'
        Set-Content -LiteralPath (Join-Path $root 'ms-python.python-1.0.0\package.json') -Value '{ "name": "python", "Name": "Python", "publisher": "ms-python", "version": "1.0.0", "displayName": "Python", "activationEvents": ["onStartupFinished"] }'
        $problems = New-Object System.Collections.Generic.List[string]
        $found = @(InModuleScope HaltLaunch -Parameters @{ Root = $root; P = $problems } { Get-HLVSCodeExtension -Root $Root -Problem $P })
        $problems.Count | Should -Be 0
        $found.Count | Should -Be 1
        $found[0].Id | Should -Be 'ms-python.python'
        $found[0].Version | Should -Be '1.0.0'
        $found[0].InstalledFrom | Should -Be 'gallery'
        $found[0].RunsAtStartup | Should -BeTrue
    }

    It 'reports the extensions folder when it cannot be listed (not "no extensions")' {
        $problems = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root; P = $problems } {
                Mock Get-ChildItem { Write-Error 'Access to the path is denied.' } -ParameterFilter { $LiteralPath -eq $Root }
                Get-HLVSCodeExtension -Root $Root -Problem $P
            })
        $problems.Count | Should -Be 1
    }

    It 'returns nothing when the folder does not exist' {
        @(InModuleScope HaltLaunch -Parameters @{ Root = (Join-Path $TestDrive 'nope') } { Get-HLVSCodeExtension -Root $Root }).Count | Should -Be 0
    }
}

Describe 'Get-HLVSCodeExtensionFinding' {
    BeforeAll {
        function Get-Finding {
            param([object[]]$Extensions)
            @(InModuleScope HaltLaunch -Parameters @{ Extensions = $Extensions } {
                    Get-HLVSCodeExtensionFinding -Extensions $Extensions -KnownPublishers @('ms-python')
                })
        }
        function Get-Extension {
            param([string]$Publisher = 'ms-python', [string]$From = 'gallery', [bool]$Startup = $false)
            [pscustomobject]@{ Id = "$Publisher.demo".ToLowerInvariant(); DisplayName = 'Demo'; Publisher = $Publisher; PublisherDisplay = ''
                Version = '1.0.0'; InstalledFrom = $From; RunsAtStartup = $Startup; Path = 'x' }
        }
    }

    It 'is green when nothing is installed' {
        (Get-Finding @())[0].Severity | Should -Be 'Green'
    }

    It 'is one green summary for known publishers from the Marketplace' {
        $f = Get-Finding @((Get-Extension))
        @($f).Count | Should -Be 1
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'ms-python\.demo 1\.0\.0'
    }

    It 'is amber with an id for an unknown publisher' {
        $f = Get-Finding @((Get-Extension -Publisher 'Some-Dev' -Startup $true))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be 'vscode-extension-some-dev-demo'
        $f[0].Title | Should -Match 'not on HaltLaunch''s list of known publishers'
        $f[0].Detail | Should -Match 'starts by itself'
    }

    It 'is amber for a known publisher installed from a file' {
        $f = Get-Finding @((Get-Extension -From 'vsix'))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '\.vsix'
    }
}

Describe 'Get-HLBraveExtension' {
    BeforeAll {
        $script:Root = Join-Path $TestDrive 'brave'
        Add-BraveExtension -Root $script:Root -Id $script:IdA -Record @{ from_webstore = $true; state = 1 } -Manifest @{
            manifest_version = 3; name = '__MSG_appName__'; version = '2.5.0'; default_locale = 'en'
            permissions = @('storage', 'tabs'); host_permissions = @('https://example.com/*'); background = @{ service_worker = 'sw.js' }
        } -Messages @{ appname = @{ message = 'Tidy Tabs' } }
        Add-BraveExtension -Root $script:Root -Id $script:IdB -Record @{ from_webstore = $false; state = 0 } -Manifest @{
            manifest_version = 2; name = 'Old Style'; version = '0.1'; author = 'Someone'
            permissions = @('cookies', '<all_urls>'); content_scripts = @(@{ matches = @('*://*/*'); js = @('a.js') })
        }
        Add-BraveExtension -Root $script:Root -Id $script:IdC -ProfileName 'Profile 1' -Manifest @{
            manifest_version = 3; name = 'No Record'; version = '1.0'; update_url = 'https://clients2.google.com/service/update2/crx'
        }
        $null = New-Item -ItemType Directory -Path (Join-Path $script:Root 'Default\Extensions\Temp') -Force
        $script:Found = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root } { Get-HLBraveExtension -Root $Root })
    }

    It 'finds extensions in every profile and ignores folders that are not extensions' {
        $script:Found.Count | Should -Be 3
        ($script:Found | Where-Object { $_.Id -eq $script:IdC }).Profile | Should -Be 'Profile 1'
    }

    It 'looks the real name up and reads version, permissions, sites and background' {
        $a = $script:Found | Where-Object { $_.Id -eq $script:IdA }
        $a.Name | Should -Be 'Tidy Tabs'
        $a.Version | Should -Be '2.5.0'
        $a.Permissions | Should -Be @('storage', 'tabs')
        $a.Sites | Should -Be @('https://example.com/*')
        $a.FromStore | Should -BeTrue
        $a.Enabled | Should -BeTrue
        $a.RunsInBackground | Should -BeTrue
    }

    It 'separates site patterns from permissions in old-style extensions' {
        $b = $script:Found | Where-Object { $_.Id -eq $script:IdB }
        $b.Permissions | Should -Be @('cookies')
        $b.Sites | Should -Contain '<all_urls>'
        $b.Sites | Should -Contain '*://*/*'
        $b.FromStore | Should -BeFalse
        $b.Enabled | Should -BeFalse
        $b.Author | Should -Be 'Someone'
    }

    It 'reports nothing as a problem when every file reads fine' {
        $problems = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root; P = $problems } { Get-HLBraveExtension -Root $Root -Problem $P })
        $problems.Count | Should -Be 0
    }

    It 'reports a Preferences file and an extension manifest that cannot be read' {
        $root = Join-Path $TestDrive 'brave-broken'
        Add-BraveExtension -Root $root -Id $script:IdA -Manifest @{ manifest_version = 3; name = 'Fine'; version = '1.0' }
        Add-BraveExtension -Root $root -Id $script:IdB -Manifest @{ manifest_version = 3; name = 'Bad'; version = '1.0' }
        Set-Content -LiteralPath (Join-Path $root ('Default\Extensions\{0}\1.0.0_0\manifest.json' -f $script:IdB)) -Value '{ not json'
        Set-Content -LiteralPath (Join-Path $root 'Default\Preferences') -Value '{ not json'
        $problems = New-Object System.Collections.Generic.List[string]
        $found = @(InModuleScope HaltLaunch -Parameters @{ Root = $root; P = $problems } { Get-HLBraveExtension -Root $Root -Problem $P })
        $found.Count | Should -Be 1
        $problems.Count | Should -Be 2
        ($problems -join '|') | Should -Match 'Preferences'
        ($problems -join '|') | Should -Match 'manifest\.json'
    }

    It 'reports a Brave profile folder that cannot be listed' {
        $problems = New-Object System.Collections.Generic.List[string]
        $null = @(InModuleScope HaltLaunch -Parameters @{ Root = $script:Root; P = $problems } {
                Mock Get-ChildItem { Write-Error 'Access to the path is denied.' } -ParameterFilter { $LiteralPath -eq $Root }
                Get-HLBraveExtension -Root $Root -Problem $P
            })
        $problems.Count | Should -Be 1
    }

    It 'falls back to the update address when the profile has no record' {
        ($script:Found | Where-Object { $_.Id -eq $script:IdC }).FromStore | Should -BeTrue
    }
}

Describe 'Get-HLBraveExtensionFinding' {
    BeforeAll {
        function Get-Finding {
            param([object[]]$Extensions, [bool]$Installed = $true)
            @(InModuleScope HaltLaunch -Parameters @{ Extensions = $Extensions; Installed = $Installed } {
                    Get-HLBraveExtensionFinding -Extensions $Extensions -BraveInstalled $Installed
                })
        }
        function Get-Extension {
            param([bool]$FromStore = $true, [string[]]$Permissions = @('storage'), [string[]]$Sites = @('https://example.com/*'),
                [string]$ProfileName = 'Default', [bool]$Enabled = $true)
            [pscustomobject]@{ Id = $script:IdA; Profile = $ProfileName; Name = 'Demo'; Version = '1.0'; Author = ''; FromStore = $FromStore
                Enabled = $Enabled; Permissions = $Permissions; Sites = $Sites; RunsInBackground = $false }
        }
    }

    It 'is info when Brave has no profile and green when it has no extensions' {
        (Get-Finding @() $false)[0].Severity | Should -Be 'Info'
        (Get-Finding @())[0].Severity | Should -Be 'Green'
    }

    It 'is green for a store extension with limited access' {
        $f = Get-Finding @((Get-Extension))
        $f[0].Severity | Should -Be 'Green'
        $f[0].Detail | Should -Match 'Sites: https://example\.com/\*'
    }

    It 'is amber when it did not come from the store' {
        $f = Get-Finding @((Get-Extension -FromStore $false))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Id | Should -Be "brave-extension-$($script:IdA)"
        $f[0].Title | Should -Match 'did not come from the Chrome Web Store'
    }

    It 'is amber for access to every website' {
        $f = Get-Finding @((Get-Extension -Sites '<all_urls>'))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'every website'
        $f[0].Detail | Should -Match 'Sites: all websites'
    }

    It 'is amber, in plain English, for a high-risk permission' {
        $f = Get-Finding @((Get-Extension -Permissions 'debugger', 'storage'))
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'remote debugger'
    }

    It 'names the profile and says when it is switched off' {
        $f = Get-Finding @((Get-Extension -ProfileName 'Profile 2' -Enabled $false))
        $f[0].Title | Should -Match '\[profile Profile 2\] \(currently switched off\)'
    }

    It 'ships a permission list whose entries all have plain-English text' {
        $rules = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Data\risky-permissions.json') -Raw | ConvertFrom-Json
        @($rules.allSites) | Should -Contain '<all_urls>'
        foreach ($level in 'high', 'medium') {
            foreach ($p in $rules.$level.PSObject.Properties) { $p.Value | Should -Not -BeNullOrEmpty }
        }
    }
}

Describe 'Get-HLExtensionAudit (audit-extensions)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:AcceptedFile = Join-Path $TestDrive 'accepted-list.json'
        $script:Code = Join-Path $TestDrive 'audit-vscode'
        $script:BraveRoot = Join-Path $TestDrive 'audit-brave'
        Add-VSCodeExtension -Root $script:Code -Publisher 'Some-Dev' -Name 'helper'
        Add-BraveExtension -Root $script:BraveRoot -Id $script:IdA -Record @{ from_webstore = $true } -Manifest @{
            manifest_version = 3; name = 'Tidy'; version = '1.0'; permissions = @('storage')
        }
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
        Mock -ModuleName HaltLaunch Get-HLVSCodeExtensionRoot { $script:Code }
        Mock -ModuleName HaltLaunch Get-HLBraveUserDataRoot { $script:BraveRoot }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Write-Warning { }
    }

    BeforeEach {
        if (Test-Path -LiteralPath $script:AcceptedFile) { Remove-Item -LiteralPath $script:AcceptedFile -Force }
    }

    It 'is exported with the audit-extensions alias' {
        (Get-Alias audit-extensions).Definition | Should -Be 'Get-HLExtensionAudit'
    }

    It 'gives Caution for an unknown publisher, says how to accept it and saves a report' {
        $r = Get-HLExtensionAudit -PassThru
        $r.Verdict | Should -Be 'Caution'
        $amber = @($r.Findings | Where-Object { $_.Severity -eq 'Amber' })
        $amber.Count | Should -Be 1
        $amber[0].Advice | Should -Match 'audit-extensions -Accept vscode-extension-some-dev-helper -Reason'
        @($r.Findings | Where-Object { $_.Source -eq 'Brave' -and $_.Severity -eq 'Green' }).Count | Should -Be 1
        Test-Path -LiteralPath $r.JsonPath | Should -BeTrue
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
    }

    It 'gives Go once the finding is accepted, and Caution again after -Unaccept' {
        (Get-HLExtensionAudit -Accept vscode-extension-some-dev-helper -Reason 'I wrote it' -PassThru).Verdict | Should -Be 'Go'
        $again = Get-HLExtensionAudit -PassThru
        $again.Verdict | Should -Be 'Go'
        @($again.Findings | Where-Object { $_.Severity -eq 'Accepted' })[0].Advice | Should -Match '-Unaccept vscode-extension-some-dev-helper'
        (Get-HLExtensionAudit -Unaccept vscode-extension-some-dev-helper -PassThru).Verdict | Should -Be 'Caution'
    }

    It 'needs a reason to accept, and does not accept an id that is not in this run' {
        { Get-HLExtensionAudit -Accept vscode-extension-some-dev-helper } | Should -Throw '*say why*'
        (Get-HLExtensionAudit -Accept vscode-extension-not-there -Reason 'x' -PassThru).Verdict | Should -Be 'Caution'
        Test-Path -LiteralPath $script:AcceptedFile | Should -BeFalse
    }

    It 'is Incomplete, not Go, when a list cannot be read' {
        Mock -ModuleName HaltLaunch Get-HLBraveExtension { throw 'disk error' }
        $r = Get-HLExtensionAudit -Accept vscode-extension-some-dev-helper -Reason 'ok' -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        @($r.Findings | Where-Object { $_.Severity -eq 'Gap' })[0].Title | Should -Match 'could not'
    }

    It 'is Incomplete, naming the file, when an extension file could not be read' {
        Mock -ModuleName HaltLaunch Get-HLVSCodeExtension {
            $list = Get-Variable -Name Problem -ValueOnly -ErrorAction SilentlyContinue
            if ($null -ne $list) { $list.Add('C:\x\package.json: could not be read') }
        }
        $r = Get-HLExtensionAudit -PassThru
        $r.Verdict | Should -Be 'Incomplete'
        $gap = @($r.Findings | Where-Object { $_.Severity -eq 'Gap' })
        $gap.Count | Should -Be 1
        $gap[0].Source | Should -Be 'VS Code'
        $gap[0].Detail | Should -Match 'package\.json'
        @($r.Findings | Where-Object { $_.Source -eq 'VS Code' -and $_.Severity -eq 'Green' }).Count | Should -Be 0
    }

    It 'does not say "no extensions" for <Source> when its folder could not be listed, and does on a clean run' -ForEach @(
        @{ Source = 'VS Code'; Reader = 'Get-HLVSCodeExtension'; Words = 'No VS Code extensions are installed' }
        @{ Source = 'Brave'; Reader = 'Get-HLBraveExtension'; Words = 'No extensions are installed in Brave' }
    ) {
        Mock -ModuleName HaltLaunch $Reader {
            $list = Get-Variable -Name Problem -ValueOnly -ErrorAction SilentlyContinue
            if ($null -ne $list) { $list.Add('C:\x: could not be listed') }
        }
        $r = Get-HLExtensionAudit -PassThru
        @($r.Findings | Where-Object { $_.Source -eq $Source -and $_.Severity -eq 'Gap' }).Count | Should -Be 1
        @($r.Findings | Where-Object { $_.Source -eq $Source -and $_.Title -match $Words }).Count | Should -Be 0
        $r.Verdict | Should -Be 'Incomplete'

        Mock -ModuleName HaltLaunch $Reader { }
        $clean = Get-HLExtensionAudit -PassThru
        @($clean.Findings | Where-Object { $_.Source -eq $Source -and $_.Severity -eq 'Green' -and $_.Title -match $Words }).Count | Should -Be 1
        @($clean.Findings | Where-Object { $_.Source -eq $Source -and $_.Severity -eq 'Gap' }).Count | Should -Be 0
    }
}
