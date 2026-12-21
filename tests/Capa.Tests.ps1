# The What a program can do add-on: capa reads a program's code and names its abilities.
# Nothing here runs capa, goes online or touches the real data folder: the program is a stand-in
# file, and what capa would answer is given by a mock.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $script:Root 'HaltLaunch\HaltLaunch.psd1') -Force
    $script:Data = Join-Path $TestDrive 'data'
    $script:SettingsFile = Join-Path $TestDrive 'settings.json'
    $dataFolder = $script:Data
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $dataFolder }.GetNewClosure()
    Mock -ModuleName HaltLaunch Get-HLSettingPath { $script:SettingsFile }
    Mock -ModuleName HaltLaunch Get-HLAddonStatePath { Join-Path $TestDrive 'no-addons.json' }
    Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
    # This file brings stand-ins for the programs, so their checks run here.
    $script:ToolsBefore = $env:HALTLAUNCH_TEST_TOOLS
    $env:HALTLAUNCH_TEST_TOOLS = 'stand-in'
    Mock -ModuleName HaltLaunch Get-HLMachineArchitecture { 'amd64' }

    # Files that start the way each kind of program does.
    function Get-TestFile([string]$Name, [byte[]]$Head) {
        $path = Join-Path $TestDrive $Name
        [IO.File]::WriteAllBytes($path, [byte[]]($Head + (1..40)))
        $path
    }
    $script:Exe = Get-TestFile 'tool.exe' @(0x4D, 0x5A, 0x90, 0x00)
    $script:Elf = Get-TestFile 'tool' @(0x7F, 0x45, 0x4C, 0x46)
    $script:Mac = Get-TestFile 'tool-mac' @(0xCF, 0xFA, 0xED, 0xFE)
    $script:Script = Get-TestFile 'install.ps1' @(0x57, 0x72, 0x69, 0x74)

    function Initialize-TestCapa([switch]$NoProgram) {
        if (Test-Path -LiteralPath $script:Data) { Remove-Item -LiteralPath $script:Data -Recurse -Force }
        if (Test-Path -LiteralPath $script:SettingsFile) { Remove-Item -LiteralPath $script:SettingsFile -Force }
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $tool = InModuleScope HaltLaunch { Get-HLReleaseTool -Name Capa }
        $script:Program = Join-Path $tool.Folder $tool.ProgramName
        if (-not $NoProgram) {
            $null = New-Item -ItemType Directory -Path $tool.Folder -Force
            Set-Content -LiteralPath $script:Program -Value 'stand-in'
        }
    }
    # capa's answer for a list of rule names. A name that starts with "lib:" is one of its helper rules.
    function ConvertTo-TestCapaJson([string[]]$Rule = @()) {
        $rules = [ordered]@{}
        foreach ($name in $Rule) {
            $helper = $name.StartsWith('lib:')
            $plain = if ($helper) { $name.Substring(4) } else { $name }
            $rules[$plain] = [ordered]@{ meta = [ordered]@{ name = $plain; namespace = 'test/space'; lib = $helper; is_subscope_rule = $false }; matches = @() }
        }
        [ordered]@{ meta = [ordered]@{ version = '9.8.7'; flavor = 'static' }; rules = $rules } | ConvertTo-Json -Depth 8
    }
    function Initialize-TestNative {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        $script:Answer = [pscustomobject]@{ ExitCode = 0; StdOut = (ConvertTo-TestCapaJson -Rule 'write file', 'get hostname'); StdErr = ''; TimedOut = $false }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $script:Calls.Add([pscustomobject]@{ FilePath = $FilePath; ArgumentList = @($ArgumentList); TimeoutSeconds = $TimeoutSeconds })
            $script:Answer
        }
    }
    function Get-TestFinding([string]$Path = $script:Exe) {
        InModuleScope HaltLaunch -Parameters @{ Path = $Path } { @(Get-HLCapaFinding -Path $Path) }
    }
}

AfterAll {
    if ($null -eq $script:ToolsBefore) { Remove-Item Env:\HALTLAUNCH_TEST_TOOLS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_TOOLS = $script:ToolsBefore }
}

Describe 'Get-HLCapaFinding' {
    BeforeEach { Initialize-TestCapa; Initialize-TestNative }

    It 'ordinary abilities are information only, in capa''s own plain names' {
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Info'
        $findings[0].Id | Should -Be 'program-abilities-list'
        $findings[0].Title | Should -Be 'What this program can do (capa): 2 abilities found'
        $findings[0].Detail | Should -Match '^get hostname, write file\.'
        $findings[0].Detail | Should -Match 'without running it'
    }
    It 'leaves capa''s helper rules out' {
        $script:Answer.StdOut = ConvertTo-TestCapaJson -Rule 'write file', 'lib:contain loop'
        $finding = @(Get-TestFinding)[0]
        $finding.Title | Should -Match ': 1 ability found$'
        $finding.Detail | Should -Not -Match 'contain loop'
    }
    It 'an ability on the caution list is amber, in plain words, with the capa rule that says so: <Rule>' -ForEach @(
        @{ Rule = 'inject DLL'; Plain = 'puts its own code into another running program' }
        @{ Rule = 'log keystrokes via polling'; Plain = 'records what is typed on the keyboard' }
        @{ Rule = 'gather chrome based browser login information'; Plain = 'reads stored passwords or the sign-in data of other programs' }
        @{ Rule = 'patch Antimalware Scan Interface function'; Plain = 'switches off or tampers with security tools' }
        @{ Rule = 'delete volume shadow copies'; Plain = 'deletes backups or restore points' }
        @{ Rule = 'inject shellcode using thread pool work insertion with TP_IO'; Plain = 'puts its own code into another running program' }
    ) {
        $script:Answer.StdOut = ConvertTo-TestCapaJson -Rule 'write file', $Rule
        $findings = @(Get-TestFinding)
        @($findings.Severity) | Should -Be @('Amber', 'Info')
        $findings[0].Id | Should -Be 'program-abilities-risky'
        $findings[0].Title | Should -Be "This program can do things that deserve a second look: $Plain"
        $findings[0].Detail | Should -Match ([regex]::Escape("(capa: $Rule)"))
        $findings[0].Detail | Should -Match 'a caution, not proof of harm'
    }
    It 'using an encryption method is not a caution' {
        $script:Answer.StdOut = ConvertTo-TestCapaJson -Rule 'encrypt data using AES', 'encrypt data using RC4 PRGA', 'enumerate files on Windows'
        @(@(Get-TestFinding).Severity) | Should -Be @('Info')
    }
    It 'nothing found is information, and says it is not proof of safe' {
        $script:Answer.StdOut = ConvertTo-TestCapaJson
        $findings = @(Get-TestFinding)
        $findings[0].Severity | Should -Be 'Info'
        $findings[0].Title | Should -Match 'found nothing it has a rule for'
        $findings[0].Detail | Should -Match 'packed'
        $findings[0].Detail | Should -Match 'not proof of safe'
    }
    It 'hands capa only the path of the program, with the time limit of the setting' {
        $null = Get-TestFinding
        $script:Calls.Count | Should -Be 1
        $script:Calls[0].FilePath | Should -Be $script:Program
        $script:Calls[0].ArgumentList | Should -Be @('--quiet', '--json', $script:Exe)
        $script:Calls[0].TimeoutSeconds | Should -Be 120
        [IO.File]::WriteAllText($script:SettingsFile, '{ "ProgramAbilitiesSeconds": 300 }', (New-Object Text.UTF8Encoding $false))
        InModuleScope HaltLaunch { $script:SettingsCache = $null }
        $null = Get-TestFinding
        $script:Calls[1].TimeoutSeconds | Should -Be 300
    }
    It 'a program that takes too long is NOT CHECKED, with how to give it longer' {
        $script:Answer = [pscustomobject]@{ ExitCode = -1; StdOut = ''; StdErr = ''; TimedOut = $true }
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Id | Should -Be 'program-abilities-timeout'
        $findings[0].Title | Should -Match 'did not finish within 120 seconds'
        $findings[0].Advice | Should -Match 'ProgramAbilitiesSeconds'
    }
    It 'a program capa cannot read is NOT CHECKED' {
        $script:Answer = [pscustomobject]@{ ExitCode = 16; StdOut = ''; StdErr = 'ERROR    capa:  Input file does not appear to be a supported      helpers.py:272'; TimedOut = $false }
        $findings = @(Get-TestFinding)
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Id | Should -Be 'program-abilities-unsupported'
    }
    It 'an error from capa, or an answer that is not its JSON, is NOT CHECKED' {
        foreach ($answer in @(
                [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'ERROR    capa: something went wrong             main.py:123'; TimedOut = $false },
                [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = ''; TimedOut = $false },
                [pscustomobject]@{ ExitCode = 0; StdOut = '{ "meta": {} }'; StdErr = ''; TimedOut = $false })) {
            $script:Answer = $answer
            $findings = @(Get-TestFinding)
            $findings.Count | Should -Be 1
            $findings[0].Severity | Should -Be 'Gap'
            $findings[0].Id | Should -Be 'program-abilities-failed'
        }
        $script:Answer = [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'ERROR    capa: something went wrong             main.py:123'; TimedOut = $false }
        @(Get-TestFinding)[0].Detail | Should -Match 'exit code 1: something went wrong\.$'
    }
    It 'reads Linux programs too' {
        @(Get-TestFinding -Path $script:Elf)[0].Id | Should -Be 'program-abilities-list'
    }
    It 'a Mac program is NOT CHECKED: capa cannot read those, and it is not started' {
        $findings = @(Get-TestFinding -Path $script:Mac)
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Title | Should -Match 'capa cannot read Mac programs'
        $script:Calls.Count | Should -Be 0
    }
    It 'adds nothing for a file that is not a compiled program' {
        @(Get-TestFinding -Path $script:Script).Count | Should -Be 0
        @(Get-TestFinding -Path (Join-Path $TestDrive 'not-there.exe')).Count | Should -Be 0
        $script:Calls.Count | Should -Be 0
    }
}

Describe 'capa when the add-on is not set up, or has gone missing' {
    BeforeEach { Initialize-TestNative }

    It 'not set up: left out and named for a program, nothing at all for another file' {
        Initialize-TestCapa -NoProgram
        $findings = @(Get-TestFinding)
        $findings.Count | Should -Be 1
        $findings[0].Addon | Should -Be 'program-abilities'
        $resolved = @(InModuleScope HaltLaunch -Parameters @{ F = $findings } { Resolve-HLAddonFinding -Findings $F })
        $resolved[0].Severity | Should -Be 'Info'
        $resolved[0].Title | Should -Match '^Not part of this check \(What a program can do is not set up\)'
        @(Get-TestFinding -Path $script:Script).Count | Should -Be 0
        $script:Calls.Count | Should -Be 0
        $coverage = InModuleScope HaltLaunch { Get-HLCoverage -Command 'check-installer' }
        @($coverage.Addons | Where-Object { $_.Id -eq 'program-abilities' }).Count | Should -Be 1
    }
    It 'is Ready with the program and NotSetUp without' {
        Initialize-TestCapa
        (InModuleScope HaltLaunch { Get-HLAddonState -Id 'program-abilities' }).State | Should -Be 'Ready'
        Initialize-TestCapa -NoProgram
        (InModuleScope HaltLaunch { Get-HLAddonState -Id 'program-abilities' }).State | Should -Be 'NotSetUp'
    }
    It 'capa gone after it was set up (its folder is still there): NOT CHECKED, not left out' {
        Initialize-TestCapa
        Remove-Item -LiteralPath $script:Program -Force
        $findings = @(InModuleScope HaltLaunch -Parameters @{ F = @(Get-TestFinding) } { Resolve-HLAddonFinding -Findings $F })
        $findings[0].Severity | Should -Be 'Gap'
        $findings[0].Detail | Should -Match 'gone missing'
        $findings[0].Detail | Should -Match 'never asks an antivirus to leave a folder alone'
    }
    It 'inside a test run that brings no stand-ins, capa is left out entirely' {
        Initialize-TestCapa
        Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $true }
        $before = $env:HALTLAUNCH_TEST_TOOLS
        $addons = $env:HALTLAUNCH_TEST_ADDONS
        try {
            $env:HALTLAUNCH_TEST_ADDONS = 'all-complete'
            Remove-Item Env:\HALTLAUNCH_TEST_TOOLS -ErrorAction SilentlyContinue
            @(Get-TestFinding).Count | Should -Be 0
            $script:Calls.Count | Should -Be 0
        }
        finally {
            if ($null -eq $addons) { Remove-Item Env:\HALTLAUNCH_TEST_ADDONS -ErrorAction SilentlyContinue } else { $env:HALTLAUNCH_TEST_ADDONS = $addons }
            if ($null -ne $before) { $env:HALTLAUNCH_TEST_TOOLS = $before }
            Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
        }
    }
}

Describe 'The caution list' {
    BeforeAll { $script:List = @(InModuleScope HaltLaunch { Get-HLCapaRiskyAbility }) }

    It 'has the six abilities that were settled, in plain words' {
        @($script:List.Id) | Should -Be @('inject-code', 'record-keystrokes', 'read-stored-passwords', 'tamper-with-security-tools', 'delete-backups', 'encrypt-files-in-bulk')
        foreach ($entry in $script:List) { $entry.Plain | Should -Match '^[a-z][a-z ,-]+$' }
    }
    It 'names capa rules for five of them, and says why the sixth has none' {
        foreach ($entry in @($script:List | Where-Object { $_.Id -ne 'encrypt-files-in-bulk' })) {
            $entry.Rules.Count | Should -BeGreaterThan 3 -Because $entry.Id
            foreach ($rule in $entry.Rules) { $rule | Should -Match '^[a-z0-9_]+(-[a-z0-9_]+)*$' -Because $rule }
        }
        @($script:List | Where-Object { $_.Id -eq 'encrypt-files-in-bulk' })[0].Rules.Count | Should -Be 0
        (Get-Content -Raw -LiteralPath (Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Data') 'risky-abilities.json')) | Should -Match 'capa has no rule for this'
    }
    It 'no rule is listed twice' {
        $all = @($script:List | ForEach-Object { $_.Rules })
        @($all | Select-Object -Unique).Count | Should -Be $all.Count
    }
    It 'turns a rule name into the name the list uses: "<Name>"' -ForEach @(
        @{ Name = 'inject APC'; Slug = 'inject-apc' }
        @{ Name = 'overwrite Master Boot Record (MBR)'; Slug = 'overwrite-master-boot-record-mbr' }
        @{ Name = 'disable AppInit_DLLs code signature enforcement'; Slug = 'disable-appinit_dlls-code-signature-enforcement' }
        @{ Name = ''; Slug = '' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ Name = $Name } { ConvertTo-HLCapaSlug -Name $Name } | Should -Be $Slug
    }
}

Describe 'Get-HLProgramKind' {
    It 'tells the kinds apart by their first bytes' {
        InModuleScope HaltLaunch -Parameters @{ P = $script:Exe } { Get-HLProgramKind -Path $P } | Should -Be 'Windows'
        InModuleScope HaltLaunch -Parameters @{ P = $script:Elf } { Get-HLProgramKind -Path $P } | Should -Be 'Linux'
        InModuleScope HaltLaunch -Parameters @{ P = $script:Mac } { Get-HLProgramKind -Path $P } | Should -Be 'Mac'
        InModuleScope HaltLaunch -Parameters @{ P = $script:Script } { Get-HLProgramKind -Path $P } | Should -Be ''
        $empty = Join-Path $TestDrive 'empty.exe'; [IO.File]::WriteAllBytes($empty, [byte[]]@())
        InModuleScope HaltLaunch -Parameters @{ P = $empty } { Get-HLProgramKind -Path $P } | Should -Be ''
    }
}

Describe 'check-installer asks capa, and Install-Capa.ps1 as a file' {
    BeforeAll {
        $script:Path = Join-Path (Join-Path $script:Root 'setup') 'Install-Capa.ps1'
        $tokens = $null; $errors = $null
        $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$tokens, [ref]$errors)
        $script:ParseErrors = @($errors).Count
        $script:Text = Get-Content -LiteralPath $script:Path -Raw
    }
    It 'check-installer calls the add-on for a file' {
        $installer = Get-Content -Raw -LiteralPath (Join-Path (Join-Path (Join-Path $script:Root 'HaltLaunch') 'Public') 'Test-HLInstaller.ps1')
        $installer | Should -Match "'Program abilities' \{ Get-HLCapaFinding -Path \`$full \}"
    }
    It 'parses, refuses an admin window and never asks for one' {
        $script:ParseErrors | Should -Be 0
        $script:Text | Should -Not -Match '#Requires -RunAsAdministrator'
        $script:Text | Should -Match 'This is an elevated \(admin\) window'
        $script:Text | Should -Not -Match '(?i)-Verb\s+RunAs|Invoke-Expression|\biex\b|\bsudo\b'
    }
    It 'has -Remove only, and supports -WhatIf' {
        @($script:Ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) | Should -Be @('Remove')
        $script:Ast.ParamBlock.Attributes.Extent.Text -join ' ' | Should -Match 'SupportsShouldProcess = \$true'
    }
    It 'downloads nothing itself and never touches an antivirus setting' {
        $script:Text | Should -Not -Match '(?i)Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\bcurl(\.exe)?\b|\bwget\b|WebClient|HttpClient|Start-BitsTransfer|DownloadFile'
        $script:Text | Should -Not -Match '(?i)Add-MpPreference|Set-MpPreference|ExclusionPath|ExclusionProcess'
        $script:Text | Should -Match 'Install-HLReleaseTool -Name Capa'
    }
}
