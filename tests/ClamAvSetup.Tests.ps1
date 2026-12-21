# setup\Install-ClamAv.ps1: the ClamAV add-on's own setup script. Nothing is downloaded, unpacked
# or run here: the script is parsed, its functions are cut out of it and run against stand-ins
# for winget, the unpack step and ClamAV's updater, in folders under $TestDrive.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Path = Join-Path $script:Root 'setup\Install-ClamAv.ps1'
    $tokens = $null; $errors = $null
    $script:Ast = [System.Management.Automation.Language.Parser]::ParseFile($script:Path, [ref]$tokens, [ref]$errors)
    $script:ParseErrors = @($errors).Count
    $functions = $script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
    $script:FunctionFile = Join-Path $TestDrive 'clam-functions.ps1'
    Set-Content -LiteralPath $script:FunctionFile -Value (($functions | ForEach-Object { $_.Extent.Text }) -join "`r`n`r`n") -Encoding UTF8
    $script:Pin = [pscustomobject]@{ wingetId = 'Cisco.ClamAV'; version = '9.8.7'; source = 'test' }
}

Describe 'Install-ClamAv.ps1 as a file' {
    It 'parses, refuses an admin window and never asks for one' {
        $script:ParseErrors | Should -Be 0
        $text = Get-Content -LiteralPath $script:Path -Raw
        $text | Should -Not -Match '#Requires -RunAsAdministrator'
        $text | Should -Match 'This is an elevated \(admin\) window'
        $text | Should -Not -Match '(?i)-Verb\s+RunAs|Invoke-Expression|\biex\b|Invoke-WebRequest|\biwr\b|Add-MpPreference|Exclusion'
    }
    It 'has -UpdateDefinitions and -Remove, and supports -WhatIf' {
        $names = @($script:Ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $names | Should -Be @('UpdateDefinitions', 'Remove')
        $script:Ast.ParamBlock.Attributes.Extent.Text -join ' ' | Should -Match 'SupportsShouldProcess = \$true'
    }
    It 'only ever unpacks the package (msiexec /a), never installs it' {
        $text = Get-Content -LiteralPath $script:Path -Raw
        $text | Should -Match "-ArgumentList '/a'"
        $text | Should -Not -Match "(?i)'/i'|/package|winget',\s*'install'|'install',"
    }
    It 'takes its version from the pinned list, which names winget and a version' {
        $pin = (Get-Content -Raw -LiteralPath (Join-Path $script:Root 'HaltLaunch\Data\prerequisites.json') | ConvertFrom-Json).clamAv
        $pin.wingetId | Should -Be 'Cisco.ClamAV'
        $pin.version | Should -Match '^\d+\.\d+\.\d+$'
    }
}

Describe 'Install-ClamAv.ps1 functions' {
    BeforeAll { . $script:FunctionFile }
    BeforeEach {
        $script:ClamRoot = Join-Path $TestDrive "clam-$([guid]::NewGuid().ToString('N'))"
        $script:Calls = New-Object System.Collections.Generic.List[string]
        Mock Invoke-Winget {
            $script:Calls.Add("winget $($Arguments -join ' ')")
            $folder = $Arguments[[array]::IndexOf($Arguments, '--download-directory') + 1]
            Set-Content -LiteralPath (Join-Path $folder 'ClamAV.msi') -Value 'stand-in'
            0
        }
        Mock Invoke-Unpack {
            $script:Calls.Add('unpack')
            $null = New-Item -ItemType Directory -Path (Join-Path $Target 'ClamAV') -Force
            Set-Content -LiteralPath (Join-Path $Target 'ClamAV\clamscan.exe') -Value 'stand-in'
            0
        }
        Mock Invoke-Freshclam { $script:Calls.Add("freshclam $Config $Database"); [pscustomobject]@{ Code = 0; Text = 'daily.cvd database is up-to-date' } }
        $script:Noon = [datetime]'2027-01-10T12:00:00'
    }

    It 'downloads exactly the pinned version from winget and unpacks it into bin' {
        Install-ClamProgram -Pin $script:Pin -ClamRoot $script:ClamRoot -Confirm:$false | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:ClamRoot 'bin\clamscan.exe') | Should -BeTrue
        $script:Calls[0] | Should -Match '^winget download --id Cisco\.ClamAV --exact --version 9\.8\.7 --source winget --architecture (x64|arm64) '
        $script:Calls[0] | Should -Match '--disable-interactivity$'
        Test-Path -LiteralPath (Join-Path $script:ClamRoot 'download') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:ClamRoot 'unpack') | Should -BeFalse
    }
    It 'changes nothing with -WhatIf' {
        Install-ClamProgram -Pin $script:Pin -ClamRoot $script:ClamRoot -WhatIf | Should -BeFalse
        $script:Calls.Count | Should -Be 0
        Test-Path -LiteralPath $script:ClamRoot | Should -BeFalse
    }
    It 'stops, and leaves nothing behind, when winget fails' {
        Mock Invoke-Winget { 5 }
        { Install-ClamProgram -Pin $script:Pin -ClamRoot $script:ClamRoot -Confirm:$false } | Should -Throw '*could not download ClamAV 9.8.7*'
        Test-Path -LiteralPath (Join-Path $script:ClamRoot 'bin') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:ClamRoot 'download') | Should -BeFalse
        Should -Invoke Invoke-Unpack -Times 0 -Exactly
    }
    It 'stops when the package does not unpack to a scanner' {
        Mock Invoke-Unpack { 0 }
        { Install-ClamProgram -Pin $script:Pin -ClamRoot $script:ClamRoot -Confirm:$false } | Should -Throw '*could not be unpacked*'
        Test-Path -LiteralPath (Join-Path $script:ClamRoot 'bin') | Should -BeFalse
    }
    It 'fetches the definitions with a settings file that names only ClamAV''s own server' {
        Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Confirm:$false 6>$null | Should -BeTrue
        (Get-Content -LiteralPath (Join-Path $script:ClamRoot 'freshclam.conf') -Raw).Trim() | Should -Be 'DatabaseMirror database.clamav.net'
        $script:Calls[0] | Should -Be "freshclam $(Join-Path $script:ClamRoot 'freshclam.conf') $(Join-Path $script:ClamRoot 'database')"
    }
    It 'says so, and is false, when the updater fails or ClamAV is not there' {
        Mock Invoke-Freshclam { [pscustomobject]@{ Code = 1; Text = 'could not connect' } }
        Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Confirm:$false 6>$null | Should -BeFalse
        Update-ClamDefinition -Freshclam '' -ClamRoot $script:ClamRoot -Confirm:$false 6>$null | Should -BeFalse
        Should -Invoke Invoke-Freshclam -Times 1 -Exactly
    }
    It 'runs the updater at most once a day: a second ask the same day starts nothing and says when it may run again' {
        Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon -Confirm:$false 6>$null | Should -BeTrue
        $said = Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon.AddHours(23) -Confirm:$false 6>&1
        Should -Invoke Invoke-Freshclam -Times 1 -Exactly
        ($said | Out-String) | Should -Match 'at most once a day'
        ($said | Out-String) | Should -Match '2027-01-11 12:00'
    }
    It 'runs the updater again after a day' {
        $null = Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon -Confirm:$false 6>$null
        $null = Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon.AddHours(24) -Confirm:$false 6>$null
        Should -Invoke Invoke-Freshclam -Times 2 -Exactly
    }
    It 'a failed run counts too: it is not tried again the same day' {
        Mock Invoke-Freshclam { [pscustomobject]@{ Code = 1; Text = 'could not connect' } }
        $null = Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon -Confirm:$false 6>$null
        $null = Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon.AddHours(1) -Confirm:$false 6>$null
        Should -Invoke Invoke-Freshclam -Times 1 -Exactly
    }
    It 'says so and does not retry when ClamAV''s server answers <Code>' -ForEach @(@{ Code = 403 }, @{ Code = 429 }) {
        $code = $Code
        Mock Invoke-Freshclam { [pscustomobject]@{ Code = 1; Text = "WARNING: Can't download daily.cvd from https://database.clamav.net/daily.cvd`nERROR: remote_cvdhead: HTTP response code: $code" } }.GetNewClosure()
        $said = Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon -Confirm:$false 6>&1
        ($said | Out-String) | Should -Match "refused the update \(error $Code\)"
        ($said | Out-String) | Should -Match 'will not try again'
        Should -Invoke Invoke-Freshclam -Times 1 -Exactly
        $null = Update-ClamDefinition -Freshclam 'C:\x\freshclam.exe' -ClamRoot $script:ClamRoot -Now $script:Noon.AddHours(2) -Confirm:$false 6>$null
        Should -Invoke Invoke-Freshclam -Times 1 -Exactly
    }
    It 'has no loop around the updater' {
        $body = ($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Update-ClamDefinition' }, $false))[0]
        @($body.FindAll({ param($n) $n -is [System.Management.Automation.Language.LoopStatementAst] }, $true)).Count | Should -Be 0
        @($script:Ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-Freshclam' }, $true)).Count | Should -Be 1
    }
    It 'only calls <Case> its own folder' -ForEach @(
        @{ Case = 'clamav in the data folder'; Sub = 'clamav'; Expected = $true }
        @{ Case = 'not the data folder itself'; Sub = ''; Expected = $false }
        @{ Case = 'not another folder in it'; Sub = 'venv'; Expected = $false }
        @{ Case = 'not a folder below it'; Sub = 'clamav\bin'; Expected = $false }
    ) {
        $data = Join-Path $TestDrive 'data'
        $target = if ($Sub) { Join-Path $data $Sub } else { $data }
        Test-ClamFolder -Path $target -DataRoot $data | Should -Be $Expected
    }
}
