# Review fix B2: nothing that ships to other people holds details that are only true of one person
# or one PC. The list of shipped files is the one tools\New-HaltLaunchZip.ps1 builds the ZIP from.

BeforeDiscovery {
    $Forbidden = @(
        @{ Why = 'a path under a user profile (use $env:USERPROFILE)'; Pattern = ('C:\\\\?Us' + 'ers\\\\?(?!WDAGUtilityAccount)') }
        @{ Why = 'the owner''s project folder'; Pattern = ('Projects.' + 'Halt' + 'Launch') }
        @{ Why = 'a personal mail address'; Pattern = ('[A-Za-z0-9._%+-]+@' + 'gmail' + '\.com') }
    )
    $null = $Forbidden.Count # used by -ForEach below
}

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    . (Join-Path $script:Root 'tools\New-HaltLaunchZip.ps1')
    $script:Shipped = @(Get-HLZipFileList -SourceRoot $script:Root)
}

Describe 'Files that ship hold no details of one person or one PC' {
    It 'finds the shipped files the way the ZIP tool does' {
        $script:Shipped.Count | Should -BeGreaterThan 100
        @($script:Shipped | ForEach-Object { $_.Relative }) | Should -Contain 'README.md'
        @($script:Shipped | ForEach-Object { $_.Relative }) | Should -Contain 'setup\vm\README-VM.txt'
        @($script:Shipped | ForEach-Object { $_.Relative }) | Should -Not -Contain 'docs\owner-notes.md'
    }

    It 'has no <Why> in any shipped file' -ForEach $Forbidden {
        $Allowed = if ($PSItem.ContainsKey('AllowedIn')) { @($PSItem.AllowedIn) } else { @() }
        $hits = foreach ($file in $script:Shipped) {
            if ($Allowed -contains $file.Relative) { continue }
            $n = 0
            foreach ($line in [System.IO.File]::ReadAllLines($file.Source)) {
                $n++
                if ($line -match "(?i)$Pattern") { "$($file.Relative):$n" }
            }
        }
        @($hits) | Should -BeNullOrEmpty -Because "these shipped lines name $Why"
    }
}
