BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Now = [datetime]::SpecifyKind((Get-Date '2026-12-12T12:00:00'), 'Utc')
}

Describe 'Get-HLPackageAge' {
    Context 'npm' {
        BeforeAll {
            Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
                '{"name":"x","time":{"created":"2020-01-01T00:00:00.000Z","1.0.0":"2026-12-01T12:00:00.000Z","1.0.1":"2026-12-11T18:00:00.000Z"}}' |
                    ConvertFrom-Json
            }
        }

        It 'passes a version older than 48 hours' {
            $r = Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.0 -Now $Now
            $r.IsTooNew | Should -BeFalse
            $r.AgeHours | Should -Be 264
        }

        It 'warns on a version newer than 48 hours' {
            $r = Get-HLPackageAge -Ecosystem npm -Name x -Version 1.0.1 -Now $Now
            $r.IsTooNew | Should -BeTrue
            $r.AgeHours | Should -Be 18
            $r.Note | Should -Match 'cooldown'
        }

        It 'reports an unknown version without guessing' {
            $r = Get-HLPackageAge -Ecosystem npm -Name x -Version 9.9.9 -Now $Now
            $r.IsTooNew | Should -BeNullOrEmpty
            $r.Note | Should -Match 'not found'
        }

        It 'encodes scoped names in the URL' {
            $null = Get-HLPackageAge -Ecosystem npm -Name '@aikidosec/safe-chain' -Version 1.0.0 -Now $Now
            Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -ParameterFilter {
                $Uri -eq 'https://registry.npmjs.org/@aikidosec%2Fsafe-chain'
            }
        }

        It 'rejects names that are not valid npm names' {
            { Get-HLPackageAge -Ecosystem npm -Name '../evil?x=1' -Version 1.0.0 } | Should -Throw '*Not a valid npm*'
        }
    }

    Context 'pypi' {
        It 'uses the earliest upload time' {
            Mock -ModuleName HaltLaunch Invoke-HLRestMethod {
                '{"urls":[{"upload_time_iso_8601":"2026-12-12T06:00:00.000000Z"},{"upload_time_iso_8601":"2026-12-12T02:00:00.000000Z"}]}' |
                    ConvertFrom-Json
            }
            $r = Get-HLPackageAge -Ecosystem pypi -Name requests -Version 2.0.0 -Now $Now
            $r.AgeHours | Should -Be 10
            $r.IsTooNew | Should -BeTrue
        }

        It 'handles a package that does not exist' {
            Mock -ModuleName HaltLaunch Invoke-HLRestMethod { $null }
            $r = Get-HLPackageAge -Ecosystem pypi -Name nosuchpkg -Version 1.0 -Now $Now
            $r.PublishedUtc | Should -BeNullOrEmpty
            $r.Note | Should -Match 'not found'
        }
    }
}
