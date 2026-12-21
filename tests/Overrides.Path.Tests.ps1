BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Root = Join-Path $TestDrive 'data'
    Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Root }
}

Describe 'Get-HLOverridePath' {
    It 'is overrides.dpapi in the data root' {
        InModuleScope HaltLaunch { Get-HLOverridePath } | Should -Be (Join-Path $script:Root 'overrides.dpapi')
    }
}
