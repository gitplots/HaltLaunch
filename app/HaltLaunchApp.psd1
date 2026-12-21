@{
    RootModule        = 'HaltLaunchApp.psm1'
    ModuleVersion     = '0.4.0'
    GUID              = 'b0a0a4a7-0d0e-4a5e-9a37-5b0e3f5c1d42'
    Author            = 'HaltLaunch'
    Description       = 'Desktop app for HaltLaunch: runs the HaltLaunch commands from screens and buttons.'
    PowerShellVersion = '5.1'

    # Add each function here as its stage is built.
    FunctionsToExport = @(
        'Close-HLARunner',
        'ConvertTo-HLAFindingActionCall',
        'ConvertTo-HLATaskCall',
        'Get-HLAFindingAction',
        'Get-HLAAdminStep',
        'Get-HLAAutomationState',
        'Get-HLADashboardRow',
        'Get-HLARunnerEvent',
        'Get-HLASettingsState',
        'Get-HLATaskCatalog',
        'New-HLARunner',
        'Send-HLARunnerAnswer',
        'Show-HLAMainWindow',
        'Start-HLATask',
        'Stop-HLATask',
        'Test-HLATaskAvailable'
    )
    AliasesToExport   = @()
    CmdletsToExport   = @()
    VariablesToExport = @()
}
