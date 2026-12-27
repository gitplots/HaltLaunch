@{
    RootModule        = 'HaltLaunch.psm1'
    ModuleVersion     = '0.4.1'
    GUID              = '6a4f6f0e-6c0e-4c55-9a55-2f1f0c7b8f21'
    Author            = 'HaltLaunch'
    Description       = 'Vet repos, models, installers and packages before they run; audit and check the PC afterwards.'
    PowerShellVersion = '5.1'

    # Add each function here as its stage is built.
    FunctionsToExport = @(
        'Get-HLDashboardData',
        'Get-HLExtensionAudit',
        'Get-HLMcpAudit',
        'Get-HLPackageAge',
        'Get-HLPipPackageVersion',
        'Invoke-HLIsolatedRun',
        'Invoke-HLLockdownAudit',
        'Invoke-HLPostRunCheck',
        'Invoke-HLRepositoryScan',
        'Invoke-HLSystemScan',
        'Invoke-HLWeeklyReview',
        'New-HLBaseline',
        'Send-HLTestAlert',
        'Set-HLConfirmHandler',
        'Show-HLDashboard',
        'Start-HLWatcher',
        'Test-HLInstaller',
        'Test-HLModel',
        'Test-HLPipPackage',
        'Test-HLRepository',
        'Test-HLSafeChain',
        'Test-HLUpdate'
    )
    AliasesToExport   = @(
        'check-repo', 'scan-repo', 'run-isolated', 'check-model', 'check-installer', 'check-pip',
        'audit-extensions', 'audit-mcp', 'lockdown-audit', 'baseline', 'post-run-check',
        'scan-system', 'check-update'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
}
