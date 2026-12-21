Set-StrictMode -Version Latest

$script:ModuleRoot = $PSScriptRoot
$script:ThrottleState = @{}

foreach ($folder in @('Private', 'Public')) {
    $path = Join-Path -Path $PSScriptRoot -ChildPath $folder
    if (Test-Path -LiteralPath $path) {
        foreach ($file in (Get-ChildItem -LiteralPath $path -Filter '*.ps1' | Sort-Object Name)) {
            . $file.FullName
        }
    }
}

# Alias -> function. An alias is only created once its function exists, so the
# module loads cleanly while the stages are still being built.
$script:AliasMap = [ordered]@{
    'check-repo'       = 'Test-HLRepository'
    'scan-repo'        = 'Invoke-HLRepositoryScan'
    'run-isolated'     = 'Invoke-HLIsolatedRun'
    'check-model'      = 'Test-HLModel'
    'check-installer'  = 'Test-HLInstaller'
    'check-pip'        = 'Test-HLPipPackage'
    'audit-extensions' = 'Get-HLExtensionAudit'
    'audit-mcp'        = 'Get-HLMcpAudit'
    'lockdown-audit'   = 'Invoke-HLLockdownAudit'
    'baseline'         = 'New-HLBaseline'
    'post-run-check'   = 'Invoke-HLPostRunCheck'
    'scan-system'      = 'Invoke-HLSystemScan'
    'check-update'     = 'Test-HLUpdate'
}

foreach ($alias in $script:AliasMap.Keys) {
    $target = $script:AliasMap[$alias]
    if (Get-Command -Name $target -CommandType Function -ErrorAction SilentlyContinue) {
        # -WhatIf:$false: a caller running with -WhatIf (Install-Prerequisites.ps1 -WhatIf)
        # must still get the aliases; creating one changes nothing outside this module.
        Set-Alias -Name $alias -Value $target -Scope Script -WhatIf:$false
    }
}
