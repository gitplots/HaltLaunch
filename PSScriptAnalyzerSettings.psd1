# Lint rules for the whole project: tools\Invoke-Checks.ps1 uses this file, and so does an
# editor that knows PSScriptAnalyzer.
@{
    Severity = @('Warning', 'Error')
    Rules    = @{
        # HaltLaunch runs on Windows PowerShell 5.1 and on PowerShell 7: syntax that only one
        # of them understands (?., ??, &&, a ternary, class features of one edition) is refused.
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1', '7.0')
        }
    }
}
