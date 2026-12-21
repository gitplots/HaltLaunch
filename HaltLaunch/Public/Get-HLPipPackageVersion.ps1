function Get-HLPipPackageVersion {
    <#
    .SYNOPSIS
        The installed version of ONE pip package in a given Python, or nothing if it is not
        installed. Read-only: runs "python -m pip list --format=json".
    .PARAMETER PythonPath
        The python.exe to ask (for example the one in a virtual environment).
    .PARAMETER Name
        The package name. Case, "-", "_" and "." are treated the same, as pip does.
    .EXAMPLE
        Get-HLPipPackageVersion -PythonPath "$env:LOCALAPPDATA\HaltLaunch\venv\Scripts\python.exe" -Name modelscan
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PythonPath,

        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    if (-not (Test-Path -LiteralPath $PythonPath -PathType Leaf)) { return }
    try {
        $result = Invoke-HLNative -FilePath $PythonPath -TimeoutSeconds 120 `
            -ArgumentList @('-m', 'pip', 'list', '--format=json', '--disable-pip-version-check')
    }
    catch {
        return
    }
    if ($result.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($result.StdOut)) { return }

    $normalize = { param([string]$Text) ($Text -replace '[-_.]+', '-').ToLowerInvariant() }
    $wanted = & $normalize $Name
    try {
        # Windows PowerShell hands a JSON array back as ONE object. Without the ForEach-Object
        # the filter below would see the whole list at once and return every version.
        $packages = @(($result.StdOut | ConvertFrom-HLJson -ErrorAction Stop) | ForEach-Object { $_ })
    }
    catch {
        return
    }

    $entry = $packages | Where-Object { (& $normalize ([string]$_.name)) -eq $wanted } | Select-Object -First 1
    if ($null -eq $entry) { return }
    [string]$entry.version
}
