function ConvertTo-HLArgumentString {
    <#
    .SYNOPSIS
        Joins arguments into one Windows command line, quoting where needed.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()]
        [string[]]$ArgumentList = @()
    )

    $parts = foreach ($argument in $ArgumentList) {
        if ($argument -eq '') {
            '""'
        }
        elseif ($argument -notmatch '[\s"]') {
            $argument
        }
        else {
            # Standard MSVCRT rules: double backslashes that precede a quote, escape quotes.
            $escaped = $argument -replace '(\\*)"', '$1$1\"'
            $escaped = $escaped -replace '(\\+)$', '$1$1'
            '"' + $escaped + '"'
        }
    }
    return ($parts -join ' ')
}

function Invoke-HLNative {
    <#
    .SYNOPSIS
        Runs an external program and returns its exit code and output. Never uses a shell
        to parse the arguments, so untrusted text (package names, paths) cannot inject commands.
    .DESCRIPTION
        .cmd/.bat shims (npm, code) have to go through cmd.exe. For those, any argument
        containing a cmd metacharacter is refused rather than risk it being interpreted.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [AllowEmptyCollection()]
        [string[]]$ArgumentList = @(),

        [string]$WorkingDirectory = '',

        [ValidateRange(1, 86400)]
        [int]$TimeoutSeconds = 300,

        # Text handed to the program on its input, never on its command line (where other
        # programs could read it). Not logged and not returned.
        [AllowNull()] [AllowEmptyString()]
        [string]$InputText,

        # Environment values for this one program only (its settings, never a secret).
        [AllowNull()]
        [hashtable]$Environment
    )

    $onWindows = Test-HLWindows
    $resolved = $FilePath
    # Only a full path is used as-is. A bare name is looked up on PATH, never in the current folder.
    if (-not ([System.IO.Path]::IsPathRooted($FilePath) -and (Test-Path -LiteralPath $FilePath -PathType Leaf))) {
        $found = @(Get-Command -Name $FilePath -CommandType Application -All -ErrorAction SilentlyContinue)
        if ($onWindows) {
            # npm ships both "npm" (a bash script) and "npm.cmd"; only take something Windows can start.
            $found = @($found | Where-Object { [System.IO.Path]::GetExtension($_.Source) -in @('.exe', '.cmd', '.bat', '.com') })
        }
        else {
            # Only a program found on PATH by its full path: never one in the current folder.
            $found = @($found | Where-Object { [System.IO.Path]::IsPathRooted([string]$_.Source) })
        }
        $command = $found | Select-Object -First 1
        if ($null -eq $command) {
            throw "Program not found: $FilePath"
        }
        $resolved = $command.Source
    }

    $startInfo = New-Object System.Diagnostics.ProcessStartInfo
    if (-not $onWindows) {
        # Linux and macOS take the arguments as a list, so nothing has to be quoted and no shell reads them.
        $startInfo.FileName = $resolved
        foreach ($argument in $ArgumentList) { $startInfo.ArgumentList.Add([string]$argument) }
    }
    else {
        Set-HLWindowsStartInfo -StartInfo $startInfo -Resolved $resolved -ArgumentList $ArgumentList
    }
    $startInfo.UseShellExecute = $false
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    $startInfo.RedirectStandardInput = $true
    $startInfo.CreateNoWindow = $true
    if ($WorkingDirectory) {
        $startInfo.WorkingDirectory = $WorkingDirectory
    }
    if ($null -ne $Environment) {
        foreach ($key in @($Environment.Keys)) { $startInfo.EnvironmentVariables[[string]$key] = [string]$Environment[$key] }
    }

    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $startInfo
    $timedOut = $false
    $started = $false
    $finished = $false
    try {
        # Windows PowerShell 5.1 with a UTF-8 console writes a byte-order mark to the input of every
        # program it starts, in front of anything handed over. For the moment of the start the
        # console is told the same encoding without that mark; it is put back straight after.
        $consoleInput = $null
        try {
            $current = [Console]::InputEncoding
            if ($current.CodePage -eq 65001 -and $current.GetPreamble().Length -gt 0) {
                [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
                $consoleInput = $current
            }
        }
        catch { Write-Verbose "The console's input encoding could not be read: $($_.Exception.Message)" }
        try { $null = $process.Start() }
        finally {
            if ($null -ne $consoleInput) { try { [Console]::InputEncoding = $consoleInput } catch { Write-Verbose "The console's input encoding could not be put back: $($_.Exception.Message)" } }
        }
        # The text goes in as plain UTF-8 bytes and the pipe itself is closed, not the text writer,
        # which would add that mark on closing.
        $inputPipe = $process.StandardInput.BaseStream
        if ($InputText) {
            $inputBytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($InputText)
            $inputPipe.Write($inputBytes, 0, $inputBytes.Length)
            $inputPipe.Flush()
        }
        $inputPipe.Close()
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()

        # Wait in short slices: one long wait could not be interrupted when the task is stopped.
        $started = $true
        $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
        while (-not $process.WaitForExit(200)) {
            if ([datetime]::UtcNow -ge $deadline) {
                $timedOut = $true
                Stop-HLProcessTree -Process $process
                break
            }
        }
        $process.WaitForExit()
        $finished = $true

        [pscustomobject]@{
            ExitCode = if ($timedOut) { -1 } else { $process.ExitCode }
            StdOut   = $stdoutTask.Result
            StdErr   = $stderrTask.Result
            TimedOut = $timedOut
        }
    }
    finally {
        # Stopped half-way (Ctrl+C, or Stop in the app): do not leave the program running.
        if ($started -and -not $finished) {
            Stop-HLProcessTree -Process $process
        }
        $process.Dispose()
    }
}

function Set-HLWindowsStartInfo {
    <#
    .SYNOPSIS
        Fills in the program and its command line for Windows. A .cmd or .bat program has to go
        through cmd.exe; any argument with a character cmd.exe would interpret is refused.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only fills in an object in memory; starts and changes nothing.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Diagnostics.ProcessStartInfo]$StartInfo,
        [Parameter(Mandatory = $true)] [string]$Resolved,
        [AllowEmptyCollection()] [string[]]$ArgumentList = @()
    )

    $startInfo = $StartInfo
    $resolved = $Resolved
    $arguments = ConvertTo-HLArgumentString -ArgumentList $ArgumentList
    $extension = [System.IO.Path]::GetExtension($resolved).ToLowerInvariant()
    if ($extension -in @('.cmd', '.bat')) {
        foreach ($argument in @($resolved) + $ArgumentList) {
            if ($argument -match '[&|<>^%!"\r\n]') {
                throw "Refusing to pass '$argument' to a .cmd program: it contains a character cmd.exe would interpret."
            }
        }
        $startInfo.FileName = Join-Path -Path $env:SystemRoot -ChildPath 'System32\cmd.exe'
        $startInfo.Arguments = '/d /s /c ""{0}" {1}"' -f $resolved, $arguments
    }
    else {
        $startInfo.FileName = $resolved
        $startInfo.Arguments = $arguments
    }
}

function Stop-HLProcessTree {
    <#
    .SYNOPSIS
        Ends a program this module started, together with everything it started. A .cmd
        program (npm.cmd, safe-chain.cmd) runs under cmd.exe; ending only cmd.exe would
        leave the real program running.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only ends a process Invoke-HLNative itself started, on timeout or stop.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Diagnostics.Process]$Process
    )

    if (-not (Test-HLWindows)) {
        # PowerShell 7 can end a program together with everything it started.
        try { if (-not $Process.HasExited) { $Process.Kill($true) } } catch { Write-Verbose "Kill failed: $($_.Exception.Message)" }
        return
    }
    try {
        if ($Process.HasExited) { return }
        $info = New-Object System.Diagnostics.ProcessStartInfo
        $info.FileName = Join-Path -Path $env:SystemRoot -ChildPath 'System32\taskkill.exe'
        $info.Arguments = "/PID $($Process.Id) /T /F"
        $info.UseShellExecute = $false
        $info.CreateNoWindow = $true
        $killer = [System.Diagnostics.Process]::Start($info)
        try { $null = $killer.WaitForExit(10000) } finally { $killer.Dispose() }
    }
    catch { Write-Verbose "taskkill failed: $($_.Exception.Message)" }
    try { if (-not $Process.HasExited) { $Process.Kill() } } catch { Write-Verbose "Kill failed: $($_.Exception.Message)" }
}
