# The runner: one background runspace that has the HaltLaunch module loaded and runs one
# task at a time. The window never waits on it. Everything that crosses between the two
# threads is a thread-safe object that the window's timer reads (output, questions, "done"),
# so no script block ever runs on a thread it was not made on.

function New-HLARunner {
    <#
    .SYNOPSIS
        Opens the background runspace and loads the modules into it.
    .DESCRIPTION
        If a module cannot be loaded the runner is still returned; every task then reports
        that reason instead of running.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory runspace only.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$ModulePath
    )

    $bridge = [hashtable]::Synchronized(@{
            Pending  = $null
            Answer   = $false   # $true or $false for a yes/no question; the typed text for a typed one
            Stopping = $false
            Signal   = New-Object System.Threading.ManualResetEventSlim($false)
        })

    $runspace = [runspacefactory]::CreateRunspace([initialsessionstate]::CreateDefault())
    $runspace.ThreadOptions = 'ReuseThread'
    $runspace.Open()
    $runspace.SessionStateProxy.SetVariable('HLABridge', $bridge)

    $initError = ''
    $moduleNames = @()
    $setup = [powershell]::Create()
    $setup.Runspace = $runspace
    try {
        $null = $setup.AddScript({
                param([string[]]$Paths)
                $ErrorActionPreference = 'Stop'
                foreach ($path in $Paths) { (Import-Module -Name $path -Force -PassThru).Name }
                if (Get-Command -Name Set-HLConfirmHandler -ErrorAction SilentlyContinue) {
                    # Runs on this (the background) thread: hand the question to the window and wait.
                    # $Phrase is '' for a yes/no question (the answer is $true only for a Yes) and the
                    # exact words to type for a typed question (the answer is the text the person typed;
                    # anything that is not text, and a closed window, is '' and so No).
                    Set-HLConfirmHandler -Handler {
                        param($Question, $GivesUp, $Phrase = '')
                        $bridge = Get-Variable -Name HLABridge -Scope Global -ValueOnly
                        $typed = -not [string]::IsNullOrEmpty([string]$Phrase)
                        if ($bridge.Stopping) { if ($typed) { return '' } else { return $false } }
                        $bridge.Signal.Reset()
                        $bridge.Answer = $false
                        $bridge.Pending = @{ Question = [string]$Question; GivesUp = [string]$GivesUp; Phrase = [string]$Phrase }
                        $bridge.Signal.Wait()
                        $answer = $bridge.Answer
                        if ($bridge.Stopping) { if ($typed) { return '' } else { return $false } }
                        if ($typed) { if ($answer -is [string]) { return [string]$answer } else { return '' } }
                        return ($answer -is [bool] -and $answer)
                    }
                }
            }).AddArgument($ModulePath)
        $moduleNames = @($setup.Invoke() | ForEach-Object { [string]$_ })
    }
    catch {
        $initError = "HaltLaunch could not be loaded: $($_.Exception.Message)"
    }
    finally { $setup.Dispose() }

    [pscustomobject]@{
        Runspace    = $runspace
        Bridge      = $bridge
        ModuleNames = $moduleNames
        InitError   = $initError
        Current     = $null
    }
}

function Start-HLATask {
    <#
    .SYNOPSIS
        Starts one task (a call from ConvertTo-HLATaskCall) in the background.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Runs the HaltLaunch command the user asked for; that command asks before any change.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Runner,
        [Parameter(Mandatory = $true)] [pscustomobject]$Call,

        # With a VM name the task runs inside that Hyper-V machine (see Remote.ps1).
        [string]$VMName = '',
        [pscredential]$Credential,
        [string[]]$AllowedFunction = @(),
        [string]$MachineRoot = ''
    )

    if ($null -ne $Runner.Current) { throw 'A task is already running. Wait for it to finish or stop it.' }
    if ($VMName) {
        if ($null -eq $Credential) { throw 'A credential for the virtual machine is needed.' }
        if (-not $MachineRoot) { throw 'The report folder for the virtual machine is needed.' }
    }

    $Runner.Bridge.Stopping = $false
    $Runner.Bridge.Pending = $null

    $shell = [powershell]::Create()
    $shell.Runspace = $Runner.Runspace
    if ($VMName) {
        $null = $shell.AddScript({
                param([string]$RemoteFile, [string]$VMName, [pscredential]$Credential, [string]$Function, [hashtable]$Parameters, [string[]]$Allowed, [string]$MachineRoot)
                $InformationPreference = 'Continue'
                . $RemoteFile
                Invoke-HLARemoteTask -VMName $VMName -Credential $Credential -Function $Function -Parameters $Parameters -AllowedFunction $Allowed -MachineRoot $MachineRoot
            }).AddArgument((Join-Path -Path $PSScriptRoot -ChildPath 'Remote.ps1')).AddArgument($VMName).AddArgument($Credential).AddArgument([string]$Call.Function).AddArgument([hashtable]$Call.Parameters).AddArgument([string[]]$AllowedFunction).AddArgument($MachineRoot)
    }
    else {
    $null = $shell.AddScript({
            param([string]$Function, [hashtable]$Parameters, [string[]]$Modules, [string]$InitError)
            $InformationPreference = 'Continue'
            if ($InitError) { throw $InitError }
            $command = Get-Command -Name $Function -CommandType Function -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $command -or $Modules -notcontains [string]$command.ModuleName) {
                throw "'$Function' is not a HaltLaunch command, so it was not run."
            }
            & $command @Parameters
        }).AddArgument([string]$Call.Function).AddArgument([hashtable]$Call.Parameters).AddArgument([string[]]$Runner.ModuleNames).AddArgument([string]$Runner.InitError)
    }

    $in = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
    $in.Complete()
    $out = New-Object 'System.Management.Automation.PSDataCollection[psobject]'
    $handle = $shell.BeginInvoke($in, $out)

    $Runner.Current = [pscustomobject]@{
        Shell         = $shell
        Handle        = $handle
        Output        = $out
        Read          = @{ Information = 0; Warning = 0; Error = 0 }
        QuestionShown = $false
        Stopped       = $false
        Remote        = [bool]$VMName
    }
}

function Get-HLARunnerEvent {
    <#
    .SYNOPSIS
        What has happened since the last call: output lines, a question waiting for an
        answer, and "done" with the result. The window's timer calls this.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Runner
    )

    $current = $Runner.Current
    if ($null -eq $current) { return }
    $done = $current.Handle.IsCompleted

    foreach ($name in @('Information', 'Warning', 'Error')) {
        $stream = $current.Shell.Streams.$name
        while ($current.Read[$name] -lt $stream.Count) {
            $record = $stream[$current.Read[$name]]
            $current.Read[$name]++
            $text = switch ($name) {
                'Information' { [string]$record.MessageData }
                'Warning' { "WARNING: $($record.Message)" }
                'Error' { "ERROR: $($record.Exception.Message)" }
            }
            [pscustomobject]@{ Kind = 'Output'; Text = $text }
        }
    }

    $pending = $Runner.Bridge.Pending
    if ($null -ne $pending -and -not $current.QuestionShown -and -not $done) {
        $current.QuestionShown = $true
        [pscustomobject]@{ Kind = 'Question'; Question = $pending.Question; GivesUp = $pending.GivesUp; Phrase = [string]$pending.Phrase }
    }

    if ($done) {
        $succeeded = $true
        $message = ''
        try { $null = $current.Shell.EndInvoke($current.Handle) }
        catch {
            $succeeded = $false
            $inner = $_.Exception
            while ($null -ne $inner.InnerException) { $inner = $inner.InnerException }
            $message = $inner.Message
        }
        if ($current.Stopped) {
            $succeeded = $false
            $message = 'Stopped before it finished.'
        }
        $results = @($current.Output | Where-Object { $null -ne $_ })
        $result = if ($results.Count -eq 1) { $results[0] } elseif ($results.Count -gt 1) { $results } else { $null }
        $current.Shell.Dispose()
        $Runner.Current = $null
        [pscustomobject]@{ Kind = 'Done'; Succeeded = $succeeded; Stopped = $current.Stopped; Remote = $current.Remote; Result = $result; Error = $message }
    }
}

function Send-HLARunnerAnswer {
    <#
    .SYNOPSIS
        Gives the waiting task the answer to its question: $true or $false for a yes/no question,
        the text the person typed for a typed question (one whose event has a Phrase). Text sent
        to a yes/no question, and $true sent to a typed question, are both No.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Runner,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [object]$Answer
    )

    $Runner.Bridge.Answer = $Answer
    $Runner.Bridge.Pending = $null
    if ($null -ne $Runner.Current) { $Runner.Current.QuestionShown = $false }
    $Runner.Bridge.Signal.Set()
}

function Stop-HLATask {
    <#
    .SYNOPSIS
        Stops the running task. An open question is answered No first.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Stops the task the user started, at their request.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Runner
    )

    $current = $Runner.Current
    if ($null -eq $current) { return }
    $current.Stopped = $true
    $Runner.Bridge.Stopping = $true
    $Runner.Bridge.Answer = $false
    $Runner.Bridge.Pending = $null
    $Runner.Bridge.Signal.Set()
    $null = $current.Shell.BeginStop($null, $null)
}

function Close-HLARunner {
    <#
    .SYNOPSIS
        Stops whatever is running and closes the background runspace.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Runner
    )

    if ($null -ne $Runner.Current) {
        Stop-HLATask -Runner $Runner
        $null = $Runner.Current.Handle.AsyncWaitHandle.WaitOne(5000)
        $Runner.Current = $null
    }
    $Runner.Runspace.Dispose()
}
