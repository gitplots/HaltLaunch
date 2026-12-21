# Running one HaltLaunch task inside a Hyper-V VM over PowerShell Direct (no network is
# involved: the connection goes through the hypervisor). This file stands alone: the app
# module loads it, and so does the background runspace that does the work.
#
# The VM is where untrusted things are looked at, so everything that comes back from it is
# treated as untrusted: the result is only shown as text, and the VM never chooses where a
# file lands on this PC.

function Get-HLAReportBase {
    <#
    .SYNOPSIS
        The reports folder: the module's own answer (the ReportFolder setting), asked the way
        the Settings screen asks for the data folder. When the module is not loaded (the
        background runspace) the default, Documents\SecurityReviews, is used.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -ne $module) {
        try {
            $root = [string](& $module { Get-HLReportRoot })
            if (-not [string]::IsNullOrWhiteSpace($root)) { return $root }
        }
        catch { Write-Verbose 'The module could not give the reports folder; the default is used.' }
    }
    Join-Path -Path $env:USERPROFILE -ChildPath 'Documents\SecurityReviews'
}

function Get-HLAMachineReportRoot {
    <#
    .SYNOPSIS
        Where reports copied back from a VM are kept: a folder beside the normal reports
        folder, never inside it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$VMName,
        [string]$Base = (Get-HLAReportBase)
    )

    $Base.TrimEnd('\') + '_' + ($VMName -replace '[^A-Za-z0-9._-]', '_')
}

function New-HLAVMSession {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Opens a session to the VM the user picked; closed again when the task ends.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$VMName,
        [Parameter(Mandatory = $true)] [pscredential]$Credential
    )

    New-PSSession -VMName $VMName -Credential $Credential -ErrorAction Stop
}

function Invoke-HLAVMCommand {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Session,
        [Parameter(Mandatory = $true)] [scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @()
    )

    Invoke-Command -Session $Session -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -ErrorAction Stop
}

function Copy-HLAVMFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Session,
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [string]$Destination
    )

    Copy-Item -FromSession $Session -LiteralPath $Path -Destination $Destination -ErrorAction Stop
}

function Remove-HLAVMSession {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Closes the session this task opened.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Session
    )

    Remove-PSSession -Session $Session -ErrorAction SilentlyContinue
}

function Test-HLASessionElevated {
    <#
    .SYNOPSIS
        $true when the account in the VM session is an administrator (its session is then
        elevated). Anything but a clear "no" counts as yes.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] $Session
    )

    $answer = @(Invoke-HLAVMCommand -Session $Session -ScriptBlock {
            $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
            (New-Object System.Security.Principal.WindowsPrincipal($identity)).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        })
    return (-not ($answer.Count -eq 1 -and $answer[0] -is [bool] -and $answer[0] -eq $false))
}

function Get-HLARemoteScript {
    <#
    .SYNOPSIS
        The one fixed script that runs inside the VM. It loads the HaltLaunch that is
        installed there and calls one of its functions by name. No confirm handler is set
        there, so every question HaltLaunch asks is answered No.
    #>
    [CmdletBinding()]
    [OutputType([scriptblock])]
    param()

    {
        param([string]$Function, [hashtable]$Parameters, [string[]]$Allowed)
        $ErrorActionPreference = 'Stop'
        $InformationPreference = 'Continue'
        $path = Join-Path -Path $env:LOCALAPPDATA -ChildPath 'Programs\HaltLaunch\HaltLaunch\HaltLaunch.psd1'
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "HaltLaunch is not installed in this VM for this account (looked for $path). Install it in the VM first."
        }
        $module = Import-Module -Name $path -Force -PassThru
        if ($Allowed -notcontains $Function) { throw "'$Function' is not a task that can run on a VM." }
        $command = Get-Command -Name $Function -CommandType Function -ErrorAction SilentlyContinue |
            Where-Object { $_.ModuleName -eq $module.Name } | Select-Object -First 1
        if ($null -eq $command) { throw "'$Function' is not a command of the HaltLaunch installed in this VM, so it was not run." }
        if ($null -eq $Parameters) { $Parameters = @{} }
        & $command @Parameters
    }
}

function Copy-HLARemoteReport {
    <#
    .SYNOPSIS
        Copies one report file from the VM into the machine's report folder and returns the
        local path, or '' when it was not copied. Only .json and .txt are taken; the folder
        and the file name on this PC are decided here, not by the VM.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] $Session,
        [AllowEmptyString()] [string]$RemotePath,
        [Parameter(Mandatory = $true)] [string]$MachineRoot
    )

    if ([string]::IsNullOrWhiteSpace($RemotePath)) { return '' }
    $parts = @($RemotePath -split '[\\/]' | Where-Object { $_ })
    if ($parts.Count -eq 0) { return '' }
    $leaf = $parts[-1] -replace '[^A-Za-z0-9._-]', '_'
    $extension = [System.IO.Path]::GetExtension($leaf).ToLowerInvariant()
    if (@('.json', '.txt') -notcontains $extension -or $leaf.Length -gt 120 -or $leaf.StartsWith('.')) { return '' }
    $day = if ($parts.Count -ge 2 -and $parts[-2] -match '^\d{4}-\d{2}-\d{2}$') { $parts[-2] } else { (Get-Date).ToString('yyyy-MM-dd') }
    $folder = Join-Path -Path $MachineRoot -ChildPath $day
    $destination = Join-Path -Path $folder -ChildPath $leaf
    try {
        $null = New-Item -ItemType Directory -Path $folder -Force
        Copy-HLAVMFile -Session $Session -Path $RemotePath -Destination $destination
        if (Test-Path -LiteralPath $destination -PathType Leaf) { return $destination }
    }
    catch {
        Write-Warning "A report could not be copied from the VM ($leaf): $($_.Exception.Message)"
    }
    return ''
}

function Invoke-HLARemoteTask {
    <#
    .SYNOPSIS
        Runs one HaltLaunch function inside a VM and copies its reports back.
    .DESCRIPTION
        Refuses, before any connection, a function that is not in -AllowedFunction. Refuses
        to run anything when the VM account is an administrator. The session is always
        closed again.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$VMName,
        [Parameter(Mandatory = $true)] [pscredential]$Credential,
        [Parameter(Mandatory = $true)] [string]$Function,
        [hashtable]$Parameters = @{},
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [string[]]$AllowedFunction,
        [Parameter(Mandatory = $true)] [string]$MachineRoot
    )

    if ($AllowedFunction -notcontains $Function) {
        throw "'$Function' is not a task that can run on a VM, so nothing was sent to $VMName."
    }

    $session = $null
    try {
        $session = New-HLAVMSession -VMName $VMName -Credential $Credential
        if (Test-HLASessionElevated -Session $session) {
            throw 'This VM account is an administrator, so everything would run elevated. Sign in with a standard account in the VM.'
        }
        $results = @(Invoke-HLAVMCommand -Session $session -ScriptBlock (Get-HLARemoteScript) -ArgumentList @($Function, $Parameters, $AllowedFunction))
        foreach ($result in $results) {
            if ($null -eq $result) { continue }
            foreach ($name in @('JsonPath', 'TextPath')) {
                $property = $result.PSObject.Properties[$name]
                if ($null -eq $property) { continue }
                $local = Copy-HLARemoteReport -Session $session -RemotePath ([string]$property.Value) -MachineRoot $MachineRoot
                $result | Add-Member -NotePropertyName $name -NotePropertyValue $local -Force
            }
            $result
        }
    }
    finally {
        if ($null -ne $session) { Remove-HLAVMSession -Session $session }
    }
}
