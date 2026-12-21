#Requires -Version 5.1
<#
.SYNOPSIS
    Opens the HaltLaunch desktop app.
.DESCRIPTION
    The app shows HaltLaunch's commands as screens and buttons and calls them; it checks
    nothing itself. It runs as you, never elevated. Admin steps stay scripts in setup\ that
    you read and run yourself.
.PARAMETER ModulePath
    The HaltLaunch module to use. Default: the HaltLaunch folder beside the app folder.
.PARAMETER SelfTest
    Open the window, visit every screen and close again. Prints "SELFTEST OK screens=<n>".
.EXAMPLE
    .\app\Start-HaltLaunchApp.ps1
#>
[CmdletBinding()]
param(
    [string]$ModulePath = '',

    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $here = Split-Path -Parent $MyInvocation.MyCommand.Path
    if (-not $ModulePath) { $ModulePath = Join-Path -Path (Split-Path -Parent $here) -ChildPath 'HaltLaunch\HaltLaunch.psd1' }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module -Name $ModulePath -Force
    Import-Module -Name (Join-Path -Path $here -ChildPath 'HaltLaunchApp.psd1') -Force
    $visited = Show-HLAMainWindow -ModulePath $ModulePath -SelfTest:$SelfTest
    if ($SelfTest) { Write-Output "SELFTEST OK screens=$visited" }
    exit 0
}
catch {
    $message = "HaltLaunch could not start: $($_.Exception.Message)"
    if ($SelfTest) {
        Write-Output $message
        Write-Output $_.ScriptStackTrace
    }
    else {
        # The shortcut starts the app without a console, so say it in a window.
        $null = [System.Windows.MessageBox]::Show($message, 'HaltLaunch')
    }
    exit 1
}
