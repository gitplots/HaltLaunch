# The Machines screen and the list of virtual machines the app may run tasks on.
# The run itself is in Remote.ps1.

function Get-HLAAppConfigPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Join-Path -Path $env:LOCALAPPDATA -ChildPath 'HaltLaunch\app.json'
}

function Get-HLAMachine {
    <#
    .SYNOPSIS
        The virtual machine names the user added. A missing or broken file gives none.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $path = Get-HLAAppConfigPath
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return @() }
    try {
        $config = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json -ErrorAction Stop
        $property = $config.PSObject.Properties['Machines']
        if ($null -eq $property) { return @() }
        @($property.Value | Where-Object { $_ -is [string] -and $_.Trim() -and $_.Length -le 100 -and $_ -notmatch '[\x00-\x1f]' })
    }
    catch { @() }
}

function Save-HLAMachine {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Saves the list the user just changed with Add or Remove.')]
    [CmdletBinding()]
    param(
        [AllowEmptyCollection()] [string[]]$Name = @()
    )

    $path = Get-HLAAppConfigPath
    $null = New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force
    # Names only. No account, no password: those are never written anywhere.
    $json = [ordered]@{ Machines = @($Name) } | ConvertTo-Json
    [System.IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Add-HLAMachine {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$VMName
    )

    $name = $VMName.Trim()
    if (-not $name) { throw 'Type or pick the name of the virtual machine first.' }
    if ($name.Length -gt 100 -or $name -match '[\x00-\x1f]') { throw 'That is not a usable virtual machine name.' }
    $current = @(Get-HLAMachine)
    if ($current -contains $name) { return }
    Save-HLAMachine -Name (@($current) + $name)
}

function Remove-HLAMachine {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Takes one name off the list at the user''s click; the VM itself is not touched.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$VMName
    )

    Save-HLAMachine -Name @(Get-HLAMachine | Where-Object { $_ -ne $VMName })
}

function Test-HLAHyperVInstalled {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    [bool](Get-Command -Name Get-VM -ErrorAction SilentlyContinue)
}

function Get-HLATokenGroupSid {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    @([System.Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { [string]$_.Value })
}

function Get-HLAHyperVVMName {
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    @(Get-VM -ErrorAction Stop | Sort-Object Name | ForEach-Object { [string]$_.Name })
}

function Test-HLAVMAccess {
    <#
    .SYNOPSIS
        Can this (non-elevated) app reach Hyper-V machines? Only reads.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $access = [pscustomobject]@{ HyperV = $false; InGroup = $false; Text = '' }
    try {
        $access.HyperV = Test-HLAHyperVInstalled
        if (-not $access.HyperV) {
            $access.Text = 'Hyper-V is not installed on this PC (its PowerShell commands are missing), so there are no virtual machines to run on. To install it, read and run this yourself in an administrator PowerShell window, then restart:  ' + (Get-HLASetupLine -Command '.\setup\Enable-Isolation.ps1 -IncludeHyperV')
            return $access
        }
        # S-1-5-32-578 is the built-in group Hyper-V Administrators.
        $access.InGroup = @(Get-HLATokenGroupSid) -contains 'S-1-5-32-578'
        $access.Text = if ($access.InGroup) { 'Your account can use Hyper-V virtual machines.' }
        else { 'Your account is not in the group "Hyper-V Administrators", so the app cannot reach a virtual machine (the app never runs as administrator). To allow it, read and run this yourself in an administrator PowerShell window, then sign out of Windows and in again:  ' + (Get-HLASetupLine -Command '.\setup\Enable-VMAccess.ps1') }
    }
    catch { $access.Text = "Hyper-V could not be checked: $($_.Exception.Message)" }
    $access
}

function Get-HLAMachineState {
    <#
    .SYNOPSIS
        Everything the Machines screen shows. Never throws.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $access = Test-HLAVMAccess
    $available = @()
    $listError = ''
    if ($access.HyperV -and $access.InGroup) {
        try { $available = @(Get-HLAHyperVVMName) }
        catch { $listError = "The virtual machines could not be listed: $($_.Exception.Message)" }
    }
    [pscustomobject]@{
        Access     = $access
        Machines   = @(Get-HLAMachine)
        Available  = @($available)
        ListError  = $listError
        ConfigPath = Get-HLAAppConfigPath
    }
}

function Get-HLARemoteFunctionName {
    <#
    .SYNOPSIS
        The HaltLaunch functions that may be called inside a VM: those of the catalog
        tasks that are not marked LocalOnly.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()

    $catalog = @(Get-HLACatalog)
    $local = @($catalog | Where-Object { $_.LocalOnly } | ForEach-Object { $_.Function })
    @($catalog | Where-Object { -not $_.LocalOnly -and $local -notcontains $_.Function } | ForEach-Object { $_.Function } | Select-Object -Unique)
}

function Test-HLATaskAvailable {
    <#
    .SYNOPSIS
        $false for a task that only works on this PC while a VM is selected.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [pscustomobject]$Task,
        [AllowEmptyString()] [string]$Target = ''
    )

    -not ($Target -and $Task.LocalOnly)
}

function Read-HLACredential {
    [CmdletBinding()]
    [OutputType([pscredential])]
    param(
        [Parameter(Mandatory = $true)] [string]$VMName
    )

    # Windows' own sign-in box: the typing is hidden and never passes through the app's text.
    try { Get-Credential -Message "Account INSIDE the virtual machine '$VMName'. Use a standard account, not an administrator. It is kept in memory until you close HaltLaunch and is never saved." }
    catch { $null }
}

function Get-HLAMachineCredential {
    <#
    .SYNOPSIS
        The account for a VM: asked once per app session, kept in memory only.
    #>
    [CmdletBinding()]
    [OutputType([pscredential])]
    param(
        [Parameter(Mandatory = $true)] [string]$VMName
    )

    $state = $script:HLAState
    if ($state.Credentials.ContainsKey($VMName)) { return $state.Credentials[$VMName] }
    $credential = Read-HLACredential -VMName $VMName
    if ($null -eq $credential) { return $null }
    $state.Credentials[$VMName] = $credential
    $credential
}

function Update-HLAMachinesScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View
    )

    $state = Get-HLAMachineState
    $ready = $state.Access.HyperV -and $state.Access.InGroup
    $look = Get-HLAVerdictLook -Name $(if ($ready) { 'Go' } else { 'Caution' })
    (Get-HLAControl -Root $View -Name 'AccessBand').Background = Get-HLABrush -Name $look.Soft
    $text = Get-HLAControl -Root $View -Name 'AccessText'
    $text.Text = (@($state.Access.Text, $state.ListError) | Where-Object { $_ }) -join "`r`n"
    $text.Foreground = Get-HLABrush -Name $(if ($ready) { 'TextNormal' } else { $look.Strong })

    $panel = Get-HLAControl -Root $View -Name 'MachinesPanel'
    $panel.Children.Clear()
    if (@($state.Machines).Count -eq 0) { $null = $panel.Children.Add((New-HLAText -Text 'None added yet.' -Style 'Muted')) }
    foreach ($name in $state.Machines) {
        $row = New-Object System.Windows.Controls.DockPanel
        $row.Margin = '0,3,0,3'
        $remove = New-HLAPlainButton -Text 'Remove' -Tag @{ Name = $name; View = $View }
        [System.Windows.Automation.AutomationProperties]::SetName($remove, "Remove $name from the list")
        [System.Windows.Controls.DockPanel]::SetDock($remove, 'Right')
        $remove.Add_Click({
                try {
                    Remove-HLAMachine -VMName $this.Tag.Name
                    Update-HLAMachinesScreen -View $this.Tag.View
                    Update-HLARunOnList
                    Set-HLAStatus -Text "$($this.Tag.Name) was taken off the list. The virtual machine itself was not touched."
                }
                catch { Set-HLAStatus -Text "The list could not be saved: $($_.Exception.Message)" }
            })
        $null = $row.Children.Add($remove)
        $where = "$name   -   reports in $(Get-HLAMachineReportRoot -VMName $name)"
        $label = New-HLAText -Text $where -Style 'Body'
        $label.VerticalAlignment = 'Center'
        $null = $row.Children.Add($label)
        $null = $panel.Children.Add($row)
    }

    $box = Get-HLAControl -Root $View -Name 'NameBox'
    $box.ItemsSource = @($state.Available | Where-Object { $state.Machines -notcontains $_ })
    (Get-HLAControl -Root $View -Name 'SavedText').Text = "The list is saved in $($state.ConfigPath) (names only; that file is outside the project folder and is written when you click Add or Remove)."
}

function New-HLAMachinesScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param()

    $view = Import-HLAXaml -Name 'Machines'
    $add = Get-HLAControl -Root $view -Name 'AddButton'
    $add.Tag = $view
    $add.Add_Click({
            try {
                $box = Get-HLAControl -Root $this.Tag -Name 'NameBox'
                $name = ([string]$box.Text).Trim()
                Add-HLAMachine -VMName $name
                $box.Text = ''
                Update-HLAMachinesScreen -View $this.Tag
                Update-HLARunOnList
                Set-HLAStatus -Text "$name was added. Pick it under ""Run on"" to run tasks there."
            }
            catch { Set-HLAStatus -Text $_.Exception.Message }
        })
    $refresh = Get-HLAControl -Root $view -Name 'RefreshButton'
    $refresh.Tag = $view
    $refresh.Add_Click({
            try {
                Update-HLAMachinesScreen -View $this.Tag
                Set-HLAStatus -Text 'Machines refreshed.'
            }
            catch { Set-HLAStatus -Text "The state could not be read: $($_.Exception.Message)" }
        })

    $admin = Get-HLAControl -Root $view -Name 'AdminPanel'
    foreach ($step in Get-HLAAdminStep -Area Machines) { $null = $admin.Children.Add((New-HLAAdminStepCard -Step $step)) }

    Update-HLAMachinesScreen -View $view
    $view
}
