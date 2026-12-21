# The Isolate screen: the container button (and, from stage G6, the Windows Sandbox button).
# The app only calls run-isolated; every lock is applied by the module.

function Get-HLADockerState {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { throw 'The HaltLaunch module is not loaded.' }
    & $module { Get-HLDockerState }
}

function Get-HLALocalImageState {
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('node', 'python')] [string]$Kind
    )

    $module = Get-Module -Name HaltLaunch
    & $module { param($k) Test-HLLocalImage -Kind $k } $Kind
}

function Test-HLASandboxAvailable {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $module = Get-Module -Name HaltLaunch
    if ($null -eq $module) { return $false }
    [bool](Test-Path -LiteralPath (& $module { Get-HLSandboxProgramPath }) -PathType Leaf)
}

function Get-HLAIsolateState {
    <#
    .SYNOPSIS
        What the Isolate screen says about Docker and the two images. Never throws: a
        problem becomes the amber explanation.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $docker = [pscustomobject]@{ Ready = $false; Level = 'Caution'; Text = '' }
    $images = @()
    try {
        $state = Get-HLADockerState
        if (-not $state.Installed) {
            $docker.Text = 'Docker is not installed (the docker command was not found), so the container button cannot run anything. Install Docker Desktop, or use Windows Sandbox instead.'
        }
        elseif (-not $state.Running) {
            $docker.Text = 'Docker is installed but not running, so the container button cannot run anything yet. Start Docker Desktop from the Start menu, wait until it says it is running, then click Refresh.'
        }
        else {
            $docker.Ready = $true
            $docker.Level = 'Go'
            $docker.Text = "Docker is running (version $($state.Version))."
            $images = foreach ($kind in @('node', 'python')) {
                $label = if ($kind -eq 'node') { 'Node image' } else { 'Python image' }
                try {
                    $image = Get-HLALocalImageState -Kind $kind
                    if ($image.Usable) {
                        [pscustomobject]@{ Kind = $kind; Usable = $true; Text = "${label}: built on this PC $($image.Record.Built), Safe Chain $($image.Record.SafeChainVersion) inside." }
                    }
                    else {
                        $why = if ($image.Reason -match 'not been built') { 'not built yet' } else { "must be built again ($($image.Reason))" }
                        [pscustomobject]@{ Kind = $kind; Usable = $false; Text = "${label}: $why. Until then the official image is used, without Safe Chain inside, and an install step cannot run." }
                    }
                }
                catch { [pscustomobject]@{ Kind = $kind; Usable = $false; Text = "${label}: could not be checked ($($_.Exception.Message))." } }
            }
        }
    }
    catch { $docker.Text = "Docker could not be asked: $($_.Exception.Message)" }

    $sandbox = [pscustomobject]@{ Ready = $false; Level = 'Caution'; Text = '' }
    try {
        if (Test-HLASandboxAvailable) {
            $sandbox.Ready = $true
            $sandbox.Level = 'Go'
            $sandbox.Text = 'Windows Sandbox is switched on.'
        }
        else {
            $sandbox.Text = "Windows Sandbox is not switched on, so the sandbox button cannot open anything. To switch it on, read and run this yourself in an administrator PowerShell window, then restart:  $(Get-HLASetupLine -Command '.\setup\Enable-Isolation.ps1')"
        }
    }
    catch { $sandbox.Text = "Windows Sandbox could not be checked: $($_.Exception.Message)" }

    [pscustomobject]@{ Docker = $docker; Images = @($images); Sandbox = $sandbox }
}

function Get-HLAShellStart {
    <#
    .SYNOPSIS
        How the "Open a shell instead" window is started. The command text is fixed; the
        folder and the module path travel in environment variables of the new window, so
        nothing the user typed is ever part of a command line.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder
    )

    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { throw "Pick the folder with the code first. Not a folder: $Folder" }
    $module = Join-Path -Path (Get-HLAProjectRoot) -ChildPath 'HaltLaunch\HaltLaunch.psd1'
    [pscustomobject]@{
        FilePath    = Join-Path -Path $env:WINDIR -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
        Arguments   = '-NoProfile -NoExit -ExecutionPolicy RemoteSigned -Command "Import-Module -Name $env:HLA_MODULE; run-isolated -Path $env:HLA_FOLDER"'
        Environment = @{ HLA_FOLDER = (Get-Item -LiteralPath $Folder).FullName; HLA_MODULE = $module }
    }
}

function Start-HLAIsolatedShell {
    <#
    .SYNOPSIS
        Opens a normal PowerShell window that runs "run-isolated <folder>" (an interactive
        shell inside the container). The questions are asked in that window.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Opens a window in which run-isolated asks its own questions.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Folder
    )

    $names = @()
    try {
        if (-not $Folder.Trim()) { throw 'Pick the folder with the code first.' }
        $start = Get-HLAShellStart -Folder $Folder.Trim()
        $names = @($start.Environment.Keys)
        # The new window inherits these; they are removed here again straight away.
        foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $start.Environment[$name], 'Process') }
        Start-Process -FilePath $start.FilePath -ArgumentList $start.Arguments
        Set-HLAStatus -Text 'A PowerShell window opened with the container shell. Type exit there to leave; the container is then deleted.'
    }
    catch { Set-HLAStatus -Text $_.Exception.Message }
    finally { foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $null, 'Process') } }
}

function Update-HLAIsolateScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View
    )

    $state = Get-HLAIsolateState
    $look = Get-HLAVerdictLook -Name $state.Docker.Level
    (Get-HLAControl -Root $View -Name 'DockerBand').Background = Get-HLABrush -Name $look.Soft
    $text = Get-HLAControl -Root $View -Name 'DockerText'
    $text.Text = $state.Docker.Text
    $text.Foreground = Get-HLABrush -Name $(if ($state.Docker.Ready) { 'TextNormal' } else { $look.Strong })

    $sandboxLook = Get-HLAVerdictLook -Name $state.Sandbox.Level
    (Get-HLAControl -Root $View -Name 'SandboxBand').Background = Get-HLABrush -Name $sandboxLook.Soft
    $sandboxText = Get-HLAControl -Root $View -Name 'SandboxText'
    $sandboxText.Text = $state.Sandbox.Text
    $sandboxText.Foreground = Get-HLABrush -Name $(if ($state.Sandbox.Ready) { 'TextNormal' } else { $sandboxLook.Strong })

    $images = Get-HLAControl -Root $View -Name 'ImagesPanel'
    $images.Children.Clear()
    foreach ($image in $state.Images) {
        $line = New-HLAText -Text $image.Text -Style 'Body'
        if (-not $image.Usable) { $line.Foreground = Get-HLABrush -Name 'CautionBrush' }
        $null = $images.Children.Add($line)
    }
}

function New-HLAIsolateScreen {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates in-memory controls only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param()

    $view = Import-HLAXaml -Name 'Isolate'
    $cards = Get-HLAControl -Root $view -Name 'CardsPanel'
    $runCard = $null
    foreach ($task in @(Get-HLACatalog | Where-Object { $_.Screen -eq 'Isolate' -and $_.Id -ne 'run-sandbox' })) {
        $card = New-HLATaskCard -Task $task
        if ($task.Id -eq 'run-isolated') {
            $runCard = $card
            $card.Tag.Run.Content = 'Run in container'
            # "Open a shell instead" sits next to Run and uses the same folder field.
            $panel = $card.Child
            $index = $panel.Children.IndexOf($card.Tag.Run)
            $panel.Children.RemoveAt($index)
            $bar = New-Object System.Windows.Controls.StackPanel
            $bar.Orientation = 'Horizontal'
            $null = $bar.Children.Add($card.Tag.Run)
            $shell = New-HLAPlainButton -Text 'Open a shell instead...' -Tag $card.Tag.Form
            $shell.Margin = '8,14,0,0'
            $shell.VerticalAlignment = 'Bottom'
            [System.Windows.Automation.AutomationProperties]::SetName($shell, 'Open a shell in the container instead of running one command')
            $shell.Add_Click({ Start-HLAIsolatedShell -Folder ([string]$this.Tag.Tag.Controls['Path'].Text) })
            $null = $bar.Children.Add($shell)
            $panel.Children.Insert($index, $bar)
            $note = New-HLAText -Style 'Muted' -Text 'The shell opens in its own PowerShell window, with no network; it asks its questions there.'
            $note.Margin = '0,6,0,0'
            $panel.Children.Insert($index + 1, $note)
        }
        $null = $cards.Children.Add($card)
    }
    $sandboxPanel = Get-HLAControl -Root $view -Name 'SandboxPanel'
    foreach ($task in @(Get-HLACatalog | Where-Object { $_.Id -eq 'run-sandbox' })) {
        $card = New-HLATaskCard -Task $task
        $card.Tag.Run.Content = 'Open in Windows Sandbox'
        $null = $sandboxPanel.Children.Add($card)
    }
    $view.Tag = @{ RunCard = $runCard }

    $refresh = Get-HLAControl -Root $view -Name 'RefreshButton'
    $refresh.Tag = $view
    $refresh.Add_Click({
            try {
                Update-HLAIsolateScreen -View $this.Tag
                Set-HLAStatus -Text 'Isolation state refreshed.'
            }
            catch { Set-HLAStatus -Text "The state could not be read: $($_.Exception.Message)" }
        })

    Update-HLAIsolateScreen -View $view
    $view
}
