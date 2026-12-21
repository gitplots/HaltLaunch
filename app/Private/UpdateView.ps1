# The update check in the app. Test-HLUpdate (the module) does the asking; this file runs it in
# the background so the window never waits for the network, and shows the answer on the
# Dashboard and the Settings screen. Nothing is downloaded: the one button opens the release
# page in the browser, and only when the address is a release page on github.com.

$script:HLAUpdateJob = $null
$script:HLAUpdateResult = $null

function Test-HLAUpdateUrl {
    <#
    .SYNOPSIS
        True for the address of a release page on github.com (https://github.com/<owner>/<repo>/releases/tag/<version>), nothing else.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Url
    )

    [string]$Url -cmatch '^https://github\.com/[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}/releases/tag/[vV]?\d{1,6}(\.\d{1,6}){1,3}$'
}

function Get-HLAUpdateCard {
    <#
    .SYNOPSIS
        What the Dashboard shows for an answer of Test-HLUpdate: Show, Title, Text and Url.
        Only a newer version is shown; the address is kept only when it is a release page.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()] [object]$Result
    )

    if ($null -eq $Result -or (Get-HLAProperty $Result 'Status') -ne 'NewerAvailable') {
        return [pscustomobject]@{ Show = $false; Title = ''; Text = ''; Url = '' }
    }
    $url = Get-HLAProperty $Result 'Url'
    $published = Get-HLAProperty $Result 'Published'
    $zip = Get-HLAProperty $Result 'ZipName'
    $what = if ($zip) { $zip } else { 'the new ZIP' }
    $text = "You have $(Get-HLAProperty $Result 'Installed'). Nothing was downloaded: the button opens the release page in your browser, where you get $what yourself."
    if ($published) { $text = "Released $published. $text" }
    [pscustomobject]@{
        Show  = $true
        Title = "HaltLaunch $(Get-HLAProperty $Result 'Latest') is available"
        Text  = $text
        Url   = $(if (Test-HLAUpdateUrl -Url $url) { $url } else { '' })
    }
}

function Start-HLAUrl {
    <#
    .SYNOPSIS
        Opens an address in the default browser. Only Open-HLAUpdatePage calls it, after checking the address.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Opens a web page the user asked for with a button.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Url
    )

    Start-Process -FilePath $Url
}

function Open-HLAUpdatePage {
    <#
    .SYNOPSIS
        Opens the release page in the browser, if the address is one. Nothing is downloaded.
    #>
    [CmdletBinding()]
    param(
        [AllowEmptyString()] [string]$Url
    )

    if (-not (Test-HLAUpdateUrl -Url $Url)) {
        Set-HLAStatus -Text 'That is not the address of a HaltLaunch release page, so it was not opened.'
        return
    }
    try {
        Start-HLAUrl -Url $Url
        Set-HLAStatus -Text 'Opened the release page in your browser. Nothing was downloaded.'
    }
    catch { Set-HLAStatus -Text "The release page could not be opened: $($_.Exception.Message)" }
}

function Set-HLAUpdateButton {
    <#
    .SYNOPSIS
        Points a "release page" button at an address (or hides it) and wires its click once.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Changes an on-screen control only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.Controls.Button]$Button,
        [AllowEmptyString()] [string]$Url
    )

    if ($Button.Tag -isnot [hashtable]) {
        $Button.Tag = @{ Url = '' }
        $Button.Add_Click({ Open-HLAUpdatePage -Url ([string]$this.Tag['Url']) })
    }
    $Button.Tag['Url'] = $Url
    $Button.Visibility = if ($Url) { 'Visible' } else { 'Collapsed' }
}

function Set-HLAUpdateCard {
    <#
    .SYNOPSIS
        Shows or hides the update card on the Dashboard.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View,
        [AllowNull()] [object]$Result
    )

    $card = Get-HLAUpdateCard -Result $Result
    (Get-HLAControl -Root $View -Name 'UpdatePanel').Visibility = if ($card.Show) { 'Visible' } else { 'Collapsed' }
    (Get-HLAControl -Root $View -Name 'UpdateTitle').Text = $card.Title
    (Get-HLAControl -Root $View -Name 'UpdateText').Text = $card.Text
    Set-HLAUpdateButton -Button (Get-HLAControl -Root $View -Name 'UpdateButton') -Url $card.Url
}

function Set-HLAUpdateText {
    <#
    .SYNOPSIS
        Shows the last answer in the Updates card on the Settings screen.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Fills in on-screen controls only.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$View,
        [AllowNull()] [object]$Result
    )

    $text = if ($null -eq $Result) { 'Not checked yet in this session.' } else { Get-HLAProperty $Result 'Message' }
    (Get-HLAControl -Root $View -Name 'UpdateStatusText').Text = $text
    Set-HLAUpdateButton -Button (Get-HLAControl -Root $View -Name 'UpdatePageButton') -Url (Get-HLAUpdateCard -Result $Result).Url
}

function Start-HLAUpdateCheck {
    <#
    .SYNOPSIS
        Starts Test-HLUpdate in the background. Returns false when a check is already running.
    .PARAMETER IfDue
        The automatic check: Test-HLUpdate -IfDue, which goes online at most once a day and
        not at all when the UpdateCheck setting is off.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Starts a read-only lookup in memory.')]
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [string]$ModulePath,
        [switch]$IfDue
    )

    if ($null -ne $script:HLAUpdateJob) { return $false }
    $shell = [powershell]::Create()
    $null = $shell.AddScript('param($ModulePath, $IfDue) Import-Module -Name $ModulePath -Force -ErrorAction Stop; Test-HLUpdate -IfDue:$IfDue')
    $null = $shell.AddArgument($ModulePath).AddArgument([bool]$IfDue)
    $script:HLAUpdateJob = @{ Shell = $shell; Handle = $shell.BeginInvoke(); Manual = (-not $IfDue) }
    $true
}

function Receive-HLAUpdateCheck {
    <#
    .SYNOPSIS
        The answer of the background check, once, when it has finished: Result and Manual.
        Nothing while it is still running or when none was started. A check that broke is
        told as CouldNotCheck.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $job = $script:HLAUpdateJob
    if ($null -eq $job -or -not $job.Handle.IsCompleted) { return }
    $script:HLAUpdateJob = $null
    $result = $null
    try {
        $result = @($job.Shell.EndInvoke($job.Handle)) | Where-Object { $null -ne $_ } | Select-Object -Last 1
    }
    catch { Write-Verbose "The update check did not finish: $($_.Exception.Message)" }
    finally { $job.Shell.Dispose() }
    if ($null -eq $result -or -not (Get-HLAProperty $result 'Status')) {
        $result = [pscustomobject]@{ Status = 'CouldNotCheck'; Installed = ''; Latest = ''; Published = ''; ZipName = ''; Url = ''
            Checked = $null; FromMemory = $false; Message = 'Could not check for updates: the check itself did not finish.' }
    }
    [pscustomobject]@{ Result = $result; Manual = [bool]$job.Manual }
}

function Stop-HLAUpdateCheck {
    <#
    .SYNOPSIS
        Drops a background check that is still running (the window is closing).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Ends a read-only lookup in memory.')]
    [CmdletBinding()]
    param()

    $job = $script:HLAUpdateJob
    $script:HLAUpdateJob = $null
    if ($null -eq $job) { return }
    try { $null = $job.Shell.BeginStop($null, $null) } catch { Write-Verbose "The update check could not be stopped: $($_.Exception.Message)" }
}

function Invoke-HLAUpdateTick {
    <#
    .SYNOPSIS
        Called by the window's timer: when the background check has an answer, shows it on the
        Dashboard and the Settings screen. A check the user asked for also says so in the status line.
    #>
    [CmdletBinding()]
    param()

    $answer = Receive-HLAUpdateCheck
    if ($null -eq $answer) { return }
    $script:HLAUpdateResult = $answer.Result
    $state = $script:HLAState
    if ($null -eq $state) { return }
    if ($state.Screens.ContainsKey('Dashboard')) { Set-HLAUpdateCard -View $state.Screens['Dashboard'] -Result $answer.Result }
    if ($state.Screens.ContainsKey('Settings')) { Set-HLAUpdateText -View $state.Screens['Settings'] -Result $answer.Result }
    if ($answer.Manual) { Set-HLAStatus -Text (Get-HLAProperty $answer.Result 'Message') }
}
