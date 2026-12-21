# Loading the views. The XAML files are the app's own; nothing from a report or a run is
# ever parsed as XAML.

function Initialize-HLAApplication {
    <#
    .SYNOPSIS
        Makes sure there is one WPF application object and that it carries the theme, so
        every view can use the theme's colours and styles.
    #>
    [CmdletBinding()]
    param()

    $application = [System.Windows.Application]::Current
    if ($null -eq $application) {
        $application = New-Object System.Windows.Application
        $application.ShutdownMode = [System.Windows.ShutdownMode]::OnExplicitShutdown
    }
    if (-not $application.Resources.Contains('PageBackground')) {
        $text = [System.IO.File]::ReadAllText((Join-Path -Path $script:AppRoot -ChildPath 'Views\Theme.xaml'))
        $application.Resources.MergedDictionaries.Add([System.Windows.Markup.XamlReader]::Parse($text))
    }
}

function Import-HLAXaml {
    <#
    .SYNOPSIS
        Loads one of the app's own views (app\Views\<Name>.xaml) and returns its root element.
    #>
    [CmdletBinding()]
    [OutputType([System.Windows.FrameworkElement])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidatePattern('^[A-Za-z]+$')]
        [string]$Name
    )

    Initialize-HLAApplication
    $path = Join-Path -Path $script:AppRoot -ChildPath "Views\$Name.xaml"
    [System.Windows.Markup.XamlReader]::Parse([System.IO.File]::ReadAllText($path))
}

function Get-HLAControl {
    <#
    .SYNOPSIS
        A named control of a view. Throws when the view has no such control.
    #>
    [CmdletBinding()]
    [OutputType([object])]
    param(
        [Parameter(Mandatory = $true)] [System.Windows.FrameworkElement]$Root,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    $control = $Root.FindName($Name)
    if ($null -eq $control) { throw "The view has no control named '$Name'." }
    $control
}

function New-HLAText {
    <#
    .SYNOPSIS
        A text block in one of the theme's styles. The text is always set as plain text.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Creates an in-memory control only.')]
    [CmdletBinding()]
    [OutputType([System.Windows.Controls.TextBlock])]
    param(
        [AllowEmptyString()] [string]$Text = '',
        [string]$Style = 'Body'
    )

    Initialize-HLAApplication
    $block = New-Object System.Windows.Controls.TextBlock
    $block.Text = $Text
    $block.Style = [System.Windows.Application]::Current.FindResource($Style)
    $block
}

function Get-HLABrush {
    [CmdletBinding()]
    [OutputType([System.Windows.Media.Brush])]
    param(
        [Parameter(Mandatory = $true)] [string]$Name
    )

    Initialize-HLAApplication
    [System.Windows.Application]::Current.FindResource($Name)
}

function Get-HLAProperty {
    <#
    .SYNOPSIS
        A property of an object as text, or '' when it is not there. Results that come back
        from a VM are copies with whatever properties they happen to have.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] $Object,
        [Parameter(Mandatory = $true)] [string]$Name
    )

    if ($null -eq $Object) { return '' }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property -or $null -eq $property.Value) { return '' }
    [string]$property.Value
}
