function Set-HLConfirmHandler {
    <#
    .SYNOPSIS
        Lets a program that has no console (the HaltLaunch desktop app) show HaltLaunch's
        yes/no questions itself.
    .DESCRIPTION
        The handler is called with the question, the "what you give up" text and a third
        argument, the phrase to type ('' for a yes/no question). For a yes/no question only an
        answer that is exactly $true counts as Yes. For a typed question only one string equal
        to the phrase (ignoring case and surrounding spaces) is Yes. Anything else, an old
        two-argument handler that answers $true, or an error, is No.
        Unattended runs (watcher, weekly task) still answer No without calling it.
        Call it with no handler to go back to the normal prompt.
    .EXAMPLE
        Set-HLConfirmHandler -Handler { param($Question, $GivesUp) Show-MyDialog $Question $GivesUp }
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only chooses how a question is shown; every question is still asked.')]
    [CmdletBinding()]
    param(
        [AllowNull()]
        [scriptblock]$Handler
    )

    $script:HLConfirmHandler = $Handler
}
