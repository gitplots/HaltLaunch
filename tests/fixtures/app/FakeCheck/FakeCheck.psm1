# A tiny stand-in for HaltLaunch commands, used only by the app's runner tests.

function Test-FakeOk {
    [CmdletBinding()]
    param([string]$Name = '', [switch]$PassThru)
    Write-Information 'working' -InformationAction Continue
    Write-Warning 'careful'
    [pscustomobject]@{ Verdict = 'Go'; Name = $Name; PassThru = [bool]$PassThru }
}

function Test-FakeThrow {
    [CmdletBinding()]
    param()
    throw 'it broke'
}

function Test-FakeAsk {
    [CmdletBinding()]
    param()
    $answer = & (Get-Module HaltLaunch) { Confirm-HLContinue -Question 'Proceed?' -GivesUp 'Nothing much' }
    [pscustomobject]@{ Verdict = 'Go'; Answer = $answer }
}

function Test-FakeTyped {
    [CmdletBinding()]
    param()
    $answer = & (Get-Module HaltLaunch) { Confirm-HLTypedPhrase -Question 'Type it?' -GivesUp 'Everything' -Phrase 'let me in' }
    [pscustomobject]@{ Verdict = 'Go'; Answer = $answer }
}

function Test-FakeSlow {
    [CmdletBinding()]
    param()
    Start-Sleep -Seconds 60
    [pscustomobject]@{ Verdict = 'Go' }
}

Export-ModuleMember -Function Test-Fake*
