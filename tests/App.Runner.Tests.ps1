BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:Modules = @(
        (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1')
        (Join-Path $PSScriptRoot 'fixtures\app\FakeCheck\FakeCheck.psm1')
    )

    function Get-Call {
        param([string]$Function, [hashtable]$Parameters = @{})
        [pscustomobject]@{ TaskId = 'fake'; Function = $Function; Parameters = $Parameters }
    }

    # Collects the runner's events until the task is done, the way the app's timer does.
    function Wait-Runner {
        param($Runner, [scriptblock]$OnQuestion, [int]$Seconds = 20)
        $events = New-Object System.Collections.Generic.List[object]
        $deadline = (Get-Date).AddSeconds($Seconds)
        while ((Get-Date) -lt $deadline) {
            foreach ($e in @(Get-HLARunnerEvent -Runner $Runner)) {
                # The window's timer reads .Kind of everything it is given; anything else breaks it.
                if ($null -eq $e -or $null -eq $e.PSObject.Properties["Kind"]) { throw "The runner gave something that is not an event: $e" }
                $events.Add($e)
                if ($e.Kind -eq 'Question' -and $OnQuestion) { & $OnQuestion $e }
                if ($e.Kind -eq 'Done') { return $events.ToArray() }
            }
            Start-Sleep -Milliseconds 50
        }
        throw "The task was not done after $Seconds seconds."
    }
}

Describe 'The task runner' {
    BeforeEach { $script:Runner = New-HLARunner -ModulePath $script:Modules }
    AfterEach { Close-HLARunner -Runner $script:Runner }

    It 'runs a task, passes its output on as it arrives and returns its result' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeOk' @{ Name = "it's; `$(x) & y"; PassThru = $true })
        $events = Wait-Runner $Runner
        @($events | Where-Object Kind -eq 'Output' | ForEach-Object Text) | Should -Contain 'working'
        @($events | Where-Object Kind -eq 'Output' | ForEach-Object Text) | Should -Contain 'WARNING: careful'
        $done = $events[-1]
        $done.Succeeded | Should -BeTrue
        $done.Result.Verdict | Should -Be 'Go'
        $done.Result.Name | Should -Be "it's; `$(x) & y"
        $done.Result.PassThru | Should -BeTrue
    }

    It 'reports a task that throws as a failure with its message, and still runs the next one' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeThrow')
        $done = (Wait-Runner $Runner)[-1]
        $done.Succeeded | Should -BeFalse
        $done.Error | Should -Match 'it broke'

        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeOk')
        (Wait-Runner $Runner)[-1].Succeeded | Should -BeTrue
    }

    It 'passes a question on and uses the answer <Answer>' -ForEach @(@{ Answer = $true }, @{ Answer = $false }) {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeAsk')
        $events = Wait-Runner $Runner -OnQuestion { Send-HLARunnerAnswer -Runner $Runner -Answer $Answer }
        $question = @($events | Where-Object Kind -eq 'Question')
        $question.Count | Should -Be 1
        $question[0].Question | Should -Be 'Proceed?'
        $question[0].GivesUp | Should -Be 'Nothing much'
        $events[-1].Result.Answer | Should -Be $Answer
    }

    It 'gives a yes/no question an empty phrase, and a typed answer to it is No' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeAsk')
        $events = Wait-Runner $Runner -OnQuestion { Send-HLARunnerAnswer -Runner $Runner -Answer 'yes' }
        @($events | Where-Object Kind -eq 'Question')[0].Phrase | Should -Be ''
        $events[-1].Result.Answer | Should -BeFalse
    }

    It 'passes a typed question on with its phrase and says yes to exactly that phrase' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeTyped')
        $events = Wait-Runner $Runner -OnQuestion { Send-HLARunnerAnswer -Runner $Runner -Answer 'let me in' }
        $question = @($events | Where-Object Kind -eq 'Question')
        $question.Count | Should -Be 1
        $question[0].Question | Should -Be 'Type it?'
        $question[0].GivesUp | Should -Be 'Everything'
        $question[0].Phrase | Should -Be 'let me in'
        $events[-1].Result.Answer | Should -BeTrue
    }

    It 'ignores case and spaces around the typed phrase' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeTyped')
        $events = Wait-Runner $Runner -OnQuestion { Send-HLARunnerAnswer -Runner $Runner -Answer '  LET ME IN ' }
        $events[-1].Result.Answer | Should -BeTrue
    }

    It 'says No to a typed question for wrong text <Typed>' -ForEach @(@{ Typed = 'let me' }, @{ Typed = '' }, @{ Typed = 'let me in please' }) {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeTyped')
        $events = Wait-Runner $Runner -OnQuestion { Send-HLARunnerAnswer -Runner $Runner -Answer $Typed }
        $events[-1].Result.Answer | Should -BeFalse
    }

    It 'says No to a typed question when only Yes ($true) is sent' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeTyped')
        $events = Wait-Runner $Runner -OnQuestion { Send-HLARunnerAnswer -Runner $Runner -Answer $true }
        $events[-1].Result.Answer | Should -BeFalse
    }

    It 'says No to a typed question when the task is stopped while it is open (the window closed)' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeTyped')
        $events = Wait-Runner $Runner -OnQuestion { Stop-HLATask -Runner $Runner }
        $done = $events[-1]
        ($done.Succeeded -and $done.Result.Answer) | Should -BeFalse
    }

    It 'answers an open question No when the task is stopped' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeAsk')
        $events = Wait-Runner $Runner -OnQuestion { Stop-HLATask -Runner $Runner }
        $done = $events[-1]
        ($done.Succeeded -and $done.Result.Answer) | Should -BeFalse
    }

    It 'stops a long task within 5 seconds' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeSlow')
        Start-Sleep -Milliseconds 500
        Stop-HLATask -Runner $Runner
        $done = (Wait-Runner $Runner -Seconds 5)[-1]
        $done.Succeeded | Should -BeFalse
        $done.Stopped | Should -BeTrue
    }

    It 'gives only events when a real HaltLaunch command finishes' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Get-HLPackageAge' @{ Ecosystem = 'npm'; Name = 'x'; Version = 'not-a-version'; Now = (Get-Date) })
        $events = Wait-Runner $Runner -Seconds 60
        $events[-1].Kind | Should -Be 'Done'
    }

    It 'refuses a second task while one is running' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeSlow')
        { Start-HLATask -Runner $Runner -Call (Get-Call 'Test-FakeOk') } | Should -Throw '*already running*'
        Stop-HLATask -Runner $Runner
        $null = Wait-Runner $Runner -Seconds 5
    }

    It 'refuses a function that is not a command of the loaded modules' {
        Start-HLATask -Runner $Runner -Call (Get-Call 'Remove-Item' @{ Path = 'C:\nothing-here' })
        $done = (Wait-Runner $Runner)[-1]
        $done.Succeeded | Should -BeFalse
        $done.Error | Should -Match 'not a HaltLaunch command'
    }
}

Describe 'A runner whose module cannot be loaded' {
    It 'reports every task as failed, with the reason' {
        $runner = New-HLARunner -ModulePath (Join-Path $TestDrive 'missing.psd1')
        try {
            Start-HLATask -Runner $runner -Call (Get-Call 'Test-FakeOk')
            $done = (Wait-Runner $runner)[-1]
            $done.Succeeded | Should -BeFalse
            $done.Error | Should -Match 'could not be loaded'
        }
        finally { Close-HLARunner -Runner $runner }
    }
}
