# HaltLaunch's own background tasks on Linux (systemd units of your account) and macOS (launchd
# agents): what is written, how it is switched on and off, and that no administrator is involved.
# The system's tools (systemctl, launchctl, chmod, id) are stand-ins and the files go to
# $TestDrive, so the tests run on every system and register nothing real.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:ScriptPath = Join-Path (Split-Path -Parent $PSScriptRoot) (Join-Path 'setup' 'Register-HaltLaunchUserTasks.ps1')

    # Reads the text as XML without fetching the document type it names from the network.
    function ConvertTo-TestXml([string]$Text) {
        $xml = New-Object System.Xml.XmlDocument
        $xml.XmlResolver = $null
        $xml.LoadXml($Text)
        $xml
    }
    function Get-Native([int]$ExitCode = 0, [string]$StdOut = '', [string]$StdErr = '') {
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $false }
    }
    function Use-TestSystem([string]$System, [string]$Shell = '/usr/bin/pwsh') {
        $script:TestPlatform = $System
        $script:TestShell = $Shell
        $script:Folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:Calls = New-Object System.Collections.Generic.List[string]
        $script:Fail = ''
        Mock -ModuleName HaltLaunch Get-HLPlatform { $script:TestPlatform }
        Mock -ModuleName HaltLaunch Get-HLShellPath { $script:TestShell }
        Mock -ModuleName HaltLaunch Get-HLUserTaskFolder { $script:Folder }
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $true } -ParameterFilter { $Name -in 'systemctl', 'launchctl' }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $line = "$FilePath $(@($ArgumentList) -join ' ')"
            $script:Calls.Add($line)
            if ($script:Fail -and $line -like $script:Fail) { return (Get-Native -ExitCode 1 -StdErr 'Failed to connect to bus: No medium found') }
            if ($FilePath -eq 'id') { return (Get-Native -StdOut "501`n") }
            Get-Native
        } -ParameterFilter { $FilePath -in 'systemctl', 'launchctl', 'chmod', 'id' }
    }
    $script:ModuleFile = (Resolve-Path (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1')).Path
}

Describe 'What the tasks are on Linux' {
    BeforeEach { Use-TestSystem 'Linux' }

    It 'is three files: the watcher, the weekly review, and the timer that starts the review' {
        $items = @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })
        @($items.Unit) | Should -Be @('haltlaunch-watcher.service', 'haltlaunch-weekly-review.service', 'haltlaunch-weekly-review.timer')
        @($items | Where-Object Start | ForEach-Object Unit) | Should -Be @('haltlaunch-watcher.service', 'haltlaunch-weekly-review.timer')
        foreach ($item in $items) { $item.Path | Should -Be "$($script:Folder)/$($item.Unit)" }
    }
    It 'starts the watcher at sign-in with this PowerShell and this module, by full path' {
        $watcher = @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })[0]
        $expected = 'ExecStart="/usr/bin/pwsh" "-NoProfile" "-NonInteractive" "-Command" "Import-Module ''' + $script:ModuleFile.Replace('\', '\\') + '''; Start-HLWatcher"'
        ($watcher.Text -split "`n") | Should -Contain $expected
        $watcher.Text | Should -Match '(?m)^WantedBy=default\.target$'
        $watcher.Text | Should -Not -Match '(?m)^User='
    }
    It 'runs the weekly review once, on Sundays at 10:00, and catches up after the computer was off' {
        $items = @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })
        $items[1].Text | Should -Match '(?m)^Type=oneshot$'
        $items[1].Text | Should -Match '; Invoke-HLWeeklyReview"$'
        $items[1].Text | Should -Not -Match '\[Install\]'
        $items[2].Text | Should -Match '(?m)^OnCalendar=Sun \*-\*-\* 10:00:00$'
        $items[2].Text | Should -Match '(?m)^Persistent=true$'
        $items[2].Text | Should -Match '(?m)^WantedBy=timers\.target$'
    }
    It 'never has sudo, a root account or an administrator in any file' {
        foreach ($item in @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })) { $item.Text | Should -Not -Match '(?i)sudo|root|pkexec|User=|/etc/' }
    }
    It 'writes a word as systemd will read it back: <Text>' -ForEach @(
        @{ Text = 'plain'; Word = '"plain"' }
        @{ Text = '/home/some one/pwsh'; Word = '"/home/some one/pwsh"' }
        @{ Text = 'a"b'; Word = '"a\"b"' }
        @{ Text = 'a\b'; Word = '"a\\b"' }
        @{ Text = 'cost $5 100%'; Word = '"cost $$5 100%%"' }
        @{ Text = "it's"; Word = '"it''s"' }
    ) {
        InModuleScope HaltLaunch -Parameters @{ T = $Text } { param($T) ConvertTo-HLSystemdWord -Text $T } | Should -BeExactly $Word
    }
    It 'refuses a path with a line break instead of writing a second line into the file' {
        { InModuleScope HaltLaunch { ConvertTo-HLSystemdWord -Text "a`nExecStart=/tmp/x" } } | Should -Throw '*line break*'
    }
    It 'doubles an apostrophe in the module path, so the path stays one piece of text' {
        $words = @(InModuleScope HaltLaunch { $script:ModuleRoot = '/home/o''brien/HaltLaunch'; try { Get-HLUserTaskCommandWord -Command Start-HLWatcher } finally { $script:ModuleRoot = Split-Path -Parent (Get-Module HaltLaunch).Path } })
        $words[-1] | Should -BeLike "Import-Module '*o''brien*HaltLaunch.psd1'; Start-HLWatcher"
    }
}

Describe 'What the tasks are on macOS' {
    BeforeEach { Use-TestSystem 'MacOS' -Shell '/usr/local/bin/pwsh' }

    It 'is two launchd agents with the arguments as a list' {
        $items = @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })
        @($items.Unit) | Should -Be @('com.haltlaunch.watcher', 'com.haltlaunch.weekly-review')
        $items[0].Path | Should -Be "$($script:Folder)/com.haltlaunch.watcher.plist"
        $xml = ConvertTo-TestXml $items[0].Text
        @($xml.DocumentElement.dict.array.string) | Should -Be @('/usr/local/bin/pwsh', '-NoProfile', '-NonInteractive', '-Command', "Import-Module '$($script:ModuleFile)'; Start-HLWatcher")
        $items[0].Text | Should -Match '<key>RunAtLoad</key>\s*<true/>'
    }
    It 'runs the weekly review on Sundays at 10:00 and not at sign-in' {
        $review = @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })[1]
        $review.Text | Should -Match '<key>Weekday</key>\s*<integer>0</integer>\s*<key>Hour</key>\s*<integer>10</integer>\s*<key>Minute</key>\s*<integer>0</integer>'
        $review.Text | Should -Not -Match 'RunAtLoad'
        @((ConvertTo-TestXml $review.Text).DocumentElement.dict.array.string)[-1] | Should -BeLike '*; Invoke-HLWeeklyReview'
    }
    It 'keeps angle brackets and an ampersand in a path as text' {
        InModuleScope HaltLaunch { ConvertTo-HLXmlText -Text 'a<b>&c' } | Should -BeExactly 'a&lt;b&gt;&amp;c'
        { InModuleScope HaltLaunch { ConvertTo-HLXmlText -Text "a`nb" } } | Should -Throw
    }
}

Describe 'Registering and removing on Linux' {
    BeforeEach { Use-TestSystem 'Linux' }

    It 'writes the three files exactly, then asks systemd to read them and switch two on' {
        $said = @(InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false })
        foreach ($item in @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })) {
            [IO.File]::ReadAllText($item.Path) | Should -BeExactly $item.Text
        }
        @($script:Calls | Where-Object { $_ -like 'systemctl*' }) | Should -Be @(
            'systemctl --user show-environment'
            'systemctl --user daemon-reload'
            'systemctl --user enable --now haltlaunch-watcher.service haltlaunch-weekly-review.timer'
        )
        @($script:Calls | Where-Object { $_ -like 'chmod 644 *' }).Count | Should -Be 3
        ($said -join "`n") | Should -Match 'Switched on haltlaunch-weekly-review\.timer'
        @(InModuleScope HaltLaunch { Get-HLUserTaskState } | Where-Object State -ne 'in place').Count | Should -Be 0
        InModuleScope HaltLaunch { Get-HLHaltLaunchTaskCount } | Should -Be 3
    }
    It 'only ever talks to your own systemd (--user), never the computer''s' {
        $null = InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false }
        $null = InModuleScope HaltLaunch { Unregister-HLUserTask -Confirm:$false }
        foreach ($call in @($script:Calls | Where-Object { $_ -like 'systemctl*' })) { $call | Should -BeLike 'systemctl --user *' }
    }
    It 'writes nothing with -WhatIf' {
        $null = InModuleScope HaltLaunch { Register-HLUserTask -WhatIf }
        Test-Path -LiteralPath $script:Folder | Should -BeFalse
    }
    It 'says "not available here", and writes nothing, when systemd is not running for the account' {
        $script:Fail = 'systemctl --user show-environment'
        { InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false } } | Should -Throw 'Background tasks are not available here*does not fall back to cron*'
        Test-Path -LiteralPath $script:Folder | Should -BeFalse
    }
    It 'says "not available here" when this computer has no systemctl at all' {
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false } -ParameterFilter { $Name -eq 'systemctl' }
        { InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false } } | Should -Throw 'Background tasks are not available here*'
        $script:Calls.Count | Should -Be 0
    }
    It 'stops and says so when systemd will not switch the tasks on' {
        $script:Fail = 'systemctl --user enable *'
        { InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false } } | Should -Throw '*did not switch them on*'
    }
    It 'sees a file that was changed afterwards, and one that is gone' {
        $null = InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false }
        $items = @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })
        Add-Content -LiteralPath $items[0].Path -Value 'ExecStartPre=/tmp/x'
        Remove-Item -LiteralPath $items[2].Path
        @(InModuleScope HaltLaunch { Get-HLUserTaskState } | ForEach-Object State) | Should -Be @('changed', 'in place', 'missing')
    }
    It 'switches them off, deletes the files, and leaves anything else in the folder alone' {
        $null = InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false }
        $other = Join-Path $script:Folder 'someone-elses.service'
        Set-Content -LiteralPath $other -Value 'x'
        $script:Calls.Clear()
        $said = @(InModuleScope HaltLaunch { Unregister-HLUserTask -Confirm:$false })
        $script:Calls[0] | Should -Be 'systemctl --user disable --now haltlaunch-watcher.service haltlaunch-weekly-review.timer'
        $script:Calls[-1] | Should -Be 'systemctl --user daemon-reload'
        @(Get-ChildItem -LiteralPath $script:Folder | ForEach-Object Name) | Should -Be @('someone-elses.service')
        @($said | Where-Object { $_ -like 'Removed *' }).Count | Should -Be 3
        InModuleScope HaltLaunch { Get-HLHaltLaunchTaskCount } | Should -Be 0
    }
    It 'still deletes the files when systemd does not answer, and says so' {
        $null = InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'Program not found: systemctl' } -ParameterFilter { $FilePath -eq 'systemctl' }
        $said = @(InModuleScope HaltLaunch { Unregister-HLUserTask -Confirm:$false })
        $said[0] | Should -BeLike 'The background tasks could not be switched off*'
        @(Get-ChildItem -LiteralPath $script:Folder).Count | Should -Be 0
    }
    It 'says "not there" when asked to remove what was never set up' {
        $said = @(InModuleScope HaltLaunch { Unregister-HLUserTask -Confirm:$false })
        @($said | Where-Object { $_ -like 'Not there*' }).Count | Should -Be 3
    }
}

Describe 'Registering and removing on macOS' {
    BeforeEach { Use-TestSystem 'MacOS' }

    It 'writes the two files and loads each into your own sign-in session' {
        $null = InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false }
        $items = @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition })
        foreach ($item in $items) { [IO.File]::ReadAllText($item.Path) | Should -BeExactly $item.Text }
        @($script:Calls | Where-Object { $_ -like 'launchctl*' }) | Should -Be @(
            'launchctl bootout gui/501/com.haltlaunch.watcher'
            "launchctl bootstrap gui/501 $($items[0].Path)"
            'launchctl bootout gui/501/com.haltlaunch.weekly-review'
            "launchctl bootstrap gui/501 $($items[1].Path)"
        )
    }
    It 'stops and says so when launchd does not take a task' {
        $script:Fail = 'launchctl bootstrap *'
        { InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false } } | Should -Throw '*launchd did not take com.haltlaunch.watcher*'
    }
    It 'unloads both and deletes the files' {
        $null = InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false }
        $script:Calls.Clear()
        $null = InModuleScope HaltLaunch { Unregister-HLUserTask -Confirm:$false }
        @($script:Calls | Where-Object { $_ -like 'launchctl*' }) | Should -Be @('launchctl bootout gui/501/com.haltlaunch.watcher', 'launchctl bootout gui/501/com.haltlaunch.weekly-review')
        @(Get-ChildItem -LiteralPath $script:Folder).Count | Should -Be 0
    }
}

Describe 'Windows keeps its own script' {
    It 'has no user-level task files, and points to the administrator script' {
        Mock -ModuleName HaltLaunch Get-HLPlatform { 'Windows' }
        @(InModuleScope HaltLaunch { Get-HLUserTaskDefinition }).Count | Should -Be 0
        { InModuleScope HaltLaunch { Register-HLUserTask -Confirm:$false } } | Should -Throw '*Register-HaltLaunchTasks.ps1*'
        { InModuleScope HaltLaunch { Unregister-HLUserTask -Confirm:$false } } | Should -Throw '*Register-HaltLaunchTasks.ps1 -Unregister*'
    }
}

Describe 'Where the files go' {
    It 'is ~/.config/systemd/user on Linux and ~/Library/LaunchAgents on macOS' {
        Mock -ModuleName HaltLaunch Get-HLEnvironmentValue { if ($Name -eq 'HOME') { '/home/someone' } }
        Mock -ModuleName HaltLaunch Get-HLPlatform { 'Linux' }
        InModuleScope HaltLaunch { Get-HLUserTaskFolder } | Should -Be '/home/someone/.config/systemd/user'
        Mock -ModuleName HaltLaunch Get-HLPlatform { 'MacOS' }
        InModuleScope HaltLaunch { Get-HLUserTaskFolder } | Should -Be '/home/someone/Library/LaunchAgents'
    }
}

Describe 'A desktop notice on Linux and macOS' {
    BeforeEach {
        $script:Notice = New-Object System.Collections.Generic.List[object]
        Mock -ModuleName HaltLaunch Get-HLSetting { $true } -ParameterFilter { $Name -eq 'DesktopNotices' }
        Mock -ModuleName HaltLaunch Write-HLAutomationLog { }
        Mock -ModuleName HaltLaunch Invoke-HLNative { $script:Notice.Add([pscustomobject]@{ File = $FilePath; Arguments = @($ArgumentList) }); Get-Native } -ParameterFilter { $FilePath -in 'notify-send', 'osascript' }
    }

    It 'uses the desktop''s own notice program on Linux, with the words after "--"' {
        Mock -ModuleName HaltLaunch Get-HLPlatform { 'Linux' }
        InModuleScope HaltLaunch { Show-HLDesktopNotice -Title '--icon=x Red finding' -Text 'A download was flagged' }
        $script:Notice[0].File | Should -Be 'notify-send'
        @($script:Notice[0].Arguments) | Should -Be @('--app-name=HaltLaunch', '--urgency=critical', '--', '--icon=x Red finding', 'A download was flagged')
    }
    It 'hands the words to macOS as arguments, never as part of the script' {
        Mock -ModuleName HaltLaunch Get-HLPlatform { 'MacOS' }
        InModuleScope HaltLaunch { Show-HLDesktopNotice -Title 'x" & do shell script "y' -Text 'body' }
        $script:Notice[0].File | Should -Be 'osascript'
        $words = @($script:Notice[0].Arguments)
        $split = [array]::IndexOf($words, '--')
        ($words[0..($split - 1)] -join ' ') | Should -Not -Match 'do shell script'
        @($words[($split + 1)..($words.Count - 1)]) | Should -Be @('x" & do shell script "y', 'body')
    }
    It 'only writes a log line when the notice program is not there' {
        Mock -ModuleName HaltLaunch Get-HLPlatform { 'Linux' }
        Mock -ModuleName HaltLaunch Invoke-HLNative { throw 'Program not found: notify-send' } -ParameterFilter { $FilePath -eq 'notify-send' }
        { InModuleScope HaltLaunch { Show-HLDesktopNotice -Title 'T' -Text 'B' } } | Should -Not -Throw
        Should -Invoke -ModuleName HaltLaunch Write-HLAutomationLog -Times 1 -Exactly -Scope It -ParameterFilter { $Message -like 'Desktop notice could not be shown*' }
    }
}

Describe 'setup/Register-HaltLaunchUserTasks.ps1' {
    It 'parses, asks for no administrator, and starts nothing elevated' {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:ScriptPath, [ref]$tokens, [ref]$errors)
        @($errors).Count | Should -Be 0
        $text = Get-Content -LiteralPath $script:ScriptPath -Raw
        $text | Should -Not -Match '#Requires -RunAsAdministrator'
        @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -in @('Start-Process', 'Invoke-Expression', 'iex', 'sudo', 'pkexec') }, $true)).Count | Should -Be 0
        $text | Should -Match 'What it gives up:'
        $text | Should -Match 'ConfirmImpact = ''High'''
    }
    It 'shows the state and changes nothing with -Status' -Skip:(-not [bool](Get-Variable IsLinux -ValueOnly -ErrorAction Ignore)) {
        $out = & (Get-Process -Id $PID).Path -NoProfile -File $script:ScriptPath -Status 2>&1 | Out-String
        $out | Should -Match 'Watcher\s+missing\s+.*haltlaunch-watcher\.service'
        $out | Should -Match 'Weekly Review\s+missing\s+.*haltlaunch-weekly-review\.timer'
    }
    # On a Mac only the read-only -Status is run: without it the script would write real launch agents.
    It 'on macOS shows the two launch agents and changes nothing with -Status' -Skip:(-not [bool](Get-Variable IsMacOS -ValueOnly -ErrorAction Ignore)) {
        $out = & (Get-Process -Id $PID).Path -NoProfile -File $script:ScriptPath -Status 2>&1 | Out-String
        $out | Should -Match 'Watcher\s+\S+\s+.*com\.haltlaunch\.watcher\.plist'
        $out | Should -Match 'Weekly Review\s+\S+\s+.*com\.haltlaunch\.weekly-review\.plist'
    }
    It 'says "not available here" and changes nothing where systemd is not running' -Skip:((-not [bool](Get-Variable IsLinux -ValueOnly -ErrorAction Ignore)) -or [bool](Get-Command systemctl -ErrorAction SilentlyContinue)) {
        $out = & (Get-Process -Id $PID).Path -NoProfile -File $script:ScriptPath -Confirm:$false 2>&1 | Out-String
        $out | Should -Match 'Background tasks are not available here'
        $out | Should -Match 'Nothing was changed\.'
    }
}
