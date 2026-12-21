BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:AppFolder = (Resolve-Path (Join-Path $PSScriptRoot '..\app')).Path

    # Every piece of text an element tree shows, wherever it sits.
    function Get-ShownText {
        param($Root)
        $found = New-Object System.Collections.Generic.List[string]
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($Root)
        while ($queue.Count -gt 0) {
            $item = $queue.Dequeue()
            if ($item -is [System.Windows.Controls.TextBlock] -or $item -is [System.Windows.Controls.TextBox]) { $found.Add($item.Text) }
            if ($item -is [System.Windows.DependencyObject]) {
                foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) }
            }
        }
        $found.ToArray()
    }
}

Describe 'The views' {
    It 'loads <_>' -ForEach @(Get-ChildItem (Join-Path $PSScriptRoot '..\app\Views') -Filter '*.xaml' | Where-Object Name -ne 'Theme.xaml' | ForEach-Object BaseName) {
        InModuleScope HaltLaunchApp -Parameters @{ Name = $_ } { Import-HLAXaml -Name $Name } | Should -Not -BeNullOrEmpty
    }

    It 'gives the main window the controls the code looks up' {
        InModuleScope HaltLaunchApp {
            $window = Import-HLAXaml -Name 'MainWindow'
            foreach ($name in 'NavList', 'ContentHost', 'RunOnCombo', 'StatusText', 'LogBox', 'StopButton') {
                Get-HLAControl -Root $window -Name $name | Should -Not -BeNullOrEmpty
            }
            { Get-HLAControl -Root $window -Name 'NoSuchControl' } | Should -Throw '*NoSuchControl*'
        }
    }
}

Describe 'A task form' {
    It 'has a control for every field of every task, and reads them back' {
        InModuleScope HaltLaunchApp {
            foreach ($task in Get-HLATaskCatalog) {
                $form = New-HLATaskForm -Task $task
                foreach ($in in $task.Inputs) { $form.Tag.Controls.ContainsKey($in.Name) | Should -BeTrue -Because "$($task.Id) $($in.Name)" }
                $values = Read-HLATaskForm -Form $form -Task $task
                foreach ($in in $task.Inputs) { $values.ContainsKey($in.Name) | Should -BeTrue }
            }
        }
    }

    It 'reads typed text back exactly' {
        InModuleScope HaltLaunchApp {
            $task = Get-HLATaskCatalog | Where-Object Id -eq 'check-repo'
            $form = New-HLATaskForm -Task $task
            $form.Tag.Controls['Url'].Text = "it's; `$(calc) & <x>"
            (Read-HLATaskForm -Form $form -Task $task).Url | Should -Be "it's; `$(calc) & <x>"
        }
    }
}

Describe 'Fields that depend on a choice' {
    It 'shows the virtual environment folder only when Install is ticked' {
        InModuleScope HaltLaunchApp {
            $task = Get-HLATaskCatalog | Where-Object Id -eq 'check-pip'
            $form = New-HLATaskForm -Task $task
            $form.Tag.Rows['Venv'].Visibility | Should -Be 'Collapsed'
            $form.Tag.Controls['Install'].IsChecked = $true
            $form.Tag.Rows['Venv'].Visibility | Should -Be 'Visible'
            $form.Tag.Controls['Install'].IsChecked = $false
            $form.Tag.Rows['Venv'].Visibility | Should -Be 'Collapsed'
        }
    }

    It 'shows the model name or the model file field, following the choice' {
        InModuleScope HaltLaunchApp {
            $task = Get-HLATaskCatalog | Where-Object Id -eq 'check-model'
            $form = New-HLATaskForm -Task $task
            $form.Tag.Rows['Name'].Visibility | Should -Be 'Visible'
            $form.Tag.Rows['Path'].Visibility | Should -Be 'Collapsed'
            $form.Tag.Controls['Mode'].SelectedValue = 'Path'
            $form.Tag.Rows['Name'].Visibility | Should -Be 'Collapsed'
            $form.Tag.Rows['Path'].Visibility | Should -Be 'Visible'
            $form.Tag.Controls['Mode'].SelectedValue = 'All'
            $form.Tag.Rows['Name'].Visibility | Should -Be 'Collapsed'
            $form.Tag.Rows['Path'].Visibility | Should -Be 'Collapsed'
        }
    }

    It 'offers the models on this PC for the model name, and still takes typed text' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLAOllamaModelName { 'llama3:latest', 'phi4:14b' }
            $task = Get-HLATaskCatalog | Where-Object Id -eq 'check-model'
            $form = New-HLATaskForm -Task $task
            $box = $form.Tag.Controls['Name']
            $box | Should -BeOfType [System.Windows.Controls.ComboBox]
            $box.IsEditable | Should -BeTrue
            @($box.Items) | Should -Be @('llama3:latest', 'phi4:14b')
            $box.Text = 'typed-by-hand'
            (Read-HLATaskForm -Form $form -Task $task).Name | Should -Be 'typed-by-hand'
        }
    }
}

Describe 'Accept buttons in the result view' {
    BeforeAll {
        function Get-AcceptButton {
            param([string]$TaskId)
            InModuleScope HaltLaunchApp -Parameters @{ TaskId = $TaskId } {
                $task = Get-HLATaskCatalog | Where-Object Id -eq $TaskId
                $view = Import-HLAXaml -Name 'ResultView'
                $result = [pscustomobject]@{
                    Verdict = 'Caution'; Summary = 's'; JsonPath = ''; TextPath = ''
                    Findings = @(
                        [pscustomobject]@{ Id = 'some-id'; Severity = 'Amber'; Title = 'amber with id'; Detail = ''; Advice = ''; Source = '' }
                        [pscustomobject]@{ Id = ''; Severity = 'Amber'; Title = 'amber without id'; Detail = ''; Advice = ''; Source = '' }
                        [pscustomobject]@{ Id = 'red-id'; Severity = 'Red'; Title = 'red'; Detail = ''; Advice = ''; Source = '' }
                        [pscustomobject]@{ Id = 'old-id'; Severity = 'Accepted'; Title = 'accepted'; Detail = ''; Advice = ''; Source = ''; AcceptedOn = '2026-12-01'; AcceptedReason = 'r' }
                    )
                }
                Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Result = $result; Error = '' }) -Task $task
                $panel = Get-HLAControl -Root $view -Name 'FindingsPanel'
                foreach ($row in $panel.Children) {
                    foreach ($child in $row.Tag.Panel.Children) {
                        if ($child -is [System.Windows.Controls.Button]) { '{0}|{1}' -f $row.Tag.Finding.Title, $child.Content }
                    }
                }
            }
        }
    }

    It 'offers Accept for an amber finding with an id and Stop accepting for an accepted one, on an audit' {
        $buttons = @(Get-AcceptButton 'lockdown-audit')
        $buttons | Should -Contain 'amber with id|Accept this finding...'
        $buttons | Should -Contain 'accepted|Stop accepting'
        $buttons.Count | Should -Be 2
    }

    It 'offers nothing on a task that cannot accept' {
        @(Get-AcceptButton 'check-repo').Count | Should -Be 0
    }
}

Describe 'The Incomplete look and NOT CHECKED rows' {
    BeforeAll {
        # Shows results and returns the verdict word, the tags of the rows and every shown text.
        function Show-Result {
            param([object[]]$Result, [string]$TaskId = '', [bool]$Remote = $false)
            InModuleScope HaltLaunchApp -Parameters @{ Result = $Result; TaskId = $TaskId; Remote = $Remote } {
                Initialize-HLAApplication
                $task = if ($TaskId) { Get-HLATaskCatalog | Where-Object Id -eq $TaskId } else { $null }
                $view = Import-HLAXaml -Name 'ResultView'
                Set-HLAResultView -View $view -Task $task -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Remote = $Remote; Result = $Result; Error = '' })
                $panel = Get-HLAControl -Root $view -Name 'FindingsPanel'
                $buttons = 0
                $tags = @(foreach ($row in $panel.Children) {
                        $row.Tag.Panel.Children[0].Text
                        foreach ($child in $row.Tag.Panel.Children) { if ($child -is [System.Windows.Controls.Button]) { $buttons++ } }
                    })
                [pscustomobject]@{ Word = (Get-HLAControl -Root $view -Name 'VerdictWord').Text; Tags = $tags; Buttons = $buttons; View = $view }
            }
        }
        function Get-TestResult {
            param([string]$Verdict, [object[]]$Findings = @())
            [pscustomobject]@{ Verdict = $Verdict; Summary = 's'; JsonPath = ''; TextPath = ''; Findings = $Findings }
        }
        function Get-TestFinding {
            param([string]$Severity, [string]$Title = 't', [string]$Id = 'some-id')
            [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = $Title; Detail = ''; Advice = ''; Source = '' }
        }
    }

    It 'gives Incomplete and Gap the same look, with two new brushes that exist in the theme' {
        $looks = InModuleScope HaltLaunchApp {
            Initialize-HLAApplication
            foreach ($name in 'Incomplete', 'Gap') {
                $look = Get-HLAVerdictLook -Name $name
                [pscustomobject]@{ Word = $look.Word; Strong = $look.Strong; Soft = $look.Soft; StrongOk = ($null -ne (Get-HLABrush -Name $look.Strong)); SoftOk = ($null -ne (Get-HLABrush -Name $look.Soft)) }
            }
        }
        foreach ($look in $looks) {
            $look.Word | Should -Be 'INCOMPLETE'
            $look.Strong | Should -Be 'IncompleteBrush'
            $look.Soft | Should -Be 'IncompleteSoft'
            $look.StrongOk | Should -BeTrue
            $look.SoftOk | Should -BeTrue
        }
    }

    It 'keeps the look of Go, Caution and Stop' {
        $looks = InModuleScope HaltLaunchApp {
            foreach ($name in 'Go', 'Caution', 'Stop', 'Green', 'Amber', 'Red') { "$name|$((Get-HLAVerdictLook -Name $name) | ForEach-Object { "$($_.Word)/$($_.Strong)/$($_.Soft)" })" }
        }
        $looks | Should -Contain 'Go|GO/GoBrush/GoSoft'
        $looks | Should -Contain 'Caution|CAUTION/CautionBrush/CautionSoft'
        $looks | Should -Contain 'Stop|STOP/StopBrush/StopSoft'
        $looks | Should -Contain 'Green|GO/GoBrush/GoSoft'
        $looks | Should -Contain 'Amber|CAUTION/CautionBrush/CautionSoft'
        $looks | Should -Contain 'Red|STOP/StopBrush/StopSoft'
    }

    It 'reaches 4.5:1 contrast for the strong brush on the soft one and for white on the strong one' {
        $ratios = InModuleScope HaltLaunchApp {
            Initialize-HLAApplication
            function Get-L { param($c) $v = foreach ($x in $c.R, $c.G, $c.B) { $x = $x / 255.0; if ($x -le 0.03928) { $x / 12.92 } else { [math]::Pow(($x + 0.055) / 1.055, 2.4) } }; 0.2126 * $v[0] + 0.7152 * $v[1] + 0.0722 * $v[2] }
            function Get-Ratio { param($a, $b) $la = Get-L $a; $lb = Get-L $b; ([math]::Max($la, $lb) + 0.05) / ([math]::Min($la, $lb) + 0.05) }
            $strong = (Get-HLABrush -Name 'IncompleteBrush').Color
            $soft = (Get-HLABrush -Name 'IncompleteSoft').Color
            $white = [System.Windows.Media.Colors]::White
            [pscustomobject]@{ OnSoft = (Get-Ratio $strong $soft); White = (Get-Ratio $white $strong); Strong = [string]$strong }
        }
        $ratios.OnSoft | Should -BeGreaterOrEqual 4.5
        $ratios.White | Should -BeGreaterOrEqual 4.5
        $ratios.Strong | Should -Not -BeIn @('#FF4F5B6C', '#FF2563A8', '#FF1B7A4B', '#FFA85F00', '#FFB3261E')
    }

    It 'tags a Gap finding NOT CHECKED and gives it no button, even on a task that allows Accept' {
        $r = Show-Result -TaskId 'lockdown-audit' -Result (Get-TestResult 'Incomplete' @((Get-TestFinding 'Gap' 'could not check'), (Get-TestFinding 'Amber' 'amber with id')))
        $r.Tags | Should -Contain 'NOT CHECKED'
        $r.Buttons | Should -Be 1
    }

    It 'returns no action for a Gap finding' {
        $action = InModuleScope HaltLaunchApp {
            $task = Get-HLATaskCatalog | Where-Object Id -eq 'lockdown-audit'
            Get-HLAFindingAction -Task $task -Finding ([pscustomobject]@{ Id = 'some-id'; Severity = 'Gap'; Title = 't' })
        }
        $action | Should -Be ''
    }

    It 'shows the worst of several verdicts' {
        (Show-Result -Result @((Get-TestResult 'Caution'), (Get-TestResult 'Incomplete'))).Word | Should -Be 'INCOMPLETE'
        (Show-Result -Result @((Get-TestResult 'Incomplete'), (Get-TestResult 'Stop'))).Word | Should -Be 'STOP'
        (Show-Result -Result @((Get-TestResult 'Stop'), (Get-TestResult 'Incomplete'))).Word | Should -Be 'STOP'
        (Show-Result -Result @((Get-TestResult 'Go'), (Get-TestResult 'Incomplete'))).Word | Should -Be 'INCOMPLETE'
        (Show-Result -Result @((Get-TestResult 'Go'), (Get-TestResult 'Caution'))).Word | Should -Be 'CAUTION'
        (Show-Result -Result @((Get-TestResult 'Go'))).Word | Should -Be 'GO'
        (Show-Result -Result @((Get-TestResult 'Banana'))).Word | Should -Be 'CAUTION'
    }

    It 'shows INCOMPLETE for bare findings with one Gap and one Amber, and counts not checked' {
        $r = Show-Result -Result @((Get-TestFinding 'Gap' 'g'), (Get-TestFinding 'Amber' 'a'))
        $r.Word | Should -Be 'INCOMPLETE'
        (Get-ShownText $r.View) -join "`n" | Should -Match '1 not checked'
    }

    It 'keeps bare findings as before without a Gap' {
        (Show-Result -Result @((Get-TestFinding 'Amber' 'a'))).Word | Should -Be 'CAUTION'
        (Show-Result -Result @((Get-TestFinding 'Red' 'a'), (Get-TestFinding 'Gap' 'g'))).Word | Should -Be 'STOP'
        (Show-Result -Result @((Get-TestFinding 'Green' 'a'))).Word | Should -Be 'GO'
    }

    It 'lists findings in the order Red, Gap, Amber, Accepted, Info, Green' {
        $r = Show-Result -Result (Get-TestResult 'Stop' @((Get-TestFinding 'Green'), (Get-TestFinding 'Info'), (Get-TestFinding 'Amber'), (Get-TestFinding 'Gap'), (Get-TestFinding 'Red')))
        $r.Tags | Should -Be @('RED', 'NOT CHECKED', 'AMBER', 'INFO', 'OK')
    }

    It 'cleans the text of a finding from a VM and shows a marker for a direction override' {
        $nasty = 'a' + [char]0x202E + 'b'
        $finding = [pscustomobject]@{ Id = 'x'; Severity = 'Amber'; Title = $nasty; Detail = "d$([char]0x1B)[31m"; Advice = "do$([char]0x200B)it"; Source = '' }
        $r = Show-Result -Remote $true -Result (Get-TestResult 'Caution' @($finding))
        $text = Get-ShownText $r.View
        $text | Should -Contain 'a<U+202E>b'
        $text | Should -Contain 'd<U+001B>[31m'
        $text | Should -Contain 'What to do: do<U+200B>it'
    }

    It 'cleans Summary, Verdict and the accepted note of a result from a VM, and shows an unknown verdict as CAUTION' {
        $bidi = [string][char]0x202E
        $accepted = [pscustomobject]@{ Id = 'x'; Severity = 'Accepted'; Title = 't'; Detail = ''; Advice = ''; Source = ''; AcceptedOn = "2026${bidi}"; AcceptedReason = "why$([char]0x1B)" }
        $result = [pscustomobject]@{ Verdict = "Odd${bidi}"; Summary = "sum${bidi}mary"; Target = "tg${bidi}"; JsonPath = ''; TextPath = ''; Findings = @($accepted) }
        $r = Show-Result -Remote $true -Result $result
        $r.Word | Should -Be 'CAUTION'
        $text = Get-ShownText $r.View
        ($text -join "`n") | Should -Match ([regex]::Escape('sum<U+202E>mary'))
        ($text -join "`n") | Should -Match ([regex]::Escape('Accepted 2026<U+202E>: why<U+001B>'))
        ($text -join "`n") | Should -Not -Match ([regex]::Escape($bidi))
    }

    It 'cleans Error and every Log line of a task that ran in a VM' {
        $esc = [string][char]0x1B
        $shown = InModuleScope HaltLaunchApp -Parameters @{ Esc = $esc } {
            Initialize-HLAApplication
            $view = Import-HLAXaml -Name 'ResultView'
            Set-HLAResultView -View $view -Log @("log${Esc}[31m one", "two${Esc}") -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $false; Stopped = $false; Remote = $true; Result = $null; Error = "boom${Esc}[0m" })
            $view
        }
        $joined = (Get-ShownText $shown) -join "`n"
        $joined | Should -Match ([regex]::Escape('boom<U+001B>[0m'))
        $joined | Should -Match ([regex]::Escape('log<U+001B>[31m one'))
        $joined | Should -Not -Match ([regex]::Escape($esc))
    }

    It 'cleans the log of a remote result that has no verdict' {
        $esc = [string][char]0x1B
        $shown = InModuleScope HaltLaunchApp -Parameters @{ Esc = $esc } {
            Initialize-HLAApplication
            $view = Import-HLAXaml -Name 'ResultView'
            Set-HLAResultView -View $view -Log @("done${Esc}") -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Remote = $true; Result = $null; Error = '' })
            $view
        }
        ((Get-ShownText $shown) -join "`n") | Should -Match ([regex]::Escape('done<U+001B>'))
    }

    It 'cleans a local result too: its summary and finding text show markers' {
        $esc = [string][char]0x1B
        $bidi = [string][char]0x202E
        $finding = [pscustomobject]@{ Id = 'x'; Severity = 'Amber'; Title = "Accepted earlier: t${bidi}x"; Detail = "d${esc}"; Advice = "a${bidi}"; Source = '' }
        $result = [pscustomobject]@{ Verdict = 'Caution'; Summary = "sum${bidi}"; JsonPath = ''; TextPath = ''; Findings = @($finding) }
        $r = Show-Result -Remote $false -Result $result
        $text = Get-ShownText $r.View
        $text | Should -Contain 'sum<U+202E>'
        $text | Should -Contain 'Accepted earlier: t<U+202E>x'
        $text | Should -Contain 'd<U+001B>'
        $text | Should -Contain 'What to do: a<U+202E>'
        ($text -join "`n").Contains($bidi) | Should -BeFalse
        ($text -join "`n").Contains($esc) | Should -BeFalse
    }

    It 'leaves the error and log of a local task that could not run as they are' {
        $esc = [string][char]0x1B
        $shown = InModuleScope HaltLaunchApp -Parameters @{ Esc = $esc } {
            Initialize-HLAApplication
            $view = Import-HLAXaml -Name 'ResultView'
            Set-HLAResultView -View $view -Log @("log${Esc}") -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $false; Stopped = $false; Remote = $false; Result = $null; Error = "err${Esc}" })
            $view
        }
        $text = Get-ShownText $shown
        $text | Should -Contain "err${esc}"
        $text | Should -Contain "log${esc}"
    }

    It 'shows a VM result with only today''s values as before' {
        $r = Show-Result -Remote $true -Result (Get-TestResult 'Caution' @((Get-TestFinding 'Amber' 'plain title')))
        $r.Word | Should -Be 'CAUTION'
        $r.Tags | Should -Be @('AMBER')
        Get-ShownText $r.View | Should -Contain 'plain title'
    }
}

Describe 'The result view' {
    It 'shows the verdict word, the summary and every finding as plain text' {
        $shown = InModuleScope HaltLaunchApp {
            $view = Import-HLAXaml -Name 'ResultView'
            $result = [pscustomobject]@{
                Verdict  = 'Stop'
                Summary  = 'STOP: 1 red finding(s).'
                JsonPath = ''
                TextPath = ''
                Findings = @(
                    [pscustomobject]@{ Id = ''; Severity = 'Red'; Title = '<Button Content="x"/> {Binding Path}'; Detail = 'detail & more'; Advice = 'do this'; Source = 's' }
                    [pscustomobject]@{ Id = ''; Severity = 'Green'; Title = 'fine'; Detail = ''; Advice = ''; Source = 's' }
                )
            }
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Result = $result; Error = '' }) -Log @()
            $view
        }
        $text = Get-ShownText $shown
        $text | Should -Contain 'STOP'
        $text | Should -Contain 'STOP: 1 red finding(s).'
        $text | Should -Contain '<Button Content="x"/> {Binding Path}'
        $text | Should -Contain 'detail & more'
        $text | Should -Contain 'What to do: do this'
        $text | Should -Contain 'fine'
    }

    It 'shows a task that failed as COULD NOT RUN with the reason, never as a verdict' {
        $shown = InModuleScope HaltLaunchApp {
            $view = Import-HLAXaml -Name 'ResultView'
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $false; Stopped = $false; Result = $null; Error = 'it broke' }) -Log @('line one')
            $view
        }
        $text = Get-ShownText $shown
        $text | Should -Contain 'COULD NOT RUN'
        $text | Should -Contain 'it broke'
        $text | Should -Not -Contain 'GO'
    }

    It 'shows a finished task that gives no verdict as DONE with what it printed' {
        $shown = InModuleScope HaltLaunchApp {
            $view = Import-HLAXaml -Name 'ResultView'
            Set-HLAResultView -View $view -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Result = $null; Error = '' }) -Log @('line one', 'line two')
            $view
        }
        $text = Get-ShownText $shown
        $text | Should -Contain 'DONE'
        ($text -join "`n") | Should -Match 'line one\r?\nline two'
    }
}

Describe 'Test-HLAReportPath' {
    It 'accepts only existing report files under the SecurityReviews folders' {
        InModuleScope HaltLaunchApp -Parameters @{ Drive = $TestDrive } {
            $root = Join-Path $Drive 'Documents\SecurityReviews\2026-12-14'
            $other = Join-Path $Drive 'Documents\Elsewhere'
            $vm = Join-Path $Drive 'Documents\SecurityReviews_Dev\2026-12-14'
            $null = New-Item -ItemType Directory -Path $root, $other, $vm -Force
            foreach ($f in "$root\a.txt", "$root\a.exe", "$other\a.txt", "$vm\a.txt") { Set-Content -LiteralPath $f -Value 'x' }
            $base = Join-Path $Drive 'Documents\SecurityReviews'
            Test-HLAReportPath -Path "$root\a.txt" -ReportRoot $base | Should -BeTrue
            Test-HLAReportPath -Path "$vm\a.txt" -ReportRoot $base | Should -BeTrue
            Test-HLAReportPath -Path "$root\a.exe" -ReportRoot $base | Should -BeFalse
            Test-HLAReportPath -Path "$other\a.txt" -ReportRoot $base | Should -BeFalse
            Test-HLAReportPath -Path "$root\..\..\Elsewhere\a.txt" -ReportRoot $base | Should -BeFalse
            Test-HLAReportPath -Path "$root\missing.txt" -ReportRoot $base | Should -BeFalse
            Test-HLAReportPath -Path '' -ReportRoot $base | Should -BeFalse
        }
    }
}

Describe 'Starting the app' {
    It 'opens the window, visits every screen and closes (-SelfTest)' {
        $entry = Join-Path $script:AppFolder 'Start-HaltLaunchApp.ps1'
        $out = & powershell.exe -NoProfile -File $entry -SelfTest 2>&1
        $LASTEXITCODE | Should -Be 0 -Because ($out -join "`n")
        ($out -join "`n") | Should -Match 'SELFTEST OK screens=9'
    }

    It 'never asks for elevation or a looser execution policy anywhere in the app' {
        $text = Get-ChildItem $script:AppFolder -Recurse -Include *.ps1, *.psm1, *.psd1, *.xaml | Get-Content -Raw
        ($text -join "`n") | Should -Not -Match '(?i)-Verb\s+RunAs|ExecutionPolicy\s+Bypass|Invoke-Expression|\biex\b'
    }
}


Describe 'The typed question' {
    # Nothing here shows a window or waits for a person: the dialog is built, not shown, and the
    # buttons are clicked by code.
    It 'shows the question, what is given up and the exact phrase, with a text box' {
        InModuleScope HaltLaunchApp {
            $dialog = New-HLATypedDialog -Question 'Declare this a sandbox?' -GivesUp 'A yes can put harm on this PC.' -Phrase 'this is a sandbox'
            (Get-HLAControl -Root $dialog -Name 'QuestionText').Text | Should -Be 'Declare this a sandbox?'
            (Get-HLAControl -Root $dialog -Name 'GivesUpText').Text | Should -Be 'A yes can put harm on this PC.'
            (Get-HLAControl -Root $dialog -Name 'PhraseText').Text | Should -Be 'this is a sandbox'
            (Get-HLAControl -Root $dialog -Name 'TypedBox') | Should -BeOfType [System.Windows.Controls.TextBox]
            $dialog.Tag | Should -Be ''
        }
    }

    It 'returns the typed text when the phrase is typed (case and spaces do not matter)' {
        InModuleScope HaltLaunchApp {
            $dialog = New-HLATypedDialog -Question 'Q' -GivesUp 'G' -Phrase 'this is a sandbox'
            $dialog.FindName('TypedBox').Text = '  This Is A Sandbox '
            $button = $dialog.FindName('OkButton')
            $button.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
            $dialog.Tag | Should -Be '  This Is A Sandbox '
        }
    }

    It 'stays open and answers nothing for wrong text, and says so' {
        InModuleScope HaltLaunchApp {
            $dialog = New-HLATypedDialog -Question 'Q' -GivesUp 'G' -Phrase 'this is a sandbox'
            $dialog.FindName('TypedBox').Text = 'this is not'
            $dialog.FindName('OkButton').RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
            $dialog.Tag | Should -Be ''
            $dialog.FindName('ProblemText').Visibility | Should -Be 'Visible'
            $dialog.FindName('ProblemText').Text | Should -Match 'not the phrase'
        }
    }

    It 'answers nothing when it is closed without confirming (No)' {
        InModuleScope HaltLaunchApp {
            $dialog = New-HLATypedDialog -Question 'Q' -GivesUp 'G' -Phrase 'this is a sandbox'
            $dialog.FindName('TypedBox').Text = 'this is a sandbox'
            $dialog.Close()
            [string]$dialog.Tag | Should -Be ''
        }
    }

    It 'hands a typed question to the typed dialog and the text back to the task; a yes/no question still gets the yes/no dialog' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLARunnerEvent { [pscustomobject]@{ Kind = 'Question'; Question = 'Q'; GivesUp = 'G'; Phrase = 'type me' } }
            Mock Show-HLATypedDialog { 'type me' }
            Mock Show-HLAConfirmDialog { $true }
            Mock Send-HLARunnerAnswer { }
            $script:HLAState = @{ InTick = $false; Runner = [pscustomobject]@{}; Closing = $false; Window = $null }
            try {
                Invoke-HLATimerTick
                Should -Invoke Show-HLATypedDialog -Times 1 -Exactly
                Should -Invoke Show-HLAConfirmDialog -Times 0 -Exactly
                Should -Invoke Send-HLARunnerAnswer -Times 1 -Exactly -ParameterFilter { $Answer -is [string] -and $Answer -eq 'type me' }
            }
            finally { $script:HLAState = $null }
        }
    }

    It 'answers a typed question with empty text, without showing it, when the app is closing' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLARunnerEvent { [pscustomobject]@{ Kind = 'Question'; Question = 'Q'; GivesUp = 'G'; Phrase = 'type me' } }
            Mock Show-HLATypedDialog { 'type me' }
            Mock Send-HLARunnerAnswer { }
            $script:HLAState = @{ InTick = $false; Runner = [pscustomobject]@{}; Closing = $true; Window = $null }
            try {
                Invoke-HLATimerTick
                Should -Invoke Show-HLATypedDialog -Times 0 -Exactly
                Should -Invoke Send-HLARunnerAnswer -Times 1 -Exactly -ParameterFilter { $Answer -is [string] -and $Answer -eq '' }
            }
            finally { $script:HLAState = $null }
        }
    }

    It 'still shows a yes/no question with the yes/no dialog and passes a bool back' {
        InModuleScope HaltLaunchApp {
            Mock Get-HLARunnerEvent { [pscustomobject]@{ Kind = 'Question'; Question = 'Q'; GivesUp = 'G'; Phrase = '' } }
            Mock Show-HLATypedDialog { 'x' }
            Mock Show-HLAConfirmDialog { $true }
            Mock Send-HLARunnerAnswer { }
            $script:HLAState = @{ InTick = $false; Runner = [pscustomobject]@{}; Closing = $false; Window = $null }
            try {
                Invoke-HLATimerTick
                Should -Invoke Show-HLAConfirmDialog -Times 1 -Exactly
                Should -Invoke Show-HLATypedDialog -Times 0 -Exactly
                Should -Invoke Send-HLARunnerAnswer -Times 1 -Exactly -ParameterFilter { $Answer -is [bool] -and $Answer }
            }
            finally { $script:HLAState = $null }
        }
    }
}


Describe 'An overridden finding in the result view' {
    It 'is worded STOP - OVERRIDDEN BY YOU, shows the reason and the day it runs out, and has no Accept button' {
        InModuleScope HaltLaunchApp {
            Initialize-HLAApplication
            $task = Get-HLATaskCatalog | Where-Object Id -eq 'lockdown-audit'
            $finding = [pscustomobject]@{
                Id = 'repo-x'; Severity = 'Overridden'; Title = 'a risky script'; Detail = 'd'; Advice = 'a'; Source = 's'
                OverrideMade = '2026-12-17'; OverrideExpires = '2027-01-16'; OverrideReason = 'I read the script'
            }
            $row = New-HLAFindingRow -Finding $finding -Task $task
            $texts = @(foreach ($child in $row.Child.Children) { if ($child -is [System.Windows.Controls.TextBlock] -or $child -is [System.Windows.Controls.TextBox]) { $child.Text } })
            $texts | Should -Contain 'STOP - OVERRIDDEN BY YOU'
            $texts | Should -Contain 'Overridden by you on 2026-12-17 until 2027-01-16: I read the script'
            @($row.Child.Children | Where-Object { $_ -is [System.Windows.Controls.Button] }).Count | Should -Be 0
        }
    }
}
