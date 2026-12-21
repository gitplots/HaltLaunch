# Tasks 7 and 8 of the easy-setup plan: the app knows which add-ons are set up. A task says what it
# needs, a banner says what a check will leave out, a result says "(basic check)", and (Task 8) the
# Set up screen and the first-run buttons. With every add-on in force the app looks as it always did.
# Nothing here opens a window that waits, starts a process, or touches the real data folder.

BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:Root = Split-Path -Parent $PSScriptRoot

    Mock -ModuleName HaltLaunch Get-HLAddonStatePath { Join-Path $TestDrive 'no-addons.json' }
    # This file chooses each add-on's state itself, so the shared "everything is set up" switch is off.
    Mock -ModuleName HaltLaunch Test-HLAddonAssumeComplete { $false }
    Mock -ModuleName HaltLaunch Get-HLAddonProbe {
        $chosen = [string]($env:HL_TEST_ADDON_STATES -split ';' | Where-Object { $_ -like "$Id=*" } | ForEach-Object { ($_ -split '=', 2)[1] } | Select-Object -First 1)
        switch ($chosen) {
            'NotSetUp' { [pscustomobject]@{ Complete = $false; Trace = $false; Missing = @('nothing found') } }
            'Trace' { [pscustomobject]@{ Complete = $false; Trace = $true; Missing = @('half installed') } }
            'Throw' { throw 'the probe broke' }
            default { [pscustomobject]@{ Complete = $true; Trace = $true; Missing = @() } }
        }
    }
    Mock -ModuleName HaltLaunch Test-HLCommandFound { $true }

    function Use-Addon([string]$States = '') { $env:HL_TEST_ADDON_STATES = $States }

    function Get-ShownText {
        param($Root)
        $found = New-Object System.Collections.Generic.List[string]
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($Root)
        while ($queue.Count -gt 0) {
            $item = $queue.Dequeue()
            if ($item -is [System.Windows.Controls.TextBlock] -or $item -is [System.Windows.Controls.TextBox]) { $found.Add($item.Text) }
            if ($item -is [System.Windows.Controls.ContentControl] -and $item.Content -is [string]) { $found.Add($item.Content) }
            if ($item -is [System.Windows.DependencyObject]) {
                foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) }
            }
        }
        $found.ToArray()
    }
    function Get-AllButton {
        param($Root)
        $found = New-Object System.Collections.Generic.List[object]
        $queue = New-Object System.Collections.Queue
        $queue.Enqueue($Root)
        while ($queue.Count -gt 0) {
            $item = $queue.Dequeue()
            if ($item -is [System.Windows.Controls.Button]) { $found.Add($item) }
            if ($item -is [System.Windows.DependencyObject]) {
                foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($item)) { $queue.Enqueue($child) }
            }
        }
        $found.ToArray()
    }
    function Invoke-Click {
        param($Button)
        $Button.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    }
}

AfterAll { Remove-Item -LiteralPath Env:\HL_TEST_ADDON_STATES -ErrorAction SilentlyContinue }

Describe 'The task catalog and the add-ons it names' {
    BeforeEach { Use-Addon '' }

    It 'says which add-on each of these tasks cannot run without' {
        $need = @{ 'run-isolated' = 'safe-box'; 'build-image' = 'safe-box'; 'run-sandbox' = 'safe-box'; 'safe-chain' = 'package-protection'; 'test-alert' = 'email-alerts' }
        $catalog = InModuleScope HaltLaunchApp { Get-HLATaskCatalog }
        foreach ($id in $need.Keys) { @($catalog | Where-Object Id -eq $id).Needs | Should -Be @($need[$id]) -Because $id }
        foreach ($task in $catalog | Where-Object { $_.Id -notin $need.Keys }) { @($task.Needs).Count | Should -Be 0 -Because $task.Id }
    }

    It 'names the command whose notice a task shows: its id, except the watcher' {
        $catalog = InModuleScope HaltLaunchApp { Get-HLATaskCatalog }
        ($catalog | Where-Object Id -eq 'watch-once').Coverage | Should -Be 'check-download'
        ($catalog | Where-Object Id -eq 'check-installer').Coverage | Should -Be 'check-installer'
        ($catalog | Where-Object Id -eq 'scan-system').Coverage | Should -Be 'scan-system'
    }

    It 'only names add-ons that exist in the add-on catalog' {
        $ids = @(InModuleScope HaltLaunch { Get-HLAddon | ForEach-Object { [string]$_.id } })
        foreach ($task in InModuleScope HaltLaunchApp { Get-HLATaskCatalog }) { foreach ($n in @($task.Needs)) { $ids | Should -Contain $n -Because $task.Id } }
    }

    It 'refuses a catalog entry that names an unknown add-on' {
        $file = Join-Path $TestDrive 'bad-tasks.psd1'
        Set-Content -LiteralPath $file -Encoding ASCII -Value "@{ Tasks = @( @{ Id = 'x-task'; Screen = 'Check'; Title = 'T'; Description = 'D'; Function = 'Test-HLRepository'; Needs = @('no-such-addon') } ) }"
        { InModuleScope HaltLaunchApp -Parameters @{ File = $file } { param($File) Get-HLATaskCatalog -Path $File } } | Should -Throw '*no-such-addon*'
    }
}

Describe 'Get-HLACoverage' {
    BeforeEach { Use-Addon '' }

    It 'is empty when every add-on is in force' {
        $c = InModuleScope HaltLaunchApp { Get-HLACoverage -Task (Get-HLATaskCatalog | Where-Object Id -eq 'check-installer') }
        $c.Notice | Should -Be ''
        $c.IsBasic | Should -BeFalse
        @($c.Addons).Count | Should -Be 0
        @($c.MissingNeeds).Count | Should -Be 0
    }

    It 'names what the check leaves out when Online lookups is not set up' {
        Use-Addon 'online-lookups=NotSetUp'
        $c = InModuleScope HaltLaunchApp { Get-HLACoverage -Task (Get-HLATaskCatalog | Where-Object Id -eq 'check-installer') }
        $c.IsBasic | Should -BeTrue
        $c.Notice | Should -Match 'Online lookups'
        @($c.Addons | ForEach-Object { $_.Id }) | Should -Be @('online-lookups')
    }

    It 'asks the watcher task about check-download' {
        Use-Addon 'online-lookups=NotSetUp'
        $c = InModuleScope HaltLaunchApp { Get-HLACoverage -Task (Get-HLATaskCatalog | Where-Object Id -eq 'watch-once') }
        @($c.Addons | ForEach-Object { $_.Id }) | Should -Be @('online-lookups')
    }

    It 'adds a need that is not in force, with what the add-on lets the person do' {
        Use-Addon 'safe-box=NotSetUp'
        $c = InModuleScope HaltLaunchApp { Get-HLACoverage -Task (Get-HLATaskCatalog | Where-Object Id -eq 'run-isolated') }
        @($c.MissingNeeds | ForEach-Object { $_.Id }) | Should -Be @('safe-box')
        $c.MissingNeeds[0].Name | Should -Be 'Safe box'
        $c.MissingNeeds[0].Lets | Should -Match 'sealed off'
    }

    It 'does not call an add-on that needs attention "not in force": it is in force' {
        Use-Addon 'safe-box=Trace'
        $c = InModuleScope HaltLaunchApp { Get-HLACoverage -Task (Get-HLATaskCatalog | Where-Object Id -eq 'run-isolated') }
        @($c.MissingNeeds).Count | Should -Be 0
    }

    It 'gives nothing, and does not throw, when the add-on state cannot be read' {
        Mock -ModuleName HaltLaunch Get-HLAddonState { throw 'broken' }
        $c = InModuleScope HaltLaunchApp { Get-HLACoverage -Task (Get-HLATaskCatalog | Where-Object Id -eq 'run-isolated') }
        $c.Notice | Should -Be ''
        @($c.MissingNeeds).Count | Should -Be 0
        @(InModuleScope HaltLaunchApp { Get-HLAAddonStateSafe }).Count | Should -Be 0
    }
}

Describe 'The banner above Run' {
    BeforeEach { Use-Addon '' }

    BeforeAll {
        function Get-TestCard([string]$TaskId, [object[]]$State = $null) {
            InModuleScope HaltLaunchApp -Parameters @{ Id = $TaskId } {
                Initialize-HLAApplication
                New-HLATaskCard -Task (Get-HLATaskCatalog | Where-Object Id -eq $Id)
            }
        }
    }

    It 'is collapsed when every add-on is in force' {
        $card = Get-TestCard 'check-installer'
        $card.Tag.Banner.Visibility | Should -Be 'Collapsed'
        @(Get-AllButton $card.Tag.Banner).Count | Should -Be 0
    }

    It 'sits before the Run button' {
        $card = Get-TestCard 'check-installer'
        $children = @($card.Child.Children)
        $children.IndexOf($card.Tag.Banner) | Should -BeGreaterThan -1
        $children.IndexOf($card.Tag.Banner) | Should -BeLessThan $children.IndexOf($card.Tag.Run)
    }

    It 'shows the notice and one Set up button per add-on that is not set up' {
        Use-Addon 'online-lookups=NotSetUp;package-protection=NotSetUp'
        $card = Get-TestCard 'scan-repo'
        $card.Tag.Banner.Visibility | Should -Be 'Visible'
        $text = (Get-ShownText $card.Tag.Banner) -join "`n"
        $text | Should -Match 'Package protection'
        @(Get-AllButton $card.Tag.Banner | ForEach-Object { $_.Content }) | Should -Be @('Set up Package protection')
        $card.Tag.Banner.Tag.Notice.FontWeight | Should -Be ([System.Windows.FontWeights]::Bold)
    }

    It 'names the add-on a task needs, with a Set up button' {
        Use-Addon 'safe-box=NotSetUp'
        $card = Get-TestCard 'run-isolated'
        $card.Tag.Banner.Visibility | Should -Be 'Visible'
        ((Get-ShownText $card.Tag.Banner) -join "`n") | Should -Match 'This needs the Safe box add-on: Run something risky sealed off'
        @(Get-AllButton $card.Tag.Banner | ForEach-Object { $_.Content }) | Should -Be @('Set up Safe box')
    }

    It 'a Set up button opens the Set up screen for that add-on' {
        Use-Addon 'safe-box=NotSetUp'
        $card = Get-TestCard 'run-isolated'
        InModuleScope HaltLaunchApp { Mock Show-HLAAddonSetup { } }
        Invoke-Click (Get-AllButton $card.Tag.Banner)[0]
        InModuleScope HaltLaunchApp { Should -Invoke Show-HLAAddonSetup -Times 1 -Exactly -ParameterFilter { $Id -eq 'safe-box' } }
    }

    It 'is brought up to date when the add-ons change' {
        Use-Addon 'safe-box=NotSetUp'
        $card = Get-TestCard 'run-isolated'
        $card.Tag.Banner.Visibility | Should -Be 'Visible'
        Use-Addon ''
        InModuleScope HaltLaunchApp -Parameters @{ Card = $card } { param($Card) Update-HLATaskBanner -Card $Card }
        $card.Tag.Banner.Visibility | Should -Be 'Collapsed'
    }

    It 'shows nothing, and does not throw, when the add-on state cannot be read' {
        Mock -ModuleName HaltLaunch Get-HLAddonState { throw 'broken' }
        $card = Get-TestCard 'run-isolated'
        $card.Tag.Banner.Visibility | Should -Be 'Collapsed'
    }

    It 'brings every card the window knows up to date, reading the add-ons once' {
        Use-Addon 'safe-box=NotSetUp;online-lookups=NotSetUp'
        $result = InModuleScope HaltLaunchApp {
            Initialize-HLAApplication
            $script:HLAState = @{ Cards = (New-Object System.Collections.Generic.List[object]); RunButtons = (New-Object System.Collections.Generic.List[object]); Busy = $false; Target = '' }
            try {
                $a = New-HLATaskCard -Task (Get-HLATaskCatalog | Where-Object Id -eq 'run-isolated')
                $b = New-HLATaskCard -Task (Get-HLATaskCatalog | Where-Object Id -eq 'check-installer')
                $before = @($a.Tag.Banner.Visibility, $b.Tag.Banner.Visibility)
                $env:HL_TEST_ADDON_STATES = ''
                $states = @(Update-HLAAllBanner)
                [pscustomobject]@{ Registered = $script:HLAState.Cards.Count; Before = $before; After = @($a.Tag.Banner.Visibility, $b.Tag.Banner.Visibility); States = $states.Count }
            }
            finally { $script:HLAState = $null }
        }
        $result.Registered | Should -Be 2
        $result.Before | Should -Be @('Visible', 'Visible')
        $result.After | Should -Be @('Collapsed', 'Collapsed')
        $result.States | Should -Be 13
    }

    It 'hides the banner while tasks run on a virtual machine' {
        Use-Addon 'safe-box=NotSetUp'
        $card = Get-TestCard 'run-isolated'
        $card.Tag.Banner.Visibility | Should -Be 'Visible'
        InModuleScope HaltLaunchApp -Parameters @{ Card = $card } {
            param($Card)
            $script:HLAState = @{ Target = 'dev-vm' }
            try { Update-HLATaskBanner -Card $Card } finally { $script:HLAState = $null }
        }
        $card.Tag.Banner.Visibility | Should -Be 'Collapsed'
    }

    It 'does not run a task whose needed add-on is not set up, and says why' {
        Use-Addon 'safe-box=NotSetUp'
        $card = Get-TestCard 'run-isolated'
        InModuleScope HaltLaunchApp {
            Mock Invoke-HLAUiTask { }
            Mock ConvertTo-HLATaskCall { }
        }
        Invoke-Click $card.Tag.Run
        InModuleScope HaltLaunchApp {
            Should -Invoke ConvertTo-HLATaskCall -Times 0 -Exactly
            Should -Invoke Invoke-HLAUiTask -Times 0 -Exactly
        }
        $card.Tag.Problem.Visibility | Should -Be 'Visible'
        $card.Tag.Problem.Text | Should -Match '^This needs the Safe box add-on: '
    }

    It 'still builds the call when everything the task needs is in force' {
        $card = Get-TestCard 'check-repo'
        InModuleScope HaltLaunchApp {
            Mock Invoke-HLAUiTask { }
            Mock ConvertTo-HLATaskCall { [pscustomobject]@{ TaskId = 'check-repo'; Function = 'Test-HLRepository'; Parameters = @{} } }
        }
        Invoke-Click $card.Tag.Run
        InModuleScope HaltLaunchApp {
            Should -Invoke ConvertTo-HLATaskCall -Times 1 -Exactly
            Should -Invoke Invoke-HLAUiTask -Times 1 -Exactly
        }
    }

    It 'runs the task when the add-on state cannot be read (nothing wrong is claimed)' {
        Mock -ModuleName HaltLaunch Get-HLAddonState { throw 'broken' }
        $card = Get-TestCard 'run-isolated'
        InModuleScope HaltLaunchApp {
            Mock Invoke-HLAUiTask { }
            Mock ConvertTo-HLATaskCall { [pscustomobject]@{ TaskId = 'x'; Function = 'Invoke-HLIsolatedRun'; Parameters = @{} } }
        }
        Invoke-Click $card.Tag.Run
        InModuleScope HaltLaunchApp { Should -Invoke Invoke-HLAUiTask -Times 1 -Exactly }
    }
}

Describe 'The result view says when a check was basic' {
    BeforeEach { Use-Addon '' }

    BeforeAll {
        function Get-Coverage([string[]]$Addons = @('online-lookups'), [string]$Title = 'BASIC CHECK - these add-ons are not set up: Online lookups. This check will NOT look at: a VirusTotal lookup.') {
            [pscustomobject]@{ Id = 'basic-check'; Severity = 'Info'; Source = 'Coverage'; Title = $Title; Detail = ''; Advice = ''; CoverageAddons = $Addons }
        }
        function Get-Left { [pscustomobject]@{ Id = 'vt'; Severity = 'Info'; Source = 'Installer'; Title = 'Not part of this check (Online lookups is not set up): VirusTotal'; Detail = ''; Advice = ''; LeftOut = $true; WasSeverity = 'Gap'; Addon = 'online-lookups' } }
        function Show-It {
            param([string]$Verdict, [object[]]$Findings, [bool]$Remote = $false, [string]$TaskId = 'check-installer')
            InModuleScope HaltLaunchApp -Parameters @{ V = $Verdict; F = $Findings; Remote = $Remote; TaskId = $TaskId } {
                param($V, $F, $Remote, $TaskId)
                Initialize-HLAApplication
                $task = Get-HLATaskCatalog | Where-Object Id -eq $TaskId
                $view = Import-HLAXaml -Name 'ResultView'
                $result = [pscustomobject]@{ Verdict = $V; Summary = "$($V.ToUpper()) (basic check): s"; JsonPath = ''; TextPath = ''; Findings = $F }
                Set-HLAResultView -View $view -Task $task -Outcome ([pscustomobject]@{ Kind = 'Done'; Succeeded = $true; Stopped = $false; Remote = $Remote; Result = $result; Error = '' })
                $view
            }
        }
    }

    It 'shows GO (basic check) in the Go colour, and the notice first, in bold, with a Set up button' {
        $view = Show-It -Verdict 'Go' -Findings @((Get-Left), (Get-Coverage))
        InModuleScope HaltLaunchApp -Parameters @{ View = $view } {
            param($View)
            (Get-HLAControl -Root $View -Name 'VerdictWord').Text | Should -Be 'GO (basic check)'
            (Get-HLAControl -Root $View -Name 'VerdictBand').Background.Color | Should -Be (Get-HLABrush -Name 'GoBrush').Color
            $first = (Get-HLAControl -Root $View -Name 'FindingsPanel').Children[0]
            $first.Tag.Coverage | Should -BeTrue
            $first.Tag.Panel.Children[0].Text | Should -Match '^BASIC CHECK - these add-ons are not set up: Online lookups'
            $first.Tag.Panel.Children[0].FontWeight | Should -Be ([System.Windows.FontWeights]::Bold)
        }
        $first = (InModuleScope HaltLaunchApp -Parameters @{ View = $view } { param($View) (Get-HLAControl -Root $View -Name 'FindingsPanel').Children[0] })
        @(Get-AllButton $first | ForEach-Object { $_.Content }) | Should -Be @('Set up Online lookups')
    }

    It 'keeps the colour of the verdict for Caution and Stop, and labels them too' {
        $caution = Show-It -Verdict 'Caution' -Findings @((Get-Coverage))
        $stop = Show-It -Verdict 'Stop' -Findings @((Get-Coverage))
        InModuleScope HaltLaunchApp -Parameters @{ C = $caution; S = $stop } {
            param($C, $S)
            (Get-HLAControl -Root $C -Name 'VerdictWord').Text | Should -Be 'CAUTION (basic check)'
            (Get-HLAControl -Root $C -Name 'VerdictBand').Background.Color | Should -Be (Get-HLABrush -Name 'CautionBrush').Color
            (Get-HLAControl -Root $S -Name 'VerdictWord').Text | Should -Be 'STOP (basic check)'
            (Get-HLAControl -Root $S -Name 'VerdictBand').Background.Color | Should -Be (Get-HLABrush -Name 'StopBrush').Color
        }
    }

    It 'shows the notice once, not again as an INFO row, and keeps the left-out row as INFO' {
        $view = Show-It -Verdict 'Go' -Findings @((Get-Left), (Get-Coverage))
        $text = Get-ShownText $view
        @($text | Where-Object { $_ -like 'BASIC CHECK*' }).Count | Should -Be 1
        $text | Should -Contain 'INFO'
        $text | Should -Contain 'Not part of this check (Online lookups is not set up): VirusTotal'
    }

    It 'is exactly as before for a result with no notice' {
        $view = Show-It -Verdict 'Go' -Findings @([pscustomobject]@{ Id = 'g'; Severity = 'Green'; Source = 's'; Title = 'fine'; Detail = ''; Advice = '' })
        InModuleScope HaltLaunchApp -Parameters @{ View = $view } {
            param($View)
            (Get-HLAControl -Root $View -Name 'VerdictWord').Text | Should -Be 'GO'
            (Get-HLAControl -Root $View -Name 'FindingsPanel').Children.Count | Should -Be 1
        }
        @(Get-AllButton $view).Count | Should -Be 3
    }

    It 'gives a result that came from a VM no Set up buttons and no label' {
        $view = Show-It -Verdict 'Go' -Findings @((Get-Coverage)) -Remote $true
        InModuleScope HaltLaunchApp -Parameters @{ View = $view } { param($View) (Get-HLAControl -Root $View -Name 'VerdictWord').Text | Should -Be 'GO' }
        @(Get-AllButton $view | Where-Object { $_.Content -like 'Set up*' }).Count | Should -Be 0
    }

    It 'gives no button for an add-on id it does not know' {
        $view = Show-It -Verdict 'Go' -Findings @((Get-Coverage -Addons @('no-such-addon', 'online-lookups')))
        @(Get-AllButton $view | ForEach-Object { $_.Content } | Where-Object { $_ -like 'Set up*' }) | Should -Be @('Set up Online lookups')
    }

    It 'shows a notice with no add-on ids as text only' {
        $view = Show-It -Verdict 'Go' -Findings @((Get-Coverage -Addons @()))
        @(Get-AllButton $view | Where-Object { $_.Content -like 'Set up*' }).Count | Should -Be 0
        ((Get-ShownText $view) -join "`n") | Should -Match 'BASIC CHECK'
    }

    It 'a Set up button opens the Set up screen for its add-on' {
        $view = Show-It -Verdict 'Go' -Findings @((Get-Coverage))
        InModuleScope HaltLaunchApp { Mock Show-HLAAddonSetup { } }
        Invoke-Click (@(Get-AllButton $view | Where-Object { $_.Content -like 'Set up*' })[0])
        InModuleScope HaltLaunchApp { Should -Invoke Show-HLAAddonSetup -Times 1 -Exactly -ParameterFilter { $Id -eq 'online-lookups' } }
    }
}

Describe 'The dashboard says when a check was basic' {
    BeforeEach { Use-Addon '' }

    BeforeAll {
        function Get-Data {
            param([string]$Overall = 'Go', [bool]$Basic = $false, [object[]]$History = @())
            [pscustomobject]@{
                Overall = $Overall; Headline = 'h'; Basic = $Basic; History = $History; Open = @(); Acknowledged = @(); Notes = @(); ReportRoot = 'C:\x'
            }
        }
        function Get-Report([string]$Command, [string]$Verdict = 'Go', [bool]$Basic = $false) {
            [pscustomobject]@{ Command = $Command; Target = 't'; Time = (Get-Date).AddHours(-1); Verdict = $Verdict; Summary = 's'; Basic = $Basic; TextName = ''; Folder = 'f'; Findings = @() }
        }
    }

    It 'adds (basic check) to the banner word and to the recent rows of a basic report, never to the level' {
        $row = InModuleScope HaltLaunchApp -Parameters @{ D = (Get-Data -Basic $true -History @((Get-Report 'lockdown-audit' 'Go' $true), (Get-Report 'scan-system' 'Caution' $false))) } { param($D) Get-HLADashboardRow -Data $D }
        $row.Banner.Word | Should -Be 'GO (basic check)'
        $row.Banner.Level | Should -Be 'Go'
        $row.Recent[0].Verdict | Should -Be 'GO (basic check)'
        $row.Recent[0].Level | Should -Be 'Go'
        $row.Recent[1].Verdict | Should -Be 'CAUTION'
    }

    It 'is exactly as before when nothing was basic' {
        $row = InModuleScope HaltLaunchApp -Parameters @{ D = (Get-Data -History @((Get-Report 'lockdown-audit'))) } { param($D) Get-HLADashboardRow -Data $D }
        $row.Banner.Word | Should -Be 'GO'
        $row.Recent[0].Verdict | Should -Be 'GO'
        ($row.Tiles | Where-Object Command -eq 'weekly-review').LastRun | Should -Be 'never run'
    }

    It 'says the weekly review is not set up, instead of never run, when Background watching is not set up' {
        $row = InModuleScope HaltLaunchApp -Parameters @{ D = (Get-Data) } { param($D) Get-HLADashboardRow -Data $D -NotSetUp @('background-watching') }
        ($row.Tiles | Where-Object Command -eq 'weekly-review').LastRun | Should -Be 'not set up (Background watching)'
        ($row.Tiles | Where-Object Command -eq 'lockdown-audit').LastRun | Should -Be 'never run'
    }

    It 'keeps the plain weekly review tile once it has run, set up or not' {
        $row = InModuleScope HaltLaunchApp -Parameters @{ D = (Get-Data -History @((Get-Report 'weekly-review'))) } { param($D) Get-HLADashboardRow -Data $D -NotSetUp @('background-watching') }
        ($row.Tiles | Where-Object Command -eq 'weekly-review').Verdict | Should -Be 'GO'
    }

    It 'shows the not-set-up weekly review on the screen' {
        Use-Addon 'background-watching=NotSetUp'
        $root = Join-Path $TestDrive 'no-reports'
        $view = InModuleScope HaltLaunchApp -Parameters @{ Root = $root } {
            param($Root)
            Initialize-HLAApplication
            $v = Import-HLAXaml -Name 'Dashboard'
            Update-HLADashboardScreen -View $v -ReportRoot $Root
            $v
        }
        (Get-ShownText $view) | Should -Contain 'not set up (Background watching)'
    }
}

# ---- Task 8: the Set up screen and the first-run buttons ---------------------------------------

Describe 'Get-HLASetupState' {
    BeforeEach { Use-Addon '' }

    It 'has one row for each add-on in the catalog, in catalog order' {
        $ids = @(InModuleScope HaltLaunch { Get-HLAddon | ForEach-Object { [string]$_.id } })
        $rows = @(InModuleScope HaltLaunchApp { Get-HLASetupState })
        @($rows | ForEach-Object { $_.Id }) | Should -Be $ids
    }

    It 'carries the free-use-only sentence for the add-on that has one, and nothing for the others' {
        $rows = @(InModuleScope HaltLaunchApp { Get-HLASetupState })
        ($rows | Where-Object Id -eq 'online-lookups').FreeUseOnly | Should -Match 'non-commercial'
        @($rows | Where-Object { $_.Id -ne 'online-lookups' -and $_.FreeUseOnly }).Count | Should -Be 0
        (Get-Content -Raw -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'app\Private\SetupView.ps1')) | Should -Match 'Free use only: \$\(\$Row\.FreeUseOnly\)'
    }

    It 'gives each state its word and its button' {
        Use-Addon 'online-lookups=NotSetUp;package-protection=Trace'
        $rows = @(InModuleScope HaltLaunchApp { Get-HLASetupState })
        $none = $rows | Where-Object Id -eq 'online-lookups'
        $none.Word | Should -Be 'Not set up'
        $none.Button | Should -Be 'Set up'
        $none.CanRemove | Should -BeFalse
        $half = $rows | Where-Object Id -eq 'package-protection'
        $half.Word | Should -Be 'Needs attention'
        $half.Button | Should -Be 'Fix'
        $half.CanRemove | Should -BeTrue
        $done = $rows | Where-Object Id -eq 'safe-box'
        $done.Word | Should -Be 'Ready'
        $done.Button | Should -Be 'Remove'
        $done.CanRemove | Should -BeTrue
    }

    It 'says what is missing, what it installs and from where, and whether it needs an admin window' {
        Use-Addon 'online-lookups=NotSetUp;package-protection=NotSetUp;safe-box=NotSetUp'
        $rows = @(InModuleScope HaltLaunchApp { Get-HLASetupState })
        ($rows | Where-Object Id -eq 'online-lookups').Missing | Should -Contain 'nothing found'
        ($rows | Where-Object Id -eq 'online-lookups').Installs | Should -Be ''
        $pp = $rows | Where-Object Id -eq 'package-protection'
        $pp.Installs | Should -Match 'Aikido Safe Chain'
        $pp.Installs | Should -Match 'npm'
        $pp.AdminSetup | Should -BeFalse
        (($rows | Where-Object Id -eq 'safe-box').AdminSetup) | Should -BeTrue
        (($rows | Where-Object Id -eq 'safe-box').AdminRemove) | Should -BeTrue
    }

    It 'names the program an add-on needs and where to get it, when it is missing' {
        Use-Addon 'package-protection=NotSetUp'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        $pp = @(InModuleScope HaltLaunchApp { Get-HLASetupState }) | Where-Object Id -eq 'package-protection'
        $pp.NeedsMissing | Should -BeTrue
        $pp.NeedsName | Should -Be 'Node.js'
        $pp.NeedsLink | Should -Be 'https://nodejs.org/en/download'
    }

    It 'gives no rows, and does not throw, when the add-on state cannot be read' {
        Mock -ModuleName HaltLaunch Get-HLAddonState { throw 'broken' }
        @(InModuleScope HaltLaunchApp { Get-HLASetupState }).Count | Should -Be 0
    }
}

Describe 'The guided setup window' {
    It 'is started with RemoteSigned for that window only, and the add-on id as its own element' {
        $a = @(InModuleScope HaltLaunchApp { Get-HLASetupWindowArgument -Script 'C:\a b\setup\Start-HaltLaunchSetup.ps1' -Id 'package-protection' })
        $a[$a.IndexOf('-ExecutionPolicy') + 1] | Should -Be 'RemoteSigned'
        $a[$a.IndexOf('-Addon') + 1] | Should -Be 'package-protection'
        $a | Should -Contain '"C:\a b\setup\Start-HaltLaunchSetup.ps1"'
        $a | Should -Contain '-NoProfile'
        $a | Should -Not -Contain '-Remove'
        ($a -join ' ') | Should -Not -Match '(?i)bypass|unrestricted'
    }

    It 'uses -Remove, not -Addon, to take an add-on away' {
        $a = @(InModuleScope HaltLaunchApp { Get-HLASetupWindowArgument -Script 'C:\x\s.ps1' -Id 'package-protection' -Remove })
        $a[$a.IndexOf('-Remove') + 1] | Should -Be 'package-protection'
        $a | Should -Not -Contain '-Addon'
    }

    It 'refuses an id that is not a plain add-on id' {
        { InModuleScope HaltLaunchApp { Get-HLASetupWindowArgument -Script 'C:\x\s.ps1' -Id 'a b; calc' } } | Should -Throw
    }

    It 'opens the window through one mockable function, with a normal PowerShell, in the project folder' {
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        InModuleScope HaltLaunchApp { Start-HLASetupWindow -Id 'online-lookups' }
        InModuleScope HaltLaunchApp {
            Should -Invoke Start-HLAWindow -Times 1 -Exactly -ParameterFilter {
                $FilePath -like '*\WindowsPowerShell\v1.0\powershell.exe' -and $ArgumentList -contains 'online-lookups' -and $ArgumentList -contains '-Addon' -and $WorkingDirectory -eq (Get-HLAProjectRoot)
            }
        }
    }

    It 'never opens it for an add-on whose steps need an administrator window, nor for an unknown id' {
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        InModuleScope HaltLaunchApp {
            Start-HLASetupWindow -Id 'safe-box' | Should -BeFalse
            Start-HLASetupWindow -Id 'safe-box' -Remove | Should -BeFalse
            Start-HLASetupWindow -Id 'no-such-addon' | Should -BeFalse
            Should -Invoke Start-HLAWindow -Times 0 -Exactly
        }
    }
}

Describe 'The Set up screen' {
    BeforeEach { Use-Addon '' }

    BeforeAll {
        function Get-SetupView {
            InModuleScope HaltLaunchApp { Initialize-HLAApplication; New-HLASetupScreen }
        }
        function Get-CardButton($View, [string]$Id) {
            $card = InModuleScope HaltLaunchApp -Parameters @{ V = $View; Id = $Id } { param($V, $Id) $V.Tag.Cards[$Id] }
            @(Get-AllButton $card)
        }
        $script:UserAddons = @(((Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Data\addons.json') | ConvertFrom-Json).addons | Where-Object { -not $_.admin } | ForEach-Object { [string]$_.id }))
        $script:AdminAddons = @(((Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Data\addons.json') | ConvertFrom-Json).addons | Where-Object { $_.admin } | ForEach-Object { [string]$_.id }))
    }

    It 'shows every add-on with its name, what it lets you do and its state' {
        Use-Addon 'online-lookups=NotSetUp'
        $text = (Get-ShownText (Get-SetupView)) -join "`n"
        foreach ($name in 'Basic', 'Known-problem lookups', 'Package protection', 'Python and model scans', 'Online lookups', 'Safe box', 'Email alerts', 'Background watching', 'Virtual machines') { $text | Should -Match ([regex]::Escape($name)) }
        $text | Should -Match 'Ask VirusTotal about a file'
        $text | Should -Match 'Not set up'
        $text | Should -Match 'Ready'
    }

    It 'says so, and shows no wrong claim, when the add-ons cannot be checked' {
        Mock -ModuleName HaltLaunch Get-HLAddonState { throw 'broken' }
        $text = (Get-ShownText (Get-SetupView)) -join "`n"
        $text | Should -Match 'could not be checked'
        $text | Should -Not -Match 'Not set up'
    }

    It 'a normal-user add-on: the button opens the guided setup window, and nothing else is run' {
        Use-Addon 'online-lookups=NotSetUp'
        $view = Get-SetupView
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        $button = @(Get-CardButton $view 'online-lookups' | Where-Object { $_.Content -eq 'Set up' })
        $button.Count | Should -Be 1
        Invoke-Click $button[0]
        InModuleScope HaltLaunchApp {
            Should -Invoke Start-HLAWindow -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '-Addon' -and $ArgumentList -contains 'online-lookups' -and $ArgumentList -contains 'RemoteSigned' }
        }
    }

    It 'Remove on a normal-user add-on opens the guided setup with -Remove' {
        $view = Get-SetupView
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        $button = @(Get-CardButton $view 'online-lookups' | Where-Object { $_.Content -eq 'Remove' })
        $button.Count | Should -Be 1
        Invoke-Click $button[0]
        InModuleScope HaltLaunchApp {
            Should -Invoke Start-HLAWindow -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '-Remove' -and $ArgumentList -contains 'online-lookups' }
        }
    }

    It 'Fix is offered for an add-on that needs attention, and runs the same guided setup' {
        Use-Addon 'online-lookups=Trace'
        $view = Get-SetupView
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        $names = @(Get-CardButton $view 'online-lookups' | ForEach-Object { $_.Content })
        $names | Should -Be @('Fix', 'Remove')
        Invoke-Click (@(Get-CardButton $view 'online-lookups' | Where-Object { $_.Content -eq 'Fix' }))[0]
        InModuleScope HaltLaunchApp { Should -Invoke Start-HLAWindow -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '-Addon' } }
    }

    It 'an admin add-on shows the line with Copy and a Check again button, and starts nothing' -ForEach @(
        @{ Id = 'safe-box'; Button = 'Set up'; State = 'safe-box=NotSetUp'; Line = '.\setup\Enable-Isolation.ps1' }
        @{ Id = 'safe-box'; Button = 'Remove'; State = ''; Line = '.\setup\Enable-Isolation.ps1 -Remove' }
        @{ Id = 'background-watching'; Button = 'Set up'; State = 'background-watching=NotSetUp'; Line = '.\setup\Register-HaltLaunchTasks.ps1' }
        @{ Id = 'virtual-machines'; Button = 'Set up'; State = 'virtual-machines=NotSetUp'; Line = '.\setup\Enable-VMAccess.ps1' }
    ) {
        Use-Addon $State
        $view = Get-SetupView
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        $card = InModuleScope HaltLaunchApp -Parameters @{ V = $view; Id = $Id } { param($V, $Id) $V.Tag.Cards[$Id] }
        $full = "powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '" + (Join-Path (Split-Path -Parent $PSScriptRoot) ('setup\' + ($Line -replace '^\.\\setup\\', '' -replace ' .*$', ''))) + "'" + $(if ($Line -match '^\S+ (.+)$') { ' ' + $Matches[1] } else { '' })
        ((Get-ShownText $card) -join "`n") | Should -Not -Match ([regex]::Escape($full))
        Invoke-Click (@(Get-AllButton $card | Where-Object { $_.Content -eq $Button }))[0]
        InModuleScope HaltLaunchApp { Should -Invoke Start-HLAWindow -Times 0 -Exactly }
        $text = Get-ShownText $card
        $text | Should -Contain $full
        ($text | Where-Object { $_ -like '*.\setup\*' -and $_ -notlike 'powershell.exe*' }) | Should -BeNullOrEmpty
        $text | Should -Contain 'Copy'
        $text | Should -Contain 'Check again'
        ($text -join "`n") | Should -Match 'Run as administrator'
    }

    It 'no add-on button, in any state, starts an admin script' -ForEach @(
        @{ Id = 'safe-box' }, @{ Id = 'background-watching' }, @{ Id = 'virtual-machines' }
    ) {
        foreach ($states in "$Id=NotSetUp", "$Id=Trace", '') {
            Use-Addon $states
            $view = Get-SetupView
            InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
            $card = InModuleScope HaltLaunchApp -Parameters @{ V = $view; Id = $Id } { param($V, $Id) $V.Tag.Cards[$Id] }
            foreach ($button in @(Get-AllButton $card | Where-Object { $_.Content -in 'Set up', 'Fix', 'Repair', 'Remove' })) { Invoke-Click $button }
            InModuleScope HaltLaunchApp { Should -Invoke Start-HLAWindow -Times 0 -Exactly }
        }
    }

    It 'Check again reads the add-ons again' {
        Use-Addon 'safe-box=NotSetUp'
        $view = Get-SetupView
        $card = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) $V.Tag.Cards['safe-box'] }
        Invoke-Click (@(Get-AllButton $card | Where-Object { $_.Content -eq 'Set up' }))[0]
        (Get-ShownText $card) | Should -Contain 'Not set up'
        Use-Addon ''
        Invoke-Click (@(Get-AllButton $card | Where-Object { $_.Content -eq 'Check again' }))[0]
        $fresh = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) $V.Tag.Cards['safe-box'] }
        (Get-ShownText $fresh) | Should -Contain 'Ready'
        (Get-ShownText $fresh) | Should -Not -Contain 'Not set up'
    }

    It 'a missing program is shown with the maker''s link as text and a Copy button, and no Set up button' {
        Use-Addon 'package-protection=NotSetUp'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        $view = Get-SetupView
        $card = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) $V.Tag.Cards['package-protection'] }
        $text = Get-ShownText $card
        ($text -join "`n") | Should -Match 'Node\.js'
        $text | Should -Contain 'https://nodejs.org/en/download'
        $text | Should -Contain 'Copy'
        @(Get-AllButton $card | Where-Object { $_.Content -in 'Set up', 'Fix' }).Count | Should -Be 0
    }

    It 'the Setup screen starts nothing in its own code: no RunAs, one Start-Process, no admin script named' {
        $text = Get-Content -Raw -LiteralPath (Join-Path $script:Root 'app\Private\SetupView.ps1')
        $text | Should -Not -Match 'RunAs'
        $text | Should -Not -Match '(?i)Invoke-Expression|\biex\b|Bypass'
        ([regex]::Matches($text, 'Start-Process')).Count | Should -Be 1
        foreach ($script in 'Enable-Isolation', 'Register-HaltLaunchTasks', 'Enable-VMAccess') { $text | Should -Not -Match $script }
        foreach ($file in Get-ChildItem (Join-Path $script:Root 'app') -Recurse -Include *.ps1, *.psm1, *.xaml) {
            (Get-Content -Raw -LiteralPath $file.FullName) | Should -Not -Match 'RunAs' -Because $file.Name
        }
    }

    It 'a Ready add-on gets a Repair button that opens the same guided setup window (which asks before it repairs)' {
        Use-Addon ''
        $view = Get-SetupView
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        @(Get-CardButton $view 'online-lookups' | ForEach-Object { $_.Content }) | Should -Be @('Repair', 'Remove')
        Invoke-Click (@(Get-CardButton $view 'online-lookups' | Where-Object { $_.Content -eq 'Repair' }))[0]
        InModuleScope HaltLaunchApp {
            Should -Invoke Start-HLAWindow -Times 1 -Exactly -ParameterFilter { $ArgumentList -contains '-Addon' -and $ArgumentList -contains 'online-lookups' }
        }
    }

    It 'Repair on an admin add-on only shows the line to copy; the Basic add-on has no Repair' {
        Use-Addon ''
        $view = Get-SetupView
        InModuleScope HaltLaunchApp { Mock Start-HLAWindow { } }
        $card = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) $V.Tag.Cards['background-watching'] }
        Invoke-Click (@(Get-AllButton $card | Where-Object { $_.Content -eq 'Repair' }))[0]
        InModuleScope HaltLaunchApp { Should -Invoke Start-HLAWindow -Times 0 -Exactly }
        (Get-ShownText $card) | Should -Contain ("powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '" + (Join-Path (Split-Path -Parent $PSScriptRoot) 'setup\Register-HaltLaunchTasks.ps1') + "'")
        @(Get-CardButton $view 'basic' | Where-Object { $_.Content -eq 'Repair' }).Count | Should -Be 0
    }

    It 'Safe box shows both ways with Docker''s link and a Copy button, and still offers Set up when Docker is missing' {
        Use-Addon 'safe-box=NotSetUp'
        Mock -ModuleName HaltLaunch Test-HLCommandFound { $false }
        $view = Get-SetupView
        $card = InModuleScope HaltLaunchApp -Parameters @{ V = $view } { param($V) $V.Tag.Cards['safe-box'] }
        $text = Get-ShownText $card
        ($text -join "`n") | Should -Match 'can be had in 2 ways'
        ($text -join "`n") | Should -Match 'Docker Desktop: '
        ($text -join "`n") | Should -Match 'Windows Sandbox: '
        $text | Should -Contain 'https://www.docker.com/products/docker-desktop/'
        $text | Should -Contain 'Copy'
        @(Get-AllButton $card | Where-Object { $_.Content -eq 'Set up' }).Count | Should -Be 1
        $row = @(InModuleScope HaltLaunchApp { Get-HLASetupState }) | Where-Object Id -eq 'safe-box'
        $row.NeedsMissing | Should -BeFalse
        @($row.Ways).Count | Should -Be 2
    }

    It 'has a button for each normal-user add-on and none that can start an admin one' {
        $view = Get-SetupView
        foreach ($id in $script:UserAddons) { @(Get-CardButton $view $id | Where-Object { $_.Content -in 'Set up', 'Fix', 'Remove' }).Count | Should -BeGreaterThan 0 -Because $id }
        foreach ($id in $script:AdminAddons) { @(Get-CardButton $view $id).Count | Should -BeGreaterThan 0 -Because $id }
    }
}

Describe 'The navigation and the Settings screen' {
    It 'has the Set up screen, before Settings, and nine screens in all' {
        $keys = @(InModuleScope HaltLaunchApp { Get-HLANavigation | ForEach-Object { $_.Key } })
        $keys.Count | Should -Be 9
        $keys.IndexOf('Setup') | Should -Be ($keys.IndexOf('Settings') - 1)
    }

    It 'no longer lists the programs found on the Settings screen: the Set up screen has those facts' {
        $view = InModuleScope HaltLaunchApp { Mock Get-HLASecretFolder { $TestDrive }; Initialize-HLAApplication; New-HLASettingsScreen }
        $text = (Get-ShownText $view) -join "`n"
        $text | Should -Not -Match 'Programs HaltLaunch uses'
        $text | Should -Not -Match 'Install-Prerequisites'
        $text | Should -Match 'Set or change secrets'
    }
}

Describe 'Going to a screen from the app' {
    BeforeEach { Use-Addon '' }

    BeforeAll {
        # A window's state without the window: a real list and a real content host, nothing shown.
        function Invoke-WithState {
            param([scriptblock]$Block, $Arg = $null)
            InModuleScope HaltLaunchApp -Parameters @{ Block = $Block; Arg = $Arg } {
                param($Block, $Arg)
                Initialize-HLAApplication
                $nav = New-Object System.Windows.Controls.ListBox
                $nav.ItemsSource = @(Get-HLANavigation)
                $script:HLAState = @{
                    Cards = (New-Object System.Collections.Generic.List[object]); RunButtons = (New-Object System.Collections.Generic.List[object])
                    Busy = $false; Target = ''; Catalog = @(Get-HLATaskCatalog); Screens = @{}; NavList = $nav; Content = (New-Object System.Windows.Controls.ContentControl)
                }
                try { & ([scriptblock]::Create($Block.ToString())) $Arg } finally { $script:HLAState = $null }
            }
        }
    }

    It 'Show-HLATask selects the screen the task is on and finds its card' -ForEach @(
        @{ Task = 'check-repo'; Screen = 'Check' }
        @{ Task = 'check-installer'; Screen = 'Check' }
        @{ Task = 'scan-system'; Screen = 'Check' }
        @{ Task = 'lockdown-audit'; Screen = 'Audit' }
    ) {
        $r = Invoke-WithState -Arg $Task {
            param($Id)
            $card = Show-HLATask -TaskId $Id
            [pscustomobject]@{ Key = $script:HLAState.NavList.SelectedItem.Key; Card = $card.Tag.Task.Id; Shown = ($null -ne $script:HLAState.Content.Content) }
        }
        $r.Key | Should -Be $Screen
        $r.Card | Should -Be $Task
        $r.Shown | Should -BeTrue
    }

    It 'Show-HLAAddonSetup selects the Set up screen and finds that add-on''s card' {
        $r = Invoke-WithState {
            $card = Show-HLAAddonSetup -Id 'online-lookups'
            [pscustomobject]@{ Key = $script:HLAState.NavList.SelectedItem.Key; Card = [string]$card.Tag.Id }
        }
        $r.Key | Should -Be 'Setup'
        $r.Card | Should -Be 'online-lookups'
    }

    It 'a banner Set up button goes there too' {
        Use-Addon 'online-lookups=NotSetUp'
        $r = Invoke-WithState {
            $card = New-HLATaskCard -Task (Get-HLATaskCatalog | Where-Object Id -eq 'check-installer')
            $button = @($card.Tag.Banner.Tag.Bar.Children)[0]
            $button.RaiseEvent((New-Object System.Windows.RoutedEventArgs ([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
            $script:HLAState.NavList.SelectedItem.Key
        }
        $r | Should -Be 'Setup'
    }
}

Describe 'The first-run panel on the Dashboard' {
    BeforeEach {
        Use-Addon ''
        # What was acknowledged on this PC must not decide what these tests see.
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { }
    }

    BeforeAll {
        function Add-ReportFile([string]$Root) {
            $folder = Join-Path $Root (Get-Date).ToString('yyyy-MM-dd')
            $null = New-Item -ItemType Directory -Path $folder -Force
            [ordered]@{ command = 'lockdown-audit'; target = 'PC'; time = (Get-Date).AddMinutes(-5).ToString('s'); computer = 'PC'; verdict = 'Go'; summary = 'GO: ok'; findings = @() } |
                ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $folder '000001-lockdown-audit.json') -Encoding UTF8
        }
        function Get-Dashboard([string]$Root, [string]$Target = '') {
            InModuleScope HaltLaunchApp -Parameters @{ Root = $Root; Target = $Target } {
                param($Root, $Target)
                Initialize-HLAApplication
                $view = Import-HLAXaml -Name 'Dashboard'
                if ($Target) { $script:HLAState = @{ Target = $Target } }
                try { Update-HLADashboardScreen -View $view -ReportRoot $Root } finally { $script:HLAState = $null }
                $view
            }
        }
        function Get-FirstRun($View) { InModuleScope HaltLaunchApp -Parameters @{ V = $View } { param($V) Get-HLAControl -Root $V -Name 'FirstRunPanel' } }
    }

    It 'is hidden when an add-on is in force and reports exist (nothing changes for someone set up)' {
        $root = Join-Path $TestDrive 'r1'
        Add-ReportFile $root
        (Get-FirstRun (Get-Dashboard $root)).Visibility | Should -Be 'Collapsed'
    }

    It 'shows while no report exists' {
        (Get-FirstRun (Get-Dashboard (Join-Path $TestDrive 'r2-none'))).Visibility | Should -Be 'Visible'
    }

    It 'shows while no add-on beyond Basic is in force, even when reports exist' {
        Use-Addon 'known-problem-lookups=NotSetUp;package-protection=NotSetUp;python-tools=NotSetUp;online-lookups=NotSetUp;clamav=NotSetUp;malware-patterns=NotSetUp;program-abilities=NotSetUp;safe-box=NotSetUp;image-scan=NotSetUp;email-alerts=NotSetUp;background-watching=NotSetUp;virtual-machines=NotSetUp'
        $root = Join-Path $TestDrive 'r3'
        Add-ReportFile $root
        (Get-FirstRun (Get-Dashboard $root)).Visibility | Should -Be 'Visible'
    }

    It 'stays hidden when reports exist and the add-ons cannot be read' {
        Mock -ModuleName HaltLaunch Get-HLAddonState { throw 'broken' }
        $root = Join-Path $TestDrive 'r4'
        Add-ReportFile $root
        (Get-FirstRun (Get-Dashboard $root)).Visibility | Should -Be 'Collapsed'
    }

    It 'is hidden while looking at a virtual machine' {
        (Get-FirstRun (Get-Dashboard (Join-Path $TestDrive 'r5-none') 'dev-vm')).Visibility | Should -Be 'Collapsed'
    }

    It 'has the three big buttons, in plain words' {
        $view = Get-Dashboard (Join-Path $TestDrive 'r6-none')
        $text = Get-ShownText (Get-FirstRun $view)
        $text | Should -Contain 'Check a project before I download it'
        $text | Should -Contain 'Check something I downloaded'
        $text | Should -Contain 'Check this PC'
        ($text -join "`n") | Should -Match 'Scan a cloned repo folder'
        @(Get-AllButton (Get-FirstRun $view)).Count | Should -Be 3
    }

    It 'sends each button to its task' -ForEach @(
        @{ Name = 'FirstRepoButton'; Task = 'check-repo' }
        @{ Name = 'FirstInstallerButton'; Task = 'check-installer' }
        @{ Name = 'FirstPcButton'; Task = 'scan-system' }
    ) {
        $view = InModuleScope HaltLaunchApp { Initialize-HLAApplication; New-HLADashboardScreen }
        InModuleScope HaltLaunchApp { Mock Show-HLATask { } }
        $button = InModuleScope HaltLaunchApp -Parameters @{ V = $view; N = $Name } { param($V, $N) Get-HLAControl -Root $V -Name $N }
        Invoke-Click $button
        InModuleScope HaltLaunchApp -Parameters @{ T = $Task } { param($T) $expected = $T; Should -Invoke Show-HLATask -Times 1 -Exactly -ParameterFilter { $TaskId -eq $expected } }
    }
}
