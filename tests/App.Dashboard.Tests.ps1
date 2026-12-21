BeforeAll {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    Import-Module (Join-Path $PSScriptRoot '..\app\HaltLaunchApp.psd1') -Force
    $script:Now = Get-Date

    # Writes one saved report the way Write-HLReport does.
    function Add-Report {
        param([string]$Root, [string]$Command, [string]$Target = 'PC', [datetime]$Time, [string]$Verdict = 'Go', [object[]]$Findings = @())
        $folder = Join-Path $Root $Time.ToString('yyyy-MM-dd')
        $null = New-Item -ItemType Directory -Path $folder -Force
        $base = Join-Path $folder ('{0}-{1}' -f $Time.ToString('HHmmss'), $Command)
        [ordered]@{ command = $Command; target = $Target; time = $Time.ToString('s'); computer = 'PC'; verdict = $Verdict; summary = "$Verdict summary"; findings = $Findings } |
            ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
        Set-Content -LiteralPath "$base.txt" -Value 'text' -Encoding UTF8
    }
    function Get-Finding {
        param([string]$Severity, [string]$Title, [string]$Id = '')
        [pscustomobject]@{ Id = $Id; Severity = $Severity; Title = $Title; Detail = 'd'; Advice = 'a'; Source = 's' }
    }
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

Describe 'Get-HLDashboardData' {
    BeforeEach {
        $script:Root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $Root -Force
        # The real acknowledged list on this PC must not decide what these tests see.
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { }
    }

    It 'says None for a folder that does not exist, and for an empty one' {
        (Get-HLDashboardData -ReportRoot (Join-Path $TestDrive 'nope')).Overall | Should -Be 'None'
        (Get-HLDashboardData -ReportRoot $Root).Overall | Should -Be 'None'
    }

    It 'agrees with Show-HLDashboard about the same folder' {
        Add-Report -Root $Root -Command 'lockdown-audit' -Time $Now.AddHours(-2) -Verdict 'Stop' -Findings @((Get-Finding Red 'bad thing'), (Get-Finding Amber 'so-so'))
        Add-Report -Root $Root -Command 'scan-system' -Time $Now.AddHours(-1)
        Add-Report -Root $Root -Command 'weekly-review' -Time $Now.AddHours(-1)
        $data = Get-HLDashboardData -ReportRoot $Root
        $page = Show-HLDashboard -ReportRoot $Root -NoOpen -OutFile (Join-Path $TestDrive 'd.html') -PassThru 6>$null
        $data.Overall | Should -Be 'Stop'
        $data.Overall | Should -Be $page.Overall
        $data.Headline | Should -Be $page.Headline
        $data.Red | Should -Be $page.Red
        $data.Amber | Should -Be $page.Amber
        @($data.Open).Count | Should -Be 2
        $data.ReportRoot | Should -Be $Root
    }

    It 'is never Go when a report file is damaged' {
        foreach ($c in 'lockdown-audit', 'scan-system', 'weekly-review') { Add-Report -Root $Root -Command $c -Time $Now.AddHours(-1) }
        (Get-HLDashboardData -ReportRoot $Root).Overall | Should -Be 'Go'
        # In the same day folder as the reports, whatever the time of day the test runs at.
        Set-Content -LiteralPath (Join-Path $Root "$($Now.AddHours(-1).ToString('yyyy-MM-dd'))\000001-broken.json") -Value '{ not json'
        $data = Get-HLDashboardData -ReportRoot $Root
        $data.Overall | Should -Be 'Caution'
        ($data.Notes -join ' ') | Should -Match 'could not be read'
    }

    It 'changes nothing in the report folder' {
        Add-Report -Root $Root -Command 'scan-system' -Time $Now.AddHours(-1)
        $before = @(Get-ChildItem $Root -Recurse -File | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" })
        $null = Get-HLDashboardData -ReportRoot $Root
        @(Get-ChildItem $Root -Recurse -File | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.Ticks)" }) | Should -Be $before
    }
}

Describe 'Get-HLADashboardRow' {
    BeforeEach {
        $script:Root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $Root -Force
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { }
    }

    It 'says NO REPORTS, never GO, when nothing has been checked' {
        $row = Get-HLADashboardRow -Data (Get-HLDashboardData -ReportRoot $Root) -Now $Now
        $row.Banner.Word | Should -Be 'NO REPORTS'
        $row.Banner.Level | Should -Be 'None'
        @($row.Tiles).Count | Should -Be 3
        $row.Tiles | ForEach-Object { $_.LastRun | Should -Be 'never run' }
    }

    It 'shows the three regular checks with when they last ran' {
        # A fixed noon, so "5 minutes ago" is the same day at any time the test runs.
        $noon = (Get-Date).Date.AddHours(12)
        Add-Report -Root $Root -Command 'lockdown-audit' -Time $noon.AddDays(-3) -Verdict 'Caution' -Findings @((Get-Finding Amber 'x'))
        Add-Report -Root $Root -Command 'scan-system' -Time $noon.AddMinutes(-5)
        $row = Get-HLADashboardRow -Data (Get-HLDashboardData -ReportRoot $Root -Now $noon) -Now $noon
        $lock = $row.Tiles | Where-Object Command -eq 'lockdown-audit'
        $lock.Verdict | Should -Be 'CAUTION'
        $lock.AgeText | Should -Be '3 days ago'
        ($row.Tiles | Where-Object Command -eq 'scan-system').AgeText | Should -Be 'today'
        ($row.Tiles | Where-Object Command -eq 'weekly-review').LastRun | Should -Be 'never run'
        $row.Banner.Word | Should -Be 'CAUTION'
    }

    It 'lists an overridden STOP finding as open with its own level and override line, and the banner is CAUTION' {
        $over = [pscustomobject]@{ Id = 'repo-x'; Severity = 'Overridden'; Title = 'over one'; Detail = 'd'; Advice = 'a'; Source = 's'
            Fingerprint = 'fp'; OverrideReason = 'my own file'; OverrideMade = '2026-12-17'; OverrideExpires = '2027-01-16' }
        Add-Report -Root $Root -Command 'scan-repo' -Target 'C:\x' -Time $Now.AddMinutes(-10) -Verdict 'Caution' -Findings @($over)
        $row = Get-HLADashboardRow -Data (Get-HLDashboardData -ReportRoot $Root) -Now $Now
        $row.Banner.Word | Should -Be 'CAUTION'
        @($row.Open).Count | Should -Be 1
        $row.Open[0].Level | Should -Be 'Overridden'
        $row.Open[0].Override | Should -Be 'Overridden by you on 2026-12-17 until 2027-01-16: my own file'
        (InModuleScope HaltLaunchApp { (Get-HLAVerdictLook -Name 'Overridden').Word }) | Should -Be 'STOP'
    }

    It 'lists open findings with their key, and recent reports with the path of their text report' {
        Add-Report -Root $Root -Command 'check-repo' -Target 'https://github.com/a/b' -Time $Now.AddMinutes(-10) -Verdict 'Stop' -Findings @((Get-Finding Red 'red one'))
        $row = Get-HLADashboardRow -Data (Get-HLDashboardData -ReportRoot $Root) -Now $Now
        @($row.Open).Count | Should -Be 1
        $row.Open[0].Title | Should -Be 'red one'
        $row.Open[0].Level | Should -Be 'Red'
        $row.Open[0].Key | Should -Match '^[0-9a-f]{8}$'
        $row.Open[0].From | Should -Match 'check-repo'
        $row.Recent[0].TextPath | Should -Match 'check-repo\.txt$'
        Test-Path -LiteralPath $row.Recent[0].TextPath | Should -BeTrue
    }
}

Describe 'The dashboard screen' {
    BeforeEach {
        $script:Root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $Root -Force
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { }
    }

    It 'shows report text as plain text, whatever it contains' {
        $nasty = '<Button Content="x"/> {Binding Path} <script>alert(1)</script>'
        Add-Report -Root $Root -Command 'scan-repo' -Target 'C:\r' -Time $Now.AddMinutes(-1) -Verdict 'Stop' -Findings @((Get-Finding Red $nasty))
        $screen = InModuleScope HaltLaunchApp -Parameters @{ Root = $Root } {
            $view = Import-HLAXaml -Name 'Dashboard'
            Update-HLADashboardScreen -View $view -ReportRoot $Root
            $view
        }
        $text = Get-ShownText $screen
        $text | Should -Contain 'STOP'
        $text | Should -Contain $nasty
    }

    It 'shows NO REPORTS for an empty folder without failing' {
        $screen = InModuleScope HaltLaunchApp -Parameters @{ Root = $Root } {
            $view = Import-HLAXaml -Name 'Dashboard'
            Update-HLADashboardScreen -View $view -ReportRoot $Root
            $view
        }
        (Get-ShownText $screen) | Should -Contain 'NO REPORTS'
    }
}

Describe 'The dashboard with an Incomplete result' {
    BeforeEach {
        $script:Root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $Root -Force
        Mock -ModuleName HaltLaunch Get-HLDashboardAcknowledged { }
        Add-Report -Root $Root -Command 'lockdown-audit' -Time $Now.AddMinutes(-5) -Verdict 'Incomplete' -Findings @((Get-Finding Gap 'could not look' 'gap-id'), (Get-Finding Amber 'amber one' 'amber-id'))
    }

    It 'gives the word INCOMPLETE and the level Incomplete' {
        $row = Get-HLADashboardRow -Data (Get-HLDashboardData -ReportRoot $Root) -Now $Now
        $row.Banner.Word | Should -Be 'INCOMPLETE'
        $row.Banner.Level | Should -Be 'Incomplete'
        ($row.Tiles | Where-Object Command -eq 'lockdown-audit').Verdict | Should -Be 'INCOMPLETE'
        $row.Recent[0].Verdict | Should -Be 'INCOMPLETE'
        $row.Recent[0].Level | Should -Be 'Incomplete'
    }

    It 'shows the word and lists the Gap item as NOT CHECKED without an Acknowledge button' {
        $screen = InModuleScope HaltLaunchApp -Parameters @{ Root = $Root } {
            Initialize-HLAApplication
            $view = Import-HLAXaml -Name 'Dashboard'
            Update-HLADashboardScreen -View $view -ReportRoot $Root
            $view
        }
        $text = Get-ShownText $screen
        $text | Should -Contain 'INCOMPLETE'
        $text | Should -Contain 'NOT CHECKED'
        $text | Should -Contain 'could not look'
        $buttons = InModuleScope HaltLaunchApp -Parameters @{ Screen = $screen } {
            $panel = Get-HLAControl -Root $Screen -Name 'OpenPanel'
            foreach ($item in $panel.Children) {
                $n = 0
                foreach ($c in [System.Windows.LogicalTreeHelper]::GetChildren($item.Child)) {
                    if ($c -is [System.Windows.Controls.StackPanel]) { foreach ($b in $c.Children) { if ($b -is [System.Windows.Controls.Button]) { $n++ } } }
                }
                '{0}|{1}' -f $item.Child.Children[1].Text, $n
            }
        }
        $buttons | Should -Contain 'could not look|0'
        $buttons | Should -Contain 'amber one|1'
    }
}

Describe 'Acknowledging from the dashboard' {
    It 'builds the acknowledge and the undo call for Show-HLDashboard, never opening the browser' {
        InModuleScope HaltLaunchApp {
            $ack = ConvertTo-HLAAcknowledgeCall -Key '3fa9c1d2' -Reason 'known'
            $ack.Function | Should -Be 'Show-HLDashboard'
            $ack.Parameters.Accept | Should -Be '3fa9c1d2'
            $ack.Parameters.Reason | Should -Be 'known'
            $ack.Parameters.NoOpen | Should -BeTrue
            $undo = ConvertTo-HLAAcknowledgeCall -Key '3fa9c1d2' -Undo
            $undo.Parameters.Unaccept | Should -Be '3fa9c1d2'
            $undo.Parameters.NoOpen | Should -BeTrue
            $undo.Parameters.ContainsKey('Accept') | Should -BeFalse
            { ConvertTo-HLAAcknowledgeCall -Key '3fa9c1d2' -Reason ' ' } | Should -Throw 'A reason is needed.'
            { ConvertTo-HLAAcknowledgeCall -Key 'not-a-key' -Reason 'r' } | Should -Throw
        }
    }
}
