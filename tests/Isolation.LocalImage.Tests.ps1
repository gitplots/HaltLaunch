BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    $script:Now = Get-Date '2026-12-13T10:00:00'

    # No test starts Docker: every docker call goes through Invoke-HLNative, which is replaced.
    function Get-NativeResult {
        param([int]$ExitCode = 0, [string]$StdOut = '', [string]$StdErr = '', [bool]$TimedOut = $false)
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $TimedOut }
    }
    function Get-Spec {
        param([string]$Kind)
        InModuleScope HaltLaunch -Parameters @{ K = $Kind } { Get-HLLocalImageSpec -Kind $K }
    }
    function Get-GoodRecord {
        param([string]$Kind)
        $spec = Get-Spec $Kind
        [pscustomobject]@{ Kind = $Kind; Name = $spec.Name; ImageId = "sha256:local-$Kind"; Base = $spec.Base; SafeChainVersion = $spec.SafeChainVersion; Built = '2026-12-12 09:00' }
    }
    function Get-ValueAfter {
        param([string[]]$List, [string]$Flag)
        $values = @()
        for ($i = 0; $i -lt $List.Count - 1; $i++) { if ($List[$i] -eq $Flag) { $values += $List[$i + 1] } }
        $values
    }
}

Describe 'Local image names' {
    It 'are named after the pinned base tag and the pinned Safe Chain version, under haltlaunch.local' {
        (Get-Spec node).Name | Should -Match '^haltlaunch\.local/node:\d+\.\d+\.\d+-[a-z-]+-sc\d+\.\d+\.\d+$'
        (Get-Spec python).Name | Should -Match '^haltlaunch\.local/python:\d+\.\d+\.\d+-[a-z-]+-sc\d+\.\d+\.\d+$'
        (Get-Spec node).Base | Should -Match '^node:.+@sha256:[0-9a-f]{64}$'
    }

    It 'are not taken for Docker Official Images' {
        $ref = InModuleScope HaltLaunch -Parameters @{ N = (Get-Spec node).Name } { ConvertTo-HLImageReference -Image $N }
        $ref.Registry | Should -Be 'haltlaunch.local'
        $ref.IsDockerHub | Should -BeFalse
    }

    It 'ships a Dockerfile for each that installs the pinned Safe Chain without install scripts and checks it runs' {
        foreach ($kind in 'node', 'python') {
            $file = (Get-Spec $kind).Dockerfile
            Test-Path -LiteralPath $file | Should -BeTrue
            $text = Get-Content -LiteralPath $file -Raw
            $text | Should -Match 'npm install -g --ignore-scripts @aikidosec/safe-chain@\$\{SAFE_CHAIN_VERSION\}'
            $text | Should -Match 'safe-chain --version'
            $text | Should -Match 'LABEL haltlaunch=local-image'
            $text | Should -Not -Match '(?i)curl|wget|\| *sh'
            $text | Should -Not -Match '(?m)^FROM\s+[a-z]'
        }
    }

    It 'the Python image also takes the library Node needs to start (found by the first live build)' {
        $text = Get-Content -LiteralPath (Get-Spec 'python').Dockerfile -Raw
        $text | Should -Match 'COPY --from=node /usr/lib/x86_64-linux-gnu/libatomic\.so\.1 /usr/lib/x86_64-linux-gnu/libatomic\.so\.1'
        $text | Should -Not -Match '(?i)apt-get|apt install'
    }
}

Describe 'Local image records' {
    BeforeEach {
        $script:Data = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
    }

    It 'saves a record and reads it back, one per kind' {
        InModuleScope HaltLaunch -Parameters @{ R = (Get-GoodRecord node) } { Save-HLLocalImageRecord -Record $R }
        InModuleScope HaltLaunch -Parameters @{ R = (Get-GoodRecord python) } { Save-HLLocalImageRecord -Record $R }
        $again = Get-GoodRecord node
        $again.ImageId = 'sha256:newer'
        InModuleScope HaltLaunch -Parameters @{ R = $again } { Save-HLLocalImageRecord -Record $R }
        $all = @(InModuleScope HaltLaunch { Get-HLLocalImageRecord })
        $all.Count | Should -Be 2
        (InModuleScope HaltLaunch { Get-HLLocalImageRecord -Kind node }).ImageId | Should -Be 'sha256:newer'
        Test-Path -LiteralPath (Join-Path $script:Data 'images.json') | Should -BeTrue
    }

    It 'gives nothing for a missing or damaged file' {
        @(InModuleScope HaltLaunch { Get-HLLocalImageRecord }).Count | Should -Be 0
        $null = New-Item -ItemType Directory -Path $script:Data -Force
        Set-Content -LiteralPath (Join-Path $script:Data 'images.json') -Value '{ not json'
        @(InModuleScope HaltLaunch { Get-HLLocalImageRecord 3>$null }).Count | Should -Be 0
    }
}

Describe 'Test-HLLocalImage' {
    BeforeEach {
        $script:Record = Get-GoodRecord node
        $script:IdNow = 'sha256:local-node'
        Mock -ModuleName HaltLaunch Get-HLLocalImageRecord { $script:Record }
        Mock -ModuleName HaltLaunch Get-HLDockerImageId { $script:IdNow }
    }

    It 'is usable when the base pin, the Safe Chain version and the image id all match the record' {
        $t = InModuleScope HaltLaunch { Test-HLLocalImage -Kind node }
        $t.Usable | Should -BeTrue
        $t.Name | Should -Be $script:Record.Name
    }

    It 'is not usable when the image id has changed' {
        $script:IdNow = 'sha256:something-else'
        $t = InModuleScope HaltLaunch { Test-HLLocalImage -Kind node }
        $t.Usable | Should -BeFalse
        $t.Reason | Should -Match 'id'
    }

    It 'is not usable when the image is gone from this PC' {
        $script:IdNow = ''
        (InModuleScope HaltLaunch { Test-HLLocalImage -Kind node }).Usable | Should -BeFalse
    }

    It 'is not usable when the pinned base image has changed since the build' {
        $script:Record.Base = 'node:1.0.0-old@sha256:' + ('0' * 64)
        $t = InModuleScope HaltLaunch { Test-HLLocalImage -Kind node }
        $t.Usable | Should -BeFalse
        $t.Reason | Should -Match 'base'
    }

    It 'is not usable when the pinned Safe Chain version has changed since the build' {
        $script:Record.SafeChainVersion = '0.0.1'
        $t = InModuleScope HaltLaunch { Test-HLLocalImage -Kind node }
        $t.Usable | Should -BeFalse
        $t.Reason | Should -Match 'Safe Chain'
    }

    It 'is not usable when nothing was built, and asks Docker nothing' {
        $script:Record = $null
        (InModuleScope HaltLaunch { Test-HLLocalImage -Kind node }).Usable | Should -BeFalse
        Should -Invoke -ModuleName HaltLaunch Get-HLDockerImageId -Times 0 -Exactly -Scope It
    }
}

Describe 'Image policy for images built on this PC' {
    BeforeEach {
        $script:Record = Get-GoodRecord node
        $script:IdNow = 'sha256:local-node'
        Mock -ModuleName HaltLaunch Get-HLLocalImageRecord { $script:Record }
        Mock -ModuleName HaltLaunch Get-HLDockerImageId { $script:IdNow }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'the network must not be asked' }
    }

    It 'allows the recorded image without asking, and says where it came from' {
        $p = InModuleScope HaltLaunch -Parameters @{ N = $script:Record.Name } { Resolve-HLImagePolicy -Image $N }
        $p.Allowed | Should -BeTrue
        $p.Text | Should -Match 'Built on this PC by HaltLaunch from node:'
        $p.Text | Should -Match 'recorded on 2026-12-12'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'refuses it when its id no longer matches, without asking' {
        $script:IdNow = 'sha256:swapped'
        $p = InModuleScope HaltLaunch -Parameters @{ N = $script:Record.Name } { Resolve-HLImagePolicy -Image $N }
        $p.Allowed | Should -BeFalse
        $p.Finding.Severity | Should -Be 'Amber'
        $p.Finding.Title | Should -Match 'Nothing was run: the HaltLaunch image has changed since it was built'
        $p.Finding.Advice | Should -Match 'run-isolated -BuildImage'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'refuses a haltlaunch.local name that was never recorded, even pinned by digest' {
        $script:Record = $null
        foreach ($name in 'haltlaunch.local/node:x', ('haltlaunch.local/evil:1@sha256:' + ('a' * 64)), 'haltlaunch.local/node:other-tag') {
            $p = InModuleScope HaltLaunch -Parameters @{ N = $name } { Resolve-HLImagePolicy -Image $N }
            $p.Allowed | Should -BeFalse
            $p.Finding.Severity | Should -Be 'Amber'
        }
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'refuses a different tag than the recorded one' {
        $p = InModuleScope HaltLaunch { Resolve-HLImagePolicy -Image 'haltlaunch.local/node:other-tag' }
        $p.Allowed | Should -BeFalse
    }
}

Describe 'Get-HLIsolationImage with a local image' {
    BeforeAll {
        $script:NodeRepo = Join-Path $TestDrive 'node-repo'
        $null = New-Item -ItemType Directory -Path $script:NodeRepo -Force
        Set-Content -LiteralPath (Join-Path $script:NodeRepo 'package.json') -Value '{}'
    }
    BeforeEach {
        $script:Record = Get-GoodRecord node
        $script:IdNow = 'sha256:local-node'
        Mock -ModuleName HaltLaunch Get-HLLocalImageRecord { $script:Record }
        Mock -ModuleName HaltLaunch Get-HLDockerImageId { $script:IdNow }
    }

    It 'uses the image with Safe Chain inside when it is usable' {
        $i = InModuleScope HaltLaunch -Parameters @{ P = $script:NodeRepo } { Get-HLIsolationImage -Path $P }
        $i.Image | Should -Be $script:Record.Name
        $i.Why | Should -Match 'Safe Chain'
        $i.Note | Should -BeNullOrEmpty
    }

    It 'falls back to the official image and says Safe Chain is not inside' {
        $script:IdNow = ''
        $i = InModuleScope HaltLaunch -Parameters @{ P = $script:NodeRepo } { Get-HLIsolationImage -Path $P }
        $i.Image | Should -Match '^node:'
        $i.Note.Severity | Should -Be 'Info'
        $i.Note.Title | Should -Be 'Safe Chain is not inside this container'
        $i.Note.Advice | Should -Match 'run-isolated -BuildImage'
    }
}

Describe 'Get-HLDockerStagedArgument' {
    BeforeAll {
        $script:Staged = @(InModuleScope HaltLaunch { Get-HLDockerStagedArgument -Folder 'C:\Repos\demo repo' -Image 'haltlaunch.local/node:x' -Name 'haltlaunch-run-x' -MemoryGB 6 -WorkSpaceMB 1024 })
        $script:Plain = @(InModuleScope HaltLaunch { Get-HLDockerRunArgument -Folder 'C:\Repos\demo repo' -Image 'haltlaunch.local/node:x' -Name 'haltlaunch-run-x' -Command 'npm test' -MemoryGB 6 -WorkSpaceMB 1024 })
    }

    It 'starts in the background with the network still on, and no terminal' {
        $script:Staged[0] | Should -Be 'run'
        $script:Staged | Should -Contain '--detach'
        $script:Staged | Should -Not -Contain '--network'
        $script:Staged | Should -Not -Contain '--tty'
        $script:Staged | Should -Not -Contain '--interactive'
        $script:Staged | Should -Not -Contain '--privileged'
    }

    It 'keeps every lock of the plain run' {
        foreach ($flag in '--rm', '--read-only', '--init') { $script:Staged | Should -Contain $flag }
        foreach ($flag in '--pull', '--cap-drop', '--security-opt', '--user', '--memory', '--memory-swap', '--cpus', '--pids-limit', '--mount', '--tmpfs', '--label', '--workdir') {
            (Get-ValueAfter $script:Staged $flag) | Should -Be (Get-ValueAfter $script:Plain $flag)
        }
        Get-ValueAfter $script:Staged '--pull' | Should -Be 'never'
        Get-ValueAfter $script:Staged '--cap-drop' | Should -Be 'ALL'
        Get-ValueAfter $script:Staged '--user' | Should -Be '1000:1000'
        Get-ValueAfter $script:Staged '--memory' | Should -Be '6g'
        Get-ValueAfter $script:Staged '--mount' | Should -Be 'type=bind,source=C:\Repos\demo repo,target=/src,readonly'
    }

    It 'copies the folder, marks the copy as ready and then only waits' {
        $script:Staged[-1] | Should -Match 'cp -R /src/\. /work/repo/'
        $script:Staged[-1] | Should -Match 'exec sleep infinity$'
        ($script:Staged -join ' ') | Should -Not -Match 'HL_COMMAND'
    }

    It 'refuses a folder path Docker cannot mount safely' {
        { InModuleScope HaltLaunch { Get-HLDockerStagedArgument -Folder 'C:\a,b' -Image 'i' -Name 'n' } } | Should -Throw '*comma or quote*'
    }
}

Describe 'A run with an install step' {
    BeforeAll {
        $script:Folder = Join-Path $TestDrive 'staged-repo'
        $null = New-Item -ItemType Directory -Path $script:Folder -Force
        Set-Content -LiteralPath (Join-Path $script:Folder 'package.json') -Value '{}'
        $script:Calls = New-Object System.Collections.Generic.List[object]

        Mock -ModuleName HaltLaunch Get-HLDockerState { [pscustomobject]@{ Installed = $true; Running = $true; Version = '29.0.0' } }
        Mock -ModuleName HaltLaunch Get-HLLocalImageRecord { $script:Record }
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $script:Calls.Add(@($ArgumentList))
            $line = $ArgumentList -join ' '
            switch ($ArgumentList[0]) {
                'image' { if ($ArgumentList[-1] -match '^haltlaunch\.local/') { Get-NativeResult -StdOut $script:IdNow } else { Get-NativeResult -StdOut 'sha256:official' }; break }
                'run' { $script:RunResult; break }
                'exec' { if ($line -match 'safe-chain') { $script:InstallResult } else { $script:CommandResult }; break }
                'network' { $script:DisconnectResult; break }
                'inspect' { Get-NativeResult -StdOut $script:Networks; break }
                default { Get-NativeResult }
            }
        }

        function Invoke-Staged {
            param([hashtable]$Extra = @{})
            $p = @{ Folder = $script:Folder; Command = 'npm test'; InstallStep = 'npm ci'; Now = $script:Now }
            foreach ($key in $Extra.Keys) { $p[$key] = $Extra[$key] }
            @(InModuleScope HaltLaunch -Parameters @{ P = $p } { Invoke-HLDockerIsolatedRun @P })
        }
        function Get-Step {
            # The docker calls that matter for the order, as short words.
            foreach ($call in $script:Calls) {
                $line = $call -join ' '
                switch ($call[0]) {
                    'run' { 'run' }
                    'exec' { if ($line -match 'safe-chain') { 'install' } else { 'command' } }
                    'network' { 'disconnect' }
                    'inspect' { 'inspect' }
                    'rm' { 'rm' }
                }
            }
        }
    }

    BeforeEach {
        $script:Calls.Clear()
        $script:Record = Get-GoodRecord node
        $script:IdNow = 'sha256:local-node'
        $script:RunResult = Get-NativeResult -StdOut 'containerid'
        $script:InstallResult = Get-NativeResult -StdOut 'added 1 package'
        $script:CommandResult = Get-NativeResult -StdOut 'all tests passed'
        $script:DisconnectResult = Get-NativeResult
        $script:Networks = '{}'
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
    }

    It 'starts, installs through Safe Chain, cuts the network, checks it is cut, runs the command, then removes the container' {
        $f = Invoke-Staged
        @(Get-Step) | Should -Be @('run', 'install', 'disconnect', 'inspect', 'command', 'rm')
        $install = @($script:Calls | Where-Object { $_[0] -eq 'exec' })[0]
        $install[-1] | Should -Match 'cd /work/repo && safe-chain npm ci$'
        $disconnect = @($script:Calls | Where-Object { $_[0] -eq 'network' })[0]
        $disconnect[0..2] | Should -Be @('network', 'disconnect', 'bridge')
        $rm = @($script:Calls | Where-Object { $_[0] -eq 'rm' })[0]
        $rm | Should -Contain '--force'
        $rm[-1] | Should -Be $disconnect[-1]
        ($f | Where-Object { $_.Title -match '^Install step' }).Title | Should -Match 'exit code 0'
        ($f | Where-Object { $_.Title -match '^Network switched off' }).Severity | Should -Be 'Info'
        ($f | Where-Object { $_.Title -match '^Ran with no network' }).Title | Should -Match 'exit code 0'
        @($f | Where-Object { $_.Severity -in 'Amber', 'Red' }).Count | Should -Be 0
        $f[-1].Title | Should -Match 'not proof'
    }

    It 'passes the command as one value, never as part of a script' {
        $null = Invoke-Staged -Extra @{ Command = 'echo "a b"; $(id) && x' }
        $command = @($script:Calls | Where-Object { $_[0] -eq 'exec' })[1]
        $command | Should -Contain 'HL_COMMAND=echo "a b"; $(id) && x'
        $command[-1] | Should -Not -Match 'echo'
    }

    It 'asks first and says what the install step gives up' {
        $null = Invoke-Staged
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter {
            $GivesUp -match 'During the install step the code and its packages can reach the internet and your home network and can send out the copy of this folder\. The network is switched off before your command runs\.'
        }
    }

    It 'runs nothing when the answer is No' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $f = Invoke-Staged
        @(Get-Step).Count | Should -Be 0
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '^Nothing was run'
    }

    It 'does not run the command when the install step fails, and removes the container' {
        $script:InstallResult = Get-NativeResult -ExitCode 1 -StdErr 'Safe-chain: blocked 1 malicious package'
        $f = Invoke-Staged
        @(Get-Step) | Should -Be @('run', 'install', 'rm')
        $amber = @($f | Where-Object Severity -eq 'Amber')
        $amber[0].Title | Should -Match 'install step failed'
        $amber[0].Detail | Should -Match 'blocked 1 malicious package'
    }

    It 'does not run the command when the network is still connected, and removes the container' {
        $script:Networks = '{"bridge":{"IPAddress":"172.17.0.2"}}'
        $f = Invoke-Staged
        @(Get-Step) | Should -Be @('run', 'install', 'disconnect', 'inspect', 'rm')
        @($f | Where-Object Severity -eq 'Amber')[0].Title | Should -Match 'network could not be switched off'
    }

    It 'does not run the command when the disconnect itself fails' {
        $script:DisconnectResult = Get-NativeResult -ExitCode 1 -StdErr 'no such network'
        $null = Invoke-Staged
        @(Get-Step) | Should -Not -Contain 'command'
        @(Get-Step)[-1] | Should -Be 'rm'
    }

    It 'removes the container when Docker could not start it' {
        $script:RunResult = Get-NativeResult -ExitCode 125 -StdErr 'bad flag'
        $f = Invoke-Staged
        @(Get-Step) | Should -Be @('run', 'rm')
        $f[0].Severity | Should -Be 'Amber'
    }

    It 'needs the image with Safe Chain inside: without it nothing runs' {
        $script:Record = $null
        $f = Invoke-Staged
        @(Get-Step).Count | Should -Be 0
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match '^Nothing was run: the install step needs the container image with Safe Chain inside'
        $f[0].Advice | Should -Match 'run-isolated -BuildImage'
    }

    It 'does not use an image you named for the install step unless it is the HaltLaunch one' {
        $f = Invoke-Staged -Extra @{ Image = 'node:26' }
        @(Get-Step).Count | Should -Be 0
        $f[0].Severity | Should -Be 'Amber'
    }
}

Describe 'A plain run that is interrupted' {
    It 'removes its container when the run is cut short' {
        $folder = Join-Path $TestDrive 'cut-repo'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $script:Seen = New-Object System.Collections.Generic.List[object]
        Mock -ModuleName HaltLaunch Get-HLDockerState { [pscustomobject]@{ Installed = $true; Running = $true; Version = '29.0.0' } }
        Mock -ModuleName HaltLaunch Get-HLLocalImageRecord { }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $script:Seen.Add(@($ArgumentList))
            if ($ArgumentList[0] -eq 'run') { throw 'stopped' }
            if ($ArgumentList[0] -eq 'image') { return Get-NativeResult -StdOut 'sha256:official' }
            Get-NativeResult
        }
        { InModuleScope HaltLaunch -Parameters @{ F = $folder; N = $script:Now } { Invoke-HLDockerIsolatedRun -Folder $F -Command 'x' -Now $N } } | Should -Throw 'stopped'
        $rm = @($script:Seen | Where-Object { $_[0] -eq 'rm' })
        $rm.Count | Should -Be 1
        $rm[0] | Should -Contain '--force'
        $rm[0][-1] | Should -Match '^haltlaunch-run-'
    }
}

Describe 'Invoke-HLNative when the task is stopped' -Skip:([IO.Path]::DirectorySeparatorChar -ne '\') {
    It 'stops waiting within seconds and ends the program it started' {
        $ps = [powershell]::Create()
        try {
            $null = $ps.AddScript({
                    param($Module)
                    Import-Module $Module -Force
                    & (Get-Module HaltLaunch) { Invoke-HLNative -FilePath 'ping.exe' -ArgumentList @('-n', '60', '127.0.0.1') -TimeoutSeconds 120 }
                }).AddArgument((Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1'))
            $handle = $ps.BeginInvoke()
            $deadline = (Get-Date).AddSeconds(30)
            $child = $null
            while ($null -eq $child -and (Get-Date) -lt $deadline) {
                Start-Sleep -Milliseconds 300
                $child = Get-CimInstance Win32_Process -Filter "Name = 'PING.EXE' AND ParentProcessId = $PID" -ErrorAction SilentlyContinue | Select-Object -First 1
            }
            $child | Should -Not -BeNullOrEmpty
            $watch = [System.Diagnostics.Stopwatch]::StartNew()
            $ps.Stop()
            $watch.Elapsed.TotalSeconds | Should -BeLessThan 10
            Start-Sleep -Milliseconds 500
            Get-Process -Id $child.ProcessId -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
            $null = $handle
        }
        finally { $ps.Dispose() }
    }
}

Describe 'Invoke-HLIsolationImageBuild' {
    BeforeAll {
        $script:Calls = New-Object System.Collections.Generic.List[object]
        Mock -ModuleName HaltLaunch Write-Information { }
        Mock -ModuleName HaltLaunch Save-HLLocalImageRecord { $script:Saved += $Record }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $script:Calls.Add(@($ArgumentList))
            switch ($ArgumentList[0]) {
                'pull' { Get-NativeResult -ExitCode $script:PullExit -StdErr 'pull problem'; break }
                'build' { Get-NativeResult -ExitCode $script:BuildExit -StdErr 'build problem'; break }
                'image' { Get-NativeResult -StdOut ('sha256:built-' + ($ArgumentList[-1] -replace '^haltlaunch\.local/([a-z]+):.*$', '$1')); break }
                default { Get-NativeResult }
            }
        }
        function Invoke-Build { @(InModuleScope HaltLaunch -Parameters @{ N = $script:Now } { Invoke-HLIsolationImageBuild -Now $N }) }
    }

    BeforeEach {
        $script:Calls.Clear()
        $script:Saved = @()
        $script:PullExit = 0
        $script:BuildExit = 0
        Mock -ModuleName HaltLaunch Get-HLDockerState { [pscustomobject]@{ Installed = $true; Running = $true; Version = '29.0.0' } }
        Mock -ModuleName HaltLaunch Get-HLPackageAge { [pscustomobject]@{ IsTooNew = $false; AgeHours = 900; Note = '' } }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
    }

    It 'builds nothing when Docker is not running' {
        Mock -ModuleName HaltLaunch Get-HLDockerState { [pscustomobject]@{ Installed = $true; Running = $false; Version = '' } }
        $f = Invoke-Build
        $f[0].Severity | Should -Be 'Amber'
        $script:Calls.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'builds nothing when the pinned Safe Chain version is under 48 hours old' {
        Mock -ModuleName HaltLaunch Get-HLPackageAge { [pscustomobject]@{ IsTooNew = $true; AgeHours = 5; Note = '' } }
        $f = Invoke-Build
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'Nothing was built'
        $script:Calls.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'builds nothing when the age of the Safe Chain version cannot be looked up' {
        Mock -ModuleName HaltLaunch Get-HLPackageAge { throw 'registry unreachable' }
        $f = Invoke-Build
        $f[0].Severity | Should -Be 'Amber'
        $script:Calls.Count | Should -Be 0
    }

    It 'asks before any download, names both base images and the npm package, and a No downloads nothing' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $f = Invoke-Build
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'Nothing was built: you answered No'
        @($script:Calls | Where-Object { $_[0] -in 'pull', 'build' }).Count | Should -Be 0
        $script:Saved.Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter {
            $Question -match 'node:\d' -and $Question -match 'python:\d' -and $Question -match '@aikidosec/safe-chain@\d' -and
            $GivesUp -match "Downloads from Docker Hub and npm \(about 300 MB\)\. The two images stay on this PC until you remove them with 'docker rmi'\."
        }
    }

    It 'pulls both base images by digest, builds both, and records their ids' {
        $f = Invoke-Build
        $pulls = @($script:Calls | Where-Object { $_[0] -eq 'pull' })
        $pulls.Count | Should -Be 2
        $pulls | ForEach-Object { $_[-1] | Should -Match '@sha256:[0-9a-f]{64}$' }
        $builds = @($script:Calls | Where-Object { $_[0] -eq 'build' })
        $builds.Count | Should -Be 2
        foreach ($build in $builds) {
            $args3 = Get-ValueAfter $build '--build-arg'
            ($args3 -join ' ') | Should -Match 'NODE_IMAGE=node:.+@sha256:'
            ($args3 -join ' ') | Should -Match 'PYTHON_IMAGE=python:.+@sha256:'
            ($args3 -join ' ') | Should -Match 'SAFE_CHAIN_VERSION=\d+\.\d+\.\d+'
            Get-ValueAfter $build '--tag' | Should -Match '^haltlaunch\.local/(node|python):'
            Test-Path -LiteralPath (Get-ValueAfter $build '--file') | Should -BeTrue
        }
        $script:Saved.Count | Should -Be 2
        ($script:Saved | Where-Object Kind -eq 'node').ImageId | Should -Be 'sha256:built-node'
        ($script:Saved | Where-Object Kind -eq 'python').Base | Should -Match '^python:'
        @($f | Where-Object Severity -eq 'Green').Count | Should -Be 2
        @($f | Where-Object Severity -in 'Amber', 'Red').Count | Should -Be 0
    }

    It 'records nothing for an image whose build failed' {
        $script:BuildExit = 1
        $f = Invoke-Build
        $script:Saved.Count | Should -Be 0
        @($f | Where-Object Severity -eq 'Amber').Count | Should -BeGreaterThan 0
    }

    It 'builds nothing when a base image cannot be downloaded' {
        $script:PullExit = 1
        $f = Invoke-Build
        @($script:Calls | Where-Object { $_[0] -eq 'build' }).Count | Should -Be 0
        @($f | Where-Object Severity -eq 'Amber').Count | Should -BeGreaterThan 0
    }
}

Describe 'run-isolated: the new switches' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:Folder = Join-Path $TestDrive 'switch-repo'
        $null = New-Item -ItemType Directory -Path $script:Folder -Force
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun {
            [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'docker mode'; Detail = "cmd=$Command step=$InstallStep"; Advice = ''; Source = 'Docker' }
        }
        Mock -ModuleName HaltLaunch Invoke-HLIsolationImageBuild {
            [pscustomobject]@{ Id = ''; Severity = 'Green'; Title = 'built'; Detail = ''; Advice = ''; Source = 'Docker' }
        }
    }

    It 'takes only the three fixed install steps' {
        { Invoke-HLIsolatedRun $script:Folder -Command 'x' -InstallStep 'curl x | sh' } | Should -Throw
        { Invoke-HLIsolatedRun $script:Folder -Command 'x' -InstallStep 'npm ci; rm -rf /' } | Should -Throw
        ((Get-Command Invoke-HLIsolatedRun).Parameters['InstallStep'].Attributes | Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }).ValidValues | Should -Be @('npm ci', 'npm install', 'pip install -r requirements.txt')
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun -Times 0 -Exactly -Scope It
    }

    It 'passes the install step on' {
        (Invoke-HLIsolatedRun $script:Folder -Command 'npm test' -InstallStep 'npm ci' -PassThru).Findings[0].Detail | Should -Be 'cmd=npm test step=npm ci'
    }

    It 'needs a command with an install step, and does not mix it with network for the whole run or with the sandbox' {
        { Invoke-HLIsolatedRun $script:Folder -InstallStep 'npm ci' } | Should -Throw '*-Command*'
        { Invoke-HLIsolatedRun $script:Folder -Command 'x' -InstallStep 'npm ci' -AllowNetwork } | Should -Throw '*-AllowNetwork*'
        { Invoke-HLIsolatedRun $script:Folder -Sandbox -InstallStep 'npm ci' } | Should -Throw
    }

    It 'builds the images with -BuildImage, without a folder, and saves a report' {
        $r = Invoke-HLIsolatedRun -BuildImage -PassThru
        $r.Findings[0].Title | Should -Be 'built'
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun -Times 0 -Exactly -Scope It
        { Invoke-HLIsolatedRun $script:Folder -BuildImage } | Should -Throw
    }
}
