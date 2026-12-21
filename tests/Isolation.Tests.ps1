BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    # The antivirus is mocked: no test depends on this PC's real product.
    Mock -ModuleName HaltLaunch Get-HLAntivirusProduct { [pscustomobject]@{ Name = 'Bitdefender Antivirus'; Enabled = $true } }
    InModuleScope HaltLaunch { $script:AntivirusCache = $null }
    $script:Now = Get-Date '2026-12-13T10:00:00'

    # No test starts Docker or Windows Sandbox: every outside call is replaced.
    function Get-NativeResult {
        param([int]$ExitCode = 0, [string]$StdOut = '', [string]$StdErr = '', [bool]$TimedOut = $false)
        [pscustomobject]@{ ExitCode = $ExitCode; StdOut = $StdOut; StdErr = $StdErr; TimedOut = $TimedOut }
    }
}

Describe 'Get-HLIsolationImage' {
    It 'ships default images that are official and pinned by tag and digest' {
        $images = Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\HaltLaunch\Data\isolation-images.json') -Raw | ConvertFrom-Json
        $images.node | Should -Match '^node:\d+\.\d+\.\d+-[a-z-]+@sha256:[0-9a-f]{64}$'
        $images.python | Should -Match '^python:\d+\.\d+\.\d+-[a-z-]+@sha256:[0-9a-f]{64}$'
    }

    It 'picks Node for a folder with a package.json and Python otherwise' {
        $node = Join-Path $TestDrive 'node-repo'
        $other = Join-Path $TestDrive 'other-repo'
        $null = New-Item -ItemType Directory -Path $node, $other -Force
        Set-Content -LiteralPath (Join-Path $node 'package.json') -Value '{}'
        # No image built on this PC: the test must not depend on what this PC has.
        Mock -ModuleName HaltLaunch Test-HLLocalImage { [pscustomobject]@{ Usable = $false; Image = ''; Reason = 'not built' } }
        (InModuleScope HaltLaunch -Parameters @{ P = $node } { Get-HLIsolationImage -Path $P }).Image | Should -Match '^node:'
        (InModuleScope HaltLaunch -Parameters @{ P = $other } { Get-HLIsolationImage -Path $P }).Image | Should -Match '^python:'
    }
}

Describe 'Get-HLDockerRunArgument' {
    BeforeAll {
        function Get-RunArgument {
            param([hashtable]$Extra = @{})
            $p = @{ Folder = 'C:\Repos\demo repo'; Image = 'node:1.2.3'; Name = 'haltlaunch-run-x'; Command = 'npm test' }
            foreach ($key in $Extra.Keys) { $p[$key] = $Extra[$key] }
            @(InModuleScope HaltLaunch -Parameters @{ P = $p } { Get-HLDockerRunArgument @P })
        }
        function Get-ValueAfter {
            param([string[]]$List, [string]$Flag)
            $values = @()
            for ($i = 0; $i -lt $List.Count - 1; $i++) { if ($List[$i] -eq $Flag) { $values += $List[$i + 1] } }
            $values
        }
    }

    It 'has no network, is not root, drops every capability and cannot gain privileges' {
        $a = Get-RunArgument
        Get-ValueAfter $a '--network' | Should -Be 'none'
        Get-ValueAfter $a '--cap-drop' | Should -Be 'ALL'
        Get-ValueAfter $a '--security-opt' | Should -Be 'no-new-privileges'
        Get-ValueAfter $a '--user' | Should -Be '1000:1000'
        $a | Should -Contain '--read-only'
        $a | Should -Contain '--rm'
        $a | Should -Not -Contain '--privileged'
    }

    It 'never downloads an image by itself' {
        Get-ValueAfter (Get-RunArgument) '--pull' | Should -Be 'never'
    }

    It 'mounts only the folder, read-only, and nothing else from the PC' {
        $a = Get-RunArgument
        $mounts = @(Get-ValueAfter $a '--mount')
        $mounts.Count | Should -Be 1
        $mounts[0] | Should -Be 'type=bind,source=C:\Repos\demo repo,target=/src,readonly'
        $a | Should -Not -Contain '-v'
        $a | Should -Not -Contain '--volume'
        ($a -join ' ') | Should -Not -Match 'docker\.sock'
    }

    It 'limits memory, CPU and processes' {
        $a = Get-RunArgument @{ MemoryGB = 6; WorkSpaceMB = 512 }
        Get-ValueAfter $a '--memory' | Should -Be '6g'
        Get-ValueAfter $a '--memory-swap' | Should -Be '6g'
        Get-ValueAfter $a '--pids-limit' | Should -Be '512'
        Get-ValueAfter $a '--cpus' | Should -Be '2'
        @(Get-ValueAfter $a '--tmpfs')[0] | Should -Match '^/work:.*size=512m,uid=1000'
    }

    It 'passes the command as data, not as part of the shell line' {
        $a = Get-RunArgument @{ Command = 'echo "a b"; ls' }
        Get-ValueAfter $a '--env' | Should -Contain 'HL_COMMAND=echo "a b"; ls'
        $a[-1] | Should -Not -Match 'echo'
        $a[-1] | Should -Match 'cp -R /src/\. /work/repo/'
    }

    It 'leaves the network on only with -AllowNetwork' {
        Get-RunArgument @{ AllowNetwork = $true } | Should -Not -Contain '--network'
    }

    It 'opens a shell with a terminal when interactive' {
        $a = Get-RunArgument @{ Command = ''; Interactive = $true }
        $a | Should -Contain '--tty'
        Get-ValueAfter $a '--env' | Should -Contain 'HL_COMMAND=exec sh'
    }

    It 'refuses a folder path or command that would break the options' {
        { Get-RunArgument @{ Folder = 'C:\a,b' } } | Should -Throw '*comma or quote*'
        { Get-RunArgument @{ Command = "a`nb" } } | Should -Throw '*single line*'
    }
}

Describe 'Invoke-HLDockerIsolatedRun' {
    BeforeAll {
        $script:Folder = Join-Path $TestDrive 'repo'
        $null = New-Item -ItemType Directory -Path $script:Folder -Force
        Set-Content -LiteralPath (Join-Path $script:Folder 'package.json') -Value '{}'
        $script:Calls = New-Object System.Collections.Generic.List[object]

        Mock -ModuleName HaltLaunch Get-HLDockerState { $script:State }
        # No image built on this PC counts in these tests, whatever is really there.
        Mock -ModuleName HaltLaunch Get-HLLocalImageRecord { }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            $script:Calls.Add(@($ArgumentList))
            switch ($ArgumentList[0]) {
                'image' { if ($script:ImagePresent) { Get-NativeResult -StdOut 'sha256:abc123' } else { Get-NativeResult -ExitCode 1 }; break }
                'pull' { $script:ImagePresent = $script:PullWorks; Get-NativeResult -ExitCode $(if ($script:PullWorks) { 0 } else { 1 }) -StdErr 'pull failed'; break }
                'run' { $script:RunResult; break }
                default { Get-NativeResult }
            }
        }
        Mock -ModuleName HaltLaunch Start-HLDockerInteractive { 0 }
        Mock -ModuleName HaltLaunch Write-Information { }

        function Invoke-TestRun {
            param([hashtable]$Extra = @{})
            $p = @{ Folder = $script:Folder; Command = 'npm test'; Now = $script:Now }
            foreach ($key in $Extra.Keys) { $p[$key] = $Extra[$key] }
            @(InModuleScope HaltLaunch -Parameters @{ P = $p } { Invoke-HLDockerIsolatedRun @P })
        }
    }

    BeforeEach {
        $script:Calls.Clear()
        $script:State = [pscustomobject]@{ Installed = $true; Running = $true; Version = '29.0.0' }
        $script:ImagePresent = $true
        $script:PullWorks = $true
        $script:RunResult = Get-NativeResult -StdOut 'all tests passed'
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        Mock -ModuleName HaltLaunch Test-HLInteractiveConsole { $true }
    }

    It 'runs the command and reports the exit code, the locks, the image id and the output' {
        $f = Invoke-TestRun
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'exit code 0'
        $f[0].Detail | Should -Match 'no network'
        $f[0].Detail | Should -Match 'id sha256:abc123'
        $f[1].Detail | Should -Be 'all tests passed'
        $f[-1].Title | Should -Match 'not proof'
        $run = @($script:Calls | Where-Object { $_[0] -eq 'run' })
        $run.Count | Should -Be 1
        $run[0] | Should -Contain 'none'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'is amber and runs nothing when Docker is missing or not running' {
        $script:State = [pscustomobject]@{ Installed = $false; Running = $false; Version = '' }
        (Invoke-TestRun)[0].Title | Should -Match 'not installed'
        $script:State = [pscustomobject]@{ Installed = $true; Running = $false; Version = '' }
        $f = Invoke-TestRun
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'not running'
        $script:Calls.Count | Should -Be 0
    }

    It 'asks before downloading a missing image and runs nothing on No' {
        $script:ImagePresent = $false
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $f = Invoke-TestRun
        $f[0].Title | Should -Match 'answered No to downloading'
        @($script:Calls | Where-Object { $_[0] -in 'pull', 'run' }).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter { $Question -match 'Download it' -and $GivesUp -match 'Docker Official Image' }
    }

    It 'downloads the image on Yes, then runs' {
        $script:ImagePresent = $false
        $f = Invoke-TestRun
        $f[0].Title | Should -Match 'exit code 0'
        @($script:Calls | Where-Object { $_[0] -eq 'pull' }).Count | Should -Be 1
    }

    It 'is amber when the download fails' {
        $script:ImagePresent = $false
        $script:PullWorks = $false
        $f = Invoke-TestRun
        $f[0].Severity | Should -Be 'Amber'
        @($script:Calls | Where-Object { $_[0] -eq 'run' }).Count | Should -Be 0
    }

    It 'asks before switching the network on, saying what that gives up' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $f = Invoke-TestRun @{ AllowNetwork = $true }
        $f[0].Title | Should -Match 'answered No to switching the network on'
        @($script:Calls | Where-Object { $_[0] -eq 'run' }).Count | Should -Be 0
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter { $GivesUp -match 'home network' }
    }

    It 'runs with network after a Yes and says so' {
        $f = Invoke-TestRun @{ AllowNetwork = $true }
        $f[0].Detail | Should -Match 'network ON \(you said yes\)'
        @($script:Calls | Where-Object { $_[0] -eq 'run' })[0] | Should -Not -Contain '--network'
    }

    It 'removes the container and is amber when the time limit is reached' {
        $script:RunResult = Get-NativeResult -ExitCode -1 -TimedOut $true
        $f = Invoke-TestRun @{ TimeoutMinutes = 2 }
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'after 2 minutes'
        $rm = @($script:Calls | Where-Object { $_[0] -eq 'rm' })
        $rm.Count | Should -Be 1
        $rm[0][2] | Should -Be 'haltlaunch-run-20261213-100000'
    }

    It 'explains common exit codes and keeps only the last part of long output' {
        $script:RunResult = Get-NativeResult -ExitCode 137 -StdOut ('x' * 5000 + 'THE-END')
        $f = Invoke-TestRun
        $f[0].Title | Should -Match 'exit code 137 \(killed: usually out of memory'
        $f[1].Detail.Length | Should -BeLessThan 3100
        $f[1].Detail | Should -Match 'THE-END$'
    }

    It 'is amber when Docker could not start the container' {
        $script:RunResult = Get-NativeResult -ExitCode 125 -StdErr 'invalid mount'
        (Invoke-TestRun)[0].Severity | Should -Be 'Amber'
    }

    It 'refuses a folder too big for the work space' {
        Mock -ModuleName HaltLaunch Get-HLFolderSizeMB { 1900 }
        $f = Invoke-TestRun
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'too big'
        @($script:Calls | Where-Object { $_[0] -eq 'run' }).Count | Should -Be 0
    }

    It 'notes an image that is not pinned by digest' {
        $f = Invoke-TestRun @{ Image = 'alpine:latest' }
        $f[0].Title | Should -Match 'not pinned by digest'
        @($script:Calls | Where-Object { $_[0] -eq 'run' })[0] | Should -Contain 'alpine:latest'
    }

    It 'records the publisher of the image in the result' {
        (Invoke-TestRun)[0].Detail | Should -Match 'Publisher: Docker Official Image'
    }

    It 'opens a shell when no command is given' {
        $f = Invoke-TestRun @{ Command = '' }
        $f[0].Title | Should -Match 'isolated shell was opened'
        Should -Invoke -ModuleName HaltLaunch Start-HLDockerInteractive -Times 1 -Exactly -Scope It -ParameterFilter { $ArgumentList -contains '--tty' }
    }

    It 'does not try to open a shell without a real console' {
        Mock -ModuleName HaltLaunch Test-HLInteractiveConsole { $false }
        $f = Invoke-TestRun @{ Command = '' }
        $f[0].Severity | Should -Be 'Amber'
        Should -Invoke -ModuleName HaltLaunch Start-HLDockerInteractive -Times 0 -Exactly -Scope It
    }
}

Describe 'Image policy' {
    BeforeAll {
        $script:Digest = 'sha256:' + ('ab' * 32)
        $script:OtherDigest = 'sha256:' + ('cd' * 32)
        function Get-Policy {
            param([string]$Image)
            InModuleScope HaltLaunch -Parameters @{ I = $Image; N = $script:Now } { Resolve-HLImagePolicy -Image $I -Now $N }
        }
    }

    BeforeEach {
        $script:AcceptedFile = Join-Path $TestDrive ('accepted-' + [guid]::NewGuid().ToString('N') + '.json')
        $script:Badge = ''
        Mock -ModuleName HaltLaunch Get-HLAcceptedFindingPath { $script:AcceptedFile }
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { [pscustomobject]@{ orgname = 'x'; badge = $script:Badge } }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
    }

    It 'splits <Image> into its parts' -ForEach @(
        @{ Image = 'node:26.15.0-bookworm-slim'; Registry = 'docker.io'; Namespace = 'library'; Repository = 'node'; Tag = '26.15.0-bookworm-slim' }
        @{ Image = 'grafana/grafana:11.0.0'; Registry = 'docker.io'; Namespace = 'grafana'; Repository = 'grafana'; Tag = '11.0.0' }
        @{ Image = 'docker.io/library/python'; Registry = 'docker.io'; Namespace = 'library'; Repository = 'python'; Tag = '' }
        @{ Image = 'ghcr.io/someone/tool/sub:1'; Registry = 'ghcr.io'; Namespace = 'someone'; Repository = 'tool/sub'; Tag = '1' }
        @{ Image = 'localhost:5000/thing'; Registry = 'localhost:5000'; Namespace = ''; Repository = 'thing'; Tag = '' }
    ) {
        $r = InModuleScope HaltLaunch -Parameters @{ I = $Image } { ConvertTo-HLImageReference -Image $I }
        $r.Registry | Should -Be $Registry
        $r.Namespace | Should -Be $Namespace
        $r.Repository | Should -Be $Repository
        $r.Tag | Should -Be $Tag
    }

    It 'reads the digest' {
        (InModuleScope HaltLaunch -Parameters @{ I = "node:26@$($script:Digest)" } { ConvertTo-HLImageReference -Image $I }).Digest | Should -Be $script:Digest
    }

    It 'allows a Docker Official Image without asking Docker Hub or you' {
        $p = Get-Policy 'python:3.14-slim'
        $p.Allowed | Should -BeTrue
        $p.Text | Should -Match 'Docker Official Image'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'allows a Verified Publisher image, asking Docker Hub only about the publisher name' {
        $script:Badge = 'verified_publisher'
        $p = Get-Policy 'grafana/grafana:11.0.0'
        $p.Allowed | Should -BeTrue
        $p.Text | Should -Match "Verified Publisher 'grafana'"
        Should -Invoke -ModuleName HaltLaunch Invoke-HLRestMethod -Times 1 -Exactly -Scope It -ParameterFilter { $Uri -eq 'https://hub.docker.com/v2/orgs/grafana/' }
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'refuses any other image that is not pinned by digest, without asking' {
        $p = Get-Policy 'someone/tool:latest'
        $p.Allowed | Should -BeFalse
        $p.Finding.Severity | Should -Be 'Amber'
        $p.Finding.Title | Should -Match 'not pinned by digest'
        $p.Finding.Advice | Should -Match 'imagetools inspect'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'asks about any other image pinned by digest, and runs nothing on No' {
        $p = Get-Policy "someone/tool:1@$($script:Digest)"
        $p.Allowed | Should -BeFalse
        $p.Finding.Title | Should -Match 'answered No'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 1 -Exactly -Scope It -ParameterFilter { $GivesUp -match 'this exact digest only' }
        Test-Path -LiteralPath $script:AcceptedFile | Should -BeFalse
    }

    It 'remembers a Yes for that digest only: the same digest does not ask again, another digest does' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        (Get-Policy "someone/tool:1@$($script:Digest)").Allowed | Should -BeTrue
        (Get-Content -LiteralPath $script:AcceptedFile -Raw) | Should -Match ('ab' * 32)
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        $again = Get-Policy "someone/tool:1@$($script:Digest)"
        $again.Allowed | Should -BeTrue
        $again.Text | Should -Match 'you accepted this exact digest on'
        (Get-Policy "someone/tool:1@$($script:OtherDigest)").Allowed | Should -BeFalse
    }

    It 'treats another registry, and a failed Docker Hub lookup, as not verified' {
        (Get-Policy 'ghcr.io/someone/tool:1').Finding.Detail | Should -Match 'not Docker Hub'
        Mock -ModuleName HaltLaunch Invoke-HLRestMethod { throw 'offline' }
        $p = Get-Policy 'grafana/grafana:11.0.0'
        $p.Allowed | Should -BeFalse
        $p.Finding.Detail | Should -Match 'could not be asked'
    }

    It 'stops run-isolated before anything is downloaded or run' {
        Mock -ModuleName HaltLaunch Get-HLDockerState { [pscustomobject]@{ Installed = $true; Running = $true; Version = '29.0.0' } }
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = ''; TimedOut = $false } }
        $folder = Join-Path $TestDrive 'policy-repo'
        $null = New-Item -ItemType Directory -Path $folder -Force
        $f = @(InModuleScope HaltLaunch -Parameters @{ F = $folder } { Invoke-HLDockerIsolatedRun -Folder $F -Command 'true' -Image 'someone/tool:latest' })
        $f[-1].Severity | Should -Be 'Amber'
        $f[-1].Title | Should -Match 'Nothing was run'
        Should -Invoke -ModuleName HaltLaunch Invoke-HLNative -Times 0 -Exactly -Scope It
    }
}

Describe 'Invoke-HLSandboxIsolatedRun' {
    BeforeAll {
        $script:Data = Join-Path $TestDrive 'data'
        $script:Folder = Join-Path $TestDrive 'my repo'
        $null = New-Item -ItemType Directory -Path $script:Folder -Force
        Set-Content -LiteralPath (Join-Path $script:Folder 'index.js') -Value '// nothing'
        $script:EmptyFolder = Join-Path $TestDrive 'empty repo'
        $null = New-Item -ItemType Directory -Path $script:EmptyFolder -Force
        $script:SandboxExe = Join-Path $TestDrive 'WindowsSandbox.exe'
        Set-Content -LiteralPath $script:SandboxExe -Value 'placeholder'
        Mock -ModuleName HaltLaunch Get-HLDataRoot { $script:Data }
        Mock -ModuleName HaltLaunch Start-HLSandbox { }
        function Invoke-TestSandbox {
            param([switch]$AllowNetwork)
            @(InModuleScope HaltLaunch -Parameters @{ Folder = $script:Folder; Net = [bool]$AllowNetwork; Now = $script:Now } {
                    Invoke-HLSandboxIsolatedRun -Folder $Folder -AllowNetwork:$Net -Now $Now
                })
        }
    }

    BeforeEach {
        Mock -ModuleName HaltLaunch Get-HLSandboxProgramPath { $script:SandboxExe }
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { }
        Mock -ModuleName HaltLaunch Wait-HLSandboxStart { $true }
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
    }

    It 'opens the sandbox with the folder read-only and no network' {
        $f = Invoke-TestSandbox
        $f[0].Severity | Should -Be 'Info'
        $f[0].Title | Should -Match 'was opened'
        $config = Join-Path $script:Data 'sandbox\20261213-100000\run.wsb'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 1 -Exactly -Scope It -ParameterFilter { $ConfigPath -eq $config }
        $xml = [xml](Get-Content -LiteralPath $config -Raw)
        $xml.Configuration.Networking | Should -Be 'Disable'
        $xml.Configuration.MappedFolders.MappedFolder.HostFolder | Should -Be $script:Folder
        $xml.Configuration.MappedFolders.MappedFolder.ReadOnly | Should -Be 'true'
        $xml.Configuration.MappedFolders.MappedFolder.SandboxFolder | Should -Be 'C:\Users\WDAGUtilityAccount\Desktop\my repo'
        Should -Invoke -ModuleName HaltLaunch Confirm-HLContinue -Times 0 -Exactly -Scope It
    }

    It 'switches the network on only after a Yes' {
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $false }
        (Invoke-TestSandbox -AllowNetwork)[0].Title | Should -Match 'answered No'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
        Mock -ModuleName HaltLaunch Confirm-HLContinue { $true }
        $f = Invoke-TestSandbox -AllowNetwork
        $f[0].Detail | Should -Match 'network ON'
        ([xml](Get-Content -LiteralPath (Join-Path $script:Data 'sandbox\20261213-100000\run.wsb') -Raw)).Configuration.Networking | Should -Be 'Enable'
    }

    It 'points to Enable-Isolation.ps1 when Windows Sandbox is not switched on' {
        Mock -ModuleName HaltLaunch Get-HLSandboxProgramPath { Join-Path $TestDrive 'missing.exe' }
        $f = Invoke-TestSandbox
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Advice | Should -Match '-Addon safe-box'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'does not open a second sandbox' {
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { [pscustomobject]@{ Name = 'WindowsSandboxServer' } }
        $f = Invoke-TestSandbox
        $f[0].Title | Should -Match 'already open'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'waits for a sandbox that is still shutting down, then opens, and says so' {
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { [pscustomobject]@{ Name = 'vmmemWindowsSandbox' } }
        Mock -ModuleName HaltLaunch Wait-HLSandboxVmExit { $true }
        Mock -ModuleName HaltLaunch Stop-HLSandboxById { }
        $f = Invoke-TestSandbox
        $f[0].Title | Should -Match 'was opened'
        $f[0].Detail | Should -Match 'earlier run was still shutting down'
        Should -Invoke -ModuleName HaltLaunch Stop-HLSandboxById -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 1 -Exactly -Scope It
    }

    It 'shuts a leftover sandbox with no window down with wsb stop, then opens, and says so' {
        $script:Waits = 0
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { [pscustomobject]@{ Name = 'vmmemWindowsSandbox' } }
        Mock -ModuleName HaltLaunch Wait-HLSandboxVmExit { $script:Waits++; $script:Waits -gt 1 }
        Mock -ModuleName HaltLaunch Get-HLSandboxRunningId { '11111111-2222-3333-4444-555555555555' }
        Mock -ModuleName HaltLaunch Stop-HLSandboxById { }
        $f = Invoke-TestSandbox
        $f[0].Title | Should -Match 'was opened'
        $f[0].Detail | Should -Match "shut down with 'wsb stop'"
        Should -Invoke -ModuleName HaltLaunch Stop-HLSandboxById -Times 1 -Exactly -Scope It -ParameterFilter { $Id -eq '11111111-2222-3333-4444-555555555555' }
    }

    It 'does not open while a leftover sandbox virtual machine will not go away' {
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { [pscustomobject]@{ Name = 'vmmemWindowsSandbox' } }
        Mock -ModuleName HaltLaunch Wait-HLSandboxVmExit { $false }
        Mock -ModuleName HaltLaunch Get-HLSandboxRunningId { }
        Mock -ModuleName HaltLaunch Stop-HLSandboxById { }
        $f = Invoke-TestSandbox
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'still running in the background with no window'
        $f[0].Advice | Should -Match 'Wait a few minutes'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'never uses wsb stop on a sandbox that has a window open' {
        Mock -ModuleName HaltLaunch Get-HLSandboxProcess { [pscustomobject]@{ Name = 'WindowsSandboxRemoteSession' }; [pscustomobject]@{ Name = 'vmmemWindowsSandbox' } }
        Mock -ModuleName HaltLaunch Stop-HLSandboxById { }
        $f = Invoke-TestSandbox
        $f[0].Title | Should -Match 'already open'
        Should -Invoke -ModuleName HaltLaunch Stop-HLSandboxById -Times 0 -Exactly -Scope It
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'reads running sandbox ids from the wsb tool' {
        Mock -ModuleName HaltLaunch Get-HLSandboxToolPath { 'C:\fake\wsb.exe' }
        Mock -ModuleName HaltLaunch Invoke-HLNative {
            [pscustomobject]@{ ExitCode = 0; StdOut = '{ "WindowsSandboxEnvironments": [ { "Id": "90eda557-be88-4576-9354-6f5fa42aed5f" } ] }'; StdErr = ''; TimedOut = $false }
        }
        $ids = @(InModuleScope HaltLaunch { Get-HLSandboxRunningId })
        $ids.Count | Should -Be 1
        $ids[0] | Should -Be '90eda557-be88-4576-9354-6f5fa42aed5f'
        Mock -ModuleName HaltLaunch Invoke-HLNative { [pscustomobject]@{ ExitCode = 0; StdOut = '{ "WindowsSandboxEnvironments": [] }'; StdErr = ''; TimedOut = $false } }
        @(InModuleScope HaltLaunch { Get-HLSandboxRunningId }).Count | Should -Be 0
    }

    It 'refuses an empty folder and points at Bitdefender Quarantine' {
        $f = @(InModuleScope HaltLaunch -Parameters @{ Folder = $script:EmptyFolder; Now = $script:Now } {
                Invoke-HLSandboxIsolatedRun -Folder $Folder -Now $Now
            })
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'Nothing was opened'
        $f[0].Detail | Should -Match 'is empty.*check Quarantine'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'refuses to open the sandbox when the settings file is not valid' {
        Mock -ModuleName HaltLaunch Get-HLSandboxConfigText { '<Configuration><LogonCommand>x</LogonCommand></Configuration>' }
        $f = Invoke-TestSandbox
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Title | Should -Match 'settings file is not valid'
        Should -Invoke -ModuleName HaltLaunch Start-HLSandbox -Times 0 -Exactly -Scope It
    }

    It 'saves the settings file without a byte order mark and says what is in the folder' {
        $f = Invoke-TestSandbox
        [System.IO.File]::ReadAllBytes((Join-Path $script:Data 'sandbox\20261213-100000\run.wsb'))[0] | Should -Be ([byte][char]'<')
        $f[0].Detail | Should -Match 'index\.js \(\d+ bytes\)'
    }

    It 'is amber when the sandbox does not stay open' {
        Mock -ModuleName HaltLaunch Wait-HLSandboxStart { $false }
        $f = Invoke-TestSandbox
        $f[0].Severity | Should -Be 'Amber'
        $f[0].Advice | Should -Match '-Addon safe-box'
    }
}

Describe 'Invoke-HLIsolatedRun (run-isolated)' {
    BeforeAll {
        $script:Reports = Join-Path $TestDrive 'reports'
        $script:Folder = Join-Path $TestDrive 'top-repo'
        $null = New-Item -ItemType Directory -Path $script:Folder -Force
        Mock -ModuleName HaltLaunch Get-HLReportRoot { $script:Reports }
        Mock -ModuleName HaltLaunch Show-HLResult { }
        Mock -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun {
            [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'docker mode'; Detail = "cmd=$Command net=$AllowNetwork"; Advice = ''; Source = 'Docker' }
        }
        Mock -ModuleName HaltLaunch Invoke-HLSandboxIsolatedRun {
            [pscustomobject]@{ Id = ''; Severity = 'Info'; Title = 'sandbox mode'; Detail = ''; Advice = ''; Source = 'Windows Sandbox' }
        }
    }

    It 'is exported with the run-isolated alias' {
        (Get-Alias run-isolated).Definition | Should -Be 'Invoke-HLIsolatedRun'
    }

    It 'uses Docker by default and saves a report' {
        $r = Invoke-HLIsolatedRun $script:Folder -Command 'npm test' -PassThru
        $r.Findings[0].Title | Should -Be 'docker mode'
        $r.Findings[0].Detail | Should -Be 'cmd=npm test net=False'
        Test-Path -LiteralPath $r.TextPath | Should -BeTrue
        Should -Invoke -ModuleName HaltLaunch Invoke-HLSandboxIsolatedRun -Times 0 -Exactly -Scope It
    }

    It 'uses Windows Sandbox with -Sandbox' {
        (Invoke-HLIsolatedRun $script:Folder -Sandbox -PassThru).Findings[0].Title | Should -Be 'sandbox mode'
    }

    It 'does not take -Command together with -Sandbox' {
        { Invoke-HLIsolatedRun $script:Folder -Sandbox -Command 'x' } | Should -Throw
    }

    It 'refuses something that is not a folder, a whole drive, or the whole user profile' {
        { Invoke-HLIsolatedRun (Join-Path $TestDrive 'nope') } | Should -Throw '*Not a folder*'
        { Invoke-HLIsolatedRun ([IO.Path]::GetPathRoot([Environment]::GetFolderPath('UserProfile'))) -Command 'x' } | Should -Throw '*whole drive*'
        { Invoke-HLIsolatedRun ([Environment]::GetFolderPath('UserProfile')) -Command 'x' } | Should -Throw '*as a whole*'
    }

    It 'gives Caution, not Go, when the run could not be carried out' {
        Mock -ModuleName HaltLaunch Invoke-HLDockerIsolatedRun { throw 'boom' }
        $r = Invoke-HLIsolatedRun $script:Folder -Command 'x' -PassThru
        $r.Verdict | Should -Be 'Caution'
        $r.Findings[0].Detail | Should -Be 'boom'
    }
}
