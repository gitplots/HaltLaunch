# run-isolated: run a folder's code in a throwaway Docker container, or open it in Windows
# Sandbox. The folder is only ever shown read-only; the code works on a copy that is thrown
# away. Network is off unless the user says yes to switching it on.

function Get-HLIsolationImage {
    <#
    .SYNOPSIS
        Picks the default container image for a folder: Node for a package.json, Python otherwise.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $images = Get-Content -LiteralPath (Join-Path -Path $script:ModuleRoot -ChildPath 'Data\isolation-images.json') -Raw | ConvertFrom-HLJson
    $isNode = Test-Path -LiteralPath (Join-Path -Path $Path -ChildPath 'package.json') -PathType Leaf
    $kind = if ($isNode) { 'node' } else { 'python' }
    $why = if ($isNode) { 'the folder has a package.json' } else { 'no package.json was found, so the general Python image is used' }

    # Prefer the image built on this PC with Safe Chain inside, while it is still the recorded one.
    $local = Test-HLLocalImage -Kind $kind
    if ($local.Usable) {
        return [pscustomobject]@{ Kind = $kind; Image = $local.Name; Why = "$why; built on this PC with Safe Chain $($local.Record.SafeChainVersion) inside"; Note = $null }
    }
    $note = New-HLFinding -Severity Info -Source 'Docker' -Title 'Safe Chain is not inside this container' `
        -Detail "The official image is used as it is, because the HaltLaunch image with Safe Chain inside cannot be used: $($local.Reason). With no network nothing can be installed anyway; this matters only when the network is on." `
        -Advice 'To get the image with Safe Chain inside (needed for an install step): run-isolated -BuildImage'
    [pscustomobject]@{ Kind = $kind; Image = [string]$images.$kind; Why = $why; Note = $note }
}

function Get-HLDockerState {
    <#
    .SYNOPSIS
        Is Docker installed and is its engine running? Returns Installed, Running, Version.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $state = [pscustomobject]@{ Installed = $false; Running = $false; Version = '' }
    if ($null -eq (Get-Command -Name docker -CommandType Application -ErrorAction SilentlyContinue)) { return $state }
    $state.Installed = $true
    try {
        $result = Invoke-HLNative -FilePath docker -ArgumentList @('version', '--format', '{{.Server.Version}}') -TimeoutSeconds 30
        if ($result.ExitCode -eq 0 -and $result.StdOut.Trim()) {
            $state.Running = $true
            $state.Version = $result.StdOut.Trim()
        }
    }
    catch { Write-Verbose "docker version failed: $($_.Exception.Message)" }
    $state
}

function Get-HLDockerImageId {
    <#
    .SYNOPSIS
        The local id (sha256:...) of an image, or '' when it is not on this PC.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Image
    )

    $result = Invoke-HLNative -FilePath docker -ArgumentList @('image', 'inspect', '--format', '{{.Id}}', $Image) -TimeoutSeconds 30
    if ($result.ExitCode -ne 0) { return '' }
    return $result.StdOut.Trim()
}

function Get-HLFolderSizeMB {
    [CmdletBinding()]
    [OutputType([double])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    # An empty folder gives a result without a Sum.
    $measured = Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum
    $sum = if ($null -ne $measured -and $null -ne $measured.PSObject.Properties['Sum']) { $measured.Sum } else { $null }
    if ($null -eq $sum) { return 0 }
    return [math]::Round($sum / 1MB, 1)
}

function Get-HLDockerRunArgument {
    <#
    .SYNOPSIS
        The full "docker run" argument list for an isolated run. Kept as one pure function so
        the tests can check every lock is present.
    .DESCRIPTION
        - the folder is mounted read-only at /src; nothing else from the PC is mounted
        - the code works on a copy in /work, which lives in memory and vanishes with the container
        - no network unless -AllowNetwork
        - not root, no Linux capabilities, no way to gain privileges, read-only system files
        - limits on memory, CPU and number of processes
        - the image is never downloaded here (--pull never)
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,
        [Parameter(Mandatory = $true)] [string]$Image,
        [Parameter(Mandatory = $true)] [string]$Name,
        [AllowEmptyString()] [string]$Command = '',
        [switch]$AllowNetwork,
        [switch]$Interactive,
        [int]$MemoryGB = 4,
        [int]$WorkSpaceMB = 2048
    )

    if ($Folder -match '[,"\r\n]') { throw "The folder path contains a comma or quote, which Docker's mount option cannot take: $Folder" }
    if ($Command -match '[\r\n]') { throw 'The command must be a single line.' }
    $inner = if ($Command) { $Command } else { 'exec sh' }

    $arguments = @('run', '--rm', '--pull', 'never', '--init', '--name', $Name, '--label', 'haltlaunch=run-isolated')
    if ($Interactive) { $arguments += @('--interactive', '--tty') }
    if (-not $AllowNetwork) { $arguments += @('--network', 'none') }
    $arguments += @(
        '--cap-drop', 'ALL'
        '--security-opt', 'no-new-privileges'
        '--read-only'
        '--user', '1000:1000'
        '--memory', "${MemoryGB}g"
        '--memory-swap', "${MemoryGB}g"
        '--cpus', '2'
        '--pids-limit', '512'
        '--tmpfs', "/work:rw,exec,nosuid,nodev,size=${WorkSpaceMB}m,uid=1000,gid=1000,mode=0755"
        '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m'
        '--mount', "type=bind,source=$Folder,target=/src,readonly"
        '--workdir', '/work'
        '--env', 'HOME=/work/home'
        '--env', "HL_COMMAND=$inner"
        $Image
        'sh', '-c', 'mkdir -p /work/home /work/repo && cp -R /src/. /work/repo/ && cd /work/repo && exec sh -c "$HL_COMMAND"'
    )
    return $arguments
}

function Get-HLDockerStagedArgument {
    <#
    .SYNOPSIS
        The "docker run" argument list for a run with an install step: the same locks as
        Get-HLDockerRunArgument, but started in the background with the network still on.
        The container only copies the folder and waits; the install step and the command are
        started in it afterwards, and the network is cut in between.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,
        [Parameter(Mandatory = $true)] [string]$Image,
        [Parameter(Mandatory = $true)] [string]$Name,
        [int]$MemoryGB = 4,
        [int]$WorkSpaceMB = 2048
    )

    # Take the plain list (network ON, no terminal) and change only how it starts and what it runs.
    $plain = @(Get-HLDockerRunArgument -Folder $Folder -Image $Image -Name $Name -Command 'true' -AllowNetwork -MemoryGB $MemoryGB -WorkSpaceMB $WorkSpaceMB)
    $arguments = New-Object System.Collections.Generic.List[string]
    $arguments.Add('run')
    $arguments.Add('--detach')
    for ($i = 1; $i -lt $plain.Count; $i++) {
        if ($plain[$i] -eq '--env' -and $plain[$i + 1] -like 'HL_COMMAND=*') { $i++; continue }
        if ($plain[$i] -eq $Image) { break }
        $arguments.Add($plain[$i])
    }
    $arguments.Add($Image)
    $arguments.Add('sh')
    $arguments.Add('-c')
    $arguments.Add('mkdir -p /work/home /work/repo && cp -R /src/. /work/repo/ && touch /work/.ready && exec sleep infinity')
    return $arguments.ToArray()
}

function Get-HLOutputTail {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] $Result,
        [int]$Length = 3000
    )

    $output = (@($Result.StdOut, $Result.StdErr) | Where-Object { $_ -and $_.Trim() }) -join "`n"
    if ($output.Length -gt $Length) { return '[...] ' + $output.Substring($output.Length - $Length) }
    if ($output) { return $output }
    return '(no output)'
}

function Invoke-HLDockerStagedRun {
    <#
    .SYNOPSIS
        A run with an install step: network on only while the fixed install command runs
        through Safe Chain, then the network is cut, checked, and the user's command runs.
        The container is always removed at the end. Returns findings, one per stage.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,
        [Parameter(Mandatory = $true)] [string]$Image,
        [Parameter(Mandatory = $true)] [string]$Command,
        [Parameter(Mandatory = $true)] [ValidateSet('npm ci', 'npm install', 'pip install -r requirements.txt')] [string]$InstallStep,
        [Parameter(Mandatory = $true)] [string]$Name,
        [AllowEmptyString()] [string]$ImageText = '',
        [int]$MemoryGB = 4,
        [int]$WorkSpaceMB = 2048,
        [int]$TimeoutMinutes = 30
    )

    $source = 'Docker'
    if ($Command -match '[\r\n]') { throw 'The command must be a single line.' }
    $yes = Confirm-HLContinue -Question "Switch the network ON for the install step only ('$InstallStep', run through Safe Chain)?" `
        -GivesUp 'During the install step the code and its packages can reach the internet and your home network and can send out the copy of this folder. The network is switched off before your command runs.'
    if (-not $yes) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: you answered No to switching the network on for the install step' `
            -Advice 'Run it again without an install step to run with no network at all.'
    }

    $locks = "Isolation used: folder mounted read-only and copied to a work area that is thrown away; not root; no Linux capabilities; cannot gain privileges; read-only system files; $MemoryGB GB memory, 2 CPUs, 512 processes; nothing else from this PC is visible."
    $seconds = $TimeoutMinutes * 60
    $arguments = Get-HLDockerStagedArgument -Folder $Folder -Image $Image -Name $Name -MemoryGB $MemoryGB -WorkSpaceMB $WorkSpaceMB
    try {
        $start = Invoke-HLNative -FilePath docker -ArgumentList $arguments -TimeoutSeconds 120
        if ($start.ExitCode -ne 0) {
            return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: Docker could not start the container' -Detail (ConvertTo-HLShortText (Get-HLOutputTail $start) 600)
        }

        # Stage 1: the install step, network on, through Safe Chain. It waits until the folder is copied.
        $wait = 'i=0; while [ ! -f /work/.ready ] && [ $i -lt 600 ]; do sleep 0.2; i=$((i+1)); done; [ -f /work/.ready ] || exit 97; '
        $install = Invoke-HLNative -FilePath docker -ArgumentList @('exec', $Name, 'sh', '-c', ($wait + "cd /work/repo && safe-chain $InstallStep")) -TimeoutSeconds $seconds
        if ($install.TimedOut -or $install.ExitCode -ne 0) {
            $what = if ($install.TimedOut) { "was stopped after $TimeoutMinutes minutes (time limit)" } elseif ($install.ExitCode -eq 97) { 'never started: the folder could not be copied into the container' } else { "ended with exit code $($install.ExitCode)" }
            return New-HLFinding -Severity Amber -Source $source -Title "The install step failed, so your command was not run: 'safe-chain $InstallStep' $what" `
                -Detail (Get-HLOutputTail $install) -Advice 'Read the output above. If Safe Chain blocked a package, do not work around it. The container was removed.'
        }
        New-HLFinding -Severity Info -Source $source -Title "Install step 'safe-chain $InstallStep' finished: exit code 0 (network was ON for this step only, you said yes)" `
            -Detail (Get-HLOutputTail $install)

        # Stage 2: cut the network and make sure it is really cut.
        $cut = Invoke-HLNative -FilePath docker -ArgumentList @('network', 'disconnect', 'bridge', $Name) -TimeoutSeconds 60
        $networks = 'unknown'
        if ($cut.ExitCode -eq 0) {
            $look = Invoke-HLNative -FilePath docker -ArgumentList @('inspect', '--format', '{{json .NetworkSettings.Networks}}', $Name) -TimeoutSeconds 60
            if ($look.ExitCode -eq 0) { $networks = $look.StdOut.Trim() }
        }
        if ($cut.ExitCode -ne 0 -or $networks -ne '{}') {
            $detail = if ($cut.ExitCode -ne 0) { ConvertTo-HLShortText (Get-HLOutputTail $cut) 400 } else { "Docker still lists a network for the container: $(ConvertTo-HLShortText $networks 300)" }
            return New-HLFinding -Severity Amber -Source $source -Title 'Your command was not run: the network could not be switched off after the install step' `
                -Detail $detail -Advice 'The container was removed. Nothing ran with the network on except the install step.'
        }
        New-HLFinding -Severity Info -Source $source -Title 'Network switched off after the install step' -Detail 'Docker lists no network for the container any more.'

        # Stage 3: the command, no network.
        $run = Invoke-HLNative -FilePath docker -ArgumentList @('exec', '--env', "HL_COMMAND=$Command", $Name, 'sh', '-c', 'cd /work/repo && exec sh -c "$HL_COMMAND"') -TimeoutSeconds $seconds
        if ($run.TimedOut) {
            New-HLFinding -Severity Amber -Source $source -Title "The command was stopped after $TimeoutMinutes minutes (time limit) and the container was removed" `
                -Detail "Command: $Command. $locks $ImageText" -Advice 'Give it longer with -TimeoutMinutes, or find out why it does not finish.'
        }
        else {
            $hint = switch ($run.ExitCode) {
                126 { ' (the command could not be started)' }
                127 { ' (command not found in this image)' }
                137 { ' (killed: usually out of memory; try -MemoryGB)' }
                default { '' }
            }
            New-HLFinding -Severity Info -Source $source -Title "Ran with no network in a throwaway container: exit code $($run.ExitCode)$hint" `
                -Detail "Command: $Command. $locks $ImageText"
        }
        New-HLFinding -Severity Info -Source $source -Title 'Output of the command (last part)' -Detail (Get-HLOutputTail $run)
    }
    finally {
        # Always: also when a stage failed, the time ran out, or the run was stopped.
        $null = Invoke-HLNative -FilePath docker -ArgumentList @('rm', '--force', $Name) -TimeoutSeconds 60
    }
}

function Start-HLDockerInteractive {
    <#
    .SYNOPSIS
        Runs docker attached to this console (for the interactive shell). Returns the exit code.
        Kept separate so tests can replace it.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only called from run-isolated, which the user started for exactly this.')]
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)]
        [string[]]$ArgumentList
    )

    $program = (Get-Command -Name docker -CommandType Application | Select-Object -First 1).Source
    $process = Start-Process -FilePath $program -ArgumentList (ConvertTo-HLArgumentString -ArgumentList $ArgumentList) -NoNewWindow -Wait -PassThru
    return $process.ExitCode
}

function Test-HLInteractiveConsole {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    return ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected -and -not [Console]::IsOutputRedirected)
}

function Invoke-HLDockerIsolatedRun {
    <#
    .SYNOPSIS
        The Docker mode of run-isolated. Returns findings.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,
        [AllowEmptyString()] [string]$Command = '',
        [AllowEmptyString()] [string]$Image = '',
        [switch]$AllowNetwork,
        [int]$MemoryGB = 4,
        [int]$WorkSpaceMB = 2048,
        [int]$TimeoutMinutes = 30,
        [AllowEmptyString()] [string]$InstallStep = '',
        [datetime]$Now = (Get-Date)
    )

    $source = 'Docker'
    $state = Get-HLDockerState
    if (-not $state.Installed) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: this needs the Safe box add-on (Docker Desktop is not installed)' `
            -Advice ((Get-HLAddonAdvice -Id 'safe-box') + ' Or use Windows Sandbox instead: run-isolated <folder> -Sandbox')
    }
    if (-not $state.Running) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: Docker is installed but not running' `
            -Advice 'Start Docker Desktop from the Start menu, wait until it says it is running, then run this again. Or use Windows Sandbox: run-isolated <folder> -Sandbox'
    }

    if (-not $Command -and -not (Test-HLInteractiveConsole)) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: no -Command was given and this is not an interactive window' `
            -Advice 'Give the command to run, for example: run-isolated <folder> -Command "npm test". Without -Command, run-isolated opens a shell, which needs a normal PowerShell window.'
    }

    $chosen = if ($Image) { [pscustomobject]@{ Image = $Image; Why = 'you named it with -Image'; Note = $null } } else { Get-HLIsolationImage -Path $Folder }
    if ($InstallStep -and $chosen.Image -notmatch '^haltlaunch\.local/') {
        # An install step downloads packages, so it only runs where Safe Chain checks them.
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: the install step needs the container image with Safe Chain inside' `
            -Detail $(if ($Image) { "You named the image $Image. An install step only runs in the image HaltLaunch built, because that one has Safe Chain inside." } else { [string]$chosen.Note.Detail }) `
            -Advice 'Build it first (asks before downloading): run-isolated -BuildImage  - then run this again.'
    }
    # (An image built on this PC is pinned by its recorded image id instead; the policy checks that.)
    if ($chosen.Image -notmatch '@sha256:[0-9a-f]{64}$' -and $chosen.Image -notmatch '^haltlaunch\.local/') {
        New-HLFinding -Severity Info -Source $source -Title "The image $($chosen.Image) is not pinned by digest" `
            -Detail 'A tag such as ":latest" or ":22" can point at different contents tomorrow. The image id actually used is recorded below.'
    }

    # Image policy: Official and Verified Publisher images are allowed; anything else asks, per digest.
    $policy = Resolve-HLImagePolicy -Image $chosen.Image -Now $Now
    if (-not $policy.Allowed) { return $policy.Finding }

    $sizeMB = Get-HLFolderSizeMB -Path $Folder
    if ($sizeMB -gt ($WorkSpaceMB * 0.8)) {
        return New-HLFinding -Severity Amber -Source $source -Title "Nothing was run: the folder is $sizeMB MB, too big for the $WorkSpaceMB MB work space" `
            -Detail 'The container works on a copy of the folder held in memory, so the copy and whatever the code writes must fit.' `
            -Advice "Give more room, for example -WorkSpaceMB $([int]([math]::Ceiling($sizeMB * 2 / 1024) * 1024)) -MemoryGB $([int]([math]::Ceiling($sizeMB * 3 / 1024)) + 2), or delete build output (node_modules, dist) from the folder first."
    }

    $imageId = Get-HLDockerImageId -Image $chosen.Image
    if (-not $imageId) {
        $yes = Confirm-HLContinue -Question "The container image $($chosen.Image) is not on this PC yet. Download it?" `
            -GivesUp "A download of roughly 50 to 250 MB from the image registry. $($policy.Text) Docker checks the download against the pinned digest when one is given. It stays on this PC until you remove it with 'docker rmi'."
        if (-not $yes) {
            return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: the container image is not on this PC and you answered No to downloading it' `
                -Advice "To download it yourself: docker pull $($chosen.Image)"
        }
        $pull = Invoke-HLNative -FilePath docker -ArgumentList @('pull', $chosen.Image) -TimeoutSeconds 1200
        $imageId = if ($pull.ExitCode -eq 0) { Get-HLDockerImageId -Image $chosen.Image } else { '' }
        if (-not $imageId) {
            return New-HLFinding -Severity Amber -Source $source -Title "Nothing was run: the image $($chosen.Image) could not be downloaded" `
                -Detail (ConvertTo-HLShortText "$($pull.StdErr) $($pull.StdOut)" 400)
        }
    }

    # The Container image scan add-on: Grype reads a copy of this exact image before anything runs in it.
    $imageScan = @(Get-HLGrypeFinding -ImageId $imageId -Image $chosen.Image -Now $Now)
    $imageScan
    if (@($imageScan | Where-Object { $null -ne $_ -and [string]$_.Severity -eq 'Red' }).Count -gt 0) {
        $yes = Confirm-HLContinue -Question 'This container image has weaknesses that are known to be used in attacks. Run the code in it anyway?' `
            -GivesUp 'Code that runs in this image could use such a weakness to get out of the container and reach your files and your network. A newer image is the safe way.'
        if (-not $yes) {
            return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: you answered No to running in an image with weaknesses that are known to be used in attacks' `
                -Advice 'Use a newer version of the image, then run this again.'
        }
    }

    $name = 'haltlaunch-run-' + $Now.ToString('yyyyMMdd-HHmmss')
    if ($InstallStep) {
        $staged = @(Invoke-HLDockerStagedRun -Folder $Folder -Image $chosen.Image -Command $Command -InstallStep $InstallStep -Name $name `
                -ImageText "Image: $($chosen.Image) ($($chosen.Why)); id $imageId. $($policy.Text)" -MemoryGB $MemoryGB -WorkSpaceMB $WorkSpaceMB -TimeoutMinutes $TimeoutMinutes)
        $staged
        # Only a run that got as far as the command earns the closing note.
        if (@($staged | Where-Object { $_.Title -like 'Ran with no network*' }).Count -eq 0) { return }
        New-HLFinding -Severity Info -Source $source -Title 'A clean run in isolation is a good sign, not proof that the code is safe' `
            -Detail 'Code can behave differently when it has no network, or when it notices it is in a container. Nothing it did in there was kept.'
        return
    }

    if ($AllowNetwork) {
        $yes = Confirm-HLContinue -Question 'Switch the network ON for this container?' `
            -GivesUp 'The code can then reach the internet and devices on your home network. It can download and run more code, and send out anything it can read (the copy of this folder). Everything else stays locked: not root, read-only folder, memory and process limits.'
        if (-not $yes) {
            return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: you answered No to switching the network on' `
                -Advice 'Run it again without -AllowNetwork to run with no network.'
        }
    }

    $interactive = (-not $Command)
    $arguments = Get-HLDockerRunArgument -Folder $Folder -Image $chosen.Image -Name $name -Command $Command -AllowNetwork:$AllowNetwork `
        -Interactive:$interactive -MemoryGB $MemoryGB -WorkSpaceMB $WorkSpaceMB

    $network = if ($AllowNetwork) { 'network ON (you said yes)' } else { 'no network' }
    $locks = "Isolation used: $network; folder mounted read-only and copied to a work area that is thrown away; not root; no Linux capabilities; cannot gain privileges; read-only system files; $MemoryGB GB memory, 2 CPUs, 512 processes; nothing else from this PC is visible."
    $imageText = "Image: $($chosen.Image) ($($chosen.Why)); id $imageId. $($policy.Text)"

    if ($interactive) {
        Write-Information "Opening a shell in the container ($network). Your folder's copy is in /work/repo. Type 'exit' to leave; the container is then deleted." -InformationAction Continue
        $exit = Start-HLDockerInteractive -ArgumentList $arguments
        New-HLFinding -Severity Info -Source $source -Title "An isolated shell was opened and has closed (exit code $exit)" -Detail "$locks $imageText"
    }
    else {
        $returned = $false
        try {
            $result = Invoke-HLNative -FilePath docker -ArgumentList $arguments -TimeoutSeconds ($TimeoutMinutes * 60)
            $returned = $true
        }
        finally {
            # Cut short (Stop in the app, Ctrl+C): the container would keep running without this.
            if (-not $returned) { $null = Invoke-HLNative -FilePath docker -ArgumentList @('rm', '--force', $name) -TimeoutSeconds 60 }
        }
        $output = (@($result.StdOut, $result.StdErr) | Where-Object { $_ -and $_.Trim() }) -join "`n"
        $tail = if ($output.Length -gt 3000) { '[...] ' + $output.Substring($output.Length - 3000) } else { $output }
        if ($result.TimedOut) {
            # The docker client was stopped; make sure the container itself is gone too.
            $null = Invoke-HLNative -FilePath docker -ArgumentList @('rm', '--force', $name) -TimeoutSeconds 60
            New-HLFinding -Severity Amber -Source $source -Title "The command was stopped after $TimeoutMinutes minutes (time limit) and the container was removed" `
                -Detail "Command: $Command. $locks $imageText" -Advice 'Give it longer with -TimeoutMinutes, or find out why it does not finish.'
        }
        elseif ($result.ExitCode -eq 125) {
            New-HLFinding -Severity Amber -Source $source -Title 'Nothing was run: Docker could not start the container' `
                -Detail (ConvertTo-HLShortText $output 600)
        }
        else {
            $hint = switch ($result.ExitCode) {
                0 { '' }
                126 { ' (the command could not be started)' }
                127 { ' (command not found in this image)' }
                137 { ' (killed: usually out of memory; try -MemoryGB)' }
                default { '' }
            }
            New-HLFinding -Severity Info -Source $source -Title "Ran in a throwaway container: exit code $($result.ExitCode)$hint" `
                -Detail "Command: $Command. $locks $imageText"
        }
        New-HLFinding -Severity Info -Source $source -Title 'Output of the command (last part)' -Detail $(if ($tail) { $tail } else { '(no output)' })
    }
    if ($null -ne $chosen.Note) { $chosen.Note }
    New-HLFinding -Severity Info -Source $source -Title 'A clean run in isolation is a good sign, not proof that the code is safe' `
        -Detail 'Code can behave differently when it has no network, or when it notices it is in a container. Nothing it did in there was kept.'
}

function Get-HLSandboxProcess {
    <#
    .SYNOPSIS
        Running Windows Sandbox processes: the window (WindowsSandboxRemoteSession, older
        WindowsSandboxClient) and the virtual machine (vmmemWindowsSandbox), which can outlive
        the window. WindowsSandboxServer is left out: it stays around idle with no sandbox.
    #>
    [CmdletBinding()]
    [OutputType([System.Diagnostics.Process])]
    param()

    Get-Process -Name 'WindowsSandbox', 'WindowsSandboxClient*', 'WindowsSandboxRemoteSession*', 'vmmemWindowsSandbox*' -ErrorAction SilentlyContinue
}

function Get-HLSandboxToolPath {
    <#
    .SYNOPSIS
        Path of wsb.exe, the Windows Sandbox command-line tool, or '' when it is not there.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $cmd = Get-Command -Name 'wsb.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return $cmd.Source }
    return ''
}

function Get-HLSandboxRunningId {
    <#
    .SYNOPSIS
        Ids of the sandboxes the Windows Sandbox tool says are running ("wsb list").
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    $tool = Get-HLSandboxToolPath
    if (-not $tool) { return }
    $r = Invoke-HLNative -FilePath $tool -ArgumentList @('list', '--raw') -TimeoutSeconds 30
    if ($r.ExitCode -ne 0) { return }
    foreach ($m in [regex]::Matches([string]$r.StdOut, '"Id"\s*:\s*"([0-9a-fA-F-]{36})"')) {
        $m.Groups[1].Value
    }
}

function Stop-HLSandboxById {
    <#
    .SYNOPSIS
        Shuts one sandbox down cleanly with "wsb stop".
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only used on a sandbox that has no window left, and the result says so.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Id
    )

    $null = Invoke-HLNative -FilePath (Get-HLSandboxToolPath) -ArgumentList @('stop', '--id', $Id) -TimeoutSeconds 60
}

function Wait-HLSandboxVmExit {
    <#
    .SYNOPSIS
        Waits for the sandbox virtual machine (vmmemWindowsSandbox) to exit. $true when it is gone.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [int]$TimeoutSeconds = 20
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ($true) {
        if (@(Get-HLSandboxProcess | Where-Object { $_.Name -like 'vmmem*' }).Count -eq 0) { return $true }
        if ((Get-Date) -ge $deadline) { return $false }
        Start-Sleep -Seconds 2
    }
}

function Resolve-HLSandboxLeftover {
    <#
    .SYNOPSIS
        Checked before a sandbox is opened. An open sandbox window blocks (Windows allows one).
        A sandbox virtual machine with no window, left from an earlier run, also stops the next
        one from opening: wait for it, then shut it down with "wsb stop", and say what was done.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only shuts down a sandbox that has no window left, and the result says so.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $result = [pscustomobject]@{ Blocked = $false; Reason = ''; Advice = ''; Note = '' }
    $running = @(Get-HLSandboxProcess)
    if ($running.Count -eq 0) { return $result }
    if (@($running | Where-Object { $_.Name -notlike 'vmmem*' }).Count -gt 0) {
        $result.Blocked = $true
        $result.Reason = 'a Windows Sandbox is already open'
        $result.Advice = 'Windows allows one sandbox at a time. Close the open one, then run this again.'
        return $result
    }

    if (Wait-HLSandboxVmExit -TimeoutSeconds 20) {
        $result.Note = 'A sandbox from an earlier run was still shutting down; this one was opened after it had finished.'
        return $result
    }
    $ids = @(Get-HLSandboxRunningId)
    foreach ($id in $ids) { Stop-HLSandboxById -Id $id }
    if ($ids.Count -gt 0 -and (Wait-HLSandboxVmExit -TimeoutSeconds 30)) {
        $result.Note = "A sandbox from an earlier run was still running with no window. It was shut down with 'wsb stop' before this one was opened."
        return $result
    }
    $result.Blocked = $true
    $tried = if ($ids.Count -gt 0) { "waited, then tried 'wsb stop'" } else { 'waited; the Windows Sandbox tool does not list it, so it could not be told to stop' }
    $result.Reason = "a sandbox from an earlier run is still running in the background with no window (vmmemWindowsSandbox), and a new one will not open until it has gone ($tried)"
    $result.Advice = 'Wait a few minutes and run this again; it normally exits by itself within about ten minutes. Restarting Windows also clears it.'
    return $result
}

function Wait-HLSandboxStart {
    <#
    .SYNOPSIS
        Waits until a Windows Sandbox process is there and stays there. $false if none shows up.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [int]$TimeoutSeconds = 25
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        if (@(Get-HLSandboxProcess).Count -gt 0) {
            # The launcher shows an error box and exits when the feature is off; look again after a moment.
            Start-Sleep -Seconds 4
            return (@(Get-HLSandboxProcess).Count -gt 0)
        }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Invoke-HLSandboxIsolatedRun {
    <#
    .SYNOPSIS
        The Windows Sandbox mode of run-isolated. Returns findings.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,
        [switch]$AllowNetwork,
        # A new, empty folder on this PC that the sandbox may write to (run-isolated -OutputFolder).
        [AllowEmptyString()] [string]$OutputHostFolder = '',
        [datetime]$Now = (Get-Date)
    )

    $source = 'Windows Sandbox'
    if (-not (Test-Path -LiteralPath (Get-HLSandboxProgramPath) -PathType Leaf)) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was opened: this needs the Safe box add-on (Windows Sandbox is not switched on)' `
            -Advice ((Get-HLAddonAdvice -Id 'safe-box') + ' The admin step is run in an ADMIN window you open yourself, then restart.')
    }
    $leftover = Resolve-HLSandboxLeftover
    if ($leftover.Blocked) {
        return New-HLFinding -Severity Amber -Source $source -Title "Nothing was opened: $($leftover.Reason)" -Advice $leftover.Advice
    }
    $empty = Get-HLSandboxFolderProblem -Folder $Folder
    if ($empty) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was opened: there is nothing to show in the sandbox' `
            -Detail "Reason: $empty" `
            -Advice "Check the folder path. If files have gone missing from it, open $(Get-HLAntivirusText -Topic Quarantine)."
    }
    if ($AllowNetwork) {
        $yes = Confirm-HLContinue -Question 'Switch the network ON for this sandbox?' `
            -GivesUp 'Programs in the sandbox can then reach the internet and devices on your home network, download more code, and send out anything they can read (this folder).'
        if (-not $yes) {
            return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was opened: you answered No to switching the network on' `
                -Advice 'Run it again without -AllowNetwork to open the sandbox with no network.'
        }
    }

    if ($OutputHostFolder) {
        # The folder under test stays read-only: the writable folder is never it or inside it.
        $inFull = [System.IO.Path]::GetFullPath($Folder).TrimEnd('\', '/')
        $outFull = [System.IO.Path]::GetFullPath($OutputHostFolder).TrimEnd('\', '/')
        if ($outFull -ieq $inFull -or $outFull.StartsWith("$inFull\", [System.StringComparison]::OrdinalIgnoreCase)) {
            return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was opened: the output folder would be inside the folder to look at' `
                -Detail "Folder to look at: $inFull. Output folder: $outFull. That would let the sandbox write into the folder that must stay read-only." `
                -Advice 'Pick a folder for the code that does not contain the reports folder.'
        }
        if ((Test-Path -LiteralPath $outFull) -and @(Get-ChildItem -LiteralPath $outFull -Force).Count -gt 0) {
            return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was opened: the output folder is not empty' -Detail $outFull `
                -Advice 'Run it again; a new, empty output folder is made for every run.'
        }
        $null = New-Item -ItemType Directory -Path $outFull -Force
        $OutputHostFolder = $outFull
    }

    $stage = Join-Path -Path (Join-Path -Path (Get-HLDataRoot) -ChildPath 'sandbox') -ChildPath $Now.ToString('yyyyMMdd-HHmmss')
    $null = New-Item -ItemType Directory -Path $stage -Force
    $config = Join-Path -Path $stage -ChildPath 'run.wsb'
    $inside = 'C:\Users\WDAGUtilityAccount\Desktop\' + ((Split-Path -Leaf $Folder) -replace '[^A-Za-z0-9._ -]', '_')
    Write-HLSandboxConfig -Path $config -Text (Get-HLSandboxConfigText -HostFolder $Folder -SandboxFolder $inside -AllowNetwork:$AllowNetwork -OutputHostFolder $OutputHostFolder)
    $bad = @(Test-HLSandboxConfigFile -Path $config)
    if ($bad.Count -gt 0) {
        return New-HLFinding -Severity Amber -Source $source -Title 'Nothing was opened: the sandbox settings file is not valid' `
            -Detail "$config - $($bad -join '; ')" `
            -Advice 'This is a fault in HaltLaunch, not in your folder. Nothing was started.'
    }
    $summary = Get-HLSandboxLaunchSummary -Folder $Folder -ConfigPath $config
    Start-HLSandbox -ConfigPath $config

    $network = if ($AllowNetwork) { 'network ON (you said yes)' } else { 'no network' }
    $output = if ($OutputHostFolder) { " Output folder: the sandbox desktop folder 'Output' is $OutputHostFolder on this PC. What you give up: programs in the sandbox can write files into that one folder. Treat what appears there as untrusted and do not run it." } else { '' }
    if (Wait-HLSandboxStart) {
        New-HLFinding -Severity Info -Source $source -Title 'Windows Sandbox was opened with the folder on its desktop' `
            -Detail ("Isolation used: $network; the folder is shown read-only (copy it to the sandbox desktop to build or change it); no clipboard, printers, microphone, camera or virtual GPU. Everything in the sandbox is deleted when you close it.$output $summary $($leftover.Note)".Trim()) `
            -Advice 'Run the code there yourself and watch what it does. A clean run is a good sign, not proof.'
    }
    else {
        New-HLFinding -Severity Amber -Source $source -Title 'Windows Sandbox was started but did not stay open' `
            -Detail "Settings file: $config" `
            -Advice ('If Windows showed an error about a missing feature or virtualization: ' + (Get-HLAddonAdvice -Id 'safe-box') + ' The admin step is run in an ADMIN window you open yourself, then restart.')
    }
}
