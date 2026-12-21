function Invoke-HLIsolatedRun {
    <#
    .SYNOPSIS
        run-isolated: runs a folder's code in a throwaway Docker container, or opens the
        folder in Windows Sandbox, so it cannot touch the rest of the PC.
    .DESCRIPTION
        Docker (default): the folder is mounted read-only and copied to a work area inside
        the container (/work/repo). The container has no network, is not root, has no Linux
        capabilities, cannot gain privileges, has read-only system files and limits on
        memory, CPU and processes. Nothing else from the PC is visible to it. It is deleted
        when the command ends, along with everything the code wrote.

        With -Command the command runs and its output is saved in the report. Without
        -Command an interactive shell opens in the container.

        -Sandbox opens Windows Sandbox instead, with the folder shown read-only on its
        desktop and no network. You run things there by hand.

        -AllowNetwork asks first and says what it gives up.

        Changes nothing on the PC except: a report in Documents\SecurityReviews (by default), a small
        settings file under %LOCALAPPDATA%\HaltLaunch\sandbox (sandbox mode), and, only
        after a yes, a container image downloaded from Docker Hub.
    .PARAMETER Path
        The folder to run (for example a cloned repo).
    .PARAMETER Command
        One command line to run inside the container, for example "npm test".
    .PARAMETER Image
        Use this container image instead of the default.
    .PARAMETER Sandbox
        Use Windows Sandbox instead of Docker.
    .PARAMETER AllowNetwork
        Switch the network on (asks first).
    .PARAMETER OutputFolder
        With -Sandbox: also give the sandbox one folder it may write to. A new, empty folder
        <reports>\<date>\<time>-sandbox-output is made and shown on the sandbox desktop as
        "Output". What you give up: programs in the sandbox can write files into that one
        folder. Treat what appears there as untrusted and do not run it.
    .PARAMETER InstallStep
        One of three fixed install commands ('npm ci', 'npm install', 'pip install -r
        requirements.txt'). It runs first, through Safe Chain, with the network ON (asks
        first). Then the network is switched off and -Command runs. Needs the image built
        with -BuildImage.
    .PARAMETER BuildImage
        Build the two HaltLaunch container images (the pinned official Node and Python
        images with the pinned Safe Chain inside). Asks before downloading anything.
    .PARAMETER MemoryGB
        Memory limit for the container (default 4).
    .PARAMETER WorkSpaceMB
        Size of the in-memory work area the folder is copied to (default 2048).
    .PARAMETER TimeoutMinutes
        Stop the command after this long (default 30).
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        run-isolated "$env:USERPROFILE\Projects\some-repo" -Command "node index.js"
    .EXAMPLE
        run-isolated .\some-repo
    .EXAMPLE
        run-isolated .\some-repo -Sandbox
    .EXAMPLE
        run-isolated -BuildImage
    .EXAMPLE
        run-isolated .\some-repo -InstallStep 'npm ci' -Command 'npm test'
    #>
    [CmdletBinding(DefaultParameterSetName = 'Docker')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Docker')]
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Sandbox')]
        [string]$Path,

        [Parameter(ParameterSetName = 'Docker')]
        [string]$Command = '',

        [Parameter(ParameterSetName = 'Docker')]
        [string]$Image = '',

        [Parameter(Mandatory = $true, ParameterSetName = 'Sandbox')]
        [switch]$Sandbox,

        [Parameter(ParameterSetName = 'Docker')]
        [Parameter(ParameterSetName = 'Sandbox')]
        [switch]$AllowNetwork,

        [Parameter(ParameterSetName = 'Sandbox')]
        [switch]$OutputFolder,

        [Parameter(ParameterSetName = 'Docker')]
        [ValidateSet('npm ci', 'npm install', 'pip install -r requirements.txt')]
        [string]$InstallStep,

        [Parameter(Mandatory = $true, ParameterSetName = 'BuildImage')]
        [switch]$BuildImage,

        [Parameter(ParameterSetName = 'Docker')]
        [ValidateRange(1, 64)]
        [int]$MemoryGB = (Get-HLSetting -Name IsolatedRunMemoryGB),

        [Parameter(ParameterSetName = 'Docker')]
        [ValidateRange(64, 65536)]
        [int]$WorkSpaceMB = 2048,

        [Parameter(ParameterSetName = 'Docker')]
        [ValidateRange(1, 1440)]
        [int]$TimeoutMinutes = (Get-HLSetting -Name IsolatedRunMinutes),

        [switch]$PassThru
    )

    Write-HLCoverageNotice -Command 'run-isolated'
    if ($BuildImage) {
        $findings = New-Object System.Collections.Generic.List[object]
        try { foreach ($finding in @(Invoke-HLIsolationImageBuild)) { if ($null -ne $finding) { $findings.Add($finding) } } }
        catch { $findings.Add((New-HLFinding -Severity Amber -Source 'run-isolated' -Title 'The images could not be built' -Detail $_.Exception.Message)) }
        $report = Write-HLReport -Command 'run-isolated' -Target 'build the container images' -Findings $findings.ToArray()
        Show-HLResult -Heading 'run-isolated -BuildImage' -Findings $findings.ToArray() -Report $report
        if ($PassThru) {
            [pscustomobject]@{ Verdict = $report.Verdict; Summary = $report.Summary; Findings = @(Add-HLSettingFinding -Findings $findings.ToArray() -Command 'run-isolated'); JsonPath = $report.JsonPath; TextPath = $report.TextPath }
        }
        return
    }

    if ($InstallStep -and -not $Command) { throw 'An install step needs -Command: the command to run after the install, with the network off again.' }
    if ($InstallStep -and $AllowNetwork) { throw 'Use either -InstallStep (network on for the install only) or -AllowNetwork (network on for the whole run), not both.' }

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        throw "Not a folder: $Path. run-isolated needs the folder that holds the code."
    }
    $folder = (Get-Item -LiteralPath $Path).FullName
    $broad = Get-HLBroadFolderKind -Folder $folder
    if ($broad -eq 'Drive') { throw 'Refusing to share a whole drive. Give the folder that holds the code.' }
    $folder = $folder.TrimEnd([System.IO.Path]::DirectorySeparatorChar)
    if ($broad) { throw "Refusing to share $folder as a whole. Give the folder that holds the code." }

    $findings = New-Object System.Collections.Generic.List[object]
    $outputPath = ''
    try {
        $produced = if ($Sandbox) {
            if ($OutputFolder) {
                # A new folder beside this run's report: <reports>\<date>\<time>-sandbox-output
                $stamp = Get-Date
                $outputPath = Join-Path -Path (Join-Path -Path (Get-HLReportRoot) -ChildPath $stamp.ToString('yyyy-MM-dd')) -ChildPath ($stamp.ToString('HHmmss') + '-sandbox-output')
            }
            Invoke-HLSandboxIsolatedRun -Folder $folder -AllowNetwork:$AllowNetwork -OutputHostFolder $outputPath
        }
        else {
            Invoke-HLDockerIsolatedRun -Folder $folder -Command $Command -Image $Image -AllowNetwork:$AllowNetwork `
                -MemoryGB $MemoryGB -WorkSpaceMB $WorkSpaceMB -TimeoutMinutes $TimeoutMinutes -InstallStep ([string]$InstallStep)
        }
        foreach ($finding in @($produced)) { if ($null -ne $finding) { $findings.Add($finding) } }
    }
    catch {
        # A run that could not happen is amber: "nothing ran" must never read as a clean run.
        $findings.Add((New-HLFinding -Severity Amber -Source 'run-isolated' -Title 'The isolated run could not be carried out' -Detail $_.Exception.Message))
    }

    $report = Write-HLReport -Command 'run-isolated' -Target $folder -Findings $findings.ToArray()
    Show-HLResult -Heading "run-isolated $folder" -Findings $findings.ToArray() -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $findings.ToArray() -Command 'run-isolated')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
            # Only for -Sandbox -OutputFolder, and only when the folder was really made.
            OutputFolder = $(if ($outputPath -and (Test-Path -LiteralPath $outputPath -PathType Container)) { $outputPath } else { '' })
        }
    }
}
