function Start-HLWatcher {
    <#
    .SYNOPSIS
        Watches the Downloads folder and the Ollama models, and checks what is new.
    .DESCRIPTION
        Runs as you, never elevated, until the window is closed or you sign out. Every
        -IntervalSeconds it looks at:

          * your Downloads folder (top level): new installers and scripts (check-installer,
            without the sandbox offer), archives (the list of contents of a .zip is read,
            nothing is extracted), model files (check-model) and code folders (scan-repo);
          * the Ollama model manifests (manifests and manifests-v2): a new or changed model
            is checked with check-model.

        Static checks only: nothing that arrives is run, extracted, installed, moved or
        deleted, and no question is ever asked. Each check writes its normal report to
        Documents\SecurityReviews (by default). A result that is not GO shows a desktop notice. An email
        is sent for red findings on a download, and for anything not GO on a new model.

        The first time it runs it only remembers what is already there. A download is checked
        once it has stopped changing (same size on two looks in a row).

        Normally started at sign-in by the task that setup\Register-HaltLaunchTasks.ps1
        registers. Only one watcher runs at a time.
    .PARAMETER IntervalSeconds
        Seconds between looks. Default 30.
    .PARAMETER Once
        Look once and return what was checked (for testing).
    .PARAMETER DownloadsPath
        The folder to watch. By default: Downloads in your user folder (the WatchFolder setting).
    .EXAMPLE
        Start-HLWatcher -Once
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Starts a read-only watch loop in this window; it changes nothing on the system.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [ValidateRange(5, 3600)]
        [int]$IntervalSeconds = 30,

        [switch]$Once,

        [string]$DownloadsPath = (Get-HLSetting -Name WatchFolder)
    )

    $created = $false
    $mutex = New-Object System.Threading.Mutex($true, (Get-HLWatcherMutexName), [ref]$created)
    if (-not $created) {
        Write-Information 'A HaltLaunch watcher is already running. This one stops.' -InformationAction Continue
        $mutex.Dispose()
        return
    }

    try {
        $statePath = Get-HLWatchStatePath
        $state = Read-HLStateFile -Path $statePath
        Write-HLAutomationLog -Message "Watcher started (every $IntervalSeconds s). Downloads: $DownloadsPath"
        while ($true) {
            try {
                $rows = @(Invoke-HLWatchPass -State $state -DownloadsPath $DownloadsPath)
                Save-HLStateFile -Path $statePath -State $state
                if ($Once) { return $rows }
            }
            catch {
                # One bad look must not end the watcher.
                Write-HLAutomationLog -Message "Watcher pass failed: $($_.Exception.Message)"
                if ($Once) { throw }
            }
            Start-Sleep -Seconds $IntervalSeconds
        }
    }
    finally {
        Write-HLAutomationLog -Message 'Watcher stopped.'
        $mutex.ReleaseMutex()
        $mutex.Dispose()
    }
}
