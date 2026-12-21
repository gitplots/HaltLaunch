function Test-HLModel {
    <#
    .SYNOPSIS
        check-model: checks an Ollama model, or a downloaded model file or folder.
    .DESCRIPTION
        For an Ollama model (by name):
          - recomputes the SHA-256 of every file the model uses and compares it with the
            file's name (large models take a few minutes)
          - checks the weights are GGUF, a data-only format
          - shows the SYSTEM prompt, template and parameters from the Modelfile and flags
            suspicious instructions
          - confirms Ollama only listens on this PC (127.0.0.1:11434 by default)

        For a file or folder (for example a Hugging Face download): lists the formats,
        runs ModelScan on pickle-based files (.bin / .pt / .pkl ...) and steers you to
        safetensors or GGUF.

        Read-only. No model is loaded or run, Ollama's settings are never changed, and
        nothing leaves the PC. Saves a report to Documents\SecurityReviews\<date> (by default).
    .PARAMETER Name
        An Ollama model name, for example llama3 or qwen3-coder:30b. A path also works here.
    .PARAMETER Path
        A model file or folder.
    .PARAMETER All
        Check every Ollama model on this PC.
    .PARAMETER Override
        The id of a STOP (red) finding to override, at your own risk (printed in its "What to do"
        line). Needs -Reason, a person at the keyboard, and typing "I accept the risk". Known
        malware, NOT CHECKED items and findings with no id cannot be overridden.
    .PARAMETER Reason
        Why you accept the risk (with -Override).
    .PARAMETER RemoveOverride
        The id of an override to end.
    .PARAMETER PassThru
        Return the result object (verdict, findings, report paths) as well as printing it.
    .EXAMPLE
        check-model llama3
    .EXAMPLE
        check-model -All
    .EXAMPLE
        check-model "$env:USERPROFILE\Downloads\some-model"
    .EXAMPLE
        check-model llama3 -Override <id> -Reason 'I read the template'
        # Overrides one STOP finding, at your own risk: it is asked as a typed question and lasts the OverrideDays setting.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Name')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Name')]
        [string]$Name,

        [Parameter(Mandatory = $true, ParameterSetName = 'Path')]
        [string]$Path,

        [Parameter(Mandatory = $true, ParameterSetName = 'All')]
        [switch]$All,

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$Override = '',

        [string]$Reason = '',

        [ValidatePattern('^[a-z0-9][a-z0-9-]*$')]
        [string]$RemoveOverride = '',

        [switch]$PassThru
    )

    # "check-model .\folder" and "check-model C:\x\model.pt" mean a path, not an Ollama name.
    if ($PSCmdlet.ParameterSetName -eq 'Name' -and $Name -match '^(\.|[A-Za-z]:|\\\\|~|/)|\\' -and (Test-Path -LiteralPath $Name)) {
        $Path = $Name
    }

    Write-HLCoverageNotice -Command 'check-model'
    $findings = New-Object System.Collections.Generic.List[object]
    $addCheck = {
        param([string]$CheckName, [string]$Prefix, [scriptblock]$Check)
        try {
            foreach ($finding in @(& $Check)) {
                if ($null -eq $finding) { continue }
                if ($Prefix) { $finding.Title = "${Prefix}: $($finding.Title)" }
                $findings.Add($finding)
            }
        }
        catch {
            # A check that could not run is NOT CHECKED (a gap): it must never read as Go.
            $title = "The $CheckName check could not run"
            if ($Prefix) { $title = "${Prefix}: $title" }
            $findings.Add((New-HLFinding -Severity Gap -Source $CheckName -Title $title -Detail $_.Exception.Message))
        }
    }

    if ($Path) {
        if (-not (Test-Path -LiteralPath $Path)) {
            throw "File or folder not found: $Path"
        }
        $full = (Resolve-Path -LiteralPath $Path).ProviderPath
        $target = $full
        & $addCheck 'Format' '' { Get-HLModelFileFinding -Path $full }
    }
    else {
        $root = Get-HLOllamaModelRoot
        $installed = @(Get-HLOllamaModel -Root $root)
        if ($All) {
            $wanted = @($installed | ForEach-Object { $_.Name } | Sort-Object -Unique)
            if ($wanted.Count -eq 0) {
                throw "No Ollama models were found under $root."
            }
            $target = "all Ollama models ($($wanted.Count))"
        }
        else {
            $short = ConvertTo-HLOllamaModelName -Name $Name
            if (@($installed | Where-Object { $_.Name -ieq $short }).Count -eq 0) {
                $have = @($installed | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', '
                if (-not $have) { $have = '(none)' }
                throw "No Ollama model called '$short' was found under $root. Models on this PC: $have"
            }
            $wanted = @($short)
            $target = $short
        }

        foreach ($model in $wanted) {
            $prefix = if ($wanted.Count -gt 1) { $model } else { '' }
            $entries = @($installed | Where-Object { $_.Name -ieq $model })
            $layers = @()
            $readable = $true
            foreach ($entry in $entries) {
                try { $layers += @(Get-HLOllamaLayer -ManifestPath $entry.ManifestPath -Root $root) }
                catch {
                    $readable = $false
                    $title = 'The model''s manifest could not be read'
                    if ($prefix) { $title = "${prefix}: $title" }
                    $findings.Add((New-HLFinding -Severity Gap -Source 'Manifest' -Title $title -Detail "$($entry.ManifestPath): $($_.Exception.Message)" `
                                -Advice 'Pull the model again with "ollama pull".'))
                }
            }
            if (-not $readable -and $layers.Count -eq 0) { continue }

            $elsewhere = @($entries | Where-Object { $_.Host -notin 'registry.ollama.ai', 'ollama.com' } | ForEach-Object { $_.Host } | Sort-Object -Unique)
            if ($elsewhere.Count -gt 0) {
                $title = "This model did not come from Ollama's own library but from: $($elsewhere -join ', ')"
                if ($prefix) { $title = "${prefix}: $title" }
                $findings.Add((New-HLFinding -Severity Info -Source 'Manifest' -Title $title -Detail 'Anyone can publish there. Check who the publisher is.'))
            }

            & $addCheck 'Blob hashes' $prefix { Get-HLOllamaBlobFinding -Layers $layers }
            & $addCheck 'Format' $prefix { Get-HLOllamaWeightFinding -Layers $layers }
            & $addCheck 'Modelfile' $prefix { Get-HLOllamaPromptFinding -Layers $layers }
        }
        & $addCheck 'Ollama' '' { Get-HLOllamaListenerFinding }
    }

    if ($Reason -and -not $Override) {
        throw '-Reason only works together with -Override <id>.'
    }
    $results = @(Resolve-HLOverrideRequest -Findings $findings.ToArray() -CommandName 'check-model' -Target $target -Override $Override -Reason $Reason -RemoveOverride $RemoveOverride)
    $report = Write-HLReport -Command 'check-model' -Target $target -Findings $results
    Show-HLResult -Heading "check-model $target" -Findings $results -Report $report

    if ($PassThru) {
        [pscustomobject]@{
            Verdict  = $report.Verdict
            Summary  = $report.Summary
            Findings = @(Add-HLSettingFinding -Findings $results -Command 'check-model')
            JsonPath = $report.JsonPath
            TextPath = $report.TextPath
        }
    }
}
