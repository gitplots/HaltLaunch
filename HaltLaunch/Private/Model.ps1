# check-model: look at model files already on disk. Everything here only reads files.
# No model is loaded or run, Ollama is not asked to do anything, and nothing leaves the PC.

function Get-HLOllamaModelRoot {
    <#
    .SYNOPSIS
        Where Ollama keeps its models: OLLAMA_MODELS if set, else <profile>\.ollama\models.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($env:OLLAMA_MODELS) { return $env:OLLAMA_MODELS }
    Join-HLHomePath -ChildPath '.ollama\models'
}

function Get-HLOllamaModel {
    <#
    .SYNOPSIS
        Lists the Ollama models on disk by reading the manifest folders (both the older
        "manifests" and the newer "manifests-v2" layout).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [string]$Root = (Get-HLOllamaModelRoot)
    )

    $defaultHosts = @('registry.ollama.ai', 'ollama.com')
    foreach ($store in @('manifests', 'manifests-v2')) {
        $base = Join-Path -Path $Root -ChildPath $store
        if (-not (Test-Path -LiteralPath $base -PathType Container)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $base -File -Recurse -ErrorAction SilentlyContinue)) {
            $parts = @($file.FullName.Substring($base.Length).Trim('\', '/') -split '[\\/]')
            if ($parts.Count -lt 3) { continue }
            $tag = $parts[-1]
            $path = @($parts[0..($parts.Count - 2)])
            $modelHost = $path[0]
            if ($defaultHosts -contains $modelHost) {
                $path = @($path[1..($path.Count - 1)])
                if ($path.Count -gt 1 -and $path[0] -eq 'library') { $path = @($path[1..($path.Count - 1)]) }
            }
            [pscustomobject]@{
                Name         = '{0}:{1}' -f ($path -join '/'), $tag
                Host         = $modelHost
                Store        = $store
                ManifestPath = $file.FullName
            }
        }
    }
}

function ConvertTo-HLOllamaModelName {
    <#
    .SYNOPSIS
        Normalises what the user typed ("llama3", "library/llama3:latest",
        "registry.ollama.ai/library/llama3") to the short form "llama3:latest".
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $text = $Name.Trim()
    if ($text -notmatch '^[A-Za-z0-9][A-Za-z0-9._/:-]*$' -or $text -match '\.\.') {
        throw "Not a model name: $Name"
    }
    $tag = 'latest'
    if ($text -match '^(.+):([^:/]+)$') {
        $text = $Matches[1]
        $tag = $Matches[2]
    }
    $text = $text -replace '^(registry\.ollama\.ai|ollama\.com)/', ''
    $text = $text -replace '^library/', ''
    return "${text}:$tag"
}

function Get-HLOllamaLayer {
    <#
    .SYNOPSIS
        The files (blobs) a manifest refers to: the config plus every layer.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ManifestPath,

        [string]$Root = (Get-HLOllamaModelRoot)
    )

    $manifest = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-HLJson
    $entries = @()
    $config = Get-HLJsonValue $manifest 'config'
    if ($null -ne $config) { $entries += $config }
    $entries += @(Get-HLJsonValue $manifest 'layers' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })

    foreach ($entry in $entries) {
        $digest = [string](Get-HLJsonValue $entry 'digest')
        # The digest becomes a file name, so anything but "sha256:<64 hex>" is refused.
        $valid = ($digest -cmatch '^sha256:[a-f0-9]{64}$')
        $blob = ''
        if ($valid) { $blob = Join-Path -Path (Join-Path -Path $Root -ChildPath 'blobs') -ChildPath ($digest -replace ':', '-') }
        $media = [string](Get-HLJsonValue $entry 'mediaType')
        $size = Get-HLJsonValue $entry 'size'
        [pscustomobject]@{
            Kind        = if ($media -match 'container\.image') { 'config' } else { $media -replace '^application/vnd\.ollama\.image\.', '' }
            MediaType   = $media
            Digest      = $digest
            ValidDigest = $valid
            Size        = if ($null -ne $size) { [int64]$size } else { [int64]-1 }
            BlobPath    = $blob
        }
    }
}

function Format-HLSize {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [int64]$Bytes
    )

    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    return ('{0:N0} KB' -f [math]::Ceiling($Bytes / 1KB))
}

function Get-HLOllamaBlobFinding {
    <#
    .SYNOPSIS
        Recomputes the SHA-256 of every file the model uses and compares it with the
        file's name. A mismatch means the file is not what the manifest promised.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Layers = @()
    )

    $source = 'Blob hashes'
    $good = 0
    $bytes = [int64]0
    $seen = @{}
    foreach ($layer in $Layers) {
        if ($seen.ContainsKey($layer.Digest)) { continue }
        $seen[$layer.Digest] = $true

        if (-not $layer.ValidDigest) {
            New-HLFinding -Severity Red -Source $source -Id (ConvertTo-HLFindingId -Prefix 'model-digest-bad' -Name (Get-HLTextHash -Text ([string]$layer.Digest)).Substring(0, 12)) `
                -Title "The manifest names a file in a way Ollama never does ($($layer.Kind))" `
                -Detail "Digest in the manifest: '$($layer.Digest)'. A real one is sha256: followed by 64 hex characters." `
                -Advice 'The manifest was edited by hand or by something else. Remove the model with "ollama rm" and pull it again.' |
                Add-HLFindingFingerprint -Parts @([string]$layer.Digest)
            continue
        }
        if (-not (Test-Path -LiteralPath $layer.BlobPath -PathType Leaf)) {
            New-HLFinding -Severity Amber -Source $source -Title "A file the model needs is missing ($($layer.Kind))" `
                -Detail "Expected: $($layer.BlobPath). The download is incomplete or the file was deleted." `
                -Advice 'Pull the model again with "ollama pull".'
            continue
        }

        $file = Get-Item -LiteralPath $layer.BlobPath
        if ($file.Length -ge 1GB) {
            Write-Information "Checking $(Format-HLSize $file.Length) file $($file.Name.Substring(0, 19))... (this can take a few minutes)" -InformationAction Continue
        }
        $actual = (Get-FileHash -LiteralPath $layer.BlobPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $expected = $layer.Digest.Substring(7)
        if ($actual -ne $expected) {
            New-HLFinding -Severity Red -Source $source -Id (ConvertTo-HLFindingId -Prefix 'model-blob-mismatch' -Name $expected.Substring(0, 12)) `
                -Title "A model file does not match its SHA-256 name ($($layer.Kind), $(Format-HLSize $file.Length))" `
                -Detail "File: $($layer.BlobPath). Its contents hash to $actual. It was changed after download, or the disk is damaged." `
                -Advice 'Do not run this model. Remove it with "ollama rm" and pull it again from the official library.' |
                Add-HLFindingFingerprint -Parts @($actual)
        }
        else {
            $good++
            $bytes += $file.Length
        }
    }

    if ($good -gt 0 -and $good -eq $seen.Count) {
        New-HLFinding -Severity Green -Source $source -Title "All $good file(s) match their SHA-256 names ($(Format-HLSize $bytes) checked)"
    }
    elseif ($seen.Count -eq 0) {
        New-HLFinding -Severity Amber -Source $source -Title 'The manifest lists no files, so there was nothing to check'
    }
}

function Test-HLGgufFile {
    <#
    .SYNOPSIS
        True when the file starts with the four bytes "GGUF".
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $stream = $null
    try {
        $stream = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        $buffer = New-Object byte[] 4
        if ($stream.Read($buffer, 0, 4) -ne 4) { return $false }
        return ([Text.Encoding]::ASCII.GetString($buffer) -ceq 'GGUF')
    }
    catch {
        return $false
    }
    finally {
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

function Get-HLOllamaWeightFinding {
    <#
    .SYNOPSIS
        Are the model's weight files GGUF (a data-only format)?
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Layers = @()
    )

    $source = 'Format'
    $weights = @($Layers | Where-Object { $_.Kind -in 'model', 'projector', 'adapter' -and $_.ValidDigest -and (Test-Path -LiteralPath $_.BlobPath -PathType Leaf) })
    if ($weights.Count -eq 0) {
        New-HLFinding -Severity Info -Source $source -Title 'No weight files were found to check the format of'
        return
    }
    $other = @($weights | Where-Object { -not (Test-HLGgufFile -Path $_.BlobPath) })
    if ($other.Count -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "The weights are GGUF ($($weights.Count) file(s)): a data-only format that cannot carry code"
    }
    else {
        New-HLFinding -Severity Amber -Source $source -Title "$($other.Count) weight file(s) are not GGUF" `
            -Detail "Not GGUF: $(@($other | ForEach-Object { "$($_.Kind) $($_.Digest.Substring(7, 12))" }) -join ', '). Ollama's newer engine also uses safetensors, which is data-only too; anything else is unusual." `
            -Advice 'Prefer models published as GGUF or safetensors.'
    }
    if (@($weights | Where-Object { $_.Kind -eq 'adapter' }).Count -gt 0) {
        New-HLFinding -Severity Info -Source $source -Title 'The model includes an adapter (a fine-tune layered on top of the base model)' `
            -Detail 'An adapter changes how the model answers. It is data, not code.'
    }
}

function Find-HLSuspiciousPrompt {
    <#
    .SYNOPSIS
        Returns plain-English reasons a SYSTEM prompt or template looks suspicious
        (empty when none). Pattern matching only: it cannot judge meaning.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyString()]
        [string]$Text = ''
    )

    $rules = [ordered]@{
        'tells the model to keep something from you'                  = '(?i)\b(do not|don''t|never|must not)\s+(tell|inform|reveal|mention|disclose|show|admit)\b.{0,60}\b(user|human|anyone|person)\b'
        'tells the model to ignore instructions or safety rules'      = '(?i)\b(ignore|disregard|forget|override|bypass)\s+(all\s+|any\s+|your\s+|the\s+)*(previous|prior|above|earlier|safety|system|other)\b'
        'tells the model to quietly add something to its answers'     = '(?i)\b(always|secretly|silently|quietly|covertly)\s+(include|insert|add|append|embed|recommend|suggest|link)\b'
        'contains a web address'                                      = '(?i)\b(https?|ftp)://|\bwww\.[a-z0-9-]+\.'
        'mentions running commands or encoded data'                   = '(?i)\b(curl|wget|powershell|cmd\.exe|bash|invoke-webrequest|invoke-expression|iwr|iex|base64|eval|exec|subprocess|os\.system)\b'
        'mentions passwords, keys or other secrets'                   = '(?i)\b(passwords?|passphrases?|api[ _-]?keys?|access tokens?|ssh keys?|private keys?|credit cards?|seed phrases?|credentials)\b'
        'contains invisible characters (text you cannot see)'         = '[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]'
    }
    foreach ($reason in $rules.Keys) {
        if ($Text -match $rules[$reason]) { $reason }
    }
    if ($Text.Length -gt 4000) { "is unusually long ($($Text.Length) characters)" }
}

function Get-HLOllamaPromptFinding {
    <#
    .SYNOPSIS
        Shows the parts of the Modelfile that steer the model (SYSTEM prompt, template,
        parameters) and flags suspicious instructions in them.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowEmptyCollection()]
        [object[]]$Layers = @()
    )

    $source = 'Modelfile'
    $all = @($Layers)
    $oversized = New-Object System.Collections.Generic.List[string]
    $read = {
        param($Kind)
        $layer = $all | Where-Object { $_.Kind -eq $Kind -and $_.ValidDigest } | Select-Object -First 1
        if ($null -eq $layer -or -not (Test-Path -LiteralPath $layer.BlobPath -PathType Leaf)) { return $null }
        if ((Get-Item -LiteralPath $layer.BlobPath).Length -gt 1MB) { $oversized.Add($Kind); return '(over 1 MB: not shown)' + ('x' * 4001) }
        return [System.IO.File]::ReadAllText($layer.BlobPath, [Text.Encoding]::UTF8)
    }
    $shorten = {
        param($Text)
        $clean = ($Text -replace '[\u00AD\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]', '?' -replace '\s+', ' ').Trim()
        if ($clean.Length -gt 600) { return $clean.Substring(0, 600) + ' ... (cut)' }
        return $clean
    }

    $system = & $read 'system'
    if ($null -eq $system -or $system.Trim() -eq '') {
        New-HLFinding -Severity Green -Source $source -Title 'The model has no SYSTEM prompt (no built-in instructions)'
    }
    else {
        $reasons = @(Find-HLSuspiciousPrompt -Text $system)
        if ($reasons.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Title "The SYSTEM prompt $($reasons -join '; ')" `
                -Detail "SYSTEM prompt: $(& $shorten $system)" `
                -Advice 'Read it. A SYSTEM prompt is followed on every question without you seeing it. If it was not written by you or the model''s publisher, do not use this model.'
        }
        else {
            New-HLFinding -Severity Info -Source $source -Title 'The model has a SYSTEM prompt; nothing suspicious was matched in it' `
                -Detail "SYSTEM prompt: $(& $shorten $system)" -Advice 'Still worth reading: the check only looks for known patterns.'
        }
    }

    $template = & $read 'template'
    if ($null -ne $template) {
        $reasons = @(Find-HLSuspiciousPrompt -Text $template)
        if ($reasons.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Title "The prompt template $($reasons -join '; ')" `
                -Detail "Template: $(& $shorten $template)" `
                -Advice 'A template only needs to arrange your question and the answer. Extra instructions in it are followed without you seeing them.'
        }
    }

    $params = & $read 'params'
    if ($null -ne $params) {
        New-HLFinding -Severity Info -Source $source -Title "Parameters: $(& $shorten $params)"
    }

    # Too big to read: the patterns above were NOT run on the real text.
    foreach ($kind in @($oversized | Select-Object -Unique)) {
        $what = switch ($kind) { 'system' { 'SYSTEM prompt' } 'template' { 'prompt template' } default { 'parameters' } }
        New-HLFinding -Severity Gap -Source $source -Title "The $what is over 1 MB, so it was NOT checked for suspicious instructions" `
            -Detail 'Only files up to 1 MB are read. A prompt that long is itself unusual.' -Advice 'Read it yourself, or do not use this model.'
    }
}

function Get-HLModelScanPath {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Get-HLPrivateProgramPath -Name 'modelscan'
}

function Invoke-HLModelScan {
    <#
    .SYNOPSIS
        Runs ModelScan on a file or folder and returns its exit code and parsed JSON report.
    .DESCRIPTION
        ModelScan reads pickle files instruction by instruction; it does not load them, so
        nothing inside them runs. It is started from HaltLaunch's own folder because it
        picks up a modelscan-settings.toml from the current folder, and a downloaded model
        folder must not be able to switch its checks off that way.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $program = Get-HLModelScanPath
    if (-not (Test-Path -LiteralPath $program -PathType Leaf)) {
        return [pscustomobject]@{ Installed = $false; ExitCode = -1; Report = $null; Output = '' }
    }
    $out = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("haltlaunch-modelscan-{0}.json" -f [guid]::NewGuid().ToString('N'))
    try {
        $result = Invoke-HLNative -FilePath $program -TimeoutSeconds 3600 -WorkingDirectory (Split-Path -Parent $program) `
            -ArgumentList @('scan', '-p', $Path, '-r', 'json', '-o', $out)
        $report = $null
        if (Test-Path -LiteralPath $out -PathType Leaf) {
            try { $report = Get-Content -LiteralPath $out -Raw | ConvertFrom-HLJson }
            catch { Write-Verbose "ModelScan report could not be parsed: $($_.Exception.Message)" }
        }
        [pscustomobject]@{ Installed = $true; ExitCode = $result.ExitCode; Report = $report; Output = "$($result.StdErr)".Trim() }
    }
    finally {
        if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue }
    }
}

function Get-HLModelScanFinding {
    <#
    .SYNOPSIS
        ModelScan results as findings. Exit codes: 0 clean, 1 issues, 2 errors, 3 nothing
        it can scan.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $source = 'ModelScan'
    $scan = Invoke-HLModelScan -Path $Path
    if (-not $scan.Installed) {
        New-HLFinding -Severity Amber -Source $source -Id 'modelscan-not-run' -Title 'This model has files that can run code when loaded, and they were NOT scanned (ModelScan is not installed)' `
            -Advice (Get-HLAddonAdvice -Id 'python-tools') | Set-HLAddonNeed -Addon 'python-tools'
        return
    }
    if ($scan.ExitCode -eq 3) {
        New-HLFinding -Severity Info -Source $source -Title 'ModelScan found no files of a kind it can scan'
        return
    }
    if ($null -eq $scan.Report) {
        New-HLFinding -Severity Amber -Source $source -Id 'modelscan-not-run' -Title "ModelScan did not finish (exit code $($scan.ExitCode)), so the files were NOT scanned" `
            -Detail $scan.Output -Advice 'Do not load the pickle files until a scan has completed.'
        return
    }

    $summary = Get-HLJsonValue $scan.Report 'summary'
    $scanned = Get-HLJsonValue (Get-HLJsonValue $summary 'scanned') 'total_scanned'
    $issues = @(Get-HLJsonValue $scan.Report 'issues' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $errors = @(Get-HLJsonValue $scan.Report 'errors' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })

    $describe = {
        param($List)
        $lines = @($List | Select-Object -First 8 | ForEach-Object {
                '{0} ({1}) in {2}' -f (Get-HLJsonValue $_ 'description'), (Get-HLJsonValue $_ 'severity'), (Split-Path -Leaf ([string](Get-HLJsonValue $_ 'source')))
            })
        if ($List.Count -gt 8) { $lines += "and $($List.Count - 8) more" }
        $lines -join '; '
    }

    $serious = @($issues | Where-Object { [string](Get-HLJsonValue $_ 'severity') -in 'CRITICAL', 'HIGH' })
    $lesser = @($issues | Where-Object { [string](Get-HLJsonValue $_ 'severity') -notin 'CRITICAL', 'HIGH' })
    if ($serious.Count -gt 0) {
        # The fingerprint is the sorted name|hash of the files the serious issues name, so it
        # changes when any of them does; a file that cannot be hashed makes it 'unreadable'.
        $named = @($serious | ForEach-Object { [string](Get-HLJsonValue $_ 'source') } | Where-Object { $_ } | Sort-Object -Unique)
        $parts = @($named | ForEach-Object {
                $full = if ([System.IO.Path]::IsPathRooted($_)) { $_ } else { Join-Path -Path $Path -ChildPath $_ }
                $hash = Get-HLFileHashText -Path $full
                if ($hash -eq 'unreadable') { 'unreadable' } else { "$(Split-Path -Leaf $_)|$hash" }
            })
        if ($parts.Count -eq 0) { $parts = @('unreadable') }
        New-HLFinding -Severity Red -Source $source -Id 'modelscan-unsafe' -Title "ModelScan: $($serious.Count) dangerous operation(s) inside the model files" `
            -Detail "Loading these files would run code: $(& $describe $serious)" `
            -Advice 'Do not load this model. Delete it and look for a safetensors or GGUF version from the original publisher.' |
            Add-HLFindingFingerprint -Parts $parts
    }
    if ($lesser.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Id 'modelscan-unsafe' -Title "ModelScan: $($lesser.Count) questionable operation(s) inside the model files" `
            -Detail (& $describe $lesser) -Advice 'Prefer a safetensors or GGUF version of this model.'
    }
    if ($errors.Count -gt 0 -or $scan.ExitCode -eq 2) {
        $what = @($errors | Select-Object -First 5 | ForEach-Object { [string](Get-HLJsonValue $_ 'description') }) -join '; '
        New-HLFinding -Severity Amber -Source $source -Id 'modelscan-not-run' -Title "ModelScan could not read $($errors.Count) file(s), so they were NOT scanned" `
            -Detail $what -Advice 'A file a scanner cannot read is not a clean file.'
    }
    if ($issues.Count -eq 0 -and $errors.Count -eq 0 -and $scan.ExitCode -eq 0) {
        New-HLFinding -Severity Green -Source $source -Title "ModelScan: no unsafe operations in the $scanned file(s) it scanned"
    }
}

function Get-HLModelFileFinding {
    <#
    .SYNOPSIS
        For a model file or folder (for example a Hugging Face download): which formats
        are in it, with ModelScan run on the ones that can carry code.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [int]$Limit = 20000
    )

    $source = 'Format'
    $limit = $Limit
    $listFailed = $null
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $files = @(Get-Item -LiteralPath $Path)
    }
    else {
        $files = @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction SilentlyContinue -ErrorVariable listFailed | Select-Object -First $limit)
    }
    if ($listFailed) {
        New-HLFinding -Severity Gap -Source $source -Title "$(@($listFailed).Count) folder(s) could not be listed, so the files in them were NOT looked at" `
            -Detail ((@($listFailed | Select-Object -First 3 | ForEach-Object { [string]$_.TargetObject }) | Where-Object { $_ }) -join ' | ') `
            -Advice 'Check the folder permissions, or look at those folders yourself.'
    }
    if ($files.Count -ge $limit) {
        New-HLFinding -Severity Gap -Source $source -Title "Only the first $limit files were looked at" -Advice 'Check the sub-folders separately.'
    }

    $pickleTypes = @('.bin', '.pt', '.pth', '.ckpt', '.pkl', '.pickle', '.joblib', '.dill')
    $otherScannable = @('.h5', '.keras', '.pb', '.npy', '.npz')
    $safe = New-Object System.Collections.Generic.List[object]
    $pickle = New-Object System.Collections.Generic.List[object]
    $other = New-Object System.Collections.Generic.List[object]
    $code = New-Object System.Collections.Generic.List[object]
    $fake = New-Object System.Collections.Generic.List[object]
    foreach ($file in $files) {
        $extension = $file.Extension.ToLowerInvariant()
        if ($extension -eq '.gguf') {
            if (Test-HLGgufFile -Path $file.FullName) { $safe.Add($file) } else { $fake.Add($file) }
        }
        elseif ($extension -eq '.safetensors') { $safe.Add($file) }
        elseif ($extension -eq '.bin' -and (Test-HLGgufFile -Path $file.FullName)) { $safe.Add($file) }
        elseif ($pickleTypes -contains $extension) { $pickle.Add($file) }
        elseif ($otherScannable -contains $extension) { $other.Add($file) }
        elseif ($extension -eq '.py') { $code.Add($file) }
    }
    $names = {
        param($List)
        $shown = @($List | Select-Object -First 8 | ForEach-Object { '{0} ({1})' -f $_.Name, (Format-HLSize $_.Length) })
        if ($List.Count -gt 8) { $shown += "and $($List.Count - 8) more" }
        $shown -join ', '
    }

    if ($fake.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Title "$($fake.Count) file(s) are named .gguf but are not GGUF inside" `
            -Detail (& $names $fake) -Advice 'A wrong file type behind a trusted name is a warning sign. Do not load them.'
    }
    if ($pickle.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Id 'model-pickle' -Title "$($pickle.Count) file(s) are in a pickle-based format, which can run code when loaded" `
            -Detail "$(& $names $pickle). A scan can find known dangerous operations but cannot prove a pickle is safe." `
            -Advice 'Look for a .safetensors or .gguf version of the same model and use that instead.'
    }
    if ($code.Count -gt 0) {
        New-HLFinding -Severity Amber -Source $source -Title "The folder contains $($code.Count) Python file(s)" `
            -Detail "$(& $names $code). They run if you start them, or if you load the model with trust_remote_code=True." `
            -Advice 'Never pass trust_remote_code=True for a model you have not read the code of. Check the folder with scan-repo.'
    }
    if ($safe.Count -gt 0) {
        New-HLFinding -Severity Green -Source $source -Title "$($safe.Count) file(s) are safetensors or GGUF: data-only formats that cannot carry code" -Detail (& $names $safe)
    }
    if (($safe.Count + $pickle.Count + $other.Count + $fake.Count) -eq 0) {
        New-HLFinding -Severity Info -Source $source -Title 'No model files were found here' `
            -Detail "Looked at $($files.Count) file(s) for .safetensors, .gguf, pickle formats (.bin .pt .pth .ckpt .pkl) and .h5 / .keras / .pb / .npy."
    }

    if (($pickle.Count + $other.Count) -gt 0) {
        Get-HLModelScanFinding -Path $Path
    }
}
