Set-StrictMode -Version Latest

# Checks done before Windows Sandbox is opened: the settings (.wsb) file must match the
# documented format, and the folder it shows must really hold the files.

function Write-HLSandboxConfig {
    <#
    .SYNOPSIS
        Saves .wsb text as UTF-8 without a byte order mark.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Writes one settings file inside the HaltLaunch data folder.')]
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Path,
        [Parameter(Mandatory = $true)] [string]$Text
    )

    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Test-HLSandboxConfigText {
    <#
    .SYNOPSIS
        Checks .wsb text against the documented Windows Sandbox format. Returns a list of
        problems in plain words; an empty list means the text is fine.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text
    )

    $problems = New-Object System.Collections.Generic.List[string]
    $xml = New-Object System.Xml.XmlDocument
    try { $xml.LoadXml($Text) }
    catch {
        $problems.Add("it is not valid XML ($($_.Exception.Message))")
        return $problems.ToArray()
    }

    $root = $xml.DocumentElement
    if ($root.Name -cne 'Configuration') {
        $problems.Add("the outer element must be <Configuration>, not <$($root.Name)>")
        return $problems.ToArray()
    }

    $readOnlyCount = 0
    $writableCount = 0
    $switches = @('vGPU', 'Networking', 'AudioInput', 'VideoInput', 'ProtectedClient', 'PrinterRedirection', 'ClipboardRedirection')
    $seen = @{}
    foreach ($node in @($root.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })) {
        $name = $node.Name
        if ($seen.ContainsKey($name)) { $problems.Add("<$name> appears more than once") }
        $seen[$name] = $true

        if ($switches -ccontains $name) {
            $inner = Get-HLSandboxTextValue -Node $node -Problems $problems
            if ($null -ne $inner -and @('Enable', 'Disable', 'Default') -cnotcontains $inner) {
                $problems.Add("<$name> must be Enable, Disable or Default, not '$inner'")
            }
        }
        elseif ($name -ceq 'MemoryInMB') {
            $inner = Get-HLSandboxTextValue -Node $node -Problems $problems
            if ($null -ne $inner -and $inner -notmatch '^\d+$') { $problems.Add("<MemoryInMB> must be a whole number, not '$inner'") }
        }
        elseif ($name -ceq 'MappedFolders') {
            $folders = @($node.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
            if ($folders.Count -eq 0) { $problems.Add('<MappedFolders> holds no <MappedFolder>') }
            foreach ($folder in $folders) {
                if ($folder.Name -cne 'MappedFolder') {
                    $problems.Add("<MappedFolders> may only hold <MappedFolder>, but it holds <$($folder.Name)>")
                    continue
                }
                $hasHost = $false
                $readOnly = $false
                foreach ($part in @($folder.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })) {
                    if (@('HostFolder', 'SandboxFolder', 'ReadOnly') -cnotcontains $part.Name) {
                        $problems.Add("<MappedFolder> may only hold HostFolder, SandboxFolder and ReadOnly, but it holds <$($part.Name)>")
                        continue
                    }
                    $inner = Get-HLSandboxTextValue -Node $part -Problems $problems
                    if ($null -eq $inner) { continue }
                    if ($part.Name -ceq 'HostFolder') { $hasHost = $true }
                    if ($part.Name -ceq 'ReadOnly' -and $inner -ceq 'true') { $readOnly = $true }
                    if ($part.Name -ceq 'ReadOnly' -and @('true', 'false') -cnotcontains $inner) {
                        $problems.Add("<ReadOnly> must be true or false, not '$inner'")
                    }
                    elseif ($part.Name -cne 'ReadOnly' -and -not $inner.Trim()) {
                        $problems.Add("<$($part.Name)> is empty")
                    }
                }
                if (-not $hasHost) { $problems.Add('a <MappedFolder> has no usable <HostFolder>') }
                # Windows treats a folder without <ReadOnly>true</ReadOnly> as writable.
                if ($readOnly) { $readOnlyCount++ } else { $writableCount++ }
            }
            # HaltLaunch's own rule: the folder under test is read-only; at most one folder for output.
            if ($folders.Count -gt 0) {
                if ($readOnlyCount -ne 1) { $problems.Add("there must be exactly one read-only mapped folder (the folder to look at), but there are $readOnlyCount") }
                if ($writableCount -gt 1) { $problems.Add("there is more than one writable mapped folder ($writableCount); only one output folder is allowed") }
            }
        }
        elseif ($name -ceq 'LogonCommand') {
            $parts = @($node.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
            if ($parts.Count -ne 1 -or $parts[0].Name -cne 'Command') {
                $problems.Add('<LogonCommand> must hold exactly one <Command>')
            }
            else {
                $inner = Get-HLSandboxTextValue -Node $parts[0] -Problems $problems
                if ($null -ne $inner -and -not $inner.Trim()) { $problems.Add('<Command> is empty') }
            }
        }
        else {
            $problems.Add("<$name> is not a documented Windows Sandbox setting (names are case-sensitive)")
        }
    }
    return $problems.ToArray()
}

function Get-HLSandboxTextValue {
    <#
    .SYNOPSIS
        The text of a setting that must hold text only. Adds a problem and returns $null when
        the setting holds another element instead.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [System.Xml.XmlNode]$Node,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [System.Collections.Generic.List[string]]$Problems
    )

    $nested = @($Node.ChildNodes | Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
    if ($nested.Count -gt 0) {
        $Problems.Add("<$($Node.Name)> must hold text only, but it holds the element <$($nested[0].Name)>")
        return $null
    }
    return [string]$Node.InnerText
}

function Test-HLSandboxConfigFile {
    <#
    .SYNOPSIS
        Checks a saved .wsb file: no byte order mark, documented format, and every HostFolder
        exists. Returns a list of problems; empty means it is safe to open.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory = $true)] [string]$Path
    )

    $problems = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $problems.Add('the settings file is missing')
        return $problems.ToArray()
    }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $skip = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        $problems.Add('the file starts with a byte order mark (it must be plain UTF-8)')
        $skip = 3
    }
    $text = (New-Object System.Text.UTF8Encoding($false)).GetString($bytes, $skip, $bytes.Length - $skip)
    $found = Test-HLSandboxConfigText -Text $text
    foreach ($p in @($found)) { $problems.Add($p) }
    if (@($found).Count -eq 0) {
        $xml = New-Object System.Xml.XmlDocument
        $xml.LoadXml($text)
        foreach ($node in @($xml.SelectNodes('/Configuration/MappedFolders/MappedFolder/HostFolder'))) {
            if (-not (Test-Path -LiteralPath $node.InnerText -PathType Container)) {
                $problems.Add("the folder to show does not exist: $($node.InnerText)")
            }
        }
    }
    return $problems.ToArray()
}

function Wait-HLStageSettle {
    <#
    .SYNOPSIS
        A short pause after copying, so an antivirus that removes the copy has done so before
        the folder is checked (kept separate so tests can skip it).
    #>
    [CmdletBinding()]
    param(
        [int]$Seconds = 3
    )

    Start-Sleep -Seconds $Seconds
}

function Get-HLSandboxFolderProblem {
    <#
    .SYNOPSIS
        Says why a folder must not be shown in the sandbox: it is empty, or the file that was
        just copied there is gone or cut short. Returns '' when the folder is fine.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,

        # The original of the file that was copied into the folder, when there is one.
        [string]$ExpectedFrom
    )

    $av = ConvertTo-HLSentenceStart (Get-HLAntivirusText -Topic Name)
    $hint = "$av may have removed it; check Quarantine."
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        return "the folder $Folder is not there. $hint"
    }
    if ($ExpectedFrom) {
        $name = Split-Path -Leaf $ExpectedFrom
        $copy = Join-Path -Path $Folder -ChildPath $name
        if (-not (Test-Path -LiteralPath $copy -PathType Leaf)) {
            $what = if (@(Get-ChildItem -LiteralPath $Folder -Force).Count -eq 0) { 'the staging folder is empty' } else { 'the copy is missing from the staging folder' }
            return "${what}: $name is not in $Folder. $hint"
        }
        $want = (Get-Item -LiteralPath $ExpectedFrom -Force).Length
        $have = (Get-Item -LiteralPath $copy -Force).Length
        if ($want -ne $have) {
            return "the copy of $name in $Folder is $have bytes but the original is $want bytes. $av may have blocked or changed it; check Quarantine."
        }
        return ''
    }
    if (@(Get-ChildItem -LiteralPath $Folder -Force).Count -eq 0) {
        return "the folder $Folder is empty, so the sandbox would have nothing to show. If you expected files there, $av may have removed them; check Quarantine."
    }
    return ''
}

function Get-HLSandboxLaunchSummary {
    <#
    .SYNOPSIS
        Plain-text lines saying what the sandbox is about to be opened with: the files in the
        folder and the main settings from the .wsb file.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Folder,
        [Parameter(Mandatory = $true)] [string]$ConfigPath
    )

    $xml = New-Object System.Xml.XmlDocument
    $xml.LoadXml([System.IO.File]::ReadAllText($ConfigPath))
    $items = @(Get-ChildItem -LiteralPath $Folder -Force | Sort-Object Name | Select-Object -First 10 | ForEach-Object {
            if ($_.PSIsContainer) { "$($_.Name)\" } else { "$($_.Name) ($($_.Length) bytes)" }
        })
    $total = @(Get-ChildItem -LiteralPath $Folder -Force).Count
    $more = if ($total -gt $items.Count) { " and $($total - $items.Count) more" } else { '' }
    $mapped = @($xml.SelectNodes('/Configuration/MappedFolders/MappedFolder') | ForEach-Object {
            $readOnly = $_.SelectSingleNode('ReadOnly')
            "HostFolder: $($_.SelectSingleNode('HostFolder').InnerText); SandboxFolder: $($_.SelectSingleNode('SandboxFolder').InnerText); ReadOnly: $(if ($null -ne $readOnly) { $readOnly.InnerText } else { 'false' })"
        })
    $lines = @(
        "Checked just before opening - in the folder: $($items -join ', ')$more."
        "Settings file $ConfigPath -> $($mapped -join ' | '); Networking: $($xml.SelectSingleNode('/Configuration/Networking').InnerText)."
    )
    return ($lines -join ' ')
}
