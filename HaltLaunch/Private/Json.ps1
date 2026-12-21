# Reading and writing JSON the same way on Windows PowerShell 5.1 and on PowerShell 7.
#
# ConvertFrom-Json is not used for other programs' files: in 5.1 it fails on keys that differ
# only by case and on big files, and in 7 it turns text that looks like a date into a date.
# 5.1 has a reader in the .NET Framework that does neither; PowerShell 7 does not have that
# reader, so there a small reader on top of System.Text.Json gives the same shapes: an object
# is a dictionary with case-sensitive keys, a list is an array, text stays text.
# Nothing here is compiled at run time (no Add-Type with source code): an antivirus can refuse
# freshly compiled code, and a security tool must not depend on it.

function ConvertFrom-HLJsonElement {
    <#
    .SYNOPSIS
        One parsed JSON value (PowerShell 7 only) as plain PowerShell values. Without -AsObject an
        object is a dictionary with case-sensitive keys; with it, an object with properties, as
        ConvertFrom-Json gives in 5.1. A list is an array, text stays text, and a number is the
        smallest of int, long, decimal and double that holds it.
    .DESCRIPTION
        Written in PowerShell on purpose: nothing is compiled at run time, so it also works where
        an antivirus or a locked-down PowerShell refuses freshly compiled code.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] $Element,
        [switch]$AsObject
    )

    $kind = [string]$Element.ValueKind
    if ($kind -eq 'Object') {
        if ($AsObject) { $map = New-Object System.Management.Automation.PSObject; $members = $map.PSObject.Properties }
        else { $map = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal) }
        foreach ($property in $Element.EnumerateObject()) {
            $inner = $property.Value
            $innerKind = [string]$inner.ValueKind
            if ($innerKind -eq 'String') { $value = $inner.GetString() }
            elseif ($innerKind -eq 'Object' -or $innerKind -eq 'Array' -or $innerKind -eq 'Number') { $value = ConvertFrom-HLJsonElement -Element $inner -AsObject:$AsObject }
            elseif ($innerKind -eq 'True') { $value = $true }
            elseif ($innerKind -eq 'False') { $value = $false }
            else { $value = $null }
            if ($AsObject) { $members.Add([System.Management.Automation.PSNoteProperty]::new($property.Name, $value)) }
            else { $map[$property.Name] = $value }
        }
        return $map
    }
    if ($kind -eq 'Array') {
        $list = New-Object 'System.Collections.Generic.List[object]'
        foreach ($inner in $Element.EnumerateArray()) {
            $innerKind = [string]$inner.ValueKind
            if ($innerKind -eq 'String') { $list.Add($inner.GetString()) }
            elseif ($innerKind -eq 'True') { $list.Add($true) }
            elseif ($innerKind -eq 'False') { $list.Add($false) }
            elseif ($innerKind -eq 'Null' -or $innerKind -eq 'Undefined') { $list.Add($null) }
            else { $list.Add((ConvertFrom-HLJsonElement -Element $inner -AsObject:$AsObject)) }
        }
        # The comma keeps the array whole (an empty or one-item list stays a list).
        return , $list.ToArray()
    }
    if ($kind -eq 'String') { return $Element.GetString() }
    if ($kind -eq 'Number') {
        $small = 0; $big = [long]0; $exact = [decimal]0
        if ($Element.TryGetInt32([ref]$small)) { return $small }
        if ($Element.TryGetInt64([ref]$big)) { return $big }
        if ($Element.TryGetDecimal([ref]$exact)) { return $exact }
        return $Element.GetDouble()
    }
    if ($kind -eq 'True') { return $true }
    if ($kind -eq 'False') { return $false }
    return $null
}

function Read-HLJsonDocument {
    <#
    .SYNOPSIS
        Parses JSON text in PowerShell 7 and returns it as plain values (see ConvertFrom-HLJsonElement).
        Bad JSON throws.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)] [string]$Text,
        [switch]$AsObject
    )

    $options = New-Object System.Text.Json.JsonDocumentOptions
    $options.MaxDepth = 200
    $document = [System.Text.Json.JsonDocument]::Parse($Text, $options)
    try { $result = ConvertFrom-HLJsonElement -Element $document.RootElement -AsObject:$AsObject }
    finally { $document.Dispose() }
    if ($result -is [array]) { return , $result }
    return $result
}

function ConvertFrom-HLJsonText {
    <#
    .SYNOPSIS
        Parses JSON into dictionaries (case-sensitive keys) and arrays. Unlike ConvertFrom-Json
        it accepts keys that differ only by case (~/.claude.json has such keys) and large
        files, and never turns text into a date. Empty text gives nothing; bad JSON throws.
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.IDictionary])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Text
    )

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    if (Test-HLDesktopEdition) {
        Add-Type -AssemblyName System.Web.Extensions
        $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $serializer.MaxJsonLength = 256MB
        $serializer.RecursionLimit = 200
        return $serializer.DeserializeObject($Text)
    }
    # A top-level list is spread over the pipeline, as the 5.1 reader's result is.
    return (Read-HLJsonDocument -Text $Text)
}

function ConvertTo-HLJsonText {
    <#
    .SYNOPSIS
        Writes a dictionary (of text, numbers, true/false, lists and more dictionaries) as one
        line of JSON that ConvertFrom-HLJsonText reads back.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [AllowNull()]
        $Value
    )

    if (Test-HLDesktopEdition) {
        Add-Type -AssemblyName System.Web.Extensions
        $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $serializer.MaxJsonLength = 256MB
        $serializer.RecursionLimit = 200
        return $serializer.Serialize($Value)
    }
    ConvertTo-Json -InputObject $Value -Depth 100 -Compress
}

function ConvertFrom-HLJson {
    <#
    .SYNOPSIS
        ConvertFrom-Json with the same result in Windows PowerShell 5.1 and PowerShell 7: objects
        with properties, a list as one array, and text that looks like a date left as text
        (PowerShell 7's own ConvertFrom-Json makes a date of it, which changes what is read back).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, ValueFromPipeline = $true, Position = 0)]
        [AllowEmptyString()]
        [AllowNull()]
        [string]$InputObject
    )

    begin { $lines = New-Object System.Collections.Generic.List[string] }
    process { $lines.Add([string]$InputObject) }
    end {
        $text = $lines -join "`n"
        if (Test-HLDesktopEdition) {
            $result = if ($PSCmdlet.MyInvocation.ExpectingInput) { $text | ConvertFrom-Json } else { ConvertFrom-Json -InputObject $text }
        }
        else {
            if ([string]::IsNullOrWhiteSpace($text)) {
                if ($PSCmdlet.MyInvocation.ExpectingInput) { return }
                throw 'There is no JSON text to read.'
            }
            $result = Read-HLJsonDocument -Text $text -AsObject
        }
        # A list goes out as one array, as ConvertFrom-Json does in 5.1.
        if ($result -is [array]) { return , $result }
        return $result
    }
}
