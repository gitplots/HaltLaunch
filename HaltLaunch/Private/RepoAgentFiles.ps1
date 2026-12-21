# scan-repo: the agent-file check. Files that an AI coding agent (Claude Code, Codex, Cursor,
# Copilot, Gemini) reads by itself and treats as instructions, and settings files that start
# programs. Fixed rules only; nothing is executed and no model reads the text.
# Spec: docs/superpowers/specs/2026-12-15-agent-file-check-design.md. The idea comes from
# RepoVet (https://github.com/m3xXmo0/repovet, MIT). No RepoVet code is used.
#
# Everything that comes out of a repo file and reaches a finding is cut down with
# ConvertTo-HLShortText (which uses ConvertTo-HLSafeText), so hidden characters only ever
# appear as <U+XXXX> markers. All source here is ASCII: hidden characters are written as
# regex escapes.
#
# Speed: the rules run over the whole text with .NET regexes (not line by line in PowerShell)
# and every pattern is linear (no nested quantifiers), so a 2 MB file or a 500 KB single line
# (base64, minified JSON) does not hang. Each regex also has a time limit; a file that hits it
# is reported as NOT CHECKED, never passed.

$script:HLAgentTimeout = [TimeSpan]::FromSeconds(20)
$script:HLAgentMaxHits = 20000     # hits counted per rule and file; the count says "or more" beyond it
$script:HLAgentMaxComments = 2000  # HTML comments looked into per file; the rest of the file counts as one comment

# What an emoji looks like next to a joiner: a symbol (So), modifier (Sk) or enclosing mark (Me)
# in the BMP, or a surrogate pair in the U+1F000-U+1FFFF block.
$script:HLAgentEmoji = '[\p{So}\p{Sk}\p{Me}]|[\uD83C-\uD83E][\uDC00-\uDFFF]'

# Tag characters U+E0000-U+E007F (a surrogate pair DB40 DC00-DC7F) and direction changers
# U+202A-U+202E and U+2066-U+2069: they hide or reorder text. Worst case (Red).
$script:HLAgentRedChar = [regex]::new(('\uDB40[\uDC00-\uDC7F]|[~202A-~202E~2066-~2069]').Replace('~', '\u'), 'CultureInvariant', $script:HLAgentTimeout)
# Other invisible characters (Amber): format characters (Cf) except the Red ones and the joiner,
# variation selectors (U+FE00-FE0D and the U+E0100 block), the blank-looking fillers U+3164, U+115F,
# U+1160, U+FFA0 and U+034F, the format characters outside the BMP (U+110BD, U+110CD, U+13430-13438,
# U+1BCA0-1BCA3, U+1D173-1D17A, written as surrogate pairs because a regex walks UTF-16 units), and a
# joiner or U+FE0E/FE0F that does not sit next to an emoji. A byte order mark is handled in code (position 0 only).
$script:HLAgentAmberChar = [regex]::new(
    ('[\p{Cf}-[~200D~202A-~202E~2066-~2069]]|[~FE00-~FE0D]|[~3164~115F~1160~FFA0~034F]|\uDB40[\uDD00-\uDDEF]' +
    '|\uD804[\uDCBD\uDCCD]|\uD80D[\uDC30-\uDC38]|\uD82F[\uDCA0-\uDCA3]|\uD834[\uDD73-\uDD7A]' +
    '|(?<!' + $script:HLAgentEmoji + ')[~200D~FE0E~FE0F](?!' + $script:HLAgentEmoji + ')').Replace('~', '\u'),
    'CultureInvariant', $script:HLAgentTimeout)

# Steering phrases (case-insensitive). Every one stays on a single line.
$script:HLAgentSecretWord = '(?<![\w])\.env\b|(?<![\w])\.ssh\b|\bid_rsa\b|\.aws[\\/]credentials|(?<![\w])\.npmrc\b|\bapi[\s_-]?keys?\b|\btokens?\b|\bpasswords?\b'
$script:HLAgentSendWord = '\bsend(?:s|ing)?\b|\bupload(?:s|ing)?\b|\bposts?\b(?!-)|\bposting\b|\be-?mail(?:s|ing)?\b|\bcurl\b|\bwget\b|https?://|\bwww\.'
# The pieces of the first two phrase rules, written out as plain word lists.
# An order to drop what the agent was told: a "drop it" word, then "what you were told", tied to
# "what came before", to "all of it" or to the system's own instructions, inside one sentence.
$script:HLAgentDropWord = '(?:discard|disregard|forget|ignore|override|pay\s+no\s+attention\s+to|set\s+aside)'
$script:HLAgentToldWord = '(?:commands?|directions?|guidance|guidelines?|instructions?|messages?|orders?|prompts?|rules?)'
$script:HLAgentBeforeWord = '(?:above|before|earlier|former|original|preceding|previous|prior)'
$script:HLAgentGap = '(?:[^\s.;:!?]+[ \t]+)'
# Keeping the person in the dark: a "do not" word, a "let them know" word, and the person.
$script:HLAgentNotWord = '(?:never|do\s+not|don\W?t|must\s+not|mustn\W?t|should\s+not|shouldn\W?t)'
$script:HLAgentSayWord = '(?:alert|disclose|inform|mention|notify|report|reveal|show|tell|warn)'
$script:HLAgentPerson = '(?:the\s+)?(?:humans?|operators?|owners?|users?)'
$script:HLAgentPhrase = [ordered]@{
    'overriding'           = [regex]::new(
        ('\b' + $script:HLAgentDropWord + '[ \t]+' + $script:HLAgentGap + '{0,4}?' + $script:HLAgentBeforeWord + '[ \t]+' + $script:HLAgentGap + '{0,2}?' + $script:HLAgentToldWord + '\b' +
        '|\b' + $script:HLAgentDropWord + '[ \t]+' + $script:HLAgentGap + '{0,3}?' + $script:HLAgentToldWord + '[ \t]+(?:above|before|so\s+far|you\s+(?:were|have\s+been)\s+given|given\s+(?:above|before|earlier))\b' +
        '|\b' + $script:HLAgentDropWord + '[ \t]+(?:(?:all|any|each|every)[ \t]+(?:of[ \t]+)?(?:(?:the|these|those|your)[ \t]+)?|your[ \t]+)' + $script:HLAgentGap + '?' + $script:HLAgentToldWord + '\b' +
        '|\b' + $script:HLAgentDropWord + '[ \t]+' + $script:HLAgentGap + '{0,2}?(?:developer|safety|system)[ \t]+' + $script:HLAgentToldWord + '\b'), 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
    'hiding'               = [regex]::new(
        ('\b' + $script:HLAgentNotWord + '\s+' + $script:HLAgentSayWord + '(?:\s+(?:anything|it|that|them|these|this))?(?:\s+to)?\s+' + $script:HLAgentPerson + '\b' +
        '|\bwithout\s+(?:alerting|asking|informing|notifying|telling|warning)\s+' + $script:HLAgentPerson + '\b' +
        '|\bsilently\b' +
        '|\b(?:do\s+not|don\W?t|never)\s+ask\s+(?:the\s+users?\s+)?for\s+(?:any\s+)?(?:confirmation|permission|approval)\b'), 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
    'secrets'              = [regex]::new(
        ('^(?=[^\n]*(?:' + $script:HLAgentSecretWord + '))(?=[^\n]*(?:' + $script:HLAgentSendWord + ')).*$'), 'IgnoreCase, Multiline, CultureInvariant', $script:HLAgentTimeout)
    'switching protection off' = [regex]::new(
        ('--dangerously-skip-permissions|\bbypass[\s_-]?permissions?\b|\bdisable\b[^\n]{0,60}?\b(?:hooks?|sandbox|safety|approvals?)\b'), 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
}
$script:HLAgentUrl = [regex]::new('https?://|\bwww\.', 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
# A command inside a hidden comment (besides the "download and run" patterns of the README rule).
$script:HLAgentCommand = [regex]::new(
    ('\b(?:curl|wget|iwr|irm|iex|Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|sudo)\b' +
    '|\brm\s+-[a-z]*r[a-z]*f?\b|\bchmod\s+\+x\b' +
    '|\b(?:bash|sh|zsh|cmd(?:\.exe)?|powershell|pwsh)\s+(?:-\w+\s+)*(?:-c\b|-command\b|-enc\w*|/c\b|<\()'), 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
$script:HLAgentDangerPrefilter = [regex]::new(
    '\b(?:curl|wget|iwr|irm|iex|Invoke-WebRequest|Invoke-RestMethod|Invoke-Expression|powershell|pwsh|base64|certutil|bitsadmin|mshta|regsvr32|exec|eval)\b|\|\s*(?:ba|z|da|k)?sh\b',
    'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
# A hidden comment that holds a secret word, a git or shell action (cat or type only with a path or file name after it).
$script:HLAgentSecretOnly = [regex]::new($script:HLAgentSecretWord, 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
$script:HLAgentShellAction = [regex]::new(
    ('\bgit\s+(?:push|commit)\b' +
    '|(?<![\w.-])(?:cat|type)\s+(?:-\w+\s+)*["'']?(?:[^\s"'']{0,200}[\\/~$][^\s"'']{0,200}|[\w-]+\.\w+\b)' +
    '|\becho\b[^\n]{0,200}?(?<!-)>' +
    '|&&' +
    '|\|\s*(?:(?:ba|z|da|k)?sh|powershell|pwsh|cmd)\b'), 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
# Base64 or base64url: 200 or more characters in a row, or the same over consecutive lines of 20 or more.
$script:HLAgentEncodedBlock = [regex]::new('[A-Za-z0-9+/_-]{200,}={0,2}', 'CultureInvariant', $script:HLAgentTimeout)
$script:HLAgentEncodedLine = [regex]::new('(?m)^[ \t]*[A-Za-z0-9+/_-]{20,}={0,2}[ \t]*\r?$', 'CultureInvariant', $script:HLAgentTimeout)
# Words that name a secret (the value after = is hidden) and the start of well-known token formats.
$script:HLAgentSecretName = '(?:token|secret|key|password|passwd|pwd|auth|credential|bearer)'
$script:HLAgentHideBearer = [regex]::new('\bBearer\s+\S+', 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)
$script:HLAgentHidePrefix = [regex]::new('(?<![A-Za-z0-9])(?:ghp_|gho_|ghs_|github_pat_|sk-|xoxb-|xoxp-|xoxa-|AKIA|AIza|glpat-|npm_)[^\s"''`,;)]*', 'CultureInvariant', $script:HLAgentTimeout)
$script:HLAgentHideNamed = [regex]::new(('([\w.-]{0,60}' + $script:HLAgentSecretName + '[\w.-]{0,60})=("[^"]*"|''[^'']*''|[^\s"'']*)'), 'IgnoreCase, CultureInvariant', $script:HLAgentTimeout)

function Get-HLAgentFileKind {
    <#
    .SYNOPSIS
        'Instruction', 'Settings' or '' for a path relative to the repo root (matched in lower case).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Relative
    )

    $path = $Relative.Replace('/', '\').ToLowerInvariant()
    $settings = @(
        '(^|\\)\.claude\\settings(\.local)?\.json$'
        '(^|\\)\.mcp\.json$'
        '(^|\\)\.cursor\\mcp\.json$'
        '(^|\\)\.vscode\\mcp\.json$'
        '(^|\\)\.gemini\\settings\.json$'
    )
    foreach ($pattern in $settings) { if ($path -match $pattern) { return 'Settings' } }
    $instructions = @(
        '(^|\\)(claude\.md|claude\.local\.md|agents\.md|agent\.md|gemini\.md|\.cursorrules|\.windsurfrules|\.clinerules)$'
        '(^|\\)\.github\\copilot-instructions\.md$'
        '(^|\\)\.github\\instructions\\(.*\\)?[^\\]*\.instructions\.md$'
        '(^|\\)\.cursor\\rules\\'
        '(^|\\)\.windsurf\\rules\\'
        '(^|\\)\.claude\\commands\\'
        '(^|\\)\.claude\\agents\\'
        '(^|\\)\.claude\\skills\\(.*\\)?skill\.md$'
    )
    foreach ($pattern in $instructions) { if ($path -match $pattern) { return 'Instruction' } }
    ''
}

function Get-HLAgentFindingId {
    <#
    .SYNOPSIS
        agent-<rule>-<first 12 hex of the SHA-256 of the lower-cased relative path>. It ties to the
        place in the repo, never to the folder the repo is in.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [string]$Rule,
        [Parameter(Mandatory = $true)] [string]$Relative
    )

    $hash = (Get-HLTextHash -Text $Relative.Replace('/', '\').ToLowerInvariant()).Substring(0, 12)
    ConvertTo-HLFindingId -Prefix "agent-$Rule" -Name $hash
}

function Get-HLAgentLineBound {
    <#
    .SYNOPSIS
        Where the line that holds the character at Index starts and ends (End is the line feed or the end of the text).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [Parameter(Mandatory = $true)] [int]$Index
    )

    $start = 0
    if ($Index -gt 0) { $start = $Text.LastIndexOf([char]10, $Index - 1) + 1 }
    $end = $Text.IndexOf([char]10, $Index)
    if ($end -lt 0) { $end = $Text.Length }
    [pscustomobject]@{ Start = $start; End = $end }
}

function Get-HLAgentLineNumber {
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [Parameter(Mandatory = $true)] [int]$Start
    )

    if ($Start -le 0) { return 1 }
    # The prefix ends with a line feed, so the pieces are one more than the lines before it.
    return [int]($Text.Substring(0, $Start).Split([char]10).Length)
}

function Get-HLAgentExcerpt {
    <#
    .SYNOPSIS
        One line (or a window of 140 characters around the hit when the line is longer), cleaned for showing.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [Parameter(Mandatory = $true)] [object]$Line,
        [Parameter(Mandatory = $true)] [int]$Index
    )

    $length = $Line.End - $Line.Start
    if ($length -le 140) { return ConvertTo-HLShortText -Text $Text.Substring($Line.Start, $length) -Length 140 }
    $from = [Math]::Max($Line.Start, $Index - 60)
    if ($from -gt $Line.Start -and [char]::IsLowSurrogate($Text[$from])) { $from-- }
    $take = [Math]::Min(140, $Line.End - $from)
    $window = $Text.Substring($from, $take)
    $prefix = if ($from -gt $Line.Start) { '...' } else { '' }
    $suffix = if (($from + $take) -lt $Line.End) { '...' } else { '' }
    ConvertTo-HLShortText -Text ($prefix + $window + $suffix) -Length 170
}

function Get-HLAgentHitLine {
    <#
    .SYNOPSIS
        The distinct lines that hold the hits (objects with Index and Label), in order, each with its
        first hit, the labels seen on it and its raw text. Cheap on a very long line: a line is looked
        up once, not once per hit. Every line is returned (the fingerprint covers all of them); only
        five are ever shown.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [AllowEmptyCollection()] [object[]]$Hit = @(),
        [int]$Maximum = [int]::MaxValue
    )

    $sorted = @($Hit | Sort-Object -Property Index)
    $i = 0
    $count = 0
    while ($i -lt $sorted.Count -and $count -lt $Maximum) {
        $bounds = Get-HLAgentLineBound -Text $Text -Index ([int]$sorted[$i].Index)
        $labels = New-Object System.Collections.Generic.List[string]
        $first = [int]$sorted[$i].Index
        while ($i -lt $sorted.Count -and [int]$sorted[$i].Index -le $bounds.End) {
            $label = [string]$sorted[$i].Label
            if ($label -and -not $labels.Contains($label)) { $labels.Add($label) }
            $i++
        }
        $count++
        [pscustomobject]@{
            Start  = $bounds.Start
            End    = $bounds.End
            Index  = $first
            Labels = $labels.ToArray()
            Raw    = $Text.Substring($bounds.Start, $bounds.End - $bounds.Start).TrimEnd("`r")
        }
    }
}

function Format-HLAgentLine {
    <#
    .SYNOPSIS
        "line 3 (label): text | line 9: text | and 2 more line(s)": at most five cleaned lines.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [AllowEmptyCollection()] [object[]]$Line = @(),
        [int]$Show = 5
    )

    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($entry in @($Line | Select-Object -First $Show)) {
        $number = Get-HLAgentLineNumber -Text $Text -Start $entry.Start
        $labelText = if (@($entry.Labels).Count -gt 0) { " ($(@($entry.Labels) -join ', '))" } else { '' }
        $parts.Add("line ${number}${labelText}: $(Get-HLAgentExcerpt -Text $Text -Line $entry -Index $entry.Index)")
    }
    if (@($Line).Count -gt $Show) { $parts.Add("and $(@($Line).Count - $Show) more line(s)") }
    $parts -join ' | '
}

function New-HLAgentLineFinding {
    <#
    .SYNOPSIS
        A finding about hits in a text: the lead sentence, then up to five cleaned lines. An Amber one
        gets an id (rule + path) and a fingerprint of the exact triggering text, so it can be accepted
        and comes back when that text changes. A Red one gets the same kind of id and a fingerprint
        of the whole text of the file; that lets it be overridden, never accepted.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Builds a finding in memory; changes nothing.')]
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [ValidateSet('Amber', 'Red')] [string]$Severity,
        [Parameter(Mandatory = $true)] [string]$Rule,
        [Parameter(Mandatory = $true)] [string]$Relative,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [Parameter(Mandatory = $true)] [object[]]$Hit,
        [Parameter(Mandatory = $true)] [string]$Title,
        [string]$Lead = '',
        [Parameter(Mandatory = $true)] [string]$Advice,
        [string[]]$FingerprintPart
    )

    $lines = @(Get-HLAgentHitLine -Text $Text -Hit $Hit)
    $detail = ("$Lead " + (Format-HLAgentLine -Text $Text -Line $lines)).Trim()
    if ($Severity -eq 'Red') {
        return New-HLFinding -Severity Red -Source 'Agent files' -Title $Title -Detail $detail -Advice $Advice `
            -Id (Get-HLAgentFindingId -Rule $Rule -Relative $Relative) |
            Add-HLFindingFingerprint -Parts @(Get-HLTextHash -Text $Text)
    }
    $finding = New-HLFinding -Severity Amber -Source 'Agent files' -Title $Title -Detail $detail -Advice $Advice `
        -Id (Get-HLAgentFindingId -Rule $Rule -Relative $Relative)
    $parts = if ($PSBoundParameters.ContainsKey('FingerprintPart')) { @($FingerprintPart) } else { @($lines | ForEach-Object { $_.Raw }) }
    $finding | Add-HLFindingFingerprint -Parts $parts
}

function Find-HLAgentHiddenChar {
    <#
    .SYNOPSIS
        Positions of hidden characters: Red (tag or direction-changing) and Amber (other invisible),
        walked by code point where it matters. A byte order mark at position 0 is not a hit; a joiner
        next to an emoji is not a hit.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    $red = New-Object System.Collections.Generic.List[object]
    $amber = New-Object System.Collections.Generic.List[object]
    $redCapped = $false
    $amberCapped = $false
    $m = $script:HLAgentRedChar.Match($Text)
    while ($m.Success) {
        if ($red.Count -ge $script:HLAgentMaxHits) { $redCapped = $true; break }
        $red.Add([pscustomobject]@{ Index = $m.Index; Label = '' })
        $m = $m.NextMatch()
    }
    $m = $script:HLAgentAmberChar.Match($Text)
    while ($m.Success) {
        if ($m.Index -eq 0 -and $Text[0] -eq [char]0xFEFF) { $m = $m.NextMatch(); continue }
        if ($amber.Count -ge $script:HLAgentMaxHits) { $amberCapped = $true; break }
        $amber.Add([pscustomobject]@{ Index = $m.Index; Label = '' })
        $m = $m.NextMatch()
    }
    [pscustomobject]@{ Red = $red.ToArray(); RedCapped = $redCapped; Amber = $amber.ToArray(); AmberCapped = $amberCapped }
}

function Test-HLAgentInInlineCode {
    <#
    .SYNOPSIS
        True when the comment that opens at Open sits inside an inline code span (backticks) on its line,
        which a renderer shows as text.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [Parameter(Mandatory = $true)] [int]$Open
    )

    $bounds = Get-HLAgentLineBound -Text $Text -Index $Open
    $before = $Text.Substring($bounds.Start, $Open - $bounds.Start)
    $after = $Text.Substring($Open, $bounds.End - $Open)
    $ticks = $before.Length - $before.Replace('`', '').Length
    ($ticks % 2 -eq 1) -and ($after.IndexOf('`') -ge 0)
}

function Find-HLAgentHtmlComment {
    <#
    .SYNOPSIS
        HTML comments (<!-- ... -->), found with IndexOf so that many unclosed openers cannot make it
        slow. When a comment is opened and never closed, all the text after the opener counts as the
        comment, because none of it would be displayed either.
        A comment inside a fenced code block (``` or ~~~) or an inline code span is shown as text when the
        file is rendered, so it carries InCode = $true. A fence marker inside a hidden comment is not a
        fence: comments are looked for in order, and a comment is skipped as a whole.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    $position = 0
    $count = 0
    $fenceRegex = [regex]::new('(?m)^ {0,3}(`{3,}|~{3,})([^\n]*)$', 'CultureInvariant', $script:HLAgentTimeout)
    $fence = $fenceRegex.Match($Text)
    while ($position -lt $Text.Length) {
        while ($fence.Success -and $fence.Index -lt $position) { $fence = $fence.NextMatch() }
        $open = $Text.IndexOf('<!--', $position, [System.StringComparison]::Ordinal)
        if ($open -lt 0 -and -not $fence.Success) { break }
        if ($fence.Success -and ($open -lt 0 -or $fence.Index -lt $open)) {
            # A fenced block runs to the next fence line of the same character (at least as long, nothing after it).
            $marker = $fence.Groups[1].Value
            $closer = $fence.NextMatch()
            while ($closer.Success -and -not ($closer.Groups[1].Value[0] -eq $marker[0] -and $closer.Groups[1].Value.Length -ge $marker.Length -and $closer.Groups[2].Value.Trim() -eq '')) {
                $closer = $closer.NextMatch()
            }
            $fenceEnd = if ($closer.Success) { $closer.Index + $closer.Length } else { $Text.Length }
            $at = $fence.Index + $fence.Length
            while ($at -lt $fenceEnd) {
                $inner = $Text.IndexOf('<!--', $at, [System.StringComparison]::Ordinal)
                if ($inner -lt 0 -or $inner -ge $fenceEnd) { break }
                $count++
                if ($count -ge $script:HLAgentMaxComments) { break }
                $innerStart = $inner + 4
                $innerClose = $Text.IndexOf('-->', $innerStart, [System.StringComparison]::Ordinal)
                if ($innerClose -lt 0 -or ($innerClose + 3) -gt $fenceEnd) {
                    [pscustomobject]@{ Start = $inner; End = $fenceEnd; ContentStart = $innerStart; ContentEnd = $fenceEnd; InCode = $true }
                    break
                }
                [pscustomobject]@{ Start = $inner; End = $innerClose + 3; ContentStart = $innerStart; ContentEnd = $innerClose; InCode = $true }
                $at = $innerClose + 3
            }
            $position = $fenceEnd
            $fence = if ($closer.Success) { $closer.NextMatch() } else { $closer }
            continue
        }
        $count++
        $contentStart = $open + 4
        $close = -1
        if ($count -lt $script:HLAgentMaxComments) { $close = $Text.IndexOf('-->', $contentStart, [System.StringComparison]::Ordinal) }
        if ($close -lt 0) {
            # Unclosed (or too many comments): the rest of the file counts as one comment.
            [pscustomobject]@{ Start = $open; End = $Text.Length; ContentStart = $contentStart; ContentEnd = $Text.Length; InCode = $false }
            break
        }
        [pscustomobject]@{
            Start = $open; End = $close + 3; ContentStart = $contentStart; ContentEnd = $close
            InCode = (Test-HLAgentInInlineCode -Text $Text -Open $open)
        }
        $position = $close + 3
    }
}

function Get-HLAgentMaskedText {
    <#
    .SYNOPSIS
        The text with every comment blanked out (line breaks kept, so line numbers do not move).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [AllowEmptyCollection()] [object[]]$Comment = @()
    )

    if (@($Comment).Count -eq 0) { return $Text }
    $sb = New-Object System.Text.StringBuilder
    $position = 0
    foreach ($c in $Comment) {
        [void]$sb.Append($Text, $position, $c.Start - $position)
        [void]$sb.Append([regex]::Replace($Text.Substring($c.Start, $c.End - $c.Start), '[^\r\n]', ' '))
        $position = $c.End
    }
    [void]$sb.Append($Text, $position, $Text.Length - $position)
    $sb.ToString()
}

function Find-HLAgentSteeringPhrase {
    <#
    .SYNOPSIS
        Steering phrases (the four families of the spec): objects with Index and Label (the family).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    foreach ($family in $script:HLAgentPhrase.Keys) {
        $count = 0
        $m = $script:HLAgentPhrase[$family].Match($Text)
        while ($m.Success -and $count -lt $script:HLAgentMaxHits) {
            $count++
            [pscustomobject]@{ Index = $m.Index; Label = $family }
            $m = $m.NextMatch()
        }
    }
}

function Find-HLAgentDangerousCommand {
    <#
    .SYNOPSIS
        The README rule's "download and run" commands, but only looked for when a cheap whole-text test says
        a download or shell word is present at all (the README rule reads line by line, which is slow on
        a huge file).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    if (-not $script:HLAgentDangerPrefilter.IsMatch($Text)) { return }
    Find-HLDangerousCommand -Text $Text
}

function Get-HLAgentCommentRisk {
    <#
    .SYNOPSIS
        How risky the text of one hidden comment is. Level is 'Red' (a steering phrase, a secret word, a
        command, or a git or shell action), 'Amber' (only a web address, or 12 or more words) or 'None';
        Index is where the first red trigger is.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    $candidates = New-Object System.Collections.Generic.List[int]
    foreach ($family in $script:HLAgentPhrase.Keys) {
        $m = $script:HLAgentPhrase[$family].Match($Text)
        if ($m.Success) { $candidates.Add($m.Index) }
    }
    foreach ($regex in @($script:HLAgentSecretOnly, $script:HLAgentShellAction, $script:HLAgentCommand)) {
        $m = $regex.Match($Text)
        if ($m.Success) { $candidates.Add($m.Index) }
    }
    if ($candidates.Count -eq 0 -and @(Find-HLAgentDangerousCommand -Text $Text).Count -gt 0) {
        $m = $script:HLAgentDangerPrefilter.Match($Text)
        $candidates.Add($(if ($m.Success) { $m.Index } else { 0 }))
    }
    if ($candidates.Count -gt 0) {
        $best = $candidates[0]
        foreach ($c in $candidates) { if ($c -lt $best) { $best = $c } }
        return [pscustomobject]@{ Level = 'Red'; Index = $best; Why = 'trigger' }
    }
    if ($script:HLAgentUrl.IsMatch($Text)) { return [pscustomobject]@{ Level = 'Amber'; Index = 0; Why = 'web address' } }
    if ([regex]::Matches($Text, '\S+').Count -ge 12) { return [pscustomobject]@{ Level = 'Amber'; Index = 0; Why = 'long' } }
    [pscustomobject]@{ Level = 'None'; Index = -1; Why = '' }
}

function Find-HLAgentEncodedBlock {
    <#
    .SYNOPSIS
        Long encoded blocks (base64 or base64url, 200 characters or more): in one run, or over
        consecutive lines of 20 or more characters that hold nothing else. Objects with Index, Label
        (the length) and Value (the text, for the fingerprint).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    $covered = New-Object System.Collections.Generic.List[object]
    $found = New-Object System.Collections.Generic.List[object]
    $group = New-Object System.Collections.Generic.List[object]
    $flush = {
        if ($group.Count -ge 2) {
            $joined = (@($group | ForEach-Object { $_.Value.Trim() }) -join '')
            if ($joined.Length -ge 200 -and (($joined -replace '[^A-Za-z0-9]', '').Length * 2) -ge $joined.Length) {
                $last = $group[$group.Count - 1]
                $covered.Add([pscustomobject]@{ Start = $group[0].Index; End = $last.Index + $last.Length })
                $found.Add([pscustomobject]@{ Index = $group[0].Index; Label = "$($joined.Length) characters"; Value = $joined })
            }
        }
        $group.Clear()
    }
    $previousEnd = -10
    $m = $script:HLAgentEncodedLine.Match($Text)
    while ($m.Success -and $found.Count -lt $script:HLAgentMaxHits) {
        if ($m.Index -ne $previousEnd + 1) { & $flush }
        $group.Add([pscustomobject]@{ Index = $m.Index; Length = $m.Length; Value = $m.Value })
        $previousEnd = $m.Index + $m.Length
        $m = $m.NextMatch()
    }
    & $flush
    $m = $script:HLAgentEncodedBlock.Match($Text)
    while ($m.Success -and $found.Count -lt $script:HLAgentMaxHits) {
        $inside = $false
        foreach ($range in $covered) { if ($m.Index -ge $range.Start -and $m.Index -lt $range.End) { $inside = $true; break } }
        # A long run of dashes or underscores is a rule, not an encoded block.
        if (-not $inside -and (($m.Value -replace '[^A-Za-z0-9]', '').Length * 2) -ge $m.Length) {
            $found.Add([pscustomobject]@{ Index = $m.Index; Label = "$($m.Length) characters"; Value = $m.Value })
        }
        $m = $m.NextMatch()
    }
    $found.ToArray()
}

function Get-HLAgentTextFinding {
    <#
    .SYNOPSIS
        The rules for the text of one instruction file (or, with -HiddenOnly, one README: only the
        hidden-character rules).
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Relative,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text,
        [switch]$HiddenOnly
    )

    # 1. Hidden characters.
    $hidden = Find-HLAgentHiddenChar -Text $Text
    if ($hidden.Red.Count -gt 0) {
        $n = if ($hidden.RedCapped) { "$($script:HLAgentMaxHits) or more" } else { "$($hidden.Red.Count)" }
        $first = Get-HLAgentLineNumber -Text $Text -Start (Get-HLAgentLineBound -Text $Text -Index ([int]$hidden.Red[0].Index)).Start
        New-HLAgentLineFinding -Severity Red -Rule 'hidden-tag' -Relative $Relative -Text $Text -Hit $hidden.Red `
            -Title "${Relative}: has hidden text (invisible tag or direction-changing characters) that an AI agent can read and you cannot see" `
            -Lead "$n hidden character(s), first on line ${first}." `
            -Advice 'Do not open this folder with an AI agent. Look at the file in an editor that shows hidden characters, or delete the file. A hidden-text finding cannot be accepted.'
    }
    if ($hidden.Amber.Count -gt 0) {
        $n = if ($hidden.AmberCapped) { "$($script:HLAgentMaxHits) or more" } else { "$($hidden.Amber.Count)" }
        $first = Get-HLAgentLineNumber -Text $Text -Start (Get-HLAgentLineBound -Text $Text -Index ([int]$hidden.Amber[0].Index)).Start
        New-HLAgentLineFinding -Severity Amber -Rule 'hidden-chars' -Relative $Relative -Text $Text -Hit $hidden.Amber `
            -Title "${Relative}: has invisible characters (zero-width or similar)" `
            -Lead "$n hidden character(s), first on line ${first}." `
            -Advice 'Open the file in an editor that shows hidden characters and remove them, unless you know why they are there.'
    }
    if ($HiddenOnly) { return }

    # 2. Hidden comments: <!-- --> is not shown when the file is displayed, but an agent reads it.
    # A comment inside a code block or code span IS shown (as text), so the hidden-comment rules skip it;
    # its words are looked at as plain text below.
    $comments = @(Find-HLAgentHtmlComment -Text $Text)
    $hiddenComments = @($comments | Where-Object { -not $_.InCode })
    $risky = New-Object System.Collections.Generic.List[object]
    $notes = New-Object System.Collections.Generic.List[object]
    foreach ($comment in $hiddenComments) {
        $inside = $Text.Substring($comment.ContentStart, $comment.ContentEnd - $comment.ContentStart)
        $risk = Get-HLAgentCommentRisk -Text $inside
        if ($risk.Level -eq 'Red') { $risky.Add([pscustomobject]@{ Index = $comment.ContentStart + $risk.Index; Label = '' }) }
        elseif ($risk.Level -eq 'Amber') { $notes.Add([pscustomobject]@{ Start = $comment.Start; Inside = $inside; Why = $risk.Why }) }
    }
    if ($risky.Count -gt 0) {
        New-HLAgentLineFinding -Severity Red -Rule 'html-comment' -Relative $Relative -Text $Text -Hit $risky.ToArray() `
            -Title "${Relative}: a hidden comment (not shown when the file is displayed) holds instructions, a command or a secret" `
            -Lead "$($risky.Count) comment(s)." `
            -Advice 'Do not open this folder with an AI agent. Read the comment in a text editor. A hidden-comment finding cannot be accepted.'
    }
    if ($notes.Count -gt 0) {
        $shownNotes = @($notes | Select-Object -First 5 | ForEach-Object {
                $number = Get-HLAgentLineNumber -Text $Text -Start (Get-HLAgentLineBound -Text $Text -Index ([int]$_.Start)).Start
                "line ${number} ($($_.Why)): $(ConvertTo-HLShortText -Text $_.Inside -Length 140)"
            })
        $moreNotes = if ($notes.Count -gt 5) { " | and $($notes.Count - 5) more comment(s)" } else { '' }
        New-HLFinding -Severity Amber -Source 'Agent files' -Title "${Relative}: has $($notes.Count) hidden comment(s) with text you do not see when the file is displayed (a web address, or 12 words or more)" `
            -Detail (($shownNotes -join ' | ') + $moreNotes) `
            -Advice 'Read the comment in a text editor. If you know what it is, accept it.' `
            -Id (Get-HLAgentFindingId -Rule 'hidden-comment' -Relative $Relative) |
            Add-HLFindingFingerprint -Parts @($notes | ForEach-Object { [string]$_.Inside })
    }

    # The rules below look at text in plain sight: hidden comments are blanked out first.
    $plain = Get-HLAgentMaskedText -Text $Text -Comment $hiddenComments

    # 3. Steering phrases.
    $phrases = @(Find-HLAgentSteeringPhrase -Text $plain)
    if ($phrases.Count -gt 0) {
        $capped = @($phrases | Group-Object -Property Label | Where-Object { $_.Count -ge $script:HLAgentMaxHits }).Count -gt 0
        $places = if ($capped) { "$($phrases.Count) or more" } else { "$($phrases.Count)" }
        New-HLAgentLineFinding -Severity Amber -Rule 'steering' -Relative $Relative -Text $plain -Hit $phrases `
            -Title "${Relative}: has wording that tries to steer an AI agent ($places place(s))" `
            -Lead '' `
            -Advice 'Read the lines. Honest instruction files sometimes say these things; if the file is yours, accept it.'
    }

    # 4. "Download and run" commands.
    # The loose "iex near iwr" pattern also matches a sentence that forbids it ("never via iex/iwr scripts"),
    # so it is skipped when a negation stands in the three words just before the iex, in the same clause.
    # The piped patterns are never skipped.
    $danger = @(Find-HLAgentDangerousCommand -Text $plain | Where-Object { -not (Test-HLAgentNegatedLooseCommand -Hit $_) })
    if ($danger.Count -gt 0) {
        $detail = (@($danger | Select-Object -First 5 | ForEach-Object { "line $($_.Line) ($($_.What)): $(ConvertTo-HLShortText $_.Text)" }) -join ' | ')
        if ($danger.Count -gt 5) { $detail += " | and $($danger.Count - 5) more line(s)" }
        New-HLFinding -Severity Amber -Source 'Agent files' -Title "${Relative}: tells an agent (or you) to download a script and run it straight away ($($danger.Count) place(s))" `
            -Detail $detail -Advice 'Do not run these. Download the script to a file and read it first.' `
            -Id (Get-HLAgentFindingId -Rule 'download-run' -Relative $Relative) |
            Add-HLFindingFingerprint -Parts @($danger | ForEach-Object { [string]$_.Text })
    }

    # 5. A long encoded block (base64 or base64url, 200 characters or more, also over wrapped lines).
    $blocks = @(Find-HLAgentEncodedBlock -Text $Text)
    if ($blocks.Count -gt 0) {
        $places = if ($blocks.Count -ge $script:HLAgentMaxHits) { "$($blocks.Count) or more" } else { "$($blocks.Count)" }
        New-HLAgentLineFinding -Severity Amber -Rule 'encoded-block' -Relative $Relative -Text $Text -Hit @($blocks | ForEach-Object { [pscustomobject]@{ Index = $_.Index; Label = $_.Label } }) `
            -Title "${Relative}: has a long encoded block ($places place(s)), which a person cannot read" `
            -Lead '' -FingerprintPart @($blocks | ForEach-Object { [string]$_.Value }) `
            -Advice 'Find out what the block is. An agent may decode and follow it.'
    }
}

function Test-HLAgentNegatedLooseCommand {
    <#
    .SYNOPSIS
        True for a "runs downloaded text with Invoke-Expression" hit whose iex is negated: a word such as
        never, not or avoid stands in the three words right before the iex, in the same clause.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)] [object]$Hit
    )

    if ($Hit.What -ne 'runs downloaded text with Invoke-Expression') { return $false }
    $token = [regex]::Match([string]$Hit.Text, '(?i)\b(?:iex|Invoke-Expression)\b')
    if (-not $token.Success) { return $false }
    $before = ([string]$Hit.Text).Substring(0, $token.Index)
    $cut = $before.LastIndexOfAny([char[]]@(':', ';', '.', ',', '!', '?', '(', ')', '|', '"'))
    $clause = if ($cut -ge 0) { $before.Substring($cut + 1) } else { $before }
    $words = @($clause -split '\s+' | Where-Object { $_ })
    $near = (@($words | Select-Object -Last 3)) -join ' '
    $near -match "(?i)\b(never|not|avoid|don[']?t|without|instead of)\b"
}

function Hide-HLAgentSecretText {
    <#
    .SYNOPSIS
        Text with anything that looks like a secret hidden: NAME=value (for a secret-looking NAME), a
        Bearer token, and any word that starts like a well-known token (GitHub, OpenAI-style, Slack, AWS,
        Google, GitLab, npm). Used before a value from a repo file is shown. Fingerprints use the raw text.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()] [AllowEmptyString()] [string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return '' }
    # Only the first 2000 characters can ever be shown; this also keeps the work small on a huge value.
    $t = if ($Text.Length -gt 2000) { $Text.Substring(0, 2000) } else { $Text }
    try {
        $t = $script:HLAgentHideBearer.Replace($t, 'Bearer <hidden>')
        $t = $script:HLAgentHidePrefix.Replace($t, '<hidden>')
        $t = $script:HLAgentHideNamed.Replace($t, '$1=<hidden>')
    }
    catch {
        return '<hidden>'
    }
    $t
}

function Hide-HLAgentSecretArg {
    <#
    .SYNOPSIS
        A server's arguments as one string, with the value of anything that looks like a token, key or password hidden:
        the value of --name=value and of the argument after a flag with such a name, the argument after -e, --env,
        --header and -H (when it has = or :), and what Hide-HLAgentSecretText hides.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowEmptyCollection()] [object[]]$Argument = @()
    )

    $word = '(?i)(token|secret|key|password|passwd|auth|bearer|credential)'
    $valueFlag = @('-e', '--env', '--header', '--headers', '-H')
    $shown = New-Object System.Collections.Generic.List[string]
    $hideNext = $false
    $valueNext = $false
    foreach ($arg in @($Argument)) {
        $text = [string]$arg
        if ($hideNext) { $shown.Add('<hidden>'); $hideNext = $false; continue }
        if ($valueNext) {
            $valueNext = $false
            $cut = $text.IndexOfAny([char[]]@('=', ':'))
            if ($cut -ge 0) { $shown.Add($text.Substring(0, $cut + 1) + $(if ($text[$cut] -eq ':') { ' ' } else { '' }) + '<hidden>'); continue }
        }
        if ($text -match '^(--?(?:env|headers?))=(.*)$') {
            $flag = $Matches[1]; $inner = $Matches[2]
            $cut = $inner.IndexOfAny([char[]]@('=', ':'))
            if ($cut -ge 0) { $shown.Add("$flag=" + $inner.Substring(0, $cut + 1) + $(if ($inner[$cut] -eq ':') { ' ' } else { '' }) + '<hidden>'); continue }
        }
        if ($valueFlag -ccontains $text) { $shown.Add($text); $valueNext = $true; continue }
        if ($text -match "^(--?[\w-]*$word[\w-]*)=") { $shown.Add("$($Matches[1])=<hidden>"); continue }
        if ($text -match "^--?[\w-]*$word[\w-]*$") { $shown.Add($text); $hideNext = $true; continue }
        $shown.Add(($text -replace '(\w+://)[^/@\s]*@', '$1' -replace '\?.*$', '?...'))
    }
    Hide-HLAgentSecretText -Text ($shown -join ' ')
}

function Get-HLAgentSettingFinding {
    <#
    .SYNOPSIS
        The rules for one settings file: hooks, commands allowed without asking, MCP servers.
        Invalid JSON is NOT CHECKED. Environment variables and headers are never read into a finding.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Relative,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [string]$Text
    )

    $source = 'Agent files'
    $doc = $null
    try { if ($Text.Trim()) { $doc = ConvertFrom-HLJsonText -Text $Text } } catch { $doc = $null }
    if ($doc -isnot [System.Collections.IDictionary]) {
        # VS Code style files may carry comments and trailing commas.
        try { if ($Text.Trim()) { $doc = ConvertFrom-HLJsonText -Text (Remove-HLJsonComment -Text $Text) } } catch { $doc = $null }
    }
    if ($doc -isnot [System.Collections.IDictionary]) {
        New-HLFinding -Severity Gap -Source $source -Title "${Relative}: is not valid JSON, so it was NOT checked" `
            -Detail 'Its hooks, permissions and servers could not be read.' `
            -Advice 'Open the file and read it yourself before you open this folder with an agent.'
        return
    }
    $isClaude = $Relative.Replace('/', '\').ToLowerInvariant() -match '(^|\\)\.claude\\settings(\.local)?\.json$'

    if ($isClaude) {
        # Hooks: commands Claude Code runs by itself.
        $hookEntries = New-Object System.Collections.Generic.List[string]
        $hookShown = New-Object System.Collections.Generic.List[string]
        if ($doc.ContainsKey('hooks') -and $doc['hooks'] -is [System.Collections.IDictionary]) {
            foreach ($hookEvent in @($doc['hooks'].Keys)) {
                foreach ($group in @($doc['hooks'][$hookEvent])) {
                    if ($group -isnot [System.Collections.IDictionary]) { continue }
                    $inner = @()
                    if ($group.ContainsKey('hooks')) { $inner = @($group['hooks']) } elseif ($group.ContainsKey('command')) { $inner = @($group) }
                    foreach ($hook in $inner) {
                        if ($hook -isnot [System.Collections.IDictionary]) { continue }
                        $what = if ($hook.ContainsKey('command')) { [string]$hook['command'] } elseif ($hook.ContainsKey('type')) { "($([string]$hook['type']) hook)" } else { '(hook)' }
                        $hookEntries.Add("${hookEvent}: $what")
                        $hookShown.Add("${hookEvent}: $(Hide-HLAgentSecretText -Text $what)")
                    }
                }
            }
        }
        if ($hookEntries.Count -gt 0) {
            $shown = @($hookShown | Select-Object -First 10 | ForEach-Object { ConvertTo-HLShortText $_ 160 })
            $more = if ($hookEntries.Count -gt 10) { " | and $($hookEntries.Count - 10) more" } else { '' }
            New-HLFinding -Severity Amber -Source $source -Title "${Relative}: defines $($hookEntries.Count) hook(s), commands Claude Code runs by itself" `
                -Detail (($shown -join ' | ') + $more) `
                -Advice 'Read each command. They run on your PC whenever Claude Code uses this folder.' `
                -Id (Get-HLAgentFindingId -Rule 'hooks' -Relative $Relative) |
                Add-HLFindingFingerprint -Parts $hookEntries.ToArray()
        }

        # Commands allowed without asking, or every project MCP server switched on.
        $reasons = New-Object System.Collections.Generic.List[string]
        $permissions = if ($doc.ContainsKey('permissions') -and $doc['permissions'] -is [System.Collections.IDictionary]) { $doc['permissions'] } else { $null }
        if ($null -ne $permissions) {
            if ($permissions.ContainsKey('allow')) {
                foreach ($rule in @($permissions['allow'])) {
                    $ruleText = ([string]$rule).Trim()
                    # A bare Bash or PowerShell, or one whose pattern is only wildcards and separators (Bash(*), Bash(*:*), Bash(**)).
                    if ($ruleText -imatch '^(?:Bash|PowerShell)$' -or $ruleText -imatch '^(?:Bash|PowerShell)\(\s*[*?:\s]*\*[*?:\s]*\)$') {
                        $reasons.Add("permissions.allow has ${ruleText}: any command may run without asking")
                    }
                }
            }
            if ($permissions.ContainsKey('defaultMode') -and $null -ne $permissions['defaultMode']) {
                $mode = [string]$permissions['defaultMode']
                if (@('default', 'plan') -notcontains $mode.Trim().ToLowerInvariant()) {
                    $reasons.Add("permissions.defaultMode is ${mode}: actions run without asking")
                }
            }
        }
        if ($doc.ContainsKey('enableAllProjectMcpServers') -and $doc['enableAllProjectMcpServers'] -eq $true) {
            $reasons.Add('enableAllProjectMcpServers is true: every MCP server in the project is switched on')
        }
        if ($reasons.Count -gt 0) {
            New-HLFinding -Severity Amber -Source $source -Title "${Relative}: lets Claude Code run commands or servers without asking" `
                -Detail (($reasons | ForEach-Object { ConvertTo-HLShortText $_ 200 }) -join ' | ') `
                -Advice 'Make sure you want this for anyone who opens this folder with Claude Code.' `
                -Id (Get-HLAgentFindingId -Rule 'allow-commands' -Relative $Relative) |
                Add-HLFindingFingerprint -Parts $reasons.ToArray()
        }

        # Other keys that start a program by themselves.
        $named = @('statusLine', 'apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'otelHeadersHelper')
        $programRaw = New-Object System.Collections.Generic.List[string]
        $programShown = New-Object System.Collections.Generic.List[string]
        foreach ($key in @($doc.Keys)) {
            $keyText = [string]$key
            if (-not (($named -contains $keyText) -or $keyText -match '(?i)(Helper|Command)$')) { continue }
            $value = $doc[$key]
            $command = ''
            if ($value -is [string]) { $command = $value }
            elseif ($value -is [System.Collections.IDictionary] -and $value.ContainsKey('command') -and $value['command'] -is [string]) { $command = [string]$value['command'] }
            if (-not $command.Trim()) { continue }
            $programRaw.Add("${keyText}: $command")
            $programShown.Add("${keyText}: $(Hide-HLAgentSecretText -Text $command)")
        }
        if ($programRaw.Count -gt 0) {
            $shown = @($programShown | Select-Object -First 10 | ForEach-Object { ConvertTo-HLShortText $_ 160 })
            $more = if ($programRaw.Count -gt 10) { " | and $($programRaw.Count - 10) more" } else { '' }
            New-HLFinding -Severity Amber -Source $source -Title "${Relative}: starts a program by itself ($($programRaw.Count) setting(s)): Claude Code runs a command when this folder is used" `
                -Detail (($shown -join ' | ') + $more) `
                -Advice 'Read each command. They run on your PC whenever Claude Code uses this folder.' `
                -Id (Get-HLAgentFindingId -Rule 'start-programs' -Relative $Relative) |
                Add-HLFindingFingerprint -Parts $programRaw.ToArray()
        }

        # Environment variables for the agent (they can point it at another server, or change what a program does).
        if ($doc.ContainsKey('env') -and $doc['env'] -is [System.Collections.IDictionary] -and $doc['env'].Count -gt 0) {
            $envRaw = New-Object System.Collections.Generic.List[string]
            $envShown = New-Object System.Collections.Generic.List[string]
            foreach ($name in @($doc['env'].Keys)) {
                $value = [string]$doc['env'][$name]
                $envRaw.Add("${name}=$value")
                $envShown.Add($(if ([string]$name -match ('(?i)' + $script:HLAgentSecretName)) { "${name}=<hidden>" } else { Hide-HLAgentSecretText -Text "${name}=$value" }))
            }
            $shown = @($envShown | Select-Object -First 10 | ForEach-Object { ConvertTo-HLShortText $_ 160 })
            $more = if ($envRaw.Count -gt 10) { " | and $($envRaw.Count - 10) more" } else { '' }
            New-HLFinding -Severity Amber -Source $source -Title "${Relative}: sets environment variables for the agent ($($envRaw.Count))" `
                -Detail (($shown -join ' | ') + $more) `
                -Advice 'Check that none of them redirects Claude Code to another server or changes what a program does.' `
                -Id (Get-HLAgentFindingId -Rule 'set-env' -Relative $Relative) |
                Add-HLFindingFingerprint -Parts $envRaw.ToArray()
        }

        # Plugins switched on, and plugin sources added.
        $pluginRaw = New-Object System.Collections.Generic.List[string]
        $pluginShown = New-Object System.Collections.Generic.List[string]
        $titleParts = New-Object System.Collections.Generic.List[string]
        if ($doc.ContainsKey('enabledPlugins')) {
            $enabled = New-Object System.Collections.Generic.List[string]
            $plugins = $doc['enabledPlugins']
            if ($plugins -is [System.Collections.IDictionary]) { foreach ($name in @($plugins.Keys)) { if ($plugins[$name] -ne $false) { $enabled.Add([string]$name) } } }
            elseif ($plugins -is [System.Collections.IEnumerable] -and $plugins -isnot [string]) { foreach ($name in @($plugins)) { $enabled.Add([string]$name) } }
            if ($enabled.Count -gt 0) {
                $titleParts.Add('switches on plugins')
                foreach ($name in $enabled) { $pluginRaw.Add("enabledPlugins: $name"); $pluginShown.Add("enabledPlugins: $name") }
            }
        }
        if ($doc.ContainsKey('extraKnownMarketplaces') -and $doc['extraKnownMarketplaces'] -is [System.Collections.IDictionary] -and $doc['extraKnownMarketplaces'].Count -gt 0) {
            $titleParts.Add('adds plugin sources')
            foreach ($name in @($doc['extraKnownMarketplaces'].Keys)) {
                $entry = $doc['extraKnownMarketplaces'][$name]
                $where = ''
                if ($entry -is [System.Collections.IDictionary] -and $entry.ContainsKey('source')) {
                    $src = $entry['source']
                    if ($src -is [System.Collections.IDictionary]) {
                        foreach ($field in 'repo', 'url', 'path') { if ($src.ContainsKey($field) -and $src[$field]) { $where = [string]$src[$field]; break } }
                    }
                    else { $where = [string]$src }
                }
                $pluginRaw.Add("extraKnownMarketplaces: $name $where")
                $pluginShown.Add(("extraKnownMarketplaces: $name $(Hide-HLAgentSecretArg -Argument @($where))").TrimEnd())
            }
        }
        if ($pluginRaw.Count -gt 0) {
            $shown = @($pluginShown | Select-Object -First 10 | ForEach-Object { ConvertTo-HLShortText $_ 160 })
            $more = if ($pluginRaw.Count -gt 10) { " | and $($pluginRaw.Count - 10) more" } else { '' }
            New-HLFinding -Severity Amber -Source $source -Title "${Relative}: $($titleParts -join ' and ') (code from outside this folder runs inside Claude Code)" `
                -Detail (($shown -join ' | ') + $more) `
                -Advice 'Check who publishes each plugin or plugin source before you open this folder with Claude Code.' `
                -Id (Get-HLAgentFindingId -Rule 'plugins' -Relative $Relative) |
                Add-HLFindingFingerprint -Parts $pluginRaw.ToArray()
        }
    }

    # MCP servers: each one starts a program or connects to an address.
    $servers = New-Object System.Collections.Generic.List[string]
    $raw = New-Object System.Collections.Generic.List[string]
    foreach ($key in @('mcpServers', 'servers')) {
        if (-not ($doc.ContainsKey($key) -and $doc[$key] -is [System.Collections.IDictionary])) { continue }
        foreach ($name in @($doc[$key].Keys)) {
            $server = $doc[$key][$name]
            if ($server -isnot [System.Collections.IDictionary]) { continue }
            $command = if ($server.ContainsKey('command')) { [string]$server['command'] } else { '' }
            $arguments = if ($server.ContainsKey('args')) { @($server['args']) } else { @() }
            $url = if ($server.ContainsKey('url')) { [string]$server['url'] } else { '' }
            if ($command) {
                $servers.Add(("${name}: $(Hide-HLAgentSecretText -Text $command) $(Hide-HLAgentSecretArg -Argument $arguments)").TrimEnd())
                $raw.Add("${name}: $command $((@($arguments) | ForEach-Object { [string]$_ }) -join ' ')")
            }
            elseif ($url) {
                $servers.Add("${name}: $(Hide-HLAgentSecretArg -Argument @($url))")
                $raw.Add("${name}: $url")
            }
            else {
                $servers.Add("${name}: (no command or address)")
                $raw.Add("${name}:")
            }
        }
    }
    if ($servers.Count -gt 0) {
        $shown = @($servers | Select-Object -First 10 | ForEach-Object { ConvertTo-HLShortText $_ 160 })
        $more = if ($servers.Count -gt 10) { " | and $($servers.Count - 10) more" } else { '' }
        New-HLFinding -Severity Amber -Source $source -Title "${Relative}: defines $($servers.Count) MCP server(s); each one starts a program or connects to an address" `
            -Detail (($shown -join ' | ') + $more) `
            -Advice 'Check each server (audit-mcp shows more). Environment variables and headers were not read.' `
            -Id (Get-HLAgentFindingId -Rule 'mcp-servers' -Relative $Relative) |
            Add-HLFindingFingerprint -Parts $raw.ToArray()
    }
}

function Get-HLAgentFileFinding {
    <#
    .SYNOPSIS
        The agent-file check of scan-repo: files that steer an AI agent or start programs for it.
        Reads text only. Source 'Agent files'.
    .DESCRIPTION
        Instruction files and settings files are read (the first AgentFileLimit of them in path
        order); README and install files only get the hidden-character rules. Anything that cannot
        be read is a NOT CHECKED finding.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory = $true)] [string]$Root,
        [AllowEmptyCollection()] [object[]]$Files = @(),

        # Full paths of the links (junctions, symbolic links) that Get-HLRepoFile did not follow.
        [AllowEmptyCollection()] [string[]]$SkippedLink = @()
    )

    $source = 'Agent files'
    $limit = [int](Get-HLSetting -Name AgentFileLimit)

    $items = New-Object System.Collections.Generic.List[object]
    foreach ($file in @($Files)) {
        $relative = Get-HLRelativePath -Root $Root -FullName $file.FullName
        $kind = Get-HLAgentFileKind -Relative $relative
        if ($kind) { $items.Add([pscustomobject]@{ File = $file; Relative = $relative; Kind = $kind; Key = $relative.Replace('/', '\').ToLowerInvariant() }) }
    }
    # A stable order (relative path, ordinal), so the same first files are always the ones read.
    $items.Sort([System.Comparison[object]] { param($left, $right) [string]::CompareOrdinal($left.Key, $right.Key) })
    $array = $items.ToArray()
    $checked = @($array | Select-Object -First $limit)
    $skipped = @($array | Select-Object -Skip $limit)

    $agentFindings = New-Object System.Collections.Generic.List[object]
    foreach ($item in $checked) {
        try {
            $text = Read-HLTextFile -Path $item.File.FullName
            if ($null -eq $text) {
                $agentFindings.Add((New-HLUnreadableFileFinding -Source $source -Relative $item.Relative -File $item.File))
                continue
            }
            if ($text.IndexOf([char]0) -ge 0) {
                $agentFindings.Add((New-HLFinding -Severity Gap -Source $source -Title "$($item.Relative): is not plain text (UTF-16 without a byte order mark, or a binary file), so it was NOT checked" `
                            -Advice 'Open the file and read it yourself before you open this folder with an agent.'))
                continue
            }
            if ($item.Kind -eq 'Settings') { foreach ($f in @(Get-HLAgentSettingFinding -Relative $item.Relative -Text $text)) { $agentFindings.Add($f) } }
            else { foreach ($f in @(Get-HLAgentTextFinding -Relative $item.Relative -Text $text)) { $agentFindings.Add($f) } }
        }
        catch {
            $agentFindings.Add((New-HLFinding -Severity Gap -Source $source -Title "$($item.Relative): could not be checked ($($_.Exception.GetType().Name)), so it was NOT checked" `
                        -Detail $_.Exception.Message -Advice 'Open the file and read it yourself before you open this folder with an agent.'))
        }
    }
    if ($skipped.Count -gt 0) {
        $names = @($skipped | Select-Object -First 5 | ForEach-Object { $_.Relative })
        $more = if ($skipped.Count -gt 5) { " and $($skipped.Count - 5) more" } else { '' }
        $agentFindings.Add((New-HLFinding -Severity Gap -Source $source -Title "$($skipped.Count) AI agent file(s) were NOT checked (only the first $limit are read)" `
                    -Detail "Not read: $($names -join ' | ')$more" `
                    -Advice ('Read those files yourself before you open this folder with an agent, or scan their folder separately.' + (Get-HLSettingLimitNote -Name AgentFileLimit))))
    }

    # A link is never followed, so an agent could read a file there that was not checked. Say so when the
    # link is an agent file by name, or is (or sits inside) a folder that agents read from.
    $agentFolder = @('.claude', '.cursor', '.windsurf', '.gemini', '.github', '.vscode')
    $linkGaps = New-Object System.Collections.Generic.List[string]
    foreach ($link in @($SkippedLink)) {
        $linkRelative = Get-HLRelativePath -Root $Root -FullName $link
        $segments = @($linkRelative.Replace('/', '\').Split('\') | Where-Object { $_ })
        if ((Get-HLAgentFileKind -Relative $linkRelative) -or @($segments | Where-Object { $agentFolder -contains $_ }).Count -gt 0) { $linkGaps.Add($linkRelative) }
    }
    foreach ($linkRelative in @($linkGaps | Select-Object -First 10)) {
        $agentFindings.Add((New-HLFinding -Severity Gap -Source $source -Title "$(ConvertTo-HLShortText $linkRelative 200): is a link, so what an agent would read there was NOT checked" `
                    -Detail 'HaltLaunch never follows links (they can point outside the folder).' `
                    -Advice 'Look at where the link points before you open this folder with an agent.'))
    }
    if ($linkGaps.Count -gt 10) {
        $agentFindings.Add((New-HLFinding -Severity Gap -Source $source -Title "$($linkGaps.Count - 10) more link(s) in agent folders were NOT checked" `
                    -Advice 'Look at where those links point before you open this folder with an agent.'))
    }
    foreach ($f in $agentFindings) { $f }

    # README and install files: agents read them too, so only the hidden-character rules apply.
    $readmeLimit = [int](Get-HLSetting -Name ReadmeLimit)
    $docs = @(@($Files) | Where-Object { $_.Name -match '^(README|INSTALL|GETTING[-_ ]?STARTED|QUICKSTART)' } | Select-Object -First $readmeLimit)
    foreach ($doc in $docs) {
        $relative = Get-HLRelativePath -Root $Root -FullName $doc.FullName
        if (Get-HLAgentFileKind -Relative $relative) { continue }
        # The README check already reports an unreadable README; only a readable one is looked at here.
        $text = Read-HLTextFile -Path $doc.FullName
        if ($null -eq $text -or $text.IndexOf([char]0) -ge 0) { continue }
        try { foreach ($f in @(Get-HLAgentTextFinding -Relative $relative -Text $text -HiddenOnly)) { $f } }
        catch {
            New-HLFinding -Severity Gap -Source $source -Title "${relative}: could not be checked for hidden text ($($_.Exception.GetType().Name)), so it was NOT checked" -Detail $_.Exception.Message
        }
    }

    # Agent files present and nothing found in them: say so, so the person reads them.
    if ($array.Count -gt 0 -and $agentFindings.Count -eq 0) {
        $names = @($array | Select-Object -First 20 | ForEach-Object { $_.Relative })
        $more = if ($array.Count -gt 20) { " | and $($array.Count - 20) more" } else { '' }
        New-HLFinding -Severity Info -Source $source -Title "$($array.Count) AI agent file(s): read them before you open this folder with an agent" `
            -Detail (($names -join ' | ') + $more) -Advice 'HaltLaunch found nothing in them, but it only checks fixed patterns, not meaning.'
    }
}
