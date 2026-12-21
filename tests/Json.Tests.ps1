# The JSON reader and writer HaltLaunch uses for other programs' files and its own state. They
# must behave the same on Windows PowerShell 5.1 and on PowerShell 7: keys that differ only by
# case are kept apart, text that looks like a date stays text, and big files are read.

BeforeAll {
    Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force
    function Read-Json([string]$Text) { InModuleScope HaltLaunch -Parameters @{ T = $Text } { param($T) ConvertFrom-HLJsonText -Text $T } }
    function Write-Json($Value) { InModuleScope HaltLaunch -Parameters @{ V = $Value } { param($V) ConvertTo-HLJsonText -Value $V } }
}

Describe 'ConvertFrom-HLJsonText' {
    It 'reads objects as dictionaries and lists as arrays' {
        $doc = Read-Json '{"name":"a","list":[1,2,3],"inner":{"x":true,"y":null}}'
        $doc -is [System.Collections.IDictionary] | Should -BeTrue
        $doc['name'] | Should -Be 'a'
        @($doc['list']).Count | Should -Be 3
        $doc['list'][2] | Should -Be 3
        $doc['inner']['x'] | Should -BeTrue
        $doc['inner'].ContainsKey('y') | Should -BeTrue
        $doc['inner']['y'] | Should -BeNullOrEmpty
    }
    It 'keeps keys apart that differ only by case' {
        $doc = Read-Json '{"Key":1,"key":2,"KEY":3}'
        @($doc.Keys).Count | Should -Be 3
        $doc['Key'] | Should -Be 1
        $doc['key'] | Should -Be 2
        $doc.ContainsKey('kEy') | Should -BeFalse
    }
    It 'leaves text that looks like a date as text' {
        $doc = Read-Json '{"when":"2026-12-19T10:00:00Z","day":"2026-12-19"}'
        $doc['when'] | Should -BeOfType [string]
        $doc['when'] | Should -BeExactly '2026-12-19T10:00:00Z'
        $doc['day'] | Should -BeExactly '2026-12-19'
    }
    It 'reads whole numbers, big numbers and fractions' {
        $doc = Read-Json '{"a":5,"b":5000000000,"c":1.5,"d":-3}'
        $doc['a'] | Should -Be 5
        $doc['b'] | Should -Be 5000000000
        $doc['c'] | Should -Be 1.5
        $doc['d'] | Should -Be -3
    }
    It 'reads a list at the top, and escapes and other alphabets in text' {
        $list = Read-Json '[{"n":"line\nbreak \u00e9 \"q\""},{"n":"b"}]'
        @($list).Count | Should -Be 2
        $list[0]['n'] | Should -Be ("line`nbreak " + [char]0xE9 + ' "q"')
    }
    It 'gives nothing for empty text' {
        Read-Json '' | Should -BeNullOrEmpty
        Read-Json '   ' | Should -BeNullOrEmpty
    }
    It 'throws for text that is not JSON' {
        { Read-Json '{"a":' } | Should -Throw
        { Read-Json 'hello' } | Should -Throw
    }
    It 'reads a big file' {
        $items = 1..20000 | ForEach-Object { '{"id":' + $_ + ',"name":"item ' + $_ + '"}' }
        $doc = Read-Json ('{"items":[' + ($items -join ',') + ']}')
        @($doc['items']).Count | Should -Be 20000
        $doc['items'][19999]['id'] | Should -Be 20000
    }
    It 'reads deep nesting, and stops at a limit instead of running out of stack' {
        $deep = ('{"a":' * 50) + '1' + ('}' * 50)
        (Read-Json $deep)['a'] | Should -Not -BeNullOrEmpty
        $tooDeep = ('[' * 5000) + (']' * 5000)
        { Read-Json $tooDeep } | Should -Throw
    }
}

Describe 'ConvertTo-HLJsonText' {
    It 'writes what the reader reads back the same' {
        $state = @{ name = 'a'; count = 3; flag = $true; list = @('x', 'y'); inner = @{ when = '2026-12-19T10:00:00Z'; n = 1.5 }; none = $null }
        $back = Read-Json (Write-Json $state)
        $back['name'] | Should -Be 'a'
        $back['count'] | Should -Be 3
        $back['flag'] | Should -BeTrue
        @($back['list']) | Should -Be @('x', 'y')
        $back['inner']['when'] | Should -BeExactly '2026-12-19T10:00:00Z'
        $back['inner']['n'] | Should -Be 1.5
        $back.ContainsKey('none') | Should -BeTrue
    }
    It 'writes one line, with quotes and line breaks in text escaped' {
        $text = Write-Json @{ t = "a`"b`nc" }
        $text | Should -Not -Match "`n"
        (Read-Json $text)['t'] | Should -Be "a`"b`nc"
    }
    It 'writes an empty dictionary and an empty list' {
        (Read-Json (Write-Json @{})).Count | Should -Be 0
        @((Read-Json (Write-Json @{ l = @() }))['l']).Count | Should -Be 0
    }
    It 'writes nesting many levels deep' {
        $value = @{ v = 1 }
        1..40 | ForEach-Object { $value = @{ inner = $value } }
        $back = Read-Json (Write-Json $value)
        $node = $back
        1..40 | ForEach-Object { $node = $node['inner'] }
        $node['v'] | Should -Be 1
    }
}

Describe 'ConvertFrom-HLJson' {
    BeforeAll {
        function Read-Object([string]$Text) { InModuleScope HaltLaunch -Parameters @{ T = $Text } { param($T) $r = ConvertFrom-HLJson -InputObject $T; , $r } }
    }
    It 'reads objects with properties and nested lists' {
        $doc = Read-Object '{"name":"a","n":3,"list":[{"x":1},{"x":2}],"inner":{"ok":true}}'
        $doc.name | Should -Be 'a'
        $doc.n | Should -Be 3
        @($doc.list).Count | Should -Be 2
        $doc.list[1].x | Should -Be 2
        $doc.inner.ok | Should -BeTrue
        @($doc.PSObject.Properties.Name) | Should -Be @('name', 'n', 'list', 'inner')
    }
    It 'leaves text that looks like a date exactly as it was written' {
        $doc = Read-Object '{"made":"2026-12-13T15:00:00.0000000Z","day":"2026-12-13","local":"2026-12-13T10:00:00-05:00"}'
        $doc.made | Should -BeOfType [string]
        $doc.made | Should -BeExactly '2026-12-13T15:00:00.0000000Z'
        $doc.day | Should -BeExactly '2026-12-13'
        $doc.local | Should -BeExactly '2026-12-13T10:00:00-05:00'
    }
    It 'gives a list at the top as one array' {
        $list = Read-Object '[{"a":1},{"a":2},{"a":3}]'
        $list -is [array] | Should -BeTrue
        $list.Count | Should -Be 3
        $one = Read-Object '[{"a":1}]'
        $one -is [array] | Should -BeTrue
        $one.Count | Should -Be 1
    }
    It 'reads from the pipeline, joining lines' {
        $doc = InModuleScope HaltLaunch { '{"a":', '1}' | ConvertFrom-HLJson }
        $doc.a | Should -Be 1
    }
    It 'gives nothing for empty text from the pipeline and throws for bad JSON' {
        InModuleScope HaltLaunch { '' | ConvertFrom-HLJson } | Should -BeNullOrEmpty
        { InModuleScope HaltLaunch { '{"a":' | ConvertFrom-HLJson -ErrorAction Stop } } | Should -Throw
    }
    It 'the module reads JSON only through its own two readers' {
        $root = Split-Path -Parent $PSScriptRoot
        $hits = Get-ChildItem -LiteralPath (Join-Path $root 'HaltLaunch') -Recurse -File -Include *.ps1, *.psm1 | Where-Object { $_.Name -ne 'Json.ps1' } | ForEach-Object {
            $name = $_.Name
            [IO.File]::ReadAllLines($_.FullName) | Where-Object { $_ -notmatch '^\s*#' -and $_ -match '(?<![\w-])ConvertFrom-Json(?![\w-])' } | ForEach-Object { $name }
        }
        @($hits) | Should -BeNullOrEmpty
    }
}

Describe 'One JSON reader' {
    It 'nothing new compiles source code at run time (an antivirus can refuse freshly compiled code)' {
        # The two files allowed here call Windows itself (the antivirus interface, and writing a disc image),
        # which PowerShell can only do through a compiled declaration. Both are Windows-only and say so when it fails.
        $allowed = 'LocalScan.ps1', 'New-HaltLaunchIso.ps1'
        $root = Split-Path -Parent $PSScriptRoot
        $hits = foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools') {
            Get-ChildItem -LiteralPath (Join-Path $root $folder) -Recurse -File -Include *.ps1, *.psm1 |
                Where-Object { $allowed -notcontains $_.Name -and [IO.File]::ReadAllText($_.FullName) -match 'Add-Type[^\r\n]*-(TypeDefinition|MemberDefinition)' } | ForEach-Object { $_.Name }
        }
        @($hits) | Should -BeNullOrEmpty
    }
    It 'no other file uses the reader that only Windows PowerShell 5.1 has' {
        $root = Split-Path -Parent $PSScriptRoot
        $hits = foreach ($folder in 'HaltLaunch', 'app', 'setup', 'tools') {
            Get-ChildItem -LiteralPath (Join-Path $root $folder) -Recurse -File -Include *.ps1, *.psm1 |
                Where-Object { $_.Name -ne 'Json.ps1' -and [IO.File]::ReadAllText($_.FullName) -match 'System\.Web\.Extensions|JavaScriptSerializer' } | ForEach-Object { $_.Name }
        }
        @($hits) | Should -BeNullOrEmpty
    }
}
