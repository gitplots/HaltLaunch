BeforeAll { Import-Module (Join-Path $PSScriptRoot '..\HaltLaunch\HaltLaunch.psd1') -Force }

Describe 'ConvertTo-HLSafeText' {
    It 'returns an empty string for null and empty' {
        InModuleScope HaltLaunch {
            ConvertTo-HLSafeText -Text $null | Should -BeExactly ''
            ConvertTo-HLSafeText -Text '' | Should -BeExactly ''
        }
    }
    It 'shows an escape sequence instead of sending it' {
        InModuleScope HaltLaunch {
            $t = 'a' + [char]0x1B + '[2Kb'
            ConvertTo-HLSafeText -Text $t | Should -BeExactly 'a<U+001B>[2Kb'
        }
    }
    It 'shows bidi overrides, zero-width characters and the byte-order mark' {
        InModuleScope HaltLaunch {
            $t = 'x' + [char]0x202E + [char]0x200B + [char]0xFEFF + 'y'
            ConvertTo-HLSafeText -Text $t | Should -BeExactly 'x<U+202E><U+200B><U+FEFF>y'
        }
    }
    It 'shows a tag character above U+FFFF as one marker' {
        InModuleScope HaltLaunch {
            ConvertTo-HLSafeText -Text ('a' + [char]::ConvertFromUtf32(0xE0041)) | Should -BeExactly 'a<U+E0041>'
        }
    }
    It 'shows variation selectors, line separators and private-use characters' {
        InModuleScope HaltLaunch {
            $t = [string][char]0xFE0F + [char]0x2028 + [char]0xE000 + [char]::ConvertFromUtf32(0xE0100)
            ConvertTo-HLSafeText -Text $t | Should -BeExactly '<U+FE0F><U+2028><U+E000><U+E0100>'
        }
    }
    It 'shows a surrogate that has no partner' {
        InModuleScope HaltLaunch {
            ConvertTo-HLSafeText -Text ('a' + [char]0xD83D + 'b') | Should -BeExactly 'a<U+D83D>b'
        }
    }
    It 'leaves accented, Chinese and emoji text alone' {
        InModuleScope HaltLaunch {
            $t = 'caf' + [char]0xE9 + ' ' + [char]0x4E2D + [char]0x6587 + ' ' + [char]::ConvertFromUtf32(0x1F600) + [char]::ConvertFromUtf32(0x1FAE0)
            ConvertTo-HLSafeText -Text $t | Should -BeExactly $t
        }
    }
    It 'keeps line breaks, joins CR LF, and shows a lone CR' {
        InModuleScope HaltLaunch {
            ConvertTo-HLSafeText -Text "a`r`nb`nc`rd" | Should -BeExactly "a`nb`nc<CR>d"
        }
    }
    It 'turns a tab into a space' {
        InModuleScope HaltLaunch { ConvertTo-HLSafeText -Text "a`tb" | Should -BeExactly 'a b' }
    }
    It 'shows line breaks as markers with -SingleLine' {
        InModuleScope HaltLaunch {
            ConvertTo-HLSafeText -Text "a`r`nb`nc" -SingleLine | Should -BeExactly 'a<CR><LF>b<LF>c'
        }
    }
    It 'cuts long text and ends it with an ellipsis' {
        InModuleScope HaltLaunch {
            $r = ConvertTo-HLSafeText -Text ('a' * 50) -MaxLength 10
            $r.Length | Should -Be 10
            $r | Should -BeExactly (('a' * 9) + [char]0x2026)
        }
    }
    It 'never cuts through the middle of a pair' {
        InModuleScope HaltLaunch {
            $smile = [char]::ConvertFromUtf32(0x1F600)
            $r = ConvertTo-HLSafeText -Text (('a' * 8) + $smile + 'bbbb') -MaxLength 10
            $r | Should -BeExactly (('a' * 8) + [char]0x2026)
            $r | Should -Not -Match 'U\+D83D'
        }
    }
}

Describe 'ConvertTo-HLSafeText on very long text' {
    It 'cuts a very long line quickly (the same on Windows PowerShell 5.1 and PowerShell 7)' {
        InModuleScope HaltLaunch {
            $text = 'abcd ' * 80000
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $r = ConvertTo-HLSafeText -Text $text -SingleLine -MaxLength 140
            $sw.Elapsed.TotalSeconds | Should -BeLessThan 5
            $r.Length | Should -Be 140
            $r[-1] | Should -Be ([char]0x2026)
            $r.Substring(0, 10) | Should -Be 'abcd abcd '
        }
    }
    It 'still shows a hidden character that sits before the cut, and keeps a pair whole at the cut' {
        InModuleScope HaltLaunch {
            $smile = [char]::ConvertFromUtf32(0x1F600)
            $r = ConvertTo-HLSafeText -Text (('a' * 5) + [char]0x200B + ('b' * 100000)) -MaxLength 30
            $r | Should -Match '^a{5}<U\+200B>b+.$'
            $r.Length | Should -Be 30
            $pair = ConvertTo-HLSafeText -Text (('a' * 8) + $smile + ('b' * 100000)) -MaxLength 10
            $pair | Should -Be (('a' * 8) + [char]0x2026)
        }
    }
    It 'does not cut text that is exactly as long as the limit' {
        InModuleScope HaltLaunch {
            ConvertTo-HLSafeText -Text ('a' * 10) -MaxLength 10 | Should -Be ('a' * 10)
            ConvertTo-HLSafeText -Text ('a' * 11) -MaxLength 10 | Should -Be (('a' * 9) + [char]0x2026)
        }
    }
}

Describe 'Get-HLCleanFinding' {
    It 'returns a cleaned copy, leaves the input alone and keeps extra properties' {
        InModuleScope HaltLaunch {
            $esc = [string][char]0x1B
            $f = New-HLFinding -Severity Amber -Title 'ok' -Detail 'd' -Advice 'a' -Source 's'
            $f.Severity = 'Accepted'
            $f.Title = 'bad' + $esc
            $f | Add-Member -NotePropertyName AcceptedReason -NotePropertyValue ('why' + $esc)
            $f | Add-Member -NotePropertyName AcceptedOn -NotePropertyValue ('2026' + $esc)
            $f | Add-Member -NotePropertyName Fingerprint -NotePropertyValue 'abc'
            $c = Get-HLCleanFinding -Finding $f
            $c | Should -Not -BeNullOrEmpty
            [object]::ReferenceEquals($c, $f) | Should -BeFalse
            $c.Title | Should -BeExactly 'bad<U+001B>'
            $c.AcceptedReason | Should -BeExactly 'why<U+001B>'
            $c.AcceptedOn | Should -BeExactly '2026<U+001B>'
            $c.Fingerprint | Should -Be 'abc'
            $c.Severity | Should -Be 'Accepted'
            $f.Title | Should -BeExactly ('bad' + $esc)
            $f.AcceptedReason | Should -BeExactly ('why' + $esc)
        }
    }
    It 'copes with a finding that has no optional properties' {
        InModuleScope HaltLaunch {
            $c = Get-HLCleanFinding -Finding ([pscustomobject]@{ Severity = 'Red'; Title = 't' })
            $c.Title | Should -Be 't'
            $c.PSObject.Properties['Detail'] | Should -BeNullOrEmpty
        }
    }
    It 'caps Detail at 4000 and keeps Title on one line' {
        InModuleScope HaltLaunch {
            $c = Get-HLCleanFinding -Finding ([pscustomobject]@{ Severity = 'Red'; Title = "a`nb"; Detail = ('x' * 5000) })
            $c.Title | Should -Not -Match "`n"
            $c.Detail.Length | Should -Be 4000
        }
    }
}

Describe 'severity order and label' {
    It 'orders Red, Overridden, Gap, Amber, Accepted, Info, Green' {
        InModuleScope HaltLaunch {
            (Get-HLSeverityOrder) -join ',' | Should -Be 'Red,Overridden,Gap,Amber,Accepted,Info,Green'
        }
    }
    It 'labels Gap NOT CHECKED and others in upper case' {
        InModuleScope HaltLaunch {
            Get-HLSeverityLabel -Severity 'Gap' | Should -Be 'NOT CHECKED'
            Get-HLSeverityLabel -Severity 'Amber' | Should -Be 'AMBER'
        }
    }
}
