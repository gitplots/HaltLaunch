# Nothing personal may be in this project: it is published as it is. Every file git tracks (or
# would track) is swept for a path under a real user profile and for leftover private markers.
# A person working on HaltLaunch can add their own words (their name, their PC's name) to a
# file named .private-words in the project folder, one pattern per line; git ignores that file,
# and when it is there its words are swept for as well.

BeforeAll {
    $script:Root = Split-Path -Parent $PSScriptRoot
    $script:Files = @(& git -C $script:Root -c core.quotepath=off ls-files --cached --others --exclude-standard | Where-Object { $_ } | Sort-Object -Unique)
    function Find-Hit([string[]]$Pattern) {
        $regex = New-Object System.Text.RegularExpressions.Regex (($Pattern -join '|'), 'IgnoreCase')
        foreach ($relative in $script:Files) {
            $full = Join-Path $script:Root $relative
            if (-not (Test-Path -LiteralPath $full -PathType Leaf) -or (Get-Item -LiteralPath $full -Force).Length -gt 5MB) { continue }
            if ($regex.IsMatch($relative)) { "${relative}: the file name" }
            $n = 0
            foreach ($line in [System.IO.File]::ReadAllLines($full)) {
                $n++
                $m = $regex.Match($line)
                if ($m.Success) { "${relative}:${n}: $($m.Value.Substring(0, [Math]::Min(3, $m.Value.Length)))..." }
            }
        }
    }
}

Describe 'Nothing personal is in the project' {
    It 'git can list the files' {
        $script:Files.Count | Should -BeGreaterThan 100
    }
    It 'no file names a folder under a real user profile' {
        # The stand-in names the tests and pages use are allowed.
        $underProfile = 'C:\\\\?Users\\\\?(?!someone\b|WDAGUtilityAccount\b|Public\b|vmuser\b|me\b|x\b|u\b)[A-Za-z0-9]'
        @(Find-Hit $underProfile) | Should -BeNullOrEmpty
    }
    It 'no file still holds a marker for lines that were meant to stay private' {
        @(Find-Hit ('private-' + 'only')) | Should -BeNullOrEmpty
    }
    It 'the local word list is never tracked by git' {
        @(& git -C $script:Root ls-files -- .private-words) | Should -BeNullOrEmpty
        (Get-Content -LiteralPath (Join-Path $script:Root '.gitignore')) | Should -Contain '.private-words'
    }
    It 'no file holds a word from the local word list (skipped when there is no list)' {
        $list = Join-Path $script:Root '.private-words'
        if (-not (Test-Path -LiteralPath $list -PathType Leaf)) { Set-ItResult -Skipped -Because 'there is no .private-words file here'; return }
        $words = @(Get-Content -LiteralPath $list | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^#' })
        if ($words.Count -eq 0) { Set-ItResult -Skipped -Because '.private-words is empty'; return }
        @(Find-Hit $words) | Should -BeNullOrEmpty
    }
}
