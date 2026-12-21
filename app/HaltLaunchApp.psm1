Set-StrictMode -Version Latest

# The HaltLaunch desktop app. It shows HaltLaunch's commands as screens and calls them;
# it checks nothing itself.

$script:AppRoot = $PSScriptRoot

foreach ($file in (Get-ChildItem -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath 'Private') -Filter '*.ps1' | Sort-Object Name)) {
    . $file.FullName
}
