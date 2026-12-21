#Requires -Version 5.1
<#
.SYNOPSIS
    One-time setup: checks for, lists, and (after your yes) installs the tools HaltLaunch needs.

.DESCRIPTION
    Run as your NORMAL user. Never run this in an admin window.

    It first prints what is installed, what is missing, and the exact pinned version of
    each thing it would install. Then it asks before every single install.

    What it installs, and where from:
      - Aikido Safe Chain   npm,    global for your user (%APPDATA%\npm), with --ignore-scripts
      - OSV-Scanner         winget, user scope (Google's GitHub release)
      - ModelScan, pip-audit  pip,  into a private virtual environment at
                            %LOCALAPPDATA%\HaltLaunch\venv (never into global Python)

    Pinned versions live in HaltLaunch\Data\prerequisites.json.
    Each npm/PyPI version is checked against the 48-hour cooldown before installing.

    It does NOT run "safe-chain setup" (which edits your shell profiles) unless you
    pass -SetupShell, and then it shows the change and asks first.

.PARAMETER Only
    Limit to some items: SafeChain, OsvScanner, PythonTools.

.PARAMETER SetupShell
    Also run "safe-chain setup" to add Safe Chain to your shell profiles.

.PARAMETER Remove
    Take the items away again instead of installing them. It lists what it would remove, then asks
    about each item (the default answer is No). It never deletes anything but what it installed:
      - SafeChain:   "safe-chain teardown" when your shell startup files carry its lines, then
                     npm uninstall -g @aikidosec/safe-chain
      - OsvScanner:  winget uninstall --id Google.OSVScanner --exact --scope user --disable-interactivity
      - PythonTools: the folder %LOCALAPPDATA%\HaltLaunch\venv, only when it is that exact folder
                     and holds a pyvenv.cfg
    Each item you remove is also marked as turned off for HaltLaunch. Cannot be combined with
    -SetupShell. With -WhatIf it lists and changes nothing.

.EXAMPLE
    .\setup\Install-Prerequisites.ps1 -Only OsvScanner -Remove
    Lists what removing OSV-Scanner does, asks, and removes it only on a yes.

.EXAMPLE
    .\setup\Install-Prerequisites.ps1 -WhatIf
    Shows the plan and changes nothing.

.EXAMPLE
    .\setup\Install-Prerequisites.ps1
    Asks before each install.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Install')]
param(
    [ValidateSet('SafeChain', 'OsvScanner', 'PythonTools')]
    [string[]]$Only = @('SafeChain', 'OsvScanner', 'PythonTools'),

    [Parameter(ParameterSetName = 'Install')]
    [switch]$SetupShell,

    [Parameter(ParameterSetName = 'Remove', Mandatory = $true)]
    [switch]$Remove
)

Set-StrictMode -Version Latest

# An elevated window on Windows; root on Linux and macOS, where Windows' own question has no answer.
$elevated = try { (New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
catch { if ($_.Exception.GetBaseException() -is [PlatformNotSupportedException]) { [Environment]::UserName -eq 'root' } else { throw } }
if ($elevated) {
    throw 'This is an elevated (admin) window. Close it and run this script as your normal user.'
}

$root = Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'HaltLaunch\HaltLaunch.psd1') -Force
$pins = Get-Content -Raw -LiteralPath (Join-Path $root 'HaltLaunch\Data\prerequisites.json') | ConvertFrom-Json
# Which system this is, and where HaltLaunch keeps its own files there, are asked of the module.
function Test-OnWindows {
    # Asked of the module. Without it (only this script's functions are loaded) the path separator says the same.
    $module = Get-Module -Name HaltLaunch
    if ($null -ne $module) { return [bool](& $module { Test-HLWindows }) }
    [System.IO.Path]::DirectorySeparatorChar -eq '\'
}
$dataRoot = if ((Test-OnWindows)) { Join-Path $env:LOCALAPPDATA 'HaltLaunch' } else { [string](& (Get-Module HaltLaunch) { Get-HLDataRoot }) }
$venv = Join-Path $dataRoot 'venv'
$venvPython = if ((Test-OnWindows)) { Join-Path $venv 'Scripts\python.exe' } else { Join-Path (Join-Path $venv 'bin') 'python' }

# ---- Small wrappers, so a test can stand in for the real program ----------

function Invoke-Npm { param([string[]]$Arguments) & npm @Arguments }
function Invoke-Winget { param([string[]]$Arguments) & winget @Arguments }
function Invoke-Python { param([string[]]$Arguments) if ((Test-OnWindows)) { & python @Arguments } else { & python3 @Arguments } }
function Get-OsvScannerFile {
    # Linux and macOS: where HaltLaunch keeps the OSV-Scanner it downloaded.
    [string](& (Get-Module HaltLaunch) { Join-Path -Path (Get-HLToolFolder) -ChildPath 'osv-scanner' })
}
function Get-OsvScannerAsset {
    # The name of the maker's release file for this computer, for example osv-scanner_linux_amd64.
    $system = [string](& (Get-Module HaltLaunch) { Get-HLPlatform })
    $os = if ($system -eq 'MacOS') { 'darwin' } else { 'linux' }
    $machine = ([string](& uname -m)).Trim()
    $arch = switch -Regex ($machine) { '^(x86_64|amd64)$' { 'amd64' } '^(aarch64|arm64)$' { 'arm64' } default { '' } }
    if (-not $arch) { throw "OSV-Scanner's maker publishes no program for this kind of processor ($machine)." }
    "osv-scanner_${os}_$arch"
}
function Save-OsvScannerDownload {
    # The one place this script downloads a program. A test stands in for it.
    param([string]$Uri, [string]$OutFile)
    Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5
}
function Add-ProgramMode {
    param([string]$Path)
    & chmod 755 -- $Path
    if ($LASTEXITCODE -ne 0) { throw "The file could not be marked as a program: $Path" }
}
function Invoke-SafeChainTeardown {
    $safeChain = Get-Command safe-chain -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $safeChain) { return }
    & $safeChain.Source teardown
}

function Test-ToolOnPath {
    param([string]$Name)
    $null -ne (Get-Command -Name $Name -ErrorAction SilentlyContinue | Select-Object -First 1)
}

function Get-MissingToolMessage {
    # Plain words, no error: what is missing, what HaltLaunch does without it, where to get it.
    param([ValidateSet('npm', 'winget', 'python')] [string]$Tool, [ValidateSet('install', 'remove')] [string]$For = 'install')
    $verb = if ($For -eq 'install') { 'installed' } else { 'removed' }
    if (-not (Test-OnWindows) -and $Tool -eq 'python') {
        return "Python (python3) is not on this computer, so pip-audit and ModelScan were not $verb. HaltLaunch works without them: a Python package check is then a basic check. Get Python from your package manager or from https://www.python.org/downloads/, then run this again."
    }
    switch ($Tool) {
        'npm' { "npm (Node.js) is not on this PC, so Aikido Safe Chain was not $verb. HaltLaunch works without it: a PC check is then a basic check. Get Node.js from https://nodejs.org, then run this again." }
        'winget' { "winget (App Installer) is not on this PC, so OSV-Scanner was not $verb. HaltLaunch works without it: a project check is then a basic check. Get App Installer from the Microsoft Store, then run this again." }
        'python' { "Python is not on this PC, so pip-audit and ModelScan were not $verb. HaltLaunch works without them: a Python package check is then a basic check. Get Python from https://www.python.org/downloads/windows/, then run this again." }
    }
}

function Set-AddonOff {
    # Marks the add-on as turned off in HaltLaunch's own record. Never stops the removal.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Only called after the person said yes to the removal; Set-HLAddonChoice is the confirmed writer.')]
    [CmdletBinding()]
    param([string]$Id)
    try {
        $module = Get-Module -Name HaltLaunch
        $null = & $module { param($AddonId) Set-HLAddonChoice -Id $AddonId -TurnedOn $false } $Id
    }
    catch { Write-Warning "HaltLaunch could not record that $Id is turned off: $($_.Exception.Message)" }
}

function Confirm-Removal {
    # Asks a yes or no question. The default is No; without a console the answer is No.
    param([string]$Question, [string]$GivesUp = '')
    $message = if ($GivesUp) { "$Question`nWhat you give up: $GivesUp" } else { $Question }
    $choices = [System.Management.Automation.Host.ChoiceDescription[]]@(
        (New-Object System.Management.Automation.Host.ChoiceDescription '&Yes', 'Remove it.'),
        (New-Object System.Management.Automation.Host.ChoiceDescription '&No', 'Leave it as it is.')
    )
    try { return ($Host.UI.PromptForChoice('HaltLaunch', $message, $choices, 1) -eq 0) }
    catch { return $false }
}

function Get-UserHomeFolder {
    # Your home folder: %USERPROFILE% on Windows, $HOME on Linux and macOS.
    if ((Test-OnWindows)) { return [string]$env:USERPROFILE }
    [Environment]::GetFolderPath('UserProfile')
}

function Get-SafeChainShellFile {
    # The shell start-up files Safe Chain may have added its line to. Windows: PowerShell and Git Bash.
    # Linux and macOS: PowerShell, bash, zsh and fish.
    $homeFolder = Get-UserHomeFolder
    $files = @([string]$PROFILE.CurrentUserCurrentHost)
    if ($homeFolder) {
        $files += Join-Path $homeFolder '.bashrc'
        if (-not (Test-OnWindows)) {
            $files += Join-Path $homeFolder '.zshrc'
            $files += Join-Path (Join-Path (Join-Path $homeFolder '.config') 'fish') 'config.fish'
        }
    }
    @($files | Where-Object { $_ })
}

function Test-SafeChainShellLine {
    # $true when a shell startup file still carries Safe Chain's line.
    param([string[]]$File = @(Get-SafeChainShellFile))
    foreach ($path in $File) {
        if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        try { if ((Get-Content -LiteralPath $path -Raw -ErrorAction Stop) -match '\.safe-chain[\\/]+scripts[\\/]+init') { return $true } }
        catch { Write-Verbose "Could not read ${path}: $($_.Exception.Message)" }
    }
    return $false
}

function Get-ClaudeHookLeftover {
    # The Claude Code settings file that still carries HaltLaunch's install hook, or '' when it does not.
    [CmdletBinding()]
    param()
    try {
        $module = Get-Module -Name HaltLaunch
        if ($null -eq $module) { return '' }
        & $module {
            $path = Get-HLClaudeSettingsPath
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return '' }
            $settings = ConvertFrom-HLJsonText -Text (Get-Content -LiteralPath $path -Raw -ErrorAction Stop)
            if ($settings -is [System.Collections.IDictionary] -and @(Get-HLClaudeHookEntry -Settings $settings).Count -gt 0) { return [string]$path }
            ''
        }
    }
    catch { '' }
}

function Get-SafeChainLeftover {
    # What of Package protection is still on this PC after a removal: each item says what it is and how to
    # take it away by hand. Nothing here deletes anything.
    [CmdletBinding()]
    param(
        [string]$SafeChainHome = (Join-Path (Get-UserHomeFolder) '.safe-chain'),
        [string[]]$ShellFile = @(Get-SafeChainShellFile)
    )
    if (Test-Path -LiteralPath $SafeChainHome) {
        [pscustomobject]@{ What = "the folder $SafeChainHome"; How = "Look at it, then delete it yourself: Remove-Item -LiteralPath '$SafeChainHome' -Recurse" }
    }
    foreach ($file in $ShellFile) {
        if (Test-SafeChainShellLine -File @($file)) {
            [pscustomobject]@{ What = "a Safe Chain line in $file"; How = "Open $file in a text editor and delete the line(s) that mention .safe-chain" }
        }
    }
    $hook = Get-ClaudeHookLeftover
    if ($hook) {
        [pscustomobject]@{ What = "HaltLaunch's install hook in Claude Code's settings ($hook)"; How = "Open $hook in a text editor and delete the hook entry that runs HaltLaunch's check (under hooks > PreToolUse)" }
    }
}

function Test-RemovableVenv {
    # $true only for the exact folder <data root>\venv, holding pyvenv.cfg, that is not a link to somewhere else.
    param([string]$Venv, [string]$DataRoot)
    if ([string]::IsNullOrWhiteSpace($Venv) -or [string]::IsNullOrWhiteSpace($DataRoot)) { return $false }
    try {
        $full = [System.IO.Path]::GetFullPath($Venv).TrimEnd('\')
        $expected = [System.IO.Path]::GetFullPath((Join-Path $DataRoot 'venv')).TrimEnd('\')
        if ($full -ine $expected) { return $false }
        if (-not (Test-Path -LiteralPath $full -PathType Container)) { return $false }
        if (-not (Test-Path -LiteralPath (Join-Path $full 'pyvenv.cfg') -PathType Leaf)) { return $false }
        if (((Get-Item -LiteralPath $full -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        return $true
    }
    catch { return $false }
}

function Remove-HaltLaunchVenv {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Called only after the per-item question was answered yes, and only deletes the exact HaltLaunch venv folder.')]
    [CmdletBinding()]
    param([string]$Venv, [string]$DataRoot)
    if (-not (Test-RemovableVenv -Venv $Venv -DataRoot $DataRoot)) { return $false }
    Remove-Item -LiteralPath ([System.IO.Path]::GetFullPath($Venv).TrimEnd('\')) -Recurse -Force
    return $true
}

function Get-InstalledSafeChainVersion {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { return $null }
    $json = (& npm ls -g $pins.safeChain.package --json --depth=0 2>$null) -join "`n"
    if (-not $json) { return $null }
    try {
        $doc = $json | ConvertFrom-Json
        $deps = $doc | Select-Object -ExpandProperty dependencies -ErrorAction SilentlyContinue
        if ($null -eq $deps) { return $null }
        $entry = $deps | Select-Object -ExpandProperty $pins.safeChain.package -ErrorAction SilentlyContinue
        if ($null -eq $entry) { return $null }
        return [string]$entry.version
    }
    catch {
        return $null
    }
}

function Get-InstalledOsvScannerVersion {
    if (-not (Test-OnWindows)) {
        # The copy HaltLaunch downloaded, else one on PATH that the person installed themselves.
        $program = [string](& (Get-Module HaltLaunch) { Get-HLOsvScannerPath })
        if (-not $program) { return $null }
        $text = (& $program --version 2>$null) -join "`n"
        if ($text -match '(\d+\.\d+\.\d+)') { return $Matches[1] }
        return 'unknown'
    }
    $command = Get-Command osv-scanner -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $command) { return $null }
    $text = (& $command.Source --version 2>$null) -join "`n"
    if ($text -match '(\d+\.\d+\.\d+)') { return $Matches[1] }
    return 'unknown'
}

function Get-InstalledPythonToolVersion {
    param([string]$Name)
    # Returns just this tool's version (for example 0.8.8), or $null when it is not installed.
    $version = Get-HLPipPackageVersion -PythonPath $venvPython -Name $Name
    if (-not $version) { return $null }
    return [string]$version
}

function Test-Cooldown {
    # Returns $true when the version is old enough (or the user accepts the risk).
    param([string]$Ecosystem, [string]$Name, [string]$Version)
    try {
        $age = Get-HLPackageAge -Ecosystem $Ecosystem -Name $Name -Version $Version -ThresholdHours 48
    }
    catch {
        Write-Warning "Could not check the publish date of $Name $Version ($($_.Exception.Message)). Skipping it to be safe."
        return $false
    }
    if ($null -eq $age.IsTooNew) {
        Write-Warning "$Name ${Version}: $($age.Note) Skipping it."
        return $false
    }
    if ($age.IsTooNew) {
        Write-Warning "$Name ${Version}: $($age.Note) Skipping it. Pin an older version in prerequisites.json or wait."
        return $false
    }
    Write-Information ("  {0} {1} was published {2:N0} hours ago (cooldown {3}h): OK" -f $Name, $Version, $age.AgeHours, $age.ThresholdHours) -InformationAction Continue
    return $true
}

function Install-SafeChain {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)] $Pins)
    if (-not (Test-ToolOnPath -Name 'npm')) { Write-Output (Get-MissingToolMessage -Tool npm); return }
    $spec = '{0}@{1}' -f $Pins.safeChain.package, $Pins.safeChain.version
    if (Test-Cooldown -Ecosystem npm -Name $Pins.safeChain.package -Version $Pins.safeChain.version) {
        $where = if ((Test-OnWindows)) { 'adds files under %APPDATA%\npm' } else { "adds files to npm's own folder for programs" }
        if ($PSCmdlet.ShouldProcess("npm install -g $spec --ignore-scripts", "Install Aikido Safe Chain for your user ($where)")) {
            Invoke-Npm -Arguments @('install', '-g', $spec, '--ignore-scripts')
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "npm exited with code $LASTEXITCODE."
                if (-not (Test-OnWindows)) { Write-Output 'If npm said it may not write to its folder, do not use sudo. Give npm a folder of your own first (your choice; HaltLaunch does not change npm''s settings):  npm config set prefix ~/.local   then run this again.' }
            }
        }
    }
}

function Install-OsvScanner {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)] $Pins)
    if (-not (Test-OnWindows)) {
        # Linux and macOS: the program from its maker's GitHub release, the pinned version, checked
        # against the fingerprint recorded in prerequisites.json before it is put in place.
        $asset = Get-OsvScannerAsset
        $expected = $Pins.osvScanner.release.sha256.PSObject.Properties[$asset]
        if ($null -eq $expected) { Write-Output "HaltLaunch has no recorded fingerprint for $asset, so OSV-Scanner was not installed."; return }
        $uri = ([string]$Pins.osvScanner.release.url).Replace('{version}', [string]$Pins.osvScanner.version).Replace('{file}', $asset)
        $target = Get-OsvScannerFile
        Write-Output "OSV-Scanner $($Pins.osvScanner.version) for this computer:"
        Write-Output "  from     $uri"
        Write-Output "  SHA-256  $($expected.Value)"
        Write-Output "  to       $target"
        # Only a clear yes goes on. A question that cannot be asked (no console) is a no.
        $yes = $false
        try { $yes = [bool]$PSCmdlet.ShouldProcess($target, "Download OSV-Scanner $($Pins.osvScanner.version) from its maker and check its fingerprint") }
        catch { $yes = $false; Write-Output 'The question could not be asked in this window, so nothing was downloaded.' }
        if (-not $yes) { return }
        $folder = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $folder)) { $null = New-Item -ItemType Directory -Path $folder -Force }
        $part = "$target.download"
        try {
            Save-OsvScannerDownload -Uri $uri -OutFile $part
            $actual = (Get-FileHash -LiteralPath $part -Algorithm SHA256).Hash
            if ($actual -ne ([string]$expected.Value).ToUpperInvariant()) {
                throw "The downloaded file does not have the recorded fingerprint (it has $($actual.ToLowerInvariant())). It was deleted and nothing was installed."
            }
            Add-ProgramMode -Path $part
            Move-Item -LiteralPath $part -Destination $target -Force
            Write-Output "Installed OSV-Scanner $($Pins.osvScanner.version): the fingerprint matched."
        }
        catch { Write-Warning "OSV-Scanner was not installed: $($_.Exception.Message)" }
        finally { if (Test-Path -LiteralPath $part) { Remove-Item -LiteralPath $part -Force } }
        return
    }
    if (-not (Test-ToolOnPath -Name 'winget')) { Write-Output (Get-MissingToolMessage -Tool winget); return }
    $wingetArgs = @('install', '--id', $Pins.osvScanner.wingetId, '--version', $Pins.osvScanner.version,
        '--source', 'winget', '--scope', 'user', '--exact', '--disable-interactivity',
        '--accept-package-agreements', '--accept-source-agreements')
    if ($PSCmdlet.ShouldProcess("winget $($wingetArgs -join ' ')", 'Install OSV-Scanner for your user')) {
        Invoke-Winget -Arguments $wingetArgs
        if ($LASTEXITCODE -ne 0) { Write-Warning "winget exited with code $LASTEXITCODE." }
    }
}

function Install-PythonTool {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory = $true)] [object[]]$Row, [Parameter(Mandatory = $true)] [string]$Venv)
    $venvPython = if ((Test-OnWindows)) { Join-Path $Venv 'Scripts\python.exe' } else { Join-Path (Join-Path $Venv 'bin') 'python' }
    $specs = @()
    foreach ($item in $Row) {
        if (Test-Cooldown -Ecosystem pypi -Name $item.Item -Version $item.Pinned) {
            $specs += ('{0}=={1}' -f $item.Item, $item.Pinned)
        }
    }
    if ($specs.Count -eq 0) { return }
    if (-not (Test-Path -LiteralPath $venvPython)) {
        if (-not (Test-ToolOnPath -Name $(if ((Test-OnWindows)) { 'python' } else { 'python3' }))) { Write-Output (Get-MissingToolMessage -Tool python); return }
        if ($PSCmdlet.ShouldProcess($Venv, 'Create a private Python virtual environment')) {
            Invoke-Python -Arguments @('-m', 'venv', $Venv)
            if (-not (Test-OnWindows) -and -not (Test-Path -LiteralPath $venvPython)) {
                Write-Output 'Python could not make its private folder. On Debian and Ubuntu that part of Python is a package of its own: run it yourself (asks for your password):  sudo apt-get install python3-venv   then run this again.'
            }
        }
    }
    if (Test-Path -LiteralPath $venvPython) {
        if ($PSCmdlet.ShouldProcess("pip install $($specs -join ' ') (into $Venv)", 'Install Python tools into the private virtual environment')) {
            & $venvPython -m pip install --disable-pip-version-check --only-binary=:all: @specs
            if ($LASTEXITCODE -ne 0) { Write-Warning "pip exited with code $LASTEXITCODE." }
        }
    }
}

function Invoke-RemoveFlow {
    # -Remove: list what would be removed, then ask about each item (default No). -WhatIf lists and stops.
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)] $Pins,
        [Parameter(Mandatory = $true)] [string[]]$Only,
        [Parameter(Mandatory = $true)] [string]$Venv,
        [Parameter(Mandatory = $true)] [string]$DataRoot
    )

    $items = New-Object System.Collections.Generic.List[object]
    if ($Only -contains 'SafeChain') {
        $version = Get-InstalledSafeChainVersion
        $lines = Test-SafeChainShellLine
        if ($version -or $lines) {
            $do = @()
            if ($lines) { $do += 'run "safe-chain teardown" (takes its lines out of your PowerShell and Git Bash startup files)' }
            if ($version) { $do += "run: npm uninstall -g $($Pins.safeChain.package)" }
            $items.Add([pscustomobject]@{ Key = 'SafeChain'; Addon = 'package-protection'; Item = 'Aikido Safe Chain'; Will = ($do -join ', then '); GivesUp = 'npm and pip installs are no longer checked for known-bad packages by Safe Chain, and package protection is turned off in HaltLaunch.'; Version = $version; Lines = $lines })
        }
    }
    if ($Only -contains 'OsvScanner') {
        $version = Get-InstalledOsvScannerVersion
        if ($version) {
            $will = if ((Test-OnWindows)) { "run: winget uninstall --id $($Pins.osvScanner.wingetId) --exact --scope user --disable-interactivity" } else { "delete the file $(Get-OsvScannerFile) (a copy you installed yourself somewhere else is left alone)" }
            $items.Add([pscustomobject]@{ Key = 'OsvScanner'; Addon = 'known-problem-lookups'; Item = 'OSV-Scanner'; Will = $will; GivesUp = 'A project check no longer looks the packages up against the public list of known vulnerabilities, so it becomes a basic check.'; Version = $version; Lines = $false })
        }
    }
    if ($Only -contains 'PythonTools') {
        $found = Test-Path -LiteralPath (Join-Path $Venv 'pyvenv.cfg') -PathType Leaf
        if ($found -or (Test-Path -LiteralPath $Venv)) {
            $items.Add([pscustomobject]@{ Key = 'PythonTools'; Addon = 'python-tools'; Item = 'pip-audit and ModelScan (HaltLaunch''s private Python folder)'; Will = "delete the folder $Venv (only if it is HaltLaunch's own venv)"; GivesUp = 'check-pip and the model-file scan no longer work, so those checks become basic checks. Your own Python is not touched.'; Version = ''; Lines = $false })
        }
    }

    Write-Output 'HaltLaunch: remove'
    if ($items.Count -eq 0) {
        Write-Output 'Nothing to remove: none of the chosen items is installed.'
        return
    }
    Write-Output 'It would remove:'
    foreach ($item in $items) { Write-Output "  - $($item.Item): $($item.Will)" }
    if ($WhatIfPreference) {
        Write-Output 'What if: nothing was removed (-WhatIf).'
        return
    }

    foreach ($item in $items) {
        if (-not (Confirm-Removal -Question "Remove $($item.Item)?" -GivesUp $item.GivesUp)) {
            Write-Output "Left $($item.Item) as it is."
            continue
        }
        $done = $false
        switch ($item.Key) {
            'SafeChain' {
                $done = $true
                if ($item.Lines) {
                    Invoke-SafeChainTeardown
                    if ($LASTEXITCODE -ne 0) { Write-Warning "safe-chain teardown exited with code $LASTEXITCODE." }
                }
                if ($item.Version) {
                    if (Test-ToolOnPath -Name 'npm') {
                        Invoke-Npm -Arguments @('uninstall', '-g', [string]$Pins.safeChain.package)
                        if ($LASTEXITCODE -ne 0) { Write-Warning "npm exited with code $LASTEXITCODE."; $done = $false }
                    }
                    else { Write-Output (Get-MissingToolMessage -Tool npm -For remove); $done = $false }
                }
            }
            'OsvScanner' {
                if (-not (Test-OnWindows)) {
                    $own = Get-OsvScannerFile
                    if (Test-Path -LiteralPath $own -PathType Leaf) { Remove-Item -LiteralPath $own -Force; $done = $true }
                    else { Write-Output "HaltLaunch's own copy ($own) is not there. An OSV-Scanner you installed yourself is left alone."; $done = $false }
                }
                elseif (Test-ToolOnPath -Name 'winget') {
                    Invoke-Winget -Arguments @('uninstall', '--id', [string]$Pins.osvScanner.wingetId, '--exact', '--scope', 'user', '--disable-interactivity')
                    $done = ($LASTEXITCODE -eq 0)
                    if (-not $done) { Write-Warning "winget exited with code $LASTEXITCODE." }
                }
                else { Write-Output (Get-MissingToolMessage -Tool winget -For remove) }
            }
            'PythonTools' {
                $done = Remove-HaltLaunchVenv -Venv $Venv -DataRoot $DataRoot
                if (-not $done) { Write-Output "$Venv is not HaltLaunch's own Python folder (it must be exactly $(Join-Path $DataRoot 'venv') and hold a pyvenv.cfg), so nothing was deleted." }
            }
        }
        if ($done) {
            Set-AddonOff -Id $item.Addon
            Write-Output "Removed $($item.Item)."
            if ($item.Key -eq 'SafeChain') {
                # The add-on is recorded as turned off, so what is left does not bring it back. Say what is left.
                $left = @(Get-SafeChainLeftover)
                if ($left.Count -gt 0) {
                    Write-Output 'Still on this PC (HaltLaunch does not delete these for you; Package protection stays turned off):'
                    foreach ($one in $left) { Write-Output "  - $($one.What). To remove it: $($one.How)" }
                }
            }
        }
    }
}

if ($Remove) {
    Invoke-RemoveFlow -Pins $pins -Only $Only -Venv $venv -DataRoot $dataRoot
    Write-Output ''
    Write-Output 'Done. Re-run with -WhatIf at any time to see the current state without changing anything.'
    return
}

# ---- 1. Show the plan -------------------------------------------------------

$plan = @()
if ($Only -contains 'SafeChain') {
    $plan += [pscustomobject]@{
        Item = 'Aikido Safe Chain'; Pinned = $pins.safeChain.version; Installed = (Get-InstalledSafeChainVersion)
        Source = $pins.safeChain.source; Key = 'SafeChain'
    }
}
if ($Only -contains 'OsvScanner') {
    $plan += [pscustomobject]@{
        Item = 'OSV-Scanner'; Pinned = $pins.osvScanner.version; Installed = (Get-InstalledOsvScannerVersion)
        Source = $(if ((Test-OnWindows)) { $pins.osvScanner.source } else { $pins.osvScanner.release.source }); Key = 'OsvScanner'
    }
}
if ($Only -contains 'PythonTools') {
    foreach ($tool in $pins.pythonTools) {
        $plan += [pscustomobject]@{
            Item = $tool.name; Pinned = $tool.version; Installed = (Get-InstalledPythonToolVersion -Name $tool.name)
            Source = "$($tool.source), venv"; Key = 'PythonTools'
        }
    }
}

foreach ($row in $plan) {
    $state = if (-not $row.Installed) { 'MISSING - will offer to install' }
    elseif ($row.Installed -eq $row.Pinned) { 'OK' }
    else { "installed $($row.Installed) - will offer pinned version" }
    $row | Add-Member -NotePropertyName State -NotePropertyValue $state
}

Write-Output 'HaltLaunch prerequisites'
Write-Output ($plan | Format-Table -AutoSize Item, Pinned, Installed, State, Source | Out-String -Width 200)

# ---- 2. Install, asking each time -------------------------------------------

$todo = @($plan | Where-Object { $_.State -ne 'OK' })

if ($todo | Where-Object { $_.Key -eq 'SafeChain' }) { Install-SafeChain -Pins $pins }
if ($todo | Where-Object { $_.Key -eq 'OsvScanner' }) { Install-OsvScanner -Pins $pins }
$pythonTodo = @($todo | Where-Object { $_.Key -eq 'PythonTools' })
if ($pythonTodo.Count -gt 0) { Install-PythonTool -Row $pythonTodo -Venv $venv }

# ---- 3. Optional: shell integration -----------------------------------------

if ($SetupShell) {
    $safeChain = Get-Command safe-chain -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $safeChain) {
        Write-Warning 'safe-chain is not installed (or this window predates the install). Install it first, open a new window, then re-run with -SetupShell.'
    }
    elseif (-not (Test-OnWindows)) {
        $homeFolder = [string](& (Get-Module HaltLaunch) { Get-HLHomeFolder })
        $scripts = Join-Path (Join-Path $homeFolder '.safe-chain') 'scripts'
        $files = @((Join-Path $homeFolder '.bashrc'), (Join-Path $homeFolder '.zshrc'), (Join-Path (Join-Path (Join-Path $homeFolder '.config') 'fish') 'config.fish'), [string]$PROFILE.CurrentUserCurrentHost)
        Write-Output ''
        Write-Output '"safe-chain setup" will make these changes (all inside your home folder):'
        Write-Output "  1. Create $scripts with its start-up scripts."
        Write-Output '  2. Add ONE line to the start-up file of each shell it finds (bash, zsh, fish, PowerShell):'
        foreach ($file in $files) { Write-Output "       $file" }
        Write-Output ''
        Write-Output 'Effect: in every new terminal window, npm, npx, yarn, pnpm, pip, pip3, uv, poetry, pipx,'
        Write-Output 'python and friends become wrapper functions that send package downloads through Safe'
        Write-Output 'Chain''s local checking proxy.'
        Write-Output 'What you give up: a slightly slower shell start, package versions newer than 48 hours'
        Write-Output 'are hidden from installs, and installs fail closed when Safe Chain blocks something.'
        Write-Output 'Not covered: a shell started without its start-up file, and programs that do not start from a shell.'
        Write-Output 'To undo: safe-chain teardown'
        Write-Output ''
        if ($PSCmdlet.ShouldProcess('the start-up files of your shells', 'Run "safe-chain setup"')) {
            $backup = Join-Path (Join-Path $dataRoot 'backups') (Get-Date -Format 'yyyyMMdd-HHmmss')
            foreach ($file in $files) {
                if (Test-Path -LiteralPath $file -PathType Leaf) {
                    if (-not (Test-Path -LiteralPath $backup)) { $null = New-Item -ItemType Directory -Path $backup -Force }
                    Copy-Item -LiteralPath $file -Destination (Join-Path $backup ((Split-Path -Leaf $file).TrimStart('.') + '.' + [Math]::Abs($file.GetHashCode())))
                    Write-Output "Backed up $file to $backup"
                }
            }
            & $safeChain.Source setup
            Write-Output ''
            Write-Output 'Lines now present:'
            foreach ($file in $files) {
                if (Test-Path -LiteralPath $file -PathType Leaf) {
                    $lines = @(Get-Content -LiteralPath $file | Where-Object { $_ -match 'safe-chain' })
                    if ($lines.Count -gt 0) { Write-Output "  ${file}:"; $lines | ForEach-Object { Write-Output "    $_" } }
                }
            }
            Write-Output 'Open a NEW terminal window, then check with:  npm safe-chain-verify   and   pip safe-chain-verify'
        }
    }
    else {
        $scripts = Join-Path $env:USERPROFILE '.safe-chain\scripts'
        $psProfile = $PROFILE.CurrentUserCurrentHost
        $bashRc = Join-Path $env:USERPROFILE '.bashrc'

        # "safe-chain setup" looks for a program called bash. In a normal window that is
        # WSL's launcher in System32, not Git Bash. Put Git's bash first for this one
        # command so the shell that gets set up is Git Bash (the one Claude Code uses).
        $gitBashDir = $null
        $git = Get-Command git -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -ne $git) {
            $candidate = Join-Path (Split-Path -Parent (Split-Path -Parent $git.Source)) 'usr\bin'
            if (Test-Path -LiteralPath (Join-Path $candidate 'bash.exe')) { $gitBashDir = $candidate }
        }

        Write-Output ''
        Write-Output '"safe-chain setup" will make these changes (all inside your user profile):'
        Write-Output "  1. Create $scripts with init-pwsh.ps1, init-posix.sh and init-fish.fish."
        Write-Output "  2. Add ONE line to your PowerShell profile (creating the file if needed):"
        Write-Output "       $psProfile"
        Write-Output "       . `"$scripts\init-pwsh.ps1`" # Safe-chain PowerShell initialization script"
        if ($gitBashDir) {
            Write-Output "  3. Add ONE line to your Git Bash startup file (creating the file if needed):"
            Write-Output "       $bashRc"
            Write-Output '       source /c/Users/<you>/.safe-chain/scripts/init-posix.sh # Safe-chain bash initialization script'
        }
        else {
            Write-Output '  3. Git Bash was not found, so no bash startup file is touched.'
        }
        Write-Output ''
        Write-Output 'Effect: in every new PowerShell / Git Bash window, npm, npx, yarn, pnpm, pip, pip3, uv,'
        Write-Output 'poetry, pipx, python and friends become wrapper functions that send package downloads'
        Write-Output 'through Safe Chain''s local checking proxy.'
        Write-Output 'What you give up: a slightly slower shell start, package versions newer than 48 hours'
        Write-Output 'are hidden from installs, and installs fail closed when Safe Chain blocks something.'
        Write-Output 'Not covered: WSL distros, cmd.exe, and anything started with -NoProfile.'
        Write-Output 'To undo: safe-chain teardown'
        Write-Output ''

        if ($PSCmdlet.ShouldProcess('your PowerShell profile and Git Bash ~/.bashrc', 'Run "safe-chain setup"')) {
            $backup = Join-Path $env:LOCALAPPDATA ('HaltLaunch\backups\{0}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
            foreach ($file in @($psProfile, $bashRc)) {
                if (Test-Path -LiteralPath $file) {
                    if (-not (Test-Path -LiteralPath $backup)) { $null = New-Item -ItemType Directory -Path $backup -Force }
                    Copy-Item -LiteralPath $file -Destination $backup
                    Write-Output "Backed up $file to $backup"
                }
            }

            $oldPath = $env:PATH
            try {
                if ($gitBashDir) { $env:PATH = "$gitBashDir;$env:PATH" }
                & $safeChain.Source setup
            }
            finally {
                $env:PATH = $oldPath
            }

            Write-Output ''
            Write-Output 'Lines now present:'
            foreach ($file in @($psProfile, $bashRc)) {
                if (Test-Path -LiteralPath $file) {
                    Write-Output "  ${file}:"
                    Get-Content -LiteralPath $file | Where-Object { $_ -match 'safe-chain' } | ForEach-Object { Write-Output "    $_" }
                }
            }
            Write-Output 'Open a NEW window, then check with:  npm safe-chain-verify   and   pip safe-chain-verify'
        }
    }
}

Write-Output ''
Write-Output 'Done. Re-run with -WhatIf at any time to see the current state without changing anything.'
