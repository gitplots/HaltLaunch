#Requires -Version 5.1
# Tests for tools/safe-chain-hook.js, the Claude Code PreToolUse hook that refuses
# bare package installs so they are rerun through Aikido Safe Chain.

BeforeDiscovery {
    $script:NodeMissing = -not (Get-Command node.exe -ErrorAction SilentlyContinue)
}

BeforeAll {
    $script:HookPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\safe-chain-hook.js'

    function Invoke-Hook {
        param(
            [Parameter(Mandatory)] [AllowEmptyString()] [string] $Command,
            [string] $Tool = 'Bash'
        )
        $payload = @{ tool_name = $Tool; tool_input = @{ command = $Command } } | ConvertTo-Json -Compress
        $out = $payload | & node.exe $script:HookPath
        $text = (@($out) -join "`n").Trim()
        $denied = $false
        $reason = ''
        if ($text) {
            $json = $text | ConvertFrom-Json
            $denied = ($json.hookSpecificOutput.permissionDecision -eq 'deny')
            $reason = [string]$json.hookSpecificOutput.permissionDecisionReason
        }
        [pscustomobject]@{ Denied = $denied; Reason = $reason; ExitCode = $LASTEXITCODE }
    }
}

Describe 'safe-chain-hook.js' -Skip:$script:NodeMissing {

    Context 'blocks bare install-type commands' {
        It 'blocks: <Command>' -ForEach @(
            @{ Command = 'npm install left-pad' }
            @{ Command = 'npm i' }
            @{ Command = 'npm ci' }
            @{ Command = 'npm add express' }
            @{ Command = 'npm update' }
            @{ Command = 'npm exec cowsay hi' }
            @{ Command = 'npm init vite@latest app' }
            @{ Command = 'npm --prefix ./web install' }
            @{ Command = 'npm.cmd install left-pad' }
            @{ Command = 'npx -y cowsay hi' }
            @{ Command = 'npx cowsay' }
            @{ Command = 'pnpm add zod' }
            @{ Command = 'pnpm dlx cowsay' }
            @{ Command = 'yarn' }
            @{ Command = 'yarn add zod' }
            @{ Command = 'yarn global add zod' }
            @{ Command = 'pip install requests' }
            @{ Command = 'pip3 install -r requirements.txt' }
            @{ Command = 'pip download requests' }
            @{ Command = 'uv pip install requests' }
            @{ Command = 'uv add requests' }
            @{ Command = 'uv sync' }
            @{ Command = 'uv tool install ruff' }
            @{ Command = 'uvx ruff check .' }
            @{ Command = 'uvx --from black black .' }
            @{ Command = 'python -m pip install requests' }
            @{ Command = 'python3 -m pip install requests' }
            @{ Command = 'py -m pip install requests' }
            @{ Command = 'py -3.12 -m pip install requests' }
            @{ Command = 'python3.12 -m pip install -r requirements.txt' }
            @{ Command = 'python.exe -m pip install --upgrade pip' }
            @{ Command = '.venv/Scripts/python -m pip install requests' }
            @{ Command = '& "C:\Users\x\venv\Scripts\python.exe" -m pip install requests' }
            @{ Command = 'python -m pip download requests' }
            @{ Command = 'cd app && python -m pip install -e .' }
            @{ Command = 'cd web && npm install' }
            @{ Command = 'git pull; npm ci' }
            @{ Command = "cd web`nnpm install" }
            @{ Command = 'NODE_ENV=production npm install' }
            @{ Command = 'bash -c "npm install left-pad"' }
            @{ Command = 'cmd /c npm install left-pad' }
            @{ Command = '& "C:\Program Files\nodejs\npm.cmd" install left-pad' }
            @{ Command = 'echo $(npm install left-pad)' }
        ) {
            (Invoke-Hook -Command $Command).Denied | Should -BeTrue
        }

        It 'blocks in the PowerShell tool as well' {
            (Invoke-Hook -Command 'npm install left-pad' -Tool 'PowerShell').Denied | Should -BeTrue
        }

        It 'tells Claude to rerun through safe-chain or the aikido wrapper' {
            $r = Invoke-Hook -Command 'pip install requests'
            $r.Reason | Should -Match 'safe-chain pip'
            $r.Reason | Should -Match 'aikido-pip'
        }

        It 'tells Claude to rerun python -m pip as safe-chain pip, keeping the interpreter' {
            $r = Invoke-Hook -Command '.venv/Scripts/python -m pip install requests'
            $r.Reason | Should -Match 'safe-chain pip'
            $r.Reason | Should -Match '--python'
        }

        It 'tells Claude to rerun uvx through safe-chain' {
            $r = Invoke-Hook -Command 'uvx ruff check .'
            $r.Reason | Should -Match 'safe-chain uvx'
            $r.Reason | Should -Match 'aikido-uvx'
        }
    }

    Context 'allows everything else' {
        It 'allows: <Command>' -ForEach @(
            @{ Command = 'safe-chain npm install left-pad' }
            @{ Command = 'aikido-npm install left-pad' }
            @{ Command = 'aikido-pip install requests' }
            @{ Command = 'safe-chain npx -y cowsay hi' }
            @{ Command = 'npm test' }
            @{ Command = 'npm run build' }
            @{ Command = 'npm run install-hooks' }
            @{ Command = 'npm --version' }
            @{ Command = 'npm ls' }
            @{ Command = 'npm ls -g --depth=0' }
            @{ Command = 'npm safe-chain-verify' }
            @{ Command = 'pip safe-chain-verify' }
            @{ Command = 'npm outdated' }
            @{ Command = 'pip freeze' }
            @{ Command = 'npm audit' }
            @{ Command = 'npm config get ignore-scripts' }
            @{ Command = 'npm init -y' }
            @{ Command = 'npm view express version' }
            @{ Command = 'npm uninstall left-pad' }
            @{ Command = 'npx --version' }
            @{ Command = 'pnpm run build' }
            @{ Command = 'yarn --version' }
            @{ Command = 'yarn build' }
            @{ Command = 'pip list' }
            @{ Command = 'pip --version' }
            @{ Command = 'pip show requests' }
            @{ Command = 'pip uninstall requests' }
            @{ Command = 'uv --version' }
            @{ Command = 'uv pip list' }
            @{ Command = 'uvx --version' }
            @{ Command = 'aikido-uvx ruff check .' }
            @{ Command = 'safe-chain uvx ruff check .' }
            @{ Command = 'python -m pip list' }
            @{ Command = 'python -m pip --version' }
            @{ Command = 'py -m pip show requests' }
            @{ Command = 'python3 -m pip freeze' }
            @{ Command = 'python -m pip uninstall requests' }
            @{ Command = 'python -m venv .venv' }
            @{ Command = 'python -m pytest' }
            @{ Command = 'python script.py install' }
            @{ Command = 'python -c "print(1)"' }
            @{ Command = 'safe-chain pip --python .venv/Scripts/python.exe install requests' }
            @{ Command = 'aikido-python -m pip install requests' }
            @{ Command = 'git status' }
            @{ Command = 'echo "npm install left-pad"' }
            @{ Command = 'git commit -m "docs; npm install notes"' }
            @{ Command = "git commit -m 'run pip install later'" }
            @{ Command = 'grep -r "pip install" docs' }
            @{ Command = 'ls node_modules/npm' }
            @{ Command = 'winget install Git.Git' }
            @{ Command = 'Install-Module Pester' }
            @{ Command = '' }
        ) {
            (Invoke-Hook -Command $Command).Denied | Should -BeFalse
        }

        It 'ignores other tools' {
            (Invoke-Hook -Command 'npm install left-pad' -Tool 'Write').Denied | Should -BeFalse
        }

        It 'allows (exit 0, no output) when the input is not JSON' {
            $out = 'not json' | & node.exe $script:HookPath
            $LASTEXITCODE | Should -Be 0
            (@($out) -join '') | Should -BeNullOrEmpty
        }
    }
}
