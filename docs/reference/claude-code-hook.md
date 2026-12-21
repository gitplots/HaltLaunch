# Claude Code hook

Claude Code's shells do not load the Safe Chain switch-on, so a hook in
`%USERPROFILE%\.claude\settings.json` (outside this project) refuses bare package downloads
there and tells Claude to rerun them as `safe-chain <tool> ...` or `aikido-<tool> ...`.

This hook is for people who work from the git copy of HaltLaunch and use Claude Code. The
downloaded ZIP does not contain the `tools\` folder, so it has no hook script to switch on;
`lockdown-audit` only reports on the hook if you have set it up from the git copy.

- Script: `tools\safe-chain-hook.js` in your HaltLaunch git folder (written below as
  `<your HaltLaunch folder>`). It only reads the command Claude is about to run. It makes
  no network calls and changes no files.
- Blocked when bare: install-type commands of `npm`, `npx`, `pnpm`, `yarn`, `pip`, `pip3`, `uv`
  (for example `npm install`, `npm ci`, `npx <package>`, `pip install`, `uv add`), plus
  `python -m pip install` (also `python3` and `py`) and `uvx <package>`.
- `lockdown-audit` checks the hook every run: amber if it is missing from `settings.json`, if
  it no longer covers both the Bash and PowerShell tools, or if the script file is gone; RED if
  the script's SHA-256 no longer matches the one recorded in `HaltLaunch\Data\hook-hash.json`.
  After changing the script on purpose, run `.\tools\Update-HookHash.ps1` and commit both files.
- Never blocked: everything else, including `npm ls`, `npm audit`, `npm test`, `pip list` and
  `npm safe-chain-verify`.
- What you give up: every Bash and PowerShell command Claude runs, in every project, starts
  `node` once first. If the script fails, or this project folder is moved or deleted, the hook
  lets everything through (it fails open); fix the path in `settings.json` if you move the project.
- It applies to Claude Code only, not to your own terminal windows.

The block to add to `settings.json` (write the real path of your HaltLaunch folder, with doubled backslashes, and the path of `node.exe` on your PC):

```json
"hooks": {
  "PreToolUse": [
    {
      "matcher": "Bash|PowerShell",
      "hooks": [
        {
          "type": "command",
          "command": "C:\\Program Files\\nodejs\\node.exe",
          "args": ["<your HaltLaunch folder>\\tools\\safe-chain-hook.js"],
          "timeout": 10
        }
      ]
    }
  ]
}
```

To undo it, use one of these, then restart Claude Code (or open `/hooks` once):

1. Remove just the hook: open `%USERPROFILE%\.claude\settings.json`, delete the whole
   `"hooks": { ... }` block shown above and the comma before it (if the entry before it needs one).
2. Or restore a backup of `settings.json` that you took before the change (copy it back over
   `settings.json`). This also undoes any other settings changed since you took it.

To switch it off for a moment without editing anything, set `"disableAllHooks": true` in the
same file (this turns off every hook, not just this one).

