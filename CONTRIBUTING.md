# Contributing

Thank you for helping. HaltLaunch is a small project, so please open an issue to talk about
a change before you write a large one.

## What you need

- Windows 10 or 11 with Windows PowerShell 5.1 (it comes with Windows). HaltLaunch must also
  work in PowerShell 7, so install that too if you can (`winget install Microsoft.PowerShell`).
- Git.
- Pester 5 and PSScriptAnalyzer, from the PowerShell Gallery:

```powershell
Install-Module Pester -RequiredVersion 5.9.2 -Scope CurrentUser
```

```powershell
Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser
```

## Run the checks

```powershell
powershell.exe -NoProfile -File tools\Invoke-Checks.ps1
```

```powershell
pwsh -NoProfile -File tools\Invoke-Checks.ps1
```

The first runs every test and the lint in Windows PowerShell 5.1, the second in PowerShell 7.
With Docker installed, `tools\Invoke-LinuxChecks.ps1` runs them on Linux in a container
(Ubuntu, PowerShell 7). All three must be clean before a change is sent. On GitHub,
`.github/workflows/checks.yml` runs the same checks on Windows PowerShell 5.1 and on PowerShell 7
on Windows, Ubuntu and macOS, and starts HaltLaunch from a freshly built download on Ubuntu and
macOS; its actions are pinned by commit and it may only read the code. The lint settings are in
`PSScriptAnalyzerSettings.psd1`; they refuse syntax that only one of the two understands.
Read JSON with `ConvertFrom-HLJson` or `ConvertFrom-HLJsonText`, never `ConvertFrom-Json`
(the two PowerShells read dates differently), and never compile code at run time. Ask
`HaltLaunch\Private\Platform.ps1` which system this is; no other file may test it. The tests use
stand-in folders and never read or change your own HaltLaunch data.

## Local checks

Optional checks that run on your own computer before you commit or push. They are off until you
turn them on, once per copy of the repository:

```powershell
git config core.hooksPath .githooks
```

- **Before each commit** (fast): [gitleaks](https://github.com/gitleaks/gitleaks) looks for secrets
  such as passwords and API keys in what you are committing. `.gitleaks.toml` allows only the fake
  ones the tests use, each by its exact value. Then PSScriptAnalyzer checks the PowerShell files
  you are committing (`tools\hooks\Invoke-StagedLint.ps1`), in the folders the full lint covers.
- **Before each push**: [semgrep](https://semgrep.dev) with its automatic rule set
  (`semgrep scan --config auto --error`). It downloads its rules from semgrep.dev and sends that
  service usage figures; `.semgrepignore` lists what it leaves out. It has few rules for PowerShell,
  so it mostly reads the workflow, Docker and settings files. Then `tools\Invoke-Checks.ps1`, every test and the full lint, in PowerShell 7 if
  it is installed and Windows PowerShell 5.1 otherwise. It takes several minutes.

They need gitleaks (on Windows: `winget install Gitleaks.Gitleaks`), Pester 5 and PSScriptAnalyzer.
To skip them once in an emergency: `git commit --no-verify` or `git push --no-verify`.

## Rules for a change

- **Read-only by default.** Anything that changes the PC asks for a yes first and says what
  the person gives up.
- **No elevation.** Code never asks for admin rights. An admin step is a script in `setup\`
  that the person reads and runs in an admin window.
- **No secrets** in code, settings, logs or tests. Secrets are typed into hidden prompts.
- **Pinned installs only**, from winget, npm, pip, the PowerShell Gallery or a vendor's
  GitHub releases. Say what will be installed before installing it.
- **No uploads.** Online lookups send names, versions and fingerprints only, never files.
- **A check that cannot run is INCOMPLETE**, never a pass.
- **Nothing about one person or one PC.** No real names, user names, computer names, mail
  addresses or paths under a real user profile, in code, tests or pages.
- **Write a test first** and see it fail before you write the code.
- **Plain words.** A person who does not use PowerShell every day should understand every
  message and page. New terms go in [the glossary](docs/glossary.md).
- **Keep the pages true.** When behaviour changes, change `README.md` and the page under
  `docs\` in the same change.

## Where things are

| Folder | What is in it |
|---|---|
| `HaltLaunch\` | The PowerShell module: every check and command |
| `app\` | The desktop app. It calls the module and never replaces a command |
| `setup\` | Setup scripts. The ones that need admin say so at the top |
| `docs\` | Pages for users: add-ons, reference and the glossary |
| `tests\` | Pester tests, with stand-in files under `tests\fixtures\` |
| `tools\` | The checks runner and the scripts that build the download |

## Ideas taken from other tools

Take the idea and write new code. Do not copy code, names or branding from another project
unless its licence allows it, and say so in the change so it can be credited.

## Security problems

Do not open a public issue. See [SECURITY.md](SECURITY.md).

## Licence

HaltLaunch is under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE). By sending a change you agree that:

- your change is licensed to gitplots and to everyone else under the same licence, including its Apache 2.0 future licence;
- gitplots may also license your change under other terms, including a later version of the licence; and
- you have the right to send it (it is your own work, or its licence allows this, and you say where it came from).
