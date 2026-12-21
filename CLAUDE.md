# HaltLaunch - rules for Claude Code

Read CONTRIBUTING.md and THREAT_MODEL.md first. Update README.md and the pages under docs/ in the same change as the code.

## Environment
- Windows 10 or 11, Windows PowerShell 5.1 and PowerShell 7 (every change must pass on both)
- Checks: `powershell.exe -NoProfile -File tools\Invoke-Checks.ps1` and `pwsh -NoProfile -File tools\Invoke-Checks.ps1` (Pester 5 and PSScriptAnalyzer). Plain `Invoke-Pester` may load another Pester version.
- If Ollama is installed it listens on 127.0.0.1:11434 only. Never change that.

## Layout (do not change)
- Module: HaltLaunch/HaltLaunch.psd1 and HaltLaunch/HaltLaunch.psm1; the add-on catalog is HaltLaunch/Data/addons.json
- First start: `Start HaltLaunch.cmd` at the project root (unmarks only HaltLaunch/, app/, setup/ and docs/, then starts the guided setup with `-ExecutionPolicy RemoteSigned` for that window only). On Linux and macOS: `start-haltlaunch.sh` (opens the guided setup in PowerShell 7; never as root). tools/New-HaltLaunchZip.ps1 builds the downloads (the ZIP, the tar.gz and SHA256SUMS); install.ps1 and install.sh are the web installs
- Documentation for users: README.md, docs/addons/ (one page per add-on), docs/reference/, docs/glossary.md
- Functions use approved verbs, with these aliases: check-repo, scan-repo, run-isolated, check-model, check-installer, check-pip, audit-extensions, audit-mcp, lockdown-audit, baseline, post-run-check, scan-system, plus Send-HLTestAlert and Show-HLDashboard
- setup/Install-Prerequisites.ps1 (normal user), setup/Set-HaltLaunchSecrets.ps1 (normal user), setup/Register-HaltLaunchTasks.ps1 (admin), setup/Enable-Isolation.ps1 (admin), setup/Enable-VMAccess.ps1 (admin), setup/Install-HaltLaunchApp.ps1 (normal user), setup/Set-HaltLaunchSettings.ps1 (normal user), setup/Install-ClamAv.ps1 (normal user), setup/Install-YaraX.ps1, setup/Install-Capa.ps1 and setup/Install-Grype.ps1 (normal user: each downloads one pinned program for an optional add-on into the data folder, checked against a recorded SHA-256), setup/Register-HaltLaunchUserTasks.ps1 (normal user, Linux and macOS only: the watcher and weekly review as your own systemd units or launchd agents), setup/Register-HaltLaunchAdminAudit.ps1 (root through sudo, Linux and macOS only, run by the user: the read-only admin audit, once or weekly), setup/Uninstall-HaltLaunch.ps1 (normal user, the guided uninstaller; it only calls the other scripts' removal switches and only prints admin steps), setup/Start-HaltLaunchSetup.ps1 (normal user, the guided setup; it only calls the other scripts and only prints admin steps)
- Anything that runs as SYSTEM is copied to C:\ProgramData\HaltLaunch with an admin-only ACL
- Desktop app: app/Start-HaltLaunchApp.ps1, app/HaltLaunchApp.psd1 and .psm1, app/Private, app/Views, app/Data/tasks.psd1 (the task catalog). The app calls the module; it never replaces a command. App tests are tests/App.*.Tests.ps1. app/Start-HaltLaunchMenu.ps1 is the same screens as a menu in the terminal, for Linux and macOS (tests/Menu.Tests.ps1)
- Tests in tests/ (Pester 5), fixtures in tests/fixtures/, lint with PSScriptAnalyzer
- Reports by default to $env:USERPROFILE\Documents\SecurityReviews\<yyyy-MM-dd>\

## Safety rules
- Read-only by default. Any change needs the user's explicit yes and must state what it gives up.
- Never run elevated or ask for elevation. Admin steps are scripts in setup/ that the user reads and runs in an admin window; tell the user exactly which script and when.
- Never put secrets in code, config, logs or command history. Secrets go to Credential Manager or DPAPI via hidden prompts.
- Never use a real person's key, token or password in the project: tests and pages use made-up values and stand-ins. If a live test truly needs a real secret, it is used for that test only and removed straight afterwards.
- Never put details of one person or one PC (names, user names, computer names, mail addresses, paths under a real user profile) in code, tests or pages.
- Install only from winget, npm, pip, PSGallery or vendor GitHub releases, with pinned versions, and list what will be installed first.
- Container images (run-isolated): Docker Official Images and Docker Verified Publisher images are allowed, pinned by tag and digest. Any other image asks first, must be pinned by digest, and the yes counts for that exact digest only. Images HaltLaunch builds on the PC from those pinned official images (`run-isolated -BuildImage`) are allowed, pinned by image id: a run uses one only while its id matches the id recorded when it was built. Never download an image without the user's yes.
- Install Aikido Safe Chain via npm with a pinned version, never via iex/iwr scripts.
- Never upload files to VirusTotal or any online sandbox; hash lookups only.
- Never decompile or reverse-engineer commercial products.
- Never modify anything outside the project folder except what a change explicitly requires (and say so first).
