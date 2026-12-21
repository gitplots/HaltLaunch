# The cross-platform port: decisions and order of work

This page is the working plan for making HaltLaunch run on Windows (Windows PowerShell 5.1 and
PowerShell 7), Linux and macOS (PowerShell 7). It is kept up to date as each phase lands. It is
not shipped in the download.

## The goal

HaltLaunch detects the operating system and the PowerShell version by itself and picks the
right checks, paths, secret store, scheduler and front end. Same commands, same verdicts, same
flow everywhere. No check is dropped because it is hard. A check that cannot run is INCOMPLETE
(or "basic check") and is named; it is never GO.

## Decisions made

| # | Question | Decision |
|---|---|---|
| 1 | Where is the work done | In this one folder. It is the only copy of the project from now on |
| 2 | Disk encryption, firewall, built-in malware protection and remote access do not exist as checks today | They are added to lockdown-audit on all three systems, in phase 5 |
| 3 | A sandbox run of a macOS installer | No equivalent: static checks, and the missing run is a named INCOMPLETE |
| 4 | Running checks inside a virtual machine | Stays Windows-only (Hyper-V); the pages say so |
| 5 | Audit policy on macOS | Closest equivalent: how long the unified log is kept |
| 6 | Linux without a keyring | Secrets are refused, with the steps to install or unlock a keyring. No plain-text fallback. This includes a computer with no desktop session |
| 7 | Linux without systemd | Background tasks say "not available here". No cron fallback |
| 8 | Storing a secret on Linux and macOS | Changed on 2026-12-19. The password store holds one thing: a random key HaltLaunch makes itself. Your secrets, the override list and the sandbox-mode record are locked with that key (AES-256 with a seal) and kept in HaltLaunch's data folder, readable by your account only. The key goes to the password store's own tool on its input, never on a command line, and your secrets never go to that tool at all. One design for both systems, and the override list does not have to fit in a keyring entry |
| 9 | Linux desktop | A launcher entry and a desktop notice when the tools are there. No GUI framework |
| 10 | Front end on Linux and macOS | A console menu with the same screens, wording and order as the app |
| 11 | Version of the cross-platform release | 0.3.0 |
| 12 | A clean antivirus answer | Information only, on every system. It never makes a verdict better |
| 13 | No antivirus switched on, and the choice is the installed antivirus | A caution, not information only |
| 14 | Linux test systems | PowerShell container images for a Debian, a Fedora and an Arch family system, pinned by digest |
| 15 | macOS testing | In CI only. The pages say "tested in CI only" |
| 16 | Pushing to GitHub | The owner pushes. Nothing here pushes |
| 18 | Code compiled at run time | Not allowed (an antivirus refused it during the port). JSON is read in plain PowerShell |
| 17 | Keeping personal details out of this folder | A sweep test reads a local word list that git ignores; with no list it checks the general patterns only |

## The admin checks rule

HaltLaunch never elevates without a clear yes, and only for one small read-only audit script
(or an install the user approved). "Admin checks" is asked at setup and again in Settings, with
three choices on every system:

1. Skip (the default): checks that need admin show as INCOMPLETE and are named.
2. Run once now: after a yes, the system's own prompt (UAC on Windows, sudo in the terminal)
   starts the audit script only. "Show me the command instead" is always offered.
3. Keep updated: install the scheduled admin report (a SYSTEM task, a root-owned systemd timer,
   or a LaunchDaemon), in the same two ways.

Before any prompt HaltLaunch shows exactly what will run, that it only reads, and what the user
gives up. The audit script is owned by admin or root so a normal user cannot edit it, and tests
prove it writes nothing outside its report folder. HaltLaunch never sees, asks for or stores an
admin password, and no secret is ever put on a command line.

## Order of work

| Phase | What | Done when |
|---|---|---|
| 1 | Windows 5.1 and 7: everything runs on both. Compatibility lint rules for both. No new features | The full suite passes on 5.1 and on 7 |
| 2 | Platform layer: one private file answers "which system, which tools, which paths". No other file tests the system | A test forbids system tests anywhere else |
| 3 | Secrets: DPAPI on Windows, Keychain on macOS, libsecret on Linux | No plain-text path exists; refusal is tested |
| 4 | Background tasks at user level: Task Scheduler, systemd user timers, launchd agents | The watcher and weekly review register and remove on each |
| 5 | Checks: every check on all three, from the table in the plan; the admin audit script per system; the Admin checks choice | Every Windows check has a tested equivalent |
| 6 | Installs: detect winget, apt, dnf, pacman or brew; show the exact command and ask | Pinned versions from official sources on each |
| 7 | Front end: the app on Windows, a console menu elsewhere | Same screens and wording |
| 8 | Launchers and packages: `Start HaltLaunch.cmd`, `start-haltlaunch.sh`, a ZIP and a tar.gz | The launcher says what to do when PowerShell 7 is missing |
| 9 | Uninstall: one guided uninstaller for all three | It removes exactly what was installed there |
| 10 | CI: Windows 5.1, Windows 7, Ubuntu, macOS; tests and lint on each; actions pinned by commit | All four are green after the owner pushes |
| 11 | Pages: support table, install and uninstall per system, the Admin checks page | They claim only what CI proves |

## Status

| Phase | State |
|---|---|
| 0 | Done: plan written, decisions made |
| 1 | Done: tests and lint pass on 5.1 and 7 on Windows; seven commands run live on both with the same verdicts |
| 2 | Core done: `HaltLaunch\Private\Platform.ps1` answers which system, the home folder, the data folder and private file modes, and a test refuses a system test anywhere else. Still to do: move the remaining direct uses of Windows folders and Windows-only commands behind it (they are the Linux failures below) |
| 3 | Built. Linux: run for real in the test container with GNOME Keyring (a secret stored, read back in a fresh session, file mode 600, and unreadable once the key was removed), and refused with "Nothing was saved" when no keyring was running. macOS: written the same way for the Keychain, tested with stand-in answers only. Still to do: the uninstaller removing the key from the password store (phase 9), and the secrets setup script on Linux and macOS (phase 6) |
| 4 | Built for Linux and macOS at user level: register, remove, state, and a desktop notice through `notify-send` or the macOS script runner. Not yet proven: switching the units on under a real systemd, and anything on a Mac. Still to do: the guided setup and the Background watching add-on offering this script on Linux and macOS (phase 6) |
| 5 | Mostly built: every check in the table below has a Linux version, most of them run for real on Ubuntu 24.04. The admin audit for Linux and macOS is built (`setup/Register-HaltLaunchAdminAudit.ps1`, run by the person with sudo) and was run for real as root in the Ubuntu container: copy, one run, report readable by root and one group, refusal when PowerShell can be changed by a normal account, removal. The weekly timer is written but was not switched on anywhere (the container has no running systemd). The Admin checks choice is in the guided setup; it is not in Settings yet. Still NOT CHECKED: the log settings on macOS |
| 6 | Started. Built: the add-on list says the right thing on Linux and macOS (its own steps, programs and wording; Virtual machines is Windows only), each add-on is looked for the right way there, and the add-ons' programs are found where they live there. The installs: OSV-Scanner from its maker's GitHub release with a recorded SHA-256 (run for real on Ubuntu: installed, fingerprint matched), ClamAV from the system's package manager with a line the person runs, definitions through the setup script (run for real on Ubuntu: a clean file is information only, the standard test text is red), Safe Chain through npm and the Python tools in the private folder (stand-ins only). The guided setup speaks Linux and macOS (run for real on Ubuntu): no Windows-only add-on, an administrator step is a sudo line the person runs, and the Admin checks choice (Skip, Run once now, Keep updated) is asked after the add-ons. HaltLaunch prints the line and never runs sudo, which is stricter than the plan's "the system's own prompt". Still to do here: the menu entry ("Basic"), which comes with the launcher in phase 8; the Admin checks choice in Settings |
| 7 | Built. `app/Start-HaltLaunchMenu.ps1` is the app's screens as a menu in the terminal: Dashboard, Check, Isolate, Audit, Before / After, Automation, Set up, Settings, in the app's order and with the app's titles. Its tasks come from the app's own task list (`app/Data/tasks.psd1`), so a task is the same thing on every system; a task that is part of Windows (Windows Sandbox) and the Machines screen (Hyper-V) are left out. It calls the commands and checks nothing itself. Settings also offers the Admin checks choice. Run for real on Ubuntu 24.04 (a real lockdown audit from the menu); macOS by stand-in only |
| 8 | Built. `start-haltlaunch.sh` (first start: refuses root, says where to get PowerShell 7 when it is missing, opens the guided setup; `menu` opens the menu). `setup/Install-HaltLaunchApp.ps1` on Linux and macOS writes a `haltlaunch` command in `~/.local/bin`, an applications-menu entry (macOS: `HaltLaunch.command` in `~/Applications`) and a record; it never touches a shell start-up file and never replaces or removes a file it did not write. `tools/New-HaltLaunchZip.ps1` also writes `HaltLaunch-<version>.tar.gz` (written byte by byte, so no other program is needed) and lists both downloads in `SHA256SUMS`. `install.sh` is the web install: asks on the terminal (no terminal is a no), https only, checks the SHA-256 and the archive's paths before unpacking. All of it run for real on Ubuntu 24.04 against a local copy of a release; never against a real GitHub release, because none exists yet. macOS by stand-in only |
| 9 | Built. The guided uninstaller knows Linux and macOS: the menu entry and command, your own background tasks (removed here, no administrator), the admin audit (a sudo line it prints and never runs), the secrets, the data, the add-on tools, and HaltLaunch's key in the password store, which goes only when everything it locks is gone. Run for real on Ubuntu 24.04 with GNOME Keyring: a stored secret deleted, the key gone from the store, the data folder gone. The real runs found and fixed four faults: removal stopped on the empty folder when the terminal stood in it (every system), the add-on tools' removal stopped on Linux on a Windows-only folder, the secrets script's removal question stopped on PowerShell 7 on every system, and the key was removed although a secret was left. macOS by stand-in only |
| 10 | Written, not run. `.github/workflows/checks.yml` runs the tests and the lint on Windows PowerShell 5.1 and on PowerShell 7 on Windows, Ubuntu 24.04 and macOS 15, and a second job builds the download, checks its SHA-256, unpacks it, starts it and runs lockdown-audit and scan-system on Ubuntu and macOS. The one action (GitHub's checkout) is pinned by its commit, checked against the action's own tag list; the workflow may only read the code and uses no secret. The second job was rehearsed step by step in the Ubuntu container and passes there. Nothing is pushed, so GitHub has not run any of it: the macOS runs in particular may show faults nobody has seen yet |
| 11 | Done as far as it can be before a push: `docs/reference/supported-systems.md` (what differs per system, and how far each is proven), the install and uninstall pages per system, the Admin checks choice in the setup pages. Version 0.3.0. The pages say macOS is untested until GitHub's checks have run there |

## Test results so far

| Where | Result |
|---|---|
| Windows, Windows PowerShell 5.1 | 3632 passed, 0 failed, 17 skipped (Unix-only tests), lint 0 issues |
| Windows, PowerShell 7 | 3635 passed, 0 failed, 14 skipped (Unix-only tests), lint 0 issues |
| Linux (Ubuntu 24.04 in a container, PowerShell 7.5) | 2969 passed, 0 failed, 290 skipped; every test file loads; the 15 test files of the Windows desktop app are not run there; lint 0 issues |
| macOS | Not run. GitHub's checks are set up to run it on each push; nothing is pushed yet |

Zero failures on Linux does not mean everything is proven. The 290 skipped tests are tests of
Windows-only code (the event log, Task Scheduler, the registry, Authenticode signatures, DPAPI,
Windows Sandbox). What has and has not been run for real on each system is in
`docs/reference/supported-systems.md`.

Until 2026-12-19 the lint step of `tools\Invoke-Checks.ps1` stopped with an error on every
folder and still printed "0 issue(s)", so the earlier "lint clean" lines on this page were not
true. It is fixed: the lint now runs (it found 4 issues, all in test helpers, now fixed), and
a lint that cannot run is printed as "DID NOT RUN" and fails the checks.

## What Linux and macOS get today

A part HaltLaunch cannot look at on a system is never passed quietly. It is listed as
NOT CHECKED, by name, so the verdict there is INCOMPLETE at best.

| Part | Linux and macOS today |
|---|---|
| Ports this computer listens on (Ollama, baseline, post-run-check) | Works, read through .NET. The program that owns a port is not named there |
| Ollama exposure (lockdown-audit) | Works |
| Device discovery, UPnP and SSDP (lockdown-audit) | Works: checks whether anything listens on UDP port 1900 from the network |
| MCP settings, VS Code Workspace Trust, browser profiles | Work: each program's settings are looked for where that system keeps them |
| Other package managers (lockdown-audit) | Works. Linux looks for Homebrew, Nix and pipx; expected and not flagged: the system's own package manager, Snap, Flatpak, npm, pip. macOS looks for Homebrew, MacPorts, Nix and pipx; expected: the App Store, npm, pip |
| Where a file was downloaded from (check-installer) | Works; NOT CHECKED when the system's tool for it is missing |
| Secrets (VirusTotal key, mail password, Socket key) | Work on Linux with an unlocked keyring and the program `secret-tool`; without them: refused, with "Nothing was saved" and what to install or do. Nothing is ever written unprotected. macOS (Keychain): tested with stand-in answers only |
| Overrides and sandbox mode | Work wherever secrets work, and are refused wherever they are refused: they use the same protected store |
| Disk encryption, firewall, built-in malware protection, remote access (lockdown-audit, decision 2) | New on all three systems. Windows: run for real. Linux: run for real on Ubuntu 24.04 in a container, where the disk and the firewall are honestly NOT CHECKED (a container has neither to ask); the real answers there are tested with stand-ins. macOS: stand-in answers only |
| Whether the system log is kept, and what is recorded (lockdown-audit) | Works on Linux, run for real on Ubuntu 24.04: is the journal kept across restarts, how much may it keep, and is the audit record (auditd) running. A caution when the journal is off, lost at every restart, or limited to under 128 MB. macOS: NOT CHECKED, by name (there is no setting a normal account can read) |
| Programs in your own folders that nothing vouches for (lockdown-audit) | Works on Linux, run for real: `~/.local/bin`, `~/bin` and `~/Applications`. Known: programs from the package manager, and commands that pip, pipx or npm put there. macOS: the same, with the code signature and `.app` folders; stand-in answers only |
| The system's own logs (post-run-check) | Linux: the journal for the time window (new accounts, group and password changes, sign-ins from another device, failed sign-ins, use of sudo by program name only) and the package manager's record of installs. Tested with made-up log lines; the test container keeps no journal, so a real journal has not been read. A normal account is often shown only its own part of the journal: that is a caution, never green. No journal at all: NOT CHECKED. macOS: the unified log for the same things except new accounts; stand-in answers only |
| Services, scheduled jobs, startup items, accounts, administrators (baseline, post-run-check) | Works on Linux, run for real on Ubuntu 24.04: systemd units and timers, init scripts, cron tables and folders, desktop autostart files, the shell's start-up files (by fingerprint), `/etc/passwd`, and the sudo, wheel and admin groups plus every account with user id 0. On macOS the same lists come from launchd files, cron, and the directory service; that code is tested with stand-in answers only. Not seen without an administrator: other accounts' cron tables, rules written into the sudo settings, and macOS login items |
| What starts by itself, and programs on disk (scan-system) | Works on Linux, run for real on Ubuntu 24.04. Where Windows asks "is it signed?", Linux asks "did the system's package manager (dpkg, rpm or pacman) install this file?". That says where a file came from; it does not prove the file is still what the package shipped. Listed: anything that runs from a temporary, download or home folder, anything that downloads and runs, and programs the package manager does not know. Programs from outside the package manager are looked up on VirusTotal by hash, with the same limits as on Windows. Without any of the three package managers every program counts as "could not tell". macOS uses the code signature (`codesign`); tested with stand-in answers only |
| Who made a downloaded file (check-installer) | Linux, run for real: a loose download carries no maker's signature the system checks, so it is a caution ("Nothing proves who made this file"), the same as an unsigned file on Windows. An `.rpm` is checked with rpm's own signature check. macOS: `codesign` for programs and disk images, `pkgutil` for installer packages; stand-in answers only. Notarization is not looked at |
| The antivirus named in advice | "your antivirus": only Windows keeps a list of registered products |
| HaltLaunch's own background tasks (the watcher, the weekly review) | Linux: `setup/Register-HaltLaunchUserTasks.ps1` writes units for your own systemd and switches them on; no administrator. The unit files pass systemd's own checker and the watcher starts on Ubuntu 24.04, but the test container has no running systemd, so switching them on has only been tested with stand-in answers. Without systemd: "not available here", no cron fallback. macOS: launchd agents, tested with stand-in answers only. The weekly admin audit is not part of this (phase 5) |
| Setup scripts, launcher, console menu | Built and run for real on Ubuntu 24.04 (phases 6 to 8). macOS: stand-ins only |
| Uninstall | Built and run for real on Ubuntu 24.04 (phase 9). macOS: stand-ins only |

## How the Linux tests run

`tools\Invoke-LinuxChecks.ps1` builds a small test image from `tools\linux-test\Dockerfile`
(Microsoft's .NET SDK image, which includes PowerShell 7, pinned by digest, plus Pester and
PSScriptAnalyzer pinned by version) and runs the same checks inside it: as a normal user, with
no network, on a copy of the project.
