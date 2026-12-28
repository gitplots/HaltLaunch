# Supported systems

HaltLaunch has the same commands, the same verdicts and the same order of steps on Windows,
Linux and macOS. This page says what is different on each, and how far each has been proven.
It claims only what has really been run.

## What runs where

| Part | Windows 10 and 11 | Linux | macOS |
|---|---|---|---|
| PowerShell | Windows PowerShell 5.1 and PowerShell 7 | PowerShell 7 | PowerShell 7 |
| How you use it | The desktop app (a window), or the commands | A menu in the terminal (`haltlaunch`), or the commands | The same menu, or the commands |
| check-repo, scan-repo, check-pip, check-model, audit-extensions, audit-mcp | Yes | Yes | Yes |
| check-installer: who made the file | The file's signature | A loose download carries no signature the system checks, so it is a caution; an `.rpm` is checked with rpm's own signature check | The file's signature (`codesign`, and `pkgutil` for installer packages). Whether Apple has notarized it is not looked at |
| scan-system, baseline, post-run-check | Services, scheduled tasks, startup items, accounts, the event log | systemd units and timers, cron, startup files, accounts, the journal | launchd, cron, startup files, accounts, the system log |
| lockdown-audit | Yes | Yes | Yes |
| run-isolated | Docker or Windows Sandbox | Docker | Docker |
| Add-ons Malware patterns (YARA-X), What a program can do (capa), Container image scan (Grype) | Yes; capa and Grype not on Windows on ARM | Yes | Yes |
| Virtual machines (Hyper-V) | Yes | Not there: part of Windows | Not there: part of Windows |
| Where secrets are kept | Locked for your Windows account (DPAPI) | Locked with a key in your keyring (`secret-tool`) | Locked with a key in your Keychain |
| Background watching | Scheduled tasks, set up in an administrator window | Your own systemd units, no administrator | Your own launchd agents, no administrator |
| Checks that need administrator rights | A weekly task that runs as the system | One read-only script you start yourself with `sudo`, once or every week | The same as Linux |
| Getting it | The ZIP, or `install.ps1` | The `.tar.gz`, or `install.sh` | The same as Linux |
| Removing it | The guided uninstaller | The guided uninstaller | The guided uninstaller |

A part HaltLaunch cannot look at on a system is never passed quietly. It is listed as NOT
CHECKED, by name, and the verdict is then INCOMPLETE at best, never GO.

## Limits to know about

- Linux without a keyring you can unlock (a computer with no desktop session): HaltLaunch cannot
  keep a secret, says so and stores nothing. There is no plain-text fallback.
- Linux without systemd for your account: background watching says "not available here". There
  is no cron fallback.
- Linux and macOS without the admin audit: the scheduled jobs of other accounts and the whole
  system log are named as not checked. HaltLaunch never asks for your password; you start that
  one script yourself with `sudo` if you want those parts.
- HaltLaunch never runs as root and never runs `sudo`.

## How far each system is proven

| System | What has really been run |
|---|---|
| Windows | Every test and the lint, in Windows PowerShell 5.1 and in PowerShell 7, and real use on Windows 11, including the Malware patterns, What a program can do and Container image scan add-ons with the real programs and Docker Desktop |
| Linux | Every test and the lint in PowerShell 7 on Ubuntu 24.04 (in a container), and real runs there of: the checks, the guided setup, the menu, the launcher, the web install against a local copy of a release, the OSV-Scanner, ClamAV, Malware patterns, What a program can do and Container image scan add-ons (the last with a stand-in for Docker's hand-over of the image), the secret store with GNOME Keyring, the admin audit as root, and the guided uninstaller |
| macOS | Tested on GitHub's machines only, and not on every push. The project's checks ask GitHub for a macOS 15 machine (Intel) for every test, the lint and a first start from the download, but since 27 December 2026 GitHub has often had no macOS machine free and cancels those two jobs before they start. The last run in which everything passed on macOS was on 21 December 2026, for version 0.4.0, on macOS 15 (Apple silicon). On 28 December 2026 the first start passed on macOS 15 (Intel), and the tests ran with one failure, in a test that allowed too little time on a slow machine; that test is changed, and the change has not yet run on macOS. Tests that would change a Mac, such as switching on the background tasks, are left out there. No person has used HaltLaunch on a Mac yet, so nothing is proven by real use |

Not proven anywhere yet, and said here so nobody assumes otherwise:

- Linux other than Ubuntu 24.04.
- The weekly timers under a running systemd, and a real journal with months of history (the
  test container has neither).
- The Package protection and Python add-ons on Linux (their installs are tested with stand-ins).
- The Malware patterns, What a program can do and Container image scan add-ons on a Mac
  (tested with stand-ins there).
- `install.sh` and `install.ps1` against a real GitHub release.
