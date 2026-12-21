# Setup scripts

Run in a normal (not admin) PowerShell window, from the project folder:

```powershell
.\setup\Install-Prerequisites.ps1 -WhatIf      # show the plan, change nothing
.\setup\Install-Prerequisites.ps1              # install, asking before each item
.\setup\Install-Prerequisites.ps1 -SetupShell  # switch Safe Chain on in PowerShell + Git Bash
```

What it installs (pinned in `HaltLaunch\Data\prerequisites.json`):

| Tool | Version | From | Where |
|---|---|---|---|
| Aikido Safe Chain | 1.5.31 | npm, `--ignore-scripts` | `%APPDATA%\npm` |
| OSV-Scanner | 2.7.1 | winget (Google's GitHub release) | user scope |
| ModelScan | 0.8.8 | pip | `%LOCALAPPDATA%\HaltLaunch\venv` |
| pip-audit | 2.10.1 | pip | `%LOCALAPPDATA%\HaltLaunch\venv` |

Each npm/PyPI version is checked against a 48-hour cooldown before it is installed.

The optional ClamAV add-on has its own script (normal window; see
[Antivirus scan (ClamAV)](../addons/clamav.md)):

```powershell
.\setup\Install-ClamAv.ps1 -WhatIf             # show the plan, change nothing
.\setup\Install-ClamAv.ps1                     # download, unpack, get definitions; asks before each step
.\setup\Install-ClamAv.ps1 -UpdateDefinitions  # fetch new virus definitions with ClamAV's own updater (it starts at most once a day)
.\setup\Install-ClamAv.ps1 -Remove             # delete HaltLaunch's ClamAV folder
```

Three more optional add-ons each have a script of their own (normal window). Each downloads one
pinned program from its maker's GitHub releases, checks it against the SHA-256 recorded in
`HaltLaunch\Data\prerequisites.json` and unpacks it into your HaltLaunch data folder
(`tools`). Nothing is installed for the whole PC. See [Malware patterns](../addons/malware-patterns.md),
[What a program can do](../addons/program-abilities.md) and
[Container image scan](../addons/image-scan.md):

```powershell
.\setup\Install-YaraX.ps1 -WhatIf        # show the plan, change nothing
.\setup\Install-YaraX.ps1                # YARA-X and the YARA Forge core rule file; asks before each
.\setup\Install-YaraX.ps1 -UpdateRules   # look for a newer rule file (at most once a day)
.\setup\Install-YaraX.ps1 -Remove        # delete YARA-X and the rule file
.\setup\Install-Capa.ps1                 # capa; -WhatIf and -Remove as above
.\setup\Install-Grype.ps1                # Grype and its vulnerability database; asks before each
.\setup\Install-Grype.ps1 -UpdateDatabase  # have Grype fetch its database again (at most once a day)
.\setup\Install-Grype.ps1 -Remove        # delete Grype and its database
```

| Tool | Version | From | Where |
|---|---|---|---|
| ClamAV | 1.5.5 | winget download (Cisco Talos' GitHub release), unpacked, not installed | `%LOCALAPPDATA%\HaltLaunch\clamav` |

`-SetupShell` runs `safe-chain setup`, which adds one line to your PowerShell profile and one
to `~\.bashrc` (Git Bash). After that, `npm`, `npx`, `pnpm`, `yarn`, `pip`, `pip3`, `uv` and
`python -m pip` typed in a new window go through Safe Chain. Undo with `safe-chain teardown`.

Secrets (normal window). You type each one at a hidden prompt; they are encrypted with
Windows DPAPI for your account only, under `%LOCALAPPDATA%\HaltLaunch\secrets`. Never pass
a secret as a parameter or paste one into a chat.

On Linux and macOS HaltLaunch keeps one random key of its own in the system's password store
(the keyring on Linux, through the program `secret-tool`; the Keychain on macOS) and locks
each secret with it, in its own data folder, readable by your account only. If the password
store is missing or locked, it stops with "Nothing was saved" and says what to do. It never
saves a secret unprotected. The macOS part has not been run on a Mac yet.

```powershell
.\setup\Set-HaltLaunchSecrets.ps1 -Status                          # what is stored; changes nothing
.\setup\Set-HaltLaunchSecrets.ps1                                  # set VirusTotal key, Gmail app password, optional Socket key, alert sender + recipient
.\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword -Remove   # delete one
```

- VirusTotal key (free): sign in at virustotal.com, click your name (top right), API key.
- Gmail alerts use two addresses, asked for separately and saved as plain settings in
  `%LOCALAPPDATA%\HaltLaunch\config.json` (they are not secrets):
  - **AlertSender**: the Gmail account alerts are sent from. Use a separate alert account if
    you have one. The app password belongs to this account.
  - **AlertRecipient**: where alerts are delivered, i.e. your main address. No password for it
    is needed or stored.
- Gmail app password (for the SENDER account): sign in to that account, turn on 2-Step
  Verification at myaccount.google.com/security, then create one named "HaltLaunch" at
  myaccount.google.com/apppasswords. Google shows 16 letters once; type them at the hidden
  prompt. Revoke it on the same page at any time.
- Then send one test email: `Send-HLTestAlert`.

Admin-only, run by you in an admin window when you want Windows Sandbox (needs a restart):

```powershell
.\setup\Enable-Isolation.ps1                 # Windows Sandbox
.\setup\Enable-Isolation.ps1 -IncludeHyperV  # Windows Sandbox + Hyper-V
```

Admin-only, run by you in an admin window when you want the automation. Read the
script first; it lists what it will do and asks before it changes anything:

```powershell
.\setup\Register-HaltLaunchTasks.ps1               # register the watcher, the weekly review and the weekly admin audit
.\setup\Register-HaltLaunchTasks.ps1 -Unregister   # remove all three again, and C:\ProgramData\HaltLaunch

# Linux and macOS (normal user, no administrator): the watcher and the weekly review only
pwsh -NoProfile -File ./setup/Register-HaltLaunchUserTasks.ps1               # your own systemd units or launchd agents
pwsh -NoProfile -File ./setup/Register-HaltLaunchUserTasks.ps1 -Status       # are the files in place; changes nothing
pwsh -NoProfile -File ./setup/Register-HaltLaunchUserTasks.ps1 -Unregister   # switch them off and delete the files

# Linux and macOS (run by you with sudo, when you want the admin checks). Read the script first.
sudo pwsh -NoProfile -File ./setup/Register-HaltLaunchAdminAudit.ps1               # copy the read-only audit and run it once
sudo pwsh -NoProfile -File ./setup/Register-HaltLaunchAdminAudit.ps1 -KeepUpdated  # also run it every Sunday at 09:30
sudo pwsh -NoProfile -File ./setup/Register-HaltLaunchAdminAudit.ps1 -Unregister   # remove the weekly run, the copy and the report
```

The admin audit on Linux and macOS is one small script that only reads: every account's cron
table, and the system log for account tools, `sudo`, `sshd`, `su` and `login` (for `sudo` only the
program that ran, never its arguments). It writes one file, readable by root and your account's
group. With it, `scan-system` also judges other accounts' scheduled jobs and `post-run-check` can
read the whole log. HaltLaunch never runs it for you and never asks for a password. It stops
without changing anything when the PowerShell it would run as root can be changed by a normal
account. The weekly run needs systemd on Linux; there is no fall-back to cron.

If your admin window signs in as a different account than the one you normally use, add
`-UserName '<computer>\<your normal account>'`. See [Automation notes](automation.md) for what the tasks do.

On Linux and macOS the guided setup (`pwsh -NoProfile -File ./setup/Start-HaltLaunchSetup.ps1`) lists
the same add-ons except Virtual machines, which is Windows only. After the add-ons it asks about
the admin checks: Skip (the default), Run once now, or Keep updated. For the last two it prints
the `sudo` line for you to run and then looks for the report; it never runs `sudo` and never asks
for a password.

`setup/Install-HaltLaunchApp.ps1` on Linux and macOS writes the `haltlaunch` command
(`~/.local/bin/haltlaunch`), an entry in your applications menu (macOS: `HaltLaunch.command` in
`~/Applications`) and a small record in HaltLaunch's data folder. From an unpacked download it
first copies HaltLaunch to `~/.local/opt/haltlaunch`; from a git checkout it copies nothing. It
does not change a shell start-up file or your PATH, and a file of the same name that it did not
write is never replaced or removed. `-Uninstall` takes away exactly what it wrote.

## Uninstalling

`.\setup\Uninstall-HaltLaunch.ps1` (normal user) goes through everything the scripts above set up, asks about each part and prints the admin steps for you to run. Add `-WhatIf` to see the plan only. See [Uninstalling HaltLaunch](uninstall.md).
