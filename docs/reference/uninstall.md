# Uninstalling HaltLaunch

One script goes through everything HaltLaunch put on your PC, one part at a time, and removes
only what you say yes to:

```
.\setup\Uninstall-HaltLaunch.ps1
```

Run it in the "HaltLaunch commands" window (Start menu), as your normal user. It refuses to run
in an administrator window. Windows starts the same script when you choose HaltLaunch under
Settings > Apps > Installed apps and press Uninstall.

To see the plan first, add `-WhatIf`. It lists every part, asks nothing and changes nothing:

```
.\setup\Uninstall-HaltLaunch.ps1 -WhatIf
```

## What it asks, in this order

For each part it lists what would be removed, says what you give up, and asks `(y/N)`. Only `y`
or `yes` is a yes. Enter, anything else, or closing the window is No.

| Part | What it is | What happens on a yes |
|---|---|---|
| a | The app: the three shortcuts and the entry under Installed apps. When the app was copied from the ZIP, also the copied folder in `%LOCALAPPDATA%\Programs\HaltLaunch` | It runs `Install-HaltLaunchApp.ps1 -Uninstall`. This is done last, because the copied folder holds the scripts. Close HaltLaunch first: if a file in the copied folder is still open in another program, that script names the file, removes nothing and stops, and you run the uninstaller again |
| b | The scheduled tasks and `C:\ProgramData\HaltLaunch` | Nothing is run. This needs an administrator window, so the exact command is printed for you |
| c | Stored secrets. It lists which ones exist, by name only. Default: keep | It runs `Set-HaltLaunchSecrets.ps1 -Remove`, which asks about each secret again |
| d | Saved settings and data in `%LOCALAPPDATA%\HaltLaunch`. Default: keep | That folder is emptied. Secrets you chose to keep stay |
| e | Add-on tools: Safe Chain, OSV-Scanner, the Python tools, ClamAV, YARA-X, capa, Grype | It hands off to `Install-Prerequisites.ps1 -Remove`, `Install-ClamAv.ps1 -Remove` and, for each downloaded program that is there, `Install-YaraX.ps1 -Remove`, `Install-Capa.ps1 -Remove` and `Install-Grype.ps1 -Remove`, which ask about each item |
| f | The isolation changes (Windows Sandbox, Hyper-V) and virtual-machine access | Nothing is run. Both need an administrator window, so the exact commands are printed for you |

The uninstaller uses the removal switches the other setup scripts already have. A key you
stored stays valid at its service (VirusTotal, your mail provider): delete it there too if you
no longer want it.

## The admin steps

Parts b and f change things for the whole PC, so HaltLaunch never does them for you. Open
PowerShell as administrator (Start, type PowerShell, right-click, Run as administrator) and
paste each line the uninstaller printed. The lines are:

```
.\setup\Register-HaltLaunchTasks.ps1 -Unregister
.\setup\Enable-Isolation.ps1 -Remove
.\setup\Enable-VMAccess.ps1 -Remove
```

The uninstaller prints them with the full path, so they work from any folder. When the app
was copied from the ZIP, run them before you say yes to removing the app: the uninstaller
asks whether you have, and keeps the app if you have not.

## On Linux and macOS

Run it as your normal user: `pwsh -NoProfile -File ./setup/Uninstall-HaltLaunch.ps1` (add
`-WhatIf` to see the plan only). The parts are the same, with these differences:

- a. The menu entry and the `haltlaunch` command, and the copied folder in `~/.local/opt/haltlaunch`
  when HaltLaunch was copied there. A file of the same name that HaltLaunch did not write is left
  alone. If your terminal is standing in the copied folder, the emptied folder itself is left and
  the uninstaller says so.
- b. Your own background tasks (the Downloads watcher and the weekly review) are switched off and
  removed here after a yes; they need no administrator. The admin audit needs administrator
  rights, so its line is printed for you to run: `sudo pwsh -NoProfile -File
  './setup/Register-HaltLaunchAdminAudit.ps1' -Unregister`. The uninstaller never runs `sudo`
  and never asks for a password.
- c and d. HaltLaunch keeps one key of its own in your password store (service `haltlaunch`). It
  is offered for removal only when the secrets and the saved data it locks are being removed
  too, and it stays if any of them turns out to be still there. Without that key they could
  never be read again.
- f. Not there: Windows Sandbox and Hyper-V are parts of Windows.

Run for real on Ubuntu 24.04. Not run on a Mac yet.

## What it never touches

- The project folder, or the folder you unpacked the ZIP into.
- Your reports in `Documents\SecurityReviews`.

Delete those yourself if you want them gone.

## The summary

It ends with three lists: what was removed, what was kept, and what still needs an admin
step. If one of the other scripts stops with an error, the uninstaller says so, counts that
part as kept and goes on with the next one.

Not proven live: the uninstaller has been run on the PC it was built on only as a dry run
(`-WhatIf`) and in tests against temporary folders.
