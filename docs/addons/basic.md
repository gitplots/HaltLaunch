# Basic

Basic is HaltLaunch itself: the app, and the checks that need nothing else. You start it by
double-clicking one file. Nothing changes on your PC until you say yes.

## What it lets you do

- Open the HaltLaunch app from your Desktop or Start menu.
- Check a GitHub project before you download it.
- Check an installer you downloaded, or a project folder.
- Look at the lockdown state of this PC.

Some words on these pages, such as "add-on" and "basic check", are explained in the
[glossary](../glossary.md).

## What it installs, and from where

Nothing from the internet. Basic puts HaltLaunch's own shortcuts in place for your Windows
account only:

- `HaltLaunch` on your Desktop and in your Start menu.
- `HaltLaunch commands` in your Start menu: a PowerShell window with the HaltLaunch commands
  loaded, for typing a command from these pages.
- An entry for HaltLaunch under Settings > Apps > Installed apps.
- Only when you started from the extracted ZIP (not from a git copy of the project): a copy of
  the program folders, the documentation and `README.md` in
  `%LOCALAPPDATA%\Programs\HaltLaunch`.

What you give up: each shortcut starts PowerShell with `-ExecutionPolicy RemoteSigned` for its own
window only. In that window, a script file that is not marked as downloaded can run even if it
is not signed. Your PC's own [execution policy](../glossary.md) setting is not changed. Nothing
runs at sign-in and nothing runs as an administrator.

The checks that need a tool or an account (known-problem lookups, VirusTotal, a safe box) are
[add-ons](../glossary.md). Without them a result is a [basic check](../glossary.md): it says
which checks it left out. One of them, [Known-problem lookups](known-problem-lookups.md), is
offered by the guided setup right after Basic.

## What you need first

- Windows with Windows PowerShell 5.1.
- The ZIP extracted: right-click the ZIP, choose Extract All, and open the new folder. The starter
  file stops with "Extract the ZIP first (right-click, Extract All)" if you run it from inside the
  ZIP.

## Set it up

1. Open the extracted folder and double-click `Start HaltLaunch.cmd`.
2. A window opens. It tells you what HaltLaunch is and that nothing changes without your yes,
   then lists what it finds on this PC ("What is on this PC:", each line `found` or
   `not found`).
3. It asks "Add HaltLaunch to your Desktop and Start menu? (y/N)". Type `y` and press Enter.
   Anything else is No. It then shows what it will write and asks again before writing.
   After you say yes from the extracted ZIP, it says "HaltLaunch is now installed in <folder>. You
   can delete the folder you extracted." and the later steps use that installed copy. When it does
   not install a copy (you run it from a git copy of the project), it says "Keep this folder:
   HaltLaunch runs from it." and you must keep the folder.
4. It offers the add-ons that are not set up, as a numbered list. Press Enter to choose none.
   You can add any of them later.
5. Last, it lists what the add-ons you did not choose leave out, offers to show the settings,
   and offers to open the app ("Open HaltLaunch now? (y/N)").

Here is everything `Start HaltLaunch.cmd` does. You can open it in Notepad first.

```
@echo off
set "HALTLAUNCH_ROOT=%~dp0"
if not exist "%~dp0HaltLaunch\HaltLaunch.psd1" goto missing
set "PSModulePath="
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -Command "foreach ($f in 'HaltLaunch','app','setup','docs') { $p = Join-Path $env:HALTLAUNCH_ROOT $f; if (Test-Path -LiteralPath $p) { Get-ChildItem -LiteralPath $p -Recurse -File | Unblock-File -ErrorAction SilentlyContinue } }"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0setup\Start-HaltLaunchSetup.ps1"
if errorlevel 1 goto failed
exit /b 0

:missing
echo Extract the ZIP first (right-click, Extract All), then double-click this file in the extracted folder.
pause
exit /b 1

:failed
echo HaltLaunch could not start. If this PC is managed by an organisation, its script rules may forbid it.
pause
exit /b 1
```

What each line does, and what it gives up:

| Line | What it does | What it gives up |
|---|---|---|
| `set "HALTLAUNCH_ROOT=%~dp0"` | Remembers the folder the file is in. | Nothing. |
| `if not exist ... goto missing` | Stops with the "Extract the ZIP first" message if HaltLaunch's files are not next to it. | Nothing. |
| `set "PSModulePath="` | Clears the list of module folders for this one window, so Windows PowerShell builds its own list afresh. Without it, a start from a PowerShell 7 window hands down PowerShell 7's folders and Windows PowerShell cannot find its own commands. | In that window only, module folders you added to the list yourself are not used. HaltLaunch does not need them. Nothing on the PC is changed. |
| The first `powershell.exe` line | Takes the "downloaded from the internet" mark off every file in the `HaltLaunch`, `app`, `setup` and `docs` folders next to the file, and nothing else. Windows puts that mark on files from a ZIP, and refuses to run marked PowerShell scripts. | Those files lose the mark, so Windows no longer treats them as downloaded. Problems removing a mark are not shown. |
| The second `powershell.exe` line | Starts the guided setup for this one window with `-ExecutionPolicy RemoteSigned`. | In that window, a script file that is not marked as downloaded can run even if it is not signed. Your PC's own setting is not changed. |
| `:failed` | Says it could not start, which can happen when an organisation's rules forbid scripts. | Nothing. |

It installs nothing by itself. A script file that is still marked as downloaded is still refused.
You can also read the guided setup before running it: `setup\Start-HaltLaunchSetup.ps1`.

`Open HaltLaunch.cmd`, next to it, opens the app and nothing else; see
[the desktop app](../reference/desktop-app.md#open-it).

If you ever run the guided setup again, it only offers what is missing. Run
`setup\Start-HaltLaunchSetup.ps1 -Status` to only list what is found and what is not.
Open the "HaltLaunch commands" window from the Start menu to type it:

```
.\setup\Start-HaltLaunchSetup.ps1 -Status
```

Not proven live: the first start on a fresh PC (a PC that has never run HaltLaunch) has only been
tested by reading and with test stand-ins. Nobody has yet double-clicked `Start HaltLaunch.cmd` from
a downloaded ZIP on a fresh PC. A managed PC whose Group Policy overrides the policy flag is not
tested either.

## Check it worked

- You see "HaltLaunch" in the Start menu, and a `HaltLaunch` shortcut on your Desktop.
- The guided setup's list shows `Basic (the app shortcuts)   found`.
- Settings > Apps > Installed apps lists HaltLaunch.
- Double-click the Desktop shortcut. The window opens on the Dashboard. With no reports yet it
  shows three buttons under "Start here": "Check a project before I download it", "Check
  something I downloaded" and "Check this PC".

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

To take the shortcuts and the Installed apps entry away, run the line below in the "HaltLaunch
commands" window. It lists what it will remove and asks first.

```
.\setup\Install-HaltLaunchApp.ps1 -Uninstall
```

It removes the three shortcuts and the Installed apps entry, and, only when HaltLaunch was
installed from the ZIP, the copied folders and files in `%LOCALAPPDATA%\Programs\HaltLaunch`.
It never touches the folder you extracted, your reports in `Documents\SecurityReviews`, or
HaltLaunch's own data in `%LOCALAPPDATA%\HaltLaunch`.

You can also run `setup\Start-HaltLaunchSetup.ps1 -Remove basic`, which runs the same step after
a yes.

Not proven live: `-Uninstall` has been run only in tests, against a temporary folder and a
test registry key.
