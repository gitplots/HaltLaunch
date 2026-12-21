# Python and model scans

This add-on lets HaltLaunch look Python packages up against known vulnerabilities, and scan AI model
files for hidden code.

## What it lets you do

- `check-pip <name>`: check a PyPI package before you install it, including known vulnerabilities
  in it and in what it depends on.
- `check-model <file or folder>`: scan a downloaded AI model for [pickle files](../glossary.md),
  which can carry hidden code.
- `scan-repo`: look up the Python packages in a project's requirements files.

Without it, those checks do the parts that read files, leave the rest out, and say so first. The
result is a [basic check](../glossary.md).

## What it installs, and from where

- pip-audit and ModelScan, from pip (pypi.org), into a private virtual environment at
  `%LOCALAPPDATA%\HaltLaunch\venv`. The versions are the ones pinned in
  `HaltLaunch\Data\prerequisites.json`. Each version is checked against a 48-hour cooldown before it is installed.

What you give up: one folder of files in HaltLaunch's own data folder. Nothing is installed into your
own Python, and no setting of it changes.

## What you need first

- Python. HaltLaunch never installs it. Get it from https://www.python.org/downloads/windows/.
  Without it, the setup says "Python is not on this PC, so pip-audit and ModelScan were not
  installed" and stops.
- No administrator window and no account.

## Set it up

In the app, choose Set up and press Set up on the "Python and model scans" card. A PowerShell
window opens, says what it will do and asks. Type `y` to agree.

Or type the line yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Install-Prerequisites.ps1 -Only PythonTools
```

Add `-WhatIf` first to see the plan without changing anything.

Not proven live: the install has been run only with stand-ins in tests, not on a fresh PC.

### On Linux and macOS

The same step with `pwsh -NoProfile -File ./setup/Install-Prerequisites.ps1 -Only PythonTools`. It
needs `python3`. On Debian and Ubuntu the part of Python that makes a private folder is a package
of its own (`sudo apt-get install python3-venv`); the script says so when it is missing. This
part is tested with stand-ins only; it has not been run for real there.

## Check it worked

- The Set up screen shows "Python and model scans" as Ready.
- Or `.\setup\Start-HaltLaunchSetup.ps1 -Status` reads `Python and model scans   found`.
- Run `check-pip requests`. The result no longer lists this add-on among the checks it left out.

### Repair it

If Python and model scans shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Python and model scans and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
It shows what is installed next to the pinned version of each tool and asks before it installs again.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Install-Prerequisites.ps1 -Only PythonTools -Remove
```

It lists what it will remove and asks (the default is No). On a yes it deletes the folder
`%LOCALAPPDATA%\HaltLaunch\venv`, only when it is exactly that folder and holds a `pyvenv.cfg`. Nothing
else is deleted.

Not proven live: the remove switch has been run only with stand-ins in tests.
