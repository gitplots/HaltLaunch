# Known-problem lookups

This add-on lets HaltLaunch look the packages in a project folder up against the public list of
known vulnerabilities. It is part of Basic, so the guided setup offers it right after the app.

## What it lets you do

Run `scan-repo` (the app's "Scan a cloned repo folder" task) on a project folder you downloaded, and
have the packages in its lockfiles looked up for known vulnerabilities. A
[lockfile](../glossary.md) is the file that lists the exact versions a project uses.

Without it, `scan-repo` still reads the folder's files for things that would run code, but it
cannot look the packages up. The result is then a [basic check](../glossary.md) and says so
before it runs.

## What it installs, and from where

- OSV-Scanner, from winget (Google's release on GitHub), for your account only.
- The version pinned in `HaltLaunch\Data\prerequisites.json`. HaltLaunch installs only that
  version, and lists it before it asks.

What you give up: one program is installed for your account. When you check a project, the
package names and versions (never your files) are sent to the public OSV database. Nothing
is sent until you run a check.

## What you need first

- winget (the App Installer). If it is missing, the setup says "winget (App Installer) is not on
  this PC, so OSV-Scanner was not installed" and installs nothing. HaltLaunch still works: a
  project check is then a basic check. App Installer comes from the Microsoft Store.
- No administrator window and no account.

## Set it up

The easiest way: open the HaltLaunch app, choose Set up on the left, and press Set up on the
Known-problem lookups card. A PowerShell window opens, says what it will install and asks.
Type `y` to agree. Anything else is No.

Or double-click `Start HaltLaunch.cmd` again. It offers this step if it is missing.

Or type the line yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Install-Prerequisites.ps1 -Only OsvScanner
```

Add `-WhatIf` first to see the plan without changing anything. The script prints a table (Item,
Pinned, Installed, State, Source), asks before it installs, and winget does the install.

Not proven live: the real install through winget has been run only with stand-ins in tests, not on a
fresh PC.

### On Linux and macOS

There is no winget, so the same pinned OSV-Scanner comes from its maker's GitHub release
(`github.com/google/osv-scanner`). The setup shows the address and the SHA-256 fingerprint it
expects, asks, downloads the one file into HaltLaunch's data folder, and puts it in place only
when the fingerprint matches. A file that does not match is deleted and nothing is installed.
The fingerprints are recorded in `HaltLaunch/Data/prerequisites.json`, for Intel and ARM.

```
pwsh -NoProfile -File ./setup/Install-Prerequisites.ps1 -Only OsvScanner
```

Run for real on Ubuntu 24.04; not run on a Mac yet.

## Check it worked

- The Set up screen shows Known-problem lookups as Ready.
- Or run `.\setup\Start-HaltLaunchSetup.ps1 -Status`: the line reads `Known-problem lookups   found`.
- Run `scan-repo` on a project folder. The result no longer lists Known-problem lookups among the
  checks it left out.

### Repair it

If Known-problem lookups shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Known-problem lookups and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
It shows what is installed next to the pinned version and asks before it installs again.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Install-Prerequisites.ps1 -Only OsvScanner -Remove
```

It lists what it will remove, then asks (the default answer is No). On a yes it runs
`winget uninstall` for OSV-Scanner only, and records the add-on as turned off. Or press Remove on
the card in the Set up screen.

Afterwards a project check is a basic check again.

Not proven live: the remove switch has been run only with stand-ins in tests.
