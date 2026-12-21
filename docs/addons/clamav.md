# Antivirus scan (ClamAV)

This [add-on](../glossary.md) lets HaltLaunch have ClamAV, a free antivirus scanner, look at a file or a project
folder you check. HaltLaunch works with ClamAV; it does not include it. You set ClamAV up
yourself, through this add-on, and nothing of ClamAV is in the HaltLaunch download.

## What it lets you do

Run `check-installer` on a file, or `scan-repo` on a project folder, and have ClamAV scan it on
your PC. No account is needed and nothing leaves the PC.

- ClamAV flags something: a red finding, and the result is STOP. One antivirus can be wrong, so
  this finding can be [overridden](../reference/overrides.md).
- ClamAV flags nothing: information only. It never makes a result better, and it is not proof of
  safe: brand-new malware is often not known yet.
- The scan failed, ClamAV has no virus definitions, or they are more than 7 days old: the result
  says NOT CHECKED and why.
- Your ClamAV is older than the releases ClamAV still supports: a caution. For a ClamAV that
  old, signature updates may be blocked, so update ClamAV.

Who is asked is one setting, `AntivirusScan` (see [Settings](../reference/settings.md)):

- `ClamAV`: this add-on. It also scans a whole project folder for `scan-repo`.
- `Installed` (the default): the antivirus already on your PC is asked about a file. For a
  folder it prints the steps to scan by hand.
- `None`: nobody is asked, and the result says so.

When the setting is `ClamAV` and ClamAV is not installed, the result says the ClamAV scan was left
out, names this add-on and gives the download page. HaltLaunch looks for ClamAV in its own folder
for it, in the folder ClamAV's own installer uses (`C:\Program Files\ClamAV`) and on PATH.

HaltLaunch runs ClamAV's scanner as a separate program, as you, never as administrator. ClamAV
is licensed separately from HaltLaunch, under the GNU General Public License version 2 (GPLv2);
HaltLaunch does not contain or change any of it.

ClamAV is the same on Windows, Mac and Linux. On Windows it usually knows less malware than the
antivirus that is already switched on, and a scan takes a few seconds because it loads its
definitions each time. It is a second opinion, not a replacement for your antivirus.

## What it installs, and from where

- ClamAV, by Cisco Talos. winget downloads the version pinned in
  `HaltLaunch\Data\prerequisites.json` from ClamAV's own releases on GitHub and checks its
  fingerprint. About 225 MB. It is unpacked into your HaltLaunch data folder
  (`%LOCALAPPDATA%\HaltLaunch\clamav\bin`). It is not installed for the whole PC and is not
  listed under Windows' installed apps.
- ClamAV's virus definitions, fetched by ClamAV's own updater (freshclam) from
  `database.clamav.net` into `%LOCALAPPDATA%\HaltLaunch\clamav\database`. About 110 MB.
  HaltLaunch never downloads a definition file itself, and it starts the updater at most once a
  day: ClamAV's server blocks a PC that asks too often. If the server refuses (error 403 or
  429), the script says so and does not try again.

Only the official sources are used: <https://www.clamav.net/downloads> and ClamAV's releases at
<https://github.com/Cisco-Talos/clamav/releases>. If you install ClamAV yourself, get it from one
of those two.

What you give up: about 335 MB of disk space, and your PC asks ClamAV's server for new
definitions when you update them. Your own antivirus may flag the definition files, because
they hold the patterns of known malware (see [Known gaps](../reference/known-gaps.md)).
HaltLaunch never adds an antivirus exclusion.

Other versions, and ClamAV for Mac and Linux: <https://www.clamav.net/downloads>. If you install
ClamAV yourself with its own Windows installer (`C:\Program Files\ClamAV`), HaltLaunch uses that
copy and downloads only the definitions.

## What you need first

- winget (the App Installer), unless you installed ClamAV yourself. It comes with Windows 10
  and 11.
- An internet connection for the download and for new definitions.
- No administrator window and no account.

## Set it up

The easiest way: open the HaltLaunch app, choose Set up on the left, and press Set up on the
Antivirus scan (ClamAV) card. A PowerShell window opens, says what it will download and asks
before each step. Type `y` to agree. Anything else is No.

Or type the line yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Install-ClamAv.ps1
```

Add `-WhatIf` first to see the plan without changing anything. It asks three times: download and
unpack ClamAV, download the definitions, and use ClamAV for the antivirus scan.

New malware is added to the definitions every day, and ClamAV itself gets fixes. Keep both
updated. Update the definitions about once a week (the updater starts at most once a day):

```
.\setup\Install-ClamAv.ps1 -UpdateDefinitions
```

A result says NOT CHECKED when the definitions are more than 7 days old. To update ClamAV
itself, remove this add-on and set it up again after a new HaltLaunch names a newer version, or
install the current ClamAV yourself from the download page.

Not proven live: on a PC with an ARM processor, on a PC without winget, and with a ClamAV you
installed yourself. HaltLaunch on Mac and Linux does not exist yet.

### On Linux and macOS

ClamAV itself comes from your system's package manager, with a command you run yourself
(`sudo apt-get install clamav clamav-freshclam`, `sudo dnf install clamav clamav-update`,
`sudo pacman -S clamav` or `brew install clamav`). The setup script prints the line for your
system and changes nothing until ClamAV is there. Then run it again:

```
pwsh -NoProfile -File ./setup/Install-ClamAv.ps1
```

It has ClamAV's own updater fetch the definitions into HaltLaunch's data folder (not the
system's), and asks whether to use ClamAV for the antivirus scan. The version is the one your
package manager gives; HaltLaunch says so when it is older than the oldest release that still
gets definitions. Run for real on Ubuntu 24.04; not run on a Mac yet.

## Check it worked

- The Set up screen shows Antivirus scan (ClamAV) as Ready.
- Run `check-installer` on any program file. The result has a line that starts "ClamAV scan:".

### Repair it

If Antivirus scan (ClamAV) shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Antivirus scan (ClamAV) and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
If the definitions are damaged, delete the `database` folder named above and run the setup again.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Install-ClamAv.ps1 -Remove
```

It names the folder it will delete, then asks (the default answer is No). On a yes it deletes
`%LOCALAPPDATA%\HaltLaunch\clamav` (the program and the definitions) and sets `AntivirusScan`
back to `Installed`. A ClamAV you installed yourself is not touched. Or press Remove on the card
in the Set up screen.

Not proven live: the remove switch has been run only as a dry run.
