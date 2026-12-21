# Container image scan

This [add-on](../glossary.md) lets HaltLaunch have Grype, a free vulnerability scanner made by
Anchore, look at a container image before `run-isolated` runs anything in it. HaltLaunch works
with Grype; it does not include it. You set Grype up yourself, through this add-on, and nothing
of Grype or its database is in the HaltLaunch download.

## What it lets you do

Run `run-isolated` on a folder. Before the container starts, Grype looks through the programs
inside the container image for known vulnerabilities. The image is the ready-made system the
container runs in; a weakness in it is in the image's own programs, not in the code you want
to run.

- A weakness that is known to be used in attacks: a red finding. HaltLaunch then asks before it
  runs anything in that image, and the answer is No unless you say yes. Grype marks these
  itself, from the known-exploited list in its own database; HaltLaunch downloads no list of
  its own.
- Vulnerabilities rated Critical or High that already have a fix: information only, with the
  first ten listed and the version that fixes each. They do not change the result. Even a
  day-old official image has some, the code runs sealed off, and a caution that never goes
  away would stop meaning anything.
- Everything else Grype finds is counted in one information line. A base image nearly always
  has some that have no fix yet, so these do not change the result either.
- Grype has no database, its database is older than the limit, the scan failed or did not
  finish, or Grype has gone missing since you set it up: the result says NOT CHECKED and why.
  Not found is never proof of safe.

The limit is the `ImageScanDatabaseMaxAgeDays` setting: 5 days, which is also Grype's own limit
(see [Settings](../reference/settings.md)).

How it works: HaltLaunch has Docker write a copy of the exact image it is about to run to a
temporary file, hands Grype that file and nothing else, and deletes the file afterwards. Grype
never talks to Docker and is never told anything about your folder. It runs as a separate
program, as you, never as administrator. Its own check for a newer Grype is switched off.

Without this add-on, `run-isolated` works as before and says under the result that the image
was not scanned. With Windows Sandbox (`-Sandbox`) there is no container image, so there is
nothing to scan.

Grype is licensed separately from HaltLaunch, under the Apache License, Version 2. HaltLaunch
does not contain or change any of it. Grype is made by Anchore, Inc.

## What it installs, and from where

- Grype, the version pinned in `HaltLaunch\Data\prerequisites.json`, from Grype's own releases
  at <https://github.com/anchore/grype/releases>. About 30 MB. The download is checked against
  the SHA-256 fingerprint recorded in that file, and a file that does not match is deleted and
  nothing is installed. It is unpacked into your HaltLaunch data folder (`tools\grype`). It is
  not installed for the whole computer.
- Grype's vulnerability database, fetched by Grype's own updater from `grype.anchore.io` into
  `tools\grype-db` in the same folder. A download of about 245 MB that takes about 4.3 GB of
  disk space. HaltLaunch never downloads a database file itself. It starts the updater when you
  set the add-on up, and after that at most once a day, when you run something in a container.

What you give up: that disk space, and your computer asks Grype's server for a newer database
at most once a day. Nothing about your images or files is sent. Each scan writes a copy of the
image to a temporary file (as big as the image) and deletes it afterwards. Your own antivirus
may look at the downloaded program; HaltLaunch never adds an antivirus exclusion.

## What you need first

- Docker, the same one the [Safe box](safe-box.md) add-on uses for `run-isolated`.
- An internet connection for the download and for the database.
- About 4.5 GB of free disk space.
- No administrator window and no account.
- A PC with an Intel or AMD processor, or a Mac or Linux computer with Intel, AMD or ARM.
  Grype's maker publishes no program for Windows on ARM, so the add-on cannot be set up there
  and the setup says so.

## Set it up

The easiest way: open the HaltLaunch app, choose Set up on the left, and press Set up on the
Container image scan card. A PowerShell window opens, says what it will download and asks
before each step. Type `y` to agree. Anything else is No.

Or type the line yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Install-Grype.ps1
```

Add `-WhatIf` first to see the plan without changing anything. It asks twice: download and
unpack Grype, and have Grype fetch its database.

New vulnerabilities are added to the database every day. Grype looks for a newer database by
itself, at most once a day, when you use `run-isolated`. To have it look now:

```
.\setup\Install-Grype.ps1 -UpdateDatabase
```

To move to a newer Grype, remove this add-on and set it up again after a new HaltLaunch names a
newer version.

Run for real on Windows 11 with Docker Desktop, in Windows PowerShell and in PowerShell 7: the
setup, the database download, and `run-isolated` with Docker handing a real image to Grype.
Not proven live: on a Mac, an image with a weakness that is known to be used in attacks (the
red finding and its question), and the Set up button in the app for this add-on.

### On Linux and macOS

The same script and the same two questions:

```
pwsh -NoProfile -File ./setup/Install-Grype.ps1
```

Run for real on Ubuntu 24.04, with the real Grype, its real database and a real image. The one
step that was a stand-in there is Docker handing the image over, because that test computer
had no Docker inside it. Not run on a Mac yet.

## Check it worked

- The Set up screen shows Container image scan as Ready.
- Run `run-isolated` on any folder with a command. The result has a line that starts
  "Image scan:".

### Repair it

If Container image scan shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Container image scan and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
If the database is damaged, delete the `tools\grype-db` folder named above and run the setup again.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Install-Grype.ps1 -Remove
```

It names the two folders it will delete, then asks (the default answer is No). On a yes it
deletes Grype and its database from your HaltLaunch data folder. Or press Remove on the card in
the Set up screen.

Not proven live: on Windows the remove switch has been run only with stand-ins in tests. It
has been run for real on Ubuntu.
