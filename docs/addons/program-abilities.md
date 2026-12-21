# What a program can do

This [add-on](../glossary.md) lets HaltLaunch have capa read the code of a program, without
running it, and name what the program is able to do. capa is a free program made by Mandiant's
FLARE team. HaltLaunch works with capa; it does not include it, and nothing of capa is in the
HaltLaunch download.

## What it lets you do

Run `check-installer` on a program file. capa reads the program's code on your PC and lists its
abilities in plain words, such as "write file", "get hostname" or "encode data using XOR". The
program is never started. No account is needed and nothing leaves the PC.

- Most abilities are information only: nearly every program reads files, uses the network or
  encodes data.
- A few abilities are a caution, because they are what malware typically needs:
  - puts its own code into another running program;
  - records what is typed on the keyboard;
  - reads stored passwords or the sign-in data of other programs;
  - switches off or tampers with security tools;
  - deletes backups or restore points.

  An ordinary tool can have one of these for a good reason (a password manager reads
  passwords, a debugger puts code into other programs), so it is a caution, not proof of harm.
- A kind of program capa cannot read, an error, or a program that takes longer than the limit:
  the result says NOT CHECKED and why. The limit is the `ProgramAbilitiesSeconds` setting,
  120 seconds unless you change it (see [Settings](../reference/settings.md)).

The caution list is one file, `HaltLaunch\Data\risky-abilities.json`. Each entry names the capa
rules it stands for, so it can be changed without touching code. "Encrypts files in bulk" is in
that file with no rules: capa has no rule for it, and its rules for encryption match most
ordinary programs, so it is not shown as a caution.

What capa reads: Windows programs (`.exe`, `.dll`, .NET) and Linux programs. For any other file
(a script, a document, an archive, an installer package) this add-on adds nothing, because
there is no program code to read. A Mac program is NOT CHECKED: capa cannot read those.

Know its limits. capa sees only the code that is in the file. A packed program hides its real
code until it runs, and a downloader fetches its real code later; for both capa finds little,
which is not proof of safe.

capa runs as a separate program, as you, never as administrator, and is given only the path of
the file. capa is licensed separately from HaltLaunch, under the Apache License, Version 2.
HaltLaunch does not contain or change any of it. capa is made by Mandiant, which is part of
Google.

## What it installs, and from where

- capa, the version pinned in `HaltLaunch\Data\prerequisites.json`, from capa's own releases at
  <https://github.com/mandiant/capa/releases>. About 35 to 46 MB, depending on your system. The
  download is checked against the SHA-256 fingerprint recorded in that file, and a file that
  does not match is deleted and nothing is installed. It is unpacked into your HaltLaunch data
  folder (`tools\capa`). capa's rules are inside the program; nothing else is downloaded, and
  capa does not go online.

What you give up: that disk space, and a check of a program takes longer: seconds for a small
program, minutes for a large one. Your own antivirus may look at the downloaded program;
HaltLaunch never adds an antivirus exclusion.

## What you need first

- An internet connection for the download.
- No administrator window and no account.
- A PC with an Intel or AMD processor, or a Mac or Linux computer with Intel, AMD or ARM.
  capa's maker publishes no program for Windows on ARM, so the add-on cannot be set up there
  and the setup says so.

## Set it up

The easiest way: open the HaltLaunch app, choose Set up on the left, and press Set up on the
What a program can do card. A PowerShell window opens, says what it will download and asks.
Type `y` to agree. Anything else is No.

Or type the line yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Install-Capa.ps1
```

Add `-WhatIf` first to see the plan without changing anything.

To move to a newer capa, remove this add-on and set it up again after a new HaltLaunch names a
newer version.

Run for real on Windows 11, in Windows PowerShell and in PowerShell 7: the setup, an ordinary
program (about 20 seconds) and a large .NET program (60 to 100 seconds, so close to the
limit). Not proven live: on a Mac, a program with one of the caution abilities, and the Set up
button in the app for this add-on.

### On Linux and macOS

The same script and the same question:

```
pwsh -NoProfile -File ./setup/Install-Capa.ps1
```

Run for real on Ubuntu 24.04; not run on a Mac yet.

## Check it worked

- The Set up screen shows What a program can do as Ready.
- Run `check-installer` on any program file. The result has a line that starts
  "What this program can do (capa):".

### Repair it

If What a program can do shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for What a program can do and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Install-Capa.ps1 -Remove
```

It names the folder it will delete, then asks (the default answer is No). On a yes it deletes
capa from your HaltLaunch data folder. Or press Remove on the card in the Set up screen.

The remove switch has been run for real on Windows 11 and on Ubuntu. Not proven live: on a Mac.
