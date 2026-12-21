# Online lookups

This add-on lets HaltLaunch ask VirusTotal about a file, and (if you want) Socket.dev about a package.
You do not need an account to use HaltLaunch. You need one only for this add-on, and it is free.
Each person who uses HaltLaunch sets up their own key; none is shipped with it.
Without this add-on, `check-installer` still asks the antivirus on your own PC about a file: that
needs no account and sends nothing. VirusTotal adds the opinion of many antivirus engines.

## What it lets you do

- `check-installer` asks VirusTotal whether any antivirus engine has flagged the installer you
  downloaded, and when VirusTotal first saw it.
- The Downloads watcher and `scan-system -Full` do the same for new installers, archives and
  unsigned programs.
- `check-repo` can add a second opinion on npm packages from Socket.dev, if you give HaltLaunch a Socket.dev key.
  That key is optional.

HaltLaunch never uploads a file. It works out the file's [hash (fingerprint)](../glossary.md) on
your PC and sends only that to VirusTotal, with your key. VirusTotal answers from what it already
knows about that fingerprint.

## What it installs, and from where

Nothing is installed. It stores your key on this PC:

- Each key is encrypted with Windows' own protection (DPAPI) for your Windows account only, under
  `%LOCALAPPDATA%\HaltLaunch\secrets`. Only your Windows account on this PC can decrypt it.
- You type the key at a hidden prompt: nothing you type is shown, and it is not put in the command
  history. Never type a key as part of a command, and never paste one into a chat. HaltLaunch never
  writes a key in a settings file, a report or a log, so nothing you share contains it.

What you give up: the stored key, and one lookup request to VirusTotal for each file you check (the
fingerprint, not the file). VirusTotal's free allowance is 4 lookups a minute and 500 a day, so
HaltLaunch spaces its lookups out.

## What you need first

A free VirusTotal key. The free VirusTotal API key is for non-commercial use only, and it can't be used in commercial products or business workflows. If you'd run HaltLaunch at work, check VirusTotal's terms first or use a paid key. The free key allows 500 lookups a day, 4 per minute. To get one:

1. Go to https://www.virustotal.com and sign up for a free account, or sign in if you have one.
2. Click your name (top right).
3. Choose "API key" and copy the key. It is 64 letters and digits.

Keep that page open for the next step. No administrator window is needed.

## Set it up

In the app, choose Set up and press Set up on the Online lookups card. A PowerShell window opens
and asks, for each key, "Set VirusTotalApiKey now? (y/N)". Type `y`. At "Enter the VirusTotal API key
(64 letters/digits) - input is hidden", paste the key and press Enter. You see nothing as you
paste: that is on purpose. It then says `VirusTotalApiKey stored.`

It also asks about `SocketApiKey`. Press Enter (or type `n`) to skip it.

Or type the line yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Set-HaltLaunchSecrets.ps1 -Name VirusTotalApiKey,SocketApiKey
```

To only see which are stored, without changing anything:

```
.\setup\Set-HaltLaunchSecrets.ps1 -Status
```

Not proven live: Socket.dev lookups have never been run against the live service (no key was ever
stored while testing).

## Check it worked

- The script ends with "Now stored:" and the line `VirusTotalApiKey  stored`.
- The Set up screen shows Online lookups as Ready.
- Run `check-installer` on an installer you downloaded. The result has a VirusTotal line, such as
  "VirusTotal: 0 of 70 engines flag this file (first seen <date>)", or says VirusTotal has never seen the file.

### What a result says without it

If you do not set it up, nothing breaks. `check-installer` still looks at the signature, the
publisher and where the file came from. But it says so first, before the findings:

> BASIC CHECK - these add-ons are not set up: Online lookups. This check will NOT look at: a
> VirusTotal lookup of the installer's fingerprint.

The verdict then reads `GO (basic check)`, `CAUTION (basic check)` and so on. It is never a plain
`GO`: see [basic check](../glossary.md). The notice goes away when you set the key up. Without a Socket.dev key, `check-repo` adds one
information line, "Socket.dev was not asked (no API key stored)", and nothing else changes.

### Repair it

If Online lookups shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Online lookups and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
For a stored key it asks "<name> is already stored. Replace it? (y/N)"; a stored key is never shown.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Set-HaltLaunchSecrets.ps1 -Name VirusTotalApiKey,SocketApiKey -Remove
```

For each key it asks "Delete the stored VirusTotalApiKey? (y/N)". Type `y` to delete. This removes
HaltLaunch's stored copy only. HaltLaunch cannot cancel the key at VirusTotal.

Not proven live: the remove switch has been run only in tests, against a temporary secrets folder.
