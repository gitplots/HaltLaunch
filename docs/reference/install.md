# Installing HaltLaunch

There are three ways to get HaltLaunch onto a Windows PC. All three end at the same place: the
guided setup, which offers the Desktop and Start menu icons and asks before each step. None of
them needs an administrator window or an account.

## 1. Download the ZIP

1. Download the HaltLaunch ZIP from the Releases page of the project on GitHub.
2. Right-click it and choose Extract All.
3. Open the new folder and double-click `Start HaltLaunch.cmd`.

Later, `Open HaltLaunch.cmd` in the same folder opens the app without the setup, for when you
have no Desktop or Start menu icon.

This is the way to choose when you want to look at everything before anything runs.

## 2. Two lines: download the installer, read it, run it

In a normal PowerShell window:

```powershell
irm https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.ps1 -OutFile install.ps1
```

The first line only downloads one small script, `install.ps1`, into the folder you are in.
Open it in Notepad if you want to read it. Then run it:

```powershell
powershell -ExecutionPolicy RemoteSigned -File .\install.ps1
```

To see the plan and change nothing, add `-DryRun`.

## 3. One line

```powershell
irm https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.ps1 | iex
```

This runs a script straight from the internet without you seeing it first. That is the very
thing HaltLaunch warns about when it finds it in someone else's project, so use this line only
if you trust this project and the address is typed exactly as shown. The two-line way does the
same work and lets you read the script first.

## What the installer does

`install.ps1` is the same script in ways 2 and 3:

1. It asks GitHub which release is the latest.
2. It shows what it will download and where it will put it, and asks `(y/N)`. Anything but
   `y` is No, and then nothing is downloaded.
3. It downloads the release ZIP and the `SHA256SUMS` file of that release.
4. It compares the ZIP's SHA-256 with the line in `SHA256SUMS`. If they differ, or the ZIP is
   not listed, it stops and unpacks nothing.
5. It unpacks the ZIP to `%LOCALAPPDATA%\Programs\HaltLaunch`.
6. It opens the guided setup from that folder.

It refuses to run in an administrator window. It changes no setting and no policy of the PC,
and writes nothing outside that folder. A folder that holds something other than HaltLaunch is
refused; an older HaltLaunch in the folder is replaced, and your settings, secrets and reports
(which are kept elsewhere) are not touched.

| Option | What it does |
|---|---|
| `-DryRun` | Shows the plan. Downloads nothing, changes nothing |
| `-Version 0.4.0` | Installs that release instead of the latest |
| `-Destination <folder>` | Unpacks into another folder |
| `-NoStart` | Does not open the guided setup afterwards |

The options work with the two-line way. The one-line way always installs the latest release
to the usual folder.

## On Linux and macOS

HaltLaunch runs there in PowerShell 7 (the `pwsh` command), as a menu in the terminal instead of a window. Get PowerShell from [Microsoft's install page](https://learn.microsoft.com/powershell/scripting/install/installing-powershell) first. Do every step as your normal user, never with `sudo`.

By hand: download the HaltLaunch `.tar.gz` from the Releases page, unpack it (`tar -xzf HaltLaunch-*.tar.gz`) and run `./start-haltlaunch.sh` in the new folder.

Or two lines, so you can read the installer before you run it:

```sh
curl -fsSLO https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.sh
```

```sh
sh install.sh
```

Or one line. This runs a script straight from the internet without you seeing it first; use it only if you trust this project:

```sh
curl -fsSL https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.sh | sh
```

`install.sh` does the same as the Windows installer: it reads the release's `SHA256SUMS`, shows what it will download and where it will put it, and asks for a yes on the terminal. With no terminal to ask on, the answer is no. It downloads the `.tar.gz` over https from this project's releases only, stops and unpacks nothing if the SHA-256 does not match, refuses an archive that holds anything outside its own folder, and unpacks to `~/.local/opt/haltlaunch`. HaltLaunch's own folders there are replaced; any other file in that folder is kept. Then it starts the guided setup. Its options are `--version`, `--destination`, `--dry-run` and `--no-start`.

The guided setup offers a `haltlaunch` command in `~/.local/bin` and an entry in your applications menu (on macOS, `HaltLaunch.command` in `~/Applications`). It does not change your shell's start-up files: if `~/.local/bin` is not on your PATH it says so. Type `haltlaunch` to open the menu; it has the same screens and tasks as the Windows app, except Machines and Windows Sandbox, which are parts of Windows.

HaltLaunch never asks for your password. The few checks that need administrator rights are one read-only script that you start yourself with `sudo`, if you want them; the guided setup prints the line.

Linux is tested on Ubuntu 24.04. The macOS parts are written and covered by stand-in tests, but have not been run on a Mac yet.

## What the hash check does and does not prove

The check proves the ZIP you got is the ZIP the release published: a damaged or swapped
download is caught. It does not prove the release itself is good, because the ZIP and its
`SHA256SUMS` come from the same place. If you want to be sure of what you run, use way 1 or 2
and read it.

## Removing it again

See [Uninstalling HaltLaunch](uninstall.md).
