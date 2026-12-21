# HaltLaunch

**HaltLaunch: checks it before you run it.**

HaltLaunch looks at a program, a project or a model before you run it, and tells you in plain words whether something looks wrong. It also looks at what is already on your PC and at its lockdown settings. It only reads by default: anything that changes your PC asks you first and says what you give up.

It is for people who can download something and follow steps on the screen, but do not use PowerShell every day. You do not need an account of any kind to use it.

## Start here

1. Download the HaltLaunch ZIP from the Releases page of this project on GitHub.
2. Right-click it and choose Extract All.
3. Open the new folder and double-click `Start HaltLaunch.cmd`.

Or let one command do those three steps. Open PowerShell (a normal window, not an administrator one) and choose one of these:

- Read it first, then run it (two lines). The first line only downloads `install.ps1`, so you can open it before the second line runs it:

```powershell
irm https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.ps1 -OutFile install.ps1
```

```powershell
powershell -ExecutionPolicy RemoteSigned -File .\install.ps1
```

- One line. Be aware that this runs a script straight from the internet without you seeing it first, which is the very thing HaltLaunch warns about in other projects. Use it only if you trust this project:

```powershell
irm https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.ps1 | iex
```

Both do the same: show what will be downloaded and ask for a yes, check the download against its published SHA-256, unpack it to `%LOCALAPPDATA%\Programs\HaltLaunch` and open the guided setup. [The install page](docs/reference/install.md) has the details.

### On Linux and macOS

HaltLaunch runs there in PowerShell 7 (`pwsh`) as a menu in the terminal. Unpack the `.tar.gz` from the Releases page and run `./start-haltlaunch.sh`. Or, as your normal user and never with `sudo`: `curl -fsSLO https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.sh` and then `sh install.sh` (so you can read it first), or the one line `curl -fsSL https://raw.githubusercontent.com/gitplots/HaltLaunch/main/install.sh | sh`, which runs a script straight from the internet without you seeing it first. [The install page](docs/reference/install.md#on-linux-and-macos) has the steps, and [Supported systems](docs/reference/supported-systems.md) says what differs. Linux is tested on Ubuntu 24.04; the macOS parts have not been run on a Mac yet.

A window opens and walks you through it. It says what HaltLaunch is, shows what is already on your PC, and offers to add HaltLaunch to your Desktop and Start menu. Each step asks "(y/N)": anything but `y` is No, and nothing changes without your yes. You can read what the file does first: [the Basic page](docs/addons/basic.md) prints every line of it.

## Which check do I want?

| Your situation | App button | Command |
|---|---|---|
| I found a project on GitHub | Check > Check a GitHub repo | `check-repo <address>` |
| I downloaded an installer | Check > Check an installer | `check-installer <file>` |
| I downloaded a project folder | Check > Scan a cloned repo folder | `scan-repo <folder>` |
| I want to try an AI model | Check > Check an AI model | `check-model <name>` |
| I want to install a Python package | Check > Check a Python (pip) package | `check-pip <name>` (or `check-pip <name>==<version>` for one exact version; ranges, web addresses and files are refused) |
| I want to run something I do not trust | Isolate > Run a folder in a throwaway container | `run-isolated <folder>` |
| I want to know what is on this PC | Check > Scan what is already on this PC, and Audit > Lockdown audit | `scan-system` |
| I installed something and want to see what it changed | Before / After > Before: take a baseline, then After: what changed? | `baseline` (before), then `post-run-check` (after) |

The commands are typed in the "HaltLaunch commands" window in your Start menu (it is there once HaltLaunch is added to it). Every command is described in [the command list](docs/reference/commands.md). Run `baseline` first, install the thing, then run `post-run-check`.

## What a result means

Every result ends in one of four words: GO, CAUTION, INCOMPLETE or STOP. [What the verdicts mean](docs/reference/reports-and-verdicts.md) explains each one. GO means the checks that ran found nothing worrying; it does not mean the code is safe.

`GO (basic check)` means some checks were left out because an add-on is not set up. HaltLaunch says which ones before the check runs and again under the verdict, and it goes away when you set the add-on up.

## Add-ons are optional

HaltLaunch works with nothing extra. Each add-on adds checks, you choose which, and each page says what it installs and how to remove it. No account is needed for HaltLaunch itself: a file you check is shown to the antivirus already on your PC, and nothing leaves the PC. The VirusTotal lookup is a second opinion that needs each person's own free key: without one it is left out and named.

- [Basic](docs/addons/basic.md): the app and the first start.
- [Known-problem lookups](docs/addons/known-problem-lookups.md): look a project's packages up for known vulnerabilities.
- [Package protection](docs/addons/package-protection.md): block known-bad packages while they install.
- [Python and model scans](docs/addons/python-tools.md): check Python packages and AI model files.
- [Online lookups](docs/addons/online-lookups.md): ask VirusTotal about a file (your own free key).
- [Antivirus scan (ClamAV)](docs/addons/clamav.md): have the free ClamAV scanner look at a file or a project folder, on your PC.
- [Malware patterns](docs/addons/malware-patterns.md): have YARA-X match a file or a project folder against patterns of known malware.
- [What a program can do](docs/addons/program-abilities.md): have capa read a program's code, without running it, and name its abilities.
- [Safe box](docs/addons/safe-box.md): run something risky sealed off from your PC.
- [Container image scan](docs/addons/image-scan.md): have Grype look for known weaknesses in a container image before code runs in it.
- [Email alerts](docs/addons/email-alerts.md): an email when something serious is found.
- [Background watching](docs/addons/background-watching.md): check new downloads by itself, and a weekly review.
- [Virtual machines](docs/addons/virtual-machines.md): run checks inside a virtual machine.

Add them from the app's Set up screen, or run `Start HaltLaunch.cmd` again. It only offers what is missing.

## About an item

When a result is about a thing on your PC (a global npm package, a browser or editor extension, an MCP server, a scheduled task, a startup item or an unsigned program), it can add three facts: What it is, When it arrived, and Is anything using it. They come from the item's own files and are worded as its own claims, so you can decide whether to keep it. A fact that cannot be found says "not known".

## More

- [Glossary](docs/glossary.md): lockfile, MCP server, container, hash, digest, override and more.
- [Reference pages](docs/reference/commands.md): every command, setting and report in detail, including [settings](docs/reference/settings.md), [overrides](docs/reference/overrides.md), [sandbox mode](docs/reference/sandbox-mode.md), [the desktop app](docs/reference/desktop-app.md) and [known gaps](docs/reference/known-gaps.md).
- [Uninstalling](docs/reference/uninstall.md): one guided script asks about each part and removes only what you say yes to.
- Updates: the app asks GitHub once a day whether a newer HaltLaunch exists and only tells you; nothing is downloaded. Switch it off with the `UpdateCheck` setting. See [check-update](docs/reference/check-update.md).
- Local checks: optional checks on your own computer before each commit (secrets with gitleaks, lint) and each push (semgrep, then every test). Turn them on with `git config core.hooksPath .githooks`; skip them once in an emergency with `git commit --no-verify`. [Contributing](CONTRIBUTING.md) has the details.
- [The threat model](THREAT_MODEL.md): what HaltLaunch protects against and what it does not. [Reporting a security problem](SECURITY.md). [Contributing](CONTRIBUTING.md). [Licence](LICENSE) (FSL-1.1-ALv2), [notice](NOTICE) and [third-party notices](THIRD-PARTY-NOTICES.md).

## License

HaltLaunch is free to use under the [Functional Source License, Version 1.1, ALv2 Future License](LICENSE) (FSL-1.1-ALv2). You may use it, change it and share it, at home or at work. You may not sell it or offer a product or service that competes with it. Each release becomes available under the Apache License 2.0 two years after it is published. See [NOTICE](NOTICE) and [third-party notices](THIRD-PARTY-NOTICES.md).

HaltLaunch is source-available, not open source in the OSI sense. HaltLaunch(TM) is a trademark of gitplots.

## Credits

Built with Claude Code by Anthropic.

Product names used in HaltLaunch and its pages belong to their owners. ClamAV is a trademark of Cisco Systems, Inc. HaltLaunch is not affiliated with or endorsed by any of them, and Anthropic does not endorse or maintain HaltLaunch.
