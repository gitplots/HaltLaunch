# Commands

```powershell
Import-Module .\HaltLaunch\HaltLaunch.psd1
```

| Command | What it does |
|---|---|
| `lockdown-audit` | Is the PC still locked down? npm install scripts, unpinned MCP packages, unknown global npm packages, VS Code Workspace Trust, UPnP/SSDP services, Security log and audit policy, Safe Chain, Ollama's listening address. Also checks the Claude Code hook (present, script exists, script unchanged), other package managers (Zero Install, Scoop, Chocolatey, pipx) and app folders in AppData with no installed-program entry. Reports only. |
| `lockdown-audit -Fix` | Same, then offers the fixes that need no admin (npm ignore-scripts), asking first and saying what you give up. Admin fixes are only printed as commands for you to run. |
| `lockdown-audit -Accept <id> -Reason "<why>"` | Accept an amber finding you have decided to live with. It then shows as `[ACCEPTED]` with your reason, is still listed in every report, and no longer counts towards the verdict. The id is printed in the finding's "What to do" line. Red findings cannot be accepted, and neither can the Safe Chain or unpinned-MCP findings, or any NOT CHECKED finding (run the check again instead). |
| `lockdown-audit -Unaccept <id>` | Stop accepting it; it goes back to amber. |
| `check-repo <url>` | Is this GitHub repo worth downloading? Run it BEFORE cloning. Looks up public information only (GitHub, OpenSSF Scorecard, npm, optionally Socket.dev) and gives Go / Caution / Incomplete / Stop (see [What the verdicts mean](reports-and-verdicts.md#what-the-verdicts-mean)). Also takes `<owner>/<repo>`. Downloads and runs nothing. |
| `check-installer <file>` | Look at an installer (.exe / .msi) BEFORE running it: signature and publisher, where it was downloaded from, VirusTotal detections and first-seen date for its SHA-256 hash, and how to start a scan with your antivirus. If it is unsigned, or VirusTotal does not know it or flags it, offers to open it in Windows Sandbox (asks; default No). Never runs or uploads the file. |
| `check-installer -WingetId Git.Git` | Same idea for a winget package, before downloading: source, listed publisher, download address, and a VirusTotal lookup of the installer hash in the listing. |
| `check-installer <file> -NoSandboxOffer` | Never ask about Windows Sandbox. |
| `check-model <name>` | Check an Ollama model on this PC, for example `check-model llama3`: recomputes every file's SHA-256 and compares it with the file name, checks the weights are GGUF, shows the SYSTEM prompt, template and parameters and flags suspicious instructions, and confirms Ollama only listens on 127.0.0.1:11434. Reads files only; never runs the model. |
| `check-model -All` | The same for every Ollama model (large models take minutes to hash). |
| `check-model <file or folder>` | For a downloaded model (for example from Hugging Face): lists the formats, runs ModelScan on pickle-based files (.bin .pt .pth .ckpt .pkl) and steers you to safetensors or GGUF. |
| `check-pip <name>` or `check-pip <name>==<version>` | Check a PyPI package BEFORE installing it: is the name a look-alike of a popular package, how old the package and this version are (48-hour cooldown), whether the version was withdrawn, and known vulnerabilities (pip-audit). Installs nothing. |
| `check-pip <name> -Install -Venv <folder>` | Same checks; if nothing is red, lists every package that would come with it, asks, then installs through Safe Chain into that virtual environment (created after a yes if it does not exist). Never installs into global Python. If some check could not run (INCOMPLETE), it names what was not checked and asks again; the default is No. |
| `audit-extensions` | Lists VS Code and Brave extensions with publisher and, for Brave, what each may do in plain English. Flags unknown publishers, extensions not from the store, and ones that can read every website. |
| `audit-mcp` | Lists Claude Code's MCP servers, plugins and skills with source and version, and flags unpinned packages, unknown publishers, and plugins with hooks or scripts from sources not on the known list. `-SkipOnline` looks nothing up, so the result is at best INCOMPLETE. |
| `audit-extensions -Accept <id> -Reason "<why>"` / `audit-mcp -Accept ...` | Accept one amber finding you have looked at (`-Unaccept <id>` reverses it). |
| `run-isolated <folder> -Command "<command>"` | Run a folder's code in a throwaway Docker container: no network, folder read-only, not root, memory and process limits. The output goes into the report; the container and everything the code wrote are deleted afterwards. |
| `run-isolated <folder>` | The same container, but opens a shell in it so you can try things by hand (`exit` to leave). |
| `run-isolated <folder> -Sandbox` | Opens Windows Sandbox with the folder shown read-only on its desktop and no network. |
| `run-isolated ... -AllowNetwork` | Switches the network on for that run. Asks first and says what it gives up. |
| `baseline` | Run BEFORE an install: saves a snapshot of services, scheduled tasks, startup items, listening ports, local accounts and administrators. `-Label <note>` adds a note to the file name. |
| `post-run-check` | Run AFTER the install: shows what is new or changed since the newest baseline, and what the event logs recorded since then. |
| `post-run-check <since>` | The same, with the event-log window starting at `<since>`: `90m`, `2h`, `3d` or `'2026-12-13 20:00'`. |
| `scan-repo <folder>` | Check a cloned repo BEFORE running anything from it. Flags what would run code (npm install scripts, setup.py / pyproject build hooks, Makefiles, VS Code tasks, pipe-to-shell instructions in the README), then looks the dependencies up with OSV-Scanner, npm audit and pip-audit. Runs nothing from the repo. |
| `scan-repo <folder> -SkipOnline` | Only the checks that read files; nothing is looked up online. The lookups that were skipped are listed as NOT CHECKED, so the result is at best INCOMPLETE, never GO. |
| `scan-repo <folder> -InstallDependencies` | Same checks, then offers to install the npm dependencies through Safe Chain with `--ignore-scripts`. Asks first; refuses if anything red was found. If some check could not run (INCOMPLETE), it names what was not checked and asks again; the default is No. |
| `scan-system` | Quick scan of what is ALREADY on this PC: every Ollama model, the Hugging Face cache, non-Microsoft services / scheduled tasks / startup items, extensions and MCP servers. Read-only. The first scan lists everything; later scans list only what is new or changed. About 2 minutes here (most of it hashing the model files). |
| `scan-system -Full` | The quick scan plus: every code folder under `Projects` (scan-repo, no installs), every program in Downloads, AppData and Program Files (signature check; VirusTotal hash lookup for unsigned ones only), global npm and Python packages, and Docker images. Can take many minutes the first time. |
| `scan-system -Full -MaxVirusTotalLookups 60` | Same, but looks up to 60 unsigned programs on VirusTotal in this run instead of 20 (4 a minute, so about 15 minutes of waiting). The most scan-system will do in one day is 200. |
| `scan-system -ShowAll` | Lists every finding again, not only what changed since the last scan. Add `-Full` for the full scan. |
| `scan-system -SkipOnline` | No online lookups at all. What could not be looked up is reported as NOT CHECKED, so the result is at best INCOMPLETE. |
| `check-update` | Asks GitHub whether a newer HaltLaunch has been released and says so, with the address of the release page. Nothing is downloaded or installed (see [check-update notes](check-update.md)). |
| `Invoke-HLWeeklyReview` | The weekly review, run by hand: lockdown-audit, event logs of the last 7 days, scan-system quick. One `weekly-review` report. Emails you only if something is red. Add `-NoEmail` to never send. About 3 minutes here. |
| `Start-HLWatcher -Once` | Looks once at Downloads and the Ollama models and checks what is new (see [Automation notes](automation.md)). Without `-Once` it keeps watching until you close the window. If the watcher task is already running it says so and stops. |
| `Send-HLTestAlert` | Sends ONE test email from the alert account (AlertSender) to your main address (AlertRecipient) through smtp.gmail.com:587 with TLS, and says where it went. It contains only the PC name and the time. Real alerts (see [Automation notes](automation.md)) go the same way, for red findings only. |
| `Show-HLDashboard` | Builds one offline HTML page (`dashboard.html` in the reports folder) from the saved reports and opens it in your browser. `-Days 30`, `-NoOpen`, `-OutFile`, `-PassThru`. `-Accept <key> -Reason "<why>"` acknowledges one open finding so it stops counting toward the banner; `-Unaccept <key>` undoes it. Checks nothing itself. |
| `Test-HLSafeChain` | Is Safe Chain installed, the pinned version, working, and switched on in your shells? |
| `Get-HLPipPackageVersion -PythonPath <python.exe> -Name modelscan` | The installed version of one pip package in that Python (nothing if it is not installed). Read-only. |
| `Get-HLPackageAge -Ecosystem npm -Name express -Version 5.1.0` | When was this version published? Warns if newer than 48 hours. Also `-Ecosystem pypi`. |

Check Safe Chain yourself in a new window:

```powershell
npm safe-chain-verify      # expect: OK: Safe-chain works!
pip safe-chain-verify
npm install safe-chain-test   # Aikido's harmless test package; expect it to be blocked
```

When Safe Chain blocks something, HaltLaunch reports the package, the version and the reason:
**malware feed** (on Aikido's known-malware list) or **age block** (newer than 48 hours, not
known to be bad).

