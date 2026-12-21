# scan-system notes

`scan-system` (function `Invoke-HLSystemScan`) scans what is ALREADY on the PC. It only reads:
nothing is installed, nothing it finds is run, nothing is uploaded. It reuses check-model,
scan-repo, audit-extensions and audit-mcp, but writes ONE report for the whole scan.

| # | What it scans | How | Quick | Full |
|---|---|---|---|---|
| 1 | Every Ollama model in `%USERPROFILE%\.ollama\models` | `check-model -All` | yes | yes |
| 2 | Hugging Face cache, `%USERPROFILE%\.cache\huggingface` (or `HF_HOME`) | Model file checks, ModelScan on pickle files | yes | yes |
| 3 | Code folders under `%USERPROFILE%\Projects` (top level and one level down; a folder counts if it has `.git`, `package.json`, `pyproject.toml`, `requirements.txt` or `setup.py`) | `scan-repo`, no installs, no running code | | yes |
| 4 | `.exe` and `.msi` files in Downloads, `%APPDATA%`, `%LOCALAPPDATA%\Programs` and both Program Files folders | Signature check; VirusTotal hash lookup only for unsigned or badly signed ones | | yes |
| 5 | Services, scheduled tasks and startup items that are not Microsoft's | Flags unsigned programs and anything running from AppData, ProgramData, Temp or Downloads | yes | yes |
| 6 | Global npm and Python packages, other package managers and app folders | pip-audit on `pip list`, plus the lockdown-audit checks | | yes |
| 7 | Extensions and MCP servers | `audit-extensions`, `audit-mcp` | yes | yes |
| 8 | Docker images | Age, digest and publisher (Official / Verified Publisher / other) | | yes |

- **Only what changed.** The first scan lists everything and saves what it saw in
  `%LOCALAPPDATA%\HaltLaunch\scan-system\state.json` (separate from the `baseline` command's
  snapshots). Later scans list findings that are NEW or CHANGED. Red findings are always listed
  again ("STILL THERE"), and so are NOT CHECKED findings ("STILL NOT CHECKED", verdict
  INCOMPLETE). Unchanged amber findings are not listed again one by one, but they are
  counted in one line and still make the verdict CAUTION, so an amber you never dealt with does
  not quietly turn into GO. `-ShowAll` lists everything.
- **To start over:** delete `%LOCALAPPDATA%\HaltLaunch\scan-system\state.json`. The next scan
  is a first scan again.
- **VirusTotal (part 4).** Only the SHA-256 hash is sent, never the file.
  - Only programs that are unsigned, or whose signature Windows does not accept, are looked
    up. Validly signed programs are never looked up.
  - A file whose hash changed is looked up again at once. Otherwise an answer is asked for
    again only when it is due: "never seen by VirusTotal" after 7 days, "clean" after 90 days.
    A file with detections is not re-checked automatically; it stays listed until it changes
    or is gone.
  - Order within a run: files never looked up first, then the re-checks that are due, oldest
    answer first. Answers are saved after every lookup, so an interrupted run loses nothing.
  - The report shows when each answer was last checked: per file for detections and
    never-seen files, as a date range for the clean ones.
  - Each run makes at most 20 lookups (`-MaxVirusTotalLookups`, up to 200), 15 seconds apart,
    which keeps it at VirusTotal's free 4 a minute.
  - scan-system makes at most 200 lookups per calendar day in total, however often you run it.
    VirusTotal's free allowance is 500 a day; the rest stays free for check-installer.
  - If VirusTotal itself says the allowance is used up (or there is no key or no connection),
    scan-system stops asking at once instead of trying the remaining files.
  - Programs that were skipped are named in an amber "skipped and still waiting" finding with
    the reason, never reported as clean. Re-checks that are due but did not fit are named in a
    separate "re-checks are due and waiting" line (information only: the earlier answer still
    stands). The next `scan-system -Full` carries on with both.
    Downloads and AppData are looked up first, Program Files last.
  - To have everything looked up again, delete the state file (see "To start over" above).
- **Empty files.** A 0-byte `.exe` or `.msi` (some programs leave such placeholders, for
  example Office's `eqnedt32.exe`) is reported as information, "empty file, cannot run". Its
  signature is not checked and its hash (the same for every empty file) is never sent to
  VirusTotal. `check-installer` does the same for an empty file.
- **Signatures and hashes are remembered** per file (size and date), so the second full scan
  is much faster than the first and unchanged files are not read again.
- **Startup shortcuts** are judged by the program they point to, not by the shortcut.
- **Tasks only SYSTEM can see.** A normal window is not shown every scheduled task, so a
  task hidden that way would never be judged. The weekly admin task (SYSTEM) therefore also
  writes the full task list (folder, name, account, run level, state, actions) to
  `C:\ProgramData\HaltLaunch\out\scheduled-tasks.json` (only administrators and SYSTEM can
  write there). scan-system - and so the weekly review - adds the tasks from that list that
  it cannot see itself and judges them exactly like the others; such a finding says "Runs as"
  and that it came from the admin task's list. HaltLaunch's own Admin Audit task is
  recognised from that list by the same exact-match rule.
  Never silent: no list, a damaged list, an incomplete one or one older than 8 days is an
  amber finding. **After updating HaltLaunch, run `setup\Register-HaltLaunchTasks.ps1`
  again in an admin window** so the SYSTEM copy of the script is the current one; until then
  scan-system says "Scheduled tasks that are hidden from a normal window were NOT checked".
  `baseline` / `post-run-check` still compare only the tasks a normal window can see.
- **HaltLaunch's own tasks.** The three tasks in Task Scheduler's `\HaltLaunch\` folder are
  listed as information ("HaltLaunch's own task") only when the folder and name, the account,
  the run level and the full command (including the path of the module or script it loads)
  are exactly what `setup\Register-HaltLaunchTasks.ps1` creates. If anything differs, the
  task is red, "HaltLaunch's task was CHANGED", with what differs. Any other task in that
  folder is red too. A task with the same name in a different folder gets no special treatment.
- **"Signed and in a normal folder"** services, tasks and startup items are not listed one by
  one; their names and signers are in the summary line of the report.
- **Docker** is never started by scan-system. If Docker Desktop is not running, part 8 says
  "NOT checked" and gives INCOMPLETE (with `-Full` only), and tells you how to include it.
- **Linux and macOS.** There is no Windows signature to look at, so parts 3 and 4 ask a different
  question. On Linux: did the system's package manager (dpkg, rpm or pacman) install this file? On
  macOS: does the file have a valid code signature? A report on Linux says "installed by the package
  manager" or "from outside the package manager", never "signed". Being known to the package
  manager says where a file came from; it does not prove the file is unchanged. Programs are found
  by what they are (compiled programs, runnable scripts, `.AppImage`, `.deb`, `.rpm`, `.pkg`, `.dmg`)
  in Downloads, `~/.local/bin`, `~/Applications`, `/usr/local/bin` and `/opt`. Shell start-up files
  are text, so `baseline` and `post-run-check` watch them for changes instead. Cron tables of other
  accounts are not seen from a normal window. The macOS part has not been run on a Mac yet.
- **Your antivirus.** Every scan-system report ends with a reminder to run a full scan with your antivirus.
  scan-system checks signatures, hashes and settings; it does not look inside files for malware,
  and it cannot start your antivirus itself.
- A part that fails is reported as NOT CHECKED ("Could NOT scan"), which gives INCOMPLETE, and
  the other parts still run. NOT CHECKED findings inside a scan count for the whole scan, so
  the weekly review is INCOMPLETE too. A NOT CHECKED finding that has not changed since the
  last scan is listed again every time, as "STILL NOT CHECKED", and still counts.
- The weekly review (see [Automation notes](automation.md)) runs `scan-system` quick every Sunday and emails only for red findings.

