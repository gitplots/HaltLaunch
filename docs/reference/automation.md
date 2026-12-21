# Automation notes

Three scheduled tasks, registered by `setup\Register-HaltLaunchTasks.ps1` (admin, run by you).
They are in Task Scheduler under `\HaltLaunch\`.

| Task | Runs as | When | What it does |
|---|---|---|---|
| HaltLaunch Watcher | you, not elevated | at sign-in | `Start-HLWatcher`: checks new downloads and new Ollama models |
| HaltLaunch Weekly Review | you, not elevated | Sundays 10:00 (or at the next start if the PC was off) | `Invoke-HLWeeklyReview` |
| HaltLaunch Admin Audit | SYSTEM | Sundays 09:30 | Reads what only an admin can read and leaves it in a file for the weekly review |

**The watcher** looks every 30 seconds at the top level of your Downloads folder and at the
Ollama manifests (`manifests` and `manifests-v2`).

| What arrives | What runs |
|---|---|
| Installer or script (`.exe .msi .msix .appx .scr .com .bat .cmd .ps1 .vbs .jar`) | `check-installer`, without the sandbox offer |
| Archive (`.zip`, also `.7z .rar .tar .gz .iso` and similar) | Hash, VirusTotal hash lookup, where it came from. For a `.zip` the list of contents is read: programs and scripts inside (amber), a program disguised as a document such as `invoice.pdf.exe` (red), entries that would land outside the extraction folder (red). Other archive types: "contents NOT looked at" (amber). Report name: `check-download`. |
| Model file (`.gguf .safetensors .pt .pth .ckpt .pkl .onnx` and similar), or a folder of them | `check-model` |
| Folder with `.git`, `package.json`, `pyproject.toml`, `requirements.txt` or `setup.py` | `scan-repo` (no installs) |
| New or changed Ollama model | `check-model <name>` |
| Anything else (pictures, PDFs, documents), unfinished downloads (`.crdownload`, `.part`) | Nothing |

- Static checks only. Nothing that arrives is run, extracted, installed, moved or deleted, and
  no question is asked: every "do you want to..." is answered No while unattended.
- The first time the watcher runs it only remembers what is already there. A new item is
  checked once it has stopped changing (same size on two looks), so about a minute after the
  download finishes. Subfolders of Downloads are not watched.
- Each check writes its normal report to `Documents\SecurityReviews\<date>\`.
- **Who gets told what:**
  - GO: nothing, only the report and a line in the log.
  - CAUTION or INCOMPLETE on a download: a Windows notification. No email. INCOMPLETE is
    treated like CAUTION here; the notification says INCOMPLETE.
  - STOP (red) on a download: a notification and an email with the red findings.
  - A new Ollama model that is not GO (amber, NOT CHECKED or red): a notification and an email.
  - A check that failed: a notification saying it could NOT be checked.
  - Nothing is ever installed by an unattended run, so the ask-first rule for INCOMPLETE
    installs never comes up there.
  - If an email cannot be sent, the notification and the log say so.
- Log: `%LOCALAPPDATA%\HaltLaunch\automation\automation.log`. State (what it has already
  seen): `watch-state.json` in the same folder. Delete the state file and the watcher starts
  over by remembering what is there.
- VirusTotal: one hash lookup per new installer, script or archive. These count against the
  same free allowance as scan-system (which keeps itself to 200 of the 500 a day).
- Only one watcher runs at a time. To stop it now: Task Scheduler > HaltLaunch > HaltLaunch
  Watcher > End. To stop it for good: `-Unregister`.

**The weekly review** (`Invoke-HLWeeklyReview`) runs lockdown-audit, reviews the event logs of
the last 7 days (the same checks as post-run-check), and runs `scan-system` quick.
lockdown-audit and scan-system write their own full reports as usual; the `weekly-review` report lists
everything red, NOT CHECKED and amber in one place. If anything is red, ONE email goes from the alert account to your
address with the red findings and the report folder. Amber and NOT CHECKED never send an email. The email
contains finding titles (which can include file and account names), never file contents or secrets.

**The admin audit** is the only part that runs as SYSTEM. The registration script copies
`setup\system\Write-HaltLaunchAdminAudit.ps1` to `C:\ProgramData\HaltLaunch` (only
Administrators and SYSTEM can write there), checks that the copy's SHA-256 matches, and the
task runs only that copy. Nothing from your user folders runs as SYSTEM. It reads the Security
log size, the audit policy, and these Security-log events of the last 8 days: cleared log
(1102), new services (4697), new or changed tasks (4698/4702), new accounts (4720), accounts
enabled or password reset (4722/4724), group changes (4728/4732/4756), failed logons (4625)
and logons from another device (4624). It writes `admin-audit.json` and `security-events.json`
to `C:\ProgramData\HaltLaunch\out`, which your account can read but not change.
lockdown-audit and the weekly review pick those files up, so the Security log is covered
without you opening an admin window. If the files are missing or over 8 days old, the weekly
review says the Security log was NOT reviewed (amber).

`post-run-check` uses the copy only when it is under 26 hours old and covers the whole time
window; otherwise it still says the Security log was not checked and how to include it.

**If you change the SYSTEM script** in the project, nothing changes for the task until you run
`Register-HaltLaunchTasks.ps1` again: the task keeps using the admin-only copy.

