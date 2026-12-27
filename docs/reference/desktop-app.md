# Desktop app

A window for the same commands, so you can click and fill in fields instead of typing. It is
written in PowerShell (WPF) and calls this module; it checks nothing itself and nothing new
is installed for it. It runs as you, never elevated.

On Linux and macOS there is no window. The same screens are a menu in the terminal: type
`haltlaunch`, or run `pwsh -NoProfile -File ./app/Start-HaltLaunchMenu.ps1`. It lists the same
tasks from the same list, asks for the same fields one at a time, and calls the same commands.
The Machines screen and Windows Sandbox are parts of Windows and are not on that menu.

### Install it (once)

In a normal PowerShell window (not an admin one), in the project folder:

```powershell
.\setup\Install-HaltLaunchApp.ps1 -WhatIf
```

```powershell
.\setup\Install-HaltLaunchApp.ps1
```

The first line only shows what would be written. The second lists it again and asks. In a
git checkout (the project folder has a `.git` folder) it writes a Desktop shortcut, a Start
menu shortcut and a per-user "Installed apps" entry; nothing is copied and nothing runs at
sign-in. From the extracted ZIP or the ISO (no git) it first copies the program folders, the
documentation and `README.md` to `%LOCALAPPDATA%\Programs\HaltLaunch`. Run from a newer ZIP, it
replaces the copy that is there: close HaltLaunch first. If a file of that copy is still open in
another program, the script names the file, changes nothing and stops, so that a copy is never
left half replaced. Removing the app stops in the same way. To remove it:
`.\setup\Install-HaltLaunchApp.ps1 -Uninstall`, or see [Uninstalling HaltLaunch](uninstall.md)
for everything at once. The guided setup
(`Start HaltLaunch.cmd`) offers the same install; see [the Basic add-on](../addons/basic.md).

### Open it

- Double-click **HaltLaunch** on the Desktop, or press Start and type HaltLaunch.
- Or, without the icons: double-click `Open HaltLaunch.cmd` in the HaltLaunch folder. It starts the
  app with local scripts allowed for that window only, and installs and changes nothing. A small
  black window stays open beside the app, so that a refusal can be read; it closes when you close
  HaltLaunch. In a folder you have just extracted from the ZIP, double-click
  `Start HaltLaunch.cmd` once first: until then Windows still marks the files as downloaded and
  refuses to run them.
- Or in PowerShell: `.\app\Start-HaltLaunchApp.ps1` in the project folder.

### The screens

| Screen | What it is for |
|---|---|
| Dashboard | GO / CAUTION / INCOMPLETE / STOP from the saved reports, open findings, acknowledge, quick scan, the HTML dashboard. While there are no reports yet, or no add-on beyond Basic is in force, it shows three large first buttons: "Check a project before I download it", "Check something I downloaded" and "Check this PC". When a newer HaltLaunch is known, a card says so with "Open the release page" |
| Check | check-repo, scan-repo, check-model, check-installer, check-pip, scan-system |
| Isolate | Run a folder in a throwaway Docker container; open a folder in Windows Sandbox; build the container images |
| Audit | lockdown-audit, audit-extensions, audit-mcp (with "Accept this finding...") |
| Before / After | baseline, then post-run-check |
| Automation | State of the Downloads watcher and the weekly tasks, run them once, the admin steps |
| Machines | Add a Hyper-V virtual machine and run the checks inside it |
| Set up | One card per add-on: whether it is set up, what it installs, what you give up, and a Set up, Fix or Remove button. A step that needs an administrator window is only shown, with a Copy button |
| Settings | Whether the secrets are stored, the settings editor, Updates ("Check now"; see [check-update notes](check-update.md)), sandbox mode and overrides in force, Safe Chain test, the admin steps |


## How the app works

How it works:

- **One task at a time.** Tasks run in the background so the window stays usable; Run is
  switched off until the task is done. Stop ends it.
- **Questions.** When a command asks "do you want to ...?", the app shows the question with
  "What you give up" and Yes / No. No is the default; Esc, closing the dialog, pressing Stop
  and closing the app are all No. (The module got one hook for this,
  `Set-HLConfirmHandler`; in a PowerShell window the commands ask as before.)
- **Results** show the verdict in words (GO / CAUTION / INCOMPLETE / STOP) and every finding.
  INCOMPLETE has its own look, its own blue, not green, amber or red, and a NOT CHECKED
  finding is labelled NOT CHECKED. It has no Accept button. Text from a
  report is only ever shown as plain text. "Open text report" opens the saved .txt in
  Notepad, and only if it is under `Documents\SecurityReviews`.
- **Screens so far.** Check: check-repo, scan-repo, check-model, check-installer, check-pip,
  scan-system. Audit: lockdown-audit, audit-extensions, audit-mcp. Before / After: baseline,
  post-run-check. Every option of the command is a box or a field; fields that only apply
  to one choice appear when you make that choice.
- **Accepting a finding.** On the three audits an amber finding has an "Accept this
  finding..." button. It asks for your reason, says what you give up (the finding no longer
  counts towards the verdict), then runs the audit again with `-Accept`. "Stop accepting"
  does `-Unaccept`. The command still decides what may be accepted. A NOT CHECKED finding
  has no button; the answer is to run the check again.
- **Dashboard.** The first screen shows the state in a word (STOP / INCOMPLETE / CAUTION / GO, or
  NO REPORTS - never GO by silence), the last run of the lockdown audit, system scan and
  weekly review, the open findings, what you acknowledged, and the recent reports. It uses
  `Get-HLDashboardData`, the same data and rules as the HTML page (`Show-HLDashboard` now
  builds its page from it too). Buttons: Quick scan, Refresh, Open HTML dashboard.
  "Acknowledge..." asks for a reason and runs `Show-HLDashboard -Accept <key> -Reason`;
  "Count it again" runs `-Unaccept`. It refreshes after every task.
- **Automation.** Shows the three scheduled tasks (registered or not, state, last run), whether
  the watcher is running, and the last 30 lines of the automation log. Buttons: Check
  Downloads now (one look; hidden while the watcher runs, because the watcher already looks
  every 30 seconds), Run the weekly review now (no email unless you untick the box), Send a
  test alert email. The admin audit task runs as SYSTEM, which a normal user cannot see, so
  it shows as "Unknown" with the time it last wrote its output.
- **Settings.** Which secrets are stored (names only; the app never opens a secret file),
  the settings editor (under `AntivirusScan` it shows which antivirus Windows names on this
  PC, whether it is on and whether it is up to date), sandbox mode and the overrides in force, and Test Safe Chain. "Set or
  change secrets..." opens a normal PowerShell window running `setup\Set-HaltLaunchSecrets.ps1`.
  Which programs and add-ons are set up is on the Set up screen.
- **Admin steps.** The app never runs anything elevated. Where a step needs admin
  (`Register-HaltLaunchTasks.ps1`, `Enable-Isolation.ps1`), the screen says what it changes
  and what you give up, and offers only Copy and Open setup folder. The copied text is one full
  line (`powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<full path>\setup\<script>.ps1' ...`)
  with the real folder of your installed or extracted copy, so it works from the administrator
  window, which opens in a different folder. You paste it there and run it yourself: open the
  Start menu, type PowerShell, right-click "Windows PowerShell", choose "Run as administrator".
- **Isolate: the container button.** Fields: folder, command, install step, memory, time
  limit, network for the whole run. It calls `run-isolated`, so every lock is the module's:
  `--rm`, `--network none`, folder mounted read-only and copied inside, `--cap-drop ALL`,
  `--security-opt no-new-privileges`, not root, read-only system files, memory, CPU and
  process limits. The screen says in amber when Docker is not installed or not running.
  "Open a shell instead..." opens a normal PowerShell window running `run-isolated <folder>`.
  Stop removes the container.
- **Safe Chain inside the container.** `run-isolated -BuildImage` (button: "Build the
  container images with Safe Chain inside") builds `haltlaunch.local/node:...` and
  `haltlaunch.local/python:...` from the pinned official images plus the pinned Safe Chain,
  after asking (about 300 MB from Docker Hub and npm; refuses a Safe Chain version under 48
  hours old). Their image ids are recorded in `%LOCALAPPDATA%\HaltLaunch\images.json`; a
  run uses one only while its id, the base pin and the Safe Chain pin all still match.
  Without them the official image is used and the report says Safe Chain is not inside.
- **Install step (network for the install only).** `-InstallStep` takes one of three fixed
  commands: `npm ci`, `npm install`, `pip install -r requirements.txt`. After your yes the
  container starts with the network on, runs `safe-chain <step>`, then
  `docker network disconnect`, checks that Docker lists no network any more, and only then
  runs your command. If the install fails or the network cannot be cut, your command does
  not run. The container is removed in every case. What you give up: during the install
  step the code and its packages can reach the internet and your home network.
- **Isolate: the Windows Sandbox button.** Fields: folder, "Give me an output folder" (on),
  network (off, asks first). It calls `run-isolated <folder> -Sandbox [-OutputFolder]`. The
  `.wsb` file always has networking, clipboard, printer, microphone, camera and virtual GPU
  off, and the folder read-only. With `-OutputFolder` a new, empty folder
  `Documents\SecurityReviews\<date>\<time>-sandbox-output` is also shown on the sandbox
  desktop as "Output", writable. What you give up: programs in the sandbox can write files
  into that one folder. Treat what appears there as untrusted and do not run it. The settings
  check now refuses any `.wsb` without exactly one read-only folder or with more than one
  writable folder, and the output folder can never be the input folder or inside it. After
  the run the result has "Open output folder" (File Explorer only; nothing is run). The
  screen says in amber when Windows Sandbox is not switched on and names the admin script.
- **Machines: run a check inside a Hyper-V virtual machine.** Add the VM's name on the
  Machines screen (saved in `%LOCALAPPDATA%\HaltLaunch\app.json`, names only), then pick it
  under "Run on". The app connects through Hyper-V (PowerShell Direct, no network), loads
  the HaltLaunch installed in the VM, runs the one task, copies the two report files to
  `Documents\SecurityReviews_<machine name>` on this PC, and closes the connection. The
  Dashboard then shows that machine's reports.
  - What the VM needs: HaltLaunch installed for the account you use (from the ISO), and a
    **standard** account. If the account is an administrator the app runs nothing, because
    everything would run elevated in the VM. If the VM refuses a standard account, add it to
    the VM's "Remote Management Users" group.
  - The account is asked once each time you open the app (Windows' own sign-in box), kept
    in memory only and never saved.
  - Questions a task would ask are answered No on the VM. Paths you type are paths in the VM.
  - Only on this PC: everything on Isolate, Automation and Settings, accepting and
    acknowledging findings, and the HTML dashboard.
  - A VM that has an older HaltLaunch never reports INCOMPLETE; the app shows a verdict it
    does not know as CAUTION, so old and new work together.
  - What comes back from a VM is treated as untrusted: shown as text only, with control and
    invisible characters shown as markers, and only `.json`
    and `.txt` report files are copied, into a folder and under a name chosen on this PC.
  - Admin step, run by you: `.\setup\Enable-VMAccess.ps1` adds your account to the group
    "Hyper-V Administrators" (try `-WhatIf` first; `-Remove` undoes it; sign out and in
    after). What you give up: your account, and every program running as you, can then
    control every virtual machine on this PC without an admin prompt, which is close to administrator rights on this PC itself.
- **Install the app (Desktop and Start menu).** As your normal user, in the project folder:
  `.\setup\Install-HaltLaunchApp.ps1 -WhatIf` shows what it would write, the same command
  without `-WhatIf` lists it again and asks. From a git checkout nothing is copied:
  it adds `HaltLaunch.lnk` to your Desktop and Start menu, pointing at
  `app\Start-HaltLaunchApp.ps1`, and the per-user uninstall key
  `HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HaltLaunch` so Windows lists
  it under Installed apps. From the ISO (no git) it copies `HaltLaunch\`, `app\` and
  `setup\` to `%LOCALAPPDATA%\Programs\HaltLaunch` first. It refuses to run in an admin
  window, uses your normal execution policy, and adds nothing to startup. `-Uninstall`
  removes the shortcuts, the key and (copy mode only) the three copied folders; never the
  project, your reports or `%LOCALAPPDATA%\HaltLaunch`.
- **ISO for a Hyper-V VM.** `.\tools\New-HaltLaunchIso.ps1` writes
  `dist\HaltLaunch-<version>.iso` (git-ignored) with the Windows image writer: the three
  folders (only files that are in git), `README-VM.txt` and `SHA256SUMS.txt`. Your list of
  accepted findings is not shipped; the VM starts with an empty one. Attach the ISO to the
  VM as a DVD drive and follow `README-VM.txt` on it (pinned winget lines for Node.js
  26.14.0 and Python 3.12.10, the hash check, the installer, the prerequisites).
- **Icon.** `app\Assets\haltlaunch.ico` is drawn by `tools\New-HaltLaunchIcon.ps1`
  (HaltLaunch's own drawing: a dark shield, blue edge, white tick).
- **Reports** go where they always go: `Documents\SecurityReviews\<date>\`.
- The design and build plan are in the project's git copy (under `docs\superpowers\`); the
  downloaded ZIP does not include them.

