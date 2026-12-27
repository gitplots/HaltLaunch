# Background watching

This add-on makes HaltLaunch check new downloads by itself and run a weekly review, including the
checks that only an administrator can read. Setting it up needs an administrator window.

## What it lets you do

- A watcher that looks at your Downloads folder every 30 seconds and checks what is new: an installer
  with `check-installer`, an archive by its fingerprint, a model file with `check-model`, a project
  folder with `scan-repo`. It runs no question, installs nothing and moves nothing.
- A weekly review, on Sundays, that runs the lockdown audit, reads the last 7 days of event logs and
  runs a quick `scan-system`.
- A weekly read of the Security log and the audit policy, which a normal window cannot read, so the
  lockdown audit and the weekly review can report them without asking you to open an admin window.

Without it, the lockdown audit says the Security log size and the audit policy were not checked
(they need administrator rights), and `scan-system` cannot see scheduled tasks that only the
SYSTEM account can see. Results are then a [basic check](../glossary.md) and say so first.

## What it installs, and from where

Nothing from the internet. The administrator script (it shows what it will do and asks first):

1. Creates `C:\ProgramData\HaltLaunch`, where only Administrators and SYSTEM can write, and an `out`
   folder inside it that your account can also read.
2. Copies one script, `setup\system\Write-HaltLaunchAdminAudit.ps1`, into
   `C:\ProgramData\HaltLaunch`, and checks the copy's hash matches.
3. Registers three tasks in Task Scheduler, in the `\HaltLaunch\` folder:
   - HaltLaunch Admin Audit: runs as SYSTEM, Sundays 09:30, and runs only that copy. It reads the
     Security log size, the audit policy and a short list of Security-log events, and writes them to
     the `out` folder. It changes nothing.
   - HaltLaunch Weekly Review: runs as you (not elevated), Sundays 10:00.
   - HaltLaunch Watcher: runs as you (not elevated), at sign-in.
4. Starts the Admin Audit once and the Watcher now, so you do not have to sign out.

Nothing that runs as SYSTEM is loaded from your own folders.

What you give up: a hidden PowerShell process runs while you are signed in (the watcher). For each
new installer, script or archive in Downloads, its fingerprint (never the file) is sent to
VirusTotal if you have set up [Online lookups](online-lookups.md): one lookup each. Selected
Security-log events (account names, source addresses) are copied weekly into
`C:\ProgramData\HaltLaunch\out`, readable by your account and by administrators. A PowerShell
window may flash briefly at sign-in and on Sunday morning.

## What you need first

- Nothing else to install. It is best with [Online lookups](online-lookups.md) and
  [Email alerts](email-alerts.md) set up, so the watcher can look files up and tell you.
- An administrator window, and an account that can open one.

## Set it up

This step needs an administrator window. HaltLaunch never opens one and never runs this script for
you.

1. Press the Windows key, type PowerShell, right-click Windows PowerShell and choose Run as
   administrator. Confirm the Windows prompt.
2. Paste this line, with `<folder>` replaced by the folder you extracted HaltLaunch into, and press
   Enter. The guided setup prints this line with your real folder and also puts it on the clipboard
   (replacing what was there), so you can press Ctrl+V in the administrator window instead of
   selecting it by hand. It leaves the quotes out when your folder needs none. The app's Set up
   screen shows the step with a Copy button.

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Register-HaltLaunchTasks.ps1'
```

3. Read what the script lists. It asks before it changes anything. Answer, and wait for it to finish.
4. Close the administrator window. Back in the guided setup press Enter, or in the app press
   "Check again".

If your administrator window signs in as a different account than the one you normally use, add
`-UserName` and your normal account after the line, for example `-UserName 'PC-NAME\yourname'`
(your PC name and your name). The script's own help describes this.

Not proven live: this step has not been run by a person for these pages. The script has been
parsed and its pieces tested with stand-ins only.

### On Linux and macOS

Here the watcher and the weekly review run as your own background tasks and need no
administrator. The weekly admin audit above is Windows-only for now.

```
pwsh -NoProfile -File '<folder>/setup/Register-HaltLaunchUserTasks.ps1'
```

It shows the files it will write and asks before it changes anything.

- **Linux:** three small files in `~/.config/systemd/user`, switched on with `systemctl --user`.
  The watcher starts when you sign in; the weekly review runs on Sundays at 10:00. This needs
  systemd running for your account. Without it the script says "Background tasks are not
  available here" and changes nothing. There is no cron fallback.
- **macOS:** two files in `~/Library/LaunchAgents`, loaded with `launchctl`.

What you give up: a PowerShell process in the background while you are signed in, and one
VirusTotal hash lookup (never the file) for each new installer or archive in Downloads.

To see whether the files are in place, add `-Status`. To remove them again, add `-Unregister`.

Not proven live: on Linux the files pass systemd's own checker and the watcher starts, but
switching them on has not been run under a real systemd. Nothing here has run on a Mac.

## Check it worked

- The script ends by starting the Admin Audit. In Task Scheduler, under `\HaltLaunch\`, you see
  the three tasks.
- In the app, the Automation screen shows the three scheduled tasks as registered. The Admin Audit task
  runs as SYSTEM, so the app shows it as "Unknown" with the time it last wrote its output.
- The Set up screen shows Background watching as Ready.
- After you update HaltLaunch, run the line above again so the SYSTEM copy of the script is the
  current one. Until then `scan-system` can say "Scheduled tasks that are hidden from a normal window were NOT
  checked".

### Repair it

If Background watching shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Background watching and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
It is an administrator step, so the app only shows the line to copy (the same line as for Set up) and runs nothing.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

Open an administrator window as above and paste:

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Register-HaltLaunchTasks.ps1' -Unregister
```

It removes the three tasks and the folder `C:\ProgramData\HaltLaunch`. Your reports are not touched.
To stop the watcher right now without removing it: Task Scheduler > HaltLaunch > HaltLaunch Watcher >
End.

Not proven live: `-Unregister` has not been run by a person for these pages.
