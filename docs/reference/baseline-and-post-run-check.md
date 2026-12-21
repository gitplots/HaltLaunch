# baseline and post-run-check notes

Both only read. `baseline` writes one file under `%LOCALAPPDATA%\HaltLaunch\baselines`;
`post-run-check` writes only its report.

**Scheduled-task events (4698 created, 4702 changed) are grouped**, in post-run-check and in
the weekly review:

- Everything under `\Microsoft\Windows\` is ONE information line with a count. Windows
  creates and changes those tasks itself all week.
- HaltLaunch's own three tasks are information ("registered again") - but only while the
  task is, right now, exactly what `setup\Register-HaltLaunchTasks.ps1` creates (the same
  exact-match rule as scan-system). If it differs or cannot be looked at, it stays amber.
- Everything else stays amber, one finding per vendor: the task's top folder, or for a
  task without a folder the first word of its name. `\Microsoft\Office\...` and
  look-alikes such as `\Microsoft\WindowsUpdater\...` are not treated as Windows' own.
- The log only says that a task was created or changed. What each task runs is judged by
  scan-system, including the tasks under `\Microsoft\Windows\`.

- **How to use them.** `baseline`, then install or run the new thing, then `post-run-check`.
  With no baseline, post-run-check says so (amber) and only reads the event logs.
- **What is compared.** Services, scheduled tasks, startup items (Run / RunOnce registry keys
  and the Startup folders), listening ports, local accounts and the Administrators group.
  - New or changed service, task or startup item: amber, with the command it runs. Red if
    the command runs from a Temp, Downloads or Public folder, hides or encodes what it runs,
    or downloads and runs code. A note is added if it runs from AppData or ProgramData.
  - New administrator: red. New local account: amber.
  - New listening port reachable from the network: amber. Reachable from this PC only
    (127.0.0.1): information. Device-discovery ports that browsers and Windows open and
    close all the time (UDP 5353, 1900, 5355, 3702) and short-lived UDP ports (49152 and
    up): information or left out.
  - Amber here is not an accusation: installers add services and tasks. You decide whether
    it is one you expected.
  - A part that could not be read (then or now) is NOT CHECKED (INCOMPLETE), never "no changes".
- **Event logs, read without admin.** System: services installed (7045, amber or red by the
  same rule) and event logs cleared (104, red). Application: what Windows Installer
  installed or removed (information). PowerShell: how many script blocks PowerShell itself
  marked, and which files they came from (information; the script text is never copied
  into the report because it can hold secrets; HaltLaunch's own files are left out).
- **Security log: needs admin.** As a normal user it cannot be read, and Windows answers
  "no events" rather than "access denied", so post-run-check tests readability first and
  reports one amber finding listing what was NOT checked: failed logons (4625), logons from
  other devices and Remote Desktop (4624), a cleared Security log (1102), and the log's own
  record of services (4697), tasks (4698 / 4702), accounts (4720, 4722, 4724) and group
  changes (4728, 4732, 4756). So as a normal user the verdict is never better than Caution.
  In an admin window the remote-logon check (4624) now asks Windows only for remote logon
  types (network and Remote Desktop), so ordinary local logons do not use up the event limit.
  If the limit is still reached, the result says NOT CHECKED (INCOMPLETE) and suggests a
  shorter time window.
  To include it, open PowerShell with "Run as administrator" yourself and run the
  `post-run-check '<time>'` line the finding prints. HaltLaunch never elevates by itself.
- **Antivirus scan.** A scan by your antivirus (for example Windows Defender or Bitdefender) cannot be started from a script by a normal user, so the result
  ends with how to start a Quick Scan by hand.
- **Limits.** Scheduled tasks a normal user cannot see are not in the snapshot. Something
  that was added and removed again between baseline and check shows only in the event logs.
  An old baseline also shows Windows and app updates as changes (the result says how old).

**Linux and macOS.** There are no Windows event logs, so `post-run-check` reads the system's own
log for the time window instead: the journal on Linux, the unified log on macOS. It reports new
accounts, accounts added to a group (red for an administrator group), changed passwords, sign-ins
from another device, failed sign-ins, and which programs ran with `sudo` (the program only, never
its arguments). On Linux it also lists what the package manager installed or removed. A normal
account is often shown only its own part of the journal; the report then says so as a caution and
is never green for that part. A computer that keeps no journal is "not checked". On macOS new
accounts are not read from the log; the account comparison with the baseline covers them. The
macOS part has not been run on a Mac yet.
