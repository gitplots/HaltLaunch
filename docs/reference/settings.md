# Settings

A setting is a number or a choice you can change, such as how many days the dashboard shows.
HaltLaunch reads your settings from one file for your account:
`%LOCALAPPDATA%\HaltLaunch\settings.json`. The file does not exist until you change a
setting. With no file, every value is the default and nothing extra is printed. The file holds
only what you changed.

## Changing a setting

Use the settings script. Run it as your normal user (it refuses an admin window):

```powershell
.\setup\Set-HaltLaunchSettings.ps1                                 # show every setting; changes nothing
.\setup\Set-HaltLaunchSettings.ps1 -Name DashboardDays -Value 60   # set one
.\setup\Set-HaltLaunchSettings.ps1 -Name OllamaCheck -Value off    # a weaker change: it asks first
.\setup\Set-HaltLaunchSettings.ps1 -Name DashboardDays -Reset      # back to the default
```

What it does:

- **With no parameters it only shows.** For each setting: the value now, the default, what is
  allowed and what it does. Then whether sandbox mode is on, and the overrides in force.
- **`-Name <setting> -Value <value>`** shows the old value, the new one, the default and what is
  allowed, then writes it. A number is typed as digits (`60`). A yes/no setting takes `on`,
  `off`, `true` or `false`. A choice can be typed in any case. A folder is a full path to a
  folder that exists on a local drive.
- **A value that is not allowed is never written.** The script says why and changes nothing.
  If `settings.json` cannot be read, the script will not overwrite it; fix or delete the file
  first.
- **A change that makes a check weaker asks first.** It says in a sentence or two what you give
  up, and the answer is No unless you say yes. Moving a value towards stricter never asks. These ask: any change to `WatchFolder`, `CodeFolder`, `MailServer` or `OllamaPort` (HaltLaunch cannot tell whether the new one is checked as well); a value below the default for `AgentFileLimit`, `RepoFileLimit`, `MaxFileSizeMB`, `ReadmeLimit`, `LockfileLimit`, `RequirementsLimit`, `NewItemsListed`, `WeeklyReviewDays`, `PackageCooldownHours`, `VirusTotalPerScan` or `VirusTotalPerDay`; a value above the default for `OverdueDays`, `ImageScanDatabaseMaxAgeDays`, `OverrideDays` or `SandboxDays`; `OllamaCheck` or `DesktopNotices` off; `AlertEmailLevel` set to `Stop`; and `MailPort` set to 465. These never ask: `AntivirusName`, `ReportFolder` (it only moves where new reports go and prints a note), `DashboardDays`, `IsolatedRunMinutes`, `IsolatedRunMemoryGB`, `ProgramAbilitiesSeconds` and any other `MailPort`.
- `-Name ReportFolder` says old reports stay where they are and are no longer shown.
  `-Name MailServer` says the mail password must be entered again for the new server
  (`.\setup\Set-HaltLaunchSecrets.ps1`). `-Name MailPort -Value 465` warns that it will not
  work: HaltLaunch starts TLS after connecting, and port 465 expects it from the first byte
  (implicit TLS). It asks before writing that one.
- **`-Name <setting> -Reset`** puts one setting back. **`-ResetAll`** puts all back (deletes
  `settings.json`); it asks first.
- **`-SandboxMode On|Off|Status`**, **`-ListOverrides`** and **`-RemoveOverride <id>`** are
  described in [Sandbox mode](sandbox-mode.md) and [Overriding one STOP finding](overrides.md).

You can also edit `settings.json` by hand. HaltLaunch checks it every time it reads it:

```json
{
  "RepoFileLimit": 100000,
  "MaxFileSizeMB": 5
}
```

## Every setting

| Setting | Default | Allowed | What it does |
|---|---|---|---|
| **This PC** | | | |
| `AntivirusName` | Auto | Auto, Bitdefender, Windows Defender, Other, None | Which antivirus the advice names. Auto asks Windows which one is registered. Only advice text changes; no check is added or removed |
| `AntivirusScan` | Installed | ClamAV, Installed, None | Who is asked about a file you check. ClamAV is the free [add-on](../addons/clamav.md) and also scans a project folder for `scan-repo`; Installed asks the antivirus already on this PC; None asks nobody. Moving to None asks first. In the app the three choices read "ClamAV (the free add-on)", "My installed antivirus" and "None", and the line under them shows which antivirus Windows names on this PC, whether it is on and whether it is up to date |
| `ReportFolder` | `Documents\SecurityReviews` under your user folder | an existing folder on a local drive (no network path) | Where new reports are written; the dashboard, weekly review and app read the same folder. Old reports stay where they are and are no longer shown |
| `WatchFolder` | `Downloads` under your user folder | an existing local folder | The folder the download watcher looks at. `scan-system` still looks at the real Downloads folder as well |
| `CodeFolder` | `Projects` under your user folder | an existing local folder | The folder `scan-system` treats as where your code lives |
| `MailServer` | smtp.gmail.com | a host name | Mail server for alert emails. A stored mail password is only ever sent to the server it was entered for. If the server is changed after the password was stored, no alert email is sent and every result carries an amber line, "Alert emails are OFF until you enter the mail password again" (it cannot be accepted: enter the password again with `.\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword`). Spaces are dropped from the password only for smtp.gmail.com; for any other server it is stored exactly as typed |
| `MailPort` | 587 | 1-65535 | Port of the mail server. TLS is always used; 465 (implicit TLS) does not work |
| `OllamaCheck` | true | true, false | Whether `lockdown-audit` checks that Ollama is not open to the network. Off shows one information line saying the check is off |
| `OllamaPort` | 11434 | 1-65535 | The port Ollama is expected to listen on |
| **How much is checked** | | | |
| `RepoFileLimit` | 50000 | 1000-500000 | Most files `scan-repo` looks at in one folder |
| `MaxFileSizeMB` | 2 | 1-50 | Largest file read as text; bigger files are NOT CHECKED |
| `ReadmeLimit` | 30 | 5-500 | Most README and install files read |
| `LockfileLimit` | 5 | 1-50 | Most npm lockfiles given to npm audit |
| `RequirementsLimit` | 5 | 1-50 | Most requirements files given to pip-audit |
| `NewItemsListed` | 15 | 5-200 | New items `post-run-check` lists one by one before the rest become NOT CHECKED |
| `AgentFileLimit` | 50 | 10-1000 | Most AI agent files `scan-repo` reads |
| **Time** | | | |
| `WeeklyReviewDays` | 7 | 1-31 | Days of event logs the weekly review reads |
| `DashboardDays` | 30 | 1-365 | Days of reports the dashboard shows |
| `PackageCooldownHours` | 48 | 0-8760 | A package version younger than this is flagged. 0 turns the too-new check off (the VirusTotal first-seen check and Aikido's own age rule are separate) |
| `OverdueDays` | 8 | 2-60 | Days after which a check, or the admin task's list, counts as overdue |
| `IsolatedRunMinutes` | 30 | 1-1440 | Time limit of a `run-isolated` run |
| `IsolatedRunMemoryGB` | 4 | 1-64 | Memory limit of a `run-isolated` run |
| `ProgramAbilitiesSeconds` | 120 | 30-3600 | Seconds capa may take to read one program for the [What a program can do](../addons/program-abilities.md) add-on. A program that takes longer is NOT CHECKED |
| `ImageScanDatabaseMaxAgeDays` | 5 | 1-30 | Days after which the vulnerability database of the [Container image scan](../addons/image-scan.md) add-on is too old to scan with (5 is also Grype's own limit) |
| **Alerts** | | | |
| `AlertEmailLevel` | AsBuilt | Caution, AsBuilt, Stop | Which results send an alert email. AsBuilt: a red download, an amber or red new model, a red weekly review. Caution: anything amber, NOT CHECKED or red. Stop: only red |
| `DesktopNotices` | true | true, false | Whether desktop notices are shown. Off still shows the two notices that say HaltLaunch could not tell you (a check failed; an alert email could not be sent) |
| **Online lookups** | | | |
| `VirusTotalPerScan` | 20 | 0-200 | VirusTotal lookups `scan-system -Full` makes per run. May not be higher than the per-day number |
| `VirusTotalPerDay` | 200 | 0-500 | VirusTotal lookups `scan-system -Full` makes per day |
| `UpdateCheck` | true | true, false | Whether the app and the guided setup ask GitHub once a day if a newer HaltLaunch exists. Nothing is downloaded. Off: you only learn of an update from `check-update` or the "Check now" button |
| **Overrides** | | | |
| `OverrideDays` | 30 | 1-90 | How many days an override of one STOP finding lasts |
| `SandboxDays` | 7 | 1-30 | How many days sandbox mode lasts |

- **The desktop app's own number boxes** (days of event logs, memory, minutes, VirusTotal lookups) start at the value of their setting, and so does the command line. A number you type in a box, or an explicit command parameter, beats the setting for that one run. The settings themselves are changed on the app's Settings screen or with `Set-HaltLaunchSettings.ps1`.
- **Reaching a limit is still NOT CHECKED.** A setting only moves the limit. When the limit
  that was hit is one you changed, the message names the setting.
- **A bad value never weakens a check.** A value of the wrong kind or outside the allowed
  range, a name HaltLaunch does not know, or a file that is not valid JSON is ignored: the
  default is used and an amber line says what was ignored.
- **A changed setting is never invisible.** Every result (console, saved report, alert
  email, dashboard, app) carries one line: `Settings changed from the defaults: ...`. It is
  information when the change makes checks stricter, and amber (CAUTION) when a change
  makes a check weaker, for example a lower limit.
- **Accepting a weaker setting.** `lockdown-audit -Accept settings-weakened -Reason "<why>"`
  accepts it once. Change a weakened setting again and the line comes back.
- **The weekly admin task never reads this file.** It runs as SYSTEM and keeps fixed values.
- **Secrets are never in this file.** Passwords and keys stay in the encrypted secret store.
- **Not proven live:** the settings file and the script have been exercised by tests only
  (on a throw-away folder). No setting has been changed for real by the developer, so no weaker
  setting has been asked about or accepted for real, and the app has not been run against a
  changed setting.

