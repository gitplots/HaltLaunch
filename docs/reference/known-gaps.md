# Known gaps

- The audit policy is checked against ONE list of 7 settings, whichever way it is read
  (directly in an admin window, or from the weekly admin task): Logon (Success and Failure),
  Credential Validation, User Account Management, Security Group Management, Audit Policy
  Change, Process Creation, Other Object Access Events. The admin task's file records every
  setting, so Logon set to Success-only is caught both ways. A results file from the older
  SYSTEM script (before 2026-12-14) only lists what is "No Auditing"; with such a file the
  audit policy is amber "could NOT be confirmed" until you run
  `setup\Register-HaltLaunchTasks.ps1` again in an admin window.
- The Security log size and audit policy cannot be read without admin. In a normal window
  lockdown-audit reports them as "not checked (a normal window is not allowed to read it)" until the weekly admin task (see [Automation notes](automation.md))
  collects them. In an admin window (one you open yourself) it reads both directly: it runs
  `auditpol /get /category:*` and reports Logon/Logoff (Logon must be "Success and Failure"),
  Account Logon, Account Management and Policy Change. The audit-policy check reads auditpol's
  English output; on a non-English Windows it reports "could not be read".

- **Safe Chain 1.5.31 PowerShell wrapper bug (found 2026-12-14, still the latest version).**
  When a wrapped command (`npm`, `pip`, `python`, ...) is followed by `;` and more on the SAME
  line, or sits inside `{ }`, the wrapper passes the rest of the line to the first command as
  well. `python -m pip install --upgrade pip==26.3.1; python -m pip --version` therefore fails
  with "no such option: -m"; with `npm install x; npm test` the words after `;` would be taken
  as package names. `|` and `&` are handled; `;` and `}` are not. It is Safe Chain's own
  script (`%USERPROFILE%\.safe-chain\scripts\init-pwsh.ps1`, identical to the one in the npm
  package), not the profile or HaltLaunch. Installs are still scanned.
  - Put each npm / pip / python command on a line of its own, or call Safe Chain directly.
  - To upgrade pip through Safe Chain, each on its own line:
    `check-pip pip` (vet the version first), then
    `safe-chain python -m pip install --upgrade pip==<version>`, then `python -m pip --version`.
    (The plain `pip` form cannot replace pip.exe while it is running, so use the
    `python -m pip` form.)
  - `python.exe`, `py` and a full path to python.exe are NOT wrapped: they skip Safe Chain.
    pip's own "To update, run: python.exe -m pip ..." hint is such a command.
  - lockdown-audit now tests `python -m pip` through Safe Chain and tests the wrapper for this
    bug (amber `safe-chain-wrapper-rest-of-line` while it is present).
- Safe Chain's shell switch-on does not reach WSL, cmd.exe, or shells started with `-NoProfile`.
- Claude Code's own Bash and PowerShell tools do not load your shell profile, so they are not
  covered by the switch-on (checked 2026-12-13). The [Claude Code hook](claude-code-hook.md) closes most of
  this gap. HaltLaunch's own installs call Safe Chain directly, so they are covered either way.
- The hook does not catch installs hidden inside a script file that Claude runs, or `uv run`.
- **The ClamAV add-on and the antivirus already on your PC.** ClamAV's definition files hold the
  patterns of known malware, so another antivirus (Bitdefender, Microsoft Defender and others) may
  flag or remove them in `%LOCALAPPDATA%\HaltLaunch\clamav\database`. HaltLaunch never adds an
  antivirus exclusion. If that happens, the ClamAV scan reports NOT CHECKED or "no virus
  definitions yet"; choose `Installed` for the `AntivirusScan` setting, or decide for yourself
  whether to allow that folder in your antivirus. On the PC this was built on (Bitdefender on)
  the definitions were not flagged.
- **Your antivirus usually gets to a bad file first.** With real-time protection on, a known-bad
  file is removed or blocked the moment it is written or read, before ClamAV sees it. The check
  then reports that the file could not be read or is gone. That is your antivirus working.
- **On, and up to date, are what Windows reports.** The line on the Settings screen comes from
  Windows Security Center, where each antivirus registers itself. HaltLaunch does not check the
  antivirus itself, a product that does not register is not shown, and Windows Server has no
  Security Center to ask.
- **Microsoft Defender's command-line scan is only partly proven live.** The PC this was built
  on runs another antivirus, so Defender is off there. Proven: with Defender off its program
  fails, HaltLaunch reads that as "could not be asked" and falls back to Windows' scan
  interface. Not proven: a real answer (clean or detection) from a PC where Defender is the
  antivirus; that part is built from Microsoft's documentation and tested with a stand-in.
- **A file that disappears is not always malware.** If you move or delete the file yourself
  during a check, the result is the same red finding.
- **ClamAV knows less Windows malware than the antivirus already on a Windows PC**, and each scan
  takes a few seconds because the definitions are loaded every time. Treat it as a second
  opinion. Not flagged is never proof of safe.
- **Malware patterns (YARA-X) finds only what someone has written a rule for.** No match is never
  proof of safe. One rule can be wrong, which is why a match can be overridden. The rule file
  holds the patterns of known malware, so the antivirus on your PC may flag or remove it;
  HaltLaunch never adds an exclusion, and a check then says NOT CHECKED. A later rule file is
  checked against the fingerprint GitHub publishes for it, which comes from the same place as
  the file: that catches a damaged download, not a release that was bad from the start. The
  wait (`PackageCooldownHours`) is the guard against that.
- **What a program can do (capa) sees only the code that is in the file.** A packed program and
  a downloader show little, which is not proof of safe. capa cannot read Mac programs, and a
  large program can take longer than the limit (`ProgramAbilitiesSeconds`): both are NOT
  CHECKED. capa has no rule for "encrypts files in bulk", so that is not shown as a caution.
- **Container image scan (Grype) knows only published weaknesses in packages it can list.** A
  program copied into an image by hand is not seen. Its database must be newer than
  `ImageScanDatabaseMaxAgeDays`; older, or missing, is NOT CHECKED.
- **Windows on ARM.** The makers of capa and Grype publish no program for it, so those two
  add-ons cannot be set up there and their checks stay left out ("basic check").
- **The three add-ons above are proven on Windows 11 and on Ubuntu, not on a Mac.** Not seen
  for real anywhere yet: a match by one of the real YARA Forge rules (only by a made-up rule),
  a program with one of capa's caution abilities, and an image with a weakness Grype marks as
  known to be used in attacks. Those paths are tested with stand-ins.
- **Fixable weaknesses in a container image do not change the result.** The official Node and
  Python images pinned on 2026-12-20 were one day old when Grype read them, and both still had
  Critical or High weaknesses with a fix (in the system's OpenSSL, in the `tar` package inside
  npm, and, in the images HaltLaunch builds, in a package Safe Chain brings along). A caution
  on every run would stop meaning anything, so they are listed as information. Only a weakness
  known to be used in attacks is red. What you give up: a serious, fixable weakness in an
  image is something you have to read in the list; the verdict does not point at it.
- **scan-repo with `AntivirusScan` set to `Installed` is still by hand**: Windows' scan interface
  takes one file at a time, and handing it every file of a project is not built.
