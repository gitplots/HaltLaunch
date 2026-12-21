# Three new optional add-ons: the settled plan

Built on 2026-12-20, after the Linux and macOS port (`docs/port-plan.md`). Run for real on
Ubuntu 24.04 in a throwaway container and on Windows 11 (Windows PowerShell 5.1 and
PowerShell 7, with Docker Desktop); on a Mac only with stand-ins in tests.
This page is not shipped in the download.

What turned out differently from the plan below:

- capa has no rule for "encrypts files in bulk" at the pinned version, and its rules for
  encryption match most ordinary programs. The entry is in `HaltLaunch\Data\risky-abilities.json`
  with no rules, so it is never shown as a caution.
- On Windows on ARM, where capa and Grype have no program, their checks are left out and named
  ("basic check") like any add-on that is not set up, instead of a Gap on every run.
- Grype is never given access to Docker: HaltLaunch has Docker write the image to a temporary
  file, Grype reads that file, and the file is deleted.
- YARA-X ends with exit code 0 even when it could not open something, so what it writes to its
  error output decides whether a scan counts. A file it could not open is a Gap.
- The YARA Forge release of 20261220 was inside the 48-hour cooldown on the build day, so
  20261213 stays pinned.

Semgrep was planned as a fourth add-on and was taken out by the owner on 2026-12-19.

## Rules

- Each add-on follows the existing pattern: off until set up, installed only after a yes,
  pinned, removable, and named under the verdict when missing ("basic check").
- Windows (PowerShell 5.1 and 7), Linux and macOS, through the platform layer.
- Nothing of these tools, their rules or their databases is ever in the repo or the release
  packages. The user's own install downloads them from the official source.
- Each tool runs as a separate process, as the normal user, never elevated, with only the path
  being scanned on its command line.
- HaltLaunch never adds or suggests an antivirus exclusion. A tool or rule file that has gone
  missing after install is a Gap with a plain explanation. Tests never call the real antivirus.
- Product names in plain text; each owner is added to the README trademark line.
- If using a tool the planned way would break its licence, that part is not built.

## Versions and licences (read from the official pages on 2026-12-19)

| Tool | Version | Source | Checked by | Licence |
|---|---|---|---|---|
| YARA-X | 1.25.0 | github.com/VirusTotal/yara-x release | SHA-256 per file | BSD 3-Clause (read in the project's LICENSE file) |
| YARA Forge core rules | 20261213 | github.com/YARAHQ/yara-forge release | SHA-256 | Mixed: each rule set in the file carries its own licence text (the project page shows the Elastic License 2.0 as one example) |
| capa | 10.0.0 | github.com/mandiant/capa release | SHA-256 per file | Apache-2.0 |
| Grype | 0.124.0 | github.com/anchore/grype release | The project's checksums file | Apache-2.0 |

What the licences mean for the build:

- YARA Forge rules are used unmodified and never redistributed, so each rule keeps its author
  and licence. The add-on page tells the user that the rule file holds rules under several
  licences, that some limit use (for example offering them as a service), and where to read them.
- The pinned versions are checked against the 48-hour cooldown again when building starts, and
  the newest stable release at that time is used.

Not available, shown as a named Gap: capa and Grype on Windows ARM.

## The add-ons

| Add-on | Catalog id | Adds to | Module file | Setup and remove | Page |
|---|---|---|---|---|---|
| Malware patterns | `malware-patterns` | check-installer, scan-repo | `HaltLaunch\Private\YaraX.ps1` | `setup\Install-YaraX.ps1` | `docs\addons\malware-patterns.md` |
| What a program can do | `program-abilities` | check-installer | `HaltLaunch\Private\Capa.ps1` | `setup\Install-Capa.ps1` | `docs\addons\program-abilities.md` |
| Container image scan | `image-scan` | run-isolated | `HaltLaunch\Private\Grype.ps1` | `setup\Install-Grype.ps1` | `docs\addons\image-scan.md` |

Each tool is unpacked into the HaltLaunch data folder for one person, without admin, the same
way on all three systems.

## Verdict mapping

| Add-on | Result | Shown as |
|---|---|---|
| YARA-X | A rule matches | Red, with the rule name, its author and its source |
| YARA-X | Scan error, or rules missing | Gap |
| capa | A capability | Info, in plain words |
| capa | A capability on the risky list | Amber |
| capa | A format it cannot read, an error, or a timeout (120 seconds by default) | Gap |
| Grype | Critical or High with a known fix | Info (was Amber; changed by the owner on 2026-12-20, because even day-old official images have some) |
| Grype | In a known-exploited list | Red |
| Grype | Database missing or stale, or a scan error | Gap |
| Any | The add-on is not set up | "basic check", named under the verdict |

Grype scans the image from the host before the container starts. Its own application update
check is switched off (`GRYPE_CHECK_FOR_APP_UPDATE`, read in Grype's configuration reference),
and its database is updated by Grype itself, at most once a day.

The YARA Forge rule file is updated only when the user asks, or at most once a day.

## Free use only

The add-on catalog gets a "free use only" field, shown in the app's Set up screen and on the
add-on's page in one plain sentence. It is set for the VirusTotal lookup, whose code moves into
one file of its own so it can be switched off or replaced without touching anything else.

## Settled on 2026-12-19 (the owner asked for the best choice on each)

1. **Capabilities that count as a caution (Amber) in capa.** Six, and only these; everything
   else capa reports is Info:
   - injects code into another process;
   - records keystrokes;
   - reads stored passwords or other programs' sign-in data;
   - switches off or tampers with security tools;
   - deletes backups or restore points;
   - encrypts files in bulk.
   The list lives in one data file, so it can be changed without touching code, and each entry
   names the capa rule it stands for.
2. **A stale Grype database.** Older than 5 days is a Gap. It is a setting
   (`ImageScanDatabaseMaxAgeDays`, 1 to 30), and 5 days is also Grype's own limit.
3. **Later YARA Forge rule updates.** A new rule file is used only when all of these hold:
   it comes from a release of the YARA Forge project on GitHub; the release is at least as old
   as the cooldown setting (48 hours by default), so a release that was tampered with has time
   to be noticed and withdrawn; its SHA-256 equals the one GitHub publishes for the file; and
   YARA-X can load it without an error. Until then the rule file already in place stays in
   use. The page says plainly that the hash and the file come from the same place.
4. **Known-exploited entries in Grype.** Grype marks them itself (its README lists
   prioritising by the known-exploited list as a feature), so Red comes from Grype's own
   marking. HaltLaunch downloads no list of its own for this.

## Tests for every add-on

On Windows PowerShell 5.1, PowerShell 7 and Linux (macOS in CI): not installed, clean, finding,
tool error, timeout, stale or missing data, tool or rule file gone after install, a format or
system the tool cannot handle, a test that nothing of the tool is in the repo or the packages,
and a test that no download goes around the tool's own updater.
