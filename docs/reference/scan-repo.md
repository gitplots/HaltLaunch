# scan-repo notes

- **Severity.** Red: an install script, Makefile target or VS Code task that downloads and
  runs code; a VS Code task that starts when the folder is opened; setup.py that decodes or
  downloads code and runs it; a dependency OSV lists as malware. Amber: scripts that run by
  themselves on `npm install`, any setup.py, unusual Python build backends, git/URL
  dependencies, pipe-to-shell instructions in a README, known vulnerabilities.
- **What leaves the PC.** Package names and versions only, to osv.dev, registry.npmjs.org and
  pypi.org. Never your files. `-SkipOnline` sends nothing. Because you switched those lookups off
  yourself, `-SkipOnline` prints no "basic check" notice and the verdict is not marked
  `(basic check)`; a Gap line in the result says "Online lookups were skipped (-SkipOnline)".
- **A repo cannot switch the checks off.** OSV-Scanner is given HaltLaunch's own empty config
  (a repo's `osv-scanner.toml` could hide vulnerabilities), and npm audit is pinned to the
  official registry (a repo's `.npmrc` could point elsewhere).
- **npm audit needs a lockfile;** without one it is skipped and says so. **pip-audit** only
  checks exactly pinned lines (`name==version`) and never asks pip to resolve anything,
  because resolving can run package build code.
- **The antivirus folder scan.** With the [Antivirus scan (ClamAV)](../addons/clamav.md) add-on
  set up and chosen (the `AntivirusScan` setting), scan-repo has ClamAV scan every file in the
  folder on your PC: a detection is red, nothing flagged is information only. With the
  default, `Installed`, the folder scan is by hand: the antivirus on a PC has no command-line
  scanner a normal user can call for a whole folder, so scan-repo prints the steps instead.
- **Malware patterns.** With the [Malware patterns](../addons/malware-patterns.md) add-on set up,
  YARA-X matches every file in the folder against the YARA Forge core rules on your PC. A
  match is red and names the files and rules; a file it could not open is NOT CHECKED.
- **`-InstallDependencies` installs npm packages only**, into `node_modules` in that folder,
  with install scripts off. What you give up: packages that need a build step do not work
  until you run `npm rebuild <name>` yourself. Undo: delete `node_modules`. Python
  dependencies are left to `check-pip`.
- **AI agent files (added 2026-12-17).** `scan-repo` reads the files an AI coding agent
  treats as instructions (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`,
  `.windsurfrules`, `.clinerules`, Copilot instruction files, rule, command, agent and skill
  files under `.claude`, `.cursor` and `.windsurf`) and the settings files that can start
  programs (`.claude\settings.json`, `.mcp.json`, and the Cursor, VS Code and Gemini MCP
  files). It uses fixed rules, not an AI model, and every agent is treated the same way.
  - **Red (STOP, cannot be accepted):** text a person cannot see. That is invisible "tag"
    characters or direction-changing characters in an instruction file or a README, and an
    HTML comment that holds a steering phrase, a command, a git or shell action or a secret
    word (a comment inside a code block is shown when the file is displayed, so it does not
    count as hidden).
  - **Amber (CAUTION, can be accepted):** other invisible characters; a steering phrase in
    plain sight (ignore earlier instructions, do not tell the user, send a secret somewhere,
    switch a protection off); a download-and-run command; a long encoded block; Claude Code
    hooks; settings that allow commands without asking (any Bash or PowerShell rule that
    allows everything, or a default mode other than `default` or `plan`) or switch on all
    project MCP servers; other Claude settings that start a program by themselves (a status
    line command, `apiKeyHelper`, AWS and OpenTelemetry helpers), set environment variables,
    switch on plugins or add plugin sources; MCP servers, each listed with the command it
    starts; a hidden comment that holds only a web address or is 12 words or longer.
  - **Information:** agent files are present and nothing above was found. The files are
    listed so you can read them before you open the folder with an agent.
  - **NOT CHECKED:** a file that is too large, cannot be read or is not valid JSON, and
    files beyond the limit (50, the `AgentFileLimit` setting), and a link (junction or
    symbolic link) that is an agent file or sits in an agent folder such as `.claude`,
    because links are not followed.
  - Hidden characters are shown as `<U+XXXX>` markers, never raw. Values that look like
    secrets (`NAME=value` with a name like token, key or password, Bearer tokens, well-known
    token formats, header and environment arguments) are replaced by `<hidden>` wherever
    HaltLaunch prints a server, hook or setting.
  - **Accepting.** `scan-repo <folder> -Accept <id> -Reason "<why>"` accepts one amber
    finding, and `-Unaccept <id>` takes that back. The acceptance is tied to the exact text
    that was found, so it stops applying when that text changes. The same file name in
    several repos can be accepted separately: each acceptance holds for its own content, and
    `-Unaccept` removes only the one that matches what is in the run.
  - **Credit.** The idea comes from RepoVet (https://github.com/m3xXmo0/repovet, MIT). No
    RepoVet code is used.
  - **Limits.** Fixed rules miss wording they do not list, so a clean result does not prove
    an agent file is harmless. `check-repo` does not look at these files yet. Not proven
    live: it has been run on HaltLaunch's own folder and on test folders, not yet on a real
    repo from someone else.
- **Not covered:** folders skipped on purpose while listing files (`.git`, `node_modules`,
  virtual environments). That is not a gap. Files over 2 MB, files that cannot be read,
  anything past the first 50,000 files, and more than 30 README files are NOT CHECKED
  findings and give INCOMPLETE. Those three numbers are the defaults of settings (see
  [Settings](settings.md)).
- **When a tool is missing or fails.** If OSV-Scanner is not installed, fails or runs out of
  time, or npm audit or pip-audit fails on a file, that is NOT CHECKED (INCOMPLETE). For
  pip-audit that includes running out of time and any answer that is not its JSON report
  (for example when the network is down). The one exception is pip-audit saying a line is
  not pinned (`name==version`): that file is only information, because pip-audit never
  checks such files. A repo with no lockfile, so that npm audit has nothing to look at, is
  only information. In scan-system the global Python package list is pinned line by line,
  so any pip-audit failure there is NOT CHECKED.
- **Test samples.** The tests need example "download and run" command lines. They are not
  stored in the repo: `tests\RepoScan.Tests.ps1` joins each one from small pieces when the
  tests run and writes any sample file into Pester's temporary `$TestDrive`. This is so the
  repo holds nothing an antivirus pattern matches. No antivirus exclusion is used.

