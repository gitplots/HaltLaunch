# Reporting a security problem

HaltLaunch is a security tool, so a flaw in it matters. Thank you for telling us.

## How to report

Report it privately, not in a public issue:

1. Open this project's page on GitHub.
2. Choose the **Security** tab, then **Report a vulnerability**.
3. Say what you did, what you expected and what happened. Add the HaltLaunch version (the
   `ModuleVersion` line in `HaltLaunch\HaltLaunch.psd1`) and your Windows version.

Please do not attach real malware, real secrets or real personal data. A description, or a
harmless stand-in file that shows the same behaviour, is enough.

## What counts

- A check that reports GO for something it is documented to catch.
- A way to make HaltLaunch run, install or change something without the person's yes.
- A way for a scanned item to put misleading text in a report or in the app.
- A secret (a key or a password) written to a file, a log or the screen.
- A scheduled task, setup script or admin step that gives more access than its page says.

## What does not count

- Something on the list of [known gaps](docs/reference/known-gaps.md) or in the
  [threat model](THREAT_MODEL.md) under "What HaltLaunch does not protect against".
- A flaw in a tool HaltLaunch calls (Safe Chain, OSV-Scanner, Docker and others). Report that
  to its own project. Tell us too if HaltLaunch should warn about it.

## What to expect

This is a small project run in spare time. There is no paid support and no promised reply
time. Reports are read, real problems are fixed in the next version, and the fix is named in
the release notes. Only the latest version gets fixes.
