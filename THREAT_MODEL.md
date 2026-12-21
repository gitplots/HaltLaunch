# Threat model

This page says what HaltLaunch is meant to protect against, what it is not, and what it
trusts. Read it before you rely on a result.

## Who it is for

One person on their own Windows PC who is about to run something they did not write: a
project from GitHub, an installer, a Python package, an AI model, a browser or editor
extension, or an MCP server.

## What it tries to catch

- **Code that runs by itself.** Install scripts, files that run when a folder is opened,
  hooks and configuration that start a program without you asking.
- **Known-bad packages and files.** Packages with known vulnerabilities or known malware,
  and files whose fingerprint is known to be malicious (hash lookups only, and only with the
  add-ons that do them).
- **Look-alikes and unpinned downloads.** Package names that imitate well-known ones, and
  downloads that are not pinned to an exact version.
- **Changes after an install.** `baseline` and `post-run-check` show what an install added:
  new startup items, scheduled tasks, services and programs.
- **A lockdown that has slipped.** `lockdown-audit` reports settings that no longer match
  what was set up.
- **Things already on the PC.** `scan-system`, `audit-extensions` and `audit-mcp` list what
  is installed and say what is unknown.

## What a result means

- **GO** means the checks that ran found nothing worrying. It does not mean the item is safe.
- **GO (basic check)** means some checks were left out because an add-on is not set up.
  HaltLaunch names them before the check and under the verdict.
- **INCOMPLETE** means something could not be checked. A check that could not run is never
  counted as a pass.
- **CAUTION** and **STOP** mean something was found. Read it before going on.

See [what the verdicts mean](docs/reference/reports-and-verdicts.md).

## What HaltLaunch does not protect against

- **New or well-hidden malware.** The checks look for known patterns and known-bad items.
  Code written to look ordinary can pass.
- **Something that is already running.** HaltLaunch is not an antivirus and does not watch
  programs while they run. Keep your antivirus on.
- **An attacker who already controls the PC or your account.** They can change HaltLaunch,
  its settings and its reports.
- **Escape from a container or a virtual machine.** `run-isolated` relies on Docker or
  Windows Sandbox to keep a program sealed off. A flaw in those is outside HaltLaunch.
- **Your own decisions.** Accepted findings, overrides and sandbox mode are there so you can
  go ahead at your own risk. HaltLaunch records them and shows them; it does not stop you.
- **The gaps on the [known gaps](docs/reference/known-gaps.md) page.**

## What it trusts

- Windows, Windows PowerShell and the account you are signed in to.
- The tools it calls, at the versions it pins: Safe Chain, OSV-Scanner, pip-audit, ModelScan,
  Docker, and the registries and services they ask.
- The antivirus on the PC, which it asks about a file you check. It is asked through
  Windows' own scan interface (or, for Microsoft Defender, its own command-line scan, told to
  remove nothing); nothing leaves the PC. "Not flagged" is not proof of safe. HaltLaunch
  never adds an antivirus exclusion and never changes an antivirus setting.
- ClamAV, when you set up its add-on and choose it: the program (the pinned version, from
  ClamAV's own releases, fingerprint checked by winget) and the definitions its updater
  fetches from ClamAV's server. HaltLaunch passes it only scanning options, never one that
  removes or moves a file.
- The online services it asks about an item, when their add-on is set up. Only names,
  versions and fingerprints are sent. Files are never uploaded.
- GitHub, for one question: is there a newer HaltLaunch? The app asks at most once a day
  (the UpdateCheck setting switches that off). Only the version, the date and the name of
  the ZIP are read from the answer; nothing is downloaded or installed by itself.
- Its own files. The first start unmarks only HaltLaunch's own folders, and anything that
  runs with admin rights is copied to a folder only an administrator can change.

## Rules it keeps

- It reads by default. Anything that changes the PC asks first and says what you give up.
- It never asks for admin rights by itself. Admin steps are scripts you read and run in an
  admin window.
- Secrets are typed into hidden prompts and stored by Windows, never in files or logs.
- Text that comes from a scanned item is treated as untrusted and cleaned before it is
  shown, so it cannot pose as HaltLaunch's own words.
- Known malware is never installed, except inside a throwaway sandbox you have declared.

## Reporting a problem

See [SECURITY.md](SECURITY.md).
