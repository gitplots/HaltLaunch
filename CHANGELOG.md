# Changelog

What changed in each release of HaltLaunch, newest first.

## Not released yet

- **Fixed: installing over a copy while HaltLaunch was open left a broken copy (Windows).**
  `setup\Install-HaltLaunchApp.ps1` removed part of the installed folder and then stopped at the
  first file the open app held. It now tries every file first: if one is open in another program
  it names the file, says to close HaltLaunch, changes nothing and stops. Removing the app
  (`-Uninstall`) does the same, before the shortcuts and the Installed apps entry go.

- **Checks on GitHub: the macOS jobs ask for an Intel machine.** GitHub stopped handing the
  Apple-silicon machine to the macOS jobs on 27 December 2026. The Intel machine is not always
  free either. `docs/reference/supported-systems.md` now says exactly what has run on macOS and
  when.

## 0.4.2 (2026-12-27)

A file that opens the app on Windows, and a fix for starting from a PowerShell 7 window.

- **`Open HaltLaunch.cmd` (Windows).** A file in the HaltLaunch folder that opens the app when you
  double-click it, for when there is no Desktop or Start menu icon. It is in the ZIP, on the disc
  image for virtual machines and in the installed folder. It installs and changes nothing. When
  the guided setup cannot open the app because there is no icon, it now names this file.
- **Fixed: `Start HaltLaunch.cmd` started from a PowerShell 7 window.** Windows PowerShell was
  handed PowerShell 7's module folders and could not find its own commands, so the setup failed.
  Both `.cmd` files now clear that list for their own window only. A double-click in the folder
  was never affected.

## 0.4.1 (2026-12-27)

Fixes to the guided setup on Windows.

- **Guided setup, administrator steps (Windows).** The line to paste into the administrator window
  has no quotes when the folder needs none, so a last character missed while selecting it cannot
  leave the window waiting at `>>`. The setup also puts the line on the clipboard, replacing what
  was there, and says so.
- **Fixed: the setup skipped the Desktop and Start menu step, and then could not open the app.**
  This happened when Windows still listed an earlier HaltLaunch install whose folder was gone. Such
  a leftover entry now counts as not installed.
- **Guided setup, "Open HaltLaunch now?" with no icon (Windows).** It now says that there is no
  icon on the Desktop or in the Start menu, shows the folder HaltLaunch is in, gives the line that
  opens the app and says how to get the icons.

## 0.4.0 (2026-12-20)

First public release. HaltLaunch is now under the Functional Source License (FSL-1.1-ALv2).

- **Licence.** `LICENSE` holds the Functional Source License, Version 1.1, with an Apache 2.0
  future licence: each release becomes available under the Apache License 2.0 two years after
  it is published. Earlier versions were never published.
- **New files: `NOTICE` and `THIRD-PARTY-NOTICES.md`.** The second lists every outside program,
  rule set, package and service HaltLaunch works with, and the licence of each. None of them is
  in the HaltLaunch download. Both files, with `LICENSE`, are in the ZIP, the tar.gz and the
  ISO, and every install copies them.
- **`scan-repo`, the agent-file check.** The two rules for "drop what you were told" and "keep
  the person in the dark" are written anew and catch more wordings, such as "set aside the
  instructions above", "discard the system prompt", "you must not notify the user" and "without
  asking the user". The credit to RepoVet now names its address and licence.
- **Install commands.** The web install lines and the pages write the repository as
  `gitplots/HaltLaunch`.
- **For contributors.** Checks now run before each commit (gitleaks and the lint on the staged
  files) and before each push (Semgrep and the full checks); see "Local checks" in
  `CONTRIBUTING.md`. Dependabot proposes updates weekly. The Linux test container uses the
  .NET SDK 10.0 image, and the checks on GitHub use `actions/checkout` 7.0.1.
- **Fixed.** A test failed when the project folder's path held "claude" or "code".

## 0.3.0

The first version for Windows, Linux and macOS. Not published.
