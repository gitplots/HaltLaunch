# Package protection

This add-on blocks known-bad npm and Python packages while they install, using Aikido Safe Chain.

## What it lets you do

When you install packages with npm or pip in a PowerShell or Git Bash window, the download goes
through Safe Chain first. It refuses a package that is on a known-malware list, and one that is
newer than 48 hours (not known to be bad, just too new to trust). When it blocks one, HaltLaunch
reports the package, the version and the reason ("malware feed" or "age block").

Without it, the PC lockdown check cannot say whether installs are protected. It says so first and
writes `(basic check)` beside the verdict. See [basic check](../glossary.md).

## What it installs, and from where

- Aikido Safe Chain, from npm (registry.npmjs.org), for your account, with `--ignore-scripts`,
  into `%APPDATA%\npm`. The version is the one pinned in `HaltLaunch\Data\prerequisites.json`;
  each version is checked against a 48-hour cooldown before it is installed.
- A second, separate step (`-SetupShell`) runs `safe-chain setup`. It adds one line to your
  PowerShell profile and one to your Git Bash startup file (`~/.bashrc`), after showing them and
  asking. It backs each file up first.

What you give up: your shell startup files change. A new PowerShell or Git Bash window starts a
little slower. Package versions newer than 48 hours are hidden from installs. An install fails
when Safe Chain blocks a package. It does not cover WSL, cmd.exe or anything started with
`-NoProfile`.

## What you need first

- Node.js (it brings npm). HaltLaunch never installs it. Get it from
  https://nodejs.org/en/download. Without it, the setup says "npm (Node.js) is not on this PC, so
  Aikido Safe Chain was not installed" and stops.
- No administrator window and no account.

## Set it up

The easiest way: in the app, choose Set up and press Set up on the Package protection card. A
PowerShell window opens and runs the two steps. Each one lists what it will do and asks.

Or type the two lines yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Install-Prerequisites.ps1 -Only SafeChain
.\setup\Install-Prerequisites.ps1 -Only SafeChain -SetupShell
```

Add `-WhatIf` to see the plan without changing anything. Then open a NEW PowerShell window:
the change only reaches windows opened after it.

Not proven live: the two steps have been run only with stand-ins in tests, not on a fresh PC.

### On Linux and macOS

The same two steps with `pwsh -NoProfile -File ./setup/Install-Prerequisites.ps1`. Safe Chain adds
its line to the start-up files of the shells it finds (bash, zsh, fish and PowerShell); the files
that exist are copied to HaltLaunch's backups folder first. If npm says it may not write to its
folder, do not use sudo: give npm a folder of your own (`npm config set prefix ~/.local`) and run
the step again. This part is tested with stand-ins only; it has not been run for real there.

## Check it worked

In a new PowerShell window, run `npm safe-chain-verify`. You should see:

```
OK: Safe-chain works!
```

Aikido also publishes a harmless test package that should be blocked: `safe-chain-test`
(try to install it with npm and expect a block message).

Or press the "Test Safe Chain" task on the app's Settings screen, or run `Test-HLSafeChain` in
the "HaltLaunch commands" window. The Set up screen shows Package protection as Ready.

### Repair it

If Package protection shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Package protection and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
It shows the installed Safe Chain next to the pinned version and asks before it installs again; the second step (`-SetupShell`) switches it on in your shells again and asks first.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Install-Prerequisites.ps1 -Only SafeChain -Remove
```

It lists what it will remove and asks (the default is No). On a yes it runs `safe-chain teardown`
when your startup files carry its lines, then `npm uninstall -g @aikidosec/safe-chain`, and records
the add-on as turned off. You can also undo only the shell change with `safe-chain teardown`.

Claude Code has its own separate hook for the same job. It is not part of this add-on. See
[the Claude Code hook](../reference/claude-code-hook.md).

Not proven live: the remove switch has been run only with stand-ins in tests.
