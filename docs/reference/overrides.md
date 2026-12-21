# Overriding one STOP finding

Sometimes HaltLaunch says STOP for something you have looked at and decided to live with. An
override lets you say so for that one finding, at your own risk. It does not turn anything off.

**How to do it.** Run the command that found the finding. A STOP finding that can be
overridden ends its "What to do" line with a line you can paste, naming what was checked:
`scan-repo "<folder>" -Override <id> -Reason "<why>"` (`check-pip <name>==<version>`,
`check-installer "<file>"` or `check-installer -WingetId <id>`, `check-model <model>` or
`check-model -Path "<folder>"`, and `check-repo <url>` work the same way). Run the same
command again with that:

```powershell
scan-repo .\some-repo -Override <id> -Reason "I read the script and it is mine"
```

The five commands that take it are `check-repo`, `check-installer`, `check-model`, `check-pip`
and `scan-repo`. HaltLaunch shows the finding again, says what you give up, and asks you to
type exactly `I accept the risk`. Anything else is No and changes nothing.

**What changes.**

- The finding is still shown in full, marked `STOP - OVERRIDDEN BY YOU`, with your reason and
  the day it runs out. It is never hidden and never counts as OK.
- The result can be CAUTION at best, not GO. Any other STOP finding still gives STOP.
- Where HaltLaunch would have refused an install because of that finding, it now asks first
  (the answer is No unless you say yes). If you say yes, the report says "You said yes to
  installing despite your override of: ..." and nothing more at that point. What really happened
  follows: if the install ran, its own lines; if it was stopped later (you said No to the NOT
  CHECKED question or to the install's own question, Safe Chain blocked a package, or it failed),
  a line says nothing was installed and why. The report never says an install "went ahead" that
  did not.
- Alerts follow the CAUTION rule. The weekly review lists every override in force.

**What never changes.**

- A NOT CHECKED item (a check that could not run) can never be overridden.
- Known malware can never be overridden.
- A finding that has no id, or whose content could not be read, cannot be overridden.
- A scheduled run (the watcher, the weekly review) can never create an override. It does
  honour one you made yourself, for the same content, so a result is not STOP in one place and
  CAUTION in another.

**How long it lasts.** `OverrideDays` days (30 by default, 90 at most), or until the content
of the finding changes, whichever is first. Your overrides are stored encrypted for your
Windows account on this PC. A copy of the file on another computer or account does nothing.

**How to end one.** The "What to do" line of an overridden finding ends with
`To end it: scan-repo "<folder>" -RemoveOverride <id>` (any of the five commands, with its own
target), or
without running a check:

```powershell
.\setup\Set-HaltLaunchSettings.ps1 -ListOverrides
.\setup\Set-HaltLaunchSettings.ps1 -RemoveOverride <id>
```

Removing one needs no question: it only makes HaltLaunch stricter.

**Not proven live:** nothing in this part has been exercised for real by the developer. No real
override has been made, no real STOP finding has been overridden, and the typed question has
only been shown in tests (a test version of the app window), never to a person.

