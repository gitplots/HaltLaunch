# Sandbox mode

Sandbox mode is for a machine you can throw away, such as a virtual machine or Windows Sandbox.
You declare it. It changes one thing: where HaltLaunch would refuse an install because of a
STOP finding, it asks instead. Today that is `check-pip -Install` and
`scan-repo -InstallDependencies`.

**Turn it on** (a person at the keyboard, normal user window):

```powershell
.\setup\Set-HaltLaunchSettings.ps1 -SandboxMode On
```

It says what you give up and asks you to type exactly `this machine is a throwaway sandbox`.
HaltLaunch then looks, read-only, at what kind of machine this is. On a normal PC it says
"This looks like a normal PC with your real files" and asks for the phrase a second time. That
is a warning, not a lock: you have the final say.

**Turn it off**, or check it: `-SandboxMode Off`, `-SandboxMode Status`. Turning it off only
makes HaltLaunch stricter, so it asks nothing.

**While it is on.**

- A STOP finding stops an install with a question that names it, instead of a refusal. It asks
  once per run for the STOP findings that are not known malware. The answer is No unless you say
  yes. If you say yes, the report says "You said yes to installing in SANDBOX MODE despite: ...".
  That says only what you answered: the NOT CHECKED question, the install's own question and
  Aikido Safe Chain can still stop the install, and then the report says nothing was installed
  and why.
- Every result is marked `SANDBOX MODE` with the day it ends: the console, text and JSON
  reports, alert emails, the dashboard and the app. The weekly review says it is on.
- **Known malware** (a package on a malware list) is only ever offered on a virtual machine or
  Windows Sandbox, never on a physical or unknown machine. It is a separate question, and you
  must type `install known malware in this sandbox`. Aikido Safe Chain still runs for the
  install and may still block it: HaltLaunch never turns Safe Chain off. If it blocks, the
  report says "You said yes; Safe Chain still blocked <package>" and that nothing was installed.
  A machine counts as a virtual machine when the firmware reports a Hyper-V, VMware, VirtualBox,
  QEMU, KVM, Xen, Parallels, Bochs or Amazon EC2 machine, or Google Compute Engine (a
  Google-made physical PC is a normal PC).

**What never changes.** The verdict stays STOP on screen and in every report. Findings are not
hidden. NOT CHECKED items are not touched by it: the question about them is the same as
without it. A scheduled run (the watcher, the weekly review) gets No and can never turn it on.

**How long it lasts.** `SandboxDays` days (7 by default, 30 at most), or until you turn it off.
It is stored encrypted for your Windows account on this PC, not in `settings.json`, so a
copied settings file, or a virtual machine image copied under another account, does not carry
it along, and it cannot be switched on by editing a text file.

**Not proven live:** nothing in this part has been exercised for real by the developer. No real
sandbox declaration has been made, the machine-kind detection has only run against made-up
values (never a real virtual machine or Windows Sandbox), no install has gone ahead under it,
and the typed question has only been shown in tests.

