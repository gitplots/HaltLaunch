# Safe box

This add-on lets you run or open something risky sealed off from the rest of your PC. There are two
ways to get one. You need only one of them.

## What it lets you do

- `run-isolated <folder> -Command "<command>"` (the app's "Run a folder in a throwaway container"
  task on the Isolate screen) runs a folder's code in a throwaway [container](../glossary.md): no
  network, the folder read-only, not as an administrator, with memory and time limits. The output
  goes into the report, and the container is deleted afterwards.
- `run-isolated <folder> -Sandbox` (the "Open a folder in Windows Sandbox" task) opens a clean,
  throwaway Windows with the folder shown read-only on its desktop and no network. You try things
  there by hand.

Without a safe box, the tasks that need one do not start. The app says "This needs the Safe box
add-on" and what it does, and the result is never shown as `GO (basic check)`. See
[basic check](../glossary.md).

## What it installs, and from where

HaltLaunch installs nothing for this add-on. Choose a route:

- **Docker Desktop.** You install it yourself from Docker's own page
  (https://www.docker.com/products/docker-desktop/). HaltLaunch never installs it and never starts
  it.
- **Windows Sandbox.** It is a Windows feature, switched on by the administrator script
  `setup\Enable-Isolation.ps1`. It exists only on Windows Pro and Enterprise, not on Windows Home.
  Switching it on needs an [admin window](../glossary.md) and a restart.

What you give up with Windows Sandbox: a Windows feature is switched on, which takes a little disk
space. What you give up with Docker Desktop: whatever Docker's installer asks you.

## What you need first

- For Docker: a PC that can run Docker Desktop. It must be running when you use the safe box.
- For Windows Sandbox: Windows Pro or Enterprise, and about a minute to restart afterwards.
- No account for HaltLaunch.

## Set it up

Either way makes Safe box Ready. The guided setup and the app's Set up card show both, with what each
gives you.

**Docker Desktop.** Install it from the page above, then start it. HaltLaunch shows you the link and
a Copy button but never installs it. As soon as the `docker` command is found, Safe box shows Ready.

**Windows Sandbox.** This step needs an administrator window. HaltLaunch never runs it for you.

1. Press the Windows key, type PowerShell, right-click Windows PowerShell and choose Run as
   administrator. Confirm the Windows prompt.
2. Paste this line, with `<folder>` replaced by the folder you extracted HaltLaunch into, and press
   Enter. The guided setup prints this line with your real folder.

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Enable-Isolation.ps1'
```

3. The script lists what it will change and asks. Answer, then restart Windows when it tells you to.
   Nothing is switched on until you restart.
4. Close the administrator window.

Without Docker Desktop the guided setup and the Set up card still offer this Windows Sandbox step:
the app only shows the line with a Copy button, and the guided setup prints it. Neither runs it.

Not proven live: no step on this page has been done for real on a clean PC. The administrator
script has been read and parsed in tests only. It has never been run by a person for this page.

### On Linux and macOS

Safe box is Docker only there (Windows Sandbox is part of Windows). You install Docker yourself
from its maker or your package manager; HaltLaunch has no step of its own for it.

## Check it worked

- After the restart, open the app's Set up screen: Safe box shows Ready. Or run
  `.\setup\Start-HaltLaunchSetup.ps1 -Status` and read `Safe box   found`.
- For Docker: run `docker version` in a PowerShell window; it prints a Client and a Server part
  when Docker Desktop is running.
- For Windows Sandbox: "Windows Sandbox" appears in the Start menu.

### Repair it

If Safe box shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Safe box and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
For Windows Sandbox it is an administrator step, so the app only shows the line to copy and runs nothing; for Docker Desktop there is nothing to repair here (start it, or install it again from Docker).

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

For Windows Sandbox, open an administrator window as above and paste:

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Enable-Isolation.ps1' -Remove
```

It lists what it will switch off and asks first. A restart is needed before it counts. Docker
Desktop on WSL2 is not affected. To remove Docker Desktop, use Windows' Installed apps.

Not proven live: `-Remove` has not been run for real. It was tested with stand-ins for the Windows
features only.
