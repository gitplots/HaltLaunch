# Virtual machines

This add-on lets the HaltLaunch app run its checks inside a Hyper-V virtual machine instead of on your
PC. It needs two administrator scripts, a restart and a sign-out. Most people do not need it.

## What it lets you do

On the app's Machines screen you add the name of a virtual machine, then pick it under "Run on". The
app connects through Hyper-V with no network, loads the HaltLaunch installed in the machine, runs the
one task, and copies the two report files back to `Documents\SecurityReviews_<machine name>` on your
PC. The Dashboard then shows that machine's reports.

Without it, the Machines screen has nothing to run on. The checks that run on this PC are not
affected, and no result becomes a basic check because of it.

## What it installs, and from where

Nothing from the internet. Two administrator scripts change Windows:

1. `Enable-Isolation.ps1 -HyperVOnly` switches on the Windows feature Hyper-V (all parts). It does not
   touch Windows Sandbox. It needs a restart.
2. `Enable-VMAccess.ps1` adds your account to the local group "Hyper-V Administrators". It counts
   after you sign out and in again.

What you give up: Hyper-V can conflict with some other virtualisation software (older VirtualBox or
VMware versions). A member of "Hyper-V Administrators" can control every virtual machine on this
PC without an administrator prompt: start, stop, change, delete, connect to them, and attach
disks to them. So can any program that runs as that account. That is close to administrator
rights on this PC itself, because whoever controls the virtual machines can reach this PC's
disks through them.

## What you need first

- Windows Pro or Enterprise (Windows Home has no Hyper-V).
- A virtual machine of your own in Hyper-V, with HaltLaunch installed inside it for the account you use
  there. Extract the ZIP in the machine, double-click `Start HaltLaunch.cmd` and say yes to adding
  HaltLaunch: that puts it in the place the app looks.
- A **standard** account in the machine. If that account is an administrator the app runs nothing,
  because everything would run elevated in the machine. If the machine refuses a standard account,
  add it to the machine's "Remote Management Users" group.
- An [admin window](../glossary.md) on your PC, for the two scripts.

This add-on is for Windows only: it uses Hyper-V. On Linux and macOS it is not on the list.

## Set it up

These steps need an administrator window. HaltLaunch never opens one and never runs these scripts for
you.

1. Press the Windows key, type PowerShell, right-click Windows PowerShell and choose Run as
   administrator. Confirm the Windows prompt.
2. Paste this line, with `<folder>` replaced by the folder you extracted HaltLaunch into. It lists
   what it will change and asks first. Restart Windows when it tells you to.

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Enable-Isolation.ps1' -HyperVOnly
```

3. After the restart, open an administrator window again and paste this line (add `-WhatIf` first to
   see what it would do). If your administrator window signs in as a different account than the one
   you normally use, add `-UserName` and your normal account.

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Enable-VMAccess.ps1'
```

4. Close the administrator window and sign out of Windows and in again.
5. In the app, open Machines, type the machine's name under "Add a virtual machine (its name in
   Hyper-V)" and press Add.

Not proven live: no virtual machine has been used with these steps for these pages. Both scripts
have been tested only with stand-ins for Windows. It is not verified whether a standard account in the
machine needs the "Remote Management Users" group.

## Check it worked

- The Set up screen shows Virtual machines as Ready (it needs the sign-out and sign-in first). Before
  that it says this sign-in is not in the Hyper-V Administrators group yet.
- On the Machines screen your machine is listed. Pick it under "Run on" and run a task. The result's
  reports appear under `Documents\SecurityReviews_<machine name>`.

### Repair it

If Virtual machines shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Virtual machines and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
Its steps are administrator steps, so the app only shows the lines to copy and runs nothing.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

In an administrator window, paste these two lines one after the other. The first takes your account
out of the group, the second switches Hyper-V off again (asks first, restart needed):

```
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Enable-VMAccess.ps1' -Remove
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File '<folder>\setup\Enable-Isolation.ps1' -Remove -HyperVOnly
```

Virtual machines are not deleted, but they will not start while Hyper-V is off.

Not proven live: neither remove switch has been run for real.
