HaltLaunch in a Hyper-V virtual machine
========================================

This disc holds the HaltLaunch app, its module and its setup scripts.
Nothing on it runs by itself. Every step below is run by you, inside the VM.

What the VM needs
-----------------
- Windows 10 or Windows 11, with Windows PowerShell 5.1 (it is part of Windows).
- A STANDARD user account (not an administrator) to sign in with and to run HaltLaunch.
  HaltLaunch never runs elevated. When the PC that built this ISO runs a check inside this VM it refuses
  an administrator account.
- Internet in the VM only for steps 2 and 5 below (winget, npm, pip). The checks that
  look things up online (OSV, VirusTotal hash lookups) also need it.

Steps (signed in as the standard account)
-----------------------------------------
The disc is usually drive D:. Change the letter if yours differs.

1. Double-click Start HaltLaunch.cmd on the disc. It opens the guided setup in a
   PowerShell window that allows your own local scripts for that window only (the PC's
   policy is not changed). Nothing is installed without your yes.
   The other way, in a normal PowerShell window: allow your own local scripts for your
   account for good, then run the steps below by hand:

     Set-ExecutionPolicy -Scope CurrentUser RemoteSigned

   What you give up with that line: PowerShell will run script files that are on this
   VM's own disks. Scripts downloaded from the internet still need a signature.

2. Install Node.js and Python, pinned to the versions the PC that built this ISO uses.
   Windows asks for an administrator password for these two installs; that is Windows
   installing the programs, not HaltLaunch.

     winget install --id OpenJS.NodeJS.LTS --version 26.14.0 --source winget --exact
     winget install --id Python.Python.3.12 --version 3.12.10 --source winget --exact

   Close the PowerShell window and open a new one afterwards.

3. Check that the disc is complete. Every line must say OK:

     Get-Content D:\SHA256SUMS.txt | Where-Object { $_ } | ForEach-Object {
         $hash, $file = $_ -split '  ', 2
         $real = (Get-FileHash -LiteralPath (Join-Path 'D:\' $file) -Algorithm SHA256).Hash
         '{0}  {1}' -f $(if ($real -eq $hash) { 'OK      ' } else { 'MISMATCH' }), $file
     }

   If any line says MISMATCH, stop and build the ISO again on that PC.

4. See what the installer would do, then install the app for your account:

     D:\setup\Install-HaltLaunchApp.ps1 -WhatIf
     D:\setup\Install-HaltLaunchApp.ps1

   It copies HaltLaunch to %LOCALAPPDATA%\Programs\HaltLaunch, adds a Desktop and a
   Start menu shortcut, and lists the app under Installed apps. It asks first.
   To remove it later:
     & "$env:LOCALAPPDATA\Programs\HaltLaunch\setup\Install-HaltLaunchApp.ps1" -Uninstall

5. Install the scanners HaltLaunch uses (pinned versions; it lists them and asks first):

     & "$env:LOCALAPPDATA\Programs\HaltLaunch\setup\Install-Prerequisites.ps1"

6. Open HaltLaunch from the Desktop icon, or let that PC run checks in this VM:
   on that PC open HaltLaunch > Machines, add this VM's name, pick it under "Run on".
   If that PC is refused with a standard account, an administrator of this VM must add
   that account to the local group "Remote Management Users" (once).

Not supported inside a VM
-------------------------
- The Isolate screen (Docker container and Windows Sandbox). Both need virtualization
  inside the VM (nested virtualization), which is off by default. Use them on the PC that built this ISO.
- The Downloads watcher and the weekly tasks are not set up by these steps.

Secrets (VirusTotal key, mail password) are not on this disc. If you want them in the VM,
run setup\Set-HaltLaunchSecrets.ps1 there and type them at its hidden prompts.
