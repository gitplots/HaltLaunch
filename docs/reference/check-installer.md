# check-installer notes

- **VirusTotal is a hash lookup only.** The file's SHA-256 goes to virustotal.com with your key
  in a request header; the file is never uploaded, here or to any online sandbox. Lookups are
  spaced 15 seconds apart for the free limit (4 a minute; 500 a day).
- **"Not checked" is never Go.** No key stored is amber (Caution). A refused key, the limit
  used up, or no connection is shown as NOT CHECKED and gives INCOMPLETE. "VirusTotal has
  never seen this file" is amber too: unknown is not clean. With `-WingetId`, the "To install"
  line is left out when something was not checked.
- **Red (Stop):** 3 or more engines call the file malicious; the file was changed after it was
  signed. **Amber (Caution):** unsigned; a signature Windows does not accept; 1 or 2 engines
  flag it; clean but first seen under 48 hours ago; downloaded over plain http; a winget id
  that does not exist.
- **A valid signature says who made the file, not that they are trustworthy.** The publisher
  name is shown so you can check it is the one you expect. There is no built-in list of
  "known good" publishers.
- **Windows Sandbox offer.** On Yes, a copy of the file goes to
  `%LOCALAPPDATA%\HaltLaunch\sandbox\<time>\files` and the sandbox opens with that folder
  read-only on its desktop (ToTest), and with network, clipboard, printers, microphone and
  camera off. You start the installer there yourself. What you give up: the staged copy stays
  until you delete it, and installers that download the real program fail without network.
  If Windows Sandbox is not switched on, it says to run `.\setup\Enable-Isolation.ps1`.
  Before the sandbox is opened, two things are checked, and it is not opened (amber) if
  either fails: the staged copy must still be in the staging folder with the same size as
  the original ("your antivirus may have removed it; check its quarantine"), and the settings
  (`.wsb`) file must match the documented format. The result lists the files and the main
  settings (HostFolder, SandboxFolder, ReadOnly, Networking) it was opened with. No
  antivirus exclusion is added, ever: if your antivirus removes the copy, that is a finding.
  Close the sandbox BEFORE you delete the staged copy: the sandbox shows that folder live,
  so deleting it on the PC empties ToTest in the sandbox.
- **A sandbox left over from an earlier run.** The sandbox's virtual machine
  (`vmmemWindowsSandbox`) can keep running after its window is gone, and Windows will not
  open another one until it has exited. Before opening, `check-installer` and `run-isolated`
  wait for it, then shut it down with `wsb stop` (only when it has no window), and the
  result says so. If it still will not go, nothing is opened (amber): wait a few minutes or
  restart Windows.
- **Solved, 2026-12-13: an empty ToTest folder.** The staging folder was deleted on the PC
  while the sandbox was still open. The sandbox shows that folder live, so the file vanished
  from ToTest. Nothing was wrong with the launch, the antivirus or the file.
- **Microsoft Defender inside the sandbox may be off** (on the Windows build this was tested
  on it was: service, antivirus and real-time protection all off). Do not count on anything
  inside the sandbox to scan or block the file you test; the checks happen on the PC before
  the sandbox opens (signature, VirusTotal hash, and the question to your antivirus).
- **winget:** the publisher name comes from the package listing, which volunteers write; it is
  a label, not proof. Microsoft Store packages have no hash in the listing, so VirusTotal is
  not asked for those.
- **The antivirus on your PC is asked about the file.** `check-installer <file>` hands the file to
  the antivirus registered with Windows (Microsoft Defender, or another product that takes its
  place) through Windows' own scan interface. No account is needed and nothing leaves the PC.
  When Microsoft Defender is your antivirus, its own command-line scan is tried first, as the
  normal user and told to remove nothing; if that cannot run, the scan interface is used.
  HaltLaunch works with the antivirus on your PC; it does not include one and does not drive
  any other product.
  Flagged is a red finding that cannot be overridden. Not flagged is information only: it never makes a verdict better, and it is not
  proof of safe: brand-new malware is often not known yet. Your antivirus may ask its own
  online service about a file, by its own rules; HaltLaunch sends nothing.
- **When the antivirus cannot be asked** (none answers, the file is over 256 MB, or a policy
  blocks the question), the result says why and prints the steps to scan the file by hand.
  If no antivirus is switched on, turn on Microsoft Defender in Windows Security: it is built
  in and free. HaltLaunch never installs or starts an antivirus. In the app that finding has
  a "Show in File Explorer" button: it opens File Explorer with the file selected, so you can
  right-click it and choose the scan entry of your antivirus (on Windows 11 it can be under
  "Show more options"). The button only shows the file; it opens and runs nothing.
- **A file that is removed or blocked while HaltLaunch reads it.** HaltLaunch only reads a
  file. If Windows refuses the read and says the file contains a virus, that is a red finding
  that cannot be overridden. If the file is gone when HaltLaunch comes to read it, or goes
  during the scan, that is a red finding too ("The file disappeared while HaltLaunch was
  checking it"): an antivirus usually does that when it calls a file malicious. This is
  reported whatever the `AntivirusScan` setting is.
- **ClamAV instead.** With the [Antivirus scan (ClamAV)](../addons/clamav.md) add-on set up and
  the `AntivirusScan` setting on `ClamAV`, the file is scanned by ClamAV on your PC instead. A
  detection is red (it can be overridden: one antivirus can be wrong); nothing flagged is
  information only. `None` asks nobody and the result says so.
- **Malware patterns.** With the [Malware patterns](../addons/malware-patterns.md) add-on set up,
  YARA-X matches the file against the YARA Forge core rules on your PC. A match is red and
  names the rule, its author and its source (it can be overridden: one rule can be wrong); no
  match is information only.
- **What a program can do.** With the [What a program can do](../addons/program-abilities.md)
  add-on set up, capa reads the code of a Windows or Linux program without running it and
  lists its abilities. A few (putting code into another program, recording keystrokes, reading
  stored passwords, tampering with security tools, deleting backups) are a caution; the rest
  is information. A program capa cannot read or cannot finish in time is NOT CHECKED.
- **"Downloaded from".** Taken from the mark the system puts on downloaded files: the Zone mark on
  Windows, the quarantine mark on macOS, and on Linux the address some programs write into the
  file's attributes (read with `getfattr`; when that program is missing the step is shown as
  "Not checked", never as clean). Many Linux browsers write no mark, so no line there means
  "not recorded", not "not downloaded". Brave (and some
  private windows) record `about:internet` instead of the address; that is shown as
  "Downloaded from: the internet (browser hid the address)". It still counts as an internet
  download. A file with no mark at all gets no line.
- **Live check done 2026-12-13:** one real hash lookup on a signed installer returned
  detections and first-seen date. The not-found and detection paths are tested with canned
  answers only.

**Linux and macOS.** On macOS the signature check uses the system's own tools: `codesign` for
programs and disk images, `pkgutil` for installer packages. Whether Apple also checked the file
(notarization) is not looked at. On Linux a loose download (`.deb`, `.AppImage`, a script, a plain
program) carries no maker's signature that the system checks, so the report says "Nothing proves
who made this file" as a caution, the same as an unsigned file on Windows. An `.rpm` is checked
with rpm's own signature check. The macOS part has not been run on a Mac yet.
