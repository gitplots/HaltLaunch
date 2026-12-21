# Other package managers and app folders (lockdown-audit)

Expected, and not flagged: winget, npm, pip. lockdown-audit looks for anything else
that can install programs, and only reads:

- **Zero Install (0install), Scoop, Chocolatey, pipx.** It looks in your user profile,
  `C:\ProgramData`, Program Files (Zero Install only) and every folder on PATH. Each one found
  is an amber finding with the folders and commands found, what was installed through it, and
  the creation dates. Ids: `package-manager-zero-install`, `package-manager-scoop`,
  `package-manager-chocolatey`, `package-manager-pipx`. The list is in
  `HaltLaunch\Private\PackageManagers.ps1`.
- **Folders in `AppData\Local\Programs`, `AppData\Roaming\Programs` and
  `AppData\LocalLow\Programs`.** A folder matches an installed program when an entry in
  Windows' installed-programs list points into it (install location, uninstall command or
  icon), or, weaker, when an entry's name starts with the folder name (shown as "name only").
  A folder with files and no match is amber, with its path, creation date, last-changed date
  and the programs inside. Id: `programs-folder-<name>`.
- Empty folders with no match are listed as info, not amber: nothing is installed in them.

"When it was installed" is the creation date of the folder or file on disk. Accept one you
know about with `lockdown-audit -Accept <id> -Reason "<why>"`.

**Linux and macOS.** Two parts ask a different question there. Instead of the Windows Security log
settings, Linux is asked whether the journal is kept across restarts, how much it may keep, and
whether the audit record (auditd) is running; macOS is "not checked" for this part. Instead of
`AppData` program folders, HaltLaunch looks at `~/.local/bin`, `~/bin` and `~/Applications` for
programs that nothing vouches for: not the package manager (Linux) or a code signature (macOS), and
not pip, pipx or npm either.

## The computer's own protection

Four more questions, asked on Windows, Linux and macOS, all from a normal account and all
read-only. HaltLaunch never changes any of them for you; each caution says where you switch it on
and what that gives up, and each can be accepted with `lockdown-audit -Accept <id> -Reason "<why>"`.

| Question | Windows | Linux | macOS |
|---|---|---|---|
| Is the system disk encrypted? | BitLocker or device encryption, as Explorer reports it | LUKS under the system's files (`findmnt`, `lsblk`). Encryption inside the file system (ZFS, fscrypt) and an encrypted home folder are not looked at | FileVault (`fdesetup status`) |
| Is a firewall on? | Windows Firewall for every kind of network, or another firewall Windows says is on | firewalld, ufw or the nftables service. Rules set by hand are not counted: reading them needs administrator rights | The macOS firewall |
| Is the built-in protection against bad programs on? | An antivirus Windows knows about is on and up to date | AppArmor, or SELinux enforcing. Linux has no built-in scanner | Gatekeeper and System Integrity Protection |
| Does the computer accept sign-ins from the network? | Something listens on the ports for SSH (22), Remote Desktop (3389), screen sharing (5900), Remote Management (3283) or Windows Remote Management (5985, 5986), on an address other devices can reach | the same | the same |

An answer that cannot be had is "not checked", by name, never a pass. Inside a container, for
example, the disk and the firewall cannot be asked. The macOS column has not been run on a Mac.
