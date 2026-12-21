# run-isolated notes

- **Docker mode.** Docker Desktop must be running (run-isolated tells you if it is not; it
  does not start it). The folder is mounted read-only at `/src` and copied to `/work/repo`,
  a work area held in memory. The code runs there as a normal user (not root) with: no
  network, no Linux capabilities, no way to gain privileges, read-only system files, 4 GB
  memory, 2 CPUs, 512 processes, 30-minute time limit (`-MemoryGB`, `-WorkSpaceMB`,
  `-TimeoutMinutes` change these). Nothing else from the PC is visible inside. When the
  command ends the container is deleted with everything in it; your folder is never changed.
- **Images.** Defaults are in `HaltLaunch\Data\isolation-images.json`: the official Node image
  when the folder has a `package.json`, otherwise the official Python image, each pinned by
  tag and digest. run-isolated never downloads an image by itself: if it is not on the PC it
  asks first. `-Image <name>` uses another image, under this policy:
  - **Docker Official Images** (such as `node`, `python`) and images from a **Docker
    Verified Publisher** are allowed. The Verified Publisher mark is looked up on Docker
    Hub; only the publisher's public name is sent.
  - **Anything else** (an ordinary Docker Hub account, another registry, or a publisher
    Docker Hub could not be asked about) must be pinned by digest
    (`name@sha256:...`) and asks first. A yes is saved in your own accepted-findings file (kept per user, see [accepted findings](accepted-findings.md)) for
    that exact digest only, so the same digest does not ask again and any other digest does.
    Without a digest nothing is run, and the result says how to look the digest up.
  - The result records the publisher and the image id that was actually used.
- **Container image scan.** With the [Container image scan](../addons/image-scan.md) add-on set
  up, Grype looks at the image for known weaknesses before anything runs in it. One that is
  known to be used in attacks is red, and run-isolated asks before it goes on; Critical or High
  ones with a fix are listed as information. A missing or old database is NOT CHECKED.
- **No network means no installs.** `npm install` or `pip install` inside the container needs
  `-AllowNetwork`. With the network on, the code can reach the internet and your home
  network, download more code and send out the copy of the folder; the other locks stay.
  Safe Chain is not inside the container, so run `scan-repo` on the folder first.
- **Windows Sandbox mode** (`-Sandbox`). Opens a clean, throwaway Windows with the folder
  read-only on its desktop, no network, clipboard, printers, microphone or camera. You run
  things there by hand; nothing is captured into the report. Windows allows one sandbox at a
  time. Needs the Windows Sandbox feature (`setup\Enable-Isolation.ps1`, admin, only if
  run-isolated says it is not switched on). It refuses an empty folder and a settings file
  that does not match the documented format, the same way `check-installer` does.
- **The verdict** only says whether the run happened as asked: "nothing was run" is always
  amber. The exit code and output are reported as information. A clean run in isolation is
  a good sign, not proof: code can behave differently without a network or inside a
  container.
- **Not covered:** GPU access; Windows-only programs in Docker mode (the containers are
  Linux; use `-Sandbox`); watching what the code tried to do (blocked network calls are not
  logged); a container escape through a bug in Docker or the Windows hypervisor.

