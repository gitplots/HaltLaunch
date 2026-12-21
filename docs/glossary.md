# Glossary

The words HaltLaunch's pages cannot avoid, in plain terms. Other pages link here the first
time they use one.

**add-on**
An optional part of HaltLaunch that adds checks, such as the VirusTotal lookup or the safe box.
Each one has its own page in `docs/addons/`. You set up only the ones you want, and you can
take each one away again.

**admin window**
A PowerShell window opened with "Run as administrator". Windows asks you to confirm when you open
it. HaltLaunch never opens one for you and never runs anything in one. Where a step needs it,
HaltLaunch shows you the exact line, and you open the window and paste the line yourself.
To open one: press the Windows key, type PowerShell, right-click Windows PowerShell and choose
Run as administrator.

**basic check**
A check that left something out because an add-on is not set up. HaltLaunch says so before the
check runs, and writes `(basic check)` beside the verdict, for example `GO (basic check)`.
It is a weaker promise than plain `GO`. It goes away when you set up the add-on.

**container**
A sealed box on your PC that holds one program and what it needs, with its own small
file system. HaltLaunch uses Docker containers with no network to run risky code where it
cannot reach your files. The container is deleted when the run ends.

**digest**
A long fingerprint (it starts with `sha256:`) of a container image. A name such as `node:22`
can later point at different contents. A digest cannot: if the contents change, the digest
changes, so HaltLaunch uses it to be sure an image is the one it expects.

**execution policy**
A Windows setting that decides which PowerShell script files may run. By default Windows
refuses script files that came from the internet. HaltLaunch's starter file lets scripts run
for one PowerShell window only; it never changes the setting for the whole PC.

**hash (fingerprint)**
A short string worked out from a file's contents. The same file always gives the same hash and a
changed file gives a different one. HaltLaunch sends only the hash of a file to VirusTotal, never
the file, and asks whether it has seen that hash before.

**lockfile**
A file that lists the exact versions of the packages a project uses, such as `package-lock.json`.
HaltLaunch reads lockfiles to look those packages up against the public list of known
vulnerabilities.

**MCP server**
A small program that gives an AI assistant, such as Claude Code, extra abilities, like reading
files or calling a web service. HaltLaunch lists the ones set up on your PC and flags ones that
download code every time they start.

**override**
Your decision to live with one STOP finding that you have looked at. The finding is still shown
in full, marked as overridden by you, and the result can be CAUTION at best, never GO. It lasts
a limited number of days. Known malware and NOT CHECKED items can never be overridden.

**pickle file**
A Python file format (`.pkl`, `.pt`, `.pth`, `.ckpt`, `.bin`) that can carry runnable code as well
as data. An AI model saved this way can run code when it is opened, so HaltLaunch scans these
files and still marks them amber. `.safetensors` and GGUF files cannot carry code that way.

**sandbox mode**
A setting you turn on yourself for a machine you can throw away, such as a virtual machine or
Windows Sandbox. Where HaltLaunch would refuse an install because of a STOP finding, it asks
instead. It never hides a finding and never changes the verdict. Do not turn it on for your
everyday PC.
