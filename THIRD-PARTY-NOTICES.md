# Third-party notices

HaltLaunch is its own code. This page lists the outside programs, rule sets, packages and
services it works with, and the licence each one is under. Each licence was read from the
project's own licence file or official page in December 2026. A project can change its licence,
so check the project itself before you rely on this page.

**None of these is in the HaltLaunch download.** The ZIP and the tar.gz hold only HaltLaunch's
own files. Everything in the first table is downloaded on your PC, from the place named, only
after you say yes, and it keeps its own licence.

## Downloaded on your yes

| Name | Project | Licence | How HaltLaunch gets it |
|---|---|---|---|
| Aikido Safe Chain | https://github.com/AikidoSec/safe-chain | AGPL, or a commercial licence from Aikido Security (its LICENSE file offers both) | Installed with npm, pinned version, by `setup\Install-Prerequisites.ps1`. Also installed into the container images that `run-isolated -BuildImage` builds on your PC |
| OSV-Scanner | https://github.com/google/osv-scanner | Apache-2.0 | Installed with winget on Windows, or downloaded from the project's GitHub release on Linux and macOS, by `setup\Install-Prerequisites.ps1` |
| pip-audit | https://github.com/pypa/pip-audit | Apache-2.0 | Installed with pip into HaltLaunch's own Python folder by `setup\Install-Prerequisites.ps1` |
| ModelScan | https://github.com/protectai/modelscan | Apache-2.0 | Installed with pip into HaltLaunch's own Python folder by `setup\Install-Prerequisites.ps1` |
| ClamAV | https://github.com/Cisco-Talos/clamav | GPL-2.0 | Downloaded with winget by `setup\Install-ClamAv.ps1`. Its virus definitions come from database.clamav.net through ClamAV's own updater |
| YARA-X | https://github.com/VirusTotal/yara-x | BSD-3-Clause | Downloaded from the project's GitHub release by `setup\Install-YaraX.ps1` |
| YARA Forge core rule file | https://github.com/YARAHQ/yara-forge | The project is GPL-3.0. The rule file gathers rule sets from many authors, and each rule set in the file carries its own licence | Downloaded from the project's GitHub release by `setup\Install-YaraX.ps1` |
| capa | https://github.com/mandiant/capa | Apache-2.0 (its rules, https://github.com/mandiant/capa-rules, are Apache-2.0 too) | Downloaded from the project's GitHub release by `setup\Install-Capa.ps1` |
| Grype | https://github.com/anchore/grype | Apache-2.0 | Downloaded from the project's GitHub release by `setup\Install-Grype.ps1`. Its vulnerability database is downloaded by Grype itself |
| Node container image | https://hub.docker.com/_/node | Node.js is under the MIT licence together with the licences of the parts it includes. The image also holds Debian packages, each under its own licence | Docker Official Image, pinned by tag and digest in `HaltLaunch\Data\isolation-images.json`. Downloaded by Docker for `run-isolated` |
| Python container image | https://hub.docker.com/_/python | Python is under the Python Software Foundation licence. The image also holds Debian packages, each under its own licence | Docker Official Image, pinned by tag and digest in `HaltLaunch\Data\isolation-images.json`. Downloaded by Docker for `run-isolated` |

`HaltLaunch\Data\images\node.Dockerfile` and `python.Dockerfile` are HaltLaunch's own files. They
hold no part of those images: they are the recipe `run-isolated -BuildImage` uses on your PC.

## Used when it is already on your PC

HaltLaunch calls these when they are installed. It does not download or install them.

| Name | Project | Licence |
|---|---|---|
| PowerShell | https://github.com/PowerShell/PowerShell | MIT (Windows PowerShell 5.1 is part of Windows) |
| Git | https://git-scm.com | GPL-2.0 |
| Node.js and npm | https://nodejs.org and https://github.com/npm/cli | MIT with included parts under their own licences; npm is under the Artistic License 2.0 |
| Python and pip | https://www.python.org and https://github.com/pypa/pip | Python Software Foundation licence; pip is MIT |
| winget | https://github.com/microsoft/winget-cli | MIT |
| Docker Desktop or Docker Engine | https://www.docker.com | Docker's own terms for Docker Desktop; Docker Engine is Apache-2.0 |
| Ollama | https://github.com/ollama/ollama | MIT |
| Windows Sandbox, Hyper-V, Microsoft Defender, Credential Manager | Parts of Windows | Microsoft's terms for Windows |
| The antivirus on your PC | Its maker | Its maker's terms. HaltLaunch works with it and does not include it |
| secret-tool with GNOME Keyring (Linux), the `security` tool and Keychain (macOS) | Parts of the system | Their own licences |

## Online services HaltLaunch asks

Only names, versions and file fingerprints are sent, never a file. Each service has its own
terms of use.

| Service | Address | Used for |
|---|---|---|
| GitHub | https://api.github.com | Facts about a repository and its owner; the update check; release downloads |
| OSV | https://osv.dev | Known weaknesses in packages (through OSV-Scanner) |
| OpenSSF Scorecard | https://scorecard.dev | A project's health score. The Scorecard project is Apache-2.0 |
| npm registry and PyPI | https://registry.npmjs.org and https://pypi.org | The age and facts of a package |
| VirusTotal | https://www.virustotal.com | Fingerprint lookups with your own key. Its free key is for personal use only |
| Socket | https://socket.dev | Package scores, with your own key |
| Chrome Web Store | https://chromewebstore.google.com | Whether a browser extension is still listed |

## Credits for ideas

HaltLaunch's code is its own. These projects had an idea first, and are named for that.

- **RepoVet** (https://github.com/m3xXmo0/repovet, MIT). The idea of checking the files an AI
  coding agent reads by itself comes from RepoVet. No RepoVet code is used.
- **git-bouncer** (https://github.com/ylove/git-bouncer, Apache-2.0). Similar ideas appear
  there: an Incomplete verdict, and showing hidden characters as visible markers. No git-bouncer
  code is used.

## Used only to develop and check HaltLaunch

These are not needed to use HaltLaunch and are not in the download.

| Name | Project | Licence | Used for |
|---|---|---|---|
| Pester | https://github.com/pester/Pester | Apache-2.0 | The tests |
| PSScriptAnalyzer | https://github.com/PowerShell/PSScriptAnalyzer | MIT | The lint |
| gitleaks | https://github.com/gitleaks/gitleaks | MIT | The secrets check before each commit |
| Semgrep | https://github.com/semgrep/semgrep | LGPL-2.1 | The check before each push |
| actions/checkout | https://github.com/actions/checkout | MIT | Getting the code in the checks on GitHub |
| .NET SDK container image | https://github.com/dotnet/sdk | MIT for the .NET SDK. The image also holds Ubuntu packages, each under its own licence | The Linux test container, `tools\linux-test\Dockerfile` |
| Dependabot | https://github.com/dependabot | A GitHub service | Weekly update proposals |
