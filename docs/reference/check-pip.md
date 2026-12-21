# check-pip notes

**check-pip**

- Takes a package name, or `name==version`, only. Web addresses, files, git links and version
  ranges are refused. With no version it checks the newest one and tells you which.
- **Red:** the name is one or two typing mistakes away from a popular package (list of 318 in
  `HaltLaunch\Data\top-pypi-packages.json`; the list was put together by hand for HaltLaunch
  from well-known package names, is not a copy of a published list and is not a download
  ranking) and is under 90 days old or not on PyPI at all;
  the package or version does not exist. **Amber:** look-alike name that has existed for
  longer; package under 30 days old; version under 48 hours old; withdrawn ("yanked") version;
  known vulnerabilities; no ready-built file (a source-only package runs its own build code
  during install); pip-audit is not installed.
  **Not checked (INCOMPLETE):** PyPI could not be reached, or pip-audit failed on this package.
- **What leaves the PC:** the package name goes to pypi.org; the name and version go to
  pip-audit's vulnerability service.
- **Install:** only with `-Install -Venv <folder>`. Refused while anything is red, and for
  source-only versions. It first does a dry run and lists every package that would be
  installed; nothing is installed before you say yes. The install uses ready-built files only
  (`--only-binary=:all:`) and goes through Safe Chain, which can still block it.
  What a yes gives up: the listed packages' code will be on the PC inside that folder and
  runs when you import it.

