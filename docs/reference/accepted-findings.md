# Accepted findings

Accepted findings are stored per user, in `%LOCALAPPDATA%\HaltLaunch\accepted-findings.json`.
Nothing is accepted on a fresh copy of HaltLaunch: what you accept stays with your own account, and
is not part of the project folder, the ZIP or the ISO. Each entry has an id, a reason and the date.

Older versions kept the list in `HaltLaunch\Data\accepted-findings.json` inside the project. If that
file has entries and your own file does not exist yet, they are copied to your own file once (the old
file is left as it was, and one line says so). After that, an entry you remove with `-Unaccept` does not
come back from the old file.

audit-extensions and audit-mcp use the same list (ids start with `vscode-extension-`,
`brave-extension-`, `mcp-server-`, `claude-plugin-` or `claude-skill-`). For these, the entry
also records the version and a fingerprint, and the acceptance only counts while both still
match:

- plugins and skills: a SHA-256 over every file in the folder (names and contents, except
  `.git` and the `.in_use` markers Claude Code rewrites each session). A new version, a new
  or changed hook, script or instruction file, or a removed file all bring the finding back
  as amber, marked "CHANGED SINCE YOU ACCEPTED IT", until you accept it again.
- VS Code extensions: version, publisher, where it was installed from, and its package.json.
- Brave extensions: version, store or not, and the full permission and site lists.
- MCP servers: the package and version, the program and the address (not the arguments,
  which can hold keys).

If the files cannot be read, the finding is flagged rather than treated as unchanged.

Example: `npm-ignore-scripts-off` can be accepted with a reason of your own. What that gives up:
packages can run install scripts during `npm install`. While it is accepted,
`lockdown-audit -Fix` does not offer to turn ignore-scripts on.

