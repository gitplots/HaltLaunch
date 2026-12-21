# audit-mcp notes

**audit-mcp**

- MCP servers come from the same config files as lockdown-audit plus the `.mcp.json` inside
  each plugin. A server that downloads a package at start (`npx`, `uvx`...) must be pinned to
  an exact version: unpinned is amber and cannot be accepted, only fixed. Pinned packages are
  green when the npm scope is on the known list, amber otherwise, and amber when the pinned
  version is under 48 hours old. Remote servers are green on a known host, amber on an unknown
  one or without https. A program already on the PC is listed as info.
- Remote connectors that a plugin merely offers are grouped into one info line per plugin:
  they run nothing here and do nothing until you sign in to them.
- Plugins and skills come from `%USERPROFILE%\.claude\plugins` and `\skills`. Green when the
  plugin's marketplace is one of the GitHub repos on the known list. Amber when a plugin from
  anywhere else has hooks or script files, or a skill that is not synced from your claude.ai
  account has script files. Plugins synced from the claude.ai account record no marketplace,
  so they cannot be matched to the list; the author name shown is what the plugin says about
  itself and is not verified.
- Tokens: environment variables, headers and command arguments in the config files are never
  copied into the output or the report.
- Not covered: the content of hooks, scripts and skill instructions is not read or judged;
  which remote connectors you are signed in to (use `/mcp` in Claude Code); project-level
  `.mcp.json` files other than the one in the current folder.

