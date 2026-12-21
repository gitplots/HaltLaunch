# audit-extensions notes

**audit-extensions**

- VS Code: reads `%USERPROFILE%\.vscode\extensions`. VS Code has no permission system (every
  extension has full access), so the check is about who published it: amber when the publisher
  is not in `HaltLaunch\Data\known-sources.json` or it was installed from a `.vsix` file.
- Brave: reads each profile's `Extensions` folder and the extension part of its preferences.
  Amber when an extension did not come from the Chrome Web Store, can read every website, or
  holds a high-risk permission (list with plain-English wording in
  `HaltLaunch\Data\risky-permissions.json`). A browser extension's file does not have to name
  its publisher; the store page linked in the finding does.
- Not covered: Brave's own built-in parts, other browsers, and what an extension's code
  actually does. The publisher list is a short hand-made list, not a verdict on anyone absent.

