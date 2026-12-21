# check-update notes

**check-update** asks GitHub whether a newer HaltLaunch has been released, and only tells you.

- **What it does:** asks `api.github.com` for the latest release of the project named in
  `HaltLaunch\Data\update.json`, reads its version tag (like `v0.4.0`) and compares it with
  the version of this copy. Pre-releases and drafts are not looked at.
- **What it never does:** it never downloads, installs or opens anything. You get the new ZIP
  yourself from the release page, extract it and start `Start HaltLaunch.cmd` as before.
- **What leaves the PC:** only the request itself, so GitHub sees your network address like
  any web site you visit. No account is needed, and nothing about you, this PC or what you
  checked is sent.
- **The answers:** "HaltLaunch 0.4.0 is available", with the release date, the name of the
  ZIP and the address of the release page; "HaltLaunch 0.2.0 is the latest version"; or
  "Could not check for updates", with the reason. A check that fails changes nothing and
  never changes a verdict.
- **What is shown from the release:** only the version, the date and a ZIP name of the shape
  `HaltLaunch-<version>.zip`. The address is built by HaltLaunch and is always the project's
  own release page on github.com. The text someone wrote in a release is never shown.
- **The automatic check:** the desktop app and the guided setup ask at most once every 24
  hours and remember the answer in `update-check.json` in your HaltLaunch data folder. The
  `UpdateCheck` setting switches the automatic check off (see [settings](settings.md));
  `check-update` and the "Check now" button still work. The scheduled tasks never check.
- **In the app:** a card on the Dashboard when a newer version is known, with "Open the
  release page", and an Updates card on the Settings screen with "Check now".
- **Your version:** the `ModuleVersion` line in `HaltLaunch\HaltLaunch.psd1`.
- **A copy of the project under another name:** change the owner and repository in
  `HaltLaunch\Data\update.json`.

Not proven live: no release has been published yet, so the answer for a real newer version has only been seen in tests.
