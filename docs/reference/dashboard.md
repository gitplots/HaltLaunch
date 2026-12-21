# Dashboard notes

`Show-HLDashboard` reads the JSON reports of the last 30 days (read-only) and writes
`Documents\SecurityReviews\dashboard.html`. It is a snapshot: run it again to refresh.

- **Top banner.** STOP if any red finding is open, INCOMPLETE if any NOT CHECKED finding is
  open, CAUTION if any amber finding is open, GO otherwise. "Open" means red, NOT CHECKED and
  amber findings in the LATEST run of each check and
  target; an older red that a newer run of the same check no longer reports is not open (it
  stays in the history below). So after fixing something, re-run that check and then the
  dashboard.
- **Never GO by silence.** If lockdown-audit, scan-system or the weekly review has not run
  for more than 8 days, or a report file cannot be read, the banner is CAUTION and says why.
  With no reports at all it says "NO REPORTS", not GO.
- **Sections.** Open findings; the latest run of each check; every report of the period
  (click one to unfold its findings; "text report" opens the saved .txt).
- **Safe to open.** The page has no scripts and loads nothing from the internet (a content
  security policy in the page forbids both). All report text - file names, README quotes,
  command lines written by strangers - is shown as plain text, and control and invisible
  characters in it are shown as `<U+XXXX>` markers. Reports saved before the Incomplete
  verdict existed are read as before.
- The weekly review does not rebuild the page by itself.
- **Acknowledging a finding.** Under every open finding the page shows a command with an
  8-character key, for example `Show-HLDashboard -Accept 3fa9c1d2 -Reason "typo test on
  purpose"`. Run it and that one finding moves to an "Acknowledged" section (with your
  reason and the date) and stops counting toward the banner. A reason is required. A NOT
  CHECKED finding cannot be acknowledged (the command says so and changes nothing): run the
  check again. They are listed in their own "Not checked" block, with no command.
  `Show-HLDashboard -Unaccept <key>` makes it count again.
  - What you give up: the banner no longer reminds you of it.
  - An **amber** finding stays acknowledged while later runs report exactly the same thing
    (same check, target and wording). If the wording changes - another count, another
    name - it is a new finding and counts again.
  - A **red** finding is acknowledged for that one report only. If a later run reports it
    again, it counts again.
  - Acknowledging changes no report. The list is one file,
    `%LOCALAPPDATA%\HaltLaunch\dashboard-acknowledged.json`. The checks themselves, the
    weekly review and its alert email ignore it; it only affects the dashboard page.

