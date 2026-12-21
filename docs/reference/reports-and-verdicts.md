# Reports and verdicts

Every run saves a JSON file and a plain-English verdict (Go / Caution / Incomplete / Stop) to
`%USERPROFILE%\Documents\SecurityReviews\<yyyy-MM-dd>\`. Note: this is the local Documents
folder, not the OneDrive one, so reports do not sync.

**Test runs go somewhere else.** A run whose target is under `...\Temp\claude` (the scratch
folder Claude Code works in) or under a `tests\fixtures` folder is test material, not a
finding about this PC. Its report goes to `Documents\SecurityReviews_test-runs\<date>\`
instead, beside the real folder. The dashboard reads only the real folder, and skips a
test-run report even if one is in it. To look at the test runs:
`Show-HLDashboard -ReportRoot "$env:USERPROFILE\Documents\SecurityReviews_test-runs" -NoOpen`
writes a page into that folder.

## What the verdicts mean

Every command ends with one of four results. From best to worst:

| Result | Meaning |
|---|---|
| GO | The checks that ran found nothing worrying, and every check that was meant to run did run. It does not mean the code is safe. |
| CAUTION | Something needs a look (amber findings). |
| INCOMPLETE | Nothing red was found, but at least one check could not run. This is not a clean result. |
| STOP | Something red was found. |

If there is both a red finding and a gap, the result is STOP. If there is both a gap and an
amber finding, it is INCOMPLETE and the summary names both.

A check that could not run is shown as a `[NOT CHECKED]` finding. You see it in the console,
in the `.txt` and `.json` reports (the finding's severity is `Gap`), in alert emails, on the
HTML dashboard and in the desktop app.

**What counts as not checked:**

- a check failed or timed out
- a file or folder could not be read, or was too big
- a limit was reached (for example the 50,000-file limit in scan-repo, or the event limit
  when post-run-check reads the Security log)
- an online service did not answer
- you switched a check off for this run with `-SkipOnline`
- a tool the command needs is missing (for example OSV-Scanner for scan-repo), or Docker
  Desktop is not running for `scan-system -Full`

**What does not count:**

- there was nothing to check (for example no `package-lock.json`)
- a service answered but has no data about the item
- an optional extra is not set up (no Socket.dev key, pip-audit not installed)
- `scan-system -Quick` is shown as information. The parts that need admin rights, which
  HaltLaunch never asks for, do not give INCOMPLETE either: they show as an amber note (for
  example the Security log in post-run-check, or the weekly admin task's list) or as
  information ("not checked (a normal window is not allowed to read it)" in lockdown-audit)

**What to do when you see INCOMPLETE.** Read the `[NOT CHECKED]` lines. Fix what you can (start
Docker Desktop, install the missing tool, run again without `-SkipOnline`), then run the
command again. A NOT CHECKED finding cannot be accepted or acknowledged: the console
`-Accept`, the dashboard `-Accept` and the app all refuse it, and the app has no button for it.
Accepting is for "I looked and this is fine", and nobody has looked.

**Installs ask first.** `check-pip -Install` and `scan-repo -InstallDependencies` still refuse
on STOP. On INCOMPLETE they name what was not checked and install only after an explicit yes.
The default is No. When nobody can be asked (a scheduled run), nothing is installed.

**Alerts.** An INCOMPLETE result is treated like CAUTION: the same notification, and an email
only where an amber result already sends one. The word in the message is INCOMPLETE.

**Text from strangers.** File names, README lines, package names, answers from online services
and text that comes back from a virtual machine can hide things. HaltLaunch shows control
characters, invisible characters and characters that change the reading direction as visible
markers such as `<U+202E>`, in the console, the reports, alert emails, the dashboard and the
app. Very long text is cut short. Ordinary letters, accents, other alphabets and emoji pictures
are left as they are. This way a name cannot repaint a line or read as something it is not.

Similar ideas (an Incomplete verdict, and showing hidden characters as visible markers) appear in git-bouncer (https://github.com/ylove/git-bouncer, Apache-2.0).


## A basic check: when an add-on is not set up

Some checks need something HaltLaunch does not install by itself: a tool, a key, Docker. Each such
thing belongs to an [add-on](../addons/basic.md). The rule is simple. A check that belongs to an
add-on you have set up, and that fails or is missing, behaves exactly as it always did
(NOT CHECKED, amber or red). A finding that exists only because an add-on is not set up is not
treated as a failure: it is left out of the verdict and named instead. Known malware is never
left out, and a NOT CHECKED item that belongs to no add-on is never relaxed.

When a check leaves something out, you are told before it runs:

- **In the console,** the first thing printed, before any finding, in yellow:
  `BASIC CHECK - these add-ons are not set up: <names>. This check will NOT look at: <what each
  would have added>.` Only the add-ons that matter to this check are named, so a project-folder check
  does not mention Email alerts. When the add-on only matters if what you check has the thing
  (for example a pickle file), the line says "If what you check has them, it will also NOT look at".
  When every add-on named is of that kind, it starts with `NOTE -` instead.
- **In the app,** a banner across the top of the task screen, above the Run button, with a "Set up <name>"
  button for each add-on named, which takes you to the Set up screen. A task that cannot run at all without an add-on (such as
  `run-isolated` without a safe box) does not start: it says "This needs the Safe box add-on" and what
  the add-on does. It is never shown as `GO (basic check)`.

With the result, the same notice is repeated directly under the verdict, and the verdict word reads
`GO (basic check)`, `CAUTION (basic check)`, `INCOMPLETE (basic check)` or `STOP (basic check)`.
STOP, CAUTION and INCOMPLETE from the checks that did run are unchanged. A plain `GO` still means
every check HaltLaunch has was run.

In what is saved or sent:

- The `.txt` report has the notice as its second line and again under the summary.
- The `.json` report keeps `verdict` as `Go`, `Caution`, `Incomplete` or `Stop`, so old tools still
  work, and adds `verdictLabel` (the words with `(basic check)`) and a `coverage` object
  (`basic`, `notice` and the list of add-ons with what each would have added).
- Alert emails, the HTML dashboard banner (BASIC CHECK) and its report rows (`basic check`), the
  dashboard headline and the app's result screen all say the same. The notice cannot be switched
  off or accepted away. It goes only when the add-on is set up.

The install questions stay strict: "install despite STOP or NOT CHECKED" and the sandbox offer look
at the findings before this rule is applied.

HaltLaunch records, once, in `%LOCALAPPDATA%\HaltLaunch\addons.json`, when it has seen an add-on
working, and when you turn one on or off. That record is why a later break reads "needs attention"
and not "not set up". It is the only thing a notice writes.

## About this item

A finding about a THING on your PC can carry up to three plain facts, under its detail, so you can
decide whether to keep it. They are labelled exactly:

- **What it is.** The item's own description, its author or publisher and its home page, read from its own
  files and always worded as its own claim ("It describes itself as: ..."). These are its own words and
  prove nothing. Text from the item is shown on one line and cut short, and a web address is shown as
  text and never opened.
- **When it arrived.** The date the item's folder or file first appeared on this PC (yyyy-MM-dd,
  local time). For an MCP server it is the date its config file last changed, and the line says
  so.
- **Is anything using it.** For a global npm package, whether any project under your `CodeFolder`
  setting names it in the dependencies, devDependencies or scripts of its `package.json` (the package name
  or one of its commands). The answer is "Nothing found in <folder>", or up to five project folder
  names and "and N more", and it always says where it looked. For a Brave extension it says whether
  it is switched on or off. For other kinds it says "not known".

A fact that cannot be found says "not known". It is never a guess.

Which findings get them: unknown global npm packages, Brave and VS Code
extensions, MCP servers (the program, the package, how many arguments, which app's config lists it;
arguments, environment values and headers are never shown), and scheduled tasks, startup items and
unsigned programs in `scan-system` (file version information, signer, file creation time). Findings
about settings or state, and the pre-install checks of a repo, pip package, installer or model, get
nothing. Nothing is added to a green finding.

They are read from local files only. Nothing is run, loaded or looked up on the internet, and `npm` is
never started. A `package.json` or manifest that is over 1 MB, not valid, a link or inside a
junction, or unreadable gives "not known", never an error. The search for projects reads only
`package.json` files, four folders deep, at most 2000 files and 20000 folders, skipping
`node_modules`, `.git` and links; it says "(search stopped early)" when a limit is hit. A missing code
folder gives "not known (the code folder ... could not be read)". With no unknown package nothing is
read.

The facts are shown in the console (indented after the detail), the `.txt` report, the `.json`
report (as `about`, only when there are facts), the HTML dashboard and the app's result. They are not
in alert emails. They never change an id, a title, a severity, a verdict, or whether a finding is
accepted: an accepted finding stays accepted, and nothing here makes anything milder.
