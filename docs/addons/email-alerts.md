# Email alerts

This add-on lets HaltLaunch send you an email when something serious is found.

## What it lets you do

When the Downloads watcher or the weekly review finds something serious (a red finding), HaltLaunch
sends one email from an alert account to the address you choose. Which results send one is a
setting called `AlertEmailLevel`: by default a red download, an amber or red new model, and a red
weekly review. See [Settings](../reference/settings.md).

The email holds finding titles (which can include file and account names), never file contents or
secrets.

Without it, nothing is emailed. Results are still saved as reports, and a Windows desktop notice
still appears (unless you turned `DesktopNotices` off). When the weekly review finds something
that would have been emailed and no email is set up, the missing email is not listed as a
problem. Instead its result is a [basic check](../glossary.md): it is marked `(basic check)` and
says no alert email will be sent. Any other reason the email fails (a refused sign-in, a password
that cannot be read) is still reported as an amber finding.

## What it installs, and from where

Nothing is installed. It stores one secret and two addresses:

- A mail app password, encrypted with Windows' own protection (DPAPI) for your Windows account
  only, under `%LOCALAPPDATA%\HaltLaunch\secrets`. You type it at a hidden prompt.
- An alert sender address (the account the mail is sent from) and an alert recipient address
  (where it is delivered). These are not secrets. They are saved as plain settings in
  `%LOCALAPPDATA%\HaltLaunch\config.json`.

What you give up: a short alert text leaves this PC by email, through the mail server set by the
`MailServer` setting (smtp.gmail.com on port 587 with TLS is only the default; anyone can change
the server and port in Settings). A stored password is only
ever sent to the server it was entered for.

## What you need first

- A Gmail account to send from (use a separate alert account if you have one), and an app password
  for it. Other mail servers can be set with the `MailServer` setting, but Gmail is the path
  described here.
- To make the app password: sign in to the sender account, turn on 2-Step Verification at
  https://myaccount.google.com/security, then create an app password named "HaltLaunch" at
  https://myaccount.google.com/apppasswords. Google shows 16 letters once. An app password can only
  send and read mail; it cannot change your account, and you can revoke it on that same page at
  any time.
- No administrator window.

## Set it up

In the app, choose Set up and press Set up on the Email alerts card. A PowerShell window opens
and asks "Set GmailAppPassword now? (y/N)". Type `y`. At "Enter the Gmail app password ... input is
hidden", type or paste the 16 letters and press Enter (spaces are ignored). It says
`GmailAppPassword stored.` It then asks for the alert sender (the Gmail account that the app password
belongs to) and the alert recipient (where alerts are delivered, your main address).

Or type the line yourself in the "HaltLaunch commands" window (Start menu):

```
.\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword
```

Then send one test email. In the app, press the "Send a test alert email" task. Or type
`Send-HLTestAlert` in the same commands window.

Not proven live: the tests use a stand-in for the mail server. Nobody has yet followed these steps
from start to finish on a fresh PC, and no real alert email has been sent from one.

## Check it worked

- The test email arrives in the recipient's inbox. It contains only the PC name and the time.
- The script ends with "Now stored:" and `GmailAppPassword  stored`, `AlertSender` and
  `AlertRecipient` show your addresses.
- The Set up screen shows Email alerts as Ready.

### Repair it

If Email alerts shows as Ready on the Set up screen but something has stopped working (for example a result
says a part of it is missing or broken), press Repair on its card. Repair runs the same steps as
Set up again. The guided setup does the same: when you ask it for Email alerts and it is already set up, it
says so and asks "Run its setup steps again to repair it? (y/N)"; anything but `y` leaves it as it is.
For a stored value it asks "<name> is already stored. Replace it? (y/N)"; stored values are never shown.

## Remove it

To remove everything HaltLaunch set up in one go, part by part, see [Uninstalling HaltLaunch](../reference/uninstall.md).

```
.\setup\Set-HaltLaunchSecrets.ps1 -Name GmailAppPassword -Remove
```

It asks "Delete the stored GmailAppPassword? (y/N)". Type `y` to delete. The two addresses stay in
`config.json`; they are not secrets. To stop the app password working at Google, revoke it at
https://myaccount.google.com/apppasswords.

Not proven live: the remove switch has been run only in tests, against a temporary secrets folder.
