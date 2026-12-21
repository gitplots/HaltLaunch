# check-repo notes

- **Red (Stop):** the repo does not exist or GitHub disabled it; the repo or its owner account
  is under 30 days old; Socket.dev rates the npm package a high supply-chain risk.
- **Amber (Caution):** repo or owner under 6 months old; no commits for over a year; archived;
  a fork; one maintainer; under 10 stars; Scorecard below 7, or a Scorecard problem with
  build automation, shipped binaries or open vulnerabilities; npm's package of the same name
  points at a different repo; newest npm version under 48 hours old; a lookup that could not
  run. A lookup that could not run is shown as NOT CHECKED and gives INCOMPLETE, so "not
  checked" never reads as Go.
- **Stars never count as a good sign** (they can be bought); they are listed as info.
- **Go means the project looks established, not that the code is safe.** After cloning, run
  `scan-repo <folder>`.
- **What leaves the PC:** the repo's owner/name to api.github.com and
  api.securityscorecards.dev; the npm package name to registry.npmjs.org; and, only if you
  stored a Socket key, the package name and version to api.socket.dev. No sign-in is used for
  GitHub, which allows 60 lookups an hour (about 15 check-repo runs).
- **Socket.dev is optional and untested against the live service** (no key is stored, so the
  tests use canned answers). It uses Socket's single-package score lookup, which Socket marks
  as deprecated; if it stops working, check-repo reports "lookup failed" and carries on. Add a
  key with `.\setup\Set-HaltLaunchSecrets.ps1 -Name SocketApiKey`.
- **GitHub only.** Other hosts (GitLab, Bitbucket) are refused with a message. Scorecard has
  results only for well-known repos; for the rest it is listed as "no result".

