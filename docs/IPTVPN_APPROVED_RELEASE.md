# IPTV VPN Bot - approved publication policy

The bot repository remains private. GitHub's free private repository ruleset
restriction is not changed by this policy. The protected VPS repository is
the approval authority for controlled publication.

- Verify the private source PR was merged to main and its exact main CI
  succeeded. Record that reviewed evidence and the exact commit and tree in
  `ops/iptvpn-release-approval.json` through a VPS PR. The current receipt
  was independently read from GitHub before this policy was merged.
- The existing metadata-alignment job must match that approval before it
  writes to the checkout. The root-owned local gate checks the approved
  main commit, tree, tracked bytes, index and nonignored untracked files
  before systemd starts or reloads this service.
- Startup checks are local and do not load credentials or call GitHub.
  The original PM2 reload is retained after the check.
- This is not a generic automatic deployment pipeline. For a future approved
  source release, review the exact delta, validate the private PR and CI,
  update the protected approval and reviewed release procedure together,
  and stage the corresponding local approval update with rollback before
  restarting/reloading. The installer refuses to overwrite an existing
  differing gate. Do not remove the gate to install an unapproved release.
- This is a safeguard for the controlled workflow and systemd entry points,
  not a substitute for repository rulesets or a defense against root.
  Manual Git/PM2 commands by privileged operators and automatic PM2 child
  restarts can bypass the systemd entry point. Ignored private runtime data,
  installed dependencies, and credentials are outside the source-tree
  attestation. Do not expose the private repo or add a new token to solve
  the plan limitation.
