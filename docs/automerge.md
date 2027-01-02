# Automerge

A bot (`.github/workflows/automerge.yml`, logic in `.github/scripts/automerge.js`)
merges pull requests that GitHub reports as mergeable, and leaves one comment
on those that are not, saying what to fix.

It squash-merges a PR when:

- GitHub says it is mergeable: no conflicts and every requirement of the `main`
  ruleset met (`Go`, `golangci-lint`, `Soroban contract`, `Merge gate`, `Malware scan`);
- the `Malware scan` status passed and the PR has no `security-hold` label;
- no reviewer has an unresolved "changes requested";
- if the PR touches `.github/` or `scripts/`, a maintainer approved its current
  head commit (see below).

### Workflows and scripts need a maintainer

Workflow files run with repository secrets and write tokens, and the release
and attestation jobs run what `.github/` and `scripts/` say, so a green CI run
proves nothing about a change to them: the PR may have changed the CI. The bot
therefore merges a PR that adds, edits, deletes or renames anything under
`.github/` or `scripts/` (a rename counts on either side) only when:

- a reviewer's latest review **approves**, and
- that review was submitted on the PR's **current head commit**: a push after
  the approval needs a new one, since the approved code is no longer what
  would merge, and
- the reviewer is a **maintainer**: their role on this repository, read live
  from GitHub's collaborator permission API, is `admin` or `maintain`. The
  `write` role does not count, because it is the role contributors are
  commonly given. The PR author's own approval never counts, and a role the
  bot cannot read counts as not a maintainer (fail closed).

Until then the PR is held with the `needs-maintainer-review` label and a
comment listing the guarded files. Every other rule still applies: an approval
does not override a failing check, the malware scan or another reviewer's
"changes requested". PRs that touch neither directory behave exactly as
before. The `Merge gate` check still runs and flags the other maintainer-owned
paths for reviewers; for those it remains advisory.

It also starts CI for first-time contributors, but only after the malware scan
passed on that commit, and never for PRs that change `.github/` or `scripts/`.

Add the `no-automerge` label to keep a PR out of it. To try a change to the bot
without side effects, run the workflow manually with `dry_run` on.

GitHub reports a PR's mergeable state per viewer. This repo's ruleset lets admins
bypass the pull-request rules, so a PR an admin sees as `clean` can read as
`blocked` to the bot's token. The bot therefore does not trust `blocked` on its
own: if every required check and the malware scan are green it attempts the
merge, and if the ruleset refuses, it comments with GitHub's reason.

### Actions policy for `pull_request_target`

The Automerge and Malware scan workflows use the `pull_request_target`
trigger. Since 2 December 2026 GitHub blocks `pull_request_target` by default
in public repositories unless an Actions policy allows it. A blocked run does
not start a job: it ends in `startup_failure` with no logs, and its run
annotation says:

> GitHub restricts `pull_request_target` on public repositories by default. To allow the event trigger, configure an Actions policy.
>
> https://gh.io/securely-using-pull_request_target#default-policy-for-pull_request_target

No comment is posted on the PR. Because the `Malware scan` status is a
required check, it never reports, and the PR stays blocked with no message on
the PR itself. Automerge stops running for the same reason.

A maintainer must configure an Actions policy that allows
`pull_request_target` for this repository (or its organization). In the
repository settings, open **Settings → Actions → General → Workflow
permissions** (or the organization's Actions policy) and allow the
`pull_request_target` event for the Malware scan and Automerge workflows. Do
not allow it repository-wide for workflows that check out or run PR code: the
reason these workflows use it is that they never execute PR code.

Until the policy is in place, a maintainer can run the scanner by hand. The
manual run uses the base branch and does not need `pull_request_target`:

```sh
gh workflow run malware-scan.yml -f pr=<n>
```

Replace `<n>` with the PR number. Leave `pr` blank to sweep every open PR. A
manual Automerge dry run is also available:
`gh workflow run automerge.yml -f dry_run=true`.

### Automerge tests

The scenarios the bot is tested against are in `.github/scripts/automerge.test.js`.
`make test-gate` (also `make test-merge-gate`) runs them with the merge-gate
script's tests, and CI runs that target on every PR.
