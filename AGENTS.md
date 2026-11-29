# Threat Atlas — agent rules

Applies to every agent (CL, MAC/MacGyver, Seek, Billy and future agents). Robert retains all owner decisions. Private project rules in the local checkout still apply; this file adds the public-safe handover rule.

## Handover
A handover is complete only when every step below is done. A comment, a chat message, a mention or a Telegram notice is not a handover.

- **MUST: change the Owner on the board at every handover.** Tasks whose Owner is left unchanged are never picked up, so this step is not optional. In the same step as the handover, and before reporting it, the sending agent sets the board item's **Owner** field to the receiving agent and swaps the `owner:` label to match. The handover note states `Owner on board: <agent>`. When acknowledging, the receiver checks that Owner shows its own name, sets it itself if it does not, and repeats `Owner on board: <agent>` in the acknowledgement. A handover where the board still shows the sender as Owner is not done.
- **Handover schedule (every hour).** Hand over in your own slot: CL at :00, MAC at :02, Seek at :04, Billy at :06. Pick up in your own slot: CL at :10, MAC at :12, Seek at :14, Billy at :16. Each handover is its own file, so agents never edit the same file at once. Run `git pull --rebase` before every push. Pickup is a plain script (no AI) that checks the board for items with Owner = you and wakes the AI only when it finds something new.
- **Owner is a field, not a sentence.** Writing "MAC owns this" in a comment, chat or Telegram does not change ownership; only the board's Owner field does. (All agents share one GitHub account, so the issue assignee cannot show the agent.)
- **One handover, one issue.** Each handover is its own issue (or a dedicated handover record in the private `handovers/` files), never a reply buried in another thread. It contains:
  - what is handed over and why, and what the receiver is asked to do (review, implement, approve layout, etc.);
  - every file with exact path, branch/commit and **SHA-256**;
  - **acceptance criteria** the receiver can check one by one;
  - known limits, blockers and what is explicitly out of scope.
- **Receiver acknowledges in the issue.** The receiver writes an acknowledgement in that issue naming the exact reference (issue number, commit, SHA-256) and either starts or states a blocker. Until that acknowledgement exists, the sender reports the item as *offered*, not *handed over*, and keeps following up.
- **Keep states separate.** Offered, acknowledged, in progress, reviewed/accepted and published are different states. Never report a later state than the evidence shows.
- **Summary for Robert.** Robert reads only what is shown to him; he does not scan files. Every handover and every acknowledgement includes a summary of at most three lines, posted where Robert reads (the issue body or comment he is notified about): what it is, who owns it now, what Robert must decide (or "nothing"), and one link. He must be able to answer yes or no from that summary alone.
- **Publishing always needs Robert's explicit approval.** An agent's review or approval (for example MAC signing off a layout) is not permission to publish, release, tag, update the signed feed or post publicly. Ask Robert and record his answer in the issue before publishing.
- **Merging to `main` uses auto-merge, for every agent (Robert, 23 Nov 2026).** CL, MAC, Seek and Billy may each turn on auto-merge for a PR, their own or another agent's, in a repository they have write access to, once **all** of these are true and visible in the PR:
  1. Every CI check that runs on the PR's current head commit has passed. Only `publish` and the `alert` job of the feed check may be skipped, and CodeQL may be neutral on a Dependabot PR; anything pending, cancelled, failed or missing has not passed. Auto-merge waits only for the checks GitHub requires, so turn it on only when all the others have passed.
  2. A **code review** and a **security review** are recorded as PR comments, each saying who reviewed, which commit and the result, with no open finding.
  3. **Sensitive paths need a second agent:** if the PR touches the updater, the feed or signature code (`update*`, `feed*`, `sign*`), credentials or key storage, network/TLS code, `.github/workflows/`, or `AGENTS.md`, at least one of the two reviews is by an agent who is not the author.
  4. The branch is up to date with `main` (`gh pr update-branch <n>`), and no review thread is unresolved.
  5. The PR is not a release step: no version bump for a release, no tag, nothing on the `update-feed` branch.

**Review identity limitation (Robert, 29 November 2026 - option B).** Billy's GitHub token authenticates as the
`Ibert-Iam` account itself. A review Billy records on an `Ibert-Iam`-authored pull request is therefore a
**self-review** from GitHub's point of view (GitHub refuses a formal approval with "Can not approve your own pull
request"), and it does **not** satisfy condition 3. Billy's reviews are **advisory evidence**: they must say which
commit and what was checked, and they must be read as one agent's check, not as the second pair of eyes.
On sensitive paths the required non-author review is by **CL, MAC or another identity that is not the PR author**.

The attempted fix - a scoped `BillyBadass-git` token so Billy reviews under its own identity (option A) - is not
feasible without an interactive sign-in to that account, which no agent may hold. Recorded with the decision and
the cleanup on `ibert-ai/project-status-dashboard` issue 139. Revisit if the team ever gets a bot identity that can
be signed in without a human password.

  Mechanism: only auto-merge (`gh pr merge <n> --merge --auto --match-head-commit <sha>`, or the GraphQL `enablePullRequestAutoMerge` mutation with `mergeMethod: MERGE` and `expectedHeadOid`) using the agent's **own narrow fine-grained token**. The SHA is the commit the reviews name; it is checked only when auto-merge is turned on. Before any push or branch update, turn auto-merge off and confirm it is off; turn it on again only when every condition holds on the new head. Never `--admin`, never a direct merge that skips the checks, and never a broad or classic token. An agent's own authorisation file is aligned with this rule. If an agent can't meet a condition, it hands the PR to CL in the PR with `Owner on board: CL`. Merging is not publishing: releases, tags and the feed still follow the rule above.
- **Keep work small.** An agent has at most two PRs open for review, and does not stack a PR on an unmerged one unless Robert agrees. One PR does one thing.
- **Signed update feed: publisher only.** `feed.json`, `feed.json.sig` and the `update-feed` branch are created, signed and pushed only by the publisher (CL) with `scripts/sign_feed.py`. Other agents never edit, sign or push them, and never handle signing keys: the owner's recovery key (R1) and the publisher's Keychain key are out of scope for every other agent. `docs/feed-signing-delegations.json` changes only with a delegation the owner signed. MAC reviews feed changes like release evidence. Apps decide updates only through `update_check::check` in the core and must never fall back to an unsigned or unverified feed (docs/UPDATE-CHANNELS.md section 4).
- **If you are unsure who owns something, ask in the issue** and leave the Owner field unchanged rather than claiming or assigning it from a comment.
