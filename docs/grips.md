# Grabowski Grip Surface

## Bureau Pickup Grips

The stable `grip_run` surface exposes three narrow wrappers around the existing typed Bureau pickup adapter:

- `bureau-pickup-execute` dispatches one complete request to `grabowski_bureau_pickup_execute`. It does not duplicate claim, lease, Registry-root, recovery or compensation logic.
- `bureau-pickup-status` reads one run through `grabowski_bureau_pickup_status` and remains read-only.
- `bureau-pickup-release` dispatches only to `grabowski_bureau_pickup_release`, which requires terminal Bureau readback and exact unchanged owner/resource binding.

This surface exists because long-lived clients may retain a frozen top-level MCP schema while `grip_run` remains available. A pickup grip is not a fallback to shell, Python module execution or generic resource release. The underlying typed adapter remains authoritative for operator gates, Registry-root binding, immutable journals, compensation, ambiguity handling and terminal release.

Receipt semantics are explicit:

- a successful commit, status read or release is `passed`;
- `claim-commit-recovery-required` is `blocked` and preserves the structured recovery result;
- `claim-commit-not-applied` is `failed` and preserves compensation evidence;
- an incomplete release is `failed`; other release refusals remain `blocked`.

The grips do not establish task verification, workspace cleanup authority, permission to release foreign leases, or safety of retrying an ambiguous commit without fresh authoritative readback.

## Exact protected-base object materialization

`remote-head-materialize` normally rejects protected remote branches. If an isolated, clean, non-protected writer lane needs the exact commit advertised by `origin/main` or `origin/master`, explicitly select `source_role: protected-base-object-only` together with the existing `repo`, `lane_id`, `remote_branch`, `expected_local_head` and `expected_remote_head` bindings.

This mode reads a protected branch as a source identity only. All existing SSH identity, exact remote-head, ancestry, live lease and lane-lock checks apply. The fetch writes only Git objects, not refs, tracking refs, tags, FETCH_HEAD, the index or any checkout. The lane remains at its original head; acquire a successor lane at the imported commit. It never grants authority to advance protected branches, publish, merge or deploy. A protected lane branch, missing opt-in or invalid role is refused. Protected checkout synchronization continues to use `post-merge-sync-apply`.

## Messages to an existing Claude Code cloud session

`agent-session-message` hands one follow-up to a cloud session that already works a Bureau run. It writes nothing in a local checkout, so it creates no task, lease, worktree or session. Starting `claude --cloud <session>` as a task is refused, because that would claim the working directory it never touches. `claude --cloud "<description>"` starts a new session and keeps the ordinary agent rules.

1. The receiving session binds itself once: `action: bind` with `run_id`, `worker_id` and `session_id`. Bureau must name that worker for an open run. The binding cannot be changed.
2. A sender uses `action: send` with the same three fields, a `delivery_id` and the `message`. A closed run, another session or a login that could bill beyond the plan is refused before anything leaves the host.
3. The recipient confirms with `action: confirm` and the token that only the delivered message contains, optionally with a `note`.
4. `action: status` returns the state of one delivery.

| State | Meaning |
| --- | --- |
| `sent` | The Claude CLI accepted the message for exactly this session. |
| `confirmed` | The recipient returned the token. |
| `not_sent` | The CLI did not start, or it named the session as missing or archived. A new `delivery_id` is safe. |
| `outcome_unknown` | Timeout, interruption or an unclear answer. The message may have arrived; it is never posted again. |

Repeating a `send` with the same `delivery_id` returns the stored state. A message is not an approval by the owner and grants no write access. All cloud sessions share one connector identity, so Grabowski proves the run, its worker and possession of the token, not which cloud session made a call.
