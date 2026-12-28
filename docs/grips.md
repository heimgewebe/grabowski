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

`agent-session-message` hands one follow-up to an existing cloud session. Exact-target actions use `session_id`. Bureau work uses the exact `run_id`, `worker_id` and `session_id` together. The grip uses the existing delivery store.

1. An operator connector (`primary` or `claude-code`) authorizes the target once: `action: bind` with `authorization`, a reference to the owner instruction that names this session. The cloud connector cannot bind, because all cloud sessions share it and its own claim proves nothing. For a run, Bureau must name that worker for an open run and must not name another session.
2. A sender uses `action: send` with the target, a `delivery_id` and the `message`. An unbound or different session, a closed or unobservable run and a login that could bill beyond the plan are refused before anything leaves the host.
3. The recipient confirms with `action: confirm` and the token that only the delivered message contains, optionally with a `note`. This needs Grabowski in the receiving session; without it the state stays `sent`.
4. `action: status` returns the state of one delivery. `action: unbind` withdraws a wrong or outdated target and keeps its history. A withdrawal during the checks of a `send` stops that message; once it is leaving, the withdrawal is refused and must be repeated.

| State | Meaning |
| --- | --- |
| `sent` | The Claude CLI accepted the message for exactly this session. |
| `confirmed` | The recipient returned the token. |
| `not_sent` | The CLI did not start, or it named the session as missing or archived. A new `delivery_id` is safe. |
| `outcome_unknown` | Timeout, interruption or an unclear answer. The message may have arrived; it is never posted again. |

Repeating a `send` with the same `delivery_id` returns the stored state. A message is not an approval by the owner and grants no write access; `confirmed` shows receipt, not that the work was done.

### Resolve a project session for FYI

An operator connector can add `project` to an exact-session `bind` without a Bureau run. The owner authorization must identify that session for the project role. Use the canonical lowercase `owner/repo`, an exact role, `provider: claude-code-cloud` and an explicit UTC `valid_until` in `YYYY-MM-DDTHH:MM:SSZ` form. Withdraw the existing binding before replacing its project authorization or validity.

```json
{
  "action": "resolve",
  "repo": "heimgewebe/manabrew",
  "role": "project-agent",
  "provider": "claude-code-cloud"
}
```

Pass these parameters to `grip_run` with `name: agent-session-message` and `allow_mutation: false`. Resolve reads the local store and returns a `session_id` and `binding_sha256` for exactly one current match. Expiry, withdrawal or a recorded provider refusal for a missing or archived session disqualify that binding. Multiple eligible matches block the request. PR authorship, quoted PRs and receipt confirmations can help an operator identify the thread. The explicit binding is the authority for project FYI. Provider state reflects the refusals recorded locally.

For a project FYI, use the returned `session_id` and `binding_sha256` in `action: send` alongside the ordinary message and delivery ID. The grip checks the selection again after the cost check. If it changed, resolve the project again before attempting a new delivery. Use `action: status` with the exact target and ID for an existing delivery. New work requires its own authorized Bureau run, worker and session binding.

Starting `claude -p --cloud <session>` as a task still works under the ordinary rules for local agents. It asks for the repository of its working directory and is therefore blocked while another writer holds it. It also lacks the target, cost and repeat checks above, so prefer the grip.
