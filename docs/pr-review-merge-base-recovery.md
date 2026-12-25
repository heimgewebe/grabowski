# PR/Compare merge-base drift: fail-closed settlement recovery

## Safety boundary

GitHub documents that a pull request's **Files changed** presentation and its
generic **Compare** view can use different merge-base anchors after the base
branch advances:
<https://docs.github.com/en/pull-requests/reference/pull-requests#differences-between-commits-on-compare-and-pull-request-pages>.

`tools/codex_review_settlement.py` reads mutable PR-specific GraphQL file paths,
`gh pr diff`, and commit-SHA-addressed Compare file/patch evidence. The latter
authenticates its own base/head pair, **not necessarily the historical merge-base
used by the PR file view**. A workflow rename from
`.github/workflows/ci.yml` to `docs/ci.md` can appear as a modification of
`docs/ci.md` under a newer anchor. Destination-path equality therefore does
not establish rename-origin or semantic diff equality.

If PR and immutable Compare evidence disagree, settlement **must fail closed**.
Never suppress the mismatch, accept REST rename provenance based only on matching
file counts/paths, downgrade critical-path review, or copy an older R3 decision.

This recovery path addresses *availability after base drift*, not the general
problem of authenticating GitHub's historical PR-specific merge base. The
synthetic Git DAG from issue #1596 establishes anchor-dependent rename identity;
it is **not** proof that GitHub chooses the historic anchor in that exact DAG.
Issue: <https://github.com/heimgewebe/grabowski/issues/1596>.

## Deterministic triage (observation only)

1. Record repository, PR number, exact remote `headRefOid`, `baseRefOid`,
   `changedFiles`, main HEAD, and the complete changed-file/diff identities.
   Check unresolved review threads and required CI. Record actual branch,
   checkout identity, dirty state, active owner lane, processes, resource leases,
   and any earlier unknown-outcome fences.
2. Read immutable Compare metadata and patch for the exact head/base SHAs.
   Reject partial pagination, >300 Compare files, truncated patch, missing
   rename/copy previous path, bad compare commit identity, or changed count/path
   disagreement. Preserve canonical patch-content identity and A→B→A guards.
3. If PR and Compare changed-file provenance or canonical patch identity differ,
   **stop settlement**. Do not classify the diff as documentation-only based on
   `docs/` destinations.
4. Verify that a base-drift recovery is appropriate and that the particular
   branch has a live, exclusive, scoped Grabowski owner. On a blocked, dirty,
   foreign-owned, or uncertain lane: do not retry or hand-edit the branch.
5. Use the native Grabowski `pr-base-converge` grip only with the *fresh,
   exact* expected remote PR HEAD and main/base SHA, respecting its admission
   contract. Do not replace it with a force-push, raw rebase, direct main
   mutation, or a GitHub API shortcut. Preserve the original PR and its source
   history. If the grip returns `outcome_unknown`, read its named receipt
   and GitHub branch state before considering any further effect.
   A failed CAS publication returns a `failed` receipt whose output carries a
   bounded `cas_failure` projection: `outcome` (`not_applied_proven` or
   `outcome_unknown`), `phase`, a closed `code` (for example `lease_stale`,
   `non_fast_forward`, `remote_rejected`, `auth_denied`,
   `transport_unreachable`, `push_exception`, `unclassified`), the fixed
   `matched_marker` that justified the code, push response digests, remote
   readback SHAs and the CAS evidence digest. Provider text is never copied.
   A marker-backed code (`lease_stale`, `non_fast_forward`, `remote_rejected`,
   `remote_failure`, `auth_denied`, `transport_unreachable`) is only kept with
   its own fixed marker; `push_exception`, `push_timeout` and `unclassified`
   carry none. A markerless code also needs its own residual evidence:
   `push_exception` a bounded non-timeout `exception_type`, `push_timeout` a
   timeout exception or exit code 124, and `unclassified` (like every
   marker-backed code) no exception evidence and, for `unclassified`, no exit
   code 124. `phase=unknown`/`code=evidence_missing` keeps no exit code, ref
   flag or exception type. Any other CAS status is reported as
   `outcome_unknown`.
   `not_applied_proven` always pairs with `effect_proven=false` and
   `effect_not_applied_proven=true`; `outcome_unknown` never sets either flag
   to `true`. Contradictory effect evidence is reported as `outcome_unknown`
   with both flags `null` (not established). A missing,
   untrusted or unjustified classification is reported as
   `phase=unknown`/`code=evidence_missing`, never as a cause; the durable
   readback re-checks the same rules and fails closed; it also requires
   `cas_failed` to coincide with a `failed` receipt, a completed action with a
   `passed` one, and a result without an action with a non-passed one;
   any other action value is rejected. A recorded action must come from the
   action phase.
   Closed-set checks are total: a list, dict or other non-string value in a
   closed field (code, flag, marker, outcome, receipt status) is not a member
   and degrades the projection or fails durable revalidation with the
   documented closed-type error, never with an incidental `TypeError`.
   The grip runner applies the same rule to every action's requested
   `receipt_status`: only the exact strings `passed`, `blocked` and `failed`
   are honored, absent/null keeps the default, and any other value produces a
   failed receipt with the `receipt_status_closed_type` check.
   A residual push field (exception type, return code, porcelain flag,
   target-line flag) that the producer emitted outside its closed type is
   drift: the projection does not normalize it to null and keep the cause,
   it degrades the whole classification to `unknown`/`evidence_missing`.
   Every classified cause carries both push-response digests
   (`push_stdout_sha256`, `push_stderr_sha256`); without them the projection
   degrades to `unknown`/`evidence_missing` and the durable readback rejects
   the record.
   Every classified cause records `porcelain_target_line_present` (a boolean:
   did stdout contain a porcelain line for the target ref, even one whose
   flag is unsupported and projected as `null`); a flag implies a line, and
   exception causes never carry one. A porcelain rejection code requires the
   rejected (`!`) target flag, a stderr marker code requires
   `porcelain_target_line_present=false`, and
   exception codes carry an integer, failed (nonzero) push result, and `push_exception`
   never carries the exit-124 timeout sentinel.
   `not_applied_proven` is only kept when its own evidence supports it: a
   target-specific refusal in the push response itself (a classified porcelain
   rejection of the head ref: `lease_stale`, `non_fast_forward` or
   `remote_rejected`), a nonzero push result and authoritative post-push
   readbacks of both the head branch and the pull ref equal to the
   receipt-bound `old_head` (the producer applies the same rule before it
   claims `not_applied_proven`). Readback equality alone never proves absence:
   an applied push could have been reverted by another actor before the reads,
   so exceptions, timeouts, transport/auth markers, `remote_failure` and
   unclassified responses stay `outcome_unknown`. Otherwise the projection reports
   `outcome_unknown`, and the durable readback rejects the record. On the MCP surface
   the result is stored after the grip returned and can be reread with
   `grip-result-readback` and the original `receipt_sha256` without repeating
   the push; a storage failure appears separately as
   `pr_base_converge_result_readback_unavailable`. Neither the projection nor
   its readback grants retry authority.
   The store publishes each readback atomically: the JSON is written and
   fsynced into a private pending file, renamed onto its receipt-named path
   with the kernel-atomic `renameat2(RENAME_NOREPLACE)` and the directory is
   fsynced. An existing record, also one created concurrently by a writer that
   ignores the publisher lock, is validated as a replay or rejected as a
   conflict, never replaced; without kernel support publication fails closed
   instead of falling back to a replacing rename. The exclusive publisher lock
   serializes cooperating publishers and their pending-file cleanup. An
   interrupted publisher therefore
   leaves at most a pending file (removed by the next publisher), never a
   truncated or multiply linked receipt-named file. Readers take no lock and
   write nothing, so `grip-result-readback` stays write-free and also works on
   stores created before this change or mounted read-only.
6. Read GitHub again: verify the new PR head, base, ancestry, remote SHA,
   unchanged main, and absence of unintended source loss. Convergence can remove
   the anchor divergence for this revision, but **cannot** authenticate all
   historical merge-base cases.
7. On the **new** exact HEAD/base/diff: rerun the relevant focused and full
   tests, GitHub checks, independent high-critical R3, five-pass selfreview,
   and Codex thread triage. Existing review findings still block until
   legitimately resolved. A green Python matrix is not a settlement PASS.
8. Only the protected Captain gate may integrate a ready, current revision.
   Keep issue #1596 open when the general merge-base provenance question remains.

## Required regression invariants

- Same destination path and changed-file count, but different historical
  rename provenance, must **not** imply an authenticated comparison.
- If the mutable PR diff and SHA-pinned Compare diff describe different patch
  content, `_live_state` must raise `SettlementError` **before** policy
  classification or review settlement.
- Canonically identical patches with only index-hash abbreviation or optional
  hunk-context-label differences may match; true content/rename differences may not.
- Critical `.github/workflows/**`, `.github/actions/**` and Nix trust paths
  remain high critical, including rename/copy origins.
- A→B→A head races, ambiguous/incomplete pagination, Compare truncation,
  >300-file limits, and missing revision bindings must remain fail-closed.

## Authentic executed recovery example (historical, not reusable authority)

On 2026-10-21, PR #1594 advanced from
`4f1d90936bca9bf6e6f37e1bb890cc8211186d47` to
`dd455fecf126b8b47cbcc4af12f3d9e6dddc285a` using Grabowski
`pr-base-converge`, with main/base
`c9aa2fc3934a0e3353557ceff780bd6233eb7ddb`.
Receipt SHA-256:
`d91dba13153c1b3405be90b34bb4b462752815a95395a07ace2752adcfabb55c`.
GitHub confirmed a pushed new head, retained original PR, and unchanged main.
The PR remained Draft; `Codex review settled` remained failed.
These immutable historical values are **not** admissible as preconditions for
any future mutation, reviewer decision, or Captain merge.
