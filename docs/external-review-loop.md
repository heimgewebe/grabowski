# Self-review-first PR review loop

Status: active

## External review is explicit (2026-12-05)

Starting a signed first-party review session does not launch a provider,
create a decision-bound reviewer slot, acquire a provider lock, or scan the
review job inventory. The compatibility response `claude_advisory` reports
`not_applicable` with `external_review_requires_explicit_request`.

The required exact-revision first-party review and CI remain unchanged.
Use the existing explicit independent review job path only where the task
actually requires an independent decision. Optional plain external review
tools remain available for a deliberate second opinion; verify actual
findings against source and tests. No additional quota or usage credits are
authorized by session creation.

The retired automatic dispatch previously made an ostensibly optional
provider a mandatory merge dependency. Existing decision-bound job origins,
role receipts, material rejections and GitHub finding debt retain their
original meaning and are not erased, reclassified, or waived by this change.
The historical prompt is retained only for role-schema compatibility.
Explicitly requested decision-bound review continues through the existing
job-start binding and reconciliation path documented below.

## Decision

Grabowski self-review remains the universal required review control. Under review policy v5, `high_critical` requires five distinct, substantive, exact-revision **self-review phases** with authenticated execution and complete semantic output. It does **not** by itself require an independent external provider review. An additional independent reviewer is mandatory only after an explicit PR-specific opt-in. GitHub Codex settlement is a separate explicit opt-in (`codex_review_required=true`), except that already existing material Codex findings and trusted unresolved threads still block independently of whether a new review is requested. A provider quota failure is neither a self-review PASS nor a waiver of finding debt.

External review is optional to request, not optional to settle after a concrete finding exists. The atomic Captain merge guard treats every unresolved inline review thread whose root comment was authored by a trusted supported review actor, plus every outstanding structured `CHANGES_REQUESTED` review from such an actor, as merge debt. Current trusted sources are GitHub Codex and the recognized Claude review bots; both REST `[bot]` logins and GraphQL bare bot logins are accepted. That debt survives head changes: an unresolved finding on an older commit still blocks until the thread is resolved. A resolved trusted thread is terminal for this transport-level gate; an untrusted review bot does not acquire merge authority merely by commenting.

The universal finding-debt check is independent of whether the provider was required to run. It executes from live GitHub review-thread state both before merge-resource acquisition and immediately before merge dispatch. Missing or truncated thread visibility fails closed. The existing current-head Codex settlement remains a separate provider-specific requirement only for pull requests where `codex_review_required=true`; it is neither implied by nor a substitute for the five authentic semantic self-review phases. Existing real finding debt still blocks an optional settlement.

The required controls remain independent:

1. current base, head and `gh pr diff` binding;
2. risk-scaled Grabowski self-review;
3. terminal finding triage;
4. green CI;
5. mergeability and target identity;
6. five authenticated, substantive, axis-distinct phases for high-critical PRs; a separate independent review and current-head Codex settlement only where explicitly required;
7. Captain authority and recovery controls where Captain executes the merge.

### Decision-bound local reviewer jobs

A review that is intentionally decision-bound must be declared **before launch** through `grabowski_job_start.decision_review_binding`. The binding names exactly one `repo`, `pr`, `head_sha`, `base_sha`, `diff_sha256` and stable reviewer `slot`. Grabowski normalizes it and places it inside the hash-bound durable job origin; the later merge caller does not supply the reviewer inventory. The started reviewer receives a result contract and must emit exactly one final line beginning with `GRABOWSKI_DECISION_REVIEW_V1=` followed by the bound JSON result. Valid semantic verdicts are `PASS_THIS_REVISION` with `material_findings=0` or `REJECT_THIS_REVISION` with a positive material finding count.

For `high_critical`, the self-review audit carries `independent_review_required=false` by default; it may be `true` only under the separately explicit independent-review requirement. Captain preflight and the atomic merge guard reconcile the bounded durable-job registry for the exact repo/PR/head/base. **Only when such an independent review is explicitly required**, at least one PASS in an `independent-*` slot must additionally be backed by server-derived origin provenance showing that the job launched the canonical `grabowski_agent_role --role review` wrapper, that its inner command matches exactly one enabled catalog `review_only` route with `independent-review` capability, and that the create-only role receipt proves an unchanged frozen worktree in the read-only role sandbox. A caller-selected slot name or generic result marker alone contributes zero independent PASSes. For pre-deployment bootstrap, a job created by an older trusted Grabowski runtime may omit the explicit provenance object only when its stored argv is byte-for-byte hash-equivalent to the origin-bound launch argv; reconciliation then derives the same role/route provenance from that exact argv. Any redaction, hash mismatch or route ambiguity disables this compatibility path. Preflight may mark a non-request diff digest as `diff_identity_deferred` rather than claiming equivalence; the atomic merge guard alone proves accepted canonical, canonical-v1 or current-provider raw aliases from live diff bytes. The `independent-*` slot remains a grouping convention and does not by itself prove use of a different provider family. Captain scans the bounded durable-job registry for every matching PR/head immediately before final dispatch. Non-terminal jobs, invalid origin/finalization data, successful jobs without a valid result marker, base/diff drift and any material REJECT block. A terminal infrastructure failure without a semantic marker is retained as an infrastructure attempt and may be followed by a successful replacement in the same slot; it never counts as PASS itself. A later generic PASS does not erase a prior material REJECT. The same per-PR/head filesystem lock serializes decision-bound job registration with the final reconciliation and merge dispatch, so a cooperating reviewer cannot be registered in the gap after reconciliation.

### Finding-specific refutation

When a concrete independent finding is disputed, use the same canonical decision-bound reviewer job, with `--refutes-job grabowski-job-<original-unit-id>` immediately before the role's `--output` argument. Keep the existing v1 `decision_review_binding` (same repo, PR, base, head and diff identity); select a canonical independent review route from a different provider family **and** independence group. Do not copy the finding or receipt hash into a free-form approval. The existing job launcher resolves the terminal original review and its immutable role receipt before admitting the targeted job. The registered V2 role provenance carries the selector; the role rechecks its origin, reads the actual original findings and derives the reviewer prompt, rather than trusting caller instructions.

A correcting PASS must provide the ordinary verdict and findings plus explicit `refutations` for every original concrete finding digest. Each assessment has `finding_sha256`, a substantive source-based explanation `assessment`, and `evidence_refs` using exact `path:Lx-Ly` or `path:revision:Lx-Ly` anchors. Tool-less providers receive bounded source excerpts derived from the exact Git blobs and cannot claim references outside those excerpts. Source-aware reviewers retain the existing read-only sandbox. The correcting reviewer must also examine the full bound change before issuing a PR-wide PASS. Source identity and complete evidence do not prove semantic infallibility.

Reconciliation retains the original REJECT and identifies its exact independently authenticated correction. A generic later PASS, incomplete refutation, wrong revision or receipt, same-family/group review, unresolved uncertainty, new material finding or invalid provenance cannot discharge the original debt. The actual independent PASS count is not inflated by reclassifying the original result. Other finding debt, required CI, source binding and merge authority remain unchanged. No separate registry, approval mechanism or receipt store is introduced.

Older runtimes can continue inspecting unrelated v1 job bindings after a rollback. A verifier that predates targeted provenance may block the affected revision rather than recognize its correction; do not rewrite old receipts to accommodate it.

This contract governs only reviews launched as decision-bound through the typed Grabowski job surface. Generic decision-bound jobs may still create blocking finding debt, but only the server-derived read-only reviewer-role provenance described above can satisfy an explicitly requested independent-review requirement. It does not turn arbitrary external LLM output into merge authority, prove review quality, prove a different provider family, prevent a non-cooperating external GitHub actor from merging, or claim complete detection of deliberately indirect same-UID execution.

## Current source/runtime boundary (PR #1649)

The source implementation includes the new signed primary-connector first-party
review session, source-read, axis-submit, and exact five-axis verification path.
Until the Nix-installed runtime actually registers those three MCP tools and
deploys an independently protected signer trust anchor, their source existence
cannot authorize Captain or seal the pending original PR review plan. Five
technical PASS jobs still do not constitute five semantic reviews. Missing,
stale, or spoofed signed controller evidence remains BLOCK. Do not undraft or
merge PR #1649 based only on green tests.

For a lane-backed Agent Execution Fabric Candidate under self_review policy, an
as-yet unperformed controller review is a **pending source-bound handoff**, not
the negative semantic verdict BLOCK. Collection freezes the Candidate and may
start deterministic tests, but must not start a fake negative review task. The
coordinator returns controller_self_review_pending, does not enqueue a pointless
polling loop, and retains the exact Candidate/diff/patch identity. An explicitly
selected catalogue-bound read-only reviewer can later resume through
grabowski_agent_workspace_role_retry, with a real reviewer outcome bound to the
immutable frozen Candidate. An arbitrary Python one-liner returning PASS is
refused as a reviewer replacement. This optional reviewer recovery does NOT
replace the separately missing provider-independent signed first-party Candidate
completion endpoint; until that endpoint is implemented and deployed, the
automatic provider-free Candidate workflow is not end-to-end complete. Neither
green tests nor pending implies approval.

## Depth policy

The policy counts substantive evidence records, not independent model launches or repeated readings of the same bytes. The legacy v5 field names `review_iterations`, `minimum_review_iterations` and `actual_review_iterations` retain their existing wire semantics. A single coherent inspection may produce several distinct semantic records. Further inspection is useful when a specific risk, contradiction, missing source range or finding warrants it; repeating an already established observation merely to fill a counter is not useful.

| Review tier | Minimum evidence records | Trigger |
| --- | ---: | --- |
| `documentation` | 1 | ordinary documentation-only diff up to 500 changed lines and 15 files |
| `very_small` | 1 | small uncomplicated code diff |
| `standard` | 1 clean substantive record; 2 for legacy multi-record evidence or material first-review findings | other non-trivial diff or large documentation-only diff |
| `important_repo` | 3 | non-documentation diff in `heimgewebe/weltgewebe` |
| `high_critical` | 5 | high-critical path, large diff, high uncertainty, or many first-pass findings |

A clean standard review may use one record with the existing required focus areas, complete reviewed-file set, exact head/base/diff binding, zero first-review material findings, a substantive summary, and at least one concrete line reference to a changed source path. A first-review material finding requires an additional record; concentrate that follow-up on the finding and affected behavior. High uncertainty and other critical risk triggers still escalate independently. The single-record alternative uses the existing ordinary self-review trust boundary; a reference identifies source for inspection but is not a new signed source-read proof. Existing two-record and deeper v5 audits retain their recorded floor and wire format. An older gate with the previous two-record minimum may reject new single-record standard evidence; deploy the compatible gate before relying on that alternative.

The high-critical minimum remains five distinct, ordered and authenticated semantic axes. No technical PASS task substitutes for any of them, and a single coherent inspection must not omit a material perspective. A focused additional or independent review remains appropriate where justified by the risk or unresolved evidence. Open material findings block independently of the number of records.

Use a common understanding of the exact diff and relevant source across the
semantic perspectives. Do not prescribe separate review runs or mechanically
re-read the same ranges. In an authenticated first-party session, an axis report may set
`"reuse_session_reads": true` when the controller actually has the previously
returned source content available for the new analysis. The server binds the
exact pre-submission signed read IDs from that same session; no new read receipt
is fabricated. Read new or missing source ranges as needed, and re-read when
context is unavailable. This does not reduce required semantic axes, distinct
observations, canonical diff coverage, or the obligation to resolve material
findings. Without the explicit reuse field, axis-local read requirements remain
unchanged. Existing signed receipts retain their original semantics.

For Commonworld pull requests, the first PASS axis may combine
`coverage_reuse_batch_id` and `generated_mirror_coverage: true`. The
verifier first revalidates the earlier complete directly reviewed batch
and then checks exact generated release copies against the resulting
coverage. Neither proof substitutes for current semantic observations,
and both proof digests are bound to the resulting audit when used.
Recursive inherited coverage, changed source identities, incomplete
coverage and unresolved material findings remain rejected.

These optional report fields extend the signed state format. Old readers
that reject either field or their combination cannot safely verify that
new state, including subsequent same-revision reviews of affected PRs.
Deploy and verify the compatible reader before using the new report
selectors; retain a verified reader-compatible runtime for rollback once
new-format evidence is published. An older incompatible runtime may
still be used for emergency recovery, but cannot certify those affected
reviews until a compatible reader is restored. Never delete or rewrite
signed review history to make a downgrade pass.

Recommended order:

1. correctness and contract changes;
2. regression paths and compatibility;
3. tests, negative cases, and failure handling;
4. security, authority, data integrity, and integration boundaries;
5. mandatory adversarial countercheck for all high-critical work.

A repeated summary without a new substantive assessment is not a distinct evidence record; normalized duplicate summaries are rejected. Shared authenticated source reads are not a substitute for distinct judgments, but do not require another reading when the actual returned source remains available. `uncertainty` must be a finite value from 0 to 1, and `material_findings_after_first_review` must equal iteration 1. Any change to repository, PR number, head or diff invalidates the evidence and restarts the loop.

## Workflow

Create the self-review scaffold once for the current head and diff using the
managed preparation directory outside the reviewed checkout:

```bash
python3 tools/pr_review_gate.py \
  --pr <PR_NUMBER> \
  --managed-artifacts --write-self-review-template self-review.json \
  --json
```

Review the actual diff and fill the file at the returned template path (keep
mode 0600), then evaluate it using its managed artifact name:

```bash
python3 tools/pr_review_gate.py \
  --pr <PR_NUMBER> \
  --managed-artifacts --self-review self-review.json \
  --write-self-review-audit self-review-audit.json \
  --json
```

The gate derives the private directory under the existing self-review execution
state from the live repository, PR, base, head and canonical diff digest.
Managed artifact names are single components, not arbitrary paths; a changed
revision never reuses prior files. External packet creation can also use
`--managed-artifacts --write-external-review-packet packet`. The legacy
explicit in-checkout paths remain supported, but must not be used to prepare a
clean-checkout first-party review. No source path is ignored or automatically
cleaned.

Exit 0 means an evaluated PASS, exit 2 an evaluated BLOCK, and exit 3 a
technical input or execution error. JSON includes `execution_status`
(`evaluated`, `input_error`, or `execution_error`). Every nonzero exit
continues to block merge. In particular a newly written template can coexist
with a normal evaluated BLOCK; that does not make the preparation a failed
technical effect. Neither an existing template nor an error authorizes retrying
an old non-replayable task.

Both template and audit are create-only. Existing paths are never overwritten. The audit is compact evidence, not review prose. It records the exact head and diff hash, tier, required and actual iterations, finding counts, uncertainty, residual-risk state, gate verdict, and tuning signal.

## Required-check contract

A target repository may declare universal merge checks in
`.github/grabowski-required-checks.json`:

```json
{
  "schema_version": 1,
  "required_checks": ["Detect docs updates", "Core Guard Tests"]
}
```

The policy that authorizes the current merge is read from the exact PR base, not
from the proposed head. A head-side catalog is validated immediately but only
becomes authoritative after merge. A PR therefore cannot weaken its own missing-
check detection. Bootstrap mappings cover named repositories until their first
catalog reaches the default branch.

Catalogs are strict and bounded: schema version 1, no unknown fields, 1–64 unique
check names, and at most 200 characters per normalized name. Expected checks must report `pass`; missing or skipped expected checks block.
Any other failed, cancelled, pending, or errored check also blocks, while an
explicitly skipped non-expected on-demand job is neutral. The catalog therefore
detects universal checks that failed to run or disappeared. Repositories without a base
catalog or bootstrap mapping may use the legacy base-side
`.github/workflows/validate.yml` matrix contract.
Where none of these explicit policies exists, the ordinary PR review CLI uses
GitHub's own nonempty `gh pr checks --required` result, bracketed by the exact target
PR/head/base identity. A failed, empty, ambiguous or non-green native observation
blocks; an invalid explicit policy is never bypassed. The private exact-base CAS
fallback continues to require its existing explicit base-owned policy.
Captain independently revalidates native required checks and server-side merge
protection at dispatch. No duplicate catalog is needed for a public repository
with native required checks.

## Captain contract

For `pr-merge`, Captain `review_evidence` must be a valid `grabowski_self_review_audit` with:

- matching `repo`, `pr`, `head_sha` and `diff_sha256`;
- `gate_verdict: PASS`;
- `self_review_gate_valid: true`;
- `all_findings_triaged: true`;
- `actual_review_iterations >= minimum_review_iterations`;
- no unaccepted material findings;
- `tuning_signal: observe`;
- `review_policy_version: 5`; `independent_review_required: false` by default at every tier, or `true` only after explicit opt-in; five valid private server-signed semantic review receipts for `high_critical`.

The audit may additionally carry action and target digests. Captain rejects mismatched bindings. The readiness grip also requires an independently supplied expected diff hash by default; a GitHub approval or changes-requested state neither satisfies nor blocks the self-review contract.

When `codex_review_required=true`, `codex_review_evidence` is a separate Captain gate. `tools/codex_review_settlement.py` creates an idempotent `@codex review` request whose hidden marker binds repository, PR, current base, current head and current diff SHA-256. If identical trusted markers are duplicated, the earliest canonical request remains authoritative and fixes the review and finding cutoff. A trusted thumbs-up may appear on any identical canonical marker; the completion evidence separately binds the exact reacted comment, and Captain revalidates that marker and reaction while retaining the earliest cutoff. Settlement requires one of three trusted completion forms after the canonical request: a Codex pull-request review bound to the full head, a deterministic clean-result issue comment whose reviewed-commit token is a 10–40 character prefix of that head, or a thumbs-up reaction on a bound identical request marker. Every bounded review thread containing a trusted Codex comment bound to the current head must be resolved, including threads whose root belongs to an older commit or another actor and threads created before a duplicate marker. This current-head settlement set intentionally matches the atomic merge revalidator. Global historical or unsolicited finding debt remains narrower: only a thread whose root comment is from a trusted review actor creates cross-head debt, so a later trusted reply cannot promote someone else's root into merge authority. A new base, head or diff invalidates the request and all prior settlement evidence.

The settlement evidence records the tool's static diff classification for diagnostics, but that value is not required to equal the later self-review tier: uncertainty and discovered findings can escalate Captain's requirement after the request was created. Captain derives authority from its own current self-review and explicit parameters, not from the settlement's diagnostic tier.

Captain validates the evidence structurally and binds its digest into the short-lived execution intent. A `COMMENTED` review never clears an outstanding current-head `CHANGES_REQUESTED` or `PENDING` review. GitHub represents an unsubmitted `PENDING` review with no submission timestamp; it still blocks conservatively regardless of when the canonical request was created. A later trusted `APPROVED` review may supersede `CHANGES_REQUESTED` only when that approval is bound to the current pull-request head; submission order alone never lets a delayed approval for an older commit clear a newer blocker. Such a pre-request current-head approval does not itself complete the new request; an accepted review, clean result or reaction after the request is still required. A `PENDING` review must disappear from the live set through submission or deletion before a required Codex settlement can pass. When Codex is optional, a current-head `PENDING` draft with no concrete unresolved finding debt remains the non-blocking `optional_review_pending` diagnostic; any actual unresolved thread or unsuperseded structured `CHANGES_REQUESTED` review still blocks. Unsuperseded changes-requested debt is evaluated before the pending-only exemption, while a later valid approval may clear that structured blocker before a remaining draft is treated as optional pending. The atomic merge guard then reads the exact request, the bounded canonical issue-comment set, the bounded current-head review set, the selected review, clean-result comment or reaction completion, and the current thread set from GitHub twice: once before acquiring merge resources and once immediately before `gh pr merge`. Any missing object, body or actor drift, non-earliest request, stale head, changed diff, outstanding blocking review, changed thread set, unresolved thread, truncated result window, failed GitHub read or evidence mismatch blocks fail-closed. Request, issue-comment, review and reaction revalidation uses 100 items per page with pagination enabled and accepts exactly one page; any second page is an explicit boundedness failure. A clean-result comment is accepted only from a trusted Codex actor, after the request, when the entire normalized body matches the deterministic `Didn't find any major issues` prefix, one bounded single-line connector closing of at most 80 characters ending in punctuation or a bounded emoji shortcode, the reviewed-commit prefix matching the current head, and the known GitHub-Codex footer through end of body. Its exact body digest remains bound into the evidence. Multiline or unbounded success prose is rejected; the closing text itself has no authority.

The current `codex-review-settlement.yml` invokes `tools/codex_review_settlement.py ... evaluate` on relevant GitHub events; **evaluate does not create a Codex request**. A separate, explicit invocation of `tools/codex_review_settlement.py ... request` is required to request provider work. Captain does not make Codex settlement mandatory merely because a PR is high-critical; missing optional review evidence does not block in the absence of genuine finding debt. Existing unresolved Codex threads and changes-requested findings still block and require real settlement. Issue comments authored by `github-actions[bot]` do not start another settlement job, preventing action-origin recursion. A comment from `chatgpt-codex-connector[bot]` can trigger re-evaluation without implicitly requesting another review.

The workflow status `Codex review settled` is a diagnostic projection. GitHub Actions supports review, review-comment and issue-comment triggers, but neither review-thread resolution nor reaction changes as direct workflow triggers. A separate default-branch dispatcher refreshes the projection every 15 minutes and on manual dispatch by invoking the trusted settlement workflow for at most 100 open pull requests. It lists 101 candidates and fails closed instead of silently truncating a larger inventory. The dispatcher has only `actions: write`, `contents: read` and `pull-requests: read`, checks out no code and never evaluates a pull-request head. During the one-time bootstrap before the evaluator itself reaches the default branch, the settlement workflow reports `trusted_evaluator_missing_on_default_branch` and blocks explicitly rather than executing the pull-request copy of the evaluator. Empty, non-object or structurally malformed evaluator output is replaced with a bounded `trusted_evaluator_output_invalid` block result so the status publication still runs and cannot leave the head silently pending. The introducing pull request therefore needs an authorized out-of-band current-head settlement; after merge, ordinary refreshes use only the trusted default-branch evaluator. Reaction and thread-resolution projections may be delayed by one refresh interval, and scheduled workflows can be delayed by the platform. Existing unresolved Codex finding threads and outstanding trusted Codex `CHANGES_REQUESTED` reviews publish failure rather than advisory success even when no current-head request marker exists or requesting Codex was optional. Structured review debt is scanned independently of requests and uses the same supersession rule as the atomic merge guard: only a later trusted approval bound to the current PR head clears the latest blocker for that actor. Provider absence or a still-pending optional request without findings remains non-blocking. Captain does not trust this projection and always performs the authoritative live finding-debt and current-head settlement revalidation. The diagnostic status must not be configured as a required repository check. The local PR review gate likewise excludes `Codex review settled` from blocking check counts. It tolerates GitHub `mergeStateStatus=UNSTABLE` only when every non-green check is one of the explicitly non-blocking diagnostic review projections, all required checks are green and current, no other check is blocking, and GitHub still reports the pull request as mergeable. Any other `UNSTABLE`, `BLOCKED` or unknown state remains fail-closed.

A `grabowski_codex_review_exception` is allowed only as an explicit, repo/PR/base/head/diff-bound record with approver, reason and at most two hours of validity. The published Captain evidence schema exposes it together with `codex_review_evidence` as the mutually exclusive `codex_review_release` alternative group and lists every runtime-required exception field. When Codex settlement is required, exactly one alternative must be present. The exception bypasses only the Codex settlement gate; it does not weaken self-review, CI, full-diff binding, mergeability, authorization or live target checks.

For `pr-merge`, the schema-version-1 Captain execution intent binds both Codex digest slots, including deterministic `null` hashes when the corresponding alternative is absent. Existing schema-version-1 intents for actions where Codex review is inapplicable, such as `runtime-deploy`, remain compatible when those two slots are omitted. If a non-merge intent supplies either slot, Captain still validates it against the expected digest; unknown evidence keys remain rejected.

## Audit tuning

Audits support policy calibration. Useful aggregate signals are:

- escaped defects found after merge;
- findings first discovered in later review iterations;
- blocked reviews caused by insufficient depth;
- uncertainty distribution by tier and repository;
- review cost versus defect interception.

Increase depth when late findings or escaped defects cluster in a tier. Reduce depth only after a meaningful, reproducible sample shows low interception value and no corresponding rise in escaped defects. The current implementation emits `increase_depth`, `repair_evidence`, or `observe`; it never automatically weakens policy.

## Review evidence schema boundary

`tools/review_evidence_schemas.py` defines dependency-free schema models for the three JSON evidence inputs consumed by the gate: Grabowski self-review, optional external review evidence, and legacy Claude ultrareview evidence. Each model can emit a Draft 2020-12 JSON Schema document through `json_schema_for(...)`; the runtime loader uses the same model directly, so documentation and machine validation share one field definition.

The schema layer validates `schema_version: 1`, required fields, primitive JSON types, bounded numeric primitives, array item primitives, fixed discriminator values, and unknown top-level fields. Structural self-review failures are fatal because self-review is the required gate evidence. Structural failures in optional external or legacy Claude evidence remain advisory warnings and cannot turn optional diagnostics into a merge requirement. Existing schema-version-1 payloads remain the compatibility boundary; the deprecated `codex_review`, `claude_review`, and `external_review` self-review fields remain structurally accepted but do not regain policy authority. No migration is required for valid v1 evidence.

Schema validation is intentionally structural. Current PR identity, `head_sha`, `diff_sha256`, complete file coverage, review depth, terminal triage, and merge policy remain checks of `evaluate_review_gate`. A structurally valid stale evidence file therefore still fails the existing head/diff binding instead of acquiring authority from the schema layer.

## Optional external diagnostics

External review tools other than the conditional GitHub Codex settlement remain available for unusual uncertainty, incident analysis, or a deliberate second opinion. `tools/external_review_plain.py` supplies a provider-neutral, single-turn Gemini/Grok path that receives only the hash-bound packet prompt and diff, runs from a private empty temporary working directory, passes a fixed non-secret environment allowlist with null stdin, bounds the provider process group and output while reading, verifies owner-controlled executable identity and workspace immutability, and writes create-only transmitted-prompt, raw-response, and strict `external_review` evidence artifacts. A random nonce binds the untrusted diff fences; the central gate reconstructs both packet prompt and full transmitted prompt independently from the current PR state. Grok reads a short-lived `0600` prompt file through the canonical native binary, while Gemini currently exposes the prompt through an explicitly recorded argv transport. The former Ox Alpha plain-review provider is retired: new `--provider ox-alpha` execution is rejected before provider launch. Historical Ox Alpha evidence remains readable for compatibility, but neither the paid `z-ai/glm-5.3-flash` route nor a separately published `z-ai/glm-5.3-flash:free` route is an implicit replacement; any future free integration requires fresh exact routing and cost evidence. Provider findings remain advisory and untriaged until Grabowski checks them; the evidence explicitly has no review-gate authority, and cost/quota eligibility must come from the separate subscription-aware route preflight. See `docs/plain-llm-external-review.md`. Evidence may be supplied with `--external-review-evidence`; invalid evidence produces warnings, not a merge block. Legacy Claude packet requirements, policy waivers, and `self_review_required=false` are deprecated. No external review satisfies or shortens the required self-review loop.

Agent-competition packets are a different, deliberately bounded artifact: they contain only the explicitly selected `context_paths` under the packet size limits, not the manifest/hash-bound complete PR diff. Their outputs must never be described or counted as complete PR reviews. A `codex-sol-high` route remains an OpenAI advisory contrast or current-head Codex settlement where that control applies; it is not an independent-provider reviewer and cannot satisfy an independent-provider slot.

## Cost policy

External providers default to a `0 USD` request and a `0 USD` runtime policy cap, so they are blocked before process launch. A positive request remains blocked unless an administrator explicitly raises `GRABOWSKI_EXTERNAL_PROVIDER_BUDGET_CAP_USD`; the requested amount must not exceed that cap. Agent competition additionally requires a provider-enforced hard USD limit by default. Providers without a hard limit remain blocked unless the caller explicitly weakens that gate. Prior budget authorizations do not carry forward.

## Codex-Nichtverfügbarkeit

Vertrauenswürdige Codex-Meldungen über ausgeschöpftes Code-Review-Kontingent,
eine fehlende GitHub-Verbindung des Codex-Kontos oder eine fehlende
Repository-Ausführungsumgebung sind Providerdiagnosen. Sie sind niemals eine
ausgeführte Review, ein Codex-PASS oder ein Settlement. Der Evaluator akzeptiert
nur vollständig übereinstimmende, allowlistgebundene Meldungstexte eines
vertrauenswürdigen Codex-Akteurs nach genau einem kanonischen Request für den
aktuellen Head und Diff. Freie Textvarianten, Zusätze, mehrdeutige Requests,
fremde Akteure, Meldungen vor dem Request und abgeschnittene GitHub-Sichten
bleiben fail-closed.

Die Allowlist enthält ausschließlich live beobachtete Signaturen: die aktuelle
Cloud-Settings-Quota-Meldung mit einem Zeilenumbruch, die bereits unterstützten
Quota-Altvarianten, die Aufforderung zum Verbinden eines Codex-Kontos mit GitHub
und die Aufforderung zum Einrichten einer Repository-Umgebung. Jede inhaltliche
Abweichung benötigt eine neue geprüfte Signatur.

Ist externes Review nach der kanonischen Review-Policy optional, erreicht eine
solche gebundene Providerdiagnose den terminalen Status
`optional_provider_unavailable`: `settled` und `review_performed` bleiben jedoch
`false`. Ist externes Review explizit erforderlich, bleibt derselbe Befund mit
`required_provider_unavailable` ausstehend. Providerdiagnosen ersetzen weder
revisionsgebundenen Self-Review noch CI, Diffbindung, offene-Thread-Prüfung oder
tatsächlich vorgeschriebene Gates und erzeugen keine Review-, Merge-,
Branchschutz-, Kontingentkauf- oder Providerautorität.

Evaluator, CLI und GitHub-Status verwenden eine gemeinsame kanonische Tabelle.
`pass` bedeutet Prozess-Exitcode `0` und GitHub `success`; `pending` bedeutet
Exitcode `3` und GitHub `pending`; `block` bedeutet Exitcode `2` und GitHub
`failure`. Der Workflow publiziert die vom vertrauenswürdigen Default-Branch-
Evaluator gelieferten Zustands- und Beschreibungsfelder nur, wenn Status,
Exitcode und GitHub-Zustand untereinander sowie mit dem tatsächlichen
Prozess-Exitcode übereinstimmen. Malforme Ergebnisse oder Widersprüche werden
als eigener fail-closed Fehler terminal rot. PR-Code wird unter
`pull_request_target` weiterhin niemals als vertrauenswürdiger Evaluator
ausgeführt.
