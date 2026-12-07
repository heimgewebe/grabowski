# Review evidence provenance

Status: OpenSSH-signed v2 projection implemented; required-check activation remains gated on live proof, publisher identity, supersession semantics, and recovery readiness

## Decision

Use a dedicated local Ed25519/OpenSSH signing key to attest the canonical public review-status projection. The default-branch evaluator verifies the signature against a repository allowlist before it can publish the future required status context `Review evidence gate (attested)`.

Keep unsigned `/grabowski-review-evidence v1` evidence as a backward-compatible advisory assertion, but publish it only to `Review evidence gate (advisory)`. Signed `/grabowski-review-evidence v2` is the only command generation eligible to publish `Review evidence gate (attested)`.

The historical context `Review evidence gate` is permanently treated as legacy. It is never reused as the attested required context, because pre-v2 unsigned success statuses may already exist on commits and cannot be distinguished retrospectively from cryptographically verified results.

This design is intentionally narrower than a claim that CI possesses the private audit. The signature proves that an allowlisted signing key attested the exact canonical public projection, including the private audit digest and all head/base/diff/policy bindings. It does not prove that the underlying private audit is still durably stored.

## Threat model

### Mitigated

- A repository user with ordinary write permission cannot fabricate a v2 PASS projection unless they also possess an allowlisted private signing key.
- A posted v2 projection cannot be modified after signing without invalidating the signature.
- A valid signature cannot be replayed onto another repository, PR, head, base, diff or review-policy generation because those values are inside the signed canonical status object and are revalidated live.
- Signature-domain confusion is reduced by the fixed OpenSSH signature namespace `review-evidence@grabowski.heimgewebe`.
- An unsigned v1 projection cannot satisfy the future required context because v1 publishes only `Review evidence gate (advisory)`.
- CI does not need the private signing key, a mutable operator token or the private review artifact.

### Not mitigated

- Compromise of the local signing private key or the local user account that can read it.
- A malicious or mistaken trusted signer intentionally signing a false but structurally valid projection.
- Poor review quality, missed findings or a compromised local review-gate implementation before signing.
- Deletion or loss of the private audit after its digest was signed.
- The small distributed race between the final GitHub freshness read and the commit-status write.
- A compromise of the protected default-branch evaluator or its signer allowlist.
- GitHub required-status source binding identifies an integration/App, not a unique workflow file. Binding the future required context to the general GitHub Actions integration therefore does not by itself prove that this specific review-evidence workflow produced the status. A dedicated publisher identity or an equivalently strong workflow-specific control is still required before hard-gate rollout.
- A newer v2 comment can make an older run semantically superseded before the newer run has successfully replaced an already-published green status. If the newer run never reaches status publication, an older green commit status can remain visible. Required rollout therefore needs an explicit, tested stale-PASS invalidation or last-completed-attestation contract.
- Freshness currently treats a write-authorized v2-prefixed comment as a newer generation before cryptographic validity is established. This permits a write-authorized actor without the signing key to supersede an older in-flight v2 run and intentionally drive the attested context toward failure. This is primarily an availability risk, but it interacts with the stale-green window above.

## Options considered

### 1. Dedicated local OpenSSH signing key — implement

Mechanism:

1. The local gate produces the private `grabowski_self_review_audit`.
2. `tools/pr_review_gate_ci.py prepare-attested` derives the existing sanitized status projection.
3. `ssh-keygen -Y sign` signs the canonical projection bytes with a dedicated Ed25519 key and the fixed review-evidence namespace.
4. The PR comment carries only the signed public envelope.
5. The trusted default-branch workflow verifies the signature with `ssh-keygen -Y verify` and `config/review-evidence-allowed-signers`.
6. Only verified v2 evidence may publish `Review evidence gate (attested)`.

Benefits:

- no private review contents cross the CI boundary;
- no private key or mutable operator secret is stored in GitHub Actions;
- no new Python cryptography dependency;
- uses an already available OpenSSH signing primitive with explicit namespace separation and allowlisted principals;
- small implementation and operational surface.

Costs and burden:

- protect and back up a dedicated private key;
- document rotation and loss recovery;
- ensure hosted runners continue to provide a compatible `ssh-keygen`;
- bootstrap the required-check policy carefully so the repository trust root cannot be changed by the same unsigned path it is meant to replace.

Decision: implement now.

### 2. Sigstore/keyless or GitHub artifact attestations — defer

Sigstore can sign blobs with ephemeral identity-backed keys and avoid a long-lived local signing key. GitHub artifact attestations use Sigstore and bind artifacts to GitHub Actions workflow identity.

For this use case, however, the authoritative audit is generated locally and intentionally remains private. Moving attestation generation into GitHub Actions would either require uploading more private material or would merely attest a user-supplied digest, recreating the original assertion problem. A local keyless Sigstore path would add external CLI, OIDC identity and availability dependencies without removing the need to define which local review execution is authoritative.

Decision: defer unless the review gate itself later moves into a trusted remote execution environment or an organization-wide identity-backed attestation service becomes available.

### 3. Repository-bound hash manifest — reject as authenticity control

A committed or posted manifest containing `audit_sha256`, head, base and diff can improve traceability and stale-data detection, but it adds no authenticity when the same repository write-capable principals can create both the manifest and the status assertion.

Decision: retain hashes as signed binding fields, but do not treat an unsigned repository manifest as provenance.

## Key and trust-root layout

Local private key:

`~/.config/grabowski/review-evidence-signing-ed25519`

Repository public allowlist:

`config/review-evidence-allowed-signers`

Signer principal:

`grabowski-review-gate@heimgewebe`

Signature namespace:

`review-evidence@grabowski.heimgewebe`

Initial key fingerprint:

`SHA256:HgacCWPT8Z9urRow2+ha1ejQpAigRCIGskCCAEBHULs`

The private key is local-only and must never be committed, pasted into a PR comment or exposed to GitHub Actions. The public key is not secret.

## Rotation

Normal rotation should preserve continuous trust:

1. Generate a new dedicated key locally.
2. Add the new public key to the allowlist while the old key still works.
3. Merge that trust-root change using evidence signed by an already trusted key.
4. Produce and verify at least one v2 status with the new key.
5. Remove the old public key in a second reviewed change.
6. Destroy or archive the retired private key according to the local secret-retention policy.

## Loss recovery

A required gate with only one signing key can cause repository lockout if that key is lost. Required-check activation therefore needs one of these proven recovery paths before rollout:

- a separately protected recovery signing key whose public key is already allowlisted; or
- a tested break-glass procedure that can temporarily change the repository ruleset, rotate the trust root, and restore the required check with an auditable receipt.

Do not add a placeholder or commented recovery public key. Recovery is proven only when a real separately protected private key exists and its public key is already trusted, or when the break-glass path has been exercised and recorded.

Until one recovery path is proven, v2 may be exercised live but `Review evidence gate (attested)` should remain non-required.

## Required-gate blockers

The following are explicit blockers, not deferred implementation details that may be assumed away:

1. **Publisher identity:** prove that only the intended review-evidence publisher can satisfy the required context. A source restriction to the general GitHub Actions integration is insufficient if unrelated workflows under the same integration can publish the same context.
2. **Supersession contract:** decide whether authority follows the latest submitted v2 command or the latest successfully completed attestation. Whichever model is selected must prevent an older green status from remaining merge-authoritative after it has become semantically stale.
3. **Cryptographic supersession authority:** decide whether malformed or unsigned v2-prefixed comments may supersede valid attested generations. For a hard gate, requiring a valid signature before a v2 comment gains supersession authority is the safer default unless an explicit fail-red policy is preferred.
4. **Recovery:** prove key rotation and key-loss recovery without relying on the single active private key.
5. **Merge basis:** require an up-to-date/strict merge basis or equivalent merge queue.

## Required-rollout conditions

The status may become required only when all of the following are true:

1. A real PR has produced a successful v2 status from the trusted default-branch workflow.
2. Invalid, tampered, unsigned and wrong-key v2 inputs have been observed to fail closed.
3. The protected branch enforces an up-to-date/strict merge basis or equivalent merge queue.
4. The required `Review evidence gate (attested)` status has a publisher identity that is exclusive to, or cryptographically equivalent to, the intended review-evidence evaluator; binding only to the general GitHub Actions integration is not sufficient proof of workflow identity.
5. The selected supersession contract has been tested across queued, cancelled, failed-before-publication, superseded and runner-unavailable executions, with no stale green status remaining merge-authoritative contrary to that contract.
6. The signer allowlist and default-branch evaluator are protected by the resulting gate.
7. Key rotation and key-loss recovery have a tested, auditable path.
8. High-critical review **depth** and any explicitly requested additional independent review remain separately enforced; reviewer-provider availability never substitutes for review evidence.

## Current source policy v5: task provenance is distinct from a signed assertion

The v4 section below records the historical policy decision; it is **not** an
active v5 admission format. On PR #1649, high-critical evidence now requires
five authentic, ordered and substantive semantic review phases, each bound to
repository, PR, base, head, diff, batch, isolated execution, full role output,
source references and findings. A canonical SHA-256 or public status signature
alone cannot establish the origin or content of a review, and five technical
PASS tasks are **not** five semantic review results. The issuer must verify
genuine, read-only review-role execution receipts before signing the private
self-review audit; Captain and the atomic merge guard must independently
revalidate the same producer/role evidence. Historical policy-v3/v4 audits do
not authorize policy-v5 decisions.

An independent external-provider review is **optional** unless explicitly
required for the PR. A real, unresolved material finding or trusted review
thread remains blocking regardless of whether the reviewer was optional.
Authenticated pre-result provider unavailability never produces a PASS and
cannot excuse one of the five mandatory substantive phases. The source now
also defines a provider-independent first-party controller path:

1. `grabowski_self_review_session_start` consumes the existing enrolled
   connector's fresh signed-one-call assertion and binds one session to the
   private stored plan and exact Git revision. An authenticated same-principal
   call for an unfinished PR batch may issue a new resume nonce without
   altering the signed session, prior receipts or original deadline.
2. `grabowski_self_review_source_read` reads immutable Git diff or source
   ranges in bounded chunks (at most 1,000 lines and 256 KiB per call), returning
   their actual bytes and recording signed server-observed read receipts. The
   five-axis audit cannot PASS unless the union of current observed chunks
   and verified inherited coverage covers every line of the canonical base/head
   diff, including changed-file headers.
3. `grabowski_self_review_axis_submit` accepts no caller-selected issuer or
   provider; only the authenticated primary Grabowski connector can initiate
   this first-party route. Each axis must actually read the canonical diff and
   source ranges supporting at least two distinct risk assessments. Material
   or unresolved findings make the session fail closed. New inspections and
   submissions expire with the session; fully signed completed review evidence
   remains verifiable afterward.

`Context.client_id`, request `_meta`, free-form CLI output, report hashes and
technical task PASS output do not enter this authority path. A present but
incomplete or rejected first-party session is authoritative and cannot fall
through to a model-provider PASS. When no first-party session exists, the
existing authentic V2 catalog-role path remains byte-for-byte the semantic
fallback. The **legacy V2 model-role path** still requires its separate, origin-bound
isolated technical task receipts. The **first-party direct path** instead
authenticates the five actual controller review submissions and signed Git
source-read receipts themselves: it does **not** depend on five Grabowski
unittest jobs or an external provider. Genuine repository-specific tests and
required CI remain independent checks; their absence is never made into an
invented review PASS. The first-party path supports managed heimgewebe Git
checkouts (including other repositories such as heim-pc), with a verified
remote/common Git directory and exact base/head/source binding.

For every PR, first use the installed canonical PR review gate to determine the
risk tier and required evidence depth. See the [depth policy and managed-artifact
workflow](external-review-loop.md#depth-policy). Ordinary documentation, very
small and clean standard PRs use the existing ordinary self-review artifact
accepted by Captain; a material first-pass finding calls for a targeted
follow-up, not a five-axis session by default. Escalate only when the canonical
classification or a concrete additional risk warrants it. Do not start an
authenticated five-axis session merely because a PR exists.

For high-critical PRs (or explicitly justified authenticated multi-axis review),
use the installed producer's native preparation command:

```bash
python3 -I -B -m grabowski_self_review_producer prepare-firstparty \
  --repo <MANAGED_REPOSITORY_OR_CHECKOUT> --pr <PR_NUMBER> --request-id <32-HEX-ID>
```

The stable request ID identifies one logical preparation, not a review verdict.
It must be generated once by the caller and retained for that operation. The
producer observes the canonical live same-repository PR identity and complete
file list, verifies the canonical diff bytes, binds the request in its existing
private receipt storage, and uses the managed canonical repository's exact
committed base/head objects. A linked checkout is only a repository selector;
its lease, lifecycle, local HEAD and uncommitted files are not source authority
for this committed PR review. The existing plan/session source path points to
the canonical repository. Exact objects, signed diff and source-read evidence,
live PR identity at preparation/seal and the merge gate remain required.
Task-backed technical execution, release reviews, frozen uncommitted Candidates
and previously bound linked-checkout preparation records retain their physical
source contracts; an old request is never silently rebound to a different
source path. It rechecks the live PR before creating the plan. A bounded
reentry with the same request ID accepts only byte-identical complete prior
intent and plan records; it never replaces a partial, different or unsafe
record. A failure before plan publication does not permit silently changing the
bound base, head or diff. An already prepared batch is returned, not duplicated.
A new request is a new review, not a way to evade an earlier failed task.

Use the task runner's `verify-then-retry` policy for this preparation when
there is an explicit recovery decision: observe the prior terminal execution
and same request identity first; only retry once for a verified recoverable
preparation interruption or completed-but-unreported preparation. No generic
automatic replay after unknown effects, active execution/lease, drift or
permanent validation error. Atomic exact-record readback is the native
recovery mechanism. The earlier `plan-firstparty --repo ... --pr ... --base ...
--head ... --diff ...` path remains create-only and the post-merge release path
retains its own exact binding; do not change their old task policies.

The next steps remain five authenticated MCP
`session_start / source_read / axis_submit` flows, then
`seal-firstparty --batch-id ...`. The `--diff` digest is the canonical
GitHub PR diff identity; the separately attested local Git diff and its
fully observed chunks have their own independent SHA-256. Captain and Gate
reopen the same signed per-axis evidence, reject unresolved findings and
compare the GitHub PR identity themselves. A complete signed review remains
valid after the submission session expires.

A source commit does not itself prove deployment of these tools or authorize
Captain merge or R3 release; the serving runtime and its root-owned public
signer allowlist must be activated and read back. Critical release source and
recovery contracts remain unchanged pending their post-merge evidence.

## Resuming PR reviews and reusing exact coverage

For an unfinished, unexpired PR batch, repeat `session_start` with the same
stored batch and a fresh signed request (a distinct truthful continuation
reason). The enrolled principal, repository, PR, base, head and source
identity must remain identical. Use the newly returned nonce with the original
session ID. The original expiry and already signed reads/axes remain intact.
This does not reopen a sealed, expired, release or candidate review.

To reuse unchanged coverage, optionally provide `coverage_reuse_batch_id` in
the first current axis's PASS report. It selects an earlier fully signed,
directly observed five-axis PASS for the same repository, PR and base; it
does not assert coverage. The server verifies the earlier review and compares
complete canonical Git file-diff blocks, including paths, modes, object
identities and bytes. Only exact matches contribute to inherited coverage.
New paths (including copied generated snapshots), changed blocks and different
bases are not inferred equivalent. The current five axes still require their
own actual source reads, substantive assessments and resolution of material
findings. The final verifier independently reconstructs the proof; no selector,
partial receipt or previous PASS can waive a current coverage gap or finding.

## PR self-review policy v4 (2026-10-26)

The PR risk tier and the independent reviewer obligation are separate contracts.
Even `high_critical` uses a substantive, diff-bound self-review as the default;
the classification still increases the minimum review depth and enforces all
existing file, head, base, diff, testing, security and CI checks. A particular
PR may explicitly require an additional independent review, but its absence due
to provider quota, authentication or transport is **not** an automatic default.
`pr_review_gate.py --require-independent-review` is the explicit opt-in at the
operator gate boundary. It requires real valid independent evidence and blocks
rather than manufacturing a PASS when that evidence is missing or invalid.

For every `high_critical` change, exactly **five distinct mandatory
method passes** form the minimum substantive review: (1) contracts and
correctness, (2) regression and compatibility, (3) tests and negative cases,
(4) security, authority, data and concurrency, and (5) adversarial
countercheck. The `review_iterations` must carry these five distinct ordered
`axis` values (`contracts_correctness`, `regression_compatibility`,
`tests_negative_cases`, `security_authority_concurrency`,
`adversarial_countercheck`), non-boilerplate summaries and nonempty concrete
`evidence_refs`. Repeated methods, missing details, or four passes BLOCK;
external reviewer unavailability never substitutes for one of the five.
The private audit retains the exact method axes and a SHA-256 over the
individual review-iteration records; Captain revalidates both and the
real head/base/diff binding before an atomic merge decision.

Genuine material findings must be resolved or disproven, not waived by a generic
`residual_risk.accepted`. PR-specific unresolved review threads and Captain
authorization continue to be evaluated by Captain and the atomic merge guard;
the standalone status gate does not confer merge authority.

The signed public status and private audit bind policy version 4. Historic
version 3 audits/statuses cannot authorize a new policy-v4 decision. Historical
records remain immutable and available as evidence for the former policy.

**Release safety:** An independent-review-required boolean is not a
classification of critical *release source*. Do not deploy this policy change
without the separately migrated explicit release-risk admission contract:
post-merge source/CI, integrity, recovery evidence and Captain session authority
remain mandatory for critical deployments. This source-only change does not
authorize any release, merge or GitHub Ruleset bypass.

## Operational commands

Unsigned advisory projection:

`python3 tools/pr_review_gate_ci.py prepare --audit <audit.json> --comment`

Signed v2 projection:

`python3 tools/pr_review_gate_ci.py prepare-attested --audit <audit.json> --signing-key ~/.config/grabowski/review-evidence-signing-ed25519 --comment`

The v2 output is a PR comment command. It contains the sanitized status projection and an OpenSSH signature, not the private audit contents.

## References

- GitHub Docs: Artifact attestations — GitHub Actions/Sigstore provenance model.
- Sigstore Docs: Signing blobs — keyless and key-backed blob signing.
- OpenSSH `ssh-keygen(1)`: `-Y sign`, `-Y verify`, allowed signers and signature namespaces.