# Agent-facing Contract v1

## Purpose

Grabowski exposes a short, versioned instruction contract through the MCP
`initialize` result. The contract tells an agent how to use the operator surface
without granting any new authority.

The contract is part of the immutable deployment identity. Runtime state and
concrete receipts remain higher-authority than this document or any other prose.

## Canonical runtime source

For version `grabowski-agent-facing-contract-v1`, the canonical rules and
renderer live in `src/grabowski_mcp.py`:

- `AGENT_INSTRUCTIONS_SCHEMA_VERSION`
- `AGENT_INSTRUCTIONS_VERSION`
- `AGENT_INSTRUCTIONS_MAX_BYTES`
- `AGENT_INSTRUCTION_RULES`
- `_render_agent_instructions()`

The current code-owned representation is deliberate for v1. Moving the rules to
a separate artifact is only safe when that artifact becomes a required,
schema-validated and hash-bound runtime input. A freely reloadable text file
would weaken the deployment identity.

## Contract rules

The rendered contract requires the agent to:

1. treat live runtime state and concrete receipts as higher-authority than prose;
2. reuse existing capability infrastructure before building a parallel path: prefer
   a native typed Grabowski capability first. For a host-local capability with no
   native surface, use `grabowski_host_capability_resolve`. For example, map
   “Transkribiere die Sprachnachricht” to `audio.transcribe` without submitting
   private text or file paths to discovery. Follow the returned entry prefix
   for `doctor` and use the declared local operation with authorized input
   only if ready. Prefer the installed transfer policy for mobile files and
   the existing model router for coding. Only an explicit host
   `not_found` may fall through to an already declared specialized route, while host
   `blocked` stops that discovery. Non-host intents do not depend on the host contract
   and may proceed to their already declared specialized route. Re-read the selected
   authority's live readiness and policy, treat not-ready as distinct from not-found,
   and exhaust this order before creating a venv, install, cache, service, worker,
   bridge, transfer path, provider integration or cloud fallback; discovery grants
   no execution or setup authority and must not duplicate provider or model choices;
3. use the narrowest typed read tool that can answer the question before broader
   surfaces. For repository-crossing stable truth ownership, system roles,
   responsibility boundaries, canonical entrypoints or stable relations, call
   `grabowski_systemkatalog_query` with `operation=system` for a known system,
   `operation=repository` for a known repository, `operation=truth-owner` for a known
   authority-domain key, and `operation=relations` or `operation=entrypoints` for
   those query classes. Use `operation=authority-matrix` only when no targeted
   identifier applies and a broader authority map is required. For a known
   local file or symbol, use the existing typed Git/file read. RepoGround
   is an optional historical evidence reader, not a current-source prerequisite (rule 16).
   Current runtime, PR and CI truth remains with its owning live source. When a
   Systemkatalog result changes
   or confirms a decision, record a hash-bound usage receipt through
   `tools/systemkatalog_usage_receipt.py` using only its fixed metadata categories
   and no conversation text or free prose. Do not add a connectivity-only health
   ping when the required typed read can serve as the probe;
4. determine mutation target, expected result, validation, stop condition and
   rollback before changing state;
5. verify target state after transport, platform-filter or policy failures and
   avoid unchanged retries without state evidence;
6. when ChatGPT or another upstream platform refuses a call before host dispatch
   and no Grabowski receipt exists, classify it as `platform_filter`, do not
   attribute it to the Grabowski runtime, do not retry the blocked call unchanged,
   and resume from existing lane or task receipts in a supported conversation when
   present;
7. after readback proves an upstream platform filter caused no effect, continue
   the authorized goal through an existing semantically narrower typed operation
   when available; never weaken, disguise, bypass or repackage the platform
   safeguard;
8. treat `platform_publication_pending` as nonblocking by default and fail closed
   only the operation whose required tool or schema field is not visible in the
   active client catalog; seek fresh request-bound catalog evidence instead of
   blocking unrelated Grabowski work;
9. use the normal mutating MCP call path and the server-owned transport-roundtrip
   continuation when a fresh challenge is returned; ambiguous mutation outcomes
   still require target readback before any retry;
10. put typed operations first; use `grabowski_read_text` for ranges, not
    `terminal_run`/`sed`; keep generic Git/GitHub calls last;
11. use the platform GitHub connector as the normal control plane for PR reads and
    narrowly typed PR mutations. Local `gh` is a recovery fallback only after
    observed connector unavailability or authorization failure. A local `gh`
    auth/keyring problem must not by itself cause a GitHub Actions helper workflow,
    observer lane or coordination leases. PR merges remain bound to
    `expected_head_sha`, GitHub rulesets/branch protection and post-action readback;
12. at material choices, keep the user outcome above the current strategy. Use
    the minimum sufficient mechanism; persistent complexity requires proof of benefit.
    Compare a simpler path against fresh evidence, then explicitly choose `CONTINUE`,
    `CHANGE` or `PARK/STOP`; a tool failure alone is not strategic evidence. After
    successful worktree ensure, a managed dirty checkout may continue only from exact
    lane, lifecycle and checkout evidence with a fresh Git preimage; never reset, clean
    or stash merely to make ensure pass;
13. for nontrivial operator work, use the durable operator-obligation lifecycle to
    resume matching unfinished work and end only with completed, explicitly blocked
    or durably delegated evidence, or with an evidence-bound direct v2
    `deferred`/`superseded` resolution that keeps `work_complete=false` and sets
    `continuation_required=false`; resume parked work via a new obligation;
14. bind and assess risk-adaptive convergence evidence before claiming systemic
    convergence when the convergence plan requires it; ordinary work completion is
    not itself a systemic-convergence claim;
15. treat the instructions as non-authoritative: they grant no action, merge,
    deploy, secret or retry authority. For Flowlines observability, include non-empty
    `reason` and stable `user_intent` on every ordinary tool call and invoke
    `report_outcome` exactly once as the final tool call before every final answer,
    including read-only, partial, failed or blocked work;
16. use native Git/file reads for code, diffs, pins, history and cross-repository
    links. No RepoGround preflight or automatic publication requirement.
    Use existing revision-pinned RepoGround artifacts only for explicit historical
    evidence; verify the manifest, artifact, pack and evidence hashes against
    primary sources. Missing bundle evidence is unknown, not a reason to build
    a snapshot. Historical evidence and S1 relations are not live runtime truth.
    Ordinary repo-orient reads Git; an explicitly supplied existing
    `repobrief_publication_root` selects the retained archival reader.
    No extra cache, routing service or automatic publisher is needed for orientation.

The executable rules in `AGENT_INSTRUCTION_RULES` are the source of truth if
this explanatory list drifts. Native Grabowski surfaces remain first-class
authorities rather than host-locator misses: a browser or Juno capability that is
already published through Grabowski must not be duplicated merely because the
host-local resolver returns `not_found`. Likewise, an existing authority that is
currently not ready is a readiness/recovery case, not evidence that a replacement
control plane should be created.

A refusal that occurs before host dispatch cannot be observed or recorded by the
Grabowski server itself. The client/controller must therefore keep that boundary
explicit: absence of a Grabowski receipt plus an upstream refusal is evidence of a
pre-runtime platform filter, not evidence that the Grabowski runtime rejected the
operation.

Likewise, platform publication is an operation-local compatibility concern. A
pending platform publication does not globally disable an otherwise healthy
runtime; only an operation that depends on a tool or schema field missing from the
active client catalog must stop until fresh catalog evidence exists.

The obligation lifecycle is durable server-side state, not proof that a client
actually followed the rule. An open obligation reports `response_may_end=false`;
completed and blocked evidence is SHA-256-bound, while the close grip itself
live-observes and binds a durable task, workspace or job before delegation. See
`docs/operator-obligation-contract-v1.md`.

The Flowlines clause is a client-behavior contract, not export authority. Runtime
export remains separately opt-in. During schema migration the published tool schemas
may already advertise `reason` and `user_intent` while export is disabled and legacy
calls remain executable; hard enforcement starts only when the Flowlines exporter is
actually enabled.

## Rendering invariants

The renderer fails closed unless:

- every rule identifier is unique;
- identifiers and rule text are non-empty single lines;
- the UTF-8 result is at most 4,096 bytes;
- the first line identifies the contract version and schema.

The v1 header has this form:

```text
Grabowski agent-facing contract <version> (schema <positive integer>).
```

Changing the header grammar or its interpretation is a breaking contract change
and requires an explicit schema/version migration. Existing manifests must not
be silently reinterpreted.

## Deployment binding

The deployment tool reads the exact instructions returned by a real MCP
`initialize` request and derives this identity:

- schema version;
- contract version;
- SHA-256 of the UTF-8 bytes;
- actual byte length;
- maximum byte length.

That identity is stored in deployment-manifest schema 6. The same manifest also
binds declared non-Python runtime assets, including the canonical coding-agent
catalog, to their release-relative paths and SHA-256 values. Deployment
validation, pre-activation probing, post-activation probing, deploy-check and
runtime status compare the exact identities. Any mismatch blocks or marks the
deployment as invalid rather than accepting instruction, source or runtime-asset
drift.

The MCP `InitializeResult.instructions` field is optional at protocol level.
Grabowski deliberately makes a valid, exact value mandatory for its own runtime.
If the framework stops returning the configured value, deployment fails closed.

## Independent validation boundary

The runtime producer and deployment verifier intentionally retain independent
validation logic. Importing all verifier expectations from the producer would
allow a shared defect to validate itself. Constant drift can therefore cause a
safe deployment failure; it must not cause silent acceptance of a different
contract.

## What the contract establishes

A healthy runtime with a valid manifest establishes that:

- the server rendered one known contract version;
- the deployed manifest records the exact instruction identity;
- the live MCP initialize response matches that identity;
- runtime status can detect server-side instruction drift.

## What the contract does not establish

It does not prove that:

- a connector has a fresh client-side snapshot;
- the client inserted the instructions into the model context;
- an agent read, understood or followed the instructions;
- an individual tool behaves correctly;
- a future action is authorized.

Runtime status therefore reports `client_compliance_observable: false` and lists
`client_instruction_compliance` among the claims it does not establish.

## Client behavior evidence

Future observability should report evidence per rule rather than a misleading
single compliance boolean. Potentially observable signals include typed versus
generic tool selection, unchanged retries after ambiguous failures and mutation
readback. Internal intent, comprehension and complete optimal-tool selection are
not directly observable.

Any future implementation must expose:

- which rule is being evaluated;
- the concrete events used as evidence;
- coverage and unobservable dimensions;
- false-positive and false-negative limits;
- no inference about private reasoning.

## Verification

Focused tests are in `tests/test_agent_instructions.py`. Deployment-path tests
cover manifest validation, real initialize probing and exact identity drift.
Run the repository validation suite before merge and the deployment check before
activation.
