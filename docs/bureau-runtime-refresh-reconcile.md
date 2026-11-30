# Operator-side Bureau runtime refresh reconciliation

This module joins the existing Bureau observe/prepare and reserved Grabowski
executor with exact terminal lease release and no-run authority closeout.
It does not replace any admission, Single-Use authority, lease, GitHub CI,
immutable install, rollback or StateStore check.

A local trusted scheduler may invoke the packaged
`python -m grabowski_bureau_runtime_refresh_reconcile` once per bounded
tick, via the existing Grabowski operator transport. The fixed loopback
endpoint and canonical launcher are used, not caller-selected commands.
Mutating MCP operations use the existing transport-roundtrip admission.
Closeout is itself a native, deduplicated Grabowski task.

The only local workflow state is a private checkpoint under existing
Grabowski state. It contains the native intent digest, phase and actual
executor identity; it is not an approval, queue, result or replacement for
the native task store. The local lock serializes ticks. Native authority,
lease and attempt ledgers continue to serialize all effects, including
manual invocations.

* Observe fresh protected main before preparing or reusing an unstarted intent.
* A positive lease conflict defers; a later tick checks fresh main and reuses
  only an unexpired matching intent. The actual reserved executor independently
  checks the complete live resource set.
* Record the launch boundary before starting. A synchronous, exact native
  `runtime_refresh_prelaunch_denial` receipt proves that this invocation did
  not dispatch and its own prelaunch cleanup completed. An atomic lease
  conflict returns to prepared; stale authority or expiry causes a fresh
  observation next tick. Never infer no effect from generic errors, missing
  results or a later denial. Never repeat an ambiguous executor launch. A
  lost reply can only be recovered using a native, digest-valid result bound
  to an actual terminal task.
* Release only the native result-bound leases. A deployed result uses the
  existing attempt ledger. An `already_current` result uses its explicit
  intent-bound `no-effect-results` receipt and completed reserved executor;
  it must not coexist with an effect attempt. It is not a deployment. Both
  paths run the existing authority closeout through normal operator
  admission; clear the pointer only after verified closeout and a ready
  successor.
* A failed reserved executor without a result can release only its own
  unchanged leases through the native terminal pre-effect proof: exact
  task lifecycle receipt, bound intent, original lease snapshots and a
  positively identified pre-effect output. Main drift permits a fresh
  observation; a blocked-before-apply result stays degraded on unchanged
  main. Neither path fabricates an effect result or closes authority.
  Unproven terminal failures remain blocked.
* Unknown or unproven effects stay visible and blocked. They are not retries.
  Process success and the reported degraded state are distinct.

The scheduler integration must be generation-stable and preserve the existing
operator hold and effect-admission boundaries. No new daemon or secondary queue
is required. Source-level tests are not proof of deployed unattended operation.
Production acceptance requires two subsequent genuine protected main merges,
exact native receipts, a ready successor on each iteration, and a real
conflict/defer/recovery cycle on the deployed version.

The module is not installed or enabled by this source change alone. Do not
start it on the production host merely to test its CLI: a fresh observation
can lead to an authorized runtime effect. Use the injected fake-native tests
and isolated fixtures until the production scheduler is reviewed and deployed.
