# Operator-side Bureau runtime refresh reconciliation

This module joins the existing Bureau observe/prepare and reserved Grabowski
executor with exact terminal lease release. Routine protected-main releases
use the reserved executor directly: no Bureau TaskSpec or successor standby
is required. Legacy explicit authorities retain their original admission,
Single-Use and no-run closeout checks. GitHub CI, immutable install, leases,
rollback and readback remain unchanged.

A local trusted scheduler may invoke the packaged
`python -m grabowski_bureau_runtime_refresh_reconcile` once per bounded
tick, via the existing Grabowski operator transport. The fixed loopback
endpoint and canonical launcher are used, not caller-selected commands.
Mutating MCP operations use the existing transport-roundtrip admission.
Legacy authority closeout is itself a native, deduplicated Grabowski task.
The installed Bureau CLI advertises routine compatibility through its existing
command help and live operator capability. Unsupported versions block new
automatic refreshes rather than resurrecting standby tasks. Existing launched
historical intents retain exact closeout/recovery; a prepared but unlaunched
legacy intent is not reused. This detection is not a grant of mutation authority.

The only local workflow state is a private checkpoint under existing
Grabowski state. It contains the native intent digest, phase and actual
executor identity; it is not an approval, queue, result or replacement for
the native task store. The local lock serializes ticks. Native authority,
lease and attempt ledgers continue to serialize all effects, including
manual invocations.

* Observe fresh protected main before preparing or reusing an unstarted intent.
* The reserved executor is the sole resource-conflict authority. A typed,
  synchronous prelaunch resource-conflict denial defers without starting a
  process; a later tick checks fresh main and reuses only an unexpired matching
  intent. No separate bounded lease inventory or duplicate overlap calculation
  precedes the atomic resource check.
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
  it must not coexist with an effect attempt. It is not a deployment. Routine
  results must match the native executor's exact persisted prelaunch lease
  snapshots; clear the pointer after terminal lifecycle and lease release.
  Only already-launched historical explicit intents run authority closeout;
  they do not require a ready successor. A healthy current runtime does not
  depend on the presence of legacy standby tasks.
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
exact native executor and release receipts without creating or closing Bureau
authority tasks, and a real conflict/defer/recovery cycle on the deployed
version.

The module is not installed or enabled by this source change alone. Do not
start it on the production host merely to test its CLI: a fresh observation
can lead to an authorized runtime effect. Use the injected fake-native tests
and isolated fixtures until the production scheduler is reviewed and deployed.
