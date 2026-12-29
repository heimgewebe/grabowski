# Plain-LLM external review

Status: active, advisory only

## Purpose

`tools/external_review_plain.py` asks an account-backed Gemini or Grok
command-line client for one independent review without giving the model a
repository checkout or an implementation role. The former Ox Alpha provider is
retired and is no longer an accepted execution choice. It consumes the immutable
external-review packet produced by `tools/pr_review_gate.py`, transmits the
packet prompt plus the exact hash-bound diff, and writes schema-valid optional
`external_review` evidence.

This path is deliberately distinct from coding-agent review:

- one turn only and no conversation continuation;
- an empty temporary working directory instead of the target repository;
- the prompt forbids tool use, browsing, repository inspection, and mutation;
- Gemini runs in sandboxed plan mode with slash expansion disabled; this
  constrains tools but does not prove that the provider exposed no tool surface;
- Grok receives an empty tool set in plan mode and disables web search, memory,
  and subagents through explicit CLI flags;
- the historical Ox Alpha transport used an explicit safe-context attestation,
  exact `openrouter/stealth/ox-alpha` resolution, `--pure`, and a private
  deny-all OpenCode runtime. That contract is retained only for interpreting old
  evidence. New `--provider ox-alpha` execution is rejected before provider
  launch; neither `z-ai/glm-5.3-flash` nor `z-ai/glm-5.3-flash:free` is an
  implicit replacement;
- a fixed environment allowlist passes only account-client configuration,
  locale, network, certificate, and temporary-directory settings; API keys,
  Git context, DBus, display, runtime-directory, and SSH-agent variables never
  reach the provider process; inherited variable names and passed values must
  be free of surrogate-escaped non-UTF-8 text before artifact creation;
  inherited `HOME` and explicit XDG account roots must be absolute,
  owner-controlled, non-symlink directories with trusted full ancestry and
  stable inode identity rechecked immediately before launch;
- stdin is `/dev/null`, each provider has a new process group, and stdout and
  stderr are byte-bounded while they are read and decoded as strict UTF-8;
  malformed output is rejected, while timeout or overflow terminates the whole
  process group; Grok's only watchdog uses the configured timeout exactly,
  while Gemini receives that timeout internally and the outer watchdog adds a
  15-second client-shutdown allowance;
- the packet manifest, diff, and packet prompt are opened nonblocking and
  without following a final symlink, must remain the same single-link regular
  inode at exact mode `0600` throughout a bounded read, reside in an
  owner-controlled `0700` packet directory with trusted full ancestry, and
  retain their manifest-directory containment; the canonical packet writer
  enforces those modes independently of umask, and a raced FIFO, replacement,
  mutation, writable input, or oversized input fails before provider launch;
- the executable resolves to an owner-controlled, executable regular file that
  is not group- or world-writable; every resolved ancestor must be owned by the
  current user or root and may be group- or world-writable only with sticky-bit
  replacement protection, and the resolved pathname must be valid Unicode;
  Grok requires the owner-controlled `~/.grok/bin/grok` link to point directly
  to a versioned executable in `bin` or its sibling `downloads` directory.
  Both directories used by the link must be owner-controlled and protected
  against group and world writes. When
  `--executable` is omitted, the Grok CLI default binds that canonical path
  directly instead of resolving `grok` through `PATH`; an explicit executable
  must still resolve to the same native binary;
- the selected temporary base is validated before workspace creation; the
  private workspace has mode `0700`, a trusted full ancestry, and a stable inode
  identity checked immediately before and after the provider turn; readback
  also opens Grok's prompt file nonblocking, inode-matches and bounds it to the
  expected prompt size before comparing its contents and mode; cleanup holds
  the original directory descriptor so a renamed workspace cannot strand the
  prompt-bearing original inode;
- the exact transmitted prompt, raw stdout, argv digest, and evidence are
  create-only artifacts; missing artifact directories are created with mode
  `0700`, their full ancestry is validated against replacement by another local
  user, and every newly created directory entry is synced through its verified
  containing directory before local text artifacts are durably created with
  mode `0600`; directories created by an attempt are removed again if that
  attempt fails before a valid review is retained.

The external result remains diagnostic. It never replaces, satisfies, or
shortens the head/diff-bound Grabowski self-review loop.

## Inputs

Generate an external-review packet for the current pull-request head with
`tools/pr_review_gate.py`. The packet manifest must bind:

- repository and pull-request number;
- exact 40-character head SHA;
- exact diff and packet-prompt SHA-256 values;
- diff and prompt files contained inside the packet directory.

The adapter adds a random 128-bit execution nonce and hashes the full transmitted
prompt. When the evidence is later supplied through `--external-review-evidence`,
the central review gate reconstructs the packet prompt and full nonce-bound
prompt independently from the current PR identity and diff. A copied or stale
prompt hash therefore cannot become valid merely because the adapter asserts it.
The gate also binds the reconstructed prompt's exact UTF-8 byte count, provider,
requested model label, source identifier, transport, tool policy, verdict,
finding count, and response hashes. It also recomputes a canonical digest over
`verdict`, `finding_count`, and `findings`, so retained structured review data
cannot be edited independently of the digest checked by the gate. The gate also
opens both retained prompt and raw response beneath the evidence artifact
directory without following symlinks, bounds and identity-checks the private
files while reading them, requires the prompt bytes, hash, and length to match
its independent reconstruction, verifies the raw response's stdout hash, parses
it with the adapter's strict parser, and requires the parsed response to equal
those structured evidence fields. The adapter requires custom raw-review and
transmitted-prompt outputs to stay below that same directory before it invokes
the provider.

Provider stdout, retained raw review, and retained transmitted prompt are capped
at 1,000,000 bytes. The adapter also measures the final pretty-printed UTF-8
evidence and refuses to publish it above the gate's shared 1,000,000-byte JSON
limit, so every artifact set it successfully publishes remains loadable by the
gate.

Any path escape, stale digest, malformed identity, oversized prompt or provider
output, colliding or existing output artifact, provider failure, empty response,
workspace mutation, or malformed review JSON fails before evidence publication.
Before a structurally valid provider response exists, the adapter removes only
artifacts that this invocation created with `O_EXCL`; pre-existing paths are
never replaced or deleted. If final evidence publication fails after a valid
response, the create-only transmitted prompt and raw response are preserved as
forensic artifacts and a retry must use fresh output paths.

## Gemini

```bash
python3 tools/external_review_plain.py \
  --manifest .review-packets/pr-123/manifest.json \
  --output .review-audits/pr-123-gemini-external.json \
  --provider gemini \
  --model "Gemini 3.1 Pro (Low)"
```

The default executable is `agy`. `--executable gemini` remains available for
the compatibility alias installed on the Heim-PC.

## Grok

```bash
python3 tools/external_review_plain.py \
  --manifest .review-packets/pr-123/manifest.json \
  --output .review-audits/pr-123-grok-external.json \
  --provider grok \
  --model grok-4.6
```

The default executable is the fixed canonical native path
`~/.grok/bin/grok`; it is not resolved through `PATH`. Wrappers elsewhere on
`PATH`, including npm or Node trampolines, are therefore never selected when
`--executable` is omitted. An explicit `--executable` must still resolve to the
same canonical native binary.

## Ox Alpha (retired)

Ox Alpha is no longer an active plain-review provider. `--provider ox-alpha` is
intentionally rejected before provider launch, so the former invocation must not
be used for new reviews. Historical Ox Alpha evidence remains readable under the
existing evidence-validation compatibility contract.

Z.ai later identified Ox Alpha as GLM-5.3-Flash. Do not replace the retired route
with `z-ai/glm-5.3-flash`: that canonical OpenRouter route is a distinct cost
surface. A future `z-ai/glm-5.3-flash:free` integration is also a separate route
and requires fresh exact model-resolution, zero-price, provider/retention, and
access evidence before it can receive execution authority. Until then use an
active Gemini or Grok plain-review provider, or another separately verified
review path.

## Evidence and triage

A clean `PASS` with zero findings is recorded as already triaged. Any
`NEEDS_CHANGE` or `BLOCK` result remains untriaged. Raw provider findings stay
inside the individual review object and acquire no authority until Grabowski
checks each finding against the current head and records the disposition.

The evidence records:

- provider, requested model label, transport, and tool policy;
- packet prompt, transmitted prompt, and nonce;
- exact diff hash and pull-request head;
- transmitted prompt and raw response paths;
- argv, stdout, stderr, raw-review, and canonical parsed-review hashes; for Ox
  Alpha the exact provider argv is retained as evidence and independently
  matched to its argv hash;
- removed billable API-key and inherited Git-context variable names;
- the exact passed environment-key names (never values), removed session-variable
  names, Null-stdin, process-group and output-limit policy, and workspace
  readback;
- whether the working directory was isolated and whether local repository
  context, web search, or memory was supplied;
- the explicit absence of adapter-level quota and provider-model attestation.

The evidence declares `review_gate_authority: none_advisory_only`. Even valid
Plain-LLM evidence is an optional diagnostic input: it never satisfies, replaces,
or shortens the required head/diff-bound self-review and merge checks. The gate
revalidates that non-authority declaration and ignores malformed optional
evidence with a warning.

The legacy `tools/external_review_antigravity.py` command remains as a
Gemini-only compatibility wrapper and now emits the same strict evidence.

## Browser path

Normal web-chat automation is not part of this implementation. It requires a
separate browser contract for navigation, model selection, prompt submission,
complete-response readback, transcript hashing, and session/provider
attestation. Browser chat should be added only when it provides a model or
subscription surface that the account CLI cannot reach, or when it materially
improves prompt confidentiality without weakening auditability.

The account CLI necessarily reads its own local authentication material. The
adapter does not copy browser profiles or secrets into the prompt, evidence, or
logs, and it withholds GUI/session-bus variables so the client cannot silently
open an interactive browser through the inherited session. This boundary does
not defend against a compromised provider executable or other hostile code
already running as the same local user; executable ownership/mode checks and the
documented account-client trust boundary remain required.
