# Subscription-aware model routing v1

## Grok subscription admission

The owner's confirmation on 2026-12-28 superseded the subscription status
reported on 2026-11-11. The router uses the recurring probe to determine
whether the current `grok.com` login can use an exact SuperGrok model route.
An explicit `owner_enabled: false` still disables the pool. A fresh probe and
a catalog revision preserve recorded blocks, cooldowns and provider refusals
until they are cleared or their recorded expiry passes.

A route with current SuperGrok evidence and an unknown remaining quota can
make a regular subscription attempt. Cost gates continue to exclude the xAI
API, purchased usage, overage and paid fallback. The provider can reject an
attempt when its quota is exhausted.

An unknown remaining Claude Pro quota does not block a regular local
attempt, for reviewers or exact-model writers. Cost safety does: writers need a
`claude.ai` Pro or Max login whose account the owner confirmed as having usage
credits off, and no local Claude route may carry an API-key or other login
override into the launch. Explicitly exhausted, blocked, unauthenticated, or
cooldown states still exclude execution, exhaustion only until its reset. This
does not authorize purchased credits; a possible paid overage closes the
routes. A failed or missing provider review does not change the independent
reviewer requirement from `false` to `true`.

## Decision

Grabowski routes external model work by task fit and expected review quality **inside already-paid subscription baselines**. It does not balance traffic merely to distribute consumption across providers.

A subscription establishes a zero-additional-cost routing baseline only for the provider surface covered by that subscription. It never establishes permission to consume API pay-as-you-go, purchased credits, or provider overage.

## Authority boundary

ChatGPT remains the controller and Grabowski remains the authoritative local execution layer. External model harnesses are advisory only:

- they may provide independent review or explicit contrast;
- they may not become the authoritative writer;
- they may not apply patches, commit, push, merge, deploy, or alter lifecycle truth;
- their availability does not authorize parallel work by itself.

Codex has a dedicated `codex-sol-review-high` route in addition to its contrast routes. The review route is read-only and advisory. Because the ChatGPT/Grabowski controller and Codex share the OpenAI provider family, Codex is never counted as an independent external review of that controller; when the selected scoped writer is from a non-OpenAI provider family, the normal lineage and provider gates may select Codex as the independent reviewer.

## Verified subscription baselines

Subscription baseline observations date from 2026-07-29; xAI model discovery was refreshed on 2026-08-22, and Claude Opus 5.5 exact-model and alias-resolution evidence was recorded on 2026-09-29. The catalog snapshot now dates from 2026-10-21 to include the installed Antigravity CLI model inventory from that date. Updating this aggregate snapshot timestamp does not re-date or revalidate individual providers’ historical entitlement, model access or quota observations:

| Provider | Canonical local plan label | Live evidence | Included routing surface | Excluded cost surfaces |
| --- | --- | --- | --- | --- |
| OpenAI | ChatGPT Pro | owner assertion; `codex login status` reports ChatGPT login; `gpt-5.6-sol` xhigh smoke passed | Codex CLI review and contrast | OpenAI API, purchased Codex credits |
| Anthropic | Claude Pro | `claude auth status` reports `subscriptionType: pro`; Sonnet 5 and Opus 5 smokes passed; recorded Opus 5.5 exact-model and alias evidence refreshed on 2026-09-29 | Claude Code review and contrast | Anthropic API, usage credits |
| Google | Google AI subscription | owner assertion; historical 2026-07-29 `gemini-3.1-pro-high` smoke, no longer current model support evidence | Antigravity only for separately verified available model routes; Jules baseline | Vertex AI API, Google AI Studio API, purchased AI credits |
| xAI | SuperGrok | Current account-bound OIDC tier and authenticated `grok models` readback for the exact routed model | Grok Build review and contrast | xAI API, extra usage credits, pay-as-you-go overage |

The exact Google AI tier is not exposed by the local harness. The catalog records the subscription family and dated earlier Antigravity evidence without inventing a narrower tier. On 2026-10-21, the installed Antigravity CLI 1.4.4 `agy models` inventory did not list either `gemini-3.1-pro-low` or `gemini-3.1-pro-high`; the read-only probe also reported no active Antigravity login. These observations do not prove current authenticated entitlement or an executable Gemini Pro route. The old Pro model identities remain in the catalog for history, but all three matching Pro routes (the low/high routes and the dedicated high-critical reviewer) are disabled until exact model capability and authentication are reverified. No automatic substitution to Gemini Flash or a different provider is permitted.

The user-facing phrase “Claude Plus” is normalized to the server-reported product label **Claude Pro**.

## Model evidence

The live harness probes supersede stale catalog generations:

- Claude alias `opus` resolves to Claude Opus 5.5.
- Claude alias `sonnet` resolves to Claude Sonnet 5.
- Fable 5 returns `usage-credits-required`; it is not part of the Claude Pro baseline.
- Historical Antigravity observations reported Gemini 3.1 Pro and Gemini 3.6 Flash. The 2026-10-21 installed CLI 1.4.4 lists Gemini 3.8 Flash low/medium/high instead; exact Gemini 3.1 Pro low/high and Gemini 3.6 Flash low/medium/high model identifiers are absent. All corresponding routes are therefore disabled, with their original identities retained. This unauthenticated local inventory does not establish available remote inference, quota or model-quality equivalence; no automatic rebind to Gemini 3.8 Flash or another provider is authorized.
- Codex resolves its current high-end subscription route to GPT-5.6 Sol.
- Grok review routes for `grok-4.6` and `grok-4.7` require the exact model in the current subscription probe.

Old model identifiers may remain as disabled compatibility records. They are not preferred routes.

## Routing policy

The router evaluates candidates in this order:

1. authoritative direct-operator boundary;
2. task class and required review role;
3. model quality prior and effort level;
4. harness reliability and measured outcomes;
5. remaining subscription quota and provider health;
6. delegation overhead.

Provider diversity is used only when it improves independence or technical coverage. It is not a traffic-balancing target.

### Review routes

- `claude-opus-5.5-high`: judgment-heavy, security, architecture, and critical review through the Claude Pro baseline.
- `antigravity-gemini-pro-review-high`: **disabled**; the configured `agy --model gemini-3.1-pro-high` was rejected by the installed CLI. No Google-Pro independent review can be claimed through this route until an authenticated exact-model and review-quality verification is recorded.
- `grok-4.6-review-high`: independent xAI review through SuperGrok; one turn, no web search, no subagents, no memory, no tools, and schema-constrained structured output.
- `codex-sol-review-high`: GPT-5.6 Sol review through the ChatGPT Pro Codex baseline; it is a real reviewer route, but same-OpenAI-provider work is excluded by the existing independence gate.
- `claude-opus-5.6-cloud-high`: visibility of Claude Opus 5.6 in Claude Code Cloud. It has its own quota pool, is session-bound and is never selected or dispatched by the router. Its relayed provider events are advisory, so the route stays degraded and never serves as admission evidence. The model was served in a cloud session on 2026-12-25; there is no local CLI evidence for it.

All direct Claude Pro routes use the same `anthropic-claude-pro` independence group. Two Claude models therefore never satisfy a two-provider independence requirement.

### Contrast routes

Codex implementation/competition routes remain contrast-only; `codex-sol-review-high` is the separate review-only route. Both historical Gemini Pro writer/contrast routes are disabled alongside their dedicated review route; their retained model IDs are not executable claims. Grok high contrast and dedicated review routes retain distinct roles.

### Paid-only routes

Fable 5 remains disabled or explicit-paid-only. Its live probe required usage credits. It may run only after separate paid authorization and a positive hard budget. It is never selected from the Claude Pro baseline.

## Entitlement probes

The recurring metadata probe does not spend Grok model quota. It marks `grok-com` verified only when all of these checks agree:

1. the catalog requires the exact `SuperGrok` OIDC entitlement contract;
2. the owner-private `~/.grok/auth.json` record is opened descriptor-bound without following symlinks;
3. its JWT claim is unexpired and its issuer, principal, team, account and numeric tier match the private record and catalog contract;
4. a `grok models` readback with `XAI_API_KEY`, `GROK_API_KEY` and `XAI_API_TOKEN` removed accepts the same account and exposes a configured Grok model;
5. the account-binding hash is unchanged before and after that server readback.

The probe publishes the canonical plan label, verification state, expiry time
and non-secret binding metadata. Router admission checks the expiry and the
current auth-file identity each time. Tokens, email addresses and raw account
identifiers stay in the private login store. A tierless login or a rejected
model readback leaves the route unavailable.

Review-only and contrast-only routes use separate capability gates but the same hash-bound advisory runner contract. The strict contrast API continues to reject review-only routes; the competition runner uses the broader advisory contract so selected review routes are executable without gaining writer authority.

## Quota exhaustion

When a subscription baseline is exhausted or entitlement evidence is unavailable:

1. mark the route unavailable for automatic selection;
2. surface the quota or entitlement blocker;
3. route to another subscription baseline only when task fit remains acceptable;
4. otherwise keep the work with the direct operator or stop the external review;
5. never fall through to API pay-as-you-go, purchased credits, or provider overage.

The default action is `block_and_surface`.

## Runtime contract

The Grok candidate runner uses a route-bound schema-3 packet and resolves the owner-controlled native binary behind `~/.grok/bin/grok`. The npm/Node trampoline is not executed and no user-session DBus access is exposed. The resolved target must remain inside `~/.grok/bin`, be owner-controlled, executable, and not group- or world-writable.

The logical receipt remains bound to this constrained command shape:

```text
grok --model grok-4.6 --prompt-file <isolated-prompt.txt> \
  --max-turns 1 --disable-web-search --no-subagents --no-memory \
  --permission-mode plan --tools= --json-schema <candidate-schema>
```

`--prompt-file` removes the need for a file-reading tool. The empty tool set prevents terminal and filesystem tool execution. Grok must return one completed-turn envelope whose parsed `text` exactly matches `structuredOutput`; receipt validation rechecks the command, schema, envelope and repository snapshots.

## Nonclaims

This contract does not establish:

- unlimited subscription capacity;
- exact remaining quota;
- permission to consume credits or API spend;
- independence between models from the same provider lineage;
- correctness of an external review;
- authority for an external model to implement or merge changes.
