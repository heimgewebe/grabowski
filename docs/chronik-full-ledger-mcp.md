# Chronik-Vollsuche über das bestehende Grabowski-MCP

Tool: `grabowski_chronik_full_search` (READ_ONLY). Es liest die vorhandene
kanonische Chronik-Release-Suche (`tools/chronik_search.py`) und deren
`agent.ledger.jsonl` direkt. **Keine zweite Datenbank, kein neuer Importer,
kein öffentlicher Webdienst und keine neue ChatGPT-Plugininstallation.**

## Agentenaufrufe

- Vergangenen Incident zu Grabowski-PR #1717 rekonstruieren:
  `grabowski_chronik_full_search(pr_number=1717, limit=10)`.
- Früheren Hostfehler nachweisbar suchen:
  `grabowski_chronik_full_search(repo="heimgewebe/grabowski", host="heim-pc", kind="agent.run.failed")`.
- Exakten Ereignisbeleg laden:
  `grabowski_chronik_full_search(event_id="sha256:...", limit=1)`.
- Mehr Treffer laden: `next_cursor` desselben Ergebnisses als `cursor`
  mit **identischen** Filtern und Limit übergeben.

Unterstützt: event_id, repo, host, component, subject_component, kind,
operation, task_class, outcome, pr_number, bureau_task_id, run_id, task_id,
since, until, keyword. Mehrere Filter werden UND-verknüpft.
Leere Suchen sind verboten; maximal 20 Treffer je Seite.
Die Repo-Suche berücksichtigt sowohl `source.repo` als auch `subject.repo`.
Somit ist die Suche nicht auf ein begrenztes 100-Ereignis-Fenster des
älteren Tools `grabowski_chronik_history` beschränkt.

Bei erfolgreicher Suche liefert das Tool die kanonischen Ereignisse,
Event-Hashes, die geprüfte Ledger-Snapshot-SHA256, die vollständige
Trefferzahl sowie `has_more`/`next_cursor`. Cursor verfallen bei
neuem Ledger-Snapshot; dann bei Seite 1 neu beginnen. Bei fehlender
Runtime, beschädigtem Ledger, Trunkierung oder unplausiblen Belegen
wird `available=false` statt falscher Abwesenheit gemeldet.

## Wissen gezielt abrufen

Wähle für Wissenseinträge ausdrücklich `ledger="knowledge.ledger"`. Ohne diese
Angabe sucht das Werkzeug weiter im Ereignisprotokoll der Agenten.

- Nutze für einen bekannten Beleg `event_id="sha256:…"` mit der vollständigen
  kanonischen ID als einzigem Suchkriterium. Prüfe `superseded_by` und lade
  relevante Nachfolger jeweils über ihre eigene ID.
- Grenze eine Suche mit `repo`, `host`, `subject_component`, `knowledge_type`,
  `epistemic_status`, `since` oder `until` ein. Zeitangaben benötigen eine
  Zeitzone. Mit Chronik ab #323 werden `pr_number` zusammen mit `repo`,
  `service` und `task_id` vor der Seitengrenze ausgewertet. Für die Folgeseite
  bei gleichen Filtern `next_cursor` als `cursor` senden. Nach Snapshotwechsel
  neu beginnen. Ältere Leser können diese Anfragen ablehnen.
- `current_only=True` schließt widerlegte und abgelöste Aussagen aus.
  `hidden_superseded` und `hidden_refuted` zählen sie getrennt. Prüfe bei
  historischen Treffern auch `refuted_by`, `amended_by` und `confirmed_by`.
  Der Agenteneinstieg markiert Auslassungen mit `statement_truncated`.
  Die vollständige Aussage bleibt über die Ereignis-ID abrufbar.
- Bei einzelnen mehrteiligen Diagnosefragen kann zusätzlich zur wörtlichen
  Suche eine zweite, begrenzte Abfrage desselben Ledgers erfolgen. Beispielsweise
  kann „fehlende Python-Module“ zum Fehlernamen `ModuleNotFoundError` führen.
  Die Ergebnisse der wörtlichen Suche und ihre Zähler bleiben erhalten.

`related_search.hints` enthält höchstens drei historische Auszüge mit ID.
`candidate_count` zählt Treffer der verwandten Abfrage vor der lokalen Auswahl.
`inspected` zählt die tatsächlich betrachteten Kandidaten. Der Ausschnitt kann
Kontext auslassen. Prüfe vor einer Entscheidung den vollständigen Beleg, seine
Nachfolger und den heutigen Primärzustand. Ein Fehler der Zusatzsuche lässt
die wörtliche Beobachtung bestehen. Ein leerer Ausschnitt belegt keine
Vollständigkeit.

## Abgrenzung und Betriebsanforderungen

Die vorhandene Grabowski-Berechtigung `durable_job` wird unverändert
verwendet. Chronik und ihre private Datendatei müssen aus der
Grabowski-Operator-Laufzeit lokal lesbar sein. Der Toolprozess startet
nur den lokalen Python-CLI-Leser der aktuellen, SHA-gepinnten Chronik-
Release; er führt keinen Schreib-/Ingestbefehl aus.

**Chronik ist historische Evidenz, keine aktuelle Betriebsquelle.**
Nach jedem relevanten Treffer tatsächlichen aktuellen GitHub-,
Prozess-, Auth- und Runtimezustand separat prüfen. Eine fehlende
Ereignisaufzeichnung beweist nicht, dass der Vorgang nicht stattfand.

Für neue ChatGPT-Threads steht das Tool erst nach erfolgreichem Merge
**und Operator-Runtime-Deployment** zur Verfügung. Sichtbarkeit und
automatische Nutzung in einem wirklich neuen Thread sind separat
zu prüfen; ein lokaler Modulimport reicht als Nachweis nicht aus.

Das ältere `grabowski_operator_historical_recall` bleibt unverändert.
Dieser Adapter ist ein genauerer, optional einsetzbarer Leseweg und
ändert weder dessen Semantik noch vorhandene Events.


## Semantic knowledge publication

`grabowski_chronik_knowledge_publish` is a mutation-gated operator tool for
one explicitly minimized technical record, not a general transcript or log
ingestion path. It accepts a stable record key, original timezone-aware
timestamp, target subject, knowledge type, epistemic status, a bounded
statement, evidence references, and optional relations. The producer identity
is fixed by the server; Chronik validates the canonical record and owns its
durable capture.

The adapter uses the installed Chronik runtime and fixed existing outbox.
No additional service, database, or import worker is introduced. The
existing import timer delivers pending records. The receipt distinguishes
`ledger_verified`, `queued_unverified`, `queued_readback_unavailable`,
`identity_conflict`, and `capture_outcome_unknown`; unavailable runtime or
invalid input shape is reported separately. An unknown capture result must
not be treated as proof of absence. An exact committed readback of an
identical record establishes ledger presence without another capture.

Preserve the original key, timestamp and payload when checking an already
authorized pending publication. Conflicting content must not silently
replace history. Do not retry rejected platform or operator requests by
changing the transport. Never submit raw chats, prompts, logs or credentials.
Receipts and audit records contain identity, digest and bounded status, not
the statement. Ledger presence does not establish operational truth or
mutation authority.
