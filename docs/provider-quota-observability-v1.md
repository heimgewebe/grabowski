# Provider-Quota-Observability v1

Status: implementierter Runtime-Vertrag
Datum: 2026-08-02

## Zweck

Der Coding-Agent-Router besitzt bereits dynamische Poolfelder für `remaining_ratio`, `reset_at`, `status`, Reservegrenzen und Cooldowns. Dieser Vertrag ergänzt die fehlende automatische Evidenzzufuhr. Er erfindet keine Quote und erweitert keine Ausführungs- oder Kostenautorität.

## Evidenzhierarchie

1. Ein frisches, lokal gespeichertes Provider-Receipt mit explizitem Verbrauch und Resetzeit.
2. Ein manuell gesetzter, validierter `set-quota`-Stand.
3. Zugang, Tarif oder Modellverfügbarkeit ohne Quotenmetadaten.
4. Unbekannte Quote.

Ein bloßer Login, ein Abonnementname oder eine erfolgreiche Modellliste wird niemals in eine Restquote umgerechnet.

## Codex-Collector

Der Probe-Scheduler liest unter `%h/.codex/sessions` höchstens vier aktuelle Tagesverzeichnisse und 128 ownergebundene `0600`-Rollout-Dateien. Pro durchlaufenem Verzeichnis werden höchstens 512 Einträge aufgelistet; beschreibbare oder fremde Verzeichnisse werden verworfen. Pro Datei werden höchstens die letzten 256 KiB gelesen; über einen Lauf werden höchstens 32 MiB ausgewertet, und die Gesamtdatei darf höchstens 16 MiB groß sein. Symlinks, Mehrfachlinks, fremde Eigentümer, unsichere Dateimodi, veränderte Dateien und unplausible Werte werden verworfen.

Akzeptiert werden ausschließlich frische `event_msg`-Receipts mit:

- `limit_id = codex`
- mindestens eines der Fenster `primary`, `secondary` oder `individual_limit`
- je Fenster `used_percent` zwischen 0 und 100
- je Fenster positive `window_minutes` und eine plausible zukünftige Unix-Resetzeit `resets_at`
- höchstens 36 Stunden alter, zeitzonengebundener Beobachtungszeit

Der Scheduler normalisiert:

- für jedes vorhandene Fenster `remaining_ratio = 1 - used_percent / 100`
- als Routerwert das Fenster mit der kleinsten Restquote; bei Gleichstand das später zurückgesetzte Fenster
- `status = exhausted`, sobald irgendein Fenster 100 Prozent, ein Rate-Limit-Typ oder ein Spend-Control-Limit gemeldet wird
- andernfalls `status = available`
- alle Fenster im Receipt und das begrenzende Fenster als `limiting_window`
- `reset_at` des begrenzenden Fensters als UTC-RFC3339

Die Beobachtung wird SHA-256-gebunden und über den bestehenden `agent-route set-quota`-Vertrag in `openai-agentic` geschrieben. Danach müssen Router-State und `agent-route status` exakt denselben Poolstand bestätigen. Historie, Katalog, Routen und andere Pools dürfen sich nicht ändern.

## Andere Provider

Für Grok, Jules, OpenCode und OpenHands ist hier keine native Messung von Restquote und Resetzeit hinterlegt. Der Zustand bleibt `opaque` beziehungsweise `unknown`, bis belastbare Anbieterwerte vorliegen.

### Antigravity CLI

Die bestehende Katalogsonde nutzt `agy models` und `agy usage --json` in der Antigravity-Sandbox. Sie prüft die Bindung an dieselben Dateien über Dateimetadaten. Für `usage` verlangt sie `SUCCESS`, null Turns und null Tokens in allen fünf Zählern. Der beobachtete Modellparameter muss exakt in der authentifizierten Modellliste stehen.

Für `antigravity-gemini` liefert die Gruppe `Gemini Models` die Buckets `gemini-weekly` und `gemini-5h`. Beide brauchen eine numerische Restquote zwischen 0 und 1 sowie einen zukünftigen Reset mit Zeitzone. Der Router verwendet die kleinere Restquote samt zugehörigem Reset. Bei Gleichstand zählt der spätere Reset. Null bedeutet `exhausted`. Fehlende, mehrdeutige, ungültige oder abgelaufene Fenster ergeben `unknown`. Auch beim Lesen des Router-State prüft der Router beide Fenster und das Alter der Sonde erneut.

Die echte native Leseprobe am 30.12.2026 mit exakt `gemini-4-neon-high` ist durch Job `grabowski-job-8a66c3509cfc` belegt: ein Turn, ein abgeschlossener `read_file`, korrekte Fakten, 5h/Woche vorher 100 %, danach 99,731326 %/99,93283 %. `useG1Credits=false` blieb im nativen gesiegelten Profil unverändert. Das belegt Abo-Baseline-Nutzung und den lesenden Harness, nicht die Qualität oder Freigabe einer automatischen Routing-Rolle. Der native Kandidatenläufer verwendet denselben Kostenschutz für Versions- und Ausführungspfad; Neon-Routen bleiben deaktiviert bis zur eigenen sicheren Advisory-Abnahme.

Im Metadatenlauf `eef9a9c2bf884ad780456333` vom 30.12.2026 meldete `agy` 1.5.29 für beide Gemini-Fenster 100 Prozent. Die gemeldeten Resets waren `2027-01-06T16:05:17Z` für die Woche und `2026-12-30T21:05:17Z` für fünf Stunden. Die Kontingente für Drittanbieter enthielten keine Resetzeit. `antigravity-account` umfasst weitere Modellgruppen und Jules, daher bleibt seine Gesamtquote aus dieser Sonde unbekannt.

Die Sonde akzeptiert den vorhandenen Binär-Override `GRABOWSKI_ANTIGRAVITY_BIN` innerhalb der bestehenden Vertrauensprüfung für ausführbare Dateien. Die Sandbox verlangt ein explizites boolesches `useG1Credits=false` und sperrt API-Abrechnung, `--settings` und die Übergabe an gemeinsam genutzte oder entfernte Sitzungen. Sie mountet die geprüften Einstellungen schreibgeschützt und bindet die OAuth-Datei direkt schreibgeschützt ein. Die bereinigte Umgebung enthält keine API-Schlüssel. Google beschreibt das Basiskontingent und die optionalen Overages in der [Tarifdokumentation](https://antigravity.google/docs/plans/) und den Schalter in den [CLI-Einstellungen](https://antigravity.google/docs/settings/).

### Claude Code: Rate-Limit-Ereignis des Anbieters

Claude Code gibt im Format `stream-json` nach einer echten Anbieterantwort ein `rate_limit_event` aus. Es nennt alle gemeinsamen Zeitfenster mit Verbrauch und Resetzeit sowie den Overage-Zustand. Das ist die einzige Quelle, aus der für Claude eine positive Restquote entsteht. Es gibt dafür weder einen Dienst noch einen eigenen Modellaufruf: Gemessen wird nur, wenn ohnehin ein regulärer Lauf stattfindet.

**Lokale CLI, Pool `claude-pro`.** `grabowski_agent_role` startet gebundene Claude-Reviews mit `--output-format stream-json --verbose`. Nach dem Lauf wird die einzige `result`-Zeile auf den unveränderten JSON-Envelope des Print-Modus zurückgeführt. Dabei entfallen nur die beiden Mitglieder `written_at` und `model_usage_since_last_result`, die ausschließlich im Stream vorkommen. Alle nachgelagerten Prüfungen sehen denselben Envelope wie bisher, Länge und SHA-256 des Rohstroms stehen zusätzlich im Receipt. Ein mehrdeutiger oder beschädigter Strom wird nicht reduziert und scheitert an der bestehenden Envelope-Prüfung. Er löscht außerdem eine ältere Messung, weil der Lauf den Anbieter erreicht haben kann. Fehlt der Router-State ganz, wird er dadurch nicht angelegt.

Ein Ereignis zählt nur, wenn der Lauf genau eine Initialisierung mit dem angeforderten Modell und `apiKeySource = none` enthält, alle Sitzungskennungen übereinstimmen und die Kontobindung vor und nach dem Lauf sowie in der aktuellen Zugangssonde identisch ist. Als Beobachtungszeit gilt der Zeitstempel des Ereignisses innerhalb der Laufzeit, sonst der Laufbeginn. Ein Ereignis unter einer anderen Anmeldung löscht die ältere Messung und wird selbst nicht übernommen.

Nennt das Ereignis für sein Zeitfenster zusätzlich eigene Werte für Verbrauch oder Reset, müssen sie mit dem Eintrag in `unifiedWindows` übereinstimmen. Widersprechen sie sich oder lassen sie sich keinem Fenster zuordnen, bleibt die Quote `unknown`. Eine Ablehnung des Anbieters gilt trotzdem und behält den späteren Reset.

**Zulassung: Kosten hart, Kontingent weich.** Eine unbekannte Restquote sperrt keinen lokalen Claude-Lauf, und `claude-pro` hält keine Mindestreserve mehr zurück. Das Kontingent bestimmt nur noch die Reihenfolge. Meldet der Anbieter Erschöpfung oder Ablehnung, wartet der Pool bis zur gemeldeten Resetzeit und ist danach wieder `unknown`, also offen. Hart gesperrt bleibt dagegen alles, was zusätzliche Kosten auslösen könnte. Auswahl, Katalogstatus und die Prüfung unmittelbar vor dem Start wenden dieselben Regeln an. Sie gelten für Schreib- und Reviewrouten, denn auch ein rein lesender Lauf kann Kosten auslösen:

- Die Schreibroute nennt ein exaktes Modell. Die Sonnet-Schreibrouten nennen nur den Alias `sonnet` und werden deshalb nie automatisch ausgewählt.
- Die Zugangssonde zeigt eine Anmeldung über `claude.ai` mit Pro- oder Max-Abo. Die CLI meldet einen API-Schlüssel, ein `apiKeyHelper` oder einen Drittanbieter als andere Anmeldeart. Ein bloßes OAuth-Token reicht nicht, weil daran kein Konto und damit keine bestätigte Kosteneinstellung hängt.
- Für genau dieses Konto hat der Owner bestätigt, dass Usage Credits aus sind. Der Katalog hält dazu unter `usage_credits_off` nur den Hash der Konto-ID, die Sonde speichert nur das Ergebnis des Vergleichs.
- `paid_only`-Routen bleiben gesperrt.
- Unmittelbar vor dem Start darf die Umgebung des systemd-User-Managers, die der Lauf erbt, keine Variable für einen anderen Zugang, Anbieter oder ein anderes Modell enthalten. Gesperrt sind `CLAUDE_CONFIG_DIR` und alle Namen, die mit `ANTHROPIC_`, `CLAUDE_CODE_USE_`, `CLAUDE_CODE_OAUTH_` oder `CLAUDE_CODE_API_KEY` beginnen. Ein Lauf über das Abo braucht keine davon. Geprüft werden nur Namen, nie Werte. Optionen wie `--model` oder `--settings` hinter dem Routenpräfix sperren ebenfalls.
- Dieselben Namen dürfen auch nicht unter `env` in den Claude-Einstellungen stehen, die der Lauf lädt. `fastMode` und `apiKeyHelper` sperren dort ebenfalls, unlesbare oder übergroße Dateien auch. Geprüft werden `settings.json` und `settings.local.json` des Benutzers, des Arbeitsverzeichnisses und seiner übergeordneten Ordner sowie bei einem Git-Worktree des Hauptcheckouts. Mit `-p` gelten Projekteinstellungen ohne Rückfrage. Ist das Arbeitsverzeichnis unbekannt, sperrt das den Start.
- Ein Anthropic-Profil unter `~/.config/anthropic` sperrt, weil es die Abo-Anmeldung ersetzen kann, ohne dass `claude auth status` das zeigt. Verwaltete Einstellungen unter `/etc/claude-code` sperren ebenfalls, weil Grabowski sie nicht auswertet.
- Schließt ein Anbieterereignis bezahlte Mehrnutzung nicht aus, sperrt das alle lokalen Claude-Routen, bis ein neueres Ereignis sie ausschließt oder der Owner den Pool mit `set-quota --status unknown` freigibt. Es gilt die letzte ausdrückliche Angabe nach Ereigniszeit, bei gleicher Zeit die Warnung. Verspätete ältere Ereignisse und fehlende Angaben ändern sie nicht.
- Direkt vor jedem Start einer Katalogroute und jedem gebundenen Review wird die Anmeldung mit `claude auth status` neu gelesen und mit dem bestätigten Konto verglichen, denn die Zugangssonde kann eine Stunde alt sein. Das startet kein Modell. Ein Review prüft dabei die Anmeldung seiner Sandbox, jeder andere Lauf die des Home-Verzeichnisses. `claude auth status` nennt das Konto aus dem Profil `~/.claude.json`; wird allein `.credentials.json` von Hand ausgetauscht, fällt das nicht auf.

Die Beobachtung bleibt von der Zulassung getrennt: Eine offene Route belegt weder Restquote noch Modellzugang. Beides zeigt erst der reguläre Lauf. Bei gebundenen Reviews hält Grabowski das Ergebnis selbst fest, bei Schreibläufen über `agent-route observe`.

**Cloud-Sitzung, Pool `claude-code-cloud`.** Eine Claude-Code-Cloud-Sitzung liest ihr eigenes Ereignis aus dem Sitzungsprotokoll und reicht es mit `agent-route record-claude-cloud-event` weiter. Übernommen werden `rate_limit_info`, der serverseitige Zeitstempel `created_at` und das tatsächlich bediente Modell. Grabowski kann diese Weitergabe nicht unabhängig prüfen. Sie ist deshalb als `provenance = executor-relay` gekennzeichnet und reiner Hinweis: Die Werte stehen unter `relay_advisory` mit `admission_effect = none`. Der Pool bleibt `unknown`, die Route `degraded`, und eine Ausführung gilt nicht als belegt. Eine gemessene Restquote trägt nur `local-bound-run`, also ein Lauf, den Grabowski selbst gestartet und mitgeschnitten hat. Keiner der beiden Pools füllt den anderen.

Was für eine Cloud-Sitzung belegbar ist (Stand 2026-12-26):

| Aussage | Beleg | Bewertung |
| :- | :- | :- |
| Cloud-Sitzungen teilen sich die Limits mit aller übrigen Claude- und Claude-Code-Nutzung desselben Kontos | [Herstellerdokumentation](https://code.claude.com/docs/en/claude-code-on-the-web) | offiziell belegt |
| Die Cloud-Sitzung läuft unter demselben Konto wie die lokale CLI | nur Angabe der Sitzung | nicht unabhängig belegt |
| Modell, Zeitfenster und Overage-Zustand der Cloud-Sitzung | nur Angabe der Sitzung (`executor-relay`) | Hinweis, keine Zulassung |
| Keine bezahlte Mehrnutzung | Kontoeinstellung unter *Settings > Usage*; lokal zusätzlich `overageStatus` im Ereignis | für die Cloud nur durch den Kontoinhaber bestätigbar |

Eine offizielle Schnittstelle, über die Grabowski Restquote und Modell einer Cloud-Sitzung unabhängig abfragen kann, wurde nicht gefunden. Der Pool ist deshalb getrennt, weil der Ausführungsnachweis fehlt, nicht weil das Kontingent getrennt wäre. Eine lokale Messung sagt etwas über das gemeinsame Kontingent, aber nichts darüber, welches Modell die Cloud-Sitzung unter welcher Anmeldung ausführt.

Die Werte werden für beide Oberflächen gleich ausgewertet:

- `five_hour` und `seven_day` müssen vorhanden sein. Jedes weitere gemeldete Fenster zählt mit, auch ein modellbezogenes. Das engste Fenster bestimmt Restquote und Resetzeit.
- Eine positive Restquote verlangt `isUsingOverage = false` und `overageStatus = rejected`. Ist bezahlte Mehrnutzung möglich oder unbekannt, bleibt die Quote `unknown`.
- Eine Ablehnung des Anbieters oder laufende bezahlte Mehrnutzung ergibt `exhausted` bis zum Reset.
- Fehlende, abgelaufene oder ungültige Werte ergeben `unknown`. Das gilt auch, wenn ein späterer Lauf kein verwertbares Ereignis liefert, denn er hat unbekannt viel verbraucht.
- Eine Messung gilt höchstens 3600 Sekunden. Ältere Ereignisse überschreiben keine neueren. Operator-Sperren und laufende Cooldowns werden nicht aufgehoben. Eine laufende Ablehnung des Anbieters hebt nur eine neue Messung auf, nicht ein fehlendes Ereignis.

Jede Verwendung der Restquote in `claude-pro` prüft den Beleg erneut, auch im Pool-Gate und für kritische Aufträge: Das gespeicherte Ereignis muss zum Poolstand passen, **alle** gemeldeten Fenster müssen noch laufen, und die Kontobindung muss der frischen Zugangssonde entsprechen. Sonst gilt die Quote als `unknown`, und die Poolansicht nennt den Grund in `reason`. Eine von Hand per `set-quota` gesetzte Restquote hat in diesem Pool deshalb keine Wirkung.

Eine frische lokale Messung aus einem erfolgreichen Lauf belegt zugleich die Ausführbarkeit genau dieses Modells in der lokalen CLI. Sie belegt keine anderen Modelle und erteilt keine Ausführungsautorität. Die Route `claude-opus-5.6-cloud-high` ist `session_bound`: Sie macht die Cloud-Oberfläche im Katalog sichtbar, ist kein Zulassungsbeleg und wird vom Router nie ausgewählt oder gestartet.

### Claude Code: passive Statusline-Beobachtung (Regie-Pilot)

Claude Code liefert seiner optionalen Statusline nach einer echten API-Antwort die Felder `rate_limits.five_hour.used_percentage`, `rate_limits.seven_day.used_percentage` und die jeweiligen `resets_at`-Zeitpunkte. Sie können fehlen oder nach Ablauf entfernt werden. Die [Statusline-Dokumentation](https://code.claude.com/docs/en/statusline#when-the-status-line-updates) nennt außerdem UI-Ereignisse, Konfigurationswechsel und Ablauf eines Limitfensters als Render-Trigger. Ein Render ist daher keine neue Provider-Beobachtung.

Der vorhandene Probe-Scheduler besitzt dafür den **optional konfigurierbaren** lokalen Statusline-Einstieg `python3 ~/.local/libexec/grabowski/coding_agent_probe_scheduler.py --capture-claude-statusline`. Er liest ausschließlich das vom Claude-Code-Client über stdin bereitgestellte JSON, ohne Modell-/Netzwerkaufruf. Er projiziert Modell-ID, Session-Hash und gültige Zeitfenster; Rohtext, Transcriptpfad und Zugangsdaten gelangen nicht in das Receipt. Die private Datei `claude-statusline-advisory.json` liegt neben dem vorhandenen Router-State; es gibt keinen zweiten Dienst oder Timer. Das optionale `statusLine.command` ist erst nach Prüfung der tatsächlichen lokalen Installation und bestehender Nutzerkonfiguration zu setzen; kein `refreshInterval` erforderlich.

Ein wiederholter Render desselben Modells und derselben Rate-Limit-Werte verlängert den Anzeigezeitpunkt nicht, auch dann nicht, wenn ein anderer lokaler Session-Hash erscheint. Veraltete, fehlende, abgelaufene oder ungültige Fenster bleiben unbekannt. Die erste Sichtung ist **kein** Provider-Antwortzeitpunkt. Der Scheduler übernimmt ausschließlich die begrenzte Anzeige als `quota_observations.claude-pro`, nicht in `set-quota`. Der Router kann sie als `statusline_advisory` anzeigen, ohne `quota_status`, `remaining_ratio`, `verified_at`, Reservegrenze, Kontobindung oder Ausführungsberechtigung zu ändern.

Die passive Anzeige belegt weder die exakte Cloud-Sitzung noch die konkrete Modellberechtigung oder die Sicherheit gegen bezahlten Fallback. Für einen positiven Dispatch-Beleg braucht es weiterhin eine echte, frische Rate-Limit-Beobachtung aus einer bereits autorisierten Ausführung, belastbare Konto-/Modell-/Surface-Bindung und eine konservative Entscheidung über alle relevanten Fenster. Der native Metadaten-Initialize-Pfad liefert in der installierten CLI-Generation nur Picker-/Konto-/Session-Metadaten und keine Rate-Limit-Felder; es ist keine Modellausführung als Ersatzprobe zulässig. Diese Beobachtung liefert das Rate-Limit-Ereignis aus dem vorigen Abschnitt. Regie trennt nachweisbare Zustellung, Empfang, Zulassung und eigentliche Ausführung.

## Kosten- und Sicherheitsgrenzen

- keine Modellinvokation
- keine API-Key-Nutzung
- keine Autorisierung gekaufter Credits
- kein PAYG- oder Overage-Fallback
- kein automatisches Umschalten auf kostenpflichtige Routen
- keine Aussage über Quote nach dem Beobachtungszeitpunkt
- keine Provider-Authentizitätsbehauptung über die ownergebundene lokale Receipt-Ablage hinaus

Ein beobachteter Restwert unterhalb der statischen `reserve_floor` (für `claude-pro` null) sperrt nichtkritische externe Nutzung über die bestehende Routerlogik. Kritische Ausnahmen behalten ihre bisherigen, separat geprüften Regeln.

## Betriebsfolge

`grabowski-coding-agent-probe.timer` führt weiterhin ausschließlich metadata-only Arbeit aus. Nach der Zugangssonde wird die lokale Quotenbeobachtung ausgewertet. Fehlt frische Evidenz, bleibt ein vorhandener Poolstand unverändert und das Receipt meldet `quota_state_updated=false`. Ist dessen gebundene `reset_at`-Zeit jedoch bereits abgelaufen, setzt der Scheduler den Pool über `set-quota` auf `unknown` zurück und entfernt den alten Restwert. Dadurch entsteht weder eine Verfügbarkeitsbehauptung noch eine dauerhafte Scheinsperre durch eine abgelaufene `remaining_ratio=0`.

### Dedicated Claude setup-token account cost admission

The native headless OAuth status on CLI 2.x can omit the account and plan.
The ordinary provider-proven `claude.ai` route is unchanged. For RO plan-mode
review only, the canonical owner-private dedicated settings generation may
be explicitly tied to the existing catalog credits-off account by a separate
owner-private 0600 non-secret `owner-cost-attestation.json` in the same private
directory. Its schema, exact binding, known account hash, plan, credits-off,
owner Chronik decision and finite expiry are checked. At provisioning verify
the exact decision in the intact knowledge ledger once. Store its event ID
as owner_evidence_ref and its canonical record SHA-256 as owner_evidence_sha256.
The matching retained local Chronik source must identify the confirmed generation
and timestamp. Missing or changed evidence blocks the route without a ledger
scan or an additional provider call. Rotation,
missing evidence, changed account, alternate provider, paid-overage warnings,
known exhaustion or ordinary task/cloud-message routes fail closed. Native
provider status must show firstParty OAuth; owner confirmation does not invent
a provider account ID or plan. The actual launch seals the selected private
settings in a transient in-memory descriptor tied to the exact metadata
generation (no token or digest in argv or persistent new credential storage).
The existing catalog probe provides the firstParty observation; exact local
identity is rechecked without an additional provider status/billing request at
each review. Known provider denials and local potential project overrides remain
fail-closed. The dedicated owner binding retains the inode, size and nanosecond mtime
and ctime across device renumbering. Each sealed launch also verifies the
device number. With dedicated settings present, ordinary local Claude
write routes remain unavailable. The legacy external candidate runner
cannot use this approval and refuses Claude before executable discovery.
Provider settings are the primary billing limit; if billing changes,
revoke the owner attestation before further use.
