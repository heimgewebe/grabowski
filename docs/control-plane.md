# Grabowski Control Plane v1

## Zweck

Diese Stufe ergänzt den bestehenden MCP-Vertrag, ohne einen neuen Connector-Snapshot vorauszusetzen. Die vorhandene Fähigkeit `terminal_execute` ruft dafür typisierte lokale CLIs auf.


### Durable local Chronik outbox release transactions

The existing owner-delegated Chronik Runbook #321 scope has a bounded native
operation `native-chronik-outbox-release`. Its exact input is the expected
active commit, target protected-main commit, compatible tested revision,
existing native compatibility task ID and its lifecycle receipt digest. The
existing revocable grant is read from the authoritative Bureau TaskSpec.
There is no new approval store, task registry or receipt store.
Never replay a historical rollout to manufacture evidence.

The parameterless `native-chronik-outbox-converge` operation chains the two
steps below automatically (issue #2124); the heim-pc timer
`grabowski-chronik-release-converge` calls it periodically through the primary
transport roundtrip. One tick: protected main equal to the active release ends
with `no-change`; held Chronik leases, a dirty source checkout or not yet
successful required checks end with `deferred` and a `reason_code`; otherwise
it fetches protected main (and, for a squash merge, the reviewed PR head)
into remote-tracking refs of the source checkout if absent, after the
repository-scoped mutation gate (a blockade defers with `repository_blocked`),
then finds or starts the native compatibility task
(`compatibility-dispatched`/`compatibility-pending`) and, after a captured
passed receipt, calls the existing release `run()` (`release-dispatched` or
`existing-task`). A failed compatibility or release task is never retried
until main changes (`compatibility-failed`, `release-failed`,
`release-blocked`); each such failure enqueues one deduplicated ntfy alert
through the existing alert outbox. A compatibility proof made by an older
Grabowski worker is re-tested once with the current worker. A cancelled
compatibility or release task stays a stop for that exact identity
(`compatibility_cancelled`, `release_cancelled`) until main changes.

For a genuinely necessary new release, use the fixed immutable worker's
`--compatibility <revision> <export-sha256> <interpreter-build-sha256>`
entrypoint through the existing persistent task API. The installed module's
`compatibility_argv`, `compatibility_identity`, `archive` and `interpreter`
helpers derive the exact native argv and operation identity from the reviewed
source and current immutable interpreter build. Use `resume_policy=never`.
This worker executes the real capture/import/get/compact CLI sequence only in
an isolated temporary data root. A successful native terminal receipt must
contain the actual invocation and bounded observed test result, not a task
label or an arbitrary digest. A docs-only successor may reuse that proof
only if the complete runtime export inventory remains byte/mode-identical.
This isolated regression is never production acceptance.

Use `grabowski_operation_plan` and `grabowski_operation_run` with that exact
input. Only the authenticated primary operator may launch the mutating
worker. Native TaskStore launch admission persists the exact non-secret
preimage and a server-owned admission marker before dispatch, owns the seven
release/repository/unit leases, and binds a stable operation identity to the
old/new commit pair. The worker revalidates the actual systemd-user task,
admission, grant, leases and preimage; generic task argv cannot synthesize
the admission. A changed evidence reference cannot authorize a duplicate.
TaskStore lookup and the native mutation lock are admitted before access.
An operation identity without the server-owned launch marker is a
reconciliation conflict, never a reusable task or launch authority.
The seven leases use the existing `service:user-systemd:<unit>` namespace
so the typed unit mutations and uncertainty fences exclude overlap.

All supported current writers must hold the existing writer/compaction flock
and the native release leases. The worker stages under its task-specific
temporary path and publishes a complete verified directory using Linux
renameat2 NOREPLACE. The link transition uses EXCHANGE under that fence,
retains and checks the displaced inode, and never discards an unexpected
foreign entry. A noncooperating same-UID actor is outside the fence's guarantee:
foreign observations require reconciliation, not a blind retry. Only
confirmed task-owned timer stop generations may be restored. After durable
intent capture, exact timer generation, unit identity, leases and pending
jobs are checked again. The native blocking systemd anchor-job identity and
the changed monotonic generation must match that dispatch; a successful
no-op stop does not establish ownership. Pending jobs and consumer
quiescence are verified at the transition edge. The first possible
timer start ends automatic release rollback; thereafter reconcile the actual
consumer/ledger state without repeating an uncertain timer effect.

The worker confirms critical before-effect observations are present and
fsynced in the existing private managed stdout file. At terminalization
TaskStore retains bounded actual non-secret phase observations and their
source digest inside its existing terminal projection and lifecycle receipt,
before normal stdout cleanup can remove the file. Partial or absent output
remains explicitly partial or unavailable. Read the original task ID and
its existing lifecycle receipt; inspect actual current, owned staging/link
identities and timer generations against the captured intents. Cleanup or
compensation of an interrupted effect requires fresh native admission and
exact readback of that original task; never retry the original switch or
delete an unbound artifact. This is native operational evidence, not
tamper-proof attestation against arbitrary same-UID actors.

Only the authorized release directory, current link and temporarily coordinated
timer states may change. The prior release, interpreter, unit files and
ledger are retained. Final production acceptance still requires an actual
normal capture/import/get and independently authenticated Bureau evidence.
A completed task, isolated test or no-change result does not establish that
acceptance.


## Fleet

Die Registry liegt unter `~/.config/grabowski/fleet.json`; das versionierte Beispiel ist `config/fleet.example.json`.

```bash
/home/alex/.local/share/grabowski-mcp/.venv/bin/python tools/grabowski_fleet_cli.py list
/home/alex/.local/share/grabowski-mcp/.venv/bin/python tools/grabowski_fleet_cli.py run heimserver hostname
```

Hosts sind ausschließlich registrierte lokale oder SSH-Ziele. SSH verwendet `BatchMode=yes`, deaktiviert Forwardings, begrenzt den Verbindungsaufbau und erzeugt den Remote-Befehl aus einer argv-Liste mit POSIX-Quoting. Pro Host gilt eine `command_allowlist`: bestehende String-Einträge erlauben ein Executable; ein JSON-Array erlaubt ausschließlich den vollständigen argv-Vektor mit absolutem POSIX-Executable-Pfad. Für Programme mit schreibenden oder ausführenden Modi (z. B. pidstat) auf Produktionshosts nur die benötigten konkreten Diagnosevektoren eintragen, nicht das gesamte Executable. Der Capability-Locator beschreibt Befehle, ist aber keine Ausführungsautorität. `*` bleibt die explizite Power-Policy und ist für Produktionshosts weiterhin verboten. Registry-Änderungen mit argv-Arrays erst nach kompatibler Runtime-Aktivierung anwenden; vor Rollback auf eine ältere Runtime die vorherige Registry-Spezifikation über den vorhandenen CAS-Mutator wiederherstellen.

Normale persistente Tasks leiten stdout und stderr nicht in das gemeinsame User-Journal. Neue lokale `systemd-user`-Tasks legen ihre privaten Versuchsausgaben nicht mehr als viele `.grabowski-task-output-*`-Einträge direkt unter `$HOME` ab, sondern unter dem kanonischen `0700`-Root `$HOME/.local/state/grabowski/task-output`. Das erste verwaltete Versuchsniveau wird vor der Wirkung im bereits vorhandenen `launcher_json` als `task_output_managed_from_attempt` gebunden; dafür ist keine TaskStore-Schemaänderung nötig. Historische lokale Versuche ohne Binding bleiben am Legacy-Root `$HOME` les- und cleanupfähig. Wird ein solcher lokaler Task später fortgesetzt, bindet Grabowski vor dem neuen Start genau den nächsten Versuch als Cutover: ältere Versuche bleiben Legacy, der neue und alle folgenden verwenden den Managed-Root. Bei jedem Resume wird der aktuelle Fleet-Transport erneut aufgelöst. Ein Task mit bereits gebundenem lokalem Managed-Output darf nicht still auf SSH wechseln; dieser Übergang wird vor Lease-Erneuerung und Start fail-closed abgelehnt, bis der Host wieder lokal ist oder ein neuer Task mit passendem Remote-Vertrag angelegt wird. SSH-Tasks behalten vorerst den Legacy-HOME-Vertrag, damit Hosts ohne lokal etablierten Grabowski-State-Root nicht regressieren; Root-Broker-Tasks behalten ihren getrennten Root-Journalvertrag.

Ein argv-only Capture-Prozess startet das unveränderte Nutzkommando und erzeugt pro verwaltetem Versuch ein privates `0700`-Verzeichnis sowie zwei create-only, `O_NOFOLLOW`-geöffnete `0600`-Dateien. Vor dem ersten lokalen Managed-Start wird der gemeinsame Output-Root ausschließlich unter dem bereits eigentümerkontrollierten Grabowski-State-Parent angelegt und descriptorgebunden auf Eigentümer, Modus, Link- und Inodeidentität geprüft. Jeder Stream ist auf 8 MiB begrenzt; bei Überschreitung bleiben ein großer Anfangsbereich, die letzten 64 KiB und ein expliziter Kürzungsmarker erhalten. `grabowski_task_logs` liest beide Streams begrenzt und redigiert. Parent, Taskverzeichnis und Dateien werden descriptorgebunden vor und nach dem Zugriff revalidiert. User-Tasks ohne vorhandenes privates Outputverzeichnis — historische Tasks sowie Starts, die vor dessen Erzeugung scheitern — fallen lesend auf das Journal zurück. Der Vertrag beweist weder Authentizität gegenüber anderen Prozessen derselben UID noch vollständige Ausgabe jenseits des Streamlimits.

SSH-Hosts müssen `/usr/bin/python3` mit `O_NOFOLLOW` bereitstellen. Reader und Cleanup laufen jedoch nicht über die generische Fleet-Executable-Allowlist: Grabowski akzeptiert ausschließlich die fest eingebetteten, SHA-256-gebundenen Python-Programme sowie kanonische Task-ID-, Versuch-, Stream-, Pfad-, Hash-, Byte- und Zeilenargumente. Dadurch bleibt eine enge Produktions-Allowlist wie auf `commonserver` unverändert; beliebige Python-argv bleiben über `grabowski_fleet_run` verboten. Jede Code- oder Argumentdrift wird vor SSH-Ausführung abgelehnt.

Private Taskausgaben werden lifecyclegebunden bereinigt. Die Taskarchivierung und der verifizierte Projection Switch bleiben Voraussetzung. Unabhängig von einer möglicherweise kleineren Archivschwelle gilt für Outputdateien mindestens 24 Stunden Aufbewahrung. Vor Ablauf liefert der Cleanup nur `deferred` und erzeugt weder Lease noch Intent. Danach bindet ein create-only Intent Taskversuch, Lifecycle-Receipt, Archivsegment, stabile per-Task-Projektionsevidenz (`record_sha256`, `segment_id`, `switch_sha256`), Retentionsgrenze sowie SHA-256 und Größe beider Streams. Ohne Intent wird jeder Vorschlag mindestens auf die feste 24-Stunden-Untergrenze angehoben. Ein gültiges per-Versuch-Intent bleibt bei später strengeren Aufrufsvorschlägen kanonisch, muss aber diese feste Untergrenze einhalten. Der global veränderliche Gesamt-Projection-Digest gehört bewusst nicht zum Intent; er bleibt nur Integritätsevidenz des stabilen Task-ID-Cursors. Aktuelle Projection-Mitgliedschaft und per-Task-Bindung werden vor dem Effekt separat revalidiert. Eine exakte per-Taskversuch-Lease mit eindeutigem Owner je Aufruf serialisiert die Löschung. Bis zu drei Resume-Versuche werden je Traversierung bearbeitet; deferred Versuche werden fair nach Cursor-Wrap erneut besucht. Jeder idempotente Closeout-Replay stößt den begrenzten Cleanup erneut an, damit eine unterbrochene oder zunächst zu frühe Bereinigung schließlich konvergiert. Der Löschadapter benennt das Verzeichnis atomar in einen tokengebundenen Staging-Pfad um, entfernt ausschließlich die beiden gebundenen Streams und kann nach einem Abbruch aus diesem Staging-Pfad fortsetzen. Erst der belegte `absent`-Post-State erzeugt ein create-only Completion-Receipt. Ist der Effekt nach einem persistenten Intent bereits vollständig verschwunden, aber das Completion-Receipt fehlt, wird ausschließlich der beobachtete Post-State als `mutation_state=reconciled_absent` abgeschlossen; der verursachende Same-UID-Prozess und ein vollständig durchgelaufener Cleanup werden nicht behauptet. Hash-, Inode-, Modus-, Link-, Pfad- oder Inhaltsdrift bleibt fail-closed erhalten. Cleanup und Readback leiten den gültigen Root pro Versuch aus dem persistenten Cutover-Binding ab: lokale Vor-Cutover-Versuche bleiben am Legacy-HOME, lokale Cutover- und Folgeversuche am Managed-State-Root. SSH-Reads und -Cleanups setzen weiterhin denselben absoluten Operator-HOME-Pfad auf Control Plane und Zielhost voraus; abweichende Remote-Homes brauchen einen separat gebundenen Output-Root-Vertrag.

Der globale Task-Refresh verarbeitet zusätzlich höchstens zehn bereits archivierte Taskbindungen pro Lauf. Der Taskstore- und Statusanteil endet vollständig unter dem globalen Task-Mutationslock; erst nach dessen Freigabe laufen lokale oder entfernte Output-Inspektionen und Löschungen. Eine eigene kurzlebige `component:grabowski-task-output-cleanup-reconcile`-Lease serialisiert Cursor und Cleanup-Läufe, während die per-Taskversuch-Lease den einzelnen Effekt schützt. Ein stabiler Task-ID-Cursor verteilt die Arbeit über alle Archivtasks und behält seine Position auch bei additiver Projection-Drift; jede ausgewählte Bindung wird separat gegen die aktuelle Projection revalidiert. Fehler werden pro Task isoliert und als `degraded` sichtbar, ohne Taskstarts, Statusmutationen oder die normale Taskzustandsaktualisierung zu blockieren.

## Operationsrezepte

Die Registry liegt unter `~/.config/grabowski/operations.json`; das Beispiel ist `config/operations.example.json`.

Ein Rezept besteht aus geordneten Phasen:

1. `preflight`
2. `action`
3. `postflight`
4. `rollback`

Parameter dürfen nur als vollständige Tokens `${name}` eingesetzt werden. Teilinterpolation und Shell-Templates sind verboten. Scheitert eine verpflichtende Action oder ein Postflight, laufen Rollback-Schritte in umgekehrter Reihenfolge. Ergebnisse und Parameter-Hash werden auditiert.

## Temporäre Git-Checkouts

Verlinkte Worktrees werden über `grabowski_checkout_inventory`,
`grabowski_checkout_retain`, `grabowski_checkout_archive` und
`grabowski_checkout_cleanup` verwaltet. Cleanup ist Dry-Run-first: Apply
benötigt Plan-ID und Plan-Hash eines frischen Dry-Runs. Archivierung erzeugt
dauerhafte Recovery-Refs unter `refs/grabowski/checkouts/...`; Branches werden
nicht gelöscht und es wird keine forcierte Dateisystemlöschung verwendet.

Details: [`docs/checkout-lifecycle.md`](checkout-lifecycle.md).

## Privilegierter Broker

`config/privileged-actions.example.json` definiert root-eigene argv-Verträge, den im Trusted-Owner-Modell aktivierten allgemeinen `operator_power_argv`-Rootpfad, den festen Root-Task-systemd-Modus sowie die typisierten Blockade- und Operator-Systemdienst-Verträge. Der allgemeine Rootpfad ist an die kanonische Operatorprozess-Identität gebunden; eng katalogisierte Recovery-, Blockade-, Root-Task-, Process-Observer-, Bootstrap- und Operator-Service-Control-Aktionen behalten daneben ihre spezialisierten Verträge. Der Broker besteht aus:

- `src/grabowski_privileged_broker.py`: Referenz-, TTL-, Template-, Power-argv- und Replay-Prüfung,
- `tools/grabowski_privileged_broker.py`: root-seitiger Handler ohne implizite Shell,
- `tools/grabowski_privileged_request.py`: begrenzter Unix-Socket-Client,
- `systemd/grabowski-privileged-broker.socket` und `@.service`: gruppenbegrenzte Socket-Aktivierung.

Der Handler akzeptiert nur kurzlebige, hashgebundene Referenzen. Template-Aktionen ersetzen ausschließlich das vollständige Token `{target}`. Power-Aktionen verwenden `mode=argv-json`: `target` ist ein JSON-Objekt mit `argv` und `cwd`. Der Broker verlangt absolute Executables, prüft `cwd_pattern`, `max_argv`, `allow_shell` und markiert jede Request-ID vor der Ausführung als verbraucht. Auditdaten enthalten Ziel-, cwd- und argv-Hashes, nicht Begründung oder Secretwerte. Strukturierte Broker-Ablehnungen und Zielbefehlsfehler werden dem Socket-Client gemeldet; der Broker-Prozess beendet solche behandelten Request-Ergebnisse mit Exit 0, damit keine failed systemd-Instanzen entstehen. Unerwartete interne Brokerfehler bleiben Host-Service-Fehler.

Persistente lokale Power-Worker-Tasks verwenden `operator_root_task_systemd_unit` mit `mode=root-task-systemd`. Der unprivilegierte Taskdatensatz speichert `execution_backend`, `systemd_scope` und `authoritative_unit`; normale Tasks bleiben `systemd-user` im User-Scope. Root-Tasks starten nur den kurzen Übergabebefehl `systemd-run --system` über den Broker, danach besitzt die root-eigene Unit den Nutzprozess. Status, Logs, Cancel und Resume verwenden ausschließlich den gespeicherten Backend-/Scope-Vertrag; wenn Root-Wahrheit nicht beobachtbar ist, bleibt der Task `outcome_unknown` oder die Operation blockiert und fällt nicht auf `systemctl --user` zurück. Schema-1/2-Datenbanken werden unter `BEGIN IMMEDIATE` atomar auf Schema 3 migriert; bereits etablierte Schema-3-Datenbanken führen weder Backfill-Updates noch eine Versionsschreibung bei jedem Lesezugriff aus.

`outcome_unknown` ist absichtlich nicht terminal. Es erzeugt kein Abschluss-Receipt und gibt keine Ressource frei. Laufende und unbekannte Tasks erneuern ihre Leases bei Status- und Reconcile-Beobachtungen; unbekannte Zustände erhalten höchstens die globale siebentägige Lease-Grenze. Root-Laufzeiten müssen 300 Sekunden darunter bleiben, damit Lease- und Stop-Grace auch am Laufzeitmaximum erhalten bleiben. Nach Ablauf darf nur neu gebunden werden, wenn die Ressource weiterhin frei ist. Es gibt keinen zeitgesteuerten `abandoned`-Übergang, weil Zeitablauf allein nicht beweist, dass eine root-eigene Unit beendet ist.

Die Broker-Zeitgrenze ist operationsabhängig: `show` höchstens 15 Sekunden, `journal` höchstens 30 Sekunden, `start` und `stop` höchstens 60 Sekunden. Damit endet der Root-Broker vor dem jeweils größeren Client-Deadline. Root-Units begrenzen Journalausgaben zusätzlich mit `LogRateLimitIntervalSec=30s` und `LogRateLimitBurst=1000`. `TimeoutStopSec=10s`, `NoNewPrivileges=no`, `ProtectSystem=off` und `ProtectHome=no` sind keine allgemeine Sandbox-Konfiguration, sondern der bewusst enge Vertrag für die aktuell allein katalogisierten `sleep-heim*`-Übergabeskripte. Vor einer Erweiterung des Katalogs müssen Argumentsemantik, Stop-Grace und Systemd-Härtung pro Befehl neu festgelegt werden. Prefix-Matching allein validiert keine nachfolgenden Argumente.

`grabowski_privileged_broker_status` prüft Binary, root-eigene Konfiguration, Socket und Client. Der kanonische `grabowski-operator.service` ist ein root-gemanagter Systemdienst unter `/etc/systemd/system`, dessen Payload weiterhin als `User=alex` läuft. `grabowski_power_run` ist der maximale Operatorpfad: Es erzeugt eine kurzlebige `operator_power_argv`-Referenz, verlangt den normalen Operator-Mutationsvertrag und Broker-Bereitschaft und sendet die Referenz direkt vom Operatorprozess an den Rootbroker. Für diese Aktion gibt es bewusst kein Recovery-Gate und keinen Befehls-Allowlist; `allow_shell=true` macht auch die direkte Shell-Form verfügbar. Der Rootbroker akzeptiert `operator_power_argv` und den Blockade-Lifecycle nur, wenn Kernel-`SO_PEERCRED` exakt auf die root-systemd-`MainPID` des kanonischen Operators zeigt; User-D-Bus, user-owned cgroups und Kindprozesse sind keine Autorität. Der normale Deploymentpfad steuert ausschließlich diesen einen Systemdienst über das feste Template `operator_system_service_control`; es besitzt keine freie argv- oder Marker-Autorität. Die Hostinstallation ist bewusst kein unprivilegierter Selbstumbau: Dateien müssen root-eigen unter `/usr/local` und `/etc` installiert und der Rootbroker-Socket aktiviert sein. Bis dahin bleibt der Pfad fail-closed.

Ein unmittelbares `systemctl reboot` über den synchronen MCP-/Broker-Aufruf kann die Verbindung vor der Quittung zerstören: Am 17.11.2026 wurden nach dem Wiederanlauf zwei unterschiedliche Broker-Request-IDs für identische Reboot-Argumente ausgeführt. Deshalb wird ausschließlich die bekannte NixOS-Form `/run/current-system/sw/bin/systemctl reboot` (optional `--no-wall`) vor der Übergabe an den Rootbroker zu `systemctl --when=+30s reboot` umgeschrieben. Systemd nimmt die Terminierung an und antwortet, bevor der Rechner herunterfährt. Das Ergebnis `reboot_scheduled=true` beweist nur die angenommene Planung, **nicht** den neuen Boot; die Boot-Identität muss separat geprüft werden. Bereits terminierte und alle anderen Root-Befehle bleiben unverändert, ohne zusätzliche Sperren oder Dienste.

Für stale systemd-Fehlzustände gibt es weiterhin das enge Template `reset_failed_systemd_unit`. Es ist jedoch kein Ersatz für den allgemeinen Rootpfad. Im Trusted-Owner-Vertrag ist `operator_power_argv` aktiviert, auf `policy_intent=trusted-owner-root-autonomy` gesetzt und ohne `allowed_argv_prefixes` oder root-seitiges Recovery-Gate konfiguriert. Damit besitzt der exakt identifizierte kanonische Operator beliebige Root-Ausführung über absolute argv, während andere Same-UID-Prozesse diese Autorität nicht erben. Recovery-gebundene Spezialaktionen wie persistente katalogisierte Root-Tasks behalten ihre eigenen Gates; ihre Einschränkungen begrenzen nicht `grabowski_power_run`.

## Secrets

`grabowski_secret_use` ist der Standardpfad. `grabowski_secret_reveal` ist Break-Glass und verlangt zusätzlich zur Hash-Vorbedingung:

- eine nichtleere Begründung,
- die explizite Bestätigung, dass der Inhalt in den Chatkontext gelangt.

Nur der Hash der Begründung wird auditiert.

## Typisierte Lesespur

Die Runtime registriert eine eigene Read-Surface fuer schmale Kontext-, Git-, GitHub- und User-Service-Abfragen. Die Werkzeuge besitzen feste Argumentformen, begrenzte Ausgaben und wahrheitsgemaesse MCP-Annotationen. GitHub-Lesen bleibt wegen des externen Zugriffs `openWorldHint=true`; lokal geschlossene Diagnostik bleibt `false`. Generische Terminal-, Git-, GitHub- und Service-Werkzeuge werden nicht entfernt, sind aber nur Fallback. Die Projektionen `core`, `operator` und `full` stammen aus demselben Runtime-Vertrag und Katalog. Details stehen in `docs/typed-read-surface.md`.

## Live-Werkzeugvertrag und Self-Deploy

`grabowski_status` veröffentlicht zusätzlich erwartete und registrierte Werkzeuganzahl, Hashes beider Namensmengen sowie begrenzte Driftlisten. Der Client-Snapshot bleibt von der Runtime aus unbeobachtbar; weichen Anzahl oder Hash des Clients ab, ist ein Connector-Refresh erforderlich.

`grabowski_runtime_deploy_schedule` ist der enge Selbstaktualisierungspfad. Er bindet die Zielrevision an den sauberen kanonischen `main`-Checkout und startet einen verzögerten dauerhaften Job. Dadurch überlebt der Deploymentprozess den Neustart der Dienste, die den ursprünglichen MCP-Request transportieren.

## Connector-Probe

`tools/connector_probe.py` startet die installierte Runtime über MCP-stdio, liest deren vollständiges `tools/list` und vergleicht drei Ebenen:

1. Werkzeugnamen des versionierten Runtime-Vertrags gegen die laufende Runtime,
2. Werkzeugnamen des Clients gegen die laufende Runtime,
3. normalisierte `inputSchema`-Fingerprints sicherheitskritischer Sentinel-Werkzeuge.

Das beobachtete Client-Artefakt verwendet `schema_version: 1` und eine `tools`-Liste. Ein Element ist entweder nur ein Werkzeugname oder ein Objekt mit `name` und `inputSchema`. Für alle Sentinel-Werkzeuge muss das Schema enthalten sein; eine reine Namensliste gilt daher bewusst nicht als vollständiger Beleg.

Aktueller Sentinel ist `grabowski_secret_reveal`, weil ein veralteter Connector dessen neue Break-Glass-Parameter unsichtbar machen kann, obwohl weiterhin 34 von 34 Werkzeugnamen übereinstimmen. Beschreibungen und JSON-Schema-Titel werden aus dem Fingerprint entfernt; operative Felder, Required-Listen, Typen und Defaults bleiben bindend.

Die Runtime kann den eingefrorenen Client-Snapshot nicht selbst auslesen. Die Probe benötigt deshalb ein aus dem Clientvertrag erzeugtes Beobachtungsartefakt. Sie diagnostiziert Drift deterministisch, aktualisiert den Connector aber nicht selbst.
