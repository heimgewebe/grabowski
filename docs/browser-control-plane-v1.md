# Browser Control Plane v1

## Feldvertrag vor einer Eingabe prüfen

`diagnose_fill` ist eine Leseaktion im semantischen Gateway. Für das zuvor
beobachtete Feld genau denselben Filter, Snapshot und Element-Handle wie
für `fill_text` sowie den beabsichtigten `text_value` verwenden. Der Kandidat
wird nur zur Vertragsprüfung verwendet. Kein visueller Ersatztreffer,
keine Eingabe, keine Fokus-, Auswahl- oder Scrollaktion und kein Blur.

`target_detail.reason` unterscheidet Elementtyp, Bindung, Editierbarkeit,
Dezimalformat, Einheit und Länge. Die übrigen Kategorien beschreiben
Widget-Struktur, aktive Auswahl und Maskenhinweise. Eine interne Ausnahme
(`bind_exception`) bleibt von einem fehlenden Ergebnis (`missing_result`)
getrennt. Ausnahmetexte, DOM-IDs, Namen und Feldinhalte gehören nicht in
die Diagnose. `eligible` besagt nur, dass die Vorprüfung bestanden ist.
Weder Fokusübernahme noch Anwendungsannahme oder Persistenz sind bewiesen.
Ein neuer Versuch erfordert eine neue Zustandsprüfung.

## Typgebundene Texteingabe

`fill_text` verwendet im persönlichen und verwalteten Tab dasselbe CDP-Ziel.
Es akzeptiert einen beobachteten Handle für ein editierbares natives Textfeld,
ein Zahlenfeld oder den editierbaren Input einer Combobox. Der Browser
bestimmt den effektiven Eingabetyp. Die Rolle allein erteilt keine Freigabe.
Die Optionsauswahl bleibt eine eigene fachliche Handlung. Für Datum, Zeit,
Auswahl und Schalter gelten weiterhin die Verträge von `set_native_value`
und `verify_native_value`.

Vor dem Schreiben prüft der Worker den Feldinhalt in einer isolierten Welt.
`already_equal` bedeutet, dass er weder fokussiert noch geschrieben hat.
Text wird direkt eingefügt. Dezimalmasken mit inputmode=decimal oder
sichtbarer Währungs-/Prozentangabe erhalten einzelne Tastenereignisse.
Der Worker prüft zwischen den Zeichen Fokus und Feldbindung. Numerische
Eingaben werden nach Blur mit einer kurzen Validierungsfrist und einem
zweiten Readback geprüft. Ziffernfolgen bleiben exakt. Keine Gruppierung
angeben. Bei Masken sind drei Nachkommastellen mehrdeutig. Die Einheit
muss erhalten bleiben. Prozentwerte sind Prozentpunkte.

`field_invalid` meldet eine beobachtete Validierungsablehnung,
`field_unchanged` denselben Feldinhalt nach dem Versuch. Beides schließt
weitere Anwendungswirkungen nicht aus. Bei Austausch des Elements,
Fokusverlust während der Eingabe oder unklarem Ergebnis keine Wiederholung.
Neu beobachten und die Zeile fachlich zuordnen. Ein Feld-Readback beweist
weder eine spätere Servervalidierung noch Persistenz nach dem Wiederöffnen.

## Isolierten Chrome starten

Für einen frischen, temporären Browser `grabowski_browser_worker_start`
ohne `executable`, `port` und Profilargumente aufrufen (zum Beispiel mit
`args=["--headless=new"]` und einer begrenzten Laufzeit). Grabowski
verwendet ausschließlich den eindeutig konfigurierten kanonischen Chrome
und wählt einen Loopback-Port mit der bestehenden Lease-Prüfung. Das
temporäre Profil wird nicht mit einer persönlichen Sitzung geteilt und
nicht wiederverwendet. `grabowski_browser_worker_stop` beendet den Worker
und bereinigt sein temporäres Profil.

Mit `operator_profile` bleibt der vorhandene benannte Profilbetrieb
unverändert. Explizite Programmpfade und Ports sind nur gemeinsam
zulässig; ein unbekannter oder nicht zugelassener Launcher wird weiterhin
abgewiesen. Rohe persistente Profile und die explizite BiDi-Option
benötigen weiterhin beide Angaben. Persönliche Anbindungen verwenden
unverändert den gesonderten, vom Eigentümer freigegebenen Pfad.

## Playwright im verwalteten Chrome

Der semantische Worker verwendet Playwright Core 1.64.1 für den Transport,
die Tab-Bindung und die Maus- und Tastaturbedienung im verwalteten Chrome.
Die Verbindung verwendet `noDefaults`. Die CDP-Sitzung muss genau zum zuvor
beobachteten einzigen Tab gehören. Bei einem Wechsel oder einer fehlenden
Abhängigkeit bricht der Worker ab. Es gibt keinen zweiten Klickversuch.
Bei Buttons und Baumknoten kann die Beobachtung das boolesche Feld
`expanded` enthalten. Ein fehlendes Feld lässt den Zustand offen.

Auf dem Heim-PC wird das unveränderliche Nix-Paket vor dem Rollout bezogen.
Der feste Pfad verhindert das Nachladen aus dem Arbeitsverzeichnis. Für
eine Wiederherstellung aus dem Nix-Cache unter dem Benutzer des Operators
genügt der folgende Befehl.

```sh
nix-store --realise /nix/store/b9w6cwvhknb3gr2zpx3k7sgri2s4mwxh-playwright-core-1.64.1 \
  --add-root "$HOME/.local/share/heimgewebe/playwright/grabowski-core-1.64.1" --indirect
```

Der echte Browser-Test läuft mit `GRABOWSKI_REAL_BROWSER_TEST=1` und dem
verwalteten Chrome im Suchpfad. Erst nach Rückkehr zum vorherigen Release
und Beendigung abhängiger Worker darf dieser eigene GC-Root entfernt werden.
Der persönliche Chrome behält die einzelne, vom Eigentümer freigegebene
Tab-Verbindung, da ein browserweiter Anschluss weitere Tabs betreffen kann.
Der separate geschützte Anmeldedialog bleibt unverändert.

## Gezielte Beobachtung und Bedienung

Bei `grabowski_browser_worker_semantic` bindet `expected_origin` die Auswahl
an den geöffneten Tab. Für ein benanntes Ziel dienen `role` und der exakte
Name in `name_contains`. Für ein unbeschriftetes Ziel liefert
`{"role":"visual","expected_origin":"https://example.org","x":"320","y":"200"}`
den Treffer in CSS-Pixeln relativ zum sichtbaren Fenster. Die Koordinaten
sind Dezimalstrings. Ein verdecktes oder ersetztes Ziel neu beobachten.

1. Mit `observe` Snapshot und Element ermitteln.
2. Mit `act` denselben Filter und beide IDs verwenden. `inspect_view` liefert
   in `target_detail` den JPEG-Ausschnitt als Base64 sowie Lage und Größe
   in CSS-Pixeln. Der Ausschnitt ist höchstens 640 × 400 Pixel groß.
   Grabowski gleicht die Geräteskalierung aus. Ein Bildpixel entspricht
   einem CSS-Pixel. Für einen Punkt im Bild die Pixelposition als `x` und
   `y` zusammen mit `left` und `top` aus dem Ergebnis als Dezimalstrings
   angeben. Ohne diese beiden Angaben gilt weiterhin der Fensterursprung.
   Für jeden neuen Punkt erneut beobachten und die neuen IDs verwenden.
   Bei erkannten, potenziell sichtbaren Zugangsfeldern im Dokument oder
   eingebetteten Dokumenten im Ausschnitt wird kein Bild ausgegeben.
   Bilder und Werte vertraulich behandeln.
3. `read_value` liefert den vollständigen Wert eines Formularfelds, bei
   Auswahlfeldern alle ausgewählten Optionen. Für eindeutige benannte Felder
   kann der Server die IDs selbst ermitteln. Die Ausgabe ist auf 48000 Bytes
   begrenzt. Zu große Antworten scheitern ohne abgeschnittenen Erfolgswert.
4. `click_treeitem` prüft die Auswahl oder das Aufklappen desselben Knotens.
   Ändert sich dabei der Name, muss das ursprüngliche Element weiterhin
   verbunden sein und die Expansion melden. Die Suche mit dem alten Namen
   kann dann leer sein. Für den neuen Zustand erneut nach Rolle beobachten.
   Für Links und verlinkte Baumknoten dient `mouse_click` mit exaktem Namen.
   Eine Adresse muss zur selben Origin gehören und mit der gebundenen
   Adresse übereinstimmen. Lokale Elemente mit `role=link` ohne URL bleiben
   bedienbar. Die Wirkung am Ziel prüfen. `activate` erfordert eine gebundene URL.
5. `mouse_move` und `mouse_click` adressieren den Treffer. Für `key_press`
   muss das Element den Fokus besitzen. `text_value` nimmt Pfeiltasten
   (etwa `ArrowDown`), Home, End, PageUp, PageDown, Escape oder Tab an.
   Shift+Tab, Shift+ArrowLeft, Shift+ArrowRight, Shift+Home und Shift+End
   bewegen den Fokus oder erweitern die Auswahl. Control+a, Backspace und
   Delete gelten für bearbeitbare Textfelder. Enter und Space aktivieren
   ausgewiesene Bedienelemente. Texteingabe erfolgt über die Feldaktionen.
   Nach der Bedienung die fachliche Wirkung separat prüfen. Bei unklarem
   Ausgang keine Wiederholung ohne neuen Befund.

Ein visueller Punkt kann auf dem SVG eines Bedienelements liegen. Vor dem
Klick prüft der Worker auch die umgebenden Elemente. Ein einfacher Link im
selben Tab erfordert ein visuelles Ziel mit gebundener Adresse derselben
Origin. Bei unklarer Wirkung zuerst den neuen Zustand lesen. Die Ablehnungen
`focus_required`, `unbound_pointer` und `unsafe_control` unterscheiden fehlenden
Fokus, fehlende Bedienhinweise und blockierte Bedienelemente. Anwendungslogik
hinter einem JavaScript-Ereignis lässt sich aus HTML allein nicht beweisen.
Vor Aktivierung fachliche Wirkung und Auftrag prüfen.

- `mouse_double_click` prüft das Ziel vor beiden Klicks und ist außerhalb
  von Formularen für Flächen ohne Link oder Schaltfläche vorgesehen.
- `mouse_wheel` nutzt `text_value` für die vertikale Bewegung in CSS-Pixeln,
  beispielsweise `320` oder `-200`. Der Betrag darf höchstens 1200 sein.
- `mouse_drag` erwartet einen relativen Versatz wie `50,0`. Der Pfad muss in
  derselben Zeichenfläche, Liste, Baumansicht, Tabelle oder demselben
  Schieberegler bleiben. Die linke Maustaste wird auch bei Abbruch freigegeben,
  solange der Transport funktioniert.

Eine an die Origin gebundene Beobachtung prüft die Dokumentidentität nach
dem Lesen und darf einen vorübergehenden Lesefehler einmal auffangen.
Eine leere Adresse desselben persönlichen Tabs wird kurz abgewartet. Eine
fremde Origin, ein geschlossener Tab oder ein Widerruf beenden den Zugang.
Bedienaktionen werden nie automatisch wiederholt.

Eine wiederverwendete persönliche Verbindung behält ihre ursprüngliche
Laufzeit. `remaining_seconds` gibt die verbleibende Zeit zum Abrufzeitpunkt
an. Ein übergroßes Leseergebnis beendet die Verbindung nicht. Bei ungeklärtem
Schreibausgang bleiben die bisherigen Schutzmaßnahmen wirksam.

## Zweck

Die Browser-Control-Plane hält die dauerhafte Browserautorität in Grabowski und trennt sie von einem einzelnen Browser, Transportprotokoll oder Vendor-MCP. Sie ergänzt den bestehenden Browser-Worker-Lifecycle, ersetzt ihn aber nicht.

Autoritativ bleiben:

- Grabowski für Intent und Effektklasse;
- die Grabowski-Worker-Registry für Session- und Outcome-Zustand;
- der Grabowski-Ressourcenstore für Port- und Profil-Leases;
- die Grabowski-Auditkette für begrenzte, nicht geheime Evidenz;
- `grabowski_browser_worker_status` für terminalisierenden Readback.

Die Control-Plane ist eine deterministische Projektion der bereits persistierten Worker-Felder. Sie führt **keine zweite Zustandsdatenbank** und keine zweite Lifecycle-Wahrheit ein.

## Adaptergrenze

`browser_start()` validiert nach der bestehenden Executable-Allowlist zusätzlich, dass für das aufgelöste Executable ein implementierter Browseradapter existiert. Erst danach darf ein Profil oder Worker-State angelegt werden.

Aktuelle Adapterrollen:

| Browserfamilie | Adapter | Protokoll | Rolle |
| --- | --- | --- | --- |
| Google Chrome Stable | `chrome-cdp` | CDP | `canonical-operator` |
| Google Chrome Stable | `chrome-webdriver-bidi` | WebDriver BiDi | `qualified-pre-effect-fallback` |
| Brave | `chromium-cdp` | CDP | `fallback-test` |
| Chromium | `chromium-cdp` | CDP | `fallback-test` |
| Chrome for Testing | `chrome-cdp` | CDP | `reproducible-test` |

Chrome Stable über `chrome-cdp` ist weiterhin die kanonische allgemeine Operatorwahl. `chrome-webdriver-bidi` ist **kein zweiter Default und kein freier Routerkandidat**, sondern ausschließlich ein startup-only Standby: Innerhalb desselben noch privaten Startvorgangs muss CDP vor Rückgabe eines Worker-Endpunkts als nicht ready beobachtet, der Primärversuch terminalisiert sowie Portfreigabe und Endpunkt-Abwesenheit bestätigt werden. Brave bleibt ausdrücklich zulässig, wird aber nicht zur kanonischen Agentenbasis erklärt. Chrome for Testing ist eine reproduzierbare Testoption und kein Zwang für allgemeines Browsing.

Ein Executable ohne implementierten Browseradapter wird vor Profilerzeugung und Workerstart abgewiesen. Eine bloße Aufnahme in `GRABOWSKI_BROWSER_EXECUTABLES` erzeugt also keine neue Protokollunterstützung. Der BiDi-Standby ist zusätzlich auf Chrome Stable, einen vollständig privaten startup-only CDP-Primärversuch, ephemere Profile und ein explizit gebundenes lokales `chromedriver`-Executable beschränkt. Ein bestehender Worker wechselt niemals das Backend: Snapshot, Elementhandles und Adapter bleiben für die gesamte Workerlebensdauer fest gebunden.

## Kanonischer Operatorpfad

Für normale Agenten-Browserarbeit gilt ab jetzt als Default, sofern kein konkretes Task-Erfordernis dagegen spricht:

1. `grabowski_context(...)` lesen und den runtimegebundenen `browser_operator_contract` beachten.
2. Chrome Stable über `grabowski_browser_worker_start` normal als CDP-Primärworker starten. Grabowski besitzt Worker-, Profil- und Lease-Lifecycle.
3. Einen Chrome/BiDi-Standby nur **beim selben Startvorgang** armieren, indem zusätzlich `chromedriver_executable` angegeben wird. Grabowski startet weiterhin zuerst Chrome/CDP und gibt diesen Worker zurück, sobald sein CDP-Endpunkt intern ready ist. Nur wenn CDP vor Rückgabe irgendeines Worker-Endpunkts nicht ready wird, terminalisiert Grabowski diesen privaten Primärversuch und startet einen neuen BiDi-Worker auf demselben Port. Ein späterer Backendwechsel existiert nicht.
4. Standardmäßig ein separates ephemeres Profil verwenden; persistente Profile nur als explizite Auth-/Trust-Scopes. Der qualifizierte BiDi-Standby akzeptiert ausschließlich ein ephemeres Profil.
5. Den von Grabowski erzeugten CDP- bzw. WebDriver/BiDi-Endpunkt ausschließlich über `127.0.0.1` benutzen. ChromeDriver muss HTTP und BiDi-WebSocket auf demselben workergeleasten Port bereitstellen; Portdrift wird verworfen.
6. Semantisch abgedeckte Navigation und Aktionen über `grabowski_browser_worker_semantic` ausführen; nicht abgedeckte Browserfunktionen dürfen beim kanonischen Primärworker weiterhin den loopback-only CDP-Transport verwenden. Der BiDi-Standby erhält keine zusätzliche Raw-Transport-Surface. Vendor-MCPs sind nur optionale Adapter/Diagnostik und übernehmen keine Lifecycle-Autorität.
7. Outcome durch eine frische autoritative Browserbeobachtung prüfen. Insbesondere begründet weder ein CDP- noch ein BiDi-Command-ACK allein einen Navigationserfolg.
8. Den eigenen Worker terminalisieren und anschließend Profilentfernung sowie Port-/Profil-Leasefreigabe lesen.
9. Menschliche Browserprofile und den Desktop-Default nicht verändern; Brave bleibt menschlicher Default/Fallback.

Dieser Pfad bleibt im versionierten Runtime-Entrypoint-Contract als allgemeiner Default verankert. Der aktuell veröffentlichte Schema-2-Vertrag beschreibt weiterhin ein partiell abdeckendes `semantic_gateway` mit `observe`/`act` für `read_state`, `navigate`, `scroll_into_view` und `activate`. Diese Slice staged zusätzlich den eng gebundenen `submit_maulwurfx_proposal_e2e`-Intent samt eigener Effektklasse, veröffentlicht ihn aber noch nicht im kanonischen Runtime-/Operatorvertrag. Der kanonische Runtime-Validator akzeptiert dafür bereits die frühere Dreierliste, die aktuelle Viererliste und die nächste Fünferliste. Erst nachdem dieser rückwärtskompatible Validator deployt ist, darf ein separater Folgecommit die Fünferliste samt `bounded_external_submit` publizieren; dadurch kann die noch laufende immutable Vorgänger-Release den Repository-Vertrag während eines Mid-Cutovers weiterhin validieren. `activate` ist keine generische Klick-Autorität: Es akzeptiert ausschließlich ein opak snapshot-gebundenes Element mit der öffentlichen semantischen Rolle `link`. Bereits die Observation bindet einen privaten SHA-256 des adapterintern aufgelösten HTTP(S)-Linkziels in Snapshot und Elementhandle; CDP gewinnt diese Bindung aus DOM-Metadaten, der BiDi-Standby aus seinem isolierten DOM-Realm. Unmittelbar vor der Wirkung liest der jeweilige Adapter denselben intern gebundenen `<a>`-Knoten samt Ziel erneut und führt die Navigation erst bei Digestgleichheit aus. Die Abdeckung bleibt partiell, weil Console, Network, Screenshot und weitere Browserfunktionen nicht Teil dieses Vertrags sind. Navigation ist öffentlich backend-neutral. Der kanonische Chrome-Primäradapter setzt sie intern mit CDP `Page.navigate` um; ein explizit qualifizierter Chrome/BiDi-Standby setzt denselben Intent innerhalb seines **eigenen** Workers über WebDriver BiDi um. Es gibt keinen Backendwechsel innerhalb eines vorhandenen Snapshots und keinen Fallback nach `outcome_unknown`. Wegen dieser Netznavigation ist die Capability mindestens `risk_class=high` und veröffentlicht den Effekt `browser-network-navigation`. Das ist keine neue Netzwerkautorität: Der Browserworker besitzt bereits normale Browser-Netzreichweite; insbesondere private oder Loopback-Ziele werden durch den semantischen Pfad weder neu autorisiert noch pauschal verboten, sondern erben ausschließlich die bereits bestehende Browserautorität.

Ein zusätzlicher Praxistest am 12. August 2026 hat den kompletten Pfad erneut bestätigt: ein frischer Chrome-Stable-Worker öffnete `https://example.com/` direkt über CDP; `Page.loadEventFired` trat ein und `Runtime.evaluate` las `title=Example Domain`, `h1=Example Domain`, `readyState=complete` zurück. Danach wurden ephemeres Profil sowie Port-/Profil-Leases vollständig entfernt.

## Exakte Kalenderzellen und Hover (CDP)

Der bestehende semantische Gateway kann explizit nach `gridcell`-Rollen
beobachten. Diese Rollen werden nur bei einer gezielten Rollenabfrage
einbezogen, damit umfangreiche Kalender nicht die gewöhnliche begrenzte
Elementliste verdrängen.

`click_gridcell` aktiviert genau eine sichtbare, nicht deaktivierte,
origin- und namensgebundene ARIA-Kalender-/Gridzelle. Ein Erfolg verlangt
anschließend das Verschwinden des exakt beobachteten Ziels (z. B. Schließen
eines Kalenders) oder einen beobachteten Wechsel derselben Zelle zu
`selected=true`. Der Gateway behauptet damit keinen fachlichen Erfolg einer
nachfolgenden externen Aktion. `hover_button` bewegt den nativen Mauszeiger
zu einer eindeutig aufgelösten sichtbaren Schaltfläche und prüft dort den
tatsächlichen Hover-Zustand; es klickt nicht. Bei gleichnamigen Buttons kann
der vorhandene exakte sichtbare Kontextanker (z. B. eine Nachrichtenzeile)
zur eindeutigen Auflösung dienen.

Beide Aktionen verlangen den vorhandenen Filter `expected_origin`,
`role`, `name_contains` mit einem vollständigen exakten Namen unterhalb
der Trunkierungsgrenze. Wie bei nativen Formularwerten kann der Server
Snapshot und Elementhandle unmittelbar selbst auflösen; bereits explizit
gelieferte Handles werden unverändert frisch revalidiert. Mehrdeutige,
veraltete, nicht sichtbare und deaktivierte Ziele werden abgewiesen.
Ein unklarer Nachzustand autorisiert keine Wiederholung. CDP-only, keine
neue Selektor-/JavaScript-Schnittstelle, keine Freigabe für Formularsubmit
oder weitere externe Effektklassen.

## Endpoint- und Transportvertrag

Der kanonische Browserworker bindet seinen Transport ausschließlich an Loopback. Für CDP gilt weiterhin:

- `--remote-debugging-address=127.0.0.1`
- serverseitig gewählter `--remote-debugging-port=<port>`
- serverseitig gewähltes `--user-data-dir=<profil>`

Für den qualifizierten Chrome/BiDi-Standby gilt stattdessen:

- ChromeDriver-HTTP ausschließlich auf `127.0.0.1:<worker-port>`;
- die sessiongebundene BiDi-WebSocket-URL muss auf **denselben** numerischen Loopback-Port und exakt dieselbe Session-ID zeigen;
- Chrome läuft mit einem frischen ephemeren `user-data-dir`;
- Session-ID und WebSocket-URL bleiben in einer privaten `0600`-Workerdatei und erscheinen weder in Public Worker Projection noch Audit.

Caller dürfen Profil- oder Debuggingbindungen weiterhin nicht über `args` überschreiben. Die semantische Projektion weist beide Transportformen als `loopback_only=true` aus. Das ist keine Erlaubnis, CDP, WebDriver HTTP oder BiDi über Tailscale, LAN, Funnel oder Internet zu exponieren.

## Profil- und Sessionvertrag

### Ephemere Profile

Ohne `persistent_profile` erzeugt Grabowski ein workergebundenes Profil unter seinem privaten Worker-State. Es ist Standard und wird bei erfolgreicher terminaler Reconciliation entfernt.

Die Control-Plane kennzeichnet es als:

- `mode=ephemeral`
- `scope_kind=worker-ephemeral`

### Persistente Profile

Ein persistentes Profil muss weiterhin:

1. explizit vom Caller angegeben sein;
2. absolut sein;
3. ein reguläres, nicht verlinktes Verzeichnis sein oder unter einem erlaubten Root neu angelegt werden;
4. innerhalb der konfigurierten `browser_profile_roots` liegen.

Der daraus resultierende kanonische Pfad ist die explizite Auth-/Trust-Scope-Identität. Die Control-Plane veröffentlicht dafür nur einen SHA-256-Identitätsdigest; sie liest oder exportiert keine Cookies, Passwörter, Tokens oder Browserdaten.

Jeder Browserworker least atomar:

- `port:<port>`
- `browser-profile:<kanonischer-profilpfad>`

Dadurch kann dasselbe persistente Profil nicht gleichzeitig von zwei Workern verwendet werden. Verschiedene persistente Profile bleiben parallel nutzbar. Terminalisierung gibt nur exakt worker-eigene Leases frei; fremde Ersatz-Leases werden nicht übernommen oder gelöscht.

## Benannte persistente Operatorprofile

Für wiederkehrende Providerarbeit darf `grabowski_browser_worker_start` ein benanntes
`operator_profile` verwenden. Der Name wird ausschließlich unter dem dedizierten,
explizit als `browser_profile_root` freigegebenen Grabowski-Root
`~/.local/state/grabowski/browser-profiles` aufgelöst. Normale Desktopprofile wie
`~/.config/google-chrome` gehören nicht zu diesem Vertrag.

Der managed Root und jedes persistente Profil müssen dem laufenden Benutzer gehören,
Modus `0700` besitzen und dürfen keine Symlink-Komponenten verwenden. Managed
Operatorprofile sind für `grabowski_browser_profile_read` vollständig opak; Cookies,
Tokens, LocalStorage, Preferences und sonstige Profildateien werden nicht als
MCP-Artefakte oder Text ausgegeben.

Prozess- und Profillebensdauer sind getrennt: Stop oder `RuntimeMaxSec` beendet den
Worker und gibt seine Leases frei, löscht aber ein persistentes Profil nicht. Ein
späterer Worker kann dasselbe Profil nach erneutem exklusivem
`browser-profile:<pfad>`-Lease verwenden. Für benannte Operatorprofile gilt ohne
explizite Runtime ein weiterhin begrenzter Default von sechs Stunden.

Neue persistente Chrome/CDP-Worker verwenden zusätzlich zum unveränderten
Loopback-CDP-Port eine ausschließlich intern an den gestarteten Browserprozess
gebundene native DevTools-Pipe. Bei einem regulären Stop oder RuntimeMaxSec
signalisiert systemd mit `KillMode=mixed` zunächst den vorhandenen Worker-Prozess,
der seinen eigenen Chrome-Child über die Pipe mit `Browser.close` geordnet
beendet und dessen Exit abwartet. Damit können Browserdaten vor dem Prozessende
geschrieben werden. Die Pipe ist keine weitere öffentliche Browser-Schnittstelle;
ein caller-seitiges `--remote-debugging-pipe` wird abgewiesen. Sandbox, Profil-
und Port-Leases bleiben unverändert. Während `deactivating` werden die Leases
nicht freigegeben. Bei fehlgeschlagener nativer Beendigung terminiert der Worker
seinen Child begrenzt; daraus folgt kein Nachweis erfolgreicher Datenpersistenz.
Ephemere Worker behalten ihren bisherigen Start-/Stop-Pfad. Gesunde exakt
passende ältere Worker ohne Pipe können bis zu ihrem normalen Stop
weiterverwendet werden; ein Neustart wird nicht erzwungen.

Benannte `operator_profile`-Sessions verwenden ausschließlich den kanonischen
CDP-Pfad. Der startup-only WebDriver-BiDi-Fallback ist absichtlich nur für eine
ephemere Primary-/Standby-Kombination zulässig; die Kombination aus
`operator_profile` und `chromedriver_executable` wird vor Profilerstellung
fail-closed abgewiesen.

### Bedarfsgesteuerter Start und Wiederverwendung

Bei benannten Operatorprofilen können `executable` und `port` gemeinsam
weggelassen werden. Der Worker löst dann den genau einen ausdrücklich
konfigurierten kanonischen Chrome-Stable aus der aktuellen
`GRABOWSKI_BROWSER_EXECUTABLES`-Deklaration auf. Es gibt keinen PATH-Fallback
und keine implizite Erweiterung der Allowlist.

Beispiel für eine isolierte Web-App:

```json
{"operator_profile":"example-app","args":["--app=https://example.com/"]}
```

Der Start liefert zusätzlich `reused` und `remaining_seconds`. Der Aufrufer
verwendet denselben Profilnamen und dieselben Startparameter für die
Wiederaufnahme. Eine kurzzeitig fehlende Zielseite wird beim Wiederverwenden
begrenzt nachgeprüft. Ein neuer Worker benötigt neue Snapshot- und Element-IDs.
Eine persönliche Anmeldung wird niemals in das verwaltete Profil kopiert.
Ein vorhandener Worker wird nur
wiederverwendet, wenn Startargumente, Runtime, Browseridentität, Profil und
Port-Leases exakt übereinstimmen und ein eindeutiges CDP-Seitenziel erreichbar
ist. Andernfalls wird ein nicht passender aktiver Worker nicht automatisch
gestoppt oder übernommen. Bei fehlendem Lease wird vor dem Start der
tatsächliche Zustand älterer aktiver Worker desselben Profils abgeglichen.
Ein neuer Worker erhält einen vom Betriebssystem vorgeschlagenen Loopback-Port;
die vorhandene atomare Lease-Admission bleibt maßgeblich. Eine konkurrierende
Anforderung kann regulär abgewiesen werden. Die explizite bisherige
`executable`/`port`-Startvariante bleibt unverändert.

Der Aufruf behauptet weder erfolgreiche Provider-Anmeldung noch eine
nachgewiesene fachliche Browseraktion. Die semantische Beobachtung bleibt der
Nachweis für die tatsächlich erreichbare Oberfläche.

### Live-Policy-Aktivierung

Der Runtime-Deploy ändert die produktive `~/.config/grabowski/access.json` absichtlich
nicht. Die Umstellung bestehender Trusted-Owner-Installationen auf den dedizierten
Managed-Browser-Root erfolgt daher separat und fail-closed über den vorhandenen
Policy-Upgrader. Die Browserroot-Konvergenz ist ausdrücklich opt-in; der normale
Access-Profile-Upgradepfad behält sein bisheriges Verhalten.

Zuerst nur lesen und die erwartete Änderung samt `before_sha256` und
`template_sha256` prüfen:

```bash
python tools/upgrade_access_profiles.py ~/.config/grabowski/access.json \
  --converge-browser-profile-roots
```

Erst danach darf genau derselbe Policy- und Template-Snapshot atomar angewendet
werden:

```bash
python tools/upgrade_access_profiles.py ~/.config/grabowski/access.json \
  --expected-sha256 <before_sha256> \
  --expected-template-sha256 <template_sha256> \
  --converge-browser-profile-roots \
  --apply
```

Diese Migration ersetzt ausschließlich die Top-Level- und Trusted-Owner-
`browser_profile_roots` durch die im versionierten Trusted-Owner-Template identische
Rootliste. Sie verändert keine übrige Trusted-Owner-Autorität, verlangt identische
Top-Level-/Profil-Roots im Template, hält die Policy als private reguläre `0600`-Datei
und bricht bei Identitäts- oder Hashdrift vor dem atomaren Replace ab. Ein Runtime-
Deploy und diese Policy-Migration sind daher zwei getrennte, jeweils belegpflichtige
Effekte.

Der Workerstatus prüft bei laufenden CDP-Workern zusätzlich die lokale Target-Ebene.
Ein laufender systemd-Prozess ohne mindestens ein steuerbares, zum lokalen
Worker-Port gehörendes CDP-Seitentarget wird als `target_unavailable` und
handlungsbedürftig projiziert. Mehrere gesunde Tabs oder Popups bleiben dagegen
steuerbar und lösen keinen künstlichen Restart aus. Das autorisiert keinen
unkontrollierten Retry: der Worker wird kontrolliert beendet und neu gestartet; nur
bei persistentem Profil darf derselbe Profilzustand wiederverwendet werden.

## Öffentliche Projektion

Bestehende Workerfelder und History-Semantik bleiben erhalten. Browserworker erhalten zusätzlich `control_plane` mit:

- Autoritätsquellen für Control-Plane, Lease, Worker-State, Outcome-Readback und Audit;
- Session-Intent und Effektklasse;
- Adapter-ID, Protokoll, Implementierungsstatus und Fähigkeiten;
- Browserfamilie und Auswahlrolle;
- Loopback-Endpoint;
- Profilmodus und gehashte Profil-/Lease-Identität;
- aktuellen Outcome-Zustand;
- expliziten Nichtbehauptungen.

Diese Projektion wird aus dem bestehenden Record berechnet. Daher ist keine Migration von `workers.sqlite3` erforderlich und auch historische Browserworker bleiben lesbar.

## Audit

Browser-Start/Stop-Audit erhält eine begrenzte `browser_control_plane`-Zusammenfassung:

- Adapter und Protokoll;
- Browserfamilie und Auswahlrolle;
- Profilmodus;
- gehashte Profilidentität;
- Loopback-Eigenschaft.

Nicht in die neue Auditprojektion gelangen Profilpfad, Cookies, Credentials, Formwerte oder andere Browserinhalte. Bereits vorhandene öffentliche Workerfelder werden durch diesen Vertrag weder erweitert noch als Secret-Quelle umgedeutet.

## Diagnostics-only Core

Console- und Network-Diagnostik bleibt bewusst **außerhalb** des Semantic Browser API. Die tooling-only Slice `src/grabowski_browser_diagnostics.py` mit `tools/browser_diagnostics.py` akzeptiert ausschließlich die ID eines bereits laufenden Grabowski-Browserworkers; Caller können weder CDP-Port noch WebSocket-URL noch Profilpfad als Authority einspeisen. Vor und nach jedem Sample werden Worker-Registry, frische systemd-Beobachtung und die exakten worker-eigenen Port-/Profil-Leases erneut gebunden. Ein unbekannter, terminaler, leasefremder oder während des Samples driftender Worker endet fail-closed.

Der Collector verwendet CDP nur passiv: `Runtime.enable`, `Log.enable` und `Network.enable`. Er ruft weder `Page.navigate`/`Page.reload` noch `Runtime.evaluate`, DOM-/Input-Methoden, Request-/Response-Body-Leser oder Screenshot-Methoden auf. Die Target-Discovery erfolgt direkt per `node:http` an `127.0.0.1`, damit Host-Proxy- oder DNS-Konfiguration keinen Loopback-Read umleiten kann. Ein optionaler späterer DevTools-MCP-Adapter darf diese Grenze nicht erweitern und bleibt der Grabowski-Worker-/Lease-/Outcome-Autorität untergeordnet.

Ausgegeben werden nur hart begrenzte, doppelt normalisierte Metadaten:

- Console-Text und Argumentwerte ausschließlich als SHA-256 plus Byte-Länge und ungefährliche Typmetadaten;
- URL nur als Scheme, Host-/Path-Digest sowie `query_present`/`fragment_present`; Query- und Fragmentwerte selbst bleiben draußen;
- Network nur mit Request-ID-Digest, Methode, Resource-/Initiator-Typ, Status, MIME/Protokoll sowie Cache-/Service-Worker-Bools;
- keine Cookies, Credentials, `Authorization`-Werte, beliebigen Raw-Headers, Post-Daten oder Request-/Response-Bodies;
- höchstens 50 Events pro Stream und höchstens 16 Console-Argumente je Event.

Screenshot-Diagnostik ist in dieser Slice absichtlich `not_implemented`. Sie wird erst ergänzt, wenn ein eigener bounded Artifact-/Digest-Vertrag vorliegt; unbounded Bildbytes gelangen weder in die normale Textdiagnostik noch in das Semantic Gateway. Der Report setzt invariant `read_only=true`, `page_effects=false`, `production_adapter_changed=false` und `retry_authorized=false`. Damit ist die Diagnostics-Schicht ein Beobachtungsinstrument und keine zweite Browser-Control-Plane.

## StructuredToolProvider-Vertrag

`src/grabowski_browser_structured_tools.py` definiert die nächste Schicht **oberhalb** der Browseradapter, ohne bereits einen Router oder einen Provider-Executor einzuführen. Ein `StructuredToolProvider` ist in dieser Slice ausschließlich eine begrenzte Deklaration: stabile Provider-ID, kanonische HTTP(S)-Origins und explizite Operationen mit einer benannten Effect-Class. Provider-Callables, Tokens, Sessions, Browserworker, Fallbackketten und Defaults sind absichtlich kein Teil dieses Vertrags.

Die kleine `StructuredToolProviderRegistry` ist nur ein in-memory Contract-Container. Sie persistiert nichts und besitzt insbesondere keine zweite Lifecycle- oder Routing-Wahrheit. Auch wenn mehrere Provider registriert sind, gibt es keine `select`-/`route`-/`invoke`-/`execute`-Operation. Eligibility wird nur für eine **explizit vom Aufrufer benannte Provider-ID** berechnet. Damit erzeugt das bloße Vorhandensein eines Structured-Tools noch keine Bevorzugung gegenüber dem Semantic Browser API und keinen automatischen Fallback.

Effektsemantik wird nicht dupliziert. Jede Provider-Operation nennt lediglich eine `effect_class`; bei Registrierung und bei jedem späteren Assess wird diese Klasse frisch über einen injizierten oder lazy gebundenen Resolver gegen `BROWSER_EFFECT_CONTRACTS` validiert. Der Structured-Provider-Code kopiert weder die Effect-Klassen noch deren Retry-/Readback-Regeln in eine zweite Autorität. Unbekannte Klassen, fehlende Kataloge, unvollständige Contracts oder nicht konservative Ambiguitätsregeln enden fail-closed. Eine im Browserkatalog selbst auf `admission=fail_closed` stehende Klasse bleibt auch für Structured Tools ineligible.

Provider-Origins müssen bereits kanonisch sein (`https://example.com`, ohne Userinfo, Pfad, Query, Fragment oder ausgeschriebene Default-Ports). Ein Assess akzeptiert nur absolute HTTP(S)-Ziele innerhalb eines Provider-Origin-Scope. V1 lehnt Query und Fragment am **Ziel selbst** vollständig ab, statt potenziell sensible Parameter zu hashen oder zu projizieren; diese bewusst enge Grenze kann später nur mit einem eigenen opaken Target-Binding erweitert werden. Öffentliche Eligibility enthält vom Ziel ausschließlich SHA-256-Bindungen für Target, Origin und Path.

`normalize_receipt(...)` führt ebenfalls keinen Provider aus. Es nimmt ein bereits caller-seitig erzeugtes Receipt entgegen und verlangt exakte Bindung an Provider-ID, Operation, Effect-Class, den **frisch gelesenen Effect-Contract-Digest** und den Target-Digest. Providerfremde Zusatzfelder wie Header, Body oder Credentials werden nicht in den Outcome übernommen. Der normalisierte Outcome nutzt die bestehende Effekt-/Readback-Semantik (`effect_state`, `authoritative_readback_required`) und setzt invariant `retry_authorized=false`, `readback_grants_retry_authority=false`, `normalizer_execution_performed=false` und `automatic_route_selected=false`. Ein Provider-Receipt ist dadurch gebunden und begrenzt, aber nicht automatisch authentifiziert oder fachlich wahr.

Die CLI `tools/browser_structured_tools.py` dient nur dem Offline-Validieren/Assess/Normalisieren dieser Contracts. Sie kann weder einen Provider aufrufen noch eine Route wählen. Eine echte Site-/API-Provider-Implementierung, öffentliche MCP-/Grip-Exposition und ein Router bleiben separate spätere Arbeiten. Ein Router ist erst sinnvoll, wenn mindestens zwei **reale, revisionsgebunden abgenommene Backends** existieren; dieser reine Contract zählt nicht als Backend-Promotion.

### Erster realer Backend-Slice: `github.public-rest`

`src/grabowski_browser_structured_provider_github.py` implementiert den ersten realen StructuredToolProvider **oberhalb** dieses Vertrags. Der Provider ist fest als `github.public-rest` gebunden, besitzt genau die Operation `repository.read` mit der bereits autoritativen Effect-Class `read` und akzeptiert ausschließlich kanonische Ziele der Form `https://api.github.com/repos/<owner>/<repo>`. Die Providerwahl ist damit weiterhin explizit: dieses Modul kann weder andere Provider auswählen noch ranken, routen oder als Fallback aufrufen.

Der Backend-Effekt ist absichtlich minimal. Ein erfolgreicher Aufruf führt genau einen anonymen HTTPS-GET an den festen Host `api.github.com` aus. Caller können weder Token, Cookie, `Authorization`, beliebige Header, Browserprofil noch Sessionidentität einspeisen. Der Transport verwendet nur feste, nicht geheime `Accept`-/`User-Agent`-Header, folgt keinen Redirects, hat ein festes Timeout und liest höchstens 128 KiB. Query, Fragment, Userinfo, alternative Origins, nicht-kanonische Default-Ports, zusätzliche Pfadsegmente, Traversal- und Encodingformen enden vor Provider-I/O fail-closed.

Eine 200-JSON-Antwort wird nicht roh weitergereicht. Die öffentliche Providerprojektion enthält nur eine kleine typisierte Repository-Metadatenmenge (`full_name`, Owner-/Repo-Name, Default-Branch, Visibility, vier Zustands-Bools und `open_issues_count`) sowie Response-/Projektionsdigests. Unselektierte Felder, beliebige Response-Header und Raw-Body bleiben außerhalb des Ergebnisses. HTTP-, Größen-, Content-Type-, JSON-, Schema-, Target- oder Transportfehler autorisieren keinen Retry.

Jeder Provider-Receipt bindet Provider-ID, Operation, den frisch gelesenen `read`-Effect-Contract-Digest und den bestehenden Target-Digest und läuft anschließend durch denselben `StructuredToolProviderRegistry.normalize_receipt(...)`-Pfad. Damit bleiben `normalizer_execution_performed=false`, `automatic_route_selected=false`, `retry_authorized=false`, `authoritative_readback_required=true` und `readback_grants_retry_authority=false` Eigentum des vorhandenen Vertrags. Der Provider führt keine zweite Effect-, Lifecycle-, Session- oder Retry-Autorität ein.

Diese Slice ist bewusst **Backend 1**. Sie veröffentlicht keinen neuen MCP-/Grip-Namen, ändert keinen Default und promotet keinen Router. Erst wenn mindestens ein zweites reales, revisionsgebunden abgenommenes Backend existiert, darf eine separate Arbeit überhaupt Routing-/Ranking-/Fallback-Policy evaluieren.

### Zweiter realer Backend-Slice: `github.public-web`

`src/grabowski_browser_structured_provider_github_web.py` implementiert genau einen zweiten realen StructuredToolProvider. Er ist fest als `github.public-web` an `https://github.com` gebunden und besitzt ausschließlich `repository.read` mit der bereits autoritativen Effect-Class `read`. Der Aufrufer muss diesen Provider ausdrücklich benennen; das Vorhandensein von nun zwei realen Backends erzeugt weiterhin weder Auswahl, Ranking, Routing, Fallback, Default noch Promotion.

Der Transport akzeptiert ausschließlich die exakte kanonische Form `https://github.com/<owner>/<repo>`. Query, Fragment, Userinfo, alternative Origins, nicht-kanonische Default-Ports, zusätzliche oder leere Pfadsegmente sowie Traversal- und Encodingformen scheitern vor I/O. Ein zulässiger Aufruf führt genau einen anonymen direkten HTTPS-GET an `github.com` mit festem Timeout und ausschließlich provider-eigenen `Accept`-/`User-Agent`-Headern aus. Es gibt keine Token-, Cookie-, `Authorization`-, Caller-Header-, Browserprofil- oder Sessioneingabe und keine Redirect-Folgeautorität.

Vom HTML wird höchstens ein fester früher Prefix von 256 KiB gelesen. Ein erfolgreicher Read verlangt HTTP 200 und `text/html`. Der stdlib-`HTMLParser` führt kein Skript aus und extrahiert ausschließlich die zwei festen öffentlichen GitHub-Metafelder für Repository-Identität und Public-Status. Raw-HTML, Scripts, beliebige Attribute oder Response-Header werden nicht projiziert. Ausgegeben wird nur die begrenzte Identität (`full_name`, Owner-/Repo-Name, `visibility=public`, `private=false`) plus Response-/Projektionsdigests. Fehlende, doppelte, widersprüchliche, nicht öffentliche oder targetfremde Metadaten enden fail-closed.

Receipt und Outcome laufen durch denselben `StructuredToolProviderRegistry.assess(...)`-/`normalize_receipt(...)`-Pfad wie Backend 1. Damit binden sie Provider-ID, Operation, den frisch gelesenen `read`-Effect-Contract-Digest und den kanonischen Target-Digest. Invariant bleiben `automatic_route_selected=false`, `retry_authorized=false`, `authoritative_readback_required=true` und `readback_grants_retry_authority=false`; insbesondere erzeugt weder ein HTTP-/Parserfehler noch ein unbekannter Transportausgang Retry-Autorität.

Backend 2 erfüllt damit die Voraussetzung „mindestens zwei reale, revisionsgebunden abgenommene Backends“ erst nach seinem eigenen Merge und Live-Readback. Daraus folgt ausdrücklich noch keine Routerfreigabe. Eine Routing-/Ranking-/Fallback-Policy bleibt eine separate, später zu begründende Arbeit.

## Semantischer Aktionsvertrag (observe → snapshot → act → verify)

Zusätzlich zur bestehenden Control-Plane-Projektion und zum bestehenden `grabowski_browser_worker_stored_form_action` stellt `src/grabowski_workers.py` die backend-neutrale Vertragsschicht `browser_semantic_observe()` und `browser_semantic_act()` bereit. Genau ein öffentliches Gateway, `grabowski_browser_worker_semantic`, macht sie mit den benannten Operationen `observe` und `act` agentenseitig nutzbar. Die historische interne Basisklasse `CDPAdapter` ist trotz ihres Namens die private Semantic-Adaptergrenze: `ChromeCDPAdapter` implementiert den kanonischen Primärpfad, `ChromeWebDriverBidiAdapter` ausschließlich den qualifizierten Chrome-Standby. Weder CDP-/BiDi-Methodennamen noch CSS-Selektoren oder interne DOM-/AX-/BiDi-Knotenidentitäten werden Teil des semantischen Aufrufervertrags.

Das bestehende `grabowski_operation_*`-Gateway ist dafür absichtlich nicht wiederverwendet: Es modelliert konfigurationsgetriebene argv-Rezepte mit Stringparametern, `terminal_execute`-Autorität und command-abhängigem Rollback. Snapshot-/Elementhandles und browserinterne TOCTOU-Revalidierung dort einzubauen würde Terminal- und Browserautorität vermischen. Das einzelne Browser-Gateway verhindert zugleich eine Tool-pro-Intent-Explosion.

### Stabile Publikation über die bestehende Grip-Surface

Ein Connector kann einen neuen MCP-Toolnamen später sehen als die bereits deployte Grabowski-Runtime. Dafür existieren nun zwei **Publikationsadapter innerhalb der schon stabilen `grip_run`-Surface**: `browser-semantic-observe` und `browser-semantic-act`. Sie sind keine zweite Browser-API. Beide importieren den Browsercode erst beim Aufruf und delegieren unmittelbar an dieselbe Funktion `browser_semantic_gateway()`. `browser-semantic-observe` fixiert die Operation auf `observe` und bleibt als Grip read-only; `browser-semantic-act` fixiert die Operation auf `act` und bleibt als Grip mutating.

Der Adapter führt keine eigene Effektklassifikation ein. Insbesondere kann der Aufrufer kein `effect_class` übergeben; unbekannte Adapterfelder werden vor der Delegation abgewiesen. Für `navigate` darf er zusätzlich genau ein `navigation_target` an das kanonische Gateway weiterreichen. Snapshot-, Element-, Zielvalidierungs-, TOCTOU-, Audit-, Outcome- und Retry-Semantik bleiben vollständig Eigentum des kanonischen Browser-Gateways. Die GripSpec bindet beide Publikationsadapter an die Capability `browser_worker`; der generische `grip_run`-Dispatcher erzwingt die Capability pro Grip statt pauschal `terminal_execute`. So bleiben browserfähige Least-Privilege-Profile nutzbar, ohne Terminalautorität zu erhalten. `browser-semantic-act` bleibt zusätzlich mutating und am bestehenden Transport-Roundtrip-Gate. Damit kann ein bereits veröffentlichter `grip_run` einen neuen semantischen Browservertrag konsumieren, ohne einen neuen Plattform-Toolnamen abzuwarten, ohne CDP nach außen zu spiegeln und ohne einen zweiten Lifecycle- oder Browservertrag zu schaffen. Der direkte Toolname `grabowski_browser_worker_semantic` bleibt der kanonische MCP-Einstieg, sobald der jeweilige Connector-Katalog ihn tatsächlich publiziert.

Die Vertragskonzepte:

- **Interne BrowserObservation**: Ergebnis von `browser_semantic_observe()`. Sie enthält für Härtung und Adapterauflösung weiterhin den begrenzten Origin-/Titel-/Semantik-Fingerprint. CDP gewinnt die Rolle aus der Accessibility-Projektion und verwendet den begrenzten AX-Namen als Primärquelle. Nur bei leerem AX-Namen darf ein side-effect-freier, fail-closed Fallback Beschriftungsattribute aus `DOM.describeNode` und für die ausdrücklich zugelassenen Labelrollen gerenderten sichtbaren Text aus einem privaten `DOMSnapshot` ableiten. Formular-/Value-Subtrees, effektives `contenteditable`, versteckte, geclippte oder transparente Textpfade sowie malformed/mehrdeutige Snapshotdaten werden dabei ausgeschlossen. SVG-Text bleibt ohne einen eigenen SVG-Paint-Nachweis vollständig aus diesem Fallback ausgeschlossen; der private Snapshot selbst wird nicht projiziert. Der BiDi-Standby bildet dieselbe begrenzte öffentliche Rollen-/Namensprojektion aus DOM-/ARIA-Semantik. Weder Formwerte noch AX-`value`, HTML, Selektoren, Backend-Knoten-IDs, Frame-/Loader-IDs, Cookies oder Credentials werden ausgegeben.
- **Öffentliche SemanticObservation**: unmittelbare Projektion des Gateways. Sie enthält `worker_id`, opaken `snapshot_id`, `observed_at_unix`, `ready_state` sowie höchstens 80 Elemente mit opakem `element_id`, auf 64 Zeichen begrenzter semantischer `role` und dem bereits intern auf 160 Zeichen begrenzten semantischen `name`. Origin, URL, Titel, rohe Selektoren und interne DOM-/AX-Knoten-IDs bleiben draußen.
- **snapshot_id**: unveränderlich und opak (`bsid2_<hex>`). Er wird mit HMAC-SHA-256 über `worker_id`, Origin/Ladezustand/Titel, internen Frame-/Loader-/Navigation-History-Bezug und die begrenzte semantische Elementprojektion einschließlich ihrer nur intern gehaltenen Backend-Knotenidentitäten sowie bei aktivierbaren Links des privaten Ziel-Digests gebildet. Der HMAC-Schlüssel ist ein zufälliger 32-Byte-Schlüssel pro Browserworker. Dadurch ändert nicht nur Navigation oder Reload, sondern auch relevante semantische DOM-/ARIA-/Accessibility-Drift den Snapshot; ohne den privaten Worker-Schlüssel lässt sich kein gültiger Snapshot-Handle offline konstruieren.
- **element_id**: opaker, deterministischer Handle (`beid1_<hex>`), ebenfalls HMAC-SHA-256-gebunden an den privaten Worker-Schlüssel, `worker_id`, den exakten `snapshot_id` und den internen Elementfingerprint. Bei einem aktivierbaren Link gehört der private SHA-256 des aufgelösten HTTP(S)-Ziels zu diesem Fingerprint; der Digest selbst wird nicht öffentlich projiziert. Ein Handle aus einem anderen Worker oder Snapshot kann weder neu hergeleitet noch auf einen rohen Selektor zurückfallen und wird nicht als Ziel akzeptiert.
- **Handle-Schlüssel**: wird beim Start jedes Browserworkers zufällig erzeugt und ausschließlich als private Datei `.semantic-handle-key` mit Modus `0600` im Worker-Instanzverzeichnis gespeichert. Er erscheint nicht in BrowserObservation, Workerprojektion, Audit oder Git und wird bei jeder terminalen Browser-Cleanup-Passage explizit entfernt, während das nicht geheime Worker-Manifest im Instanzverzeichnis als Evidenz erhalten bleiben darf. Die Entfernung löscht ausschließlich den festen Key-Pfad und folgt einem dort ersetzten Symlink nicht. Dieselbe terminale Cleanup-Passage entfernt best-effort zurückgebliebene reguläre, private `.browser-semantic-<token>.json`-/`.mjs`-Dateien; passende Symlinks werden weder verfolgt noch gelöscht.
- **Upgrade-Grenze**: Browserworker, die bereits vor Einführung dieses Schlüsselvertrags gestartet wurden, besitzen keinen Handle-Schlüssel. Der semantische Pfad erzeugt für sie keinen Schlüssel nachträglich und führt keinen Transport aus, sondern scheitert explizit und fail-closed mit der Anweisung, einen frischen Browserworker zu starten. Damit entsteht durch ein Runtime-Upgrade keine neue versteckte Identitätsmutation in einem bereits laufenden Worker.
- **BrowserIntent**: abstrakte Aktionsart aus dem systemeigenen `BROWSER_ACTION_CATALOG` (`read_state`, `navigate`, `scroll_into_view`, `activate`, `submit_maulwurfx_proposal_e2e`). Effektklasse sowie Element- oder Navigationszielbedarf kommen ausschließlich aus diesem Katalog; der Aufrufer liefert keine Effektklasse. `activate` ist kanonisch publiziert; `submit_maulwurfx_proposal_e2e` ist in dieser Slice intern implementiert und testbar, bleibt aber bis zur separaten Runtime-Contract-Promotion ein gestagter Intent.
- **Navigationsziel**: `navigate` verlangt genau ein absolutes HTTP(S)-Ziel von begrenzter Größe. Whitespace/Kontrollzeichen, Backslashes, Userinfo, fehlender Host, fremde Schemes und ungültige Ports werden vor Workerzugriff, Intent-Audit und Effekt abgewiesen. Das Ziel wird weder in BrowserOutcome noch Audit oder Effect-Receipt im Klartext zurückgegeben. Stattdessen bindet ein worker-keyed HMAC-SHA-256-Zieldigest Intent- und Outcome-Audit an dasselbe Ziel; der private Worker-HMAC-Schlüssel bleibt geheim.
- **BrowserAction**: Intent, gebunden an `worker_id`, `snapshot_id` und bei elementbezogenen Aktionen an `element_id`. `scroll_into_view` und `activate` akzeptieren keinen CSS-Selektor; `navigate` akzeptiert keine Browser-Backend- oder CDP-Parameter. `activate` ist zusätzlich auf die serverseitig gebundene Rolle `link` beschränkt.
- **BrowserOutcome**: enthält `ok`, `result_code`, `effect_state`, angeforderten Snapshot-/Elementhandle, die tatsächlich beobachtete Pre-/Post-Snapshot-ID und eine frische, öffentlich redigierte `observation`.

Effektvokabular (`BROWSER_EFFECT_CONTRACTS`): `read`, `local_ui`, `network_navigation`, `bounded_external_submit`, `reversible_external`, `external_mutation`, `high_impact`. Dieser eine serverseitige Katalog ist die maschinenlesbare Quelle für Admission, Mutationsgate und Ambiguitätssemantik. Jede erfolgreiche `observe`-Operation liefert `semantic_catalog_ref` mit `schema_version`, `sha256` über die kanonische JSON-Form und den Intent-Namen. Die vollständige begrenzte öffentliche Projektion (`semantic_catalog`) kommt nur mit `include_catalog=true` auf `observe`; `act` lehnt den Parameter ab. Die Auslieferung ist zustandslos: kein Sitzungs- oder Cache-Zustand auf dem Server, ein Client erkennt am Digest selbst, ob seine Kopie noch gilt. Der Katalog ist reine Information; Effektklasse, Mutationsgate und Retry-/Readback-Regeln werden bei jedem `act` serverseitig neu geprüft, und jedes Ergebnis trägt weiter `effect_contract` und `retry_readback`. `read`, `local_ui` und `network_navigation` bleiben kanonisch publiziert. `bounded_external_submit` ist in dieser Slice intern ausschließlich für den serverfixierten maulwurfX-E2E-Prompt implementiert, bleibt aber bis zur separaten Runtime-Contract-Promotion in `BROWSER_EFFECT_CONTRACTS` fail-closed. `navigate` und das linkgebundene `activate` verwenden `network_navigation`; ausschließlich `submit_maulwurfx_proposal_e2e` verwendet `bounded_external_submit`. Beide mutierenden Klassen verlangen das Operator-Mutationsgate. Aktionsarten mit einer nicht publizierten oder nicht implementierten Effektklasse scheitern fail-closed, bevor ein Effekt versucht wird. `reversible_external`, `external_mutation` und `high_impact` bleiben unverändert gesperrt.

Jede Effektklasse trägt denselben konservativen Ambiguitätsvertrag: `retry_authorized=false`, `authoritative_readback_required=true` und `readback_grants_retry_authority=false`. Der konkrete Outcome ergänzt `effect_state` (`not_started`, `not_applicable`, `observed` oder `unknown`) und `retry_readback`. Bei `unknown` muss zuerst autoritativ gelesen werden; selbst ein erfolgreicher Readback macht aus dem verlorenen Intent keinen automatisch wiederholbaren Intent.

Zustandsbindung und TOCTOU-Schutz: `browser_semantic_act()` beobachtet unmittelbar vor einem Effekt den Worker und die begrenzte semantische Elementprojektion neu. Weicht der daraus berechnete `snapshot_id` ab, endet die Aktion mit `stale_snapshot`. Bei einer elementbezogenen Aktion muss anschließend der opake `element_id` innerhalb genau dieses frischen Snapshots wieder auflösbar sein; manipulierte oder workerfremde Handles enden mit `element_contract`. Der Adapter erhält ausschließlich die intern aufgelöste Elementbindung und den bestätigten Pre-State. CDP revalidiert dafür den Accessibility-/Backend-DOM-Knoten unmittelbar vor Wirkung. Der BiDi-Adapter erzeugt in seinem isolierten Realm pro Dokument stabile, private WeakMap-Knotenidentitäten, bindet diese in Snapshot und Elementhandle und liest das konkrete Element unmittelbar vor `scroll_into_view`/`activate` erneut; Rolle/Name bzw. Linkziel-Digest müssen weiterhin übereinstimmen. Drift zwischen Python-Precheck und Adaptereffekt endet auf beiden Wegen fail-closed als `stale_snapshot`.

Bei `activate` muss der opake Elementhandle zusätzlich auf ein Element mit Rolle `link` und einen bereits im Snapshot gebundenen privaten Linkziel-Digest zeigen. CDP liest Dokument-Base-URL und `href` über `DOM.getDocument`/`DOM.describeNode`; BiDi liest im isolierten Realm das reale `<a href>` mit `getAttribute`, kanonisiert dasselbe begrenzte absolute HTTP(S)-Ziel und hält im semantischen State ebenfalls nur dessen SHA-256. Direkt vor der Wirkung revalidiert jeder Adapter seine eigene interne Elementidentität und verlangt Digestgleichheit; reine `href`-Drift führt daher zu `stale_snapshot`. Beide Pfade rufen bewusst weder `.click()` noch Mouse-/DOM-Events auf. Damit werden Click-Handler, Formularwirkungen und generische UI-Aktionen nicht mitautorisiert; das Klartext-Linkziel bleibt außerhalb Public Outcome und Audit. Erst danach läuft das intern gehaltene Ziel durch die jeweilige backend-private Navigation.

Für `navigate` wird derselbe bestätigte Pre-Snapshot verwendet. Der private Adapter revalidiert zuerst den vollständigen internen Pre-State. CDP führt anschließend `Page.navigate` plus seine bestehende Frame-/Loader-/Same-Document-Korrelation aus. BiDi führt `browsingContext.navigate(wait="complete")` aus, **vertraut diesem ACK aber nicht als Outcome**, sondern pollt anschließend die eigene gebundene semantische Projektion bis `ready_state=complete` und ein gegenüber dem Pre-State veränderter Zustand beobachtet wurde. Ein identischer Zustand kann auf keinem Backend `observed` werden. Erst der geänderte autoritative Post-State erzeugt die neue gebundene `BrowserObservation`. Transportverlust oder fehlgeschlagener Readback nach abgesendetem Navigationskommando endet auf beiden Wegen fail-closed mit `effect_state=unknown`, ohne Retry-Autorität; unmittelbare Pre-State-/Elementdrift endet dagegen vor dem Navigationskommando als `stale_snapshot`/`not_started`. Auch ein späterer erfolgreicher Readback nach unbekanntem Effekt autorisiert keinen automatischen Retry.

### Audit und Receipt

`observe` schreibt einen begrenzten Outcome-Satz. Eine implementierte mutierende `act`-Operation schreibt vor dem Effekt zusätzlich einen Intent-Satz. Scheitert dieser Intent-Append, beginnt der Browser-Effekt nicht und das Ergebnis lautet `audit_unavailable`. Scheitert erst der Outcome-Append nach einem möglichen Effekt, bleibt der beobachtete oder unbekannte Effektzustand erhalten, `audit.outcome.recorded=false` und Retry-Autorität bleibt ausdrücklich gesperrt.

Die semantischen Audit-Sätze enthalten ausschließlich Worker-ID, Semantic-Operation/Intent, serverseitige Effektklasse, `ok`/`result_code`, `effect_state`, Retry-/Readback-Zustand, bei caller-seitig adressierter `navigate`-Navigation den worker-keyed Navigationszieldigest und die zur Korrelation nötigen opaken Snapshot-/Elementhandles. Bei `activate` bindet stattdessen der bereits auditierte opake `element_id` das Intent-Ziel; dieser Handle ist bereits an den privaten Linkziel-Digest gebunden. Weder Digest noch intern aufgelöste `href` werden als zweite öffentliche Zielautorität veröffentlicht. Sie enthalten weder Klartext-URL noch ein `name`-Feld, Origin, Titel, sonstigen Browserinhalt, Formwerte, Selektoren oder Backend-IDs. Der zentrale Effect-Receipt übernimmt ebenfalls nur Digests und Korrelationsevidenz, nicht die öffentliche Observation. Der Gateway-Return darf dagegen den begrenzten semantischen Namen liefern.

Für Dummies: Der Agent bekommt nicht mehr „klicke/rolle auf `#foo`“, sondern sinngemäß „Element `beid1_…`, Rolle Button, Name Weiter“. Diese ID funktioniert nur für genau den Browserworker und genau den beobachteten Seitenzustand. Ändert sich die Seite, wird die alte ID unbrauchbar statt versehentlich ein anderes Element zu treffen.

### Nichtbehauptungen dieser Slice

- Es wird **keine** generische externe Übermittlung implementiert. `reversible_external`, `external_mutation` und `high_impact` bleiben fail-closed. Die gestagte Submit-Ausnahme `submit_maulwurfx_proposal_e2e` ist exakt auf `https://grok.com`, das snapshot-gebundene Textfeld `Ask Grok anything`, ein leeres editierbares Feld, einen serverfixierten Prompt ohne Caller-Text und CDP begrenzt; sie ist in dieser Slice noch nicht im kanonischen Runtime-/Operatorvertrag freigeschaltet. Selbst nach erfolgreicher Enter-Übermittlung bleibt `effect_state=unknown`; erst der separate maulwurfX-Finding-Sink ist autoritativer Readback. Ein Retry wird daraus niemals automatisch autorisiert.
- Es werden keine Formularwerte oder Accessibility-`value`-Felder projiziert. Semantische Namen werden ausschließlich begrenzt als Beschriftung im unmittelbaren Gateway-Return ausgegeben; daraus folgt keine Behauptung, dass beliebiger Seitentext generell nicht sensibel sein kann. Audit-Sätze bleiben namens- und inhaltsfrei. Der private Handle-Schlüssel selbst wird nie an den semantischen Aufrufer ausgegeben.
- Die öffentliche Elementliste ist bewusst begrenzt und auf ausgewählte öffentliche semantische Rollen beschränkt. CDP bezieht die Rollen aus Accessibility und die Namen primär aus AX; nur ein leerer AX-Name darf den oben beschriebenen begrenzten privaten DOM-Fallback auslösen. BiDi nutzt eine eng definierte DOM-/ARIA-Abbildung. Die veröffentlichte Liste ist ein relevanter semantischer DOM-Fingerprint, **kein** vollständiger Byte-für-Byte-DOM-Snapshot und keine Behauptung vollständiger Sichtbarkeits- oder Layoutidentität; der für den CDP-Fallback intern erfasste `DOMSnapshot` bleibt vollständig außerhalb der öffentlichen Projection und des Audits.
- `navigate` behauptet weder vollständiges Laden noch Erreichen eines bestimmten Seitentitels oder DOM-Zustands. Ein erfolgreicher Outcome belegt nur den korrelierten Navigations-ACK und den konkret beobachteten frischen Post-Command-Snapshot; dessen `ready_state` darf weiterhin einen laufenden Ladevorgang zeigen. Navigation garantiert insbesondere nicht die Abwesenheit serverseitiger GET-Wirkungen. Dasselbe gilt für `activate`, das ausschließlich das intern am gebundenen `<a>` gelesene HTTP(S)-Ziel navigiert und weder JavaScript-Click-Handler noch Formularaktionen ausführt. `scroll_into_view` wirkt nur lokal auf ein zuvor beobachtetes, opak gebundenes Element.
- `grabowski_browser_worker_stored_form_action` bleibt unverändert: eigenes Node-Skript, eigene Bestätigungs-/Origin-/Remote-IP-Prüfungen und eigene Result-Codes.
- Das Gateway exponiert weiterhin ausschließlich `observe` und `act`; `navigate` und `activate` sind backend-neutrale, kanonisch publizierte Act-Intents. Console, Network und Screenshot bleiben außerhalb dieser Slice. CDP bleibt der kanonische Chrome-Primärtransport; WebDriver BiDi ist ausschließlich der explizit qualifizierte Pre-Effect-Standby. Beide bleiben Implementierungsdetails und sind kein Teil des semantischen Public Contracts.
- `read_state` führt keinen zweiten Effekt-Roundtrip aus; die Pre-Action-Beobachtung dient zugleich als Post-Action-Beobachtung.
- Bedienhinweis: Ein erfolgreiches `act` liefert bereits die autoritative Post-Action-Beobachtung (`post_action_snapshot_id`, `observation`). Für die nächste Aktion diesen Snapshot weiterverwenden statt erneut `observe` aufzurufen. Ein neues `observe` ist nur nötig, wenn das Ergebnis keine Post-Action-Beobachtung trägt oder `retry_readback.authoritative_readback_required` gesetzt ist.
- Eine reine Scrollbewegung kann denselben Snapshot vor und nach dem Effekt behalten, weil Scrollposition und Layoutkoordinaten absichtlich nicht Teil des semantischen Fingerprints sind.

## WebDriver BiDi: Chrome-Standby und Firefox-Shadow

Chrome/WebDriver BiDi besitzt jetzt einen **engen Produktionsadapter**, aber ausschließlich in der Rolle `qualified-pre-effect-fallback`. Firefox/WebDriver BiDi bleibt dagegen unverändert **kein** Browser-Worker-Backend. `BROWSER_CONTROL_PLANE_FUTURE_ADAPTERS` beschreibt weiterhin ausschließlich diesen noch nicht produktiven Firefox-Pfad.

Der Chrome-Standby wird nicht durch eine allgemeine Adapterwahl aktiviert. `grabowski_browser_worker_start` bleibt standardmäßig CDP. Nur die optionale Angabe von `chromedriver_executable` armiert einen **startup-only Standby** innerhalb desselben synchronen Startvorgangs. Dabei gelten folgende Invarianten:

- die Option ist ausschließlich für Chrome Stable mit ephemerem Profil zugelassen;
- zusätzliche Chrome-Launch-Args müssen vollständig zur engen effektfreien Allowlist gehören; URL-Argumente, `--app=...` und alle sonstigen nicht klassifizierten Startoptionen werden **vor dem Primärstart** abgewiesen;
- Grabowski startet intern zuerst den normalen Chrome/CDP-Worker und prüft dessen `/json/version`-Readiness streng auf `127.0.0.1` und den exakt geleasten Port;
- ist CDP ready, wird nur dieser kanonische Primärworker zurückgegeben und BiDi nicht gestartet;
- ist CDP vor Worker-Rückgabe nicht ready, wird der noch private Primärversuch zuerst terminalisiert; seine Port-Lease muss vollständig frei und der CDP-Endpunkt anschließend unerreichbar sein; andernfalls endet der Start fail-closed;
- erst danach darf ein **neuer** `chrome-webdriver-bidi`-Worker auf demselben Port entstehen;
- `chromedriver` muss ein ausführbares, ownergebundenes, nicht gruppen-/weltbeschreibbares lokales Binary aus der expliziten Konfiguration oder dem begrenzten Selenium-Cache sein;
- ChromeDriver-HTTP und die zurückgegebene BiDi-WebSocket-URL müssen exakt denselben geleasten Loopback-Port und dieselbe Session-ID verwenden.

Der Primärworker wird während dieser Entscheidung niemals an den Caller herausgegeben. Dadurch kann zwischen Primärstart und Fallbackentscheidung weder ein Semantic-/Stored-Form- noch ein roher CDP-Caller-Effekt stattfinden. Nach Rückgabe eines Workers gibt es **keine** Fallback-API, kein Backend-Rebinding, keinen Snapshot-/Handle-Transfer und keinen zweiten Versuch auf BiDi. Insbesondere kann ein späteres `outcome_unknown` niemals Eingabe dieses Startpfads sein.

Die private BiDi-Sessionidentität liegt nur in `.webdriver-bidi-session.json` mit Modus `0600` im ephemeren Worker-Instanzverzeichnis. Public Worker Projection und Audit zeigen ausschließlich Adapter-ID, Protokoll, Auswahlrolle und die vorhandenen begrenzten Control-Plane-Metadaten; Session-ID und WebSocket-URL bleiben privat. Terminalisierung beendet die gesamte systemd-Control-Group, entfernt Profil und private Sessiondatei und gibt ausschließlich die worker-eigenen Port-/Profil-Leases frei.

### Bestehender Firefox-/BiDi-Shadow

Für Firefox und für unabhängige Vergleichsevidenz bleibt der separate **Shadow-Benchmark** (`tools/browser_bidi_shadow_benchmark_core.py` plus `tools/browser_bidi_shadow_benchmark.py`) bestehen. Er liegt außerhalb der öffentlichen MCP-/Grip-Surface und darf weder Session-, Profil-, Lease-, Outcome- oder Auditautorität der produktiven Browser-Control-Plane ersetzen noch eine Produktionsaktion auslösen.

Der Shadow-Vertrag ist absichtlich enger als der Produktionsadapter:

- geckodriver und Firefox werden als explizite lokale Executable-Pfade übergeben; der Runner installiert nichts systemweit und fügt keine neue Python-Runtime-Abhängigkeit hinzu;
- der Runner besitzt absichtlich keine zweite Lease-Autorität: der aufrufende Operator bindet HTTP-Port, WebSocket-Port und Work-Root vor dem Start; Live-Proben laufen als dauerhafte Grabowski-Task statt innerhalb der synchronen Operator-Surface, damit Browserkindprozess und Ressourcen denselben terminalen Lifecycle besitzen;
- WebDriver HTTP und BiDi WebSocket werden hart an `127.0.0.1` gebunden;
- Firefox läuft headless mit einem temporären Profil unter einem caller-eigenen Work-Root; geckodriver läuft in einer eigenen Prozessgruppe, die beim Closeout inklusive Eskalationspfad vollständig beendet wird;
- die Probe verwendet eine deterministische lokale `data:`-Seite und liest über BiDi ausschließlich `browsingContext.getTree`, `browsingContext.navigate` und `script.evaluate`;
- verglichen wird nur die kleine semantische Projektion `ready_state` plus geordnete `role`/`name`-Elemente gegen eine caller-gelieferte kanonische Referenz;
- Session-ID wird im Report nur als SHA-256 ausgegeben, die WebSocket-URL gar nicht; Timings sind Messwerte des Kandidatenpfads und keine statistische Performance- oder Produktionsparitätsaussage;
- Fehler enden `failed_closed`, `retry_authorized=false`; ein negativer Lauf beweist weder dauerhafte Transport-Unverfügbarkeit noch eine Berechtigung zum Retry oder Cutover.

### BiDi-Shadow-Matrix

`tools/browser_bidi_shadow_matrix.py` bleibt ebenfalls tooling-only. Sie führt Chrome/WebDriver-BiDi und Firefox/WebDriver-BiDi wiederholt gegen exakt dieselbe kleine Semantikreferenz aus; die Chrome/CDP-Referenz wird bewusst von außen geliefert und über einen externen Receipt-Digest gebunden. Die Matrix selbst besitzt weiterhin **keine** Routing-, Fallback- oder Produktionsautorität, auch wenn Chrome/BiDi inzwischen einen separat gehärteten Produktions-Standby besitzt.

- Chrome, ChromeDriver, Firefox und geckodriver werden ausschließlich als explizite Executable-Pfade übergeben; der Runner lädt oder installiert nichts.
- Beide WebDriver-Server sind loopback-only; temporäre Profile und alle Browser-/Driver-Prozesse gehören zum Lifecycle des jeweiligen Benchmark-Tasks.
- Eine Matrix umfasst 1 bis 5 Wiederholungen je Engine. Einzelmessungen sowie Min/Median/Max bleiben advisory.
- Jeder Einzelrun muss dieselbe normalisierte Projektion und denselben Semantikdigest wie die gelieferte Chrome/CDP-Referenz erreichen; ein Mismatch endet fail-closed.
- Die Matrix kann weder einen unbekannten Effekt wiederholen noch Firefox zum Produktionsbackend machen oder den Chrome/CDP-Default ändern.

Aktueller Produktionsvertrag:

- **Primary:** Chrome Stable / CDP;
- **Qualified Standby:** Chrome Stable / WebDriver BiDi, nur nach dem oben beschriebenen Pre-Effect-Proof;
- **Diversity/Shadow:** Firefox / WebDriver BiDi;
- **kein Auto-Router** und kein Fallback nach möglicher Wirkung;
- `retry_authorized=false` und autoritativer Outcome-Readback bleiben backendunabhängige Invarianten.

## Runtime-Grenze dieses Changes

Die Repository-Implementierung aktualisiert Worker/Gateway-Code, den privaten Chrome/BiDi-Transporthelper, den kanonischen Runtime-Source-Set, fokussierte Tests und dieses Dokument. Der normale Chrome/CDP-Start bleibt API- und Default-kompatibel; die neue Wirkung ist ausschließlich der explizit gebundene Standby-Start.

Der Repository-PR selbst erzeugt keine Runtime-Wirkung. Die Slice ist erst nach dem revisionsgebundenen Merge **und** der anschließenden Live-Abnahme auf dem exakt gemergten Grabowski-Head abgeschlossen. Die Live-Abnahme muss mindestens belegen:

1. Deployment auf den exakten gemergten Grabowski-Head;
2. den normalen Start mit armiertem `chromedriver_executable`, wobei ein kontrollierter Readiness-Negativfall **innerhalb des noch privaten Startvorgangs** den CDP-Primärversuch terminalisiert, Portfreigabe und Endpunkt-Abwesenheit liest und erst danach `chrome-webdriver-bidi` auf demselben Port startet;
3. den Gegenbeleg, dass derselbe armierte Start bei gesundem CDP ausschließlich `chrome-cdp` zurückgibt und keinen BiDi-Worker erzeugt;
4. auf diesem Standby `observe → navigate → frische Observation → linkgebundenes activate → stale replay`, wobei erfolgreiche Navigationen `observed` und der alte Handle `stale_snapshot/not_started` liefern;
5. einen Negativbeleg, dass nicht effektfreie Start-Args, nicht terminalisierbarer privater Primärversuch, verbliebene Port-Lease oder noch erreichbarer CDP-Endpunkt den Standby-Start fail-closed verhindern;
6. terminalen Stop und exakte Freigabe aller Worker-Port-/Profil-Leases sowie Entfernung der ephemeren BiDi-Sessiondatei;
7. gesunden Runtime-/Contract-Readback ohne Änderung des Chrome/CDP-Defaults und ohne Firefox-Promotion.

Deployment und Live-Abnahme laufen ausschließlich über die dafür vorgesehenen typisierten Grabowski-Operatorpfade. Die Slice autorisiert keinen automatischen Router, keinen Backendwechsel innerhalb eines Workers, keinen Retry nach `outcome_unknown`, keine Änderung des Desktop-Default-Browsers, keine Nutzung des menschlichen Standardprofils und keine Exposition von CDP/WebDriver/BiDi über Loopback hinaus.

### Bounded selection on large CDP pages

The semantic MCP operation accepts an optional `observation_filter` object
with `role` and/or `name_contains`. This is a selection of the existing
bounded, public semantic names, not a CSS selector, DOM query, JavaScript
expression or protocol method. For example, observe with
`{"role":"textbox","name_contains":"Quellen"}` or
`{"role":"link","name_contains":"Titan"}`. The output is still at most 80
elements. The adapter checks at most 8192 eligible candidates in a selected
observation; a scan-limit or transport failure is not an authoritative empty
result. Native CDP AX `searchbox` maps to the existing `textbox` role, with
unchanged DOM input type and effect checks.

The selected slice, normalized filter and navigation identity are bound by
the same worker-private snapshot MAC. Pass the same filter when acting on
the returned snapshot/element handles. Both the gateway and the adapter
freshly revalidate the selected observation, followed by immediate exact
element revalidation. A scoped observation is not a statement about all
other page elements. Default observations and their handle bindings remain
unchanged apart from recognition of native search inputs. No field value,
raw selector or filter text is added to the public result or audit. A
selected WebDriver-BiDi observation is explicitly unsupported until that
adapter has an equivalent independently tested implementation; there is
no silent fallback to a different or unfiltered scope.

For explicitly requested visible page text, use **observe only** with
`{"role":"text","expected_origin":"https://example.com"}` and optionally
`name_contains`. This is a bounded CDP projection of rendered text nodes
from the exact top-level origin, using the existing visibility and
value-bearing/contenteditable subtree checks. It does not expose AX names
or values, hidden text, embedded documents, raw DOM, selectors, cookies or
browser storage. Ordinary observations do not include these text nodes.
One DOM/layout snapshot supplies both text identity and text evidence.
The snapshot document must match the browser's main-frame identity and
exact requested origin; only that frame's designMode is checked before
and after capture. Other frames and the accessibility tree are not needed
for this text-only projection. The adapter returns at most 80 labels of at
most 160 characters and checks at most 512 candidate text layout nodes.
Every returned label retains the visibility, geometry, paint and sensitive
ancestor proofs. Unprovable individual candidates are omitted, not exposed. Snapshot proof decodes only visibility/value-bearing attributes and their
values. Chromium uses -1 for an empty attribute value; presence still blocks
empty hidden, inert and editable attributes. Invalid names or required values
remain unverified. Unrelated attribute values cannot invalidate an ancestor.
Repeated layout rows for a DOM node are ambiguous:
only text candidates depending on that node are omitted. Invalid row indices
or inconsistent layout arrays still fail the observation.
The public text-only observation includes
`text_coverage: {inspected, unverified, truncated}`. A nonzero
`unverified` or true `truncated` explicitly means partial coverage, including
when zero labels were returned. Neither those omissions nor an empty
filtered result establish absence of matching content. Origin/navigation
drift and unavailable snapshot, root or layout structure still fail the
whole observation; the latter three report content-free result categories.
The existing opaque element/snapshot identifiers cannot authorize an
action with a text filter. Use a separate ordinary observation for any
explicitly authorized interaction. Browser audit remains content-free.
This projection is not a full conversation export or a completeness claim;
application pagination, virtualization and the observation bounds still
apply.

An action can change an element outside the selected slice without changing
that slice's snapshot. For example, `press_enter` on a textbox can produce
search results while the textbox-only projection remains identical. Such an
uncorrelated outcome stays `outcome_unknown`, not a successful dispatch ACK.
Perform a fresh read-only observation with the appropriate result filter
(e.g. `{"role":"link","name_contains":"Titan"}`) before forming a new
explicit intent. Do not repeat Enter merely because the previous action is
uncorrelated; the new observation does not grant retry authority or
retroactively certify the earlier action. The Node and gateway regression
tests cover this distinction, including the exactly-once dispatch and
independent result snapshot.


## Native Formularzustände (Issue #1966)

Die kanonische CDP-Implementierung ergänzt `set_native_value` und
`verify_native_value`. Beide nutzen den bestehenden semantischen Gateway;
es gibt keinen zweiten Browser-Stack, keine frei übermittelten DOM-Selektoren
und keine neue Session-Datenbank. Der Origin-gebundene Filter muss genau
`role`, `name_contains` und `expected_origin` enthalten; bei diesen Aktionen
muss genau ein Element mit exakt diesem normalisierten Namen existieren.
Snapshot und Elementhandle dürfen gemeinsam entfallen: Der Gateway löst sie
serverseitig auf und prüft sie vor der Ausführung erneut. Beispiel:

    operation: act
    action_kind: set_native_value
    observation_filter:
      expected_origin: https://example.com
      role: combobox
      name_contains: Visibility
    text_value: Private

Ein nachfolgendes `verify_native_value` mit denselben Parametern prüft die
tatsächliche Gleichheit, nicht den CDP-Dispatch. Die Sollwerte werden nicht
im öffentlichen Browser-Readback ausgegeben. Ein bereits korrekter Zustand
erzeugt keine zusätzlichen Events. Unterstützt sind native Einzel-Selects
mit eindeutigem Optionslabel, Text/textarea, native Datum-/Zeitvarianten,
number/range, Checkboxen (true/false) und Radio-Auswahl. Deaktivierte,
schreibgeschützte, sensible, mehrdeutige oder nicht unterstützte Felder
werden abgewiesen. Native Constraints werden vor Text-/Zahlen-/Datumssetzung
an einem isolierten Probe-Element und danach am Feld geprüft. Ein
ausgetauschtes Element, ein unerwarteter Wert oder eine veränderte
Formular-, Typ-, Label- oder Optionsbindung nach Events ist kein Erfolg.
Ein in der isolierten CDP-Welt gebundener Readback prüft dieselben lokalen
Objektidentitäten bis zum Ergebnis; es wird kein zweites Event auf eine
veränderte Bindung ausgelöst. Es gibt keine automatische Wiederholung.

Die neue Effektklasse `form_field_mutation` verlangt die vorhandene
Operator-Mutationsberechtigung: input/change können etwa Autosave auslösen.
`verify_native_value` ist lesend. Eine Feldaktion autorisiert kein Submit
und bestätigt keinen fachlichen serverseitigen Geschäftszustand. BiDi bleibt
auf seine bisher qualifizierte Abdeckung beschränkt; diese neue
Formularfunktion ist dort nicht implementiert. Mehrfach-Select,
Custom Widgets, allgemeine Submit-Autorisierung und produktiver
End-to-End-Nachweis sind getrennte offene Abnahmepunkte. Der Test
`NativeFormChromiumTests` läuft mit echtem Chrome und Node bei
`GRABOWSKI_REAL_BROWSER_TEST=1` auf einer isolierten Loopback-Testseite.

## Native Audio-Downloads (Issue #1949)

Die CDP-Slice stellt `download_audio` im bestehenden semantischen Gateway bereit.
Ein Aufruf benötigt den expliziten, frischen Snapshot und Elementhandle sowie
denselben Filter mit `expected_origin`, `role` (`button` oder `menuitem`)
und `name_contains`. Nur genau ein Element mit exakt diesem Namen ist zulässig;
mehrdeutige oder veraltete Ziele werden nicht automatisch gewählt. Es gibt
keine freie URL-, Pfad-, CDP- oder Selektor-Eingabe für diese Aktion. Native
Formular-Submit-/Reset-Elemente werden nicht als Download betätigt.

Alle mutierenden semantischen Aktionen und der bestehende Stored-Form-Pfad
verwenden dieselbe workergebundene `component:browser-action:<worker-id>`-
Reservierung. Der Download nutzt die vorhandene Page-CDP-Verbindung, aktiviert
`allowAndName` nur für den gewählten Transfer und akzeptiert genau einen
Downloadbeginn aus dem gebundenen Top-Level-Frame und derselben Origin
(einschließlich origin-gebundener Blob-URLs). Das Element und die
Navigationsidentität werden nach dem Aktivieren unmittelbar erneut geprüft.
Browser-Ereignisse werden nicht samt URLs oder Dateinamen ausgegeben.
Mehrdeutige, abgebrochene und übergroße Transfers werden nicht als Artefakt
freigegeben. Die Download-Erlaubnis wird nach dem Transfer deaktiviert;
ein realer Chrome-Test hat zudem bestätigt, dass die ausdrückliche
Download-Override beim Trennen der CDP-Verbindung entfällt.

Pro Worker gibt es genau einen privaten Audio-Slot im bestehenden
Worker-Instanzverzeichnis, keinen zweiten Medien-State. Nur eine reguläre,
eigene, nicht verlinkte Datei mit GUID-Namen, privatem Modus, maximal 32 MiB,
passender Ereignisgröße und Ogg-Opus-Identifikationsheader wird nach
Größen- und Identitätsreadback samt SHA-256 als lokales Artefakt zurückgegeben.
Die Headerprüfung ersetzt keinen Decoder. Das Limit ist eine
Fortschritts-/Artefaktgrenze, **keine harte Dateisystemquota**.
Der Caller verwendet das exakte Artefakt lokal (z. B. kanonisches
`audio.transcribe`), prüft dessen Digest und beendet danach den Worker.
Der Slot wird beim bestätigten Workerabschluss entfernt; persistente
Browserprofile bleiben erhalten. Ein unbekannter Effekt löst keine
Wiederholung aus, sondern die reguläre Beendigung des eigenen Workers.
Bei unbestätigter Beendigung bleibt die Aktionsreservierung bis zu ihrer
regulären Ablaufgrenze erhalten.

Diese erste Slice unterstützt nur Ogg-Opus und eindeutig ausgewählte sichtbare
Bedienelemente. Sie behauptet weder allgemeine Dateiformatunterstützung noch
eine vollständige kontextuelle Auswahl gleichnamiger Nachrichten oder einen
produktiven privaten WhatsApp-Medienabruf. Kein Cloud-ASR, keine
Kontohistorien-/Credential-Extraktion und keine zusätzliche Browserinstanz.

## Sichtbarer Kontext für gleichnamige Bedienelemente (Issue #1949)

Der vorhandene CDP-Filter kann zusätzlich `context_scope_role` und
`context_text_exact` gemeinsam annehmen. Beide sind nur mit exakter Origin,
Rolle `button` oder `menuitem` und benanntem Ziel zulässig. Unterstützte
Scopes sind `group`, `row`, `listitem` und `article` (explizite Rolle oder
entsprechende native Semantik). Es wird keine beliebige DOM-Struktur erraten.
Ein Ziel und genau ein unabhängig sichtbarer Text-Leaf müssen im selben
nächstgelegenen unterstützten Scope des Top-Level-Dokuments liegen. Ein
verschachtelter Scope darf nicht als Kontext eines äußeren Controls dienen,
auch wenn seine Rolle anders ist. Kein Kontext aus editierbaren, versteckten
oder nicht belegbaren Texten; keine Caller-Selektoren oder Backend-IDs.
Der Anker muss kürzer als das 160-Zeichen-Ausgabelimit sein, damit ein
abgeschnittener längerer Text nicht als exakter Treffer gilt. Auch das
Zielcontrol muss im Layout sichtbar und nicht durch Vorfahren abgeschnitten sein.

Die Scope- und Textnode-Identität bleiben privat und sind Teil des bestehenden
Snapshot-HMAC. Vor `click_button` oder `download_audio` wird der exakt gleiche
Filter mit Snapshot und Elementhandle erneut gebunden; genau ein Ziel mit
exaktem Namen ist erforderlich. Unmittelbar vor Dispatch wird der Kontext
nochmals gelesen. Kontextgebundenes Klicken darf keine nativen Formular-
Submit-/Reset-Controls betätigen. Es erweitert keine sonstige Aktionsautorität.
Ein unklares Ergebnis ist keine Wiederholungsfreigabe. BiDi bleibt unverändert
und unterstützt diesen Filter nicht. Weder der Kontexttext noch private
Node-Identitäten werden in die Audit-Ausgabe oder öffentliche Beobachtung
übernommen. Die Anwendung kann beliebige Custom-Controls implementieren;
ein eindeutig identifiziertes Menü ist keine allgemeine externe Schreibfreigabe.


## Persönlich gestartetes Chrome: zustimmungsgebundener Anschluss (#1966)

Die bestehende Browser-Control-Plane unterstützt als zusätzliche Betriebsart
`grabowski_browser_worker_start(attach_origin="https://example.test")`.
Es entsteht keine zweite Browserinstanz und kein weiterer öffentlicher
CDP-/MCP-Endpunkt. Chrome 144+ muss mit seiner nativen Freigabefunktion
gestartet sein; Referenz: [Chrome DevTools MCP – AutoConnect](https://github.com/ChromeDevTools/chrome-devtools-mcp/blob/main/docs/advanced-usage.md).

1. Der Eigentümer öffnet seinen vorbereiteten persönlichen Arbeitsbrowser
   aus der gemeinsamen nativen Chrome-Installation und meldet sich selbst an.
   Das fest gebundene Datenverzeichnis ist
   `~/.local/share/grabowski/personal-chrome`, nicht ein Managed-Operator-
   Profil und nicht das normale Desktopprofil.
2. Er aktiviert die native Remote-Debugging-Funktion auf
   `chrome://inspect/#remote-debugging` und öffnet genau einen gewöhnlichen
   Tab der gewünschten HTTP(S)-Origin. Die Anmeldung und jede Chrome-
   Verbindungsfreigabe bleiben persönliche Handlungen.
3. Grabowski startet ausschließlich den Connector. `attach_origin` ist mit
   allen Browser-Startargumenten einschließlich Profil, Executable, Port und
   ChromeDriver unvereinbar. Der übliche begrenzte Worker-Zeitrahmen gilt nur
   für die Verbindung.
4. Die Prozess-, Profil-, Listener- und Locator-Identitäten werden geprüft;
   der native Browser-WebSocket wird nur einmal aufgebaut. Erst nach
   bestätigtem Chrome-Protokollhandshake und eindeutiger Zielsession ist der
   Connector `ready`. Bis dahin bleibt jede semantische Aktion gesperrt.
   Der private, authentifizierte Status ist bereits während des Aufbaus
   verfügbar. `pending-handshake` bedeutet, dass der WebSocket noch nicht
   geöffnet ist. Das sagt nichts über eine Ablehnung oder einen sichtbaren
   Dialog aus. Danach unterscheiden `pending-verify-upgrade`, `pending-version`,
   `pending-discovery`, `pending-attach` und `pending-target` die erneute
   Identitätsprüfung, Protokollantwort, Zielsuche, Anbindung und Rückprüfung.
   In der Handshake-Phase bezeichnet `upgrade-timeout` die abgelaufene
   Wartezeit auf Antwortheader, `upgrade-forbidden` eine HTTP-403-Antwort,
   `upgrade-http` andere HTTP-Fehler, `upgrade-refused` einen abgelehnten
   Verbindungsaufbau und `upgrade-reset` einen Verbindungsreset.
   Ohne eindeutige Transportdiagnose bleibt es bei `browser-transport`.
   Keiner dieser Befunde beweist, wer einen Dialog bedient hat.
   Die Freigabe gehört zur ursprünglichen Verbindung. Ein erneuter Start
   für dieselbe Origin verwendet den laufenden Worker mit seiner Restlaufzeit.
   Die Wartezeit endet mit Transportabbruch, Verifierverlust, Stop oder
   Ablauf der ursprünglichen Unit. Die Protokollfrist für die Versionsantwort
   beginnt erst nach dem Upgrade. Ein Dialog für eine beendete Verbindung
   kann keinen späteren Worker freigeben. Vor einem neuen Anschluss den
   terminalen Status und die Freigabe von Profil und Port prüfen.
5. Die vorhandenen snapshotgebundenen Beobachtungen und semantischen Aktionen
   arbeiten über dieselbe private Verbindung, an exakt einem Tab und einer
   Origin. Tabwechsel, Origin-Drift, Ablehnung, Widerruf, Timeout und
   Verbindungsfehler werden nicht durch einen automatischen Neuanschluss
   kompensiert. Keine Raw-CDP-Oberfläche, keine gespeicherten Formularaktionen,
   kein Audio-Download und keine Kopie von Credentials oder Cookies.
6. `grabowski_browser_worker_stop` stoppt nur den Connector und gibt dessen
   Ressourcen nach terminalem Readback frei. Das persönliche Chrome-Profil,
   der Browserprozess und die Anmeldung bleiben bestehen. Für einen neuen
   Anschluss ist erneut Chromes reguläre Verbindungsfreigabe erforderlich.

Der Anschluss bleibt an die bestehende hochriskante `browser_worker`-
Berechtigung und den semantischen Effektvertrag gebunden. Die konkrete
Betriebsart wird in der Control-Plane als `managed-runtime-connection`
mit `browser_owned_by_worker=false` ausgewiesen; sie ist keine neue
allgemeine Autorisierungsklasse. Die Kontrolle über die persönliche
Sitzung ist ausdrücklich von der nativen Zustimmung und der festen
Profil-/Tab-Bindung abhängig.

Die kontrollierten Protokollfixtures belegen keine echte Chrome-Freigabe
oder erfolgreiche Kontoanmeldung. Produktive Abnahme erfordert zusätzlich
die vom Eigentümer persönlich eingerichtete und freigegebene echte Sitzung,
eine begrenzte semantische Aktion mit frischer Beobachtung und die
nachgewiesene Trennung ohne Beendigung des Browsers.

### Partial button-name observations

A strict name scan can fail when another control has no verifiable label.
For a non-contextual button observation only, the gateway can then verify
positive matches in a fresh bounded role scan within the remaining timeout.
It checks the requested origin again, excludes unrelated labels and refuses
a saturated list. A missing match with uncertain labels yields
`name_incomplete`, never evidence of absence. A positive result carrying
`name_coverage.read_only` proves neither uniqueness nor actionability.
Its handles are cryptographically separate from actionable snapshots.
Actions still require a fresh strict observation. Origin-bound heading
queries are also supported for identifying the current page.
