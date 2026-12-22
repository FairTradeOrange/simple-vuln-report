# Nessus Scan Report

Der Generator erstellt aus einem Nessus-Export einen statischen HTML-Report. Er dient zur Sichtung eines Scanlaufs und zum Ableiten von Maßnahmen pro Host oder Plugin.

- **Scan overview** zeigt die Schweregradverteilung, betroffene Assets und die nach Priorität sortierten Plugins.
- **Asset overview** lässt sich nach Hostname, IP und Betriebssystem durchsuchen. Die Hostansicht zeigt die Scanmetadaten, beobachtete Endpunkte und die einzelnen Befunde.
- **Vulnerability overview** gruppiert nach Nessus-Plugin-ID und unterstützt die Suche nach CVE, Plugin-ID, Name oder Familie. Die Pluginansicht zeigt betroffene Hosts, Endpunkte, Schweregrade und gegebenenfalls Handlungsempfehlungen aus dem Export.
- **Remediation Overview** bündelt die im Export genannten Maßnahmen und verlinkt auf die zugehörigen Befunde.

## Start

Das Projekt benötigt Python 3.14 oder neuer. Mit [uv](https://docs.astral.sh/uv/) kannst du im Projektordner die festgelegten Paketversionen installieren und einen Beispielreport erzeugen.

```bash
uv sync --locked
uv run --locked nessus-scan-report input_samples/example_v2.nessus -o example.html
```

Alternativ kannst du in einer aktivierten virtuellen Umgebung mit `python -m pip install .` das Paket und alle Abhängigkeiten installieren. Der Befehl `nessus-scan-report` funktioniert dann auch außerhalb des Projektordners.

```bash
nessus-scan-report scan.nessus -o scan-report.html
nessus-scan-report export.nessus --report 2 -o scan-2-report.html
```

Wenn `-o` fehlt, wird die Ausgabe neben der Eingabedatei mit der Endung `.html` erstellt. Bei mehreren `Report`-Elementen muss `--report` die Position ab 1 angeben. Eine bestehende Ausgabedatei wird nach erfolgreicher Erstellung ersetzt.

Öffne den Report direkt im Browser. HTML, CSS und JavaScript befinden sich in einer Datei. In aktuellen Browsern ist jeweils nur die gewählte Ansicht sichtbar, auch bei deaktiviertem JavaScript. Die Suchfelder benötigen JavaScript. Die Oberfläche verwendet englische Bezeichnungen, passend zu den Severity-Angaben aus Nessus.

### Technologieinventar

Unter `#technologies` kannst du Produkte nach Name, Hersteller, Version, Host oder IP suchen und die Ergebnisse nach Kategorie und Quelle filtern. Die Produktansicht, etwa `#technology-nginx`, verlinkt auf die beobachteten Assets und die zugehörigen Plugin-Ausgaben. Beide Tabellen unterstützen CSV. Die Erkennung läuft lokal und wertet auch informative Befunde aus.

Die Übersicht zeigt die Anzahl der betroffenen Assets. Ein Klick auf die Zahl oder den Produktnamen öffnet die Nachweise. Bei mehr als zehn Beobachtungen kannst du dort direkt nach einem Host, einer Version oder einem Port suchen. Der CSV-Export der Übersicht enthält weiterhin alle Hostnamen in der Spalte **Assets affected**.

Mit JavaScript fasst die Übersicht Produkte in aufklappbaren Gruppen zusammen, wenn die Hersteller bekannt und identisch sind und auf denselben Assets jeweils dieselben Ports und Protokolle vorkommen. Eine gleiche Anzahl von Assets allein reicht dafür nicht aus. Suche und Filter zeigen die passenden Produkte einzeln. Der CSV-Export enthält jedes passende Produkt, auch bei eingeklappten Gruppen.

Der Report gleicht bei CPE-Produktnamen Groß- und Kleinschreibung, Unterstriche und Leerzeichen an. Zusätze nach `->` dienen nur als mögliche Anzeigenamen. Die ursprüngliche CPE-Angabe bleibt in den Nachweisen erhalten.

Hersteller und Versionen kommen aus CPE-Angaben am Host oder im Befund (URI und CPE 2.3). Die Versionsverteilung zählt ein Asset je beobachteter Version einmal. Bei mehreren Versionen können sich die Gruppen überschneiden. „Unknown“ zählt nur Assets ohne konkrete Versionsangabe für das Produkt. Die Tabelle darunter zeigt die Angabe jeder einzelnen Beobachtung. „Inventory“ kennzeichnet Befunde mit gesetztem `asset_inventory`-Flag.

Treffer in Plugin-Metadaten, Diensten oder Plugin-Ausgaben sind Hinweise, keine Installationsnachweise. Das Betriebssystem aus den Hosteigenschaften ergänzt fehlende Host-CPEs. Der Report leitet aus Freitext keine Versionsnummern ab.

### Tabellen als CSV exportieren

**Copy CSV** kopiert die Spaltenüberschriften und alle aktuell eingeblendeten Datenzeilen in ihrer Tabellenreihenfolge. **Download CSV** speichert dieselben Daten als UTF-8-Datei mit BOM. Unter **Delimiter** kannst du für jede Tabelle zwischen Semikolon (Standard) und Komma wählen. Der Export funktioniert offline mit aktiviertem JavaScript. Blockiert der Browser den Zugriff auf die Zwischenablage, öffnet sich ein Feld mit dem markierten CSV-Text zum manuellen Kopieren.

Die Auswahl berücksichtigt Suchbegriff und Filter. Bei null Treffern sind die Schaltflächen deaktiviert. Gekürzte Lösungstexte werden vollständig exportiert. Übereinander angezeigte Angaben einer Zelle wie CVSS und VPR stehen mit ` | ` getrennt im selben Feld. Navigationsspalten, Linkziele und Inhalte anderer Ansichten bleiben außen vor.

Werte, die Tabellenprogramme als Formeln interpretieren könnten, erhalten ein führendes Apostroph. CSV-Dateien und die Zwischenablage können vertrauliche Scandaten enthalten. Prüfe vor dem Weitergeben die Auswahl und verwende beim Import das gewählte Trennzeichen.

### Plugin-Ausgabe für einen Host

Öffne in der Pluginansicht oder in der Befundliste eines Hosts den Link **Details**. Die Ansicht zeigt nur die Treffer dieses Plugins auf diesem Host. Jeder Treffer hat einen eigenen Abschnitt mit Endpunkt, Schweregrad und Plugin-Ausgabe, auch wenn ein Plugin mehrfach auf demselben Port vorkommt.

Für `example_v2.nessus` führt beispielsweise `example.html#asset-1-plugin-24260` direkt zu den beiden Treffern auf dem ersten Host. `#plugin-24260` zeigt alle betroffenen Hosts, `#asset-1` alle Befunde des Hosts. Die Asset-Nummer folgt der Reihenfolge im ausgewählten XML-Report. Befunde ohne gültige Plugin-ID sind pro Host unter `#asset-1-plugin-unidentified` zusammengefasst.

**Bei der Weitergabe beachten** – Die HTML-Datei enthält die Plugin-Ausgaben aller Hosts. Ein Direktlink wählt lediglich die sichtbare Ansicht aus.

### Maßnahmenübersicht

Unter `#remediation` kannst du nach Lösungstext, Host oder Plugin suchen und nach dem höchsten Schweregrad einer Maßnahme filtern. Die Tabelle berücksichtigt ausschließlich Low bis Critical. Sie sortiert absteigend nach höchstem Schweregrad, Anzahl der betroffenen Assets und Anzahl der Befunde.

Ein Klick auf den Lösungstext öffnet die vollständige Maßnahme, etwa unter `#remediation-1`. Die Nummer gilt innerhalb dieses Reports. Gleiche `solution`-Texte bilden eine Gruppe. Beim Vergleich werden Leerraum und Zeilenumbrüche vereinheitlicht. Die Detailansicht zeigt die erste Originalfassung und jeden zugehörigen Befund. Über **Details** gelangst du zu den Originalangaben des jeweiligen Hosts und Plugins.

Fehlende oder mit `N/A`, `NA`, `None` oder `Not applicable` markierte Lösungen erscheinen separat unter **Without guidance** → **View findings** (`#remediation-missing`). Der Report ergänzt keine eigenen Anweisungen. Die Kennzahlen beziehen sich auf alle Low–Critical-Befunde im Report, unabhängig vom Tabellenfilter.

## Optionales SQLite-Archiv

`nessus-scan-report` funktioniert weiterhin direkt mit einer Datei und öffnet keine Datenbank. Das zweite Kommando `nessus-storage` verwendet das Python-Standardmodul `sqlite3`. Der gesamte Ablauf funktioniert lokal ohne Webserver oder API-Zugang.

Beispiel mit einem neuen Archiv im Projektordner

```bash
uv run --locked nessus-storage --db data/reports.sqlite import input_samples/example_v2.nessus
uv run --locked nessus-storage --db data/reports.sqlite list
uv run --locked nessus-storage --db data/reports.sqlite export 1 -o archived.html
```

Der Import legt Verzeichnis und Archiv bei Bedarf an. Jeder Import erhält eine neue lokale ID, auch bei wiederholtem Import derselben Datei. Verwende beim Export die im ersten Schritt ausgegebene ID. Für Dateien mit mehreren Reports wählt `import datei.nessus --report 2` den zweiten Report aus. `list` zeigt die Importzeit in UTC und die Anzahl aller Befundinstanzen einschließlich Info. Die Risikozahlen im HTML zählen weiterhin Low bis Critical.

Das Archiv speichert das vom Parser erzeugte Datenmodell in `scan_runs`, `assets` und `findings`. Die Asset-ID gilt innerhalb eines Scanlaufs. Auch doppelte Befunde und die ursprüngliche Reihenfolge bleiben erhalten. Die Quelldatei wird nach dem Import für den HTML-Export nicht mehr benötigt. Bewahre sie separat auf, wenn du später weitere XML-Felder auswerten willst.

Der Export verwendet dieselbe Report Engine wie der direkte Aufruf. Mit derselben Programmversion kannst du den Inhalt unter Linux oder macOS vergleichen:

```bash
uv run --locked nessus-scan-report input_samples/example_v2.nessus -o direct.html
cmp direct.html archived.html
```

Bei identischen Dateien beendet sich `cmp` ohne Ausgabe. Mit einer neuen Programmversion ändern sich gegebenenfalls Auswertung und Layout.

**Datenschutz** – Die SQLite-Datei enthält vertrauliche Scandaten einschließlich Plugin-Ausgaben im Klartext. Speichere sie mit eingeschränkten Zugriffsrechten außerhalb öffentlich erreichbarer Verzeichnisse. Teile nur ausdrücklich freigegebene HTML-Exporte. Es gibt keine automatische Hostzuordnung zwischen Läufen, keine Schreibfunktion im HTML und noch keine Migration zwischen Datenbankversionen.

### Statische Report-Bibliothek

Nach dem Import kannst du aus **allen** Läufen eines Archivs eine lokale Bibliothek erzeugen. Das Kommando schreibt nur Dateien auf die Festplatte. Es startet keinen Dienst und überträgt keine Daten.

```bash
uv run --locked nessus-storage --db data/reports.sqlite publish --output public/
```

Öffne `public/index.html` im Browser. Der Scanname öffnet den Einzelreport. **Download** speichert eine Kopie. Die Übersicht zeigt die Importzeit in UTC, die Anzahl der Assets und die Befundinstanzen von Low bis Critical. **Contains severity** findet alle Läufe mit mindestens einem Befund der gewählten Stufe. Die Suche und der CSV-Export berücksichtigen die aktiven Filter. Die Links funktionieren auch ohne JavaScript.

```text
public/
├── index.html
└── reports/
    ├── scan-1.html
    └── scan-2.html
```

Die Dateinamen verwenden die lokalen Lauf-IDs. Zum Verschieben der Bibliothek kopierst du den gesamten Ordner. Jeder Einzelreport funktioniert auch für sich allein. Für das Lesen genügen die HTML-Dateien. SQLite, Python und Jinja2 brauchst du nur zum Erzeugen. Ein statischer Webserver kann später denselben Ordner ausliefern.

Verwende pro Archiv ein eigenes neues oder leeres Zielverzeichnis außerhalb des Datenbankordners, etwa `public/` neben `data/`. Nach weiteren Importen aktualisiert derselbe Befehl die Bibliothek. Er rendert alle Reports zunächst in einem temporären Verzeichnis neben dem Ziel und ersetzt die Dateien einzeln, die Übersicht zuletzt. Plane dafür Platz für eine weitere Kopie ein. Fremde Dateien oder veraltete Report-IDs im Ziel führen zum Abbruch. Wähle dann ein neues Verzeichnis.

**Zugriff** – Jeder mit Zugriff auf das Verzeichnis kann sämtliche enthaltenen Reports einschließlich Plugin-Ausgaben lesen. Filter beschränken nur die Anzeige. Lege die Datenbank außerhalb des Ausgabeverzeichnisses ab und gib nur eine dafür freigegebene Bibliothek weiter.

## Lokale Webansicht

Mit `nessus-web` öffnest du ein vorhandenes SQLite-Archiv direkt im Browser. Das Extra `web` installiert dafür den WSGI-Server Waitress. Die Webansicht verwendet die Templates und Filter der statischen Bibliothek. Nach einem Import genügt ein Neuladen der Übersicht. Ein Export mit `publish` ist optional.

```bash
# Bei einem neuen Archiv zuerst einen Scan importieren
uv run --locked nessus-storage --db data/reports.sqlite import input_samples/example_v2.nessus

uv run --locked --extra web nessus-web --db data/reports.sqlite
```

Öffne [http://127.0.0.1:8090/](http://127.0.0.1:8090/) und beende den Server mit `Strg+C`. Über `--port` kannst du den Port ändern. Bei einer Installation mit pip verwende `python -m pip install ".[web]"`.

| Route für GET und HEAD | Inhalt |
| --- | --- |
| `/` | Bibliothek mit Suche, Schweregradfilter und CSV-Export |
| `/reports/42` | Einzelreport des lokalen Laufs 42 mit Rücklink zur Bibliothek |
| `/reports/42/download` | Eigenständige Datei `scan-42.html`, bytegleich zum CLI-Export |
| `/api/reports` | JSON-Objekt mit `reports`, neueste Importe zuerst. Pro Lauf enthält es `id`, `name`, `source`, `imported_at` (UTC), `assets`, `vulnerabilities` und `severity` (Low bis Critical). |

Verwende die lokale ID aus `nessus-storage list`. Direktlinks wie `/reports/42#asset-1-plugin-24260` funktionieren wie im Einzelreport. Die JSON-Übersicht enthält keine Hostlisten oder Plugin-Ausgaben. Auch Scannamen und Dateinamen können vertraulich sein.

**Nur für den lokalen Rechner.** Der Server bindet an `127.0.0.1` und öffnet SQLite ausschließlich lesend. Er hat keine Benutzeranmeldung. Andere Benutzer und Prozesse auf demselben Rechner können die Reports abrufen. Eine Weiterleitung ins Netzwerk oder über einen Reverse Proxy erfordert ein eigenes Zugriffskonzept.

## Zählregeln und Aussagegrenzen

| Begriff | Definition im Report |
| --- | --- |
| Asset | Ein `ReportHost` im ausgewählten `Report`. Der Schlüssel gilt innerhalb dieser Datei und dieses Reports. |
| Befundinstanz | Ein `ReportItem`. Wiederholte Zeilen und Funde auf mehreren Ports bleiben in den Instanzzahlen erhalten. |
| Schwachstelleninstanz | Eine Befundinstanz mit Nessus-Severity Low bis Critical. Info und Unknown erscheinen zusätzlich in der Verteilung aller Befunde. |
| Betroffenes Asset | Ein Asset mit mindestens einer Low–Critical-Instanz. Eine Pluginansicht zählt die Hosts, für die das jeweilige Plugin im Export vorkommt. |
| Plugin-Gruppe | Alle Befundinstanzen einer gültigen Nessus-Plugin-ID. Die Übersichtszeile zeigt die höchste beobachtete Severity, der Filter prüft alle Schweregrade der Gruppe. |
| Befund ohne Plugin-ID | Leere, ungültige oder auf 0 gesetzte IDs bleiben als Befundinstanzen erhalten. Sie erscheinen gemeinsam in einer eigenen Tabellenzeile, außerhalb der Anzahl identifizierter Plugins. |
| Beobachteter Endpunkt | Kombination aus Port größer 0 und Protokoll aus einem Befund. Port 0 wird als Host-Level-Befund angezeigt. |

Die Severity stammt aus dem `severity`-Attribut. Fehlende und unbekannte Werte erscheinen als **Unknown**. CVSS wird pro Instanz mit der im Export verfügbaren Version angezeigt. Der Generator bevorzugt einen gültigen CVSS-4.0-Score vor 3.x und 2.0. VPR stammt aus `vpr_score` oder `vulnerability_priority_rating`. Beide Scores sind eigenständige Angaben. CVEs aus wiederholten `cve`-Feldern werden pro Plugin zusammengeführt. Bei abweichenden Metadaten einer Plugin-ID verwendet die Pluginansicht je Feld den ersten vorhandenen Wert aus den nach Schweregrad sortierten Instanzen.

Die Asset-Zahl beschreibt die Hosts im Export. Sie hängt vom Scanumfang, den Zugangsdaten, der Policy und möglichen Exportfiltern ab. Aussagen zur Abdeckung gelten für die in diesem Export beobachteten Hosts und Dienste. Die Endpunkte basieren ausschließlich auf den Befunden und bilden daher nur einen Teil des tatsächlichen Dienstinventars ab. Host-Zeitangaben werden so angezeigt, wie Nessus sie exportiert hat.

## Architektur und Entscheidungen

```text
.nessus → parse_scan() → Scan / Asset / Finding → report_view() → HTML
```

| Bestandteil | Aufgabe |
| --- | --- |
| `nessus_core/models.py` und `enums.py` | Gemeinsames Datenmodell und Nessus-Schweregrade. |
| `nessus_scan_parser` | Einlesen eines ausgewählten Reports aus einer Datei oder aus Bytes. |
| `nessus_scan_report/views.py` | Gruppierung und Statistik für die Ansichten. |
| `nessus_scan_report/nessus_report.py` | CLI, Template-Rendering und atomare Ausgabe. |
| `report.html.j2` | Gemeinsames HTML-Template für Übersicht, Listen und Detailansichten. |
| `nessus_storage/repository.py` | SQLite-Archiv mit schreibgeschützten Abfragen und transaktionalem Import. |
| `nessus_storage/library.py`, `library.html.j2` | Gemeinsame Bibliotheksansicht und statischer Export. |
| `nessus_web` | Lokaler WSGI-Einstiegspunkt für die Webansicht und die JSON-Übersicht. |
| `report.css`, `report.js`, `filters.js`, `table-export.js` | Eingebettetes Layout, Navigation, lokale Filter und CSV-Export. |

**Ein Export als erster Vertrag.** Der Dateiimport erlaubt reproduzierbare Vergleiche mit dem Quell-XML und funktioniert offline. Optionale Datenquellen können später am Dateieingang oder am Modell ansetzen. Der Import verwendet `defusedxml`, die HTML-Ausgabe Jinja2. Für den optionalen API-Client installiert `uv sync --locked --extra api` oder `python -m pip install ".[api]"` zusätzlich `requests`.

**Scanlokale Asset-Identität.** IP und Hostname sind Anzeige- und Suchfelder. Auch gleichlautende Hostnamen oder IPs werden zunächst als separate Beobachtungen behandelt. Eine spätere Zuordnung über mehrere Netze und Zeitpunkte braucht einen expliziten Netzkontext und eine überprüfbare Regel.

**Kleine Oberfläche und lokales Rendering.** Der Import gibt verarbeitete Host-XML-Teilbäume frei. Das normalisierte Modell und die Aggregationen liegen im Speicher. In der Ausgabe sind die Tabellen und Detailansichten bereits gerendert. Die Größe des Reports und die Browserleistung sollten mit einem repräsentativen Subnetzexport gemessen werden, bevor mehrere Tausend Hosts oder sehr große Finding-Mengen eingeplant werden.

**Scanwerte im HTML.** Der XML-Importer weist DTDs und externe Entitäten zurück. Jinja2 maskiert Scanwerte beim Rendern. Die Ausgabedatei enthält ausgewählte Host- und Plugininformationen, darunter IPs, Betriebssysteme, CVEs und Remediation-Texte. Bei der Auswahl der exportierten Felder beschränkt sich der Generator auf die im Report dargestellten Werte. Für die Weitergabe gelten die Zugriffsregeln für Scandaten.

## Entwicklung und Paketprüfung

Die Module werden gemeinsam ausgeliefert. Die Extras `api` und `web` lassen sich unabhängig voneinander installieren. Der HTML-Generator und `NessusXMLParser` verwenden dieselbe XML-Verarbeitung. Der Import von `parse_scan` aus `nessus_scan_report.nessus_report` bleibt möglich.

**Umstellung des älteren Parsers** – `NessusXMLParser.parse(bytes)` und `parse_report(path)` liefern jetzt wie `nessus_scan_parser.parse_scan(path)` ein `Scan`-Objekt mit `scan.assets` und `asset.findings`. Die früheren Rückgabeformen `ParsedResult` und Dictionary entfallen. Die bisherige Metadatenklasse `Scan` heißt `ScanMetadata`. Bei mehreren Reports wählt `report_number` einen Lauf ab 1 aus. `Severity` verwendet die Nessus-Werte 0 bis 4 und zusätzlich `UNKNOWN` für unklare Angaben.

```bash
uv run --locked python -m unittest discover -s tests -v
uv run --locked python tests/check_wheel.py
```

Der zweite Befehl baut mit uv das Quellarchiv und daraus das Wheel. Er installiert das Wheel in einer temporären Umgebung außerhalb des Checkouts, prüft die Importe und erzeugt über den installierten CLI-Befehl einen Beispielreport. Er vergleicht den direkten Report byteweise mit dem Export über das SQLite-Archiv und der Bibliothekskopie und prüft anschließend die Extras `web` und `api`.

Für eine editierbare Installation mit pip kannst du im Projektordner `python -m pip install -r requirements.txt` verwenden. Die Abhängigkeiten stehen zentral in `pyproject.toml`.

Der optionale Browsertest für den Tabellenexport verwendet synthetische Daten und Chromium. Wenn Chromium bereits als `chromium` im Suchpfad liegt, entfällt der erste Befehl.

```bash
uv run --locked --with playwright playwright install chromium
uv run --locked --with playwright python tests/check_table_export.py -v
```

## Entwicklungsschritte

1. **Report fachlich abgleichen.** Einen typischen Subnetz- oder Institutsscan exportieren und die Anzahl Hosts, Instanzen und Plugin-Gruppen mit Nessus abgleichen. Insbesondere gemischte Schweregrade, credentialed scans und die gewünschten Filter prüfen. Den Umfang des HTML-Reports und die Ladezeit festhalten.
2. **API-Abruf ergänzen, sobald der Report passt.** Ein kleiner Downloader kann einen abgeschlossenen Lauf auswählen, den Export anfordern, auf dessen Fertigstellung warten und die XML-Datei an denselben Generator übergeben. Im mitgelieferten API-Archiv finden sich dafür `export`, `export/{file_id}/status`, `export/{file_id}/download` und Hinweise zur Historie. Zugangsdaten, TLS und die Auswahl der konkreten History-ID werden gegen die eigene Nessus-Instanz separat verifiziert.
3. **Nmap als zweite Beobachtungsquelle integrieren.** Bereits erzeugte XML-Dateien können Endpoint-Beobachtungen mit Quelle, Netzkontext und Zeitpunkt beisteuern. Funde bleiben den jeweiligen Quellen zugeordnet. Die Zuordnung zu Assets wird mit realen Beispielen für DHCP, Mehrfachadressen und überlappende Adressräume geprüft.
4. **Historie bei Bedarf ergänzen.** Wenn Scanvergleiche oder quartalsweises Tracking gebraucht werden, zuerst die Asset-Zuordnung und Regeln für vergleichbare Scanabdeckung festlegen. Danach lässt sich das normalisierte Modell in SQLite speichern und für Berichte nach Institut oder Subnetz auswerten.

## Formatquellen

- [Tenable Nessus – Scan Exports and Reports](https://docs.tenable.com/nessus/Content/ScanReportFormats.htm)
- [Tenable Developer Portal – Export File Formats](https://developer.tenable.com/docs/export-file-formats)
- [Tenable Nessus – API-Schlüssel](https://docs.tenable.com/nessus/10_10/Content/GenerateAnAPIKey.htm)
