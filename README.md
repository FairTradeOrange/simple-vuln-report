# Nessus Scan Report

Der Generator erstellt aus einem Nessus-Export einen statischen HTML-Report. Er dient zur Sichtung eines Scanlaufs und zum Ableiten von Maßnahmen pro Host oder Plugin.

- **Scan overview** zeigt die Schweregradverteilung, betroffene Assets und die nach Priorität sortierten Plugins.
- **Asset overview** lässt sich nach Hostname, IP und Betriebssystem durchsuchen. Die Hostansicht zeigt die Scanmetadaten, beobachtete Endpunkte und die einzelnen Befunde.
- **Vulnerability overview** gruppiert nach Nessus-Plugin-ID und unterstützt die Suche nach CVE, Plugin-ID, Name oder Familie. Die Pluginansicht zeigt betroffene Hosts, Endpunkte, Schweregrade und gegebenenfalls Handlungsempfehlungen aus dem Export.

## Start

Python 3.10 oder neuer. Installation und Aufruf im entpackten Projektordner.

```bash
python -m venv .venv
```

| System | Installation und Aufruf |
| --- | --- |
| Linux und macOS | `.venv/bin/python -m pip install -r requirements.txt` |
| Windows PowerShell | `.\.venv\Scripts\python.exe -m pip install -r requirements.txt` |

Verwende danach denselben Python-Interpreter. Die Beispiele verwenden `python` und setzen eine aktivierte virtuelle Umgebung voraus.

```bash
python nessus_report.py scan.nessus -o scan-report.html
python nessus_report.py export.nessus --report 2 -o scan-2-report.html
```

Wenn `-o` fehlt, wird die Ausgabe neben der Eingabedatei mit der Endung `.html` erstellt. Bei mehreren `Report`-Elementen muss `--report` die Position ab 1 angeben. Eine bestehende Ausgabedatei wird nach erfolgreicher Erstellung ersetzt.

Öffne den Report direkt im Browser. HTML, CSS und JavaScript befinden sich in einer Datei. In aktuellen Browsern ist jeweils nur die gewählte Ansicht sichtbar, auch bei deaktiviertem JavaScript. Die Suchfelder benötigen JavaScript. Die Oberfläche verwendet englische Bezeichnungen, passend zu den Severity-Angaben aus Nessus.

### Plugin-Ausgabe für einen Host

Öffne in der Pluginansicht oder in der Befundliste eines Hosts den Link **Details**. Die Ansicht zeigt nur die Treffer dieses Plugins auf diesem Host. Jeder Treffer hat einen eigenen Abschnitt mit Endpunkt, Schweregrad und Plugin-Ausgabe, auch wenn ein Plugin mehrfach auf demselben Port vorkommt.

Für `example_v2.nessus` führt beispielsweise `example.html#asset-1-plugin-24260` direkt zu den beiden Treffern auf dem ersten Host. `#plugin-24260` zeigt alle betroffenen Hosts, `#asset-1` alle Befunde des Hosts. Die Asset-Nummer folgt der Reihenfolge im ausgewählten XML-Report. Befunde ohne gültige Plugin-ID sind pro Host unter `#asset-1-plugin-unidentified` zusammengefasst.

**Bei der Weitergabe beachten** – Die HTML-Datei enthält die Plugin-Ausgaben aller Hosts. Ein Direktlink wählt lediglich die sichtbare Ansicht aus.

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
| `nessus_report.py` | CLI, XML-Import, Datenmodell, Aggregation und atomare Ausgabe. |
| `report.html.j2` | Gemeinsames HTML-Template für Übersicht, Listen und Detailansichten. |
| `report.css`, `report.js` | Layout, Navigation und lokale Filter. Der Generator bettet beide in die Ausgabe ein. |

**Ein Export als erster Vertrag.** Der Dateiimport erlaubt reproduzierbare Vergleiche mit dem Quell-XML und funktioniert offline. Optionale Datenquellen können später am Dateieingang oder am Modell ansetzen. Für die erste Version genügen zwei direkte Bibliotheken, `defusedxml` für den Import und Jinja2 für das HTML-Template.

**Scanlokale Asset-Identität.** IP und Hostname sind Anzeige- und Suchfelder. Auch gleichlautende Hostnamen oder IPs werden zunächst als separate Beobachtungen behandelt. Eine spätere Zuordnung über mehrere Netze und Zeitpunkte braucht einen expliziten Netzkontext und eine überprüfbare Regel.

**Kleine Oberfläche und lokales Rendering.** Der Import gibt verarbeitete Host-XML-Teilbäume frei. Das normalisierte Modell und die Aggregationen liegen im Speicher. In der Ausgabe sind die Tabellen und Detailansichten bereits gerendert. Die Größe des Reports und die Browserleistung sollten mit einem repräsentativen Subnetzexport gemessen werden, bevor mehrere Tausend Hosts oder sehr große Finding-Mengen eingeplant werden.

**Scanwerte im HTML.** Der XML-Importer weist DTDs und externe Entitäten zurück. Jinja2 maskiert Scanwerte beim Rendern. Die Ausgabedatei enthält ausgewählte Host- und Plugininformationen, darunter IPs, Betriebssysteme, CVEs und Remediation-Texte. Bei der Auswahl der exportierten Felder beschränkt sich der Generator auf die im Report dargestellten Werte. Für die Weitergabe gelten die Zugriffsregeln für Scandaten.

## Entwicklungsschritte

1. **Report fachlich abgleichen.** Einen typischen Subnetz- oder Institutsscan exportieren und die Anzahl Hosts, Instanzen und Plugin-Gruppen mit Nessus abgleichen. Insbesondere gemischte Schweregrade, credentialed scans und die gewünschten Filter prüfen. Den Umfang des HTML-Reports und die Ladezeit festhalten.
2. **API-Abruf ergänzen, sobald der Report passt.** Ein kleiner Downloader kann einen abgeschlossenen Lauf auswählen, den Export anfordern, auf dessen Fertigstellung warten und die XML-Datei an denselben Generator übergeben. Im mitgelieferten API-Archiv finden sich dafür `export`, `export/{file_id}/status`, `export/{file_id}/download` und Hinweise zur Historie. Zugangsdaten, TLS und die Auswahl der konkreten History-ID werden gegen die eigene Nessus-Instanz separat verifiziert.
3. **Nmap als zweite Beobachtungsquelle integrieren.** Bereits erzeugte XML-Dateien können Endpoint-Beobachtungen mit Quelle, Netzkontext und Zeitpunkt beisteuern. Funde bleiben den jeweiligen Quellen zugeordnet. Die Zuordnung zu Assets wird mit realen Beispielen für DHCP, Mehrfachadressen und überlappende Adressräume geprüft.
4. **Historie bei Bedarf ergänzen.** Wenn Scanvergleiche oder quartalsweises Tracking gebraucht werden, zuerst die Asset-Zuordnung und Regeln für vergleichbare Scanabdeckung festlegen. Danach lässt sich das normalisierte Modell in SQLite speichern und für Berichte nach Institut oder Subnetz auswerten.

## Formatquellen

- [Tenable Nessus – Scan Exports and Reports](https://docs.tenable.com/nessus/Content/ScanReportFormats.htm)
- [Tenable Developer Portal – Export File Formats](https://developer.tenable.com/docs/export-file-formats)
- [Tenable Nessus – API-Schlüssel](https://docs.tenable.com/nessus/10_10/Content/GenerateAnAPIKey.htm)
