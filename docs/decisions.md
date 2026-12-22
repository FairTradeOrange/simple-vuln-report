# Architekturentscheidungen

Ziel ist ein einzelner HTML-Report, der sich offline öffnen und weitergeben lässt. Ein Archiv und eine lokale Webansicht ergänzen diesen Ablauf. Die [README](../README.md) beschreibt die Bedienung. Dieses Protokoll hält fest, warum die Module so aufgeteilt sind. Die Commit-Historie zeigt die einzelnen Codeänderungen.

## Datenfluss

```text
.nessus → parse_scan() → Scan → report_view() → render_report() → HTML
                          ↕
                 SQLiteScanRepository
                    ├─ get(id) → Scan
                    └─ list_runs() → Bibliothek und JSON-Übersicht
```

| Entscheidung | Grund und Folge |
| --- | --- |
| Ein gemeinsames Modell aus `Scan`, `Asset` und `Finding` | Derselbe Renderer verarbeitet XML-Importe und archivierte Läufe. Der Download und die statische Kopie müssen mit derselben Programmversion bytegleich zum direkten Export sein. Nur die Webansicht erhält Links zum Server. |
| Low bis Critical für Risikozahlen | Jede Befundinstanz zählt. Info bleibt für Inventar und Nachweise verfügbar. `nessus-storage list` zeigt alle Instanzen. Die Bibliothek zählt Schwachstellen je Lauf und summiert keine Hosts über Läufe hinweg. |
| Gruppierung als Darstellung | Die Technologieübersicht bündelt Produkte desselben Herstellers mit identischen Endpunkten je Asset. Einzelnachweise, Produktversionen und CSV-Zeilen bleiben erhalten. |
| Archivierte Läufe bleiben unverändert | SQLite speichert das geparste Modell. Neue Importe bekommen eigene IDs. Eine lokale Lauf-ID unterscheidet sich von einer Nessus-Scan-ID. Asset-IDs gelten innerhalb eines Laufs. Für später benötigte XML-Felder muss die Quelldatei separat aufbewahrt werden. |
| Zwei Wege zur Bibliothek | `publish` erzeugt einen transportablen Stand. `nessus-web` liest beim Neuladen die aktuellen Laufdaten. Beide verwenden dieselben SQL-Zählungen und dasselbe Jinja2-Template. Die Webansicht lädt die vollständigen Befunde erst beim Aufruf eines Einzelreports. |
| Web und Nessus-API als unabhängige Extras | Waitress übernimmt HTTP für die kleine WSGI-Anwendung. `requests` dient dem separaten Nessus-Client. Die Webansicht braucht keine Nessus-Zugangsdaten. Die vier lesenden Routen benötigen bisher kein zusätzliches Framework. |

## Grenzen und nächste Prüfungen

1. **Größere Archive messen.** Die Übersicht gruppiert die Befunde bei jedem Abruf nach Lauf und Schweregrad. Ein Einzelreport enthält alle Detailansichten im HTML. Vor einer Optimierung Abfragezeit, Renderzeit, Dateigröße und Browserreaktion getrennt messen. Der statische Export benötigt während der Aktualisierung Platz für eine weitere Kopie.
2. **API-Konfiguration vereinheitlichen.** Der [manuelle API-Test](../examples/README.md) verwendet `NESSUS_API_URL`, `NESSUS_API_KEY` und `NESSUS_API_SECRET`. Die ältere Klasse `nessus_core.config.Config` verwendet andere Namen. Vor einer Integration in die CLI einen eindeutigen Satz vereinbaren und bestehende Nutzer berücksichtigen. Keine Zugangsdaten aus verschiedenen Sätzen mischen.
3. **Schreibzugriffe separat entwerfen.** Bearbeitungsstatus, Kommentare und Tags benötigen eine eigene Zuordnung zu den archivierten Nachweisen. Zuvor festlegen, wie Änderungen nachvollziehbar bleiben und wie Schemaänderungen getestet werden. Das Archiv hat derzeit keine Migrationen.
4. **Netzwerkzugriff bewusst freigeben.** Die lokale Webansicht vertraut den Benutzern des Rechners. Vor einer Freigabe über Caddy Zugriff auf Übersicht, JSON, Detailansichten und Downloads gemeinsam absichern. Bei Schreibzugriffen zusätzlich Berechtigungen und Schutz vor ungewollten Browseranfragen vorsehen.
5. **Scanvergleiche zurückstellen.** Erst Netzkontext, stabile Asset-Identität und vergleichbare Scanabdeckung klären. Gleiche lokale IDs, Hostnamen oder IP-Adressen allein reichen für eine automatische Zuordnung über mehrere Läufe nicht aus.

Weitere Ideen für spätere Iterationen sind der optionale Abruf abgeschlossener Exporte über die Nessus-API, zusätzliche Metadaten, Angaben zur Scanqualität und der Import bereits vorhandener Nmap-XML-Dateien. Die Herkunft der Beobachtungen soll bei allen Datenquellen nachvollziehbar bleiben.
