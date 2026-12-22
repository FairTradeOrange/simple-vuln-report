# Manueller Nessus-API-Test

Im Projektordner einmal `uv sync --locked --extra api` ausführen. Die folgenden Beispiele verwenden die virtuelle Umgebung unter Linux und macOS. Unter Windows heißt der Interpreter `.venv\Scripts\python.exe`.

## Ohne Zugangsdaten üben

```bash
.venv/bin/python examples/inspect_api.py scans
.venv/bin/python examples/inspect_api.py details 42
.venv/bin/python examples/inspect_api.py history 42
.venv/bin/python examples/inspect_api.py details 42 --history-id 101
```

Der Demomodus ersetzt den HTTP-Transport durch synthetische Antworten. Der Projektclient baut weiterhin die Requests auf und verarbeitet das JSON. Vergleiche die Ausgabe mit den Methoden in `src/nessus_api_client/nessus_api_client.py`.

| Befehl | Client-Methode | Was du beobachten kannst |
| --- | --- | --- |
| `scans` | `list_scans()` | Aus `scans[]` entstehen `ScanSummary`-Objekte. Im Beispiel siehst du die Felder als JSON. |
| `details 42` | `scan_details(42)` | Die Antwort bleibt ein Dictionary. Das Beispiel zeigt Feldtypen, Status und die Anzahl zurückgegebener Einträge. |
| `history 42` | `list_scan_history(42)` | Die Lauf-ID kann im JSON `id` oder `history_id` heißen. Im Python-Modell heißt sie `history_id`. |
| `details 42 --history-id 101` | `scan_details(42, history_id=101)` | Der Client übergibt die Lauf-ID als Query-Parameter. Prüfe bei deiner Nessus-Version, ob die Antwort dem ausgewählten Lauf entspricht. |

Mit `details 999` lässt sich ein HTTP-Fehler simulieren. Ein leeres Array hat Länge 0. Fehlt das Feld, erscheint es auch nicht unter `returned_rows`. Die Arraylängen sind keine Gesamtzahlen für den Report. Je nach API-Version können die Daten begrenzt oder gruppiert sein.

## Lokaler Live-Test mit fnox

Die Zertifikatsprüfung ist aktiv. Nutzt dein Server eine interne CA, muss der Client deren Zertifikat kennen. Verwende dafür ein vertrauenswürdiges CA-Bundle im PEM-Format. Trage die endgültige HTTPS-Adresse ein, da der Client Weiterleitungen ablehnt.

Prüfe die Vertrauenswürdigkeit der lokalen Konfiguration und die Zieladresse. Verwende einen Zugang mit Leserechten für Testscans. Das Skript liest `NESSUS_API_URL`, `NESSUS_API_KEY` und `NESSUS_API_SECRET` direkt aus der Prozessumgebung. Die URL ist die HTTPS-Basisadresse ohne `/scans`. Für eine interne CA kannst du `NESSUS_CA_BUNDLE` auf die lokale PEM-Datei setzen. Der lokale age-Schlüssel zum Entschlüsseln der fnox-Konfiguration bleibt außerhalb des Repositorys.

```bash
fnox exec -- .venv/bin/python examples/inspect_api.py --live scans
fnox exec -- .venv/bin/python examples/inspect_api.py --live history 42
fnox exec -- .venv/bin/python examples/inspect_api.py --live details 42 --history-id 101
```

Ersetze 42 und 101 durch die ermittelten IDs. Jeder Befehl sendet genau einen GET ohne automatische Weiterleitungen oder Wiederholungen. Bei Live-Aufrufen erscheinen nur eine Zusammenfassung und der relative Request-Pfad. Auch IDs, Status und Zeitangaben können vertraulich sein. Halte die Ausgabe lokal. Bei einem Fehler prüfe HTTP-Status, Berechtigungen und CA-Konfiguration, ohne Header, Umgebungsvariablen oder die vollständige Antwort zu protokollieren.

Für eigenen Code liefert `build_session()` aus `nessus_api_client.nessus_api_client` eine Session mit einem Standard-Timeout von 30 Sekunden, ohne automatische Weiterleitungen. Bei temporären HTTP-Fehlern wiederholt sie GET-Anfragen. Ein POST zum Erzeugen eines Exports wird bei einer solchen HTTP-Antwort nicht automatisch erneut gesendet. Beide Client-Methoden `list_history()` und `list_scan_history()` lesen dieselben Felder.
