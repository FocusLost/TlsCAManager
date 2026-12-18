# TlsCAManager

Kleine Webanwendung für eigene Stammzertifikate und Serverzertifikate im Heimnetz.

## Starten

```
cd C:\DEVELOP\TlsCAManager
dotnet run
```

Dann http://localhost:8080 öffnen. Beenden mit Strg+C.

**Achtung:** `dotnet run` und Visual Studio starten in der Entwicklungsumgebung. Dort ist die Anwendung wie auf dem NAS per HTTP aus dem ganzen Heimnetz erreichbar, ohne Passwort für jeden. Nur eine veröffentlichte Fassung unter Windows beschränkt HTTP auf den eigenen Rechner.

## Auf dem NAS (Synology, Container Manager)

**Image bauen:** `.\docker-image.ps1` erzeugt `docker\tlscamanager.tar` (kein Docker nötig, beim ersten Mal wird das Basisimage aus dem Internet geladen). In Visual Studio als Menüpunkt: Extras → Externe Tools → Hinzufügen, Befehl `powershell.exe`, Argumente `-NoProfile -ExecutionPolicy Bypass -File "$(ProjectDir)docker-image.ps1"`, Ausgangsverzeichnis `$(ProjectDir)`, „Ausgabefenster verwenden“.

**Auf dem NAS:**

1. Container Manager → Image → Aktion → Importieren → `tlscamanager.tar`.
2. `compose.yaml` nach `docker/tlscamanager` kopieren (daneben der Ordner `data`). Container Manager → Projekt → Erstellen, als Pfad diesen Ordner wählen und die vorhandene `compose.yaml` verwenden. Netzwerk, Ordner und Neustart stehen darin.
3. `http://<NAS>:8080` öffnen. Ggf. in der DSM-Firewall die Ports 8080 und 8443 für das Heimnetz freigeben.

**Danach gleich absichern** (bis dahin ist der Zugang für jeden im Heimnetz offen):

1. Unter Einstellungen → Sicherheit ein Passwort vergeben.
2. Root-CA anlegen und ein Serverzertifikat für Name und IP-Adresse des NAS erzeugen, `.pem` herunterladen.
3. Unter Einstellungen → HTTPS hochladen, HTTPS einschalten, speichern und den Container neu starten.
4. Root-CA auf dem PC installieren, `https://<NAS>:8443` prüfen und dann die Umleitung auf HTTPS einschalten.
**Aktualisieren:** neu bauen, im Projekt stoppen und bereinigen (entfernt nur den Container), altes Image löschen, neue `.tar` importieren, Projekt wieder erstellen. Die Daten bleiben im Ordner `data`.

Den Datenordner nur Administratoren zugänglich machen und die Anwendung nicht ins Internet freigeben (keine Portweiterleitung).

## Als App installieren (PWA)

Über HTTPS mit installierter Root-CA lässt sich die Seite als App installieren: in Chrome/Edge am PC über das Symbol in der Adresszeile, unter Android im Menü „App installieren“, am iPhone über Teilen → „Zum Home-Bildschirm“. Ohne Verbindung erscheint nur ein Hinweis; zwischengespeichert wird nichts.

## Passwort und HTTPS

Unter Einstellungen → **Sicherheit** lässt sich ein Zugangspasswort vergeben. Ohne Passwort ist der Zugang offen. Vergessen: `data\password.hash` löschen.

Unter Einstellungen → **HTTPS** lässt sich die Anwendung zusätzlich im Heimnetz anbieten (`https://<Rechner>:8443`). Erst das Passwort vergeben, dann ein Serverzertifikat (`.pem`, möglichst auch für `localhost`) hochladen, einschalten, speichern und neu starten. Das Zertifikat liegt mit unverschlüsseltem Schlüssel in `data\https\server.pem`.

## Einstellungen

Das Zahnrad oben rechts legt fest, was bei neuen Zertifikaten vorgeschlagen wird: Gültigkeit und Schlüsselstärke (Vorgabe Stammzertifikat 4096 Bit, Serverzertifikat 3072 Bit) sowie die Organisationsangaben für neue Stammzertifikate. Auch ein PFX-Passwort lässt sich vorbelegen (unverschlüsselt gespeichert); das CA-Passwort wird nie gespeichert. Gespeichert wird in `data\settings.json`.

## Dateien

| Datei | Wohin |
|---|---|
| `data\roots\…\root.crt` | auf alle Geräte, die vertrauen sollen |
| `data\roots\…\root.key` | nirgendwohin, nur sichern (mit Passwort verschlüsselt) |
| `data\issued\…\*.crt` und `*.key` | nur auf den jeweiligen Server |

**Sicherung:** oben auf „Sicherung herunterladen“ (alles, als ZIP mit AES-256, am PC mit 7-Zip zu öffnen) und dort ein Passwort vergeben. Über „Wiederherstellen“ wird die Datei wieder eingespielt; der vorige Stand bleibt unter `data\vor-wiederherstellung-…` liegen. Die Sicherung enthält alle Schlüssel: Datei und Passwort getrennt aufbewahren.
Die `.key`-Dateien der Server sind unverschlüsselt.

## Stammzertifikat installieren

- **Windows:** `root.crt` doppelklicken → Zertifikat installieren → Speicher „Vertrauenswürdige Stammzertifizierungsstellen“.
- **Firefox:** Einstellungen → Zertifikate anzeigen → Zertifizierungsstellen → Importieren.
- **Android:** in den Einstellungen nach „CA-Zertifikat“ suchen und dort installieren.

**Per QR-Code:** im Reiter „Stammzertifikate“ auf „QR-Code“ klicken und mit dem Gerät scannen. Dafür ist das Zertifikat (nie ein Schlüssel) bis zum Schließen des Dialogs, höchstens 10 Minuten, im Heimnetz erreichbar, ohne Anmeldung: auf dem NAS und beim Entwickeln über Port 8080, bei einer veröffentlichten Fassung unter Windows über einen eigenen Port 5260.

## Erneuern

Serverzertifikate laufen nach der gewählten Zeit ab (Vorgabe 3650 Tage, höchstens bis zum Ablauf der CA). In der Liste auf „Erneuern“ klicken,
CA-Passwort eingeben und die neuen Dateien auf den Server kopieren. An den Geräten ändert sich nichts.

## FRITZ!Box

In der Tabelle `.pem` herunterladen (enthält Zertifikat, Stammzertifikat und unverschlüsselten privaten Schlüssel).
In der FRITZ!Box unter Internet → Freigaben → FRITZ!Box-Dienste als eigenes Zertifikat importieren, das Kennwortfeld bleibt leer.
