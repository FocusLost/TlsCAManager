# TlsCAManager

Kleine Webanwendung für eigene Stammzertifikate und Serverzertifikate im Heimnetz.

## Starten

```
cd C:\DEVELOP\TlsCAManager
dotnet run
```

Dann http://localhost:5259 öffnen (geht nur auf diesem Rechner). Beenden mit Strg+C.

## Passwort und HTTPS

Unter Einstellungen → **Sicherheit** lässt sich ein Zugangspasswort vergeben. Ohne Passwort ist der Zugang offen. Vergessen: `data\password.hash` löschen.

Unter Einstellungen → **HTTPS** lässt sich die Anwendung zusätzlich im Heimnetz anbieten (`https://<Rechner>:5443`). Erst das Passwort vergeben, dann ein Serverzertifikat (`.pem`, möglichst auch für `localhost`) hochladen, einschalten, speichern und neu starten. Das Zertifikat liegt mit unverschlüsseltem Schlüssel in `data\https\server.pem`.

## Einstellungen

Das Zahnrad oben rechts legt fest, was bei neuen Zertifikaten vorgeschlagen wird: Gültigkeit und Schlüsselstärke (Vorgabe Stammzertifikat 4096 Bit, Serverzertifikat 3072 Bit) sowie die Organisationsangaben für neue Stammzertifikate. Gespeichert wird in `data\settings.json`.

## Dateien

| Datei | Wohin |
|---|---|
| `data\roots\…\root.crt` | auf alle Geräte, die vertrauen sollen |
| `data\roots\…\root.key` | nirgendwohin, nur sichern (mit Passwort verschlüsselt) |
| `data\issued\…\*.crt` und `*.key` | nur auf den jeweiligen Server |

**Sicherung:** auf der Seite „Sicherung herunterladen“ (nur Stammzertifikate, Schlüssel verschlüsselt) oder den ganzen Ordner `data` kopieren. Das Passwort getrennt an einem zweiten Ort aufbewahren.
Die `.key`-Dateien der Server sind unverschlüsselt.

## Stammzertifikat installieren

- **Windows:** `root.crt` doppelklicken → Zertifikat installieren → Speicher „Vertrauenswürdige Stammzertifizierungsstellen“.
- **Firefox:** Einstellungen → Zertifikate anzeigen → Zertifizierungsstellen → Importieren.
- **Android:** in den Einstellungen nach „CA-Zertifikat“ suchen und dort installieren.

**Per QR-Code:** im Reiter „Stammzertifikate“ auf „QR-Code“ klicken und mit dem Gerät scannen. Dafür ist das Zertifikat (nie ein Schlüssel) bis zum Schließen des Dialogs, höchstens 10 Minuten, unter Port 5260 im Heimnetz erreichbar.

## Erneuern

Serverzertifikate laufen nach der gewählten Zeit ab (Vorgabe 3650 Tage, höchstens bis zum Ablauf der CA). In der Liste auf „Erneuern“ klicken,
CA-Passwort eingeben und die neuen Dateien auf den Server kopieren. An den Geräten ändert sich nichts.

## FRITZ!Box

In der Tabelle `.pem` herunterladen (enthält Zertifikat, Stammzertifikat und unverschlüsselten privaten Schlüssel).
In der FRITZ!Box unter Internet → Freigaben → FRITZ!Box-Dienste als eigenes Zertifikat importieren, das Kennwortfeld bleibt leer.
