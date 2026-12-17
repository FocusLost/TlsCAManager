# TlsCAManager

Kleine Webanwendung für eigene Stammzertifikate und Serverzertifikate im Heimnetz.

## Starten

```
cd C:\DEVELOP\TlsCAManager
dotnet run
```

Dann http://localhost:5259 öffnen (geht nur auf diesem Rechner). Beenden mit Strg+C.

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

## Erneuern

Serverzertifikate laufen nach der gewählten Zeit ab (Vorgabe 3650 Tage, höchstens bis zum Ablauf der CA). In der Liste auf „Erneuern“ klicken,
CA-Passwort eingeben und die neuen Dateien auf den Server kopieren. An den Geräten ändert sich nichts.

## FRITZ!Box

In der Tabelle `.pem` herunterladen (enthält Zertifikat, Stammzertifikat und unverschlüsselten privaten Schlüssel).
In der FRITZ!Box unter Internet → Freigaben → FRITZ!Box-Dienste als eigenes Zertifikat importieren, das Kennwortfeld bleibt leer.
