# Schutz-Zentrale + PC-Sicherheitscheck

Zwei Werkzeuge für einen privaten Windows-11-PC:

1. **Schutz-Zentrale** – ein kleines PowerShell-Programm mit Oberfläche, das den **Microsoft Defender ergänzt** (nicht ersetzt): PC-Check, Datei-Prüfung, Wächter für Autostart und offene Ports, Virenscans und ein stiller automatischer Schutz bei jeder Anmeldung.
2. **Skill „schutzzentrale“** – ein Skill für Claude, der den PC mit fünf parallelen Prüf-Agenten durchleuchtet, die Lücken nach Wichtigkeit sortiert und sie gemeinsam mit dir schließt.

> ⚠️ Kein Ersatz für einen Virenscanner. Die Schutz-Zentrale nutzt den eingebauten Microsoft Defender und macht ihn bequemer und automatischer. Lass den Defender immer eingeschaltet und installiere keinen zweiten Virenscanner mit Echtzeitschutz.

---

## Schutz-Zentrale

### Funktionen

| Tab | Was es macht |
|---|---|
| **PC-Check** | Prüft Defender, Echtzeitschutz, Virendefinitionen, letzten Schnell- und Vollscan, Manipulationsschutz, Firewall, Windows-Updates, Benutzerkontensteuerung, Remotedesktop und den automatischen Schutz. Grün = ok, Gelb = Warnung, Rot = Problem. |
| **Datei prüfen** | Datei hineinziehen → Defender-Scan, digitale Signatur, optional Abgleich des SHA-256-Hashs mit VirusTotal (nur der Hash verlässt den PC). |
| **Wächter** | Merkt sich den Normalzustand und zeigt neue Autostart-Programme, neue Programme mit offenem Port und neue Geräte im Netzwerk. |
| **Virenscan** | Schnell- oder Vollscan per Knopfdruck, Automatik ein/aus, Protokoll öffnen. |

### Automatischer Schutz

- **Bei jeder Windows-Anmeldung** (1 Minute danach): Schnellscan, Defender-Check, Wächter-Vergleich.
- **Jeden Sonntag um 12:00**: Vollscan (wird nachgeholt, wenn der PC aus war).
- **Ist alles in Ordnung, bleibt es still.** Nur bei Funden, neuen Autostart-/Netzprogrammen oder wenn der Schutz selbst ausfällt erscheint ein Meldefenster.
- Jeder Lauf steht in `daten\protokoll.txt`.
- Läuft gerade ein anderer Scan, wird gewartet statt Fehlalarm geschlagen; zwei Automatik-Läufe gleichzeitig sind ausgeschlossen.

### Installation

1. Ordner `schutz-zentrale` an einen festen Ort kopieren, z. B. `Dokumente\Schutz-Zentrale`.
2. `Schutz-Zentrale starten.bat` doppelklicken – fertig. Keine Installation, keine Zusatzsoftware.
3. Automatischen Schutz einschalten: im Tab **Virenscan** auf „Automatik ein/aus“ klicken, oder:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\Schutz-Zentrale.ps1 -Einrichten
   ```

### Befehlszeile

```powershell
.\Schutz-Zentrale.ps1 -Bericht              # PC-Check als Text
.\Schutz-Zentrale.ps1 -Scan Schnell         # oder: -Scan Voll
.\Schutz-Zentrale.ps1 -Automatik -Konsole   # Testlauf der Automatik, Ergebnis als Text
.\Schutz-Zentrale.ps1 -Vorschau             # Meldefenster mit Beispieldaten anzeigen
.\Schutz-Zentrale.ps1 -Einrichten           # Anmelde-Scan + Sonntags-Vollscan einrichten
.\Schutz-Zentrale.ps1 -Ausschalten          # beides wieder entfernen
```

(Jeweils mit `powershell -ExecutionPolicy Bypass -File` davor, falls Skripte gesperrt sind.)

### Zusätzliche Windows-Härtung (optional)

`werkzeuge\Schutz-Einstellungen.bat` doppelklicken (fragt einmal nach Admin-Rechten). Schaltet ein:
- Blockieren potenziell unerwünschter Apps (Adware, Toolbars)
- Netzwerkschutz (gefährliche Webseiten in allen Programmen sperren)
- Ransomware-Schutz im **Testmodus** (protokolliert nur)
- Remoteunterstützung aus
- schließt einige typische unnötige Firewall-Freigaben

Prüfe die Datei vor dem Start – sie ändert Systemeinstellungen.

### Voraussetzungen

Windows 10/11, Windows PowerShell 5.1 (vorinstalliert), Microsoft Defender als aktiver Virenschutz. Läuft ohne Administratorrechte; nur `werkzeuge\Schutz-Einstellungen` braucht sie.

---

## Skill „schutzzentrale“

Ordner `skill/schutzzentrale` – ein [Agent Skill](https://docs.claude.com/) für Claude (Claude Code / Claude Desktop).

**Was er tut:**
1. Fünf Prüf-Agenten laufen parallel und **nur lesend**: Virenschutz & Härtung · Konten & Anmeldung · Software & Updates · Netzwerk & Fernzugriff · Backup & Code-Review der Schutz-Zentrale.
2. Die Ergebnisse werden in 🔴 sofort / 🟡 empfohlen / ⚪ optional sortiert.
3. Lücken werden einzeln und gemeinsam geschlossen – Admin-Abfragen, Konto-Einstellungen und Passwörter bleiben immer beim Menschen.
4. Updates per `winget`, Neustart erst, wenn kein Scan mehr läuft.

**Installation:** Ordner `schutzzentrale` als Skill hinzufügen (z. B. nach `~/.claude/skills/` kopieren oder als `.skill`-Datei packen und in Claude hochladen). Auslösen mit „prüf meinen PC“, „Sicherheits-Check“ oder „Komplettschutz einrichten“.

Vor dem ersten Einsatz den Abschnitt **„Ausgangslage“** in `SKILL.md` an den eigenen PC anpassen.

---

## Lizenz

[MIT](LICENSE) – du darfst den Code frei nutzen, verändern und weitergeben, solange der Lizenzhinweis erhalten bleibt.

## Haftung

Privates Projekt ohne Gewähr. Es erkennt nicht alles und ersetzt weder Updates noch Backups noch Vorsicht bei E-Mails und Downloads. Die meisten Angriffe kommen über Phishing und schwache Passwörter – Zwei-Faktor-Anmeldung und ein Backup auf einer externen Festplatte bringen oft mehr als jedes Zusatzprogramm.
