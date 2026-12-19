# Aufträge für die 5 Prüf-Agenten

Jeder Auftrag beginnt mit diesem gemeinsamen Vorspann (einfügen):

> Du prüfst auf einem Windows-11-Home-PC (Windows PowerShell 5.1, Tool "PowerShell") NUR LESEND. Ändere NICHTS (keine Set-/Add-/Enable-/Disable-/Remove-Befehle, keine Registry-Schreibzugriffe, nichts installieren oder deinstallieren). Keine Befehle, die Admin-Rechte anfordern oder eine UAC-Abfrage auslösen; was ohne Admin nicht lesbar ist, als "nicht lesbar ohne Admin" notieren. Lies keine Passwörter, Tokens oder WLAN-Schlüssel aus. Starte keinen Virenscan. Hinweis: HKCU kann in dieser Umgebung eine private Kopie sein; HKLM, Cmdlets und WMI sind verlässlich. Benutzerprofil: $env:USERPROFILE (Desktop/Dokumente können in OneDrive liegen).
>
> Liefere AUF DEUTSCH: eine Tabelle Punkt | Status (OK / WARNUNG / PROBLEM / nicht lesbar) | Ist-Wert | Empfehlung. Darunter "Empfohlene Änderungen" nach Priorität: Nutzen in 1 laienverständlichen Satz, Nebenwirkung, genaue Umsetzung (Klickweg oder exakter Befehl, mit Hinweis ob Admin nötig). Nur Gemessenes berichten, nichts erfinden.

## 1. Virenschutz und Systemhärtung

- `Get-MpComputerStatus`, `Get-MpPreference`: Echtzeitschutz, AMRunningMode, Cloud-Schutz (MAPSReporting), Probenübermittlung, PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess, Manipulationsschutz, Signaturalter, Ausschlüsse (brauchen Admin → notieren), Scan-Planung, FullScanAge/QuickScanAge.
- Drittanbieter-AV über `root/SecurityCenter2 AntiVirusProduct` (productState dekodieren: aktiv/inaktiv, aktuell/veraltet). Ist McAfee noch da?
- SmartScreen (HKLM-Richtlinien, Explorer SmartScreenEnabled), Speicherintegrität/HVCI und VBS (`Win32_DeviceGuard`), Smart App Control, LSA-Schutz (RunAsPPL), Secure Boot (HKLM UEFISecureBootEnabled), TPM.
- Geräteverschlüsselung/BitLocker (Shell-Eigenschaft System.Volume.BitLockerProtection, HKLM `...\Control\BitLocker PreventDeviceEncryption`).
- Firewall: Profile, Standardaktion eingehend, aktives Netzwerkprofil, auffällige eingehende Allow-Regeln von Fremdprogrammen (besonders Programme aus Downloads/Temp).
- Exploit-Schutz (`Get-ProcessMitigation -System`).
- Defender-Ereignisprotokoll: Funde (Ereignis 1116/1117) seit dem letzten Check.

## 2. Konten und Anmeldung

- `Get-LocalUser`, Administratoren-Gruppe, Microsoft- oder lokales Konto, weitere Admins, Gast aktiv?
- UAC-Stufe (EnableLUA, ConsentPromptBehaviorAdmin, PromptOnSecureDesktop).
- AutoAdminLogon (nur ob gesetzt; DefaultPassword nur auf Existenz prüfen, nie auslesen).
- Windows Hello/PIN (indirekt), Bildschirmsperre/Standby-Zeiten (`powercfg /query`), `net accounts`.
- `cmdkey /list`: nur Anzahl und Zielnamen.
- Geplante Aufgaben außerhalb `\Microsoft\*` mit Signaturprüfung der Exe (Schutz-Zentrale-Aufgaben sind gewollt).
- Autostart-Dienste von Drittanbietern mit Signatur; unsignierte oder Pfade in Temp/AppData/Downloads hervorheben.
- Falls täglich mit Admin-Konto gearbeitet wird: Option "separates Standardkonto" mit Vor- und Nachteilen erklären, ohne es zu erzwingen.

## 3. Software und Updates

- Installierte Programme (HKLM Uninstall, WOW6432Node, HKCU mit Vorbehalt). Hervorheben: Fernwartung, Krypto-Miner, Toolbars, "Cleaner/Driver-Updater", Torrent, unbekannte Herausgeber, alte Laufzeiten (Java, .NET ohne Support), McAfee-Reste.
- `winget upgrade --include-unknown --accept-source-agreements --disable-interactivity`: veraltete Programme mit IDs (nur auflisten, nichts aktualisieren).
- Windows-Version/Build, letzte Updates (`Get-HotFix`), fehlgeschlagene Funktionsupdates, ausstehender Neustart (RebootRequired, PendingFileRenameOperations).
- Browser und Versionen; Erweiterungen von Chrome/Edge aus `%LOCALAPPDATA%\...\User Data\*\Extensions\*\manifest.json` (Namen auflösen, seriös vs. riskant).
- Autostart-Ordner (Benutzer und alle Benutzer).
- Download-Ordner: 30 neueste ausführbare Dateien/ZIPs mit Datum, Größe, Signatur – nicht öffnen.

## 4. Netzwerk und Fernzugriff

- `Get-NetConnectionProfile` (Öffentlich ist gut), Adapter, IP/Gateway/DNS (fremde DNS = Alarm), IPv6.
- `netsh wlan show interfaces` (WPA2/WPA3), gespeicherte Profile mit Auto-Connect (offene Netze hervorheben; kein key=clear).
- Proxy/WPAD, hosts-Datei (aktive Einträge), Freigaben (`Get-SmbShare`), SMB1.
- Remotedesktop, Remoteunterstützung (fAllowToGetHelp), WinRM, sshd, Fernwartungstools (TeamViewer, AnyDesk, RustDesk, …).
- Lauschende Ports mit Prozess (an 0.0.0.0/:: = von außen erreichbar), jeden Nicht-Windows-Prozess einordnen.
- Ausgehende Verbindungen nach Prozess; Auffälliges (Prozesse aus Temp/AppData; der Claude-Prozess selbst ist bekannt).
- UPnP-Dienste; Hinweis, dass Router-Portfreigaben nicht sichtbar sind.
- Zusätzlich: Checkliste für die Router-App bzw. -Oberfläche (WPA3, starkes WLAN-Passwort, Gastnetz, Firmware, unbekannte Geräte) – als "nicht von hier prüfbar" markieren.

## 5. Backup und Code-Prüfung der Schutz-Zentrale

**Teil A – Datensicherung:** OneDrive läuft? Desktop/Dokumente/Bilder umgeleitet? Grobe Größe (kostenloses OneDrive = 5 GB). OneDrive-Sync ist kein echtes Backup – gibt es zusätzlich Dateiversionsverlauf, Windows-Sicherung, externe Laufwerke, Backup-Software? Systemwiederherstellung aktiv? Freier Speicher auf C:. Empfehlung für ein einfaches Backup-Konzept (z. B. OneDrive + externe Festplatte mit Dateiversionsverlauf) mit Einrichtungsschritten.

**Teil B – Code-Review:** `<Pfad zur Schutz-Zentrale>\Schutz-Zentrale.ps1` (PowerShell 5.1, WinForms, UTF-8 mit BOM) samt `unsichtbar-starten.vbs`, `unsichtbar-vollscan.vbs` und `daten\`. Nur echte Fehler suchen, die im Betrieb zuschlagen: falsche Fund-Logik (MpCmdRun-Exitcodes 0/2, Zeitfenster von Get-MpThreatDetection), Fehlalarme, verpasste Meldungen, Pfade mit Leerzeichen/Umlauten/OneDrive, JSON-Encoding (BOM), Rennbedingungen zwischen Anmelde- und Sonntags-Scan, Sicherheitsprobleme. Die Schutz-Zentrale nicht mit `-Automatik`, `-Scan`, `-Einrichten` oder `-Ausschalten` starten; `-Bericht` ist erlaubt. Tests nur in einer Kopie im Scratchpad. Ergebnis: Liste mit Schweregrad, Zeilennummer, Szenario und konkretem Fix.
