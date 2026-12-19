#Requires -Version 5.1
<#
  Schutz-Zentrale – dein eigenes Sicherheits-Werkzeug für Windows
  ---------------------------------------------------------------
  Ergänzt den Microsoft Defender (ersetzt ihn NICHT):
    1. PC-Check      – prüft Virenschutz, Firewall, Updates, Fernzugriff usw.
    2. Datei prüfen  – scannt eine Datei mit dem Defender und optional bei VirusTotal
    3. Wächter       – merkt sich den Normalzustand und meldet neue Autostart-
                       Programme, neue offene Ports und neue Geräte im Netzwerk
    4. Virenscan     – startet einen Schnell- oder Vollscan des ganzen PCs mit dem Defender

  Start mit Oberfläche:   Doppelklick auf "Schutz-Zentrale starten.bat"
  Nur Textbericht:        powershell -ExecutionPolicy Bypass -File Schutz-Zentrale.ps1 -Bericht
  Virenscan ohne Fenster: powershell -ExecutionPolicy Bypass -File Schutz-Zentrale.ps1 -Scan Schnell   (oder Voll)

  Automatischer Schutz (bei jeder Windows-Anmeldung, still – meldet sich nur bei Auffälligkeiten):
    einschalten:  ... -File Schutz-Zentrale.ps1 -Einrichten
    ausschalten:  ... -File Schutz-Zentrale.ps1 -Ausschalten
    Testlauf:     ... -File Schutz-Zentrale.ps1 -Automatik -Konsole   (Ergebnis als Text statt Meldefenster)
#>
param(
    [switch]$Bericht,
    [ValidateSet('Schnell', 'Voll')][string]$Scan,
    [switch]$Automatik,
    [switch]$Konsole,
    [switch]$Einrichten,
    [switch]$Ausschalten,
    [switch]$Vorschau,
    [switch]$Voll
)

$ErrorActionPreference = 'Continue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Basis = Split-Path -Parent $MyInvocation.MyCommand.Path
$DatenOrdner = Join-Path $Basis 'daten'
if (-not (Test-Path $DatenOrdner)) { New-Item -ItemType Directory -Path $DatenOrdner | Out-Null }
$KonfigDatei   = Join-Path $DatenOrdner 'konfig.json'
$BaselineDatei = Join-Path $DatenOrdner 'waechter-basis.json'
$AutoBasisDatei = Join-Path $DatenOrdner 'automatik-basis.json'
$ProtokollDatei = Join-Path $DatenOrdner 'protokoll.txt'
$AufgabenName   = 'Schutz-Zentrale Anmelde-Scan'

# ------------------------------------------------------------------ Hilfen
function New-Ergebnis([string]$Bereich, [string]$Status, [string]$Text) {
    [pscustomobject]@{ Bereich = $Bereich; Status = $Status; Text = $Text }
}

function Read-JsonDatei([string]$Datei) {
    # liefert $null, wenn die Datei fehlt, leer oder beschädigt ist (statt Fehler)
    if (-not (Test-Path $Datei)) { return $null }
    foreach ($versuch in 1..3) {
        try { return (Get-Content $Datei -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop) }
        catch { Start-Sleep -Milliseconds 500 }   # z. B. OneDrive hält die Datei kurz fest
    }
    $null
}

function Save-JsonAtomar($Objekt, [string]$Datei) {
    # erst in eine Hilfsdatei schreiben, dann austauschen – so bleibt bei Absturz/Stromausfall nie eine halbe Datei zurück
    $tmp = "$Datei.tmp"
    [IO.File]::WriteAllText($tmp, ($Objekt | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding $false))
    if (Test-Path $Datei) { [IO.File]::Replace($tmp, $Datei, [NullString]::Value) } else { [IO.File]::Move($tmp, $Datei) }
}

function Get-Konfig {
    $k = Read-JsonDatei $KonfigDatei
    if (-not $k) { $k = [pscustomobject]@{} }
    foreach ($n in 'VirusTotalKey', 'LetzterAutoLauf') {
        if (-not $k.PSObject.Properties[$n]) { $k | Add-Member -NotePropertyName $n -NotePropertyValue '' }
    }
    $k
}

function Save-Konfig($Konfig) { Save-JsonAtomar $Konfig $KonfigDatei }

# ------------------------------------------------------------------ 1. PC-Check
function Get-SicherheitsCheck {
    $e = New-Object System.Collections.Generic.List[object]

    # Virenschutz (Windows-Sicherheitscenter kennt auch Fremdprodukte wie Avira)
    try {
        $avs = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop
        $namen = ($avs | ForEach-Object { $_.displayName }) -join ', '
        if ($namen) { $e.Add((New-Ergebnis 'Virenschutz' 'INFO' "Installiert: $namen")) }
    } catch {}

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($mp.AntivirusEnabled) { $e.Add((New-Ergebnis 'Virenschutz' 'OK' 'Microsoft Defender ist aktiv')) }
        else { $e.Add((New-Ergebnis 'Virenschutz' 'PROBLEM' 'Microsoft Defender ist ausgeschaltet – prüfe, ob ein anderer Virenschutz läuft')) }

        if ($mp.RealTimeProtectionEnabled) { $e.Add((New-Ergebnis 'Echtzeitschutz' 'OK' 'Dateien werden beim Öffnen geprüft')) }
        else { $e.Add((New-Ergebnis 'Echtzeitschutz' 'PROBLEM' 'Echtzeitschutz ist AUS – in "Windows-Sicherheit" einschalten')) }

        $alter = [int]$mp.AntivirusSignatureAge
        if ($alter -le 2) { $e.Add((New-Ergebnis 'Virendefinitionen' 'OK' "Aktuell (Alter: $alter Tag(e))")) }
        else { $e.Add((New-Ergebnis 'Virendefinitionen' 'WARNUNG' "Seit $alter Tagen nicht aktualisiert – Windows Update ausführen")) }

        $scan = [long]$mp.QuickScanAge
        if ($scan -gt 10000) { $e.Add((New-Ergebnis 'Letzter Scan' 'WARNUNG' 'Noch nie ein Schnellscan durchgeführt')) }
        elseif ($scan -le 7) { $e.Add((New-Ergebnis 'Letzter Scan' 'OK' "Schnellscan vor $scan Tag(en)")) }
        else { $e.Add((New-Ergebnis 'Letzter Scan' 'WARNUNG' "Letzter Schnellscan vor $scan Tagen")) }

        $vollAlter = [long]$mp.FullScanAge
        if ($vollAlter -gt 10000) { $e.Add((New-Ergebnis 'Letzter Vollscan' 'WARNUNG' 'Noch nie ein Vollscan abgeschlossen – im Tab "Virenscan" starten')) }
        elseif ($vollAlter -le 14) { $e.Add((New-Ergebnis 'Letzter Vollscan' 'OK' "Vollscan vor $vollAlter Tag(en)")) }
        else { $e.Add((New-Ergebnis 'Letzter Vollscan' 'WARNUNG' "Letzter Vollscan vor $vollAlter Tagen")) }

        if ($mp.IsTamperProtected) { $e.Add((New-Ergebnis 'Manipulationsschutz' 'OK' 'Schadsoftware kann den Defender nicht einfach abschalten')) }
        else { $e.Add((New-Ergebnis 'Manipulationsschutz' 'WARNUNG' 'Manipulationsschutz ist aus – in "Windows-Sicherheit" einschalten')) }
    } catch {
        $e.Add((New-Ergebnis 'Virenschutz' 'WARNUNG' 'Defender-Status nicht lesbar (evtl. läuft ein anderer Virenschutz)'))
    }

    # Firewall
    try {
        $profile = Get-NetFirewallProfile -ErrorAction Stop
        $aus = @($profile | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
        if ($aus.Count -eq 0) { $e.Add((New-Ergebnis 'Firewall' 'OK' 'Firewall ist für alle Netzwerke aktiv')) }
        else { $e.Add((New-Ergebnis 'Firewall' 'PROBLEM' ("Firewall AUS für: " + ($aus -join ', ')))) }
    } catch { $e.Add((New-Ergebnis 'Firewall' 'WARNUNG' 'Firewall-Status nicht lesbar')) }

    # Windows-Updates
    try {
        $letztes = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } |
                   Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($letztes) {
            $tage = [int]((Get-Date) - $letztes.InstalledOn).TotalDays
            if ($tage -le 45) { $e.Add((New-Ergebnis 'Windows-Updates' 'OK' "Letztes Update vor $tage Tag(en)")) }
            else { $e.Add((New-Ergebnis 'Windows-Updates' 'WARNUNG' "Letztes Update vor $tage Tagen – Windows Update öffnen")) }
        }
    } catch {}

    # Benutzerkontensteuerung
    $uac = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue).EnableLUA
    if ($uac -eq 1) { $e.Add((New-Ergebnis 'Benutzerkontensteuerung' 'OK' 'Programme brauchen deine Erlaubnis für Admin-Rechte')) }
    else { $e.Add((New-Ergebnis 'Benutzerkontensteuerung' 'PROBLEM' 'UAC ist abgeschaltet – Programme bekommen unbemerkt Admin-Rechte')) }

    # Remotedesktop
    $rdp = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections
    if ($rdp -eq 0) { $e.Add((New-Ergebnis 'Fernzugriff (RDP)' 'WARNUNG' 'Remotedesktop ist erlaubt – abschalten, wenn du ihn nicht brauchst')) }
    else { $e.Add((New-Ergebnis 'Fernzugriff (RDP)' 'OK' 'Remotedesktop ist aus')) }

    # Automatischer Schutz der Schutz-Zentrale
    $aufgabe = Get-ScheduledTask -TaskName $AufgabenName -ErrorAction SilentlyContinue
    if (-not $aufgabe) { $e.Add((New-Ergebnis 'Automatischer Schutz' 'WARNUNG' 'Aus – im Tab "Virenscan" einschalten')) }
    elseif ($aufgabe.State -eq 'Disabled') { $e.Add((New-Ergebnis 'Automatischer Schutz' 'PROBLEM' 'Die Anmelde-Aufgabe wurde deaktiviert!')) }
    else {
        $k = Get-Konfig
        if ($k.LetzterAutoLauf) {
            $lz = [datetime]$k.LetzterAutoLauf
            $tage = [int]((Get-Date) - $lz).TotalDays
            if ($tage -gt 3) { $e.Add((New-Ergebnis 'Automatischer Schutz' 'WARNUNG' "Letzter abgeschlossener Lauf vor $tage Tagen ($($lz.ToString('dd.MM.yyyy HH:mm'))) – läuft die Aufgabe noch?")) }
            else { $e.Add((New-Ergebnis 'Automatischer Schutz' 'OK' "Scan bei jeder Anmeldung aktiv – letzter Lauf: $($lz.ToString('dd.MM.yyyy HH:mm'))")) }
        } else { $e.Add((New-Ergebnis 'Automatischer Schutz' 'OK' 'Scan bei jeder Anmeldung aktiv – letzter Lauf: noch nie')) }
    }
    $voll = Get-ScheduledTask -TaskName $VollscanAufgabe -ErrorAction SilentlyContinue
    if (-not $voll) { $e.Add((New-Ergebnis 'Sonntags-Vollscan' 'WARNUNG' 'Nicht eingerichtet – im Tab "Virenscan" die Automatik aus- und wieder einschalten')) }
    elseif ($voll.State -eq 'Disabled') { $e.Add((New-Ergebnis 'Sonntags-Vollscan' 'PROBLEM' 'Die Sonntags-Aufgabe wurde deaktiviert!')) }
    else {
        $vi = $voll | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue
        $wann = if ($vi -and $vi.LastRunTime -and $vi.LastRunTime.Year -gt 2000) { $vi.LastRunTime.ToString('dd.MM.yyyy HH:mm') } else { 'noch nie' }
        $e.Add((New-Ergebnis 'Sonntags-Vollscan' 'OK' "Jeden Sonntag $VollscanUhrzeit Uhr – zuletzt: $wann"))
    }

    # Info-Zahlen
    $auto = @(Get-AutostartEintraege)
    $e.Add((New-Ergebnis 'Autostart' 'INFO' "$($auto.Count) Programme starten mit Windows (Details im Tab 'Wächter')"))
    $ports = @(Get-OffenePorts)
    $e.Add((New-Ergebnis 'Offene Ports' 'INFO' "$($ports.Count) Programme warten auf Verbindungen von außen (Details im Tab 'Wächter')"))

    $e
}

# ------------------------------------------------------------------ Systemdaten
function Get-AutostartEintraege {
    Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue |
        ForEach-Object { [pscustomobject]@{ Name = $_.Name; Befehl = $_.Command; Ort = $_.Location } } |
        Sort-Object Name
}

function Get-OffenePorts {
    $liste = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -notin @('127.0.0.1', '::1') }
    $erg = foreach ($c in $liste) {
        $p = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
        [pscustomobject]@{ Port = [int]$c.LocalPort; Programm = $(if ($p) { $p.ProcessName } else { "PID $($c.OwningProcess)" }) }
    }
    $erg | Sort-Object Port, Programm -Unique
}

function Get-NetzwerkGeraete {
    Get-NetNeighbor -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object {
            $_.State -in @('Reachable', 'Stale', 'Delay', 'Probe') -and
            $_.LinkLayerAddress -and
            $_.LinkLayerAddress -notin @('00-00-00-00-00-00', 'FF-FF-FF-FF-FF-FF') -and
            $_.IPAddress -notmatch '^(22[4-9]|23\d|255)\.' -and
            $_.IPAddress -notlike '169.254.*'
        } |
        ForEach-Object { [pscustomobject]@{ IP = $_.IPAddress; MAC = $_.LinkLayerAddress } } |
        Sort-Object MAC -Unique
}

# ------------------------------------------------------------------ 3. Wächter
function Get-IstZustand {
    [pscustomobject]@{
        Zeit      = (Get-Date).ToString('dd.MM.yyyy HH:mm')
        Autostart = @(Get-AutostartEintraege | ForEach-Object { "$($_.Name) | $($_.Befehl)" })
        Ports     = @(Get-OffenePorts | ForEach-Object { "Port $($_.Port) | $($_.Programm)" })
        Geraete   = @(Get-NetzwerkGeraete | ForEach-Object { "$($_.MAC) | $($_.IP)" })
    }
}

function Save-Basis {
    $z = Get-IstZustand
    $z | ConvertTo-Json -Depth 4 | Out-File -FilePath $BaselineDatei -Encoding utf8
    "Normalzustand gespeichert ($($z.Zeit)):",
    "  $($z.Autostart.Count) Autostart-Programme",
    "  $($z.Ports.Count) offene Ports",
    "  $($z.Geraete.Count) Geräte im Netzwerk",
    '',
    'Klicke ab jetzt regelmäßig auf "Auf Veränderungen prüfen".'
}

function Compare-MitBasis {
    if (-not (Test-Path $BaselineDatei)) {
        return @('Noch kein Normalzustand gespeichert.', 'Klicke zuerst auf "Ist-Zustand als normal speichern".')
    }
    $alt = Get-Content $BaselineDatei -Raw -Encoding UTF8 | ConvertFrom-Json
    $neu = Get-IstZustand
    $out = New-Object System.Collections.Generic.List[string]
    $out.Add("Vergleich mit Normalzustand vom $($alt.Zeit)")
    $out.Add('')
    $gefunden = $false

    $bereiche = @(
        @{ Titel = 'NEUE AUTOSTART-PROGRAMME'; Alt = @($alt.Autostart); Neu = $neu.Autostart; Tipp = 'Kennst du das Programm nicht? Im Task-Manager > Autostart deaktivieren und Datei im Tab "Datei prüfen" scannen.' },
        @{ Titel = 'NEUE OFFENE PORTS';        Alt = @($alt.Ports);     Neu = $neu.Ports;     Tipp = 'Ein unbekanntes Programm wartet auf Verbindungen aus dem Netz – prüfe, was es ist.' },
        @{ Titel = 'NEUE GERÄTE IM NETZWERK';  Alt = @($alt.Geraete);   Neu = $neu.Geraete;   Tipp = 'Unbekanntes Gerät im WLAN? In der Router-Oberfläche nachsehen und ggf. WLAN-Passwort ändern.' }
    )
    foreach ($b in $bereiche) {
        $neue = @($b.Neu | Where-Object { $_ -notin $b.Alt })
        # Geräte: nur nach MAC vergleichen (IP kann sich ändern)
        if ($b.Titel -like '*GERÄTE*') {
            $altMacs = @($b.Alt | ForEach-Object { ($_ -split ' \| ')[0] })
            $neue = @($b.Neu | Where-Object { ($_ -split ' \| ')[0] -notin $altMacs })
        }
        if ($neue.Count -gt 0) {
            $gefunden = $true
            $out.Add("!! $($b.Titel) ($($neue.Count)):")
            $neue | ForEach-Object { $out.Add("   + $_") }
            $out.Add("   Tipp: $($b.Tipp)")
            $out.Add('')
        }
    }
    if (-not $gefunden) { $out.Add('Alles unverändert – keine neuen Autostart-Programme, Ports oder Geräte.') }
    else { $out.Add('Wenn alles davon in Ordnung ist: "Ist-Zustand als normal speichern" klicken.') }
    $out
}

# ------------------------------------------------------------------ 2. Datei prüfen
function Test-Datei([string]$Pfad) {
    $out = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Pfad -PathType Leaf)) { $out.Add('Datei nicht gefunden.'); return $out }
    $info = Get-Item -LiteralPath $Pfad
    $out.Add("Datei:   $($info.FullName)")
    $out.Add(("Größe:   {0:N0} KB" -f ($info.Length / 1KB)))
    $hash = (Get-FileHash -LiteralPath $Pfad -Algorithm SHA256).Hash
    $out.Add("SHA256:  $hash")

    $sig = Get-AuthenticodeSignature -LiteralPath $Pfad -ErrorAction SilentlyContinue
    if ($sig -and $sig.Status -eq 'Valid') { $out.Add("Signatur: gültig – Herausgeber: $($sig.SignerCertificate.GetNameInfo('SimpleName', $false))") }
    elseif ($sig -and $sig.Status -eq 'NotSigned') { $out.Add('Signatur: keine (bei Programmen von bekannten Firmen ungewöhnlich)') }
    elseif ($sig) { $out.Add("Signatur: $($sig.Status) – Vorsicht!") }
    $out.Add('')

    # Microsoft Defender
    $mpExe = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
    if (Test-Path $mpExe) {
        $null = & $mpExe -Scan -ScanType 3 -File $info.FullName -DisableRemediation 2>$null
        switch ($LASTEXITCODE) {
            0       { $out.Add('[OK]  Microsoft Defender: keine Bedrohung gefunden') }
            2       { $out.Add('[!!]  Microsoft Defender: BEDROHUNG GEFUNDEN – Datei nicht öffnen! Details in "Windows-Sicherheit" > Schutzverlauf') }
            default { $out.Add("[?]   Microsoft Defender: Scan nicht möglich (Code $LASTEXITCODE)") }
        }
    } else { $out.Add('[?]   Microsoft Defender nicht gefunden') }

    # VirusTotal (nur der Hash wird gesendet, nicht die Datei)
    $key = (Get-Konfig).VirusTotalKey
    if ([string]::IsNullOrWhiteSpace($key)) {
        $out.Add('[i]   VirusTotal: kein API-Schlüssel hinterlegt (unten eintragen für Prüfung mit 70+ Scannern)')
    } else {
        try {
            $r = Invoke-RestMethod -Uri "https://www.virustotal.com/api/v3/files/$hash" -Headers @{ 'x-apikey' = $key } -TimeoutSec 20
            $s = $r.data.attributes.last_analysis_stats
            $gesamt = [int]$s.malicious + [int]$s.suspicious + [int]$s.undetected + [int]$s.harmless
            if ([int]$s.malicious -gt 0) {
                $out.Add("[!!]  VirusTotal: $($s.malicious) von $gesamt Scannern melden SCHADSOFTWARE")
            } elseif ([int]$s.suspicious -gt 0) {
                $out.Add("[!]   VirusTotal: $($s.suspicious) von $gesamt Scannern finden die Datei verdächtig")
            } else {
                $out.Add("[OK]  VirusTotal: 0 von $gesamt Scannern melden etwas")
            }
            $out.Add("      https://www.virustotal.com/gui/file/$hash")
        } catch {
            $code = 0
            if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode }
            switch ($code) {
                404     { $out.Add('[i]   VirusTotal: Datei dort noch unbekannt (bei seltenen Dateien normal; selbst hochladen auf virustotal.com möglich)') }
                401     { $out.Add('[?]   VirusTotal: API-Schlüssel ungültig') }
                429     { $out.Add('[?]   VirusTotal: zu viele Anfragen – kurz warten (max. 4 pro Minute)') }
                default { $out.Add("[?]   VirusTotal: nicht erreichbar ($($_.Exception.Message))") }
            }
        }
    }
    $out
}

# ------------------------------------------------------------------ 4. Virenscan
$MpExe = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'

function Start-Virenscan([string]$Art) {
    # Startet den Scan als eigenen Prozess und gibt ihn zurück (Fenster bleibt bedienbar)
    $typ = if ($Art -eq 'Voll') { 2 } else { 1 }
    Start-Process -FilePath $MpExe -ArgumentList "-Scan -ScanType $typ" -WindowStyle Hidden -PassThru
}

function Get-ScanBericht([string]$Art, [datetime]$Start, [int]$Code) {
    $out = New-Object System.Collections.Generic.List[string]
    $dauer = (Get-Date) - $Start
    $out.Add(("{0}-Scan beendet nach {1} Min. {2} Sek." -f $Art, [math]::Floor($dauer.TotalMinutes), $dauer.Seconds))
    $out.Add('')
    $funde = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Start.AddMinutes(-1) })
    if ($Code -eq 0 -and $funde.Count -eq 0) {
        $out.Add('[OK]  Keine Viren oder Schadprogramme gefunden. Dein PC ist sauber.')
    } elseif ($funde.Count -gt 0) {
        $out.Add("[!!]  $($funde.Count) BEDROHUNG(EN) GEFUNDEN:")
        $namen = @{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $namen[$_.ThreatID] = $_.ThreatName }
        foreach ($f in $funde) {
            $out.Add("      - $($namen[$f.ThreatID])")
            foreach ($r in $f.Resources) { $out.Add("          $r") }
        }
        $out.Add('')
        $out.Add('Der Defender hat die Funde in Quarantäne verschoben bzw. entfernt.')
        $out.Add('Details: "Windows-Sicherheit" > "Viren- & Bedrohungsschutz" > "Schutzverlauf".')
    } elseif ($Code -eq 2) {
        $out.Add('[!!]  Der Defender hat eine BEDROHUNG gemeldet (bereits bekannt). Bitte "Windows-Sicherheit" > "Schutzverlauf" öffnen und die empfohlene Aktion ausführen.')
    } else {
        $out.Add("[?]   Scan mit Code $Code beendet. Bitte in 'Windows-Sicherheit' > 'Schutzverlauf' nachsehen.")
    }
    $st = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($st) { $out.Add(''); $out.Add("Virendefinitionen: Version $($st.AntivirusSignatureVersion) vom $($st.AntivirusSignatureLastUpdated.ToString('dd.MM.yyyy HH:mm'))") }
    $out
}

# ------------------------------------------------------------------ 5. Automatischer Schutz bei Anmeldung
function Write-Protokoll([string]$Text) {
    ('{0}  {1}' -f (Get-Date -Format 'dd.MM.yyyy HH:mm'), $Text) | Out-File -FilePath $ProtokollDatei -Append -Encoding utf8
    $zeilen = @(Get-Content $ProtokollDatei -Encoding UTF8)
    if ($zeilen.Count -gt 1000) { $zeilen[-800..-1] | Out-File -FilePath $ProtokollDatei -Encoding utf8 }
}

function Get-ExeName([string]$Befehl) {
    if ($Befehl -match '([^\\/"]+\.(exe|bat|cmd|vbs|js|ps1|lnk|dll))') { return $Matches[1].ToLower() }
    $Befehl
}

# Vergleichsschlüssel bewusst grob, damit Updates (neue Versionsordner, neue Port-Nummern) keinen Fehlalarm auslösen
function Get-AutoZustand {
    [pscustomobject]@{
        Autostart = @(Get-AutostartEintraege | ForEach-Object { "$($_.Name) | $(Get-ExeName $_.Befehl)" } | Sort-Object -Unique)
        Programme = @(Get-OffenePorts | Where-Object { $_.Programm -notlike 'PID *' } | ForEach-Object { $_.Programm } | Sort-Object -Unique)
    }
}

function Save-AutoBasis($Zustand) { Save-JsonAtomar $Zustand $AutoBasisDatei }

function Invoke-AutomatikLauf([string]$ScanArt = 'Schnell') {
    $titel = if ($ScanArt -eq 'Voll') { 'Sonntags-Vollscan' } else { 'Anmelde-Scan' }
    # Liefert ein Objekt mit allen Auffälligkeiten; leer = alles in Ordnung
    $erg = [pscustomobject]@{
        Schutz   = New-Object System.Collections.Generic.List[string]   # Defender-/Scan-Probleme
        Viren    = New-Object System.Collections.Generic.List[string]   # Funde
        Waechter = New-Object System.Collections.Generic.List[string]   # neue Autostart-Programme / Netzprogramme
        NeuerZustand = $null
    }
    $konfig = Get-Konfig
    $seit = if ($konfig.LetzterAutoLauf) { [datetime]$konfig.LetzterAutoLauf } else { (Get-Date).AddDays(-1) }

    # 1) Ist der Defender überhaupt einsatzbereit?
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if (-not $mp.AntivirusEnabled)          { $erg.Schutz.Add('Der Microsoft Defender ist AUSGESCHALTET.') }
        if (-not $mp.RealTimeProtectionEnabled) { $erg.Schutz.Add('Der Echtzeitschutz ist AUS – Dateien werden beim Öffnen nicht mehr geprüft.') }
    } catch { $erg.Schutz.Add('Der Zustand des Microsoft Defenders ist nicht lesbar.') }

    # 2) Scan. Läuft schon ein anderer Defender-Scan, erst warten (max. 2 Std.), sonst gäbe es einen Fehlalarm
    $code = $null
    if (Test-Path $MpExe) {
        $bis = (Get-Date).AddHours(2)
        while ((Get-Process MpCmdRun -ErrorAction SilentlyContinue) -and (Get-Date) -lt $bis) { Start-Sleep -Seconds 60 }
        foreach ($versuch in 1..2) {
            $p = Start-Virenscan $ScanArt
            $p.WaitForExit()
            $code = $p.ExitCode
            if ($code -in @(0, 2)) { break }
            if ($versuch -eq 1) { Start-Sleep -Seconds 300 }
        }
        if ($code -notin @(0, 2)) {
            # Nur Alarm schlagen, wenn der letzte erfolgreiche Scan wirklich zu lange her ist
            $st = Get-MpComputerStatus -ErrorAction SilentlyContinue
            $alter = if ($ScanArt -eq 'Voll') { [long]$st.FullScanAge } else { [long]$st.QuickScanAge }
            $grenze = if ($ScanArt -eq 'Voll') { 14 } else { 3 }
            if ($st -and $alter -le $grenze) { Write-Protokoll "${titel}: Scan nicht möglich (Code $code), letzter erfolgreicher vor $alter Tag(en) – kein Alarm" }
            else { $erg.Schutz.Add("Der $ScanArt-Scan ist fehlgeschlagen (Fehlercode $code).") }
        }
    } else { $erg.Schutz.Add('Der Microsoft Defender wurde nicht gefunden – es konnte nicht gescannt werden.') }

    # 2b) Virendefinitionen erst NACH dem Scan prüfen – dann ist das Internet sicher verbunden
    $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($mp -and [int]$mp.AntivirusSignatureAge -gt 3 -and (Test-Path $MpExe)) {
        $null = & $MpExe -SignatureUpdate 2>$null
        $mp = Get-MpComputerStatus -ErrorAction SilentlyContinue
    }
    if ($mp -and [int]$mp.AntivirusSignatureAge -gt 7) { $erg.Schutz.Add("Die Virendefinitionen sind $([int]$mp.AntivirusSignatureAge) Tage alt und ließen sich nicht aktualisieren.") }

    # 3) Funde: vom Scan und alles, was der Echtzeitschutz seit dem letzten Lauf abgefangen hat
    $namen = @{}; Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object { $namen[$_.ThreatID] = $_.ThreatName }
    $funde = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $seit.AddMinutes(-1) })
    foreach ($f in $funde) {
        $wo = (@($f.Resources) | Select-Object -First 2) -join ', '
        $erg.Viren.Add("$($namen[$f.ThreatID])  ($($f.InitialDetectionTime.ToString('dd.MM. HH:mm')))  $wo")
    }
    if ($funde.Count -eq 0) {
        # Zusätzlich das Defender-Ereignisprotokoll lesen – das geht auch ohne Admin-Rechte zuverlässig
        Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1116; StartTime = $seit.AddMinutes(-1) } -ErrorAction SilentlyContinue |
            ForEach-Object {
                $info = (($_.Message -split "`r?`n") | Where-Object { $_ -match '^\s*(Name|Pfad|Path):' } | ForEach-Object { $_.Trim() }) -join '  '
                $erg.Viren.Add("$($_.TimeCreated.ToString('dd.MM. HH:mm'))  $info")
            }
    }
    if ($code -eq 2 -and $erg.Viren.Count -eq 0) { $erg.Viren.Add('Der Scan hat eine Bedrohung gemeldet (Details im Schutzverlauf von "Windows-Sicherheit").') }

    # 4) Wächter: neue Autostart-Programme und neue Programme mit offenem Port
    #    Die Basis ändert sich nur, wenn du im Meldefenster "Ja" klickst – so gibt es keine wiederkehrenden Fehlalarme
    $jetzt = Get-AutoZustand
    $erg.NeuerZustand = $jetzt
    $alt = Read-JsonDatei $AutoBasisDatei
    if (-not $alt) {
        Save-AutoBasis $jetzt
        Write-Protokoll "Normalzustand für den Wächter angelegt ($($jetzt.Autostart.Count) Autostart, $($jetzt.Programme.Count) Netzprogramme)"
    } else {
        foreach ($a in $jetzt.Autostart) { if ($a -notin @($alt.Autostart)) { $erg.Waechter.Add("Neu im Autostart:  $a") } }
        foreach ($p in $jetzt.Programme) { if ($p -notin @($alt.Programme)) { $erg.Waechter.Add("Neu aus dem Netz erreichbar:  $p") } }
    }

    # 5) Protokoll + Zeitstempel
    $anzahl = $erg.Schutz.Count + $erg.Viren.Count + $erg.Waechter.Count
    if ($anzahl -eq 0) { Write-Protokoll "${titel}: alles in Ordnung" }
    else {
        Write-Protokoll "${titel}: $anzahl Auffälligkeit(en)"
        foreach ($z in @($erg.Schutz) + @($erg.Viren) + @($erg.Waechter)) { Write-Protokoll "    $z" }
    }
    $konfig = Get-Konfig      # frisch lesen, falls sich inzwischen etwas geändert hat
    $konfig.LetzterAutoLauf = (Get-Date).ToString('o')
    Save-Konfig $konfig
    $erg
}

function Show-AutomatikMeldung($Erg, [switch]$NurVorschau) {
    Add-Type -AssemblyName System.Windows.Forms
    $text = New-Object System.Text.StringBuilder
    if ($Erg.Viren.Count)  { [void]$text.AppendLine('⛔ VIREN / SCHADPROGRAMME GEFUNDEN:'); $Erg.Viren | ForEach-Object { [void]$text.AppendLine("   • $_") }; [void]$text.AppendLine() }
    if ($Erg.Schutz.Count) { [void]$text.AppendLine('⚠ DEIN SCHUTZ HAT EIN PROBLEM:');   $Erg.Schutz | ForEach-Object { [void]$text.AppendLine("   • $_") }; [void]$text.AppendLine() }
    if ($Erg.Waechter.Count) {
        [void]$text.AppendLine('👁 NEUE PROGRAMME AUF DEINEM PC:'); $Erg.Waechter | ForEach-Object { [void]$text.AppendLine("   • $_") }
        [void]$text.AppendLine(); [void]$text.AppendLine('Hast du diese Programme selbst installiert?')
        [void]$text.AppendLine('   Ja    = in Ordnung, nicht mehr melden')
        [void]$text.AppendLine('   Nein  = Schutz-Zentrale öffnen und nachsehen')
    }
    $besitzer = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false; WindowState = 'Minimized' }
    $knoepfe = if ($Erg.Waechter.Count) { 'YesNo' } else { 'OK' }
    $symbol  = if ($Erg.Viren.Count -or $Erg.Schutz.Count) { 'Error' } else { 'Warning' }
    $antwort = [System.Windows.Forms.MessageBox]::Show($besitzer, $text.ToString(), 'Schutz-Zentrale – Auffälligkeit gefunden', $knoepfe, $symbol)
    $besitzer.Dispose()
    if ($NurVorschau) { return "Vorschau beendet – du hast '$antwort' geklickt. Es wurde nichts verändert." }

    if ($Erg.Waechter.Count -and $antwort -eq 'Yes') {
        # Bisherige Basis + bestätigte neue Einträge (nichts geht verloren, was gerade nur nicht lief)
        $alt = Read-JsonDatei $AutoBasisDatei
        Save-AutoBasis ([pscustomobject]@{
            Autostart = @(@($alt.Autostart) + @($Erg.NeuerZustand.Autostart) | Where-Object { $_ } | Sort-Object -Unique)
            Programme = @(@($alt.Programme) + @($Erg.NeuerZustand.Programme) | Where-Object { $_ } | Sort-Object -Unique)
        })
        Write-Protokoll 'Neue Programme von dir bestätigt – werden nicht mehr gemeldet'
    } elseif ($Erg.Waechter.Count) {
        Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$PSCommandPath`"" -WindowStyle Hidden
    }
    if ($Erg.Viren.Count -or $Erg.Schutz.Count) { Start-Process 'windowsdefender://threat/' -ErrorAction SilentlyContinue }
}

function Get-AnmeldeAufgabe { Get-ScheduledTask -TaskName $AufgabenName -ErrorAction SilentlyContinue }

$VollscanAufgabe = 'Schutz-Zentrale Sonntags-Vollscan'
$VollscanUhrzeit = '12:00'

function New-VbsStarter([string]$Datei, [string]$Schalter) {
    # kleiner VBS-Starter, damit kein PowerShell-Fenster aufblitzt
    $vbs = Join-Path $Basis $Datei
    $zeile = 'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -File ""' + $PSCommandPath + '"" ' + $Schalter + '", 0, False'
    [IO.File]::WriteAllText($vbs, $zeile, [Text.Encoding]::Unicode)
    New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\wscript.exe" -Argument "`"$vbs`"" -WorkingDirectory $Basis
}

function Set-AnmeldeAufgabe([bool]$An) {
    if (-not $An) {
        Unregister-ScheduledTask -TaskName $AufgabenName -Confirm:$false -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $VollscanAufgabe -Confirm:$false -ErrorAction SilentlyContinue
        return 'Automatischer Schutz ist AUSGESCHALTET (Anmelde-Scan und Sonntags-Vollscan).'
    }
    $benutzer = "$env:USERDOMAIN\$env:USERNAME"
    $wer = New-ScheduledTaskPrincipal -UserId $benutzer -LogonType Interactive -RunLevel Limited

    # a) Schnellscan + Wächter bei jeder Anmeldung
    $ausloeser = New-ScheduledTaskTrigger -AtLogOn -User $benutzer
    $ausloeser.Delay = 'PT1M'
    $einst = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $AufgabenName -Action (New-VbsStarter 'unsichtbar-starten.vbs' '-Automatik') -Trigger $ausloeser -Settings $einst -Principal $wer -Description 'Schnellscan und Wächter bei jeder Anmeldung. Meldet sich nur bei Auffälligkeiten.' -Force -ErrorAction Stop | Out-Null

    # b) Vollscan jeden Sonntag; war der PC aus, wird er beim nächsten Einschalten nachgeholt
    $sonntag = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Sunday -At $VollscanUhrzeit
    $einst2 = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 8) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $VollscanAufgabe -Action (New-VbsStarter 'unsichtbar-vollscan.vbs' '-Automatik -Voll') -Trigger $sonntag -Settings $einst2 -Principal $wer -Description 'Vollständiger Virenscan jeden Sonntag. Meldet sich nur bei Auffälligkeiten.' -Force -ErrorAction Stop | Out-Null

    "Automatischer Schutz ist EINGESCHALTET: Schnellscan 1 Minute nach jeder Anmeldung + Vollscan jeden Sonntag um $VollscanUhrzeit Uhr."
}

if ($Einrichten)  { try { Set-AnmeldeAufgabe $true } catch { "Einrichten fehlgeschlagen: $($_.Exception.Message)" }; return }
if ($Ausschalten) { Set-AnmeldeAufgabe $false; return }
if ($Vorschau) {
    # Zeigt das Meldefenster mit BEISPIELDATEN – verändert nichts
    $demo = [pscustomobject]@{
        Schutz   = [System.Collections.Generic.List[string]]@('BEISPIEL: Der Echtzeitschutz ist AUS – Dateien werden beim Öffnen nicht mehr geprüft.')
        Viren    = [System.Collections.Generic.List[string]]@('BEISPIEL: Trojan:Win32/Beispiel  (18.12. 23:45)  C:\Users\...\Downloads\rechnung.exe')
        Waechter = [System.Collections.Generic.List[string]]@('BEISPIEL: Neu im Autostart:  Updater | unbekannt.exe')
        NeuerZustand = $null
    }
    Show-AutomatikMeldung $demo -NurVorschau
    return
}
if ($Automatik) {
    # Nur ein Automatik-Lauf gleichzeitig (Anmelde-Scan und Sonntags-Vollscan können zusammenfallen)
    $mutex = New-Object System.Threading.Mutex($false, 'Local\SchutzZentrale-Automatik')
    try { $hab = $mutex.WaitOne([TimeSpan]::FromHours(9)) } catch [System.Threading.AbandonedMutexException] { $hab = $true }
    if (-not $hab) { Write-Protokoll 'Automatik übersprungen: ein anderer Lauf ist noch aktiv'; return }
    try {
        $erg = Invoke-AutomatikLauf $(if ($Voll) { 'Voll' } else { 'Schnell' })
        $anzahl = $erg.Schutz.Count + $erg.Viren.Count + $erg.Waechter.Count
        if ($Konsole) {
            if ($anzahl -eq 0) { 'Alles in Ordnung – im echten Betrieb gäbe es KEINE Meldung.' }
            else { "$anzahl Auffälligkeit(en) – im echten Betrieb käme dieses Meldefenster:"; @($erg.Viren) + @($erg.Schutz) + @($erg.Waechter) | ForEach-Object { "   • $_" } }
        } elseif ($anzahl -gt 0) { Show-AutomatikMeldung $erg }
    } catch {
        # Ein Absturz darf nicht still bleiben – sonst denkst du, alles sei in Ordnung
        Write-Protokoll "FEHLER im Automatik-Lauf: $($_.Exception.Message)"
        if ($Konsole) { "FEHLER: $($_.Exception.Message)" }
        else {
            Add-Type -AssemblyName System.Windows.Forms
            [System.Windows.Forms.MessageBox]::Show("Der automatische Schutz-Lauf ist abgebrochen:`n`n$($_.Exception.Message)", 'Schutz-Zentrale – Problem', 'OK', 'Error') | Out-Null
        }
    } finally { $mutex.ReleaseMutex(); $mutex.Dispose() }
    return
}

if ($Scan) {
    Write-Output "Starte $Scan-Scan mit Microsoft Defender … (das kann dauern)"
    $start = Get-Date
    $p = Start-Virenscan $Scan
    $p.WaitForExit()
    Get-ScanBericht $Scan $start $p.ExitCode | ForEach-Object { Write-Output $_ }
    return
}

# ------------------------------------------------------------------ Textbericht (ohne Oberfläche)
if ($Bericht) {
    Write-Output '===== PC-CHECK ====='
    Get-SicherheitsCheck | ForEach-Object { Write-Output ("[{0,-8}] {1,-24} {2}" -f $_.Status, $_.Bereich, $_.Text) }
    Write-Output ''
    Write-Output '===== AUTOSTART ====='
    Get-AutostartEintraege | ForEach-Object { Write-Output "  $($_.Name)  ->  $($_.Befehl)" }
    Write-Output ''
    Write-Output '===== OFFENE PORTS ====='
    Get-OffenePorts | ForEach-Object { Write-Output "  Port $($_.Port)  $($_.Programm)" }
    Write-Output ''
    Write-Output '===== WÄCHTER ====='
    Compare-MitBasis | ForEach-Object { Write-Output $_ }
    return
}

# ------------------------------------------------------------------ Oberfläche
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$schrift     = New-Object System.Drawing.Font('Segoe UI', 10)
$schriftFett = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
$schriftMono = New-Object System.Drawing.Font('Consolas', 10)

function New-Knopf([string]$Text, [int]$X, [int]$Y, [int]$B = 230) {
    $k = New-Object System.Windows.Forms.Button
    $k.Text = $Text; $k.Location = New-Object System.Drawing.Point($X, $Y)
    $k.Size = New-Object System.Drawing.Size($B, 34); $k.Font = $schrift
    $k
}
function New-Ausgabe([int]$Y, [int]$H) {
    $t = New-Object System.Windows.Forms.TextBox
    $t.Multiline = $true; $t.ReadOnly = $true; $t.ScrollBars = 'Vertical'; $t.WordWrap = $true
    $t.Font = $schriftMono; $t.BackColor = [System.Drawing.Color]::White
    $t.Location = New-Object System.Drawing.Point(12, $Y); $t.Size = New-Object System.Drawing.Size(840, $H)
    $t.Anchor = 'Top, Bottom, Left, Right'
    $t
}
function Set-Ausgabe($Box, $Zeilen) { $Box.Text = ($Zeilen -join "`r`n") }
function Invoke-Beschaeftigt([scriptblock]$Aktion) {
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    [System.Windows.Forms.Application]::DoEvents()
    try { & $Aktion } finally { $form.Cursor = [System.Windows.Forms.Cursors]::Default }
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'Schutz-Zentrale'
$form.Size = New-Object System.Drawing.Size(900, 640)
$form.MinimumSize = New-Object System.Drawing.Size(700, 500)
$form.StartPosition = 'CenterScreen'
$form.Font = $schrift

$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = 'Fill'
$form.Controls.Add($tabs)

# ---- Tab 1: PC-Check
$tab1 = New-Object System.Windows.Forms.TabPage; $tab1.Text = '  PC-Check  '
$knopfCheck = New-Knopf 'Jetzt prüfen' 12 12
$lblScore = New-Object System.Windows.Forms.Label
$lblScore.Location = New-Object System.Drawing.Point(260, 18); $lblScore.Size = New-Object System.Drawing.Size(590, 26)
$lblScore.Font = $schriftFett; $lblScore.Text = 'Klicke auf "Jetzt prüfen".'

$liste = New-Object System.Windows.Forms.ListView
$liste.View = 'Details'; $liste.FullRowSelect = $true; $liste.GridLines = $true
$liste.Location = New-Object System.Drawing.Point(12, 58); $liste.Size = New-Object System.Drawing.Size(840, 510)
$liste.Anchor = 'Top, Bottom, Left, Right'
[void]$liste.Columns.Add('Status', 90)
[void]$liste.Columns.Add('Bereich', 190)
[void]$liste.Columns.Add('Details', 550)

$knopfCheck.Add_Click({
    Invoke-Beschaeftigt {
        $liste.Items.Clear()
        $erg = @(Get-SicherheitsCheck)
        foreach ($r in $erg) {
            $item = New-Object System.Windows.Forms.ListViewItem($r.Status)
            [void]$item.SubItems.Add($r.Bereich); [void]$item.SubItems.Add($r.Text)
            switch ($r.Status) {
                'OK'      { $item.BackColor = [System.Drawing.Color]::FromArgb(220, 245, 220) }
                'WARNUNG' { $item.BackColor = [System.Drawing.Color]::FromArgb(255, 240, 200) }
                'PROBLEM' { $item.BackColor = [System.Drawing.Color]::FromArgb(255, 210, 210) }
            }
            [void]$liste.Items.Add($item)
        }
        $bewertet = @($erg | Where-Object { $_.Status -ne 'INFO' })
        $ok = @($bewertet | Where-Object { $_.Status -eq 'OK' }).Count
        $probleme = @($bewertet | Where-Object { $_.Status -eq 'PROBLEM' }).Count
        $lblScore.Text = "$ok von $($bewertet.Count) Prüfungen in Ordnung" + $(if ($probleme) { " – $probleme Problem(e)!" } else { '' })
        $lblScore.ForeColor = if ($probleme) { [System.Drawing.Color]::DarkRed } elseif ($ok -lt $bewertet.Count) { [System.Drawing.Color]::DarkOrange } else { [System.Drawing.Color]::DarkGreen }
    }
})
$tab1.Controls.AddRange(@($knopfCheck, $lblScore, $liste))

# ---- Tab 2: Datei prüfen
$tab2 = New-Object System.Windows.Forms.TabPage; $tab2.Text = '  Datei prüfen  '
$ablage = New-Object System.Windows.Forms.Label
$ablage.Text = "Datei hierher ziehen`r`n(z. B. einen Download, bevor du ihn öffnest)"
$ablage.TextAlign = 'MiddleCenter'; $ablage.BorderStyle = 'FixedSingle'; $ablage.AllowDrop = $true
$ablage.BackColor = [System.Drawing.Color]::FromArgb(235, 242, 252)
$ablage.Location = New-Object System.Drawing.Point(12, 12); $ablage.Size = New-Object System.Drawing.Size(600, 80)
$knopfWaehlen = New-Knopf 'Datei auswählen…' 622 30
$ausgabeDatei = New-Ausgabe 104 360

$lblKey = New-Object System.Windows.Forms.Label
$lblKey.Text = 'VirusTotal-Schlüssel (optional):'
$lblKey.Location = New-Object System.Drawing.Point(12, 482); $lblKey.Size = New-Object System.Drawing.Size(230, 24)
$lblKey.Anchor = 'Bottom, Left'
$txtKey = New-Object System.Windows.Forms.TextBox
$txtKey.UseSystemPasswordChar = $true; $txtKey.Text = (Get-Konfig).VirusTotalKey
$txtKey.Location = New-Object System.Drawing.Point(245, 479); $txtKey.Size = New-Object System.Drawing.Size(380, 26)
$txtKey.Anchor = 'Bottom, Left'
$knopfKey = New-Knopf 'Speichern' 635 476 100; $knopfKey.Anchor = 'Bottom, Left'
$linkKey = New-Object System.Windows.Forms.LinkLabel
$linkKey.Text = 'Kostenlosen Schlüssel holen: virustotal.com > Konto erstellen > API Key'
$linkKey.Location = New-Object System.Drawing.Point(12, 515); $linkKey.Size = New-Object System.Drawing.Size(700, 24)
$linkKey.Anchor = 'Bottom, Left'
$linkKey.Add_LinkClicked({ Start-Process 'https://www.virustotal.com/gui/join-us' })

$pruefen = { param($p) Invoke-Beschaeftigt { Set-Ausgabe $ausgabeDatei @('Prüfe…'); [System.Windows.Forms.Application]::DoEvents(); Set-Ausgabe $ausgabeDatei (Test-Datei $p) } }
$ablage.Add_DragEnter({ if ($_.Data.GetDataPresent([System.Windows.Forms.DataFormats]::FileDrop)) { $_.Effect = 'Copy' } })
$ablage.Add_DragDrop({ $dateien = $_.Data.GetData([System.Windows.Forms.DataFormats]::FileDrop); if ($dateien) { & $pruefen $dateien[0] } })
$knopfWaehlen.Add_Click({
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = 'Datei zum Prüfen auswählen'
    $dlg.InitialDirectory = Join-Path $env:USERPROFILE 'Downloads'
    if ($dlg.ShowDialog() -eq 'OK') { & $pruefen $dlg.FileName }
})
$knopfKey.Add_Click({
    $k = Get-Konfig; $k.VirusTotalKey = $txtKey.Text.Trim(); Save-Konfig $k
    [System.Windows.Forms.MessageBox]::Show('Schlüssel gespeichert.', 'Schutz-Zentrale') | Out-Null
})
$tab2.Controls.AddRange(@($ablage, $knopfWaehlen, $ausgabeDatei, $lblKey, $txtKey, $knopfKey, $linkKey))

# ---- Tab 3: Wächter
$tab3 = New-Object System.Windows.Forms.TabPage; $tab3.Text = '  Wächter  '
$knopfBasis   = New-Knopf 'Ist-Zustand als normal speichern' 12 12 270
$knopfVergl   = New-Knopf 'Auf Veränderungen prüfen' 292 12 230
$knopfAuto    = New-Knopf 'Autostart anzeigen' 12 54 270
$knopfPorts   = New-Knopf 'Offene Ports anzeigen' 292 54 230
$knopfGeraete = New-Knopf 'Geräte im Netzwerk' 532 54 200
$ausgabeW = New-Ausgabe 100 470
Set-Ausgabe $ausgabeW @(
    'So funktioniert der Wächter:',
    '',
    '1. Wenn dein PC sauber ist: "Ist-Zustand als normal speichern" klicken.',
    '2. Danach ab und zu "Auf Veränderungen prüfen" klicken.',
    '   Du siehst dann sofort, ob sich ein neues Programm in den Autostart',
    '   eingetragen hat, ein neues Programm aus dem Netz erreichbar ist oder',
    '   ein fremdes Gerät in deinem WLAN aufgetaucht ist.'
)
$knopfBasis.Add_Click({ Invoke-Beschaeftigt { Set-Ausgabe $ausgabeW (Save-Basis) } })
$knopfVergl.Add_Click({ Invoke-Beschaeftigt { Set-Ausgabe $ausgabeW (Compare-MitBasis) } })
$knopfAuto.Add_Click({ Invoke-Beschaeftigt {
    Set-Ausgabe $ausgabeW (@('PROGRAMME IM AUTOSTART:', '') + @(Get-AutostartEintraege | ForEach-Object { "$($_.Name)`r`n    $($_.Befehl)" }))
} })
$knopfPorts.Add_Click({ Invoke-Beschaeftigt {
    Set-Ausgabe $ausgabeW (@('PROGRAMME, DIE AUF VERBINDUNGEN VON AUSSEN WARTEN:', '(System-Dienste wie svchost, lsass, wininit sind normal)', '') +
        @(Get-OffenePorts | ForEach-Object { "Port {0,-6} {1}" -f $_.Port, $_.Programm }))
} })
$knopfGeraete.Add_Click({ Invoke-Beschaeftigt {
    Set-Ausgabe $ausgabeW (@('GERÄTE, MIT DENEN DEIN PC ZULETZT IM NETZWERK GESPROCHEN HAT:', '') +
        @(Get-NetzwerkGeraete | ForEach-Object { "{0,-16} {1}" -f $_.IP, $_.MAC }))
} })
$tab3.Controls.AddRange(@($knopfBasis, $knopfVergl, $knopfAuto, $knopfPorts, $knopfGeraete, $ausgabeW))

# ---- Tab 4: Virenscan
$tab4 = New-Object System.Windows.Forms.TabPage; $tab4.Text = '  Virenscan  '
$knopfSchnell = New-Knopf 'Schnellscan (ca. 5 Min.)' 12 12 270
$knopfVoll    = New-Knopf 'Vollständiger Scan (lange)' 292 12 260
$lblAuto = New-Object System.Windows.Forms.Label
$lblAuto.Location = New-Object System.Drawing.Point(12, 60); $lblAuto.Size = New-Object System.Drawing.Size(420, 26); $lblAuto.Font = $schriftFett
$knopfAuto2 = New-Knopf '' 440 54 230
$knopfProt  = New-Knopf 'Protokoll öffnen' 680 54 170
$aktualisiereAuto = {
    if (Get-AnmeldeAufgabe) {
        $lblAuto.Text = '✔ Automatik AN (Anmeldung + Sonntag)'; $lblAuto.ForeColor = [System.Drawing.Color]::DarkGreen
        $knopfAuto2.Text = 'Automatik ausschalten'
    } else {
        $lblAuto.Text = '✖ Automatik AUS'; $lblAuto.ForeColor = [System.Drawing.Color]::DarkRed
        $knopfAuto2.Text = 'Automatik einschalten'
    }
}
$knopfAuto2.Add_Click({
    try { $msg = Set-AnmeldeAufgabe (-not (Get-AnmeldeAufgabe)) } catch { $msg = "Fehler: $($_.Exception.Message)" }
    & $aktualisiereAuto
    Set-Ausgabe $ausgabeScan @($msg)
})
$knopfProt.Add_Click({
    if (-not (Test-Path $ProtokollDatei)) { Set-Ausgabe $ausgabeScan @('Noch kein Protokoll vorhanden – es entsteht beim ersten automatischen Scan.'); return }
    Set-Ausgabe $ausgabeScan (@('PROTOKOLL (neueste zuerst):', '') + @(Get-Content $ProtokollDatei -Encoding UTF8 | Select-Object -Last 200)[-1..-200])
})
& $aktualisiereAuto
$ausgabeScan = New-Ausgabe 100 468
Set-Ausgabe $ausgabeScan @(
    'Der Virenscan nutzt den Microsoft Defender und prüft deinen ganzen PC.',
    '',
    'Schnellscan:   prüft die Stellen, an denen sich Schadsoftware meistens versteckt',
    '               (Autostart, Systemordner, laufende Programme). Reicht im Alltag.',
    'Vollscan:      prüft jede Datei auf allen Festplatten. Dauert oft über eine Stunde.',
    '',
    'Du kannst während des Scans normal weiterarbeiten.'
)
$script:scanProzess = $null; $script:scanStart = $null; $script:scanArt = ''
$scanTimer = New-Object System.Windows.Forms.Timer; $scanTimer.Interval = 1000
$scanTimer.Add_Tick({
    if ($script:scanProzess.HasExited) {
        $scanTimer.Stop()
        Set-Ausgabe $ausgabeScan (Get-ScanBericht $script:scanArt $script:scanStart $script:scanProzess.ExitCode)
        $knopfSchnell.Enabled = $true; $knopfVoll.Enabled = $true
    } else {
        $d = (Get-Date) - $script:scanStart
        $zeit = "{0} Min. {1} Sek." -f [math]::Floor($d.TotalMinutes), $d.Seconds
        Set-Ausgabe $ausgabeScan @("$($script:scanArt)-Scan läuft … $zeit", '', 'Bitte warten, das Ergebnis erscheint hier automatisch.')
    }
})
$starteScan = { param($art)
    if (-not (Test-Path $MpExe)) { Set-Ausgabe $ausgabeScan @('Microsoft Defender wurde nicht gefunden.'); return }
    $knopfSchnell.Enabled = $false; $knopfVoll.Enabled = $false
    $script:scanArt = $art; $script:scanStart = Get-Date
    $script:scanProzess = Start-Virenscan $art
    $scanTimer.Start()
}
$knopfSchnell.Add_Click({ & $starteScan 'Schnell' })
$knopfVoll.Add_Click({ & $starteScan 'Voll' })
$tab4.Controls.AddRange(@($knopfSchnell, $knopfVoll, $lblAuto, $knopfAuto2, $knopfProt, $ausgabeScan))

$tabs.TabPages.AddRange(@($tab1, $tab2, $tab3, $tab4))
$form.Add_Shown({ $knopfCheck.PerformClick() })
[void]$form.ShowDialog()
