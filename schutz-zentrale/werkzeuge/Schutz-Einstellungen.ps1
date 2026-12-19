# Schaltet die empfohlenen Windows-Schutzfunktionen ein (braucht Administratorrechte).
# Start: "Schutz-Einstellungen.bat" doppelklicken (fragt einmal nach Admin-Rechten). Protokoll: C:\Users\Public\schutz-einstellungen-log.txt
# Hinweis: Der Ransomware-Schutz wird nur im Testmodus (AuditMode) eingeschaltet, damit Scanner- oder Spiele-Software nicht blockiert wird.
Start-Transcript -Path "$env:PUBLIC\schutz-einstellungen-log.txt" -Force | Out-Null

function Schritt([string]$Text, [scriptblock]$Aktion) {
    Write-Host ''
    Write-Host "=== $Text ===" -ForegroundColor Cyan
    try { & $Aktion; Write-Host '    OK' -ForegroundColor Green }
    catch { Write-Host "    FEHLER: $($_.Exception.Message)" -ForegroundColor Red }
}

Schritt 'Unerwuenschte Apps (Adware, Toolbars) blockieren' { Set-MpPreference -PUAProtection Enabled -ErrorAction Stop }
Schritt 'Netzwerkschutz: gefaehrliche Webseiten in allen Programmen sperren' { Set-MpPreference -EnableNetworkProtection Enabled -ErrorAction Stop }
Schritt 'Ransomware-Schutz im Testmodus (protokolliert nur, blockiert noch nichts)' { Set-MpPreference -EnableControlledFolderAccess AuditMode -ErrorAction Stop }
Schritt 'Remoteunterstuetzung ausschalten' {
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name fAllowToGetHelp -Value 0 -ErrorAction Stop
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name fAllowFullControl -Value 0 -ErrorAction SilentlyContinue
}
Schritt 'Unnoetige Firewall-Freigaben abschalten (Hersteller-Testprogramm, alter WLAN-Assistent, McAfee-Reste)' {
    Get-NetFirewallRule -ErrorAction Stop | Where-Object {
        $_.Enabled -eq 'True' -and $_.Direction -eq 'Inbound' -and
        ($_.DisplayName -match 'BoardFunctionTest|wlan_assistant|waw\.exe|McAfee|MMSSHost')
    } | ForEach-Object { Write-Host "    abgeschaltet: $($_.DisplayName)"; Disable-NetFirewallRule -Name $_.Name -ErrorAction Stop }
}

Write-Host ''
Write-Host '=== Kontrolle ===' -ForegroundColor Cyan
Get-MpPreference | Select-Object PUAProtection, EnableNetworkProtection, EnableControlledFolderAccess | Format-List

Stop-Transcript | Out-Null
Write-Host ''
Write-Host '============================================================' -ForegroundColor Green
Write-Host ' Fertig. Fenster schliessen und Claude Bescheid sagen.' -ForegroundColor Green
Write-Host '============================================================' -ForegroundColor Green
Read-Host 'Enter druecken zum Schliessen'
