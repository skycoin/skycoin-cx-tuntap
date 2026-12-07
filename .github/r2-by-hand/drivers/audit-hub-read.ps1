[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the events of the Filtering Platform on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
$start = Get-Date (Get-Content C:\ProgramData\r2\audit-start.txt)
$ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152; StartTime = $start } -ErrorAction SilentlyContinue)
"RESULT: $($ev.Count) events of blocked packets since $($start.ToString('HH:mm:ss'))"
$tun = @($ev | Where-Object { $_.Message -match '10\.10\.0\.' })
"RESULT: $($tun.Count) of them are about the tunnel"
$x = [xml]$tun[0].ToXml()
"--- the fields of the first, with their names"
$x.Event.EventData.Data | ForEach-Object { "  $($_.Name): $($_.'#text')" }
"--- all the ones about the tunnel, short"
$tun | Select-Object -First 12 | ForEach-Object { $y = [xml]$_.ToXml(); $d = @{}; $y.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; "  $($_.TimeCreated.ToString('HH:mm:ss')) $($d['ProcessId']) $($d['Application']) | $($d['Direction']) $($d['SourceAddress']):$($d['SourcePort']) > $($d['DestinationAddress']):$($d['DestinationPort']) $($d['Protocol']) | filter $($d['FilterRTId']) | layer $($d['LayerName']) | task $($d['TaskName'])" }
"--- by filter, layer and application"
$tun | ForEach-Object { $y = [xml]$_.ToXml(); $d = @{}; $y.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; "filter $($d['FilterRTId']) | $($d['LayerName']) | $($d['Application']) | $($d['DestinationPort'])" } | Group-Object | ForEach-Object { "  $($_.Count) x $($_.Name)" }
"=== the audit setting goes back"
cmd /c 'auditpol /get /subcategory:"Filtering Platform Packet Drop" 2>&1'
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*token-probe.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
