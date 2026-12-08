# 36-restart.ps1 (client): the service is stopped and started while the other machine sends.
. C:\ProgramData\tm\lib.ps1
Say "client: net stop tuntap, then net start tuntap"
$t0 = Get-Date
net stop tuntap | Out-Host
$t1 = Get-Date
net start tuntap | Out-Host
try { $s = Wait-Up 90 } catch { Write-Host "RESULT: the adapter did not come up: $_"; Show-Log 30; exit 1 }
Write-Host ("RESULT RESTART client: stopped after {0:N1} s; the adapter was up again {1:N1} s after the stop began" -f ($t1 - $t0).TotalSeconds, ((Get-Date) - $t0).TotalSeconds)
Write-Host $s
Show-Rules 'client, after the restart'
Show-Log 14
