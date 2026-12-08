# 33b-down-up.ps1 (the hub): down, then up. The rule that was switched off by hand is made anew, and on.
. C:\ProgramData\tm\lib.ps1
Say "down"
Run-Cli down | Out-Null
Start-Sleep -Seconds 2
Show-Rules 'the hub, while the adapter is down'
Show-Adapter
Say "up"
$t0 = Get-Date
Run-Cli up | Out-Null
try { $s = Wait-Up 60 } catch { Write-Host "RESULT: the adapter did not come up: $_"; Show-Log 20; exit 1 }
Write-Host ("RESULT UP: up after {0:N1} s" -f ((Get-Date) - $t0).TotalSeconds)
Write-Host $s
Show-Rules 'the hub, after down and up'
Show-Log 12
