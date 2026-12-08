# 30-handshake.ps1 (the client): three pings to the hub, so that the handshake begins. Nothing is allowed.
. C:\ProgramData\tm\lib.ps1
Say "the client sends 3 pings to the hub, so that the handshake begins"
ping -n 3 10.10.0.1 | Out-Host
Start-Sleep -Seconds 3
Run-Cli status | Out-Null
Say "conns"
Run-Cli conns | Out-Null
Show-Rules 'the client'
