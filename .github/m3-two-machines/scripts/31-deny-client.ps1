# 31-deny.ps1 (client): nothing is allowed. 5 pings to 10.10.0.1, and what conns says.
. C:\ProgramData\tm\lib.ps1
Ping-Other 'client' '10.10.0.1' 5
Run-Cli conns | Out-Null
