# 31-deny.ps1 (hub): nothing is allowed. 5 pings to 10.10.0.2, and what conns says.
. C:\ProgramData\tm\lib.ps1
Ping-Other 'hub' '10.10.0.2' 5
Run-Cli conns | Out-Null
