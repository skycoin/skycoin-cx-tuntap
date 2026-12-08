# 31-deny.ps1 (@WHO@): nothing is allowed. 5 pings to @OTHER@, and what conns says.
. C:\ProgramData\tm\lib.ps1
Ping-Other '@WHO@' '@OTHER@' 5
Run-Cli conns | Out-Null
