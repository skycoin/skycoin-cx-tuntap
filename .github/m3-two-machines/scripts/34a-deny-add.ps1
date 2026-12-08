# 34a-deny-add.ps1 (the hub): the client's address is denied inside the network that is allowed.
. C:\ProgramData\tm\lib.ps1
Say "deny add 10.10.0.2"
Run-Cli deny add 10.10.0.2 | Out-Null
Run-Cli deny list | Out-Null
Ping-Other 'hub' '10.10.0.2' 5
Run-Cli conns | Out-Null
