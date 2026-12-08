# 34b-deny-remove.ps1 (the hub): the deny rule is taken away again.
. C:\ProgramData\tm\lib.ps1
Say "deny remove 10.10.0.2"
Run-Cli deny remove 10.10.0.2 | Out-Null
Run-Cli deny list | Out-Null
Ping-Other 'hub' '10.10.0.2' 5
Run-Cli conns | Out-Null
