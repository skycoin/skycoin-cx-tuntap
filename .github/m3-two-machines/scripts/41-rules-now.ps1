# 41-rules-now.ps1: what the firewall has now.
. C:\ProgramData\tm\lib.ps1
Show-Rules 'now'
Show-Adapter
Run-Cli status | Out-Null
