[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
"=== the tunnel is made: the status of $env:COMPUTERNAME ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), the log is in UTC)"
& $cli status
"=== the peers"
& $cli peer list
"=== the log of the server, the lines of handshakes and of the peer's endpoint, the last 16"
Get-Content "$env:ProgramData\tuntap\tuntap.log" | Select-String -Pattern 'handshake|endpoint|Retrying|Starting|started' | Select-Object -Last 16 | ForEach-Object { $_.Line }
"=== the log of the server, the last 10 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 10
"RESULT: the log has $((Get-Content "$env:ProgramData\tuntap\tuntap.log").Count) lines"
