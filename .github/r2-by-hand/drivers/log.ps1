[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the log of the server on $env:COMPUTERNAME, all of it ($(Get-Date -Format 'HH:mm:ss'))"
Get-Content "$env:ProgramData\tuntap\tuntap.log"
