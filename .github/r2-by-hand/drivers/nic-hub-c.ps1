[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the end of the test on the network card ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"--- what the listener of WMI got"
Get-Content C:\ProgramData\r2\recv-5900-wmi.out -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*task-listener.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Get-NetFirewallRule -DisplayName 'r2: TCP 5900 from the client' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
"RESULT: the rule is gone: $(@(Get-NetFirewallRule -DisplayName 'r2: TCP 5900 from the client' -ErrorAction SilentlyContinue).Count); a listener on 5900 is left: $(@(Get-NetTCPConnection -State Listen -LocalPort 5900 -ErrorAction SilentlyContinue).Count)"
