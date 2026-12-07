[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== what the four receivers on the hub got ($(Get-Date -Format 'HH:mm:ss'))"
Get-ChildItem C:\ProgramData\r2\recv-*.out | ForEach-Object { "--- $($_.Name)"; Get-Content $_.FullName }
"(the task r2recv-system: $((Get-ScheduledTask -TaskName 'r2recv-system').State))"
Unregister-ScheduledTask -TaskName "r2recv-system" -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "r2recv-ns" -Confirm:$false -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*task-listener.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
"RESULT: tasks named r2recv left: $(@(Get-ScheduledTask -TaskName 'r2recv*' -ErrorAction SilentlyContinue).Count)"
