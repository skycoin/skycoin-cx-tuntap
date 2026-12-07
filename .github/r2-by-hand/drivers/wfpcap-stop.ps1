[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the capture of the events of the Filtering Platform stops on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
cmd /c "netsh wfp capture stop 2>&1"
Get-ChildItem C:\ProgramData\r2\wfpcapture.* | ForEach-Object { "  $($_.Name): $($_.Length) bytes" }
