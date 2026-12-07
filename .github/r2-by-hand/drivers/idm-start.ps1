[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the driver of Internet Download Manager is started again on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
cmd /c "sc.exe start IDMWFP 2>&1"
Start-Sleep -Seconds 2
$q = (cmd /c "sc.exe query IDMWFP 2>&1") -join "`n"
"RESULT: the driver now: $((($q -split "`n") | Where-Object { $_ -match 'STATE' }) -join ' ')"
