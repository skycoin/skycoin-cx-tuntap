[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== does the capture of the Filtering Platform start on $env:COMPUTERNAME? ($(Get-Date -Format 'HH:mm:ss'))"
Set-Location C:\ProgramData\r2
"whoami: $(whoami)"
"--- start"
$out = (cmd /c "netsh wfp capture start 2>&1"); "exit code $LASTEXITCODE : $($out -join ' | ')"
"--- status"
$out = (cmd /c "netsh wfp capture status 2>&1"); "exit code $LASTEXITCODE : $(($out -join ' | ') -replace '\s+', ' ')"
Start-Sleep -Seconds 3
"--- logman: is there a session of WFP"
$out = (cmd /c "logman query -ets 2>&1"); ($out | Where-Object { $_ -match 'wfp|WFP|PktMon|Event' }) -join ' | '
"--- stop"
$out = (cmd /c "netsh wfp capture stop 2>&1"); "exit code $LASTEXITCODE : $($out -join ' | ')"
Get-ChildItem C:\ProgramData\r2\wfpcapture.* -ErrorAction SilentlyContinue | ForEach-Object { "  $($_.Name): $($_.Length) bytes" }
"--- the help"
cmd /c "netsh wfp capture help 2>&1" | Select-Object -First 12
