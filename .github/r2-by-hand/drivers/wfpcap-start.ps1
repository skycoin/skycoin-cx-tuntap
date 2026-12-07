[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
Set-Location C:\ProgramData\r2
Remove-Item C:\ProgramData\r2\wfpcapture.* -ErrorAction SilentlyContinue
"=== the capture of the events of the Filtering Platform starts on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
cmd /c "netsh wfp capture start 2>&1"
