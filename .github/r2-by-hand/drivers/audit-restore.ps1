[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== the audit setting of the hub goes back to what it was: no auditing of blocked packets ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
cmd /c 'auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:disable 2>&1'
"now: $((cmd /c 'auditpol /get /subcategory:"Filtering Platform Packet Drop" 2>&1') -join ' | ')"
