# The whole log of the server on this machine, at the end of the second run. scripts/row5.ps1, which runs after it, looks for the key in it.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$log = "$env:ProgramData\tuntap\tuntap.log"
"=== the log of tuntap-server on $env:COMPUTERNAME at $(Get-Date -Format 'HH:mm:ss'), whole"
Get-Content $log | ForEach-Object { if ($_.Length -gt 230) { $_.Substring(0, 230) } else { $_ } }
"RESULT: $(@(Get-Content $log).Count) lines, $(@(Select-String -Path $log -Pattern 'no known endpoint').Count) of them the line of R2-03"
