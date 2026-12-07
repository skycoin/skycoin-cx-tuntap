[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== what Windows Firewall wrote ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'); the times in the log are UTC)"
$path = [Environment]::ExpandEnvironmentVariables((Get-NetFirewallProfile -Profile Public).LogFileName)
"the file is $path; it is there: $(Test-Path $path)"
if (Test-Path $path) {
    "--- the first lines, with the names of the columns"
    Get-Content $path -TotalCount 5 | ForEach-Object { "  $_" }
    $lines = @(Get-Content $path | Where-Object { $_ -notlike '#*' })
    $tunnel = @($lines | Where-Object { $_ -match '10\.10\.0\.' })
    "RESULT: the log has $($lines.Count) lines, and $($tunnel.Count) with an address of the tunnel"
    $tunnel | Select-Object -First 24 | ForEach-Object { "  $_" }
    "--- the counts by action, protocol and destination"
    $tunnel | ForEach-Object { $f = -split $_; "$($f[2]) $($f[3]) to $($f[5])" } | Group-Object | ForEach-Object { "  $($_.Count) x $($_.Name)" }
}
"=== the log is turned off again"
foreach ($p in 'Domain', 'Private', 'Public') {
    try { Set-NetFirewallProfile -Profile $p -LogBlocked False -ErrorAction Stop } catch { "the log could not be turned off on ${p}: $($_.Exception.Message)" }
}
Get-NetFirewallProfile | ForEach-Object { "after: $($_.Name): LogBlocked=$($_.LogBlocked) LogDropped=$($_.LogDropped)" }
if (Test-Path $path) { Remove-Item $path -ErrorAction Continue }
"RESULT: the file is gone: $(-not (Test-Path $path))"
