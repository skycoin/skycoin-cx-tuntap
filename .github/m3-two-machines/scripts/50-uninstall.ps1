# 50-uninstall.ps1: uninstall, and what stays: no service, no adapter, no rule of tuntap, no route.
. C:\ProgramData\tm\lib.ps1
Say "uninstall"
$out = @(& $global:Server uninstall 2>&1 | ForEach-Object { "$_" })
$code = $LASTEXITCODE
$out | ForEach-Object { Write-Host "  $_" }
Write-Host "RESULT UNINSTALL: exit code $code"
Start-Sleep -Seconds 4
Show-Rules 'after uninstall'
Show-Adapter
