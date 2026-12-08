# 20-install.ps1: install, and the adapter comes up when the service starts. No rule is made by hand.
. C:\ProgramData\tm\lib.ps1
Say "install"
$out = @(& $global:Server install 2>&1 | ForEach-Object { "$_" })
$code = $LASTEXITCODE
$out | ForEach-Object { Write-Host "  $_" }
Write-Host "RESULT INSTALL: exit code $code"
if ($code -ne 0) { exit 1 }
Say "wait for up"
try { $s = Wait-Up 90 } catch {
    Write-Host "RESULT: the adapter did not come up: $_"
    Show-Log 30; Show-Rules 'install, failed'; Show-Adapter; exit 1
}
Write-Host $s
Show-Rules 'after install, with no rule made by hand'
Show-Adapter
Say "config.json"
Get-Content C:\ProgramData\tuntap\config.json | ForEach-Object { Write-Host "  $_" }
Say "the last lines of the log"
Show-Log 20
