# 11-byhand-test.ps1: the tests of the firewall rules that run by hand, in the test program that was built on the Mac.
. C:\ProgramData\tm\lib.ps1
$env:TUNTAP_SERVICE_TEST = '1'
Set-Location C:\ProgramData\tm\test
Say "the tests by hand"
# Quoted whole: PowerShell cuts an argument like -test.run in two otherwise.
$testArgs = @('-test.run=TestFirewallRule|TestTunnelFirewallRule', '-test.v')
$out = @(& .\svc.test.exe @testArgs 2>&1 | ForEach-Object { "$_" })
$code = $LASTEXITCODE
$out | ForEach-Object { Write-Host $_ }
Write-Host "RESULT BY-HAND: the test program gave exit code $code"
Remove-Item Env:\TUNTAP_SERVICE_TEST
Start-Sleep -Seconds 2
Show-Rules 'after the tests by hand'
Show-Adapter
