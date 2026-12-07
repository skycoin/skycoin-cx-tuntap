# What the second run by hand leaves on a machine goes, but for what uninstall leaves (the program
# files, the state folder, the driver of Wintun in the store) and the access by SSH. The access stays:
# the one who has the machines takes it away when R2 is over. The script is in C:\ProgramData\r2 itself,
# so the folder is taken away by a command that starts after this script.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$root = "C:\ProgramData\r2"
Say "what runs of the test ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
Get-Process iperf3 -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.Id -Force; "iperf3 process $($_.Id) stopped" }
$w = @(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object { $_.CommandLine -like '*cpuloop.ps1*' })
"the watchers of the processor time that run: $($w.Count)"
foreach ($p in $w) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
Say "$root goes"
$size = 0
if (Test-Path $root) { $size = (Get-ChildItem $root -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum }
Get-ChildItem $root -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $PSCommandPath } | Remove-Item -Recurse -Force -ErrorAction Continue
"RESULT: what was in $root is gone but for this script: $(@(Get-ChildItem $root -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -ne $PSCommandPath }).Count) things are left; it was $([math]::Round($size / 1MB)) MB"
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'cmd.exe /c ping -n 6 127.0.0.1 > nul & rmdir /s /q C:\ProgramData\r2' }
"RESULT: a command that takes the folder away 5 seconds from now is started by WMI: return value $($r.ReturnValue)"
Say "what is left"
"RESULT: rules named r2: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count); rules named tuntap: $(@(Get-NetFirewallRule -DisplayName 'tuntap' -ErrorAction SilentlyContinue).Count)"
"RESULT: service tuntap: $(@(Get-Service tuntap -ErrorAction SilentlyContinue).Count); adapters named tuntap: $(@(Get-NetAdapter -Name tuntap -IncludeHidden -ErrorAction SilentlyContinue).Count); program folder: $(Test-Path 'C:\Program Files\tuntap'); state folder: $(Test-Path (Join-Path $env:ProgramData 'tuntap'))"
"Wintun drivers in the store: $(@(pnputil.exe /enum-drivers | Select-String 'wintun.inf').Count)"
"the firewall logs the packets it drops: $((Get-NetFirewallProfile | ForEach-Object { "$($_.Name) $($_.LogBlocked)" }) -join ', ')"
"the network of each adapter: $((Get-NetConnectionProfile | ForEach-Object { "$($_.InterfaceAlias) $($_.NetworkCategory)" }) -join ', ')"
"the access by SSH stays: service sshd is $((Get-Service sshd -ErrorAction SilentlyContinue).Status), start $((Get-Service sshd -ErrorAction SilentlyContinue).StartType); rules of the firewall that name OpenSSH: $(@(Get-NetFirewallRule -DisplayName 'OpenSSH*' -ErrorAction SilentlyContinue | ForEach-Object { $_.DisplayName }) -join ', ')"
"free on C: $([math]::Round((Get-PSDrive C).Free / 1GB, 1)) GB"
