[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$state = "$env:ProgramData\tuntap"
Say "uninstall on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
$watch = [Diagnostics.Stopwatch]::StartNew()
& "C:\Program Files\tuntap\tuntap-server.exe" uninstall
"RESULT: uninstall gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
Start-Sleep -Seconds 2
"RESULT: service tuntap left: $(@(Get-Service tuntap -ErrorAction SilentlyContinue).Count)"
"RESULT: rules named tuntap left: $(@(Get-NetFirewallRule -DisplayName 'tuntap' -ErrorAction SilentlyContinue).Count)"
"RESULT: adapters tuntap left: $(@(Get-NetAdapter -Name tuntap -IncludeHidden -ErrorAction SilentlyContinue).Count), Wintun adapters: $(@(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -like '*Wintun*' }).Count)"
"RESULT: routes of the tunnel left: $(@(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '10.10.0.*' }).Count)"
"RESULT: the state folder is there: $(Test-Path $state); it keeps: $((Get-ChildItem $state | Select-Object -ExpandProperty Name) -join ', ')"
"RESULT: the program folder is there: $(Test-Path 'C:\Program Files\tuntap')"
"--- the driver of Wintun in the store of drivers"
cmd /c "pnputil /enum-drivers" | Select-String -Pattern "wintun" -Context 2,4 | ForEach-Object { $_.ToString() }
Say "the log of the server, the last 6 lines"
Get-Content "$state\tuntap.log" -Tail 6 -ErrorAction SilentlyContinue
