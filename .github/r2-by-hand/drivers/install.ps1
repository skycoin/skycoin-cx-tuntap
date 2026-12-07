[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$server = "C:\Program Files\tuntap\tuntap-server.exe"
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$state = "$env:ProgramData\tuntap"

Say "install, started at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff')"
$watch = [Diagnostics.Stopwatch]::StartNew()
& $server install
"RESULT: install gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"

Say "wait until the adapter is up, with no step by hand"
$deadline = (Get-Date).AddSeconds(180)
$status = ""
while ((Get-Date) -lt $deadline) {
    $status = (& $cli status) -join "`n"
    if ($LASTEXITCODE -eq 0 -and $status -match "(?m)^State:\s+up") { break }
    Start-Sleep -Seconds 2
}
"RESULT: the adapter is up $([int][math]::Floor($watch.Elapsed.TotalSeconds)) seconds after the start of install: $($status -match '(?m)^State:\s+up')"
$status

Say "the service, the folder, the adapter"
Get-CimInstance Win32_Service -Filter "Name='tuntap'" | ForEach-Object { "service: $($_.State), start=$($_.StartMode), delayed=$($_.DelayedAutoStart), account=$($_.StartName)" }
"--- config.json"
Get-Content "$state\config.json"
"--- who may reach the folder"
icacls.exe $state
"--- who may reach private.key"
icacls.exe "$state\private.key"
$raw = (Get-Content "$state\private.key" -Raw).Trim()
"RESULT: private.key has $($raw.Length) characters, hex in lower case: $($raw -match '^[0-9a-f]{64}$'). It is not printed."
Get-NetAdapter -Name tuntap -ErrorAction SilentlyContinue | ForEach-Object { "adapter: $($_.Name) | $($_.InterfaceDescription) | $($_.Status) | $($_.LinkSpeed) | index $($_.ifIndex) | MAC $($_.MacAddress)" }
Get-NetIPAddress -InterfaceAlias tuntap -ErrorAction SilentlyContinue | ForEach-Object { "address: $($_.IPAddress)/$($_.PrefixLength)" }
Get-NetRoute -InterfaceAlias tuntap -ErrorAction SilentlyContinue | ForEach-Object { "route: $($_.DestinationPrefix) via $($_.NextHop), metric $($_.RouteMetric)" }
Get-NetConnectionProfile -InterfaceAlias tuntap -ErrorAction SilentlyContinue | ForEach-Object { "profile of the tunnel adapter: $($_.NetworkCategory), `"$_($Name)`"" }
"MTU of the tunnel adapter: $((Get-NetIPInterface -InterfaceAlias tuntap -AddressFamily IPv4 -ErrorAction SilentlyContinue).NlMtu)"
"firewall rules named tuntap: $(@(Get-NetFirewallRule -DisplayName 'tuntap' -ErrorAction SilentlyContinue).Count)"

Say "status as text"
& $cli status
Say "status as JSON"
& $cli status -json
Say "the public key of this machine"
& $cli key
Say "the log of the server"
Get-Content "$state\tuntap.log" -Tail 40
