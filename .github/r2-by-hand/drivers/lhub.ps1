# The laptop is made a hub: role hub, the address 10.10.0.1 and the port 51820 in config.json, then down and up.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$config = "$env:ProgramData\tuntap\config.json"

Say "config.json with role hub, address 10.10.0.1 and port 51820, written as UTF-8 without the byte order mark ($(Get-Date -Format 'HH:mm:ss'))"
$c = Get-Content $config -Raw | ConvertFrom-Json
$c.role = 'hub'
$c.address = '10.10.0.1'
$c.port = 51820
[IO.File]::WriteAllText($config, ($c | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
$bytes = [IO.File]::ReadAllBytes($config)
"first bytes: $(($bytes[0..2] | ForEach-Object { $_.ToString('x2') }) -join ' ')"
Get-Content $config

Say "down, then up"
& $cli down
"RESULT: down gave exit code $LASTEXITCODE"
$watch = [Diagnostics.Stopwatch]::StartNew()
& $cli up
"RESULT: up gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
$deadline = (Get-Date).AddSeconds(120)
$status = ""
while ((Get-Date) -lt $deadline) {
    $status = (& $cli status) -join "`n"
    if ($LASTEXITCODE -eq 0 -and $status -match "(?m)^State:\s+up") { break }
    Start-Sleep -Seconds 2
}
"RESULT: up $([int][math]::Floor($watch.Elapsed.TotalSeconds)) seconds after the command up: $($status -match '(?m)^State:\s+up')"
$status
"adapter: $((Get-NetAdapter -Name tuntap -ErrorAction SilentlyContinue | ForEach-Object { "$($_.Status), index $($_.ifIndex)" }) -join ', ')"
"addresses: $((Get-NetIPAddress -InterfaceAlias tuntap -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) -join ', ')"
"routes: $((Get-NetRoute -InterfaceAlias tuntap -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.DestinationPrefix)/$($_.NextHop)" }) -join ', ')"
"profile of the tunnel adapter: $((Get-NetConnectionProfile -InterfaceAlias tuntap -ErrorAction SilentlyContinue).NetworkCategory)"

Say "the firewall rule of the hub"
$rule = @(Get-NetFirewallRule -DisplayName "tuntap" -ErrorAction SilentlyContinue)
"rules named tuntap: $($rule.Count)"
foreach ($r in $rule) {
    $port = $r | Get-NetFirewallPortFilter
    "RESULT: the rule is on=$($r.Enabled -eq 'True'), $($r.Direction), $($r.Action), protocol $($port.Protocol), local port $($port.LocalPort -join ','), profile $($r.Profile)"
}
Say "what listens on UDP 51820"
Get-NetUDPEndpoint -LocalPort 51820 -ErrorAction SilentlyContinue | ForEach-Object { "RESULT: UDP $($_.LocalAddress):$($_.LocalPort), process $($_.OwningProcess) $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)" }
Say "the log of the server, the last 20 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 20
