[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$config = "$env:ProgramData\tuntap\config.json"

Say "the machine becomes a hub, as docs/BUILD.md says: edit config.json as administrator, then down and up ($(Get-Date -Format 'HH:mm:ss'))"
$cfg = Get-Content $config -Raw | ConvertFrom-Json
$cfg.role = "hub"
$cfg.port = 51820
$cfg.address = "10.10.0.1"
$cfg | ConvertTo-Json -Depth 5 | Set-Content $config -Encoding utf8
Get-Content $config

Say "down"
& $cli down
"RESULT: down gave exit code $LASTEXITCODE"
"adapter after down: $(@(Get-NetAdapter -Name tuntap -ErrorAction SilentlyContinue).Count)"

Say "up"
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
"profile of the tunnel adapter: $((Get-NetConnectionProfile -InterfaceAlias tuntap -ErrorAction SilentlyContinue).NetworkCategory)"

Say "the firewall rule of the hub"
$rule = @(Get-NetFirewallRule -DisplayName "tuntap" -ErrorAction SilentlyContinue)
"rules named tuntap: $($rule.Count)"
foreach ($r in $rule) {
    $port = $r | Get-NetFirewallPortFilter
    "RESULT: the rule is on=$($r.Enabled -eq 'True'), $($r.Direction), $($r.Action), protocol $($port.Protocol), local port $($port.LocalPort -join ','), profile $($r.Profile)"
}
netsh advfirewall firewall show rule name=tuntap
Say "what listens on UDP 51820"
Get-NetUDPEndpoint -LocalPort 51820 -ErrorAction SilentlyContinue | ForEach-Object { "UDP $($_.LocalAddress):$($_.LocalPort), process $($_.OwningProcess) $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)" }
Say "status as JSON"
& $cli status -json
Say "the log of the server, the last 25 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 25
