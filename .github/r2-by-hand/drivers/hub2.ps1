[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$config = "$env:ProgramData\tuntap\config.json"

Say "config.json is written again, without the byte order mark (R2-01 is what came of the first try)"
$bytes = [IO.File]::ReadAllBytes($config)
"first bytes before: $(($bytes[0..2] | ForEach-Object { $_.ToString('x2') }) -join ' ')"
$text = [IO.File]::ReadAllText($config)
[IO.File]::WriteAllText($config, $text, (New-Object Text.UTF8Encoding($false)))
$bytes = [IO.File]::ReadAllBytes($config)
"first bytes after:  $(($bytes[0..2] | ForEach-Object { $_.ToString('x2') }) -join ' ')"
Get-Content $config

Say "up ($(Get-Date -Format 'HH:mm:ss'))"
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
netsh advfirewall firewall show rule name=tuntap
Say "what listens on UDP 51820"
Get-NetUDPEndpoint -LocalPort 51820 -ErrorAction SilentlyContinue | ForEach-Object { "RESULT: UDP $($_.LocalAddress):$($_.LocalPort), process $($_.OwningProcess) $((Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName)" }
Say "status as JSON"
& $cli status -json
Say "the log of the server, the last 20 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 20
