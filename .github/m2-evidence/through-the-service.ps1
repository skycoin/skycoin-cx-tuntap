# Temporary: goes through the real service of tuntap with the CLI, on a
# machine where the program is in Program Files\tuntap (a runner of
# GitHub, with administrator rights). See m2-windows-evidence.yml.
#
# Each step says "RESULT M2-xx" so that the log of the workflow can be read
# into the pull request.
#
# The private key of the machine is never printed. Its forms are read at
# the end, to look for them in the logs, and nothing else is done with them.

$ErrorActionPreference = "Stop"
$server = "C:\Program Files\tuntap\tuntap-server.exe"
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$state = Join-Path $env:ProgramData "tuntap"
$config = Join-Path $state "config.json"
$keyFile = Join-Path $state "private.key"

function Say($what) {
    Write-Host ""
    Write-Host "=== $what"
}

# Run-Program runs a command of the program, with its output in the log. When it
# does not end with exit code 0, the script ends.
function Run-Program($exe,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$arguments) {
    & $exe @arguments
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        throw "$(Split-Path $exe -Leaf) $($arguments -join ' ') gave exit code $code"
    }
}

# Get-PublicKey is what "tuntap-cli key" prints. When that does not end with exit
# code 0, the script ends. Its output is not in the log: the log has it
# once, from the step that prints it.
function Get-PublicKey {
    $out = (& $cli key | Out-String)
    $code = $LASTEXITCODE
    if ($code -ne 0) { throw "tuntap-cli key gave exit code $code" }
    return $out.Trim()
}

# Wait-StatusUp waits until the adapter is up, and gives what "status" says
# then. The service may still be starting after install.
function Wait-StatusUp {
    $deadline = (Get-Date).AddSeconds(120)
    $out = ""
    while ((Get-Date) -lt $deadline) {
        $out = (& $cli status | Out-String)
        if ($LASTEXITCODE -eq 0 -and $out -match "(?m)^State:\s+up") {
            return $out
        }
        Start-Sleep -Seconds 2
    }
    throw "the adapter did not come up in 120 seconds. The status is:`n$out"
}

# Show-Rule says what rule Windows has for "tuntap" in its firewall. It
# gives $null when there is none, and whether the rule is on when there is
# one: a rule that is off lets no client in.
function Show-Rule($what) {
    $rule = Get-NetFirewallRule -DisplayName "tuntap" -ErrorAction SilentlyContinue
    if (-not $rule) {
        Write-Host "RESULT $what`: there is no rule named tuntap in the firewall"
        return $null
    }
    $port = $rule | Get-NetFirewallPortFilter
    $on = $rule.Enabled.ToString() -eq "True"
    $text = ("RESULT {0}: the rule is on={1}, {2}, {3}, protocol {4}, " +
        "local port {5}, profile {6}") -f $what, $on, $rule.Direction,
        $rule.Action, $port.Protocol, ($port.LocalPort -join ","), $rule.Profile
    Write-Host $text
    return $on
}

# Say-Netsh lets netsh say what it sees in the rule, for the record.
function Say-Netsh {
    netsh advfirewall firewall show rule name="tuntap" | Out-Host
}

# Hold-Port starts a program of a moment that holds the UDP port, as
# another program can, and gives its process. The program writes to
# m2-hold-port.out what became of it: "holding" when it has the port, and
# "failed:" with the words of Windows when it does not get it. PowerShell
# goes on to the next statement after one that failed, so the program says
# it only inside try, and the script believes only what it wrote.
#
# A holder of the kind v4 has a socket of IPv4 on every address, as most
# programs do. One of the kind dual has one socket for both families, as
# a program of Go makes for ":port".
function Hold-Port($port, $kind) {
    $dir = [IO.Path]::GetTempPath()
    $file = Join-Path $dir "m2-hold-port.ps1"
    $out = Join-Path $dir "m2-hold-port.out"
    $code = @'
param($port, $kind)
$ErrorActionPreference = "Stop"
try {
    if ($kind -eq "dual") {
        $u = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::InterNetworkV6,
            [System.Net.Sockets.SocketType]::Dgram, [System.Net.Sockets.ProtocolType]::Udp)
        $u.DualMode = $true
        $u.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::IPv6Any, $port))
    } else {
        $u = [System.Net.Sockets.UdpClient]::new(
            [System.Net.IPEndPoint]::new([System.Net.IPAddress]::Any, $port))
    }
    Write-Output "holding"
} catch {
    $why = $_.Exception
    while ($why.InnerException) { $why = $why.InnerException }
    Write-Output "failed: $($why.Message)"
    exit 1
}
Start-Sleep -Seconds 300
'@
    [IO.File]::WriteAllText($file, $code)
    Remove-Item $out -ErrorAction SilentlyContinue
    Start-Process pwsh -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $file, "$port", $kind) -PassThru -WindowStyle Hidden -RedirectStandardOutput $out
}

# Wait-PortHeld gives what the program of Hold-Port wrote, once it wrote
# something, for at most 30 seconds. It gives "" when it wrote nothing.
function Wait-PortHeld {
    $out = Join-Path ([IO.Path]::GetTempPath()) "m2-hold-port.out"
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        $said = Get-Content $out -Raw -ErrorAction SilentlyContinue
        if ("$said".Trim()) { return "$said".Trim() }
        Start-Sleep -Milliseconds 500
    }
    return ""
}

# Say-Endpoints lets Windows say which UDP endpoints have the port of the
# hub, and which process has each one, for the record.
function Say-Endpoints($what) {
    $rows = @(Get-NetUDPEndpoint -LocalPort 51820 -ErrorAction SilentlyContinue)
    if ($rows.Count -eq 0) {
        Write-Host "RESULT ${what}: no UDP endpoint has the port 51820"
        return
    }
    foreach ($row in $rows) {
        $who = (Get-Process -Id $row.OwningProcess -ErrorAction SilentlyContinue).ProcessName
        Write-Host "RESULT ${what}: UDP $($row.LocalAddress):$($row.LocalPort) is had by process $($row.OwningProcess), $who"
    }
}

# Wait-PortFree waits until no UDP endpoint has the port of the hub, for
# at most 15 seconds. It says whether that is so.
function Wait-PortFree {
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $rows = @(Get-NetUDPEndpoint -LocalPort 51820 -ErrorAction SilentlyContinue)
        if ($rows.Count -eq 0) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

try {
    Say "install, as a client"
    Run-Program $server install
    $status = Wait-StatusUp
    $rule = Show-Rule "M2-10 (a client needs no firewall rule)"
    if ($null -ne $rule) { throw "a client has a firewall rule" }

    Say "status, as a client"
    Write-Host $status
    & $cli status -json
    Write-Host "RESULT M2-11 (above): the status of a client through the real service"

    Say "the public key of this machine"
    $key = Get-PublicKey
    if ($key -notmatch "^[0-9a-f]{64}$") {
        throw "tuntap-cli key gave $($key.Length) characters, want 64 in lower case hex"
    }
    & $cli key
    & $cli key -base64
    Write-Host "RESULT M2-12 (above): tuntap-cli key gives 64 hex characters, and -base64 the other form"

    Say "a client names its hub: added, listed and removed"
    $hub = "11" * 32
    Run-Program $cli peer add $hub 10.10.0.1 192.0.2.1:51820
    & $cli peer list
    $kept = [IO.File]::ReadAllText($config)
    if (-not $kept.Contains($hub)) { throw "config.json does not keep the peer" }
    Write-Host "RESULT M2-13: the hub is a peer of the client, and config.json keeps it"
    & $cli status
    Write-Host "RESULT (above): the status of the client with its one peer"
    Run-Program $cli peer remove $hub
    Write-Host "RESULT M2-14: the peer is removed"

    Say "what a client refuses"
    & $cli peer add $hub 10.10.0.1
    Write-Host "RESULT M2-15 (above): a peer with no endpoint is refused, with exit code $LASTEXITCODE"
    Run-Program $cli peer add $hub 10.10.0.1 192.0.2.1:51820
    & $cli peer add ("22" * 32) 10.10.0.3 192.0.2.1:51820
    Write-Host "RESULT M2-16 (above): a second peer of a client is refused, with exit code $LASTEXITCODE"
    Run-Program $cli peer remove $hub

    Say "the machine becomes a hub"
    net stop tuntap | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "net stop tuntap gave exit code $LASTEXITCODE" }
    # The config as the server wrote it, with the role, the address and
    # the port of a hub.
    $cfg = Get-Content $config -Raw | ConvertFrom-Json
    $cfg.role = "hub"
    $cfg.port = 51820
    $cfg.address = "10.10.0.1"
    $cfg.peers = @()
    $cfg | ConvertTo-Json -Depth 5 | Set-Content $config -Encoding utf8
    Get-Content $config
    Run-Program $server install
    $status = Wait-StatusUp
    $rule = Show-Rule "M2-17 (install makes the firewall rule of a hub)"
    Say-Netsh
    if ($rule -ne $true) {
        throw "install did not make a rule that is on for the hub. netsh says above what it made"
    }

    Say "status, as a hub"
    Write-Host $status
    & $cli status -json
    if ($status -notmatch "(?m)^Role:\s+hub") {
        throw "the status does not say that this machine is a hub"
    }
    if ($status -notmatch "(?m)^UDP port:\s+51820") {
        throw "the status does not say the UDP port 51820"
    }
    Write-Host "RESULT M2-18 (above): a hub listens on its UDP port, through the real service"

    Say "the public key is the same one"
    $again = Get-PublicKey
    if ($again -ne $key) { throw "the public key changed when the machine became a hub" }
    Write-Host "RESULT M2-19: the public key is the same after the machine became a hub"

    Say "a hub takes a client as its peer: added, listed and removed"
    $client = "22" * 32
    Run-Program $cli peer add $client 10.10.0.2
    & $cli peer list
    $kept = [IO.File]::ReadAllText($config)
    if (-not $kept.Contains($client)) { throw "config.json does not keep the peer" }
    Write-Host "RESULT M2-20: a hub takes a peer that names no endpoint, and config.json keeps it"
    Run-Program $cli peer remove $client
    Write-Host "RESULT M2-21: the peer is removed"

    Say "the rule is taken away by hand, and the server makes it when the hub comes up"
    if ($null -ne $rule) { Remove-NetFirewallRule -DisplayName "tuntap" }
    $rule = Show-Rule "M2-22 (the rule taken away by hand)"
    if ($null -ne $rule) { throw "the rule could not be taken away by hand" }
    Run-Program $cli down
    Run-Program $cli up
    $status = Wait-StatusUp
    $rule = Show-Rule "M2-23 (the engine makes the rule when a hub comes up)"
    if ($rule -ne $true) {
        Write-Host $status
        throw "the engine did not make a rule that is on when the hub came up. The log says why."
    }

    Say "the rule is switched off by hand, and the server makes it anew when the hub comes up"
    Disable-NetFirewallRule -DisplayName "tuntap"
    $rule = Show-Rule "M2-24 (the rule switched off by hand)"
    if ($rule -ne $false) { throw "the rule could not be switched off by hand" }
    Run-Program $cli down
    Run-Program $cli up
    $status = Wait-StatusUp
    $rule = Show-Rule "M2-25 (the engine makes the rule anew, and on, when the hub comes up)"
    if ($rule -ne $true) {
        Write-Host $status
        throw "the engine did not make the rule anew, and on, when the hub came up. The log says why."
    }

    Say "a hub comes back by itself when the service restarts, with its rule on"
    Restart-Service tuntap
    $status = Wait-StatusUp
    $rule = Show-Rule "M2-26 (a hub is up again after a restart of the service, and its rule is on)"
    if ($rule -ne $true) {
        Write-Host $status
        throw "the hub is not up with its rule on after a restart of the service. The log says why."
    }
    Write-Host $status

    Say "another program has the UDP port of the hub"
    # Another program can get the port only while the hub is down. While
    # the hub is up, what Windows tells the other program is kept here.
    $holder = Hold-Port 51820 v4
    $said = Wait-PortHeld
    Stop-Process -Id $holder.Id -Force -ErrorAction SilentlyContinue
    Write-Host "RESULT M2-27: while the hub is up, another program that wants the UDP port 51820 says: $said"
    Run-Program $cli down
    if (-not (Wait-PortFree)) {
        Say-Endpoints "M2-28 (something still has the port after down)"
        throw "something still has the UDP port 51820 after down"
    }
    Say-Endpoints "M2-28 (after down, the UDP port 51820 is free)"

    foreach ($kind in "v4", "dual") {
        $holder = Hold-Port 51820 $kind
        try {
            $said = Wait-PortHeld
            if ($said -notmatch "^holding") {
                throw "the other program, of the kind $kind, did not get the port. It says: $said"
            }
            Say-Endpoints "M2-29 (the port is had by another program, of the kind $kind)"
            $watch = [Diagnostics.Stopwatch]::StartNew()
            & $cli up
            $code = $LASTEXITCODE
            $seconds = [int]$watch.Elapsed.TotalSeconds
            Write-Host "RESULT M2-30 (above): up, while another program of the kind $kind has the UDP port, gave exit code $code after $seconds seconds"
            if ($code -eq 0) {
                throw "up went well although another program of the kind $kind has the UDP port"
            }
            if ($watch.Elapsed.TotalSeconds -gt 15) {
                throw "up took $seconds seconds: the server tried again, although trying again cannot help"
            }
            & $cli status
            $st = (& $cli status | Out-String)
            if ($st -notmatch "cannot listen on the UDP port 51820") {
                throw "the status does not say that the UDP port 51820 cannot be listened on"
            }
            Write-Host "RESULT M2-31 (above): the status says that the UDP port 51820 cannot be listened on"
        } finally {
            Stop-Process -Id $holder.Id -Force -ErrorAction SilentlyContinue
        }
    }
    if (-not (Wait-PortFree)) {
        Say-Endpoints "M2-32 (something still has the port after the other program is gone)"
        throw "the UDP port 51820 is still had by something after the other program is gone"
    }
    Say-Endpoints "M2-32 (with the other program gone, the UDP port 51820 is free)"
    Run-Program $cli up
    $status = Wait-StatusUp
    $rule = Show-Rule "M2-33 (with the port free again, up brings the hub up, and its rule is on)"
    if ($rule -ne $true) {
        Write-Host $status
        throw "with the port free again, the hub is not up with its rule on. The log says why."
    }
} finally {
    Say "uninstall"
    & $server uninstall
    Write-Host "uninstall gave exit code $LASTEXITCODE"
}

Say "what is left"
$left = Get-NetFirewallRule -DisplayName "tuntap" -ErrorAction SilentlyContinue
if ($left) { throw "the rule named tuntap is still there after uninstall" }
Write-Host "RESULT M2-34: no rule named tuntap is left after uninstall"
$service = Get-Service tuntap -ErrorAction SilentlyContinue
if ($service) { throw "the service tuntap is still there after uninstall" }
Write-Host "RESULT M2-35: the service tuntap is gone after uninstall"
$adapter = Get-NetAdapter -Name "tuntap" -ErrorAction SilentlyContinue
if ($adapter) { throw "the adapter tuntap is still there after uninstall" }
Write-Host "RESULT M2-36: no adapter tuntap is left after uninstall"
$files = Get-ChildItem $state | Select-Object -ExpandProperty Name
Write-Host "RESULT M2-37: the state folder keeps: $($files -join ', ')"
Get-Content $config

Say "the private key is in no log"
$raw = (Get-Content $keyFile -Raw).Trim()
if ($raw -notmatch "^[0-9a-f]{64}$") {
    throw "private.key is not 64 hex characters in lower case"
}
$bytes = @(for ($i = 0; $i -lt 64; $i += 2) {
    [Convert]::ToByte($raw.Substring($i, 2), 16)
})
$b64 = [Convert]::ToBase64String([byte[]]$bytes)
$forms = @($raw, $raw.ToUpper(), $b64, $b64.TrimEnd("="))
$logs = Get-ChildItem $state -Filter "tuntap.log*"
if (-not $logs) { throw "there is no log in the state folder" }
foreach ($log in $logs) {
    $text = [IO.File]::ReadAllText($log.FullName)
    foreach ($form in $forms) {
        if ($text.Contains($form)) { throw "the private key is in $($log.Name)" }
    }
}
$names = ($logs | Select-Object -ExpandProperty Name) -join ", "
Write-Host "RESULT M2-38: the private key, in $($forms.Count) forms, is in none of these logs: $names"

Say "the log of the server"
foreach ($log in $logs) {
    Write-Host "--- $($log.Name), the last 80 lines"
    Get-Content $log.FullName -Tail 80
}
Write-Host ""
Write-Host "RESULT: the pass through the service ended well"
