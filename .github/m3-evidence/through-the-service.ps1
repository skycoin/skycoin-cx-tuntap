# Temporary: goes through the real service of tuntap with the CLI, on a
# machine where the program is in Program Files\tuntap (a runner of GitHub,
# with administrator rights), and shows the lists at work between the
# adapter and the transport. See m3-windows-evidence.yml.
#
# It is one machine. The second machine of the tunnel is othermachine.exe,
# a program that stands in for it (othermachine/main.go): a hub with its
# adapter in memory, which talks to the service over UDP on 127.0.0.1, as a
# hub on another machine would. The service has the real adapter. So "a
# ping to the other machine" is one that Windows sends to 10.10.0.1, and
# the other machine answers. And "a ping from it" is one that it sends
# every second; it says in a file whether Windows answered.
#
# Each step says "RESULT M3-xx" so that the log of the workflow can be read
# into the pull request.
#
# Nothing here makes a rule in the firewall: the rule of the tunnel is the
# program's since R2-02 is done, made when the adapter comes up. The script
# looks that it is there, as the program makes it, and that uninstall takes
# it away.
#
# The private key of the machine is never printed. Its forms are read at
# the end, to look for them in the logs, and nothing else is done with them.

$ErrorActionPreference = "Stop"
$server = "C:\Program Files\tuntap\tuntap-server.exe"
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$other = "C:\Program Files\tuntap\othermachine.exe"
$state = Join-Path $env:ProgramData "tuntap"
$config = Join-Path $state "config.json"
$keyFile = Join-Path $state "private.key"
$hub = "10.10.0.1"                                 # the other machine
$port = 51820                                      # where it listens
$temp = [IO.Path]::GetTempPath()
$pings = Join-Path $temp "m3-pings.log"            # what it says of its pings
$ready = Join-Path $temp "m3-other.out"            # where it says its key
$errs = Join-Path $temp "m3-other.err"
$tunnelRule = "tuntap tunnel"                     # the rule of the tunnel
$hubRule = "tuntap"                               # the rule of the UDP port of a hub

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

# Refused runs a command of the CLI that must be refused. It gives exit code
# 1 and says why. Any other exit code ends the script.
function Refused($what,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$arguments) {
    & $cli @arguments
    $code = $LASTEXITCODE
    if ($code -ne 1) {
        throw "tuntap-cli $($arguments -join ' ') gave exit code $code, want 1"
    }
    Write-Host "RESULT ${what}: tuntap-cli $($arguments -join ' ') was refused, with exit code 1"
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

# Wait-Handshake waits until "status" shows a handshake with the other machine,
# and gives what "status" says then. After a restart of the service, a client
# sends its first packet when its keepalive is due, 25 seconds at most.
function Wait-Handshake {
    $deadline = (Get-Date).AddSeconds(90)
    $out = ""
    while ((Get-Date) -lt $deadline) {
        $out = (& $cli status | Out-String)
        if ($LASTEXITCODE -eq 0 -and $out -match "(?m)^  Handshake:\s+\d+s ago") {
            return $out
        }
        Start-Sleep -Seconds 2
    }
    throw "no handshake with the other machine in 90 seconds. The status is:`n$out"
}

# Start-Other starts the other machine, which takes the client as its peer
# by clientKey, and gives its process and its public key. It says the key
# on stdout once it listens.
function Start-Other($clientKey) {
    Remove-Item $ready, $errs, $pings -ErrorAction SilentlyContinue
    $process = Start-Process $other `
        -ArgumentList @("-port", "$port", "-client", $clientKey, "-out", $pings) `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput $ready -RedirectStandardError $errs
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        $said = Get-Content $ready -Raw -ErrorAction SilentlyContinue
        if ("$said" -match "(?m)^READY ([0-9a-f]{64})") {
            return @{ Process = $process; Key = $Matches[1] }
        }
        if ($process.HasExited) { throw "the other machine ended at once with exit code $($process.ExitCode)" }
        Start-Sleep -Milliseconds 500
    }
    throw "the other machine did not say in 30 seconds that it is ready"
}

# Ping-To sends two echo requests to the other machine, as Windows sends them
# (IcmpSendEcho), and gives how many were answered.
function Ping-To {
    $ping = [System.Net.NetworkInformation.Ping]::new()
    $answered = 0
    for ($i = 0; $i -lt 2; $i++) {
        $reply = $ping.Send($hub, 2000)
        Write-Host "  ping $hub : $($reply.Status), $($reply.RoundtripTime) ms"
        if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
            $answered++
        }
    }
    $ping.Dispose()
    return $answered
}

# Mark is where the file of the other machine ends now.
function Mark {
    if (Test-Path $pings) { return @(Get-Content $pings).Count }
    return 0
}

# Answered-Since is what the other machine says of its pings since mark: how
# many lines there are, and how many of them say that Windows answered.
function Answered-Since($mark) {
    $lines = @(Get-Content $pings -ErrorAction SilentlyContinue | Select-Object -Skip $mark)
    $answered = @($lines | Where-Object { $_ -match " reply$" }).Count
    return @{ Lines = $lines.Count; Answered = $answered; Text = ($lines -join ", ") }
}

# Conns is the connection table as the API sends it.
function Conns {
    $out = (& $cli conns -json | Out-String)
    if ($LASTEXITCODE -ne 0) { throw "tuntap-cli conns gave exit code $LASTEXITCODE" }
    $table = $out | ConvertFrom-Json
    return @($table)
}

# Seen is how many echo requests between the two machines the table counts
# with the verdict, in the way: "out" are ours, "in" are the other machine's.
function Seen($verdict, $way) {
    $n = 0
    foreach ($c in (Conns)) {
        if ($c.verdict -eq $verdict -and $c.direction -eq $way -and
            $c.protocol -eq "icmp" -and $c.icmp -eq "echo request") {
            $n += $c.packets
        }
    }
    return $n
}

# Check-Pings sends two pings to the other machine, waits for three seconds
# of its pings, and shows the table. When what came back is not what the
# lists should do now, the script ends. want is "answered" or "dropped".
function Check-Pings($what, $want) {
    $droppedBefore = Seen "deny" "out"
    $mark = Mark
    $to = Ping-To
    Start-Sleep -Seconds 3
    $from = Answered-Since $mark
    & $cli conns
    $text = "$to of 2 pings to $hub were answered, and $($from.Answered) of $($from.Lines) of its pings were"
    $verdict = "allow"
    if ($want -eq "answered") {
        if ($to -lt 1 -or $from.Answered -lt 1) {
            & $cli status | Select-String "Handshake|Sent:|Received:|UDP port"
            throw "the other machine should be reached now, and was not: $text. Its lines: $($from.Text)"
        }
    } else {
        $verdict = "deny"
        if ($to -ne 0 -or $from.Answered -ne 0) {
            throw "the other machine should not be reached now, and was: $text"
        }
        $dropped = (Seen "deny" "out") - $droppedBefore
        if ($dropped -lt 2) {
            throw "conns counts $dropped dropped pings more, want the 2 that were sent"
        }
    }
    $seen = @(Conns | Where-Object { $_.verdict -eq $verdict -and $_.direction -eq "in" }).Count
    Write-Host "RESULT ${what}: $text; the table has $seen entries that say $verdict, in"
}

# Check-TunnelRule says what the firewall has for the rule of the tunnel,
# and ends the script when it is not what the program makes: one rule, on,
# inbound, allowing, in every profile, and for the adapter tuntap only.
function Check-TunnelRule($what) {
    $rules = @(Get-NetFirewallRule -DisplayName $tunnelRule -ErrorAction SilentlyContinue)
    if ($rules.Count -eq 0) { throw "the firewall has no rule named $tunnelRule" }
    $rule = $rules[0]
    # InterfaceAlias is the property that names the adapters of a rule. There is no property
    # named Interfaces: a read of it says nothing, and so does the rule look like it is for none.
    $ifs = @($rule | Get-NetFirewallInterfaceFilter | ForEach-Object { $_.InterfaceAlias })
    $proto = ($rule | Get-NetFirewallPortFilter).Protocol
    Write-Host ("the firewall has {0} rule(s) named {1}: enabled {2}, {3}, {4}, profile {5}, protocol {6}, interfaces [{7}]" -f
        $rules.Count, $tunnelRule, $rule.Enabled, $rule.Direction, $rule.Action, $rule.Profile, $proto, ($ifs -join ', '))
    if ($rules.Count -ne 1) { throw "there are $($rules.Count) rules named $tunnelRule, want one" }
    if ("$($rule.Enabled)" -ne "True" -or "$($rule.Direction)" -ne "Inbound" -or
        "$($rule.Action)" -ne "Allow" -or "$($rule.Profile)" -ne "Any" -or "$($proto)" -ne "Any") {
        throw "the rule named $tunnelRule is not what the program makes"
    }
    if ($ifs.Count -ne 1 -or "$($ifs[0])" -ne "tuntap") {
        throw "the rule named $tunnelRule is for [$($ifs -join ', ')], want the adapter tuntap only"
    }
    Write-Host "RESULT ${what}: the rule $tunnelRule is there once, on, inbound, allowing, in every profile, for the adapter tuntap only"
}

try {
    Say "install, as a client"
    Run-Program $server install
    $status = Wait-StatusUp
    Write-Host $status
    $cfg = Get-Content $config -Raw | ConvertFrom-Json
    if ($cfg.version -ne 2 -or -not $cfg.filter -or "$($cfg.filter.default)" -ne "deny" -or
        @($cfg.filter.allow).Count -ne 0 -or @($cfg.filter.deny).Count -ne 0) {
        Get-Content $config
        throw "config.json of a new installation is not of version 2, with the default deny and empty lists"
    }
    Write-Host "RESULT M3-10 (above): a new installation is up with the default deny and empty lists, in config.json of version 2"
    Check-TunnelRule "M3-10b (the adapter came up when the service started, and no rule was made by hand)"

    Say "a file of version 1, from M1 and M2, is read with empty lists and the default deny"
    net stop tuntap | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "net stop tuntap gave exit code $LASTEXITCODE" }
    $cfg.version = 1
    $cfg.PSObject.Properties.Remove("filter")
    $cfg | ConvertTo-Json -Depth 5 | Set-Content $config -Encoding utf8
    Get-Content $config
    net start tuntap | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "net start tuntap gave exit code $LASTEXITCODE" }
    $status = Wait-StatusUp
    if ($status -notmatch "(?m)^Filter:\s+default deny" -or
        $status -notmatch "(?m)^Allow:\s+\(none\)" -or $status -notmatch "(?m)^Deny:\s+\(none\)") {
        Write-Host $status
        throw "with a file of version 1 the status does not say: the default deny, and empty lists"
    }
    $allow = (& $cli allow list | Out-String)
    $deny = (& $cli deny list -json | Out-String)
    if ($LASTEXITCODE -ne 0 -or $allow.Trim() -ne "(none)" -or $deny.Trim() -ne "[]") {
        throw "the lists are not empty with a file of version 1: allow '$allow', deny '$deny'"
    }
    Write-Host $status
    Write-Host "allow list: $($allow.Trim()); deny list -json: $($deny.Trim())"
    Write-Host "RESULT M3-11 (above): a file of version 1 gives the default deny and empty lists"
    Check-TunnelRule "M3-11b (after net stop and net start)"

    Say "the other machine. No rule is made by hand: the rule of the tunnel is the program's (R2-02)"
    $key = Get-PublicKey
    $machine = Start-Other $key
    Write-Host "the other machine is up, with the public key $($machine.Key)"
    Run-Program $cli peer add $machine.Key $hub "127.0.0.1:$port"
    $status = Wait-Handshake
    Write-Host $status
    Write-Host "RESULT M3-12 (above): the other machine is the peer of this one"

    Say "nothing passes: the lists are empty and the default is deny"
    Start-Sleep -Seconds 3
    Check-Pings "M3-13" "dropped"
    Write-Host "RESULT M3-14 (above): with the handshake up, conns shows the pings of both ways as deny"

    Say "the other machine is allowed: the change works at once, without a restart"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    Run-Program $cli allow add $hub
    $watch.Stop()
    $ms = [int]$watch.Elapsed.TotalMilliseconds
    Check-Pings "M3-15" "answered"
    Write-Host "RESULT M3-16: allow add $hub gave the rule to the filter and saved it in $ms ms, and the ping that came right after was answered"

    Say "deny wins: the same address in both lists is dropped"
    Run-Program $cli deny add $hub
    Start-Sleep -Seconds 2
    Check-Pings "M3-17" "dropped"
    Run-Program $cli deny remove $hub
    Start-Sleep -Seconds 2
    Check-Pings "M3-18 (the rule is out of the deny list, and in the allow list still)" "answered"

    Say "a network is allowed, and a machine in it is denied"
    Run-Program $cli allow remove $hub
    Start-Sleep -Seconds 2
    Check-Pings "M3-19 (the allow list is empty, and the default is deny)" "dropped"
    Run-Program $cli allow add 10.10.0.0/24
    Start-Sleep -Seconds 2
    Check-Pings "M3-20 (the network of the tunnel is allowed)" "answered"
    Run-Program $cli deny add $hub
    Start-Sleep -Seconds 2
    Check-Pings "M3-21 (one machine of it is denied)" "dropped"
    Run-Program $cli deny remove $hub
    Start-Sleep -Seconds 2
    Check-Pings "M3-22 (and allowed again)" "answered"

    Say "what is refused, with exit code 1, and nothing changed"
    Refused "M3-23a" allow add 10.10.0.0/24
    Refused "M3-23b" allow add 10.10.0.9/24
    Refused "M3-23c" deny add 10.10.0.300
    Refused "M3-23d" allow add "::ffff:10.10.0.1"
    Refused "M3-23e" allow remove 10.10.0.5
    Refused "M3-23f" deny remove $hub
    $allow = (& $cli allow list | Out-String)
    $deny = (& $cli deny list | Out-String)
    if ($allow.Trim() -ne "10.10.0.0/24" -or $deny.Trim() -ne "(none)") {
        throw "a refused request changed a list: allow '$allow', deny '$deny'"
    }
    Write-Host "RESULT M3-23 (above): six requests are refused with exit code 1, and the lists are as they were"

    Say "what status and config.json say of the lists"
    & $cli status
    & $cli status -json
    $cfg = Get-Content $config -Raw | ConvertFrom-Json
    Get-Content $config
    if ($cfg.version -ne 2 -or "$($cfg.filter.default)" -ne "deny" -or
        "$($cfg.filter.allow)" -ne "10.10.0.0/24" -or @($cfg.filter.deny).Count -ne 0) {
        throw "config.json does not keep the lists as they are"
    }
    Write-Host "RESULT M3-24 (above): the file of version 1 is one of version 2 now, with filter: default deny, allow [10.10.0.0/24], deny []"

    Say "a restart of the service: the lists are still there, and so is the tunnel"
    Restart-Service tuntap
    $status = Wait-Handshake
    Write-Host $status
    if ($status -notmatch "(?m)^Allow:\s+1" -or $status -notmatch "(?m)^\s+10\.10\.0\.0/24\r?$" -or
        $status -notmatch "(?m)^Deny:\s+\(none\)") {
        throw "after a restart of the service the status does not show the lists"
    }
    Check-Pings "M3-25 (after a restart of the service, with no step by hand)" "answered"

    Say "while the adapter is down: the table is empty, and a rule changes only config.json"
    Run-Program $cli down
    $table = (& $cli conns | Out-String)
    if ($LASTEXITCODE -ne 0 -or $table.Trim() -ne "Connections: (none)") {
        throw "conns while the adapter is down says '$table'"
    }
    Run-Program $cli deny add fd00::1
    $cfg = Get-Content $config -Raw | ConvertFrom-Json
    if ("$($cfg.filter.deny)" -ne "fd00::1/128") { throw "config.json does not keep the rule added while down" }
    Write-Host "RESULT M3-26: conns says (none) while the adapter is down, and a rule added then is in config.json"

    Say "the rule of the tunnel is switched off by hand: down and up make it anew, and on"
    Disable-NetFirewallRule -DisplayName $tunnelRule
    $off = Get-NetFirewallRule -DisplayName $tunnelRule
    Write-Host "the rule $tunnelRule is switched off by hand: enabled $($off.Enabled)"
    if ("$($off.Enabled)" -ne "False") { throw "the rule named $tunnelRule could not be switched off by hand" }
    Run-Program $cli up
    $status = Wait-Handshake
    Write-Host $status
    Check-TunnelRule "M3-26b (after up, a rule that was switched off by hand is made anew, and on)"
    if ($status -notmatch "(?m)^Deny:\s+1" -or $status -notmatch "(?m)^\s+fd00::1/128\r?$") {
        throw "after up the status does not show the rule that was added while down"
    }
    Check-Pings "M3-27 (after up, the other machine is reached as the lists say)" "answered"
    Run-Program $cli deny remove fd00::1
    Write-Host "RESULT M3-28: an address of IPv6 is a rule like any other: added, shown, and removed"
} catch {
    Say "what went wrong"
    Write-Host $_
    if (Test-Path $pings) { Write-Host "--- the last lines of the other machine"; Get-Content $pings | Select-Object -Last 15 }
    if (Test-Path $errs) { Write-Host "--- what the other machine said"; Get-Content $errs | Select-Object -Last 15 }
    throw
} finally {
    Say "uninstall"
    if ($machine -and -not $machine.Process.HasExited) { Stop-Process -Id $machine.Process.Id -Force -ErrorAction SilentlyContinue }
    & $server uninstall
    Write-Host "uninstall gave exit code $LASTEXITCODE"
}

Say "what is left"
foreach ($name in $tunnelRule, $hubRule) {
    $left = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
    if ($left) { throw "the rule named $name is still there after uninstall" }
}
Write-Host "RESULT M3-29: no rule named $tunnelRule is left after uninstall, and none named $hubRule"
$service = Get-Service tuntap -ErrorAction SilentlyContinue
if ($service) { throw "the service tuntap is still there after uninstall" }
Write-Host "RESULT M3-30: the service tuntap is gone after uninstall"
$adapter = Get-NetAdapter -Name "tuntap" -ErrorAction SilentlyContinue
if ($adapter) { throw "the adapter tuntap is still there after uninstall" }
Write-Host "RESULT M3-31: no adapter tuntap is left after uninstall"
$files = Get-ChildItem $state | Select-Object -ExpandProperty Name
Write-Host "RESULT M3-32: the state folder keeps: $($files -join ', ')"
Get-Content $config

Say "what the other machine said of its pings, and what it said at all"
Get-Content $pings | Select-Object -Last 12
if (Test-Path $errs) { Get-Content $errs | Select-Object -Last 10 }

Say "the private key is in no log, and no packet is in one"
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
    # The lines of the log say the rules, and never a packet: no line has
    # the type of a message of ICMP in its words.
    $said = $text -split "`n" | Where-Object { $_ -match "allow|deny|filter" }
    Write-Host "--- $($log.Name): the lines about the lists ($(@($said).Count))"
    $said | Select-Object -Last 25 | ForEach-Object { Write-Host "  $_" }
    $packets = $text -split "`n" | Where-Object { $_ -match "echo request|echo reply" }
    if ($packets) {
        $packets | Select-Object -First 5 | ForEach-Object { Write-Host "  $_" }
        throw "a packet is in $($log.Name)"
    }
}
$names = ($logs | Select-Object -ExpandProperty Name) -join ", "
Write-Host "RESULT M3-33: the private key, in $($forms.Count) forms, is in none of these logs: $names; and no line of them has a packet"

Say "the log of the server"
foreach ($log in $logs) {
    Write-Host "--- $($log.Name), the last 60 lines"
    Get-Content $log.FullName -Tail 60
}
Write-Host ""
Write-Host "RESULT: the pass through the service ended well"
