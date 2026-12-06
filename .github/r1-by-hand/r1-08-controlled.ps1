# r1-08-controlled.ps1 : the part of R1-08 that comes after a boot, in a
# controlled way. The record of R1 says: "that down, and a stop of the
# service, end at once while the address is being set". After the reboots
# on the two machines the adapter was up at the first look, so the wait
# could not be watched.
#
# The server brings the adapter up at its start as config.json says (the
# same way as after a boot), and tries again for five minutes while
# Windows does not let it through (engine.retry, startPolicy). Here that
# condition is made: the address of the tunnel is on the loopback
# interface, for this session only (ActiveStore: a reboot takes it away
# whatever happens). So every try fails while the address is being set,
# and the server waits between the tries.
#
#   A. The service is stopped during the wait.
#   B. "down" is asked during the wait.
#
# In both the server must end at once, and no adapter may be left.
# The adapter of the machine that carries its network is not touched.
$ErrorActionPreference = 'Stop'
$Cli = 'C:\Program Files\tuntap\tuntap-cli.exe'
$Log = 'C:\ProgramData\tuntap\tuntap.log'
$Config = 'C:\ProgramData\tuntap\config.json'
$Address = '10.10.0.2'
# How long the server is left in its wait before the stop and the "down"
# come. Its waits are 1, 2, 4 and 8 seconds; after 12 seconds it is in
# the wait of 8 seconds (the third try failed at about 9.5 seconds).
$InWait = 12

function Round($Seconds) { return [Math]::Round($Seconds, 2) }
function Now { return [DateTime]::UtcNow.ToString('HH:mm:ss.fff') }
function Say([string]$Text) { "$(Now)  $Text" }
function Service {
    $s = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($s) { return "$($s.Status)" }
    return 'no service'
}
function Adapters {
    return @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
}
function Processes { return @(Get-Process -Name 'tuntap-server' -ErrorAction SilentlyContinue) }
function Config {
    $c = Get-Content -LiteralPath $Config -Raw | ConvertFrom-Json
    return ('up={0} address={1} routes={2} mtu={3}' -f $c.up, $c.address, ($c.routes -join ','), $c.mtu)
}
function State-Line([string]$What) {
    $a = Adapters
    $p = Processes
    $addresses = @($a | ForEach-Object { $_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() } })
    $names = @($a | ForEach-Object { '{0} {1}' -f $_.Name, $_.OperationalStatus }) -join '; '
    $addressText = 'no address'
    if ($addresses.Count -gt 0) { $addressText = 'addresses ' + ($addresses -join ' ') }
    Say ('{0}: service {1}; {2} tuntap-server process(es) ({3}); {4} adapter(s) in the list ({5}); {6}' -f `
        $What, (Service), $p.Count, ((@($p | ForEach-Object Id)) -join ','), $a.Count, $names, $addressText)
}
function Log-Length { return (Get-Item -LiteralPath $Log).Length }
function Log-From([long]$Offset) {
    $text = ''
    if ((Test-Path -LiteralPath $Log) -and (Log-Length) -gt $Offset) {
        $stream = [IO.FileStream]::new($Log, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $null = $stream.Seek($Offset, [IO.SeekOrigin]::Begin)
            $reader = [IO.StreamReader]::new($stream)
            $text = $reader.ReadToEnd()
            $reader.Dispose()
        }
        finally { $stream.Dispose() }
    }
    return $text
}
function Show-Log([long]$Offset, [string]$What) {
    Say ('the log of the server, {0}' -f $What)
    @((Log-From $Offset) -split '\r?\n') | Where-Object { $_ -ne '' } | ForEach-Object { '    ' + $_ }
}
# Runs a program, and says how long it took and how it ended.
function Run([string]$Exe, [string[]]$Arguments) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $out = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $clock.Stop()
    Say ('> {0} {1}   (exit code {2}; it took {3} seconds)' -f $Exe, ($Arguments -join ' '), $code, (Round $clock.Elapsed.TotalSeconds))
    $out | ForEach-Object { '      ' + $_ }
}
function Start-TheService([string]$When) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Start-Service -Name tuntap
    $returned = $clock.Elapsed.TotalSeconds
    $deadline = (Get-Date).AddSeconds(60)
    while ((Service) -ne 'Running') {
        if ((Get-Date) -gt $deadline) { throw ('the service did not come up {0}, in 60 seconds: {1}' -f $When, (Service)) }
        Start-Sleep -Milliseconds 50
    }
    $clock.Stop()
    Say ('> Start-Service tuntap   (returned after {0} seconds; Running {1} seconds after it was given; {2})' -f (Round $returned), (Round $clock.Elapsed.TotalSeconds), $When)
}
function Stop-TheService([string]$When) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    Stop-Service -Name tuntap
    $returned = $clock.Elapsed.TotalSeconds
    $deadline = (Get-Date).AddSeconds(60)
    while ((Service) -ne 'Stopped') {
        if ((Get-Date) -gt $deadline) { throw ('the service did not stop {0}, in 60 seconds: {1}' -f $When, (Service)) }
        Start-Sleep -Milliseconds 50
    }
    $clock.Stop()
    Say ('> Stop-Service tuntap   (returned after {0} seconds; Stopped {1} seconds after it was given; {2})' -f (Round $returned), (Round $clock.Elapsed.TotalSeconds), $When)
}
function Loopback-State {
    $a = @(Get-NetIPAddress -InterfaceIndex 1 | Sort-Object IPAddress |
        ForEach-Object { 'address {0}/{1} {2} {3}' -f $_.IPAddress, $_.PrefixLength, $_.AddressState, $_.PrefixOrigin })
    $r = @(Get-NetRoute -InterfaceIndex 1 | Sort-Object DestinationPrefix |
        ForEach-Object { 'route {0} metric {1}' -f $_.DestinationPrefix, $_.RouteMetric })
    return @($a + $r)
}
function Take-TheAddress {
    New-NetIPAddress -InterfaceIndex 1 -IPAddress $Address -PrefixLength 32 -PolicyStore ActiveStore | Out-Null
    Say ('the address {0}/32 is on the loopback interface now, for this session only' -f $Address)
}
function TakeTheAddressOff {
    Get-NetIPAddress -InterfaceIndex 1 -IPAddress $Address -ErrorAction SilentlyContinue |
        Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
    Say ('the address {0} is taken off the loopback interface' -f $Address)
}
# The service is started, left in its wait, and looked at.
function Start-And-Wait([string]$Case) {
    Start-TheService $Case
    State-Line ('{0}, at once' -f $Case)
    Start-Sleep -Seconds $InWait
    State-Line ('{0}, {1} seconds after the start: during the wait' -f $Case, $InWait)
    Run $Cli @('status', '-json')
}

Say 'R1-08, controlled: the service is stopped, and "down" is asked, during the wait between two tries'
State-Line 'before'
'config.json: ' + (Config)
if ((Service) -ne 'Running' -or (Adapters).Count -ne 1) { throw 'the service must run and one adapter must be up before this check' }
$loopbackBefore = Loopback-State

Say ''
Say '--- the service is stopped by the book: the adapter goes away, and config.json keeps "up"'
Stop-TheService 'by the book'
State-Line 'after the stop'
'config.json: ' + (Config)

$held = $false
try {
    Take-TheAddress
    $held = $true
    'loopback interface now: ' + ((Loopback-State) -join ' | ')

    Say ''
    Say '--- A. The service is started: the server brings the adapter up, as config.json says, and does not get through'
    $logA = Log-Length
    Start-And-Wait 'A'
    Say '--- A. Stop-Service during the wait'
    Stop-TheService 'in A'
    State-Line 'A, at once after the stop'
    Show-Log $logA 'from the start of A to the stop'
    Start-Sleep -Seconds 5
    State-Line 'A, five seconds after the stop'
    'config.json: ' + (Config)

    if ((Get-Content -LiteralPath $Config -Raw) -notmatch '"up"\s*:\s*true') { throw 'config.json does not say up any more, so B cannot start the way a boot does' }
    Say ''
    Say '--- B. The service is started again: as after a boot, with the address still taken'
    $logB = Log-Length
    Start-And-Wait 'B'
    Say '--- B. down during the wait'
    Run $Cli @('down')
    State-Line 'B, at once after down'
    Show-Log $logB 'from the start of B to down'
    Start-Sleep -Seconds 5
    State-Line 'B, five seconds after down'
    Run $Cli @('status')
    'config.json: ' + (Config)
}
finally {
    if ($held) { TakeTheAddressOff }
}

Say ''
Say '--- the address is free again: up'
$loopbackAfter = Loopback-State
$difference = @(Compare-Object $loopbackBefore $loopbackAfter)
Say ('the loopback interface is as it was before: {0} ({1} lines of difference)' -f ($difference.Count -eq 0), $difference.Count)
Run $Cli @('up')
State-Line 'after up'
if ((Adapters).Count -ne 1) { throw 'after up there must be one adapter' }
