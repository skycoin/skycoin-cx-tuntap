# lib.ps1: what the step scripts share. Dot-source it. It is uploaded as a file, not run.
$global:Cli = 'C:\Program Files\tuntap\tuntap-cli.exe'
$global:Server = 'C:\Program Files\tuntap\tuntap-server.exe'
function Say($text) { Write-Host ""; Write-Host "=== $text  ($(Get-Date -Format 'HH:mm:ss'))" }
function Run-Cli {
    $out = @(& $global:Cli @args 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    $out | ForEach-Object { Write-Host "  $_" }
    Write-Host "  [exit code $code]"
    return $code
}
function Ping-Other($who, $other, $n) {
    $out = (ping -n $n -w 1500 $other | Out-String)
    $sent = '?'; $lost = '?'
    if ($out -match 'Sent = (\d+)') { $sent = $Matches[1] }
    if ($out -match 'Lost = (\d+)') { $lost = $Matches[1] }
    Write-Host "RESULT PING: $who -> $other : $sent sent, $lost lost"
}
function Show-Rules($what) {
    $r = @(Get-NetFirewallRule -DisplayName 'tuntap*' -ErrorAction SilentlyContinue)
    if ($r.Count -eq 0) { Write-Host "RESULT RULES $what : the firewall has no rule named tuntap or tuntap tunnel" }
    foreach ($x in $r) {
        $i = $x | Get-NetFirewallInterfaceFilter
        $p = $x | Get-NetFirewallPortFilter
        Write-Host ("RESULT RULES {0} : [{1}] enabled {2}, {3}, {4}, profile {5}, protocol {6}, local port [{7}], for the adapters [{8}]" -f $what, $x.DisplayName, $x.Enabled, $x.Direction, $x.Action, $x.Profile, $p.Protocol, $p.LocalPort, ($i.InterfaceAlias -join ', '))
    }
}
function Show-Adapter {
    $a = @(Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -eq 'tuntap' })
    if ($a.Count -eq 0) { Write-Host "RESULT ADAPTER: none named tuntap" } else { $a | ForEach-Object { Write-Host ("RESULT ADAPTER: [{0}] {1}, {2}" -f $_.Name, $_.Status, $_.InterfaceDescription) } }
    $rt = @(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '10.10.0.*' })
    Write-Host "RESULT ROUTES: of 10.10.0.* : $($rt.Count)"
    $svc = Get-Service tuntap -ErrorAction SilentlyContinue
    if ($svc) { Write-Host "RESULT SERVICE: $($svc.Status)" } else { Write-Host "RESULT SERVICE: none" }
}
function Wait-Up($seconds) {
    $end = (Get-Date).AddSeconds($seconds)
    $s = ''
    while ((Get-Date) -lt $end) {
        $s = (@(& $global:Cli status 2>&1 | ForEach-Object { "$_" }) | Out-String)
        if ($s -match '(?m)^State:\s+up') { return $s }
        Start-Sleep -Seconds 1
    }
    throw "the adapter is not up after $seconds s`n$s"
}
function Show-Log($lines) {
    Get-Content 'C:\ProgramData\tuntap\tuntap.log' -ErrorAction SilentlyContinue | Select-Object -Last $lines | ForEach-Object { Write-Host "  log: $_" }
}
