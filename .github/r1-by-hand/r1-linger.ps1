# r1-linger.ps1 : measures how long an entry of the list of network
# interfaces stays after the service is stopped by the book. The
# acceptance script waits 30 seconds for the adapter to be gone after a
# stop; on this machine that was not enough (step startup-failure,
# 2026-12-06 09:14 UTC), while 90 seconds later nothing was listed.
#
#   1. The service is started; the poll notes when the adapter has its
#      address.
#   2. A minute later it is stopped; the poll notes, every half second,
#      what the list of interfaces shows, until nothing is listed (at
#      most three minutes).
#   3. The service is started again, so that the next step finds it as
#      the script expects.
# Read-only for everything but the service. Run r1-watch.ps1 next to it
# for what Windows has of the device.
$ErrorActionPreference = 'Continue'
$Address = '10.10.0.2'
function Now { return [DateTime]::UtcNow.ToString('HH:mm:ss.fff') }
function Say([string]$Text) { Write-Output ('{0}  {1}' -f (Now), $Text) }
function Service {
    $s = Get-Service -Name tuntap -ErrorAction SilentlyContinue
    if ($s) { return "$($s.Status)" }
    return 'no service'
}
function Entry {
    $a = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
        Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
    if ($a.Count -eq 0) { return $null }
    $names = @($a | ForEach-Object { '{0}/{1}' -f $_.Name, $_.OperationalStatus }) -join '; '
    $addresses = @($a | ForEach-Object { $_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() } })
    $text = '{0} entries: {1}' -f $a.Count, $names
    if ($addresses.Count -gt 0) { $text += ' addresses ' + ($addresses -join ' ') }
    return $text
}
function Text { if (Entry) { return Entry } else { return 'nothing listed' } }

# Writes every change of what the list shows, for Seconds at most. With
# -UntilGone it ends when nothing is listed; with -UntilAddress when the
# address is there.
function Poll([string]$What, [int]$Seconds, [switch]$UntilGone, [switch]$UntilAddress) {
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $last = ''
    $done = $false
    while ($clock.Elapsed.TotalSeconds -lt $Seconds) {
        $text = Text
        if ($text -ne $last) {
            Say ('{0}, {1,6:0.0} s: service {2}; {3}' -f $What, $clock.Elapsed.TotalSeconds, (Service), $text)
            $last = $text
        }
        if ($UntilGone -and -not (Entry)) { $done = $true; break }
        if ($UntilAddress -and ((Entry) -and ((Entry).Contains($Address)))) { $done = $true; break }
        Start-Sleep -Milliseconds 400
    }
    if (-not $done) { Say ('{0}: the watch ended after {1} seconds, before what it waited for came' -f $What, $Seconds) }
}

Say '=== how long the entry of tuntap stays after a stop by the book'
# The watch next to this (r1-watch.ps1 -Out <evidence>\pre-reboot\watch-linger
# -Minutes 6) must have begun first.
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$watchLog = Join-Path $Evidence 'pre-reboot\watch-linger\watch.log'
$wait = [Diagnostics.Stopwatch]::StartNew()
while (-not (Test-Path -LiteralPath $watchLog) -and $wait.Elapsed.TotalSeconds -lt 90) { Start-Sleep -Milliseconds 500 }
Say ('the watch next to this: its log is there: {0} (waited {1:0.0} seconds)' -f (Test-Path -LiteralPath $watchLog), $wait.Elapsed.TotalSeconds)
Start-Sleep -Seconds 8
Say ('before: service {0}; {1}' -f (Service), (Text))
$t = Get-Date
Start-Service -Name tuntap
Say ('Start-Service returned after {0:0.0} seconds; service {1}' -f ((Get-Date) - $t).TotalSeconds, (Service))
Poll 'after the start' 120 -UntilAddress
Start-Sleep -Seconds 60
Say ('a minute later: service {0}; {1}' -f (Service), (Text))
$t = Get-Date
Stop-Service -Name tuntap
Say ('Stop-Service returned after {0:0.0} seconds; service {1}' -f ((Get-Date) - $t).TotalSeconds, (Service))
Poll 'after the stop' 180 -UntilGone
Start-Sleep -Seconds 5
Say ('five seconds later: service {0}; {1}' -f (Service), (Text))
$t = Get-Date
Start-Service -Name tuntap
Say ('the service is started again; Start-Service returned after {0:0.0} seconds; service {1}' -f ((Get-Date) - $t).TotalSeconds, (Service))
Poll 'after the second start' 120 -UntilAddress
Say '=== end'
