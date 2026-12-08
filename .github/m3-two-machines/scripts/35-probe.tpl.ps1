# 35-probe.ps1 (@WHO@): one ping to @OTHER@ at a time, for @SECONDS@ seconds.
# The service on the other machine is restarted meanwhile, from the Mac. This machine's service is not restarted.
. C:\ProgramData\tm\lib.ps1
$other = '@OTHER@'
$seconds = @SECONDS@
Say "@WHO@ sends one ping to $other at a time for $seconds seconds"
Ping-Other '@WHO@' $other 3
$begin = Get-Date
$end = $begin.AddSeconds($seconds)
$probes = New-Object System.Collections.ArrayList
while ((Get-Date) -lt $end) {
    $t = Get-Date
    $out = (ping -n 1 -w 1000 $other | Out-String)
    $ok = $out -match 'TTL='
    [void]$probes.Add([pscustomobject]@{ t = $t; ok = $ok })
    Start-Sleep -Milliseconds 200
}
$timeouts = @($probes | Where-Object { -not $_.ok }).Count
$maxGap = 0; $gapFrom = $null; $gapTo = $null
for ($i = 1; $i -lt $probes.Count; $i++) {
    if ($probes[$i].ok -and -not $probes[$i - 1].ok) {
        $j = $i - 1
        while ($j -ge 0 -and -not $probes[$j].ok) { $j-- }
        if ($j -ge 0) {
            $gap = ($probes[$i].t - $probes[$j].t).TotalSeconds
            if ($gap -gt $maxGap) { $maxGap = $gap; $gapFrom = $probes[$j].t; $gapTo = $probes[$i].t }
        }
    }
}
$tail = @($probes | Select-Object -Last 10)
$tailReplies = @($tail | Where-Object { $_.ok }).Count
$probes | ForEach-Object { Write-Host ("  {0:HH:mm:ss.fff} {1}" -f $_.t, $(if ($_.ok) { 'reply' } else { 'TIMEOUT' })) }
$gapText = 'none: every ping was answered'
if ($gapFrom) { $gapText = ('{0:N1} s, from {1:HH:mm:ss} to {2:HH:mm:ss}' -f $maxGap, $gapFrom, $gapTo) }
Write-Host ("RESULT PROBE @WHO@ -> @OTHER@ : {0} pings in {1:N0} s, {2} timeouts; the longest time without a reply: {3}; of the last 10 pings, {4} were answered" -f $probes.Count, ((Get-Date) - $begin).TotalSeconds, $timeouts, $gapText, $tailReplies)
Say "status, after the other machine's restart"
Run-Cli status | Out-Null
Run-Cli conns | Out-Null
