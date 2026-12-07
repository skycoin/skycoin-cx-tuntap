# A rule of a moment for the pass outside the tunnel: TCP and UDP 5201 on every interface. It goes again with the other rules of a moment.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
foreach ($p in 'TCP', 'UDP') {
    $name = "r2: $p 5201 from anywhere"
    if (-not (Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName $name -Direction Inbound -Action Allow -Protocol $p -LocalPort 5201 -Profile Any | Out-Null
    }
    $r = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
    "RESULT: $name is there: $($r.Enabled), $($r.Direction), $($r.Action), profile $($r.Profile)"
}
