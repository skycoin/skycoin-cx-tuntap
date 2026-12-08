# 40-hub-to-client.ps1 (the hub): the role is changed by hand in config.json, hub -> client -> hub, with a start of the service after each.
. C:\ProgramData\tm\lib.ps1
$path = 'C:\ProgramData\tuntap\config.json'
function Set-Role($role) {
    $cfg = Get-Content $path -Raw | ConvertFrom-Json
    $cfg.role = $role
    [IO.File]::WriteAllText($path, ($cfg | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
}
function Start-And-Wait($what) {
    net start tuntap | Out-Host
    try { $s = Wait-Up 90 } catch { Write-Host "RESULT: the adapter did not come up: $_"; Show-Log 30; exit 1 }
    Write-Host $s
    Show-Rules $what
    Show-Adapter
}
Say "net stop tuntap"
net stop tuntap | Out-Host
Say "config.json: the role hub -> client"
Set-Role 'client'
Start-And-Wait 'a hub made a client: after the start'
Say "net stop tuntap; config.json: the role client -> hub"
net stop tuntap | Out-Host
Set-Role 'hub'
Start-And-Wait 'made a hub again: after the start'
Say "the last lines of the log"
Show-Log 16
