# 42-hub-to-client.ps1 (the hub): the role is changed by hand in config.json, hub -> client -> hub, with a start of the service after each.
# A client's peer needs an endpoint (the config check says so): the peer gets one for the time as a client.
. C:\ProgramData\tm\lib.ps1
$path = 'C:\ProgramData\tuntap\config.json'
function Read-Config { Get-Content $path -Raw | ConvertFrom-Json }
function Write-Config($cfg) { [IO.File]::WriteAllText($path, ($cfg | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false))) }
function Set-Client {
    $cfg = Read-Config
    $cfg.role = 'client'
    $cfg.peers[0].PSObject.Properties.Remove('endpoint')
    $cfg.peers[0] | Add-Member -NotePropertyName endpoint -NotePropertyValue '<address-of-a-network-at-home>:51820'
    Write-Config $cfg
}
function Set-Hub {
    $cfg = Read-Config
    $cfg.role = 'hub'
    $cfg.peers[0].PSObject.Properties.Remove('endpoint')
    Write-Config $cfg
}
function Start-And-Wait($what) {
    net start tuntap | Out-Host
    try { $s = Wait-Up 90 } catch { Write-Host "RESULT: the adapter did not come up: $_"; Show-Log 6; exit 1 }
    Write-Host $s
    Show-Rules $what
    Show-Adapter
}
Say "net stop tuntap; config.json: the role hub -> client, and the peer gets an endpoint"
net stop tuntap | Out-Host
Set-Client
Get-Content $path | ForEach-Object { Write-Host "  $_" }
Start-And-Wait 'a hub made a client: after the start'
Say "net stop tuntap; config.json: the role client -> hub, and the peer loses its endpoint"
net stop tuntap | Out-Host
Set-Hub
Start-And-Wait 'made a hub again: after the start'
Say "the last lines of the log"
Show-Log 14
