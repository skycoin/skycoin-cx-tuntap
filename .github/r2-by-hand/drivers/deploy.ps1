[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
Say "the fixed build goes on $env:COMPUTERNAME: the service stops, the files change, the service starts ($(Get-Date -Format 'HH:mm:ss'))"
net stop tuntap
"RESULT: net stop gave exit code $LASTEXITCODE"
"adapter while the service is stopped: $(@(Get-NetAdapter -Name tuntap -ErrorAction SilentlyContinue).Count)"
$want = [ordered]@{
    'tuntap-server.exe' = 'e8fc48958f60518282ee2568e946f99d42a930c79d2990dd19233693f400489f'
    'tuntap-cli.exe' = '2ae90a26ab51ec48833e9e229c5f06170764731a4b2342f29a7df853222b2f4e'
    'tuntap-gui.exe' = 'a1a8c8beb538034b00050ceea2b48a3d3d3438fc564c6c66e5fb1fc138ca5f41'
}
foreach ($f in $want.Keys) {
    $h = (Get-FileHash "C:\ProgramData\r2\stage\$f" -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $want[$f]) { throw "$f has $h in the staging folder" }
}
Copy-Item "C:\ProgramData\r2\stage\tuntap-*.exe" "C:\Program Files\tuntap\" -Force
Get-ChildItem "C:\Program Files\tuntap\tuntap-*.exe" | ForEach-Object { "  $($_.Name): $((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())" }
$watch = [Diagnostics.Stopwatch]::StartNew()
net start tuntap
"RESULT: net start gave exit code $LASTEXITCODE"
$deadline = (Get-Date).AddSeconds(150)
$status = ""
while ((Get-Date) -lt $deadline) {
    $status = (& $cli status) -join "`n"
    if ($LASTEXITCODE -eq 0 -and $status -match "(?m)^State:\s+up") { break }
    Start-Sleep -Seconds 2
}
"RESULT: the adapter is up $([int][math]::Floor($watch.Elapsed.TotalSeconds)) seconds after net start: $($status -match '(?m)^State:\s+up')"
$status
Say "the log of the server, the last 12 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 12
