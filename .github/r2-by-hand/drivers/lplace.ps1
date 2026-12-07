[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Stop"
function Say($what) { ""; "=== $what" }
Say "the files that came have the hash of the build on the Mac ($(Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))"
$stage = "C:\ProgramData\r2\stage"
$want = [ordered]@{
    'tuntap-server.exe' = 'e8fc48958f60518282ee2568e946f99d42a930c79d2990dd19233693f400489f'
    'tuntap-cli.exe' = '2ae90a26ab51ec48833e9e229c5f06170764731a4b2342f29a7df853222b2f4e'
    'tuntap-gui.exe' = 'a1a8c8beb538034b00050ceea2b48a3d3d3438fc564c6c66e5fb1fc138ca5f41'
    'wintun.dll' = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
    'LICENSE.txt' = '183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2'
    'iperf-3.22.1-win64.zip' = 'e6e4121d5bff91d13a07dc84c7cadf222cca93a5adcec3df21a03ca384604962'
}
foreach ($f in $want.Keys) {
    $h = (Get-FileHash (Join-Path $stage $f) -Algorithm SHA256).Hash.ToLower()
    if ($h -ne $want[$f]) { throw "$f has $h on this machine, not what the Mac has" }
    "RESULT: $f has the hash of the build on the Mac"
}

Say "sshd starts by itself after a restart"
Set-Service sshd -StartupType Automatic
"RESULT: sshd is $((Get-Service sshd).Status), start type $((Get-CimInstance Win32_Service -Filter ""Name='sshd'"").StartMode)"

Say "the program goes where install takes it from"
$dest = "C:\Program Files\tuntap"
if (Test-Path $dest) { throw "$dest is there already" }
New-Item -ItemType Directory -Path $dest | Out-Null
Get-ChildItem $stage -File | Where-Object { $_.Name -notlike 'iperf-*' } | Copy-Item -Destination $dest -Force
Get-ChildItem $dest | ForEach-Object { "  $($_.Name), $($_.Length) bytes, $((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower().Substring(0, 16))..." }

Say "iperf3"
$iperf = "C:\ProgramData\r2\iperf3"
Expand-Archive (Join-Path $stage 'iperf-3.22.1-win64.zip') -DestinationPath $iperf -Force
Get-ChildItem $iperf | ForEach-Object { "  $($_.Name), $($_.Length) bytes, $((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())" }
$out = cmd /c "`"$iperf\iperf3.exe`" --version 2>&1"
"RESULT: $($out -join ' | ')"
Say "nothing of tuntap is installed yet"
"service: $(@(Get-Service tuntap -ErrorAction SilentlyContinue).Count), state folder: $(Test-Path "$env:ProgramData\tuntap"), Wintun adapters: $(@(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -like '*Wintun*' }).Count)"
