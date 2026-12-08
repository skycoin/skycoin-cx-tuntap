# 10-place.ps1: the original program is moved aside, the two files of the state that the run changes are copied, and the new program is placed.
. C:\ProgramData\tm\lib.ps1
$b = 'C:\ProgramData\tm\backup'
$program = 'C:\Program Files\tuntap'
New-Item -ItemType Directory -Force $b | Out-Null
Say "the original program"
if (Test-Path "$b\program") { Write-Host "RESULT: a backup of the program is there already; nothing is moved" }
else {
    Move-Item $program "$b\program"
    Write-Host "RESULT: the original program is moved to $b\program"
}
Get-ChildItem "$b\program" | ForEach-Object { Write-Host ("  original: {0,-20} {1,10}  {2:yyyy-MM-dd HH:mm}  sha256 {3}" -f $_.Name, $_.Length, $_.LastWriteTime, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,12)) }
Say "the state folder: config.json and the log are copied; the private key is not read, and stays"
Copy-Item 'C:\ProgramData\tuntap\config.json', 'C:\ProgramData\tuntap\tuntap.log' $b -Force
Get-ChildItem $b -File | ForEach-Object { Write-Host ("  copy: {0,-20} {1,10}  sha256 {2}" -f $_.Name, $_.Length, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,12)) }
Say "the new program"
New-Item -ItemType Directory -Force $program | Out-Null
Copy-Item 'C:\ProgramData\tm\new\*' "$program\" -Force
Get-ChildItem $program | ForEach-Object { Write-Host ("  new: {0,-20} {1,10}  sha256 {2}" -f $_.Name, $_.Length, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,12)) }
Write-Host "RESULT: the new program says: $((& "$program\tuntap-server.exe" version) -join ' ')"
