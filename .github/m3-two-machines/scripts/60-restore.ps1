# 60-restore.ps1: the machine as it was. The original program comes back; config.json and the log of before come back. The private key was not touched.
. C:\ProgramData\tm\lib.ps1
$b = 'C:\ProgramData\tm\backup'
Say "the new program goes, and the original comes back"
Remove-Item 'C:\Program Files\tuntap' -Recurse -Force
Move-Item "$b\program" 'C:\Program Files\tuntap'
Get-ChildItem 'C:\Program Files\tuntap' | ForEach-Object { Write-Host ("  program: {0,-20} {1,10}  {2:yyyy-MM-dd HH:mm}  sha256 {3}" -f $_.Name, $_.Length, $_.LastWriteTime, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,12)) }
Say "config.json and the log of before come back"
Copy-Item "$b\config.json", "$b\tuntap.log" 'C:\ProgramData\tuntap\' -Force
Get-ChildItem 'C:\ProgramData\tuntap' | Where-Object { $_.Name -ne 'private.key' } | ForEach-Object { Write-Host ("  state: {0,-20} {1,10}  {2:yyyy-MM-dd HH:mm}  sha256 {3}" -f $_.Name, $_.Length, $_.LastWriteTime, (Get-FileHash $_.FullName -Algorithm SHA256).Hash.Substring(0,12)) }
$k = Get-Item 'C:\ProgramData\tuntap\private.key'
Write-Host ("  private.key: {0} bytes, written {1:yyyy-MM-dd HH:mm} (its contents are not read)" -f $k.Length, $k.LastWriteTime)
