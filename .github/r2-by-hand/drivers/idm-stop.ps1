[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the driver of Internet Download Manager on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
cmd /c "sc.exe qc IDMWFP 2>&1"
cmd /c "sc.exe query IDMWFP 2>&1"
$f = Get-Item C:\Windows\system32\drivers\idmwfp.sys
"the file: $($f.VersionInfo.CompanyName) | $($f.VersionInfo.FileDescription) | $($f.VersionInfo.FileVersion) | $($f.VersionInfo.ProductName) | written $($f.LastWriteTime) | $($f.Length) bytes"
Get-AuthenticodeSignature C:\Windows\system32\drivers\idmwfp.sys | ForEach-Object { "the signature of the file: $($_.Status), $($_.SignerCertificate.Subject)" }
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'Internet Download|IDM' } | ForEach-Object { "program in the list of installed programs: $($_.DisplayName) $($_.DisplayVersion), by $($_.Publisher)" }
"--- the driver is stopped"
cmd /c "sc.exe stop IDMWFP 2>&1"
$deadline = (Get-Date).AddSeconds(30)
$q = ""
do { Start-Sleep -Seconds 2; $q = (cmd /c "sc.exe query IDMWFP 2>&1") -join "`n" } while ((Get-Date) -lt $deadline -and $q -notmatch "STOPPED")
"RESULT: the driver now: $((($q -split "`n") | Where-Object { $_ -match 'STATE' }) -join ' ')"
