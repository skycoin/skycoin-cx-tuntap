[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:R2_SIZE_MB = "200"
$ErrorActionPreference = "Continue"
"=== this machine sends a file to 10.10.0.2:5201 ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
$size = [int]$env:R2_SIZE_MB
if ($size -le 0) { $size = 20 }
$file = "C:\ProgramData\r2\to-send-$env:COMPUTERNAME-$size.bin"
if (-not (Test-Path $file)) {
    $b = New-Object byte[] ($size * 1MB)
    (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b)
    [IO.File]::WriteAllBytes($file, $b)
}
"the file: $((Get-Item $file).Length) bytes, sha256 $((Get-FileHash $file -Algorithm SHA256).Hash.ToLower())"
$watch = [Diagnostics.Stopwatch]::StartNew()
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\xfer.ps1 -Address 10.10.0.2 -File $file
"RESULT: the sender gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
