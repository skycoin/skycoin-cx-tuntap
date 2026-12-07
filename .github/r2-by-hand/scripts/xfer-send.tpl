[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== this machine sends a file to @PEER@:5201 ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
"rules of a moment on this machine: $(@(Get-NetFirewallRule -DisplayName 'r2: *' -ErrorAction SilentlyContinue).Count)"
$file = "C:\ProgramData\r2\to-send-$env:COMPUTERNAME.bin"
if (-not (Test-Path $file)) {
    $b = New-Object byte[] (20MB)
    (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($b)
    [IO.File]::WriteAllBytes($file, $b)
}
"the file: $((Get-Item $file).Length) bytes, sha256 $((Get-FileHash $file -Algorithm SHA256).Hash.ToLower())"
$watch = [Diagnostics.Stopwatch]::StartNew()
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\xfer.ps1 -Address @PEER@ -File $file
"RESULT: the sender gave exit code $LASTEXITCODE after $([math]::Round($watch.Elapsed.TotalSeconds, 1)) seconds"
