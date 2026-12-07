[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Stop"
# The path of the machine: the folder of temporary files that the installer of OpenSSH put in front goes out,
# and the place where OpenSSH is now comes in.
$machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$parts = @($machine -split ';' | Where-Object { $_ -and ($_ -notmatch 'OpenSSH-Win64') })
if ($parts -notcontains 'C:\Program Files\OpenSSH') { $parts = @('C:\Program Files\OpenSSH') + $parts }
[Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'Machine')
"Machine PATH is now: $([Environment]::GetEnvironmentVariable('Path', 'Machine'))"
# What the earlier attempts left in the folder of temporary files goes out.
foreach ($f in "$env:TEMP\OpenSSH-Win64.zip", "$env:TEMP\sshd-debug.err", "$env:TEMP\sshd-debug.out") {
    if (Test-Path $f) { Remove-Item $f -Force; "removed $f" }
}
"OpenSSH: $((& 'C:\Program Files\OpenSSH\ssh.exe' -V) 2>&1)"
"scp.exe there: $(Test-Path 'C:\Program Files\OpenSSH\scp.exe'), sftp-server.exe there: $(Test-Path 'C:\Program Files\OpenSSH\sftp-server.exe')"
"Subsystem line: $((Select-String -Path "$env:ProgramData\ssh\sshd_config" -Pattern '^\s*Subsystem').Line)"
"First lines of sshd_config: $((Get-Content "$env:ProgramData\ssh\sshd_config" -TotalCount 3) -join ' | ')"
