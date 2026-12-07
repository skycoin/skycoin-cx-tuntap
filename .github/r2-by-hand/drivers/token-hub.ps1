[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the token of a process of the SSH session, and of one that WMI makes ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
@'
param([string]$Out, [int]$P1, [int]$P2)
$lines = @()
$lines += "whoami: $(whoami)"
$lines += "pid $pid, parent $((Get-CimInstance Win32_Process -Filter "ProcessId=$pid").ParentProcessId) $((Get-Process -Id (Get-CimInstance Win32_Process -Filter "ProcessId=$pid").ParentProcessId -ErrorAction SilentlyContinue).ProcessName), session $((Get-Process -Id $pid).SessionId)"
$lines += "console: $([Console]::Title) | SESSIONNAME=$env:SESSIONNAME | PROGRAMFILES=$env:ProgramFiles"
$lines += "powershell: $((Get-Process -Id $pid).Path)"
$lines += "--- whoami /all"
$lines += (cmd /c "whoami /all 2>&1")
$lines += "--- the logon session of this token"
$lines += "logon id (whoami says): $((cmd /c "whoami /all 2>&1") | Select-String 'LOGON ID' | ForEach-Object { ($_ -split '\s+')[-1] })"
$lines += "--- the job of the process: is it in one?"
$lines += (cmd /c "powershell -NoProfile -Command `"`$p = Get-Process -Id $pid; 'HandleCount ' + `$p.HandleCount`" 2>&1")
$lines += "--- the network compartments this process sees"
$lines += (cmd /c "netsh int ipv4 show compartments 2>&1")
$lines += "--- the addresses this process sees"
$lines += ([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { "$($_.Name): $(($_.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address }) -join ', ')" })
$lines += "--- a listener on 0.0.0.0:5299 and one bound to 10.10.0.1:5298, as a test of what reaches them"
$l1 = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $P2); $l1.Start()
$l2 = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse("10.10.0.1"), $P1); $l2.Start()
$lines += "RESULT: listeners made: $(@(Get-NetTCPConnection -State Listen -LocalPort $P1, $P2 | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ', ')"
$lines | Set-Content $Out -Encoding UTF8
$deadline = (Get-Date).AddSeconds(50)
while ((Get-Date) -lt $deadline) {
    foreach ($l in $l1, $l2) {
        if ($l.Pending()) { $c = $l.AcceptTcpClient(); "connected on $($c.LocalEndpoint): $($c.Client.RemoteEndPoint) at $(Get-Date -Format 'HH:mm:ss.fff')" | Add-Content $Out -Encoding UTF8; $c.Close() }
    }
    Start-Sleep -Milliseconds 300
}
"the time of the listeners is over at $(Get-Date -Format 'HH:mm:ss.fff')" | Add-Content $Out -Encoding UTF8
$l1.Stop(); $l2.Stop()
'@ | Set-Content C:\ProgramData\r2\token-probe.ps1 -Encoding ASCII
Remove-Item C:\ProgramData\r2\token-*.txt -ErrorAction SilentlyContinue
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\token-probe.ps1 -Out C:\ProgramData\r2\token-wmi.txt -P1 5298 -P2 5299'; CurrentDirectory = 'C:\ProgramData\r2' }
"WMI made the probe: return value $($r.ReturnValue), pid $($r.ProcessId)"
$p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\token-probe.ps1 -Out C:\ProgramData\r2\token-ssh.txt -P1 5296 -P2 5297" -WindowStyle Hidden -PassThru
"the SSH session made the probe: pid $($p.Id)"
Start-Sleep -Seconds 6
"RESULT: listeners: $(@(Get-NetTCPConnection -State Listen -LocalPort 5296, 5297, 5298, 5299 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" }) -join ' | ')"
