[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the compartment of a process of the SSH session and of one that WMI makes ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
@'
param([string]$Out, [int]$Mine, [int]$Other, [string]$OtherOut, [int]$Seconds = 45)
$lines = @()
$lines += "as $(whoami), pid $pid, parent $((Get-Process -Id (Get-CimInstance Win32_Process -Filter "ProcessId=$pid").ParentProcessId -ErrorAction SilentlyContinue).Id).ProcessName"
try {
    Add-Type -Namespace R2Net -Name Comp -MemberDefinition '[DllImport("netio.dll")] public static extern uint GetCurrentThreadCompartmentId();' -ErrorAction Stop
    $lines += "RESULT: the compartment of this thread, by netio.dll: $([R2Net.Comp]::GetCurrentThreadCompartmentId())"
} catch { $lines += "the function of netio.dll cannot be called: $($_.Exception.InnerException.Message)" }
try {
    Add-Type -Namespace R2Net2 -Name Comp -MemberDefinition '[DllImport("iphlpapi.dll")] public static extern uint GetCurrentThreadCompartmentId();' -ErrorAction Stop
    $lines += "RESULT: the compartment of this thread, by iphlpapi.dll: $([R2Net2.Comp]::GetCurrentThreadCompartmentId())"
} catch { $lines += "the function of iphlpapi.dll cannot be called: $($_.Exception.InnerException.Message)" }
$lines += "--- the interfaces this process sees by netsh"
$lines += (cmd /c "netsh int ipv4 show interfaces 2>&1" | Where-Object { $_ -match '\S' } | Select-Object -First 8)
$l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Parse("10.10.0.1"), $Mine)
try { $l.Start(); $lines += "RESULT: the listener on 10.10.0.1:$Mine is made" } catch { $lines += "RESULT: the listener on 10.10.0.1:$Mine was not made: $($_.Exception.InnerException.Message)" }
$lines | Set-Content $Out -Encoding UTF8
$deadline = (Get-Date).AddSeconds($Seconds)
$tried = $false
while ((Get-Date) -lt $deadline) {
    if (-not $tried -and (Test-Path $OtherOut)) {
        Start-Sleep -Seconds 3
        $t = New-Object Net.Sockets.TcpClient
        try { $iar = $t.BeginConnect("10.10.0.1", $Other, $null, $null); [void]$iar.AsyncWaitHandle.WaitOne(5000); $t.EndConnect($iar) } catch { }
        "RESULT: from here, a connection to 10.10.0.1:$Other (the listener of the other probe): $(if ($t.Connected) { 'CONNECTED' } else { 'no connection' })" | Add-Content $Out -Encoding UTF8
        $t.Close()
        $tried = $true
    }
    if ($l.Pending()) { $c = $l.AcceptTcpClient(); "connected on ${Mine}: $($c.Client.RemoteEndPoint) at $(Get-Date -Format 'HH:mm:ss.fff')" | Add-Content $Out -Encoding UTF8; $c.Close() }
    Start-Sleep -Milliseconds 300
}
try { $l.Stop() } catch { }
'@ | Set-Content C:\ProgramData\r2\compartment-probe.ps1 -Encoding UTF8
Remove-Item C:\ProgramData\r2\comp-*.txt -ErrorAction SilentlyContinue
$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\compartment-probe.ps1 -Out C:\ProgramData\r2\comp-wmi.txt -Mine 5298 -Other 5296 -OtherOut C:\ProgramData\r2\comp-ssh.txt'; CurrentDirectory = 'C:\ProgramData\r2' }
"WMI made the probe: return value $($r.ReturnValue), pid $($r.ProcessId)"
$p = Start-Process powershell -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\compartment-probe.ps1 -Out C:\ProgramData\r2\comp-ssh.txt -Mine 5296 -Other 5298 -OtherOut C:\ProgramData\r2\comp-wmi.txt" -WindowStyle Hidden -PassThru
"the SSH session made the probe: pid $($p.Id)"
Start-Sleep -Seconds 10
"RESULT: listeners: $(@(Get-NetTCPConnection -State Listen -LocalPort 5296, 5298 -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort) pid $($_.OwningProcess)" }) -join ' | ')"
