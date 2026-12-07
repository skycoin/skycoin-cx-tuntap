# Writes, every 2 seconds, the processor time of tuntap-server and of iperf3 on this machine, and how busy the processor is.
# It is started by WMI (lcpuwatch-start.ps1). It ends when C:\ProgramData\r2\cpu-stop is there, or after 20 minutes.
$out = 'C:\ProgramData\r2\cpu-watch.out'
$stop = 'C:\ProgramData\r2\cpu-stop'
Remove-Item $stop -ErrorAction SilentlyContinue
$watch = [Diagnostics.Stopwatch]::StartNew()
while ($watch.Elapsed.TotalSeconds -lt 1200 -and -not (Test-Path $stop)) {
    $t = '-'; $i = '-'; $all = '-'
    foreach ($p in @(Get-Process -Name tuntap-server -ErrorAction SilentlyContinue)) { try { $t = [math]::Round($p.TotalProcessorTime.TotalSeconds, 3) } catch { $t = '?' } }
    foreach ($p in @(Get-Process -Name iperf3 -ErrorAction SilentlyContinue)) { try { $i = [math]::Round($p.TotalProcessorTime.TotalSeconds, 3) } catch { $i = '?' } }
    try { $all = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'").PercentProcessorTime } catch { $all = '?' }
    Add-Content -Path $out -Value "$(Get-Date -Format 'HH:mm:ss.fff') $t $i $all"
    Start-Sleep -Seconds 2
}
