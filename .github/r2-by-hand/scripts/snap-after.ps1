param([string]$Label = "now")
& powershell -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\r2\scripts\stats-now.ps1 -Label $Label
