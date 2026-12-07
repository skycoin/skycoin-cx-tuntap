[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== pktmon on $env:COMPUTERNAME"
cmd /c "pktmon help start 2>&1"
"--- filter"
cmd /c "pktmon filter add help 2>&1"
"--- format or etl2txt"
cmd /c "pktmon format help 2>&1"
