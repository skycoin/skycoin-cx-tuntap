[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== pktmon start help on $env:COMPUTERNAME"
cmd /c "pktmon start help 2>&1"
"--- etl2txt help"
cmd /c "pktmon etl2txt help 2>&1"
"--- status"
cmd /c "pktmon status 2>&1"
