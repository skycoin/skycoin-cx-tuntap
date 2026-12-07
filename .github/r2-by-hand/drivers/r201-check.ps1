[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
function Head($path) { $b = [IO.File]::ReadAllBytes($path); ($b[0..2] | ForEach-Object { $_.ToString('x2') }) -join ' ' }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$config = "$env:ProgramData\tuntap\config.json"

Say "R2-01 on the fixed build: the same edit as before, with Windows PowerShell $($PSVersionTable.PSVersion) ($(Get-Date -Format 'HH:mm:ss'))"
$cfg = Get-Content $config -Raw | ConvertFrom-Json
$cfg | ConvertTo-Json -Depth 5 | Set-Content $config -Encoding utf8
"first bytes of config.json after the edit: $(Head $config)   (ef bb bf is the byte order mark of UTF-8)"
Say "down"
& $cli down
"RESULT: down gave exit code $LASTEXITCODE"
Say "up"
& $cli up
"RESULT: up gave exit code $LASTEXITCODE"
Start-Sleep -Seconds 3
"RESULT: first bytes of config.json now that the server wrote it: $(Head $config)"
(& $cli status) | Select-String -Pattern '^State|^Role|^Address|^Error' | ForEach-Object { $_.Line }

Say "a config.json in UTF-16, as a redirection of Windows PowerShell 5.1 writes it"
$text = [IO.File]::ReadAllText($config)
[IO.File]::WriteAllText($config, $text, [Text.Encoding]::Unicode)
"first bytes: $(Head $config)   (ff fe is the mark of UTF-16)"
& $cli up
"RESULT: up on a file in UTF-16 gave exit code $LASTEXITCODE"
(& $cli status) | Select-String -Pattern '^State|^Error' | ForEach-Object { $_.Line }
Say "the file as UTF-8 again, and up"
[IO.File]::WriteAllText($config, $text, (New-Object Text.UTF8Encoding($false)))
& $cli up
"RESULT: up gave exit code $LASTEXITCODE"
(& $cli status) | Select-String -Pattern '^State|^Role|^Address|^Error' | ForEach-Object { $_.Line }
Say "the log of the server, the last 14 lines"
Get-Content "$env:ProgramData\tuntap\tuntap.log" -Tail 14
