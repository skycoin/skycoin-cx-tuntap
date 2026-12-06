# post-analyze.ps1 : reads what the watch wrote after the reboot and shows
# it in a short form. Read-only. PowerShell 7.
#   post-analyze.ps1 [-Folder <folder with the files of the watch>]
# Without -Folder: R1_EVIDENCE in the environment (r1-step.ps1 sets it),
# or C:\r1-evidence, and under it post-reboot.
param([string]$Folder = $(if ($env:R1_EVIDENCE) { Join-Path $env:R1_EVIDENCE 'post-reboot' } else { 'C:\r1-evidence\post-reboot' }))
$ErrorActionPreference = 'Continue'
$lines = @(Get-Content -LiteralPath (Join-Path $Folder 'security-process.txt') | Where-Object { $_ -match '^\d\d:\d\d:\d\d' })
function Short([string]$Path) {
    $p = $Path -replace ('(?i)' + [regex]::Escape((Join-Path $env:LOCALAPPDATA 'Programs\ZCode\'))), 'ZCode\'
    $p = $p -replace ('(?i)' + [regex]::Escape((Join-Path $env:ProgramFiles 'Git\'))), 'Git\'
    $p = $p -replace ('(?i)' + [regex]::Escape((Join-Path $env:SystemRoot 'System32\'))), ''
    $p = $p -replace '(?i)C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\[^\\]+\\', 'Defender\'
    $p = $p -replace ('(?i)' + [regex]::Escape($env:USERPROFILE)), '%USERPROFILE%'
    return $p
}
$started = foreach ($l in $lines) {
    if ($l -match '^(\S+)  STARTED  pid (\d+)  as (\S+)  parent (\d+) (?:\(([^)]*)\)  )?(.*)$') {
        # A path can have spaces; two spaces in a row separate the fields.
        $parts = $Matches[6] -split '  ', 2
        [pscustomobject]@{ Time = $Matches[1]; Kind = 'started'; Pid = [int]$Matches[2]; As = $Matches[3]; Parent = [int]$Matches[4]; ParentPath = $Matches[5]; Image = $parts[0]; Command = $(if ($parts.Count -gt 1) { $parts[1] } else { '' }) }
    }
}
$ended = foreach ($l in $lines) {
    if ($l -match '^(\S+)  ENDED    pid (\d+)  as (\S+)  (?:parent (\d+) \(([^)]*)\)  )?(.*)$') {
        $parts = $Matches[6] -split '  ', 2
        [pscustomobject]@{ Time = $Matches[1]; Kind = 'ended'; Pid = [int]$Matches[2]; As = $Matches[3]; Image = $parts[0]; Command = $(if ($parts.Count -gt 1) { $parts[1] } else { '' }) }
    }
}
$byPid = @{}
foreach ($s in $started) { $byPid[[int]$s.Pid] = $s }

'=== {0} starts, {1} ends' -f @($started).Count, @($ended).Count
"=== the account that runs this: $env:USERDOMAIN\$env:USERNAME"
''
'=== what started as that account, in order (time, pid, program, command line)'
foreach ($s in $started) {
    if ($s.As -ine "$env:USERDOMAIN\$env:USERNAME") { continue }
    $who = ''
    if ($byPid.ContainsKey($s.Parent)) { $who = Short $byPid[$s.Parent].Image } else { $who = '?' }
    '{0} pid {1,-6} by {2,-28} {3}  {4}' -f $s.Time, $s.Pid, $who, (Short $s.Image), ($s.Command.Substring(0, [Math]::Min(150, $s.Command.Length)))
}
''
'=== starts grouped by the program that started them'
$started | Group-Object { if ($byPid.ContainsKey($_.Parent)) { Short $byPid[$_.Parent].Image } else { '(no start in the log: ' + $_.Parent + ')' } } |
    Sort-Object Count -Descending | Select-Object -First 25 |
    ForEach-Object { '{0,5}  {1}' -f $_.Count, $_.Name }
''
'=== the starts and the ends of what is of tuntap and of the watch (the server of tuntap; everything whose command line names tuntap, r1-watch, the task \GPU or its script)'
foreach ($s in $started) {
    if ($s.Image -notlike '*tuntap-server.exe' -and $s.Command -notmatch 'tuntap|r1-watch|GPU|driver-installation' -and $s.ParentPath -notmatch 'tuntap') { continue }
    $e = @($ended | Where-Object { $_.Pid -eq $s.Pid })
    '{0} pid {1,-6} as {2}  {3}' -f $s.Time, $s.Pid, $s.As, ((Short $s.Image) + '  ' + $s.Command.Substring(0, [Math]::Min(110, $s.Command.Length)))
    '              {0}' -f $(if ($e.Count) { 'ended ' + $e[0].Time + ' (' + $e[0].Command + ')' } else { 'no end in the log' })
}
''
'=== every start whose command line names tuntap, sc, net stop, Remove-Service, pnputil with /remove or /delete, or reg delete'
foreach ($s in $started) {
    $c = $s.Command
    if ($c -match 'tuntap' -or $c -match '\bsc(\.exe)?[" ]+(\w+\s+)*(stop|delete|config)' -or $c -match 'net(\.exe)?[" ]+stop' -or $c -match 'Remove-Service|DeleteService' -or $c -match 'pnputil.*(/remove|/delete|/uninstall)' -or $c -match 'reg(\.exe)?[" ]+delete') {
        '{0} pid {1,-6} as {2}  {3}' -f $s.Time, $s.Pid, $s.As, $c
    }
}
'=== end'
