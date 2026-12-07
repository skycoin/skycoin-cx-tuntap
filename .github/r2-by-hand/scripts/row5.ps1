# Row 5 of the "done when" list: a search of logs, API replies and CLI output
# finds no private key. The key is read on the machine and stays there: only
# whether it was found is printed.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
function Say($what) { ""; "=== $what" }
$cli = "C:\Program Files\tuntap\tuntap-cli.exe"
$state = "$env:ProgramData\tuntap"

Say "the forms of the private key, which are not printed ($env:COMPUTERNAME, $(Get-Date -Format 'HH:mm:ss'))"
$raw = (Get-Content "$state\private.key" -Raw).Trim()
$bytes = @(for ($i = 0; $i -lt 64; $i += 2) { [Convert]::ToByte($raw.Substring($i, 2), 16) })
$b64 = [Convert]::ToBase64String([byte[]]$bytes)
$forms = [ordered]@{
    "hex in lower case" = $raw
    "hex in upper case" = $raw.ToUpper()
    "base64" = $b64
    "base64 without padding" = $b64.TrimEnd("=")
}
"RESULT: $($forms.Count) forms are looked for; the key has $($raw.Length) characters of hex"
$found = @()
$unread = @()

# Read-Shared reads a file that the server has open: it must say that others
# may write while it reads, or Windows refuses the file. When a file cannot be
# read, that is said, and the search is not passed for it.
function Read-Shared($path) {
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $reader = New-Object IO.StreamReader($stream)
    try { return $reader.ReadToEnd() } finally { $reader.Close(); $stream.Close() }
}
function Search($what, $text) {
    if ($null -eq $text) { $script:unread += $what; return $false }
    foreach ($name in $forms.Keys) { if ($text.Contains($forms[$name])) { $script:found += "$what ($name)"; return $true } }
    return $false
}

Say "what the CLI prints: every command that says something"
$out = New-Object System.Text.StringBuilder
foreach ($args in @(@("status"), @("status", "-json"), @("key"), @("key", "-base64"), @("peer", "list"), @("peer", "list", "-json"))) {
    [void]$out.AppendLine("--- tuntap-cli $($args -join ' ')")
    $o = & $cli @args 2>&1
    [void]$out.AppendLine(($o | ForEach-Object { "$_" }) -join "`n")
}
$text = $out.ToString()
"RESULT: the CLI printed $($text.Split("`n").Count) lines over 6 commands"
foreach ($name in $forms.Keys) { if ($text.Contains($forms[$name])) { $found += "the output of the CLI ($name)" } }

Say "the logs of the server in the state folder"
$logs = @(Get-ChildItem $state -Filter "tuntap.log*" -File)
$searched = 0
foreach ($log in $logs) {
    $text = $null
    try { $text = Read-Shared $log.FullName } catch { "  COULD NOT READ $($log.Name): $($_.Exception.Message)" }
    if ($null -ne $text) { "  $($log.Name): $($text.Split("`n").Count) lines, $($log.Length) bytes"; $searched++ }
    [void](Search $log.Name $text)
}
Say "every file of the state folder but the key itself"
foreach ($f in Get-ChildItem $state -File | Where-Object { $_.Name -ne "private.key" -and $_.Name -notlike "tuntap.log*" }) {
    $text = $null
    try { $text = Read-Shared $f.FullName } catch { "  COULD NOT READ $($f.Name): $($_.Exception.Message)" }
    if ($null -ne $text) { "  $($f.Name): $($f.Length) bytes"; $searched++ }
    [void](Search $f.Name $text)
}
Say "the events of tuntap in the event log of Windows"
# The events of the sources that write about tuntap, of the last 8 hours: the
# source of the program itself, and those of Windows that name a service or a
# program that failed. Reading the text of every event of the log took a
# quarter of an hour on one machine and was stopped.
$since = (Get-Date).AddHours(-8)
$events = @(Get-WinEvent -FilterHashtable @{ LogName = @("Application", "System"); ProviderName = @("tuntap", "Service Control Manager", "Application Error", "Windows Error Reporting"); StartTime = $since } -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -eq "tuntap" -or ($_.Message -and $_.Message -like "*tuntap*") })
"RESULT: $($events.Count) events of the last 8 hours name tuntap, by source: $((($events | Group-Object ProviderName | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join ', '))"
"providers whose name has tuntap: $((Get-WinEvent -ListProvider *tuntap* -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) -join ', ')"
$eventText = ($events | ForEach-Object { "$($_.ProviderName): $($_.Message)" }) -join "`n"
[void](Search "an event in the event log" $eventText)
Say "who may reach the key"
icacls.exe "$state\private.key"
Say "the verdict"
if ($found.Count -gt 0) { "RESULT: THE PRIVATE KEY IS IN: $($found -join '; ')" }
elseif ($unread.Count -gt 0) { "RESULT: THE SEARCH IS NOT COMPLETE. Could not read: $($unread -join '; ')" }
else { "RESULT: the private key, in $($forms.Count) forms, is in none of: the output of 6 commands of the CLI (the answers of the API), $searched files of the state folder among them $($logs.Count) logs of the server, and $($events.Count) events" }
