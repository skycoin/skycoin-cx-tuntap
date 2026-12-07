# Says whether PowerShell can read the two scripts of the finer search, without running them.
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
foreach ($f in 'C:\ProgramData\r2\scripts\ludpfine-vm-to-hub-tunnel.ps1', 'C:\ProgramData\r2\scripts\ludpfine-vm-to-hub-outside.ps1') {
    $tokens = $null; $err = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tokens, [ref]$err)
    "RESULT: $(Split-Path $f -Leaf): $($err.Count) errors of parsing"
    $err | ForEach-Object { "  $($_.Message) at line $($_.Extent.StartLineNumber)" }
}
