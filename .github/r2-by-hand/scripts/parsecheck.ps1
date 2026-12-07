[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
"=== every script of R2 is parsed by PowerShell $($PSVersionTable.PSVersion) on $env:COMPUTERNAME"
$bad = 0
Get-ChildItem "C:\ProgramData\r2\scripts\*.ps1" | ForEach-Object {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { $bad++; "  $($_.Name): $($errors.Count) errors"; $errors | Select-Object -First 3 | ForEach-Object { "    line $($_.Extent.StartLineNumber): $($_.Message)" } }
    else { "  ok: $($_.Name)" }
}
"RESULT: scripts with errors: $bad"
