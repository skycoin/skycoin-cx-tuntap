# r1-parse-all.ps1 : says whether every script of the acceptance parses:
# the acceptance script of the repository and the scripts next to this
# one, under the PowerShell 7 that runs them, and under Windows
# PowerShell 5.1 too (the watch after the reboot, get-tools.ps1 and
# r1-run.ps1 run under it). Exits with 1 when one does not, and says
# where. It writes the SHA-256 of every script, for the record of R1.
# Runs under PowerShell 7.
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$repo = (Resolve-Path -LiteralPath (Join-Path $here '..\..')).Path
$ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$one = Join-Path $here 'parse-one.ps1'
$scripts = @((Join-Path $repo '.github\windows-acceptance.ps1')) + @(Get-ChildItem -LiteralPath $here -Filter '*.ps1' -File | Sort-Object Name | ForEach-Object { $_.FullName })
# Not $bad: that is the name of a variable of the loop below, and names
# in PowerShell do not differ in scope the way one may think.
$script:notParsed = [Collections.Generic.List[string]]::new()

"the scripts, in $here, and the acceptance script of the repository; parsed under PowerShell $($PSVersionTable.PSVersion) and under Windows PowerShell 5.1"
foreach ($s in $scripts) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($s, [ref]$tokens, [ref]$errors)
    $hash = (Get-FileHash -LiteralPath $s -Algorithm SHA256).Hash.ToLowerInvariant()
    $name = $s.Substring($repo.Length + 1)
    $bad = $false
    if ($errors.Count -gt 0) {
        $bad = $true
        "does NOT parse under $($PSVersionTable.PSVersion): $name"
        $errors | ForEach-Object { "    line $($_.Extent.StartLineNumber): $($_.Message)" }
    }
    '{0,-44} SHA-256 {1}   {2}' -f $name, $hash, "$(& $ps51 -NoProfile -ExecutionPolicy Bypass -File $one -Path $s 2>&1)"
    if ($LASTEXITCODE -ne 0) { $bad = $true }
    if ($bad) { $script:notParsed.Add($name) }
}
if ($script:notParsed.Count -gt 0) { "NOT PASSED: these do not parse: $($script:notParsed -join ', ')"; exit 1 }
"every script parses ($($scripts.Count) files)"
exit 0
