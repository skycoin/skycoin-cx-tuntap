# parse-one.ps1 : says whether the PowerShell that runs it can parse the
# script -Path names. Exits with 1 when it cannot, and says where.
# Run it with Windows PowerShell 5.1 and with the PowerShell 7 that a
# script will run under.
param([Parameter(Mandatory = $true)][string]$Path)
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
$version = $PSVersionTable.PSVersion
if ($errors.Count -gt 0) {
    $errors | ForEach-Object { "{0} does NOT parse under {1}, line {2}: {3}" -f (Split-Path -Leaf $Path), $version, $_.Extent.StartLineNumber, $_.Message }
    exit 1
}
"{0} parses under {1}" -f (Split-Path -Leaf $Path), $version
