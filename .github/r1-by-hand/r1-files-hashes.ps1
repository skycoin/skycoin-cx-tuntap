# r1-files-hashes.ps1 : what was installed in Program Files, after the
# step "files" of the acceptance script. It says that the files there are
# the ones that were built (hash against hash), and who may change them
# and the state folder (playbook, S1: "service and files").
$ErrorActionPreference = 'Stop'
# The repository is two folders above this script (.github\r1-by-hand).
$Repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$built = Join-Path $Repo 'out\windows_amd64'
$program = 'C:\Program Files\tuntap'
function Hash([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

'--- C:\Program Files\tuntap, against out\windows_amd64'
$builtFiles = @(Get-ChildItem -LiteralPath $built -File | Sort-Object Name)
$installed = @(Get-ChildItem -LiteralPath $program -File | Sort-Object Name)
"different names: $(@(Compare-Object ($builtFiles.Name) ($installed.Name)).Count)"
foreach ($file in $installed) {
    $other = Join-Path $built $file.Name
    $same = (Test-Path -LiteralPath $other) -and ((Hash $file.FullName) -eq (Hash $other))
    '{0,-18} {1,10} bytes   SHA-256 {2}   the same as the built one: {3}' -f $file.Name, $file.Length, (Hash $file.FullName), $same
}
'--- who may change the program folder'
& icacls.exe $program
& icacls.exe (Join-Path $program 'tuntap-server.exe')
& icacls.exe (Join-Path $program 'wintun.dll')
