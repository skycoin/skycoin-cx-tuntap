# r1-build-hashes.ps1 : what was built, from which commit, and with which
# build settings. The record of R1 asks for the hashes of the program
# files that ran, and for the revision they were built from.
$ErrorActionPreference = 'Stop'
# The repository is two folders above this script (.github\r1-by-hand).
$Repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $Repo
'--- the repository'
"HEAD:   $((& git rev-parse HEAD))"
"branch: $((& git rev-parse --abbrev-ref HEAD))"
$state = @(& git status --porcelain)
"clean:  $($state.Count -eq 0)"
"Go:     $((& go version))"
"build environment: GOFLAGS=$env:GOFLAGS GOPROXY=$env:GOPROXY GOTOOLCHAIN=$env:GOTOOLCHAIN CGO_ENABLED=$env:CGO_ENABLED GOWORK=$env:GOWORK"
"GOMODCACHE holds: $(@(Get-ChildItem (Join-Path (& go env GOMODCACHE) 'cache\download') -Recurse -File -ErrorAction SilentlyContinue).Count) files of modules in all"

function Show-Hashes([string]$Folder) {
    Get-ChildItem -LiteralPath $Folder -File | Sort-Object Name | ForEach-Object {
        '{0,-18} {1,10} bytes   SHA-256 {2}' -f $_.Name, $_.Length, (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
'--- third_party (what tools/build checks against MANIFEST.txt)'
Show-Hashes (Join-Path $Repo 'third_party\wintun\0.14.1\amd64')
Show-Hashes (Join-Path $Repo 'third_party\wintun\0.14.1')
'--- out\windows_amd64 (what was built)'
Show-Hashes (Join-Path $Repo 'out\windows_amd64')
'--- go version -m'
foreach ($program in 'tuntap-server.exe', 'tuntap-cli.exe', 'tuntap-gui.exe') {
    "### $program"
    & go version -m (Join-Path $Repo 'out\windows_amd64' $program) |
        Where-Object { $_ -match '^\s*(build\s+(CGO_ENABLED|GOOS|GOARCH|-trimpath|vcs\.|GOFLAGS|-mod=|DefaultGODEBUG)|\S+\.exe:)' } |
        ForEach-Object { "    $($_.Trim())" }
}
