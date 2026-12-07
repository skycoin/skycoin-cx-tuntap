[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the filters of the Windows Filtering Platform on $env:COMPUTERNAME, the second look ($(Get-Date -Format 'HH:mm:ss'))"
$path = "C:\ProgramData\r2\wfpstate.xml"
Remove-Item $path -ErrorAction SilentlyContinue
cmd /c "netsh wfp show state file=$path 2>&1" | Out-Null
# The file has two elements at the top, so it gets one root around it.
$body = [IO.File]::ReadAllText($path)
$body = [regex]::Replace($body, '<\?xml[^>]*\?>', '')
[xml]$x = "<root>$body</root>"
$x = $x.root
if (-not $x.wfpstate) { $x = @{ layers = $x.layers; sublayers = $x.sublayers; callouts = $x.callouts; providers = $x.providers } }
else { $x = $x.wfpstate }
"top element: $($x.DocumentElement.Name); its children: $(($x.wfpstate.ChildNodes | ForEach-Object { "$($_.Name)[$($_.ChildNodes.Count)]" }) -join ', ')"
$layerName = @{}
$subName = @{}
foreach ($l in $x.wfpstate.layers.ChildNodes) { $layerName[$l.layerKey] = $l.displayData.name }
foreach ($s in $x.wfpstate.sublayers.ChildNodes) { $subName[$s.subLayerKey] = $s.displayData.name }
$calloutName = @{}
foreach ($c in $x.wfpstate.callouts.ChildNodes) { $calloutName[$c.calloutKey] = $c.displayData.name }
"RESULT: $($layerName.Count) layers, $($subName.Count) sublayers, $($calloutName.Count) callouts"
$provName = @{}
foreach ($p in $x.wfpstate.providers.ChildNodes) { $provName[$p.providerKey] = $p.displayData.name }
$idm = ($provName.GetEnumerator() | Where-Object { $_.Value -match 'Internet Download' } | Select-Object -First 1).Key
"--- the filters of the Internet Download Manager provider"
foreach ($l in $x.wfpstate.layers.ChildNodes) {
    foreach ($f in $l.filters.ChildNodes) {
        if ($f.InnerText -notmatch [regex]::Escape($idm)) { continue }
        $co = if ($f.action.calloutKey) { $calloutName["$($f.action.calloutKey)"] } else { "" }
        $conds = @($f.filterCondition.ChildNodes | ForEach-Object { "$($_.fieldKey) $($_.matchType) $((($_.conditionValue).InnerText -replace '\s+', ' ').Trim())" })
        "  layer '$($layerName[$l.layerKey])' | sublayer '$($subName["$($f.subLayerKey)"])' | name '$($f.displayData.name)' | action $($f.action.type) $(if ($co) { "callout '$co'" }) | weight $($f.weight) | flags $($f.flags)"
        $conds | ForEach-Object { "      condition $_" }
    }
}
"--- the layers with their counts of filters, and the sublayers (weights) of the receive/accept layers"
foreach ($l in $x.wfpstate.layers.ChildNodes) {
    if ($l.displayData.name -match 'ALE_AUTH_RECV_ACCEPT_V4|INBOUND_TRANSPORT_V4') {
        "  layer '$($l.displayData.name)': $($l.numFilters) filters"
        $l.filters.ChildNodes | Group-Object { "$($subName["$($_.subLayerKey)"]) | action $($_.action.type) | $((@($_.providers.ChildNodes | ForEach-Object { $provName["$($_.providerKey)"] })) -join ','))" } | Sort-Object Name | ForEach-Object { "      $($_.Count) x $($_.Name)" }
    }
}
$x.wfpstate.sublayers.ChildNodes | ForEach-Object { "  sublayer '$($_.displayData.name)' weight $($_.weight) flags $($_.flags) provider $((@($_.providers.ChildNodes | ForEach-Object { $provName["$($_.providerKey)"] })) -join ','))" }
Remove-Item $path -ErrorAction SilentlyContinue
