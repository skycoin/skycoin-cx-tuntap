[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the filters of the Windows Filtering Platform on $env:COMPUTERNAME, the third look ($(Get-Date -Format 'HH:mm:ss'))"
$path = "C:\ProgramData\r2\wfpstate.xml"
Remove-Item $path -ErrorAction SilentlyContinue
cmd /c "netsh wfp show state file=$path 2>&1" | Out-Null
# The file has two elements at the top, so it gets one root around it.
$body = [IO.File]::ReadAllText($path)
$body = [regex]::Replace($body, '<\?xml[^>]*\?>', '')
$doc = New-Object System.Xml.XmlDocument
$doc.LoadXml("<root>$body</root>")
$root = $doc.DocumentElement
if ($root.Name -eq 'root') { $root = $doc.DocumentElement }
"top element: $($root.Name); its children: $(($root.ChildNodes | ForEach-Object { "$($_.Name)[$($_.SelectNodes('./*').Count)]" }) -join ', ')"
$layerName = @{}
$subName = @{}
$calloutName = @{}
$provName = @{}
foreach ($e in $root.SelectNodes('//layers/*')) { $layerName[$e.layerKey] = $e.displayData.name }
foreach ($e in $root.SelectNodes('//sublayers/*')) { $subName[$e.subLayerKey] = $e.displayData.name }
foreach ($e in $root.SelectNodes('//callouts/*')) { $calloutName[$e.calloutKey] = $e.displayData.name }
foreach ($e in $root.SelectNodes('//providers/*')) { $provName[$e.providerKey] = $e.displayData.name }
"RESULT: $($layerName.Count) layers, $($subName.Count) sublayers, $($calloutName.Count) callouts, $($provName.Count) providers"
$idm = ($provName.GetEnumerator() | Where-Object { $_.Value -match 'Internet Download' } | Select-Object -First 1).Key
function KeyName($map, $key) { if ($key -and $map["$key"]) { return $map["$key"] } else { return "$key" } }
"--- the filters of the Internet Download Manager provider"
foreach ($l in $root.SelectNodes('//layers/*')) {
    foreach ($f in $l.SelectNodes('filters/*')) {
        if (-not ($f.InnerText -match [regex]::Escape($idm))) { continue }
        $co = KeyName $calloutName $f.action.calloutKey
        "  layer '$($l.displayData.name)' | sublayer '$(KeyName $subName $f.subLayerKey)' | name '$($f.displayData.name)' | action $($f.action.type) $(if ($f.action.calloutKey) { "callout '$co'" }) | weight $($f.weight) | flags $(($f.flags | ForEach-Object { $_.InnerText -replace '\s+', ' ' }))"
        foreach ($c in $f.SelectNodes('filterCondition/*')) {
            $v = ($c.conditionValue.InnerText -replace '\s+', ' ').Trim()
            "      condition $($c.fieldKey) $($c.matchType) $($c.conditionValue.dataType) $($v.Substring(0, [Math]::Min(110, $v.Length)))"
        }
    }
}
"--- the filters of the layers that a packet meets when it comes in and reaches a socket: by sublayer, action and provider"
foreach ($l in $root.SelectNodes('//layers/*')) {
    if ($l.displayData.name -notmatch 'ALE_AUTH_RECV_ACCEPT_V4|INBOUND_TRANSPORT_V4|INBOUND_IPPACKET_V4') { continue }
    "  layer '$($l.displayData.name)'"
    $l.SelectNodes('filters/*') | Group-Object { "'$(KeyName $subName $_.subLayerKey)' | $($_.action.type) | $((@($_.SelectNodes('providers/*')) | ForEach-Object { KeyName $provName $_.providerKey }) -join ','))" } | Sort-Object Name | ForEach-Object { "      $($_.Count) x $($_.Name)" }
}
"--- the sublayers"
$root.SelectNodes('//sublayers/*') | ForEach-Object { "  '$($_.displayData.name)' weight $($_.weight) $(($_.flags | ForEach-Object { $_.InnerText -replace '\s+', ' ' })) provider $((@($_.SelectNodes('providers/*')) | ForEach-Object { KeyName $provName $_.providerKey }) -join ','))" }
Remove-Item $path -ErrorAction SilentlyContinue
