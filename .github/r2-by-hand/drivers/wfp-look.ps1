[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== the filters of the Windows Filtering Platform on $env:COMPUTERNAME ($(Get-Date -Format 'HH:mm:ss'))"
$path = "C:\ProgramData\r2\wfpstate.xml"
Remove-Item $path -ErrorAction SilentlyContinue
cmd /c "netsh wfp show state file=$path 2>&1"
if (-not (Test-Path $path)) { "RESULT: the state was not written"; exit }
"RESULT: the state is $([math]::Round((Get-Item $path).Length / 1MB, 1)) MB"
# The names of the providers: providerKey and the name that follows it.
$text = [IO.File]::ReadAllText($path)
$names = @{}
foreach ($m in [regex]::Matches($text, '<providerKey>(\{[^}]+\})</providerKey>\s*<displayData>\s*<name>([^<]*)</name>')) { $names[$m.Groups[1].Value] = $m.Groups[2].Value }
"--- the providers ($($names.Count))"
$names.GetEnumerator() | Sort-Object Value | ForEach-Object { "  $($_.Key)  $($_.Value)" }
"--- the callouts that are registered"
foreach ($m in [regex]::Matches($text, '<calloutKey>(\{[^}]+\})</calloutKey>\s*<displayData>\s*<name>([^<]*)</name>([\s\S]{0,400}?)</item>')) {
    $app = if ($m.Groups[3].Value -match '<applicableLayer>(\{[^}]+\})') { $Matches[1] } else { '' }
    "  $($m.Groups[2].Value)  layer $app"
}
"--- the layers and, per layer, the filters by provider and action"
foreach ($layer in [regex]::Matches($text, '<layer>\s*<layerKey>(\{[^}]+\})</layerKey>\s*<displayData>\s*<name>([^<]*)</name>[\s\S]*?<filters>([\s\S]*?)</filters>\s*</layer>')) {
    $lname = $layer.Groups[2].Value
    $body = $layer.Groups[3].Value
    $counts = @{}
    foreach ($f in [regex]::Matches($body, '<filter>[\s\S]*?</filter>')) {
        $fb = $f.Value
        $action = if ($fb -match '<action>\s*<type>([^<]+)</type>') { $Matches[1] } else { '?' }
        $prov = if ($fb -match '<providers>\s*<item>\s*<providerKey>(\{[^}]+\})</providerKey>') { $names[$Matches[1]] } else { 'no provider' }
        if (-not $prov) { $prov = 'a provider without a name' }
        $k = "$action | $prov"
        if ($action -match 'CALLOUT') { $k += " | callout $(if ($fb -match '<calloutKey>(\{[^}]+\})') { $Matches[1] })" }
        $counts[$k] = 1 + [int]$counts[$k]
    }
    $interesting = @($counts.Keys | Where-Object { $_ -match 'CALLOUT|Internet|IDM|Tonec|BLOCK' })
    if ($lname -match 'ALE_AUTH_RECV_ACCEPT|INBOUND_TRANSPORT_V4|INBOUND_IPPACKET_V4|ALE_AUTH_CONNECT|OUTBOUND_TRANSPORT_V4|DATAGRAM_DATA|STREAM_V4' -or @($counts.Keys | Where-Object { $_ -match 'CALLOUT' }).Count -gt 0) {
        "  $lname"
        $counts.GetEnumerator() | Sort-Object Name | ForEach-Object { "      $($_.Value) x $($_.Name)" }
    }
}
Remove-Item $path -ErrorAction SilentlyContinue
