[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$ErrorActionPreference = "Continue"
"=== what a STUN server sees of this machine ${env:COMPUTERNAME}: the address and port after the translation of the cloud ($(Get-Date -Format 'HH:mm:ss'))"
New-NetFirewallRule -DisplayName 'r2 test: udp 51821' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51821 | Out-Null
function Parse-Stun($d) {
    if ($d.Length -lt 20) { return "short answer: $($d.Length) bytes" }
    $len = ($d[2] -shl 8) -bor $d[3]
    $i = 20
    $out = @()
    while ($i + 4 -le $d.Length -and $i -lt 20 + $len) {
        $a = ($d[$i] -shl 8) -bor $d[$i + 1]
        $l = ($d[$i + 2] -shl 8) -bor $d[$i + 3]
        if ($a -eq 0x0020 -or $a -eq 0x0001) {
            $v = @($d[($i + 4)..($i + 3 + $l)])
            if ($a -eq 0x0020) {
                $p = ((($v[2] -shl 8) -bor $v[3]) -bxor 0x2112)
                $ip = @(($v[4] -bxor 0x21), ($v[5] -bxor 0x12), ($v[6] -bxor 0xA4), ($v[7] -bxor 0x42))
            } else {
                $p = (($v[2] -shl 8) -bor $v[3])
                $ip = @($v[4], $v[5], $v[6], $v[7])
            }
            $out += ("{0} {1}:{2}" -f $(if ($a -eq 0x0020) { "XOR-MAPPED-ADDRESS" } else { "MAPPED-ADDRESS" }), ($ip -join "."), $p)
        }
        $i += 4 + $l + ((4 - ($l % 4)) % 4)
    }
    if ($out.Count) { return ($out -join "; ") }
    return "no mapped address in the answer (type 0x{0:X4})" -f (($d[0] -shl 8) -bor $d[1])
}
foreach ($local in 51821, 40000) {
    $u = New-Object System.Net.Sockets.UdpClient($local)
    $u.Client.ReceiveTimeout = 3000
    $tid = [byte[]](1..12 | ForEach-Object { Get-Random -Maximum 256 })
    $req = [byte[]](@(0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42) + $tid)
    foreach ($server in @(@("stun.l.google.com", 19302), @("stun.cloudflare.com", 3478), @("stun1.l.google.com", 19302))) {
        $ep = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
        try {
            [void]$u.Send($req, $req.Length, $server[0], $server[1])
            $d = $u.Receive([ref]$ep)
            "RESULT: local port $local, asked $($server[0]):$($server[1]) : $(Parse-Stun $d) (answer came from $($ep.Address))"
        } catch { "RESULT: local port $local, asked $($server[0]):$($server[1]) : no answer: $($_.Exception.Message)" }
    }
    $u.Close()
}
Remove-NetFirewallRule -DisplayName 'r2 test: udp 51821'
"the rule of a moment is gone"
