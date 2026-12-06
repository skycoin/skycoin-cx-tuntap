# r1-dotnet-list.ps1 : what the list of network interfaces of .NET shows
# of tuntap, in the process that runs it, at the moment it runs. One line
# for the look, one for every entry.
$stamp = [DateTime]::UtcNow.ToString('HH:mm:ss.fff')
$a = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() |
    Where-Object { $_.Name -eq 'tuntap' -or $_.Description -like '*Wintun*' -or $_.Description -like '*Tuntap*' })
'look at {0} (UTC): count={1}  PowerShell {2}' -f $stamp, $a.Count, $PSVersionTable.PSVersion
foreach ($i in $a) {
    $addresses = @($i.GetIPProperties().UnicastAddresses | ForEach-Object { $_.Address.ToString() }) -join ' '
    '    name={0}  description={1}  id={2}  type={3}  status={4}  addresses=[{5}]' -f $i.Name, $i.Description, $i.Id, $i.InterfaceType, $i.OperationalStatus, $addresses
}
