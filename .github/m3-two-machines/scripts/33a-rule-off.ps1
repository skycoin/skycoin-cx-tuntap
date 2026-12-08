# 33a-rule-off.ps1 (the hub): the rule of the tunnel is switched off by hand, as an administrator can do.
. C:\ProgramData\tm\lib.ps1
Say "switch the rule tuntap tunnel off by hand"
Disable-NetFirewallRule -DisplayName 'tuntap tunnel'
Show-Rules 'the hub, the rule switched off by hand'
