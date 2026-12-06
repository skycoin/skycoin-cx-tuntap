# r1-audit-on.ps1 : makes Windows write down, from now on,
#   - every program that starts, with its command line (Security 4688),
#   - every program that ends (4689),
#   - every opening of the key of the service tuntap in the registry for
#     writing (4656), and every write in it (4663),
# for the reboot of the R1 check (R1-10): what stopped and removed the
# service after the first reboot of a Windows 11 machine is not known,
# because "Windows was not set to write which programs started".
# r1-restore.ps1 puts it back; auditpolicy-before.csv in the folder of the
# evidence is what it was (written there by r1-provenance.ps1).
#
# The subcategories are given to auditpol.exe by their GUID, as the backup
# of the policy names them: a name with a space in it does not go through
# PowerShell the same way in every version.
#
# Each is tried out here, and the event that it must give is shown.
$ErrorActionPreference = 'Continue'
function Run([string]$Exe, [string[]]$Arguments) {
    $out = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    Write-Output ('> {0} {1}   (exit code {2})' -f $Exe, ($Arguments -join ' '), $code)
    $out | ForEach-Object { '    ' + $_ }
}
$audit = Join-Path $env:SystemRoot 'System32\auditpol.exe'
# The audit rules of an ACL that are for Everyone. .NET takes a type here,
# and not the identity itself (seen: "Cannot convert argument targetType").
function Get-RulesForEveryone($Acl) {
    foreach ($rule in @($Acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        if ($rule.IdentityReference.Value -eq 'S-1-1-0') { $rule }
    }
}
$policyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$serviceKey = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\tuntap'
# The folder of the evidence is R1_EVIDENCE in the environment (r1-step.ps1
# sets it), or C:\r1-evidence.
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$backup = Join-Path $Evidence 'auditpolicy-before.csv'
$guid = @{}
foreach ($row in (Import-Csv -LiteralPath $backup)) { $guid[$row.Subcategory] = $row.'Subcategory GUID' }
$names = @('Process Creation', 'Process Termination', 'Registry')
foreach ($name in $names) { if (-not $guid[$name]) { throw "the backup of the audit policy does not name $name" } }

$was = (Get-WinEvent -ListLog Security).MaximumSizeInBytes
"the Security log: at most $was bytes before"

'--- before'
foreach ($name in $names) { Run $audit @('/get', "/subcategory:$($guid[$name])") }

'--- on: programs that start and end'
foreach ($name in @('Process Creation', 'Process Termination')) {
    Run $audit @('/set', "/subcategory:$($guid[$name])", '/success:enable')
}
$had = $null -ne (Get-ItemProperty -Path $policyKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue)
"ProcessCreationIncludeCmdLine_Enabled was there before: $had"
if ($had) { "it was: $((Get-ItemProperty -Path $policyKey -Name ProcessCreationIncludeCmdLine_Enabled).ProcessCreationIncludeCmdLine_Enabled)" }
if (-not (Test-Path $policyKey)) { New-Item -Path $policyKey -Force | Out-Null }
New-ItemProperty -Path $policyKey -Name ProcessCreationIncludeCmdLine_Enabled -PropertyType DWord -Value 1 -Force | Out-Null

'--- on: the key of the service in the registry'
Run $audit @('/set', "/subcategory:$($guid['Registry'])", '/success:enable')
if (Test-Path -LiteralPath $serviceKey) {
    try {
        $acl = Get-Acl -Path $serviceKey -Audit -ErrorAction Stop
        $rights = [System.Security.AccessControl.RegistryRights]::FullControl
        $rule = [System.Security.AccessControl.RegistryAuditRule]::new('Everyone', $rights,
            [System.Security.AccessControl.InheritanceFlags]::None,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AuditFlags]::Success)
        $acl.AddAuditRule($rule)
        Set-Acl -Path $serviceKey -AclObject $acl -ErrorAction Stop
        $after = Get-Acl -Path $serviceKey -Audit -ErrorAction Stop
        $rules = @(Get-RulesForEveryone $after)
        "the key of the service is audited now: every successful access to it; rules for Everyone on it: $($rules.Count)"
        foreach ($rule in $rules) { "    $rule" }
    }
    catch { "the key of the service could not be audited: $($_.Exception.Message)" }
}
else { 'the key of the service is not there (the service is not installed), so nothing is audited on it' }

'--- the Security log gets room: 128 MiB, so that a boot and a sign-in do not push out the start'
Run (Join-Path $env:SystemRoot 'System32\wevtutil.exe') @('sl', 'Security', '/ms:134217728')

'--- tried out: a program starts'
$mark = Get-Date
Start-Sleep -Milliseconds 300
$out = @(& (Join-Path $env:SystemRoot 'System32\whoami.exe') /groups 2>&1 | Out-Null)
Start-Sleep -Seconds 2
$event = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $mark } -ErrorAction SilentlyContinue |
    Where-Object { $_.Properties.Count -gt 8 -and "$($_.Properties[5].Value)" -like '*whoami.exe' } | Select-Object -First 1
if ($event) {
    $p = $event.Properties
    '4688 came: {0} was started by {1}\{2}; its command line: {3}' -f $p[5].Value, $p[2].Value, $p[1].Value, $p[8].Value
}
else { '4688 did not come for whoami.exe' }

'--- tried out: the key of the service is opened for writing (and nothing is written)'
if (Test-Path -LiteralPath $serviceKey) {
    $mark = Get-Date
    try {
        $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\tuntap', $true)
        $k.Close()
        'the key was opened for writing and closed again'
    }
    catch { "the key could not be opened for writing: $($_.Exception.Message)" }
    Start-Sleep -Seconds 2
    $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4656, 4663; StartTime = $mark } -ErrorAction SilentlyContinue |
        Where-Object { $_.Message -match 'tuntap' })
    "events on the key of the service: $($events.Count)"
    $events | Select-Object -First 2 | ForEach-Object { '    {0}  {1}  {2}' -f $_.TimeCreated.ToString('HH:mm:ss.fff'), $_.Id, (($_.Message -replace '\s+', ' ').Substring(0, [Math]::Min(700, ($_.Message -replace '\s+', ' ').Length))) }
}

'--- after'
foreach ($name in $names) { Run $audit @('/get', "/subcategory:$($guid[$name])") }
"the Security log: at most $((Get-WinEvent -ListLog Security).MaximumSizeInBytes) bytes now"
