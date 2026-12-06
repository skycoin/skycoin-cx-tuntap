# r1-restore.ps1 : puts back what the R1 check changed on this machine
# beyond tuntap itself. Run it elevated at the very end.
#   - the audit policy: from auditpolicy-before.csv (written by
#     r1-provenance.ps1 before anything was changed)
#   - ProcessCreationIncludeCmdLine_Enabled, which was not there before
#   - the size of the Security log: 20 MiB, as it was
#   - the task r1-watch, when it is still there
#   - the audit rule on the key of the service, when the key is still there
$ErrorActionPreference = 'Continue'
function Run([string]$Exe, [string[]]$Arguments) {
    $out = @(& $Exe @Arguments 2>&1 | ForEach-Object { "$_" })
    $code = $LASTEXITCODE
    Write-Output ('> {0} {1}   (exit code {2})' -f $Exe, ($Arguments -join ' '), $code)
    $out | ForEach-Object { '    ' + $_ }
}
$audit = Join-Path $env:SystemRoot 'System32\auditpol.exe'
# The audit rules of an ACL that are for Everyone. .NET takes a type here,
# and not the identity itself (seen in r1-audit-on.ps1).
function Get-RulesForEveryone($Acl) {
    foreach ($rule in @($Acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]))) {
        if ($rule.IdentityReference.Value -eq 'S-1-1-0') { $rule }
    }
}
$policyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$serviceKey = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\tuntap'
# By GUID, as r1-audit-on.ps1 sets them (see there). The backup is where
# r1-provenance.ps1 wrote it: R1_EVIDENCE in the environment, or
# C:\r1-evidence.
$Evidence = if ($env:R1_EVIDENCE) { $env:R1_EVIDENCE } else { 'C:\r1-evidence' }
$backup = Join-Path $Evidence 'auditpolicy-before.csv'
$guid = @{}
if (Test-Path -LiteralPath $backup) {
    foreach ($row in (Import-Csv -LiteralPath $backup)) { $guid[$row.Subcategory] = $row.'Subcategory GUID' }
}

'--- the audit rule on the key of the service'
if (Test-Path -LiteralPath $serviceKey) {
    try {
        # -Audit: the audit rules are read too, also by a new process.
        $acl = Get-Acl -Path $serviceKey -Audit -ErrorAction Stop
        $before = @(Get-RulesForEveryone $acl)
        "rules for Everyone on it before: $($before.Count)"
        # Takes away every audit rule of that identity, exactly as it is.
        $acl.PurgeAuditRules([System.Security.Principal.SecurityIdentifier]::new('S-1-1-0'))
        Set-Acl -Path $serviceKey -AclObject $acl -ErrorAction Stop
        $after = Get-Acl -Path $serviceKey -Audit -ErrorAction Stop
        $left = @(Get-RulesForEveryone $after)
        if ($left.Count -gt 0) { throw "there are still $($left.Count) audit rules for Everyone on the key" }
        'the audit rules for Everyone are taken off the key of the service'
    }
    catch { "it could not: $($_.Exception.Message)" }
}
else { 'the key of the service is not there any more; its audit rule went with it' }

'--- the audit policy, from before'
if (Test-Path -LiteralPath $backup) { Run $audit @('/restore', "/file:$backup") }
else { "there is no $backup; the policy is put back by hand" }
foreach ($name in @('Process Creation', 'Process Termination', 'Registry')) {
    if ($guid[$name]) { Run $audit @('/set', "/subcategory:$($guid[$name])", '/success:disable') }
}

'--- ProcessCreationIncludeCmdLine_Enabled was not there before'
Remove-ItemProperty -Path $policyKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue
"it is there: $($null -ne (Get-ItemProperty -Path $policyKey -Name ProcessCreationIncludeCmdLine_Enabled -ErrorAction SilentlyContinue))"

'--- the Security log: 20 MiB again'
Run (Join-Path $env:SystemRoot 'System32\wevtutil.exe') @('sl', 'Security', '/ms:20971520')

'--- the task of the watch'
$task = Get-ScheduledTask -TaskName 'r1-watch' -ErrorAction SilentlyContinue
if ($task) {
    Unregister-ScheduledTask -TaskName 'r1-watch' -Confirm:$false -ErrorAction Continue
    "the task r1-watch is taken away; there is one left: $([bool](Get-ScheduledTask -TaskName 'r1-watch' -ErrorAction SilentlyContinue))"
}
else { 'the task r1-watch is not there (the watch takes it away itself)' }

'--- what it is now'
foreach ($name in @('Process Creation', 'Process Termination', 'Registry')) {
    if ($guid[$name]) { Run $audit @('/get', "/subcategory:$($guid[$name])") }
}
"the Security log: at most $((Get-WinEvent -ListLog Security).MaximumSizeInBytes) bytes"
'--- the backup of the audit policy says, for the three:'
if (Test-Path -LiteralPath $backup) {
    Select-String -LiteralPath $backup -Pattern 'Process Creation|Process Termination|,Registry' -ErrorAction SilentlyContinue | ForEach-Object { '    ' + $_.Line }
}
