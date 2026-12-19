<#
.SYNOPSIS
    Deploys (or updates) Entra Policy Suite's EXTERNAL alarm in your Azure: an Azure Monitor rule set that keeps working
    even when the product does not (DESIGN §5.7a).
.DESCRIPTION
    Built from the product's own settings - the break-glass accounts of the break-glass module, the attributes of the
    enabled tag types, the engine's identity, the tamper monitor's allow list - so run it again after any of them
    change: the rules follow exactly the accounts in the module and an account that left takes its rules with it.
    It creates: the Entra diagnostic setting 'eps-entra-logs' (AuditLogs + sign-in logs -> the install's Log Analytics
    workspace) unless one already sends AuditLogs somewhere (that workspace is then used); the action group
    ag-eps-alarm (mail + SMS); the scheduled query rules eps-* (AuditLogs / SigninLogs / SecurityEvent data missing,
    Conditional Access policy changed, break-glass sign-ins and actions in Entra and AD, a watched tag changed by a
    foreign writer, the product's heartbeat stopped). Then it gives the engine identity the built-in Reader role on EACH of those
    rules and on the action group (one role assignment per resource, nothing wider), so Security > Break-glass can show the alarm;
    a rule added or rebuilt on a later run gets its assignment then. You sign in in a browser; no module. -WhatIf shows the plan
    (the role assignments too) and changes nothing.
.PARAMETER Email
    Mail addresses the alarm goes to. Left out (with -Sms too): the trusted admins set on Security > Break-glass, from the input file.
.PARAMETER InputFile
    The alarm inputs downloaded from the web app (Tamper monitor > Download the alarm inputs): the enabled break-glass
    accounts, the watched tag attributes and the tamper allow list. The script reads no database.
.PARAMETER Sms
    Phone numbers for SMS, as '+<country code> <number>' (e.g. '+45 12345678').
.EXAMPLE
    ./Deploy-EpsAzureMonitorAlerts.ps1 -TenantId <tenant> -SubscriptionId <sub> -Email soc@contoso.com -Sms '+45 12345678' -InputFile .\eps-alarm-inputs.json -WhatIf
.LINK
    https://invardia.com/docs/eps/scripts/Deploy-EpsAzureMonitorAlerts
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Contributor (Monitoring Contributor is enough for the rules and the action group) (the Entra Policy Suite resource group).
      - Rights of the person running it: Owner or User Access Administrator (the Entra Policy Suite resource group) - to give the engine Reader on the alarm's rules and action group; without it the alarm still works, the page cannot show it.
      - Rights of the person running it: Security Administrator or Global Administrator (the tenant).
      - Rights of the person running it: an Admin or SuperAdmin of the web app (the Entra Policy Suite web app).
      - Hosts it calls: login.microsoftonline.com, management.azure.com.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [string]$ResourceGroup = '',
    [string[]]$Email = @(),
    [string[]]$Sms = @(),
    [string]$WorkspaceResourceId,
    [Parameter(Mandatory)][string]$InputFile
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Deploy-EpsAzureMonitorAlerts'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Deploy-EpsAzureMonitorAlerts' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'EPS-Graph', 'EPS-Arm', 'EPS-SignIn', 'EPS-Scheduler', 'EPS-Install', 'EPS-AzureMonitor') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false
# 2.1.152 BREAKGLASS-PAGE-1: without -Email / -Sms, the trusted admins set on Security > Break-glass (they are in the input file)
$bgRecipients = Read-EpsAlarmInputFile -Path $InputFile
if ($bgRecipients.Ok -and -not ($Email.Count + $Sms.Count)) { $Email = @($bgRecipients.Email); $Sms = @($bgRecipients.Sms) }
if (-not ($Email.Count + $Sms.Count)) { throw 'give -Email and / or -Sms, or set the trusted admins on Security > Break-glass and download the inputs again: the alarm must reach someone' }
# a second run in the same window never takes the earlier run's sign-in (its tokens are gone, or another tenant): sign in
# again - unless a Support-app session provided the sign-in (EPS_InstallPerson) for THIS tenant (SI finding 2026-11-03)
[void](Connect-EpsSetupSignIn -TenantId "$TenantId")   # INSTALL-HANDOFF check 2 (2.1.89): a handed-over APP token only from the recorded Invardia Support app

# framework §5.5 (OPEN-30): rg-eps for an install made since 2.0.55, rg-entrapolicysuite for an older one; the names as the install made them
if (-not $ResourceGroup) { $rgPick = Resolve-EpsResourceGroup -SubscriptionId "$SubscriptionId"; if (-not $rgPick.Ok) { throw $rgPick.Reason }; $ResourceGroup = $rgPick.Name }
$names = Resolve-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup
$rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
$ctx = @{ TenantId = "$TenantId"; SubscriptionId = "$SubscriptionId"; Names = $names; SolutionRoot = $sol }
$law = Invoke-EpsArm -Path "$rg/providers/Microsoft.OperationalInsights/workspaces/$($names.Logs)" -ApiVersion '2022-10-01' -AllowNotFound
if (-not $WorkspaceResourceId) { if (-not $law) { throw "no Log Analytics workspace $($names.Logs) in $ResourceGroup - is Entra Policy Suite installed there? (or give -WorkspaceResourceId)" }; $WorkspaceResourceId = $law.id }
$location = if ($law) { $law.location } else { 'westeurope' }
$engine = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($names.EngineIdentity)" -ApiVersion '2023-01-31' -AllowNotFound

# the product's inputs (SEC-08 row 10: no SQL) - the file the web app gives a SuperAdmin or Admin: Tamper monitor >
# "Download the alarm inputs" (GET /api/tamper/alarm-inputs). Run this again after the break-glass list, the tag types
# or the allow list change, with a fresh file.
$in = Read-EpsAlarmInputFile -Path $InputFile
if (-not $in.Ok) { throw $in.Reason }
$accounts = @($in.Accounts); $attrs = @($in.WatchedAttributes); $allow = @($in.AllowList)
Write-Host "Inputs: $InputFile (from the web app, $($in.CreatedUtc))" -ForegroundColor DarkGray

$rules = Get-EpsAzureMonitorRules -Accounts $accounts -WatchedAttributes $attrs -EngineAppId $engine.properties.clientId -AllowList $allow -TickJobName $names.TickJob
$plan = Get-EpsAzureMonitorPlan -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup -WorkspaceId $WorkspaceResourceId -Location $location -Rules $rules -Email $Email -Sms $Sms
Write-Host "Break-glass accounts: $(@($accounts | Where-Object Directory -ne 'AD').Count) Entra, $(@($accounts | Where-Object Directory -eq 'AD').Count) AD; watched attributes: $($attrs -join ', ')" -ForegroundColor Cyan
foreach ($s in $plan.Steps) { Write-Host ("  {0,-7} {1}" -f $s.Action, $s.What) -ForegroundColor $(if ($s.Action -in 'remove', 'left') { 'Yellow' } elseif ($s.Action -eq 'exists') { 'DarkGray' } else { 'Gray' }) }
# 2.1.152 BREAKGLASS-PAGE-1 (Invardia 2026-12-18, revised): the engine reads the alarm with the built-in Reader role on EXACTLY its own
# resources - each eps-* rule this run deploys and the action group ag-eps-alarm, one assignment per resource (idempotent: a stable
# assignment name; a second run changes nothing; a rule added or rebuilt on a later run gets its assignment then). Nothing wider.
$reader = "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/acdd72a7-3385-48ef-bd42-f606fba81ae7"
$readScopes = @(@($plan.ActionGroupId) + @($plan.Steps | Where-Object { $_.Do -eq 'rule' } | ForEach-Object { "$rg/providers/Microsoft.Insights/scheduledQueryRules/$($_.Rule.Name)" }))
foreach ($sc in $readScopes) { Write-Host ("  {0,-7} {1}" -f 'grant', "the engine identity: Reader on $(($sc -split '/')[-1]) (read only - Security > Break-glass shows the alarm)") -ForegroundColor Gray }
if ($what) { Write-Host "`nWhatIf: nothing was changed." -ForegroundColor Cyan; return }
Invoke-EpsAzureMonitorDeploy -Plan $plan
if ($engine -and "$($engine.properties.principalId)") {
    $notGiven = [System.Collections.Generic.List[string]]::new()
    foreach ($sc in $readScopes) {
        try { Add-EpsRoleAssignment -Scope $sc -RoleDefinitionId $reader -PrincipalId "$($engine.properties.principalId)" }
        catch { $notGiven.Add("$(($sc -split '/')[-1]) ($((("$($_.Exception.Message)") -split "`n")[0]))") }
    }
    if ($notGiven.Count) { Write-Warning "The engine identity was NOT given Reader on: $($notGiven -join '; '). The alarm works, but Security > Break-glass cannot show those. Run this again as Owner or User Access Administrator of the resource group." }
    else { Write-Host "The engine identity may now read the alarm: Reader on $($readScopes.Count) resource(s) - the action group and each rule, nothing else." -ForegroundColor Green }
} else { Write-Warning "The engine identity was not found in ${ResourceGroup}: Security > Break-glass cannot show the alarm." }
Write-Host "`nDeployed: $(@($plan.Steps | Where-Object Do -eq 'rule').Count) rule(s), action group ag-eps-alarm. Test it: sign in once with each break-glass account and check the alert arrives (DESIGN §5.1a step 7)." -ForegroundColor Green
