<#
.SYNOPSIS
    Gives the Entra Policy Suite engine identity (id-eps-engine) the Microsoft Graph permissions and the Exchange right it
    is missing - or takes one away with -Remove. Every grant is read back.
.DESCRIPTION
    The install grants the engine its rights once. Run this when a right is missing afterwards (an approver granted it
    later, a feature is switched on that needs it, the install ran as an account that could not grant it) or to take a
    right away that a feature no longer needs. Only the rights Entra Policy Suite declares for its engine can be granted -
    anything else is refused.
    -GraphPermission: the Graph application permissions (none given: every one the engine needs). -Exchange: the
    Exchange right of the recipient conditions - the application permission Exchange.ManageAsApp plus the Entra role
    Exchange Recipient Administrator.
    A right for one change: some changes wait in Entra Policy Suite on Pending changes until the engine has the right for them -
    sign-in method settings (Policy.ReadWrite.AuthenticationMethod), Temporary Access Passes (UserAuthMethod-TAP.ReadWrite.All) and
    Intune (DeviceManagementConfiguration, DeviceManagementScripts, DeviceManagementServiceConfig or DeviceManagementApps.ReadWrite.All).
    Pending changes shows the command. Name the right with -GraphPermission to grant it, and again with -Remove to take it away after the
    change. A run that names no right never grants or removes one of these, and neither does the install or the update.
    You sign in in a browser (no module). -WhatIf: the plan - what is there, what would be granted or removed - nothing
    changed. It prints per right: granted / already there / removed / not there / refused (with the reason), and exits 1
    when anything was refused. A new grant reaches the engine's token within about 30 minutes.
    -JobQueues: the one-time grant a new work job waits for after an update - on each job queue, the rights the install
    gives (the scheduler may send, the engine may read and delete - on the update job's queue the update identity, the web app may send to the wake queue); nothing else.
    -TemplateApps: only Microsoft's own applications the Conditional Access templates name (Microsoft Intune Enrollment): one your tenant
    does not have yet is added, one that is there is left as it is. The engine gets no right by it.
    A run with NO parameters besides -TenantId / -SubscriptionId (no right named) also adds the Microsoft Intune Enrollment application when your
    tenant does not have it yet - the script says so on a line of its own before it adds it (-WhatIf: only says it).
.EXAMPLE
    ./Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -WhatIf
.EXAMPLE
    ./Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -JobQueues
.EXAMPLE
    ./Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -TemplateApps
.EXAMPLE
    ./Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -GraphPermission Organization.Read.All
.EXAMPLE
    ./Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -GraphPermission Policy.ReadWrite.AuthenticationMethod
.EXAMPLE
    ./Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -GraphPermission Policy.ReadWrite.AuthenticationMethod -Remove
.EXAMPLE
    ./Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -Exchange -Remove
.LINK
    https://invardia.com/docs/eps/scripts/Grant-EpsEnginePermissions
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Privileged Role Administrator (or Global Administrator) (the tenant).
      - Rights of the person running it: Cloud Application Administrator (or Global Administrator) (the tenant, for -TemplateApps).
      - Rights of the person running it: Reader (the Entra Policy Suite resource group).
      - Rights of the person running it: Owner or User Access Administrator (the Entra Policy Suite resource group, with -JobQueues only).
      - Hosts it calls: login.microsoftonline.com, management.azure.com, graph.microsoft.com.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [string]$ResourceGroup = '',
    [string[]]$GraphPermission = @(),
    [switch]$Exchange,
    [switch]$Remove,
    [switch]$JobQueues,
    [switch]$TemplateApps
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Grant-EpsEnginePermissions'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Grant-EpsEnginePermissions' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'EPS-Graph', 'EPS-Arm', 'EPS-SignIn', 'EPS-Scheduler', 'EPS-Install', 'EPS-EnginePermissions', 'EPS-Exchange', 'EPS-ExchangeTagRole') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false

# 2.1.96 (review C H2): -JobQueues - the one-time grant a new work job waits for when the update made its queue but may not give
# the rights on it (the update identity never holds roleAssignments/write). Per queue, exactly as the install's queues step:
# the scheduler Sender, the engine Processor + Reader (on the update job's queue: id-eps-updater's, 2.1.120), the web app
# Sender on the wake queue. Nothing wider; read back.
if ($JobQueues) {
    [void](Connect-EpsSetupSignIn -TenantId "$TenantId")
    if (-not $ResourceGroup) { $rgPick = Resolve-EpsResourceGroup -SubscriptionId "$SubscriptionId"; if (-not $rgPick.Ok) { throw $rgPick.Reason }; $ResourceGroup = $rgPick.Name }
    $names = Resolve-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    # 2.1.120 (owner decision d9d532f5): + id-eps-updater - it reads the update job's own queue (Processor + Reader on eps-update)
    $pid0 = @{}; foreach ($k in 'EngineIdentity', 'TickIdentity', 'WebIdentity', 'UpdaterIdentity') { $m = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($names[$k])" -ApiVersion '2023-01-31' -AllowNotFound; if ($m) { $pid0[$k] = "$($m.properties.principalId)" } }
    if (-not $pid0.EngineIdentity -or -not $pid0.TickIdentity) { Write-Host "No engine / scheduler identity in $ResourceGroup - is Entra Policy Suite installed there?" -ForegroundColor Red; exit 2 }
    $st = "$rg/providers/Microsoft.Storage/storageAccounts/$($names.Storage)"
    $bad = 0
    foreach ($d in @(Get-EpsDefaultJobSchedule | Where-Object Implemented)) {
        $q = Get-EpsJobQueueName $d.AcaJobName; $qp = "$st/queueServices/default/queues/$q"
        if (-not (Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound)) { continue }   # no queue yet: the update makes it
        foreach ($w in @(Get-EpsJobQueueGrants -Job "$($d.Job)" -Principals $pid0)) {
            $rid = "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole[$w.Role])"
            $have = @(@(Get-EpsArmList -Path "$qp/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac) | Where-Object { "$($_.properties.principalId)" -eq $w.Principal -and "$($_.properties.roleDefinitionId)" -like "*/$($script:EpsRole[$w.Role])" }).Count
            if ($have) { continue }
            if ($what) { Write-Host "  would grant     $($w.Role) on $q to $($w.Who)" -ForegroundColor Yellow; continue }
            try { Add-EpsRoleAssignment -Scope $qp -RoleDefinitionId $rid -PrincipalId $w.Principal; Write-Host "  granted         $($w.Role) on $q to $($w.Who)" -ForegroundColor Green }
            catch { $bad++; Write-Host "  refused         $($w.Role) on $q to $($w.Who) - $((("$($_.Exception.Message)") -split "`n")[0])" -ForegroundColor Red }
        }
    }
    Write-Host 'The update job finds the rights on its next run (within the hour) and then creates the waiting job.' -ForegroundColor Cyan
    exit $(if ($bad) { 1 } else { 0 })
}

# 2.1.148: -TemplateApps - only Microsoft's own applications the templates name, as the signed-in administrator
$showApps = { param($rows) foreach ($r in @($rows)) { Write-Host ("  {0,-16} {1}{2}" -f $r.Status, $r.What, $(if ($r.Reason) { " - $($r.Reason)" })) -ForegroundColor $(switch ($r.Status) { 'added' { 'Green' } 'already there' { 'Gray' } default { 'Yellow' } }) } }
if ($TemplateApps) {
    if ($Remove -or $Exchange -or $GraphPermission.Count) { Write-Host '-TemplateApps runs alone' -ForegroundColor Red; exit 2 }
    [void](Connect-EpsSetupSignIn -TenantId "$TenantId")
    $ar = @(Add-EpsTemplateApps -PlanOnly:$what); & $showApps $ar
    exit $(if (@($ar | Where-Object Status -eq 'not added').Count) { 1 } else { 0 })
}

# the request: only rights Entra Policy Suite declares for its engine (least privilege - never a free-form permission)
$req = Get-EpsEnginePermissionRequest -GraphPermission $GraphPermission -Exchange:$Exchange -Remove:$Remove
if (-not $req.Ok) { Write-Host $req.Reason -ForegroundColor Red; exit 2 }

# a Support-app session that already provides the sign-in for THIS tenant is used; otherwise the person signs in
[void](Connect-EpsSetupSignIn -TenantId "$TenantId")   # INSTALL-HANDOFF check 2 (2.1.89): a handed-over APP token only from the recorded Invardia Support app
# framework §5.5 (OPEN-30): rg-eps for an install made since 2.0.55, rg-entrapolicysuite for an older one; the names as the install made them
if (-not $ResourceGroup) { $rgPick = Resolve-EpsResourceGroup -SubscriptionId "$SubscriptionId"; if (-not $rgPick.Ok) { throw $rgPick.Reason }; $ResourceGroup = $rgPick.Name }
$names = Resolve-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup
$mi = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($names.EngineIdentity)" -ApiVersion '2023-01-31' -AllowNotFound
if (-not $mi -or "$($mi.properties.principalId)" -notmatch '^[0-9a-fA-F-]{36}$') { Write-Host "No engine identity $($names.EngineIdentity) in $ResourceGroup - is Entra Policy Suite installed there?" -ForegroundColor Red; exit 2 }
$engine = "$($mi.properties.principalId)"
# 2.1.39 (review G point 4): the engine writes the tag attributes through the Exchange role group 'EPS Tag Writers' once it
# is in place - then the org-wide Entra role Exchange Recipient Administrator is not granted again (not readable = as before)
if ($Exchange -and -not $Remove) {
    $inPlace = try { -not (Get-EpsTagRolePlan -AppId "$($mi.properties.clientId)" -ObjectId $engine -State (Get-EpsTagRoleState -TenantId "$TenantId")).Steps.Count } catch { $false }
    if ($inPlace) { $req = Get-EpsEnginePermissionRequest -GraphPermission $GraphPermission -Exchange -TagRoleGroupInPlace; Write-Host "The engine writes the tag attributes through the Exchange role group '$($script:EpsTagRole.Group)' - the Entra role Exchange Recipient Administrator is not granted." -ForegroundColor Yellow }
}
Write-Host "Engine identity: $($names.EngineIdentity) (object id $engine) - $(if ($Remove) { 'remove' } else { 'grant' }): $(@($req.Items | ForEach-Object What) -join ', ')" -ForegroundColor Cyan

$rows = Invoke-EpsEnginePermissionPlan -EngineObjectId $engine -Request $req -PlanOnly:$what
Write-Host ''
Write-Host $(if ($what) { 'Plan (WhatIf - nothing was changed):' } else { 'Result:' }) -ForegroundColor Cyan
foreach ($r in $rows) {
    $c = switch -Regex ($r.Status) { '^refused' { 'Red' } '^(granted|removed)$' { 'Green' } '^would' { 'Yellow' } default { 'Gray' } }
    Write-Host ("  {0,-16} {1}{2}" -f $r.Status, $r.What, $(if ($r.Reason) { " - $($r.Reason)" })) -ForegroundColor $c
}
if (-not $Remove -and -not $Exchange -and -not $GraphPermission.Count) {
    # 2.1.150 review A4: a run with no right named also adds Microsoft's own applications the templates name - said before it is done
    Write-Host "`nNo right was named, so this run also adds the Microsoft Intune Enrollment application (Microsoft's own, named by the Conditional Access templates) if your tenant does not have it yet$(if ($what) { ' - WhatIf: only checked' })." -ForegroundColor Cyan
    & $showApps @(Add-EpsTemplateApps -PlanOnly:$what)
}   # the catch-up run: Microsoft's own apps the templates name
if (@($rows | Where-Object Status -eq 'granted').Count) { Write-Host "`nA new grant reaches the engine's token within about 30 minutes." -ForegroundColor Yellow }
if (@($rows | Where-Object Status -eq 'refused').Count) { exit 1 }
