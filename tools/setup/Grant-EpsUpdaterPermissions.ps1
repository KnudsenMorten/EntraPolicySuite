<#
.SYNOPSIS
    Gives the Entra Policy Suite update identity (id-eps-updater) the Microsoft Graph permissions it is missing - or takes
    one away with -Remove. Every grant is read back.
.DESCRIPTION
    The install grants the update identity its rights once. The update job never grants itself a right, so run this
    when one is missing afterwards (the install ran as an account that could not grant it, or a release declares a new
    one). Only the rights Entra Policy Suite declares for its updater can be granted - anything else is refused:
    GroupMember.Read.All and Application.Read.All - both read only: the updater checks
    that the database setup identity is in the SQL admin group and reports it when not. It holds no right to change that
    membership (framework G5a, 2.1.38) or the web app's sign-in registration.
    -GraphPermission: the permissions (none given: every one the updater needs).
    You sign in in a browser (no module). -WhatIf: the plan - what is there, what would be granted or removed - nothing
    changed. It prints per right: granted / already there / removed / not there / refused (with the reason), and exits 1
    when anything was refused. A new grant reaches the update identity's token within about 30 minutes.
.EXAMPLE
    ./Grant-EpsUpdaterPermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -WhatIf
.EXAMPLE
    ./Grant-EpsUpdaterPermissions.ps1 -TenantId <tenant> -SubscriptionId <sub> -GraphPermission GroupMember.Read.All
.LINK
    https://invardia.com/docs/eps/scripts/Grant-EpsUpdaterPermissions
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows, macOS, Linux or Azure Cloud Shell); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Rights of the person running it: Privileged Role Administrator (or Global Administrator) (the tenant).
      - Rights of the person running it: Reader (the Entra Policy Suite resource group).
      - Hosts it calls: login.microsoftonline.com, management.azure.com, graph.microsoft.com.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][guid]$TenantId,
    [Parameter(Mandatory)][guid]$SubscriptionId,
    [string]$ResourceGroup = '',
    [string[]]$GraphPermission = @(),
    [switch]$Remove
)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Grant-EpsUpdaterPermissions'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Grant-EpsUpdaterPermissions' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'EPS-Graph', 'EPS-Arm', 'EPS-SignIn', 'EPS-Scheduler', 'EPS-Install', 'EPS-EnginePermissions') { . (Join-Path $sol "engine\_shared\$f.ps1") }
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false

# the request: only rights Entra Policy Suite declares for its updater (least privilege - never a free-form permission)
$req = Get-EpsUpdaterPermissionRequest -GraphPermission $GraphPermission -Remove:$Remove
if (-not $req.Ok) { Write-Host $req.Reason -ForegroundColor Red; exit 2 }

# a Support-app session that already provides the sign-in for THIS tenant is used; otherwise the person signs in
[void](Connect-EpsSetupSignIn -TenantId "$TenantId")   # INSTALL-HANDOFF check 2 (2.1.89): a handed-over APP token only from the recorded Invardia Support app
if (-not $ResourceGroup) { $rgPick = Resolve-EpsResourceGroup -SubscriptionId "$SubscriptionId"; if (-not $rgPick.Ok) { throw $rgPick.Reason }; $ResourceGroup = $rgPick.Name }
$names = Resolve-EpsInstallNames -TenantId "$TenantId" -SubscriptionId "$SubscriptionId" -ResourceGroup $ResourceGroup
$mi = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($names.UpdaterIdentity)" -ApiVersion '2023-01-31' -AllowNotFound
if (-not $mi -or "$($mi.properties.principalId)" -notmatch '^[0-9a-fA-F-]{36}$') { Write-Host "No update identity $($names.UpdaterIdentity) in $ResourceGroup - is Entra Policy Suite installed there (2.0.60 or later)?" -ForegroundColor Red; exit 2 }
$updater = "$($mi.properties.principalId)"
Write-Host "Update identity: $($names.UpdaterIdentity) (object id $updater) - $(if ($Remove) { 'remove' } else { 'grant' }): $(@($req.Items | ForEach-Object What) -join ', ')" -ForegroundColor Cyan

$rows = Invoke-EpsEnginePermissionPlan -EngineObjectId $updater -Request $req -PlanOnly:$what
Write-Host ''
Write-Host $(if ($what) { 'Plan (WhatIf - nothing was changed):' } else { 'Result:' }) -ForegroundColor Cyan
foreach ($r in $rows) {
    $c = switch -Regex ($r.Status) { '^refused' { 'Red' } '^(granted|removed)$' { 'Green' } '^would' { 'Yellow' } default { 'Gray' } }
    Write-Host ("  {0,-16} {1}{2}" -f $r.Status, $r.What, $(if ($r.Reason) { " - $($r.Reason)" })) -ForegroundColor $c
}
if (@($rows | Where-Object Status -eq 'granted').Count) { Write-Host "`nA new grant reaches the update identity's token within about 30 minutes." -ForegroundColor Yellow }
if (@($rows | Where-Object Status -eq 'refused').Count) { exit 1 }
