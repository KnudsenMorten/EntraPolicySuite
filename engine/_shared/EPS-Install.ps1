# EntraPolicySuite -- the install's steps (DESIGN §2): everything in the customer's own subscription, created over REST
# as the signed-in person (EPS-SignIn), no module, no az CLI. PIM's model (PIM-DeployAll.ps1): the step catalog is
# DATA; each step has a read-only CHECK (what exists) and an idempotent DO; -WhatIf runs the checks and stops; the
# journal (state.json) lets a failed install resume where it stopped.
# Dot-source EPS-SqlStore, EPS-Graph, EPS-Arm, EPS-Scheduler first.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'EPS-ArmList.ps1')   # 2.1.125: Get-EpsArmList - every page of an ARM list
. (Join-Path $PSScriptRoot 'EPS-InstallWeb.ps1')   # the web app's steps (the sign-in front)
. (Join-Path $PSScriptRoot 'EPS-InstallNetwork.ps1')   # the private network install (NET-1) - used only with -PrivateNetwork
. (Join-Path $PSScriptRoot 'EPS-JobRename.ps1')   # NAMING-PROGRAMME-1: an older install's two jobs to the standard names (-RenameJobs)
. (Join-Path $PSScriptRoot 'EPS-DbInit.ps1')   # SEC-08: the database setup job caj-eps-dbinit (the job's run + the installer's side)
. (Join-Path $PSScriptRoot 'EPS-SqlAdminPersons.ps1')   # SUPPORT-APP-DB-1 (2.1.122): the Support app's PIM-for-Groups read at the install's end (reads only)
. (Join-Path $PSScriptRoot 'EPS-SupportQuery.ps1')   # PRIVATE-SUPPORT-READ-1 v2 (2.1.118): the support query's database side (+ the shared helper)
. (Join-Path $PSScriptRoot 'EPS-CustomerTrust.ps1')   # CUSTOMER-TRUST-LAYER-1 (2.1.111): the customer's own CA certificates, opt-in (off = nothing changes)
. (Join-Path $PSScriptRoot 'EPS-ImageUpdate.ps1')   # SHARED-IMAGE-JOB-MERGE-1 (2.1.123): Invardia's shared image-update job caj-eps-image-patch (made by the install and the updater)
$script:EpsApi = @{ rg = '2021-04-01'; mi = '2023-01-31'; law = '2022-10-01'; acr = '2023-07-01'; sql = '2021-11-01'; aca = '2025-01-01'; acajob = '2025-01-01'; st = '2023-05-01'; rbac = '2022-04-01'; prov = '2021-04-01'; sub = '2022-12-01' }
$script:EpsRole = @{ AcrPull = '7f951dda-4ed3-4680-a7ca-43fe172d538d'
    # SEC-AUDIT-1 S4 (2.0.9): the tick may only SEND to the job queues; the engine reads + deletes them (and KEDA counts)
    QueueSender = 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'; QueueProcessor = '8a0f0c08-91a1-4084-bc3d-661d67233fed'
    # Reader: KEDA reads the queue's properties to count its messages (found live 2026-11-01: 403 without it)
    QueueReader = '19e7f393-937e-4f77-808e-94535e297925'
    # UPLINK-1 (owner 2026-11-01 "Install's Key Vault"): the engine reads the ONE secret uplink-key, scoped to that secret
    KvSecretsUser = '4633458b-17de-408a-b874-0445c86b69e6'
    # UPDATER-1 phase 2: the updater identity on its own resource group (owner 2026-11-03 "Contributor, like SI/PIM")
    Contributor = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
    # OPEN-15 (owner 6479e15b 2026-11-06 "Yes, Reader on that one app"): the engine reads the RUNNING web app ca-eps-web
    # (which sign-in front it runs) for the heartbeat - Reader on that one container app, nothing else in Azure
    Reader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7' }
$script:EpsUplinkSecret = 'uplink-key'

function Grant-EpsUplinkKeyAccess {
    <#
      UPLINK-1: the engine identity Key Vault Secrets User on the secret uplink-key ONLY (the scope is the secret's
      resource id, never the vault) - and only when the secret exists: Invardia writes the key; the install never creates
      the secret and never reads its value (an ARM read of a secret carries no value). No secret = nothing granted, the
      uplink stays disabled; a later run of the install grants it once the key is there. @{ Granted; Reason }.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $sub = "/subscriptions/$($Ctx.SubscriptionId)"
    $secret = "$sub/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)/secrets/$($script:EpsUplinkSecret)"
    $s = Invoke-EpsArm -Path $secret -ApiVersion $script:EpsWeb.KvApi -AllowNotFound
    # INSTALL-PRO (2.0.86) + PRO-COMMUNITY-SAME (2026-11-11): EVERY install - Pro and Community the same way - creates the
    # key slot holding 'pending' (NOT a key: the uplink treats it as none) so the engine's read grant exists from the start;
    # the update job replaces the value when it claims the key (LIC-01); the grant stays.
    if (-not $s) {
        Invoke-EpsWithRetry { [void](Invoke-EpsArm -Method PUT -Path $secret -ApiVersion $script:EpsWeb.KvApi -Body @{ properties = @{ value = 'pending'; contentType = 'text/plain' } }) }
        $s = Invoke-EpsArm -Path $secret -ApiVersion $script:EpsWeb.KvApi -AllowNotFound
    }
    if (-not $s) { return @{ Granted = $false; Reason = "no secret $($script:EpsUplinkSecret) in $($n.KeyVault) yet: the uplink stays disabled until Invardia writes it (then run the install again)" } }
    Invoke-EpsWithRetry { Add-EpsRoleAssignment -Scope $secret -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.KvSecretsUser)" -PrincipalId $Ctx.Identities.EngineIdentity.PrincipalId }
    # OPEN-01 (framework SUPPORT ACCESS): the support-access job (as id-eps-dbinit) asks Invardia for the consent itself with
    # the same key - the same secret only
    if ($Ctx.Identities.DbInitIdentity.PrincipalId) { Invoke-EpsWithRetry { Add-EpsRoleAssignment -Scope $secret -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.KvSecretsUser)" -PrincipalId $Ctx.Identities.DbInitIdentity.PrincipalId } }
    @{ Granted = $true; Reason = "$($n.EngineIdentity)$(if ($Ctx.Identities.DbInitIdentity.PrincipalId) { " and $($n.DbInitIdentity)" }) may read the secret $($script:EpsUplinkSecret) (and nothing else in the vault)" }
}
# the engine's rights (the security pack lists the same): Graph app roles by VALUE (ids resolved from the tenant)
# SEC-02-GRAPH (owner e48f195e, 2026-11-07, 2.0.99): READ users and devices always; the WRITE rights only while a feature
# that writes is on ($script:EpsEngineGraphWriteRoles, Get-EpsGraphWriteNeed) - granted / removed by the install's graph step
$script:EpsEngineGraphWriteRoles = @('User.ReadWrite.All', 'Device.ReadWrite.All')
$script:EpsEngineGraphRoles = @('User.Read.All', 'Device.Read.All', 'GroupMember.Read.All', 'Organization.Read.All', 'AuditLog.Read.All', 'Policy.Read.All', 'RoleManagement.Read.Directory', 'DeviceManagementManagedDevices.Read.All', 'Application.Read.All', 'Policy.ReadWrite.ConditionalAccess', 'Group.ReadWrite.All', 'AdministrativeUnit.ReadWrite.All', 'PrivilegedEligibilitySchedule.Read.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup', 'UserAuthenticationMethod.Read.All', 'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All', 'DeviceManagementServiceConfig.Read.All', 'DeviceManagementScripts.Read.All')   # DeviceManagement*.Read.All: TARGETING PACKAGES (2.1.94), the Intune policies / apps / scripts / enrollment profiles and their assignments + filters, READ ONLY, 'always' (owner 2026-12-06 decision, RIGHTS-1 pt 8; writes stay per-operation delegated, never standing)   # PrivilegedEligibility/AssignmentSchedule.Read.AzureADGroup: the identity report's admins through PIM for Groups; UserAuthenticationMethod.Read.All: the per-user sign-in methods, as SI - all READ ONLY (owner 2026-11-09 direct: 'Both, as SI (Recommended)')   # ~~Policy.ReadWrite.AuthenticationMethod (2.0.82)~~ - not a standing right since 2.1.156: every sign-in method write is granted for that one change ($script:EpsEngineRetiredGraphRoles below). Group.ReadWrite.All + AdministrativeUnit.ReadWrite.All: CA-GROUPS (2.0.81), the groups the policies use and their administrative units - created and changed only from a SuperAdmin's request, applied by the engine (owner 2026-11-05: 'Yes, Group.ReadWrite.All')   # Policy.ReadWrite.ConditionalAccess: CA-LIFECYCLE, the stage buttons - a SuperAdmin moves ONE adopted policy ONE stage, applied by the engine from his request; nothing else writes a policy (owner 2026-11-03: 'Write on approval')   # Application.Read.All: application names in the CA documentation, READ ONLY (owner 2026-11-01: "Grant Application.Read.All")   # Policy + RoleManagement: the CA Policy Analyzer, READ ONLY (it never writes a policy); DeviceManagementManagedDevices: the identity report's Intune devices, read only (owner 2026-10-31: "Yes, add both")   # AuditLog: the tamper monitor's "who"
# framework §4.5 SQL-ADMIN-GROUP G5 (Invardia, DECIDED 2026-11-05; the owner: "both setup and upd"): the UPDATER identity's
# Graph application roles - exactly these three, granted by THIS setup code, kept by the update job (it converges and
# renews the database setup identity's membership of the role-assignable SQL admin group through PIM for Groups, G2-G4).
# NEVER RoleManagement.ReadWrite.Directory (G5: the PIM-for-Groups rights alone add and read back a member - SI at JBH).
# GroupMember.Read.All (read only, G5 as changed 2026-11-05): reading the membership back is refused without it.
# Not left out by -ExcludeGraphRole: G5 is binding for every product.
# 2.1.38 framework G5a (Invardia 2026-11-15, review G point 1; owner: least privilege is critical): the STANDING updater
# holds NO PIM-for-Groups write and no schedule read - id-eps-dbinit is a DIRECT PERMANENT member of the role-assignable
# SQL admin group, set by the install; the updater only READS the membership and reports drift (Invardia re-converges it).
$script:EpsUpdaterGraphRoles = @('GroupMember.Read.All', 'Application.Read.All')   # framework G5a 8189d376: no PIM policy read either (a direct permanent member has none)
$script:EpsUpdaterNeverGraphRoles = @('PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup', 'PrivilegedAssignmentSchedule.Read.AzureADGroup', 'RoleManagementPolicy.Read.AzureADGroup', 'RoleManagement.ReadWrite.Directory')
# SECAUDIT-1a (Invardia ruling 2026-11-07) gave the updater Application.ReadWrite.OwnedBy to keep the registration it owns current.
# 2.1.35 (review G point 2, Invardia 2026-11-14): DROPPED with Microsoft's built-in sign-in - the updater only READS the
# registration now (Sync-EpsWebRegistrationAsOwner); the install run makes its settings. Not granted any more; an install
# that still holds it reports it as held outside the list (removed at internal by Invardia support).
$script:EpsUpdaterOwnerGraphRole = @()
function Get-EpsEngineGraphRoles {
    # the engine's Graph roles minus any the approver left out (-ExcludeGraphRole): a role not approved is never granted;
    # the feature that needs it reports its data as unavailable (e.g. Teams_Room_Like without Organization.Read.All)
    param($Ctx) @($script:EpsEngineGraphRoles | Where-Object { @($Ctx.ExcludeGraphRoles) -notcontains $_ })
}

# ---- 2.1.156 RETIRED-RIGHT: a standing right this version no longer lists - KEPT where an install holds it, removed nowhere ----
# Security lane, Invardia decision (b) 2026-12-18, changed the same day: Policy.ReadWrite.AuthenticationMethod is no longer a
# STANDING engine right. The install does not grant it; a change of the authentication methods policy (Authentication registration,
# registration waves; the passkey strengths as in 2.1.155) waits on Pending changes for a write grant for that ONE change. The other
# strengths are written as in 2.1.155: Microsoft Graph takes Policy.ReadWrite.ConditionalAccess for them. The owner's rule (RIGHTS-WARN-1): "never remove a right before its replacement is proven
# working at that install" - and while the old grant is held, a change proves nothing (Graph keeps ONE assignment per identity and
# right: the old grant does the work). So this version removes it nowhere: an install that holds it keeps it, and a line says so.
$script:EpsEngineRetiredGraphRoles = @(
    @{ Right = 'Policy.ReadWrite.AuthenticationMethod'; Since = '2.1.156' }
)
# The Graph rights a person (or Invardia support) grants the engine for ONE prepared change and takes away after it: a FIXED list,
# asked for BY NAME only (Grant-EpsEnginePermissions.ps1 -GraphPermission <name>, and -Remove). Never granted or removed by the
# install, by the update or by a run of that script that names no right.
# (2.1.157: + the pass right and the four Intune write rights - the same names as engine/rights/eps-rights.json perChangeRights, held by a test)
$script:EpsEnginePerChangeGraphRoles = @('Policy.ReadWrite.AuthenticationMethod', 'UserAuthMethod-TAP.ReadWrite.All', 'DeviceManagementConfiguration.ReadWrite.All', 'DeviceManagementScripts.ReadWrite.All', 'DeviceManagementServiceConfig.ReadWrite.All', 'DeviceManagementApps.ReadWrite.All')

function Get-EpsRetiredRightPlan {
    <# PURE. Per retired right, from -Held = the Graph rights the engine holds now ($null = not read):
       Action: keep (held) | none (not held) | unknown (rights not read). NEVER a removal. -> rows @{ Right; Action; Warn; Line } #>
    param($Held, [object[]]$Retired = $script:EpsEngineRetiredGraphRoles)
    foreach ($r in @($Retired | Where-Object { $_ })) {
        $nm = "$($r.Right)"
        if ($null -eq $Held) { [pscustomobject]@{ Right = $nm; Action = 'unknown'; Warn = $true; Line = "WARNING $nm is no longer a standing right (each change is granted on its own since $($r.Since)); the engine's rights could not be read - nothing is removed" }; continue }
        if (@($Held) -notcontains $nm) { [pscustomobject]@{ Right = $nm; Action = 'none'; Warn = $false; Line = "$nm is not held (each change is granted on its own since $($r.Since))" }; continue }
        [pscustomobject]@{ Right = $nm; Action = 'keep'; Warn = $true; Line = "WARNING $nm is no longer a standing right (each change is granted on its own since $($r.Since)), but this installation still has it and it is KEPT - this version removes it nowhere, and nothing is stopped" }
    }
}

function Invoke-EpsRetiredRightsCheck {
    <# The update job, EVERY run (as the updater identity: Graph READ + ARM read): reads whether the engine still holds a retired
       right and SAYS that it is kept. It removes nothing and never throws. -> @{ Lines; Rows } #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $mi = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.EngineIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound
        $held = $null
        if ("$($mi.properties.principalId)") {
            $held = @(Read-EpsGraphHeldRights -ObjectId "$($mi.properties.principalId)")   # 2.1.158: every page with its list, else not read
        }
    } catch { $held = $null }
    $rows = @(Get-EpsRetiredRightPlan -Held $held)
    @{ Lines = @($rows | ForEach-Object Line); Rows = $rows; Held = $held }
}
$script:EpsExchangeAppId = '00000002-0000-0ff1-ce00-000000000000'      # Office 365 Exchange Online
$script:EpsExchangeRecipientAdminRole = '31392ffb-586c-42d1-9346-e59415a2cc4e'   # Entra role template: Exchange Recipient Administrator

# Installer rule 9 (framework §0; EPS's live private proof 2026-11-03: westeurope, the default, refused every new resource
# in a test subscription - RequestDisallowedByAzure "The selected region is currently not accepting new customers"): the
# preflight asks ARM to VALIDATE one small resource in the chosen region - nothing is created. The regions offered instead.
$script:EpsRegionAlternatives = @('northeurope', 'swedencentral', 'westeurope', 'germanywestcentral', 'francecentral', 'uksouth', 'norwayeast')

function Get-EpsRegionCheckTemplate {
    # PURE. The template the region check validates (Invardia's spec, proven live by PIM 2026-11-03): one minimal resource
    # per service EntraPolicySuite creates, each in the region (SQL in -SqlLocation when given). Names are throwaway.
    param([Parameter(Mandatory)][string]$Location, [string]$SqlLocation, [string]$TenantId = '00000000-0000-0000-0000-000000000000')
    $x = ([guid]::NewGuid().ToString('N')).Substring(0, 8)
    @{ '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'; contentVersion = '1.0.0.0'; resources = @(
        @{ type = 'Microsoft.ManagedIdentity/userAssignedIdentities'; apiVersion = '2023-01-31'; name = "id-eps-rc-$x"; location = $Location }
        # the SAME settings the install's real storage account gets (2.0.39 live: a customer policy 'Storage Account to use the latest
        # TLS version' refused the bare one, so the check said nothing) - a policy that the real one passes passes the check too
        @{ type = 'Microsoft.Storage/storageAccounts'; apiVersion = '2023-01-01'; name = "stepsrc$x"; location = $Location; kind = 'StorageV2'; sku = @{ name = 'Standard_LRS' }
           properties = @{ allowSharedKeyAccess = $false; minimumTlsVersion = 'TLS1_2'; allowBlobPublicAccess = $false; supportsHttpsTrafficOnly = $true; defaultToOAuthAuthentication = $true } }
        @{ type = 'Microsoft.App/managedEnvironments'; apiVersion = '2025-01-01'; name = "cae-eps-rc-$x"; location = $Location; properties = @{} }
        @{ type = 'Microsoft.ContainerRegistry/registries'; apiVersion = '2023-07-01'; name = "acrepsrc$x"; location = $Location; sku = @{ name = 'Basic' }; properties = @{} }
        @{ type = 'Microsoft.Sql/servers'; apiVersion = '2023-08-01-preview'; name = "sql-eps-rc-$x"; location = $(if ($SqlLocation) { $SqlLocation } else { $Location })
           properties = @{ minimalTlsVersion = '1.2'; administrators = @{ administratorType = 'ActiveDirectory'; azureADOnlyAuthentication = $true; principalType = 'Group'; login = 'eps-region-check'; sid = '00000000-0000-0000-0000-000000000001'; tenantId = $TenantId } } }) }
}

# INS-06 / INS-07 (Invardia review 2026-11-07, 2.0.99): before anything is made, the person's roles and the region's
# quotas. A DEFINITE miss stops the install (all of them in one list, nothing made); a value that cannot be read is a
# note and the install goes on (Azure / Graph decide then) - never a stop on a guess.
$script:EpsAzureOwnerRole = '8e3af657-a8ff-443c-a75c-2fe8c4bcb635'
$script:EpsAzureUaaRole = '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9'
$script:EpsAzureRbacAdminRole = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168'
$script:EpsAzureContributorRole = 'b24988ac-6180-42a0-ab88-20f7382dd24c'
$script:EpsEntraGlobalAdmin = '62e90394-69f5-4237-9190-012177145e10'
$script:EpsEntraPrivRoleAdmin = 'e8611ab8-c189-46e8-94e1-60213ab1f814'

function Get-EpsInstallRoleVerdict {
    <# PURE. The role definition ids the person holds at the install's scope + the Entra role template ids (active) ->
       @{ Azure = ok | missing | unknown; Entra = ok | missing | unknown | n/a; Missing = @(); Notes = @() }.
       Azure: Owner, or Contributor + (User Access Administrator or Role Based Access Control Administrator) - the install
       creates resources AND role assignments. Entra: Global Administrator or Privileged Role Administrator, ACTIVE (a
       PIM-eligible role must be activated first) - it grants application permissions. An application (the Support app)
       has no Entra role: its Graph permissions decide (n/a). $null = not readable. #>
    param([AllowNull()][string[]]$AzureRoles, [AllowNull()][string[]]$EntraRoles, [string]$Scope = 'the subscription', [bool]$IsApplication = $false)
    $out = @{ Azure = 'unknown'; Entra = 'unknown'; Missing = [System.Collections.Generic.List[string]]::new(); Notes = [System.Collections.Generic.List[string]]::new() }
    $ids = { param($x) @($x | ForEach-Object { ("$_" -split '/')[-1].ToLowerInvariant() }) }
    if ($null -eq $AzureRoles) { $out.Notes.Add("your Azure roles on $Scope could not be read - the install goes on; Azure refuses a step you may not do") }
    else {
        $a = & $ids $AzureRoles
        $ok = ($a -contains $script:EpsAzureOwnerRole) -or (($a -contains $script:EpsAzureContributorRole) -and (($a -contains $script:EpsAzureUaaRole) -or ($a -contains $script:EpsAzureRbacAdminRole)))
        $out.Azure = if ($ok) { 'ok' } else { 'missing' }
        $msg = "Owner on $Scope (or Contributor + User Access Administrator): the install creates resources and gives its identities their roles"
        # an application (the Support app) may hold a custom role that covers it: a note, never a stop
        if (-not $ok) { if ($IsApplication) { $out.Notes.Add("the application has none of the standard roles for: $msg - the install goes on; Azure refuses a step it may not do") } else { $out.Missing.Add($msg) } }
    }
    if ($IsApplication) { $out.Entra = 'n/a'; $out.Notes.Add('signed in as an application: its Graph permissions decide what it may grant (no Entra role is checked)') }
    elseif ($null -eq $EntraRoles) { $out.Notes.Add('your Entra roles could not be read - the install goes on; Entra refuses a grant you may not make') }
    else {
        $e = & $ids $EntraRoles
        $ok = ($e -contains $script:EpsEntraGlobalAdmin) -or ($e -contains $script:EpsEntraPrivRoleAdmin)
        $out.Entra = if ($ok) { 'ok' } else { 'missing' }
        if (-not $ok) { $out.Missing.Add('Global Administrator or Privileged Role Administrator in Entra, ACTIVE (activate it in PIM first if it is eligible): the install grants its identities their Microsoft Graph permissions') }
    }
    $out
}

function Get-EpsInstallQuotaVerdict {
    <# PURE. Usage rows @(@{ What; Current; Limit; Needed }) -> @{ Missing; Notes }. A row whose numbers cannot be read is
       a note; Current + Needed above Limit is a miss with the numbers. #>
    param([AllowNull()][object[]]$Rows, [string]$Location = '')
    $out = @{ Missing = [System.Collections.Generic.List[string]]::new(); Notes = [System.Collections.Generic.List[string]]::new() }
    foreach ($r in @($Rows | Where-Object { $_ })) {
        $c = 0.0; $l = 0.0
        if (-not [double]::TryParse("$($r.Current)", [ref]$c) -or -not [double]::TryParse("$($r.Limit)", [ref]$l) -or $l -le 0) { $out.Notes.Add("$($r.What) in $Location could not be read - the install goes on"); continue }
        $n = if ($r.Needed) { [double]$r.Needed } else { 1 }
        if ($c + $n -gt $l) { $out.Missing.Add("$($r.What) in $Location`: $c of $l used, the install needs $n more - ask Microsoft for a higher quota or choose another region") }
    }
    $out
}

function Test-EpsInstallPreflight {
    <# The person's roles and the region's quotas, read now (Test-EpsInstallPreflight -Ctx). Seams: -Arm { param($Path, $Api) },
       -Graph { param($Path) }. Read only. @{ Missing; Notes } - the caller stops on Missing. #>
    param([Parameter(Mandatory)]$Ctx, [bool]$RgOnly = $false, [string]$ResourceGroup = '', [scriptblock]$Arm, [scriptblock]$Graph)
    if (-not $Arm) { $Arm = { param($p, $v) Invoke-EpsArm -Path $p -ApiVersion $v -AllowNotFound -MaxRetry 1 } }   # a check: one retry, then a note
    if (-not $Graph) { $Graph = { param($p) @(Invoke-EpsGraph -Path $p -All -MaxRetry 1) } }
    $sub = "/subscriptions/$($Ctx.SubscriptionId)"
    $scopePath = if ($RgOnly -and $ResourceGroup) { "$sub/resourceGroups/$ResourceGroup" } else { $sub }
    $oid = "$($Ctx.Person.ObjectId)"
    $isApp = "$($Ctx.Person.PrincipalType)" -in 'ServicePrincipal', 'Application'
    $az = $null
    if ($oid -match '^[0-9a-fA-F-]{36}$') {
        try {
            $ra = & $Arm "$scopePath/providers/Microsoft.Authorization/roleAssignments?`$filter=assignedTo('$oid')" '2022-04-01'
            # no answer (404 / not readable) = unknown, never "no roles"
            $hasV = $ra -and (($ra -is [System.Collections.IDictionary] -and $ra.Contains('value')) -or $ra.PSObject.Properties['value'])
            $az = if ($hasV) { @($ra.value | ForEach-Object { "$($_.properties.roleDefinitionId)" }) } else { $null }
        } catch { $az = $null }
    }
    $en = $null
    if (-not $isApp) { try { $en = @(& $Graph 'me/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId' | ForEach-Object { "$($_.roleTemplateId)" }) } catch { $en = $null } }
    $rv = Get-EpsInstallRoleVerdict -AzureRoles $az -EntraRoles $en -Scope $(if ($RgOnly) { "resource group $ResourceGroup" } else { 'the subscription' }) -IsApplication $isApp
    # quotas: only for what this run would CREATE (an existing environment / server needs none)
    $rows = [System.Collections.Generic.List[object]]::new()
    $n = $Ctx.Names; $rgp = "$sub/resourceGroups/$ResourceGroup"
    $envThere = try { [bool](& $Arm "$rgp/providers/Microsoft.App/managedEnvironments/$($n.Environment)" '2025-01-01') } catch { $false }
    if (-not $envThere) {
        try {
            $u = @((& $Arm "$sub/providers/Microsoft.App/locations/$($Ctx.Location)/usages" '2025-01-01').value | Where-Object { "$($_.name.value)" -match '(?i)ManagedEnvironmentCount' })[0]
            $rows.Add(@{ What = 'Container Apps environments'; Current = $(if ($u) { $u.currentValue }); Limit = $(if ($u) { $u.limit }); Needed = 1 })
        } catch { $rows.Add(@{ What = 'Container Apps environments'; Current = $null; Limit = $null }) }
    }
    $sqlLoc = if ($Ctx.SqlLocation) { $Ctx.SqlLocation } else { $Ctx.Location }
    $sqlThere = try { [bool](& $Arm "$rgp/providers/Microsoft.Sql/servers/$($n.SqlServer)" '2023-08-01-preview') } catch { $false }
    if (-not $sqlThere) {
        try {
            $q = @((& $Arm "$sub/providers/Microsoft.Sql/locations/$sqlLoc/usages" '2021-11-01').value | Where-Object { "$($_.name)" -match '(?i)^ServerQuota$' })[0]
            $rows.Add(@{ What = 'SQL servers'; Current = $(if ($q) { $q.properties.currentValue }); Limit = $(if ($q) { $q.properties.limit }); Needed = 1 })
        } catch { $rows.Add(@{ What = 'SQL servers'; Current = $null; Limit = $null }) }
    }
    $qv = Get-EpsInstallQuotaVerdict -Rows $rows -Location $Ctx.Location
    @{ Missing = @($rv.Missing) + @($qv.Missing); Notes = @($rv.Notes) + @($qv.Notes); Azure = $rv.Azure; Entra = $rv.Entra }
}

function Test-EpsRegionAccepts {
    <#
      Installer rule 9: does -Location accept new resources in this subscription? ARM's deployment VALIDATE - nothing is
      made: with the resource group there, the services' minimal resources in it (Get-EpsRegionCheckTemplate); else the
      resource group itself at subscription scope. Refused = RequestDisallowedByAzure in error.code or ANY details[].code
      (Azure nests it - read the raw answer, not Invoke-EpsArm's one-line error).
      Returns @{ Accepts = $true | $false | $null (not known - never a stop); Reason }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Location, [string]$SqlLocation, [string]$TenantId, [switch]$ResourceGroupExists)
    $name = "eps-region-check-$(([guid]::NewGuid().ToString('N')).Substring(0, 6))"
    if ($ResourceGroupExists) {
        $path = "subscriptions/$SubscriptionId/resourcegroups/$ResourceGroup/providers/Microsoft.Resources/deployments/$name/validate"
        $body = @{ properties = @{ mode = 'Incremental'; template = (Get-EpsRegionCheckTemplate -Location $Location -SqlLocation $SqlLocation -TenantId $(if ($TenantId) { $TenantId } else { '00000000-0000-0000-0000-000000000000' })) } }
    } else {
        $path = "subscriptions/$SubscriptionId/providers/Microsoft.Resources/deployments/$name/validate"
        # RULE9-NEW-RG (the NET-1 re-run 2026-11-03; framework rule 9 corrected): a resource group ALONE validates 200 even in a
        # refused region - Azure refuses per RESOURCE. So the subscription-scope template carries the resource group AND a
        # nested deployment into it holding the services' minimal resources (SI's form, proven live the same day).
        $inner = Get-EpsRegionCheckTemplate -Location $Location -SqlLocation $SqlLocation -TenantId $(if ($TenantId) { $TenantId } else { '00000000-0000-0000-0000-000000000000' })
        $body = @{ location = $Location; properties = @{ mode = 'Incremental'; template = @{ '$schema' = 'https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#'; contentVersion = '1.0.0.0'
            resources = @(
                @{ type = 'Microsoft.Resources/resourceGroups'; apiVersion = '2021-04-01'; name = $ResourceGroup; location = $Location }
                @{ type = 'Microsoft.Resources/deployments'; apiVersion = '2021-04-01'; name = 'eps-region-check-services'; resourceGroup = $ResourceGroup
                   dependsOn = @("[resourceId('Microsoft.Resources/resourceGroups', '$ResourceGroup')]"); properties = @{ mode = 'Incremental'; template = $inner } }) } } }
    }
    try {
        $r = & $script:EpsHttp 'POST' "$script:EpsArmRoot/$path`?api-version=2021-04-01" @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" } ($body | ConvertTo-Json -Depth 30 -Compress)
    } catch { return @{ Accepts = $null; Reason = "not checked: $($_.Exception.Message)" } }
    if ([int]$r.Status -ge 200 -and [int]$r.Status -lt 300) { return @{ Accepts = $true; Reason = 'validated' } }
    $err = try { ("$($r.Body)" | ConvertFrom-Json).error } catch { $null }
    $codes = [System.Collections.Generic.List[string]]::new(); $msgs = [System.Collections.Generic.List[string]]::new()
    $policies = [System.Collections.Generic.List[string]]::new()
    $walk = { param($x) if (-not $x) { return }; if ($x.code) { $codes.Add("$($x.code)") }; if ($x.message) { $msgs.Add("$($x.message)") }
        foreach ($ai in @($x.additionalInfo)) { $n = "$($ai.info.policyAssignmentDisplayName)"; if (-not $n) { $n = "$($ai.info.policyAssignmentName)" }; if ($n -and -not $policies.Contains($n)) { $policies.Add($n) } }
        foreach ($d in @($x.details)) { & $walk $d } }
    & $walk $err
    if ($codes -contains 'RequestDisallowedByAzure' -or (@($msgs) -join ' ') -match '(?i)not accepting new customers') {
        return @{ Accepts = $false; Reason = "$(@($msgs | Where-Object { $_ -match '(?i)not accepting|disallowed' })[0])" }
    }
    # REGION-CHECK-POLICY (the 2.0.38 internal deploy): an Azure Policy refused the check's throwaway resources - said in
    # plain words, the policy named when Azure names it. Never a stop: the real resources may comply where these did not.
    if ($codes -contains 'RequestDisallowedByPolicy' -or (@($msgs) -join ' ') -match '(?i)policy violation') {
        return @{ Accepts = $null; Reason = "not checked: an Azure Policy in your subscription refuses the check's test resources$(if ($policies.Count) { " ($($policies -join ', '))" })" }
    }
    @{ Accepts = $null; Reason = "not checked: HTTP $($r.Status) $(@($codes)[0]) $(@($msgs)[0])".Trim() }
}
$script:EpsDefaultResourceGroup = 'rg-eps'                    # framework §5.5 (owner 2026-11-04, OPEN-30): new installs
$script:EpsLegacyResourceGroup = 'rg-entrapolicysuite'        # installs made before 2.0.55 - they keep it

function Get-EpsInstallId {
    # PURE. The install id (framework §5.5, PIM's Get-PimInstallDerivedId): 'eps-' + 12 hex characters of the SHA-256 of
    # tenant | subscription | resource group (lower case). The same answers give the same id - a re-run and a resume find
    # the same names; another resource group gives another id.
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $h = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(("{0}|{1}|{2}" -f "$TenantId".Trim(), "$SubscriptionId".Trim(), "$ResourceGroup".Trim()).ToLowerInvariant()))
    'eps-' + (-join ($h[0..5] | ForEach-Object { $_.ToString('x2') }))
}

function Get-EpsInstallToken {
    # PURE. The name token of globally unique names (framework §5.5, PIM's Get-PimInstallToken): hex characters of the
    # SHA-256 of the install id. GLOBAL-NAME-TOKEN-1 (framework §12.11d, owner 2026-12-04; EPS 2.1.89): 12 hex (48 bits)
    # for every NEW install; an install made with 6 hex (2.0.55 - 2.1.88) keeps its 6 (-Length 6, found by
    # Resolve-EpsInstallNames). The 6-hex token is the first 6 characters of the 12-hex one (the same hash).
    param([Parameter(Mandatory)][string]$InstallId, [ValidateSet(6, 12)][int]$Length = 12)
    $h = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$InstallId".Trim().ToLowerInvariant()))
    -join ($h[0..($Length / 2 - 1)] | ForEach-Object { $_.ToString('x2') })
}

# GLOBAL-NAME-TOKEN-1: the globally unique names a token is read from, in the order the install creates them (the registry
# is the first one, step 'registry'); a half-done install has at least one of them when it made any
$script:EpsTokenedResources = @(
    @{ Type = 'Microsoft.ContainerRegistry/registries'; Api = '2023-07-01'; Name = { param($t) "acreps$t" } }
    @{ Type = 'Microsoft.Sql/servers'; Api = '2021-11-01'; Name = { param($t) "sql-eps-$t" } }
    @{ Type = 'Microsoft.Storage/storageAccounts'; Api = '2023-05-01'; Name = { param($t) "steps$t" } }
    @{ Type = 'Microsoft.KeyVault/vaults'; Api = '2023-07-01'; Name = { param($t) "kv-eps-$t" } })
$script:EpsResolvedTokens = @{}   # per process: a token FOUND in a resource group is not read again (a miss is)

function Find-EpsInstallToken {
    <#
      GLOBAL-NAME-TOKEN-1 (framework §12.11d point 2): the token an EXISTING or half-done install already uses in its
      resource group - its 6-hex token (made 2.0.55 - 2.1.88) wins when any of its globally unique resources is there
      (registry, SQL server, storage, Key Vault), else the 12-hex one when any of those is there; nothing there = '' (a new
      install: 12 hex). Reads only (GETs, 404 = not there). -> @{ Token; Length; Found (the resource that decided, '' = none) }
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $iid = Get-EpsInstallId -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $key = "$iid".ToLowerInvariant()
    if ($script:EpsResolvedTokens.ContainsKey($key)) { return $script:EpsResolvedTokens[$key] }
    foreach ($len in 6, 12) {
        $t = Get-EpsInstallToken -InstallId $iid -Length $len
        foreach ($r in $script:EpsTokenedResources) {
            $nm = & $r.Name $t
            if (Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/$($r.Type)/$nm" -ApiVersion $r.Api -AllowNotFound) {
                $hit = @{ Token = $t; Length = $len; Found = $nm }
                $script:EpsResolvedTokens[$key] = $hit
                return $hit
            }
        }
    }
    @{ Token = ''; Length = 12; Found = '' }
}

function Get-EpsNameTakenAdvice {
    <#
      PURE. GLOBAL-NAME-TOKEN-1 point 3: a create of a globally unique name that Azure refused because the name is TAKEN
      (another company has it) or HELD (Azure keeps a just-deleted or just-failed name for a while) - said in plain words
      with the way out, never a raw 409. -Kind: registry | sql | storage | keyvault; -Name; -Text: Azure's error text.
      $null = not a taken / held name (the caller shows Azure's error as before).
    #>
    param([Parameter(Mandatory)][ValidateSet('registry', 'sql', 'storage', 'keyvault')][string]$Kind, [Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Text = '')
    $t = "$Text"
    $taken = $t -match '(?i)AlreadyExists|already exists|already in use|NameNotAvailable|name is (already )?(taken|not available)|ServerNameAlreadyExists|StorageAccountAlreadyTaken|AlreadyInUse|VaultAlreadyExists|RegistryNameNotAvailable'
    $held = $t -match '(?i)InvalidResourceLocation|soft[- ]?deleted|in a deleted state|ConflictingServerOperation|recently deleted|being deleted|is not available.*deleted|ServerNameInUse'
    if (-not $taken -and -not $held) { return $null }
    $what = switch ($Kind) { 'registry' { 'container registry' } 'sql' { 'Azure SQL server' } 'storage' { 'storage account' } 'keyvault' { 'Key Vault' } }
    $way = switch ($Kind) {
        'keyvault' { "If it is this install's own deleted vault, recover it (Azure portal > Key Vaults > Manage deleted vaults) or wait until its purge date, then run the install again. If another organisation owns the name, install into another resource group (-ResourceGroup) - the names of a new resource group carry another token." }
        'sql' { "If this install created it a moment ago in another region (a failed or moved create), Azure holds the name for a while: run the install again later with the SAME -SqlLocation as the first try, or wait until Azure frees the name. If another organisation owns the name, install into another resource group (-ResourceGroup) - its names carry another token." }
        default { "If this install deleted it a moment ago, Azure may hold the name for a while: run the install again later. If another organisation owns the name, install into another resource group (-ResourceGroup) - the names of a new resource group carry another token." }
    }
    if ($held) { return "The $what name '$Name' is held by Azure (it was deleted or its create failed a moment ago, possibly in another region) - Azure frees it after a while. $way" }
    "The $what name '$Name' is already taken in Azure (these names are unique across ALL of Azure, not only your subscription). $way"
}

function Get-EpsLegacySuffix {
    # PURE. The suffix of an install made before 2.0.55: 8 hex characters of the SHA-256 of subscription | resource group
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $h = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$SubscriptionId|$ResourceGroup".ToLowerInvariant()))
    -join ($h[0..3] | ForEach-Object { $_.ToString('x2') })
}

function Get-EpsInstallSettingSeed {
    # PURE. WEBAPP-ONDEMAND-1 (2.1.89): the settings the install writes from its own parameters - only what the person SAID
    # (-WebAppAlwaysOn = Platform.WebAppAlwaysOn 'true'); nothing said = nothing written (the stored setting is kept)
    param([Parameter(Mandatory)]$Ctx)
    $s = @{}
    if ($Ctx.WebAppAlwaysOn -is [bool]) { $s['Platform.WebAppAlwaysOn'] = $(if ($Ctx.WebAppAlwaysOn) { 'true' } else { 'false' }) }
    $s
}

function Resolve-EpsInstallNames {
    <#
      The names of THIS install, read from Azure: an install made before 2.0.55 (its registry acreps<8 hex> is in the
      resource group) keeps every name it has (Azure cannot rename; owner 2026-11-04 "it is too late now for existing
      instal"); anything else gets the framework §5.5 names - GLOBAL-NAME-TOKEN-1 (2.1.89): with the token its globally
      unique resources already carry (6 hex for an install made 2.0.55 - 2.1.88, a half-done one too), else 12 hex for a
      new install (Find-EpsInstallToken). Reads only.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [switch]$Private)
    $old = "acreps$(Get-EpsLegacySuffix -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup)"
    $legacy = [bool](Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.ContainerRegistry/registries/$old" -ApiVersion '2023-07-01' -AllowNotFound)
    # NAMING-PROGRAMME-1: after the job rename (the old scheduler job gone, the new one there) the jobs have the standard names
    $std = $false
    if ($legacy) {
        $jp = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs"
        # the old job is deleted after the move (owner 2026-11-09: "it is approved to delete the old jobs and identities once the new are working"); a Manual old job also counts as moved
        $oldTick = Invoke-EpsArm -Path "$jp/caj-eps-tick" -ApiVersion '2025-01-01' -AllowNotFound
        $std = [bool](Invoke-EpsArm -Path "$jp/caj-eps-engine" -ApiVersion '2025-01-01' -AllowNotFound) -and (-not $oldTick -or "$($oldTick.properties.configuration.triggerType)" -eq 'Manual')
    }
    $tok = if ($legacy) { '' } else { "$((Find-EpsInstallToken -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup).Token)" }
    # DB-NAME-1 (framework RESOURCE-NAMING-1, owner 2026-11-30): a NEW install's database is sqldb-eps; an EXISTING install
    # keeps its database 'eps' (an install made before 2.0.55 always; a tokened one when its SQL server holds 'eps')
    $db = Get-EpsInstallDatabaseName -Legacy:$legacy -HasOldDatabase {
        if (-not $tok) { return $false }
        [bool](Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Sql/servers/sql-eps-$tok/databases/$($script:EpsLegacyDatabase)" -ApiVersion '2021-11-01' -AllowNotFound)
    }
    Get-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Private:$Private -Legacy:$legacy -StandardJobs:$std -Token $tok -Database $db
}

# UPLINK-ENROL (2.1.92): the update job's secret that carries an enrollment key to its first run (removed by that run)
$script:EpsEnrollmentSecretName = 'eps-enrollment-key'

# DB-NAME-1: the database name of an install made before 2.1.92 (kept) and of a new install
$script:EpsLegacyDatabase = 'eps'
$script:EpsNewDatabase = 'sqldb-eps'

function Get-EpsInstallDatabaseName {
    <#
      PURE (the probe is passed in). DB-NAME-1 (framework RESOURCE-NAMING-1, owner 2026-11-30 "sqldb-<product>"): the SQL
      database of THIS install. An install made before 2.0.55 (-Legacy) keeps 'eps' without a read; an install whose SQL
      server already holds the database 'eps' (-HasOldDatabase { } -> $true) keeps it (existing installs keep their Azure
      names); anything else - a new install, or a half-done one whose database was never made - gets 'sqldb-eps'. A failed
      probe throws (never a guess that would create a second, empty database next to the customer's data).
    #>
    param([switch]$Legacy, [scriptblock]$HasOldDatabase)
    if ($Legacy) { return $script:EpsLegacyDatabase }
    if ($HasOldDatabase -and [bool](& $HasOldDatabase)) { return $script:EpsLegacyDatabase }
    $script:EpsNewDatabase
}

function Resolve-EpsResourceGroup {
    <#
      The resource group when -ResourceGroup was not given: rg-eps for a new install (framework §5.5); an existing install
      in the old default rg-entrapolicysuite keeps it (a re-run never starts a second install next to it). Both there =
      ambiguous, refused. @{ Ok; Name; Reason }. Reads only; a resource group that cannot be read counts as not there.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId)
    $has = { param($n) try { [bool](Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$n" -ApiVersion '2021-04-01' -AllowNotFound) } catch { $false } }
    $new = & $has $script:EpsDefaultResourceGroup; $old = & $has $script:EpsLegacyResourceGroup
    if ($new -and $old) { return @{ Ok = $false; Reason = "both $($script:EpsDefaultResourceGroup) and $($script:EpsLegacyResourceGroup) exist in this subscription - say which install with -ResourceGroup" } }
    if ($old) { return @{ Ok = $true; Name = $script:EpsLegacyResourceGroup; Reason = "the existing install in $($script:EpsLegacyResourceGroup) keeps its resource group and names" } }
    @{ Ok = $true; Name = $script:EpsDefaultResourceGroup; Reason = '' }
}

function Get-EpsInstallNames {
    # One place for every name (framework §5.5, owner 2026-11-04 "love the pim method", OPEN-30): <type>-eps[-<purpose>];
    # globally unique names (registry, SQL server, storage, Key Vault) add the install's token - 12 hex characters of the
    # SHA-256 of the install id for a NEW install (GLOBAL-NAME-TOKEN-1, 2.1.89; Get-EpsInstallToken) - stable across re-runs
    # and resumes. -Token: the token the install already uses (Find-EpsInstallToken: 6 hex for an install made 2.0.55 -
    # 2.1.88; only a token of the install id itself is taken). -Legacy: an install made before 2.0.55 keeps its 8-hex suffix
    # of subscription + resource group (Resolve-EpsInstallNames decides from Azure). Every name stays in Azure's limits:
    # acreps+12 = 18 (5-50), sql-eps-+12 = 20 (1-63), steps+12 = 17 (3-24), kv-eps-+12 = 19 (3-24).
    # -Private (NET-1): the environment inside the network is cae-eps-vnet - a Container Apps environment cannot move
    # into a network, so a public install converted to private gets a NEW one (the public cae-eps is removed after the
    # inside check), and a new private install uses the same name, so both read the same afterwards.
    param([string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [switch]$Private, [switch]$Legacy,
          # NAMING-PROGRAMME-1: an older install whose two jobs were moved to the standard names keeps its other names (-Legacy)
          [switch]$StandardJobs,
          # GLOBAL-NAME-TOKEN-1: the token in use (6 or 12 hex of THIS install id); '' = a new install's 12 hex
          [AllowEmptyString()][string]$Token = '',
          # DB-NAME-1: the database Resolve-EpsInstallNames found ('' = 'eps' for -Legacy, 'sqldb-eps' for a new install)
          [ValidatePattern('^$|^[A-Za-z0-9_-]{1,128}$')][string]$Database = '')
    if ($Legacy) { $s = Get-EpsLegacySuffix -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup; $iid = '' }
    else {
        if (-not "$TenantId".Trim()) { throw 'Get-EpsInstallNames: -TenantId is needed for the names of a new install (or -Legacy for one made before 2.0.55)' }
        $iid = Get-EpsInstallId -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup; $s = Get-EpsInstallToken -InstallId $iid
        # only a token of THIS install id is ever taken (6 = its first 6 hex) - anything else is refused, never a foreign name
        $tk = "$Token".Trim().ToLowerInvariant()
        if ($tk) {
            if ($tk -cnotmatch '^([0-9a-f]{6}|[0-9a-f]{12})$' -or -not $s.StartsWith($tk)) { throw "Get-EpsInstallNames: the token '$Token' is not this install's (6 or 12 hex of its install id)" }
            $s = $tk
        }
    }
    [ordered]@{
        ResourceGroup = $ResourceGroup; Suffix = $s; InstallId = $iid; Legacy = [bool]$Legacy
        EngineIdentity = 'id-eps-engine'; WebIdentity = 'id-eps-web'
        # framework §5.5 (owner 2026-11-04 "do it the same way as pim"): the scheduler IS the engine - caj-eps-engine signs in
        # as id-eps-engine (PIM: one job, the engine's identity). The tick's SQL role (eps_schedule) and its queue Sender role
        # go to the engine identity.
        # 2.0.56 (THE IDENTITY MOVE, Invardia 2026-11-04): an older install's tick moves to the engine identity too; its old
        # id-eps-tick is removed by the step 'retiretick' only after verify proved the tick runs as the engine
        TickIdentity = 'id-eps-engine'; LegacyTickIdentity = $(if ($Legacy) { 'id-eps-tick' } else { '' })
        Logs = 'log-eps'; Registry = "acreps$s"; Image = 'eps-engine'
        SqlServer = "sql-eps-$s"; Database = $(if ($Database) { $Database } elseif ($Legacy) { $script:EpsLegacyDatabase } else { $script:EpsNewDatabase })
        Environment = $(if ($Private) { 'cae-eps-vnet' } else { 'cae-eps' }); PublicEnvironment = 'cae-eps'; Storage = "steps$s"
        # framework §5.5 THE AGREED LIST: the scheduler job is caj-eps-engine, the update job caj-eps-updater (an install made
        # before 2.0.55 keeps caj-eps-tick / caj-eps-update - Azure cannot rename a job)
        TickJob = $(if ($Legacy -and -not $StandardJobs) { 'caj-eps-tick' } else { 'caj-eps-engine' }); UpdateJob = $(if ($Legacy -and -not $StandardJobs) { 'caj-eps-update' } else { 'caj-eps-updater' })
        AgentPool = 'epspool'; InsideCheckJob = 'caj-eps-insidecheck'
        JobStarterRole = "EntraPolicySuite job starter ($ResourceGroup)"
        WebApp = 'ca-eps-web'; KeyVault = "kv-eps-$s"
        # IDENTITY names follow the standard (framework §12.11c, owner 2026-11-04 "all identity names must be renamed to align
        # to standard - we can not have different names except for azure resources"): a re-run renames an older one in place
        WebAppRegistration = 'Entra Policy Suite'; LegacyWebAppRegistration = "EntraPolicySuite ($ResourceGroup)"
        SqlAdminGroup = 'grp-eps-sql-admins'; LegacySqlAdminGroup = 'EntraPolicySuite SQL admins'
        # SEC-08 (framework §0, Invardia DESIGN ch 12): the database setup job and its own identity - the only member of
        # the SQL admin group the install puts there; dbinit is a standard purpose word (Invardia 2026-11-04)
        DbInitIdentity = 'id-eps-dbinit'; DbInitJob = 'caj-eps-dbinit'; SupportJob = 'caj-eps-support'   # OPEN-01: the support-access job runs as id-eps-dbinit
        # UPDATER-1 phase 2: the update job's own identity - Contributor on the resource group + AcrPull (owner 2026-11-03
        # "Contributor, like SI/PIM"); the engine identity keeps no Azure right
        UpdaterIdentity = 'id-eps-updater'
        # framework PRIVATE-SUPPORT-READ-1 v2 (owner decision 15f4b90b, 2.1.118): Invardia support's read path into an install -
        # the fixed job caj-eps-support-query from its own queue eps-support-query, its own identity id-eps-support-read (SELECT
        # on the epssupportread views + EXECUTE on the journal procedure + VIEW DEFINITION; nothing else). It replaces SUP-02's
        # caj-eps-supportread / id-eps-support (the old job is removed by the jobs step and the updater; its database role and
        # user by the database setup job)
        SupportReadIdentity = 'id-eps-support-read'; SupportReadJob = 'caj-eps-support-query'
        LegacySupportReadJob = 'caj-eps-supportread'; LegacySupportReadIdentity = 'id-eps-support'
    }
}

function Invoke-EpsRetireTickStep {
    <#
      THE IDENTITY MOVE (framework §5.5 / NAM-03, Invardia 2026-11-04; owner "do it the same way as pim"): an install made
      before 2.0.55 had its own scheduler identity id-eps-tick. Since 2.0.56 its tick job runs as id-eps-engine (the jobs
      step), the engine holds the tick's queue Sender role and SQL role (queues, sqlaccess) - and verify has run the tick
      that way. Only THEN is the old identity removed: its role assignments, its database user, the identity itself, each
      read back. Refused before verify, and while the scheduler job still uses it. A new install has nothing to remove.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names
    if (-not $n.LegacyTickIdentity) { return @{ Note = 'nothing to remove - the scheduler runs as the engine identity' } }
    if ($null -ne $Ctx.Completed -and -not @($Ctx.Completed).Contains('verify')) { throw "the old scheduler identity $($n.LegacyTickIdentity) is removed only after verify has run the tick as the engine" }
    $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    $miPath = "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.LegacyTickIdentity)"
    $mi = Invoke-EpsArm -Path $miPath -ApiVersion $script:EpsApi.mi -AllowNotFound
    if (-not $mi) { return @{ Note = "$($n.LegacyTickIdentity) is already gone" } }
    $job = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($n.TickJob)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
    if (@(@($job.identity.userAssignedIdentities.PSObject.Properties.Name) | Where-Object { "$_" -eq $miPath }).Count) { throw "the scheduler job $($n.TickJob) still signs in as $($n.LegacyTickIdentity) - not removed (run the install again: the jobs step moves it to $($n.EngineIdentity))" }
    # SQLADMIN-SUPPORT-NEVER-1 (2.1.147): signed in as the Support app the database user goes only through the job - checked before the first delete
    $mode = if (Test-EpsSignedInApp $Ctx.Person) { if ($Ctx.DbJob) { $Ctx.DbJob } else { Initialize-EpsSqlAdminGroup -Ctx $Ctx -NoCreate } }
    if ($mode -and -not $mode.Use) { throw (Get-EpsDbStepsAppLine -Job $n.DbInitJob -Identity $n.DbInitIdentity) }
    $principal = "$($mi.properties.principalId)"
    $mine = { @(@(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$principal'" -ApiVersion $script:EpsApi.rbac)) | Where-Object { "$($_.properties.principalId)" -eq $principal }) }
    $ras = & $mine
    foreach ($a in $ras) { [void](Invoke-EpsArm -Method DELETE -Path $a.id -ApiVersion $script:EpsApi.rbac -AllowNotFound) }
    $u = $n.LegacyTickIdentity
    if ($u -notmatch '^[A-Za-z0-9-]{1,128}$') { throw "unsafe database user name '$u'" }
    # SEC-08: the database user goes through the setup job when the job can run (it reads the removal back), else as the admin
    $mode = if ($Ctx.DbJob) { $Ctx.DbJob } else { Initialize-EpsSqlAdminGroup -Ctx $Ctx -NoCreate }
    if ($mode.Use) { [void](Invoke-EpsDbInitJob -Ctx $Ctx -Drop @($u)) }
    elseif ($Ctx.Network -and $Ctx.Network.Private) { throw "the database user $u of a private install is removed only INSIDE the network, through the job $($n.DbInitJob) - never from this machine; that job cannot be used here: $($mode.Why)" }   # IN-VNET-1
    else { Invoke-EpsSetupSql -Ctx $Ctx -Script "IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$u') DROP USER [$u];" }
    [void](Invoke-EpsArm -Method DELETE -Path $miPath -ApiVersion $script:EpsApi.mi -AllowNotFound)
    # read back: no role assignment of the old principal, no identity
    if (@(& $mine).Count) { throw "$u still holds $(@(& $mine).Count) role assignment(s) after the removal" }
    if (Invoke-EpsArm -Path $miPath -ApiVersion $script:EpsApi.mi -AllowNotFound) { throw "the identity $u still exists after the removal" }
    if (-not $Ctx.Renamed) { $Ctx.Renamed = [System.Collections.Generic.List[string]]::new() }
    $Ctx.Renamed.Add("identity move: $u removed - the scheduler runs as $($n.EngineIdentity) ($($ras.Count) role assignment(s), its database user, the identity; read back)")
    @{ Note = "$u removed ($($ras.Count) role assignment(s), its database user, the identity) - read back" }
}

$script:EpsSqlStartSku = @{ name = 'Standard'; tier = 'Standard'; capacity = 20 }; $script:EpsSqlStartMaxBytes = [int64]250 * 1024 * 1024 * 1024
function Get-EpsSqlTargetSize {
    # PURE. framework §0 SIZING, raise-only: no database / Basic / S0 -> S1 (Standard); anything else is kept as it is (a
    # size the customer or support set wins, its size limit too). A raised database gets at least 250 GB, never less than it had.
    # SIZING-1 b (2.1.92): -Pin = the database's invardia-sql-tier-pin; ANY non-empty pin keeps the tier - never raised to S1 -
    # except the shared floor (TENANT-SIZING-1 point 4): a pinned Basic goes to S0, and the size limit to at least 250 GB
    param($Current, [AllowEmptyString()][AllowNull()][string]$Pin = '')
    if ($Current -and "$Pin".Trim()) {
        $cur0 = [int64]0; [void][int64]::TryParse("$($Current.properties.maxSizeBytes)", [ref]$cur0)
        $obj0 = "$($Current.properties.currentServiceObjectiveName)"; if (-not $obj0) { $obj0 = "$($Current.sku.name)" }
        $sk0 = $Current.sku
        $basic = $obj0 -eq 'Basic' -or "$($sk0.tier)" -eq 'Basic'
        # a sku that cannot be read is never written over (the PUT then carries no sku)
        $s0 = if ($basic) { @{ name = 'Standard'; tier = 'Standard'; capacity = 10 } } elseif (-not "$($sk0.name)") { $null } else { $s = @{ name = "$($sk0.name)" }; if ("$($sk0.tier)") { $s.tier = "$($sk0.tier)" }; if ("$($sk0.capacity)") { $s.capacity = [int]$sk0.capacity }; if ("$($sk0.family)") { $s.family = "$($sk0.family)" }; $s }
        return @{ Sku = $s0; MaxSizeBytes = [math]::Max($cur0, $script:EpsSqlStartMaxBytes); Raised = $basic; Pinned = $true }
    }
    $sku = $Current.sku
    # ARM reports a DTU database as sku { name 'Standard', tier, capacity } (S0 = Standard / 10), never 'S0' - found live
    # at internal 2026-11-04 (2.0.57 read S0 as "another size" and kept it). The size is the service objective the
    # database runs (currentServiceObjectiveName), else the sku name, else a Standard sku's capacity.
    $objective = "$($Current.properties.currentServiceObjectiveName)"
    if (-not $objective -and $sku) { $objective = if ("$($sku.name)" -eq 'Standard' -and "$($sku.capacity)" -and [int]$sku.capacity -le 10) { 'S0' } else { "$($sku.name)" } }
    $keep = $sku -and $objective -and $objective -notin 'Basic', 'S0'
    $cur = [int64]0; if ($Current) { [void][int64]::TryParse("$($Current.properties.maxSizeBytes)", [ref]$cur) }
    @{ Sku = $(if ($keep) { $s = @{ name = "$($sku.name)" }; if ("$($sku.tier)") { $s.tier = "$($sku.tier)" }; if ("$($sku.capacity)") { $s.capacity = [int]$sku.capacity }; if ("$($sku.family)") { $s.family = "$($sku.family)" }; $s } else { $script:EpsSqlStartSku.Clone() })
       MaxSizeBytes = $(if ($keep -and $cur -gt 0) { $cur } else { [math]::Max($cur, $script:EpsSqlStartMaxBytes) }); Raised = -not $keep -and [bool]$Current }
}

function Get-EpsAcaJobResourceName {
    # PURE. A work job's Azure resource name from its KEY (the schedule's AcaJobName): the update job is named per install
    # (Names.UpdateJob), every other work job is its key.
    param([Parameter(Mandatory)]$Names, [Parameter(Mandatory)][string]$Key)
    if ($Key -eq 'caj-eps-update' -and $Names.UpdateJob) { return $Names.UpdateJob }
    $Key
}

function Get-EpsInstallSteps {
    # The order is load-bearing: identities before the registry (AcrPull), the registry before the image, the image and
    # SQL before the jobs (a job pins its image; its env names the database), the jobs before their role assignments.
    # -Private: the private network install's own order (Get-EpsPrivateInstallSteps); the public order is unchanged.
    param([switch]$Private)
    if ($Private) { return (Get-EpsPrivateInstallSteps) }
    @(
        [pscustomobject]@{ Id = 'resourcegroup'; Title = 'Resource group' }
        [pscustomobject]@{ Id = 'identities';    Title = 'Managed identities (engine, web app, database setup job, update job, support read job)' }
        [pscustomobject]@{ Id = 'logs';          Title = 'Log Analytics workspace' }
        [pscustomobject]@{ Id = 'registry';      Title = 'Container registry (Basic) + AcrPull for the identities' }
        [pscustomobject]@{ Id = 'image';         Title = 'The engine image, built in the registry' }
        # SEC-08: the SQL admin is a group holding the database setup job's identity - before the server names its admin
        [pscustomobject]@{ Id = 'sqladmins';     Title = 'The SQL admin group (grp-eps-sql-admins) with the database setup job''s identity in it' }
        [pscustomobject]@{ Id = 'sql';           Title = 'Azure SQL (Entra-only) + database' }
        [pscustomobject]@{ Id = 'environment';   Title = 'Container Apps environment' }
        # the job needs the image, the environment and SQL; it does what 'schema', 'sqlaccess' and 'webstate' did as the person
        [pscustomobject]@{ Id = 'database';      Title = 'The database, set up by the database setup job as its own identity: schema, one least-privilege role per identity, the sign-in front''s state, you as the first SuperAdmin' }
        [pscustomobject]@{ Id = 'queues';        Title = 'The job queues (storage, no shared key): the scheduler job may only send, the engine read' }
        # the registration BEFORE the jobs (2.0.18): the engine checks a person's signed request against the web app's
        # client id, so the engine jobs carry it (without it every GUI change was refused, fail closed)
        [pscustomobject]@{ Id = 'webregistration'; Title = 'The web sign-in registration (no secret; assignment required; you assigned)' }
        [pscustomobject]@{ Id = 'jobs';          Title = 'The scheduler job + work jobs' }
        [pscustomobject]@{ Id = 'jobstarter';    Title = 'The scheduler job may NOT start jobs (an older install''s job-starter role removed)' }
        [pscustomobject]@{ Id = 'graph';         Title = "The engine's Graph permissions" }
        [pscustomobject]@{ Id = 'exchange';      Title = "The engine's Exchange permission + role" }
        [pscustomobject]@{ Id = 'keyvault';      Title = "Key Vault (Invardia's uplink key; the web identity holds NO Key Vault right)" }
        [pscustomobject]@{ Id = 'frontimage';    Title = 'The sign-in front image - not used any more (Microsoft''s built-in sign-in, 2.1.35)' }
        [pscustomobject]@{ Id = 'webapp';        Title = 'The web app behind Microsoft''s built-in sign-in (no secret; the sign-in sessions in one blob container)' }
        [pscustomobject]@{ Id = 'verify';        Title = 'Verify: read everything back, run the scheduler job once' }
        [pscustomobject]@{ Id = 'retiretick';    Title = "An older install's separate scheduler identity removed - the scheduler runs as the engine" }
        [pscustomobject]@{ Id = 'renamejobs';    Title = "An older install's scheduler and update jobs moved to the standard names (only with -RenameJobs)" }
    )
}

function Get-EpsPrivateInstallSteps {
    <#
      The PRIVATE order (NET-1, DESIGN §2b) - load-bearing, each line for a reason:
      - the network right after the resource group (every endpoint and the environment need its subnets), then the
        privatelink zones (an endpoint's record is written into its zone);
      - each data resource is CREATED with public access off and gets its private endpoint + zone record IMMEDIATELY
        after it (registry, SQL, queues, Key Vault) - nothing data-side is reachable from the internet, not even during
        the install (customer policy may refuse a public Key Vault);
      - the web registration before the Key Vault (the vault step reads its facts); the environment (internal, in the
        apps subnet) and its own zone; the optional hub peering / zone links; then the hand-off list;
      - the DNS check INSIDE the network (IN-VNET-1, owner 2026-12-07: a one-time job in the environment, started and read
        back through ARM - never from this machine) before ANY data-plane step (the image build, the database job) - it
        waits (exit 10, resumable) with the exact A records / the blocked source -> destination:port when not;
      - the registry's build pool inside the network before the image (ACR Tasks cannot reach a closed registry from
        outside); then the same image, database (the job caj-eps-dbinit inside the network - never SQL from this machine),
        jobs, grants and web app steps as the public install;
      - verify (the tick), then the INSIDE CHECK gates success; only then is the old public environment of a converted
        install removed, and LAST public access is read back as Disabled (lockdown) - never before the inside check.
    #>
    $t = @{}; foreach ($s in Get-EpsInstallSteps) { $t[$s.Id] = $s.Title }
    $mk = { param($id, $title) [pscustomobject]@{ Id = $id; Title = $(if ($title) { $title } else { $t[$id] }) } }
    @(
        & $mk 'resourcegroup'
        & $mk 'network'          'Network: the spoke, the apps subnet (Container Apps) and the endpoints subnet'
        & $mk 'dnszones'         'Private DNS zones (SQL, Key Vault, queues, registry), linked to the spoke'
        & $mk 'identities'
        & $mk 'logs'
        & $mk 'registry'         'Container registry (Premium, public access off) + AcrPull for the identities'
        & $mk 'registryendpoint' 'Private endpoint + DNS records: the registry (login server and data endpoint)'
        & $mk 'sqladmins'
        & $mk 'sql'            'Azure SQL (Entra-only, public access off) + database'
        & $mk 'sqlendpoint'      'Private endpoint + DNS record: Azure SQL'
        & $mk 'queues'           'The job queues (storage, no shared key, public access off)'
        & $mk 'queueendpoint'    'Private endpoint + DNS record: the job queues'
        & $mk 'webregistration'
        & $mk 'keyvault'         "Key Vault for Invardia's uplink key (public access off)"
        & $mk 'keyvaultendpoint' 'Private endpoint + DNS record: Key Vault'
        & $mk 'environment'      'Container Apps environment inside the network (internal: no public address)'
        & $mk 'environmentdns'   "The environment's own DNS zone (@, *, *.internal), linked to the spoke"
        & $mk 'hub'              'Hub peering / zone links to the hub (only with -PeerToHub / -LinkZonesToHub)'
        & $mk 'handoff'          "The network hand-off list (and the hub owner's command)"
        & $mk 'dnscheck'         'DNS check INSIDE the network (a one-time job, through Azure Resource Manager): every private name resolves to its endpoint'
        & $mk 'agentpool'        "The registry's build pool inside the network"
        & $mk 'image'
        & $mk 'database'
        & $mk 'jobs'
        & $mk 'jobstarter'
        & $mk 'graph'
        & $mk 'exchange'
        & $mk 'frontimage'
        & $mk 'webapp'
        & $mk 'verify'           'Verify: read everything back, run the scheduler job once'
        & $mk 'insidecheck'      'Inside check: from inside the network - private DNS, the web app, every job queue'
        & $mk 'retireoldenv'     'Public -> private: the old public environment removed (after the inside check)'
        & $mk 'retiretick'
        & $mk 'renamejobs'       "An older install's scheduler and update jobs moved to the standard names (only with -RenameJobs)"
        & $mk 'lockdown'         'Lockdown: public access read back as Disabled on SQL, Key Vault, storage and the registry'
    )
}

# TRIAL-PARITY (2.1.93, SITE-PARITY-1 row 4 + INSTALL-1, owner 2026-12-05 "trial community docs" / "all solutions must support";
# PIM's -Edition Community|Trial|Pro + its InstallEdition): the edition an install is MADE as - community | trial | pro. Trial
# = a Pro install recorded as 'trial': it asks Invardia for its licence on the update job's first run exactly as Pro does,
# and Invardia hands out the tenant's 60-day trial itself (no trial field in the knock - Invardia framework 7a71a95).
function ConvertTo-EpsInstallEdition {
    <# PURE. Any given edition text -> community | trial | pro (empty / unknown = community). #>
    param([AllowNull()][AllowEmptyString()][string]$Edition)
    $e = "$Edition".Trim().ToLowerInvariant()
    if ($e -in 'trial', 'pro') { return $e }
    'community'
}
function Resolve-EpsInstallEdition {
    <#
      PURE. A re-run keeps the install's edition (as PIM: a Community run never writes over a recorded trial / Pro). -Run =
      this run's edition, -Existing = what the install carries (the update job's EPS_INSTALL_EDITION, or the resource group's
      'edition' tag). community + an existing trial / pro -> the existing one; trial on a Pro install -> pro (never back to a
      trial); pro on a trial install -> pro (Pro is ordered after the trial). Returns community | trial | pro.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Run, [AllowNull()][AllowEmptyString()][string]$Existing)
    $r = ConvertTo-EpsInstallEdition $Run; $x = ConvertTo-EpsInstallEdition $Existing
    if ($r -eq 'pro' -or $x -eq 'pro') { return 'pro' }
    if ($r -eq 'trial' -or $x -eq 'trial') { return 'trial' }
    'community'
}

function Get-EpsGuidFrom([string]$text) {
    # a stable GUID from a text (role definition / assignment names that a re-run must find again)
    $b = [Security.Cryptography.MD5]::HashData([Text.Encoding]::UTF8.GetBytes($text.ToLowerInvariant()))
    $b[6] = ($b[6] -band 0x0f) -bor 0x30; $b[8] = ($b[8] -band 0x3f) -bor 0x80
    [guid]::new($b).ToString()
}

function Get-EpsImagePruneSwitch {
    # IMAGE-PRUNE CONTRACT point 1: the switch Invardia set on the update job (its ARM body, $null when the job is not
    # there) - the EXACT value, whatever it is (" off" reads as off to the updater - dropping it would turn the clean-up
    # back on); $null when it is not set, empty, or longer than 100 characters
    param($Job)
    $sw = @(@($Job.properties.template.containers | ForEach-Object { $_.env }) | Where-Object { $_ -and $_.name -eq 'EPS_Updater_ImagePrune' })[0]
    if ($sw -and "$($sw.value)" -and "$($sw.value)".Length -le 100) { "$($sw.value)" } else { $null }
}
$script:EpsUpdateJobMaxExecutions = 2   # the update job's executions at once: 2 (2.1.74) - since 2.1.141 (no image-only mode, SHARED-METHOD-1) it still lets ONE forced run (UPDATE-NOW-FORCE-1) start beside a normal one; the Azure setting is unchanged
$script:EpsJobDefaultTimeoutSeconds = 604800   # JOB-RUN-LIMIT (framework 12.24, owner 2026-10-15): every job 7 days - no product run-time cap
function Get-EpsJobQueueGrants {
    # PURE (2.1.96, review C H2): the role assignments one work job's queue needs - exactly the install's 'queues' step: the
    # scheduler (tick) Sender, the engine Processor + Reader, the web app Sender on the wake queue. -Principals: identity key ->
    # principal id. -> @(@{ Role; Principal; Who })
    # 2.1.120 (owner decision d9d532f5 "A) Queue start - the existing wake pattern", framework RIGHTS-1 point 7b): the update
    # job's queue eps-update is read by the update job's OWN identity - id-eps-updater holds Processor + Reader there; the
    # engine (the scheduler) holds ONLY Sender on it. -Principals.UpdaterIdentity not given = nothing for the reader there.
    param([Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][hashtable]$Principals)
    $out = [System.Collections.Generic.List[object]]::new()
    if ("$($Principals.TickIdentity)") { $out.Add(@{ Role = 'QueueSender'; Principal = "$($Principals.TickIdentity)"; Who = 'TickIdentity' }) }
    $reader = if ($Job -eq 'Update') { 'UpdaterIdentity' } else { 'EngineIdentity' }
    if ("$($Principals[$reader])") { $out.Add(@{ Role = 'QueueProcessor'; Principal = "$($Principals[$reader])"; Who = $reader }); $out.Add(@{ Role = 'QueueReader'; Principal = "$($Principals[$reader])"; Who = $reader }) }
    if ($Job -eq 'Wake' -and "$($Principals.WebIdentity)") { $out.Add(@{ Role = 'QueueSender'; Principal = "$($Principals.WebIdentity)"; Who = 'WebIdentity' }) }
    @($out)
}

function Get-EpsJobDefaultSize {
    <# PURE. LEARNED-SIZES-1 / CONVERGE-DEFAULTS (2.1.104): the ONE table of a job's starting size - the install writes it
       (Get-EpsJobBodies) and the updater converges existing installs to it (Get-EpsJobSizePlan, raise-only, a pin wins).
       The tick and the support read job are short (0.25 vCPU / 0.5 GiB); a work job holds 200,000 users in memory (2.2 GB
       measured 2026-10-30): 2 vCPU / 4 GiB. -> @{ cpu = <double>; memory = '<n>Gi' }
       2.1.141 (LEARNED-SIZES-1, conformance NO of 2026-12-15): every job the product makes has its row, so none reads as
       below its starting size and is raised to a work job's 2 vCPU / 4 GiB: the support access job (SupportAccess) and the
       network checks (NetCheck, InsideCheck) are short like the tick (0.25 / 0.5 GiB); the database setup job (DbInit, runs
       the schema scripts) and the shared image-update job (ImagePatch, imports the image and swaps the jobs) 0.5 / 1 GiB -
       the sizes they are made with (EPS-DbInit.ps1, EPS-ImageUpdate.ps1, EPS-InstallNetwork.ps1). SupportRead is the tag of
       BOTH support query jobs (caj-eps-support-query and the older caj-eps-supportread). #>
    param([Parameter(Mandatory)][string]$Job)
    if ($Job -in 'Tick', 'SupportRead', 'SupportAccess', 'NetCheck', 'InsideCheck') { return [ordered]@{ cpu = 0.25; memory = '0.5Gi' } }
    if ($Job -in 'DbInit', 'ImagePatch') { return [ordered]@{ cpu = 0.5; memory = '1Gi' } }
    [ordered]@{ cpu = 2.0; memory = '4Gi' }
}

function Get-EpsJobBodies {
    # The Container Apps Jobs (DESIGN §2, §4): the tick on its timer (5 or 15 minutes, ENGINE-ONDEMAND-1), one job per implemented work job
    # (the tick starts it). No secret anywhere: each job signs in to SQL, Graph and Exchange with its managed identity.
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Image)
    $n = $Ctx.Names
    $fqdn = "$($n.SqlServer).database.windows.net"
    $cs = "Server=tcp:$fqdn,1433;Database=$($n.Database);Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
    $envId = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/managedEnvironments/$($n.Environment)"
    $mk = {
        param($name, $job, $identity, [string]$trigger, [int]$timeout, [string]$cpu, [string]$mem, [bool]$parallelJob, [string]$key)
        # $key = the job's KEY (the schedule's AcaJobName): its queue and EPS_ACA_JOB - stable for every install; $name = the
        # Azure resource name, which may differ (framework §5.5: caj-eps-updater on a new install, caj-eps-update on an older one)
        if (-not $key) { $key = $name }
        $miId = $Ctx.Identities[$identity].Id
        if (-not $miId) { $miId = "(the $($n[$identity]) identity, created by the install)" }   # a plan before the identities exist
        $config = [ordered]@{ triggerType = $trigger; replicaTimeout = $timeout; replicaRetryLimit = 0
                              registries = @(@{ server = "$($n.Registry).azurecr.io"; identity = $miId }) }
        # ENGINE-ONDEMAND-1 (2.1.103): the engine job's timer - every 5 minutes for the directory check (on by default since
        # 2.1.102), else every 15 minutes (Get-EpsEngineTimerCron); every updater run converges it from the settings
        if ($trigger -eq 'Schedule') { $config.scheduleTriggerConfig = @{ cronExpression = (Get-EpsEngineTimerCron -DirectoryCheck $true).Cron; parallelism = 1; replicaCompletionCount = 1 } }
        elseif ($trigger -eq 'Event') {
            # SEC-AUDIT-1 S4 (2.0.9): started by a message on the job's own queue (the tick may only send to it); KEDA
            # counts the queue as the ENGINE identity - no connection string, no key. A parallel job (the analyzer) may run
            # up to 10 executions side by side; any other one at a time (the tick's overlap guard decides too).
            # 2.1.74: the update job 2 executions at once - ~~its short image-only mode never waits in the queue behind a normal
            # update~~ (that mode is gone, 2.1.141); a forced run (UPDATE-NOW-FORCE-1) still may start beside a normal one; who
            # may run is decided by the job itself (Get-EpsUpdateRunInsertSql; a forced run asks ARM for other executions)
            # 2.1.120 (owner decision d9d532f5, RIGHTS-1 point 7b): the update job's queue is counted as ITS OWN identity
            # id-eps-updater (Processor + Reader on eps-update, granted by the install's queues step before this one)
            $ruleId = if ($job -eq 'Update' -and $Ctx.Identities.UpdaterIdentity.Id) { "$($Ctx.Identities.UpdaterIdentity.Id)" } else { $miId }
            $config.eventTriggerConfig = @{ parallelism = 1; replicaCompletionCount = 1
                scale = @{ minExecutions = 0; maxExecutions = $(if ($parallelJob) { 10 } elseif ($job -eq 'Update') { [Math]::Max(2, [int]$script:EpsUpdateJobMaxExecutions) } else { 1 }); pollingInterval = (Get-EpsJobPollingInterval -Key $key)
                    rules = @(@{ name = 'queue'; type = 'azure-queue'; identity = $ruleId
                        # ENGINE-ONDEMAND-1 / framework EVENTS-WAKE-1 + SEC-PATCH-PIPELINE-1 (2026-11-30): count VISIBLE messages
                        # only - an expired message left in the approximate count would start an empty run every poll
                        metadata = @{ accountName = $n.Storage; queueName = (Get-EpsJobQueueName $key); queueLength = '1'; queueLengthStrategy = 'visibleonly' } }) } }
        }
        else { $config.manualTriggerConfig = @{ parallelism = 1; replicaCompletionCount = 1 } }
        # the uplink job (UPLINK-1) also needs the NAME of the install's Key Vault (it reads the secret uplink-key from it
        # at send time - the key itself is never in a job's env or config) and the web app's address for alert links
        $extra = @()
        # every engine job checks signed requests against the web app's registration (issuer + audience pins): the client id
        if ($identity -eq 'EngineIdentity') {
            $wc = "$($Ctx.Web.ClientId)"
            if (-not $wc) { $wc = '(the web sign-in registration''s client id, created by the install)' }   # a plan before it exists
            $extra += @{ name = 'EPS_WEB_CLIENT_ID'; value = $wc }
        }
        # UPDATER-1: the update job reads the same install key (for "update now" and the update run) and needs the ring
        if ($job -in 'Uplink', 'Update') {
            $extra += @{ name = 'EPS_KEY_VAULT'; value = $n.KeyVault }
            if ("$($Ctx.WebUrl)" -match '^https://') { $extra += @{ name = 'EPS_WEB_URL'; value = "$($Ctx.WebUrl)" } }
            # TEL-01: the update ring on the heartbeat (framework §3, §8.17) - only a ring 0-10, never empty or text
            if ("$($Ctx.Ring)" -match '^([0-9]|10)$') { $extra += @{ name = 'EPS_RING'; value = "$($Ctx.Ring)" } }
        }
        # INSTALL-PRO (2.0.86, PIM's InstallEdition): an install made with the Pro launcher (invardia.com/support/eps/) asks
        # Invardia for its licence on the update job's first run; a Community install never asks. Only 'pro' is ever written.
        # PRO-COMMUNITY-SAME (2026-11-11): EVERY install's update job carries its REAL edition and asks Invardia the same way
        # TRIAL-PARITY (2.1.93): 'trial' too (PIM's InstallEdition 'trial') - the licence step knocks for it as for 'pro'
        if ($job -eq 'Update') { $extra += @{ name = 'EPS_INSTALL_EDITION'; value = (ConvertTo-EpsInstallEdition "$($Ctx.Edition)") } }
        # OWNER 2026-11-11 (opt-in): a Community install sends nothing to Invardia unless its user said yes at install; the
        # yes is EPS_CONNECT_INVARDIA = yes on the update job, written only when this install has it (never by default)
        if ($job -eq 'Update' -and "$($Ctx.ConnectInvardia)" -eq 'yes') { $extra += @{ name = 'EPS_CONNECT_INVARDIA'; value = 'yes' } }
        # IMAGE-PRUNE CONTRACT point 1: the update job keeps the switch Invardia set (read from the job before the re-run)
        if ($job -eq 'Update' -and "$($Ctx.ImagePruneSwitch)") { $extra += @{ name = 'EPS_Updater_ImagePrune'; value = "$($Ctx.ImagePruneSwitch)" } }
        # CUSTOMER-TRUST-LAYER-1 (2.1.111): the update job keeps the customer trust setting Invardia support set (read before the re-run)
        if ($job -eq 'Update' -and "$($Ctx.CustomerTrustSwitch)" -ceq 'on') { $extra += @{ name = $script:EpsCustomerTrustSwitch; value = 'on' } }
        # UPLINK-ENROL (framework §8.6, 2.1.92): -EnrollmentKey reaches the update job's first run ONLY as a job SECRET (env
        # secretRef - a plain env value is readable by anyone with read on the job); that run claims, stores the install key
        # and removes the secret (Invoke-EpsEnrollmentFromJobSecret). Never in a plan line or a log.
        if ($job -eq 'Update' -and "$($Ctx.EnrollmentKey)" -match '^ek-[A-Za-z0-9_-]{43}$') {
            $config.secrets = @(@{ name = $script:EpsEnrollmentSecretName; value = "$($Ctx.EnrollmentKey)" })
            $extra += @{ name = 'EPS_ENROLLMENT_KEY'; secretRef = $script:EpsEnrollmentSecretName }
        }
        $ids = @{ $miId = @{} }
        # UPDATER-1 phase 2: the update job ALSO carries id-eps-updater (Contributor) for the apply; its SQL and the install
        # key stay the engine identity's (EPS_ManagedIdentityClientId). 2.1.120 (owner decision d9d532f5): its queue is read
        # as id-eps-updater (EPS_UPDATER_CLIENT_ID; Read-EpsJobMessage -ReaderClientId), the scale rule counts it as that too
        if ($job -eq 'Update' -and $Ctx.Identities.UpdaterIdentity.Id) {
            $ids[$Ctx.Identities.UpdaterIdentity.Id] = @{}
            $extra += @{ name = 'EPS_UPDATER_CLIENT_ID'; value = "$($Ctx.Identities.UpdaterIdentity.ClientId)" }
        }
        [ordered]@{
            Name = $name
            Body = [ordered]@{
                location = $Ctx.Location; tags = @{ product = 'EntraPolicySuite'; job = $job }
                identity = @{ type = 'UserAssigned'; userAssignedIdentities = $ids }
                properties = [ordered]@{ environmentId = $envId; workloadProfileName = 'Consumption'; configuration = $config
                    template = @{ containers = @(@{ name = 'eps'; image = $Image; resources = @{ cpu = [double]$cpu; memory = $mem }
                        env = @(
                            @{ name = 'EPS_JOB'; value = $job }
                            @{ name = 'EPS_SQL_CONNECTION'; value = $cs }
                            @{ name = 'EPS_TENANT_ID'; value = $Ctx.TenantId }
                            @{ name = 'EPS_SUBSCRIPTION_ID'; value = $Ctx.SubscriptionId }
                            @{ name = 'EPS_RESOURCE_GROUP'; value = $n.ResourceGroup }
                            @{ name = 'EPS_STORAGE_ACCOUNT'; value = $n.Storage }
                            @{ name = 'EPS_ACA_JOB'; value = $(if ($trigger -eq 'Event') { $key } else { '' }) }
                            @{ name = 'EPS_ManagedIdentityClientId'; value = $Ctx.Identities[$identity].ClientId }) + $extra }) } } }
        }
    }
    # the tick is short; a work job holds 200,000 users in memory (2.2 GB measured 2026-10-30), so it gets 4 GiB
    # JOB-RUN-LIMIT (framework 12.24, owner 2026-10-15): EVERY job - the tick, the support read job and every work job -
    # gets Azure's maximum run limit, 7 days (Get-EpsDefaultJobSchedule TimeoutSeconds / EpsJobDefaultTimeoutSeconds); a hang
    # is stopped by the watchdog's no-progress rule (EPS-Watchdog.ps1), never by a product run-time cap
    # PRIVATE-SUPPORT-READ-1 v2 (2.1.118): the support query job - from its own queue eps-support-query (the Support app may
    # only send there), its hard job timeout 120 s (Get-EpsJobRunLimitSeconds; the framework's inline timeout)
    # (2.1.104: the sizes come from Get-EpsJobDefaultSize - the same table the updater converges to)
    $sz = { param($j) $s = Get-EpsJobDefaultSize -Job $j; @(([double]$s.cpu).ToString([Globalization.CultureInfo]::InvariantCulture), "$($s.memory)") }
    $sr = & $sz 'SupportRead'; $tk = & $sz 'Tick'
    @(& $mk $n.SupportReadJob 'SupportRead' 'SupportReadIdentity' 'Event' (Get-EpsJobRunLimitSeconds -Key 'caj-eps-support-query') $sr[0] $sr[1] $false 'caj-eps-support-query') +
    # SUP-02 (2.0.101): caj-eps-supportread as id-eps-support - KEPT where the install still has it (-Ctx.KeepLegacySupportRead,
    # set by the jobs step when the job is there), never made on an install without it; the updater removes it once the
    # support query proved itself (2.1.119)
    @(if ($Ctx.KeepLegacySupportRead -and $Ctx.Identities.LegacySupportReadIdentity.Id) { & $mk $n.LegacySupportReadJob 'SupportRead' 'LegacySupportReadIdentity' 'Event' $script:EpsJobDefaultTimeoutSeconds $sr[0] $sr[1] $false 'caj-eps-supportread' }) +
    @(& $mk $n.TickJob 'Tick' 'TickIdentity' 'Schedule' $script:EpsJobDefaultTimeoutSeconds $tk[0] $tk[1]) +
    @(foreach ($d in Get-EpsDefaultJobSchedule | Where-Object Implemented) { $wk = & $sz $d.Job; & $mk (Get-EpsAcaJobResourceName -Names $n -Key $d.AcaJobName) $d.Job 'EngineIdentity' 'Event' $(if ($d.PSObject.Properties['TimeoutSeconds'] -and [int]$d.TimeoutSeconds -gt 0) { [int]$d.TimeoutSeconds } else { $script:EpsJobDefaultTimeoutSeconds }) $wk[0] $wk[1] ([bool]$d.Parallel) $d.AcaJobName })
}

function Add-EpsRoleAssignment {
    # idempotent: the assignment's name is a stable GUID of (scope, role, principal); 409 = it is there
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$RoleDefinitionId, [Parameter(Mandatory)][string]$PrincipalId, [string]$PrincipalType = 'ServicePrincipal')
    $name = Get-EpsGuidFrom "$Scope|$RoleDefinitionId|$PrincipalId"
    try {
        [void](Invoke-EpsArm -Method PUT -Path "$Scope/providers/Microsoft.Authorization/roleAssignments/$name" -ApiVersion $script:EpsApi.rbac `
            -Body @{ properties = @{ roleDefinitionId = $RoleDefinitionId; principalId = $PrincipalId; principalType = $PrincipalType } })
    } catch { if ("$_" -notmatch 'RoleAssignmentExists|409') { throw } }
}

function Test-EpsSupportQuerySenderWanted {
    # PURE. Framework PRIVATE-SUPPORT-READ-1 v4 (point 1): does the Invardia Support app hold Storage Queue Data Message Sender
    # on eps-support-query at the customer's recorded support level? From the read level up (read = the helper's 'metadata',
    # troubleshoot, setup) -> $true; none / off -> $false (taken off); empty or an unknown word -> $null (doubt: left as it is)
    param([AllowEmptyString()][string]$Level)
    $lv = "$Level".Trim().ToLowerInvariant()
    if ($lv -in 'read', 'metadata', 'troubleshoot', 'setup') { return $true }
    if ($lv -in 'none', 'off') { return $false }
    $null
}

function Remove-EpsSupportQuerySender {
    # PRIVATE-SUPPORT-READ-1 v4: takes Message Sender on the queue -Scope off -PrincipalId (the Support app) - only an assignment
    # made AT that scope, for that principal, with that one role (never an inherited one, another principal or another role).
    # -> the number removed
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$PrincipalId)
    $gone = 0
    foreach ($a in @(@(Get-EpsArmList -Path "$Scope/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac))) {
        $p = $a.properties
        if (-not "$($a.id)" -or "$($p.principalId)" -ne $PrincipalId) { continue }
        if ((("$($p.roleDefinitionId)") -split '/')[-1] -ne $script:EpsRole.QueueSender) { continue }
        if ("$($p.scope)".TrimEnd('/') -ne $Scope.TrimEnd('/')) { continue }
        [void](Invoke-EpsArm -Method DELETE -Path "$($a.id)" -ApiVersion $script:EpsApi.rbac); $gone++
    }
    $gone
}

function Grant-EpsAppRoles {
    # app roles of a resource app (Graph, Exchange) to a managed identity: read what it has, add only what is missing
    # (a duplicate POST answers 400), read back.
    param([Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$ResourceAppId, [Parameter(Mandatory)][string[]]$Roles)
    $sp = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$ResourceAppId'&`$select=id,appRoles" -All)[0]
    if (-not $sp) { throw "the tenant has no service principal for $ResourceAppId" }
    $byValue = @{}; foreach ($r in $sp.appRoles) { $byValue[[string]$r.value] = [string]$r.id }
    $have = @(Invoke-EpsGraph -Path "servicePrincipals/$PrincipalId/appRoleAssignments" -All | Where-Object { $_.resourceId -eq $sp.id } | ForEach-Object { [string]$_.appRoleId })
    $added = @()
    foreach ($role in $Roles) {
        $rid = $byValue[$role]; if (-not $rid) { throw "app role '$role' does not exist on $ResourceAppId" }
        if ($have -contains $rid) { continue }
        try { [void](Invoke-EpsGraph -Method POST -Path "servicePrincipals/$PrincipalId/appRoleAssignments" -Body @{ principalId = $PrincipalId; resourceId = $sp.id; appRoleId = $rid }) }
        catch { if ("$_" -notmatch '(?i)already exists') { throw } }   # a re-run after a read that lagged: it is there
        $added += $role
    }
    # Graph is eventually consistent (found live 2026-10-30): a read right after the grant can miss it - poll the read-back
    for ($try = 0; $try -lt 9; $try++) {
        $now = @(Invoke-EpsGraph -Path "servicePrincipals/$PrincipalId/appRoleAssignments" -All | Where-Object { $_.resourceId -eq $sp.id } | ForEach-Object { [string]$_.appRoleId })
        $missing = @($Roles | Where-Object { $now -notcontains $byValue[$_] })
        if (-not $missing.Count) { break }
        Start-Sleep -Seconds $(if ($script:EpsGraphReadBackSeconds -ne $null) { $script:EpsGraphReadBackSeconds } else { 15 })
    }
    if ($missing) { throw "still missing after the grant: $($missing -join ', ')" }
    $added
}

function Get-EpsUndeclaredAppRoles {
    # READ ONLY. The app roles of ONE resource app the identity holds outside -Keep (IDENTITY-MOVE-1 line 2). They are
    # REPORTED, never removed: owner 2026-11-09 "i have not approved any removal of graph rights ... this is not a job
    # about removing permissions now ... then we can talk about clean-up later" (via Invardia; 2.0.106's removal withdrawn
    # in 2.0.107). Returns the role names.
    param([Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$ResourceAppId, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Keep)
    $sp = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$ResourceAppId'&`$select=id,appRoles" -All)[0]
    if (-not $sp) { throw "the tenant has no service principal for $ResourceAppId" }
    $byId = @{}; foreach ($r in $sp.appRoles) { $byId[[string]$r.id] = [string]$r.value }
    @(Invoke-EpsGraph -Path "servicePrincipals/$PrincipalId/appRoleAssignments" -All | Where-Object { $_.resourceId -eq $sp.id -and $Keep -notcontains $byId[[string]$_.appRoleId] } |
        ForEach-Object { $n = $byId[[string]$_.appRoleId]; if ($n) { $n } else { "app role $($_.appRoleId)" } })
}

function ConvertTo-EpsSqlSid([string]$AppId) { '0x' + (-join (([guid]$AppId).ToByteArray() | ForEach-Object { $_.ToString('X2') })) }

function Get-EpsSqlAdminFallbackRefusal {
    <#
      PURE. SUPPORT-APP-DB-1 point 5 ("No path adds it back") + point 1 (never a member of the SQL admin group, never db_owner) and
      SUPPORT-SQL-JIT-1 point 1 (2.1.122): when the SQL admin group could not be set up, a NEW server's Entra admin falls back to the
      installing identity - allowed ONLY for a customer admin (a person). An APPLICATION installer is refused: the install's sign-in
      accepts an application token only from the Invardia Support app (owner decision e05da3df, Test-EpsHandoffToken), so an
      application installer is the Support app - made the server's admin it would hold a standing SQL admin no hand-back removes.
      -> '' (allowed: a person) or the plain name of the refused identity.
    #>
    param($Person, [string]$SupportAppId = '')
    if (-not $Person -or "$($Person.PrincipalType)" -notin 'Application', 'ServicePrincipal') { return '' }
    $sup = "$SupportAppId".Trim().ToLowerInvariant(); $sid = "$($Person.Sid)".Trim().ToLowerInvariant()
    if (-not $sup -or -not $sid -or $sid -eq $sup) { return "the Invardia Support app$(if ($sid) { " ($sid)" })" }
    "an application ($sid), not a customer admin"
}

function Get-EpsSupportSqlStandingProof {
    <#
      SUPPORT-APP-DB-1 points 3 + 4 (framework; SUPPORT-SQL-JIT-1 point 1 and its "How to check"; 2.1.122): the END of an install
      proves, READ ONLY, that the Invardia Support app holds NO standing SQL right:
        1. it is not the SQL server's Entra admin (ARM);
        2. it is not a member of the server's admin group - read from ITS side (checkMemberGroups, memberOf when refused);
        3. it holds no PIM-for-Groups schedule on that group (member / owner, active / eligible - Get-EpsSupportAppPimSchedules);
        4. its database user holds only the read-only role outside an open just-in-time grant - the database setup job's own read
           (its line 'SUPPORT-APP-DB-1 database: ...', read through ARM from the install's Log Analytics, Read-EpsJobLogLines).
      Nothing is changed or removed. A part that cannot be read says so ('could not be checked') - never 'ok'.
      -> @{ State = ok | missing | unknown; Lines; Text }. Never throws. 2.1.122 walk-through S4: a 'missing' part reads 'found a standing SQL right'.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names
    $parts = [System.Collections.Generic.List[object]]::new()
    $add = { param($s, $t) $parts.Add(@{ State = $s; Text = "$t" }) }
    $verdict = {
        $st = if (@($parts | Where-Object { $_.State -eq 'missing' }).Count) { 'missing' } elseif (@($parts | Where-Object { $_.State -eq 'unknown' }).Count) { 'unknown' } else { 'ok' }
        $first = @($parts | Where-Object { $_.State -eq $st })[0]
        $head = switch ($st) { 'ok' { 'ok: the Invardia Support app holds no standing SQL right (read only, nothing changed)' } 'missing' { "found a standing SQL right: $($first.Text)" } default { "could not be checked: $($first.Text)" } }
        @{ State = $st; Text = $head; Lines = @($parts | ForEach-Object { "$(if ($_.State -eq 'unknown') { 'could not be checked' } elseif ($_.State -eq 'missing') { 'found a standing SQL right' } else { $_.State }) - $($_.Text)" }) }
    }
    $one = { param($why) "$((("$why") -split "`n")[0])" }
    $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    $appId = "$($Ctx.SupportSeed.AppId)".Trim().ToLowerInvariant()
    $sp = try {
        if ($appId -match $guid) { @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$appId'&`$select=id,appId" -All)[0] }
        else { $x = Find-EpsSupportAppPrincipal; if ($x) { $appId = "$($x.appId)".Trim().ToLowerInvariant() }; $x }
    } catch { & $add 'unknown' "the Invardia Support app could not be looked up in the directory ($(& $one $_.Exception.Message))"; return (& $verdict) }
    if (-not $sp -or "$($sp.id)" -notmatch $guid) { & $add 'ok' 'the Invardia Support app is not in this tenant - it holds no SQL right here'; return (& $verdict) }
    # 1. the SQL server's Entra admin
    $gid = ''
    try {
        $srv = Invoke-EpsArm -Path "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.Sql/servers/$($n.SqlServer)" -ApiVersion $script:EpsApi.sql -AllowNotFound
        $a = if ($srv) { $srv.properties.administrators }
        if (-not $a -or -not "$($a.sid)") { & $add 'unknown' "the SQL server $($n.SqlServer) names no Entra admin" }
        elseif ("$($a.sid)".Trim().ToLowerInvariant() -in $appId, "$($sp.id)".ToLowerInvariant()) { & $add 'missing' "the Invardia Support app is the SQL server's Entra admin ($($a.login)) - a standing SQL admin; make the SQL admin group the server's admin (the customer's admin or Invardia support)" }
        else {
            & $add 'ok' "the SQL server's Entra admin is $($a.login)$(if ("$($a.principalType)") { " ($($a.principalType))" }), not the Invardia Support app"
            # the admin group: a Group admin, or an older server's admin without a type that carries the group's name
            $isGrp = "$($a.principalType)" -eq 'Group' -or (-not "$($a.principalType)" -and "$($a.login)" -in @("$($n.SqlAdminGroup)", "$($n.LegacySqlAdminGroup)", "$($Ctx.SqlAdminGroup.Name)" | Where-Object { $_ }))
            if ($isGrp -and "$($a.sid)" -match $guid) { $gid = "$($a.sid)" }
        }
    } catch { & $add 'unknown' "the SQL server's Entra admin could not be read ($(& $one $_.Exception.Message))" }
    if ($gid) {
        # 2. the admin group's membership, from the Support app's side
        try {
            if (Test-EpsGroupMember -PrincipalId "$($sp.id)" -GroupId $gid) { & $add 'missing' "the Invardia Support app is a member of the SQL admin group ($gid) - a standing SQL admin outside a support session; Invardia support removes it (nothing is removed by this check)" }
            else { & $add 'ok' 'the Invardia Support app is not a member of the SQL admin group (read from its own side)' }
        } catch { & $add 'unknown' "the Support app's membership of the SQL admin group could not be read ($(& $one $_.Exception.Message))" }
        # SQLADMIN-SUPPORT-NEVER-1 (2.1.147): nor a direct owner of it (read from its own side)
        try {
            if (Test-EpsSupportAppOwnsGroup -PrincipalId "$($sp.id)" -GroupId $gid) { & $add 'missing' "the Invardia Support app is an owner of the SQL admin group ($gid) - an owner can add members; remove it as an owner (nothing is removed by this check)" }
            else { & $add 'ok' 'the Invardia Support app is not an owner of the SQL admin group (read from its own side)' }
        } catch { & $add 'unknown' "the Support app's ownership of the SQL admin group could not be read ($(& $one $_.Exception.Message))" }
        # 3. its PIM-for-Groups schedules on that group
        $pim = Get-EpsSupportAppPimSchedules -GroupIds @($gid) -SupportSpId "$($sp.id)"
        & $add $(if (-not $pim.Checked) { 'unknown' } elseif (@($pim.Hits).Count) { 'missing' } else { 'ok' }) ("$($pim.Reason)" -replace '^(WARNING\s+)?SUPPORT-SQL-JIT-1:\s*', '')   # 2.1.122 walk-through: plain words, no rule id
    }
    # 4. the database user, as this run's database setup job read it
    $ex = "$($Ctx.DbJobExecution)"
    if ($ex -notmatch '^[A-Za-z0-9-]{1,100}$') { & $add 'unknown' "the Support app's database user was not read by this run (the database setup job $($n.DbInitJob) did not run in it) - the support access job reads it every 5 minutes and the heartbeat reports it" }
    else {
        $wait = if ($null -ne $Ctx.SupportProofLogWaitSeconds) { [int]$Ctx.SupportProofLogWaitSeconds } elseif ("$($Ctx.PollSeconds)" -eq '0') { 0 } else { 240 }
        # 2.1.122 walk-through S4: one line before the wait, so a quiet minute is not taken for a hang
        if ($wait -gt 0) { Write-Host "Checking the Invardia Support app's SQL rights (up to $([math]::Ceiling($wait / 60)) minutes)..." }
        $jl = @(Read-EpsJobLogLines -Ctx $Ctx -Job $n.DbInitJob -Execution $ex -Match 'SUPPORT-APP-DB-1 database' -WaitSeconds $wait)
        $hit = @($jl | ForEach-Object { if ("$_" -match 'SUPPORT-APP-DB-1 database: (ok|missing|unknown) - (.+)$') { @{ State = $Matches[1]; Text = $Matches[2].Trim() } } } | Where-Object { $_ })
        if ($hit.Count) { & $add $hit[-1].State $hit[-1].Text }
        else { & $add 'unknown' "the database setup job's line ($ex) has not reached Log Analytics ($($n.Logs)) yet - the support access job reads the database user every 5 minutes and the heartbeat reports it" }
    }
    & $verdict
}

function Get-EpsSqlUserScript {
    # A managed identity as a contained database user WITHOUT 'FROM EXTERNAL PROVIDER' (that makes SQL look the name up
    # in Graph as the server's identity - PIM found it fails): the user's SID is its app (client) id.
    # Framework §12.23 P3: the user is a member of ITS component role only (eps_engine / eps_schedule / eps_web / eps_worker,
    # sql/eps-grants.json) - never db_datareader / db_datawriter / db_owner; a re-run takes those away if a user has them.
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$ClientId, [Parameter(Mandatory)][string]$Role)
    if ($Name -notmatch '^[A-Za-z0-9-]{1,128}$') { throw "unsafe database user name '$Name'" }
    if ($Role -notmatch '^eps_[a-z]{2,20}$') { throw "unsafe role name '$Role'" }
    $sid = ConvertTo-EpsSqlSid $ClientId
    $q = "[$Name]"
    # 2.1.96 (seen live on internal: "The login already has an account with the user name 'id-eps-worker'"; reviewers + owner
    # 2026-12-06): a user with the SAME SID under ANOTHER name (made by hand or by an older setup) is ACCEPTED as this identity's
    # user - never renamed (another admin's object), never a second user: only its role membership is made right below
    # one variable per NAME AND ROLE (2.1.96 review: the engine identity is in the batch twice - eps_engine + eps_schedule - and
    # one DECLARE per name failed the whole batch with SQL error 134 "variable already declared")
    $v = '@u_' + ($Role -replace '^eps_', '') + '_' + ($Name -replace '-', '_'); if ($v.Length -gt 128) { $v = $v.Substring(0, 128) }
    # 2.1.96 review N6: the hybrid worker's user name may be another admin's user (a server person's account named like it) -
    # a user of that NAME with a DIFFERENT SID is never dropped for the worker: the setup refuses, naming the user. (The
    # product's own identities - engine, schedule, web - keep the drop: a re-created identity of the same name gets a new SID.)
    $conflict = if ($Role -eq 'eps_worker') { "IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$Name' AND sid <> $sid) THROW 50001, N'refused: the database user [$Name] already exists for ANOTHER identity (its SID is not the hybrid worker''s) - it may be another admin''s user, so it is not removed. Rename or remove it by hand, then run the setup again.', 1;" } else { "IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$Name' AND sid <> $sid) DROP USER $q;" }
    $lines = @(
        $conflict
        "IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $sid) CREATE USER $q WITH SID = $sid, TYPE = E;"
        "IF IS_ROLEMEMBER('$Role', N'$Name') = 0 ALTER ROLE [$Role] ADD MEMBER $q;"
    )
    foreach ($r in 'db_owner', 'db_datareader', 'db_datawriter', 'db_ddladmin') { $lines += "IF IS_ROLEMEMBER('$r', N'$Name') = 1 ALTER ROLE [$r] DROP MEMBER $q;" }
    # the same-SID user under another name: its role made right the same way (by its own name, quoted)
    # EXEC takes only variables and literals (not QUOTENAME(...) inside its brackets - "Incorrect syntax near QUOTENAME", found
    # by compiling the batch on internal with SET NOEXEC ON): the statement is built in its own variable first
    $c = '@c' + $v.Substring(2); if ($c.Length -gt 128) { $c = $c.Substring(0, 128) }
    $lines += "DECLARE $v sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $sid AND name <> N'$Name'); DECLARE $c nvarchar(600);"
    $lines += "IF $v IS NOT NULL AND IS_ROLEMEMBER('$Role', $v) = 0 BEGIN SET $c = N'ALTER ROLE [$Role] ADD MEMBER ' + QUOTENAME($v); EXEC ($c); END"
    foreach ($r in 'db_owner', 'db_datareader', 'db_datawriter', 'db_ddladmin') { $lines += "IF $v IS NOT NULL AND IS_ROLEMEMBER('$r', $v) = 1 BEGIN SET $c = N'ALTER ROLE [$r] DROP MEMBER ' + QUOTENAME($v); EXEC ($c); END" }
    $lines -join "`n"
}

function Get-EpsSqlDropUserScript {
    # 2.1.96: a database user removed by its NAME and - when its client id is known - by its SID too (a user with that SID under
    # another name, made by hand or an older setup, goes as well)
    param([Parameter(Mandatory)][string]$Name, [string]$ClientId)
    if ($Name -notmatch '^[A-Za-z0-9-]{1,128}$') { throw "unsafe database user name '$Name'" }
    $s = "IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$Name') DROP USER [$Name];"
    if ("$ClientId" -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') {
        $sid = ConvertTo-EpsSqlSid $ClientId; $v = '@d_' + ($Name -replace '-', '_')
        $c = '@e' + $v.Substring(2)
        $s += "`nDECLARE $v sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $sid); DECLARE $c nvarchar(400); IF $v IS NOT NULL BEGIN SET $c = N'DROP USER ' + QUOTENAME($v); EXEC ($c); END"
    }
    $s
}

function Get-EpsGrantList {
    param([string]$SolutionRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
    Get-Content -LiteralPath (Join-Path $SolutionRoot 'sql\eps-grants.json') -Raw | ConvertFrom-Json -AsHashtable
}

function Get-EpsGrantScript {
    <#
      The component roles exactly as the shipped grant list says (§12.23 P3): each role created if missing, each listed
      permission granted, and every OTHER object permission the role holds in schema eps revoked - so a re-run converges
      to the list, never only adds. Run as the server's Entra admin (setup); after the schema (the tables must exist).
    #>
    # A permission is SELECT / INSERT / UPDATE / DELETE on the table, or SELECT(col, ...) / UPDATE(col, ...) on named
    # columns only (SEC-AUDIT-1 S1 / S3: a component that only moves a status may not rewrite what was asked).
    param([Parameter(Mandatory)]$GrantList)
    $lines = [System.Collections.Generic.List[string]]::new()
    # 2.1.159: the views that stand for a right ("views" in the list: name -> its one SELECT), made right before the roles that are granted on
    # them, so a grants-only run has them too and no schema number is needed. A view reads its table as its owner: the role needs nothing on the table
    if ($GrantList.views) {
        foreach ($v in $GrantList.views.Keys | Sort-Object) {
            $vq = "$($GrantList.views[$v])"
            if ($v -notmatch '^[A-Za-z]{2,60}$' -or $vq -notmatch '^SELECT ' -or $vq -match ';|--|/\*|(?i)\b(INSERT|UPDATE|DELETE|EXEC|GRANT)\b') { throw "unsafe view '$v'" }
            $lines.Add("EXEC(N'CREATE OR ALTER VIEW eps.$v AS $($vq.Replace("'", "''"))');")
        }
    }
    foreach ($role in $GrantList.roles.Keys | Sort-Object) {
        if ($role -notmatch '^eps_[a-z]{2,20}$') { throw "unsafe role name '$role'" }
        # NAMING-PROGRAMME-1 (owner 2026-11-09: no '-tick'): a role renamed in the list is renamed IN PLACE - its members and
        # grants carry over - before the create (the scheduler's old role -> eps_schedule)
        $was = "$($GrantList.roles[$role].renamedFrom)"
        if ($was) { if ($was -notmatch '^eps_[a-z]{2,20}$') { throw "unsafe role name '$was'" }; $lines.Add("IF DATABASE_PRINCIPAL_ID(N'$was') IS NOT NULL AND DATABASE_PRINCIPAL_ID(N'$role') IS NULL EXEC(N'ALTER ROLE [$was] WITH NAME = [$role]');") }   # dynamic: SQL Server refuses an ALTER of a missing role at compile time, even under the IF
        $lines.Add("IF DATABASE_PRINCIPAL_ID(N'$role') IS NULL CREATE ROLE [$role];")
        $want = [System.Collections.Generic.List[string]]::new()
        $grants = [System.Collections.Generic.List[string]]::new()
        foreach ($t in $GrantList.roles[$role].grants.Keys | Sort-Object) {
            if ($t -notmatch '^[A-Za-z]{2,60}$') { throw "unsafe table name '$t'" }
            foreach ($p in $GrantList.roles[$role].grants[$t]) {
                $g = ConvertFrom-EpsGrantEntry $p
                if (-not $g) { throw "permission '$p' on $t for $role is not SELECT / INSERT / UPDATE / DELETE, or SELECT(cols) / UPDATE(cols)" }
                if ($t -eq 'AuditEvent' -and $g.Permission -in 'UPDATE', 'DELETE') { throw "the audit trail is append-only: no $($g.Permission) on AuditEvent for $role" }
                if ($g.Columns.Count) {
                    $grants.Add("GRANT $($g.Permission) ($(($g.Columns | ForEach-Object { "[$_]" }) -join ', ')) ON eps.$t TO [$role];")
                    foreach ($c in $g.Columns) { $want.Add("'$t|$($g.Permission)|$c'") }
                } else { $grants.Add("GRANT $($g.Permission) ON eps.$t TO [$role];"); $want.Add("'$t|$($g.Permission)|'") }
            }
        }
        # revoke what the list does not name (object and column permissions in schema eps, granted to this role) - a
        # table-wide grant that became column-level goes, so a re-run converges to the list, never only adds.
        # The REVOKE runs BEFORE the GRANTs: revoking a table-wide permission also removes that permission's column grants
        # (2.0.7 live: the tick lost UPDATE(cols) on JobRequest that way), so granting first would be undone.
        $lines.Add(@"
DECLARE @r_$role NVARCHAR(MAX) = N'';
SELECT @r_$role = @r_$role + N'REVOKE ' + p.permission_name COLLATE DATABASE_DEFAULT + CASE WHEN p.minor_id > 0 THEN N' (' + QUOTENAME(COL_NAME(p.major_id, p.minor_id)) COLLATE DATABASE_DEFAULT + N')' ELSE N'' END + N' ON eps.' + QUOTENAME(o.name) COLLATE DATABASE_DEFAULT + N' TO [$role];'
FROM sys.database_permissions p JOIN sys.objects o ON o.object_id = p.major_id
WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$role') AND p.class = 1 AND p.state IN ('G', 'W') AND SCHEMA_NAME(o.schema_id) = 'eps'
  AND (o.name COLLATE DATABASE_DEFAULT + '|' + p.permission_name COLLATE DATABASE_DEFAULT + '|' + CASE WHEN p.minor_id > 0 THEN COL_NAME(p.major_id, p.minor_id) COLLATE DATABASE_DEFAULT ELSE N'' END) NOT IN ($(if ($want.Count) { $want -join ', ' } else { "''" }));
EXEC (@r_$role);
"@)
        foreach ($x in $grants) { $lines.Add($x) }
        # 2.1.96 review A-M4: a role's DENY list ("deny": SELECT(cols) / UPDATE(cols)) - issued AFTER its grants on every run, so a
        # table-wide grant issued again never leaves the column open (a DENY wins over any grant)
        $deny = $GrantList.roles[$role].deny
        if ($deny) {
            foreach ($t in $deny.Keys | Sort-Object) {
                if ($t -notmatch '^[A-Za-z]{2,60}$') { throw "unsafe table name '$t'" }
                foreach ($p in $deny[$t]) {
                    $g = ConvertFrom-EpsGrantEntry $p
                    if (-not $g -or $g.Permission -notin 'SELECT', 'UPDATE' -or -not $g.Columns.Count) { throw "deny '$p' on $t for $role is not SELECT(cols) / UPDATE(cols)" }
                    $lines.Add("DENY $($g.Permission) ($(($g.Columns | ForEach-Object { "[$_]" }) -join ', ')) ON eps.$t TO [$role];")
                }
            }
        }
    }
    $lines -join "`n"
}

function ConvertFrom-EpsGrantEntry {
    # 'UPDATE' -> @{ Permission = 'UPDATE'; Columns = @() }; 'UPDATE(Status, Error)' -> the columns; anything else $null
    param([string]$Entry)
    if ($Entry -match '^(SELECT|INSERT|UPDATE|DELETE)$') { return @{ Permission = $Matches[1]; Columns = @() } }
    # EXECUTE on a procedure of schema eps (framework §12.27 SQL-STATS: eps.RefreshChangedStats, EXECUTE AS OWNER - the
    # engine refreshes statistics without ALTER on any table)
    if ($Entry -eq 'EXECUTE') { return @{ Permission = 'EXECUTE'; Columns = @() } }
    if ($Entry -match '^(SELECT|UPDATE)\(\s*([A-Za-z][A-Za-z0-9_]{0,59}(\s*,\s*[A-Za-z][A-Za-z0-9_]{0,59})*)\s*\)$') {
        return @{ Permission = $Matches[1]; Columns = @($Matches[2] -split '\s*,\s*') }
    }
    $null
}

function Get-EpsRerunKeep {
    <#
      PURE. Setup run AGAIN (framework installer rule 11, OWN-RESOURCE-1, 2.1.139): what is already there and stays as it is - a
      closed door or a longer retention is never turned back by itself. -Kind logs | sql | registry | storage; -Old: the
      resource as read ($null = new). -> @{ Retention; Public; Tls; Sku; Acls; Keep = @(lines for the plan and the log) }.
      Public: 'Disabled' is kept on a public install too (the person can say yes to turn it on: $Ctx.AskYes).
    #>
    param([Parameter(Mandatory)][ValidateSet('logs', 'sql', 'registry', 'storage')][string]$Kind, [AllowNull()]$Old)
    $k = [System.Collections.Generic.List[string]]::new(); $o = @{ Retention = 30; Public = ''; Tls = '1.2'; Sku = ''; Acls = $null }
    $p = if ($Old) { $Old.properties } else { $null }
    switch ($Kind) {
        'logs' { $r = 0; if ($p -and [int]::TryParse("$($p.retentionInDays)", [ref]$r) -and $r -gt 30) { $o.Retention = $r; $k.Add("its retention of $r days is kept") } }
        'sql' {
            if ("$($p.minimalTlsVersion)" -eq '1.3') { $o.Tls = '1.3'; $k.Add('its minimum TLS version 1.3 is kept') }
            if ("$($p.publicNetworkAccess)" -eq 'Disabled') { $o.Public = 'Disabled'; $k.Add('its public network access is OFF and stays off') }
        }
        'registry' {
            if ("$($Old.sku.name)" -in 'Standard', 'Premium') { $o.Sku = "$($Old.sku.name)"; $k.Add("its size $($o.Sku) is kept") }
            if ("$($p.publicNetworkAccess)" -eq 'Disabled') { $o.Public = 'Disabled'; $k.Add('its public network access is OFF and stays off') }
        }
        'storage' {
            if ("$($p.publicNetworkAccess)" -eq 'Disabled') { $o.Public = 'Disabled'; $k.Add('its public network access is OFF and stays off') }
            if ("$($p.networkAcls.defaultAction)" -eq 'Deny') { $o.Acls = $p.networkAcls; $k.Add('its network rules are kept') }
        }
    }
    $o.Keep = @($k); $o
}

function Get-EpsSqlRerunPlanText {
    # READ-ONLY: the SQL server's part of the plan when it is already there (a public install): what stays closed
    param([Parameter(Mandatory)]$Ctx)
    $srv = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.Sql/servers/$($Ctx.Names.SqlServer)"
    $o = Invoke-EpsArm -Path $srv -ApiVersion $script:EpsApi.sql -AllowNotFound
    $k = @((Get-EpsRerunKeep -Kind sql -Old $o).Keep)
    if ($o -and -not (Invoke-EpsArm -Path "$srv/firewallRules/AllowAllWindowsAzureIps" -ApiVersion $script:EpsApi.sql -AllowNotFound)) { $k += 'the firewall rule that lets Azure services in is not there and is not added' }
    if ($k.Count) { "; $($k -join '; ') - unless you say yes when setup asks" } else { '' }
}

function Test-EpsInstallStep {
    # READ-ONLY: what the step would do. Returns @{ Action = 'create' | 'update' | 'exists' | 'run'; Detail }.
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    $has = { param($path, $api) [bool](Invoke-EpsArm -Path $path -ApiVersion $api -AllowNotFound) }
    $keeps = { param($kind, $path, $api) $q = @((Get-EpsRerunKeep -Kind $kind -Old (Invoke-EpsArm -Path $path -ApiVersion $api -AllowNotFound)).Keep); if ($q.Count) { "; $($q -join '; ')" } }
    if ($Ctx.Network.Private) { $p = Test-EpsPrivateInstallStep -Id $Id -Ctx $Ctx; if ($p) { return $p } }
    switch ($Id) {
        'resourcegroup' { if (& $has $rg $script:EpsApi.rg) { @{ Action = 'exists'; Detail = $n.ResourceGroup } } else { @{ Action = 'create'; Detail = "$($n.ResourceGroup) in $($Ctx.Location)" } } }
        'identities'    { $m = @($n.EngineIdentity, $n.TickIdentity, $n.WebIdentity, $n.DbInitIdentity, $n.UpdaterIdentity, $n.SupportReadIdentity | Select-Object -Unique | Where-Object { -not (& $has "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$_" $script:EpsApi.mi) }); if ($m) { @{ Action = 'create'; Detail = $m -join ', ' } } else { @{ Action = 'exists'; Detail = 'all of them' } } }
        'sqladmins'     { @{ Action = 'run'; Detail = "$(if ($Ctx.ReplaceSqlAdminGroup) { (Get-EpsSqlAdminReplacePlan -Ctx $Ctx) + '; then: ' })an existing server keeps its admin (a group gets $($n.DbInitIdentity) added); a new one gets $(if ($Ctx.SqlAdminGroup.ObjectId) { $Ctx.SqlAdminGroup.Name } else { "$($n.SqlAdminGroup) (found or created)" }) with $($n.DbInitIdentity) in it - read back" } }
        'database'      { @{ Action = 'run'; Detail = "the job $($n.DbInitJob) as $($n.DbInitIdentity): sql/eps-schema.sql, roles eps_engine, eps_schedule, eps_web, eps_worker (sql/eps-grants.json, object-level), users $(@($n.EngineIdentity, $n.TickIdentity, $n.WebIdentity | Select-Object -Unique) -join ', '), schema signin owned by $($n.WebIdentity)$(if ("$($Ctx.Person.PrincipalType)" -in '', 'User') { ", $($Ctx.Person.Upn) the first SuperAdmin (if there is none)" }) - every principal read back; you need no SQL right" } }
        'logs'          { $lw = Invoke-EpsArm -Path "$rg/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)" -ApiVersion $script:EpsApi.law -AllowNotFound; if ($lw) { $kp = @((Get-EpsRerunKeep -Kind logs -Old $lw).Keep); @{ Action = 'exists'; Detail = "$($n.Logs) ($(if ($kp.Count) { $kp -join '; ' } else { 'retention 30 days' }))" } } else { @{ Action = 'create'; Detail = $n.Logs } } }
        'registry'      { if (& $has "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" $script:EpsApi.acr) { @{ Action = 'update'; Detail = "$($n.Registry) (AcrPull checked$(& $keeps registry "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" $script:EpsApi.acr))" } } else { @{ Action = 'create'; Detail = "$($n.Registry) (Basic)" } } }
        'image'         { @{ Action = 'run'; Detail = "build $($n.Image):$($Ctx.Version) in $($n.Registry)" } }
        'sql'           { if (& $has "$rg/providers/Microsoft.Sql/servers/$($n.SqlServer)/databases/$($n.Database)" $script:EpsApi.sql) { @{ Action = 'exists'; Detail = "$($n.SqlServer)/$($n.Database) (an S0 or Basic database is raised to S1; any other size is kept$(Get-EpsSqlRerunPlanText -Ctx $Ctx))" } } else { @{ Action = 'create'; Detail = "$($n.SqlServer) (Entra-only, admin $(if ($Ctx.SqlAdminGroup.Name) { $Ctx.SqlAdminGroup.Name } else { $n.SqlAdminGroup })) + $($n.Database) (S1, 250 GB)" } } }
        'environment'   { if (& $has "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)" $script:EpsApi.aca) { @{ Action = 'exists'; Detail = $n.Environment } } else { @{ Action = 'create'; Detail = "$($n.Environment) (Consumption)" } } }
        'queues'        { if (& $has "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)" $script:EpsApi.st) { @{ Action = 'update'; Detail = "$($n.Storage) (queues + who may send / read checked$(& $keeps storage "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)" $script:EpsApi.st))" } } else { @{ Action = 'create'; Detail = "$($n.Storage) (no shared key) + one queue per work job; the tick may send, the engine read" } } }
        'jobs'          { @{ Action = 'run'; Detail = ((Get-EpsJobBodies -Ctx $Ctx -Image "$($n.Registry).azurecr.io/$($n.Image):$($Ctx.Version)") | ForEach-Object { $_.Name }) -join ', ' } }
        'jobstarter'    { @{ Action = 'run'; Detail = "remove role '$($n.JobStarterRole)' if an older install made it - only once a job started by its queue has run successfully here (else it stays, with a warning); read back: $($n.TickIdentity) holds no other role on $($n.ResourceGroup)" } }
        'graph'         { @{ Action = 'run'; Detail = "$($n.EngineIdentity): $((Get-EpsEngineGraphRoles -Ctx $Ctx) -join ', ')$(if (@($Ctx.ExcludeGraphRoles).Count) { ' (left out, not approved: ' + (@($Ctx.ExcludeGraphRoles) -join ', ') + ')' }); $($n.UpdaterIdentity): $($script:EpsUpdaterGraphRoles -join ', ') (framework §4.5 G5: the SQL admin group's membership through PIM for Groups), $($script:EpsUpdaterOwnerGraphRole) (SECAUDIT-1a: it owns the web app registration - only what it owns)" } }
        'exchange'      { @{ Action = 'run'; Detail = "$($n.EngineIdentity): Exchange.ManageAsApp + Entra role Exchange Recipient Administrator - only while user tagging, the identity report or a mailbox condition is on (when off: kept if held, nothing removed)" } }
        'webregistration' { $a = try { Find-EpsWebAppRegistration -Tag "eps-install-$($n.Suffix)" } catch { $null }; if ($a) { @{ Action = 'update'; Detail = "$($a.displayName) ($($a.appId)): api://, scope $($script:EpsWeb.Scope), consents, federated credential for $($n.WebIdentity)" } } else { @{ Action = 'create'; Detail = "app registration '$($n.WebAppRegistration)' (single tenant, code flow, no secret, assignment required, you assigned)" } } }
        'keyvault'      { $up = "; $($n.EngineIdentity) Key Vault Secrets User on the secret $($script:EpsUplinkSecret) only if Invardia has put it there (the install never creates or reads it)"
                          if (& $has "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)" $script:EpsWeb.KvApi) { @{ Action = 'exists'; Detail = "$($n.KeyVault)$(Get-EpsVaultPlanText -Ctx $Ctx) ($($n.WebIdentity) holds no Key Vault right: an older install's Crypto Service Encryption User on the key $($script:EpsWeb.KeyName) is removed)$up" } } else { @{ Action = 'create'; Detail = "$($n.KeyVault) (Standard, RBAC, purge protection); $($n.WebIdentity) holds no Key Vault right$up" } } }
        'frontimage'    { @{ Action = 'skip'; Detail = "not needed: the web app runs behind Microsoft's built-in sign-in (2.1.35) - no sign-in front image is built" } }
        'webapp'        { if (& $has "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" $script:EpsApi.aca) { @{ Action = 'update'; Detail = "$($n.WebApp) (behind Microsoft's built-in sign-in)" } } else { @{ Action = 'create'; Detail = "$($n.WebApp): the GUI on the ingress (8080) behind Microsoft's built-in sign-in, as $($n.WebIdentity) (its federated credential - no secret), the sign-in sessions in $($n.Storage)/$($script:EpsWeb.TokenContainer), scale 0-1" } } }
        'retiretick'    { if ($n.LegacyTickIdentity) { @{ Action = 'run'; Detail = "remove $($n.LegacyTickIdentity) after verify ran the tick as $($n.EngineIdentity): its role assignments, its database user, the identity - each read back" } } else { @{ Action = 'exists'; Detail = 'nothing to remove (the scheduler runs as the engine identity)' } } }
        'renamejobs'    { $rows = @(try { Get-EpsJobRenamePlan -Ctx $Ctx } catch { @() }); $todo = @($rows | Where-Object { $_.Action -in 'rename', 'finish' }); if (-not $todo.Count) { @{ Action = 'exists'; Detail = 'nothing to move (the jobs have the standard names)' } } else { @{ Action = $(if ($Ctx.RenameJobs) { 'run' } else { 'skip' }); Detail = "$(($todo | ForEach-Object { "$($_.Old) -> $($_.New) ($($_.Action), $($_.Trigger) trigger, runs as $($_.Identities -join '+')$(if (@($_.AlertRulesNamingOld).Count) { '; alert rules naming it: ' + ($_.AlertRulesNamingOld -join ', ') })$(if (@($_.JobScopedRoleAssignments).Count) { '; job-scoped roles copied: ' + @($_.JobScopedRoleAssignments).Count })$(if (@($_.RunningExecutions).Count) { '; waits for ' + ($_.RunningExecutions -join ', ') }))" }) -join '; ')$(if (-not $Ctx.RenameJobs) { ' - PLAN ONLY: run with -RenameJobs once Invardia approved this install''s plan' })" } } }
        'verify'        { @{ Action = 'run'; Detail = 'read back every resource and grant; start the tick once and wait for its run record; the web app answers and sends a page without a session to the Entra sign-in' } }
        default         { throw "unknown install step '$Id'" }
    }
}

function Invoke-EpsInstallStep {
    # The step's change (Invoke-EpsInstallStepCore). GLOBAL-NAME-TOKEN-1 point 3 (2.1.89): a step that creates a globally
    # unique name (registry, SQL server, storage, Key Vault) and is refused because the name is taken or held says so in
    # plain words with the way out (Get-EpsNameTakenAdvice) - never only Azure's raw 409; Azure's own text follows.
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)]$Ctx)
    try { Invoke-EpsInstallStepCore -Id $Id -Ctx $Ctx }
    catch {
        $kind = switch ($Id) { 'registry' { 'registry' } 'sql' { 'sql' } 'queues' { 'storage' } 'keyvault' { 'keyvault' } default { '' } }
        $nm = switch ($kind) { 'registry' { $Ctx.Names.Registry } 'sql' { $Ctx.Names.SqlServer } 'storage' { $Ctx.Names.Storage } 'keyvault' { $Ctx.Names.KeyVault } default { '' } }
        $adv = if ($kind -and $nm) { Get-EpsNameTakenAdvice -Kind $kind -Name "$nm" -Text "$($_.Exception.Message)" }
        if ($adv) { throw "$adv (Azure: $((("$($_.Exception.Message)") -split "`n")[0]))" }
        # TLS-INSPECTION-1 (owner 2026-12-07): a step whose error looks like TLS inspection (Azure's image check "EOF",
        # x509, a reset handshake) says the exact ask - allow 443 and exempt the hosts from inspection - after its own text
        # (an EPS-WAITING message keeps its prefix), and puts the host on the end-of-run blocked list
        $em = "$($_.Exception.Message)"
        if ($em -notmatch 'TLS/SSL inspection|Your firewall inspects or drops TLS' -and (Get-Command Get-EpsTlsInspectionHint -ErrorAction SilentlyContinue)) {
            $tls = Get-EpsTlsInspectionMatch -Text $em
            if ($tls) {
                $src = ''
                if ($Ctx.Network.Private) {
                    $role = if ($Id -in 'image', 'agentpool') { 'Endpoints' } else { 'Apps' }
                    $src = try { Get-EpsSubnetSource -Ctx $Ctx -Role $role } catch { '' }
                    if ($tls.Host -and $src) { Add-EpsBlocked -Ctx $Ctx -Source $src -Destination $tls.Host -Port 443 -Step $Id -Why $script:EpsTlsWhy }
                }
                throw "$em`n$(Get-EpsTlsInspectionHint -Text $em -Source $src -TrustLayerOn ("$($Ctx.CustomerTrustSwitch)" -ceq 'on'))"
            }
        }
        throw
    }
}

function Test-EpsJobStarterRetireProof {
    <# PURE. RIGHTS-WARN-1 (owner 2026-12-18, relayed by Invardia: "never remove a right before its replacement is proven working at
       that install"): may an older install's job-starter role (the tick's right to start jobs, replaced by queue-started jobs since
       2.0.9) go? -Jobs = the install's Container Apps jobs as ARM read them; -Executions = job name -> its executions ($null = they
       could not be read). Proven only when (a) at least one queue-started (Event) work job has a SUCCEEDED execution that its queue
       started (not one a person started by hand with its own variables), and (b) no queue-started job has a scale rule without its
       identity, an unproven-trigger mark (ACA-WRITE-API-1) or runs that could not be read. Otherwise the role stays.
       -> @{ Ok; Why; Proven (job names); Gaps } #>
    param([object[]]$Jobs = @(), [hashtable]$Executions = @{})
    $ev = @($Jobs | Where-Object { $_ -and "$($_.properties.configuration.triggerType)" -eq 'Event' })
    if (-not $ev.Count) { return @{ Ok = $false; Why = 'no queue-started work job could be read at this install'; Proven = @(); Gaps = @() } }
    $gaps = [System.Collections.Generic.List[string]]::new(); $proven = [System.Collections.Generic.List[string]]::new()
    foreach ($j in $ev) {
        $nm = "$($j.name)"
        if (@(Get-EpsTriggerIdentityGap -Job $j).Count) { $gaps.Add("$nm (its queue scale rule carries no identity)"); continue }
        if (Get-EpsTriggerMark -Job $j) { $gaps.Add("$nm (its queue trigger is not proven yet)"); continue }
        if (-not $Executions.ContainsKey($nm) -or $null -eq $Executions[$nm]) { $gaps.Add("$nm (its runs could not be read)"); continue }
        $own = @(@($j.properties.template.containers) | Where-Object { $_ } | ForEach-Object { $_.env } | Where-Object { $_ } | ForEach-Object { "$($_.name)" })
        $good = @(@($Executions[$nm]) | Where-Object {
            $_ -and "$($_.properties.status)" -eq 'Succeeded' -and
            -not @(@($_.properties.template.containers) | Where-Object { $_ } | ForEach-Object { $_.env } | Where-Object { $_ -and $own -notcontains "$($_.name)" }).Count })
        if ($good.Count) { $proven.Add($nm) }
    }
    if ($gaps.Count) { return @{ Ok = $false; Why = "not proven at this install: $($gaps -join '; ')"; Proven = @($proven); Gaps = @($gaps) } }
    if (-not $proven.Count) { return @{ Ok = $false; Why = 'no work job has a successful run started by its queue at this install yet'; Proven = @(); Gaps = @() } }
    @{ Ok = $true; Why = "a job started by its queue ran successfully here ($($proven -join ', ')), and every queue-started job carries its proven trigger"; Proven = @($proven); Gaps = @() }
}

function Invoke-EpsInstallStepCore {
    # The step's change. Idempotent: ARM PUT, read-before-add grants, IF NOT EXISTS SQL.
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $sub = "/subscriptions/$($Ctx.SubscriptionId)"; $rg = "$sub/resourceGroups/$($n.ResourceGroup)"
    $tags = @{ product = 'EntraPolicySuite'; version = $Ctx.Version }
    $priv = [bool]$Ctx.Network.Private   # NET-1: the private network install (the public install never sets it)
    $loadMi = {
        foreach ($k in 'EngineIdentity', 'TickIdentity', 'WebIdentity', 'DbInitIdentity', 'UpdaterIdentity', 'SupportReadIdentity', 'LegacySupportReadIdentity') {
            if ($Ctx.Identities[$k]) { continue }   # only what this run does not know yet (a resume, an identity added by a newer release)
            # the support query identity is new (an install made before 2.1.119 has none until its identities step); SUP-02's
            # id-eps-support is only READ - never made again (kept where it is until the support query proved itself)
            $m = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n[$k])" -ApiVersion $script:EpsApi.mi -AllowNotFound:($k -in 'SupportReadIdentity', 'LegacySupportReadIdentity')
            if (-not $m) { continue }
            $Ctx.Identities[$k] = @{ Id = $m.id; ClientId = $m.properties.clientId; PrincipalId = $m.properties.principalId }
        }
    }
    # the web facts a resumed install no longer has in memory: read back, never remembered in the journal
    $loadWeb = {
        if (-not $Ctx.Web) { $Ctx.Web = @{} }
        # RESUME-WEB-OBJECTID (NET-1 run 3): the jobs step on a resume fills ONLY ClientId - restore when ANY of the three is
        # missing, or the web-app step PATCHes applications/ with no id (Graph 405)
        if (-not $Ctx.Web.ClientId -or -not $Ctx.Web.AppObjectId -or -not $Ctx.Web.SpId) {
            $a = Find-EpsWebAppRegistration -Tag "eps-install-$($n.Suffix)"
            if (-not $a) { throw 'the web sign-in registration is missing - run the webregistration step (resume from it)' }
            $sp0 = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$($a.appId)'&`$select=id" -All)[0]
            $Ctx.Web.ClientId = [string]$a.appId; $Ctx.Web.AppObjectId = [string]$a.id; $Ctx.Web.SpId = [string]$sp0.id
        }
        if (-not $Ctx.Web.KeyId) {
            $k0 = Invoke-EpsArm -Path "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)/keys/$($script:EpsWeb.KeyName)" -ApiVersion $script:EpsWeb.KvApi -AllowNotFound
            if ($k0) { $Ctx.Web.KeyId = "$($k0.properties.keyUri)" }
        }
        if (-not $Ctx.Web.Fqdn) {
            $w0 = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -ApiVersion $script:EpsApi.aca -AllowNotFound
            if ($w0) { $Ctx.Web.Fqdn = "$($w0.properties.configuration.ingress.fqdn)".ToLowerInvariant(); $Ctx.Web.Url = "https://$($Ctx.Web.Fqdn)/" }
        }
    }
    switch ($Id) {
        'resourcegroup' {
            # NAM-01 (framework §5.5): every resource group carries product, ring, edition, hosting, tenant, owner, purpose.
            # A re-run MERGES: tags the customer set stay, an owner / ring already there is never overwritten by an empty one.
            $old = Invoke-EpsArm -Path $rg -ApiVersion $script:EpsApi.rg -AllowNotFound
            $t = [ordered]@{}; if ($old -and $old.tags) { foreach ($p in $old.tags.PSObject.Properties) { $t[$p.Name] = "$($p.Value)" } }
            foreach ($k in $tags.Keys) { $t[$k] = $tags[$k] }
            # PRO-COMMUNITY-SAME (2026-11-11): the REAL edition (was 'community' for every install, Pro included); a re-run
            # with the Community launcher on a Pro install keeps 'pro' (as the update job's EPS_INSTALL_EDITION does below)
            # TRIAL-PARITY (2.1.93): the tag says 'trial' for a trial install (PIM's tag), kept by a re-run as 'pro' is
            $t.edition = Resolve-EpsInstallEdition -Run "$($Ctx.Edition)" -Existing "$($t['edition'])"; $t.hosting = 'ca'; $t.tenant = "$($Ctx.TenantId)"
            $t.purpose = 'Entra Policy Suite: Conditional Access, user and device tagging, identity reporting'
            if ("$($Ctx.Ring)" -match '^([0-9]|10)$') { $t.ring = "r$($Ctx.Ring)" }
            if (-not $t.Contains('owner') -and "$($Ctx.Person.Upn)" -match '^[^\x00-\x1f<>%&\\?/]{1,200}$') { $t.owner = "$($Ctx.Person.Upn)" }
            [void](Invoke-EpsArm -Method PUT -Path $rg -ApiVersion $script:EpsApi.rg -Body @{ location = $(if ($old) { $old.location } else { $Ctx.Location }); tags = $t })
        }
        'identities' {
            foreach ($k in 'EngineIdentity', 'TickIdentity', 'WebIdentity', 'DbInitIdentity', 'UpdaterIdentity', 'SupportReadIdentity') {
                $m = Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n[$k])" -ApiVersion $script:EpsApi.mi -Body @{ location = $Ctx.Location; tags = $tags }
                $Ctx.Identities[$k] = @{ Id = $m.id; ClientId = $m.properties.clientId; PrincipalId = $m.properties.principalId }
            }
        }
        'logs' {
            $lw = Invoke-EpsArm -Path "$rg/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)" -ApiVersion $script:EpsApi.law -AllowNotFound
            [void](Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)" -ApiVersion $script:EpsApi.law -Body @{ location = $(if ($lw.location) { $lw.location } else { $Ctx.Location }); tags = (Get-EpsMergedTags -Resource $lw -Set $tags); properties = @{ sku = @{ name = 'PerGB2018' }; retentionInDays = (Get-EpsRerunKeep -Kind logs -Old $lw).Retention } })
        }
        'registry' {
            & $loadMi
            $acrBody = @{ location = $Ctx.Location; tags = $tags; sku = @{ name = 'Basic' }; properties = @{ adminUserEnabled = $false } }
            $old = Invoke-EpsArm -Path "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" -ApiVersion $script:EpsApi.acr -AllowNotFound
            $acrBody.tags = Get-EpsMergedTags -Resource $old -Set $tags
            if (-not $priv) {
                # setup run again (2.1.139): a larger size and a closed door stay
                $kr = Get-EpsRerunKeep -Kind registry -Old $old
                if ($kr.Sku) { $acrBody.sku.name = $kr.Sku }; if ($kr.Public) { $acrBody.properties.publicNetworkAccess = $kr.Public }
            } else {
                # private: Premium (private endpoint, build pool); a NEW registry is created with public access off and no
                # exception; an existing one (public -> private) keeps its setting until the lockdown step
                $acrBody.sku.name = 'Premium'
                $acrBody.properties.publicNetworkAccess = if ($old) { if ("$($old.properties.publicNetworkAccess)") { "$($old.properties.publicNetworkAccess)" } else { 'Enabled' } } else { 'Disabled' }
                $acrBody.properties.networkRuleBypassOptions = if ($old) { if ("$($old.properties.networkRuleBypassOptions)") { "$($old.properties.networkRuleBypassOptions)" } else { 'AzureServices' } } else { 'None' }
            }
            $acr = Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" -ApiVersion $script:EpsApi.acr -Body $acrBody
            # 2.1.159: the earlier support identity pulls an image only while its job is still there - the role is never given again after that
            $oldSupJob = [bool]($Ctx.Identities.LegacySupportReadIdentity.PrincipalId -and (Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($n.LegacySupportReadJob)" -ApiVersion $script:EpsApi.acajob -AllowNotFound))
            foreach ($k in 'EngineIdentity', 'TickIdentity', 'WebIdentity', 'DbInitIdentity', 'UpdaterIdentity', 'SupportReadIdentity', 'LegacySupportReadIdentity') { if (-not $Ctx.Identities[$k].PrincipalId -or ($k -eq 'LegacySupportReadIdentity' -and -not $oldSupJob)) { continue }; Add-EpsRoleAssignment -Scope $acr.id -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.AcrPull)" -PrincipalId $Ctx.Identities[$k].PrincipalId }
        }
        'image' {
            $regId = "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)"
            if ($priv) {
                # IN-VNET-1 point 3 (resume): this version's image already built in the registry (its own run record, ARM) is
                # not built again - the pool is not even started
                $have = Find-EpsAcrBuiltImage -RegistryId $regId -ImageName "$($n.Image):$($Ctx.Version)"
                if ($have) { $Ctx.ImageDigest = $have.Digest; return @{ Note = "$($n.Image):$($Ctx.Version) is already built in $($n.Registry) (run $($have.RunId), read through Azure Resource Manager) - not built again" } }
            }
            $ctxFile = New-EpsBuildContext -SolutionRoot $Ctx.SolutionRoot
            try {
                # private: the build runs on the pool INSIDE the network; the digest comes from the build's own run record
                # (ARM), never from reading the registry afterwards - its data plane is closed then (PIM Setup-PimContainers).
                # IN-VNET-1: this machine only uploads the build context to the registry's task storage (the upload URL ARM
                # hands out) - it never reaches the registry's private names
                $b = Invoke-EpsAcrBuild -RegistryId $regId -ContextPath $ctxFile -DockerFile 'SOLUTIONS/EntraPolicySuite/tools/eps-engine/Dockerfile' -ImageName "$($n.Image):$($Ctx.Version)" -BuildArgs (Get-EpsImageBuildArgs -Root $Ctx.SolutionRoot -Version "$($Ctx.Version)") -PollSeconds ($Ctx.PollSeconds ?? 10) -AgentPoolName $(if ($priv) { $n.AgentPool } else { '' })
                $Ctx.ImageDigest = $b.Digest
            } catch {
                # IN-VNET-1 point 4: a build inside the network that could not reach a host - named with the pool's subnet as source
                if ($priv) { $bs = Get-EpsSubnetSource -Ctx $Ctx -Role Endpoints; foreach ($x in @(Get-EpsBlockedFromText -Text "$($_.Exception.Message)")) { Add-EpsBlocked -Ctx $Ctx -Source "$bs (the build pool $($n.AgentPool))" -Destination $x.Host -Port $x.Port -Step 'image' -Why $x.Why } }
                throw
            } finally { Remove-Item -LiteralPath $ctxFile -ErrorAction SilentlyContinue }
        }
        'sql' {
            $srv = "$rg/providers/Microsoft.Sql/servers/$($n.SqlServer)"
            Assert-EpsSupportNotSqlAdmin -Ctx $Ctx -InStep   # SQLADMIN-SUPPORT-NEVER-1: also when a resumed run skipped 'sqladmins'
            # -SqlLocation: Azure SQL may refuse new servers in a region (North Europe, 2026-10-30) while the rest is fine there
            $sqlLoc = if ($Ctx.SqlLocation) { $Ctx.SqlLocation } else { $Ctx.Location }
            # the SQL server's Entra admin (framework §12.23 P5, owner 2026-11-01): an EXISTING server keeps the admin it has
            # (a re-run never takes the customer's admin group away); a group still named with the old product name is renamed to the standard grp-eps-sql-admins in place (same object, same sid);
            # a NEW server gets the SQL admin GROUP the step 'sqladmins' set up (SEC-08: the customer's -SqlAdminGroupId or
            # grp-eps-sql-admins, with the database setup job's identity in it); only when that group could not be set up,
            # whoever installs: a person (sid = object id) or, through the Invardia Support app, an application (sid = its client id)
            $old = Invoke-EpsArm -Path $srv -ApiVersion $script:EpsApi.sql -AllowNotFound
            # a resumed install no longer has the group in memory: find it again (never created here)
            if (-not $old -and -not ($Ctx.SqlAdminGroup -and $Ctx.SqlAdminGroup.ObjectId)) { & $loadMi; [void](Initialize-EpsSqlAdminGroup -Ctx $Ctx -NoCreate) }
            $admin = if ($old -and $old.properties.administrators -and $old.properties.administrators.sid) {
                $a = $old.properties.administrators
                $k = @{ administratorType = 'ActiveDirectory'; azureADOnlyAuthentication = $true; login = $a.login; sid = $a.sid; tenantId = $a.tenantId }
                if ("$($a.principalType)") { $k.principalType = "$($a.principalType)" }   # older servers report none (live 2026-11-01)
                $k
            } elseif ($Ctx.SqlAdminGroup) {
                @{ administratorType = 'ActiveDirectory'; azureADOnlyAuthentication = $true; principalType = 'Group'; login = $Ctx.SqlAdminGroup.Name; sid = $Ctx.SqlAdminGroup.ObjectId; tenantId = $Ctx.TenantId }
            } else {
                # SUPPORT-APP-DB-1 point 5 (2.1.122): this fallback is for a customer admin (a person) only - the Invardia Support
                # app is never made the SQL server's admin (no hand-back would take that away); stopped with the customer's step
                $who = Get-EpsSqlAdminFallbackRefusal -Person $Ctx.Person -SupportAppId "$($Ctx.SupportSeed.AppId)"
                # 2.1.122 walk-through S5: another team (the customer) must act = a WAITING stop, exit 10 (EPS-WAITING, as the network stops)
                if ($who) { throw "EPS-WAITING: the SQL admin group could not be set up$(if ($Ctx.DbJob -and "$($Ctx.DbJob.Why)") { " ($($Ctx.DbJob.Why))" }), and this install runs as $who - it is never made the SQL server's admin. Nothing was created for SQL. The customer's step: create a role-assignable security group (for example $($n.SqlAdminGroup)), or use your own, and name it with -SqlAdminGroupId; or run the install as a customer admin (a person, who then becomes the server's admin)." }
                @{ administratorType = 'ActiveDirectory'; azureADOnlyAuthentication = $true; principalType = $(if ($Ctx.Person.PrincipalType) { $Ctx.Person.PrincipalType } else { 'User' })
                   login = $Ctx.Person.Upn; sid = $(if ($Ctx.Person.Sid) { $Ctx.Person.Sid } else { $Ctx.Person.ObjectId }); tenantId = $Ctx.TenantId }
            }
            # the standard group name (framework §12.11c, owner 2026-11-04): the admin group still named with the old product name
            # is renamed in place (same object id = same sid, so nobody loses access) and the server's admin entry follows it.
            # Only that exact old name: a customer's own group keeps the name the customer gave it. A refused rename (no right
            # to rename groups) never stops the install - it is said, and the next run tries again.
            if ("$($admin.principalType)" -in 'Group', '' -and "$($admin.login)" -eq $n.LegacySqlAdminGroup -and "$($admin.sid)" -match '^[0-9a-fA-F-]{36}$') {
                try {
                    $grp = Invoke-EpsGraph -Path "groups/$($admin.sid)?`$select=id,displayName"
                    if ("$($grp.displayName)" -ceq $n.LegacySqlAdminGroup) {
                        Invoke-EpsWithRetry { [void](Invoke-EpsGraph -Method PATCH -Path "groups/$($admin.sid)" -Body @{ displayName = $n.SqlAdminGroup }) }
                        [void](Wait-EpsGraphDisplayName -Path "groups/$($admin.sid)" -Want $n.SqlAdminGroup)
                        if (-not $Ctx.Renamed) { $Ctx.Renamed = [System.Collections.Generic.List[string]]::new() }
                        $Ctx.Renamed.Add("group '$($n.LegacySqlAdminGroup)' -> '$($n.SqlAdminGroup)' (the SQL server's Entra admin, same object)")
                    }
                    if ("$($grp.displayName)" -ceq $n.LegacySqlAdminGroup -or "$($grp.displayName)" -ceq $n.SqlAdminGroup) { $admin.login = $n.SqlAdminGroup }
                } catch { Write-Host "  note     the SQL admin group '$($admin.login)' was not renamed to $($n.SqlAdminGroup): $($_.Exception.Message) - the next run tries again" -ForegroundColor Yellow }
            }
            # private (NET-1): a NEW server is created with public access off and no firewall rule at all; an existing one
            # (public -> private) keeps its setting until the lockdown step, after the inside check
            # public, run AGAIN (2.1.139, framework installer rule 11): a server whose public access was turned off keeps it off, and
            # a firewall rule that was taken away stays away - unless the person who runs setup says yes. An unfinished first
            # install (no database yet) still gets its rule.
            $kp = Get-EpsRerunKeep -Kind sql -Old $old
            $hadDb = [bool]($old -and (Invoke-EpsArm -Path "$srv/databases/$($n.Database)" -ApiVersion $script:EpsApi.sql -AllowNotFound))
            $fwGone = $hadDb -and -not $priv -and -not (Invoke-EpsArm -Path "$srv/firewallRules/AllowAllWindowsAzureIps" -ApiVersion $script:EpsApi.sql -AllowNotFound)
            $open = $true
            if (-not $priv -and ($kp.Public -eq 'Disabled' -or $fwGone)) {
                $shut = @($(if ($kp.Public -eq 'Disabled') { 'its public network access is off' }), $(if ($fwGone) { 'the firewall rule that lets Azure services in is not there' }) | Where-Object { $_ }) -join ', and '
                $open = [bool]($Ctx.AskYes -and (& $Ctx.AskYes "The SQL server $($n.SqlServer): $shut. This install is set up to reach it that way. Open it again?"))
                if (-not $open) { Write-Host "  note     $($n.SqlServer): $shut - it stays that way. If the jobs cannot reach the database, run setup at a prompt and say yes, or install with a private network." -ForegroundColor Yellow }
            }
            $pna = if (-not $priv) { if ($kp.Public -eq 'Disabled' -and -not $open) { 'Disabled' } else { 'Enabled' } } elseif ($old -and "$($old.properties.publicNetworkAccess)") { "$($old.properties.publicNetworkAccess)" } else { 'Disabled' }
            [void](Invoke-EpsArm -Method PUT -Path $srv -ApiVersion $script:EpsApi.sql -Body @{ location = $(if ($old) { $old.location } else { $sqlLoc }); tags = (Get-EpsMergedTags -Resource $old -Set $tags); properties = @{ minimalTlsVersion = $kp.Tls; publicNetworkAccess = $pna; administrators = $admin } })
            # the jobs reach SQL from Azure (external exposure, DESIGN §2); a private install reaches it through its endpoint
            if (-not $priv -and ($open -or -not $fwGone)) { [void](Invoke-EpsArm -Method PUT -Path "$srv/firewallRules/AllowAllWindowsAzureIps" -ApiVersion $script:EpsApi.sql -Body @{ properties = @{ startIpAddress = '0.0.0.0'; endIpAddress = '0.0.0.0' } }) }
            # framework §0 SIZING (owner 2026-11-04 "so we initially deliver from the learnings" / "same with sql", OPEN-27):
            # a new database starts at S1 / 250 GB; an existing one is only RAISED - a Basic / S0 database goes to S1, any
            # other size (one the customer or support set) is kept, and the size limit is never lowered
            $dbPath = "$srv/databases/$($n.Database)"
            $oldDb = Invoke-EpsArm -Path $dbPath -ApiVersion $script:EpsApi.sql -AllowNotFound
            $Ctx.NewDatabase = -not $oldDb   # a new database has every feature off (the exchange step needs no SQL read then)
            # SIZING-1 b (2.1.92): the database's own tags are KEPT (a re-run removed a customer's invardia-sql-tier-pin with the
            # rest), the install's set again; a pinned tier is never raised (Get-EpsSqlTargetSize -Pin, the shared floor only)
            $dbTags = [ordered]@{}
            $odt = if ($oldDb) { $oldDb.tags } else { $null }
            if ($odt) { foreach ($p in @(if ($odt -is [System.Collections.IDictionary]) { $odt.Keys } else { $odt.PSObject.Properties.Name })) { $dbTags["$p"] = "$(if ($odt -is [System.Collections.IDictionary]) { $odt[$p] } else { $odt.$p })" } }
            foreach ($k in @($tags.Keys)) { $dbTags["$k"] = "$($tags[$k])" }
            $size = Get-EpsSqlTargetSize -Current $oldDb -Pin "$($dbTags[$script:EpsSqlTierPinTag])"
            if ($size.Pinned) { Write-Host "  note     $($n.Database): $($script:EpsSqlTierPinTag) = $($dbTags[$script:EpsSqlTierPinTag]) - its tier is kept$(if ($size.Raised) { ' (Basic raised to the floor S0)' })" -ForegroundColor Yellow }
            $dbBody = @{ location = $(if ($oldDb) { $oldDb.location } else { $sqlLoc }); tags = $dbTags; properties = @{ maxSizeBytes = $size.MaxSizeBytes } }
            if ($size.Sku) { $dbBody.sku = $size.Sku }
            [void](Invoke-EpsArm -Method PUT -Path $dbPath -ApiVersion $script:EpsApi.sql -Body $dbBody)
            # SQL-AUDIT (2.1.89, framework SECURITY-BASELINE-1): the server's auditing to the install's own workspace, the 10 groups,
            # 2.1.90 THE ONE FILTER (only the engine's and the web app's batch / RPC completed events left out), the audit table kept 90 days (Invoke-EpsSqlAuditConverge, read back). It never stops the install: said.
            try { & $loadMi } catch { }
            $lawA = try { Invoke-EpsArm -Path "$rg/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)" -ApiVersion $script:EpsApi.law -AllowNotFound } catch { $null }
            $au = Invoke-EpsSqlAuditConverge -SubscriptionId $Ctx.SubscriptionId -ResourceGroup $n.ResourceGroup -ServerName $n.SqlServer -TenantId $Ctx.TenantId -WorkspaceId "$($lawA.id)" -ExcludeClientIds @("$($Ctx.Identities.EngineIdentity.ClientId)", "$($Ctx.Identities.WebIdentity.ClientId)" | Where-Object { $_ }) -KeepClientIds @("$($Ctx.Identities.UpdaterIdentity.ClientId)", "$($Ctx.Identities.DbInitIdentity.ClientId)" | Where-Object { $_ }) -PollSeconds ($Ctx.PollSeconds ?? 10)
            return @{ Note = ($au.Lines -join '; ') }
        }
        'sqladmins' {
            & $loadMi
            # framework §4.5 G1 / G3a: replacing a NON-role-assignable admin group is the operator's step (-ReplaceSqlAdminGroup);
            # without the switch the group is only reported (a finding), never moved
            if ($Ctx.ReplaceSqlAdminGroup) {
                $rp = Invoke-EpsSqlAdminGroupReplace -Ctx $Ctx   # throws on a refusal (the admin is never left without a working path)
                Write-Host "  replace  $($rp.Text)" -ForegroundColor $(if ($rp.State -eq 'waiting') { 'Yellow' } else { 'Gray' })
            }
            $r = Initialize-EpsSqlAdminGroup -Ctx $Ctx
            if ($Ctx.ReplaceSqlAdminGroup -and $rp) { $r.Why = "$($rp.Text); $($r.Why)" }
            if (-not $r.Use) { Write-Host "  note     $($r.Why)" -ForegroundColor Yellow }
            return @{ Note = $r.Why }
        }
        'database' {
            # SEC-08 plan A: the job caj-eps-dbinit does it as its own identity (in the SQL admin group). Only when the
            # server's admin cannot hold the job's identity (a person / application admin of an older install, or the
            # group could not be set up) does it run as the signed-in admin, as before - said plainly.
            & $loadMi
            $mode = if ($Ctx.DbJob) { $Ctx.DbJob } else { Initialize-EpsSqlAdminGroup -Ctx $Ctx -NoCreate }
            $sa = if ("$($Ctx.Person.PrincipalType)" -in '', 'User' -and $Ctx.Person.ObjectId) { @{ Upn = $Ctx.Person.Upn; ObjectId = $Ctx.Person.ObjectId } }
            # WEBAPP-ONDEMAND-1 (2.1.89): -WebAppAlwaysOn becomes the setting (the update job applies it from then on); without
            # the switch nothing is written - the setting keeps what it has (default false = on demand)
            $wset = Get-EpsInstallSettingSeed -Ctx $Ctx
            # IN-VNET-1 (owner 2026-12-07): a PRIVATE install sets up its database ONLY inside the network, through the job -
            # never as the signed-in person from this machine (its SQL answers only through the private endpoint)
            if ($priv -and -not $mode.Use) { throw "a private install sets up its database only INSIDE the network, through the job $($n.DbInitJob) (it signs in as $($n.DbInitIdentity), a member of the SQL server's admin group) - never from this machine; that job cannot be used here: $($mode.Why). Make a group that holds $($n.DbInitIdentity) the SQL server's Entra admin (on a new server: -SqlAdminGroupId, or let the install make $($n.SqlAdminGroup)), then run the same command again - it resumes here" }
            # SQLADMIN-SUPPORT-NEVER-1 point 2 (2.1.147): never the database steps as the Support app
            if ((Test-EpsSignedInApp $Ctx.Person) -and -not $mode.Use) { throw (Get-EpsDbStepsAppLine -Job $n.DbInitJob -Identity $n.DbInitIdentity) }
            if ($mode.Use) {
                $dbArgs = @{ Ctx = $Ctx; SuperAdmin = $sa; SupportSeed = $Ctx.SupportSeed; DropSignin = $true }
                if ($wset.Count) { $dbArgs.Settings = $wset; $dbArgs.By = "$(if ($Ctx.Person.Upn) { $Ctx.Person.Upn } else { 'the install' })" }
                $j = try { Invoke-EpsDbInitJob @dbArgs }   # 2.1.40: the install makes the web app with Microsoft's built-in sign-in - no front
                catch {
                    $dm = "$($_.Exception.Message)"
                    # IN-VNET-1 point 4: the job's own lines (ARM -> Log Analytics) name what it could not reach - source the apps subnet
                    if ($priv -and $dm -match "\(($([regex]::Escape($n.DbInitJob))-[A-Za-z0-9-]+)\)") {
                        $dl = @(Read-EpsJobLogLines -Ctx $Ctx -Job $n.DbInitJob -Execution $Matches[1] -WaitSeconds ($Ctx.JobLogWaitSeconds ?? 300))
                        $bs = Get-EpsSubnetSource -Ctx $Ctx -Role Apps
                        foreach ($x in @(Get-EpsBlockedFromText -Text ($dl -join "`n") -DefaultHost "$($n.SqlServer).database.windows.net" -DefaultPort 1433 -DefaultWhen '(?i)SQL could not be reached|network-related|error: (26|35|40)|Connection Timeout Expired|actively refused')) { Add-EpsBlocked -Ctx $Ctx -Source $bs -Destination $x.Host -Port $x.Port -Step 'database' -Why $x.Why }
                        if ($dl.Count) { throw "$dm`nIts lines (read through Azure Resource Manager):`n$(@($dl | Select-Object -Last 15 | ForEach-Object { "  $_" }) -join "`n")" }
                    }
                    throw
                }
                # SUPPORT-APP-DB-1 (2.1.122): the install's end reads this execution's line on the Support app's database user
                $Ctx.DbJobExecution = "$($j.Execution)"
                # OPEN-01: the support-access job (every 5 min, as the same identity) - only where the setup job can run
                $sj = Get-EpsSupportJobBody -Ctx $Ctx -Image "$($n.Registry).azurecr.io/$($n.Image):$($Ctx.Version)"
                # 2.1.124: the re-put keeps the job's invardia-* tags (invardia-code-version moves to this version)
                $sjHad = try { Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($sj.Name)" -ApiVersion $script:EpsApi.acajob -AllowNotFound } catch { $null }
                $sj.Body = Merge-EpsKeptIuTags -Body $sj.Body -Existing $sjHad
                [void](Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.App/jobs/$($sj.Name)" -ApiVersion $script:EpsApi.acajob -Body $sj.Body)
                return @{ Note = "the job $($n.DbInitJob) ($($j.Execution)) read every principal back after $($j.Seconds) s - no SQL right for you; $($sj.Name) applies the support consent every 5 min" }
            }
            Invoke-EpsSetupSql -Ctx $Ctx -Schema
            # the roles first (a member needs its role), each user in its own role only
            $gl = Get-EpsGrantList -SolutionRoot $Ctx.SolutionRoot
            Invoke-EpsSetupSql -Ctx $Ctx -Script ((@(Get-EpsGrantScript -GrantList $gl) + @(foreach ($p in Get-EpsDbInitPrincipals -Ctx $Ctx -GrantList $gl) { Get-EpsSqlUserScript -Name $p.name -ClientId $p.clientId -Role $p.role })) -join "`n")
            $sqlText = Get-EpsSigninDropSql -WebUser $n.WebIdentity   # 2.1.40: no sign-in front - its old schema goes
            if ($sa) { $sqlText += "`n" + (Get-EpsFirstSuperAdminSql -Upn $sa.Upn -ObjectId $sa.ObjectId) }
            if ($wset.Count) { $sqlText += "`n" + (Get-EpsDbInitSettingsSql -Settings $wset -By "$(if ($Ctx.Person.Upn) { $Ctx.Person.Upn } else { 'the install' })") }
            Invoke-EpsSetupSql -Ctx $Ctx -Script $sqlText
            # PRIVATE-SUPPORT-READ-1 v2 (2.1.118): the support query's schema, journal, views and read identity - batch by batch
            # (the helper's journal script stops at its first error); the read-back runs with the database setup job
            if ("$($Ctx.Identities.SupportReadIdentity.ClientId)" -match '^[0-9a-fA-F-]{36}$') {
                foreach ($b in @(Get-EpsSupportQueryDeployPlan -ClientId "$($Ctx.Identities.SupportReadIdentity.ClientId)" -SolutionRoot $Ctx.SolutionRoot)) { Invoke-EpsSetupSql -Ctx $Ctx -Script $b.Sql }
            }
            return @{ Note = "as you, the server's admin - $($mode.Why)" }
        }
        'environment' {
            $law = Invoke-EpsArm -Path "$rg/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)" -ApiVersion $script:EpsApi.law
            $key = (Invoke-EpsArm -Method POST -Path "$($law.id)/sharedKeys" -ApiVersion $script:EpsApi.law -Body @{}).primarySharedKey
            if ($priv) {
                # inside the network (apps subnet, internal = no public address). An environment cannot move into a network:
                # a public install converted to private gets this NEW one; the public one is removed after the inside check
                Read-EpsNetworkFacts -Ctx $Ctx
                [void](Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)" -ApiVersion $script:EpsApi.aca -Body (New-EpsPrivateEnvironmentBody -Ctx $Ctx -LawCustomerId $law.properties.customerId -LawKey $key))
                $Ctx.Network.EnvDomain = $null
                break
            }
            [void](Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)" -ApiVersion $script:EpsApi.aca -Body @{ location = $Ctx.Location; tags = $tags
                properties = @{ workloadProfiles = @(@{ name = 'Consumption'; workloadProfileType = 'Consumption' })
                    appLogsConfiguration = @{ destination = 'log-analytics'; logAnalyticsConfiguration = @{ customerId = $law.properties.customerId; sharedKey = $key } } } })
        }
        'queues' {
            # SEC-AUDIT-1 S4 (2.0.9): one queue per work job in the install's own storage account - no shared key (Entra
            # only), TLS 1.2, no public blob. The tick: Message Sender on each queue (it cannot read, delete or start
            # anything); the engine: Message Processor on each queue (read + delete; KEDA counts with it).
            & $loadMi
            $st = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)"
            $stProps = @{ allowSharedKeyAccess = $false; minimumTlsVersion = 'TLS1_2'; allowBlobPublicAccess = $false; supportsHttpsTrafficOnly = $true; defaultToOAuthAuthentication = $true }
            $old = Invoke-EpsArm -Path $st -ApiVersion $script:EpsApi.st -AllowNotFound
            if (-not $priv) {
                # setup run again (2.1.139): a closed door and its rules stay
                $ks = Get-EpsRerunKeep -Kind storage -Old $old
                if ($ks.Public) { $stProps.publicNetworkAccess = $ks.Public }; if ($ks.Acls) { $stProps.networkAcls = $ks.Acls }
            } else {
                # private: a NEW account is created with public access off and no exception (the queues are reached through
                # their private endpoint); an existing one (public -> private) keeps its setting until the lockdown step
                if ($old) { if ("$($old.properties.publicNetworkAccess)") { $stProps.publicNetworkAccess = "$($old.properties.publicNetworkAccess)" }; if ($old.properties.networkAcls) { $stProps.networkAcls = $old.properties.networkAcls } }
                else { $stProps.publicNetworkAccess = 'Disabled'; $stProps.networkAcls = @{ defaultAction = 'Deny'; bypass = 'None' } }
            }
            [void](Invoke-EpsArm -Method PUT -Path $st -ApiVersion $script:EpsApi.st -Body @{ location = $Ctx.Location; tags = (Get-EpsMergedTags -Resource $old -Set $tags); kind = 'StorageV2'; sku = @{ name = 'Standard_LRS' }
                properties = $stProps })
            $sw = [Diagnostics.Stopwatch]::StartNew()
            do { $sa = Invoke-EpsArm -Path $st -ApiVersion $script:EpsApi.st; if ("$($sa.properties.provisioningState)" -eq 'Succeeded') { break }; Start-Sleep -Seconds ($Ctx.PollSeconds ?? 5) } while ($sw.Elapsed.TotalSeconds -lt 300)
            if ($sa.properties.allowSharedKeyAccess -ne $false) { throw "the storage account $($n.Storage) allows shared keys - refused (Entra only)" }
            # PRIVATE-SUPPORT-READ-1 v2 (owner decision 15f4b90b, 2.1.118): the support query job's own queue eps-support-query -
            # id-eps-support-read holds Message Processor (read + delete the request) AND Reader (KEDA counts the queue with it)
            # on THIS queue only; the Invardia Support app may ONLY send to it (Message Sender), and only when the customer gave
            # the install its id (-SupportAppId). No ARM right on the job for anyone.
            # PRIVATE-SUPPORT-READ-1 v4 (2.1.122): the Sender follows the support level - given from read (the helper's
            # 'metadata') up, taken off at none (Test-EpsSupportQuerySenderWanted)
            if ($Ctx.Identities.SupportReadIdentity.PrincipalId) {
            $sq = "$st/queueServices/default/queues/$(Get-EpsJobQueueName 'caj-eps-support-query')"
            [void](Invoke-EpsArm -Method PUT -Path $sq -ApiVersion $script:EpsApi.st -Body @{ properties = @{} })
            Add-EpsRoleAssignment -Scope $sq -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.QueueProcessor)" -PrincipalId $Ctx.Identities.SupportReadIdentity.PrincipalId
            Add-EpsRoleAssignment -Scope $sq -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.QueueReader)" -PrincipalId $Ctx.Identities.SupportReadIdentity.PrincipalId
            if ($Ctx.SupportSeed -and "$($Ctx.SupportSeed.AppId)" -match '^[0-9a-f-]{36}$') {
                $ssp = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$($Ctx.SupportSeed.AppId)'&`$select=id" -All)[0]
                $sqSend = Test-EpsSupportQuerySenderWanted -Level "$($Ctx.SupportSeed.Level)"
                if ($ssp.id -and $sqSend -eq $true) { Add-EpsRoleAssignment -Scope $sq -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.QueueSender)" -PrincipalId "$($ssp.id)" }
                elseif ($ssp.id -and $sqSend -eq $false) { if (Remove-EpsSupportQuerySender -Scope $sq -PrincipalId "$($ssp.id)") { Write-Host "  note     support access none: the Invardia Support app's Message Sender on the support query queue removed" -ForegroundColor Yellow } }
                elseif (-not $ssp.id) { Write-Host "  note     the Invardia Support app is not in this tenant - it cannot ask for a support read until it is" -ForegroundColor Yellow }
            }
            }
            # SUP-02 (2.0.101): its queue's rights are kept where the queue still is (until the support query proved itself, 2.1.119)
            $oq = "$st/queueServices/default/queues/$(Get-EpsJobQueueName 'caj-eps-supportread')"
            if ($Ctx.Identities.LegacySupportReadIdentity.PrincipalId -and (Invoke-EpsArm -Path $oq -ApiVersion $script:EpsApi.st -AllowNotFound)) {
                Add-EpsRoleAssignment -Scope $oq -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.QueueProcessor)" -PrincipalId $Ctx.Identities.LegacySupportReadIdentity.PrincipalId
                Add-EpsRoleAssignment -Scope $oq -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.QueueReader)" -PrincipalId $Ctx.Identities.LegacySupportReadIdentity.PrincipalId
            }
            foreach ($d in Get-EpsDefaultJobSchedule | Where-Object Implemented) {
                $qp = "$st/queueServices/default/queues/$(Get-EpsJobQueueName $d.AcaJobName)"
                [void](Invoke-EpsArm -Method PUT -Path $qp -ApiVersion $script:EpsApi.st -Body @{ properties = @{} })
                # the scheduler's Sender and the reader's Processor + Reader from ONE table (Get-EpsJobQueueGrants): the engine
                # on a work job's queue, id-eps-updater on the update job's own queue (2.1.120, owner decision d9d532f5: the
                # engine keeps Sender only there)
                foreach ($w in @(Get-EpsJobQueueGrants -Job "$($d.Job)" -Principals @{ TickIdentity = "$($Ctx.Identities.TickIdentity.PrincipalId)"; EngineIdentity = "$($Ctx.Identities.EngineIdentity.PrincipalId)"; UpdaterIdentity = "$($Ctx.Identities.UpdaterIdentity.PrincipalId)" })) {
                    Add-EpsRoleAssignment -Scope $qp -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole[$w.Role])" -PrincipalId $w.Principal
                }
                # FAST-START (owner 2026-11-09 "Web may send a wake-up"): the web identity may SEND to the wake queue - nothing else
                if ($d.Job -eq 'Wake' -and $Ctx.Identities.WebIdentity.PrincipalId) { Add-EpsRoleAssignment -Scope $qp -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.QueueSender)" -PrincipalId $Ctx.Identities.WebIdentity.PrincipalId }
            }
        }
        'jobs' {
            & $loadMi
            # the web registration's client id (the engine's signed-request pin) - read back, never remembered in the journal
            if (-not $Ctx.Web) { $Ctx.Web = @{} }
            if (-not $Ctx.Web.ClientId) {
                $a = Find-EpsWebAppRegistration -Tag "eps-install-$($n.Suffix)"
                if (-not $a -or "$($a.appId)" -notmatch '^[0-9a-fA-F-]{36}$') { throw 'the web sign-in registration is missing - the engine jobs need its client id (run the webregistration step first)' }
                $Ctx.Web.ClientId = [string]$a.appId
            }
            $image = "$($n.Registry).azurecr.io/$($n.Image):$($Ctx.Version)"
            # the web app's address (alert links, UPLINK-1): its name in the environment's default domain - known before the app exists
            if (-not $Ctx.WebUrl) { $ce = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)" -ApiVersion $script:EpsApi.aca -AllowNotFound; if ("$($ce.properties.defaultDomain)" -match '^[A-Za-z0-9.-]+$') { $Ctx.WebUrl = "https://$($n.WebApp).$($ce.properties.defaultDomain)/".ToLowerInvariant() } }
            # TEL-01: a re-run without -Ring keeps the ring the uplink job has (Invardia's word stays until it is changed)
            if ("$($Ctx.Ring)" -notmatch '^([0-9]|10)$') {
                $uj = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$(@(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Uplink')[0].AcaJobName)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
                $old = @($uj.properties.template.containers | ForEach-Object { $_.env } | Where-Object { $_.name -eq 'EPS_RING' })[0]
                if ("$($old.value)" -match '^([0-9]|10)$') { $Ctx.Ring = "$($old.value)" }
            }
            # INSTALL-PRO: a re-run with the Community launcher keeps a Pro install Pro (the update job's EPS_INSTALL_EDITION)
            # TRIAL-PARITY (2.1.93): ... and a trial install a trial (or Pro, when this run says -Edition Pro) - Resolve-EpsInstallEdition
            if ("$($Ctx.Edition)" -ne 'pro') {
                # the update job's Azure name differs per install (caj-eps-updater on 2.0.55+ and after -RenameJobs): map its key
                $upj = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key @(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
                $oldEd = @(@($upj.properties.template.containers | ForEach-Object { $_.env }) | Where-Object { $_.name -eq 'EPS_INSTALL_EDITION' } | ForEach-Object { "$($_.value)" })[0]
                $Ctx.Edition = Resolve-EpsInstallEdition -Run "$($Ctx.Edition)" -Existing "$oldEd"
            }
            # opt-in: a re-run keeps the yes this install's user gave (EPS_CONNECT_INVARDIA on the update job); never adds one;
            # an explicit -ConnectToInvardia no takes it back
            if ("$($Ctx.ConnectInvardia)" -notin 'yes', 'no') {
                $upj2 = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key @(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
                if (@(@($upj2.properties.template.containers | ForEach-Object { $_.env }) | Where-Object { $_.name -eq 'EPS_CONNECT_INVARDIA' -and "$($_.value)" -eq 'yes' }).Count) { $Ctx.ConnectInvardia = 'yes' }
            }
            # IMAGE-PRUNE CONTRACT point 1 (2.1.12): the switch EPS_Updater_ImagePrune is set by Invardia through the Support app
            # on the update job; a re-run keeps the value it finds there (never sets one itself)
            $upj3 = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key @(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
            $sw = Get-EpsImagePruneSwitch -Job $upj3
            if ($sw) { $Ctx.ImagePruneSwitch = $sw }
            # CUSTOMER-TRUST-LAYER-1 (2.1.111): the customer trust setting on the update job is kept, and while it is on every job
            # body carries the layer (a re-run never drops it); off = the bodies are exactly as before
            if (Get-EpsCustomerTrustSwitch -Job $upj3) { $Ctx.CustomerTrustSwitch = 'on' }
            # the jobs on 2025-01-01: the first version that takes an identity on a scale rule (2.0.9, S4)
            # 2.1.119: SUP-02's job is re-put only where it still is (kept until the support query proved itself)
            $Ctx.KeepLegacySupportRead = [bool]($Ctx.Identities.LegacySupportReadIdentity.Id -and (Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($n.LegacySupportReadJob)" -ApiVersion $script:EpsApi.acajob -AllowNotFound))
            $trig = [System.Collections.Generic.List[object]]::new()   # 2.1.146 ACA-WRITE-API-1 point 3: the queue triggers this step writes
            foreach ($j in Get-EpsJobBodies -Ctx $Ctx -Image $image) {
                # public -> private: a job cannot move to another environment - one in the old environment is deleted and
                # re-created in the new one (same name, identity, queue and database; a queued message waits for it)
                if ($priv) { Remove-EpsAppInOtherEnvironment -Path "$rg/providers/Microsoft.App/jobs/$($j.Name)" -EnvironmentId $j.Body.properties.environmentId }
                # 2.1.89 (WEBAPP-ALWAYSON-APPLY-1): a re-run keeps the running job's tags and never lowers its size
                $curJob = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($j.Name)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
                $kept = Merge-EpsKeptJobBody -Body $j.Body -Existing $curJob
                # ACA-WRITE-API-1 point 3: a new or changed queue trigger carries the unproven mark in the SAME write (Confirm-EpsSetupTriggers)
                if ("$($kept.properties.configuration.triggerType)" -eq 'Event') {
                    $newTrig = -not $curJob -or (Get-EpsTriggerShape -Job $curJob) -cne (Get-EpsTriggerShape -Job $kept)
                    if ($newTrig) { $kept.tags[$script:EpsTriggerMark.Tag] = New-EpsTriggerMarkValue }
                    $trig.Add(@{ Path = "$rg/providers/Microsoft.App/jobs/$($j.Name)"; Identity = "$(@($kept.properties.configuration.eventTriggerConfig.scale.rules)[0].identity)"; Mark = (Get-EpsTriggerMark -Job $kept) })
                }
                # (2.1.115, CUSTOMER-TRUST-LAYER-1 v4 point 13: the UPDATE job keeps its own copy - the value route, no Key Vault reference)
                if ("$($Ctx.CustomerTrustSwitch)" -ceq 'on' -and $j.Name -ceq (Get-EpsCustomerTrustUpdateJobName -Names $n)) { $kuj = Add-EpsCustomerTrustKeepUpdateJob -Body $kept -Existing $curJob -JobPath "$rg/providers/Microsoft.App/jobs/$($j.Name)" -VaultName $n.KeyVault; $kept = $kuj.Body; if ($kuj.Line) { Write-Host "  $($kuj.Line)" -ForegroundColor $(if ($kuj.Line -like 'WARNING*') { 'Yellow' } else { 'Gray' }) } }
                elseif ("$($Ctx.CustomerTrustSwitch)" -ceq 'on') { $kept = Add-EpsCustomerTrustToBody -Body $kept -VaultName $n.KeyVault }
                [void](Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.App/jobs/$($j.Name)" -ApiVersion $script:EpsApi.acajob -Body $kept)
            }
            # 2.1.119 (Invardia's plan): SUP-02's job caj-eps-supportread is KEPT (re-put above where it is) until the support query
            # proved itself; only the UPDATER removes it then (Invoke-EpsSupportQueryConverge) - the install never does
            # UPDATER-1 phase 2: the updater identity (only on the update job) may roll this install - Contributor on ITS
            # resource group, nothing wider; read back
            $up = $Ctx.Identities.UpdaterIdentity.PrincipalId
            Invoke-EpsWithRetry { Add-EpsRoleAssignment -Scope $rg -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole.Contributor)" -PrincipalId $up }
            $has = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac) | Where-Object { $_.properties.principalId -eq $up -and "$($_.properties.roleDefinitionId)" -like "*/roleDefinitions/$($script:EpsRole.Contributor)" })
            if (-not $has.Count) { throw "$($n.UpdaterIdentity) does not hold Contributor on $($n.ResourceGroup) after the grant" }
            @{ Note = (Confirm-EpsSetupTriggers -Triggers @($trig)) }
        }
        'jobstarter' {
            # 2.0.10 (SEC-AUDIT-1 S4): the tick holds NO right to start jobs - the start API takes a container override,
            # so that right let the tick identity run any command as the engine (proven live 2026-11-01). The jobs start
            # from their own queues since 2.0.9 (proven live the same day); the old custom role is removed here: its
            # assignments first, then the definition. Read back: the tick holds nothing on the resource group.
            & $loadMi
            $defName = Get-EpsGuidFrom "$rg|eps-job-starter"
            $tick = $Ctx.Identities.TickIdentity.PrincipalId
            # IN-VNET-1 point 3 (a re-run deletes nothing that is not there): the old role is READ first and removed only when an
            # older install still has it - a new install / a resume sends no DELETE at all
            $defPath = "$rg/providers/Microsoft.Authorization/roleDefinitions/$defName"
            $jsKept = ''; $jsNote = $null
            if (Invoke-EpsArm -Path $defPath -ApiVersion $script:EpsApi.rbac -AllowNotFound) {
              # RIGHTS-WARN-1 (owner 2026-12-18, relayed by Invardia: never remove a right before its replacement is proven working at
              # that install): the role goes ONLY after a read-back proves the replacement - a job started by its queue ran successfully
              # here (Test-EpsJobStarterRetireProof); otherwise it STAYS and the step says why (a warning, never a stop)
              $jsJobs = try { @(Get-EpsArmList -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob -AllowNotFound) } catch { @() }
              $jsEx = @{}
              foreach ($jj in @($jsJobs | Where-Object { $_ -and "$($_.properties.configuration.triggerType)" -eq 'Event' })) {
                  $jsEx["$($jj.name)"] = try { , @(Get-EpsArmList -Path "$rg/providers/Microsoft.App/jobs/$($jj.name)/executions" -ApiVersion $script:EpsApi.acajob -AllowNotFound) } catch { $null }
              }
              $jsPf = Test-EpsJobStarterRetireProof -Jobs $jsJobs -Executions $jsEx
              if (-not $jsPf.Ok) {
                $jsKept = "WARNING the old role '$($n.JobStarterRole)' STAYS on $($n.TickIdentity): $($jsPf.Why) - it is removed by a later setup run once that is proven (it is never removed before its replacement works)"
                Write-Warning $jsKept
              } else {
                $jsNote = "the old role '$($n.JobStarterRole)' removed after the read-back: $($jsPf.Why)"
                $all = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac))
                foreach ($a in $all | Where-Object { "$($_.properties.roleDefinitionId)" -like "*/roleDefinitions/$defName" }) { [void](Invoke-EpsArm -Method DELETE -Path $a.id -ApiVersion $script:EpsApi.rbac -AllowNotFound) }
                [void](Invoke-EpsArm -Method DELETE -Path $defPath -ApiVersion $script:EpsApi.rbac -AllowNotFound)
              }
            }
            # (a role kept above is the only one the tick may still hold - said by the warning; any OTHER role is still refused, S4)
            $left = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac) | Where-Object { $_.properties.principalId -eq $tick -and "$($_.properties.scope)" -eq $rg -and -not ($jsKept -and "$($_.properties.roleDefinitionId)" -like "*/roleDefinitions/$defName") })
            if ($left.Count) { throw "the tick still holds $($left.Count) role assignment(s) on $($n.ResourceGroup) - it must hold none (S4)" }
            if ($jsKept) { return @{ Note = $jsKept } }
            if ($jsNote) { return @{ Note = $jsNote } }
        }
        'graph'    {
            & $loadMi; [void](Grant-EpsAppRoles -PrincipalId $Ctx.Identities.EngineIdentity.PrincipalId -ResourceAppId '00000003-0000-0000-c000-000000000000' -Roles (Get-EpsEngineGraphRoles -Ctx $Ctx))
            # SEC-02-GRAPH (owner e48f195e, 2.0.99): the READ rights above first (granted + read back), THEN each write right
            # only while a feature that writes is on - granted when needed, KEPT when not (RIGHTS-1.7 option A), left as it is when
            # the settings cannot be read (never on a guess). A database this run created has every feature off.
            # SUPERSEDED 2.1.103 DEFAULTS-ON-1 (owner 2026-12-07): a database this run created has its features at their DEFAULTS -
            # user tagging, the tamper monitor (its auto-restore) and device tagging are ON, so both write rights are needed; the stale
            # identity clean-up's disable stays off (not set)
            $wn = $null
            # 2.1.105 (owner DEFAULTS-ON-1 "new inst always starts in preview, newer apply"): a new database's tagging runs in
            # Preview, which writes nothing - so no tagging write right until an admin chooses Apply (the setting's
            # WRITE-RIGHT-BEFORE-SAVE-1 step then offers the grant); the tamper monitor's automatic restore is on by default at a
            # new install and writes users, so User.ReadWrite.All is still needed for it; Device.ReadWrite.All is not
            if ($Ctx.NewDatabase -eq $true -and (Get-Command Get-EpsGraphWriteNeed -ErrorAction SilentlyContinue)) { $wn = Get-EpsGraphWriteNeed -Row ([pscustomobject]@{ UserTagging = 'true'; UserTaggingMode = 'Preview'; TamperMonitor = 'true'; TamperAutoRestore = 'true'; DeviceTagging = 'true'; DeviceTaggingMode = 'Preview' }) }
            # 2.1.82 HWLAB-2-3: where the database is administered through the setup job's group (SEC-08), the signed-in person holds
            # NO SQL login - the read as that person is refused every time (8 tries, ~3 min). Said plainly at once, nothing changed
            # IN-VNET-1: a private install reads no setting from this machine (its database answers only inside the network)
            elseif ($priv -and (Get-Command Get-EpsGraphWriteNeed -ErrorAction SilentlyContinue)) { $wn = @{ Known = $false; Roles = @{}; Why = (Get-EpsPrivateNoSqlWhy) } }
            elseif ((Test-EpsSetupSqlAsPersonRefused -Ctx $Ctx) -and (Get-Command Get-EpsGraphWriteNeed -ErrorAction SilentlyContinue)) { $wn = @{ Known = $false; Roles = @{}; Why = (Get-EpsSetupSqlAsPersonWhy -Ctx $Ctx) } }
            elseif (Get-Command Get-EpsGraphWriteNeed -ErrorAction SilentlyContinue) {
                try {
                    $r = Invoke-EpsSetupSql -Ctx $Ctx -Script $script:EpsGraphWriteNeedSql -Rows
                    $rows = if ($r -and $r.PSObject.Properties['Rows']) { @($r.Rows) } else { @($r) }
                    $wn = Get-EpsGraphWriteNeed -Row @($rows | Where-Object { $_ -and $_ -isnot [string] })[0]
                } catch { $wn = @{ Known = $false; Roles = @{}; Why = "the settings could not be read: $($_.Exception.Message)" } }
            }
            $Ctx.GraphWriteNeed = $wn
            $eng = $Ctx.Identities.EngineIdentity.PrincipalId
            if (-not $Ctx.Renamed) { $Ctx.Renamed = [System.Collections.Generic.List[string]]::new() }
            foreach ($wr in $script:EpsEngineGraphWriteRoles) {
                if (@($Ctx.ExcludeGraphRoles) -contains $wr) { continue }
                $nd = if ($wn -and $wn.Known) { $wn.Roles[$wr] } else { $null }
                if (-not $nd) { Write-Host "  note     $wr left as it is: $(if ($wn) { $wn.Why } else { 'the need check is not loaded' })" -ForegroundColor Yellow; continue }
                if ($nd.Needed) { [void](Grant-EpsAppRoles -PrincipalId $eng -ResourceAppId '00000003-0000-0000-c000-000000000000' -Roles @($wr)); continue }
                # RIGHTS-1.7 point 5, option A (Invardia ruling 2026-11-09; owner "i have not approved any removal of graph
                # rights"): a feature turned off REMOVES NOTHING - the right is reported "not needed, kept" until the owner's
                # clean-up decision. A right that was never granted stays not granted (an optional component holds none).
                Write-Host "  note     $wr is not needed now ($($nd.Why)) - kept if held; nothing is removed (RIGHTS-1.7)" -ForegroundColor Yellow
            }
            # framework §4.5 G5: the updater's three PIM-for-Groups roles, granted here (setup) and read back
            if ($Ctx.Identities.UpdaterIdentity.PrincipalId) { [void](Grant-EpsAppRoles -PrincipalId $Ctx.Identities.UpdaterIdentity.PrincipalId -ResourceAppId '00000003-0000-0000-c000-000000000000' -Roles @($script:EpsUpdaterGraphRoles + $script:EpsUpdaterOwnerGraphRole)) }
            # IDENTITY-MOVE-1 line 2: a Graph role outside the list is REPORTED, never removed (owner 2026-11-09: "i have
            # not approved any removal of graph rights" - ADD-ONLY; clean-up is a later, separate owner decision)
            # 2.1.156 RETIRED-RIGHT (RIGHTS-WARN-1): a right this version no longer lists is KEPT where the install holds it, and said -
            # removed nowhere, never a stop
            $retNote = [System.Collections.Generic.List[string]]::new()
            if ($eng -and @($script:EpsEngineRetiredGraphRoles).Count) {
                # (assigned INSIDE the try: an empty list returned from a try block would arrive as $null = 'not read')
                $retHeld = $null; try { $retHeld = @(Get-EpsUndeclaredAppRoles -PrincipalId $eng -ResourceAppId '00000003-0000-0000-c000-000000000000' -Keep (@($script:EpsEngineGraphRoles) + @($script:EpsEngineGraphWriteRoles))) } catch { $retHeld = $null }
                foreach ($row in @(Get-EpsRetiredRightPlan -Held $retHeld | Where-Object Action -ne 'none')) { Write-Host "  note     $($row.Line)" -ForegroundColor Yellow; $retNote.Add($row.Line) }
            }
            foreach ($who in @(@{ Id = $eng; Name = $n.EngineIdentity; Keep = @($script:EpsEngineGraphRoles) + @($script:EpsEngineGraphWriteRoles) + @($script:EpsEngineRetiredGraphRoles | ForEach-Object { "$($_.Right)" }) }
                               @{ Id = $Ctx.Identities.UpdaterIdentity.PrincipalId; Name = $n.UpdaterIdentity; Keep = @($script:EpsUpdaterGraphRoles) + @($script:EpsUpdaterOwnerGraphRole) })) {
                if (-not $who.Id) { continue }
                $ex = @(Get-EpsUndeclaredAppRoles -PrincipalId $who.Id -ResourceAppId '00000003-0000-0000-c000-000000000000' -Keep $who.Keep)
                if ($ex.Count) { Write-Host "  note     $($who.Name) also holds $($ex -join ', ') (not in its list; kept - nothing is removed)" -ForegroundColor Yellow }
            }
            # 2.1.148: Microsoft's own apps the Conditional Access templates name, as the signed-in administrator; never stops the setup
            if (Get-Command Add-EpsTemplateApps -ErrorAction SilentlyContinue) { foreach ($ar in @(Add-EpsTemplateApps)) { Write-Host "  note     $($ar.What): $($ar.Status)$(if ($ar.Reason) { " - $($ar.Reason)" })" -ForegroundColor $(if ($ar.Status -eq 'not added') { 'Yellow' } else { 'Gray' }) } }
            if ($retNote.Count) { return @{ Note = ($retNote -join ' | ') } }   # 2.1.156 RETIRED-RIGHT: kept or removed, it is said
        }
        'exchange' {
            & $loadMi
            $p = $Ctx.Identities.EngineIdentity.PrincipalId
            # OPEN-09 / SEC-02 (Invardia 2026-11-04): the Exchange rights only while a feature that uses Exchange is on (user
            # tagging, the identity report, a mailbox condition - Get-EpsExchangeNeed). A new install has every feature off,
            # so it grants none; an install whose features no longer need them KEEPS them (RIGHTS-1.7 option A). Not readable =
            # nothing changes on a guess.
            $need = $null
            # SEC-08: a database this run CREATED has every feature off - known without a SQL read (the person may hold no SQL right)
            # SUPERSEDED 2.1.103 DEFAULTS-ON-1: a new database has user tagging and the identity report ON by default - the role is needed
            # 2.1.143 (RIGHTS-1.7 points 1 + 3): user tagging starts in Preview and writes nothing - it is no reason here; the
            # identity report (on by default) reads mailbox types through Exchange and is (the same rule as Get-EpsExchangeNeed)
            if ($Ctx.NewDatabase -eq $true) { $nd = if (Get-Command Get-EpsExchangeNeed -ErrorAction SilentlyContinue) { Get-EpsExchangeNeed -Row ([pscustomobject]@{ UserTagging = 'true'; UserTaggingMode = 'Preview'; IdentityReport = 'true'; MailboxConditions = 0 }) } else { @{ Needed = $true; Why = 'the identity report reads mailbox types' } }
                $need = @{ Known = $true; Needed = [bool]$nd.Needed; Why = "a new database: $($nd.Why) (on by default; user tagging starts in Preview and writes nothing)" } }
            elseif ($priv) { $need = @{ Known = $false; Needed = $false; Why = (Get-EpsPrivateNoSqlWhy) } }   # IN-VNET-1
            elseif ((Test-EpsSetupSqlAsPersonRefused -Ctx $Ctx) -and (Get-Command Get-EpsExchangeNeed -ErrorAction SilentlyContinue)) { $need = @{ Known = $false; Needed = $false; Why = (Get-EpsSetupSqlAsPersonWhy -Ctx $Ctx) } }   # (2.1.82 HWLAB-2-3)
            elseif (Get-Command Get-EpsExchangeNeed -ErrorAction SilentlyContinue) {
                try {
                    $r = Invoke-EpsSetupSql -Ctx $Ctx -Script $script:EpsExchangeNeedSql -Rows
                    $rows = if ($r -and $r.PSObject.Properties['Rows']) { @($r.Rows) } else { @($r) }
                    $need = Get-EpsExchangeNeed -Row @($rows | Where-Object { $_ -and $_ -isnot [string] })[0]
                } catch { $need = @{ Known = $false; Needed = $false; Why = "the settings could not be read: $($_.Exception.Message)" } }
            } else { $need = @{ Known = $true; Needed = $true; Why = 'the need check is not loaded' } }
            $Ctx.ExchangeNeed = $need
            if ($need.Known -and $need.Needed) {
                [void](Grant-EpsAppRoles -PrincipalId $p -ResourceAppId $script:EpsExchangeAppId -Roles @('Exchange.ManageAsApp'))
                # 2.1.39 (review G point 4): once the engine writes through the Exchange role group 'EPS Tag Writers'
                # (Initialize-EpsExchangeTagRole.ps1), the org-wide Entra role is NOT granted again; not readable = as before
                $tagGroup = $false
                if (Get-Command Get-EpsTagRoleState -ErrorAction SilentlyContinue) {
                    try { $tst = Get-EpsTagRoleState -TenantId $Ctx.TenantId; $tagGroup = -not (Get-EpsTagRolePlan -AppId "$($Ctx.Identities.EngineIdentity.ClientId)" -ObjectId $p -State $tst).Steps.Count } catch { $tagGroup = $false }
                }
                $have = @(Invoke-EpsGraph -Path "roleManagement/directory/roleAssignments?`$filter=principalId eq '$p' and roleDefinitionId eq '$($script:EpsExchangeRecipientAdminRole)'" -All)
                if ($tagGroup) { Write-Host "  note     the engine writes the tag attributes through the Exchange role group '$($script:EpsTagRole.Group)' - the Entra role Exchange Recipient Administrator is not granted$(if ($have.Count) { ' (still held: remove it with Initialize-EpsExchangeTagRole.ps1 -RemoveRecipientAdministrator)' })" -ForegroundColor Yellow }
                elseif (-not $have.Count) { [void](Invoke-EpsGraph -Method POST -Path 'roleManagement/directory/roleAssignments' -Body @{ principalId = $p; roleDefinitionId = $script:EpsExchangeRecipientAdminRole; directoryScopeId = '/' }) }
            } elseif ($need.Known) {
                # RIGHTS-1.7 point 5, option A (Invardia ruling 2026-11-09): not needed = reported, kept if held - nothing is removed
                Write-Host "  note     the Exchange rights are not needed now ($($need.Why)) - kept if held; nothing is removed (RIGHTS-1.7)" -ForegroundColor Yellow
            } else { Write-Host "  note     the Exchange rights were left as they are: $($need.Why)" -ForegroundColor Yellow }
        }
        'webregistration' { & $loadMi; Invoke-EpsWebRegistrationStep -Ctx $Ctx }
        'keyvault' { & $loadMi; & $loadWeb; Invoke-EpsKeyVaultStep -Ctx $Ctx; $Ctx.UplinkKey = Grant-EpsUplinkKeyAccess -Ctx $Ctx }
        'frontimage' { }   # 2.1.35: Microsoft's built-in sign-in - no sign-in front image is built
        'webapp' {
            & $loadMi
            # OWN-RESOURCE-1 (2.1.139): an app of this name that is not Entra Policy Suite's is never replaced or overwritten
            $curApp = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -ApiVersion $script:EpsApi.aca -AllowNotFound
            if ($curApp -and -not (Test-EpsOwnApp -App $curApp -WebApp $n.WebApp)) { [void](Confirm-EpsOwnResource -Ctx $Ctx -Resource $curApp -Id "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -Kind 'container app' -Changes 'replace what runs in it with the Entra Policy Suite web app') }
            if ($priv) {
                # public -> private: the app is re-created in the new environment (its address changes; the web app step adds
                # the new redirect URI, the retire step removes the old one)
                Remove-EpsAppInOtherEnvironment -Path "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -EnvironmentId "$rg/providers/Microsoft.App/managedEnvironments/$($n.Environment)"
                if ($Ctx.Web) { $Ctx.Web.Fqdn = $null; $Ctx.Web.Url = $null }
            }
            & $loadWeb; Invoke-EpsWebAppStep -Ctx $Ctx
            # SECAUDIT-1a (Invardia 2026-11-07): the registration's last write of the run is done - the updater becomes its owner,
            # the calling app (the Support app) leaves it; each read back, shown at the end of the run
            $Ctx.OwnerLines = @(Invoke-EpsRegistrationOwnerHandoff -Ctx $Ctx)
            # CUSTOMER-TRUST-LAYER-1 (2.1.111): while the customer trust setting is on (the update job's), the layer is put back on
            # every job and the web app this run wrote, each read back (Invoke-EpsCustomerTrustConverge); off = nothing read or written
            $ctUp = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key @(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName)" -ApiVersion $script:EpsApi.acajob -AllowNotFound
            if (Get-EpsCustomerTrustSwitch -Job $ctUp) {
                $ct = Invoke-EpsCustomerTrustConverge -TenantId $Ctx.TenantId -SubscriptionId $Ctx.SubscriptionId -ResourceGroup $n.ResourceGroup -On $true -Names $n -PollSeconds ($Ctx.PollSeconds ?? 15)
                foreach ($l in $ct.Lines) { Write-Host "  customer trust layer: $l" -ForegroundColor $(if ($l -like 'WARNING*') { 'Yellow' } else { 'Gray' }) }
            }
            # SHARED-IMAGE-JOB-MERGE-1 (2.1.123, SEC-LANE-1): Invardia's shared image-update job caj-eps-image-patch - made here (the
            # jobs, the Key Vault and the web app are there now) and kept by every updater run; the tags it groups by on every job
            # and the web app. As the person running the install; the job itself runs as the update identity (its existing
            # rights). A Community install without its yes to Invardia gets no job. Never stops the install.
            $iuStage = if ("$($Ctx.Ring)" -match '^\d{1,2}$') { ConvertTo-EpsIuStage "$($Ctx.Ring)" } else { '' }
            $iu = Invoke-EpsImageUpdateConverge -TenantId $Ctx.TenantId -SubscriptionId $Ctx.SubscriptionId -ResourceGroup $n.ResourceGroup -Stage $iuStage -SelfKey (@(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName) -NoPhase
            foreach ($l in $iu.Lines) { Write-Host "  $l" -ForegroundColor $(if ($l -like 'WARNING*') { 'Yellow' } else { 'Gray' }) }
        }
        # NET-1, the private network install's own steps (EPS-InstallNetwork.ps1)
        'network'          { Invoke-EpsNetworkStep -Ctx $Ctx }
        'dnszones'         { Invoke-EpsDnsZonesStep -Ctx $Ctx }
        'registryendpoint' { Invoke-EpsPrivateEndpointStep -Ctx $Ctx -Key 'registry' }
        'sqlendpoint'      { Invoke-EpsPrivateEndpointStep -Ctx $Ctx -Key 'sql' }
        'queueendpoint'    { Invoke-EpsPrivateEndpointStep -Ctx $Ctx -Key 'queue' }
        'keyvaultendpoint' { Invoke-EpsPrivateEndpointStep -Ctx $Ctx -Key 'vault' }
        'environmentdns'   { Invoke-EpsEnvironmentDnsStep -Ctx $Ctx }
        'hub'              { [void](Invoke-EpsHubStep -Ctx $Ctx) }
        'handoff'          { & $loadMi; Invoke-EpsHandoffStep -Ctx $Ctx }
        'dnscheck'         { $dc = Invoke-EpsDnsCheckStep -Ctx $Ctx; return @{ Note = $dc.Note } }
        'agentpool'        { Invoke-EpsAgentPoolStep -Ctx $Ctx }
        'insidecheck'      { & $loadMi; & $loadWeb; [void](Invoke-EpsInsideCheckStep -Ctx $Ctx) }
        'retireoldenv'     { & $loadWeb; [void](Invoke-EpsRetireOldEnvStep -Ctx $Ctx) }
        'retiretick'       { Invoke-EpsRetireTickStep -Ctx $Ctx }
        'renamejobs'       { Invoke-EpsRenameJobsStep -Ctx $Ctx }
        'lockdown'         { [void](Invoke-EpsLockdownStep -Ctx $Ctx) }
        'verify' {
            $r = Confirm-EpsInstall -Ctx $Ctx -PollSeconds ($Ctx.PollSeconds ?? 15)
            # a tick that ran and FAILED is a failed install (2.0.7 live 2026-11-01: reported 'ok' with the tick failing)
            if ($r.Tick -ne 'Succeeded') { throw "the tick ($($r.Execution)) ran and ended '$($r.Tick)' - see its log in $($Ctx.Names.Logs); fix the cause and run the install again" }
            # INSTALL-PRO (Invardia 2026-11-02 "a FRESH Trial/Pro install knocks right after deploy") + PRO-COMMUNITY-SAME
            # (2026-11-11): EVERY install starts the update job once now (a Pro one asks Invardia for its licence and claims the
            # key). Best effort: the nightly run does it anyway.
            if ($true) {
                $uj = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key @(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName)"
                # 2.1.142 UPDATE-1.6 (h): NOT started here - setup still holds its mark on the update job, and an update run started now
                # would only see the mark and defer. Invoke-EpsInstall starts it at its end, right after the mark is taken off
                # (Start-EpsUpdateJobAfterSetup); the verify proof never needed the update run (the tick proves the install)
                $Ctx.StartUpdateAfterSetup = $uj
            }
            # private: the web app has no public address - it is proven from INSIDE the network by the next step
            if ($priv) { return $r }
            & $loadWeb
            # HWLAB-1 finding 8 (review F): a RESUMED public install skips the done web step - its revision is made to run
            # here, before the check that needs it (one restart when it reads failed; it never throws, the check judges)
            if (Get-Command Wait-EpsWebRevisionReady -ErrorAction SilentlyContinue) { [void](Wait-EpsWebRevisionReady -AppPath "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/containerApps/$($n.WebApp)" -PollSeconds ($Ctx.PollSeconds ?? 15)) }
            $w = Test-EpsBuiltInSigninAnswers -Fqdn $Ctx.Web.Fqdn -PollSeconds ($Ctx.PollSeconds ?? 10)
            if (-not $w.Ok) { throw $w.Reason }
            $r.Web = $Ctx.Web.Url; $r
        }
        default { throw "unknown install step '$Id'" }
    }
}

function Test-EpsSetupSqlAsPersonRefused {
    # 2.1.82 HWLAB-2-3: $true = this run administers the database through the setup job's group (SEC-08: the job's identity is
    # the server admin's ONLY member) and no other runner is given - the signed-in person has no SQL login, so a read as that
    # person is refused ("Login failed") on every try. Unknown (the step that sets it did not run) = $false (tried as before).
    param([Parameter(Mandatory)]$Ctx)
    [bool]($Ctx.DbJob -and $Ctx.DbJob.Use -and -not $global:EPS_SetupSqlOverride)
}
function Get-EpsPrivateNoSqlWhy {
    # IN-VNET-1 (owner 2026-12-07): why a private install's graph / exchange steps read no setting
    'a private install reads no setting from the machine that runs it (its database answers only inside the network), so these rights are left as they are - nothing is granted or removed on a guess'
}
function Get-EpsSetupSqlAsPersonWhy {
    param([Parameter(Mandatory)]$Ctx)
    "the settings are read only by the database setup job's identity - you hold no SQL right on this database (its admin is the group $(if ($Ctx.SqlAdminGroup -and $Ctx.SqlAdminGroup.Name) { $Ctx.SqlAdminGroup.Name } else { $Ctx.Names.SqlAdminGroup }), by design), so the write rights are left as they are"
}

function Invoke-EpsSetupSql {
    # SQL as the signed-in person (the server's Entra admin). On a public server a temporary firewall rule for this
    # machine is opened when the first login is refused with its address, and closed again on every way out.
    param([Parameter(Mandatory)]$Ctx, [string]$Script, [switch]$Schema, [switch]$Rows)
    $n = $Ctx.Names
    # IN-VNET-1 (owner 2026-12-07): a PRIVATE install never runs SQL from the machine that runs it - not as the person, not
    # through a handed-in runner; its database steps run inside the network (the job caj-eps-dbinit, started through ARM)
    if ($Ctx.Network -and $Ctx.Network.Private) { throw "a private install never runs SQL from this machine: its database steps run INSIDE the network, in the job $($n.DbInitJob), started and read back through Azure Resource Manager" }
    $cs ="Server=tcp:$($n.SqlServer).database.windows.net,1433;Database=$($n.Database);Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
    # $global:EPS_SetupSqlOverride = { param($Ctx, $Script, $Schema) }: who runs the SQL - a test, or the Invardia Support
    # app's audited Invoke-InvardiaSupportSql. The firewall rule and the retries below apply to it as well.
    # -Rows: a query whose rows come back (the Azure Monitor deploy reads the product's settings)
    $run = if ($global:EPS_SetupSqlOverride) { { $o = & $global:EPS_SetupSqlOverride $Ctx $Script ([bool]$Schema); if ($Rows) { $o } } } else {
        {
            $global:EPS_SqlAccessToken = & $global:EPS_TokenProvider 'https://database.windows.net'
            if ($Schema) { [void](Install-EpsSchema -ConnectionString $cs -SchemaPath (Join-Path $Ctx.SolutionRoot 'sql\eps-schema.sql')) }
            elseif ($Rows) { Invoke-EpsSql -ConnectionString $cs -Query $Script }
            else { [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Query $Script) }
        }
    }
    $rule = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.Sql/servers/$($n.SqlServer)/firewallRules/AllowSetupHost"
    $opened = $false
    try {
        for ($try = 0; $try -lt 8; $try++) {
            try {
                & $run
                return
            } catch {
                $m = "$($_.Exception.Message)"
                # a private install opens NO firewall rule (its server has no public access at all): the SQL steps run
                # from a machine inside the network, through the private endpoint (NET-1)
                if ($Ctx.Network.Private -and $m -match "Client with IP address '([0-9a-fA-F.:]+)' is not allowed|Deny Public Network Access|47073") {
                    throw "Azure SQL refused this machine ($($Matches[0])): a private install runs its database steps from a machine inside your network (its name must resolve to the private endpoint) - run the same command again from there; it resumes"
                }
                if (-not $opened -and $m -match "Client with IP address '([0-9a-fA-F.:]+)' is not allowed") {
                    [void](Invoke-EpsArm -Method PUT -Path $rule -ApiVersion $script:EpsApi.sql -Body @{ properties = @{ startIpAddress = $Matches[1]; endIpAddress = $Matches[1] } })
                    $opened = $true; Start-Sleep -Seconds ($Ctx.SqlRetrySeconds ?? 15); continue
                }
                # a new server admin, a new firewall rule: both take a little while to apply
                if ($m -match '(?i)Login failed|18456|not allowed to access the server|40615') { Start-Sleep -Seconds ($Ctx.SqlRetrySeconds ?? 20); continue }
                throw
            }
        }
        throw 'SQL could not be reached as the signed-in admin after 8 tries'
    } finally {
        if ($opened) { try { [void](Invoke-EpsArm -Method DELETE -Path $rule -ApiVersion $script:EpsApi.sql) } catch { Write-Warning "close the firewall rule AllowSetupHost on $($n.SqlServer) by hand: $($_.Exception.Message)" } }
        $global:EPS_SqlAccessToken = $null
    }
}

function Confirm-EpsInstall {
    # Read back what the install made, then run the tick once and wait for its run record - the whole chain (image,
    # identity, registry pull, SQL login, the scheduler) proven by one tick.
    param([Parameter(Mandatory)]$Ctx, [int]$TickWaitSeconds = 600, [int]$PollSeconds = 15)
    $n = $Ctx.Names; $rg = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)"
    foreach ($j in Get-EpsJobBodies -Ctx $Ctx -Image 'x') {
        $r = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($j.Name)" -ApiVersion $script:EpsApi.aca -AllowNotFound
        if (-not $r -or $r.properties.provisioningState -ne 'Succeeded') { throw "job $($j.Name) is not provisioned ($($r.properties.provisioningState))" }
    }
    $s = Start-EpsAcaJob -SubscriptionId $Ctx.SubscriptionId -ResourceGroup $n.ResourceGroup -Name $n.TickJob
    if (-not $s.Ok) { throw "the tick could not be started: $($s.Reason)" }
    # SEC-08 row 4: no SQL read - the tick execution's own status through ARM (the entry exits 1 when its run failed, 0
    # only after it wrote its run record), so the person needs no SQL right and a private install no machine inside
    $w = Wait-EpsAcaJobExecution -Ctx $Ctx -Job $n.TickJob -Execution $s.Execution -TimeoutSeconds $TickWaitSeconds -PollSeconds $PollSeconds
    if ($w.Status -eq 'TimedOut') { throw "the tick ($($s.Execution)) did not end within $TickWaitSeconds s - see its log in $($n.Logs)" }
    @{ Tick = $w.Status; Execution = $s.Execution; Seconds = $w.Seconds }
}

function ConvertTo-EpsInstallStepEvent {
    <#
      PURE. UPLINK-FIX (framework §8.5: guided-install step failures reach Invardia; 2.1.92, PIM's New-PimInstallEvent shape):
      one install step event (Invoke-EpsInstall -OnStep: Step, State, Message) -> the reporter event
      @{ installId; step = @{ id; title }; state = started | ok | warning | failed | skipped | waiting | completed; message }.
      A plan line (-WhatIf) = $null (nothing is reported for a plan). The message is cut at 400 characters.
      -StepId / -Title / -State / -Message build one directly (the install's own end: 'install' completed | failed | waiting).
    #>
    param($Event, [string]$InstallId = '', [string]$StepId = '', [string]$Title = '', [string]$State = '', [AllowEmptyString()][string]$Message = '')
    if ($Event) { $StepId = "$($Event.Step.Id)"; $Title = "$($Event.Step.Title)"; $State = "$($Event.State)"; $Message = "$($Event.Message)" }
    $st = switch ($State) { 'running' { 'started' } 'plan' { $null } default { $State } }
    if (-not $st -or $st -notin 'started', 'ok', 'warning', 'failed', 'skipped', 'waiting', 'completed' -or "$StepId" -notmatch '^[A-Za-z0-9._-]{1,60}$') { return $null }
    $m = "$Message".Trim(); if ($m.Length -gt 400) { $m = $m.Substring(0, 400) + ' ...' }
    [ordered]@{ installId = $InstallId; step = [ordered]@{ id = $StepId; title = $(if ("$Title".Trim()) { "$Title".Trim() } else { $StepId }) }; state = $st; message = $m }
}

# 2.1.146 UPLINK-FIX (framework 8.5, clarified 2026-12-16): a setup run a person starts again at an install that is there reports itself
# to Invardia - a run of kind "setup", opened with the install key. Setup never reads that key (only the engine may, in the install's
# Key Vault) and never calls Invardia: at its end it starts the support link job ONCE, through Azure, with the list of its steps -
# that job opens the run and sends them (Send-EpsSetupRunReport, EPS-Updater.ps1). So an Invardia that does not answer never fails or
# holds a setup, and an install without a key (a Community install that did not say yes) sends nothing. Only a step's id, its fixed
# title, its result, its time and an error CODE go - never a message, a name or a value the person typed
$script:EpsSetupReport = @{ Env = 'EPS_SETUP_REPORT'; JobKey = 'caj-eps-uplink'; Since = [version]'2.1.146' }

function Get-EpsSetupErrorCode {
    # PURE. The code of a failed setup step from its error text: Azure's own code, else http-<status>, else setup-step-failed - never any other word of the text
    param([AllowEmptyString()][string]$Message)
    if ("$Message" -cmatch '-> \d{3}: (?<c>[A-Z][A-Za-z0-9]{2,39}):') { return $Matches.c }
    if ("$Message" -match '-> (?<s>[45]\d{2})\b') { return "http-$($Matches.s)" }
    'setup-step-failed'
}

function Open-EpsSetupReport {
    # Before the first step: is this a setup run again (the install's support link job is there)? -> @{ Job (its path); Steps } or $null (a first install, or not readable). Never throws
    param([Parameter(Mandatory)]$Ctx)
    try {
        $name = Get-EpsAcaJobResourceName -Names $Ctx.Names -Key $script:EpsSetupReport.JobKey
        $path = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($Ctx.Names.ResourceGroup)/providers/Microsoft.App/jobs/$name"
        if (-not (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -AllowNotFound)) { return $null }
        @{ Job = $path; Steps = [System.Collections.Generic.List[object]]::new() }
    } catch { $null }
}

function Add-EpsSetupReportStep {
    # One step's END (ok, warning, failed, waiting, skipped) into the report; a start or a plan line is not kept. Never throws
    param($Report, $Event)
    try {
        if (-not $Report -or "$($Event.State)" -notin 'ok', 'warning', 'failed', 'waiting', 'skipped' -or "$($Event.Step.Id)" -notmatch '^[a-z0-9][a-z0-9-]{0,59}$') { return }
        $s = [ordered]@{ i = "$($Event.Step.Id)"; t = "$($Event.Step.Title)"; s = "$($Event.State)"; a = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + 'Z' }
        if ($Event.Seconds) { $s.d = [int]$Event.Seconds }
        if ("$($Event.State)" -eq 'failed') { $s.c = Get-EpsSetupErrorCode -Message "$($Event.Message)" }
        $Report.Steps.Add($s)
    } catch { }
}

function Send-EpsSetupReport {
    <# The end of a setup run again: the support link job is started once with the steps in ITS environment (this execution only). Never
       throws, waits for nothing. A job still on a release before 2.1.146 does not know the report: not started. -> @{ Ok; Reason } #>
    param($Report, [Parameter(Mandatory)][ValidateSet('completed', 'failed', 'waiting')][string]$Result)
    if (-not $Report) { return @{ Ok = $false; Reason = 'not a setup run again' } }
    try {
        $job = Invoke-EpsArm -Path $Report.Job -ApiVersion $script:EpsApi.acajob -AllowNotFound
        $img = "$(@(@($job.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
        if (-not $job) { return @{ Ok = $false; Reason = 'the support link job is not there' } }
        if ($img -match ':(\d+\.\d+\.\d+)' -and [version]$Matches[1] -lt $script:EpsSetupReport.Since) { return @{ Ok = $false; Reason = "the support link job runs $($Matches[1]), which does not know this report" } }
        $p = $Report.Job -split '/'
        $s = Start-EpsAcaJob -SubscriptionId $p[2] -ResourceGroup $p[4] -Name $p[-1] -Waits @(0) -Env @{ $script:EpsSetupReport.Env = (ConvertTo-Json -InputObject ([ordered]@{ result = $Result; steps = @($Report.Steps) }) -Depth 4 -Compress) }
        @{ Ok = [bool]$s.Ok; Reason = "$($s.Reason)" }
    } catch { @{ Ok = $false; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}

# UPDATE-1.6 (h) (framework; 2.1.142): a setup run by a person never fights the updater. Setup refuses to start while the update
# job runs, and marks itself on the update job (tag eps-deploy-running = 'running|<UTC time>Z') while it changes anything; the
# updater's install of a version defers while the mark is there (Invoke-EpsUpdateApply). A mark older than StaleHours is left
# behind by a setup that died: the updater says so and goes on - it never holds updates for good.
$script:EpsDeployMark = @{ Tag = 'eps-deploy-running'; StaleHours = 6; BusyHours = 4; TagApi = '2021-04-01' }

function Get-EpsDeployMarkState {
    <# PURE. The update job's tags (as ARM read them) -> @{ Active; Stale; Since; Value }. Active = the mark is there and younger
       than -StaleHours; a mark whose time cannot be read counts as stale (never a hold on a guess). #>
    param($Tags, [datetime]$NowUtc = [datetime]::UtcNow, [int]$StaleHours = $script:EpsDeployMark.StaleHours)
    $k = $script:EpsDeployMark.Tag
    $v = if ($Tags -is [System.Collections.IDictionary]) { "$($Tags[$k])" } elseif ($Tags) { "$($Tags.$k)" } else { '' }
    if (-not $v.Trim()) { return @{ Active = $false; Stale = $false; Since = $null; Value = '' } }
    $at = [datetime]::MinValue
    $ok = $v -match '^running\|(.+)$' -and [datetime]::TryParse($Matches[1], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at)
    if (-not $ok -or ($NowUtc.ToUniversalTime() - $at).TotalHours -ge $StaleHours -or $at -gt $NowUtc.ToUniversalTime().AddMinutes(10)) { return @{ Active = $false; Stale = $true; Since = $(if ($ok) { $at } else { $null }); Value = $v } }
    @{ Active = $true; Stale = $false; Since = $at; Value = $v }
}

function Get-EpsRunningExecution {
    <# PURE. A job's executions as ARM read them -> the name of one running now (Running / Processing, no end time, started within
       -Hours, or with no start time), else ''. #>
    param([object[]]$Executions = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$Hours = $script:EpsDeployMark.BusyHours)
    foreach ($x in @($Executions | Where-Object { $_ })) {
        if ("$($x.properties.status)" -notin 'Running', 'Processing' -or "$($x.properties.endTime)".Trim()) { continue }
        $st = [datetime]::MinValue
        $has = [datetime]::TryParse("$($x.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st)
        if (-not $has -or ($NowUtc.ToUniversalTime() - $st).TotalHours -lt $Hours) { return "$(if ("$($x.name)") { $x.name } else { 'an execution' })" }
    }
    ''
}

function Enter-EpsDeployMark {
    <# UPDATE-1.6 (h): the start of a setup run. -> @{ Ok; Line; Path; Value }. The update job is not there (a first install) =
       Ok, no mark. It runs now = NOT Ok (the setup changes nothing). Else the mark is written (a tag MERGE - every other tag stays)
       and the executions are read once more (an update that started in between = the mark is taken off and NOT Ok). A read or a
       write that fails never blocks the setup: Ok with a WARNING line. Never throws. #>
    param([Parameter(Mandatory)]$Ctx, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $n = $Ctx.Names
        $path = "/subscriptions/$($Ctx.SubscriptionId)/resourceGroups/$($n.ResourceGroup)/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key @(Get-EpsDefaultJobSchedule | Where-Object Job -eq 'Update')[0].AcaJobName)"
        $job = Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -AllowNotFound
        if (-not $job) { return @{ Ok = $true; Line = ''; Path = ''; Value = '' } }
        $busy = { $ex = try { @(Get-EpsArmList -Path "$path/executions" -ApiVersion $script:EpsApi.acajob -AllowNotFound) } catch { $null }; if ($null -eq $ex) { $null } else { Get-EpsRunningExecution -Executions $ex -NowUtc $NowUtc } }
        $b = & $busy
        $refuse = { param($x) "the update job runs now ($x) - setup changes nothing while an update runs (UPDATE-1.6 h); run setup again when it has ended (usually within minutes)" }
        if ($b) { return @{ Ok = $false; Line = (& $refuse $b); Path = ''; Value = '' } }
        $val = "running|$($NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z"
        try { [void](Invoke-EpsArm -Method PATCH -Path "$path/providers/Microsoft.Resources/tags/default" -ApiVersion $script:EpsDeployMark.TagApi -Body @{ operation = 'Merge'; properties = @{ tags = @{ $script:EpsDeployMark.Tag = $val } } }) }
        catch { return @{ Ok = $true; Line = "WARNING setup: the mark on the update job could not be written ($((("$($_.Exception.Message)") -split "`n")[0])) - setup goes on$(if ($null -eq $b) { '; whether an update runs could not be read' })"; Path = ''; Value = '' } }
        $b2 = & $busy
        if ($b2) { Exit-EpsDeployMark -Mark @{ Path = $path; Value = $val }; return @{ Ok = $false; Line = (& $refuse $b2); Path = ''; Value = '' } }
        @{ Ok = $true; Line = "setup: marked on the update job - the updater installs nothing until setup has ended$(if ($null -eq $b) { ' (whether an update runs could not be read)' })"; Path = $path; Value = $val }
    } catch { @{ Ok = $true; Line = "WARNING setup: the update job could not be checked ($((("$($_.Exception.Message)") -split "`n")[0])) - setup goes on"; Path = ''; Value = '' } }
}

function Exit-EpsDeployMark {
    # UPDATE-1.6 (h): the end of a setup run (every way out) - the mark it wrote is taken off (a tag DELETE of that name and
    # value only). Never throws; a mark left behind runs out after StaleHours.
    param($Mark)
    if (-not $Mark -or -not "$($Mark.Path)") { return }
    try { [void](Invoke-EpsArm -Method PATCH -Path "$($Mark.Path)/providers/Microsoft.Resources/tags/default" -ApiVersion $script:EpsDeployMark.TagApi -Body @{ operation = 'Delete'; properties = @{ tags = @{ $script:EpsDeployMark.Tag = "$($Mark.Value)" } } }) }
    catch { Write-Host "  WARNING  setup: the mark on the update job could not be taken off ($((("$($_.Exception.Message)") -split "`n")[0])) - it runs out after $($script:EpsDeployMark.StaleHours) h" -ForegroundColor Yellow }
}

function Confirm-EpsSetupTriggers {
    <# 2.1.146 ACA-WRITE-API-1 point 3 (the framework: "verify after every live trigger change ... by a deploy"): the same proof as the
       updater's, for the queue triggers setup wrote. Every one: its scale rule's identity is READ BACK (one that does not read back
       stops the step - the job would never start). A new or changed one (it carries the mark): a run must be seen to start; while
       messages wait, at most -WaitSeconds for ALL of them together. One that is not proven is never called done: it keeps the mark
       and every update check looks again. -> the step's line #>
    param([object[]]$Triggers = @(), [int]$WaitSeconds = $script:EpsTriggerProofSeconds, [int]$PollSeconds = 10)
    $sw = [Diagnostics.Stopwatch]::StartNew(); $lost = @(); $proven = 0; $open = @(); $stuck = @()
    foreach ($t in @($Triggers | Where-Object { $_ })) {
        $name = ($t.Path -split '/')[-1]
        if (-not $t.Mark) { if (@(Get-EpsTriggerIdentityGap -Job (Invoke-EpsArm -Path $t.Path -ApiVersion $script:EpsApi.acajob) -IdentityId $t.Identity).Count) { $lost += $name }; continue }
        $p = Confirm-EpsTriggerChange -JobPath $t.Path -IdentityId $t.Identity -ChangedUtc $t.Mark.Since -MarkValue $t.Mark.Value -PollSeconds $PollSeconds -WaitSeconds ([int][Math]::Max(0, $WaitSeconds - $sw.Elapsed.TotalSeconds))
        if (-not $p.IdentityOk) { $lost += $name } elseif ($p.Ok) { $proven++ } elseif ($p.Started -eq $false) { $stuck += $name } else { $open += $name }
    }
    if ($lost.Count) { throw "the queue trigger of $($lost -join ', ') does not read back with its identity - the job would never start; run the same command again" }
    if ($stuck.Count) { Write-Host "  WARNING  messages wait and no run started within $WaitSeconds s: $($stuck -join ', ') - not proven; the next update check looks again" -ForegroundColor Yellow }
    "queue triggers: $(@($Triggers).Count) read back$(if ($proven) { ", $proven new or changed seen to start a run" })$(if ($open.Count) { ", $($open.Count) NOT PROVEN YET (no message has waited since): $($open -join ', ') - each update check looks again" })$(if ($stuck.Count) { ", $($stuck.Count) NOT PROVEN (a message waits): $($stuck -join ', ')" })"
}

function Start-EpsUpdateJobAfterSetup {
    # 2.1.142 UPDATE-1.6 (h): INSTALL-PRO / PRO-COMMUNITY-SAME - every install starts the update job once (a Pro one asks Invardia for
    # its licence and claims the key), now only AFTER setup took its mark off the update job. Best effort: the nightly run does it anyway.
    param([Parameter(Mandatory)][string]$Path)
    try { [void](Invoke-EpsArm -Method POST -Path "$Path/start" -ApiVersion $script:EpsApi.acajob -Body @{}); Write-Host "The update job was started now." -ForegroundColor Cyan }
    catch { Write-Host "The update job could not be started now ($((("$($_.Exception.Message)") -split "`n")[0])) - its nightly run does it." -ForegroundColor Yellow }
}

function Invoke-EpsInstall {
    <#
    .SYNOPSIS
        Runs the install's steps in order. -WhatIf: only the read-only checks, printed as a plan. -Completed: steps a
        previous run finished (the journal) are skipped. -OnStep { param($Event) } sees every step's start / end.
        Returns the list of finished step ids; a failing step throws after reporting itself (the journal keeps the rest).
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$WhatIf, [string[]]$Completed = @(), [scriptblock]$OnStep = { param($e) })
    $done = [System.Collections.Generic.List[string]]::new(); foreach ($c in $Completed) { $done.Add($c) }
    $Ctx.Completed = $done   # the steps that gate on an earlier one (lockdown, retireoldenv: only after the inside check) read it
    # UPDATE-1.6 (h) (2.1.142): never next to a running update; the mark on the update job while setup changes anything (a plan
    # changes nothing: no check, no mark)
    $deployMark = $null
    if (-not $WhatIf) {
        $deployMark = Enter-EpsDeployMark -Ctx $Ctx
        if (-not $deployMark.Ok) {
            & $OnStep @{ Step = [pscustomobject]@{ Id = 'updatecheck'; Title = 'Check: no update runs now' }; State = 'failed'; Message = "$($deployMark.Line)" }
            throw "$($deployMark.Line)"
        }
        if ($deployMark.Line) { Write-Host "  $($deployMark.Line)" -ForegroundColor $(if ($deployMark.Line -like 'WARNING*') { 'Yellow' } else { 'Gray' }) }
    }
    try {
    # 2.1.148 DELIVERY-CONTRACT-1 rule 11: the setup script asks for it - a Key Vault that is already there is proven to be the
    # install's own before the first step, so a stop leaves nothing half done (the steps that write to it ask again)
    if ($Ctx.ProveVaultFirst -and -not $WhatIf) {
        try { [void](Confirm-EpsOwnVault -Ctx $Ctx) }
        catch {
            $vm = "$($_.Exception.Message)"; $vs = [pscustomobject]@{ Id = 'vaultproof'; Title = 'Check: the Key Vault is this install''s own' }
            $vw = $vm.StartsWith('EPS-WAITING: '); & $OnStep @{ Step = $vs; State = $(if ($vw) { 'waiting' } else { 'failed' }); Message = $(if ($vw) { $vm.Substring(13) } else { $vm }) }
            throw
        }
    }
    foreach ($s in Get-EpsInstallSteps -Private:([bool]$Ctx.Network.Private)) {
        if ($done.Contains($s.Id)) { & $OnStep @{ Step = $s; State = 'skipped'; Message = 'already done (resume)' }; continue }
        # IN-VNET-1 point 3: a private-network step whose whole result Azure already shows (read back through ARM) is skipped -
        # never made again - also without a journal (another machine, a newer version, the Invardia Support app)
        if ($Ctx.Network.Private -and (Test-EpsPrivateStepInAzure -Id $s.Id -Ctx $Ctx)) { $done.Add($s.Id); & $OnStep @{ Step = $s; State = 'skipped'; Message = 'exists in Azure (read back) - not made again (resume)'; Completed = @($done) }; continue }
        $t = Test-EpsInstallStep -Id $s.Id -Ctx $Ctx
        if ($WhatIf) { & $OnStep @{ Step = $s; State = 'plan'; Message = "$($t.Action): $($t.Detail)" }; continue }
        & $OnStep @{ Step = $s; State = 'running'; Message = "$($t.Action): $($t.Detail)" }
        $sw = [Diagnostics.Stopwatch]::StartNew()   # OVERHEAD (owner 2026-11-03): every step says how long it took
        try { $out = Invoke-EpsInstallStep -Id $s.Id -Ctx $Ctx }
        catch {
            # framework rule 14: a step that waits for something done later (DNS records, a check from inside the network)
            # reports 'waiting' with the reason - nothing failed; the same command resumes here
            $em = "$($_.Exception.Message)"
            if ($em.StartsWith('EPS-WAITING: ')) { & $OnStep @{ Step = $s; State = 'waiting'; Message = $em.Substring(13) }; throw }
            & $OnStep @{ Step = $s; State = 'failed'; Message = $em }; throw
        }
        $done.Add($s.Id)
        $took = " ($([int]$sw.Elapsed.TotalSeconds) s)"
        & $OnStep @{ Step = $s; State = 'ok'; Seconds = [int]$sw.Elapsed.TotalSeconds; Message = $(if ($out -is [hashtable] -and $out.Tick) { "tick $($out.Tick) after $($out.Seconds) s$(if ($out.Web) { "; the web app answers at $($out.Web)" })$took" } elseif ($out -is [hashtable] -and $out.Note) { "done - $($out.Note)$took" } else { "done$took" }); Completed = @($done) }
    }
    # SUPPORT-APP-DB-1 points 3 + 4 (framework; 2.1.122): the END of the install proves, READ ONLY, that the Invardia Support app
    # holds no standing SQL right (Get-EpsSupportSqlStandingProof) - reported as a setup step (ok, or warning with the plain
    # reason) and kept for the install's last lines. It never fails the install and never removes anything. Not a journal step.
    if (-not $WhatIf) {
        $ps = [pscustomobject]@{ Id = 'supportsqlproof'; Title = 'Check: the Invardia Support app''s standing SQL rights (read only)' }
        $pr = try { Get-EpsSupportSqlStandingProof -Ctx $Ctx } catch { @{ State = 'unknown'; Text = "could not be checked: $((("$($_.Exception.Message)") -split "`n")[0])"; Lines = @() } }
        $Ctx.SupportSqlProof = $pr
        & $OnStep @{ Step = $ps; State = $(if ($pr.State -eq 'ok') { 'ok' } else { 'warning' }); Message = "$($pr.Text)$(if (@($pr.Lines).Count) { ' | ' + (@($pr.Lines) -join '; ') })"; Completed = @($done) }
    }
    } finally {
        if ($deployMark) { Exit-EpsDeployMark -Mark $deployMark }
        # 2.1.142 UPDATE-1.6 (h): the update job the verify step asked for starts only now, after setup's mark is off
        if ($Ctx.StartUpdateAfterSetup) { Start-EpsUpdateJobAfterSetup -Path "$($Ctx.StartUpdateAfterSetup)"; $Ctx.StartUpdateAfterSetup = $null }
    }
    @($done)
}
