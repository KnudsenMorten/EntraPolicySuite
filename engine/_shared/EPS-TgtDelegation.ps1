# EntraPolicySuite -- Targeting Packages: package delegation (TARGETING-ADJUSTMENTS item 35 (a)-(k), item 27, owner
# 2026-12-06: "we need to include a delegatin model so we can ink a package to who can manage it" / "the seconnd approver
# must be possible to define per package").
#
#   Package roles: Viewer (see the package), Operator (change members of Manual groups, run previews), Manager (definitions,
#   links, switches inside the package). EPS's own app roles (Reader / Admin / SuperAdmin) stay the OUTER gate: the
#   effective right is the SMALLER of the two (g). Defaults (a): SuperAdmin = Manager, every other EPS role = Viewer. A
#   SuperAdmin always keeps Manager (no orphaned package). A group linked from several packages needs the role in EVERY
#   one of them - the strictest applies (d). Exclude-role and break-glass groups need SuperAdmin whatever the package role
#   (h). Nobody adds themselves to an exclude group or removes themselves from an include group, and nobody grants or
#   changes their own package role (b, e). CA policy writes (switch, link into CA) and applying a dimension edit need
#   SuperAdmin (f, g). Group managers resolve by TRANSITIVE membership, read by the ENGINE from Graph into its own store
#   (eps.TgtPrincipalGroup) - the web app reads that store, never Graph, never a token's group claim (c, i).
#
# Test-EpsTgtPackageRole is called by the web routes AND again by the engine when it applies a signed request.

Set-StrictMode -Off

$script:EpsTgtRoleRank = @{ None = 0; Viewer = 1; Operator = 2; Manager = 3 }
# the EPS app role caps the package role: a Reader is never more than a Viewer
$script:EpsTgtAppRoleCap = @{ Reader = 'Viewer'; Admin = 'Manager'; SuperAdmin = 'Manager' }
# actions that need the EPS SuperAdmin role whatever the package role says (item 35 f, g, h; item 10; item 37 release)
# 2.1.162 CA-MOVE-1 (DESIGN 24.3 / 24.4, owner 2026-12-20): moving a Conditional Access policy to its EPS-assigned groups and rolling it back
# ('ca.switch', 'ca.rollback') no longer need the SuperAdmin - the CA package Manager (the CA admin) moves under Conditional Access
$script:EpsTgtSuperAdminActions = @('ca.link', 'dimension.apply', 'package.roles', 'package.approver', 'stop.release', 'killswitch.off', 'membership.live', 'package.custom')
# 2.1.99 TGT-GROUP-CREATE-1: creating a group in the tenant from a definition needs the package Manager role AND the EPS
# SuperAdmin role - unless the package allows its Managers to create groups (Targeting.GroupCreate.Managers.<package>, off by
# default; Test-EpsTgtGroupCreateAllowed). A custom package (TGT-CUSTOM-PACKAGE-1) is made, changed and removed by a SuperAdmin.
# the package role each action needs at least
$script:EpsTgtActionRole = @{
    'view' = 'Viewer'; 'export' = 'Viewer'; 'report' = 'Viewer'
    'preview' = 'Operator'; 'members.manual' = 'Operator'; 'killswitch.on' = 'Operator'
    'definition.edit' = 'Manager'; 'link' = 'Manager'; 'intune.link' = 'Manager'; 'intune.switch' = 'Manager'; 'intune.rollback' = 'Manager'
    'mode.set' = 'Manager'; 'dimension.propose' = 'Manager'
    'ca.switch' = 'Manager'; 'ca.rollback' = 'Manager'; 'ca.link' = 'Manager'; 'dimension.apply' = 'Manager'; 'package.roles' = 'Manager'
    'package.approver' = 'Manager'; 'stop.release' = 'Manager'; 'killswitch.off' = 'Manager'; 'membership.live' = 'Manager'
    'group.create' = 'Manager'; 'package.custom' = 'Manager'
    # 2.1.103 GROUPS-MENU-1 / TARGETING-PREFIX-MIGRATE / MOVE-OFF-DYNAMIC-1: delete and rename are a SuperAdmin's (below);
    # pause / resume and accepting a move's differences need the package Manager
    'group.delete' = 'Manager'; 'group.rename' = 'Manager'; 'group.pause' = 'Manager'; 'move.accept' = 'Manager'
}
$script:EpsTgtSuperAdminActions += @('group.delete', 'group.rename')

function Test-EpsTgtGroupCreateAllowed {
    <# PURE (2.1.99). Who may create a targeting group in the tenant: the package role check first (-RoleCheck: Test-EpsTgtPackageRole
       for 'group.create' = Manager), then the EPS SuperAdmin role - or a package Manager when the package allows it
       (-ManagersMayCreate, the setting Targeting.GroupCreate.Managers.<package>). An exclude group or the break-glass persona
       is always a SuperAdmin's (item 35 h). -> @{ Allowed; Reason } #>
    param([Parameter(Mandatory)]$RoleCheck, [string]$AppRole, [bool]$ManagersMayCreate, [bool]$Exclude, [bool]$BreakGlass)
    if (-not $RoleCheck.Allowed) { return @{ Allowed = $false; Reason = "$($RoleCheck.Reason)" } }
    if ($AppRole -eq 'SuperAdmin') { return @{ Allowed = $true; Reason = 'a SuperAdmin' } }
    if ($Exclude -or $BreakGlass) { return @{ Allowed = $false; Reason = 'an exclude group or the break-glass group is created only by a SuperAdmin' } }
    if (-not $ManagersMayCreate) { return @{ Allowed = $false; Reason = 'creating groups needs the Entra Policy Suite SuperAdmin role (a package Manager may when the package allows it: Package settings > Managers may create groups)' } }
    @{ Allowed = $true; Reason = 'a Manager of the package, which allows its Managers to create groups' }
}

function Get-EpsTgtRoleMin {
    # PURE. The smaller of two package roles.
    param([string]$A, [string]$B)
    if ([int]$script:EpsTgtRoleRank["$A"] -le [int]$script:EpsTgtRoleRank["$B"]) { "$A" } else { "$B" }
}

function Get-EpsTgtEffectiveRole {
    <#
      PURE. One package: the caller's effective role = min(app role cap, package role). -Grants: the package's rows
      @{ PrincipalId; PrincipalKind (user|group); Role }. -GroupIds: the groups the caller is a TRANSITIVE member of (the
      engine's store). No row for the caller = the default (SuperAdmin Manager, everyone else Viewer). A SuperAdmin is
      always Manager. An unknown app role = None (fail closed).
    #>
    param([string]$AppRole, [object[]]$Grants = @(), [string]$UserId, [string[]]$GroupIds = @())
    $cap = $script:EpsTgtAppRoleCap["$AppRole"]
    if (-not $cap) { return 'None' }
    if ($AppRole -eq 'SuperAdmin') { return 'Manager' }
    $mine = @($Grants | Where-Object { $_ -and (("$($_.PrincipalKind)" -eq 'user' -and "$($_.PrincipalId)" -ieq "$UserId") -or ("$($_.PrincipalKind)" -eq 'group' -and @($GroupIds) -icontains "$($_.PrincipalId)")) })
    $pkg = if ($mine.Count) { @($mine | ForEach-Object { "$($_.Role)" } | Sort-Object { - [int]$script:EpsTgtRoleRank[$_] })[0] } else { 'Viewer' }
    Get-EpsTgtRoleMin $cap $pkg
}

function Test-EpsTgtActionAllowed {
    <#
      PURE. The whole decision for one action, given what the caller is: -AppRole, -PackageRoles (packageId -> effective
      role, one per package the target belongs to: the STRICTEST applies), -Action, -Target @{ LinkRoles ('Include' /
      'Exclude'); IsBreakGlass; Op ('add' / 'remove'); MemberIds; PrincipalId (the principal a role change is about);
      PrincipalMemberIds (the users of that principal, for a group) }, -UserId (the caller's object id).
      Returns @{ Allowed; Role; Reason }.
    #>
    param([string]$AppRole, [hashtable]$PackageRoles = @{}, [Parameter(Mandatory)][string]$Action, [hashtable]$Target = @{}, [string]$UserId)
    $need = $script:EpsTgtActionRole[$Action]
    if (-not $need) { return @{ Allowed = $false; Role = 'None'; Reason = "the action '$Action' is not known - refused" } }
    if (-not $PackageRoles.Count) { return @{ Allowed = $false; Role = 'None'; Reason = 'the object belongs to no targeting package - refused' } }
    $eff = 'Manager'; foreach ($k in $PackageRoles.Keys) { $eff = Get-EpsTgtRoleMin $eff "$($PackageRoles[$k])" }
    if ([int]$script:EpsTgtRoleRank[$eff] -lt [int]$script:EpsTgtRoleRank[$need]) {
        $low = @($PackageRoles.Keys | Where-Object { [int]$script:EpsTgtRoleRank["$($PackageRoles[$_])"] -lt [int]$script:EpsTgtRoleRank[$need] })
        return @{ Allowed = $false; Role = $eff; Reason = "needs $need in every package the object belongs to; you are $eff$(if ($low.Count) { " in $($low -join ', ')" })" }
    }
    if ($Action -in $script:EpsTgtSuperAdminActions -and $AppRole -ne 'SuperAdmin') { return @{ Allowed = $false; Role = $eff; Reason = 'this change needs the Entra Policy Suite SuperAdmin role (a package role alone is never enough)' } }
    $roles = @($Target.LinkRoles | Where-Object { $_ })
    if ($Action -eq 'members.manual' -and ($Target.IsBreakGlass -or $roles -contains 'Exclude') -and $AppRole -ne 'SuperAdmin') { return @{ Allowed = $false; Role = $eff; Reason = 'members of an exclude group or the break-glass group are changed only by a SuperAdmin' } }
    $self = $UserId -and (@($Target.MemberIds) -icontains $UserId)
    if ($self -and $Target.Op -eq 'add' -and ($roles -contains 'Exclude' -or $Target.IsBreakGlass)) { return @{ Allowed = $false; Role = $eff; Reason = 'nobody adds themselves to an exclude group' } }
    if ($self -and $Target.Op -eq 'remove' -and $roles -contains 'Include') { return @{ Allowed = $false; Role = $eff; Reason = 'nobody removes themselves from an include group' } }
    if ($Action -in 'package.roles', 'package.approver' -and $UserId -and ("$($Target.PrincipalId)" -ieq $UserId -or @($Target.PrincipalMemberIds) -icontains $UserId)) { return @{ Allowed = $false; Role = $eff; Reason = 'nobody grants or changes their own package role' } }
    @{ Allowed = $true; Role = $eff; Reason = "allowed as $eff" }
}

function Get-EpsTgtCallerGroups {
    # the groups the caller is a transitive member of, as the ENGINE last read them (eps.TgtPrincipalGroup)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$UserId)
    if ("$UserId" -notmatch '^[0-9a-fA-F-]{36}$') { return @() }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ u = [guid]$UserId } -Query 'SELECT CONVERT(NVARCHAR(36), GroupId) AS GroupId FROM eps.TgtPrincipalGroup WHERE UserId = @u' | ForEach-Object { "$($_.GroupId)" })
}

function Get-EpsTgtPackageGrants {
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$PackageIds = @())
    # CORE's eps.TgtPackageRole (PrincipalType User | Group, PrincipalName) + eps.TgtPackageApprover (the second approvers per package)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT r.PackageId, CONVERT(NVARCHAR(36), r.PrincipalId) AS PrincipalId, LOWER(r.PrincipalType) AS PrincipalKind, r.PrincipalName AS DisplayName, r.Role,
       CAST(CASE WHEN EXISTS (SELECT 1 FROM eps.TgtPackageApprover a WHERE a.PackageId = r.PackageId AND a.PrincipalId = r.PrincipalId) THEN 1 ELSE 0 END AS BIT) AS CanApprove
FROM eps.TgtPackageRole r
'@)
    if ($PackageIds.Count) { $rows = @($rows | Where-Object { $PackageIds -contains "$($_.PackageId)" }) }
    $rows
}

function Get-EpsTgtGroupPackages {
    # the packages a group belongs to: its own definition's package, and the packages of every CA / Intune object that
    # links it (a group used by a CA policy is CA's too) - read from CORE's snapshot tables
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    $p = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query @'
SELECT PackageId FROM eps.TgtGroupSnap WHERE ObjectId = @g AND PackageId IS NOT NULL
UNION SELECT CASE TargetKind WHEN 'CA' THEN 'CA' ELSE 'Intune' END FROM eps.TgtLinkSnap WHERE ObjectId = @g
'@ | ForEach-Object { "$($_.PackageId)" } | Where-Object { $_ } | Select-Object -Unique)
    $p
}

function Get-EpsTgtRoleFacts {
    # 2.1.147: the package grants and the caller's groups, read once for a list of packages in ONE request (Test-EpsTgtPackageRole -Known).
    # $null = they could not be read: the check then reads them itself and refuses (fail closed)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$ObjectId)
    try { @{ Grants = @(Get-EpsTgtPackageGrants -ConnectionString $ConnectionString); Groups = @(Get-EpsTgtCallerGroups -ConnectionString $ConnectionString -UserId $ObjectId); ObjectId = "$ObjectId" } } catch { $null }
}

function Test-EpsTgtPackageRole {
    <#
      THE check, used by the routes AND re-run by the engine before it applies a signed request (item 35 c). Either
      -PackageIds or -GroupObjectId (then every package the group belongs to counts, strictest wins). -AppRole: the
      caller's EPS role (the engine passes what the signature check found); without it it is read (Get-EpsWebRole).
      -Known: Get-EpsTgtRoleFacts of THIS request and caller (a list of packages); without it they are read here.
      -Target: see Test-EpsTgtActionAllowed. Never throws: a store that cannot be read = refused (fail closed).
      Returns @{ Allowed; Role; Reason; Packages }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [Parameter(Mandatory)][string]$Action,
          [string[]]$PackageIds = @(), [string]$GroupObjectId, [hashtable]$Target = @{}, [string]$AppRole, [hashtable]$Known)
    try {
        if ($Known -and "$($Known.ObjectId)" -cne "$ObjectId") { $Known = $null }   # another caller's facts are never used
        if (-not $AppRole) { $AppRole = Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId }
        $pk = @($PackageIds | Where-Object { $_ })
        if ($GroupObjectId) { $pk = @($pk + @(Get-EpsTgtGroupPackages -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId) | Select-Object -Unique) }
        $grants = if ($Known) { @($Known.Grants) } else { @(Get-EpsTgtPackageGrants -ConnectionString $ConnectionString -PackageIds $pk) }
        $groups = if ($Known) { @($Known.Groups) } else { @(Get-EpsTgtCallerGroups -ConnectionString $ConnectionString -UserId $ObjectId) }
        $roles = @{}; foreach ($p in $pk) { $roles[$p] = Get-EpsTgtEffectiveRole -AppRole $AppRole -Grants @($grants | Where-Object { "$($_.PackageId)" -eq $p }) -UserId $ObjectId -GroupIds $groups }
        $r = Test-EpsTgtActionAllowed -AppRole $AppRole -PackageRoles $roles -Action $Action -Target $Target -UserId $ObjectId
        $r.Packages = $pk; $r
    } catch { @{ Allowed = $false; Role = 'None'; Reason = "the package roles could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - refused"; Packages = @() } }
}

function Get-EpsTgtVisiblePackages {
    # item 35 (k): the packages a caller may see (views, member exports, reports, the why-in-scope trace)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string[]]$PackageIds = @('CA', 'Intune'))
    @($PackageIds | Where-Object { (Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId -Action 'view' -PackageIds @($_)).Allowed })
}

# ---- the second approver PER PACKAGE (item 27 + owner 2026-12-06) -------------------------------------------------------
function Get-EpsTgtSecondApproverOn {
    # 2.1.103 GUARDS-NOT-SWITCHES-1 (owner 2026-12-07: "the risk is not solved by 10+ on/off buttons but more on the guards
    # side"): the per-package second approvers (Targeting.SecondApprover.CA / .Intune) are RETIRED - always off. SUPERSEDED: the
    # setting read. A switch, roll back or Intune link stays a person's clicked action with its preview; the safety of the
    # members is the guard set (EPS-TgtMembership.ps1).
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId)
    $false
}

function Get-EpsTgtApprovers {
    <#
      The package's eligible second approvers: the users of its rows with CanApprove (a group = its transitive users, from
      the engine's store) who hold the Manager role in the package (or are SuperAdmin), plus every SuperAdmin.
      Returns @{ PackageId; On; Approvers = @(@{ Id; Name; Via }) }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId)
    $on = Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId $PackageId
    $out = [ordered]@{}
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Principal, CONVERT(NVARCHAR(36), ObjectId) AS ObjectId FROM eps.WebAccess WHERE Role = 'SuperAdmin'")) {
        $k = if ($s.ObjectId -is [string] -and $s.ObjectId) { "$($s.ObjectId)".ToLowerInvariant() } else { "$($s.Principal)".ToLowerInvariant() }
        $out[$k] = [ordered]@{ Id = $k; Name = "$($s.Principal)"; Via = 'SuperAdmin' }
    }
    foreach ($g in @(Get-EpsTgtPackageGrants -ConnectionString $ConnectionString -PackageIds @($PackageId) | Where-Object { $_.CanApprove -eq $true -and "$($_.Role)" -eq 'Manager' })) {
        if ("$($g.PrincipalKind)" -eq 'user') { $k = "$($g.PrincipalId)".ToLowerInvariant(); if (-not $out.Contains($k)) { $out[$k] = [ordered]@{ Id = $k; Name = "$($g.DisplayName)"; Via = 'package Manager' } }; continue }
        foreach ($u in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]"$($g.PrincipalId)" } -Query 'SELECT CONVERT(NVARCHAR(36), UserId) AS UserId FROM eps.TgtPrincipalGroup WHERE GroupId = @g')) {
            $k = "$($u.UserId)".ToLowerInvariant(); if (-not $out.Contains($k)) { $out[$k] = [ordered]@{ Id = $k; Name = $k; Via = "member of $($g.DisplayName)" } }
        }
    }
    @{ PackageId = $PackageId; On = $on; Approvers = @($out.Values) }
}

function Test-EpsTgtSecondApproval {
    <#
      PURE. A request that needs a second approver (the package's setting is ON): approved by an eligible approver who is
      NOT the requester. Off = allowed without one. Returns @{ Allowed; Reason }.
    #>
    param([bool]$On, [string]$RequestedBy, [string]$RequestedById, [string]$ApprovedBy, [string]$ApprovedById, [object[]]$Approvers = @())
    if (-not $On) { return @{ Allowed = $true; Reason = 'no second approver needed for this package' } }
    if (-not $ApprovedBy) { return @{ Allowed = $false; Reason = 'this package needs a second approver - waiting for one' } }
    if ("$ApprovedBy" -ieq "$RequestedBy" -or ($ApprovedById -and "$ApprovedById" -ieq "$RequestedById")) { return @{ Allowed = $false; Reason = 'the second approver must be another person than the requester' } }
    $ids = @($Approvers | ForEach-Object { "$($_.Id)".ToLowerInvariant() })
    if (-not ($ids -contains "$ApprovedById".ToLowerInvariant() -or $ids -contains "$ApprovedBy".ToLowerInvariant())) { return @{ Allowed = $false; Reason = "$ApprovedBy is not a second approver of this package" } }
    @{ Allowed = $true; Reason = "approved by $ApprovedBy" }
}

function Test-EpsTgtApproverSettingChange {
    # PURE. Turning the second approver ON needs at least TWO eligible approvers in that package (else nobody could approve
    # the other's request) - refused with the reason (item 27 A, per package)
    param([bool]$TurnOn, [object[]]$Approvers = @())
    if (-not $TurnOn) { return @{ Allowed = $true; Reason = 'turned off' } }
    $n = @($Approvers | ForEach-Object { "$($_.Id)".ToLowerInvariant() } | Select-Object -Unique).Count
    if ($n -lt 2) { return @{ Allowed = $false; Reason = "a second approver needs at least two eligible approvers in this package; it has $n - add another package Manager with 'may approve' first" } }
    @{ Allowed = $true; Reason = "$n eligible approvers" }
}

function Set-EpsTgtSecondApprover {
    # ENGINE, from a SuperAdmin's signed request: the package's second-approver setting, journaled
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][bool]$On, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason)
    # 2.1.103 GUARDS-NOT-SWITCHES-1: retired (SUPERSEDED: the journaled per-package setting write) - refused, nothing written
    @{ Result = 'refused'; Reason = 'the per-package second approver is retired in 2.1.103 - the guard set protects every group Entra Policy Suite fills' }
}

function Set-EpsTgtSettingValue {
    # one Targeting.* setting, journaled (eps.ConfigChange) - the engine's own writes of the targeting settings
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Value, [Parameter(Mandatory)][string]$Actor, [string]$Reason)
    $before = Get-EpsSetting -ConnectionString $ConnectionString -Name $Name -Default $null
    $p = @{ n = $Name; v = $Value; a = $Actor } + (New-EpsJournalParameters -Actor $Actor -Entity 'Setting' -Key $Name -Action 'Update' -Before $(if ($null -ne $before) { ConvertTo-Json -InputObject "$before" -Compress }) -After ([ordered]@{ value = $Value; reason = $Reason } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @a WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, N'Targeting', @v, @a);
$(Get-EpsJournalSql)
COMMIT;
"@)
}

# ---- managers of a package (item 35 b): SuperAdmin only, by a signed request, never one's own role ---------------------
function Set-EpsTgtPackageRole {
    <#
      ENGINE, from a SuperAdmin's signed request: grant / change / remove (-Role None) one principal's role in a package.
      Refused for the caller's own principal (or a group the caller is in). A group that is neither role-assignable nor
      PIM-protected gets a warning (j): whoever owns that group decides who gets EPS rights. Journaled.
      Returns @{ Result = ok | refused; Reason; Warning }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PackageId, [Parameter(Mandatory)][string]$PrincipalId, [ValidateSet('user', 'group')][string]$PrincipalKind = 'user',
          [ValidateSet('None', 'Viewer', 'Operator', 'Manager')][string]$Role = 'Viewer', [bool]$CanApprove = $false, [string]$DisplayName,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason)
    if ("$PrincipalId" -notmatch '^[0-9a-fA-F-]{36}$') { return @{ Result = 'refused'; Reason = 'the principal must be given by its object id' } }
    $members = @()
    if ($PrincipalKind -eq 'group') { $members = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]$PrincipalId } -Query 'SELECT CONVERT(NVARCHAR(36), UserId) AS UserId FROM eps.TgtPrincipalGroup WHERE GroupId = @g' | ForEach-Object { "$($_.UserId)" }) }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'package.roles' -PackageIds @($PackageId) -AppRole $AppRole -Target @{ PrincipalId = $PrincipalId; PrincipalMemberIds = $members }
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    $warn = $null
    if ($PrincipalKind -eq 'group') {
        $g = try { Invoke-EpsGraph -Path "groups/$PrincipalId`?`$select=id,displayName,isAssignableToRole" } catch { $null }
        if (-not $g) { return @{ Result = 'refused'; Reason = 'the group could not be read in the tenant' } }
        if (-not $DisplayName) { $DisplayName = "$($g.displayName)" }
        if (-not $g.isAssignableToRole) { $warn = "$($g.displayName) is not role-assignable: whoever owns the group decides who gets these EPS rights - protect it with PIM or use a role-assignable group" }
    }
    $before = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PackageId; i = [guid]$PrincipalId } -Query 'SELECT r.Role, CAST(CASE WHEN EXISTS (SELECT 1 FROM eps.TgtPackageApprover a WHERE a.PackageId = r.PackageId AND a.PrincipalId = r.PrincipalId) THEN 1 ELSE 0 END AS BIT) AS CanApprove FROM eps.TgtPackageRole r WHERE r.PackageId = @p AND r.PrincipalId = @i')[0]
    $p = @{ p = $PackageId; i = [guid]$PrincipalId; k = $(if ($PrincipalKind -eq 'group') { 'Group' } else { 'User' }); n = "$DisplayName"; r = $Role; c = [bool]$CanApprove; a = $Actor } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'TgtPackageRole' -Key "$PackageId|$PrincipalId" -Action $(if ($Role -eq 'None') { 'Delete' } elseif ($before) { 'Update' } else { 'Create' }) -Before $(if ($before) { [ordered]@{ role = "$($before.Role)"; canApprove = [bool]$before.CanApprove } | ConvertTo-Json -Compress }) -After ([ordered]@{ role = $Role; canApprove = $CanApprove; kind = $PrincipalKind; reason = $Reason } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.TgtPackageRole WHERE PackageId = @p AND PrincipalId = @i;
DELETE FROM eps.TgtPackageApprover WHERE PackageId = @p AND PrincipalId = @i;
IF @r <> N'None' INSERT INTO eps.TgtPackageRole (PackageId, PrincipalId, PrincipalType, PrincipalName, Role, GrantedBy) VALUES (@p, @i, @k, @n, @r, @a);
IF @r <> N'None' AND @c = 1 INSERT INTO eps.TgtPackageApprover (PackageId, PrincipalId, PrincipalType, PrincipalName, AddedBy) VALUES (@p, @i, @k, @n, @a);
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; Reason = "$DisplayName is $Role in $PackageId"; Warning = $warn }
}

function Update-EpsTgtPrincipalGroups {
    <#
      ENGINE (TargetingSync or the membership job): every GROUP that holds a package role -> its transitive USER members,
      from Graph, into eps.TgtPrincipalGroup (item 35 c, i). Fail closed: a group whose members cannot be read loses its
      rows (nobody gets a right through a membership nobody could read), and the run says so.
      Returns @{ Groups; Users; Failed (group ids) }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $gids = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT CONVERT(NVARCHAR(36), PrincipalId) AS PrincipalId FROM eps.TgtPackageRole WHERE PrincipalType = 'Group'" | ForEach-Object { "$($_.PrincipalId)" })
    $failed = [System.Collections.Generic.List[string]]::new(); $users = 0
    foreach ($g in $gids) {
        $ids = try { @(Invoke-EpsGraph -Path "groups/$g/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999" -All | ForEach-Object { "$($_.id)" }) } catch { $failed.Add($g); & $Log 'Warning' "package role group $g`: its members could not be read - its rights are withdrawn until the next read ($((("$($_.Exception.Message)") -split '->')[-1].Trim()))"; $null }
        $json = if ($null -eq $ids) { '[]' } else { ConvertTo-Json -InputObject @($ids) -Compress }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = [guid]$g; j = $json } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.TgtPrincipalGroup WHERE GroupId = @g;
INSERT INTO eps.TgtPrincipalGroup (GroupId, UserId) SELECT DISTINCT @g, TRY_CONVERT(UNIQUEIDENTIFIER, x.value) FROM OPENJSON(@j) AS x WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.value) IS NOT NULL;
COMMIT;
'@)
        if ($null -ne $ids) { $users += $ids.Count }
    }
    @{ Groups = $gids.Count; Users = $users; Failed = @($failed) }
}
