# EntraPolicySuite -- TARGETING PACKAGES, the TargetingSync job (2.1.94; internal/specs/targeting-release-a-contract.md
# "Engine job TargetingSync", items 7, 8, 37, 39 of internal/TARGETING-ADJUSTMENTS.md v5). READ ONLY towards the tenant:
# nothing here writes to Entra or Intune - it reads with Invoke-EpsGraph (retry / Retry-After as everywhere) and writes
# EPS's own snapshot tables.
#
#   content   the shipped package content -> eps.Tgt* (item 7: a 3-way merge - customer edits are never overwritten)
#   delta     users/delta + devices/delta (the attributes the dimensions read -> eps.TgtObject; each dimension-attribute
#             change -> eps.TgtObjectChange for the mass-wipe stop) + groups/delta (member changes of the targeting groups);
#             a FULL read when the link is missing / expired (410 syncStateNotFound) / the attribute set changed / the
#             daily reconcile is due. A page that fails NEVER advances the link (item 8).
#   snapshot  groups (Entra-CA-* / Entra-SSPR-* / Intune_* / Intune-* + any 'EPS:' description) with their transitive
#             member COUNT, members of groups <= 5000, CA policies (guidance + break-glass check), Intune objects +
#             assignments + filters. FAIL CLOSED PER PART: a refused read (403 before the rights land) = that part says
#             "not readable: <right>", the others go on; one transaction per part.
# Dot-source EPS-SqlStore.ps1, EPS-Graph.ps1 and EPS-TgtModel.ps1 first.

Set-StrictMode -Off
if (-not (Get-Command Get-EpsBreakGlassGroupSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-DeployReady.ps1') }   # 2.1.146: the break-glass groups under every name, the CA number in a name

$script:EpsTgtMemberListMax = 5000          # contract: full member lists in the job only for groups up to this size
$script:EpsTgtSnapshotHours = 4             # item 39: a "no change" verdict is trusted at most 4 h before a live read
$script:EpsTgtReconcileHours = 24           # item 39: the daily full reconcile, never skipped
# the name prefixes read when neither the content nor the settings give them (Read-EpsTgtGroups); normally each package's ACCEPTED
# prefixes (Get-EpsTgtPrefixes: settings Targeting.Prefixes.<package> + the target, owner 2026-12-06 "default prefix is eps-")
$script:EpsTgtGroupPrefixes = @('EPS_Entra_CA_', 'EPS_Entra_SSPR_', 'EPS_Entra_Registration_', 'Entra-CA-', 'Entra-SSPR-', 'EPS_Intune_', 'Intune_', 'Intune-')
# Intune parts: the collection, whether it can $expand assignments, the per-object assignments path, the right a 403 names
$script:EpsTgtIntuneParts = @(
    @{ Part = 'configurationPolicy';     Path = 'deviceManagement/configurationPolicies?$select=id,name,platforms,lastModifiedDateTime&$top=100'; Assign = 'deviceManagement/configurationPolicies/{id}/assignments'; Right = 'DeviceManagementConfiguration.Read.All' }
    @{ Part = 'deviceConfiguration';     Path = 'deviceManagement/deviceConfigurations?$select=id,displayName,lastModifiedDateTime&$expand=assignments'; Right = 'DeviceManagementConfiguration.Read.All' }
    @{ Part = 'deviceCompliancePolicy';  Path = 'deviceManagement/deviceCompliancePolicies?$select=id,displayName,lastModifiedDateTime&$expand=assignments'; Right = 'DeviceManagementConfiguration.Read.All' }
    @{ Part = 'intent';                  Path = 'deviceManagement/intents?$select=id,displayName,lastModifiedDateTime,templateId'; Assign = 'deviceManagement/intents/{id}/assignments'; Right = 'DeviceManagementConfiguration.Read.All' }
    @{ Part = 'deviceManagementScript';  Path = 'deviceManagement/deviceManagementScripts?$select=id,displayName,lastModifiedDateTime&$expand=assignments'; Right = 'DeviceManagementScripts.Read.All' }
    @{ Part = 'deviceHealthScript';      Path = 'deviceManagement/deviceHealthScripts?$select=id,displayName,lastModifiedDateTime&$expand=assignments'; Right = 'DeviceManagementScripts.Read.All' }
    @{ Part = 'autopilotProfile';        Path = 'deviceManagement/windowsAutopilotDeploymentProfiles?$expand=assignments'; Right = 'DeviceManagementServiceConfig.Read.All' }
    @{ Part = 'enrollmentConfiguration'; Path = 'deviceManagement/deviceEnrollmentConfigurations?$expand=assignments'; Right = 'DeviceManagementServiceConfig.Read.All' }
    # 2.1.151 INTUNE-ALL-KINDS-1 (owner 2026-12-18: "does intune now show all config policy, sec policy, sw deploym, compliance etc with option to link
    # groups"): every app, not only the assigned ones (an app is deployed by linking a group), and the kinds below. Optional = a kind a tenant may
    # not have (no licence / feature): a 400 / 404 there reads as 0 objects, never as a failed read. Same read rights as above - nothing new.
    @{ Part = 'mobileApp';               Path = 'deviceAppManagement/mobileApps?$select=id,displayName,lastModifiedDateTime&$expand=assignments'; Right = 'DeviceManagementApps.Read.All' }
    @{ Part = 'iosManagedAppProtection';     Path = 'deviceAppManagement/iosManagedAppProtections?$expand=assignments'; Right = 'DeviceManagementApps.Read.All'; Optional = $true }
    @{ Part = 'androidManagedAppProtection'; Path = 'deviceAppManagement/androidManagedAppProtections?$expand=assignments'; Right = 'DeviceManagementApps.Read.All'; Optional = $true }
    @{ Part = 'windowsManagedAppProtection'; Path = 'deviceAppManagement/windowsManagedAppProtections?$expand=assignments'; Right = 'DeviceManagementApps.Read.All'; Optional = $true }
    @{ Part = 'mobileAppConfiguration';      Path = 'deviceAppManagement/mobileAppConfigurations?$expand=assignments'; Right = 'DeviceManagementApps.Read.All'; Optional = $true }
    @{ Part = 'targetedManagedAppConfiguration'; Path = 'deviceAppManagement/targetedManagedAppConfigurations?$expand=assignments'; Right = 'DeviceManagementApps.Read.All'; Optional = $true }
    @{ Part = 'windowsFeatureUpdateProfile'; Path = 'deviceManagement/windowsFeatureUpdateProfiles?$expand=assignments'; Right = 'DeviceManagementConfiguration.Read.All'; Optional = $true }
    @{ Part = 'windowsQualityUpdateProfile'; Path = 'deviceManagement/windowsQualityUpdateProfiles?$expand=assignments'; Right = 'DeviceManagementConfiguration.Read.All'; Optional = $true }
    @{ Part = 'windowsDriverUpdateProfile';  Path = 'deviceManagement/windowsDriverUpdateProfiles?$expand=assignments'; Right = 'DeviceManagementConfiguration.Read.All'; Optional = $true }
    @{ Part = 'policySet';                   Path = 'deviceAppManagement/policySets?$expand=assignments'; Right = 'DeviceManagementApps.Read.All'; Optional = $true }
    @{ Part = 'deviceShellScript';           Path = 'deviceManagement/deviceShellScripts?$select=id,displayName,lastModifiedDateTime'; Assign = 'deviceManagement/deviceShellScripts/{id}/assignments'; Right = 'DeviceManagementScripts.Read.All'; Optional = $true }
    @{ Part = 'deviceCustomAttributeShellScript'; Path = 'deviceManagement/deviceCustomAttributeShellScripts?$select=id,displayName,lastModifiedDateTime'; Assign = 'deviceManagement/deviceCustomAttributeShellScripts/{id}/assignments'; Right = 'DeviceManagementScripts.Read.All'; Optional = $true }
)

function Get-EpsTgtGraphStatus {
    # PURE: the HTTP status in an Invoke-EpsGraph error ("Graph GET ... -> 403: ...") or 0
    param($ErrorRecord)
    $m = [regex]::Match("$($ErrorRecord.Exception.Message)$ErrorRecord", '-> (\d{3}):')
    if ($m.Success) { [int]$m.Groups[1].Value } else { 0 }
}

function Set-EpsTgtSyncPart {
    # one row of eps.TgtSyncState (the GUI's "not readable: <right>" and the job's per-part result)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Part, [Parameter(Mandatory)][ValidateSet('ok', 'refused', 'failed', 'skipped')][string]$Result, [string]$Reason, [int]$Items = 0, $RunId)
    $why = if ($Reason -and $Reason.Length -gt 1000) { $Reason.Substring(0, 997) + '...' } else { $Reason }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = $Part; r = $Result; w = $why; n = $Items; id = $(if ($RunId) { [guid]"$RunId" } else { $null }) } -Query @'
UPDATE eps.TgtSyncState SET LastRunUtc = SYSUTCDATETIME(), Result = @r, Reason = @w, Items = @n, RunId = @id WHERE Part = @p;
IF @@ROWCOUNT = 0 INSERT INTO eps.TgtSyncState (Part, LastRunUtc, Result, Reason, Items, RunId) VALUES (@p, SYSUTCDATETIME(), @r, @w, @n, @id);
'@ | Out-Null
}

function Get-EpsTgtSyncPartAge {
    # hours since a part last ran OK ($null = never)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Part)
    $t = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $Part } -Query "SELECT LastRunUtc FROM eps.TgtSyncState WHERE Part = @p AND Result = 'ok'"
    if (-not $t) { return $null }
    ([datetime]::UtcNow - [datetime]::SpecifyKind([datetime]$t, 'Utc')).TotalHours
}

# ============================================================================================ content (item 7) =====
function Get-EpsTgtContentHash {
    param([string]$Root = $script:EpsTgtRoot)
    $b = [Text.Encoding]::UTF8.GetBytes(((Get-Content -LiteralPath (Join-Path $Root 'packages.json') -Raw) + (Get-Content -LiteralPath (Join-Path $Root 'definitions.json') -Raw)))
    ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData($b))).Replace('-', '').Substring(0, 32)
}

function Sync-EpsTgtShippedContent {
    <# The shipped content -> SQL, once per content version (hash in eps.TgtSyncState 'content'). A row the customer has not
       edited follows the shipped content; an edited row keeps the customer's content and only its ShippedJson moves (the
       3-way merge's inputs: old shipped, new shipped, the customer's - item 7). One transaction; journaled once. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) }, [switch]$Force)
    $hash = Get-EpsTgtContentHash
    $prev = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Reason FROM eps.TgtSyncState WHERE Part = 'content' AND Result = 'ok'"
    if (-not $Force -and "$prev" -eq "content $hash") { return @{ Changed = 0; Skipped = $true; Hash = $hash } }
    $c = Get-EpsTgtShippedContent -Reload
    # no '-' in a name part (Test-EpsTgtNamePart, owner 2026-12-06): shipped content that breaks it never lands
    $np = @(Test-EpsTgtContentNames -Content $c)
    if ($np.Count) { throw "the shipped targeting content has a '-' in a name part: $(@($np | Select-Object -First 5) -join '; ')" }
    # -InputObject, never the pipeline: a one-item array stays ["Dynamic"] (not "Dynamic") and an empty one [] (not NULL)
    $j = { param($o) ConvertTo-Json -InputObject $o -Depth 30 -Compress }
    # 2.1.148: the groups this content adds to what the install had ("3 new groups in the package"); a first install has none
    $had = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DefinitionId, PackageId FROM eps.TgtDefinition' | Where-Object { $_.DefinitionId })
    $newOf = @{}; if ($had.Count) { $hadId = [System.Collections.Generic.HashSet[string]]::new([string[]]@($had | ForEach-Object { "$($_.DefinitionId)" }), [StringComparer]::OrdinalIgnoreCase); foreach ($d in $c.Definitions.Values) { if (-not $hadId.Contains("$($d.id)")) { $newOf["$($d.package)"] = @(@($newOf["$($d.package)"]) + @("$($d.id)") | Where-Object { $_ }) } } }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    Open-EpsSqlConnection $conn
    $tx = $conn.BeginTransaction()
    $n = 0
    try {
        foreach ($pk in $c.Packages.Values) {
            $raw = $pk.Raw | Select-Object * -ExcludeProperty dimensions
            $pj = & $j $raw
            $n += [int](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ id = $pk.Id; n = "$($pk.Raw.name)"; pr = "$($pk.Raw.product)"; s = $pk.Separator; a = (& $j @($pk.Alt)); t = "$($pk.Raw.template)"; e = "$($pk.Raw.edition)"; g = (& $j @($pk.Raw.allowedGroupTypes)); cj = $pj } -Query @'
UPDATE eps.TgtPackage SET ContentJson = CASE WHEN CustomerEdited = 0 THEN @cj ELSE ContentJson END, ShippedJson = @cj, Name = CASE WHEN CustomerEdited = 0 THEN @n ELSE Name END,
    Separator = CASE WHEN CustomerEdited = 0 THEN @s ELSE Separator END, AltSeparators = CASE WHEN CustomerEdited = 0 THEN @a ELSE AltSeparators END,
    Template = CASE WHEN CustomerEdited = 0 THEN @t ELSE Template END, AllowedGroupTypes = CASE WHEN CustomerEdited = 0 THEN @g ELSE AllowedGroupTypes END, Shipped = 1, UpdatedAtUtc = SYSUTCDATETIME()
WHERE PackageId = @id AND (ShippedJson IS NULL OR ShippedJson <> @cj);
IF NOT EXISTS (SELECT 1 FROM eps.TgtPackage WHERE PackageId = @id)
INSERT INTO eps.TgtPackage (PackageId, Name, Product, Separator, AltSeparators, Template, Edition, AllowedGroupTypes, ContentJson, Shipped, ShippedJson, UpdatedBy) VALUES (@id, @n, @pr, @s, @a, @t, @e, @g, @cj, 1, @cj, 'shipped');
'@)
            foreach ($d in $pk.Dims.Values) {
                $dj = & $j ($d | Select-Object * -ExcludeProperty values)
                $n += [int](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ p = $pk.Id; d = "$($d.id)"; n = "$($d.name)"; sl = "$(if ($d.slot) { $d.slot } else { 'Dimensions' })"; ap = "$(if ($d.appliesTo) { $d.appliesTo } else { 'User' })"; sa = "$($d.sourceAttribute)"; op = "$($d.operator)"; po = [int]$d.position; sh = [bool]($d.shownInName -ne $false); dc = [bool]$d.defaultColumn; cj = $dj } -Query @'
UPDATE eps.TgtDimension SET ContentJson = CASE WHEN CustomerEdited = 0 THEN @cj ELSE ContentJson END, ShippedJson = @cj, Name = CASE WHEN CustomerEdited = 0 THEN @n ELSE Name END, Slot = @sl, AppliesTo = @ap,
    SourceAttribute = CASE WHEN CustomerEdited = 0 THEN @sa ELSE SourceAttribute END, Operator = CASE WHEN CustomerEdited = 0 THEN @op ELSE Operator END,
    Position = CASE WHEN CustomerEdited = 0 THEN @po ELSE Position END, ShownInName = CASE WHEN CustomerEdited = 0 THEN @sh ELSE ShownInName END, DefaultColumn = CASE WHEN CustomerEdited = 0 THEN @dc ELSE DefaultColumn END, Shipped = 1, UpdatedAtUtc = SYSUTCDATETIME()
WHERE PackageId = @p AND DimensionId = @d AND (ShippedJson IS NULL OR ShippedJson <> @cj);
IF NOT EXISTS (SELECT 1 FROM eps.TgtDimension WHERE PackageId = @p AND DimensionId = @d)
INSERT INTO eps.TgtDimension (PackageId, DimensionId, Name, Slot, AppliesTo, SourceAttribute, Operator, Position, ShownInName, DefaultColumn, ContentJson, Shipped, ShippedJson) VALUES (@p, @d, @n, @sl, @ap, @sa, @op, @po, @sh, @dc, @cj, 1, @cj);
'@)
                $i = 0
                foreach ($v in @($d.values)) {
                    $i++
                    $vj = & $j $v
                    $n += [int](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ p = $pk.Id; d = "$($d.id)"; v = "$($v.id)"; ds = "$(if ($v.display) { $v.display } else { $v.id })"; t = "$($v.token)"; m = (& $j @($v.matchValues)); so = $i; cj = $vj } -Query @'
UPDATE eps.TgtDimensionValue SET ContentJson = CASE WHEN CustomerEdited = 0 THEN @cj ELSE ContentJson END, ShippedJson = @cj, Display = CASE WHEN CustomerEdited = 0 THEN @ds ELSE Display END,
    NameToken = CASE WHEN CustomerEdited = 0 THEN @t ELSE NameToken END, MatchValues = CASE WHEN CustomerEdited = 0 THEN @m ELSE MatchValues END, SortOrder = CASE WHEN CustomerEdited = 0 THEN @so ELSE SortOrder END, Shipped = 1, UpdatedAtUtc = SYSUTCDATETIME()
WHERE PackageId = @p AND DimensionId = @d AND ValueId = @v AND (ShippedJson IS NULL OR ShippedJson <> @cj);
IF NOT EXISTS (SELECT 1 FROM eps.TgtDimensionValue WHERE PackageId = @p AND DimensionId = @d AND ValueId = @v)
INSERT INTO eps.TgtDimensionValue (PackageId, DimensionId, ValueId, Display, NameToken, MatchValues, SortOrder, ContentJson, Shipped, ShippedJson) VALUES (@p, @d, @v, @ds, @t, @m, @so, @cj, 1, @cj);
'@)
                }
            }
        }
        foreach ($d in $c.Definitions.Values) {
            $dj = & $j $d
            $n += [int](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ id = "$($d.id)"; p = "$($d.package)"; pu = "$($d.purpose)"; t = "$(if ($d.target) { $d.target } else { 'User' })"; r = "$(if ($d.role) { $d.role } else { 'Include' })"; l = "$(if ($d.lifecycle) { $d.lifecycle } else { 'Prod' })"
                    dm = (& $j $d.dims); pr = $(if ($d.policyRef) { "$($d.policyRef)" } else { $null }); gt = (& $j @($d.groupTypes)); am = $(if ($d.assignmentMode) { "$($d.assignmentMode)" } else { $null }); rs = $(if ($d.ringSet) { "$($d.ringSet)" } else { $null }); ro = $(if ($d.ring) { [int]$d.ring } else { $null }); b = "$($d.basis)"; dr = $(if ($d.designedRule) { "$($d.designedRule)" } else { $null }); cj = $dj } -Query @'
UPDATE eps.TgtDefinition SET ContentJson = CASE WHEN CustomerEdited = 0 THEN @cj ELSE ContentJson END, ShippedJson = @cj,
    Purpose = CASE WHEN CustomerEdited = 0 THEN @pu ELSE Purpose END, Target = CASE WHEN CustomerEdited = 0 THEN @t ELSE Target END, Role = CASE WHEN CustomerEdited = 0 THEN @r ELSE Role END,
    Lifecycle = CASE WHEN CustomerEdited = 0 THEN @l ELSE Lifecycle END, Dims = CASE WHEN CustomerEdited = 0 THEN @dm ELSE Dims END, PolicyRef = CASE WHEN CustomerEdited = 0 THEN @pr ELSE PolicyRef END,
    GroupTypes = CASE WHEN CustomerEdited = 0 THEN @gt ELSE GroupTypes END, AssignmentMode = CASE WHEN CustomerEdited = 0 THEN @am ELSE AssignmentMode END, RingSetId = CASE WHEN CustomerEdited = 0 THEN @rs ELSE RingSetId END,
    RingOrder = CASE WHEN CustomerEdited = 0 THEN @ro ELSE RingOrder END, Basis = CASE WHEN CustomerEdited = 0 THEN @b ELSE Basis END, DesignedRule = @dr, Shipped = 1, UpdatedAtUtc = SYSUTCDATETIME()
WHERE DefinitionId = @id AND (ShippedJson IS NULL OR ShippedJson <> @cj);
IF NOT EXISTS (SELECT 1 FROM eps.TgtDefinition WHERE DefinitionId = @id)
INSERT INTO eps.TgtDefinition (DefinitionId, PackageId, Purpose, Target, Role, Lifecycle, Dims, PolicyRef, GroupTypes, AssignmentMode, RingSetId, RingOrder, Basis, DesignedRule, ContentJson, Shipped, ShippedJson, UpdatedBy)
VALUES (@id, @p, @pu, @t, @r, @l, @dm, @pr, @gt, @am, @rs, @ro, @b, @dr, @cj, 1, @cj, 'shipped');
'@)
        }
        foreach ($k in @($newOf.Keys)) {
            [void](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ n = "Targeting.NewGroups.$k"; v = (@($newOf[$k] | Sort-Object) -join ',') } -Query "UPDATE eps.Setting SET Value = @v WHERE Name = @n; IF @@ROWCOUNT = 0 INSERT INTO eps.Setting (Name, Feature, Value, UpdatedBy) VALUES (@n, N'Targeting', @v, N'engine');")
        }
        foreach ($r in @($c.RingSets)) {
            $n += [int](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ id = "$($r.id)"; p = "$($r.package)"; pu = "$($r.purpose)"; c = [bool]($r.cumulative -ne $false); m = (& $j @($r.members)) } -Query @'
UPDATE eps.TgtRingSet SET Members = @m, Purpose = @pu, UpdatedAtUtc = SYSUTCDATETIME() WHERE RingSetId = @id AND Shipped = 1 AND (Members IS NULL OR Members <> @m);
IF NOT EXISTS (SELECT 1 FROM eps.TgtRingSet WHERE RingSetId = @id)
INSERT INTO eps.TgtRingSet (RingSetId, PackageId, Purpose, Cumulative, Members, Shipped) VALUES (@id, @p, @pu, @c, @m, 1);
'@)
        }
        Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ k = "content $hash"; j = (@{ packages = $c.Packages.Count; definitions = $c.Definitions.Count; ringSets = @($c.RingSets).Count; rows = $n } | ConvertTo-Json -Compress) } -Query @'
INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId) VALUES (N'engine', N'TargetingContent', @k, N'Import', NULL, @j, N'updater', CONVERT(NVARCHAR(64), NEWID()));
UPDATE eps.TgtSyncState SET LastRunUtc = SYSUTCDATETIME(), Result = 'ok', Reason = @k WHERE Part = 'content';
IF @@ROWCOUNT = 0 INSERT INTO eps.TgtSyncState (Part, LastRunUtc, Result, Reason) VALUES ('content', SYSUTCDATETIME(), 'ok', @k);
'@ | Out-Null
        $tx.Commit()
    } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
    & $Log 'Info' "targeting content $($hash): $($c.Packages.Count) package(s), $($c.Definitions.Count) definition(s), $(@($c.RingSets).Count) ring set(s) - $n row(s) written (customer edits kept)"
    # the customer's edited / custom content as it now stands: a '-' in a separator, template or token is a warning (EPS builds those
    # names with '_' anyway - Initialize-EpsTgtPackage / ConvertTo-EpsTgtName)
    try { foreach ($w in @(Test-EpsTgtContentNames -Content (Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache))) { & $Log 'Warning' "targeting content: $w" } } catch { }
    @{ Changed = $n; Skipped = $false; Hash = $hash }
}

# ================================================================================================ snapshot =====
function Get-EpsTgtPackageForName {
    # PURE: which package's name space a group belongs to - the package with the LONGEST accepted prefix the name starts with (EPS_Entra_CA_,
    # Entra-CA-, Entra-SSPR- -> CA; EPS_Intune_, Intune_, Intune- -> Intune; -Content's prefixes = the settings'), $null = none
    param([string]$Name, $Content)
    if (-not $Content) { $Content = Get-EpsTgtShippedContent }
    $best = $null; $len = -1
    foreach ($pk in @($Content.Packages.Values)) {
        if (-not @($pk.Prefixes).Count) { continue }
        $m = Get-EpsTgtPrefixMatch -Name $Name -Package $pk
        if ($m -and $m.Prefix.Length -gt $len) { $best = "$($pk.Id)"; $len = $m.Prefix.Length }
    }
    $best
}

function ConvertTo-EpsTgtGroupSnapRow {
    # PURE: a Graph group + the content -> the eps.TgtGroupSnap row (parse by dictionary; the EPS:<id> tag wins - item 22)
    param([Parameter(Mandatory)]$Group, [Parameter(Mandatory)]$Content, $MemberCount)
    $name = "$($Group.displayName)"
    $pkId = Get-EpsTgtPackageForName -Name $name -Content $Content
    $tag =[regex]::Match("$($Group.description)", '\bEPS:([A-Za-z0-9_\-\.]+)').Groups[1].Value
    $p = if ($pkId) { ConvertFrom-EpsTgtName -Name $name -Package $pkId -Content $Content } else { $null }
    $defId = if ($tag -and $Content.Definitions[$tag]) { $tag } elseif ($p -and $p.Parsed) { $p.DefinitionId } else { $null }
    if (-not $pkId -and $defId) { $pkId = "$($Content.Definitions[$defId].package)" }
    $gt = if (@($Group.groupTypes) -contains 'DynamicMembership') { 'Dynamic' } else { 'Assigned' }
    $dims = [ordered]@{}
    if ($p -and $p.Parsed) { foreach ($k in $p.Dims.Keys) { if ($k -notin 'Prefix', 'Product', 'GroupType', 'Lifecycle', 'Role', 'Target', 'PolicyRef' -or ($k -eq 'Product' -and $p.Dims[$k] -ne 'CA' -and $p.Dims[$k] -ne 'Intune')) { $dims[$k] = $p.Dims[$k] } } }
    $parsed = $p -and $p.Parsed
    [ordered]@{
        id = "$($Group.id)"; n = $name; ds = $(if ("$($Group.description)".Length -gt 1024) { "$($Group.description)".Substring(0, 1024) } else { "$($Group.description)" })
        d = $defId; p = $pkId; gt = $gt
        lc = $(if ($parsed) { "$($p.Lifecycle)" } else { $null }); r = $(if ($parsed) { "$($p.Role)" } else { $null }); t = $(if ($parsed) { "$($p.Target)" } else { $null }); pr = $(if ($parsed) { $p.PolicyRef } else { $null })
        dm = $(if ($parsed) { $dims | ConvertTo-Json -Compress } else { $null }); mr = "$($Group.membershipRule)"; ps = "$($Group.membershipRuleProcessingState)"; ra = [bool]$Group.isAssignableToRole
        mc = $MemberCount; u = -not ($parsed -or $defId); why = $(if ($parsed -or $defId) { $null } elseif ($p) { "$($p.Reason)" } else { 'not in a targeting package''s name space' }); tag = $(if ($tag) { $tag } else { $null })
        px = $(if ($p -and "$($p.Prefix)") { "$($p.Prefix)" } else { $null })   # the accepted name prefix the group uses (eps.TgtGroupSnap.Prefix)
    }
}

$script:EpsTgtGroupSelect = 'id,displayName,description,groupTypes,membershipRule,membershipRuleProcessingState,isAssignableToRole'
function Get-EpsTgtGroupReadPrefixes {
    # the targeting name space's prefixes, one per read: the ACCEPTED name prefixes of every package (the content's + the settings' -
    # Get-EpsTgtPrefixes; an invalid prefix in the settings is a warning here); a prefix that starts with another one is covered by it
    param([string]$ConnectionString, $Content, [scriptblock]$Log = { param($l, $m) })
    $want = [System.Collections.Generic.List[string]]::new()
    if ($Content) { foreach ($pk in @($Content.Packages.Values)) { foreach ($x in @($pk.Prefixes)) { if ("$($x.Prefix)") { $want.Add("$($x.Prefix)") } } } }
    if ($ConnectionString) {
        $ids = if ($Content) { @($Content.Packages.Keys) } else { @('CA', 'Intune') }
        foreach ($id in $ids) { foreach ($x in @((Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package "$id" -Log $Log).Accepted)) { $want.Add("$x") } }
    }
    if (-not $want.Count) { $want.AddRange([string[]]$script:EpsTgtGroupPrefixes) }
    $reads = [System.Collections.Generic.List[string]]::new()
    foreach ($x in @($want | Sort-Object { $_.Length }, { $_ })) { if (-not @($reads | Where-Object { $x.StartsWith($_, [StringComparison]::OrdinalIgnoreCase) }).Count) { $reads.Add($x) } }
    $reads.ToArray()   # (never with a leading comma: the caller wraps it, @(...))
}

function Test-EpsTgtInGroupSpace {
    # PURE (2.1.150): is a group in the targeting name space - its name starts with a read prefix (case-insensitive, as Graph's startswith),
    # or its description starts with 'EPS:' (Read-EpsTgtGroups' two reads, the same test)
    param([string]$Name, [string]$Description, [string[]]$Prefixes = @())
    foreach ($p in @($Prefixes)) { if ($p -and "$Name".StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    "$Description".StartsWith('EPS:', [StringComparison]::OrdinalIgnoreCase)
}

function Read-EpsTgtGroups {
    # the targeting name space, read only: one filtered read per ACCEPTED name prefix of every package (the content's prefixes + the
    # settings' - Get-EpsTgtPrefixes; an invalid prefix in the settings is a warning here), plus the groups tagged 'EPS:' in their description
    param([string]$ConnectionString, $Content, [scriptblock]$Log = { param($l, $m) })
    $sel = $script:EpsTgtGroupSelect
    $seen = @{}
    # one read per prefix; a prefix that starts with another one read already is covered by that read (startswith is case-insensitive)
    $reads = @(Get-EpsTgtGroupReadPrefixes -ConnectionString $ConnectionString -Content $Content -Log $Log)
    foreach ($px in $reads) {
        foreach ($g in @(Invoke-EpsGraph -Path "groups?`$filter=$([uri]::EscapeDataString("startswith(displayName,'$px')"))&`$select=$sel&`$top=999&`$count=true" -All -Eventual)) { $seen["$($g.id)"] = $g }
    }
    try { foreach ($g in @(Invoke-EpsGraph -Path "groups?`$filter=$([uri]::EscapeDataString("startswith(description,'EPS:')"))&`$select=$sel&`$top=999&`$count=true" -All -Eventual)) { $seen["$($g.id)"] = $g } }
    catch { & $Log 'Warning' "the groups tagged 'EPS:' in their description could not be listed ($((("$($_.Exception.Message)") -split "`n")[0])) - the name read stands" }
    @($seen.Values)
}

function Invoke-EpsTgtGroupSnapshot {
    <# Part 'groups' (+ 'members'): the groups, their transitive member COUNT, and the member list of each group with at most
       5000 members (or only -MembersOf, the GUI's "Refresh members") -> eps.TgtGroupSnap / eps.TgtMemberSnap in one
       transaction. A failed count leaves MemberCount NULL ("not read") - never 0. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Content, $RunId, [string[]]$MembersOf, [scriptblock]$Log = { param($l, $m) })
    $epsScaled = [bool]((Get-Command Invoke-EpsTgtMembershipScaled -ErrorAction SilentlyContinue) -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership'))   # DESIGN 20.9, off in the product: the member lists are kept by the change links and the daily read, page by page
    $groups = @(Read-EpsTgtGroups -ConnectionString $ConnectionString -Content $Content -Log $Log)
    $rows = [System.Collections.Generic.List[object]]::new(); $members = [System.Collections.Generic.List[object]]::new(); $readMembers = [System.Collections.Generic.List[string]]::new()
    $countFail = 0; $dropLists = [System.Collections.Generic.List[string]]::new()
    # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.8 step 4): the groups EPS manages or a policy uses keep their WHOLE member list at any size - a list over
    # EpsTgtMemberListMax is read page by page straight into SQL after this transaction (Read-EpsGroupMembersPaged), never held here; others as before
    $paged = [System.Collections.Generic.List[string]]::new()
    $usedIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if (-not $epsScaled -and (Get-Command Read-EpsGroupMembersPaged -ErrorAction SilentlyContinue)) { try { foreach ($u in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT CONVERT(NVARCHAR(40), ObjectId) AS UsedId FROM eps.TgtLinkSnap')) { if ($u -and $u.UsedId) { [void]$usedIds.Add("$($u.UsedId)") } } } catch { } }
    if ($MembersOf) { $groups = @($groups | Where-Object { $MembersOf -contains "$($_.id)" }) }   # 2.1.146: the other groups keep their row, their counts and their compare
    foreach ($g in $groups) {
        $cnt = $null
        try { $cnt = [int](Invoke-EpsGraph -Path "groups/$($g.id)/transitiveMembers/`$count" -Eventual) } catch { $countFail++ }
        $row = ConvertTo-EpsTgtGroupSnapRow -Group $g -Content $Content -MemberCount $cnt
        $rows.Add($row)
        $keepWhole = -not $epsScaled -and $null -ne $cnt -and $cnt -gt $script:EpsTgtMemberListMax -and (Get-Command Read-EpsGroupMembersPaged -ErrorAction SilentlyContinue) -and ((-not $row.u) -or $usedIds.Contains("$($g.id)") -or ($MembersOf -and $MembersOf -contains "$($g.id)"))
        if ($keepWhole) { $paged.Add("$($g.id)"); continue }
        $want = if ($epsScaled) { $false } elseif ($MembersOf) { $MembersOf -contains "$($g.id)" } else { $null -ne $cnt -and $cnt -gt 0 -and $cnt -le $script:EpsTgtMemberListMax }
        if (-not $epsScaled -and -not $MembersOf -and $null -ne $cnt -and $cnt -gt $script:EpsTgtMemberListMax) { $dropLists.Add("$($g.id)") }   # over the limit: no list is read, so an older one goes
        if ($want) {
            try {
                foreach ($m in @(Invoke-EpsGraph -Path "groups/$($g.id)/members?`$select=id,displayName&`$top=999" -All)) {
                    $ty = switch -Wildcard ("$($m.'@odata.type')") { '*user' { 'user' } '*device' { 'device' } '*group' { 'group' } default { 'user' } }
                    $members.Add([ordered]@{ g = "$($g.id)"; m = "$($m.id)"; n = "$($m.displayName)"; t = $ty })
                }
                $readMembers.Add("$($g.id)")
            } catch { & $Log 'Warning' "members of $($g.displayName): not read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        }
    }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    Open-EpsSqlConnection $conn
    $tx = $conn.BeginTransaction()
    try {
        if (-not $MembersOf) { Invoke-EpsSql -Transaction $tx -NonQuery -Query 'DELETE FROM eps.TgtGroupSnap' | Out-Null }
        for ($i = 0; $i -lt $rows.Count; $i += 500) {
            $chunk = @($rows[$i..([math]::Min($rows.Count, $i + 500) - 1)])
            Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 5 -Compress) } -Query @'
DELETE g FROM eps.TgtGroupSnap g WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.id) FROM OPENJSON(@j) WITH (id NVARCHAR(40) '$.id') AS x);
INSERT INTO eps.TgtGroupSnap (ObjectId, DisplayName, Description, DefinitionId, PackageId, GroupType, Lifecycle, Role, Target, PolicyRef, Dims, MembershipRule, ProcessingState, RoleAssignable, MemberCount, Unmanaged, ParseReason, EpsTag, Prefix)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.id), LEFT(x.n, 256), NULLIF(x.ds, ''), x.d, x.p, x.gt, NULLIF(x.lc, ''), NULLIF(x.r, ''), NULLIF(x.t, ''), x.pr, x.dm, NULLIF(x.mr, ''), NULLIF(x.ps, ''), x.ra, x.mc, x.u, LEFT(x.why, 400), x.tag, NULLIF(x.px, '')
FROM OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', n NVARCHAR(400) '$.n', ds NVARCHAR(1024) '$.ds', d NVARCHAR(200) '$.d', p NVARCHAR(40) '$.p', gt NVARCHAR(10) '$.gt', lc NVARCHAR(20) '$.lc', r NVARCHAR(10) '$.r', t NVARCHAR(10) '$.t',
    pr NVARCHAR(20) '$.pr', dm NVARCHAR(MAX) '$.dm', mr NVARCHAR(MAX) '$.mr', ps NVARCHAR(20) '$.ps', ra BIT '$.ra', mc INT '$.mc', u BIT '$.u', why NVARCHAR(1000) '$.why', tag NVARCHAR(200) '$.tag', px NVARCHAR(40) '$.px') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.id) IS NOT NULL;
'@ | Out-Null
        }
        # members: the groups whose list was read are replaced; a group that is gone takes its members with it
        Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @(@($readMembers) + @($dropLists)) -Compress) } -Query 'DELETE m FROM eps.TgtMemberSnap m WHERE m.GroupObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j)) OR NOT EXISTS (SELECT 1 FROM eps.TgtGroupSnap g WHERE g.ObjectId = m.GroupObjectId)' | Out-Null
        for ($i = 0; $i -lt $members.Count; $i += 2000) {
            $chunk = @($members[$i..([math]::Min($members.Count, $i + 2000) - 1)])
            Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query @'
INSERT INTO eps.TgtMemberSnap (GroupObjectId, MemberId, DisplayName, MemberType)
SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, x.g), TRY_CONVERT(UNIQUEIDENTIFIER, x.m), LEFT(x.n, 400), x.t FROM OPENJSON(@j) WITH (g NVARCHAR(40) '$.g', m NVARCHAR(40) '$.m', n NVARCHAR(400) '$.n', t NVARCHAR(10) '$.t') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.g) IS NOT NULL AND TRY_CONVERT(UNIQUEIDENTIFIER, x.m) IS NOT NULL;
'@ | Out-Null
        }
        $tx.Commit()
    } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
    $unm = @($rows | Where-Object { $_.u }).Count
    # 2.1.162 GROUP-PAIRS-1: the large lists kept whole, each read page by page into SQL (a read that fails leaves its stored list as it was)
    foreach ($pg in $paged) { $ml = Read-EpsGroupMembersPaged -ConnectionString $ConnectionString -GroupObjectId $pg; if ($ml.Ok) { $readMembers.Add($pg) } else { & $Log 'Warning' "members of group $($pg): not read page by page ($($ml.Why)) - the stored list stays as it was" } }
    if ($epsScaled -and $MembersOf) { foreach ($g in $groups) { $ml = Read-EpsTgtMemberList -ConnectionString $ConnectionString -GroupObjectId "$($g.id)" -Queue; if ($ml.Ok) { $readMembers.Add("$($g.id)") } else { & $Log 'Warning' "members of $($g.displayName): not read ($($ml.Why))" } } }
    $res = @{ Groups = $rows.Count; Managed = $rows.Count - $unm; Unmanaged = $unm; MembersRead = $readMembers.Count; Members = $members.Count; CountsNotRead = $countFail }
    & $Log 'Info' "groups: $($rows.Count) in the targeting name space - $($res.Managed) parsed into a package, $unm unmanaged; member lists read for $($readMembers.Count) group(s) ($($members.Count) members)$(if ($countFail) { "; $countFail member count(s) not read" })"
    $res
}

function Get-EpsTgtAdoptByUse {
    <# PURE. 2.1.110 TGT-USED-IS-MANAGED-1 (owner 2026-12-09: "i know it doesnt follow naming but it is used so it should be
       managed"): a group in a targeting prefix (-PackageId from its prefix) whose name does not parse (-Unmanaged) and that a
       Conditional Access policy or an Intune assignment uses (-LinkRoles: 'Include' / 'Exclude', one per use) is managed - its
       name kept, its package from the prefix, its role from the use (any exclusion = Exclude: the stricter wins, as the
       membership engine reads a link). Unused, no package or parsed already = $null (nothing to adopt).
       -> $null | @{ Role; AdoptedBy = 'use' } #>
    param([bool]$Unmanaged, [string]$PackageId, [string[]]$LinkRoles = @())
    $roles = @($LinkRoles | Where-Object { $_ })
    if (-not $Unmanaged -or -not $PackageId -or -not $roles.Count) { return $null }
    @{ Role = $(if ($roles -contains 'Exclude') { 'Exclude' } else { 'Include' }); AdoptedBy = 'use' }
}

function Update-EpsTgtAdoptByUse {
    <# ENGINE (the targeting sync, after the groups and after the Conditional Access / Intune reads). Applies Get-EpsTgtAdoptByUse
       to the snapshot in SQL: an unmanaged group with a package that a policy or assignment uses (eps.TgtLinkSnap) becomes
       managed (Unmanaged = 0, AdoptedBy = 'use', Role from the use); a group taken in by its use that nothing uses any more is
       unmanaged again. Its name is never changed here ("Rename to the standard name ..." is a person's click). The membership
       engine never fills such a group (it has no definition). -> @{ Adopted; Released } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE g SET Unmanaged = 0, AdoptedBy = N'use',
    Role = CASE WHEN EXISTS (SELECT 1 FROM eps.TgtLinkSnap x WHERE x.ObjectId = g.ObjectId AND x.Role = N'Exclude') THEN N'Exclude' ELSE N'Include' END
FROM eps.TgtGroupSnap g
WHERE g.PackageId IS NOT NULL AND (g.Unmanaged = 1 OR g.AdoptedBy = N'use') AND EXISTS (SELECT 1 FROM eps.TgtLinkSnap l WHERE l.ObjectId = g.ObjectId);
DECLARE @a INT = @@ROWCOUNT;
UPDATE g SET Unmanaged = 1, AdoptedBy = NULL, Role = NULL
FROM eps.TgtGroupSnap g
WHERE g.AdoptedBy = N'use' AND NOT EXISTS (SELECT 1 FROM eps.TgtLinkSnap l WHERE l.ObjectId = g.ObjectId);
DECLARE @r INT = @@ROWCOUNT;
COMMIT;
SELECT @a AS Adopted, @r AS Released;
'@)[0]
    $out = @{ Adopted = [int]$r.Adopted; Released = [int]$r.Released }
    & $Log 'Info' "groups used by a policy or an Intune assignment: $($out.Adopted) managed by their use (name kept)$(if ($out.Released) { "; $($out.Released) no longer used - unmanaged again" })"
    $out
}

function Get-EpsTgtBreakGlassIds {
    # the break-glass group(s) (by definition and every name, Get-EpsBreakGlassGroupSql, from the snapshot) and accounts (eps.BreakGlassAccount, by UPN)
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $groups = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id FROM eps.TgtGroupSnap WHERE $(Get-EpsBreakGlassGroupSql -ConnectionString $ConnectionString)" | ForEach-Object { "$($_.Id)" })
    $users = [System.Collections.Generic.List[string]]::new()
    # 2.1.128 BG-ID-STORE-1 v2: each id read LIVE (Resolve-EpsBreakGlassAccountLive): an empty id is stored, a 404 clears the
    # stored one, an error leaves it - and no id is used for an account that is not read (never the account read before it).
    # 2.1.131 BG-REUSE-1: a DIFFERENT live id is not stored - the stored id stays the break-glass account (the name was reused)
    foreach ($u in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserPrincipalName, CONVERT(NVARCHAR(40), ObjectId) AS ObjectId, Directory FROM eps.BreakGlassAccount WHERE Enabled = 1")) {
        $upn = "$($u.UserPrincipalName)"
        if ("$($u.Directory)" -eq 'Entra' -and (Get-Command Resolve-EpsBreakGlassAccountLive -ErrorAction SilentlyContinue)) {
            $x = Resolve-EpsBreakGlassAccountLive -ConnectionString $ConnectionString -UserPrincipalName $upn -StoredId $(if ($u.ObjectId -is [string]) { "$($u.ObjectId)" } else { '' })
            if ($x.Id) { $users.Add("$($x.Id)") } else { & $Log 'Warning' "a break-glass account could not be read ($($x.State): $($x.Message))" }
            continue
        }
        $x = $null
        try { $x = Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($upn))?`$select=id"; if ($x.id) { $users.Add("$($x.id)") } }
        catch { & $Log 'Warning' "a break-glass account could not be read ($(((("$($_.Exception.Message)") -split "`n")[0]).Replace([uri]::EscapeDataString($upn), '<account>').Replace($upn, '<account>')))"; continue }
    }
    @{ Groups = $groups; Users = @($users) }
}

function Get-EpsTgtReadStart {
    # 2.1.161 review (READ-NOT-OVER-MOVE-1): when a whole read of the policies / Intune objects starts, on the SQL server's clock (the stored rows' SeenAtUtc is
    # its clock), ISO 8601 (style 126). A row a move stored after it is newer than that read and is kept
    param([Parameter(Mandatory)][string]$ConnectionString)
    $t = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT CONVERT(NVARCHAR(40), SYSUTCDATETIME(), 126)' } catch { '' })"
    if ($t -notmatch '^\d{4}-\d\d-\d\dT') { $t = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffffff') }
    $t
}

function Invoke-EpsTgtCaSnapshot {
    <# Part 'ca': every CA policy -> eps.TgtCaSnap (default guidance from its grant controls, the break-glass check) and its
       include / exclude GROUPS -> eps.TgtLinkSnap (TargetKind CA), one transaction. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $since = Get-EpsTgtReadStart -ConnectionString $ConnectionString   # 2.1.161 review: a stored row written after this (a move's read-back) is newer than this read
    $pol = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies' -All)
    $bg = Get-EpsTgtBreakGlassIds -ConnectionString $ConnectionString -Log $Log
    $rows = [System.Collections.Generic.List[object]]::new(); $links = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $pol) {
        $one = Get-EpsTgtCaSnapRow -Policy $p -BreakGlassGroupIds $bg.Groups -BreakGlassUserIds $bg.Users
        $rows.Add($one.Row); foreach ($l in @($one.Links)) { $links.Add($l) }
    }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    Open-EpsSqlConnection $conn
    $tx = $conn.BeginTransaction()
    try {
        # 2.1.161 review (READ-NOT-OVER-MOVE-1): the rows are stamped with this read's START; a policy a move stored after that start (SeenAtUtc > @s, its
        # read-back) keeps its row and its links - the older data of this read never overwrites it
        Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ s = $since } -Query @'
DELETE FROM eps.TgtCaSnap WHERE SeenAtUtc <= TRY_CONVERT(DATETIME2, @s, 126);
DELETE l FROM eps.TgtLinkSnap l WHERE l.TargetKind = 'CA' AND NOT EXISTS (SELECT 1 FROM eps.TgtCaSnap c WHERE c.PolicyId = l.TargetId AND c.SeenAtUtc > TRY_CONVERT(DATETIME2, @s, 126));
'@ | Out-Null
        if ($rows.Count) {
            Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ s = $since; j = (ConvertTo-Json -InputObject @($rows) -Depth 4 -Compress) } -Query @'
INSERT INTO eps.TgtCaSnap (PolicyId, Number, DisplayName, State, GrantControls, AuthStrength, Guidance, GuidanceSource, BreakGlass, SeenAtUtc)
SELECT x.id, NULLIF(x.nu, ''), LEFT(x.n, 400), x.s, x.gc, NULLIF(x.[as], ''), x.gd, 'default', x.bg, TRY_CONVERT(DATETIME2, @s, 126)
FROM OPENJSON(@j) WITH (id NVARCHAR(100) '$.id', nu NVARCHAR(20) '$.nu', n NVARCHAR(400) '$.n', s NVARCHAR(40) '$.s', gc NVARCHAR(MAX) '$.gc', [as] NVARCHAR(200) '$.as', gd NVARCHAR(20) '$.gd', bg NVARCHAR(10) '$.bg') AS x
WHERE NOT EXISTS (SELECT 1 FROM eps.TgtCaSnap c WHERE c.PolicyId = x.id);
'@ | Out-Null
        }
        for ($i = 0; $i -lt $links.Count; $i += 1000) {
            $chunk = @($links[$i..([math]::Min($links.Count, $i + 1000) - 1)])
            Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ s = $since; j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query @'
INSERT INTO eps.TgtLinkSnap (ObjectId, TargetKind, TargetId, TargetName, TargetType, Role, SeenAtUtc)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.o), 'CA', x.t, LEFT(x.n, 400), 'conditionalAccessPolicy', x.r, TRY_CONVERT(DATETIME2, @s, 126) FROM OPENJSON(@j) WITH (o NVARCHAR(40) '$.o', t NVARCHAR(100) '$.t', n NVARCHAR(400) '$.n', r NVARCHAR(10) '$.r') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.o) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtCaSnap c WHERE c.PolicyId = x.t AND c.SeenAtUtc > TRY_CONVERT(DATETIME2, @s, 126));
'@ | Out-Null
        }
        $tx.Commit()
    } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
    $miss = @($rows | Where-Object { $_.bg -eq 'missing' }).Count
    & $Log $(if ($miss) { 'Warning' } else { 'Info' }) "Conditional Access: $($rows.Count) policies, $($links.Count) group link(s); break-glass exclusion missing on $miss enabled / report-only polic$(if ($miss -eq 1) { 'y' } else { 'ies' })"
    @{ Policies = $rows.Count; Links = $links.Count; BreakGlassMissing = $miss }
}

function Get-EpsTgtCaSnapRow {
    # PURE. ONE Conditional Access policy as read -> its eps.TgtCaSnap row (Row) and its eps.TgtLinkSnap rows (Links) - the same for the whole read and for one policy
    param([Parameter(Mandatory)]$Policy, [string[]]$BreakGlassGroupIds = @(), [string[]]$BreakGlassUserIds = @())
    $p = $Policy
    $row = [ordered]@{ id = "$($p.id)"; nu = (Get-EpsCaPolicyNumber "$($p.displayName)"); n = "$($p.displayName)"; s = "$($p.state)"; gc = ($p.grantControls | ConvertTo-Json -Depth 8 -Compress)
        as = "$($p.grantControls.authenticationStrength.displayName)"; gd = (Get-EpsTgtCaGuidance -Policy $p); bg = (Test-EpsTgtCaBreakGlass -Policy $p -BreakGlassGroupIds $BreakGlassGroupIds -BreakGlassUserIds $BreakGlassUserIds) }
    $links = @(foreach ($r in 'Include', 'Exclude') { foreach ($x in @($p.conditions.users."$($r.ToLowerInvariant())Groups")) { if ("$x") { [ordered]@{ o = "$x"; t = "$($p.id)"; n = "$($p.displayName)"; r = $r } } } })
    @{ Row = $row; Links = $links }
}

# 2.1.161 SWITCH-TRUTH-1 (owner 2026-12-20: "after each move, it must read back and cache the result before moving" / "people must have 100% updated view in such a
# critical move or they make decission on wrong data, critical !!"): the stored copy of ONE policy or Intune object, written from its read-back right after its move
function Save-EpsTgtCaPolicySnap {
    <# SQL WRITE (engine). ONE Conditional Access policy as read back (Graph beta) -> its eps.TgtCaSnap row and its eps.TgtLinkSnap rows, in one transaction. The
       break-glass column from the stored ids (no extra read per policy; the whole read corrects it). -> @{ PolicyId; Links } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Policy)
    $p = $Policy | ConvertTo-Json -Depth 30 | ConvertFrom-Json
    if ("$($p.id)" -notmatch '^[0-9a-fA-F-]{36}$') { throw 'the policy read back has no id' }
    # 2.1.161 review: stored break-glass ids that cannot be read keep the column as it was (never "missing" from a failed read); the whole read corrects it
    $bgBad = $false
    $bgG = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id FROM eps.TgtGroupSnap WHERE $(Get-EpsBreakGlassGroupSql -ConnectionString $ConnectionString)" | ForEach-Object { "$($_.Id)" } } catch { $bgBad = $true; @() })
    $bgU = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id FROM eps.BreakGlassAccount WHERE Enabled = 1 AND ObjectId IS NOT NULL' | ForEach-Object { "$($_.Id)" } } catch { $bgBad = $true; @() })
    $one = Get-EpsTgtCaSnapRow -Policy $p -BreakGlassGroupIds $bgG -BreakGlassUserIds $bgU
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = "$($p.id)"; k = [int]$bgBad; j = (ConvertTo-Json -InputObject @($one.Row) -Depth 4 -Compress); l = (ConvertTo-Json -InputObject @($one.Links) -Depth 3 -Compress) } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @bgWas NVARCHAR(10) = (SELECT TOP (1) BreakGlass FROM eps.TgtCaSnap WHERE PolicyId = @t);
DELETE FROM eps.TgtCaSnap WHERE PolicyId = @t; DELETE FROM eps.TgtLinkSnap WHERE TargetKind = 'CA' AND TargetId = @t;
INSERT INTO eps.TgtCaSnap (PolicyId, Number, DisplayName, State, GrantControls, AuthStrength, Guidance, GuidanceSource, BreakGlass)
SELECT x.id, NULLIF(x.nu, ''), LEFT(x.n, 400), x.s, x.gc, NULLIF(x.[as], ''), x.gd, 'default', CASE WHEN @k = 1 THEN @bgWas ELSE x.bg END
FROM OPENJSON(@j) WITH (id NVARCHAR(100) '$.id', nu NVARCHAR(20) '$.nu', n NVARCHAR(400) '$.n', s NVARCHAR(40) '$.s', gc NVARCHAR(MAX) '$.gc', [as] NVARCHAR(200) '$.as', gd NVARCHAR(20) '$.gd', bg NVARCHAR(10) '$.bg') AS x;
INSERT INTO eps.TgtLinkSnap (ObjectId, TargetKind, TargetId, TargetName, TargetType, Role)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.o), 'CA', x.t, LEFT(x.n, 400), 'conditionalAccessPolicy', x.r FROM OPENJSON(@l) WITH (o NVARCHAR(40) '$.o', t NVARCHAR(100) '$.t', n NVARCHAR(400) '$.n', r NVARCHAR(10) '$.r') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.o) IS NOT NULL;
COMMIT;
'@ | Out-Null
    @{ PolicyId = "$($p.id)"; Links = @($one.Links).Count }
}

function Save-EpsTgtIntuneObjectSnap {
    <# SQL WRITE (engine). ONE Intune object's assignments as read back (Graph beta) -> its eps.TgtLinkSnap rows, in one transaction (the links are what the switch and the Groups page count). Its
       name and kind as the stored copy has them. -> @{ ObjectId; Links } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ObjectId, [AllowEmptyCollection()][object[]]$Assignments = @())
    $was = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $ObjectId } -Query "SELECT TOP (1) TargetType, TargetName FROM eps.TgtLinkSnap WHERE TargetKind = N'Intune' AND TargetId = @i UNION ALL SELECT TOP (1) ObjectType, Name FROM eps.TgtIntuneSnap WHERE ObjectId = @i")[0]
    if (-not $was) { throw 'the object is not in the stored copy - read the Intune objects again' }
    $links = @($Assignments | Where-Object { $_ } | ForEach-Object { ConvertTo-EpsTgtIntuneLink -Assignment $_ -TargetId $ObjectId -TargetName "$($was.TargetName)" -TargetType "$($was.TargetType)" } | Where-Object { $_ })
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $ObjectId; n = @($Assignments | Where-Object { $_ }).Count; l = (ConvertTo-Json -InputObject @($links) -Depth 3 -Compress) } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.TgtLinkSnap WHERE TargetKind = 'Intune' AND TargetId = @i;
INSERT INTO eps.TgtLinkSnap (ObjectId, TargetKind, TargetId, TargetName, TargetType, Role, FilterId, FilterMode, Intent)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.o), 'Intune', x.t, LEFT(x.n, 400), x.ty, x.r, x.f, x.fm, x.i
FROM OPENJSON(@l) WITH (o NVARCHAR(40) '$.o', t NVARCHAR(100) '$.t', n NVARCHAR(400) '$.n', ty NVARCHAR(100) '$.ty', r NVARCHAR(10) '$.r', f NVARCHAR(100) '$.f', fm NVARCHAR(20) '$.fm', i NVARCHAR(40) '$.i') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.o) IS NOT NULL;
-- 2.1.161 review (READ-NOT-OVER-MOVE-1): the object's row written again (its time now: newer than a whole read that started before it) - delete and insert,
-- the engine's rights on the stored copy (no UPDATE right)
DECLARE @row TABLE (ObjectId NVARCHAR(100), Name NVARCHAR(400), ObjectType NVARCHAR(60), Platform NVARCHAR(60), LastModifiedUtc DATETIME2, Readable BIT, Reason NVARCHAR(400));
DELETE FROM eps.TgtIntuneSnap OUTPUT DELETED.ObjectId, DELETED.Name, DELETED.ObjectType, DELETED.Platform, DELETED.LastModifiedUtc, DELETED.Readable, DELETED.Reason INTO @row WHERE ObjectId = @i;
INSERT INTO eps.TgtIntuneSnap (ObjectId, Name, ObjectType, Platform, LastModifiedUtc, Assignments, Readable, Reason) SELECT ObjectId, Name, ObjectType, Platform, LastModifiedUtc, @n, Readable, Reason FROM @row;
COMMIT;
'@ | Out-Null
    @{ ObjectId = $ObjectId; Links = $links.Count }
}

$script:EpsTgtLinksFreshMinutes = 5   # 2.1.161: the switch window reads the policies again unless a read ended this recently
function Invoke-EpsTgtLinksRead {
    <# ENGINE (POST /api/targeting/links/read, the operator's signed request; read only). 2.1.161 SWITCH-TRUTH-1: the Conditional Access policies and their group
       links read again now - part 'ca' (Invoke-EpsTgtCaSnapshot, one paged call) - unless a read of them ended in the last $script:EpsTgtLinksFreshMinutes minutes
       (-Force: always) or one runs now (Get-EpsTgtLinksState: that read is returned, After.reading). Intune: never read whole on demand - the stored copy and its
       age (After.stored). Fails closed. -> @{ Result; Text; Reason; After = @{ readAtUtc; reading; startedUtc; stored; fresh } } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Package, [switch]$Force, $Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "  [targeting] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'the policies are read again only in the engine, from a signed request' } }
    $part = if ($Package -eq 'CA') { 'ca' } else { 'intune' }
    $at = { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $part } -Query "SELECT CONVERT(NVARCHAR(40), LastRunUtc, 127) FROM eps.TgtSyncState WHERE Part = @p AND Result = 'ok'")" }
    # 2.1.161 review (SCALE, INTUNE-NO-ONDEMAND-1): the Intune objects are NEVER read whole on a click - every kind of object of the tenant, each with its
    # assignments, is the sync's work. Each moved object is read back and stored at its move; the page shows the stored copy with its age
    if ($Package -eq 'Intune') { return @{ Result = 'ok'; Text = 'The Intune objects are not read again on request: each moved object was read back and stored at its move, and the sync reads them all.'; After = @{ readAtUtc = (& $at); stored = $true } } }
    # 2.1.161 review: a read of them that runs already (another person's, or the sync) is returned - never a second read at the same time
    $ls = Get-EpsTgtLinksState -ConnectionString $ConnectionString -Package $Package -ExceptRequestId "$($Confirmation.RequestId)"
    if ($ls.reading) { return @{ Result = 'ok'; Text = 'The policies are being read from your tenant already - the page shows them when that read ends.'; After = @{ readAtUtc = $ls.readAtUtc; reading = $true; startedUtc = $ls.startedUtc } } }
    $age = Get-EpsTgtSyncPartAge -ConnectionString $ConnectionString -Part $part
    if (-not $Force -and $null -ne $age -and $age * 60 -lt $script:EpsTgtLinksFreshMinutes) { return @{ Result = 'ok'; Text = 'The policies were read from your tenant a moment ago.'; After = @{ readAtUtc = (& $at); fresh = $true } } }
    try {
        $x = Invoke-EpsTgtCaSnapshot -ConnectionString $ConnectionString -Log $Log; $txt = "$($x.Policies) policies read from your tenant."
        Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $part -Result ok -Reason $txt -Items ([int]$x.Policies)
        @{ Result = 'ok'; Text = $txt; After = @{ readAtUtc = (& $at) } }
    } catch {
        $w = ((("$($_.Exception.Message)") -split "`n")[0]).Trim(); $st = Get-EpsTgtGraphStatus $_
        try { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $part -Result $(if ($st -in 401, 403) { 'refused' } else { 'failed' }) -Reason $w } catch { }
        & $Log 'Warning' "the policies could not be read again: $w"
        @{ Result = 'failed'; Reason = "the policies could not be read from your tenant just now ($w) - not known, read again" }
    }
}

function ConvertTo-EpsTgtIntuneLink {
    # PURE: one Intune assignment -> a link row (a group target only; all users / all devices count as an assignment, no row)
    param($Assignment, [string]$TargetId, [string]$TargetName, [string]$TargetType)
    $t = $Assignment.target; $ty = "$($t.'@odata.type')"
    if (-not "$($t.groupId)") { return $null }
    $fm = "$($t.deviceAndAppManagementAssignmentFilterType)"
    [ordered]@{ o = "$($t.groupId)"; t = $TargetId; n = $TargetName; ty = $TargetType; r = $(if ($ty -match '(?i)exclusion') { 'Exclude' } else { 'Include' })
        f = $(if ("$($t.deviceAndAppManagementAssignmentFilterId)" -and $fm -ne 'none') { "$($t.deviceAndAppManagementAssignmentFilterId)" } else { $null }); fm = $(if ($fm -and $fm -ne 'none') { $fm } else { $null }); i = $(if ("$($Assignment.intent)") { "$($Assignment.intent)" } else { $null }) }
}

function Invoke-EpsTgtIntuneSnapshot {
    <# Parts 'intune.<type>' + 'intune.filters': each Intune object type with its assignments -> eps.TgtIntuneSnap +
       eps.TgtLinkSnap (TargetKind Intune), one transaction PER TYPE. A 403 = that type "not readable: <right>" (the
       others go on, item 8). -> @{ Objects; Links; Refused = @('type: right'); Failed = @() } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $RunId, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Objects = 0; Links = 0; Refused = [System.Collections.Generic.List[string]]::new(); Failed = [System.Collections.Generic.List[string]]::new() }
    $since = Get-EpsTgtReadStart -ConnectionString $ConnectionString   # 2.1.161 review (READ-NOT-OVER-MOVE-1): an object a move stored after this keeps its stored links
    foreach ($part in $script:EpsTgtIntuneParts) {
        $pn = "intune.$($part.Part)"
        try {
            $objs = @(try { Invoke-EpsGraph -Path $part.Path -All } catch {
                    # a collection that cannot $expand its assignments is read without, then per object
                    if ((Get-EpsTgtGraphStatus $_) -eq 400 -and $part.Path -match '\$expand=assignments') { $part = @{} + $part; $part.Assign = ($part.Path -replace '\?.*$', '') + '/{id}/assignments'; Invoke-EpsGraph -Path (($part.Path -replace '[&?]\$expand=assignments', '') -replace '\?$', '') -All } else { throw } })
            $rows = [System.Collections.Generic.List[object]]::new(); $links = [System.Collections.Generic.List[object]]::new()
            foreach ($o in $objs) {
                $name = if ("$($o.displayName)") { "$($o.displayName)" } else { "$($o.name)" }
                $as = if ($part.Assign) { @(try { Invoke-EpsGraph -Path ($part.Assign -replace '\{id\}', "$($o.id)") -All } catch { & $Log 'Warning' "$($part.Part) '$name': assignments not read ($((("$($_.Exception.Message)") -split "`n")[0]))"; @() }) } else { @($o.assignments) }
                $plat = if ($o.platforms) { "$($o.platforms)" } else { ("$($o.'@odata.type')" -replace '^#microsoft\.graph\.', '') }
                $mod = $null; if ("$($o.lastModifiedDateTime)") { try { $mod = ([datetime]$o.lastModifiedDateTime).ToUniversalTime().ToString('o') } catch { } }
                $rows.Add([ordered]@{ id = "$($o.id)"; n = $name; ty = $part.Part; p = $plat; m = $mod; a = @($as).Count })
                foreach ($a in $as) { $l = ConvertTo-EpsTgtIntuneLink -Assignment $a -TargetId "$($o.id)" -TargetName $name -TargetType $part.Part; if ($l) { $links.Add($l) } }
            }
            $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
            Open-EpsSqlConnection $conn
            $tx = $conn.BeginTransaction()
            try {
                Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ t = $part.Part; s = $since } -Query @'
DELETE FROM eps.TgtIntuneSnap WHERE ObjectType = @t AND SeenAtUtc <= TRY_CONVERT(DATETIME2, @s, 126);
DELETE l FROM eps.TgtLinkSnap l WHERE l.TargetKind = 'Intune' AND l.TargetType = @t AND NOT EXISTS (SELECT 1 FROM eps.TgtIntuneSnap s WHERE s.ObjectId = l.TargetId AND s.SeenAtUtc > TRY_CONVERT(DATETIME2, @s, 126));
'@ | Out-Null
                for ($i = 0; $i -lt $rows.Count; $i += 500) {
                    $chunk = @($rows[$i..([math]::Min($rows.Count, $i + 500) - 1)])
                    Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ s = $since; j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query @'
INSERT INTO eps.TgtIntuneSnap (ObjectId, Name, ObjectType, Platform, LastModifiedUtc, Assignments, Readable, SeenAtUtc)
SELECT x.id, LEFT(x.n, 400), x.ty, LEFT(x.p, 60), TRY_CONVERT(DATETIME2, x.m), x.a, 1, TRY_CONVERT(DATETIME2, @s, 126) FROM OPENJSON(@j) WITH (id NVARCHAR(100) '$.id', n NVARCHAR(400) '$.n', ty NVARCHAR(60) '$.ty', p NVARCHAR(200) '$.p', m NVARCHAR(40) '$.m', a INT '$.a') AS x
WHERE NOT EXISTS (SELECT 1 FROM eps.TgtIntuneSnap s WHERE s.ObjectId = x.id);
'@ | Out-Null
                }
                for ($i = 0; $i -lt $links.Count; $i += 1000) {
                    $chunk = @($links[$i..([math]::Min($links.Count, $i + 1000) - 1)])
                    Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ s = $since; j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query @'
INSERT INTO eps.TgtLinkSnap (ObjectId, TargetKind, TargetId, TargetName, TargetType, Role, FilterId, FilterMode, Intent, SeenAtUtc)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.o), 'Intune', x.t, LEFT(x.n, 400), x.ty, x.r, x.f, x.fm, x.i, TRY_CONVERT(DATETIME2, @s, 126)
FROM OPENJSON(@j) WITH (o NVARCHAR(40) '$.o', t NVARCHAR(100) '$.t', n NVARCHAR(400) '$.n', ty NVARCHAR(100) '$.ty', r NVARCHAR(10) '$.r', f NVARCHAR(100) '$.f', fm NVARCHAR(20) '$.fm', i NVARCHAR(40) '$.i') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.o) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtIntuneSnap s WHERE s.ObjectId = x.t AND s.SeenAtUtc > TRY_CONVERT(DATETIME2, @s, 126));
'@ | Out-Null
                }
                $tx.Commit()
            } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
            Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $pn -Result ok -Reason "$($rows.Count) object(s), $($links.Count) group assignment(s)" -Items $rows.Count -RunId $RunId
            $out.Objects += $rows.Count; $out.Links += $links.Count
        } catch {
            $st = Get-EpsTgtGraphStatus $_
            $first = (("$($_.Exception.Message)") -split "`n")[0]
            # 2.1.151: an optional kind (licence- or feature-bound) that answers 400 / 403 / 404 = not available in this tenant, 0 objects - also a
            # 403; a kind that is not optional stays fail closed (refused / failed below).
            if ($part.Optional -and $st -in 400, 403, 404) { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $pn -Result ok -Reason "not available in this tenant ($st)" -Items 0 -RunId $RunId; continue }
            if ($st -in 401, 403) { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $pn -Result refused -Reason "not readable: $($part.Right)" -RunId $RunId; $out.Refused.Add("$($part.Part): $($part.Right)") }
            else { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $pn -Result failed -Reason $first -RunId $RunId; $out.Failed.Add("$($part.Part): $first") }
        }
    }
    # the assignment filters (beta)
    try {
        $fl = @(Invoke-EpsGraph -Path 'deviceManagement/assignmentFilters?$select=id,displayName,platform,rule,assignmentFilterManagementType' -All)
        $rows = @(foreach ($f in $fl) { [ordered]@{ id = "$($f.id)"; n = "$($f.displayName)"; p = "$($f.platform)"; m = "$($f.assignmentFilterManagementType)"; r = "$($f.rule)" } })
        $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
        Open-EpsSqlConnection $conn
        $tx = $conn.BeginTransaction()
        try {
            Invoke-EpsSql -Transaction $tx -NonQuery -Query 'DELETE FROM eps.TgtFilterSnap' | Out-Null
            if ($rows.Count) {
                Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $rows -Depth 3 -Compress) } -Query @'
INSERT INTO eps.TgtFilterSnap (FilterId, Name, Platform, ManagementType, FilterRule)
SELECT x.id, LEFT(x.n, 400), LEFT(x.p, 60), LEFT(x.m, 40), x.r FROM OPENJSON(@j) WITH (id NVARCHAR(100) '$.id', n NVARCHAR(400) '$.n', p NVARCHAR(200) '$.p', m NVARCHAR(200) '$.m', r NVARCHAR(MAX) '$.r') AS x;
'@ | Out-Null
            }
            $tx.Commit()
        } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
        Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'intune.filters' -Result ok -Reason "$($rows.Count) assignment filter(s)" -Items $rows.Count -RunId $RunId
    } catch {
        $st = Get-EpsTgtGraphStatus $_
        if ($st -in 401, 403) { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'intune.filters' -Result refused -Reason 'not readable: DeviceManagementConfiguration.Read.All' -RunId $RunId; $out.Refused.Add('filters: DeviceManagementConfiguration.Read.All') }
        else { $w = (("$($_.Exception.Message)") -split "`n")[0]; Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'intune.filters' -Result failed -Reason $w -RunId $RunId; $out.Failed.Add("filters: $w") }
    }
    & $Log $(if ($out.Refused.Count -or $out.Failed.Count) { 'Warning' } else { 'Info' }) "Intune: $($out.Objects) object(s), $($out.Links) group assignment(s)$(if ($out.Refused.Count) { "; not readable yet: $($out.Refused -join ', ')" })$(if ($out.Failed.Count) { "; failed: $($out.Failed -join '; ')" })"
    $out
}

# =================================================================================================== delta =====
function Get-EpsTgtWatchedAttributes {
    # PURE: the attributes whose change counts toward the mass-wipe stop (item 37) - every dimension source + the base ones
    param([ValidateSet('user', 'device')][string]$Type)
    $x = @(1..15 | ForEach-Object { "extensionAttribute$_" })
    if ($Type -eq 'user') { @('accountEnabled', 'userType', 'department', 'companyName', 'employeeType') + $x } else { @('accountEnabled', 'operatingSystem', 'trustType', 'enrollmentProfileName', 'managementType', 'profileType', 'mdmAppId') + $x }
}

function Get-EpsTgtFullListSelect {
    # PURE (2.1.96): the $select of the full reconcile's list read = EVERY attribute TargetingSync stores (the delta may accept
    # an attribute in $select and still never return it); -Minimal = only the ones the delta cannot $select (2.1.95's read,
    # the fallback when the list endpoint refuses the full set)
    param([ValidateSet('user', 'device')][string]$Type, [switch]$Minimal)
    $sel = if ($Type -eq 'user') { $script:EpsTgtUserAttributes } else { $script:EpsTgtDeviceAttributes }
    $only = @($script:EpsTgtDeltaOnlyInFull[$Type] | Where-Object { $_ -in $sel })
    $rest = if ($Minimal) { @() } else { @($sel | Where-Object { $_ -ne 'id' -and $_ -notin $only }) }
    @('id') + $only + $rest
}

function Test-EpsTgtDeltaBaseline {
    # PURE (2.1.96, item 2): a full read that only SETS the baseline - no stored link (the first read) or a changed attribute
    # set (attributes newly selected) - records no attribute change: nothing to compare with. The daily reconcile, an
    # expired link and a Run now full read do compare (a real change seen late still counts toward the mass-change stop).
    param([string]$Why)
    $Why -in 'first read', 'the attribute set changed', 'the Graph version changed'   # GRAPH-BETA-1: a link taken on v1.0 is dropped once; that full read only sets the baseline
}

function ConvertTo-EpsTgtFlatAttributes {
    # PURE: a Graph user / device -> a flat hashtable of what the EPS filter reads (extension attributes lifted out)
    # -ExtensionsRead (2.1.99 TGT-EXPECTED-1): the read $selected the extension attributes (the full reconcile's list read). An
    # object Graph returns WITHOUT them then has none (found live on internal 2026-12-07: the AD Connect sync service account
    # came without onPremisesExtensionAttributes, and that one object left 184 groups without an expected count). A delta page
    # may leave them out of an object that has them, so a delta never sets this.
    param([Parameter(Mandatory)]$Object, [ValidateSet('user', 'device')][string]$Type, [switch]$ExtensionsRead)
    $h = [ordered]@{}
    foreach ($p in $Object.PSObject.Properties) {
        if ($p.Name -like '@*') { continue }
        if ($p.Name -in 'onPremisesExtensionAttributes', 'extensionAttributes') { if ($p.Value) { foreach ($q in $p.Value.PSObject.Properties) { $h[$q.Name] = $q.Value } }; continue }
        $h[$p.Name] = $p.Value
    }
    if ($Type -eq 'user' -or $Type -eq 'device') { foreach ($i in 1..15) { if (-not $h.Contains("extensionAttribute$i") -and ($ExtensionsRead -or $Object.PSObject.Properties['onPremisesExtensionAttributes'] -or $Object.PSObject.Properties['extensionAttributes'])) { $h["extensionAttribute$i"] = $null } } }
    $h
}

function Compare-EpsTgtAttributes {
    # PURE: the watched attributes that changed between two flat attribute sets -> @(@{ a; o; n })
    param($Old, $New, [string[]]$Watched)
    @(foreach ($a in $Watched) {
        if (-not ($New.Contains($a))) { continue }   # a delta page carries only what changed - a missing key = unchanged
        # 2.1.96 (item 2): an attribute the stored object never carried is its BASELINE, not a change (the full reconcile's
        # list read completing it, a delta page that repeats an object with more attributes, a newly selected attribute)
        if (-not ($Old -and $Old.Contains($a))) { continue }
        $o = "$($Old[$a])"; $n = "$($New[$a])"
        if ($o -cne $n) { @{ a = $a; o = $o; n = $n } }
    })
}

function Get-EpsTgtReadSelect {
    # PURE: what the reads of the users / devices ask for -> @{ Res; All; Extra (what the delta cannot give); Delta (its $select); Hash (of the attribute set) }
    param([Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type)
    $all = if ($Type -eq 'user') { $script:EpsTgtUserAttributes } else { $script:EpsTgtDeviceAttributes }; $extra = @($script:EpsTgtDeltaOnlyInFull[$Type] | Where-Object { $_ -in $all })
    @{ Res = $(if ($Type -eq 'user') { 'users' } else { 'devices' }); All = $all; Extra = $extra; Delta = (@($all | Where-Object { $_ -notin $extra }) -join ',')
       Hash = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($all -join ','))))).Replace('-', '').Substring(0, 16) }
}

function Invoke-EpsTgtObjectDelta {
    <# Part 'users' / 'devices' (item 37): the delta query since the stored link -> eps.TgtObject (upsert, @removed =
       Deleted) and eps.TgtObjectChange (each watched attribute that changed). FULL when there is no link, the attribute set
       changed, the link is expired (410 / syncStateNotFound) or the daily reconcile is due; a full read marks the objects
       it did not see as Deleted. A page failure NEVER advances the link (item 8). -> @{ Objects; Changed; Removed; Full } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type, $RunId, [switch]$Full, [switch]$NoFull, [scriptblock]$Log = { param($l, $m) })
    # -NoFull (SCALE-OUT-1, DESIGN 20.10): only the changes since the link, never everybody: .NeedsFull says why the link cannot be used, .Due that the daily whole read is due (Read-EpsTgtPeopleWhole)
    $rs = Get-EpsTgtReadSelect -Type $Type; $res = $rs.Res; $sel = $rs.All
    # what the delta may $select; the rest is read by the full reconcile from the list endpoint (see EpsTgtDeltaOnlyInFull)
    $extra = $rs.Extra; $dsel = $rs.Delta; $hash = $rs.Hash
    $st = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $res } -Query 'SELECT DeltaLink, SelectHash, LastFullUtc FROM eps.TgtDeltaLink WHERE Resource = @r')[0]
    # 2.1.96 (item 2): the first read and a changed attribute set win over -Full - both only set the baseline
    $why = if (-not $st -or -not "$($st.DeltaLink)") { 'first read' } elseif (-not (Test-EpsGraphLinkOnBase -Link "$($st.DeltaLink)")) { 'the Graph version changed' } elseif ("$($st.SelectHash)" -ne $hash) { 'the attribute set changed' } elseif ($Full) { 'asked' } elseif (-not $st.LastFullUtc -or ([datetime]::UtcNow - [datetime]::SpecifyKind([datetime]$st.LastFullUtc, 'Utc')).TotalHours -ge $script:EpsTgtReconcileHours) { 'the daily reconcile' } else { $null }
    $due = $false
    if ($NoFull -and $why) {
        if ($why -ne 'the daily reconcile') { return @{ Objects = 0; Changed = 0; Removed = 0; Full = $false; Baseline = $false; Why = $null; NeedsFull = $why; Due = $true } }
        $why = $null; $due = $true
    }
    $baseline = Test-EpsTgtDeltaBaseline -Why $why
    $startUtc = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT SYSUTCDATETIME()'   # the database's clock: SeenAtUtc is written by it
    $uri = if ($why) { "$res/delta?`$select=$dsel" } else { "$($st.DeltaLink)" }
    $watched = Get-EpsTgtWatchedAttributes -Type $Type
    $n = 0; $chg = 0; $rem = 0; $link = $null
    # one page -> eps.TgtObject (+ the watched changes). Dot-sourced (. $store) so the counters move here. $extraPass: the full
    # reconcile's list read of the non-delta attributes - it only completes objects the delta stored, never adds one.
    $extraPass = $false
    # 2.1.99 TGT-EXPECTED-1: this list read $selected the extension attributes (ConvertTo-EpsTgtFlatAttributes -ExtensionsRead)
    $extTest = { param($s) [bool](@($s) | Where-Object { $_ -in 'onPremisesExtensionAttributes', 'extensionAttributes' }) }
    $extRead = $false
    $needAttrs = @(Get-EpsTgtFullListSelect -Type $Type | Where-Object { $_ -ne 'id' })
    $incomplete = [System.Collections.Generic.List[string]]::new()
    # gate round 4 (reviewer A, MEDIUM): the devices an incremental delta returned (new or changed), and the ones the new-object read
    # below already read in full - the rest get their non-delta attributes (physicalIds, mdmAppId, managementType) read by $batch
    $deltaSeen = [System.Collections.Generic.List[string]]::new(); $fullRead = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $store = {
        if ($extraPass) { $items = @($items | Where-Object { $_.id }) }
        if ($items.Count) {
            $ids = @($items | ForEach-Object { "$($_.id)" })
            $old = @{}
            foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $ids -Compress) } -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, AttrJson FROM eps.TgtObject WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')) { $old["$($r.Id)".ToLowerInvariant()] = $(if ("$($r.AttrJson)") { "$($r.AttrJson)" | ConvertFrom-Json -AsHashtable } else { @{} }) }
            $up = [System.Collections.Generic.List[object]]::new(); $cr = [System.Collections.Generic.List[object]]::new()
            foreach ($o in $items) {
                $id = "$($o.id)".ToLowerInvariant()
                if ($extraPass -and -not $old.ContainsKey($id)) { continue }
                if ($o.PSObject.Properties['@removed']) { $rem++; if (-not $baseline) { $cr.Add([ordered]@{ o = $id; a = '@removed'; ov = $null; nv = "$($o.'@removed'.reason)" }) }; $up.Add([ordered]@{ id = $id; n = $null; j = $null; del = $true }); continue }
                $flat = ConvertTo-EpsTgtFlatAttributes -Object $o -Type $Type -ExtensionsRead:($extraPass -and $extRead)
                $prev = $old[$id]
                # 2.1.96: a NEW object the delta gave without every attribute is completed by a read of its own (below)
                if (-not $extraPass -and -not $prev) { foreach ($na in $needAttrs) { $kk = if ($na -in 'onPremisesExtensionAttributes', 'extensionAttributes') { 'extensionAttribute1' } else { $na }; if (-not $flat.Contains($kk)) { $incomplete.Add($id); break } } }
                $merged = [ordered]@{}; if ($prev) { foreach ($k in $prev.Keys) { $merged[$k] = $prev[$k] } }; foreach ($k in $flat.Keys) { $merged[$k] = $flat[$k] }
                if ($prev -and -not $baseline) { foreach ($c in @(Compare-EpsTgtAttributes -Old $prev -New $flat -Watched $watched)) { $chg++; $cr.Add([ordered]@{ o = $id; a = $c.a; ov = $(if ($c.o.Length -gt 400) { $c.o.Substring(0, 400) } else { $c.o }); nv = $(if ($c.n.Length -gt 400) { $c.n.Substring(0, 400) } else { $c.n }) }) } }
                $up.Add([ordered]@{ id = $id; n = "$($merged['displayName'])"; j = ($merged | ConvertTo-Json -Depth 5 -Compress); del = $false })
            }
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($up) -Depth 3 -Compress); t = $Type } -Query @'
UPDATE o SET DisplayName = COALESCE(x.n, o.DisplayName), AttrJson = COALESCE(x.j, o.AttrJson), Deleted = x.del, ChangedAtUtc = SYSUTCDATETIME(), SeenAtUtc = SYSUTCDATETIME()
FROM eps.TgtObject o JOIN OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', n NVARCHAR(400) '$.n', j NVARCHAR(MAX) '$.j', del BIT '$.del') AS x ON o.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id);
INSERT INTO eps.TgtObject (ObjectId, ObjectType, DisplayName, AttrJson, Deleted)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.id), @t, LEFT(x.n, 400), x.j, x.del FROM OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', n NVARCHAR(400) '$.n', j NVARCHAR(MAX) '$.j', del BIT '$.del') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.id) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtObject o WHERE o.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id));
'@ | Out-Null
            if ($cr.Count) {
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($cr) -Depth 3 -Compress); t = $Type; r = $(if ($RunId) { [guid]"$RunId" } else { $null }) } -Query @'
INSERT INTO eps.TgtObjectChange (ObjectId, ObjectType, Attribute, OldValue, NewValue, RunId)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.o), @t, x.a, x.ov, x.nv, @r FROM OPENJSON(@j) WITH (o NVARCHAR(40) '$.o', a NVARCHAR(100) '$.a', ov NVARCHAR(400) '$.ov', nv NVARCHAR(400) '$.nv') AS x WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.o) IS NOT NULL;
'@ | Out-Null
            }
            if (-not $extraPass) { $n += $items.Count }
        }
    }
    while ($uri) {
        $page = try { Invoke-EpsGraph -Path $uri } catch {
            if (-not $why -and ((Get-EpsTgtGraphStatus $_) -eq 410 -or "$_" -match 'syncStateNotFound|SyncStateInvalid|resyncRequired')) {
                if ($NoFull) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $res } -Query "UPDATE eps.TgtDeltaLink SET DeltaLink = NULL, LastResult = N'the link has expired', UpdatedAtUtc = SYSUTCDATETIME() WHERE Resource = @r"); return @{ Objects = $n; Changed = $chg; Removed = $rem; Full = $false; Baseline = $false; Why = $null; NeedsFull = 'the delta link expired'; Due = $true } }
                & $Log 'Warning' "$res delta link expired - a full read"; $why = 'the delta link expired'; $uri = "$res/delta?`$select=$dsel"; continue
            }
            throw }
        $items = @($page.value | Where-Object { $_ })
        if (-not $why -and $Type -eq 'device') { foreach ($o0 in $items) { if ($o0.id -and -not $o0.PSObject.Properties['@removed']) { $deltaSeen.Add("$($o0.id)".ToLowerInvariant()) } } }
        . $store
        $uri = $page.'@odata.nextLink'
        if (-not $uri) { $link = $page.'@odata.deltaLink' }
    }
    if (-not $why -and $incomplete.Count) {
        # 2.1.96: the new objects of an incremental delta that came without every attribute - one read each (at most 500 a
        # run; the rest wait for the daily reconcile and stay Unavailable for a filter that reads them: fail closed)
        $extraPass = $true
        $extRead = & $extTest (Get-EpsTgtFullListSelect -Type $Type)
        $sel1 = (Get-EpsTgtFullListSelect -Type $Type) -join ','
        foreach ($oid in @($incomplete | Select-Object -Unique -First 500)) {
            try { $one = Invoke-EpsGraph -Path "$($script:EpsTgtFullListPath[$Type])/$oid`?`$select=$sel1"; $items = @($one | Where-Object { $_ }); . $store; [void]$fullRead.Add("$oid") }
            catch { & $Log 'Warning' "$res`: the attributes of a new object could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the daily reconcile reads them"; break }
        }
        $extraPass = $false
    }
    if (-not $why -and $Type -eq 'device' -and $extra.Count -and $deltaSeen.Count) {
        $nb = Update-EpsTgtDeltaOnlyAttributes -ConnectionString $ConnectionString -Type $Type -Ids @($deltaSeen | Select-Object -Unique | Where-Object { -not $fullRead.Contains($_) }) -Attributes $extra -Log $Log
        if (@($nb.Objects).Count) { $extraPass = $true; $extRead = $false; $items = @($nb.Objects); . $store; $extraPass = $false }
        if ($nb.Failed) { & $Log 'Warning' "$res`: $($nb.Failed) changed device(s) whose $($extra -join ' / ') could not be read now - left out of the groups that read them until the next read (kept as they are, never added or removed)" }
    }
    if ($why) {
        # the full reconcile: EVERY stored attribute from the list endpoint (2.1.96: the delta may accept a $select and still
        # not return it - Get-EpsTgtFullListSelect). A 400 on the full set falls back to the attributes the delta cannot
        # $select (2.1.95's read); a refused / failed read leaves them as they were - an object that never got them is
        # Unavailable for a filter that reads them: fail closed
        $extraPass = $true
        $lists = @(@{ S = (Get-EpsTgtFullListSelect -Type $Type) }); if ($extra.Count) { $lists += @{ S = (Get-EpsTgtFullListSelect -Type $Type -Minimal) } }
        foreach ($ls in $lists) {
            try {
                $extRead = & $extTest $ls.S
                $u2 = "$($script:EpsTgtFullListPath[$Type])?`$select=$($ls.S -join ',')&`$top=999"
                while ($u2) { $pg = Invoke-EpsGraph -Path $u2; $items = @($pg.value | Where-Object { $_ }); . $store; $u2 = $pg.'@odata.nextLink' }
                break
            } catch {
                $st4 = Get-EpsTgtGraphStatus $_
                & $Log 'Warning' "$res`: $(@($ls.S | Where-Object { $_ -ne 'id' }) -join ', ') not read in the full reconcile ($((("$($_.Exception.Message)") -split "`n")[0]))$(if ($st4 -eq 400 -and $ls -ne $lists[-1]) { ' - reading only what the delta cannot select' } else { ' - kept from the last read' })"
                if ($st4 -ne 400) { break }
            }
        }
        $extraPass = $false
    }
    if ($why) {
        # a full read: what it did not see is gone (soft: Deleted = 1, counted as removals toward the stops)
        $gone = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $Type; s = $startUtc } -Query 'UPDATE eps.TgtObject SET Deleted = 1, ChangedAtUtc = SYSUTCDATETIME() WHERE ObjectType = @t AND Deleted = 0 AND SeenAtUtc < @s')
        $rem += [math]::Max(0, $gone)
    }
    # only now - every page read and stored - does the link move (item 8)
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $res; l = $link; h = $hash; f = [bool]$why; w = "$(if ($why) { "full ($why)" } else { 'delta' }): $n object(s), $chg attribute change(s), $rem removed" } -Query @'
UPDATE eps.TgtDeltaLink SET DeltaLink = @l, SelectHash = @h, LastDeltaUtc = SYSUTCDATETIME(), LastFullUtc = CASE WHEN @f = 1 THEN SYSUTCDATETIME() ELSE LastFullUtc END, LastResult = @w, UpdatedAtUtc = SYSUTCDATETIME() WHERE Resource = @r;
IF @@ROWCOUNT = 0 INSERT INTO eps.TgtDeltaLink (Resource, DeltaLink, SelectHash, LastDeltaUtc, LastFullUtc, LastResult) VALUES (@r, @l, @h, SYSUTCDATETIME(), CASE WHEN @f = 1 THEN SYSUTCDATETIME() END, @w);
'@ | Out-Null
    if ((Get-Command Invoke-EpsTgtMembershipScaled -ErrorAction SilentlyContinue) -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership')) { [void](Add-EpsTgtChangedToQueue -ConnectionString $ConnectionString -Type $Type -Since $startUtc -Full:([bool]$why)) }   # DESIGN 20.9: who changed is judged by the fill
    & $Log 'Info' "$res $(if ($why) { "full read ($why)" } else { 'delta' }): $n object(s), $chg dimension attribute change(s), $rem removed$(if ($baseline) { ' - a baseline read: no change is counted toward the mass-change stop' })"
    @{ Objects = $n; Changed = $chg; Removed = $rem; Full = [bool]$why; Baseline = [bool]$baseline; Why = $why; NeedsFull = $null; Due = $due }
}

$script:EpsTgtBatchSize = 20   # Graph $batch: at most 20 requests
function Update-EpsTgtDeltaOnlyAttributes {
    <# gate round 4 (reviewer A, MEDIUM). The attributes devices/delta does not track (-Attributes: physicalIds, mdmAppId,
       managementType) for the devices an INCREMENTAL delta returned (-Ids: new or changed) - GET beta/devices/{id}?$select=id,...
       in Graph $batch requests of 20 (GETs only: a $batch Invoke-EpsGraph may send again), a throttled request (429 / 503 / 504)
       asked again after its Retry-After (at most 2 more rounds, 30 s at most). The objects read are returned for the delta's own
       writer (it completes the stored object and records a watched change). A device whose read FAILS has those attributes REMOVED from
       its stored row - stale values are never judged: the membership evaluation then leaves that device out of the groups that
       read them (not added, not removed), the rest of each group is still written. -> @{ Objects; Read; Failed } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('user', 'device')][string]$Type, [string[]]$Ids = @(), [string[]]$Attributes = @(), [scriptblock]$Log = { param($l, $m) })
    $ids = @($Ids | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | Select-Object -Unique)
    $att = @($Attributes | Where-Object { "$_" -match '^[A-Za-z]{1,60}$' })
    if (-not $ids.Count -or -not $att.Count) { return @{ Objects = @(); Read = 0; Failed = 0 } }
    $base = "/$($script:EpsTgtFullListPath[$Type])"   # GRAPH-BETA-1: the path carries no version (the ONE base)
    $sel = (@('id') + $att) -join ','
    $read = 0; $failed = [System.Collections.Generic.List[string]]::new(); $objs = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $ids.Count; $i += $script:EpsTgtBatchSize) {
        $slice = @($ids[$i..([Math]::Min($i + $script:EpsTgtBatchSize - 1, $ids.Count - 1))])
        $pending = @(for ($j = 0; $j -lt $slice.Count; $j++) { @{ id = "$j"; method = 'GET'; url = "$base/$($slice[$j])?`$select=$sel" } })
        $round = 0
        while ($pending.Count) {
            $resp = try { Invoke-EpsGraph -Method POST -Path '$batch' -Body @{ requests = @($pending) } } catch { & $Log 'Warning' "$($Type)s: a batch read failed ($((("$($_.Exception.Message)") -split "`n")[0]))"; $null }
            if (-not $resp) { foreach ($q in $pending) { $failed.Add($slice[[int]$q.id]) }; break }
            $again = [System.Collections.Generic.List[object]]::new(); $wait = 1; $got = @{}
            foreach ($a in @($resp.responses)) {
                if ($null -eq $a) { continue }
                $k = "$($a.id)"; $got[$k] = $true
                $q = @($pending | Where-Object { "$($_.id)" -eq $k })[0]; if (-not $q) { continue }
                $st = [int]"0$($a.status)"
                if ($st -eq 200 -and $a.body -and "$($a.body.id)" -ieq "$($slice[[int]$k])") { $objs.Add($a.body); $read++ }
                elseif ($st -in 429, 503, 504 -and $round -lt 2) { $again.Add($q); $ra = 0; if ($a.headers -and [int]::TryParse("$($a.headers.'Retry-After')", [ref]$ra)) { $wait = [Math]::Max($wait, $ra) } }
                else { $failed.Add($slice[[int]$k]) }
            }
            foreach ($q in $pending) { if (-not $got.ContainsKey("$($q.id)")) { $failed.Add($slice[[int]$q.id]) } }   # no answer = not read
            $pending = @($again); $round++
            if ($pending.Count) { Start-Sleep -Seconds ([Math]::Min(30, $wait)) }
        }
    }
    if ($failed.Count) {
        # stale values are never judged: the attributes the read could not refresh are taken off the stored row
        $del = 'AttrJson'; foreach ($x in $att) { $del = "JSON_MODIFY($del, '$.$x', NULL)" }
        try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($failed | Select-Object -Unique) -Compress); t = $Type } -Query "UPDATE eps.TgtObject SET AttrJson = $del, ChangedAtUtc = SYSUTCDATETIME() WHERE ObjectType = @t AND ISJSON(AttrJson) = 1 AND ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))") }
        catch { & $Log 'Warning' "$($Type)s: the attributes that could not be read could not be cleared ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    @{ Objects = @($objs); Read = $read; Failed = @($failed | Select-Object -Unique).Count }
}

function Save-EpsTgtObjectsRead {
    <# 2.1.150: objects read by id (Read-EpsTgtObjectsById: every stored attribute) -> eps.TgtObject (upsert, the stored attributes
       completed and replaced; a NEW object inserted - a user made minutes ago is not in the cache until the hourly delta) and
       eps.TgtObjectChange (each watched attribute that changed, with -RunId: the mass-change check counts it once - the hourly delta
       then finds it unchanged). -> @{ Objects; Changed } #>
    # -Pinned @{ id = @{ attribute = value } }: the tags this process has just WRITTEN win over the read (a read right after a write may still
    # answer the old value for a moment)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type, [object[]]$Objects = @(), $RunId, [hashtable]$Pinned = @{})
    $items = @($Objects | Where-Object { $_ -and $_.id })
    if (-not $items.Count) { return @{ Objects = 0; Changed = 0 } }
    $old = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($items | ForEach-Object { "$($_.id)" }) -Compress) } -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, AttrJson FROM eps.TgtObject WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')) { $old["$($r.Id)".ToLowerInvariant()] = $(if ("$($r.AttrJson)") { "$($r.AttrJson)" | ConvertFrom-Json -AsHashtable } else { @{} }) }
    $watched = Get-EpsTgtWatchedAttributes -Type $Type
    $up = [System.Collections.Generic.List[object]]::new(); $cr = [System.Collections.Generic.List[object]]::new()
    foreach ($o in $items) {
        $id = "$($o.id)".ToLowerInvariant()
        $flat = ConvertTo-EpsTgtFlatAttributes -Object $o -Type $Type -ExtensionsRead
        if ($Pinned.ContainsKey($id)) { foreach ($k in @($Pinned[$id].Keys)) { $flat[$k] = $Pinned[$id][$k] } }
        $prev = $old[$id]
        $merged = [ordered]@{}; if ($prev) { foreach ($k in $prev.Keys) { $merged[$k] = $prev[$k] } }; foreach ($k in $flat.Keys) { $merged[$k] = $flat[$k] }
        if ($prev) { foreach ($c in @(Compare-EpsTgtAttributes -Old $prev -New $flat -Watched $watched)) { $cr.Add([ordered]@{ o = $id; a = $c.a; ov = $(if ($c.o.Length -gt 400) { $c.o.Substring(0, 400) } else { $c.o }); nv = $(if ($c.n.Length -gt 400) { $c.n.Substring(0, 400) } else { $c.n }) }) } }
        $up.Add([ordered]@{ id = $id; n = "$($merged['displayName'])"; j = ($merged | ConvertTo-Json -Depth 5 -Compress); del = $false })
    }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($up) -Depth 3 -Compress); t = $Type } -Query @'
UPDATE o SET DisplayName = COALESCE(x.n, o.DisplayName), AttrJson = COALESCE(x.j, o.AttrJson), Deleted = x.del, ChangedAtUtc = SYSUTCDATETIME(), SeenAtUtc = SYSUTCDATETIME()
FROM eps.TgtObject o JOIN OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', n NVARCHAR(400) '$.n', j NVARCHAR(MAX) '$.j', del BIT '$.del') AS x ON o.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id);
INSERT INTO eps.TgtObject (ObjectId, ObjectType, DisplayName, AttrJson, Deleted)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.id), @t, LEFT(x.n, 400), x.j, x.del FROM OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', n NVARCHAR(400) '$.n', j NVARCHAR(MAX) '$.j', del BIT '$.del') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.id) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtObject o WHERE o.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id));
'@ | Out-Null
    if ($cr.Count) {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($cr) -Depth 3 -Compress); t = $Type; r = $(if ($RunId) { [guid]"$RunId" } else { $null }) } -Query @'
INSERT INTO eps.TgtObjectChange (ObjectId, ObjectType, Attribute, OldValue, NewValue, RunId)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.o), @t, x.a, x.ov, x.nv, @r FROM OPENJSON(@j) WITH (o NVARCHAR(40) '$.o', a NVARCHAR(100) '$.a', ov NVARCHAR(400) '$.ov', nv NVARCHAR(400) '$.nv') AS x WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.o) IS NOT NULL;
'@ | Out-Null
    }
    @{ Objects = $up.Count; Changed = $cr.Count }
}

$script:EpsTgtGroupFullHours = 24          # 2.1.150: the FULL group read (every group, a $count each, the member lists) once a night - the deltas carry the rest
$script:EpsTgtGroupDeltaSalt = 'members.v2' # 2.1.150: the member delta APPLIES its pages to the snapshot - every batch link taken before is a new baseline once

function Get-EpsTgtGroupDeltaCount {
    # one group's transitive member count from Graph ($null = not read: the stored count stays)
    param([Parameter(Mandatory)][string]$GroupId)
    try { [int](Invoke-EpsGraph -Path "groups/$GroupId/transitiveMembers/`$count" -Eventual) } catch { $null }
}

function Invoke-EpsTgtGroupPropertyDelta {
    <# 2.1.150 (owner 2026-12-17: "but goal was a delta chg method"). Part 'groups.props': groups/delta of the properties the snapshot
       holds (no members: those are 'groups.delta') over the whole tenant, one link (eps.TgtDeltaLink 'groups.props'). A new group in
       the name space is added (its transitive count read once), a renamed or changed one parsed again (a rename out of the name space
       drops its row), a deleted one dropped with its members. No link, an expired link (410) or a changed $select = a new BASELINE: its
       pages list every group, and a stored row that is not among them is gone (a baseline with no group at all applies nothing).
       A page that fails throws: nothing applied, the link stays (item 8). Read only towards the tenant.
       -> @{ Seen; Added; Updated; Removed; Baseline; Why; Calls } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Content, [scriptblock]$Log = { param($l, $m) })
    $res = 'groups.props'; $sel = $script:EpsTgtGroupSelect
    $hash = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sel)))).Replace('-', '').Substring(0, 16)
    $st = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $res } -Query 'SELECT DeltaLink, SelectHash FROM eps.TgtDeltaLink WHERE Resource = @r')[0]
    $why = if (-not $st -or -not "$($st.DeltaLink)") { 'first read' } elseif ("$($st.SelectHash)" -ne $hash) { 'the attribute set changed' } else { $null }
    $base = "groups/delta?`$select=$sel"
    $uri = if ($why) { $base } else { "$($st.DeltaLink)" }
    $items = [ordered]@{}; $removed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $link = $null; $calls = 0
    while ($uri) {
        $page = try { $calls++; Invoke-EpsGraph -Path $uri } catch {
            if (-not $why -and ((Get-EpsTgtGraphStatus $_) -eq 410 -or "$_" -match 'syncStateNotFound|SyncStateInvalid|resyncRequired')) {
                & $Log 'Warning' 'groups delta link expired - a new baseline'; $why = 'the delta link expired'; $uri = $base; $items.Clear(); $removed.Clear(); continue
            }
            throw }
        foreach ($g in @($page.value | Where-Object { $_ })) {
            $id = "$($g.id)".ToLowerInvariant(); if (-not $id) { continue }
            if ($g.PSObject.Properties['@removed']) { [void]$removed.Add($id); $items.Remove($id); continue }
            [void]$removed.Remove($id)
            if (-not $items.Contains($id)) { $items[$id] = @{} }
            foreach ($p in $g.PSObject.Properties) { if ($p.Name -notlike '@*' -and $p.Name -notlike '*@delta') { $items[$id][$p.Name] = $p.Value } }
        }
        $uri = $page.'@odata.nextLink'; if (-not $uri) { $link = $page.'@odata.deltaLink' }
    }
    $prefixes = @(Get-EpsTgtGroupReadPrefixes -ConnectionString $ConnectionString -Content $Content -Log $Log)
    $stored = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, Description, GroupType, MembershipRule, ProcessingState, RoleAssignable, MemberCount FROM eps.TgtGroupSnap')) { $stored["$($r.Id)".ToLowerInvariant()] = $r }
    if ($why -and -not $items.Count -and $stored.Count) { throw "the groups delta baseline listed no group at all while $($stored.Count) are stored - nothing applied (the next run reads again)" }
    $nv = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    $up = [System.Collections.Generic.List[object]]::new(); $del = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $added = 0
    foreach ($id in @($items.Keys)) {
        $d = $items[$id]; $old = $stored[$id]
        $name = if ($d.ContainsKey('displayName')) { "$($d.displayName)" } elseif ($old) { "$($old.DisplayName)" } else { $null }
        $desc = if ($d.ContainsKey('description')) { "$($d.description)" } elseif ($old) { "$(& $nv $old.Description)" } else { $null }
        if ($null -eq $name -and $null -eq $desc) { continue }   # a group outside the name space whose other properties changed
        if (-not (Test-EpsTgtInGroupSpace -Name $name -Description $desc -Prefixes $prefixes)) { if ($old) { [void]$del.Add($id) }; continue }
        if (-not $old -and -not ($d.ContainsKey('displayName') -and $d.ContainsKey('groupTypes'))) {
            # a NEW group in the name space the delta gave only in part (renamed into it): read once
            try { $calls++; $one = Invoke-EpsGraph -Path "groups/$id`?`$select=$sel"; foreach ($p in $one.PSObject.Properties) { if (-not $d.ContainsKey($p.Name)) { $d[$p.Name] = $p.Value } } }
            catch { & $Log 'Warning' "groups delta: the new group '$name' could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the nightly read adds it"; continue }
        }
        $gt = if ($d.ContainsKey('groupTypes')) { @($d.groupTypes) } elseif ($old -and "$($old.GroupType)" -eq 'Dynamic') { @('DynamicMembership') } else { @() }
        $g = [pscustomobject]@{ id = $id; displayName = $name; description = $desc; groupTypes = $gt
            membershipRule = $(if ($d.ContainsKey('membershipRule')) { $d.membershipRule } elseif ($old) { & $nv $old.MembershipRule })
            membershipRuleProcessingState = $(if ($d.ContainsKey('membershipRuleProcessingState')) { $d.membershipRuleProcessingState } elseif ($old) { & $nv $old.ProcessingState })
            isAssignableToRole = $(if ($d.ContainsKey('isAssignableToRole')) { [bool]$d.isAssignableToRole } elseif ($old) { $old.RoleAssignable -eq $true } else { $false }) }
        $cnt = if ($old) { & $nv $old.MemberCount } else { $calls++; Get-EpsTgtGroupDeltaCount -GroupId $id }
        $row = ConvertTo-EpsTgtGroupSnapRow -Group $g -Content $Content -MemberCount $cnt
        if (-not $old) { $added++ }
        $up.Add($row)
    }
    if ($why) { foreach ($id in @($stored.Keys)) { if (-not $items.Contains($id)) { [void]$del.Add($id) } } }   # a baseline lists every group: not listed = gone
    foreach ($id in $removed) { if ($stored.ContainsKey($id)) { [void]$del.Add($id) } }
    if ($up.Count -or $del.Count) {
        $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
        Open-EpsSqlConnection $conn
        $tx = $conn.BeginTransaction()
        try {
            for ($i = 0; $i -lt $up.Count; $i += 500) {
                $chunk = @($up[$i..([math]::Min($up.Count, $i + 500) - 1)])
                Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 5 -Compress) } -Query @'
UPDATE g SET DisplayName = LEFT(x.n, 256), Description = NULLIF(x.ds, ''), DefinitionId = x.d, PackageId = x.p, GroupType = x.gt, Lifecycle = NULLIF(x.lc, ''), Role = NULLIF(x.r, ''), Target = NULLIF(x.t, ''),
    PolicyRef = x.pr, Dims = x.dm, MembershipRule = NULLIF(x.mr, ''), ProcessingState = NULLIF(x.ps, ''), RoleAssignable = x.ra, Unmanaged = x.u, ParseReason = LEFT(x.why, 400), EpsTag = x.tag, Prefix = NULLIF(x.px, '')
FROM eps.TgtGroupSnap g JOIN OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', n NVARCHAR(400) '$.n', ds NVARCHAR(1024) '$.ds', d NVARCHAR(200) '$.d', p NVARCHAR(40) '$.p', gt NVARCHAR(10) '$.gt', lc NVARCHAR(20) '$.lc', r NVARCHAR(10) '$.r', t NVARCHAR(10) '$.t',
    pr NVARCHAR(20) '$.pr', dm NVARCHAR(MAX) '$.dm', mr NVARCHAR(MAX) '$.mr', ps NVARCHAR(20) '$.ps', ra BIT '$.ra', u BIT '$.u', why NVARCHAR(1000) '$.why', tag NVARCHAR(200) '$.tag', px NVARCHAR(40) '$.px') AS x ON g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id);
INSERT INTO eps.TgtGroupSnap (ObjectId, DisplayName, Description, DefinitionId, PackageId, GroupType, Lifecycle, Role, Target, PolicyRef, Dims, MembershipRule, ProcessingState, RoleAssignable, MemberCount, Unmanaged, ParseReason, EpsTag, Prefix)
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.id), LEFT(x.n, 256), NULLIF(x.ds, ''), x.d, x.p, x.gt, NULLIF(x.lc, ''), NULLIF(x.r, ''), NULLIF(x.t, ''), x.pr, x.dm, NULLIF(x.mr, ''), NULLIF(x.ps, ''), x.ra, x.mc, x.u, LEFT(x.why, 400), x.tag, NULLIF(x.px, '')
FROM OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', n NVARCHAR(400) '$.n', ds NVARCHAR(1024) '$.ds', d NVARCHAR(200) '$.d', p NVARCHAR(40) '$.p', gt NVARCHAR(10) '$.gt', lc NVARCHAR(20) '$.lc', r NVARCHAR(10) '$.r', t NVARCHAR(10) '$.t',
    pr NVARCHAR(20) '$.pr', dm NVARCHAR(MAX) '$.dm', mr NVARCHAR(MAX) '$.mr', ps NVARCHAR(20) '$.ps', ra BIT '$.ra', mc INT '$.mc', u BIT '$.u', why NVARCHAR(1000) '$.why', tag NVARCHAR(200) '$.tag', px NVARCHAR(40) '$.px') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.id) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtGroupSnap g WHERE g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id));
'@ | Out-Null
            }
            if ($del.Count) {
                Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($del) -Compress) } -Query @'
DELETE m FROM eps.TgtMemberSnap m WHERE m.GroupObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j));
DELETE g FROM eps.TgtGroupSnap g WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j));
'@ | Out-Null
            }
            $tx.Commit()
        } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
    }
    # only now - every page read and applied - does the link move (item 8)
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $res; l = $link; h = $hash; f = [bool]$why; w = "$(if ($why) { "baseline ($why)" } else { 'delta' }): $($items.Count) seen, $added added, $($up.Count - $added) updated, $($del.Count) removed" } -Query @'
UPDATE eps.TgtDeltaLink SET DeltaLink = @l, SelectHash = @h, LastDeltaUtc = SYSUTCDATETIME(), LastFullUtc = CASE WHEN @f = 1 THEN SYSUTCDATETIME() ELSE LastFullUtc END, LastResult = @w, UpdatedAtUtc = SYSUTCDATETIME() WHERE Resource = @r;
IF @@ROWCOUNT = 0 INSERT INTO eps.TgtDeltaLink (Resource, DeltaLink, SelectHash, LastDeltaUtc, LastFullUtc, LastResult) VALUES (@r, @l, @h, SYSUTCDATETIME(), CASE WHEN @f = 1 THEN SYSUTCDATETIME() END, @w);
'@ | Out-Null
    & $Log 'Info' "groups $(if ($why) { "delta baseline ($why)" } else { 'delta' }): $($items.Count) group(s) seen, $added added, $($up.Count - $added) changed, $($del.Count) removed ($calls Graph call(s))"
    @{ Seen = $items.Count; Added = $added; Updated = $up.Count - $added; Removed = $del.Count; Baseline = [bool]$why; Why = $why; Calls = $calls }
}

function Invoke-EpsTgtGroupDelta {
    <# Part 'groups.delta' (item 37; 2.1.150 APPLIED): the member changes of every group in the snapshot through groups/delta
       ($select=members), 50 groups per link ($filter id eq ..., Graph's limit) - one link per batch ('groups:<n>'). 2.1.150 (owner
       2026-12-17: "but goal was a delta chg method"): the pages are written to eps.TgtMemberSnap and the member COUNT of each group that
       changed to eps.TgtGroupSnap at once. A batch's first read (a new link, or the first run after this update) is its BASELINE: every
       member of its groups, so their lists are replaced. Then members@delta adds and removes: a group whose stored list is the whole
       group (its length = its count, no group inside it) gets its count from the list; a group with a group inside it, a list that
       is not whole, and every group that holds a changed group, are counted again with $count (that group only). A list over
       EpsTgtMemberListMax is not kept (as the full read). Read only towards the tenant; nothing here starts a membership write.
       Returns the MANAGED group ids whose members changed (never on a baseline). A batch whose page fails keeps its link and
       applies nothing. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    if ((Get-Command Invoke-EpsTgtMembershipScaled -ErrorAction SilentlyContinue) -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership')) { return (Invoke-EpsTgtGroupDeltaScaled -ConnectionString $ConnectionString -Log $Log) }   # DESIGN 20.9, off in the product
    $all = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, Unmanaged FROM eps.TgtGroupSnap ORDER BY ObjectId')
    $ids = @($all | ForEach-Object { "$($_.Id)" })
    $changed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $managed = [System.Collections.Generic.HashSet[string]]::new([string[]]@($all | Where-Object { -not ($_.Unmanaged -eq $true) } | ForEach-Object { "$($_.Id)" }), [StringComparer]::OrdinalIgnoreCase)
    $tracked = [System.Collections.Generic.HashSet[string]]::new([string[]]@($ids), [StringComparer]::OrdinalIgnoreCase)
    # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.8 step 4): the groups EPS manages or a policy uses keep their whole list at any size; a baseline over the limit is
    # read page by page into SQL after the batches (Read-EpsGroupMembersPaged) instead of being dropped
    $whole = [System.Collections.Generic.HashSet[string]]::new([string[]]@($all | Where-Object { -not ($_.Unmanaged -eq $true) } | ForEach-Object { "$($_.Id)" }), [StringComparer]::OrdinalIgnoreCase)
    $canPage = [bool](Get-Command Read-EpsGroupMembersPaged -ErrorAction SilentlyContinue)
    if ($canPage) { try { foreach ($u in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT CONVERT(NVARCHAR(40), ObjectId) AS UsedId FROM eps.TgtLinkSnap')) { if ($u -and $u.UsedId) { [void]$whole.Add("$($u.UsedId)") } } } catch { } }
    $relist = [System.Collections.Generic.List[string]]::new()
    $failed = 0; $calls = 0; $counted = 0; $applied = 0
    # 2.1.96 review A-M6 (agreed form): FIXED batch membership with stable batch ids - a batch keeps the groups its link was taken
    # for (eps.TgtDeltaLink.Members), a removed group leaves a hole, a new group goes to the OPEN batch (the newest with room) or
    # a new one. Only a batch whose membership changed starts a new link; every other batch keeps its own.
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Resource, DeltaLink, SelectHash, Members FROM eps.TgtDeltaLink WHERE Resource LIKE N'groups:%'")
    $plan = Get-EpsTgtGroupDeltaBatches -Rows $rows -Ids $ids
    $touched = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)   # groups whose members changed (incremental)
    foreach ($bt in $plan) {
        $batch = @($bt.Members); $res = "groups:$($bt.N)"
        if (-not @($batch | Where-Object { $tracked.Contains($_) }).Count) { continue }   # only holes left: nothing to read
        $hash = Get-EpsTgtGroupBatchHash -Members $batch -Salt $script:EpsTgtGroupDeltaSalt
        $first = -not "$($bt.Link)" -or "$($bt.Hash)" -ne $hash -or -not (Test-EpsGraphLinkOnBase -Link "$($bt.Link)")   # GRAPH-BETA-1: a link of another Graph version = read fresh, no change reported
        $uri = if ($first) { "groups/delta?`$select=members&`$filter=$([uri]::EscapeDataString((@($batch | ForEach-Object { "id eq '$_'" }) -join ' or ')))" } else { "$($bt.Link)" }
        $link = $null; $ok = $true
        $acc = @{}   # group id (lower case) -> @{ Add = @{ id = type }; Rem = set; Gone }
        try {
            while ($uri) {
                $calls++; $page = Invoke-EpsGraph -Path $uri
                foreach ($g in @($page.value | Where-Object { $_ })) {
                    $gid = "$($g.id)".ToLowerInvariant(); if (-not $tracked.Contains($gid)) { continue }   # a hole: its changes are not applied
                    if (-not $acc.ContainsKey($gid)) { $acc[$gid] = @{ Add = @{}; Rem = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Gone = $false } }
                    $a = $acc[$gid]
                    if ($g.PSObject.Properties['@removed']) { $a.Gone = $true; continue }
                    foreach ($m in @($g.'members@delta' | Where-Object { $_ })) {
                        $mid = "$($m.id)".ToLowerInvariant(); if (-not $mid) { continue }
                        if ($m.PSObject.Properties['@removed']) { [void]$a.Rem.Add($mid); [void]$a.Add.Remove($mid) }
                        else { $a.Add[$mid] = $(switch -Wildcard ("$($m.'@odata.type')") { '*user' { 'user' } '*device' { 'device' } '*group' { 'group' } '' { 'user' } default { 'other' } }); [void]$a.Rem.Remove($mid) }
                    }
                }
                $uri = $page.'@odata.nextLink'; if (-not $uri) { $link = $page.'@odata.deltaLink' }
            }
        } catch { $ok = $false; $failed++; & $Log 'Warning' "group member delta (batch $($bt.N)): $((("$($_.Exception.Message)") -split "`n")[0]) - nothing applied, its link is kept" }
        if (-not $ok -or -not $link) { continue }
        # what the snapshot holds for these groups NOW: the list length, groups inside, the count
        $stats = @{}
        if ($acc.Count) {
            foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($acc.Keys) -Compress) } -Query @'
SELECT CONVERT(NVARCHAR(40), g.ObjectId) AS Id, g.MemberCount, (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId) AS N,
       (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId AND m.MemberType = N'group') AS Nested
FROM eps.TgtGroupSnap g WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))
'@)) { $stats["$($s.Id)".ToLowerInvariant()] = $s }
        }
        $ops = [System.Collections.Generic.List[object]]::new(); $adds = [System.Collections.Generic.List[object]]::new(); $rems = [System.Collections.Generic.List[object]]::new()
        foreach ($gid in @($acc.Keys)) {
            $a = $acc[$gid]; $s = $stats[$gid]
            if (-not $s) { continue }
            if ($a.Gone) { $ops.Add([ordered]@{ g = $gid; mode = 'gone'; c = $null; l = $false }); continue }
            $nestedNew = @($a.Add.Values | Where-Object { $_ -eq 'group' }).Count -gt 0
            if ($first) {
                # the baseline: every member of the group - its list is replaced (or not kept, over the limit)
                $c = if ($nestedNew) { $calls++; $counted++; Get-EpsTgtGroupDeltaCount -GroupId $gid } else { $a.Add.Count }
                if ($a.Add.Count -le $script:EpsTgtMemberListMax) {
                    $ops.Add([ordered]@{ g = $gid; mode = 'replace'; c = $c; l = $false })
                    foreach ($k in $a.Add.Keys) { $adds.Add([ordered]@{ g = $gid; m = $k; t = $a.Add[$k] }) }
                } elseif ($canPage -and $whole.Contains($gid)) { $ops.Add([ordered]@{ g = $gid; mode = 'count'; c = $c; l = $false }); $relist.Add($gid) }   # 2.1.162: read whole, page by page, below
                else { $ops.Add([ordered]@{ g = $gid; mode = 'drop'; c = $c; l = $false }) }
                continue
            }
            if (-not $a.Add.Count -and -not $a.Rem.Count) { continue }
            [void]$touched.Add($gid)
            if ($managed.Contains($gid)) { [void]$changed.Add($gid) }
            $mc = if ($s.MemberCount -is [DBNull]) { $null } else { $s.MemberCount }
            $isWhole = $null -ne $mc -and [int]$s.N -eq [int]$mc -and [int]$s.Nested -eq 0 -and ([int]$s.N -le $script:EpsTgtMemberListMax -or ($canPage -and $whole.Contains($gid)))
            if ($isWhole -and -not $nestedNew) { $ops.Add([ordered]@{ g = $gid; mode = 'apply'; c = $null; l = $true }) }
            elseif ([int]$s.N -gt 0 -or $isWhole) { $calls++; $counted++; $ops.Add([ordered]@{ g = $gid; mode = 'apply'; c = (Get-EpsTgtGroupDeltaCount -GroupId $gid); l = $false }) }
            else { $calls++; $counted++; $ops.Add([ordered]@{ g = $gid; mode = 'count'; c = (Get-EpsTgtGroupDeltaCount -GroupId $gid); l = $false }) }
            if ([int]$s.N -gt 0 -or $isWhole) {
                foreach ($k in $a.Add.Keys) { $adds.Add([ordered]@{ g = $gid; m = $k; t = $a.Add[$k] }) }
                foreach ($k in $a.Rem) { $rems.Add([ordered]@{ g = $gid; m = $k }) }
            }
        }
        if ($ops.Count) { Save-EpsTgtMemberDelta -ConnectionString $ConnectionString -Ops $ops -Adds $adds -Removes $rems; $applied += $ops.Count }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $res; l = $link; h = $hash; f = [bool]$first; m = (ConvertTo-Json -InputObject @($batch) -Compress) } -Query @'
UPDATE eps.TgtDeltaLink SET DeltaLink = @l, SelectHash = @h, Members = @m, LastDeltaUtc = SYSUTCDATETIME(), LastFullUtc = CASE WHEN @f = 1 THEN SYSUTCDATETIME() ELSE LastFullUtc END, LastResult = 'ok', UpdatedAtUtc = SYSUTCDATETIME() WHERE Resource = @r;
IF @@ROWCOUNT = 0 INSERT INTO eps.TgtDeltaLink (Resource, DeltaLink, SelectHash, Members, LastDeltaUtc, LastFullUtc, LastResult) VALUES (@r, @l, @h, @m, SYSUTCDATETIME(), SYSUTCDATETIME(), 'ok');
'@ | Out-Null
    }
    # a group INSIDE another one changed: the outer group's transitive count is read again (that group only)
    if ($touched.Count) {
        $parents = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($touched) -Compress) } -Query "SELECT DISTINCT CONVERT(NVARCHAR(40), GroupObjectId) AS G FROM eps.TgtMemberSnap WHERE MemberType = N'group' AND MemberId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))" | ForEach-Object { "$($_.G)".ToLowerInvariant() } | Where-Object { -not $touched.Contains($_) })
        if ($parents.Count) {
            $pops = [System.Collections.Generic.List[object]]::new()
            foreach ($p in $parents) { $calls++; $counted++; $c = Get-EpsTgtGroupDeltaCount -GroupId $p; if ($null -ne $c) { $pops.Add([ordered]@{ g = $p; mode = 'count'; c = $c; l = $false }) } }
            if ($pops.Count) { Save-EpsTgtMemberDelta -ConnectionString $ConnectionString -Ops $pops -Adds @() -Removes @() }
        }
    }
    # 2.1.162 GROUP-PAIRS-1: the baselines over the limit of the groups EPS manages or a policy uses - each read whole, page by page into SQL
    foreach ($rg in $relist) { $calls++; $ml = Read-EpsGroupMembersPaged -ConnectionString $ConnectionString -GroupObjectId $rg; if (-not $ml.Ok) { & $Log 'Warning' "members of group $($rg): not read page by page ($($ml.Why)) - read again at the next run" } }
    & $Log 'Info' "group member delta: $($ids.Count) group(s) in $(@($plan).Count) batch(es), $($changed.Count) managed with member changes, $applied written to the snapshot, $counted counted again ($calls Graph call(s))$(if ($failed) { "; $failed batch(es) kept their link" })"
    @{ Groups = $ids.Count; Changed = @($changed); FailedBatches = $failed; Batches = @($plan); Calls = $calls; Counted = $counted; Applied = $applied }
}

function Save-EpsTgtMemberDelta {
    <# 2.1.150: the member delta's changes in ONE transaction. -Ops @(@{ g; mode = replace | drop | apply | count | gone; c = the count
       ($null = from the list when l, else unchanged); l }), -Adds @(@{ g; m; t }), -Removes @(@{ g; m }). The members of a written
       group and the group carry the same SeenAtUtc (the expected-members compare reads them as one read). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Ops, [object[]]$Adds = @(), [object[]]$Removes = @())
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    Open-EpsSqlConnection $conn
    $tx = $conn.BeginTransaction()
    try {
        $t = [datetime](Invoke-EpsSql -Transaction $tx -Scalar -Query 'SELECT SYSUTCDATETIME()')
        $oj = ConvertTo-Json -InputObject @($Ops) -Depth 3 -Compress
        Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ o = $oj; r = (ConvertTo-Json -InputObject @($Removes) -Depth 3 -Compress) } -Query @'
DELETE m FROM eps.TgtMemberSnap m JOIN OPENJSON(@o) WITH (g NVARCHAR(40) '$.g', mode NVARCHAR(10) '$.mode') AS o ON m.GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, o.g) WHERE o.mode IN (N'replace', N'drop', N'gone');
DELETE m FROM eps.TgtMemberSnap m JOIN OPENJSON(@r) WITH (g NVARCHAR(40) '$.g', m NVARCHAR(40) '$.m') AS x ON m.GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.g) AND m.MemberId = TRY_CONVERT(UNIQUEIDENTIFIER, x.m);
'@ | Out-Null
        for ($i = 0; $i -lt @($Adds).Count; $i += 2000) {
            $chunk = @($Adds[$i..([math]::Min(@($Adds).Count, $i + 2000) - 1)])
            Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress); t = $t } -Query @'
INSERT INTO eps.TgtMemberSnap (GroupObjectId, MemberId, DisplayName, MemberType, SeenAtUtc)
SELECT a.gid, a.mid, LEFT(COALESCE(o.DisplayName, gs.DisplayName), 400), a.t, @t
FROM (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, x.g) AS gid, TRY_CONVERT(UNIQUEIDENTIFIER, x.m) AS mid, LEFT(x.t, 10) AS t FROM OPENJSON(@j) WITH (g NVARCHAR(40) '$.g', m NVARCHAR(40) '$.m', t NVARCHAR(10) '$.t') AS x) AS a
LEFT JOIN eps.TgtObject o ON o.ObjectId = a.mid LEFT JOIN eps.TgtGroupSnap gs ON gs.ObjectId = a.mid
WHERE a.gid IS NOT NULL AND a.mid IS NOT NULL AND EXISTS (SELECT 1 FROM eps.TgtGroupSnap g WHERE g.ObjectId = a.gid)
  AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = a.gid AND m.MemberId = a.mid);
'@ | Out-Null
        }
        Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ o = $oj; t = $t } -Query @'
UPDATE m SET SeenAtUtc = @t FROM eps.TgtMemberSnap m JOIN OPENJSON(@o) WITH (g NVARCHAR(40) '$.g', mode NVARCHAR(10) '$.mode') AS o ON m.GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, o.g) WHERE o.mode IN (N'replace', N'apply');
UPDATE g SET MemberCount = COALESCE(o.c, CASE WHEN o.l = 1 THEN (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId) ELSE g.MemberCount END), SeenAtUtc = @t
FROM eps.TgtGroupSnap g JOIN OPENJSON(@o) WITH (g NVARCHAR(40) '$.g', mode NVARCHAR(10) '$.mode', c INT '$.c', l BIT '$.l') AS o ON g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, o.g) WHERE o.mode <> N'gone';
DELETE g FROM eps.TgtGroupSnap g JOIN OPENJSON(@o) WITH (g NVARCHAR(40) '$.g', mode NVARCHAR(10) '$.mode') AS o ON g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, o.g) WHERE o.mode = N'gone';
'@ | Out-Null
        $tx.Commit()
    } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
}

function Get-EpsTgtGroupBatchHash {
    # PURE. The batch's filter as taken (its group ids in their stored order); -Salt (2.1.150): what the link's pages are used for
    param([string[]]$Members = @(), [string]$Salt = '')
    $txt = (@($Members) -join ','); if ($Salt) { $txt = "$Salt|$txt" }
    ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($txt)))).Replace('-', '').Substring(0, 16)
}

function Get-EpsTgtGroupDeltaBatches {
    <#
      PURE (2.1.96 review A-M6). The batches of the group-member delta: -Rows = the stored eps.TgtDeltaLink rows 'groups:<n>'
      (Members = the JSON list of the batch's group ids; none = a row from before 2.1.96), -Ids = the managed groups now.
      A stored batch keeps its members as they are (a removed group stays as a hole, its link survives); the groups in no batch
      go to the OPEN batch (the newest stored one with room - its link starts again) and then to new batches of 50.
      A row from before 2.1.96 (no Members): the batches are built again in the old way (sorted ids, 50 each, the same numbers),
      so a batch whose groups did not change keeps its old link (same hash). Returns @{ N; Members; Link; Hash; Changed } each.
    #>
    param([object[]]$Rows = @(), [string[]]$Ids = @(), [int]$Size = 50)
    $ids = @($Ids | Where-Object { $_ } | ForEach-Object { "$_" } | Select-Object -Unique)
    $stored = [System.Collections.Generic.List[object]]::new(); $legacy = @{}
    foreach ($r in @($Rows | Where-Object { $_ })) {
        if ("$($r.Resource)" -notmatch '^groups:(\d{1,6})$') { continue }
        $n = [int]$Matches[1]
        $mem = if ($r.Members -is [string] -and "$($r.Members)".Trim()) { @(try { "$($r.Members)" | ConvertFrom-Json } catch { @() }) | ForEach-Object { "$_" } } else { $null }
        if ($null -eq $mem) { $legacy[$n] = $r; continue }
        $stored.Add(@{ N = $n; Members = [System.Collections.Generic.List[string]]::new([string[]]@($mem)); Link = "$($r.DeltaLink)"; Hash = "$($r.SelectHash)"; Changed = $false })
    }
    $out = [System.Collections.Generic.List[object]]::new()
    if (-not $stored.Count) {
        # the first run with fixed batches (or ever): the old layout - the same numbers and hashes, so unchanged links are kept
        for ($b = 0; $b * $Size -lt $ids.Count; $b++) {
            $m = @($ids[($b * $Size)..([math]::Min($ids.Count, ($b + 1) * $Size) - 1)])
            $old = $legacy[$b]
            $out.Add(@{ N = $b; Members = $m; Link = $(if ($old) { "$($old.DeltaLink)" } else { '' }); Hash = $(if ($old) { "$($old.SelectHash)" } else { '' }); Changed = $true })
        }
        return , $out.ToArray()
    }
    $inBatch = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in $stored) { foreach ($x in $s.Members) { [void]$inBatch.Add($x) } }
    $new = @($ids | Where-Object { -not $inBatch.Contains($_) })
    $sorted = @($stored | Sort-Object { $_.N })
    $open = @($sorted | Where-Object { $_.Members.Count -lt $Size })[-1]
    if ($open -and $open.N -ne $sorted[-1].N) { $open = $null }   # only the NEWEST batch is open: older batches never grow again
    $next = 1 + [int](@($sorted | ForEach-Object { $_.N }) + @($legacy.Keys) | Measure-Object -Maximum).Maximum
    foreach ($g in $new) {
        if (-not $open -or $open.Members.Count -ge $Size) { $open = @{ N = $next++; Members = [System.Collections.Generic.List[string]]::new(); Link = ''; Hash = ''; Changed = $true }; $sorted += $open }
        $open.Members.Add($g); $open.Changed = $true
    }
    foreach ($s in $sorted) { $out.Add(@{ N = $s.N; Members = @($s.Members); Link = $s.Link; Hash = $s.Hash; Changed = $s.Changed }) }
    , $out.ToArray()
}

function Clear-EpsTgtBaselineStops {
    <# 2.1.96 (item 2), ONE TIME per install (marker eps.TgtSyncState 'cleanup.baseline'): 2.1.95 counted its FIRST read (and a
       read after the attribute set changed) as attribute changes, so the mass-change check fired on a baseline. Evidence, by
       the record only: the run's own log line "<users|devices> full read (first read | the attribute set changed)". For each
       such run: its eps.TgtObjectChange rows of that type are removed (they would keep counting in the rolling 24 h), and an
       OPEN tenant mass-change stop raised by that run for that type (DetailJson.objectType) is MARKED (DetailJson.baselineNote:
       "raised by a 2.1.95 first read (baseline) - safe to release") - it STAYS OPEN: a mass-change stop resumes writes only when
       a SuperAdmin releases it (signed request, reason, impact preview - never automatically; 2.1.96 review B1). Each step is
       journaled in eps.ConfigChange. -> @{ Done; Runs; Rows; Stops (= stops marked) } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $done = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.TgtSyncState WHERE Part = 'cleanup.baseline' AND Result = 'ok'"
    if ([int]$done -gt 0) { return @{ Done = $false; Runs = 0; Rows = 0; Stops = 0 } }
    $runs = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT DISTINCT CONVERT(NVARCHAR(40), l.RunId) AS RunId, CASE WHEN l.Message LIKE N'users full read%' THEN N'user' ELSE N'device' END AS ObjectType
FROM eps.RunLog l
WHERE (l.Message LIKE N'users full read (first read)%' OR l.Message LIKE N'users full read (the attribute set changed)%'
    OR l.Message LIKE N'devices full read (first read)%' OR l.Message LIKE N'devices full read (the attribute set changed)%')
  AND l.Message NOT LIKE N'%a baseline read%'
  AND EXISTS (SELECT 1 FROM eps.TgtObjectChange c WHERE c.RunId = l.RunId)
'@)
    $rows = 0; $stops = 0
    foreach ($r in $runs) {
        $p = @{ r = [guid]"$($r.RunId)"; t = "$($r.ObjectType)" }
        $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @n INT;
DELETE FROM eps.TgtObjectChange WHERE RunId = @r AND ObjectType = @t; SET @n = @@ROWCOUNT;
IF @n > 0 INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId)
VALUES (N'engine', N'TgtObjectChange', CONVERT(NVARCHAR(40), @r), N'Delete', CONCAT(N'{"removed":', @n, N',"objectType":"', @t, N'"}'), N'{"reason":"a first-read baseline counted as changes by 2.1.95 (removed by 2.1.96)"}', N'updater', CONVERT(NVARCHAR(64), NEWID()));
COMMIT;
SELECT @n;
'@)
        $rows += $n
        foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT StopId, Reason FROM eps.TgtStop WHERE Scope = N'Tenant' AND Kind = N'masswipe' AND ReleasedAtUtc IS NULL AND RunId = @r AND JSON_VALUE(DetailJson, '$.objectType') = @t")) {
            # the stop stays OPEN: only a note is added - the SuperAdmin sees it on the stop and releases it the normal way
            $note = "raised by a 2.1.95 first read (baseline) - safe to release: the stop's only evidence was the $($r.ObjectType) baseline of run $($r.RunId), and those change rows were removed by 2.1.96"
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$s.StopId; w = $note; b = (@{ reason = "$($s.Reason)"; status = 'Open' } | ConvertTo-Json -Compress); a = (@{ status = 'Open'; baselineNote = $note } | ConvertTo-Json -Compress) } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtStop SET DetailJson = JSON_MODIFY(CASE WHEN ISJSON(DetailJson) = 1 THEN DetailJson ELSE N'{}' END, '$.baselineNote', @w) WHERE StopId = @i AND ReleasedAtUtc IS NULL;
INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId) VALUES (N'engine', N'TgtStop', CONVERT(NVARCHAR(40), @i), N'Update', @b, @a, N'updater', CONVERT(NVARCHAR(64), NEWID()));
COMMIT;
'@)
            $stops++
            & $Log 'Warning' "mass change: stop $($s.StopId) stays open for a SuperAdmin - $note"
        }
    }
    Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'cleanup.baseline' -Result ok -Reason "$(@($runs).Count) baseline run(s), $rows change row(s) removed, $stops stop(s) marked safe to release (left open for a SuperAdmin)" -Items $rows
    if ($rows -or $stops) { & $Log 'Info' "baseline cleanup (once): $rows attribute change row(s) of $(@($runs).Count) first read(s) removed, $stops mass-change stop(s) marked 'safe to release' (a SuperAdmin releases them)" }
    @{ Done = $true; Runs = @($runs).Count; Rows = $rows; Stops = $stops }
}

# ================================================================================================ expected =====
function Update-EpsTgtExpectedCounts {   # -Only: these group ids
    <# Part 'expected' (item 12 / 39 parity): eps.TgtGroupSnap.ExpectedCount of every managed group = how many synced users /
       devices its definition's EPS filter puts in scope (at the group's pilot stage), one UPDATE per 500 groups. FAIL
       CLOSED: no definition, no filter, a stage that cannot be told, no synced object of the target type or ANY Unavailable
       answer = NULL (never 0). -> @{ Groups; Counted; Unknown }
       2.1.146 (owner 2026-12-17: "then i can see with green lights when the new goup have the expected members"): also MissingCount (expected,
       not a member) and ExtraCount (a member, not expected), compared person by person against the member list of the same read. NULL = not
       known: no expected list, a list not read or too large, another length than the count, or a group inside the group. The groups of one
       filter are done together, so only one expected list is held at a time. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Content, [string[]]$Only = @(), [scriptblock]$Log = { param($l, $m) })
    if ((Get-Command Invoke-EpsTgtMembershipScaled -ErrorAction SilentlyContinue) -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership')) { return (Update-EpsTgtExpectedScaled -ConnectionString $ConnectionString -Content $Content -Only $Only -Log $Log) }   # DESIGN 20.9, off in the product
    $groups = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, DefinitionId, GroupType, MembershipRule, MemberCount FROM eps.TgtGroupSnap WHERE Unmanaged = 0')
    $ownR = Get-EpsTgtOwnRules -ConnectionString $ConnectionString   # 2.1.146: a rule a person set here decides who is expected
    $dynRule = @{}; foreach ($g in $groups) { if ("$($g.GroupType)" -eq 'Dynamic' -and $g.DefinitionId) { $dynRule["$($g.DefinitionId)"] = "$($g.MembershipRule)" } }
    if ($Only.Count) { $groups = @($groups | Where-Object { $Only -contains "$($_.Id)" }) }
    $objs = @{}; $fc = @{}; $memo = @{}; $rows = [System.Collections.Generic.List[object]]::new(); $why = @{}; $na = 0
    $todo = foreach ($g in $groups) {
        $def = if ($g.DefinitionId) { $Content.Definitions["$($g.DefinitionId)"] }
        # 2.1.96: a widened Pilot group whose live rule is legacy drift is evaluated by that rule as written
        $basis = if ($def) { Get-EpsTgtGroupScopeBasis -Definition $def -Content $Content -Rule "$($g.MembershipRule)" -TwinRule "$($dynRule["$($g.DefinitionId)"])" }
        if ($basis) { $basis = Use-EpsTgtOwnRule -Basis $basis -Own $ownR -Name "$($g.DisplayName)" -GroupType "$($g.GroupType)" -LiveRule "$($g.MembershipRule)" -Lifecycle "$($def.lifecycle)" }
        [pscustomobject]@{ G = $g; Def = $def; Basis = $basis; K = $(if (-not $def) { '' } elseif ($basis.Rule) { "$($def.id)|rule|$($basis.Rule)" } else { "$($def.id)|$($basis.Stage)" }) }
    }
    $scopeK = $null; $scopeIds = $null
    foreach ($td in @($todo | Sort-Object K)) {
        $g = $td.G; $def = $td.Def; $basis = $td.Basis; $k = $td.K; $e = $null; $mi = $null; $xt = $null
        if ($def) {
            $stage = $basis.Stage
            if (-not $memo.ContainsKey($k)) {
                foreach ($t in $(switch ("$($def.target)") { 'Device' { @('device') } 'Both' { @('user', 'device') } default { @('user') } })) { if (-not $objs.ContainsKey($t)) { $objs[$t] = @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t) } }
                $s = Get-EpsTgtInScope -Definition $def -Stage $stage -Objects $objs -Content $Content -FilterCache $fc -Rule "$($basis.Rule)"
                $memo[$k] = if ($s.Ok) { $s.Ids.Count } else { @{ Why = "$($s.Reason)" } }
                $scopeK = $k; $scopeIds = $null; if ($s.Ok) { $scopeIds = $s.Ids }   # assigned directly: "= if (...) { set }" unrolls the set (one id = a string, none = $null)
            }
            $e = $memo[$k]
            if ($e -is [int] -and $scopeK -ceq $k -and $null -ne $scopeIds -and $g.MemberCount -is [int]) {
                # the list must come from the same read as the count: an older one (its read failed this time) gives no numbers. No member = nothing to read
                $ml = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$($g.Id)" } -Query "DECLARE @t DATETIME2 = (SELECT SeenAtUtc FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)); SELECT COUNT(*) AS N, SUM(CASE WHEN MemberType = N'group' THEN 1 ELSE 0 END) AS Nested, STRING_AGG(LOWER(CONVERT(NVARCHAR(MAX), MemberId)), N',') AS Ids, SUM(CASE WHEN SeenAtUtc < @t THEN 1 ELSE 0 END) AS Older FROM eps.TgtMemberSnap WHERE GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)")[0]
                if ([int]$g.MemberCount -eq 0) { $ml = @{ N = 0; Nested = 0; Ids = ''; Older = 0 } }
                if ($ml -and [int]$ml.N -eq [int]$g.MemberCount -and -not [int]$ml.Nested -and -not [int]$ml.Older) {
                    $both = 0; foreach ($x1 in @("$($ml.Ids)" -split ',' | Where-Object { $_ })) { if ($scopeIds.Contains($x1.ToLowerInvariant())) { $both++ } }
                    $mi = $scopeIds.Count - $both; $xt = [int]$ml.N - $both
                }
            }
            if ($e -is [hashtable]) {
                # a hand-picked group with no filter expects nobody by attributes: not applicable, not "unknown"
                if ($e.Why -like 'the definition has no filter*') { $na++ } else { $why[$e.Why] = 1 + [int]$why[$e.Why] }
                $e = $null
            }
        } else { $why['no definition'] = 1 + [int]$why['no definition'] }
        $rows.Add([ordered]@{ id = "$($g.Id)"; e = $e; m = $mi; x = $xt })
    }
    $hasGap = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CASE WHEN COL_LENGTH('eps.TgtGroupSnap', 'ExtraCount') IS NULL THEN 0 ELSE 1 END") -eq 1 } catch { $false }
    for ($i = 0; $i -lt $rows.Count; $i += 500) {
        $chunk = @($rows[$i..([math]::Min($rows.Count, $i + 500) - 1)])
        if (-not $hasGap) {   # the database of the version before (during an update): the counts as before
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query 'UPDATE g SET ExpectedCount = x.e FROM eps.TgtGroupSnap g JOIN OPENJSON(@j) WITH (id NVARCHAR(40) ''$.id'', e INT ''$.e'') AS x ON g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id)' | Out-Null
            continue
        }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query @'
UPDATE g SET ExpectedCount = x.e, MissingCount = x.m, ExtraCount = x.x FROM eps.TgtGroupSnap g JOIN OPENJSON(@j) WITH (id NVARCHAR(40) '$.id', e INT '$.e', m INT '$.m', x INT '$.x') AS x ON g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, x.id);
'@ | Out-Null
    }
    $known = @($rows | Where-Object { $null -ne $_.e }).Count
    # 2.1.96: the reasons by count (largest first, every one); hand-picked groups without a filter are named apart
    $withFilter = $rows.Count - $na
    & $Log 'Info' "expected members: $known of $withFilter managed group(s) with an EPS filter counted$(if ($withFilter) { " ($([math]::Round(100.0 * $known / $withFilter, 1)) %)" })$(if ($na) { "; $na hand-picked group(s) have no filter (nobody is expected by attributes)" })$(if ($why.Count) { "; not counted (fail closed): $(@($why.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join '; ')" })"
    @{ Groups = $rows.Count; Counted = $known; Unknown = $rows.Count - $known - $na; NoFilter = $na; Reasons = $why }
}

# ============================================================ 2.1.116 item 18: Intune <-> Entra devices =====
# TARGETING-ADJUSTMENTS v5 item 18: "Devices: map Intune <-> Entra by azureADDeviceId; duplicates (re-enrolment) flagged; shared
# devices without a primary user ...". Intune's managed device carries azureADDeviceId = the Entra device's deviceId (NOT its object
# id). Read only: part 'devicemap' -> eps.TgtDeviceMap (the why-in-scope trace shows it). The tier re-tag of shared devices is item
# 36 (release D, later by design) - nothing here tags or writes a device.
$script:EpsTgtNoDeviceId = '00000000-0000-0000-0000-000000000000'
function Get-EpsTgtDeviceMap {
    <# PURE. -ManagedDevices: Intune managed devices (id, azureADDeviceId, deviceName, userId, userPrincipalName, lastSyncDateTime);
       -EntraDevices: @(@{ Id = the Entra object id; DeviceId }). -> @{ Rows = @(one per Intune record: id, aid, eo, n, u, upn, sh, dup,
       latest, st, ls); Summary = @{ Records; Mapped; NoEntra; NoId; DuplicateDevices; EntraDuplicates; Shared } }. Status: mapped |
       noentra (no Entra device has the id) | noid (Intune gave no id) | entraduplicate (several Entra devices share the id - the
       first is named). Duplicate = one of several Intune records of one device (re-enrolment); Latest = its newest (last sync, then
       id). Shared = no primary user. #>
    param([object[]]$ManagedDevices = @(), [object[]]$EntraDevices = @())
    $byDev = @{}
    foreach ($e in @($EntraDevices | Where-Object { $_ })) { $k = "$($e.DeviceId)".Trim().ToLowerInvariant(); if (-not $k) { continue }; if (-not $byDev.ContainsKey($k)) { $byDev[$k] = [System.Collections.Generic.List[string]]::new() }; $byDev[$k].Add("$($e.Id)".ToLowerInvariant()) }
    $aidOf = { param($m) $a = "$($m.azureADDeviceId)".Trim().ToLowerInvariant(); if (-not $a -or $a -eq $script:EpsTgtNoDeviceId) { '' } else { $a } }
    $syncOf = { param($m) $t = [datetime]::MinValue; if ("$($m.lastSyncDateTime)") { try { $t = ([datetime]$m.lastSyncDateTime).ToUniversalTime() } catch { } }; $t }
    $md = @($ManagedDevices | Where-Object { $_ -and "$($_.id)" })
    $groups = @{}
    foreach ($m in $md) { $a = & $aidOf $m; if ($a) { if (-not $groups.ContainsKey($a)) { $groups[$a] = [System.Collections.Generic.List[object]]::new() }; $groups[$a].Add($m) } }
    $latest = @{}
    foreach ($a in $groups.Keys) { $latest[$a] = "$(@($groups[$a] | Sort-Object @{ Expression = { & $syncOf $_ }; Descending = $true }, @{ Expression = { "$($_.id)" } })[0].id)" }
    $s = [ordered]@{ Records = $md.Count; Mapped = 0; NoEntra = 0; NoId = 0; DuplicateDevices = @($groups.Keys | Where-Object { $groups[$_].Count -gt 1 }).Count; EntraDuplicates = 0; Shared = 0 }
    $rows = foreach ($m in $md) {
        $a = & $aidOf $m
        $usr = "$($m.userId)".Trim(); if ($usr -eq $script:EpsTgtNoDeviceId) { $usr = '' }
        $shared = -not $usr -and -not "$($m.userPrincipalName)".Trim()
        $eo = $null; $st = 'noid'
        if ($a) { $hits = $byDev[$a]; if (-not $hits) { $st = 'noentra' } elseif ($hits.Count -gt 1) { $st = 'entraduplicate'; $eo = $hits[0] } else { $st = 'mapped'; $eo = $hits[0] } }
        $isLatest = (-not $a) -or $latest[$a] -eq "$($m.id)"
        switch ($st) { 'mapped' { if ($isLatest) { $s.Mapped++ } } 'noentra' { if ($isLatest) { $s.NoEntra++ } } 'noid' { $s.NoId++ } 'entraduplicate' { if ($isLatest) { $s.EntraDuplicates++ } } }
        if ($shared -and $isLatest) { $s.Shared++ }
        $ls = & $syncOf $m
        [ordered]@{ id = "$($m.id)"; aid = $(if ($a) { $a } else { $null }); eo = $eo; n = "$($m.deviceName)"; u = $(if ($usr) { $usr } else { $null }); upn = $(if ("$($m.userPrincipalName)") { "$($m.userPrincipalName)" } else { $null })
            sh = [bool]$shared; dup = [bool]($a -and $groups[$a].Count -gt 1); latest = [bool]$isLatest; st = $st; ls = $(if ($ls -gt [datetime]::MinValue) { $ls.ToString('o') } else { $null }) }
    }
    @{ Rows = @($rows); Summary = $s }
}

function Invoke-EpsTgtDeviceMapSnapshot {
    <# ENGINE, part 'devicemap' (item 18): the Intune managed devices (DeviceManagementManagedDevices.Read.All, already the engine's) mapped
       to the synced Entra devices (eps.TgtObject) -> eps.TgtDeviceMap in one transaction. A refused read = "not readable: <right>", a
       run with no Entra device synced yet = skipped (never a map that says "no Entra device" for every one); it never fails the run. #>
    param([Parameter(Mandatory)][string]$ConnectionString, $RunId, [scriptblock]$Log = { param($l, $m) })
    try {
        $ents = @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type device | ForEach-Object { @{ Id = "$($_.Id)"; DeviceId = $(if ($_.Attr) { "$($_.Attr['deviceId'])" } else { '' }) } })
        if (-not $ents.Count) { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'devicemap' -Result skipped -Reason 'no Entra device has been synced yet - the Intune devices are mapped after the device read' -RunId $RunId; return @{ Ok = $false; Skipped = $true } }
        $md = @(Invoke-EpsGraph -Path 'deviceManagement/managedDevices?$select=id,azureADDeviceId,deviceName,userId,userPrincipalName,lastSyncDateTime&$top=999' -All)
        $map = Get-EpsTgtDeviceMap -ManagedDevices $md -EntraDevices $ents
        $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
        Open-EpsSqlConnection $conn
        $tx = $conn.BeginTransaction()
        try {
            Invoke-EpsSql -Transaction $tx -NonQuery -Query 'DELETE FROM eps.TgtDeviceMap' | Out-Null
            $rows = @($map.Rows)
            for ($i = 0; $i -lt $rows.Count; $i += 1000) {
                $chunk = @($rows[$i..([math]::Min($rows.Count, $i + 1000) - 1)])
                Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Depth 3 -Compress) } -Query @'
INSERT INTO eps.TgtDeviceMap (IntuneDeviceId, AzureAdDeviceId, EntraObjectId, DeviceName, PrimaryUserId, PrimaryUserUpn, Shared, Duplicate, Latest, Status, LastSyncUtc)
SELECT LEFT(x.id, 64), LEFT(x.aid, 64), TRY_CONVERT(UNIQUEIDENTIFIER, x.eo), LEFT(x.n, 400), LEFT(x.u, 64), LEFT(x.upn, 400), x.sh, x.dup, x.latest, x.st, TRY_CONVERT(DATETIME2, x.ls)
FROM OPENJSON(@j) WITH (id NVARCHAR(100) '$.id', aid NVARCHAR(100) '$.aid', eo NVARCHAR(40) '$.eo', n NVARCHAR(400) '$.n', u NVARCHAR(100) '$.u', upn NVARCHAR(400) '$.upn', sh BIT '$.sh', dup BIT '$.dup', latest BIT '$.latest', st NVARCHAR(20) '$.st', ls NVARCHAR(40) '$.ls') AS x
WHERE NOT EXISTS (SELECT 1 FROM eps.TgtDeviceMap d WHERE d.IntuneDeviceId = LEFT(x.id, 64));
'@ | Out-Null
            }
            $tx.Commit()
        } catch { try { $tx.Rollback() } catch { }; throw } finally { $conn.Dispose() }
        $s = $map.Summary
        $why = "$($s.Records) Intune device record(s): $($s.Mapped) mapped to their Entra device, $($s.NoEntra) with no Entra device, $($s.NoId) without an Entra device id, $($s.DuplicateDevices) device(s) enrolled more than once, $($s.EntraDuplicates) id(s) on more than one Entra device, $($s.Shared) without a primary user (shared)"
        Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'devicemap' -Result ok -Reason $why -Items ([int]$s.Records) -RunId $RunId
        & $Log $(if ($s.DuplicateDevices -or $s.EntraDuplicates -or $s.NoEntra) { 'Warning' } else { 'Info' }) "devices: $why"
        @{ Ok = $true; Summary = $s }
    } catch {
        $st = Get-EpsTgtGraphStatus $_; $w = (("$($_.Exception.Message)") -split "`n")[0]
        if ($st -in 401, 403) { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'devicemap' -Result refused -Reason 'not readable: DeviceManagementManagedDevices.Read.All' -RunId $RunId; & $Log 'Warning' 'devices: the Intune devices are not readable (DeviceManagementManagedDevices.Read.All) - not mapped this run' }
        else { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'devicemap' -Result failed -Reason $w -RunId $RunId; & $Log 'Warning' "devices: the Intune device map was not made - $w" }
        @{ Ok = $false }
    }
}

# ======================================================= 2.1.116 item 3 (A): Entra's own spot-check =====
# TARGETING-ADJUSTMENTS v5 item 3: "a spot-check of sample members against Entra's evaluateDynamicMembership, so an EPS/Entra
# difference in reading a rule is found instead of showing as permanent yellow. It is a throttled SAMPLE (the beta API checks one
# member per call); if the API is unavailable the check is skipped with the reason shown - it never fails the run (B)."
# Part 'spotcheck' (every 4 h with the snapshot parts): the Dynamic groups whose expected and actual counts differ (largest gap
# first), a rule both EPS and Entra read (RoundTrip), members read; a few objects where EPS and the group disagree are asked of Entra.
# Entra agrees with EPS = the group is still catching up; Entra agrees with the group = EPS reads the rule differently.
$script:EpsTgtSpotCheckLimits = @{ Groups = 10; PerGroup = 3; Calls = 30; SampleObjects = 200 }
# 2.1.118 (review D Low): the check never loads every user / device - per group and type it evaluates a bounded SAMPLE of at most
# SampleObjects objects (half from the group's members, half from the objects that are not members, each picked at random), so
# the members EPS would not put in scope and the objects EPS would add are both in reach; only the sampled ones are compared
function Get-EpsTgtSpotObjects {
    <# ENGINE (SELECT only). The bounded sample of one group and type: at most -Max objects, half members of -GroupId, the
       rest not members, each at random -> the same shape as Get-EpsTgtScopeObjects ([@{ Id; Name; Type; Attr }]) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type, [int]$Max = 200)
    $half = [math]::Max(1, [int][math]::Floor([math]::Max(2, $Max) / 2))
    $ids = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]$GroupId; t = $Type; n = $half } -Query @'
SELECT Id FROM (SELECT TOP (@n) CONVERT(NVARCHAR(40), m.MemberId) AS Id FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @g AND m.MemberType = @t ORDER BY NEWID()) a
UNION ALL
SELECT Id FROM (SELECT TOP (@n) CONVERT(NVARCHAR(40), o.ObjectId) AS Id FROM eps.TgtObject o WHERE o.ObjectType = @t AND o.Deleted = 0
  AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @g AND m.MemberId = o.ObjectId) ORDER BY NEWID()) b
'@ | ForEach-Object { "$($_.Id)" } | Where-Object { $_ })
    if (-not $ids.Count) { return @() }
    @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $Type -Ids $ids)
}
function Select-EpsTgtSpotSample {
    # PURE. The sample of one group: the objects EPS puts in scope that are not members, and the members EPS does not put in scope,
    # taken in turn, at most -Max -> @(@{ Id; EpsSays; InGroup })
    param([string[]]$InScope = @(), [string[]]$Members = @(), [int]$Max = 3)
    $m = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Members | ForEach-Object { "$_".ToLowerInvariant() }), [StringComparer]::OrdinalIgnoreCase)
    $e = [System.Collections.Generic.HashSet[string]]::new([string[]]@($InScope | ForEach-Object { "$_".ToLowerInvariant() }), [StringComparer]::OrdinalIgnoreCase)
    $a = @($e | Where-Object { -not $m.Contains($_) } | Sort-Object); $b = @($m | Where-Object { -not $e.Contains($_) } | Sort-Object)
    $out = [System.Collections.Generic.List[object]]::new(); $i = 0
    while ($out.Count -lt $Max -and ($i -lt $a.Count -or $i -lt $b.Count)) {
        if ($i -lt $a.Count -and $out.Count -lt $Max) { $out.Add(@{ Id = $a[$i]; EpsSays = $true; InGroup = $false }) }
        if ($i -lt $b.Count -and $out.Count -lt $Max) { $out.Add(@{ Id = $b[$i]; EpsSays = $false; InGroup = $true }) }
        $i++
    }
    $out.ToArray()
}

function Invoke-EpsTgtSpotCheck {
    <# ENGINE, part 'spotcheck'. -> @{ Groups; Checked; Agree; Differ; Skipped (the reason, or '') }. Never throws: an unavailable API
       (400 / 403 / 404 / 501), throttling (429) or any other error stops the checks of this run with the reason; what was checked is kept. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Content, $RunId, [hashtable]$Limits = $script:EpsTgtSpotCheckLimits, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Groups = 0; Checked = 0; Agree = 0; Differ = 0; Skipped = '' }
    try {
        $groups = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = [int]$Limits.Groups } -Query @'
SELECT TOP (@n) CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, DefinitionId, MembershipRule, MemberCount, ExpectedCount FROM eps.TgtGroupSnap
WHERE Unmanaged = 0 AND GroupType = N'Dynamic' AND DefinitionId IS NOT NULL AND MembershipRule IS NOT NULL AND ExpectedCount IS NOT NULL AND MemberCount IS NOT NULL
  AND ExpectedCount <> MemberCount AND (ProcessingState IS NULL OR ProcessingState = N'On')
ORDER BY ABS(ExpectedCount - MemberCount) DESC, DisplayName
'@)
        $fc = @{}; $calls = 0
        $perObj = if ($Limits.ContainsKey('SampleObjects') -and [int]$Limits.SampleObjects -gt 0) { [int]$Limits.SampleObjects } else { 200 }
        foreach ($g in $groups) {
            if ($out.Skipped) { break }
            $def = $Content.Definitions["$($g.DefinitionId)"]; if (-not $def) { continue }
            $f = try { ConvertFrom-EpsTgtRule -Rule "$($g.MembershipRule)" } catch { $null }
            if (-not $f -or (Get-EpsTgtFilterClass $f) -ne 'RoundTrip') { continue }   # only a rule both read can be compared
            $memN = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = [guid]"$($g.Id)" } -Query "SELECT COUNT(*) FROM eps.TgtMemberSnap WHERE GroupObjectId = @g AND MemberType IN (N'user', N'device')")
            if ($memN -ne [int]$g.MemberCount) { continue }   # the member list is not read (or older than the count): nothing to compare
            # 2.1.118: a bounded sample per type (Get-EpsTgtSpotObjects), never every user / device; the comparison stays inside it
            $objs = @{}
            foreach ($t in $(switch ("$($def.target)") { 'Device' { @('device') } 'Both' { @('user', 'device') } default { @('user') } })) { $objs[$t] = @(Get-EpsTgtSpotObjects -ConnectionString $ConnectionString -GroupId "$($g.Id)" -Type $t -Max $perObj) }
            $s = Get-EpsTgtInScope -Definition $def -Objects $objs -Content $Content -FilterCache $fc -Rule "$($g.MembershipRule)"
            if (-not $s.Ok) { continue }
            $sampled = @($objs.Values | ForEach-Object { $_ } | ForEach-Object { "$($_.Id)" })
            $memIds = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]"$($g.Id)"; j = (ConvertTo-Json -InputObject @($sampled) -Compress) } -Query "SELECT CONVERT(NVARCHAR(40), MemberId) AS Id FROM eps.TgtMemberSnap WHERE GroupObjectId = @g AND MemberId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))" | ForEach-Object { "$($_.Id)" })
            $sample = @(Select-EpsTgtSpotSample -InScope @($s.Ids) -Members $memIds -Max ([int]$Limits.PerGroup))
            if (-not $sample.Count) { continue }
            $names = @{}; foreach ($o in @($objs.Values | ForEach-Object { $_ })) { $names["$($o.Id)".ToLowerInvariant()] = "$($o.Name)" }
            $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($x in $sample) {
                if ($calls -ge [int]$Limits.Calls) { break }
                $calls++
                try {
                    $es = Get-EpsGroupMemberEvaluation -GroupId "$($g.Id)" -MemberId "$($x.Id)"   # THE PIN: the POST (a read) lives in EPS-GroupWrite.ps1 - the sync posts nothing
                } catch {
                    $st = Get-EpsTgtGraphStatus $_
                    $out.Skipped = if ($st -eq 429) { 'Entra is throttling the check - the rest waits for the next sync' } else { "Entra's rule check is not available ($(if ($st) { $st } else { (("$($_.Exception.Message)") -split "`n")[0] })) - skipped" }
                    break
                }
                $nm = if ($names.ContainsKey("$($x.Id)")) { $names["$($x.Id)"] } else { "$(@($objs.Values | ForEach-Object { $_ } | Where-Object { "$($_.Id)" -eq "$($x.Id)" } | Select-Object -First 1).Name)" }
                $rows.Add([ordered]@{ m = "$($x.Id)"; n = $nm; e = [bool]$x.EpsSays; x = $es; i = [bool]$x.InGroup })
                $out.Checked++; if ($null -ne $es) { if ($es -eq [bool]$x.EpsSays) { $out.Agree++ } else { $out.Differ++ } }
            }
            if ($rows.Count) {
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = [guid]"$($g.Id)"; j = (ConvertTo-Json -InputObject @($rows) -Depth 3 -Compress) } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.TgtSpotCheck WHERE GroupObjectId = @g;
INSERT INTO eps.TgtSpotCheck (GroupObjectId, MemberId, MemberName, EpsSays, EntraSays, InGroup)
SELECT @g, TRY_CONVERT(UNIQUEIDENTIFIER, x.m), LEFT(x.n, 400), x.e, x.x, x.i FROM OPENJSON(@j) WITH (m NVARCHAR(40) '$.m', n NVARCHAR(400) '$.n', e BIT '$.e', x BIT '$.x', i BIT '$.i') AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.m) IS NOT NULL;
COMMIT;
'@ | Out-Null
                $out.Groups++
            }
            if ($calls -ge [int]$Limits.Calls) { break }
        }
    } catch { $out.Skipped = "the check could not run: $((("$($_.Exception.Message)") -split "`n")[0])" }
    $why = "$($out.Checked) sample member(s) of $($out.Groups) Entra dynamic group(s) asked of Entra: $($out.Agree) as Entra Policy Suite reads the rule, $($out.Differ) read differently$(if ($out.Skipped) { "; $($out.Skipped)" })"
    try { Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part 'spotcheck' -Result $(if ($out.Skipped -and -not $out.Checked) { 'skipped' } else { 'ok' }) -Reason $why -Items $out.Checked -RunId $RunId } catch { }
    & $Log $(if ($out.Differ -or $out.Skipped) { 'Warning' } else { 'Info' }) "Entra rule check: $why"
    $out
}

# ===================================================================================================== job =====
function Invoke-EpsTgtSyncJob {
    <# The TargetingSync job (read only). Order: content -> users / devices delta -> group snapshot -> group member delta ->
       CA -> Intune. Each part fails closed on its own (eps.TgtSyncState). The snapshot parts run on a Run now (-Snapshot),
       or when their last good read is older than 4 h (item 39); the delta runs every time. -MembersOf: only refresh those
       groups' member lists (the GUI's "Refresh members"). -> @{ Ok; Partial; PartialWhy; Lines; Groups; Policies;
       IntuneObjects; Users; Devices; Refused } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $RunId, [switch]$Snapshot, [switch]$Full, [string[]]$MembersOf, [scriptblock]$Log = { param($l, $m) })
    $r = @{ Ok = $true; Partial = $false; PartialWhy = [System.Collections.Generic.List[string]]::new(); Groups = 0; Policies = 0; IntuneObjects = 0; Users = 0; Devices = 0; Refused = [System.Collections.Generic.List[string]]::new(); ChangedGroups = @() }
    $part = { param($name, [scriptblock]$body)
        try { $x = & $body; Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $name -Result ok -Reason "$($x.Reason)" -Items ([int]$x.Items) -RunId $RunId; $x }
        catch {
            $st = Get-EpsTgtGraphStatus $_; $w = (("$($_.Exception.Message)") -split "`n")[0]
            $res = if ($st -in 401, 403) { 'refused' } else { 'failed' }
            Set-EpsTgtSyncPart -ConnectionString $ConnectionString -Part $name -Result $res -Reason $w -RunId $RunId
            & $Log $(if ($res -eq 'refused') { 'Warning' } else { 'Error' }) "$name`: $res - $w"
            $r.Partial = $true; $r.PartialWhy.Add("$name $res"); if ($res -eq 'refused') { $r.Refused.Add($name) }
            $null } }
    if ($MembersOf) {
        $c = Get-EpsTgtContent -ConnectionString $ConnectionString
        $x = & $part 'members' { $g = Invoke-EpsTgtGroupSnapshot -ConnectionString $ConnectionString -Content $c -RunId $RunId -MembersOf $MembersOf -Log $Log; @{ Reason = "$($g.Members) member(s) of $($g.MembersRead) group(s) refreshed"; Items = $g.Members } }
        # 2.1.110 TGT-USED-IS-MANAGED-1: the rows read again are taken in by their use again
        if ($x) { try { [void](Update-EpsTgtAdoptByUse -ConnectionString $ConnectionString -Log $Log) } catch { & $Log 'Warning' "groups used by a policy: not taken in this run ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
        if ($x) { try { [void](Update-EpsTgtExpectedCounts -ConnectionString $ConnectionString -Content $c -Only $MembersOf -Log $Log) } catch { & $Log 'Warning' "the expected members were not worked out in this run ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
        # 2.1.162 GROUP-PAIRS-1: "Read the members" on Group pairs - the pairs of these groups are compared again at once
        if ($x -and (Get-Command Update-EpsGroupPairState -ErrorAction SilentlyContinue)) { try { [void](Update-EpsGroupPairState -ConnectionString $ConnectionString -GroupIds $MembersOf -Log $Log) } catch { & $Log 'Warning' "group pairs: not compared again in this run ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
        $r.Ok = [bool]$x; return $r
    }
    # 2.1.96 (item 2): once, before the delta - a 2.1.95 first read counted as a mass change is cleared by its record
    try { [void](Clear-EpsTgtBaselineStops -ConnectionString $ConnectionString -Log $Log) } catch { & $Log 'Warning' "baseline cleanup: $((("$($_.Exception.Message)") -split "`n")[0]) - tried again next run" }
    [void](& $part 'content' { $s = Sync-EpsTgtShippedContent -ConnectionString $ConnectionString -Log $Log; @{ Reason = "content $($s.Hash)"; Items = $s.Changed } })
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    # SCALE-OUT-1 (DESIGN 20.10): the daily whole read has a change link of its own, so the check for changes goes on beside it
    $readPeople = if ((Get-Command Invoke-EpsTgtObjectRead -ErrorAction SilentlyContinue) -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership')) { 'Invoke-EpsTgtObjectRead' } else { 'Invoke-EpsTgtObjectDelta' }
    $u = & $part 'users' { $d = & $readPeople -ConnectionString $ConnectionString -Type user -RunId $RunId -Full:$Full -Log $Log; @{ Reason = "$(if ($d.Full) { 'full' } else { 'delta' }): $($d.Objects) read, $($d.Changed) changed, $($d.Removed) removed"; Items = $d.Objects; D = $d } }
    if ($u) { $r.Users = $u.D.Objects }
    $dv = & $part 'devices' { $d = & $readPeople -ConnectionString $ConnectionString -Type device -RunId $RunId -Full:$Full -Log $Log; @{ Reason = "$(if ($d.Full) { 'full' } else { 'delta' }): $($d.Objects) read, $($d.Changed) changed, $($d.Removed) removed"; Items = $d.Objects; D = $d } }
    if ($dv) { $r.Devices = $dv.D.Objects }
    # (2.1.148 TAKE-OUT-1: changed tags raise no hold here any more - the membership run counts the people it would take out of a group)
    $age = { param($p) $a = Get-EpsTgtSyncPartAge -ConnectionString $ConnectionString -Part $p; $null -eq $a -or $a -ge $script:EpsTgtSnapshotHours }
    # 2.1.150 (owner 2026-12-17: "but goal was a delta chg method"): the FULL group read once a night (and on "Read the groups") as the
    # safety net - it only corrects the snapshot; every other run reads the groups by delta (new, renamed, deleted groups) and the
    # member delta below writes the member lists and counts
    $fullAge = Get-EpsTgtSyncPartAge -ConnectionString $ConnectionString -Part 'groups'
    if ($Snapshot -or $Full -or $null -eq $fullAge -or $fullAge -ge $script:EpsTgtGroupFullHours) {
        $g = & $part 'groups' { $x = Invoke-EpsTgtGroupSnapshot -ConnectionString $ConnectionString -Content $c -RunId $RunId -Log $Log; @{ Reason = "$($x.Groups) group(s): $($x.Managed) managed, $($x.Unmanaged) unmanaged; $($x.MembersRead) member list(s) read"; Items = $x.Groups; X = $x } }
        if ($g) { $r.Groups = $g.X.Groups } else { $r.Ok = $false }   # the groups are the core of the views: a failed read fails the run
    } else {
        $g = & $part 'groups.props' { $x = Invoke-EpsTgtGroupPropertyDelta -ConnectionString $ConnectionString -Content $c -Log $Log; @{ Reason = "$(if ($x.Baseline) { 'baseline' } else { 'delta' }): $($x.Seen) seen, $($x.Added) added, $($x.Updated) changed, $($x.Removed) removed"; Items = $x.Seen; X = $x } }
        if ($g) { $r.Groups = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap') }
    }
    # 2.1.110 TGT-USED-IS-MANAGED-1: the snapshot was written again - the groups a policy uses are taken in at once (the last read's links)
    if ($g) { try { [void](Update-EpsTgtAdoptByUse -ConnectionString $ConnectionString -Log $Log) } catch { & $Log 'Warning' "groups used by a policy: not taken in yet ($((("$($_.Exception.Message)") -split "`n")[0])) - the end of this run tries again" } }
    # 2.1.159: a rename that happened in Microsoft Entra and is not in our records yet (a run that ended in between, or one called a failure too early)
    if ($g -and (Get-Command Repair-EpsTgtOrderNames -ErrorAction SilentlyContinue)) { try { [void](Repair-EpsTgtOrderNames -ConnectionString $ConnectionString -Content $c -Log $Log) } catch { & $Log 'Warning' "names: the stored names could not follow yet ($((("$($_.Exception.Message)") -split "`n")[0])) - the next read tries again" } }
    # item 35 (c, i): the transitive members of every group that holds a package role (the delegation's store), read each run
    if (Get-Command Update-EpsTgtPrincipalGroups -ErrorAction SilentlyContinue) {
        [void](& $part 'roles' { $x = Update-EpsTgtPrincipalGroups -ConnectionString $ConnectionString -Log $Log; if (@($x.Failed).Count) { throw "the members of $(@($x.Failed).Count) package role group(s) could not be read - their rights are withdrawn until the next read" }; @{ Reason = "$($x.Groups) package role group(s), $($x.Users) member(s)"; Items = $x.Users } })
    }
    $gd = & $part 'groups.delta' { $x = Invoke-EpsTgtGroupDelta -ConnectionString $ConnectionString -Log $Log; @{ Reason = "$($x.Groups) group(s), $(@($x.Changed).Count) with member changes"; Items = @($x.Changed).Count; X = $x } }
    if ($gd) { $r.ChangedGroups = @($gd.X.Changed) }
    # parity's expected side: after the groups and the users / devices delta, every run (fail closed per group, NULL = unknown)
    [void](& $part 'expected' { $x = Update-EpsTgtExpectedCounts -ConnectionString $ConnectionString -Content $c -Log $Log; @{ Reason = "$($x.Counted) of $($x.Groups) group(s) counted, $($x.Unknown) unknown (fail closed)"; Items = $x.Counted } })
    # eps.TgtObjectChange keeps 30 days (the mass-wipe check reads a rolling 24 h)
    try { $old = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query 'DELETE FROM eps.TgtObjectChange WHERE AtUtc < DATEADD(day, -30, SYSUTCDATETIME())'); if ($old -gt 0) { & $Log 'Info' "attribute change history: $old row(s) older than 30 days removed" } }
    catch { & $Log 'Warning' "the attribute change history could not be trimmed: $((("$($_.Exception.Message)") -split "`n")[0])" }
    # 2.1.128 BG-ID-STORE-1 v2: every run - every enabled Entra break-glass account is read live (one GET each): an empty id is set, a
    # different one corrected, a 404 clears it, an error leaves it; the result per account is recorded for the web app's plan text.
    # Existing installs fill the column with no one acting. Never fails the run
    if (Get-Command Update-EpsBreakGlassAccountIds -ErrorAction SilentlyContinue) { try { $bgf = Update-EpsBreakGlassAccountIds -ConnectionString $ConnectionString -Log $Log; if ($bgf.Filled -or $bgf.Cleared -or @($bgf.Failed).Count -or @($bgf.Errors).Count -or @($bgf.Reused).Count) { & $Log 'Info' "break-glass account ids: $($bgf.Filled) stored$(if ($bgf.Cleared) { ", $($bgf.Cleared) cleared" })$(if (@($bgf.Reused).Count) { ", $(@($bgf.Reused).Count) whose sign-in name now belongs to another user (the stored account stays; see Tamper Detection)" })$(if (@($bgf.Failed).Count) { ", $(@($bgf.Failed).Count) not found in Entra (check the break-glass accounts in Get Started > Break-glass accounts)" })$(if (@($bgf.Errors).Count) { ", $(@($bgf.Errors).Count) not readable this run (tried again next run)" })" } }
    catch { & $Log 'Warning' "break-glass account ids: not stored this run ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again next run" } }
    # 2.1.135 D8 (DESIGN §15.1, a security fix): EVERY run (hourly) the Conditional Access policies are read and checked - the
    # break-glass exclusion on every policy, the changes on the adopted ones (the existing findings and alert mail). Read only; a
    # failed check is a named finding (Invoke-EpsCaScheduledCheck records and mails it) and this run says PartlyFailed
    if (Get-Command Invoke-EpsCaScheduledCheck -ErrorAction SilentlyContinue) {
        $cc = Invoke-EpsCaScheduledCheck -ConnectionString $ConnectionString -By 'TargetingSync' -Version $(if ("$version") { "$version" } else { '2.0.0' }) -Log $Log   # $version: job-entry's
        if ($cc.Ran -and -not $cc.Ok) { $r.Partial = $true; $r.PartialWhy.Add('Conditional Access check failed') }
    }
    if ($Snapshot -or $Full -or (& $age 'ca')) {
        $ca = & $part 'ca' { $x = Invoke-EpsTgtCaSnapshot -ConnectionString $ConnectionString -Log $Log; @{ Reason = "$($x.Policies) policies, $($x.Links) group link(s), break-glass missing on $($x.BreakGlassMissing)"; Items = $x.Policies; X = $x } }
        if ($ca) { $r.Policies = $ca.X.Policies }
    }
    if ($Snapshot -or $Full -or (& $age 'intune')) {
        $it = & $part 'intune' { $x = Invoke-EpsTgtIntuneSnapshot -ConnectionString $ConnectionString -RunId $RunId -Log $Log; @{ Reason = "$($x.Objects) object(s), $($x.Links) assignment(s)$(if ($x.Refused.Count) { "; not readable: $($x.Refused -join ', ')" })"; Items = $x.Objects; X = $x } }
        if ($it) { $r.IntuneObjects = $it.X.Objects; foreach ($x in $it.X.Refused) { $r.Refused.Add("intune $x") }; if ($it.X.Refused.Count -or $it.X.Failed.Count) { $r.Partial = $true; $r.PartialWhy.Add('Intune parts not readable') } }
        # SHOWN-LATER-1: the Intune changes that were accepted and not shown yet are settled now (done, or a difference with its names)
        if (Get-Command Update-EpsTgtIntuneNotShown -ErrorAction SilentlyContinue) { try { [void](Update-EpsTgtIntuneNotShown -ConnectionString $ConnectionString -Log $Log) } catch { & $Log 'Warning' "Intune changes not shown before: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    }
    # 2.1.116 item 18: the Intune devices mapped to their Entra devices (read only; never fails the run)
    if ($Snapshot -or $Full -or (& $age 'devicemap')) { try { [void](Invoke-EpsTgtDeviceMapSnapshot -ConnectionString $ConnectionString -RunId $RunId -Log $Log) } catch { & $Log 'Warning' "devices: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    # 2.1.116 item 3 (A): Entra's own answer for a sample where EPS and a Dynamic group differ (throttled; never fails the run)
    if ($Snapshot -or $Full -or (& $age 'spotcheck')) { try { [void](Invoke-EpsTgtSpotCheck -ConnectionString $ConnectionString -Content $c -RunId $RunId -Log $Log) } catch { & $Log 'Warning' "Entra rule check: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    # 2.1.110 TGT-USED-IS-MANAGED-1 (owner 2026-12-09: "it is used so it should be managed"): every run, after the groups and the
    # Conditional Access / Intune reads - a group a policy or an assignment uses is managed whatever its name (SQL only)
    [void](& $part 'adopt' { $x = Update-EpsTgtAdoptByUse -ConnectionString $ConnectionString -Log $Log; @{ Reason = "$($x.Adopted) group(s) managed by their use, $($x.Released) released"; Items = $x.Adopted } })
    # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.4 / 24.8 step 4): every cycle - the large lists not stored whole yet read page by page (a few per run), then every pair
    # compared IN SQL on the stored lists, the shadow of each moved pair kept (a divergence = amber + the "out of sync" alert)
    if (Get-Command Update-EpsGroupPairState -ErrorAction SilentlyContinue) {
        [void](& $part 'pairs' {
            $rl = Read-EpsGroupPairMembers -ConnectionString $ConnectionString -Log $Log
            $x = Update-EpsGroupPairState -ConnectionString $ConnectionString -Log $Log
            if ($x.Failed) { throw "$($x.Failed) group pair(s) could not be compared" }
            @{ Reason = "$($x.Pairs) pair(s): $($x.Green) the same, $($x.Amber) amber, $($x.Red) differ, $($x.Grey) not known$(if ($x.Diverged) { ", $($x.Diverged) drifted apart after a move" }); $($rl.Read) large member list(s) read page by page"; Items = $x.Pairs } })
    }
    $r
}
