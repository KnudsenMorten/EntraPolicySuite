# EntraPolicySuite -- CA-GROUPS: the groups the Conditional Access policies use, as v1 creates them (DESIGN §5.10
# "Groups"; owner 2026-11-05: "make sure to also include the underlying groups that must be provisioned and managed", he
# chose "Yes, Group.ReadWrite.All"; V1-PARITY: "solution must be min 1:1 on pair with the old eps script solution").
#
# This file READS only: what the groups should be (engine/onboarding/groups.json = v1's definitions, a customer's
# imported eps.TargetGroup / eps.AdminUnit first), what the engine last read in the tenant (eps.ManagedGroup), and the
# PLAN of a change. The web app loads it for the page and the preview. The one place that changes a group or an
# administrative unit is EPS-GroupWrite.ps1, which only the engine loads (tests/Test-EpsGroups.ps1 pins it).

Set-StrictMode -Off

$script:EpsGroupDefaultsCache = $null
$script:EpsGroupActions = @('create', 'rule', 'editrule', 'members', 'forceupdate', 'au')
# GROUPS-ACTIONS: Graph's limit for a membership rule (3072 characters)
$script:EpsGroupRuleMax = 3072
$script:EpsGroupMemberKinds = @('pilot', 'exclude', 'breakglass')

# ==== 2.1.135 D9 (DESIGN §15.2, decision 0e376ac7 A): ONE group setting that every part of the product follows ==================
# CA.GroupType = EntraDynamic | EpsAssigned (Get Started step 6 and Settings > Conditional Access). '' = not chosen: an install from
# before 2.1.135 - nothing changes for it (v1's CA.GroupTargetingMethod decides as before, every group it has is kept).
$script:EpsGroupTypes = @('EntraDynamic', 'EpsAssigned')

function ConvertTo-EpsGroupType {
    # PURE. A stored CA.GroupType -> 'EntraDynamic' | 'EpsAssigned' | '' (not chosen)
    param([AllowEmptyString()][string]$Value)
    $v = "$Value".Trim(); if ($script:EpsGroupTypes -contains $v) { $v } else { '' }
}

function Get-EpsGroupType {
    # SQL READ. This install's group setting ('' = not chosen)
    param([Parameter(Mandatory)][string]$ConnectionString)
    ConvertTo-EpsGroupType "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')"
}

function Get-EpsGroupMethodFor {
    # PURE. The v1 method the templates' groups are named by: a stored CA.GroupTargetingMethod wins (an import, an install whose
    # groups a person fills - Manual_* - stays so under EPS-assigned); else the group setting chosen = Dynamic_Using_Tags (the
    # definition's Entra dynamic group, or under EPS-assigned its EPS-filled group); else '' (not set)
    param([AllowEmptyString()][string]$Method, [AllowEmptyString()][string]$GroupType)
    $m = ConvertTo-EpsCaTargetingMethod $Method
    if ($m) { return $m }
    if (ConvertTo-EpsGroupType $GroupType) { return 'Dynamic_Using_Tags' }
    ''
}

function Get-EpsCaTemplateRoles {
    # PURE. The target groups (the {group:<role>} references) the templates -TemplateIds name, in their body and their Prod
    # changes -> the roles, each once, sorted. A template the library does not have names none.
    param([string[]]$TemplateIds = @(), $Catalog = (Get-EpsCaTemplateCatalog))
    $roles = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($id in @($TemplateIds | Where-Object { $_ } | Select-Object -Unique)) {
        $t = $Catalog.ById["$id"]; if (-not $t) { continue }
        $j = ConvertTo-Json -InputObject @{ b = $t.body; p = $t.prod } -Depth 30 -Compress
        foreach ($m in [regex]::Matches($j, '\{group:([A-Za-z0-9_]+)\}')) { [void]$roles.Add($m.Groups[1].Value) }
    }
    @($roles | Sort-Object)
}

function Get-EpsCaManagedTemplates {
    # SQL READ. The templates this install manages (D9 "only the groups that are needed"): the ones a person ticked on Get Started
    # step 7 ("Which of your Conditional Access policies should Entra Policy Suite manage?", CA.ManagedTemplates) and the templates of
    # the adopted policies -> @{ Chosen; Adopted; All }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $raw = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.ManagedTemplates' -Default '[]')"
    $chosen = @(try { @($raw | ConvertFrom-Json -NoEnumerate) | ForEach-Object { $_ } | ForEach-Object { "$_".Trim().ToUpperInvariant() } | Where-Object { $_ -match '^CA\d{3}$' } } catch { })
    $adopted = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT TemplateId FROM eps.CaAdoption WHERE Status = 'Adopted' AND TemplateId IS NOT NULL" | ForEach-Object { "$($_.TemplateId)" })
    @{ Chosen = @($chosen | Select-Object -Unique); Adopted = @($adopted); All = @(@($chosen) + @($adopted) | Where-Object { $_ } | Select-Object -Unique) }
}

function Get-EpsCaGroupDir {
    <# SQL READ. 2.1.135 D9: the definition directory the Conditional Access templates name groups through (Ctx.Dir of the CA context):
       every target role of the library, and the per-policy pilot (<CAnnn>_Pilot) and exclude (<CAnnn>_Excluded) definitions of every
       template -> definition id -> @{ Dynamic; Eps; EpsExists; Exclude }. -GroupType '' (not chosen): only the EPS groups that EXIST
       (no new name is built), so an existing install keeps its names and a policy on EPS groups still matches its template.
       -TargetGroups: the imported v1 names (role -> @{ Dynamic; Assigned }). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$GroupType, [hashtable]$TargetGroups = @{}, $Catalog = (Get-EpsCaTemplateCatalog))
    $st = Get-EpsManagedGroupState -ConnectionString $ConnectionString
    $foundOf = { param($n) $s = $st["$n"]; if (-not $s -or $s.Found -is [DBNull] -or $null -eq $s.Found -or (Get-EpsSameNameWhy $s)) { $null } else { [bool]$s.Found } }
    $v1 = @{}
    foreach ($r in @($Catalog.groupRoles.Keys)) { $n = if ($TargetGroups[$r] -and $TargetGroups[$r].Dynamic) { "$($TargetGroups[$r].Dynamic)" } else { "$($Catalog.groupRoles[$r].Dynamic)" }; if ($n) { $v1["$r"] = @{ Name = $n; Found = (& $foundOf $n) } } }
    $ex = @{}
    foreach ($t in @($Catalog.templates)) {
        $pn = "$(@($t.groups.pilot.Dynamic_Using_Tags)[0])"; if ($pn) { $v1["$($t.id)_Pilot"] = @{ Name = $pn; Found = (& $foundOf $pn) } }
        if ("$($t.groups.exclude)") { $ex["$($t.id)_Excluded"] = @{ Name = "$($t.groups.exclude)"; Found = (& $foundOf "$($t.groups.exclude)") } }
    }
    $all = @{}; foreach ($k in $v1.Keys) { $all[$k] = $v1[$k] }; foreach ($k in $ex.Keys) { $all[$k] = $ex[$k] }
    $dir = Get-EpsGroupDirectory -ConnectionString $ConnectionString -Ids @($all.Keys) -V1 $all -Build ([bool](ConvertTo-EpsGroupType $GroupType))
    foreach ($k in @($ex.Keys)) { $x = $dir[$k]; if (-not $x) { continue }; $v = $ex[$k]
        $x.Exclude = Resolve-EpsGroupNameFor -SnapName $(if ($x.EpsExists) { $x.Eps }) -V1Name $v.Name -V1Found $v.Found -BuildName $(if ($v.Found -eq $false -and (ConvertTo-EpsGroupType $GroupType)) { $x.Eps }) }
    $dir
}

function Get-EpsGroupPilotStages {
    # SQL READ. D9: the pilot stage each stage move stored -> '<CAnnn>_Pilot' -> Pilot1 | Pilot2 | Pilot3 | Prod
    param([Parameter(Mandatory)][string]$ConnectionString)
    $m = @{}
    try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.UplinkState WHERE Name LIKE N'groups.pilotstage.%'")) { $t = "$($r.Name)".Substring(18); $v = if ($r.Value -is [DBNull]) { '' } else { "$($r.Value)".Trim() }; if ($t -match '^CA\d{3}$' -and $v -in 'Pilot1', 'Pilot2', 'Pilot3', 'Prod') { $m["$($t)_Pilot"] = $v } } } catch { }
    $m
}

function Resolve-EpsGroupNameFor {
    # PURE (D9). The name a definition's group of one type has: its group in the targeting read (found by definition, any accepted
    # prefix - an existing group keeps its name) > its v1 / imported name while that one is in the tenant or not read yet ($V1Found
    # $true / $null) > the name the EPS_ prefix gives a NEW group (-BuildName, only when the v1 name is known to be missing)
    param([AllowEmptyString()][string]$SnapName, [AllowEmptyString()][string]$V1Name, $V1Found, [AllowEmptyString()][string]$BuildName)
    if ($SnapName) { return $SnapName }
    if ($V1Found -is [DBNull]) { $V1Found = $null }
    if ($V1Name -and ($V1Found -ne $false -or -not $BuildName)) { return $V1Name }
    if ($BuildName) { return $BuildName }
    $V1Name
}

function Get-EpsGroupDirectory {
    <# SQL READ (web and engine; no Graph). D9 "templates find each group through its definition": the group of each definition -Ids
       by type -> definition id -> @{ Dynamic; DynamicNew; Eps; EpsExists; EpsObjectId; Purpose }.
         Dynamic = its Entra dynamic group (Resolve-EpsGroupNameFor over the targeting read, -V1 = definition id -> its v1 / imported
                   Dynamic name and the last read of that name); DynamicNew = $true when that is a NEW name (the EPS_ prefix)
         Eps     = its EPS-filled Assigned group: the targeting read's, else the name the EPS-assigned create gives it (EPS_ prefix)
       -Build $false (CA.GroupType not chosen - an install from before 2.1.135): no new name is built; the v1 names exactly as before.
       Without the targeting tables (an older schema, a test without them): the v1 names only. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Ids = @(), [hashtable]$V1 = @{}, [bool]$Build = $true)
    $out = @{}
    $snap = @{}
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, DefinitionId, GroupType FROM eps.TgtGroupSnap WHERE PackageId = N'CA' AND Unmanaged = 0 AND DefinitionId IS NOT NULL ORDER BY DisplayName")) {
            $k = "$($r.DefinitionId)|$($r.GroupType)"; if (-not $snap.ContainsKey($k)) { $snap[$k] = @{ Name = "$($r.DisplayName)"; Id = "$($r.Id)".ToLowerInvariant() } }
        }
    } catch { }
    $c = $null
    if ($Build -and (Get-Command Get-EpsTgtContent -ErrorAction SilentlyContinue)) { $c = try { Get-EpsTgtContent -ConnectionString $ConnectionString } catch { $null } }
    $mk = { param($id, $type) if (-not $c) { return $null }; $d = $c.Definitions[$id]; if (-not $d) { return $null }; try { ConvertTo-EpsTgtName -Definition $d -GroupType $type -Content $c } catch { $null } }
    foreach ($id in @($Ids | Where-Object { $_ } | Select-Object -Unique)) {
        $v = $V1[$id]; $sd = $snap["$id|Dynamic"]; $sa = $snap["$id|Assigned"]
        $bn = if ($Build -and $v -and $v.Found -eq $false -and -not $sd) { & $mk $id 'Dynamic' } else { $null }
        $dn = Resolve-EpsGroupNameFor -SnapName "$($sd.Name)" -V1Name "$($v.Name)" -V1Found $(if ($v) { $v.Found } else { $null }) -BuildName "$bn"
        $en = if ($sa) { $sa.Name } elseif ($Build) { & $mk $id 'Assigned' } else { $null }
        $out[$id] = @{ Dynamic = $dn; DynamicNew = [bool]($bn -and $dn -eq $bn); Eps = $en; EpsExists = [bool]$sa; EpsObjectId = $(if ($sa) { $sa.Id }); DynamicObjectId = $(if ($sd) { $sd.Id })
                       Purpose = $(if ($c -and $c.Definitions[$id]) { "$($c.Definitions[$id].purpose)" } else { '' }) }
    }
    $out
}

# ==== 2.1.135 owner decision e8f81315 A: the non-managed users in the all-users / non-managed groups ===============================
# The persona lists name the values the tagging writes (NonManaged_User_Cloud / NonManaged_User_AD_Synced) - shipped, but
# NOTHING widens by itself: per install a SuperAdmin sees who would be added and which policies use the groups, and approves once
# (audited, POST /api/groups/nonmanaged/approve). Only then do the Entra dynamic groups get the corrected rule (on that click) and do
# EPS-filled groups take the additions. The notice is PRIVATE (Home, Get Started, one mail to the alert recipients) - never public.
$script:EpsGroupNonManagedOld = @('NonManaged_User', 'Non_Managed_User')
$script:EpsGroupNonManagedNew = @('NonManaged_User_AD_Synced', 'NonManaged_User_Cloud')

function ConvertTo-EpsNonManagedRule {
    # PURE. A membership rule -> the same rule with NonManaged_User / Non_Managed_User replaced by the two values the tagging writes,
    # inside every user.extensionAttribute6 -in [...] list and every user.extensionAttribute6 -eq "..." comparison; nothing else changes
    param([AllowEmptyString()][string]$Rule)
    if (-not "$Rule") { return $Rule }
    $q = { param($v) '"' + $v + '"' }
    $r = [regex]::Replace($Rule, '(?i)(user\.extensionAttribute6\s+-in\s*\[)([^\]]*)(\])', {
        param($m)
        $items = @([regex]::Matches($m.Groups[2].Value, '"([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
        if (-not @($items | Where-Object { $script:EpsGroupNonManagedOld -contains $_ }).Count) { return $m.Value }
        $new = [System.Collections.Generic.List[string]]::new()
        foreach ($i in $items) { if ($script:EpsGroupNonManagedOld -contains $i) { foreach ($n in $script:EpsGroupNonManagedNew) { if (-not $new.Contains($n)) { $new.Add($n) } } } elseif (-not $new.Contains($i)) { $new.Add($i) } }
        $m.Groups[1].Value + ((@($new) | ForEach-Object { & $q $_ }) -join ',') + $m.Groups[3].Value })
    [regex]::Replace($r, '(?i)user\.extensionAttribute6\s+-eq\s+"(?:NonManaged_User|Non_Managed_User)"', ('user.extensionAttribute6 -in [' + ((@($script:EpsGroupNonManagedNew) | ForEach-Object { & $q $_ }) -join ',') + ']'))
}

function Test-EpsNonManagedRule {
    # PURE. $true when the correction changes this rule
    param([AllowEmptyString()][string]$Rule)
    "$Rule" -and (ConvertTo-EpsNonManagedRule -Rule "$Rule") -cne "$Rule"
}

function Test-EpsNonManagedOpen {
    # PURE. Is the feature on (Test-EpsNonManagedFeature, EPS-TgtModel.ps1)? Not loaded = off
    [bool]((Get-Command Test-EpsNonManagedFeature -ErrorAction SilentlyContinue) -and (Test-EpsNonManagedFeature))
}

function Get-EpsNonManagedApproval {
    # SQL READ. This install's approval ($null = none; a row that cannot be read = none - fail closed)
    param([Parameter(Mandatory)][string]$ConnectionString)
    if (-not (Test-EpsNonManagedOpen)) { return $null }
    if (Get-Command Get-EpsTgtNonManagedApproved -ErrorAction SilentlyContinue) { return (Get-EpsTgtNonManagedApproved -ConnectionString $ConnectionString) }
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'nonmanaged.approval'"
        if ($null -eq $v -or $v -is [DBNull] -or -not "$v".Trim()) { return $null }
        $o = "$v" | ConvertFrom-Json
        if ("$($o.approved)" -ne 'True' -or -not "$($o.by)" -or "$($o.excludesShown)" -ne 'True') { return $null }   # 2.1.139: only an approval that showed the excluding policies
        @{ By = "$($o.by)"; AtUtc = "$($o.atUtc)"; Users = $o.users; Policies = $o.policies }
    } catch { $null }
}

function Test-EpsNonManagedDefinition {
    # PURE. Does the approval change who belongs to this definition (its persona values)? Only the two filters are built and compared - no
    # member is evaluated. Kept per content (the content is the same object until its version stamp changes), so a page asks it once
    param([Parameter(Mandatory)]$Content, [string]$DefinitionId)
    $m = $script:EpsNonManagedMemo
    if (-not $m -or -not [object]::ReferenceEquals($m.Content, $Content)) {
        $c0 = @{}; $c1 = @{}; foreach ($k in $Content.Keys) { $c0[$k] = $Content[$k]; $c1[$k] = $Content[$k] }; $c0.NonManagedApproved = $false; $c1.NonManagedApproved = $true
        $m = @{ Content = $Content; Off = $c0; On = $c1; Map = @{} }; $script:EpsNonManagedMemo = $m
    }
    if ($m.Map.ContainsKey($DefinitionId)) { return $m.Map[$DefinitionId] }
    $d = $Content.Definitions[$DefinitionId]; $x = $false
    if ($d) { try { $a = New-EpsTgtFilter -Definition $d -Content $m.Off; $b = New-EpsTgtFilter -Definition $d -Content $m.On; $x = [bool]($a -and $b -and (ConvertTo-EpsTgtRuleText $a) -cne (ConvertTo-EpsTgtRuleText $b)) } catch { $x = $false } }
    $m.Map[$DefinitionId] = $x; $x
}

function Get-EpsNonManagedPreview {
    <# SQL READ (the web preview AND the engine's approval; no Graph). What the approval would change, from the last reads:
         Groups   - the managed Entra dynamic groups in the tenant whose rule the correction changes (name, object id, now -> after),
                    and the EPS groups of the targeting read whose definition's evaluation changes (EPS-filled: they take the additions)
         Users    - the enabled users tagged NonManaged_User_Cloud / NonManaged_User_AD_Synced (who would be added; each one only to the
                    groups whose other conditions they meet), at most -Top listed, all counted
         Policies - the Conditional Access policies and Intune assignments that include one of those groups
       -> @{ Approved; Approval; Groups; Users; UserCount; Policies; Expected (a hash of what is shown - the approval must match it) } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Top = 200)   # ONE preview for the mail, Home, Groups and the approval: the same groups everywhere
    if (-not (Test-EpsNonManagedOpen)) { return @{ Approved = $false; Approval = $null; Groups = @(); Users = @(); UserCount = 0; Policies = @(); Expected = '' } }
    $ap = Get-EpsNonManagedApproval -ConnectionString $ConnectionString
    $groups = [System.Collections.Generic.List[object]]::new()
    # who would be added, counted FIRST: with nobody tagged, no definition is compared (2.1.139, review B of 2.1.138)
    $users = @(); $n = 0
    try {
        $p = @{ a = $script:EpsGroupNonManagedNew[0]; b = $script:EpsGroupNonManagedNew[1]; t = $Top }
        $w = "ObjectType = N'user' AND Deleted = 0 AND JSON_VALUE(AttrJson, '$.extensionAttribute6') IN (@a, @b) AND ISNULL(JSON_VALUE(AttrJson, '$.accountEnabled'), N'true') <> N'false'"
        $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.TgtObject WHERE $w")
        $users = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT TOP (@t) CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, JSON_VALUE(AttrJson, '$.userPrincipalName') AS Upn, JSON_VALUE(AttrJson, '$.extensionAttribute6') AS Tag FROM eps.TgtObject WHERE $w ORDER BY DisplayName" |
            ForEach-Object { [ordered]@{ name = "$($_.DisplayName)"; upn = $(if ($_.Upn -is [DBNull]) { '' } else { "$($_.Upn)" }); tag = "$($_.Tag)" } })
    } catch { $n = $null }
    # the managed Entra dynamic groups (the v1 setup's groups; the rule as shipped, never the corrected one - Get-EpsManagedGroups
    # -NoNonManaged), in the tenant per the last read
    $mg = Get-EpsManagedGroups -ConnectionString $ConnectionString -NoNonManaged
    $st = Get-EpsManagedGroupState -ConnectionString $ConnectionString
    foreach ($g in @($mg.Groups.Values)) {
        if ($g.assignment -ne 'Dynamic' -or $g.custom -or -not (Test-EpsNonManagedRule -Rule "$($g.rule)")) { continue }
        $s = $st[$g.name]; $found = $s -and $s.Found -isnot [DBNull] -and [bool]$s.Found
        $groups.Add([ordered]@{ name = $g.name; kind = 'Entra dynamic'; objectId = $(if ($found -and $s.ObjectId -isnot [DBNull]) { "$($s.ObjectId)".ToLowerInvariant() }); inTenant = [bool]$found
            now = "$($g.rule)"; after = (ConvertTo-EpsNonManagedRule -Rule "$($g.rule)") })
    }
    # the targeting read's groups of the package definitions: a Dynamic one whose live rule the correction changes; an Assigned one (EPS
    # fills it) whose definition's evaluation changes
    if (Get-Command Get-EpsTgtContent -ErrorAction SilentlyContinue) {
        try {
            $c = Get-EpsTgtContent -ConnectionString $ConnectionString
            $seen = @{}; foreach ($x in $groups) { if ($x.objectId) { $seen[$x.objectId] = $true } }
            foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, DefinitionId, GroupType, MembershipRule FROM eps.TgtGroupSnap WHERE Unmanaged = 0 AND DefinitionId IS NOT NULL")) {
                $oid = "$($r.Id)".ToLowerInvariant(); if ($seen.ContainsKey($oid)) { continue }
                $rule = if ($r.MembershipRule -is [DBNull]) { '' } else { "$($r.MembershipRule)" }
                if ("$($r.GroupType)" -eq 'Dynamic') { if (-not (Test-EpsNonManagedRule -Rule $rule)) { continue }
                    # the same group is in the list already by its name, only not read there yet: ONE line, in the tenant
                    $same = @($groups | Where-Object { -not $_.objectId -and $_.name -eq "$($r.DisplayName)" })[0]; if ($same) { $same.objectId = $oid; $same.inTenant = $true; $seen[$oid] = $true; continue }
                    $groups.Add([ordered]@{ name = "$($r.DisplayName)"; kind = 'Entra dynamic'; objectId = $oid; inTenant = $true; now = $rule; after = (ConvertTo-EpsNonManagedRule -Rule $rule) }) }
                elseif ($n -ne 0 -and (Test-EpsNonManagedDefinition -Content $c -DefinitionId "$($r.DefinitionId)")) { $groups.Add([ordered]@{ name = "$($r.DisplayName)"; kind = 'EPS-assigned'; objectId = $oid; inTenant = $true; now = 'filled by Entra Policy Suite'; after = 'filled by Entra Policy Suite, non-managed users included' }) }
                $seen[$oid] = $true
            }
        } catch { }
    }
    # the policies that include one of these groups: the targeting read's links (Conditional Access and Intune), else the stored CA bodies
    $ids = @($groups | Where-Object { $_.objectId } | ForEach-Object { $_.objectId } | Select-Object -Unique)
    $pol = [ordered]@{}
    if ($ids.Count) {
        $j = ConvertTo-Json -InputObject @($ids) -Compress
        try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j } -Query "SELECT DISTINCT TargetKind, TargetId, TargetName FROM eps.TgtLinkSnap WHERE Role = N'Include' AND ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))")) { $pol["$($r.TargetKind)|$($r.TargetId)"] = [ordered]@{ kind = $(if ("$($r.TargetKind)" -eq 'CA') { 'Conditional Access' } else { 'Intune' }); name = $(if ($r.TargetName -is [DBNull]) { "$($r.TargetId)" } else { "$($r.TargetName)" }); state = '' } } } catch { }
        try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j } -Query "SELECT CONVERT(NVARCHAR(40), p.PolicyId) AS Id, p.DisplayName, p.State FROM eps.CaPolicy p WHERE p.BodyJson IS NOT NULL AND ISJSON(p.BodyJson) = 1 AND EXISTS (SELECT 1 FROM OPENJSON(p.BodyJson, '$.conditions.users.includeGroups') g WHERE LOWER(g.value) IN (SELECT LOWER(value) FROM OPENJSON(@j)))")) { $k = "CA|$($r.Id)"; $pol[$k] = [ordered]@{ kind = 'Conditional Access'; name = "$($r.DisplayName)"; state = $(if ($r.State -is [DBNull]) { '' } else { "$($r.State)" }) } } } catch { }
    }
    $policies = @($pol.Values | Sort-Object { "$($_.kind)|$($_.name)" })
    # NONMANAGED-EXCLUDES-1 (2.1.139, review A of 2.1.138): the Conditional Access policies that EXCLUDE one of these groups - an approved
    # person LEAVES them (CA000 leaves out the all-users groups). The approval stops while one of them is ON and asks for MFA and no policy
    # that is ON asks one of these groups for MFA (report-only and off do not count). Not read = stop (fail closed).
    $excl = [System.Collections.Generic.List[object]]::new(); $mfaIn = [System.Collections.Generic.List[string]]::new(); $exclRead = $true
    if ($ids.Count) {
        $j = ConvertTo-Json -InputObject @($ids) -Compress
        try {
            foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j } -Query "SELECT CONVERT(NVARCHAR(40), p.PolicyId) AS Id, p.DisplayName, p.State, p.BodyJson FROM eps.CaPolicy p WHERE p.BodyJson IS NOT NULL AND ISJSON(p.BodyJson) = 1 AND (EXISTS (SELECT 1 FROM OPENJSON(p.BodyJson, '$.conditions.users.excludeGroups') g WHERE LOWER(g.value) IN (SELECT LOWER(value) FROM OPENJSON(@j))) OR EXISTS (SELECT 1 FROM OPENJSON(p.BodyJson, '$.conditions.users.includeGroups') g WHERE LOWER(g.value) IN (SELECT LOWER(value) FROM OPENJSON(@j))))")) {
                $b = try { "$($r.BodyJson)" | ConvertFrom-Json } catch { $null }; if (-not $b) { $exclRead = $false; continue }
                $hit = { param($list) @(@($list) | Where-Object { $ids -contains "$_".ToLowerInvariant() }).Count }
                $mfa = [bool]((@(@($b.grantControls.builtInControls) | ForEach-Object { "$_".ToLowerInvariant() }) -contains 'mfa') -or $b.grantControls.authenticationStrength)
                $st = if ($r.State -is [DBNull]) { '' } else { "$($r.State)" }
                if (& $hit $b.conditions.users.excludeGroups) { $excl.Add([ordered]@{ name = "$($r.DisplayName)"; state = $st; mfa = $mfa }) }
                if ((& $hit $b.conditions.users.includeGroups) -and $mfa -and $st -eq 'enabled') { $mfaIn.Add("$($r.DisplayName)") }
            }
        } catch { $exclRead = $false }
    }
    $excluding = @($excl | Sort-Object { "$($_.name)" })
    $risky = @($excluding | Where-Object { $_.state -eq 'enabled' -and $_.mfa })
    $stop = if (-not $exclRead) { 'Not possible now: the policies that leave these groups out could not be read. Try again after the next read of your policies.' }
            elseif ($risky.Count -and -not $mfaIn.Count) { "Not possible now: $($risky.Count) $(if ($risky.Count -eq 1) { 'policy that is on and asks for MFA leaves' } else { 'policies that are on and ask for MFA leave' }) these groups out ($(@($risky | Select-Object -First 5 | ForEach-Object { $_.name }) -join ', ')). The users you approve would leave $(if ($risky.Count -eq 1) { 'it' } else { 'them' }), and no policy that is on asks these groups for MFA. Switch on an MFA policy for these groups first; report-only does not count." }
    # the hash binds the approval to exactly what was shown: the groups, the count, the excluding policies and their state
    $exp = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(((@($groups | ForEach-Object { "$($_.name)|$($_.objectId)|$($_.after)" }) -join "`n") + "`n#" + "$n" + "`n!" + ((@($excluding | ForEach-Object { "$($_.name)|$($_.state)|$($_.mfa)" }) -join "`n")) + "`n+" + (@($mfaIn) -join '|'))))).Substring(0, 16).ToLowerInvariant()
    @{ Approved = [bool]$ap; Approval = $ap; Groups = @($groups); Users = @($users); UserCount = $n; Policies = $policies; Excluding = $excluding; MfaIncluding = @($mfaIn); Stop = $stop; Expected = $exp }
}

function Test-EpsNonManagedAffected {
    # PURE. 2.1.138: one rule for the mail, Home and Groups - such a group is in THIS tenant and it has such users (a count that could not be
    # read counts as "may have"); not once it is approved
    param($Preview)
    [bool]($Preview -and -not $Preview.Approved -and @($Preview.Groups | Where-Object { $_.inTenant }).Count -and ($null -eq $Preview.UserCount -or [int]$Preview.UserCount -gt 0))
}

function Get-EpsNonManagedUsersText {
    # PURE. Who it is about, in plain words ($null = the count could not be read)
    param($Count)
    if ($null -eq $Count) { 'Users in your tenant may have a tag for non-managed users.' } elseif ([int]$Count -eq 1) { '1 user in your tenant has a tag for non-managed users.' } else { "$Count users in your tenant have a tag for non-managed users." }
}

function Get-EpsNonManagedNotice {
    # SQL READ. The PRIVATE notice's counts (Home through Get Started's cached state, Get Started, Groups): $null when the install is not
    # affected (Test-EpsNonManagedAffected, the mail's rule); else @{ groups; users; policies; text } - the mail's words
    param([Parameter(Mandatory)][string]$ConnectionString)
    if (-not (Test-EpsNonManagedOpen)) { return $null }
    try {
        if (Get-EpsNonManagedApproval -ConnectionString $ConnectionString) { return $null }
        $p = Get-EpsNonManagedPreview -ConnectionString $ConnectionString -Top 0
        if (-not (Test-EpsNonManagedAffected -Preview $p)) { return $null }
        $pc = @($p.Policies).Count
        [ordered]@{ groups = @($p.Groups | Where-Object { $_.inTenant }).Count; users = $p.UserCount; policies = $pc
            text = "$(Get-EpsNonManagedUsersText $p.UserCount) Your all-users and non-managed groups do not include them$(if ($pc) { ", so the policies and assignments that use these groups ($pc) do not reach them through these groups" }). You decide whether they should. Nothing changes until a SuperAdmin approves it on Conditional Access > Groups." }
    } catch { $null }
}

function Get-EpsGroupDefaults {
    if ($script:EpsGroupDefaultsCache) { return $script:EpsGroupDefaultsCache }
    $readDefaults = { Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'onboarding\groups.json') -Raw | ConvertFrom-Json -AsHashtable }
    # 2.1.150: in the web app ONE copy for all its workers (EPS-SqlStore.ps1 Get-EpsSharedRead)
    $script:EpsGroupDefaultsCache = if ($global:EpsWebShared -is [System.Collections.IDictionary]) { Get-EpsSharedRead -SharedKey 'groups.defaults' -SharedBuild $readDefaults } else { & $readDefaults }
    $script:EpsGroupDefaultsCache
}

function ConvertTo-EpsGroupRuleText {
    # a membership rule as compared: whitespace folded (v1's own rules carry double spaces)
    param([string]$Rule)
    ("$Rule" -replace '\s+', ' ').Trim()
}

function Get-EpsGroupMailNickname {
    # v1's EntraGroup -AutomaticMailNickname: the name without spaces; longer than 64 = the first 50 + a random number
    param([Parameter(Mandatory)][string]$Name)
    $n = $Name.Replace(' ', '')
    if ($n.Length -gt 64) { $n = $n.Substring(0, 50) + (Get-Random -Minimum 100000 -Maximum 10000000) }
    $n
}

function Get-EpsPilotStageRule {
    <#
      PURE. The dynamic pilot group's rule and processing for a policy stage, as v1's CAnnn.ps1 sets them (Pilot1 / 2 / 3
      widen _pilot1.._pilot3, Prod pauses the rule): @{ Rule; Processing; Stage }. -Pilot = groups.json templates.<id>.pilotDynamic.
    #>
    param($Pilot, [string]$Stage)
    $r = $Pilot.rules
    $s = switch ($Stage) { 'Pilot2' { 'Pilot2' } 'Pilot3' { 'Pilot3' } 'Prod' { 'Prod' } default { 'Pilot1' } }
    $rule = switch ($s) { 'Pilot2' { $r.Pilot2 } { $_ -in 'Pilot3', 'Prod' } { $r.Pilot3 } default { $(if ($r.Pilot1) { $r.Pilot1 } else { $r.Initial }) } }
    @{ Rule = $rule; Processing = $(if ($s -eq 'Prod' -and "$($Pilot.prod)" -eq 'Paused') { 'Paused' } else { 'On' }); Stage = $s }
}

function Get-EpsCustomPilotRule {
    <#
      PURE (GROUPS-ACTIONS). A dynamic pilot group whose rule the operator set: that rule is its Pilot1 base, and a stage
      widens it as v1 widens its own (CAnnn.ps1): every "(<attribute> -contains "_pilot1")" in it becomes "_pilot1 or
      _pilot2" at Pilot2 and "_pilot1 or _pilot2 or _pilot3" at Pilot3 / Prod; Prod pauses the rule when v1 pauses it. A
      custom rule without a "_pilot1" clause is kept as it is at every stage (only the pause at Prod applies).
      @{ Rule; Processing; Stage; Widened }.
    #>
    param([Parameter(Mandatory)][string]$Rule, [string]$Stage, [string]$ProdProcessing = 'Paused')
    $s = switch ($Stage) { 'Pilot2' { 'Pilot2' } 'Pilot3' { 'Pilot3' } 'Prod' { 'Prod' } default { 'Pilot1' } }
    $levels = switch ($s) { 'Pilot2' { 2 } { $_ -in 'Pilot3', 'Prod' } { 3 } default { 1 } }
    $rx = '\(\s*(user\.\w+)\s+-contains\s+"_pilot1"\s*\)'
    $widened = [regex]::IsMatch($Rule, $rx)
    $out = if ($levels -gt 1 -and $widened) {
        [regex]::Replace($Rule, $rx, { param($m) $a = $m.Groups[1].Value; '(' + ((1..$levels | ForEach-Object { "($a -contains `"_pilot$_`")" }) -join ' or ') + ')' })
    } else { $Rule }
    @{ Rule = $out; Processing = $(if ($s -eq 'Prod' -and "$ProdProcessing" -eq 'Paused') { 'Paused' } else { 'On' }); Stage = $s; Widened = $widened }
}

function Get-EpsGroupRuleOverrides {
    # GROUPS-ACTIONS: the rules the operator set (eps.GroupRuleOverride): name -> @{ rule; by; at; reason }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $o = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, MembershipRule, SetBy, Reason, SetAtUtc FROM eps.GroupRuleOverride')) {
        $o["$($r.Name)"] = @{ rule = "$($r.MembershipRule)"; by = "$($r.SetBy)"; at = $r.SetAtUtc; reason = $(if ($r.Reason -is [DBNull]) { '' } else { "$($r.Reason)" }) }
    }
    $o
}

function Get-EpsManagedGroups {
    <#
      Every group EntraPolicySuite manages, from SQL + the shipped data (no Graph): @{ Method; Groups (ordered name -> def);
      AdminUnits (Target / Pilot / Exclude -> @{ name; description }); InUse (template id -> stage) }.
      def = @{ name; kind (breakglass | sspr | target | pilot | exclude); assignment (Dynamic | Assigned); description; rule;
               processing (On | Paused, dynamic); au (Target | Pilot | Exclude); templates; role; level (assigned pilot 1-3) }
      -Templates adds templates that are not adopted (a deploy); by default: the templates of the adopted policies.
      2.1.135 D9 (DESIGN §15.2): with CA.GroupType chosen, only the target groups the chosen and adopted templates need (plus
      break-glass and SSPR) - the others are NotNeeded ("not needed - not made"); a target group that is in the tenant stays managed.
      Under EPS-assigned (and no Manual_* method) a template's target and pilot group is its definition's EPS-filled Assigned group
      (eps = $true, definitionId; made through the EPS: tag and the EPS_ prefix); the break-glass and SSPR groups stay Entra dynamic.
      A new group gets the EPS_ name; an existing one keeps its name. Not chosen = exactly as before.
      -NoNonManaged (e8f81315 A): the rules as shipped, even after the approval (the approval's own preview compares them).
      def also: eps; definitionId; newName ($true = the EPS_ name of a group not made yet); wanted ($true = 2.1.146, a group under the new names).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Templates = @(), [string]$Method, [switch]$NoNonManaged,
          # 2.1.146: -Names = the groups asked for by name; under the new names a definition's group asked for so is managed too, also before it is made
          [string[]]$Names = @(),
          [string]$GroupType)   # 2.1.148: the groups of THIS mode (prepared before a switch), else the one chosen
    $d = Get-EpsGroupDefaults; $cat = Get-EpsCaTemplateCatalog
    $gt = if (ConvertTo-EpsGroupType $GroupType) { ConvertTo-EpsGroupType $GroupType } else { Get-EpsGroupType -ConnectionString $ConnectionString }
    if (-not $PSBoundParameters.ContainsKey('Method')) { $Method = Get-EpsGroupMethodFor -Method "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupTargetingMethod' -Default '')" -GroupType $gt }
    $epsFilled = ($gt -eq 'EpsAssigned' -and $Method -eq 'Dynamic_Using_Tags')
    $st0 = if ($gt) { Get-EpsManagedGroupState -ConnectionString $ConnectionString } else { @{} }
    # 2.1.146 (DESIGN §15.2b): once a person chose the names AND the type, a NEW policy's groups are the ones with the chosen prefix and type,
    # also while an old v1 group of that role is in the tenant. Policies that are not under the new names keep the groups they run on.
    # Not chosen = exactly as before
    $adRows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT a.TemplateId, a.DisplayName, JSON_VALUE(p.ReviewJson, '$.stage') AS Stage FROM eps.CaAdoption a LEFT JOIN eps.CaPolicy p ON p.PolicyId = a.PolicyId WHERE a.Status = 'Adopted' AND a.TemplateId IS NOT NULL")
    $newNames = [bool]($gt -and (Get-Command Get-EpsNameRoot -ErrorAction SilentlyContinue) -and (Get-EpsNameRoot -ConnectionString $ConnectionString).Chosen)
    $newRows = @(); $askedT = @($Templates | Where-Object { $_ })
    if ($newNames) { $newRows = @($adRows | Where-Object { (Split-EpsCaPolicyName "$($_.DisplayName)").Prefix }); $adRows = @($adRows | Where-Object { -not (Split-EpsCaPolicyName "$($_.DisplayName)").Prefix }); $Templates = @() }
    # 2.1.150 (owner 2026-12-17: "also missing lots of group in the view"): EPS_ counts as chosen from day one, so the policies a person ticked in
    # Get Started (CA.ManagedTemplates) keep their groups in the list, as before 2.1.148
    if ($newNames) { $askedT = @(@($askedT) + @((Get-EpsCaManagedTemplates -ConnectionString $ConnectionString).Chosen) | Where-Object { $_ } | Select-Object -Unique) }
    # GROUP-SAME-NAME-1: several groups with the name = not "missing" (else a new EPS_ group would be made next to them)
    $foundOf = { param($n) $s = $st0[$n]; if (-not $s -or $s.Found -is [DBNull] -or $null -eq $s.Found -or (Get-EpsSameNameWhy $s)) { $null } else { [bool]$s.Found } }
    $need = $null; $notNeeded = [System.Collections.Generic.List[object]]::new()
    if ($newNames) { $need = @() }   # an old-name group is only listed while it is in the tenant - never made
    elseif ($gt) { $mt = Get-EpsCaManagedTemplates -ConnectionString $ConnectionString; $need = @(Get-EpsCaTemplateRoles -TemplateIds (@($mt.All) + @($Templates)) -Catalog $cat) }
    $groups = [ordered]@{}
    $add = { param($def) if ($def.name -and -not $groups.Contains($def.name)) { $groups[$def.name] = $def } elseif ($def.name) { $groups[$def.name].templates = @(@($groups[$def.name].templates) + @($def.templates) | Select-Object -Unique) } }
    # the administrative units: the customer's (v1 import) first, v1's names otherwise
    $aus = [ordered]@{}; foreach ($k in 'Target', 'Pilot', 'Exclude') { $aus[$k] = @{ name = "$($d.adminUnits[$k].name)"; description = "$($d.adminUnits[$k].description)" } }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DisplayName, Purpose, Description FROM eps.AdminUnit')) { if ($aus.Contains("$($r.Purpose)")) { $aus["$($r.Purpose)"] = @{ name = "$($r.DisplayName)"; description = $(if ($r.Description -is [DBNull]) { '' } else { "$($r.Description)" }) } } }
    # the break-glass group: always, dynamic (E-CM L159-188)
    if (-not $newNames -or $adRows.Count -or (& $foundOf $d.breakGlass.name) -eq $true) { & $add @{ name = $d.breakGlass.name; kind = 'breakglass'; assignment = 'Dynamic'; description = $d.breakGlass.description; rule = $d.breakGlass.rule; processing = 'On'; au = 'Target'; templates = @(); role = $cat.breakGlassGroupRole } }
    # the target groups of the targeting method (E-CM L400-428), the customer's imported definitions first
    # 2.1.133 (review A LOW): an old-config role (Users_Non_Managed_*) is read as the library's (ConvertTo-EpsTargetGroupRole) - the
    # imported group stays in the catalog; a row of the new name wins over an old-name row
    $imp = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DisplayName, VariableName, Assignment, Description, GroupQuery FROM eps.TargetGroup')) {
        $ik = "$($r.Assignment)|$(ConvertTo-EpsTargetGroupRole "$($r.VariableName)")"
        if (-not $imp.ContainsKey($ik) -or -not (Test-EpsTargetGroupOldRole "$($r.VariableName)")) { $imp[$ik] = $r } }
    $kinds = switch -Wildcard ($Method) { 'Dynamic_Using_Tags' { @('Dynamic') } 'Manual_*' { @('Assigned') } default { @() } }
    $nv = { param($a, $b) if ($null -ne $a -and $a -isnot [DBNull] -and "$a") { "$a" } else { $b } }
    # D9: the target roles' groups found by their definition (role = definition id), the v1 / imported name with its last read
    $dir = @{}
    if ($gt -and $Method -eq 'Dynamic_Using_Tags') {
        $v1 = @{}; foreach ($g in @($d.targetGroups.Dynamic)) { $i = $imp["Dynamic|$($g.role)"]; $n0 = (& $nv $i.DisplayName $g.name); $v1["$($g.role)"] = @{ Name = $n0; Found = (& $foundOf $n0) } }
        $dir = Get-EpsGroupDirectory -ConnectionString $ConnectionString -Ids @($v1.Keys) -V1 $v1
    }
    foreach ($k in $kinds) {
        foreach ($g in @($d.targetGroups[$k])) {
            $i = $imp["$k|$($g.role)"]
            $kind = if ($g.role -eq $cat.breakGlassGroupRole) { 'breakglass' } elseif ($g.role -eq 'SSPR_All') { 'sspr' } else { 'target' }
            $v1n = (& $nv $i.DisplayName $g.name)
            $x = $dir["$($g.role)"]
            if ($newNames -and $kind -ne 'target' -and (& $foundOf $v1n) -ne $true) { continue }
            # D9 "only the groups that are needed": a target role no chosen / adopted template names is not made - unless its group is
            # in the tenant already (nothing EPS managed before is dropped)
            if ($null -ne $need -and $kind -eq 'target' -and $need -notcontains "$($g.role)") {
                $dynIn = (& $foundOf $v1n) -eq $true -or ($x -and $x.DynamicObjectId)
                $epsIn = [bool]($x -and $x.EpsExists)
                if (-not $dynIn -and -not $epsIn -and $newNames) { continue }
                if (-not $dynIn -and -not $epsIn) { $notNeeded.Add([ordered]@{ role = "$($g.role)"; name = $(if ($epsFilled -and $x -and $x.Eps) { $x.Eps } elseif ($x -and $x.Dynamic) { $x.Dynamic } else { $v1n }); description = "$($g.description)" }); continue }
                # not needed, but in the tenant: kept managed as it is - no new group is made for it (only the ones that exist)
                if ($dynIn) { & $add @{ name = $(if ($x -and $x.Dynamic) { $x.Dynamic } else { $v1n }); kind = 'target'; assignment = $k; description = (& $nv $i.Description $g.description); rule = $(if ($k -eq 'Dynamic') { & $nv $i.GroupQuery $g.rule }); processing = $(if ($k -eq 'Dynamic') { 'On' }); au = 'Target'; templates = @(); role = $g.role } }
                if ($epsIn) { & $add @{ name = $x.Eps; kind = 'target'; assignment = 'Assigned'; description = $g.description; au = 'Target'; templates = @(); role = $g.role; eps = $true; definitionId = "$($g.role)"; newName = $false } }
                continue
            }
            if (($kind -eq 'target' -or ($kind -eq 'breakglass' -and $k -eq 'Dynamic')) -and $x -and $x.Eps -and $epsFilled) {
                # EPS-assigned: the definition's EPS-filled group (the EPS: tag makes it EPS's; the membership engine fills it) - 2.1.150 BG-LIST-FILL-1: the break-glass group too (filled from the break-glass list)
                & $add @{ name = $x.Eps; kind = $kind; assignment = 'Assigned'; description = $(if ($x.EpsExists) { $g.description } else { "EPS:$($g.role) - $(if ($x.Purpose) { $x.Purpose } else { $g.description })" }); au = 'Target'; templates = @(); role = $g.role; eps = $true; definitionId = "$($g.role)"; newName = (-not $x.EpsExists) }
                # its Entra dynamic group stays managed while it is in the tenant (an existing install moving over keeps it until a person moves the policies)
                if ($k -eq 'Dynamic' -and ((& $foundOf $v1n) -eq $true -or $x.DynamicObjectId)) { & $add @{ name = $x.Dynamic; kind = $kind; assignment = 'Dynamic'; description = (& $nv $i.Description $g.description); rule = (& $nv $i.GroupQuery $g.rule); processing = 'On'; au = 'Target'; templates = @(); role = $g.role } }
                continue
            }
            $nm = if ($kind -eq 'target' -and $x -and $x.Dynamic) { $x.Dynamic } else { $v1n }
            $newN = [bool]($kind -eq 'target' -and $x -and $x.DynamicNew)
            & $add @{ name = $nm; kind = $kind; assignment = $k
                      description = $(if ($newN) { "EPS:$($g.role) - $(if ($x.Purpose) { $x.Purpose } else { $g.description })" } else { (& $nv $i.Description $g.description) }); rule = $(if ($k -eq 'Dynamic') { & $nv $i.GroupQuery $g.rule }); processing = $(if ($k -eq 'Dynamic') { 'On' }); au = 'Target'; templates = @(); role = $g.role
                      definitionId = $(if ($newN) { "$($g.role)" }); newName = $newN }
        }
    }
    # the SSPR registration group (dynamic, v1's locked config) - checked by Get started whatever the method
    $ss = @($d.targetGroups.Dynamic | Where-Object { $_.role -eq 'SSPR_All' })[0]
    if ($ss) { $i = $imp["Dynamic|SSPR_All"]; if ($newNames -and (& $foundOf $(if ($i) { "$($i.DisplayName)" } else { $ss.name })) -ne $true) { $ss = $null } }
    if ($ss) { & $add @{ name = $(if ($i) { "$($i.DisplayName)" } else { $ss.name }); kind = 'sspr'; assignment = 'Dynamic'; description = $ss.description; rule = $(if ($i -and $i.GroupQuery -isnot [DBNull] -and "$($i.GroupQuery)") { "$($i.GroupQuery)" } else { $ss.rule }); processing = 'On'; au = 'Target'; templates = @(); role = 'SSPR_All' } }
    # the per-policy groups of the templates in use (CAnnn.ps1 -Mode Initial_Setup), the dynamic pilot rule by the stage
    $inUse = [ordered]@{}
    $order = @{ Initial = 0; Pilot1 = 1; Pilot2 = 2; Pilot3 = 3; Prod = 4; Custom = 0 }
    foreach ($r in $adRows) {
        $id = "$($r.TemplateId)"; $st = if ($r.Stage -is [DBNull] -or -not "$($r.Stage)") { 'Initial' } else { "$($r.Stage)" }
        if (-not $inUse.Contains($id) -or $order[$st] -gt $order[$inUse[$id]]) { $inUse[$id] = $st }
    }
    foreach ($t in $Templates) { if ($t -and -not $inUse.Contains($t)) { $inUse[$t] = 'Initial' } }
    # D9: the per-policy groups found by their definition too (<CAnnn>_Excluded, <CAnnn>_Pilot) - a new one gets the EPS_ name
    $pdir = @{}
    if ($gt -and @($inUse.Keys).Count) {
        $pv1 = @{}
        foreach ($id in @($inUse.Keys)) {
            $tg0 = $d.templates[$id]; $lib0 = $cat.ById[$id]
            $exn = if ($tg0.exclude) { "$($tg0.exclude.name)" } else { "$($lib0.groups.exclude)" }
            if ($exn) { $pv1["$($id)_Excluded"] = @{ Name = $exn; Found = (& $foundOf $exn) } }
            $pdn = if ($tg0.pilotDynamic) { "$($tg0.pilotDynamic.name)" } else { "$(@($lib0.groups.pilot.Dynamic_Using_Tags)[0])" }
            if ($pdn) { $pv1["$($id)_Pilot"] = @{ Name = $pdn; Found = (& $foundOf $pdn) } }
        }
        $pdir = Get-EpsGroupDirectory -ConnectionString $ConnectionString -Ids @($pv1.Keys) -V1 $pv1
        # an exclude group has one type (Assigned, filled by a person): its own name is the v1 one while that is there, else the EPS_ one
        foreach ($k in @($pv1.Keys | Where-Object { $_ -like '*_Excluded' })) {
            $x = $pdir[$k]; $v = $pv1[$k]
            $pdir[$k].Exclude = Resolve-EpsGroupNameFor -SnapName $(if ($x.EpsExists) { $x.Eps }) -V1Name $v.Name -V1Found $v.Found -BuildName $(if ($v.Found -eq $false) { $x.Eps })
        }
    }
    $pilotStages = if ($epsFilled -and (Get-Command Get-EpsGroupPilotStages -ErrorAction SilentlyContinue)) { Get-EpsGroupPilotStages -ConnectionString $ConnectionString } else { @{} }
    foreach ($id in $inUse.Keys) {
        $tg = $d.templates[$id]; $lib = $cat.ById[$id]
        if (-not $tg -and -not $lib) { continue }
        $ex = if ($tg.exclude) { $tg.exclude } else { @{ name = "$($lib.groups.exclude)"; description = "Excluded Users for Policy $($lib.name)" } }
        $xe = $pdir["$($id)_Excluded"]
        if ($xe -and $xe.Exclude -and $xe.Exclude -ne $ex.name) { & $add @{ name = $xe.Exclude; kind = 'exclude'; assignment = 'Assigned'; description = "EPS:$($id)_Excluded - $($ex.description)"; au = 'Exclude'; templates = @($id); definitionId = "$($id)_Excluded"; newName = (-not $xe.EpsExists) } }
        else { & $add @{ name = $ex.name; kind = 'exclude'; assignment = 'Assigned'; description = $ex.description; au = 'Exclude'; templates = @($id) } }
        $xp = $pdir["$($id)_Pilot"]
        if ($epsFilled -and $xp -and $xp.Eps -and (-not $newNames -or $xp.EpsExists)) {
            # EPS-assigned: the policy's pilot group is EPS-filled; its stage is the one the stage move stored (D9) - never read from a name
            # or an Entra dynamic group's rule
            & $add @{ name = $xp.Eps; kind = 'pilot'; assignment = 'Assigned'; description = $(if ($xp.EpsExists) { "Pilot Users for $id" } else { "EPS:$($id)_Pilot - Pilot Users for $id" }); au = 'Pilot'; templates = @($id); eps = $true; definitionId = "$($id)_Pilot"; newName = (-not $xp.EpsExists)
                      stage = $(if ($pilotStages["$($id)_Pilot"]) { $pilotStages["$($id)_Pilot"] } else { $inUse[$id] }) }
            continue
        }
        if ($Method -eq 'Dynamic_Using_Tags') {
            $pd = $tg.pilotDynamic
            $pn = if ($pd) { $pd.name } else { @($lib.groups.pilot.Dynamic_Using_Tags)[0] }
            $pNew = [bool]($xp -and $xp.DynamicNew); if ($xp -and $xp.Dynamic) { $pn = $xp.Dynamic }   # D9: found by its definition; a new one gets the EPS_ name
            $sr = if ($pd) { Get-EpsPilotStageRule -Pilot $pd -Stage $inUse[$id] } else { @{ Rule = $null; Processing = 'On'; Stage = $inUse[$id] } }
            & $add @{ name = $pn; kind = 'pilot'; assignment = 'Dynamic'; description = $(if ($pNew) { "EPS:$($id)_Pilot - Pilot Users for $id" } elseif ($pd) { $pd.description } else { "Pilot Users for $pn" }); rule = $sr.Rule; processing = $sr.Processing; stage = $sr.Stage; au = 'Pilot'; templates = @($id); definitionId = $(if ($pNew) { "$($id)_Pilot" }); newName = $pNew }
        } elseif ($Method -like 'Manual_*') {
            $pa = $tg.pilotAssigned[$Method]
            $names = if ($pa) { @($pa.names) } else { @($lib.groups.pilot[$Method]) }
            for ($l = 0; $l -lt $names.Count; $l++) { & $add @{ name = $names[$l]; kind = 'pilot'; assignment = 'Assigned'; description = $(if ($pa) { $pa.description } else { "Pilot Users for $($names[$l])" }); au = 'Pilot'; templates = @($id); level = $l + 1 } }
        }
    }
    if ($newNames) {
        # 2.1.146: the groups of the policies under the new names and of the templates being deployed (-Templates); a role's group an existing
        # policy needs and that is nowhere in the tenant (its next stage); and every other new-name group that is in the tenant
        $stageOf = @{}; $rootNow = (Get-EpsNameRoot -ConnectionString $ConnectionString).Root
        foreach ($r in $newRows) { if ((Split-EpsCaPolicyName "$($r.DisplayName)").Prefix -ine $rootNow) { continue }; $id = "$($r.TemplateId)"; $s1 = if ($r.Stage -is [DBNull] -or -not "$($r.Stage)") { 'Initial' } else { "$($r.Stage)" }; if (-not $stageOf[$id] -or $order[$s1] -gt $order[$stageOf[$id]]) { $stageOf[$id] = $s1 } }
        foreach ($id in $askedT) { if (-not $stageOf[$id]) { $stageOf[$id] = 'Initial' } }
        $wantT = @{}   # definition id -> the templates that need it
        $use = { param($defId, $t) $wantT[$defId] = @(@($wantT[$defId]) + @($t) | Where-Object { $_ } | Select-Object -Unique) }
        foreach ($id in @($stageOf.Keys)) { $tl = $cat.ById[$id]; if (-not $tl) { continue }; foreach ($n1 in @(Get-EpsCaTemplateNeeds -Template $tl -Catalog $cat)) { & $use $n1.DefinitionId $id }; foreach ($r1 in @(Get-EpsCaTemplateRoles -TemplateIds @($id) -Catalog $cat)) { & $use $r1 $id } }
        foreach ($r1 in @(Get-EpsCaTemplateRoles -TemplateIds @($adRows | ForEach-Object { "$($_.TemplateId)" }) -Catalog $cat)) { $x1 = $dir[$r1]; if ($x1 -and -not $x1.DynamicObjectId -and -not $x1.EpsExists -and (& $foundOf "$(@($d.targetGroups.Dynamic | Where-Object { $_.role -eq $r1 })[0].name)") -eq $false) { & $use $r1 $null; if (-not $wantT.ContainsKey($r1)) { $wantT[$r1] = @() } } }
        $allIds = @(@($cat.groupRoles.Keys) + @($cat.templates | ForEach-Object { "$($_.id)_Pilot"; "$($_.id)_Excluded" }))
        $wg = Get-EpsWantedGroups -ConnectionString $ConnectionString -Ids $allIds -GroupType $gt
        $stg = Get-EpsGroupPilotStages -ConnectionString $ConnectionString
        foreach ($id in $allIds) {
            $w = $wg[$id]; if (-not $w -or -not $w.Name) { continue }
            if (-not $wantT.ContainsKey($id) -and (& $foundOf $w.Name) -ne $true -and $Names -notcontains $w.Name) { continue }
            $tid = if ($id -match '^(CA\d{3})_(Pilot|Excluded)$') { $Matches[1] } else { '' }
            $kind = if ($id -like '*_Pilot') { 'pilot' } elseif ($id -like '*_Excluded') { 'exclude' } elseif ($id -eq $cat.breakGlassGroupRole) { 'breakglass' } elseif ($id -eq 'SSPR_All') { 'sspr' } else { 'target' }
            $def = @{ name = $w.Name; kind = $kind; assignment = $w.Type; description = "EPS:$id - $($w.Purpose)"; au = $(switch ($kind) { 'pilot' { 'Pilot' } 'exclude' { 'Exclude' } default { 'Target' } })
                      templates = @(if ($tid) { $tid } else { @($wantT[$id]) }); definitionId = $id; newName = ((& $foundOf $w.Name) -ne $true); wanted = $true }
            if ($tid) { $def.templates = @($tid) } else { $def.role = $id }
            if ($kind -in 'pilot', 'target' -and $w.Type -eq 'Assigned') { $def.eps = $true }
            if ($kind -eq 'pilot') { $def.stage = if ($stageOf[$tid] -and $stageOf[$tid] -notin 'Initial', 'Custom') { $stageOf[$tid] } elseif ($w.Type -eq 'Assigned' -and $stg[$id] -and -not $def.newName) { $stg[$id] } else { 'Pilot1' } }
            if ($w.Type -eq 'Dynamic') {
                $def.processing = 'On'
                $def.rule = if ($kind -eq 'breakglass') { $d.breakGlass.rule } elseif ($kind -eq 'pilot' -and $d.templates[$tid].pilotDynamic) { $sr = Get-EpsPilotStageRule -Pilot $d.templates[$tid].pilotDynamic -Stage $def.stage; $def.processing = $sr.Processing; $sr.Rule } else { "$(@($d.targetGroups.Dynamic | Where-Object { $_.role -eq $id })[0].rule)" }
                if (-not "$($def.rule)") { $def.rule = try { "$((New-EpsTgtRule -Definition $w.Definition).Rule)" } catch { '' } }
            }
            & $add $def
        }
        # what an earlier root made stays listed and managed while it is in the tenant (its policies keep it); nothing more is made under it
        foreach ($or in @($script:EpsCaNameRoots | Where-Object { $_ -ine $rootNow })) {
            $so = @{}; foreach ($r in @($newRows | Where-Object { (Split-EpsCaPolicyName "$($_.DisplayName)").Prefix -ieq $or })) { $s1 = if ($r.Stage -is [DBNull] -or -not "$($r.Stage)") { 'Initial' } else { "$($r.Stage)" }; if (-not $so["$($r.TemplateId)"] -or $order[$s1] -gt $order[$so["$($r.TemplateId)"]]) { $so["$($r.TemplateId)"] = $s1 }; if (-not $inUse.Contains("$($r.TemplateId)")) { $inUse["$($r.TemplateId)"] = $s1 } }
            foreach ($id in $allIds) {
                $w = $wg[$id]; if (-not $w) { continue }
                $tid = if ($id -match '^(CA\d{3})_(Pilot|Excluded)$') { $Matches[1] } else { '' }
                foreach ($t in 'Dynamic', 'Assigned') {
                    $nm0 = "$(if ($t -eq 'Dynamic') { $w.DynamicName } else { $w.AssignedName })"; if (-not $nm0.StartsWith($rootNow, [StringComparison]::OrdinalIgnoreCase)) { continue }
                    $nm = "$or$($nm0.Substring($rootNow.Length))"; if ($groups.Contains($nm) -or (& $foundOf $nm) -ne $true) { continue }
                    $kind = if ($id -like '*_Pilot') { 'pilot' } elseif ($id -like '*_Excluded') { 'exclude' } elseif ($id -eq $cat.breakGlassGroupRole) { 'breakglass' } elseif ($id -eq 'SSPR_All') { 'sspr' } else { 'target' }
                    $def = @{ name = $nm; kind = $kind; assignment = $t; description = "EPS:$id - $($w.Purpose)"; au = $(switch ($kind) { 'pilot' { 'Pilot' } 'exclude' { 'Exclude' } default { 'Target' } }); templates = @(if ($tid) { $tid }); definitionId = $id; newName = $false; wanted = $true }
                    if (-not $tid) { $def.role = $id }
                    if ($kind -in 'pilot', 'target' -and $t -eq 'Assigned') { $def.eps = $true }
                    if ($kind -eq 'pilot') { $def.stage = if ($so[$tid] -and $so[$tid] -notin 'Initial', 'Custom') { $so[$tid] } else { 'Pilot1' } }
                    if ($t -eq 'Dynamic') {
                        $def.processing = 'On'
                        $def.rule = if ($kind -eq 'breakglass') { $d.breakGlass.rule } elseif ($kind -eq 'pilot' -and $d.templates[$tid].pilotDynamic) { $sr = Get-EpsPilotStageRule -Pilot $d.templates[$tid].pilotDynamic -Stage $def.stage; $def.processing = $sr.Processing; $sr.Rule } else { "$(@($d.targetGroups.Dynamic | Where-Object { $_.role -eq $id })[0].rule)" }
                        if (-not "$($def.rule)") { $def.rule = try { "$((New-EpsTgtRule -Definition $w.Definition).Rule)" } catch { '' } }
                    }
                    & $add $def
                }
            }
        }
        foreach ($id in @($stageOf.Keys)) { if (-not $inUse.Contains($id)) { $inUse[$id] = $stageOf[$id] } }
    }
    # 2.1.135 e8f81315 A: the all-users / non-managed rules with the values the tagging writes - ONLY after this install's SuperAdmin
    # approved it (before that the rules stay as shipped: no "rule differs", no Set rule, nothing widens)
    if (-not $NoNonManaged -and (Get-EpsNonManagedApproval -ConnectionString $ConnectionString)) {
        foreach ($g in @($groups.Values)) { if ($g.assignment -eq 'Dynamic' -and $g.kind -ne 'pilot' -and $g.rule) { $nr = ConvertTo-EpsNonManagedRule -Rule "$($g.rule)"; if ($nr -cne "$($g.rule)") { $g.rule = $nr; $g.nonManaged = $true } } }
    }
    # GROUPS-ACTIONS: a rule the operator set wins over v1's (v1Rule keeps v1's, for "back to v1's rule"); a dynamic pilot
    # group's custom rule is its Pilot1 base, widened for the policy's stage
    $ov = Get-EpsGroupRuleOverrides -ConnectionString $ConnectionString
    foreach ($n in @($ov.Keys)) {
        if (-not $groups.Contains($n) -or $groups[$n].assignment -ne 'Dynamic') { continue }
        $g = $groups[$n]; $g.v1Rule = $g.rule; $g.custom = $true; $g.customBy = $ov[$n].by; $g.customAt = $ov[$n].at; $g.customBase = $ov[$n].rule
        if ($g.kind -eq 'pilot') { $cr = Get-EpsCustomPilotRule -Rule $ov[$n].rule -Stage "$($g.stage)" -ProdProcessing $(if ("$($g.stage)" -eq 'Prod') { "$($g.processing)" } else { 'Paused' }); $g.rule = $cr.Rule; $g.processing = $cr.Processing }
        else { $g.rule = $ov[$n].rule }
    }
    @{ Method = $Method; Groups = $groups; AdminUnits = $aus; InUse = $inUse; GroupType = $gt; NotNeeded = @($notNeeded); WantedUnits = @(if ($newNames) { Get-EpsWantedUnits -ConnectionString $ConnectionString }) }   # 2.1.146: the units of the new-name groups
}

function Get-EpsSameNameWhy {
    # PURE. GROUP-SAME-NAME-1: '' , or why nothing is created or changed for a stored / read state whose name several groups (or
    # administrative units) have. Read from the row's Error (Get-EpsSameNameText) - so a row an older version stored as "missing"
    # counts too. The web app loads this file, not EPS-Graph.ps1: the sentence is written out here
    param($State)
    if ($State -and $State.Error -is [string] -and $State.Error -match '^\d+ (groups|administrative units) have this name') { "$($Matches[0]): keep one, delete the others in Microsoft Entra" } else { '' }
}

function Get-EpsManagedGroupState {
    # what the engine last read (eps.ManagedGroup): name -> row
    param([Parameter(Mandatory)][string]$ConnectionString)
    $s = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, ObjectId, Found, Dynamic, RuleInTenant, Processing, Members, AdminUnit, Error, CheckedAtUtc FROM eps.ManagedGroup')) { $s["$($r.Name)"] = $r }
    $s
}

function Read-EpsManagedGroupState {
    <#
      ENGINE (Graph GETs only): each named group as it is in the tenant, and the administrative units -> rows for
      eps.ManagedGroup: @{ Name; ObjectId; Found ($true / $false / $null); Dynamic; RuleInTenant; Processing; Members;
      AdminUnit (the AU it is in, by name; $null = not readable); Error }. AU rows are named 'au:<name>'.
      GROUP-SAME-NAME-1: several with one name = Found $null, Error "<n> groups have this name", and RuleInTenant = the JSON list of
      them (id, created, members; they have no ONE rule to show). -ConnectionString: a name the search does not find is also read
      by the object id its last create got (at most a day old) - a new group is never shown as missing.
    #>
    param([AllowEmptyCollection()][string[]]$Names = @(), $AdminUnits = @{}, [string]$ConnectionString)
    $marksOf = { param($kind, $ns) if (-not $ConnectionString -or -not @($ns).Count) { return @{} }; try { Get-EpsCreateMarks -ConnectionString $ConnectionString -Kind $kind -Names $ns } catch { @{} } }
    $sel = 'id,displayName,createdDateTime,groupTypes,membershipRule,membershipRuleProcessingState'
    $rows = [ordered]@{}
    $want = @($Names | Where-Object { $_ } | Select-Object -Unique)
    # GROUP-LONG-NAME-1: 15 names per question; a name over Graph's limit in its own. A question Graph refuses (400) is asked again one name
    # at a time, so one name never hides the others
    $one = { param($n1) try { @{ Ok = $true; Value = @(Get-EpsGroupsNamed -Name $n1 -Select $sel) } } catch { @{ Ok = $false; Error = (ConvertTo-EpsPlainReadError -Text (("$($_.Exception.Message)" -split '->')[-1]).Trim() -What $n1) } } }
    $long = @($want | Where-Object { $_.Length -gt $script:EpsGraphNameFilterMax }); $short = @($want | Where-Object { $_.Length -le $script:EpsGraphNameFilterMax })
    $parts = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $short.Count; $i += 15) { $parts.Add([string[]]@($short[$i..([Math]::Min($i + 14, $short.Count - 1))])) }
    foreach ($n in $long) { $parts.Add([string[]]@($n)) }
    foreach ($chunk in $parts) {
        $read = @{}
        if ($chunk.Count -eq 1 -and $chunk[0].Length -gt $script:EpsGraphNameFilterMax) { $read[$chunk[0]] = & $one $chunk[0] }
        else {
            $r0 = try { @{ Ok = $true; Value = @(Invoke-EpsGraph -Path "groups?`$filter=displayName in ($((@($chunk) | ForEach-Object { "'$($_.Replace("'", "''"))'" }) -join ','))&`$select=$sel" -All) } } catch { @{ Ok = $false; Bad = ([int]$_.Exception.Data['GraphStatus'] -eq 400); Error = (("$($_.Exception.Message)" -split '->')[-1]).Trim() } }
            foreach ($n in $chunk) { $read[$n] = if (-not $r0.Ok -and $r0.Bad) { & $one $n } else { $r0 } }
        }
        $marks = & $marksOf 'group' @($chunk | Where-Object { $n0 = $_; $read[$n0].Ok -and -not @($read[$n0].Value | Where-Object { "$($_.displayName)" -ceq $n0 }).Count })
        foreach ($n in $chunk) {
            $r = $read[$n]
            if (-not $r.Ok) { $rows[$n] = @{ Name = $n; Found = $null; Error = $r.Error }; continue }
            $hit = @($r.Value | Where-Object { "$($_.displayName)" -ceq $n })
            $mk = $marks[$n]
            # (2.1.159: just renamed to this name, and Microsoft still shows the name it had = it is there)
            if (-not $hit.Count -and $mk.Id -and $mk.AgeSeconds -lt 86400) { $hit = @($(try { Invoke-EpsGraph -Path "groups/$($mk.Id)?`$select=$sel" } catch { }) | Where-Object { $_ -and ("$($_.displayName)" -ceq $n -or "$($_.displayName)" -ceq (Get-EpsOtherOrderName -ConnectionString $ConnectionString -Name $n)) }) }
            if ($hit.Count -gt 1) {
                $same = @(foreach ($g in @($hit | Sort-Object { $_.createdDateTime } | Select-Object -First 20)) { $c = try { [int]"$(Invoke-EpsGraph -Path "groups/$($g.id)/members/`$count" -Eventual)" } catch { $null }; ConvertTo-EpsSameNameRow -Object $g -Members $c })
                $rows[$n] = @{ Name = $n; Found = $null; Error = (Get-EpsSameNameText -Count $hit.Count); RuleInTenant = (ConvertTo-Json -InputObject $same -Compress) }; continue
            }
            if (-not $hit.Count) { $rows[$n] = @{ Name = $n; Found = $false }; continue }
            $g = $hit[0]
            $c = try { [int]"$(Invoke-EpsGraph -Path "groups/$($g.id)/members/`$count" -Eventual)" } catch { $null }
            $rows[$n] = @{ Name = $n; ObjectId = "$($g.id)"; Found = $true; Dynamic = (@($g.groupTypes) -contains 'DynamicMembership'); RuleInTenant = "$($g.membershipRule)"; Processing = "$($g.membershipRuleProcessingState)"; Members = $c }
        }
    }
    # the administrative units and their group members (AdministrativeUnit.ReadWrite.All; a refusal leaves AdminUnit unknown)
    if (-not @($AdminUnits.Keys).Count) { return @($rows.Values) }
    $auRead = try { @{ Ok = $true; Value = @(Invoke-EpsGraph -Path 'directory/administrativeUnits?$select=id,displayName' -All) } } catch { @{ Ok = $false; Error = (("$($_.Exception.Message)" -split '->')[-1]).Trim() } }
    $auMarks = if ($auRead.Ok) { & $marksOf 'au' @($AdminUnits.Values | ForEach-Object { "$($_.name)" } | Where-Object { $n0 = $_; $n0 -and -not @($auRead.Value | Where-Object { "$($_.displayName)" -ceq $n0 }).Count }) } else { @{} }
    foreach ($k in @($AdminUnits.Keys)) {
        $an = "$($AdminUnits[$k].name)"; if (-not $an) { continue }
        if (-not $auRead.Ok) { $rows["au:$an"] = @{ Name = "au:$an"; Found = $null; Error = $auRead.Error }; continue }
        $au = @($auRead.Value | Where-Object { "$($_.displayName)" -ceq $an })
        $mk = $auMarks[$an]
        if (-not $au.Count -and $mk.Id -and $mk.AgeSeconds -lt 86400) { $au = @($(try { Invoke-EpsGraph -Path "directory/administrativeUnits/$($mk.Id)?`$select=id,displayName" } catch { }) | Where-Object { "$($_.displayName)" -ceq $an }) }
        if ($au.Count -gt 1) { $rows["au:$an"] = @{ Name = "au:$an"; Found = $null; Error = (Get-EpsSameNameText -Count $au.Count -Kind 'au'); RuleInTenant = (ConvertTo-Json -InputObject @($au | Select-Object -First 20 | ForEach-Object { ConvertTo-EpsSameNameRow -Object $_ }) -Compress) }; continue }
        if (-not $au.Count) { $rows["au:$an"] = @{ Name = "au:$an"; Found = $false }; continue }
        $mem = try { @(Invoke-EpsGraph -Path "directory/administrativeUnits/$($au[0].id)/members?`$select=id" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() }) } catch { $null }
        $rows["au:$an"] = @{ Name = "au:$an"; ObjectId = "$($au[0].id)"; Found = $true; Members = $(if ($null -ne $mem) { $mem.Count }) }
        if ($null -ne $mem) { foreach ($x in $rows.Values) { if ($x.ObjectId -and $mem -contains "$($x.ObjectId)".ToLowerInvariant() -and "$($x.Name)" -notlike 'au:*') { $x.AdminUnit = $an } } }
    }
    if ($auRead.Ok) { foreach ($x in $rows.Values) { if ("$($x.Name)" -notlike 'au:*' -and $x.Found -and -not $x.AdminUnit) { $x.AdminUnit = '' } } }
    @($rows.Values)
}

function Save-EpsManagedGroupState {
    # -Replace: the rows replace every stored row (a full read); else each row replaces its own (after a change)
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [switch]$Replace)
    $json = ConvertTo-Json -InputObject @(@($Rows) | ForEach-Object { [ordered]@{ n = "$($_.Name)"; o = $_.ObjectId; f = $_.Found; d = $_.Dynamic; r = $_.RuleInTenant; p = $_.Processing; m = $_.Members; a = $_.AdminUnit; e = $(if ($_.Error) { "$($_.Error)".Substring(0, [Math]::Min(400, "$($_.Error)".Length)) }) } }) -Compress -Depth 4
    if (-not @($Rows).Count) { $json = '[]' }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $json } -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
$(if ($Replace) { 'DELETE FROM eps.ManagedGroup;' } else { "DELETE FROM eps.ManagedGroup WHERE Name IN (SELECT n FROM OPENJSON(@j) WITH (n NVARCHAR(300) '`$.n'));" })
INSERT INTO eps.ManagedGroup (Name, ObjectId, Found, Dynamic, RuleInTenant, Processing, Members, AdminUnit, Error)
SELECT n, o, f, d, r, p, m, a, e FROM OPENJSON(@j) WITH (n NVARCHAR(300) '`$.n', o NVARCHAR(64) '`$.o', f BIT '`$.f', d BIT '`$.d', r NVARCHAR(MAX) '`$.r', p NVARCHAR(20) '`$.p', m INT '`$.m', a NVARCHAR(256) '`$.a', e NVARCHAR(400) '`$.e');
COMMIT;
"@)
}

function Get-EpsManagedUnits {
    # PURE. Every administrative unit a read looks at: the older ones and, under the new names, the new ones (last: a group in both is shown in the new one)
    param([Parameter(Mandatory)]$Managed)
    $o = [ordered]@{}; foreach ($k in @($Managed.AdminUnits.Keys)) { $o["$k"] = $Managed.AdminUnits[$k] }
    foreach ($u in @($Managed.WantedUnits | Where-Object { $_ })) { $o["New$($u.Kind)"] = @{ name = $u.Name } }
    $o
}

function Get-EpsGroupOverview {
    <# The Groups page: every managed group with what the engine last read, and what may be done with it (no Graph). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Names = @(), [string]$GroupType)
    $m = Get-EpsManagedGroups -ConnectionString $ConnectionString -Names $Names -GroupType $GroupType
    $st = Get-EpsManagedGroupState -ConnectionString $ConnectionString
    $nv = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    # GROUP-SAME-NAME-1: several with one name = 'check' (never 'missing'): no Create, no rule or member change; the list to choose from
    $sameOf = { param($s) if ($s -and (Get-EpsSameNameWhy $s) -and (& $nv $s.RuleInTenant)) { try { @("$($s.RuleInTenant)" | ConvertFrom-Json) } catch { @() } } else { @() } }
    $rows = foreach ($g in $m.Groups.Values) {
        $s = $st[$g.name]; $many = [bool](Get-EpsSameNameWhy $s)
        $found = if ($s -and -not $many) { & $nv $s.Found } else { $null }
        $ruleOk = if ($g.assignment -ne 'Dynamic' -or -not $found) { $null } else { (ConvertTo-EpsGroupRuleText (& $nv $s.RuleInTenant)) -eq (ConvertTo-EpsGroupRuleText $g.rule) -and ("$(& $nv $s.Processing)" -eq "$($g.processing)" -or -not "$(& $nv $s.Processing)") }
        $auName = if ($g.wanted) { "$(@($m.WantedUnits | Where-Object { $_.Kind -eq $g.au })[0].Name)" } else { "$($m.AdminUnits[$g.au].name)" }; $inAu = if (-not $s -or $null -eq (& $nv $s.AdminUnit)) { $null } else { "$($s.AdminUnit)" -eq $auName }
        if (-not $g.wanted -and @($m.WantedUnits | Where-Object { $_ }).Count -and $inAu -eq $false -and -not ($st["au:$auName"] -and (& $nv $st["au:$auName"].Found))) { $auName = ''; $inAu = $true }   # an older group, and no older unit here: none is asked for
        [ordered]@{ name = $g.name; kind = $g.kind; assignment = $g.assignment; description = $g.description; rule = $g.rule; processing = $g.processing; templates = @($g.templates); level = $g.level
            inTenant = $(if ($many) { 'check' } elseif ($null -eq $found) { 'unknown' } elseif ($found) { 'yes' } else { 'missing' }); sameName = @(& $sameOf $s); members = $(if ($s) { & $nv $s.Members }); ruleInTenant = $(if ($s -and -not $many) { & $nv $s.RuleInTenant }); processingInTenant = $(if ($s) { & $nv $s.Processing })
            ruleOk = $ruleOk; adminUnit = $auName; inAdminUnit = $inAu; error = $(if ($s) { if ("$(& $nv $s.Error)" -match 'query filter clause') { 'could not be read' } else { & $nv $s.Error } })
            objectId = $(if ($s) { & $nv $s.ObjectId }); stage = $g.stage; eps = [bool]$g.eps; newName = [bool]$g.newName; nonManaged = [bool]$g.nonManaged; wanted = [bool]$g.wanted; unitKind = $g.au; role = "$($g.role)"   # 2.1.135 D9 / e8f81315 A
            # GROUPS-ACTIONS: the operator's own rule (v1Rule = v1's, for "back to v1's rule")
            custom = [bool]$g.custom; customBase = $g.customBase; v1Rule = $(if ($g.custom) { $g.v1Rule } else { $g.rule }); customBy = $g.customBy; customAt = $g.customAt
            # the actions, offered on every row (owner 2026-11-05 "should i see buttn here like edit ... or create or
            # validate"): not read yet = the engine's plan decides (a group that is there is skipped)
            canCheck = $true
            canCreate = (-not $many -and $found -ne $true -and ($g.assignment -ne 'Dynamic' -or [bool]$g.rule)); canRule = ($found -eq $true -and $g.assignment -eq 'Dynamic' -and $ruleOk -eq $false -and [bool]$g.rule)
            canEditRule = (-not $many -and $found -ne $false -and $g.assignment -eq 'Dynamic')
            canMembers = (-not $many -and $found -ne $false -and $g.assignment -eq 'Assigned' -and -not $g.eps -and $script:EpsGroupMemberKinds -contains $g.kind) }
    }
    # 2.1.146: under the chosen names the units are the new ones; an older unit is listed only while it is in the tenant, and never asked for
    $wu = @($m.WantedUnits | Where-Object { $_ })
    $aus = foreach ($k in $m.AdminUnits.Keys) { $s = $st["au:$($m.AdminUnits[$k].name)"]; if ($wu.Count -and -not (Get-EpsSameNameWhy $s) -and -not ($s -and (& $nv $s.Found))) { continue }; [ordered]@{ purpose = $k; name = $m.AdminUnits[$k].name; description = $m.AdminUnits[$k].description; inTenant = $(if (Get-EpsSameNameWhy $s) { 'check' } elseif (-not $s -or $null -eq (& $nv $s.Found)) { 'unknown' } elseif ($s.Found) { 'yes' } else { 'missing' }); sameName = @(& $sameOf $s); error = $(if ($s) { if ("$(& $nv $s.Error)" -match 'query filter clause') { 'could not be read' } else { & $nv $s.Error } }) } }
    $aus = @(@($aus) + @(foreach ($u in $wu) { [ordered]@{ purpose = $u.Kind; name = $u.Name; description = $u.Description; inTenant = $(if ($u.ObjectId) { 'yes' } else { 'made with its first group' }); sameName = @(); error = $null } }) | Where-Object { $_ })
    $at = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT MAX(CheckedAtUtc) AS At FROM eps.ManagedGroup')[0].At
    @{ Method = $m.Method; GroupType = $m.GroupType; NotNeeded = @($m.NotNeeded); Rows = @($rows); AdminUnits = @($aus); InUse = $m.InUse; CheckedAtUtc = $(if ($at -is [DBNull]) { $null } else { $at }) }
}

function Resolve-EpsManagedGroupNames {
    <# PURE. 2.1.133 (review A LOW): each requested name as the catalog spells it (matched without case), each once - a name in
       another case or asked twice never makes a second group. A name the catalog does not know is kept as asked (once). The plan
       and the engine (Invoke-EpsGroupChange, before it reads the tenant) both use it. #>
    param([Parameter(Mandatory)]$Managed, [string[]]$Names = @())
    $keyOf = @{}; foreach ($k in @($Managed.Groups.Keys)) { $keyOf["$k".ToLowerInvariant()] = "$k" }
    $seen = @{}
    @(foreach ($n in @($Names | Where-Object { "$_".Trim() })) {
        $t = "$n".Trim(); $c = $keyOf[$t.ToLowerInvariant()]; $v = if ($c) { $c } else { $t }
        if ($seen.ContainsKey($v.ToLowerInvariant())) { continue }
        $seen[$v.ToLowerInvariant()] = $true; $v
    })
}

function Get-EpsGroupPlan {
    <#
      PURE. What a group action would do, from the definitions and a state (the stored one for the preview, the live one
      in the engine): @{ ok; reason; action; items (@{ name; do (create | rule | add | remove | update | place | skip |
      refused); detail; body }); summary }.
        create      -Names: each missing group, made as v1 makes it (type, rule, description); a group that is there is skipped
        rule        -Names: a dynamic group's rule and processing set to EntraPolicySuite's (v1's -ForceUpdate; the operator's
                    own rule when he set one - GROUPS-ACTIONS)
        editrule    -Names (one dynamic group) -Rule: the operator's own rule, written now and kept as this install's rule
                    for the group (a pilot group's: its Pilot1 base, widened for the policy's stage); -Back: v1's rule
                    again, the custom rule dropped (GROUPS-ACTIONS)
        members     -Names (one) -Add / -Remove (UPNs): an ASSIGNED pilot, exclude or break-glass group only; a break-glass
                    account never leaves the break-glass group
        forceupdate -Template: v1's GroupForceUpdate - the exclude group's description, the dynamic pilot group back to
                    its Pilot1 rule (On); a missing one is created
        au          the administrative units made, and each managed group placed in its unit
      GROUP-SAME-NAME-1: a name several groups (or units) have is 'refused' in every action, with why - never created once more.
      A name EntraPolicySuite does not manage is never touched: in a create / rule of several groups it is 'leftout' (why and
      what to do, no body) and the others go ahead; alone, or in a one-group action, the plan is refused (2.1.133).
    #>
    param([Parameter(Mandatory)]$Managed, [hashtable]$State = @{}, [Parameter(Mandatory)][string]$Action, [string[]]$Names = @(), [string[]]$Add = @(), [string[]]$Remove = @(),
          [string]$Template, [string[]]$BreakGlassUpns = @(), [string]$Rule, [switch]$Back,
          # 2.1.146 (owner 2026-12-17: "b) create au's for groups c) create groups"): a create also makes the administrative units its groups go into
          [switch]$Units)
    $unitsMissing = [System.Collections.Generic.List[string]]::new()
    $items = [System.Collections.Generic.List[object]]::new()
    # an empty list may arrive as one empty value
    $Names = @($Names | Where-Object { "$_".Trim() }); $Add = @($Add | Where-Object { "$_".Trim() }); $Remove = @($Remove | Where-Object { "$_".Trim() })
    $nv = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    $found = { param($n) $s = $State[$n]; if ($s) { & $nv $s.Found } else { $null } }
    $many = { param($n) Get-EpsSameNameWhy $State[$n] }
    $out = { param($ok, $reason) @{ ok = $ok; reason = $reason; action = $Action; unitsMissing = @($unitsMissing); items = @($items); summary = (@($items | Group-Object do | ForEach-Object { "$($_.Count) $(if ($_.Name -eq 'leftout') { 'left out' } else { $_.Name })" }) -join ', ') } }
    if ($Action -notin $script:EpsGroupActions) { return & $out $false "action: one of $($script:EpsGroupActions -join ', ')" }
    $body = { param($g) $b = [ordered]@{ displayName = $g.name; description = $g.description; mailEnabled = $false; mailNickname = (Get-EpsGroupMailNickname -Name $g.name); securityEnabled = $true; groupTypes = @() }
        if ($g.assignment -eq 'Dynamic') { $b.groupTypes = @('DynamicMembership'); $b.membershipRule = $g.rule; $b.membershipRuleProcessingState = $(if ($g.processing) { $g.processing } else { 'On' }) }; $b }
    # a name EntraPolicySuite does not manage is never touched. 2.1.133 (owner on Get started step 7: "i clicked create the
    # missing groups and this shows and nothing i can do" - two unknown names refused all 46): in a create or a rule of
    # SEVERAL groups the unknown ones are LEFT OUT (listed with why and what to do, no body - the engine writes nothing for
    # them) and the managed ones go ahead; a request of only unknown names, and every one-group action, is still refused
    $unknownDo = 'create it yourself in Microsoft Entra, or leave the policy that names it out'
    # 'au' -Names (2.1.133 multi-select, owner "where is the multiselect option"): the administrative units picked (their names,
    # 'au:' prefix allowed) - only they are made and only groups of theirs placed; none = all, as before
    $auPick = @(); if ($Action -eq 'au') { $auPick = @($Names | ForEach-Object { "$_" -replace '^au:', '' }); $Names = @() }
    # 2.1.146: the units of the groups with the new names, and whether each is there: by its stored id, or not made yet
    $newU = @($Managed.WantedUnits | Where-Object { $_ })
    $unitOf = { param($g) if ($g.wanted) { @($newU | Where-Object { $_.Kind -eq $g.au })[0] } }
    $unitSt = { param($u) $s = $State["au:$($u.Name)"]; if (-not $u.ObjectId) { "$($u.State)" } elseif ($s -and (& $nv $s.Found) -eq $false) { 'missing' } else { 'ready' } }
    $unitSay = { param($g) $u = & $unitOf $g; if (-not $u) { if ($g.wanted) { return '' }; return "; administrative unit $($Managed.AdminUnits[$g.au].name)" }
        switch (& $unitSt $u) { 'check' { "; without an administrative unit ($($u.Name): $($u.Reason))" } 'missing' { if ($Units) { "; goes into the administrative unit $($u.Name)" } else { "; not placed: the administrative unit $($u.Name) is missing" } } default { "; goes into the administrative unit $($u.Name)" } } }
    $Names = @(Resolve-EpsManagedGroupNames -Managed $Managed -Names $Names)
    $unknown = @($Names | Where-Object { $_ -and -not $Managed.Groups.Contains($_) })
    if ($unknown.Count -and ($Action -notin 'create', 'rule' -or $unknown.Count -eq @($Names).Count)) { return & $out $false "not a group Entra Policy Suite manages: $($unknown -join ', ') - it changes no other group: $unknownDo" }
    foreach ($n in $unknown) { $items.Add(@{ name = $n; do = 'leftout'; detail = "not in Entra Policy Suite's group list, so it is not changed: $unknownDo" }) }
    $Names = @($Names | Where-Object { $Managed.Groups.Contains($_) })
    switch ($Action) {
        'create' {
            if (-not @($Names).Count) { return & $out $false 'names: the groups to create' }
            # the missing units of the groups that are made: said, and shown first with -Units (the engine makes them before the groups, Invoke-EpsGroupChange)
            $kinds = @($Names | Where-Object { $g0 = $Managed.Groups[$_]; $g0.wanted -and (& $found $_) -ne $true -and -not (& $many $_) -and ($g0.assignment -ne 'Dynamic' -or $g0.rule) } | ForEach-Object { "$($Managed.Groups[$_].au)" } | Select-Object -Unique)
            foreach ($u in @($newU | Where-Object { $kinds -contains $_.Kind -and (& $unitSt $_) -eq 'missing' })) {
                $unitsMissing.Add("$($u.Name)")
                if ($Units) { $items.Add(@{ name = "au:$($u.Name)"; do = 'create'; detail = "$($u.Description)"; unitKind = $u.Kind; body = [ordered]@{ displayName = $u.Name; description = $u.Description } }) }
            }
            foreach ($n in $Names) {
                $g = $Managed.Groups[$n]; $f = & $found $n; $mw = & $many $n
                if ($mw) { $items.Add(@{ name = $n; do = 'refused'; detail = $mw }); continue }
                if ($f -eq $true) { $items.Add(@{ name = $n; do = 'skip'; detail = 'already in the tenant - not changed' }); continue }
                if ($g.assignment -eq 'Dynamic' -and -not $g.rule) { $items.Add(@{ name = $n; do = 'refused'; detail = 'there is no standard membership rule for it - create it by hand' }); continue }
                $items.Add(@{ name = $n; do = 'create'; detail = "$(if ($g.eps) { 'EPS-assigned (Entra Policy Suite fills it)' } else { $g.assignment })$(if ($g.rule) { ", rule $($g.rule)$(if ($g.processing -eq 'Paused') { ' (paused - the policy is in Prod)' })" })$(& $unitSay $g)"; body = (& $body $g) })
            }
        }
        'rule' {
            foreach ($n in $Names) {
                $g = $Managed.Groups[$n]; $s = $State[$n]
                if ($g.assignment -ne 'Dynamic') { $items.Add(@{ name = $n; do = 'refused'; detail = 'an assigned group has no rule' }); continue }
                $mw = & $many $n; if ($mw) { $items.Add(@{ name = $n; do = 'refused'; detail = $mw }); continue }
                if ((& $found $n) -ne $true) { $items.Add(@{ name = $n; do = 'refused'; detail = 'not in the tenant - create it' }); continue }
                if (-not $g.rule) { $items.Add(@{ name = $n; do = 'refused'; detail = 'there is no standard membership rule for it' }); continue }
                if ((ConvertTo-EpsGroupRuleText (& $nv $s.RuleInTenant)) -eq (ConvertTo-EpsGroupRuleText $g.rule) -and "$(& $nv $s.Processing)" -eq "$($g.processing)") { $items.Add(@{ name = $n; do = 'skip'; detail = 'the rule is already as it should be' }); continue }
                $items.Add(@{ name = $n; do = 'rule'; detail = "now: $(& $nv $s.RuleInTenant) ($(& $nv $s.Processing)); after: $($g.rule) ($($g.processing))"; body = [ordered]@{ membershipRule = $g.rule; membershipRuleProcessingState = $g.processing } })
            }
        }
        'editrule' {
            if (@($Names).Count -ne 1) { return & $out $false 'name: ONE dynamic group' }
            $n = $Names[0]; $g = $Managed.Groups[$n]; $s = $State[$n]
            if ($g.assignment -ne 'Dynamic') { return & $out $false "$n is an assigned group: it has no membership rule (change its members)" }
            $mw = & $many $n; if ($mw) { return & $out $false "${n}: $mw" }
            if ((& $found $n) -ne $true) { return & $out $false "$n is not in the tenant - create it first" }
            if ($Back) {
                if (-not $g.custom) { return & $out $false "$n has no rule of yours - it already uses the standard rule" }
                $base = $g.v1Rule
                if (-not $base) { return & $out $false "there is no standard membership rule for $n - set your own instead" }
                $pdv = if ($g.kind -eq 'pilot') { (Get-EpsGroupDefaults).templates[@($g.templates)[0]].pilotDynamic }
                $want = if ($pdv) { Get-EpsPilotStageRule -Pilot $pdv -Stage "$($g.stage)" } else { @{ Rule = $base; Processing = 'On' } }
                $items.Add(@{ name = $n; do = 'editrule'; back = $true; detail = "back to the standard rule: $($want.Rule) ($($want.Processing)); your rule is dropped"; body = [ordered]@{ membershipRule = $want.Rule; membershipRuleProcessingState = $want.Processing } })
            } else {
                $new = ConvertTo-EpsGroupRuleText $Rule
                if (-not $new) { return & $out $false 'rule: the membership rule' }
                if ($new.Length -gt $script:EpsGroupRuleMax) { return & $out $false "rule: at most $($script:EpsGroupRuleMax) characters (Microsoft Entra's limit)" }
                if ($new -notmatch '(?i)\b(user|device)\.\w+') { return & $out $false 'rule: a membership rule names user.<property> or device.<property>, e.g. (user.department -eq "Sales")' }
                $want = if ($g.kind -eq 'pilot') { Get-EpsCustomPilotRule -Rule $new -Stage "$($g.stage)" -ProdProcessing $(if ("$($g.stage)" -eq 'Prod') { "$($g.processing)" } else { 'Paused' }) } else { @{ Rule = $new; Processing = 'On' } }
                $note = if ($g.kind -eq 'pilot' -and "$($g.stage)" -in 'Pilot2', 'Pilot3', 'Prod') { $(if ($want.Widened) { " (your rule is the Pilot1 base; the policy is at $($g.stage), so it is widened to $($want.Rule))" } else { " (no `"_pilot1`" clause in it: kept as it is at every stage)" }) } else { '' }
                if ((ConvertTo-EpsGroupRuleText (& $nv $s.RuleInTenant)) -eq (ConvertTo-EpsGroupRuleText $want.Rule) -and "$(& $nv $s.Processing)" -eq $want.Processing -and $g.custom -and (ConvertTo-EpsGroupRuleText $g.customBase) -eq $new) { return & $out $false 'nothing to change: that is already the rule' }
                $items.Add(@{ name = $n; do = 'editrule'; customRule = $new; detail = "now: $(& $nv $s.RuleInTenant) ($(& $nv $s.Processing)); after: $($want.Rule) ($($want.Processing))$note"; body = [ordered]@{ membershipRule = $want.Rule; membershipRuleProcessingState = $want.Processing } })
            }
        }
        'members' {
            if (@($Names).Count -ne 1) { return & $out $false 'name: ONE group' }
            $n = $Names[0]; $g = $Managed.Groups[$n]
            if ($g.assignment -ne 'Assigned' -or $script:EpsGroupMemberKinds -notcontains $g.kind) { return & $out $false "$n is $($g.assignment.ToLower()) ($($g.kind)): only the members of an ASSIGNED pilot, exclude or break-glass group are managed here" }
            if ($g.eps) { return & $out $false "$n is filled by Entra Policy Suite from its conditions (EPS-assigned): who is in it follows the users' tags" }
            $mw = & $many $n; if ($mw) { return & $out $false "${n}: $mw" }
            if ((& $found $n) -ne $true) { return & $out $false "$n is not in the tenant - create it first" }
            $bad = @(@($Add) + @($Remove) | Where-Object { "$_" -notmatch '^[^@\s]{1,200}@[A-Za-z0-9.-]{3,100}$' })
            if ($bad.Count) { return & $out $false "not a user principal name: $($bad -join ', ')" }
            if (-not (@($Add).Count + @($Remove).Count)) { return & $out $false 'add or remove: at least one user' }
            $bg = @($BreakGlassUpns | ForEach-Object { "$_".ToLowerInvariant() })
            foreach ($u in $Add) { $items.Add(@{ name = $n; do = 'add'; detail = "$u".ToLowerInvariant() }) }
            foreach ($u in $Remove) {
                if ($g.kind -eq 'breakglass' -and $bg -contains "$u".ToLowerInvariant()) { return & $out $false "$u is a break-glass account: it never leaves the break-glass group (every policy excludes that group)" }
                $items.Add(@{ name = $n; do = 'remove'; detail = "$u".ToLowerInvariant() })
            }
        }
        'forceupdate' {
            if (-not $Template) { return & $out $false 'template: the policy''s template (CAnnn)' }
            $mine = @($Managed.Groups.Values | Where-Object { @($_.templates) -contains $Template -and $_.kind -in 'exclude', 'pilot' })
            if (-not $mine.Count) { return & $out $false "$Template is not the template of an adopted policy - adopt the policy first" }
            foreach ($g in $mine) {
                $f = & $found $g.name; $s = $State[$g.name]; $mw = & $many $g.name
                if ($mw) { $items.Add(@{ name = $g.name; do = 'refused'; detail = $mw }); continue }
                if ($f -ne $true) {
                    if ($g.assignment -eq 'Dynamic' -and -not $g.rule) { $items.Add(@{ name = $g.name; do = 'refused'; detail = 'missing, and there is no standard rule for it' }); continue }
                    $c = $g.Clone(); if ($g.kind -eq 'pilot' -and $g.assignment -eq 'Dynamic') { $c.rule = $(if ($g.custom) { $g.customBase } else { (Get-EpsPilotStageRule -Pilot (Get-EpsGroupDefaults).templates[$Template].pilotDynamic -Stage 'Pilot1').Rule }); $c.processing = 'On' }
                    $items.Add(@{ name = $g.name; do = 'create'; detail = 'missing - made with its standard settings'; body = (& $body $c) }); continue
                }
                $b = [ordered]@{ description = $g.description }
                if ($g.kind -eq 'pilot' -and $g.assignment -eq 'Dynamic') {
                    # GROUPS-ACTIONS: the operator's own rule is kept - its Pilot1 base is what a force update puts back
                    $pd = (Get-EpsGroupDefaults).templates[$Template].pilotDynamic
                    if (-not $pd -and -not $g.custom) { $items.Add(@{ name = $g.name; do = 'refused'; detail = 'there is no standard rule for it' }); continue }
                    $b.membershipRule = $(if ($g.custom) { $g.customBase } else { (Get-EpsPilotStageRule -Pilot $pd -Stage 'Pilot1').Rule }); $b.membershipRuleProcessingState = 'On'
                }
                $items.Add(@{ name = $g.name; do = 'update'; detail = "description$(if ($b.membershipRule) { "; the rule back to Pilot1: $($b.membershipRule) (On)$(if ($g.stage -and $g.stage -ne 'Pilot1') { " - the policy is at $($g.stage): its pilot group shrinks to the Pilot1 users" })" })"; body = $b })
            }
        }
        'au' {
            # 2.1.146 (owner 2026-12-17: "b) create au's for groups"): the new units picked by name are made; groups with the new names are placed - the
            # ones picked, else every one of the units picked. Never a group with an older name, never a unit somebody else made
            $pu = @($newU | Where-Object { $auPick -contains $_.Name }); $pg = @($auPick | Where-Object { $Managed.Groups.Contains("$_") -and $Managed.Groups["$_"].wanted })
            if ($newU.Count -and ($pu.Count + $pg.Count)) {
                $kinds = @(@($pu | ForEach-Object { $_.Kind }) + @($pg | ForEach-Object { "$($Managed.Groups["$_"].au)" }) | Select-Object -Unique)
                foreach ($u in @($newU | Where-Object { $kinds -contains $_.Kind })) {
                    $us = & $unitSt $u
                    if ($us -eq 'check') { $items.Add(@{ name = "au:$($u.Name)"; do = 'refused'; detail = "$($u.Reason), and Entra Policy Suite did not make it - rename or delete it in Microsoft Entra" }); continue }
                    if ($us -eq 'missing') { $items.Add(@{ name = "au:$($u.Name)"; do = 'create'; detail = "$($u.Description)"; unitKind = $u.Kind; body = [ordered]@{ displayName = $u.Name; description = $u.Description } }) }
                    foreach ($g in @($Managed.Groups.Values | Where-Object { $_.wanted -and $_.au -eq $u.Kind -and (-not $pg.Count -or $pg -contains $_.name) })) {
                        if ((& $found $g.name) -ne $true -or $null -eq (& $nv $State[$g.name].AdminUnit) -or "$($State[$g.name].AdminUnit)" -eq $u.Name) { continue }
                        $items.Add(@{ name = $g.name; do = 'place'; detail = "into $($u.Name)"; au = $u.Name })
                    }
                }
                foreach ($n in @($auPick | Where-Object { $n0 = $_; $pg -notcontains $n0 -and -not @($pu | Where-Object { $_.Name -eq $n0 }).Count })) { $items.Add(@{ name = $n; do = 'leftout'; detail = 'not one of the new units or groups, so it is not changed' }) }
                break
            }
            $known = @($Managed.AdminUnits.Values | ForEach-Object { "$($_.name)" })
            $auOut = @($auPick | Where-Object { $known -notcontains $_ })
            if ($auPick.Count -and $auOut.Count -eq $auPick.Count) { return & $out $false "not an administrative unit Entra Policy Suite manages: $($auOut -join ', ') - it changes no other unit: create it yourself in Microsoft Entra" }
            foreach ($n in $auOut) { $items.Add(@{ name = "au:$n"; do = 'leftout'; detail = "not one of Entra Policy Suite's administrative units, so it is not changed: create it yourself in Microsoft Entra" }) }
            foreach ($k in $Managed.AdminUnits.Keys) {
                $a = $Managed.AdminUnits[$k]
                if ($auPick.Count -and $auPick -notcontains "$($a.name)") { continue }
                $f = & $found "au:$($a.name)"; $mw = & $many "au:$($a.name)"
                if ($mw) { $items.Add(@{ name = "au:$($a.name)"; do = 'refused'; detail = $mw }); continue }
                if ($null -eq $f) { $items.Add(@{ name = "au:$($a.name)"; do = 'refused'; detail = 'the administrative units could not be read (the engine needs AdministrativeUnit.ReadWrite.All - run the install again)' }); continue }
                if ($f -eq $false -and @($Managed.WantedUnits | Where-Object { $_ }).Count) { continue }   # 2.1.146: an older unit is never made under the new names
                if ($f -eq $false) { $items.Add(@{ name = "au:$($a.name)"; do = 'create'; detail = "administrative unit for the $($k.ToLower()) groups"; body = [ordered]@{ displayName = $a.name; description = $a.description } }) }
            }
            foreach ($g in $Managed.Groups.Values) {
                if ($g.wanted) { continue }   # 2.1.146: a group under the new names never goes into an old unit (its own unit: at its create)
                $s = $State[$g.name]
                if ((& $found $g.name) -ne $true) { continue }
                $want = "$($Managed.AdminUnits[$g.au].name)"; $now = & $nv $s.AdminUnit
                if (& $many "au:$want") { continue }   # no ONE unit to place it in
                if (@($Managed.WantedUnits | Where-Object { $_ }).Count -and (& $found "au:$want") -ne $true) { continue }
                if ($auPick.Count -and $auPick -notcontains $want) { continue }
                if ($null -eq $now) { continue }
                if ("$now" -eq $want) { continue }
                $items.Add(@{ name = $g.name; do = 'place'; detail = "into $want$(if ("$now") { " (it is in $now - left there too)" })"; au = $want })
            }
        }
    }
    $refused = @($items | Where-Object { $_.do -in 'refused', 'leftout' })
    $todo = @($items | Where-Object { $_.do -notin 'skip', 'refused', 'leftout' })
    & $out ([bool]$todo.Count) $(if (-not $todo.Count) { if ($refused.Count) { ($refused | ForEach-Object { "$($_.name): $($_.detail)" }) -join '; ' } else { 'nothing to change' } })
}
