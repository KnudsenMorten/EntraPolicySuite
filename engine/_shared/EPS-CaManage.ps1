# EntraPolicySuite -- Conditional Access management, the READ-ONLY half (DESIGN §5.1, §5.1a; owner 2026-10-30).
#
#   THE HARD RULE (owner 2026-10-30): "dont touch any ca policy stuff as i dont know the consequence of what you have
#   implemented with ca policy ... it must not automatically do things i have not approved. otherwise i can be locked out
#   of my tenant !!"
#
# So NOTHING in this file writes a Conditional Access policy, a named location or an authentication strength - not here,
# and nowhere else but the stage move, the edit and the copy in EPS-CaWrite.ps1 (CA-LIFECYCLE, owner 2026-11-03 "Write on
# approval"; CA-EDIT, owner 2026-11-05 "Edit + clone, any field"):
# tests/Test-EpsNoCaWrite.ps1 fails the build on any other write to identity/conditionalAccess/*. What is here:
#   * the template library (engine/ca/templates.json - v1's CA000-CA800 as data) and the match of a tenant policy to its
#     template by v1's naming (the CA number in the display name)
#   * the stage a policy is REALLY in, from its state and who it targets (Initial / Pilot1 / Pilot2 / Pilot3 / Prod)
#   * a structured diff of a policy against its template at that stage (conditions, grant, session; ids that are
#     settings compared by the NAME they resolve to)
#   * the break-glass exclusion check (every policy excludes the break-glass group / accounts but the break-glass policy)
#   * "Adopt" = a RECORD in eps.CaAdoption that the operator adopted a policy - nothing in the tenant changes
#   * the documentation (v1's Entra-CA-Policies-Documentation csv / xlsx) with the ids resolved to names
#   * the monitor (CA.Monitoring.Enabled, off by default): for ADOPTED policies a drift (the tenant's body differs from
#     the body recorded at adopt) and a missing break-glass exclusion are SHOWN and alerted - EPS never acts on them
#     (owner 2026-10-30: "newer desired state, but ok to show drifts, but this is 100% managed by customer, newer eps !!!")
# The engine runs it inside the CA Policy Analyzer's read of the policy list (no new job). The web app reads only what
# the engine stored: it never calls Graph.

Set-StrictMode -Off
if (-not (Get-Command Get-EpsDeployReady -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot "EPS-DeployReady.ps1") }   # 2.1.146: the check before a deployment, wherever this file is loaded

$script:EpsCaCatalogCache = $null
$script:EpsCaGuidRx = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

# the parts of a policy that are compared with the template; Kind says how a value is read (ids -> names)
$script:EpsCaComparePaths = [ordered]@{
    'conditions.users.includeUsers' = 'user'; 'conditions.users.excludeUsers' = 'user'
    'conditions.users.includeGroups' = 'group'; 'conditions.users.excludeGroups' = 'group'
    'conditions.users.includeRoles' = 'role'; 'conditions.users.excludeRoles' = 'role'
    'conditions.applications.includeApplications' = 'set'; 'conditions.applications.excludeApplications' = 'set'
    'conditions.applications.includeUserActions' = 'set'
    'conditions.clientAppTypes' = 'clientAppTypes'
    'conditions.platforms.includePlatforms' = 'set'; 'conditions.platforms.excludePlatforms' = 'set'
    'conditions.locations.includeLocations' = 'location'; 'conditions.locations.excludeLocations' = 'location'
    'conditions.signInRiskLevels' = 'set'; 'conditions.userRiskLevels' = 'set'; 'conditions.insiderRiskLevels' = 'scalar'
    'conditions.devices.deviceFilter.mode' = 'scalar'; 'conditions.devices.deviceFilter.rule' = 'scalar'
    'conditions.authenticationFlows.transferMethods' = 'scalar'
    'conditions.clientApplications.includeServicePrincipals' = 'set'; 'conditions.clientApplications.excludeServicePrincipals' = 'set'
    'grantControls.operator' = 'operator'; 'grantControls.builtInControls' = 'set'; 'grantControls.termsOfUse' = 'set'
    'grantControls.authenticationStrength.displayName' = 'scalar'
    'sessionControls.signInFrequency.isEnabled' = 'bool'; 'sessionControls.signInFrequency.value' = 'scalar'; 'sessionControls.signInFrequency.type' = 'scalar'
    'sessionControls.signInFrequency.authenticationType' = 'scalar'; 'sessionControls.signInFrequency.frequencyInterval' = 'scalar'
    'sessionControls.persistentBrowser.isEnabled' = 'bool'; 'sessionControls.persistentBrowser.mode' = 'scalar'
    'sessionControls.cloudAppSecurity.isEnabled' = 'bool'; 'sessionControls.cloudAppSecurity.cloudAppSecurityType' = 'scalar'
}

# ---- the template library ---------------------------------------------------------------------------------------------
function Get-EpsCaTemplateCatalog {
    # engine/ca/templates.json, shipped with the release (converted from v1 - internal/tools/ConvertFrom-EpsV1CaTemplates.ps1)
    param([switch]$Reload)
    if ($script:EpsCaCatalogCache -and -not $Reload) { return $script:EpsCaCatalogCache }
    $readCatalog = {
        $p = Join-Path (Split-Path -Parent $PSScriptRoot) 'ca\templates.json'
        $c = Get-Content -LiteralPath $p -Raw | ConvertFrom-Json -AsHashtable
        $by = @{}; foreach ($t in $c.templates) { $by[$t.id] = $t }
        $c['ById'] = $by
        $c
    }
    # 2.1.150: in the web app ONE copy for all its workers (EPS-SqlStore.ps1 Get-EpsSharedRead)
    $c = if (-not $Reload -and $global:EpsWebShared -is [System.Collections.IDictionary]) { Get-EpsSharedRead -SharedKey 'ca.templates' -SharedBuild $readCatalog } else { & $readCatalog }
    $script:EpsCaCatalogCache = $c
    $c
}

function Get-EpsCaV {
    # a value at a dotted path of a Graph object (PSCustomObject or hashtable); $null when any part is missing
    param($Object, [string]$Path)
    $o = $Object
    foreach ($s in $Path.Split('.')) {
        if ($null -eq $o) { return $null }
        $o = if ($o -is [System.Collections.IDictionary]) { $o[$s] } else { $o.$s }
    }
    if ($null -eq $o) { return $null }
    , $o   # an array stays ONE value (an empty list is not $null)
}

function Get-EpsCaList {
    # the non-empty string values at a path, as an array (a scalar becomes one item)
    param($Object, [string]$Path)
    $v = Get-EpsCaV $Object $Path
    if ($null -eq $v) { return , @() }
    , @(@($v) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" })
}

function ConvertTo-EpsCaPersonaName {
    # v1's two spelling slips folded into one persona each (the templates stay as v1 has them) - the persona IMPORT only.
    # (2.0.25: the template persona of a policy is no longer shown or used - the Persona column and the analyzer show the
    # MANAGED personas, Get-EpsCaPolicyPersonaMap; owner 2026-11-02 "templates is a import only feature")
    param([string]$Persona)
    switch -Regex ($Persona) { '^Users-Internals$' { 'Users-Internal' } '^Users-Internal-Developerss$' { 'Users-Internal-Developers' } default { $Persona } }
}

function Get-EpsCaNameMatch {
    # v1's naming: CAnnn-<stage>-<rest> (stage = Initial | Pilot1-3 | Prod | a version, e.g. CA000-v1.0-...), or CAnnn-<rest>
    # 2.1.146: a policy Entra Policy Suite deployed has the root before it (EPS_CA001-Prod-...) -> Prefix = that root ('' = v1's naming)
    param([string]$DisplayName, $Catalog = (Get-EpsCaTemplateCatalog))
    $sp = Split-EpsCaPolicyName $DisplayName; $px = $sp.Prefix; $DisplayName = $sp.Bare
    $m = [regex]::Match("$DisplayName", $Catalog.displayNamePattern)
    if ($m.Success) {
        $id = $m.Groups['id'].Value; $st = $m.Groups['stage'].Value
        return @{ TemplateId = $id; NameStage = $(if ($st -like 'v*') { $null } else { $st }); VersionCopy = $(if ($st -like 'v*') { $st }); Rest = $m.Groups['rest'].Value; Template = $Catalog.ById[$id]; Prefix = $px }
    }
    $m = [regex]::Match("$DisplayName", '^(CA\d{3})(?:-(.*))?$')
    if ($m.Success) { return @{ TemplateId = $m.Groups[1].Value; NameStage = $null; VersionCopy = $null; Rest = $m.Groups[2].Value; Template = $Catalog.ById[$m.Groups[1].Value]; Prefix = $px } }
    @{ TemplateId = $null; NameStage = $null; VersionCopy = $null; Rest = "$DisplayName"; Template = $null; Prefix = '' }
}

# ---- the stage a policy is really in ----------------------------------------------------------------------------------
function Get-EpsCaStage {
    <#
      From the policy's REAL state and who it targets (DESIGN §5.1 "Adopt" item 2), v1's convention:
        disabled                              -> Initial
        report-only                           -> Pilot1 (v1 also runs CA00x report-only for all users)
        on for the policy's pilot group(s)    -> Pilot2 / Pilot3 (an Assigned group's name says which; a dynamic
                                                 group's membership rule says it: _pilot2 / _pilot3 on extensionAttribute8)
        on for all users, or for its target   -> Prod (v1's Prod includes All, or the persona's own group)
        anything else                         -> Custom (with what was seen)
      -Names: "group|<id>" -> @{ Name; Detail (= membershipRule) }. Returns @{ Stage; Note }.
    #>
    param([Parameter(Mandatory)]$Policy, [hashtable]$Names = @{}, $Catalog = (Get-EpsCaTemplateCatalog))
    $state = "$(Get-EpsCaV $Policy 'state')"
    $iu = Get-EpsCaList $Policy 'conditions.users.includeUsers'; $ig = Get-EpsCaList $Policy 'conditions.users.includeGroups'; $ir = Get-EpsCaList $Policy 'conditions.users.includeRoles'
    $sp = Get-EpsCaList $Policy 'conditions.clientApplications.includeServicePrincipals'
    $name = { param($id) $Names["group|$("$id".ToLowerInvariant())"] }
    # 2.1.146: a pilot group under the new names (EPS_Entra_CA_CA001_Global_Pilot_Assigned) is one too; an EPS-filled one has no rule that says
    # its stage: the policy's own name does (Entra Policy Suite writes name and state in one change)
    $pilot = @($ig | Where-Object { $n = & $name $_; $n -and ("$($n.Name)" -match $Catalog.pilotGroupPattern -or "$($n.Name)" -match '(?i)_Pilot[123]?_(Dynamic|Assigned)$') })
    $nameStage = (Get-EpsCaNameMatch -DisplayName "$(Get-EpsCaV $Policy 'displayName')" -Catalog $Catalog).NameStage
    $unknown = @($ig | Where-Object { -not (& $name $_) })
    $all = $iu -contains 'All'
    if ($state -eq 'disabled') { return @{ Stage = 'Initial'; Note = 'off' } }
    if ($state -eq 'enabledForReportingButNotEnforced') { return @{ Stage = 'Pilot1'; Note = $(if ($all) { 'report-only for all users' } elseif ($pilot.Count) { 'report-only for the pilot group' } else { 'report-only' }) } }
    if ($state -ne 'enabled') { return @{ Stage = 'Custom'; Note = "state '$state'" } }
    if ($all) { return @{ Stage = 'Prod'; Note = 'on for all users' } }
    if ($ig.Count -and $pilot.Count -eq $ig.Count -and -not @($iu | Where-Object { $_ -ne 'None' }).Count -and -not $ir.Count) {
        $level = 0
        foreach ($g in $pilot) {
            $n = & $name $g; $l = 0
            if ("$($n.Name)" -match '(?i)[-_]Pilot([123])[-_]') { $l = [int]$Matches[1] }
            elseif ("$($n.Detail)" -match [regex]::Escape($Catalog.pilotRule.Pilot3)) { $l = 3 }
            elseif ("$($n.Detail)" -match [regex]::Escape($Catalog.pilotRule.Pilot2)) { $l = 2 }
            elseif ("$($n.Detail)" -match [regex]::Escape($Catalog.pilotRule.Pilot1)) { $l = 1 }
            elseif (-not "$($n.Detail)" -and "$($n.Name)" -match '(?i)_Pilot_Assigned$') { $l = if ($nameStage -match '^Pilot([123])$') { [int]$Matches[1] } else { 2 } }
            if ($l -gt $level) { $level = $l }
        }
        if ($level -le 1) { return @{ Stage = 'Pilot1'; Note = 'ON (enforced) for the pilot1 group instead of report-only' } }
        return @{ Stage = "Pilot$level"; Note = 'on for the pilot group' }
    }
    if ($unknown.Count) { return @{ Stage = 'Custom'; Note = "on for $($unknown.Count) group(s) whose name could not be read" } }
    if ($pilot.Count) { return @{ Stage = 'Custom'; Note = 'on for a pilot group AND other users' } }
    if ($ig.Count -or $ir.Count -or @($iu | Where-Object { $_ -ne 'None' }).Count -or $sp.Count) { return @{ Stage = 'Prod'; Note = 'on for its target group(s)' } }
    @{ Stage = 'Custom'; Note = 'on, but targets nobody' }
}

# ---- the template at a stage, as NAMES ---------------------------------------------------------------------------------
function ConvertTo-EpsCaTargetingMethod {
    # v1's Group_Targeting_Method (the imported CA.GroupTargetingMethod); '' = not known (every method's names are accepted)
    param([string]$Value)
    $v = "$Value".Trim()
    if ($v -in 'Dynamic_Using_Tags', 'Manual_Assignment_Advanced', 'Manual_Assignment_Simple') { return $v }
    if ($v -match '(?i)^dynamic') { return 'Dynamic_Using_Tags' }
    if ($v -match '(?i)advanced') { return 'Manual_Assignment_Advanced' }
    if ($v -match '(?i)simple|manual|assigned') { return 'Manual_Assignment_Simple' }
    ''
}

# 2.1.133 (review A LOW): v1's OLD public sample config spelled two target-group roles Users_Non_Managed_All /
# Users_Non_Managed_MFA_All; v1's scripts, its newest config and the template library say Users_NonManaged_*. An install that
# imported the old config keeps its groups: the old VariableName is read as the library's role (the new name wins when both exist)
$script:EpsTargetGroupOldRoles = @{ Users_Non_Managed_All = 'Users_NonManaged_All'; Users_Non_Managed_MFA_All = 'Users_NonManaged_MFA_All' }
function Test-EpsTargetGroupOldRole { param([string]$VariableName) [bool]($VariableName -and $script:EpsTargetGroupOldRoles.ContainsKey($VariableName)) }
function ConvertTo-EpsTargetGroupRole {
    # PURE. A stored VariableName -> the template library's role
    param([string]$VariableName)
    if (Test-EpsTargetGroupOldRole $VariableName) { $script:EpsTargetGroupOldRoles[$VariableName] } else { $VariableName }
}

function Get-EpsCaRoleGroupNames {
    # a v1 target group (VariableName) -> its display name(s) for the targeting method (the customer's imported
    # eps.TargetGroup first, the library's v1 names otherwise)
    param([string]$Role, $Ctx, $Catalog = (Get-EpsCaTemplateCatalog))
    # 2.1.146: a policy under the new names uses only the new groups (Get-EpsCaNewContext) - never an old v1 name
    if ($Ctx.Strict) {
        # 2.1.150 BG-LIST-FILL-1: under EPS-assigned the break-glass groups are the list-filled Assigned groups first (a policy that uses the
        # Entra dynamic one still matches, until its own switch moves it); under Entra dynamic only the Entra dynamic one, as before
        # 2.1.151 SSPR-FOLLOWS-MODE-1: the SSPR registration group follows the chosen type like every other group (a policy on the other type still matches)
        if ($Role -like 'BreakGlassAccounts*' -and $Ctx.GroupType -ne 'EpsAssigned') { return , @("$($Ctx.Dir[$Role].Dynamic)" | Where-Object { $_ }) }
        return , @(Get-EpsCaDirectoryNames -Id $Role -Ctx $Ctx)
    }
    $g = if ($Ctx.TargetGroups -and $Ctx.TargetGroups[$Role]) { $Ctx.TargetGroups[$Role] } else { $Catalog.groupRoles[$Role] }
    if (-not $g) { return , @() }
    $kinds = switch ($Ctx.Method) { 'Dynamic_Using_Tags' { @('Dynamic') } { $_ -like 'Manual_*' } { @('Assigned') } default { @('Dynamic', 'Assigned') } }
    $names = @($kinds | ForEach-Object { $g[$_] } | Where-Object { $_ })
    # 2.1.135 D9: found through the DEFINITION (role = definition id; Ctx.Dir from Get-EpsGroupDirectory) - the break-glass and SSPR
    # groups stay Entra dynamic, by their own names
    # 2.1.150 BG-LIST-FILL-1: under EPS-assigned the break-glass groups too (their list-filled Assigned group first)
    # 2.1.151 SSPR-FOLLOWS-MODE-1: the SSPR registration group too, like every other group
    if ($Role -notlike 'BreakGlassAccounts*' -or $Ctx.GroupType -eq 'EpsAssigned') { $names = @(Get-EpsCaDirectoryNames -Id $Role -Names $names -Ctx $Ctx) }
    , $names
}

function Get-EpsCaDirectoryNames {
    <# PURE. 2.1.135 D9 (DESIGN §15.2 "templates find each group through its definition"): one template place's names -> the names that
       may stand there, the one a NEW policy gets FIRST: the definition's group of the chosen type, then the other type when it is there.
       So "matches template" accepts a policy on either type, a stage move keeps the type the policy uses (Select-EpsCaSlotName), and a
       deploy names the chosen type. -Ctx.Dir = definition id -> @{ Dynamic; Eps; EpsExists }; Ctx.GroupType. No Dir (the setting not
       chosen, v1's Manual_* method) = the names as they were. #>
    param([string]$Id, [string[]]$Names = @(), $Ctx = @{})
    $x = if ($Ctx.Dir) { $Ctx.Dir[$Id] }
    if (-not $x -or $Ctx.Method -ne 'Dynamic_Using_Tags') { return @($Names) }   # enumerated: callers wrap it in @()
    # not chosen (an install from before 2.1.135): its own v1 name first, as before - only an EPS group that EXISTS is accepted too
    $dyn = if ($Ctx.GroupType -and $x.Dynamic) { "$($x.Dynamic)" } else { "$(@($Names)[0])" }
    $out = [System.Collections.Generic.List[string]]::new()
    $add = { param($n) if ("$n" -and -not @($out | Where-Object { $_ -ieq "$n" }).Count) { $out.Add("$n") } }
    if ($Ctx.GroupType -eq 'EpsAssigned' -and $x.Eps) { & $add $x.Eps; & $add $dyn }
    else { & $add $dyn; if ($x.EpsExists) { & $add $x.Eps } }
    $out.ToArray()   # enumerated: callers wrap it in @()
}

function Get-EpsCaNewContext {
    # PURE. 2.1.146 (DESIGN §15.2b): the context of a policy under the new names - every group place is the definition's group with the
    # chosen prefix (Ctx.NewDir), the chosen type first; no v1 name and no v1 method. $null NewDir = the context as it is
    param($Ctx)
    if (-not $Ctx -or -not $Ctx.NewDir -or $Ctx.Strict) { return $Ctx }
    $n = @{}; foreach ($k in @($Ctx.Keys)) { $n[$k] = $Ctx[$k] }
    $n.Method = 'Dynamic_Using_Tags'; $n.Dir = $Ctx.NewDir; $n.Strict = $true; if (-not $n.GroupType) { $n.GroupType = 'EntraDynamic' }
    $n
}

function Select-EpsCaContext {
    # PURE. The context for ONE policy: the new names for a policy named with the root, else the context as it is (an existing policy keeps
    # the groups it runs on)
    param($Ctx, [AllowEmptyString()][string]$DisplayName)
    # a policy under an EARLIER root keeps the groups of that root that are in the tenant (Ctx.HaveNames); one it does not have yet gets the root
    # chosen now
    $px = (Split-EpsCaPolicyName $DisplayName).Prefix; if (-not $px) { return $Ctx }
    $n = Get-EpsCaNewContext $Ctx
    $root = "$($Ctx.NameRoot)"
    if (-not $n.Strict -or $Ctx.Strict -or -not $root -or $px -ieq $root -or -not $Ctx.HaveNames) { return $n }
    $old = { param($nm) if ("$nm".StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $o = $px + "$nm".Substring($root.Length); if ($Ctx.HaveNames.Contains($o)) { return $o } }; $nm }
    $dir = @{}; foreach ($k in @($n.NewDir.Keys)) { $x = $n.NewDir[$k]; $dir[$k] = @{ Dynamic = (& $old $x.Dynamic); Eps = (& $old $x.Eps); EpsExists = $x.EpsExists; Exclude = (& $old $x.Exclude) } }
    $n.Dir = $dir; $n.NewDir = $dir
    $n
}

function Get-EpsCaNewGroupDir {
    # SQL READ. The new group names of every role and every template's own groups -> definition id -> @{ Dynamic; Eps; EpsExists; Exclude }
    # (the shape of Ctx.Dir). Kept until the targeting content changes
    param([Parameter(Mandatory)][string]$ConnectionString, $Catalog = (Get-EpsCaTemplateCatalog))
    if (-not (Get-Command Get-EpsTgtContent -ErrorAction SilentlyContinue)) { return $null }
    $c = Get-EpsTgtContent -ConnectionString $ConnectionString
    $mm = $script:EpsCaNewDirMemo
    if ($mm -and [object]::ReferenceEquals($mm.Content, $c)) { return $mm.Dir }
    $ids = @(@($Catalog.groupRoles.Keys) + @($Catalog.templates | ForEach-Object { "$($_.id)_Pilot"; "$($_.id)_Excluded" }))
    $w = Get-EpsWantedGroups -ConnectionString $ConnectionString -Ids $ids -GroupType 'EntraDynamic' -Content $c
    $dir = @{}; foreach ($k in @($w.Keys)) { $dir[$k] = @{ Dynamic = $w[$k].DynamicName; Eps = $w[$k].AssignedName; EpsExists = $true; Exclude = $(if ($k -like '*_Excluded') { $w[$k].AssignedName }) } }
    $script:EpsCaNewDirMemo = @{ Content = $c; Dir = $dir }
    $dir
}

function Get-EpsCaTemplateNeeds {
    # PURE. The groups a new policy from this template needs -> @(@{ DefinitionId; Role = pilot | include | exclude }), each once
    param([Parameter(Mandatory)]$Template, $Catalog = (Get-EpsCaTemplateCatalog))
    $o = [ordered]@{}
    foreach ($use in 'include', 'exclude') {
        foreach ($v in @(@(Get-EpsCaV $Template.body "conditions.users.$($use)Groups") | ForEach-Object { $_ })) {
            $id = switch -Regex ("$v") { '^\{policyPilotGroup\}$' { "$($Template.id)_Pilot"; break } '^\{policyExcludeGroup\}$' { "$($Template.id)_Excluded"; break } '^\{breakGlassGroup\}$' { "$($Catalog.breakGlassGroupRole)"; break } '^\{group:(.+)\}$' { $Matches[1]; break } }
            if ($id) { $o[$id] = $(if ($use -eq 'exclude') { 'exclude' } elseif ("$v" -eq '{policyPilotGroup}') { 'pilot' } else { 'include' }) }
        }
    }
    @(foreach ($k in @($o.Keys)) { @{ DefinitionId = $k; Role = $o[$k] } })
}

function Get-EpsCaStageReady {
    <# The three things first, for a stage move or a promote (-Plan: Get-EpsCaStagePlan's, its needs = the NEW groups the move adds):
       $null = nothing to ask: switched off, no new group, or an existing policy whose groups are all there. -Live: the engine, right
       before the write #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Plan, [switch]$Live)
    if (-not $Plan -or -not $Plan.ok -or -not @($Plan.needs).Count) { return $null }
    $r = Get-EpsDeployReady -ConnectionString $ConnectionString -Module 'CA' -Needs @($Plan.needs) -Live:$Live
    # an existing policy (no root in its name) on an install that did not choose names or type: only that choice is waived, and only when EVERY
    # group it gets came back ready - missing, wrong, not readable or no answer is refused with its reason
    $all = @($Plan.needs | ForEach-Object { "$($_.DefinitionId)" } | Select-Object -Unique)
    $okG = @($r.Groups | Where-Object { $_.State -eq 'ready' } | ForEach-Object { "$($_.DefinitionId)" })
    if (-not $Plan.newNames -and -not @($all | Where-Object { $okG -notcontains $_ }).Count) { return $null }
    if ($r.Ok -and @($all | Where-Object { $okG -notcontains $_ }).Count) { $r.Ok = $false; $r.Reason = 'the groups it needs could not be checked' }
    $r
}

function Select-EpsCaSlotName {
    <# PURE. 2.1.135 D9: ONE name for a template place that allows more (Get-EpsCaDirectoryNames): the one the policy uses now (-Current:
       its names at that path), else the type the policy uses elsewhere (-UsesEps / -UsesDynamic), else the first (the chosen type) #>
    param([string[]]$Names = @(), [string[]]$Current = @(), [string]$Eps, [bool]$UsesEps, [bool]$UsesDynamic)
    $n = @($Names | Where-Object { $_ })
    if ($n.Count -le 1) { return "$(@($n)[0])" }
    $hit = @($n | Where-Object { $c = $_; @($Current | Where-Object { "$_" -ieq $c }).Count })[0]
    if ($hit) { return "$hit" }
    if ($Eps -and $UsesEps -and -not $UsesDynamic) { $e = @($n | Where-Object { $_ -ieq $Eps })[0]; if ($e) { return "$e" } }
    if ($Eps -and $UsesDynamic -and -not $UsesEps) { $o = @($n | Where-Object { $_ -ine $Eps })[0]; if ($o) { return "$o" } }
    "$($n[0])"
}

function Get-EpsCaRegGroupName {
    # PURE. 2.1.153 AUTHREG-WAVES-1: a registration-based group's name for a template reference <Persona>_<Kind>_Registered, from
    # -Ctx.RegGroups ("<persona>_<kind>" -> name, the rows of eps.AuthRegGroup, Get-EpsCaRegGroups) -> the name, or '' (not made yet)
    param([string]$Role, $Ctx)
    if ("$Role" -notmatch '^(?<p>[A-Za-z0-9_]+)_(?<k>PasskeyDeviceBound|PasskeySynced)_Registered$') { return '' }
    $rg = if ($Ctx -is [System.Collections.IDictionary] -and $Ctx.Contains('RegGroups')) { $Ctx.RegGroups } else { $null }
    if (-not $rg) { return '' }
    "$($rg["$($Matches.p)_$($Matches.k)".ToLowerInvariant()])"
}

function Get-EpsCaPasskeyIncludeRole {
    # PURE. 2.1.154: the registration-based group a template's Prod targets ({registeredGroup:<role>}) -> the role, or ''
    param($Template)
    if (-not $Template -or -not $Template.prod) { return '' }
    $m = [regex]::Match((ConvertTo-Json -InputObject $Template.prod -Depth 10 -Compress), '\{registeredGroup:([A-Za-z0-9_]+)\}')
    if ($m.Success) { $m.Groups[1].Value } else { '' }
}

function Get-EpsCaRegState {
    <# SQL READ. 2.1.153 / 2.1.154 review A: the registration-based groups -> @{ Made ("<persona>_<kind>" -> name, every group made on the
       Registration page); ExcludedBy (key -> @(names of the ON policies that still exclude the group)); Error ('' or why the groups could not be read) }.
       2.1.160 (Invardia 2026-12-19): the MFA templates leave nobody out any more. A policy made from an older template may still hold the exclusion
       until somebody updates it: ExcludedBy is for the guard below. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $o = @{ Made = @{}; ExcludedBy = @{}; Error = '' }
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT g.Persona, g.Kind, g.Name, l.Role AS LinkRole, c.DisplayName AS PolicyName, c.State AS PolicyState
FROM eps.AuthRegGroup g
LEFT JOIN eps.TgtLinkSnap l ON l.ObjectId = g.GroupObjectId AND l.TargetKind = N'CA'
LEFT JOIN eps.TgtCaSnap c ON c.PolicyId = l.TargetId
'@) | Where-Object { $_ }
    } catch { $o.Error = "the registration-based groups could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $o }
    foreach ($r in $rows) {
        $k = "$($r.Persona)_$($r.Kind)".ToLowerInvariant(); $o.Made[$k] = "$($r.Name)"
        if ("$($r.LinkRole)" -eq 'Exclude' -and "$($r.PolicyState)" -eq 'enabled') { if (-not $o.ExcludedBy[$k]) { $o.ExcludedBy[$k] = [System.Collections.Generic.List[string]]::new() }; $o.ExcludedBy[$k].Add("$($r.PolicyName)") }
    }
    $o
}

function Get-EpsCaPasskeyGuardReason {
    <# PURE. 2.1.154 review A D1: a passkey policy whose Prod includes a registration-based group may not leave Prod / be turned off / be rolled
       back / be removed while an ON policy still excludes that group - its people would be left without MFA. -> the reason, or $null #>
    param([string]$TemplateId, $Ctx, $Catalog = (Get-EpsCaTemplateCatalog))
    $role = Get-EpsCaPasskeyIncludeRole $Catalog.ById["$TemplateId"]; if (-not $role) { return $null }
    $k = ($role -replace '_Registered$', '').ToLowerInvariant()
    $by = if ($Ctx -is [System.Collections.IDictionary] -and $Ctx.Contains('RegExcludedBy') -and $Ctx.RegExcludedBy) { @($Ctx.RegExcludedBy[$k]) } else { @() }
    $by = @($by | Where-Object { $_ })
    if (-not $by.Count) { return $null }
    "$($by -join ', ') still exclude$(if ($by.Count -eq 1) { 's' }) the registration-based group of this policy - take the group out of $(if ($by.Count -eq 1) { 'its' } else { 'their' }) exclusions first (press ""Make it like the template ..."" on it: the template leaves nobody out of MFA any more), else its people would have no MFA"
}

function Test-EpsCaPasskeyBodyActive {
    <# PURE. 2.1.155 (the 2.1.154 security review's guard gap): does this policy BODY protect the registration-based group -GroupName -
       ON (enabled), at Prod by its name (a Prod name, or v1's name with no stage) and the group in its include? The include is matched by
       the group's id (from -Names, "group|<id>") or its name; a group whose id is not known counts as included (fail safe: the guard runs) #>
    param($Body, [string]$GroupName, [hashtable]$Names = @{}, $Catalog = (Get-EpsCaTemplateCatalog))
    if (-not $Body -or "$(Get-EpsCaV $Body 'state')" -ne 'enabled') { return $false }
    $st = (Get-EpsCaNameMatch -DisplayName "$(Get-EpsCaV $Body 'displayName')" -Catalog $Catalog).NameStage
    if ($st -and $st -ne 'Prod') { return $false }
    if (-not $GroupName) { return $true }
    $inc = @((Get-EpsCaList $Body 'conditions.users.includeGroups') | ForEach-Object { "$_".ToLowerInvariant() })
    $ids = @(foreach ($k in @($Names.Keys)) { $n = $Names[$k]; if ("$k" -like 'group|*' -and "$($n.Name)" -ieq $GroupName) { ("$k" -split '\|', 2)[1].ToLowerInvariant() } })
    if (@($inc | Where-Object { $_ -ieq $GroupName }).Count) { return $true }
    if ($ids.Count) { return [bool]@($inc | Where-Object { $_ -in $ids }).Count }
    $true
}

function Get-EpsCaPasskeyChangeGuardReason {
    <# PURE. 2.1.155 (the 2.1.154 security review's guard gap): the passkey guard (Get-EpsCaPasskeyGuardReason) on a change that is not a
       stage move - an Undo / a restore (a stored body put back) and an Edit. -Before = the policy as it is; -Patch = the top-level parts the
       change writes. Refused when the policy protects its registration-based group BEFORE and no longer AFTER (turned off, moved off Prod
       by its name, or the group taken out of its include) while an ON policy still excludes that group. -> the reason, or $null #>
    param([string]$TemplateId, $Before, $Patch, $Ctx, [hashtable]$Names = @{}, $Catalog)
    if (-not $TemplateId -or -not $Before -or -not $Patch) { return $null }
    if (-not $Catalog) { $Catalog = Get-EpsCaTemplateCatalog }
    if ($null -eq $Names) { $Names = @{} }
    $role = Get-EpsCaPasskeyIncludeRole $Catalog.ById["$TemplateId"]; if (-not $role -or -not $Before -or -not $Patch) { return $null }
    $k = ($role -replace '_Registered$', '').ToLowerInvariant()
    $gn = if ($Ctx -is [System.Collections.IDictionary] -and $Ctx.Contains('RegGroups') -and $Ctx.RegGroups) { "$($Ctx.RegGroups[$k])" } else { '' }
    $b = ConvertTo-Json -InputObject $Before -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    if (-not (Test-EpsCaPasskeyBodyActive -Body $b -GroupName $gn -Names $Names -Catalog $Catalog)) { return $null }
    $a = ConvertTo-Json -InputObject $Before -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    foreach ($p in @($Patch.Keys)) { $a["$p"] = (ConvertTo-Json -InputObject $Patch[$p] -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30) }
    if (Test-EpsCaPasskeyBodyActive -Body $a -GroupName $gn -Names $Names -Catalog $Catalog) { return $null }
    Get-EpsCaPasskeyGuardReason -TemplateId $TemplateId -Ctx $Ctx -Catalog $Catalog
}

function Resolve-EpsCaTemplateSlots {
    # one template value (a role reference or a literal) -> its SLOTS (a list): each slot = the names (string[]) that may
    # stand in that place. {breakGlassAccounts} is one slot per account.
    param([string]$Item, $Template, [string]$Stage, $Ctx, $Catalog = (Get-EpsCaTemplateCatalog))
    $out = [System.Collections.Generic.List[object]]::new()
    $one = { param($alts) $out.Add([string[]]@(@($alts) | Where-Object { $_ } | ForEach-Object { "$_" })) }
    switch -Regex ($Item) {
        '^\{policyPilotGroup\}$' {
            $ix = switch ($Stage) { 'Pilot2' { 1 } 'Pilot3' { 2 } default { 0 } }
            $methods = if ($Ctx.Method) { @($Ctx.Method) } else { @($Catalog.groupTargetingMethods) }
            $pl = @(foreach ($m in $methods) { $l = @($Template.groups.pilot[$m]); if ($m -eq 'Dynamic_Using_Tags') { $l } elseif ($l.Count -gt $ix) { $l[$ix] } })
            # 2.1.135 D9: the policy's pilot group through its definition (<CAnnn>_Pilot): an EPS-filled one is accepted / chosen too
            if ($Ctx.Method -eq 'Dynamic_Using_Tags') { $pl = @(Get-EpsCaDirectoryNames -Id "$($Template.id)_Pilot" -Names $pl -Ctx $Ctx) }
            & $one $pl; break }
        '^\{policyExcludeGroup\}$' {
            # 2.1.135 D9: a NEW exclude group gets the EPS_ name (<CAnnn>_Excluded found by its definition); one that is there keeps its name
            if ($Ctx.Strict) { & $one @("$($Ctx.Dir["$($Template.id)_Excluded"].Exclude)"); break }   # 2.1.146
            $xn = @($Template.groups.exclude); $xe = if ($Ctx.Dir) { $Ctx.Dir["$($Template.id)_Excluded"] }
            if ($xe -and $xe.Exclude -and -not @($xn | Where-Object { $_ -ieq "$($xe.Exclude)" }).Count) { $xn = @("$($xe.Exclude)") }
            & $one $xn; break }
        '^\{breakGlassGroup\}$' { $g = Get-EpsCaRoleGroupNames -Role $Catalog.breakGlassGroupRole -Ctx $Ctx -Catalog $Catalog; & $one $g; break }
        '^\{group:(.+)\}$' { $g = Get-EpsCaRoleGroupNames -Role $Matches[1] -Ctx $Ctx -Catalog $Catalog; if (-not @($g).Count) { $g = @("$Item (unknown target group)") }; & $one $g; break }
        '^\{breakGlassAccounts(?::(\w+))?\}$' {
            $want = $Matches[1]
            $acc = @($Ctx.BreakGlass.Accounts | Where-Object { $_ -and (-not $want -or "$($_.Method)" -ieq $want) })
            if (-not $acc.Count) { & $one @("(no break-glass account$(if ($want) { " with $want" }) is configured)") }
            foreach ($a in $acc) { & $one @("$($a.Upn)".ToLowerInvariant()) }
            break }
        '^\{authStrength:(\w+)\}$' { $k = $Matches[1]; & $one @($(if ($Ctx.AuthStrength -and $Ctx.AuthStrength[$k]) { $Ctx.AuthStrength[$k] } else { $Catalog.authStrengthDefaults[$k] })); break }
        '^\{namedLocation:(\w+)\}$' { $k = $Matches[1]; & $one @($(if ($Ctx.NamedLocation -and $Ctx.NamedLocation[$k]) { $Ctx.NamedLocation[$k] } else { $Catalog.namedLocationDefaults[$k] })); break }
        # 2.1.153 AUTHREG-WAVES-1 (coordinator's decision (a), 2026-12-18): a registration-based group (EPS-assigned (by registration),
        # eps.AuthRegGroup, made on Conditional Access > Registration). {registeredGroup:<Persona>_<Kind>_Registered} - an include: not made yet = not resolvable
        '^\{registeredGroup:(\w+)\}$' { $n = Get-EpsCaRegGroupName -Role $Matches[1] -Ctx $Ctx; & $one @($(if ($n) { $n } else { "$Item (the registration-based group is not made yet - make it on Conditional Access > Authentication methods)" })); break }
        '^\{.*\}$' { & $one @("$Item (not resolvable)"); break }
        default { & $one @($Item) }
    }
    , $out
}

function Get-EpsCaTemplateValue {
    # the template's value at a path for a stage (Prod applies the template's prod changes)
    param($Template, [string]$Path, [string]$Stage)
    if ($Stage -in 'Prod', 'Custom' -and $Template.prod -and $Template.prod.Contains($Path)) { return , $Template.prod[$Path] }
    Get-EpsCaV $Template.body $Path
}

function Get-EpsCaActualValues {
    # the tenant's value at a path, as names (a user by UPN, a group / role / location by its name; keywords as they are)
    param($Policy, [string]$Path, [string]$Kind, [hashtable]$Names = @{})
    $vals = Get-EpsCaList $Policy $Path
    if ($Kind -in 'user', 'group', 'role', 'location') {
        $vals = @(foreach ($v in $vals) {
            $n = $Names["$Kind|$("$v".ToLowerInvariant())"]
            if (-not $n) { $v } elseif ($Kind -eq 'user') { if ($n.Detail) { "$($n.Detail)".ToLowerInvariant() } else { $n.Name } } else { $n.Name } })
    }
    if ($Kind -eq 'clientAppTypes' -and (-not $vals.Count -or ($vals.Count -eq 1 -and $vals[0] -eq 'all'))) { $vals = @() }   # Graph: not set = all
    , @($vals)
}

function Compare-EpsCaPolicyToTemplate {
    <#
      The structured diff of a tenant policy against its template at a stage: one item per path that differs, with
      what the template wants (each place's acceptable names), what the tenant has, and what is missing / extra.
      Ids are compared by the NAME they resolve to (groups, users, roles, locations); application and service
      principal ids as they are. Lists are sets (order does not matter), keywords and controls case-insensitive.
    #>
    param([Parameter(Mandatory)]$Policy, [Parameter(Mandatory)]$Template, [string]$Stage = 'Initial', $Ctx = @{}, [hashtable]$Names = @{}, $Catalog = (Get-EpsCaTemplateCatalog))
    $diff = [System.Collections.Generic.List[object]]::new()
    $tb = Get-EpsCaTemplateValue $Template 'grantControls.builtInControls' $Stage; $ta = Get-EpsCaTemplateValue $Template 'grantControls.authenticationStrength.displayName' $Stage
    $ab = Get-EpsCaList $Policy 'grantControls.builtInControls'; $aa = Get-EpsCaV $Policy 'grantControls.authenticationStrength.displayName'
    $tCtl = @(@($tb) | Where-Object { $_ }).Count + $(if ($ta) { 1 } else { 0 }); $aCtl = @($ab).Count + $(if ($aa) { 1 } else { 0 })
    foreach ($path in $script:EpsCaComparePaths.Keys) {
        $kind = $script:EpsCaComparePaths[$path]
        $tv = Get-EpsCaTemplateValue $Template $path $Stage
        if ($kind -in 'scalar', 'bool', 'operator') {
            if ($kind -eq 'operator' -and $tCtl -le 1 -and $aCtl -le 1) { continue }   # one control: AND / OR means nothing
            $av = Get-EpsCaV $Policy $path
            if ($kind -eq 'bool') { $tv = [bool]$tv; $av = [bool]$av }
            $e = if ($null -eq $tv) { '' } elseif ("$tv" -match '^\{') { $rs = Resolve-EpsCaTemplateSlots -Item "$tv" -Template $Template -Stage $Stage -Ctx $Ctx -Catalog $Catalog; "$(@($rs[0])[0])" } else { "$tv" }
            $a = if ($null -eq $av) { '' } else { "$av" }
            if ($e -ine $a) { $diff.Add([ordered]@{ path = $path; expected = $e; actual = $a; missing = @(); extra = @() }) }
            continue
        }
        $slots = [System.Collections.Generic.List[object]]::new()
        foreach ($x in @(@($tv) | Where-Object { $null -ne $_ -and "$_" -ne '' })) { $rs = Resolve-EpsCaTemplateSlots -Item "$x" -Template $Template -Stage $Stage -Ctx $Ctx -Catalog $Catalog; foreach ($s in $rs) { $slots.Add($s) } }
        if ($kind -eq 'clientAppTypes' -and $slots.Count -eq 1 -and @($slots[0]) -contains 'all') { $slots.Clear() }
        $act = Get-EpsCaActualValues -Policy $Policy -Path $path -Kind $kind -Names $Names
        $used = [bool[]]::new($act.Count)
        $missing = [System.Collections.Generic.List[string]]::new()
        foreach ($s in $slots) {
            $hit = $false
            for ($i = 0; $i -lt $act.Count; $i++) { if (-not $used[$i] -and @($s | Where-Object { $_ -ieq $act[$i] }).Count) { $used[$i] = $true; $hit = $true; break } }
            if (-not $hit) { $missing.Add((@($s) -join ' or ')) }
        }
        $extra = @(for ($i = 0; $i -lt $act.Count; $i++) { if (-not $used[$i]) { $act[$i] } })
        if ($missing.Count -or $extra.Count) {
            $diff.Add([ordered]@{ path = $path; expected = (@($slots | ForEach-Object { @($_) -join ' or ' }) -join ', '); actual = ($act -join ', '); missing = @($missing); extra = @($extra) })
        }
    }
    $diff.ToArray()   # one item per difference (callers wrap it in @())
}

# ---- the break-glass exclusion (DESIGN §5.1a "every CA policy excludes the break-glass group except the break-glass policy")
# final round A #3: a policy that is off or report-only blocks no sign-in, so the break-glass check refuses a write only when
# the result is enforced (any other state, or none, counts as enforced) - CA095 under Manual_Assignment_Simple deploys at Initial
$script:EpsCaNoBlockStates = @('disabled', 'enabledForReportingButNotEnforced')
# BREAKGLASS-FIX-1 (owner 2026-12-07: "ca096-099 should not have bga exclusions - othe must"): the policies aimed AT the
# break-glass accounts, by the CA number their name starts with. THE one place this rule lives: the break-glass check
# (Test-EpsCaBreakGlassExclusion), the edit guard (Get-EpsCaEditPlan), the tenant check (EPS-Onboarding.ps1), the Get started
# list and the fix plan (Get-EpsCaBreakGlassFixPlan) all read it from here
# owner 2026-12-07 (decision 6c1a68f3, answered in the Invardia session: "ageed"): CA095 follows CA095-CA099
$script:EpsBreakGlassTargetPolicyPrefixes = @('CA091', 'CA092', 'CA095', 'CA096', 'CA097', 'CA098', 'CA099')
function Test-EpsCaBreakGlassTargetName {
    # $true when the policy's name starts with one of the prefixes (CA097-..., CA097 alone; never CA0970)
    param([string]$DisplayName)
    $n = (Split-EpsCaPolicyName "$DisplayName".Trim()).Bare
    foreach ($p in $script:EpsBreakGlassTargetPolicyPrefixes) { if ($n -match "^(?i)$p(?![0-9])") { return $true } }
    $false
}
function Get-EpsCaBreakGlassTargetSql {
    # the same rule as a SQL condition: the row is NOT one of the CA095-CA099 policies (a fixed text, no input)
    param([string]$Column = 'DisplayName')
    # 2.1.146: with and without the root (letters, digits and _ only - the _ is escaped for LIKE)
    $px = @(@('') + @($script:EpsCaNameRoots | Where-Object { $_ -match '^[A-Za-z0-9_]+$' }))
    '(' + (@(foreach ($r in $px) { foreach ($p in $script:EpsBreakGlassTargetPolicyPrefixes) { "$Column NOT LIKE '$($r.Replace('_', '[_]'))$p[^0-9]%' AND $Column <> '$r$p'" } }) -join ' AND ') + ')'
}
function Test-EpsCaBreakGlassExclusion {
    <#
      -BreakGlass @{ GroupIds (the break-glass group(s)); RelatedGroupIds (every break-glass group, the break-glass
      policy targets one); Accounts @{ Upn; Method; Id } }. A policy passes when it excludes a break-glass group, or
      excludes EVERY break-glass account. The break-glass policy (it targets the accounts) is exempt. Nothing configured =
      the check cannot run, and it says so (never a silent pass). Returns @{ Ok ($true / $false / $null); Exempt; Text; Missing; ShouldNot }.
      BREAKGLASS-FIX-1 (owner 2026-12-07: "ca096-099 should not have bga exclusions - othe must"): a CA095-CA099 policy that
      leaves a break-glass group or account OUT carries ShouldNot = $true - an ADDED finding. The lock-out verdict (Ok) is
      NEVER changed by it (2.1.102 review A #1, BLOCKING: an early "Ok" return let a broad CA097 that excludes ONE account
      past every write guard - framework GUARD-1.6, the break-glass exclusion is never releasable).
    #>
    param([Parameter(Mandatory)]$Policy, $BreakGlass = @{}, [bool]$IsBreakGlassPolicy)
    $r = Test-EpsCaBreakGlassExclusionCore -Policy $Policy -BreakGlass $BreakGlass -IsBreakGlassPolicy $IsBreakGlassPolicy
    $r.ShouldNot = $false
    # owner decision 0e38f108 (2026-12-07, by mail): "Rule applies at production only; pilot keeps the exclusion" - a
    # CA095-CA099 policy is at PRODUCTION when it is on (state enabled) and targets none of the break-glass templates' pilot
    # groups; report-only, off or aimed at a pilot group = a pilot stage, which keeps the template's exclusion (not flagged)
    $low0 = { param($a) @(@($a) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_".ToLowerInvariant() }) }
    $pilots = & $low0 (@($BreakGlass.PilotGroupIds) + @($BreakGlass.BlockPilotGroupIds) + @($BreakGlass.StrengthPilotGroupIds))
    $isProd = "$(Get-EpsCaV $Policy 'state')" -eq 'enabled' -and -not @(& $low0 (Get-EpsCaList $Policy 'conditions.users.includeGroups') | Where-Object { $pilots -contains $_ }).Count
    if ($isProd -and (Test-EpsCaBreakGlassTargetName "$(Get-EpsCaV $Policy 'displayName')")) {
        $low = { param($a) @(@($a) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_".ToLowerInvariant() }) }
        $rel = & $low (@($BreakGlass.RelatedGroupIds) + @($BreakGlass.GroupIds)); $aids = & $low (@($BreakGlass.Accounts | Where-Object { $_.Id }) | ForEach-Object { $_.Id })
        $xg0 = & $low (Get-EpsCaList $Policy 'conditions.users.excludeGroups'); $xu0 = & $low (Get-EpsCaList $Policy 'conditions.users.excludeUsers')
        if (@(@($xg0 | Where-Object { $rel -contains $_ }) + @($xu0 | Where-Object { $aids -contains $_ })).Count) {
            $r.ShouldNot = $true
            $r.ShouldNotText = 'should NOT leave out the break-glass accounts: CA095-CA099 are aimed at them - take the break-glass group / accounts out of its Exclude'
            # the lock-out verdict stands; only a policy that is otherwise fine reads as the "should not" finding
            if ($r.Ok -eq $true) { $r.Text = $r.ShouldNotText }
        }
    }
    $r
}

function Test-EpsCaBreakGlassExclusionCore {
    # the lock-out check itself (unchanged by BREAKGLASS-FIX-1) - called only through Test-EpsCaBreakGlassExclusion
    param([Parameter(Mandatory)]$Policy, $BreakGlass = @{}, [bool]$IsBreakGlassPolicy)
    $low = { param($a) @(@($a) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_".ToLowerInvariant() }) }
    $gids = & $low $BreakGlass.GroupIds; $rel = & $low (@($BreakGlass.RelatedGroupIds) + @($BreakGlass.GroupIds)); $acc = @($BreakGlass.Accounts | Where-Object { $_.Id })
    $aids = & $low ($acc | ForEach-Object { $_.Id })
    $iu = & $low (Get-EpsCaList $Policy 'conditions.users.includeUsers'); $ig = & $low (Get-EpsCaList $Policy 'conditions.users.includeGroups')
    # EPS full review 2026-11-26 (engine reviewer 1 #1, HIGH, lock-out): the exemption was given when the policy matched the
    # break-glass template by NAME, or included ANY break-glass account or group - whatever else it targeted. A break-glass
    # policy edited to All users + block, or any policy with one break-glass account + Global Administrator + block, then
    # passed and could lock out the other break-glass accounts and every admin. Now it is judged on the RESULT: exempt only
    # when it targets NOTHING BUT break-glass identities - no All users, no guests, no directory roles; every included user a
    # break-glass account; every included group a break-glass group (a break-glass TEMPLATE may also target its own pilot
    # group at the pilot stages). Anything broader gets the normal check: it must exclude the break-glass group or accounts.
    $ir = & $low (Get-EpsCaList $Policy 'conditions.users.includeRoles')
    $guests = $Policy.conditions.users.includeGuestsOrExternalUsers
    # 2.1.73 two-agent check (reviewer B #1 HIGH, #2 MEDIUM): only a break-glass TEMPLATE can be exempt (a policy without one
    # that targets only the break-glass accounts gets the normal check), its groups must be break-glass groups or the
    # break-glass templates' own pilot groups BY ID (never any group because of a name), and a block must keep the
    # template's exclusion of the trusted locations - so no policy can block every break-glass account everywhere
    $pil = & $low $BreakGlass.PilotGroupIds
    $broad = @($iu | Where-Object { $_ -in 'all', 'guestsorexternalusers' -or $aids -notcontains $_ }).Count -or $ir.Count -or $null -ne $guests -or
             @($ig | Where-Object { $rel -notcontains $_ -and $pil -notcontains $_ }).Count
    # OWNER 2026-11-26 (relayed by Invardia, on this fix): "break glass must access from any locations", then "sorry ca095
    # blocks mfa auth from outside, that is by design. no chg". So an exempt break-glass template may only ask for what a
    # break-glass account can meet - MFA or an authentication strength (the FIDO templates) - and the ONE block allowed is
    # CA095's design: outside the trusted locations (excludeLocations AllTrusted), and only for the MFA-method break-glass
    # accounts (a block that names a FIDO break-glass account, or blocks everywhere, is refused). Any other grant (compliant
    # device, domain joined, an approved app, terms of use, custom controls) gets the normal check. (Two-agent check B #1.)
    # (Get-EpsCaList returns its list wrapped - ", @(...)" - so it is assigned first: @(Get-EpsCaList ...) would be ONE item,
    # the list itself, and "-contains 'block'" was never true that way)
    $cl = Get-EpsCaList $Policy 'grantControls.builtInControls'
    $controls = @($cl | ForEach-Object { "$_".ToLowerInvariant() })
    $blocks = $controls -contains 'block'
    $xl = Get-EpsCaList $Policy 'conditions.locations.excludeLocations'
    $trustedOut = @($xl) -contains 'AllTrusted'
    # 2.1.73 two-agent check B (final round): a block may name ONLY MFA-method accounts (an account without a method counts as
    # not MFA) and only the MFA break-glass group(s) or a pilot group - never the main or the FIDO break-glass group (#1, #3);
    # an authentication strength may not include an MFA-method account or the MFA group: they could not meet it (#2)
    $mfaG = & $low $BreakGlass.MfaGroupIds; $bpil = & $low $BreakGlass.BlockPilotGroupIds
    $incAcc = @($acc | Where-Object { $iu -contains "$($_.Id)".ToLowerInvariant() })
    $fidoBlocked = $blocks -and (@($incAcc | Where-Object { "$($_.Method)" -ine 'MFA' }).Count -or @($ig | Where-Object { $mfaG -notcontains $_ -and $bpil -notcontains $_ }).Count)
    $strength = Get-EpsCaV $Policy 'grantControls.authenticationStrength'
    # final round B #1: a strength may name only FIDO-method accounts (no method = not FIDO) and only the FIDO break-glass
    # group(s) or the strength templates' unshared pilot groups - never the main group or a pilot group the MFA templates share
    $fidoG = & $low $BreakGlass.FidoGroupIds; $spil = & $low $BreakGlass.StrengthPilotGroupIds
    $mfaStrength = $null -ne $strength -and (@($incAcc | Where-Object { "$($_.Method)" -ine 'FIDO' }).Count -or @($ig | Where-Object { $fidoG -notcontains $_ -and $spil -notcontains $_ }).Count)
    # 2.1.75 review A3 = B1 (2.1.76): the strength must be THE FIDO strength (setting CA.AuthStrengthFidoName, resolved to its
    # id in the context) - any other strength (a custom one the FIDO keys cannot meet, a WHfB-only one) could lock the FIDO
    # break-glass accounts out. By id when both sides carry one (a body EPS-CaWrite resolved), else by name (a template body);
    # the FIDO strength not known = not exempt (stricter, never looser)
    $fs = $BreakGlass.FidoStrength
    $sId = if ($null -ne $strength) { "$(Get-EpsCaV $strength 'id')" } else { '' }; $sName = if ($null -ne $strength) { "$(Get-EpsCaV $strength 'displayName')" } else { '' }
    $isStrength = { param($x) if (-not $x) { $false } elseif ($sId -and "$($x.Id)") { $sId -ieq "$($x.Id)" } elseif ($sName -and "$($x.Name)") { $sName.Trim() -ieq "$($x.Name)".Trim() } else { $false } }
    # 2.1.152 PASSKEY-1: the device-bound passkey strength is the FIDO strength's successor - a FIDO-method
    # break-glass account meets it (a security key is a device-bound passkey); any other strength is still not exempt
    $fidoStrengthOk = if ($null -eq $strength) { $true } elseif (-not $fs -and -not $BreakGlass.DeviceStrength) { $false } else { (& $isStrength $fs) -or @(@($BreakGlass.DeviceStrength) | Where-Object { $_ -and (& $isStrength $_) }).Count -gt 0 }
    # 2.1.152 break-glass split (owner 2026-12-18: "bga 0 was the old mfa, and bga 1+2 was the fido2"): the phone passkey strength (CA092)
    # may name only the phone (MFA-method) accounts and the mobile / MFA groups - a security-key account could never meet it
    if ($null -ne $strength -and @(@($BreakGlass.PhoneStrength) | Where-Object { $_ -and (& $isStrength $_) }).Count) {
        $mfaStrength = [bool](@($incAcc | Where-Object { "$($_.Method)" -ine 'MFA' }).Count -or @($ig | Where-Object { $mfaG -notcontains $_ -and $spil -notcontains $_ }).Count); $fidoStrengthOk = $true
    }
    $grantOk = -not @($controls | Where-Object { $_ -notin 'mfa', 'block' }).Count -and -not (Get-EpsCaV $Policy 'grantControls.termsOfUse') -and -not (Get-EpsCaV $Policy 'grantControls.customAuthenticationFactors')
    if ($IsBreakGlassPolicy -and -not $broad -and ($iu.Count -or $ig.Count) -and $grantOk -and -not $mfaStrength -and $fidoStrengthOk -and (-not $blocks -or ($trustedOut -and -not $fidoBlocked))) {
        return @{ Ok = $true; Exempt = $true; Text = 'a break-glass policy (it targets only the break-glass accounts)'; Missing = @() }
    }
    # TRUST-1 point 2 (Invardia 2026-11-12 Q1; review: never hide a DEFINITE lock-out): a configured account whose id could
    # not be resolved cannot be compared. A resolved account the policy does NOT exclude is a lock-out risk whatever the
    # unresolved ones are (Ok $false); only when every resolved account is excluded and some are unresolved is the answer
    # unknown (Ok $null) - "excludes every account" is never judged on a subset
    $noId = @(@($BreakGlass.Accounts) | Where-Object { $_ -and -not $_.Id } | ForEach-Object { "$($_.Upn)" })
    $unresolved = "the break-glass account(s) $($noId -join ', ') could not be resolved to an id (deleted, or not readable) - the check cannot run this time; check the break-glass accounts in Get Started > Break-glass accounts"
    # 2.1.128 BG-ID-STORE-1 v2: in the web app's plan (-NoGraph) an account with no stored id - the text says what the targeting read
    # job's last lookup found (FillState) and whether that job runs (FillJobOff); not found = the "could not be resolved" text above;
    # nothing recorded yet = the wait, and what it means when it stays. Always fail closed (Ok $null: the confirm stays greyed out)
    $noIdAcc = @(@($BreakGlass.Accounts) | Where-Object { $_ -and -not $_.Id })
    if ($noIdAcc.Count -and -not @($noIdAcc | Where-Object { -not $_.Pending -or "$($_.FillState)" -eq 'notfound' }).Count) {
        $who = "the break-glass account(s) $($noId -join ', '): the id is not resolved yet - the engine fills it"
        # (build (2) review B: the job off says how to go on; a last lookup that failed for a moment says where to look)
        # build (3) review B: the job off has three causes, each with its own way out
        $offAcc = @($noIdAcc | Where-Object { $_.FillJobOff })[0]
        $offWhere = if ($offAcc) { "$($offAcc.FillJobOffWhere)" } else { '' }
        $unresolved = if ($offAcc -and $offWhere -eq 'master') { "$who when the job `"Read the groups`" runs, but all jobs are switched off - switch on `"$(if ($offAcc.FillSetting -and $offAcc.FillSetting.MasterLabel) { $offAcc.FillSetting.MasterLabel } else { 'Jobs run (master switch)' })`" in Settings > General, then open this again after its next run" }
                      elseif ($offAcc -and $offWhere -eq 'setting') { "$who when the job `"Read the groups`" runs, but that job is switched off - switch on `"$(if ($offAcc.FillSetting) { $offAcc.FillSetting.Label } else { 'Read the targeting groups, Conditional Access and Intune assignments' })`" in Settings > $(if ($offAcc.FillSetting) { $offAcc.FillSetting.Group } else { 'EPS-assigned groups: read' }), then open this again after its next run" }
                      elseif ($offAcc) { "$who when the job `"Read the groups`" runs, but that job is switched off - switch it on in Operations > Jobs, then open this again after its next run" }
                      elseif (@($noIdAcc | Where-Object { "$($_.FillState)" -eq 'error' }).Count) { "$who on its next run (within about an hour), but its last lookup could not read the account; open this again then. If this still shows after that, open the last run of the job `"Read the groups`" (Operations > Jobs) for why" }
                      elseif (@($noIdAcc | Where-Object { -not "$($_.FillState)" }).Count) { "$who on its next run (within about an hour); open this again then. If this still shows after that, the account is deleted or not readable - check the break-glass accounts in Get Started > Break-glass accounts" }
                      else { "$who on its next run (within about an hour); open this again then. If this still shows after that, open the last run of the job `"Read the groups`" (Operations > Jobs) for why" }
    }
    if (-not $gids.Count -and -not $aids.Count) {
        if ($noId.Count) { return @{ Ok = $null; Exempt = $false; Text = $unresolved; Missing = @() } }
        return @{ Ok = $null; Exempt = $false; Text = 'no break-glass group or account is known (set the accounts up first) - the check cannot run'; Missing = @() }
    }
    $xg = & $low (Get-EpsCaList $Policy 'conditions.users.excludeGroups'); $xu = & $low (Get-EpsCaList $Policy 'conditions.users.excludeUsers')
    if (@($xg | Where-Object { $gids -contains $_ }).Count) { return @{ Ok = $true; Exempt = $false; Text = 'excludes the break-glass group'; Missing = @() } }
    $miss = @($acc | Where-Object { $xu -notcontains "$($_.Id)".ToLowerInvariant() } | ForEach-Object { $_.Upn })
    if (-not $miss.Count -and $noId.Count) { return @{ Ok = $null; Exempt = $false; Text = $unresolved; Missing = @() } }
    if ($aids.Count -and -not $miss.Count) { return @{ Ok = $true; Exempt = $false; Text = 'excludes every break-glass account'; Missing = @() } }
    # BG-FINDING-EXEMPT-1 (owner 2026-12-09: "how can i ignore or excempt findings like this" / "yes C"): a policy that CANNOT
    # reach the break-glass accounts is no lock-out risk, so no finding - judged on what it targets, never on its name
    $un = Get-EpsCaBreakGlassUnreachable -Policy $Policy -BreakGlass $BreakGlass -AccountIds $aids -RelatedGroupIds $rel -Unresolved $noId.Count
    if ($un) { return @{ Ok = $true; Exempt = $false; Unreachable = $true; Text = $un; Missing = @() } }
    @{ Ok = $false; Exempt = $false; Missing = @($miss)
       Text = "does NOT exclude the break-glass group$(if ($miss.Count) { ", nor $($miss.Count) break-glass account(s): $($miss -join ', ')" }) - a lock-out risk" }
}

function Get-EpsCaBreakGlassUnreachable {
    <# PURE. BG-FINDING-EXEMPT-1 (owner 2026-12-09, "yes C" part A): why a policy that does not exclude the break-glass accounts
       still cannot lock them out - a short text - or '' when it may reach them. Two cases only:
         (ii) it blocks ONLY device code flow and / or authentication transfer (grant = block and nothing else, the transfer
              methods set and nothing but those two) - every other sign-in of the break-glass accounts is untouched;
         (i)  it includes ONLY named users and / or groups: no user is a break-glass account, no group is a break-glass group,
              and every group is one whose members EPS knows completely and that holds none of them (-BreakGlass.ClearGroupIds,
              Get-EpsCaBreakGlassClearGroups). Never for All users, guests, a directory role, a group EPS cannot resolve, a
              policy that targets nobody, or while a break-glass account could not be resolved to an id (-Unresolved); never
              without a known break-glass account id, or while a break-glass group's members are not known completely
              (-BreakGlass.GroupMembers). #>
    param([Parameter(Mandatory)]$Policy, $BreakGlass = @{}, [string[]]$AccountIds = @(), [string[]]$RelatedGroupIds = @(), [int]$Unresolved = 0)
    $low = { param($a) @(@($a) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_".Trim().ToLowerInvariant() }) }
    # (Get-EpsCaList returns its list wrapped: assigned first, then counted)
    # (2.1.110 gate round 3: every & $low result is wrapped in @() - one value comes back as a bare string, and 'block'[0] is
    #  'b', so case (ii) never matched; case (ii) is judged first and on its own, whatever the users are)
    $cl = Get-EpsCaList $Policy 'grantControls.builtInControls'; $controls = @(& $low $cl)
    $tou = Get-EpsCaList $Policy 'grantControls.termsOfUse'; $caf = Get-EpsCaList $Policy 'grantControls.customAuthenticationFactors'
    $onlyBlock = $controls.Count -eq 1 -and "$($controls[0])" -eq 'block' -and $null -eq (Get-EpsCaV $Policy 'grantControls.authenticationStrength') -and -not @($tou).Count -and -not @($caf).Count
    $tm = @(& $low (@(Get-EpsCaV $Policy 'conditions.authenticationFlows.transferMethods') | ForEach-Object { "$_" -split ',' }))
    if ($onlyBlock -and $tm.Count -and -not @($tm | Where-Object { $_ -notin 'devicecodeflow', 'authenticationtransfer' }).Count) {
        $what = @($tm | Select-Object -Unique | ForEach-Object { if ($_ -eq 'devicecodeflow') { 'device code flow' } else { 'authentication transfer' } }) -join ' and '
        return "cannot lock the break-glass accounts out: it blocks only $what - their other sign-ins are not touched"
    }
    if ($Unresolved -gt 0) { return '' }
    $iu = @(& $low (Get-EpsCaList $Policy 'conditions.users.includeUsers')); $ig = @(& $low (Get-EpsCaList $Policy 'conditions.users.includeGroups'))
    $ir = Get-EpsCaList $Policy 'conditions.users.includeRoles'
    if (@($ir).Count -or $null -ne (Get-EpsCaV $Policy 'conditions.users.includeGuestsOrExternalUsers')) { return '' }
    if (-not ($iu.Count -or $ig.Count)) { return '' }
    if (@($iu | Where-Object { $_ -in 'all', 'guestsorexternalusers' }).Count) { return '' }
    $aids = @(& $low $AccountIds); $rel = @(& $low $RelatedGroupIds); $clear = @(& $low $BreakGlass.ClearGroupIds)
    $users = @($iu | Where-Object { $_ -ne 'none' })
    # 2.1.110 review round 1 (HIGH 1): "not a break-glass account" is judged only when (a) at least one break-glass account id is
    # known AND (b) EPS knows the members of EVERY break-glass group completely (-BreakGlass.GroupMembers, Get-EpsCaKnownGroupMembers:
    # the same rule as the included groups) and none of the named users is one of them. A group-only setup (no account ids), or a
    # break-glass group EPS does not know completely, gives no relief - the finding stays.
    if (-not $aids.Count) { return '' }
    # gate round 4 (reviewer A, LOW 3): a configured break-glass group that could not be read = its members are unknown = no relief
    if (@(@($BreakGlass.UnreadGroups) | Where-Object { "$_" }).Count) { return '' }
    if (@($users | Where-Object { $aids -contains $_ }).Count) { return '' }
    $gm = $BreakGlass.GroupMembers
    foreach ($bg in $rel) {
        $known = $gm -is [System.Collections.IDictionary] -and $gm.Contains($bg)
        if (-not $known) { return '' }
        $mem = @(& $low $gm[$bg])
        if (@($users | Where-Object { $mem -contains $_ }).Count) { return '' }
    }
    foreach ($g in $ig) { if ($rel -contains $g -or $clear -notcontains $g) { return '' } }
    $parts = @(if ($users.Count) { "$($users.Count) named user(s) that are not break-glass accounts" }; if ($ig.Count) { "$($ig.Count) group(s) whose members Entra Policy Suite knows and that hold none of them" })
    if (-not $parts.Count) { return 'cannot reach the break-glass accounts: it includes nobody' }
    "cannot reach the break-glass accounts: it includes only $($parts -join ' and ')"
}

$script:EpsCaKnownGroupHours = 6
function Get-EpsCaKnownGroupSql {
    <# the SQL condition "EPS knows the members of this group (alias -G, eps.TgtGroupSnap) COMPLETELY" - the one rule for the
       included groups and the break-glass groups (2.1.110 review round 1, LOW 9): the snapshot is at most 6 hours old, the
       group is not Dynamic (no rule: its membership changes by itself), no nested group is among its members, and as many
       members are listed as Entra counted (a partial or failed list never counts) #>
    param([string]$G = 'g')
    "$G.MemberCount IS NOT NULL AND $G.SeenAtUtc >= DATEADD(hour, -$($script:EpsCaKnownGroupHours), SYSUTCDATETIME()) AND ISNULL($G.GroupType, N'') <> N'Dynamic' AND $G.MembershipRule IS NULL AND $G.MemberCount = (SELECT COUNT(*) FROM eps.TgtMemberSnap m0 WHERE m0.GroupObjectId = $G.ObjectId) AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m1 WHERE m1.GroupObjectId = $G.ObjectId AND m1.MemberType = N'group')"
}

function Get-EpsCaBreakGlassClearGroups {
    <# SQL READ. BG-FINDING-EXEMPT-1: the groups whose members EPS knows COMPLETELY (Get-EpsCaKnownGroupSql) and that hold
       none of the break-glass accounts (-AccountIds, plus the known members of the break-glass groups the caller adds) - from
       the targeting sync's snapshot (eps.TgtGroupSnap / eps.TgtMemberSnap). Any other group is "not known" and the
       break-glass check stays a finding (conservative). No account with an id = no group is clear. Never throws: unreadable = none. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$AccountIds = @())
    $ids = @($AccountIds | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $ids.Count) { return , @() }
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query @"
SELECT CONVERT(NVARCHAR(36), g.ObjectId) AS GroupId FROM eps.TgtGroupSnap g
WHERE $(Get-EpsCaKnownGroupSql -G 'g')
  AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId AND m.MemberId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@a)))
"@)
        , @($rows | ForEach-Object { "$($_.GroupId)".ToLowerInvariant() } | Where-Object { $_ -match '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$' })
    } catch { , @() }
}

function Get-EpsCaKnownGroupMembers {
    <# SQL READ. 2.1.110 review round 1 (HIGH 1): the members of each of -GroupIds that EPS knows COMPLETELY (Get-EpsCaKnownGroupSql)
       -> @{ "<group id>" = @(member ids, lower case) }. A group not in the result is NOT known (the caller then gives no relief).
       Never throws: unreadable = an empty table. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @())
    $out = @{}
    $ids = @($GroupIds | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $ids.Count) { return $out }
    try {
        $known = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = (ConvertTo-Json -InputObject @($ids) -Compress) } -Query @"
SELECT CONVERT(NVARCHAR(36), g.ObjectId) AS GroupId FROM eps.TgtGroupSnap g
WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@a)) AND $(Get-EpsCaKnownGroupSql -G 'g')
"@)
        foreach ($k in $known) { $out["$($k.GroupId)".ToLowerInvariant()] = [System.Collections.Generic.List[string]]::new() }
        if (-not $out.Count) { return $out }
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = (ConvertTo-Json -InputObject @($out.Keys) -Compress) } -Query @'
SELECT CONVERT(NVARCHAR(36), m.GroupObjectId) AS GroupId, CONVERT(NVARCHAR(36), m.MemberId) AS MemberId FROM eps.TgtMemberSnap m
WHERE m.GroupObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@a))
'@)
        foreach ($r in $rows) { $g = "$($r.GroupId)".ToLowerInvariant(); if ($out.ContainsKey($g)) { $out[$g].Add("$($r.MemberId)".ToLowerInvariant()) } }
        $res = @{}; foreach ($k in @($out.Keys)) { $res[$k] = @($out[$k]) }
        $res
    } catch { @{} }
}

# ---- the drift baseline: the policy's body, canonical ------------------------------------------------------------------
function ConvertTo-EpsCaCanonical {
    # what an operator means by "the policy": name, state, conditions, grant and session - keys sorted, lists of values
    # sorted, empty / null left out, read-only noise (@odata, created / modified times, the strength's own details) dropped
    # GRAPH-BETA-1 (2.1.150): EVERY key that holds '@odata' is noise - also an annotation on a property ("authenticationStrength@odata.context",
    # whose value names the Graph version it was read on), so the move to beta never reads as a change. -Legacy = the rule before 2.1.150
    # (only keys that START with @odata) - only to recognise a hash stored by an older version (Invoke-EpsCaBetaTakeover)
    param([Parameter(Mandatory)]$Policy, [switch]$Legacy)
    $odata = if ($Legacy) { '@odata*' } else { '*@odata*' }
    $walk = $null
    $walk = {
        param($v, [string]$key)
        if ($null -eq $v) { return $null }
        if ($v -is [string] -or $v -is [ValueType]) { if ($v -is [string] -and $v -eq '') { return $null }; return $v }
        $isMap = $v -is [System.Collections.IDictionary] -or $v -is [System.Management.Automation.PSCustomObject]
        if ($isMap) {
            $keys = if ($v -is [System.Collections.IDictionary]) { @($v.Keys) } else { @($v.PSObject.Properties.Name) }
            if ($key -eq 'authenticationStrength') { $keys = @($keys | Where-Object { $_ -in 'id', 'displayName' }) }
            $o = [ordered]@{}
            foreach ($k in @($keys | Sort-Object { "$_" } -CaseSensitive)) {
                if ("$k" -like $odata -or "$k" -in 'createdDateTime', 'modifiedDateTime', 'id', 'templateId') { if (-not ($key -eq 'authenticationStrength' -and "$k" -eq 'id')) { continue } }
                $x = & $walk $(if ($v -is [System.Collections.IDictionary]) { $v[$k] } else { $v.$k }) "$k"
                if ($null -ne $x) { $o["$k"] = $x }
            }
            if (-not $o.Count) { return $null }
            return $o
        }
        if ($v -is [System.Collections.IEnumerable]) {
            $items = @(foreach ($i in $v) { $x = & $walk $i $key; if ($null -ne $x) { , $x } })
            if (-not $items.Count) { return $null }
            if (-not @($items | Where-Object { $_ -isnot [string] -and $_ -isnot [ValueType] }).Count) { $items = @($items | Sort-Object { "$_" } -CaseSensitive) }
            return , @($items)
        }
        $v
    }
    $out = [ordered]@{}
    foreach ($k in 'conditions', 'displayName', 'grantControls', 'sessionControls', 'state') {
        $x = & $walk (Get-EpsCaV $Policy $k) $k
        if ($null -ne $x) { $out[$k] = $x }
    }
    $out
}

function Get-EpsCaBodyHash {
    param([Parameter(Mandatory)]$Policy, [switch]$Legacy)
    $j = (ConvertTo-EpsCaCanonical $Policy -Legacy:$Legacy) | ConvertTo-Json -Compress -Depth 20
    -join ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($j)) | ForEach-Object { $_.ToString('x2') })
}

function Compare-EpsCaCanonical {
    # the paths where two canonical bodies differ: @{ path; before; after } (values as compact JSON)
    param($Before, $After, [string]$Prefix = '')
    $out = [System.Collections.Generic.List[object]]::new()
    $isMap = { param($x) $x -is [System.Collections.IDictionary] }
    if ((& $isMap $Before) -and (& $isMap $After)) {
        foreach ($k in @(@($Before.Keys) + @($After.Keys) | Select-Object -Unique | Sort-Object)) {
            foreach ($d in (Compare-EpsCaCanonical -Before $Before[$k] -After $After[$k] -Prefix $(if ($Prefix) { "$Prefix.$k" } else { "$k" }))) { $out.Add($d) }
        }
        return $out.ToArray()
    }
    $ja = if ($null -eq $Before) { '' } else { ConvertTo-Json -InputObject $Before -Compress -Depth 20 }
    $jb = if ($null -eq $After) { '' } else { ConvertTo-Json -InputObject $After -Compress -Depth 20 }
    if ($ja -cne $jb) { $out.Add([ordered]@{ path = $Prefix; before = $ja; after = $jb }) }
    $out.ToArray()
}

function Format-EpsCaIds {
    # a text with ids -> the same text with each known id followed by its name
    param([string]$Text, [hashtable]$Names = @{})
    if (-not $Text) { return $Text }
    $byId = @{}; foreach ($k in $Names.Keys) { $id = ($k -split '\|', 2)[1]; if ($id -and -not $byId.ContainsKey($id)) { $n = $Names[$k]; $byId[$id] = $(if ($n.Kind -eq 'user' -and $n.Detail) { $n.Detail } else { $n.Name }) } }
    [regex]::Replace($Text, '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}', { param($m) $n = $byId[$m.Value.ToLowerInvariant()]; if ($n) { "$($m.Value) ($n)" } else { $m.Value } })
}

# ---- the review of one policy (stored by the engine; the page shows it) --------------------------------------------------
function Get-EpsCaReview {
    <#
      Template match, stage (from the name and from the real state), the diff against the template at the real stage,
      the break-glass exclusion, the canonical hash. Pure: -Names and -Ctx come from the engine's read.
    #>
    param([Parameter(Mandatory)]$Policy, [hashtable]$Names = @{}, $Ctx = @{}, $Catalog = (Get-EpsCaTemplateCatalog))
    $nm = Get-EpsCaNameMatch -DisplayName "$(Get-EpsCaV $Policy 'displayName')" -Catalog $Catalog
    $Ctx = Select-EpsCaContext -Ctx $Ctx -DisplayName "$(Get-EpsCaV $Policy 'displayName')"   # 2.1.146: a policy with the root is compared with the new groups
    $st = Get-EpsCaStage -Policy $Policy -Names $Names -Catalog $Catalog
    $t = $nm.Template
    $diff = @(); $notes = [System.Collections.Generic.List[string]]::new()
    if ($t) {
        $diff = @(Compare-EpsCaPolicyToTemplate -Policy $Policy -Template $t -Stage $st.Stage -Ctx $Ctx -Names $Names -Catalog $Catalog)
        $want = "$($t.name)".Substring([Math]::Min("$($t.name)".Length, 6))
        if (-not $nm.VersionCopy -and $nm.Rest -and $want -and $nm.Rest -ine $want) { $diff = @($diff) + @([ordered]@{ path = 'displayName'; expected = "$($nm.Prefix)$($nm.TemplateId)-<stage>-$want"; actual = "$(Get-EpsCaV $Policy 'displayName')"; missing = @(); extra = @() }) }
        if ($t.incomplete) { $notes.Add("template $($t.id) is incomplete ($(@($t.gaps) -join '; '))") }
        if ($st.Stage -eq 'Custom') { $notes.Add('the stage is not one of the standard stages: compared with the template''s Prod body') }
    } elseif ($nm.TemplateId) { $notes.Add("$($nm.TemplateId) is not in the template library") }
    else { $notes.Add('the name does not carry a CA number (CAnnn-...): no template to compare with') }
    if (-not $Ctx.Method) { $notes.Add('it is not chosen yet who fills the groups: every group name a template can have is accepted') }
    $bg = Test-EpsCaBreakGlassExclusion -Policy $Policy -BreakGlass $Ctx.BreakGlass -IsBreakGlassPolicy ([bool]($t -and $t.breakGlassPolicy))
    [ordered]@{
        templateId = $nm.TemplateId; templateVersion = $(if ($t) { $t.version }); templateName = $(if ($t) { $t.name }); inLibrary = [bool]$t; incomplete = [bool]($t -and $t.incomplete)
        nameStage = $nm.NameStage; versionCopy = $nm.VersionCopy; stage = $st.Stage; stageNote = $st.Note
        stageMismatch = [bool]($nm.NameStage -and $nm.NameStage -ne $st.Stage)
        matches = [bool]($t -and -not @($diff).Count); diffCount = @($diff).Count; diff = @($diff)
        # 2.1.74 (two-agent LOW A1): enforced = the policy can block a sign-in now (on, not report-only) - an off or
        # report-only one is shown "off or report-only", never MISSING, and is no finding; the write that would turn it on is refused
        breakGlass = [ordered]@{ ok = $bg.Ok; exempt = [bool]$bg.Exempt; text = $bg.Text; missing = @($bg.Missing); enforced = ("$(Get-EpsCaV $Policy 'state')" -notin $script:EpsCaNoBlockStates)
            shouldNot = [bool]$bg.ShouldNot; unreachable = [bool]$bg.Unreachable }   # BG-FINDING-EXEMPT-1: it cannot reach the break-glass accounts   # BREAKGLASS-FIX-1: a CA095-CA099 policy that leaves the break-glass accounts out
        hash = (Get-EpsCaBodyHash $Policy); notes = @($notes)
    }
}

function Get-EpsCaTemplateFixBody {
    <# PURE. TEMPLATE-DIFF-VIEW-1 (owner 2026-12-09: "where is the view button to show the differences and what to fix"): the
       policy as it would be "like the template" - each difference of the engine's review (-Diff: path / expected / actual /
       missing / extra, names) applied to a COPY of the policy's body, the ids looked up in -Names (the names EPS stores:
       "kind|id" -> @{ Name; Detail }). NOTHING is written here: the page opens the policy's own Edit with this body (the plan,
       the backup, the confirmation, the engine's write, the read back - the CA rule). A value that cannot be put in (a name
       whose id EPS does not know, a value the template could not resolve) is left as it is and named in Unresolved: the person
       adds it in the form. The state is never changed here (the stage move does that).
       -> @{ Body; Filled (paths); Unresolved (texts); Names (id -> name of each id put in) } #>
    param([Parameter(Mandatory)]$Policy, [object[]]$Diff = @(), [hashtable]$Names = @{}, [string]$Stage)
    $b = ConvertTo-Json -InputObject $Policy -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    $filled = [System.Collections.Generic.List[string]]::new(); $un = [System.Collections.Generic.List[string]]::new(); $added = [ordered]@{}
    $kw = @('all', 'none', 'guestsorexternalusers', 'alltrusted')
    $bad = '\((not resolvable|unknown target group|no break-glass account)'
    $idOf = { param($kind, $name)
        $t = "$name".Trim()
        if ($t.ToLowerInvariant() -in $kw) { return $t }   # a keyword stands as it is
        foreach ($k in @($Names.Keys)) {
            if ("$k" -notlike "$kind|*") { continue }
            $n = $Names[$k]
            if ("$($n.Name)" -ieq $t -or ($kind -eq 'user' -and "$($n.Detail)" -ieq $t)) { $id = ("$k" -split '\|', 2)[1]; $added[$id] = $t; return $id }
        }
        $null }
    $nameOf = { param($kind, $v) $n = $Names["$kind|$("$v".ToLowerInvariant())"]; if (-not $n) { "$v" } elseif ($kind -eq 'user' -and $n.Detail) { "$($n.Detail)".ToLowerInvariant() } else { "$($n.Name)" } }
    $set = { param([string]$path, $value)
        $parts = $path -split '\.'; $o = $b
        for ($i = 0; $i -lt $parts.Count - 1; $i++) { if ($o[$parts[$i]] -isnot [System.Collections.IDictionary]) { $o[$parts[$i]] = @{} }; $o = $o[$parts[$i]] }
        $o[$parts[-1]] = $value }
    foreach ($d in @($Diff)) {
        if (-not $d) { continue }
        $path = "$($d.path)"; $kind = $script:EpsCaComparePaths[$path]
        if ($path -eq 'displayName') {
            $want = "$($d.expected)"
            if ($want -match '<stage>') {
                if ($Stage -notin $script:EpsCaStageOrder) { $un.Add("Name: set it yourself to $($d.expected) (the stage it is at is not one of the template's)"); continue }
                $want = $want.Replace('<stage>', $Stage)
            }
            $b['displayName'] = $want; $filled.Add($path); continue
        }
        if (-not $kind) { $un.Add("$($path): change it yourself to $($d.expected)"); continue }
        if ($kind -in 'scalar', 'bool', 'operator') {
            $e = "$($d.expected)"
            if ($e -match $bad) { $un.Add("$($path): the template's value could not be worked out ($e) - set it yourself"); continue }
            if ($path -eq 'grantControls.authenticationStrength.displayName') {
                if (-not $e) { if ($b['grantControls'] -is [System.Collections.IDictionary]) { $b['grantControls'].Remove('authenticationStrength') } }
                else { $sid = & $idOf 'authStrength' $e; if (-not $sid) { $un.Add("$($path): pick the authentication strength '$e' yourself (its id is not known)"); continue }; & $set 'grantControls.authenticationStrength' @{ id = $sid } }
                $filled.Add($path); continue
            }
            $v = if ($kind -eq 'bool') { $e -ieq 'true' } elseif ($e -eq '') { $null } elseif ($e -match '^\d+$') { [int]$e } else { $e }
            & $set $path $v; $filled.Add($path); continue
        }
        # a list: the extra values out, the missing ones in (an id by the name EPS stores for it)
        $isId = $kind -in 'user', 'group', 'role', 'location'
        $cl = Get-EpsCaList $b $path; $cur = @($cl)
        $extra = [System.Collections.Generic.List[string]]::new(); foreach ($x in @($d.extra)) { if ("$x" -ne '') { $extra.Add("$x") } }
        $keep = @(foreach ($v in $cur) {
            $shown = if ($isId) { & $nameOf $kind $v } else { "$v" }
            $hit = -1; for ($i = 0; $i -lt $extra.Count; $i++) { if ($extra[$i] -ieq $shown -or $extra[$i] -ieq "$v") { $hit = $i; break } }
            if ($hit -ge 0) { $extra.RemoveAt($hit) } else { $v } })
        $add = @(foreach ($m in @($d.missing)) {
            if ("$m" -eq '') { continue }
            $got = $null
            foreach ($a in @("$m" -split ' or ')) { $a = $a.Trim(); if (-not $a -or $a -match $bad) { continue }; $got = if ($isId) { & $idOf $kind $a } else { $a }; if ($got) { break } }
            if ($got) { $got } else { $un.Add("$($path): add $m yourself (Entra Policy Suite does not know its id yet - search it in the form)") } })
        $new = @(@($keep) + @($add))
        if ($kind -eq 'clientAppTypes' -and -not $new.Count) { $new = @('all') }
        & $set $path $new; $filled.Add($path)
    }
    @{ Body = $b; Filled = @($filled); Unresolved = @($un); Names = $added }
}

# ---- CA-LIFECYCLE: move ONE adopted policy to any stage (owner 2026-11-03, was one stage) - the PLAN (pure; owner 2026-11-03 "in ca policy i need buttons to
# easily controll and movevto another lufecycle phase like pilot1, pilot2", "Write on approval", "SuperAdmin only").
# Nothing here writes: the plan says, in NAMES, what the move changes - the page shows it, and the engine
# (EPS-CaWrite.ps1, Invoke-EpsCaStageMove) recomputes it from the live policy before its one write.
# v1's modes 1:1 (CA-Scripts-Active\CAnnn.ps1): Pilot1 = the pilot group, report-only; Pilot2 / Pilot3 = the pilot group
# (Pilot2 / Pilot3 for an assigned method; the one dynamic group, whose rule v1 widens), on; Prod = the template's Prod
# targets, on; Disable = only the state. The name follows the stage (CAnnn-<stage>-<rest>), as v1 renames it.
$script:EpsCaStageOrder = @('Initial', 'Pilot1', 'Pilot2', 'Pilot3', 'Prod')
$script:EpsCaStateWord = @{ disabled = 'off'; enabledForReportingButNotEnforced = 'report-only'; enabled = 'on' }
$script:EpsCaUserKeywords = @('All', 'None', 'GuestsOrExternalUsers')

function Get-EpsCaStageMoves {
    # the moves from a stage (owner 2026-11-03: "the move should allow me to move to any lifecycle phase" / "not just one
    # back"): ANY of Pilot1 / Pilot2 / Pilot3 / Prod but the one it is at, and Disable (= off, v1's Initial) from any
    # stage but Initial. A policy at no template stage (Custom) only Disables.
    param([string]$Stage)
    $o = $script:EpsCaStageOrder; $i = [array]::IndexOf($o, $Stage)
    $m = [System.Collections.Generic.List[string]]::new()
    if ($i -ge 0) { foreach ($s in $o) { if ($s -ne 'Initial' -and $s -ne $Stage) { $m.Add($s) } } }
    if ($Stage -and $Stage -ne 'Initial') { $m.Add('Disabled') }
    $m.ToArray()   # callers wrap it in @()
}

function Get-EpsCaStagePlan {
    <#
      What moving ONE policy to -To changes, in names: @{ ok; reason; from; to; templateId; displayNameBefore / After;
      stateBefore / After; changes = @{ field; before; after }; set = path -> @{ kind; values (names / keywords) };
      notes; breakGlass (the review's) }. Refused (ok = $false, reason) when -To is not a move from its stage, the policy has
      no template, is a test copy, or a value cannot be named exactly (the targeting method not set, a group role or a
      break-glass account missing). -Policy: the body (hashtable); -Review: Get-EpsCaReview's.
    #>
    param([Parameter(Mandatory)]$Policy, [Parameter(Mandatory)]$Review, [Parameter(Mandatory)][string]$To, $Ctx = @{}, [hashtable]$Names = @{}, $Catalog = (Get-EpsCaTemplateCatalog))
    $from = "$($Review.stage)"; $dn = "$(Get-EpsCaV $Policy 'displayName')"; $st = "$(Get-EpsCaV $Policy 'state')"
    $plan = [ordered]@{ ok = $false; reason = $null; from = $from; to = $To; templateId = $Review.templateId; displayNameBefore = $dn; displayNameAfter = $dn; stateBefore = $st; stateAfter = $st
                        changes = [System.Collections.Generic.List[object]]::new(); set = [ordered]@{}; notes = [System.Collections.Generic.List[string]]::new(); breakGlass = $Review.breakGlass
                        needs = @(); newNames = [bool](Split-EpsCaPolicyName $dn).Prefix }
    $no = { param($why) $plan.reason = $why; $plan.changes = @($plan.changes); $plan.notes = @($plan.notes); $plan }
    $Ctx = Select-EpsCaContext -Ctx $Ctx -DisplayName $dn   # 2.1.146
    $moves = @(Get-EpsCaStageMoves $from)
    if ($To -notin $moves) { return & $no $(if ($moves.Count) { "from $from it moves to $($moves -join ', ')" } else { "the policy is at $from - there is no move from there" }) }
    # 2.1.154 review A D1: a passkey policy (its Prod includes a registration-based group) does not leave Prod - turned off, moved back -
    # while an ON policy still excludes that group (its people would have no MFA)
    if ($from -eq 'Prod' -and $To -ne 'Prod') { $g0 = Get-EpsCaPasskeyGuardReason -TemplateId "$($Review.templateId)" -Ctx $Ctx -Catalog $Catalog; if ($g0) { return & $no $g0 } }
    # 2.1.154 review A minor 4: enforcing a passkey policy blocks the people of its target who have no passkey yet
    if ($To -in 'Pilot2', 'Pilot3', 'Prod' -and (Get-EpsCaPasskeyIncludeRole $Catalog.ById["$($Review.templateId)"])) { $plan.notes.Add('This is a passkey policy: from this stage it is enforced, so pilot members who have not registered a passkey are blocked. Run a registration wave for them first (Conditional Access > Authentication methods) and check who is missing.') }
    $fi = [array]::IndexOf($script:EpsCaStageOrder, $from); $ti = [array]::IndexOf($script:EpsCaStageOrder, $To)
    if ($fi -ge 0 -and $ti -ge 0 -and [math]::Abs($ti - $fi) -gt 1) {
        $skip = @($script:EpsCaStageOrder[([math]::Min($fi, $ti) + 1)..([math]::Max($fi, $ti) - 1)] | Where-Object { $_ -ne 'Initial' })
        if ($skip.Count) { $plan.notes.Add("This skips $($skip -join ', '): the policy goes from $from straight to $To.") }
    }
    $word = { param($s) if ($script:EpsCaStateWord[$s]) { $script:EpsCaStateWord[$s] } else { "$s" } }
    if ($To -eq 'Disabled') {
        $plan.stateAfter = 'disabled'
        $plan.changes.Add([ordered]@{ field = 'state'; before = (& $word $st); after = 'off' })
        $plan.notes.Add('Disable: only the state changes - the policy is off for everyone; its name and targets stay, so it can move up again.')
        $plan.ok = $true; $plan.changes = @($plan.changes); $plan.notes = @($plan.notes); return $plan
    }
    $nm = Get-EpsCaNameMatch -DisplayName $dn -Catalog $Catalog; $t = $nm.Template
    if (-not $t) { return & $no 'the policy has no template in the library: it cannot move by the template''s stages' }
    if ($nm.VersionCopy) { return & $no "a test copy ($($nm.TemplateId)-$($nm.VersionCopy)-...) does not move through the stages" }
    if (-not $Ctx.Method) { return & $no 'it is not chosen yet who fills the groups, so the pilot and target groups have no names: choose it under Settings > Conditional Access > Who fills the groups' }
    $plan.displayNameAfter = "$($nm.Prefix)$($nm.TemplateId)-$To-$($nm.Rest)"
    $plan.stateAfter = "$($Catalog.stageState[$To])"
    $paths = if ($To -eq 'Prod') { @($t.prod.Keys) } else { @('conditions.users.includeUsers', 'conditions.users.includeGroups') }
    # 2.1.135 D9: a move KEEPS the type the policy uses (never undoes "Use EPS groups"): a place that allows its Entra dynamic group or
    # its EPS group takes the one the policy has there, else the type its other groups are (Select-EpsCaSlotName)
    $epsSet = @{}; $dynSet = @{}
    if ($Ctx.Dir) { foreach ($k in @($Ctx.Dir.Keys)) { $x0 = $Ctx.Dir[$k]; if ($x0.EpsExists -and $x0.Eps) { $epsSet["$($x0.Eps)".ToLowerInvariant()] = 1 }; if ($x0.Dynamic) { $dynSet["$($x0.Dynamic)".ToLowerInvariant()] = 1 } } }
    $polGroups = @(@((Get-EpsCaActualValues -Policy $Policy -Path 'conditions.users.includeGroups' -Kind 'group' -Names $Names)) + @((Get-EpsCaActualValues -Policy $Policy -Path 'conditions.users.excludeGroups' -Kind 'group' -Names $Names)) | ForEach-Object { "$_".ToLowerInvariant() })
    $usesEps = [bool]@($polGroups | Where-Object { $epsSet.ContainsKey($_) }).Count; $usesDyn = [bool]@($polGroups | Where-Object { $dynSet.ContainsKey($_) }).Count
    foreach ($path in $paths) {
        $kind = $script:EpsCaComparePaths[$path]
        $vals = [System.Collections.Generic.List[string]]::new()
        $cur = @(if ($kind -eq 'group') { (Get-EpsCaActualValues -Policy $Policy -Path $path -Kind $kind -Names $Names) | ForEach-Object { $_ } })   # its list enumerated (the function returns it whole)
        foreach ($x in @(@(Get-EpsCaTemplateValue $t $path $To) | Where-Object { $null -ne $_ -and "$_" -ne '' })) {
            if ("$x" -notmatch '^\{') { $vals.Add("$x"); continue }
            foreach ($s in (Resolve-EpsCaTemplateSlots -Item "$x" -Template $t -Stage $To -Ctx $Ctx -Catalog $Catalog)) {
                $s = @($s)
                if ($s.Count -lt 1 -or ($s.Count -gt 1 -and -not $Ctx.Dir) -or @($s | Where-Object { "$_" -match '\((not resolvable|unknown target group|no break-glass account)' }).Count) { return & $no "$path cannot be named exactly: $(@($s) -join ' or ')" }
                # more than one name only from the D9 directory (the method is set): the one this policy uses
                $epsAlt = @($s | Where-Object { $epsSet.ContainsKey("$_".ToLowerInvariant()) -or ($Ctx.GroupType -eq 'EpsAssigned' -and -not $dynSet.ContainsKey("$_".ToLowerInvariant())) })[0]
                $vals.Add((Select-EpsCaSlotName -Names $s -Current $cur -Eps "$epsAlt" -UsesEps $usesEps -UsesDynamic $usesDyn))
            }
        }
        $before = Get-EpsCaActualValues -Policy $Policy -Path $path -Kind $kind -Names $Names   # NOT @(...): the function returns its list whole (", @()"), a second @() nested it - "System.Object[]" in the preview and every list "changed" (owner 2026-11-03)
        $a = (@($before | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object) -join '|'); $b = (@($vals | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object) -join '|')
        if ($a -ne $b) { $plan.changes.Add([ordered]@{ field = (($path -replace '^conditions\.users\.', '') -creplace '([a-z])([A-Z])', '$1 $2').ToLowerInvariant(); before = $(if ($before.Count) { $before -join ', ' } else { '(none)' }); after = $(if ($vals.Count) { $vals -join ', ' } else { '(none)' }) }) }
        $plan.set[$path] = [ordered]@{ kind = $kind; values = @($vals) }
    }
    # 2.1.146: the NEW groups (the chosen prefix) this move adds to the policy - they must be there first (Get-EpsCaStageReady)
    if ($Ctx.NewDir) {
        $adds = @(@($plan.set['conditions.users.includeGroups'].values) | Where-Object { $_ -and $polGroups -notcontains "$_".ToLowerInvariant() })
        if ($adds.Count) { $plan.needs = @(foreach ($k in @($Ctx.NewDir.Keys)) { $x1 = $Ctx.NewDir[$k]; if (@($adds | Where-Object { $_ -ieq "$($x1.Dynamic)" -or $_ -ieq "$($x1.Eps)" }).Count) { @{ DefinitionId = $k; Role = $(if ($k -like '*_Pilot') { 'pilot' } else { 'include' }); Type = $(if (@($adds | Where-Object { $_ -ieq "$($x1.Eps)" }).Count) { 'Assigned' } else { 'Dynamic' }); Name = $(if (@($adds | Where-Object { $_ -ieq "$($x1.Eps)" }).Count) { "$($x1.Eps)" } else { "$($x1.Dynamic)" }) } } }) }
    }
    if ($plan.stateAfter -ne $st) { $plan.changes.Insert(0, [ordered]@{ field = 'state'; before = (& $word $st); after = (& $word $plan.stateAfter) }) }
    if ($plan.displayNameAfter -cne $dn) { $plan.changes.Insert(0, [ordered]@{ field = 'name'; before = $dn; after = $plan.displayNameAfter }) }
    switch ($To) {
        'Pilot1' { $plan.notes.Add('Pilot1 is report-only: the policy is evaluated and logged for the pilot group, nothing is enforced. The CA Policy Analyzer shows who it would have blocked or challenged.') }
        { $_ -in 'Pilot2', 'Pilot3' } { $plan.notes.Add("$To ENFORCES the policy for the members of the pilot group.") }
        'Prod' { $plan.notes.Add("Prod ENFORCES the policy for its targets: $(@(@($plan.set['conditions.users.includeUsers'].values) + @($plan.set['conditions.users.includeGroups'].values) | Where-Object { $_ }) -join ', ').") }
    }
    if ($Ctx.Method -eq 'Dynamic_Using_Tags' -and $To -like 'Pilot*') {
        $g = "$(@($plan.set['conditions.users.includeGroups'].values)[0])"; $n = [int]$To.Substring(5)
        $want = (@(1..$n | ForEach-Object { $Catalog.pilotRule["Pilot$_"] }) -join ', ')
        $rule = @($Names.Values | Where-Object { $_.Kind -eq 'group' -and "$($_.Name)" -ieq $g } | ForEach-Object { "$($_.Detail)" })[0]
        $takes = 0; foreach ($i in 1..3) { if ($rule -and $rule -match [regex]::Escape($Catalog.pilotRule["Pilot$i"])) { $takes = $i } }
        $plan.notes.Add($(if ($null -eq $rule) { "The pilot group $g is dynamic: its rule must take $want on $($Catalog.pilotRule.attribute). The engine sets its rule with the move." }
            elseif ($takes -eq $n) { "The pilot group $g already takes $want." }
            else { "The pilot group $g is dynamic and its rule takes $(if ($takes) { "up to $($Catalog.pilotRule["Pilot$takes"])" } else { 'no pilot value' }) now; it must take $want on $($Catalog.pilotRule.attribute). The engine sets its rule with the move." }))
    }
    if ($Ctx.Method -eq 'Dynamic_Using_Tags' -and $To -eq 'Prod') { $plan.notes.Add('At Prod the engine pauses the dynamic pilot group''s rule.') }
    if ($Ctx.Method -like 'Manual_*' -and $To -like 'Pilot*') { $plan.notes.Add("The policy applies to the members of $(@($plan.set['conditions.users.includeGroups'].values)[0]): check the group has the right members.") }
    if (-not $plan.changes.Count) { return & $no "the policy is already as $To wants it" }
    $plan.ok = $true; $plan.changes = @($plan.changes); $plan.notes = @($plan.notes)
    $plan
}

function Get-EpsCaStagePlanFromStore {
    # the web app's preview: the plan from what the engine last read (eps.CaPolicy) - no Graph. Returns the plan, or $null
    # when the policy is not in the last read.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)][string]$To)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT BodyJson, ReviewJson FROM eps.CaPolicy WHERE PolicyId = @p')[0]
    if (-not $r -or -not $r.BodyJson -or $r.BodyJson -is [DBNull] -or -not $r.ReviewJson -or $r.ReviewJson -is [DBNull]) { return $null }
    $names = Get-EpsCaNameMap -ConnectionString $ConnectionString
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -NoGraph
    $rv = $r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20
    $plan = Get-EpsCaStagePlan -Policy ($r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 20) -Review $rv -To $To -Ctx $ctx -Names $names
    $plan.expected = $rv.hash
    # moving many policies: one that blocks or asks for a managed device is moved last (information for the page only)
    $plan.late = [bool]@(@(Get-EpsCaV ($r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 20) 'grantControls.builtInControls') | Where-Object { $_ -in 'block', 'compliantDevice', 'domainJoinedDevice' }).Count
    $plan.ready = Get-EpsCaStageReady -ConnectionString $ConnectionString -Plan $plan   # 2.1.146: prefix, group type and the new groups it needs
    $plan
}

# ---- CA-EDIT (owner 2026-11-05: "where is the option to modify or/and clone a policy" -> "Edit + clone, any field";
# "but it is always 100% opeator controlled"): the PLAN of an edit or a clone, pure. Nothing here writes: the page shows
# the plan, the engine (EPS-CaWrite.ps1, the edit and the copy) makes it again from the LIVE
# policy before its one write.
$script:EpsCaEditTop = @('displayName', 'state', 'conditions', 'grantControls', 'sessionControls')
$script:EpsCaEditStates = @('enabled', 'disabled', 'enabledForReportingButNotEnforced')
# the lists an operator may fill with NAMES (a group's name, a user's UPN, a role's or a named location's name); the
# engine turns each into its id (GET) - an id or a keyword stays as it is
$script:EpsCaEditNamePaths = [ordered]@{
    'conditions.users.includeUsers' = 'user'; 'conditions.users.excludeUsers' = 'user'
    'conditions.users.includeGroups' = 'group'; 'conditions.users.excludeGroups' = 'group'
    'conditions.users.includeRoles' = 'role'; 'conditions.users.excludeRoles' = 'role'
    'conditions.locations.includeLocations' = 'location'; 'conditions.locations.excludeLocations' = 'location'
}
$script:EpsCaEditKeywords = @('All', 'None', 'GuestsOrExternalUsers', 'AllTrusted')

function ConvertTo-EpsCaEditBody {
    <#
      The operator's policy body -> @{ Ok; Reason; Body }: a hashtable with only the parts an operator edits (name, state,
      conditions, grant, session). Any other top-level part (id, created / modified times, templateId, @odata, anything
      unknown) is REFUSED - it is not his to set. Nested @odata annotations are dropped; an authentication strength is
      sent by its id only (its details are read only).
    #>
    param($Body)
    if ($null -eq $Body) { return @{ Ok = $false; Reason = 'policy: the policy body is missing' } }
    $h = try { ConvertTo-Json -InputObject $Body -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30 } catch { $null }
    if ($h -isnot [System.Collections.IDictionary]) { return @{ Ok = $false; Reason = 'policy: a JSON object' } }
    $bad = @($h.Keys | Where-Object { "$_" -notin $script:EpsCaEditTop })
    if ($bad.Count) { return @{ Ok = $false; Reason = "policy: $($bad -join ', ') cannot be set here (only $($script:EpsCaEditTop -join ', '))" } }
    $strip = $null
    $strip = { param($v)
        if ($v -is [System.Collections.IDictionary]) { $o = [ordered]@{}; foreach ($k in @($v.Keys)) { if ("$k" -like '*@odata*') { continue }; $o["$k"] = & $strip $v[$k] }; return $o }
        if ($v -is [System.Collections.IList]) { return , @(foreach ($i in $v) { & $strip $i }) }
        $v }
    $out = [ordered]@{}
    foreach ($k in $script:EpsCaEditTop) { if ($h.Contains($k)) { $out[$k] = & $strip $h[$k] } }
    $as = Get-EpsCaV $out 'grantControls.authenticationStrength'
    if ($as -is [System.Collections.IDictionary]) { $out.grantControls.authenticationStrength = $(if ($as.id) { [ordered]@{ id = "$($as.id)" } } else { $null }) }
    if ($out.Contains('displayName') -and ("$($out.displayName)".Trim() -eq '' -or "$($out.displayName)".Length -gt 256)) { return @{ Ok = $false; Reason = 'displayName: 1 to 256 characters' } }
    if ($out.Contains('displayName')) { $out.displayName = "$($out.displayName)".Trim() }
    if ($out.Contains('state') -and "$($out.state)" -notin $script:EpsCaEditStates) { return @{ Ok = $false; Reason = "state: one of $($script:EpsCaEditStates -join ', ')" } }
    foreach ($k in 'conditions', 'grantControls', 'sessionControls') { if ($out.Contains($k) -and $null -ne $out[$k] -and $out[$k] -isnot [System.Collections.IDictionary]) { return @{ Ok = $false; Reason = "${k}: an object" } } }
    if ($out.Contains('conditions') -and $null -eq $out.conditions) { return @{ Ok = $false; Reason = 'conditions: a policy needs its conditions' } }
    @{ Ok = $true; Body = $out }
}

function Resolve-EpsCaEditNames {
    <#
      The names in a body's lists -> ids, with -Lookup { param($kind, $value) -> @{ Id; Name; Detail } or $null }. An id
      or a keyword (All, None, GuestsOrExternalUsers, AllTrusted) stays. -Strict: a name that is not found refuses the
      whole change (the engine); without it the name stays and is listed in Unresolved (the preview).
      Returns @{ Ok; Reason; Body; Names ("kind|id" -> @{ Kind; Name; Detail }); Unresolved }.
    #>
    param([Parameter(Mandatory)]$Body, [Parameter(Mandatory)][scriptblock]$Lookup, [switch]$Strict)
    $names = @{}; $unres = [System.Collections.Generic.List[string]]::new()
    foreach ($path in $script:EpsCaEditNamePaths.Keys) {
        $kind = $script:EpsCaEditNamePaths[$path]
        $parts = $path.Split('.'); $o = $Body
        foreach ($s in $parts[0..($parts.Count - 2)]) { if ($o -is [System.Collections.IDictionary]) { $o = $o[$s] } else { $o = $null }; if ($null -eq $o) { break } }
        if ($o -isnot [System.Collections.IDictionary] -or $null -eq $o[$parts[-1]]) { continue }
        $vals = [System.Collections.Generic.List[string]]::new()
        foreach ($v in @($o[$parts[-1]])) {
            $v = "$v".Trim(); if (-not $v) { continue }
            if ($v -match $script:EpsCaGuidRx -or $v -in $script:EpsCaEditKeywords) { $vals.Add($v); continue }
            $hit = & $Lookup $kind $v
            if ($hit -and $hit.Id) { $vals.Add("$($hit.Id)"); $names["$kind|$("$($hit.Id)".ToLowerInvariant())"] = @{ Kind = $kind; Name = "$($hit.Name)"; Detail = $hit.Detail }; continue }
            if ($Strict) { return @{ Ok = $false; Reason = $(if ($hit -and $hit.Reason) { $hit.Reason } else { "the $kind '$v' ($path) is not in the tenant" }) } }
            $unres.Add("$v ($kind)"); $vals.Add($v)
        }
        $o[$parts[-1]] = @($vals)
    }
    @{ Ok = $true; Body = $Body; Names = $names; Unresolved = @($unres) }
}

function Get-EpsCaEditPlan {
    <#
      The plan of an edit (-Mode Edit) or a clone (-Mode Clone) of ONE policy, pure. -Live = the policy as read; -Edit = the
      operator's body (ConvertTo-EpsCaEditBody, names resolved). Edit: a part he left out stays as it is; only the parts that
      really change go in the PATCH. Clone: a NEW policy from -Live with his changes, ALWAYS created off (disabled), with a
      new name (not the source's, not one of -ExistingNames). The break-glass check runs on the RESULT: an edit is refused
      unless the result is off or keeps the break-glass accounts excluded (it never "fixes" it); a clone is refused when
      it would NOT exclude them (it starts off; it must be able to go on later).
      Returns @{ ok; reason; mode; after; patch; changes (path / before / after, ids named); breakGlass; displayNameBefore;
      displayNameAfter; stateBefore; stateAfter }.
    #>
    param([Parameter(Mandatory)]$Live, [Parameter(Mandatory)]$Edit, [ValidateSet('Edit', 'Clone')][string]$Mode = 'Edit', $BreakGlass = @{}, [bool]$IsBreakGlassPolicy,
          [hashtable]$Names = @{}, [string[]]$ExistingNames = @())
    $live = ConvertTo-Json -InputObject $Live -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    # the live policy as the operator edits it (read-only parts and annotations out), so a part he did not touch compares equal
    $src = [ordered]@{}; foreach ($k in $script:EpsCaEditTop) { if ($live.Contains($k)) { $src[$k] = $live[$k] } }
    $base = (ConvertTo-EpsCaEditBody $src).Body
    if (-not $base) { $base = [ordered]@{} }
    $after = [ordered]@{}
    foreach ($k in $script:EpsCaEditTop) { if ($Edit.Contains($k)) { $after[$k] = $Edit[$k] } elseif ($base.Contains($k)) { $after[$k] = $base[$k] } }
    $plan = [ordered]@{ ok = $true; reason = $null; mode = $Mode; after = $after; patch = [ordered]@{}; changes = @(); breakGlass = $null
        displayNameBefore = "$($live.displayName)"; displayNameAfter = "$($after.displayName)"; stateBefore = "$($live.state)"; stateAfter = "$($after.state)" }
    $refuse = { param($why) $plan.ok = $false; $plan.reason = $why; $plan }
    if ($Mode -eq 'Clone') {
        $after.state = 'disabled'; $plan.stateAfter = 'disabled'
        if (-not $Edit.Contains('displayName') -or "$($after.displayName)" -ieq "$($live.displayName)") { return & $refuse 'a copy needs a new name (not the name of the policy it copies)' }
        if (@($ExistingNames | Where-Object { "$_" -ieq "$($after.displayName)" }).Count) { return & $refuse "a policy named '$($after.displayName)' is already in the tenant - pick another name" }
    }
    $cb = ConvertTo-EpsCaCanonical $base; $ca = ConvertTo-EpsCaCanonical $after
    $nameIt = { param($t) if ($t) { Format-EpsCaIds -Text $t -Names $Names } else { $t } }
    $plan.changes = @(Compare-EpsCaCanonical -Before $cb -After $ca | ForEach-Object { [ordered]@{ path = $_.path; before = (& $nameIt $_.before); after = (& $nameIt $_.after) } })
    if ($Mode -eq 'Edit') {
        foreach ($k in $script:EpsCaEditTop) {
            $jb = ConvertTo-Json -InputObject $cb[$k] -Depth 30 -Compress; $ja = ConvertTo-Json -InputObject $ca[$k] -Depth 30 -Compress
            if ($jb -cne $ja) { $plan.patch[$k] = $after[$k] }
        }
        if (-not $plan.patch.Count) { return & $refuse 'nothing to change - the policy is already like this' }
    }
    $bg = Test-EpsCaBreakGlassExclusion -Policy $after -BreakGlass $BreakGlass -IsBreakGlassPolicy $IsBreakGlassPolicy
    $plan.breakGlass = [ordered]@{ ok = $bg.Ok; exempt = [bool]$bg.Exempt; text = $bg.Text; missing = @($bg.Missing); shouldNot = [bool]$bg.ShouldNot }
    if ($Mode -eq 'Edit' -and "$($plan.stateAfter)" -notin $script:EpsCaNoBlockStates -and $bg.Ok -ne $true) { return & $refuse "the break-glass check refuses it: $($bg.Text)" }
    # BREAKGLASS-FIX-1 (owner 2026-12-07: "ca096-099 should not have bga exclusions - othe must"): an edit never PUTS a
    # break-glass exclusion into a CA095-CA099 policy (one that has it already can still be edited - and the exclusion taken out)
    if ($Mode -eq 'Edit' -and $bg.ShouldNot -and -not (Test-EpsCaBreakGlassExclusion -Policy $live -BreakGlass $BreakGlass -IsBreakGlassPolicy $IsBreakGlassPolicy).ShouldNot) { return & $refuse "$($plan.displayNameAfter) is aimed at the break-glass accounts (CA095-CA099): it must not leave them out - take the break-glass group / accounts out of the Exclude" }
    if ($Mode -eq 'Clone' -and $bg.Ok -eq $false) { return & $refuse "the break-glass check refuses it: the copy $($bg.Text)" }
    $plan
}

function Get-EpsCaEditPlanFromStore {
    # the web app's preview of an edit / a clone: from what the engine last read (eps.CaPolicy) - no Graph. Names are
    # turned into ids from the names the engine already stored; one it does not know stays a name (the engine looks it up).
    # Returns the plan (+ expected, adopted, unresolved), or $null when the policy is not in the last read.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)]$Edit, [ValidateSet('Edit', 'Clone')][string]$Mode = 'Edit')
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT BodyJson, ReviewJson FROM eps.CaPolicy WHERE PolicyId = @p')[0]
    if (-not $r -or -not $r.BodyJson -or $r.BodyJson -is [DBNull]) { return $null }
    $live = $r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 30
    $rv = if ($r.ReviewJson -and $r.ReviewJson -isnot [DBNull]) { $r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20 } else { @{} }
    $ad = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT Status FROM eps.CaAdoption WHERE PolicyId = @p')[0]
    $adopted = [bool]($ad -and "$($ad.Status)" -eq 'Adopted')
    $e = ConvertTo-EpsCaEditBody $Edit
    if (-not $e.Ok) { return [ordered]@{ ok = $false; reason = $e.Reason; mode = $Mode; adopted = $adopted; expected = $rv.hash; changes = @() } }
    $names = Get-EpsCaNameMap -ConnectionString $ConnectionString
    $lookup = { param($kind, $v) foreach ($k in $names.Keys) { $n = $names[$k]; if ($n.Kind -eq $kind -and ("$($n.Name)" -ieq $v -or ($kind -eq 'user' -and "$($n.Detail)" -ieq $v))) { return @{ Id = ($k -split '\|', 2)[1]; Name = $n.Name; Detail = $n.Detail } } }; $null }.GetNewClosure()
    $rs = Resolve-EpsCaEditNames -Body $e.Body -Lookup $lookup
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -NoGraph
    $t = if ($rv.templateId) { (Get-EpsCaTemplateCatalog).ById["$($rv.templateId)"] }
    $existing = if ($Mode -eq 'Clone') { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DisplayName FROM eps.CaPolicy' | ForEach-Object { "$($_.DisplayName)" }) } else { @() }
    $plan = Get-EpsCaEditPlan -Live $live -Edit $rs.Body -Mode $Mode -BreakGlass $ctx.BreakGlass -IsBreakGlassPolicy ([bool]($t -and $t.breakGlassPolicy)) -Names $names -ExistingNames $existing
    $plan.expected = $rv.hash; $plan.adopted = $adopted; $plan.unresolved = @($rs.Unresolved)
    if ($plan.ok -and -not $adopted) { $plan.ok = $false; $plan.reason = "only an adopted policy is $(if ($Mode -eq 'Clone') { 'copied' } else { 'edited' }) from here - adopt it first" }
    # 2.1.155: the preview says the passkey guard's refusal too (the engine checks it again on the live policy)
    if ($plan.ok -and $Mode -eq 'Edit') { $g0 = Get-EpsCaPasskeyChangeGuardReason -TemplateId "$($rv.templateId)" -Before $live -Patch $plan.patch -Ctx $ctx -Names $names; if ($g0) { $plan.ok = $false; $plan.reason = $g0 } }
    $plan.Remove('after'); $plan.Remove('patch')
    $plan
}

# ---- BREAKGLASS-FIX-1 (owner 2026-12-07, on Get started step "Break-glass accounts": "where is the fix button" / "it is too
# noicy"; "ca096-099 should not have bga exclusions - othe must"): ONE action over the policies the break-glass check names.
# The hard CA rule holds (owner 2026-10-30, DESIGN §5.1a: 100% operator-controlled): this is a PLAN only - read only, from
# the last read. The page sends each row as the policy page's OWN edit (POST /api/capolicies/policies/{id}/edit), one by
# one after the person's click: the engine reads the policy again, checks it (break-glass included), takes the backup
# first, writes ONE PATCH and reads it back. No new Conditional Access write path.
function Get-EpsCaBreakGlassFixEdit {
    <#
      PURE. The Edit body of ONE row: the policy's conditions with ONLY the user exclusions changed.
      -Action Add: the break-glass group (-Target.kind 'group', its id) - or, with no group known, every break-glass
      account not excluded yet - put in conditions.users.exclude*. -Action Remove (a CA095-CA099 policy): every break-glass
      group (-BreakGlass.GroupIds + RelatedGroupIds) and account taken out. Returns @{ Edit; GroupsBefore; GroupsAfter;
      UsersBefore; UsersAfter } (ids).
    #>
    param([Parameter(Mandatory)]$Live, [Parameter(Mandatory)][ValidateSet('Add', 'Remove')][string]$Action, $Target, $BreakGlass = @{})
    $low = { param($a) @(@($a) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_" }) }
    $cond = ConvertTo-Json -InputObject $Live.conditions -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    if ($cond -isnot [System.Collections.IDictionary]) { $cond = [ordered]@{} }
    if ($cond.users -isnot [System.Collections.IDictionary]) { $cond.users = [ordered]@{} }
    $gb = & $low $cond.users.excludeGroups; $ub = & $low $cond.users.excludeUsers
    $ga = @($gb); $ua = @($ub)
    if ($Action -eq 'Add') {
        if ("$($Target.kind)" -eq 'group') { foreach ($i in @($Target.ids)) { if (-not @($ga | Where-Object { $_ -ieq "$i" }).Count) { $ga += "$i" } } }
        else { foreach ($i in @($Target.ids)) { if (-not @($ua | Where-Object { $_ -ieq "$i" }).Count) { $ua += "$i" } } }
    } else {
        $gOut = @(& $low (@($BreakGlass.GroupIds) + @($BreakGlass.RelatedGroupIds))); $uOut = @(& $low ($BreakGlass.Accounts | ForEach-Object { $_.Id }))
        $ga = @($ga | Where-Object { $x = $_; -not @($gOut | Where-Object { $_ -ieq $x }).Count })
        $ua = @($ua | Where-Object { $x = $_; -not @($uOut | Where-Object { $_ -ieq $x }).Count })
    }
    $cond.users.excludeGroups = @($ga); $cond.users.excludeUsers = @($ua)
    @{ Edit = [ordered]@{ conditions = $cond }; GroupsBefore = @($gb); GroupsAfter = @($ga); UsersBefore = @($ub); UsersAfter = @($ua) }
}

function Get-EpsCaBreakGlassFixPlan {
    <#
      READ ONLY (the web app, Admin+ to view): the plan of the one action, from the last read (eps.CaPolicy) - no Graph.
      Rows: 'add' = an enforced policy the break-glass check names as NOT excluding the break-glass accounts (never a
      CA095-CA099 policy); 'remove' = a CA095-CA099 policy that leaves them out. Each row is checked by the SAME plan as the
      policy page's Edit (Get-EpsCaEditPlanFromStore: adopted, the break-glass check on the result, the CA095-CA099 rule)
      and carries what the edit route takes (policy, expected). A row that is only refused because the policy is not
      adopted says adoptFirst: the page then offers "Adopt and add" through the existing adopt route (a record in Entra
      Policy Suite only - nothing in the tenant). A Microsoft-managed policy is named as such: Microsoft lets its user and
      group exclusions be changed, and the row changes nothing else.
      Returns @{ ok; reason; target @{ kind (group | accounts); ids; names }; rows; addCount; removeCount }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $names = Get-EpsCaNameMap -ConnectionString $ConnectionString
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -NoGraph
    $bg = $ctx.BreakGlass
    $nm = { param($kind, $id) $n = $names["$kind|$("$id".ToLowerInvariant())"]; if ($n -and "$($n.Name)") { "$($n.Name)" } else { "$id" } }
    $gid = @(@($bg.GroupIds) | Where-Object { $_ })[0]
    $acc = @(@($bg.Accounts) | Where-Object { $_ -and $_.Id })
    $target = if ($gid) { [ordered]@{ kind = 'group'; ids = @("$gid"); names = @(& $nm 'group' $gid) } }
              elseif ($acc.Count) { [ordered]@{ kind = 'accounts'; ids = @($acc | ForEach-Object { "$($_.Id)" }); names = @($acc | ForEach-Object { "$($_.Upn)" }) } }
    $out = [ordered]@{ ok = [bool]$target; reason = $null; target = $target; rows = @(); addCount = 0; removeCount = 0 }
    if (-not $target) { $out.reason = 'no break-glass group or account is known from the last read - set the break-glass accounts up in this step first'; return $out }
    $fmt = { param($g, $u) $p = @(); if (@($g).Count) { $p += "groups: $(@($g | ForEach-Object { & $nm 'group' $_ }) -join ', ')" }; if (@($u).Count) { $p += "users: $(@($u | ForEach-Object { & $nm 'user' $_ }) -join ', ')" }; if ($p.Count) { $p -join '; ' } else { '(none)' } }
    $ns = Get-EpsCaBreakGlassTargetSql
    $cand = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) PolicyId, DisplayName, BodyJson, 'Add' AS Act FROM eps.CaPolicy WHERE JSON_VALUE(ReviewJson, '$.breakGlass.ok') = 'false' AND ISNULL(JSON_VALUE(ReviewJson, '$.breakGlass.enforced'), 'true') <> 'false' AND $ns ORDER BY DisplayName") +
             @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) PolicyId, DisplayName, BodyJson, 'Remove' AS Act FROM eps.CaPolicy WHERE NOT $ns ORDER BY DisplayName")
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $cand) {
        if (-not $r.BodyJson -or $r.BodyJson -is [DBNull]) { continue }
        $live = "$($r.BodyJson)" | ConvertFrom-Json -AsHashtable -Depth 30
        # a CA095-CA099 policy is a row only when it DOES leave the break-glass accounts out
        if ($r.Act -eq 'Remove' -and -not (Test-EpsCaBreakGlassExclusion -Policy $live -BreakGlass $bg).ShouldNot) { continue }
        $fx = Get-EpsCaBreakGlassFixEdit -Live $live -Action $r.Act -Target $target -BreakGlass $bg
        $p = Get-EpsCaEditPlanFromStore -ConnectionString $ConnectionString -PolicyId ([guid]"$($r.PolicyId)") -Edit $fx.Edit -Mode Edit
        $adoptFirst = [bool]($p -and -not $p.ok -and -not $p.adopted -and "$($p.reason)" -like 'only an adopted policy*')
        $can = [bool]($p -and ($p.ok -or $adoptFirst))
        $mm = "$($r.DisplayName)" -match '^(?i)Microsoft[- ]managed'
        $rows.Add([ordered]@{ policyId = "$($r.PolicyId)"; displayName = "$($r.DisplayName)"; action = "$($r.Act)".ToLowerInvariant(); state = "$($live.state)"
            adopted = [bool]($p -and $p.adopted); adoptFirst = $adoptFirst; microsoftManaged = [bool]$mm
            excludeBefore = (& $fmt $fx.GroupsBefore $fx.UsersBefore); excludeAfter = (& $fmt $fx.GroupsAfter $fx.UsersAfter)
            canApply = $can
            reason = $(if (-not $p) { 'not in the last read of the policy list' } elseif (-not $can) { "$($p.reason)" } elseif ($adoptFirst) { 'not adopted yet: "Adopt and add" records it in Entra Policy Suite first (nothing in the tenant), then makes the change' } else { $null })
            note = $(if ($mm) { 'Microsoft-managed: Microsoft lets you change its user and group exclusions - only that is changed' })
            expected = $(if ($p) { $p.expected }); policy = $fx.Edit })
    }
    $out.rows = @($rows)
    $out.addCount = @($rows | Where-Object { $_.action -eq 'add' }).Count; $out.removeCount = @($rows | Where-Object { $_.action -eq 'remove' }).Count
    $out
}

# ---- CA-TEMPLATES (owner 2026-11-05: Templates "Side-by-side only"; "fully manageable in the gui"; "always 100% operator
# controlled"; V1-PARITY P5 / P6): the PLANS, pure. Deploy a template as a NEW policy (v1's CAnnn.ps1 -Mode Initial_Setup),
# test a newer version NEXT TO the policy it replaces (-Mode Install_Latest_Policy_Disabled), then Promote (the new one to
# Prod, the old one off and kept), Roll back (the old one back as it was, the new one off) or remove the old one. Nothing
# here writes: the page shows the plan; the engine (EPS-CaWrite.ps1) makes it again from the live tenant before it writes.
$script:EpsCaDeployStages = @('Initial', 'Pilot1')

function Get-EpsCaTemplateRest {
    # the part of a template's name after its CA number: CA100-Admins-Internal-... -> Admins-Internal-...
    param([Parameter(Mandatory)]$Template)
    $n = "$($Template.name)"; $p = "$($Template.id)-"
    if ($n.StartsWith($p)) { $n.Substring($p.Length) } else { $n }
}

function Get-EpsCaTemplateVariant {
    <# PURE. 2.1.152 PASSKEY-1 (owner 2026-12-18: "in some ca policies we support synced, but in others we support only devicebound"):
       the template with the "Allowed passkeys" choice applied - boundOnly (device-bound only) or boundAndSynced (device-bound and
       synced). The template's own choice, an empty one, a break-glass template or a template without the choice = the template
       itself. Another choice swaps the strength and the word in the name (PasskeyDeviceBound <-> PasskeySynced); the deploy
       creates it as a NEW policy (never a change in place - the number rule). Returns a copy, never the library's object. #>
    param([Parameter(Mandatory)]$Template, [string]$AllowedPasskeys)
    $own = "$($Template.allowedPasskeys)"
    if (-not $AllowedPasskeys -or -not $own -or $AllowedPasskeys -eq $own -or $Template.breakGlassPolicy) { return $Template }
    if ($AllowedPasskeys -notin 'boundOnly', 'boundAndSynced') { throw "allowedPasskeys: boundOnly or boundAndSynced" }
    $j = ConvertTo-Json -InputObject $Template -Depth 60 -Compress
    $isReg = $j.Contains('urn:user:registersecurityinfo')
    if ($AllowedPasskeys -eq 'boundAndSynced') {
        $j = $j.Replace('{authStrength:PasskeyDeviceBound}', $(if ($isReg) { '{authStrength:PasskeyRegister}' } else { '{authStrength:PasskeySynced}' }))
        $j = $j.Replace('-PasskeyDeviceBound-', '-PasskeySynced-')
    } else {
        $j = $j.Replace('{authStrength:PasskeySynced}', '{authStrength:PasskeyDeviceBound}').Replace('{authStrength:PasskeyRegister}', '{authStrength:PasskeyDeviceBound}')
        $j = $j.Replace('-PasskeySynced-', '-PasskeyDeviceBound-')
    }
    $v = $j | ConvertFrom-Json -AsHashtable -Depth 60
    $v.allowedPasskeys = $AllowedPasskeys; $v.variantOf = $own
    $v
}

function Get-EpsCaDeployPlan {
    <#
      A template -> the NEW policy v1's Initial_Setup makes, in names: @{ ok; reason; mode (deploy | version); templateId;
      version; stage; displayName; state; body (displayName, state, conditions, grantControls, sessionControls - every
      reference resolved to a NAME); groups (@{ name; use (include | exclude); inTenant yes | missing | unknown }); rows
      (path / value, what the policy will be); breakGlass; notes }.
        -Stage Initial (off, v1's default) or Pilot1 (report-only for the pilot group)
        -VersionCopy: a test of a newer version next to the policy it replaces - named CAnnn-vX.Y-<rest> (v1's
         Install_Latest_Policy_Disabled), Pilot1 by default
        -Existing: the tenant's policies (@{ displayName; templateId; versionCopy }) - a deploy of a template that is already
         in the tenant is refused (the newer version is TESTED next to it instead); a name that is taken is refused
        -GroupState: group name -> $true (in the tenant) / $false (missing) / $null (unknown). A missing group is created
         first, as v1 does (the engine, through EPS-GroupWrite.ps1) - the plan only lists it.
      Refused when the template is incomplete in v1, the targeting method is not set, a reference cannot be named exactly,
      or the result would not exclude the break-glass accounts (never "fixed").
    #>
    param([Parameter(Mandatory)]$Template, [string]$Stage = 'Initial', $Ctx = @{}, $Catalog = (Get-EpsCaTemplateCatalog), [object[]]$Existing = @(), [switch]$VersionCopy, [hashtable]$GroupState = @{})
    $t = $Template; $rest = Get-EpsCaTemplateRest $t
    $plan = [ordered]@{ ok = $false; reason = $null; mode = $(if ($VersionCopy) { 'version' } else { 'deploy' }); templateId = "$($t.id)"; version = "$($t.version)"; stage = $Stage
        displayName = $null; state = $null; body = $null; groups = @(); rows = @(); breakGlass = $null; notes = [System.Collections.Generic.List[string]]::new()
        needs = @(Get-EpsCaTemplateNeeds -Template $t -Catalog $Catalog) }
    # 2.1.146 (DESIGN §15.2b): a new policy gets the root before its name and only the new groups - v1's policy and groups stay as they are
    $Ctx = Get-EpsCaNewContext $Ctx; $root = if ($Ctx.Strict) { "$($Ctx.NameRoot)" } else { '' }
    $no = { param($why) $plan.reason = $why; $plan.notes = @($plan.notes); $plan }
    if ($Stage -notin $script:EpsCaDeployStages) { return & $no "stage: $($script:EpsCaDeployStages -join ' or ') (a new policy starts off or report-only; move it on from there)" }
    if ($t.incomplete) { return & $no "$($t.id) is incomplete ($(@($t.gaps) -join '; ')) - complete the template first" }
    if (-not $Ctx.Method) { return & $no 'it is not chosen yet who fills the groups, so the pilot and target groups have no names: choose it under Settings > Conditional Access > Who fills the groups' }
    $plan.displayName = if ($VersionCopy) { "$root$($t.id)-$($t.version)-$rest" } else { "$root$($t.id)-$Stage-$rest" }
    if ($VersionCopy) {
        if (@($Existing | Where-Object { "$($_.displayName)" -ieq $plan.displayName }).Count) { return & $no "$($plan.displayName) is already in the tenant - the version is being tested already" }
    } else {
        # 2.1.146: only Entra Policy Suite's OWN policies count (adopted, or named with the root) - v1's policy with the number never blocks
        $there = @($Existing | Where-Object { "$($_.templateId)" -eq "$($t.id)" -and -not $_.versionCopy -and $_.own -ne $false } | ForEach-Object { "$($_.displayName)" })
        if ($there.Count) { return & $no "$($t.id) is already in the tenant ($($there -join ', ')) - a template is deployed once; a newer version is tested NEXT TO it (Test a new version, on its policy page)" }
        if (@($Existing | Where-Object { "$($_.displayName)" -ieq $plan.displayName }).Count) { return & $no "a policy named $($plan.displayName) is already in the tenant" }
    }
    $plan.state = "$($Catalog.stageState[$Stage])"
    # every reference -> its ONE name (the pilot group of Pilot1 - v1's Initial_Setup targets it too)
    $bad = $null
    $walk = $null
    $walk = { param($v, [string]$path)
        if ($v -is [System.Collections.IDictionary]) { $o = [ordered]@{}; foreach ($k in @($v.Keys)) { $o["$k"] = & $walk $v[$k] $(if ($path) { "$path.$k" } else { "$k" }) }; return $o }
        if ($v -is [System.Collections.IList]) {
            $l = [System.Collections.Generic.List[object]]::new()
            # 2.1.135 (a customer install 2026-12-14, 111 deploys refused): never @(...) around the walk's wrapped list - with two or more names
            # (two or more break-glass accounts) the list stayed ONE item and excludeUsers became one "a b c" string
            foreach ($i in $v) { foreach ($x in (& $walk $i $path)) { $l.Add($x) } }
            return , @($l)
        }
        if ($v -is [string] -and $v -match '^\{.+\}$') {
            $names = [System.Collections.Generic.List[string]]::new()
            foreach ($s in (Resolve-EpsCaTemplateSlots -Item $v -Template $t -Stage 'Pilot1' -Ctx $Ctx -Catalog $Catalog)) {
                $s = @($s)
                # 2.1.135 D9: more than one name only from the definition directory (the method is set) - a NEW policy gets the first, the
                # chosen type's group (Get-EpsCaDirectoryNames)
                if ($s.Count -lt 1 -or ($s.Count -gt 1 -and -not $Ctx.Dir) -or "$($s[0])" -match '\((not resolvable|unknown target group|no break-glass account|the registration-based group is not made yet)') { if (-not $script:EpsCaDeployBad) { $script:EpsCaDeployBad = "$path cannot be named exactly: $(@($s) -join ' or ')" }; continue }
                $names.Add("$($s[0])")
            }
            if ($names.Count -eq 1) { return "$($names[0])" }
            return , @($names)
        }
        $v }
    $script:EpsCaDeployBad = $null
    $src = ConvertTo-Json -InputObject $t.body -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    $resolved = & $walk $src ''
    $bad = $script:EpsCaDeployBad; $script:EpsCaDeployBad = $null
    if ($bad) { return & $no $bad }
    $body = [ordered]@{ displayName = $plan.displayName; state = $plan.state }
    foreach ($k in 'conditions', 'grantControls', 'sessionControls') { if ($resolved.Contains($k) -and $null -ne $resolved[$k]) { $body[$k] = $resolved[$k] } }
    # a list that is a single name came back as a string: the user / group / role / location lists stay lists
    foreach ($p in @($script:EpsCaEditNamePaths.Keys) + @('conditions.applications.includeApplications', 'conditions.applications.excludeApplications', 'conditions.applications.includeUserActions', 'conditions.clientAppTypes', 'grantControls.builtInControls')) {
        $parts = $p.Split('.'); $o = $body
        foreach ($s in $parts[0..($parts.Count - 2)]) { if ($o -is [System.Collections.IDictionary]) { $o = $o[$s] } else { $o = $null }; if ($null -eq $o) { break } }
        if ($o -is [System.Collections.IDictionary] -and $o[$parts[-1]] -is [string]) { $o[$parts[-1]] = @($o[$parts[-1]]) }
    }
    $plan.body = $body
    # the groups it names, and whether each is in the tenant (a missing one is created first, as v1 does)
    $gs = [System.Collections.Generic.List[object]]::new()
    foreach ($use in 'include', 'exclude') {
        foreach ($n in (Get-EpsCaList $body "conditions.users.$($use)Groups")) {
            $f = if ($GroupState.ContainsKey($n)) { $GroupState[$n] } else { $null }
            $gs.Add([ordered]@{ name = $n; use = $use; definitionId = $(if ($Ctx.Strict) { @($plan.needs | Where-Object { $xd = $Ctx.Dir[$_.DefinitionId]; $xd -and ($xd.Dynamic -ieq $n -or $xd.Eps -ieq $n) } | ForEach-Object { $_.DefinitionId })[0] }); inTenant = $(if ($f -is [string]) { 'check' } elseif ($f -eq $true) { 'yes' } elseif ($f -eq $false) { 'missing' } else { 'unknown' }) })
        }
    }
    $plan.groups = @($gs)
    $miss = @($gs | Where-Object { $_.inTenant -eq 'missing' })
    $twice = @($gs | Where-Object { $_.inTenant -eq 'check' })   # GROUP-SAME-NAME-1: the engine refuses the deploy until one is left
    if ($twice.Count) { $plan.notes.Add("Several groups have the same name: $(@($twice | ForEach-Object { $_.name } | Select-Object -Unique) -join ', '). Keep one, delete the others in Microsoft Entra, then read the groups again - until then this policy is not deployed.") }
    if ($miss.Count) { $plan.notes.Add("$($miss.Count) group(s) are not in the tenant: create them first ($(@($miss | ForEach-Object name) -join ', ')).") }
    if (-not $Ctx.Strict -and @($gs | Where-Object { $_.inTenant -eq 'unknown' }).Count) { $plan.notes.Add('Some groups were not read yet (Conditional Access > Groups > Read the groups): the engine reads them before it deploys.') }
    # the break-glass check, by NAME (the engine checks it again by id on the result)
    $bgNames = @((Get-EpsCaRoleGroupNames -Role $Catalog.breakGlassGroupRole -Ctx $Ctx -Catalog $Catalog) | ForEach-Object { "$_".ToLowerInvariant() })
    $acc = @($Ctx.BreakGlass.Accounts | Where-Object { $_ } | ForEach-Object { "$($_.Upn)".ToLowerInvariant() })
    # 2.1.135 (a customer install, every template deploy refused): Get-EpsCaList returns its list WRAPPED - piped straight on it is ONE item,
    # "$_" joined the names with spaces and no exclusion ever matched; it is evaluated in parentheses first
    $xg = @((Get-EpsCaList $body 'conditions.users.excludeGroups') | ForEach-Object { "$_".ToLowerInvariant() }); $xu = @((Get-EpsCaList $body 'conditions.users.excludeUsers') | ForEach-Object { "$_".ToLowerInvariant() })
    $bgOk = [bool]$t.breakGlassPolicy -or @($xg | Where-Object { $bgNames -contains $_ }).Count -or ($acc.Count -and -not @($acc | Where-Object { $xu -notcontains $_ }).Count)
    $plan.breakGlass = [ordered]@{ ok = [bool]$bgOk; exempt = [bool]$t.breakGlassPolicy; text = $(if ($t.breakGlassPolicy) { 'a break-glass template - the engine checks the result before it writes: it may target only the break-glass accounts and groups' } elseif ($bgOk) { 'excludes the break-glass group / accounts' } else { 'does NOT exclude the break-glass group or accounts - a lock-out risk' }) }
    if (-not $bgOk) { return & $no "the break-glass check refuses it: the new policy $($plan.breakGlass.text)" }
    $plan.rows = @(Compare-EpsCaCanonical -Before ([ordered]@{}) -After (ConvertTo-EpsCaCanonical $body) | ForEach-Object { [ordered]@{ path = $_.path; value = $_.after } })
    $plan.notes.Add($(if ($Stage -eq 'Initial') { 'It is created OFF: nobody is affected until you move it to Pilot1.' } else { 'It is created report-only for the pilot group (Pilot1): evaluated and logged, nothing enforced.' }))
    if ($VersionCopy) { $plan.notes.Add('The policy it replaces is NOT touched. Promote turns this one on in Prod and the old one off; Roll back undoes that.') }
    $plan.ok = $true; $plan.notes = @($plan.notes)
    $plan
}

function Get-EpsCaVersionInfo {
    # whether a policy's template has a NEWER version in the library: @{ available; current; library; reason }. Only an
    # adopted policy matched to a template (not a test copy itself) can test one; the version it was adopted / deployed at
    # is the adoption record's.
    param($Adoption, $Review, $Catalog = (Get-EpsCaTemplateCatalog))
    $nv = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    $out = [ordered]@{ available = $false; current = $null; library = $null; reason = $null; replacement = $null; allowedPasskeys = $null }
    if (-not $Adoption -or "$(& $nv $Adoption.Status)" -ne 'Adopted') { $out.reason = 'adopt it first'; return $out }
    $tid = "$(& $nv $Adoption.TemplateId)"; if (-not $tid) { $tid = "$($Review.templateId)" }
    $t = if ($tid) { $Catalog.ById[$tid] }
    if (-not $t) { $out.reason = 'it has no template in the library'; return $out }
    $out.current = "$(& $nv $Adoption.TemplateVersion)"; $out.library = "$($t.version)"
    if ($Review.versionCopy) { $out.reason = 'it is a test of a version itself'; return $out }
    # 2.1.152 PASSKEY-1 (owner 2026-12-18: "we can only reuse numbers if we keep the underlying config, but displayname changes"):
    # a template whose requirement changed has a SUCCESSOR with a new number (CA105 -> CA107). Test a new version then creates the
    # successor next to this policy; Promote / Roll back / Remove the old version work as for any version pair. This policy keeps
    # its number and name until it is removed on a click.
    $nx = "$($t.replacedBy)"
    if ($nx -and $Catalog.ById[$nx]) { $out.available = $true; $out.replacement = $nx; if (-not $Catalog.ById[$nx].breakGlassPolicy) { $out.allowedPasskeys = "$($Catalog.ById[$nx].allowedPasskeys)" }; $out.library = "$($Catalog.ById[$nx].version)"; $out.reason = "replaced by $nx ($($Catalog.ById[$nx].name))"; return $out }
    if ($out.current -and $out.current -eq $out.library) { $out.reason = "it is on the library's version ($($out.library))"; return $out }
    if (-not $t.breakGlassPolicy) { $out.allowedPasskeys = "$($t.allowedPasskeys)" }   # 2.1.152 PASSKEY-1: the choice the test starts from
    $out.available = $true; $out
}

function Get-EpsCaPairPlan {
    <#
      Promote / Roll back / Remove the old version of ONE pair, pure: -Old and -New = the two policies (bodies), -Pair =
      eps.CaVersionPair's row. @{ ok; reason; action; old = @{ id; displayNameBefore / After; stateBefore / After; patch };
      new = @{ ... }; changes (who / field / before / after); breakGlass; notes }.
        Promote   the new one to Prod (its name CAnnn-Prod-<rest>, the template's Prod targets, on); the old one OFF and
                  renamed CAnnn-<its version>-<rest> - kept, so Roll back can put it back
        Rollback  the old one back to its name, state and users as they were before the promote; the new one OFF, named
                  CAnnn-<its version>-<rest> again
        Remove    the old one is DELETED - only after a promote, only when it is off
      -NewStagePlan: Get-EpsCaStagePlan of the new one to Prod (the caller makes it, from the live policy).
    #>
    param([Parameter(Mandatory)][ValidateSet('Promote', 'Rollback', 'Remove')][string]$Action, [Parameter(Mandatory)]$Pair, $Old, $New, $NewStagePlan, $Catalog = (Get-EpsCaTemplateCatalog))
    $nv = { param($v) if ($v -is [DBNull]) { $null } else { $v } }
    $t = $Catalog.ById["$($Pair.TemplateId)"]
    $rest = if ($t) { Get-EpsCaTemplateRest $t } else { $null }
    $st = "$(& $nv $Pair.Status)"
    $plan = [ordered]@{ ok = $false; reason = $null; action = $Action; old = $null; new = $null; changes = [System.Collections.Generic.List[object]]::new(); notes = [System.Collections.Generic.List[string]]::new() }
    $no = { param($why) $plan.reason = $why; $plan.changes = @($plan.changes); $plan.notes = @($plan.notes); $plan }
    if (-not $t) { return & $no "$($Pair.TemplateId) is not in the template library" }
    $ver = { param($v) if ("$v" -match '^v\d+(\.\d+)*$') { "$v" } else { 'v1.0' } }
    $px = { param($p) (Split-EpsCaPolicyName "$(Get-EpsCaV $p 'displayName')").Prefix }   # 2.1.146: each policy keeps its own root (or none)
    $oldVer = & $ver (& $nv $Pair.OldVersion); $newVer = & $ver $Pair.NewVersion
    # 2.1.152 PASSKEY-1: a successor with a NEW number (CA105 -> CA107) - the old policy keeps its own number and name when it is turned off
    $oldNum = if ("$(Get-EpsCaV $Old 'displayName')" -match '(?i)(?<![A-Za-z0-9])(CA\d{3})(?![0-9])') { $Matches[1].ToUpperInvariant() } else { '' }
    $isRepl = [bool]($oldNum -and $oldNum -ne "$($t.id)")
    $word = { param($s) if ($script:EpsCaStateWord[$s]) { $script:EpsCaStateWord[$s] } else { "$s" } }
    $add = { param($who, $f, $b, $a) if ("$b" -cne "$a") { $plan.changes.Add([ordered]@{ policy = $who; field = $f; before = $b; after = $a }) } }
    switch ($Action) {
        'Promote' {
            if ($st -notin 'Testing', 'RolledBack') { return & $no "the pair is $st - only a version under test (or rolled back) is promoted" }
            if (-not $NewStagePlan -or -not $NewStagePlan.ok) { return & $no "the new version cannot move to Prod: $(if ($NewStagePlan) { $NewStagePlan.reason } else { 'no plan' })" }
            $plan.new = [ordered]@{ id = "$($Pair.NewPolicyId)"; displayNameBefore = "$(Get-EpsCaV $New 'displayName')"; displayNameAfter = "$(& $px $New)$($t.id)-Prod-$rest"; stateBefore = "$(Get-EpsCaV $New 'state')"; stateAfter = $NewStagePlan.stateAfter; set = $NewStagePlan.set }
            $plan.old = [ordered]@{ id = "$($Pair.OldPolicyId)"; displayNameBefore = "$(Get-EpsCaV $Old 'displayName')"; displayNameAfter = "$(& $px $Old)$($t.id)-$oldVer-$rest"; stateBefore = "$(Get-EpsCaV $Old 'state')"; stateAfter = 'disabled'
                           patch = [ordered]@{ displayName = "$(& $px $Old)$($t.id)-$oldVer-$rest"; state = 'disabled' } }
            if ($isRepl) { $plan.old.displayNameAfter = $plan.old.displayNameBefore; $plan.old.patch = [ordered]@{ state = 'disabled' } }
            & $add 'new' 'name' $plan.new.displayNameBefore $plan.new.displayNameAfter; & $add 'new' 'state' (& $word $plan.new.stateBefore) (& $word $plan.new.stateAfter)
            foreach ($c in @($NewStagePlan.changes | Where-Object { $_.field -notin 'name', 'state' })) { & $add 'new' $c.field $c.before $c.after }
            & $add 'old' 'name' $plan.old.displayNameBefore $plan.old.displayNameAfter; & $add 'old' 'state' (& $word $plan.old.stateBefore) 'off'
            $plan.notes.Add("The new version ($newVer) is turned ON in Prod first; then the old one ($oldVer) is turned off and kept - Roll back puts it back as it is now.")
            foreach ($n in @($NewStagePlan.notes)) { if ($n -notmatch 'skips') { $plan.notes.Add($n) } }
        }
        'Rollback' {
            if ($st -ne 'Promoted') { return & $no "the pair is $st - only a promoted version is rolled back" }
            $ob = if (& $nv $Pair.OldBeforeJson) { "$($Pair.OldBeforeJson)" | ConvertFrom-Json -AsHashtable -Depth 30 } else { $null }
            if (-not $ob) { return & $no 'how the old policy was before the promote is not recorded - change it with Edit' }
            $op = [ordered]@{ displayName = "$($ob.displayName)"; state = "$($ob.state)" }
            if ($ob.users) { $op.conditions = [ordered]@{ users = $ob.users } }
            $plan.old = [ordered]@{ id = "$($Pair.OldPolicyId)"; displayNameBefore = "$(Get-EpsCaV $Old 'displayName')"; displayNameAfter = $op.displayName; stateBefore = "$(Get-EpsCaV $Old 'state')"; stateAfter = $op.state; patch = $op }
            $plan.new = [ordered]@{ id = "$($Pair.NewPolicyId)"; displayNameBefore = "$(Get-EpsCaV $New 'displayName')"; displayNameAfter = "$(& $px $New)$($t.id)-$newVer-$rest"; stateBefore = "$(Get-EpsCaV $New 'state')"; stateAfter = 'disabled'
                           patch = [ordered]@{ displayName = "$(& $px $New)$($t.id)-$newVer-$rest"; state = 'disabled' } }
            & $add 'old' 'name' $plan.old.displayNameBefore $plan.old.displayNameAfter; & $add 'old' 'state' (& $word $plan.old.stateBefore) (& $word $plan.old.stateAfter)
            & $add 'old' 'users' 'as now' 'as before the promote'
            & $add 'new' 'name' $plan.new.displayNameBefore $plan.new.displayNameAfter; & $add 'new' 'state' (& $word $plan.new.stateBefore) 'off'
            $plan.notes.Add("The old version ($oldVer) is turned back on as it was before the promote first; then the new one ($newVer) is turned off and kept - Promote again when it is ready.")
        }
        'Remove' {
            if ($st -ne 'Promoted') { return & $no "the pair is $st - the old version is removed only after a promote" }
            if ("$(Get-EpsCaV $Old 'state')" -ne 'disabled') { return & $no 'the old version is not off - only an off policy is removed' }
            $plan.old = [ordered]@{ id = "$($Pair.OldPolicyId)"; displayNameBefore = "$(Get-EpsCaV $Old 'displayName')"; displayNameAfter = '(deleted)'; stateBefore = 'disabled'; stateAfter = '(deleted)' }
            & $add 'old' 'policy' $plan.old.displayNameBefore '(deleted from the tenant)'
            $plan.notes.Add('The old version is DELETED from the tenant - this cannot be rolled back from here. Type its name to confirm.')
        }
    }
    $plan.ok = $true; $plan.changes = @($plan.changes); $plan.notes = @($plan.notes)
    $plan
}

function Get-EpsCaVersionPair {
    # the newest version pair a policy is part of (as the old or the new one), or $null
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT TOP 1 PairId, TemplateId, OldPolicyId, NewPolicyId, OldVersion, NewVersion, Status, OldBeforeJson, CreatedBy, CreatedAtUtc, ChangedBy, ChangedAtUtc, Reason FROM eps.CaVersionPair WHERE OldPolicyId = @p OR NewPolicyId = @p ORDER BY PairId DESC')[0]
}

function Get-EpsCaExistingPolicies {
    # the tenant's policies as the engine last read them: @{ id; displayName; templateId; versionCopy; own } - own (2.1.146) = Entra Policy
    # Suite's: adopted (its stored id), or named with the root
    param([Parameter(Mandatory)][string]$ConnectionString)
    Use-EpsCaNameRoot -ConnectionString $ConnectionString
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT p.PolicyId, p.DisplayName, JSON_VALUE(p.ReviewJson, '$.templateId') AS TemplateId, JSON_VALUE(p.ReviewJson, '$.versionCopy') AS VersionCopy, a.Status AS Adoption FROM eps.CaPolicy p LEFT JOIN eps.CaAdoption a ON a.PolicyId = p.PolicyId" | ForEach-Object {
        @{ id = "$($_.PolicyId)"; displayName = "$($_.DisplayName)"; own = ("$($_.Adoption)" -eq 'Adopted' -or [bool](Split-EpsCaPolicyName "$($_.DisplayName)").Prefix); templateId = $(if ($_.TemplateId -is [DBNull]) { $null } else { "$($_.TemplateId)" }); versionCopy = $(if ($_.VersionCopy -is [DBNull]) { $null } else { "$($_.VersionCopy)" }) } })
}

function Get-EpsGroupRuleUnmatchedValues {
    <# PURE (2.1.135, the 2.1.133 review low / owner decision e8f81315): the tag values a dynamic group's rule looks for that NO current
       tag value matches - -Values = what the tagging writes now (the enabled user rules' AD and cloud values). Reads the rule's
       extensionAttribute tests: -eq / -in (exact, case-insensitive), -startsWith, -contains, -match; -ne / -notIn are left out.
       -> the values that match nothing (empty = every value is written by some rule, or the rule tests no tag value) #>
    param([string]$Rule, [string[]]$Values = @())
    $vals = @($Values | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($m in [regex]::Matches("$Rule", '(?i)user\.extensionAttribute\d{1,2}\s+-(eq|in|startsWith|contains|match)\s+(\[[^\]]*\]|"[^"]*")')) {
        $op = $m.Groups[1].Value.ToLowerInvariant()
        $lits = @([regex]::Matches($m.Groups[2].Value, '"([^"]*)"') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ })
        foreach ($l in $lits) {
            $hit = switch ($op) {
                'startswith' { [bool]@($vals | Where-Object { $_.StartsWith($l, [StringComparison]::OrdinalIgnoreCase) }).Count }
                'contains' { [bool]@($vals | Where-Object { $_.IndexOf($l, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count }
                'match' { $rx = try { [regex]::new($l, 'IgnoreCase') } catch { $null }; if ($rx) { [bool]@($vals | Where-Object { $rx.IsMatch($_) }).Count } else { $true } }
                default { [bool]@($vals | Where-Object { [string]::Equals($_, $l, [StringComparison]::OrdinalIgnoreCase) }).Count }
            }
            if (-not $hit -and -not $out.Contains($l)) { $out.Add($l) }
        }
    }
    @($out)
}

function Add-EpsCaDeployTagValueNotes {
    <# SQL READ (the web app's deploy preview, 2.1.135): a dynamic group the deploy would CREATE (missing or not read yet) whose rule looks
       for a tag value no current tagging rule writes is said in the preview - it would start with nobody in it. Nothing is refused
       or changed (the rule is v1's; the correction is a separate, approved step). No user rule at all = not known, nothing said. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Plan, [string]$TemplateId)
    if (-not $Plan -or -not $Plan.ok -or -not @($Plan.groups).Count) { return }
    try {
        $vals = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TagValueAD AS V FROM eps.UserTagRule WHERE Enabled = 1 AND TagValueAD IS NOT NULL UNION SELECT TagValueCloud FROM eps.UserTagRule WHERE Enabled = 1 AND TagValueCloud IS NOT NULL' | ForEach-Object { "$($_.V)" } | Where-Object { $_ })
        if (-not $vals.Count) { return }
        $mg = Get-EpsManagedGroups -ConnectionString $ConnectionString -Templates @("$TemplateId" | Where-Object { $_ })
        $warn = [System.Collections.Generic.List[object]]::new()
        foreach ($g in @($Plan.groups | Where-Object { $_.inTenant -in 'missing', 'unknown' })) {
            $def = $mg.Groups["$($g.name)"]
            if (-not $def -or "$($def.assignment)" -ne 'Dynamic' -or -not "$($def.rule)") { continue }
            $un = @(Get-EpsGroupRuleUnmatchedValues -Rule "$($def.rule)" -Values $vals)
            if ($un.Count) { $warn.Add([ordered]@{ group = "$($g.name)"; values = $un }) }
        }
        if (-not $warn.Count) { return }
        $Plan.tagWarnings = @($warn)
        $Plan.notes = @(@($Plan.notes) + @($warn | ForEach-Object { "Warning: the dynamic group $($_.group) would be created with a rule that looks for $(@($_.values | ForEach-Object { "'$_'" }) -join ', ') - no tagging rule writes that value now, so the group starts with nobody in it and the policy reaches nobody through it. Check the tag values on Tagging > Rules first." }))
    } catch { }
}

function Add-EpsCaDeployReady {
    # SQL READ (the web app's deploy preview, 2.1.146): plan.ready = the three things first and what the policy needs (Get-EpsDeployReady);
    # each group of the plan shows the same state
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Plan, [string]$TemplateId)
    $Plan.ready = Get-EpsDeployReady -ConnectionString $ConnectionString -Module 'CA' -Needs @($Plan.needs) -Templates @($TemplateId)
    foreach ($g in @($Plan.groups | Where-Object { $_.definitionId })) {
        $x = @($Plan.ready.Groups | Where-Object { $_.DefinitionId -eq $g.definitionId })[0]
        if ($x) { $g.inTenant = switch ($x.State) { 'ready' { 'yes' } 'missing' { 'missing' } 'wrong' { 'check' } default { 'unknown' } } }
    }
}

function Get-EpsCaDeployPlanFromStore {
    # the web app's preview of a deploy (or of a test of a newer version, -VersionOf = the policy it is tested next to):
    # from what the engine last read (eps.CaPolicy, eps.ManagedGroup) - no Graph. Returns the plan (+ versionOf), or $null
    # when there is no such template / policy.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$TemplateId, [string]$Stage = 'Initial', [string]$VersionOf, [string]$AllowedPasskeys)
    $cat = Get-EpsCaTemplateCatalog
    $names = Get-EpsCaNameMap -ConnectionString $ConnectionString
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -NoGraph
    $gs = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Found, Error FROM eps.ManagedGroup')) { $gs["$($r.Name)"] = $(if ("$($r.Error)" -match '^\d+ groups have this name') { 'several' } elseif ($r.Found -is [DBNull]) { $null } else { [bool]$r.Found }) }
    # a group the engine resolved for a policy it read is in the tenant
    foreach ($k in $names.Keys) { $n = $names[$k]; if ($n.Kind -eq 'group' -and $n.Name -and -not $gs.ContainsKey($n.Name)) { $gs["$($n.Name)"] = $true } }
    if ($VersionOf) {
        $d = Get-EpsCaPolicyDetail -ConnectionString $ConnectionString -PolicyId ([guid]$VersionOf)
        if (-not $d) { return $null }
        $rv = @{}; if ($d.Policy.ReviewJson -and $d.Policy.ReviewJson -isnot [DBNull]) { $rv = $d.Policy.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20 }
        $vi = Get-EpsCaVersionInfo -Adoption $d.Adoption -Review $rv -Catalog $cat
        $t = $cat.ById["$(if ($d.Adoption -and $d.Adoption.TemplateId -isnot [DBNull]) { $d.Adoption.TemplateId } else { $rv.templateId })"]
        if ($vi.replacement) { $t = $cat.ById["$($vi.replacement)"] }   # 2.1.152 PASSKEY-1: the successor with its new number
        if ($t) { $t = Get-EpsCaTemplateVariant -Template $t -AllowedPasskeys $AllowedPasskeys }
        if (-not $vi.available) { return [ordered]@{ ok = $false; reason = "no newer version to test: $($vi.reason)"; mode = 'version'; versionInfo = $vi; groups = @(); rows = @(); notes = @() } }
        $open = Get-EpsCaVersionPair -ConnectionString $ConnectionString -PolicyId ([guid]$VersionOf)
        if ($open -and "$($open.Status)" -in 'Testing', 'RolledBack') { return [ordered]@{ ok = $false; reason = "a version is already being tested next to this policy ($($open.NewVersion)) - promote it, or roll it back"; mode = 'version'; versionInfo = $vi; groups = @(); rows = @(); notes = @() } }
        $plan = Get-EpsCaDeployPlan -Template $t -Stage $Stage -Ctx $ctx -Catalog $cat -Existing (Get-EpsCaExistingPolicies -ConnectionString $ConnectionString) -VersionCopy -GroupState $gs
        $plan.versionInfo = $vi; $plan.versionOf = $VersionOf; $plan.expected = $rv.hash
        Add-EpsCaDeployReady -ConnectionString $ConnectionString -Plan $plan -TemplateId "$($t.id)"
        Add-EpsCaDeployTagValueNotes -ConnectionString $ConnectionString -Plan $plan -TemplateId "$($t.id)"   # 2.1.135: a group it creates that matches no tag value
        return $plan
    }
    $t = $cat.ById["$TemplateId".ToUpperInvariant()]
    if (-not $t) { return $null }
    $t = Get-EpsCaTemplateVariant -Template $t -AllowedPasskeys $AllowedPasskeys   # 2.1.152 PASSKEY-1: Allowed passkeys
    $plan = Get-EpsCaDeployPlan -Template $t -Stage $Stage -Ctx $ctx -Catalog $cat -Existing (Get-EpsCaExistingPolicies -ConnectionString $ConnectionString) -GroupState $gs
    Add-EpsCaDeployReady -ConnectionString $ConnectionString -Plan $plan -TemplateId "$($t.id)"
    Add-EpsCaDeployTagValueNotes -ConnectionString $ConnectionString -Plan $plan -TemplateId "$($t.id)"   # 2.1.135: a group it creates that matches no tag value
    $plan
}

function Get-EpsCaPairPlanFromStore {
    # the web app's preview of Promote / Roll back / Remove for the pair a policy is in, from the last read - no Graph
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)][string]$Action)
    $pair = Get-EpsCaVersionPair -ConnectionString $ConnectionString -PolicyId $PolicyId
    if (-not $pair) { return [ordered]@{ ok = $false; reason = 'this policy has no version under test'; action = $Action; changes = @(); notes = @() } }
    $get = { param($id) $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = [guid]"$id" } -Query 'SELECT BodyJson, ReviewJson FROM eps.CaPolicy WHERE PolicyId = @p')[0]
        if ($r -and $r.BodyJson -and $r.BodyJson -isnot [DBNull]) { @{ Body = ($r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 30); Review = ($r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20) } } }
    $o = & $get $pair.OldPolicyId; $n = & $get $pair.NewPolicyId
    if (-not $n -or ($Action -ne 'Promote' -and -not $o)) { return [ordered]@{ ok = $false; reason = 'one of the two policies is not in the last read - read the policy list again'; action = $Action; changes = @(); notes = @() } }
    $sp = $null
    if ($Action -eq 'Promote') {
        $names = Get-EpsCaNameMap -ConnectionString $ConnectionString
        $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -NoGraph
        $sp = Get-EpsCaPromoteStagePlan -New $n.Body -NewReview $n.Review -TemplateId "$($pair.TemplateId)" -Ctx $ctx -Names $names
    }
    $plan = Get-EpsCaPairPlan -Action $Action -Pair $pair -Old $(if ($o) { $o.Body }) -New $n.Body -NewStagePlan $sp
    # 2.1.154 review A D1: a Roll back turns the new (passkey) version off - not while an ON policy still excludes its registration-based group
    if ($Action -eq 'Rollback' -and $plan.ok) { $g0 = Get-EpsCaPasskeyGuardReason -TemplateId "$($pair.TemplateId)" -Ctx (Get-EpsCaContext -ConnectionString $ConnectionString -NoGraph); if ($g0) { $plan.ok = $false; $plan.reason = $g0 } }
    if ($Action -eq 'Promote') { $plan.ready = Get-EpsCaStageReady -ConnectionString $ConnectionString -Plan $sp }   # 2.1.146
    $plan.expectedOld = $(if ($o) { $o.Review.hash }); $plan.expectedNew = $n.Review.hash; $plan.pairId = "$($pair.PairId)"
    $plan
}

function Get-EpsCaPromoteStagePlan {
    # the new version's move to Prod, by the template's stages: the stage plan of the policy as if it carried its stage in
    # its name (a test copy, CAnnn-vX.Y-..., never moves through the stages by itself)
    param([Parameter(Mandatory)]$New, [Parameter(Mandatory)]$NewReview, [Parameter(Mandatory)][string]$TemplateId, $Ctx = @{}, [hashtable]$Names = @{}, $Catalog = (Get-EpsCaTemplateCatalog))
    $t = $Catalog.ById[$TemplateId]
    if (-not $t) { return [ordered]@{ ok = $false; reason = "$TemplateId is not in the library" } }
    $as = ConvertTo-Json -InputObject $New -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30
    $from = "$($NewReview.stage)"; if ($from -notin $script:EpsCaStageOrder) { $from = 'Pilot1' }
    $as.displayName = "$((Split-EpsCaPolicyName "$(Get-EpsCaV $New 'displayName')").Prefix)$TemplateId-$from-$(Get-EpsCaTemplateRest $t)"
    $rv = @{}; foreach ($k in @($NewReview.Keys)) { $rv["$k"] = $NewReview[$k] }; $rv.stage = $from
    Get-EpsCaStagePlan -Policy $as -Review $rv -To 'Prod' -Ctx $Ctx -Names $Names -Catalog $Catalog
}

# ---- the documentation (v1: Entra-CA-Policies-Documentation[-with-IDs].csv / .xlsx) --------------------------------------
$script:EpsCaDocColumns = @('Template', 'Stage', 'DisplayName', 'State', 'IncludeUsers', 'ExcludeUsers', 'IncludeGroups', 'ExcludeGroups', 'IncludeRoles', 'ExcludeRoles',
    'IncludeApplications', 'ExcludeApplications', 'UserActions', 'AuthenticationContexts', 'ClientAppTypes', 'IncludePlatforms', 'ExcludePlatforms', 'IncludeLocations', 'ExcludeLocations',
    'SignInRiskLevels', 'UserRiskLevels', 'InsiderRiskLevels', 'DeviceFilter', 'AuthenticationFlows', 'IncludeServicePrincipals', 'ExcludeServicePrincipals',
    'GrantOperator', 'GrantControls', 'AuthenticationStrength', 'TermsOfUse', 'SessionControls', 'Created', 'Modified', 'PolicyId')
function Get-EpsCaDocColumns { $script:EpsCaDocColumns }

function Get-EpsCaDocumentationRows {
    <#
      One row per policy with every id resolved to a name where the engine could read it (users by UPN; groups, roles,
      named locations, applications by name); an id it could not read stays an id. -WithIds keeps the id next to the
      name (v1's "-with-IDs" file). -Rows: eps.CaPolicy rows with BodyJson / ReviewJson; -Names: Get-EpsCaNameMap.
    #>
    param([object[]]$Rows = @(), [hashtable]$Names = @{}, [switch]$WithIds)
    $fmt = { param([string]$kind, $vals)
        (@(foreach ($v in @($vals)) { if ($null -eq $v -or "$v" -eq '') { continue }
            $n = $Names["$kind|$("$v".ToLowerInvariant())"]
            $label = if (-not $n) { if ($kind -eq 'application' -and "$v" -match $script:EpsCaGuidRx -and $Names['note|application']) { "$v ($($Names['note|application'].Name))" } else { "$v" } } elseif ($kind -eq 'user' -and $n.Detail) { "$($n.Detail)" } elseif ($n.Name) { "$($n.Name)" } else { "$v" }
            if ($WithIds -and -not $label.StartsWith("$v")) { "$label ($v)" } else { $label } }) -join '; ') }
    foreach ($r in @($Rows)) {
        if (-not $r.BodyJson) { continue }
        $p = $r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 20
        $rv = if ($r.ReviewJson) { $r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20 } else { @{} }
        $L = { param($path) Get-EpsCaList $p $path }
        $sc = Get-EpsCaV $p 'sessionControls'; $s = [System.Collections.Generic.List[string]]::new()
        if (Get-EpsCaV $sc 'signInFrequency.isEnabled') { $s.Add("sign-in frequency: $(if ("$(Get-EpsCaV $sc 'signInFrequency.frequencyInterval')" -eq 'everyTime') { 'every time' } else { "$(Get-EpsCaV $sc 'signInFrequency.value') $(Get-EpsCaV $sc 'signInFrequency.type')" }) ($(Get-EpsCaV $sc 'signInFrequency.authenticationType'))") }
        if (Get-EpsCaV $sc 'persistentBrowser.isEnabled') { $s.Add("persistent browser: $(Get-EpsCaV $sc 'persistentBrowser.mode')") }
        if (Get-EpsCaV $sc 'cloudAppSecurity.isEnabled') { $s.Add("app control: $(Get-EpsCaV $sc 'cloudAppSecurity.cloudAppSecurityType')") }
        if (Get-EpsCaV $sc 'applicationEnforcedRestrictions.isEnabled') { $s.Add('app enforced restrictions') }
        if (Get-EpsCaV $sc 'disableResilienceDefaults') { $s.Add('resilience defaults off') }
        if ("$(Get-EpsCaV $sc 'continuousAccessEvaluation.mode')") { $s.Add("continuous access evaluation: $(Get-EpsCaV $sc 'continuousAccessEvaluation.mode')") }
        if (Get-EpsCaV $sc 'secureSignInSession.isEnabled') { $s.Add('token protection') }
        $df = Get-EpsCaV $p 'conditions.devices.deviceFilter'
        $as = Get-EpsCaV $p 'grantControls.authenticationStrength'
        [pscustomobject][ordered]@{
            Template = "$($rv.templateId)"; Stage = "$($rv.stage)"; DisplayName = "$(Get-EpsCaV $p 'displayName')"; State = "$(Get-EpsCaV $p 'state')"
            IncludeUsers = & $fmt 'user' (& $L 'conditions.users.includeUsers'); ExcludeUsers = & $fmt 'user' (& $L 'conditions.users.excludeUsers')
            IncludeGroups = & $fmt 'group' (& $L 'conditions.users.includeGroups'); ExcludeGroups = & $fmt 'group' (& $L 'conditions.users.excludeGroups')
            IncludeRoles = & $fmt 'role' (& $L 'conditions.users.includeRoles'); ExcludeRoles = & $fmt 'role' (& $L 'conditions.users.excludeRoles')
            IncludeApplications = & $fmt 'application' (& $L 'conditions.applications.includeApplications'); ExcludeApplications = & $fmt 'application' (& $L 'conditions.applications.excludeApplications')
            UserActions = (& $L 'conditions.applications.includeUserActions') -join '; '; AuthenticationContexts = (& $L 'conditions.applications.includeAuthenticationContextClassReferences') -join '; '
            ClientAppTypes = (& $L 'conditions.clientAppTypes') -join '; '
            IncludePlatforms = (& $L 'conditions.platforms.includePlatforms') -join '; '; ExcludePlatforms = (& $L 'conditions.platforms.excludePlatforms') -join '; '
            IncludeLocations = & $fmt 'location' (& $L 'conditions.locations.includeLocations'); ExcludeLocations = & $fmt 'location' (& $L 'conditions.locations.excludeLocations')
            SignInRiskLevels = (& $L 'conditions.signInRiskLevels') -join '; '; UserRiskLevels = (& $L 'conditions.userRiskLevels') -join '; '; InsiderRiskLevels = (& $L 'conditions.insiderRiskLevels') -join '; '
            DeviceFilter = $(if ($df) { "$(Get-EpsCaV $df 'mode'): $(Get-EpsCaV $df 'rule')" } else { '' }); AuthenticationFlows = "$(Get-EpsCaV $p 'conditions.authenticationFlows.transferMethods')"
            IncludeServicePrincipals = & $fmt 'servicePrincipal' (& $L 'conditions.clientApplications.includeServicePrincipals'); ExcludeServicePrincipals = & $fmt 'servicePrincipal' (& $L 'conditions.clientApplications.excludeServicePrincipals')
            GrantOperator = "$(Get-EpsCaV $p 'grantControls.operator')"; GrantControls = (& $L 'grantControls.builtInControls') -join '; '
            AuthenticationStrength = $(if ($as) { $n = "$(Get-EpsCaV $as 'displayName')"; if ($WithIds -and (Get-EpsCaV $as 'id')) { "$n ($(Get-EpsCaV $as 'id'))" } else { $n } } else { '' })
            TermsOfUse = (& $L 'grantControls.termsOfUse') -join '; '; SessionControls = ($s -join '; ')
            Created = "$(Get-EpsCaV $p 'createdDateTime')"; Modified = "$(Get-EpsCaV $p 'modifiedDateTime')"; PolicyId = "$($r.PolicyId)"
        }
    }
}

# ---- SQL reads (the web app and the engine) ---------------------------------------------------------------------------
function Get-EpsCaNameMap {
    # eps.CaDirectoryName -> "kind|id" -> @{ Kind; Name; Detail }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $m = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Kind, ObjectId, Name, Detail FROM eps.CaDirectoryName')) { $m["$($r.Kind)|$("$($r.ObjectId)".ToLowerInvariant())"] = @{ Kind = [string]$r.Kind; Name = [string]$r.Name; Detail = $(if ($r.Detail -is [DBNull]) { $null } else { [string]$r.Detail }) } }
    $m
}

function Get-EpsCaRetireInfo {
    # PURE. 2.1.152 PASSKEY-1 (owner 2026-12-18: "so there should be a marking clear with recommendation to retire with
    # recommendation to move to the other" / "we will not retire them, but recommend customer to retire it"): a template the
    # library recommends to retire -> @{ text; to (the CA number to move to); move ("Move to CA092 (phone passkey, quick access (BGA 0))"); by }.
    # $null when it is not marked. Entra Policy Suite never turns such a policy off or removes it by itself.
    param([string]$TemplateId, $Catalog = (Get-EpsCaTemplateCatalog))
    $t = if ($TemplateId) { $Catalog.ById["$TemplateId".ToUpperInvariant()] }
    if (-not $t -or -not $t.retireRecommended) { return $null }
    $by = @($t.retireRecommended.by | Where-Object { $_ })
    $to = if ("$($t.retireRecommended.to)") { "$($t.retireRecommended.to)" } elseif ("$($t.replacedBy)") { "$($t.replacedBy)" } elseif ($by.Count) { "$($by[-1])" } else { '' }
    $n = if ($to) { $Catalog.ById[$to] }
    [ordered]@{ text = "$($t.retireRecommended.text)"; to = $to; pair = [bool]"$($t.replacedBy)"; move = $(if ($to) { "Move to $to$(if ($n -and "$($n.moveLabel)") { " ($($n.moveLabel))" })" } else { '' }); by = $by }
}

function Get-EpsCaOverview {
    # the Conditional Access page: every policy as last read with the engine's review, the adoption record, open findings
    param([Parameter(Mandatory)][string]$ConnectionString)
    $adopt = @{}; foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, Status, TemplateId, StageAtAdopt, AdoptedBy, AdoptedAtUtc, ReleasedBy, ReleasedAtUtc FROM eps.CaAdoption')) { $adopt["$($a.PolicyId)".ToLowerInvariant()] = $a }
    # BG-FINDING-EXEMPT-1 (B): an accepted finding is not an open one on the list (it shows under the "accepted" filter)
    $open = @{}; foreach ($f in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT f.PolicyId, f.Kind FROM eps.CaFinding f WHERE f.Status = 'Open' AND NOT $(Get-EpsCaAcceptedSql 'f')")) { $k = "$($f.PolicyId)".ToLowerInvariant(); $open[$k] = @($open[$k]) + @([string]$f.Kind) | Where-Object { $_ } }
    $pol = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, DisplayName, State, ModifiedAtUtc, SeenAtUtc, ReviewJson FROM eps.CaPolicy ORDER BY DisplayName')
    # the MANAGED personas that take each policy now (CA-LIMITS fix 3; none = "no persona") - eps.CaPersona, never the templates
    $inPer = Get-EpsCaPolicyPersonaMap -ConnectionString $ConnectionString -Policies @($pol | ForEach-Object { [pscustomobject]@{ id = "$($_.PolicyId)".ToLowerInvariant(); displayName = "$($_.DisplayName)" } })
    $rows = @(foreach ($r in $pol) {
        $rv = if ($r.ReviewJson -and $r.ReviewJson -isnot [DBNull]) { $r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20 } else { @{} }
        $k = "$($r.PolicyId)".ToLowerInvariant(); $a = $adopt[$k]
        [pscustomobject][ordered]@{
            PolicyId = "$($r.PolicyId)"; DisplayName = [string]$r.DisplayName; State = [string]$r.State; ModifiedAtUtc = $r.ModifiedAtUtc; SeenAtUtc = $r.SeenAtUtc
            TemplateId = $rv.templateId; Persona = $(if ($inPer[$k]) { @($inPer[$k]) -join ', ' } else { 'no persona' }); TemplateVersion = $rv.templateVersion; InLibrary = [bool]$rv.inLibrary; NameStage = $rv.nameStage; Stage = $rv.stage; StageNote = $rv.stageNote
            StageMismatch = [bool]$rv.stageMismatch; Matches = $(if ($rv.inLibrary) { [bool]$rv.matches } else { $null }); DiffCount = [int]$rv.diffCount
            BreakGlass = $(if ($null -eq $rv.breakGlass) { 'unknown' } elseif ($rv.breakGlass.exempt) { 'exempt' } elseif ($rv.breakGlass.ok -eq $true -and $rv.breakGlass.unreachable) { 'cannot reach them' } elseif ($rv.breakGlass.ok -eq $true) { 'excluded' } elseif ($rv.breakGlass.ok -eq $false -and $rv.breakGlass.enforced -eq $false) { 'off or report-only' } elseif ($rv.breakGlass.ok -eq $false) { 'MISSING' } else { 'unknown' })
            BreakGlassText = $(if ($rv.breakGlass) { $rv.breakGlass.text }); Hash = $rv.hash
            Adoption = $(if ($a) { [string]$a.Status } else { 'Not adopted' }); AdoptedBy = $(if ($a -and $a.Status -eq 'Adopted') { [string]$a.AdoptedBy }); AdoptedAtUtc = $(if ($a -and $a.Status -eq 'Adopted') { $a.AdoptedAtUtc })
            Findings = (@($open[$k]) | Where-Object { $_ }) -join ', '
            # 2.1.152 PASSKEY-1: a policy from a template the library recommends to retire - the badge, where to move, and why
            Retire = $(if ($ri = Get-EpsCaRetireInfo -TemplateId "$($rv.templateId)") { 'Recommended to retire' } else { '-' }); RetireTo = $(if ($ri) { $ri.to }); RetireMove = $(if ($ri) { $ri.move }); RetireText = $(if ($ri) { $ri.text }); RetirePair = [bool]($ri -and $ri.pair)
        } })
    # BG-FINDING-EXEMPT-1 (B): each finding with the accept that holds for it now (who, until when, why) - none = not accepted
    $findings = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT f.FindingId, f.PolicyId, f.DisplayName, f.Kind, f.Detail, f.Status, f.FirstSeenUtc, f.LastSeenUtc, f.ClearedAtUtc, f.AlertedAtUtc,
       acc.AcceptedBy, acc.AcceptedAtUtc, acc.ExpiresAtUtc AS AcceptedUntilUtc, acc.Reason AS AcceptReason
FROM eps.CaFinding f
OUTER APPLY (SELECT TOP (1) a.AcceptedBy, a.AcceptedAtUtc, a.ExpiresAtUtc, a.Reason FROM eps.CaFindingAccept a JOIN eps.CaPolicy cp ON cp.PolicyId = a.PolicyId
             WHERE $(Get-EpsCaAcceptValidSql -Accept 'a' -Policy 'cp') AND a.PolicyId = f.PolicyId AND a.Kind = f.Kind AND f.Status = 'Open' ORDER BY a.AcceptedAtUtc DESC) acc
WHERE f.Status = 'Open' OR f.ClearedAtUtc >= DATEADD(day, -30, SYSUTCDATETIME()) ORDER BY f.Status DESC, f.LastSeenUtc DESC
"@)
    @{ Rows = $rows; Findings = $findings }
}

function Get-EpsCaPolicyDetail {
    # one policy: its body (with the names), the engine's review (the diff), the adoption record, its findings
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT PolicyId, DisplayName, State, ModifiedAtUtc, SeenAtUtc, BodyJson, ReviewJson FROM eps.CaPolicy WHERE PolicyId = @p')[0]
    if (-not $r) { return $null }
    $names = Get-EpsCaNameMap -ConnectionString $ConnectionString
    $a = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT PolicyId, DisplayName, TemplateId, TemplateVersion, StageAtAdopt, Status, AdoptedBodyHash, AdoptedBy, AdoptedAtUtc, AdoptReason, ReleasedBy, ReleasedAtUtc, ReleaseReason FROM eps.CaAdoption WHERE PolicyId = @p')[0]
    $f = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT TOP 100 FindingId, Kind, Detail, DetailJson, Status, FirstSeenUtc, LastSeenUtc, ClearedAtUtc, AlertedAtUtc FROM eps.CaFinding WHERE PolicyId = @p ORDER BY LastSeenUtc DESC')
    $body = if ($r.BodyJson -and $r.BodyJson -isnot [DBNull]) { $r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 20 }
    $used = @{}
    if ($body) {
        foreach ($path in $script:EpsCaComparePaths.Keys) { $kind = $script:EpsCaComparePaths[$path]; if ($kind -notin 'user', 'group', 'role', 'location') { continue }
            foreach ($v in (Get-EpsCaList $body $path)) { $n = $names["$kind|$("$v".ToLowerInvariant())"]; if ($n) { $used[$v] = $(if ($kind -eq 'user' -and $n.Detail) { $n.Detail } else { $n.Name }) } } }
        foreach ($v in @((Get-EpsCaList $body 'conditions.applications.includeApplications')) + @((Get-EpsCaList $body 'conditions.applications.excludeApplications'))) { $n = $names["application|$("$v".ToLowerInvariant())"]; if ($n) { $used[$v] = $n.Name } }
    }
    # CA-LIFECYCLE: the stage moves made from here (newest first)
    $mv = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT TOP 50 MoveId, DisplayName, FromStage, ToStage, Result, ResultText, RequestedBy, Reason, MovedAtUtc FROM eps.CaStageMove WHERE PolicyId = @p ORDER BY MovedAtUtc DESC')
    # CA-TEMPLATES: a newer version of its template, and the version pair it is part of (as the old or the new one)
    $rvh = if ($r.ReviewJson -and $r.ReviewJson -isnot [DBNull]) { $r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20 } else { @{} }
    $pair = Get-EpsCaVersionPair -ConnectionString $ConnectionString -PolicyId $PolicyId
    @{ Policy = $r; Body = $body; Names = $used; Review = $(if ($r.ReviewJson -and $r.ReviewJson -isnot [DBNull]) { $r.ReviewJson | ConvertFrom-Json -Depth 20 }); Adoption = $a; Findings = $f; Moves = $mv
       Documentation = @(Get-EpsCaDocumentationRows -Rows @($r) -Names $names)[0]
       VersionInfo = (Get-EpsCaVersionInfo -Adoption $a -Review $rvh); Pair = $pair }
}

# ---- adopt / release: a RECORD, applied by the engine from the operator's signed request -----------------------------------
function Save-EpsCaAdoption {
    <#
      Records that the operator adopted ONE policy, as it is (owner 2026-10-30: "adopt them into eps"). The body as the
      engine last read it becomes the drift baseline. -Expected = the review hash the operator saw: a policy that changed
      since (a newer read) is refused - he adopts what he looked at, nothing else. NOTHING in the tenant changes.
      Returns @{ Result = ok | missing | changed | already; Before; After }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [string]$Expected, [Parameter(Mandatory)][string]$Actor, [string]$Reason)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT PolicyId, DisplayName, BodyJson, ReviewJson FROM eps.CaPolicy WHERE PolicyId = @p')[0]
    if (-not $r -or -not $r.BodyJson -or $r.BodyJson -is [DBNull]) { return @{ Result = 'missing' } }
    $body = $r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 20
    $rv = if ($r.ReviewJson -and $r.ReviewJson -isnot [DBNull]) { $r.ReviewJson | ConvertFrom-Json -AsHashtable -Depth 20 } else { @{} }
    $hash = Get-EpsCaBodyHash $body
    if ($Expected -and $Expected -ne $hash) { return @{ Result = 'changed' } }
    $cur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT Status, AdoptedBy, AdoptedAtUtc FROM eps.CaAdoption WHERE PolicyId = @p')[0]
    if ($cur -and $cur.Status -eq 'Adopted') { return @{ Result = 'already'; By = $cur.AdoptedBy } }
    $canon = (ConvertTo-EpsCaCanonical $body) | ConvertTo-Json -Compress -Depth 20
    $after = [ordered]@{ policyId = "$PolicyId"; displayName = [string]$r.DisplayName; templateId = $rv.templateId; templateVersion = $rv.templateVersion; stage = $rv.stage; hash = $hash; status = 'Adopted' }
    $p = @{ p = $PolicyId; n = [string]$r.DisplayName; t = $rv.templateId; tv = $rv.templateVersion; s = $rv.stage; b = $canon; h = $hash; by = $Actor; rs = $Reason } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaAdoption' -Key "$PolicyId" -Action $(if ($cur) { 'Update' } else { 'Create' }) -Before $(if ($cur) { @{ status = [string]$cur.Status } | ConvertTo-Json -Compress }) -After ($after | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
MERGE eps.CaAdoption AS x USING (SELECT @p AS PolicyId) AS s ON x.PolicyId = s.PolicyId
WHEN MATCHED THEN UPDATE SET DisplayName = @n, TemplateId = @t, TemplateVersion = @tv, StageAtAdopt = @s, Status = 'Adopted', AdoptedBodyJson = @b, AdoptedBodyHash = @h, AdoptedBy = @by, AdoptedAtUtc = SYSUTCDATETIME(), AdoptReason = @rs, ReleasedBy = NULL, ReleasedAtUtc = NULL, ReleaseReason = NULL
WHEN NOT MATCHED THEN INSERT (PolicyId, DisplayName, TemplateId, TemplateVersion, StageAtAdopt, Status, AdoptedBodyJson, AdoptedBodyHash, AdoptedBy, AdoptReason) VALUES (@p, @n, @t, @tv, @s, 'Adopted', @b, @h, @by, @rs);
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; Before = $(if ($cur) { @{ status = [string]$cur.Status } }); After = $after }
}

function Save-EpsCaRelease {
    # the operator stops managing an adopted policy in EPS ("leave it"): the record says so, its monitor findings are
    # cleared. NOTHING in the tenant changes. Returns @{ Result = ok | missing; Before }.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [Parameter(Mandatory)][string]$Actor, [string]$Reason)
    $cur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT Status, DisplayName, TemplateId, AdoptedBy FROM eps.CaAdoption WHERE PolicyId = @p')[0]
    if (-not $cur -or $cur.Status -ne 'Adopted') { return @{ Result = 'missing' } }
    $before = [ordered]@{ status = 'Adopted'; displayName = [string]$cur.DisplayName; adoptedBy = [string]$cur.AdoptedBy }
    $p = @{ p = $PolicyId; by = $Actor; rs = $Reason } + (New-EpsJournalParameters -Actor $Actor -Entity 'CaAdoption' -Key "$PolicyId" -Action 'Update' -Before ($before | ConvertTo-Json -Compress) -After (@{ status = 'Released' } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.CaAdoption SET Status = 'Released', ReleasedBy = @by, ReleasedAtUtc = SYSUTCDATETIME(), ReleaseReason = @rs WHERE PolicyId = @p AND Status = 'Adopted';
UPDATE eps.CaFinding SET Status = 'Cleared', ClearedAtUtc = SYSUTCDATETIME() WHERE PolicyId = @p AND Status = 'Open';
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; Before = $before }
}

# ---- the engine: names, the inventory, the monitor (READ ONLY towards the tenant) --------------------------------------------
function Resolve-EpsCaDirectoryNames {
    # every id the policies name -> its name, by GET only, with the rights the engine already has; what it cannot read
    # is said in -Notes and stays an id (never a guess). Returns "kind|id" -> @{ Kind; Name; Detail }.
    # -ReuseSeconds (2.1.138 SWITCH-SPEED-1): the lists that are the same for every policy (the directory roles, the named locations) may be
    # that old - a batch of switches reads them once. Names for people to read only; 0 (every other caller) = read now
    param([object[]]$Policies = @(), [System.Collections.Generic.List[string]]$Notes, [int]$ReuseSeconds = 0)
    $note = { param($m) if ($null -ne $Notes) { $Notes.Add($m) } }
    $same = { param($path, $read)
        if ($null -eq $script:EpsCaSameNames) { $script:EpsCaSameNames = @{} }
        $c = $script:EpsCaSameNames[$path]
        if ($ReuseSeconds -gt 0 -and $c -and ([datetime]::UtcNow - $c.At).TotalSeconds -lt $ReuseSeconds) { return $c.Rows }
        $rows = @(& $read); if ($ReuseSeconds -gt 0) { $script:EpsCaSameNames[$path] = @{ At = [datetime]::UtcNow; Rows = $rows } }; $rows }
    $ids = @{ user = [System.Collections.Generic.HashSet[string]]::new(); group = [System.Collections.Generic.HashSet[string]]::new(); application = [System.Collections.Generic.HashSet[string]]::new(); servicePrincipal = [System.Collections.Generic.HashSet[string]]::new() }
    $add = { param($kind, $vals) foreach ($v in @($vals)) { if ("$v" -match $script:EpsCaGuidRx) { [void]$ids[$kind].Add("$v".ToLowerInvariant()) } } }
    foreach ($p in @($Policies)) {
        & $add 'user' ((Get-EpsCaList $p 'conditions.users.includeUsers') + (Get-EpsCaList $p 'conditions.users.excludeUsers'))
        & $add 'group' ((Get-EpsCaList $p 'conditions.users.includeGroups') + (Get-EpsCaList $p 'conditions.users.excludeGroups'))
        & $add 'application' ((Get-EpsCaList $p 'conditions.applications.includeApplications') + (Get-EpsCaList $p 'conditions.applications.excludeApplications'))
        & $add 'servicePrincipal' ((Get-EpsCaList $p 'conditions.clientApplications.includeServicePrincipals') + (Get-EpsCaList $p 'conditions.clientApplications.excludeServicePrincipals'))
    }
    $names = @{}
    $put = { param($kind, $id, $name, $detail) if ($id) { $names["$kind|$("$id".ToLowerInvariant())"] = @{ Kind = $kind; Name = [string]$name; Detail = $(if ($null -ne $detail -and "$detail" -ne '') { [string]$detail }) } } }
    # chunks of 15 ids (Graph's "in" filter); a List, so one chunk is still ONE item when it is looped over
    $chunks = { param($set) $a = @($set); $l = [System.Collections.Generic.List[object]]::new(); for ($i = 0; $i -lt $a.Count; $i += 15) { $l.Add([string[]]@($a[$i..([Math]::Min($i + 14, $a.Count - 1))])) }; , $l }
    try { foreach ($c in (& $chunks $ids.group)) { foreach ($g in @(Invoke-EpsGraph -Path "groups?`$filter=id in ($((@($c) | ForEach-Object { "'$_'" }) -join ','))&`$select=id,displayName,membershipRule" -All)) { & $put 'group' $g.id $g.displayName $g.membershipRule } } }
    catch { & $note "group names could not be read: $($_.Exception.Message)" }
    try { foreach ($c in (& $chunks $ids.user)) { foreach ($u in @(Invoke-EpsGraph -Path "users?`$filter=id in ($((@($c) | ForEach-Object { "'$_'" }) -join ','))&`$select=id,displayName,userPrincipalName" -All)) { & $put 'user' $u.id $u.displayName $u.userPrincipalName } } }
    catch { & $note "user names could not be read: $($_.Exception.Message)" }
    try { foreach ($r in @(& $same 'roles' { Invoke-EpsGraph -Path 'roleManagement/directory/roleDefinitions?$select=id,displayName,templateId' -All })) { & $put 'role' $r.id $r.displayName $null; if ($r.templateId) { & $put 'role' $r.templateId $r.displayName $null } } }
    catch { & $note "role names could not be read: $($_.Exception.Message)" }
    try { foreach ($l in @(& $same 'locations' { Invoke-EpsGraph -Path 'identity/conditionalAccess/namedLocations' -All })) { & $put 'location' $l.id $l.displayName $(if ($l.'@odata.type') { ($l.'@odata.type' -replace '^#microsoft\.graph\.', '') }) } }
    catch { & $note "named location names could not be read: $($_.Exception.Message)" }
    # application names: Application.Read.All, read only (owner 2026-11-01: "Grant Application.Read.All"). An install that
    # does not have it (yet) is refused: the ids stay, and the documentation says why (the 'note|application' entry)
    try { foreach ($c in (& $chunks $ids.application)) { foreach ($s in @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId in ($((@($c) | ForEach-Object { "'$_'" }) -join ','))&`$select=appId,displayName" -All)) { & $put 'application' $s.appId $s.displayName $null } } }
    catch { & $note "application names could not be read (the engine needs Application.Read.All) - the ids are shown ($($_.Exception.Message))"; & $put 'note' 'application' 'name not readable: the engine needs Application.Read.All' $null }
    try { foreach ($c in (& $chunks $ids.servicePrincipal)) { foreach ($s in @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=id in ($((@($c) | ForEach-Object { "'$_'" }) -join ','))&`$select=id,displayName" -All)) { & $put 'servicePrincipal' $s.id $s.displayName $null } } }
    catch { & $note "service principal names could not be read with the engine's rights - the ids are shown ($($_.Exception.Message))" }
    foreach ($p in @($Policies)) { $as = Get-EpsCaV $p 'grantControls.authenticationStrength'; if ($as -and (Get-EpsCaV $as 'id')) { & $put 'authStrength' (Get-EpsCaV $as 'id') (Get-EpsCaV $as 'displayName') $null } }
    $names
}

function Get-EpsCaStoredContext {
    # the SQL part of the context (the web app's stage plan reads it too): the group-targeting method, the target groups
    # (the v1 import), the break-glass accounts as stored (their id when known), the authentication strength and named
    # location names. Returns @{ Method; TargetGroups; AuthStrength; NamedLocation; Accounts (Upn; Method; Id) }.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $set = { param($n) "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default '')".Trim() }
    # 2.1.146 (DESIGN §15.2b): the root new policies get, whether a person chose the names, and the new group names (Get-EpsCaNewContext)
    $nr = Get-EpsNameRoot -ConnectionString $ConnectionString
    $nd = try { Get-EpsCaNewGroupDir -ConnectionString $ConnectionString } catch { $null }
    $script:EpsCaNewPilotDir = if ($nr.Chosen) { $nd } else { $null }; $script:EpsCaNewPilotRoot = $nr.Root   # Get-EpsCaBreakGlassPilotIds
    # the groups under an earlier root that are in the tenant (Select-EpsCaContext) - read only when there is an earlier root
    $have = $null
    if ($nr.Chosen -and @($script:EpsCaNameRoots | Where-Object { $_ -ine $nr.Root }).Count) {
        $have = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DisplayName AS GroupName FROM eps.TgtGroupSnap WHERE PackageId = N'CA' UNION SELECT Name FROM eps.ManagedGroup WHERE Found = 1")) { if ("$($r.GroupName)") { [void]$have.Add("$($r.GroupName)") } } } catch { $have = $null }
    }
    $tg = @{}
    # 2.1.133 (review A LOW): v1's OLD sample config names two roles Users_Non_Managed_*; they are the library's Users_NonManaged_*
    # (ConvertTo-EpsTargetGroupRole) - an old-name row fills its slot only when no row of the new name does (the new name wins)
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DisplayName, VariableName, Assignment FROM eps.TargetGroup') | Sort-Object { -[int](Test-EpsTargetGroupOldRole ([string]$_.VariableName)) }) {
        $role = ConvertTo-EpsTargetGroupRole ([string]$r.VariableName); $slot = $(if ($r.Assignment -eq 'Dynamic') { 'Dynamic' } else { 'Assigned' })
        if (-not $tg[$role]) { $tg[$role] = @{ Dynamic = $null; Assigned = $null } }
        $tg[$role][$slot] = [string]$r.DisplayName
    }
    $acc = @(foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserPrincipalName, AuthenticationMethod, ObjectId FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory = 'Entra'")) {
        @{ Upn = ([string]$a.UserPrincipalName).ToLowerInvariant(); Method = $(if ($a.AuthenticationMethod -is [DBNull]) { '' } else { [string]$a.AuthenticationMethod }); Id = $(if ($a.ObjectId -and $a.ObjectId -isnot [DBNull]) { "$($a.ObjectId)" }) } })
    # 2.1.135 D9 (DESIGN §15.2): the ONE group setting (CA.GroupType) and the definition directory the templates name groups through
    # (EPS-GroupManage.ps1; without it - a caller that does not load it - the v1 names as before)
    $gt = if (Get-Command ConvertTo-EpsGroupType -ErrorAction SilentlyContinue) { ConvertTo-EpsGroupType (& $set 'CA.GroupType') } else { '' }
    $method = if (Get-Command Get-EpsGroupMethodFor -ErrorAction SilentlyContinue) { Get-EpsGroupMethodFor -Method (& $set 'CA.GroupTargetingMethod') -GroupType $gt } else { ConvertTo-EpsCaTargetingMethod (& $set 'CA.GroupTargetingMethod') }
    $dir = if ($method -eq 'Dynamic_Using_Tags' -and (Get-Command Get-EpsCaGroupDir -ErrorAction SilentlyContinue)) { try { Get-EpsCaGroupDir -ConnectionString $ConnectionString -GroupType $gt -TargetGroups $tg } catch { $null } } else { $null }
    @{ Method = $method; GroupType = $gt; Dir = $dir; NewDir = $nd; HaveNames = $have; NameRoot = $nr.Root; NamesChosen = $nr.Chosen; TargetGroups = $tg; Accounts = $acc
       AuthStrength = @{ FIDO = (& $set 'CA.AuthStrengthFidoName'); WHfB = (& $set 'CA.AuthStrengthWhfbName') }; NamedLocation = @{ DeniedCountries = (& $set 'CA.DeniedCountriesLocationName') } }
}

# 2.1.128 BG-ID-STORE-1 (owner hit it live 2026-12-13: "Use EPS groups" stopped on "the break-glass account(s) ... could not be
# resolved to an id"): nothing stored eps.BreakGlassAccount.ObjectId, and the web app's plan (Get-EpsCaContext -NoGraph) reads only
# the stored id. The stored id serves ONLY that plan (the web role has no Graph).
# BG-ID-STORE-1 v2 (2.1.128 build (1) review A BLOCKER - a stored id must never win over the tenant): EVERY engine path reads the id
# LIVE from Graph (Resolve-EpsBreakGlassAccountLive): an empty stored id is filled; a DIFFERENT live id (2.1.131 BG-REUSE-1) means the
# sign-in name now belongs to another user - the stored id stays the break-glass account and a High finding is raised, until a person
# answers it (keep, or a SuperAdmin uses the new account); a
# 404 = no id (fail closed) and the stored id cleared; any other error = no id (fail closed), the stored id left as it is. The
# targeting read job (TargetingSync, schedule 'every 1h', finish-based - Get-EpsDefaultJobSchedule) checks every enabled Entra
# account each run (Update-EpsBreakGlassAccountIds) and records the last result per account (eps.UplinkState 'breakglass.idfill',
# keyed by a hash of the user principal name - never the name), which the plan's text reads. The "within N minutes" names that
# job's interval: keep the two in step (Test-EpsCaManage checks it).
$script:EpsBreakGlassIdFillMinutes = 60
$script:EpsBreakGlassFillStateName = 'breakglass.idfill'
function Save-EpsBreakGlassAccountId {
    # ENGINE only (its identity has UPDATE on eps.BreakGlassAccount). Stores the Entra object id Graph returned for ONE break-glass
    # account; a row that already holds that id is not written again. Returns $true when a row changed. Not a guid = nothing written.
    # 2.1.131 build (2) review A LOW: -OnlyIfEmpty (the live read's fill path, no stored id) writes ONLY into an empty id (WHERE ObjectId
    # IS NULL) - an id stored meanwhile by someone else is never overwritten; other callers keep the old condition
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$UserPrincipalName, [AllowEmptyString()][string]$ObjectId, [switch]$OnlyIfEmpty)
    $g = [guid]::Empty
    if (-not "$UserPrincipalName".Trim() -or -not [guid]::TryParse("$ObjectId".Trim(), [ref]$g) -or $g -eq [guid]::Empty) { return $false }
    $cond = if ($OnlyIfEmpty) { 'ObjectId IS NULL' } else { '(ObjectId IS NULL OR ObjectId <> TRY_CONVERT(UNIQUEIDENTIFIER, @id))' }
    $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $g.ToString(); u = "$UserPrincipalName".Trim() } -Query @"
UPDATE eps.BreakGlassAccount SET ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @id)
WHERE UserPrincipalName = @u AND Directory = 'Entra' AND $cond;
"@
    [int]$n -gt 0
}

function Clear-EpsBreakGlassAccountId {
    # ENGINE only. Graph answered 404 for the account: its stored id is cleared (a dead id is worse than none). Returns $true when a row changed.
    # 2.1.131 build (3) review A LOW: only the id the caller read (-StoredId) is cleared - an id stored meanwhile is left; no id passed = nothing
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$UserPrincipalName, [AllowEmptyString()][string]$StoredId = '')
    $sg = [guid]::Empty
    if (-not "$UserPrincipalName".Trim() -or -not [guid]::TryParse("$StoredId".Trim(), [ref]$sg) -or $sg -eq [guid]::Empty) { return $false }
    $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ u = "$UserPrincipalName".Trim(); s = $sg.ToString() } -Query @"
UPDATE eps.BreakGlassAccount SET ObjectId = NULL
WHERE UserPrincipalName = @u AND Directory = 'Entra' AND ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @s);
"@
    [int]$n -gt 0
}

function Resolve-EpsBreakGlassAccountLive {
    <# ENGINE only (BG-ID-STORE-1 v2). ONE break-glass account's id read LIVE (GET users/<upn>?$select=id), compared with -StoredId:
         ok       - the live id is used; when none is stored it is stored (Save-EpsBreakGlassAccountId)
         reused   - 2.1.131 BG-REUSE-1: a stored id and a DIFFERENT live id - the stored id is used (Id) and kept, the live one is
                    returned as NewId only; nothing is written. kept = the same, already answered with "Keep the stored account"
         notfound - Graph answered 404 (Request_ResourceNotFound): NO id (fail closed), the stored id cleared (Clear-EpsBreakGlassAccountId)
                    after it is kept as the account's last known id - a later DIFFERENT id is then 'reused', the same id 'ok'
         error    - any other failure: NO id (fail closed), the stored id left as it is
       A failed store / clear never changes the answer. Returns @{ Id; State; Changed; Message } (reused / kept: also NewId). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$UserPrincipalName, [AllowEmptyString()][string]$StoredId = '')
    $upn = "$UserPrincipalName".Trim()
    # (the message never carries the account's name - Graph's error names the URL it called)
    $first = { param($e) ((("$($e.Exception.Message)") -split "`n")[0]).Replace([uri]::EscapeDataString($upn), '<account>').Replace($upn, '<account>') }
    $x = $null
    try { $x = Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($upn))?`$select=id" }
    catch {
        $m = & $first $_
        # 2.1.131 (2.1.130 review low): Graph's error code field first (Test-EpsGraphNotFound), the message text only as the fallback
        $nf = if (Get-Command Test-EpsGraphNotFound -ErrorAction SilentlyContinue) { Test-EpsGraphNotFound -ErrorRecord $_ } else { $m -match '-> 404\b' -or $m -match 'Request_ResourceNotFound' }
        if ($nf) {
            # 2.1.131 build (1) review A HIGH: the id cleared on a 404 is kept as the account's LAST KNOWN id ('breakglass.reuse' <upn-key>.last)
            # BEFORE it is cleared - a later fill with a DIFFERENT id is then 'reused' (the finding), never a silent new break-glass account.
            # Not recorded = not cleared (the id is never lost)
            $ch = $false; $sg0 = [guid]::Empty
            $keepOk = $true
            if ("$StoredId".Trim() -and [guid]::TryParse("$StoredId".Trim(), [ref]$sg0) -and $sg0 -ne [guid]::Empty) {
                try { Set-EpsBreakGlassReuseEntry -ConnectionString $ConnectionString -Key (Get-EpsBreakGlassUpnKey $upn) -Set @{ last = $sg0.ToString(); at = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') } }
                catch { $keepOk = $false; $m = "$m; the last known id could not be recorded, so the stored id is kept ($(& $first $_))" }
            }
            if ($keepOk) { try { $ch = Clear-EpsBreakGlassAccountId -ConnectionString $ConnectionString -UserPrincipalName $upn -StoredId "$StoredId".Trim() } catch { $m = "$m; the stored id could not be cleared ($(& $first $_))" } }
            return @{ Id = $null; State = 'notfound'; Changed = [bool]$ch; Message = $m }
        }
        return @{ Id = $null; State = 'error'; Changed = $false; Message = $m }
    }
    $g = [guid]::Empty
    if (-not [guid]::TryParse("$($x.id)", [ref]$g) -or $g -eq [guid]::Empty) { return @{ Id = $null; State = 'error'; Changed = $false; Message = 'Graph answered without an id' } }
    $id = $g.ToString(); $ch = $false; $msg = $null
    # 2.1.131 BG-REUSE-1 (design agreed with Invardia): the STORED id is the break-glass account. A sign-in name that now answers with
    # ANOTHER id was reused (or the account deleted and made again): the stored id stays the break-glass account ('reused' - it is
    # never overwritten here), the new user gets nothing, and the tamper monitor raises a High finding (Invoke-EpsBreakGlassReuseCheck).
    # 'kept' = the same mismatch a person already answered with "Keep the stored account" (eps.UplinkState 'breakglass.reuse').
    # Only "Use the new account instead" (a SuperAdmin, Save-EpsBreakGlassReuseDecision) replaces the stored id.
    # 2.1.131 build (1) review A HIGH: no stored id (cleared on a 404) = the account's LAST KNOWN id stands in for it; a state that
    # cannot be read while nothing is stored = no id (fail closed: 'error'), never a silent fill
    $key = Get-EpsBreakGlassUpnKey $upn
    $st0 = "$StoredId".Trim(); $fromLast = $false; $ent = $null
    # build (2) review A LOW: the state is needed unless the stored id IS the live one - when it is needed and cannot be read the answer
    # is 'error' (no id used, held; never 'reused' and never a second finding)
    $sgx = [guid]::Empty; $same = $st0 -and [guid]::TryParse($st0, [ref]$sgx) -and $sgx.ToString() -eq $id
    if (-not $same) {
        try { $ent = (Get-EpsBreakGlassReuseState -ConnectionString $ConnectionString)[$key] } catch { return @{ Id = $null; State = 'error'; Changed = $false; Message = "the break-glass answers could not be read ($(& $first $_))" } }
    }
    if (-not $st0 -and $ent -and "$($ent.last)") { $st0 = "$($ent.last)"; $fromLast = $true }
    $sg = [guid]::Empty
    if ($st0 -and [guid]::TryParse($st0, [ref]$sg) -and $sg -ne [guid]::Empty -and $sg.ToString() -ne $id) {
        $sid = $sg.ToString()
        $ack = [bool]($ent -and "$($ent.stored)" -eq $sid -and "$($ent.live)" -eq $id -and $ent.ack)
        return @{ Id = $sid; NewId = $id; State = $(if ($ack) { 'kept' } else { 'reused' }); Changed = $false; FromLast = $fromLast; Message = $(if ($ack) { $null } else { 'its sign-in name now belongs to another user - the stored account stays the break-glass account' }) }
    }
    if ("$StoredId".Trim() -ine $id) { try { $ch = Save-EpsBreakGlassAccountId -ConnectionString $ConnectionString -UserPrincipalName $upn -ObjectId $id -OnlyIfEmpty } catch { $msg = "the id could not be stored ($(& $first $_))" } }
    # the same id came back after a 404: stored again, the last known id is no longer needed
    if ($fromLast -and $ch) { try { Set-EpsBreakGlassReuseEntry -ConnectionString $ConnectionString -Key $key -Clear 'last' } catch { } }
    @{ Id = $id; State = 'ok'; Changed = [bool]$ch; Message = $msg }
}

# ---- 2.1.131 BG-REUSE-1: a break-glass account's sign-in name that now belongs to another user ----------------------------------
# The answers people gave are kept in eps.UplinkState 'breakglass.reuse' (JSON: upn-key -> { stored; live; ack; at; last } - the key is
# Get-EpsBreakGlassUpnKey, never the name; who answered is in the audit trail). No new table or column. "Keep the stored account" writes ack = true for exactly that
# stored id AND that new id: a THIRD id later raises the finding again.
$script:EpsBreakGlassReuseStateName = 'breakglass.reuse'
function Get-EpsBreakGlassReuseState {
    # SQL READ (engine and web). -> @{ <upn-key> = @{ stored; live; ack; at; last } } (last = the id cleared on a 404, review A HIGH). A read that fails THROWS (the caller decides).
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsBreakGlassReuseStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
    if ($v -and $v -isnot [DBNull]) { $o = "$v" | ConvertFrom-Json -AsHashtable; foreach ($k in @($o.Keys)) { $out[$k] = $o[$k] } }
    $out
}

function Set-EpsBreakGlassReuseEntry {
    <# ENGINE only. Changes ONE account's entry in 'breakglass.reuse' (upn-key -> { stored; live; ack; at; last }): -Set the fields
       given (only those five names), -Clear fields, -Remove the whole entry. 2.1.131 build (1) review A LOW: the read and the write are
       ONE transaction (the row read WITH (UPDLOCK, HOLDLOCK), changed with JSON_MODIFY, written by the MERGE) - two engine jobs never
       lose each other's change. The key must be an upn-key (16 hex). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Key, [hashtable]$Set = @{}, [string[]]$Clear = @(), [switch]$Remove)
    if ($Key -cnotmatch '^[0-9a-f]{16}$') { throw 'not an account key' }
    $p = @{ n = $script:EpsBreakGlassReuseStateName; pk = ('$."' + $Key + '"') }
    $sb = [Text.StringBuilder]::new()
    foreach ($f in 'stored', 'live', 'at', 'last') { if ($Set.ContainsKey($f)) { $p["v_$f"] = "$($Set[$f])"; [void]$sb.AppendLine("SET @ent = JSON_MODIFY(@ent, '$.$f', @v_$f);") } }
    if ($Set.ContainsKey('ack')) { $p.v_ack = [bool]$Set.ack; [void]$sb.AppendLine("SET @ent = JSON_MODIFY(@ent, '$.ack', CAST(@v_ack AS BIT));") }
    foreach ($f in @($Clear)) { if ($f -cin 'stored', 'live', 'ack', 'at', 'last') { [void]$sb.AppendLine("SET @ent = JSON_MODIFY(@ent, '$.$f', NULL);") } }
    $put = if ($Remove) { 'SET @cur = JSON_MODIFY(@cur, @pk, NULL);' } else { "$($sb.ToString())SET @cur = JSON_MODIFY(@cur, @pk, JSON_QUERY(@ent));" }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @cur NVARCHAR(MAX) = (SELECT Value FROM eps.UplinkState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n);
IF @cur IS NULL OR ISJSON(@cur) = 0 SET @cur = N'{}';
DECLARE @ent NVARCHAR(MAX) = ISNULL(JSON_QUERY(@cur, @pk), N'{}');
$put
MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @cur, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @cur);
COMMIT;
"@)
}

function Set-EpsBreakGlassCreatedId {
    <# ENGINE only. 2.1.131 build (1) review A HIGH: the Get Started create flow (EPS-OnboardWrite) stores the id of the break-glass account
       it has just CREATED and read back, at once - and drops the account's last known id and any answer, so a legitimate creation is
       never a "reused sign-in name". Returns $true when the stored id changed.
       build (3) review A LOW: when it REPLACES a different stored or last known id, the alert recipients get the same mail as "Use the new
       account instead" (Send-EpsBreakGlassReuseMail; -By = who asked for the create). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$UserPrincipalName, [Parameter(Mandatory)][string]$ObjectId, [string]$By = '')
    $g = [guid]::Empty
    if (-not [guid]::TryParse("$ObjectId".Trim(), [ref]$g) -or $g -eq [guid]::Empty) { return $false }
    $key = Get-EpsBreakGlassUpnKey $UserPrincipalName
    $prev = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ u = "$UserPrincipalName".Trim() } -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) FROM eps.BreakGlassAccount WHERE UserPrincipalName = @u AND Directory = 'Entra'")".Trim().ToLowerInvariant()
    if (-not $prev) { try { $e0 = (Get-EpsBreakGlassReuseState -ConnectionString $ConnectionString)[$key]; if ($e0 -and "$($e0.last)") { $prev = "$($e0.last)".ToLowerInvariant() } } catch { } }
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $g.ToString(); u = "$UserPrincipalName".Trim() } -Query "UPDATE eps.BreakGlassAccount SET ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @id) WHERE UserPrincipalName = @u AND Directory = 'Entra' AND (ObjectId IS NULL OR ObjectId <> TRY_CONVERT(UNIQUEIDENTIFIER, @id))")
    Set-EpsBreakGlassReuseEntry -ConnectionString $ConnectionString -Key $key -Remove
    if ($prev -and $prev -ne $g.ToString() -and (Get-Command Send-EpsBreakGlassReuseMail -ErrorAction SilentlyContinue)) { [void](Send-EpsBreakGlassReuseMail -ConnectionString $ConnectionString -Upn "$UserPrincipalName".Trim() -OldId $prev -NewId $g.ToString() -By $(if ("$By".Trim()) { "$By".Trim() } else { 'Get Started (create)' }) -Reason '') }
    $n -gt 0
}

function Get-EpsBreakGlassUpnKey {
    # PURE. The key of an account in the 'breakglass.idfill' state: the first 16 hex of SHA-256 over the lower-case user principal name
    param([string]$UserPrincipalName)
    $b = [Text.Encoding]::UTF8.GetBytes("$UserPrincipalName".Trim().ToLowerInvariant())
    (-join ([Security.Cryptography.SHA256]::HashData($b) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16)
}

function Set-EpsBreakGlassFillState {
    # ENGINE only. Records the last lookup result per account (-Results: upn-key -> ok | notfound | error) in eps.UplinkState
    # 'breakglass.idfill' (JSON, merged with what is there; -Replace = this run's list only). At most 60 accounts kept.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][hashtable]$Results, [switch]$Replace)
    $cur = @{}
    if (-not $Replace) {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsBreakGlassFillStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
        if ($v -and $v -isnot [DBNull]) { try { $o = "$v" | ConvertFrom-Json -AsHashtable; foreach ($k in $o.Keys) { $cur[$k] = $o[$k] } } catch { $cur = @{} } }
    }
    $at = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    foreach ($k in $Results.Keys) { $cur[$k] = @{ s = "$($Results[$k])"; at = $at } }
    $keep = [ordered]@{}; foreach ($k in @($cur.Keys | Sort-Object { $w = $cur[$_].at; if ($w -is [datetime]) { $w.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { "$w" } } -Descending | Select-Object -First 60)) { $keep[$k] = $cur[$k] }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsBreakGlassFillStateName; v = (ConvertTo-Json -InputObject $keep -Compress -Depth 3) } -Query @"
MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);
"@)
}

function Get-EpsBreakGlassFillView {
    <# SQL READ (the web app's plan): what the plan says about an account with no stored id - the last lookup result per account
       ('breakglass.idfill': upn-key -> @{ s; at }) and whether the targeting read job that fills them is switched off (the master
       switch Platform.JobsEnabled, the job's own TargetingSync.Enabled - on by default - or its schedule row). A read that fails = nothing
       known (the plan stays closed either way). Returns @{ States = @{ key = state }; JobOff; JobOffWhere = master | setting | schedule | '';
       SettingLabel; SettingGroup } - build (3) review B: each cause its own way out (the setting's label and group from the catalog). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $st = @{}; $off = $false; $where = ''
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsBreakGlassFillStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
        if ($v -and $v -isnot [DBNull]) { $o = "$v" | ConvertFrom-Json -AsHashtable; foreach ($k in $o.Keys) { $st[$k] = "$($o[$k].s)" } }
    } catch { $st = @{} }
    try {
        $master = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.JobsEnabled' -Default 'true')".Trim() -ne 'true'
        $own = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'TargetingSync.Enabled' -Default 'true')".Trim() -ne 'true'
        $row = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CAST(Enabled AS INT) FROM eps.JobSchedule WHERE Job = N'TargetingSync'"
        $where = if ($master) { 'master' } elseif ($own) { 'setting' } elseif ($null -ne $row -and $row -isnot [DBNull] -and [int]$row -eq 0) { 'schedule' } else { '' }
        $off = [bool]$where
    } catch { $off = $false; $where = '' }
    $label = 'Read the targeting groups, Conditional Access and Intune assignments'; $group = 'EPS-assigned groups: read'; $master = 'Jobs run (master switch)'
    try { $cat = Get-EpsSettingsCatalog; $e = $cat.ByKey['TargetingSync.Enabled']; if ($e -and "$($e.label)") { $label = "$($e.label)" }; $g = @($cat.Catalog.groups | Where-Object { "$($_.id)" -eq "$($e.group)" })[0]; if ($g -and "$($g.label)") { $group = "$($g.label)" }; $me = $cat.ByKey['Platform.JobsEnabled']; if ($me -and "$($me.label)") { $master = "$($me.label)" } } catch { }
    @{ States = $st; JobOff = $off; JobOffWhere = $where; SettingLabel = $label; SettingGroup = $group; MasterLabel = $master }
}

# ---- 2.1.147 BG-GONE-1: does each account on the break-glass list still work in Entra? The engine checks and stores the answer
# (Invoke-EpsBreakGlassAliveCheck, EPS-TamperMonitor.ps1); the break-glass list reads it here
$script:EpsBreakGlassGoneAttribute = 'breakGlassGone'
$script:EpsBreakGlassAliveStateName = 'breakglass.alive'
function Get-EpsBreakGlassAliveState {
    # SQL READ (engine and web). -> @{ <upn-key> = @{ s; at; since } }. A read that fails = nothing known
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    try {
        $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsBreakGlassAliveStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
        if ($v -and $v -isnot [DBNull]) { $o = ConvertFrom-Json -InputObject "$v" -AsHashtable; foreach ($k in @($o.Keys)) { $out[$k] = $o[$k] } }
    } catch { $out = @{} }
    $out
}
function ConvertTo-EpsBreakGlassAliveView {
    # PURE. One stored answer -> @{ Level = good | bad | unknown; Text; AtUtc; SinceUtc } for the list. Older than 2.5 hours = not known any
    # more (no check runs; with the two 15-minute jobs off it rides on the hourly ones). The times are fields (BRAND-2.10: the page shows them in the person's own time), never in the text
    param($Entry, [datetime]$NowUtc = [datetime]::UtcNow)
    $iso = { param($d) if ($d -is [datetime]) { $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } }
    $v = { param($l, $x, $s = $null) @{ Level = $l; Text = $x; AtUtc = (& $iso $at); SinceUtc = (& $iso $s) } }
    $ci = [Globalization.CultureInfo]::InvariantCulture
    $t = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime() } else { $d = [datetime]::MinValue; if ("$v" -and [datetime]::TryParse("$v", $ci, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $d } } }
    $at = if ($Entry) { & $t $Entry.at }
    if (-not $at) { return (& $v 'unknown' 'Waiting for the first check') }
    if (($NowUtc - $at).TotalMinutes -gt 150) { return (& $v 'unknown' 'Not known') }
    switch ("$($Entry.s)") {
        'ok'       { return (& $v 'good' 'Works') }
        'deleted'  { return (& $v 'bad' 'Deleted in Entra' (& $t $Entry.since)) }
        'disabled' { return (& $v 'bad' 'Disabled in Entra') }
        'missing'  { return (& $v 'bad' 'Not in Entra') }
        'replaced' { return (& $v 'bad' 'Its sign-in name belongs to another account') }
        'suspect'  { return (& $v 'unknown' 'Not known - Entra did not find it; the next check decides') }
    }
    & $v 'unknown' 'Not known - it could not be read'
}
function Get-EpsBreakGlassGone {
    # SQL READ (engine and web): the accounts in use on the list with an open finding -> @{ <upn, lower case> = deleted | disabled | missing | replaced (BG-REUSE-1, not answered yet) }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = $script:EpsBreakGlassGoneAttribute } -Query "SELECT b.UserPrincipalName AS GoneUpn, CASE WHEN e.Attribute = @a THEN e.NewValue ELSE N'replaced' END AS GoneState FROM eps.TamperEvent e JOIN eps.BreakGlassAccount b ON b.UserPrincipalName = e.ObjectName WHERE e.Attribute IN (@a, N'breakGlassAccount') AND e.Status = N'Open' AND b.Enabled = 1 AND b.Directory = N'Entra'")) { if ($r -and "$($r.GoneUpn)") { $out["$($r.GoneUpn)".Trim().ToLowerInvariant()] = "$($r.GoneState)" } }
    $out
}

function Update-EpsBreakGlassAccountIds {
    <# ENGINE (the targeting read job, every run - BG-ID-STORE-1 v2, review A HIGH): EVERY enabled Entra break-glass account is read
       live (Resolve-EpsBreakGlassAccountLive, one GET each): an empty id is set, a 404 clears it, a transient error leaves it; a
       DIFFERENT live id is NOT stored (2.1.131 BG-REUSE-1: the sign-in name now belongs to another user - the stored id stays the
       break-glass account; the tamper monitor raises the finding). The result per account is recorded for the plan's text (Set-EpsBreakGlassFillState -Replace).
       Returns @{ Filled (set); Cleared; Failed (UPNs not found); Errors (UPNs with a transient error); Reused (UPNs whose name now answers with another user) }. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $filled = 0; $cleared = 0; $failed = [System.Collections.Generic.List[string]]::new(); $errs = [System.Collections.Generic.List[string]]::new(); $reused = [System.Collections.Generic.List[string]]::new(); $res = @{}
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserPrincipalName, CONVERT(NVARCHAR(40), ObjectId) AS ObjectId FROM eps.BreakGlassAccount WHERE Enabled = 1 AND Directory = 'Entra'")) {
        $upn = "$($r.UserPrincipalName)".Trim()
        if (-not $upn) { continue }
        $x = Resolve-EpsBreakGlassAccountLive -ConnectionString $ConnectionString -UserPrincipalName $upn -StoredId $(if ($r.ObjectId -is [string]) { "$($r.ObjectId)" } else { '' })
        $res[(Get-EpsBreakGlassUpnKey $upn)] = $x.State
        if ($x.State -eq 'ok') { if ($x.Changed) { $filled++ } }
        elseif ($x.State -eq 'kept') { }   # 2.1.131 BG-REUSE-1: answered with "Keep the stored account" - the stored id is used
        elseif ($x.State -eq 'reused') { $reused.Add($upn); & $Log 'Warning' "break-glass account (key $(Get-EpsBreakGlassUpnKey $upn)): its sign-in name now belongs to another user - the stored account stays the break-glass account, the new user gets nothing; answer it on Tamper Detection" }
        elseif ($x.State -eq 'notfound') { $failed.Add($upn); if ($x.Changed) { $cleared++ }; & $Log 'Warning' 'a break-glass account was not found in Entra (deleted, or renamed) - its stored id is cleared; the plans that check break-glass stay stopped until it is fixed in Get Started > Break-glass accounts' }
        else { $errs.Add($upn); & $Log 'Warning' "a break-glass account could not be read ($($x.Message)) - its stored id is left as it is; tried again next run" }
    }
    try { Set-EpsBreakGlassFillState -ConnectionString $ConnectionString -Results $res -Replace } catch { & $Log 'Warning' "the break-glass lookup results could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    # 2.1.131 build (3) review B BLOCKER (GUI rule 4): the reused-name finding is raised here too (hourly, the targeting read job) - also
    # when the tamper monitor is switched off, so the hold always points to a finding that exists. The tamper run raises it as well; an
    # open finding for the same new user is never raised twice (Invoke-EpsBreakGlassReuseCheck's own check)
    $found = @()
    if (Get-Command Invoke-EpsBreakGlassReuseCheck -ErrorAction SilentlyContinue) {
        try { $rc = Invoke-EpsBreakGlassReuseCheck -ConnectionString $ConnectionString -RunId $null -FoundBy 'targetingRead'; $found = @($rc.Events); foreach ($n0 in @($rc.Notes)) { & $Log 'Info' $n0 } }
        catch { & $Log 'Warning' "the break-glass sign-in names could not be checked for a finding ($((("$($_.Exception.Message)") -split "`n")[0])) - checked again next run" }
    }
    @{ Filled = $filled; Cleared = $cleared; Failed = @($failed); Errors = @($errs); Reused = @($reused); Findings = @($found) }
}

function Get-EpsCaContext {
    # the inputs the templates name, as the customer set them (Get-EpsCaStoredContext), with the break-glass group(s) and
    # accounts resolved to ids by GET. -Names gets the break-glass group(s) too. Returns @{ Method; TargetGroups; BreakGlass; AuthStrength; NamedLocation }.
    # -NoGraph (the web app's plan ONLY - the web role has no Graph): no lookup - the accounts' stored ids only, no break-glass group id.
    # Every engine path calls it WITHOUT -NoGraph: the accounts' ids are read live (BG-ID-STORE-1 v2).
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Names = @{}, [System.Collections.Generic.List[string]]$Notes, $Catalog = (Get-EpsCaTemplateCatalog), [switch]$NoGraph)
    $note = { param($m) if ($null -ne $Notes) { $Notes.Add($m) } }
    $s = Get-EpsCaStoredContext -ConnectionString $ConnectionString
    $tg = $s.TargetGroups
    $ctx = @{ Method = $s.Method; GroupType = $s.GroupType; Dir = $s.Dir; NewDir = $s.NewDir; HaveNames = $s.HaveNames; NameRoot = $s.NameRoot; TargetGroups = $tg; AuthStrength = $s.AuthStrength; NamedLocation = $s.NamedLocation }   # 2.1.135 D9: GroupType, Dir
    $rs0 = Get-EpsCaRegState -ConnectionString $ConnectionString   # 2.1.153 AUTHREG-WAVES-1: {registeredGroup:...} / the passkey guard
    $ctx.RegGroups = $rs0.Made; $ctx.RegExcludedBy = $rs0.ExcludedBy; $ctx.RegError = $rs0.Error
    if ($rs0.Error) { & $note $rs0.Error }
    # the break-glass group(s): the target group the templates exclude, both its Dynamic and its Assigned name
    $bgNames = @{}; $relNames = @{}; $mfaNames = @{}; $fidoNames = @{}
    # 2.1.146 (SAFETY): also under every other name a break-glass group has in the last targeting read (found by its definition: another
    # prefix, chosen now or before) - each read by its name below like the known ones
    $snapBg = @{}
    try { foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DefinitionId, DisplayName FROM eps.TgtGroupSnap WHERE DefinitionId LIKE N'BreakGlassAccounts%'")) { if ("$($r.DefinitionId)") { $snapBg["$($r.DefinitionId)"] = @(@($snapBg["$($r.DefinitionId)"]) + "$($r.DisplayName)" | Where-Object { $_ }) } } } catch { }
    foreach ($role in @($Catalog.groupRoles.Keys) + @($tg.Keys) | Select-Object -Unique) {
        if ($role -notlike 'BreakGlassAccounts*') { continue }
        $g = if ($tg[$role]) { $tg[$role] } else { $Catalog.groupRoles[$role] }
        # 2.1.150 BG-LIST-FILL-1: the list-filled Assigned group (the directory's and the new names') is a break-glass group too
        foreach ($n in @(@($g.Dynamic, $g.Assigned, $(if ($s.NamesChosen -and $s.NewDir) { $s.NewDir[$role].Dynamic; if ($s.GroupType -eq 'EpsAssigned') { $s.NewDir[$role].Eps } }), $(if ($s.GroupType -eq 'EpsAssigned' -and $s.Dir -and $s.Dir[$role]) { $s.Dir[$role].Eps })) + @($snapBg[$role]) | Where-Object { $_ } | Select-Object -Unique)) { $relNames[$n] = 1; if ($role -eq $Catalog.breakGlassGroupRole) { $bgNames[$n] = 1 }; if ($role -like '*_MFA_*') { $mfaNames[$n] = 1 }; if ($role -like '*_FIDO_*' -or $role -like '*_SecurityKey_*') { $fidoNames[$n] = 1 }; if ($role -like '*_Mobile_*') { $mfaNames[$n] = 1 } }
    }
    # 2.1.110 gate round 4 (reviewer A, LOW 3): a configured break-glass group whose read FAILED is named here - BG-FINDING-EXEMPT-1 case (i) then gives no relief
    $unreadBg = [System.Collections.Generic.List[string]]::new()
    $gids = [System.Collections.Generic.List[string]]::new(); $rel = [System.Collections.Generic.List[string]]::new(); $mfa = [System.Collections.Generic.List[string]]::new(); $fido = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @($relNames.Keys)) {
        if ($NoGraph) {
            # CA-EDIT: the preview knows the break-glass group(s) by the names the engine stored (no Graph)
            foreach ($k in @($Names.Keys)) { $x = $Names[$k]; if ($x.Kind -eq 'group' -and "$($x.Name)" -ieq $n) { $gid = ($k -split '\|', 2)[1]; $rel.Add($gid); if ($bgNames.ContainsKey($n)) { $gids.Add($gid) }; if ($mfaNames.ContainsKey($n)) { $mfa.Add($gid) }; if ($fidoNames.ContainsKey($n)) { $fido.Add($gid) } } }
            continue
        }
        try {
            foreach ($g in @(Get-EpsGroupsNamed -Name $n -Select 'id,displayName,membershipRule')) {
                $Names["group|$("$($g.id)".ToLowerInvariant())"] = @{ Kind = 'group'; Name = [string]$g.displayName; Detail = $(if ($g.membershipRule) { [string]$g.membershipRule }) }
                $rel.Add([string]$g.id); if ($bgNames.ContainsKey($n)) { $gids.Add([string]$g.id) }; if ($mfaNames.ContainsKey($n)) { $mfa.Add([string]$g.id) }; if ($fidoNames.ContainsKey($n)) { $fido.Add([string]$g.id) }
            }
        } catch { $unreadBg.Add($n); & $note "break-glass group '$n' could not be read: $($_.Exception.Message)" }
    }
    $acc = [System.Collections.Generic.List[object]]::new()
    # 2.1.128 BG-ID-STORE-1 v2 (review A BLOCKER): the web app's plan (-NoGraph) uses the stored id and says, for an account without
    # one, what the last lookup found (Get-EpsBreakGlassFillView); EVERY engine path reads the id LIVE (Resolve-EpsBreakGlassAccountLive)
    # - a 404 or an error = NO id (fail closed). 2.1.131 BG-REUSE-1: a sign-in name that now answers with ANOTHER id keeps the STORED id
    # (the break-glass account) - the new user is never used until a SuperAdmin picks "Use the new account instead"
    $fill = if ($NoGraph -and @($s.Accounts | Where-Object { -not $_.Id }).Count) { Get-EpsBreakGlassFillView -ConnectionString $ConnectionString } else { $null }
    foreach ($a in @($s.Accounts)) {
        $id = $a.Id; $fs = ''
        if (-not $NoGraph) {
            $lv = Resolve-EpsBreakGlassAccountLive -ConnectionString $ConnectionString -UserPrincipalName ([string]$a.Upn) -StoredId "$($a.Id)"
            $id = $lv.Id; $fs = $lv.State
            # (build (2) review A LOW: these notes reach the run log - the account by its key, never its name)
            $bgKey = "<account $(Get-EpsBreakGlassUpnKey ([string]$a.Upn))>"
            if ($lv.State -eq 'notfound') { & $note "break-glass account $bgKey was not found in Entra (deleted, or renamed): no id - the break-glass check cannot pass for it$(if ($a.Id) { '; its stored id is cleared' })" }
            elseif ($lv.State -eq 'error') { & $note "break-glass account $bgKey could not be read: $($lv.Message)" }
            elseif ($lv.Message) { & $note "break-glass account ${bgKey}: $($lv.Message)" }
        } elseif (-not $id -and $fill) { $fs = "$($fill.States[(Get-EpsBreakGlassUpnKey ([string]$a.Upn))])" }
        if ($id) { $Names["user|$($id.ToLowerInvariant())"] = @{ Kind = 'user'; Name = [string]$a.Upn; Detail = [string]$a.Upn } }
        # Pending = the plan (-NoGraph) has no stored id for it; FillState = the last lookup (ok | notfound | error | '' = none recorded)
        $acc.Add(@{ Upn = $a.Upn; Method = $a.Method; Id = $id; Pending = [bool]($NoGraph -and -not $id); FillState = $fs; FillJobOff = [bool]($fill -and $fill.JobOff); FillJobOffWhere = $(if ($fill) { "$($fill.JobOffWhere)" } else { '' }); FillSetting = $(if ($fill) { @{ Label = $fill.SettingLabel; Group = $fill.SettingGroup; MasterLabel = $fill.MasterLabel } }) })
    }
    if (-not $acc.Count) { & $note 'no break-glass account is configured (eps.BreakGlassAccount): the break-glass check uses the group only' }
    # 2.1.75 review A3 = B1: THE FIDO authentication strength a break-glass strength template may ask for - its name (the
    # setting, else the catalog default) and, with Graph, its id (the same read EPS-CaOptions makes; Policy.Read.All). An id
    # that cannot be read (or two strengths with that name) stays unknown: the check then matches by name only
    $fsName = if ("$($s.AuthStrength.FIDO)".Trim()) { "$($s.AuthStrength.FIDO)".Trim() } else { "$($Catalog.authStrengthDefaults.FIDO)".Trim() }
    $fsId = $null
    if ($fsName -and -not $NoGraph) {
        try {
            $hit = @(Invoke-EpsGraph -Path 'policies/authenticationStrengthPolicies?$select=id,displayName' -All | Where-Object { "$($_.displayName)".Trim() -ieq $fsName })
            if ($hit.Count -eq 1) { $fsId = "$($hit[0].id)" } elseif ($hit.Count -gt 1) { & $note "$($hit.Count) authentication strengths are named '$fsName': the break-glass check matches the FIDO strength by name only" }
        } catch { & $note "the authentication strengths could not be read: $($_.Exception.Message)" }
    }
    # 2.1.152 PASSKEY-1: the device-bound passkey strength (the library's name), by id with Graph, the same way
    # CA091 (BreakGlassTap) and the device-bound passkey strength are break-glass strengths too; CA092's phone strength is checked on its own below
    $dsAll = @(@('PasskeyDeviceBound', 'BreakGlassTap') | ForEach-Object { "$($Catalog.authStrengthDefaults[$_])".Trim() } | Where-Object { $_ })
    $dsRead = if ($dsAll.Count -and -not $NoGraph) { try { @(Invoke-EpsGraph -Path 'policies/authenticationStrengthPolicies?$select=id,displayName' -All) } catch { @() } } else { @() }
    # 2.1.152 break-glass split: the phone passkey strength (CA092) is met only by the phone (MFA-method) accounts
    $phName = "$($Catalog.authStrengthDefaults.BreakGlassPhone)".Trim(); $phHit = @($dsRead | Where-Object { "$($_.displayName)".Trim() -ieq $phName })
    $dsList = @(foreach ($dn in $dsAll) { $hit = @($dsRead | Where-Object { "$($_.displayName)".Trim() -ieq $dn }); @{ Name = $dn; Id = $(if ($hit.Count -eq 1) { "$($hit[0].id)" }) } })
    # EPS full review 2026-11-26 (2.1.73 two-agent check, reviewer B #1): the PILOT groups of the break-glass templates, by
    # id - the only other groups a break-glass template may target and stay exempt. Known from the names already read (the
    # policy being judged has its groups resolved); a pilot group not known by id is simply not allowed (stricter, never looser)
    # MfaGroupIds (2.1.73 two-agent check B #1): the MFA-method break-glass group(s) - the only groups CA095's block may name
    $ctx.BreakGlass = @{ GroupIds = @($gids); RelatedGroupIds = @($rel); Accounts = @($acc); PilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $Names -Catalog $Catalog); MfaGroupIds = @($mfa)
                         BlockPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $Names -Catalog $Catalog -ForBlock)
                         FidoGroupIds = @($fido); StrengthPilotGroupIds = @(Get-EpsCaBreakGlassPilotIds -Names $Names -Catalog $Catalog -ForStrength)
                         FidoStrength = $(if ($fsName) { @{ Name = $fsName; Id = $fsId } }); DeviceStrength = @($dsList); PhoneStrength = $(if ($phName) { @{ Name = $phName; Id = $(if ($phHit.Count -eq 1) { "$($phHit[0].id)" }) } }); UnreadGroups = @($unreadBg) }
    # BG-FINDING-EXEMPT-1: the groups EPS knows hold none of the break-glass accounts (the targeting snapshot; none = stricter)
    # 2.1.110 review round 1 (HIGH 1): the members of the break-glass groups EPS knows completely - a named user or a group
    # holding one of them can reach the break-glass accounts; a break-glass group not known completely = no relief
    $ctx.BreakGlass.GroupMembers = Get-EpsCaKnownGroupMembers -ConnectionString $ConnectionString -GroupIds @($rel)
    $bgMem = @(foreach ($k in @($ctx.BreakGlass.GroupMembers.Keys)) { @($ctx.BreakGlass.GroupMembers[$k]) })
    $ctx.BreakGlass.ClearGroupIds = @(Get-EpsCaBreakGlassClearGroups -ConnectionString $ConnectionString -AccountIds @(@($acc | Where-Object { $_.Id } | ForEach-Object { "$($_.Id)" }) + @($bgMem)))
    $ctx
}

function Get-EpsCaBreakGlassPilotIds {
    # PURE. The ids (from -Names: "group|<id>" -> @{ Name }) of the break-glass templates' own pilot groups - for every
    # targeting method. The catalog is read with -AsHashtable, so groups.pilot is a dictionary: its ENTRIES are walked
    # (2.1.73 two-agent check A #1: .PSObject.Properties listed the dictionary's own properties - a 3-name pilot list never
    # matched). A plain object is walked by its properties.
    # -ForBlock (2.1.73 two-agent check A #1 scenario B): only the pilot groups of the break-glass templates that BLOCK
    # (CA095), minus any pilot group a non-blocking break-glass template shares (Manual_Assignment_Simple's shared
    # Entra-CA-BreakGlassAccounts-Pilot1/2/3-Assigned also holds the FIDO accounts piloting CA098 / CA099)
    # -ForStrength (final round B #1): the same for the templates that ask for an authentication strength (CA098 / CA099)
    param([hashtable]$Names = @{}, $Catalog = (Get-EpsCaTemplateCatalog), [switch]$ForBlock, [switch]$ForStrength)
    $namesOf = { param($t) $p = $t.groups.pilot
        $lists = if ($p -is [System.Collections.IDictionary]) { @($p.Values) } elseif ($p) { @($p.PSObject.Properties | ForEach-Object { $_.Value }) } else { @() }
        @(foreach ($list in $lists) { foreach ($n in @($list)) { if ("$n".Trim()) { "$n".Trim().ToLowerInvariant() } } }) }
    $kind = { param($t) if (@(@($t.body.grantControls.builtInControls) | ForEach-Object { "$_".ToLowerInvariant() }) -contains 'block') { 'block' } elseif ($t.body.grantControls.authenticationStrength) { 'strength' } else { 'other' } }
    $want = if ($ForBlock) { 'block' } elseif ($ForStrength) { 'strength' } else { '' }
    $pilotNames = @{}; $shared = @{}
    foreach ($t in @($Catalog.ById.Values | Where-Object { $_.breakGlassPolicy })) {
        $k = & $kind $t
        # 2.1.146: its pilot group under the new names too (known once a person chose the names)
        $own = if ($script:EpsCaNewPilotDir) { $x1 = $script:EpsCaNewPilotDir["$($t.id)_Pilot"]; $rt = "$($script:EpsCaNewPilotRoot)"; @(@($x1.Dynamic, $x1.Eps) | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant(); if ($rt -and "$_".StartsWith($rt, [StringComparison]::OrdinalIgnoreCase)) { foreach ($r0 in @($script:EpsCaNameRoots)) { "$r0$("$_".Substring($rt.Length))".ToLowerInvariant() } } }) } else { @() }   # under every root
        foreach ($n in @(@(& $namesOf $t) + $own)) { if (-not $want -or $k -eq $want) { $pilotNames[$n] = 1 } elseif ($want) { $shared[$n] = 1 } }
    }
    foreach ($n in @($shared.Keys)) { $pilotNames.Remove($n) }
    @(foreach ($k in @($Names.Keys)) { $x = $Names[$k]; if ($x.Kind -eq 'group' -and $pilotNames.ContainsKey("$($x.Name)".ToLowerInvariant())) { ($k -split '\|', 2)[1] } })
}

# ---- GRAPH-BETA-1 (owner 2026-12-17, 2.1.150): the ONE move of the stored Conditional Access records from Graph v1.0 to beta -----------
function Get-EpsGraphShape {
    <# PURE. The union of the fields a list of bodies holds: field -> the shape below it (an object somewhere) or $true (a value / a
       list). A body read on Graph v1.0 holds EVERY field v1.0 knows (also the empty ones), so this is v1.0's field set. #>
    param([object[]]$Bodies = @())
    $add = $null
    $add = { param($shape, $v)
        foreach ($k in @($v.Keys)) {
            if ("$k" -like '*@odata*') { continue }
            $x = $v[$k]
            if ($x -is [System.Collections.IDictionary]) { if ($shape[$k] -isnot [System.Collections.IDictionary]) { $shape[$k] = @{} }; & $add $shape[$k] $x }
            elseif (-not $shape.Contains($k)) { $shape[$k] = $true }
        } }
    $s = @{}; foreach ($b in @($Bodies | Where-Object { $_ -is [System.Collections.IDictionary] })) { & $add $s $b }
    $s
}

function Select-EpsGraphShape {
    <# PURE. -Value (a policy) with only the fields -Shape has (below an object both have, field by field). #>
    param($Value, [hashtable]$Shape)
    if ($Value -isnot [System.Collections.IDictionary]) { return $Value }
    $o = [ordered]@{}
    foreach ($k in @($Value.Keys)) {
        if (-not $Shape.Contains($k)) { continue }
        $o["$k"] = if ($Shape[$k] -is [System.Collections.IDictionary]) { Select-EpsGraphShape -Value $Value[$k] -Shape $Shape[$k] } else { $Value[$k] }
    }
    $o
}

function Merge-EpsGraphRecord {
    <# PURE. A record kept from a v1.0 read (-Record) on top of the live beta policy (-Live): every field v1.0 knows (-Shape) as the
       record says (a field the record does not hold = empty), every other field (beta only) as the live policy has it. #>
    param($Record, $Live, [hashtable]$Shape)
    $r = if ($Record -is [System.Collections.IDictionary]) { $Record } else { @{} }
    $l = if ($Live -is [System.Collections.IDictionary]) { $Live } else { @{} }
    $o = [ordered]@{}
    foreach ($k in @(@($r.Keys) + @($l.Keys) | Select-Object -Unique)) {
        if (-not $Shape.Contains($k)) { $o["$k"] = $l[$k]; continue }
        $o["$k"] = if ($Shape[$k] -is [System.Collections.IDictionary] -and ($r[$k] -is [System.Collections.IDictionary] -or $l[$k] -is [System.Collections.IDictionary]) -and "$k" -ne 'authenticationStrength') { Merge-EpsGraphRecord -Record $r[$k] -Live $l[$k] -Shape $Shape[$k] } else { $r[$k] }
    }
    $o
}


function Update-EpsCaInventory {
    <#
      The engine, inside the CA Policy Analyzer's read of the policy list (no job of its own): resolves the names, reviews
      every policy (template, stage, diff, break-glass), stores the names, runs the monitor when it is on. READ ONLY
      towards the tenant: GETs only. Returns @{ Reviews ("<id>" -> review); Names; Notes; Monitor }.
      A failure here never fails the analyzer: the reviews it could not make are left out, and said.
    #>
    # -ReadStartedUtc (2.1.138): when the caller began to read -Policies (the monitor's own-change rule)
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies = @(), [string]$Version = '2.0.0', [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" }, $ReadStartedUtc)
    $notes = [System.Collections.Generic.List[string]]::new()
    # JOB-PROGRESS (2.1.88): each longer step says it starts, so a hang is placed by the log
    & $Log 'Info' 'resolving the names the policies use (users, groups, roles, apps, locations) ...'
    $names = Resolve-EpsCaDirectoryNames -Policies $Policies -Notes $notes
    $cat = Get-EpsCaTemplateCatalog
    & $Log 'Info' "reviewing $(@($Policies).Count) policies against the template library ..."
    $ctx = Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -Notes $notes -Catalog $cat
    $reviews = @{}
    foreach ($p in @($Policies)) {
        try { $reviews["$($p.id)".ToLowerInvariant()] = Get-EpsCaReview -Policy $p -Names $names -Ctx $ctx -Catalog $cat }
        catch { $notes.Add("$($p.displayName): the review failed - $($_.Exception.Message)") }
    }
    Save-EpsCaDirectoryNames -ConnectionString $ConnectionString -Names $names
    $matched = @($reviews.Values | Where-Object { $_.inLibrary }).Count
    & $Log 'Info' "Conditional Access review (read only): $(@($Policies).Count) policies, $matched matched to a template, $(@($reviews.Values | Where-Object { $_.inLibrary -and $_.matches }).Count) as the template, $(@($reviews.Values | Where-Object { $_.breakGlass.ok -eq $false }).Count) without the break-glass exclusion"
    foreach ($n in $notes) { & $Log 'Warning' "  $n" }
    $mon = $null
    & $Log 'Info' 'the Conditional Access monitor check (adopted policies) ...'
    try { $mon = Invoke-EpsCaMonitorCheck -ConnectionString $ConnectionString -Policies $Policies -Reviews $reviews -Names $names -Version $Version -Log $Log -ReadStartedUtc $ReadStartedUtc }
    catch { & $Log 'Error' "eps-rule-0102: the CA monitor failed (nothing was cleared): $($_.Exception.Message)"; $mon = @{ Enabled = $true; Failed = $true; Codes = @('eps-rule-0102') } }
    # 2.1.135 D8: a check that completed is "Policies last checked" (the analyzer's read of the list too, not only the scheduled one)
    if ($mon -and $mon.Enabled -and -not $mon.Failed) { try { Set-EpsCaCheckState -ConnectionString $ConnectionString -Ok -By 'CAPolicyAnalyzer' -Policies @($Policies).Count } catch { & $Log 'Warning' "the time of the check was not stored ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    @{ Reviews = $reviews; Names = $names; Notes = @($notes); Monitor = $mon }
}

function Save-EpsCaDirectoryNames {
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Names = @{})
    $rows = @(foreach ($k in $Names.Keys) { $n = $Names[$k]; $id = ($k -split '\|', 2)[1]; @{ k = $n.Kind; i = $id; n = $n.Name; d = $n.Detail } })
    $json = if ($rows.Count) { ConvertTo-Json -InputObject @($rows) -Compress -Depth 4 } else { '[]' }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $json } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.CaDirectoryName;
INSERT INTO eps.CaDirectoryName (Kind, ObjectId, Name, Detail)
SELECT x.k, x.i, LEFT(x.n, 400), x.d FROM OPENJSON(@j) WITH (k NVARCHAR(20) '$.k', i NVARCHAR(100) '$.i', n NVARCHAR(MAX) '$.n', d NVARCHAR(MAX) '$.d') AS x;
COMMIT;
'@)
}

# ---- BG-FINDING-EXEMPT-1 (B) (owner 2026-12-09 "yes C"): a SuperAdmin ACCEPTS one break-glass finding - a reason, 90 days,
# audited (ca.finding.accept). It is a RECORD in eps.CaFindingAccept: nothing in the tenant changes and the finding row stays.
# An accept holds only for the policy AS IT WAS when accepted (its body hash) and only inside its 90 days: a changed policy or
# the end of the 90 days ends it by itself, and the finding is shown and alerted again.
$script:EpsCaAcceptDays = 90
$script:EpsCaAcceptKinds = @('BreakGlass')
function Get-EpsCaAcceptValidSql {
    # the SQL condition "this accept (alias -Accept) holds now" against the policy's last read (alias -Policy, eps.CaPolicy)
    param([string]$Accept = 'a', [string]$Policy = 'cp')
    "$Accept.EndedAtUtc IS NULL AND $Accept.ExpiresAtUtc > SYSUTCDATETIME() AND $Accept.PolicyHash = JSON_VALUE($Policy.ReviewJson, '`$.hash')"
}
function Get-EpsCaAcceptedSql {
    # the SQL condition "this finding (alias -Finding, eps.CaFinding) is accepted now"
    param([string]$Finding = 'f')
    "EXISTS (SELECT 1 FROM eps.CaFindingAccept a JOIN eps.CaPolicy cp ON cp.PolicyId = a.PolicyId WHERE a.PolicyId = $Finding.PolicyId AND a.Kind = $Finding.Kind AND $(Get-EpsCaAcceptValidSql -Accept 'a' -Policy 'cp'))"
}

function Save-EpsCaFindingAccept {
    <# The ENGINE (POST /api/capolicies/findings/{id}/accept, a SuperAdmin's signed request): records the accept of ONE open
       break-glass finding for the policy as it is in the last read (-Expected = the review hash the person saw; a newer read
       is refused), valid 90 days. A reason is required. Journaled. NOTHING in the tenant changes.
       -> @{ Result = ok | missing | notkind | changed | already | refused; Reason; After } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$FindingId, [string]$Expected, [Parameter(Mandatory)][string]$Actor, [string]$Reason)
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    # 2.1.110 review round 1 (LOW 10): the hash the person saw is REQUIRED - without it the accept could cover a policy body nobody looked at
    if (-not "$Expected".Trim()) { return @{ Result = 'refused'; Reason = 'the version of the policy you looked at is missing - reload the page and accept again' } }
    $f = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $FindingId } -Query "SELECT f.FindingId, f.PolicyId, f.DisplayName, f.Kind, f.Status, JSON_VALUE(p.ReviewJson, '`$.hash') AS PolicyHash FROM eps.CaFinding f LEFT JOIN eps.CaPolicy p ON p.PolicyId = f.PolicyId WHERE f.FindingId = @i")[0]
    if (-not $f -or "$($f.Status)" -ne 'Open') { return @{ Result = 'missing'; Reason = 'no such open finding (it may have been cleared - reload the page)' } }
    if ("$($f.Kind)" -notin $script:EpsCaAcceptKinds) { return @{ Result = 'notkind'; Reason = 'only a break-glass finding can be accepted' } }
    $hash = if ($f.PolicyHash -is [string]) { "$($f.PolicyHash)" } else { '' }
    if (-not $hash) { return @{ Result = 'missing'; Reason = 'the policy is not in the last read of the policy list (read it again)' } }
    if ("$Expected".Trim() -ne $hash) { return @{ Result = 'changed'; Reason = 'the policy changed since you looked at it (a newer read of the tenant) - reload and look again' } }
    $cur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = [guid]"$($f.PolicyId)"; k = "$($f.Kind)" } -Query "SELECT TOP (1) a.AcceptedBy FROM eps.CaFindingAccept a JOIN eps.CaPolicy cp ON cp.PolicyId = a.PolicyId WHERE a.PolicyId = @p AND a.Kind = @k AND $(Get-EpsCaAcceptValidSql -Accept 'a' -Policy 'cp')")[0]
    if ($cur) { return @{ Result = 'already'; Reason = "the finding is accepted already (by $($cur.AcceptedBy))" } }
    $until = [datetime]::UtcNow.AddDays($script:EpsCaAcceptDays)
    $rs = "$Reason".Trim(); if ($rs.Length -gt 400) { $rs = $rs.Substring(0, 400) }
    $after = [ordered]@{ findingId = $FindingId; policyId = "$($f.PolicyId)"; displayName = "$($f.DisplayName)"; kind = "$($f.Kind)"; policyHash = $hash; acceptedBy = $Actor; untilUtc = $until.ToString('o'); reason = $rs }
    $p = @{ p = [guid]"$($f.PolicyId)"; k = "$($f.Kind)"; n = "$($f.DisplayName)"; h = $hash; by = $Actor; rs = $rs; u = $until } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaFindingAccept' -Key "$($f.PolicyId)|$($f.Kind)" -Action 'Create' -Before $null -After ($after | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
INSERT INTO eps.CaFindingAccept (PolicyId, Kind, DisplayName, PolicyHash, Reason, AcceptedBy, ExpiresAtUtc) VALUES (@p, @k, @n, @h, @rs, @by, @u);
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; After = $after }
}

function Update-EpsCaFindingAccepts {
    <# The ENGINE, inside the monitor check: every accept that has not ended is ENDED when its policy changed since (another body
       hash in this read) or its 90 days are over - recorded with why, and the finding (still open) is alerted again. A policy not
       in this read is left as it is (judged at the next read that has it). Returns the number ended. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies = @())
    $byId = @{}; foreach ($p in @($Policies)) { $byId["$($p.id)".ToLowerInvariant()] = $p }
    $ended = 0
    foreach ($a in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT AcceptId, PolicyId, Kind, PolicyHash, ExpiresAtUtc FROM eps.CaFindingAccept WHERE EndedAtUtc IS NULL')) {
        $p = $byId["$($a.PolicyId)".ToLowerInvariant()]
        $why = if ([datetime]$a.ExpiresAtUtc -le [datetime]::UtcNow) { "the $script:EpsCaAcceptDays days ended" } elseif ($p -and (Get-EpsCaBodyHash $p) -ne "$($a.PolicyHash)") { 'the policy changed since it was accepted' } else { '' }
        if (-not $why) { continue }
        $ended++
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$a.AcceptId; w = $why; p = [guid]"$($a.PolicyId)"; k = "$($a.Kind)" } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.CaFindingAccept SET EndedAtUtc = SYSUTCDATETIME(), EndedWhy = @w WHERE AcceptId = @i AND EndedAtUtc IS NULL;
UPDATE eps.CaFinding SET AlertedAtUtc = NULL WHERE PolicyId = @p AND Kind = @k AND Status = 'Open';
COMMIT;
'@)
    }
    $ended
}

function Get-EpsCaOwnChangesNow {
    <# SQL READ (engine). 2.1.138 DRIFT-OWN-CHANGE-1 (internal 2026-12-15: a false "changed since adopted" on a policy while Entra Policy Suite
       itself was switching its groups): the policies Entra Policy Suite is changing right now, or finished changing after the check began to
       read (-SinceUtc) - what the check read of them may be older than the record of the change. Not judged for a change in THIS check
       only; the next one judges them. Never longer: a request that is Running for more than 10 minutes is a dead run (the same limit as
       the queue's own claim) and hides nothing, and what the engine closed as dead counts as nothing.
       A failed read throws (the caller then judges everything). -> @{ <policy id, lower case> = why } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][datetime]$SinceUtc)
    $out = @{}; $rx = '[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}'
    foreach ($q in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $SinceUtc } -Query @'
SELECT q.Job, q.Status, q.Scope, s.TargetId FROM eps.JobRequest q LEFT JOIN eps.TgtSwitch s ON q.Job = N'TargetingSwitch' AND s.TargetKind = N'CA' AND s.SwitchId = TRY_CONVERT(BIGINT, CASE WHEN ISJSON(q.Scope) = 1 THEN JSON_VALUE(q.Scope, '$.switchId') END)
WHERE q.Job IN (N'Config', N'TargetingSwitch') AND ((q.Status = N'Running' AND q.UpdatedAtUtc > DATEADD(MINUTE, -10, SYSUTCDATETIME()))
   OR (q.Status IN (N'Done', N'Failed') AND q.UpdatedAtUtc >= @s AND ISNULL(q.StatusText, N'') NOT LIKE N'the job ended without finishing%'))
'@)) {
        $ids = @()
        if ("$($q.TargetId)" -match "^$rx$") { $ids = @("$($q.TargetId)") }
        elseif ("$($q.Job)" -eq 'Config') {
            $sc = try { "$($q.Scope)" | ConvertFrom-Json } catch { $null }; $path = "$($sc.path)"
            # only the routes that write a policy; a record (adopt, release, keep, accept a finding) changes nothing in the tenant
            if ($path -notmatch '^/api/(capolicies|targeting|backups?)/' -or $path -match '/(adopt|release|keep|accept)$') { continue }
            $ids = @([regex]::Matches("$($q.Scope)", $rx) | ForEach-Object { $_.Value })
        }
        foreach ($i in $ids) { $out[$i.ToLowerInvariant()] = $(if ("$($q.Status)" -eq 'Running') { 'Entra Policy Suite is changing it right now' } else { 'Entra Policy Suite changed it while the policies were read' }) }
    }
    $out
}

function Invoke-EpsCaMonitorCheck {
    <#
      CA.Monitoring.Enabled (off by default): for every ADOPTED policy - Drift (its body differs from the body recorded at
      adopt), Missing (it is no longer in the tenant), BreakGlass (it does not exclude the break-glass group / accounts).
      A finding is SHOWN (eps.CaFinding, the Conditional Access page) and alerted once (one mail per run for the new
      ones); a finding that is no longer true is cleared. EPS never acts on a finding (owner 2026-10-30).
      2.1.135 D8 (DESIGN §15.1, a security fix): the break-glass check covers EVERY policy in the read, also the ones that are
      not adopted; Drift and Missing stay on adopted policies (the adopted body is their reference).
      2.1.135 D11 (DESIGN §15.4): a NEW drift (or one that changed again) names who changed the policy - Entra's directory
      audit (AuditLog.Read.All, read only); unknown when it cannot be read (no Entra ID P1) - the finding is raised either way.
      Returns @{ Enabled; Adopted; Open; New; Mail }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Policies = @(), [hashtable]$Reviews = @{}, [hashtable]$Names = @{}, [string]$Version = '2.0.0', [scriptblock]$Log = { param($l, $m) },
          # 2.1.138 DRIFT-OWN-CHANGE-1: when the read of -Policies began (not given = 10 minutes ago)
          $ReadStartedUtc)
    if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.Monitoring.Enabled' -Default 'true')" -ne 'true') { return @{ Enabled = $false } }
    $byId = @{}; foreach ($p in @($Policies)) { $byId["$($p.id)".ToLowerInvariant()] = $p }
    $now = @{}   # "<policyId>|<kind>" -> @{ Detail; Json; Hash }
    $reviewFailed = 0   # adopted policies whose review failed this run (eps-rule-0102 even without an open finding)
    $notChecked = @{}   # "<policyId>|<kind>" -> why it could not be checked this run (TRUST-1: kept, never cleared)
    $adopted = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT PolicyId, DisplayName, AdoptedBodyJson, AdoptedBodyHash, AdoptedAtUtc FROM eps.CaAdoption WHERE Status = 'Adopted'")
    # 2.1.138 DRIFT-OWN-CHANGE-1: read AFTER the adopted records, so a change that ended before them is in them and one that ends later is here
    $own = try { Get-EpsCaOwnChangesNow -ConnectionString $ConnectionString -SinceUtc $(if ($ReadStartedUtc) { ([datetime]$ReadStartedUtc).AddMinutes(-1) } else { [datetime]::UtcNow.AddMinutes(-10) }) }
           catch { & $Log 'Warning' "CA monitor: Entra Policy Suite's own running changes could not be read - every policy is judged: $((("$($_.Exception.Message)") -split "`n")[0])"; @{} }
    $ownSkipped = [System.Collections.Generic.List[string]]::new()
    $adoptedAt = @{}; foreach ($a in $adopted) { $adoptedAt["$($a.PolicyId)".ToLowerInvariant()] = $a.AdoptedAtUtc }
    # D8: the break-glass check of every policy that is NOT adopted (the adopted ones are checked in the loop below, as before)
    foreach ($p in @($Policies)) {
        $k = "$($p.id)".ToLowerInvariant()
        if (-not $k -or $adoptedAt.ContainsKey($k)) { continue }
        $rv = $Reviews[$k]
        if (-not $rv -or $null -eq $rv.breakGlass -or $null -eq $rv.breakGlass.ok) { $notChecked["$k|BreakGlass"] = $(if (-not $rv) { 'its review failed this run' } else { "$($rv.breakGlass.text)" }) }
        if ($rv -and $rv.breakGlass.ok -eq $false -and $rv.breakGlass.enforced -ne $false) { $now["$k|BreakGlass"] = @{ Name = [string]$p.displayName; Detail = "$($rv.breakGlass.text)"; Json = (ConvertTo-Json -InputObject @($rv.breakGlass.missing) -Compress); Hash = "bg:$(@($rv.breakGlass.missing) -join ',')" } }
    }
    foreach ($a in $adopted) {
        $k = "$($a.PolicyId)".ToLowerInvariant(); $p = $byId[$k]
        # TRUST-1 point 2: a policy not in the list (deleted, or not readable) cannot be checked for drift or the
        # break-glass exclusion - its open Drift / BreakGlass findings are kept, never cleared as if fixed
        if (-not $p) { $notChecked["$k|Drift"] = 'the policy is not in the list this run'; $notChecked["$k|BreakGlass"] = 'the policy is not in the list this run' }
        if (-not $p) { $now["$k|Missing"] = @{ Name = [string]$a.DisplayName; Detail = 'the adopted policy is no longer in the tenant (deleted, or the engine cannot read it)'; Json = $null; Hash = 'missing' }; continue }
        $h = Get-EpsCaBodyHash $p
        if ($h -ne "$($a.AdoptedBodyHash)" -and $own[$k]) {
            # its own change: neither found nor cleared now - an open finding stays as it is; the next check judges the policy
            $ownSkipped.Add("$k|Drift"); & $Log 'Info' "CA monitor: $($p.displayName) is not judged for a change in this check ($($own[$k])) - the next check does"
        } elseif ($h -ne "$($a.AdoptedBodyHash)") {
            $before = $a.AdoptedBodyJson | ConvertFrom-Json -AsHashtable -Depth 20
            $after = (ConvertTo-EpsCaCanonical $p) | ConvertTo-Json -Compress -Depth 20 | ConvertFrom-Json -AsHashtable -Depth 20
            $d = @(Compare-EpsCaCanonical -Before $before -After $after | ForEach-Object { [ordered]@{ path = $_.path; before = (Format-EpsCaIds $_.before $Names); after = (Format-EpsCaIds $_.after $Names) } })
            $now["$k|Drift"] = @{ Name = [string]$p.displayName; Detail = "changed since it was adopted: $(@($d | ForEach-Object { $_.path }) -join ', ')"; Json = (ConvertTo-Json -InputObject @($d) -Compress -Depth 6); Hash = $h }
        }
        $rv = $Reviews[$k]
        # TRUST-1 point 2 (Invardia 2026-11-12): no review this run (it failed) or a break-glass check that could not run
        # (Ok $null) = UNCONFIRMED this run - an open BreakGlass finding is kept, never cleared as if it were fixed (eps-rule-0102)
        if (-not $rv) { $reviewFailed++ }
        if (-not $rv -or $null -eq $rv.breakGlass -or $null -eq $rv.breakGlass.ok) { $notChecked["$k|BreakGlass"] = $(if (-not $rv) { 'its review failed this run' } else { "$($rv.breakGlass.text)" }) }
        if ($rv -and $rv.breakGlass.ok -eq $false -and $rv.breakGlass.enforced -ne $false) { $now["$k|BreakGlass"] = @{ Name = [string]$p.displayName; Detail = "$($rv.breakGlass.text)"; Json = (ConvertTo-Json -InputObject @($rv.breakGlass.missing) -Compress); Hash = "bg:$(@($rv.breakGlass.missing) -join ',')" } }
    }
    $open = @{}; foreach ($f in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT FindingId, PolicyId, Kind, Detail, DetailJson FROM eps.CaFinding WHERE Status = 'Open'")) { $open["$("$($f.PolicyId)".ToLowerInvariant())|$($f.Kind)"] = $f }
    $new = 0
    foreach ($key in $now.Keys) {
        $pid0, $kind = $key -split '\|', 2; $x = $now[$key]
        $prevJ = if ($open[$key]) { try { $open[$key].DetailJson | ConvertFrom-Json } catch { $null } } else { $null }
        # D11: who changed it - looked up once per new drift (or a drift that changed again); an unchanged drift keeps what it found
        $by = $null
        if ($kind -eq 'Drift') {
            # 2.1.135 (2.1.134 review A LOW): an earlier lookup is kept only when it NAMED someone - an "unknown" (the audit log
            # could not be read, no P1 yet) is looked up again on the next run
            if ($prevJ -and "$($prevJ.hash)" -eq $x.Hash -and $prevJ.changedBy -and "$($prevJ.changedBy.who)".Trim()) { $by = $prevJ.changedBy }
            else {
                $by = try { Find-EpsCaPolicyChanger -PolicyId $pid0 -Since $(if ($adoptedAt[$pid0]) { [datetime]$adoptedAt[$pid0] } else { [datetime]::UtcNow.AddDays(-30) }) }
                      catch { @{ who = $null; kind = 'unknown'; at = $null; unavailable = 'the audit log could not be read' } }
            }
            $x.Detail = "$($x.Detail) - changed by $(if ($by -and "$($by.who)") { "$($by.who)" } else { 'unknown' })"
        }
        $j = ConvertTo-Json -InputObject @{ hash = $x.Hash; detail = $(if ($x.Json) { $x.Json | ConvertFrom-Json }); changedBy = $by } -Compress -Depth 8
        if ($open[$key]) {
            # the same finding: refreshed; a drift that changed AGAIN (another hash) is alerted again
            $same = [bool]($prevJ -and "$($prevJ.hash)" -eq $x.Hash)
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$open[$key].FindingId; d = $x.Detail.Substring(0, [Math]::Min(2000, $x.Detail.Length)); j = $j; re = [bool](-not $same) } -Query 'UPDATE eps.CaFinding SET Detail = @d, DetailJson = @j, LastSeenUtc = SYSUTCDATETIME(), AlertedAtUtc = CASE WHEN @re = 1 THEN NULL ELSE AlertedAtUtc END WHERE FindingId = @id')
        } else {
            $new++
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = [guid]$pid0; n = $x.Name; k = $kind; d = $x.Detail.Substring(0, [Math]::Min(2000, $x.Detail.Length)); j = $j } -Query 'INSERT INTO eps.CaFinding (PolicyId, DisplayName, Kind, Detail, DetailJson) VALUES (@p, @n, @k, @d, @j)')
        }
    }
    $kept = 0
    foreach ($key in @($open.Keys | Where-Object { -not $now.ContainsKey($_) -and $notChecked.ContainsKey($_) })) {
        # kept open, marked once with the first run that could not check it (the date stays until a run checks it again)
        $kept++
        $d0 = "$($open[$key].Detail)"
        if ($d0 -notlike 'awaiting a re-check since *') {
            $d1 = "awaiting a re-check since $([datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm')) UTC ($($notChecked[$key])) - last known: $d0"
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$open[$key].FindingId; d = $d1.Substring(0, [Math]::Min(2000, $d1.Length)) } -Query "UPDATE eps.CaFinding SET Detail = @d WHERE FindingId = @id AND Status = 'Open'")
        }
    }
    if ($kept) { & $Log 'Warning' "eps-rule-0102: $kept open finding(s) could not be checked this run - kept, not cleared ($(@($notChecked.Values | Select-Object -Unique -First 3) -join '; '))" }
    # BG-FINDING-EXEMPT-1 (B): an accept ends by itself when its policy changed or its 90 days are over - the finding is alerted again
    try { $acEnded = Update-EpsCaFindingAccepts -ConnectionString $ConnectionString -Policies $Policies; if ($acEnded) { & $Log 'Warning' "CA monitor: $acEnded accepted finding(s) came back (the policy changed, or the $script:EpsCaAcceptDays days ended)" } }
    catch { & $Log 'Warning' "CA monitor: the accepted findings could not be checked this run: $((("$($_.Exception.Message)") -split "`n")[0])" }
    foreach ($key in @($open.Keys | Where-Object { -not $now.ContainsKey($_) -and -not $notChecked.ContainsKey($_) -and $_ -notin $ownSkipped })) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$open[$key].FindingId } -Query "UPDATE eps.CaFinding SET Status = 'Cleared', ClearedAtUtc = SYSUTCDATETIME() WHERE FindingId = @id AND Status = 'Open'")
    }
    & $Log $(if ($now.Count) { 'Warning' } else { 'Info' }) "CA monitor: $(@($Policies).Count) policies checked for the break-glass exclusion, $($adopted.Count) adopted policy(ies) checked for changes, $($now.Count) open finding(s), $new new - shown and alerted only, nothing is changed"
    $mail = Send-EpsCaMonitorAlert -ConnectionString $ConnectionString -Version $Version
    if ($mail.Findings) { & $Log 'Info' "  alert: $($mail.Findings) finding(s), $(if ($mail.Sent) { 'mailed' } else { "NOT mailed - $($mail.Reason); tried again next run" })" }
    @{ Enabled = $true; Adopted = $adopted.Count; Open = $now.Count; New = $new; Mail = $mail; Kept = $kept; Codes = @(if ($kept -or $reviewFailed) { 'eps-rule-0102' }) }
}

function Send-EpsCaMonitorAlert {
    # ONE mail for the open findings not alerted yet (MAIL-1 / MAIL-3, the tamper alert's pattern); each is alerted once,
    # a failed send is tried again by the next run. Never throws. A security alert: mailed at every alert level (ALERT-MAIL-1
    # pt 3). Not mailed (every recipient switched it off) = Skipped, never marked alerted. Returns @{ Findings; Sent; Skipped; Reason }.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '2.0.0')
    # BG-FINDING-EXEMPT-1 (B): an accepted finding is not alerted while its accept holds
    $open = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT f.FindingId, f.DisplayName, f.Kind, f.Detail, f.FirstSeenUtc FROM eps.CaFinding f WHERE f.Status = 'Open' AND f.AlertedAtUtc IS NULL AND NOT $(Get-EpsCaAcceptedSql 'f') ORDER BY CASE f.Kind WHEN 'BreakGlass' THEN 0 WHEN 'Missing' THEN 1 ELSE 2 END, f.FirstSeenUtc")
    if (-not $open.Count) { return @{ Findings = 0; Sent = $false; Reason = 'nothing new to alert' } }
    $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
    $bg = @($open | Where-Object { $_.Kind -ne 'Drift' }).Count
    $what = "Conditional Access: $($open.Count) finding(s)$(if ($bg) { ", $bg break-glass / missing" })"
    $rows = @(foreach ($f in $open) { [pscustomobject]@{ Finding = $(switch ($f.Kind) { 'Drift' { 'changed since adopted' } 'BreakGlass' { 'break-glass NOT excluded' } default { 'no longer in the tenant' } }); Policy = $f.DisplayName; Detail = $f.Detail; Found = ([datetime]$f.FirstSeenUtc).ToString('yyyy-MM-dd HH:mm') + ' UTC' } })
    # 2.1.135 D8: the break-glass check covers every policy, the change check the adopted ones
    $html = New-EpsMailBody -Summary "The Entra Policy Suite Conditional Access check found $($open.Count) finding(s): a policy that does not leave out the break-glass accounts, or an adopted policy that changed or is gone. Entra Policy Suite changed nothing and will not: what happens next is your decision." `
        -Rows $rows -Columns 'Finding', 'Policy', 'Detail', 'Found' `
        -WhatToDo 'Open the Conditional Access page for the details. A policy changed outside Entra Policy Suite: press Put back ... to write the recorded version back, or Keep ... to record it as it is now. A missing break-glass exclusion is a lock-out risk: press "Add the break-glass exclusion ..." on the Conditional Access page, or fix it in the tenant.' -ButtonText 'Open Conditional Access' -ButtonPage 'capolicies' `
        -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
    # 2.1.142 MAIL-2 pts 1 + 2: each recipient's Notifications settings (Conditional Access findings); a missing break-glass
    # exclusion is the pinned security alert eps.ca.breakglass-exclusion-missing - it reaches everyone it is addressed to
    $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What $what -Severity $(if ($bg) { 'Action needed' } else { 'Warning' })) -Html $html -Importance $(if ($bg) { 'high' } else { 'normal' }) -PrefType 'ca' -Severity $(if ($bg) { 'critical' } else { 'warning' }) -AlertId $(if ($bg) { 'eps.ca.breakglass-exclusion-missing' } else { '' }) -SecurityAlert
    $mailed = [bool]$r.Sent -and -not $r.Skipped   # 2.1.145: AlertedAtUtc = mailed (the heartbeat's lastMail reads it)
    if ($mailed) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "UPDATE eps.CaFinding SET AlertedAtUtc = SYSUTCDATETIME() WHERE FindingId IN ($((@($open | ForEach-Object { [long]$_.FindingId })) -join ','))") }
    @{ Findings = $open.Count; Sent = $mailed; Skipped = [bool]$r.Skipped; Reason = $r.Reason }
}

# ---- 2.1.135 D11 (DESIGN §15.4, decision 32292d8c A): "Changed by" on a changed-policy finding --------------------------------
# Entra's directory audit (AuditLog.Read.All - the engine holds it, eps-rights.json engine.182a413834; read only), as the tag tamper
# monitor names who changed a tag (Find-EpsAuditInitiator). Without Entra ID P1 the audit cannot be read: the finding is still raised
# and says "changed by unknown".
$script:EpsCaAuditDays = 30   # Entra keeps the directory audit 30 days (P1)
function Find-EpsCaPolicyChanger {
    <# ENGINE (GET only). The newest Conditional Access audit entry for -PolicyId since -Since (at most 30 days back) ->
       @{ who; kind = user | app | engine | unknown; at; unavailable }. Never throws. #>
    param([Parameter(Mandatory)][string]$PolicyId, [datetime]$Since = [datetime]::UtcNow.AddDays(-30), [string]$EngineAppId = $env:EPS_ManagedIdentityClientId)
    $from = $Since.ToUniversalTime(); $floor = [datetime]::UtcNow.AddDays(-$script:EpsCaAuditDays); if ($from -lt $floor) { $from = $floor }
    $id = "$PolicyId".ToLowerInvariant()
    if ($id -notmatch '^[0-9a-f-]{36}$') { return @{ who = $null; kind = 'unknown'; at = $null; unavailable = 'not a policy id' } }
    $f = "activityDateTime ge $($from.ToString('yyyy-MM-ddTHH:mm:ssZ')) and targetResources/any(t:t/id eq '$id')"
    $rows = try { @(Invoke-EpsGraph -Path "auditLogs/directoryAudits?`$filter=$([uri]::EscapeDataString($f))&`$top=50" -All) }
            catch { return @{ who = $null; kind = 'unknown'; at = $null; unavailable = "the Entra audit log could not be read ($((("$($_.Exception.Message)") -split '->')[-1].Trim() -split "`n" | Select-Object -First 1)) - Entra ID P1 is needed to say who" } }
    $hit = @($rows | Where-Object { "$($_.activityDisplayName)" -match '(?i)conditional access policy' -or "$($_.category)" -eq 'Policy' } | Sort-Object { [datetime]$_.activityDateTime } -Descending)[0]
    if (-not $hit) { return @{ who = $null; kind = 'unknown'; at = $null; unavailable = $null } }
    $at = try { ([datetime]$hit.activityDateTime).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } catch { $null }
    $app = $hit.initiatedBy.app; $usr = $hit.initiatedBy.user
    if ($usr -and "$($usr.userPrincipalName)") { return @{ who = "$($usr.userPrincipalName)"; kind = 'user'; at = $at; unavailable = $null } }
    if ($app -and ("$($app.appId)" -or "$($app.displayName)")) {
        $kind = if ($EngineAppId -and "$($app.appId)" -eq $EngineAppId) { 'engine' } else { 'app' }
        return @{ who = $(if ($kind -eq 'engine') { 'Entra Policy Suite' } else { "$($app.displayName) (app $($app.appId))" }); kind = $kind; at = $at; unavailable = $null }
    }
    @{ who = $null; kind = 'unknown'; at = $at; unavailable = $null }
}

# ---- 2.1.135 D8 (DESIGN §15.1, a security fix): the Conditional Access policies are read on a schedule ------------------------
# Inside the hourly TargetingSync run (or, when that job is off, inside the next scheduled engine run that is on - job-entry.ps1):
# never a job start, a wake or a cost of its own. READ ONLY towards the tenant. It raises the existing findings (Invoke-EpsCaMonitorCheck
# through Update-EpsCaInventory) and records "Policies last checked" in eps.UplinkState 'ca.check'. A read that fails is itself a
# finding (fail closed): recorded with why, shown on Home and the Conditional Access page, and mailed once per failure.
$script:EpsCaCheckStateName = 'ca.check'
$script:EpsCaCheckEveryHours = 1
function Get-EpsCaCheckState {
    # SQL READ (engine and web): @{ lastOkUtc; lastTryUtc; failedUtc; failedWhy; by; policies; alertedFailUtc } - an empty hashtable when never checked
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsCaCheckStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n'
    if (-not $v -or $v -is [DBNull]) { return @{} }
    try { "$v" | ConvertFrom-Json -AsHashtable } catch { @{} }
}
function Set-EpsCaCheckState {
    # ENGINE only. -Ok: a check that completed (the failure, if any, is over); else -Why = why it failed (kept until a check completes)
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Ok, [string]$Why, [string]$By, [int]$Policies = -1, [switch]$Alerted, [switch]$BackTold)
    $s = try { Get-EpsCaCheckState -ConnectionString $ConnectionString } catch { @{} }
    $at = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $s.lastTryUtc = $at; if ($By) { $s.by = $By }
    # 2.1.160: fails = the failed checks in a row; backFrom = a failure that was mailed is over and the "works again" mail has not gone yet
    if ($BackTold) { $s.backFrom = $null }
    elseif ($Ok) { if ($s.alertedFailUtc) { $s.backFrom = $s.alertedFailUtc }; $s.fails = 0; $s.lastOkUtc = $at; $s.failedUtc = $null; $s.failedWhy = $null; $s.alertedFailUtc = $null; if ($Policies -ge 0) { $s.policies = $Policies } }
    elseif ($Alerted) { $s.alertedFailUtc = $at }
    else { $s.fails = [int]$s.fails + 1; if ($s.backFrom) { $s.alertedFailUtc = $s.backFrom; $s.backFrom = $null }; if (-not $s.failedUtc) { $s.failedUtc = $at }; $w = "$Why".Trim(); if ($w.Length -gt 400) { $w = $w.Substring(0, 400) }; $s.failedWhy = $(if ($w) { $w } else { 'the read did not complete' }) }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsCaCheckStateName; v = (ConvertTo-Json -InputObject $s -Compress -Depth 3) } -Query @"
MERGE eps.UplinkState WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);
"@)
}
function Test-EpsCaCheckDue {
    # PURE. Is a scheduled check due? -LastOkUtc / -LastTryUtc: the state's times ('' = never). Due when it never completed, or
    # the last completed one is an hour old - a failed try is tried again at the next run (no wait).
    param([string]$LastOkUtc, [datetime]$NowUtc = [datetime]::UtcNow, [double]$EveryHours = $script:EpsCaCheckEveryHours)
    if (-not "$LastOkUtc".Trim()) { return $true }
    $t = try { ([datetime]::Parse("$LastOkUtc", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')) } catch { return $true }
    ($NowUtc - $t).TotalHours -ge ($EveryHours - 0.1)   # a few minutes early still counts: the run that carries it is hourly itself
}
function Test-EpsCaCheckFallbackJob {
    # PURE. D8: the jobs that may carry the check when TargetingSync is off - a scheduled WORK job of the engine. Never the checks
    # and wake-ups (Tick, Wake), the web app, the set-up / support / probe jobs that run as another identity, the update, the
    # Config job (a person's save), the analyzer (it reads the list itself) or TargetingSync (it carries it when on).
    param([string]$Job)
    [bool]($Job -and $Job -notin 'Tick', 'Wake', 'Web', 'DbInit', 'SupportAccess', 'SupportRead', 'MailProbe', 'Config', 'Update', 'Uplink', 'CAPolicyAnalyzer', 'TargetingSync')
}
function Send-EpsCaCheckFailedAlert {
    # ONE mail per failure; a failed send is tried at the next run. Never throws. 2.1.160: only when the check failed TWICE in a row (one failed read that
    # works an hour later is no news; the app shows it at once) - and -Back, once, when a failure that was mailed is over
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Why = '', [string]$Version = '2.0.0', [int]$Fails = 2, [string]$SinceUtc = '', [switch]$Back)
    try {
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        $sinceT = try { "$(([datetime]::Parse($SinceUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')).ToString('yyyy-MM-dd HH:mm')) UTC" } catch { '' }
        if ($Back) {
            $hb = New-EpsMailBody -Summary "The scheduled check of your Conditional Access policies works again. It just read and checked every policy.$(if ($sinceT) { " You were told at $sinceT that it failed." }) If it found something while it checked, you get a mail about that of its own." `
                -Rows @() -Columns @() -WhatToDo 'Nothing to do.' -ButtonText 'Open Conditional Access' -ButtonPage 'capolicies' -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
            $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What 'Conditional Access: the policy check works again') -Html $hb -PrefType 'ca' -Severity 'critical' -Pinned
            return @{ Sent = [bool]$r.Sent; Reason = $r.Reason }
        }
        $html = New-EpsMailBody -Summary "The scheduled check of your Conditional Access policies failed $Fails times in a row$(if ($sinceT) { ", the first time at $sinceT" }): $Why. Until a check completes, a policy that does not leave out the break-glass accounts or an adopted policy that changed is NOT found. Entra Policy Suite changed nothing." `
            -Rows @() -Columns @() -WhatToDo 'Open the Conditional Access page and use Read the policy list. If it fails again, the run''s log under Runs says why. The check is tried again by itself, and you get one mail when it works again.' -ButtonText 'Open Conditional Access' -ButtonPage 'capolicies' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; Version = $Version }
        $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What 'Conditional Access: the policy check failed' -Severity 'Action needed') -Html $html -Importance 'high' -PrefType 'ca' -Severity 'critical' -Pinned   # 2.1.142 MAIL-2; review 2.1.142: PINNED like the break-glass alert it guards - no person can switch it off
        @{ Sent = [bool]$r.Sent; Reason = $r.Reason }
    } catch { @{ Sent = $false; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}
function Invoke-EpsCaScheduledCheck {
    <# ENGINE, inside a run that is already going (TargetingSync, or the fallback job). Read only towards the tenant: one paged
       GET of the policies, the names they use, the review and the monitor check (Update-EpsCaInventory). Never throws.
       -> @{ Ran; Ok; Off; Policies; Open; New; Why } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$By = 'TargetingSync', [string]$Version = '2.0.0', [scriptblock]$Log = { param($l, $m) })
    $on = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.Monitoring.Enabled' -Default 'true')" -eq 'true' } catch { $true }
    if (-not $on) { & $Log 'Info' 'Conditional Access check: the monitor is switched off (Settings > Conditional Access) - no policy check runs while it is off'; return @{ Ran = $false; Ok = $false; Off = $true } }
    $why = $null; $pol = @(); $inv = $null
    try {
        $readAt = [datetime]::UtcNow
        $pol = @(Invoke-EpsGraph -Path 'identity/conditionalAccess/policies' -All)
        Save-EpsCaPolicyList -ConnectionString $ConnectionString -Policies $pol
        $inv = Update-EpsCaInventory -ConnectionString $ConnectionString -Policies $pol -Version $Version -Log $Log -ReadStartedUtc $readAt
        Save-EpsCaPolicyList -ConnectionString $ConnectionString -Policies $pol -Reviews $inv.Reviews
        if (-not $inv.Monitor -or $inv.Monitor.Failed) { $why = 'the break-glass and change check did not complete (eps-rule-0102)' }
    } catch { $why = "the policies could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" }
    if (-not $why) {
        try { Set-EpsCaCheckState -ConnectionString $ConnectionString -Ok -By $By -Policies $pol.Count } catch { & $Log 'Warning' "Conditional Access check: the time of the check was not stored ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        # 2.1.160: a failure that was mailed is over: said once; an unsent one goes with the next completed check
        try {
            $sb = Get-EpsCaCheckState -ConnectionString $ConnectionString
            if ($sb.backFrom) {
                $mb = Send-EpsCaCheckFailedAlert -ConnectionString $ConnectionString -Back -SinceUtc $(if ($sb.backFrom -is [datetime]) { ([datetime]$sb.backFrom).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$($sb.backFrom)" }) -Version $Version
                if ($mb.Sent) { Set-EpsCaCheckState -ConnectionString $ConnectionString -BackTold; & $Log 'Info' '  mailed: the check works again' } else { & $Log 'Warning' "  the mail that the check works again was NOT sent - $($mb.Reason); tried again at the next check" }
            }
        } catch { & $Log 'Warning' 'Conditional Access check: the mail that it works again was not sent; tried again at the next check' }
        & $Log 'Info' "Conditional Access check: $($pol.Count) policies read and checked (read only) - $([int]$inv.Monitor.Open) open finding(s), $([int]$inv.Monitor.New) new"
        return @{ Ran = $true; Ok = $true; Policies = $pol.Count; Open = [int]$inv.Monitor.Open; New = [int]$inv.Monitor.New }
    }
    & $Log 'Error' "Conditional Access check FAILED: $why - nothing is found until a check completes; tried again at the next run"
    try {
        Set-EpsCaCheckState -ConnectionString $ConnectionString -Why $why -By $By
        $st = Get-EpsCaCheckState -ConnectionString $ConnectionString
        if (-not $st.alertedFailUtc -and [int]$st.fails -lt 2) { & $Log 'Info' '  not mailed: one failed check; it is mailed when the next one fails too' }
        elseif (-not $st.alertedFailUtc) {
            $m = Send-EpsCaCheckFailedAlert -ConnectionString $ConnectionString -Why $why -Fails ([int]$st.fails) -SinceUtc $(if ($st.failedUtc -is [datetime]) { ([datetime]$st.failedUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$($st.failedUtc)" }) -Version $Version
            if ($m.Sent) { Set-EpsCaCheckState -ConnectionString $ConnectionString -Alerted; & $Log 'Info' '  alert: mailed' } else { & $Log 'Warning' "  alert: NOT mailed - $($m.Reason); tried again next run" }
        }
    } catch { & $Log 'Warning' "Conditional Access check: the failure could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    @{ Ran = $true; Ok = $false; Why = $why; Policies = $pol.Count }
}

# ---- CA-TEMPLATES left-over: remove policies that are OFF (v1's optional "REMOVE CA POLICIES" block, E-CM L984-1003:
# the policies whose name is like a pattern, e.g. "*-initial*", deleted). In EPS it is the operator's action: picked or by
# a name pattern, ONLY policies that are off, the exact list shown, typed to confirm, a backup first, one DELETE each (the
# one pinned DELETE lives in EPS-CaWrite.ps1). This plan writes nothing.
$script:EpsCaRemoveMax = 200

function Test-EpsCaRemovePattern {
    # a name pattern for Remove policies: * and ? wildcards, at least 3 other characters (never "everything")
    param([string]$Pattern)
    $p = "$Pattern".Trim()
    if (-not $p) { return 'no pattern' }
    if ($p.Length -gt 200) { return 'the pattern is longer than 200 characters' }
    if (($p -replace '[\*\?]', '').Length -lt 3) { return 'the pattern needs at least 3 characters besides * and ? (it must never take every policy)' }
    $null
}

function Get-EpsCaRemovePlan {
    <#
      PURE: which policies a "Remove policies" request would delete. -Rows: the policies as last read (PolicyId,
      DisplayName, State, Hash, Adopted, PairStatus). Picked by -PolicyIds, or by -Pattern (v1's -like on the name, case
      insensitive). Each: ok only when it is OFF (state disabled) and not in a version pair still in use (its own buttons
      remove an old version). Returns @{ ok; reason; pattern; items (policyId, displayName, state, adopted, ok, reason,
      expected); count; confirm (the text to type) }.
    #>
    param([object[]]$Rows = @(), [string[]]$PolicyIds = @(), [string]$Pattern)
    $ids = @($PolicyIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $pat = "$Pattern".Trim()
    if (-not $ids.Count -and -not $pat) { return [ordered]@{ ok = $false; reason = 'pick the policies to remove, or give a name pattern (e.g. *-Initial-*)'; items = @(); count = 0 } }
    if ($pat) { $why = Test-EpsCaRemovePattern -Pattern $pat; if ($why) { return [ordered]@{ ok = $false; reason = $why; items = @(); count = 0 } } }
    $hit = @($Rows | Where-Object { $_ -and (($ids.Count -and "$($_.PolicyId)".ToLowerInvariant() -in $ids) -or ($pat -and "$($_.DisplayName)" -like $pat)) } | Sort-Object { "$($_.DisplayName)" })
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $hit) {
        $why = if ("$($r.State)" -ne 'disabled') { "it is $($r.State) - only a policy that is OFF is removed (Disable it first)" }
               elseif ("$($r.PairStatus)" -in 'Testing', 'Promoted', 'RolledBack') { 'it is part of a version pair - use the pair''s own buttons' }
        $items.Add([ordered]@{ policyId = "$($r.PolicyId)"; displayName = "$($r.DisplayName)"; state = "$($r.State)"; adopted = ("$($r.Adopted)" -in '1', 'True'); ok = -not $why; reason = $why; expected = "$($r.Hash)" })
    }
    foreach ($i in $ids) { if (-not @($items | Where-Object { "$($_.policyId)".ToLowerInvariant() -eq $i }).Count) { $items.Add([ordered]@{ policyId = $i; displayName = $i; state = $null; adopted = $false; ok = $false; reason = 'not in the last read of the policy list'; expected = $null }) } }
    $ok = @($items | Where-Object { $_.ok })
    $res = [ordered]@{ ok = [bool]$ok.Count; reason = $null; pattern = $(if ($pat) { $pat }); items = @($items); count = $ok.Count; confirm = "DELETE $($ok.Count)" }
    if (-not $ok.Count) { $res.reason = $(if ($items.Count) { 'none of these policies can be removed: ' + (@($items | ForEach-Object { "$($_.displayName) ($($_.reason))" }) -join '; ') } else { "no policy's name is like '$pat'" }) }
    elseif ($ok.Count -gt $script:EpsCaRemoveMax) { $res.ok = $false; $res.reason = "$($ok.Count) policies - at most $($script:EpsCaRemoveMax) in one request" }
    $res
}

function Get-EpsCaRemovePlanFromStore {
    # the plan from the last read of the policy list (eps.CaPolicy), with the adoption and version-pair state
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$PolicyIds = @(), [string]$Pattern)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT p.PolicyId, p.DisplayName, p.State, JSON_VALUE(p.ReviewJson, '$.hash') AS Hash, CASE WHEN a.Status = 'Adopted' THEN 1 ELSE 0 END AS Adopted, (SELECT TOP (1) v.Status FROM eps.CaVersionPair v WHERE v.OldPolicyId = p.PolicyId OR v.NewPolicyId = p.PolicyId ORDER BY v.PairId DESC) AS PairStatus FROM eps.CaPolicy p LEFT JOIN eps.CaAdoption a ON a.PolicyId = p.PolicyId")
    Get-EpsCaRemovePlan -Rows $rows -PolicyIds $PolicyIds -Pattern $Pattern
}

# ---- 2.1.135 CA-PUTBACK-1 (owner 2026-12-14, decision cfce25ca A: "both in 2.1.135"; DESIGN §15.7 c): an adopted policy that was
# changed OUTSIDE Entra Policy Suite (an open "changed since adopted" finding) gets two answers, SuperAdmin only:
#   Put back - the recorded body written back to the tenant: the restore of EPS-CaWrite.ps1 with the body made here, so the
#              SAME guards as every Conditional Access write hold: read live, refused unless it is the policy the person looked at,
#              the break-glass check on the RESULT (refused, never fixed), a backup first, ONE PATCH, read back, recorded, journaled.
#   Keep     - the policy as it is now becomes the recorded body (Save-EpsCaKeep): a RECORD only, nothing in the tenant changes.
function Get-EpsCaPutBackBody {
    <# PURE. The body that makes -Live read as the recorded (adopted) body -Baseline again (both: policies; the baseline is the
       canonical body ConvertTo-EpsCaCanonical stored at adopt). Only the parts an operator sets (name, state, conditions, grant,
       session). A part the baseline does not hold (empty when it was recorded) is cleared explicitly: a list -> @(), an object
       -> its parts cleared, a value -> $null - so the write never keeps what was added outside EPS. Read-only details (ids,
       times, @odata, the strength's own details) are kept as they are. The result's canonical body equals -Baseline. #>
    param([Parameter(Mandatory)]$Live, [Parameter(Mandatory)]$Baseline)
    $h = { param($o) if ($null -eq $o) { return $null }; ConvertTo-Json -InputObject $o -Depth 30 -Compress | ConvertFrom-Json -AsHashtable -Depth 30 }
    $lv = & $h $Live; $bl = & $h $Baseline
    if ($bl -isnot [System.Collections.IDictionary]) { $bl = @{} }
    $keep = { param($k) "$k" -like '*@odata*' -or "$k" -in 'createdDateTime', 'modifiedDateTime', 'id', 'templateId' }
    $merge = $null
    $merge = {
        param($cur, $want, [bool]$has, [string]$key)
        if ($key -eq 'authenticationStrength') { if ($has) { return $want }; return $null }
        if ($cur -is [System.Collections.IDictionary]) {
            if ($has -and $want -isnot [System.Collections.IDictionary]) { return $want }
            $o = [ordered]@{}
            foreach ($k in @(@($cur.Keys) + @(if ($has) { @($want.Keys) }) | Select-Object -Unique)) {
                $wHas = [bool]($has -and $want.Contains($k))
                if ((& $keep $k) -and -not $wHas) { $o["$k"] = $cur[$k]; continue }
                $o["$k"] = & $merge $cur[$k] $(if ($wHas) { $want[$k] }) $wHas "$k"
            }
            return $o
        }
        if ($has) { return $want }
        if ($cur -is [System.Collections.IList]) { return , @() }
        $null
    }
    $out = [ordered]@{}
    foreach ($k in $script:EpsCaEditTop) {
        $wHas = $bl.Contains($k)
        if (-not $wHas -and -not $lv.Contains($k)) { continue }
        $v = & $merge $lv[$k] $(if ($wHas) { $bl[$k] }) $wHas $k
        if ($k -eq 'conditions' -and $null -eq $v) { continue }
        $out[$k] = $v
    }
    $out
}

function Save-EpsCaKeep {
    <# The ENGINE (POST /api/capolicies/policies/{policy}/keep, a SuperAdmin's signed request): "Keep" - the policy as the engine
       last read it becomes its recorded (adopted) body, so the change made outside Entra Policy Suite is no longer a finding.
       -Expected = the review hash the person saw (a newer read is refused). A RECORD only: nothing in the tenant changes.
       Journaled (CaAdoption, Update: the hash before and after); the open "changed since adopted" finding is cleared.
       -> @{ Result = ok | missing | notadopted | changed | same; Reason; Before; After } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$PolicyId, [string]$Expected, [Parameter(Mandatory)][string]$Actor, [string]$Reason)
    if (-not "$Expected".Trim()) { return @{ Result = 'changed'; Reason = 'the version of the policy you looked at is missing - reload the page and look again' } }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $PolicyId } -Query 'SELECT p.DisplayName, p.BodyJson, a.Status, a.AdoptedBodyHash FROM eps.CaPolicy p LEFT JOIN eps.CaAdoption a ON a.PolicyId = p.PolicyId WHERE p.PolicyId = @p')[0]
    if (-not $r -or -not $r.BodyJson -or $r.BodyJson -is [DBNull]) { return @{ Result = 'missing'; Reason = 'the policy is not in the last read of the policy list - read the list again' } }
    if ("$($r.Status)" -ne 'Adopted') { return @{ Result = 'notadopted'; Reason = 'only an adopted policy has a recorded version to keep - adopt it first' } }
    $body = $r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 30
    $hash = Get-EpsCaBodyHash $body
    if ("$Expected".Trim() -ne $hash) { return @{ Result = 'changed'; Reason = 'the policy changed since you looked at it (a newer read of the tenant) - reload and look again' } }
    if ($hash -eq "$($r.AdoptedBodyHash)") { return @{ Result = 'same'; Reason = 'the policy is as recorded already - nothing to keep' } }
    $before = [ordered]@{ recordedHash = "$($r.AdoptedBodyHash)" }
    $after = [ordered]@{ recordedHash = $hash; displayName = [string]$r.DisplayName; kept = 'the policy as it is in the tenant now'; reason = "$Reason" }
    $p = @{ p = $PolicyId; n = [string]$r.DisplayName; b = ((ConvertTo-EpsCaCanonical $body) | ConvertTo-Json -Compress -Depth 20); h = $hash; old = "$($r.AdoptedBodyHash)" } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'CaAdoption' -Key "$PolicyId" -Action 'Update' -Before ($before | ConvertTo-Json -Compress) -After ($after | ConvertTo-Json -Compress))
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.CaAdoption SET DisplayName = @n, AdoptedBodyJson = @b, AdoptedBodyHash = @h WHERE PolicyId = @p AND Status = 'Adopted' AND AdoptedBodyHash = @old;
DECLARE @done INT = @@ROWCOUNT;
IF @done = 1
BEGIN
    UPDATE eps.CaFinding SET Status = 'Cleared', ClearedAtUtc = SYSUTCDATETIME() WHERE PolicyId = @p AND Kind = 'Drift' AND Status = 'Open';
    $(Get-EpsJournalSql)
END
COMMIT;
SELECT @done;
"@)
    if ($n -ne 1) { return @{ Result = 'changed'; Reason = 'the recorded version changed at the same time (another change) - reload and look again' } }
    @{ Result = 'ok'; Before = $before; After = $after }
}

# ---- 2.1.135 CA-EXCEPTION-1 (owner 2026-12-14, decision cfce25ca A; DESIGN §15.7 b): "Exclude a user from all policies until a
# date". ONE user at a time, with an end date and a reason. Through Entra Policy Suite's own exclude mechanism: the user is added to
# the per-policy exclude groups (the assigned groups of kind exclude that the policies already exclude) - no policy body changes.
# The engine takes the user out again at the end date (Invoke-EpsCaExceptionExpiry, EPS-GroupWrite.ps1). Never a broad scope: never
# All users, a group, a role or a guest keyword; never a break-glass account or a member of a break-glass group; never the
# break-glass group itself or the exclude groups of the break-glass policies (CA095-CA099). These functions read SQL and plan;
# the writes are EPS-GroupWrite.ps1's (engine only).
$script:EpsCaExceptionMaxDays = 90       # an exception is temporary: at most 90 days ahead (the length of an accepted finding)
$script:EpsCaExceptionMaxActive = 50     # at most 50 active exceptions at once - an exception is never a way to exclude many people

function ConvertTo-EpsCaExceptionUntil {
    <# PURE. The end date as given -> @{ Ok; Utc; Reason }. A date (yyyy-MM-dd) = through that day (until 00:00 UTC of the next
       day); a date and time (ISO 8601) as given, in UTC. In the future and at most 90 days ahead. #>
    param([string]$Value, [datetime]$Now = [datetime]::UtcNow)
    $v = "$Value".Trim()
    $no = { param($w) @{ Ok = $false; Utc = $null; Reason = $w } }
    if (-not $v) { return (& $no 'the end date is empty - give the last day of the exception (yyyy-MM-dd)') }
    $inv = [Globalization.CultureInfo]::InvariantCulture; $st = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal; $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($v, 'yyyy-MM-dd', $inv, $st, [ref]$d)) { $u = [datetime]::SpecifyKind($d.Date.AddDays(1), 'Utc') }
    elseif ($v -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}' -and [datetime]::TryParse($v, $inv, $st, [ref]$d)) { $u = [datetime]::SpecifyKind($d, 'Utc') }
    else { return (& $no "the end date '$v' is not a date (yyyy-MM-dd)") }
    $n = $Now.ToUniversalTime()
    if ($u -le $n) { return (& $no 'the end date has passed - give a date in the future') }
    if ($u -gt $n.AddDays($script:EpsCaExceptionMaxDays)) { return (& $no "the end date is more than $($script:EpsCaExceptionMaxDays) days ahead - an exception is temporary; give a nearer date") }
    @{ Ok = $true; Utc = $u; Reason = '' }
}

function Test-EpsCaExceptionUser {
    <# PURE. What a person typed as THE user of an exception -> @{ Ok; Value; Reason }. One user principal name (name@domain) or
       one object id - never a keyword for many (All, All users, guests, None), a wildcard or a list. #>
    param([string]$User)
    $v = "$User".Trim()
    if (-not $v) { return @{ Ok = $false; Reason = 'name the user (a user principal name, name@domain)' } }
    if ($v -match '[,;*?\s]' -or $v -match '(?i)^(all|allusers|all users|everyone|none|guestsorexternalusers|guests)$') { return @{ Ok = $false; Reason = 'one user at a time - never all users, a group, guests or a list' } }
    if ($v -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return @{ Ok = $true; Value = $v.ToLowerInvariant() } }
    if ($v -notmatch '^[^@\s]{1,200}@[A-Za-z0-9.-]{3,100}$') { return @{ Ok = $false; Reason = 'the user: a user principal name (name@domain)' } }
    @{ Ok = $true; Value = $v }
}

function Get-EpsCaExceptionPlan {
    <# PURE. The plan of ONE exception, from what the engine last read:
         -User      the user as typed (Test-EpsCaExceptionUser); -UserId: its id when known (the engine: read live)
         -Until     the end date as typed (ConvertTo-EpsCaExceptionUntil)
         -Policies  @(@{ PolicyId; DisplayName; State; ExcludeGroups = @(ids) }) - the policies as last read
         -Groups    "<group id>" -> @{ Name; Dynamic } - the managed EXCLUDE groups (kind exclude) known by id
         -BreakGlass the break-glass context (GroupIds, RelatedGroupIds, Accounts @{ Upn; Id }, GroupMembers)
         -Active    the user ids / names with an active exception; -ActiveCount: how many are active
       The groups: every managed exclude group (assigned, never dynamic) that a policy in the read excludes - never a
       break-glass group, never one only the break-glass policies (CA095-CA099) exclude. Covered = the policies that exclude
       one of those groups; NotCovered = the policies (on or report-only) that exclude none.
       -> @{ ok; reason; user; userId; untilUtc; groups (@{ id; name; policies }); covered; notCovered; planHash } #>
    param([string]$User, [string]$UserId, [string]$Until, [object[]]$Policies = @(), [hashtable]$Groups = @{}, $BreakGlass = @{}, [string[]]$Active = @(), [int]$ActiveCount = 0, [datetime]$Now = [datetime]::UtcNow)
    $plan = [ordered]@{ ok = $false; reason = $null; user = $null; userId = $null; untilUtc = $null; groups = @(); covered = @(); notCovered = @(); planHash = $null }
    $no = { param($w) $plan.reason = $w; $plan }
    $u = Test-EpsCaExceptionUser -User $User
    if (-not $u.Ok) { return (& $no $u.Reason) }
    $plan.user = $u.Value; $plan.userId = $(if ($UserId) { "$UserId".ToLowerInvariant() })
    $t = ConvertTo-EpsCaExceptionUntil -Value $Until -Now $Now
    if (-not $t.Ok) { return (& $no $t.Reason) }
    $plan.untilUtc = $t.Utc
    $low = { param($a) @(@($a) | Where-Object { $null -ne $_ -and "$_" -ne '' } | ForEach-Object { "$_".Trim().ToLowerInvariant() }) }
    # break-glass: an account (by name or id), or a member of a break-glass group EPS knows, is never given an exception
    $bgUpns = & $low @($BreakGlass.Accounts | ForEach-Object { $_.Upn }); $bgIds = & $low @($BreakGlass.Accounts | ForEach-Object { $_.Id })
    $me = & $low @($u.Value, $plan.userId)
    if (@($me | Where-Object { $bgUpns -contains $_ -or $bgIds -contains $_ }).Count) { return (& $no "$($u.Value) is a break-glass account - the break-glass accounts are left out of the policies by the break-glass setup, never by an exception") }
    $gm = $BreakGlass.GroupMembers
    if ($gm -is [System.Collections.IDictionary]) { foreach ($k in @($gm.Keys)) { if (@(& $low $gm[$k] | Where-Object { $me -contains $_ }).Count) { return (& $no "$($u.Value) is a member of a break-glass group - an exception is never given to a break-glass identity") } } }
    if (@(& $low $Active | Where-Object { $me -contains $_ }).Count) { return (& $no "$($u.Value) has an active exception already - end it first (Exceptions: End now), then make the new one") }
    if ($ActiveCount -ge $script:EpsCaExceptionMaxActive) { return (& $no "$ActiveCount exceptions are active - at most $($script:EpsCaExceptionMaxActive) at once; end one that is no longer needed first") }
    $bgGroups = & $low (@($BreakGlass.GroupIds) + @($BreakGlass.RelatedGroupIds))
    $byGroup = [ordered]@{}; $covered = [System.Collections.Generic.List[string]]::new(); $notCovered = [System.Collections.Generic.List[string]]::new()
    foreach ($p in @($Policies | Sort-Object { "$($_.DisplayName)" })) {
        $name = "$($p.DisplayName)"
        $bgPolicy = Test-EpsCaBreakGlassTargetName -DisplayName $name
        $mine = @(& $low $p.ExcludeGroups | Where-Object { $Groups.ContainsKey($_) -and -not $Groups[$_].Dynamic -and $bgGroups -notcontains $_ })
        if ($bgPolicy) { continue }   # CA095-CA099 are aimed at the break-glass accounts - never touched by an exception
        if (-not $mine.Count) { if ("$($p.State)" -ne 'disabled') { $notCovered.Add($name) }; continue }
        $covered.Add($name)
        foreach ($g in $mine) { if (-not $byGroup.Contains($g)) { $byGroup[$g] = [System.Collections.Generic.List[string]]::new() }; $byGroup[$g].Add($name) }
    }
    $plan.groups = @(foreach ($g in $byGroup.Keys) { [ordered]@{ id = $g; name = "$($Groups[$g].Name)"; policies = @($byGroup[$g]) } })
    $plan.covered = @($covered); $plan.notCovered = @($notCovered)
    if (-not $plan.groups.Count) { return (& $no 'no policy in the last read excludes one of Entra Policy Suite''s exclude groups - deploy or adopt a policy from a template (each has its own exclude group), then read the policy list again') }
    $sig = "$(@($me)[0])|$($t.Utc.ToString('o'))|$(@($plan.groups | ForEach-Object { $_.id } | Sort-Object) -join ',')"
    $plan.planHash = -join ([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($sig)) | ForEach-Object { $_.ToString('x2') })
    $plan.ok = $true
    $plan
}

function Get-EpsCaExceptionInputs {
    <# SQL READ (the web app's preview and the engine): what Get-EpsCaExceptionPlan needs from the last read - the policies with
       the groups they exclude, the managed exclude groups by id (their names as the engine stored them; a group with a rule
       is dynamic), the break-glass context (-Engine: read live, else the stored ids) and the active exceptions. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Engine)
    $names = Get-EpsCaNameMap -ConnectionString $ConnectionString
    $mg = Get-EpsManagedGroups -ConnectionString $ConnectionString
    $exNames = @{}; foreach ($n in @($mg.Groups.Keys)) { if ("$($mg.Groups[$n].kind)" -eq 'exclude' -and "$($mg.Groups[$n].assignment)" -eq 'Assigned') { $exNames["$n".ToLowerInvariant()] = $n } }
    $groups = @{}
    foreach ($k in @($names.Keys)) { $x = $names[$k]; if ($x.Kind -ne 'group') { continue }; if ($exNames.ContainsKey("$($x.Name)".ToLowerInvariant())) { $groups[($k -split '\|', 2)[1]] = @{ Name = "$($x.Name)"; Dynamic = [bool]"$($x.Detail)".Trim() } } }
    $pol = @(foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT PolicyId, DisplayName, State, BodyJson FROM eps.CaPolicy')) {
        $b = if ($r.BodyJson -and $r.BodyJson -isnot [DBNull]) { $r.BodyJson | ConvertFrom-Json -AsHashtable -Depth 30 } else { @{} }
        $xg = Get-EpsCaList $b 'conditions.users.excludeGroups'   # (Get-EpsCaList returns its list wrapped: assigned first)
        @{ PolicyId = "$($r.PolicyId)"; DisplayName = "$($r.DisplayName)"; State = "$($r.State)"; ExcludeGroups = @($xg) } })
    $ctx = if ($Engine) { Get-EpsCaContext -ConnectionString $ConnectionString -Names $names } else { Get-EpsCaContext -ConnectionString $ConnectionString -Names $names -NoGraph }
    $act = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT UserId, UserPrincipalName FROM eps.CaException WHERE Status = N'Active'")
    @{ Policies = $pol; Groups = $groups; BreakGlass = $ctx.BreakGlass; Active = @($act | ForEach-Object { "$($_.UserId)"; "$($_.UserPrincipalName)" }); ActiveCount = $act.Count }
}

function Get-EpsCaExceptionPlanFromStore {
    # the web app's preview of one exception (no Graph): which exclude groups, which policies it covers, the hash the engine checks
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$User, [string]$Until)
    $x = Get-EpsCaExceptionInputs -ConnectionString $ConnectionString
    Get-EpsCaExceptionPlan -User $User -Until $Until -Policies $x.Policies -Groups $x.Groups -BreakGlass $x.BreakGlass -Active $x.Active -ActiveCount $x.ActiveCount
}

function Get-EpsCaExceptionList {
    # SQL READ: the active exceptions (with their groups) and the ones ended in the last 30 days, newest first
    param([Parameter(Mandatory)][string]$ConnectionString)
    $ex = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT TOP (200) ExceptionId, UserId, UserPrincipalName, Reason, UntilUtc, Status, CreatedBy, CreatedAtUtc, EndedAtUtc, EndedBy, EndedWhy, LastTryUtc, LastError,
       CASE WHEN Status = N'Active' AND UntilUtc <= SYSUTCDATETIME() THEN 1 ELSE 0 END AS Overdue
FROM eps.CaException WHERE Status = N'Active' OR EndedAtUtc >= DATEADD(day, -30, SYSUTCDATETIME()) ORDER BY CASE WHEN Status = N'Active' THEN 0 ELSE 1 END, UntilUtc, ExceptionId DESC
'@)
    $gr = @{}
    if ($ex.Count) {
        foreach ($g in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = (ConvertTo-Json -InputObject @($ex | ForEach-Object { [long]$_.ExceptionId }) -Compress) } -Query 'SELECT ExceptionId, GroupId, GroupName, Policies, AddedByEps, RemovedAtUtc FROM eps.CaExceptionGroup WHERE ExceptionId IN (SELECT CONVERT(BIGINT, value) FROM OPENJSON(@a))')) {
            $k = "$($g.ExceptionId)"; if (-not $gr.ContainsKey($k)) { $gr[$k] = [System.Collections.Generic.List[object]]::new() }
            $gr[$k].Add([ordered]@{ groupId = "$($g.GroupId)"; groupName = "$($g.GroupName)"; policies = @(if ($g.Policies -and $g.Policies -isnot [DBNull]) { @("$($g.Policies)" | ConvertFrom-Json) }); addedByEps = [bool]$g.AddedByEps; removed = ($g.RemovedAtUtc -and $g.RemovedAtUtc -isnot [DBNull]) })
        }
    }
    @{ Exceptions = $ex; Groups = $gr }
}
