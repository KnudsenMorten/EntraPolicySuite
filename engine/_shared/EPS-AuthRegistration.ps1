# EntraPolicySuite -- Authentication registration (2.1.152 AUTHREG-1).
#
#   Owner 2026-12-18: "i popose we add a menu item for Authentication Registration, where we can add our settings" and "like a
#   baseline new policies". The page (Conditional Access > Authentication registration) READS the tenant's passkey (FIDO2) settings,
#   the passkey profiles, the registration campaign, the custom authentication strengths and the passkeys of the people in the
#   registration groups, and shows the checks as plain warnings. The EPS settings (engine/authreg/eps-auth-baseline.json) are
#   applied only by an operator, item by item, like the Intune baseline:
#     * operator controlled: nothing here runs by itself. The deploy runs ONLY from a SuperAdmin's signed request (eps.TgtSwitch Kind
#       AuthRegistration, Job TargetingSwitch) under the per-change write grant of Policy.ReadWrite.AuthenticationMethod
#       (eps.TgtWriteGrant, the same path as an Intune assign).
#     * it CREATES only objects named "EPS ...": a passkey profile is added to the passkey (FIDO2) settings with every profile and target
#       already there sent back exactly as read (and read back unchanged); a custom authentication strength is POSTed; nothing is
#       deleted; an "EPS ..." object that is there already is SKIPPED, never overwritten.
#     * the registration campaign is the one exception (one object per tenant): its item shows before / after, is written only when
#       that item is picked, only while it is still as the preview read it, and its exclusions stay as they are.
#     * Graph beta only (Invoke-EpsGraph / Get-EpsGraphUri).
#
#   PURE: Get-EpsArBaseline, Get-EpsArProven, Get-EpsArHash, Get-EpsArLevel, Get-EpsArProfileTargets, Get-EpsArChecks, Get-EpsArPlan,
#         New-EpsArProfileBody, New-EpsArStrengthBody, New-EpsArCampaignAfter, Get-EpsArPasskeyRows.
#   ENGINE (Graph): Get-EpsArState, Invoke-EpsArCheck, New-EpsArRequest, Invoke-EpsArDeploy. WEB (SQL + files only): Get-EpsArWebView.

Set-StrictMode -Off

$script:EpsArDir = Join-Path (Split-Path -Parent $PSScriptRoot) 'authreg'
$script:EpsArKind = 'AuthRegistration'
$script:EpsArType = 'authRegistration'
$script:EpsArRight = 'Policy.ReadWrite.AuthenticationMethod'
$script:EpsArCheckSetting = 'AuthRegistration.LastCheck'
$script:EpsArFido2Path = 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/fido2'
$script:EpsArMaxMembers = 5000     # people read per registration group in one check (said on the page when there are more)
$script:EpsArMaxRows = 3000        # passkey rows kept for the page

# ---- PURE ---------------------------------------------------------------------------------------------------------------------
function Get-EpsArBaseline {
    # PURE (file reads). The EPS authentication registration settings as shipped, with the shared definitions filled in (2.1.152
    # merge: ONE device-bound passkey strength and ONE registration-group naming, the same as Conditional Access's - see
    # Get-EpsArSharedDefinitions): .groups = level -> group-name prefix; the strength item's name and combinations.
    # Read on each use (the page / the engine's request), never kept: the file is small, and nothing stays in the web app's memory.
    param([string]$Path = (Join-Path $script:EpsArDir 'eps-auth-baseline.json'))
    $b = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -Depth 50
    $sh = Get-EpsArSharedDefinitions
    $b | Add-Member -NotePropertyName groups -NotePropertyValue ([pscustomobject]$sh.Groups) -Force
    foreach ($it in @($b.items | Where-Object { "$($_.shared)" -eq 'PasskeyDeviceBound' })) {
        if ($sh.StrengthName) { $it.name = $sh.StrengthName }
        if (@($sh.Combinations).Count) { $it.allowedCombinations = @($sh.Combinations) }
    }
    $b
}

function Get-EpsArSharedDefinitions {
    <# PURE (file reads; the shared caches when their modules are loaded). The definitions Authentication registration shares with
       Conditional Access (2.1.152 merge, PASSKEY-1 + AUTHREG-1):
         * the device-bound passkey strength: its name = engine/ca/templates.json authStrengthDefaults.PasskeyDeviceBound (the same
           name Get started and the CA templates use), its combinations and shipped key models = engine/onboarding/defaults.json
           authStrengths.PasskeyDeviceBound (setting CA.PasskeyDeviceBoundAaguids replaces the key models: Get-EpsArDeviceBoundAaGuids)
         * the registration groups: engine/onboarding/groups.json's target groups of role Registration_<Level>_All
           (EPS_Entra_Registration_<Level>_<type>) -> level -> the name prefix EPS_Entra_Registration_<Level>_
       -> @{ StrengthName; Combinations; AaGuids; Groups = [ordered] level -> prefix } #>
    $eng = Split-Path -Parent $PSScriptRoot
    $defs = if (Get-Command Get-EpsOnboardingDefaults -ErrorAction SilentlyContinue) { Get-EpsOnboardingDefaults } else { Get-Content -LiteralPath (Join-Path $eng 'onboarding/defaults.json') -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable }
    $sd = $defs.authStrengths['PasskeyDeviceBound']
    $name = ''
    if (Get-Command Get-EpsCaTemplateCatalog -ErrorAction SilentlyContinue) { $name = "$((Get-EpsCaTemplateCatalog).authStrengthDefaults['PasskeyDeviceBound'])" }
    if (-not $name) {
        # only where the template library is not loaded (a test of this file alone): read the one name, the catalog itself is not kept
        $m = [regex]::Match((Get-Content -LiteralPath (Join-Path $eng 'ca/templates.json') -Raw -Encoding UTF8), '"PasskeyDeviceBound"\s*:\s*"([^"]+)"')
        if ($m.Success) { $name = $m.Groups[1].Value }
    }
    $grp = if (Get-Command Get-EpsGroupDefaults -ErrorAction SilentlyContinue) { Get-EpsGroupDefaults } else { Get-Content -LiteralPath (Join-Path $eng 'onboarding/groups.json') -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable }
    $found = @{}
    foreach ($g in @(@($grp.targetGroups.Dynamic) + @($grp.targetGroups.Assigned) | Where-Object { $_ })) {
        if ("$($g.role)" -match '^Registration_(\w+?)_All$') { $lv = $Matches[1]; if (-not $found.ContainsKey($lv)) { $found[$lv] = ("$($g.name)" -replace '(Dynamic|Assigned)$', '') } }
    }
    $groups = [ordered]@{}
    foreach ($lv in @(@('PasskeyDeviceBound', 'PasskeySynced', 'MFA') + @($found.Keys | Sort-Object) | Select-Object -Unique)) { if ($found.ContainsKey($lv)) { $groups[$lv] = $found[$lv] } }
    @{ StrengthName = $name; Combinations = @($sd.allowedCombinations); AaGuids = @($sd.fido2AllowedAAGUIDs | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() }); Groups = $groups }
}

function Get-EpsArDeviceBoundAaGuids {
    # PURE. The key models (AAGUIDs) of the ONE device-bound passkey strength: setting CA.PasskeyDeviceBoundAaguids (-Setting, as
    # the CA deploy reads it - EPS-OnboardManage.ps1), else the shipped list. The same list the passkey profile of step 1 allows.
    param([string]$Setting = '')
    $own = @("$Setting" -split '[,;\s]+' | Where-Object { $_ -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { $_.ToLowerInvariant() } | Select-Object -Unique)
    if ($own.Count) { return $own }
    @((Get-EpsArSharedDefinitions).AaGuids)
}

function Get-EpsArProven {
    # PURE (a file read). The item keys proven by a live write in a test tenant (a release changes the file; default: none).
    param([string]$Path = (Join-Path $script:EpsArDir 'proven.json'))
    if (-not (Test-Path -LiteralPath $Path)) { return @() }
    try { @((Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json).proven | Where-Object { $_ } | ForEach-Object { "$_" }) } catch { @() }
}

function Get-EpsArHash {
    # PURE. A stable hash of an object as read (compact JSON) - the "as the preview read it" check
    param($InputObject)
    $j = if ($null -eq $InputObject) { 'null' } else { ConvertTo-Json -InputObject $InputObject -Depth 30 -Compress }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($j)) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}

function Get-EpsArLevel {
    # PURE. The registration level a group name stands for (PasskeyDeviceBound | PasskeySynced | MFA) or '' (not a registration group)
    param([string]$Name, $Baseline)
    foreach ($p in $Baseline.groups.PSObject.Properties) { if ("$Name".StartsWith("$($p.Value)", [StringComparison]::OrdinalIgnoreCase)) { return "$($p.Name)" } }
    ''
}

function Test-EpsArGuid { param([string]$Value) "$Value" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' }

function Get-EpsArProfileTargets {
    <# PURE. The targets of each passkey profile: the passkey (FIDO2) settings' includeTargets, each with the profiles it allows
       (allowedPasskeyProfiles; a target that names none uses the default profile). -> @( @{ profileId; targetId; targetType } ) #>
    param($Fido2)
    $def = "$($Fido2.defaultPasskeyProfile)"
    @(foreach ($t in @($Fido2.includeTargets | Where-Object { $_ })) {
        $ids = @($t.allowedPasskeyProfiles | Where-Object { $_ } | ForEach-Object { "$_" })
        if (-not $ids.Count -and $def) { $ids = @($def) }
        foreach ($i in $ids) { [pscustomobject]@{ profileId = $i; targetId = "$($t.id)"; targetType = "$($t.targetType)" } }
    })
}

function Test-EpsArAllowsSynced { param($P) "$($P.passkeyTypes)" -match '(?i)synced' }
function Test-EpsArAttested { param($P) "$($P.attestationEnforcement)" -and "$($P.attestationEnforcement)" -notmatch '(?i)^(disabled|none|notEnforced)$' }

function Get-EpsArChecks {
    <#
      PURE. The checks of the page, each @{ id; level = warning | red | info; text; people = @(names) }:
        a - a passkey profile stores synced while attestation is on (synced has no effect there);
        b - people of a PasskeyDeviceBound registration group are targeted by a profile that allows synced;
        c - the PasskeyDeviceBound authentication strength has no AAGUID list (or there is none);
        d - the registration campaign targets a group that is not a registration group;
        e - people of a PasskeyDeviceBound group are in scope for SMS / voice (passkey auto-enablement) - "may";
        f - people of a PasskeyDeviceBound group with a synced or not attested passkey (red).
      -State: @{ fido2; campaign; strengths; sms; voice; groups = @( @{ id; name; level; members = @(ids) } ); names (id -> name);
               targetMembers (group id -> @(ids)); people (id -> name); passkeys (user id -> @(fido2 methods)) }
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Baseline)
    $out = [System.Collections.Generic.List[object]]::new()
    $nm = { param($id) $n = $State.people["$id"]; if ($n) { "$n" } else { "$id" } }
    $gname = { param($id) $n = $State.names["$id"]; if ($n) { "$n" } elseif ("$id" -eq 'all_users') { 'all users' } else { "$id" } }
    $db = @($State.groups | Where-Object { $_.level -eq 'PasskeyDeviceBound' })
    $dbMembers = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($g in $db) { foreach ($m in @($g.members)) { if ($m) { [void]$dbMembers.Add("$m") } } }
    $inScope = { param($targetId)
        if ("$targetId" -eq 'all_users') { return @($dbMembers) }
        $set = @($State.targetMembers["$targetId"]); @($set | Where-Object { $dbMembers.Contains("$_") }) }
    $profiles = @($State.fido2.passkeyProfiles | Where-Object { $_ })
    # a
    foreach ($p in $profiles) { if ((Test-EpsArAllowsSynced $p) -and (Test-EpsArAttested $p)) { $out.Add([ordered]@{ id = 'a'; level = 'warning'; text = "The passkey profile ""$($p.name)"" allows synced passkeys while attestation is on. With attestation on, only device-bound passkeys are allowed, so synced has no effect - save it with Device-bound only."; people = @() }) } }
    # b
    $tg = @(Get-EpsArProfileTargets -Fido2 $State.fido2)
    foreach ($p in @($profiles | Where-Object { Test-EpsArAllowsSynced $_ })) {
        $hit = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($t in @($tg | Where-Object { $_.profileId -eq "$($p.id)" })) { foreach ($u in (& $inScope $t.targetId)) { [void]$hit.Add("$u") } }
        if ($hit.Count) { $out.Add([ordered]@{ id = 'b'; level = 'warning'; text = "$($hit.Count) person(s) in a PasskeyDeviceBound registration group are targeted by the passkey profile ""$($p.name)"", which allows synced passkeys - they can register a synced passkey."; people = @($hit | Select-Object -First 50 | ForEach-Object { & $nm $_ }) }) }
    }
    # c
    $sn = "$(@($Baseline.items | Where-Object { $_.kind -eq 'authenticationStrength' -and $_.level -eq 'PasskeyDeviceBound' })[0].name)"
    $st = @($State.strengths | Where-Object { "$($_.displayName)" -ieq $sn -or "$($_.displayName)" -match '(?i)passkey ?device ?bound' })
    if (-not $st.Count) { $out.Add([ordered]@{ id = 'c'; level = 'warning'; text = "There is no custom authentication strength for device-bound passkeys (""$sn""). Microsoft has no device-bound choice in an authentication strength; only a custom strength with Passkeys (FIDO2) and an AAGUID list makes the PasskeyDeviceBound policies device-bound."; people = @() }) }
    foreach ($s in $st) {
        $aa = @($s.combinationConfigurations | Where-Object { "$($_.'@odata.type')" -match 'fido2' } | ForEach-Object { @($_.allowedAAGUIDs) } | Where-Object { $_ })
        if (-not $aa.Count) { $out.Add([ordered]@{ id = 'c'; level = 'warning'; text = "The authentication strength ""$($s.displayName)"" has no AAGUID list - any passkey, synced ones too, meets it."; people = @() }) }
    }
    # d
    $regIds = @($State.groups | ForEach-Object { "$($_.id)" })
    foreach ($t in @($State.campaign.includeTargets | Where-Object { $_ })) {
        if ($regIds -notcontains "$($t.id)" -and @($State.waveTargets) -notcontains "$($t.id)".ToLowerInvariant()) { $out.Add([ordered]@{ id = 'd'; level = 'warning'; text = "The registration campaign targets $(& $gname $t.id), which is not one of the registration groups."; people = @() }) }
    }
    # e
    foreach ($mk in 'sms', 'voice') {
        $c = $State.$mk
        if (-not $c -or "$($c.state)" -ne 'enabled') { continue }
        $hit = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($t in @($c.includeTargets | Where-Object { $_ })) { foreach ($u in (& $inScope "$($t.id)")) { [void]$hit.Add("$u") } }
        if ($hit.Count) { $out.Add([ordered]@{ id = 'e'; level = 'warning'; text = "$($hit.Count) person(s) in a PasskeyDeviceBound group are in scope for $(if ($mk -eq 'sms') { 'SMS' } else { 'voice call' }). With passkey auto-enablement, Microsoft may give them a system-managed passkey profile that allows every passkey type."; people = @($hit | Select-Object -First 50 | ForEach-Object { & $nm $_ }) }) }
    }
    # f
    $bad = [System.Collections.Generic.List[string]]::new()
    foreach ($u in $dbMembers) {
        $pk = @($State.passkeys["$u"] | Where-Object { $_ })
        $w = @($pk | Where-Object { "$($_.passkeyType)" -ieq 'synced' -or "$($_.attestationLevel)" -ieq 'notAttested' })
        if ($w.Count) { $bad.Add("$(& $nm $u) ($(@($w | ForEach-Object { "$(if ($_.model) { $_.model } else { $_.displayName }): $($_.passkeyType), $($_.attestationLevel)" }) -join '; '))") }
    }
    if ($bad.Count) { $out.Add([ordered]@{ id = 'f'; level = 'red'; text = "$($bad.Count) person(s) in a PasskeyDeviceBound group have a synced or not attested passkey."; people = @($bad | Select-Object -First 100) }) }
    $out.ToArray()
}

function New-EpsArProfileBody {
    # PURE. A new passkey profile from a baseline item (the AAGUIDs put in) -> [ordered]
    # 2.1.156 (live check 2026-12-18): a NEW profile is sent WITHOUT a client-made id (Graph may refuse one; the deploy reads the profile back by name) - -Id only for the preview's '(new)'
    param([Parameter(Mandatory)]$Item, [string[]]$AaGuids = @(), [string]$Id = '')
    $kr = $Item.keyRestrictions
    $aa = if ("$($kr.aaGuids)" -eq '{{aaguids}}') { @($AaGuids) } else { @($kr.aaGuids | Where-Object { $_ }) }
    $o = [ordered]@{}; if ("$Id".Trim()) { $o.id = $Id }
    $o.name = "$($Item.name)"; $o.passkeyTypes = "$($Item.passkeyTypes)"; $o.attestationEnforcement = "$($Item.attestationEnforcement)"
    $o.keyRestrictions = [ordered]@{ isEnforced = [bool]$kr.isEnforced; enforcementType = "$($kr.enforcementType)"; aaGuids = @($aa | ForEach-Object { "$_".ToLowerInvariant() }) }
    $o
}

function New-EpsArStrengthBody {
    # PURE. A new custom authentication strength + its FIDO2 AAGUID list -> @{ Strength; Combination }
    param([Parameter(Mandatory)]$Item, [string[]]$AaGuids = @())
    @{ Strength = [ordered]@{ displayName = "$($Item.name)"; description = "$($Item.description)"; allowedCombinations = @($Item.allowedCombinations) }
       Combination = [ordered]@{ '@odata.type' = '#microsoft.graph.fido2CombinationConfiguration'; allowedAAGUIDs = @($AaGuids | ForEach-Object { "$_".ToLowerInvariant() }); appliesToCombinations = @('fido2') } }
}
function ConvertTo-EpsArTargetMethod {
    # PURE. 2.1.156 (live check 2026-12-18): Microsoft answers the campaign's targetedAuthenticationMethod as "FIDO2" while EPS wrote "fido2" -
    # compared case-sensitively the read back "differed" after a write that worked, the plan never reached "same" and compliance always showed
    # "differs". ONE spelling on both sides before any hash: fido2 in any case = FIDO2; any other method as read.
    param([string]$Method)
    $m = "$Method".Trim(); if ($m -ieq 'fido2') { 'FIDO2' } else { $m }
}

function New-EpsArCampaignAfter {
    # PURE. The registration campaign after the EPS item: its state, snooze, "required after the snoozes", the include list = the
    # registration groups of the item's levels with their method; the exclusions as read plus the break-glass groups. -> [ordered]
    # 2.1.153 AUTHREG-WAVES-1: -Keep = the include targets the starting / running registration waves bring - kept as read (never taken off by the design)
    param([Parameter(Mandatory)]$Item, $Before, [object[]]$Groups = @(), [object[]]$BreakGlass = @(), [string[]]$Keep = @())
    $inc = @(foreach ($g in @($Groups | Where-Object { $_ })) { $m = @($Item.targets | Where-Object { $_.level -eq $g.level })[0]; if ($m) { [ordered]@{ id = "$($g.id)"; targetType = 'group'; targetedAuthenticationMethod = (ConvertTo-EpsArTargetMethod "$($m.targetedAuthenticationMethod)") } } })
    foreach ($k0 in @($Before.includeTargets | Where-Object { $_ -and @($Keep) -contains "$($_.id)".ToLowerInvariant() })) { if (-not @($inc | Where-Object { "$($_.id)" -ieq "$($k0.id)" }).Count) { $inc += [ordered]@{ id = "$($k0.id)"; targetType = "$($k0.targetType)"; targetedAuthenticationMethod = (ConvertTo-EpsArTargetMethod "$($k0.targetedAuthenticationMethod)") } } }
    $exc = [System.Collections.Generic.List[object]]::new(); foreach ($x in @($Before.excludeTargets | Where-Object { $_ })) { $exc.Add([ordered]@{ id = "$($x.id)"; targetType = "$($x.targetType)" }) }
    foreach ($bg in @($BreakGlass | Where-Object { $_ })) { if (-not @($exc | Where-Object { $_.id -eq "$($bg.id)" }).Count) { $exc.Add([ordered]@{ id = "$($bg.id)"; targetType = 'group' }) } }
    [ordered]@{ state = "$($Item.state)"; snoozeDurationInDays = [int]$Item.snoozeDurationInDays; enforceRegistrationAfterAllowedSnoozes = [bool]$Item.enforceRegistrationAfterAllowedSnoozes; excludeTargets = @($exc); includeTargets = @($inc) }
}

function ConvertTo-EpsArCampaignNow {
    # PURE. The campaign as read, in the shape New-EpsArCampaignAfter makes (to tell "same")
    param($Campaign)
    [ordered]@{ state = "$($Campaign.state)"; snoozeDurationInDays = [int]$Campaign.snoozeDurationInDays; enforceRegistrationAfterAllowedSnoozes = [bool]$Campaign.enforceRegistrationAfterAllowedSnoozes
        excludeTargets = @($Campaign.excludeTargets | Where-Object { $_ } | ForEach-Object { [ordered]@{ id = "$($_.id)"; targetType = "$($_.targetType)" } })
        includeTargets = @($Campaign.includeTargets | Where-Object { $_ } | ForEach-Object { [ordered]@{ id = "$($_.id)"; targetType = "$($_.targetType)"; targetedAuthenticationMethod = (ConvertTo-EpsArTargetMethod "$($_.targetedAuthenticationMethod)") } }) }
}

function ConvertFrom-EpsArExpected {
    # PURE. "campaign:<hash>,tap:<hash>,switch-broad:<hash>" -> @{ key = hash }
    param([string]$Text)
    $h = @{}; foreach ($p in @("$Text" -split ',' | Where-Object { $_ -match '^[a-z0-9-]{1,40}:[0-9a-f]{64}$' })) { $k, $v = $p -split ':', 2; $h[$k] = $v }; $h
}

function Get-EpsArConfirmText {
    # PURE. The named confirm the switch needs when people would lose a synced passkey (typed by the operator, exact)
    param([int]$Count) "remove synced for $Count people"
}

function Get-EpsArSwitchTargets {
    <# PURE. The switch: each broad target (All users) whose profiles allow synced -> @( @{ id; before = @(ids); after = @(ids) } ).
       After = its device-bound profiles only; none left = -ReplaceId (EPS PasskeyDeviceBound). A target with no list uses the default profile. #>
    param($Fido2, [string[]]$Broad = @('all_users'), [string]$ReplaceId)
    $prof = @{}; foreach ($p in @($Fido2.passkeyProfiles | Where-Object { $_ })) { $prof["$($p.id)"] = $p }
    @(foreach ($t in @($Fido2.includeTargets | Where-Object { $_ -and $Broad -contains "$($_.id)" })) {
        $ids = @($t.allowedPasskeyProfiles | Where-Object { $_ } | ForEach-Object { "$_" }); $implicit = $false
        if (-not $ids.Count -and "$($Fido2.defaultPasskeyProfile)") { $ids = @("$($Fido2.defaultPasskeyProfile)"); $implicit = $true }
        $sync = @($ids | Where-Object { $prof[$_] -and (Test-EpsArAllowsSynced $prof[$_]) })
        if (-not $sync.Count) { continue }
        $keep = @($ids | Where-Object { $sync -notcontains $_ })
        if (-not $keep.Count -and $ReplaceId) { $keep = @($ReplaceId) }
        [pscustomobject]@{ id = "$($t.id)"; before = @($(if ($implicit) { @() } else { $ids })); after = @($keep); synced = @($sync | ForEach-Object { "$($prof[$_].name)" }) }
    })
}

function Get-EpsArPlan {
    <#
      PURE. What applying -Picked (item keys) would do, per item, in step order:
        create  - made / added (new objects, new targets);   skip - an "EPS ..." object of this name is there (never overwritten);
        change  - a one-per-tenant object (campaign, Temporary Access Pass defaults) or the switch / its way back - before / after;
        same    - already as the design sets it;
        blocked - not done, with the reason (not proven yet, no AAGUID list, not read, a method off, a group already a target with other
                  profiles, the EPS profile not there and not made in this change, people who would lose a synced passkey and no confirm).
      -State as Get-EpsArChecks. -AaGuids: the list the operator confirmed. -Confirm: the switch's named confirm. -UndoFrom: the switch
      change to put back (its report row: before / after per target).
    #>
    param([Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)]$State, [string[]]$Picked = @(), [string[]]$AaGuids = @(), [string[]]$Proven = @(), [string]$Confirm = '', $UndoFrom = $null)
    $pfx = "$($Baseline.prefix)"
    $aa = @($AaGuids | Where-Object { Test-EpsArGuid $_ })
    $rows = [System.Collections.Generic.List[object]]::new()
    $willMake = @{}   # EPS profile names made in this change (step 1) -> '(new)'
    $profId = { param($name) $p = @($State.fido2.passkeyProfiles | Where-Object { "$($_.name)" -ieq $name })[0]; if ($p) { "$($p.id)" } elseif ($willMake.ContainsKey($name)) { '(new)' } else { '' } }
    $bg = @($State.breakGlass | Where-Object { $_ })
    foreach ($it in @($Baseline.items | Where-Object { $Picked -contains "$($_.key)" } | Sort-Object @{ Expression = { [int]$_.step } }, @{ Expression = { "$($_.key)" } })) {
        $r = [ordered]@{ key = "$($it.key)"; step = [int]$it.step; kind = "$($it.kind)"; name = "$($it.name)"; action = 'create'; reason = ''; notes = @(); before = $null; after = $null; expected = ''; people = @() }
        if ($it.kind -in 'passkeyProfile', 'authenticationStrength' -and -not "$($it.shared)" -and -not "$($it.name)".StartsWith($pfx, [StringComparison]::Ordinal)) { $r.action = 'blocked'; $r.reason = "not an ""$pfx..."" name - Entra Policy Suite creates only its own objects" }
        elseif ($it.verifyBeforeDeploy -eq $true -and $Proven -notcontains "$($it.key)") { $r.action = 'blocked'; $r.reason = 'not proven in a test tenant yet - it is offered once a release marks it proven' }
        $needAa = (ConvertTo-Json -InputObject $it -Depth 10 -Compress) -match '\{\{aaguids\}\}'
        $fidoOk = { if (-not $State.fido2) { $r.action = 'blocked'; $r.reason = 'the passkey (FIDO2) settings were not read'; return $false }; if ("$($State.fido2.state)" -ne 'enabled') { $r.action = 'blocked'; $r.reason = 'passkeys (FIDO2) are off in this tenant - turn them on in Entra first; Entra Policy Suite never changes it'; return $false }; $true }
        switch ("$($it.kind)") {
            'passkeyProfile' {
                if ($r.action -ne 'create') { break }
                if (-not (& $fidoOk)) { break }
                $ex = @($State.fido2.passkeyProfiles | Where-Object { "$($_.name)" -ieq "$($it.name)" })[0]
                if ($ex) { $r.action = 'skip'; $r.reason = 'a passkey profile with this name is there already - it is never overwritten'; break }
                if ($needAa -and -not $aa.Count) { $r.action = 'blocked'; $r.reason = 'no key models (AAGUIDs) - set them in Settings: Device-bound passkeys: allowed key models'; break }
                $r.after = [ordered]@{ profile = (New-EpsArProfileBody -Item $it -AaGuids $aa -Id '(new)') }
                $willMake["$($it.name)"] = '(new)'
                $r.notes += 'a new profile only - no target yet (step 2 adds them)'
                if (-not @($State.fido2.passkeyProfiles | Where-Object { $_ }).Count) { $r.notes += 'this turns passkey profiles on in this tenant - Microsoft does not let them be turned off again' }
            }
            'authenticationStrength' {
                if ($r.action -ne 'create') { break }
                if ($null -eq $State.strengths) { $r.action = 'blocked'; $r.reason = 'the authentication strengths were not read'; break }
                $ex = @($State.strengths | Where-Object { "$($_.displayName)" -ieq "$($it.name)" })[0]
                if ($ex) { $r.action = 'skip'; $r.reason = 'an authentication strength with this name is there already - it is never overwritten'; break }
                if ($needAa -and -not $aa.Count) { $r.action = 'blocked'; $r.reason = 'no key models (AAGUIDs) - set them in Settings: Device-bound passkeys: allowed key models'; break }
                $b = New-EpsArStrengthBody -Item $it -AaGuids $aa; $r.after = [ordered]@{ strength = $b.Strength; aaGuids = @($b.Combination.allowedAAGUIDs) }
            }
            'profileTargets' {
                if ($r.action -ne 'create') { break }
                if (-not (& $fidoOk)) { break }
                $add = [System.Collections.Generic.List[object]]::new(); $why = [System.Collections.Generic.List[string]]::new()
                foreach ($ts in @($it.targets)) {
                    $pid1 = & $profId "$($ts.profile)"
                    if (-not $pid1) { $why.Add("$($ts.profile) is not there - create it first (step 1)"); continue }
                    $gs = @(@($State.groups | Where-Object { $_.level -eq "$($ts.level)" }) + @(if ($ts.breakGlass -eq $true) { $bg }))
                    if (-not @($State.groups | Where-Object { $_.level -eq "$($ts.level)" }).Count) { $why.Add("no $($ts.level) registration group was read - create the groups first"); continue }
                    foreach ($g in $gs) {
                        $cur = @($State.fido2.includeTargets | Where-Object { "$($_.id)" -eq "$($g.id)" })[0]
                        if (-not $cur) { $add.Add([ordered]@{ id = "$($g.id)"; name = "$($g.name)"; profile = "$($ts.profile)"; profileId = $pid1 }); continue }
                        if (@($cur.allowedPasskeyProfiles) -contains $pid1) { continue }
                        $why.Add("$($g.name) is a target already with other profiles - change it in Entra; Entra Policy Suite never changes a target it did not add")
                    }
                }
                if ($why.Count) { $r.action = 'blocked'; $r.reason = ($why -join '; '); break }
                if (-not $add.Count) { $r.action = 'same'; $r.reason = 'every registration group is a target of its EPS profile already'; break }
                $r.after = [ordered]@{ add = @($add) }
            }
            'authenticatorTargets' {
                if ($r.action -ne 'create') { break }
                if (-not $State.authenticator) { $r.action = 'blocked'; $r.reason = 'the Microsoft Authenticator method was not read'; break }
                if ("$($State.authenticator.state)" -ne 'enabled') { $r.action = 'blocked'; $r.reason = 'the Microsoft Authenticator method is off - Entra Policy Suite never turns a method on'; break }
                $gs = @($State.groups | Where-Object { @($it.levels) -contains $_.level })
                if (-not $gs.Count) { $r.action = 'blocked'; $r.reason = 'no registration group was read - create the groups first'; break }
                $all = @($State.authenticator.includeTargets | Where-Object { "$($_.id)" -eq 'all_users' }).Count
                $add = @($gs | Where-Object { $g = $_; -not @($State.authenticator.includeTargets | Where-Object { "$($_.id)" -eq "$($g.id)" }).Count })
                if (-not $add.Count) { $r.action = 'same'; $r.reason = 'the registration groups are targets of the Authenticator method already'; break }
                if ($all) { $r.notes += 'All users is a target already, so everyone has it - the groups are added so the design holds when All users is taken off' }
                $r.after = [ordered]@{ add = @($add | ForEach-Object { [ordered]@{ id = "$($_.id)"; name = "$($_.name)" } }) }
            }
            'registrationCampaign' {
                if ($r.action -ne 'create') { break }
                $r.action = 'change'
                if (-not $State.campaignRead) { $r.action = 'blocked'; $r.reason = 'the registration campaign was not read'; break }
                if (-not @($State.groups | Where-Object { @($it.targets | ForEach-Object { $_.level }) -contains $_.level }).Count) { $r.action = 'blocked'; $r.reason = 'no passkey registration group was read - create the groups first'; break }
                $r.before = $State.campaign; $r.expected = Get-EpsArHash $State.campaign
                $r.after = New-EpsArCampaignAfter -Item $it -Before $State.campaign -Groups @($State.groups) -BreakGlass $bg -Keep @($State.waveTargets)
                if ((Get-EpsArHash (ConvertTo-EpsArCampaignNow $State.campaign)) -eq (Get-EpsArHash $r.after)) { $r.action = 'same'; $r.reason = 'the campaign is already as the design sets it' }
                else { $r.notes += 'one campaign per tenant: its state, snooze and include list change; who is left out stays, the break-glass groups are added to it' }
            }
            'tapPolicy' {
                if ($r.action -ne 'create') { break }
                $r.action = 'change'
                if (-not $State.tap) { $r.action = 'blocked'; $r.reason = 'the Temporary Access Pass method was not read'; break }
                $t = $State.tap; $r.before = [ordered]@{ state = "$($t.state)"; isUsableOnce = [bool]$t.isUsableOnce; defaultLifetimeInMinutes = [int]$t.defaultLifetimeInMinutes; minimumLifetimeInMinutes = [int]$t.minimumLifetimeInMinutes; maximumLifetimeInMinutes = [int]$t.maximumLifetimeInMinutes }
                $r.expected = Get-EpsArHash $State.tap
                $dl = [int]$it.defaultLifetimeInMinutes
                if (([int]$t.minimumLifetimeInMinutes -and $dl -lt [int]$t.minimumLifetimeInMinutes) -or ([int]$t.maximumLifetimeInMinutes -and $dl -gt [int]$t.maximumLifetimeInMinutes)) { $r.action = 'blocked'; $r.reason = "$dl minutes is outside the tenant's lifetime ($($t.minimumLifetimeInMinutes) to $($t.maximumLifetimeInMinutes) minutes) - Entra Policy Suite does not change the limits"; break }
                $r.after = [ordered]@{ isUsableOnce = [bool]$it.isUsableOnce; defaultLifetimeInMinutes = $dl }
                if ([bool]$t.isUsableOnce -eq [bool]$it.isUsableOnce -and [int]$t.defaultLifetimeInMinutes -eq $dl) { $r.action = 'same'; $r.reason = 'the Temporary Access Pass defaults are as the design sets them' }
                if ("$($t.state)" -ne 'enabled') { $r.notes += 'the Temporary Access Pass is off in this tenant - Entra Policy Suite does not turn it on' }
            }
            'switchBroad' {
                if ($r.action -ne 'create') { break }
                if (-not (& $fidoOk)) { break }
                $rid = & $profId "$($it.replaceWith)"
                $sw = @(Get-EpsArSwitchTargets -Fido2 $State.fido2 -Broad @($it.broadTargets) -ReplaceId $rid)
                if (-not $sw.Count) { $r.action = 'same'; $r.reason = 'no broad target has a profile that allows synced passkeys'; break }
                if (@($sw | Where-Object { -not @($_.after).Count -or @($_.after) -contains '(new)' }).Count) { $r.action = 'blocked'; $r.reason = "$($it.replaceWith) must be there first (step 1, in an earlier change)"; break }
                $r.action = 'change'; $r.expected = Get-EpsArHash @($State.fido2.includeTargets); $r.before = @($sw | ForEach-Object { [ordered]@{ id = $_.id; profiles = @($_.before) } }); $r.after = @($sw | ForEach-Object { [ordered]@{ id = $_.id; profiles = @($_.after) } })
                $r.notes += "takes off: $((@($sw | ForEach-Object { $_.synced }) | Select-Object -Unique) -join ', ')"
                $lose = @($State.syncedOutside | Where-Object { $_ })
                $r.people = @($lose | Select-Object -First 500 | ForEach-Object { "$($_.user)" })
                $nLose = if ($State.stored) { [int]$State.syncedOutsideCount } else { $lose.Count }   # SCALE-OUT-1: the list is a page, the number is everybody
                $need = Get-EpsArConfirmText -Count $nLose
                if (-not $State.syncedRead) { if ($Confirm -cne (Get-EpsArConfirmText -Count -1)) { $r.action = 'blocked'; $r.reason = "the people with a synced passkey could not all be read - type ""$(Get-EpsArConfirmText -Count -1)"" to go on anyway" } }
                elseif ($nLose -and $Confirm -cne $need) { $r.action = 'blocked'; $r.reason = "$nLose person(s) with a synced passkey are not in a PasskeySynced group and can no longer sign in with it - add them to a PasskeySynced group, or type ""$need"" to go on" }
            }
            'switchUndo' {
                if ($r.action -ne 'create') { break }
                if (-not (& $fidoOk)) { break }
                if (-not $UndoFrom -or -not @($UndoFrom.before).Count) { $r.action = 'blocked'; $r.reason = 'no applied switch to put back'; break }
                $back = [System.Collections.Generic.List[object]]::new(); $left = [System.Collections.Generic.List[string]]::new()
                foreach ($b0 in @($UndoFrom.before)) {
                    $a0 = @($UndoFrom.after | Where-Object { "$($_.id)" -eq "$($b0.id)" })[0]
                    $cur = @($State.fido2.includeTargets | Where-Object { "$($_.id)" -eq "$($b0.id)" })[0]
                    if ($cur -and $a0 -and ((@($cur.allowedPasskeyProfiles) | Sort-Object) -join ',') -eq ((@($a0.profiles) | Sort-Object) -join ',')) { $back.Add([ordered]@{ id = "$($b0.id)"; profiles = @($b0.profiles) }) }
                    else { $left.Add("$($b0.id): changed since the switch - left as it is") }
                }
                if (-not $back.Count) { $r.action = 'blocked'; $r.reason = "nothing to put back: $($left -join '; ')"; break }
                $r.action = 'change'; $r.expected = Get-EpsArHash @($State.fido2.includeTargets); $r.before = @($UndoFrom.after); $r.after = @($back); if ($left.Count) { $r.notes += @($left) }
            }
            default { $r.action = 'blocked'; $r.reason = "unknown kind $($it.kind)" }
        }
        $rows.Add([pscustomobject]$r)
    }
    $rows.ToArray()
}

function Get-EpsArCompliance {
    <# PURE. The tenant against the target design, item by item: @( @{ item; status = matches | differs | missing | warning; detail } ). #>
    param([Parameter(Mandatory)]$Baseline, [Parameter(Mandatory)]$State)
    $out = [System.Collections.Generic.List[object]]::new()
    $add = { param($i, $s, $d) $out.Add([ordered]@{ item = $i; status = $s; detail = $d }) }
    $prof = @($State.fido2.passkeyProfiles | Where-Object { $_ })
    foreach ($it in @($Baseline.items | Where-Object { $_.kind -eq 'passkeyProfile' })) {
        $p = @($prof | Where-Object { "$($_.name)" -ieq "$($it.name)" })[0]
        if (-not $p) { & $add $it.name 'missing' 'not there - step 1 creates it'; continue }
        $ok = "$($p.passkeyTypes)" -eq "$($it.passkeyTypes)" -and ((Test-EpsArAttested $p) -eq ("$($it.attestationEnforcement)" -ne 'disabled'))
        & $add $it.name $(if ($ok) { 'matches' } else { 'differs' }) "types $($p.passkeyTypes), attestation $($p.attestationEnforcement)"
    }
    foreach ($it in @($Baseline.items | Where-Object { $_.kind -eq 'authenticationStrength' })) {
        $s = @($State.strengths | Where-Object { "$($_.displayName)" -ieq "$($it.name)" })[0]
        if (-not $s) { & $add $it.name 'missing' 'not there - step 1 creates it'; continue }
        $aa = @($s.combinationConfigurations | Where-Object { "$($_.'@odata.type')" -match 'fido2' } | ForEach-Object { @($_.allowedAAGUIDs) } | Where-Object { $_ })
        & $add $it.name $(if ($aa.Count) { 'matches' } else { 'differs' }) $(if ($aa.Count) { "$($aa.Count) AAGUID(s)" } else { 'no AAGUID list - any passkey meets it' })
    }
    $pt = @($Baseline.items | Where-Object { $_.kind -eq 'profileTargets' })[0]
    if ($pt) { foreach ($ts in @($pt.targets)) {
        $p = @($prof | Where-Object { "$($_.name)" -ieq "$($ts.profile)" })[0]
        $gs = @($State.groups | Where-Object { $_.level -eq "$($ts.level)" })
        if (-not $gs.Count) { & $add "$($ts.level) groups -> $($ts.profile)" 'missing' 'no registration group read'; continue }
        $okG = @($gs | Where-Object { $g = $_; $p -and @(@($State.fido2.includeTargets | Where-Object { "$($_.id)" -eq "$($g.id)" })[0].allowedPasskeyProfiles) -contains "$($p.id)" })
        & $add "$($ts.level) groups -> $($ts.profile)" $(if ($okG.Count -eq $gs.Count) { 'matches' } elseif ($okG.Count) { 'differs' } else { 'missing' }) "$($okG.Count) of $($gs.Count) group(s) target it"
    } }
    $au = $State.authenticator
    $ag = @($State.groups)
    if (-not $au) { & $add 'Microsoft Authenticator: the registration groups' 'warning' 'not read' }
    else { $in = @($ag | Where-Object { $g = $_; @($au.includeTargets | Where-Object { "$($_.id)" -eq "$($g.id)" }).Count }); & $add 'Microsoft Authenticator: the registration groups' $(if ("$($au.state)" -ne 'enabled') { 'differs' } elseif ($ag.Count -and $in.Count -eq $ag.Count) { 'matches' } elseif ($in.Count) { 'differs' } else { 'missing' }) "method $($au.state); $($in.Count) of $($ag.Count) registration group(s) targeted" }
    $ci = @($Baseline.items | Where-Object { $_.kind -eq 'registrationCampaign' })[0]
    if ($ci -and $State.campaignRead) { $want = New-EpsArCampaignAfter -Item $ci -Before $State.campaign -Groups @($State.groups) -BreakGlass @($State.breakGlass) -Keep @($State.waveTargets); & $add 'Registration campaign: passkeys' $(if ((Get-EpsArHash (ConvertTo-EpsArCampaignNow $State.campaign)) -eq (Get-EpsArHash $want)) { 'matches' } else { 'differs' }) "state $($State.campaign.state), snooze $($State.campaign.snoozeDurationInDays) day(s), $(@($State.campaign.includeTargets).Count) target(s)" }
    $ti = @($Baseline.items | Where-Object { $_.kind -eq 'tapPolicy' })[0]
    if ($ti -and $State.tap) { & $add 'Temporary Access Pass: usable once, 1 hour' $(if ([bool]$State.tap.isUsableOnce -eq [bool]$ti.isUsableOnce -and [int]$State.tap.defaultLifetimeInMinutes -eq [int]$ti.defaultLifetimeInMinutes) { 'matches' } else { 'differs' }) "state $($State.tap.state), usable once $([bool]$State.tap.isUsableOnce), $($State.tap.defaultLifetimeInMinutes) minutes" }
    $si = @($Baseline.items | Where-Object { $_.kind -eq 'switchBroad' })[0]
    if ($si -and $State.fido2) { $sw = @(Get-EpsArSwitchTargets -Fido2 $State.fido2 -Broad @($si.broadTargets) -ReplaceId 'x'); & $add 'All users: no profile that allows synced' $(if ($sw.Count) { 'differs' } else { 'matches' }) $(if ($sw.Count) { "All users allows: $(@($sw | ForEach-Object { $_.synced }) -join ', ')" } else { 'only device-bound profiles' }) }
    foreach ($l in @(Get-EpsArLegacyProfiles -Baseline $Baseline -Fido2 $State.fido2)) { & $add "Legacy profile: $($l.name)" $(if ($l.targeted) { 'differs' } else { 'warning' }) $l.advice }
    foreach ($mk in 'sms', 'voice') { if ("$($State.$mk.state)" -eq 'enabled' -and @($State.$mk.includeTargets).Count) { & $add "$(if ($mk -eq 'sms') { 'SMS' } else { 'Voice call' }) is on" 'warning' 'people in a passkey group in its scope may get a passkey profile that allows every type (auto-enablement) - shown, never changed' } }
    $out.ToArray()
}

function Get-EpsArLegacyProfiles {
    # PURE. Step 4: the passkey profiles that are not EPS's - each with whether a target still uses it and the advice (never deleted by EPS)
    param($Baseline, $Fido2)
    $tg = @(Get-EpsArProfileTargets -Fido2 $Fido2)
    @($Fido2.passkeyProfiles | Where-Object { $_ -and -not "$($_.name)".StartsWith("$($Baseline.prefix)", [StringComparison]::Ordinal) } | ForEach-Object {
        $p = $_; $used = @($tg | Where-Object { $_.profileId -eq "$($p.id)" }).Count
        $move = if (Test-EpsArAllowsSynced $p) { 'EPS PasskeySynced (for the people who need iOS / Android passkeys) or EPS PasskeyDeviceBound' } else { 'EPS PasskeyDeviceBound' }
        [ordered]@{ id = "$($p.id)"; name = "$($p.name)"; targeted = [bool]$used; isDefault = ("$($p.id)" -eq "$($Fido2.defaultPasskeyProfile)")
            advice = $(if ($used) { "legacy - recommendation: move its people to $move, then retire it in Entra (Entra Policy Suite never deletes it)" } else { "no longer targeted - recommendation: retire it in Entra (Entra Policy Suite never deletes it)$(if ("$($p.id)" -eq "$($Fido2.defaultPasskeyProfile)") { '; it is the default profile, which Microsoft keeps' })" }) }
    })
}

function Get-EpsArPasskeyRows {
    # PURE. The passkey rows for the page: per registration group member, each passkey (passkeyType, attestationLevel, aaGuid, model)
    param([object[]]$Groups = @(), [hashtable]$Passkeys = @{}, [hashtable]$People = @{}, [int]$Max = $script:EpsArMaxRows)
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @($Groups | Where-Object { $_ })) {
        foreach ($u in @($g.members)) {
            if ($rows.Count -ge $Max) { break }
            $pk = @($Passkeys["$u"] | Where-Object { $_ })
            $who = "$(if ($People["$u"]) { $People["$u"] } else { $u })"
            if (-not $pk.Count) { $rows.Add([ordered]@{ group = "$($g.name)"; level = "$($g.level)"; userId = "$u"; user = $who; passkeyType = ''; attestationLevel = ''; aaGuid = ''; model = ''; flag = $(if ($g.level -eq 'MFA') { '' } else { 'none' }) }); continue }
            foreach ($m in $pk) {
                $flag = if ($g.level -eq 'PasskeyDeviceBound' -and ("$($m.passkeyType)" -ieq 'synced' -or "$($m.attestationLevel)" -ieq 'notAttested')) { 'red' } else { '' }
                $rows.Add([ordered]@{ group = "$($g.name)"; level = "$($g.level)"; userId = "$u"; user = $who; passkeyType = "$($m.passkeyType)"; attestationLevel = "$($m.attestationLevel)"; aaGuid = "$($m.aaGuid)"; model = "$($m.model)"; flag = $flag })
            }
        }
    }
    $rows.ToArray()
}

function Get-EpsArRollout {
    <# PURE. The rollout per registration group (owner 2026-12-18 "yes"): members, with a device-bound passkey, with a synced passkey,
       with none (in an MFA group: only MFA), passkeys not read; and who is missing (no passkey yet, in a passkey group). A wave is a set of
       people whose tag moved from the MFA value to a passkey value - they show in the passkey group of their new value. #>
    param([object[]]$Groups = @(), [hashtable]$Passkeys = @{}, [hashtable]$People = @{}, [int]$MaxMissing = 2000)
    $rows = [System.Collections.Generic.List[object]]::new(); $miss = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @($Groups | Where-Object { $_ })) {
        $c = [ordered]@{ group = "$($g.name)"; level = "$($g.level)"; members = 0; deviceBound = 0; synced = 0; none = 0; notRead = 0 }
        foreach ($u in @($g.members | Where-Object { $_ })) {
            $c.members++
            if (-not $Passkeys.ContainsKey("$u")) { $c.notRead++; continue }
            $pk = @($Passkeys["$u"] | Where-Object { $_ })
            if (@($pk | Where-Object { "$($_.passkeyType)" -ieq 'deviceBound' }).Count) { $c.deviceBound++ }
            if (@($pk | Where-Object { "$($_.passkeyType)" -ieq 'synced' }).Count) { $c.synced++ }
            if (-not $pk.Count) { $c.none++; if ($g.level -ne 'MFA' -and $miss.Count -lt $MaxMissing) { $miss.Add([ordered]@{ group = "$($g.name)"; level = "$($g.level)"; userId = "$u"; user = "$(if ($People["$u"]) { $People["$u"] } else { $u })" }) } }
        }
        $rows.Add($c)
    }
    @{ Groups = $rows.ToArray(); Missing = $miss.ToArray() }
}

# ---- ENGINE (Graph READ) --------------------------------------------------------------------------------------------------------
function Get-EpsArGraphError { param($ErrorRecord) ((("$($ErrorRecord.Exception.Message)") -split '->')[-1]).Trim() }

function Get-EpsArState {
    <# ENGINE (Graph READ, beta). The passkey (FIDO2) settings, the registration campaign, SMS / voice, the custom authentication strengths,
       the registration groups (by name) and - with -Members - their people, the members of the groups the checks need and each
       member's passkeys (users/{id}/authentication/fido2Methods, in $batch). Each part that fails = not read, said, never guessed. #>
    param([Parameter(Mandatory)]$Baseline, [switch]$Members, [string]$ConnectionString = '')   # -ConnectionString: SCALE-OUT-1, the people go to SQL
    $s = @{ fido2 = $null; campaign = $null; campaignRead = $false; strengths = $null; sms = $null; voice = $null; authenticator = $null; tap = $null; breakGlass = @(); groups = @(); names = @{}; targetMembers = @{}; people = @{}; tags = @{}; passkeys = @{}
        syncedOutside = @(); syncedRead = $false; unread = [System.Collections.Generic.List[string]]::new(); capped = [System.Collections.Generic.List[string]]::new() }
    $wave = "$(if ($Baseline.waveTagAttribute) { $Baseline.waveTagAttribute } else { 'extensionAttribute7' })"
    try { $s.fido2 = Invoke-EpsGraph -Path $script:EpsArFido2Path } catch { $s.unread.Add("passkey (FIDO2) settings: $(Get-EpsArGraphError $_)") }
    try { $s.authenticator = Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/microsoftAuthenticator' } catch { $s.unread.Add("Microsoft Authenticator: $(Get-EpsArGraphError $_)") }
    try { $s.tap = Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/temporaryAccessPass' } catch { $s.unread.Add("Temporary Access Pass: $(Get-EpsArGraphError $_)") }
    if ("$($Baseline.breakGlassPrefix)") {
        try { $f0 = [uri]::EscapeDataString("startswith(displayName,'$("$($Baseline.breakGlassPrefix)".Replace("'", "''"))')"); $s.breakGlass = @(Invoke-EpsGraph -Path "groups?`$filter=$f0&`$select=id,displayName" -All | ForEach-Object { [pscustomobject]@{ id = "$($_.id)"; name = "$($_.displayName)" } }); foreach ($x in $s.breakGlass) { $s.names[$x.id] = $x.name } }
        catch { $s.unread.Add("break-glass groups: $(Get-EpsArGraphError $_)") }
    }
    try { $amp = Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy'; $s.campaign = $amp.registrationEnforcement.authenticationMethodsRegistrationCampaign; $s.campaignRead = $true } catch { $s.unread.Add("registration campaign: $(Get-EpsArGraphError $_)") }
    foreach ($mk in 'sms', 'voice') { try { $s.$mk = Invoke-EpsGraph -Path "policies/authenticationMethodsPolicy/authenticationMethodConfigurations/$mk" } catch { $s.unread.Add("$($mk): $(Get-EpsArGraphError $_)") } }
    try {
        $st = @(Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies?`$filter=policyType eq 'custom'" -All)
        foreach ($x in $st) { $cc = @(try { Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies/$($x.id)/combinationConfigurations" -All } catch { @() }); $x | Add-Member -NotePropertyName combinationConfigurations -NotePropertyValue @($cc) -Force }
        $s.strengths = @($st)
    } catch { $s.unread.Add("authentication strengths: $(Get-EpsArGraphError $_)") }
    $gs = [System.Collections.Generic.List[object]]::new()
    foreach ($p in $Baseline.groups.PSObject.Properties) {
        try {
            $f = [uri]::EscapeDataString("startswith(displayName,'$("$($p.Value)".Replace("'", "''"))')")
            foreach ($g in @(Invoke-EpsGraph -Path "groups?`$filter=$f&`$select=id,displayName" -All)) { $gs.Add([pscustomobject]@{ id = "$($g.id)"; name = "$($g.displayName)"; level = "$($p.Name)"; members = @(); capped = $false }); $s.names["$($g.id)"] = "$($g.displayName)" }
        } catch { $s.unread.Add("groups $($p.Value)*: $(Get-EpsArGraphError $_)") }
    }
    $s.groups = $gs.ToArray()
    # the names of the other groups the page shows (campaign / profile / SMS / voice targets)
    $other = @(@($s.campaign.includeTargets) + @($s.campaign.excludeTargets) + @($s.fido2.includeTargets) + @($s.sms.includeTargets) + @($s.voice.includeTargets) | Where-Object { $_ -and (Test-EpsArGuid "$($_.id)") } | ForEach-Object { "$($_.id)" } | Select-Object -Unique)
    foreach ($id in @($other | Where-Object { -not $s.names.ContainsKey($_) })) { try { $s.names[$id] = "$((Invoke-EpsGraph -Path "groups/$($id)?`$select=id,displayName").displayName)" } catch { $s.names[$id] = $id } }
    if (-not $Members) { return $s }
    if ($ConnectionString -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Registration')) { return (Complete-EpsArStoredState -ConnectionString $ConnectionString -State $s -TagAttribute $wave) }
    $readMembers = { param($gid)
        $ids = [System.Collections.Generic.List[string]]::new()
        foreach ($u in @(Invoke-EpsGraph -Path "groups/$gid/transitiveMembers/microsoft.graph.user?`$select=id,displayName,userPrincipalName,onPremisesExtensionAttributes&`$top=999" -All -Eventual -MaxItems ($script:EpsArMaxMembers + 1))) {
            if ($ids.Count -ge $script:EpsArMaxMembers) { $s.capped.Add("$($s.names[$gid])"); break }
            $ids.Add("$($u.id)"); if (-not $s.people.ContainsKey("$($u.id)")) { $s.people["$($u.id)"] = "$(if ($u.displayName) { $u.displayName } else { $u.userPrincipalName })" }
            $tv = "$($u.onPremisesExtensionAttributes.$wave)"; if ($tv) { $s.tags["$($u.id)"] = $tv }   # the wave: the tag value EPS writes
        }
        , $ids.ToArray() }
    foreach ($g in $s.groups) { try { $g.members = & $readMembers $g.id } catch { $s.unread.Add("members of $($g.name): $(Get-EpsArGraphError $_)") } }
    # the members of the groups a profile allowing synced, or SMS / voice, targets (for checks b and e)
    $need = @(@(Get-EpsArProfileTargets -Fido2 $s.fido2 | Where-Object { $pid0 = $_.profileId; @($s.fido2.passkeyProfiles | Where-Object { "$($_.id)" -eq $pid0 -and (Test-EpsArAllowsSynced $_) }).Count } | ForEach-Object { $_.targetId }) +
        @(foreach ($mk in 'sms', 'voice') { if ("$($s.$mk.state)" -eq 'enabled') { @($s.$mk.includeTargets | ForEach-Object { "$($_.id)" }) } }) | Where-Object { Test-EpsArGuid $_ } | Select-Object -Unique)
    foreach ($id in $need) { $reg = @($s.groups | Where-Object { $_.id -eq $id })[0]; if ($reg) { $s.targetMembers[$id] = @($reg.members); continue }; try { $s.targetMembers[$id] = & $readMembers $id } catch { $s.unread.Add("members of $($s.names[$id]): $(Get-EpsArGraphError $_)") } }
    # the passkeys of the registration group members: ONE $batch read (the sign-in methods job's reader), never a call per person in a loop
    $users = @($s.groups | ForEach-Object { @($_.members) } | Where-Object { $_ } | Select-Object -Unique)
    if ($users.Count) {
        if (-not (Get-Command Invoke-EpsGraphBatchWaves -ErrorAction SilentlyContinue)) { $s.unread.Add('passkeys per person: the batch reader is not loaded in this process') }
        else {
            $urls = @{}; foreach ($u in $users) { $urls[$u] = "/users/$u/authentication/fido2Methods" }
            $ans = Invoke-EpsGraphBatchWaves -Urls $urls
            if (@($ans.Values | Where-Object { $_.Status -in 401, 403 }).Count) { $s.unread.Add('passkeys per person: Graph refused users/{id}/authentication/fido2Methods - needs UserAuthenticationMethod.Read.All') }
            else { $miss = 0; foreach ($u in $users) { $a = $ans[$u]; if ($a -and $a.Status -lt 300) { $s.passkeys[$u] = @($a.Body.value | Where-Object { $_ } | ForEach-Object { [ordered]@{ passkeyType = "$($_.passkeyType)"; attestationLevel = "$($_.attestationLevel)"; aaGuid = "$($_.aaGuid)"; model = "$($_.model)"; displayName = "$($_.displayName)" } }) } else { $miss++ } }; if ($miss) { $s.unread.Add("passkeys of $miss person(s) could not be read") } }
        }
    }
    # the switch (step 3): every person in the tenant with a SYNCED passkey who is not in a PasskeySynced group - Microsoft: they can no
    # longer sign in with it once no profile of theirs allows synced. Who has a passkey: the registration details (one paged read); their
    # passkeys: one $batch read. A part that fails or is capped = not read (the switch then needs its named confirm)
    try {
        $inSynced = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($g in @($s.groups | Where-Object { $_.level -eq 'PasskeySynced' })) { foreach ($m in @($g.members)) { [void]$inSynced.Add("$m") } }
        $reg = @(Invoke-EpsGraph -Path 'reports/authenticationMethods/userRegistrationDetails?$select=id,userDisplayName,userPrincipalName,methodsRegistered' -All -MaxItems 200000)
        $cand = @($reg | Where-Object { @($_.methodsRegistered | Where-Object { "$_" -match '(?i)passkey|fido' }).Count -and -not $inSynced.Contains("$($_.id)") })
        foreach ($c in $cand) { if (-not $s.people.ContainsKey("$($c.id)")) { $s.people["$($c.id)"] = "$(if ($c.userDisplayName) { $c.userDisplayName } else { $c.userPrincipalName })" } }
        $todo = @($cand | ForEach-Object { "$($_.id)" } | Where-Object { -not $s.passkeys.ContainsKey($_) } | Select-Object -First $script:EpsArMaxMembers)
        $ok = $cand.Count -le $script:EpsArMaxMembers -and @($reg).Count -lt 200000
        if ($todo.Count -and (Get-Command Invoke-EpsGraphBatchWaves -ErrorAction SilentlyContinue)) {
            $urls = @{}; foreach ($u in $todo) { $urls[$u] = "/users/$u/authentication/fido2Methods" }
            $ans = Invoke-EpsGraphBatchWaves -Urls $urls
            foreach ($u in $todo) { $a = $ans[$u]; if ($a -and $a.Status -lt 300) { $s.passkeys[$u] = @($a.Body.value | Where-Object { $_ } | ForEach-Object { [ordered]@{ passkeyType = "$($_.passkeyType)"; attestationLevel = "$($_.attestationLevel)"; aaGuid = "$($_.aaGuid)"; model = "$($_.model)"; displayName = "$($_.displayName)" } }) } else { $ok = $false } }
        } elseif ($todo.Count) { $ok = $false }
        $s.syncedOutside = @($cand | Where-Object { @($s.passkeys["$($_.id)"] | Where-Object { "$($_.passkeyType)" -ieq 'synced' }).Count } | ForEach-Object { [ordered]@{ userId = "$($_.id)"; user = "$($s.people["$($_.id)"])" } })
        $s.syncedRead = $ok
        if (-not $ok) { $s.unread.Add('people with a synced passkey: not all could be read (the switch needs its named confirm)') }
    } catch { $s.unread.Add("people with a synced passkey: $(Get-EpsArGraphError $_) (needs AuditLog.Read.All)") }
    $s
}

function Save-EpsArCheck {
    # SQL. The last read (read only) for the page: eps.Setting AuthRegistration.LastCheck (JSON)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Check, [string]$Actor)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsArCheckSetting; v = (ConvertTo-Json -InputObject $Check -Depth 30 -Compress); b = "$Actor" } -Query @'
MERGE eps.Setting AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @b
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, N'Platform', @v, @b);
'@)
}

function Get-EpsArLastCheck {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsArCheckSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { $null }
    if ($v -is [string] -and $v.Trim()) { try { return ($v | ConvertFrom-Json -Depth 30) } catch { } }
    $null
}

function ConvertTo-EpsArStateFromCheck {
    # PURE. The saved check back into the -State shape (hashtables) the checks and the plan take
    param($Check)
    $ht = { param($o) $h = @{}; if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value } }; $h }
    $str = $null; if ($null -ne $Check.strengths) { $str = @($Check.strengths) }   # an empty list = read, none there (never "not read")
    @{ fido2 = $Check.fido2; campaign = $Check.campaign; campaignRead = ($Check.campaignRead -eq $true); strengths = $str; sms = $Check.sms; voice = $Check.voice
       authenticator = $Check.authenticator; tap = $Check.tap; breakGlass = @($Check.breakGlass | Where-Object { $_ }); syncedOutside = @($Check.syncedOutside | Where-Object { $_ }); syncedRead = ($Check.syncedRead -eq $true); stored = ($Check.stored -eq $true); syncedOutsideCount = $Check.syncedOutsideCount
       groups = @($Check.groups | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ id = "$($_.id)"; name = "$($_.name)"; level = "$($_.level)"; members = @($_.members) } })
       names = (& $ht $Check.names); targetMembers = (& $ht $Check.targetMembers); people = (& $ht $Check.people); tags = (& $ht $Check.tags); passkeys = (& $ht $Check.passkeys); waveTargets = @($Check.waveTargets | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() }) }
}

function Invoke-EpsArCheck {
    <# ENGINE (POST /api/authreg/check, an Admin's signed request): READS the tenant (Get-EpsArState -Members), works out the checks and
       keeps the answer for the page. Writes nothing in the tenant. #>
    param([Parameter(Mandatory)]$Ctx, $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'the read runs only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString; $b = Get-EpsArBaseline
    $s = Get-EpsArState -Baseline $b -Members -ConnectionString $cs
    if (Get-Command Get-EpsArwRunningTargets -ErrorAction SilentlyContinue) { $s.waveTargets = @(try { Get-EpsArwRunningTargets -ConnectionString $cs } catch { @() }) }   # 2.1.153 AUTHREG-WAVES-1
    $checks = @(Get-EpsArChecks -State $s -Baseline $b); if ($s.stored) { $checks = @($checks) + @(Get-EpsArStoredChecks -ConnectionString $cs -State $s) }
    $chk = [ordered]@{ atUtc = [DateTime]::UtcNow.ToString('o'); by = "$($Ctx.Caller.identity)"; baselineVersion = "$($b.version)"
        fido2 = $s.fido2; campaign = $s.campaign; campaignRead = $s.campaignRead; strengths = $s.strengths; sms = $s.sms; voice = $s.voice; authenticator = $s.authenticator; tap = $s.tap
        breakGlass = @($s.breakGlass); syncedOutside = @($s.syncedOutside | Select-Object -First 2000); syncedRead = $s.syncedRead
        groups = @($s.groups | ForEach-Object { [ordered]@{ id = $_.id; name = $_.name; level = $_.level; members = @($_.members | Select-Object -First $script:EpsArMaxMembers); memberCount = $(if ($s.stored) { $_.memberCount }) } }); stored = [bool]$s.stored; syncedOutsideCount = $(if ($s.stored) { $s.syncedOutsideCount })
        names = $s.names; targetMembers = $s.targetMembers; people = $s.people; tags = $s.tags; passkeys = $s.passkeys
        checks = $checks; unread = @($s.unread); capped = @($s.capped | Select-Object -Unique); waveTargets = @($s.waveTargets) }
    Save-EpsArCheck -ConnectionString $cs -Check $chk -Actor "$($Ctx.Caller.identity)"
    @{ Result = 'ok'; Text = "Read: $(@($s.fido2.passkeyProfiles | Where-Object { $_ }).Count) passkey profile(s), $(@($s.groups).Count) registration group(s), $(@($checks).Count) warning(s)$(if ($s.unread.Count) { ", $($s.unread.Count) part(s) not read" }). Nothing in the tenant was changed."; After = @{ warnings = @($checks).Count; unread = @($s.unread) } }
}

function Get-EpsArUndoSource {
    # SQL READ. The switch a way back puts back: the newest applied change whose report has the switch "changed" (its before / after per
    # target) and no later way back of it -> @{ changeId; before; after } or $null
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$ChangeId = '')
    $rows = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = "$ChangeId" } -Query "SELECT TOP (20) SwitchId, Status, RequestJson, AfterJson FROM eps.TgtSwitch WHERE Kind = N'AuthRegistration' AND Status = N'Applied' AND (@i = N'' OR CONVERT(NVARCHAR(20), SwitchId) = @i) ORDER BY SwitchId DESC" } catch { @() })
    $undone = @{}; foreach ($r in $rows) { try { $q = ConvertFrom-Json "$($r.RequestJson)"; if ("$($q.undoOf)") { $undone["$($q.undoOf)"] = 1 } } catch { } }
    foreach ($r in $rows) {
        if ($undone["$($r.SwitchId)"]) { continue }
        $rep = try { @((ConvertFrom-Json "$($r.AfterJson)" -Depth 30).report) } catch { @() }
        $x = @($rep | Where-Object { "$($_.key)" -eq 'switch-broad' -and "$($_.result)" -in 'changed', 'accepted' })[0]
        if ($x) { return @{ changeId = "$($r.SwitchId)"; before = @($x.before); after = @($x.after) } }
    }
    $null
}

# ---- the prepared change (in the engine, from the SuperAdmin's signed request) -------------------------------------------------
function New-EpsArRequest {
    <# ENGINE (POST /api/authreg/deploy, a SuperAdmin's signed request). -Items (keys), -AaGuids, -Expected ("key:hash,..." - each one-per-
       tenant object as the preview read it), -Confirm (the switch's named confirm), -UndoOf (the switch change a way back puts back). The
       plan made from the last read; nothing to do = refused; a step 3 item goes alone. Else ONE eps.TgtSwitch row (Kind AuthRegistration)
       that waits for the per-change write grant of Policy.ReadWrite.AuthenticationMethod (NeedsDelegation); nothing is written here. #>
    param([Parameter(Mandatory)]$Ctx, [string[]]$Items = @(), [string[]]$AaGuids = @(), [string]$Expected, [string]$Confirm = '', [string]$UndoOf = '', $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'an authentication registration change is prepared only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    if ((Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId $oid) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'applying the EPS authentication settings needs the Entra Policy Suite SuperAdmin role' } }
    $b = Get-EpsArBaseline; $keys = @($b.items | ForEach-Object { "$($_.key)" })
    $sel = @($Items | Where-Object { $keys -contains "$_" } | Select-Object -Unique)
    if (-not $sel.Count -or $sel.Count -ne @($Items | Where-Object { $_ } | Select-Object -Unique).Count) { return @{ Result = 'refused'; Reason = 'pick one or more items of the EPS settings' } }
    $s3 = @($b.items | Where-Object { [int]$_.step -eq 3 -and $sel -contains "$($_.key)" })
    if ($s3.Count -and $sel.Count -gt 1) { return @{ Result = 'refused'; Reason = 'the switch and its way back are a change of their own - apply them alone' } }
    $chk = Get-EpsArLastCheck -ConnectionString $cs
    if (-not $chk) { return @{ Result = 'refused'; Reason = 'read the tenant first (Read the tenant) - the preview needs its read' } }
    $undo = if ($sel -contains 'switch-undo') { Get-EpsArUndoSource -ConnectionString $cs -ChangeId $UndoOf } else { $null }
    # 2.1.152 merge: the key models are the ONE device-bound strength's (setting CA.PasskeyDeviceBoundAaguids, else the shipped list) -
    # a request that names other key models is refused, never applied with a second list
    $aa = @(Get-EpsArDeviceBoundAaGuids -Setting "$(Get-EpsSetting -ConnectionString $cs -Name 'CA.PasskeyDeviceBoundAaguids' -Default '')")
    $asked = @($AaGuids | Where-Object { Test-EpsArGuid $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if ($asked.Count -and (@($asked | Sort-Object) -join ',') -ne (@($aa | Sort-Object) -join ',')) { return @{ Result = 'refused'; Reason = 'the allowed key models of device-bound passkeys changed since your preview - look at it again' } }
    $plan = @(Get-EpsArPlan -Baseline $b -State (ConvertTo-EpsArStateFromCheck $chk) -Picked $sel -AaGuids $aa -Proven (Get-EpsArProven) -Confirm $Confirm -UndoFrom $undo)
    $ex = ConvertFrom-EpsArExpected $Expected
    foreach ($x in @($plan | Where-Object { $_.action -eq 'change' -and $_.expected })) { if ("$($ex[$x.key])" -ne "$($x.expected)") { return @{ Result = 'refused'; Reason = "$($x.name) changed since your preview - look at it again" } } }
    $mk = @($plan | Where-Object { $_.action -in 'create', 'change' })
    if (-not $mk.Count) { return @{ Result = 'refused'; Reason = "nothing to do: $(@($plan | ForEach-Object { "$($_.name): $($_.action)$(if ($_.reason) { " - $($_.reason)" })" }) -join '; ')" } }
    $reason = "$($Ctx.Body.reason)".Trim(); if (-not $reason) { $reason = 'no reason given' }
    $exp = @($mk | Where-Object { $_.expected } | ForEach-Object { "$($_.key):$($_.expected)" }) -join ','
    $req = [ordered]@{ kind = $script:EpsArKind; baselineVersion = "$($b.version)"; items = @($sel); aaGuids = @($aa); expected = $exp; confirm = "$Confirm"; undoOf = "$(if ($undo) { $undo.changeId })"; rights = @($script:EpsArRight); package = 'CA'; requesterId = $oid }
    $tn = "Authentication registration: $(@($mk | ForEach-Object { $_.name }) -join ', ')"; if ($tn.Length -gt 400) { $tn = $tn.Substring(0, 397) + '...' }
    $bj = ConvertTo-Json -InputObject @($mk | ForEach-Object { [ordered]@{ key = $_.key; before = $_.before } }) -Depth 20 -Compress
    $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ tn = $tn; h = "$(if ($exp.Length -gt 64) { Get-EpsArHash $exp } else { $exp })"; rj = ($req | ConvertTo-Json -Compress -Depth 10); pv = (ConvertTo-Json -InputObject @($plan) -Depth 20 -Compress); bj = $bj; by = $who; r = $reason } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, ExpectedHash, RequestJson, PreviewJson, BeforeJson, Status, ResultText, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'AuthRegistration', N'Entra', N'CA', N'eps-auth-baseline', N'authRegistration', @tn, @h, @rj, @pv, @bj, N'NeedsDelegation', N'waiting for the write grant of this change', @by, @r)
'@
    @{ Result = 'needsdelegation'; SwitchId = "$id"; Right = $script:EpsArRight; Text = "Prepared as change $($id): $(@($mk | ForEach-Object { "$($_.name) ($($_.action))" }) -join ', '). It is written only under a write right granted for this one change ($script:EpsArRight) - it waits for it on Pending changes."; After = @{ switchId = "$id"; items = @($mk | ForEach-Object { $_.key }) } }
}

# ---- ENGINE: Get started's passkey strengths under the per-change grant ---------------------------------------------------------
function Test-EpsArStrengthNames {
    # PURE. $true when the names are passkey strengths only (every custom strength Entra Policy Suite creates but FIDO and WHfB, which
    # keep Get started's own create until their standing right goes in its own release) - those go through the per-change grant
    param([string[]]$Names = @())
    $n = @($Names | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    [bool]($n.Count -and -not @($n | Where-Object { $_ -in 'FIDO', 'WHfB' }).Count)
}

function New-EpsArStrengthRequest {
    <# ENGINE (POST /api/onboarding/strengths with passkey strength names = Get started's "Create the passkey strengths", a SuperAdmin's
       signed request; the onboarding route sends it here). 2.1.152: the passkey strengths are made under a write right granted for
       THIS one change (Policy.ReadWrite.AuthenticationMethod), as Authentication registration's changes: planned from the tenant as it
       is now (Get-EpsOnboardPlan - the same names, combinations and key models as Get started's own create); nothing to create =
       refused; else ONE eps.TgtSwitch row (Kind AuthRegistration, op strengths) that waits on Pending changes for its grant. Nothing
       is written in the tenant here. Invoke-EpsArDeploy runs it (Invoke-EpsOnboardChange, read back, journaled). #>
    param([Parameter(Mandatory)]$Ctx, [string[]]$Names = @(), $Confirmation)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'the passkey strengths are prepared only in the engine, from a signed request' } }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    if ((Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId $oid) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'creating the passkey strengths needs the Entra Policy Suite SuperAdmin role' } }
    $keys = @($Names | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() } | Select-Object -Unique)
    if (-not (Test-EpsArStrengthNames -Names $keys)) { return @{ Result = 'refused'; Reason = 'name the passkey strengths only - FIDO and WHfB are created on their own' } }
    foreach ($fn in 'Get-EpsOnboardSettings', 'Read-EpsOnboardWriteState', 'Get-EpsOnboardPlan') { if (-not (Get-Command $fn -ErrorAction SilentlyContinue)) { return @{ Result = 'refused'; Reason = 'only the engine prepares it' } } }
    $set = Get-EpsOnboardSettings -ConnectionString $cs
    $state = Read-EpsOnboardWriteState -ConnectionString $cs -Action 'strengths' -Settings $set
    $plan = Get-EpsOnboardPlan -Action 'strengths' -State $state -Names $keys -Settings $set
    if (-not $plan.ok) { return @{ Result = 'refused'; Reason = "$($plan.reason)" } }
    $mk = @($plan.items | Where-Object { $_.do -eq 'create' })
    if (-not $mk.Count) { return @{ Result = 'refused'; Reason = "nothing to do: $(@($plan.items | ForEach-Object { "$($_.name): $($_.do)$(if ($_.detail) { " - $($_.detail)" })" }) -join '; ')" } }
    $reason = "$($Ctx.Body.reason)".Trim(); if (-not $reason) { $reason = 'no reason given' }
    # 2.1.161 STRENGTH-IN-PLACE-1 (owner 2026-12-20: "when an operator does it we should not go elsewhere to finialize it"; Invardia's option A, condition 4): a
    # second "Create it" opens the change this person prepared for these strengths and that still waits for its grant - it never makes another one
    $nj = ConvertTo-Json -InputObject @($keys) -Compress
    $old = "$(Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ by = $who; n = $nj } -Query "SELECT TOP (1) SwitchId FROM eps.TgtSwitch WHERE Kind = N'AuthRegistration' AND TargetId = N'onboarding-strengths' AND Status = N'NeedsDelegation' AND RequestedBy = @by AND ISJSON(RequestJson) = 1 AND JSON_QUERY(RequestJson, '$.names') = @n ORDER BY SwitchId DESC")"
    if ($old -match '^\d{1,18}$') { return @{ Result = 'needsdelegation'; SwitchId = $old; Again = $true; Right = $script:EpsArRight; Text = "Change $old is prepared already for $(@($keys) -join ', ') and waits for its write grant ($script:EpsArRight) - it is opened again; no new change is made."; After = @{ switchId = $old; again = $true } } }
    # review A4: the key models are FROZEN in the request (the device-bound strength's list as previewed); the deploy refuses when the
    # setting changed since, as Authentication registration's own deploy does
    $aa = @(Get-EpsArDeviceBoundAaGuids -Setting "$(Get-EpsSetting -ConnectionString $cs -Name 'CA.PasskeyDeviceBoundAaguids' -Default '')")
    $req = [ordered]@{ kind = $script:EpsArKind; op = 'strengths'; names = @($keys); aaGuids = @($aa); rights = @($script:EpsArRight); package = 'CA'; requesterId = $oid }
    $tn = "Passkey strengths: $(@($mk | ForEach-Object { $_.name }) -join ', ')"; if ($tn.Length -gt 400) { $tn = $tn.Substring(0, 397) + '...' }
    $pv = ConvertTo-Json -InputObject @($plan.items | ForEach-Object { [ordered]@{ name = "$($_.name)"; do = "$($_.do)"; detail = "$($_.detail)" } }) -Depth 5 -Compress
    $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ tn = $tn; rj = ($req | ConvertTo-Json -Compress -Depth 10); pv = $pv; by = $who; r = $reason } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, ExpectedHash, RequestJson, PreviewJson, BeforeJson, Status, ResultText, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'AuthRegistration', N'Entra', N'CA', N'onboarding-strengths', N'authRegistration', @tn, N'', @rj, @pv, N'[]', N'NeedsDelegation', N'waiting for the write grant of this change', @by, @r)
'@
    @{ Result = 'needsdelegation'; SwitchId = "$id"; Right = $script:EpsArRight; Text = "Prepared as change $($id): $(@($mk | ForEach-Object { $_.name }) -join ', '). The strengths are created only under a write right granted for this one change ($script:EpsArRight) - it waits for it on Pending changes."; After = @{ switchId = "$id"; names = @($keys) } }
}

function Get-EpsArStrengthNotMadeText {
    # PURE. 2.1.161: the strengths a run did not make, one plain line each: "Not created: Microsoft refused the name 'X' - longer than 30 characters." '' = all made
    param([object[]]$Items = @())
    $bad = @(@($Items) | Where-Object { $_ -and "$($_.result)" -notin 'done', 'skipped' })
    if (-not $bad.Count) { return '' }
    @(foreach ($i in $bad) {
        $e = "$($i.error)"; $n = "$($i.name)"
        $m = [regex]::Match($e, '(?i)DisplayName length cannot be longer than (\d+) characters')
        if ($m.Success) { "Not created: Microsoft refused the name '$n' - longer than $($m.Groups[1].Value) characters." }
        else { $w = ((($e -replace '(?i)Graph \w+ \S+ -> \d{3}:\s*', '') -replace '\s*\(.*$', '') -split "`n")[0].Trim().TrimEnd('.'); "Not created: '$n' - $(if ($w) { $w } else { 'Microsoft did not take it' })." }
    }) -join "`n"
}

# ---- ENGINE: the deploy ---------------------------------------------------------------------------------------------------------
function Invoke-EpsArDeploy {
    <#
      ENGINE, from Invoke-EpsTgtSwitch (Job TargetingSwitch, the requester's signed request): ONE prepared change. The row claimed atomically;
      the signer = the requester, a SuperAdmin now; the write right granted for THIS change (and in the engine's token); the tenant read
      again; then step by step (1, 2, 3 - the tenant read again after each write of the passkey settings), per item: skip / blocked / create
      or change (each one-per-tenant object only while it is as the preview read it), read back. A report per item. The grant is used once.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $sid = "$($Row.SwitchId)"
    $won = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$sid } -Query "UPDATE eps.TgtSwitch SET Status = N'Applying' WHERE SwitchId = @i AND Kind = N'AuthRegistration' AND Status IN (N'Prepared', N'NeedsDelegation')")
    if ($won -ne 1) { return @{ Result = 'refused'; Reason = 'another engine run took this request first - nothing was written here' } }
    $save = { param($st, $tx, $af) Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId $sid -Status $st -Text $tx -After $af -Row $Row }
    $grant = ''
    try {
        if (-not $Confirmation.Allow) { & $save 'Refused' "$($Confirmation.Text)" $null; return @{ Result = 'refused'; Reason = "$($Confirmation.Text)" } }
        $signer = "$($Confirmation.Identity)"
        if (-not $signer -or $signer -ine "$($Row.RequestedBy)") { $t = "the request was made by $($Row.RequestedBy) - only the requester runs it"; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
        if ((Get-EpsWebRole -ConnectionString $ConnectionString -Identity $signer -ObjectId "$($Confirmation.ObjectId)") -ne 'SuperAdmin') { $t = 'applying the EPS authentication settings needs the Entra Policy Suite SuperAdmin role'; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
        $g = Test-EpsTgtIntuneWriteGrant -ConnectionString $ConnectionString -OperationId $sid -Right $script:EpsArRight -CheckToken
        if (-not $g.Ok) { & $save 'NeedsDelegation' $g.Reason $null; return @{ Result = 'needsdelegation'; Reason = $g.Reason; Right = $script:EpsArRight } }
        $grant = "$($g.GrantId)"
        $req = ConvertFrom-Json "$($Row.RequestJson)"
        # 2.1.152: Get started's passkey strengths (New-EpsArStrengthRequest) - planned again from the tenant and made by Get started's own
        # create (read back, journaled), here under this change's grant
        if ("$($req.op)" -eq 'strengths') {
            if (-not (Get-Command Invoke-EpsOnboardChange -ErrorAction SilentlyContinue)) { $t = 'the strength write is not loaded in this process (the engine runs it)'; & $save 'Failed' $t $null; return @{ Result = 'failed'; Reason = $t } }
            if (-not (Test-EpsArStrengthNames -Names @($req.names))) { $t = 'the request names other strengths than the passkey ones'; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
            # review A4: made only with the key models frozen at the request - the setting changed since = refused (prepare it again)
            $nowAa = @(Get-EpsArDeviceBoundAaGuids -Setting "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.PasskeyDeviceBoundAaguids' -Default '')")
            if ((@($req.aaGuids | ForEach-Object { "$_".ToLowerInvariant() } | Sort-Object) -join ',') -ne (@($nowAa | Sort-Object) -join ',')) { $t = 'the allowed key models of device-bound passkeys changed since this change was prepared - prepare it again'; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
            & $Log 'Info' "Passkey strengths: change $sid - $(@($req.names) -join ', ')"
            $oc = Invoke-EpsOnboardChange -ConnectionString $ConnectionString -Action 'strengths' -Names @($req.names | ForEach-Object { "$_" }) -Actor $signer -Reason "$($Row.Reason)" -Log $Log
            $rep = @(@($oc.Items) | ForEach-Object { [ordered]@{ key = "$($_.name)"; name = "$($_.name)"; id = "$(if ($_.after) { $_.after.id })"; result = $(if ("$($_.result)" -eq 'done' -and $_.unconfirmed) { 'accepted' } elseif ("$($_.result)" -eq 'done') { 'created' } else { "$($_.result)" }); reason = "$(if ($_.error) { $_.error } elseif ($_.unconfirmed) { $_.note } else { $_.detail })" } })
            $after = [ordered]@{ report = $rep; summary = [ordered]@{ result = "$($oc.Result)" } }
            $st = if ("$($oc.Result)" -in 'ok', 'partial') { 'Applied' } elseif ("$($oc.Result)" -eq 'refused') { 'Refused' } else { 'Failed' }
            $txt = "Passkey strengths: $(if ($oc.Text) { $oc.Text } else { $oc.Reason })"
            & $save $st $txt $after
            if ($st -eq 'Failed' -and @($oc.Items | Where-Object { $_.after }).Count) { return @{ Result = 'failed'; State = 'different'; Reason = "It was made, but it is not as it should be. $txt"; After = $after } }
            # 2.1.161 (owner 2026-12-20, live at internal: "here is example where everything fails and customer cannot work"): what was not made is said in plain
            # words, one line per strength - never the grant, the counts or Microsoft's codes
            if ($st -ne 'Applied') { $plain = Get-EpsArStrengthNotMadeText -Items @($oc.Items); if ($plain) { return @{ Result = $(if ($st -eq 'Refused') { 'refused' } else { 'failed' }); Reason = $plain; Plain = $true; After = $after } } }
            return @{ Result = $(if ($st -eq 'Applied') { 'ok' } elseif ($st -eq 'Refused') { 'refused' } else { 'failed' }); Reason = $txt; After = $after }
        }
        $b = Get-EpsArBaseline
        if ("$($b.version)" -ne "$($req.baselineVersion)") { $t = "the EPS settings are version $($b.version) now, the request was made for $($req.baselineVersion) - prepare it again"; & $save 'Refused' $t $null; return @{ Result = 'refused'; Reason = $t } }
        $aa = @($req.aaGuids | Where-Object { Test-EpsArGuid $_ } | ForEach-Object { "$_".ToLowerInvariant() })
        $ex = ConvertFrom-EpsArExpected "$($req.expected)"
        $items = @($req.items | ForEach-Object { "$_" })
        $undo = if ($items -contains 'switch-undo') { Get-EpsArUndoSource -ConnectionString $ConnectionString -ChangeId "$($req.undoOf)" } else { $null }
        & $Log 'Info' "Authentication registration: change $sid - reading the tenant again"
        $s = if ($items -contains 'switch-broad') { Get-EpsArState -Baseline $b -Members -ConnectionString $cs } else { Get-EpsArState -Baseline $b }
        $report = [System.Collections.Generic.List[object]]::new()
        $add = { param($row, $res, $why, $id, $bf, $af) $report.Add([ordered]@{ key = $row.key; name = $row.name; result = $res; reason = $why; id = "$id"; before = $bf; after = $af }) }
        $err = { param($e) Get-EpsArGraphError $e }
        # the ONE write of the passkey (FIDO2) settings: only the property named; the rest as read
        $fido = { param($prop, $value) [void](Invoke-EpsGraph -Method 'PATCH' -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/fido2' -Body (ConvertTo-Json -Depth 20 -Compress -InputObject ([ordered]@{ '@odata.type' = '#microsoft.graph.fido2AuthenticationMethodConfiguration'; $prop = @($value) }))) }
        # 2.1.153 AUTHREG-WAVES-1: the starting / running waves' groups are kept by the design's campaign item
        if (Get-Command Get-EpsArwRunningTargets -ErrorAction SilentlyContinue) { $s.waveTargets = @(try { Get-EpsArwRunningTargets -ConnectionString $ConnectionString } catch { @() }) }
        foreach ($step in 1, 2, 3) {
            $pick = @($b.items | Where-Object { [int]$_.step -eq $step -and $items -contains "$($_.key)" } | ForEach-Object { "$($_.key)" })
            # 2.1.153 AUTHREG-WAVES-1: a registration wave's change of the campaign's include list (New-EpsArwCampaignRequest) is a step 2 row of
            # kind registrationCampaign - the same ONE campaign PATCH below, only while the campaign is as the request read it, read back
            $waveRow = if ($step -eq 2 -and $req.waveCampaign -and (Get-Command New-EpsArwCampaignRow -ErrorAction SilentlyContinue)) { New-EpsArwCampaignRow -Request $req.waveCampaign -State $s } else { $null }
            if (-not $pick.Count -and -not $waveRow) { continue }
            $plan = @(if ($pick.Count) { Get-EpsArPlan -Baseline $b -State $s -Picked $pick -AaGuids $aa -Proven (Get-EpsArProven) -Confirm "$($req.confirm)" -UndoFrom $undo }) + @($waveRow | Where-Object { $_ })
            foreach ($row in @($plan | Where-Object { $_.action -in 'skip', 'same', 'blocked' })) { & $add $row $(if ($row.action -eq 'blocked') { 'blocked' } else { 'skipped' }) $row.reason '' $null $null }
            foreach ($row in @($plan | Where-Object { $_.action -eq 'change' -and $_.expected -and "$($ex[$_.key])" -ne "$($_.expected)" })) { & $add $row 'blocked' "$($row.name) changed since the preview - nothing was written; look at it again" '' $row.before $null }
            $go = @($plan | Where-Object { $_.action -eq 'create' -or ($_.action -eq 'change' -and (-not $_.expected -or "$($ex[$_.key])" -eq "$($_.expected)")) })
            # step 1: the new EPS profiles (one write, every profile there sent back as read) and the strength
            $pp = @($go | Where-Object { $_.kind -eq 'passkeyProfile' })
            if ($pp.Count) {
                try {
                    $old = @($s.fido2.passkeyProfiles | Where-Object { $_ }); $oldHash = @{}; foreach ($o in $old) { $oldHash["$($o.id)"] = Get-EpsArHash $o }
                    $new = @($pp | ForEach-Object { $k = $_.key; New-EpsArProfileBody -Item (@($b.items | Where-Object { "$($_.key)" -eq $k })[0]) -AaGuids $aa })
                    & $Log 'Info' "  passkey settings: add $(@($pp | ForEach-Object { $_.name }) -join ', ')"
                    & $fido 'passkeyProfiles' (@($old) + @($new))
                    # SHOWN-LATER-1 (2.1.159), here and below: a change Microsoft accepted is read again in short steps until it shows; an old answer is not a failure
                    $back = (Wait-EpsWriteShows -Read { $fr = Invoke-EpsGraph -Path $script:EpsArFido2Path; if ($fr) { $fr } else { throw 'no answer' } } -Shown { param($x) -not @($pp | Where-Object { $n0 = $_.name; -not @($x.passkeyProfiles | Where-Object { "$($_.name)" -ieq $n0 }).Count }).Count }).Value
                    if (-not $back) { $back = $s.fido2 }   # nothing could be read: the settings as they were read before stay the base of the next step, never an empty list
                    $changed = @($old | Where-Object { $o = $_; $nb = @($back.passkeyProfiles | Where-Object { "$($_.id)" -eq "$($o.id)" })[0]; -not $nb -or (Get-EpsArHash $nb) -ne $oldHash["$($o.id)"] })
                    foreach ($row in $pp) { $nb = @($back.passkeyProfiles | Where-Object { "$($_.name)" -ieq $row.name })[0]
                        if (-not $nb) { & $add $row 'accepted' $script:EpsNotShownText '' $null $null } else { & $add $row 'created' "created and read back$(if ($changed.Count) { " - NOTE: $($changed.Count) other profile(s) read back different from before, check them in Entra" })" "$($nb.id)" $null $nb } }
                    $s.fido2 = $back
                } catch { foreach ($row in $pp) { & $add $row 'failed' "the tenant refused it: $(& $err $_)" '' $null $null } }
            }
            foreach ($row in @($go | Where-Object { $_.kind -eq 'authenticationStrength' })) {
                $it = @($b.items | Where-Object { "$($_.key)" -eq $row.key })[0]; $nb = New-EpsArStrengthBody -Item $it -AaGuids $aa; $nid = ''
                try {
                    & $Log 'Info' "  create: $($row.name)"; $nm0 = "$($row.name)"
                    $new = Invoke-EpsGraph -Method 'POST' -Path 'policies/authenticationStrengthPolicies' -Body (ConvertTo-Json -InputObject $nb.Strength -Depth 10 -Compress) -Lookup { @(Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies?`$filter=policyType eq 'custom'" -All | Where-Object { "$($_.displayName)" -ieq $nm0 })[0] }.GetNewClosure()
                    $nid = "$($new.id)"; if (-not $nid) { throw 'the tenant answered without an id' }
                    [void](Invoke-EpsGraph -Method 'POST' -Path "policies/authenticationStrengthPolicies/$nid/combinationConfigurations" -Body (ConvertTo-Json -InputObject $nb.Combination -Depth 10 -Compress))
                    $ws = Wait-EpsWriteShows -Read { Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies/$nid" } -Shown { param($x) "$($x.displayName)" -ceq $row.name } -StillOld { param($x) -not "$($x.id)" }; $back = $ws.Value
                    $wg = Wait-EpsWriteShows -Read { , @(@(Invoke-EpsGraph -Path "policies/authenticationStrengthPolicies/$nid/combinationConfigurations" -All) | Where-Object { "$($_.'@odata.type')" -match 'fido2' } | ForEach-Object { @($_.allowedAAGUIDs) } | ForEach-Object { "$_".ToLowerInvariant() }) } -Shown { param($x) -not @($aa | Where-Object { @($x) -notcontains $_ }).Count } -StillOld { param($x) -not @($x).Count }; $got = @($wg.Value)
                    if ($ws.Differs -or $wg.Differs) { & $add $row 'failed' "it was made as $nid, but Microsoft shows $(if ($ws.Differs) { "the name $($back.displayName)" } else { "$(@($aa | Where-Object { $got -contains $_ }).Count) of its $($aa.Count) key models" }). Check it in Microsoft Entra" $nid $null ([ordered]@{ displayName = "$($back.displayName)"; aaGuids = @($got) }); continue }
                    if (-not $ws.Shown -or -not $wg.Shown) { & $add $row 'accepted' "$script:EpsNotShownText Its id is $nid." $nid $null ([ordered]@{ displayName = "$($row.name)"; aaGuids = @($aa); shown = $false }); continue }
                    & $add $row 'created' "created and read back with $($aa.Count) AAGUID(s)" $nid $null ([ordered]@{ displayName = "$($back.displayName)"; aaGuids = @($got) })
                } catch { & $add $row 'failed' "the tenant refused it: $(& $err $_)$(if ($nid) { " (created as $nid before the error)" })" $nid $null $null }
            }
            # step 2: the targets of the EPS profiles (new targets only, every target there sent back as read)
            foreach ($row in @($go | Where-Object { $_.kind -eq 'profileTargets' })) {
                try {
                    $old = @($s.fido2.includeTargets | Where-Object { $_ }); $oh = @{}; foreach ($o in $old) { $oh["$($o.id)"] = Get-EpsArHash $o }
                    $new = @($row.after.add | ForEach-Object { [ordered]@{ id = "$($_.id)"; targetType = 'group'; isRegistrationRequired = $false; allowedPasskeyProfiles = @("$($_.profileId)") } })
                    & $Log 'Info' "  passkey settings: add $($new.Count) target(s)"
                    & $fido 'includeTargets' (@($old) + @($new))
                    $missOf = { param($x) @($new | Where-Object { $n = $_; -not @($x.includeTargets | Where-Object { "$($_.id)" -eq $n.id -and @($_.allowedPasskeyProfiles) -contains "$(@($n.allowedPasskeyProfiles)[0])" }).Count }) }
                    $ws = Wait-EpsWriteShows -Read { $fr = Invoke-EpsGraph -Path $script:EpsArFido2Path; if ($fr) { $fr } else { throw 'no answer' } } -Shown { param($x) -not @(& $missOf $x).Count } -StillOld { param($x) -not @($x.includeTargets | Where-Object { @($new | ForEach-Object { $_.id }) -contains "$($_.id)" }).Count }
                    $back = $ws.Value; $miss = @(& $missOf $back)
                    # what Microsoft took and does not show yet stays in the list the next step sends back - else that step would take it out again
                    if ($miss.Count) { $hold = [pscustomobject]@{}; foreach ($pr0 in $s.fido2.PSObject.Properties) { $hold | Add-Member -NotePropertyName $pr0.Name -NotePropertyValue $pr0.Value }; $hold | Add-Member -NotePropertyName includeTargets -NotePropertyValue @(@($old) + @($new | ForEach-Object { [pscustomobject]$_ })) -Force; $back0 = $hold } else { $back0 = $back }
                    if ($ws.Differs) { & $add $row 'failed' "Microsoft shows $($new.Count - $miss.Count) of the $($new.Count) new target(s) with their profile. Check the passkey settings in Microsoft Entra" '' $null ([ordered]@{ includeTargets = @($ws.Value.includeTargets) }); $s.fido2 = $ws.Value; continue }
                    $chg = @($old | Where-Object { $o = $_; $nb = @($back.includeTargets | Where-Object { "$($_.id)" -eq "$($o.id)" })[0]; -not $nb -or (Get-EpsArHash $nb) -ne $oh["$($o.id)"] })
                    if ($miss.Count) { & $add $row 'accepted' "$($new.Count) target(s): $script:EpsNotShownText" '' $null $row.after }
                    else { & $add $row 'created' "$($new.Count) target(s) added and read back: $(@($row.after.add | ForEach-Object { "$($_.name) -> $($_.profile)" }) -join '; ')$(if ($chg.Count) { " - NOTE: $($chg.Count) other target(s) read back different, check them in Entra" })" '' $null $row.after }
                    $s.fido2 = $back0
                } catch { & $add $row 'failed' "the tenant refused it: $(& $err $_)" '' $null $null }
            }
            foreach ($row in @($go | Where-Object { $_.kind -eq 'authenticatorTargets' })) {
                try {
                    $old = @($s.authenticator.includeTargets | Where-Object { $_ })
                    $new = @($row.after.add | ForEach-Object { [ordered]@{ id = "$($_.id)"; targetType = 'group'; isRegistrationRequired = $false; authenticationMode = 'any' } })
                    & $Log 'Info' "  Microsoft Authenticator: add $($new.Count) group(s)"
                    [void](Invoke-EpsGraph -Method 'PATCH' -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/microsoftAuthenticator' -Body (ConvertTo-Json -Depth 20 -Compress -InputObject ([ordered]@{ '@odata.type' = '#microsoft.graph.microsoftAuthenticatorAuthenticationMethodConfiguration'; includeTargets = @(@($old) + @($new)) })))
                    $missOf = { param($x) @($new | Where-Object { $n = $_; -not @($x.includeTargets | Where-Object { "$($_.id)" -eq $n.id }).Count }) }
                    $back = (Wait-EpsWriteShows -Read { Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/microsoftAuthenticator' } -Shown { param($x) -not @(& $missOf $x).Count }).Value
                    $miss = @(& $missOf $back)
                    if ($miss.Count -and $miss.Count -lt $new.Count) { & $add $row 'failed' "Microsoft shows $($new.Count - $miss.Count) of the $($new.Count) new group(s). Check Microsoft Authenticator in Microsoft Entra" '' $null ([ordered]@{ includeTargets = @($back.includeTargets) }) }
                    elseif ($miss.Count) { & $add $row 'accepted' "$($new.Count) group(s): $script:EpsNotShownText" '' $null $row.after } else { & $add $row 'created' "$($new.Count) group(s) added and read back" '' $null $row.after }
                } catch { & $add $row 'failed' "the tenant refused it: $(& $err $_)" '' $null $null }
            }
            foreach ($row in @($go | Where-Object { $_.kind -eq 'registrationCampaign' })) {
                try {
                    & $Log 'Info' '  registration campaign'
                    [void](Invoke-EpsGraph -Method 'PATCH' -Path 'policies/authenticationMethodsPolicy' -Body (ConvertTo-Json -Depth 20 -Compress -InputObject ([ordered]@{ registrationEnforcement = [ordered]@{ authenticationMethodsRegistrationCampaign = $row.after } })))
                    $ws = Wait-EpsWriteShows -Read { (Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy').registrationEnforcement.authenticationMethodsRegistrationCampaign } -Shown { param($x) (Get-EpsArHash (ConvertTo-EpsArCampaignNow $x)) -eq (Get-EpsArHash $row.after) } -StillOld { param($x) (Get-EpsArHash (ConvertTo-EpsArCampaignNow $x)) -eq (Get-EpsArHash (ConvertTo-EpsArCampaignNow $row.before)) }; $back = $ws.Value
                    if ($ws.Differs) { & $add $row 'failed' "Microsoft shows another registration campaign than the one that was set (state $($back.state), $(@($back.includeTargets | Where-Object { $_ }).Count) group(s) asked). Check it in Microsoft Entra" '' $row.before $back; continue }
                    if (-not $ws.Shown) { & $add $row 'accepted' $script:EpsNotShownText '' $row.before $row.after; continue }
                    & $add $row 'changed' 'changed and read back' '' $row.before $back
                } catch { & $add $row 'failed' "the tenant refused it: $(& $err $_)" '' $row.before $null }
            }
            foreach ($row in @($go | Where-Object { $_.kind -eq 'tapPolicy' })) {
                try {
                    & $Log 'Info' '  Temporary Access Pass defaults'
                    [void](Invoke-EpsGraph -Method 'PATCH' -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/temporaryAccessPass' -Body (ConvertTo-Json -Depth 5 -Compress -InputObject ([ordered]@{ '@odata.type' = '#microsoft.graph.temporaryAccessPassAuthenticationMethodConfiguration'; isUsableOnce = [bool]$row.after.isUsableOnce; defaultLifetimeInMinutes = [int]$row.after.defaultLifetimeInMinutes })))
                    $ws = Wait-EpsWriteShows -Read { Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy/authenticationMethodConfigurations/temporaryAccessPass' } -Shown { param($x) [bool]$x.isUsableOnce -eq [bool]$row.after.isUsableOnce -and [int]$x.defaultLifetimeInMinutes -eq [int]$row.after.defaultLifetimeInMinutes } -StillOld { param($x) [bool]$x.isUsableOnce -eq [bool]$row.before.isUsableOnce -and [int]$x.defaultLifetimeInMinutes -eq [int]$row.before.defaultLifetimeInMinutes }
                    if ($ws.Differs) { & $add $row 'failed' "Microsoft shows other defaults than the ones that were set: $(if ($ws.Value.isUsableOnce) { 'usable once' } else { 'usable more than once' }), $($ws.Value.defaultLifetimeInMinutes) minutes. Check it in Microsoft Entra" '' $row.before ([ordered]@{ isUsableOnce = [bool]$ws.Value.isUsableOnce; defaultLifetimeInMinutes = [int]$ws.Value.defaultLifetimeInMinutes }); continue }
                    if (-not $ws.Shown) { & $add $row 'accepted' $script:EpsNotShownText '' $row.before $row.after; continue }
                    & $add $row 'changed' 'changed and read back' '' $row.before $row.after
                } catch { & $add $row 'failed' "the tenant refused it: $(& $err $_)" '' $row.before $null }
            }
            # step 3: the switch and its way back - only the broad targets named, the rest as read
            foreach ($row in @($go | Where-Object { $_.kind -in 'switchBroad', 'switchUndo' })) {
                try {
                    $set = @{}; foreach ($a in @($row.after)) { $set["$($a.id)"] = @($a.profiles) }
                    $tg = @($s.fido2.includeTargets | Where-Object { $_ } | ForEach-Object { if ($set.ContainsKey("$($_.id)")) { $c = $_ | ConvertTo-Json -Depth 10 | ConvertFrom-Json; $c | Add-Member -NotePropertyName allowedPasskeyProfiles -NotePropertyValue @($set["$($_.id)"]) -Force; $c } else { $_ } })
                    & $Log 'Info' "  passkey settings: $(if ($row.kind -eq 'switchBroad') { 'the switch' } else { 'the way back' }) on $($set.Count) target(s)"
                    & $fido 'includeTargets' $tg
                    $badOf = { param($x) @($set.Keys | Where-Object { $k = $_; $nb = @($x.includeTargets | Where-Object { "$($_.id)" -eq $k })[0]; -not $nb -or ((@($nb.allowedPasskeyProfiles) | Sort-Object) -join ',') -ne ((@($set[$k]) | Sort-Object) -join ',') }) }
                    $ws = Wait-EpsWriteShows -Read { Invoke-EpsGraph -Path $script:EpsArFido2Path } -Shown { param($x) -not @(& $badOf $x).Count } -StillOld { param($x) -not @($set.Keys | Where-Object { $k = $_; $of = { param($tl) (@(@($tl | Where-Object { "$($_.id)" -eq $k })[0].allowedPasskeyProfiles) | Sort-Object) -join ',' }; (& $of @($x.includeTargets)) -ne (& $of @($s.fido2.includeTargets)) }).Count }; $back = $ws.Value
                    if ($ws.Differs) { & $add $row 'failed' "Microsoft shows other profiles than the ones that were set on: $(@(& $badOf $back) -join ', '). Check the passkey settings in Microsoft Entra" '' $row.before @($back.includeTargets | Where-Object { $set.ContainsKey("$($_.id)") } | ForEach-Object { [ordered]@{ id = "$($_.id)"; profiles = @($_.allowedPasskeyProfiles) } }); $s.fido2 = $back; continue }
                    if (-not $ws.Shown) { & $add $row 'accepted' $script:EpsNotShownText '' $row.before $row.after; continue }
                    & $add $row 'changed' "changed and read back$(if ($row.kind -eq 'switchBroad' -and @($row.people).Count) { " - $(@($row.people).Count) person(s) with a synced passkey outside the PasskeySynced groups were confirmed" })" '' $row.before $row.after
                    $s.fido2 = $back
                } catch { & $add $row 'failed' "the tenant refused it: $(& $err $_)" '' $row.before $null }
            }
        }
        $sum = [ordered]@{}; foreach ($x in $report) { $sum[$x.result] = 1 + [int]$sum[$x.result] }
        $txt = "Authentication registration: $(@($sum.Keys | ForEach-Object { "$($sum[$_]) $(if ($_ -eq 'accepted') { 'accepted by Microsoft but not shown yet (look at it in Microsoft Entra in a few minutes)' } else { $_ })" }) -join ', ')"
        $after = [ordered]@{ report = @($report); summary = $sum }
        $ok = [int]$sum['created'] + [int]$sum['changed'] + [int]$sum['accepted']   # accepted = written too, but never called created or changed
        $st = if ($ok -gt 0 -or -not [int]$sum['failed']) { 'Applied' } else { 'Failed' }
        & $save $st $txt $after
        # nothing is as asked, but something was made or changed (its id or what was found is in the report): never "Not changed"
        $sentD = @($report | Where-Object { $_.result -eq 'failed' -and ("$($_.id)" -or $null -ne $_.after) })
        if ($st -eq 'Failed' -and $sentD.Count) { return @{ Result = 'failed'; State = 'different'; Reason = "Microsoft accepted the change, but shows something else. $(@($sentD | ForEach-Object { "$($_.name): $($_.reason)" }) -join '; '). $txt"; After = $after } }
        @{ Result = $(if ($st -eq 'Applied') { 'ok' } else { 'failed' }); Partial = ($st -eq 'Applied' -and $ok -gt 0 -and [int]$sum['failed'] -gt 0); NotShown = ($st -eq 'Applied' -and [int]$sum['accepted'] -gt 0); Reason = $txt; After = $after }
    } catch {
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { & $save 'Failed' "the run stopped: $e" $null } catch { }
        throw
    } finally {
        # the grant is for ONE run of this change - used whatever the run ended in
        if ($grant) { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = [guid]$grant } -Query 'UPDATE eps.TgtWriteGrant SET UsedAtUtc = SYSUTCDATETIME() WHERE GrantId = @g') } catch { } }
    }
}

# ---- WEB (SQL + files, no Graph) ------------------------------------------------------------------------------------------------
function Get-EpsArWebView {
    <# WEB (GET /api/authreg). The target design and the tenant against it (matches / differs / missing), what the last read found, the
       checks, the rollout (by group or by wave = tag value), the preview of -Picked, the legacy profiles and the changes made here. Read only. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Picked = @(), [string[]]$AaGuids = @(), [string]$Confirm = '', [string]$Wave = '', [string]$Group = '', [string]$MissingPage = '1', [string]$PeoplePage = '1', [string]$SyncedPage = '1')
    $b = Get-EpsArBaseline; $proven = Get-EpsArProven; $chk = Get-EpsArLastCheck -ConnectionString $ConnectionString
    # 2.1.152 merge: the key models of the ONE device-bound passkey strength (setting CA.PasskeyDeviceBoundAaguids, else the shipped list)
    $aa = @(Get-EpsArDeviceBoundAaGuids -Setting "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.PasskeyDeviceBoundAaguids' -Default '')")
    $keys = @($b.items | ForEach-Object { "$($_.key)" }); $pick = @($Picked | Where-Object { $keys -contains "$_" })
    $st = if ($chk) { ConvertTo-EpsArStateFromCheck $chk } else { $null }
    $undo = Get-EpsArUndoSource -ConnectionString $ConnectionString
    $plan = if ($st -and $pick.Count) { @(Get-EpsArPlan -Baseline $b -State $st -Picked $pick -AaGuids $aa -Proven $proven -Confirm $Confirm -UndoFrom $undo) } else { @() }
    $gname = { param($id) if ($st -and $st.names["$id"]) { "$($st.names["$id"])" } elseif ("$id" -eq 'all_users') { 'All users' } else { "$id" } }
    $profiles = @(); $campaign = $null
    if ($chk) {
        $tg = @(Get-EpsArProfileTargets -Fido2 $chk.fido2)
        $leg = @{}; foreach ($l in @(Get-EpsArLegacyProfiles -Baseline $b -Fido2 $chk.fido2)) { $leg[$l.id] = $l.advice }
        $profiles = @($chk.fido2.passkeyProfiles | Where-Object { $_ } | ForEach-Object { $p = $_
            [ordered]@{ id = "$($p.id)"; name = "$($p.name)"; passkeyTypes = "$($p.passkeyTypes)"; attestation = "$($p.attestationEnforcement)"; aaGuids = @($p.keyRestrictions.aaGuids); keyRestriction = $(if ($p.keyRestrictions.isEnforced -eq $true) { "$($p.keyRestrictions.enforcementType)" } else { 'off' }); eps = "$($p.name)".StartsWith("$($b.prefix)", [StringComparison]::Ordinal)
                isDefault = ("$($p.id)" -eq "$($chk.fido2.defaultPasskeyProfile)"); targets = @($tg | Where-Object { $_.profileId -eq "$($p.id)" } | ForEach-Object { & $gname $_.targetId }); advice = "$($leg["$($p.id)"])" } })
        $c = $chk.campaign
        $campaign = if ($c) { [ordered]@{ state = "$($c.state)"; snoozeDurationInDays = $c.snoozeDurationInDays; include = @($c.includeTargets | Where-Object { $_ } | ForEach-Object { [ordered]@{ name = (& $gname $_.id); method = "$($_.targetedAuthenticationMethod)" } }); exclude = @($c.excludeTargets | Where-Object { $_ } | ForEach-Object { & $gname $_.id }) } }
    }
    # the wave (owner 2026-12-18): the people whose tag holds this value - by tag value as well as by group
    $grp = if ($st) { @($st.groups) } else { @() }
    $waves = if ($st) { @($st.tags.Values | Where-Object { $_ } | Sort-Object -Unique) } else { @() }
    if ($st -and $Wave) { $grp = @($grp | ForEach-Object { $g = $_; [pscustomobject]@{ id = $g.id; name = $g.name; level = $g.level; members = @($g.members | Where-Object { "$($st.tags["$_"])" -eq $Wave }) } }) }
    $chg = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) SwitchId, Status, ResultText, RequestedBy, RequestedAtUtc, AppliedAtUtc, AfterJson FROM eps.TgtSwitch WHERE Kind = N'AuthRegistration' ORDER BY SwitchId DESC" } catch { @() }) | ForEach-Object {
        [ordered]@{ id = "$($_.SwitchId)"; status = "$($_.Status)"; text = "$($_.ResultText)"; by = "$($_.RequestedBy)"; atUtc = $_.RequestedAtUtc; report = @(if ($_.AfterJson -is [string] -and "$($_.AfterJson)".Trim()) { try { @((ConvertFrom-Json "$($_.AfterJson)" -Depth 30).report | ForEach-Object { [ordered]@{ key = "$($_.key)"; name = "$($_.name)"; result = "$($_.result)"; reason = "$($_.reason)" } }) } catch { @() } } else { @() }) } }
    # SCALE-OUT-1: a read that stored the people in SQL is shown from there, counted and in pages
    $pg = $null; $syn = $null
    if ($st -and $st.stored) {
        $pg = Get-EpsPasskeyRollout -ConnectionString $ConnectionString -Groups @($st.groups) -GroupId $Group -Wave $Wave -MissingPage $MissingPage -PeoplePage $PeoplePage
        $syn = Get-EpsPasskeySyncedOutside -ConnectionString $ConnectionString -InGroups @($st.groups | Where-Object { $_.level -eq 'PasskeySynced' } | ForEach-Object { $_.id }) -Page $SyncedPage
        $waves = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT TOP (500) TagValue FROM eps.AuthRegScope WHERE ScopeId LIKE N'scope:%' AND TagValue IS NOT NULL ORDER BY TagValue" | Where-Object { $_ } | ForEach-Object { "$($_.TagValue)" })
    }
    $ro = if ($pg) { @{ Groups = $pg.Groups; Missing = $pg.Missing } } elseif ($st) { Get-EpsArRollout -Groups $grp -Passkeys $st.passkeys -People $st.people } else { $null }
    [ordered]@{
        version = "$($b.version)"; right = $script:EpsArRight; aaGuids = @($aa); waveAttribute = "$($b.waveTagAttribute)"; waves = @($waves); wave = "$Wave"
        items = @($b.items | ForEach-Object { [ordered]@{ key = "$($_.key)"; step = [int]$_.step; kind = "$($_.kind)"; name = "$($_.name)"; level = "$($_.level)"; description = "$($_.description)"; proven = (-not ($_.verifyBeforeDeploy -eq $true) -or $proven -contains "$($_.key)") } })
        picked = @($pick); plan = @($plan); undo = $(if ($undo) { [ordered]@{ changeId = $undo.changeId } } else { $null })
        compliance = @(if ($st) { Get-EpsArCompliance -Baseline $b -State $st })
        check = $(if ($chk) { [ordered]@{ atUtc = "$($chk.atUtc)"; by = "$($chk.by)"; unread = @($chk.unread); capped = @($chk.capped) } } else { $null })
        fido2 = $(if ($chk -and $chk.fido2) { [ordered]@{ state = "$($chk.fido2.state)"; isAttestationEnforced = $chk.fido2.isAttestationEnforced; keyRestriction = $(if ($chk.fido2.keyRestrictions.isEnforced -eq $true) { "$($chk.fido2.keyRestrictions.enforcementType)" } else { 'off' }); aaGuids = @($chk.fido2.keyRestrictions.aaGuids); defaultPasskeyProfile = "$($chk.fido2.defaultPasskeyProfile)"; profilesOn = [bool]@($chk.fido2.passkeyProfiles | Where-Object { $_ }).Count } } else { $null })
        tap = $(if ($chk -and $chk.tap) { [ordered]@{ state = "$($chk.tap.state)"; isUsableOnce = [bool]$chk.tap.isUsableOnce; defaultLifetimeInMinutes = $chk.tap.defaultLifetimeInMinutes; maximumLifetimeInMinutes = $chk.tap.maximumLifetimeInMinutes } } else { $null })
        profiles = @($profiles); campaign = $campaign
        strengths = @(if ($chk) { @($chk.strengths | Where-Object { $_ } | ForEach-Object { [ordered]@{ id = "$($_.id)"; name = "$($_.displayName)"; combinations = @($_.allowedCombinations); aaGuids = @($_.combinationConfigurations | Where-Object { "$($_.'@odata.type')" -match 'fido2' } | ForEach-Object { @($_.allowedAAGUIDs) } | Where-Object { $_ }); eps = "$($_.displayName)".StartsWith("$($b.prefix)", [StringComparison]::Ordinal) } }) })
        groups = @($grp | ForEach-Object { [ordered]@{ id = $_.id; name = $_.name; level = $_.level; members = $(if ($pg) { $gid0 = "$($_.id)"; [int](@($pg.Groups | Where-Object { $_.id -eq $gid0 })[0].members) } else { @($_.members).Count }) } })
        paging = $(if ($pg) { [ordered]@{ size = $script:EpsPkPageSize; group = $Group; missing = [ordered]@{ page = (Get-EpsPasskeyPage $MissingPage).Page; total = $pg.MissingTotal }; people = [ordered]@{ page = (Get-EpsPasskeyPage $PeoplePage).Page; total = $pg.PeopleTotal }; synced = [ordered]@{ page = (Get-EpsPasskeyPage $SyncedPage).Page; total = $syn.Total }; changeLog = (Get-EpsPasskeyMark -ConnectionString $ConnectionString).Text } } elseif ($nt = Get-EpsScaleOutNote -ConnectionString $ConnectionString -Job 'Registration') { [ordered]@{ changeLog = $nt } } else { $null })
        passkeys = @(if ($pg) { $pg.People } elseif ($st) { Get-EpsArPasskeyRows -Groups $grp -Passkeys $st.passkeys -People $st.people })
        syncedOutside = @(if ($syn) { $syn.People } elseif ($st) { @($st.syncedOutside | Select-Object -First 500) }); syncedRead = $(if ($syn) { [bool]$syn.Known } elseif ($st) { [bool]$st.syncedRead } else { $false })
        rollout = $(if ($ro) { [ordered]@{ groups = @($ro.Groups); missing = @($ro.Missing) } } else { $null })
        checks = @(if ($chk) { @($chk.checks) }); changes = @($chg)
    }
}
