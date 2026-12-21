# EntraPolicySuite -- Targeting Packages: switch Dynamic -> Assigned, rollback, and Intune assignments (TARGETING-ADJUSTMENTS
# v5 Principle 0, items 12, 13, 14, 28, 34; build spec "Switch workflow", "Intune view and linking wizard").
#
#   Principle 0 (owner 2026-12-06): "all changes are contolled by operator actions. nothing gets impemented automticaly by
#   an engine of these major changes like changing ca policies or intune policies". So every function here that changes a
#   CA policy or an Intune assignment runs ONLY from an operator's signed request (eps.JobRequest, Job TargetingSwitch),
#   applied by the engine; nothing here is called by a schedule, a monitor or an automatic rollback (item 28 DROPPED).
#   Red parity after a switch only PRE-FILLS a rollback for an operator to sign (New-EpsTgtRollbackDraft).
#
#   Every write uses the stage-move pattern (item 13): read live -> refuse when it changed since the preview (-Expected) ->
#   backup -> write -> read back. After a change Microsoft accepted nothing is put back: a different list is said with its names. A CA policy is changed through Invoke-EpsTgtCaSlotSwap in
#   EPS-CaWrite.ps1 (the engine-only file that holds every Conditional Access write), which goes through the CA edit path.
#   An Intune write needs a per-operation delegated grant (owner item 34: Intune write rights are never standing): without
#   one the request is kept as "needs delegation", prepared, and nothing is written.
#
#   Both directions (TGT-SWITCH-MENU-1, 2.1.99, owner 2026-12-07 "chg the targetting here t the available groups (dynamics and
#   assinged) if both exist"): a switch replaces the group in one slot by its TWIN of the other type - Dynamic -> Assigned, or
#   back, Assigned -> Dynamic - through the same request, preview, rules and stage-move write; nothing here assumes a side.
#
#   Web side (no Graph, no write outside EPS's SQL): Get-EpsTgtSwitchPreview -FromSnapshot, New-EpsTgtSwitchRequest,
#   New-EpsTgtIntuneAssignRequest, Approve-EpsTgtSwitchRequest. Engine side: Invoke-EpsTgtSwitch (switch, roll back and
#   Intune assign alike, through Invoke-EpsTgtSwitchJob).

Set-StrictMode -Off
# 2.1.162 GROUP-PAIRS-1 (DESIGN 24.8 step 4): the live check compares the two groups in SQL (Get-EpsGroupPairCompare), never in memory
if (-not (Get-Command Get-EpsGroupPairCompare -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-GroupPairs.ps1') }

# 2.1.162 CA-MOVE-1 (DESIGN 24.4, owner 2026-12-20 "equal means equal"): the 2 % / 2 member tolerance is gone - only an exact match is green
# Intune collections EPS can assign: the path, the assign body's key, the right a write needs
$script:EpsTgtIntuneCollections = @{
    configurationPolicies     = @{ Path = 'deviceManagement/configurationPolicies'; Key = 'assignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    deviceConfigurations      = @{ Path = 'deviceManagement/deviceConfigurations'; Key = 'assignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    deviceCompliancePolicies  = @{ Path = 'deviceManagement/deviceCompliancePolicies'; Key = 'assignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    intents                   = @{ Path = 'deviceManagement/intents'; Key = 'assignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    # 2.1.158 (Invardia 2026-12-19): platform scripts take the narrower right - Microsoft Graph beta lists DeviceManagementConfiguration.ReadWrite.All
    # for their assign, and for the read of their assignments (application permissions); the three other script kinds list the scripts right only
    deviceManagementScripts   = @{ Path = 'deviceManagement/deviceManagementScripts'; Key = 'deviceManagementScriptAssignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    deviceHealthScripts       = @{ Path = 'deviceManagement/deviceHealthScripts'; Key = 'deviceHealthScriptAssignments'; Right = 'DeviceManagementScripts.ReadWrite.All' }
    deviceEnrollmentConfigurations = @{ Path = 'deviceManagement/deviceEnrollmentConfigurations'; Key = 'enrollmentConfigurationAssignments'; Right = 'DeviceManagementServiceConfig.ReadWrite.All' }
    mobileApps                = @{ Path = 'deviceAppManagement/mobileApps'; Key = 'mobileAppAssignments'; Right = 'DeviceManagementApps.ReadWrite.All' }
    # 2.1.151 INTUNE-ALL-KINDS-1 (owner 2026-12-18): the other kinds a group can be linked to - the same write rights as above (granted per
    # change, never standing; nothing new). Mode PerItem = no assign action: each assignment is created / deleted on its own (Autopilot).
    # Policy sets are read only: their assignments change through the policy set itself, in Intune.
    iosManagedAppProtections         = @{ Path = 'deviceAppManagement/iosManagedAppProtections'; Key = 'assignments'; Right = 'DeviceManagementApps.ReadWrite.All' }
    androidManagedAppProtections     = @{ Path = 'deviceAppManagement/androidManagedAppProtections'; Key = 'assignments'; Right = 'DeviceManagementApps.ReadWrite.All' }
    windowsManagedAppProtections     = @{ Path = 'deviceAppManagement/windowsManagedAppProtections'; Key = 'assignments'; Right = 'DeviceManagementApps.ReadWrite.All' }
    mobileAppConfigurations          = @{ Path = 'deviceAppManagement/mobileAppConfigurations'; Key = 'assignments'; Right = 'DeviceManagementApps.ReadWrite.All' }
    targetedManagedAppConfigurations = @{ Path = 'deviceAppManagement/targetedManagedAppConfigurations'; Key = 'assignments'; Right = 'DeviceManagementApps.ReadWrite.All' }
    windowsFeatureUpdateProfiles     = @{ Path = 'deviceManagement/windowsFeatureUpdateProfiles'; Key = 'assignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    windowsQualityUpdateProfiles     = @{ Path = 'deviceManagement/windowsQualityUpdateProfiles'; Key = 'assignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    windowsDriverUpdateProfiles      = @{ Path = 'deviceManagement/windowsDriverUpdateProfiles'; Key = 'assignments'; Right = 'DeviceManagementConfiguration.ReadWrite.All' }
    deviceShellScripts               = @{ Path = 'deviceManagement/deviceShellScripts'; Key = 'deviceManagementScriptAssignments'; Right = 'DeviceManagementScripts.ReadWrite.All' }
    deviceCustomAttributeShellScripts = @{ Path = 'deviceManagement/deviceCustomAttributeShellScripts'; Key = 'deviceManagementScriptAssignments'; Right = 'DeviceManagementScripts.ReadWrite.All' }
    windowsAutopilotDeploymentProfiles = @{ Path = 'deviceManagement/windowsAutopilotDeploymentProfiles'; Key = 'assignments'; Right = 'DeviceManagementServiceConfig.ReadWrite.All'; Mode = 'PerItem' }
}
$script:EpsTgtIncludeType = '#microsoft.graph.groupAssignmentTarget'
$script:EpsTgtExcludeType = '#microsoft.graph.exclusionGroupAssignmentTarget'
# CORE's eps.TgtSwitch (sql/eps-schema.sql v49) read in this file's words: Kind = CA | Intune | IntuneAssign (the row's
# TargetKind, or IntuneAssign), Action = switch | rollback | assign (the row's Kind), the group / text / rollback columns
$script:EpsTgtSwitchCols = "SwitchId, CASE WHEN Kind IN (N'IntuneAssign', N'IntuneBaseline') THEN Kind ELSE TargetKind END AS Kind, CASE Kind WHEN N'Rollback' THEN N'rollback' WHEN N'IntuneAssign' THEN N'assign' WHEN N'IntuneBaseline' THEN N'baseline' WHEN N'GroupCreate' THEN N'create' ELSE N'switch' END AS Action, PackageId, TargetId, TargetType, TargetName, Slot, CONVERT(NVARCHAR(36), FromObjectId) AS FromGroupId, CONVERT(NVARCHAR(36), ToObjectId) AS ToGroupId, FilterId, FilterMode, ExpectedHash, RequestJson, BeforeJson, AfterJson, Status, ResultText AS StatusText, RequestedBy, ApprovedBy, Reason, RollbackOfId AS RollbackOf, RequestedAtUtc AS CreatedAtUtc, AppliedAtUtc"

# ---- the feature switches (review M item 1): a switched-off feature refuses at the click AND in the engine ------------------
function Get-EpsTgtFeatureOff {
    <#
      $null while -Key (TargetingReports.Enabled, on by default since 2.1.103) is on, else the plain text. 2.1.148 (owner 2026-12-17): switching,
      rolling back and linking depend on no setting - a person's own click, with its preview, backup and roll back
      "<What> is switched off - switch it on in Settings > <the feature's settings group>" (the words of Get-EpsSwitchedOffText,
      EPS-SqlStore.ps1). A setting that cannot be read = off (fail closed). Used by the web's click check, the bridge and the
      engine's own entry points.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('TargetingReports.Enabled')][string]$Key, [string]$What)
    $on = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $Key -Default 'true')" -eq 'true' } catch { $false }
    if ($on) { return $null }
    $where = 'Settings > EPS-assigned groups: reports'
    if (Get-Command Get-EpsSwitchedOffText -ErrorAction SilentlyContinue) { $t = "$(Get-EpsSwitchedOffText -Key $Key)"; if ($t -match ' - switch (?:it|them) on in (Settings > .+)$') { $where = $Matches[1] } }
    if (-not $What) { $What = 'Making and mailing the targeting reports' }
    "$What is switched off - switch it on in $where"
}

# ---- parity (item 12) - PURE ------------------------------------------------------------------------------------------------
function Get-EpsTgtParity {
    <#
      PURE. Member-level parity of a Dynamic group and its Assigned twin: missing (in the Dynamic, not in the Assigned) and
      extra (the other way), by id with names. 2.1.162 CA-MOVE-1 (DESIGN 24.4 "equal means equal"): green = exactly the same members,
      any difference is red; expected 0 handled; a paused / errored Dynamic group is never green (yellow). -From / -To: @(@{ Id; Name; Type }).
    #>
    param([object[]]$From = @(), [object[]]$To = @(), [string]$ProcessingState = 'On')
    $f = @{}; foreach ($m in $From) { if ($m) { $f["$($m.Id)".ToLowerInvariant()] = $m } }
    $t = @{}; foreach ($m in $To) { if ($m) { $t["$($m.Id)".ToLowerInvariant()] = $m } }
    $missing = @(foreach ($k in $f.Keys) { if (-not $t.ContainsKey($k)) { $f[$k] } })
    $extra = @(foreach ($k in $t.Keys) { if (-not $f.ContainsKey($k)) { $t[$k] } })
    $diff = $missing.Count + $extra.Count; $base = [math]::Max($f.Count, $t.Count)
    $pct = if ($base) { 100.0 * $diff / $base } else { 0 }
    $colour = if ($diff -eq 0) { 'green' } else { 'red' }
    if ("$ProcessingState" -and "$ProcessingState" -notin 'On', 'Evaluated', '') { $colour = $(if ($colour -eq 'green') { 'yellow' } else { $colour }) }
    $types = @(@($From + $To) | Where-Object { $_ } | ForEach-Object { "$($_.Type)" } | Where-Object { $_ -in 'user', 'device' } | Select-Object -Unique)
    @{ Colour = $colour; Missing = $missing; Extra = $extra; Percent = [math]::Round($pct, 2); FromCount = $f.Count; ToCount = $t.Count; Mixed = ($types.Count -gt 1) }
}

# 2.1.162 CA-MOVE-1 (DESIGN 24.7): the package-mode rules of 2.1.148 (Test-EpsTgtModeSwitch / Test-EpsTgtModeRules: the switch of a whole package stopped
# for three things only and let every other difference through) are gone - every switch, of one policy or of a package, takes the strict rules below

function Test-EpsTgtSwitchRules {
    <#
      PURE. May this switch go ahead? Exclude slot: ZERO missing (nobody may lose an exclusion). Include slot: green parity.
      CA: a group holding users AND devices is never linked to CA (item 14). Returns @{ Ok; Reasons }.
    #>
    param([Parameter(Mandatory)]$Parity, [ValidateSet('include', 'exclude')][string]$Slot, [ValidateSet('CA', 'Intune')][string]$Kind)
    # TGT-SWITCH-MENU-1 (2.1.99): the same rules both ways - Dynamic -> Assigned and back (Assigned -> Dynamic); -Parity is
    # always "the group in the slot now" (From) against "the group that replaces it" (To)
    # 2.1.162 CA-MOVE-1 (DESIGN 24.4 "equal means equal"; owner: plain words): ANY difference stops it, said with the names - the words the package switch
    # gave before (2.1.148 / 2.1.161 EXACT-1), now for every switch: a lost exclusion, an empty new group, the people only in one of the two groups
    $r = [System.Collections.Generic.List[string]]::new()
    # 2.1.162 GROUP-PAIRS-1: a parity made in SQL (Get-EpsGroupPairCompare) carries the EXACT counts (MissingCount / ExtraCount) beside the first names only;
    # one made in memory, the whole lists - the counts and "and N more" come from the counts, the names from the lists
    $miss = @($Parity.Missing | Where-Object { $_ }); $extra = @($Parity.Extra | Where-Object { $_ })
    $nMiss = if ($null -ne $Parity.MissingCount) { [long]$Parity.MissingCount } else { $miss.Count }
    $nExtra = if ($null -ne $Parity.ExtraCount) { [long]$Parity.ExtraCount } else { $extra.Count }
    $nm = { param($l, [long]$n) $x = @(@($l) | Where-Object { $_ } | ForEach-Object { if ("$($_.Name)") { "$($_.Name)" } else { "$($_.Id)" } } | Sort-Object); $all = [math]::Max([long]$n, [long]$x.Count); "$(@($x | Select-Object -First 10) -join ', ')$(if ($all -gt [math]::Min(10, $x.Count)) { " and $($all - [math]::Min(10, $x.Count)) more" })" }
    if ($Slot -eq 'exclude') {
        if ($nMiss) { $r.Add("would lose their exclusion: $(& $nm $miss $nMiss)") }
        if ($nExtra) { $r.Add("would be left out of it as well: $(& $nm $extra $nExtra). A left-out group moves when both groups hold exactly the same members") }
    } elseif ($nMiss -or $nExtra) {
        if ($nMiss -and -not [long]"0$($Parity.ToCount)") { $r.Add("the new group is empty, the one in use has $nMiss $(if ($nMiss -eq 1) { 'person' } else { 'people' })") }
        else { $r.Add("not the same members$(if ($nMiss) { " - only in the group in use: $(& $nm $miss $nMiss)" })$(if ($nExtra) { " - only in the new group: $(& $nm $extra $nExtra)" }). It moves when both groups hold exactly the same members") }
    } elseif ($Parity.Colour -ne 'green') { $r.Add("the rule of the Entra dynamic group is not on, so Microsoft Entra does not keep its members") }
    if ($Kind -eq 'CA' -and $Parity.Mixed) { $r.Add('the group holds users AND devices - it cannot be linked to Conditional Access') }
    @{ Ok = -not $r.Count; Reasons = @($r) }
}

# ---- Intune assignments: canonical form, hash, merge, validity (items 13, 14) - PURE ------------------------------------
function ConvertTo-EpsTgtAssignmentTuple {
    # PURE. One assignment -> @{ Role (include|exclude|allusers|alldevices|other); GroupId; FilterId; FilterType; Intent }
    param($Assignment)
    $t = $Assignment.target
    $type = "$($t.'@odata.type')"
    $role = switch -Regex ($type) { 'exclusionGroupAssignmentTarget$' { 'exclude'; break } 'groupAssignmentTarget$' { 'include'; break } 'allLicensedUsersAssignmentTarget$' { 'allusers'; break } 'allDevicesAssignmentTarget$' { 'alldevices'; break } default { 'other' } }
    $ft = "$($t.deviceAndAppManagementAssignmentFilterType)"; if ($ft -eq 'none') { $ft = '' }
    @{ Role = $role; GroupId = "$($t.groupId)".ToLowerInvariant(); FilterId = $(if ($ft) { "$($t.deviceAndAppManagementAssignmentFilterId)".ToLowerInvariant() } else { '' }); FilterType = $ft; Intent = "$($Assignment.intent)" }
}

function Get-EpsTgtIntuneHash {
    <#
      PURE. The hash of an object's GROUP assignments (role, group, filter, filter type, intent), order-free - the same from
      the live object (the engine) and from the snapshot's link rows (the web preview), so "changed since you looked" is the
      same question on both sides. -Tuples: @(@{ Role; GroupId; FilterId; FilterType; Intent }).
    #>
    param([object[]]$Tuples = @())
    $keys = @($Tuples | Where-Object { $_ -and $_.Role -in 'include', 'exclude' } | ForEach-Object { "$($_.Role)|$("$($_.GroupId)".ToLowerInvariant())|$("$($_.FilterId)".ToLowerInvariant())|$("$($_.FilterType)".ToLowerInvariant())|$("$($_.Intent)".ToLowerInvariant())" } | Sort-Object)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($keys -join "`n")))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function ConvertTo-EpsTgtAssignBody {
    # PURE. A live assignment as it goes back into an assign call: everything kept (target with its filter, intent,
    # settings) except the read-only id / source fields and top-level annotations (item 13: read-merge-write keeps intent,
    # per-assignment settings and filters)
    param($Assignment)
    $h = ConvertTo-Json -InputObject $Assignment -Depth 20 -Compress | ConvertFrom-Json -AsHashtable -Depth 20
    $o = [ordered]@{}
    foreach ($k in @($h.Keys)) { if ("$k" -in 'id', 'source', 'sourceId' -or "$k" -like '@odata.*' -and "$k" -ne '@odata.type') { continue }; $o[$k] = $h[$k] }
    $o
}

function Merge-EpsTgtAssignments {
    <#
      PURE. The new assignment list: the live list with -Swap @{ Slot; From; To } (the group in that slot replaced, all its
      other settings kept) and / or -Add @(@{ GroupId; Role; FilterId; FilterType; Intent; Settings }) appended. Every other
      assignment stays exactly as it is. Returns @{ Ok; Reason; List; Changed }.
    #>
    # 2.1.111 INTUNE-STAGES-1: -Remove @(group ids) = those groups' include / exclude assignments left out (a stage move, an unassign); a
    # group to remove that is not assigned any more refuses the merge; -Add is checked against the list AFTER the removals
    # 2.1.111 review A M4: a change with -Remove that leaves no include (nor all users / all devices) is refused unless -AllowNone (the person ticked "remove all assignments")
    # 2.1.162 INTUNE-MOVE-1 (DESIGN 24.8 step 5): -Swaps @(@{ Slot; From; To }) = several groups of ONE object swapped in the same write (an object can use an Entra
    # dynamic group in its include AND its exclude slot); each keeps its filter, intent and settings; -Swap is one of them
    param([object[]]$Live = @(), [hashtable]$Swap, [object[]]$Add = @(), [string[]]$Remove = @(), [switch]$AllowNone, [object[]]$Swaps = @())
    $sws = @(@(if ($Swap) { $Swap }) + @($Swaps | Where-Object { $_ }))
    $rm = @($Remove | Where-Object { "$_" } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    foreach ($g in $rm) { if (-not @($Live | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ } | Where-Object { $_.Role -in 'include', 'exclude' -and $_.GroupId -eq $g }).Count) { return @{ Ok = $false; Reason = "the group $g is not assigned to this object any more - read the object again" } } }
    if ($rm.Count) { $Live = @($Live | Where-Object { $tp0 = ConvertTo-EpsTgtAssignmentTuple $_; -not ($tp0.Role -in 'include', 'exclude' -and $rm -contains $tp0.GroupId) }) }
    $list = [System.Collections.Generic.List[object]]::new(); $hit = 0; $hits = @{}
    foreach ($a in $Live) {
        $b = ConvertTo-EpsTgtAssignBody $a
        if ($sws.Count) {
            $tp = ConvertTo-EpsTgtAssignmentTuple $a
            foreach ($w in $sws) { if ($tp.Role -eq "$($w.Slot)" -and $tp.GroupId -eq "$($w.From)".ToLowerInvariant()) { $b.target.groupId = "$($w.To)"; $hit++; $hits["$($w.Slot)|$("$($w.From)".ToLowerInvariant())"] = $true; break } }
        }
        $list.Add($b)
    }
    foreach ($w in $sws) {
        if (-not $hits["$($w.Slot)|$("$($w.From)".ToLowerInvariant())"]) { return @{ Ok = $false; Reason = "the $($w.Slot) slot no longer holds the group being replaced - read the object again" } }
        if (@($Live | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ } | Where-Object { $_.Role -eq "$($w.Slot)" -and $_.GroupId -eq "$($w.To)".ToLowerInvariant() }).Count) { return @{ Ok = $false; Reason = 'the new group is already assigned in that slot' } }
    }
    foreach ($n in $Add) {
        $have = @($Live | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ } | Where-Object { $_.GroupId -eq "$($n.GroupId)".ToLowerInvariant() })
        if ($have.Count) { return @{ Ok = $false; Reason = "the group $($n.GroupId) is already assigned to this object ($($have[0].Role)) - change that assignment instead" } }
        $tgt = [ordered]@{ '@odata.type' = $(if ("$($n.Role)" -eq 'exclude') { $script:EpsTgtExcludeType } else { $script:EpsTgtIncludeType }); groupId = "$($n.GroupId)" }
        if ($n.FilterId -and "$($n.FilterType)" -in 'include', 'exclude') { $tgt.deviceAndAppManagementAssignmentFilterId = "$($n.FilterId)"; $tgt.deviceAndAppManagementAssignmentFilterType = "$($n.FilterType)" }
        $o = [ordered]@{ target = $tgt }
        if ($n.Intent) { $o.intent = "$($n.Intent)" }
        if ($n.Settings) { $o.settings = $n.Settings }
        $list.Add($o)
    }
    if ($rm.Count -and -not $AllowNone -and -not @($list | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ } | Where-Object { $_.Role -in 'include', 'allusers', 'alldevices' }).Count) { return @{ Ok = $false; Reason = 'after this nobody gets the object: no include assignment would remain (only on purpose: remove all assignments)' } }
    @{ Ok = $true; List = $list.ToArray(); Changed = $hit + @($Add).Count + $rm.Count }
}

function Test-EpsTgtIntuneAssignment {
    <#
      PURE. item 14: the combinations Intune does not support are refused before anything is sent - an assignment filter on
      an exclude; user groups excluded where device groups are included (or the other way round); a mixed user + device
      group as an exclude. -List: the assign bodies; -GroupKinds @{ groupId = user | device | mixed }; -IsApp: an app
      assignment needs an intent. Returns @{ Ok; Reasons }.
    #>
    param([object[]]$List = @(), [hashtable]$GroupKinds = @{}, [switch]$IsApp)
    $r = [System.Collections.Generic.List[string]]::new()
    $inc = [System.Collections.Generic.HashSet[string]]::new(); $exc = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($a in $List) {
        $tp = ConvertTo-EpsTgtAssignmentTuple $a
        $kind = "$($GroupKinds[$tp.GroupId])"
        if ($tp.Role -eq 'exclude') {
            if ($tp.FilterType) { $r.Add("an assignment filter on an exclude ($($tp.GroupId)) is not supported by Intune") }
            if ($kind -eq 'mixed') { $r.Add("$($tp.GroupId) holds users and devices - it cannot be an exclude") }
            if ($kind) { [void]$exc.Add($kind) }
        } elseif ($tp.Role -eq 'include') { if ($kind) { [void]$inc.Add($kind) } }
        elseif ($tp.Role -eq 'allusers') { [void]$inc.Add('user') } elseif ($tp.Role -eq 'alldevices') { [void]$inc.Add('device') }
        if ($IsApp -and $tp.Role -eq 'include' -and -not $tp.Intent) { $r.Add("an app assignment needs an intent (required, available or uninstall) for $($tp.GroupId)") }
    }
    if ($exc.Contains('user') -and $inc.Contains('device')) { $r.Add('user groups are excluded where device groups are included - Intune does not support that mix') }
    if ($exc.Contains('device') -and $inc.Contains('user')) { $r.Add('device groups are excluded where user groups are included - Intune does not support that mix') }
    @{ Ok = -not $r.Count; Reasons = @($r) }
}

# ---- 2.1.146 DEPLOY-READY-1: the three things before a new Intune assignment -------------------------------------------------
function Get-EpsTgtIntuneReady {
    <#
      DESIGN 15.2b (owner 2026-12-17: "the ca policy deployment should have a dependency to a) prefix naming, b) type of groups c) actual
      groups are deployed - same for intune"). Before a group is ADDED to an Intune object (link, stage move, switch): the prefix and the
      group type are chosen, and each group is the one of its definition with that name and type, in the tenant. The check itself is the
      shared Get-EpsDeployReady (EPS-DeployReady.ps1); here each group asked for is also compared with the one it found, so an old-name
      group or one of the other type is refused. -Groups: @(@{ GroupId; DefinitionId; Role }) - GroupId empty = the definition's group is
      not made yet; DefinitionId is read when left out. -Live: the engine, right before the write. Fails closed. Never asked for a
      removal or a roll back. -> @{ Ok; Reason; PrefixChosen; TypeChosen; GroupType; Groups; Missing }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Groups = @(), [switch]$Live, [ValidateSet('Intune', 'CA')][string]$Module = 'Intune')
    $out = @{ Ok = $false; Reason = ''; PrefixChosen = $false; TypeChosen = $false; GroupType = ''; Groups = @(); Missing = @(); Module = $Module }
    $why = [System.Collections.Generic.List[string]]::new(); $odd = [System.Collections.Generic.List[object]]::new(); $asked = [System.Collections.Generic.List[object]]::new()
    try {
        if (-not (Get-Command Get-EpsDeployReady -ErrorAction SilentlyContinue)) { throw 'the check is not loaded in this process' }
        $out.GroupType = "$(Get-EpsTgtChosenType -ConnectionString $ConnectionString -Package $Module)"
        foreach ($g in @($Groups | Where-Object { $_ })) {
            $gid = "$($g.GroupId)".ToLowerInvariant(); $def = "$($g.DefinitionId)"; $name = ''; $role = $(if ("$($g.Role)" -match '^(?i)exc') { 'exclude' } else { 'include' })
            if ($gid) {
                $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $gid } -Query 'SELECT DefinitionId AS ReadyDefinitionId, DisplayName FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) AND Unmanaged = 0')[0]
                if ($r) { $name = "$($r.DisplayName)"; if (-not $def) { $def = "$($r.ReadyDefinitionId)" } }
            }
            if (-not $def) { $odd.Add([pscustomobject]@{ DefinitionId = ''; Name = $(if ($name) { $name } else { $gid }); Role = $role; ObjectId = $gid; State = 'wrong'; Members = $null; Reason = 'not a group Entra Policy Suite manages' }); continue }
            $asked.Add(@{ DefinitionId = $def; Role = $role; GroupId = $gid; Name = $name })
        }
        $rd = Get-EpsDeployReady -ConnectionString $ConnectionString -Module $Module -Needs @($asked | ForEach-Object { @{ DefinitionId = $_.DefinitionId; Role = $_.Role } }) -Live:$Live
        if (-not $rd) { throw 'no answer' }
        $out.PrefixChosen = [bool]$rd.PrefixChosen; $out.TypeChosen = [bool]$rd.TypeChosen; $out.Missing = @($rd.Missing)
        $list = @($rd.Groups | Where-Object { $_ })
        foreach ($a in $asked) {
            $hit = @($list | Where-Object { "$($_.DefinitionId)" -eq $a.DefinitionId })[0]
            if (-not $hit) { $odd.Add([pscustomobject]@{ DefinitionId = $a.DefinitionId; Name = $(if ($a.Name) { $a.Name } else { $a.DefinitionId }); Role = $a.Role; ObjectId = $a.GroupId; State = 'unknown'; Members = $null; Reason = 'there was no answer for it' }); continue }
            if ($a.GroupId -and "$($hit.ObjectId)" -ine $a.GroupId) { $odd.Add([pscustomobject]@{ DefinitionId = $a.DefinitionId; Name = $(if ($a.Name) { $a.Name } else { $a.GroupId }); Role = $a.Role; ObjectId = $a.GroupId; State = 'wrong'; Members = $null; Reason = "not the group with the chosen prefix and type - use $($hit.Name)$(if ($out.GroupType -in 'Assigned', 'EpsAssigned' -and $a.Name -match '(?i)[-_]Dynamic$') { '. To go back to the Entra dynamic group, use Roll back in its Actions menu' })" }) }
        }
        $out.Groups = @($list) + @($odd)
        if (-not $rd.Ok) { $why.Add("$(if ($rd.Reason) { $rd.Reason } else { 'the prefix, the group type and the groups are not all in place' })") }
        foreach ($o in $odd) { $why.Add("$($o.Name): $($o.Reason)") }
    } catch { $why.Add("the names, the group type and the groups could not be checked ($((("$($_.Exception.Message)") -split '->')[-1].Trim())) - nothing is assigned on a doubt") }

    $out.Reason = @($why | Select-Object -Unique) -join '; '
    $out.Ok = -not $why.Count
    $out
}

function Get-EpsTgtOldNameWhy {
    # SQL READ. 2.1.146 NEW-NAMES-1: '' = the group may come into a policy or an Intune object; else why not (a group of a package in
    # $script:EpsTgtNewNamesOnly without the chosen prefix). Never asked for a roll back.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupId)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupId } -Query 'SELECT DisplayName AS ToName, PackageId FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
    if (-not $r -or -not "$($r.ToName)" -or $script:EpsTgtNewNamesOnly -notcontains "$($r.PackageId)") { return '' }
    $px = "$((Get-EpsTgtPrefixes -ConnectionString $ConnectionString -Package "$($r.PackageId)").Target)"
    if (Test-EpsTgtNewName -Name "$($r.ToName)" -Prefix $px) { return '' }
    "$($r.ToName) has an old name - create the group that starts with $px first (Definitions), then switch to that one"
}

function ConvertTo-EpsTgtDeployView {
    # PURE. The check as the page shows it (the plan's deploy): the two choices, then each group once with its members ($null = not known)
    param($Ready)
    if (-not $Ready) { return $null }
    $seen = @{}
    [ordered]@{ module = $(if ("$($Ready.Module)") { "$($Ready.Module)" } else { 'Intune' }); ok = [bool]$Ready.Ok; reason = "$($Ready.Reason)"; prefixChosen = [bool]$Ready.PrefixChosen; typeChosen = [bool]$Ready.TypeChosen; groupType = "$($Ready.GroupType)"
        groups = @(foreach ($g in @($Ready.Groups | Where-Object { $_ })) { $k = "$($g.DefinitionId)|$($g.ObjectId)|$($g.Role)|$($g.State)"; if ($seen[$k]) { continue }; $seen[$k] = 1
            [ordered]@{ definitionId = "$($g.DefinitionId)"; name = "$($g.Name)"; type = "$($g.Type)"; role = "$($g.Role)"; objectId = "$($g.ObjectId)"; state = "$($g.State)"; members = $(if ("$($g.Members)" -match '^\d+$') { [int]"$($g.Members)" } else { $null }); reason = "$($g.Reason)" } }) }
}

# ---- the delegated Intune write grant (owner item 34) -----------------------------------------------------------------------
function Test-EpsTgtIntuneWriteGrant {
    <#
      Is there a per-operation grant for this request NOW: a row in eps.TgtWriteGrant for the operation and the right, not
      expired, not used - and, when the engine's Graph token is a JWT, that token carries the right. Never standing.
      Returns @{ Ok; Reason; GrantId }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$OperationId, [Parameter(Mandatory)][string]$Right, [switch]$CheckToken)
    if ("$OperationId" -notmatch '^\d{1,18}$') { return @{ Ok = $false; Reason = 'needs delegation: the change is not a stored request' } }
    $g = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = [long]$OperationId; r = $Right } -Query 'SELECT TOP 1 CONVERT(NVARCHAR(36), GrantId) AS GrantId FROM eps.TgtWriteGrant WHERE OperationId = @o AND RightName = @r AND UsedAtUtc IS NULL AND ExpiresAtUtc > SYSUTCDATETIME() ORDER BY ExpiresAtUtc DESC')[0]
    if (-not $g) { return @{ Ok = $false; Reason = "needs delegation: $Right for this one change (Intune write rights are granted per change, never standing)" } }
    if ($CheckToken) {
        try {
            $tok = Get-EpsToken -Resource 'https://graph.microsoft.com'
            $parts = "$tok".Split('.')
            if ($parts.Count -eq 3) {
                $p = $parts[1].Replace('-', '+').Replace('_', '/'); switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
                $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
                if (@($claims.roles) -notcontains $Right) { return @{ Ok = $false; Reason = "needs delegation: the grant is recorded but the engine's token does not carry $Right yet (it can take a few minutes after the grant)" } }
            }
        } catch { return @{ Ok = $false; Reason = "needs delegation: the engine's rights could not be read ($($_.Exception.Message))" } }
    }
    @{ Ok = $true; Reason = 'granted for this change'; GrantId = "$($g.GrantId)" }
}

function Test-EpsTgtTokenRight {
    # ENGINE. 2.1.162 INTUNE-MOVE-1 (Invardia's decision on -OwnMove): does the engine's Graph token carry -Right now? $true | $false; $null = the token or its
    # rights could not be read (the caller fails closed on anything but $true)
    param([Parameter(Mandatory)][string]$Right)
    try {
        $parts = "$(Get-EpsToken -Resource 'https://graph.microsoft.com')".Split('.')
        if ($parts.Count -ne 3) { return $null }
        $p = $parts[1].Replace('-', '+').Replace('_', '/'); switch ($p.Length % 4) { 2 { $p += '==' } 3 { $p += '=' } }
        $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json
        @($claims.roles) -ccontains $Right
    } catch { $null }
}

function Add-EpsTgtWriteGrant {
    # ENGINE, from a SuperAdmin's signed request (after the Intune right was granted to the engine for this change, through
    # the support / install script): records the grant for ONE operation, at most -Minutes long. Journaled.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$OperationId, [Parameter(Mandatory)][string]$Right, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [ValidateRange(5, 240)][int]$Minutes = 60, [string]$Reason,
          # 2.1.162 INTUNE-MOVE-1 (DESIGN 24.3 / 24.6, owner 2026-12-20: "intune person act under intune"; Invardia's ruling A: the grant inside the same dialog): the
          # Intune move job records the grant of ITS OWN change for the person who clicked - the Intune package Manager, no SuperAdmin. Only a change of the move
          # grid (RequestJson.move), asked by that same person, waiting for its grant, for the right of its own kind; the right is still only usable when the
          # engine's token carries it (Test-EpsTgtIntuneWriteGrant -CheckToken) - nothing is gained without the command that gives it
          [switch]$OwnMove)
    if ($OwnMove) {
        if ("$OperationId" -notmatch '^\d{1,18}$') { return @{ Result = 'refused'; Reason = 'no such request' } }
        $om = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = [long]$OperationId } -Query 'SELECT Kind, TargetKind, TargetType, Status, RequestedBy, RequestJson FROM eps.TgtSwitch WHERE SwitchId = @o')[0]
        $omReq = if ($om) { try { ConvertFrom-Json "$($om.RequestJson)" } catch { $null } }
        $omCol = if ($om) { $script:EpsTgtIntuneCollections["$($om.TargetType)"] }
        if (-not $om -or "$($om.Kind)" -ne 'IntuneAssign' -or "$($om.TargetKind)" -ne 'Intune' -or "$($om.Status)" -ne 'NeedsDelegation' -or -not $omReq -or $omReq.move -ne $true -or "$($om.RequestedBy)" -ine $Actor -or -not $omCol -or "$($omCol.Right)" -cne $Right) { return @{ Result = 'refused'; Reason = 'only the Intune move job records the grant of its own change' } }
        $omChk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'intune.switch' -PackageIds @('Intune')
        if (-not $omChk.Allowed) { return @{ Result = 'refused'; Reason = $omChk.Reason } }
        # Invardia's security decision on -OwnMove (2026-12-20, A with conditions): the engine's token must carry the right NOW - else no grant is recorded at all
        # (nothing added); a token that cannot be read is no proof either (fail closed)
        $omTok = Test-EpsTgtTokenRight -Right $Right
        if ($omTok -ne $true) { return @{ Result = 'refused'; NoRight = $true; Reason = "needs delegation: the engine's token does not carry $Right$(if ($null -eq $omTok) { ' (its rights could not be read)' }) - nothing was granted" } }
    }
    elseif ((Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'only a SuperAdmin records a write grant' } }
    # 2.1.152 AUTHREG-1: + the authentication methods write right, granted per change the same way (Authentication registration)
    # 2.1.156 AUTHREG-TAP-1: + UserAuthMethod-TAP.ReadWrite.All (a Temporary Access Pass), granted per change the same way
    if ($Right -notin @(@($script:EpsTgtIntuneCollections.Values | ForEach-Object { $_.Right }) + @('Policy.ReadWrite.AuthenticationMethod', 'UserAuthMethod-TAP.ReadWrite.All') | Select-Object -Unique)) { return @{ Result = 'refused'; Reason = "$Right is not a write right EPS grants per change" } }
    # 2.1.158 (Invardia 2026-12-19): the right to run scripts on every managed device is recorded for at most 60 minutes
    if ($Right -eq 'DeviceManagementScripts.ReadWrite.All' -and $Minutes -gt 60) { return @{ Result = 'refused'; Reason = 'the right to run scripts (DeviceManagementScripts.ReadWrite.All) is recorded for at most 60 minutes' } }
    if ("$OperationId" -notmatch '^\d{1,18}$') { return @{ Result = 'refused'; Reason = 'no such request' } }
    # 2.1.157 hardening: a sign-in methods right is granted only for its own kind of change - Policy.ReadWrite.AuthenticationMethod for an
    # Authentication registration change, UserAuthMethod-TAP.ReadWrite.All for a Temporary Access Pass change
    $needKind = @{ 'Policy.ReadWrite.AuthenticationMethod' = 'AuthRegistration'; 'UserAuthMethod-TAP.ReadWrite.All' = 'AuthRegTap' }[$Right]
    if ($needKind) {
        $k = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ o = [long]$OperationId } -Query 'SELECT Kind FROM eps.TgtSwitch WHERE SwitchId = @o' } catch { '' })"
        if ($k -cne $needKind) { return @{ Result = 'refused'; Reason = "$Right is granted only for $(if ($needKind -eq 'AuthRegTap') { 'a Temporary Access Pass change' } else { 'an Authentication registration change' }) - change $OperationId is not one" } }
    }
    $id = [guid]::NewGuid()
    # the audit record is the SuperAdmin grant's; an own-move grant is marked as one (ownMove, grantedAs) so the two are told apart (Invardia's condition 2)
    $aft = [ordered]@{ right = $Right; minutes = $Minutes; reason = $Reason }
    if ($OwnMove) { $aft.ownMove = $true; $aft.grantedAs = 'Intune package Manager (the move job, its own change)' }
    $p = @{ i = $id; o = [long]$OperationId; r = $Right; b = $Actor; m = $Minutes } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtWriteGrant' -Key "$OperationId" -Action 'Create' -Before $null -After ($aft | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
INSERT INTO eps.TgtWriteGrant (GrantId, OperationId, RightName, GrantedBy, ExpiresAtUtc) VALUES (@i, @o, @r, @b, DATEADD(minute, @m, SYSUTCDATETIME()));
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; GrantId = "$id" }
}

# ---- the preview (web: from the snapshot; engine: live) -------------------------------------------------------------------
$script:EpsTgtPlanReads = $null
function Get-EpsTgtPlanRead {
    # 2.1.159: what many plans of ONE request read alike is read once. The memo is there only while Get-EpsTgtPlanPreviews (the web's preview) runs; everywhere
    # else, the engine always, the block simply runs
    param([Parameter(Mandatory)][string]$MemoName, [Parameter(Mandatory)][scriptblock]$MemoBlock)
    if ($script:EpsTgtPlanReads -isnot [hashtable]) { return (& $MemoBlock) }
    if (-not $script:EpsTgtPlanReads.ContainsKey($MemoName)) { $script:EpsTgtPlanReads[$MemoName] = @(& $MemoBlock) }
    $script:EpsTgtPlanReads[$MemoName]
}
function Get-EpsTgtSnapMembers {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    @(Get-EpsTgtPlanRead "members|$GroupObjectId".ToLowerInvariant() { Get-EpsTgtSnapMembersNow -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId })
}
function Get-EpsTgtSnapMembersNow {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT MemberId, DisplayName, MemberType FROM eps.TgtMemberSnap WHERE GroupObjectId = @g' | ForEach-Object { @{ Id = "$($_.MemberId)"; Name = "$($_.DisplayName)"; Type = "$($_.MemberType)" } })
}

function Get-EpsTgtLiveMembers {
    # ENGINE (Graph). -Transitive (review M item 5): the people and devices a policy really reaches through the group - nested
    # groups resolved, the nested group objects themselves left out
    param([Parameter(Mandatory)][string]$GroupObjectId, [switch]$Transitive)
    $rel = if ($Transitive) { 'transitiveMembers' } else { 'members' }
    @(Invoke-EpsGraph -Path "groups/$GroupObjectId/$rel`?`$select=id,displayName,userPrincipalName&`$top=999" -All | ForEach-Object { @{ Id = "$($_.id)"; Name = $(if ($_.userPrincipalName) { "$($_.userPrincipalName)" } else { "$($_.displayName)" }); Type = (ConvertTo-EpsTgtMemberType "$($_.'@odata.type')") } } | Where-Object { -not $Transitive -or $_.Type -ne 'group' })
}

function Get-EpsTgtGroupKind {
    <# ENGINE (Graph). 2.1.162 (owner 2026-12-19 "design for 1,000,000"; never a group in memory): does the group hold users, devices or both - its
       DIRECT members, as the Intune write always judged them. ONE user and ONE device are asked for (type cast, $top=1, stop at the first one found),
       never the whole member list. -> 'user' | 'device' | 'mixed' | $null (neither). A read that fails throws (the write is not made). #>
    param([Parameter(Mandatory)][string]$GroupObjectId)
    $has = { param($t) [bool]@(Invoke-EpsGraph -Path "groups/$GroupObjectId/members/microsoft.graph.$t`?`$select=id&`$top=1" -All -MaxItems 1).Count }
    $u = & $has 'user'; $d = & $has 'device'
    if ($u -and $d) { 'mixed' } elseif ($u) { 'user' } elseif ($d) { 'device' } else { $null }
}

function Get-EpsTgtPairProcessingState {
    <#
      The rule processing state of the DYNAMIC group of a switch pair (last sync), whichever side it is on: Dynamic -> Assigned
      (the From group) or back, Assigned -> Dynamic (TGT-SWITCH-MENU-1, 2.1.99: the To group) - a paused or failing Dynamic
      group is never green, in either direction. '' when neither is a known Dynamic group.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId)
    "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $FromGroupId; t = $ToGroupId } -Query "SELECT TOP (1) ProcessingState FROM eps.TgtGroupSnap WHERE ObjectId IN (TRY_CONVERT(UNIQUEIDENTIFIER, @g), TRY_CONVERT(UNIQUEIDENTIFIER, @t)) AND GroupType = N'Dynamic' ORDER BY CASE WHEN ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g) THEN 0 ELSE 1 END")"
}

function Get-EpsTgtNameList {
    # PURE. "anna, bo and 3 more" - the first -Max names
    param([string[]]$Names = @(), [int]$Max = 20)
    $n = @($Names | Where-Object { $_ }); "$(@($n | Select-Object -First $Max) -join ', ')$(if ($n.Count -gt $Max) { " and $($n.Count - $Max) more" })"
}

function Get-EpsTgtPicksLoseText {
    # PURE. The way back would take the policy from the people added by hand: who, and the two ways out. -Slot exclude: the other way round -
    # the policy leaves them out now and would apply to them
    param([string[]]$Names = @(), [string]$Slot = 'include')
    if ($Slot -eq 'exclude') { return "$(Get-EpsTgtNameList -Names $Names) $(if ($Names.Count -eq 1) { 'was' } else { 'were' }) added by hand to the EPS-assigned group this policy excludes; after the switch back the policy would apply to them. Choose one first: a SuperAdmin takes them out on EPS-assigned groups > Groups, or give them the tag that brings them into the Entra dynamic group (if they are the only members, the group is never emptied: then use the tag)" }
    "$(if ($Names.Count -eq 1) { '1 person was' } else { "$($Names.Count) people were" }) added by hand and would lose this policy: $(Get-EpsTgtNameList -Names $Names). Choose one first: take them out in Pilot members ..., or give them the Pilot tag so the Entra dynamic group brings them in"
}

function Get-EpsTgtPicksExcludeText {
    # PURE. People added by hand to the EPS group of an EXCLUDE slot: the switch would leave them OUT of the policy. Never accepted here: who,
    # what would happen, and what helps. (The verify on Move to EPS groups compares the definition with the Entra dynamic group - the people
    # added by hand are not in it, so there is nothing to accept there for them, and it is not offered.)
    param([string[]]$Names = @())
    "$(Get-EpsTgtNameList -Names $Names) $(if ($Names.Count -eq 1) { 'was' } else { 'were' }) added by hand to the EPS-assigned group this policy excludes; after the switch the policy would no longer apply to them. A SuperAdmin takes them out on EPS-assigned groups > Groups first, or give them the tag that brings them into the Entra dynamic group (if they are the only members, the group is never emptied: then use the tag)"
}

function Get-EpsTgtPickDiff {
    <# SQL READ. 2.1.138 PILOT-MEMBERS-1: the people in the EPS group (-To) and not in the group it replaces (-From) ONLY because a person
       added them by hand (an active pick, Get-EpsTgtPicks). Accepted = also in the group's accept record (Targeting.Move.Picks.<group>);
       Open = not accepted yet. Every other difference stays a difference. -> @{ Ids; Names; Open; Accepted; Rest (-To without them); Hash } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ToGroupId, [object[]]$From = @(), [object[]]$To = @())
    $gid = "$ToGroupId".ToLowerInvariant(); $none = @{ Ids = @(); Names = @(); Open = @(); Accepted = @(); Rest = @($To | Where-Object { $_ }); Hash = '' }
    $mine = (Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($gid))[$gid]; if (-not $mine -or -not $mine.Count) { return $none }
    $in = @{}; foreach ($m in @($From)) { if ($m) { $in["$($m.Id)".ToLowerInvariant()] = $true } }
    $diff = @($To | Where-Object { $_ -and $mine.ContainsKey("$($_.Id)".ToLowerInvariant()) -and -not $in.ContainsKey("$($_.Id)".ToLowerInvariant()) }); if (-not $diff.Count) { return $none }
    $acc = @{}; $rec = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = "Targeting.Move.Picks.$gid" } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" | ConvertFrom-Json -AsHashtable } catch { $null }
    foreach ($i in @(if ($rec) { $rec.ids })) { if ($i) { $acc["$i".ToLowerInvariant()] = $true } }
    $ids = @($diff | ForEach-Object { "$($_.Id)".ToLowerInvariant() } | Sort-Object)
    @{ Ids = $ids; Names = @($diff | ForEach-Object { $(if ("$($_.Name)") { "$($_.Name)" } else { "$($_.Id)" }) } | Sort-Object); Open = @($ids | Where-Object { -not $acc.ContainsKey($_) }); Accepted = @($ids | Where-Object { $acc.ContainsKey($_) })
       Rest = @($To | Where-Object { $_ -and "$($_.Id)".ToLowerInvariant() -notin $ids })
       Hash = ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$gid|$($ids -join ',')")))).Replace('-', '').Substring(0, 24).ToLowerInvariant() }
}

function Get-EpsTgtEmptyPairWhy {
    <# SQL READ. 2.1.138 EMPTY-PAIR-1 (owner on internal 2026-12-15: "i selected 75 plicies, but only 35 could be ch, why"; agreed with
       the coordinator the same day): two groups without a stored member may be switched only when they are TRULY empty - both stored
       counts exactly 0 and really read (a count that failed is NULL), and the last verify of the Entra dynamic group computed and
       equal. '' = truly empty; else why not. The engine reads both groups live again right before the write (-SameMembers). #>
    # -ToPicks (2.1.138 PILOT-MEMBERS-1): the EPS group holds exactly this many people, all added by hand (Get-EpsTgtPickDiff) - else empty
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, [int]$ToPicks = 0)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ f = "$FromGroupId"; t = "$ToGroupId" } -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS EmptyPairId, DisplayName, GroupType, MemberCount, SeenAtUtc FROM eps.TgtGroupSnap WHERE ObjectId IN (TRY_CONVERT(UNIQUEIDENTIFIER, @f), TRY_CONVERT(UNIQUEIDENTIFIER, @t))" | Where-Object { $_ -and $_.EmptyPairId })
    $again = 'no member list is stored for {0} yet - read the members again on both groups first'
    if ($rows.Count -ne 2) { return ($again -f 'these groups') }
    $bad = @($rows | Where-Object { $_.MemberCount -isnot [int] -or [int]$_.MemberCount -ne $(if ("$($_.EmptyPairId)" -ieq $ToGroupId) { $ToPicks } else { 0 }) -or $_.SeenAtUtc -isnot [datetime] } | ForEach-Object { "$($_.DisplayName)" })
    if ($bad.Count) { return ($again -f ($bad -join ', ')) }
    $dyn = @($rows | Where-Object { "$($_.GroupType)" -eq 'Dynamic' }); if ($dyn.Count -ne 1) { return ($again -f 'these groups') }
    $v = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = "Targeting.Move.Verify.$("$($dyn[0].EmptyPairId)".ToLowerInvariant())" } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" | ConvertFrom-Json -AsHashtable } catch { $null }
    if (-not $v -or $v.computed -ne $true -or $v.equal -ne $true) { return "$($dyn[0].DisplayName) and its EPS-assigned group are both empty, and the verify has not found them the same yet - verify the group first" }
    ''
}

function Test-EpsTgtSwitchLiveRules {
    <#
      ENGINE (review M item 5). The switch rules (Test-EpsTgtSwitchRules: an exclude slot needs ZERO missing, an include slot
      green parity, CA never a mixed group) on the two groups' TRANSITIVE members read LIVE from Graph now - never the
      snapshot. A read that fails = refused (fail closed). Returns @{ Ok; Reasons; Parity }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Kind, [Parameter(Mandatory)][ValidateSet('include', 'exclude')][string]$Slot,
          [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId,
          # 2.1.138 EMPTY-PAIR-1: the plan found both groups empty - the two must hold EXACTLY the same members live (the usual rules allow
          # an include slot 2 members of difference, so one person who came into the dynamic group since would have passed)
          [switch]$SameMembers)
    # 2.1.162 CA-MOVE-1: the Conditional Access move job (Invoke-EpsCaMoveBatch, EPS-CaMove.ps1) compared THIS pair exactly a moment ago, read live and page by
    # page in SQL (never a group in memory) - that check is the one that counts, and it is not read a second time within the same policy's write
    if ((Get-Command Test-EpsCaMoveChecked -ErrorAction SilentlyContinue) -and (Test-EpsCaMoveChecked -Slot $Slot -FromGroupId $FromGroupId -ToGroupId $ToGroupId)) { return @{ Ok = $true; Reasons = @(); Parity = $null; CheckedByMove = $true } }
    # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.8 step 4; reviewer B's HIGH 2 of 2.1.161): both groups are read live page by page INTO SQL (eps.GroupPairLive) and
    # compared there (Get-EpsGroupPairCompare: EXCEPT both ways, the counts exact, the first names) - never a group in memory, at any size
    $run = [guid]::NewGuid().ToString(); $cmp = $null
    try {
        try {
            [void](Read-EpsGroupPairLiveSide -ConnectionString $ConnectionString -RunId $run -Side 'o' -GroupId $FromGroupId)
            [void](Read-EpsGroupPairLiveSide -ConnectionString $ConnectionString -RunId $run -Side 'n' -GroupId $ToGroupId)
        } catch { return @{ Ok = $false; Reasons = @("the members of the two groups could not be read live just now ($((("$($_.Exception.Message)") -split '->')[-1].Trim())) - nothing is changed on a doubt"); Parity = $null } }
        # 2.1.138 PILOT-MEMBERS-1: the people added by hand AND accepted by a person are left out of the compare - they are picks NOW (read
        # again here); one that is not accepted refuses, and every other difference is judged by the rules as before
        try {
            $pk = Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($ToGroupId, $FromGroupId)
            $acc = Get-EpsGroupPairAccepted -ConnectionString $ConnectionString -GroupIds @($ToGroupId)
            $cmp = Get-EpsGroupPairCompare -ConnectionString $ConnectionString -FromGroupId $FromGroupId -ToGroupId $ToGroupId -RunId $run -PicksTo @(if ($pk["$ToGroupId".ToLowerInvariant()]) { $pk["$ToGroupId".ToLowerInvariant()].Keys }) -PicksFrom @(if ($pk["$FromGroupId".ToLowerInvariant()]) { $pk["$FromGroupId".ToLowerInvariant()].Keys })
        } catch { return @{ Ok = $false; Reasons = @("the people added by hand could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing is changed on a doubt"); Parity = $null } }
    } finally { Clear-EpsGroupPairLive -ConnectionString $ConnectionString -RunId $run }
    $pd = Split-EpsGroupPairPicks -GroupId $ToGroupId -List @($cmp.PdList) -Accepted @($acc["$ToGroupId".ToLowerInvariant()]) -Total $cmp.PdN
    $lose = Split-EpsGroupPairPicks -GroupId $FromGroupId -List @($cmp.LoseList) -Total $cmp.LoseN
    $proc = try { Get-EpsTgtPairProcessingState -ConnectionString $ConnectionString -FromGroupId $FromGroupId -ToGroupId $ToGroupId } catch { '' }
    $par = ConvertTo-EpsGroupPairParity -Compare $cmp -ProcessingState $proc
    $r = Test-EpsTgtSwitchRules -Parity $par -Slot $Slot -Kind $Kind
    $why = [System.Collections.Generic.List[string]]::new(); foreach ($x in @($r.Reasons)) { $why.Add("checked live just now: $x") }
    # an exclude slot: nobody added by hand is ever accepted (also when the same group's people were accepted for an include slot)
    if ($Slot -eq 'exclude' -and @($pd.Ids).Count) { $why.Add("checked live just now: $(Get-EpsTgtPicksExcludeText -Names @($pd.Names))") }
    elseif (@($pd.Open).Count) { $why.Add("checked live just now: added by hand to the EPS-assigned group and not accepted for this switch: $(Get-EpsTgtNameList -Names @($pd.Names)). The switch on the Groups page shows them by name") }
    if (@($lose.Ids).Count) { $why.Add("checked live just now: $(Get-EpsTgtPicksLoseText -Names @($lose.Names) -Slot $Slot)") }
    $nd = [long]$par.MissingCount + [long]$par.ExtraCount
    if ($SameMembers -and $nd) { $why.Add("checked live just now: the groups were both empty in the plan, and now $nd member(s) are in only one of them - read the members again on both groups, then open the switch again") }
    @{ Ok = -not $why.Count; Reasons = @($why); Parity = $par }
}

function Get-EpsTgtSwitchPreview {
    <#
      What the switch would do, for the operator to look at before he signs: parity by name (missing / extra), the rules'
      verdict, and -Expected = the hash of the target as it is now (the engine refuses when the target changed since).
      -FromSnapshot (the web app): members from eps.TgtMemberSnap, the CA policy from eps.CaPolicy, the Intune links from
      eps.TgtLinkSnap - no Graph. Without it (the engine): live from Graph.
      Returns @{ Ok; Reasons; Expected; Parity; TargetName }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Kind, [Parameter(Mandatory)][string]$TargetId, [string]$TargetType,
          [Parameter(Mandatory)][ValidateSet('include', 'exclude')][string]$Slot, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, [switch]$FromSnapshot,
          # review M (item 28): the preview of a ROLLBACK - the parity is shown for information only; Ok depends only on the
          # stage-move checks (the target is known and unchanged, the slot still holds what the switch wrote)
          [switch]$Rollback,
          # 2.1.138 PILOT-MEMBERS-1: the caller (Get-EpsTgtMovePlan) names the people added by hand itself and asks for their accept
          [switch]$PicksApart,
          # 2.1.162 CA-MOVE-1: the members are not looked at here - the engine reads both groups LIVE right after (Test-EpsTgtSwitchLiveRules, or the move
          # job's exact compare) and that read decides; a stored copy that is a few minutes behind never stops or lets through a move. The target checks stay
          [switch]$NoMembers)
    # 2.1.162 GROUP-PAIRS-1 (DESIGN 24.8 step 4): the stored lists are no longer capped at 5,000 for the groups EPS manages or a policy uses - a pair with a
    # group over that size is compared IN SQL (Get-EpsGroupPairCompare), never read into memory; a smaller pair as before. A size that cannot be read = as before
    $big = $false
    if ($FromSnapshot -and -not $NoMembers) { $big = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ f = "$FromGroupId"; t = "$ToGroupId" } -Query 'SELECT COUNT(*) FROM eps.TgtGroupSnap WHERE ObjectId IN (TRY_CONVERT(UNIQUEIDENTIFIER, @f), TRY_CONVERT(UNIQUEIDENTIFIER, @t)) AND MemberCount > 5000') -gt 0 } catch { $false } }
    if ($big) {
        $from = @(); $to = @()
        $pk = Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($ToGroupId, $FromGroupId)
        $cmp = Get-EpsGroupPairCompare -ConnectionString $ConnectionString -FromGroupId $FromGroupId -ToGroupId $ToGroupId -PicksTo @(if ($pk["$ToGroupId".ToLowerInvariant()]) { $pk["$ToGroupId".ToLowerInvariant()].Keys }) -PicksFrom @(if ($pk["$FromGroupId".ToLowerInvariant()]) { $pk["$FromGroupId".ToLowerInvariant()].Keys })
        $pd = if ($Rollback) { $null } else { Split-EpsGroupPairPicks -GroupId $ToGroupId -List @($cmp.PdList) -Accepted @((Get-EpsGroupPairAccepted -ConnectionString $ConnectionString -GroupIds @($ToGroupId))["$ToGroupId".ToLowerInvariant()]) -Total $cmp.PdN }
        $lose = if ($Rollback) { $null } else { Split-EpsGroupPairPicks -GroupId $FromGroupId -List @($cmp.LoseList) -Total $cmp.LoseN }
        $proc = Get-EpsTgtPairProcessingState -ConnectionString $ConnectionString -FromGroupId $FromGroupId -ToGroupId $ToGroupId
        $par = ConvertTo-EpsGroupPairParity -Compare $cmp -ProcessingState $proc
    } else {
    $from = if ($NoMembers) { @() } elseif ($FromSnapshot) { Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId $FromGroupId } else { Get-EpsTgtLiveMembers -GroupObjectId $FromGroupId -Transitive }
    $to = if ($NoMembers) { @() } elseif ($FromSnapshot) { Get-EpsTgtSnapMembers -ConnectionString $ConnectionString -GroupObjectId $ToGroupId } else { Get-EpsTgtLiveMembers -GroupObjectId $ToGroupId -Transitive }
    $pd = if ($Rollback -or $NoMembers) { $null } else { Get-EpsTgtPickDiff -ConnectionString $ConnectionString -ToGroupId $ToGroupId -From $from -To $to }
    # the way back (coordinator 2026-12-15: losing people silently is worse than one extra step): who would lose the policy, by name
    $lose = if ($Rollback -or $NoMembers) { $null } else { Get-EpsTgtPickDiff -ConnectionString $ConnectionString -ToGroupId $FromGroupId -From $to -To $from }
    if ($pd) { $to = @($pd.Rest) }; if ($lose) { $from = @($lose.Rest) }
    $proc = Get-EpsTgtPairProcessingState -ConnectionString $ConnectionString -FromGroupId $FromGroupId -ToGroupId $ToGroupId
    $par = Get-EpsTgtParity -From $from -To $to -ProcessingState $proc
    }
    $rules = Test-EpsTgtSwitchRules -Parity $par -Slot $Slot -Kind $Kind
    $reasons = [System.Collections.Generic.List[string]]::new(); $emptyPair = $false
    if (-not $Rollback -and -not $NoMembers) {
        foreach ($x in $rules.Reasons) { $reasons.Add($x) }
        # a paused or failing rule is never green - said in words, not only as a colour
        if ($Slot -eq 'include' -and "$proc" -and "$proc" -notin 'On', 'Evaluated' -and $reasons.Count) { $reasons.Add("the rule of the Entra dynamic group is $("$proc".ToLowerInvariant()), so Entra does not keep its members") }
        if ($FromSnapshot -and -not $big -and (-not $from.Count -and -not $to.Count)) { $ew = Get-EpsTgtEmptyPairWhy -ConnectionString $ConnectionString -FromGroupId $FromGroupId -ToGroupId $ToGroupId -ToPicks @($pd.Ids).Count; if ($ew) { $reasons.Add($ew) } else { $emptyPair = $true } }
        if (@($lose.Ids).Count -and -not $PicksApart) { $reasons.Add((Get-EpsTgtPicksLoseText -Names @($lose.Names) -Slot $Slot)) }
        if ($Slot -eq 'exclude') { if (@($pd.Ids).Count -and -not $PicksApart) { $reasons.Add((Get-EpsTgtPicksExcludeText -Names @($pd.Names))) } }
        elseif (@($pd.Open).Count -and -not $PicksApart) { $reasons.Add("added by hand to the EPS-assigned group, so they get it too: $(Get-EpsTgtNameList -Names @($pd.Names)). The switch on the Groups page shows them by name") }
    }
    $expected = $null; $name = $null
    # 2.1.161 SWITCH-TRUTH-1 (owner 2026-12-20, live at internal: 91 moved policies listed as "needs a look"): a slot that no longer holds the group being
    # replaced but DOES hold the group that replaces it is MOVED already (Done) - never a reason to look. Ok stays false (nothing to write); the reason
    # says it plainly, and the plan counts it as moved. A slot that holds neither is the plain reason as before (also the way back)
    $done = $false
    if ($Kind -eq 'CA') {
        $body = if ($FromSnapshot) { $b = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = [guid]$TargetId } -Query 'SELECT BodyJson FROM eps.CaPolicy WHERE PolicyId = @p'; if ($b) { $b | ConvertFrom-Json -AsHashtable -Depth 30 } }
                else { (Invoke-EpsGraph -Path "identity/conditionalAccess/policies/$TargetId") | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30 }
        if (-not $body) { $reasons.Add('the policy is not known - read the policy list again') }
        else {
            $expected = Get-EpsCaBodyHash $body; $name = "$($body.displayName)"
            $lst = @($body.conditions.users["$($Slot)Groups"] | ForEach-Object { "$_".ToLowerInvariant() })
            if ($lst -notcontains $FromGroupId.ToLowerInvariant()) {
                $done = $lst -contains $ToGroupId.ToLowerInvariant()
                $reasons.Add("the policy's $Slot groups do not hold the group being replaced$(if ($done) { ' - they hold the group that replaces it: moved already' })")
            }
        }
    } else {
        $col = $script:EpsTgtIntuneCollections[$TargetType]
        if (-not $col) { $reasons.Add("$TargetType is not an Intune object type EPS can assign") }
        else {
            $tuples = if ($FromSnapshot) { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $TargetId } -Query "SELECT ObjectId, Role, FilterId, FilterMode, Intent, TargetName FROM eps.TgtLinkSnap WHERE TargetKind = N'Intune' AND TargetId = @t" | ForEach-Object { $name = "$($_.TargetName)"; @{ Role = "$($_.Role)".ToLowerInvariant(); GroupId = "$($_.ObjectId)"; FilterId = $(if ($_.FilterId -is [string]) { "$($_.FilterId)" }); FilterType = $(if ($_.FilterMode -is [string] -and "$($_.FilterMode)" -ne 'none') { "$($_.FilterMode)" }); Intent = $(if ($_.Intent -is [string]) { "$($_.Intent)" }) } }) }
                      else { @(Invoke-EpsGraph -Path "$($col.Path)/$TargetId/assignments" -All | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ }) }
            $expected = Get-EpsTgtIntuneHash -Tuples $tuples
            if (-not @($tuples | Where-Object { $_.Role -eq $Slot -and "$($_.GroupId)" -ieq $FromGroupId }).Count) {
                $done = [bool]@($tuples | Where-Object { $_.Role -eq $Slot -and "$($_.GroupId)" -ieq $ToGroupId }).Count
                $reasons.Add("the object's $Slot assignments do not hold the group being replaced$(if ($done) { ' - they hold the group that replaces it: moved already' })")
            }
        }
    }
    # moved already: only that is said (the members of the two groups say nothing about a slot that is moved)
    if ($done) { $keep = @($reasons | Where-Object { "$_" -match 'moved already$' }); $reasons.Clear(); foreach ($x in $keep) { $reasons.Add($x) } }
    @{ Ok = -not $reasons.Count; Done = $done; Reasons = @($reasons); Expected = $expected; Parity = $par; EmptyPair = $emptyPair; TargetName = $name; ParityNotes = @($rules.Reasons)
       Affected = @{ Missing = @($par.Missing | ForEach-Object { if ($_.Name) { "$($_.Name)" } else { "$($_.Id)" } }); Extra = @(@($par.Extra | ForEach-Object { if ($_.Name) { "$($_.Name)" } else { "$($_.Id)" } }) + @(if ($pd) { $pd.Names })) } }
}

# ---- web side: the operator's request ------------------------------------------------------------------------------------
function New-EpsTgtSwitchRequest {
    <#
      WEB: the operator asks for a switch (or a rollback, -RollbackOf). Checks the package roles (both groups, strictest;
      2.1.162: a CA switch needs the CA package Manager, no longer the SuperAdmin), a reason, the preview's verdict (from the snapshot) and that -Expected is what the preview shows
      now. Stores the prepared request (eps.TgtSwitch) and, unless a second approver is needed in that package, queues the
      signed request (Job TargetingSwitch, Apply) the engine runs. -Ctx: the route context (Ctx.ConnectionString, Caller,
      Correlation, Body.reason). Returns @{ Result = queued | awaitingapproval | refused; SwitchId; RequestId; Reason; Preview }.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][ValidateSet('CA', 'Intune')][string]$Kind, [Parameter(Mandatory)][string]$TargetId, [string]$TargetType,
          [Parameter(Mandatory)][ValidateSet('include', 'exclude')][string]$Slot, [Parameter(Mandatory)][string]$FromGroupId, [Parameter(Mandatory)][string]$ToGroupId, [string]$Expected, [string]$RollbackOf,
          # 2.1.138 SWITCH-SPEED-1: the caller (the engine) runs the request at once - Invoke-EpsTgtSwitch reads both groups' members LIVE
          # right before the write and refuses by the same rules, so they are not read twice within seconds. Never skipped there.
          [switch]$RunsAtOnce,
          # 2.1.138 ONE-PATCH-1: -NoQueue = this slot is stored only (Result prepared) and runs with another slot's request of the same
          # policy; -AlsoSwitchIds = the slots stored before, run together with this one (one signed request, one PATCH)
          [switch]$NoQueue, [string[]]$AlsoSwitchIds = @())
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"; $reason = "$($Ctx.Body.reason)".Trim()
    if (-not $reason) { $reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    foreach ($g in $FromGroupId, $ToGroupId) { if ("$g" -notmatch '^[0-9a-fA-F-]{36}$') { return @{ Result = 'refused'; Reason = 'the groups are given by their object id' } } }
    $act = if ($Kind -eq 'CA') { if ($RollbackOf) { 'ca.rollback' } else { 'ca.switch' } } else { if ($RollbackOf) { 'intune.rollback' } else { 'intune.switch' } }
    foreach ($g in $FromGroupId, $ToGroupId) {
        $chk = Test-EpsTgtPackageRole -ConnectionString $cs -Identity $who -ObjectId $oid -Action $act -GroupObjectId $g -PackageIds @($(if ($Kind -eq 'CA') { 'CA' } else { 'Intune' })) -Target @{ LinkRoles = @($(if ($Slot -eq 'exclude') { 'Exclude' } else { 'Include' })) }
        if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    }
    # the target's hash (-Expected) is compared with the last sync the operator's preview showed; the MEMBERS are read live
    # 2.1.162 CA-MOVE-1: -RunsAtOnce = the engine reads both groups live right after (and that read decides) - the stored members are not judged here
    $pv = if ($RollbackOf) { $null } else { Get-EpsTgtSwitchPreview -ConnectionString $cs -Kind $Kind -TargetId $TargetId -TargetType $TargetType -Slot $Slot -FromGroupId $FromGroupId -ToGroupId $ToGroupId -FromSnapshot -NoMembers:$RunsAtOnce }
    if ($pv -and -not $pv.Ok) { return @{ Result = 'refused'; Reason = ($pv.Reasons -join '; '); Preview = $pv } }
    if ($pv -and (-not $Expected -or $Expected -ne $pv.Expected)) { return @{ Result = 'refused'; Reason = 'the target changed since your preview - look at the preview again'; Preview = $pv } }
    # review M item 5: the switch rules on the members as they are NOW (transitive, from Graph) - the switch and its rollback
    # review M delta (item 28): a ROLLBACK is never held by the switch rules (green parity / zero missing) - a red switch must
    # always be rollable; it keeps only the stage-move checks (item 13: unchanged since the switch, backup, write, read back)
    if ($RunsAtOnce) { } elseif (-not $RollbackOf) {
        $lr = Test-EpsTgtSwitchLiveRules -ConnectionString $cs -Kind $Kind -Slot $Slot -FromGroupId $FromGroupId -ToGroupId $ToGroupId -SameMembers:([bool]($pv -and $pv.EmptyPair))
        if (-not $lr.Ok) { return @{ Result = 'refused'; Reason = ($lr.Reasons -join '; '); Preview = $pv } }
    }
    # 2.1.146 DEPLOY-READY-1: an Intune switch lands only on the group with the chosen prefix and type (never asked for a roll back)
    if (-not $RollbackOf) { $on = Get-EpsTgtOldNameWhy -ConnectionString $cs -GroupId $ToGroupId; if ($on) { return @{ Result = 'refused'; Reason = $on; Preview = $pv } } }   # 2.1.146 NEW-NAMES-1
    if ($Kind -in 'Intune', 'CA' -and -not $RollbackOf) { $rdy = Get-EpsTgtIntuneReady -ConnectionString $cs -Module $Kind -Groups @(@{ GroupId = $ToGroupId; Role = $Slot }); if (-not $rdy.Ok) { return @{ Result = 'refused'; Reason = $rdy.Reason; Preview = $pv } } }
    $pkg = if ($Kind -eq 'CA') { 'CA' } else { 'Intune' }
    $needApproval = Get-EpsTgtSecondApproverOn -ConnectionString $cs -PackageId $pkg
    if ($RollbackOf -and "$RollbackOf" -notmatch '^\d{1,18}$') { return @{ Result = 'refused'; Reason = 'the switch to roll back is given by its number (from its history)' } }
    # requesterId: the requester's object id, kept with the request - the engine re-checks the requester's roles by it (review M)
    $req = [ordered]@{ kind = $Kind; targetId = $TargetId; targetType = $TargetType; slot = $Slot; from = $FromGroupId; to = $ToGroupId; expected = $Expected; rollbackOf = $RollbackOf; package = $pkg; requesterId = $oid }
    if ($pv -and $pv.EmptyPair) { $req.sameMembers = $true }   # 2.1.138 EMPTY-PAIR-1: the engine's live check is strict for this one
    $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ k = $(if ($RollbackOf) { 'Rollback' } else { 'Switch' }); tk = $Kind; pk = $pkg; t = $TargetId; tt = $(if ($TargetType) { $TargetType } else { [DBNull]::Value }); tn = $(if ($pv) { "$($pv.TargetName)" } else { [DBNull]::Value }); s = $Slot; f = $FromGroupId; to = $ToGroupId
        h = $(if ($Expected) { $Expected } else { [DBNull]::Value }); rj = ($req | ConvertTo-Json -Compress); st = $(if ($needApproval) { 'AwaitingApproval' } else { 'Prepared' }); by = $who; r = $reason; rb = $(if ($RollbackOf) { [long]$RollbackOf } else { [DBNull]::Value }) } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, Slot, FromObjectId, ToObjectId, ExpectedHash, RequestJson, Status, RequestedBy, Reason, RollbackOfId)
OUTPUT INSERTED.SwitchId
VALUES (@k, @tk, @pk, @t, @tt, @tn, @s, TRY_CONVERT(UNIQUEIDENTIFIER, @f), TRY_CONVERT(UNIQUEIDENTIFIER, @to), @h, @rj, @st, @by, @r, @rb)
'@
    if ($needApproval) { return @{ Result = 'awaitingapproval'; SwitchId = "$id"; Reason = "this package needs a second approver: another package Manager must approve it before it runs"; Preview = $pv } }
    if ($NoQueue) { return @{ Result = 'prepared'; SwitchId = "$id"; Preview = $pv; Reason = 'runs together with the other group of this policy' } }
    $scq = @{ switchId = "$id" }; if (@($AlsoSwitchIds).Count) { $scq.alsoSwitchIds = @($AlsoSwitchIds | ForEach-Object { "$_" }) }
    $rq = New-EpsSignedJobRequest -Ctx $Ctx -Job 'TargetingSwitch' -Mode 'Apply' -Scope $scq
    @{ Result = 'queued'; SwitchId = "$id"; RequestId = $rq; Preview = $pv; Reason = 'the engine applies it within minutes; the result shows on the switch history' }
}

function Approve-EpsTgtSwitchRequest {
    # WEB: the second approver approves (or re-submits a request that needed delegation): his own signed request carries it
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$SwitchId)
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    if ("$SwitchId" -notmatch '^\d{1,18}$') { return @{ Result = 'refused'; Reason = 'no such request' } }
    $row = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ i = [long]$SwitchId } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE SwitchId = @i")[0]
    if (-not $row -or "$($row.Status)" -notin 'AwaitingApproval', 'NeedsDelegation', 'Prepared') { return @{ Result = 'refused'; Reason = 'this request is not waiting' } }
    # 2.1.156 AUTHREG-TAP-1: a Temporary Access Pass change is never run from here - only from the page of the person who asked (its browser key)
    # (by TargetType: the Kind this row carries is the TARGET's kind, $script:EpsTgtSwitchCols)
    if ("$($row.TargetType)" -in 'authRegTap', 'authRegTapBreakGlass') { return @{ Result = 'refused'; Reason = 'a Temporary Access Pass is made on its own page by the person who asked (the pass is encrypted for that browser only)' } }
    $pkg = "$((ConvertFrom-Json "$($row.RequestJson)").package)"
    if ("$($row.Status)" -eq 'AwaitingApproval') {
        $ap = Get-EpsTgtApprovers -ConnectionString $cs -PackageId $pkg
        $ok = Test-EpsTgtSecondApproval -On $true -RequestedBy "$($row.RequestedBy)" -ApprovedBy $who -ApprovedById $oid -Approvers $ap.Approvers
        if (-not $ok.Allowed) { return @{ Result = 'refused'; Reason = $ok.Reason } }
    } elseif ("$($row.RequestedBy)" -ine $who) { return @{ Result = 'refused'; Reason = 'only the requester re-submits a prepared request' } }
    $rq = New-EpsSignedJobRequest -Ctx $Ctx -Job 'TargetingSwitch' -Mode 'Apply' -Scope @{ switchId = $SwitchId }
    @{ Result = 'queued'; SwitchId = $SwitchId; RequestId = $rq }
}

function New-EpsTgtIntuneAssignRequest {
    <#
      WEB: the linking wizard's apply (item 13 / 14): -Objects @(@{ ObjectType; ObjectId; Expected }) each get -Add
      @(@{ GroupId; Role; FilterId; FilterType; Intent }) merged into their CURRENT assignments. Per object: the role check
      (intune.link, every group), the validity check on the merged list (from the snapshot), a prepared request, and the
      grant check (no grant = needs delegation, the request kept prepared). Returns one @{ ObjectId; Result; SwitchId;
      Reason; Right } per object - the "done / not done" list.
    #>
    # 2.1.111 INTUNE-STAGES-1: -Remove @(group ids) = those groups unassigned in the same change (a stage move, an unassign); -Add may be empty then
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][object[]]$Objects, [AllowEmptyCollection()][object[]]$Add = @(), [string[]]$Remove = @(), [switch]$AllowNone)
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"; $reason = "$($Ctx.Body.reason)".Trim()
    $Remove = @($Remove | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not @($Add).Count -and -not $Remove.Count) { return , @(foreach ($o in $Objects) { @{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = 'nothing to assign or unassign' } }) }
    $out = [System.Collections.Generic.List[object]]::new()
    # 2.1.146 DEPLOY-READY-1: a group that is ADDED needs the prefix, the group type and itself in place; a removal never asks
    if (@($Add).Count) {
        $rdy = Get-EpsTgtIntuneReady -ConnectionString $cs -Groups @($Add | ForEach-Object { @{ GroupId = "$($_.GroupId)"; Role = "$($_.Role)" } })
        if (-not $rdy.Ok) { foreach ($o in $Objects) { $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = $rdy.Reason }) }; return , $out.ToArray() }
    }
    foreach ($o in $Objects) {
        if (Test-EpsTgtIntuneDefault "$($o.ObjectId)") { $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = $script:EpsTgtIntuneDefaultWhy }); continue }   # 2.1.146
        $col = $script:EpsTgtIntuneCollections["$($o.ObjectType)"]
        if (-not $col) { $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = "$($o.ObjectType) is not an Intune object type EPS can assign" }); continue }
        if (-not $reason) { $reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
        $deny = $null
        foreach ($a in $Add) { $chk = Test-EpsTgtPackageRole -ConnectionString $cs -Identity $who -ObjectId $oid -Action 'intune.link' -GroupObjectId "$($a.GroupId)" -PackageIds @('Intune') -Target @{ LinkRoles = @($(if ("$($a.Role)" -eq 'exclude') { 'Exclude' } else { 'Include' })) }; if (-not $chk.Allowed) { $deny = $chk.Reason; break } }
        $snap = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ t = "$($o.ObjectId)" } -Query "SELECT ObjectId, Role, FilterId, FilterMode, Intent FROM eps.TgtLinkSnap WHERE TargetKind = N'Intune' AND TargetId = @t")
        # a group unassigned needs the same role as one linked, in the slot it leaves (an exclusion is the stricter one)
        if (-not $deny) { foreach ($g in $Remove) { $sl = @($snap | Where-Object { "$($_.ObjectId)".ToLowerInvariant() -eq $g } | ForEach-Object { "$($_.Role)" }); $chk = Test-EpsTgtPackageRole -ConnectionString $cs -Identity $who -ObjectId $oid -Action 'intune.link' -GroupObjectId $g -PackageIds @('Intune') -Target @{ LinkRoles = @($(if ($sl -contains 'Exclude') { 'Exclude' } else { 'Include' })) }; if (-not $chk.Allowed) { $deny = $chk.Reason; break } } }
        if ($deny) { $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = $deny }); continue }
        $tuples = @($snap | ForEach-Object { @{ Role = "$($_.Role)".ToLowerInvariant(); GroupId = "$($_.ObjectId)"; FilterId = $(if ($_.FilterId -is [string]) { "$($_.FilterId)" }); FilterType = $(if ($_.FilterMode -is [string] -and "$($_.FilterMode)" -ne 'none') { "$($_.FilterMode)" }); Intent = $(if ($_.Intent -is [string]) { "$($_.Intent)" }) } })
        if ("$($o.Expected)" -ne (Get-EpsTgtIntuneHash -Tuples $tuples)) { $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = 'the object changed since your preview - look at it again' }); continue }
        $live = @($tuples | ForEach-Object { @{ target = @{ '@odata.type' = $(if ($_.Role -eq 'exclude') { $script:EpsTgtExcludeType } else { $script:EpsTgtIncludeType }); groupId = $_.GroupId; deviceAndAppManagementAssignmentFilterId = $_.FilterId; deviceAndAppManagementAssignmentFilterType = $(if ($_.FilterType) { $_.FilterType } else { 'none' }) }; intent = $_.Intent } })
        $m = Merge-EpsTgtAssignments -Live $live -Add $Add -Remove $Remove -AllowNone:$AllowNone
        if (-not $m.Ok) { $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = $m.Reason }); continue }
        $kinds = Get-EpsTgtGroupKinds -ConnectionString $cs -GroupIds @($m.List | ForEach-Object { "$($_.target.groupId)" })
        $v = Test-EpsTgtIntuneAssignment -List $m.List -GroupKinds $kinds -IsApp:("$($o.ObjectType)" -eq 'mobileApps')
        if (-not $v.Ok) { $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'refused'; Reason = ($v.Reasons -join '; ') }); continue }
        $req = [ordered]@{ kind = 'IntuneAssign'; targetId = "$($o.ObjectId)"; targetType = "$($o.ObjectType)"; add = @($Add); remove = @($Remove); allowNone = [bool]$AllowNone; expected = "$($o.Expected)"; package = 'Intune'; requesterId = $oid }
        $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ t = "$($o.ObjectId)"; tt = "$($o.ObjectType)"; h = "$($o.Expected)"; rj = ($req | ConvertTo-Json -Compress -Depth 6); st = 'NeedsDelegation'; by = $who; r = $reason } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, ExpectedHash, RequestJson, Status, ResultText, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'IntuneAssign', N'Intune', N'Intune', @t, @tt, @h, @rj, @st, N'waiting for the write grant of this change', @by, @r)
'@
        # a new request has no grant yet (Intune write rights are granted per change, never standing)
        $grant = Test-EpsTgtIntuneWriteGrant -ConnectionString $cs -OperationId "$id" -Right $col.Right
        $out.Add(@{ ObjectId = "$($o.ObjectId)"; Result = 'needsdelegation'; SwitchId = "$id"; Right = $col.Right; Reason = $grant.Reason })
    }
    , $out.ToArray()
}

function Get-EpsTgtGroupKinds {
    # group id -> user | device | mixed (from the snapshot's members; a group with no stored members is left out)
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupIds = @())
    $out = @{}
    foreach ($g in @($GroupIds | Where-Object { $_ } | Select-Object -Unique)) {
        $t = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $g } -Query "SELECT DISTINCT MemberType FROM eps.TgtMemberSnap WHERE GroupObjectId = @g AND MemberType IN (N'user', N'device')" | ForEach-Object { "$($_.MemberType)" })
        if (-not $t.Count) { $tg = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $g } -Query 'SELECT Target FROM eps.TgtGroupSnap WHERE ObjectId = @g')"; if ($tg -match '(?i)^user') { $t = @('user') } elseif ($tg -match '(?i)^device') { $t = @('device') } }
        if ($t.Count -gt 1) { $out["$g".ToLowerInvariant()] = 'mixed' } elseif ($t.Count) { $out["$g".ToLowerInvariant()] = $t[0] }
    }
    $out
}

# ---- engine side --------------------------------------------------------------------------------------------------------
$script:EpsIntuneNotShownText = 'Intune accepted the change but has not shown it yet. Entra Policy Suite looks again at the next check.'
$script:EpsIntuneOnTopText = 'It was made on top of the change before it, which Intune accepted but did not show at that moment.'
$script:EpsIntuneUnclearText = 'Intune has not shown it yet. It also did not answer clearly when the old group was taken off, so this is not certain: both groups may be assigned. Entra Policy Suite looks again at the next check.'
# a change that did not end as asked although it was sent: the STATE travels with the answer (State = different | unsure), and its words begin what a person reads
$script:EpsTgtStateLead = @{ different = 'Intune accepted the change, but shows something else'; unsure = 'It is not certain whether this was changed' }
$script:EpsIntuneWaitMinutes = 60   # so long a change that was accepted and is not shown counts as made; after that what Intune shows is said, and it is settled
function Get-EpsTgtIntuneSeen {
    # PURE. What Intune's answer -Now is, after a change from -Before to -Want: wanted | old | between | other. Between = only for the kinds without an
    # assign action (-PerItem: created one by one, then deleted one by one): nothing but entries of the old and the new list, so the change is on its way
    # -Older: @{ L = list }, the lists from before -Before that Intune may still show (changes made one on top of the other): old too
    param([object[]]$Now = @(), [object[]]$Before = @(), [object[]]$Want = @(), [bool]$PerItem, [object[]]$Older = @())
    $hs = { param($l) Get-EpsTgtIntuneHash -Tuples @(@($l) | Where-Object { $_ } | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ }) }
    $n = & $hs $Now
    if ($n -eq (& $hs $Want)) { return 'wanted' }
    if ($n -eq (& $hs $Before) -or @($Older | Where-Object { $_ -and (& $hs @($_.L)) -eq $n }).Count) { return 'old' }
    if ($PerItem) {
        $mine = @(@(@($Before) + @($Want) + @($Older | Where-Object { $_ } | ForEach-Object { $_.L })) | Where-Object { $_ } | ForEach-Object { & $hs @($_) })
        if (-not @(@($Now) | Where-Object { $_ } | Where-Object { $mine -notcontains (& $hs @($_)) }).Count) { return 'between' }
    }
    'other'
}

function Get-EpsTgtIntuneGroupNames {
    # ENGINE (SQL READ). The groups of a list of assignment tuples by name, one line
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Tuples = @())
    @($Tuples | Where-Object { $_ } | ForEach-Object { $gid = "$($_.GroupId)"; $gn = if ($gid) { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $gid } -Query 'SELECT DisplayName FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')" }; "$(if ($gn) { $gn } elseif ($gid) { $gid } else { $_.Role })$(if ($_.Role -eq 'exclude') { ' (left out)' })" }) -join ', '
}

function Get-EpsTgtIntuneDiffText {
    # ENGINE (SQL READ, the names). What is different between the list a change made (-Want) and the one Intune shows (-Now), in words. -Before: entries of the list
    # before the change are not named as somebody else's
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Want = @(), [object[]]$Now = @(), [object[]]$Before = @())
    $tu = { param($l) @(@($l) | Where-Object { $_ } | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ }) }; $key = { param($x) "$($x.Role)|$("$($x.GroupId)".ToLowerInvariant())" }
    $w = @(& $tu $Want); $n = @(& $tu $Now); $wk = @(@($w) + @(& $tu $Before) | ForEach-Object { & $key $_ }); $nk = @($n | ForEach-Object { & $key $_ })
    $nm = { param($list) Get-EpsTgtIntuneGroupNames -ConnectionString $ConnectionString -Tuples @($list) }
    $miss = & $nm @($w | Where-Object { $_.Role -in 'include', 'exclude' -and (& $key $_) -notin $nk }); $more = & $nm @($n | Where-Object { $_.Role -in 'include', 'exclude' -and (& $key $_) -notin $wk })
    "$(if ($miss) { " Not there: $miss." })$(if ($more) { " There, and not from this change: $more." })$(if (-not $miss -and -not $more) { ' The groups are the same; a filter or an intent is different.' })"
}

function Get-EpsTgtIntuneListKey {
    # PURE. A whole list of assignments as ONE text, order-free, to see whether two lists are the same in everything: the role (a group, a group left out, all users, all
    # devices), the group, the filter and its mode, the intent and the settings of an app. (Get-EpsTgtIntuneHash sees only the groups)
    param([object[]]$List = @())
    $canon = { param($v)
        if ($null -eq $v) { return '' }
        if ($v -is [System.Collections.IDictionary]) { return '{' + ((@($v.Keys | ForEach-Object { "$_" } | Sort-Object) | ForEach-Object { $c0 = & $canon $v[$_]; if ($c0 -ne '') { "$($_):$c0" } }) -join ',') + '}' }
        if ($v -is [System.Collections.IEnumerable] -and $v -isnot [string]) { return '[' + ((@($v) | ForEach-Object { & $canon $_ }) -join ',') + ']' }
        ConvertTo-Json -InputObject $v -Compress }
    (@(foreach ($a in @($List | Where-Object { $_ })) {
        $tp = ConvertTo-EpsTgtAssignmentTuple $a; $bd = ConvertTo-EpsTgtAssignBody $a
        "$($tp.Role)|$($tp.GroupId)|$($tp.FilterId)|$("$($tp.FilterType)".ToLowerInvariant())|$("$($tp.Intent)".ToLowerInvariant())|$(& $canon $bd.settings)$(if ($tp.Role -eq 'other') { "|$(& $canon $bd.target)" })"
    }) | Sort-Object -CaseSensitive) -join "`n"
}

function Get-EpsTgtMadeSql {
    # PURE. SQL: when the change in row -Row of eps.TgtSwitch was made - its first result in the journal (a request may run long after it was made, and in another order than its
    # number); without one its applied or requested time. The base of a new change and the settling of the open ones go by the same time
    param([string]$Row = 's')
    "COALESCE((SELECT MIN(c.AtUtc) FROM eps.ConfigChange c WHERE c.Entity = N'TgtSwitch' AND c.EntityKey = CONVERT(NVARCHAR(20), $Row.SwitchId) AND ISJSON(c.AfterJson) = 1 AND JSON_VALUE(c.AfterJson, '$.status') IN (N'Applied', N'SentUnconfirmed', N'Failed')), $Row.AppliedAtUtc, $Row.RequestedAtUtc)"
}

function Get-EpsTgtIntuneBase {
    <# ENGINE (SQL READ). What a new change of an Intune object is made on: the list as it was read (-Live) - in every doubt. Only when the LAST change made to this object is
       one Intune accepted in the last hour and does not show yet, and the list read is in everything (Get-EpsTgtIntuneListKey) the stored old list of that change - or of the
       ones it was made on top of, one after the other, none of them shown - its stored new list is what is true, and is the base: so the change before is not taken away again.
       A change that was shown, or that Intune did not answer clearly, is never a reason. -> @{ List; Older = @(@{ L = list }); OnTop } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)][string]$ObjectId, [object[]]$Live = @())
    $o = @{ List = @($Live); Older = [System.Collections.Generic.List[object]]::new(); OnTop = $false }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $ObjectId; i = [long]$SwitchId } -Query @"
SELECT TOP (20) s.Status, s.BeforeJson, s.AfterJson, s.ResultText, DATEDIFF(SECOND, m.MadeUtc, SYSUTCDATETIME()) AS MadeSeconds
FROM eps.TgtSwitch s CROSS APPLY (SELECT $(Get-EpsTgtMadeSql 's') AS MadeUtc) m
WHERE s.TargetKind = N'Intune' AND s.TargetId = @t AND s.SwitchId <> @i AND s.BeforeJson IS NOT NULL AND (s.Status IN (N'Applied', N'RolledBack', N'SentUnconfirmed') OR (s.Status = N'Failed' AND s.ResultText LIKE N'%did not answer clearly%'))
ORDER BY m.MadeUtc DESC, s.SwitchId DESC
"@ | Where-Object { $_ })
    $ls = { param($j) @(if ("$j".Trim()) { ConvertFrom-Json "$j" -Depth 30 | ForEach-Object { $_ } }) }
    $open = { param($r) "$($r.Status)" -eq 'SentUnconfirmed' -and "$($r.AfterJson)".Trim() -and "$($r.ResultText)" -notmatch 'did not answer clearly' -and [int]"$($r.MadeSeconds)" -lt 60 * $script:EpsIntuneWaitMinutes }
    if (-not $rows.Count -or -not (& $open $rows[0])) { return $o }
    $old = [System.Collections.Generic.List[object]]::new()
    for ($k = 0; $k -lt $rows.Count -and (& $open $rows[$k]); $k++) {
        if ($k -and (Get-EpsTgtIntuneListKey -List @(& $ls $rows[$k].AfterJson)) -cne (Get-EpsTgtIntuneListKey -List @($old[-1].L))) { break }   # not what the next one was made on
        $old.Add(@{ L = @(& $ls $rows[$k].BeforeJson) })
    }
    $now = Get-EpsTgtIntuneListKey -List $Live
    if (-not @($old | Where-Object { (Get-EpsTgtIntuneListKey -List @($_.L)) -ceq $now }).Count) { return $o }
    @{ List = @(& $ls $rows[0].AfterJson); Older = $old; OnTop = $true }
}

function Update-EpsTgtIntuneNotShown {
    <# ENGINE (reads only, after every read of Intune). The Intune changes that were accepted and not shown yet (Status SentUnconfirmed): the object's assignments
       read now are the changed ones = done; still the old ones = it waits for the next check, for one hour; then, and for any other list, what Intune shows is said with the
       names, and the change is settled. Several changes of one object, each made on top of the one before, are looked at together. Nothing is written in Intune.
       -> @{ Seen; Waiting; Different } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Seen = 0; Waiting = 0; Different = 0 }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT $script:EpsTgtSwitchCols, DATEDIFF(MINUTE, m.MadeUtc, SYSUTCDATETIME()) AS WaitedMinutes FROM eps.TgtSwitch s CROSS APPLY (SELECT $(Get-EpsTgtMadeSql 's') AS MadeUtc) m WHERE TargetKind = N'Intune' AND Status = N'SentUnconfirmed' AND AfterJson IS NOT NULL ORDER BY m.MadeUtc, SwitchId" | Where-Object { $_ })
    $ls = { param($j) @(if ("$j".Trim()) { ConvertFrom-Json "$j" | ForEach-Object { $_ } }) }; $hs = { param($l) Get-EpsTgtIntuneHash -Tuples @(@($l) | Where-Object { $_ } | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ }) }
    $all = @(foreach ($row in $rows) { $bf = & $ls $row.BeforeJson; $af = & $ls $row.AfterJson; @{ Row = $row; Before = @($bf); Want = @($af); Hb = (& $hs $bf); Hw = (& $hs $af) } }); $shown = @{}
    foreach ($e in $all) {
        $row = $e.Row; $col = $script:EpsTgtIntuneCollections["$($row.TargetType)"]; if (-not $col) { continue }
        try {
            # a later change of the same object: made on a list WITHOUT this one = this one is not there any more; made on top of this one = the two are looked at together
            $next = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = "$($row.TargetId)"; i = [long]"$($row.SwitchId)" } -Query "SELECT TOP (1) n.Status, n.BeforeJson FROM eps.TgtSwitch s CROSS APPLY (SELECT $(Get-EpsTgtMadeSql 's') AS MadeUtc) m JOIN eps.TgtSwitch n ON n.TargetKind = N'Intune' AND n.TargetId = @t AND n.SwitchId <> s.SwitchId CROSS APPLY (SELECT $(Get-EpsTgtMadeSql 'n') AS MadeUtc) k WHERE s.SwitchId = @i AND (k.MadeUtc > m.MadeUtc OR (k.MadeUtc = m.MadeUtc AND n.SwitchId > s.SwitchId)) AND n.Status IN (N'Applied', N'SentUnconfirmed', N'RolledBack') AND n.BeforeJson IS NOT NULL ORDER BY k.MadeUtc, n.SwitchId")[0]
            $nb = if ($next) { & $ls $next.BeforeJson }; $gone = $next -and (& $hs $nb) -ne $e.Hw
            if ($gone) {
                $rk = { param($l) @(@($l) | Where-Object { $_ } | ForEach-Object { $tk = ConvertTo-EpsTgtAssignmentTuple $_; "$($tk.Role)|$($tk.GroupId)" }) }; $kn = @(& $rk $nb); $kw = @(& $rk $e.Want)
                if (-not @($kw | Where-Object { $kn -notcontains $_ }).Count -and -not @(& $rk $e.Before | Where-Object { $kw -notcontains $_ -and $kn -contains $_ }).Count) {
                    Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($row.SwitchId)" -Status 'Applied' -Text "Intune showed this change when the next change of this object was made. Something else was different then:$(Get-EpsTgtIntuneDiffText -ConnectionString $ConnectionString -Want $e.Want -Now $nb)" -Row $row -Actor 'Entra Policy Suite'
                    if ("$($row.RollbackOf)" -match '^\d{1,18}$') { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($row.RollbackOf)" -Status 'RolledBack' -Text "rolled back by request $($row.SwitchId)" -Row $row -Actor 'Entra Policy Suite' }
                    $out.Seen++; continue
                }
            }
            if ($gone) { $now = @($nb); $seen = 'other' }
            elseif ($next -and "$($next.Status)" -ne 'SentUnconfirmed') { $now = @($nb); $seen = 'wanted' }
            else {
                if (-not $shown.ContainsKey("$($row.TargetId)")) { $shown["$($row.TargetId)"] = @(Invoke-EpsGraph -Path "$($col.Path)/$($row.TargetId)/assignments" -All) }
                $now = @($shown["$($row.TargetId)"]); $hn = & $hs $now
                $same = @($all | Where-Object { "$($_.Row.TargetId)" -eq "$($row.TargetId)" }); $at = [array]::IndexOf($same, $e)
                $older = [System.Collections.Generic.List[object]]::new(); for ($k = $at - 1; $k -ge 0 -and $same[$k].Hw -eq $same[$k + 1].Hb; $k--) { $older.Add(@{ L = $same[$k].Before }) }
                $later = @(for ($k = $at + 1; $k -lt $same.Count -and $same[$k].Hb -eq $same[$k - 1].Hw; $k++) { $same[$k] })
                $seen = Get-EpsTgtIntuneSeen -Now $now -Before $e.Before -Want $e.Want -PerItem ("$($col.Mode)" -eq 'PerItem') -Older @($older)
                if (@($later | Where-Object { $_.Hw -eq $hn }).Count) { $seen = 'wanted' }   # Intune shows a later list, made on top of this one
                elseif ($seen -eq 'other' -and "$($col.Mode)" -eq 'PerItem' -and $later.Count) { $seen = Get-EpsTgtIntuneSeen -Now $now -Before $e.Want -Want $later[-1].Want -PerItem $true -Older @(@($older) + @{ L = $e.Before } + @($later | ForEach-Object { @{ L = $_.Before } })) }
            }
            if ($seen -eq 'wanted') {
                Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($row.SwitchId)" -Status 'Applied' -Text 'Intune shows the change now.' -Row $row -Actor 'Entra Policy Suite'
                if ("$($row.RollbackOf)" -match '^\d{1,18}$') { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($row.RollbackOf)" -Status 'RolledBack' -Text "rolled back by request $($row.SwitchId)" -Row $row -Actor 'Entra Policy Suite' }
                $out.Seen++; continue
            }
            $mins = 0; [void][int]::TryParse("$($row.WaitedMinutes)", [ref]$mins); $late = $seen -in 'old', 'between'
            if ($late -and $mins -lt $script:EpsIntuneWaitMinutes) { $out.Waiting++; continue }
            $txt = if ($late) { $is = Get-EpsTgtIntuneGroupNames -ConnectionString $ConnectionString -Tuples @($now | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ }); "Intune does not show this change, more than an hour after it was sent. It shows: $(if ($is) { $is } else { 'no group' }). Perhaps somebody changed it in Intune. Check the assignments there." }
                   else { "Intune $(if ($gone) { 'did not show this change when the next change of this object was made.' } else { 'shows other assignments than this change made.' })$(Get-EpsTgtIntuneDiffText -ConnectionString $ConnectionString -Want $e.Want -Now $now)$(if ($gone) { ' Check the assignments in Intune.' } else { ' Entra Policy Suite changed nothing more.' })" }
            Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($row.SwitchId)" -Status 'Failed' -Text $txt -Row $row -Actor 'Entra Policy Suite'; $out.Different++
            & $Log 'Warning' "Intune change $($row.SwitchId) ($($row.TargetName)): $txt"
        } catch { $out.Waiting++; & $Log 'Warning' "Intune change $($row.SwitchId): not read now ($((("$($_.Exception.Message)") -split "`n")[0])) - the next check looks again" }
    }
    if ($rows.Count) { & $Log 'Info' "Intune changes not shown before: $($out.Seen) shown now, $($out.Waiting) still waiting, $($out.Different) different" }
    $out
}

function Invoke-EpsTgtIntuneWrite {
    <#
      ENGINE. ONE Intune object, the stage-move pattern (item 13): read the assignments LIVE -> refuse when they are not
      what the operator looked at (-Expected) -> merge (-Swap / -Add) -> validity (item 14) -> the backup (the live list in
      the request's row, written BEFORE the assign; no backup, no change) -> ONE assign -> read back. A refusal = nothing was changed. 2.1.159: once Intune accepted
      the change nothing is ever put back - the list may hold what somebody else did meanwhile; another list is said with its names, as a difference. Only for a
      kind that is changed one by one (Autopilot), a clear refusal in the middle takes back what WE did, and nothing else.
      Returns @{ Result = ok | changed | refused | failed; Reason; Before; After; Compensated }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)][string]$ObjectType, [Parameter(Mandatory)][string]$ObjectId,
          [string]$Expected, [hashtable]$Swap, [object[]]$Add = @(), [string[]]$Remove = @(), [switch]$AllowNone,
          # 2.1.111 review A M5: -Replace = the whole list put back exactly (the roll back of a stage move / unassign: its backup)
          [object[]]$Replace, [scriptblock]$Log = { param($l, $m) },
          # 2.1.146: the roll back of a switch - never held by the names / type / groups check below
          [switch]$WayBack,
          # 2.1.162 INTUNE-MOVE-1: several groups of the object swapped in ONE write (Merge-EpsTgtAssignments -Swaps)
          [object[]]$Swaps = @())
    $col = $script:EpsTgtIntuneCollections[$ObjectType]
    if (-not $col) { return @{ Result = 'refused'; Reason = "$ObjectType is not an Intune object type EPS can assign" } }
    if (Test-EpsTgtIntuneDefault $ObjectId) { return @{ Result = 'refused'; Reason = $script:EpsTgtIntuneDefaultWhy } }   # 2.1.146
    $perItem = "$($col.Mode)" -eq 'PerItem'
    $live = @(Invoke-EpsGraph -Path "$($col.Path)/$ObjectId/assignments" -All)
    $hashOf = { param($l) Get-EpsTgtIntuneHash -Tuples @(@($l) | Where-Object { $_ } | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ }) }
    # a change before this one that Intune accepted and does not show yet counts as made: this one is made on top of it (Get-EpsTgtIntuneBase)
    $base = Get-EpsTgtIntuneBase -ConnectionString $ConnectionString -SwitchId $SwitchId -ObjectId $ObjectId -Live $live
    $older = @($base.Older); $live = @($base.List); $hash = & $hashOf $live; $onTop = $(if ($base.OnTop) { $script:EpsIntuneOnTopText })
    if (-not $Expected -or ($Expected -ne $hash -and -not @($older | Where-Object { (& $hashOf @($_.L)) -eq $Expected }).Count)) { return @{ Result = 'changed'; Reason = 'the object''s assignments are not the ones you looked at (they changed since) - look at the preview again' } }
    $m = if ($null -ne $Replace) { @{ Ok = $true; List = @($Replace | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ }); Changed = 1 } } else { Merge-EpsTgtAssignments -Live $live -Swap $Swap -Add $Add -Remove $Remove -AllowNone:$AllowNone -Swaps @($Swaps) }
    if (-not $m.Ok) { return @{ Result = 'refused'; Reason = $m.Reason } }
    # 2.1.146 DEPLOY-READY-1: the prefix, the group type and every group that comes IN, read live right before the write (a removal, a
    # restored backup and a roll back bring nothing new in)
    $in = @(if ($null -eq $Replace -and -not $WayBack) { if ($Swap) { @{ GroupId = "$($Swap.To)"; Role = "$($Swap.Slot)" } }; foreach ($w in @($Swaps | Where-Object { $_ })) { @{ GroupId = "$($w.To)"; Role = "$($w.Slot)" } }; foreach ($a in @($Add | Where-Object { $_ })) { @{ GroupId = "$($a.GroupId)"; Role = "$($a.Role)" } } })
    if ($in.Count) { $rdy = Get-EpsTgtIntuneReady -ConnectionString $ConnectionString -Groups $in -Live; if (-not $rdy.Ok) { return @{ Result = 'refused'; Reason = $rdy.Reason } } }
    $kinds = @{}
    foreach ($a in $m.List) { $g = "$($a.target.groupId)"; if ($g -and -not $kinds.ContainsKey($g.ToLowerInvariant())) { $kinds[$g.ToLowerInvariant()] = Get-EpsTgtGroupKind -GroupObjectId $g } }
    $v = Test-EpsTgtIntuneAssignment -List $m.List -GroupKinds $kinds -IsApp:($ObjectType -eq 'mobileApps')
    if (-not $v.Ok) { return @{ Result = 'refused'; Reason = ($v.Reasons -join '; ') } }
    $before = @($live | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ })
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$SwitchId; b = (ConvertTo-Json -InputObject @($before) -Depth 20 -Compress) } -Query "UPDATE eps.TgtSwitch SET BeforeJson = @b, Status = N'Applying' WHERE SwitchId = @i") }
    catch { return @{ Result = 'refused'; Reason = "the backup before the change could not be written ($($_.Exception.Message))" } }
    $assign = { param($list) [void](Invoke-EpsGraph -Method 'POST' -Path "$($col.Path)/$ObjectId/assign" -Body (ConvertTo-Json -Depth 20 -Compress -InputObject @{ $col.Key = @($list) })) }
    # 2.1.151 (Autopilot profiles): no assign action - the assignments that go are deleted one by one, the new ones created one by one
    $steps = [System.Collections.Generic.List[object]]::new()   # what was really done, so a refusal in the middle is taken back from THAT - never from a list Intune may show late
    if ($perItem) { $assign = { param($list) Invoke-EpsTgtIntunePerItemAssign -CollectionPath "$($col.Path)" -ObjectId $ObjectId -List @($list) -Live $live -Steps $steps } }
    $want = Get-EpsTgtIntuneHash -Tuples @($m.List | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ })
    & $Log 'Info' "Intune assign: $ObjectType $ObjectId ($($m.Changed) change(s))"
    $err = $null
    $clear = $true   # a clear refusal, or no clear answer (then the change may have been made)
    try { & $assign $m.List } catch { $clear = "$($_.Exception.Message)" -like 'Intune does not show*' -or (Test-EpsGraphRefused $_); $err = "$(if ("$($_.Exception.Message)" -like 'Intune does not show*') { "$($_.Exception.Message)" } else { "the tenant refused the change: $((("$($_.Exception.Message)") -split '->')[-1].Trim())" })" }
    # one by one, and Intune did not answer one of them clearly: nothing is taken back on a guess (that could leave the profile without a group)
    $unclear = @($steps | Where-Object { $_.Do -eq 'unclear' })
    if ($unclear.Count -and ($err -or @($unclear | Where-Object { $_.What -eq 'create' }).Count)) {
        $why = "$($script:EpsTgtStateLead.unsure). Intune did not answer clearly while the groups were changed one by one$(if ($err) { " ($err)" }), so it is not known which groups are assigned now. Entra Policy Suite put nothing back. Check the assignments in Intune."
        & $Log 'Warning' "  Intune assign: $ObjectType $ObjectId - $why"; return @{ Result = 'failed'; State = 'unsure'; Reason = $why; Before = $before; Compensated = $false }
    }
    $diff = { param($seenL) "$($script:EpsTgtStateLead.different).$(Get-EpsTgtIntuneDiffText -ConnectionString $ConnectionString -Want @($m.List) -Now @($seenL) -Before @(@($live) + @($older | ForEach-Object { $_.L }))) Entra Policy Suite changed nothing more. Check the assignments in Intune." }
    # ONE call for the whole list: refused = nothing was changed. No clear answer = look what is there; made = done, else said as not certain
    if ($err -and -not $perItem) {
        if ($clear) { & $Log 'Warning' "  Intune assign failed: $err"; return @{ Result = 'failed'; Reason = "$err; nothing was changed"; Before = $before; Compensated = $true } }
        $wu = Wait-EpsWriteShows -Read { , @(Invoke-EpsGraph -Path "$($col.Path)/$ObjectId/assignments" -All) } -Shown { param($x) (& $hashOf $x) -eq $want }
        if ($wu.Shown) { return @{ Result = 'ok'; Before = $before; After = @($wu.Value | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ }); Compensated = $false; Reason = $onTop } }
        $why = "$($script:EpsTgtStateLead.unsure). Intune did not answer clearly ($($err -replace '^the tenant refused the change: ', '')), and it does not show the change. Entra Policy Suite put nothing back. Check the assignments in Intune."
        & $Log 'Warning' "  Intune assign: $ObjectType $ObjectId - $why"; return @{ Result = 'failed'; State = 'unsure'; Reason = $why; Before = $before; Compensated = $false }
    }
    # SHOWN-LATER-1 (2.1.159): the change was accepted - the assignments as they were BEFORE it = Microsoft does not show it yet: read again, and after the
    # limit it is "accepted, not shown yet" (a state of its own: not done, not failed), never put back (that would undo a change that was made) and never sent
    # again; the next read of Intune settles it (Update-EpsTgtIntuneNotShown). Anything else than before or wanted is a real difference
    if (-not $err) {
        # an Autopilot profile is changed one assignment at a time: a list in between (the old and the new group together, or neither) is on its way, no difference
        $ws = Wait-EpsWriteShows -Read { , @(Invoke-EpsGraph -Path "$($col.Path)/$ObjectId/assignments" -All) } -Shown { param($x) (Get-EpsTgtIntuneSeen -Now @($x) -Before $live -Want @($m.List) -PerItem $perItem -Older $older) -in 'wanted', 'other' }
        $now = $ws.Value; $nowHash = if ($null -ne $now) { & $hashOf $now }
        if ($nowHash -eq $want) { return @{ Result = 'ok'; Before = $before; After = @($now | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ }); Compensated = $false; Reason = $onTop } }
        $late = "$(if ($unclear.Count) { $script:EpsIntuneUnclearText } else { $script:EpsIntuneNotShownText })$(if ($onTop) { " $onTop" })"
        if (-not $ws.Shown) { & $Log 'Warning' "  Intune assign: $ObjectType $ObjectId - $late"; return @{ Result = 'ok'; Before = $before; After = @($m.List | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ }); Compensated = $false; NotShown = $true; Unclear = [bool]$unclear.Count; Reason = $late } }
        # somebody else changed the object at the same time (a person in Intune, or a second request), and the list may still be on its way: nothing is put back - that would
        # take away what the other one did
        $why = & $diff $now; & $Log 'Warning' "  Intune assign: $ObjectType $ObjectId - $why"
        return @{ Result = 'failed'; State = 'different'; Reason = $why; Before = $before; After = @($now | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ }); Compensated = $false }
    }
    # from here: one by one, and a clear refusal
    if (-not $steps.Count) { & $Log 'Warning' "  Intune assign failed: $err"; return @{ Result = 'failed'; Reason = "$err$(if ($err -notmatch 'nothing was changed') { '; nothing was changed' })"; Before = $before; Compensated = $true } }
    # what was done before the refusal is taken back, the newest first - only that
    $comp = 'put back'
    try {
        Invoke-EpsTgtIntunePerItemAssign -CollectionPath "$($col.Path)" -ObjectId $ObjectId -Steps $steps -Undo
        if (-not (Wait-EpsWriteShows -Read { , @(Invoke-EpsGraph -Path "$($col.Path)/$ObjectId/assignments" -All) } -Shown { param($x) (& $hashOf $x) -eq $hash }).Shown) { $comp = 'put back, but Microsoft does not show it yet - check the object in Intune' }
    } catch { $comp = "NOT put back ($((("$($_.Exception.Message)") -split '->')[-1].Trim())) - the backup is in the request's history" }
    & $Log 'Warning' "  Intune assign failed: $err - $comp"
    # what could not be taken back is still there: then nobody may say that nothing was changed
    if ($comp -like 'NOT put back*') { return @{ Result = 'failed'; State = 'unsure'; Reason = "$($script:EpsTgtStateLead.unsure). $err; the assignments as they were: $comp"; Before = $before; Compensated = $false } }
    @{ Result = 'failed'; Reason = "$err; the assignments as they were: $comp"; Before = $before; Compensated = ($comp -eq 'put back') }
}

function Get-EpsTgtPerItemPlan {
    # PURE (2.1.151). For a kind without an assign action: which live assignments go (their ids) and which wanted ones are created,
    # compared by role, group, filter and intent -> @{ Delete = @(ids); Create = @(bodies) }
    param([object[]]$Live = @(), [object[]]$Want = @())
    $key = { param($a) $t = ConvertTo-EpsTgtAssignmentTuple $a; "$($t.Role)|$($t.GroupId)|$($t.FilterId)|$("$($t.FilterType)".ToLowerInvariant())|$("$($t.Intent)".ToLowerInvariant())" }
    $wk = @($Want | Where-Object { $_ } | ForEach-Object { & $key $_ })
    $lk = @($Live | Where-Object { $_ } | ForEach-Object { & $key $_ })
    @{ Delete = @($Live | Where-Object { $_ -and $wk -notcontains (& $key $_) } | ForEach-Object { "$($_.id)" } | Where-Object { $_ })
       Create = @($Want | Where-Object { $_ -and $lk -notcontains (& $key $_) }) }
}

function Invoke-EpsTgtIntunePerItemAssign {
    # ENGINE (2.1.151): the list -List made true on <collection>/<object>/assignments one assignment at a time; the caller reads back.
    # -CollectionPath is an Intune collection of $script:EpsTgtIntuneCollections (deviceManagement/... only). -Live: the list as it was read before the change.
    # -Steps notes every create and delete Intune took; -Undo takes exactly those back, the newest first (2.1.159)
    param([Parameter(Mandatory)][string]$CollectionPath, [Parameter(Mandatory)][string]$ObjectId, [object[]]$List = @(), [object[]]$Live = @(), [AllowEmptyCollection()][System.Collections.Generic.List[object]]$Steps = [System.Collections.Generic.List[object]]::new(), [switch]$Undo)
    if ($CollectionPath -notin @($script:EpsTgtIntuneCollections.Values | ForEach-Object { $_.Path })) { throw "$CollectionPath is not an Intune collection EPS assigns" }
    $send = { param($b) Invoke-EpsGraph -Method 'POST' -Path "$CollectionPath/$ObjectId/assignments" -Body (ConvertTo-Json -Depth 20 -Compress -InputObject (ConvertTo-EpsTgtAssignBody $b)) }
    if ($Undo) {
        for ($i = $Steps.Count - 1; $i -ge 0; $i--) {
            $s0 = $Steps[$i]; if ($s0.Do -eq 'unclear') { continue }; if ($s0.Do -eq 'delete') { [void](& $send $s0.Item); continue }
            $cid = "$($s0.Id)"
            if (-not $cid) { $cid = "$(@((Get-EpsTgtPerItemPlan -Live @(Invoke-EpsGraph -Path "$CollectionPath/$ObjectId/assignments" -All | Where-Object { -not @((Get-EpsTgtPerItemPlan -Live @($_) -Want @($s0.Item)).Delete).Count }) -Want @()).Delete)[0])"; if (-not $cid) { throw 'the new assignment is not shown by Intune yet, so it could not be taken out' } }
            try { [void](Invoke-EpsGraph -Method 'DELETE' -Path "$CollectionPath/$ObjectId/assignments/$cid") } catch { if ("$_" -notmatch '(?i)404|not ?found') { throw } }
        }
        return
    }
    # an entry to take off that Intune does not show yet has no id here: it is waited for BEFORE anything is changed
    $isIn = { param($x, $l) -not @((Get-EpsTgtPerItemPlan -Live @($l) -Want @($x)).Create).Count }
    $noId = @($Live | Where-Object { $_ -and -not "$($_.id)" } | Where-Object { -not (& $isIn $_ $List) })
    if ($noId.Count) {
        $wl = Wait-EpsWriteShows -Read { , @(Invoke-EpsGraph -Path "$CollectionPath/$ObjectId/assignments" -All) } -Shown { param($x) -not @($noId | Where-Object { -not (& $isIn $_ $x) }).Count }
        if (-not $wl.Shown) { throw 'Intune does not show the group that is to be taken off yet, so nothing was changed. Try again in a few minutes' }
        $Live = @(@($Live | Where-Object { "$($_.id)" -or (& $isIn $_ $List) }) + @($wl.Value | Where-Object { $v9 = $_; @($noId | Where-Object { & $isIn $_ @($v9) }).Count }))
    }
    $p = Get-EpsTgtPerItemPlan -Live $Live -Want $List
    # a clear refusal (4xx) is thrown. No clear answer (5xx, none at all): it may have been done - noted as unclear, and never taken back on a guess
    foreach ($b in $p.Create) {
        try { $made = & $send $b; $Steps.Add(@{ Do = 'create'; Id = "$(@($made)[0].id)"; Item = $b }) } catch { if (Test-EpsGraphRefused $_) { throw }; $Steps.Add(@{ Do = 'unclear'; What = 'create' }); return }
    }
    foreach ($id in $p.Delete) {
        $one = @{ Do = 'delete'; Item = @($Live | Where-Object { "$($_.id)" -eq $id })[0] }
        try { [void](Invoke-EpsGraph -Method 'DELETE' -Path "$CollectionPath/$ObjectId/assignments/$id"); $Steps.Add($one) }
        catch { if (Test-EpsGraphNotFound -ErrorRecord $_) { $Steps.Add($one) } elseif (Test-EpsGraphRefused $_) { throw } else { $Steps.Add(@{ Do = 'unclear'; What = 'delete' }) } }   # not there any more = done (a first try that was not answered, or somebody else)
    }
}

function Confirm-EpsTgtSwitchSigner {
    # ENGINE: who signed may run this request now - the package roles re-checked (item 35 c) and the second approver
    # (per package) honoured. Returns @{ Ok; Reason; ApprovedBy }.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Confirmation)
    if (-not $Confirmation.Allow) { return @{ Ok = $false; Reason = "$($Confirmation.Text)" } }
    $req = ConvertFrom-Json "$($Row.RequestJson)"
    $signer = "$($Confirmation.Identity)"; $sid = "$($Confirmation.ObjectId)"
    if (-not $signer) { return @{ Ok = $false; Reason = 'the request carries no signature of a person' } }
    $act = switch ("$($Row.Kind)") { 'CA' { if ("$($Row.Action)" -eq 'rollback') { 'ca.rollback' } else { 'ca.switch' } } 'Intune' { if ("$($Row.Action)" -eq 'rollback') { 'intune.rollback' } else { 'intune.switch' } } default { 'intune.link' } }
    # 2.1.111: an Intune assign request's removed groups are checked like its added ones
    # 2.1.111 review A re-check: a restore also REMOVES the groups on the object now - they are checked like the web side's
    $groups = if ("$($Row.Kind)" -eq 'IntuneAssign') { @(@($req.add | Where-Object { $_ } | ForEach-Object { "$($_.GroupId)" }) + @($req.remove | Where-Object { $_ } | ForEach-Object { "$_" }) + @($req.restore | Where-Object { $_ -and $_.target.groupId } | ForEach-Object { "$($_.target.groupId)" }) + @($req.swaps | Where-Object { $_ } | ForEach-Object { "$($_.from)"; "$($_.to)" }) + @(if ($null -ne $req.restore) { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = "$($Row.TargetId)" } -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS G FROM eps.TgtLinkSnap WHERE TargetKind = N'Intune' AND TargetId = @t" | ForEach-Object { "$($_.G)" } })) } else { @("$($Row.FromGroupId)", "$($Row.ToGroupId)") }
    $pkg = "$($req.package)"
    $on = Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId $pkg
    $approvedBy = $null
    if ($on) {
        $ap = Get-EpsTgtApprovers -ConnectionString $ConnectionString -PackageId $pkg
        $ok = Test-EpsTgtSecondApproval -On $true -RequestedBy "$($Row.RequestedBy)" -ApprovedBy $signer -ApprovedById $sid -Approvers $ap.Approvers
        if (-not $ok.Allowed) { return @{ Ok = $false; Reason = $ok.Reason } }
        $approvedBy = $signer
    } elseif ($signer -ine "$($Row.RequestedBy)") { return @{ Ok = $false; Reason = "the request was made by $($Row.RequestedBy), the signature is $signer's" } }
    # the requester's rights are re-checked as they are NOW (and the approver's too) - the requester by the object id stored
    # with the request (review M: a group-held package role is found only by the object id; an older request without it
    # falls back to the signer's id when the signer is the requester)
    $rid = "$($req.requesterId)"; if ($rid -notmatch '^[0-9a-fA-F-]{36}$') { $rid = $(if ($signer -ieq "$($Row.RequestedBy)") { $sid } else { '' }) }
    foreach ($who in @(@{ I = "$($Row.RequestedBy)"; O = $rid }, $(if ($on) { @{ I = $signer; O = $sid } })) | Where-Object { $_ }) {
        foreach ($g in $groups) {
            $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $who.I -ObjectId $who.O -Action $act -GroupObjectId $g -PackageIds @($pkg) -Target @{ LinkRoles = @($(if ("$($Row.Slot)" -eq 'exclude') { 'Exclude' } else { 'Include' })) }
            if (-not $chk.Allowed) { return @{ Ok = $false; Reason = "$($who.I): $($chk.Reason)" } }
        }
    }
    @{ Ok = $true; ApprovedBy = $approvedBy }
}

function Get-EpsTgtGrantRights {
    # The Graph right(s) ONE prepared change waits for (the same choice as Invoke-EpsTgtWebIntuneGrant) -> names, nothing when not known (call it inside @( )).
    # SQL READ only for a baseline change (its stored rights). Never throws.
    param([string]$ConnectionString, [Parameter(Mandatory)]$Row)
    $tt = "$($Row.TargetType)"
    if ($tt -eq 'authRegistration') { return @('Policy.ReadWrite.AuthenticationMethod') }
    if ($tt -in 'authRegTap', 'authRegTapBreakGlass') { return @('UserAuthMethod-TAP.ReadWrite.All') }
    if ($tt -eq 'intuneBaseline') {
        try {
            $j = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ i = [long]"$($Row.SwitchId)" } -Query "SELECT RequestJson FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind = N'IntuneBaseline'")"
            return @((ConvertFrom-Json $j).rights | Where-Object { $_ } | ForEach-Object { "$_" })
        } catch { return @() }
    }
    $c = if ($script:EpsTgtIntuneCollections) { $script:EpsTgtIntuneCollections[$tt] } else { $null }
    @(if ($c) { "$($c.Right)" })
}

function Get-EpsTgtRightRemoveCommand {
    # The command that takes the right(s) -Names away from the engine, with this installation's values when they are known
    param([Parameter(Mandatory)][string[]]$Names)
    $n = $Names -join ','; $cmd = ".\Grant-EpsEnginePermissions.ps1 -GraphPermission $n -Remove"
    if ("$env:EPS_TENANT_ID" -match '^[0-9a-fA-F-]{36}$' -and (Get-Command Get-EpsOnboardFixCommands -ErrorAction SilentlyContinue)) {
        try { $c = "$((Get-EpsOnboardFixCommands -TenantId $env:EPS_TENANT_ID).graph.command)".Replace('<permission>', $n); if ($c -and $c -notmatch '<') { $cmd = "$c -Remove" } } catch { }
    }
    $cmd
}

function Get-EpsTgtRightLeftText {
    <# 2.1.157 (agreed with Invardia 2026-12-18): the sentence at the end of a change's result that names the right(s) granted for THIS
       change and the command that takes them away - they are never taken away by themselves, whether the change was made or refused.
       '' = the change needs no such right, or no grant was ever recorded for it. A failed read says it (better twice than never). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, $Row)
    $rights = @(Get-EpsTgtGrantRights -ConnectionString $ConnectionString -Row $Row | Where-Object { $_ }); if (-not $rights.Count) { return '' }
    # 2.1.158: a right held from before the installation had 2.1.156 stays; read by the engine's last check (not read = the sentence says both)
    $vw = try { Get-EpsTgtPerChangeView -ConnectionString $ConnectionString } catch { $null }
    $n = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ i = [long]$SwitchId } -Query 'SELECT COUNT(*) AS GrantRows FROM eps.TgtWriteGrant WHERE OperationId = @i') } catch { 1 }
    if ($n -lt 1) { return '' }
    if ($vw) { $rights = @($rights | Where-Object { @($vw.before) -notcontains $_ }); if (-not $rights.Count) { return '' } }
    $cmd = Get-EpsTgtRightRemoveCommand -Names $rights
    " The right granted for this change ($($rights -join ', ')) is not taken away by itself. $(if ($vw) { 'A' } else { 'Unless this installation had it before, a' }) Global Administrator takes it away with: $cmd"
}

# ---- 2.1.158 (Invardia 2026-12-19): a right given for ONE change that is still there afterwards is SEEN --------------------------
# The engine reads its own Microsoft Graph rights from the directory (Application.Read.All, which it holds; never the token: a token keeps
# a right for hours after it was taken away) and compares them with the fixed list and the recorded grants (eps.TgtWriteGrant):
#   before   Policy.ReadWrite.AuthenticationMethod, held, at an installation that is OLDER than 2.1.156 and where no read ever found it gone: it
#            was a right of the installation then - no fault, whatever grants were recorded for it. A newer installation never has this state
#   granted  held, and a grant of it counts now (Get-EpsPerChangeGrantsNow: valid, and its change waits or runs): nothing is said
#   left     held, and neither of the two: a right left behind - Pending changes and Home, until it is gone
# When: at the end of an engine run that is going anyway - as soon as a grant was recorded, used or stopped counting (its time or its change
# ended) since the last read; else at most once an hour while such a right was held or recorded in the last 30 days, and once a day always
# (a right given without any record is found too, also with updates off); the update job hands its own read over too.
# A read that fails or is empty stores nothing: the last answer and its time stay. The state is eps.UplinkState 'rights.perChange'.
$script:EpsTgtPerChangeStateName = 'rights.perChange'
$script:EpsTgtPerChangeMinutes = 60
$script:EpsTgtPerChangeDays = 30
$script:EpsTgtBeforeName = 'Policy.ReadWrite.AuthenticationMethod'
# the release of 2.1.156, the first version whose install does not give that right
$script:EpsTgtBeforeVersion = [version]'2.1.156'; $script:EpsTgtBeforeReleaseUtc = [datetime]::new(2026, 12, 19, 1, 14, 0, [DateTimeKind]::Utc)

function Test-EpsTgtInstallOlder {
    <# PURE. Is this installation older than 2.1.156? -FirstSchemaUtc = when the first row of eps.SchemaVersion was applied; -Seen = versions the
       installation recorded itself { AtUtc; Version }. Yes when the database is from before the release of 2.1.156, or the EARLIEST recorded
       version is below it. Anything else, also nothing to judge by = no #>
    param($FirstSchemaUtc, [object[]]$Seen = @())
    $utc = { param($v) if ($v -is [datetime]) { $(if ($v.Kind -eq 'Local') { $v.ToUniversalTime() } else { [datetime]::SpecifyKind($v, 'Utc') }) } }
    $f = & $utc $FirstSchemaUtc; if ($f -and $f -lt $script:EpsTgtBeforeReleaseUtc) { return $true }
    $first = @($Seen | Where-Object { $_ -and (& $utc $_.AtUtc) -and "$($_.Version)" -match '^\d{1,4}\.\d{1,4}\.\d{1,6}(\.\d{1,6})?$' } | Sort-Object { & $utc $_.AtUtc } | Select-Object -First 1)
    if (-not $first.Count) { return $false }
    $v = [version]"$($first[0].Version)"; [version]::new($v.Major, $v.Minor, $v.Build) -lt $script:EpsTgtBeforeVersion
}

function Get-EpsTgtInstallOlder {
    <# SQL READ. Test-EpsTgtInstallOlder with what the installation kept: eps.SchemaVersion (never cleared), the runs that wrote their version
       (SummaryJson $.Version) and the update runs ("updated <from> -> <to>") - eps.Run rows are never deleted. $null = not to be decided now (an
       update is running: its row does not name the versions yet). Throws when a read fails #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT (SELECT MIN(AppliedAtUtc) FROM eps.SchemaVersion) AS FirstSchemaUtc,
       (SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -6, SYSUTCDATETIME())) AS Updating,
       v.StartedAtUtc AS RunUtc, v.Ver AS RunVersion, u.StartedAtUtc AS UpdateUtc, u.HeldReason AS UpdateSaid
FROM (SELECT 1 AS One) o
OUTER APPLY (SELECT TOP (1) r.StartedAtUtc, x.Ver FROM eps.Run r CROSS APPLY (SELECT CASE WHEN ISJSON(r.SummaryJson) = 1 THEN JSON_VALUE(r.SummaryJson, '$.Version') END AS Ver) x WHERE x.Ver IS NOT NULL ORDER BY r.StartedAtUtc) v
OUTER APPLY (SELECT TOP (1) StartedAtUtc, HeldReason FROM eps.Run WHERE Job = N'Update' AND HeldReason LIKE N'%updated [0-9]%.%.% -> [0-9]%' ORDER BY StartedAtUtc) u
'@)[0]
    if (-not $r) { throw 'the age of this installation could not be read' }
    if (Test-EpsTgtInstallOlder -FirstSchemaUtc $r.FirstSchemaUtc) { return $true }   # the database is from before that release: older, whatever runs now
    if ([int]"0$($r.Updating)" -gt 0) { return $null }
    $from = if ("$($r.UpdateSaid)" -match 'updated (\d+\.\d+\.\d+(?:\.\d+)?) -> \d') { $Matches[1] } else { '' }
    Test-EpsTgtInstallOlder -FirstSchemaUtc $r.FirstSchemaUtc -Seen @(@{ AtUtc = $r.RunUtc; Version = "$($r.RunVersion)" }, @{ AtUtc = $r.UpdateUtc; Version = $from })
}

# 2.1.158: when a grant for ONE change counts - it is still valid AND its change still waits or runs. The ONE rule, for the heartbeat
# (EPS-UplinkKinds.ps1) and for a right left behind (EPS-TgtSwitch.ps1). A change that ended in any way takes its grant out
function Get-EpsPerChangeOpenSql { "FROM eps.TgtWriteGrant g INNER JOIN eps.TgtSwitch s ON s.SwitchId = g.OperationId WHERE g.ExpiresAtUtc > SYSUTCDATETIME() AND s.Status IN (N'Requested', N'Prepared', N'AwaitingApproval', N'NeedsDelegation', N'Applying')" }
function Get-EpsPerChangeGrantsNow {
    # SQL READ. One row per right with a grant that counts now { RightName; UntilUtc (the latest end) }. Throws when not read
    param([Parameter(Mandatory)][string]$ConnectionString)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT g.RightName, MAX(g.ExpiresAtUtc) AS UntilUtc $(Get-EpsPerChangeOpenSql) GROUP BY g.RightName" | Where-Object { $_ })
}

function Get-EpsTgtPerChangeRightNames {
    # The fixed list of rights granted for one change (engine/rights/eps-rights.json perChangeRights); not readable = nothing
    try { @((Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json') -Raw | ConvertFrom-Json -Depth 30).perChangeRights.rights | ForEach-Object { "$($_.right)" } | Where-Object { $_ }) } catch { @() }
}

function ConvertTo-EpsTgtTimeText {
    # PURE. A time (a date or its text) -> 'yyyy-MM-ddTHH:mm:ssZ'; '' = none
    param($Value)
    if ($Value -is [datetime]) { $d = if ($Value.Kind -eq 'Local') { $Value.ToUniversalTime() } else { $Value }; return $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    if ("$Value" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d') { return "$($Matches[0])Z" }
    ''
}

function Get-EpsTgtPerChangeState {
    <# PURE. -Held = the Graph rights the engine holds now ($null or empty = not read: the engine always holds some); -Granted = the rights with a
       grant that counts now; -Older = the installation is older than 2.1.156; -Previous = the stored state.
       -> the new state { readUtc; seenUtc; older; beforeGone (a read found the right of the older installation gone); active (= -Granted: what the
       next turn compares with); rows = { right; state before | granted | left; sinceUtc } }, or $null = nothing to say #>
    param($Held, [string[]]$Granted = @(), [string[]]$Allowed = @(), [bool]$Older = $false, $Previous, [datetime]$NowUtc = [datetime]::UtcNow)
    $have = @($Held | Where-Object { "$_" }); if (-not $have.Count -or -not @($Allowed).Count) { return $null }
    $now = ConvertTo-EpsTgtTimeText $NowUtc; $since = @{}
    foreach ($r in @($Previous.rows | Where-Object { $_ })) { if ("$($r.state)" -eq 'left') { $since["$($r.right)"] = ConvertTo-EpsTgtTimeText $r.sinceUtc } }
    $gone = [bool](($Previous -and $Previous.beforeGone -is [bool] -and $Previous.beforeGone) -or $have -notcontains $script:EpsTgtBeforeName)
    $act = @($Granted | Where-Object { "$_" } | Sort-Object -Unique)
    $rows = @(foreach ($n in $Allowed) {
        if ($have -notcontains $n) { continue }
        $st = if ($Older -and -not $gone -and $n -eq $script:EpsTgtBeforeName) { 'before' } elseif ($act -contains $n) { 'granted' } else { 'left' }
        [ordered]@{ right = $n; state = $st; sinceUtc = $(if ($st -eq 'left') { if ($since[$n]) { $since[$n] } else { $now } } else { '' }) }
    })
    [ordered]@{ readUtc = $now; seenUtc = $(if ($rows.Count) { $now } else { ConvertTo-EpsTgtTimeText $Previous.seenUtc }); older = $Older; beforeGone = $gone; active = $act; rows = $rows }
}

function Get-EpsTgtEngineHeldRights {
    # ENGINE (GET only). The engine's own Microsoft Graph application rights, from the directory; $null = not read
    try {
        $oid = "$(Get-EpsEngineObjectId)"; if ($oid -notmatch '^[0-9a-fA-F-]{36}$') { return $null }
        $h = @(Read-EpsGraphHeldRights -ObjectId $oid)   # every page with its list, else not read
        if ($h.Count) { return , $h }
    } catch { }
    $null
}

function Request-EpsTgtPerChangeTurn {
    # ENGINE (SQL). $true = this run reads now (one UPDATE / the first INSERT wins - two runs never both do it); the rule is in the head above.
    # A turn that stored nothing was given back (Value "retry", Invoke-EpsTgtPerChangeCheck): the next run from 15 minutes after that try has it -
    # so a read that always fails is made every 15 minutes at most, whatever else asks for one
    param([Parameter(Mandatory)][string]$ConnectionString)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "$script:EpsTgtPerChangeStateName.turn"; s = $script:EpsTgtPerChangeStateName; m = $script:EpsTgtPerChangeMinutes; d = $script:EpsTgtPerChangeDays } -Query @'
DECLARE @now DATETIME2 = SYSUTCDATETIME();
DECLARE @near BIT = CASE WHEN EXISTS (SELECT 1 FROM eps.TgtWriteGrant WHERE GrantedAtUtc > DATEADD(DAY, -@d, @now))
   OR EXISTS (SELECT 1 FROM eps.UplinkState WHERE Name = @s AND TRY_CONVERT(DATETIME2, CASE WHEN ISJSON(Value) = 1 THEN JSON_VALUE(Value, '$.seenUtc') END) > DATEADD(DAY, -@d, @now)) THEN 1 ELSE 0 END;
UPDATE t SET UpdatedAtUtc = @now, Value = N'{}' FROM eps.UplinkState t WHERE t.Name = @n AND (t.Value <> N'{"retry":1}' OR t.UpdatedAtUtc <= DATEADD(MINUTE, -15, @now)) AND (t.Value = N'{"retry":1}'
    OR t.UpdatedAtUtc <= DATEADD(HOUR, -23, @now)
    OR (@near = 1 AND t.UpdatedAtUtc <= DATEADD(MINUTE, -@m, @now))
    OR EXISTS (SELECT 1 FROM eps.TgtWriteGrant g WHERE g.GrantedAtUtc > t.UpdatedAtUtc OR g.UsedAtUtc > t.UpdatedAtUtc OR (g.ExpiresAtUtc > t.UpdatedAtUtc AND g.ExpiresAtUtc <= @now))
    OR EXISTS (SELECT 1 FROM eps.UplinkState c CROSS APPLY OPENJSON(CASE WHEN ISJSON(c.Value) = 1 THEN c.Value ELSE N'{}' END, '$.active') a
               WHERE c.Name = @s AND NOT EXISTS (SELECT 1 /*open*/ AND g.RightName = a.value COLLATE DATABASE_DEFAULT)));
IF @@ROWCOUNT = 0 INSERT INTO eps.UplinkState (Name, Value) SELECT @n, N'{}' WHERE NOT EXISTS (SELECT 1 FROM eps.UplinkState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n);
'@.Replace('/*open*/', (Get-EpsPerChangeOpenSql))) -eq 1
}

function Save-EpsTgtPerChangeState {
    <# ENGINE (SQL). Compares -Held (the engine's Graph rights as read now) with the recorded grants and stores the answer, each right left
       behind with the command that takes it away. Not read = nothing is stored. Throws on a SQL error (nothing is stored then either).
       -> @{ Stored; Left; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Held, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not @($Held | Where-Object { "$_" }).Count) { return @{ Stored = $false; Left = @(); Text = 'the rights given for one change: the engine''s rights could not be read - nothing new is said' } }
    $granted = @(Get-EpsPerChangeGrantsNow -ConnectionString $ConnectionString | ForEach-Object { "$($_.RightName)" })
    $pv = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsTgtPerChangeStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"
    # (a stored state that cannot be read: the right of the older installation counts as once gone - never "held from before" on a doubt)
    $prev = if ($pv.Trim()) { try { $pv | ConvertFrom-Json } catch { [pscustomobject]@{ beforeGone = $true } } }
    # the age of the installation is decided once and stays in the state
    $older = if ($prev -and $prev.older -is [bool]) { $prev.older } else { Get-EpsTgtInstallOlder -ConnectionString $ConnectionString }
    if ($null -eq $older) { return @{ Stored = $false; Left = @(); Text = 'the rights given for one change: an update is running - looked at after it' } }
    $st = Get-EpsTgtPerChangeState -Held $Held -Granted $granted -Older $older -Allowed @(Get-EpsTgtPerChangeRightNames) -Previous $prev -NowUtc $NowUtc
    if (-not $st) { return @{ Stored = $false; Left = @(); Text = 'the rights given for one change: the list of them could not be read - nothing new is said' } }
    $left = @($st.rows | Where-Object { $_.state -eq 'left' })
    foreach ($r in $left) { $r.command = Get-EpsTgtRightRemoveCommand -Names @($r.right) }
    $j = ConvertTo-Json -InputObject $st -Depth 5 -Compress
    if ($j.Length -gt 3900) { foreach ($r in $left) { $r.command = ".\Grant-EpsEnginePermissions.ps1 -GraphPermission $($r.right) -Remove" }; $j = ConvertTo-Json -InputObject $st -Depth 5 -Compress }   # the column holds 4000
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsTgtPerChangeStateName; v = $j } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);')
    @{ Stored = $true; Left = @($left | ForEach-Object { $_.right }); Text = "the rights given for one change: $(if ($left.Count) { "still there without a valid grant for a change that goes on: $(@($left | ForEach-Object { $_.right }) -join ', ') - Pending changes shows the command that takes it away" } else { 'none is left behind' })" }
}

function Invoke-EpsTgtPerChangeCheck {
    # ENGINE (GET + SQL), after Request-EpsTgtPerChangeTurn gave this run the turn. Nothing stored (not read, an update is running, an error) = the
    # turn is given back: a later run tries again, at the earliest 15 minutes after this try
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = $null
    try { $r = Save-EpsTgtPerChangeState -ConnectionString $ConnectionString -Held (Get-EpsTgtEngineHeldRights); $r }
    finally { if (-not $r -or -not $r.Stored) { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "$script:EpsTgtPerChangeStateName.turn" } -Query 'UPDATE eps.UplinkState SET Value = N''{"retry":1}'' WHERE Name = @n') } catch { } } }
}

function Get-EpsTgtPerChangeView {
    # SQL READ (web and engine). What the pages show -> { readUtc; left = { right; sinceUtc; command }; before = right names }; $null = never read
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsTgtPerChangeStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"
    $s = if ($v.Trim()) { try { $v | ConvertFrom-Json } catch { $null } }
    if (-not $s -or -not $s.readUtc) { return $null }
    [ordered]@{ readUtc = (ConvertTo-EpsTgtTimeText $s.readUtc)
        left = @($s.rows | Where-Object { $_ -and $_.state -eq 'left' } | ForEach-Object { [ordered]@{ right = "$($_.right)"; sinceUtc = (ConvertTo-EpsTgtTimeText $_.sinceUtc); command = "$($_.command)" } })
        before = @($s.rows | Where-Object { $_ -and $_.state -eq 'before' } | ForEach-Object { "$($_.right)" }) }
}

$script:EpsTgtPerChangeKeptHours = 48
function Get-EpsTgtPerChangeKept {
    # SQL READ. The rights of the per-change list that are no extra right now, by the stored answer the pages show: held from before 2.1.156, or
    # granted for a change that goes on. A right left behind is not one of them. Nothing stored, or not readable = none (then it counts as extra)
    # 2.1.159 (the reviews of 2.1.158): an answer older than 48 hours (the engine reads at least once a day), one without its time or one from the
    # future is none either; and a stored "granted" counts only while a grant of that right counts NOW (Get-EpsPerChangeGrantsNow; not readable = it does not)
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $s = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsTgtPerChangeStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json -ErrorAction Stop
        $at = [datetime]::ParseExact((ConvertTo-EpsTgtTimeText $s.readUtc), "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
        $age = $NowUtc.ToUniversalTime() - $at
        if ($age.TotalHours -gt $script:EpsTgtPerChangeKeptHours -or $age.TotalHours -lt -1) { return @() }
        $allowed = @(Get-EpsTgtPerChangeRightNames)
        $rows = @($s.rows | Where-Object { $_ -and "$($_.state)" -cin 'before', 'granted' -and $allowed -ccontains "$($_.right)" })
        $now = @(if (@($rows | Where-Object { "$($_.state)" -ceq 'granted' }).Count) { try { Get-EpsPerChangeGrantsNow -ConnectionString $ConnectionString | ForEach-Object { "$($_.RightName)" } } catch { } })
        @($rows | Where-Object { "$($_.state)" -ceq 'before' -or $now -ccontains "$($_.right)" } | ForEach-Object { "$($_.right)" })
    } catch { @() }
}

function Save-EpsTgtSwitchResult {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)][string]$Status, [string]$Text, $After, [string]$ApprovedBy, [string]$Actor, $Row)
    # the end of a change names the right still granted for it; the text gives way, never that sentence (the column holds 1000)
    if ($Status -in 'Applied', 'Failed', 'Refused', 'SentUnconfirmed' -and $Row) { $left = try { Get-EpsTgtRightLeftText -ConnectionString $ConnectionString -SwitchId $SwitchId -Row $Row } catch { '' }; if ($left) { $room = [math]::Max(0, 1000 - $left.Length); $Text = "$(if ("$Text".Length -gt $room) { "$Text".Substring(0, $room) } else { "$Text" })$left".Trim() } }
    $p = @{ i = [long]$SwitchId; s = $Status; t = $(if ($Text) { $Text.Substring(0, [math]::Min(1000, $Text.Length)) } else { [DBNull]::Value }); a = $(if ($null -ne $After) { ConvertTo-Json -InputObject $After -Depth 20 -Compress } else { [DBNull]::Value }); ap = $(if ($ApprovedBy) { $ApprovedBy } else { [DBNull]::Value }) } +
         (New-EpsJournalParameters -Actor $(if ($Actor) { $Actor } else { "$($Row.RequestedBy)" }) -Entity 'TgtSwitch' -Key $SwitchId -Action 'Update' -Before $null -After ([ordered]@{ kind = "$($Row.Kind)"; action = "$($Row.Action)"; target = "$($Row.TargetId)"; slot = "$($Row.Slot)"; from = "$($Row.FromGroupId)"; to = "$($Row.ToGroupId)"; status = $Status; text = $Text } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtSwitch SET Status = @s, ResultText = @t, AfterJson = COALESCE(@a, AfterJson), ApprovedBy = COALESCE(@ap, ApprovedBy), AppliedAtUtc = CASE WHEN @s IN (N'Applied', N'RolledBack') THEN SYSUTCDATETIME() ELSE AppliedAtUtc END WHERE SwitchId = @i;
$(Get-EpsJournalSql)
COMMIT;
"@)
}

function Invoke-EpsTgtSwitch {
    <#
      ENGINE, from the operator's signed request (Principle 0): ONE switch (Dynamic -> Assigned in one slot of one CA policy
      or Intune object), or the rollback a request names (Action rollback). The signer re-checked; the live target compared
      with the operator's -Expected; CA through Invoke-EpsTgtCaSlotSwap (EPS-CaWrite.ps1: break-glass check, backup, ONE
      PATCH, read back); Intune through Invoke-EpsTgtIntuneWrite under the per-change grant. Returns @{ Result; Reason }.
    #>
    # -AlsoSwitchIds (2.1.138 ONE-PATCH-1): the other slots of the SAME Conditional Access policy, asked for in the same signed request. All
    # or nothing: each is checked like the first one (the signer, the live members), then ONE PATCH changes them together
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [Parameter(Mandatory)]$Confirmation, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" }, [string[]]$AlsoSwitchIds = @())
    if ("$SwitchId" -notmatch '^\d{1,18}$') { return @{ Result = 'missing'; Reason = 'no such request' } }
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$SwitchId } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE SwitchId = @i")[0]
    if (-not $row) { return @{ Result = 'missing'; Reason = 'no such request' } }
    if ("$($row.Status)" -notin 'Prepared', 'AwaitingApproval', 'NeedsDelegation') { return @{ Result = 'refused'; Reason = "the request is $($row.Status) - nothing to do" } }
    if ("$($row.TargetType)" -in 'authRegTap', 'authRegTapBreakGlass') { return @{ Result = 'refused'; Reason = 'a Temporary Access Pass is made only from its page (the browser''s one-time key) - never by the switch job' } }   # 2.1.156
    # 2.1.152 INTUNE-BASELINE-1: a prepared [INV] baseline deploy (EPS-IntuneBaseline.ps1) - its own claim, signer, grants and report
    if ("$($row.Kind)" -eq 'IntuneBaseline') {
        if (-not (Get-Command Invoke-EpsIbDeploy -ErrorAction SilentlyContinue)) { return @{ Result = 'refused'; Reason = 'the Intune baseline deploy is not loaded in this process (the engine runs it)' } }
        return (Invoke-EpsIbDeploy -ConnectionString $ConnectionString -Row $row -Confirmation $Confirmation -Log $Log)
    }
    # 2.1.152 AUTHREG-1: a prepared authentication registration change (EPS-AuthRegistration.ps1) - its own claim, signer, grant and report
    if ("$($row.Kind)" -eq 'Entra' -and "$($row.TargetType)" -eq 'authRegistration') {
        if (-not (Get-Command Invoke-EpsArDeploy -ErrorAction SilentlyContinue)) { return @{ Result = 'refused'; Reason = 'the authentication registration write is not loaded in this process (the engine runs it)' } }
        return (Invoke-EpsArDeploy -ConnectionString $ConnectionString -Row $row -Confirmation $Confirmation -Log $Log)
    }
    $also =[System.Collections.Generic.List[object]]::new(); $mine = [System.Collections.Generic.List[object]]::new()   # $mine = the rows this run claimed
    foreach ($aid in @($AlsoSwitchIds | Where-Object { "$_" })) {
        $o = if ("$aid" -match '^\d{1,18}$' -and "$aid" -ne "$SwitchId") { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$aid } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE SwitchId = @i")[0] }
        # 2.1.147 ROLLBACK-TOGETHER-1: a roll back of the groups one switch changed together is one change too (never mixed with a switch)
        $same = $o -and "$($row.Kind)" -eq 'CA' -and "$($o.Kind)" -eq 'CA' -and "$($row.Action)" -in 'switch', 'rollback' -and "$($o.Action)" -eq "$($row.Action)" -and "$($o.TargetId)" -ieq "$($row.TargetId)" -and "$($o.ExpectedHash)" -ceq "$($row.ExpectedHash)" -and "$($o.RequestedBy)" -ieq "$($row.RequestedBy)" -and "$($o.Status)" -eq 'Prepared'
        if (-not $same) { return @{ Result = 'refused'; Reason = 'the groups of this policy are not one change any more - open the plan again' } }
        $also.Add($o)
    }
    $saveAll = { param($st, $tx, $af = $null, $ab = '') foreach ($rw in @($mine)) { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($rw.SwitchId)" -Status $st -Text $tx -After $af -ApprovedBy $ab -Row $rw } }
    # 2.1.96 review A-M5: the row is CLAIMED atomically - ONE UPDATE from a waiting status to Applying; a second engine run that
    # read the same row loses the claim (0 rows) and stops here, writing nothing (it never overwrites an Applied row)
    $won = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$SwitchId; cur = "$($row.Status)" } -Query "UPDATE eps.TgtSwitch SET Status = N'Applying' WHERE SwitchId = @i AND Status = @cur AND Status IN (N'Prepared', N'AwaitingApproval', N'NeedsDelegation')")
    if ($won -ne 1) { return @{ Result = 'refused'; Reason = 'another engine run took this request first - nothing was written here' } }
    # from here every path ends with the row's own status; an error ends it Failed (never left Applying)
    try {
    $mine.Add($row)
    foreach ($o in $also) {
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]"$($o.SwitchId)" } -Query "UPDATE eps.TgtSwitch SET Status = N'Applying' WHERE SwitchId = @i AND Status = N'Prepared'") -ne 1) { $t = 'another engine run took a group of this policy first - nothing was written here'; & $saveAll 'Refused' $t; return @{ Result = 'refused'; Reason = $t } }
        $mine.Add($o)
        $so = Confirm-EpsTgtSwitchSigner -ConnectionString $ConnectionString -Row $o -Confirmation $Confirmation
        if (-not $so.Ok) { & $saveAll 'Refused' $so.Reason; return @{ Result = 'refused'; Reason = $so.Reason } }
    }
    $sg = Confirm-EpsTgtSwitchSigner -ConnectionString $ConnectionString -Row $row -Confirmation $Confirmation
    if (-not $sg.Ok) { & $saveAll 'Refused' $sg.Reason; return @{ Result = 'refused'; Reason = $sg.Reason } }
    $req = ConvertFrom-Json "$($row.RequestJson)"
    $slot = "$($row.Slot)"; $from = "$($row.FromGroupId)"; $to = "$($row.ToGroupId)"
    if ("$($row.Action)" -eq 'rollback') {
        # item 13: a rollback restores only the slot EPS changed, and only while it still holds what EPS wrote
        $orig = if ("$($row.RollbackOf)" -match '^\d{1,18}$') { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]"$($row.RollbackOf)" } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE SwitchId = @i")[0] }
        # 2.1.96 review A-M1: a switch "sent, not confirmed" (SentUnconfirmed) may be rolled back too - the live slot check below
        # refuses it when the change did not land
        if (-not $orig -or "$($orig.Status)" -notin 'Applied', 'SentUnconfirmed' -or "$($orig.TargetId)" -ne "$($row.TargetId)") { & $saveAll 'Refused' 'only an applied switch of this object is rolled back'; return @{ Result = 'refused'; Reason = 'only an applied switch of this object is rolled back' } }
        $slot = "$($orig.Slot)"; $from = "$($orig.ToGroupId)"; $to = "$($orig.FromGroupId)"
        # 2.1.147 ROLLBACK-TOGETHER-1: the other groups of that switch - each against its OWN switch, as this one; one that is not = nothing is written
        foreach ($o in $also) {
            $oo = if ("$($o.RollbackOf)" -match '^\d{1,18}$') { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]"$($o.RollbackOf)" } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE SwitchId = @i")[0] }
            if (-not $oo -or "$($oo.Status)" -notin 'Applied', 'SentUnconfirmed' -or "$($oo.TargetId)" -ne "$($row.TargetId)" -or "$($oo.Slot)" -ine "$($o.Slot)" -or "$($oo.ToGroupId)" -ine "$($o.FromGroupId)" -or "$($oo.FromGroupId)" -ine "$($o.ToGroupId)") { $t = 'only an applied switch of this object is rolled back'; & $saveAll 'Refused' $t; return @{ Result = 'refused'; Reason = $t } }
        }
    }
    # review M item 5: at APPLY time the switch rules on both groups' members read LIVE (transitive) - an exclude slot is
    # never switched while anyone in the group now in it is missing from the group that replaces it
    # review M delta (item 28): never for a ROLLBACK - a red switch is always rollable (the stage-move checks below still hold)
    if ("$($row.Action)" -ne 'rollback' -and "$($row.Kind)" -in 'CA', 'Intune' -and $slot -in 'include', 'exclude') {
        $lr = Test-EpsTgtSwitchLiveRules -ConnectionString $ConnectionString -Kind "$($row.Kind)" -Slot $slot -FromGroupId $from -ToGroupId $to -SameMembers:($req.sameMembers -eq $true)
        if (-not $lr.Ok) { $t = ($lr.Reasons -join '; '); & $saveAll 'Refused' $t; return @{ Result = 'refused'; Reason = $t } }
        foreach ($o in $also) {
            $lo = Test-EpsTgtSwitchLiveRules -ConnectionString $ConnectionString -Kind 'CA' -Slot "$($o.Slot)" -FromGroupId "$($o.FromGroupId)" -ToGroupId "$($o.ToGroupId)" -SameMembers:((ConvertFrom-Json "$($o.RequestJson)").sameMembers -eq $true)
            if (-not $lo.Ok) { $t = ($lo.Reasons -join '; '); & $saveAll 'Refused' $t; return @{ Result = 'refused'; Reason = $t } }
        }
    }
    # 2.1.146 NEW-NAMES-1: again right before the write - a Conditional Access slot never goes to an old-name group (Intune: Invoke-EpsTgtIntuneWrite)
    if ("$($row.Kind)" -eq 'CA' -and "$($row.Action)" -ne 'rollback') {
        foreach ($tg in @($to) + @($also | ForEach-Object { "$($_.ToGroupId)" })) { $on = Get-EpsTgtOldNameWhy -ConnectionString $ConnectionString -GroupId $tg; if ($on) { & $saveAll 'Refused' $on; return @{ Result = 'refused'; Reason = $on } } }
        # ... and the three things first, read live, as for Intune (a group that is not in the last read is refused too)
        $cr = Get-EpsTgtIntuneReady -ConnectionString $ConnectionString -Module 'CA' -Live -Groups @(@(@{ GroupId = $to; Role = $slot }) + @($also | ForEach-Object { @{ GroupId = "$($_.ToGroupId)"; Role = "$($_.Slot)" } }))
        if (-not $cr.Ok) { & $saveAll 'Refused' $cr.Reason; return @{ Result = 'refused'; Reason = $cr.Reason } }
    }
    $res = $null
    if ("$($row.Kind)" -eq 'CA') {
        if (-not (Get-Command Invoke-EpsTgtCaSlotSwap -ErrorAction SilentlyContinue)) { $res = @{ Result = 'refused'; Reason = 'the Conditional Access write is not loaded in this process (the engine applies it)' } }
        else { $res = Invoke-EpsTgtCaSlotSwap -ConnectionString $ConnectionString -PolicyId ([guid]"$($row.TargetId)") -Slot $slot -FromGroupId $from -ToGroupId $to -Expected "$($row.ExpectedHash)" -Actor "$($row.RequestedBy)" -Reason "$($row.Reason)$(if ($sg.ApprovedBy) { " (approved by $($sg.ApprovedBy))" })" -Log $Log -More @($also | ForEach-Object { @{ Slot = "$($_.Slot)"; From = "$($_.FromGroupId)"; To = "$($_.ToGroupId)" } }) }
    } else {
        $col = $script:EpsTgtIntuneCollections["$($row.TargetType)"]
        $gr = if ($col) { Test-EpsTgtIntuneWriteGrant -ConnectionString $ConnectionString -OperationId $SwitchId -Right $col.Right -CheckToken } else { @{ Ok = $false; Reason = "$($row.TargetType) is not an Intune object type EPS can assign" } }
        if (-not $gr.Ok) { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId $SwitchId -Status 'NeedsDelegation' -Text $gr.Reason -Row $row; return @{ Result = 'needsdelegation'; Reason = $gr.Reason; Right = $(if ($col) { $col.Right }) } }
        # 2.1.162 INTUNE-MOVE-1: a move of the Intune move grid (req.swaps) - every pair of the object in ONE write
        $res = if ("$($row.Kind)" -eq 'IntuneAssign' -and $null -ne $req.swaps) { Invoke-EpsTgtIntuneWrite -ConnectionString $ConnectionString -SwitchId $SwitchId -ObjectType "$($row.TargetType)" -ObjectId "$($row.TargetId)" -Expected "$($row.ExpectedHash)" -Swaps @($req.swaps | Where-Object { $_ } | ForEach-Object { @{ Slot = "$($_.slot)"; From = "$($_.from)"; To = "$($_.to)" } }) -Log $Log }
               elseif ("$($row.Kind)" -eq 'IntuneAssign' -and $null -ne $req.restore) { Invoke-EpsTgtIntuneWrite -ConnectionString $ConnectionString -SwitchId $SwitchId -ObjectType "$($row.TargetType)" -ObjectId "$($row.TargetId)" -Expected "$($row.ExpectedHash)" -Replace @($req.restore) -Log $Log }
               elseif ("$($row.Kind)" -eq 'IntuneAssign') { Invoke-EpsTgtIntuneWrite -ConnectionString $ConnectionString -SwitchId $SwitchId -ObjectType "$($row.TargetType)" -ObjectId "$($row.TargetId)" -Expected "$($row.ExpectedHash)" -Add @($req.add | Where-Object { $_ } | ForEach-Object { @{ GroupId = "$($_.GroupId)"; Role = "$($_.Role)"; FilterId = "$($_.FilterId)"; FilterType = "$($_.FilterType)"; Intent = "$($_.Intent)" } }) -Remove @($req.remove | Where-Object { $_ } | ForEach-Object { "$_" }) -AllowNone:([bool]$req.allowNone) -Log $Log }
               else { Invoke-EpsTgtIntuneWrite -ConnectionString $ConnectionString -SwitchId $SwitchId -ObjectType "$($row.TargetType)" -ObjectId "$($row.TargetId)" -Expected "$($row.ExpectedHash)" -Swap @{ Slot = $slot; From = $from; To = $to } -Log $Log -WayBack:("$($row.Action)" -eq 'rollback') }
        # review M delta: the grant is for ONE run of this change - used (void) whatever the run ended in (ok, failed, changed, refused)
        if ($gr.Ok -and $gr.GrantId) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = [guid]$gr.GrantId } -Query 'UPDATE eps.TgtWriteGrant SET UsedAtUtc = SYSUTCDATETIME() WHERE GrantId = @g') }
    }
    # 2.1.96 review A-M1: a CA write sent but not confirmed (no read back / its record failed) = SentUnconfirmed with the backup
    # id in the text - never Failed (a rollback may start from it)
    $status = switch ($res.Result) { 'ok' { if ($res.NotShown) { 'SentUnconfirmed' } else { 'Applied' } } 'failed' { if ($res.Unconfirmed) { 'SentUnconfirmed' } else { 'Failed' } } default { 'Refused' } }
    $txt = "$($res.Reason)"; if ($res.Unconfirmed -and $res.BackupId -and $txt -notmatch [regex]::Escape("$($res.BackupId)")) { $txt = "$txt (backup $($res.BackupId))" }
    & $saveAll $status $txt $res.After $sg.ApprovedBy
    # 2.1.111 review A M5: the roll back of an Intune assign (a restore) marks the change it undid
    if ($res.Result -eq 'ok' -and -not $res.NotShown -and "$($row.Kind)" -eq 'IntuneAssign' -and "$($row.RollbackOf)" -match '^\d{1,18}$') { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($row.RollbackOf)" -Status 'RolledBack' -Text "rolled back by request $SwitchId" -Row $row }
    if ($res.Result -eq 'ok' -and -not $res.NotShown -and "$($row.Action)" -eq 'rollback') { foreach ($rw in @($mine)) { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($rw.RollbackOf)" -Status 'RolledBack' -Text "rolled back by request $($rw.SwitchId)" -Row $rw } }
    # a policy that was sent and could not be confirmed is not certain either
    $state = if ($res.State) { "$($res.State)" } elseif ($res.Unconfirmed) { 'unsure' } else { '' }
    @{ Result = $res.Result; State = $state; Reason = $(if ($res.Unconfirmed -and -not $res.State) { "$($script:EpsTgtStateLead.unsure). $($res.Reason)" } else { $res.Reason }); NotShown = [bool]$res.NotShown; Unclear = [bool]$res.Unclear }
    } catch {
        # 2.1.96 A-M5: a claimed row never stays Applying - an error ends it Failed (a backup, if one was taken, is in its BeforeJson)
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { & $saveAll 'Failed' "the run stopped: $e" } catch { }
        throw
    }
}

# 2.1.162: Invoke-EpsTgtRollback and Invoke-EpsTgtIntuneAssign (two wrappers of Invoke-EpsTgtSwitch) are gone - nothing called them; every switch, roll back and
# Intune assign request runs through Invoke-EpsTgtSwitchJob -> Invoke-EpsTgtSwitch, which reads the request's Kind itself
function Invoke-EpsTgtSwitchJob {
    <#
      ENGINE entry for Job TargetingSwitch: the request's signature is checked (Confirm-EpsJobRequest, needs Admin; the CA
      path re-checks SuperAdmin) and the request's switchId run. Returns the result.
    #>
    # -ProofOf (2.1.138 BATCH-PROOF-1): the Config request this switch is a step of (Invoke-EpsTgtWebRunRequest, the same engine run)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Request, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" }, [string]$ProofOf = '')
    $scope = if ($Request.Scope -is [string]) { ConvertFrom-Json "$($Request.Scope)" } else { $Request.Scope }
    $sid = "$($scope.switchId)"
    if ($sid -notmatch '^\d{1,18}$') { return @{ Result = 'refused'; Reason = 'the request names no switch' } }
    $conf = Confirm-EpsJobRequest -Request $Request -ConnectionString $ConnectionString -ChangesOutside -NeedRole 'Admin' -ProofOf $ProofOf
    if (-not $conf.Verified -and $conf.Allow) { $conf = @{ Allow = $false; Text = "a Targeting change needs a verified signature ($($conf.Text))" } }
    Invoke-EpsTgtSwitch -ConnectionString $ConnectionString -SwitchId $sid -Confirmation $conf -Log $Log -AlsoSwitchIds @($scope.alsoSwitchIds | Where-Object { $_ } | ForEach-Object { "$_" })
}

function Get-EpsTgtSwitchTogether {
    <# SQL READ. 2.1.147 ROLLBACK-TOGETHER-1: the groups ONE switch of a Conditional Access policy changed together (-Row = one of them):
       the same policy as it was before (ExpectedHash - every switch changes it, so a later switch never has the same one), the same person,
       asked within 5 minutes, and still applied (or sent, not confirmed). -Row itself is always in it. One group twice = the newest. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row)
    if ("$($Row.Kind)" -ne 'CA' -or -not "$($Row.ExpectedHash)") { return @($Row) }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]"$($Row.SwitchId)"; t = "$($Row.TargetId)"; h = "$($Row.ExpectedHash)"; b = "$($Row.RequestedBy)" } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE Kind = N'Switch' AND TargetKind = N'CA' AND TargetId = @t AND ExpectedHash = @h AND RequestedBy = @b AND Status IN (N'Applied', N'SentUnconfirmed') AND ABS(DATEDIFF(SECOND, RequestedAtUtc, (SELECT o.RequestedAtUtc FROM eps.TgtSwitch o WHERE o.SwitchId = @i))) <= 300 ORDER BY SwitchId DESC" | Where-Object { $_ -and "$($_.SwitchId)" -ne "$($Row.SwitchId)" })
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Row) + $rows) { if ($seen.Add("$($r.Slot)|$($r.ToGroupId)") -and $seen.Add("from|$($r.Slot)|$($r.FromGroupId)")) { $out.Add($r) } }
    $out.ToArray()
}

function New-EpsTgtRollbackDraft {
    <#
      item 28 (Principle 0): red parity after a switch never rolls back by itself - it ALERTS and pre-fills the rollback for an
      operator to sign. The draft is the preview of the way back (with its -Expected read now); the operator still signs it
      through New-EpsTgtSwitchRequest -RollbackOf, and the engine re-reads the target when it runs (item 13).
    #>
    # -Live (the engine, review M item 5): the members of both groups read live (transitive) for the switch rules; without it
    # (the web's preview) the last sync - the engine checks live again before anything changes
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SwitchId, [switch]$Live)
    if ("$SwitchId" -notmatch '^\d{1,18}$') { return @{ Ok = $false; Reason = 'only an applied switch has a way back' } }
    # 2.1.111 review A M5: an applied Intune assign (a link, a stage move, an unassign) has a way back too - its backup (BeforeJson)
    $o = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$SwitchId } -Query "SELECT $script:EpsTgtSwitchCols FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind IN (N'Switch', N'IntuneAssign')")[0]
    if (-not $o -or "$($o.Status)" -notin 'Applied', 'SentUnconfirmed') { return @{ Ok = $false; Reason = 'only an applied (or sent, not confirmed) switch has a way back' } }
    if ("$($o.Kind)" -eq 'IntuneAssign') {
        if (-not ($o.BeforeJson -is [string]) -or -not "$($o.BeforeJson)".Trim()) { return @{ Ok = $false; Reason = 'this change has no backup of the assignments to put back' } }
        # 2.1.111 review A re-check: a backup is put back only over the NEWEST applied change of the object - else the newer one would be lost
        $newer = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = "$($o.TargetId)"; i = [long]$SwitchId } -Query "SELECT TOP (1) SwitchId FROM eps.TgtSwitch WHERE TargetId = @t AND SwitchId > @i AND Status IN (N'Applied', N'SentUnconfirmed') ORDER BY SwitchId DESC"
        if ("$newer" -match '^\d+$') { return @{ Ok = $false; Reason = "change $newer of this object is newer - roll back the newest change first" } }
        $before = @("$($o.BeforeJson)" | ConvertFrom-Json -Depth 20)
        # the target as the last read has it now (the engine reads it LIVE again and refuses when it is not this)
        $snap = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = "$($o.TargetId)" } -Query "SELECT ObjectId, Role, FilterId, FilterMode, Intent, TargetName FROM eps.TgtLinkSnap WHERE TargetKind = N'Intune' AND TargetId = @t")
        $tuples = @($snap | ForEach-Object { @{ Role = "$($_.Role)".ToLowerInvariant(); GroupId = "$($_.ObjectId)"; FilterId = $(if ($_.FilterId -is [string]) { "$($_.FilterId)" }); FilterType = $(if ($_.FilterMode -is [string] -and "$($_.FilterMode)" -ne 'none') { "$($_.FilterMode)" }); Intent = $(if ($_.Intent -is [string]) { "$($_.Intent)" }) } })
        $name = "$(if ($o.TargetName -is [string] -and "$($o.TargetName)") { $o.TargetName } else { @($snap | ForEach-Object { $_.TargetName } | Where-Object { $_ })[0] })"
        return @{ Ok = $true; RollbackOf = $SwitchId; Kind = 'IntuneAssign'; TargetId = "$($o.TargetId)"; TargetType = "$($o.TargetType)"; Slot = 'all'; Restore = @($before); Expected = (Get-EpsTgtIntuneHash -Tuples $tuples)
            Preview = @{ Ok = $true; Reasons = @(); ParityNotes = @(); TargetName = $name; Affected = @{ Missing = @(); Extra = @() } } }
    }
    # 2.1.147 ROLLBACK-TOGETHER-1: every group that switch changed goes back together (Groups); one whose place in the policy was changed
    # since is left as it is (Left) - it never holds the others back. With a second approver on, a request is approved one group at a
    # time, so a roll back is too
    # (Later = the other groups of the switch, which then each need their own Roll back)
    $all = if ("$($o.Kind)" -eq 'CA') { @(Get-EpsTgtSwitchTogether -ConnectionString $ConnectionString -Row $o) } else { @($o) }; $later = @()
    if ($all.Count -gt 1 -and (Get-EpsTgtSecondApproverOn -ConnectionString $ConnectionString -PackageId 'CA')) { $later = @($all | Select-Object -Skip 1 | ForEach-Object { @{ SwitchId = "$($_.SwitchId)"; Slot = "$($_.Slot)"; FromGroupId = "$($_.ToGroupId)"; ToGroupId = "$($_.FromGroupId)" } }); $all = @($all[0]) }
    $groups = [System.Collections.Generic.List[object]]::new(); $left = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $all) {
        $pv0 = Get-EpsTgtSwitchPreview -ConnectionString $ConnectionString -Kind "$($s.Kind)" -TargetId "$($s.TargetId)" -TargetType "$($s.TargetType)" -Slot "$($s.Slot)" -FromGroupId "$($s.ToGroupId)" -ToGroupId "$($s.FromGroupId)" -FromSnapshot -Rollback
        $g = @{ SwitchId = "$($s.SwitchId)"; Slot = "$($s.Slot)"; FromGroupId = "$($s.ToGroupId)"; ToGroupId = "$($s.FromGroupId)"; Preview = $pv0 }
        if ($pv0.Ok) { $groups.Add($g) } else { $left.Add($g) }
    }
    if (-not $groups.Count) { $groups.Add($left[0]); $left.RemoveAt(0) }   # nothing can go back: the first one says why
    $m = $groups[0]; $pv = $m.Preview
    # review M delta (item 28): the way back is never held by the switch rules (-Live no longer adds them); the preview shows
    # the parity for information and the engine re-reads the target (item 13) when it runs
    @{ Ok = $true; RollbackOf = $m.SwitchId; Kind = "$($o.Kind)"; TargetId = "$($o.TargetId)"; TargetType = "$($o.TargetType)"; Slot = $m.Slot; FromGroupId = $m.FromGroupId; ToGroupId = $m.ToGroupId; Expected = $pv.Expected; Preview = $pv; Groups = $groups.ToArray(); Left = $left.ToArray(); Later = @($later) }
}

function New-EpsTgtIntuneRestoreRequest {
    <# WEB half (2.1.111 review A M5): the roll back of ONE applied Intune assign (-Draft = New-EpsTgtRollbackDraft of it): its backup put
       back EXACTLY, through the same path as every Intune change - the roles (every group in the backup and in the object now), the
       operator's -Expected (the object as the plan showed it), a prepared request (Kind IntuneAssign, RollbackOfId) that waits for its
       per-change write grant; the engine reads the object LIVE and refuses when it is not the expected one, backs it up, writes ONE
       assign, reads back. -> @{ ObjectId; Result = needsdelegation | refused; SwitchId; Right; Reason } #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)]$Draft, [string]$Expected)
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"; $reason = "$($Ctx.Body.reason)".Trim(); if (-not $reason) { $reason = 'no reason given' }
    $col = $script:EpsTgtIntuneCollections["$($Draft.TargetType)"]
    if (-not $col) { return @{ ObjectId = "$($Draft.TargetId)"; Result = 'refused'; Reason = "$($Draft.TargetType) is not an Intune object type EPS can assign" } }
    if (-not $Expected -or "$Expected" -ne "$($Draft.Expected)") { return @{ ObjectId = "$($Draft.TargetId)"; Result = 'refused'; Reason = 'the object changed since your preview - look at it again' } }
    $now = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ t = "$($Draft.TargetId)" } -Query "SELECT ObjectId, Role FROM eps.TgtLinkSnap WHERE TargetKind = N'Intune' AND TargetId = @t")
    $groups = @(@($Draft.Restore | ForEach-Object { $tp = ConvertTo-EpsTgtAssignmentTuple $_; if ($tp.GroupId) { @{ G = $tp.GroupId; R = $tp.Role } } }) + @($now | ForEach-Object { @{ G = "$($_.ObjectId)".ToLowerInvariant(); R = "$($_.Role)".ToLowerInvariant() } }))
    foreach ($g in $groups) { $chk = Test-EpsTgtPackageRole -ConnectionString $cs -Identity $who -ObjectId $oid -Action 'intune.rollback' -GroupObjectId "$($g.G)" -PackageIds @('Intune') -Target @{ LinkRoles = @($(if ($g.R -eq 'exclude') { 'Exclude' } else { 'Include' })) }; if (-not $chk.Allowed) { return @{ ObjectId = "$($Draft.TargetId)"; Result = 'refused'; Reason = $chk.Reason } } }
    $req = [ordered]@{ kind = 'IntuneAssign'; targetId = "$($Draft.TargetId)"; targetType = "$($Draft.TargetType)"; restore = @($Draft.Restore); rollbackOf = "$($Draft.RollbackOf)"; expected = "$Expected"; package = 'Intune'; requesterId = $oid }
    $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ t = "$($Draft.TargetId)"; tt = "$($Draft.TargetType)"; h = "$Expected"; rj = ($req | ConvertTo-Json -Compress -Depth 20); by = $who; r = $reason; rb = [long]"$($Draft.RollbackOf)" } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, ExpectedHash, RequestJson, Status, ResultText, RequestedBy, Reason, RollbackOfId)
OUTPUT INSERTED.SwitchId
VALUES (N'IntuneAssign', N'Intune', N'Intune', @t, @tt, @h, @rj, N'NeedsDelegation', N'waiting for the write grant of this change', @by, @r, @rb)
'@
    $grant = Test-EpsTgtIntuneWriteGrant -ConnectionString $cs -OperationId "$id" -Right $col.Right
    @{ ObjectId = "$($Draft.TargetId)"; Result = 'needsdelegation'; SwitchId = "$id"; Right = $col.Right; Reason = $grant.Reason }
}

function Get-EpsTgtSwitchHistory {
    # the switch / rollback / link requests (newest first) with their state - the GUI's history and the rollback's source
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$TargetId, [int]$Top = 200)
    $cols = $script:EpsTgtSwitchCols -replace ', ExpectedHash, RequestJson, BeforeJson, AfterJson', ''
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = "$TargetId"; n = [math]::Min(1000, [math]::Max(1, $Top)) } -Query "SELECT TOP (@n) $cols FROM eps.TgtSwitch WHERE (@t = N'' OR TargetId = @t) ORDER BY RequestedAtUtc DESC")
}
