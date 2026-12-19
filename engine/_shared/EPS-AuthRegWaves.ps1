# EntraPolicySuite -- Authentication registration: REGISTRATION WAVES and the registration-based groups (2.1.153 AUTHREG-WAVES-1).
#
#   Owner 2026-12-18: "i woud like to have a way to support nudging in waves controllin the registration" / "where i instead of using
#   eps-assigned automatic can switch to eps-manual and then manually put org-groups in" / "we can also use pilot groups for this maybe" /
#   "what happens if we enabed registration + ca policy for piot 1, but a person hasnt registered yet and now ca policy is enforced. i am
#   afraid that it takes to long to enable the ca policy if i have to monitor and hunt down" / "maybe make a new category so it is clear to
#   people that it is dynamic baed on the registation, cool feature !" / "only probem is that if they have an old passkey registration that
#   will count as registered, but technically it cold have gotetn a new phone".
#
#   WAVES (Wave 1..N), each with a MODE:
#     Automatic - Entra Policy Suite fills EPS_Entra_Registration_Nudge_Assigned with the wave's people (picked by tag value, registration
#                 group, department or a pasted list) and takes each person out once registered (an ACTIVE passkey). The nudge group is in
#                 the registration campaign's include list while an Automatic wave runs.
#     Manual    - the operator's own groups are added DIRECTLY to the campaign's include list when the wave starts and taken off when it
#                 ends (no nesting).
#     Pilot     - the package's Pilot 1 / 2 / 3 group, added directly like Manual. Pilot members stay on the Pilot members dialog.
#   A start date or Start now; an optional deadline that only LISTS who is missing (it never blocks anything).
#
#   THE REGISTRATION-BASED GROUPS (the new group category "EPS-assigned (by registration)", badge "Registration-based"):
#     <CA prefix><persona>_PasskeyDeviceBound_Registered_Assigned and ..._PasskeySynced_Registered_Assigned. Members = the people in the
#     chosen scope (a wave, or a group: a pilot group, a registration group, a persona group) with an ACTIVE passkey of the group's kind:
#     a matching passkey USED for a sign-in in the last N days (fido2AuthenticationMethod.lastUsedDateTime, Graph beta) OR CREATED in the last
#     N days (N = 30, fixed: AuthRegistration.ActiveDays is read but is not a setting on any page). Stale or removed = out. The passkey policy
#     INCLUDES the group; the persona's MFA template EXCLUDES it only while that passkey policy is ON at Prod ({groupIfExists:...}, 2.1.154
#     review A D1) - so each person is under exactly one of them (Test-EpsArwExactlyOne), and nobody is ever left without MFA.
#
#   CADENCE: during a running wave its members' passkeys are read every 15 minutes (one $batch read of the wave's members only); the other
#   registration-based groups are read hourly. The scheduler's check (job-entry Tick) calls Invoke-EpsArwTick.
#
#   NOTHING BY ITSELF after an update: groups are created and waves started only by an operator's click, or at a start date an operator set.
#
#   WRITES: no Graph write in this file. Group members go through the EPS-assigned fill path (Invoke-EpsTgtApplyGroup: live read, the
#   "never emptied" guard, $batch writes, the journal eps.GroupMemberChange; the break-glass guard Select-EpsTgtBreakGlassSafe; the one
#   brake "Stop all writes"). Groups are created by New-EpsGroupObjectBatch (EPS-GroupWrite.ps1, THE PIN). The campaign's include list is
#   changed ONLY by a prepared change (eps.TgtSwitch, Kind AuthRegistration) under the per-change grant of
#   Policy.ReadWrite.AuthenticationMethod, previewed and journaled, on Pending changes (Invoke-EpsArDeploy writes it).
#
#   PURE: Get-EpsArwSettings, Get-EpsArwRegGroupName, Get-EpsArwGroupCategory, Test-EpsArwPasskeyActive, Get-EpsArwPersonState,
#         Get-EpsArwRegisteredSet, Get-EpsArwMemberPlan, Test-EpsArwExactlyOne, Get-EpsArwWiring, Get-EpsArwWaveProgress,
#         Get-EpsArwWaveTargets, Get-EpsArwEndRemovals, Get-EpsArwCampaignDelta, New-EpsArwCampaignRow, Test-EpsArwWaveInput, Test-EpsArwDue.
#   ENGINE: Save-EpsArwWave, Start-EpsArwWave, Stop-EpsArwWave, New-EpsArwRegGroups, Invoke-EpsArwTick. WEB (SQL only): Get-EpsArwWebView.

Set-StrictMode -Off

$script:EpsArwNudgeName = 'EPS_Entra_Registration_Nudge_Assigned'
$script:EpsArwModes = @('Automatic', 'Manual', 'Pilot')
$script:EpsArwKinds = @('PasskeyDeviceBound', 'PasskeySynced')
$script:EpsArwSelectBy = @('tag', 'group', 'department', 'list')
$script:EpsArwWaveMinutes = 15         # a running wave's members are read this often (said on the page)
$script:EpsArwNormalMinutes = 60       # the other registration-based groups
$script:EpsArwMaxMembers = 5000        # people per wave / per scope (said on the page when there are more)
$script:EpsArwNameMax = 120            # Graph refuses a displayName filter over 120 characters (GROUP-LONG-NAME-1)
$script:EpsArwRegRx = '(?i)_(PasskeyDeviceBound|PasskeySynced)_Registered_Assigned$'
$script:EpsArwGx = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'

# ---- PURE ---------------------------------------------------------------------------------------------------------------------
function Get-EpsArwSettings {
    # PURE (with -Raw) / SQL. The active window N (days, 1..365, default 30) - AuthRegistration.ActiveDays in eps.Setting
    param([string]$ConnectionString, $Raw)
    $v = $Raw
    if ($null -eq $v -and $ConnectionString) { $v = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'AuthRegistration.ActiveDays' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { $null } }
    $d = 0; if (-not [int]::TryParse("$v".Trim().Trim('"'), [ref]$d) -or $d -lt 1 -or $d -gt 365) { $d = 30 }
    @{ ActiveDays = $d; WaveMinutes = $script:EpsArwWaveMinutes; NormalMinutes = $script:EpsArwNormalMinutes; MaxMembers = $script:EpsArwMaxMembers }
}

function Get-EpsArwRegGroupName {
    <# PURE. The registration-based group's name: <prefix><persona>_<kind>_Registered_Assigned (the CA package's target prefix, '_' only).
       -> @{ Ok; Name; Reason }. Refused: a persona that is not letters / digits / '_', a kind not PasskeyDeviceBound / PasskeySynced, or a
       name over 120 characters (Graph refuses a name filter longer than that, so the group could not be found again). #>
    param([Parameter(Mandatory)][string]$Persona, [Parameter(Mandatory)][string]$Kind, [string]$Prefix = 'EPS_Entra_CA_')
    if ("$Persona" -notmatch '^[A-Za-z0-9][A-Za-z0-9_]{0,79}$') { return @{ Ok = $false; Name = ''; Reason = 'the persona is letters, digits and _ only (for example Users_Internal)' } }
    if ($script:EpsArwKinds -notcontains $Kind) { return @{ Ok = $false; Name = ''; Reason = 'the kind is PasskeyDeviceBound or PasskeySynced' } }
    if ("$Prefix" -notmatch '^[A-Za-z0-9_]{1,40}$') { return @{ Ok = $false; Name = ''; Reason = 'the name prefix is letters, digits and _ only' } }
    $n = "$Prefix$($Persona.Trim('_'))_$($Kind)_Registered_Assigned"
    if ($n.Length -gt $script:EpsArwNameMax) { return @{ Ok = $false; Name = $n; Reason = "the name is $($n.Length) characters - at most $($script:EpsArwNameMax), or Microsoft Graph cannot look the group up by its name; use a shorter persona" } }
    @{ Ok = $true; Name = $n; Reason = '' }
}

function Get-EpsArwGroupCategory {
    # PURE. A group's category by its name: 'registration' (EPS-assigned (by registration)), 'nudge' (the Automatic waves' group) or ''
    param([string]$Name)
    if ("$Name" -match $script:EpsArwRegRx) { return 'registration' }
    if ("$Name" -ieq $script:EpsArwNudgeName) { return 'nudge' }
    ''
}

function ConvertTo-EpsArwDate {
    # PURE. A Graph / SQL date -> [datetime] UTC or $null
    param($Value)
    if ($null -eq $Value -or $Value -is [DBNull] -or "$Value" -eq '') { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $d = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d.UtcDateTime }
    $null
}

function Test-EpsArwKindMatch {
    # PURE. Does a passkey count for the kind? PasskeyDeviceBound: a device-bound passkey only. PasskeySynced: any passkey (the synced
    # persona's passkey policy accepts device-bound and synced passkeys alike)
    param($Method, [string]$Kind)
    $t = "$($Method.passkeyType)"
    if ($Kind -eq 'PasskeyDeviceBound') { return ($t -ieq 'deviceBound') }
    [bool]($t -ieq 'synced' -or $t -ieq 'deviceBound' -or -not $t)
}

function Test-EpsArwPasskeyActive {
    <# PURE. ONE passkey against the active rule: used for a sign-in in the last -Days (lastUsedDateTime) OR created in the last -Days.
       -> @{ Active; LastUsed; Created; Source = lastUsed | created | none } (Source = what made it active, or what it was judged by) #>
    param([Parameter(Mandatory)]$Method, [int]$Days = 30, [datetime]$NowUtc = [datetime]::UtcNow)
    $lu = ConvertTo-EpsArwDate $Method.lastUsedDateTime; $cr = ConvertTo-EpsArwDate $Method.createdDateTime
    $from = $NowUtc.AddDays(-$Days)
    if ($lu -and $lu -ge $from) { return @{ Active = $true; LastUsed = $lu; Created = $cr; Source = 'lastUsed' } }
    if ($cr -and $cr -ge $from) { return @{ Active = $true; LastUsed = $lu; Created = $cr; Source = 'created' } }
    @{ Active = $false; LastUsed = $lu; Created = $cr; Source = $(if ($lu) { 'lastUsed' } elseif ($cr) { 'created' } else { 'none' }) }
}

function Get-EpsArwPersonState {
    <# PURE. One person's passkeys of -Kind -> @{ State = active | stale | none | unread; LastUsed; Created; Days (since the newest use or
       create); Text }. -Methods $null = not read (unread: never added, never taken out). stale = a passkey of the kind that is neither used
       nor created in the window: "passkey not used for N days - maybe a new phone". #>
    param($Methods, [Parameter(Mandatory)][string]$Kind, [int]$Days = 30, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$NotRead)
    if ($NotRead) { return @{ State = 'unread'; LastUsed = $null; Created = $null; Days = $null; Text = 'not read' } }
    $mine = @($Methods | Where-Object { $_ -and (Test-EpsArwKindMatch -Method $_ -Kind $Kind) })
    if (-not $mine.Count) { return @{ State = 'none'; LastUsed = $null; Created = $null; Days = $null; Text = 'no passkey of this kind' } }
    $best = $null; $newest = $null
    foreach ($m in $mine) {
        $a = Test-EpsArwPasskeyActive -Method $m -Days $Days -NowUtc $NowUtc
        if ($a.Active) { return @{ State = 'active'; LastUsed = $a.LastUsed; Created = $a.Created; Days = $null; Text = $(if ($a.Source -eq 'lastUsed') { 'used ' + $a.LastUsed.ToString('yyyy-MM-dd') } else { 'registered ' + $a.Created.ToString('yyyy-MM-dd') }) } }
        $t = if ($a.LastUsed) { $a.LastUsed } else { $a.Created }
        if ($t -and (-not $newest -or $t -gt $newest)) { $newest = $t; $best = $a }
    }
    $nd = if ($newest) { [int][math]::Floor(($NowUtc - $newest).TotalDays) } else { $null }
    @{ State = 'stale'; LastUsed = $best.LastUsed; Created = $best.Created; Days = $nd
       Text = "passkey not used for $(if ($null -ne $nd) { $nd } else { 'more than ' + $Days }) days - maybe a new phone" }
}

function Get-EpsArwRegisteredSet {
    <# PURE. The registration-based group's expected members: each person of -ScopeIds whose passkeys (-Passkeys: id -> methods; a missing
       key = not read) of -Kind are active. -> @{ Members (HashSet); Stale = @(@{ id; days; text }); None = @(ids); Unknown (HashSet: not
       read - left as they are) } #>
    param([string[]]$ScopeIds = @(), [hashtable]$Passkeys = @{}, [Parameter(Mandatory)][string]$Kind, [int]$Days = 30, [datetime]$NowUtc = [datetime]::UtcNow)
    $mem = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $unk = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $stale = [System.Collections.Generic.List[object]]::new(); $none = [System.Collections.Generic.List[string]]::new()
    foreach ($u in @($ScopeIds | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)) {
        $st = if ($Passkeys.ContainsKey($u)) { Get-EpsArwPersonState -Methods $Passkeys[$u] -Kind $Kind -Days $Days -NowUtc $NowUtc } else { Get-EpsArwPersonState -Kind $Kind -NotRead }
        switch ($st.State) {
            'active' { [void]$mem.Add($u) }
            'stale' { $stale.Add([ordered]@{ id = $u; days = $st.Days; text = $st.Text }) }
            'none' { $none.Add($u) }
            default { [void]$unk.Add($u) }
        }
    }
    @{ Members = $mem; Stale = $stale.ToArray(); None = $none.ToArray(); Unknown = $unk }
}

function Get-EpsArwMemberPlan {
    # PURE. -Expected (ids) against -Current (ids) -> @{ Adds; Removes } - an id in -Unknown is never added or taken out
    param([string[]]$Expected = @(), [string[]]$Current = @(), [string[]]$Unknown = @())
    $e = @($Expected | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $c = @($Current | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $k = @($Unknown | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    @{ Adds = @($e | Where-Object { $c -notcontains $_ -and $k -notcontains $_ }); Removes = @($c | Where-Object { $e -notcontains $_ -and $k -notcontains $_ }) }
}

function Test-EpsArwExactlyOne {
    <# PURE. THE INVARIANT: every person of the persona (-ScopeIds) is under EXACTLY ONE of the two policies - the passkey policy (it includes
       the registration-based group: -Registered) or the MFA-level policy (it includes the persona and excludes the registration-based group).
       -Wiring @{ PasskeyIncludes; MfaIncludesScope; MfaExcludes } (each $true when the policy holds the group as said).
       -> @{ Ok; Both = @(ids); Neither = @(ids); Why } #>
    param([string[]]$ScopeIds = @(), [string[]]$Registered = @(), [Parameter(Mandatory)][hashtable]$Wiring)
    $reg = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($r in @($Registered | Where-Object { $_ })) { [void]$reg.Add("$r") }
    $both = [System.Collections.Generic.List[string]]::new(); $neither = [System.Collections.Generic.List[string]]::new()
    foreach ($u in @($ScopeIds | Where-Object { $_ } | Select-Object -Unique)) {
        $isReg = $reg.Contains("$u")
        $pk = $isReg -and [bool]$Wiring.PasskeyIncludes
        $mfa = [bool]$Wiring.MfaIncludesScope -and -not ($isReg -and [bool]$Wiring.MfaExcludes)
        if ($pk -and $mfa) { $both.Add("$u") } elseif (-not $pk -and -not $mfa) { $neither.Add("$u") }
    }
    $why = @(); if ($both.Count) { $why += "$($both.Count) person(s) under both policies (the MFA policy does not exclude the group)" }; if ($neither.Count) { $why += "$($neither.Count) person(s) under neither policy (the passkey policy does not include the group, or the MFA policy does not include the persona)" }
    @{ Ok = (-not $both.Count -and -not $neither.Count); Both = $both.ToArray(); Neither = $neither.ToArray(); Why = ($why -join '; ') }
}

function Get-EpsArwWiring {
    <# PURE. How the Conditional Access policies use a registration-based group, from the targeting read's links (eps.TgtLinkSnap rows:
       ObjectId, TargetKind, TargetName, Role): the policies that INCLUDE it (the passkey policy) and EXCLUDE it (the MFA-level policy).
       -> @{ Includes = @(names); Excludes = @(names); State = ok | missing-include | missing-exclude | unused | not-exactly-one; Text }
       2.1.154 review A D1: a link counts only by the policy's STATE and STAGE - an include only from a policy that is ON (enabled, not
       report-only) at Prod (Stage 'Prod' or no stage in its name), an exclude only from a policy that is ON; and "ok" only when the
       exactly-one check passes at run time (-ScopeIds / -Registered: the people known for its scope, e.g. a wave's) #>
    param([string]$GroupObjectId, [object[]]$Links = @(), [string[]]$ScopeIds = @(), [string[]]$Registered = @())
    $mine = @($Links | Where-Object { $_ -and "$($_.ObjectId)" -ieq "$GroupObjectId" -and "$($_.TargetKind)" -eq 'CA' })
    $on = { param($l) -not $l.PSObject.Properties['State'] -and -not ($l -is [System.Collections.IDictionary] -and $l.Contains('State')) -or "$($l.State)" -eq 'enabled' }
    $prod = { param($l) $s = "$($l.Stage)"; -not $s -or $s -eq 'Prod' }
    $inc = @($mine | Where-Object { "$($_.Role)" -eq 'Include' -and (& $on $_) -and (& $prod $_) } | ForEach-Object { "$(if ($_.TargetName -is [string] -and $_.TargetName) { $_.TargetName } else { $_.TargetId })" } | Select-Object -Unique)
    $exc = @($mine | Where-Object { "$($_.Role)" -eq 'Exclude' -and (& $on $_) } | ForEach-Object { "$(if ($_.TargetName -is [string] -and $_.TargetName) { $_.TargetName } else { $_.TargetId })" } | Select-Object -Unique)
    $st = if ($inc.Count -and $exc.Count) { 'ok' } elseif (-not $inc.Count -and -not $exc.Count) { 'unused' } elseif (-not $inc.Count) { 'missing-include' } else { 'missing-exclude' }
    $x1 = $null
    if ($st -eq 'ok') { $x1 = Test-EpsArwExactlyOne -ScopeIds $ScopeIds -Registered $Registered -Wiring @{ PasskeyIncludes = $true; MfaIncludesScope = $true; MfaExcludes = $true }; if (-not $x1.Ok) { $st = 'not-exactly-one' } }
    $tx = switch ($st) {
        'ok' { "included by $($inc -join ', ') (on, at Prod); excluded by $($exc -join ', ') (on) - each person is under exactly one$(if (@($ScopeIds).Count) { " (checked for $(@($ScopeIds).Count) people)" })" }
        'not-exactly-one' { "not exactly one policy per person: $($x1.Why)" }
        'unused' { 'no Conditional Access policy uses it yet: include it in the passkey policy and exclude it from the MFA policy of the same persona' }
        'missing-include' { "excluded by $($exc -join ', ') but no passkey policy includes it while on at Prod - the registered people are under neither policy" }
        default { "included by $($inc -join ', ') but no MFA policy excludes it - the registered people are under both policies" }
    }
    @{ Includes = $inc; Excludes = $exc; State = $st; Text = $tx }
}

function Get-EpsArwWaveProgress {
    <# PURE. A wave's numbers for the rollout view: members, registered (active), missing, stale, not read, days running, and whether its
       deadline passed with people missing (overdue: only LISTED, never blocks). -Members: rows with State (active | stale | none | unread). #>
    param([Parameter(Mandatory)]$Wave, [object[]]$Members = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $m = @($Members | Where-Object { $_ })
    $act = @($m | Where-Object { "$($_.State)" -eq 'active' }).Count; $stl = @($m | Where-Object { "$($_.State)" -eq 'stale' }).Count; $unr = @($m | Where-Object { "$($_.State)" -in 'unread', '' }).Count
    $st = ConvertTo-EpsArwDate $Wave.StartedAtUtc; $dl = ConvertTo-EpsArwDate $Wave.DeadlineUtc
    $miss = $m.Count - $act
    [ordered]@{ members = $m.Count; registered = $act; missing = $miss; stale = $stl; notRead = $unr
        daysRunning = $(if ($st -and "$($Wave.Status)" -in 'Running', 'Ending') { [int][math]::Floor(($NowUtc - $st).TotalDays) } else { $null })
        overdue = [bool]($dl -and $NowUtc -gt $dl -and $miss -gt 0 -and "$($Wave.Status)" -eq 'Running') }
}

function Get-EpsArwWaveTargets {
    # PURE. The campaign include targets a wave brings: Automatic = the nudge group; Manual = its groups; Pilot = its pilot group -> @(@{ id; method })
    param([Parameter(Mandatory)]$Wave, [string]$NudgeId)
    $ids = switch ("$($Wave.Mode)") { 'Automatic' { @($NudgeId) } 'Manual' { @($Wave.GroupIds) } 'Pilot' { @($Wave.PilotGroupId) } default { @() } }
    @($ids | Where-Object { "$_" -match $script:EpsArwGx } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique | ForEach-Object { [ordered]@{ id = $_; method = 'fido2' } })
}

function Get-EpsArwEndRemovals {
    # PURE. What a wave's end takes off the campaign: its targets that no OTHER running (or starting) wave still brings
    # 2.1.154 review A D2: -Added = the ids the wave's START change really added (Get-EpsArwStartAdded) - the end takes off ONLY those; a group
    # that was in the campaign before the wave stays; a start that changed nothing ("same") adds nothing, so its end removes nothing
    param([Parameter(Mandatory)]$Wave, [object[]]$Others = @(), [string]$NudgeId, [string[]]$Added = @())
    $keep = @(foreach ($o in @($Others | Where-Object { $_ -and "$($_.WaveId)" -ne "$($Wave.WaveId)" -and "$($_.Status)" -in 'Starting', 'Running' })) { @(Get-EpsArwWaveTargets -Wave $o -NudgeId $NudgeId | ForEach-Object { $_.id }) })
    $add = @($Added | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    @(Get-EpsArwWaveTargets -Wave $Wave -NudgeId $NudgeId | ForEach-Object { $_.id } | Where-Object { $keep -notcontains $_ -and $add -contains "$_".ToLowerInvariant() })
}

function Get-EpsArwAddedIds {
    # PURE. 2.1.154 review A D2: the include ids a campaign change added (in -After, not in -Before)
    param($Before, $After)
    $b = @($Before.includeTargets | Where-Object { $_ } | ForEach-Object { "$($_.id)".ToLowerInvariant() })
    @($After.includeTargets | Where-Object { $_ } | ForEach-Object { "$($_.id)".ToLowerInvariant() } | Where-Object { $b -notcontains $_ } | Select-Object -Unique)
}

function Get-EpsArwStartAdded {
    # SQL READ. 2.1.154 review A D2: what the wave's start change added to the campaign, from its report (before / after as written and read
    # back). No start change (the campaign already held the groups), not applied, or not readable = nothing (the end removes nothing)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Wave)
    if ("$($Wave.StartChangeId)" -notmatch '^\d{1,18}$') { return @() }
    $aj = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ i = [long]"$($Wave.StartChangeId)" } -Query "SELECT AfterJson FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind = N'AuthRegistration' AND Status = N'Applied'" } catch { '' })"
    if (-not $aj.Trim()) { return @() }
    $x = @(try { @((ConvertFrom-Json $aj -Depth 30).report) } catch { @() }) | Where-Object { "$($_.key)" -eq 'wave-campaign' -and "$($_.result)" -in 'changed', 'accepted' } | Select-Object -First 1
    if (-not $x) { return @() }
    @(Get-EpsArwAddedIds -Before $x.before -After $x.after)
}

function Get-EpsArwCampaignDelta {
    <# PURE. The campaign after a wave's change: its include list as read + -Add (not there yet) - -Remove; the exclusions, state and snooze
       exactly as read. In the shape ConvertTo-EpsArCampaignNow makes (the deploy compares its read back with it). -> @{ After; Changed; Added; Removed } #>
    param($Campaign, [object[]]$Add = @(), [string[]]$Remove = @())
    $now = ConvertTo-EpsArCampaignNow $Campaign
    $rm = @($Remove | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() })
    $inc = [System.Collections.Generic.List[object]]::new(); $removed = @()
    foreach ($t in @($now.includeTargets)) { if ($rm -contains "$($t.id)".ToLowerInvariant()) { $removed += "$($t.id)"; continue }; $inc.Add($t) }
    $added = @()
    foreach ($a in @($Add | Where-Object { $_ })) {
        if (@($inc | Where-Object { "$($_.id)" -ieq "$($a.id)" }).Count) { continue }
        $inc.Add([ordered]@{ id = "$($a.id)"; targetType = 'group'; targetedAuthenticationMethod = (ConvertTo-EpsArTargetMethod "$(if ($a.method) { $a.method } else { 'FIDO2' })") }); $added += "$($a.id)"
    }
    $after = [ordered]@{ state = $now.state; snoozeDurationInDays = $now.snoozeDurationInDays; enforceRegistrationAfterAllowedSnoozes = $now.enforceRegistrationAfterAllowedSnoozes; excludeTargets = @($now.excludeTargets); includeTargets = @($inc) }
    @{ After = $after; Changed = [bool]($added.Count + $removed.Count); Added = $added; Removed = $removed }
}

function New-EpsArwCampaignRow {
    <# PURE. The deploy's plan row of a wave's campaign change (Invoke-EpsArDeploy writes it with the registration campaign's one PATCH):
       -Request = RequestJson.waveCampaign (@{ waveId; number; phase; add; remove }), -State = the tenant as read now. #>
    param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)]$State)
    $r = [ordered]@{ key = 'wave-campaign'; step = 2; kind = 'registrationCampaign'; name = "Registration wave $($Request.number): the campaign ($($Request.phase))"; action = 'change'; reason = ''; notes = @(); before = $null; after = $null; expected = ''; people = @() }
    if (-not $State.campaignRead) { $r.action = 'blocked'; $r.reason = 'the registration campaign was not read'; return [pscustomobject]$r }
    $d = Get-EpsArwCampaignDelta -Campaign $State.campaign -Add @($Request.add) -Remove @($Request.remove)
    $r.before = $State.campaign; $r.expected = Get-EpsArHash $State.campaign; $r.after = $d.After
    if (-not $d.Changed) { $r.action = 'same'; $r.reason = 'the campaign already holds the wave''s groups as asked' }
    else { $r.notes += "include list: $(if ($d.Added.Count) { "+ $($d.Added -join ', ')" }) $(if ($d.Removed.Count) { "- $($d.Removed -join ', ')" })".Trim(); $r.notes += 'who is left out, the state and the snooze stay as they are' }
    [pscustomobject]$r
}

function Test-EpsArwWaveInput {
    <# PURE. A wave as the operator saves it -> @{ Ok; Reason; Wave }. Mode Automatic needs selectBy + value(s); Manual 1..20 group ids;
       Pilot ring 1..3. Dates: ISO; a deadline after the start. #>
    param([Parameter(Mandatory)]$Body, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($t) @{ Ok = $false; Reason = $t; Wave = $null } }
    $mode = "$($Body.mode)"; if ($script:EpsArwModes -notcontains $mode) { return (& $no 'mode: Automatic, Manual or Pilot') }
    $name = "$($Body.name)".Trim(); if ($name -and $name -notmatch '^[^\x00-\x1f<>"]{1,120}$') { return (& $no 'name: plain text of at most 120 characters') }
    $w = [ordered]@{ WaveId = "$($Body.waveId)"; Name = $name; Mode = $mode; SelectBy = ''; SelectValue = @(); GroupIds = @(); PilotRing = $null; StartAtUtc = $null; DeadlineUtc = $null }
    if ($w.WaveId -and $w.WaveId -notmatch '^\d{1,9}$') { return (& $no 'waveId: the wave to change') }
    switch ($mode) {
        'Automatic' {
            $by = "$($Body.selectBy)"; if ($script:EpsArwSelectBy -notcontains $by) { return (& $no 'selectBy: tag, group, department or list') }
            $vals = @(@($Body.selectValue) | ForEach-Object { "$_" -split '[,;\r\n]+' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
            if (-not $vals.Count) { return (& $no 'selectValue: who the wave asks (a tag value, a group, a department or a list of people)') }
            if ($by -eq 'list' -and $vals.Count -gt $script:EpsArwMaxMembers) { return (& $no "selectValue: at most $($script:EpsArwMaxMembers) people in one wave") }
            if ($by -ne 'list' -and $vals.Count -gt 20) { return (& $no 'selectValue: at most 20 values') }
            if (@($vals | Where-Object { $_ -notmatch '^[^\x00-\x1f<>"''\\]{1,256}$' }).Count) { return (& $no 'selectValue: plain text values only') }
            $w.SelectBy = $by; $w.SelectValue = $vals }
        'Manual' {
            $g = @(@($Body.groupIds) | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { $_ } | Select-Object -Unique)
            if (-not $g.Count -or $g.Count -gt 20 -or @($g | Where-Object { $_ -notmatch $script:EpsArwGx }).Count) { return (& $no 'groupIds: 1 to 20 group object ids') }
            $w.GroupIds = @($g | ForEach-Object { $_.ToLowerInvariant() }) }
        'Pilot' {
            $ring = 0; if (-not [int]::TryParse("$($Body.pilotRing)", [ref]$ring) -or $ring -lt 1 -or $ring -gt 3) { return (& $no 'pilotRing: 1, 2 or 3') }
            $w.PilotRing = $ring }
    }
    foreach ($k in 'startAt', 'deadline') {
        if ("$($Body.$k)".Trim()) { $d = ConvertTo-EpsArwDate "$($Body.$k)"; if (-not $d) { return (& $no "$($k): a date and time (ISO 8601)") }; if ($k -eq 'startAt') { $w.StartAtUtc = $d } else { $w.DeadlineUtc = $d } }
    }
    if ($w.DeadlineUtc -and $w.StartAtUtc -and $w.DeadlineUtc -le $w.StartAtUtc) { return (& $no 'deadline: after the start') }
    @{ Ok = $true; Reason = ''; Wave = $w }
}

function Test-EpsArwDue {
    # PURE. Is a read due? -LastUtc older than -Minutes (or never)
    param($LastUtc, [int]$Minutes, [datetime]$NowUtc = [datetime]::UtcNow)
    $l = ConvertTo-EpsArwDate $LastUtc
    [bool](-not $l -or ($NowUtc - $l).TotalMinutes -ge ($Minutes - 1))
}

# ---- SQL ----------------------------------------------------------------------------------------------------------------------
function Get-EpsArwWaves {
    # SQL READ. Every wave (newest number first), GroupIds parsed
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$WaveId = '')
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = "$WaveId" } -Query @'
SELECT WaveId, Number, Name, Mode, SelectBy, SelectValue, GroupIdsJson, PilotRing, PilotGroupId, StartAtUtc, DeadlineUtc, Status, StatusText, StartChangeId, EndChangeId, StartedAtUtc, EndedAtUtc, LastReadUtc, CreatedBy, CreatedAtUtc, StartedBy
FROM eps.AuthRegWave WHERE (@i = N'' OR CONVERT(NVARCHAR(20), WaveId) = @i) ORDER BY Number DESC
'@ | Where-Object { $_ } | ForEach-Object {
        $x = $_; $g = @(try { @(ConvertFrom-Json "$(if ($x.GroupIdsJson -is [string]) { $x.GroupIdsJson } else { '[]' })") } catch { @() })
        [pscustomobject]@{ WaveId = "$($x.WaveId)"; Number = [int]$x.Number; Name = "$(if ($x.Name -is [string]) { $x.Name })"; Mode = "$($x.Mode)"; SelectBy = "$(if ($x.SelectBy -is [string]) { $x.SelectBy })"
            SelectValue = @(if ($x.SelectValue -is [string]) { try { @(ConvertFrom-Json $x.SelectValue) } catch { @() } }); GroupIds = @($g | ForEach-Object { "$_" }); PilotRing = $(if ($x.PilotRing -is [int]) { [int]$x.PilotRing }); PilotGroupId = "$(if ($x.PilotGroupId -is [string]) { $x.PilotGroupId })"
            StartAtUtc = $x.StartAtUtc; DeadlineUtc = $x.DeadlineUtc; Status = "$($x.Status)"; StatusText = "$(if ($x.StatusText -is [string]) { $x.StatusText })"; StartChangeId = "$(if ($x.StartChangeId -isnot [DBNull]) { $x.StartChangeId })"; EndChangeId = "$(if ($x.EndChangeId -isnot [DBNull]) { $x.EndChangeId })"
            StartedAtUtc = $x.StartedAtUtc; EndedAtUtc = $x.EndedAtUtc; LastReadUtc = $x.LastReadUtc; CreatedBy = "$($x.CreatedBy)"; StartedBy = "$(if ($x.StartedBy -is [string]) { $x.StartedBy })" } })
}

function Set-EpsArwWaveStatus {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WaveId, [Parameter(Mandatory)][string]$Status, [string]$Text = '', [string]$StartChangeId = '', [string]$EndChangeId = '', [switch]$Started, [switch]$Ended, [string]$By = '')
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [int]$WaveId; s = $Status; t = $(if ($Text.Length -gt 400) { $Text.Substring(0, 397) + '...' } else { $Text }); sc = "$StartChangeId"; ec = "$EndChangeId"; st = [int][bool]$Started; en = [int][bool]$Ended; b = "$By" } -Query @'
UPDATE eps.AuthRegWave SET Status = @s, StatusText = @t, UpdatedAtUtc = SYSUTCDATETIME(),
  StartChangeId = CASE WHEN @sc = N'' THEN StartChangeId ELSE TRY_CONVERT(BIGINT, @sc) END, EndChangeId = CASE WHEN @ec = N'' THEN EndChangeId ELSE TRY_CONVERT(BIGINT, @ec) END,
  StartedAtUtc = CASE WHEN @st = 1 THEN SYSUTCDATETIME() ELSE StartedAtUtc END, EndedAtUtc = CASE WHEN @en = 1 THEN SYSUTCDATETIME() ELSE EndedAtUtc END,
  StartedBy = CASE WHEN @b = N'' THEN StartedBy ELSE @b END
WHERE WaveId = @i
'@)
}

function Get-EpsArwWaveMembers {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WaveId)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [int]$WaveId } -Query 'SELECT CONVERT(NVARCHAR(40), UserId) AS UserId, DisplayName, State, StateText, RegisteredAtUtc, LastUsedUtc FROM eps.AuthRegWaveMember WHERE WaveId = @i' | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ UserId = "$($_.UserId)".ToLowerInvariant(); DisplayName = "$(if ($_.DisplayName -is [string]) { $_.DisplayName })"; State = "$(if ($_.State -is [string]) { $_.State })"; StateText = "$(if ($_.StateText -is [string]) { $_.StateText })"; RegisteredAtUtc = $_.RegisteredAtUtc; LastUsedUtc = $_.LastUsedUtc } })
}

function Get-EpsArwRunningTargets {
    # SQL READ. The campaign include ids the starting / running waves bring (the design's campaign item keeps them; check d expects them)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $nudge = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'AuthRegistration.NudgeGroupId' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { '' })".Trim('"')
    @(foreach ($w in @(Get-EpsArwWaves -ConnectionString $ConnectionString | Where-Object { $_.Status -in 'Starting', 'Running', 'Ending' })) { @(Get-EpsArwWaveTargets -Wave $w -NudgeId $nudge | ForEach-Object { $_.id }) }) | Select-Object -Unique
}

function Save-EpsArwSetting {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [string]$Value, [string]$By = 'engine')
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $Name; v = $Value; b = $By } -Query @'
MERGE eps.Setting AS t USING (SELECT @n AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @b
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, N'Platform', @v, @b);
'@)
}

# ---- ENGINE (from an operator's signed request) --------------------------------------------------------------------------------
function Test-EpsArwSigned {
    param($Confirmation, [string]$What)
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = "$What runs only in the engine, from a signed request" } }
    $null
}

function Save-EpsArwWave {
    <# ENGINE (POST /api/authreg/waves, an Admin's signed request). A new wave (the next number) or a change of a wave not started yet.
       Stores EPS's own row only - nothing in the tenant. A start date makes it Scheduled (the scheduler's check starts it then). #>
    param([Parameter(Mandatory)]$Ctx, $Confirmation, $Wave)
    if ($no = Test-EpsArwSigned $Confirmation 'saving a registration wave') { return $no }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"
    $t = Test-EpsArwWaveInput -Body $Wave; if (-not $t.Ok) { return @{ Result = 'refused'; Reason = $t.Reason } }
    # 2.1.154 review A D3: a start date starts the wave later without a click - setting one needs a SuperAdmin (the route checks it too)
    if ($t.Wave.StartAtUtc -and (Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId "$($Ctx.Caller.objectId)") -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'setting a start date needs the Entra Policy Suite SuperAdmin role (the wave then starts by itself at that date) - save it without one, a SuperAdmin starts it' } }
    $w = $t.Wave
    $st = if ($w.StartAtUtc) { 'Scheduled' } else { 'Draft' }
    $p = @{ n = $w.Name; m = $w.Mode; sb = $w.SelectBy; sv = (ConvertTo-Json -InputObject @($w.SelectValue) -Compress); g = (ConvertTo-Json -InputObject @($w.GroupIds) -Compress); pr = $(if ($w.PilotRing) { [int]$w.PilotRing } else { [DBNull]::Value })
            sa = $(if ($w.StartAtUtc) { $w.StartAtUtc } else { [DBNull]::Value }); dl = $(if ($w.DeadlineUtc) { $w.DeadlineUtc } else { [DBNull]::Value }); s = $st; b = $who }
    if ($w.WaveId) {
        $p.i = [int]$w.WaveId
        $n = [int](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters $p -Query "UPDATE eps.AuthRegWave SET Name = @n, Mode = @m, SelectBy = @sb, SelectValue = @sv, GroupIdsJson = @g, PilotRing = @pr, StartAtUtc = @sa, DeadlineUtc = @dl, Status = @s, StartedBy = CASE WHEN @s = N'Scheduled' THEN @b ELSE NULL END, UpdatedAtUtc = SYSUTCDATETIME() WHERE WaveId = @i AND Status IN (N'Draft', N'Scheduled')")
        if ($n -ne 1) { return @{ Result = 'refused'; Reason = 'only a wave that has not started can be changed' } }
        return @{ Result = 'ok'; Text = "Wave saved ($st). Nothing in the tenant was changed."; After = @{ waveId = $w.WaveId; status = $st } }
    }
    $id = Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters $p -Query @'
INSERT INTO eps.AuthRegWave (Number, Name, Mode, SelectBy, SelectValue, GroupIdsJson, PilotRing, StartAtUtc, DeadlineUtc, Status, CreatedBy, StartedBy)
OUTPUT INSERTED.WaveId
SELECT ISNULL(MAX(Number), 0) + 1, @n, @m, @sb, @sv, @g, @pr, @sa, @dl, @s, @b, CASE WHEN @s = N'Scheduled' THEN @b ELSE NULL END FROM eps.AuthRegWave
'@
    @{ Result = 'ok'; Text = "Wave saved ($st). Nothing in the tenant was changed$(if ($st -eq 'Scheduled') { '; it starts at its start date and its campaign change then waits for your write grant on Pending changes' })."; After = @{ waveId = "$id"; status = $st } }
}

function Resolve-EpsArwPeople {
    <# ENGINE (Graph READ, beta). The people an Automatic wave asks -> @{ Ok; People = @(@{ id; name }); Why; Capped }.
       tag = onPremisesExtensionAttributes.<attr> eq value; department = department eq value; group = transitive members of the group(s)
       (id or exact name); list = user principal names or ids (one $batch read). At most EpsArwMaxMembers. #>
    param([Parameter(Mandatory)]$Wave, [string]$TagAttribute = 'extensionAttribute7')
    $max = $script:EpsArwMaxMembers; $ppl = [ordered]@{}; $why = [System.Collections.Generic.List[string]]::new(); $capped = $false
    $put = { param($u) if ($u -and "$($u.id)" -match $script:EpsArwGx -and -not $ppl.Contains("$($u.id)".ToLowerInvariant())) { if ($ppl.Count -ge $max) { $script:__arwCap = $true; return }; $ppl["$($u.id)".ToLowerInvariant()] = "$(if ($u.displayName) { $u.displayName } else { $u.userPrincipalName })" } }
    $script:__arwCap = $false
    $q = { param($v) "$v".Replace("'", "''") }
    foreach ($v in @($Wave.SelectValue)) {
        try {
            switch ("$($Wave.SelectBy)") {
                'tag' { $f = [uri]::EscapeDataString("onPremisesExtensionAttributes/$TagAttribute eq '$(& $q $v)'"); foreach ($u in @(Invoke-EpsGraph -Path "users?`$filter=$f&`$count=true&`$select=id,displayName,userPrincipalName&`$top=999" -All -Eventual -MaxItems ($max + 1))) { & $put $u } }
                'department' { $f = [uri]::EscapeDataString("department eq '$(& $q $v)'"); foreach ($u in @(Invoke-EpsGraph -Path "users?`$filter=$f&`$count=true&`$select=id,displayName,userPrincipalName&`$top=999" -All -Eventual -MaxItems ($max + 1))) { & $put $u } }
                'group' {
                    $gid = if ("$v" -match $script:EpsArwGx) { "$v" } else { $f = [uri]::EscapeDataString("displayName eq '$(& $q $v)'"); $h = @(Invoke-EpsGraph -Path "groups?`$filter=$f&`$select=id,displayName" -All); if ($h.Count -ne 1) { $why.Add("group ""$v"": $(if ($h.Count) { 'several groups have this name' } else { 'not found' })"); continue }; "$($h[0].id)" }
                    foreach ($u in @(Invoke-EpsGraph -Path "groups/$gid/transitiveMembers/microsoft.graph.user?`$select=id,displayName,userPrincipalName&`$top=999" -All -Eventual -MaxItems ($max + 1))) { & $put $u } }
            }
        } catch { $why.Add("$($Wave.SelectBy) ""$v"": $((("$($_.Exception.Message)") -split '->')[-1].Trim())") }
    }
    if ("$($Wave.SelectBy)" -eq 'list') {
        $urls = @{}; $i = 0; foreach ($v in @($Wave.SelectValue)) { $urls["p$i"] = "/users/$([uri]::EscapeDataString("$v"))?`$select=id,displayName,userPrincipalName"; $i++ }
        if (-not (Get-Command Invoke-EpsGraphBatchWaves -ErrorAction SilentlyContinue)) { return @{ Ok = $false; People = @(); Why = 'the batch reader is not loaded in this process'; Capped = $false } }
        $ans = Invoke-EpsGraphBatchWaves -Urls $urls; $nf = 0
        for ($k = 0; $k -lt $i; $k++) { $a = $ans["p$k"]; if ($a -and $a.Status -lt 300) { & $put $a.Body } elseif ($a -and $a.Status -eq 404) { $nf++ } else { $why.Add("$(@($Wave.SelectValue)[$k]): not read") } }
        if ($nf) { $why.Add("$nf person(s) on the list were not found") }
    }
    @{ Ok = [bool]$ppl.Count; People = @($ppl.Keys | ForEach-Object { @{ id = $_; name = $ppl[$_] } }); Why = ($why -join '; '); Capped = [bool]$script:__arwCap }
}

function Get-EpsArwNudgeGroup {
    <# ENGINE. The nudge group's id: the stored one, else looked up by name, else CREATED (only from an operator's start of an Automatic wave:
       New-EpsGroupObjectBatch, the pin's create - an Assigned security group). -> @{ Id; Created; Error } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Create)
    $id = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'AuthRegistration.NudgeGroupId' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { '' })".Trim('"')
    if ($id -match $script:EpsArwGx) { return @{ Id = $id.ToLowerInvariant(); Created = $false; Error = '' } }
    if (-not $Create) { return @{ Id = ''; Created = $false; Error = 'the nudge group is not made yet' } }
    $r = @(New-EpsGroupObjectBatch -Bodies @([ordered]@{ displayName = $script:EpsArwNudgeName; mailNickname = $script:EpsArwNudgeName; mailEnabled = $false; securityEnabled = $true; groupTypes = @(); description = 'EPS:RegistrationNudge - Entra Policy Suite fills it with the people of the running Automatic registration waves who have not registered yet' }) -ConnectionString $ConnectionString)[0]
    if (-not $r -or -not $r.Id -or $r.Error) { return @{ Id = ''; Created = $false; Error = "the nudge group could not be made: $(if ($r) { $r.Error } else { 'no answer' })" } }
    Save-EpsArwSetting -ConnectionString $ConnectionString -Name 'AuthRegistration.NudgeGroupId' -Value "$($r.Id)".ToLowerInvariant()
    @{ Id = "$($r.Id)".ToLowerInvariant(); Created = -not $r.Existing; Error = '' }
}

function New-EpsArwCampaignRequest {
    <# ENGINE. ONE prepared change of the campaign's include list for a wave (eps.TgtSwitch, Kind AuthRegistration, NeedsDelegation): the
       campaign read now (its hash = "as the preview read it"), the before / after in the preview. Written only by Invoke-EpsArDeploy under
       the per-change grant of Policy.ReadWrite.AuthenticationMethod, by the requester (a SuperAdmin). -> @{ Result; SwitchId; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Wave, [Parameter(Mandatory)][ValidateSet('start', 'end')][string]$Phase, [object[]]$Add = @(), [string[]]$Remove = @(), [Parameter(Mandatory)][string]$RequestedBy, [string]$RequesterId = '', [string]$Reason = '')
    $amp = Invoke-EpsGraph -Path 'policies/authenticationMethodsPolicy'
    $cp = $amp.registrationEnforcement.authenticationMethodsRegistrationCampaign
    $wr = [ordered]@{ waveId = "$($Wave.WaveId)"; number = [int]$Wave.Number; phase = $Phase; add = @($Add); remove = @($Remove) }
    $row = New-EpsArwCampaignRow -Request $wr -State @{ campaign = $cp; campaignRead = $true }
    if ($row.action -eq 'same') { return @{ Result = 'same'; SwitchId = ''; Text = $row.reason } }
    $b = Get-EpsArBaseline
    $exp = "wave-campaign:$($row.expected)"
    $req = [ordered]@{ kind = 'AuthRegistration'; baselineVersion = "$($b.version)"; items = @(); aaGuids = @(); expected = $exp; confirm = ''; undoOf = ''; waveCampaign = $wr; rights = @('Policy.ReadWrite.AuthenticationMethod'); package = 'CA'; requesterId = $RequesterId }
    $tn = "Authentication registration: registration wave $($Wave.Number) - $Phase (the campaign's include list)"
    $why = if ("$Reason".Trim()) { "$Reason".Trim() } else { "registration wave $($Wave.Number): $Phase" }
    $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ tn = $tn; h = (Get-EpsArHash $exp); rj = ($req | ConvertTo-Json -Compress -Depth 10); pv = (ConvertTo-Json -InputObject @($row) -Depth 20 -Compress); bj = (ConvertTo-Json -InputObject @([ordered]@{ key = 'wave-campaign'; before = $cp }) -Depth 20 -Compress); by = $RequestedBy; r = $why } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, ExpectedHash, RequestJson, PreviewJson, BeforeJson, Status, ResultText, RequestedBy, Reason)
OUTPUT INSERTED.SwitchId
VALUES (N'AuthRegistration', N'Entra', N'CA', N'eps-auth-baseline', N'authRegistration', @tn, @h, @rj, @pv, @bj, N'NeedsDelegation', N'waiting for the write grant of this change', @by, @r)
'@
    @{ Result = 'needsdelegation'; SwitchId = "$id"; Text = "The campaign change is prepared as change $($id): $(@($row.notes) -join '; '). It is written under a write right granted for this one change (Policy.ReadWrite.AuthenticationMethod) - it waits on Pending changes." }
}

function Resolve-EpsArwPilotGroup {
    # SQL READ. The package's Pilot <ring> group of the Global ring set (an EPS-assigned one first) -> id or ''
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Ring)
    "$(@(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ d = "Pilot$($Ring)_Global" } -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS G, GroupType FROM eps.TgtGroupSnap WHERE DefinitionId = @d AND Unmanaged = 0 ORDER BY CASE WHEN GroupType = N'Assigned' THEN 0 ELSE 1 END") | Select-Object -First 1 | ForEach-Object { $_.G })".ToLowerInvariant()
}

function Start-EpsArwWave {
    <# ENGINE (POST /api/authreg/waves/start, a SuperAdmin's signed request; or the scheduler's check at the start date the operator set, as
       that operator). Automatic: the people are resolved and stored, the nudge group made if it is not there (its members are filled by the
       scheduler's check); Manual / Pilot: the groups. Then ONE prepared campaign change adds the wave's groups to the include list - the wave
       is Starting until that change is applied, Running after. #>
    param([Parameter(Mandatory)]$Ctx, $Confirmation, [string]$WaveId, [switch]$FromSchedule)
    if (-not $FromSchedule) { if ($no = Test-EpsArwSigned $Confirmation 'starting a registration wave') { return $no } }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    if (-not $FromSchedule -and (Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId $oid) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'starting a registration wave needs the Entra Policy Suite SuperAdmin role (it changes the registration campaign)' } }
    $w = @(Get-EpsArwWaves -ConnectionString $cs -WaveId $WaveId)[0]
    if (-not $w) { return @{ Result = 'refused'; Reason = 'no such wave' } }
    if ($w.Status -notin 'Draft', 'Scheduled') { return @{ Result = 'refused'; Reason = "the wave is $($w.Status) - only a wave that has not started is started" } }
    $by0 = if ($w.StartedBy) { $w.StartedBy } else { $w.CreatedBy }
    # 2.1.154 review A D3: at the start date, the person who set it must still be a SuperAdmin - else the wave goes back to a draft, said plainly
    if ($FromSchedule -and (Get-EpsWebRole -ConnectionString $cs -Identity $by0 -ObjectId '') -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = "$by0, who set the start date, is no longer an Entra Policy Suite SuperAdmin - a SuperAdmin starts it" } }
    $nudge = ''
    if ($w.Mode -eq 'Automatic') {
        $b = Get-EpsArBaseline
        $pp = Resolve-EpsArwPeople -Wave $w -TagAttribute "$(if ($b.waveTagAttribute) { $b.waveTagAttribute } else { 'extensionAttribute7' })"
        if (-not $pp.Ok) { return @{ Result = 'refused'; Reason = "nobody was found for this wave$(if ($pp.Why) { ": $($pp.Why)" })" } }
        $j = ConvertTo-Json -InputObject @($pp.People | ForEach-Object { [ordered]@{ m = $_.id; n = "$($_.name)" } }) -Compress
        [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [int]$w.WaveId; j = $j } -Query @'
DELETE FROM eps.AuthRegWaveMember WHERE WaveId = @i;
INSERT INTO eps.AuthRegWaveMember (WaveId, UserId, DisplayName, State)
SELECT @i, TRY_CONVERT(UNIQUEIDENTIFIER, x.m), LEFT(x.n, 256), N'unread' FROM OPENJSON(@j) WITH (m NVARCHAR(64), n NVARCHAR(400)) AS x WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.m) IS NOT NULL;
'@)
        $ng = Get-EpsArwNudgeGroup -ConnectionString $cs -Create
        if ($ng.Error) { return @{ Result = 'failed'; Reason = $ng.Error } }
        $nudge = $ng.Id
    }
    elseif ($w.Mode -eq 'Pilot') {
        $pg = Resolve-EpsArwPilotGroup -ConnectionString $cs -Ring ([int]$w.PilotRing)
        if ($pg -notmatch $script:EpsArwGx) { return @{ Result = 'refused'; Reason = "there is no Pilot $($w.PilotRing) group in the Conditional Access package yet - make it on the Groups page first" } }
        [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [int]$w.WaveId; g = $pg } -Query 'UPDATE eps.AuthRegWave SET PilotGroupId = @g WHERE WaveId = @i')
        $w.PilotGroupId = $pg
    }
    $add = @(Get-EpsArwWaveTargets -Wave $w -NudgeId $nudge)
    if (-not $add.Count) { return @{ Result = 'refused'; Reason = 'the wave brings no group for the campaign' } }
    $by = if ($FromSchedule -and $w.StartedBy) { $w.StartedBy } elseif ($FromSchedule) { $w.CreatedBy } else { $who }
    $rq = New-EpsArwCampaignRequest -ConnectionString $cs -Wave $w -Phase 'start' -Add $add -RequestedBy $by -RequesterId $oid -Reason "$($Ctx.Body.reason)"
    if ($rq.Result -eq 'same') { Set-EpsArwWaveStatus -ConnectionString $cs -WaveId $w.WaveId -Status 'Running' -Text 'started - the campaign already asks its groups' -Started -By $by; return @{ Result = 'ok'; Text = "Wave $($w.Number) is running: the campaign already asks its groups. Its people are read every $($script:EpsArwWaveMinutes) minutes." } }
    Set-EpsArwWaveStatus -ConnectionString $cs -WaveId $w.WaveId -Status 'Starting' -Text "waits for the campaign change $($rq.SwitchId) (Pending changes)" -StartChangeId $rq.SwitchId -By $by
    @{ Result = 'needsdelegation'; SwitchId = $rq.SwitchId; Right = 'Policy.ReadWrite.AuthenticationMethod'; Text = "Wave $($w.Number): $($rq.Text) The wave runs once it is applied."; After = @{ waveId = $w.WaveId; switchId = $rq.SwitchId } }
}

function Stop-EpsArwWave {
    <# ENGINE (POST /api/authreg/waves/end, a SuperAdmin's signed request). Ends a wave: its groups that no other running wave brings are taken
       off the campaign's include list by ONE prepared change; an Automatic wave's people leave the nudge group at the next check. A wave
       still Starting is put back to Draft (its start change is not run). #>
    param([Parameter(Mandatory)]$Ctx, $Confirmation, [string]$WaveId)
    if ($no = Test-EpsArwSigned $Confirmation 'ending a registration wave') { return $no }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    if ((Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId $oid) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'ending a registration wave needs the Entra Policy Suite SuperAdmin role (it changes the registration campaign)' } }
    $all = @(Get-EpsArwWaves -ConnectionString $cs); $w = @($all | Where-Object { $_.WaveId -eq "$WaveId" })[0]
    if (-not $w) { return @{ Result = 'refused'; Reason = 'no such wave' } }
    if ($w.Status -in 'Draft', 'Scheduled') { Set-EpsArwWaveStatus -ConnectionString $cs -WaveId $w.WaveId -Status 'Ended' -Text 'ended before it started' -Ended; return @{ Result = 'ok'; Text = "Wave $($w.Number) ended before it started. Nothing in the tenant was changed." } }
    if ($w.Status -eq 'Starting') {
        $left = if ($w.StartChangeId -and (Get-Command Get-EpsTgtRightLeftText -ErrorAction SilentlyContinue)) { try { "$(Get-EpsTgtRightLeftText -ConnectionString $cs -SwitchId "$($w.StartChangeId)" -Row @{ TargetType = 'authRegistration' })" } catch { '' } } else { '' }   # 2.1.157: the right still granted is named
        [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ i = [long]"0$($w.StartChangeId)"; t = "the registration wave was ended before its start was applied.$left" } -Query "UPDATE eps.TgtSwitch SET Status = N'Refused', ResultText = @t WHERE SwitchId = @i AND Kind = N'AuthRegistration' AND Status = N'NeedsDelegation'")
        Set-EpsArwWaveStatus -ConnectionString $cs -WaveId $w.WaveId -Status 'Draft' -Text 'its start was cancelled'; return @{ Result = 'ok'; Text = "Wave $($w.Number): its start was cancelled; it is a draft again. Nothing in the tenant was changed.$left" }
    }
    if ($w.Status -ne 'Running') { return @{ Result = 'refused'; Reason = "the wave is $($w.Status)" } }
    $nudge = (Get-EpsArwNudgeGroup -ConnectionString $cs).Id
    $rm = @(Get-EpsArwEndRemovals -Wave $w -Others $all -NudgeId $nudge -Added @(Get-EpsArwStartAdded -ConnectionString $cs -Wave $w))   # 2.1.154 review A D2
    if (-not $rm.Count) { Set-EpsArwWaveStatus -ConnectionString $cs -WaveId $w.WaveId -Status 'Ended' -Text 'ended - another running wave still uses its groups' -Ended; return @{ Result = 'ok'; Text = "Wave $($w.Number) ended. Its groups stay in the campaign for another running wave." } }
    $rq = New-EpsArwCampaignRequest -ConnectionString $cs -Wave $w -Phase 'end' -Remove $rm -RequestedBy $who -RequesterId $oid -Reason "$($Ctx.Body.reason)"
    if ($rq.Result -eq 'same') { Set-EpsArwWaveStatus -ConnectionString $cs -WaveId $w.WaveId -Status 'Ended' -Text 'ended - the campaign no longer had its groups' -Ended; return @{ Result = 'ok'; Text = "Wave $($w.Number) ended." } }
    Set-EpsArwWaveStatus -ConnectionString $cs -WaveId $w.WaveId -Status 'Ending' -Text "waits for the campaign change $($rq.SwitchId) (Pending changes)" -EndChangeId $rq.SwitchId
    @{ Result = 'needsdelegation'; SwitchId = $rq.SwitchId; Right = 'Policy.ReadWrite.AuthenticationMethod'; Text = "Wave $($w.Number): $($rq.Text)"; After = @{ waveId = $w.WaveId; switchId = $rq.SwitchId } }
}

function New-EpsArwRegGroups {
    <# ENGINE (POST /api/authreg/reggroups/create, a SuperAdmin's signed request). Creates the registration-based group(s) of a persona -
       <prefix><persona>_PasskeyDeviceBound_Registered_Assigned / ..._PasskeySynced_Registered_Assigned (Assigned security groups, made by
       New-EpsGroupObjectBatch) - and records each with its scope (a wave, or a group). Its members are filled by the scheduler's check. No
       policy is changed: the page says how the passkey and MFA policies use it. #>
    param([Parameter(Mandatory)]$Ctx, $Confirmation, [string]$Persona, [string[]]$Kinds = @(), [string]$ScopeKind, [string]$ScopeId)
    if ($no = Test-EpsArwSigned $Confirmation 'creating a registration-based group') { return $no }
    $cs = $Ctx.Ctx.ConnectionString; $who = "$($Ctx.Caller.identity)"; $oid = "$($Ctx.Caller.objectId)"
    if ((Get-EpsWebRole -ConnectionString $cs -Identity $who -ObjectId $oid) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'creating registration-based groups needs the Entra Policy Suite SuperAdmin role' } }
    if ($ScopeKind -notin 'wave', 'group' -or ($ScopeKind -eq 'wave' -and $ScopeId -notmatch '^\d{1,9}$') -or ($ScopeKind -eq 'group' -and $ScopeId -notmatch $script:EpsArwGx)) { return @{ Result = 'refused'; Reason = 'scope: a wave, or a group (pilot, registration or persona group) by its object id' } }
    $px = "$(try { Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ n = 'Targeting.TargetPrefix.CA' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { '' })".Trim('"').Trim(); if (-not $px) { $px = 'EPS_Entra_CA_' }
    $bodies = @(); foreach ($k in @($Kinds | Select-Object -Unique)) { $n = Get-EpsArwRegGroupName -Persona $Persona -Kind $k -Prefix $px; if (-not $n.Ok) { return @{ Result = 'refused'; Reason = $n.Reason } }
        $bodies += [ordered]@{ displayName = $n.Name; mailNickname = (Test-EpsTgtNameLimits -Name $n.Name).MailNickname; mailEnabled = $false; securityEnabled = $true; groupTypes = @(); description = "EPS:Registered:$($k):$Persona - Entra Policy Suite fills it with the people who have an active passkey (registration-based)" } }
    if (-not $bodies.Count) { return @{ Result = 'refused'; Reason = 'kinds: PasskeyDeviceBound and / or PasskeySynced' } }
    $made = @(New-EpsGroupObjectBatch -Bodies $bodies -ConnectionString $cs)
    $txt = [System.Collections.Generic.List[string]]::new(); $ok = 0
    for ($i = 0; $i -lt $bodies.Count; $i++) {
        $r = $made[$i]; $k = "$(@($Kinds | Select-Object -Unique)[$i])"
        if (-not $r -or -not $r.Id -or $r.Error) { $txt.Add("$($bodies[$i].displayName): not made ($(if ($r) { $r.Error } else { 'no answer' }))"); continue }
        [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ g = "$($r.Id)"; n = "$($bodies[$i].displayName)"; k = $k; p = $Persona; sk = $ScopeKind; si = $ScopeId; b = $who } -Query @'
MERGE eps.AuthRegGroup AS t USING (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, @g) AS GroupObjectId) AS s ON t.GroupObjectId = s.GroupObjectId
WHEN MATCHED THEN UPDATE SET Name = @n, Kind = @k, Persona = @p, ScopeKind = @sk, ScopeId = @si
WHEN NOT MATCHED THEN INSERT (GroupObjectId, Name, Kind, Persona, ScopeKind, ScopeId, CreatedBy) VALUES (s.GroupObjectId, @n, @k, @p, @sk, @si, @b);
'@)
        $ok++; $txt.Add("$($bodies[$i].displayName): $(if ($r.Existing) { 'there already - taken' } else { 'made' })")
    }
    @{ Result = $(if ($ok -eq $bodies.Count) { 'ok' } elseif ($ok) { 'partial' } else { 'failed' }); Reason = ($txt -join '; '); Text = "$($txt -join '; '). No policy was changed: include it in the passkey policy and exclude it from the MFA policy of the persona."; After = @{ made = $ok } }
}

# ---- ENGINE: the scheduler's check (every tick; each part paced by its own interval) ----------------------------------------------
function Read-EpsArwPasskeys {
    # ENGINE (Graph READ, beta): the passkeys of -Ids in ONE $batch read -> @{ id = @(methods) } (a person not read is left out = unknown)
    param([string[]]$Ids = @())
    $out = @{}; $u = @($Ids | Where-Object { "$_" -match $script:EpsArwGx } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    if (-not $u.Count -or -not (Get-Command Invoke-EpsGraphBatchWaves -ErrorAction SilentlyContinue)) { return $out }
    $urls = @{}; foreach ($i in $u) { $urls[$i] = "/users/$i/authentication/fido2Methods" }
    $ans = Invoke-EpsGraphBatchWaves -Urls $urls
    foreach ($i in $u) { $a = $ans[$i]; if ($a -and $a.Status -lt 300) { $out[$i] = @($a.Body.value | Where-Object { $_ } | ForEach-Object { [ordered]@{ passkeyType = "$($_.passkeyType)"; createdDateTime = "$($_.createdDateTime)"; lastUsedDateTime = "$($_.lastUsedDateTime)"; model = "$($_.model)" } }) } }
    $out
}

function Invoke-EpsArwFill {
    # ENGINE. One group's members to -Expected through the EPS-assigned fill path (break-glass guard, live read, never emptied when used, journal)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$Name, [string[]]$Expected = @(), [string[]]$Unknown = @(), [string]$DefinitionId, [bool]$InUse = $true, [string[]]$BreakGlassIds = @(), [scriptblock]$Log = { param($l, $m) })
    $cur = @(Invoke-EpsGraph -Path "groups/$GroupObjectId/members?`$select=id&`$top=999" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() })
    $pl = Get-EpsArwMemberPlan -Expected $Expected -Current $cur -Unknown $Unknown
    $bgs = Select-EpsTgtBreakGlassSafe -Adds @($pl.Adds) -Removes @($pl.Removes) -Role 'Exclude' -IsBreakGlassGroup $false -BreakGlassIds $BreakGlassIds -HasIncludeLink $true
    if (-not (@($bgs.Adds).Count + @($bgs.Removes).Count)) { return @{ Applied = 0; Failed = 0; Text = "$($Name): no change" } }
    $plan = @{ GroupObjectId = $GroupObjectId; Name = $Name; PackageId = 'CA'; Mode = 'AutoEnforce'; DefinitionId = $DefinitionId; ActualCount = $cur.Count
               Adds = @($bgs.Adds | ForEach-Object { @{ Id = "$_" } }); Removes = @($bgs.Removes | ForEach-Object { @{ Id = "$_" } }) }
    $types = @{}; foreach ($x in @($bgs.Adds) + @($bgs.Removes)) { $types["$x".ToLowerInvariant()] = 'user' }
    $res = Invoke-EpsTgtApplyGroup -ConnectionString $ConnectionString -RunId ([guid]::NewGuid().ToString()) -Plan $plan -Types $types -Log $Log -InUse $InUse
    @{ Applied = @($res.Applied).Count; Failed = @($res.Failed).Count; Text = "$($Name): $(@($res.Applied).Count) change(s) written, $(@($res.Failed).Count) failed$(if ($res.Stopped) { " - $($res.Stopped)" })$(if (@($bgs.Kept).Count) { "; $(@($bgs.Kept).Count) break-glass change(s) left out" })" }
}

function Invoke-EpsArwTick {
    <# ENGINE (the scheduler's check, job-entry Tick). Each tick:
         1. a Scheduled wave whose start date has come is started (as the operator who set the date; its campaign change waits for the grant);
         2. a Starting / Ending wave follows its campaign change: Applied -> Running / Ended; refused or failed -> Draft / Running with why;
         3. a Running wave older than 15 minutes since its last read: its members' passkeys (one $batch read), their state; the Automatic
            waves' people not registered fill the nudge group (taken out once registered);
         4. each registration-based group (15 minutes while its wave runs, else hourly): the scope's people with an active passkey of its kind.
       The ONE brake "Stop all writes" holds every member write (the fill path's kill check). Never throws. -> @{ Lines } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Log = { param($l, $m) })
    $lines = [System.Collections.Generic.List[string]]::new(); $say = { param($t) $lines.Add("registration waves: $t") }
    try { $waves = @(Get-EpsArwWaves -ConnectionString $ConnectionString) } catch { if ("$($_.Exception.Message)" -notmatch 'Invalid object name') { & $say "not read ($((("$($_.Exception.Message)") -split "`n")[0]))" }; return @{ Lines = $lines.ToArray() } }   # the schema not upgraded yet = silent
    $groups = @(@(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), GroupObjectId) AS G, Name, Kind, Persona, ScopeKind, ScopeId, LastRunUtc FROM eps.AuthRegGroup') } catch { @() }) | Where-Object { $_ })
    if (-not $waves.Count -and -not $groups.Count) { return @{ Lines = @() } }
    $set = Get-EpsArwSettings -ConnectionString $ConnectionString
    # 1. the start dates the operators set
    foreach ($w in @($waves | Where-Object { $_.Status -eq 'Scheduled' -and $_.StartAtUtc -and (ConvertTo-EpsArwDate $_.StartAtUtc) -le $NowUtc })) {
        try { $r = Start-EpsArwWave -Ctx @{ Ctx = @{ ConnectionString = $ConnectionString }; Caller = @{ identity = "$(if ($w.StartedBy) { $w.StartedBy } else { $w.CreatedBy })"; objectId = '' }; Body = @{ reason = "start date of wave $($w.Number)" } } -WaveId $w.WaveId -FromSchedule; & $say "wave $($w.Number) start date: $(if ($r.Text) { $r.Text } else { $r.Reason })"
              if ("$($r.Result)" -eq 'refused') { Set-EpsArwWaveStatus -ConnectionString $ConnectionString -WaveId $w.WaveId -Status 'Draft' -Text "not started at its start date: $($r.Reason)" } }
        catch { & $say "wave $($w.Number) start date: not started ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    # 2. the campaign changes of the waves that start or end
    foreach ($w in @($waves | Where-Object { $_.Status -in 'Starting', 'Ending' })) {
        $cid = if ($w.Status -eq 'Starting') { $w.StartChangeId } else { $w.EndChangeId }
        $st = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ i = [long]"0$cid" } -Query "SELECT Status FROM eps.TgtSwitch WHERE SwitchId = @i AND Kind = N'AuthRegistration'" } catch { '' })"
        $ok = $false
        if ($st -eq 'Applied') { $rep = "$(try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ i = [long]"0$cid" } -Query 'SELECT AfterJson FROM eps.TgtSwitch WHERE SwitchId = @i' } catch { '' })"; $ok = $rep -match '"key":"wave-campaign"[^}]*"result":"(changed|skipped)"' }
        if ($st -eq 'Applied' -and $ok) {
            if ($w.Status -eq 'Starting') { Set-EpsArwWaveStatus -ConnectionString $ConnectionString -WaveId $w.WaveId -Status 'Running' -Text "running since change $cid" -Started; $w.Status = 'Running'; $w.StartedAtUtc = $NowUtc; & $say "wave $($w.Number) is running" }
            else { Set-EpsArwWaveStatus -ConnectionString $ConnectionString -WaveId $w.WaveId -Status 'Ended' -Text "ended by change $cid" -Ended; $w.Status = 'Ended'; & $say "wave $($w.Number) ended" }
        } elseif ($st -in 'Applied', 'Failed', 'Refused', 'Cancelled') {
            Set-EpsArwWaveStatus -ConnectionString $ConnectionString -WaveId $w.WaveId -Status $(if ($w.Status -eq 'Starting') { 'Draft' } else { 'Running' }) -Text "the campaign change $cid was not written ($st) - start or end it again"
            & $say "wave $($w.Number): its campaign change $cid was not written ($st)"; $w.Status = if ($w.Status -eq 'Starting') { 'Draft' } else { 'Running' }
        }
    }
    # 3. the running waves' people, every 15 minutes
    $bg = $null; $getBg = { if ($null -eq $script:__arwBg) { $script:__arwBg = try { @(Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString) } catch { 'x' } }; $script:__arwBg }
    $script:__arwBg = $null
    $read = @{}   # user id -> methods (this tick's reads)
    $running = @($waves | Where-Object { $_.Status -eq 'Running' })
    $autoDue = $false
    foreach ($w in $running) {
        if (-not (Test-EpsArwDue -LastUtc $w.LastReadUtc -Minutes $set.WaveMinutes -NowUtc $NowUtc)) { continue }
        $ids = @(); $names = @{}
        if ($w.Mode -eq 'Automatic') { foreach ($m in @(Get-EpsArwWaveMembers -ConnectionString $ConnectionString -WaveId $w.WaveId)) { $ids += $m.UserId; $names[$m.UserId] = $m.DisplayName } }
        else {
            $gids = if ($w.Mode -eq 'Pilot') { @($w.PilotGroupId) } else { @($w.GroupIds) }
            foreach ($g in @($gids | Where-Object { $_ -match $script:EpsArwGx })) { try { foreach ($u in @(Invoke-EpsGraph -Path "groups/$g/transitiveMembers/microsoft.graph.user?`$select=id,displayName&`$top=999" -All -Eventual -MaxItems $set.MaxMembers)) { $k = "$($u.id)".ToLowerInvariant(); if ($ids -notcontains $k -and $ids.Count -lt $set.MaxMembers) { $ids += $k; $names[$k] = "$($u.displayName)" } } } catch { & $say "wave $($w.Number): the members of $g were not read" } }
        }
        $pk = Read-EpsArwPasskeys -Ids $ids; foreach ($k in $pk.Keys) { $read[$k] = $pk[$k] }
        $rows = @(foreach ($u in $ids) { $s0 = if ($pk.ContainsKey($u)) { Get-EpsArwPersonState -Methods $pk[$u] -Kind 'PasskeySynced' -Days $set.ActiveDays -NowUtc $NowUtc } else { Get-EpsArwPersonState -Kind 'PasskeySynced' -NotRead }
            [ordered]@{ m = $u; n = "$($names[$u])"; s = $s0.State; t = $s0.Text; lu = $(if ($s0.LastUsed) { $s0.LastUsed.ToString('o') }) } })
        try {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [int]$w.WaveId; j = (ConvertTo-Json -InputObject @($rows) -Compress -Depth 3) } -Query @'
MERGE eps.AuthRegWaveMember AS t
USING (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.m) AS UserId, LEFT(x.n, 256) AS DisplayName, x.s AS State, LEFT(x.t, 200) AS StateText, TRY_CONVERT(DATETIME2, x.lu) AS LastUsedUtc
       FROM OPENJSON(@j) WITH (m NVARCHAR(64), n NVARCHAR(400), s NVARCHAR(10), t NVARCHAR(400), lu NVARCHAR(40)) AS x WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.m) IS NOT NULL) AS s
ON t.WaveId = @i AND t.UserId = s.UserId
WHEN MATCHED THEN UPDATE SET State = s.State, StateText = s.StateText, LastUsedUtc = s.LastUsedUtc, DisplayName = COALESCE(NULLIF(s.DisplayName, N''), t.DisplayName),
     RegisteredAtUtc = CASE WHEN s.State = N'active' AND t.RegisteredAtUtc IS NULL THEN SYSUTCDATETIME() WHEN s.State <> N'active' AND s.State <> N'unread' THEN NULL ELSE t.RegisteredAtUtc END
WHEN NOT MATCHED THEN INSERT (WaveId, UserId, DisplayName, State, StateText, LastUsedUtc, RegisteredAtUtc) VALUES (@i, s.UserId, s.DisplayName, s.State, s.StateText, s.LastUsedUtc, CASE WHEN s.State = N'active' THEN SYSUTCDATETIME() END);
UPDATE eps.AuthRegWave SET LastReadUtc = SYSUTCDATETIME() WHERE WaveId = @i;
'@)
            if ($w.Mode -eq 'Automatic') { $autoDue = $true }
            & $say "wave $($w.Number): $(@($rows | Where-Object { $_.s -eq 'active' }).Count) of $($rows.Count) registered"
        } catch { & $say "wave $($w.Number): its people were not stored ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    # the nudge group: the people of the running Automatic waves who have not registered (unread = left as they are); ended waves' people go
    $nudge = (Get-EpsArwNudgeGroup -ConnectionString $ConnectionString).Id
    $endedAuto = @($waves | Where-Object { $_.Mode -eq 'Automatic' -and $_.Status -eq 'Ended' -and (ConvertTo-EpsArwDate $_.EndedAtUtc) -and ($NowUtc - (ConvertTo-EpsArwDate $_.EndedAtUtc)).TotalMinutes -lt 30 })
    if ($nudge -and ($autoDue -or $endedAuto.Count)) {
        $exp = @(); $unk = @()
        foreach ($w in @($running | Where-Object { $_.Mode -eq 'Automatic' })) { foreach ($m in @(Get-EpsArwWaveMembers -ConnectionString $ConnectionString -WaveId $w.WaveId)) { if ($m.State -eq 'unread' -or -not $m.State) { $unk += $m.UserId } elseif ($m.State -ne 'active') { $exp += $m.UserId } } }
        $bgi = & $getBg
        if ("$bgi" -eq 'x') { & $say 'the nudge group: not filled - the break-glass accounts were not read' }
        else { try { $f = Invoke-EpsArwFill -ConnectionString $ConnectionString -GroupObjectId $nudge -Name $script:EpsArwNudgeName -Expected $exp -Unknown $unk -DefinitionId 'AuthRegistrationNudge' -InUse $false -BreakGlassIds @($bgi) -Log $Log; & $say $f.Text } catch { & $say "the nudge group: not filled ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    }
    # 4. the registration-based groups
    foreach ($g in $groups) {
        $wv = if ("$($g.ScopeKind)" -eq 'wave') { @($waves | Where-Object { $_.WaveId -eq "$($g.ScopeId)" })[0] }
        $mins = if ($wv -and $wv.Status -eq 'Running') { $set.WaveMinutes } else { $set.NormalMinutes }
        if (-not (Test-EpsArwDue -LastUtc $g.LastRunUtc -Minutes $mins -NowUtc $NowUtc)) { continue }
        $txt = ''
        try {
            $scope = if ("$($g.ScopeKind)" -eq 'wave') { @(if ($wv) { if ($wv.Mode -eq 'Automatic') { @(Get-EpsArwWaveMembers -ConnectionString $ConnectionString -WaveId $wv.WaveId | ForEach-Object { $_.UserId }) } else { @(foreach ($x in @($(if ($wv.Mode -eq 'Pilot') { @($wv.PilotGroupId) } else { @($wv.GroupIds) }) | Where-Object { $_ -match $script:EpsArwGx })) { @(Invoke-EpsGraph -Path "groups/$x/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999" -All -Eventual -MaxItems $set.MaxMembers | ForEach-Object { "$($_.id)".ToLowerInvariant() }) }) } }) }
                     else { @(Invoke-EpsGraph -Path "groups/$($g.ScopeId)/transitiveMembers/microsoft.graph.user?`$select=id&`$top=999" -All -Eventual -MaxItems ($set.MaxMembers + 1) | ForEach-Object { "$($_.id)".ToLowerInvariant() }) }
            $scope = @($scope | Select-Object -Unique)
            if ($scope.Count -gt $set.MaxMembers) { throw "the scope has more than $($set.MaxMembers) people - not filled (a smaller scope, please)" }
            $need = @($scope | Where-Object { -not $read.ContainsKey($_) }); if ($need.Count) { $more = Read-EpsArwPasskeys -Ids $need; foreach ($k in $more.Keys) { $read[$k] = $more[$k] } }
            $rs = Get-EpsArwRegisteredSet -ScopeIds $scope -Passkeys $read -Kind "$($g.Kind)" -Days $set.ActiveDays -NowUtc $NowUtc
            $bgi = & $getBg
            if ("$bgi" -eq 'x') { throw 'the break-glass accounts were not read' }
            $f = Invoke-EpsArwFill -ConnectionString $ConnectionString -GroupObjectId "$($g.G)" -Name "$($g.Name)" -Expected @($rs.Members) -Unknown @($rs.Unknown) -DefinitionId "AuthRegistration$($g.Kind)" -InUse $false -BreakGlassIds @($bgi) -Log $Log
            $txt = "$(if (-not $rs.Members.Count) { 'EMPTY (nobody in its scope has an active passkey - everyone is under the MFA policy; allowed for this category) - ' })$($rs.Members.Count) active, $(@($rs.Stale).Count) stale, $(@($rs.None).Count) without a passkey, $($rs.Unknown.Count) not read - $($f.Text)"
        } catch { $txt = "not filled: $((("$($_.Exception.Message)") -split "`n")[0])" }
        & $say "$($g.Name): $txt"
        try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = "$($g.G)"; t = $(if ($txt.Length -gt 400) { $txt.Substring(0, 397) + '...' } else { $txt }) } -Query 'UPDATE eps.AuthRegGroup SET LastRunUtc = SYSUTCDATETIME(), LastText = @t WHERE GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)') } catch { }
    }
    @{ Lines = $lines.ToArray() }
}

# ---- WEB (SQL only, no Graph) -------------------------------------------------------------------------------------------------
function Get-EpsArwWebView {
    <# WEB (GET /api/authreg/waves). The waves with their numbers (members, registered, missing, stale, days running, overdue), the missing and
       the stale people of the picked wave (with the one-person Temporary Access Pass hint), the registration-based groups with how the
       policies use them, the pilot groups, the settings (active days, the 15-minute read). Read only. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$WaveId = '')
    $set = Get-EpsArwSettings -ConnectionString $ConnectionString; $now = [datetime]::UtcNow
    $waves = @(try { Get-EpsArwWaves -ConnectionString $ConnectionString } catch { @() })
    $pick = if ($WaveId) { @($waves | Where-Object { $_.WaveId -eq $WaveId })[0] } else { @($waves | Where-Object { $_.Status -eq 'Running' })[0] }
    $wv = @(foreach ($w in $waves) {
        $m = @(try { Get-EpsArwWaveMembers -ConnectionString $ConnectionString -WaveId $w.WaveId } catch { @() })
        $pr = Get-EpsArwWaveProgress -Wave $w -Members $m -NowUtc $now
        [ordered]@{ waveId = $w.WaveId; number = $w.Number; name = $w.Name; mode = $w.Mode; selectBy = $w.SelectBy; selectValue = @($w.SelectValue | Select-Object -First 20); groupIds = @($w.GroupIds); pilotRing = $w.PilotRing
            status = $w.Status; statusText = $w.StatusText; startAtUtc = $w.StartAtUtc; deadlineUtc = $w.DeadlineUtc; startedAtUtc = $w.StartedAtUtc; lastReadUtc = $w.LastReadUtc; changeId = $(if ($w.Status -eq 'Starting') { $w.StartChangeId } elseif ($w.Status -eq 'Ending') { $w.EndChangeId } else { '' })
            members = $pr.members; registered = $pr.registered; missing = $pr.missing; stale = $pr.stale; notRead = $pr.notRead; daysRunning = $pr.daysRunning; overdue = $pr.overdue } })
    $people = @(); if ($pick) { $people = @(Get-EpsArwWaveMembers -ConnectionString $ConnectionString -WaveId $pick.WaveId | Where-Object { $_.State -ne 'active' } | Select-Object -First 1000 | ForEach-Object {
        [ordered]@{ userId = $_.UserId; user = $(if ($_.DisplayName) { $_.DisplayName } else { $_.UserId }); state = $(if ($_.State) { $_.State } else { 'unread' }); text = $_.StateText
            hint = $(if ($_.State -eq 'stale') { 'Maybe a new phone: give this one person a Temporary Access Pass (usable once) so they can register a passkey again.' } else { '' }) } }) }
    # 2.1.154 review A D1 / minor 1: each link with its policy's state and stage (the name's); a read that fails is said on the page
    $regErr = ''
    $links = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), l.ObjectId) AS ObjectId, l.TargetKind, l.TargetId, l.TargetName, l.Role, c.State FROM eps.TgtLinkSnap l JOIN eps.AuthRegGroup g ON g.GroupObjectId = l.ObjectId LEFT JOIN eps.TgtCaSnap c ON c.PolicyId = l.TargetId" } catch { $regErr = "the registration-based groups' policies could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; @() }) | Where-Object { $_ } | ForEach-Object {
        [pscustomobject]@{ ObjectId = "$($_.ObjectId)"; TargetKind = "$($_.TargetKind)"; TargetId = "$($_.TargetId)"; TargetName = "$(if ($_.TargetName -is [string]) { $_.TargetName })"; Role = "$($_.Role)"; State = "$(if ($_.State -is [string]) { $_.State })"
            Stage = "$(if (Get-Command Get-EpsCaNameMatch -ErrorAction SilentlyContinue) { try { (Get-EpsCaNameMatch -DisplayName "$($_.TargetName)").NameStage } catch { '' } })" } }
    $rg = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), GroupObjectId) AS G, Name, Kind, Persona, ScopeKind, ScopeId, LastRunUtc, LastText FROM eps.AuthRegGroup ORDER BY Name' } catch { $regErr = "the registration-based groups could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; @() }) | Where-Object { $_ } | ForEach-Object {
        # the exactly-one check at run time, for the people known for its scope (a wave's people and who of them is registered)
        $sc = @(); $re = @(); if ("$($_.ScopeKind)" -eq 'wave') { $wm = @(try { Get-EpsArwWaveMembers -ConnectionString $ConnectionString -WaveId "$($_.ScopeId)" } catch { @() }); $sc = @($wm | ForEach-Object { $_.UserId }); $re = @($wm | Where-Object { $_.State -eq 'active' } | ForEach-Object { $_.UserId }) }
        $wi = Get-EpsArwWiring -GroupObjectId "$($_.G)" -Links $links -ScopeIds $sc -Registered $re
        [ordered]@{ groupObjectId = "$($_.G)"; name = "$($_.Name)"; category = 'registration'; kind = "$($_.Kind)"; persona = "$($_.Persona)"; scope = "$($_.ScopeKind) $($_.ScopeId)"; lastRunUtc = $_.LastRunUtc; lastText = "$(if ($_.LastText -is [string]) { $_.LastText })"
            wiring = $wi.State; wiringText = $wi.Text; includes = @($wi.Includes); excludes = @($wi.Excludes) } }
    $pilots = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DefinitionId, DisplayName, GroupType FROM eps.TgtGroupSnap WHERE DefinitionId IN (N'Pilot1_Global', N'Pilot2_Global', N'Pilot3_Global') AND Unmanaged = 0 ORDER BY DefinitionId" } catch { @() }) | Where-Object { $_ } | ForEach-Object { [ordered]@{ ring = [int]("$($_.DefinitionId)".Substring(5, 1)); name = "$($_.DisplayName)"; type = "$($_.GroupType)" } }
    [ordered]@{ regError = $regErr; activeDays = $set.ActiveDays; waveMinutes = $set.WaveMinutes; normalMinutes = $set.NormalMinutes; maxMembers = $set.MaxMembers; nudgeName = $script:EpsArwNudgeName
        lastUsedSource = 'the passkey''s lastUsedDateTime (Microsoft Graph beta), else when it was registered'
        waves = @($wv); wave = $(if ($pick) { $pick.WaveId } else { '' }); people = @($people); regGroups = @($rg); pilots = @($pilots)
        order = @('Nudge Pilot 1 to register (a Pilot wave)', 'Wait until Pilot 1 has registered (the wave shows who is missing)', 'Move the passkey Conditional Access policy to the Pilot 1 stage', 'Then Pilot 2, Pilot 3 and everyone the same way') }
}
