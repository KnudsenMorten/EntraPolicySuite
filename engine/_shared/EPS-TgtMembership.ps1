# EntraPolicySuite -- Targeting Packages: the membership engine (TARGETING-ADJUSTMENTS v5 items 1, 5, 8, 9, 16, 20, 21,
# 23, 34, 37, 39-41; build spec "Membership engine").
#
#   Owner 2026-12-06, item 34 DECIDED "Standing, on schedule": the Auto-mode MEMBER sync of Assigned groups runs on the
#   engine's schedule with its standing Group.ReadWrite.All, within fail closed (item 8), the stops (item 9, rolling 24 h,
#   mass-wipe, item 37) and the kill switches (item 16). It is the ONLY thing in Targeting that writes on a schedule;
#   every CA / Intune / rule / dimension change is an operator action (Principle 0, EPS-TgtSwitch.ps1).
#
#   Inert by default: Targeting.Membership.Enabled = false (nothing is planned or written), and once enabled every
#   package is DRY-RUN (Targeting.Membership.Live.<package> = false: the plan is stored and shown, nothing is written).
#   Wrote only to groups linked to no CA policy and no Intune object unless a linked-groups switch was on (dropped 2026-12-07).
#   SUPERSEDED 2.1.103 by GUARDS-NOT-SWITCHES-1 (owner 2026-12-07: "we just need one settung to enable it. it should be off by
#   default, so we use entra dynamic by default"): the three lines above are history. Now the job always COMPUTES (its own
#   switch, TargetingMembership.Enabled, is on by default) and WRITES only while the ONE switch 'EPS fills groups'
#   (Targeting.Membership.EpsFillsGroups, off by default) is on - for every package, linked or not - under ONE guard set:
#   (a) a mass change is held (Test-EpsTgtGroupStop), (b) nothing is written from a failed or incomplete read and no group is
#   emptied (the snapshot throws, Invoke-EpsTgtApplyGroup re-reads), (c) a group's first fill is held until released once,
#   (d) break-glass accounts are never taken out of an exclusion or put into an include group (Select-EpsTgtBreakGlassSafe),
#   (e) every write is journaled (eps.GroupMemberChange) and a run can be undone (Undo-EpsTgtMemberRun).
#   A group without a mode row is Manual (report only).
#   2.1.114 GUARD-HEALS-1 (owner 2026-12-09; framework 12.21 BLOCKERS-VS-ANOMALIES) SUPERSEDES (a) and (c): only a
#   change that does not heal holds - a MASS REMOVAL from a group a policy uses (only the removals wait; the additions are written),
#   a run that would empty such a group, and every change to the break-glass group. Additions and first fills never hold; a large
#   one is an anomaly line. One stop mail a day per install.
#   2.1.148 LIMITS-GONE-1 (owner 2026-12-17: "remove those guards also") SUPERSEDES the mass removal: no size holds anything any more.
#   What is left: a used group is never emptied, the break-glass accounts and their group, a failed read writes nothing, and the ONE
#   brake Targeting.Membership.Freeze ("Stop all writes", off).
#
#   The four modes (Assigned groups only; Dynamic groups are Entra's - expected sets are computed for parity, never written):
#     AutoReport       adds + removes the in-scope difference; a member EPS did not add is kept and reported (deviation)
#     AutoEnforce      adds + removes; a member outside the expected set is removed, whoever added it (members of type
#                      group and members of PIM-managed groups are never removed)
#     AutoAllowManual  adds + removes what EPS added; hand-added members are accepted (listed for information)
#     Manual           nothing is written; missing / extra are reported
#   "EPS added" = the LEDGER, derived from APPLIED rows of eps.GroupMemberChange (item 5): a failed write never counts.
#
# Loaded by the ENGINE. Graph writes go through $batch (members@odata.bind, 20 per PATCH, 20 requests per $batch, item 20
# / 40). Seams for the offline suite: $script:EpsTgtBatchSend (bodies -> outcomes), $script:EpsTgtSleep (seconds).

Set-StrictMode -Off
if (-not (Get-Command Get-EpsBreakGlassGroupSql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-DeployReady.ps1') }   # 2.1.146: the break-glass groups under every name, the CA number in a name

$script:EpsTgtModes = @('AutoReport', 'AutoEnforce', 'AutoAllowManual', 'Manual')
$script:EpsTgtRingOrder = @{ 'Pilot1' = 1; 'Pilot' = 1; 'Pilot2' = 2; 'Pilot3' = 3; 'Prod' = 4; '' = 4 }
$script:EpsTgtDefaults = [ordered]@{
    ResumeMaxMinutes = 60                                        # item 40: an older resume re-plans from live state
    BindPerPatch = 20; RequestsPerBatch = 20; MaxTries = 5       # item 20: Graph's limits
    PartitionAbove = 20000; Partitions = 4                       # item 41: evaluate in partitions above this many objects
    PlanIdsKept = 1000                                           # the stored plan keeps at most this many ids per list
}
# a change larger than this is SAID on the run and in the daily Data quality mail (the smaller of percent and count, never under Floor) - it holds nothing
$script:EpsTgtSayAbove = @{ Percent = 10; Count = 50; ExcludeAddCount = 20; Floor = 2 }
$script:EpsTgtBatchSend = $null          # { param([string[]]$Bodies) } -> one @{ Status; RetryAfter; Body; Error } per body
$script:EpsTgtSleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds }
# item 41 (c): ONE adaptive budget for every lane and partition of this process (and, with SQL, of every process)
$script:EpsTgtThrottle = @{ Concurrency = 1; Throttled = 0; Requests = 0; MaxSeen = 0; Waited = 0 }

# ---- the tables: sql/eps-schema.sql v49 (the merge folded the write side's tables into CORE's schema; CORE's tables won:
# eps.GroupMemberChange, TgtStop, TgtSwitch, TgtPackageRole + TgtPackageApprover, TgtReportFile, TgtGroupInstance.AssignmentMode,
# TgtObjectChange; the write side's own working tables TgtResume, TgtMembershipPlan, TgtThrottle, TgtPrincipalGroup,
# TgtWriteGrant were added there). Grants: sql/eps-grants.json.

# ---- settings -----------------------------------------------------------------------------------------------------------
function Get-EpsTgtMembershipSettings {
    # the stop numbers and the flags, from eps.Setting (defaults above). -ConnectionString '' = the defaults (offline).
    # 2.1.103 GUARDS-NOT-SWITCHES-1 (owner 2026-12-07: "we just need one settung to enable it. it should be off by default, so
    # we use entra dynamic by default"): Enabled = the engine COMPUTES (the TargetingMembership job's own switch decides whether
    # it runs); FillsGroups = Live = the ONE switch 'EPS fills groups' (Targeting.Membership.EpsFillsGroups, off by default) for
    # EVERY package. The old per-package live / linked-groups switches are retired (read only by the migration below);
    # LinkedGroups stays in the answer as $true for older callers - a group a policy uses is protected by the guard set now.
    param([string]$ConnectionString, [string]$PackageId)
    $s = [ordered]@{}; foreach ($k in $script:EpsTgtDefaults.Keys) { $s[$k] = $script:EpsTgtDefaults[$k] }
    $s.Enabled = $false; $s.Live = $false; $s.FillsGroups = $false; $s.LinkedGroups = $true
    if (-not $ConnectionString) { return $s }
    # 2.1.148: no limit and no tuning number is a setting any more - a stored value does nothing
    $num = @{}
    foreach ($k in $num.Keys) { $v = 0.0; if ([double]::TryParse("$(Get-EpsSetting -ConnectionString $ConnectionString -Name $num[$k] -Default $s[$k])", [ref]$v) -and $v -ge 0) { $s[$k] = $v } }
    $s.Enabled = $true
    $s.FillsGroups = [bool](Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)
    $s.Live = $s.FillsGroups
    $s
}

# ---- GUARDS-NOT-SWITCHES-1: the ONE switch and the migration of the old ones (2.1.103) ------------------------------------
$script:EpsTgtFillsKey = 'Targeting.Membership.EpsFillsGroups'
# the retired switches, read ONLY by the migration (no code path decides anything by them any more)
$script:EpsTgtFillsMigrationSql = @"
SELECT CASE WHEN EXISTS (SELECT 1 FROM eps.Setting WHERE Name = N'Targeting.Membership.Enabled' AND LOWER(LTRIM(RTRIM(CONVERT(NVARCHAR(10), Value)))) = N'true')
             AND EXISTS (SELECT 1 FROM eps.Setting WHERE Name LIKE N'Targeting.Membership.Live.%' AND LOWER(LTRIM(RTRIM(CONVERT(NVARCHAR(10), Value)))) = N'true')
            THEN 1 ELSE 0 END
"@
# 2.1.150 review: only the membership engine's OWN fill writes count (Save-EpsTgtMemberChanges from the run: Actor 'engine', Reason 'Targeting <mode>').
# A person's member change (Invoke-EpsTgtManualMembership / undo: Actor = the person) and the engine's end of a person's hand-pick
# ('Targeting expired hand-pick ...') are not a fill - an import with one hand change stays off until Start filling
$script:EpsTgtFilledBeforeSql = "SELECT CASE WHEN EXISTS (SELECT 1 FROM eps.GroupMemberChange WHERE Status = N'Applied' AND Mode = N'Live' AND Actor = N'engine' AND Reason LIKE N'Targeting %' AND Reason NOT LIKE N'Targeting Manual%' AND Reason NOT LIKE N'Targeting Undo%' AND Reason NOT LIKE N'Targeting expired hand-pick%') THEN 1 ELSE 0 END"
function Get-EpsTgtFillsGroups {
    # 'EPS fills groups': the stored value; never set = the migration of the old switches (on only when the old membership
    # switch AND a package's live switch were both on - owner: off by default, Entra dynamic fills); unreadable = off (fail closed)
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        # 2.1.150 review B3 (rule: nothing changes in a tenant by itself after an update): a STORED 'false' stays off, whatever the group type says -
        # an install that chose EPS-assigned before and switched filling off is never filled by the update; the Groups page offers "Start filling"
        # (POST /api/targeting/fills/start, a SuperAdmin's signed request). Choosing EPS-assigned stores 'true' with it (Set-EpsWebGroupTypeFills).
        $v = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $script:EpsTgtFillsKey -Default '')".Trim().ToLowerInvariant()
        if ($v -eq 'false') { return $false }
        if ($v -eq 'true') { return $true }
        # 2.1.150 (coordinator, after the reviews): EPS-assigned with NOTHING stored (a configuration import) is off too, the same as a stored 'false' - the
        # Groups page offers "Start filling"; choosing EPS-assigned in the app stores 'true' (Set-EpsWebGroupTypeFills). An install that already filled its
        # groups under EPS-assigned before this version (a membership write applied live) goes on filling - nothing changes by itself after the update
        $asg = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CA.GroupType' -Default '')".Trim().Trim('"') -eq 'EpsAssigned' -or "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Intune.GroupType' -Default '')".Trim().Trim('"') -eq 'EpsAssigned'
        if ($asg) { return ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $script:EpsTgtFilledBeforeSql) -eq 1) }
        # the same answer for every package of one request (Start-EpsSettingBatch)
        $b = $script:EpsSettingBatch
        if ($b -and $b.Cs -ceq $ConnectionString) { if (-not $b.Memo.ContainsKey('fills')) { $b.Memo.fills = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $script:EpsTgtFillsMigrationSql) -eq 1 }; return [bool]$b.Memo.fills }
        [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $script:EpsTgtFillsMigrationSql) -eq 1
    } catch { $false }
}
function Sync-EpsTgtFillsGroupsMigration {
    <# The update job, every run (never throws): an install that had the old membership switch AND a live package gets
       'EPS fills groups' = true written ONCE (journaled, by the engine), so the Settings page and the off bar show what the
       engine does. Never set + the old switches not both on = nothing written (the default, off). A value a person set is
       never touched. Returns @{ Moved; Reason }. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $had = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsTgtFillsKey } -Query 'SELECT COUNT(*) FROM eps.Setting WHERE Name = @n'
        if ([int]$had -gt 0) { return @{ Moved = 0; Reason = '' } }
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $script:EpsTgtFillsMigrationSql) -ne 1) { return @{ Moved = 0; Reason = '' } }
        Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtFillsKey -Value 'true' -Actor 'engine (2.1.103 migration)' -Reason 'the membership switch and a live package were on before 2.1.103: EPS fills groups is on'
        @{ Moved = 1; Reason = 'EPS fills groups set on: the old membership switch and a live package were on' }
    } catch { @{ Moved = 0; Reason = "EPS fills groups could not be migrated: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

$script:EpsTgtLiveStopSql = "(Kind = N'BreakGlass' OR (Scope = N'Group' AND Kind = N'group' AND Reason LIKE N'%leave it empty%'))"   # the only two holds there are
# ---- 2.1.148 OLD-HOLDS-1 (coordinator 2026-12-17): the removals an open stop held BEFORE the update are shown once before they are written. The stop itself is
# closed like every stop of a guard that is gone; who it held is kept here, the Groups page names them, and one click lets them go. Nothing else waits, and no
# new hold is ever made. A person who is no longer to be removed leaves the list by itself; an empty list is the end of it
$script:EpsTgtOldHoldsKey = 'targeting.oldholds'   # engine state (a lower-case row), never a setting

function Get-EpsTgtOldHolds {
    # SQL READ. -> $null | @{ status = open | released; atUtc; scopes = @('tenant' | group id); people = $null (not worked out yet) | @(@{ group; name; id; person }) }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $script:EpsTgtOldHoldsKey -Default '')"; if (-not $v) { return $null }
    $v | ConvertFrom-Json -AsHashtable
}

function Save-EpsTgtOldHolds {
    # ENGINE, before the stops of the gone guards are closed: which of them held removals. Once per install -> $true = kept (or nothing to keep)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT LOWER(Scope) AS HoldScope, LOWER(ScopeKey) AS HoldKey FROM eps.TgtStop WHERE Status = N'Open' AND ReleasedAtUtc IS NULL AND Kind IN (N'masswipe', N'rolling', N'group', N'Threshold') AND NOT $script:EpsTgtLiveStopSql" | Where-Object { $_ -and $_.HoldScope })
    if (-not $r.Count -or (Get-EpsTgtOldHolds -ConnectionString $ConnectionString)) { return $true }
    $sc = @($r | ForEach-Object { if ("$($_.HoldScope)" -eq 'tenant') { 'tenant' } else { "$($_.HoldKey)" } } | Select-Object -Unique)
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtOldHoldsKey -Value ([ordered]@{ status = 'open'; atUtc = [datetime]::UtcNow.ToString('o'); scopes = $sc; people = $null } | ConvertTo-Json -Compress -Depth 5) -Actor 'engine' -Reason 'removals held before the update are shown before they are written'
    $true
}

function Use-EpsTgtOldHolds {
    <# ENGINE, the member run, after its plan: the first run works out who the old stops held and keeps them in their groups; every later run keeps only those of
       them it would still take out. Nobody is added to the list after that. Not readable = the run's removals in its groups wait this run. -> how many wait #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Plans = @(), [hashtable]$Live = @{}, [scriptblock]$Log = { param($l, $m) })
    $h = Get-EpsTgtOldHolds -ConnectionString $ConnectionString
    if (-not $h -or "$($h.status)" -ne 'open') { return 0 }
    $first = $null -eq $h.people; $was = @{}; foreach ($x in @($h.people)) { if ($x) { $was["$($x.group)|$($x.id)".ToLowerInvariant()] = $x } }
    $keep = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @($Plans | Where-Object { $_.Status -eq 'ok' -and $Live["$($_.PackageId)"] -and @($_.Removes).Count })) {
        $g = "$($p.GroupObjectId)".ToLowerInvariant(); if ($first -and @($h.scopes) -notcontains 'tenant' -and @($h.scopes) -notcontains $g) { continue }
        $w = @($p.Removes | Where-Object { $first -or $was["$g|$($_.Id)".ToLowerInvariant()] }); if (-not $w.Count) { continue }
        foreach ($x in $w) { $keep.Add(@{ group = $g; name = "$($p.Name)"; id = "$($x.Id)".ToLowerInvariant(); person = "$($x.Name)" }) }
        $ids = @($w | ForEach-Object { "$($_.Id)".ToLowerInvariant() }); $p.HeldRemoves = @(@($p.HeldRemoves) + $w | Where-Object { $_ }); $p.Removes = @($p.Removes | Where-Object { $ids -notcontains "$($_.Id)".ToLowerInvariant() })
    }
    $no = @($keep | Where-Object { -not $_.person } | ForEach-Object { $_.id } | Select-Object -Unique)
    if ($no.Count) { $nm = @{}; foreach ($o in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject $no -Compress) } -Query 'SELECT LOWER(CONVERT(NVARCHAR(36), ObjectId)) AS PersonId, DisplayName AS PersonName FROM eps.TgtObject WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')) { if ($o.PersonId) { $nm["$($o.PersonId)"] = "$($o.PersonName)" } }; foreach ($x in $keep) { if (-not $x.person) { $x.person = $(if ($nm[$x.id]) { $nm[$x.id] } else { $x.id }) } } }
    $h.people = $keep.ToArray(); if (-not $keep.Count) { $h.status = 'released' }
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtOldHoldsKey -Value ($h | ConvertTo-Json -Compress -Depth 5) -Actor 'engine' -Reason $(if ($keep.Count) { "$($keep.Count) removal(s) held before the update wait for a person" } else { 'nobody is to be taken out any more' })
    if ($keep.Count) { & $Log 'Warning' "  $($keep.Count) removal(s) that were held before the update wait on the Groups page" }
    $keep.Count
}

function Approve-EpsTgtOldHolds {
    # ENGINE, a SuperAdmin's signed request: the people the page named may go; the member run starts when this request ends. -Expected = the list the person saw
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Expected, [Parameter(Mandatory)][string]$Actor)
    $h = Get-EpsTgtOldHolds -ConnectionString $ConnectionString
    if (-not $h -or "$($h.status)" -ne 'open' -or -not @($h.people | Where-Object { $_ }).Count) { return @{ Ok = $false; Reason = 'nobody waits to be taken out any more' } }
    if ($Expected -ne (Get-EpsTgtOldHoldsHash -People @($h.people))) { return @{ Ok = $false; Reason = 'the list changed since you opened the page - look at it again' } }
    $h.status = 'released'; $n = @($h.people).Count
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $script:EpsTgtOldHoldsKey -Value ($h | ConvertTo-Json -Compress -Depth 5) -Actor $Actor -Reason "$n removal(s) held before the update may go"
    @{ Ok = $true; Count = $n }
}

function Get-EpsTgtOldHoldsHash {
    # PURE. The list as the person saw it
    param([object[]]$People = @())
    $t = @($People | Where-Object { $_ } | ForEach-Object { "$($_.group)|$($_.id)".ToLowerInvariant() } | Sort-Object) -join "`n"
    ([System.BitConverter]::ToString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($t)))).Replace('-', '').ToLowerInvariant()
}

function Close-EpsTgtRetiredStops {
    <# ENGINE (the update job and every membership run; never throws). 2.1.148 LIMITS-GONE-1: an open stop of a guard that is gone (all groups
       together, the size of a removal, a first fill, a package) is closed - journaled as the engine's own, never an approval. A hold that
       keeps a used group from being emptied and one on the break-glass group stay. -> the number closed #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    try {
        if (-not (Save-EpsTgtOldHolds -ConnectionString $ConnectionString)) { return 0 }   # OLD-HOLDS-1: what they held is kept first, else they stay open
        $n = 0
        foreach ($o in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT StopId AS RetiredStopId, Scope, ScopeKey, Kind, Reason FROM eps.TgtStop WHERE Status = N'Open' AND ReleasedAtUtc IS NULL AND NOT $script:EpsTgtLiveStopSql")) {
            if (-not $o -or "$($o.RetiredStopId)" -notmatch '^\d{1,18}$') { continue }
            $why = 'closed by itself: this guard is gone (2.1.148)'
            $p = @{ i = [long]$o.RetiredStopId; r = $why } + (New-EpsJournalParameters -Actor 'engine' -Entity 'TgtStop' -Key "$($o.RetiredStopId)" -Action 'Update' -Before ([ordered]@{ scope = "$($o.Scope)"; key = "$($o.ScopeKey)"; kind = "$($o.Kind)"; reason = "$($o.Reason)" } | ConvertTo-Json -Compress) -After ([ordered]@{ released = $true; closedBy = 'engine'; reason = $why } | ConvertTo-Json -Compress))
            $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtStop SET Status = N'Released', ReleasedAtUtc = SYSUTCDATETIME(), ReleasedBy = N'engine', ReleaseReason = @r, ConsumedAtUtc = SYSUTCDATETIME() WHERE StopId = @i AND ReleasedAtUtc IS NULL;
DECLARE @n INT = @@ROWCOUNT;
IF @n = 1 BEGIN $(Get-EpsJournalSql) END
COMMIT;
SELECT @n;
"@)
        }
        if ($n) { & $Log 'Info' "  $n open stop(s) of a guard that is gone closed" }
        $n
    } catch { & $Log 'Warning' "  the stops of guards that are gone could not be closed: $((("$($_.Exception.Message)") -split "`n")[0])"; 0 }
}
# ---- stops (item 9, 37) - PURE ---------------------------------------------------------------------------------------------
function Get-EpsTgtStopLimit {
    <# PURE. The most changes a group takes in a run: the SMALLER of Percent % of its size and Absolute, never below Floor
       (a 3-person Pilot1 stays usable: <= Floor changes never stop by %). #>
    param([int]$Base, [double]$Percent = 10, [int]$Absolute = 50, [int]$Floor = 2)
    $pct = [int][math]::Floor([math]::Max(0, $Base) * $Percent / 100)
    [math]::Max($Floor, [math]::Min($pct, $Absolute))
}

function Test-EpsTgtGroupStop {
    <#
      PURE. One group's decision, called only for a group a policy or an assignment uses. -Adds / -Removes: this run's counts; -Rolling
      @{ Adds; Removes }: applied in the last 24 h; -Carried: planned by the lower rings of the same RingSet. -Actual: members now.
      -Approved @{ Adds; Removes }: a SuperAdmin released this group's stop for up to these counts.
      2.1.148 LIMITS-GONE-1 (owner 2026-12-17: "remove those guards also"): the size of a change and a first fill hold nothing. Two holds are
      left, both against a lock-out: a run that would EMPTY the group (its removals wait, the additions are written) and every change to
      the break-glass group. A large change is an anomaly line: written, said on the run and in the daily Data quality mail, with Undo.
      Returns @{ Stopped; HoldAll; HoldRemovals; Reasons; Anomalies; Base; Kind }.
    #>
    param([int]$Adds, [int]$Removes, [int]$Actual, [ValidateSet('Include', 'Exclude')][string]$Role = 'Include', [bool]$Linked,
          [hashtable]$Rolling = @{}, [hashtable]$Carried = @{}, [hashtable]$Approved = @{}, $Settings = $script:EpsTgtDefaults, [bool]$BreakGlass = $false)
    if ($null -eq $Rolling) { $Rolling = @{} }; if ($null -eq $Carried) { $Carried = @{} }; if ($null -eq $Approved) { $Approved = @{} }
    $reasons = [System.Collections.Generic.List[string]]::new(); $anom = [System.Collections.Generic.List[string]]::new()
    $rem = $Removes + [int]$Rolling.Removes + [int]$Carried.Removes
    $add = $Adds + [int]$Rolling.Adds + [int]$Carried.Adds
    # the group's own baseline: its members before the changes of the last 24 h (a series of small runs is measured against it)
    $base = [math]::Max(0, $Actual + [int]$Rolling.Removes - [int]$Rolling.Adds)
    $ok = { param($n, $a) $null -ne $a -and $n -le [int]$a }
    $kind = 'group'; $all = $false; $remHold = $false
    if ($BreakGlass -and (($Adds -gt 0 -and -not (& $ok $Adds $Approved.Adds)) -or ($Removes -gt 0 -and -not (& $ok $Removes $Approved.Removes)))) {
        $kind = 'BreakGlass'; $all = $true
        $reasons.Add("$Adds addition(s) and $Removes removal(s) in the break-glass group - a wrong change can lock every administrator out, which no undo heals, so every change to it waits for a review")
    }
    $roleTxt = if ($Role -eq 'Exclude') { 'an exclude group a policy uses (the people removed lose their exclusion at once)' } else { 'a group a policy uses (the people removed lose what the policy gives them at once)' }
    # never empty a group a policy uses (review A MEDIUM 2, the owner's approved list "emptying a used group": NO floor - a 2-member
    # CA exclude group emptied takes those people out of their exclusion at once). This function runs for USED groups only; an
    # unused group may be emptied (it heals, nothing uses it)
    if ($Actual -gt 0 -and ($Actual - $Removes + $Adds) -le 0 -and $Removes -gt 0 -and -not (& $ok $Removes $Approved.Removes)) {
        $remHold = $true
        $reasons.Add("the run would remove all $Removes member(s) of $roleTxt and leave it empty. The removals wait for a review")
    }
    # ANOMALIES (12.21): never a hold - written, audited, undo on the run page
    $say = $script:EpsTgtSayAbove
    if (-not $remHold -and $Removes -gt 0 -and $rem -gt (Get-EpsTgtStopLimit -Base $base -Percent $say.Percent -Absolute $say.Count -Floor $say.Floor)) { $anom.Add("$rem of $base member(s) taken out of $roleTxt in 24 h (this run $Removes) - written; Undo on the run page puts them back") }
    $usual = Get-EpsTgtStopLimit -Base $base -Percent $say.Percent -Absolute $(if ($Role -eq 'Exclude') { $say.ExcludeAddCount } else { $say.Count }) -Floor $say.Floor
    if ($base -gt 0 -and $add -gt $usual) { $anom.Add("$add addition(s) to $(if ($Role -eq 'Exclude') { 'an exclude group' } else { 'the group' }) (this run $Adds, last 24 h $([int]$Rolling.Adds), lower rings $([int]$Carried.Adds)) - more than the usual $usual; written and audited, Undo on the run page") }
    if (-not $all -and -not $remHold) { $kind = '' }
    @{ Stopped = ($all -or $remHold); HoldAll = $all; HoldRemovals = ($remHold -and -not $all); Reasons = @($reasons); Anomalies = @($anom); Base = $base; Kind = $(if ($all -or $remHold) { $kind } else { 'group' }) }
}

function Select-EpsTgtBreakGlassSafe {
    <#
      PURE. 2.1.103 GUARDS-NOT-SWITCHES-1 (d): a break-glass account is NEVER taken out of a group a policy excludes (an
      Exclude group, or the break-glass group itself) and NEVER put into an include group (the groups policies target) - by the
      engine's fill, an undo, or an operator's change alike. -BreakGlassIds: object ids (lower case) of the break-glass
      accounts (eps.BreakGlassAccount, Get-EpsTgtMemberBreakGlassIds). -> @{ Adds; Removes; Kept = @(@{ Id; Action; Why }) }
    #>
    # review A (5): -HasIncludeLink - ANY policy includes this group: a break-glass account is never ADDED, even when the group is also excluded somewhere
    param([object[]]$Adds = @(), [object[]]$Removes = @(), [string]$Role = 'Include', [bool]$IsBreakGlassGroup = $false, $BreakGlassIds, [bool]$HasIncludeLink = $false)
    $isBg = { param($x) $id = if ($x -is [string]) { $x } else { "$($x.Id)" }; $BreakGlassIds -and @($BreakGlassIds) -contains "$id".ToLowerInvariant() }
    $kept = [System.Collections.Generic.List[object]]::new()
    $protectsBg = $Role -eq 'Exclude' -or $IsBreakGlassGroup
    $a = @(foreach ($x in @($Adds | Where-Object { $_ })) {
        if ((-not $protectsBg -or $HasIncludeLink) -and (& $isBg $x)) { $kept.Add(@{ Id = $(if ($x -is [string]) { $x } else { "$($x.Id)" }); Action = 'Add'; Why = 'a break-glass account is never put into an include group' }); continue }; $x })
    # 2.1.128 (build (3) review A BLOCKER): an enabled break-glass account with no id from any source ('*unresolved:<key>') - every
    # removal from a protecting group is held this run, said plainly; 2.1.130 (2.1.127-129 review minor): the account's key is NOT in
    # the admin text (Why) - it rides on the kept item (Key) and goes to the run log only
    $unres = @(@($BreakGlassIds) | Where-Object { "$_" -like '*unresolved:*' } | ForEach-Object { "$_".Substring(12) })
    if ($protectsBg -and $unres.Count) {
        foreach ($x in @($Removes | Where-Object { $_ })) { $kept.Add(@{ Id = $(if ($x -is [string]) { $x } else { "$($x.Id)" }); Action = 'Remove'; Why = $(if (-not @($unres | Where-Object { "$_" -notlike 'ad:*' }).Count) { "the synced user of an AD break-glass account could not be read - removals from exclusion groups and the break-glass group wait; tried again on the next run" } else { "a break-glass account could not be found in Entra - removals from exclusion groups and the break-glass group wait: open Get Started > Break-glass accounts and fix the account shown as not in the tenant" }); Key = "$($unres[0])" }) }
        $Removes = @()
    }
    # 2.1.131 BG-REUSE-1 (build (1) review A LOW): '*reused:<id>' - the new user of a reused break-glass sign-in name is HELD (it may be
    # the recreated account): never taken out of a protecting group until someone answers the finding; it is never added as one either
    $reused = @(@($BreakGlassIds) | Where-Object { "$_" -like '[*]reused:*' } | ForEach-Object { "$_".Substring(8).ToLowerInvariant() })
    $r = @(foreach ($x in @($Removes | Where-Object { $_ })) {
        if ($protectsBg -and (& $isBg $x)) { $kept.Add(@{ Id = $(if ($x -is [string]) { $x } else { "$($x.Id)" }); Action = 'Remove'; Why = 'a break-glass account is never taken out of a group a policy excludes' }); continue }
        $xid = if ($x -is [string]) { $x } else { "$($x.Id)" }
        if ($protectsBg -and $reused.Count -and $reused -contains "$xid".ToLowerInvariant()) { $kept.Add(@{ Id = $xid; Action = 'Remove'; Why = 'this user now has the sign-in name of a break-glass account - it is not taken out of a group a policy excludes until the finding on Tamper Detection is answered' }); continue }
        $x })
    @{ Adds = $a; Removes = $r; Kept = @($kept) }
}

function Get-EpsTgtMemberBreakGlassIds {
    # the object ids (lower case) of the enabled break-glass accounts - the column the Conditional Access code reads
    # (eps.BreakGlassAccount.ObjectId), plus a synced user whose user principal name is a break-glass account's. A read that
    # fails THROWS: the snapshot (and so the whole run) then writes nothing (fail closed).
    # 2.1.128 BG-ID-STORE-1 v2: every enabled account (Entra, and an AD one by its synced user - build (3) review A MEDIUM) is ALSO
    # read live (Resolve-EpsBreakGlassAccountLive) - the guard holds the UNION of the stored id, the live id and the user principal
    # name match; an account that cannot be read ('error') THROWS, so the write is refused.
    # 2.1.131 BG-REUSE-1 (corrects the 2.1.128 text above, which trusted the live id over the stored one): the STORED id is the
    # break-glass account. When the name now answers with ANOTHER id (reused, or deleted and made again) the resolver returns the
    # stored id only, and the name match is left out - the new user is never a break-glass account until a SuperAdmin picks "Use
    # the new account instead" on the tamper finding.
    # build (3) review A BLOCKER (a 404 clears the stored id, and then the guard had NO id for a configured account): an enabled
    # account with NO id from any source adds the marker '*unresolved:<account key>' - Select-EpsTgtBreakGlassSafe then holds
    # EVERY removal from a protecting group (Exclude / break-glass) for that run, the same on every path.
    # build (3) review A LOW: no resolver loaded = THROW (fail closed), never the stored ids alone.
    # build (4) review B BLOCKER: the hold is ONLY for an Entra account with no id from any source, or an AD account whose synced
    # user exists but cannot be read; an AD account with no synced Entra user (the normal case - it is excluded from Entra Connect)
    # adds nothing and holds nothing: it cannot be in an Entra group.
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Objects = @())
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT UserPrincipalName, CONVERT(NVARCHAR(40), ObjectId) AS ObjectId, Directory, Sid FROM eps.BreakGlassAccount WHERE Enabled = 1')
    if ($rows.Count -and -not (Get-Command Resolve-EpsBreakGlassAccountLive -ErrorAction SilentlyContinue)) { throw 'the break-glass accounts cannot be read live here (Resolve-EpsBreakGlassAccountLive is not loaded) - no membership change' }
    $byUpn = @{}
    foreach ($o in @($Objects)) { if ("$($o.Type)" -ne 'user' -or -not $o.Attr) { continue }; $u = "$($o.Attr['userPrincipalName'])"; if ($u) { $byUpn[$u.ToLowerInvariant()] = "$($o.Id)".ToLowerInvariant() } }
    foreach ($r in $rows) {
        $upn = if ($r.UserPrincipalName -is [string]) { "$($r.UserPrincipalName)".Trim() } else { '' }
        $mine = [System.Collections.Generic.List[string]]::new()
        if ($r.ObjectId -is [string] -and $r.ObjectId) { $mine.Add("$($r.ObjectId)".ToLowerInvariant()) }
        $x = $null
        if ($upn) {
            $x = Resolve-EpsBreakGlassAccountLive -ConnectionString $ConnectionString -UserPrincipalName $upn -StoredId $(if ($r.ObjectId -is [string]) { "$($r.ObjectId)" } else { '' })
            # build (4) review B BLOCKER: an AD break-glass account is normally NOT synced to Entra (DESIGN: excluded from Entra Connect) -
            # no synced user = it cannot be in an Entra group: nothing added, nothing held. Its synced user that cannot be read = held.
            $isAd = "$($r.Directory)" -eq 'AD'
            if ($x.State -eq 'error' -and -not $isAd) { throw "a break-glass account could not be read live ($($x.Message))" }
            if ($x.Id) { $mine.Add("$($x.Id)".ToLowerInvariant()) }
        }
        # the user of the run whose name is this account's - 2.1.131 BG-REUSE-1: NOT when that name now belongs to another user
        # (reused / kept): the stored id stays the break-glass account and the new user is never protected, tagged or excluded as one
        $reusedName = $x -and "$($x.State)" -in 'reused', 'kept'
        if ($upn -and -not $reusedName -and $byUpn.ContainsKey($upn.ToLowerInvariant())) { $mine.Add($byUpn[$upn.ToLowerInvariant()]) }
        # 2.1.131 build (1) review A LOW: the new user is held under its own marker '*reused:<id>' - it may BE the recreated account, so it
        # is never taken out of an exclusion or the break-glass group, never disabled as stale, its break-glass value never taken away
        # (the 2.1.128 rule) - and never GIVEN anything as a break-glass account (the tag job ignores the marker) until someone answers
        # build (2) review B BLOCKER: only while the finding is OPEN ('reused') - after "Keep the stored account" ('kept') the new user is
        # treated as any other user (still never a break-glass account: the name match stays out above)
        if ("$($x.State)" -eq 'reused' -and "$($x.NewId)") { [void]$ids.Add("*reused:$("$($x.NewId)".ToLowerInvariant())") }
        # 2.1.130 (2.1.129 review minor): an AD account with a stored SID - its synced Entra user is ALSO looked up by
        # onPremisesSecurityIdentifier (a synced user under another user principal name is caught by its SID); none = nothing
        # added, a lookup that fails = held (as a synced user that cannot be read)
        $sidFail = $false
        $sid = if ($r.PSObject.Properties['Sid'] -and $r.Sid -is [string]) { "$($r.Sid)".Trim() } else { '' }
        if ("$($r.Directory)" -eq 'AD' -and $sid -match '^S-1-[0-9-]{5,180}$') {
            try { foreach ($su in @((Invoke-EpsGraph -Path "users?`$filter=onPremisesSecurityIdentifier eq '$sid'&`$select=id").value)) { if ("$($su.id)") { $mine.Add("$($su.id)".ToLowerInvariant()) } } }
            catch { $sidFail = $true }
        }
        foreach ($i in $mine) { [void]$ids.Add($i) }
        # the hold: an ENTRA account with no id from any source, or an AD account whose synced user exists but could not be read
        $holdThis = if ("$($r.Directory)" -eq 'AD') { ($upn -and $x -and $x.State -eq 'error') -or $sidFail } else { -not $mine.Count }
        # 2.1.130 build (1) review B: an AD account whose synced user could not be read (by name or by SID) is marked
        # '*unresolved:ad:<key>' - still an unresolved marker (every consumer holds on it), with its own text: it was not "not found"
        if ($holdThis) { [void]$ids.Add("*unresolved:$(if ("$($r.Directory)" -eq 'AD') { 'ad:' })$(if ($upn -and (Get-Command Get-EpsBreakGlassUpnKey -ErrorAction SilentlyContinue)) { Get-EpsBreakGlassUpnKey $upn } else { 'unknown' })") }
    }
    , @($ids)
}

# ---- expected sets: cumulative RingSets in ring order, fail closed (items 1, 8, 41) - PURE ------------------------------
function Get-EpsTgtRing {
    # PURE. A lifecycle -> its ring number (Pilot1 1 .. Prod 4); unknown = 4 (Prod)
    param([string]$Lifecycle)
    $r = $script:EpsTgtRingOrder["$Lifecycle"]; if ($r) { $r } else { 4 }
}

function Get-EpsTgtRingKey {
    # PURE. The RingSet a group belongs to: its own RingKey, else its name with the lifecycle token taken out
    param($Group)
    if ($Group.RingKey) { return "$($Group.RingKey)" }
    "$($Group.PackageId)|" + ("$($Group.Name)" -replace '(?i)([-_])(Pilot[123]?|Prod)(?=[-_]|$)', '')
}

function Invoke-EpsTgtEvaluate {
    # one object against one definition -> $true / $false / $null (Unavailable). CORE's Test-EpsTgtMember decides; any
    # answer that is not a clear yes / no is Unavailable (item 8: never "not a member")
    # 2.1.99 (the membership evaluation fix): -Filter = the group's tree as the snapshot built it (Get-EpsTgtMembershipSnapshot:
    # the CONTENT definition at the group's stage, or its live rule as written) and an object that carries Attr (eps.TgtObject's
    # attributes, Get-EpsTgtScopeObjects) is evaluated on those ATTRIBUTES - never on its id / type wrapper
    param($Definition, $Object, [scriptblock]$Evaluate, $Filter)
    try {
        $att = if ($Object -is [System.Collections.IDictionary] -and $Object.Contains('Attr')) { $Object['Attr'] } else { $Object }
        $r = if ($Evaluate) { & $Evaluate $Definition $Object } elseif ($Filter) { Test-EpsTgtMember -Filter $Filter -Object $att } else { Test-EpsTgtMember -Definition $Definition -Object $att }
        if ($r -is [bool]) { return $r }
        if ($r -is [System.Collections.IDictionary] -or $r -is [pscustomobject]) { if ($r.Unavailable) { return $null }; if ($r.Member -is [bool]) { return $r.Member } }
        $null
    } catch { $null }
}

$script:EpsTgtNoFilterWhy = 'the definition expects nobody by attributes - set the group to Manual (or give the definition a rule)'
function Test-EpsTgtNoFilterAuto {
    # PURE (2.1.99, engine review 1). $true = a group the snapshot built (FilterReady) that is ready with NO filter, is
    # Assigned and runs in an Auto mode (AutoEnforce / AutoReport / AutoAllowManual): it must never plan adds or removes
    param($Group)
    if (-not ($Group -is [System.Collections.IDictionary] -and $Group.Contains('FilterReady'))) { return $false }
    [bool]($Group.FilterReady -and -not $Group.Filter -and "$($Group.GroupType)" -eq 'Assigned' -and "$($Group.Mode)" -like 'Auto*')
}

# ---- 2.1.111 review A: what "used" can read --------------------------------------------------------------------------------
# an IntuneAssign request keeps its groups in RequestJson.add (target.groupId or groupId) with ToObjectId NULL
# review A re-check (HIGH 1): the request JSON stores GroupId (capital G - EPS-TgtWebBridge builds @{ GroupId; Role }); SQL Server JSON paths
# are case-sensitive, so all three spellings are read
$script:EpsTgtSwitchedToSql = @"
SELECT DISTINCT CONVERT(NVARCHAR(40), ToObjectId) AS G FROM eps.TgtSwitch WHERE ToObjectId IS NOT NULL AND Status <> N'Refused' AND RequestedAtUtc > DATEADD(day, -2, SYSUTCDATETIME())
UNION
SELECT DISTINCT COALESCE(a.g1, a.g2, a.g3) AS G FROM eps.TgtSwitch s CROSS APPLY OPENJSON(s.RequestJson, '`$.add') WITH (g1 NVARCHAR(40) '`$.target.groupId', g2 NVARCHAR(40) '`$.groupId', g3 NVARCHAR(40) '`$.GroupId') AS a
WHERE s.Kind = N'IntuneAssign' AND s.Status <> N'Refused' AND s.RequestedAtUtc > DATEADD(day, -2, SYSUTCDATETIME()) AND ISJSON(s.RequestJson) = 1 AND COALESCE(a.g1, a.g2, a.g3) IS NOT NULL
"@
function Get-EpsTgtLinkParts {
    # PURE. The sync parts the links come from: 'ca' and one 'intune.<type>' per Intune object type the sync reads (EPS-TgtSync.ps1)
    # 2.1.114 (the root cause on internal): Get-Variable -ValueOnly hands the ARRAY over as ONE object, so the old
    # pipeline made ONE part 'intune.configurationPolicy deviceConfiguration ...' that no sync row ever matched - the links were
    # never trusted and EVERY group counted as used (2.1.111's "unused groups fill without a stop" never applied). Each part is
    # now taken one by one (a nested array is flattened)
    $ip = Get-Variable -Name EpsTgtIntuneParts -Scope Script -ValueOnly -ErrorAction SilentlyContinue
    $names = [System.Collections.Generic.List[string]]::new(); $names.Add('ca')
    foreach ($x in @($ip)) { foreach ($y in @($x)) { if ($y -is [System.Collections.IDictionary] -and "$($y['Part'])") { $names.Add("intune.$($y['Part'])") } } }
    , @($names | Select-Object -Unique)
}
function Test-EpsTgtLinksTrusted {
    <# review A (HIGH 1, MEDIUM 2): $true only when EVERY link part (Get-EpsTgtLinkParts) last read OK within 24 h - else no group
       counts as unused (fail closed). Without the sync's list (an Intune part list not loaded) = not trusted. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Parts = (Get-EpsTgtLinkParts))
    try {
        if (@($Parts).Count -lt 2) { return $false }
        $ok = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = (ConvertTo-Json -InputObject @($Parts) -Compress) } -Query "SELECT COUNT(DISTINCT Part) FROM eps.TgtSyncState WHERE Part IN (SELECT value FROM OPENJSON(@p)) AND Result = N'ok' AND LastRunUtc > DATEADD(hour, -24, SYSUTCDATETIME())")
        $ok -eq @($Parts | Select-Object -Unique).Count
    } catch { $false }
}
function Test-EpsTgtAlwaysInUse {
    # PURE (review A MEDIUM 3): a group the links cannot show the use of - a role-assignable group, or an SSPR group (the
    # authentication methods / SSPR policies target it) - always counts as in use
    param([string]$Name, [bool]$RoleAssignable)
    $RoleAssignable -or "$Name" -match '(?i)(^|[-_])SSPR[-_]'   # 2.1.146: under any chosen prefix
}
function Test-EpsTgtNestedGroup {
    <# review A (MEDIUM 3): $true when the group is itself a member of another group (it then reaches what that group reaches) -
       the stored member snapshot first, else one live read of its memberOf. A read that fails = $true (fail closed). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    try {
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $GroupObjectId } -Query 'SELECT COUNT(*) FROM eps.TgtMemberSnap WHERE MemberId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)') -gt 0) { return $true }
        @(Invoke-EpsGraph -Path "groups/$GroupObjectId/memberOf?`$select=id" -All | Where-Object { $_ -and "$($_.id)" }).Count -gt 0
    } catch { $true }
}
function Test-EpsTgtUnusedNow {
    <# ENGINE, SQL READ + one Graph read. One group by the rule of the membership run's snapshot (InUse), read now: $true only when every link
       read is fresh and nothing uses it. -Protection: Get-EpsTgtGroupProtection. Unknown or unreadable = $false (counts as used). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, $Protection)
    try {
        if (-not $Protection -or $Protection.Error -or $Protection.BreakGlass -or $Protection.Exclude -or @($Protection.LinkRoles | Where-Object { $_ }).Count -or -not (Test-EpsTgtLinksTrusted -ConnectionString $ConnectionString)) { return $false }
        if (@(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsTgtSwitchedToSql | ForEach-Object { "$($_.G)" }) -contains $GroupObjectId) { return $false }
        $g = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT DisplayName AS UnusedName, RoleAssignable FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)' | Where-Object { $_ -and $_.UnusedName })[0]
        [bool]($g -and -not (Test-EpsTgtAlwaysInUse -Name "$($g.UnusedName)" -RoleAssignable ($g.RoleAssignable -eq $true)) -and -not (Test-EpsTgtNestedGroup -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId))
    } catch { $false }
}
$script:EpsTgtSnapFreshMinutes = 65   # review B4: "read within the last run" - the hourly membership run and a margin
function Get-EpsTgtFreshMemberSnaps {
    <# SQL READ (2.1.150 review B4). The Assigned groups whose stored member list (eps.TgtMemberSnap) can stand for a live list now: the list is whole (its
       length = the group's count, no group inside it) and the group-delta batch that holds the group read OK within EpsTgtSnapFreshMinutes. -> a set of
       lower-case ids; a read that fails = an empty set (every group read live, as before) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Minutes = $script:EpsTgtSnapFreshMinutes)
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    try {
        # a break-glass group is ALWAYS read live (coordinator, after the reviews): a hand change to the list-filled group is found and put back on the next run
        $bgw = if (Get-Command Get-EpsBreakGlassGroupSql -ErrorAction SilentlyContinue) { "AND NOT EXISTS (SELECT 1 FROM eps.TgtGroupSnap b WHERE b.ObjectId = g.ObjectId AND $(Get-EpsBreakGlassGroupSql -ConnectionString $ConnectionString))" } else { 'AND 1 = 0' }
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ w = $Minutes } -Query @"
SELECT CONVERT(NVARCHAR(40), g.ObjectId) AS FreshId FROM eps.TgtGroupSnap g
WHERE g.GroupType = N'Assigned' AND g.MemberCount IS NOT NULL $bgw
  AND g.MemberCount = (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId)
  AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId AND m.MemberType = N'group')
  AND EXISTS (SELECT 1 FROM eps.TgtDeltaLink d CROSS APPLY OPENJSON(CASE WHEN ISJSON(d.Members) = 1 THEN d.Members END) j
              WHERE d.Resource LIKE N'groups:%' AND d.LastResult = N'ok' AND d.LastDeltaUtc >= DATEADD(minute, -@w, SYSUTCDATETIME()) AND TRY_CONVERT(UNIQUEIDENTIFIER, j.value) = g.ObjectId)
"@)) { if ($r.FreshId -is [string] -and $r.FreshId) { [void]$set.Add("$($r.FreshId)".ToLowerInvariant()) } }
    } catch { $set.Clear() }
    , $set
}
function Test-EpsTgtScopedFillKeeps {
    <# PURE (2.1.150 review B4). Does the scoped fill (after tagging) take this group? A group something uses (a link, a switch to it in the last 2 days, a
       role-assignable or SSPR group, or links that are not trusted) - yes; else only an EPS-assigned group (one EPS made from a definition) of a package whose
       chosen mode is EPS-assigned. A group left out waits for the hourly run, and costs no memberOf read #>
    param([Parameter(Mandatory)]$Row, [bool]$LinksTrusted, [object[]]$Links = @(), [string[]]$SwitchedTo = @(), [hashtable]$AssignedMode = @{})
    $gid = "$($Row.ObjectId)".ToLowerInvariant()
    if (-not $LinksTrusted -or @($Links | Where-Object { $_ }).Count -or @($SwitchedTo) -contains $gid -or (Test-EpsTgtAlwaysInUse -Name "$($Row.DisplayName)" -RoleAssignable ($Row.RoleAssignable -eq $true))) { return $true }
    [bool]($Row.DefinitionId -is [string] -and "$($Row.DefinitionId)" -and "$($Row.GroupType)" -eq 'Assigned' -and $AssignedMode["$($Row.PackageId)"] -eq $true)
}
function Test-EpsTgtGroupInUse {
    <# PURE (2.1.111 GUARD-WHERE-IT-MATTERS-1). $false ONLY when the snapshot says so (InUse = $false: no CA include / exclude,
       no Intune assignment, no recent switch to it, and the CA read is good) and the group has no link - the break-glass group too
       (owner 2026-12-09). Anything else - no InUse key (an older or hand-made snapshot), a link - is in use (fail closed). #>
    param($Group)
    if (-not ($Group -is [System.Collections.IDictionary] -and $Group.Contains('InUse'))) { return $true }
    if ($Group.InUse -ne $false) { return $true }
    # owner 2026-12-09 (the break-glass twins): an unused break-glass group cannot lock anyone out - its review applies again the
    # moment a policy uses it (a link). Break-glass ACCOUNTS stay protected by guard (d) in every group, used or not
    if (@($Group.Links | Where-Object { $_ }).Count) { return $true }
    $false
}

function Get-EpsTgtOwnSets {
    <#
      PURE (with the evaluator). The objects each group's OWN definition selects, for one partition of the objects
      (-Partition i of -Partitions n by a stable hash of the id; partitions only READ and EVALUATE, item 41 b).
      Returns @{ <groupObjectId> = @{ Members = HashSet (id); Types = @{ id = type }; Unavailable = $false; Why; Unknown = HashSet (id); UnknownWhy } }.
      gate round 4 (reviewer A, MEDIUM): an OBJECT that cannot be evaluated (a value the rule reads is not available, e.g. a device whose
      physicalIds could not be read) is UNKNOWN for that group - never a member, never "not a member": Get-EpsTgtPlan neither adds nor
      removes it (kept as it is) and counts it; the rest of the group is still written. A group whose FILTER cannot be made stays
      Unavailable as a whole (fail closed).
    #>
    param([object[]]$Groups = @(), [object[]]$Objects = @(), [scriptblock]$Evaluate, [int]$Partition = 0, [int]$Partitions = 1)
    $out = @{}
    $isList = { param($g) $g -is [System.Collections.IDictionary] -and $g.Contains('ListFill') -and $null -ne $g.ListFill }
    foreach ($g in $Groups) {
        $out["$($g.ObjectId)"] = @{ Members = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Types = @{}; Unavailable = $false; Why = $null; Unknown = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); UnknownWhy = $null }
        # 2.1.150 BG-LIST-FILL-1: a break-glass group under EPS-assigned - its set is the break-glass LIST (by object id), never a rule or a tag.
        # A list that cannot be read, or has no account with an id, writes nothing (a group a policy uses is never emptied)
        if (& $isList $g) {
            $lf = $g.ListFill; $set = $out["$($g.ObjectId)"]
            if (-not $lf.Ok) { $set.Unavailable = $true; $set.Why = "the break-glass list could not be read ($($lf.Error)) - nothing is written to this group" }
            elseif (-not @($lf.Ids | Where-Object { $_ }).Count) { $set.Unavailable = $true; $set.Why = "the break-glass list has no account for this group$(if ([int]$lf.NoId) { " with an id in Entra ($([int]$lf.NoId) listed account(s) were not found)" }) - nothing is written, the group is never emptied" }
            else { foreach ($i in @($lf.Ids | Where-Object { $_ })) { [void]$set.Members.Add("$i"); $set.Types["$i".ToLowerInvariant()] = 'user' } }
            if (@($lf.NotResolved).Count) { $set.UnknownWhy = "not put in (its synced Entra user is not known): $(@($lf.NotResolved) -join '; ')" }   # review A2: said, nothing written for those
            continue
        }
        # 2.1.99: a group whose filter could not be made is unavailable even when no object is in this partition (fail closed)
        if (-not $Evaluate -and $g -is [System.Collections.IDictionary] -and $g.Contains('FilterReady') -and -not $g.FilterReady) { $out["$($g.ObjectId)"].Unavailable = $true; $out["$($g.ObjectId)"].Why = "$($g.FilterWhy)" }
        # 2.1.99 (engine review 1, fail closed): a built Assigned group with NO filter (the definition expects nobody by
        # attributes - basis none, or a hand-picked group) in an Auto mode would get an EMPTY expected set and every member
        # planned for removal: it is unavailable instead (nothing added or removed), with the reason the operator acts on
        elseif (-not $Evaluate -and (Test-EpsTgtNoFilterAuto -Group $g)) { $out["$($g.ObjectId)"].Unavailable = $true; $out["$($g.ObjectId)"].Why = $script:EpsTgtNoFilterWhy }
    }
    foreach ($o in $Objects) {
        if ($Partitions -gt 1) { $h = 0; foreach ($ch in "$($o.Id)".ToLowerInvariant().ToCharArray()) { $h = ($h * 31 + [int]$ch) % 1000003 }; if (($h % $Partitions) -ne $Partition) { continue } }
        foreach ($g in $Groups) {
            if (& $isList $g) { continue }   # 2.1.150: the list's group is never evaluated over the users' tags
            $set = $out["$($g.ObjectId)"]; if ($set.Unavailable) { continue }
            $tgt = "$($g.Target)"
            if ($tgt -eq 'User' -and "$($o.Type)" -ne 'user') { continue }
            if ($tgt -eq 'Device' -and "$($o.Type)" -ne 'device') { continue }
            # 2.1.99: a group the snapshot built carries its filter (FilterReady): no stage / unreadable rule = fail closed for the
            # group; no filter (a hand-picked group) = nobody expected by attributes; else the filter on the object's attributes
            $built = -not $Evaluate -and $g -is [System.Collections.IDictionary] -and $g.Contains('FilterReady')
            if ($built -and -not $g.FilterReady) { $set.Unavailable = $true; $set.Why = "$($g.FilterWhy)"; continue }
            $hit = if ($built -and -not $g.Filter) { $false } elseif ($built) { Invoke-EpsTgtEvaluate -Filter $g.Filter -Object $o } else { Invoke-EpsTgtEvaluate -Definition $g.Definition -Object $o -Evaluate $Evaluate }
            if ($null -eq $hit) { [void]$set.Unknown.Add("$($o.Id)"); if (-not $set.UnknownWhy) { $set.UnknownWhy = "$($o.Type) $($o.Id) could not be evaluated (a value the rule reads is not available)" }; continue }
            if ($hit) { [void]$set.Members.Add("$($o.Id)"); $set.Types["$($o.Id)".ToLowerInvariant()] = "$($o.Type)" }
        }
    }
    $out
}

function Merge-EpsTgtOwnSets {
    # PURE. The partitions' own sets merged per group (Unavailable in ANY partition = Unavailable)
    param([object[]]$Parts = @())
    $out = @{}
    foreach ($p in $Parts) {
        foreach ($k in $p.Keys) {
            if (-not $out.ContainsKey($k)) { $out[$k] = @{ Members = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Types = @{}; Unavailable = $false; Why = $null; Unknown = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); UnknownWhy = $null } }
            foreach ($m in $p[$k].Members) { [void]$out[$k].Members.Add($m) }
            foreach ($t in $p[$k].Types.Keys) { $out[$k].Types[$t] = $p[$k].Types[$t] }
            if ($p[$k].Unavailable) { $out[$k].Unavailable = $true; if (-not $out[$k].Why) { $out[$k].Why = $p[$k].Why } }
            foreach ($u in @($p[$k].Unknown)) { if ($u) { [void]$out[$k].Unknown.Add($u) } }; if (-not $out[$k].UnknownWhy) { $out[$k].UnknownWhy = $p[$k].UnknownWhy }
        }
    }
    $out
}

function Get-EpsTgtPlan {
    <#
      THE PREVIEW (pure; the engine and the GUI's "preview" both use it). -Snapshot @{
          Groups  = @( @{ ObjectId; Name; PackageId; DefinitionId; Definition; Lifecycle; RingKey; Target (User|Device|Mixed);
                          GroupType (Assigned|Dynamic); Mode; Role (Include|Exclude); Members = @(@{ Id; Type });
                          Links = @(@{ Kind (CA|Intune); Role }); RoleAssignable; RestrictedAu; PimManaged; IsBreakGlass } )
          Objects = @( @{ Id; Type (user|device); Name; <attributes the evaluator reads> } )
          Ledger  = @{ <groupObjectId> = @(member ids EPS added) }
          Rolling = @{ <groupObjectId> = @{ Adds; Removes } }      # applied in the last 24 h
          Approved = @{ <groupObjectId> = @{ Adds; Removes } }     # released group stops
          OpenStops = @{ Groups = @(objectId, lower case); Packages = @(packageId) }   # stops not released: they hold the group
          OwnSets = (optional) Get-EpsTgtOwnSets / Merge-EpsTgtOwnSets output, else evaluated here (partitioned above PartitionAbove)
          BreakGlassIds = (2.1.103) @(object ids of the break-glass accounts) - guard (d): never out of an exclusion, never into an include group
          Written = (2.1.103) @(group ids, lower case, EPS wrote before) - guard (c): a group not in it is a FIRST FILL (held until released once) }
      RingSets in ring order (item 1): ring k's expected set = the union of rings 1..k's own sets (cumulative); a ring that
      is Unavailable, read-only or stopped blocks every higher ring of its set. Returns the plans, one per group, in ring order.
    #>
    param([Parameter(Mandatory)][hashtable]$Snapshot, [scriptblock]$Evaluate, $Settings = (Get-EpsTgtMembershipSettings), [switch]$NoStops,
          # 2.1.117 (review D M1): -Watch @{ <groupObjectId> = @(member ids) } - the hand-picks past their end date; each plan gets PickInScope =
          # those of them the group's rules (with its lower rings) want in it - the expiry never takes out a member the rules keep
          [hashtable]$Watch = @{},
          # 2.1.150 the scoped fill: -Only = the object ids (lower case) this run may add or remove - every other object is left as it is,
          # and the stops are measured on these changes against the group's real size (Group.ActualCount)
          [System.Collections.Generic.HashSet[string]]$Only)
    $groups = @($Snapshot.Groups | Where-Object { $_ })
    $own = $Snapshot.OwnSets
    if (-not $own) {
        $n = @($Snapshot.Objects).Count
        $parts = if ($n -gt [int]$Settings.PartitionAbove) { [math]::Max(2, [int]$Settings.Partitions) } else { 1 }
        $own = Merge-EpsTgtOwnSets -Parts @(for ($i = 0; $i -lt $parts; $i++) { Get-EpsTgtOwnSets -Groups $groups -Objects @($Snapshot.Objects) -Evaluate $Evaluate -Partition $i -Partitions $parts })
    }
    $plans = [System.Collections.Generic.List[object]]::new()
    foreach ($set in @($groups | Group-Object { Get-EpsTgtRingKey $_ })) {
        $ordered = @($set.Group | Sort-Object { Get-EpsTgtRing "$($_.Lifecycle)" }, { "$($_.GroupType)" })
        $cum = @{}                                       # group type -> cumulative expected ids
        $unk = @{}                                       # group type -> the objects a ring up to this one could not evaluate (gate round 4)
        $cumTypes = @{}
        $blocked = @{}                                   # group type -> the reason higher rings are blocked
        $carried = @{}                                   # group type -> @{ Adds; Removes } planned by lower rings
        foreach ($g in $ordered) {
            $gt = "$($g.GroupType)"; $gid = "$($g.ObjectId)"
            if (-not $cum.ContainsKey($gt)) { $cum[$gt] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $unk[$gt] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $carried[$gt] = @{ Adds = 0; Removes = 0 } }
            $mine = $own[$gid]
            $p = [ordered]@{ GroupObjectId = $gid; Name = "$($g.Name)"; PackageId = "$($g.PackageId)"; DefinitionId = "$($g.DefinitionId)"; RingKey = $set.Name; Ring = (Get-EpsTgtRing "$($g.Lifecycle)")
                # review M item 4: the protection follows the group's LINKS - ANY Exclude link (CA or Intune) = the exclude rules,
                # whatever its name says (the name's role still counts: the stricter wins)
                Lifecycle = "$($g.Lifecycle)"; GroupType = $gt; Mode = $(if ("$($g.Mode)" -in $script:EpsTgtModes) { "$($g.Mode)" } else { 'Manual' }); Role = $(if ("$($g.Role)" -eq 'Exclude' -or @($g.Links | Where-Object { $_ -and "$($_.Role)" -eq 'Exclude' }).Count) { 'Exclude' } else { 'Include' })
                BreakGlass = [bool]$g.IsBreakGlass; HeldByStop = $false; Protected = @(); StopKind = ''
                HeldRemoves = @(); RaiseStop = $false; Anomalies = @()   # 2.1.114 GUARD-HEALS-1: the held removals, a removal stop to raise, the anomaly lines
                Linked = [bool]@($g.Links).Where({ $_ }).Count; ExpectedCount = 0; ActualCount = $(if ($null -ne $g.ActualCount) { [int]$g.ActualCount } else { @($g.Members).Count })
                # 2.1.111 GUARD-WHERE-IT-MATTERS-1 (owner 2026-12-09: "there is simple too many blocking that kills the product"):
                # a group used by NO CA policy and NO Intune assignment is filled with no stop. Only the snapshot says "not in use"
                # (Get-EpsTgtMembershipSnapshot, InUse = $false); a group without InUse, with a link, or the break-glass group is in use
                InUse = (Test-EpsTgtGroupInUse -Group $g)
                Adds = @(); Removes = @(); Unmanaged = @(); Accepted = @(); Missing = @(); Undecided = 0; Status = 'ok'; Reasons = [System.Collections.Generic.List[string]]::new(); Stop = $null }
            # 2.1.150 BG-LIST-FILL-1: a break-glass group filled from the list - every member not on the list goes (whoever added it), every
            # listed account comes in; a hand change is named (HandAdded / HandRemoved) for the alert. No safety stop: the list is the source
            $lf = $g -is [System.Collections.IDictionary] -and $g.Contains('ListFill') -and $null -ne $g.ListFill
            $p.ListFill = [bool]$lf; $p.HandAdded = @(); $p.HandRemoved = @(); $p.ListNoId = 0
            if ($lf) { $p.Mode = 'AutoEnforce'; $p.BreakGlass = $true; $p.ListNoId = [int]$g.ListFill.NoId; $p.ListNotResolved = @($g.ListFill.NotResolved | Where-Object { $_ })
                # review A2: an AD break-glass account whose synced Entra user is not known is named on the run, and nothing is written for it
                if ($p.ListNotResolved.Count) { $p.Reasons.Add("not put in from the break-glass list (its synced Entra user is not known): $($p.ListNotResolved -join '; ')") } }
            if (-not $mine -or $mine.Unavailable) {
                $p.Status = 'unavailable'; $p.Reasons.Add("fail closed: $(if ($mine) { $mine.Why } else { 'no evaluation for this group' }) - nothing is written to this group or to the higher rings")
                $blocked[$gt] = "ring $($p.Ring) ($($p.Name)) could not be evaluated"; $plans.Add($p); continue
            }
            foreach ($m in $mine.Members) { [void]$cum[$gt].Add($m) }; foreach ($t in $mine.Types.Keys) { $cumTypes[$t] = $mine.Types[$t] }
            $exp = $cum[$gt]; $p.ExpectedCount = $exp.Count
            $actual = @{}; foreach ($m in @($g.Members)) { if ($m) { $actual["$($m.Id)".ToLowerInvariant()] = "$($m.Type)" } }
            $ledger = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($l in @($Snapshot.Ledger[$gid])) { if ($l) { [void]$ledger.Add("$l") } }
            # gate round 4 (reviewer A, MEDIUM): an object this ring (or a lower one of its set) could not evaluate and that is not an
            # expected member is UNKNOWN here: never added, never removed (kept as it is), counted - the other members are still written
            foreach ($u in @($mine.Unknown)) { if ($u) { [void]$unk[$gt].Add("$u") } }
            # 2.1.117 review D M1: the hand-picks past their end date the rules still want here (or cannot judge: fail closed) are kept
            $p.PickInScope = @(if ($Watch -and $Watch.ContainsKey($gid)) { @($Watch[$gid]) | Where-Object { $exp.Contains("$_") -or $unk[$gt].Contains("$_") } })
            # 2.1.117 review D (2nd): a lower ring of this set could not be evaluated - the cumulative set misses its members, so the
            # expiry cannot tell which picks the rules keep (PickBlocked; a Manual group never gets the status 'blocked' itself)
            $p.PickBlocked = $blocked.ContainsKey($gt)
            $add = @(foreach ($e in $exp) { if (-not $actual.ContainsKey("$e".ToLowerInvariant())) { @{ Id = "$e"; Type = $cumTypes["$e".ToLowerInvariant()] } } })
            $extra = @(foreach ($k in $actual.Keys) { if (-not $exp.Contains($k) -and -not $unk[$gt].Contains($k)) { @{ Id = $k; Type = $actual[$k] } } })
            if ($Only) { $add = @($add | Where-Object { $Only.Contains("$($_.Id)".ToLowerInvariant()) }); $extra = @($extra | Where-Object { $Only.Contains("$($_.Id)".ToLowerInvariant()) }) }
            $p.Undecided = @($unk[$gt] | Where-Object { -not $exp.Contains($_) }).Count
            if ($p.Undecided) { $p.Reasons.Add("$($p.Undecided) object(s) could not be evaluated ($($mine.UnknownWhy)) - left as they are: not added, not removed") }
            if ($lf) {
                # added by hand = a member EPS never added (the ledger) that is not on the list; removed by hand = a listed account that is not in the
                # group although EPS added it or it was there at the last read (eps.TgtMemberSnap) - a new listed account is simply added
                $prev = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($x in @($g.PrevMembers)) { if ($x) { [void]$prev.Add("$x") } }
                $p.HandAdded = @($extra | Where-Object { -not $ledger.Contains("$($_.Id)") } | ForEach-Object { "$($_.Id)".ToLowerInvariant() })
                $p.HandRemoved = @($add | Where-Object { $ledger.Contains("$($_.Id)") -or $prev.Contains("$($_.Id)") } | ForEach-Object { "$($_.Id)".ToLowerInvariant() })
                $p.Reasons.Add('filled only from the break-glass list (Get Started > Break-glass accounts): a member not on the list is removed, whoever added it')
                if ($p.ListNoId) { $p.Reasons.Add("$($p.ListNoId) listed account(s) have no id in Entra (deleted, or not found yet) - left out of this group") }
            }
            if ($gt -ne 'Assigned') { $p.Status = 'report'; $p.Missing = $add; $p.Unmanaged = $extra; $p.Reasons.Add('an Entra dynamic group is Entra''s: expected members are shown for information, never written'); $plans.Add($p); continue }
            # item 14 / 12: a CA-linked group never mixes users and devices
            $types = @(@($add + $extra) | ForEach-Object { "$($_.Type)" } | Where-Object { $_ -in 'user', 'device' }) + @($actual.Values | Where-Object { $_ -in 'user', 'device' }) + @($g.ExistingTypes | Where-Object { $_ -in 'user', 'device' })
            if (@($g.Links | Where-Object { "$($_.Kind)" -eq 'CA' }).Count -and @($types | Select-Object -Unique).Count -gt 1) { $p.Status = 'refused'; $p.Reasons.Add('users and devices in one group linked to Conditional Access - refused'); $blocked[$gt] = "ring $($p.Ring) was refused"; $plans.Add($p); continue }
            switch ($p.Mode) {
                'AutoEnforce'     { $p.Adds = $add; $p.Removes = @($extra | Where-Object { $_.Type -ne 'group' }); $p.Unmanaged = @($extra | Where-Object { $_.Type -eq 'group' }) }
                'AutoReport'      { $p.Adds = $add; $p.Removes = @($extra | Where-Object { $ledger.Contains($_.Id) }); $p.Unmanaged = @($extra | Where-Object { -not $ledger.Contains($_.Id) }) }
                'AutoAllowManual' { $p.Adds = $add; $p.Removes = @($extra | Where-Object { $ledger.Contains($_.Id) }); $p.Accepted = @($extra | Where-Object { -not $ledger.Contains($_.Id) }) }
                default           { $p.Missing = $add; $p.Unmanaged = $extra; $p.Status = 'report'; $p.Reasons.Add('Manual: people own the members, EPS only reports') }
            }
            if ($lf) { $p.Removes = $extra; $p.Unmanaged = @() }   # 2.1.150: a nested group not on the list goes too (it would reach the exclusions)
            # item 21 / 23: role-assignable, restricted administrative units and PIM-managed groups are read-only for the engine
            $ro = if ($g.RoleAssignable) { 'a role-assignable group' } elseif ($g.RestrictedAu) { 'a group in a restricted administrative unit' } elseif ($g.PimManaged) { 'a group another product (PIM) manages' }
            if ($ro -and $p.Mode -ne 'Manual') { $p.Missing = $p.Adds; $p.Adds = @(); $p.Removes = @(); $p.Status = 'readonly'; $p.Reasons.Add("$ro is read-only for the membership engine") }
            # 2.1.103 GUARDS-NOT-SWITCHES-1: the linked-groups switch is retired (SUPERSEDED: "writes to linked groups are switched
            # off") - a group a policy uses gets the same guard set as every other EPS-filled group (the stops below)
            # (d) a break-glass account is never taken out of an exclusion, never put into an include group: left out, said
            # review A (6): a snapshot WITHOUT the break-glass ids HOLDS the group (fail closed) - the check is never skipped
            if ($p.Status -eq 'ok' -and -not $Snapshot.ContainsKey('BreakGlassIds')) { $p.Status = 'unavailable'; $p.Reasons.Add('fail closed: the break-glass accounts were not read - nothing is written to this group or to the higher rings'); $blocked[$gt] = "ring $($p.Ring) ($($p.Name)): the break-glass accounts were not read"; $plans.Add($p); continue }
            if ($p.Status -eq 'ok' -and $Snapshot.ContainsKey('BreakGlassIds')) {
                $bgs = Select-EpsTgtBreakGlassSafe -Adds @($p.Adds) -Removes @($p.Removes) -Role $p.Role -IsBreakGlassGroup $p.BreakGlass -BreakGlassIds $Snapshot.BreakGlassIds -HasIncludeLink ((-not $lf) -and [bool]@($g.Links | Where-Object { $_ -and "$($_.Role)" -eq 'Include' }).Count)
                if (@($bgs.Kept).Count) { $p.Adds = @($bgs.Adds); $p.Removes = @($bgs.Removes); $p.Protected = @($bgs.Kept); $p.Reasons.Add("break-glass: $(@($bgs.Kept).Count) change(s) left out - $(@($bgs.Kept | ForEach-Object { $_.Why } | Select-Object -Unique) -join '; ')") }
            }
            if ($blocked.ContainsKey($gt) -and $p.Status -in 'ok') { $p.Status = 'blocked'; $p.Reasons.Add("blocked: $($blocked[$gt]) - a higher ring waits for its lower rings"); $plans.Add($p); continue }
            if ($p.Status -eq 'ok' -and -not (@($p.Adds).Count + @($p.Removes).Count)) { $p.Status = 'nochange' }
            # review M item 2: an OPEN stop of this group (or of its package) holds it - and the higher rings - until a SuperAdmin
            # releases it; a later run never clears it by planning smaller numbers
            $os = $Snapshot.OpenStops
            # 2.1.111 GUARD-WHERE-IT-MATTERS-1: a group stop does not hold a group used by nothing (the run closes it); a package stop still does
            # 2.1.114 GUARD-HEALS-1 (framework 12.21 "a blocker holds ONLY the dangerous part"): an open REMOVAL stop of the group (kind
            # 'group', or a snapshot that does not say the kind) holds only its removals - the additions are written; the break-glass
            # group and an open BreakGlass stop hold every write
            $gk = "$gid".ToLowerInvariant()
            $okind = if ($os -and $os.Kinds -and $os.Kinds[$gk]) { "$($os.Kinds[$gk])" } else { 'group' }
            $held = $null; $heldRem = $false
            if ($os) {
                # 2.1.150 BG-LIST-FILL-1: an open group stop never holds the list's group (2.1.148: there is no package stop any more)
                if ($p.InUse -and -not $lf -and @($os.Groups) -contains $gk) { if ($p.BreakGlass -or $okind -eq 'BreakGlass') { $held = 'an open stop of this group' } else { $heldRem = $true } }
            }
            if ($held -and $p.Status -in 'ok', 'nochange' -and -not $NoStops) {
                $p.Status = 'stopped'; $p.HeldByStop = $true; $p.Reasons.Add("stop: $held holds every write until a SuperAdmin releases it (Administration > People & roles > Package access)")
                $blocked[$gt] = "ring $($p.Ring) ($($p.Name)) is held by an open stop"; $plans.Add($p); continue
            }
            if ($heldRem -and $p.Status -eq 'ok' -and -not $NoStops -and @($p.Removes).Count) {
                $p.HeldRemoves = @($p.Removes); $p.Removes = @(); $p.HeldByStop = $true; $p.StopKind = 'group'
                $p.Reasons.Add("stop: an open removal stop of this group holds its $(@($p.HeldRemoves).Count) removal(s) until a SuperAdmin lets them through (Targeting > Safety stops); its $(@($p.Adds).Count) addition(s) are written")
                if (-not @($p.Adds).Count) { $p.Status = 'stopped' }
            }
            if ($p.Status -eq 'ok' -and $lf) {
                $p.Reasons.Add('no safety stop: the members come only from the break-glass list, which a SuperAdmin keeps')
            }
            elseif ($p.Status -eq 'ok' -and -not $NoStops -and -not $p.InUse) {
                $p.Reasons.Add('used by no Conditional Access policy and no Intune assignment: filled without a safety stop (the stops apply once a policy uses the group)')
            }
            elseif ($p.Status -eq 'ok' -and -not $NoStops) {
                $st = Test-EpsTgtGroupStop -Adds @($p.Adds).Count -Removes @($p.Removes).Count -Actual $p.ActualCount -Role $p.Role -Linked $p.Linked -Rolling $(if ($Snapshot.Rolling) { $Snapshot.Rolling[$gid] } else { @{} }) -Carried $carried[$gt] -Approved $(if ($Snapshot.Approved -and $Snapshot.Approved[$gid]) { $Snapshot.Approved[$gid] } else { @{} }) -Settings $Settings -BreakGlass $p.BreakGlass
                $p.Stop = $st; $p.StopKind = "$($st.Kind)"
                # 2.1.114 GUARD-HEALS-1: anomalies are lines on the plan (and the run log), never a hold
                foreach ($a in @($st.Anomalies)) { $p.Anomalies += $a; $p.Reasons.Add("anomaly: $a") }
                if ($st.HoldAll) { $p.Status = 'stopped'; foreach ($r in $st.Reasons) { $p.Reasons.Add("stop: $r") }; $blocked[$gt] = "ring $($p.Ring) ($($p.Name)) is stopped" }
                elseif ($st.HoldRemovals) {
                    # only the dangerous part waits (12.21): the removals; the additions are written; the higher rings go on (their own
                    # removals are measured with these carried down)
                    $p.HeldRemoves = @($p.Removes); $p.Removes = @(); $p.RaiseStop = $true
                    foreach ($r in $st.Reasons) { $p.Reasons.Add("stop (removals only): $r") }
                    if (-not @($p.Adds).Count) { $p.Status = 'stopped' }
                }
            }
            if ($p.Status -in 'ok', 'stopped') { $carried[$gt] = @{ Adds = $carried[$gt].Adds + @($p.Adds).Count; Removes = $carried[$gt].Removes + @($p.Removes).Count + @($p.HeldRemoves).Count } }
            $plans.Add($p)
        }
    }
    , $plans.ToArray()
}

# ---- Graph writes: $batch, members@odata.bind 20 per PATCH, split on 400 "already exists", adaptive (items 20, 40, 41c) --
function Get-EpsTgtThrottleBudget {
    # the shared budget: this process's, and with SQL the one row every lane reads (a lane honours another lane's wait)
    param([string]$ConnectionString)
    if ($ConnectionString) {
        try {
            $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Concurrency, ThrottledUntilUtc FROM eps.TgtThrottle WHERE Name = N'graph'")[0]
            if ($r) {
                $script:EpsTgtThrottle.Concurrency = [math]::Max(1, [int]$r.Concurrency)
                if ($r.ThrottledUntilUtc -is [datetime]) { $w = [int][math]::Ceiling(([datetime]::SpecifyKind($r.ThrottledUntilUtc, 'Utc') - [datetime]::UtcNow).TotalSeconds); if ($w -gt 0) { & $script:EpsTgtSleep ([math]::Min(60, $w)) } }
            }
        } catch { }
    }
    $script:EpsTgtThrottle
}

function Save-EpsTgtThrottleBudget {
    param([string]$ConnectionString, [int]$WaitSeconds = 0)
    if (-not $ConnectionString) { return }
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ c = [int]$script:EpsTgtThrottle.Concurrency; w = $WaitSeconds } -Query @'
MERGE eps.TgtThrottle WITH (HOLDLOCK) AS d USING (SELECT N'graph' AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Concurrency = @c, ThrottledUntilUtc = CASE WHEN @w > 0 THEN DATEADD(second, @w, SYSUTCDATETIME()) ELSE ThrottledUntilUtc END, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Concurrency, ThrottledUntilUtc) VALUES (N'graph', @c, CASE WHEN @w > 0 THEN DATEADD(second, @w, SYSUTCDATETIME()) END);
'@)
    } catch { }
}

function New-EpsTgtMemberRequests {
    <# PURE. The write requests for one group: adds as PATCH members@odata.bind (-BindPerPatch per request), removes as
       one DELETE .../members/{id}/$ref each. Each: @{ Key; Method; Url; Body; Ids; Action }. #>
    param([Parameter(Mandatory)][string]$GroupObjectId, [string[]]$Adds = @(), [string[]]$Removes = @(), [int]$BindPerPatch = 20)
    $out = [System.Collections.Generic.List[object]]::new(); $n = 0
    $adds = @($Adds | Where-Object { $_ })
    for ($i = 0; $i -lt $adds.Count; $i += $BindPerPatch) {
        $ids = @($adds[$i..([math]::Min($adds.Count, $i + $BindPerPatch) - 1)])
        $out.Add(@{ Key = "a$($n++)"; Method = 'PATCH'; Url = "/groups/$GroupObjectId"; Action = 'Add'; Ids = $ids
                    Body = @{ 'members@odata.bind' = @($ids | ForEach-Object { (Get-EpsGraphUri -Path "directoryObjects/$_") }) } })
    }
    foreach ($r in @($Removes | Where-Object { $_ })) { $out.Add(@{ Key = "r$($n++)"; Method = 'DELETE'; Url = "/groups/$GroupObjectId/members/$r/`$ref"; Action = 'Remove'; Ids = @("$r"); Body = $null }) }
    , $out.ToArray()
}

# 2.1.147 MEMBER-GONE-1 (a real tenant, 2026-12-17: a run ended Failed with "1 failed" - no person, no reason; the person was deleted
# in Entra): a person or device that is gone is skipped and said; every other failure names who and what Entra answered
$script:EpsTgtGoneText = 'no longer in Entra'
$script:EpsTgtFailLines = 20   # log lines per group and kind; the rest is counted
function Get-EpsTgtFailText {
    # PURE. Entra's answer as one short line: no token, no key, no line break, at most 200 characters
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$(@("$Text" -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })[0])"
    $t = [regex]::Replace($t, 'eyJ[A-Za-z0-9_.-]{16,}', '[removed]'); $t = [regex]::Replace($t, '(?i)\bBearer\s+\S+', '[removed]'); $t = [regex]::Replace($t, '[A-Za-z0-9+/_=]{40,}', '[removed]')
    if ($t.Length -gt 200) { $t = $t.Substring(0, 197) + '...' }
    if ($t) { $t } else { 'Entra gave no reason' }
}

function Get-EpsTgtMemberWho {
    # SQL READ (the last sync, deleted ones too). Member id -> who it is: the user principal name, else the display name in quotes. An id
    # that is not known there, or a read that fails, is left out (the caller then says the id). Never throws.
    param([string]$ConnectionString, [string[]]$Ids = @())
    $out = @{}; $want = @($Ids | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | Select-Object -Unique)
    if (-not $want.Count -or -not $ConnectionString) { return $out }
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($want) -Compress) } -Query "SELECT CONVERT(NVARCHAR(36), ObjectId) AS WhoId, DisplayName, CASE WHEN ISJSON(AttrJson) = 1 THEN JSON_VALUE(AttrJson, '`$.userPrincipalName') END AS Upn FROM eps.TgtObject WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))")) {
            if (-not $r -or -not "$($r.WhoId)") { continue }
            $n = if ($r.Upn -is [string] -and "$($r.Upn)".Trim()) { "$($r.Upn)".Trim() } elseif ($r.DisplayName -is [string] -and "$($r.DisplayName)".Trim()) { '"' + "$($r.DisplayName)".Trim().Replace('"', '') + '"' }
            if ($n) { $out["$($r.WhoId)".ToLowerInvariant()] = $n }
        }
    } catch { }
    $out
}

function Write-EpsTgtMemberProblems {
    # ENGINE. The log lines of one group's writes: who was skipped because they are gone, and who failed with Entra's reason. -> the first
    # failure as text ('' = none) - the run's reason
    param([string]$ConnectionString, [Parameter(Mandatory)]$Result, [string]$GroupName, [scriptblock]$Log = { param($l, $m) })
    $gone = @($Result.Skipped | Where-Object { $_ -and $_.Gone }); $bad = @($Result.Failed | Where-Object { $_ })
    if (-not ($gone.Count + $bad.Count)) { return '' }
    $who = Get-EpsTgtMemberWho -ConnectionString $ConnectionString -Ids @(@($gone | Select-Object -First $script:EpsTgtFailLines) + @($bad | Select-Object -First $script:EpsTgtFailLines) | ForEach-Object { "$($_.Id)" })
    $nm = { param($x) $n = $who["$($x.Id)".ToLowerInvariant()]; if ($n) { $n } else { "$($x.Id)" } }
    $in = '"' + "$GroupName".Replace('"', '') + '"'
    foreach ($x in @($gone | Select-Object -First $script:EpsTgtFailLines)) { & $Log 'Info' "  $(& $nm $x): not added to $in - $script:EpsTgtGoneText" }
    if ($gone.Count -gt $script:EpsTgtFailLines) { & $Log 'Info' "  ... and $($gone.Count - $script:EpsTgtFailLines) more not added to $in - $script:EpsTgtGoneText" }
    $first = ''
    foreach ($x in @($bad | Select-Object -First $script:EpsTgtFailLines)) {
        $t = "$(& $nm $x) could not be $(if ("$($x.Action)" -eq 'Remove') { 'taken out of' } else { 'added to' }) $in`: $(Get-EpsTgtFailText "$($x.Error)")"
        if (-not $first) { $first = $t }
        & $Log 'Warning' "  $t"
    }
    if ($bad.Count -gt $script:EpsTgtFailLines) { & $Log 'Warning' "  ... and $($bad.Count - $script:EpsTgtFailLines) more failed in $in (each one is in the change history)" }
    $first
}

function Invoke-EpsTgtMemberWrites {
    <#
      The writes of ONE group (one writer per group, item 41 b), through $batch: -RequestsPerBatch requests per body,
      several bodies in flight per wave from the SHARED budget (one more after a clean wave, half after a throttled one).
      Between every wave the kill switches are checked (-CheckKill { -> $null or the reason }, item 40 A). A PATCH answered
      400 "already exist" is split into one PATCH per member (item 40 B); a single member that already exists or a remove
      of a member that is not there is Skipped. 429 / 503 / 504: asked again in a later wave, the largest Retry-After
      waited once per wave, at most -MaxTries times - what stays throttled is Throttled (the run is THROTTLED, not failed).
      2.1.147 MEMBER-GONE-1: an add answered 404 because the person or device is gone in Entra is Skipped too (Gone = $true) - a PATCH of
      several is split first, so the others are still added; a 404 of the group itself is a failure.
      Returns @{ Applied; Skipped; Failed; Throttled; Remaining (not sent: a kill switch); Stopped (reason) } - each a list
      of @{ Id; Action; Error } - and FirstFailed (who and why; every failure is in the log).
    #>
    param([Parameter(Mandatory)][string]$GroupObjectId, [string[]]$Adds = @(), [string[]]$Removes = @(), [scriptblock]$CheckKill = { $null },
          [int]$RequestsPerBatch = 20, [int]$BindPerPatch = 20, [int]$MaxTries = 5, [string]$ConnectionString, [scriptblock]$Log = { param($l, $m) }, [string]$GroupName = '', [switch]$Maybe)   # -Maybe: an earlier run may have written these already
    $send = if ($script:EpsTgtBatchSend) { $script:EpsTgtBatchSend } else { { param([string[]]$Bodies) Send-EpsGraphBatches -Bodies $Bodies } }
    $res = @{ Applied = [System.Collections.Generic.List[object]]::new(); Skipped = [System.Collections.Generic.List[object]]::new(); Failed = [System.Collections.Generic.List[object]]::new()
              Throttled = [System.Collections.Generic.List[object]]::new(); Remaining = [System.Collections.Generic.List[object]]::new(); Stopped = $null; Waves = 0 }
    $queue = [System.Collections.Generic.Queue[object]]::new()
    foreach ($r in (New-EpsTgtMemberRequests -GroupObjectId $GroupObjectId -Adds $Adds -Removes $Removes -BindPerPatch $BindPerPatch)) { $r.Tries = 0; if ($Maybe) { $r.Maybe = $true }; $queue.Enqueue($r) }
    $split = 0
    while ($queue.Count) {
        $kill = & $CheckKill
        if ($kill) { $res.Stopped = "$kill"; while ($queue.Count) { $q = $queue.Dequeue(); foreach ($i in $q.Ids) { $res.Remaining.Add(@{ Id = $i; Action = $q.Action }) } }; break }
        $st = Get-EpsTgtThrottleBudget -ConnectionString $ConnectionString
        $bodies = [System.Collections.Generic.List[object]]::new()
        while ($queue.Count -and $bodies.Count -lt [math]::Max(1, $st.Concurrency)) {
            $items = [System.Collections.Generic.List[object]]::new(); while ($queue.Count -and $items.Count -lt $RequestsPerBatch) { $items.Add($queue.Dequeue()) }
            $reqs = @(for ($i = 0; $i -lt $items.Count; $i++) { $x = [ordered]@{ id = "$i"; method = $items[$i].Method; url = $items[$i].Url }; if ($null -ne $items[$i].Body) { $x.body = $items[$i].Body; $x.headers = @{ 'Content-Type' = 'application/json' } }; $x })
            $bodies.Add(@{ Items = $items.ToArray(); Json = (ConvertTo-Json -Compress -Depth 6 -InputObject @{ requests = $reqs }) })
        }
        $res.Waves++; $st.Requests += $bodies.Count; $st.MaxSeen = [math]::Max([int]$st.MaxSeen, $bodies.Count)
        $out = @(& $send @($bodies | ForEach-Object { $_.Json }))
        $throttled = $false; $wait = 0
        # 2.1.96 (review A low): a request asked again after an answer that does not say it was NOT done (no answer, 503, 504 -
        # never 429) may have been applied the first time: it is marked Maybe, and on the retry "not a member" (remove) / "already
        # a member" (one add) count as APPLIED - the first attempt did it
        $again = { param($it, [bool]$maybe) $it.Tries++; if ($maybe) { $it.Maybe = $true }; if ($it.Tries -lt $MaxTries) { $queue.Enqueue($it) } else { foreach ($i in $it.Ids) { $res.Throttled.Add(@{ Id = $i; Action = $it.Action; Error = 'still throttled after retries' }) } } }
        for ($b = 0; $b -lt $bodies.Count; $b++) {
            $r = $out[$b]; $items = $bodies[$b].Items
            if (-not $r -or $r.Status -ne 200) {
                if (-not $r -or $r.Status -in 0, 429, 503, 504) { $throttled = $true; if ($r -and $r.RetryAfter) { $wait = [math]::Max($wait, [int]$r.RetryAfter) }; foreach ($it in $items) { & $again $it (-not $r -or $r.Status -ne 429) } }
                else { foreach ($it in $items) { foreach ($i in $it.Ids) { $res.Failed.Add(@{ Id = $i; Action = $it.Action; Error = "batch $($r.Status) $($r.Error)" }) } } }
                continue
            }
            foreach ($x in @($r.Body.responses)) {
                $it = $items[[int]$x.id]; $s = [int]$x.status
                $msg = "$($x.body.error.message)"
                if ($s -in 200, 201, 204) { foreach ($i in $it.Ids) { $res.Applied.Add(@{ Id = $i; Action = $it.Action }) }; continue }
                if ($s -in 429, 503, 504) { $throttled = $true; $ra = 0; if ($x.headers -and [int]::TryParse("$($x.headers.'Retry-After')", [ref]$ra)) { $wait = [math]::Max($wait, $ra) }; & $again $it ($s -ne 429); continue }
                if ($s -eq 400 -and $it.Action -eq 'Add' -and $msg -match '(?i)already exist') {
                    if (@($it.Ids).Count -gt 1) { $split++; foreach ($i in $it.Ids) { $queue.Enqueue(@{ Key = "$($it.Key).$i"; Method = 'PATCH'; Url = $it.Url; Action = 'Add'; Ids = @($i); Tries = 0; Maybe = [bool]$it.Maybe; Body = @{ 'members@odata.bind' = @((Get-EpsGraphUri -Path "directoryObjects/$i")) } }) } }
                    elseif ($it.Maybe) { foreach ($i in $it.Ids) { $res.Applied.Add(@{ Id = $i; Action = 'Add'; Error = 'applied by the first attempt (it timed out)' }) } }
                    else { foreach ($i in $it.Ids) { $res.Skipped.Add(@{ Id = $i; Action = 'Add'; Error = 'already a member' }) } }
                    continue
                }
                # 2.1.147 MEMBER-GONE-1: the person or device is gone only when Entra's 404 names that member; a 404 of several is split (never
                # when it names the GROUP), a single one that names something else, or nothing, is a failure with its reason
                if ($s -eq 404 -and $it.Action -eq 'Add' -and $msg -notmatch [regex]::Escape($GroupObjectId) -and (@($it.Ids).Count -gt 1 -or $msg -match [regex]::Escape("$(@($it.Ids)[0])"))) {
                    if (@($it.Ids).Count -gt 1) { $split++; foreach ($i in $it.Ids) { $queue.Enqueue(@{ Key = "$($it.Key).$i"; Method = 'PATCH'; Url = $it.Url; Action = 'Add'; Ids = @($i); Tries = 0; Maybe = [bool]$it.Maybe; Body = @{ 'members@odata.bind' = @((Get-EpsGraphUri -Path "directoryObjects/$i")) } }) } }
                    else { foreach ($i in $it.Ids) { $res.Skipped.Add(@{ Id = $i; Action = 'Add'; Error = $script:EpsTgtGoneText; Gone = $true }) } }
                    continue
                }
                if ($s -eq 404 -and $it.Action -eq 'Remove') {
                    if ($it.Maybe) { foreach ($i in $it.Ids) { $res.Applied.Add(@{ Id = $i; Action = 'Remove'; Error = 'applied by the first attempt (it timed out)' }) } }
                    else { foreach ($i in $it.Ids) { $res.Skipped.Add(@{ Id = $i; Action = 'Remove'; Error = 'not a member' }) } }
                    continue
                }
                foreach ($i in $it.Ids) { $res.Failed.Add(@{ Id = $i; Action = $it.Action; Error = "$s $msg".Trim() }) }
            }
        }
        if ($throttled) {
            $st.Concurrency = [math]::Max(1, [int][math]::Floor($st.Concurrency / 2)); $st.Throttled++
            $sec = [math]::Min(60, [math]::Max(1, $(if ($wait) { $wait } else { [math]::Pow(2, [math]::Min(5, $st.Throttled)) })))
            Save-EpsTgtThrottleBudget -ConnectionString $ConnectionString -WaitSeconds $sec
            if ($queue.Count) { $st.Waited = [int]$st.Waited + [int]$sec; & $script:EpsTgtSleep ([int]$sec) }
        } else { $st.Concurrency = [int]$st.Concurrency + 1; Save-EpsTgtThrottleBudget -ConnectionString $ConnectionString }
    }
    if ($split) { & $Log 'Info' "  $GroupObjectId`: $split chunk(s) split into single writes (a member was already there, or is gone)" }
    $res.FirstFailed = "$(Write-EpsTgtMemberProblems -ConnectionString $ConnectionString -Result $res -GroupName $(if ($GroupName) { $GroupName } else { $GroupObjectId }) -Log $Log)"
    # 2.1.150 (owner 2026-12-17: the pages said "0 members" for hours after a fill): what was written goes into the snapshot at once
    if ($ConnectionString -and -not $script:EpsTgtSnapByCaller -and ($res.Applied.Count -or $res.Skipped.Count)) {
        try { [void](Update-EpsTgtSnapAfterWrite -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId -Result $res) }
        catch { & $Log 'Warning' "  $(if ($GroupName) { $GroupName } else { $GroupObjectId }): the member count on the pages follows at the next sync ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    $res
}

$script:EpsTgtSnapListMax = 5000   # as EPS-TgtSync.ps1's EpsTgtMemberListMax: no member list is kept for a larger group
function Update-EpsTgtSnapAfterWrite {
    <# 2.1.150 point 3 (owner 2026-12-17: after the engine filled 49 groups the pages said "0 members" until the next full read). After a
       group's member writes: the snapshot (eps.TgtMemberSnap + eps.TgtGroupSnap.MemberCount, SeenAtUtc) follows what Entra now holds.
       In = added + "already a member"; out = removed + "not a member" + gone in Entra. A stored list that is the whole group (its length
       = its count) gets the changes and its count from the list (members and group one SeenAtUtc - the expected-members compare reads
       them as one read); a group with no whole list gets count + added - removed (writes that changed Entra only); a group with a group
       inside it is left to the sync's $count. Never throws for its caller's sake (the caller catches). -> @{ MemberCount; How } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)]$Result)
    $in = @(@($Result.Applied | Where-Object { "$($_.Action)" -eq 'Add' }) + @($Result.Skipped | Where-Object { "$($_.Action)" -eq 'Add' -and -not $_.Gone }) | ForEach-Object { "$($_.Id)" } | Select-Object -Unique)
    $out = @(@($Result.Applied | Where-Object { "$($_.Action)" -eq 'Remove' }) + @($Result.Skipped | Where-Object { "$($_.Action)" -eq 'Remove' -or $_.Gone }) | ForEach-Object { "$($_.Id)" } | Select-Object -Unique)
    $na = @($Result.Applied | Where-Object { "$($_.Action)" -eq 'Add' }).Count; $nr = @($Result.Applied | Where-Object { "$($_.Action)" -eq 'Remove' }).Count
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$GroupObjectId"; a = (ConvertTo-Json -InputObject @($in) -Compress); x = (ConvertTo-Json -InputObject @($out) -Compress); na = $na; nr = $nr; max = $script:EpsTgtSnapListMax } -Query @'
SET XACT_ABORT ON;
DECLARE @gid UNIQUEIDENTIFIER = TRY_CONVERT(UNIQUEIDENTIFIER, @g), @t DATETIME2 = SYSUTCDATETIME(), @c INT, @n INT, @nest INT, @how NVARCHAR(10) = N'none';
BEGIN TRAN;
SELECT @c = MemberCount FROM eps.TgtGroupSnap WITH (UPDLOCK, HOLDLOCK) WHERE ObjectId = @gid;
IF @@ROWCOUNT > 0
BEGIN
    SELECT @n = COUNT(*), @nest = ISNULL(SUM(CASE WHEN MemberType = N'group' THEN 1 ELSE 0 END), 0) FROM eps.TgtMemberSnap WHERE GroupObjectId = @gid;
    IF @nest > 0 SET @how = N'nested';
    ELSE IF @c IS NOT NULL AND @n = @c
    BEGIN
        DELETE FROM eps.TgtMemberSnap WHERE GroupObjectId = @gid AND MemberId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@x));
        INSERT INTO eps.TgtMemberSnap (GroupObjectId, MemberId, DisplayName, MemberType, SeenAtUtc)
        SELECT @gid, a.mid, LEFT(o.DisplayName, 400), COALESCE(o.ObjectType, N'user'), @t
        FROM (SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, value) AS mid FROM OPENJSON(@a)) AS a LEFT JOIN eps.TgtObject o ON o.ObjectId = a.mid
        WHERE a.mid IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @gid AND m.MemberId = a.mid);
        SELECT @n = COUNT(*) FROM eps.TgtMemberSnap WHERE GroupObjectId = @gid;
        IF @n > @max DELETE FROM eps.TgtMemberSnap WHERE GroupObjectId = @gid;
        ELSE UPDATE eps.TgtMemberSnap SET SeenAtUtc = @t WHERE GroupObjectId = @gid;
        SET @c = @n; SET @how = N'list';
        UPDATE eps.TgtGroupSnap SET MemberCount = @c, SeenAtUtc = @t WHERE ObjectId = @gid;
    END
    ELSE IF @c IS NOT NULL AND (@na > 0 OR @nr > 0)
    BEGIN
        SET @c = CASE WHEN @c + @na - @nr < 0 THEN 0 ELSE @c + @na - @nr END; SET @how = N'count';
        UPDATE eps.TgtGroupSnap SET MemberCount = @c, SeenAtUtc = @t WHERE ObjectId = @gid;
    END
END
COMMIT;
SELECT @c AS MemberCount, @how AS How;
'@)[0]
    @{ MemberCount = $(if ($r -and $r.MemberCount -isnot [DBNull]) { $r.MemberCount }); How = "$($r.How)" }
}

# ---- kill switches (item 16) and tenant stops (item 37) ------------------------------------------------------------------
function Get-EpsTgtStops {
    <#
      What holds membership writes now: the global freeze, the per-package freezes, every stop not released (tenant
      mass-wipe / rolling, per group). Returns @{ Frozen; FrozenPackages; Tenant (open tenant stops); Groups (open group
      stops); Text }.
    #>
    # (2.1.148 LIMITS-GONE-1: only the two holds there are - Tenant and Packages stay in the answer, empty)
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$PackageIds = @('CA', 'Intune'))
    $frozen = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Membership.Freeze' -Default 'false')" -eq 'true'
    $fp = @()   # 2.1.148: no kill switch per package any more
    $open = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT StopId, Scope, ScopeKey, Kind, RaisedAtUtc, RaisedAtUtc AS FiredAtUtc, Reason, DetailJson, CONVERT(NVARCHAR(40), RunId) AS RunId FROM eps.TgtStop WHERE ReleasedAtUtc IS NULL AND Status = N'Open' AND $script:EpsTgtLiveStopSql ORDER BY RaisedAtUtc")
    $t = @($open | Where-Object { "$($_.Scope)" -eq 'Tenant' }); $g = @($open | Where-Object { "$($_.Scope)" -eq 'Group' }); $pk = @($open | Where-Object { "$($_.Scope)" -eq 'Package' })
    @{ Frozen = $frozen; FrozenPackages = $fp; Tenant = $t; Groups = $g; Packages = $pk
       Text = $(if ($frozen) { 'membership writes are frozen for every package' } elseif ($t.Count) { "nobody is taken out of a group until a SuperAdmin decides (new members are still added): $($t[0].Reason)" } elseif ($fp.Count) { "frozen: $($fp -join ', ')" } elseif ($pk.Count) { "stopped: the $(@($pk | ForEach-Object { $_.ScopeKey }) -join ', ') package(s), waiting for a review" } elseif ($g.Count) { "$($g.Count) group(s) stopped, waiting for a review" } else { 'no stop' }) }
}

function Get-EpsTgtKillReason {
    # the reason writes for this package (and -GroupObjectId: this group) must stop NOW (read fresh between chunks), else
    # $null. Review M item 2: an OPEN stop of the group or of its package holds every write to it - the scheduled run, a
    # resume and an operator's manual change alike - until a SuperAdmin releases it (Clear-EpsTgtStop, signed). A stop is
    # never cleared by a later run.
    # 2.1.114 GUARD-HEALS-1 -AddsOnly: the writes are additions only - the hold that keeps the group from being emptied does not hold them; a
    # BreakGlass stop and the kill switch do. 2.1.148 LIMITS-GONE-1: no other stop holds a write (one left open by an earlier version is closed
    # by the update), and there is ONE kill switch - the two per package are gone, a stored value does nothing
    # 2.1.148 PERSON-NOT-HELD-1: -Person = one person taken out by a person, -Undo = the way back of a run: never held by a stop (they are the
    # decision a stop waits for). The kill switches and a change to the break-glass group still hold them; a paused fill holds -Person,
    # not -Undo (the undo asks for the pause first)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PackageId, [string]$GroupObjectId, [switch]$AddsOnly, [switch]$Person, [switch]$Undo)
    $byPerson = [bool]($Person -or $Undo)
    if (-not $byPerson -and $script:EpsTgtLeaseBeat -and $script:EpsTgtLeaseBeat.Shared.Lost) { return 'another membership run has taken over - it writes the rest' }   # 2.1.160
    try {
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Membership.Freeze' -Default 'false')" -eq 'true') { return 'the global kill switch is on' }
        # 2.1.103 GROUPS-MENU-1 (owner 2026-12-05 "... delete, pau, etc"): an operator paused Entra Policy Suite filling this group
        # (POST /api/targeting/groups/pause) - its writes are held until it is resumed
        if ($GroupObjectId -and -not $Undo -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "Targeting.Fill.Paused.$("$GroupObjectId".ToLowerInvariant())" -Default 'false')" -eq 'true') { return 'an operator paused Entra Policy Suite filling this group (the group''s own page > Resume)' }
        if ($GroupObjectId) {
            $o = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = "$GroupObjectId".ToLowerInvariant(); ao = [int][bool]$AddsOnly; bp = [int]$byPerson } -Query "SELECT TOP 1 StopId, Scope, ScopeKey, Reason FROM eps.TgtStop WHERE ReleasedAtUtc IS NULL AND Status = N'Open' AND $script:EpsTgtLiveStopSql AND Scope = N'Group' AND LOWER(ScopeKey) = @g AND (@ao = 0 OR Kind <> N'group') AND (@bp = 0 OR Kind = N'BreakGlass') ORDER BY RaisedAtUtc")[0]
            if ($o) { return "an open $("$($o.Scope)".ToLowerInvariant()) stop holds it until a SuperAdmin releases it (Administration > People & roles > Package access): $($o.Reason)" }
        }
        $null
    } catch { 'the stop state could not be read (fail closed)' }
}

function Get-EpsTgtFillGuardHold {
    <#
      2.1.103 GUARDS-NOT-SWITCHES-1: the named hook other parts (group management + migration) ask before they act on
      EPS-filled groups. -Action twins.create: nothing holds it - a new, empty group takes nobody in or out (owner
      2026-12-17: "i am also missing lots of groups");
      fill.resume: also 'EPS fills groups' off and an open stop of any of -GroupObjectIds (or its package) hold it. The plan's
      own guards (mass change, first fill, never empty, break-glass) still run on every write. Returns $null when allowed,
      else the hold text. Never throws: a read that fails = a hold (fail closed).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupObjectIds = @(), [Parameter(Mandatory)][ValidateSet('twins.create', 'fill.resume')][string]$Action)
    try {
        # 2.1.148: a new group is empty and nothing uses it - no stop and no kill switch holds a person who creates it
        if ($Action -eq 'twins.create') { return $null }
        $k = Get-EpsTgtKillReason -ConnectionString $ConnectionString
        if ($k) { return "held: $k" }
        if ($Action -eq 'fill.resume') {
            if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { return 'held: Entra dynamic groups fill the groups (Get Started > Who fills the groups)' }
            foreach ($g in @($GroupObjectIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' })) {
                $pk = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = "$g" } -Query 'SELECT TOP (1) PackageId FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)'
                $r = Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId $(if ($pk -is [string]) { "$pk" } else { '' }) -GroupObjectId "$g"
                if ($r) { return "held ($g): $r" }
            }
        }
        $null
    } catch { "held: the guard state could not be read (fail closed): $((("$($_.Exception.Message)") -split "`n")[0])" }
}

function Set-EpsTgtKillSwitch {
    <#
      Turns the ONE kill switch ("Stop all writes", -Scope global) ON or OFF; the ones per package are gone (2.1.148). ON: any package
      Operator (and any EPS Admin) - it only stops writes, at once. OFF: a SuperAdmin from a signed request, with a reason (writes start again). Journaled.
      Returns @{ Result = ok | refused; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][bool]$On, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason)
    if ($Scope -ne 'global') { return @{ Result = 'refused'; Reason = 'there is one switch for every package: Stop all writes (Settings > Guards)' } }
    $act = if ($On) { 'killswitch.on' } else { 'killswitch.off' }
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action $act -PackageIds $(if ($Scope -eq 'global') { @('CA', 'Intune') } else { @($Scope) }) -AppRole $AppRole
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    $name = 'Targeting.Membership.Freeze'
    Set-EpsTgtSettingValue -ConnectionString $ConnectionString -Name $name -Value $(if ($On) { 'true' } else { 'false' }) -Actor $Actor -Reason $Reason
    @{ Result = 'ok'; Reason = "$(if ($Scope -eq 'global') { 'every package' } else { $Scope }): membership writes $(if ($On) { 'frozen' } else { 'allowed again' })" }
}

function Clear-EpsTgtStop {
    <#
      Releases ONE stop - only a SuperAdmin, from a signed request (-Confirmation: Confirm-EpsJobRequest's answer, Verified),
      with a reason, after the impact preview (-PreviewSeen). Never automatic, never by a later run (item 37). A group stop
      may carry the counts the operator approved (-ApprovedAdds / -ApprovedRemoves): the next run applies up to those.
      Returns @{ Result = ok | refused | missing; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$StopId, [Parameter(Mandatory)]$Confirmation, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId,
          [string]$Reason, [switch]$PreviewSeen, [Nullable[int]]$ApprovedAdds, [Nullable[int]]$ApprovedRemoves, [switch]$NoRun)
    if (-not $Confirmation.Allow -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a stop is released only by a signed request' } }
    if ((Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'only a SuperAdmin releases a stop' } }
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    if (-not $PreviewSeen) { return @{ Result = 'refused'; Reason = 'look at the impact preview first' } }
    if ("$StopId" -notmatch '^\d{1,18}$') { return @{ Result = 'missing'; Reason = 'no such stop' } }
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$StopId } -Query 'SELECT Scope, ScopeKey, Kind, Reason, ReleasedAtUtc, DetailJson FROM eps.TgtStop WHERE StopId = @i')[0]
    if (-not $row) { return @{ Result = 'missing'; Reason = 'no such stop' } }
    if ($row.ReleasedAtUtc -is [datetime]) { return @{ Result = 'refused'; Reason = 'this stop was released already' } }
    # 2.1.103 GUARDS-NOT-SWITCHES-1: a released GROUP stop (a held mass change, a first fill) approves what its preview showed -
    # the counts recorded when it fired - unless the release names its own; a later, larger plan stops again
    if ("$($row.Scope)" -eq 'Group' -and $null -eq $ApprovedAdds -and $null -eq $ApprovedRemoves -and $row.DetailJson -is [string] -and $row.DetailJson) {
        try { $dj = "$($row.DetailJson)" | ConvertFrom-Json; if ($null -ne $dj.adds) { $ApprovedAdds = [int]$dj.adds }; if ($null -ne $dj.removes) { $ApprovedRemoves = [int]$dj.removes } } catch { }
    }
    $p = @{ i = [long]$StopId; b = $Actor; r = $Reason; aa = $(if ($null -ne $ApprovedAdds) { [int]$ApprovedAdds } else { [DBNull]::Value }); ar = $(if ($null -ne $ApprovedRemoves) { [int]$ApprovedRemoves } else { [DBNull]::Value }) } +
         (New-EpsJournalParameters -Actor $Actor -Entity 'TgtStop' -Key "$StopId" -Action 'Update' -Before ([ordered]@{ scope = "$($row.Scope)"; key = "$($row.ScopeKey)"; kind = "$($row.Kind)"; reason = "$($row.Reason)" } | ConvertTo-Json -Compress) -After ([ordered]@{ released = $true; reason = $Reason; approvedAdds = $ApprovedAdds; approvedRemoves = $ApprovedRemoves } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtStop SET Status = N'Released', ReleasedAtUtc = SYSUTCDATETIME(), ReleasedBy = @b, ReleaseReason = @r, ApprovedAdds = @aa, ApprovedRemoves = @ar WHERE StopId = @i AND ReleasedAtUtc IS NULL;
$(Get-EpsJournalSql)
COMMIT;
"@)
    $again = if (-not $NoRun -and (Get-Command Start-EpsTgtHeldAgain -ErrorAction SilentlyContinue)) { Start-EpsTgtHeldAgain -ConnectionString $ConnectionString -Actor $Actor -MarkReleased }   # 2.1.148 RELEASED-RUNS-1
    @{ Result = 'ok'; Reason = "the $($row.Kind) stop on $(if ("$($row.Scope)" -eq 'Tenant') { 'all groups' } else { "$($row.Scope) $($row.ScopeKey)" }) is released"; Text = "Released.$(if ($again) { " $again" })" }
}

function Clear-EpsTgtStops {
    <#
      2.1.111 GUARD-RELEASE-MANY-1 (owner 2026-12-09: "how can i release all guards in one go"): releases SEVERAL stops from ONE
      signed request (at most 50), each exactly as the single release does - Clear-EpsTgtStop, with the same proof, role check,
      preview and its own journal row. -PreviewSeen: the person saw the ONE preview of all of them.
      Returns @{ Result = ok | partial | refused; Text; Reason; Released = @(ids); Refused = @(@{ Id; Reason }) }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$StopIds, [Parameter(Mandatory)]$Confirmation, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId,
          [string]$Reason, [switch]$PreviewSeen)
    $ids = @($StopIds | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $ids.Count -or $ids.Count -gt 50) { return @{ Result = 'refused'; Reason = 'name 1 to 50 stops'; Released = @(); Refused = @() } }
    $ok = [System.Collections.Generic.List[string]]::new(); $bad = [System.Collections.Generic.List[object]]::new()
    foreach ($id in $ids) {
        $r = Clear-EpsTgtStop -ConnectionString $ConnectionString -StopId $id -Confirmation $Confirmation -Actor $Actor -ActorObjectId $ActorObjectId -Reason $Reason -PreviewSeen:$PreviewSeen -NoRun
        if ("$($r.Result)" -eq 'ok') { $ok.Add($id) } else { $bad.Add(@{ Id = $id; Reason = "$($r.Reason)" }) }
    }
    $why = (@($bad | Select-Object -First 3 | ForEach-Object { "stop $($_.Id): $($_.Reason)" }) -join '; ')
    $again = if ($ok.Count -and (Get-Command Start-EpsTgtHeldAgain -ErrorAction SilentlyContinue)) { Start-EpsTgtHeldAgain -ConnectionString $ConnectionString -Actor $Actor -MarkReleased }   # 2.1.148 RELEASED-RUNS-1: once, after the last one
    $text = "Released: $($ok.Count) of $($ids.Count) stop(s) let through once$(if ($bad.Count) { "; $($bad.Count) not: $why" }).$(if ($again) { " $again" })"
    @{ Result = $(if (-not $bad.Count) { 'ok' } elseif ($ok.Count) { 'partial' } else { 'refused' }); Text = $text; Reason = $(if ($bad.Count) { $why }); Released = @($ok); Refused = @($bad)
       After = @{ released = @($ok); notReleased = @($bad | ForEach-Object { $_.Id }) } }
}

# 2.1.147 HELD-CONTEXT-1 (owner 2026-12-17 on one held row: "what is the context here i am missing - what group, what users, what change"):
# a stop keeps WHO it counted and WHAT changed about each of them, as it was when it was raised (DetailJson.who); the page adds the names
# and the groups that wait (Get-EpsTgtStopRows). At most 200 people or devices; whoTotal is the real number
$script:EpsTgtStopWhoMax = 200
function Get-EpsTgtStopWho {
    <# ENGINE, SQL READ. The changes (eps.TgtObjectChange) of the 24 h before -AtUtc (none = now) - of -Type (user | device; '' = both), or
       only of -Ids; -Also: ids counted without a change of their own (a member that leaves a group).
       -> @{ who = @(@{ i; t; c = @(@{ a; o; n; at }) }); whoTotal }, the newest change first. A read that fails = $null (never an empty list) #>
    param([Parameter(Mandatory)][string]$ConnectionString, $AtUtc, [string]$Type = '', [string[]]$Ids, [object[]]$Also = @())
    try {
        $p = @{ at = $(if ($AtUtc -is [datetime]) { $AtUtc } else { [DBNull]::Value }); t = $Type; j = $(if ($PSBoundParameters.ContainsKey('Ids')) { ConvertTo-Json -InputObject @($Ids | Where-Object { $_ }) -Compress } else { [DBNull]::Value }) }
        $by = [ordered]@{}
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query @"
DECLARE @e DATETIME2 = COALESCE(CAST(@at AS DATETIME2), SYSUTCDATETIME());
SELECT CONVERT(NVARCHAR(36), x.ObjectId) AS WhoChangedId, x.ObjectType, x.Attribute, x.OldValue, x.NewValue, x.AtUtc,
  COALESCE((SELECT TOP (1) e.Initiator FROM eps.TamperEvent e WHERE e.ObjectId = x.ObjectId AND e.Attribute = x.Attribute AND e.NewValue = x.NewValue AND e.Initiator IS NOT NULL AND e.FoundAtUtc > DATEADD(HOUR, -24, x.AtUtc) ORDER BY e.EventId DESC),
           (SELECT TOP (1) N'a tag rule of Entra Policy Suite' FROM eps.TagChange c WHERE c.ObjectId = x.ObjectId AND c.Attribute = x.Attribute AND c.NewValue = x.NewValue AND c.Status = N'Applied' AND c.AtUtc > DATEADD(HOUR, -24, x.AtUtc))) AS ChangedBy
FROM eps.TgtObjectChange x
WHERE AtUtc > DATEADD(HOUR, -24, @e) AND AtUtc <= DATEADD(MINUTE, 1, @e) AND (@t = N'' OR ObjectType = @t)
  AND (@j IS NULL OR ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j)))
ORDER BY AtUtc DESC, ChangeId DESC;
"@)) {
            if (-not $r -or -not "$($r.WhoChangedId)") { continue }
            $i = "$($r.WhoChangedId)".ToLowerInvariant()
            if (-not $by.Contains($i)) { $by[$i] = [ordered]@{ i = $i; t = "$($r.ObjectType)"; c = [System.Collections.Generic.List[object]]::new() } }
            if ($by[$i].c.Count -lt 5) { $by[$i].c.Add([ordered]@{ a = "$($r.Attribute)"; o = $(if ($r.OldValue -is [string]) { $r.OldValue }); n = $(if ($r.NewValue -is [string]) { $r.NewValue }); b = $(if ($r.ChangedBy -is [string]) { $r.ChangedBy }); at = $(if ($r.AtUtc -is [datetime]) { $r.AtUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }) }) }
        }
        foreach ($x in @($Also | Where-Object { $_ -and $_.Id })) { $i = "$($x.Id)".ToLowerInvariant(); if (-not $by.Contains($i)) { $by[$i] = [ordered]@{ i = $i; t = "$($x.Type)"; c = @() } } }
        @{ who = @($by.Values | Select-Object -First $script:EpsTgtStopWhoMax); whoTotal = $by.Count }
    } catch { $null }
}

function Add-EpsTgtStopContext {
    # ENGINE. A stop's detail + its who (Get-EpsTgtStopWho; nothing added when it could not be read - Update-EpsTgtStopContext tries again)
    param([Parameter(Mandatory)][string]$ConnectionString, $Detail, [string]$Type = '', [string[]]$Ids, [object[]]$Also = @())
    $d = [ordered]@{}; foreach ($k in @($Detail.Keys)) { $d[$k] = $Detail[$k] }
    $q = @{ ConnectionString = $ConnectionString; Type = $Type; Also = $Also }; if ($PSBoundParameters.ContainsKey('Ids')) { $q.Ids = $Ids }
    $w = Get-EpsTgtStopWho @q; if ($w) { $d.who = @($w.who); $d.whoTotal = $w.whoTotal }
    $d
}

function Update-EpsTgtStopContext {
    # ENGINE (the membership run): an open stop without its who - raised before this version - gets it from the changes around the time it was
    # raised. Nothing else in the stop changes. -> the number of stops completed
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $n = 0
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT s.StopId AS ContextStopId, s.Scope, s.Reason, s.RaisedAtUtc, s.DetailJson, CASE WHEN ISJSON(p.PlanJson) = 1 THEN JSON_QUERY(p.PlanJson, '$.heldRemoveIds') END AS HeldIds
FROM eps.TgtStop s LEFT JOIN eps.TgtMembershipPlan p ON s.Scope = N'Group' AND p.GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, s.ScopeKey)
WHERE s.ReleasedAtUtc IS NULL AND s.Status = N'Open' AND (s.DetailJson IS NULL OR ISJSON(s.DetailJson) = 0 OR JSON_QUERY(s.DetailJson, '$.who') IS NULL);
'@)) {
        if (-not $s -or -not $s.ContextStopId) { continue }
        $q = @{ ConnectionString = $ConnectionString; AtUtc = $s.RaisedAtUtc }
        if ("$($s.Scope)" -eq 'Group') { $q.Ids = @(if ($s.HeldIds -is [string]) { ConvertFrom-Json -InputObject $s.HeldIds }) }
        else { $ty = @([regex]::Matches("$($s.Reason)", '\bof \d+ (user|device)s\b') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique); if ($ty.Count -eq 1) { $q.Type = $ty[0] } }
        $w = Get-EpsTgtStopWho @q; if (-not $w) { continue }
        $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$s.ContextStopId; w = (ConvertTo-Json -InputObject @($w.who) -Depth 5 -Compress); t = [int]$w.whoTotal } -Query @'
UPDATE eps.TgtStop SET DetailJson = JSON_MODIFY(JSON_MODIFY(CASE WHEN ISJSON(DetailJson) = 1 THEN DetailJson ELSE N'{}' END, '$.who', JSON_QUERY(@w)), '$.whoTotal', @t) WHERE StopId = @i AND ReleasedAtUtc IS NULL;
'@)
    }
    if ($n) { & $Log 'Info' "  $n held change(s): who and what they counted was added" }
    $n
}

function Add-EpsTgtStop {
    # one fired stop (never twice for the same open scope + kind); returns its id. -Scope 'tenant' | 'group:<objectId>' |
    # 'package:<id>' -> CORE's eps.TgtStop (Scope Tenant | Group | Package, ScopeKey)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Reason, $Detail, [string]$RunId)
    $sc = 'Tenant'; $key = 'tenant'
    if ($Scope -match '^(?i)group:(.+)$') { $sc = 'Group'; $key = $Matches[1] } elseif ($Scope -match '^(?i)package:(.+)$') { $sc = 'Package'; $key = $Matches[1] }
    $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $sc; sk = $key; k = $Kind; r = $Reason.Substring(0, [math]::Min(1000, $Reason.Length)); d = $(if ($Detail) { ConvertTo-Json -InputObject $Detail -Depth 8 -Compress } else { [DBNull]::Value }); run = $(if ($RunId) { [guid]$RunId } else { [DBNull]::Value }) } -Query @'
IF NOT EXISTS (SELECT 1 FROM eps.TgtStop WHERE Scope = @s AND ScopeKey = @sk AND Kind = @k AND ReleasedAtUtc IS NULL)
INSERT INTO eps.TgtStop (Scope, ScopeKey, Kind, RunId, Reason, DetailJson) OUTPUT INSERTED.StopId VALUES (@s, @sk, @k, @run, @r, @d);
'@
    # 2.1.138 GUARD-1.2 (Invardia's audit): a NEW stop writes the same audit row as every other held change (one that is open already writes
    # none); its mail is the run's own stop mail (Send-EpsTgtStopAlert). The audit never stops the hold
    if ("$id" -and (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue)) {
        try {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'guard.event.trip' -Actor 'engine' -ActorSource 'job' -Target "Guard|eps.targeting.$($Kind.ToLowerInvariant() -replace '[^a-z0-9-]', '')" -Outcome 'held' `
                -OutcomeText $Reason.Substring(0, [math]::Min(1000, $Reason.Length)) -After ([ordered]@{ stopId = "$id"; scope = $sc; key = $key; detail = $(if ($Detail -is [System.Collections.IDictionary]) { $dA = [ordered]@{}; foreach ($k0 in @($Detail.Keys)) { if ($k0 -ne 'who') { $dA[$k0] = $Detail[$k0] } }; $dA } else { $Detail }) }) -RunId $RunId)   # (the people stay with the stop)
        } catch { Write-Host "  guard trip: the audit row of stop $id could not be written" }
    }
    "$id"
}

function New-EpsTgtStopDetail {
    <# PURE. 2.1.114 GUARD-HEALS-1: the numbers a group stop carries (the preview, the release's approved counts, the mail): a removal
       stop approves its REMOVALS only (adds 0 - additions never wait); a hold of every write (BreakGlass) both. #>
    param([Parameter(Mandatory)]$Plan)
    $remOnly = -not ($Plan.Stop -and $Plan.Stop.HoldAll) -and "$($Plan.StopKind)" -ne 'BreakGlass'
    [ordered]@{ rule = 'GUARD-HEALS-1'; part = $(if ($remOnly) { 'removals' } else { 'all' })
                adds = $(if ($remOnly) { 0 } else { @($Plan.Adds).Count }); removes = @($Plan.Removes).Count + @($Plan.HeldRemoves).Count
                actual = $Plan.ActualCount; expected = $Plan.ExpectedCount; base = $(if ($Plan.Stop) { $Plan.Stop.Base }); limit = $(if ($Plan.Stop) { $Plan.Stop.Limit }) }
}

function Close-EpsTgtNeedlessStops {
    <#
      2.1.111, the membership run (before its plan). Closes the OPEN group stops that are no longer needed, each audited
      (eps.ConfigChange, entity TgtStop, actor 'engine') and taken out of -Snapshot.OpenStops so this run fills the group:
        GUARD-WHERE-IT-MATTERS-1: the group is used by nothing (Test-EpsTgtGroupInUse = $false) -> 'not needed - the group is used by nothing'
      A closed stop is never an approval (ConsumedAtUtc set): the run plans the group again under the stops that apply.
      Returns the closed stop ids.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][hashtable]$Snapshot, $Settings = $script:EpsTgtDefaults, [scriptblock]$Log = { param($l, $m) })
    $byId = @{}; foreach ($g in @($Snapshot.Groups | Where-Object { $_ })) { $byId["$($g.ObjectId)".ToLowerInvariant()] = $g }
    # 2.1.114 GUARD-HEALS-1: also a 'group' stop raised under the OLD rules (its detail has no rule GUARD-HEALS-1: a mass ADD, a
    # single removal from an exclude group, ...) - closed, audited; this run checks the group again under the new rules and raises
    # a new stop only for a change that could lock people out (a run that would empty a used group, the break-glass group)
    $open = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT StopId, ScopeKey, Kind, Reason, DetailJson FROM eps.TgtStop WHERE Scope = N'Group' AND Status = N'Open' AND ReleasedAtUtc IS NULL ORDER BY StopId")
    if (-not $open.Count) { return @() }
    $who = $null
    $closed = [System.Collections.Generic.List[string]]::new(); $gone = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $kept = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($o in $open) {
        $gid = "$($o.ScopeKey)".ToLowerInvariant(); $g = $byId[$gid]
        $why = $null
        if ($g -and -not (Test-EpsTgtGroupInUse -Group $g)) { $why = 'not needed - the group is used by nothing' }
        elseif ("$($o.Kind)" -eq 'group' -and "$($o.DetailJson)" -notmatch '"rule"\s*:\s*"GUARD-HEALS-1"' -and "$($o.Reason)" -notmatch 'leave it empty') { $why = 'raised under the rules before 2.1.114 - the run checks the change again and holds only a run that would empty a group a policy uses (framework 12.21: block only damage that does not heal)' }
        if (-not $why) { [void]$kept.Add($gid); continue }
        $p = @{ i = [long]$o.StopId; r = $why } + (New-EpsJournalParameters -Actor 'engine' -Entity 'TgtStop' -Key "$($o.StopId)" -Action 'Update' -Before ([ordered]@{ scope = 'Group'; key = $gid; kind = "$($o.Kind)"; reason = "$($o.Reason)" } | ConvertTo-Json -Compress) -After ([ordered]@{ released = $true; closedBy = 'engine'; reason = $why } | ConvertTo-Json -Compress))
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.TgtStop SET Status = N'Released', ReleasedAtUtc = SYSUTCDATETIME(), ReleasedBy = N'engine', ReleaseReason = @r, ConsumedAtUtc = SYSUTCDATETIME() WHERE StopId = @i AND ReleasedAtUtc IS NULL;
IF @@ROWCOUNT = 1 INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source, CommitId) VALUES (@ja, @je, @jk, @jact, @jb, @jaf, N'engine', CONVERT(NVARCHAR(64), NEWID()));
COMMIT;
"@)
        $closed.Add("$($o.StopId)"); [void]$gone.Add($gid)
        & $Log 'Info' "  stop $($o.StopId) ($($o.Kind)) on $(if ($g) { $g.Name } else { $gid }) closed: $why"
    }
    if ($Snapshot.OpenStops -and $gone.Count) { $Snapshot.OpenStops.Groups = @(@($Snapshot.OpenStops.Groups) | Where-Object { -not $gone.Contains("$_") -or $kept.Contains("$_") }) }
    , $closed.ToArray()
}

function Send-EpsTgtStopAlert {
    # item 16: an immediate mail when a stop fires. Never throws.
    # 2.1.114 GUARD-HEALS-1 (owner 2026-12-09: "Action needed" mails must be rare): a GROUP stop mail goes at most
    # ONCE a day per install (eps.TgtStop.AlertedAtUtc), with EVERY open group stop not mailed yet - those of the day's later runs
    # ride on the next mail. Nothing to list = no mail.
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [string]$What = 'EPS-assigned groups: membership writes stopped')
    try {
        $list = @($Rows | Where-Object { $_ })
            $last = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT MAX(AlertedAtUtc) FROM eps.TgtStop WHERE Scope = N'Group' AND AlertedAtUtc > DATEADD(hour, -24, SYSUTCDATETIME())"
            if ($last -is [datetime]) { return @{ Sent = $false; Reason = "one stop mail a day: the last went at $($last.ToString('u')) - the stops are listed on Targeting > Safety stops" } }
            $open = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT s.StopId, COALESCE(g.DisplayName, s.ScopeKey) AS GroupName, s.Reason FROM eps.TgtStop s
LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, s.ScopeKey)
WHERE s.Scope = N'Group' AND s.Status = N'Open' AND s.ReleasedAtUtc IS NULL AND s.AlertedAtUtc IS NULL ORDER BY s.StopId
'@ | Where-Object { $_ -and $_.StopId })
            if ($open.Count) { $list = @($open | ForEach-Object { @{ Group = "$($_.GroupName)"; Stop = "$($_.Reason)" } }) }
        if (-not $list.Count) { return @{ Sent = $false; Reason = 'nothing held - no mail' } }
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        # 2.1.147 HELD-CONTEXT-1: who and what, which groups wait, and what letting it through does - the page's own rows
        $cx = @(); if (Get-Command Get-EpsTgtStopRows -ErrorAction SilentlyContinue) { try { $cx = @(Get-EpsTgtStopRows -ConnectionString $ConnectionString | Where-Object { $_ -and $_.happened }) } catch { $cx = @() } }
        $mr = @(foreach ($c0 in $cx) { [pscustomobject]@{ 'What happened' = "$($c0.happened)"; 'What waits' = "$($c0.waitsText)"; 'Why it stopped' = "$($c0.whyShort)"; 'If you let it through' = "$($c0.releaseText)" } })
        $html = New-EpsMailBody -Summary "A change that could lock people out is held: $($list.Count) group(s) below. Only the held part waits (a run that would empty a group a policy uses, or a change to the break-glass group); every other change was written and can be undone. One mail a day lists them." `
            -Rows $(if ($mr.Count) { $mr } else { @($list | ForEach-Object { [pscustomobject]@{ Group = "$($_.Group)"; Stop = "$($_.Stop)" } }) }) -Columns $(if ($mr.Count) { 'What happened', 'What waits', 'Why it stopped', 'If you let it through' } else { 'Group', 'Stop' }) `
            -WhatToDo 'Open Guards, read who and what of each held change, and let it through (SuperAdmin) or fix the cause.' -ButtonText 'Open Guards' -ButtonPage 'guards' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; PortalEnvironmentId = "$($cfg.InvardiaEnvironmentId)" }   # 2.1.122 UPLINK-CAUSES: the portal line
        # 2.1.142 MAIL-2 pts 1 + 2: each recipient's Notifications settings (Changes waiting for a grant or an approver; critical)
        $sent = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What $What -Severity 'Action needed') -Html $html -Importance 'high' -PrefType 'grant' -Severity 'critical'
        # review A (MEDIUM 1): marked as mailed ONLY when the mail went (as EPS-CaManage) - a mail not set up or a sendMail error
        # leaves them unmarked, so the next run mails them and the 24 h cap is not started by a mail nobody got
        if ($sent -and $sent.Sent -eq $true) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "UPDATE eps.TgtStop SET AlertedAtUtc = SYSUTCDATETIME() WHERE Scope = N'Group' AND Status = N'Open' AND ReleasedAtUtc IS NULL AND AlertedAtUtc IS NULL") }
        $sent
    } catch { @{ Sent = $false; Reason = "$($_.Exception.Message)" } }
}

# ---- 2.1.150 BG-LIST-FILL-1 (owner 2026-12-17: "yes, build it filled from the break-glass list"): a hand change in a list-filled break-glass
# group is put back by the run and alerted AT ONCE (who, by whom when Entra's audit log says, put back or not). One mail per change and day
# (eps.UplinkState 'breakglass.handchange'); the run log has every one --------------------------------------------------------------------
$script:EpsBgHandStateName = 'breakglass.handchange'
function Test-EpsTgtListFilledGroup {
    # SQL READ. $true when this group is a break-glass group filled from the list (an Assigned group of a break-glass definition, under
    # EPS-assigned). A read that fails = $false (the break-glass group's own guards still hold)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    try {
        $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId; n = 'CA.GroupType' } -Query 'SELECT g.DefinitionId AS LfDef, g.GroupType AS LfType, (SELECT TOP (1) Value FROM eps.Setting WHERE Name = @n) AS LfGt FROM eps.TgtGroupSnap g WHERE g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
        [bool]($r -and "$($r.LfType)" -eq 'Assigned' -and (Test-EpsBreakGlassListFill -DefinitionId "$($r.LfDef)" -GroupType "$($r.LfGt)".Trim().Trim('"').Trim()))
    } catch { $false }
}
function Get-EpsBreakGlassHandRows {
    # PURE. The plans with a hand change -> one row per member: @{ Key; GroupId; Group; MemberId; Change; PutBack ($true / $false); Why }
    param([object[]]$Plans = @(), [hashtable]$Live = @{}, [string]$Hold = '')
    @(foreach ($p in @($Plans | Where-Object { $_ -and $_.ListFill })) {
        $res = $p.ApplyResult
        $done = @{}; if ($res) { foreach ($x in @(@($res.Applied) + @($res.Skipped | Where-Object { -not $_.Gone }))) { if ($x) { $done["$($x.Action)|$("$($x.Id)".ToLowerInvariant())"] = 1 } } }
        $why = if ($Live -and $Live.ContainsKey("$($p.PackageId)") -and -not $Live["$($p.PackageId)"]) { "'EPS fills groups' is off" } elseif ($Hold) { $Hold } elseif ($p.Status -ne 'ok') { "$(@($p.Reasons)[-1])" } elseif (-not $res) { 'membership writes are stopped' } else { 'the write failed - see the run log' }
        foreach ($c in @(@($p.HandAdded | ForEach-Object { @{ Id = "$_"; Change = 'added by hand'; Act = 'Remove' } }) + @($p.HandRemoved | ForEach-Object { @{ Id = "$_"; Change = 'removed by hand'; Act = 'Add' } }))) {
            $ok = [bool]$done["$($c.Act)|$($c.Id)"]
            @{ Key = "$($p.GroupObjectId)|$($c.Id)|$($c.Act)".ToLowerInvariant(); GroupId = "$($p.GroupObjectId)"; Group = "$($p.Name)"; MemberId = $c.Id; Change = $c.Change; PutBack = $ok; Why = $(if ($ok) { '' } else { $why }) }
        }
    })
}
function Find-EpsBreakGlassGroupChanger {
    <# ENGINE (GET only; AuditLog.Read.All - the engine holds it, as Find-EpsCaPolicyChanger). Who added -MemberId to, or removed it from, the
       group -GroupObjectId in the last 7 days -> the user principal name / app, or '' (not in the log, or the log cannot be read). Never throws. #>
    param([Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$MemberId, [ValidateSet('added by hand', 'removed by hand')][string]$Change = 'added by hand')
    if ("$MemberId" -notmatch '^[0-9a-fA-F-]{36}$' -or "$GroupObjectId" -notmatch '^[0-9a-fA-F-]{36}$') { return '' }
    $act = if ($Change -eq 'added by hand') { 'Add member to group' } else { 'Remove member from group' }
    $f = "activityDateTime ge $([datetime]::UtcNow.AddDays(-7).ToString('yyyy-MM-ddTHH:mm:ssZ')) and activityDisplayName eq '$act' and targetResources/any(t:t/id eq '$("$MemberId".ToLowerInvariant())')"
    $rows = try { @(Invoke-EpsGraph -Path "auditLogs/directoryAudits?`$filter=$([uri]::EscapeDataString($f))&`$top=50" -All) } catch { return '' }
    $g = "$GroupObjectId".ToLowerInvariant()
    $hit = @($rows | Where-Object { $_ -and (@($_.targetResources | Where-Object { "$($_.id)".ToLowerInvariant() -eq $g }).Count -or "$(ConvertTo-Json -InputObject @($_.targetResources) -Depth 6 -Compress)".ToLowerInvariant().Contains($g)) } | Sort-Object { [datetime]$_.activityDateTime } -Descending)[0]
    if (-not $hit) { return '' }
    if ($hit.initiatedBy.user -and "$($hit.initiatedBy.user.userPrincipalName)") { return "$($hit.initiatedBy.user.userPrincipalName)" }
    if ($hit.initiatedBy.app -and "$($hit.initiatedBy.app.displayName)") { return "the app $($hit.initiatedBy.app.displayName)" }
    ''
}
function Send-EpsBreakGlassHandAlert {
    # ENGINE. The alert mail of the hand changes in the list-filled break-glass groups (critical, a security mail). A change mailed in the last
    # 24 h is not mailed again (still in the run log). Never throws. -> @{ Sent; Rows; Text }
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Plans = @(), [hashtable]$Live = @{}, [string]$Hold = '', [scriptblock]$Log = { param($l, $m) })
    try {
        $rows = @(Get-EpsBreakGlassHandRows -Plans $Plans -Live $Live -Hold $Hold)
        if (-not $rows.Count) { return @{ Sent = $false; Rows = 0; Text = 'no hand change' } }
        $who = Get-EpsTgtMemberWho -ConnectionString $ConnectionString -Ids @($rows | ForEach-Object { $_.MemberId })
        foreach ($r in $rows) { & $Log 'Warning' "  break-glass group $($r.Group): $(if ($who[$r.MemberId]) { $who[$r.MemberId] } else { $r.MemberId }) was $($r.Change) - $(if ($r.PutBack) { 'put back' } else { "not put back: $($r.Why)" })" }
        $state = @{}
        $v = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsBgHandStateName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"
        if ($v.Trim().StartsWith('{')) { try { $j = $v | ConvertFrom-Json; foreach ($pp in @($j.PSObject.Properties)) { $at = [datetime]::MinValue; $ok = if ($pp.Value -is [datetime]) { $at = $pp.Value.ToUniversalTime(); $true } else { [datetime]::TryParse("$($pp.Value)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at) }; if ($ok -and $at -gt [datetime]::UtcNow.AddHours(-24)) { $state[$pp.Name] = $at.ToString('yyyy-MM-ddTHH:mm:ssZ') } } } catch { } }
        $new = @($rows | Where-Object { -not $state.ContainsKey($_.Key) })
        if (-not $new.Count) { return @{ Sent = $false; Rows = $rows.Count; Text = "$($rows.Count) hand change(s) - mailed in the last 24 h already" } }
        $show = @($new | Select-Object -First 20)
        $tbl = @(foreach ($r in $show) { [pscustomobject]@{ Group = $r.Group; Member = $(if ($who[$r.MemberId]) { $who[$r.MemberId] } else { $r.MemberId }); Change = $r.Change; By = $(if ($b = Find-EpsBreakGlassGroupChanger -GroupObjectId $r.GroupId -MemberId $r.MemberId -Change $r.Change) { $b } else { 'not in the audit log' }); 'Put back' = $(if ($r.PutBack) { 'yes' } else { "not yet: $($r.Why)" }) } })
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        $html = New-EpsMailBody -Summary "Somebody changed the members of a break-glass group by hand: $($new.Count) change(s). These groups take their members only from the break-glass list, so Entra Policy Suite puts every hand change back. A person added to a break-glass group is left out of every Conditional Access policy." `
            -Rows $tbl -Columns 'Group', 'Member', 'Change', 'By', 'Put back' `
            -WhatToDo 'Check who made the change and why. To change who is a break-glass account, change the list: Get Started > Break-glass accounts.' -ButtonText 'Open Get Started' -ButtonPage 'onboarding' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; PortalEnvironmentId = "$($cfg.InvardiaEnvironmentId)" }
        $sent = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What 'Break-glass group changed by hand' -Severity 'Action needed') -Html $html -Importance 'high' -PrefType 'tamper' -Severity 'critical' -SecurityAlert
        if ($sent -and $sent.Sent -eq $true) {
            $now = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); foreach ($r in $new) { $state[$r.Key] = $now }
            $keep = [ordered]@{}; foreach ($k in @($state.Keys | Sort-Object { "$($state[$_])" } -Descending | Select-Object -First 30)) { $keep[$k] = $state[$k] }   # the column holds 4000 characters
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsBgHandStateName; v = (ConvertTo-Json -InputObject $keep -Compress) } -Query @'
MERGE eps.UplinkState WITH (HOLDLOCK) AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);
'@)
        }
        @{ Sent = [bool]($sent -and $sent.Sent -eq $true); Rows = $rows.Count; Text = "$($new.Count) hand change(s) alerted$(if (-not ($sent -and $sent.Sent -eq $true)) { " - the mail was not sent ($($sent.Reason))" })" }
    } catch { @{ Sent = $false; Rows = 0; Text = "the alert failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

# ---- the ledger and the rolling counts (items 5, 37) -----------------------------------------------------------------------
function Get-EpsTgtLedger {
    # group -> the members EPS added and still holds as added: the LAST APPLIED row per member is an Add (a failed write never counts)
    # 2.1.138 PILOT-MEMBERS-1: a person picked by hand (Get-EpsTgtPicks, active) is NOT the engine's - never in the ledger, so a run of an
    # AutoReport / AutoAllowManual group never takes them out again
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupObjectIds = @())
    $out = @{}; $picks = Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds $GroupObjectIds
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT x.GroupObjectId, x.MemberId FROM (
  SELECT GroupObjectId, MemberId, Action, ROW_NUMBER() OVER (PARTITION BY GroupObjectId, MemberId ORDER BY ChangeId DESC) AS rn
  FROM eps.GroupMemberChange WHERE Status = N'Applied' AND Mode = N'Live') AS x
WHERE x.rn = 1 AND x.Action = N'Add'
'@)) {
        $g = "$($r.GroupObjectId)"; if ($GroupObjectIds.Count -and $GroupObjectIds -notcontains $g) { continue }
        $pg = $picks[$g.ToLowerInvariant()]; if ($pg -and $pg.ContainsKey("$($r.MemberId)".ToLowerInvariant())) { continue }
        if (-not $out.ContainsKey($g)) { $out[$g] = [System.Collections.Generic.List[string]]::new() }
        $out[$g].Add("$($r.MemberId)")
    }
    $out
}

function Get-EpsTgtPicks {
    <# SQL READ. 2.1.138 PILOT-MEMBERS-1: the ACTIVE hand-picks - group (lower case) -> @{ member (lower case) = @{ Id; Type; UntilUtc; By;
       AtUtc } }. A pick = the member's last pick event is an Add made by a person (Reason "Targeting Manual ..."; Applied, or Skipped = the
       member was in the group already, e.g. through the tag) whose end date has not passed. A later removal - anyone's applied one, or a
       person's record-only one (Skipped) - ends it. Only the pairs a person ever added are numbered (PERF-REGRESS-1). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$GroupObjectIds = @())
    $out = @{}; $ids = @($GroupObjectIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' })
    $in = if ($ids.Count) { ' AND GroupObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@g))' } else { '' }
    $p = @{}; if ($ids.Count) { $p.g = (ConvertTo-Json -InputObject $ids -Compress) }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query @"
WITH p AS (
  SELECT DISTINCT GroupObjectId, MemberId FROM eps.GroupMemberChange
  WHERE Action = N'Add' AND Mode = N'Live' AND Status IN (N'Applied', N'Skipped') AND Reason LIKE N'Targeting Manual%' AND Actor <> N'engine'$in)
SELECT CONVERT(NVARCHAR(40), x.GroupObjectId) AS PickGroupId, CONVERT(NVARCHAR(40), x.MemberId) AS PickMemberId, x.MemberType, x.ExpiresUtc, x.Actor, x.AtUtc FROM (
  SELECT c.GroupObjectId, c.MemberId, c.MemberType, c.Action, c.ExpiresUtc, c.Actor, c.AtUtc, ROW_NUMBER() OVER (PARTITION BY c.GroupObjectId, c.MemberId ORDER BY c.ChangeId DESC) AS rn
  FROM eps.GroupMemberChange c JOIN p ON p.GroupObjectId = c.GroupObjectId AND p.MemberId = c.MemberId
  WHERE c.Mode = N'Live' AND ((c.Reason LIKE N'Targeting Manual%' AND c.Actor <> N'engine' AND c.Status IN (N'Applied', N'Skipped')) OR (c.Action = N'Remove' AND c.Status = N'Applied'))) AS x
WHERE x.rn = 1 AND x.Action = N'Add' AND (x.ExpiresUtc IS NULL OR x.ExpiresUtc > SYSUTCDATETIME())
"@)) {
        if (-not $r -or -not $r.PickMemberId) { continue }
        $g = "$($r.PickGroupId)".ToLowerInvariant(); if (-not $out.ContainsKey($g)) { $out[$g] = @{} }
        $out[$g]["$($r.PickMemberId)".ToLowerInvariant()] = @{ Id = "$($r.PickMemberId)".ToLowerInvariant(); Type = "$($r.MemberType)"; UntilUtc = $(if ($r.ExpiresUtc -is [datetime]) { [datetime]::SpecifyKind($r.ExpiresUtc, 'Utc') }); By = "$($r.Actor)"; AtUtc = $r.AtUtc }
    }
    $out
}

function Get-EpsTgtRollingCounts {
    # the APPLIED changes of the last 24 h: per group @{ Adds; Removes }, and per object type the distinct objects removed
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$ExceptRunId)
    $g = @{}; $t = @{ user = 0; device = 0 }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT GroupObjectId, Action, COUNT(*) AS N FROM eps.GroupMemberChange WHERE Status = N'Applied' AND AtUtc > DATEADD(hour, -24, SYSUTCDATETIME()) GROUP BY GroupObjectId, Action")) {
        $k = "$($r.GroupObjectId)"; if (-not $g.ContainsKey($k)) { $g[$k] = @{ Adds = 0; Removes = 0 } }
        if ("$($r.Action)" -eq 'Add') { $g[$k].Adds = [int]$r.N } else { $g[$k].Removes = [int]$r.N }
    }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT MemberType, COUNT(DISTINCT MemberId) AS N FROM eps.GroupMemberChange WHERE Status = N'Applied' AND Action = N'Remove' AND AtUtc > DATEADD(hour, -24, SYSUTCDATETIME()) GROUP BY MemberType")) { if ("$($r.MemberType)" -in 'user', 'device') { $t["$($r.MemberType)"] = [int]$r.N } }
    @{ Groups = $g; RemovedByType = $t }
}


# ---- the snapshot from CORE's tables + Graph ------------------------------------------------------------------------------
function Get-EpsTgtGroupFilter {
    <# PURE (2.1.99). The filter ONE managed group is evaluated by - the same choice as Get-EpsTgtInScope / Update-EpsTgtExpectedCounts:
       Get-EpsTgtGroupScopeBasis gives the stage (a widened Pilot group: the highest _pilotN of its live rule or its Dynamic
       twin's) or the live rule AS WRITTEN (a legacy pilot rule); else New-EpsTgtFilter of the CONTENT definition (its package
       from -Content, so a custom package works). -> @{ Ready; Filter ($null + Ready = nobody expected by attributes: a hand-picked
       group); Why }. Not ready (fail closed): no definition, the stage cannot be told, the rule cannot be read or made, or no
       object of the group's type has been synced (-Synced @{ user; device } counts) - never "nobody". #>
    param($Definition, [Parameter(Mandatory)]$Content, [string]$Rule, [string]$TwinRule, [string]$Target = 'User', [hashtable]$Synced = @{}, [hashtable]$Cache = @{})
    $no = { param($w) @{ Ready = $false; Filter = $null; Why = "fail closed: $w" } }
    if (-not $Definition) { return (& $no 'the group has no definition in the content') }
    $types = switch ($Target) { 'Device' { @('device') } 'Mixed' { @('user', 'device') } default { @('user') } }
    foreach ($t in $types) { if ($Synced.ContainsKey($t) -and -not [int]$Synced[$t]) { return (& $no "no $t has been synced yet (TargetingSync)") } }
    $basis = Get-EpsTgtGroupScopeBasis -Definition $Definition -Content $Content -Rule $Rule -TwinRule $TwinRule
    if ($basis.Rule) {
        $k = "rule|$($basis.Rule)"
        if (-not $Cache.ContainsKey($k)) { $Cache[$k] = try { @{ F = (ConvertFrom-EpsTgtRule -Rule "$($basis.Rule)") } } catch { @{ E = "the group's live rule cannot be read: $((("$($_.Exception.Message)") -split "`n")[0])" } } }
    } else {
        if (-not $basis.Stage) { return (& $no 'the pilot stage of the group cannot be told from its rule') }
        $k = "$($Definition.id)|$($basis.Stage)"
        if (-not $Cache.ContainsKey($k)) { $Cache[$k] = try { @{ F = (New-EpsTgtFilter -Definition $Definition -Stage $basis.Stage -Content $Content) } } catch { @{ E = "the filter cannot be made: $((("$($_.Exception.Message)") -split "`n")[0])" } } }
    }
    $x = $Cache[$k]
    if ($x.E) { return (& $no $x.E) }
    @{ Ready = $true; Filter = $x.F; Why = '' }
}

function Get-EpsTgtMembershipSnapshot {
    <#
      The run's ONE snapshot (item 1): the managed groups of the packages (CORE: eps.TgtGroupSnap + TgtDefinition +
      TgtLinkSnap), their members read LIVE (Graph, fresh - item 40 B), the modes (TgtGroupInstance.AssignmentMode), the ledger, the
      rolling counts, the released group stops, and the users / devices with the attributes the dimensions read.
      2.1.99 (the evaluation fix; owner 2026-12-07 "eps can do it by add remove members in a group much faster"): each group
      carries its CONTENT definition (Get-EpsTgtContent - with its package; custom packages too) and its FILTER, made as
      Get-EpsTgtInScope / Update-EpsTgtExpectedCounts make it (Get-EpsTgtGroupScopeBasis: the generator at the group's stage, or
      the live rule as written for a legacy pilot group); the objects are TargetingSync's attribute cache (eps.TgtObject, kept
      by the users / devices delta, every attribute the rules read) with their attributes in Attr. FAIL CLOSED: no definition,
      no stage, an unreadable rule, or no synced object of the group's type = the group is unavailable (nothing is written).
      -PackageIds empty = every package of the content (CA, Intune and the custom packages). A read that fails throws: the
      whole run then writes nothing (fail closed).
    #>
    # -Scoped (2.1.150, the scoped fill): @{ Ids = @{ user = @(ids); device = @(ids) }; MemberOf = @{ id = HashSet of group ids } } - only
    # these objects are evaluated, each Assigned group's Members are THEIR direct memberships (read live by id, Read-EpsTgtObjectsById) and
    # its ActualCount the stored member count (the stops measure against the real size; no count = the group waits for the hourly run).
    # No member list is read per group: the plan only adds or removes these objects (Get-EpsTgtPlan -Only). Dynamic groups are left out.
    # -Lean (SCALE-OUT-1, DESIGN 20.9): the groups, their rules, links, stops and the break-glass accounts only - no people, no members, no history;
    # StoredCount = the stored number, InUse $false = nothing seems to use it (whether it sits in another group is asked by the caller when it matters)
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$PackageIds = @(), [hashtable]$Scoped, [switch]$Lean)
    $content = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    if (-not @($PackageIds).Count) { $PackageIds = @($content.Packages.Keys | ForEach-Object { "$_" }) }
    $pk = ConvertTo-Json -InputObject @($PackageIds) -Compress
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $pk } -Query @'
SELECT g.ObjectId, g.DisplayName, g.DefinitionId, g.PackageId, g.GroupType, g.Lifecycle, g.Role, g.Target, g.RoleAssignable, g.Unmanaged, g.MembershipRule, g.MemberCount, m.AssignmentMode AS Mode
FROM eps.TgtGroupSnap g LEFT JOIN eps.TgtGroupInstance m ON m.ObjectId = g.ObjectId
WHERE g.Unmanaged = 0 AND g.AdoptedBy IS NULL AND g.PackageId IN (SELECT value FROM OPENJSON(@p))
'@)   # 2.1.110 TGT-USED-IS-MANAGED-1: a group managed by its use (AdoptedBy) has no definition - the engine never fills it
    $dynRule = @{}; foreach ($r in $rows) { if ("$($r.GroupType)" -eq 'Dynamic' -and $r.DefinitionId -is [string]) { $dynRule["$($r.DefinitionId)"] = $(if ($r.MembershipRule -is [string]) { "$($r.MembershipRule)" }) } }
    # the synced users / devices with their attributes (the same objects the expected counts are evaluated over)
    $objects = [System.Collections.Generic.List[object]]::new()
    if ($Scoped) {
        # 2.1.160: the objects' attributes are read slice by slice below, when the groups' rules are known - never those of a whole queue at once
        $synced = @{}; foreach ($t in 'user', 'device') { $synced[$t] = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $t } -Query 'SELECT COUNT(*) FROM eps.TgtObject WHERE ObjectType = @t AND Deleted = 0') }
        $existing = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT DISTINCT CONVERT(NVARCHAR(40), GroupObjectId) AS G, MemberType FROM eps.TgtMemberSnap')) { $k = "$($x.G)".ToLowerInvariant(); if (-not $existing.ContainsKey($k)) { $existing[$k] = [System.Collections.Generic.List[string]]::new() }; $existing[$k].Add("$($x.MemberType)") }
    } elseif ($Lean) {
        $synced = @{}; foreach ($t in 'user', 'device') { $synced[$t] = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $t } -Query 'SELECT COUNT(*) FROM eps.TgtJudge WHERE ObjectType = @t') }
        # the break-glass accounts are also found by the sign-in name of a stored person
        foreach ($o in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), j.ObjectId) AS Id, j.Upn FROM eps.TgtJudge j JOIN eps.BreakGlassAccount b ON b.UserPrincipalName = j.Upn WHERE b.Enabled = 1')) { if ($o -and $o.Id) { $objects.Add(@{ Id = "$($o.Id)".ToLowerInvariant(); Type = 'user'; Attr = @{ userPrincipalName = "$($o.Upn)" } }) } }
    } else {
        foreach ($t in 'user', 'device') { foreach ($o in @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t)) { $objects.Add($o) } }
        $synced = @{ user = @($objects | Where-Object { $_.Type -eq 'user' }).Count; device = @($objects | Where-Object { $_.Type -eq 'device' }).Count }
    }
    $fcache = @{}
    $links = @{}; foreach ($l in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT ObjectId, TargetKind, Role FROM eps.TgtLinkSnap')) { $k = "$($l.ObjectId)".ToLowerInvariant(); if (-not $links.ContainsKey($k)) { $links[$k] = [System.Collections.Generic.List[object]]::new() }; $links[$k].Add(@{ Kind = "$($l.TargetKind)"; Role = "$($l.Role)" }) }
    # 2.1.111 GUARD-WHERE-IT-MATTERS-1: "used" = a CA include / exclude or an Intune assignment (TgtLinkSnap), or a switch / link
    # request to the group in the last 2 days (in use from the moment a policy is switched to it, before the next read). The
    # links are trusted only while the last Conditional Access read succeeded - else every group counts as used (fail closed).
    # review A (HIGH 1, MEDIUM 2): trusted only when the CA read AND every Intune type read succeeded within 24 h (an Intune type never
    # read = its groups would look unused); the parts are the sync's own list (Get-EpsTgtLinkParts)
    $linksTrusted = Test-EpsTgtLinksTrusted -ConnectionString $ConnectionString
    # ... and an IntuneAssign request keeps its groups in RequestJson.add (ToObjectId NULL) - those count as used too
    $switchedTo = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsTgtSwitchedToSql | ForEach-Object { "$($_.G)".ToLowerInvariant() } | Where-Object { $_ })
    # review M item 4: the break-glass group(s) - the name CORE's sync knows them by (Entra-CA-BreakGlassAccounts-*, also under
    # the EPS- prefix) and the managed break-glass group; every change to one stops for a review (Test-EpsTgtGroupStop)
    $bg = @(@(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT ObjectId FROM eps.ManagedGroup WHERE Name LIKE N'%BreakGlass%' AND ObjectId IS NOT NULL") +
            @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT ObjectId FROM eps.TgtGroupSnap WHERE $(Get-EpsBreakGlassGroupSql -ConnectionString $ConnectionString)") | Where-Object { $_ } | ForEach-Object { "$($_.ObjectId)".ToLowerInvariant() })
    # review M item 2: the stops still OPEN (group / package) - they hold their groups until a SuperAdmin releases them
    # 2.1.114 GUARD-HEALS-1: with each group stop's KIND (Kinds) - an open removal stop ('group') holds only the removals
    $openStops = @{ Groups = @(); Packages = @(); Kinds = @{} }
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Scope, ScopeKey, Kind FROM eps.TgtStop WHERE ReleasedAtUtc IS NULL AND Status = N'Open' AND $script:EpsTgtLiveStopSql AND Scope = N'Group'")) {
        if ("$($s.Scope)" -eq 'Group') {
            $sk = "$($s.ScopeKey)".ToLowerInvariant(); $openStops.Groups += $sk
            # a group with several open stops: the one that holds the most wins (BreakGlass holds every write)
            if (-not $openStops.Kinds.ContainsKey($sk) -or "$($s.Kind)" -eq 'BreakGlass') { $openStops.Kinds[$sk] = "$($s.Kind)" }
        } else { $openStops.Packages += "$($s.ScopeKey)" }
    }
    $scopedTypes = if ($Scoped) { @('user', 'device' | Where-Object { @($Scoped.Ids[$_] | Where-Object { $_ }).Count }) } else { @() }
    # 2.1.150 review B4: the hourly run takes an Assigned group's members from the snapshot the group delta keeps (Invoke-EpsTgtGroupDelta; the fill's own
    # writes follow it there) when that list is WHOLE (its length = its count, no group inside) and its batch was read within the last run; only the others
    # are listed live. The scoped fill leaves out a group nothing uses unless it is an EPS-assigned group of the mode its package chose (no memberOf call)
    $snapFresh = if ($Scoped -or $Lean) { $null } else { Get-EpsTgtFreshMemberSnaps -ConnectionString $ConnectionString }
    $asgMode = @{}; if ($Scoped) { foreach ($pp in 'CA', 'Intune') { $asgMode[$pp] = [bool]((Get-Command Get-EpsPackageGroupType -ErrorAction SilentlyContinue) -and "$(try { Get-EpsPackageGroupType -ConnectionString $ConnectionString -Package $pp } catch { '' })" -eq 'EpsAssigned') } }
    $groups = foreach ($r in $rows) {
        $gid = "$($r.ObjectId)".ToLowerInvariant()
        $actualCount = $null; $existingTypes = @()
        if ($Scoped) {
            # the scoped fill: Assigned groups with a known size, of a type the scope has; members = the scope's own memberships
            if ("$($r.GroupType)" -ne 'Assigned' -or $r.MemberCount -isnot [int]) { continue }
            $rt = "$($r.Target)"
            if (($rt -match '^(?i)users?$' -and $scopedTypes -notcontains 'user') -or ($rt -match '^(?i)devices?$' -and $scopedTypes -notcontains 'device')) { continue }
            if (-not (Test-EpsTgtScopedFillKeeps -Row $r -LinksTrusted $linksTrusted -Links @($links[$gid]) -SwitchedTo $switchedTo -AssignedMode $asgMode)) { continue }
            $actualCount = [int]$r.MemberCount; $existingTypes = @($existing[$gid])
            $mem = @(foreach ($t in $scopedTypes) { foreach ($sid in @($Scoped.Ids[$t])) { $ms = $Scoped.MemberOf["$sid".ToLowerInvariant()]; if ($ms -and $ms.Contains($gid)) { @{ Id = "$sid".ToLowerInvariant(); Type = $t } } } })
        }
        elseif ($Lean) { $mem = @() }
        else { $mem = if ("$($r.GroupType)" -eq 'Assigned' -and -not ($snapFresh -and $snapFresh.Contains($gid) -and $bg -notcontains $gid -and -not ("$($r.DefinitionId)" -like 'BreakGlassAccounts*'))) { @(Invoke-EpsGraph -Path "groups/$gid/members?`$select=id&`$top=999" -All | ForEach-Object { @{ Id = "$($_.id)"; Type = (ConvertTo-EpsTgtMemberType "$($_.'@odata.type')") } }) }
               else { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $gid } -Query 'SELECT MemberId, MemberType FROM eps.TgtMemberSnap WHERE GroupObjectId = @g' | ForEach-Object { @{ Id = "$($_.MemberId)"; Type = "$($_.MemberType)" } }) } }
        $def = if ($r.DefinitionId -is [string]) { $content.Definitions["$($r.DefinitionId)"] }
        $tgt = if ($def -and "$($def.target)" -eq 'Device') { 'Device' } elseif ($def -and "$($def.target)" -eq 'Both') { 'Mixed' } elseif ($def) { 'User' } else { "$($r.Target)" -replace '^(?i)users?$', 'User' -replace '^(?i)devices?$', 'Device' }
        $ev = Get-EpsTgtGroupFilter -Definition $def -Content $content -Rule $(if ($r.MembershipRule -is [string]) { "$($r.MembershipRule)" }) -TwinRule "$($dynRule["$($r.DefinitionId)"])" -Target $tgt -Synced $synced -Cache $fcache
        @{ ObjectId = $gid; Name = "$($r.DisplayName)"; PackageId = "$($r.PackageId)"; DefinitionId = "$($r.DefinitionId)"; Definition = $def; Lifecycle = "$($r.Lifecycle)"
           Filter = $ev.Filter; FilterReady = $ev.Ready; FilterWhy = $ev.Why
           Target = $tgt; GroupType = "$($r.GroupType)"; Mode = $(if ($r.Mode -is [string]) { "$($r.Mode)" } else { 'Manual' }); Role = $(if ("$($r.Role)" -match '(?i)^exclu' -or @($links[$gid] | Where-Object { $_ -and "$($_.Role)" -eq 'Exclude' }).Count) { 'Exclude' } else { 'Include' })
           Members = $mem; StoredCount = $(if ($r.MemberCount -is [int]) { $r.MemberCount }); ActualCount = $actualCount; ExistingTypes = @($existingTypes); Links = @($links[$gid]); RoleAssignable = ($r.RoleAssignable -eq $true); IsBreakGlass = ($bg -contains $gid.ToLowerInvariant()); PimManaged = $false; RestrictedAu = $false
           InUse = (-not $linksTrusted -or @($links[$gid] | Where-Object { $_ }).Count -gt 0 -or $switchedTo -contains $gid -or (Test-EpsTgtAlwaysInUse -Name "$($r.DisplayName)" -RoleAssignable ($r.RoleAssignable -eq $true)) -or (-not $Lean -and (Test-EpsTgtNestedGroup -ConnectionString $ConnectionString -GroupObjectId $gid))) }
    }
    # 2.1.160: the scoped fill judges its queue in slices and keeps the answers only (who each group's own rule wants, who cannot be judged); the
    # plan then decides per group on ALL of them, as the hourly run does - never "would this slice empty the group?"
    $scopedSets = $null; $scopedEval = $null
    if ($Scoped) {
        $scopedSets = [System.Collections.Generic.List[object]]::new()
        $scopedEval = { param([object[]]$Grp)
            foreach ($t in 'user', 'device') {
                $si = @($Scoped.Ids[$t] | Where-Object { $_ })
                for ($i = 0; $i -lt $si.Count; $i += $script:EpsTgtFillSlice) {
                    $part = @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t -Ids @($si[$i..([math]::Min($si.Count, $i + $script:EpsTgtFillSlice) - 1)]))
                    $scopedSets.Add((Get-EpsTgtOwnSets -Groups $Grp -Objects $part))
                    foreach ($o in $part) { $objects.Add(@{ Id = $o.Id; Name = $o.Name; Type = $o.Type; Attr = @{ userPrincipalName = $(if ($o.Attr) { $o.Attr['userPrincipalName'] }) } }) }
                }
            }
        }
        # (the break-glass check below finds an account by the sign-in name of these objects; the list-filled groups get their list after it)
        . $scopedEval @($groups)
    }
    # 2.1.160: the scoped fill judges its queue in slices and keeps the answers only (who each group's own rule wants, who cannot be judged); the
    # plan then decides per group on ALL of them, as the hourly run does - never "would this slice empty the group?"
    $scopedSets = $null; $scopedEval = $null
    if ($Scoped) {
        $scopedSets = [System.Collections.Generic.List[object]]::new()
        $scopedEval = { param([object[]]$Grp)
            foreach ($t in 'user', 'device') {
                $si = @($Scoped.Ids[$t] | Where-Object { $_ })
                for ($i = 0; $i -lt $si.Count; $i += $script:EpsTgtFillSlice) {
                    $part = @(Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $t -Ids @($si[$i..([math]::Min($si.Count, $i + $script:EpsTgtFillSlice) - 1)]))
                    $scopedSets.Add((Get-EpsTgtOwnSets -Groups $Grp -Objects $part))
                    foreach ($o in $part) { $objects.Add(@{ Id = $o.Id; Name = $o.Name; Type = $o.Type; Attr = @{ userPrincipalName = $(if ($o.Attr) { $o.Attr['userPrincipalName'] }) } }) }
                }
            }
        }
        # (the break-glass check below finds an account by the sign-in name of these objects; the list-filled groups get their list after it)
        if ($Scoped.OwnSets) { $scopedSets.Add($Scoped.OwnSets); foreach ($o in @($Scoped.Objects)) { $objects.Add($o) } } else { . $scopedEval @($groups) }   # (judged slice by slice already)
    }
    $roll = Get-EpsTgtRollingCounts -ConnectionString $ConnectionString
    $approved = @{}
    # 2.1.103: a released FIRST FILL counts as an approval too (guard (c)); the counts are the preview's (Clear-EpsTgtStop)
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT StopId, ScopeKey, ApprovedAdds, ApprovedRemoves FROM eps.TgtStop WHERE Scope = N'Group' AND Kind IN (N'group', N'BreakGlass') AND ReleasedAtUtc IS NOT NULL AND ConsumedAtUtc IS NULL AND ReleasedAtUtc > DATEADD(hour, -24, SYSUTCDATETIME()) ORDER BY StopId")) {
        $approved["$($s.ScopeKey)".ToLowerInvariant()] = @{ StopId = "$($s.StopId)"; Adds = $(if ($s.ApprovedAdds -is [int]) { [int]$s.ApprovedAdds }); Removes = $(if ($s.ApprovedRemoves -is [int]) { [int]$s.ApprovedRemoves }) }
    }
    # 2.1.103 GUARDS-NOT-SWITCHES-1: the groups EPS has written before (guard (c), first fill) and the break-glass accounts (guard (d))
    $written = if (-not $Lean) { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT CONVERT(NVARCHAR(40), GroupObjectId) AS G FROM eps.GroupMemberChange WHERE Status = N'Applied' AND Mode = N'Live'" | ForEach-Object { "$($_.G)".ToLowerInvariant() }) }
    # 2.1.130 (review minor): the bare "could not be read live" message says what it means for the run
    $bgIds = try { Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString -Objects $objects.ToArray() }
             catch { throw "$((("$($_.Exception.Message)") -split "`n")[0]) - no membership change while the break-glass accounts are not known; tried again on the next run" }
    # 2.1.150 BG-LIST-FILL-1: under EPS-assigned the Assigned break-glass groups are filled from the LIST - read AFTER the live check above,
    # so an account not found in Entra has lost its stored id by now (Resolve-EpsBreakGlassAccountLive) and is left out
    $gtNow = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'CA.GroupType' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim().Trim('"').Trim()
    foreach ($g in @($groups)) {
        if ("$($g.GroupType)" -ne 'Assigned' -or -not (Test-EpsBreakGlassListFill -DefinitionId "$($g.DefinitionId)" -GroupType $gtNow)) { continue }
        $g.ListFill = Get-EpsBreakGlassListIds -ConnectionString $ConnectionString -DefinitionId "$($g.DefinitionId)" -Live; $g.IsBreakGlass = $true
        $g.PrevMembers = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $g.ObjectId } -Query 'SELECT CONVERT(NVARCHAR(40), MemberId) AS PrevId FROM eps.TgtMemberSnap WHERE GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)' | ForEach-Object { "$($_.PrevId)".ToLowerInvariant() } | Where-Object { $_ })
    }
    $ownSets = $null
    if ($Scoped) {
        $ownSets = Merge-EpsTgtOwnSets -Parts $scopedSets.ToArray()
        # a list-filled break-glass group is judged by its list, not by a rule
        $lfg = @(@($groups) | Where-Object { $_ -and $_.Contains('ListFill') -and $null -ne $_.ListFill }); if ($lfg.Count) { $ls = Get-EpsTgtOwnSets -Groups $lfg; foreach ($k in @($ls.Keys)) { $ownSets[$k] = $ls[$k] } }
        # nobody of the queue could be read: every group still has its (empty) answer
        $no = @(@($groups) | Where-Object { $_ -and -not $ownSets.ContainsKey("$($_.ObjectId)") }); if ($no.Count) { $ns = Get-EpsTgtOwnSets -Groups $no; foreach ($k in @($ns.Keys)) { $ownSets[$k] = $ns[$k] } }
    }
    @{ Groups = @($groups); Objects = $objects.ToArray(); OwnSets = $ownSets; PackageIds = @($PackageIds); Ledger = $(if ($Lean) { @{} } else { Get-EpsTgtLedger -ConnectionString $ConnectionString }); Rolling = $roll.Groups; RollingRemovedByType = $roll.RemovedByType
       Approved = $approved; OpenStops = $openStops; Written = $written; BreakGlassIds = @($bgIds)
       Totals = @{ user = [int]$synced.user; device = [int]$synced.device } }   # 2.1.150: the whole tenant's, also for a scoped fill (the mass-change share)
}

function ConvertTo-EpsTgtMemberType {
    # PURE. '#microsoft.graph.user' -> user, device, group; anything else = other
    param([string]$ODataType)
    switch -Regex ($ODataType) { 'user$' { 'user'; break } 'device$' { 'device'; break } 'group$' { 'group'; break } default { 'other' } }
}

# ---- the run ------------------------------------------------------------------------------------------------------------
function Save-EpsTgtMemberChanges {
    # the journal of one group's writes (eps.GroupMemberChange): one row per member and outcome
    # (CORE's columns: Mode = Live - only a live write is journaled here; the group's assignment mode goes in the Reason)
    # -ExpiresUtc (2.1.116 item 32): a hand-picked member until a date - stored on the Add rows of this change
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Result, [hashtable]$Types = @{}, [string]$Actor = 'engine', [string]$RequestId, $ExpiresUtc)
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($pair in @(@('Applied', $Result.Applied), @('Failed', $Result.Failed), @('Skipped', $Result.Skipped), @('Throttled', $Result.Throttled))) {
        foreach ($x in @($pair[1])) { if ($x) { $rows.Add([ordered]@{ m = "$($x.Id)"; t = $Types["$($x.Id)".ToLowerInvariant()]; a = "$($x.Action)"; s = $pair[0]; e = $(if ($x.Error) { "$($x.Error)".Substring(0, [math]::Min(1000, "$($x.Error)".Length)) }) }) } }
    }
    if (-not $rows.Count) { return 0 }
    for ($i = 0; $i -lt $rows.Count; $i += 2000) {
        $part = @($rows[$i..([math]::Min($rows.Count, $i + 2000) - 1)])
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = [guid]$RunId; q = $(if ("$RequestId" -match '^[0-9a-fA-F-]{36}$') { [guid]"$RequestId" } else { [DBNull]::Value }); g = $Plan.GroupObjectId; d = $(if ($Plan.DefinitionId) { "$($Plan.DefinitionId)" } else { [DBNull]::Value }); why = "Targeting $($Plan.Mode)$(if ($Plan.PackageId) { " ($($Plan.PackageId))" })"; ac = $Actor; j = (ConvertTo-Json -InputObject $part -Compress -Depth 3)
            x = $(if ($ExpiresUtc -is [datetime]) { [datetime]::SpecifyKind($ExpiresUtc, 'Utc') } else { [DBNull]::Value }) } -Query @'
INSERT INTO eps.GroupMemberChange (RunId, RequestId, GroupObjectId, DefinitionId, MemberId, MemberType, Action, Reason, Mode, Status, Error, Actor, ExpiresUtc)
SELECT @r, @q, TRY_CONVERT(UNIQUEIDENTIFIER, @g), @d, TRY_CONVERT(UNIQUEIDENTIFIER, x.m), COALESCE(x.t, N'other'), x.a, @why, N'Live', x.s, x.e, @ac, CASE WHEN x.a = N'Add' THEN @x END
FROM OPENJSON(@j) WITH (m NVARCHAR(64), t NVARCHAR(10), a NVARCHAR(10), s NVARCHAR(12), e NVARCHAR(1000)) AS x
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.m) IS NOT NULL;
'@)
    }
    $rows.Count
}

function Save-EpsTgtPlanPreview {
    # the plan of a group as the GUI shows it (dry-run or live): counts + the first ids of each list
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)]$Plan, [bool]$DryRun, [int]$Keep = 1000)
    $cut = { param($l) @(@($l) | Select-Object -First $Keep | ForEach-Object { "$($_.Id)" }) }
    $j = [ordered]@{ runId = $RunId; dryRun = $DryRun; status = $Plan.Status; mode = $Plan.Mode; role = $Plan.Role; ring = $Plan.Ring; ringKey = $Plan.RingKey; expected = $Plan.ExpectedCount; actual = $Plan.ActualCount
        adds = @($Plan.Adds).Count; removes = @($Plan.Removes).Count; unmanaged = @($Plan.Unmanaged).Count; accepted = @($Plan.Accepted).Count; missing = @($Plan.Missing).Count
        addIds = (& $cut $Plan.Adds); removeIds = (& $cut $Plan.Removes); unmanagedIds = (& $cut $Plan.Unmanaged); missingIds = (& $cut $Plan.Missing); reasons = @($Plan.Reasons)
        protected = @($Plan.Protected | Where-Object { $_ }).Count   # 2.1.103 GUARDS-NOT-SWITCHES-1 (c) / (d)
        # 2.1.119 review D L6: the removals a stop holds - listed as held, never in removes
        heldRemoves = @($Plan.HeldRemoves | Where-Object { $_ }).Count; heldRemoveIds = (& $cut @($Plan.HeldRemoves | Where-Object { $_ })) }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $Plan.GroupObjectId; r = [guid]$RunId; j = ($j | ConvertTo-Json -Compress -Depth 4) } -Query @'
MERGE eps.TgtMembershipPlan AS d USING (SELECT @g AS GroupObjectId) AS s ON d.GroupObjectId = s.GroupObjectId
WHEN MATCHED THEN UPDATE SET RunId = @r, PlanJson = @j, AtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (GroupObjectId, RunId, PlanJson) VALUES (@g, @r, @j);
'@)
}

function Test-EpsTgtLiveReadGuard {
    <# PURE. 2.1.103 GUARDS-NOT-SWITCHES-1 (b) at the write: the group's LIVE read just before writing. $null = write; else the
       reason nothing is written: the live read found no member while the plan's read found some (an incomplete read - never
       acted on), or the writes would leave a group that has members empty. -PlanActual 0 (a resume) skips the first check. #>
    # 2.1.114 GUARD-HEALS-1 -Floor: a group losing no more than this many members may become empty (normal work, the plan's rule)
    param([int]$LiveCount, [int]$PlanActual, [int]$Adds, [int]$Removes, [int]$Floor = 0)
    if ($LiveCount -eq 0 -and $PlanActual -gt 0) { return "the live read of the group found no member while the plan found $PlanActual - an incomplete read is never acted on; the next run reads it again" }
    if ($LiveCount -gt 0 -and ($LiveCount - $Removes + $Adds) -le 0 -and $Removes -gt $Floor) { return 'the writes would leave the group empty - a group is never emptied by Entra Policy Suite' }
    $null
}

$script:EpsTgtSendingText = 'sending'   # eps.TgtResume.Reason: these changes are being sent now; the row goes when their answers are in the history
function Complete-EpsTgtSending {
    <# ENGINE, at the start of every membership run (it holds the lease, so nobody is sending): a row still marked "sending" was left by a process that died between Microsoft's answer
       and the history. Whoever of it is as it was sent - in the group, or out of it - is noted in the history as written by that run, so Undo and "who put him in" know it; the rest
       is planned again by the run. A group that cannot be read keeps its row for the next run. Never throws. -> how many were noted #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $n = 0
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $script:EpsTgtSendingText } -Query 'SELECT GroupObjectId AS SentGroup, RunId, PackageId, Mode, AddsJson, RemovesJson FROM eps.TgtResume WHERE Reason = @t' | Where-Object { $_ -and $_.SentGroup })) {
            try {
                $gid = "$($r.SentGroup)"; $noted = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]"$($r.RunId)"; g = $gid } -Query 'SELECT Action AS NotedAction, CONVERT(NVARCHAR(40), MemberId) AS NotedMember FROM eps.GroupMemberChange WHERE RunId = @r AND GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')) { if ($x -and $x.NotedMember) { [void]$noted.Add("$($x.NotedAction)|$($x.NotedMember)") } }
                $live = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($m in (Invoke-EpsGraph -Path "groups/$gid/members?`$select=id&`$top=999" -All)) { [void]$live.Add("$($m.id)") }
                $done = @(@(foreach ($i in @(ConvertFrom-Json -InputObject "$($r.AddsJson)")) { if ("$i" -and $live.Contains("$i") -and -not $noted.Contains("Add|$i")) { @{ Id = "$i"; Action = 'Add'; Error = 'noted later: the run stopped before it could' } } }) + @(foreach ($i in @(ConvertFrom-Json -InputObject "$($r.RemovesJson)")) { if ("$i" -and -not $live.Contains("$i") -and -not $noted.Contains("Remove|$i")) { @{ Id = "$i"; Action = 'Remove'; Error = 'noted later: the run stopped before it could' } } }))
                if ($done.Count) {
                    $ty = @{}; for ($k = 0; $k -lt $done.Count; $k += 5000) { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($done[$k..([math]::Min($done.Count, $k + 5000) - 1)] | ForEach-Object { $_.Id }) -Compress) } -Query 'SELECT LOWER(CONVERT(NVARCHAR(40), ObjectId)) AS TypedId, ObjectType FROM eps.TgtObject WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')) { if ($x -and $x.TypedId) { $ty["$($x.TypedId)"] = "$($x.ObjectType)" } } }
                    $def = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $gid } -Query 'SELECT DefinitionId FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)'
                    $n += Save-EpsTgtMemberChanges -ConnectionString $ConnectionString -RunId "$($r.RunId)" -Plan @{ GroupObjectId = $gid; DefinitionId = $(if ($def -is [string]) { $def }); PackageId = "$($r.PackageId)"; Mode = "$($r.Mode)" } -Result @{ Applied = $done } -Types $ty
                    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = [guid]"$($r.RunId)"; n = $done.Count } -Query 'UPDATE eps.Run SET Applied = ISNULL(Applied, 0) + @n WHERE RunId = @r')
                }
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $gid; t = $script:EpsTgtSendingText } -Query 'DELETE FROM eps.TgtResume WHERE GroupObjectId = @g AND Reason = @t')
            } catch { & $Log 'Warning' "  $($r.SentGroup): what a stopped run had written could not be noted ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again at the next run" }
        }
    } catch { & $Log 'Warning' "  what a stopped run had written could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again at the next run" }
    if ($n) { & $Log 'Info' "  $n change(s) a stopped run had written are in the history now" }
    $n
}

function Invoke-EpsTgtApplyGroup {
    <#
      ONE group's writes (the plan already passed its stops): the members are read LIVE again first and the plan is cut
      to what is still to do (item 40 B), then written (Invoke-EpsTgtMemberWrites), journaled, and what was not sent or
      stayed throttled is kept for a resume (eps.TgtResume). Returns the write result + @{ Throttled; Remaining }.
    #>
    # review A (MEDIUM 2): -InUse - the group is used by a CA policy / Intune object (default $true: fail closed, e.g. a resume);
    # -EmptyApproved - a SuperAdmin let this group's removals through (its released stop covers them)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)]$Plan, [hashtable]$Types = @{}, $Settings = $script:EpsTgtDefaults, [scriptblock]$Log = { param($l, $m) },
          [bool]$InUse = $true, [bool]$EmptyApproved = $false)
    $live = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($m in (Invoke-EpsGraph -Path "groups/$($Plan.GroupObjectId)/members?`$select=id&`$top=999" -All)) { [void]$live.Add("$($m.id)") }
    $adds = @($Plan.Adds | Where-Object { -not $live.Contains("$($_.Id)") } | ForEach-Object { "$($_.Id)" })
    $rems = @($Plan.Removes | Where-Object { $live.Contains("$($_.Id)") } | ForEach-Object { "$($_.Id)" })
    # 2.1.103 GUARDS-NOT-SWITCHES-1 (b): never write from an incomplete read, never empty a group - checked on the LIVE read
    # 2.1.114 review A (MEDIUM 2) SUPERSEDES "a small group may become empty": a USED group is never emptied (no floor; the owner's
    # approved list), unless a SuperAdmin released it; an UNUSED group may be emptied (it heals, nothing uses it)
    $why = Test-EpsTgtLiveReadGuard -LiveCount $live.Count -PlanActual ([int]$Plan.ActualCount) -Adds $adds.Count -Removes $rems.Count -Floor $(if (-not $InUse -or $EmptyApproved) { [int]::MaxValue } else { 0 })
    if ($why) {
        & $Log 'Warning' "  $($Plan.Name): not written - $why"
        return @{ Applied = [System.Collections.Generic.List[object]]::new(); Skipped = [System.Collections.Generic.List[object]]::new(); Failed = [System.Collections.Generic.List[object]]::new()
                  Throttled = [System.Collections.Generic.List[object]]::new(); Remaining = [System.Collections.Generic.List[object]]::new(); Stopped = $why; Waves = 0 }
    }
    # 2.1.160: what is being sent is kept until its answers are in the history - a process that dies in between is completed by the next run (Complete-EpsTgtSending)
    if ($adds.Count + $rems.Count) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $Plan.GroupObjectId; r = [guid]$RunId; p = $Plan.PackageId; m = $Plan.Mode; a = (ConvertTo-Json -InputObject @($adds) -Compress); d = (ConvertTo-Json -InputObject @($rems) -Compress); why = $script:EpsTgtSendingText } -Query @'
MERGE eps.TgtResume AS d USING (SELECT @g AS GroupObjectId) AS s ON d.GroupObjectId = s.GroupObjectId
WHEN MATCHED THEN UPDATE SET RunId = @r, PackageId = @p, Mode = @m, AddsJson = @a, RemovesJson = @d, Reason = @why, CreatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (GroupObjectId, RunId, PackageId, Mode, AddsJson, RemovesJson, Reason) VALUES (@g, @r, @p, @m, @a, @d, @why);
'@)
    }
    $res = Invoke-EpsTgtMemberWrites -GroupObjectId $Plan.GroupObjectId -Adds $adds -Removes $rems -CheckKill { Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId $Plan.PackageId -GroupObjectId $Plan.GroupObjectId -AddsOnly:(-not $rems.Count) } `
        -RequestsPerBatch $Settings.RequestsPerBatch -BindPerPatch $Settings.BindPerPatch -MaxTries $Settings.MaxTries -ConnectionString $ConnectionString -Log $Log -GroupName "$($Plan.Name)"
    [void](Save-EpsTgtMemberChanges -ConnectionString $ConnectionString -RunId $RunId -Plan $Plan -Result $res -Types $Types)
    $left = @(@($res.Remaining) + @($res.Throttled))
    if ($left.Count) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $Plan.GroupObjectId; r = [guid]$RunId; p = $Plan.PackageId; m = $Plan.Mode
            a = (ConvertTo-Json -InputObject @($left | Where-Object { $_.Action -eq 'Add' } | ForEach-Object { "$($_.Id)" }) -Compress); d = (ConvertTo-Json -InputObject @($left | Where-Object { $_.Action -eq 'Remove' } | ForEach-Object { "$($_.Id)" }) -Compress)
            why = $(if ($res.Stopped) { "$($res.Stopped)".Substring(0, [math]::Min(400, "$($res.Stopped)".Length)) } else { 'throttled' }) } -Query @'
MERGE eps.TgtResume AS d USING (SELECT @g AS GroupObjectId) AS s ON d.GroupObjectId = s.GroupObjectId
WHEN MATCHED THEN UPDATE SET RunId = @r, PackageId = @p, Mode = @m, AddsJson = @a, RemovesJson = @d, Reason = @why, CreatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (GroupObjectId, RunId, PackageId, Mode, AddsJson, RemovesJson, Reason) VALUES (@g, @r, @p, @m, @a, @d, @why);
'@)
    } else { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $Plan.GroupObjectId } -Query 'DELETE FROM eps.TgtResume WHERE GroupObjectId = @g') }
    & $Log $(if ($res.Failed.Count) { 'Warning' } else { 'Info' }) "  $($Plan.Name): $($res.Applied.Count) applied, $(@($res.Skipped | Where-Object { -not $_.Gone }).Count) already so,$(if ($ng = @($res.Skipped | Where-Object { $_.Gone }).Count) { " $ng $script:EpsTgtGoneText," }) $($res.Failed.Count) failed, $($res.Throttled.Count) left for the next run (Microsoft throttled them or did not answer)$(if ($res.Stopped) { ", stopped: $($res.Stopped)" })"
    $res
}

function Resume-EpsTgtMembership {
    <#
      item 40: the groups a run left unfinished. A resume younger than ResumeMaxMinutes re-reads the group LIVE and writes
      the rest (the stops were passed by the plan it belongs to); an older one is dropped and the group re-planned from
      live state by the run. Returns the group ids handled here (the run skips them this time).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, $Settings = $script:EpsTgtDefaults, [scriptblock]$Log = { param($l, $m) })
    $done = [System.Collections.Generic.List[string]]::new(); $resumeBg = $null
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT GroupObjectId, PackageId, Mode, AddsJson, RemovesJson, CreatedAtUtc, DATEDIFF(minute, CreatedAtUtc, SYSUTCDATETIME()) AS AgeMinutes FROM eps.TgtResume WHERE ISNULL(Reason, N'''') <> N''sending''')) {
        $gid = "$($r.GroupObjectId)"
        if ([int]$r.AgeMinutes -gt [int]$Settings.ResumeMaxMinutes) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $gid } -Query 'DELETE FROM eps.TgtResume WHERE GroupObjectId = @g'); & $Log 'Info' "  resume of $gid is older than $($Settings.ResumeMaxMinutes) min - re-planned from live state"; continue }
        if (-not $Settings.FillsGroups) { continue }   # 2.1.103: EPS fills groups (the ONE switch) - off = nothing is written
        # review M item 2: an open stop of the group or its package holds the resume too (the rest is kept, never written)
        $plan = @{ GroupObjectId = $gid; Name = $gid; PackageId = "$($r.PackageId)"; Mode = "$($r.Mode)"; DefinitionId = $null
                   Adds = @(ConvertFrom-Json -InputObject "$($r.AddsJson)" | ForEach-Object { @{ Id = "$_" } }); Removes = @(ConvertFrom-Json -InputObject "$($r.RemovesJson)" | ForEach-Object { @{ Id = "$_" } }) }
        # 2.1.114 GUARD-HEALS-1: a rest of additions only is not held by an open removal stop
        $k = Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId "$($r.PackageId)" -GroupObjectId $gid -AddsOnly:(-not @($plan.Removes | Where-Object { $_ -and $_.Id }).Count)
        if ($k) { & $Log 'Warning' "  resume of $gid held - $k"; $done.Add($gid); continue }
        # 2.1.128 (build (3) review A LOW): the rest goes through the break-glass guard again, with a FRESH live guard - never out
        # of a group a policy excludes, never into an include group; a guard that cannot be built holds the resume (fail closed)
        if (-not $resumeBg) { try { $resumeBg = @{ Ids = (Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString) } } catch { $resumeBg = @{ Error = (("$($_.Exception.Message)") -split "`n")[0] } } }
        if ($resumeBg.Error) { & $Log 'Warning' "  resume of $gid held - $($resumeBg.Error)"; $done.Add($gid); continue }
        $prot = if (Get-Command Get-EpsTgtGroupProtection -ErrorAction SilentlyContinue) { Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $gid } else { @{ Exclude = $true; BreakGlass = $false } }
        $bgs = Select-EpsTgtBreakGlassSafe -Adds @($plan.Adds | ForEach-Object { $_.Id }) -Removes @($plan.Removes | ForEach-Object { $_.Id }) -Role $(if ($prot.Exclude) { 'Exclude' } else { 'Include' }) -IsBreakGlassGroup ([bool]$prot.BreakGlass) -BreakGlassIds $resumeBg.Ids -HasIncludeLink (@($prot.LinkRoles) -contains 'Include' -or [bool]$prot.Error)
        if (@($bgs.Kept).Count) { & $Log 'Warning' "  resume of $($gid): $(@($bgs.Kept).Count) change(s) kept back - $(@($bgs.Kept | ForEach-Object { $_.Why } | Select-Object -Unique) -join '; ')$(if (@($bgs.Kept | Where-Object { $_.Key }).Count) { " (key $(@($bgs.Kept | Where-Object { $_.Key } | ForEach-Object { $_.Key } | Select-Object -Unique) -join ', '))" })" }
        $plan.Adds = @($bgs.Adds | ForEach-Object { @{ Id = "$_" } }); $plan.Removes = @($bgs.Removes | ForEach-Object { @{ Id = "$_" } })
        [void](Invoke-EpsTgtApplyGroup -ConnectionString $ConnectionString -RunId $RunId -Plan $plan -Settings $Settings -Log $Log)
        $done.Add($gid)
    }
    , $done.ToArray()
}

function Invoke-EpsTgtMembership {
    <#
      THE JOB (engine; scheduled as TargetingMembership per owner item 34, and "Run now" by a signed request).
        0. Targeting.Membership.Enabled off = nothing (Result off)
        1. the kill switches: no write at all (the plan is still made and shown); an open tenant stop: no REMOVAL (2.1.119)
        2. resume of unfinished groups (item 40)
        3. ONE snapshot (Get-EpsTgtMembershipSnapshot) -> the plan in ring order (Get-EpsTgtPlan; fail closed, stops)
        4. the mass-wipe check over the run's removals + the rolling 24 h (item 37) - fired = tenant stop + alert; 2.1.119
           (BLOCKERS-VS-ANOMALIES v2): the removals are held, the additions written
        5. per group in ring order: stopped -> a group stop + alert; dry-run package -> plan stored only; live -> written
      -Snapshot / -Evaluate: given by a test (or a partitioned caller). Returns @{ Result = off | ok | dryrun | stopped |
      throttled | partial | failed; AdvanceDelta; Groups; Applied; Failed; Throttled; Stops; Text }.
      THROTTLED (item 40 B): only throttling left something unapplied - not failed, and the delta link must not advance.
      The job contract of job-entry.ps1 (TargetingMembership) is in the answer too: Objects, Planned, Applied, Failed, Held,
      HeldReason. -Request: the Run now request row (job-entry), only logged.
      Parameter set 'Manual' (-GroupObjectId -Add -Remove -Manual, the GUI's change run by the engine from the operator's
      signed request): see Invoke-EpsTgtManualMembership.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Job')]
    param([Parameter(Mandatory)][string]$ConnectionString,
          [Parameter(ParameterSetName = 'Job')][string]$RunId = ([guid]::NewGuid().ToString()), [Parameter(ParameterSetName = 'Job')][hashtable]$Snapshot, [Parameter(ParameterSetName = 'Job')][scriptblock]$Evaluate,
          [Parameter(ParameterSetName = 'Job')][string[]]$PackageIds = @(), [Parameter(ParameterSetName = 'Job')]$Request, [Parameter(ParameterSetName = 'Job')][hashtable]$Scoped,
          [Parameter(ParameterSetName = 'Manual', Mandatory)][string]$GroupObjectId, [Parameter(ParameterSetName = 'Manual')][string[]]$Add = @(), [Parameter(ParameterSetName = 'Manual')][string[]]$Remove = @(),
          [Parameter(ParameterSetName = 'Manual', Mandatory)][switch]$Manual, [Parameter(ParameterSetName = 'Manual', Mandatory)][string]$Actor, [Parameter(ParameterSetName = 'Manual')][string]$ActorObjectId,
          [Parameter(ParameterSetName = 'Manual')][string]$AppRole, [Parameter(ParameterSetName = 'Manual')][string]$Reason, [Parameter(ParameterSetName = 'Manual')][string]$RequestId,
          [Parameter(ParameterSetName = 'Manual')][string]$Until,
          [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    if ($PSCmdlet.ParameterSetName -eq 'Manual') {
        return (Invoke-EpsTgtManualMembership -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId -Add $Add -Remove $Remove -Actor $Actor -ActorObjectId $ActorObjectId -AppRole $AppRole -Reason $Reason -RequestId $RequestId -Until $Until -Log $Log)
    }
    if ($Request) { & $Log 'Info' "request $($Request.RequestId) by $($Request.RequestedBy)" }
    if (-not $Snapshot -and -not $Evaluate -and -not $Scoped -and (Get-Command Invoke-EpsTgtMembershipScaled -ErrorAction SilentlyContinue) -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership')) { return (Invoke-EpsTgtMembershipScaled -ConnectionString $ConnectionString -RunId $RunId -PackageIds $PackageIds -Log $Log) }   # DESIGN 20.9, off in the product
    $s = Get-EpsTgtMembershipSettings -ConnectionString $ConnectionString
    # 2.1.103 GUARDS-NOT-SWITCHES-1: no separate "membership off" any more (SUPERSEDED: Targeting.Membership.Enabled) - the job's
    # own switch (TargetingMembership.Enabled, on by default) decides whether it runs; it always COMPUTES, and it WRITES only while
    # EPS fills groups is on
    if (-not $s.Enabled) { return @{ Result = 'off'; AdvanceDelta = $true; Objects = 0; Planned = 0; Applied = 0; Failed = 0; Held = $false; Text = 'Targeting membership cannot read its settings - nothing planned, nothing written' } }
    # 2.1.99: no -PackageIds = every package of the content - CA, Intune AND the custom packages (each still writes only when an
    # operator set it Live: Targeting.Membership.Live.<package>, off by default)
    # (gate fix 2.1.99: @($null).Count is 1 - a snapshot WITHOUT PackageIds gave the list one empty id, so every package read
    # as not Live = dry run, and the mass-wipe check saw no live plan; empty ids are dropped first)
    $PackageIds = @($PackageIds | Where-Object { "$_" })
    $snapPk = @(if ($Snapshot) { @($Snapshot.PackageIds) | Where-Object { "$_" } | ForEach-Object { "$_" } })
    if (-not @($PackageIds).Count) { $PackageIds = if ($snapPk.Count) { $snapPk } elseif ($Snapshot) { @($Snapshot.Groups | ForEach-Object { "$($_.PackageId)" } | Where-Object { $_ } | Select-Object -Unique) } else { @((Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache).Packages.Keys | ForEach-Object { "$_" }) } }
    if (-not @($PackageIds).Count) { $PackageIds = @('CA', 'Intune') }
    $live = @{}; foreach ($p in $PackageIds) { $live[$p] = [bool]$s.FillsGroups }   # 2.1.103: ONE switch for every package
    try { [void](Update-EpsTgtStopContext -ConnectionString $ConnectionString -Log $Log) } catch { & $Log 'Warning' "  the held changes' people could not be added ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again at the next run" }   # 2.1.147
    [void](Close-EpsTgtRetiredStops -ConnectionString $ConnectionString -Log $Log)   # 2.1.148 LIMITS-GONE-1
    $stops = Get-EpsTgtStops -ConnectionString $ConnectionString -PackageIds $PackageIds
    [void](Complete-EpsTgtSending -ConnectionString $ConnectionString -Log $Log)   # 2.1.160: before anything is planned
    $resumed = @()
    if (-not $Scoped -and -not $stops.Frozen) { $resumed = Resume-EpsTgtMembership -ConnectionString $ConnectionString -RunId $RunId -Settings $s -Log $Log }
    if (-not $Snapshot) { $Snapshot = Get-EpsTgtMembershipSnapshot -ConnectionString $ConnectionString -PackageIds $PackageIds -Scoped $Scoped }
    $Snapshot.Groups = @($Snapshot.Groups | Where-Object { @($resumed) -notcontains "$($_.ObjectId)" })
    # 2.1.111 GUARD-WHERE-IT-MATTERS-1 + GUARD-FIRSTFILL-SETTING-1: the open group stops that are no longer needed are closed by
    # the engine (audited) BEFORE the plan, so this run fills those groups the normal way
    if (-not $Scoped) { try { [void](Close-EpsTgtNeedlessStops -ConnectionString $ConnectionString -Snapshot $Snapshot -Settings $s -Log $Log) } catch { & $Log 'Warning' "  the stops no longer needed could not be closed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    # 2.1.117 (review D M1): the hand-picks past their end date are read BEFORE the plan, so the plan says which of them its rules keep
    $picks = $null; $watch = @{}
    if (-not $PSBoundParameters.ContainsKey('Snapshot') -and -not $Scoped) {
        try { $picks = @(Get-EpsTgtExpiredPicks -ConnectionString $ConnectionString); foreach ($x in $picks) { if (-not $watch.ContainsKey($x.GroupObjectId)) { $watch[$x.GroupObjectId] = [System.Collections.Generic.List[string]]::new() }; $watch[$x.GroupObjectId].Add($x.MemberId) } }
        catch { & $Log 'Warning' "  hand-picked members past their end date: not read this run ($((("$($_.Exception.Message)") -split "`n")[0]))"; $picks = $null }
    }
    $plans = Get-EpsTgtPlan -Snapshot $Snapshot -Evaluate $Evaluate -Settings $s -Watch $watch -Only $(if ($Scoped) { $Scoped.Only })
    # 2.1.160: a slice of a long queue (-Scoped.Phase 'adds') - its additions are written at once, as before; who leaves, every stop and every alert wait for the
    # total of the queue (the last call, without Phase)
    $epsAddsOnly = $Scoped -and "$($Scoped.Phase)" -eq 'adds'
    if ($epsAddsOnly) {
        $plans = @($plans | Where-Object { $_.Status -eq 'ok' -and -not $_.ListFill -and @($_.Adds).Count })
        foreach ($p in $plans) { $p.Removes = @(); $p.HeldRemoves = @(); $p.HeldByStop = $false; $p.RaiseStop = $false; $p.Anomalies = @($p.Anomalies | Where-Object { "$_" -notmatch 'taken out of' }) }
    }
    $types = @{}; foreach ($o in @($Snapshot.Objects)) { $types["$($o.Id)".ToLowerInvariant()] = "$($o.Type)" }
    $alerts = [System.Collections.Generic.List[object]]::new()
    # the ONE brake: Stop all writes holds every write
    $hold = if ($stops.Frozen) { 'the global kill switch is on' }
    $sum = [ordered]@{ Groups = @($plans).Count; Applied = 0; Failed = 0; Throttled = 0; Skipped = 0; Stopped = 0; DryRun = 0; Unavailable = 0; Undecided = 0; PartHeld = 0; HeldRemoves = 0; AddsApplied = 0 }
    $firstFailed = ''   # 2.1.147 MEMBER-GONE-1: who could not be changed, and why - the run's reason when it fails
    foreach ($p in $plans) { $sum.Undecided += [int]$p.Undecided }
    $epsWrite = [System.Collections.Generic.List[object]]::new()   # the plans to write, in order
    # OLD-HOLDS-1: who a stop held before the update is named on the Groups page first; a state that cannot be read keeps every removal of this run
    if (-not $epsAddsOnly) { try { $sum.HeldRemoves += [int](Use-EpsTgtOldHolds -ConnectionString $ConnectionString -Plans @($plans) -Live $live -Log $Log) }
    catch { & $Log 'Warning' "  the removals held before the update could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nobody is taken out in this run"; foreach ($p in $plans) { $p.Removes = @() } } }
    foreach ($p in $plans) {
        $dry = -not $live["$($p.PackageId)"]
        if (-not $Scoped) { try { Save-EpsTgtPlanPreview -ConnectionString $ConnectionString -RunId $RunId -Plan $p -DryRun $dry -Keep $s.PlanIdsKept } catch { & $Log 'Warning' "  the plan of $($p.Name) could not be stored: $($_.Exception.Message)" } }
        # 2.1.130: the break-glass account's key behind a hold goes to the run log only (the admin text names no key)
        $pk = @(@($p.Protected) | Where-Object { $_ -and $_.Key } | ForEach-Object { "$($_.Key)" } | Select-Object -Unique)
        if ($pk.Count) { & $Log 'Warning' "  $($p.Name): removals held - a break-glass account was not found in Entra (key $($pk -join ', '))" }
        if ($p.Status -eq 'unavailable') { $sum.Unavailable++; continue }
        if ($p.Status -eq 'stopped') {
            # review A (LOW): only removals held (none to add) is a PART hold, never a full stop
            if (@($p.HeldRemoves).Count -and -not ($p.Stop -and $p.Stop.HoldAll)) { $sum.PartHeld++; $sum.HeldRemoves += @($p.HeldRemoves).Count } else { $sum.Stopped++ }
            # held by a stop already open: no second stop, no second alert (it waits for its release)
            if (-not $dry -and -not $p.HeldByStop) { [void](Add-EpsTgtStop -ConnectionString $ConnectionString -Scope "group:$($p.GroupObjectId)" -Kind $(if ($p.StopKind -eq 'BreakGlass') { 'BreakGlass' } else { 'group' }) -Reason (@($p.Stop.Reasons) -join '; ') -Detail (Add-EpsTgtStopContext -ConnectionString $ConnectionString -Detail (New-EpsTgtStopDetail -Plan $p) -Ids @(@($p.Removes) + @($p.HeldRemoves) + @($p.Adds) | Where-Object { $_ } | ForEach-Object { "$($_.Id)" })) -RunId $RunId); $alerts.Add(@{ Group = $p.Name; Stop = (@($p.Stop.Reasons) -join '; ') }) }
            continue
        }
        # 2.1.114 GUARD-HEALS-1: a run that would empty a used group holds only its removals - the stop is raised and the additions below are written
        # review A (LOW): these are PART holds (the removals wait, the additions are written) - counted apart from full stops
        if ($p.HeldByStop -and $p.Status -eq 'ok') { $sum.PartHeld++; $sum.HeldRemoves += @($p.HeldRemoves).Count }   # removals held by a stop already open (no second stop, no second alert)
        if ($p.RaiseStop -and $p.Status -eq 'ok' -and -not $p.HeldByStop) {
            $sum.PartHeld++; $sum.HeldRemoves += @($p.HeldRemoves).Count
            if (-not $dry) { [void](Add-EpsTgtStop -ConnectionString $ConnectionString -Scope "group:$($p.GroupObjectId)" -Kind 'group' -Reason (@($p.Stop.Reasons) -join '; ') -Detail (Add-EpsTgtStopContext -ConnectionString $ConnectionString -Detail (New-EpsTgtStopDetail -Plan $p) -Ids @(@($p.Removes) + @($p.HeldRemoves) + @($p.Adds) | Where-Object { $_ } | ForEach-Object { "$($_.Id)" })) -RunId $RunId); $alerts.Add(@{ Group = $p.Name; Stop = (@($p.Stop.Reasons) -join '; ') }) }
        }
        foreach ($a in @($p.Anomalies)) { & $Log 'Warning' "  anomaly - $($p.Name): $a" }
        if ($p.Status -ne 'ok') { continue }
        if ($dry) { $sum.DryRun++; continue }
        if ($hold) { continue }
        $kill = Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId $p.PackageId -GroupObjectId $p.GroupObjectId -AddsOnly:(-not @($p.Removes).Count)
        if ($kill) { & $Log 'Warning' "  $($p.Name): not written - $kill"; continue }
        # item 35 (c): the engine re-checks nothing person-bound here (no requester: a standing scheduled sync, item 34)
        $epsWrite.Add($p)
    }
    # 2.1.160, the order of every run: every addition first, then who leaves. Somebody who moves from one group to another is in the new one before he is out of the old
    # one - he never stands outside both, also not outside two exclusions; a person whose addition Entra refused stays where he was. (A group with
    # both is read twice, one list more; the plans are the ones already in memory)
    $epsNotIn = @{ Include = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Exclude = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
    foreach ($epsStep in 'in', 'out') {
        foreach ($p in $epsWrite) {
            $wp = $p; $role = if ("$($p.Role)" -eq 'Exclude') { 'Exclude' } else { 'Include' }
            if ($epsStep -eq 'in') { if (-not @($p.Adds).Count -and -not $p.ListFill) { continue }; if (-not $p.ListFill) { $wp = [ordered]@{}; foreach ($k in $p.Keys) { $wp[$k] = $p[$k] }; $wp.Removes = @() } }
            elseif ($epsStep -eq 'out') {
                if ($p.ListFill -or -not @($p.Removes).Count) { continue }
                $wp = [ordered]@{}; foreach ($k in $p.Keys) { $wp[$k] = $p[$k] }; $wp.Adds = @($p.AddsLeft | Where-Object { $_ })
                $stay = @($p.Removes | Where-Object { $epsNotIn[$role].Contains("$($_.Id)") }); if ($stay.Count) { $wp.Removes = @($p.Removes | Where-Object { -not $epsNotIn[$role].Contains("$($_.Id)") }); & $Log 'Warning' "  $($p.Name): $($stay.Count) member(s) stay for now - Entra did not take them into their new group; tried again at the next run" }
                if (-not (@($wp.Adds).Count + @($wp.Removes).Count)) { continue }
            }
            $apr = if ($Snapshot.Approved) { $Snapshot.Approved[$p.GroupObjectId] }
            $res = Invoke-EpsTgtApplyGroup -ConnectionString $ConnectionString -RunId $RunId -Plan $wp -Types $types -Settings $s -Log $Log -InUse ($p.InUse -ne $false) -EmptyApproved ([bool]($apr -and $null -ne $apr.Removes -and @($wp.Removes).Count -le [int]$apr.Removes -and @($wp.Removes).Count -gt 0))
            if ($epsStep -eq 'in') {
                # what was not sent is tried once more with the group's removals; who was refused does not leave his old group
                $p.AddsLeft = @(@($res.Throttled) + @($res.Remaining) | Where-Object { $_ -and "$($_.Action)" -eq 'Add' } | ForEach-Object { @{ Id = "$($_.Id)"; Type = $types["$($_.Id)".ToLowerInvariant()] } })
                foreach ($x in @(@($res.Failed) + @($res.Throttled) + @($res.Remaining) | Where-Object { $_ -and "$($_.Action)" -eq 'Add' })) { [void]$epsNotIn[$role].Add("$($x.Id)") }
            }
            $p.ApplyResult = $res   # 2.1.150: whether a hand change in a break-glass group was put back (Send-EpsBreakGlassHandAlert)
            foreach ($x in @($res.Applied | Where-Object { "$($_.Action)" -eq 'Add' })) { $sum.AddsApplied++; if ($Scoped -and $Scoped.MemberOf["$($x.Id)".ToLowerInvariant()]) { [void]$Scoped.MemberOf["$($x.Id)".ToLowerInvariant()].Add("$($p.GroupObjectId)") } }
            if (-not $firstFailed -and $res.FirstFailed) { $firstFailed = "$($res.FirstFailed)" }
            $sum.Applied += $res.Applied.Count; $sum.Failed += $res.Failed.Count; $sum.Throttled += $res.Throttled.Count + $res.Remaining.Count; $sum.Skipped += $res.Skipped.Count
        }
    }
    if (-not $epsAddsOnly) { foreach ($p in $epsWrite) { if ($Snapshot.Approved -and $Snapshot.Approved[$p.GroupObjectId] -and $Snapshot.Approved[$p.GroupObjectId].StopId) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$Snapshot.Approved[$p.GroupObjectId].StopId } -Query 'UPDATE eps.TgtStop SET ConsumedAtUtc = SYSUTCDATETIME() WHERE StopId = @i') } } }
    # 2.1.116 item 32: the hand-picked members whose end date has passed are taken out - 2.1.117 (review D H1 / M1): with the run's
    # plans (the members the rules keep stay) and the mass-removal stop of a used group; a stop it raises is in this run's one mail
    $exp = $null
    if ($null -ne $picks -and @($picks).Count) {
        try { $exp = Invoke-EpsTgtExpiredPicks -ConnectionString $ConnectionString -RunId $RunId -Settings $s -Hold "$hold" -Due @($picks) -Plans @($plans) -Log $Log } catch { & $Log 'Warning' "  hand-picked members past their end date: not handled this run ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        if ($exp -and -not $firstFailed) { $firstFailed = "$($exp.FirstFailed)" }
        if ($exp) { $sum.Applied += [int]$exp.Removed; $sum.Failed += [int]$exp.Failed; $sum.PartHeld += $(if ([int]$exp.Held) { 1 } else { 0 }); $sum.HeldRemoves += [int]$exp.Held; foreach ($k in @($exp.Kept)) { & $Log 'Info' "  end date: $k" }; foreach ($a in @($exp.Alerts)) { $alerts.Add($a) } }
    }
    # 2.1.150 BG-LIST-FILL-1: a member added to or removed from a list-filled break-glass group by hand - an alert at once (not the daily stop
    # mail): who, by whom when the audit log says, and whether it was put back
    if ($epsAddsOnly) { return @{ Applied = $sum.Applied; AddsApplied = $sum.AddsApplied; OwnSets = $Snapshot.OwnSets; Objects = @($Snapshot.Objects) } }
    $bgHand = @($plans | Where-Object { $_.ListFill -and (@($_.HandAdded).Count + @($_.HandRemoved).Count) })
    if ($bgHand.Count) {
        $why0 = if ($hold) { $hold } elseif ($holdRem) { $holdRem } else { '' }
        try { $ha = Send-EpsBreakGlassHandAlert -ConnectionString $ConnectionString -Plans $bgHand -Live $live -Hold $why0 -Log $Log; & $Log $(if ($ha.Sent) { 'Info' } else { 'Warning' }) "  break-glass groups: $($ha.Text)" }
        catch { & $Log 'Warning' "  break-glass groups: the alert of a hand change could not be sent ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    # 2.1.114 GUARD-HEALS-1: "Action needed" only for a real held change, at most ONE a day per install with the whole list (the
    # stops of a day's later runs ride on the next day's mail; a run with open stops not yet mailed asks too)
    if ($alerts.Count -or (-not $Scoped -and @($Snapshot.OpenStops.Groups | Where-Object { $_ }).Count)) { [void](Send-EpsTgtStopAlert -ConnectionString $ConnectionString -Rows @($alerts) -What 'EPS-assigned groups: membership writes stopped') }
    $result = if ($sum.Failed -and $sum.Applied) { 'partial' } elseif ($sum.Failed) { 'failed' } elseif ($sum.Throttled) { 'throttled' } elseif ($hold -or $sum.Stopped) { 'stopped' } elseif ($sum.DryRun -and -not $sum.Applied) { 'dryrun' } else { 'ok' }
    $planned = 0; foreach ($p in @($plans | Where-Object { $_.Status -eq 'ok' })) { $planned += @($p.Adds).Count + @($p.Removes).Count }
    # 2.1.148 LIMITS-GONE-1: what was taken out of groups policies use, on the run and in the daily Data quality mail (Get-EpsAnomalyReport)
    $big = @(foreach ($p in @($plans | Where-Object { $live["$($_.PackageId)"] -and $_.Status -eq 'ok' })) { foreach ($a in @($p.Anomalies | Where-Object { "$_" -match 'taken out of' })) { "$($p.Name): $a" } })
    $bigText = if ($big.Count -and -not $hold) { "$((@($big | Select-Object -First 3)) -join '. ')$(if ($big.Count -gt 3) { ". $($big.Count - 3) more group(s) - see the run's log" }). What to check: the tag or the rule changed before the run, and who lost what the policy gives." }
    if ("$bigText".Length -gt 1000) { $bigText = $bigText.Substring(0, 997) + '...' }
    @{ RemovalWarning = $bigText; Result = $result; AdvanceDelta = ($result -notin 'throttled', 'failed', 'partial' -and -not $sum.Unavailable); Summary = $sum; Plans = $plans; Hold = $hold
       Objects = @($Snapshot.Objects).Count; Planned = $planned; Applied = $sum.Applied; Failed = $sum.Failed; Held = [bool]($hold -or $sum.Stopped)
       HeldRemovals = [int]$sum.HeldRemoves   # 2.1.119 review D L6: the removals held this run (never in Planned)
       FailedReason = $(if ($sum.Failed) { "$(if ($firstFailed) { $firstFailed } else { 'a member change failed' })$(if ($sum.Failed -gt 1) { " (and $($sum.Failed - 1) more - see the run's log)" })" })   # 2.1.147
       # review A (LOW): a run where only removals wait (its additions written) is NOT held (no Held status, no hourly held alert):
       # PartlyHeld is its own line on the run record
       PartlyHeld = $(if ($sum.PartHeld) { "Partly held: $($sum.HeldRemoves) removal(s) wait for a review; $($sum.AddsApplied) addition(s) written" })
       HeldReason = $(if ($hold) { "no write: $hold" } elseif ($sum.Stopped) { "stopped by a safety limit: $($sum.Stopped) group(s) - let it through once on the run page or Operations > Guards$(if ($sum.PartHeld) { "; partly held: $($sum.HeldRemoves) removal(s) wait for a review, $($sum.AddsApplied) addition(s) written" })" })
       Text = "$($sum.Groups) group(s): $($sum.Applied) member change(s) written, $($sum.Failed) failed, $($sum.Throttled) left for a resume, $($sum.Stopped) group(s) stopped, $($sum.PartHeld) partly held ($($sum.HeldRemoves) removal(s) wait), $($sum.DryRun) dry-run, $($sum.Unavailable) could not be evaluated$(if ($sum.Undecided) { ", $($sum.Undecided) object(s) left as they are (a value the rule reads is not available)" })$(if ($exp -and $exp.Removed) { ", $($exp.Removed) hand-picked member(s) taken out at their end date" })$(if ($hold) { " - no write: $hold" })"; ExpiredPicks = $exp }
}

function Resolve-EpsTgtMemberRef {
    # ENGINE. A member as the operator typed it (an object id, a user principal name, or a device's deviceId) -> @{ Id; Type;
    # Name } from Graph, or $null when it is not found. Never guesses.
    param([Parameter(Mandatory)][string]$Ref)
    $r = "$Ref".Trim()
    try {
        if ($r -match '^[0-9a-fA-F-]{36}$') {
            $o = try { Invoke-EpsGraph -Path "directoryObjects/$r`?`$select=id,displayName,userPrincipalName" } catch { $null }
            if (-not $o) { $o = @(Invoke-EpsGraph -Path "devices?`$filter=deviceId eq '$r'&`$select=id,displayName" -All)[0]; if ($o) { return @{ Id = "$($o.id)"; Type = 'device'; Name = "$($o.displayName)" } } ; return $null }
            $t = ConvertTo-EpsTgtMemberType "$($o.'@odata.type')"
            return @{ Id = "$($o.id)"; Type = $t; Name = $(if ($o.userPrincipalName) { "$($o.userPrincipalName)" } else { "$($o.displayName)" }) }
        }
        if ($r -match '^[^@\s/]+@[^@\s/]+$') { $u = Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($r))`?`$select=id,userPrincipalName"; if ($u) { return @{ Id = "$($u.id)"; Type = 'user'; Name = "$($u.userPrincipalName)" } } }
    } catch { }
    $null
}

function Invoke-EpsTgtManualMembership {
    <#
      ENGINE, from the operator's signed request (the GUI's POST /api/targeting/members, Apply = Engine): add / remove the
      named people or devices in ONE Assigned targeting group. 2.1.148: written whoever fills the groups - it is a person's own change. The
      package role (members.manual, every package the group belongs to, the self rules) is checked again here (item 35 c);
      a role-assignable group is never written (item 21); a group linked to CA / Intune is held by the guard set (the
      linked-groups switch was dropped 2026-12-07); the kill switches and the tenant stops hold it. Writes through $batch, journaled in
      eps.GroupMemberChange as the operator's. Returns @{ Result = ok | partial | dryrun | refused | held | failed; Text;
      Reason; Before; After }.
    #>
    # -Until (2.1.116 item 32, "expiring hand-picked members - pilot until a date"): the added members stay until that date; the
    # membership run takes them out after it (Invoke-EpsTgtExpiredPicks) - checked again here (ConvertTo-EpsTgtPickUntil)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [string[]]$Add = @(), [string[]]$Remove = @(),
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, [string]$RequestId, [string]$Until, [scriptblock]$Log = { param($l, $m) })
    $no = { param($r, $t) @{ Result = $r; Reason = $t; Text = $t } }
    if ("$GroupObjectId" -notmatch '^[0-9a-fA-F-]{36}$') { return (& $no 'refused' 'the group is given by its object id') }
    $adds = @($Add | Where-Object { "$_".Trim() }); $rems = @($Remove | Where-Object { "$_".Trim() })
    if (-not ($adds.Count + $rems.Count)) { return (& $no 'refused' 'nothing to add or remove') }
    $untilUtc = $null
    if ("$Until".Trim()) {
        if (-not $adds.Count) { return (& $no 'refused' 'an end date is for the members you add') }
        $u = ConvertTo-EpsTgtPickUntil -Value $Until; if (-not $u.Ok) { return (& $no 'refused' $u.Reason) }; $untilUtc = $u.Utc
    }
    $s = Get-EpsTgtMembershipSettings -ConnectionString $ConnectionString
    if (-not $s.Enabled) { return (& $no 'refused' 'the targeting settings could not be read - nothing was changed') }
    $g = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT ObjectId, DisplayName, DefinitionId, PackageId, GroupType, Role, RoleAssignable FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
    if (-not $g -or $g.PackageId -isnot [string]) { return (& $no 'refused' 'not a group of a targeting package') }
    if ("$($g.GroupType)" -ne 'Assigned') { return (& $no 'refused' 'only an EPS-assigned group takes members by hand (an Entra dynamic group follows its rule)') }
    if ($g.RoleAssignable -eq $true) { return (& $no 'refused' 'a role-assignable group is never changed by EPS - change it in Entra (PIM)') }
    # 2.1.150 BG-LIST-FILL-1: a break-glass group filled from the list takes no member by hand (the next run would put it back)
    if (Test-EpsTgtListFilledGroup -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId) { return (& $no 'refused' 'this break-glass group takes its members only from the break-glass list - change the list instead (Get Started > Break-glass accounts)') }
    $links = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT TargetKind, Role FROM eps.TgtLinkSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')
    # (2.1.103: the linked-groups switch is retired - a group a policy uses gets the guard set below like every other group)
    # review M item 4: the protection from the LINKS (any Exclude link = the exclude rules) and the break-glass group (SuperAdmin
    # only, Test-EpsTgtActionAllowed) - never from the name alone
    $roles = @(@($links | ForEach-Object { "$($_.Role)" }) + @($(if ("$($g.Role)" -match '(?i)^exclu') { 'Exclude' } else { 'Include' })) | Select-Object -Unique)
    $prot = if (Get-Command Get-EpsTgtGroupProtection -ErrorAction SilentlyContinue) { Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId } else { @{ Exclude = $false; BreakGlass = $false } }
    if ($prot.Exclude -and $roles -notcontains 'Exclude') { $roles = @($roles + 'Exclude') }
    # the members, resolved in the tenant (an unknown name is refused, never guessed)
    $ra = [System.Collections.Generic.List[object]]::new(); $rr = [System.Collections.Generic.List[object]]::new(); $unknown = [System.Collections.Generic.List[string]]::new()
    foreach ($x in $adds) { $m = Resolve-EpsTgtMemberRef -Ref $x; if ($m) { $ra.Add($m) } else { $unknown.Add("$x") } }
    foreach ($x in $rems) { $m = Resolve-EpsTgtMemberRef -Ref $x; if ($m) { $rr.Add($m) } else { $unknown.Add("$x") } }
    if ($unknown.Count) { return (& $no 'refused' "not found in the tenant: $(@($unknown | Select-Object -First 10) -join ', ')") }
    $ra = $ra.ToArray(); $rr = $rr.ToArray()
    foreach ($op in @(@('add', $ra), @('remove', $rr))) {
        if (-not @($op[1]).Count) { continue }
        $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'members.manual' -GroupObjectId $GroupObjectId -AppRole $AppRole -Target @{ LinkRoles = $roles; IsBreakGlass = [bool]$prot.BreakGlass; Op = $op[0]; MemberIds = @($op[1] | ForEach-Object { $_.Id }) }
        if (-not $chk.Allowed) { return (& $no 'refused' $chk.Reason) }
    }
    # review M item 2: an open stop of this group or its package holds the operator's change too, until a SuperAdmin releases it
    # 2.1.114 GUARD-HEALS-1: an operator's ADDITIONS are not held by an open removal stop (the break-glass group's always are)
    $addsOnly = -not $rr.Count -and -not [bool]$prot.BreakGlass
    $one = $rr.Count -eq 1   # 2.1.148 PERSON-NOT-HELD-1: one named person taken out by a person is never held by a stop
    $kill = Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId "$($g.PackageId)" -GroupObjectId $GroupObjectId -AddsOnly:$addsOnly -Person:$one
    if ($kill) { return (& $no 'held' "membership writes are stopped: $kill") }
    $before = [ordered]@{ group = "$($g.DisplayName)"; add = @($ra | ForEach-Object { $_.Name }); remove = @($rr | ForEach-Object { $_.Name }) }
    # 2.1.103 GUARDS-NOT-SWITCHES-1 (d): a break-glass account is never taken out of an exclusion or put into an include group
    # 2.1.130 (review minor): a read that fails = held with a plain reason (never the bare exception)
    $bgIds = try { Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString }
             catch { return (& $no 'held' "the break-glass accounts could not be read live ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing was changed; try again shortly") }
    $bgs = Select-EpsTgtBreakGlassSafe -Adds @($ra | ForEach-Object { $_.Id }) -Removes @($rr | ForEach-Object { $_.Id }) -Role $(if ($roles -contains 'Exclude') { 'Exclude' } else { 'Include' }) -IsBreakGlassGroup ([bool]$prot.BreakGlass) -BreakGlassIds $bgIds -HasIncludeLink (@($links | Where-Object { $_ -and "$($_.Role)" -eq 'Include' }).Count -gt 0 -or @($prot.LinkRoles) -contains 'Include' -or [bool]$prot.Error)
    if (@($bgs.Kept).Count) { return (& $no 'refused' "$(@($bgs.Kept | ForEach-Object { "$($_.Why)" -replace ' wait: open ', ' are refused until it is fixed: open ' -replace ' wait; tried again on the next run$', ' are refused; try again shortly' } | Select-Object -Unique) -join '; ') - nothing was changed") }
    # 2.1.138 PILOT-MEMBERS-1: in a group the engine fills a person changes the hand-picked members only (and adds nobody where the next run
    # would take them out again: AutoEnforce).
    # Someone the group's rule wants is never taken out by hand (the next run would add them again): their pick ends with a record
    # ($record), or - not picked by hand - the removal is refused with where they come from
    $record = [System.Collections.Generic.List[object]]::new()
    if ($rr.Count -or $ra.Count) {
        $md = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT AssignmentMode AS GroupModeNow FROM eps.TgtGroupInstance WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
        if ($md -and "$($md.GroupModeNow)" -eq 'AutoEnforce' -and $ra.Count) { return (& $no 'refused' "$($g.DisplayName) holds only who its definition brings in - anyone added by hand is taken out at the next run. For a pilot group use Pilot members ..., which changes that first") }
        if ($md -and "$($md.GroupModeNow)" -like 'Auto*' -and $rr.Count) {
            $tp = Get-EpsTgtTagPeople -ConnectionString $ConnectionString -GroupObjectId $GroupObjectId
            if (-not $tp.Ok) { return (& $no 'refused' "who the rule of $($g.DisplayName) brings in cannot be told now ($($tp.Reason)) - nothing was changed") }
            $mine = (Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($GroupObjectId))["$GroupObjectId".ToLowerInvariant()]; if (-not $mine) { $mine = @{} }
            $byRule = @($rr | Where-Object { $tp.Now.ContainsKey("$($_.Id)".ToLowerInvariant()) })
            $notMine = @($byRule | Where-Object { -not $mine.ContainsKey("$($_.Id)".ToLowerInvariant()) })
            if ($notMine.Count) { return (& $no 'refused' "the group's rule brings in $(@($notMine | Select-Object -First 10 | ForEach-Object { $_.Name }) -join ', ') - change the person's tag; only people added by hand are taken out here") }
            foreach ($m in $byRule) { $record.Add($m) }
            $rr = @($rr | Where-Object { -not $tp.Now.ContainsKey("$($_.Id)".ToLowerInvariant()) })
        }
    }
    # (b) never empty a group a policy or an assignment uses: the live members first. 2.1.148: a person's own click is written, whoever fills the
    # groups, and a group nothing uses may be emptied by hand
    $now = @(Invoke-EpsGraph -Path "groups/$GroupObjectId/members?`$select=id&`$top=999" -All | ForEach-Object { "$($_.id)".ToLowerInvariant() })
    $after = [System.Collections.Generic.HashSet[string]]::new([string[]]$now, [StringComparer]::OrdinalIgnoreCase)
    foreach ($m in $ra) { [void]$after.Add("$($m.Id)") }; foreach ($m in $rr) { [void]$after.Remove("$($m.Id)") }
    if ($now.Count -gt 0 -and $after.Count -eq 0 -and ($links.Count -or $prot.BreakGlass -or $prot.Exclude -or $prot.Error)) { return (& $no 'refused' 'the change would leave the group empty, and a policy or an assignment uses it - add somebody first') }
    $types = @{}; foreach ($m in @($ra + $rr)) { $types["$($m.Id)".ToLowerInvariant()] = "$($m.Type)" }
    $plan = @{ GroupObjectId = $GroupObjectId; DefinitionId = $g.DefinitionId; PackageId = "$($g.PackageId)"; Mode = 'Manual' }
    if ($record.Count) { [void](Save-EpsTgtMemberChanges -ConnectionString $ConnectionString -RunId ([guid]::NewGuid().ToString()) -Plan $plan -Result @{ Skipped = @($record | ForEach-Object { @{ Id = $_.Id; Action = 'Remove'; Error = 'the pick ended; the group''s rule keeps the member' } }) } -Types $types -Actor $Actor -RequestId $RequestId) }
    $recText = if ($record.Count) { "; no longer added by hand, still in through the tag: $(@($record | ForEach-Object { $_.Name }) -join ', ')" } else { '' }
    if (-not ($ra.Count + $rr.Count)) { return @{ Result = 'ok'; Text = "$($g.DisplayName)$recText"; Before = $before; After = [ordered]@{ applied = 0; skipped = $record.Count; failed = @() } } }
    $res = Invoke-EpsTgtMemberWrites -GroupObjectId $GroupObjectId -Adds @($ra | ForEach-Object { $_.Id }) -Removes @($rr | ForEach-Object { $_.Id }) -CheckKill { Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId "$($g.PackageId)" -GroupObjectId $GroupObjectId -AddsOnly:$addsOnly -Person:$one } `
        -RequestsPerBatch $s.RequestsPerBatch -BindPerPatch $s.BindPerPatch -MaxTries $s.MaxTries -ConnectionString $ConnectionString -Log $Log -GroupName "$($g.DisplayName)"
    [void](Save-EpsTgtMemberChanges -ConnectionString $ConnectionString -RunId ([guid]::NewGuid().ToString()) -Plan $plan -Result $res -Types $types -Actor $Actor -RequestId $RequestId -ExpiresUtc $untilUtc)
    $gone = @($res.Skipped | Where-Object { $_.Gone } | ForEach-Object { $gid0 = "$($_.Id)"; "$(@($ra | Where-Object { "$($_.Id)" -ieq $gid0 })[0].Name)" } | Where-Object { $_ })   # 2.1.147
    $txt = "$($g.DisplayName): $($res.Applied.Count) change(s) written, $(@($res.Skipped | Where-Object { -not $_.Gone }).Count) already so$(if ($gone.Count) { ", not added because $(if ($gone.Count -eq 1) { 'it is' } else { 'they are' }) $script:EpsTgtGoneText`: $($gone -join ', ')" }), $($res.Failed.Count) failed$(if ($res.FirstFailed) { " ($($res.FirstFailed))" })$(if ($res.Throttled.Count + $res.Remaining.Count) { ", $($res.Throttled.Count + $res.Remaining.Count) not written (throttled or stopped) - send it again" })$(if ($untilUtc) { "; the added members stay until $($untilUtc.ToString('yyyy-MM-dd HH:mm')) UTC, then the membership run takes them out" })$recText"
    $result = if ($res.Failed.Count -and $res.Applied.Count) { 'partial' } elseif ($res.Failed.Count) { 'failed' } elseif ($res.Throttled.Count + $res.Remaining.Count) { 'partial' } else { 'ok' }
    @{ Result = $result; Text = $txt; Reason = $(if ($result -ne 'ok') { $txt }); Before = $before; After = [ordered]@{ applied = $res.Applied.Count; skipped = $res.Skipped.Count; failed = @($res.Failed | ForEach-Object { "$($_.Id): $($_.Error)" }) } }
}

# ---- 2.1.116 item 32 (TARGETING-ADJUSTMENTS v5: "Expiring hand-picked members (pilot until a date)") ------------------------
# An operator who adds members by hand (Invoke-EpsTgtManualMembership, his signed request) may give an end date. It is stored on
# the Add rows of eps.GroupMemberChange (ExpiresUtc). The membership run takes a member out once the LAST applied live row of that
# member in that group is such an Add and its date has passed (a later add without a date, or a removal, ends it). Only while EPS
# fills groups, and only through the guards of the run's own writes (2.1.117, review D H1 / M1 - SUPERSEDES "the same guards as every
# write" of 2.1.116, which skipped the mass-removal stop):
#   - the kill switches, the tenant hold and an open stop of the group or its package hold it (Get-EpsTgtKillReason);
#   - a member the group's rules (with its lower rings) still want in it, or cannot judge, is KEPT (the run's plan, PickInScope) -
#     a group without a plan in this run, or one that could not be evaluated, is left as it is (fail closed);
#   - a break-glass account is never taken out of an exclusion; a role-assignable group is never written; never a group emptied;
#   - BLOCKERS-VS-ANOMALIES blocker (a) for a group a policy uses: Test-EpsTgtGroupStop with this run's removals, the last 24 h and
#     the group's live member count - a MASS REMOVAL (or the break-glass group: every change) is HELD and a stop is raised and
#     mailed exactly as the plan's own (Get-EpsTgtPlan); a released stop lets it through once;
# journaled as the engine's ('expired hand-pick').
$script:EpsTgtPickMaxDays = 366
function ConvertTo-EpsTgtPickUntil {
    <# PURE. The end date of a hand-pick as the operator gave it -> @{ Ok; Utc; Reason }. A date (yyyy-MM-dd) = the member stays
       through that day (until 00:00 UTC of the next day); a date and time (ISO 8601) as given, in UTC. It must be in the future and
       at most 366 days ahead. -Now: the clock (a test). #>
    param([string]$Value, [datetime]$Now = [datetime]::UtcNow)
    $v = "$Value".Trim()
    $no = { param($w) @{ Ok = $false; Utc = $null; Reason = $w } }
    if (-not $v) { return (& $no 'the end date is empty') }
    $inv = [Globalization.CultureInfo]::InvariantCulture; $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($v, 'yyyy-MM-dd', $inv, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$d)) { $u = [datetime]::SpecifyKind($d.Date.AddDays(1), 'Utc') }
    elseif ($v -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}' -and [datetime]::TryParse($v, $inv, [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$d)) { $u = [datetime]::SpecifyKind($d, 'Utc') }
    else { return (& $no "the end date '$v' is not a date (yyyy-MM-dd)") }
    $now = $Now.ToUniversalTime()
    if ($u -le $now) { return (& $no 'the end date has passed - give a date in the future') }
    if ($u -gt $now.AddDays($script:EpsTgtPickMaxDays)) { return (& $no "the end date is more than $($script:EpsTgtPickMaxDays) days ahead") }
    @{ Ok = $true; Utc = $u; Reason = '' }
}


function Get-EpsTgtExpiredPicks {
    # the hand-picked members whose end date has passed: per group and member, the LAST applied live row is an Add with ExpiresUtc
    # at or before now -> @(@{ GroupObjectId; MemberId; MemberType; DefinitionId; ExpiresUtc })
    # 2.1.138 PILOT-MEMBERS-1: a pick of someone who was in the group already (a Skipped row of a person) counts like an applied one
    # 2.1.117 (review D M2, PERF-REGRESS-1): only the (group, member) pairs that HAVE an end date past (a seek on the filtered index
    # IX_GroupMemberChange_Expires) are numbered - never a ROW_NUMBER over every applied journal row
    param([Parameter(Mandatory)][string]$ConnectionString)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
WITH p AS (
  SELECT DISTINCT GroupObjectId, MemberId FROM eps.GroupMemberChange
  WHERE ExpiresUtc IS NOT NULL AND ExpiresUtc <= SYSUTCDATETIME() AND Status IN (N'Applied', N'Skipped') AND Mode = N'Live' AND Action = N'Add')
SELECT CONVERT(NVARCHAR(40), x.GroupObjectId) AS GroupObjectId, CONVERT(NVARCHAR(40), x.MemberId) AS MemberId, x.MemberType, x.DefinitionId, x.ExpiresUtc FROM (
  SELECT c.GroupObjectId, c.MemberId, c.MemberType, c.DefinitionId, c.Action, c.ExpiresUtc, ROW_NUMBER() OVER (PARTITION BY c.GroupObjectId, c.MemberId ORDER BY c.ChangeId DESC) AS rn
  FROM eps.GroupMemberChange c JOIN p ON p.GroupObjectId = c.GroupObjectId AND p.MemberId = c.MemberId
  WHERE c.Mode = N'Live' AND (c.Status = N'Applied' OR (c.Status = N'Skipped' AND c.Reason LIKE N'Targeting Manual%' AND c.Actor <> N'engine'))) AS x
WHERE x.rn = 1 AND x.Action = N'Add' AND x.ExpiresUtc IS NOT NULL AND x.ExpiresUtc <= SYSUTCDATETIME()
'@ | ForEach-Object { @{ GroupObjectId = "$($_.GroupObjectId)".ToLowerInvariant(); MemberId = "$($_.MemberId)".ToLowerInvariant(); MemberType = "$($_.MemberType)"; DefinitionId = $(if ($_.DefinitionId -is [string]) { "$($_.DefinitionId)" }); ExpiresUtc = $_.ExpiresUtc } })
}

function Get-EpsTgtTagPeople {
    <# SQL READ. 2.1.138 PILOT-MEMBERS-1: who the rule of ONE managed group brings in, per pilot stage, with the engine's own filter
       (Get-EpsTgtGroupScopeBasis / New-EpsTgtFilter: cumulative - Pilot 2 includes Pilot 1). A widened pilot group is judged at each
       stage (it is ONE group; Now = the stage it is at); a group of one ring at its ring; any other group by its one filter.
       -Cache: shared by the groups of one request, so the people are read once. Only people whose attributes hold "pilot" are read
       for a pilot filter (the filter needs it). FAIL CLOSED: what cannot be judged = Ok $false with the reason.
       -> @{ Ok; Reason; Stage (the group's stage now, '' = not a widened group); Stages = @(@{ Stage; People = @(@{ Id; Name }) } - each
       person once, at the first stage that brings them in); Now = @{ id -> name } (in by the rule at the stage it is at) } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [hashtable]$Cache = @{})
    $no = { param($w) @{ Ok = $false; Reason = $w; Stage = ''; Stages = @(); Now = @{} } }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT g.DefinitionId, g.MembershipRule, (SELECT TOP (1) d.MembershipRule FROM eps.TgtGroupSnap d WHERE d.DefinitionId = g.DefinitionId AND d.GroupType = N''Dynamic'' AND d.Unmanaged = 0) AS TwinRule FROM eps.TgtGroupSnap g WHERE g.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
    if (-not $r -or $r.DefinitionId -isnot [string]) { return (& $no 'the group has no definition') }
    if (-not $Cache.Content) { $Cache.Content = Get-EpsTgtContent -ConnectionString $ConnectionString }
    $c = $Cache.Content; $def = $c.Definitions["$($r.DefinitionId)"]; if (-not $def) { return (& $no 'the group has no definition in the content') }
    $basis = Get-EpsTgtGroupScopeBasis -Definition $def -Content $c -Rule $(if ($r.MembershipRule -is [string]) { $r.MembershipRule }) -TwinRule $(if ($r.TwinRule -is [string]) { $r.TwinRule })
    $isPilot = "$($def.lifecycle)" -match '^Pilot([123])?$'; $own = if ($isPilot) { "$($Matches[1])" } else { '' }
    if (-not $basis.Rule -and -not $basis.Stage) { return (& $no 'the pilot stage of the group cannot be told from its rule') }
    # the filters in stage order: @{ Stage; Filter; Now }
    $bad = ''
    $fl = try {
        if ($basis.Rule) { @(@{ Stage = "$(if ($basis.Stage) { $basis.Stage } else { 'Pilot1' })"; Filter = (ConvertFrom-EpsTgtRule -Rule "$($basis.Rule)"); Now = $true }) }
        elseif ($isPilot -and -not $own) { @(foreach ($s in 'Pilot1', 'Pilot2', 'Pilot3') { @{ Stage = $s; Filter = (New-EpsTgtFilter -Definition $def -Stage $s -Content $c); Now = ($s -le "$($basis.Stage)") } }) }
        elseif ($isPilot) {
            # one ring of a ring set: the lower rings of the set count too (the engine's cumulative sets)
            @(@($c.Definitions.Values | Where-Object { $_ -and "$($_.package)" -eq "$($def.package)" -and "$($_.ringSet)" -eq "$($def.ringSet)" -and "$($_.ringSet)" -and "$($_.lifecycle)" -match '^Pilot[123]$' -and "$($_.lifecycle)" -le "$($def.lifecycle)" }) + @($def) |
                Group-Object { "$($_.lifecycle)" } | Sort-Object Name | ForEach-Object { @{ Stage = "$($_.Name)"; Filter = (New-EpsTgtFilter -Definition $_.Group[0] -Content $c); Now = $true } })
        } else { @(@{ Stage = ''; Filter = (New-EpsTgtFilter -Definition $def -Stage $basis.Stage -Content $c); Now = $true }) }
    } catch { $bad = "its rule cannot be read: $((("$($_.Exception.Message)") -split "`n")[0])" }
    if ($bad) { return (& $no $bad) }
    $fl = @($fl | Where-Object { $_.Filter })
    $types = if ("$($def.target)" -eq 'Device') { @('device') } elseif ("$($def.target)" -eq 'Both') { @('user', 'device') } else { @('user') }
    $pilotOnly = $isPilot -and -not $basis.Rule -and "$types" -eq 'user'; $ck = if ($pilotOnly) { 'PilotPeople' } else { "All $types" }
    if ($fl.Count -and -not $Cache.ContainsKey($ck)) {
        $Cache[$ck] = if (-not $pilotOnly) { @(foreach ($ty in $types) { Get-EpsTgtScopeObjects -ConnectionString $ConnectionString -Type $ty }) }
            else { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, AttrJson FROM eps.TgtObject WHERE ObjectType = N'user' AND Deleted = 0 AND LOWER(AttrJson) LIKE N'%pilot%'" | Where-Object { $_.Id } | ForEach-Object { @{ Id = "$($_.Id)".ToLowerInvariant(); Name = "$($_.DisplayName)"; Type = 'user'; Attr = ("$($_.AttrJson)" | ConvertFrom-Json -AsHashtable) } }) }
        if ($pilotOnly -and -not @($Cache[$ck]).Count -and -not [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.TgtObject WHERE ObjectType = N'user' AND Deleted = 0")) { $Cache.NoPeople = $true }
    }
    if ($Cache.NoPeople) { return (& $no 'no person has been read from Entra yet (the first targeting sync)') }
    $seen = @{}; $now = @{}
    $st = [System.Collections.Generic.List[object]]::new()
    foreach ($f in $fl) {
        $pp = [System.Collections.Generic.List[object]]::new()
        foreach ($o in @($Cache[$ck])) {
            if ($seen.ContainsKey($o.Id)) { continue }
            if ($null -eq $o.Attr) { return (& $no "a person without attributes ($($o.Name))") }
            $m = Test-EpsTgtMember -Filter $f.Filter -Object $o.Attr -Detailed
            if ($null -eq $m.Member) { return (& $no "the attribute(s) $(@($m.Unavailable) -join ', ') of $($o.Name) are not read") }
            if ($m.Member) { $seen[$o.Id] = $true; if ($f.Now) { $now[$o.Id] = $o.Name }; $pp.Add(@{ Id = $o.Id; Name = $o.Name }) }
        }
        $st.Add(@{ Stage = $f.Stage; People = @($pp | Sort-Object { $_.Name }) })
    }
    @{ Ok = $true; Reason = ''; Stage = $(if ($isPilot -and -not $own) { "$($basis.Stage)" } else { '' }); Stages = @($st); Now = $now }
}

function Get-EpsTgtReleasedStops {
    # the group stops a SuperAdmin released in the last 24 h and that no write has used up yet (ConsumedAtUtc NULL) - the same list as
    # the snapshot's Approved, read again when it is needed: <group object id, lower case> = @{ StopId; Adds; Removes }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT StopId, ScopeKey, ApprovedAdds, ApprovedRemoves FROM eps.TgtStop WHERE Scope = N'Group' AND Kind IN (N'group', N'BreakGlass') AND ReleasedAtUtc IS NOT NULL AND ConsumedAtUtc IS NULL AND ReleasedAtUtc > DATEADD(hour, -24, SYSUTCDATETIME()) ORDER BY StopId")) {
        $out["$($s.ScopeKey)".ToLowerInvariant()] = @{ StopId = "$($s.StopId)"; Adds = $(if ($s.ApprovedAdds -is [int]) { [int]$s.ApprovedAdds }); Removes = $(if ($s.ApprovedRemoves -is [int]) { [int]$s.ApprovedRemoves }) }
    }
    $out
}

function Invoke-EpsTgtExpiredPicks {
    <# ENGINE (the membership run, after its plan's writes): the hand-picked members whose end date has passed are taken out of their
       groups - see the block comment above for the guards. -Due: Get-EpsTgtExpiredPicks (read before the plan, so the plan can say which
       of them its rules keep); -Plans: the run's plans (Get-EpsTgtPlan with -Watch); -Approved: the snapshot's released group stops;
       -Hold: the run's tenant hold (kill switch / tenant stop) = nothing written.
       -> @{ Groups; Removed; Failed; Held; Kept = @(reasons); Alerts = @(@{ Group; Stop }) - the stops raised, for the run's one mail } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, $Settings = $script:EpsTgtDefaults, [string]$Hold,
          [object[]]$Due, [object[]]$Plans = @(), [hashtable]$Approved = @{}, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Groups = 0; Removed = 0; Failed = 0; Held = 0; Kept = [System.Collections.Generic.List[string]]::new(); Alerts = [System.Collections.Generic.List[object]]::new() }
    $picks = if ($PSBoundParameters.ContainsKey('Due')) { @($Due | Where-Object { $_ }) } else { @(Get-EpsTgtExpiredPicks -ConnectionString $ConnectionString) }
    if (-not $picks.Count) { return $out }
    if (-not $Settings.FillsGroups) { $out.Kept.Add("$($picks.Count) hand-picked member(s) past their end date - EPS fills groups is off, nothing is written"); return $out }
    if ($Hold) { $out.Kept.Add("$($picks.Count) hand-picked member(s) past their end date wait - no write: $Hold"); return $out }
    $planBy = @{}; foreach ($p0 in @($Plans | Where-Object { $_ })) { $planBy["$($p0.GroupObjectId)".ToLowerInvariant()] = $p0 }
    # 2.1.117 review D (2nd): the releases are read NOW - after the plan's writes, which use up the ones they needed (ConsumedAtUtc) -
    # never the snapshot's list from before them; -Approved: given by a test
    if (-not $PSBoundParameters.ContainsKey('Approved')) { $Approved = Get-EpsTgtReleasedStops -ConnectionString $ConnectionString }
    if ($null -eq $Approved) { $Approved = @{} }
    $bgIds = Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString
    $rolling = (Get-EpsTgtRollingCounts -ConnectionString $ConnectionString).Groups   # the applied changes of the last 24 h (this run's included)
    foreach ($grp in @($picks | Group-Object { $_.GroupObjectId })) {
        $gid = "$($grp.Name)".ToLowerInvariant()
        $g = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $gid } -Query 'SELECT DisplayName, DefinitionId, PackageId, GroupType, Role, RoleAssignable FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
        $name = if ($g) { "$($g.DisplayName)" } else { $gid }
        if (-not $g -or "$($g.GroupType)" -ne 'Assigned' -or $g.RoleAssignable -eq $true) { $out.Kept.Add("$name`: $(@($grp.Group).Count) end date(s) passed - not a targeting EPS-assigned group EPS writes, left as it is"); continue }
        # M1: the run's plan of this group - none (or not evaluated) = left as it is (fail closed); the members its rules keep stay
        $pl = $planBy[$gid]
        if (-not $pl) { $out.Kept.Add("$name`: $(@($grp.Group).Count) end date(s) passed - the group has no plan in this run, left as it is"); continue }
        if ("$($pl.Status)" -eq 'unavailable') { $out.Kept.Add("$name`: $(@($grp.Group).Count) end date(s) passed - the group could not be evaluated in this run, left as it is"); continue }
        # 2.1.117 review D (2nd): only a plan that was made in full decides - ok / nochange (a filled group) or report (a Manual group:
        # evaluated, EPS writes nothing else there; hand-picks live in Manual groups). blocked / refused / readonly / stopped, or a
        # lower ring that could not be evaluated (PickBlocked), = the picks are left as they are this run
        if ("$($pl.Status)" -notin 'ok', 'nochange', 'report' -or $pl.PickBlocked) { $out.Kept.Add("$name`: $(@($grp.Group).Count) end date(s) passed - the group's plan in this run is $(if ($pl.PickBlocked) { 'waiting for a lower ring that could not be evaluated' } else { "'$($pl.Status)'" }), left as it is"); continue }
        $keep = [System.Collections.Generic.HashSet[string]]::new([string[]]@(@($pl.PickInScope) | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() }), [StringComparer]::OrdinalIgnoreCase)
        $cand = @(@($grp.Group) | Where-Object { -not $keep.Contains("$($_.MemberId)") })
        if ($cand.Count -lt @($grp.Group).Count) { $out.Kept.Add("$name`: $(@($grp.Group).Count - $cand.Count) hand-picked member(s) past their end date stay - the group's rules want them in it") }
        if (-not $cand.Count) { continue }
        $kill = Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId "$($g.PackageId)" -GroupObjectId $gid
        if ($kill) { $out.Kept.Add("$name`: held - $kill"); continue }
        $links = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $gid } -Query 'SELECT TargetKind, Role FROM eps.TgtLinkSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')
        $prot = if (Get-Command Get-EpsTgtGroupProtection -ErrorAction SilentlyContinue) { Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $gid } else { @{ Exclude = $true; BreakGlass = $false } }
        $role = if ("$($g.Role)" -match '(?i)^exclu' -or "$($pl.Role)" -eq 'Exclude' -or $prot.Exclude -or @($links | Where-Object { "$($_.Role)" -eq 'Exclude' }).Count) { 'Exclude' } else { 'Include' }
        $isBg = [bool]$prot.BreakGlass -or [bool]$pl.BreakGlass
        $bgs = Select-EpsTgtBreakGlassSafe -Removes @($cand | ForEach-Object { $_.MemberId }) -Role $role -IsBreakGlassGroup $isBg -BreakGlassIds $bgIds
        foreach ($k in @($bgs.Kept)) { $out.Kept.Add("$name`: $($k.Why)$(if ($k.Key) { " (key $($k.Key))" })") }
        $live = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $liveN = $null
        if ($pl.Contains('AddN')) {   # the new road (DESIGN 20.9): the number, and the few people by id
            $liveN = Get-EpsTgtLiveCount -GroupObjectId $gid -Stored ([int]$pl.ActualCount); foreach ($t in 'user', 'device') { $ask = @($cand | Where-Object { $(if ("$($_.MemberType)" -eq 'device') { 'device' } else { 'user' }) -eq $t } | ForEach-Object { $_.MemberId }); if ($ask.Count) { $rb = Read-EpsTgtObjectsById -Type $t -Ids $ask -Log $Log; foreach ($i in @($rb.MemberOf.Keys)) { if ($rb.MemberOf[$i].Contains($gid)) { [void]$live.Add($i) } } } }
        }
        else { foreach ($m in (Invoke-EpsGraph -Path "groups/$gid/members?`$select=id&`$top=999" -All)) { [void]$live.Add("$($m.id)") } }
        if ($null -eq $liveN) { $liveN = $live.Count }
        $rems = @(@($bgs.Removes) | Where-Object { $live.Contains("$_") } | ForEach-Object { "$_" })
        if (-not $rems.Count) { continue }
        $why = Test-EpsTgtLiveReadGuard -LiveCount $liveN -PlanActual 0 -Adds 0 -Removes $rems.Count -Floor 0
        if ($why) { $out.Kept.Add("$name`: $why"); & $Log 'Warning' "  $name`: hand-picked members past their end date not taken out - $why"; continue }
        # H1: BLOCKERS-VS-ANOMALIES blocker (a) for a group a policy uses - the same stop as the plan's own removals (Get-EpsTgtPlan):
        # this run's removals + the last 24 h against the group's live members; the break-glass group holds every change
        $apr = $Approved[$gid]; if (-not $apr) { $apr = @{} }
        $st = $null
        if ($pl.InUse -ne $false -or $isBg) {
            $st = Test-EpsTgtGroupStop -Adds 0 -Removes $rems.Count -Actual $liveN -Role $role -Linked ([bool]$pl.Linked) -Rolling $(if ($rolling -and $rolling[$gid]) { $rolling[$gid] } else { @{} }) -Carried @{} -Approved $apr -Settings $Settings -BreakGlass $isBg
            if ($st.HoldAll -or $st.HoldRemovals) {
                $kind = if ($isBg) { 'BreakGlass' } else { 'group' }
                $det = New-EpsTgtStopDetail -Plan @{ Stop = $st; StopKind = $kind; Adds = @(); Removes = @(); HeldRemoves = $rems; ActualCount = $liveN; ExpectedCount = $pl.ExpectedCount }
                [void](Add-EpsTgtStop -ConnectionString $ConnectionString -Scope "group:$gid" -Kind $kind -Reason "hand-picked members past their end date: $(@($st.Reasons) -join '; ')" -Detail (Add-EpsTgtStopContext -ConnectionString $ConnectionString -Detail $det -Ids $rems) -RunId $RunId)
                $out.Alerts.Add(@{ Group = $name; Stop = "hand-picked members past their end date: $(@($st.Reasons) -join '; ')" }); $out.Held += $rems.Count
                $out.Kept.Add("$name`: $($rems.Count) hand-picked member(s) past their end date wait for a review - $(@($st.Reasons) -join '; ')")
                & $Log 'Warning' "  $name`: $($rems.Count) hand-picked member(s) past their end date held - $(@($st.Reasons) -join '; ')"
                continue
            }
            foreach ($a in @($st.Anomalies)) { & $Log 'Warning' "  anomaly - $name`: $a" }
        }
        $res = Invoke-EpsTgtMemberWrites -GroupObjectId $gid -Adds @() -Removes $rems -CheckKill { Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId "$($g.PackageId)" -GroupObjectId $gid } `
            -RequestsPerBatch $Settings.RequestsPerBatch -BindPerPatch $Settings.BindPerPatch -MaxTries $Settings.MaxTries -ConnectionString $ConnectionString -Log $Log -GroupName $name
        if ($res.FirstFailed -and -not $out.FirstFailed) { $out.FirstFailed = "$($res.FirstFailed)" }
        $types = @{}; foreach ($x in @($grp.Group)) { $types["$($x.MemberId)"] = "$($x.MemberType)" }
        [void](Save-EpsTgtMemberChanges -ConnectionString $ConnectionString -RunId $RunId -Plan @{ GroupObjectId = $gid; DefinitionId = $(if ($g.DefinitionId -is [string]) { "$($g.DefinitionId)" }); PackageId = "$($g.PackageId)"; Mode = 'expired hand-pick' } -Result $res -Types $types -Actor 'engine')
        # a released stop that covered these removals is used up (as the run's own writes use it)
        if ($st -and $apr.StopId -and ($isBg -or $liveN - $rems.Count -le 0)) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$apr.StopId } -Query 'UPDATE eps.TgtStop SET ConsumedAtUtc = SYSUTCDATETIME() WHERE StopId = @i') }
        $out.Groups++; $out.Removed += @($res.Applied).Count; $out.Failed += @($res.Failed).Count
        & $Log 'Info' "  $name`: $(@($res.Applied).Count) hand-picked member(s) taken out at their end date$(if (@($res.Failed).Count) { ", $(@($res.Failed).Count) failed" })"
    }
    $out
}


function Get-EpsTgtUndoPlan {
    <# PURE. 2.1.103 GUARDS-NOT-SWITCHES-1 (e): the reverse of one run's APPLIED live member changes (eps.GroupMemberChange rows
       @{ GroupObjectId; MemberId; Action; DefinitionId; Reason }) per group: an applied Add is removed again, an applied Remove
       added again. A member with both in the run nets out. -> @(@{ GroupObjectId; DefinitionId; PackageId; Adds; Removes }) #>
    param([object[]]$Rows = @())
    $by = [ordered]@{}
    foreach ($r in @($Rows | Where-Object { $_ })) {
        $g = "$($r.GroupObjectId)".ToLowerInvariant(); $m = "$($r.MemberId)".ToLowerInvariant()
        if (-not $by.Contains($g)) { $by[$g] = @{ GroupObjectId = $g; DefinitionId = $(if ($r.DefinitionId -is [string]) { "$($r.DefinitionId)" }); PackageId = $(if ("$($r.Reason)" -match '\(([A-Za-z0-9_-]{1,40})\)\s*$') { $Matches[1] }); Net = [ordered]@{} } }
        $by[$g].Net[$m] = [int]$by[$g].Net[$m] + $(if ("$($r.Action)" -eq 'Add') { 1 } else { -1 })
    }
    @(foreach ($x in $by.Values) {
        @{ GroupObjectId = $x.GroupObjectId; DefinitionId = $x.DefinitionId; PackageId = $x.PackageId
           Adds = @($x.Net.Keys | Where-Object { $x.Net[$_] -lt 0 }); Removes = @($x.Net.Keys | Where-Object { $x.Net[$_] -gt 0 }) }
    })
}

function Undo-EpsTgtMemberRun {
    <#
      2.1.103 GUARDS-NOT-SWITCHES-1 (e): ENGINE, from a SuperAdmin's signed request - undo ONE run's applied membership writes
      (the engine's fill or an operator's change; eps.GroupMemberChange RunId). Through the same writes, journaled as the
      person's (Mode Live, reason "Targeting Undo"), and recorded once (eps.ConfigChange TgtMemberRun/Undo: a run is undone
      once). The guard set holds here too: the kill switches stop it, a break-glass account is never taken out of an exclusion
      or put into an include group, a group is never emptied, nothing is written from an incomplete read. It works whatever
      EPS fills groups is (it is a rollback). Returns @{ Result = ok | partial | refused | missing | held | failed; Text; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)]$Confirmation, [Parameter(Mandatory)][string]$Actor,
          [string]$ActorObjectId, [string]$AppRole, [string]$Reason, [string]$RequestId, [scriptblock]$Log = { param($l, $m) })
    $no = { param($r, $t) @{ Result = $r; Reason = $t; Text = $t } }
    if (-not $Confirmation.Allow -or -not $Confirmation.Verified) { return (& $no 'refused' 'a run is undone only from a signed request') }
    if ($AppRole -ne 'SuperAdmin') { return (& $no 'refused' 'only a SuperAdmin undoes a membership run') }
    if (-not "$Reason".Trim()) { $Reason = 'no reason given' }   # 2.1.111 NO-REASON-1 (owner 2026-12-09): a reason is never required; the audit stores "no reason given"
    if ("$RunId" -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { return (& $no 'missing' 'no such run') }
    if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ k = "$RunId".ToLowerInvariant() } -Query "SELECT COUNT(*) FROM eps.ConfigChange WHERE Entity = N'TgtMemberRun' AND EntityKey = @k AND Action = N'Undo'") -gt 0) { return (& $no 'refused' 'this run was undone already') }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = [guid]$RunId } -Query "SELECT CONVERT(NVARCHAR(40), GroupObjectId) AS GroupObjectId, CONVERT(NVARCHAR(40), MemberId) AS MemberId, MemberType, Action, DefinitionId, Reason FROM eps.GroupMemberChange WHERE RunId = @r AND Status = N'Applied' AND Mode = N'Live' ORDER BY ChangeId")
    if (-not $rows.Count) { return (& $no 'missing' 'the run wrote no membership change - nothing to undo') }
    if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Targeting.Membership.Freeze' -Default 'false')" -eq 'true') { return (& $no 'held' 'the kill switch is on - nothing is written until it is off') }
    $types = @{}; foreach ($r in $rows) { $types["$($r.MemberId)".ToLowerInvariant()] = "$($r.MemberType)" }
    $bgIds = Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString
    # review A (4): 'undone once' is ATOMIC - the run is claimed (its Undo journal row, inserted only while none exists, under a lock)
    # BEFORE any write; a second undo at the same moment finds the claim and writes nothing
    $cp = New-EpsJournalParameters -Actor $Actor -Entity 'TgtMemberRun' -Key "$RunId".ToLowerInvariant() -Action 'Undo' -Before $null -After ([ordered]@{ claimed = $true; reason = $Reason } | ConvertTo-Json -Compress)
    $jids = Get-EpsJournalIds   # 2.1.138 CONFIG-1.1
    $claim = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $cp -Query "SET XACT_ABORT ON; BEGIN TRAN; INSERT INTO eps.ConfigChange (Actor, Entity, EntityKey, Action, BeforeJson, AfterJson, Source$($jids.Cols)) SELECT @ja, @je, @jk, @jact, @jb, @jaf, '$($jids.Source)'$($jids.Vals) WHERE NOT EXISTS (SELECT 1 FROM eps.ConfigChange WITH (UPDLOCK, HOLDLOCK) WHERE EntityKey = @jk AND Entity = @je AND Action = @jact); SELECT @@ROWCOUNT; COMMIT;"
    if ("$claim".Trim() -ne '1') { return (& $no 'refused' 'this run was undone already (or its undo is running) - nothing was written') }
    $s = Get-EpsTgtMembershipSettings -ConnectionString $ConnectionString
    $undoRun = [guid]::NewGuid().ToString()
    $sum = @{ Applied = 0; Failed = 0; Left = 0; Kept = 0; Skipped = [System.Collections.Generic.List[string]]::new() }
    foreach ($u in (Get-EpsTgtUndoPlan -Rows $rows)) {
        $gid = "$($u.GroupObjectId)"
        # 2.1.150 BG-LIST-FILL-1: a break-glass group filled from the list is never undone (an undo would put a hand change back in)
        if (Test-EpsTgtListFilledGroup -ConnectionString $ConnectionString -GroupObjectId $gid) { $sum.Skipped.Add("$gid (a break-glass group filled from the break-glass list - not undone)"); continue }
        $prot = if (Get-Command Get-EpsTgtGroupProtection -ErrorAction SilentlyContinue) { Get-EpsTgtGroupProtection -ConnectionString $ConnectionString -GroupObjectId $gid } else { @{ Exclude = $true; BreakGlass = $false } }
        $bgs = Select-EpsTgtBreakGlassSafe -Adds @($u.Adds) -Removes @($u.Removes) -Role $(if ($prot.Exclude) { 'Exclude' } else { 'Include' }) -IsBreakGlassGroup ([bool]$prot.BreakGlass) -BreakGlassIds $bgIds -HasIncludeLink (@($prot.LinkRoles) -contains 'Include' -or [bool]$prot.Error)
        $sum.Kept += @($bgs.Kept).Count
        # review A (4): the package from the group's OWN row (eps.TgtGroupSnap.PackageId), never a text; none = this group is not written
        $pkg = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $gid } -Query 'SELECT PackageId FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')".Trim()
        if ($pkg -notmatch '^[A-Za-z0-9_-]{1,40}$') { $sum.Skipped.Add("$gid (its package is not known - not written)"); continue }
        # review A (4): the kill switches and the break-glass group hold an undo; 2.1.148 PERSON-NOT-HELD-1: no stop and no paused fill does
        $kill = Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId $pkg -GroupObjectId $gid -Undo
        if ($kill) { $sum.Skipped.Add("$gid ($kill)"); continue }
        $live = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($m in (Invoke-EpsGraph -Path "groups/$gid/members?`$select=id&`$top=999" -All)) { [void]$live.Add("$($m.id)") }
        $adds = @($bgs.Adds | Where-Object { -not $live.Contains("$_") }); $rems = @($bgs.Removes | Where-Object { $live.Contains("$_") })
        $why = Test-EpsTgtLiveReadGuard -LiveCount $live.Count -PlanActual 0 -Adds $adds.Count -Removes $rems.Count
        # 2.1.148: the undo of a first fill leaves the group empty, as it was - fine while nothing uses the group (a used one is never emptied)
        if ($why -and (Test-EpsTgtUnusedNow -ConnectionString $ConnectionString -GroupObjectId $gid -Protection $prot)) { $why = $null }
        if ($why) { $sum.Skipped.Add("$gid ($why)"); continue }
        if (-not ($adds.Count + $rems.Count)) { continue }
        $res = Invoke-EpsTgtMemberWrites -GroupObjectId $gid -Adds $adds -Removes $rems -CheckKill { Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId $pkg -GroupObjectId $gid -Undo }.GetNewClosure() `
            -RequestsPerBatch $s.RequestsPerBatch -BindPerPatch $s.BindPerPatch -MaxTries $s.MaxTries -ConnectionString $ConnectionString -Log $Log
        [void](Save-EpsTgtMemberChanges -ConnectionString $ConnectionString -RunId $undoRun -Plan @{ GroupObjectId = $gid; DefinitionId = $u.DefinitionId; PackageId = $pkg; Mode = 'Undo' } -Result $res -Types $types -Actor $Actor -RequestId $RequestId)
        $sum.Applied += $res.Applied.Count; $sum.Failed += $res.Failed.Count; $sum.Left += $res.Throttled.Count + $res.Remaining.Count
    }
    $after = [ordered]@{ undoRunId = $undoRun; applied = $sum.Applied; failed = $sum.Failed; notWritten = $sum.Left; breakGlassKept = $sum.Kept; skipped = @($sum.Skipped); reason = $Reason } | ConvertTo-Json -Compress -Depth 4
    $p = New-EpsJournalParameters -Actor $Actor -Entity 'TgtMemberRun' -Key "$RunId".ToLowerInvariant() -Action 'UndoResult' -Before $null -After $after
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query (Get-EpsJournalSql))
    $txt = "run $RunId undone: $($sum.Applied) change(s) written back, $($sum.Failed) failed$(if ($sum.Left) { ", $($sum.Left) not written (throttled, not answered or stopped)" })$(if ($sum.Kept) { ", $($sum.Kept) break-glass change(s) left as they are" })$(if ($sum.Skipped.Count) { "; not written: $(@($sum.Skipped | Select-Object -First 5) -join '; ')" })"
    $result = if ($sum.Failed -or $sum.Left -or $sum.Skipped.Count) { if ($sum.Applied) { 'partial' } else { 'failed' } } else { 'ok' }
    @{ Result = $result; Text = $txt; Reason = $(if ($result -ne 'ok') { $txt }); After = $after }
}

function Set-EpsTgtAssignMode {
    <#
      An operator sets an Assigned group's mode (item 35: package Manager; an Exclude-role or break-glass group needs
      SuperAdmin; turning a package LIVE is Set-EpsTgtSettingValue Targeting.Membership.Live.<pkg> by a SuperAdmin).
      Exclusion groups default to Manual (spec). Journaled. Returns @{ Result; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][ValidateSet('AutoReport', 'AutoEnforce', 'AutoAllowManual', 'Manual')][string]$Mode,
          [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason)
    if ("$GroupObjectId" -notmatch '^[0-9a-fA-F-]{36}$') { return @{ Result = 'refused'; Reason = 'the group is given by its object id' } }
    $g = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT ObjectId, DisplayName, DefinitionId, PackageId, GroupType, Role FROM eps.TgtGroupSnap WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)')[0]
    if (-not $g -or $g.DefinitionId -isnot [string]) { return @{ Result = 'refused'; Reason = 'not a group of a targeting package' } }
    if ("$($g.GroupType)" -ne 'Assigned') { return @{ Result = 'refused'; Reason = 'only an EPS-assigned group has a mode (an Entra dynamic group is Entra''s)' } }
    $excl = "$($g.Role)" -match '(?i)^exclu'
    $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'mode.set' -GroupObjectId $GroupObjectId -AppRole $AppRole -Target @{ LinkRoles = @($(if ($excl) { 'Exclude' })) }
    if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    if ($excl -and $Mode -ne 'Manual' -and (Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'an exclusion group stays Manual unless a SuperAdmin sets an Auto mode' } }
    # CORE's eps.TgtGroupInstance (one row per group by objectId) carries the mode
    $before = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $GroupObjectId } -Query 'SELECT AssignmentMode FROM eps.TgtGroupInstance WHERE ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)'
    $p = @{ g = $GroupObjectId; d = "$($g.DefinitionId)"; n = "$($g.DisplayName)"; m = $Mode; a = $Actor } + (New-EpsJournalParameters -Actor $Actor -Entity 'TgtGroupInstance' -Key $GroupObjectId -Action 'Update' -Before $(if ($before -is [string]) { ConvertTo-Json -InputObject "$before" -Compress }) -After ([ordered]@{ mode = $Mode; reason = $Reason } | ConvertTo-Json -Compress))
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
MERGE eps.TgtGroupInstance AS d USING (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, @g) AS ObjectId) AS s ON d.ObjectId = s.ObjectId
WHEN MATCHED THEN UPDATE SET AssignmentMode = @m, DefinitionId = @d, CurrentName = @n
WHEN NOT MATCHED THEN INSERT (ObjectId, DefinitionId, GroupType, CurrentName, AssignmentMode) VALUES (s.ObjectId, @d, N'Assigned', @n, @m);
$(Get-EpsJournalSql)
COMMIT;
"@)
    @{ Result = 'ok'; Reason = "mode $Mode" }
}

# ---- reads for the web app (SQL only - the web app never calls Graph) ------------------------------------------------------
function Get-EpsTgtPlanView {
    # the last stored plan of a group (dry-run or live): what the engine would add / remove and why (the GUI's preview)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId)
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = $GroupObjectId } -Query 'SELECT RunId, PlanJson, AtUtc FROM eps.TgtMembershipPlan WHERE GroupObjectId = @g')[0]
    if (-not $r) { return $null }
    $p = "$($r.PlanJson)" | ConvertFrom-Json
    $p | Add-Member -NotePropertyName atUtc -NotePropertyValue $r.AtUtc -Force
    $p
}

function Get-EpsTgtMemberHistory {
    # item 31: the membership history of one object (a user / device) or of one group, from the engine's journal
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$MemberId, [string]$GroupObjectId, [int]$Top = 500)
    if (-not $MemberId -and -not $GroupObjectId) { return @() }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ m = "$MemberId"; g = "$GroupObjectId"; t = [math]::Min(5000, [math]::Max(1, $Top)) } -Query @'
SELECT TOP (@t) c.AtUtc, c.GroupObjectId, s.DisplayName AS GroupName, c.MemberId, c.MemberName, c.MemberType, c.Action, c.Status, c.Mode, c.Reason, c.Error, c.Actor, c.RunId, c.ExpiresUtc
FROM eps.GroupMemberChange c LEFT JOIN eps.TgtGroupSnap s ON s.ObjectId = c.GroupObjectId
WHERE (@m = N'' OR c.MemberId = TRY_CONVERT(UNIQUEIDENTIFIER, @m)) AND (@g = N'' OR c.GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g))
ORDER BY c.ChangeId DESC
'@)
}

# ==== 2.1.150 THE SCOPED FILL (owner 2026-12-17: "otherwise we gain no benefit compared to entra dynamic, goal was the speed ... the longer it
# takes for tags to be applied + groups to detect the tag, the longer new users/devices [wait for their] ca policies and [their] intune
# policies/packages" / "same with intune, if we have to deploy 100 devices, we want things to move fast"). When the directory check sees new or
# changed users / devices, or a tagging run writes tags, those objects go to eps.TgtFillQueue and a membership run for EXACTLY them starts in the
# same process at once: they are read by id (attributes + their group memberships, Graph $batch), evaluated against every EPS-assigned group of
# their type, and only they are added or removed - the same plan, the same stops (measured against each group's real size), the same writer
# ($batch, 20 members a PATCH). The hourly full run stays the catch-all. ONE lease (eps.MonitorState 'tgtFill.lease') is held by every
# membership run, full or scoped: two runs never work on the same objects at the same time; a queue left while the lease was held is taken by
# the holder before it lets go.
$script:EpsTgtFillLeaseName = 'tgtFill.lease'
$script:EpsTgtFillSlice = 1000            # people read and judged at a time; the decision per group is made once, for the whole queue (2.1.160)
$script:EpsTgtFillSwitch = 'TargetingMembership.FillOnDirectoryChange'

function Add-EpsTgtFillQueue {
    # the objects a scoped fill takes (one row per object; queued again = its time moves). -> the number queued
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Ids = @(), [Parameter(Mandatory)][ValidateSet('user', 'device')][string]$ObjectType, [string]$Source = 'directory')
    $set = [System.Collections.Generic.HashSet[string]]::new(); foreach ($i in $Ids) { if ("$i" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { [void]$set.Add("$i".ToLowerInvariant()) } }
    $ids = @($set)
    if (-not $ids.Count) { return 0 }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress); t = $ObjectType; s = $Source } -Query @'
UPDATE q SET QueuedAtUtc = SYSUTCDATETIME(), ObjectType = @t, Source = @s FROM eps.TgtFillQueue q WHERE q.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j));
INSERT INTO eps.TgtFillQueue (ObjectId, ObjectType, Source)
SELECT DISTINCT TRY_CONVERT(UNIQUEIDENTIFIER, value), @t, @s FROM OPENJSON(@j)
WHERE TRY_CONVERT(UNIQUEIDENTIFIER, value) IS NOT NULL AND NOT EXISTS (SELECT 1 FROM eps.TgtFillQueue q WHERE q.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, value));
'@)
    $ids.Count
}

# 2.1.160: the lease is short and the process that holds it renews it from a thread of its own - a process that dies is followed by the next check
# within minutes, a run that takes hours is never joined by a second one. A holder that lost it all the same (no database for that long) writes
# nothing more (Get-EpsTgtKillReason)
$script:EpsTgtLeaseSeconds = 300
$script:EpsTgtLeaseBeat = $null
function Start-EpsTgtLeaseBeat {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Holder)
    Stop-EpsTgtLeaseBeat
    $sh = [hashtable]::Synchronized(@{ Stop = [System.Threading.ManualResetEventSlim]::new($false); Lost = $false; Beats = 0 })
    $ps = [powershell]::Create()
    [void]$ps.AddScript({
        param($File, $Cs, $Name, $Holder, $Seconds, $Sh, $Token, $As)
        $ErrorActionPreference = 'Stop'; . $File; $global:EPS_SqlAccessToken = $Token; $global:EPS_TestRunAs = $As
        while (-not $Sh.Stop.Wait([int]([math]::Max(1, $Seconds / 5) * 1000))) {
            try {
                $n = Invoke-EpsSql -ConnectionString $Cs -NonQuery -Parameters @{ n = $Name; h = $Holder; s = $Seconds } -Query "UPDATE eps.MonitorState SET Value = JSON_MODIFY(Value, '$.until', CONVERT(NVARCHAR(33), DATEADD(second, @s, SYSUTCDATETIME()), 126)), UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.holder') = @h"
                $Sh.Beats++; if ([int]$n -eq 0 -and -not $Sh.Stop.IsSet) { $Sh.Lost = $true; break }
            } catch { }   # no answer from the database: tried again; the lease runs out when it stays away
        }
    }).AddArgument((Join-Path $PSScriptRoot 'EPS-SqlStore.ps1')).AddArgument($ConnectionString).AddArgument($script:EpsTgtFillLeaseName).AddArgument("$Holder").AddArgument($script:EpsTgtLeaseSeconds).AddArgument($sh).AddArgument($global:EPS_SqlAccessToken).AddArgument($global:EPS_TestRunAs)
    $script:EpsTgtLeaseBeat = @{ Holder = "$Holder"; Shared = $sh; Ps = $ps; Run = $ps.BeginInvoke() }
}

function Stop-EpsTgtLeaseBeat {
    param([string]$Holder)
    $b = $script:EpsTgtLeaseBeat; if (-not $b -or ($Holder -and $b.Holder -ne $Holder)) { return }
    $script:EpsTgtLeaseBeat = $null; $b.Shared.Stop.Set()
    try { [void]$b.Ps.EndInvoke($b.Run) } catch { } finally { $b.Ps.Dispose() }
}

function Request-EpsTgtFillLease {
    <# The membership lease: $true = -Holder (a run id) holds it now, and this process renews it until it is given back. Free = never taken, given back, past its time, or its holder's run
       is no longer Running (eps.Run; 2 minutes after it took the lease - its run row is written right after) - a run that died never
       blocks the next one. -> [bool] #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Holder)
    $mine = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsTgtFillLeaseName; h = "$Holder"; m = $script:EpsTgtLeaseSeconds } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @v NVARCHAR(400) = CONCAT(N'{"holder":"', @h, N'","until":"', CONVERT(NVARCHAR(33), DATEADD(second, @m, SYSUTCDATETIME()), 126), N'"}'), @ok INT = 0;
DECLARE @cur NVARCHAR(MAX) = (SELECT Value FROM eps.MonitorState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n);
IF @cur IS NULL AND NOT EXISTS (SELECT 1 FROM eps.MonitorState WHERE Name = @n) BEGIN INSERT INTO eps.MonitorState (Name, Value) VALUES (@n, @v); SET @ok = 1; END
ELSE IF ISJSON(@cur) = 0 OR JSON_VALUE(@cur, '$.holder') IS NULL OR JSON_VALUE(@cur, '$.holder') = @h
     OR TRY_CONVERT(DATETIME2, JSON_VALUE(@cur, '$.until')) < SYSUTCDATETIME()
     OR (NOT EXISTS (SELECT 1 FROM eps.Run r WHERE r.RunId = TRY_CONVERT(UNIQUEIDENTIFIER, JSON_VALUE(@cur, '$.holder')) AND r.Status = N'Running' AND r.EndedAtUtc IS NULL)
         AND (SELECT UpdatedAtUtc FROM eps.MonitorState WHERE Name = @n) < DATEADD(minute, -2, SYSUTCDATETIME()))
BEGIN UPDATE eps.MonitorState SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n; SET @ok = 1; END
COMMIT;
SELECT @ok;
'@) -eq 1
    if ($mine -and -not ($script:EpsTgtLeaseBeat -and $script:EpsTgtLeaseBeat.Holder -eq "$Holder")) { Start-EpsTgtLeaseBeat -ConnectionString $ConnectionString -Holder $Holder }
    $mine
}

function Exit-EpsTgtFillLease {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Holder)
    Stop-EpsTgtLeaseBeat -Holder $Holder
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsTgtFillLeaseName; h = "$Holder" } -Query "UPDATE eps.MonitorState SET Value = N'{}', UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n AND ISJSON(Value) = 1 AND JSON_VALUE(Value, '$.holder') = @h")
}

function Wait-EpsTgtFillLease {
    # the full run: waits for a scoped fill (minutes) to finish - at most -Seconds; -> [bool]
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Holder, [int]$Seconds = 600, [int]$Every = 10)
    $until = [datetime]::UtcNow.AddSeconds($Seconds)
    while ($true) {
        if (Request-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $Holder) { return $true }
        if ([datetime]::UtcNow -ge $until) { return $false }
        & $script:EpsTgtSleep $Every
    }
}

function Read-EpsTgtObjectsById {
    <# 2.1.150 (the scoped fill; owner 2026-12-17: "goal was the speed"). Users or devices by id through Graph $batch: for each object
       TWO GETs in one batch - the object with every attribute TargetingSync stores (Get-EpsTgtFullListSelect) and its direct group
       memberships (memberOf/microsoft.graph.group, ids) - 10 objects (20 requests) a batch. A throttled answer (429 / 503 / 504) is
       asked again after its Retry-After (at most 2 more rounds, 30 s at most); an object with either answer missing is FAILED (left
       out of the fill: fail closed, the hourly run takes it). -> @{ Objects = @(); MemberOf = @{ id = HashSet of group ids }; Failed; Calls } #>
    param([Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type, [string[]]$Ids = @(), [scriptblock]$Log = { param($l, $m) })
    $ids = @($Ids | Where-Object { "$_" -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $out = @{ Objects = [System.Collections.Generic.List[object]]::new(); MemberOf = @{}; Failed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Calls = 0 }
    if (-not $ids.Count) { return $out }
    $path = "$($script:EpsTgtFullListPath[$Type])"   # GRAPH-BETA-1: the path carries no version (the ONE base)
    $sel = (Get-EpsTgtFullListSelect -Type $Type) -join ','
    $per = 10   # 2 requests an object: 20 a $batch, Graph's limit
    for ($i = 0; $i -lt $ids.Count; $i += $per) {
        $slice = @($ids[$i..([Math]::Min($i + $per - 1, $ids.Count - 1))])
        $pending = [System.Collections.Generic.List[object]]::new()
        for ($j = 0; $j -lt $slice.Count; $j++) {
            $pending.Add(@{ id = "o$j"; method = 'GET'; url = "/$path/$($slice[$j])?`$select=$sel" })
            $pending.Add(@{ id = "m$j"; method = 'GET'; url = "/$path/$($slice[$j])/memberOf/microsoft.graph.group?`$select=id&`$top=999" })
        }
        $obj = @{}; $mem = @{}; $round = 0
        while ($pending.Count) {
            $out.Calls++
            $resp = try { Invoke-EpsGraph -Method POST -Path '$batch' -Body @{ requests = @($pending) } } catch { & $Log 'Warning' "$($Type)s: a batch read failed ($((("$($_.Exception.Message)") -split "`n")[0]))"; $null }
            if (-not $resp) { break }
            $again = [System.Collections.Generic.List[object]]::new(); $wait = 1
            foreach ($a in @($resp.responses | Where-Object { $_ })) {
                $k = "$($a.id)"; $q = @($pending | Where-Object { "$($_.id)" -eq $k })[0]; if (-not $q) { continue }
                $n = [int]$k.Substring(1); $st = [int]"0$($a.status)"
                if ($st -eq 200 -and $k[0] -eq 'o' -and $a.body -and "$($a.body.id)" -ieq $slice[$n]) { $obj[$slice[$n]] = $a.body }
                elseif ($st -eq 200 -and $k[0] -eq 'm') {
                    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    foreach ($g in @($a.body.value | Where-Object { $_ })) { [void]$set.Add("$($g.id)") }
                    $next = "$($a.body.'@odata.nextLink')"
                    if ($next) { try { $out.Calls++; foreach ($g in @(Invoke-EpsGraph -Path $next -All)) { [void]$set.Add("$($g.id)") } } catch { continue } }
                    $mem[$slice[$n]] = $set
                }
                elseif ($st -in 429, 503, 504 -and $round -lt 2) { $again.Add($q); $ra = 0; if ($a.headers -and [int]::TryParse("$($a.headers.'Retry-After')", [ref]$ra)) { $wait = [Math]::Max($wait, $ra) } }
            }
            $pending = $again; $round++
            if ($pending.Count) { Start-Sleep -Seconds ([Math]::Min(30, $wait)) }
        }
        foreach ($s in $slice) { if ($obj.ContainsKey($s) -and $mem.ContainsKey($s)) { $out.Objects.Add($obj[$s]); $out.MemberOf[$s] = $mem[$s] } else { [void]$out.Failed.Add($s) } }
    }
    $out
}

function Get-EpsTgtScopedRead {
    <# The scoped fill's read: -Ids @{ user = @(); device = @() } read by id (Read-EpsTgtObjectsById: attributes + direct group
       memberships), the attributes stored (Save-EpsTgtObjectsRead, watched changes counted with -RunId). An object that could not be
       read is left out (the hourly run takes it). -> @{ Ids = @{ user; device }; MemberOf; Only (HashSet); Failed; Calls } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][hashtable]$Ids, $RunId, [hashtable]$Pinned = @{}, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Ids = @{ user = @(); device = @() }; MemberOf = @{}; Only = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Failed = 0; Calls = 0; Bad = @{} }
    foreach ($t in 'user', 'device') {
        $want = @($Ids[$t] | Where-Object { $_ }); if (-not $want.Count) { continue }
        $ok = [System.Collections.Generic.List[string]]::new(); $bad = 0
        # 2.1.160: the attributes of one slice are stored, then let go. A slice that fails is halved until the one person behind it is found: that one is
        # named and stays in the queue, the others go on. A fault of everybody (no database) is no person's: it ends the run as before
        $todo = [System.Collections.Generic.Stack[object]]::new()
        for ($at = [math]::Floor(($want.Count - 1) / $script:EpsTgtFillSlice) * $script:EpsTgtFillSlice; $at -ge 0; $at -= $script:EpsTgtFillSlice) { $todo.Push(@($want[$at..([math]::Min($want.Count, $at + $script:EpsTgtFillSlice) - 1)])) }
        while ($todo.Count) {
            $slice = @($todo.Pop())
            try {
                $rd = Read-EpsTgtObjectsById -Type $t -Ids $slice -Log $Log
                $out.Calls += $rd.Calls
                [void](Save-EpsTgtObjectsRead -ConnectionString $ConnectionString -Type $t -Objects @($rd.Objects) -RunId $RunId -Pinned $Pinned)
            } catch {
                if ($slice.Count -gt 1) { $half = [math]::Floor($slice.Count / 2); $todo.Push(@($slice[$half..($slice.Count - 1)])); $todo.Push(@($slice[0..($half - 1)])); continue }
                if (-not $ok.Count -and $out.Bad.Count -ge 5) { throw }
                $out.Bad["$($slice[0])".ToLowerInvariant()] = (("$($_.Exception.Message)") -split "`n")[0]; continue
            }
            $bad += $rd.Failed.Count
            foreach ($o in $rd.Objects) { $i = "$($o.id)".ToLowerInvariant(); $ok.Add($i); [void]$out.Only.Add($i); $out.MemberOf[$i] = $rd.MemberOf[$i] }
        }
        $out.Failed += $bad
        $out.Ids[$t] = $ok.ToArray()
        if ($out.Bad.Count) { $who = Get-EpsTgtMemberWho -ConnectionString $ConnectionString -Ids @($out.Bad.Keys); foreach ($k in @($out.Bad.Keys | Select-Object -First $script:EpsTgtFailLines)) { & $Log 'Warning' "$(if ($who[$k]) { $who[$k] } else { $k }): left out of this run - $($out.Bad[$k]). It stays in the queue and is tried again at the next check" } }
        if ($bad) { & $Log 'Warning' "$bad $t(s) could not be read now - left as they are; the hourly run takes them" }
    }
    $out
}

function Remove-EpsTgtFillDone {
    # the queue rows a run has handled (-Rows: Id, Q as they were read) go; one queued again meanwhile has a newer time and stays for the next run
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @())
    for ($i = 0; $i -lt $Rows.Count; $i += 5000) {
        $part = @($Rows[$i..([math]::Min($Rows.Count, $i + 5000) - 1)] | ForEach-Object { [ordered]@{ i = "$($_.Id)"; q = ([datetime]$_.Q).ToString('yyyy-MM-ddTHH:mm:ss.fffffff', [Globalization.CultureInfo]::InvariantCulture) } })
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $part -Compress) } -Query "DELETE q FROM eps.TgtFillQueue q JOIN OPENJSON(@j) WITH (i UNIQUEIDENTIFIER, q DATETIME2) x ON x.i = q.ObjectId AND q.QueuedAtUtc <= x.q")
    }
}

# ==== 2.1.161 TAG-FILL-1 (owner 2026-12-05/07/20: "we also need an ondemand engine trigger instead of timer" / "if 2 new users or 2 new devices were added it
# should startthe tagging as delta" / "remember if a devie gets a tag, then delta must pick up the chg and fill group immediately"): the scoped fill after a
# tagging run keeps the membership job's own guards (a person's off switch, the update hold, one run at a time - a FULL run that is going carries the
# objects) and its run record names what started it ("started by: tagging run <id> (N objects)").
function ConvertTo-EpsTgtUtcText {
    # PURE. A time -> 'yyyy-MM-ddTHH:mm:ss.fffZ' (UTC; a time without a kind is UTC, as SQL's SYSUTCDATETIME gives it). '' for nothing
    param($At)
    if ($null -eq $At -or $At -is [DBNull]) { return '' }
    $d = if ($At -is [datetimeoffset]) { $At.UtcDateTime } elseif ($At -is [datetime]) { $(if ($At.Kind -eq 'Local') { $At.ToUniversalTime() } else { [datetime]::SpecifyKind($At, 'Utc') }) } else { [datetime]::Parse("$At", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal') }
    $d.ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Get-EpsTgtScopedFillScope {
    <# PURE. The scoped fill's run Scope (JSON): -Base (trigger, scoped, startedBy, sourceRunId) + the counts of the run. #>
    param([System.Collections.IDictionary]$Base = @{}, [int]$Objects = 0, [int]$GraphReads = 0, [double]$Seconds = 0)
    $z = [ordered]@{}; foreach ($k in @($Base.Keys)) { $z["$k"] = $Base[$k] }
    $z.objects = $Objects; $z.graphReads = $GraphReads; $z.seconds = $Seconds
    $z | ConvertTo-Json -Compress
}

function Get-EpsTgtFillStartedBy {
    <# PURE. The run record's chain: what started a scoped fill. -RunId: the tagging run that wrote tags or saw the changes; -Objects: the objects it
       queued; -Trigger: directory (the 5-minute delta check) | tagging (a run that wrote tags). -> '' when nothing names it #>
    param([string]$RunId = '', [int]$Objects = 0, [string]$Trigger = '', [string]$Job = '')
    $why = if ($Trigger -eq 'directory') { 'directory changes' } elseif ($Trigger -eq 'tagging') { 'tags written' } else { "$Trigger" }
    if ("$RunId" -match '^[0-9a-fA-F-]{36}$') {
        $what = if ($Objects -gt 0) { "$Objects object(s)" } else { 'no new object; objects queued earlier' }
        return "tagging run $("$RunId".ToLowerInvariant()) ($(if ($Job) { "$Job, " })$what$(if ($why) { ", $why" }))"
    }
    if ($Trigger -eq 'directory') { return 'the directory check (nothing new to tag; objects queued earlier)' }
    ''
}

function Get-EpsTgtScopedFillHold {
    <# The membership job's own guards, for the scoped fill that runs inside a tagging process (the scheduler checks them only for the jobs it starts):
       all jobs switched off (Platform.JobsEnabled), the membership job switched off (its schedule row or TargetingMembership.Enabled), an update that
       holds the dispatch (normal or forced). -> '' = go on, else the reason in plain words. A failed read = held (fail closed: the queue stays) #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.JobsEnabled' -Default 'true')".Trim() -ne 'true') { return (Get-EpsSwitchedOffText -Key 'Platform.JobsEnabled') }
        $en = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT TOP (1) CAST(Enabled AS INT) FROM eps.JobSchedule WHERE Job = N'TargetingMembership'"
        if ($null -ne $en -and $en -isnot [DBNull] -and [int]$en -eq 0) { return 'the membership job is switched off' }
        # the JOB's own switch, as the scheduler reads it ("<Job>.Enabled", on by default) - not the retired Targeting.Membership.Enabled
        $jobSwitch = 'TargetingMembership.Enabled'
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name $jobSwitch -Default 'true')".Trim() -ne 'true') { return (Get-EpsSwitchedOffText -Key $jobSwitch) }
        if ((Get-Command Test-EpsUpdateHold -ErrorAction SilentlyContinue) -and (Test-EpsUpdateHold -ConnectionString $ConnectionString)) { return 'an update is being installed (update hold)' }
        if ((Get-Command Test-EpsForceHold -ErrorAction SilentlyContinue) -and (Test-EpsForceHold -ConnectionString $ConnectionString)) { return 'an urgent update holds the dispatch' }
        ''
    } catch { "the switches could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

function Get-EpsTgtLeaseBusyText {
    <# Why the scoped fill did not start: who holds the one membership lease. A FULL run (no Scope, or the go-on run of every group) carries the queued
       objects - it takes the queue before it ends; another scoped fill takes them the same way. Never throws #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Queued = 0)
    $kind = try {
        "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsTgtFillLeaseName } -Query @'
SELECT TOP (1) CASE WHEN r.Scope IS NULL OR ISJSON(r.Scope) = 0 OR JSON_VALUE(r.Scope, '$.trigger') = N'go-on' OR JSON_VALUE(r.Scope, '$.scoped') IS NULL THEN N'full' ELSE N'scoped' END
FROM eps.MonitorState m JOIN eps.Run r ON r.RunId = TRY_CONVERT(UNIQUEIDENTIFIER, JSON_VALUE(m.Value, '$.holder'))
WHERE m.Name = @n AND ISJSON(m.Value) = 1 AND r.Job = N'TargetingMembership'
'@)"
    } catch { '' }
    if ($kind -eq 'full') { return "skipped: a full membership run is going - it carries these $Queued object(s) (it takes the queue before it ends)" }
    "another membership run is working - it takes the queue ($Queued object(s)) before it ends"
}

function Invoke-EpsTgtScopedFill {
    <# 2.1.160: takes the WHOLE of eps.TgtFillQueue in one run while it holds the lease - a group is decided on everybody who leaves it, as in the
       hourly run (parts of 1,000 each asked "does the group become empty?" alone, so all but the last part left). The rows stay in the queue
       until the run has ended: a process that dies loses nobody. (A run row 'TargetingMembership', Scope
       {"trigger":...,"objects":n}, its log in eps.RunLog). The lease is given back, then the queue looked at again (an object queued while
       it was held is never left behind). Off: the switch TargetingMembership.FillOnDirectoryChange 'false', or EPS fills groups off (the
       queue is then emptied - the hourly run plans everyone). Never throws. -> @{ Runs; Objects; Applied; Failed; Calls; Seconds; Reason } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Trigger = 'directory', [int]$MaxPasses = 5, [hashtable]$Pinned = @{}, [string]$StartedBy = '', [string]$SourceRunId = '', $ChangeUtc = $null, [ValidateSet('tagWrittenUtc', 'changeSeenUtc')][string]$ChangeKind = 'tagWrittenUtc', [scriptblock]$Log = { param($l, $m) })
    if ((Get-Command Invoke-EpsTgtMembershipScaled -ErrorAction SilentlyContinue) -and (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership')) { if ($Trigger -in 'directory', 'tagging') { return (Invoke-EpsTgtQueueFillShort -ConnectionString $ConnectionString -Trigger $Trigger -Pinned $Pinned -Log $Log) }; return (Invoke-EpsTgtQueueFillScaled -ConnectionString $ConnectionString -Trigger $Trigger -MaxPasses $MaxPasses -Pinned $Pinned -Log $Log) }   # DESIGN 20.9, off in the product
    $out = @{ Runs = [System.Collections.Generic.List[string]]::new(); Objects = 0; Applied = 0; Failed = 0; Calls = 0; Seconds = 0.0; Reason = ''; Held = '' }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query 'DELETE FROM eps.TgtFillQueue WHERE QueuedAtUtc < DATEADD(hour, -2, SYSUTCDATETIME())')   # the hourly run has planned those
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name $script:EpsTgtFillSwitch -Default 'true')" -eq 'false') { $out.Reason = 'switched off'; return $out }
        if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query 'DELETE FROM eps.TgtFillQueue'); $out.Reason = 'EPS fills groups is off'; return $out }
        # 2.1.161 TAG-FILL-1 (owner 2026-12-20: "if a devie gets a tag, then delta must pick up the chg and fill group immediately"): the same switches and
        # holds as the membership job's own start (the scheduler's guard): a person's off switch, the update hold - the queue stays for the next run
        $n0 = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.TgtFillQueue')
        if ($n0 -le 0) { return $out }   # nothing queued: one COUNT, nothing else read
        $hold = Get-EpsTgtScopedFillHold -ConnectionString $ConnectionString
        if ($hold) { $out.Held = $hold; $out.Reason = "not started: $hold - the $n0 queued object(s) stay for the next membership run"; try { & $Log 'Info' "scoped fill: $($out.Reason)" } catch { }; return $out }
        $later = @{}   # who failed alone in this call: stays in the queue for the next one
        for ($pass = 0; $pass -lt $MaxPasses; $pass++) {
            if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.TgtFillQueue') -le $later.Count) { break }
            $runId = [guid]::NewGuid().ToString()
            # the lease first, then the run row at once (a holder without a Running row is taken over only after 2 minutes)
            if (-not (Request-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId)) {
                # 2.1.161 TAG-FILL-1: never two membership runs at once - a FULL run that is going carries these objects (it takes the queue before it ends)
                $out.Reason = Get-EpsTgtLeaseBusyText -ConnectionString $ConnectionString -Queued ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.TgtFillQueue'))
                try { & $Log 'Info' "scoped fill: $($out.Reason)" } catch { }
                break
            }
            # the chain and the times (DESIGN 23.12 "Measured, not assumed": tag written -> fill started -> member written); a later pass takes what was queued meanwhile
            $scBase = [ordered]@{ trigger = $Trigger; scoped = $true }
            $sb = if ($pass -eq 0) { "$StartedBy" } elseif ($StartedBy) { 'the objects queued while the run before worked' } else { '' }
            if ($sb) { $scBase.startedBy = $sb }; if ($pass -eq 0 -and "$SourceRunId" -match '^[0-9a-fA-F-]{36}$') { $scBase.sourceRunId = "$SourceRunId".ToLowerInvariant() }
            if ($pass -eq 0 -and $ChangeUtc) { $scBase[$ChangeKind] = ConvertTo-EpsTgtUtcText $ChangeUtc }
            try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$runId; sc = ($scBase | ConvertTo-Json -Compress) } -Query "INSERT INTO eps.Run (RunId, Job, Mode, Scope) VALUES (@id, 'TargetingMembership', 'Apply', @sc)") }
            catch { Exit-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId; throw }
            # (no GetNewClosure, and names no callee uses: the run's -Log is this block, so it never reaches itself through $Log)
            $__epsFillBox = @{ n = 0; cs = $ConnectionString; id = [guid]$runId; up = $Log }
            $rlog = { param($l, $m) $__epsFillBox.n++; try { Invoke-EpsSql -ConnectionString $__epsFillBox.cs -NonQuery -Parameters @{ r = $__epsFillBox.id; s = $__epsFillBox.n; l = "$l"; m = "$m" } -Query 'INSERT INTO eps.RunLog (RunId, Seq, Level, Message) VALUES (@r, @s, @l, @m)' | Out-Null } catch { }; try { & $__epsFillBox.up $l $m } catch { } }
            $sc = $null
            $claimed = @(); $res = $null; $err = $null; $t0 = $sw.Elapsed.TotalSeconds
            try {
                if ($StartedBy) { & $rlog 'Info' "started by: $StartedBy" }   # 2.1.161 TAG-FILL-1: the chain on the run record
                $claimed = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, ObjectType AS T, QueuedAtUtc AS Q FROM eps.TgtFillQueue' | Where-Object { $_ -and -not $later.ContainsKey("$($_.Id)".ToLowerInvariant()) })
                $ids = @{ user = @($claimed | Where-Object { "$($_.T)" -eq 'user' } | ForEach-Object { "$($_.Id)".ToLowerInvariant() }); device = @($claimed | Where-Object { "$($_.T)" -eq 'device' } | ForEach-Object { "$($_.Id)".ToLowerInvariant() }) }
                & $rlog 'Info' "scoped fill ($Trigger): $(@($ids.user).Count) user(s), $(@($ids.device).Count) device(s) - only these are added or removed, under the same stops"
                if ($claimed.Count -le $script:EpsTgtFillSlice) { $sc = Get-EpsTgtScopedRead -ConnectionString $ConnectionString -Ids $ids -RunId $runId -Pinned $Pinned -Log $rlog; $before = 0 }
                else {
                    # 2.1.160 (owner: a change is seen as fast as possible): a long queue goes slice by slice - whoever comes into a group is written at once; the answers are kept, and
                    # who leaves is decided on all of them together
                    $sc = @{ Ids = @{ user = @(); device = @() }; MemberOf = @{}; Only = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); Failed = 0; Calls = 0; Bad = @{} }; $sets = [System.Collections.Generic.List[object]]::new(); $objs = [System.Collections.Generic.List[object]]::new(); $all = @{}; $before = 0
                    foreach ($t in 'user', 'device') {
                        $all[$t] = [System.Collections.Generic.List[string]]::new()
                        for ($at = 0; $at -lt $ids[$t].Count; $at += $script:EpsTgtFillSlice) {
                            $part = @{ user = @(); device = @() }; $part[$t] = @($ids[$t][$at..([math]::Min($ids[$t].Count, $at + $script:EpsTgtFillSlice) - 1)])
                            $s1 = Get-EpsTgtScopedRead -ConnectionString $ConnectionString -Ids $part -RunId $runId -Pinned $Pinned -Log $rlog
                            $sc.Calls += $s1.Calls; $sc.Failed += $s1.Failed; foreach ($k in @($s1.Bad.Keys)) { $sc.Bad[$k] = $s1.Bad[$k] }
                            if (-not $s1.Only.Count) { continue }
                            $s1.Phase = 'adds'; $r1 = Invoke-EpsTgtMembership -ConnectionString $ConnectionString -RunId $runId -Scoped $s1 -Log $rlog
                            $before += [int]$r1.AddsApplied; $sets.Add($r1.OwnSets); foreach ($o in @($r1.Objects)) { $objs.Add($o) }
                            foreach ($i in $s1.Ids[$t]) { $all[$t].Add($i) }; $sc.Only.UnionWith($s1.Only); foreach ($k in @($s1.MemberOf.Keys)) { $sc.MemberOf[$k] = $s1.MemberOf[$k] }
                        }
                        $sc.Ids[$t] = $all[$t].ToArray()
                    }
                    if ($sets.Count) { $sc.OwnSets = Merge-EpsTgtOwnSets -Parts $sets.ToArray(); $sc.Objects = $objs.ToArray() }
                    if ($before) { & $rlog 'Info' "scoped fill: $before addition(s) written; who leaves is decided now, on all $($sc.Only.Count) together" }
                }
                $out.Calls += $sc.Calls
                if ($sc.Only.Count) { $res = Invoke-EpsTgtMembership -ConnectionString $ConnectionString -RunId $runId -Scoped $sc -Log $rlog; if ($res -and $before) { $res.Applied = [int]$res.Applied + $before; $res.Planned = [int]$res.Planned + $before } }
                $out.Objects += $sc.Only.Count
                foreach ($k in @($sc.Bad.Keys)) { $later[$k] = $true }
                Remove-EpsTgtFillDone -ConnectionString $ConnectionString -Rows @($claimed | Where-Object { -not $sc.Bad.ContainsKey("$($_.Id)".ToLowerInvariant()) })
                if ($res) { $out.Applied += [int]$res.Applied; $out.Failed += [int]$res.Failed; & $rlog 'Info' "scoped fill: $($res.Text) ($($sc.Calls) Graph read call(s), $([math]::Round($sw.Elapsed.TotalSeconds - $t0, 1)) s)" }
            } catch {
                $err = "$($_.Exception.Message)"
                try { & $rlog 'Error' "scoped fill: $err - the objects stay in the queue" } catch { }
            } finally {
                $st = if ($err -or ($res -and $res.Failed)) { 'Failed' } elseif ($res -and $res.Held) { 'Held' } else { 'Succeeded' }
                # 2.1.161 TAG-FILL-1: when the first and the last member were written (the journal of this run) - the 1-2 minute measure; best-effort
                try {
                    $mt = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = [guid]$runId } -Query "SELECT r.StartedAtUtc AS S, (SELECT MIN(c.AtUtc) FROM eps.GroupMemberChange c WHERE c.RunId = @id AND c.Status = N'Applied') AS F, (SELECT MAX(c.AtUtc) FROM eps.GroupMemberChange c WHERE c.RunId = @id AND c.Status = N'Applied') AS L FROM eps.Run r WHERE r.RunId = @id")[0]
                    if ($mt -and $mt.S -and $mt.S -isnot [DBNull]) { $scBase.fillStartedUtc = ConvertTo-EpsTgtUtcText $mt.S }
                    if ($mt -and $mt.F -and $mt.F -isnot [DBNull]) {
                        $scBase.firstMemberWrittenUtc = ConvertTo-EpsTgtUtcText $mt.F; $scBase.lastMemberWrittenUtc = ConvertTo-EpsTgtUtcText $mt.L
                        if ($scBase.Contains($ChangeKind)) { $scBase.secondsChangeToGroup = [math]::Round(([datetime]::SpecifyKind([datetime]$mt.F, 'Utc') - [datetime]::Parse($scBase[$ChangeKind], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')).TotalSeconds, 1) }
                    }
                } catch { }
                if ($scBase.Contains('secondsChangeToGroup')) { try { & $rlog 'Info' "times: $(if ($ChangeKind -eq 'tagWrittenUtc') { 'tag written' } else { 'change seen' }) $($scBase[$ChangeKind]), fill started $($scBase.fillStartedUtc), first member written $($scBase.firstMemberWrittenUtc) - $($scBase.secondsChangeToGroup) s from the change to the group" } catch { } }
                try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$runId; s = $st; o = [int]$(if ($sc) { $sc.Only.Count } else { 0 }); p = [int]$(if ($res) { $res.Planned } else { 0 }); a = [int]$(if ($res) { $res.Applied } else { 0 }); h = $(if ($err) { $err.Substring(0, [math]::Min(1000, $err.Length)) } elseif ($res -and $res.Held) { "$($res.HeldReason)" } elseif ($res -and $res.PartlyHeld) { "$($res.PartlyHeld)" } else { [DBNull]::Value })
                    sc = (Get-EpsTgtScopedFillScope -Base $scBase -Objects $claimed.Count -GraphReads $(if ($sc) { [int]$sc.Calls } else { 0 }) -Seconds ([math]::Round($sw.Elapsed.TotalSeconds - $t0, 1))) } -Query 'UPDATE eps.Run SET Status = @s, EndedAtUtc = SYSUTCDATETIME(), Objects = @o, Planned = @p, Applied = @a, HeldReason = @h, Scope = @sc WHERE RunId = @id') } catch { }
                Exit-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId
                $out.Runs.Add($runId)
            }
            if ($err) { break }
        }
    } catch { $out.Reason = "the scoped fill could not run: $((("$($_.Exception.Message)") -split "`n")[0])"; try { & $Log 'Warning' $out.Reason } catch { } }
    $out.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    $out
}

# ==== 2.1.150 GO-ON-1 (coordinator 2026-12-17, the owner's "fill at once" + 2.1.149 REQ-SIGNED-1): what the ENGINE itself asks to go on -
# the groups a request just made are filled, the holds a SuperAdmin just released are written - never goes through eps.JobRequest (a
# person's row: a request without a verified signature is refused there, as 2.1.149 made it). The ask lives only in the engine's own
# process (Request-EpsTgtGoOn); the Config apply loop runs it when the request that asked ends (Invoke-EpsConfigQueue ->
# Invoke-EpsTgtGoOnNow), under the one membership lease. Its authority is the request that asked: verified before it was applied.
$script:EpsTgtGoOn = $null
function Request-EpsTgtGoOn {
    <# ENGINE, PURE (process state only). Asks the membership run to go on when the request being applied ends; -CreateTwins = the EPS
       groups a SuperAdmin's release let through are made in it. Several asks in one request = one run. #>
    param([Parameter(Mandatory)][string]$Why, [string]$Actor = '', [switch]$CreateTwins)
    if (-not $script:EpsTgtGoOn) { $script:EpsTgtGoOn = @{ Why = [System.Collections.Generic.List[string]]::new(); Actor = "$Actor"; CreateTwins = $false } }
    if (-not $script:EpsTgtGoOn.Why.Contains($Why)) { $script:EpsTgtGoOn.Why.Add($Why) }
    if ($CreateTwins) { $script:EpsTgtGoOn.CreateTwins = $true }
    if (-not $script:EpsTgtGoOn.Actor -and $Actor) { $script:EpsTgtGoOn.Actor = "$Actor" }
    $true
}

function Invoke-EpsTgtGoOnNow {
    <# ENGINE. 2.1.150 GO-ON-1: one membership run of every group NOW, in this process, under the one membership lease (a run that holds it
       already writes the same - then nothing more is started here), with its own run row (Scope {"trigger":"go-on","why":..,"by":..}) and log.
       -CreateTwins: the EPS groups the release let through are made after it (Invoke-EpsTgtAutoTwins -Create, in the releaser's name).
       Never throws. -> @{ Ran; RunId; Status; Reason } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Why = @(), [string]$Actor = '', [switch]$CreateTwins, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Ran = $false; RunId = ''; Status = ''; Reason = '' }
    try {
        if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { $out.Reason = 'EPS fills groups is off - nothing to go on with'; return $out }
        $runId = [guid]::NewGuid().ToString()
        if (-not (Request-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId)) { $out.Reason = 'a membership run is working now - it writes the same'; return $out }
        $sw = [System.Diagnostics.Stopwatch]::StartNew(); $res = $null; $err = $null
        $scope = @{ trigger = 'go-on'; why = (@($Why) -join '; '); by = "$Actor" } | ConvertTo-Json -Compress
        try {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$runId; sc = $scope } -Query "INSERT INTO eps.Run (RunId, Job, Mode, Scope) VALUES (@id, 'TargetingMembership', 'Apply', @sc)")
            $out.Ran = $true; $out.RunId = $runId
            $__epsGoBox = @{ n = 0; cs = $ConnectionString; id = [guid]$runId; up = $Log }
            $rlog = { param($l, $m) $__epsGoBox.n++; try { Invoke-EpsSql -ConnectionString $__epsGoBox.cs -NonQuery -Parameters @{ r = $__epsGoBox.id; s = $__epsGoBox.n; l = "$l"; m = "$m" } -Query 'INSERT INTO eps.RunLog (RunId, Seq, Level, Message) VALUES (@r, @s, @l, @m)' | Out-Null } catch { }; try { & $__epsGoBox.up $l $m } catch { } }
            & $rlog 'Info' "go on now ($(@($Why) -join '; ')$(if ($Actor) { ", asked by $Actor" })): every group, under the same stops as every run"
            try { $res = Invoke-EpsTgtMembership -ConnectionString $ConnectionString -RunId $runId -Log $rlog }
            catch { $err = "$($_.Exception.Message)"; & $rlog 'Error' "go on: $err" }
            if (-not $err -and $CreateTwins -and (Get-Command Invoke-EpsTgtAutoTwins -ErrorAction SilentlyContinue)) {
                try { [void](Invoke-EpsTgtAutoTwins -ConnectionString $ConnectionString -Force -Create -RequestedBy "$Actor" -Log $rlog) } catch { & $rlog 'Warning' "the released EPS groups could not be made: $((("$($_.Exception.Message)") -split "`n")[0])" }
            }
        } finally {
            $st = if ($err -or ($res -and $res.Failed)) { 'Failed' } elseif ($res -and $res.Held) { 'Held' } else { 'Succeeded' }
            $out.Status = $st
            if ($out.Ran) { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$runId; s = $st; o = 0; p = [int]$(if ($res) { $res.Planned } else { 0 }); a = [int]$(if ($res) { $res.Applied } else { 0 }); h = $(if ($err) { $err.Substring(0, [math]::Min(1000, $err.Length)) } elseif ($res -and $res.Held) { "$($res.HeldReason)" } else { $null }); sc = $scope } -Query 'UPDATE eps.Run SET Status = @s, EndedAtUtc = SYSUTCDATETIME(), Objects = @o, Planned = @p, Applied = @a, HeldReason = @h, Scope = @sc WHERE RunId = @id') } catch { } }
            Exit-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId
        }
        # what was queued meanwhile (the scoped fill waits for the lease) goes too
        try { [void](Invoke-EpsTgtScopedFill -ConnectionString $ConnectionString -Trigger 'queued' -Log $Log) } catch { }
        $out.Reason = "the membership run went on now ($($out.Status), $([math]::Round($sw.Elapsed.TotalSeconds, 1)) s)"
    } catch { $out.Reason = "go on could not run: $((("$($_.Exception.Message)") -split "`n")[0]) - the next membership run writes it"; try { & $Log 'Warning' $out.Reason } catch { } }
    $out
}

function Invoke-EpsTgtFillAfterTagging {
    <# After a tagging run (the directory check's or any other that wrote tags): the objects it changed (-Ids: the directory check's changed
       objects; plus the objects whose tags were written - -Run.Plan.Changes Applied) are queued and the scoped fill runs at once.
       Never throws (the tagging run's result stands). -> Invoke-EpsTgtScopedFill's answer + Queued #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [string[]]$Ids = @(), $Run, [string]$Trigger = 'directory', [scriptblock]$Log = { param($l, $m) })
    $t = $ObjectType.ToLowerInvariant(); $q = 0; $pin = @{}
    try {
        $written = @(@($Run.Plan.Changes) | Where-Object { $_ -and "$($_.Status)" -eq 'Applied' })
        # the tags just written win over a read that may still answer the old value (extension attributes, by the name the cache uses)
        foreach ($c in $written) { if ("$($c.Attribute)" -match '^(?i)extensionAttribute([1-9]|1[0-5])$') { $k = "$($c.ObjectId)".ToLowerInvariant(); if (-not $pin.ContainsKey($k)) { $pin[$k] = @{} }; $pin[$k]["extensionAttribute$($Matches[1])"] = $(if ("$($c.NewValue)") { "$($c.NewValue)" } else { $null }) } }
        $all = @(@($Ids) + @($written | ForEach-Object { "$($_.ObjectId)" }) | Where-Object { $_ })   # (one row per object: Add-EpsTgtFillQueue)
        if ($all.Count) { $q = Add-EpsTgtFillQueue -ConnectionString $ConnectionString -Ids $all -ObjectType $t -Source $Trigger }
    } catch { try { & $Log 'Warning' "the changed $($t)s could not be queued for their groups: $((("$($_.Exception.Message)") -split "`n")[0]) - the hourly run takes them" } catch { } }
    # 2.1.161 TAG-FILL-1: the chain on the fill's run record ("started by: tagging run <id> (N objects)") and the time of the change - the tagging run's
    # end (its writes were done and read back by then; the database's clock, as the member journal's), else now
    $srcId = "$(if ($Run) { $Run.RunId })"
    $startedBy = Get-EpsTgtFillStartedBy -RunId $srcId -Objects $q -Trigger $Trigger -Job "$(if ($Run) { $Run.Job })"
    $at = $null
    try { $at = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ id = $(if ($srcId -match '^[0-9a-fA-F-]{36}$') { [guid]$srcId } else { [guid]::Empty }) } -Query 'SELECT COALESCE((SELECT EndedAtUtc FROM eps.Run WHERE RunId = @id), SYSUTCDATETIME())' } catch { $at = [datetime]::UtcNow }
    $kind = if ($written.Count) { 'tagWrittenUtc' } else { 'changeSeenUtc' }
    $r = Invoke-EpsTgtScopedFill -ConnectionString $ConnectionString -Trigger $Trigger -Pinned $pin -StartedBy $startedBy -SourceRunId $srcId -ChangeUtc $(if ($q) { $at }) -ChangeKind $kind -Log $Log
    $r.Queued = $q
    # the other end of the chain: the tagging run names the membership run(s) it started ($.ScopedFill on its summary); best-effort
    if ($srcId -match '^[0-9a-fA-F-]{36}$') {
        try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$srcId; v = ([ordered]@{ runs = @($r.Runs); queued = [int]$q; objects = [int]$r.Objects; applied = [int]$r.Applied; reason = "$($r.Reason)" } | ConvertTo-Json -Compress) } -Query 'UPDATE eps.Run SET SummaryJson = JSON_MODIFY(COALESCE(CASE WHEN ISJSON(SummaryJson) = 1 THEN SummaryJson END, N''{}''), ''$.ScopedFill'', JSON_QUERY(@v)) WHERE RunId = @id') } catch { }
    }
    $r
}
