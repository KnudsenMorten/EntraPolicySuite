# EntraPolicySuite -- INTUNE-MOVE-1: Intune > "Move to EPS-assigned groups" (DESIGN 24.4 / 24.8 step 5, approved by the owner 2026-12-20 ~13:50Z: "approved, start
# building the redesign"; "intune person act under intune" / "remember that it is 2 different people and permissions - one makes the groups and another makes the
# intune stuff"). The same move as Conditional Access (EPS-CaMove.ps1, step 3), for Intune objects, under Intune.
#
#   WEB (SQL only, no Graph): Get-EpsIntuneMoveGrid - one row per Intune object that still uses an Entra dynamic group: its assignments now -> after (each group
#   with its member count, its assignment filter and its intent - both kept), a lamp per pair (the same exact compare of the stored lists as step 3 / 4: green =
#   exactly the same people), "Changed outside EPS?". The group after is ONLY the exact twin - the EPS-assigned group of the SAME definition (DESIGN 24.11: a
#   wider or narrower group is never offered). A row is selectable only when every pair is green and nothing else holds it. Paged and filtered on the server.
#
#   ENGINE (the person's signed request, POST /api/intune/move): Invoke-EpsIntuneMoveBatch - 1 to 10 objects, ONE AT A TIME, as a server job (closing the page
#   does not stop it). Per object: the two groups of each pair read LIVE (transitive, page by page into SQL - never a group in memory) and compared in SQL (the
#   difference must be 0: an exclude slot always, an include slot apart from people added by hand that a person accepted); the dynamic group's processing up to
#   date and nobody waiting in the fill queue; then ONE change through the existing Intune write (Invoke-EpsTgtSwitch -> Invoke-EpsTgtIntuneWrite): the object's
#   assignments read live and compared with the hash the grid showed, the WHOLE list backed up (POST .../assign replaces the whole list and has no ETag: read,
#   modify, write), ONE write, every other assignment, filter and intent kept. Then read back here (retried for replication) - THE READ-BACK DECIDES: Moved /
#   Not changed / Sent - could not confirm. Moved = the read-back stored as EPS's copy and each old -> new pair recorded (eps.IntuneMovePair: the shadow after a
#   move watches it with the Conditional Access pairs). Anything that is not Moved stops the batch. Roll back per object or the last batch puts the backup back
#   exactly, while the old groups exist and the object is as the move left it.
#
#   THE WRITE RIGHT (Invardia's model of 2.1.156-158, ruling A: the grant inside the same dialog): an Intune write needs its right for that one change. The
#   job records the grant of its own change for the person who clicked (Add-EpsTgtWriteGrant -OwnMove: one change, one right, 60 minutes, used once); the
#   write runs only when the engine's token carries the right. Where the engine holds the right there is no step at all; where it does not, the page shows the
#   command that gives it in the same dialog, and the move says so plainly. The Intune admin (the Intune package Manager) moves - no SuperAdmin, and nothing
#   here changes a group or its members.
#
#   Bulk Assign / Unassign over more than 10 objects (Invoke-EpsIntuneAssignBatch, POST /api/intune/assign-batch) run as the same server job, one object at a
#   time, each with its own backup, one write and its read-back.

Set-StrictMode -Off

$script:EpsIntuneMoveMax = 10                 # 1-10 objects per click, no "move the rest" (DESIGN 24.4)
$script:EpsIntuneAssignMax = 100              # a bulk assign / unassign: at most this many objects in one batch, one at a time
$script:EpsIntuneMoveRunHours = 2             # a batch older than this that never ended is not "running" any more
$script:EpsIntuneMoveReadBackWaits = @(0, 2, 3, 5, 8, 12)   # seconds between the read-backs while Intune shows the old list (replication), 30 s in all
$script:EpsIntuneMoveGrantMinutes = 60        # the grant of one change of the job: at most this long, used once

# ---- PURE ---------------------------------------------------------------------------------------------------------------------------------------------------
function ConvertTo-EpsIntuneMoveTuples {
    # PURE. eps.TgtLinkSnap rows (or the grid's links) -> the assignment tuples Get-EpsTgtIntuneHash takes (the same as the web preview and the engine)
    param([object[]]$Links = @())
    @($Links | Where-Object { $_ } | ForEach-Object {
        $fm = if ($_.FilterMode -is [string] -and "$($_.FilterMode)" -and "$($_.FilterMode)" -ne 'none') { "$($_.FilterMode)" } else { '' }
        @{ Role = "$($_.Role)".ToLowerInvariant(); GroupId = "$($_.ObjectId)".ToLowerInvariant(); FilterId = $(if ($fm -and $_.FilterId -is [string]) { "$($_.FilterId)".ToLowerInvariant() } else { '' }); FilterType = $fm; Intent = $(if ($_.Intent -is [string]) { "$($_.Intent)" } else { '' }) } })
}

function Get-EpsIntuneMoveHash {
    # PURE. A list of assignments (Graph's shape, or assign bodies) -> Get-EpsTgtIntuneHash of its group assignments (role, group, filter, filter mode, intent)
    param([object[]]$List = @())
    Get-EpsTgtIntuneHash -Tuples @(@($List) | Where-Object { $_ } | ForEach-Object { ConvertTo-EpsTgtAssignmentTuple $_ })
}

function Get-EpsIntuneMoveDecision {
    <# PURE. THE READ-BACK DECIDES (DESIGN 24.4). -Now: the object's assignments read back now; -Want: the list the change makes; -Before: the list before it (the
       backup). Moved = the read-back is the wanted list (every group, filter and intent); NotChanged = it is still the list before; anything else = Unconfirmed #>
    param([object[]]$Now = @(), [object[]]$Want = @(), [object[]]$Before = @())
    $n = Get-EpsIntuneMoveHash -List $Now
    if ($n -eq (Get-EpsIntuneMoveHash -List $Want)) { return 'Moved' }
    if ($n -eq (Get-EpsIntuneMoveHash -List $Before)) { return 'NotChanged' }
    'Unconfirmed'
}

function Get-EpsIntuneMoveVerdict {
    <# PURE. May this row be selected? -Pairs (each with Lamp and Why), -Outside ($true = changed outside Entra Policy Suite since its last write), -Moving ($true =
       in a batch that runs now), -ReadOnly (why this kind is never written here). -> @{ Selectable; Why } - every reason in plain words, joined #>
    param([object[]]$Pairs = @(), $Outside, [bool]$Moving, [string]$ReadOnly = '')
    $why = [System.Collections.Generic.List[string]]::new()
    if ($ReadOnly) { $why.Add($ReadOnly) }
    if ($Moving) { $why.Add('it is being moved now') }
    if (-not @($Pairs).Count) { $why.Add('it uses no Entra dynamic group that has an EPS-assigned group') }
    foreach ($p in @($Pairs)) { if ("$($p.Lamp)" -ne 'green' -and "$($p.Why)") { $why.Add("$($p.Why)") } elseif ("$($p.Lamp)" -ne 'green') { $why.Add("$($p.FromName): not ready") } }
    if ($Outside -eq $true) { $why.Add('its assignments were changed outside Entra Policy Suite since its last change here - look at it under Intune > Assignments first') }
    @{ Selectable = -not $why.Count; Why = (@($why | Select-Object -Unique) -join '; ') }
}

function Get-EpsIntuneMoveAfter {
    # PURE. The assignments of one object after its pairs are swapped (the grid's "after"): each link with its group replaced, its filter and intent kept
    param([object[]]$Links = @(), [object[]]$Pairs = @())
    @($Links | Where-Object { $_ } | ForEach-Object {
        $l = $_; $p = @($Pairs | Where-Object { "$($_.To)" -and "$($_.Slot)" -eq "$($l.slot)" -and "$($_.From)".ToLowerInvariant() -eq "$($l.groupId)".ToLowerInvariant() })[0]
        $o = [ordered]@{}; foreach ($k in $l.Keys) { $o[$k] = $l[$k] }
        if ($p) { $o.groupId = "$($p.To)".ToLowerInvariant(); $o.groupName = "$($p.ToName)"; $o.members = $p.ToCount; $o.moved = $true }
        $o })
}

function ConvertFrom-EpsIntuneMoveList {
    # PURE. A stored list of assignments (JSON: an array, or one object) -> its items, one by one - never an array inside an array
    param([string]$Json)
    if (-not "$Json".Trim()) { return @() }
    $x = $Json | ConvertFrom-Json -Depth 30 -NoEnumerate
    @($x | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
}

function Format-EpsIntuneMoveTime {
    # PURE. A time -> 'yyyy-MM-ddTHH:mm:ssZ' ('' = none)
    param($Value)
    if ($Value -is [datetime]) { $d = if ($Value.Kind -eq 'Local') { $Value.ToUniversalTime() } else { $Value }; return $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    if ("$Value" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d') { return "$($Matches[0])Z" }
    ''
}

# ---- SQL reads (web and engine) -----------------------------------------------------------------------------------------------------------------------------
function Get-EpsIntuneMoveCandidates {
    <# SQL READ. Every Intune object that still uses a managed Entra dynamic group, with all its assignments (group, slot, filter, intent) and the pairs it would
       move: each dynamic group in its slot and its EPS-assigned twin (Get-EpsTgtMoveRows: the EPS-assigned group of the SAME definition with the chosen prefix).
       Only the objects on a dynamic group are read (one statement), never every Intune object. -ObjectId: only that one.
       -> @(@{ ObjectId; Name; Type (the collection); RawType; Hash; Links; Pairs = @(@{ Slot; From; FromName; FromCount; To; ToName; ToCount; Paused }); Outside; ReadOnly }) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$ObjectId = '')
    $ln = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ o = "$ObjectId" } -Query @'
SELECT l.TargetId AS ImTargetId, l.TargetName, l.TargetType, LOWER(CONVERT(NVARCHAR(36), l.ObjectId)) AS ImGroupId, l.Role, l.FilterId, l.FilterMode, l.Intent, l.SeenAtUtc AS LinkSeen,
       s.Name AS SnapName, s.ObjectType AS SnapType, g.DisplayName AS GroupName, g.GroupType, g.MemberCount, f.Name AS FilterName
FROM eps.TgtLinkSnap l
LEFT JOIN eps.TgtIntuneSnap s ON s.ObjectId = l.TargetId
LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = l.ObjectId
LEFT JOIN eps.TgtFilterSnap f ON f.FilterId = l.FilterId
WHERE l.TargetKind = N'Intune' AND (@o = N'' OR l.TargetId = @o)
  AND EXISTS (SELECT 1 FROM eps.TgtLinkSnap l2 JOIN eps.TgtGroupSnap g2 ON g2.ObjectId = l2.ObjectId
              WHERE l2.TargetKind = N'Intune' AND l2.TargetId = l.TargetId AND g2.GroupType = N'Dynamic' AND g2.Unmanaged = 0 AND g2.DefinitionId IS NOT NULL)
ORDER BY l.TargetId
'@ | Where-Object { $_ -and $_.ImTargetId })
    if (-not $ln.Count) { return @() }
    $rows = @{}; foreach ($r in @(Get-EpsTgtMoveRows -ConnectionString $ConnectionString)) { $rows["$($r.objectId)".ToLowerInvariant()] = $r }
    $by = [ordered]@{}; foreach ($l in $ln) { $k = "$($l.ImTargetId)"; if (-not $by.Contains($k)) { $by[$k] = [System.Collections.Generic.List[object]]::new() }; $by[$k].Add($l) }
    # changed outside Entra Policy Suite: the stored list differs from EPS's last write of it, and the stored list was read after that write (else: not known)
    $last = @{}
    foreach ($w in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($by.Keys) -Compress) } -Query @'
SELECT x.TargetId AS LwTargetId, x.AfterJson, x.AppliedAtUtc FROM (
  SELECT s.TargetId, s.AfterJson, s.AppliedAtUtc, ROW_NUMBER() OVER (PARTITION BY s.TargetId ORDER BY s.AppliedAtUtc DESC, s.SwitchId DESC) AS Rn
  FROM eps.TgtSwitch s WHERE s.TargetKind = N'Intune' AND s.Status IN (N'Applied', N'RolledBack') AND s.AfterJson IS NOT NULL AND s.AppliedAtUtc IS NOT NULL
    AND s.TargetId IN (SELECT value FROM OPENJSON(@j))) x WHERE x.Rn = 1
'@)) { if ($w -and $w.LwTargetId) { $last["$($w.LwTargetId)"] = $w } }
    @(foreach ($k in $by.Keys) {
        if (Test-EpsTgtIntuneDefault $k) { continue }   # a Microsoft default applies to everybody - never listed (2.1.146)
        $mine = @($by[$k]); $f0 = $mine[0]
        $raw = "$(if ($f0.TargetType -is [string] -and "$($f0.TargetType)") { $f0.TargetType } else { $f0.SnapType })"
        $type = Get-EpsTgtWebIntuneType $raw
        $name = "$(if ($f0.TargetName -is [string] -and "$($f0.TargetName)") { $f0.TargetName } elseif ($f0.SnapName -is [string]) { $f0.SnapName } else { $k })"
        $links = @(foreach ($l in $mine) {
            $fm = if ($l.FilterMode -is [string] -and "$($l.FilterMode)" -ne 'none') { "$($l.FilterMode)" } else { '' }
            [ordered]@{ slot = "$($l.Role)".ToLowerInvariant(); groupId = "$($l.ImGroupId)"; groupName = "$(if ($l.GroupName -is [string]) { $l.GroupName } else { $l.ImGroupId })"; groupType = "$(if ($l.GroupType -is [string]) { $l.GroupType })"
                members = $(if ($l.MemberCount -is [int]) { [int]$l.MemberCount }); filterId = $(if ($fm -and $l.FilterId -is [string]) { "$($l.FilterId)" } else { '' }); filterName = $(if ($fm -and $l.FilterName -is [string]) { "$($l.FilterName)" } elseif ($fm -and $l.FilterId -is [string]) { "$($l.FilterId)" } else { '' })
                filterMode = $fm; intent = $(if ($l.Intent -is [string]) { "$($l.Intent)" } else { '' }) } })
        $hash = Get-EpsTgtIntuneHash -Tuples @(ConvertTo-EpsIntuneMoveTuples -Links $mine)
        $pairs = @(foreach ($l in $mine) {
            $r = $rows["$($l.ImGroupId)"]; if (-not $r) { continue }
            # DESIGN 24.11 (owner 2026-12-20, the Intune list's wider "suggested group"): the group after is ONLY the exact twin - the EPS-assigned group of the SAME
            # definition (the same people); a wider or narrower group is never offered. A twin that is not one of its definition's groups = none
            $tw = "$($r.twinObjectId)"; if ($tw -and -not @($r.assigned | Where-Object { "$($_.id)" -ieq $tw }).Count) { $tw = '' }
            [ordered]@{ Slot = "$($l.Role)".ToLowerInvariant(); From = "$($r.objectId)"; FromName = "$($r.name)"; To = $tw; ToName = $(if ($tw) { "$($r.twinName)" } else { '' })
                DefinitionId = "$($r.definitionId)"; Paused = ("$($r.processingState)" -eq 'Paused'); FromCount = $r.members; ToCount = $(if ($tw) { $r.twinMembers }) }
        })
        if (-not $pairs.Count) { continue }
        $pairs = @(@($pairs | Where-Object { $_.Slot -eq 'exclude' }) + @($pairs | Where-Object { $_.Slot -ne 'exclude' }))
        $lw = $last[$k]; $outside = $null
        if ($lw) {
            $seen = @($mine | ForEach-Object { $_.LinkSeen } | Where-Object { $_ -is [datetime] } | Sort-Object)[0]
            if ($seen -and $lw.AppliedAtUtc -is [datetime] -and $seen -ge $lw.AppliedAtUtc) { $after = @(try { ConvertFrom-EpsIntuneMoveList "$($lw.AfterJson)" } catch { }); $outside = ((Get-EpsIntuneMoveHash -List $after) -ne $hash) }
        }
        $ro = if (-not $type) { 'Entra Policy Suite does not write this kind of Intune object' } elseif ($type -match '^(?i)policySets?$') { 'a policy set is assigned in Intune itself' } else { '' }
        @{ ObjectId = $k; Name = $name; Type = "$type"; RawType = $raw; Hash = $hash; Links = $links; Pairs = $pairs; Outside = $outside; ReadOnly = $ro
           Right = $(if ($type -and $script:EpsTgtIntuneCollections[$type]) { "$($script:EpsTgtIntuneCollections[$type].Right)" } else { '' }) }
    })
}

function Get-EpsIntuneMoveHeldRights {
    # SQL READ. The Intune write rights the engine holds already (the engine's last check: held from before 2.1.156, or still there) -> @(names); $null = not read
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { $v = Get-EpsTgtPerChangeView -ConnectionString $ConnectionString; if (-not $v) { return $null }; , @(@(@($v.before) + @($v.left | ForEach-Object { "$($_.right)" })) | Where-Object { $_ } | Select-Object -Unique) } catch { $null }
}

function Get-EpsIntuneMoveGrid {
    <# SQL READ (GET /api/intune/move). The grid of the Intune objects to move, filtered and paged ON THE SERVER: -Filter '' (all) | ready | wait; -Search: a part
       of the name; -Page / -PageSize (1 - 100). Each row: its assignments now -> after (each group with its members, filter and intent), its pairs with their lamp,
       changed outside Entra Policy Suite, the write right it needs and whether the engine holds it, selectable or why not. With it: the batch that runs (or the
       last one), the objects moved in the last 30 days (their Roll back) and the time of the stored copy. Nothing in the tenant is read. #>
    # -Ids: only these objects (the ones picked on Intune > Assignments, at most 10)
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Filter = '', [string]$Search = '', [int]$Page = 1, [int]$PageSize = 25, [string[]]$Ids = @())
    $PageSize = [math]::Min(100, [math]::Max(1, $PageSize)); $Page = [math]::Max(1, $Page)
    $only = @($Ids | Where-Object { "$_" -match '^[A-Za-z0-9_.\-]{1,100}$' } | Select-Object -First 10)
    $cand = @(Get-EpsIntuneMoveCandidates -ConnectionString $ConnectionString | Where-Object { -not $only.Count -or $only -contains "$($_.ObjectId)" })
    $diff = Get-EpsCaMovePairDiff -ConnectionString $ConnectionString -Pairs @($cand | ForEach-Object { $_.Pairs })
    $batch = Get-EpsIntuneMoveBatchView -ConnectionString $ConnectionString
    $moving = @{}; if ($batch -and $batch.running) { foreach ($i in @($batch.items)) { if ("$($i.status)" -in 'Waiting', 'Moving') { $moving["$($i.objectId)"] = $true } } }
    $held = Get-EpsIntuneMoveHeldRights -ConnectionString $ConnectionString
    $all = @(foreach ($c in $cand) {
        $ps = @(foreach ($p in $c.Pairs) {
            $d = $diff["$($p.Slot)|$("$($p.From)".ToLowerInvariant())|$("$($p.To)".ToLowerInvariant())"]
            $q = @{ Slot = $p.Slot; From = $p.From; FromName = $p.FromName; To = $p.To; ToName = $p.ToName; Paused = $p.Paused; FromCount = $p.FromCount; ToCount = $p.ToCount; Known = [bool]($d -and $d.Known); OnlyOld = $(if ($d) { $d.OnlyOld } else { $null }); OnlyNew = $(if ($d) { $d.OnlyNew } else { $null }); Accepted = $(if ($d) { $d.Accepted } else { 0 }) }
            $q.Lamp = Get-EpsCaMoveLamp -Pair $q; $q.Why = Get-EpsCaMovePairWhy -Pair $q; $q
        })
        $v = Get-EpsIntuneMoveVerdict -Pairs $ps -Outside $c.Outside -Moving ([bool]$moving[$c.ObjectId]) -ReadOnly $c.ReadOnly
        @{ C = $c; Pairs = $ps; Verdict = $v; Name = $c.Name }
    })
    $all = @($all | Sort-Object @{ Expression = { if ($_.Verdict.Selectable) { 0 } else { 1 } } }, @{ Expression = { "$($_.Name)" } })
    $ready = @($all | Where-Object { $_.Verdict.Selectable }).Count
    $s = "$Search".Trim()
    $f = @($all | Where-Object { (-not $s -or "$($_.Name)".IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -ge 0) -and ($Filter -ne 'ready' -or $_.Verdict.Selectable) -and ($Filter -ne 'wait' -or -not $_.Verdict.Selectable) })
    $pageRows = @($f | Select-Object -Skip (($Page - 1) * $PageSize) -First $PageSize)
    $readAt = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT MAX(LastRunUtc) FROM eps.TgtSyncState WHERE Part LIKE N'intune%' AND Result = N'ok'" } catch { $null }
    $rows = @(foreach ($x in $pageRows) {
        $c = $x.C
        [ordered]@{ objectId = $c.ObjectId; name = $c.Name; type = $c.Type; rawType = $c.RawType; expected = $c.Hash
            now = @($c.Links); after = @(Get-EpsIntuneMoveAfter -Links @($c.Links) -Pairs @($x.Pairs | Where-Object { $_.To -and $_.Lamp -eq 'green' }))
            pairs = @($x.Pairs | ForEach-Object { [ordered]@{ slot = $_.Slot; fromId = $_.From; fromName = $_.FromName; fromMembers = $_.FromCount; toId = $_.To; toName = $_.ToName; toMembers = $_.ToCount; lamp = $_.Lamp; known = $_.Known; onlyOld = $_.OnlyOld; onlyNew = $_.OnlyNew; accepted = $_.Accepted; why = $_.Why } })
            outside = $c.Outside; right = $c.Right; rightHeld = $(if ($null -eq $held -or -not $c.Right) { $null } else { $held -contains $c.Right })
            selectable = [bool]$x.Verdict.Selectable; why = "$($x.Verdict.Why)"; moving = [bool]$moving[$c.ObjectId] }
    })
    [ordered]@{ total = $f.Count; all = $all.Count; ready = $ready; wait = $all.Count - $ready; page = $Page; pageSize = $PageSize; filter = "$Filter"; rows = $rows; max = $script:EpsIntuneMoveMax
        heldRights = $held; batch = $batch; recent = @(Get-EpsIntuneMoveRecent -ConnectionString $ConnectionString); readAtUtc = (Format-EpsIntuneMoveTime $readAt) }
}

function Get-EpsIntuneMoveBatchView {
    <# SQL READ. The batch that runs now, else the newest one, with each object's place and state (the grid shows it in place: Moving... -> Moved ✓ (read back
       hh:mm)). A batch that never ended within $script:EpsIntuneMoveRunHours is said as stopped. $null = none yet #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$BatchId = '')
    $b = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = "$BatchId" } -Query "SELECT TOP (1) BatchId, Kind, RequestId, RequestedBy, Status, Total, Moved, ResultText, StartedAtUtc, EndedAtUtc, CASE WHEN Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -$script:EpsIntuneMoveRunHours, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS RunsNow FROM eps.IntuneMoveBatch WHERE (@b = N'' OR BatchId = TRY_CONVERT(BIGINT, @b)) ORDER BY RunsNow DESC, BatchId DESC")[0]
    if (-not $b) { return $null }
    $items = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = [long]$b.BatchId } -Query 'SELECT ItemId, Seq, ObjectId AS ItemObjectId, ObjectName, Status, StatusText, ReadBackAtUtc, UpdatedAtUtc FROM eps.IntuneMoveItem WHERE BatchId = @b ORDER BY Seq')
    $run = [int]$b.RunsNow -eq 1
    [ordered]@{ batchId = "$($b.BatchId)"; kind = "$($b.Kind)"; requestId = "$($b.RequestId)"; by = "$($b.RequestedBy)"; status = $(if ("$($b.Status)" -eq 'Running' -and -not $run) { 'Stopped' } else { "$($b.Status)" }); running = $run
        total = [int]$b.Total; moved = [int]$b.Moved; text = "$(if ("$($b.Status)" -eq 'Running' -and -not $run) { 'The engine did not finish this batch. Each object below says how far it came.' } else { $b.ResultText })"
        startedUtc = (Format-EpsIntuneMoveTime $b.StartedAtUtc); endedUtc = (Format-EpsIntuneMoveTime $b.EndedAtUtc)
        items = @($items | ForEach-Object { [ordered]@{ itemId = "$($_.ItemId)"; seq = [int]$_.Seq; objectId = "$($_.ItemObjectId)"; name = "$($_.ObjectName)"; status = "$($_.Status)"; text = "$(if ($_.StatusText -is [string]) { $_.StatusText })"; readBackUtc = (Format-EpsIntuneMoveTime $_.ReadBackAtUtc) } }) }
}

function Get-EpsIntuneMoveRecent {
    <# SQL READ. The objects moved in the last 30 days that were not rolled back (the newest move of each) - each has its Roll back; lastBatch marks the ones of
       the newest move batch ("Roll back the last batch") #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT i.ItemId, i.BatchId, i.ObjectId AS RecentObjectId, i.ObjectName, i.PairsJson, i.ReadBackAtUtc,
       CASE WHEN i.BatchId = (SELECT MAX(b2.BatchId) FROM eps.IntuneMoveBatch b2 WHERE b2.Kind = N'move' AND EXISTS (SELECT 1 FROM eps.IntuneMoveItem i2 WHERE i2.BatchId = b2.BatchId AND i2.Status = N'Moved')) THEN 1 ELSE 0 END AS LastBatch
FROM eps.IntuneMoveItem i JOIN eps.IntuneMoveBatch b ON b.BatchId = i.BatchId
WHERE b.Kind = N'move' AND i.Status = N'Moved' AND i.ReadBackAtUtc > DATEADD(DAY, -30, SYSUTCDATETIME())
  AND i.ItemId = (SELECT MAX(i3.ItemId) FROM eps.IntuneMoveItem i3 JOIN eps.IntuneMoveBatch b3 ON b3.BatchId = i3.BatchId WHERE b3.Kind = N'move' AND i3.ObjectId = i.ObjectId AND i3.Status IN (N'Moved', N'RolledBack'))
ORDER BY i.ItemId DESC
"@ | Where-Object { $_ -and $_.ItemId } | ForEach-Object {
        $pj = @(try { "$($_.PairsJson)" | ConvertFrom-Json } catch { @() })
        [ordered]@{ itemId = "$($_.ItemId)"; batchId = "$($_.BatchId)"; objectId = "$($_.RecentObjectId)"; name = "$($_.ObjectName)"; movedUtc = (Format-EpsIntuneMoveTime $_.ReadBackAtUtc); lastBatch = ([int]$_.LastBatch -eq 1)
            pairs = @($pj | Where-Object { $_ } | ForEach-Object { [ordered]@{ slot = "$($_.slot)"; fromName = "$($_.fromName)"; toName = "$($_.toName)" } }) } })
}

function Get-EpsIntuneMoveJobRow {
    <# SQL READ (GET /api/jobs). The Intune moves run as their own job on the Jobs page (DESIGN 24.8 step 5): its last run and the last 20 with what they did.
       $null = none yet, or the table is not there yet (a database before schema v71) #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $h = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (20) BatchId, Kind, RequestedBy, Status, Total, Moved, ResultText, StartedAtUtc, EndedAtUtc, CASE WHEN Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -$script:EpsIntuneMoveRunHours, SYSUTCDATETIME()) THEN 1 ELSE 0 END AS RunsNow FROM eps.IntuneMoveBatch ORDER BY BatchId DESC" } catch { @() })
    $h = @($h | Where-Object { $_ -and $_.BatchId })
    $word = { param($x) $st = if ("$($x.Status)" -eq 'Running' -and [int]$x.RunsNow -ne 1) { 'Stopped' } else { "$($x.Status)" }; switch ($st) { 'Running' { 'Running' } 'Done' { 'Succeeded' } 'Stopped' { if ([int]$x.Moved -gt 0) { 'PartlyFailed' } else { 'Stopped' } } default { 'Failed' } } }
    $l = if ($h.Count) { $h[0] }
    [ordered]@{ Job = 'IntuneMove'; Schedule = 'manual'; Enabled = $true; Implemented = $true; Synthetic = $true
        LastStatus = $(if ($l) { & $word $l }); LastRunUtc = $(if ($l) { Format-EpsIntuneMoveTime $l.StartedAtUtc }); LastHeldReason = $(if ($l -and $l.ResultText -is [string]) { "$($l.ResultText)" })
        History = @($h | ForEach-Object { [ordered]@{ batchId = "$($_.BatchId)"; kind = "$($_.Kind)"; by = "$($_.RequestedBy)"; status = (& $word $_); total = [int]$_.Total; moved = [int]$_.Moved; text = "$(if ($_.ResultText -is [string]) { $_.ResultText })"; startedUtc = (Format-EpsIntuneMoveTime $_.StartedAtUtc); endedUtc = (Format-EpsIntuneMoveTime $_.EndedAtUtc) } }) }
}

# ---- ENGINE ---------------------------------------------------------------------------------------------------------------------------------------------------
function New-EpsIntuneMoveBatch {
    <# ENGINE (SQL). ONE batch and its items in their order, only while no other Intune batch runs (one atomic INSERT: two clicks at the same time never both run).
       -Items @(@{ ObjectId; ObjectType; Name; Expected; Pairs; RollbackOf }) -> the batch id, or $null when another batch runs #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('move', 'rollback', 'assign')][string]$Kind, [Parameter(Mandatory)][string]$Actor, [string]$RequestId, [object[]]$Items = @())
    $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ k = $Kind; r = $(if ("$RequestId" -match '^[0-9a-fA-F-]{36}$') { [guid]$RequestId } else { [DBNull]::Value }); by = $Actor; n = @($Items).Count
        j = (ConvertTo-Json -InputObject @(for ($i = 0; $i -lt @($Items).Count; $i++) { $it = @($Items)[$i]; [ordered]@{ s = $i + 1; o = "$($it.ObjectId)"; t = "$($it.ObjectType)"; n = "$($it.Name)"; h = "$($it.Expected)"; pj = (ConvertTo-Json -InputObject $it.Pairs -Depth 6 -Compress); rb = $(if ("$($it.RollbackOf)" -match '^\d+$') { [long]"$($it.RollbackOf)" }) } }) -Depth 8 -Compress) } -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @b TABLE (Id BIGINT);
INSERT INTO eps.IntuneMoveBatch (Kind, RequestId, RequestedBy, Status, Total) OUTPUT INSERTED.BatchId INTO @b
SELECT @k, @r, @by, N'Running', @n WHERE NOT EXISTS (SELECT 1 FROM eps.IntuneMoveBatch WITH (UPDLOCK, HOLDLOCK) WHERE Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -$script:EpsIntuneMoveRunHours, SYSUTCDATETIME()));
INSERT INTO eps.IntuneMoveItem (BatchId, Seq, ObjectId, ObjectType, ObjectName, ExpectedHash, Status, PairsJson, RollbackOfItemId)
SELECT b.Id, x.s, LEFT(x.o, 100), NULLIF(LEFT(x.t, 100), N''), LEFT(x.n, 400), NULLIF(x.h, N''), N'Waiting', x.pj, x.rb
FROM @b b CROSS JOIN OPENJSON(@j) WITH (s INT '$.s', o NVARCHAR(200) '$.o', t NVARCHAR(200) '$.t', n NVARCHAR(800) '$.n', h NVARCHAR(64) '$.h', pj NVARCHAR(MAX) '$.pj', rb BIGINT '$.rb') x;
COMMIT;
SELECT Id FROM @b;
"@
    if ($null -eq $id -or $id -is [DBNull]) { return $null }
    "$id"
}

function Set-EpsIntuneMoveItem {
    # ENGINE (SQL). Where one object of a batch is now; -ReadBack: the read-back's time; -SwitchId: the change (eps.TgtSwitch) that wrote it
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ItemId, [Parameter(Mandatory)][ValidateSet('Waiting', 'Moving', 'Moved', 'NotChanged', 'Unconfirmed', 'NotStarted', 'RolledBack')][string]$Status, [string]$Text = '', [switch]$ReadBack, [string]$SwitchId = '')
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$ItemId; s = $Status; t = $(if ($Text) { $Text.Substring(0, [math]::Min(1000, $Text.Length)) } else { [DBNull]::Value }); rb = [int][bool]$ReadBack; sw = $(if ("$SwitchId" -match '^\d{1,18}$') { [long]$SwitchId } else { [DBNull]::Value }) } -Query 'UPDATE eps.IntuneMoveItem SET Status = @s, StatusText = COALESCE(@t, StatusText), ReadBackAtUtc = CASE WHEN @rb = 1 THEN SYSUTCDATETIME() ELSE ReadBackAtUtc END, SwitchId = COALESCE(@sw, SwitchId), UpdatedAtUtc = SYSUTCDATETIME() WHERE ItemId = @i')
}

function Complete-EpsIntuneMoveBatch {
    # ENGINE (SQL). The end of a batch: its state, how many moved, its one line; the objects it never came to are NotStarted
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][ValidateSet('Done', 'Stopped', 'Failed')][string]$Status, [int]$Moved = 0, [string]$Text = '')
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ b = [long]$BatchId; s = $Status; m = $Moved; t = $(if ($Text) { $Text.Substring(0, [math]::Min(1000, $Text.Length)) } else { [DBNull]::Value }) } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
UPDATE eps.IntuneMoveItem SET Status = N'NotStarted', StatusText = N'not started: the batch stopped before it', UpdatedAtUtc = SYSUTCDATETIME() WHERE BatchId = @b AND Status IN (N'Waiting', N'Moving');
UPDATE eps.IntuneMoveBatch SET Status = @s, Moved = @m, ResultText = @t, EndedAtUtc = SYSUTCDATETIME() WHERE BatchId = @b;
COMMIT;
'@)
}

function Get-EpsIntuneMoveLiveDiff {
    <# ENGINE. ONE pair compared LIVE and EXACTLY (DESIGN 24.4): both groups read now, transitive, page by page into SQL (eps.GroupPairLive), compared in SQL
       (Get-EpsGroupPairCompare: EXCEPT both ways), the rows deleted again. An exclude slot needs 0 difference either way and nobody added by hand; an include slot
       0, apart from people added by hand that a person accepted. -> @{ Ok; Why } - a read that fails = not Ok (nothing is changed on a doubt) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$PairInfo)
    $p = $PairInfo; $run = [guid]::NewGuid().ToString()
    try {
        try { [void](Read-EpsGroupPairLiveSide -ConnectionString $ConnectionString -RunId $run -Side 'o' -GroupId "$($p.From)"); [void](Read-EpsGroupPairLiveSide -ConnectionString $ConnectionString -RunId $run -Side 'n' -GroupId "$($p.To)") }
        catch { return @{ Ok = $false; Why = "the members of $($p.FromName) and $($p.ToName) could not be read just now ($((("$($_.Exception.Message)") -split "`n")[0].Trim())) - nothing is changed on a doubt" } }
        $to = "$($p.To)".ToLowerInvariant()
        $pk = Get-EpsTgtPicks -ConnectionString $ConnectionString -GroupObjectIds @($to)
        $c = Get-EpsGroupPairCompare -ConnectionString $ConnectionString -FromGroupId "$($p.From)" -ToGroupId "$($p.To)" -RunId $run -PicksTo @(if ($pk[$to]) { $pk[$to].Keys })
        $acc = if ("$($p.Slot)" -eq 'include') { (Get-EpsGroupPairAccepted -ConnectionString $ConnectionString -GroupIds @($to))[$to] } else { @() }
        $sp = Split-EpsGroupPairPicks -GroupId $to -List @($c.PdList) -Accepted @($acc) -Total $c.PdN
        $hand = if ("$($p.Slot)" -eq 'exclude') { [long]$c.PdN } else { [long]@($sp.Open).Count }
        if ([long]$c.Missing -eq 0 -and [long]$c.Extra -eq 0 -and $hand -eq 0) { return @{ Ok = $true; Why = '' } }
        $who = { param($n, $list) "$(if ($n -eq 1) { '1 person' } else { "$n people" })$(if (@($list).Count) { " ($(Format-EpsGroupPairNames -List @($list) -Count $n))" })" }
        $bits = @(if ([long]$c.Missing) { "$(& $who ([long]$c.Missing) $c.MissingList) only in $($p.FromName)" }; if ([long]$c.Extra) { "$(& $who ([long]$c.Extra) $c.ExtraList) only in $($p.ToName)" }
                  if ($hand) { "$(& $who $hand @()) added by hand to $($p.ToName)$(if ("$($p.Slot)" -eq 'exclude') { ' (a left-out group must hold exactly the same people)' } else { ' and not accepted' })" })
        @{ Ok = $false; Why = "read live just now, $($p.FromName) and $($p.ToName) do not hold the same people: $($bits -join ', ')" }
    } finally { Clear-EpsGroupPairLive -ConnectionString $ConnectionString -RunId $run }
}

function Read-EpsIntuneMoveBack {
    <# ENGINE. The object's assignments read back LIVE (Graph beta) until the read-back decides (Get-EpsIntuneMoveDecision): read again while it is not the wanted
       list (replication), at most $script:EpsIntuneMoveReadBackWaits. -> @{ Decision; List; Why } - a read that fails = Unconfirmed with why #>
    param([Parameter(Mandatory)][string]$CollectionPath, [Parameter(Mandatory)][string]$ObjectId, [object[]]$Want = @(), [object[]]$Before = @())
    $last = $null; $why = ''; $dec = 'Unconfirmed'
    foreach ($w in @($script:EpsIntuneMoveReadBackWaits)) {
        if ($w -gt 0) { Invoke-EpsReadBackPause -Seconds $w }
        try { $last = @(Invoke-EpsGraph -Path "$CollectionPath/$ObjectId/assignments" -All); $why = '' } catch { $last = $null; $why = (("$($_.Exception.Message)") -split "`n")[0].Trim(); $dec = 'Unconfirmed'; continue }
        $dec = Get-EpsIntuneMoveDecision -Now @($last) -Want @($Want) -Before @($Before)
        if ($dec -eq 'Moved') { break }
    }
    @{ Decision = $dec; List = $last; Why = $why }
}

function Invoke-EpsIntuneMoveOne {
    <# ENGINE. ONE change of ONE Intune object, made by the job and decided by its read-back. -Change: what it does - @{ swaps = @(@{ slot; from; to }) } (a move),
       @{ add = @(@{ GroupId; Role; FilterId; FilterType; Intent }); remove = @(ids); allowNone } (an assign / unassign) or @{ restore = @(list); rollbackOf } (the
       way back). The steps: a change row (eps.TgtSwitch, Kind IntuneAssign - the same history, Pending changes and audit as every Intune change) -> the grant of
       this one change for the person who clicked (Add-EpsTgtWriteGrant -OwnMove) -> the existing Intune write (Invoke-EpsTgtSwitch: the signer and the Intune
       package role again, the token must carry the right, the object read live and compared with -Expected, the WHOLE list backed up, ONE write) -> read back
       here; the read-back decides. -> @{ Status = Moved | NotChanged | Unconfirmed; Text; SwitchId; List (the read-back); Before; Right; NoRight } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$ObjectType, [string]$ObjectName = '', [Parameter(Mandatory)][string]$Expected,
          [Parameter(Mandatory)][hashtable]$Change, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$Reason = '', $Confirmation, [string]$RollbackOf = '',
          [scriptblock]$Log = { param($l, $m) })
    $col = $script:EpsTgtIntuneCollections[$ObjectType]; $mergeWhy = ''
    if (-not $col) { return @{ Status = 'NotChanged'; Text = "$ObjectType is not an Intune object type Entra Policy Suite can assign" } }
    # 2.1.162 review A H1 / B M1: ONLY a move (swaps) and its roll back (restore) are the move job's own change (Invardia's decision A); a bulk assign / unassign
    # (add / remove) is not - it is marked bulk, and its grant is a SuperAdmin's (Add-EpsTgtWriteGrant without -OwnMove), as for one object
    $isMove = ($null -ne $Change['swaps'] -and @($Change['swaps'] | Where-Object { $_ }).Count) -or ($null -ne $Change['restore'])
    $req = [ordered]@{ kind = 'IntuneAssign'; targetId = $ObjectId; targetType = $ObjectType; expected = $Expected; package = 'Intune'; requesterId = "$ActorObjectId"; move = [bool]$isMove }
    if (-not $isMove) { $req.bulk = $true }
    foreach ($k in $Change.Keys) { $req[$k] = $Change[$k] }
    $sid = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $ObjectId; tt = $ObjectType; tn = $(if ($ObjectName) { $ObjectName.Substring(0, [math]::Min(400, $ObjectName.Length)) } else { [DBNull]::Value }); h = $Expected; rj = ($req | ConvertTo-Json -Compress -Depth 20); by = $Actor; r = $(if ($Reason) { $Reason } else { 'Move to EPS-assigned groups' }); rb = $(if ("$RollbackOf" -match '^\d{1,18}$') { [long]$RollbackOf } else { [DBNull]::Value }) } -Query @'
INSERT INTO eps.TgtSwitch (Kind, TargetKind, PackageId, TargetId, TargetType, TargetName, ExpectedHash, RequestJson, Status, ResultText, RequestedBy, Reason, RollbackOfId)
OUTPUT INSERTED.SwitchId
VALUES (N'IntuneAssign', N'Intune', N'Intune', @t, @tt, @tn, @h, @rj, N'NeedsDelegation', N'waiting for the write grant of this change', @by, @r, @rb)
'@
    $sid = "$sid"
    $row0 = [pscustomobject]@{ SwitchId = $sid; Kind = 'IntuneAssign'; Action = 'assign'; TargetId = $ObjectId; TargetType = $ObjectType; RequestedBy = $Actor }
    $g = if ($isMove) { Add-EpsTgtWriteGrant -ConnectionString $ConnectionString -OperationId $sid -Right "$($col.Right)" -Actor $Actor -ActorObjectId $ActorObjectId -Minutes $script:EpsIntuneMoveGrantMinutes -Reason 'Move to EPS-assigned groups: the grant of this one change' -OwnMove }
         else { Add-EpsTgtWriteGrant -ConnectionString $ConnectionString -OperationId $sid -Right "$($col.Right)" -Actor $Actor -ActorObjectId $ActorObjectId -Minutes $script:EpsIntuneMoveGrantMinutes -Reason 'Bulk assign: the grant of this one change (SuperAdmin)' }
    if ("$($g.Result)" -ne 'ok') {
        # Invardia's condition on -OwnMove (2026-12-20): the engine's token does not carry the right = no grant at all; said as the missing right, like the write's own answer below
        if ($g.NoRight) {
            try { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId $sid -Status 'Refused' -Text "not run: Entra Policy Suite does not hold $($col.Right) yet" -Row $row0 } catch { }
            return @{ Status = 'NotChanged'; Text = "Entra Policy Suite does not hold the right $($col.Right) yet - give it with the command on this page, then move again"; SwitchId = $sid; Right = "$($col.Right)"; NoRight = $true }
        }
        try { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId $sid -Status 'Refused' -Text "not run: $($g.Reason)" -Row $row0 } catch { }; return @{ Status = 'NotChanged'; Text = "$($g.Reason)"; SwitchId = $sid } }
    $r = try { Invoke-EpsTgtSwitch -ConnectionString $ConnectionString -SwitchId $sid -Confirmation $Confirmation -Log $Log } catch { @{ Result = 'failed'; State = 'unsure'; Reason = "the write did not end ($((("$($_.Exception.Message)") -split "`n")[0].Trim()))" } }
    $res = "$($r.Result)"; $said = "$($r.Reason)"
    if ($res -eq 'needsdelegation') {
        # the engine does not hold the right: nothing was written. The change is closed (never left waiting on Pending changes) and its grant used up
        try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ o = [long]$sid } -Query 'UPDATE eps.TgtWriteGrant SET UsedAtUtc = SYSUTCDATETIME() WHERE OperationId = @o AND UsedAtUtc IS NULL') } catch { }
        try { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId $sid -Status 'Refused' -Text "not run: Entra Policy Suite does not hold $($col.Right) yet" -Row $row0 } catch { }
        return @{ Status = 'NotChanged'; Text = "Entra Policy Suite does not hold the right $($col.Right) yet - give it with the command on this page, then move again"; SwitchId = $sid; Right = "$($col.Right)"; NoRight = $true }
    }
    # the backup the write took (its BeforeJson): none = nothing was sent
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]$sid } -Query 'SELECT Status, BeforeJson, ResultText FROM eps.TgtSwitch WHERE SwitchId = @i')[0]
    $bj = if ($row -and $row.BeforeJson -is [string] -and "$($row.BeforeJson)".Trim()) { "$($row.BeforeJson)" } else { '' }
    if (-not $bj -or $res -in 'refused', 'changed', 'missing') { return @{ Status = 'NotChanged'; Text = $(if ($said) { $said } else { 'nothing was sent' }); SwitchId = $sid } }
    $before = @(ConvertFrom-EpsIntuneMoveList $bj)
    $want = if ($null -ne $Change['restore']) { @($Change['restore'] | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ }) }
            else { $m = Merge-EpsTgtAssignments -Live $before -Swaps @($Change['swaps'] | Where-Object { $_ } | ForEach-Object { @{ Slot = "$($_.slot)"; From = "$($_.from)"; To = "$($_.to)" } }) -Add @($Change['add'] | Where-Object { $_ }) -Remove @($Change['remove'] | Where-Object { $_ }) -AllowNone:([bool]$Change['allowNone']); if ($m.Ok) { @($m.List) } else { $mergeWhy = "$($m.Reason)"; $null } }
    if ($null -eq $want) { return @{ Status = 'Unconfirmed'; Text = "Sent - could not confirm: the wanted list could not be worked out from the backup ($mergeWhy). Read the object in Intune before you move it again"; SwitchId = $sid; Before = $before } }
    $rb = Read-EpsIntuneMoveBack -CollectionPath "$($col.Path)" -ObjectId $ObjectId -Want @($want) -Before @($before)
    $at = [datetime]::UtcNow.ToString('HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    if ($rb.Decision -eq 'Moved') {
        # the read-back stored as EPS's copy of the object; a change Intune answered unclearly or "not shown yet" is settled by what the read-back shows
        try { [void](Save-EpsTgtIntuneObjectSnap -ConnectionString $ConnectionString -ObjectId $ObjectId -Assignments @($rb.List)) } catch { & $Log 'Warning' "the read-back of $ObjectName could not be stored: $((("$($_.Exception.Message)") -split "`n")[0])" }
        if ("$($row.Status)" -ne 'Applied') { try { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId $sid -Status 'Applied' -Text 'the read-back shows the change (Move to EPS-assigned groups)' -After @($rb.List | ForEach-Object { ConvertTo-EpsTgtAssignBody $_ }) -Row $row0 } catch { } }
        return @{ Status = 'Moved'; Text = "read back $at"; SwitchId = $sid; List = $rb.List; Before = $before }
    }
    if ($rb.Decision -eq 'NotChanged') { return @{ Status = 'NotChanged'; Text = "Intune shows the assignments as before (read back $at)$(if ($said) { ": $said" })"; SwitchId = $sid; Before = $before } }
    @{ Status = 'Unconfirmed'; Text = "Sent - could not confirm: $(if ($rb.Why) { "the assignments could not be read back ($($rb.Why))" } else { 'the read-back shows the assignments neither as before nor as planned' })$(if ($said) { ". $said" }). Read the object in Intune before you move it again; Roll back puts the backup back"; SwitchId = $sid; Before = $before }
}

function Invoke-EpsIntuneMoveBatch {
    <# ENGINE (POST /api/intune/move, the person's signed request; DESIGN 24.4 / 24.8 step 5). 1 to $script:EpsIntuneMoveMax Intune objects, ONE AT A TIME, in the
       order clicked:
         a. the plan again (the same reads as the grid): the object still on an Entra dynamic group, each pair with its exact twin, not changed outside, and its
            assignments as the grid showed them (-Objects[].expected; the write compares it with the LIVE object again);
         b. each pair: the dynamic group's processing up to date and the fill queue empty (Test-EpsCaMoveGroupReady), both groups read LIVE and compared exactly
            in SQL (Get-EpsIntuneMoveLiveDiff);
         c. ONE change for every pair of the object (Invoke-EpsIntuneMoveOne: the grant of this change, the backup of the whole list, one write) - THE READ-BACK
            DECIDES: Moved / Not changed / Sent - could not confirm;
         d. Moved: the read-back stored, each old -> new pair recorded (eps.IntuneMovePair, the shadow);
         e. only then the next object. Anything that is not Moved stops the batch; the rest is "not started".
       -> the route's answer @{ Result = ok | partial | refused | failed; Text; Reason; After } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Objects, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Ctx, $Confirmation,
          [scriptblock]$Log = { param($l, $m) Write-Host "  [intune-move] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a move runs only in the engine, from a signed request' } }
    $want = @($Objects | Where-Object { $_ -and "$($_.id)" -match '^[A-Za-z0-9_.\-]{1,100}$' })
    if (-not $want.Count -or $want.Count -gt $script:EpsIntuneMoveMax) { return @{ Result = 'refused'; Reason = "1 to $script:EpsIntuneMoveMax Intune objects at a time" } }
    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($w in $want) {
        $c = @(Get-EpsIntuneMoveCandidates -ConnectionString $ConnectionString -ObjectId "$($w.id)")[0]
        $items.Add(@{ ObjectId = "$($w.id)"; ObjectType = $(if ($c) { $c.Type } else { '' }); Name = $(if ($c) { $c.Name } else { "$($w.id)" }); Expected = "$($w.expected)"
            Pairs = @(if ($c) { @($c.Pairs | ForEach-Object { [ordered]@{ slot = $_.Slot; from = $_.From; to = $_.To; fromName = $_.FromName; toName = $_.ToName } }) }); Plan = $c })
    }
    $bid = New-EpsIntuneMoveBatch -ConnectionString $ConnectionString -Kind 'move' -Actor $Actor -RequestId "$($Confirmation.RequestId)" -Items @($items)
    if (-not $bid) { return @{ Result = 'refused'; Reason = 'another Intune move, roll back or bulk change runs now - wait until it ends; the grid shows how far it is' } }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = [long]$bid } -Query 'SELECT ItemId, Seq FROM eps.IntuneMoveItem WHERE BatchId = @b ORDER BY Seq')
    $moved = [System.Collections.Generic.List[string]]::new(); $stop = $null; $state = ''; $n = $items.Count; $noRight = ''
    try {
        for ($k = 0; $k -lt $n; $k++) {
            $it = $items[$k]; $iid = "$(@($rows | Where-Object { [int]$_.Seq -eq $k + 1 })[0].ItemId)"; $c = $it.Plan
            Write-EpsRequestProgress -Step 'Moving Intune objects' -Done $k -Total $n
            Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moving' -Text 'Moving...'
            & $Log 'Info' "move $($k + 1) of $($n): $($it.Name)"
            $no = { param($tx) Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $tx" }
            # a. the plan: what the grid showed must still be what is stored, and nothing outside Entra Policy Suite changed it since its last change here
            if (-not $c) { $stop = "$($it.Name): not changed - it uses no Entra dynamic group any more (read the Intune objects again)"; & $no 'it uses no Entra dynamic group any more'; break }
            if ($c.ReadOnly) { $stop = "$($it.Name): not changed - $($c.ReadOnly)"; & $no $c.ReadOnly; break }
            if (-not $it.Expected -or $it.Expected -ne $c.Hash) { $stop = "$($it.Name): not changed - it changed since the grid showed it; look at it again"; & $no 'it changed since the grid showed it - look at it again'; break }
            if ($c.Outside -eq $true) { $stop = "$($it.Name): not changed - its assignments were changed outside Entra Policy Suite"; & $no 'its assignments were changed outside Entra Policy Suite - look at it under Intune > Assignments first'; break }
            $pairs = @($c.Pairs)
            $bad = @($pairs | Where-Object { -not "$($_.To)" -or $_.Paused })
            if ($bad.Count) { $pw = @{ Known = $true }; foreach ($k0 in @($bad[0].Keys)) { $pw[$k0] = $bad[0][$k0] }; $w0 = Get-EpsCaMovePairWhy -Pair $pw; $stop = "$($it.Name): not changed - $w0"; & $no $w0; break }
            # b. each pair live: Entra's processing, the fill queue, the exact compare
            $why = ''
            foreach ($pr in $pairs) {
                $rd = Test-EpsCaMoveGroupReady -ConnectionString $ConnectionString -PairInfo $pr; if (-not $rd.Ok) { $why = $rd.Why; break }
                $df = Get-EpsIntuneMoveLiveDiff -ConnectionString $ConnectionString -PairInfo $pr; if (-not $df.Ok) { $why = $df.Why; break }
            }
            if ($why) { $stop = "$($it.Name): not changed - $why"; & $no $why; break }
            # c. ONE change for every pair of the object, decided by its read-back
            $sw = @($pairs | ForEach-Object { [ordered]@{ slot = "$($_.Slot)"; from = "$($_.From)".ToLowerInvariant(); to = "$($_.To)".ToLowerInvariant() } })
            $one = Invoke-EpsIntuneMoveOne -ConnectionString $ConnectionString -ObjectId $it.ObjectId -ObjectType $c.Type -ObjectName $it.Name -Expected $it.Expected -Change @{ swaps = @($sw) } -Actor $Actor -ActorObjectId $ActorObjectId -Reason $Reason -Confirmation $Confirmation -Log $Log
            if ($one.Status -eq 'Moved') {
                # d. each old -> new pair for the shadow comparison after the move (DESIGN 24.4)
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$iid; o = $it.ObjectId; j = (ConvertTo-Json -InputObject @($sw | ForEach-Object { [ordered]@{ s = $_.slot; o = $_.from; n = $_.to } }) -Compress) } -Query "INSERT INTO eps.IntuneMovePair (ObjectId, Slot, OldGroupId, NewGroupId, MovedAtUtc, ItemId) SELECT @o, x.s, x.o, x.n, SYSUTCDATETIME(), @i FROM OPENJSON(@j) WITH (s NVARCHAR(10) '$.s', o UNIQUEIDENTIFIER '$.o', n UNIQUEIDENTIFIER '$.n') x")
                Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moved' -Text "Moved ($($one.Text))" -ReadBack -SwitchId "$($one.SwitchId)"
                $moved.Add($it.Name); continue
            }
            if ($one.NoRight) { $noRight = "$($one.Right)" }
            if ($one.Status -eq 'NotChanged') { Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $($one.Text)" -ReadBack:([bool]$one.Before) -SwitchId "$($one.SwitchId)"; $stop = "$($it.Name): not changed - $($one.Text)"; break }
            Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Unconfirmed' -Text "$($one.Text)" -ReadBack -SwitchId "$($one.SwitchId)"
            $stop = "$($it.Name): $($one.Text)"; $state = 'unsure'; break
        }
        Write-EpsRequestProgress -Step 'Moving Intune objects' -Done $n -Total $n
    } catch {
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { Complete-EpsIntuneMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status 'Failed' -Moved $moved.Count -Text "the batch stopped: $e" } catch { }
        throw
    }
    $line = "$(if ($moved.Count) { "Moved and read back: $($moved -join '; '). " })$(if ($stop) { "Stopped at $stop." } else { '' })".Trim()
    if (-not $line) { $line = 'Nothing to move.' }
    Complete-EpsIntuneMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status $(if ($stop) { 'Stopped' } else { 'Done' }) -Moved $moved.Count -Text $line
    $after = @{ batchId = $bid; moved = $moved.Count; total = $n; needsRight = $noRight }
    if (-not $stop) { return @{ Result = 'ok'; Text = "$line The old groups stay as they are, so Roll back can go back to them."; After = $after } }
    if ($moved.Count) { return @{ Result = 'partial'; Text = $line; Reason = $stop; After = $after; State = $state } }
    if ($state) { return @{ Result = 'failed'; State = $state; Text = $line; Reason = $stop; After = $after } }
    @{ Result = 'refused'; Reason = $stop; After = $after }
}

function Invoke-EpsIntuneMoveRollback {
    <# ENGINE (POST /api/intune/rollback, the person's signed request; DESIGN 24.4 "Roll back (per policy or per batch) swaps back to it with one click while it
       exists"). -ObjectIds: those objects' newest move; -Last: every object of the newest move batch. Each, one at a time: the old groups still there (read live),
       the backup of the move put back EXACTLY (the whole list as it was before), only while the object is as the move left it (its hash), the read-back decides;
       went back = the move is marked rolled back (eps.IntuneMoveItem / eps.IntuneMovePair). Anything else stops. -> the route's answer #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$ObjectIds = @(), [switch]$Last, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Ctx, $Confirmation,
          [scriptblock]$Log = { param($l, $m) Write-Host "  [intune-move] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a roll back runs only in the engine, from a signed request' } }
    $rec = @(Get-EpsIntuneMoveRecent -ConnectionString $ConnectionString)
    $pick = if ($Last) { @($rec | Where-Object { $_.lastBatch }) } else { $ids = @($ObjectIds | ForEach-Object { "$_" }); @($rec | Where-Object { $ids -contains "$($_.objectId)" }) }
    if (-not $pick.Count) { return @{ Result = 'refused'; Reason = 'nothing to roll back: no Intune object moved in the last 30 days that is not rolled back already' } }
    if ($pick.Count -gt $script:EpsIntuneMoveMax) { return @{ Result = 'refused'; Reason = "1 to $script:EpsIntuneMoveMax Intune objects at a time" } }
    $items = @(foreach ($x in $pick) {
        $o = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = [long]"$($x.itemId)" } -Query 'SELECT i.PairsJson, i.SwitchId, i.ObjectType, s.BeforeJson, s.AfterJson FROM eps.IntuneMoveItem i LEFT JOIN eps.TgtSwitch s ON s.SwitchId = i.SwitchId WHERE i.ItemId = @i')[0]
        $pj = @(try { "$($o.PairsJson)" | ConvertFrom-Json } catch { @() })
        @{ ObjectId = "$($x.objectId)"; ObjectType = "$($o.ObjectType)"; Name = "$($x.name)"; RollbackOf = "$($x.itemId)"; SwitchId = "$($o.SwitchId)"; BeforeJson = "$(if ($o.BeforeJson -is [string]) { $o.BeforeJson })"; AfterJson = "$(if ($o.AfterJson -is [string]) { $o.AfterJson })"
           Pairs = @($pj | Where-Object { $_ } | ForEach-Object { [ordered]@{ slot = "$($_.slot)"; from = "$($_.from)"; to = "$($_.to)"; fromName = "$($_.fromName)"; toName = "$($_.toName)" } }) }
    })
    $bid = New-EpsIntuneMoveBatch -ConnectionString $ConnectionString -Kind 'rollback' -Actor $Actor -RequestId "$($Confirmation.RequestId)" -Items @($items | ForEach-Object { @{ ObjectId = $_.ObjectId; ObjectType = $_.ObjectType; Name = $_.Name; Pairs = $_.Pairs; RollbackOf = $_.RollbackOf } })
    if (-not $bid) { return @{ Result = 'refused'; Reason = 'another Intune move, roll back or bulk change runs now - wait until it ends; the grid shows how far it is' } }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = [long]$bid } -Query 'SELECT ItemId, Seq FROM eps.IntuneMoveItem WHERE BatchId = @b ORDER BY Seq')
    $back = [System.Collections.Generic.List[string]]::new(); $stop = $null; $state = ''; $n = $items.Count
    try {
        for ($k = 0; $k -lt $n; $k++) {
            $it = $items[$k]; $iid = "$(@($rows | Where-Object { [int]$_.Seq -eq $k + 1 })[0].ItemId)"
            Write-EpsRequestProgress -Step 'Rolling back Intune objects' -Done $k -Total $n
            Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moving' -Text 'Rolling back...'
            $no = { param($tx) Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $tx" }
            if (-not $it.BeforeJson.Trim() -or -not $it.ObjectType) { $stop = "$($it.Name): not changed - this move has no backup to put back"; & $no 'this move has no backup to put back'; break }
            # while it exists (DESIGN 24.4): each old group read live
            $gone = @(foreach ($p in $it.Pairs) { try { [void](Invoke-EpsGraph -Path "groups/$($p.from)?`$select=id") } catch { if (Test-EpsGraphNotFound -ErrorRecord $_) { "$($p.fromName)" } else { "$($p.fromName) (could not be read: $((("$($_.Exception.Message)") -split '->')[-1].Trim()))" } } })
            if ($gone.Count) { $w0 = "the old group is not there any more: $($gone -join ', ') - it cannot go back to it"; $stop = "$($it.Name): not changed - $w0"; & $no $w0; break }
            # only over the object as the move left it: the write compares this hash with the LIVE object and refuses another
            $after = @(try { ConvertFrom-EpsIntuneMoveList $it.AfterJson } catch { })
            $restore = @(ConvertFrom-EpsIntuneMoveList $it.BeforeJson)
            $one = Invoke-EpsIntuneMoveOne -ConnectionString $ConnectionString -ObjectId $it.ObjectId -ObjectType $it.ObjectType -ObjectName $it.Name -Expected (Get-EpsIntuneMoveHash -List $after) -Change @{ restore = @($restore); rollbackOf = "$($it.SwitchId)" } -RollbackOf "$($it.SwitchId)" -Actor $Actor -ActorObjectId $ActorObjectId -Reason $(if ($Reason) { $Reason } else { 'Roll back of Move to EPS-assigned groups' }) -Confirmation $Confirmation -Log $Log
            if ($one.Status -eq 'Moved') {
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ o = [long]$it.RollbackOf } -Query "SET XACT_ABORT ON; BEGIN TRAN; UPDATE eps.IntuneMovePair SET RolledBackAtUtc = SYSUTCDATETIME() WHERE ItemId = @o AND RolledBackAtUtc IS NULL; UPDATE eps.IntuneMoveItem SET Status = N'RolledBack', StatusText = N'Rolled back', UpdatedAtUtc = SYSUTCDATETIME() WHERE ItemId = @o; COMMIT;")
                if ("$($it.SwitchId)" -match '^\d{1,18}$') { try { Save-EpsTgtSwitchResult -ConnectionString $ConnectionString -SwitchId "$($it.SwitchId)" -Status 'RolledBack' -Text "rolled back by request $($one.SwitchId)" -Row ([pscustomobject]@{ SwitchId = "$($it.SwitchId)"; Kind = 'IntuneAssign'; Action = 'assign'; TargetId = $it.ObjectId; TargetType = $it.ObjectType; RequestedBy = $Actor }) } catch { } }
                Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moved' -Text "Rolled back ($($one.Text))" -ReadBack -SwitchId "$($one.SwitchId)"
                $back.Add($it.Name); continue
            }
            if ($one.Status -eq 'NotChanged') { $tx = if ("$($one.Text)" -match 'not the ones you looked at') { 'it was changed since the move - look at it in Intune first' } else { "$($one.Text)" }; Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $tx" -SwitchId "$($one.SwitchId)"; $stop = "$($it.Name): not changed - $tx"; break }
            Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Unconfirmed' -Text "$($one.Text)" -ReadBack -SwitchId "$($one.SwitchId)"
            $stop = "$($it.Name): $($one.Text)"; $state = 'unsure'; break
        }
        Write-EpsRequestProgress -Step 'Rolling back Intune objects' -Done $n -Total $n
    } catch {
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { Complete-EpsIntuneMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status 'Failed' -Moved $back.Count -Text "the roll back stopped: $e" } catch { }
        throw
    }
    $line = "$(if ($back.Count) { "Rolled back and read back: $($back -join '; '). " })$(if ($stop) { "Stopped at $stop." })".Trim()
    Complete-EpsIntuneMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status $(if ($stop) { 'Stopped' } else { 'Done' }) -Moved $back.Count -Text $line
    $res = @{ batchId = $bid; rolledBack = $back.Count; total = $n }
    if (-not $stop) { return @{ Result = 'ok'; Text = "$line The objects use the Entra dynamic groups again, with their filters and intents as before."; After = $res } }
    if ($back.Count) { return @{ Result = 'partial'; Text = $line; Reason = $stop; After = $res; State = $state } }
    if ($state) { return @{ Result = 'failed'; State = $state; Text = $line; Reason = $stop; After = $res } }
    @{ Result = 'refused'; Reason = $stop; After = $res }
}

function Invoke-EpsIntuneAssignBatch {
    <# ENGINE (POST /api/intune/assign-batch, the person's signed request). A bulk Assign / Unassign over more than 10 Intune objects (DESIGN 24.8 step 5: "through
       the same batch + read-back"): up to $script:EpsIntuneAssignMax objects, ONE AT A TIME as a server job - per object its assignments compared with what the
       plan showed (-Objects[].expected), the whole list backed up, ONE write (the group added with its slot, filter and intent; -RemoveGroupIds taken off), the
       read-back decides; any object that is not done stops the batch. The roles of every group are the Intune package Manager's (the same check as one object). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][object[]]$Objects, [string]$GroupObjectId = '', [ValidateSet('include', 'exclude')][string]$Slot = 'include', [string]$FilterId = '', [string]$FilterMode = '', [string]$Intent = '',
          [string[]]$RemoveGroupIds = @(), [switch]$AllowNone, [Parameter(Mandatory)][string]$Actor, [string]$ActorObjectId, [string]$AppRole, [string]$Reason, $Ctx, $Confirmation,
          [scriptblock]$Log = { param($l, $m) Write-Host "  [intune-assign] $l $m" })
    if (-not $Confirmation -or -not $Confirmation.Verified) { return @{ Result = 'refused'; Reason = 'a bulk change runs only in the engine, from a signed request' } }
    # 2.1.162 review A H1 / B M1: not a move - the SuperAdmin's, checked again here (each object's grant is recorded on the SuperAdmin path too)
    if ((Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId) -ne 'SuperAdmin') { return @{ Result = 'refused'; Reason = 'assigning or unassigning a group on many Intune objects at once needs the Entra Policy Suite SuperAdmin role' } }
    $want = @($Objects | Where-Object { $_ -and "$($_.id)" -match '^[A-Za-z0-9_.\-]{1,100}$' -and "$($_.expected)" -match '^[0-9a-f]{64}$' })
    if (-not $want.Count -or $want.Count -gt $script:EpsIntuneAssignMax -or $want.Count -ne @($Objects).Count) { return @{ Result = 'refused'; Reason = "1 to $script:EpsIntuneAssignMax Intune objects, each with its id and expected" } }
    $rm = @($RemoveGroupIds | Where-Object { "$_" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
    $add = @(if ("$GroupObjectId" -match '^[0-9a-fA-F-]{36}$') { @{ GroupId = "$GroupObjectId".ToLowerInvariant(); Role = $Slot; FilterId = $(if ($FilterId -and $FilterMode -in 'include', 'exclude') { $FilterId }); FilterType = $(if ($FilterId -and $FilterMode -in 'include', 'exclude') { $FilterMode }); Intent = $(if ($Intent) { $Intent }) } })
    if (-not $add.Count -and -not $rm.Count) { return @{ Result = 'refused'; Reason = 'nothing to assign or unassign' } }
    foreach ($gid in @(@($add | ForEach-Object { $_.GroupId }) + $rm)) {
        $chk = Test-EpsTgtPackageRole -ConnectionString $ConnectionString -Identity $Actor -ObjectId $ActorObjectId -Action 'intune.link' -GroupObjectId $gid -PackageIds @('Intune') -AppRole $AppRole -Target @{ LinkRoles = @($(if ($Slot -eq 'exclude') { 'Exclude' } else { 'Include' })) }
        if (-not $chk.Allowed) { return @{ Result = 'refused'; Reason = $chk.Reason } }
    }
    if ($add.Count) { $rdy = Get-EpsTgtIntuneReady -ConnectionString $ConnectionString -Groups @($add | ForEach-Object { @{ GroupId = $_.GroupId; Role = $_.Role } }); if (-not $rdy.Ok) { return @{ Result = 'refused'; Reason = $rdy.Reason } } }
    $types = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($want | ForEach-Object { "$($_.id)" }) -Compress) } -Query 'SELECT ObjectId AS AbId, ObjectType, Name FROM eps.TgtIntuneSnap WHERE ObjectId IN (SELECT value FROM OPENJSON(@j))')) { $types["$($r.AbId)"] = @{ T = (Get-EpsTgtWebIntuneType "$($r.ObjectType)"); N = "$($r.Name)" } }
    $items = @(foreach ($w in $want) { $ti = $types["$($w.id)"]; @{ ObjectId = "$($w.id)"; ObjectType = $(if ($ti) { "$($ti.T)" } else { '' }); Name = $(if ($ti -and $ti.N) { $ti.N } else { "$($w.id)" }); Expected = "$($w.expected)"; Pairs = @{ add = @($add); remove = @($rm) } } })
    $bid = New-EpsIntuneMoveBatch -ConnectionString $ConnectionString -Kind 'assign' -Actor $Actor -RequestId "$($Confirmation.RequestId)" -Items @($items)
    if (-not $bid) { return @{ Result = 'refused'; Reason = 'another Intune move, roll back or bulk change runs now - wait until it ends' } }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ b = [long]$bid } -Query 'SELECT ItemId, Seq FROM eps.IntuneMoveItem WHERE BatchId = @b ORDER BY Seq')
    $done = [System.Collections.Generic.List[string]]::new(); $stop = $null; $state = ''; $n = $items.Count
    try {
        for ($k = 0; $k -lt $n; $k++) {
            $it = $items[$k]; $iid = "$(@($rows | Where-Object { [int]$_.Seq -eq $k + 1 })[0].ItemId)"
            Write-EpsRequestProgress -Step 'Changing Intune objects' -Done $k -Total $n
            Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moving' -Text 'Changing...'
            if (-not $it.ObjectType) { $stop = "$($it.Name): not changed - it is not an Intune object Entra Policy Suite can assign"; Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text 'Not changed: it is not an Intune object Entra Policy Suite can assign'; break }
            $one = Invoke-EpsIntuneMoveOne -ConnectionString $ConnectionString -ObjectId $it.ObjectId -ObjectType $it.ObjectType -ObjectName $it.Name -Expected $it.Expected -Change @{ add = @($add); remove = @($rm); allowNone = [bool]$AllowNone } -Actor $Actor -ActorObjectId $ActorObjectId -Reason $(if ($Reason) { $Reason } else { 'Bulk assign' }) -Confirmation $Confirmation -Log $Log
            if ($one.Status -eq 'Moved') { Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Moved' -Text "Done ($($one.Text))" -ReadBack -SwitchId "$($one.SwitchId)"; $done.Add($it.Name); continue }
            if ($one.Status -eq 'NotChanged') { Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'NotChanged' -Text "Not changed: $($one.Text)" -SwitchId "$($one.SwitchId)"; $stop = "$($it.Name): not changed - $($one.Text)"; break }
            Set-EpsIntuneMoveItem -ConnectionString $ConnectionString -ItemId $iid -Status 'Unconfirmed' -Text "$($one.Text)" -ReadBack -SwitchId "$($one.SwitchId)"
            $stop = "$($it.Name): $($one.Text)"; $state = 'unsure'; break
        }
        Write-EpsRequestProgress -Step 'Changing Intune objects' -Done $n -Total $n
    } catch {
        $e = (("$($_.Exception.Message)") -split "`n")[0]
        try { Complete-EpsIntuneMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status 'Failed' -Moved $done.Count -Text "the batch stopped: $e" } catch { }
        throw
    }
    $line = "$(if ($done.Count) { "Changed and read back: $($done.Count) of $n Intune objects. " })$(if ($stop) { "Stopped at $stop." })".Trim()
    if (-not $line) { $line = 'Nothing changed.' }
    Complete-EpsIntuneMoveBatch -ConnectionString $ConnectionString -BatchId $bid -Status $(if ($stop) { 'Stopped' } else { 'Done' }) -Moved $done.Count -Text $line
    $res = @{ batchId = $bid; changed = $done.Count; total = $n }
    if (-not $stop) { return @{ Result = 'ok'; Text = "$line Each was backed up before its change."; After = $res } }
    if ($done.Count) { return @{ Result = 'partial'; Text = $line; Reason = $stop; After = $res; State = $state } }
    if ($state) { return @{ Result = 'failed'; State = $state; Text = $line; Reason = $stop; After = $res } }
    @{ Result = 'refused'; Reason = $stop; After = $res }
}
