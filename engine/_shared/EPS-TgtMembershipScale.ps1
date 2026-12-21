# MEMBER-SCALE-1 (DESIGN 20.9, owner 2026-12-19: "perf to detect as fast as possible is crucial for security and intune chg and depl. eps assigned member" /
# "no limits" / "you cannot have 1000000 users in memory"): the members of the EPS-assigned groups for any number of people and devices. ENGINE only, used only
# where Test-EpsScaleOut -Job Membership says so; the functions of EPS-TgtSync.ps1 and EPS-TgtMembership.ps1 ask it and hand over to the ones here.
#
#   1. the stored member lists, whole and without an end: the change links (Invoke-EpsTgtGroupDeltaScaled) and one full read a day (Read-EpsTgtMemberList)
#   2. who must be in: the fingerprints and answers of EPS-TgtJudge.ps1, joined with the lists in SQL (Find-EpsTgtDifferences)
#   3. one decision per group on the totals of the run (Get-EpsTgtScalePlans) - today's rules, no new one
#   4. the writes in slices that can be taken up again (Invoke-EpsTgtScaleWrites), through today's writer
#   5. the runs: everybody (Invoke-EpsTgtMembershipScaled), the people in the queue (Invoke-EpsTgtQueueFillScaled), the check for changes (Invoke-EpsTgtChangeCheck)
#
# A member row of the new road carries SeenAtUtc 9999-12-31: "kept up by the change link", never older than its group.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'EPS-TgtJudge.ps1')

$script:EpsTgtScaleSlice = 2000          # members written before the next look at the queue, the brake and the journal
$script:EpsTgtScaleLiveMax = 5000        # up to this many people in the queue each one is read live by id; more = the change links are read and the stored values judged
# a 5-minute check writes at most this much itself; more goes to the membership job, so that new tags never wait for it. 1,000 people = what is read by id in one go (about 100 calls) and written with
# about 50 more: well under a minute at Microsoft's usual pace. The minute is for a slow Microsoft or many groups: after it no new slice is begun. (0 = no end)
$script:EpsTgtCheckPeople = 1000; $script:EpsTgtCheckSeconds = 60; $script:EpsTgtHandState = 'tgtChange.handover'; $script:EpsTgtHandAgainSeconds = 600
$script:EpsTgtScaleListHours = 24        # the daily full read of a group's members
$script:EpsTgtScaleKept = "CONVERT(DATETIME2, '9999-12-31')"
$script:EpsTgtScaleDirect = 999          # a group up to this size is read whole before a write (one call); a larger one is counted (one call)

function Invoke-EpsTgtLocked {
    # ENGINE. -Body while this process alone holds -Name in the database; the lock goes with the connection, also when the process dies. -Wait 0: busy = $null at once
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [int]$Wait = 3600, [Parameter(Mandatory)][scriptblock]$Body)
    $epsLkConn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $epsLkConn
        $epsLkCmd = $epsLkConn.CreateCommand(); $epsLkCmd.CommandTimeout = $Wait + 60; $epsLkCmd.CommandText = "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = @n, @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = @t; SELECT @r"
        [void]$epsLkCmd.Parameters.AddWithValue('@n', $Name); [void]$epsLkCmd.Parameters.AddWithValue('@t', $Wait * 1000)
        if ([int]$epsLkCmd.ExecuteScalar() -lt 0) { return $null }
        & $Body
    } finally { $epsLkConn.Dispose() }
}

# ---- 1. the stored member lists ----------------------------------------------------------------------------------------------------------
function ConvertTo-EpsTgtScaleType { param([string]$ODataType) switch -Wildcard ($ODataType) { '*user' { 'user' } '*device' { 'device' } '*group' { 'group' } '' { 'user' } default { 'other' } } }

function Add-EpsTgtStageRows {
    # SQL. One page of member rows (@{ g; m; t; x = gone }) -> the staging table, in the order they came
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][long]$From, [object[]]$Rows = @())
    for ($i = 0; $i -lt $Rows.Count; $i += 5000) {
        $part = @($Rows[$i..([math]::Min($Rows.Count, $i + 5000) - 1)])
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ r = $RunId; n = $From + $i; j = (ConvertTo-Json -InputObject $part -Compress) } -Query @'
INSERT INTO eps.TgtMemberStage (RunId, RowNo, GroupObjectId, MemberId, MemberType, Gone)
SELECT @r, @n + CONVERT(BIGINT, a.[key]), x.g, x.m, LEFT(x.t, 10), x.x FROM OPENJSON(@j) a CROSS APPLY OPENJSON(a.value) WITH (g UNIQUEIDENTIFIER, m UNIQUEIDENTIFIER, t NVARCHAR(20), x BIT) x WHERE x.m IS NOT NULL;
'@)
    }
}

function Save-EpsTgtStagedMembers {
    <# SQL, ONE transaction. The staged rows of -RunId -> the stored lists of -Groups (@{ g; mode = whole | change | gone; count = $null | n }). whole: the list becomes
       exactly what was staged. Only rows that really differ are touched, so what EPS wrote itself changes nothing here. Who was put in or taken out by
       somebody else - in a group EPS fills, whose list was whole before - goes to the queue of the fill. -> @{ In; Out; Queued } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][object[]]$Groups, $StartedUtc, [switch]$NoQueue)
    $c = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 3600 -Parameters @{ r = $RunId; j = (ConvertTo-Json -InputObject @($Groups) -Compress); s = $(if ($StartedUtc) { $StartedUtc } else { [datetime]::UtcNow }); q = [int](-not $NoQueue) } -Query @"
SET NOCOUNT ON; SET XACT_ABORT ON;
SELECT x.g AS G, x.mode AS Mode, x.[count] AS N INTO #g FROM OPENJSON(@j) WITH (g UNIQUEIDENTIFIER, mode NVARCHAR(10), [count] INT) x;
CREATE UNIQUE CLUSTERED INDEX ix ON #g (G);
SELECT G, M, T, Gone INTO #m FROM (SELECT s.GroupObjectId AS G, s.MemberId AS M, s.MemberType AS T, s.Gone, ROW_NUMBER() OVER (PARTITION BY s.GroupObjectId, s.MemberId ORDER BY s.RowNo DESC) AS n FROM eps.TgtMemberStage s WHERE s.RunId = @r) x WHERE n = 1;
CREATE UNIQUE CLUSTERED INDEX ix ON #m (G, M);
CREATE TABLE #t (G UNIQUEIDENTIFIER NOT NULL, M UNIQUEIDENTIFIER NOT NULL, T NVARCHAR(10) NOT NULL, I BIT NOT NULL);
SELECT g.G INTO #was FROM #g g JOIN eps.TgtMemberList l ON l.GroupObjectId = g.G AND l.ReadAtUtc IS NOT NULL;
BEGIN TRAN;
DELETE m OUTPUT DELETED.GroupObjectId, DELETED.MemberId, DELETED.MemberType, 0 INTO #t FROM eps.TgtMemberSnap m JOIN #m s ON s.G = m.GroupObjectId AND s.M = m.MemberId AND s.Gone = 1;
-- a whole list: who is not in it goes - but not somebody a change link brought in while this list was being read
DELETE m OUTPUT DELETED.GroupObjectId, DELETED.MemberId, DELETED.MemberType, 0 INTO #t FROM eps.TgtMemberSnap m JOIN #g g ON g.G = m.GroupObjectId AND g.Mode = N'whole'
WHERE NOT EXISTS (SELECT 1 FROM #m s WHERE s.G = m.GroupObjectId AND s.M = m.MemberId) AND NOT EXISTS (SELECT 1 FROM eps.TgtFillQueue q WHERE q.ObjectId = m.MemberId AND q.QueuedAtUtc >= @s);
DELETE m FROM eps.TgtMemberSnap m JOIN #g g ON g.G = m.GroupObjectId AND g.Mode = N'gone';
INSERT INTO eps.TgtMemberSnap (GroupObjectId, MemberId, DisplayName, MemberType, SeenAtUtc) OUTPUT INSERTED.GroupObjectId, INSERTED.MemberId, INSERTED.MemberType, 1 INTO #t
SELECT s.G, s.M, LEFT(COALESCE(o.DisplayName, n.DisplayName), 400), s.T, $($script:EpsTgtScaleKept) FROM #m s JOIN eps.TgtGroupSnap gs ON gs.ObjectId = s.G LEFT JOIN eps.TgtObject o ON o.ObjectId = s.M LEFT JOIN eps.TgtGroupSnap n ON n.ObjectId = s.M
WHERE s.Gone = 0 AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = s.G AND m.MemberId = s.M)
  AND (@s IS NULL OR NOT EXISTS (SELECT 1 FROM #g w WHERE w.G = s.G AND w.Mode = N'whole') OR NOT EXISTS (SELECT 1 FROM eps.TgtFillQueue q WHERE q.ObjectId = s.M AND q.QueuedAtUtc >= @s));
UPDATE m SET SeenAtUtc = $($script:EpsTgtScaleKept) FROM eps.TgtMemberSnap m JOIN #g g ON g.G = m.GroupObjectId AND g.Mode = N'whole' WHERE m.SeenAtUtc < $($script:EpsTgtScaleKept);
-- the count shown: given by the caller for a group with a group inside it, else the length of the list
UPDATE gs SET MemberCount = COALESCE(g.N, (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.G)) FROM eps.TgtGroupSnap gs JOIN #g g ON g.G = gs.ObjectId
WHERE g.Mode <> N'gone' AND (g.N IS NOT NULL OR EXISTS (SELECT 1 FROM eps.TgtMemberList l WHERE l.GroupObjectId = g.G AND l.ReadAtUtc IS NOT NULL) OR g.Mode = N'whole');
DELETE gs FROM eps.TgtGroupSnap gs JOIN #g g ON g.G = gs.ObjectId AND g.Mode = N'gone';
DELETE l FROM eps.TgtMemberList l JOIN #g g ON g.G = l.GroupObjectId AND g.Mode = N'gone';
UPDATE l SET ReadAtUtc = SYSUTCDATETIME(), Error = NULL FROM eps.TgtMemberList l JOIN #g g ON g.G = l.GroupObjectId AND g.Mode = N'whole';
INSERT INTO eps.TgtMemberList (GroupObjectId, ReadAtUtc) SELECT g.G, SYSUTCDATETIME() FROM #g g WHERE g.Mode = N'whole' AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberList l WHERE l.GroupObjectId = g.G);
DECLARE @in INT = (SELECT COUNT(*) FROM #t WHERE I = 1), @out INT = (SELECT COUNT(*) FROM #t WHERE I = 0), @qn INT = 0;
IF @q = 1
BEGIN
    SELECT t.M, MAX(t.T) AS T INTO #q FROM #t t JOIN #was w ON w.G = t.G JOIN eps.TgtGroupSnap gs ON gs.ObjectId = t.G AND gs.GroupType = N'Assigned' AND gs.Unmanaged = 0 WHERE t.T IN (N'user', N'device') GROUP BY t.M;
    UPDATE f SET QueuedAtUtc = SYSUTCDATETIME(), Source = N'member' FROM eps.TgtFillQueue f JOIN #q q ON q.M = f.ObjectId;
    INSERT INTO eps.TgtFillQueue (ObjectId, ObjectType, Source) SELECT q.M, q.T, N'member' FROM #q q WHERE NOT EXISTS (SELECT 1 FROM eps.TgtFillQueue f WHERE f.ObjectId = q.M);
    SET @qn = (SELECT COUNT(*) FROM #q);
END
COMMIT;
SELECT CONCAT(@in, '|', @out, '|', @qn);
"@)" -split '\|'
    Clear-EpsTgtStage -ConnectionString $ConnectionString -RunId $RunId
    @{ In = [int]$c[0]; Out = [int]$c[1]; Queued = [int]$c[2] }
}

function Clear-EpsTgtStage {
    # SQL. The staged rows of a read, and what a read that died left (a day old), in slices
    param([Parameter(Mandatory)][string]$ConnectionString, [guid]$RunId)
    do { $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ r = $RunId } -Query 'DELETE TOP (50000) FROM eps.TgtMemberStage WHERE RunId = @r') } while ($n -gt 0)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Query 'DELETE TOP (50000) FROM eps.TgtMemberStage WHERE AddedAtUtc < DATEADD(hour, -24, SYSUTCDATETIME())')
}

function Read-EpsTgtMemberList {
    <# ENGINE. One group's members read whole from Entra, page by page -> the stored list. A read that does not come to its end changes nothing. An empty answer for
       a group that had members counts only when Microsoft's own count says 0 too. Never throws. -> @{ Ok; Members; Calls; Why } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [switch]$Queue)
    $epsMlRun = [guid]::NewGuid(); $epsMlCs = $ConnectionString; $epsMlGid = $GroupObjectId.ToLowerInvariant(); $epsMl = @{ N = 0L; Nested = $false }
    $out = @{ Ok = $false; Members = 0; Calls = 0; Why = '' }
    try {
        $at = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT SYSUTCDATETIME()'
        $rd = Read-EpsGraphPages -Path "groups/$epsMlGid/members?`$select=id&`$top=999" -OnPage {
            param($epsMlRows)
            $l = @(foreach ($m in $epsMlRows) { $t = ConvertTo-EpsTgtScaleType "$($m.'@odata.type')"; if ($t -eq 'group') { $epsMl.Nested = $true }; [ordered]@{ g = $epsMlGid; m = "$($m.id)"; t = $t; x = $false } })
            Add-EpsTgtStageRows -ConnectionString $epsMlCs -RunId $epsMlRun -From $epsMl.N -Rows $l; $epsMl.N += $l.Count
        }
        $out.Calls = $rd.Pages; $out.Members = [int]$epsMl.N; $cnt = $null
        if (-not $epsMl.N -and [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ g = $epsMlGid } -Query 'SELECT COUNT(*) FROM eps.TgtMemberSnap WHERE GroupObjectId = @g') -gt 0) {
            $out.Calls++; if ([int](Invoke-EpsGraph -Path "groups/$epsMlGid/members/`$count" -Eventual) -ne 0) { throw 'the answer was empty, but Microsoft counts members in the group' }
        }
        if ($epsMl.Nested) { $out.Calls++; $cnt = Get-EpsTgtGroupDeltaCount -GroupId $epsMlGid }
        [void](Save-EpsTgtStagedMembers -ConnectionString $ConnectionString -RunId $epsMlRun -Groups @([ordered]@{ g = $epsMlGid; mode = 'whole'; count = $cnt }) -StartedUtc $at -NoQueue:(-not $Queue))
        $out.Ok = $true
    } catch {
        $out.Why = (("$($_.Exception.Message)") -split "`n")[0]
        try { Clear-EpsTgtStage -ConnectionString $ConnectionString -RunId $epsMlRun; [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $epsMlGid; w = $out.Why.Substring(0, [math]::Min(1000, $out.Why.Length)) } -Query 'UPDATE eps.TgtMemberList SET Error = @w WHERE GroupObjectId = @g; IF @@ROWCOUNT = 0 INSERT INTO eps.TgtMemberList (GroupObjectId, Error) VALUES (@g, @w);') } catch { }
    }
    $out
}

$script:EpsTgtGroupDeltaSaltScaled = 'members.v3'   # the lists of this road have no end: every link starts again once when it is switched on, and once when it is switched off
function Invoke-EpsTgtGroupDeltaScaled {
    <# Invoke-EpsTgtGroupDelta on the new road: the same links and batches, but every page goes to the staging table, and a batch is applied in one transaction when its
       last page is there. A list has no end. A page that fails applies nothing and keeps the link. -> the same answer + Queued #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $all = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, Unmanaged FROM eps.TgtGroupSnap ORDER BY ObjectId'); $ids = @($all | ForEach-Object { "$($_.Id)" })
    $managed = [System.Collections.Generic.HashSet[string]]::new([string[]]@($all | Where-Object { -not ($_.Unmanaged -eq $true) } | ForEach-Object { "$($_.Id)" }), [StringComparer]::OrdinalIgnoreCase)
    $epsGdTracked = [System.Collections.Generic.HashSet[string]]::new([string[]]$ids, [StringComparer]::OrdinalIgnoreCase)
    $plan = Get-EpsTgtGroupDeltaBatches -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Resource, DeltaLink, SelectHash, Members FROM eps.TgtDeltaLink WHERE Resource LIKE N'groups:%'") -Ids $ids
    $changed = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $touched = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $failed = 0; $calls = 0; $counted = 0; $applied = 0; $queued = 0; $epsGdCs = $ConnectionString
    foreach ($bt in $plan) {
        $batch = @($bt.Members); $res = "groups:$($bt.N)"
        if (-not @($batch | Where-Object { $epsGdTracked.Contains($_) }).Count) { continue }
        $hash = Get-EpsTgtGroupBatchHash -Members $batch -Salt $script:EpsTgtGroupDeltaSaltScaled
        $first = -not "$($bt.Link)" -or "$($bt.Hash)" -ne $hash -or -not (Test-EpsGraphLinkOnBase -Link "$($bt.Link)")
        $uri = if ($first) { "groups/delta?`$select=members&`$filter=$([uri]::EscapeDataString((@($batch | ForEach-Object { "id eq '$_'" }) -join ' or ')))" } else { "$($bt.Link)" }
        $epsGdRun = [guid]::NewGuid(); $epsGd = @{ N = 0L; Seen = @{} }
        try {
            $at = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT SYSUTCDATETIME()'
            $rd = Read-EpsGraphPages -Path $uri -OnPage {
                param($epsGdRows)
                $l = [System.Collections.Generic.List[object]]::new()
                foreach ($g in $epsGdRows) {
                    $gid = "$($g.id)".ToLowerInvariant(); if (-not $epsGdTracked.Contains($gid)) { continue }
                    if (-not $epsGd.Seen[$gid]) { $epsGd.Seen[$gid] = @{ Gone = $false; Nested = $false; N = 0L } }
                    if ($g.PSObject.Properties['@removed']) { $epsGd.Seen[$gid].Gone = $true; continue }
                    foreach ($m in @($g.'members@delta' | Where-Object { $_ -and $_.id })) { $t = ConvertTo-EpsTgtScaleType "$($m.'@odata.type')"; if ($t -eq 'group') { $epsGd.Seen[$gid].Nested = $true }; $epsGd.Seen[$gid].N++; $l.Add([ordered]@{ g = $gid; m = "$($m.id)"; t = $t; x = [bool]$m.PSObject.Properties['@removed'] }) }
                }
                Add-EpsTgtStageRows -ConnectionString $epsGdCs -RunId $epsGdRun -From $epsGd.N -Rows $l.ToArray(); $epsGd.N += $l.Count
            }
            $calls += $rd.Pages; if (-not $rd.DeltaLink) { throw 'the read ended without a new change link' }
        } catch { $failed++; & $Log 'Warning' "group member delta (batch $($bt.N)): $((("$($_.Exception.Message)") -split "`n")[0]) - nothing applied, its link is kept"; Clear-EpsTgtStage -ConnectionString $ConnectionString -RunId $epsGdRun; continue }
        $inside = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($epsGd.Seen.Keys) -Compress) } -Query "SELECT CONVERT(NVARCHAR(40), g.ObjectId) AS Id, (SELECT COUNT(*) FROM (SELECT TOP (1) 1 AS a FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId AND m.MemberType = N'group') z) AS Nested, (SELECT COUNT(*) FROM (SELECT TOP (1) 1 AS a FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = g.ObjectId) z) AS HasAny FROM eps.TgtGroupSnap g WHERE g.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))")) { if ($x -and $x.Id) { $inside["$($x.Id)".ToLowerInvariant()] = $x } }
        $ops = @(foreach ($gid in @($epsGd.Seen.Keys)) {
            $s = $epsGd.Seen[$gid]; if (-not $inside[$gid]) { continue }
            if ($s.Gone) { [ordered]@{ g = $gid; mode = 'gone'; count = $null }; continue }
            if (-not $first -and -not $s.N) { continue }
            if (-not $first) { [void]$touched.Add($gid); if ($managed.Contains($gid)) { [void]$changed.Add($gid) } }
            $c = $null; if ($s.Nested -or [int]$inside[$gid].Nested) { $calls++; $counted++; $c = Get-EpsTgtGroupDeltaCount -GroupId $gid }
            # a first read that shows nobody in a group that had members is not believed here: the list is read by itself at the next full comparison
            if ($first -and -not $s.N -and [int]$inside[$gid].HasAny) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $gid } -Query 'UPDATE eps.TgtMemberList SET ReadAtUtc = NULL WHERE GroupObjectId = @g'); continue }
            [ordered]@{ g = $gid; mode = $(if ($first) { 'whole' } else { 'change' }); count = $c }
        })
        if ($ops.Count) { $sv = Save-EpsTgtStagedMembers -ConnectionString $ConnectionString -RunId $epsGdRun -Groups $ops -StartedUtc $at; $applied += $ops.Count; $queued += $sv.Queued } else { Clear-EpsTgtStage -ConnectionString $ConnectionString -RunId $epsGdRun }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $res; l = $rd.DeltaLink; h = $hash; f = [bool]$first; m = (ConvertTo-Json -InputObject @($batch) -Compress) } -Query @'
UPDATE eps.TgtDeltaLink SET DeltaLink = @l, SelectHash = @h, Members = @m, LastDeltaUtc = SYSUTCDATETIME(), LastFullUtc = CASE WHEN @f = 1 THEN SYSUTCDATETIME() ELSE LastFullUtc END, LastResult = 'ok', UpdatedAtUtc = SYSUTCDATETIME() WHERE Resource = @r;
IF @@ROWCOUNT = 0 INSERT INTO eps.TgtDeltaLink (Resource, DeltaLink, SelectHash, Members, LastDeltaUtc, LastFullUtc, LastResult) VALUES (@r, @l, @h, @m, SYSUTCDATETIME(), SYSUTCDATETIME(), 'ok');
'@)
    }
    if ($touched.Count) {
        # a group inside another one changed: the outer group's count is read again
        foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($touched) -Compress) } -Query "SELECT DISTINCT CONVERT(NVARCHAR(40), GroupObjectId) AS G FROM eps.TgtMemberSnap WHERE MemberType = N'group' AND MemberId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))")) {
            if (-not $x -or -not $x.G -or $touched.Contains("$($x.G)")) { continue }; $calls++; $counted++; $c = Get-EpsTgtGroupDeltaCount -GroupId "$($x.G)"
            if ($null -ne $c) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = "$($x.G)"; c = [int]$c } -Query 'UPDATE eps.TgtGroupSnap SET MemberCount = @c WHERE ObjectId = @g') }
        }
    }
    & $Log 'Info' "group member delta: $($ids.Count) group(s) in $(@($plan).Count) batch(es), $($changed.Count) managed with member changes, $applied written to the stored lists, $queued person(s) or device(s) to judge, $counted counted again ($calls Graph call(s))$(if ($failed) { "; $failed batch(es) kept their link" })"
    @{ Groups = $ids.Count; Changed = @($changed); FailedBatches = $failed; Batches = @($plan); Calls = $calls; Counted = $counted; Applied = $applied; Queued = $queued }
}

# ---- 2. who must be in ---------------------------------------------------------------------------------------------------------------------
function Get-EpsTgtScaleRules {
    <# The rules of every managed group as they are NOW, built by the functions of today: M = who EPS puts in (a ring takes its lower rings' rules in; Get-EpsTgtGroupFilter), E = the number
       shown as expected (Get-EpsTgtGroupScopeBasis with a rule a person set here). Both go in one set, so both answers come from one judging.
       -> @{ Set; M = @{ group id = @(rule keys) }; E = @{ group id = @{ Key; Why; Types } } } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Content)
    if (-not $Content) { $Content = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, DisplayName, DefinitionId, PackageId, GroupType, Lifecycle, Target, MembershipRule, AdoptedBy FROM eps.TgtGroupSnap WHERE Unmanaged = 0' | Where-Object { $_ -and $_.Id })
    $own = Get-EpsTgtOwnRules -ConnectionString $ConnectionString; $cache = @{}; $fe = @{}; $rules = [System.Collections.Generic.List[object]]::new(); $mine = @{}; $e = @{}
    $dyn = @{}; $dynE = @{}; foreach ($r in $rows) { if ("$($r.GroupType)" -eq 'Dynamic' -and $r.DefinitionId -is [string]) { $dynE["$($r.DefinitionId)"] = "$($r.MembershipRule)"; if ($r.AdoptedBy -isnot [string]) { $dyn["$($r.DefinitionId)"] = $(if ($r.MembershipRule -is [string]) { "$($r.MembershipRule)" }) } } }
    foreach ($r in $rows) {
        $gid = "$($r.Id)".ToLowerInvariant(); $def = if ($r.DefinitionId -is [string]) { $Content.Definitions["$($r.DefinitionId)"] }
        $types = switch ("$($def.target)") { 'Device' { @('device') } 'Both' { @('user', 'device') } default { @('user') } }
        if ($r.AdoptedBy -isnot [string] -and $def) {
            $f = Get-EpsTgtGroupFilter -Definition $def -Content $Content -Rule $(if ($r.MembershipRule -is [string]) { "$($r.MembershipRule)" }) -TwinRule "$($dyn["$($r.DefinitionId)"])" -Cache $cache
            if ($f.Ready -and $f.Filter) { $x = @{ Filter = $f.Filter; Types = $types }; $rules.Add($x); $mine[$gid] = $x }
        }
        $q = @{ Rule = $null; Why = 'no definition'; Types = $types; NoFilter = $false }
        if ($def) {
            $basis = Use-EpsTgtOwnRule -Basis (Get-EpsTgtGroupScopeBasis -Definition $def -Content $Content -Rule "$($r.MembershipRule)" -TwinRule "$($dynE["$($r.DefinitionId)"])") -Own $own -Name "$($r.DisplayName)" -GroupType "$($r.GroupType)" -LiveRule "$($r.MembershipRule)" -Lifecycle "$($def.lifecycle)"
            $k = if ($basis.Rule) { "rule|$($basis.Rule)" } else { "$($def.id)|$($basis.Stage)" }
            if (-not $fe.ContainsKey($k)) { $fe[$k] = if ($basis.Rule) { try { ConvertFrom-EpsTgtRule -Rule $basis.Rule } catch { 'the group''s live rule cannot be read' } } elseif (-not $basis.Stage) { 'the pilot stage of the group cannot be told from its rule' } else { try { New-EpsTgtFilter -Definition $def -Stage $basis.Stage -Content $Content } catch { $null } } }
            if ($fe[$k] -is [string]) { $q.Why = $fe[$k] } elseif (-not $fe[$k]) { $q.Why = 'the definition has no filter (nobody is expected by attributes)'; $q.NoFilter = $true } else { $q.Rule = @{ Filter = $fe[$k]; Types = $types }; $rules.Add($q.Rule); $q.Why = '' }
        }
        $e[$gid] = $q
    }
    $set = Get-EpsTgtJudgeSet -Rules $rules.ToArray(); $m = @{}
    foreach ($rs in @($rows | Where-Object { $_.AdoptedBy -isnot [string] } | Group-Object { "$(Get-EpsTgtRingKey @{ Name = "$($_.DisplayName)"; PackageId = "$($_.PackageId)" })|$($_.GroupType)" })) {
        $cum = [System.Collections.Generic.List[string]]::new()
        foreach ($r in @($rs.Group | Sort-Object { Get-EpsTgtRing "$($_.Lifecycle)" })) { $gid = "$($r.Id)".ToLowerInvariant(); if ($mine[$gid] -and -not $cum.Contains($mine[$gid].Key)) { $cum.Add($mine[$gid].Key) }; $m[$gid] = $cum.ToArray() }
    }
    @{ Set = $set; M = $m; E = $e }
}

function Update-EpsTgtJudgement {
    <# Everything the comparison needs, as of now: the rules, everybody's fingerprint, the answers, and which rules each group counts. One process at a time. Throws when it
       is not whole: then nothing is compared. -> @{ Rules; People; Judged; Seconds } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Content)
    $epsJmCs = $ConnectionString; $epsJmContent = $Content
    $r = Invoke-EpsTgtLocked -ConnectionString $ConnectionString -Name 'eps:tgt-judge' -Body {
        $sw = [System.Diagnostics.Stopwatch]::StartNew(); $ru = Get-EpsTgtScaleRules -ConnectionString $epsJmCs -Content $epsJmContent
        $fp = Update-EpsTgtFingerprints -ConnectionString $epsJmCs -Set $ru.Set; $vd = Update-EpsTgtVerdicts -ConnectionString $epsJmCs -Set $ru.Set
        $w = @(foreach ($g in $ru.M.Keys) { foreach ($k in $ru.M[$g]) { [ordered]@{ k = 'M'; g = $g; f = $k } } }) + @(foreach ($g in $ru.E.Keys) { if ($ru.E[$g].Rule) { [ordered]@{ k = 'E'; g = $g; f = $ru.E[$g].Rule.Key } } })
        [void](Invoke-EpsSql -ConnectionString $epsJmCs -NonQuery -Timeout 600 -Parameters @{ j = (ConvertTo-Json -InputObject $w -Compress) } -Query @'
SET XACT_ABORT ON;
SELECT DISTINCT x.k, x.g, CONVERT(BINARY(16), x.f, 2) AS f INTO #w FROM OPENJSON(@j) WITH (k CHAR(1), g UNIQUEIDENTIFIER, f NVARCHAR(32)) x;
BEGIN TRAN;
DELETE t FROM eps.TgtWant t WHERE NOT EXISTS (SELECT 1 FROM #w w WHERE w.k = t.Kind AND w.g = t.GroupObjectId AND w.f = t.FilterId);
INSERT INTO eps.TgtWant (Kind, GroupObjectId, FilterId) SELECT w.k, w.g, w.f FROM #w w WHERE NOT EXISTS (SELECT 1 FROM eps.TgtWant t WHERE t.Kind = w.k AND t.GroupObjectId = w.g AND t.FilterId = w.f);
COMMIT;
'@)
        @{ Rules = $ru; People = $fp.People; Judged = $vd.Judged; Asked = $vd.Asked; Seconds = $sw.Elapsed.TotalSeconds }
    }
    if (-not $r) { throw 'another process is still working out who belongs where - this run waits for the next slot' }
    $r
}

function Find-EpsTgtDifferences {
    <# SQL. -Groups (@{ g; w = write; e = AutoEnforce; x = exclude }): who must come in, who must go. The differences to write go to eps.TgtMemberWork under -RunId; a row an earlier
       run had sent keeps that mark. -Queue: only the people of eps.TgtFillTaken of this run that were read whole. Answer rows per group: @{ G; K; T; N; I }
       with K = A / R (to write, by type), M / X / O (not written: missing, not expected and not ours, not expected but ours), C (cannot be
       judged), E (expected), L (in the list), and up to -Keep ids of A, R, M and X (an i in front). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][object[]]$Groups, [object[]]$Picks = @(), [switch]$Queue, [int]$Keep = 1000)
    $people = if ($Queue) { "eps.TgtFillTaken p JOIN eps.TgtJudge j ON j.ObjectId = p.ObjectId AND p.RunId = @run AND p.Ready = 1" } else { 'eps.TgtJudge j' }
    $seen = if ($Queue) { 'p.QueuedAtUtc' } else { 'CONVERT(DATETIME2, NULL)' }
    $members = if ($Queue) { 'eps.TgtFillTaken p JOIN eps.TgtMemberSnap m ON m.MemberId = p.ObjectId AND p.RunId = @run AND p.Ready = 1' } else { 'eps.TgtMemberSnap m' }
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout 3600 -Parameters @{ run = $RunId; g = (ConvertTo-Json -InputObject $Groups -Compress); pk = (ConvertTo-Json -InputObject $Picks -Compress); keep = $Keep } -Query @"
SET NOCOUNT ON; SET XACT_ABORT ON;
SELECT x.g AS G, x.w AS W, x.e AS E, x.x AS X INTO #g FROM OPENJSON(@g) WITH (g UNIQUEIDENTIFIER, w BIT, e BIT, x BIT) x; CREATE UNIQUE CLUSTERED INDEX ix ON #g (G);
SELECT x.g AS G, x.m AS M INTO #p FROM OPENJSON(@pk) WITH (g UNIQUEIDENTIFIER, m UNIQUEIDENTIFIER) x;
SELECT w.GroupObjectId AS G, v.Sig, MIN(v.Verdict) AS V INTO #w FROM #g g JOIN eps.TgtWant w ON w.Kind = 'M' AND w.GroupObjectId = g.G JOIN eps.TgtVerdict v ON v.FilterId = w.FilterId GROUP BY w.GroupObjectId, v.Sig;
CREATE UNIQUE CLUSTERED INDEX ix ON #w (G, Sig); CREATE INDEX ix2 ON #w (Sig, G) INCLUDE (V);
CREATE TABLE #d (G UNIQUEIDENTIFIER NOT NULL, K CHAR(1) NOT NULL, M UNIQUEIDENTIFIER NOT NULL, T NVARCHAR(10) NOT NULL, O BIT NOT NULL, S DATETIME2 NULL, PRIMARY KEY (G, K, M));
INSERT INTO #d SELECT w.G, 'A', j.ObjectId, j.ObjectType, 0, $seen FROM $people JOIN #w w ON w.Sig = j.Sig AND w.V = 1 WHERE NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = w.G AND m.MemberId = j.ObjectId);
INSERT INTO #d SELECT m.GroupObjectId, 'R', m.MemberId, m.MemberType, CASE WHEN l.Action = N'Add' AND NOT EXISTS (SELECT 1 FROM #p k WHERE k.G = m.GroupObjectId AND k.M = m.MemberId) THEN 1 ELSE 0 END, $seen
FROM $members JOIN #g g ON g.G = m.GroupObjectId LEFT JOIN eps.TgtJudge j ON j.ObjectId = m.MemberId LEFT JOIN #w w ON w.G = m.GroupObjectId AND w.Sig = j.Sig
OUTER APPLY (SELECT TOP (1) c.Action FROM eps.GroupMemberChange c WHERE c.GroupObjectId = m.GroupObjectId AND c.MemberId = m.MemberId AND c.Status = N'Applied' AND c.Mode = N'Live' ORDER BY c.ChangeId DESC) l
WHERE w.Sig IS NULL;
-- what is written: everybody who must come in; out: in AutoEnforce everybody but a group inside, else only whom EPS put in
SELECT d.*, g.X, CASE WHEN g.W = 1 AND (d.K = 'A' OR (g.E = 1 AND d.T <> N'group') OR (g.E = 0 AND d.O = 1)) THEN 1 ELSE 0 END AS W INTO #e FROM #d d JOIN #g g ON g.G = d.G; CREATE UNIQUE CLUSTERED INDEX ix ON #e (G, K, M);
UPDATE t SET RunId = @run, Excl = e.X, Own = e.O, MemberType = e.T, SeenAtUtc = COALESCE(e.S, t.SeenAtUtc) FROM eps.TgtMemberWork t JOIN #e e ON e.G = t.GroupObjectId AND e.K = t.Action AND e.M = t.MemberId AND e.W = 1;
INSERT INTO eps.TgtMemberWork (GroupObjectId, Action, MemberId, MemberType, RunId, State, Excl, Own, SeenAtUtc) SELECT e.G, e.K, e.M, e.T, @run, 0, e.X, e.O, e.S FROM #e e WHERE e.W = 1 AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberWork t WHERE t.GroupObjectId = e.G AND t.Action = e.K AND t.MemberId = e.M);
SELECT CONVERT(NVARCHAR(40), e.G) AS G, CASE WHEN e.W = 1 THEN e.K WHEN e.K = 'A' THEN 'M' WHEN e.O = 1 THEN 'O' ELSE 'X' END AS K, e.T, COUNT(*) AS N, CONVERT(NVARCHAR(40), NULL) AS I FROM #e e GROUP BY e.G, CASE WHEN e.W = 1 THEN e.K WHEN e.K = 'A' THEN 'M' WHEN e.O = 1 THEN 'O' ELSE 'X' END, e.T
UNION ALL SELECT CONVERT(NVARCHAR(40), x.G), CONCAT('i', x.K), x.T, 0, CONVERT(NVARCHAR(40), x.M) FROM (SELECT e.G, CASE WHEN e.W = 1 THEN e.K WHEN e.K = 'A' THEN 'M' ELSE 'X' END AS K, e.T, e.M, ROW_NUMBER() OVER (PARTITION BY e.G, e.W, e.K ORDER BY e.M) AS n FROM #e e) x WHERE x.n <= @keep
UNION ALL SELECT CONVERT(NVARCHAR(40), w.G), CASE WHEN w.V = 2 THEN 'C' ELSE 'E' END, N'', COUNT(*), NULL FROM $people JOIN #w w ON w.Sig = j.Sig GROUP BY w.G, w.V
UNION ALL SELECT CONVERT(NVARCHAR(40), m.GroupObjectId), 'L', m.MemberType, COUNT(*), NULL FROM eps.TgtMemberSnap m JOIN #g g ON g.G = m.GroupObjectId $(if ($Queue) { 'WHERE EXISTS (SELECT 1 FROM #d d WHERE d.G = m.GroupObjectId)' }) GROUP BY m.GroupObjectId, m.MemberType;
"@ | Where-Object { $_ -and $_.G })
}

# ---- 3. one decision per group, on the totals of the run -----------------------------------------------------------------------------------
function Get-EpsTgtScalePlans {
    <# The group decisions of Get-EpsTgtPlan on counts instead of lists: the same rules in the same order, through the same functions (Test-EpsTgtGroupStop,
       Select-EpsTgtBreakGlassSafe, Test-EpsTgtGroupInUse). Test-EpsTgtMembersScale holds both against each other.
       -Found: Find-EpsTgtDifferences' rows by group. -Bg: the rows to do that concern a break-glass account (@{ G; K; I }). -Lists: the groups whose stored list is
       whole. -PendingOut: removals another part of this run still has to write, by group. -> the plans in ring order: Adds / Removes hold the first ids only, AddN / RemN
       the numbers; DropAdds, DropRemoves and DropIds say what the caller takes off the list of writes #>
    param([Parameter(Mandatory)][hashtable]$Snapshot, [Parameter(Mandatory)][hashtable]$Found, [hashtable]$Bg = @{}, [hashtable]$Lists = @{}, [hashtable]$PendingOut = @{}, $Settings = $script:EpsTgtDefaults)
    $plans = [System.Collections.Generic.List[object]]::new()
    foreach ($set in @(@($Snapshot.Groups | Where-Object { $_ -and $null -eq $_.ListFill }) | Group-Object { Get-EpsTgtRingKey $_ })) {
        $blocked = @{}; $carried = @{}
        foreach ($g in @($set.Group | Sort-Object { Get-EpsTgtRing "$($_.Lifecycle)" }, { "$($_.GroupType)" })) {
            $gt = "$($g.GroupType)"; $gid = "$($g.ObjectId)"; $f = @($Found[$gid]); if (-not $carried[$gt]) { $carried[$gt] = @{ Adds = 0; Removes = 0 } }
            $n = { param($k) $c0 = 0; foreach ($x in $f) { if ($x -and "$($x.K)" -eq $k) { $c0 += [int]$x.N } }; $c0 }
            $idl = { param($k) foreach ($x in $f) { if ($x -and "$($x.K)" -eq $k) { @{ Id = "$($x.I)".ToLowerInvariant(); Type = "$($x.T)" } } } }
            $p = [ordered]@{ GroupObjectId = $gid; Name = "$($g.Name)"; PackageId = "$($g.PackageId)"; DefinitionId = "$($g.DefinitionId)"; RingKey = $set.Name; Ring = (Get-EpsTgtRing "$($g.Lifecycle)"); Lifecycle = "$($g.Lifecycle)"; GroupType = $gt
                Mode = $(if ("$($g.Mode)" -in $script:EpsTgtModes) { "$($g.Mode)" } else { 'Manual' }); Role = $(if ("$($g.Role)" -eq 'Exclude' -or @($g.Links | Where-Object { $_ -and "$($_.Role)" -eq 'Exclude' }).Count) { 'Exclude' } else { 'Include' })
                BreakGlass = [bool]$g.IsBreakGlass; HeldByStop = $false; Protected = @(); ProtectedN = 0; StopKind = ''; HeldRemoves = @(); RaiseStop = $false; Anomalies = @(); ListFill = $false; HandAdded = @(); HandRemoved = @()
                Linked = [bool]@($g.Links).Where({ $_ }).Count; ExpectedCount = (& $n 'E'); ActualCount = (& $n 'L'); InUse = (Test-EpsTgtGroupInUse -Group $g)
                AddN = (& $n 'A'); RemN = (& $n 'R'); HeldN = 0; MissN = (& $n 'M'); UnmN = (& $n 'X'); AccN = 0
                Adds = @(& $idl 'iA'); Removes = @(& $idl 'iR'); Unmanaged = @(& $idl 'iX'); Accepted = @(); Missing = @(& $idl 'iM'); Undecided = (& $n 'C'); Status = 'ok'; Reasons = [System.Collections.Generic.List[string]]::new(); Stop = $null
                DropAdds = $false; DropRemoves = $false; DropIds = [System.Collections.Generic.List[object]]::new(); PickBlocked = $blocked.ContainsKey($gt); PickInScope = @() }
            $end = { param($status, $why, $blocks) $p.Status = $status; if ($why) { $p.Reasons.Add($why) }; if ($blocks) { $blocked[$gt] = $blocks }; if ($status -notin 'ok', 'nochange') { $p.DropAdds = $true; $p.DropRemoves = $true }; $plans.Add($p) }
            $blank = { $p.MissN = 0; $p.UnmN = 0; $p.Missing = @(); $p.Unmanaged = @() }   # nothing is said about who belongs in a group that cannot be judged
            if (-not $g.FilterReady -or (Test-EpsTgtNoFilterAuto -Group $g)) { . $blank; . $end 'unavailable' "fail closed: $(if (-not $g.FilterReady) { $g.FilterWhy } else { $script:EpsTgtNoFilterWhy }) - nothing is written to this group or to the higher rings" "ring $($p.Ring) ($($p.Name)) could not be evaluated"; continue }
            if ($gt -eq 'Assigned' -and -not $Lists[$gid]) { . $blank; . $end 'unavailable' 'its members could not be read whole yet - nothing is written to this group or to the higher rings; tried again at the next run' "ring $($p.Ring) ($($p.Name)): its members were not read"; continue }
            if ($p.Undecided) { $p.Reasons.Add("$($p.Undecided) object(s) could not be evaluated (a value the rule reads is not available) - left as they are: not added, not removed") }
            if ($p.Mode -eq 'AutoAllowManual' -and $gt -eq 'Assigned') { $p.AccN = $p.UnmN; $p.Accepted = $p.Unmanaged; $p.UnmN = 0; $p.Unmanaged = @() }
            if ($gt -ne 'Assigned') { $p.UnmN += (& $n 'O'); . $end 'report' 'an Entra dynamic group is Entra''s: expected members are shown for information, never written' $null; continue }
            $types = @(foreach ($x in $f) { if ($x -and "$($x.K)" -in 'A', 'R', 'M', 'X', 'O', 'L' -and "$($x.T)" -in 'user', 'device') { "$($x.T)" } })
            if (@($g.Links | Where-Object { "$($_.Kind)" -eq 'CA' }).Count -and @($types | Select-Object -Unique).Count -gt 1) { . $end 'refused' 'users and devices in one group linked to Conditional Access - refused' "ring $($p.Ring) was refused"; continue }
            if ($p.Mode -eq 'Manual') { $p.UnmN += (& $n 'O'); . $end 'report' 'Manual: people own the members, EPS only reports' $null; continue }
            $ro = if ($g.RoleAssignable) { 'a role-assignable group' } elseif ($g.RestrictedAu) { 'a group in a restricted administrative unit' } elseif ($g.PimManaged) { 'a group another product (PIM) manages' }
            if ($ro) { if ($p.Mode -eq 'AutoEnforce') { $p.UnmN = 0; foreach ($x in $f) { if ($x -and "$($x.K)" -in 'X', 'O' -and "$($x.T)" -eq 'group') { $p.UnmN += [int]$x.N } }; $p.Unmanaged = @($p.Unmanaged | Where-Object { $_.Type -eq 'group' }) }; . $end 'readonly' "$ro is read-only for the membership engine" $null; continue }
            if (-not $Snapshot.ContainsKey('BreakGlassIds')) { . $end 'unavailable' 'fail closed: the break-glass accounts were not read - nothing is written to this group or to the higher rings' "ring $($p.Ring) ($($p.Name)): the break-glass accounts were not read"; continue }
            # a break-glass account is never taken out of an exclusion, never put into an include group; an account that cannot be found holds every removal there
            $mine = @($Bg[$gid] | Where-Object { $_ }); $unres = @(@($Snapshot.BreakGlassIds) | Where-Object { "$_" -like '*unresolved:*' }).Count
            $allOut = $unres -and ($p.Role -eq 'Exclude' -or $p.BreakGlass) -and $p.RemN
            $ba = @($mine | Where-Object { "$($_.K)" -eq 'A' } | ForEach-Object { @{ Id = "$($_.I)".ToLowerInvariant() } }); $br = @($mine | Where-Object { "$($_.K)" -eq 'R' } | ForEach-Object { @{ Id = "$($_.I)".ToLowerInvariant() } })
            if ($allOut) { $br = @(@{ Id = "$(@($p.Removes)[0].Id)" }) }   # one for the words; all of them are held
            if ($ba.Count + $br.Count) {
                $kept = @((Select-EpsTgtBreakGlassSafe -Adds $ba -Removes $br -Role $p.Role -IsBreakGlassGroup $p.BreakGlass -BreakGlassIds $Snapshot.BreakGlassIds -HasIncludeLink ([bool]@($g.Links | Where-Object { $_ -and "$($_.Role)" -eq 'Include' }).Count)).Kept)
                if ($kept.Count) {
                    $p.Protected = $kept; $cut = 0
                    foreach ($k in $kept) { if ("$($k.Action)" -eq 'Add') { $p.DropIds.Add(@{ K = 'A'; I = "$($k.Id)" }); $p.AddN--; $cut++ } elseif (-not $allOut) { $p.DropIds.Add(@{ K = 'R'; I = "$($k.Id)" }); $p.RemN--; $cut++ } }
                    if ($allOut) { $cut += $p.RemN; $p.RemN = 0; $p.Removes = @(); $p.DropRemoves = $true }
                    $p.ProtectedN = $cut; $gone = @($kept | ForEach-Object { "$($_.Id)" }); $p.Adds = @($p.Adds | Where-Object { $gone -notcontains $_.Id }); $p.Removes = @($p.Removes | Where-Object { $gone -notcontains $_.Id })
                    $p.Reasons.Add("break-glass: $cut change(s) left out - $(@($kept | ForEach-Object { $_.Why } | Select-Object -Unique) -join '; ')")
                }
            }
            if ($blocked.ContainsKey($gt)) { . $end 'blocked' "blocked: $($blocked[$gt]) - a higher ring waits for its lower rings" $null; continue }
            if (-not ($p.AddN + $p.RemN)) { $p.Status = 'nochange' }
            $os = $Snapshot.OpenStops; $heldRem = $false
            if ($os -and $p.InUse -and @($os.Groups) -contains $gid.ToLowerInvariant()) {
                if ($p.BreakGlass -or "$(if ($os.Kinds) { $os.Kinds[$gid.ToLowerInvariant()] })" -eq 'BreakGlass') {
                    $p.HeldByStop = $true; . $end 'stopped' 'stop: an open stop of this group holds every write until a SuperAdmin releases it (Administration > People & roles > Package access)' "ring $($p.Ring) ($($p.Name)) is held by an open stop"; continue
                }
                $heldRem = $true
            }
            $hold = { $p.HeldN = $p.RemN; $p.HeldRemoves = @($p.Removes); $p.RemN = 0; $p.Removes = @(); $p.DropRemoves = $true }
            if ($heldRem -and $p.Status -eq 'ok' -and $p.RemN) {
                . $hold; $p.HeldByStop = $true; $p.StopKind = 'group'
                $p.Reasons.Add("stop: an open removal stop of this group holds its $($p.HeldN) removal(s) until a SuperAdmin lets them through (Targeting > Safety stops); its $($p.AddN) addition(s) are written")
                if (-not $p.AddN) { $p.Status = 'stopped' }
            }
            if ($p.Status -eq 'ok' -and -not $p.InUse) { $p.Reasons.Add('used by no Conditional Access policy and no Intune assignment: filled without a safety stop (the stops apply once a policy uses the group)') }
            elseif ($p.Status -eq 'ok') {
                # today's one rule, on the total of the run: what another part of this run still takes out counts too
                $st = Test-EpsTgtGroupStop -Adds $p.AddN -Removes $p.RemN -Actual ([math]::Max(0, $p.ActualCount - [int]$PendingOut[$gid])) -Role $p.Role -Linked $p.Linked -Rolling $(if ($Snapshot.Rolling -and $Snapshot.Rolling[$gid]) { $Snapshot.Rolling[$gid] } else { @{} }) `
                    -Carried $carried[$gt] -Approved $(if ($Snapshot.Approved -and $Snapshot.Approved[$gid]) { $Snapshot.Approved[$gid] } else { @{} }) -Settings $Settings -BreakGlass $p.BreakGlass
                $p.Stop = $st; $p.StopKind = "$($st.Kind)"; foreach ($a in @($st.Anomalies)) { $p.Anomalies += $a; $p.Reasons.Add("anomaly: $a") }
                if ($st.HoldAll) { $p.Status = 'stopped'; $p.DropAdds = $true; $p.DropRemoves = $true; foreach ($r in $st.Reasons) { $p.Reasons.Add("stop: $r") }; $blocked[$gt] = "ring $($p.Ring) ($($p.Name)) is stopped" }
                elseif ($st.HoldRemovals) { . $hold; $p.RaiseStop = $true; foreach ($r in $st.Reasons) { $p.Reasons.Add("stop (removals only): $r") }; if (-not $p.AddN) { $p.Status = 'stopped' } }
            }
            $carried[$gt] = @{ Adds = $carried[$gt].Adds + $p.AddN; Removes = $carried[$gt].Removes + $p.RemN + $p.HeldN }
            $plans.Add($p)
        }
    }
    , $plans.ToArray()
}

function Save-EpsTgtScalePreview {
    # SQL. The plan as the pages show it (Save-EpsTgtPlanPreview's fields), from the numbers
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)]$Plan, [bool]$DryRun)
    $ids = { param($l) @(@($l) | Where-Object { $_ } | ForEach-Object { "$($_.Id)" }) }
    $j = [ordered]@{ runId = $RunId; dryRun = $DryRun; status = $Plan.Status; mode = $Plan.Mode; role = $Plan.Role; ring = $Plan.Ring; ringKey = $Plan.RingKey; expected = $Plan.ExpectedCount; actual = $Plan.ActualCount
        adds = $Plan.AddN; removes = $Plan.RemN; unmanaged = $Plan.UnmN; accepted = $Plan.AccN; missing = $Plan.MissN; addIds = (& $ids $Plan.Adds); removeIds = (& $ids $Plan.Removes); unmanagedIds = (& $ids $Plan.Unmanaged); missingIds = (& $ids $Plan.Missing)
        reasons = @($Plan.Reasons); protected = $Plan.ProtectedN; heldRemoves = $Plan.HeldN; heldRemoveIds = (& $ids $Plan.HeldRemoves) }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = $Plan.GroupObjectId; r = [guid]$RunId; j = ($j | ConvertTo-Json -Compress -Depth 4) } -Query @'
MERGE eps.TgtMembershipPlan AS d USING (SELECT @g AS GroupObjectId) AS s ON d.GroupObjectId = s.GroupObjectId
WHEN MATCHED THEN UPDATE SET RunId = @r, PlanJson = @j, AtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (GroupObjectId, RunId, PlanJson) VALUES (@g, @r, @j);
'@)
}

# ---- 4. the writes ------------------------------------------------------------------------------------------------------------------------------
function Get-EpsTgtLiveCount {
    # ENGINE, one call. How many direct members the group has now: read whole up to EpsTgtScaleDirect, else Microsoft's own count. Throws when it cannot be read
    param([Parameter(Mandatory)][string]$GroupObjectId, [int]$Stored)
    if ($Stored -le $script:EpsTgtScaleDirect) {
        $r = Invoke-EpsGraph -Path "groups/$GroupObjectId/members?`$select=id&`$top=999"
        if ($null -eq $r -or -not $r.PSObject.Properties['value']) { throw 'the members came without a list' }
        if (-not $r.'@odata.nextLink') { return @($r.value | Where-Object { $_ }).Count }
    }
    [int](Invoke-EpsGraph -Path "groups/$GroupObjectId/members/`$count" -Eventual)
}

function Save-EpsTgtScaleSlice {
    <# SQL, ONE transaction: the answers of a slice -> the change history, the stored list and its count, the list of writes to do (written = gone from it; refused by Entra = 2, not
       asked again in this run; throttled = still "sent"; not sent = to do). -> @{ N; Sum; Max } = seconds from "seen" to "written" of what was applied #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)]$Plan, [Parameter(Mandatory)]$Result, [hashtable]$Types = @{})
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($pair in @(@('Applied', $Result.Applied), @('Failed', $Result.Failed), @('Skipped', $Result.Skipped), @('Throttled', $Result.Throttled), @('Left', $Result.Remaining))) {
        foreach ($x in @($pair[1])) { if ($x) { $rows.Add([ordered]@{ m = "$($x.Id)"; t = $Types["$($x.Id)".ToLowerInvariant()]; a = "$($x.Action)"; s = $pair[0]; g = [bool]$x.Gone; e = $(if ($x.Error) { "$($x.Error)".Substring(0, [math]::Min(1000, "$($x.Error)".Length)) }) }) } }
    }
    if (-not $rows.Count) { return @{ N = 0; Sum = 0; Max = 0 } }
    $pr = @{ run = [guid]$RunId; g = [guid]$Plan.GroupObjectId; d = $(if ($Plan.DefinitionId) { "$($Plan.DefinitionId)" } else { [DBNull]::Value }); why = "Targeting $($Plan.Mode)$(if ($Plan.PackageId) { " ($($Plan.PackageId))" })"; j = (ConvertTo-Json -InputObject $rows.ToArray() -Compress) }
    $r = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 600 -Parameters $pr -Query @"
SET NOCOUNT ON; SET XACT_ABORT ON;
SELECT x.m AS M, MAX(COALESCE(x.t, N'other')) AS T, x.a AS A, MAX(x.s) AS S, MAX(CONVERT(INT, x.g)) AS Gone, MAX(x.e) AS E INTO #r FROM OPENJSON(@j) WITH (m UNIQUEIDENTIFIER, t NVARCHAR(10), a NVARCHAR(10), s NVARCHAR(12), g BIT, e NVARCHAR(1000)) x WHERE x.m IS NOT NULL GROUP BY x.m, x.a;
DECLARE @i INT = 0, @o INT = 0, @n INT, @sum BIGINT, @max INT;
BEGIN TRAN;
INSERT INTO eps.GroupMemberChange (RunId, GroupObjectId, DefinitionId, MemberId, MemberType, Action, Reason, Mode, Status, Error, Actor) SELECT @run, @g, @d, r.M, r.T, r.A, @why, N'Live', r.S, r.E, N'engine' FROM #r r WHERE r.S <> N'Left';
INSERT INTO eps.TgtMemberSnap (GroupObjectId, MemberId, DisplayName, MemberType, SeenAtUtc) SELECT @g, r.M, LEFT(o.DisplayName, 400), r.T, $($script:EpsTgtScaleKept) FROM #r r LEFT JOIN eps.TgtObject o ON o.ObjectId = r.M
WHERE r.A = N'Add' AND r.Gone = 0 AND r.S IN (N'Applied', N'Skipped') AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = @g AND m.MemberId = r.M);
SET @i = @@ROWCOUNT;
DELETE m FROM eps.TgtMemberSnap m JOIN #r r ON r.M = m.MemberId WHERE m.GroupObjectId = @g AND r.S IN (N'Applied', N'Skipped') AND (r.A = N'Remove' OR r.Gone = 1);
SET @o = @@ROWCOUNT;
IF @i <> @o UPDATE eps.TgtGroupSnap SET MemberCount = CASE WHEN MemberCount + @i - @o < 0 THEN 0 ELSE MemberCount + @i - @o END WHERE ObjectId = @g;
SELECT @n = COUNT(*), @sum = SUM(CONVERT(BIGINT, DATEDIFF(SECOND, w.SeenAtUtc, SYSUTCDATETIME()))), @max = MAX(DATEDIFF(SECOND, w.SeenAtUtc, SYSUTCDATETIME()))
FROM eps.TgtMemberWork w JOIN #r r ON r.M = w.MemberId AND LEFT(r.A, 1) = w.Action WHERE w.GroupObjectId = @g AND w.SeenAtUtc IS NOT NULL AND r.S = N'Applied';
DELETE w FROM eps.TgtMemberWork w JOIN #r r ON r.M = w.MemberId AND LEFT(r.A, 1) = w.Action WHERE w.GroupObjectId = @g AND r.S IN (N'Applied', N'Skipped');
UPDATE w SET State = CASE r.S WHEN N'Failed' THEN 2 WHEN N'Throttled' THEN 1 ELSE 0 END FROM eps.TgtMemberWork w JOIN #r r ON r.M = w.MemberId AND LEFT(r.A, 1) = w.Action WHERE w.GroupObjectId = @g;
COMMIT;
SELECT CONCAT(ISNULL(@n, 0), '|', ISNULL(@sum, 0), '|', ISNULL(@max, 0));
"@)" -split '\|'
    @{ N = [int]$r[0]; Sum = [long]$r[1]; Max = [int]$r[2] }
}

function Complete-EpsTgtSentWork {
    <# SQL. What a run sent, died over, and the stored list shows as done: noted as written by that run, so the history knows whose it is. The rest is asked again
       ("perhaps done") when the comparison still wants it, and forgotten when not. -> how many were noted #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 600 -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON;
BEGIN TRAN;
SELECT w.GroupObjectId, w.Action, w.MemberId, w.MemberType, w.RunId INTO #d FROM eps.TgtMemberWork w LEFT JOIN eps.TgtMemberSnap m ON m.GroupObjectId = w.GroupObjectId AND m.MemberId = w.MemberId
WHERE w.State = 1 AND ((w.Action = 'A' AND m.MemberId IS NOT NULL) OR (w.Action = 'R' AND m.MemberId IS NULL));
INSERT INTO eps.GroupMemberChange (RunId, GroupObjectId, DefinitionId, MemberId, MemberType, Action, Reason, Mode, Status, Error, Actor)
SELECT d.RunId, d.GroupObjectId, g.DefinitionId, d.MemberId, d.MemberType, CASE d.Action WHEN 'A' THEN N'Add' ELSE N'Remove' END, N'Targeting (noted later)', N'Live', N'Applied', N'written by a run that stopped before it could note it', N'engine' FROM #d d LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = d.GroupObjectId;
DELETE w FROM eps.TgtMemberWork w JOIN #d d ON d.GroupObjectId = w.GroupObjectId AND d.Action = w.Action AND d.MemberId = w.MemberId;
COMMIT;
SELECT COUNT(*) FROM #d;
'@)
}

function Invoke-EpsTgtScaleWrites {
    <# ENGINE. The writes of -Plans from eps.TgtMemberWork, a slice at a time, in the order of DESIGN 20.9:
         1 out of the groups a policy excludes, who only leaves    2 into the other groups    3 into the groups a policy excludes
         4 out of the groups a policy excludes, who moves to another one and is in it now    5 out of the other groups, in the same way
       and in each step the groups with the fewest changes first. Who leaves one group and goes into another of the same kind leaves only when he is in: he never stands outside
       both. Before every slice -Between is asked (the people in the queue go first).
       -> @{ Applied; AddsApplied; Failed; Skipped; Throttled; Waiting; FirstFailed; Seen; Removed = @{ group id = n }; Calls } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [object[]]$Plans = @(), [hashtable]$Approved = @{}, $Settings = $script:EpsTgtDefaults, [scriptblock]$Between, [switch]$AddsOnly, $Until, [scriptblock]$Log = { param($l, $m) })
    $out = @{ OutOfTime = $false; Applied = 0; AddsApplied = 0; Failed = 0; Skipped = 0; Throttled = 0; Waiting = 0; FirstFailed = ''; Seen = @{ N = 0; Sum = 0L; Max = 0 }; Removed = @{}; Calls = 0 }
    $todo = @($Plans | Where-Object { $_.Status -eq 'ok' -and ($_.AddN + $_.RemN) } | Sort-Object { $_.AddN + $_.RemN }); $state = @{}; $quit = $false
    foreach ($s in @(@{ X = $true; A = 'R' }, @{ X = $false; A = 'A' }, @{ X = $true; A = 'A' }, @{ X = $true; A = 'R' }, @{ X = $false; A = 'R' })) {
        if ($AddsOnly -and $s.A -eq 'R') { continue }
        foreach ($p in $todo) {
            if ($quit) { break }
            if (($p.Role -eq 'Exclude') -ne $s.X -or ($s.A -eq 'A' -and -not $p.AddN) -or ($s.A -eq 'R' -and -not $p.RemN)) { continue }
            $gid = "$($p.GroupObjectId)"; if (-not $state[$gid]) { $state[$gid] = @{ Ok = $null; Stop = '' } }; $gs = $state[$gid]; if ($gs.Stop) { continue }
            $after = [guid]::Empty
            while ($true) {
                if ($Until -and [datetime]::UtcNow -ge $Until) { $quit = $true; $out.OutOfTime = $true; break }
                if ($Between) { & $Between }
                $wait = if ($s.A -eq 'R') { "AND NOT EXISTS (SELECT 1 FROM eps.TgtMemberWork a WHERE a.MemberId = w.MemberId AND a.Action = 'A' AND a.Excl = w.Excl AND a.RunId = w.RunId)" } else { '' }
                $take = @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout 600 -Parameters @{ n = $script:EpsTgtScaleSlice; g = [guid]$gid; a = $s.A; after = $after; run = [guid]$RunId } -Query "SELECT TOP (@n) CONVERT(NVARCHAR(40), w.MemberId) AS M, w.MemberType AS T, w.State AS S FROM eps.TgtMemberWork w WHERE w.GroupObjectId = @g AND w.Action = @a AND w.RunId = @run AND w.State < 2 AND w.MemberId > @after $wait ORDER BY w.MemberId" | Where-Object { $_ -and $_.M })
                if (-not $take.Count) { break }
                $after = [guid]$take[-1].M
                if ($null -eq $gs.Ok) {
                    # the checks of Invoke-EpsTgtApplyGroup on the group as it is now: never from an incomplete read, never an empty group
                    $why = try {
                        $apr = $Approved[$gid]; $free = $p.InUse -eq $false -or ($apr -and $null -ne $apr.Removes -and $p.RemN -gt 0 -and $p.RemN -le [int]$apr.Removes)
                        $out.Calls++; Test-EpsTgtLiveReadGuard -LiveCount (Get-EpsTgtLiveCount -GroupObjectId $gid -Stored $p.ActualCount) -PlanActual $p.ActualCount -Adds $p.AddN -Removes $p.RemN -Floor $(if ($free) { [int]::MaxValue } else { 0 })
                    } catch { "the group could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
                    $gs.Ok = -not $why; if ($why) { $gs.Stop = "$why"; & $Log 'Warning' "  $($p.Name): not written - $why"; break }
                }
                $ids = @($take | ForEach-Object { "$($_.M)".ToLowerInvariant() }); $types = @{}; foreach ($x in $take) { $types["$($x.M)".ToLowerInvariant()] = "$($x.T)" }
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ g = [guid]$gid; a = $s.A; j = (ConvertTo-Json -InputObject $ids -Compress) } -Query 'UPDATE w SET State = 1 FROM eps.TgtMemberWork w JOIN OPENJSON(@j) x ON w.MemberId = CONVERT(UNIQUEIDENTIFIER, x.value) WHERE w.GroupObjectId = @g AND w.Action = @a')
                # what an earlier run had sent is "perhaps done": "already a member" counts as written then
                $again = @($take | Where-Object { [int]$_.S -eq 1 } | ForEach-Object { "$($_.M)".ToLowerInvariant() }); $fresh = if ($again.Count) { @($ids | Where-Object { $again -notcontains $_ }) } else { $ids }
                foreach ($part in @(@{ I = $fresh; Maybe = $false }, @{ I = $again; Maybe = $true })) {
                    if (-not @($part.I).Count) { continue }
                    $script:EpsTgtSnapByCaller = $true
                    try {
                        $res = Invoke-EpsTgtMemberWrites -GroupObjectId $gid -Adds @(if ($s.A -eq 'A') { $part.I }) -Removes @(if ($s.A -eq 'R') { $part.I }) -Maybe:$part.Maybe -CheckKill { Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId $p.PackageId -GroupObjectId $gid -AddsOnly:($s.A -eq 'A') } `
                            -RequestsPerBatch $Settings.RequestsPerBatch -BindPerPatch $Settings.BindPerPatch -MaxTries $Settings.MaxTries -ConnectionString $ConnectionString -Log $Log -GroupName "$($p.Name)"
                    } finally { $script:EpsTgtSnapByCaller = $false }
                    $sn = Save-EpsTgtScaleSlice -ConnectionString $ConnectionString -RunId $RunId -Plan $p -Result $res -Types $types
                    $out.Seen.N += $sn.N; $out.Seen.Sum += $sn.Sum; $out.Seen.Max = [math]::Max($out.Seen.Max, $sn.Max)
                    $out.Applied += $res.Applied.Count; if ($s.A -eq 'A') { $out.AddsApplied += $res.Applied.Count } else { $out.Removed[$gid] = [int]$out.Removed[$gid] + $res.Applied.Count }
                    $out.Failed += $res.Failed.Count; $out.Skipped += $res.Skipped.Count; $out.Throttled += $res.Throttled.Count + $res.Remaining.Count
                    if (-not $out.FirstFailed -and $res.FirstFailed) { $out.FirstFailed = "$($res.FirstFailed)" }
                    if ($res.Stopped) { $gs.Stop = "$($res.Stopped)"; & $Log 'Warning' "  $($p.Name): stopped - $($res.Stopped); the rest is written by a later run" }
                    if ($res.Throttled.Count) { $quit = $true; & $Log 'Warning' "  $($p.Name): Microsoft asks for a pause - the rest is written by the next run" }
                }
                if ($gs.Stop -or $quit) { break }
            }
        }
    }
    foreach ($p in $todo) { $gs = $state["$($p.GroupObjectId)"]; if ($gs) { & $Log 'Info' "  $($p.Name): $($p.AddN) to put in, $($p.RemN) to take out$(if ($gs.Stop) { " - $($gs.Stop)" })" } }
    $out.Waiting = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ run = [guid]$RunId } -Query 'SELECT COUNT(*) FROM eps.TgtMemberWork WHERE RunId = @run AND State < 2')
    $out
}

# ---- 5. the runs ----------------------------------------------------------------------------------------------------------------------------------
function Update-EpsTgtLostAll {
    <# SQL, INFORMATION ONLY (Invardia 2026-12-19: nothing is held by it). The used groups this run took people out of that have now lost as many people as they had at the last full
       run, while EPS put nobody in: one line per group. Kept on the group's row too, for its page -> @(text) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Removed = @{}, [object[]]$Plans = @())
    $ids = @(foreach ($p in $Plans) { if ($p.InUse -ne $false -and [int]$Removed["$($p.GroupObjectId)"]) { "$($p.GroupObjectId)" } }); if (-not $ids.Count) { return @() }
    @(foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout 600 -Parameters @{ j = (ConvertTo-Json -InputObject $ids -Compress) } -Query @'
SELECT COALESCE(g.DisplayName, CONVERT(NVARCHAR(40), l.GroupObjectId)) AS Name, l.DecidedAtUtc, c.Gone, c.Runs FROM eps.TgtMemberList l JOIN OPENJSON(@j) x ON l.GroupObjectId = CONVERT(UNIQUEIDENTIFIER, x.value) LEFT JOIN eps.TgtGroupSnap g ON g.ObjectId = l.GroupObjectId
CROSS APPLY (SELECT SUM(CASE WHEN h.Action = N'Remove' THEN 1 ELSE 0 END) AS Gone, SUM(CASE WHEN h.Action = N'Add' THEN 1 ELSE 0 END) AS Came, COUNT(DISTINCT h.RunId) AS Runs FROM eps.GroupMemberChange h WHERE h.GroupObjectId = l.GroupObjectId AND h.AtUtc >= l.DecidedAtUtc AND h.Status = N'Applied') c
WHERE l.DecidedMembers > 0 AND c.Came = 0 AND c.Gone >= l.DecidedMembers
'@)) { if ($r -and $r.Name) { "$($r.Name): this group lost all its members since the last full run at $(([datetime]$r.DecidedAtUtc).ToString('yyyy-MM-dd HH:mm')) UTC ($($r.Gone) in $($r.Runs) run(s)). Undo on the run page puts them back" } })
}

function Invoke-EpsTgtMembershipScaled {
    <# Invoke-EpsTgtMembership on the new road: the same steps, the same answer. -Queue: only the people of eps.TgtFillTaken of this run (Invoke-EpsTgtQueueFillScaled), with
       -OuterRunId while a full run writes: what that one still takes out counts in the decision. Without it: everybody, from the stored lists; a list
       older than a day is read from Entra first. -AddsOnly (with -Queue): the people of a long queue read so far - who comes in is written at once; who leaves, every
       stop and every alert wait for the total of the queue (the last call). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RunId = ([guid]::NewGuid().ToString()), [string[]]$PackageIds = @(), [switch]$Queue, [string]$OuterRunId = '', [switch]$AddsOnly, [hashtable]$SeenBefore, $Until, [scriptblock]$Log = { param($l, $m) })
    $mt = Get-EpsScaleMeter; $epsMsCs = $ConnectionString; $epsMsLog = $Log; $epsMsRun = $RunId; $epsMsQueue = [bool]$Queue
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $num = [ordered]@{ people = 0; judged = 0; lists = 0; readCalls = 0; compareSeconds = 0; writeSeconds = 0 }
    $s = Get-EpsTgtMembershipSettings -ConnectionString $ConnectionString
    if (-not $s.Enabled) { return @{ Result = 'off'; AdvanceDelta = $true; Objects = 0; Planned = 0; Applied = 0; Failed = 0; Held = $false; Text = 'Targeting membership cannot read its settings - nothing planned, nothing written' } }
    $dry = -not $s.FillsGroups
    try { [void](Update-EpsTgtStopContext -ConnectionString $ConnectionString -Log $Log) } catch { & $Log 'Warning' "  the held changes' people could not be added ($((("$($_.Exception.Message)") -split "`n")[0])) - tried again at the next run" }
    [void](Close-EpsTgtRetiredStops -ConnectionString $ConnectionString -Log $Log)
    $content = Get-EpsTgtContent -ConnectionString $ConnectionString -NoCache
    $PackageIds = @($PackageIds | Where-Object { "$_" }); if (-not $PackageIds.Count) { $PackageIds = @($content.Packages.Keys | ForEach-Object { "$_" }) }
    $stops = Get-EpsTgtStops -ConnectionString $ConnectionString -PackageIds $PackageIds; $hold = if ($stops.Frozen) { 'the global kill switch is on' }
    if (-not $OuterRunId) {
        if (Get-Command Complete-EpsTgtSending -ErrorAction SilentlyContinue) { [void](Complete-EpsTgtSending -ConnectionString $ConnectionString -Log $Log) }   # 2.1.160: what a killed run of today's way left, before its rows go
        $noted = Complete-EpsTgtSentWork -ConnectionString $ConnectionString; if ($noted) { & $Log 'Info' "  $noted change(s) of a run that stopped in the middle were done already - noted" }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 1800 -Query 'DELETE FROM eps.TgtMemberWork WHERE State <> 1; DELETE FROM eps.TgtResume;')   # worked out again below, from what is true now
    }
    if (-not $Queue -and $script:EpsTgtCheckPeople -and [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.TgtFillQueue') -gt $script:EpsTgtCheckPeople) {
        # a long queue: this run compares everybody anyway. The change links are read first, then who is stored leaves the queue - so the queue is free for who changes while this run writes
        try {
            foreach ($t in 'user', 'device') { $od = Invoke-EpsTgtObjectDelta -ConnectionString $ConnectionString -Type $t -RunId $RunId -NoFull -Log $Log; if ($od.NeedsFull) { throw "the $($t)s must be read whole first ($($od.NeedsFull))" } }
            $gq = Invoke-EpsTgtGroupDeltaScaled -ConnectionString $ConnectionString -Log $Log; if ($gq.FailedBatches) { throw "$($gq.FailedBatches) batch(es) of groups could not be read" }
            Set-EpsTgtHandover -ConnectionString $ConnectionString -Open
            $tk = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Query 'DELETE q FROM eps.TgtFillQueue q JOIN eps.TgtObject o ON o.ObjectId = q.ObjectId AND o.Deleted = 0 WHERE q.QueuedAtUtc <= SYSUTCDATETIME()')
            & $Log 'Info' "  $tk person(s) and device(s) of the queue are done by this run; who changes from now on goes first, between its slices"
        } catch { & $Log 'Warning' "  the long queue stays as it is ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    if (-not $Queue) {
        # the daily full read of the lists, page by page; in between the hourly run compares from the stored ones, which the change links keep
        foreach ($g in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ h = $script:EpsTgtScaleListHours } -Query "SELECT CONVERT(NVARCHAR(40), g.ObjectId) AS G, g.DisplayName FROM eps.TgtGroupSnap g LEFT JOIN eps.TgtMemberList l ON l.GroupObjectId = g.ObjectId WHERE g.Unmanaged = 0 AND g.AdoptedBy IS NULL AND g.GroupType = N'Assigned' AND (l.ReadAtUtc IS NULL OR l.ReadAtUtc < DATEADD(hour, -@h, SYSUTCDATETIME())) ORDER BY l.ReadAtUtc" | Where-Object { $_ -and $_.G })) {
            $r = Read-EpsTgtMemberList -ConnectionString $ConnectionString -GroupObjectId "$($g.G)"; $num.lists++; $num.readCalls += $r.Calls
            if (-not $r.Ok) { & $Log 'Warning' "  $($g.DisplayName): its members could not be read from Entra ($($r.Why)) - nothing counts as gone because of it" }
        }
    }
    $jm = Update-EpsTgtJudgement -ConnectionString $ConnectionString -Content $content; $num.people = $jm.People; $num.judged = $jm.Judged
    $snap = Get-EpsTgtMembershipSnapshot -ConnectionString $ConnectionString -PackageIds $PackageIds -Lean
    if (-not $Queue) { try { [void](Close-EpsTgtNeedlessStops -ConnectionString $ConnectionString -Snapshot $snap -Settings $s -Log $Log) } catch { & $Log 'Warning' "  the stops no longer needed could not be closed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    $lists = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), GroupObjectId) AS G FROM eps.TgtMemberList WHERE ReadAtUtc IS NOT NULL')) { if ($x -and $x.G) { $lists["$($x.G)".ToLowerInvariant()] = $true } }
    $picks = $null; if (-not $Queue) { try { $picks = @(Get-EpsTgtExpiredPicks -ConnectionString $ConnectionString) } catch { & $Log 'Warning' "  hand-picked members past their end date: not read this run ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    $mine = @($snap.Groups | Where-Object { $_ -and $null -eq $_.ListFill -and (-not $epsMsQueue -or "$($_.GroupType)" -eq 'Assigned') })
    $live = @{}; foreach ($pk in $PackageIds) { $live[$pk] = [bool]$s.FillsGroups }; $alerts = [System.Collections.Generic.List[object]]::new()

    # --- compare: a large tenant or group by group, small ones some groups together
    $active = @(foreach ($e in @((Get-EpsTgtPicks -ConnectionString $ConnectionString).GetEnumerator())) { foreach ($m in $e.Value.Keys) { [ordered]@{ g = $e.Key; m = $m } } })
    $found = @{}; $ask = [System.Collections.Generic.List[object]]::new(); $step = if ($Queue) { 500 } elseif ([int]$snap.Totals.user + [int]$snap.Totals.device -gt 20000) { 1 } else { 25 }
    $flush = { if ($ask.Count) { foreach ($x in (Find-EpsTgtDifferences -ConnectionString $epsMsCs -RunId $epsMsRun -Groups $ask.ToArray() -Picks $active -Queue:$epsMsQueue)) { $k = "$($x.G)".ToLowerInvariant(); if (-not $found[$k]) { $found[$k] = [System.Collections.Generic.List[object]]::new() }; $found[$k].Add($x) }; $ask.Clear() } }
    foreach ($g in $mine) {
        $gid = "$($g.ObjectId)"
        $w = "$($g.GroupType)" -eq 'Assigned' -and $lists[$gid] -and $g.FilterReady -and "$($g.Mode)" -like 'Auto*' -and -not (Test-EpsTgtNoFilterAuto -Group $g) -and -not $g.RoleAssignable -and -not $g.RestrictedAu -and -not $g.PimManaged
        $ask.Add([ordered]@{ g = $gid; w = [bool]$w; e = ("$($g.Mode)" -eq 'AutoEnforce'); x = ("$($g.Role)" -eq 'Exclude') }); if ($ask.Count -ge $step) { . $flush }
    }
    . $flush

    # --- decide
    $bgw = @($snap.BreakGlassIds | Where-Object { "$_" -match '^([*]reused:)?[0-9a-fA-F-]{36}$' } | ForEach-Object { "$_" -replace '^[*]reused:', '' }); $bg = @{}
    if ($bgw.Count) { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ run = [guid]$RunId; j = (ConvertTo-Json -InputObject $bgw -Compress) } -Query 'SELECT CONVERT(NVARCHAR(40), w.GroupObjectId) AS G, w.Action AS K, CONVERT(NVARCHAR(40), w.MemberId) AS I FROM eps.TgtMemberWork w JOIN OPENJSON(@j) x ON w.MemberId = CONVERT(UNIQUEIDENTIFIER, x.value) WHERE w.RunId = @run')) { if ($x -and $x.G) { $k = "$($x.G)".ToLowerInvariant(); if (-not $bg[$k]) { $bg[$k] = [System.Collections.Generic.List[object]]::new() }; $bg[$k].Add($x) } } }
    $pend = @{}; if ($OuterRunId) { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ run = [guid]$OuterRunId } -Query "SELECT CONVERT(NVARCHAR(40), GroupObjectId) AS G, COUNT(*) AS N FROM eps.TgtMemberWork WHERE RunId = @run AND Action = 'R' AND State < 2 GROUP BY GroupObjectId")) { if ($x -and $x.G) { $pend["$($x.G)".ToLowerInvariant()] = [int]$x.N } } }
    # a group nothing seems to use: whether it sits in another group is asked only when something would change in it
    foreach ($g in $mine) { if ($g.InUse -eq $false -and @($found["$($g.ObjectId)"] | Where-Object { $_ -and "$($_.K)" -in 'A', 'R' }).Count -and (Test-EpsTgtNestedGroup -ConnectionString $ConnectionString -GroupObjectId "$($g.ObjectId)")) { $g.InUse = $true } }
    $plans = Get-EpsTgtScalePlans -Snapshot $snap -Found $found -Bg $bg -Lists $lists -PendingOut $pend -Settings $s
    $found.Clear()
    # who a stop held before the update of 2.1.148 is named first (today's function, with their names)
    $oh = Get-EpsTgtOldHolds -ConnectionString $ConnectionString; $heldOld = 0
    if (-not $AddsOnly -and $oh -and "$($oh.status)" -eq 'open') {
        try {
            $like = @(foreach ($p in @($plans | Where-Object { $_.Status -eq 'ok' -and $_.RemN })) { @{ P = $p; GroupObjectId = $p.GroupObjectId; Name = $p.Name; Status = 'ok'; PackageId = $p.PackageId; HeldRemoves = @(); Removes = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ run = [guid]$RunId; g = [guid]$p.GroupObjectId } -Query "SELECT CONVERT(NVARCHAR(40), MemberId) AS Id FROM eps.TgtMemberWork WHERE RunId = @run AND GroupObjectId = @g AND Action = 'R'" | ForEach-Object { @{ Id = "$($_.Id)" } }) } })
            $heldOld = [int](Use-EpsTgtOldHolds -ConnectionString $ConnectionString -Plans $like -Live $live -Log $Log)
            foreach ($x in $like) { foreach ($h in @($x.HeldRemoves)) { $x.P.DropIds.Add(@{ K = 'R'; I = "$($h.Id)" }); $x.P.RemN--; $x.P.HeldN++ } }
        } catch { & $Log 'Warning' "  the removals held before the update could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nobody is taken out in this run"; foreach ($p in $plans) { $p.RemN = 0; $p.DropRemoves = $true } }
    }
    $drop = @(foreach ($p in $plans) { if ($p.DropAdds -or $dry -or $hold) { [ordered]@{ g = $p.GroupObjectId; k = 'A'; m = $null } }; if ($p.DropRemoves -or $dry -or $hold) { [ordered]@{ g = $p.GroupObjectId; k = 'R'; m = $null } }; foreach ($x in $p.DropIds) { [ordered]@{ g = $p.GroupObjectId; k = $x.K; m = $x.I } } })
    for ($i = 0; $i -lt $drop.Count; $i += 5000) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 1800 -Parameters @{ run = [guid]$RunId; j = (ConvertTo-Json -InputObject @($drop[$i..([math]::Min($drop.Count, $i + 5000) - 1)]) -Compress) } -Query 'DELETE w FROM eps.TgtMemberWork w JOIN OPENJSON(@j) WITH (g UNIQUEIDENTIFIER, k CHAR(1), m UNIQUEIDENTIFIER) x ON x.g = w.GroupObjectId AND x.k = w.Action AND (x.m IS NULL OR x.m = w.MemberId) WHERE w.RunId = @run') }
    $num.compareSeconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)

    if ($AddsOnly) {
        if ($dry -or $hold) { return @{ Applied = 0 } }
        $wa = Invoke-EpsTgtScaleWrites -ConnectionString $ConnectionString -RunId $RunId -Plans @($plans | Where-Object { $_.Status -eq 'ok' -and $_.AddN }) -Approved $snap.Approved -Settings $s -AddsOnly -Until $Until -Log $Log
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 1800 -Parameters @{ run = [guid]$RunId } -Query "DELETE FROM eps.TgtMemberWork WHERE RunId = @run AND (Action = 'R' OR State = 2)")
        return @{ Applied = $wa.Applied; Seen = $wa.Seen }
    }
    $sum = [ordered]@{ Groups = @($plans).Count; Applied = 0; Failed = 0; Throttled = 0; Skipped = 0; Stopped = 0; DryRun = 0; Unavailable = 0; Undecided = 0; PartHeld = 0; HeldRemoves = $heldOld; AddsApplied = 0 }
    $stop = { param($p)
        $ro = -not ($p.Stop -and $p.Stop.HoldAll) -and "$($p.StopKind)" -ne 'BreakGlass'
        $det = [ordered]@{ rule = 'GUARD-HEALS-1'; part = $(if ($ro) { 'removals' } else { 'all' }); adds = $(if ($ro) { 0 } else { $p.AddN }); removes = $p.RemN + $p.HeldN; actual = $p.ActualCount; expected = $p.ExpectedCount; base = $p.Stop.Base; limit = $p.Stop.Limit }
        $det = Add-EpsTgtStopContext -ConnectionString $epsMsCs -Detail $det -Ids @(@($p.Removes) + @($p.HeldRemoves) + @($p.Adds) | Where-Object { $_ } | ForEach-Object { "$($_.Id)" })
        [void](Add-EpsTgtStop -ConnectionString $epsMsCs -Scope "group:$($p.GroupObjectId)" -Kind $(if ($p.StopKind -eq 'BreakGlass') { 'BreakGlass' } else { 'group' }) -Reason (@($p.Stop.Reasons) -join '; ') -Detail $det -RunId $epsMsRun)
        $alerts.Add(@{ Group = $p.Name; Stop = (@($p.Stop.Reasons) -join '; ') }) }
    foreach ($p in $plans) {
        $sum.Undecided += [int]$p.Undecided
        if (-not $Queue) { try { Save-EpsTgtScalePreview -ConnectionString $ConnectionString -RunId $RunId -Plan $p -DryRun $dry } catch { & $Log 'Warning' "  the plan of $($p.Name) could not be stored: $($_.Exception.Message)" } }
        $pk = @(@($p.Protected) | Where-Object { $_ -and $_.Key } | ForEach-Object { "$($_.Key)" } | Select-Object -Unique); if ($pk.Count) { & $Log 'Warning' "  $($p.Name): removals held - a break-glass account was not found in Entra (key $($pk -join ', '))" }
        if ($p.Status -eq 'unavailable') { $sum.Unavailable++; continue }
        if ($p.Status -eq 'stopped') { if ($p.HeldN -and -not ($p.Stop -and $p.Stop.HoldAll)) { $sum.PartHeld++; $sum.HeldRemoves += $p.HeldN } else { $sum.Stopped++ }; if (-not $dry -and -not $p.HeldByStop) { & $stop $p }; continue }
        if ($p.Status -eq 'ok' -and $p.HeldN -and ($p.HeldByStop -or $p.RaiseStop)) { $sum.PartHeld++; $sum.HeldRemoves += $p.HeldN; if ($p.RaiseStop -and -not $dry) { & $stop $p } }
        foreach ($a in @($p.Anomalies)) { & $Log 'Warning' "  anomaly - $($p.Name): $a" }
        if ($p.Status -eq 'ok' -and $dry) { $sum.DryRun++ }
    }

    # --- the break-glass groups filled from the list: today's plan and writer (they hold a handful of accounts)
    $bgPlans = @(); $lf = @($snap.Groups | Where-Object { $_ -and $null -ne $_.ListFill })
    if ($lf.Count) {
        foreach ($g in $lf) { $g.Members = @(Invoke-EpsGraph -Path "groups/$($g.ObjectId)/members?`$select=id&`$top=999" -All | ForEach-Object { @{ Id = "$($_.id)"; Type = (ConvertTo-EpsTgtMemberType "$($_.'@odata.type')") } }); $num.readCalls++; $g.ActualCount = $null }
        $led = @{}; foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($lf | ForEach-Object { $_.ObjectId }) -Compress) } -Query "SELECT CONVERT(NVARCHAR(40), x.GroupObjectId) AS G, CONVERT(NVARCHAR(40), x.MemberId) AS M FROM (SELECT GroupObjectId, MemberId, Action, ROW_NUMBER() OVER (PARTITION BY GroupObjectId, MemberId ORDER BY ChangeId DESC) AS n FROM eps.GroupMemberChange WHERE Status = N'Applied' AND Mode = N'Live' AND GroupObjectId IN (SELECT CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))) x WHERE x.n = 1 AND x.Action = N'Add'")) { if ($x -and $x.G) { $k = "$($x.G)".ToLowerInvariant(); if (-not $led[$k]) { $led[$k] = [System.Collections.Generic.List[string]]::new() }; $led[$k].Add("$($x.M)") } }
        $bgPlans = @(Get-EpsTgtPlan -Settings $s -Snapshot @{ Groups = $lf; Objects = @(); Ledger = $led; Rolling = $snap.Rolling; Approved = $snap.Approved; OpenStops = $snap.OpenStops; BreakGlassIds = $snap.BreakGlassIds } | ForEach-Object { $_ })
        foreach ($p in $bgPlans) {
            $sum.Groups++; if (-not $Queue) { try { Save-EpsTgtPlanPreview -ConnectionString $ConnectionString -RunId $RunId -Plan $p -DryRun $dry -Keep $s.PlanIdsKept } catch { } }
            if ($p.Status -eq 'unavailable') { $sum.Unavailable++; continue }; if ($p.Status -ne 'ok' -or $hold) { continue }; if ($dry) { $sum.DryRun++; continue }
            $kill = Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId $p.PackageId -GroupObjectId $p.GroupObjectId -AddsOnly:(-not @($p.Removes).Count); if ($kill) { & $Log 'Warning' "  $($p.Name): not written - $kill"; continue }
            $res = Invoke-EpsTgtApplyGroup -ConnectionString $ConnectionString -RunId $RunId -Plan $p -Settings $s -Log $Log -InUse ($p.InUse -ne $false); $p.ApplyResult = $res
            $sum.Applied += $res.Applied.Count; $sum.Failed += $res.Failed.Count; $sum.Throttled += $res.Throttled.Count + $res.Remaining.Count; $sum.Skipped += $res.Skipped.Count; $sum.AddsApplied += @($res.Applied | Where-Object { "$($_.Action)" -eq 'Add' }).Count
        }
        $bgHand = @($bgPlans | Where-Object { @($_.HandAdded).Count + @($_.HandRemoved).Count })
        if ($bgHand.Count) { try { $ha = Send-EpsBreakGlassHandAlert -ConnectionString $ConnectionString -Plans $bgHand -Live $live -Hold "$hold" -Log $Log; & $Log $(if ($ha.Sent) { 'Info' } else { 'Warning' }) "  break-glass groups: $($ha.Text)" } catch { & $Log 'Warning' "  break-glass groups: the alert of a hand change could not be sent ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
    }

    # --- write
    $w0 = $sw.Elapsed.TotalSeconds; $wr = $null; $first = ''; $warn = [System.Collections.Generic.List[string]]::new()
    if (-not $dry -and -not $hold) {
        # somebody waits in the queue: he goes before the next slice of a full run
        # (another mass change meanwhile: the newest of it, additions only, every 5 minutes; the rest after this run)
        $epsMsBig = @{ At = [datetime]::MinValue }
        $between = if (-not $Queue) { { $epsMsN = [int](Invoke-EpsSql -ConnectionString $epsMsCs -Scalar -Query 'SELECT COUNT(*) FROM eps.TgtFillQueue'); $epsMsMax = $script:EpsTgtCheckPeople; $epsMsLong = $epsMsMax -and $epsMsN -gt $epsMsMax
                if ($epsMsN -and (-not $epsMsLong -or ([datetime]::UtcNow - $epsMsBig.At).TotalMinutes -ge 5)) { if ($epsMsLong) { $epsMsBig.At = [datetime]::UtcNow }; [void](Invoke-EpsTgtQueueFillScaled -ConnectionString $epsMsCs -Trigger 'queued' -OuterRunId $epsMsRun -MaxPasses 1 -MaxPeople $epsMsMax -Log $epsMsLog) } } }
        $wr = Invoke-EpsTgtScaleWrites -ConnectionString $ConnectionString -RunId $RunId -Plans $plans -Approved $snap.Approved -Settings $s -Between $between -Until $Until -Log $Log
        if ($SeenBefore) { $wr.Seen.N += $SeenBefore.N; $wr.Seen.Sum += $SeenBefore.Sum; $wr.Seen.Max = [math]::Max($wr.Seen.Max, $SeenBefore.Max) }
        $num.readCalls += $wr.Calls; $first = $wr.FirstFailed; $sum.Applied += $wr.Applied; $sum.AddsApplied += $wr.AddsApplied; $sum.Failed += $wr.Failed; $sum.Skipped += $wr.Skipped; $sum.Throttled += $wr.Throttled
        foreach ($p in @($plans | Where-Object { -not $wr.OutOfTime -and $_.Status -eq 'ok' -and $snap.Approved[$_.GroupObjectId] -and $snap.Approved[$_.GroupObjectId].StopId })) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$snap.Approved[$p.GroupObjectId].StopId } -Query 'UPDATE eps.TgtStop SET ConsumedAtUtc = SYSUTCDATETIME() WHERE StopId = @i') }
        try { foreach ($x in @(Update-EpsTgtLostAll -ConnectionString $ConnectionString -Removed $wr.Removed -Plans $plans)) { & $Log 'Warning' "  $x"; $warn.Add($x) } } catch { & $Log 'Warning' "  which groups lost all their members could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    $num.writeSeconds = [math]::Round($sw.Elapsed.TotalSeconds - $w0, 1)
    if (-not $Queue) {
        # from here on what the small runs take out is added up, against the members of now (information only: Update-EpsTgtLostAll)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 1800 -Parameters @{ j = (ConvertTo-Json -InputObject @($plans | Where-Object { "$($_.GroupType)" -eq 'Assigned' } | ForEach-Object { [ordered]@{ g = $_.GroupObjectId; n = $(if (-not ($_.AddN + $_.RemN)) { $_.ActualCount }) } }) -Compress) } -Query 'UPDATE l SET DecidedAtUtc = SYSUTCDATETIME(), DecidedMembers = COALESCE(x.n, (SELECT COUNT(*) FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = x.g)) FROM eps.TgtMemberList l JOIN OPENJSON(@j) WITH (g UNIQUEIDENTIFIER, n INT) x ON x.g = l.GroupObjectId')
    }
    $exp = $null
    if ($null -ne $picks -and @($picks).Count) {
        foreach ($pg in @($picks | Group-Object { $_.GroupObjectId })) {
            $pl = @($plans | Where-Object { $_.GroupObjectId -eq $pg.Name })[0]; if (-not $pl) { continue }
            $pl.PickInScope = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ g = [guid]$pg.Name; j = (ConvertTo-Json -InputObject @($pg.Group | ForEach-Object { $_.MemberId }) -Compress) } -Query "SELECT DISTINCT CONVERT(NVARCHAR(40), j.ObjectId) AS I FROM eps.TgtJudge j JOIN OPENJSON(@j) x ON j.ObjectId = CONVERT(UNIQUEIDENTIFIER, x.value) JOIN eps.TgtVerdict v ON v.Sig = j.Sig JOIN eps.TgtWant w ON w.Kind = 'M' AND w.FilterId = v.FilterId AND w.GroupObjectId = @g" | Where-Object { $_ -and $_.I } | ForEach-Object { "$($_.I)".ToLowerInvariant() })
        }
        try { $exp = Invoke-EpsTgtExpiredPicks -ConnectionString $ConnectionString -RunId $RunId -Settings $s -Hold "$hold" -Due $picks -Plans @(@($plans) + @($bgPlans)) -Log $Log } catch { & $Log 'Warning' "  hand-picked members past their end date: not handled this run ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        if ($exp) { if (-not $first) { $first = "$($exp.FirstFailed)" }; $sum.Applied += [int]$exp.Removed; $sum.Failed += [int]$exp.Failed; $sum.PartHeld += $(if ([int]$exp.Held) { 1 } else { 0 }); $sum.HeldRemoves += [int]$exp.Held; foreach ($k in @($exp.Kept)) { & $Log 'Info' "  end date: $k" }; foreach ($a in @($exp.Alerts)) { $alerts.Add($a) } }
    }
    if ($alerts.Count -or (-not $Queue -and @($snap.OpenStops.Groups | Where-Object { $_ }).Count)) { [void](Send-EpsTgtStopAlert -ConnectionString $ConnectionString -Rows @($alerts) -What 'EPS-assigned groups: membership writes stopped') }
    if (-not $Queue -and -not $sum.Throttled) { Set-EpsTgtHandover -ConnectionString $ConnectionString }   # what was handed over is done
    if (-not $Queue) { try { [void](Clear-EpsTgtUnusedFingerprints -ConnectionString $ConnectionString) } catch { } }
    if (-not $dry) { foreach ($p in $plans) { if ($p.Status -eq 'ok') { foreach ($a in @($p.Anomalies | Where-Object { "$_" -match 'taken out of' })) { $warn.Add("$($p.Name): $a") } } } }
    $bigText = if ($warn.Count -and -not $hold) { "$((@($warn | Select-Object -First 3)) -join '. ')$(if ($warn.Count -gt 3) { ". $($warn.Count - 3) more - see the run's log" }). What to check: the tag or the rule changed before the run, and who lost what the policy gives." } else { '' }
    if ("$bigText".Length -gt 1000) { $bigText = $bigText.Substring(0, 997) + '...' }
    $planned = 0; foreach ($p in @(@($plans) + @($bgPlans))) { if ($p.Status -eq 'ok') { $planned += $(if ($p.Contains('AddN')) { $p.AddN + $p.RemN } else { @($p.Adds).Count + @($p.Removes).Count }) } }
    $num.changes = $planned; $num.written = $sum.Applied; $num.throttled = $sum.Throttled; $num.waiting = $(if ($wr) { $wr.Waiting } else { 0 })
    if ($wr -and $wr.Seen.N) { $num.seenToWrittenAvgSeconds = [math]::Round($wr.Seen.Sum / $wr.Seen.N, 1); $num.seenToWrittenMaxSeconds = $wr.Seen.Max }
    $nm = Read-EpsScaleMeter -Meter $mt; foreach ($k in 'calls', 'writeRequests', 'tooMany', 'waitSeconds') { $num[$k] = $nm[$k] }; if (-not $Queue) { $nm.people = $num.people; $nm.changes = $planned; $nm.written = $sum.Applied; Add-EpsScaleNumbers -ConnectionString $ConnectionString -What 'fill' -Numbers $nm }
    $num.peakMB = [math]::Round([System.Diagnostics.Process]::GetCurrentProcess().PeakWorkingSet64 / 1MB); $num.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$RunId; n = ($num | ConvertTo-Json -Compress) } -Query "UPDATE eps.Run SET SummaryJson = JSON_MODIFY(COALESCE(CASE WHEN ISJSON(SummaryJson) = 1 THEN SummaryJson END, N'{}'), '$.Numbers', JSON_QUERY(@n)) WHERE RunId = @id") } catch { }
    & $Log 'Info' "  numbers: $($num.people) person(s) and device(s) with new values; $planned change(s) found in $($num.compareSeconds) s, $($sum.Applied) written in $($num.writeSeconds) s$(if ($wr -and $wr.Seen.N) { ", from seen to written $($num.seenToWrittenAvgSeconds) s on average, $($num.seenToWrittenMaxSeconds) s at most" }); $($num.peakMB) MB at the highest"
    $result = if ($sum.Failed -and $sum.Applied) { 'partial' } elseif ($sum.Failed) { 'failed' } elseif ($sum.Throttled) { 'throttled' } elseif ($hold -or $sum.Stopped) { 'stopped' } elseif ($sum.DryRun -and -not $sum.Applied) { 'dryrun' } else { 'ok' }
    @{ OutOfTime = [bool]($wr -and $wr.OutOfTime); RemovalWarning = $bigText; Result = $result; AdvanceDelta = ($result -notin 'throttled', 'failed', 'partial' -and -not $sum.Unavailable); Summary = $sum; Plans = @(@($plans) + @($bgPlans)); Hold = $hold; Numbers = $num
       Objects = $(if ($Queue) { $num.people } else { [int]$snap.Totals.user + [int]$snap.Totals.device }); Planned = $planned; Applied = $sum.Applied; Failed = $sum.Failed; Held = [bool]($hold -or $sum.Stopped); HeldRemovals = [int]$sum.HeldRemoves
       FailedReason = $(if ($sum.Failed) { "$(if ($first) { $first } else { 'a member change failed' })$(if ($sum.Failed -gt 1) { " (and $($sum.Failed - 1) more - see the run's log)" })" })
       PartlyHeld = $(if ($sum.PartHeld) { "Partly held: $($sum.HeldRemoves) removal(s) wait for a review; $($sum.AddsApplied) addition(s) written" })
       HeldReason = $(if ($hold) { "no write: $hold" } elseif ($sum.Stopped) { "stopped by a safety limit: $($sum.Stopped) group(s) - let it through once on the run page or Operations > Guards$(if ($sum.PartHeld) { "; partly held: $($sum.HeldRemoves) removal(s) wait for a review, $($sum.AddsApplied) addition(s) written" })" })
       Text = "$($sum.Groups) group(s): $($sum.Applied) member change(s) written, $($sum.Failed) failed, $($sum.Throttled) left for a resume, $($sum.Stopped) group(s) stopped, $($sum.PartHeld) partly held ($($sum.HeldRemoves) removal(s) wait), $($sum.DryRun) dry-run, $($sum.Unavailable) could not be evaluated$(if ($sum.Undecided) { ", $($sum.Undecided) object(s) left as they are (a value the rule reads is not available)" })$(if ($exp -and $exp.Removed) { ", $($exp.Removed) hand-picked member(s) taken out at their end date" })$(if ($hold) { " - no write: $hold" })"; ExpiredPicks = $exp }
}

function Save-EpsTgtPeopleGroups {
    <# SQL. The groups a few people are in, as just read from Entra (-MemberOf: person -> set of group ids; whole, or the person is not given), into the stored lists of the
       groups EPS fills. These people may be judged now. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$RunId, [Parameter(Mandatory)][hashtable]$MemberOf, [string[]]$Ids = @())
    if (-not $Ids.Count) { return }
    $pairs = @(foreach ($i in $Ids) { foreach ($g in $MemberOf[$i]) { [ordered]@{ p = $i; g = "$g" } } })
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ run = [guid]$RunId; i = (ConvertTo-Json -InputObject $Ids -Compress); j = (ConvertTo-Json -InputObject $pairs -Compress) } -Query @"
SET NOCOUNT ON; SET XACT_ABORT ON;
SELECT CONVERT(UNIQUEIDENTIFIER, value) AS P INTO #p FROM OPENJSON(@i); CREATE UNIQUE CLUSTERED INDEX ix ON #p (P);
SELECT DISTINCT x.p AS P, x.g AS G INTO #m FROM OPENJSON(@j) WITH (p UNIQUEIDENTIFIER, g UNIQUEIDENTIFIER) x JOIN eps.TgtMemberList l ON l.GroupObjectId = x.g JOIN eps.TgtGroupSnap s ON s.ObjectId = x.g AND s.GroupType = N'Assigned'; CREATE UNIQUE CLUSTERED INDEX ix ON #m (P, G);
CREATE TABLE #t (G UNIQUEIDENTIFIER NOT NULL, D INT NOT NULL);
BEGIN TRAN;
DELETE m OUTPUT DELETED.GroupObjectId, -1 INTO #t FROM eps.TgtMemberSnap m JOIN #p p ON p.P = m.MemberId JOIN eps.TgtGroupSnap s ON s.ObjectId = m.GroupObjectId AND s.GroupType = N'Assigned' WHERE NOT EXISTS (SELECT 1 FROM #m x WHERE x.P = m.MemberId AND x.G = m.GroupObjectId);
INSERT INTO eps.TgtMemberSnap (GroupObjectId, MemberId, DisplayName, MemberType, SeenAtUtc) OUTPUT INSERTED.GroupObjectId, 1 INTO #t
SELECT x.G, x.P, LEFT(o.DisplayName, 400), COALESCE(o.ObjectType, N'user'), $($script:EpsTgtScaleKept) FROM #m x LEFT JOIN eps.TgtObject o ON o.ObjectId = x.P WHERE NOT EXISTS (SELECT 1 FROM eps.TgtMemberSnap m WHERE m.GroupObjectId = x.G AND m.MemberId = x.P);
UPDATE s SET MemberCount = CASE WHEN s.MemberCount + t.D < 0 THEN 0 ELSE s.MemberCount + t.D END FROM eps.TgtGroupSnap s JOIN (SELECT G, SUM(D) AS D FROM #t GROUP BY G) t ON t.G = s.ObjectId;
UPDATE t SET Ready = 1 FROM eps.TgtFillTaken t JOIN #p p ON p.P = t.ObjectId WHERE t.RunId = @run;
COMMIT;
"@)
}

function Save-EpsTgtPins {
    # SQL. The tags this process has just written (id -> @{ attribute = value }) -> the stored values: they win over a read that may still give the old ones
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$Pinned = @{})
    $rows = @(foreach ($i in $Pinned.Keys) { foreach ($a in $Pinned[$i].Keys) { if ("$a" -match '^extensionAttribute([1-9]|1[0-5])$') { [ordered]@{ i = "$i"; a = "$.$a"; v = $Pinned[$i][$a] } } } })
    foreach ($a in @($rows | Group-Object { $_.a })) {
        for ($k = 0; $k -lt $a.Count; $k += 5000) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ j = (ConvertTo-Json -InputObject @($a.Group[$k..([math]::Min($a.Count, $k + 5000) - 1)]) -Compress) } -Query "UPDATE o SET AttrJson = JSON_MODIFY(JSON_MODIFY(o.AttrJson, '$($a.Name)', N''), 'strict $($a.Name)', x.v), ChangedAtUtc = SYSUTCDATETIME() FROM eps.TgtObject o JOIN OPENJSON(@j) WITH (i UNIQUEIDENTIFIER, v NVARCHAR(1024)) x ON x.i = o.ObjectId WHERE ISJSON(o.AttrJson) = 1") }
    }
}

function Invoke-EpsTgtQueueFillScaled {
    <# Invoke-EpsTgtScopedFill on the new road: the WHOLE queue in one run, one decision per group. Up to EpsTgtScaleLiveMax people are read live by id (values and groups); more: Microsoft's
       change links are read and the stored values judged, and only who is not stored yet is read by id. The rows stay in the queue until the run has ended; one person
       that makes the read fail is named, stays, and the others go on. -OuterRunId: called by a full run between two of its slices (it holds the lease).
       -MaxPeople / -MaxSeconds (a check): of a longer queue only the newest of that many are read, who comes in is written and nobody is taken out - a group is decided on everybody who
       leaves it, by the run that takes the whole queue; after the time no new slice is begun. Then .Handover is true and everybody stays in the queue.
       Never throws. -> the answer of Invoke-EpsTgtScopedFill + Handover #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Trigger = 'directory', [int]$MaxPasses = 5, [hashtable]$Pinned = @{}, [string]$OuterRunId = '', [int]$MaxPeople = 0, [int]$MaxSeconds = 0, [scriptblock]$Log = { param($l, $m) })
    $out = @{ Runs = [System.Collections.Generic.List[string]]::new(); Objects = 0; Applied = 0; Failed = 0; Calls = 0; Seconds = 0.0; Reason = ''; Handover = $false }
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $later = @{}; $until = if ($MaxSeconds) { [datetime]::UtcNow.AddSeconds($MaxSeconds) }
    $q1 = { param($q, $p = @{}) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q -Timeout 600 }
    try {
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name $script:EpsTgtFillSwitch -Default 'true')" -eq 'false') { $out.Reason = 'switched off'; return $out }
        if (-not (Get-EpsTgtFillsGroups -ConnectionString $ConnectionString)) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query 'DELETE FROM eps.TgtFillQueue'); $out.Reason = 'EPS fills groups is off'; return $out }
        for ($pass = 0; $pass -lt $MaxPasses; $pass++) {
            if ([int](& $q1 'SELECT COUNT(*) FROM eps.TgtFillQueue') -le $later.Count) { break }
            $runId = [guid]::NewGuid().ToString()
            if (-not $OuterRunId -and -not (Request-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId)) { $out.Reason = 'another membership run is working - it takes the queue before it ends'; break }
            try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$runId; sc = (@{ trigger = $Trigger; scoped = $true } | ConvertTo-Json -Compress) } -Query "INSERT INTO eps.Run (RunId, Job, Mode, Scope) VALUES (@id, 'TargetingMembership', 'Apply', @sc)") }
            catch { if (-not $OuterRunId) { Exit-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId }; throw }
            $__epsQfBox = @{ n = 0; cs = $ConnectionString; id = [guid]$runId; up = $Log }
            $rlog = { param($l, $m) $__epsQfBox.n++; try { Invoke-EpsSql -ConnectionString $__epsQfBox.cs -NonQuery -Parameters @{ r = $__epsQfBox.id; s = $__epsQfBox.n; l = "$l"; m = "$m" } -Query 'INSERT INTO eps.RunLog (RunId, Seq, Level, Message) VALUES (@r, @s, @l, @m)' | Out-Null } catch { }; try { & $__epsQfBox.up $l $m } catch { } }
            $res = $null; $err = $null; $t0 = $sw.Elapsed.TotalSeconds; $calls = 0; $n = 0; $miss = 0
            try {
                $all = [int](& $q1 'SELECT COUNT(*) FROM eps.TgtFillQueue'); $big = $MaxPeople -gt 0 -and $all -gt $MaxPeople; $liveAll = $big -or $all -le $script:EpsTgtScaleLiveMax
                if ($big) { Save-EpsTgtPins -ConnectionString $ConnectionString -Pinned $Pinned }   # the run that takes the rest judges the stored values
                if (-not $liveAll) {
                    # many: the stored values are brought up to now by the change links first (who they bring joins the queue, then it is taken)
                    foreach ($t in 'user', 'device') { if ([int](& $q1 'SELECT COUNT(*) FROM (SELECT TOP (1) 1 AS a FROM eps.TgtFillQueue WHERE ObjectType = @t) x' @{ t = $t })) { $od = Invoke-EpsTgtObjectDelta -ConnectionString $ConnectionString -Type $t -RunId $runId -NoFull -Log $rlog; if ($od.NeedsFull) { throw "the $($t)s must be read whole first ($($od.NeedsFull)) - the next sync run does it" } } }
                    [void](Invoke-EpsTgtGroupDeltaScaled -ConnectionString $ConnectionString -Log $rlog); Save-EpsTgtPins -ConnectionString $ConnectionString -Pinned $Pinned
                }
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ r = [guid]$runId; l = (ConvertTo-Json -InputObject @($later.Keys) -Compress); top = $(if ($big) { $MaxPeople } else { [int]::MaxValue }) } -Query 'DELETE FROM eps.TgtFillTaken; INSERT INTO eps.TgtFillTaken (ObjectId, ObjectType, QueuedAtUtc, RunId) SELECT TOP (@top) q.ObjectId, q.ObjectType, q.QueuedAtUtc, @r FROM eps.TgtFillQueue q WHERE q.ObjectId NOT IN (SELECT CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@l)) ORDER BY q.QueuedAtUtc DESC')
                $n = [int](& $q1 'SELECT COUNT(*) FROM eps.TgtFillTaken')
                & $rlog 'Info' $(if ($big) { "fill ($Trigger): $all person(s) and device(s) wait - the newest $n are read now and put in where they belong; the rest, and who leaves a group, is done by the membership run" } else { "fill ($Trigger): $n person(s) and device(s) - only these are put in or taken out, under the same rules" })

                # one by one: everybody of a small queue, else who is not stored yet
                $after = [guid]::Empty; $before = 0; $seen = @{ N = 0; Sum = 0L; Max = 0 }
                # what a full run still had to do for the people read now is worked out again here
                $mine = { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ r = [guid]$runId } -Query 'DELETE w FROM eps.TgtMemberWork w JOIN eps.TgtFillTaken t ON t.ObjectId = w.MemberId AND t.Ready = 1 WHERE w.State <> 1 AND w.RunId <> @r') }
                while ($true) {
                    $sl = @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout 600 -Parameters @{ a = $after; all = [int]$liveAll } -Query 'SELECT TOP (1000) CONVERT(NVARCHAR(40), t.ObjectId) AS I, t.ObjectType AS T FROM eps.TgtFillTaken t WHERE t.ObjectId > @a AND (@all = 1 OR NOT EXISTS (SELECT 1 FROM eps.TgtObject o WHERE o.ObjectId = t.ObjectId)) ORDER BY t.ObjectId' | Where-Object { $_ -and $_.I })
                    if (-not $sl.Count) { break }; $after = [guid]$sl[-1].I
                    $sc = Get-EpsTgtScopedRead -ConnectionString $ConnectionString -RunId $runId -Pinned $Pinned -Log $rlog -Ids @{ user = @($sl | Where-Object { "$($_.T)" -eq 'user' } | ForEach-Object { "$($_.I)".ToLowerInvariant() }); device = @($sl | Where-Object { "$($_.T)" -eq 'device' } | ForEach-Object { "$($_.I)".ToLowerInvariant() }) }
                    $calls += $sc.Calls; $miss += $sc.Failed; foreach ($k in @($sc.Bad.Keys)) { $later[$k] = $true }
                    Save-EpsTgtPeopleGroups -ConnectionString $ConnectionString -RunId $runId -MemberOf $sc.MemberOf -Ids @($sc.Only)
                    # a long queue: who comes into a group is written now, not when everybody is read
                    if (($big -or ($n -gt 1000 -and $sl.Count -eq 1000)) -and $sc.Only.Count) {
                        if ($OuterRunId) { & $mine }
                        $ao = Invoke-EpsTgtMembershipScaled -ConnectionString $ConnectionString -RunId $runId -Queue -AddsOnly -OuterRunId $(if ($OuterRunId) { $OuterRunId } else { $runId }) -Until $until -Log $rlog; $before += [int]$ao.Applied; if ($ao.Seen) { $seen.N += $ao.Seen.N; $seen.Sum += $ao.Seen.Sum; $seen.Max = [math]::Max($seen.Max, $ao.Seen.Max) }
                    }
                }
                if (-not $liveAll) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Query 'UPDATE t SET Ready = 1 FROM eps.TgtFillTaken t JOIN eps.TgtObject o ON o.ObjectId = t.ObjectId AND o.Deleted = 0 WHERE t.Ready = 0') }
                $out.Calls += $calls; $ready = if ($big) { 0 } else { [int](& $q1 'SELECT COUNT(*) FROM eps.TgtFillTaken WHERE Ready = 1') }
                if ($ready) {
                    if ($OuterRunId) { & $mine }
                    $res = Invoke-EpsTgtMembershipScaled -ConnectionString $ConnectionString -RunId $runId -Queue -OuterRunId $OuterRunId -SeenBefore $seen -Until $until -Log $rlog
                    if ($before) { $res.Applied = [int]$res.Applied + $before; $res.Planned = [int]$res.Planned + $before; & $rlog 'Info' "fill: $before of them written while the queue was still read" }
                }
                # handled: off the queue - but not who was queued again meanwhile, nor who has to be tried again
                if ($big -or ($res -and $res.OutOfTime)) { $out.Handover = $true; if ($big) { $res = @{ Applied = $before; Planned = $before; Failed = 0; Text = "$before put in by this check" } } else { & $rlog 'Info' "fill: $MaxSeconds s are over - the rest is done by the membership run" } }
                else { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ l = (ConvertTo-Json -InputObject @($later.Keys) -Compress) } -Query 'DELETE q FROM eps.TgtFillQueue q JOIN eps.TgtFillTaken t ON t.ObjectId = q.ObjectId AND q.QueuedAtUtc <= t.QueuedAtUtc WHERE q.ObjectId NOT IN (SELECT CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@l))') }
                $out.Objects += $ready
                if ($res) { $out.Applied += [int]$res.Applied; $out.Failed += [int]$res.Failed; & $rlog 'Info' "fill: $($res.Text) ($calls read call(s) to Graph, $([math]::Round($sw.Elapsed.TotalSeconds - $t0, 1)) s)" }
            } catch { $err = "$($_.Exception.Message)"; try { & $rlog 'Error' "fill: $err - the people stay in the queue" } catch { } }
            finally {
                $st = if ($err -or ($res -and $res.Failed)) { 'Failed' } elseif ($res -and $res.Held) { 'Held' } else { 'Succeeded' }
                try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query 'DELETE FROM eps.TgtFillTaken') } catch { }
                try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]$runId; s = $st; o = $n; p = [int]$(if ($res) { $res.Planned } else { 0 }); a = [int]$(if ($res) { $res.Applied } else { 0 }); h = $(if ($err) { $err.Substring(0, [math]::Min(1000, $err.Length)) } elseif ($res -and $res.Held) { "$($res.HeldReason)" } elseif ($res -and $res.PartlyHeld) { "$($res.PartlyHeld)" } else { [DBNull]::Value }); w = "$(if ($res) { $res.RemovalWarning })"
                    sc = (@{ trigger = $Trigger; scoped = $true; objects = $n; graphReads = $calls; seconds = [math]::Round($sw.Elapsed.TotalSeconds - $t0, 1) } | ConvertTo-Json -Compress) } -Query "UPDATE eps.Run SET Status = @s, EndedAtUtc = SYSUTCDATETIME(), Objects = @o, Planned = @p, Applied = @a, HeldReason = @h, Scope = @sc, SummaryJson = CASE WHEN @w = N'' THEN SummaryJson ELSE JSON_MODIFY(COALESCE(CASE WHEN ISJSON(SummaryJson) = 1 THEN SummaryJson END, N'{}'), '$.GuardWarning', @w) END WHERE RunId = @id") } catch { }
                if (-not $OuterRunId) { Exit-EpsTgtFillLease -ConnectionString $ConnectionString -Holder $runId }
                $out.Runs.Add($runId)
            }
            if ($err -or $out.Handover) { break }
        }
    } catch { $out.Reason = "the fill could not run: $((("$($_.Exception.Message)") -split "`n")[0])"; try { & $Log 'Warning' $out.Reason } catch { } }
    $out.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    $out
}

# ---- a very large change goes to the membership job (DESIGN 20.10) ---------------------------------------------------------------------------
$script:EpsTgtHandSend = { if (-not $env:EPS_STORAGE_ACCOUNT) { return @{ Ok = $false; Reason = 'this process has no job queue' } }; Send-EpsJobMessage -StorageAccount $env:EPS_STORAGE_ACCOUNT -AcaJobName 'caj-eps-tgtmember' -Env @{ EPS_TGT_TRIGGER = 'fill' } }
function Set-EpsTgtHandover {
    # SQL. The note that the membership job has to do a large change (-Open), or that it is done
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Open)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsTgtHandState; v = "{`"open`":$([int][bool]$Open)}"; o = [int][bool]$Open } -Query 'UPDATE eps.MonitorState SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n; IF @@ROWCOUNT = 0 AND @o = 1 INSERT INTO eps.MonitorState (Name, Value) VALUES (@n, @v);')
}
function Request-EpsTgtHandover {
    <# ENGINE. Starts the membership job for a large change: one message on its queue (the start the scheduler uses, no new right). Not while a full membership run is going (it takes the
       queue), not twice within ten minutes. -Again: only when an earlier one was started and never came to its end. Ok = false: the caller does it itself.
       -> @{ Ok; Sent; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Again)
    $s = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $script:EpsTgtHandState } -Query "SELECT JSON_VALUE(Value, '$.open') AS O, DATEDIFF(SECOND, UpdatedAtUtc, SYSUTCDATETIME()) AS Age FROM eps.MonitorState WHERE Name = @n AND ISJSON(Value) = 1" | Where-Object { $_ })[0]
    $open = $s -and "$($s.O)" -eq '1'; if ($Again -and -not $open) { return @{ Ok = $true; Sent = $false; Text = '' } }
    foreach ($k in 'TargetingMembership.Enabled', 'Platform.JobsEnabled') { if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name $k -Default 'true')" -eq 'false') { return @{ Ok = $false; Sent = $false; Text = 'the membership job is switched off' } } }
    if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'TargetingMembership' AND Status = N'Running' AND ISNULL(Scope, N'') NOT LIKE N'%scoped%' AND StartedAtUtc > DATEADD(DAY, -7, SYSUTCDATETIME())")) { return @{ Ok = $true; Sent = $false; Text = 'a membership run is going - it takes the rest' } }
    if ($open -and [int]$s.Age -lt $script:EpsTgtHandAgainSeconds) { return @{ Ok = $true; Sent = $false; Text = 'the membership job was started for the rest already' } }
    $r = & $script:EpsTgtHandSend; if (-not $r.Ok) { return @{ Ok = $false; Sent = $false; Text = "the membership job could not be started ($($r.Reason))" } }
    Set-EpsTgtHandover -ConnectionString $ConnectionString -Open
    @{ Ok = $true; Sent = $true; Text = "the membership job is started for the rest$(if ($Again) { ' again: the run before did not come to its end' })" }
}
function Invoke-EpsTgtQueueFillShort {
    # ENGINE. The fill of a 5-minute check: what can be done in a short time here, the rest by the membership job; where that cannot be started, all of it here, as before
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Trigger = 'directory', [hashtable]$Pinned = @{}, [scriptblock]$Log = { param($l, $m) })
    $r = Invoke-EpsTgtQueueFillScaled -ConnectionString $ConnectionString -Trigger $Trigger -Pinned $Pinned -MaxPeople $script:EpsTgtCheckPeople -MaxSeconds $script:EpsTgtCheckSeconds -Log $Log
    if (-not $r.Handover) { return $r }
    $h = try { Request-EpsTgtHandover -ConnectionString $ConnectionString } catch { @{ Ok = $false; Text = (("$($_.Exception.Message)") -split "`n")[0] } }
    $r.Reason = $h.Text; & $Log $(if ($h.Ok) { 'Info' } else { 'Warning' }) "a large change: $($h.Text)$(if (-not $h.Ok) { ' - it is done here' })"
    if ($h.Ok) { return $r }
    $x = Invoke-EpsTgtQueueFillScaled -ConnectionString $ConnectionString -Trigger $Trigger -Pinned $Pinned -Log $Log
    foreach ($k in 'Applied', 'Failed', 'Calls', 'Objects', 'Seconds') { $r[$k] += $x[$k] }; foreach ($i in $x.Runs) { $r.Runs.Add($i) }; $r.Handover = $false; $r.Reason = "$($x.Reason)"; $r
}

# ---- the numbers for the proof (DESIGN 20.10) ----------------------------------------------------------------------------------------------------
function Get-EpsScaleMeter { @{ Sw = [System.Diagnostics.Stopwatch]::StartNew(); Calls = $script:EpsGraphUse.Calls; Waits = $script:EpsGraphUse.Waits; WaitSeconds = $script:EpsGraphUse.WaitSeconds; Sent = [int]$script:EpsTgtThrottle.Requests; Slow = [int]$script:EpsTgtThrottle.Throttled; Waited = [int]$script:EpsTgtThrottle.Waited } }
function Read-EpsScaleMeter {
    # What was used since Get-EpsScaleMeter: calls to Graph, its "too many requests" (calls and member writes), seconds waited, the process's highest memory, and how long the process has lived
    param([Parameter(Mandatory)][hashtable]$Meter)
    $p = [System.Diagnostics.Process]::GetCurrentProcess()
    [ordered]@{ seconds = [math]::Round($Meter.Sw.Elapsed.TotalSeconds, 1); calls = $script:EpsGraphUse.Calls - $Meter.Calls; writeRequests = [int]$script:EpsTgtThrottle.Requests - $Meter.Sent; tooMany = $script:EpsGraphUse.Waits - $Meter.Waits + [int]$script:EpsTgtThrottle.Throttled - $Meter.Slow
                waitSeconds = $script:EpsGraphUse.WaitSeconds - $Meter.WaitSeconds + [int]$script:EpsTgtThrottle.Waited - $Meter.Waited; peakMB = [math]::Round($p.PeakWorkingSet64 / 1MB); processSeconds = [math]::Round(([datetime]::Now - $p.StartTime).TotalSeconds) }
}
function Add-EpsScaleNumbers {
    <# SQL. Adds one piece of work (-What: check, whole-user, whole-device, passkey-read, fill) to the numbers of its day: how often, the sums, the longest, the highest. One row per
       weekday and kind (a week back, never more rows). Numbers only, no names. Never throws #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$What, [Parameter(Mandatory)]$Numbers)
    try {
        $epsSnCs = $ConnectionString; $epsSnDay = [datetime]::UtcNow; $epsSnName = "scale.numbers.$([int]$epsSnDay.DayOfWeek).$What"; $epsSnNow = $Numbers
        [void](Invoke-EpsTgtLocked -ConnectionString $ConnectionString -Name 'eps:scale-numbers' -Wait 10 -Body {
            $o = try { "$(Invoke-EpsSql -ConnectionString $epsSnCs -Scalar -Parameters @{ n = $epsSnName } -Query 'SELECT Value FROM eps.MonitorState WHERE Name = @n')" | ConvertFrom-Json -AsHashtable -DateKind String } catch { $null }
            $d = $epsSnDay.ToString('yyyy-MM-dd'); if (-not $o -or "$($o.day)" -ne $d) { $o = [ordered]@{ day = $d; what = $What; runs = 0 } }
            $o.runs = [int]$o.runs + 1
            foreach ($k in @($epsSnNow.Keys)) { $v = $epsSnNow[$k]; if ($null -eq $v) { continue }; if ($k -eq 'peakMB') { $o.peakMB = [math]::Max([double]$o.peakMB, [double]$v) } else { $o[$k] = [math]::Round([double]$o[$k] + [double]$v, 1) }; if ($k -in 'seconds', 'processSeconds', 'sincePrevious') { $o["$($k)Max"] = [math]::Max([double]$o["$($k)Max"], [double]$v) } }
            $o.last = $epsSnDay.ToString('HH:mm:ss')
            [void](Invoke-EpsSql -ConnectionString $epsSnCs -NonQuery -Parameters @{ n = $epsSnName; v = ($o | ConvertTo-Json -Compress) } -Query 'UPDATE eps.MonitorState SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n; IF @@ROWCOUNT = 0 INSERT INTO eps.MonitorState (Name, Value) VALUES (@n, @v);')
        })
    } catch { }
}
function Save-EpsRunReadNumbers {
    # SQL. The numbers of a whole read on its run ($.Numbers, the run page). Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, $RunId, [Parameter(Mandatory)]$Numbers)
    if (-not $RunId) { return }
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [guid]"$RunId"; n = ($Numbers | ConvertTo-Json -Depth 4 -Compress) } -Query "UPDATE eps.Run SET SummaryJson = JSON_MODIFY(COALESCE(CASE WHEN ISJSON(SummaryJson) = 1 THEN SummaryJson END, N'{}'), '$.Numbers', JSON_QUERY(@n)) WHERE RunId = @id") } catch { }
}

function Add-EpsTgtChangedToQueue {
    # SQL. Who a change link of the users or devices brought since -Since goes to the queue of the fill; after a full read only whose watched value really changed. -> how many
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)]$Since, [switch]$Full)
    $who = if ($Full) { 'SELECT DISTINCT c.ObjectId FROM eps.TgtObjectChange c JOIN eps.TgtObject o ON o.ObjectId = c.ObjectId AND o.Deleted = 0 WHERE c.ObjectType = @t AND c.AtUtc >= @s' } else { 'SELECT o.ObjectId FROM eps.TgtObject o WHERE o.ObjectType = @t AND o.ChangedAtUtc >= @s AND o.Deleted = 0' }
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 600 -Parameters @{ t = $Type; s = $Since } -Query @"
SET NOCOUNT ON; SELECT ObjectId INTO #w FROM ($who) x;
UPDATE q SET QueuedAtUtc = SYSUTCDATETIME(), Source = N'directory' FROM eps.TgtFillQueue q JOIN #w w ON w.ObjectId = q.ObjectId;
INSERT INTO eps.TgtFillQueue (ObjectId, ObjectType, Source) SELECT w.ObjectId, @t, N'directory' FROM #w w WHERE NOT EXISTS (SELECT 1 FROM eps.TgtFillQueue q WHERE q.ObjectId = w.ObjectId);
SELECT COUNT(*) FROM #w;
"@)
}

$script:EpsTgtChangeState = 'tgtChange.check'
function Invoke-EpsTgtChangeCheck {
    <# THE CHECK FOR CHANGES (DESIGN 20.9 point 2, every 5 minutes: Invoke-EpsDirectoryChangeRun). It never reads everybody. Users, devices and group members by Microsoft's change links; who
       changed is judged and written at once. One check at a time: a second one ends at once. A part that cannot be read keeps its link, is said, and does not stop the others.
       -> @{ State = ok | partly | busy | off; Queued; Applied; Failed; Calls; Seconds; SincePrevious (seconds: the longest a change can have waited); Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, $RunId, [scriptblock]$Log = { param($l, $m) })
    if (-not (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership')) { return @{ State = 'off'; Queued = 0; Applied = 0; Failed = 0; Calls = 0; Seconds = 0; SincePrevious = $null; Text = 'this installation does not use it' } }
    $epsCcCs = $ConnectionString; $epsCcLog = $Log; $epsCcRun = $RunId; $sw = [System.Diagnostics.Stopwatch]::StartNew(); $mt = Get-EpsScaleMeter
    $r = Invoke-EpsTgtLocked -ConnectionString $ConnectionString -Name 'eps:tgt-change-check' -Wait 0 -Body {
        $was = Invoke-EpsSql -ConnectionString $epsCcCs -Scalar -Parameters @{ n = $script:EpsTgtChangeState } -Query "SELECT DATEDIFF(SECOND, TRY_CONVERT(DATETIME2, JSON_VALUE(Value, '$.at')), SYSUTCDATETIME()) FROM eps.MonitorState WHERE Name = @n AND ISJSON(Value) = 1"
        $at = "$(Invoke-EpsSql -ConnectionString $epsCcCs -Scalar -Query 'SELECT CONVERT(NVARCHAR(33), SYSUTCDATETIME(), 126)')"; $bad = [System.Collections.Generic.List[string]]::new(); $gd = $null
        foreach ($t in 'user', 'device') { try { $od = Invoke-EpsTgtObjectDelta -ConnectionString $epsCcCs -Type $t -RunId $epsCcRun -NoFull -Log $epsCcLog; if ($od.NeedsFull) { $bad.Add("$($t)s: they must be read whole first ($($od.NeedsFull)) - the next sync run does it") } } catch { $bad.Add("$($t)s: $((("$($_.Exception.Message)") -split "`n")[0])") } }
        try { $gd = Invoke-EpsTgtGroupDeltaScaled -ConnectionString $epsCcCs -Log $epsCcLog; if ($gd.FailedBatches) { $bad.Add("$($gd.FailedBatches) batch(es) of groups") } } catch { $bad.Add("group members: $((("$($_.Exception.Message)") -split "`n")[0])") }
        $qn = [int](Invoke-EpsSql -ConnectionString $epsCcCs -Scalar -Query 'SELECT COUNT(*) FROM eps.TgtFillQueue')
        $f = if ($qn) { Invoke-EpsTgtQueueFillShort -ConnectionString $epsCcCs -Trigger 'changes' -Log $epsCcLog }
        if (-not ($f -and $f.Handover)) { try { $ha = Request-EpsTgtHandover -ConnectionString $epsCcCs -Again; if ($ha.Sent) { & $epsCcLog 'Warning' "a large change: $($ha.Text)" } } catch { } }
        if (-not $bad.Count) { [void](Invoke-EpsSql -ConnectionString $epsCcCs -NonQuery -Parameters @{ n = $script:EpsTgtChangeState; v = (@{ at = $at } | ConvertTo-Json -Compress) } -Query 'MERGE eps.MonitorState WITH (HOLDLOCK) AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);') }
        foreach ($b in $bad) { & $epsCcLog 'Warning' "check for changes: $b - not read now, its link is kept; nobody counts as unchanged because of it" }
        @{ State = $(if ($bad.Count) { 'partly' } else { 'ok' }); Queued = $qn; Applied = $(if ($f) { $f.Applied } else { 0 }); Failed = $(if ($f) { $f.Failed } else { 0 }); Calls = $(if ($gd) { $gd.Calls } else { 0 }) + $(if ($f) { $f.Calls } else { 0 }); SincePrevious = $was; Handover = [bool]($f -and $f.Handover); Bad = $bad.ToArray(); Reason = "$(if ($f) { $f.Reason })" }
    }
    if (-not $r) { return @{ State = 'busy'; Queued = 0; Applied = 0; Failed = 0; Calls = 0; Seconds = 0; SincePrevious = $null; Text = 'another check is still at work' } }
    $r.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $r.Text = "check for changes: $($r.Queued) person(s) and device(s) to judge, $($r.Applied) member change(s) written in $($r.Seconds) s$(if ($null -ne $r.SincePrevious) { "; the check before was $($r.SincePrevious) s earlier - no change waited longer than that to be seen" })$(if ($r.Bad.Count) { "; not read: $($r.Bad -join ', ')" })$(if ($r.Reason) { " - $($r.Reason)" })"
    & $Log 'Info' $r.Text
    $nm = Read-EpsScaleMeter -Meter $mt; $nm.people = $r.Queued; $nm.written = $r.Applied; $nm.failed = $r.Failed; $nm.withChanges = [int]($r.Queued -gt 0); $nm.notWhole = [int]($r.State -ne 'ok'); $nm.handedOver = [int]$r.Handover; $nm.sincePrevious = $r.SincePrevious
    Add-EpsScaleNumbers -ConnectionString $ConnectionString -What 'check' -Numbers $nm
    $r
}

# ---- the daily read of everybody (DESIGN 20.10) --------------------------------------------------------------------------------------------
$script:EpsTgtWholeNumbers = @{ Run = '-'; N = $null }
$script:EpsTgtWholeSlackMinutes = 10   # Microsoft's copies may be some minutes behind each other: what a change link brought this short before the read is newer than its pages
function Read-EpsTgtPeopleWhole {
    <# ENGINE. Every user or device, page by page from the list, beside the checks for changes. Its change link ("from now on") is taken BEFORE the first page and used only
       where the checks have none that works; their link is never moved. A row that a check wrote since shortly before the start is newer than any page: its values stay,
       it only counts as seen. Who is in no page and was not changed meanwhile is gone - only after the last page. A read that does not come whole throws: nobody is gone,
       the pages stored are true. -> the answer of Invoke-EpsTgtObjectDelta #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type, $RunId, [scriptblock]$Log = { param($l, $m) })
    $mt = Get-EpsScaleMeter; $epsWhRs = Get-EpsTgtReadSelect -Type $Type; $epsWhCs = $ConnectionString; $epsWhType = $Type; $epsWhRun = $(if ($RunId) { [guid]"$RunId" } else { $null }); $epsWhWatched = Get-EpsTgtWatchedAttributes -Type $Type
    $st = @(Invoke-EpsSql -ConnectionString $epsWhCs -Parameters @{ r = $epsWhRs.Res } -Query 'SELECT SelectHash, LastFullUtc FROM eps.TgtDeltaLink WHERE Resource = @r')[0]
    $epsWhBase = -not ($st -and $st.LastFullUtc -and "$($st.SelectHash)" -eq $epsWhRs.Hash)   # nothing to compare with yet: no change is noted
    $t0 = @(Invoke-EpsSql -ConnectionString $epsWhCs -Parameters @{ m = $(if ($epsWhBase) { 0 } else { -$script:EpsTgtWholeSlackMinutes }) } -Query 'SELECT x.S, DATEADD(minute, @m, x.S) AS G FROM (SELECT SYSUTCDATETIME() AS S) x')[0]; $epsWhGuard = $t0.G
    $own = (Read-EpsGraphPages -Path "$($epsWhRs.Res)/delta?`$select=$($epsWhRs.Delta)&`$deltatoken=latest" -OnPage { param($epsWhNone) }).DeltaLink
    if (-not $own) { throw "$($epsWhRs.Res): Microsoft gave no change link to start from - not read whole now" }
    $epsWhSel = Get-EpsTgtFullListSelect -Type $Type; $epsWhExt = [bool]@($epsWhSel | Where-Object { $_ -in 'onPremisesExtensionAttributes', 'extensionAttributes' }).Count; $epsWhN = @{ Chg = 0; New = 0 }
    $read = Read-EpsGraphPages -Path "$($script:EpsTgtFullListPath[$Type])?`$select=$($epsWhSel -join ',')&`$top=999" -OnPage {
        param($epsWhRows)
        $epsWhRows = @($epsWhRows | Where-Object { $_.id }); if (-not $epsWhRows.Count) { return }
        $was = @{}; $ids = ConvertTo-Json -InputObject @($epsWhRows | ForEach-Object { "$($_.id)" }) -Compress
        foreach ($r in @(Invoke-EpsSql -ConnectionString $epsWhCs -Parameters @{ j = $ids } -Query 'SELECT CONVERT(NVARCHAR(40), ObjectId) AS Id, AttrJson, Deleted FROM eps.TgtObject WHERE ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))')) { if ($r -and $r.Id) { $was["$($r.Id)".ToLowerInvariant()] = @{ A = $(if ("$($r.AttrJson)") { "$($r.AttrJson)" | ConvertFrom-Json -AsHashtable } else { @{} }); Gone = [bool]$r.Deleted } } }
        $up = [System.Collections.Generic.List[object]]::new(); $cr = [System.Collections.Generic.List[object]]::new()
        foreach ($o in $epsWhRows) {
            $id = "$($o.id)".ToLowerInvariant(); $flat = ConvertTo-EpsTgtFlatAttributes -Object $o -Type $epsWhType -ExtensionsRead:$epsWhExt; $w = $was[$id]
            $same = $w -and -not $w.Gone
            if ($same) { foreach ($k in $flat.Keys) { if (-not $w.A.Contains($k) -or ($null -eq $w.A[$k]) -ne ($null -eq $flat[$k]) -or "$($w.A[$k])" -cne "$($flat[$k])") { $same = $false; break } } }
            if ($same) { continue }
            $m = [ordered]@{}; if ($w) { foreach ($k in $w.A.Keys) { $m[$k] = $w.A[$k] } }; foreach ($k in $flat.Keys) { $m[$k] = $flat[$k] }
            if ($w -and -not $epsWhBase) { foreach ($c in @(Compare-EpsTgtAttributes -Old $w.A -New $flat -Watched $epsWhWatched)) { $cr.Add([ordered]@{ o = $id; a = $c.a; ov = $c.o.Substring(0, [math]::Min(400, $c.o.Length)); nv = $c.n.Substring(0, [math]::Min(400, $c.n.Length)) }) } }
            $up.Add([ordered]@{ id = $id; n = "$($m['displayName'])"; j = ($m | ConvertTo-Json -Depth 5 -Compress) })
        }
        $x = @(Invoke-EpsSql -ConnectionString $epsWhCs -Timeout 600 -Parameters @{ ids = $ids; j = (ConvertTo-Json -InputObject $up.ToArray() -Depth 3 -Compress); c = (ConvertTo-Json -InputObject $cr.ToArray() -Depth 3 -Compress); t = $epsWhType; g = $epsWhGuard; r = $epsWhRun } -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @d TABLE (ObjectId UNIQUEIDENTIFIER NOT NULL PRIMARY KEY); DECLARE @new INT, @chg INT;
SELECT TRY_CONVERT(UNIQUEIDENTIFIER, x.id) AS ObjectId, LEFT(x.n, 400) AS N, x.j AS J INTO #up FROM OPENJSON(@j) WITH (id NVARCHAR(40), n NVARCHAR(MAX), j NVARCHAR(MAX)) x WHERE TRY_CONVERT(UNIQUEIDENTIFIER, x.id) IS NOT NULL;
UPDATE o SET DisplayName = u.N, AttrJson = u.J, Deleted = 0, ChangedAtUtc = SYSUTCDATETIME() OUTPUT inserted.ObjectId INTO @d FROM eps.TgtObject o JOIN #up u ON u.ObjectId = o.ObjectId WHERE o.ChangedAtUtc < @g;
INSERT INTO eps.TgtObject (ObjectId, ObjectType, DisplayName, AttrJson, Deleted) SELECT u.ObjectId, @t, u.N, u.J, 0 FROM #up u WHERE NOT EXISTS (SELECT 1 FROM eps.TgtObject o WITH (UPDLOCK, HOLDLOCK) WHERE o.ObjectId = u.ObjectId);
SET @new = @@ROWCOUNT;
UPDATE o SET SeenAtUtc = SYSUTCDATETIME() FROM eps.TgtObject o JOIN OPENJSON(@ids) i ON o.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, i.value);
INSERT INTO eps.TgtObjectChange (ObjectId, ObjectType, Attribute, OldValue, NewValue, RunId) SELECT d.ObjectId, @t, c.a, c.ov, c.nv, @r FROM OPENJSON(@c) WITH (o NVARCHAR(40), a NVARCHAR(100), ov NVARCHAR(400), nv NVARCHAR(400)) c JOIN @d d ON d.ObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, c.o);
SET @chg = @@ROWCOUNT; COMMIT; SELECT @new AS New, @chg AS Chg;
'@)[0]
        $epsWhN.New += [int]$x.New; $epsWhN.Chg += [int]$x.Chg
    }
    if (-not $read.Rows -and [int](Invoke-EpsSql -ConnectionString $epsWhCs -Scalar -Parameters @{ t = $Type } -Query 'SELECT COUNT(*) FROM (SELECT TOP (1) 1 AS a FROM eps.TgtObject WHERE ObjectType = @t AND Deleted = 0) x')) { throw "$($epsWhRs.Res): the list came back empty although some are stored - not believed, nobody counts as gone" }
    $gone = [math]::Max(0, [int](Invoke-EpsSql -ConnectionString $epsWhCs -NonQuery -Timeout 1800 -Parameters @{ t = $Type; s = $t0.S; g = $epsWhGuard } -Query 'UPDATE eps.TgtObject SET Deleted = 1, ChangedAtUtc = SYSUTCDATETIME() WHERE ObjectType = @t AND Deleted = 0 AND SeenAtUtc < @s AND ChangedAtUtc < @g'))
    $said = "full (beside the checks): $($read.Rows) object(s), $($epsWhN.Chg) attribute change(s), $gone removed"
    # the checks' own link stays; where they have none that works, this one - taken before the first page - is theirs from now on
    [void](Invoke-EpsSql -ConnectionString $epsWhCs -NonQuery -Parameters @{ r = $epsWhRs.Res; l = $own; h = $epsWhRs.Hash; w = $said; b = "$($script:EpsGraphBase.TrimEnd('/'))/%" } -Query @'
UPDATE eps.TgtDeltaLink SET DeltaLink = CASE WHEN DeltaLink IS NULL OR DeltaLink NOT LIKE @b OR ISNULL(SelectHash, N'') <> @h THEN @l ELSE DeltaLink END, SelectHash = @h, LastFullUtc = SYSUTCDATETIME(), LastResult = @w, UpdatedAtUtc = SYSUTCDATETIME() WHERE Resource = @r;
IF @@ROWCOUNT = 0 INSERT INTO eps.TgtDeltaLink (Resource, DeltaLink, SelectHash, LastDeltaUtc, LastFullUtc, LastResult) VALUES (@r, @l, @h, SYSUTCDATETIME(), SYSUTCDATETIME(), @w);
'@)
    [void](Add-EpsTgtChangedToQueue -ConnectionString $epsWhCs -Type $Type -Since $t0.S -Full)
    $nm = Read-EpsScaleMeter -Meter $mt; $nm.people = [int]$read.Rows; $nm.pages = $read.Pages; $nm.new = $epsWhN.New; $nm.changes = $epsWhN.Chg; $nm.gone = $gone
    if ("$($script:EpsTgtWholeNumbers.Run)" -ne "$RunId") { $script:EpsTgtWholeNumbers = @{ Run = "$RunId"; N = [ordered]@{ kind = 'read' } } }; $script:EpsTgtWholeNumbers.N[$epsWhRs.Res] = $nm
    Add-EpsScaleNumbers -ConnectionString $epsWhCs -What "whole-$Type" -Numbers $nm; Save-EpsRunReadNumbers -ConnectionString $epsWhCs -RunId $RunId -Numbers $script:EpsTgtWholeNumbers.N
    & $Log 'Info' "$($epsWhRs.Res) $said$(if ($epsWhBase) { ' - a baseline read: no change is noted' })"
    @{ Objects = [int]$read.Rows; Changed = $epsWhN.Chg; Removed = $gone; Full = $true; Baseline = $epsWhBase; Why = 'the daily read'; NeedsFull = $null; Due = $false }
}

function Invoke-EpsTgtObjectRead {
    # ENGINE. The sync run's read of the users / devices on the new road: what changed; then everybody, when the daily read is due, the link cannot be used, or a person asked (-Full)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('user', 'device')][string]$Type, $RunId, [switch]$Full, [scriptblock]$Log = { param($l, $m) })
    $d = Invoke-EpsTgtObjectDelta -ConnectionString $ConnectionString -Type $Type -RunId $RunId -NoFull -Log $Log
    if (-not ($Full -or $d.Due)) { return $d }
    $w = Read-EpsTgtPeopleWhole -ConnectionString $ConnectionString -Type $Type -RunId $RunId -Log $Log
    $w.Changed += $d.Changed; $w.Removed += $d.Removed; $w
}

# ---- who runs the check (DESIGN 20.10) ---------------------------------------------------------------------------------------------------------
$script:EpsChangeRunState = 'change.run'
function Invoke-EpsDirectoryChangeRun {
    <# ENGINE. The check for changes inside a run that is going anyway: the user tagging's 5-minute check always, the device tagging's one only where the user tagging did not
       come (its full run, held, switched off), else a run of the membership job that the scheduler starts for it. First the passkeys (at most some minutes), then the
       members. Off = nothing. Never throws: the run that carries it keeps its own result. -> the lines to say #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job, [scriptblock]$Log = { param($l, $m) })
    $say = [System.Collections.Generic.List[string]]::new(); $first = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    try {
        $on = @{}; foreach ($k in 'Registration', 'Membership') { $on[$k] = Test-EpsScaleOut -ConnectionString $ConnectionString -Job $k }
        if (-not ($on.Registration -or $on.Membership)) { return }
        if ($Job -eq 'DeviceTagging') {
            $l = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $script:EpsChangeRunState } -Query "SELECT JSON_VALUE(Value, '$.job') AS J, DATEDIFF(SECOND, UpdatedAtUtc, SYSUTCDATETIME()) AS Age FROM eps.MonitorState WHERE Name = @n AND ISJSON(Value) = 1" | Where-Object { $_ })[0]
            if ($l -and [int]$l.Age -lt $(if ("$($l.J)" -eq $Job) { 200 } else { 420 })) { return }
        }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsChangeRunState; v = (@{ job = $Job } | ConvertTo-Json -Compress) } -Query 'MERGE eps.MonitorState WITH (HOLDLOCK) AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);')
    } catch { return "check for changes: not started ($(& $first $_))" }
    if ($on.Registration) { try { foreach ($x in @((Invoke-EpsAuthRegStoredCheck -ConnectionString $ConnectionString -Log $Log).Lines)) { if ($x) { $say.Add($x) } } } catch { $say.Add("passkeys: the check stopped ($(& $first $_))") } }
    if ($on.Membership) {
        try { if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'TargetingMembership.Enabled' -Default 'true')" -ne 'false') { $say.Add((Invoke-EpsTgtChangeCheck -ConnectionString $ConnectionString -Log $Log).Text) } }
        catch { $say.Add("check for changes: stopped ($(& $first $_))") }
    }
    $say.ToArray()
}

function Update-EpsTgtExpectedScaled {
    # Update-EpsTgtExpectedCounts on the new road: how many each group should have, who is missing and who is extra - counted in SQL, the same rules of "not known". -> the same answer
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Content, [string[]]$Only = @(), [scriptblock]$Log = { param($l, $m) })
    $jm = Update-EpsTgtJudgement -ConnectionString $ConnectionString -Content $Content; $why = @{}; $na = 0; $n = 0
    $synced = @{}; foreach ($t in 'user', 'device') { $synced[$t] = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $t } -Query 'SELECT COUNT(*) FROM (SELECT TOP (1) 1 AS a FROM eps.TgtObject WHERE ObjectType = @t AND Deleted = 0) x') }
    $ask = @(foreach ($gid in $jm.Rules.E.Keys) {
        if ($Only.Count -and $Only -notcontains $gid) { continue }; $n++; $e = $jm.Rules.E[$gid]; $w = $e.Why
        if (-not $w) { foreach ($t in @($e.Types)) { if (-not $synced[$t]) { $w = "no $t has been synced yet" } } }
        if ($w) { if ($e.NoFilter) { $na++ } else { $why[$w] = 1 + [int]$why[$w] } }
        [ordered]@{ g = $gid; ok = -not $w } })
    $known = 0
    for ($i = 0; $i -lt $ask.Count; $i += 20) {
        $known += [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 3600 -Parameters @{ j = (ConvertTo-Json -InputObject @($ask[$i..([math]::Min($ask.Count, $i + 20) - 1)]) -Compress) } -Query @'
SET NOCOUNT ON;
SELECT x.g AS G, x.ok AS Ok, w.FilterId INTO #g FROM OPENJSON(@j) WITH (g UNIQUEIDENTIFIER, ok BIT) x LEFT JOIN eps.TgtWant w ON w.Kind = 'E' AND w.GroupObjectId = x.g; CREATE UNIQUE CLUSTERED INDEX ix ON #g (G);
SELECT g.G, SUM(CASE WHEN v.Verdict = 1 THEN 1 ELSE 0 END) AS E, SUM(CASE WHEN v.Verdict = 2 THEN 1 ELSE 0 END) AS U INTO #e FROM #g g JOIN eps.TgtVerdict v ON v.FilterId = g.FilterId JOIN eps.TgtJudge j ON j.Sig = v.Sig WHERE g.Ok = 1 GROUP BY g.G;
SELECT g.G, COUNT(*) AS N, SUM(CASE WHEN m.MemberType = N'group' THEN 1 ELSE 0 END) AS Nested, SUM(CASE WHEN v.Verdict = 1 THEN 1 ELSE 0 END) AS Both INTO #l
FROM #g g JOIN eps.TgtMemberList l ON l.GroupObjectId = g.G AND l.ReadAtUtc IS NOT NULL JOIN eps.TgtMemberSnap m ON m.GroupObjectId = g.G LEFT JOIN eps.TgtJudge j ON j.ObjectId = m.MemberId LEFT JOIN eps.TgtVerdict v ON v.FilterId = g.FilterId AND v.Sig = j.Sig WHERE g.Ok = 1 GROUP BY g.G;
UPDATE s SET ExpectedCount = k.E, MissingCount = CASE WHEN k.Known = 1 THEN k.E - k.Both END, ExtraCount = CASE WHEN k.Known = 1 THEN k.N - k.Both END FROM eps.TgtGroupSnap s JOIN (
  SELECT g.G, CASE WHEN g.Ok = 1 AND ISNULL(e.U, 0) = 0 THEN ISNULL(e.E, 0) END AS E, ISNULL(l.N, 0) AS N, ISNULL(l.Both, 0) AS Both,
         CASE WHEN g.Ok = 1 AND ISNULL(e.U, 0) = 0 AND ISNULL(l.Nested, 0) = 0 AND t.MemberCount = ISNULL(l.N, 0) AND EXISTS (SELECT 1 FROM eps.TgtMemberList r WHERE r.GroupObjectId = g.G AND r.ReadAtUtc IS NOT NULL) THEN 1 ELSE 0 END AS Known
  FROM #g g JOIN eps.TgtGroupSnap t ON t.ObjectId = g.G LEFT JOIN #e e ON e.G = g.G LEFT JOIN #l l ON l.G = g.G) k ON k.G = s.ObjectId;
SELECT COUNT(*) FROM #g g JOIN eps.TgtGroupSnap s ON s.ObjectId = g.G WHERE s.ExpectedCount IS NOT NULL;
'@)
    }
    $un = $n - $known - $na; $odd = $un - [int]($why.Values | Measure-Object -Sum).Sum; if ($odd -gt 0) { $why['an attribute the rule reads is missing for somebody'] = $odd }
    & $Log 'Info' "expected members: $known of $($n - $na) managed group(s) with an EPS filter counted$(if ($na) { "; $na hand-picked group(s) have no filter (nobody is expected by attributes)" })$(if ($why.Count) { "; not known: $(@($why.Keys | Sort-Object { -$why[$_] } | ForEach-Object { "$_ ($($why[$_]))" }) -join ', ')" })"
    @{ Groups = $n; Counted = $known; Unknown = $un; NoFilter = $na; Reasons = $why }
}
