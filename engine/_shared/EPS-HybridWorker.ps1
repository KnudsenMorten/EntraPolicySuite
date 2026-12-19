# EntraPolicySuite -- the hybrid worker (DESIGN §6; PIM's pattern, one worker per product - D5). The cloud and the worker
# meet ONLY in SQL: the tagging job queues an AD-synced user's tag as a work package and asks for the AD groups its
# MemberOfGroup rules name; the worker (a domain-joined Windows server, the machine's managed identity for SQL, its gMSA
# for AD, nothing inbound) heartbeats, keeps the group snapshots fresh and applies the packages - each one read back
# and recorded on its change (eps.TagChange Applied, Via Worker), so the tamper monitor knows it as the engine's own.
# Dot-source EPS-SqlStore first; the worker also EPS-AdDirectory (or a test's fake AD with the same four members).

Set-StrictMode -Off
# 2.1.120 the drain state (pure + one SELECT), shared with the web app and the engine
. (Join-Path $PSScriptRoot 'EPS-WorkerDrain.ps1')

# ---------------- the cloud side (the tagging job) ----------------
function Get-EpsWorkerStatus {
    # Alive = a heartbeat in the last -AliveMinutes (the worker beats every cycle, 5 min).
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$AliveMinutes = 30, [datetime]$NowUtc = [datetime]::UtcNow)
    $w = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP 1 * FROM eps.WorkerHeartbeat ORDER BY LastSeenUtc DESC')[0]
    [pscustomobject]@{ Alive = [bool]($w -and ([datetime]$w.LastSeenUtc) -ge $NowUtc.AddMinutes(-$AliveMinutes)); Worker = $w }
}

function Test-EpsWorkerSetUp {
    # 2.1.147 (owner 2026-12-17): was a hybrid worker ever set up here? Without one no log or page names it. Not readable = yes (said, not hidden)
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { [bool](Get-EpsWorkerStatus -ConnectionString $ConnectionString).Worker } catch { $true }
}

function Add-EpsWorkPackages {
    # The run's AD changes (Status Queued, already in eps.TagChange) -> one work package each, linked by ChangeId. With
    # -EnvironmentMap (P14) each package names the AD environment of its user, and only a worker of that environment
    # takes it.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [object[]]$Changes = @(), [object[]]$EnvironmentMap = @())
    $queued = @($Changes | Where-Object { $_.Status -eq 'Queued' })
    if (-not $queued.Count) { return 0 }
    $ids = @{}
    foreach ($r in Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $RunId } -Query "SELECT c.ChangeId, c.ObjectId, c.Attribute FROM eps.TagChange c WHERE c.RunId = @r AND c.Status = 'Queued' AND NOT EXISTS (SELECT 1 FROM eps.WorkPackage w WHERE w.ChangeId = c.ChangeId)") { $ids["$($r.ObjectId)|$($r.Attribute)".ToLowerInvariant()] = $r.ChangeId }
    $dt = [System.Data.DataTable]::new()
    foreach ($c in 'Kind', 'ChangeId', 'RunId', 'Payload', 'Status', 'Environment') { $col = $dt.Columns.Add($c); if ($c -eq 'ChangeId') { $col.DataType = [long] }; if ($c -eq 'RunId') { $col.DataType = [guid] } }
    foreach ($c in $queued) {
        # (f) review E nit 4: only a change whose row IS Queued gets a package - one still Planned (its status write failed) is
        # not queued (the worker would refuse a package without its change record; the run is not Succeeded)
        $cid = $ids["$($c.ObjectId)|$($c.Attribute)".ToLowerInvariant()]
        if (-not $cid) { continue }
        $row = $dt.NewRow(); $row.Kind = 'AdSetAttribute'; $row.RunId = $RunId; $row.Status = 'Queued'
        $row.ChangeId = [long]$cid
        $row.Payload = @{ sid = [string]$c.OnPremisesSecurityIdentifier; upn = [string]$c.OnPremisesUserPrincipalName; objectId = [string]$c.ObjectId; attribute = $c.Attribute; value = [string]$c.NewValue } | ConvertTo-Json -Compress
        $env = if ($EnvironmentMap.Count) { Get-EpsWorkEnvironment -Upn ([string]$c.OnPremisesUserPrincipalName) -Entries $EnvironmentMap } else { $null }   # EPS-WorkerPage.ps1
        $row.Environment = if ($env) { $env } else { [DBNull]::Value }
        $dt.Rows.Add($row)
    }
    if (-not $dt.Rows.Count) { return 0 }
    # 2.1.96 (review C M1): the AD user's on-premises SID on the change record (ObjectSid) BEFORE its package exists - the worker
    # refuses a package for another AD user
    $bind = @(foreach ($row in $dt.Rows) { $pl = "$($row.Payload)" | ConvertFrom-Json; [ordered]@{ c = [long]$row.ChangeId; s = "$($pl.sid)" } })
    for ($i = 0; $i -lt $bind.Count; $i += 1000) {
        $chunk = @($bind[$i..([math]::Min($bind.Count, $i + 1000) - 1)])
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject $chunk -Compress) } -Query 'UPDATE c SET ObjectSid = NULLIF(x.s, N'''') FROM eps.TagChange c JOIN OPENJSON(@j) WITH (c BIGINT ''$.c'', s NVARCHAR(200) ''$.s'') AS x ON c.ChangeId = x.c' | Out-Null
    }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $conn
        $bc = (($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type])::new($conn); $bc.DestinationTableName = 'eps.WorkPackage'; $bc.BatchSize = 5000
        foreach ($col in $dt.Columns) { [void]$bc.ColumnMappings.Add($col.ColumnName, $col.ColumnName) }
        $bc.WriteToServer($dt)
    } finally { $conn.Dispose() }
    $dt.Rows.Count
}

# ---- AD-RETRY-AFTER-CAUSE-1 (2.1.103, Invardia 2026-12-07: "a failed AD write whose cause is gone (schema/delegation now ok)
# should get one automatic retry by the engine after the check turns ok, or be superseded by the next run's desired state -
# never sit Failed for weeks waiting for a click"). The cause = the worker's refusal "not in this AD's schema" or an
# access / delegation refusal; gone = the NEWEST AD delegation check of the package's AD environment answered ok AFTER the
# write failed, for that attribute. Each such write: a newer change for the same user + attribute exists = the old one is
# superseded by it (the current desired value); else ONE retry - a new change record + its work package, the old one marked
# Superseded. A retry that fails again is never retried again. Marking a failure "handled" stays a person's action.
function Get-EpsAdRetryCandidatesSql {
    # PURE. The failed AD writes whose cause is gone (newest first, at most -Top)
    param([int]$Top = 500)
    @"
WITH chk AS (SELECT ISNULL(Environment, N'') AS E, Status, DoneAtUtc, Payload, Result, ROW_NUMBER() OVER (PARTITION BY ISNULL(Environment, N'') ORDER BY PackageId DESC) AS n
             FROM eps.WorkPackage WHERE Kind = N'AdDelegationCheck' AND Status IN (N'Done', N'Failed'))
SELECT TOP ($([int]$Top)) w.PackageId, w.ChangeId, c.ObjectId, c.Attribute
FROM eps.WorkPackage w
JOIN eps.TagChange c ON c.ChangeId = w.ChangeId
JOIN chk ON chk.n = 1 AND chk.E = ISNULL(w.Environment, N'')
WHERE w.Kind = N'AdSetAttribute' AND w.Status = N'Failed' AND w.HandledAtUtc IS NULL AND c.Status = N'Failed'
  AND (w.Error LIKE N'%not in this AD''s schema%' OR w.Error LIKE N'%access is denied%' OR w.Error LIKE N'%access denied%' OR w.Error LIKE N'%insufficient access%')
  AND chk.Status = N'Done' AND JSON_VALUE(chk.Result, '$.state') = N'ok' AND chk.DoneAtUtc > w.DoneAtUtc
  AND EXISTS (SELECT 1 FROM OPENJSON(chk.Payload, '$.attributes') a WHERE a.value = c.Attribute)
  AND NOT EXISTS (SELECT 1 FROM eps.TagChange s WHERE s.ObjectId = c.ObjectId AND s.Attribute = c.Attribute AND s.Status = N'Superseded' AND s.Error LIKE N'superseded by change ' + CONVERT(NVARCHAR(20), c.ChangeId) + N':%')
ORDER BY w.ChangeId DESC
"@
}
function Invoke-EpsAdRetryAfterCause {
    <# ENGINE (the user tagging job's Apply run, unscoped, after its own AD changes are queued - so its newer values supersede).
       -RunId: that run (the retries are its change records). Returns @{ Retried; Superseded; Text }. #>
    # 2.1.129 fix round 1 (review A MEDIUM 2): -BreakGlassIds (Get-EpsTagBreakGlassIds; not given = read here) - a failed write on
    # a break-glass id the tag guard would skip (Select-EpsTagBreakGlassSafe) is marked Superseded, never retried; the ids that
    # cannot be read = nothing retried this run (fail closed)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [int]$Top = 500, $BreakGlassIds)
    $out = @{ Retried = 0; Superseded = 0; Text = '' }
    if ($null -eq $BreakGlassIds) {
        try { $BreakGlassIds = Get-EpsTagBreakGlassIds -ConnectionString $ConnectionString }
        catch { $out.Text = "the failed AD writes whose cause is gone were not retried this run: the break-glass accounts could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - they are tried again on the next run"; return $out }
    }
    # fix round 2 (review A LOW 2): the ids WITH the unresolved markers, and the guard runs on EVERY candidate (as Try again does)
    $bgAttrs = Get-EpsTagBreakGlassAttributes -ConnectionString $ConnectionString
    # the SQL lives INSIDE the function (the grants scanner reads script-level SQL as the worker's; only the engine runs this)
    $retrySql = @'
SET NOCOUNT ON; SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @n BIGINT = NULL;
IF EXISTS (SELECT 1 FROM eps.TagChange WITH (UPDLOCK, HOLDLOCK) WHERE ChangeId = @c AND Status = N'Failed')
BEGIN
    INSERT INTO eps.TagChange (RunId, ObjectType, ObjectId, ObjectName, Directory, TagType, Attribute, OldValue, NewValue, Reason, Persona, RuleIds, Status, Error, ObjectSid)
    SELECT @r, ObjectType, ObjectId, ObjectName, Directory, TagType, Attribute, OldValue, NewValue, Reason, Persona, RuleIds, N'Queued', NULL, ObjectSid FROM eps.TagChange WHERE ChangeId = @c;
    SET @n = SCOPE_IDENTITY();
    INSERT INTO eps.WorkPackage (Kind, ChangeId, RunId, Payload, Status, Environment)
    SELECT N'AdSetAttribute', @n, @r, Payload, N'Queued', Environment FROM eps.WorkPackage WHERE PackageId = @p;
    UPDATE eps.TagChange SET Status = N'Superseded', Error = LEFT(CONCAT(N'superseded by change ', @n, N': retried once after the AD check turned ok (was: ', Error, N')'), 2000) WHERE ChangeId = @c;
END
COMMIT;
SELECT @n AS NewChangeId;
'@
    $supersedeSql = @'
UPDATE eps.TagChange SET Status = N'Superseded', Error = LEFT(CONCAT(N'superseded by change ', @nw, N': a newer value for this user and attribute - the AD cause is gone, not retried (was: ', Error, N')'), 2000)
WHERE ChangeId = @c AND Status = N'Failed'
'@
    foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query (Get-EpsAdRetryCandidatesSql -Top $Top))) {
        $cr = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ c = [long]$x.ChangeId } -Query 'SELECT ObjectName, Attribute, OldValue, NewValue FROM eps.TagChange WHERE ChangeId = @c')[0]
        $bs = Select-EpsTagBreakGlassSafe -Changes @([pscustomobject]@{ ObjectId = "$($x.ObjectId)"; ObjectName = "$($cr.ObjectName)"; Attribute = "$($cr.Attribute)"; OldValue = $(if ($cr.OldValue -is [string]) { $cr.OldValue } else { '' }); NewValue = $(if ($cr.NewValue -is [string]) { $cr.NewValue } else { '' }) }) -BreakGlassIds @($BreakGlassIds) -Attribute $bgAttrs.Classification -AuthAttribute $bgAttrs.Authentication
        if (@($bs.Rows).Count) {
            $why = "$(@($bs.Rows)[0].Error)"
            if ($why -like 'held:*') { continue }   # held while a break-glass account is unresolved: not retried this run, left Failed
            $e = "superseded: $why"
            $out.Superseded += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ c = [long]$x.ChangeId; e = $e.Substring(0, [Math]::Min(2000, $e.Length)) } -Query "UPDATE eps.TagChange SET Status = N'Superseded', Error = @e WHERE ChangeId = @c AND Status = N'Failed'")
            continue
        }
        $newer = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ c = [long]$x.ChangeId; o = [guid]"$($x.ObjectId)"; a = "$($x.Attribute)" } -Query 'SELECT TOP (1) ChangeId FROM eps.TagChange WHERE ObjectId = @o AND Attribute = @a AND ChangeId > @c ORDER BY ChangeId DESC'
        if ($newer -and $newer -isnot [DBNull]) {
            $out.Superseded += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ c = [long]$x.ChangeId; nw = [long]$newer } -Query $supersedeSql)
            continue
        }
        $n = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ c = [long]$x.ChangeId; p = [long]$x.PackageId; r = $RunId } -Query $retrySql
        if ($n -and $n -isnot [DBNull]) { $out.Retried++ }
    }
    if ($out.Retried -or $out.Superseded) { $out.Text = "AD writes that failed for a cause that is gone now (the AD check is ok): $($out.Retried) queued again once, $($out.Superseded) superseded by a newer value" }
    $out
}

function Get-EpsAdGroupContext {
    # The AD group members the MemberOfGroup rules need for AD-synced users: asks the worker for every named group (it
    # reads each on its next cycle) and returns the ones it has read in the last -FreshHours. A group without a fresh
    # snapshot is left out - the condition then says Unavailable, never a silent "not a member".
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Names = @(), [int]$FreshHours = 24, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{}; $missing = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @($Names | Where-Object { $_ } | Select-Object -Unique)) {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $n; t = $NowUtc } -Query 'MERGE eps.AdGroupSnapshotInfo AS d USING (SELECT @n AS GroupName) AS s ON d.GroupName = s.GroupName WHEN MATCHED THEN UPDATE SET RequestedAtUtc = @t WHEN NOT MATCHED THEN INSERT (GroupName, RequestedAtUtc) VALUES (@n, @t);' | Out-Null
        $info = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $n } -Query 'SELECT Found, RefreshedAtUtc FROM eps.AdGroupSnapshotInfo WHERE GroupName = @n')[0]
        if (-not $info.RefreshedAtUtc -or ([datetime]$info.RefreshedAtUtc) -lt $NowUtc.AddHours(-$FreshHours)) { $missing.Add($n); continue }
        $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($info.Found) { foreach ($m in Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $n } -Query 'SELECT MemberUpn FROM eps.AdGroupMember WHERE GroupName = @n') { [void]$set.Add([string]$m.MemberUpn) } }
        $out[$n] = $set   # a group the worker did not find in AD: an empty set (no member) - as v1
    }
    @{ Members = $out; Missing = @($missing) }
}

# ---------------- the worker side ----------------
function Invoke-EpsHybridWorkerCycle {
    <#
    .SYNOPSIS
        One worker cycle: heartbeat, refresh the requested AD groups, apply up to -BatchSize work packages. Each package
        is claimed atomically (two workers never take the same), written, READ BACK, and its change marked Applied (Via
        Worker) or Failed with the reason; a claim older than -StaleMinutes is taken again, at most -MaxAttempts times.
    .PARAMETER Ad
        New-EpsAdDirectory (the real AD) or a test's fake with FindUser / GetAttribute / SetAttribute / GetGroupUserMembers.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Ad, [Parameter(Mandatory)][string]$WorkerName,
          [string]$RunAs = [Environment]::UserName, [string]$Version, [int]$BatchSize = 500, [int]$StaleMinutes = 30, [int]$MaxAttempts = 5,
          [int]$GroupRefreshMinutes = 60, [int]$UserSnapshotHours = 12, [datetime]$NowUtc = [datetime]::UtcNow,
          # WORKER-GUI (2.0.82): what the page shows - the worker's AD environment (P14; '' = the only one), its host type
          # and its scheduled task as read on the machine (Get-EpsWorkerTaskFacts)
          [string]$Environment = '', [string]$HostType = '', [hashtable]$TaskFacts = @{},
          # IDENTITY-MOVE-1 rule 13: reads the AD delegation back (New-EpsAdDelegationDirectory); without it the check answers Failed
          $DelegationDirectory = $null,
          # 2.1.96 (review C H1 / M3, internal's task Running 6 days): the cycle stops taking new work after -DeadlineMinutes
          # (what it has started is finished and recorded); the claim time is the clock at the claim, renewed per package
          [int]$DeadlineMinutes = 25,
          # 2.1.120 DRAIN: how often (seconds) the worker reads its drain switch while it works (also at the start, the claim and the end)
          [int]$DrainCheckSeconds = 10,
          # 2.1.120 DRAIN: how long the worker server has run (default: the machine's uptime) - a drain asked before its start clears itself
          [Nullable[long]]$UptimeSeconds = $null)
    $fixedNow = $PSBoundParameters.ContainsKey('NowUtc')
    $clock = { if ($fixedNow) { $NowUtc } else { [datetime]::UtcNow } }
    $sw = [System.Diagnostics.Stopwatch]::StartNew(); $lastBeat = [System.Diagnostics.Stopwatch]::StartNew()
    $pastDeadline = { $sw.Elapsed.TotalMinutes -ge $DeadlineMinutes }
    # what the worker is connected to (read only; an AD without Describe - a test's fake - reports nothing)
    $adFacts = $null
    if ($Ad.PSObject.Methods['Describe']) { try { $adFacts = $Ad.Describe() } catch { $adFacts = [pscustomobject]@{ Domain = $null; Server = $null; Error = "$($_.Exception.Message)" } } }
    $dbv = { param($v) if ($null -eq $v -or "$v" -eq '') { [DBNull]::Value } else { $v } }
    # 2.1.122: the heartbeat goes through eps.SetWorkerHeartbeatFromWorker - SQL binds the row to this worker's own database user
    # (USER_NAME(), never a value sent here); the worker role holds no INSERT on the table. A row bound to another identity is
    # refused there (audited): this worker then does no work under that name.
    $beat = { param($result) $lastBeat.Restart()
        $hbRes = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ w = $WorkerName; m = [Environment]::MachineName; r = $RunAs; v = $Version; t = (& $clock); x = $result
              d = (& $dbv $adFacts.Domain); s = (& $dbv $adFacts.Server); e = (& $dbv $Environment); h = (& $dbv $HostType)
              ts = (& $dbv $TaskFacts.State); te = $(if ($TaskFacts.ContainsKey('Enabled')) { [bool]$TaskFacts.Enabled } else { [DBNull]::Value })
              tl = (& $dbv $TaskFacts.LastRunUtc); tr = (& $dbv $TaskFacts.LastResult); tn = (& $dbv $TaskFacts.NextRunUtc) } `
            -Query 'EXEC eps.SetWorkerHeartbeatFromWorker @WorkerName = @w, @Machine = @m, @RunAs = @r, @Version = @v, @LastSeenUtc = @t, @LastResult = @x, @AdDomain = @d, @AdServer = @s, @Environment = @e, @HostType = @h, @TaskState = @ts, @TaskEnabled = @te, @TaskLastRunUtc = @tl, @TaskLastResult = @tr, @TaskNextRunUtc = @tn'
        if ("$hbRes" -eq 'refused') { throw "the heartbeat row of worker '$WorkerName' belongs to another worker identity - refused by SQL; this worker takes no work under that name" } }
    & $beat 'cycle started'
    $sum = [ordered]@{ Groups = 0; GroupErrors = 0; Done = 0; Failed = 0; Claimed = 0; AdUsers = 0; Superseded = 0; Deadline = $false; Released = 0; Drain = $false; DrainCleared = '' }
    # a heartbeat at most once a minute while the cycle works (a long cycle is seen alive, a hung one is seen hung)
    $progress = { param($what) if ($lastBeat.Elapsed.TotalSeconds -ge 60) { try { & $beat "working: $what" } catch { } } }
    # 2.1.120 DRAIN (owner decision 1ae9f825, 2026-12-11: "PIM and EPS build a drain switch"): an Admin drains this worker on the
    # Hybrid worker page (eps.WorkerHeartbeat.DrainRequestedUtc, set by the engine). The worker reads it at the start, before each
    # AD group / work package (at most every 10 s) and at the end; while it is set the worker takes NO new work (the claim below
    # also refuses itself in SQL, so a drain set between a check and the claim still holds), lets the package it is writing
    # finish and puts the claimed-but-not-started ones back in the queue (never lost: they run after the undrain). Each check is
    # reported on its own row (DrainSeenState active | draining, since when, checked when) - the page and the heartbeat read the
    # drain state from that and the live claims (Get-EpsWorkerDrainView). A failed check keeps the last answer.
    $dr = @{ On = $false; Clock = $null }
    $drainCheck = { param([bool]$Always = $false)
        if (-not $Always -and $dr.Clock -and $dr.Clock.Elapsed.TotalSeconds -lt $DrainCheckSeconds) { return $dr.On }
        try { $dr.On = ((Update-EpsWorkerDrainSeen -ConnectionString $ConnectionString -WorkerName $WorkerName) -eq 'draining') } catch { }
        $dr.Clock = [System.Diagnostics.Stopwatch]::StartNew()
        $dr.On }
    # framework HYBRID-WORKER-1 "drain": every drain clears itself - here, at the start of the cycle: after the server restarted
    # (the patch) or once its hold passed; journaled + audited by eps.SetWorkerDrainFromWorker. A failed clear is said, never fatal
    try { $sum.DrainCleared = Invoke-EpsWorkerDrainAutoClear -ConnectionString $ConnectionString -WorkerName $WorkerName -UptimeSeconds $(if ($null -ne $UptimeSeconds) { [long]$UptimeSeconds } else { Get-EpsWorkerUptimeSeconds }) } catch { $sum.DrainCleared = "the drain could not clear itself ($($_.Exception.Message))" }
    if (& $drainCheck $true) { $sum.Drain = $true }

    # 1. the AD groups the tagging job asked for (in the last 7 days) and whose snapshot is older than the refresh time
    $due = if ($sum.Drain) { @() } else { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = $NowUtc.AddDays(-7); f = $NowUtc.AddMinutes(-$GroupRefreshMinutes) } -Query 'SELECT GroupName FROM eps.AdGroupSnapshotInfo WHERE RequestedAtUtc >= @a AND (RefreshedAtUtc IS NULL OR RefreshedAtUtc < @f OR RequestedAtUtc > RefreshedAtUtc)') }
    foreach ($g in $due) {
        if (& $pastDeadline) { $sum.Deadline = $true; break }
        if (& $drainCheck) { $sum.Drain = $true; break }
        $name = [string]$g.GroupName
        & $progress "AD group $($sum.Groups + $sum.GroupErrors + 1) of $($due.Count)"
        try {
            $members = $Ad.GetGroupUserMembers($name)
            $conn = New-EpsSqlConnection -ConnectionString $ConnectionString; Open-EpsSqlConnection $conn; $tx = $conn.BeginTransaction()
            try {
                [void](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ n = $name } -Query 'DELETE FROM eps.AdGroupMember WHERE GroupName = @n')
                foreach ($u in @($members | Where-Object { $_ } | Select-Object -Unique)) { [void](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ n = $name; u = [string]$u } -Query 'INSERT INTO eps.AdGroupMember (GroupName, MemberUpn) VALUES (@n, @u)') }
                [void](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ n = $name; f = ($null -ne $members); c = @($members).Count; t = $NowUtc } -Query 'UPDATE eps.AdGroupSnapshotInfo SET Found = @f, Members = CASE WHEN @f = 1 THEN @c ELSE 0 END, RefreshedAtUtc = @t, Error = NULL WHERE GroupName = @n')
                $tx.Commit()
            } catch { $tx.Rollback(); throw } finally { $conn.Dispose() }
            $sum.Groups++
        } catch {
            $sum.GroupErrors++
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $name; e = "$($_.Exception.Message)" } -Query 'UPDATE eps.AdGroupSnapshotInfo SET Error = @e WHERE GroupName = @n' | Out-Null
        }
    }

    # 1b. the identity report's AD snapshot (every user, read only): when the report asked for it in the last 7 days and
    #     the snapshot is older than -UserSnapshotHours (or older than the request)
    $info = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT RequestedAtUtc, RefreshedAtUtc FROM eps.AdUserSnapshotInfo WHERE Id = 1')[0]
    if (-not $sum.Drain -and (& $drainCheck)) { $sum.Drain = $true }
    if (-not (& $pastDeadline) -and -not $sum.Drain -and $info -and $info.RequestedAtUtc -and ([datetime]$info.RequestedAtUtc) -ge $NowUtc.AddDays(-7) -and $Ad.PSObject.Methods['GetAllUsers'] -and
        (-not $info.RefreshedAtUtc -or ([datetime]$info.RefreshedAtUtc) -lt $NowUtc.AddHours(-$UserSnapshotHours) -or ([datetime]$info.RequestedAtUtc) -gt ([datetime]$info.RefreshedAtUtc))) {
        try {
            $users = @($Ad.GetAllUsers() | Where-Object { $_.Sid })
            Write-EpsAdUserSnapshot -ConnectionString $ConnectionString -Users $users -NowUtc $NowUtc
            $sum.AdUsers = $users.Count
        } catch {
            $sum.AdUsers = -1
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ e = "$($_.Exception.Message)" } -Query 'UPDATE eps.AdUserSnapshotInfo SET Error = @e WHERE Id = 1' | Out-Null
        }
    }

    # 2. the work packages: claim atomically (READPAST: another worker's claimed rows are skipped, not waited on)
    #    P14: a package for an AD environment goes only to a worker of that environment; a package without one to any
    #    Invardia 2026-11-13 (data correctness): in QUEUE ORDER (PackageId) - "UPDATE TOP" alone takes any rows, so an older
    #    value for a user could be written after a newer one and stay in AD; the batch is also worked in that order
    #    2.1.120 DRAIN: a drained worker claims nothing - checked here AND in the claim itself (the NOT EXISTS on its own row)
    $claimNow = & $clock
    $claimed = if (& $pastDeadline) { $sum.Deadline = $true; @() } elseif ($sum.Drain -or (& $drainCheck $true)) { $sum.Drain = $true; @() } else { @(@(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $BatchSize; w = $WorkerName; t = $claimNow; s = $claimNow.AddMinutes(-$StaleMinutes); m = $MaxAttempts; e = "$Environment" } -Query @'
UPDATE w SET Status = 'Claimed', ClaimedBy = @w, ClaimedAtUtc = @t, Attempts = Attempts + 1
OUTPUT INSERTED.PackageId, INSERTED.Kind, INSERTED.ChangeId, INSERTED.Payload, INSERTED.Attempts
FROM eps.WorkPackage w WITH (READPAST, UPDLOCK, ROWLOCK)
WHERE w.PackageId IN (
  SELECT TOP (@n) p.PackageId FROM eps.WorkPackage p WITH (READPAST, UPDLOCK, ROWLOCK)
  WHERE p.Kind IN ('AdSetAttribute', 'AdPing', 'AdDelegationCheck') AND p.Attempts < @m AND (p.Status = 'Queued' OR (p.Status = 'Claimed' AND p.ClaimedAtUtc < @s))
    AND (p.Environment IS NULL OR p.Environment = @e)
    AND NOT EXISTS (SELECT 1 FROM eps.WorkerHeartbeat h WHERE h.WorkerName = @w AND h.DrainRequestedUtc IS NOT NULL)
  ORDER BY p.PackageId)
  AND w.Attempts < @m AND (w.Status = 'Queued' OR (w.Status = 'Claimed' AND w.ClaimedAtUtc < @s))
'@) | Sort-Object { [long]$_.PackageId }) }
    $sum.Claimed = $claimed.Count
    $idx = 0
    foreach ($p in $claimed) {
        $idx++
        $stopDeadline = [bool](& $pastDeadline)
        # 2.1.120 DRAIN: drained while the batch is worked - the package written now has finished; the rest go back
        $stopDrain = -not $stopDeadline -and [bool](& $drainCheck)
        if ($stopDeadline -or $stopDrain) {
            # 2.1.96 (H1): past the deadline - the packages not started go back to the queue (this try not counted)
            $rest = @($claimed | Select-Object -Skip ($idx - 1) | ForEach-Object { [long]$_.PackageId })
            $sum.Released = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($rest) -Compress); w = $WorkerName } -Query "UPDATE eps.WorkPackage SET Status = 'Queued', ClaimedBy = NULL, ClaimedAtUtc = NULL, Attempts = CASE WHEN Attempts > 0 THEN Attempts - 1 ELSE 0 END WHERE Status = 'Claimed' AND ClaimedBy = @w AND PackageId IN (SELECT CAST(value AS BIGINT) FROM OPENJSON(@j))")
            if ($stopDeadline) { $sum.Deadline = $true } else { $sum.Drain = $true }
            break
        }
        & $progress "package $idx of $($claimed.Count)"
        # 2.1.96 (M3): the claim is renewed at the clock before each package - a long cycle never re-exposes its own claims;
        # a claim another worker took over in the meantime (0 rows) is left to it
        $mine = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $p.PackageId; w = $WorkerName; t = (& $clock) } -Query "UPDATE eps.WorkPackage SET ClaimedAtUtc = @t WHERE PackageId = @id AND Status = 'Claimed' AND ClaimedBy = @w")
        if ($mine -eq 0) { continue }
        # IDENTITY-MOVE-1 rule 13: the AD delegation read back (read only), answered once; the engine asks again until it is ok
        if ("$($p.Kind)" -eq 'AdDelegationCheck') {
            $checkAnswer = $null; $checkError = $null
            try {
                if (-not $DelegationDirectory) { throw 'this worker cannot read the AD delegation yet (update the worker)' }
                $checkAsk = $p.Payload | ConvertFrom-Json
                $readBack = Get-EpsAdDelegationReadBack -Directory $DelegationDirectory -Gmsa $RunAs -Attributes @($checkAsk.attributes)
                $checkAnswer = [ordered]@{ state = $readBack.State; missing = @($readBack.Missing); oldOu = @($readBack.OldOu); oldOuCount = $readBack.OldOuCount; command = $readBack.Command } | ConvertTo-Json -Compress -Depth 3
                if ($checkAnswer.Length -gt 2000) { $checkAnswer = [ordered]@{ state = $readBack.State; missing = @(); oldOu = @(); oldOuCount = $readBack.OldOuCount; command = $readBack.Command; truncated = $true } | ConvertTo-Json -Compress -Depth 3 }
            } catch { $checkError = "$($_.Exception.Message)" }
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $p.PackageId; s = $(if ($checkError) { 'Failed' } else { 'Done' }); e = $checkError; r = $checkAnswer; t = $NowUtc } -Query 'UPDATE eps.WorkPackage SET Status = @s, Error = @e, Result = @r, DoneAtUtc = @t WHERE PackageId = @id' | Out-Null
            if ($checkError) { $sum.Failed++ } else { $sum.Done++ }
            continue
        }
        # WORKER-GUI: a connection test (read only) - what this worker is connected to, answered once, never retried
        if ("$($p.Kind)" -eq 'AdPing') {
            $ans = $null; $perr = $null
            try {
                if (-not $adFacts) { throw 'this worker cannot describe its AD connection (no Describe)' }
                if ($adFacts.PSObject.Properties['Error'] -and $adFacts.Error) { throw "$($adFacts.Error)" }
                $ans = "worker $WorkerName on $([Environment]::MachineName)$(if ($Environment) { " (AD environment $Environment)" }): domain $($adFacts.Domain), domain controller $($adFacts.Server), runs as $RunAs, $(if ($adFacts.CanReadUsers) { 'reads AD users' } else { 'could NOT read an AD user' })"
                if (-not $adFacts.CanReadUsers) { $perr = $ans; $ans = $null }
            } catch { $perr = "$($_.Exception.Message)" }
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $p.PackageId; s = $(if ($perr) { 'Failed' } else { 'Done' }); e = $perr; r = $ans; t = $NowUtc } -Query 'UPDATE eps.WorkPackage SET Status = @s, Error = @e, Result = @r, DoneAtUtc = @t WHERE PackageId = @id' | Out-Null
            if ($perr) { $sum.Failed++ } else { $sum.Done++ }
            continue
        }
        $pl = $p.Payload | ConvertFrom-Json
        $err = $null; $superseded = $null
        try {
            if ($pl.attribute -notmatch '^extensionAttribute([1-9]|1[0-5])$') { throw "refused: '$($pl.attribute)' is not an extensionAttribute the engine writes" }
            # SEC-AUDIT-1 S3: the package must say exactly what the engine's own change record says (object, attribute,
            # value, still queued) - a package rewritten in the queue is refused, never written
            if (-not $p.ChangeId) { throw 'refused: the package has no change record (the engine queues every package with one)' }
            $ch = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ c = [long]$p.ChangeId } -Query 'SELECT ObjectId, Attribute, NewValue, Status, ObjectSid FROM eps.TagChange WHERE ChangeId = @c')[0]
            if (-not $ch) { throw "refused: change $($p.ChangeId) does not exist" }
            if ("$($ch.Status)" -ne 'Queued') { throw "refused: change $($p.ChangeId) is $($ch.Status), not Queued" }
            if (-not [string]::Equals("$($ch.ObjectId)", "$($pl.objectId)", [StringComparison]::OrdinalIgnoreCase) -or "$($ch.Attribute)" -ne "$($pl.attribute)" -or "$($ch.NewValue)" -cne "$($pl.value)") {
                throw "refused: the package does not match change $($p.ChangeId) (object / attribute / value differ from the engine's record)"
            }
            # 2.1.96 (review C M1): the AD user too - the on-premises SID the engine wrote on its change (Add-EpsWorkPackages)
            $bound = Test-EpsWorkPackageTarget -Change $ch -Payload $pl
            if (-not $bound.Ok) { throw "refused: $($bound.Reason)" }
            # Invardia 2026-11-13: a NEWER value for the same user + attribute is queued or already written - this older one
            # is superseded and never written (written last, it would leave the wrong value in AD)
            # a live package = Queued, or Claimed with tries left (a claim out of tries is never taken again: not live)
            $newer = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ c = [long]$p.ChangeId; o = [guid]"$($ch.ObjectId)"; a = "$($ch.Attribute)"; m = $MaxAttempts } -Query "SELECT TOP (1) c.ChangeId FROM eps.TagChange c WHERE c.ObjectId = @o AND c.Attribute = @a AND c.ChangeId > @c AND (c.Status = 'Applied' OR (c.Status = 'Queued' AND EXISTS (SELECT 1 FROM eps.WorkPackage w WHERE w.ChangeId = c.ChangeId AND (w.Status = 'Queued' OR (w.Status = 'Claimed' AND w.Attempts < @m))))) ORDER BY c.ChangeId DESC"
            if ($newer) { $superseded = [long]$newer; throw 'superseded' }
            # an attribute this AD does not have (no Exchange schema: no extensionAttribute5/9) is refused at once, not retried
            if ($Ad.PSObject.Methods['HasAttribute'] -and -not $Ad.HasAttribute([string]$pl.attribute)) { throw "refused: '$($pl.attribute)' is not in this AD's schema - the tag cannot be written on AD users until the schema has it" }
            $u = $Ad.FindUser([string]$pl.sid, [string]$pl.upn)
            if (-not $u) { throw "the user is not in AD (objectSid $($pl.sid), UPN $($pl.upn))" }
            $Ad.SetAttribute($u, [string]$pl.attribute, [string]$pl.value)
            $back = [string]$Ad.GetAttribute($u, [string]$pl.attribute)
            if (-not [string]::Equals($back, [string]$pl.value, [StringComparison]::OrdinalIgnoreCase)) { throw "written but read back as '$back', not '$($pl.value)'" }
        } catch { $err = "$($_.Exception.Message)" }
        if ($superseded) {
            # not an error and not a write: the package is handled (Done, with why in its Result), the change is Skipped
            $why = "superseded by change $superseded (a newer value for the same user and attribute) - not written"
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $p.PackageId; r = $why; t = $NowUtc } -Query "UPDATE eps.WorkPackage SET Status = 'Done', Error = NULL, Result = @r, DoneAtUtc = @t WHERE PackageId = @id" | Out-Null
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ c = $p.ChangeId; e = $why; t = $NowUtc } -Query "UPDATE eps.TagChange SET Status = 'Skipped', Error = @e, Via = 'Worker', AtUtc = @t WHERE ChangeId = @c" | Out-Null
            $sum.Superseded++
            continue
        }
        $final = $err -and ([int]$p.Attempts -ge $MaxAttempts -or $err -match '^refused|not in AD')
        $st = if (-not $err) { 'Done' } elseif ($final) { 'Failed' } else { 'Queued' }   # a passing error is tried again next cycle
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $p.PackageId; s = $st; e = $err; t = $NowUtc } -Query 'UPDATE eps.WorkPackage SET Status = @s, Error = @e, DoneAtUtc = CASE WHEN @s IN (''Done'', ''Failed'') THEN @t ELSE NULL END WHERE PackageId = @id' | Out-Null
        if ($p.ChangeId -and $st -ne 'Queued') {
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ c = $p.ChangeId; s = $(if ($st -eq 'Done') { 'Applied' } else { 'Failed' }); e = $err; t = $NowUtc } -Query "UPDATE eps.TagChange SET Status = @s, Error = @e, Via = 'Worker', AtUtc = @t WHERE ChangeId = @c" | Out-Null
        }
        if ($st -eq 'Done') { $sum.Done++ } elseif ($st -eq 'Failed') { $sum.Failed++ }
    }
    # 2.1.120 DRAIN: the last check of the cycle (its report is what the page and the heartbeat read: nothing of this cycle runs now)
    if (& $drainCheck $true) { $sum.Drain = $true }
    & $beat ("groups $($sum.Groups) (errors $($sum.GroupErrors)), packages $($sum.Claimed): done $($sum.Done), failed $($sum.Failed)$(if ($sum.Superseded) { ", superseded $($sum.Superseded)" })$(if ($sum.AdUsers) { ", AD users $(if ($sum.AdUsers -lt 0) { 'FAILED' } else { $sum.AdUsers })" })$(if ($sum.Deadline) { "; stopped at the $DeadlineMinutes-minute cycle limit ($($sum.Released) package(s) back in the queue)" })$(if ($sum.DrainCleared) { "; $($sum.DrainCleared)" })$(if ($sum.Drain) { "; DRAINED: no new work taken$(if ($sum.Released -and -not $sum.Deadline) { " ($($sum.Released) package(s) back in the queue)" })" })")
    [pscustomobject]$sum
}

function Test-EpsWorkPackageTarget {
    <# PURE (2.1.96, review C M1): is a package's AD user (payload sid) the one the engine wrote on its change
       (eps.TagChange.ObjectSid)? Compared when the change carries it; a change without it (queued before the upgrade) still
       runs - refusing a missing one comes in the next release (reviewers + owner 2026-12-06). -> @{ Ok; Reason } #>
    param([Parameter(Mandatory)]$Change, [Parameter(Mandatory)]$Payload)
    $os = if ($null -eq $Change.ObjectSid -or $Change.ObjectSid -is [DBNull]) { '' } else { "$($Change.ObjectSid)" }
    if (-not $os) { return @{ Ok = $true; Reason = 'the change carries no AD user (queued before 2.1.96)' } }
    $ps = "$($Payload.sid)"
    if (-not [string]::Equals($os, $ps, [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = "the package's AD user (objectSid $ps) is not the one on its change" } }
    @{ Ok = $true; Reason = '' }
}
# ---- 2.1.120 DRAIN, the worker's own side (framework HYBRID-WORKER-1 "drain"; Invardia's ruling agreed with PIM). The worker's
# SQL role may not write the drain request (its heartbeat UPDATE is column-level): it reports what it SAW on its own columns and
# drains / clears through eps.SetWorkerDrainFromWorker (EXECUTE only; journaled + audited there).
function Update-EpsWorkerDrainSeen {
    <# WORKER. One drain check, reported on the worker's own row: what it saw (active | draining), since when, when (SQL's own
       clock - reviewer C: never the worker's), and WHICH request it saw (DrainSeenRequestUtc = DrainRequestedUtc: "drained"
       counts only for exactly that request). -> 'active' | 'draining' | $null (no row). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WorkerName)
    # 2.1.122: through eps.SetWorkerDrainSeenFromWorker - only the worker's OWN row (bound to its database user), SQL's clock
    $s = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ w = $WorkerName } -Query 'EXEC eps.SetWorkerDrainSeenFromWorker @WorkerName = @w'
    if ($null -eq $s -or $s -is [DBNull]) { $null } else { "$s" }
}

function Invoke-EpsWorkerDrainSelf {
    <# WORKER. Drain this worker (-Action drain, -Source patch-flow: the patch automation before it patches) or clear the drain it
       saw (-Action clear -Expect <its DrainRequestedUtc>, -Source patch-flow | restart | hold) through eps.SetWorkerDrainFromWorker.
       -> the procedure's row: Result (drain | already | cleared | nothing | unknown | refused), DrainRequestedUtc,
       DrainDeadlineUtc, DrainHoldUntilUtc. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WorkerName, [Parameter(Mandatory)][ValidateSet('drain', 'clear')][string]$Action,
          [Parameter(Mandatory)][ValidateSet('patch-flow', 'restart', 'hold')][string]$Source, [int]$WaitMinutes = 15, [int]$HoldMinutes = 60, $Expect = $null, [string]$Reason = '')
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ w = $WorkerName; a = $Action; s = $Source; wm = $WaitMinutes; hm = $HoldMinutes
        e = $(if ($Expect -is [datetime]) { $Expect } else { [DBNull]::Value }); r = $(if ("$Reason".Trim()) { "$Reason".Trim() } else { [DBNull]::Value }) } `
        -Query 'EXEC eps.SetWorkerDrainFromWorker @WorkerName = @w, @Action = @a, @Source = @s, @WaitMinutes = @wm, @HoldMinutes = @hm, @Expect = @e, @Reason = @r')[0]
}

function Get-EpsWorkerUptimeSeconds {
    # WORKER. How long this machine has run since it started (.NET only - no module, no CIM). Only the DURATION leaves the
    # worker: the start time itself is computed on SQL's clock (reviewer C, 2.1.120 - a skewed worker clock never counts)
    [long][math]::Floor([double][Environment]::TickCount64 / 1000)
}

function Invoke-EpsWorkerDrainAutoClear {
    <# WORKER (the start of every cycle). Framework HYBRID-WORKER-1 "drain": every drain clears itself - (1) the server restarted
       after the drain was asked (its start = SQL's SYSUTCDATETIME() minus -UptimeSeconds, computed in the same statement that
       reads the request - never the worker's clock against SQL's) or (2) its hold passed (DrainHoldUntilUtc, judged by SQL's
       clock in the procedure). Clears only the request it read (a newer drain stays). The drained / timed-out state stays
       visible until then; the clear and its reason stay on the row (DrainClearedUtc / DrainClearedReason) and in the journal
       + audit. -> the line for the cycle's log, or '' when nothing was cleared. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WorkerName, [Parameter(Mandatory)][long]$UptimeSeconds)
    $up = [int][math]::Min([long][int]::MaxValue, [math]::Max(0L, $UptimeSeconds))
    $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ w = $WorkerName; up = $up } -Query 'SELECT DrainRequestedUtc, DrainHoldUntilUtc, SYSUTCDATETIME() AS SqlNowUtc, DATEADD(SECOND, -@up, SYSUTCDATETIME()) AS BootUtc, CASE WHEN DATEADD(SECOND, -@up, SYSUTCDATETIME()) > DrainRequestedUtc THEN 1 ELSE 0 END AS RestartedAfter FROM eps.WorkerHeartbeat WHERE WorkerName = @w')[0]
    if (-not $row -or $row.DrainRequestedUtc -isnot [datetime]) { return '' }
    $req = [datetime]::SpecifyKind([datetime]$row.DrainRequestedUtc, 'Utc')
    if ([int]$row.RestartedAfter -eq 1) {
        $boot = [datetime]::SpecifyKind([datetime]$row.BootUtc, 'Utc')
        $why = "the worker server restarted at $($boot.ToString('yyyy-MM-dd HH:mm'))Z after the drain was asked ($($req.ToString('yyyy-MM-dd HH:mm'))Z) - the patch is done; the drain cleared itself"
        $r = Invoke-EpsWorkerDrainSelf -ConnectionString $ConnectionString -WorkerName $WorkerName -Action clear -Source restart -Expect $row.DrainRequestedUtc -Reason $why
        if ("$($r.Result)" -eq 'cleared') { return $why }
    }
    if ($row.DrainHoldUntilUtc -is [datetime] -and ([datetime]$row.DrainHoldUntilUtc) -le ([datetime]$row.SqlNowUtc)) {
        $why = "the drain's hold ended at $(([datetime]$row.DrainHoldUntilUtc).ToString('yyyy-MM-dd HH:mm'))Z - the drain cleared itself"
        $r = Invoke-EpsWorkerDrainSelf -ConnectionString $ConnectionString -WorkerName $WorkerName -Action clear -Source hold -Expect $row.DrainRequestedUtc -Reason $why
        if ("$($r.Result)" -eq 'cleared') { return $why }
    }
    ''
}

function Get-EpsWorkerDrainExitCode {
    <# PURE. The patch flow's answer (Invoke-EpsWorkerDrain.ps1 -Wait): 0 = drained (safe to patch), 3 = timed-out (jobs still
       run - never patch over them), 4 = not read (the worker never confirmed within the wait), 1 = still draining when the
       command's own wait ended. -View: Get-EpsWorkerDrainView or $null. #>
    param($View)
    if (-not $View) { return 4 }
    switch ("$($View.state)") { 'drained' { 0 } 'timed-out' { 3 } 'draining' { 1 } default { 4 } }
}

function Get-EpsWorkerWatchdogCommand {
    <# PURE (2.1.96 item 3 a): the command of the worker's watchdog - a separate pwsh that waits -Minutes and then, when the
       worker process (-WorkerPid, started at -StartTicks) still runs, writes why to the worker's log and ends it. The worker
       stops the watchdog when its cycle ends. Returned as text (the worker passes it as -EncodedCommand). #>
    param([Parameter(Mandatory)][int]$WorkerPid, [Parameter(Mandatory)][long]$StartTicks, [Parameter(Mandatory)][string]$LogFile, [int]$Minutes = 35)
    $lf = $LogFile -replace "'", "''"
    @"
`$ErrorActionPreference = 'SilentlyContinue'
Start-Sleep -Seconds $([int]($Minutes * 60))
`$p = Get-Process -Id $WorkerPid -ErrorAction SilentlyContinue
if (`$p -and `$p.StartTime.ToUniversalTime().Ticks -eq $StartTicks) {
    Add-Content -LiteralPath '$lf' -Value "[`$([datetime]::UtcNow.ToString('u'))] WATCHDOG: the cycle ran longer than $Minutes min - ended by its watchdog (process $WorkerPid); the next scheduled start runs a new cycle"
    Stop-Process -Id $WorkerPid -Force
}
"@
}

function Get-EpsWorkerTaskFacts {
    <#
      WORKER-GUI (2.0.82): the worker's scheduled task as Windows sees it - the worker runs as the task 'EntraPolicySuite
      Hybrid Worker' (folder \EPS\), not as a Windows service. Read through the Task Scheduler's COM interface (no
      module). Never throws: @{ State; Enabled; LastRunUtc; LastResult; NextRunUtc } or @{ State = 'Unknown'; Error }.
    #>
    param([string]$TaskName = 'EntraPolicySuite Hybrid Worker', [string[]]$TaskPath = @('\EPS\', '\'))
    if (-not $IsWindows) { return @{ State = 'Unknown'; Error = 'not Windows' } }
    try {
        $svc = New-Object -ComObject 'Schedule.Service'; $svc.Connect()
        $t = $null
        foreach ($p in $TaskPath) { try { $t = $svc.GetFolder($(if ($p -eq '\') { '\' } else { $p.TrimEnd('\') })).GetTask($TaskName); if ($t) { break } } catch { $t = $null } }
        if (-not $t) { return @{ State = 'Missing'; Error = "no scheduled task '$TaskName'" } }
        $states = @{ 0 = 'Unknown'; 1 = 'Disabled'; 2 = 'Queued'; 3 = 'Ready'; 4 = 'Running' }
        $utc = { param($d) if ($d -and ([datetime]$d).Year -gt 1999) { ([datetime]$d).ToUniversalTime() } else { $null } }
        @{ State = $states[[int]$t.State]; Enabled = [bool]$t.Enabled; LastRunUtc = (& $utc $t.LastRunTime); LastResult = ('0x{0:X}' -f [int]$t.LastTaskResult); NextRunUtc = (& $utc $t.NextRunTime) }
    } catch { @{ State = 'Unknown'; Error = "$($_.Exception.Message)" } }
}

function Write-EpsAdUserSnapshot {
    # replace the AD user snapshot in one transaction (bulk copy), then mark it refreshed
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Users = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $dt = [System.Data.DataTable]::new()
    $cols = [ordered]@{ Sid = [string]; SamAccountName = [string]; UserPrincipalName = [string]; Enabled = [bool]; LockedOut = [bool]; PasswordNeverExpires = [bool]; CannotChangePassword = [bool]; LastLogonUtc = [datetime]; AccountExpiresUtc = [datetime]; WhenCreatedUtc = [datetime]; Description = [string]; RefreshedAtUtc = [datetime] }
    foreach ($k in $cols.Keys) { [void]$dt.Columns.Add($k, $cols[$k]) }
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($u in $Users) {
        if (-not $seen.Add([string]$u.Sid)) { continue }
        $row = $dt.NewRow()
        foreach ($k in $cols.Keys) { $v = if ($k -eq 'RefreshedAtUtc') { $NowUtc } else { $u.$k }; $row[$k] = if ($null -eq $v -or ("$v" -eq '' -and $cols[$k] -ne [string])) { [DBNull]::Value } else { $v } }
        $dt.Rows.Add($row)
    }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $conn; $tx = $conn.BeginTransaction()
        try {
            [void](Invoke-EpsSql -Transaction $tx -NonQuery -Query 'DELETE FROM eps.AdUserSnapshot')
            $bcType = ($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]
            $bc = $bcType::new($conn, [Enum]::ToObject((($bcType.FullName + 'Options') -as [type]), 0), $tx)
            $bc.DestinationTableName = 'eps.AdUserSnapshot'; $bc.BatchSize = 5000
            foreach ($c in $dt.Columns) { [void]$bc.ColumnMappings.Add($c.ColumnName, $c.ColumnName) }
            $bc.WriteToServer($dt)
            [void](Invoke-EpsSql -Transaction $tx -NonQuery -Parameters @{ t = $NowUtc; n = $dt.Rows.Count } -Query 'UPDATE eps.AdUserSnapshotInfo SET RefreshedAtUtc = @t, Users = @n, Error = NULL WHERE Id = 1')
            $tx.Commit()
        } catch { $tx.Rollback(); throw }
    } finally { $conn.Dispose() }
}
