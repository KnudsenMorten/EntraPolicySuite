# EntraPolicySuite -- ONE stored passkey state per person, for a tenant of any size (PASSKEY-SCALE-1, owner 2026-12-19: "you cannot have 1000000
# users in memory" / "use audit data, chg log," / "perf to detect as fast as possible is crucial for security"). ENGINE only (Microsoft Graph READ,
# SQL write); nothing is written in the tenant here. Used only where Test-EpsScaleOut says so; the pages read it through EPS-PasskeyView.ps1.
#
# It is a part of the sign-in methods store (eps.UserSignInMethods, the Pk* columns), not a second one (Invardia 2026-12-19).
#   1. THE FIRST READ  the registration report, once, page by page into parts; workers bring them into SQL (Start-EpsPasskeyFirstRead,
#                      Invoke-EpsPasskeyReadWorker). Somebody the report does not list (a disabled person) is "not read", never "no passkey".
#   2. CHANGES         the Entra audit log, service Authentication Methods, from a mark that starts BEFORE the report's own date, with an overlap
#                      (Invoke-EpsPasskeyChangeCheck). It only names people; a log that cannot be read keeps the mark, and the pages say it.
#   3. READING PEOPLE  the named people, and the people of the waves and registration groups that were never read, in $batch by the sign-in
#                      methods job's own reader and its throttling rules (Invoke-EpsPasskeyFill).
#   4. THE DAILY CHECK what the log does not show (Set-EpsPasskeyDue): a removed passkey, until a "deleted" event was really seen; the last use of
#                      a passkey that comes near the end of the active window.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'EPS-PasskeyView.ps1')

$script:EpsPkLog = 'authentication-methods'
$script:EpsPk = @{
    OverlapMinutes = 60      # the log is read again this far back: an event can show up late
    ReportHours    = 48      # the mark of the first read starts this long before it: the report can be 36 hours old by Microsoft's words
    RepairDays     = 6       # a mark older than this: the log may have dropped events already (7 days in a tenant without a premium licence)
    LightHours     = 23      # the daily check reads a person again after this
    NearDays       = 3       # ... already this many days before the passkey would stop counting as active
    RetryMinutes   = 10      # a person that could not be read is tried again after this
    BatchUsers     = 200
}
# events of the service that change nothing (a person opened the page, a registration was only begun)
$script:EpsPkNoise = '(?i)^user (started|reviewed|cancell?ed) security info|registration started'

# ---- PURE -----------------------------------------------------------------------------------------------------------------------
function ConvertTo-EpsPasskeyRow {
    # PURE. One person's passkeys as Graph gave them -> the row of the store
    param([Parameter(Mandatory)][string]$UserId, [object[]]$Methods = @())
    $r = [ordered]@{ u = $UserId.ToLowerInvariant(); a = 0; b = 0; s = 0; aa = $null; ba = $null; lu = $null; d = '[]' }
    $keep = [System.Collections.Generic.List[object]]::new()
    foreach ($m in @($Methods | Where-Object { $_ })) {
        $r.a = 1; $bound = "$($m.passkeyType)" -ieq 'deviceBound'; if ($bound) { $r.b = 1 }; if ("$($m.passkeyType)" -ieq 'synced') { $r.s = 1 }
        foreach ($f in 'createdDateTime', 'lastUsedDateTime') {
            $v = $m.$f; if ($null -eq $v -or "$v" -eq '') { continue }
            $d = if ($v -is [datetime]) { $v.ToUniversalTime() } else { [datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime }
            if ($null -eq $r.aa -or $d -gt $r.aa) { $r.aa = $d }; if ($bound -and ($null -eq $r.ba -or $d -gt $r.ba)) { $r.ba = $d }; if ($f -eq 'lastUsedDateTime' -and ($null -eq $r.lu -or $d -gt $r.lu)) { $r.lu = $d }
        }
        $keep.Add([ordered]@{ passkeyType = "$($m.passkeyType)"; attestationLevel = "$($m.attestationLevel)"; aaGuid = "$($m.aaGuid)"; model = "$($m.model)"; displayName = "$($m.displayName)"; createdDateTime = $m.createdDateTime; lastUsedDateTime = $m.lastUsedDateTime })
    }
    foreach ($k in 'aa', 'ba', 'lu') { if ($r[$k]) { $r[$k] = $r[$k].ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) } }
    if ($keep.Count) { $r.d = ConvertTo-Json -InputObject $keep.ToArray() -Compress -Depth 3 }
    $r
}

function Get-EpsPasskeyReportSql {
    <# PURE. The report (@r = the read) into the store. Only what the report knows: which kinds a person has. A person whose own passkeys were read keeps
       that answer, and is read again when the report names other kinds than before. Somebody the report no longer lists goes back to "not read".
       Then the change log's mark: before the report's own date. Gives 'updated|added|no longer listed'. #>
    param()
    $h = $script:EpsPk.ReportHours
    $rest = "REPLACE(k, N'passkeydevicebound', N'')"
    @"
SET NOCOUNT ON; SET XACT_ABORT ON; DECLARE @u BIGINT = 0, @i BIGINT = 0, @d BIGINT = 0, @top DATETIME2, @start DATETIME2;
SELECT UserId, Upn, LEFT(DisplayName, 256) AS DisplayName, Kinds, StampUtc, a,
       CASE WHEN a = 0 THEN 0 WHEN k LIKE N'%passkeydevicebound%' THEN 1 END AS b,
       CASE WHEN a = 0 THEN 0 WHEN k LIKE N'%passkeysynced%' THEN 1 WHEN $rest LIKE N'%passkey%' OR $rest LIKE N'%fido%' THEN NULL ELSE 0 END AS s
INTO #pk FROM (SELECT LOWER(UserId) AS UserId, Upn, DisplayName, Kinds, LOWER(Kinds) AS k, StampUtc, CASE WHEN LOWER(Kinds) LIKE N'%passkey%' OR LOWER(Kinds) LIKE N'%fido%' THEN 1 ELSE 0 END AS a,
       ROW_NUMBER() OVER (PARTITION BY LOWER(UserId) ORDER BY StampUtc DESC, PartNo DESC, RowNo DESC) AS n FROM eps.PasskeyReportStage WHERE RunId = @r) x WHERE n = 1;
IF EXISTS (SELECT 1 FROM #pk WHERE UserId IS NULL) THROW 50001, 'a row of the report has no person', 1;
CREATE UNIQUE CLUSTERED INDEX pk_ix ON #pk (UserId);
UPDATE t SET PkDue = CASE WHEN t.PkDue = 1 THEN 1 WHEN t.PkReadAtUtc IS NOT NULL AND t.Kinds IS NOT NULL AND t.Kinds <> p.Kinds THEN 1 WHEN t.PkReadAtUtc IS NULL AND p.a = 1 AND p.s IS NULL THEN 2 ELSE t.PkDue END,
    PkChangedAtUtc = CASE WHEN t.PkReadAtUtc IS NOT NULL AND t.Kinds IS NOT NULL AND t.Kinds <> p.Kinds THEN COALESCE(p.StampUtc, t.PkChangedAtUtc) ELSE t.PkChangedAtUtc END,
    PkSource = CASE WHEN t.PkReadAtUtc IS NULL THEN N'report' ELSE t.PkSource END, PkAny = CASE WHEN t.PkReadAtUtc IS NULL THEN p.a ELSE t.PkAny END,
    PkBound = CASE WHEN t.PkReadAtUtc IS NULL THEN p.b ELSE t.PkBound END, PkSynced = CASE WHEN t.PkReadAtUtc IS NULL THEN p.s ELSE t.PkSynced END,
    Upn = COALESCE(p.Upn, t.Upn), DisplayName = p.DisplayName, Kinds = p.Kinds, KindsStampUtc = p.StampUtc, SeenAtUtc = SYSUTCDATETIME()
FROM eps.UserSignInMethods t JOIN #pk p ON p.UserId = t.UserId; SET @u = ROWCOUNT_BIG();
INSERT INTO eps.UserSignInMethods (UserId, Upn, SeenAtUtc, DisplayName, Kinds, KindsStampUtc, PkSource, PkAny, PkBound, PkSynced, PkDue)
SELECT UserId, Upn, SYSUTCDATETIME(), DisplayName, Kinds, StampUtc, N'report', a, b, s, CASE WHEN a = 1 AND s IS NULL THEN 2 END FROM #pk p WHERE NOT EXISTS (SELECT 1 FROM eps.UserSignInMethods t WHERE t.UserId = p.UserId); SET @i = ROWCOUNT_BIG();
UPDATE t SET PkSource = NULL, PkAny = NULL, PkBound = NULL, PkSynced = NULL, Kinds = NULL, KindsStampUtc = NULL, PkDue = CASE WHEN t.PkDue = 1 THEN 1 END
FROM eps.UserSignInMethods t WHERE t.PkSource = N'report' AND NOT EXISTS (SELECT 1 FROM #pk p WHERE p.UserId = t.UserId); SET @d = ROWCOUNT_BIG();
SELECT @top = MAX(StampUtc) FROM #pk;
SELECT @start = ReadStartedAtUtc FROM eps.ChangeLogMark WHERE LogName = N'authentication-methods';
-- before the report's own date: its newest time, and never later than $h hours before the read began; never further back than the log goes
DECLARE @m DATETIME2 = DATEADD(HOUR, -$h, COALESCE(@start, SYSUTCDATETIME()));
IF @top < @m SET @m = @top;
IF @m < DATEADD(DAY, -29, SYSUTCDATETIME()) SET @m = DATEADD(DAY, -29, SYSUTCDATETIME());
UPDATE eps.ChangeLogMark SET State = N'live', MarkUtc = CASE WHEN State = N'reading' AND MarkUtc IS NOT NULL AND MarkUtc < @m THEN MarkUtc ELSE @m END, ReportAtUtc = @top, ReadEndedAtUtc = SYSUTCDATETIME(),
    LastText = CONCAT(@u + @i, N' people were read from the registration report.') WHERE LogName = N'authentication-methods';
DROP TABLE #pk; SELECT CONCAT(@u, '|', @i, '|', @d);
"@
}

# ---- the first read ----------------------------------------------------------------------------------------------------------
function Set-EpsPasskeyMarkError {
    # SQL. The log (or a read) did not work: said, the mark stays
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Why)
    $w = (("$Why") -split "`n")[0]; if ($w.Length -gt 900) { $w = $w.Substring(0, 900) }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ e = $w } -Query "MERGE eps.ChangeLogMark AS t USING (SELECT N'authentication-methods' AS LogName) AS s ON t.LogName = s.LogName WHEN MATCHED THEN UPDATE SET LastErrorAtUtc = SYSUTCDATETIME(), LastError = @e WHEN NOT MATCHED THEN INSERT (LogName, State, LastErrorAtUtc, LastError) VALUES (s.LogName, N'repair', SYSUTCDATETIME(), @e);")
}

$script:EpsPkReportPath = 'reports/authenticationMethods/userRegistrationDetails?$select=id,userDisplayName,userPrincipalName,methodsRegistered,lastUpdatedDateTime&$top=999'
$script:EpsPkReadStartSql = "MERGE eps.ChangeLogMark AS t USING (SELECT N'authentication-methods' AS LogName) AS s ON t.LogName = s.LogName WHEN MATCHED THEN UPDATE SET State = CASE WHEN State = N'live' THEN N'repair' ELSE State END, ReadStartedAtUtc = SYSUTCDATETIME(), ReadEndedAtUtc = NULL WHEN NOT MATCHED THEN INSERT (LogName, State, ReadStartedAtUtc) VALUES (s.LogName, N'reading', SYSUTCDATETIME());"
function Start-EpsPasskeyFirstRead {
    <#
      THE PRODUCER of the first read (and of a repair): the registration report, page by page, into parts on -Account (engine/_shared/parts). Memory: one
      page. Microsoft allows about five requests in ten seconds for this report, so a big tenant takes its time; a "wait" is waited out as long as
      Microsoft says. -> @{ RunId; Parts; Rows; Pages }. A report that does not come whole changes nothing and throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Account, [string]$Producer = '', [int]$RowsPerPart = 0, [long]$BlockBytes = 0, [long]$BufferBytes = 0)
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query $script:EpsPkReadStartSql)
    try {
        $r = Send-EpsGraphListToParts -Account $Account -Step 'passkeys' -Path $script:EpsPkReportPath -MaxRetry 100 -Producer $Producer -RowsPerPart $RowsPerPart -BlockBytes $BlockBytes -BufferBytes $BufferBytes
    } catch { Set-EpsPasskeyMarkError -ConnectionString $ConnectionString -Why "the registration report: $($_.Exception.Message)"; throw }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $r.RunId } -Query "UPDATE eps.ChangeLogMark SET ReadRunId = @r WHERE LogName = N'authentication-methods'")
    $r
}

function Read-EpsPasskeyReport {
    <#
      THE FIRST READ (and a repair) in one process, without a container in the storage account (DESIGN 20.10, the form that was decided): the registration report page by page
      straight into the staging table, then the report's own statement brings it into the store. Memory: one page. One at a time (a database lock that goes with the
      connection). A report that does not come whole, or an empty one while people are stored from it, changes nobody and throws. -> @{ State = done | busy; Rows; Pages }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $epsPrCs = $ConnectionString; $epsPrRun = [guid]::NewGuid().ToString(); $epsPrLog = $Log; $lock = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $lock; $c = $lock.CreateCommand(); $c.CommandText = "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = N'eps:passkey-report', @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0; SELECT @r"
        if ([int]$c.ExecuteScalar() -lt 0) { return @{ State = 'busy'; Rows = 0L; Pages = 0 } }
        [void](Invoke-EpsSql -ConnectionString $epsPrCs -NonQuery -Query $script:EpsPkReadStartSql); $clear = { while ([int](Invoke-EpsSql -ConnectionString $epsPrCs -NonQuery -Timeout 600 -Query 'DELETE TOP (50000) FROM eps.PasskeyReportStage') -gt 0) { } }; & $clear
        $epsPrN = @{ Page = 0; Rows = 0L; Said = [datetime]::UtcNow }
        try {
            $read = Read-EpsGraphPages -MaxRetry 100 -Path $script:EpsPkReportPath -OnPage {
                param($epsPrRows)
                $epsPrN.Page++; $i = 0
                $l = @(foreach ($o in $epsPrRows) { $i++; [ordered]@{ n = $i; u = "$($o.id)"; p = $o.userPrincipalName; d = $o.userDisplayName; k = (ConvertTo-Json -InputObject @($o.methodsRegistered | Where-Object { $_ }) -Compress); s = $(if ($o.lastUpdatedDateTime -is [datetime]) { $o.lastUpdatedDateTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) } elseif ("$($o.lastUpdatedDateTime)") { "$($o.lastUpdatedDateTime)" -replace 'Z$', '' }) } })
                if (-not $l.Count) { return }
                $epsPrN.Rows += [int](Invoke-EpsSql -ConnectionString $epsPrCs -NonQuery -Timeout 600 -Parameters @{ r = $epsPrRun; p = $epsPrN.Page; j = (ConvertTo-Json -InputObject $l -Compress) } -Query 'INSERT INTO eps.PasskeyReportStage (RunId, PartNo, RowNo, UserId, Upn, DisplayName, Kinds, StampUtc) SELECT @r, @p, x.n, NULLIF(x.u, N''''), x.p, x.d, x.k, x.s FROM OPENJSON(@j) WITH (n BIGINT, u NVARCHAR(64), p NVARCHAR(320), d NVARCHAR(400), k NVARCHAR(2000), s DATETIME2) x')
                if (([datetime]::UtcNow - $epsPrN.Said).TotalMinutes -ge 1) { $epsPrN.Said = [datetime]::UtcNow; & $epsPrLog 'Info' "the registration report: $($epsPrN.Rows) people read so far" }
            }
            if ($read.Rows -ne $epsPrN.Rows) { throw "$($read.Rows) people came, $($epsPrN.Rows) are stored" }
            if (-not $read.Rows -and [int](Invoke-EpsSql -ConnectionString $epsPrCs -Scalar -Query "SELECT COUNT(*) FROM (SELECT TOP (1) 1 AS a FROM eps.UserSignInMethods WHERE PkSource = N'report') x")) { throw 'the list came back empty although people are stored from it - not believed' }
            [void](Invoke-EpsSql -ConnectionString $epsPrCs -NonQuery -Parameters @{ r = $epsPrRun } -Query "UPDATE eps.ChangeLogMark SET ReadRunId = @r WHERE LogName = N'authentication-methods'")
            $n = "$(Invoke-EpsSql -ConnectionString $epsPrCs -Scalar -Timeout 3600 -Parameters @{ r = $epsPrRun } -Query (Get-EpsPasskeyReportSql))" -split '\|'
        } catch { Set-EpsPasskeyMarkError -ConnectionString $epsPrCs -Why "the registration report: $($_.Exception.Message)"; try { & $clear } catch { }; throw }
        try { & $clear } catch { }
        & $Log 'Info' "the registration report: $($read.Rows) people read in $($read.Pages) page(s) - $($n[0]) known, $($n[1]) new, $($n[2]) no longer listed"
        @{ State = 'done'; Rows = [long]$read.Rows; Pages = [int]$read.Pages }
    } finally { $lock.Dispose() }
}

function Invoke-EpsPasskeyReadIfDue {
    <# ENGINE. What starts the first read: the sign-in methods job, which runs every 15 minutes, before its own work. Only on the new road, and only when everybody has to be read: never done,
       a read that did not come to its end, or a change log that was not read for too long. The check for changes goes on meanwhile. -> $null = nothing to do, else the answer of Read-EpsPasskeyReport #>
    param([Parameter(Mandatory)][string]$ConnectionString, $RunId, [scriptblock]$Log = { param($l, $m) })
    if (-not (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Registration')) { return }
    $m = Get-EpsPasskeyMark -ConnectionString $ConnectionString; if ("$($m.State)" -eq 'live') { return }
    & $Log 'Info' "everybody's sign-in methods are read from the registration report ($(switch ("$($m.State)") { '' { 'the first time' } 'repair' { 'the change log was not read for too long' } default { 'the read before did not come to its end' } }))"
    $mt = if (Get-Command Get-EpsScaleMeter -ErrorAction SilentlyContinue) { Get-EpsScaleMeter }; $r = Read-EpsPasskeyReport -ConnectionString $ConnectionString -Log $Log
    if ($mt -and $r.State -eq 'done') { $nm = Read-EpsScaleMeter -Meter $mt; $nm.people = $r.Rows; $nm.pages = $r.Pages; Add-EpsScaleNumbers -ConnectionString $ConnectionString -What 'passkey-read' -Numbers $nm; Save-EpsRunReadNumbers -ConnectionString $ConnectionString -RunId $RunId -Numbers ([ordered]@{ kind = 'read'; passkeys = $nm }) }
    $r
}

function Invoke-EpsPasskeyReadWorker {
    # A WORKER of the first read: one message, one part (Invoke-PartWorker's answer). The worker of the last part brings the report into the store
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Account, [string]$Worker = [Environment]::MachineName, [int]$RetrySeconds = 10, [int]$BeatMs = 120000)
    $epsPkCs = $ConnectionString; $epsPkSql = Get-EpsPasskeyReportSql
    $epsPkOpen = { $epsPkConn = New-EpsSqlConnection -ConnectionString $epsPkCs; Open-EpsSqlConnection $epsPkConn; $epsPkConn }
    $epsPkMap = [ordered]@{ UserId = @{ From = 'id'; Type = [string] }; Upn = @{ From = 'userPrincipalName'; Type = [string] }; DisplayName = @{ From = 'userDisplayName'; Type = [string] }; Kinds = @{ From = 'methodsRegistered'; Type = [string] }; StampUtc = @{ From = 'lastUpdatedDateTime'; Type = [datetime] } }
    Invoke-PartWorker -Account $Account -Step 'passkeys' -Worker $Worker -RetrySeconds $RetrySeconds -BeatMs $BeatMs `
        -Work { param($c) Write-PartStaging -Context $c -Connect $epsPkOpen -StagingTable 'eps.PasskeyReportStage' -Columns $epsPkMap } `
        -Finish { param($c) Merge-PartStaging -Context $c -Connect $epsPkOpen -StagingTable 'eps.PasskeyReportStage' -TargetTable 'eps.UserSignInMethods' -Batch $epsPkSql } `
        -Cleanup { param($c) Clear-PartStaging -Context $c -Connect $epsPkOpen -StagingTable 'eps.PasskeyReportStage' } `
        -OnProgress { if ($script:EpsWatchOn) { [EpsRunWatchdog]::Step() } }
}

# ---- the change log ---------------------------------------------------------------------------------------------------------------
function Invoke-EpsPasskeyChangeCheck {
    <#
      ONE query of the Entra audit log since the mark (with the overlap), page by page: the people it names are marked to be read. ONE reader per
      installation: a second check while one still works ends at once (State busy). The mark moves only after every page is stored; a log that cannot
      be read keeps it and is said on the pages. "Nothing came back" = nobody changed, nothing else is read.
      -> @{ State = ok | busy | failed | none; Events; Changed; Pages; Text }   (none = the first read has not been made)
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $epsPcOut = [pscustomobject]@{ State = 'none'; Events = 0; Changed = 0; Pages = 0; Text = '' }
    $epsPcMark = Get-EpsPasskeyMark -ConnectionString $ConnectionString
    if (-not $epsPcMark.MarkUtc) { $epsPcOut.Text = $epsPcMark.Text; return $epsPcOut }
    $epsPcConn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $epsPcConn
        $epsPcCmd = $epsPcConn.CreateCommand(); $epsPcCmd.CommandText = "DECLARE @r INT; EXEC @r = sp_getapplock @Resource = N'eps:change-log:authentication-methods', @LockMode = 'Exclusive', @LockOwner = 'Session', @LockTimeout = 0; SELECT @r"
        if ([int]$epsPcCmd.ExecuteScalar() -lt 0) { $epsPcOut.State = 'busy'; $epsPcOut.Text = 'another check of the change log is still at work'; return $epsPcOut }
        $epsPcSince = ([datetime]::SpecifyKind([datetime]$epsPcMark.MarkUtc, 'Utc')).AddMinutes(-$script:EpsPk.OverlapMinutes)
        $epsPcFilter = [uri]::EscapeDataString("loggedByService eq 'Authentication Methods' and activityDateTime ge $($epsPcSince.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture))")
        $epsPcCs = $ConnectionString
        try {
            $epsPcRead = Read-EpsGraphPages -MaxRetry 100 -Path "auditLogs/directoryAudits?`$filter=$epsPcFilter&`$top=999" -OnPage {
                param($epsPcRows)
                $epsPcList = [System.Collections.Generic.List[object]]::new(); $epsPcDel = 0
                foreach ($e in $epsPcRows) {
                    if ("$($e.result)" -match '(?i)^(failure|timeout)$' -or "$($e.activityDisplayName)" -match $script:EpsPkNoise) { continue }
                    if ("$($e.activityDisplayName)" -match '(?i)\bdeleted\b') { $epsPcDel = 1 }
                    $at = if ($e.activityDateTime -is [datetime]) { $e.activityDateTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) } else { "$($e.activityDateTime)" -replace 'Z$', '' }
                    foreach ($x in @($e.targetResources | Where-Object { $_ -and "$($_.id)" -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' -and (-not $_.type -or "$($_.type)" -ieq 'User') })) { $epsPcList.Add([ordered]@{ u = "$($x.id)"; at = $at }) }
                }
                $epsPcOut.Pages++; $epsPcOut.Events += $epsPcRows.Count
                if ($epsPcList.Count -or $epsPcDel) { $epsPcOut.Changed += (Save-EpsPasskeyChanges -ConnectionString $epsPcCs -Rows $epsPcList.ToArray() -Deleted ([bool]$epsPcDel)) }
            }
        } catch {
            Set-EpsPasskeyMarkError -ConnectionString $ConnectionString -Why $_.Exception.Message
            $epsPcOut.State = 'failed'; $epsPcOut.Text = "the change log of Microsoft Entra could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the mark stays at $($epsPcSince.ToString('u')), nobody counts as unchanged because of it"; return $epsPcOut
        }
        $epsPcOut.Pages = $epsPcRead.Pages
        $epsPcOut.State = 'ok'; $epsPcOut.Text = "the change log since $($epsPcSince.ToString('u')): $($epsPcOut.Events) event(s), $($epsPcOut.Changed) person(s) to read again"
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $NowUtc; o = [datetime]$epsPcMark.MarkUtc; t = $epsPcOut.Text } -Query "UPDATE eps.ChangeLogMark SET MarkUtc = CASE WHEN @n > MarkUtc THEN @n ELSE MarkUtc END, State = CASE WHEN State = N'live' AND @o < DATEADD(DAY, -$($script:EpsPk.RepairDays), @n) AND ReadEndedAtUtc < DATEADD(DAY, -1, @n) THEN N'repair' ELSE State END, LastOkAtUtc = SYSUTCDATETIME(), LastText = @t WHERE LogName = N'authentication-methods'")
    } finally { $epsPcConn.Dispose() }   # the lock goes with its connection, also when this process dies
    $epsPcOut
}

function Save-EpsPasskeyChanges {
    <# SQL. The people one page of the log names -> to be read again. An event that is older than what was read of the person changes nothing (the overlap
       shows every event more than once); a person who is not in the store yet is added as "not read". Returns how many are new to read. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [bool]$Deleted = $false)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = (ConvertTo-Json -InputObject @($Rows) -Compress -Depth 3); x = [int]$Deleted } -Query @'
SET NOCOUNT ON;
DECLARE @e TABLE (UserId NVARCHAR(64) NOT NULL PRIMARY KEY, AtUtc DATETIME2 NOT NULL);
INSERT INTO @e SELECT LOWER(x.u), MAX(x.at) FROM OPENJSON(@j) WITH (u NVARCHAR(64), at DATETIME2) x WHERE x.u IS NOT NULL AND x.at IS NOT NULL GROUP BY LOWER(x.u);
DECLARE @n INT;
UPDATE t SET PkDue = 1, PkChangedAtUtc = e.AtUtc, PkLogSeenAtUtc = SYSUTCDATETIME(), PkTryAtUtc = NULL
FROM eps.UserSignInMethods t JOIN @e e ON e.UserId = t.UserId
WHERE e.AtUtc > COALESCE(DATEADD(SECOND, -120, t.PkReadAtUtc), t.KindsStampUtc, '19000101') AND (ISNULL(t.PkDue, 0) <> 1 OR ISNULL(t.PkChangedAtUtc, '19000101') < e.AtUtc);   -- due for this change already = nothing new
SET @n = @@ROWCOUNT;
INSERT INTO eps.UserSignInMethods (UserId, SeenAtUtc, PkDue, PkChangedAtUtc, PkLogSeenAtUtc)
SELECT e.UserId, '20000101', 1, e.AtUtc, SYSUTCDATETIME() FROM @e e WHERE NOT EXISTS (SELECT 1 FROM eps.UserSignInMethods t WHERE t.UserId = e.UserId);
SET @n = @n + @@ROWCOUNT;
IF @x = 1 UPDATE eps.ChangeLogMark SET SeenDeletedAtUtc = SYSUTCDATETIME() WHERE LogName = N'authentication-methods' AND SeenDeletedAtUtc IS NULL;
SELECT @n;
'@)
}

# ---- who is read --------------------------------------------------------------------------------------------------------------------
function Set-EpsPasskeyDue {
    <# SQL. The people of the registration groups and the running waves who need a read: never read (2), and once a day the ones with a passkey (3) - all of
       them until a "deleted" event was really seen in the log, then only where the last use comes near the end of the active window. -> @{ New; Daily } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$ActiveDays = 30)
    $c = $script:EpsPk
    $r = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 600 -Parameters @{ d = $ActiveDays } -Query @"
SET NOCOUNT ON; DECLARE @a INT, @b INT, @del BIT = CASE WHEN EXISTS (SELECT 1 FROM eps.ChangeLogMark WHERE LogName = N'authentication-methods' AND SeenDeletedAtUtc IS NOT NULL) THEN 1 ELSE 0 END;
SELECT UserId INTO #sc FROM (SELECT UserId FROM eps.AuthRegScope WHERE ScopeId LIKE N'scope:%' UNION SELECT LOWER(CONVERT(NVARCHAR(40), m.UserId)) FROM eps.AuthRegWaveMember m JOIN eps.AuthRegWave w ON w.WaveId = m.WaveId WHERE w.Status IN (N'Starting', N'Running', N'Ending')) x;
CREATE UNIQUE CLUSTERED INDEX sc_ix ON #sc (UserId);
INSERT INTO eps.UserSignInMethods (UserId, SeenAtUtc, PkDue) SELECT c.UserId, '20000101', 2 FROM #sc c WHERE NOT EXISTS (SELECT 1 FROM eps.UserSignInMethods t WHERE t.UserId = c.UserId); SET @a = @@ROWCOUNT;
UPDATE t SET PkDue = 2 FROM eps.UserSignInMethods t JOIN #sc c ON c.UserId = t.UserId WHERE t.PkDue IS NULL AND ((t.PkSource IS NULL AND (t.PkTryAtUtc IS NULL OR t.PkTryAtUtc < DATEADD(HOUR, -$($c.LightHours), SYSUTCDATETIME()))) OR (t.PkAny = 1 AND t.PkReadAtUtc IS NULL)); SET @a = @a + @@ROWCOUNT;
UPDATE t SET PkDue = 3 FROM eps.UserSignInMethods t JOIN #sc c ON c.UserId = t.UserId WHERE t.PkDue IS NULL AND t.PkAny = 1 AND t.PkReadAtUtc < DATEADD(HOUR, -$($c.LightHours), SYSUTCDATETIME()) AND (@del = 0 OR t.PkAnyAtUtc IS NULL OR t.PkAnyAtUtc < DATEADD(DAY, $($c.NearDays) - @d, SYSUTCDATETIME())); SET @b = @@ROWCOUNT;
DROP TABLE #sc; SELECT CONCAT(@a, '|', @b);
"@)" -split '\|'
    @{ New = [int]$r[0]; Daily = [int]$r[1] }
}

function Get-EpsPasskeyPick {
    # SQL. The next people to read, changes first; marked as tried now, so no second round takes them
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$Take = 200)
    @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $Take } -Query "SET NOCOUNT ON; WITH d AS (SELECT TOP (@n) UserId, PkTryAtUtc, PkDue FROM eps.UserSignInMethods WHERE PkDue IS NOT NULL AND (PkTryAtUtc IS NULL OR PkTryAtUtc < DATEADD(MINUTE, -$($script:EpsPk.RetryMinutes), SYSUTCDATETIME())) ORDER BY PkDue, PkTryAtUtc) UPDATE d SET PkTryAtUtc = SYSUTCDATETIME() OUTPUT inserted.UserId, inserted.PkDue" | Where-Object { $_ } | ForEach-Object { "$($_.UserId)" })
}

function Read-EpsPasskeys {
    # GRAPH READ (beta). The passkeys of -Ids in $batch, by the sign-in methods job's reader -> @{ Refused; Rows; Gone = @(ids); Open = how many gave no answer }
    param([string[]]$Ids = @())
    $urls = @{}; foreach ($i in $Ids) { $urls[$i] = "/users/$i/authentication/fido2Methods" }
    $o = @{ Refused = ''; Rows = [System.Collections.Generic.List[object]]::new(); Gone = [System.Collections.Generic.List[string]]::new(); Open = 0 }
    if (-not $urls.Count) { return $o }
    $ans = Invoke-EpsGraphBatchWaves -Urls $urls
    foreach ($i in $Ids) {
        $a = $ans[$i]
        if ($a -and $a.Status -in 401, 403) { $o.Refused = 'Microsoft Graph refused the passkeys of a person - the engine needs UserAuthenticationMethod.Read.All'; $o.Open++ }
        elseif ($a -and $a.Status -eq 404) { $o.Gone.Add($i) }
        elseif ($a -and $a.Status -gt 0 -and $a.Status -lt 300 -and $null -ne $a.Body -and $a.Body.PSObject.Properties['value']) { $o.Rows.Add((ConvertTo-EpsPasskeyRow -UserId $i -Methods @($a.Body.value))) }
        else { $o.Open++ }
    }
    $o
}

function Invoke-EpsPasskeyFill {
    <#
      Reads the people who are due, 200 at a time, until nobody is due or -Minutes are over; what is left goes on at the next check. Pace: the sign-in
      methods job's rules (it starts where the last run ended, half after a "wait", at most Microsoft's quota). A person without an answer stays
      as he is and is tried again after 10 minutes. -> @{ Read; Gone; Open; Rounds; Refused; Left; Text }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [double]$Minutes = 3, [scriptblock]$Log = { param($l, $m) })
    $o = [pscustomobject]@{ Read = 0; Gone = 0; Open = 0; Rounds = 0; Refused = ''; Left = 0; Text = '' }
    $until = [datetime]::UtcNow.AddMinutes($Minutes); $pace = $null
    while ([datetime]::UtcNow -lt $until) {
        $ids = @(Get-EpsPasskeyPick -ConnectionString $ConnectionString -Take $script:EpsPk.BatchUsers)
        if (-not $ids.Count) { break }
        if (-not $pace) {
            $pace = $script:EpsSignInConcurrency; $ramp = Get-EpsAuthMethodsRamp -ConnectionString $ConnectionString
            $pace.Users = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.UserSignInMethods'); $pace.Signalled = $false
            if ($ramp.Concurrency -gt 0) { $pace.Concurrency = [math]::Min($ramp.Concurrency, (Get-EpsAuthMethodsCeiling -Users $pace.Users -LatencySeconds $ramp.LatencySec).Ceiling) }
        }
        $at = [datetime]::UtcNow; $o.Rounds++
        $got = Read-EpsPasskeys -Ids $ids
        if ($got.Rows.Count -or $got.Gone.Count) { [void](Save-EpsPasskeys -ConnectionString $ConnectionString -Rows $got.Rows.ToArray() -Gone $got.Gone.ToArray() -ReadAtUtc $at) }
        $o.Read += $got.Rows.Count; $o.Gone += $got.Gone.Count; $o.Open += $got.Open
        if ($got.Refused) { $o.Refused = $got.Refused; Set-EpsPasskeyMarkError -ConnectionString $ConnectionString -Why $got.Refused; & $Log 'Error' $got.Refused; break }
    }
    if ($pace) { [void](Save-EpsAuthMethodsRamp -ConnectionString $ConnectionString -Concurrency $pace.Concurrency -LatencySec $pace.LatencySec) }
    $o.Left = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT COUNT(*) FROM eps.UserSignInMethods WHERE PkDue IS NOT NULL')
    $o.Text = "$($o.Read) person(s) read$(if ($o.Gone) { ", $($o.Gone) no longer in Microsoft Entra" })$(if ($o.Open) { ", $($o.Open) without an answer (tried again)" })$(if ($o.Left) { ", $($o.Left) still to read" })$(if ($o.Refused) { " - $($o.Refused)" })"
    $o
}

function Save-EpsPasskeys {
    # SQL. What was read of the people -> the store. A change the log named after the read began keeps the person due; somebody who is gone in Entra is "not read"
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Rows = @(), [string[]]$Gone = @(), [Parameter(Mandatory)][datetime]$ReadAtUtc)
    [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($Rows) -Compress -Depth 3); g = (ConvertTo-Json -InputObject @($Gone) -Compress); t = $ReadAtUtc } -Query @'
UPDATE t SET PkSource = N'read', PkAny = x.a, PkBound = x.b, PkSynced = x.s, PkAnyAtUtc = x.aa, PkBoundAtUtc = x.ba, PkLastUsedUtc = x.lu, PkDetail = x.d, PkReadAtUtc = @t, PkDue = CASE WHEN t.PkChangedAtUtc > @t THEN 1 END
FROM eps.UserSignInMethods t JOIN OPENJSON(@j) WITH (u NVARCHAR(64), a BIT, b BIT, s BIT, aa DATETIME2, ba DATETIME2, lu DATETIME2, d NVARCHAR(MAX)) x ON x.u = t.UserId;
UPDATE t SET PkSource = NULL, PkAny = NULL, PkBound = NULL, PkSynced = NULL, PkAnyAtUtc = NULL, PkBoundAtUtc = NULL, PkLastUsedUtc = NULL, PkDetail = NULL, PkReadAtUtc = NULL, PkDue = NULL
FROM eps.UserSignInMethods t JOIN OPENJSON(@g) x ON x.value = t.UserId;
'@)
}

# ---- the people of a group -------------------------------------------------------------------------------------------------------------
function Update-EpsAuthRegScope {
    <#
      The people of a Graph list (a group's transitive members, a filter) -> eps.AuthRegScope under -ScopeId, page by page through a staging table, so the
      memory is one page for a group of any size. Only a list that came WHOLE is brought in, as differences; a read that stops half way changes nobody,
      is noted and throws. -> the number of people
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidatePattern('^[a-z]+:[0-9A-Za-z:-]{1,50}$')][string]$ScopeId, [Parameter(Mandatory)][string]$Path, [string]$TagAttribute = '', [switch]$Eventual)
    $epsSuRun = [guid]::NewGuid().ToString('N'); $epsSuTag = $TagAttribute; $epsSuNo = @{ N = 0L }
    $epsSuConn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $epsSuConn
        $epsSuTable = [System.Data.DataTable]::new(); foreach ($c in 'RunId', 'RowNo', 'UserId', 'DisplayName', 'TagValue') { $col = $epsSuTable.Columns.Add($c); if ($c -eq 'RowNo') { $col.DataType = [long] } }
        $bt = ($epsSuConn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]; $epsSuCopy = $bt::new($epsSuConn); $epsSuCopy.DestinationTableName = 'eps.AuthRegScopeStage'; $epsSuCopy.BulkCopyTimeout = 600
        foreach ($c in $epsSuTable.Columns) { [void]$epsSuCopy.ColumnMappings.Add($c.ColumnName, $c.ColumnName) }
        [void](Read-EpsGraphPages -Path $Path -Eventual:$Eventual -MaxRetry 20 -OnPage {
            param($epsSuRows)
            foreach ($u in $epsSuRows) {
                if ("$($u.id)" -notmatch '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { throw 'a member without an id came in - the list cannot be trusted' }
                $epsSuNo.N++; $tv = if ($epsSuTag) { "$($u.onPremisesExtensionAttributes.$epsSuTag)" } else { '' }
                [void]$epsSuTable.Rows.Add($epsSuRun, $epsSuNo.N, "$($u.id)".ToLowerInvariant(), $(if ($u.displayName) { "$($u.displayName)" } elseif ($u.userPrincipalName) { "$($u.userPrincipalName)" } else { [DBNull]::Value }), $(if ($tv) { $tv } else { [DBNull]::Value }))
            }
            if ($epsSuTable.Rows.Count) { $epsSuCopy.WriteToServer($epsSuTable); $epsSuTable.Clear() }
        })
        [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 1800 -Parameters @{ r = $epsSuRun; s = $ScopeId } -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON; DECLARE @n INT;
SELECT UserId, LEFT(DisplayName, 256) AS DisplayName, LEFT(TagValue, 256) AS TagValue INTO #p FROM (SELECT UserId, DisplayName, TagValue, ROW_NUMBER() OVER (PARTITION BY UserId ORDER BY RowNo DESC) AS n FROM eps.AuthRegScopeStage WHERE RunId = @r) x WHERE n = 1;
CREATE UNIQUE CLUSTERED INDEX p_ix ON #p (UserId);
BEGIN TRANSACTION;
DELETE t FROM eps.AuthRegScope t WHERE t.ScopeId = @s AND NOT EXISTS (SELECT 1 FROM #p p WHERE p.UserId = t.UserId);
UPDATE t SET DisplayName = p.DisplayName, TagValue = p.TagValue FROM eps.AuthRegScope t JOIN #p p ON p.UserId = t.UserId WHERE t.ScopeId = @s AND EXISTS (SELECT p.DisplayName, p.TagValue EXCEPT SELECT t.DisplayName, t.TagValue);
INSERT INTO eps.AuthRegScope (ScopeId, UserId, DisplayName, TagValue) SELECT @s, p.UserId, p.DisplayName, p.TagValue FROM #p p WHERE NOT EXISTS (SELECT 1 FROM eps.AuthRegScope t WHERE t.ScopeId = @s AND t.UserId = p.UserId);
SELECT @n = COUNT(*) FROM #p;
MERGE eps.AuthRegScopeRead AS t USING (SELECT @s AS ScopeId) AS s ON t.ScopeId = s.ScopeId WHEN MATCHED THEN UPDATE SET ReadAtUtc = SYSUTCDATETIME(), People = @n, Error = NULL WHEN NOT MATCHED THEN INSERT (ScopeId, ReadAtUtc, People) VALUES (s.ScopeId, SYSUTCDATETIME(), @n);
DELETE FROM eps.AuthRegScopeStage WHERE RunId = @r;
COMMIT; DROP TABLE #p; SELECT @n;
'@)
    } catch {
        $w = (("$($_.Exception.Message)") -split "`n")[0]; if ($w.Length -gt 900) { $w = $w.Substring(0, 900) }
        try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $epsSuRun; s = $ScopeId; e = $w } -Query "DELETE FROM eps.AuthRegScopeStage WHERE RunId = @r OR AddedAtUtc < DATEADD(DAY, -2, SYSUTCDATETIME()); MERGE eps.AuthRegScopeRead AS t USING (SELECT @s AS ScopeId) AS s ON t.ScopeId = s.ScopeId WHEN MATCHED THEN UPDATE SET Error = @e WHEN NOT MATCHED THEN INSERT (ScopeId, Error) VALUES (s.ScopeId, @e);") } catch { }
        throw
    } finally { $epsSuConn.Dispose() }
}

function Update-EpsAuthRegGroupPeople {
    # The people of a group (through nested groups) -> scope:<group id>. The names and the tag value come along
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupId, [string]$TagAttribute = '')
    $sel = "id,displayName,userPrincipalName$(if ($TagAttribute) { ',onPremisesExtensionAttributes' })"
    Update-EpsAuthRegScope -ConnectionString $ConnectionString -ScopeId "scope:$($GroupId.ToLowerInvariant())" -Path "groups/$GroupId/transitiveMembers/microsoft.graph.user?`$select=$sel&`$top=999" -TagAttribute $TagAttribute -Eventual
}

function Test-EpsAuthRegScopeFresh {
    # SQL READ. Was the scope read whole within -Minutes?
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$ScopeId, [int]$Minutes = 60)
    [bool](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $ScopeId; m = $Minutes } -Query 'SELECT COUNT(*) FROM eps.AuthRegScopeRead WHERE ScopeId = @s AND ReadAtUtc >= DATEADD(MINUTE, -@m, SYSUTCDATETIME())')
}

# ---- the waves and the registration-based groups, from the store ----------------------------------------------------------------------
function Invoke-EpsAuthRegFillStored {
    <#
      One group's members to what SQL wants: the members now (read page by page, at most an hour old - EPS's own writes are noted in between), the
      difference worked out in SQL, written in slices through the normal write path (Invoke-EpsTgtMemberWrites: "Stop all writes", $batch, the
      journal; the break-glass guard). -Want / -Unknown: SELECTs that give UserId; somebody in -Unknown is neither added nor taken out. A list of members
      that did not come whole = nothing is written. People who leave go first (security), then the new ones. -> @{ Applied; Failed; Text }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GroupObjectId, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Want, [string]$Unknown = '', [hashtable]$Parameters = @{}, [string]$DefinitionId, [string[]]$BreakGlassIds = @(),
          [bool]$ReadMembers = $true, [int]$Slice = 2000, [scriptblock]$Log = { param($l, $m) })
    $sid = "members:$($GroupObjectId.ToLowerInvariant())"
    if ($ReadMembers -or -not (Test-EpsAuthRegScopeFresh -ConnectionString $ConnectionString -ScopeId $sid)) { [void](Update-EpsAuthRegScope -ConnectionString $ConnectionString -ScopeId $sid -Path "groups/$GroupObjectId/members?`$select=id&`$top=999") }
    $run = [guid]::NewGuid().ToString(); $done = 0; $bad = 0; $kept = 0; $stop = ''
    $un = if ($Unknown) { "AND NOT EXISTS (SELECT 1 FROM ($Unknown) k WHERE k.UserId = x.UserId)" } else { '' }
    $sql = [ordered]@{
        Remove = "SELECT TOP (@take) x.UserId FROM eps.AuthRegScope x WHERE x.ScopeId = @sid AND x.UserId > @after AND NOT EXISTS (SELECT 1 FROM ($Want) w WHERE w.UserId = x.UserId) $un ORDER BY x.UserId"
        Add    = "SELECT TOP (@take) x.UserId FROM ($Want) x WHERE x.UserId > @after AND NOT EXISTS (SELECT 1 FROM eps.AuthRegScope m WHERE m.ScopeId = @sid AND m.UserId = x.UserId) ORDER BY x.UserId"
    }
    foreach ($act in $sql.Keys) {
        $after = ''
        while (-not $stop) {
            $prm = @{} + $Parameters; $prm.take = $Slice; $prm.sid = $sid; $prm.after = $after
            $ids = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $prm -Timeout 600 -Query $sql[$act] | Where-Object { $_ } | ForEach-Object { "$($_.UserId)" })
            if (-not $ids.Count) { break }
            $after = $ids[-1]
            $bg = Select-EpsTgtBreakGlassSafe -Adds $(if ($act -eq 'Add') { $ids } else { @() }) -Removes $(if ($act -eq 'Remove') { $ids } else { @() }) -Role 'Exclude' -IsBreakGlassGroup $false -BreakGlassIds $BreakGlassIds -HasIncludeLink $true
            $kept += @($bg.Kept).Count; $ad = @($bg.Adds | ForEach-Object { "$_" }); $rm = @($bg.Removes | ForEach-Object { "$_" })
            if (-not ($ad.Count + $rm.Count)) { continue }
            $plan = @{ GroupObjectId = $GroupObjectId; Name = $Name; PackageId = 'CA'; Mode = 'AutoEnforce'; DefinitionId = $DefinitionId }
            $res = Invoke-EpsTgtMemberWrites -GroupObjectId $GroupObjectId -Adds $ad -Removes $rm -ConnectionString $ConnectionString -Log $Log -GroupName $Name -CheckKill { Get-EpsTgtKillReason -ConnectionString $ConnectionString -PackageId 'CA' -GroupObjectId $GroupObjectId -AddsOnly:($act -eq 'Add') }
            $types = @{}; foreach ($i in $ids) { $types[$i] = 'user' }
            [void](Save-EpsTgtMemberChanges -ConnectionString $ConnectionString -RunId $run -Plan $plan -Result $res -Types $types)
            $ok = @(@($res.Applied) + @($res.Skipped | Where-Object { -not $_.Gone }) | Where-Object { $_ } | ForEach-Object { "$($_.Id)".ToLowerInvariant() })
            if ($ok.Count) {
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ s = $sid; j = (ConvertTo-Json -InputObject $ok -Compress); a = [int]($act -eq 'Add') } -Query @'
IF @a = 1 INSERT INTO eps.AuthRegScope (ScopeId, UserId) SELECT DISTINCT @s, x.value FROM OPENJSON(@j) x WHERE NOT EXISTS (SELECT 1 FROM eps.AuthRegScope t WHERE t.ScopeId = @s AND t.UserId = x.value);
ELSE DELETE t FROM eps.AuthRegScope t JOIN OPENJSON(@j) x ON x.value = t.UserId WHERE t.ScopeId = @s;
'@)
            }
            $done += @($res.Applied).Count; $bad += @($res.Failed).Count + @($res.Throttled).Count
            if ($res.Stopped) { $stop = "$($res.Stopped)" }
        }
    }
    @{ Applied = $done; Failed = $bad; Text = "$(if ($done + $bad) { "$($Name): $done change(s) written$(if ($bad) { ", $bad not (tried again at the next check)" })" } else { "$($Name): no change" })$(if ($stop) { " - $stop" })$(if ($kept) { "; $kept break-glass change(s) left out" })" }
}

function Save-EpsAuthRegWavePeople {
    # ENGINE. The people an Automatic wave asks, for a wave of any size: each value's people page by page -> the wave's rows. -> @{ Ok; Count; Why }
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Wave, [string]$TagAttribute = 'extensionAttribute7')
    $why = [System.Collections.Generic.List[string]]::new(); $ids = [System.Collections.Generic.List[string]]::new(); $n = 0; $q = { param($v) "$v".Replace("'", "''") }
    if ("$($Wave.SelectBy)" -eq 'list') {
        # a pasted list is as long as what was pasted; it goes to SQL in slices
        $all = @($Wave.SelectValue); $nf = 0; [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [int]$Wave.WaveId } -Query 'DELETE FROM eps.AuthRegWaveMember WHERE WaveId = @i')
        for ($at = 0; $at -lt $all.Count; $at += 1000) {
            $part = @($all[$at..([math]::Min($at + 999, $all.Count - 1))]); $urls = @{}; for ($k = 0; $k -lt $part.Count; $k++) { $urls["p$k"] = "/users/$([uri]::EscapeDataString("$($part[$k])"))?`$select=id,displayName,userPrincipalName" }
            $ans = Invoke-EpsGraphBatchWaves -Urls $urls; $rows = [System.Collections.Generic.List[object]]::new()
            for ($k = 0; $k -lt $part.Count; $k++) { $a = $ans["p$k"]; if ($a -and $a.Status -lt 300 -and $a.Body.id) { $rows.Add([ordered]@{ m = "$($a.Body.id)"; n = "$(if ($a.Body.displayName) { $a.Body.displayName } else { $a.Body.userPrincipalName })" }) } elseif ($a -and $a.Status -eq 404) { $nf++ } else { $why.Add("$($part[$k]): not read") } }
            $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [int]$Wave.WaveId; j = (ConvertTo-Json -InputObject $rows.ToArray() -Compress) } -Query "INSERT INTO eps.AuthRegWaveMember (WaveId, UserId, DisplayName, State) SELECT @i, x.m, LEFT(MAX(x.n), 256), N'unread' FROM OPENJSON(@j) WITH (m UNIQUEIDENTIFIER, n NVARCHAR(400)) x WHERE NOT EXISTS (SELECT 1 FROM eps.AuthRegWaveMember t WHERE t.WaveId = @i AND t.UserId = x.m) GROUP BY x.m")
        }
        if ($nf) { $why.Add("$nf person(s) on the list were not found") }
        return @{ Ok = [bool]$n; Count = $n; Why = ($why -join '; ') }
    }
    $k = 0
    foreach ($v in @($Wave.SelectValue)) {
        $sid = "wave:$($Wave.WaveId):$k"; $k++
        try {
            $path = switch ("$($Wave.SelectBy)") {
                'tag' { "users?`$filter=$([uri]::EscapeDataString("onPremisesExtensionAttributes/$TagAttribute eq '$(& $q $v)'"))&`$count=true&`$select=id,displayName,userPrincipalName&`$top=999" }
                'department' { "users?`$filter=$([uri]::EscapeDataString("department eq '$(& $q $v)'"))&`$count=true&`$select=id,displayName,userPrincipalName&`$top=999" }
                'group' {
                    $gid = if ("$v" -match $script:EpsArwGx) { "$v" } else { $h = @(Get-EpsGroupsNamed -Name "$v"); if ($h.Count -ne 1) { throw $(if ($h.Count) { 'several groups have this name' } else { 'not found' }) }; "$($h[0].id)" }
                    "groups/$gid/transitiveMembers/microsoft.graph.user?`$select=id,displayName,userPrincipalName&`$top=999" }
            }
            [void](Update-EpsAuthRegScope -ConnectionString $ConnectionString -ScopeId $sid -Path $path -Eventual); $ids.Add($sid)
        } catch { $why.Add("$($Wave.SelectBy) ""$v"": $((("$($_.Exception.Message)") -split '->')[-1].Trim())") }
    }
    # one value that was not read whole = the wave does not start with half its people
    if (-not $why.Count) {
        $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 1800 -Parameters @{ i = [int]$Wave.WaveId; s = (ConvertTo-Json -InputObject $ids.ToArray() -Compress) } -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON; BEGIN TRANSACTION; DELETE FROM eps.AuthRegWaveMember WHERE WaveId = @i;
INSERT INTO eps.AuthRegWaveMember (WaveId, UserId, DisplayName, State) SELECT @i, CONVERT(UNIQUEIDENTIFIER, UserId), MAX(DisplayName), N'unread' FROM eps.AuthRegScope WHERE ScopeId IN (SELECT value FROM OPENJSON(@s)) GROUP BY UserId;
DECLARE @n INT = @@ROWCOUNT; COMMIT; SELECT @n;
'@)
    }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ s = (ConvertTo-Json -InputObject @(0..[math]::Max(0, $k - 1) | ForEach-Object { "wave:$($Wave.WaveId):$_" }) -Compress) } -Query 'DELETE FROM eps.AuthRegScope WHERE ScopeId IN (SELECT value FROM OPENJSON(@s)); DELETE FROM eps.AuthRegScopeRead WHERE ScopeId IN (SELECT value FROM OPENJSON(@s))')
    @{ Ok = [bool]$n; Count = $n; Why = ($why -join '; ') }
}

function Save-EpsPasskeyTimes {
    <# SQL. How long the changes of this check took, from Microsoft's own time of the change to "stored and written to the groups": for the line on the Registration page and
       the check's log. -> the line, '' = no change in this check #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$SinceUtc)
    "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 600 -Parameters @{ s = $SinceUtc } -Query @"
SET NOCOUNT ON; DECLARE @n INT, @a BIGINT, @m INT, @l BIGINT, @t NVARCHAR(400) = N'';
SELECT @n = COUNT(*), @a = AVG(CONVERT(BIGINT, DATEDIFF(SECOND, PkChangedAtUtc, SYSUTCDATETIME()))), @m = MAX(DATEDIFF(SECOND, PkChangedAtUtc, SYSUTCDATETIME())), @l = AVG(CONVERT(BIGINT, DATEDIFF(SECOND, PkLogSeenAtUtc, SYSUTCDATETIME())))
FROM eps.UserSignInMethods WHERE PkReadAtUtc >= @s AND PkChangedAtUtc IS NOT NULL AND PkDue IS NULL AND PkLogSeenAtUtc >= DATEADD(MINUTE, -30, @s);
IF @n > 0
BEGIN
    SET @t = CONCAT(N'The last ', @n, N' change(s) were in their groups ', @a, N' seconds after Microsoft noted them on average (', @m, N' at most); ', @l, N' of them after the log showed them.');
    UPDATE eps.ChangeLogMark SET LastText = @t, LastOkAtUtc = SYSUTCDATETIME() WHERE LogName = N'authentication-methods.times';
    IF @@ROWCOUNT = 0 INSERT INTO eps.ChangeLogMark (LogName, State, LastText, LastOkAtUtc) VALUES (N'authentication-methods.times', N'times', @t, SYSUTCDATETIME());
END
SELECT @t;
"@)"
}

function Invoke-EpsAuthRegStoredCheck {
    # ENGINE. Invoke-EpsAuthRegStoredTick with the waves, groups and settings as they are now - for the run that carries the check for changes (DESIGN 20.10). -> @{ Lines }
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    $epsScLines = [System.Collections.Generic.List[string]]::new()
    $waves = @(Get-EpsArwWaves -ConnectionString $ConnectionString | Where-Object { $_ }); $groups = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(40), GroupObjectId) AS G, Name, Kind, Persona, ScopeKind, ScopeId, LastRunUtc FROM eps.AuthRegGroup' | Where-Object { $_ })
    if ("$((Get-EpsPasskeyMark -ConnectionString $ConnectionString).State)" -ne 'live' -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'SignInMethods.Enabled' -Default 'true')" -eq 'false') { $epsScLines.Add('passkeys: everybody has to be read once, and the sign-in methods job that does it is switched off') }
    if ($waves.Count -or $groups.Count) { Invoke-EpsAuthRegStoredTick -ConnectionString $ConnectionString -Waves $waves -Groups $groups -Settings (Get-EpsArwSettings -ConnectionString $ConnectionString) -Say { param($t) $epsScLines.Add("registration waves: $t") } -Log $Log }
    @{ Lines = $epsScLines.ToArray() }
}

function Invoke-EpsAuthRegStoredTick {
    <#
      ENGINE (each check of the scheduler, where the new road is on; Invoke-EpsArwTick does the start dates and the campaign changes before it):
        1. the change log: who changed (one query; nothing changed = nobody is read);
        2. the people of the groups that are due (a running wave's every 15 minutes, the others hourly), page by page;
        3. the people who are due are read in $batch; 4. the waves' numbers and the groups' members follow from SQL.
      A change the log names is written in the same check, not at the next quarter. Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Waves = @(), [object[]]$Groups = @(), [Parameter(Mandatory)]$Settings, [datetime]$NowUtc = [datetime]::UtcNow, [Parameter(Mandatory)][scriptblock]$Say, [scriptblock]$Log = { param($l, $m) }, [double]$FillMinutes = 3)
    $cs = $ConnectionString; $first = { param($e) (("$($e.Exception.Message)") -split "`n")[0] }
    $tick0 = Invoke-EpsSql -ConnectionString $cs -Scalar -Query 'SELECT SYSUTCDATETIME()'
    $chg = try { Invoke-EpsPasskeyChangeCheck -ConnectionString $cs } catch { [pscustomobject]@{ State = 'failed'; Changed = 0; Text = (& $first $_) } }
    & $Say $chg.Text
    if ($chg.State -eq 'busy') { return }   # one check at a time
    $running = @($Waves | Where-Object { $_.Status -eq 'Running' })
    $wGroups = { param($w) @($(if ($w.Mode -eq 'Pilot') { @($w.PilotGroupId) } elseif ($w.Mode -eq 'Manual') { @($w.GroupIds) }) | Where-Object { "$_" -match $script:EpsArwGx } | ForEach-Object { "$_".ToLowerInvariant() }) }
    $dueW = @($running | Where-Object { Test-EpsArwDue -LastUtc $_.LastReadUtc -Minutes $Settings.WaveMinutes -NowUtc $NowUtc })
    $waveOf = { param($g) if ("$($g.ScopeKind)" -eq 'wave') { @($Waves | Where-Object { $_.WaveId -eq "$($g.ScopeId)" })[0] } }
    $dueG = @($Groups | Where-Object { $w = & $waveOf $_; Test-EpsArwDue -LastUtc $_.LastRunUtc -Minutes $(if ($w -and $w.Status -eq 'Running') { $Settings.WaveMinutes } else { $Settings.NormalMinutes }) -NowUtc $NowUtc })
    $timed = [bool]($dueW.Count -or $dueG.Count)
    # 2. the groups whose people are asked for; one that is not read whole is named and nothing is written from it
    $bad = @{}
    $want = @(@(foreach ($w in $dueW) { & $wGroups $w }) + @(foreach ($g in $dueG) { if ("$($g.ScopeKind)" -eq 'group') { "$($g.ScopeId)".ToLowerInvariant() } else { $w = & $waveOf $g; if ($w) { & $wGroups $w } } }) | Select-Object -Unique)
    foreach ($id in $want) { if (Test-EpsAuthRegScopeFresh -ConnectionString $cs -ScopeId "scope:$id" -Minutes ($Settings.WaveMinutes - 1)) { continue }; try { [void](Update-EpsAuthRegGroupPeople -ConnectionString $cs -GroupId $id) } catch { $bad[$id] = & $first $_; & $Say "the people of the group $id were not read whole ($($bad[$id])) - nothing is changed from it" } }
    # 3. who is read
    if ($timed) { $d = Set-EpsPasskeyDue -ConnectionString $cs -ActiveDays $Settings.ActiveDays; if ($d.New + $d.Daily) { & $Say "to read: $($d.New) person(s) for the first time, $($d.Daily) by the daily check" } }
    $fill = try { Invoke-EpsPasskeyFill -ConnectionString $cs -Minutes $FillMinutes -Log $Log } catch { [pscustomobject]@{ Read = 0; Gone = 0; Text = (& $first $_) } }
    if ($fill.Read + $fill.Gone -or $fill.Refused) { & $Say "passkeys: $($fill.Text)" }
    if (-not $timed -and -not ($fill.Read + $fill.Gone)) { return }   # nothing changed, nothing due: done
    # 4. the waves
    $from = $NowUtc.AddDays(-$Settings.ActiveDays); $st = Get-EpsPasskeyStateSql -Kind PasskeySynced; $tx = Get-EpsPasskeyStateTextSql
    foreach ($w in $running) {
        $gl = @(& $wGroups $w); if (@($gl | Where-Object { $bad[$_] }).Count) { continue }
        try {
            $r = @(Invoke-EpsSql -ConnectionString $cs -Timeout 1800 -Parameters @{ i = [int]$w.WaveId; from = $from; s = (ConvertTo-Json -InputObject @($gl | ForEach-Object { "scope:$_" }) -Compress); d = [int]($dueW -contains $w) } -Query @"
SET NOCOUNT ON;
INSERT INTO eps.AuthRegWaveMember (WaveId, UserId, DisplayName, State) SELECT @i, CONVERT(UNIQUEIDENTIFIER, c.UserId), MAX(c.DisplayName), N'unread' FROM eps.AuthRegScope c WHERE c.ScopeId IN (SELECT value FROM OPENJSON(@s)) AND NOT EXISTS (SELECT 1 FROM eps.AuthRegWaveMember m WHERE m.WaveId = @i AND m.UserId = CONVERT(UNIQUEIDENTIFIER, c.UserId)) GROUP BY c.UserId;
UPDATE m SET State = x.State, StateText = LEFT(x.StateText, 200), LastUsedUtc = x.LastUsedUtc, RegisteredAtUtc = CASE WHEN x.State = N'active' AND m.RegisteredAtUtc IS NULL THEN SYSUTCDATETIME() WHEN x.State IN (N'stale', N'none') THEN NULL ELSE m.RegisteredAtUtc END
FROM eps.AuthRegWaveMember m CROSS APPLY (SELECT 1 AS one) o LEFT JOIN eps.UserSignInMethods s ON s.UserId = LOWER(CONVERT(NVARCHAR(40), m.UserId)) CROSS APPLY (SELECT $st AS State, $tx AS StateText, s.PkLastUsedUtc AS LastUsedUtc) x
WHERE m.WaveId = @i AND EXISTS (SELECT x.State, LEFT(x.StateText, 200), x.LastUsedUtc EXCEPT SELECT m.State, m.StateText, m.LastUsedUtc);
IF @d = 1 UPDATE eps.AuthRegWave SET LastReadUtc = SYSUTCDATETIME() WHERE WaveId = @i;
SELECT COUNT(*) AS N, SUM(CASE WHEN State = N'active' THEN 1 ELSE 0 END) AS A, SUM(CASE WHEN State = N'unread' THEN 1 ELSE 0 END) AS U FROM eps.AuthRegWaveMember WHERE WaveId = @i;
"@)[0]
            & $Say "wave $($w.Number): $([int]"0$($r.A)") of $([int]"0$($r.N)") registered$(if ([int]"0$($r.U)") { ", $($r.U) not read yet" })"
        } catch { & $Say "wave $($w.Number): its people were not stored ($(& $first $_))" }
    }
    # the groups' members: the break-glass accounts first - without them nothing is written
    $bg = try { @(Get-EpsTgtMemberBreakGlassIds -ConnectionString $cs) } catch { & $Say "no group is filled: the break-glass accounts were not read ($(& $first $_))"; return }
    $nudge = (Get-EpsArwNudgeGroup -ConnectionString $cs).Id
    $ended = @($Waves | Where-Object { $_.Mode -eq 'Automatic' -and $_.Status -eq 'Ended' -and (ConvertTo-EpsArwDate $_.EndedAtUtc) -and ($NowUtc - (ConvertTo-EpsArwDate $_.EndedAtUtc)).TotalMinutes -lt 30 })
    if ($nudge -and (@($running | Where-Object { $_.Mode -eq 'Automatic' }).Count -or $ended.Count)) {
        $q = { param($s) "SELECT DISTINCT LOWER(CONVERT(NVARCHAR(40), m.UserId)) COLLATE DATABASE_DEFAULT AS UserId FROM eps.AuthRegWaveMember m JOIN eps.AuthRegWave w ON w.WaveId = m.WaveId WHERE w.Mode = N'Automatic' AND w.Status = N'Running' AND $s" }
        try { $f = Invoke-EpsAuthRegFillStored -ConnectionString $cs -GroupObjectId $nudge -Name $script:EpsArwNudgeName -Want (& $q "m.State IN (N'stale', N'none')") -Unknown (& $q "(m.State IS NULL OR m.State = N'unread')") -DefinitionId 'AuthRegistrationNudge' -BreakGlassIds $bg -ReadMembers $timed -Log $Log; & $Say $f.Text } catch { & $Say "the nudge group: not filled ($(& $first $_))" }
    }
    foreach ($g in $Groups) {
        $isDue = $dueG -contains $g; $w = & $waveOf $g; $prm = @{ from = $from }; $txt = ''
        try {
            if ("$($g.ScopeKind)" -eq 'wave' -and -not $w) { throw 'its wave is not there' }
            $src = if ($w -and $w.Mode -eq 'Automatic') { $prm.wid = [int]$w.WaveId; 'SELECT LOWER(CONVERT(NVARCHAR(40), UserId)) COLLATE DATABASE_DEFAULT AS UserId FROM eps.AuthRegWaveMember WHERE WaveId = @wid' }
                   else {
                       $gl = @(if ($w) { & $wGroups $w } else { "$($g.ScopeId)".ToLowerInvariant() }); $no = @($gl | Where-Object { $bad[$_] }); if ($no.Count) { throw "its people were not read whole ($($bad[$no[0]]))" }
                       foreach ($x in $gl) { if (-not (Test-EpsAuthRegScopeFresh -ConnectionString $cs -ScopeId "scope:$x" -Minutes 1500)) { throw 'its people were not read whole yet' } }
                       $prm.sc = ConvertTo-Json -InputObject @($gl | ForEach-Object { "scope:$_" }) -Compress; 'SELECT DISTINCT c.UserId FROM eps.AuthRegScope c WHERE c.ScopeId IN (SELECT value FROM OPENJSON(@sc))' }
            $ks = Get-EpsPasskeyStateSql -Kind "$($g.Kind)"; $sel = { param($s) "SELECT p.UserId FROM ($src) p LEFT JOIN eps.UserSignInMethods s ON s.UserId = p.UserId WHERE $ks = N'$s'" }
            $c = @{ active = 0; stale = 0; none = 0; unread = 0 }; foreach ($x in @(Invoke-EpsSql -ConnectionString $cs -Timeout 600 -Parameters $prm -Query "SELECT St, COUNT(*) AS N FROM (SELECT $ks AS St FROM ($src) p LEFT JOIN eps.UserSignInMethods s ON s.UserId = p.UserId) z GROUP BY St")) { $c["$($x.St)"] = [int]$x.N }
            $f = Invoke-EpsAuthRegFillStored -ConnectionString $cs -GroupObjectId "$($g.G)" -Name "$($g.Name)" -Want (& $sel 'active') -Unknown (& $sel 'unread') -Parameters $prm -DefinitionId "AuthRegistration$($g.Kind)" -BreakGlassIds $bg -ReadMembers $isDue -Log $Log
            if (-not $isDue -and -not ($f.Applied + $f.Failed)) { continue }
            $txt = "$(if (-not $c.active) { 'EMPTY (nobody in its scope has an active passkey - everyone is under the MFA policy; allowed for this category) - ' })$($c.active) active, $($c.stale) stale, $($c.none) without a passkey, $($c.unread) not read - $($f.Text)"
        } catch { $txt = "not filled: $(& $first $_)" }
        & $Say "$($g.Name): $txt"
        try { [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ g = "$($g.G)"; t = $(if ($txt.Length -gt 400) { $txt.Substring(0, 397) + '...' } else { $txt }); d = [int]$isDue } -Query 'UPDATE eps.AuthRegGroup SET LastRunUtc = CASE WHEN @d = 1 THEN SYSUTCDATETIME() ELSE LastRunUtc END, LastText = @t WHERE GroupObjectId = TRY_CONVERT(UNIQUEIDENTIFIER, @g)') } catch { }
    }
    if ($fill.Read) { try { $tm = Save-EpsPasskeyTimes -ConnectionString $cs -SinceUtc $tick0; if ($tm) { & $Say $tm } } catch { } }
}

# ---- the Registration page's read, for groups of any size ----------------------------------------------------------------------------------
function Complete-EpsArStoredState {
    <#
      Get-EpsArState's people part where the new road is on: the registration groups' people (and those of the groups a synced profile, SMS or voice targets)
      go to SQL page by page, the passkeys come from the store; nothing of it is kept in -State but numbers. -ReadMinutes: how long people who were
      never read are read now; the rest follows at the next checks.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$State, [string]$TagAttribute = '', [double]$ReadMinutes = 5)
    $s = $State; $s.stored = $true; $err = { param($e) ((("$($e.Exception.Message)") -split '->')[-1]).Trim() }
    foreach ($g in $s.groups) { $n = try { Update-EpsAuthRegGroupPeople -ConnectionString $ConnectionString -GroupId $g.id -TagAttribute $TagAttribute } catch { $s.unread.Add("members of $($g.name): $(& $err $_)"); $null }; $g | Add-Member -NotePropertyName memberCount -NotePropertyValue $n -Force }
    $need = @(@(Get-EpsArProfileTargets -Fido2 $s.fido2 | Where-Object { $p0 = $_.profileId; @($s.fido2.passkeyProfiles | Where-Object { "$($_.id)" -eq $p0 -and (Test-EpsArAllowsSynced $_) }).Count } | ForEach-Object { $_.targetId }) + @(foreach ($mk in 'sms', 'voice') { if ("$($s.$mk.state)" -eq 'enabled') { @($s.$mk.includeTargets | ForEach-Object { "$($_.id)" }) } }) | Where-Object { Test-EpsArGuid $_ } | Select-Object -Unique)
    foreach ($id in $need) { if (@($s.groups | Where-Object { $_.id -eq $id }).Count) { continue }; try { [void](Update-EpsAuthRegGroupPeople -ConnectionString $ConnectionString -GroupId $id) } catch { $s.unread.Add("members of $($s.names[$id]): $(& $err $_)") } }
    [void](Set-EpsPasskeyDue -ConnectionString $ConnectionString)
    $f = Invoke-EpsPasskeyFill -ConnectionString $ConnectionString -Minutes $ReadMinutes
    if ($f.Refused) { $s.unread.Add("passkeys per person: $($f.Refused)") } elseif ($f.Left) { $s.unread.Add("passkeys: $($f.Left) person(s) are not read yet - they follow at the next checks") }
    $o = Get-EpsPasskeySyncedOutside -ConnectionString $ConnectionString -InGroups @($s.groups | Where-Object { $_.level -eq 'PasskeySynced' } | ForEach-Object { $_.id }) -Take 500
    $s.syncedOutside = @($o.People); $s.syncedOutsideCount = $o.Total; $s.syncedRead = [bool]$o.Known
    if (-not $o.Known) { $s.unread.Add("people with a synced passkey: $(if ($o.NotKnown) { "$($o.NotKnown) person(s) are not read yet" } else { 'the whole tenant has not been read yet' }) (the switch needs its named confirm)") }
    $s
}

function Get-EpsArStoredChecks {
    # The checks b, e and f of the page (Get-EpsArChecks makes a, c and d) counted in SQL: the same words, the first names only
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$State)
    $out = [System.Collections.Generic.List[object]]::new(); $sc = { param($x) ConvertTo-Json -InputObject @($x | ForEach-Object { "scope:$("$_".ToLowerInvariant())" }) -Compress }
    $db = & $sc @($State.groups | Where-Object { $_.level -eq 'PasskeyDeviceBound' } | ForEach-Object { $_.id })
    $hit = { param($ids)
        $all = @($ids) -contains 'all_users'; $w = "FROM eps.AuthRegScope c WHERE c.ScopeId IN (SELECT value FROM OPENJSON(@d)) AND (@a = 1 OR EXISTS (SELECT 1 FROM eps.AuthRegScope t WHERE t.UserId = c.UserId AND t.ScopeId IN (SELECT value FROM OPENJSON(@t))))"
        $prm = @{ d = $db; t = (& $sc @($ids | Where-Object { Test-EpsArGuid "$_" })); a = [int]$all }
        @{ N = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 300 -Parameters $prm -Query "SELECT COUNT(DISTINCT c.UserId) $w"); People = @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout 300 -Parameters $prm -Query "SELECT TOP (50) c.UserId, MAX(c.DisplayName) AS N $w GROUP BY c.UserId ORDER BY MAX(c.DisplayName)" | Where-Object { $_ } | ForEach-Object { if ($_.N) { "$($_.N)" } else { "$($_.UserId)" } }) } }
    $tg = @(Get-EpsArProfileTargets -Fido2 $State.fido2)
    foreach ($p in @($State.fido2.passkeyProfiles | Where-Object { $_ -and (Test-EpsArAllowsSynced $_) })) {
        $h = & $hit @($tg | Where-Object { $_.profileId -eq "$($p.id)" } | ForEach-Object { $_.targetId })
        if ($h.N) { $out.Add([ordered]@{ id = 'b'; level = 'warning'; text = "$($h.N) person(s) in a PasskeyDeviceBound registration group are targeted by the passkey profile ""$($p.name)"", which allows synced passkeys - they can register a synced passkey."; people = $h.People }) }
    }
    foreach ($mk in 'sms', 'voice') {
        $c = $State.$mk; if (-not $c -or "$($c.state)" -ne 'enabled') { continue }
        $h = & $hit @($c.includeTargets | Where-Object { $_ } | ForEach-Object { "$($_.id)" })
        if ($h.N) { $out.Add([ordered]@{ id = 'e'; level = 'warning'; text = "$($h.N) person(s) in a PasskeyDeviceBound group are in scope for $(if ($mk -eq 'sms') { 'SMS' } else { 'voice call' }). With passkey auto-enablement, Microsoft may give them a system-managed passkey profile that allows every passkey type."; people = $h.People }) }
    }
    $w = "FROM eps.UserSignInMethods s CROSS APPLY (SELECT STRING_AGG(CONCAT(COALESCE(NULLIF(d.model, N''), d.displayName), N': ', d.passkeyType, N', ', d.attestationLevel), N'; ') AS T FROM OPENJSON(s.PkDetail) WITH (model NVARCHAR(200), displayName NVARCHAR(200), passkeyType NVARCHAR(40), attestationLevel NVARCHAR(40)) d WHERE d.passkeyType = N'synced' OR d.attestationLevel = N'notAttested') x WHERE x.T IS NOT NULL AND s.PkAny = 1 AND EXISTS (SELECT 1 FROM eps.AuthRegScope c WHERE c.UserId = s.UserId AND c.ScopeId IN (SELECT value FROM OPENJSON(@d)))"
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Timeout 300 -Parameters @{ d = $db } -Query "SELECT COUNT(*) $w")
    if ($n) { $out.Add([ordered]@{ id = 'f'; level = 'red'; text = "$n person(s) in a PasskeyDeviceBound group have a synced or not attested passkey."; people = @(Invoke-EpsSql -ConnectionString $ConnectionString -Timeout 300 -Parameters @{ d = $db } -Query "SELECT TOP (100) COALESCE(s.DisplayName, (SELECT TOP (1) c2.DisplayName FROM eps.AuthRegScope c2 WHERE c2.UserId = s.UserId AND c2.DisplayName IS NOT NULL), s.UserId) AS N, x.T $w ORDER BY s.UserId" | Where-Object { $_ } | ForEach-Object { "$($_.N) ($($_.T))" }) }) }
    $out.ToArray()
}
