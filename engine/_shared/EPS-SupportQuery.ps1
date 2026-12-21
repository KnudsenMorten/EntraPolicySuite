# EntraPolicySuite -- the support query (framework PRIVATE-SUPPORT-READ-1 v2; owner decision 15f4b90b "Approve all as listed";
# 2.1.118). Invardia support reads a bounded, named set of an install's data for a ticket, with no network path in:
#   * caj-eps-support-query runs as its OWN identity id-eps-support-read, EVENT-TRIGGERED by its own queue eps-support-query
#     (the Invardia Support app holds ONLY Storage Queue Data Message Sender on that queue - no ARM right on the job).
#   * The job takes ONE message (deleted at once) and hands its body - the signed request { envelopeB64, signature, keyId } -
#     to Invardia's shared helper support-query (engine/_shared/vendor/support-query, vendored byte for byte): it verifies the
#     signature with the PINNED support-request key, the install + job binding, expiry, the query in the signed pack, the
#     typed params and the install's recorded consent; re-checks at start that the session IS the read identity and that the
#     journal and the query's view are exactly what was shipped; runs ONE pack query (bound params, capped) and writes the
#     journal row (nonce + audit) through epssupportread.usp_SupportQueryJournal.
#   * The result (or the refusal code) is POSTed to Invardia's API with the job's managed-identity token for the Support
#     app's audience - no secret, no SAS, no key in the job or the request.
#   * id-eps-support-read holds EXACTLY: SELECT on schema epssupportread (views only) + EXECUTE on the journal procedure +
#     VIEW DEFINITION on the database; DENY on schema eps. The views (sql/eps-supportread.sql) read eps through ownership
#     chaining (both schemas owned by the same principal).
# The install values (product, install id, environment id, job name), the consent level, the Support app's audience, the read
# identity's client id and the result route come from the install's OWN state (the view v_support_query_install over
# eps.SupportQueryInstall + eps.SupportAccess, both written only by the database setup identity) and build-time literals here -
# never from an environment variable or a message.
# The database side (schema, journal, views, the reader's user and rights, the read-back) is deployed by caj-eps-dbinit:
# Get-EpsSupportQueryDeployPlan / Test-EpsSupportQueryReadBack below.
# Dot-source EPS-SqlStore, EPS-Graph (Get-EpsToken, EpsHttp) and EPS-Scheduler (Get-EpsJobQueueName) first.

Set-StrictMode -Off

$script:EpsSupportQueryProduct = 'eps'
$script:EpsSupportQueryJobName = 'caj-eps-support-query'
$script:EpsSupportQueryReader = 'id-eps-support-read'
$script:EpsSupportQueryBaseSchema = 'eps'
$script:EpsSupportQueryReadSchema = 'epssupportread'
$script:EpsSupportQueryBaseUrl = 'https://invardia.com'
# the query pack shipped in the image and its SHA-256 - a BUILD-TIME LITERAL (framework point 10): written by
# internal/build/Update-EpsSupportQueryPack.ps1, recomputed from the file by tests/Test-EpsSupportQuery.ps1; never computed at run time
$script:EpsSupportQueryPackRel = 'engine/support-query/eps-support-query-pack.json'
$script:EpsSupportQueryPackSha256 = '31a0b0599181494760cdd220281ba9415f1fd418af464e6f8590206921c7aa33'
$script:EpsSupportQueryViewsRel = 'sql/eps-supportread.sql'
# the old SUP-02 read path (owner decision 15f4b90b): KEPT until the support query proved itself - a TRUSTED completed journal row
# (Invardia's plan for 2.1.119: both exist until then), then its job, queue, database role and user are removed
$script:EpsSupportReadOld = @{ Job = 'caj-eps-supportread'; Role = 'eps_supportread'; User = 'id-eps-support'; Queue = 'eps-supportread' }

$script:EpsSupportQuerySolRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
. (Join-Path $PSScriptRoot 'vendor/support-query/SupportQuery.ps1')

# ---------------------------------------------------------------------------------------------------- the database side
function Split-EpsSqlBatches {
    # PURE. A script -> its batches (split on lines that hold only GO); a batch with nothing but comments and blank lines is
    # dropped. Each batch is trimmed of outer blank lines only, so a CREATE batch starts with its CREATE line.
    param([AllowEmptyString()][string]$Text)
    @(foreach ($b in [regex]::Split("$Text".Replace("`r`n", "`n"), '(?im)^[ \t]*GO[ \t]*$')) {
        $t = $b.Trim([char]10, [char]13)
        $code = (@($t.Split([char]10) | Where-Object { $_.Trim() -and $_.Trim() -notmatch '^--' }) -join "`n").Trim()
        if ($code) { $t }
    })
}

function Get-EpsSupportQueryViewBatches {
    # PURE. The view batches of sql/eps-supportread.sql: @{ View; Sql } in file order (each batch ONE CREATE OR ALTER VIEW of
    # [epssupportread].[<name>]); anything else in the file throws - the file holds views only.
    param([string]$SolutionRoot = $script:EpsSupportQuerySolRoot)
    $text = Get-Content -LiteralPath (Join-Path $SolutionRoot $script:EpsSupportQueryViewsRel) -Raw
    @(foreach ($b in (Split-EpsSqlBatches -Text $text)) {
        if ($b -cnotmatch '\ACREATE OR ALTER VIEW \[epssupportread\]\.\[([a-z][a-z0-9_]{0,60})\]\nAS\n') { throw "sql/eps-supportread.sql: a batch is not one CREATE OR ALTER VIEW [epssupportread].[<name>]: $(($b -split "`n")[0])" }
        @{ View = $Matches[1]; Sql = $b }
    })
}

function Get-EpsSupportQueryGrantSql {
    # PURE. The read identity's database user and EXACTLY its rights (framework point 3, owner decision 15f4b90b): SELECT on
    # schema epssupportread, EXECUTE on the journal procedure, VIEW DEFINITION on the database; DENY on schema eps; no role;
    # every other permission it holds is revoked. Its user name is id-eps-support-read (the audit view's ledger filter needs
    # that name) - a user of its SID under another name is renamed to it.
    param([Parameter(Mandatory)][string]$ClientId)
    $g = [guid]::Empty; if (-not [guid]::TryParse($ClientId, [ref]$g) -or $g -eq [guid]::Empty) { throw 'the client id of id-eps-support-read is not a GUID' }
    $u = $script:EpsSupportQueryReader; $rs = $script:EpsSupportQueryReadSchema; $bs = $script:EpsSupportQueryBaseSchema
    $sid = ConvertTo-EpsSqlSid $g.ToString()
    $lines = @(
        "IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$u' AND sid <> $sid) DROP USER [$u];"
        "DECLARE @sq_old sysname = (SELECT TOP (1) name FROM sys.database_principals WHERE sid = $sid AND name <> N'$u'); DECLARE @sq_c nvarchar(400);"
        "IF @sq_old IS NOT NULL BEGIN SET @sq_c = N'ALTER USER ' + QUOTENAME(@sq_old) + N' WITH NAME = [$u]'; EXEC (@sq_c); END"
        "IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $sid) CREATE USER [$u] WITH SID = $sid, TYPE = E;"
        # no role at all: every role membership of the user goes (db_* included)
        "DECLARE @sq_r nvarchar(max) = N''; SELECT @sq_r = @sq_r + N'ALTER ROLE ' + QUOTENAME(r.name) + N' DROP MEMBER [$u];' FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(N'$u'); EXEC (@sq_r);"
        # anything granted outside the list is revoked (database-, schema- and object-level)
        @"
DECLARE @sq_v nvarchar(max) = N'';
SELECT @sq_v = @sq_v + N'REVOKE ' + p.permission_name COLLATE DATABASE_DEFAULT
  + CASE p.class WHEN 0 THEN N'' WHEN 3 THEN N' ON SCHEMA::' + QUOTENAME(SCHEMA_NAME(p.major_id)) ELSE N' ON OBJECT::' + QUOTENAME(OBJECT_SCHEMA_NAME(p.major_id)) + N'.' + QUOTENAME(OBJECT_NAME(p.major_id)) END
  + N' TO [$u];'
FROM sys.database_permissions AS p
WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$u') AND p.state IN ('G', 'W') AND p.class IN (0, 1, 3) AND p.minor_id = 0
  AND NOT ((p.class = 0 AND p.permission_name IN (N'CONNECT', N'VIEW DEFINITION'))
        OR (p.class = 3 AND p.major_id = SCHEMA_ID(N'$rs') AND p.permission_name = N'SELECT')
        OR (p.class = 1 AND p.major_id = OBJECT_ID(N'[$rs].[usp_SupportQueryJournal]') AND p.permission_name = N'EXECUTE'));
EXEC (@sq_v);
"@
        "GRANT SELECT ON SCHEMA::[$rs] TO [$u];"
        "GRANT EXECUTE ON OBJECT::[$rs].[usp_SupportQueryJournal] TO [$u];"
        "GRANT VIEW DEFINITION TO [$u];"
        "DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE, ALTER, REFERENCES ON SCHEMA::[$bs] TO [$u];"
    )
    $lines -join "`n"
}

# the install id Invardia binds a request to (uplink.InstallKeys.BoundInstallId) is the GUID EPS sends as X-Invardia-Install-Id:
# eps.LicensePull.InstallId (created once by the licence pull, kept). Copied into eps.SupportQueryInstall by the database setup
# job and the support access job (both id-eps-dbinit); not a GUID / not there yet = NULL, and the job then refuses - never a
# guessed or derived id (2.1.119).
$script:EpsSupportQueryInstallIdSql = "DECLARE @sq_iid nvarchar(64) = (SELECT TOP (1) LOWER(LTRIM(RTRIM(InstallId))) FROM eps.LicensePull WHERE Id = 1); IF LEN(@sq_iid) <> 36 OR TRY_CONVERT(uniqueidentifier, @sq_iid) IS NULL SET @sq_iid = NULL;"

# ---------------------------------------------------------------------------------------------------- the oid registration
# PRIVATE-SUPPORT-READ-1 v3 point 13 (2.1.122): the install registers the object id of id-eps-support-read with Invardia -
# PUT https://invardia.com/api/support/<product>/query-identity, the install key + install id as headers (the licence knock's
# header code, New-EpsLicenceKnockHeaders), body { objectId }. Invardia's result routes accept the job's token only for that oid.
# One oid per environment + product + install; only the same install replaces it (a re-made identity). The update job calls
# it on EVERY run (idempotent, cheap) - its first run after setup is the one that claims the install key, so that run is the
# setup's registration; a re-made identity is registered again on the next run. Never stops an install or an update.
# The product slug in the path: ONE constant (Invardia 2026-12-11: 'entrapolicysuite', as its other routes).
$script:EpsSupportProductSlug = 'entrapolicysuite'
$script:EpsSupportQueryIdentityStateName = 'supportquery.identity'   # eps.UplinkState: the last registration (the setup step)

function Get-EpsSupportQueryIdentityUrl {
    # PURE. The registration route.
    param([string]$BaseUrl = $script:EpsSupportQueryBaseUrl)
    "$("$BaseUrl".Trim().TrimEnd('/'))/api/support/$($script:EpsSupportProductSlug)/query-identity"
}

function Register-EpsSupportQueryIdentity {
    <#
      PUT the read identity's object id to Invardia. -Http { param($method, $url, $body, $headers) } -> @{ status; body; error }
      (Invoke-EpsUpdateHttp by default). Never throws. -> @{ State (registered | skipped | refused | unreachable); Status;
      Registered; Replaced; ObjectId; Reason } - the reason is plain text for the setup step, never the key.
    #>
    param([AllowEmptyString()][AllowNull()][string]$InstallKey, [AllowEmptyString()][AllowNull()][string]$InstallId,
          [AllowEmptyString()][AllowNull()][string]$ObjectId, [scriptblock]$Http, [string]$BaseUrl = $script:EpsSupportQueryBaseUrl)
    $oid = "$ObjectId".Trim().ToLowerInvariant()
    $out = { param($s, $st, $why, $reg, $rep) @{ State = $s; Status = [int]$st; Registered = [bool]$reg; Replaced = [bool]$rep; ObjectId = $oid; Reason = $why } }
    try {
        if ($oid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return (& $out 'skipped' 0 "the object id of $($script:EpsSupportQueryReader) is not known yet - registered on the next update run" $false $false) }
        if (-not (Get-Command New-EpsLicenceKnockHeaders -ErrorAction SilentlyContinue)) { return (& $out 'skipped' 0 'the install''s Invardia headers are not available in this run - registered on the next update run' $false $false) }
        $h = New-EpsLicenceKnockHeaders -InstallKey $InstallKey -InstallId $InstallId
        if (-not $h.ContainsKey('X-Invardia-Install-Key')) { return (& $out 'skipped' 0 'this install has no Invardia install key (yet) - registered once it has one' $false $false) }
        if (-not $h.ContainsKey('X-Invardia-Install-Id')) { return (& $out 'skipped' 0 'the install id Invardia knows this install by is not recorded yet (the first licence request records it) - registered once it is' $false $false) }
        $h['Accept'] = 'application/json'
        if (-not $Http) { $Http = { param($m, $u, $b, $hh) Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $hh } }
        $r = $null; try { $r = & $Http 'PUT' (Get-EpsSupportQueryIdentityUrl -BaseUrl $BaseUrl) ([ordered]@{ objectId = $oid }) $h } catch { $r = @{ status = 0; body = $null; error = 'the request failed' } }
        $st = [int]"0$($r.status)"
        switch ($st) {
            200 { return (& $out 'registered' 200 "registered with Invardia$(if ($r.body -and $r.body.replaced) { ' (replaced the earlier object id of this install)' })" $(if ($r.body -and $null -ne $r.body.registered) { [bool]$r.body.registered } else { $true }) ($r.body -and [bool]$r.body.replaced)) }
            401 { return (& $out 'refused' 401 'Invardia did not accept this install''s key for the registration (401) - the next update run tries again' $false $false) }
            403 { return (& $out 'refused' 403 'Invardia refused the registration: the install key is not for this product (403)' $false $false) }
            404 { return (& $out 'refused' 404 'Invardia does not know this product on the registration route (404)' $false $false) }
            422 { return (& $out 'refused' 422 'Invardia refused the registration as invalid (422)' $false $false) }
            default { return (& $out 'unreachable' $st "Invardia could not be reached for the registration (HTTP $st) - the next update run tries again" $false $false) }
        }
    } catch { & $out 'unreachable' 0 'the registration could not be sent - the next update run tries again' $false $false }
}

function Invoke-EpsSupportQueryIdentityRegistration {
    <#
      The update job's step (every run): the install id from the licence pull's state (eps.LicensePull), the object id given
      (Invoke-EpsSupportQueryConverge's, else read from ARM by the caller), Register-EpsSupportQueryIdentity, the result as
      eps.UplinkState 'supportquery.identity' (the heartbeat's setup step support-query-identity) and ONE log line. Never throws.
      Seams: -GetInstallId { } -> the id, -SaveState { param($json) }, -Http.
    #>
    param([string]$ConnectionString, [AllowEmptyString()][AllowNull()][string]$InstallKey, [AllowEmptyString()][AllowNull()][string]$ObjectId,
          [scriptblock]$Http, [scriptblock]$GetInstallId, [scriptblock]$SaveState, [scriptblock]$Log = { param($l, $m) }, [switch]$Remade)
    try {
        $iid = try { if ($GetInstallId) { "$(& $GetInstallId)" } else { "$((Get-EpsLicencePull -ConnectionString $ConnectionString).InstallId)" } } catch { '' }
        $ra = @{ InstallKey = "$InstallKey"; InstallId = $iid; ObjectId = "$ObjectId" }; if ($Http) { $ra.Http = $Http }
        $r = Register-EpsSupportQueryIdentity @ra
        & $Log $(if ($r.State -in 'refused', 'unreachable') { 'Warning' } else { 'Info' }) "support query identity: $($r.Reason)$(if ($Remade -and $r.State -eq 'registered') { ' - the re-made identity' })"
        $fact = ConvertTo-Json -Compress -InputObject ([ordered]@{ state = $r.State; status = $r.Status; objectId = $r.ObjectId; replaced = $r.Replaced; reason = $r.Reason; atUtc = [datetime]::UtcNow.ToString('o') })
        try {
            if ($SaveState) { & $SaveState $fact }
            else { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsSupportQueryIdentityStateName; v = $fact } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null }
        }
        catch { & $Log 'Warning' "support query identity: the result could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])" }
        $r
    } catch { & $Log 'Warning' 'support query identity: the registration step failed - the next update run tries again'; @{ State = 'unreachable'; Status = 0; Reason = 'the registration step failed' } }
}

function Get-EpsSupportQueryInstallSql {
    # PURE. The install's own row for the job (eps.SupportQueryInstall, Id 1): the read identity's client id and the install id
    # from the licence pull's state ($script:EpsSupportQueryInstallIdSql). The environment id is written by the support access job.
    param([Parameter(Mandatory)][string]$ClientId)
    $g = [guid]::Empty; if (-not [guid]::TryParse($ClientId, [ref]$g)) { throw 'the client id of id-eps-support-read is not a GUID' }
    "$($script:EpsSupportQueryInstallIdSql)
MERGE eps.SupportQueryInstall AS t USING (SELECT 1 AS Id) AS s ON t.Id = s.Id WHEN MATCHED THEN UPDATE SET InstallId = @sq_iid, ReaderClientId = N'$($g.ToString())', UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Id, InstallId, ReaderClientId) VALUES (1, @sq_iid, N'$($g.ToString())');"
}

# the proof the support query works: a journal row the READ IDENTITY committed (the helper's customer-facing audit view shows
# only those) for a COMPLETED query - an inline result or an export's final row. One row, Proven 1 / 0; 0 while nothing is deployed.
$script:EpsSupportQueryProofSql = @'
IF OBJECT_ID(N'[epssupportread].[SupportQueryAuditVisible]', N'V') IS NULL SELECT 0 AS Proven
ELSE EXEC (N'SELECT CASE WHEN EXISTS (SELECT 1 FROM [epssupportread].[SupportQueryAuditVisible] WHERE (Phase = ''single'' AND Outcome = ''result'') OR (Phase = ''final'' AND Outcome = ''export-done'')) THEN 1 ELSE 0 END AS Proven;');
'@
$script:EpsSupportQueryProvenName = 'supportquery.proven'   # eps.UplinkState: set by the database setup job when it retires SUP-02

function Test-EpsSupportQueryProven {
    # Has caj-eps-support-query completed a trusted run (Get-EpsSupportQueryProofSql)? Any doubt (no access, an error) = $false:
    # the old path is kept. -Sql { param($q) <scalar> } is the seam.
    param([string]$ConnectionString, [scriptblock]$Sql)
    if (-not $Sql) { $Sql = { param($q) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $q }.GetNewClosure() }
    try { [int]"0$(& $Sql $script:EpsSupportQueryProofSql)" -eq 1 } catch { $false }
}

function Test-EpsSupportQueryProvenRecorded {
    # 2.1.119 review D L4: has the database setup job RECORDED the proof (eps.UplinkState 'supportquery.proven', written with the
    # retire of SUP-02's role and user)? Any doubt = $false. -Sql { param($q, $p) <scalar> } is the seam.
    param([string]$ConnectionString, [scriptblock]$Sql)
    if (-not $Sql) { $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q }.GetNewClosure() }
    try { [bool]"$(& $Sql 'SELECT Value FROM eps.UplinkState WHERE Name = @n' @{ n = $script:EpsSupportQueryProvenName })".Trim() } catch { $false }
}

function Get-EpsSupportReadRetireSql {
    # PURE. ONLY once the support query proved itself (Test-EpsSupportQueryProven): SUP-02's database rights go - its role
    # eps_supportread (every member out, then the role and with it every table grant it held) and the user id-eps-support - and
    # the proof is recorded (eps.UplinkState 'supportquery.proven'), which tells the updater it may remove the old job and queue.
    $r = $script:EpsSupportReadOld.Role; $u = $script:EpsSupportReadOld.User
    @"
IF DATABASE_PRINCIPAL_ID(N'$r') IS NOT NULL
BEGIN
  DECLARE @sr_m nvarchar(max) = N'';
  SELECT @sr_m = @sr_m + N'ALTER ROLE [$r] DROP MEMBER ' + QUOTENAME(USER_NAME(m.member_principal_id)) + N';' FROM sys.database_role_members m WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'$r');
  EXEC (@sr_m);
  DROP ROLE [$r];
END
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$u' AND type NOT IN ('R', 'A', 'G')) DROP USER [$u];
-- 2.1.160: read back - a DROP that failed does not stop a batch, so the proof (which lets the updater remove the old job) is recorded only when both are gone
IF DATABASE_PRINCIPAL_ID(N'$r') IS NOT NULL OR EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$u' AND type NOT IN ('R', 'A', 'G'))
  THROW 51060, N'the role $r or the user $u is still there after their removal - the proof is not recorded; the next run tries again', 1;
MERGE eps.UplinkState AS t USING (SELECT N'$($script:EpsSupportQueryProvenName)' AS Name) AS s ON t.Name = s.Name WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (s.Name, CONVERT(nvarchar(30), SYSUTCDATETIME(), 127));
"@
}

function Get-EpsSupportQueryDeployPlan {
    <#
      PURE (file reads only). The database setup job's batches for the support query, in order, each @{ Name; Sql }:
        1. the shared helper's journal script VERBATIM (Get-SupportQueryJournalSql: the schema epssupportread owned by eps's
           owner, the two append-only ledger tables in eps, the shape check, usp_SupportQueryJournal, the audit view);
        2. the views of sql/eps-supportread.sql, one batch each;
        3. the read identity's user and rights (Get-EpsSupportQueryGrantSql);
        4. the install's own row for the job (Get-EpsSupportQueryInstallSql).
      SUP-02's role and user are NOT in it: the database setup job adds Get-EpsSupportReadRetireSql only once the support
      query proved itself (Test-EpsSupportQueryProven).
    #>
    param([Parameter(Mandatory)][string]$ClientId, [string]$SolutionRoot = $script:EpsSupportQuerySolRoot)
    $b = [System.Collections.Generic.List[object]]::new()
    $j = Get-SupportQueryJournalSql -Product $script:EpsSupportQueryProduct -BaseSchema $script:EpsSupportQueryBaseSchema -ReaderPrincipal $script:EpsSupportQueryReader
    $i = 0; foreach ($x in (Split-EpsSqlBatches -Text $j)) { $i++; $b.Add(@{ Name = "support query: the shared journal (helper support-query $((Get-SupportQueryConstant).Version), batch $i)"; Sql = $x }) }
    foreach ($v in (Get-EpsSupportQueryViewBatches -SolutionRoot $SolutionRoot)) { $b.Add(@{ Name = "support query: view epssupportread.$($v.View)"; Sql = $v.Sql }) }
    $b.Add(@{ Name = "support query: the read identity $($script:EpsSupportQueryReader) and exactly its rights"; Sql = (Get-EpsSupportQueryGrantSql -ClientId $ClientId) })
    $b.Add(@{ Name = 'support query: the install''s own values for the job'; Sql = (Get-EpsSupportQueryInstallSql -ClientId $ClientId) })
    @($b)
}

$script:EpsSupportQueryRightsSql = @'
SELECT p.class_desc AS Class, p.permission_name AS Permission, p.state AS State,
  CASE p.class WHEN 0 THEN N'' WHEN 3 THEN SCHEMA_NAME(p.major_id) ELSE OBJECT_SCHEMA_NAME(p.major_id) + N'.' + OBJECT_NAME(p.major_id) END AS Target
FROM sys.database_permissions AS p
WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID(@Reader)
UNION ALL
SELECT N'ROLE', USER_NAME(m.role_principal_id), 'M', N'' FROM sys.database_role_members AS m WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(@Reader)
UNION ALL
SELECT N'OLD', N'role', 'X', N'' WHERE DATABASE_PRINCIPAL_ID(@OldRole) IS NOT NULL
UNION ALL
SELECT N'OLD', N'user', 'X', N'' WHERE DATABASE_PRINCIPAL_ID(@OldUser) IS NOT NULL;
'@

function Test-EpsSupportQueryRights {
    <# PURE. The read identity's rights read back (rows of $script:EpsSupportQueryRightsSql) are EXACTLY the decided ones:
       GRANT SELECT on schema epssupportread, EXECUTE on its journal procedure, VIEW DEFINITION + CONNECT on the database,
       DENY SELECT / INSERT / UPDATE / DELETE / EXECUTE / ALTER / REFERENCES on schema eps; no role; with -OldGone (the support
       query proved itself and SUP-02 was retired) also SUP-02's role and user gone. -> @{ Ok; Problems } #>
    param([object[]]$Rows = @(), [switch]$OldGone)
    if (-not $OldGone) { $Rows = @($Rows | Where-Object { $_ -and "$($_.Class)" -ne 'OLD' }) }
    $p = [System.Collections.Generic.List[string]]::new()
    $key = { param($r) "$($r.Class)|$($r.Permission)|$($r.State)|$($r.Target)" }
    $have = @($Rows | Where-Object { $_ } | ForEach-Object { & $key $_ })
    $rs = $script:EpsSupportQueryReadSchema; $bs = $script:EpsSupportQueryBaseSchema
    $want = @("SCHEMA|SELECT|G|$rs", "OBJECT_OR_COLUMN|EXECUTE|G|$rs.usp_SupportQueryJournal", 'DATABASE|VIEW DEFINITION|G|', 'DATABASE|CONNECT|G|') +
        @(foreach ($d in 'SELECT', 'INSERT', 'UPDATE', 'DELETE', 'EXECUTE', 'ALTER', 'REFERENCES') { "SCHEMA|$d|D|$bs" })
    foreach ($w in $want) { if ($have -notcontains $w) { $p.Add("missing: $w") } }
    foreach ($h in $have) { if ($want -notcontains $h) { $p.Add("not decided: $h") } }
    @{ Ok = -not $p.Count; Problems = @($p) }
}

function Test-EpsSupportQueryReadBack {
    <#
      The deploy read-back, run by the database setup job after the plan (as the base schema's owner, VIEW DEFINITION): the
      helper's ownership read-back (views + the procedure only in epssupportread, all owned by eps's owner, the procedure EXECUTE
      AS OWNER and the exact shipped text, the journal tables exactly the shipped append-only ledger shape with no permission,
      the audit view exact, no view calling a synonym or function); EPS's own: the reader's rights exactly the decided ones and
      the old role / user gone; and every pack query's view hashes to its viewSha256 (what was deployed is what the pack names).
      -Sql { param($query, $params) rows } is the seam (Invoke-EpsSql by default). -> @{ Ok; Problems; Lines }
    #>
    param([string]$ConnectionString, [scriptblock]$Sql, [string]$SolutionRoot = $script:EpsSupportQuerySolRoot, [switch]$OldGone)
    if (-not $Sql) { $Sql = { param($q, $p) @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $q -Parameters $p) }.GetNewClosure() }
    $prob = [System.Collections.Generic.List[string]]::new(); $lines = [System.Collections.Generic.List[string]]::new()
    $q = Get-SupportQueryOwnershipSql
    $sp = @{ ReadSchema = $script:EpsSupportQueryReadSchema; BaseSchema = $script:EpsSupportQueryBaseSchema }
    $objects = @(& $Sql $q.Objects $sp); $tables = @(& $Sql $q.Tables @{ BaseSchema = $script:EpsSupportQueryBaseSchema }); $deps = @(& $Sql $q.Dependencies @{ ReadSchema = $script:EpsSupportQueryReadSchema })
    $own = Test-SupportQueryOwnership -Product $script:EpsSupportQueryProduct -ReaderPrincipal $script:EpsSupportQueryReader -Rows $objects -TableRows $tables -DependencyRows $deps
    if ($own.Ok) { $lines.Add('read back: epssupportread - views + the journal procedure only, owned like schema eps; the journal exactly as the helper ships it') }
    else { foreach ($e in @($own.Errors)) { $prob.Add("support query journal: $e") } }
    $rights = Test-EpsSupportQueryRights -Rows @(& $Sql $script:EpsSupportQueryRightsSql @{ Reader = $script:EpsSupportQueryReader; OldRole = $script:EpsSupportReadOld.Role; OldUser = $script:EpsSupportReadOld.User }) -OldGone:$OldGone
    if ($rights.Ok) { $lines.Add("read back: $($script:EpsSupportQueryReader) holds exactly SELECT on epssupportread, EXECUTE on the journal, VIEW DEFINITION; DENY on eps$(if ($OldGone) { '; SUP-02''s read role and user are gone' } else { ' (SUP-02''s read path is kept until the support query has proved itself)' })") }
    else { foreach ($e in $rights.Problems) { $prob.Add("support query rights: $e") } }
    $pack = ConvertFrom-SupportQueryJsonBytes -Bytes ([System.IO.File]::ReadAllBytes((Join-Path $SolutionRoot $script:EpsSupportQueryPackRel)))
    $defs = @{}; foreach ($o in $objects) { if ("$($o.ObjectType)".Trim() -eq 'V') { $defs["$($o.ObjectName)"] = "$($o.Definition)" } }
    foreach ($qq in @($pack['queries'])) {
        $v = [string]$qq['view']
        if (-not $defs.ContainsKey($v)) { $prob.Add("support query: the view $v of query $($qq['name']) is not deployed"); continue }
        if ((Get-SupportQueryViewHash -Definition $defs[$v]) -cne [string]$qq['viewSha256']) { $prob.Add("support query: the view $v does not hash to the pack's viewSha256 for $($qq['name'])") }
    }
    if (-not @($prob | Where-Object { $_ -like 'support query: the view*' }).Count) { $lines.Add("read back: the $(@($pack['queries']).Count) pack queries' views hash to their viewSha256") }
    @{ Ok = -not $prob.Count; Problems = @($prob); Lines = @($lines) }
}

# ---------------------------------------------------------------------------------------------------- the job
function Read-EpsSupportQueryInstall {
    # The install's OWN values for the job, read as the read identity through epssupportread.v_support_query_install.
    # -> @{ Ok; Reason; Install (the helper's -Install); ConsentLevel; Audience; ClientId }
    param([Parameter(Mandatory)][scriptblock]$Seam)
    $no = { param($r) @{ Ok = $false; Reason = $r } }
    $res = & $Seam @{ Op = 'Rows'; Kind = 'Install'; Text = 'SELECT TOP (1) InstallId, EnvironmentId, ReaderClientId, SupportAppId, ConsentLevel FROM [epssupportread].[v_support_query_install];'; Parameters = @(); TimeoutSeconds = 30 }
    $r = @($res | Where-Object { $null -ne $_ })[0]
    if (-not $r) { return (& $no 'the install''s own support query values are not there') }
    $g = { param($n) "$(Get-SupportQueryMember $r $n)".Trim() }
    $guid = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
    # the install id Invardia binds the request to: the GUID of the licence pull's state (X-Invardia-Install-Id) - never guessed
    if ((& $g 'InstallId') -notmatch $guid) { return (& $no 'the install id Invardia knows this install by (the licence pull''s install id) is not recorded yet - the update job records it at its first licence request') }
    if ((& $g 'EnvironmentId') -notmatch $guid) { return (& $no 'the environment id is not recorded (the support access job records it from Invardia)') }
    if ((& $g 'ReaderClientId') -notmatch $guid) { return (& $no 'the read identity''s client id is not recorded') }
    if ((& $g 'SupportAppId') -notmatch $guid) { return (& $no 'the Support app is not recorded for this install') }
    @{ Ok = $true; Reason = ''
       Install = [ordered]@{ product = $script:EpsSupportQueryProduct; environmentId = (& $g 'EnvironmentId').ToLowerInvariant(); installId = (& $g 'InstallId').ToLowerInvariant(); jobName = $script:EpsSupportQueryJobName
                             baseSchema = $script:EpsSupportQueryBaseSchema; readerPrincipal = $script:EpsSupportQueryReader }
       ConsentLevel = (& $g 'ConsentLevel'); Audience = (& $g 'SupportAppId').ToLowerInvariant(); ClientId = (& $g 'ReaderClientId').ToLowerInvariant() }
}

function Test-EpsQueueNotFoundAnswer {
    # PURE (2.1.140 review B4). A storage queue answer (@{ Status; Headers; Body }) -> $true only when the storage service
    # said the queue does not exist: HTTP 404 with the error code QueueNotFound (header x-ms-error-code or <Code> in the body)
    param($Response)
    if (-not $Response -or [int]"0$($Response.Status)" -ne 404) { return $false }
    $code = ''
    $hd = $Response.Headers
    if ($hd) { foreach ($k in @($hd.Keys)) { if ("$k" -ieq 'x-ms-error-code') { $code = "$(@($hd[$k])[0])" } } }
    if (-not $code -and "$($Response.Body)" -match '<Code>\s*([A-Za-z]+)\s*</Code>') { $code = $Matches[1] }
    $code -ceq 'QueueNotFound'
}

function Receive-EpsSupportQueryMessage {
    # ONE message from the job's own queue, deleted at once (another execution never sees it again). Returns the message text
    # (the signed request as JSON, never base64 - PRIVATE-SUPPORT-READ-1 v4), or $null when there is none. The storage account comes from the job's
    # own configuration (the queue is fixed: eps-support-query).
    param([Parameter(Mandatory)][string]$StorageAccount)
    if ($StorageAccount -notmatch '^[a-z0-9]{3,24}$') { throw 'the support query job needs its storage account (EPS_STORAGE_ACCOUNT)' }
    $q = Get-EpsJobQueueName $script:EpsSupportQueryJobName
    $base = "https://$StorageAccount.queue.core.windows.net/$q/messages"
    $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://storage.azure.com/')"; 'x-ms-version' = '2021-08-06' }
    $script:EpsSupportQueryNoQueue = $false
    $r = & $script:EpsHttp 'GET' "$base`?numofmessages=1&visibilitytimeout=300" $h $null
    # 2.1.140 SUPPORT-NONE-QUEUE-1: at support level none the update job deletes this queue - a run that starts anyway (by hand,
    # or one the platform started just before the delete) finds no queue: nothing to do, never an error
    # 2.1.140 review B4: "no queue" ONLY when the storage account itself answered that this queue does not exist (its error
    # code QueueNotFound, in the x-ms-error-code header or the error body). A wrong account name never gets here (its name
    # does not resolve - the call throws), and any other 404 / error code still fails the run loudly.
    if ($r.Status -eq 404 -and (Test-EpsQueueNotFoundAnswer -Response $r)) { $script:EpsSupportQueryNoQueue = $true; return $null }
    if ($r.Status -ge 300) { throw "queue $q`: HTTP $($r.Status)" }
    $x = "$($r.Body)"
    if ($x -notmatch '<MessageId>([^<]+)</MessageId>') { return $null }
    $id = $Matches[1]
    $pop = if ($x -match '<PopReceipt>([^<]+)</PopReceipt>') { $Matches[1] } else { '' }
    $txt = if ($x -match '<MessageText>([^<]*)</MessageText>') { [System.Net.WebUtility]::HtmlDecode($Matches[1]) } else { '' }
    [void](& $script:EpsHttp 'DELETE' "$base/$id`?popreceipt=$([uri]::EscapeDataString([System.Net.WebUtility]::HtmlDecode($pop)))" $h $null)
    ConvertFrom-EpsSupportQueryMessage -Text $txt
}

function ConvertFrom-EpsSupportQueryMessage {
    # PURE. A queue message's text -> the JSON text of the signed request. PRIVATE-SUPPORT-READ-1 v4 (point 1): the
    # MessageText IS the JSON { envelopeB64, signature, keyId } itself (its XML escaping is already removed by the queue
    # read above), NOT base64 - no base64 layer is ever decoded here. Anything else goes to the helper as it is (refused,
    # untrusted).
    param([AllowEmptyString()][string]$Text)
    "$Text".Trim()
}

function Invoke-EpsSupportQueryJob {
    <#
      The job: one message from its queue -> the shared helper (verify, re-check, one pack query, journal) -> the outcome
      POSTed to Invardia with the job's managed-identity token. Never prints a row or a token - only the request id, the query
      name, the row count or the refusal code. Seams for tests: -Message (the message text), -Seam (the SQL seam), -Post
      { param($outcome, $token) } and -Token { param($audience, $clientId) }. Returns @{ Outcome = ok | refused | none | error;
      RequestId; Refused; Trusted }.
    #>
    param([string]$StorageAccount = $env:EPS_STORAGE_ACCOUNT, [string]$ConnectionString = $env:EPS_SQL_CONNECTION, [AllowNull()][string]$Message,
          [switch]$HasMessage, $Seam, [scriptblock]$Post, [scriptblock]$Token, [scriptblock]$Say = { param($m) Write-Host $m }, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow,
          [string]$SolutionRoot = $script:EpsSupportQuerySolRoot)
    # 2.1.140: $Message is a [string] - the reader's $null (no message / no queue) arrives as '' here, so an empty read is
    # tested by its text (before, an empty queue went on as an empty request and was refused without a request id)
    if (-not $HasMessage) { $Message = Receive-EpsSupportQueryMessage -StorageAccount $StorageAccount; if (-not "$Message".Trim()) { $Message = $null } }
    if ($null -eq $Message -or (-not $HasMessage -and -not "$Message")) {
        if ($script:EpsSupportQueryNoQueue) { $script:EpsSupportQueryNoQueue = $false; & $Say 'no support query queue (the support level is none) - nothing to do'; return @{ Outcome = 'none'; NoQueue = $true } }
        & $Say 'no message (another execution took it) - nothing to do'; return @{ Outcome = 'none' }
    }
    $own = $false
    if (-not $Seam) {
        $tok = Get-EpsManagedIdentityToken -Resource 'https://database.windows.net/'
        $cs = (($ConnectionString -split ';') | Where-Object { $_ -and $_ -notmatch '(?i)^\s*Authentication\s*=' }) -join ';'
        $Seam = New-SupportQuerySqlSession -ConnectionString $cs -AccessToken $tok
        $own = $true
    }
    try {
        $ins = try { Read-EpsSupportQueryInstall -Seam $Seam } catch { @{ Ok = $false; Reason = 'the install''s own values could not be read' } }
        if (-not $ins.Ok) {
            # nothing can be verified or posted without the install's own values (the result route needs the read identity's token)
            & $Say "refused before any check: $($ins.Reason) - nothing read, nothing posted"
            return @{ Outcome = 'error'; Refused = 'error'; Trusted = $false }
        }
        $out = Invoke-SupportQueryRequest -Request $Message -Install $ins.Install -PackPath (Join-Path $SolutionRoot $script:EpsSupportQueryPackRel) -PackSha256 $script:EpsSupportQueryPackSha256 `
            -ConsentLevel $ins.ConsentLevel -Sql $Seam -Now $Now -DataWriteInProgress $null -ExportInProgress $null -InBusinessHours $null
        $rid = "$($out.RequestId)"
        if ($out.Refused) { & $Say "request $rid refused '$($out.Refused)' (trusted: $([bool]$out.Trusted))$(if ($out.Reason) { " - $($out.Reason)" })" }
        else { & $Say "request $rid answered: $(Get-SupportQueryMember $out.Body 'query'), $(Get-SupportQueryMember $out.Body 'rowCount') row(s)$(if (Get-SupportQueryMember $out.Body 'truncated') { ' (truncated)' })" }
        if ($out.PSObject.Properties['NoPost'] -and $out.NoPost) { & $Say 'nothing is posted (outcome unknown)'; return @{ Outcome = 'error'; RequestId = $rid; Refused = $out.Refused; Trusted = $false } }
        if (-not $rid) { & $Say 'the request carries no readable request id - there is no route to post to'; return @{ Outcome = 'refused'; Refused = $out.Refused; Trusted = $false } }
        try {
            $bearer = if ($Token) { & $Token $ins.Audience $ins.ClientId } else { Get-SupportQueryManagedIdentityToken -Audience $ins.Audience -ClientId $ins.ClientId }
            $n = if ($Post) { & $Post $out $bearer } else { Send-SupportQueryOutcome -Outcome $out -Product $script:EpsSupportQueryProduct -Token $bearer -BaseUrl $script:EpsSupportQueryBaseUrl }
            & $Say "posted to Invardia ($n call(s))"
        } catch { & $Say "the outcome could not be posted to Invardia ($($_.Exception.GetType().Name))"; return @{ Outcome = 'error'; RequestId = $rid; Refused = $out.Refused; Trusted = [bool]$out.Trusted } }
        @{ Outcome = $(if ($out.Refused) { 'refused' } else { 'ok' }); RequestId = $rid; Refused = $out.Refused; Trusted = [bool]$out.Trusted }
    } finally { if ($own) { try { [void](& $Seam @{ Op = 'Close' }) } catch { } } }
}
