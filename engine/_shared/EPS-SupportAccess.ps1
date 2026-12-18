# Entra Policy Suite -- support access in the database (OPEN-01; framework SUPPORT ACCESS, owner 2026-11-04: "none,
# read, troubleshoot/setup", the customer sets it in the Invardia customer portal). The job caj-eps-support runs every
# 5 minutes as the database setup identity id-eps-dbinit (the only member of the SQL admin group the install makes) and:
#   1. asks Invardia ITSELF for this install's consent (GET /api/support/consent, x-invardia-install-key) - never from
#      anything the engine wrote (Invardia's guard: what runs as the engine must not be able to raise support access);
#      unreachable = the last level it stored keeps applying (and an admin window still ends at its time);
#   2. converges ONE contained database user for the Support app (WITH SID = its client id), named invardia-support:
#        none          -> no user (dropped - support withdrawn; Invardia 2026-12-04)
#        read          -> the user in eps_support_read (SELECT on schema eps, nothing else) - never admin
#        troubleshoot  -> read + EXECUTE on eps.SupportPerfStats (aggregate wait / query statistics only, owner decision 6ac8f69b), READ-ONLY - never db_owner
#                         (2.1.110, SHARED-METHOD-1 pick 6; it was admin in an open session 2.1.89-2.1.109)
#        setup         -> read + eps.SupportPerfStats, plus db_owner ONLY while Invardia reports an open support session,
#                         at most 8 h ahead
#   3. framework SECAUDIT-1a 4c / SUPPORT-SQL-JIT-1 (2.1.89): the admin right is JUST-IN-TIME and MARKED - every role the job
#      adds is recorded in eps.SupportJitMarker in the SAME transaction as the add (role, added, expires, PreExisting, the
#      grant id); a close (the session ended, the consent lowered) or an expiry removes ONLY roles a marker says the grant
#      added (never a role held before, never the read user - only consent 'none' drops the user), then the Support app's
#      open sessions in the database are ended (KILL). The expiry is swept by THIS job every run and every update run starts
#      it once more; it is ALSO swept independently by the engine check, the heartbeat and the web app (eps.SupportJitSweep,
#      EXECUTE AS OWNER - Invardia 2026-12-05: the SQL audit leaves nothing out, so their sweep is audited) - a crashed or
#      never-run job never leaves a grant standing;
#   4. reads the result back, writes eps.SupportAccess (no product role has any grant on it) and audits every change.
# (e) framework 4c "the grant through procedures that take NO principal parameter": eps.SupportJitGrant, made by the one-time
#     support-session step per install (Invardia support, owner-level). BEHIND A SWITCH THAT IS OFF (EPS_SUPPORT_SIGNED_GRANT=1 on
#     the job): the job is the database owner itself, so it grants directly until that path is proven on internal.
# Dot-source EPS-SqlStore, EPS-Install (ConvertTo-EpsSqlSid), EPS-Audit and EPS-Uplink (Get-EpsUplinkKey) first.

Set-StrictMode -Off
$script:EpsSupportUser = 'invardia-support'
$script:EpsSupportRole = 'eps_support_read'
$script:EpsSupportMaxHours = 8
$script:EpsSupportDenySql = @(
    "IF OBJECT_ID(N'eps.LicensePull') IS NOT NULL DENY SELECT ON OBJECT::eps.LicensePull TO [eps_support_read];",
    "IF COL_LENGTH(N'eps.JobRequest', N'SignedToken') IS NOT NULL DENY SELECT ON OBJECT::eps.JobRequest (SignedToken) TO [eps_support_read];")
# (e) the grant procedure: OFF unless the job carries EPS_SUPPORT_SIGNED_GRANT=1 (set only after the one-time step is proven
# on internal) - the job then grants through eps.SupportJitGrant (no principal parameter) instead of its own statement
function Test-EpsSupportSignedGrantOn { "$env:EPS_SUPPORT_SIGNED_GRANT" -eq '1' }
# 2.1.143 (security release; SECAUDIT-1a 4c, Invardia ruling 2026-12-16: a separate support job that grants directly is NOT
# accepted - the grant goes through the procedure built for it). The job cannot make the procedure itself (that is the one-time
# support-session step per install, internal, never in a published file - CLAUDE.md rule 7), but it READS BACK every run whether
# the step was done at this install: the procedure is there AND at the version the job calls (its definition names the version
# mark). Only presence and version - no other detail of the step is read here. 'current' = the step is done at the version the
# job calls; 'older' = an earlier version (the step is run again); 'missing' = never done; 'unread' = the read failed.
# The switch on with the procedure not 'current' = the job's own grant with a WARNING (SECAUDIT-1a 4b: a consenting customer is
# always supported - never exit 1 because the step is missing).
# 2.1.143 review A (minor 1): 'current' also needs the procedure to be really signed - an ALTER PROCEDURE keeps the version mark in
# its text but drops the signature, and the job would then call a procedure that fails.
# 2.1.145 (SUPPORT-APP-DB-1, as PIM reads it): 'current' also needs to know WHO signed it - the procedure is signed by the support
# step's own signer (the name the one-time step gives it, eps_support_signer...) and that signer can sign nothing again
# (its pvt_key_encryption_type = 'NA'), and nothing else signed it. No signature of the step's signer = 'changed' (changed after the
# step: the step repairs it). A signature by any other signer, or by one that could still sign = 'extra-signature': it must be
# removed first - the step sees its own signature and repairs nothing. Both = the job's own grant with a WARNING. Only reads.
$script:EpsSupportSignedGrantMark = 'eps-support-jit signed v3'
$script:EpsSupportSignerName = 'eps[_]support[_]signer%'   # the LIKE pattern of the signer's name (the one-time step's prefix)
$script:EpsSupportSignedGrantStateSql = "SELECT CASE WHEN OBJECT_ID(N'eps.SupportJitGrant') IS NULL THEN 0 WHEN ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'eps.SupportJitGrant')), N'') NOT LIKE N'%$($script:EpsSupportSignedGrantMark)%' THEN 1 WHEN EXISTS (SELECT 1 FROM sys.crypt_properties cp LEFT JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(N'eps.SupportJitGrant') AND (c.name IS NULL OR c.name NOT LIKE N'$($script:EpsSupportSignerName)' OR c.pvt_key_encryption_type <> 'NA')) THEN 4 WHEN NOT EXISTS (SELECT 1 FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(N'eps.SupportJitGrant') AND c.name LIKE N'$($script:EpsSupportSignerName)' AND c.pvt_key_encryption_type = 'NA') THEN 3 ELSE 2 END AS State"
function ConvertTo-EpsSupportSignedGrantState {
    # PURE. The state query's answer (0 - 4, a row or a scalar) -> missing / older / current / changed / extra-signature; anything else -> unread
    param([AllowNull()]$Value)
    $v = if ($Value -and $Value.PSObject.Properties['State']) { $Value.State } else { $Value }
    switch ("$v".Trim()) { '0' { 'missing' } '1' { 'older' } '2' { 'current' } '3' { 'changed' } '4' { 'extra-signature' } default { 'unread' } }
}
function Get-EpsSupportSignedGrantState {
    # The read-back of the one-time step at this install (never throws): current | older | missing | changed | extra-signature | unread
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { ConvertTo-EpsSupportSignedGrantState (@(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsSupportSignedGrantStateSql)[0]) } catch { 'unread' }
}

function Get-EpsSupportConsentFromInvardia {
    <#
      GET <base>/api/support/consent with the install key -> { environmentId, product, supportConsent: { level, appId? },
      support?: { state, maxUntil, ticketNumber, openedBy } }. Returns @{ Ok; Level; AppId; Session; Reason } - Level:
      setup -> setup, troubleshoot -> troubleshoot, read -> read (2.1.89: read only, never admin - framework SUPPORT-ACCESS-1),
      anything else -> none; Session only for an OPEN session with a valid maxUntil. Never throws; the key is never in Reason.
    #>
    param([AllowEmptyString()][string]$Key, [scriptblock]$Http, [string]$BaseUrl = 'https://invardia.com', [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($r) @{ Ok = $false; Level = ''; AppId = ''; Session = $null; Reason = $r } }
    if ("$Key".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return (& $no 'no install key') }
    $url = "$("$BaseUrl".TrimEnd('/'))/api/support/consent"
    $h = @{ 'X-Invardia-Install-Key' = "$Key".Trim(); Accept = 'application/json' }
    $r = try { if ($Http) { & $Http 'GET' $url $h } else { $w = Invoke-WebRequest -Uri $url -Headers $h -TimeoutSec 20 -UseBasicParsing -SkipHttpErrorCheck; @{ Status = [int]$w.StatusCode; Body = "$($w.Content)" } } } catch { return (& $no "not reachable: $((("$($_.Exception.Message)") -split "`n")[0] -replace [regex]::Escape("$Key".Trim()), '***')") }
    if ([int]$r.Status -ne 200) { return (& $no "HTTP $([int]$r.Status)") }
    $b = try { "$($r.Body)" | ConvertFrom-Json -Depth 10 } catch { $null }
    if (-not $b -or -not $b.supportConsent) { return (& $no 'the answer carries no supportConsent') }
    if ("$($b.product)" -and "$($b.product)".ToLowerInvariant() -ne 'entrapolicysuite') { return (& $no "the answer is for another product ($($b.product))") }
    $l = "$($b.supportConsent.level)".Trim().ToLowerInvariant()
    # SUPPORT-ACCESS-1 pt 2 (as PIM's ConvertFrom-PimSupportConsentAnswer, review I): a MISSING or EMPTY level is DOUBT - nothing
    # changes (the caller keeps the stored level, as when Invardia is not reached); an UNKNOWN level word is 'none'
    if (-not $l) { return @{ Ok = $false; Doubt = $true; Level = ''; AppId = ''; Session = $null; Reason = 'the answer names no consent level - nothing changes' } }
    $level = if ($l -in 'setup', 'troubleshoot', 'read', 'none') { $l } else { 'none' }
    # a missing / unreadable appId: the caller falls back to the Support app already recorded for this install (AppIdMissing)
    $app = "$($b.supportConsent.appId)".Trim().ToLowerInvariant(); if ($app -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $app = '' }
    $sess = $null
    if ($b.support -and "$($b.support.state)".ToLowerInvariant() -eq 'open') {
        $mu = $b.support.maxUntil
        $u = if ($mu -is [datetime]) { if ($mu.Kind -eq 'Local') { $mu.ToUniversalTime() } else { [datetime]::SpecifyKind($mu, 'Utc') } } else { try { [datetime]::Parse("$mu", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } }
        if ($u) {
            # 2.1.90 (Invardia 1.0.1557, as ScheduleIT): the session's identity - sessionId (a lower-case GUID) and openedUtc (its
            # FIRST start, never moved by a renewal); only while a session is open. Parsed defensively: a non-GUID id or an
            # unreadable / future openedUtc = absent (the ticket|openedBy fallback keys the session then)
            $sk = ConvertFrom-EpsSupportSessionKey -Consent $b.supportConsent -Support $b.support -NowUtc $NowUtc
            $sess = @{ Until = [datetime]::SpecifyKind($u, 'Utc'); Ticket = "$($b.support.ticketNumber)"; OpenedBy = "$($b.support.openedBy)"; SessionId = $sk.SessionId; OpenedUtc = $sk.OpenedUtc }
        }
    }
    # 2.1.118 (PRIVATE-SUPPORT-READ-1 v2): the answer's environmentId (a GUID, else '') - the support query job's own scope value
    $envId = "$($b.environmentId)".Trim().ToLowerInvariant(); if ($envId -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $envId = '' }
    @{ Ok = $true; Level = $level; AppId = $app; AppIdMissing = (-not $app); Session = $sess; EnvironmentId = $envId; Reason = "HTTP 200: $level" }
}

function ConvertFrom-EpsSupportSessionKey {
    <# PURE. The open session's sessionId / openedUtc from the consent (supportConsent, else the support block): sessionId a GUID
       (returned lower case), openedUtc a readable UTC time not in the future (5 min slack) - BOTH, else neither
       (@{ SessionId = ''; OpenedUtc = $null }). #>
    param($Consent, $Support, [datetime]$NowUtc = [datetime]::UtcNow)
    $none = @{ SessionId = ''; OpenedUtc = $null }
    $src = if ($Consent -and $Consent.PSObject.Properties['sessionId']) { $Consent } elseif ($Support -and $Support.PSObject.Properties['sessionId']) { $Support } else { $null }
    if (-not $src) { return $none }
    $id = "$($src.sessionId)".Trim()
    if ($id -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { return $none }
    $ov = if ($src.PSObject.Properties['openedUtc']) { $src.openedUtc } else { $null }
    $o = if ($ov -is [datetime]) { if ($ov.Kind -eq 'Local') { $ov.ToUniversalTime() } else { [datetime]::SpecifyKind($ov, 'Utc') } }
         elseif ("$ov".Trim()) { $pd = [datetime]::MinValue; if ([datetime]::TryParse("$ov", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$pd)) { [datetime]::SpecifyKind($pd, 'Utc') } else { $null } }
         else { $null }
    if (-not $o -or $o -gt [datetime]::SpecifyKind($NowUtc, 'Utc').AddMinutes(5)) { return $none }
    @{ SessionId = $id.ToLowerInvariant(); OpenedUtc = $o }
}

function Get-EpsSupportAccessPlan {
    <#
      PURE. What to do. -Level / -AppId: the consent to apply; -SessionUntil: an open session's end ($null = none);
      -Current: @{ Exists; Sid; InRead; InOwner; OpenMarkers; OpenAdded } of the user today (OpenMarkers = its open grant
      markers, OpenAdded = those whose role the grant ADDED). Returns @{ Want (none | read | admin); Sql (the user, its read
      role and the secrets' DENY, in order - never a db_owner statement: the admin role goes only through the markers);
      Grant (open / extend a marked admin grant until AdminUntil); Close (close the open grants: only what they added is
      removed, then the sessions end); Lines (plain words); AdminUntil }.
      Admin with SETUP (2.1.110: troubleshoot is read-only, SHARED-METHOD-1 pick 6) AND an open session that ends in the future and at most 8 h ahead (a longer
      one is refused, said); read never gives admin; no Support app id = no user at all.
    #>
    param([string]$Level, [string]$AppId, [AllowNull()]$SessionUntil, [Parameter(Mandatory)]$Current, [datetime]$NowUtc = [datetime]::UtcNow,
          # review J B2: the session's key (ticket|openedBy) - a session whose grant reached its 8-hour limit is not granted again
          [string]$SessionKey = '|',
          # 2.1.90: the session's identity from the consent - its cap is openedUtc + 8 h; a new sessionId = a new window. Absent =
          # the ticket|openedBy fallback (-SessionKey, the first marker's AddedUtc)
          [string]$SessionId = '', $OpenedUtc = $null)
    $u = $script:EpsSupportUser; $role = $script:EpsSupportRole
    $lines = [System.Collections.Generic.List[string]]::new(); $sql = [System.Collections.Generic.List[string]]::new()
    $open = [int]"0$($Current.OpenMarkers)"; $added = [int]"0$($Current.OpenAdded)"
    $want = if ($Level -in 'read', 'troubleshoot', 'setup' -and $AppId -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { 'read' } else { 'none' }
    if ($Level -in 'read', 'troubleshoot', 'setup' -and $want -eq 'none') { $lines.Add("the consent is $Level but no Support app id is known: no user") }
    $adminUntil = $null
    if ($want -eq 'read' -and $SessionUntil) {
        $su = [datetime]$SessionUntil
        if (-not (Test-EpsSupportLevelGivesAdmin $Level)) { $lines.Add("an open support session, but the consent is $Level - read only: no admin") }   # the ONE rule (EPS-Scheduler.ps1)
        elseif ($su -le $NowUtc) { $lines.Add("the support session ended at $($su.ToString('u')): no admin") }
        elseif ($su -gt $NowUtc.AddHours($script:EpsSupportMaxHours)) { $lines.Add("the support session asks for admin until $($su.ToString('u')), more than $($script:EpsSupportMaxHours) h ahead: refused") }
        else { $want = 'admin'; $adminUntil = $su }
    }
    # review J B2 (SUPPORT-SQL-JIT-1 "hard max 8 h", as PIM / ScheduleIT): a grant ends at the latest 8 h after it was FIRST
    # added - a renewal within the 8 h extends the same marker, never past that; at the 8-h mark it is revoked cleanly (a plain
    # line, exit 0) and the SAME session is not granted again - Invardia support opens a new session if still needed
    $capMsg = 'the 8-hour limit of this support grant is reached - Invardia support opens a new session if still needed'
    $sCap = $null
    if ($want -eq 'admin' -and "$SessionId" -and $OpenedUtc -is [datetime]) {
        # 2.1.90 SESSION KEY: this session's 8 h run from its FIRST start (openedUtc) - a renewal never extends past it
        $sCap = [datetime]::SpecifyKind($OpenedUtc, 'Utc').AddHours($script:EpsSupportMaxHours)
        if ($sCap -le $NowUtc) { $want = 'read'; $adminUntil = $null; $lines.Add($capMsg) }
        elseif ($adminUntil -gt $sCap) { $adminUntil = $sCap }
    }
    elseif ($want -eq 'admin') {
        $ja = $Current.JitAddedUtc
        if ($ja -is [datetime] -and [datetime]::SpecifyKind($ja, 'Utc').AddHours($script:EpsSupportMaxHours) -le $NowUtc) { $want = 'read'; $adminUntil = $null; $lines.Add($capMsg) }
        elseif (-not [int]"0$($Current.OpenAdded)" -and "$($Current.CappedKey)" -and "$($Current.CappedKey)" -eq "$SessionKey") { $want = 'read'; $adminUntil = $null; $lines.Add($capMsg) }
        elseif ($ja -is [datetime] -and $adminUntil -gt [datetime]::SpecifyKind($ja, 'Utc').AddHours($script:EpsSupportMaxHours)) { $adminUntil = [datetime]::SpecifyKind($ja, 'Utc').AddHours($script:EpsSupportMaxHours) }
        # gate 13 (scoped read F S2): the session's FIRST marker (same ticket|openedBy, within 16 h) caps it too - past it = no
        # grant is even tried (the grant SQL refuses the same, only as the backstop)
        $kf = $Current.KeyFirstUtc
        if ($want -eq 'admin' -and $kf -is [datetime]) {
            $kcap = [datetime]::SpecifyKind($kf, 'Utc').AddHours($script:EpsSupportMaxHours)
            if ($kcap -le $NowUtc) { $want = 'read'; $adminUntil = $null; $lines.Add($capMsg) }
            elseif ($adminUntil -gt $kcap) { $adminUntil = $kcap }
        }
    }
    $replace = $Current.Exists -and $want -ne 'none' -and "$($Current.Sid)".ToUpperInvariant() -ne (ConvertTo-EpsSqlSid $AppId).ToUpperInvariant()
    # a close: the open grants end now (only what they ADDED is removed - a role held before stays), then the sessions end
    $close = $open -gt 0 -and ($want -ne 'admin' -or $replace)
    if ($close) { $lines.Add("the just-in-time admin closes ($open open grant(s); only a role a grant added is removed)") }
    if ($want -ne 'admin' -and $Current.InOwner -and -not $added -and $want -ne 'none') {
        $lines.Add("$u holds db_owner that no just-in-time grant added (held before) - left as it is (framework 4c: a revoke removes only what the grant added); remove it by hand if it should not be there")
    }
    if ($want -eq 'none') {
        if ($Current.Exists) { $sql.Add("DROP USER [$u];"); $lines.Add("$u removed (level $(if ($Level) { $Level } else { 'none' }))") }
        return @{ Want = 'none'; Sql = @($sql); Lines = @($lines); AdminUntil = $null; Grant = $false; Close = $close }
    }
    $sid = ConvertTo-EpsSqlSid $AppId
    $sql.Add("IF DATABASE_PRINCIPAL_ID(N'$role') IS NULL CREATE ROLE [$role];")
    $sql.Add("GRANT SELECT ON SCHEMA::eps TO [$role];")
    # 2.1.74 (EPS full review sql-flow-2 #11): the read role never reads a bearer secret - the licence pull token and the
    # signed request tokens. SQL's own DENY (it wins over the schema GRANT); a support session's db_owner is Invardia's contract
    foreach ($d in $script:EpsSupportDenySql) { $sql.Add($d) }
    $cur = $Current
    if ($replace) { $sql.Add("DROP USER [$u];"); $lines.Add("$u belonged to another Support app: replaced"); $cur = @{ Exists = $false } }
    if (-not $cur.Exists) { $sql.Add("CREATE USER [$u] WITH SID = $sid, TYPE = E;"); $lines.Add("$u created for the Support app $AppId") }
    if (-not $cur.InRead) { $sql.Add("ALTER ROLE [$role] ADD MEMBER [$u];"); $lines.Add("$u can read (role $role)") }
    # 2.1.110 (owner decision 6ac8f69b "A) Yes"; Invardia's API security review of 2d04d5c18): the database performance view is
    # ONLY the procedure eps.SupportPerfStats (EXECUTE AS OWNER, aggregates only: waits and per query_hash totals - no query
    # text, no plan, no parameter value), EXECUTE granted at troubleshoot and setup, taken away again at read; read back
    # (PerfView). The user itself never gets a server or database state permission. A database whose schema has no procedure
    # yet (PerfProc false) gets nothing until it has (never a statement that changes nothing every run).
    $perfGrant = "IF OBJECT_ID(N'eps.SupportPerfStats') IS NOT NULL GRANT EXECUTE ON OBJECT::eps.SupportPerfStats TO [$u];"
    if (Test-EpsSupportLevelGetsPerfView $Level) { if (-not $cur.PerfView -and $cur.PerfProc -ne $false) { $sql.Add($perfGrant); $lines.Add("$u can read the database performance summary (level $Level)") } }
    elseif ($cur.PerfView) { $sql.Add("IF OBJECT_ID(N'eps.SupportPerfStats') IS NOT NULL REVOKE EXECUTE ON OBJECT::eps.SupportPerfStats FROM [$u];"); $lines.Add("$u no longer reads the database performance summary (level $Level)") }
    if ($want -eq 'admin') { $lines.Add("$u is db_owner until $($adminUntil.ToString('u')) (an open support session, level $Level; marked, ends by itself)") }
    @{ Want = $want; Sql = @($sql); Lines = @($lines); AdminUntil = $adminUntil; Grant = ($want -eq 'admin'); Close = $close; SessionCap = $(if ($want -eq 'admin') { $sCap } else { $null }) }
}

function Test-EpsSupportSessionClosed {
    <# 2.1.121 (Invardia ruling, SUPPORT-CHANGE-SIGNED-1: a support-session close is final per sessionId): does this sessionId
       have a closed eps.SupportEvent? -Sql { param($q, $p) <scalar> } is the seam. No sessionId = $false. The table cannot be
       read = $false (Invardia accepted, 2026-12-11: the session's access is kept) - and EACH time a log line (-Log) AND an audit
       row support.session.closecheck naming the sessionId (Outcome error, 'unread: ...'), so a lasting read failure shows. #>
    param([string]$ConnectionString, [string]$SessionId, [scriptblock]$Sql, [scriptblock]$Log)
    $s = "$SessionId".Trim().ToLowerInvariant()
    if ($s -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return $false }
    if (-not $Sql) { $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query $q }.GetNewClosure() }
    try { [int]"0$(& $Sql "SELECT COUNT(*) FROM eps.SupportEvent WHERE SessionId = @s AND State = N'closed'" @{ s = $s })" -gt 0 }
    catch {
        $why = "unread: the closed-session record could not be read for support session $s - its access is kept until it can be read ($((("$($_.Exception.Message)") -split "`n")[0]))"
        if ($Log) { & $Log "WARNING: $why" } else { Write-Host "  [support] WARNING: $why" }
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.closecheck' -Actor 'caj-eps-support (support access job)' -ActorSource 'job' -Target "SupportEvent|$s" -Outcome 'error' -OutcomeText $why -After @{ sessionId = $s })
        $false
    }
}

function Get-EpsSupportStoredSessionId {
    <# 2.1.121 (SUPPORT-CHANGE-SIGNED-1, the fallback): the sessionId of the session the install's OWN state holds, for when Invardia
       cannot be read - the newest eps.SupportEvent that carries one (a close by the Support app writes its 'closed' row with the
       session's id), else the newest grant marker's (eps.SupportJitMarker). Lower case; '' when none or unreadable (never a guess).
       -Sql { param($q) <scalar> } is the seam. #>
    param([string]$ConnectionString, [scriptblock]$Sql)
    if (-not $Sql) { $Sql = { param($q) Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $q }.GetNewClosure() }
    $s = try { "$(& $Sql "SELECT COALESCE((SELECT TOP (1) LOWER(LTRIM(RTRIM(SessionId))) FROM eps.SupportEvent WHERE SessionId IS NOT NULL ORDER BY SupportEventId DESC), (SELECT TOP (1) LOWER(CONVERT(NVARCHAR(36), SessionId)) FROM eps.SupportJitMarker WHERE SessionId IS NOT NULL ORDER BY MarkerId DESC))")".Trim().ToLowerInvariant() } catch { '' }
    if ($s -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $s } else { '' }
}

function Resolve-EpsSupportSessionUntil {
    <# 2.1.121 (Invardia ruling, SUPPORT-CHANGE-SIGNED-1: a support-session close is FINAL per sessionId): the admin window's end
       the support access job keeps, -> -Until, or $null when the session's sessionId has a closed support event. The sessionId:
       Invardia's (-SessionId) when its answer was read (-FromInvardia); otherwise - Invardia not read, the stored state applies -
       the STORED session's (Get-EpsSupportStoredSessionId), so a session the Support app closed keeps no window on the fallback
       either. No sessionId = -Until (nothing to check); the close record unreadable = -Until (Test-EpsSupportSessionClosed says so). #>
    param([string]$ConnectionString, $Until, [switch]$FromInvardia, [string]$SessionId, [scriptblock]$Log = { param($m) Write-Host "  [support] $m" })
    if (-not $Until) { return $Until }
    $sid = if ($FromInvardia) { "$SessionId" } else { Get-EpsSupportStoredSessionId -ConnectionString $ConnectionString }
    if ($sid -and (Test-EpsSupportSessionClosed -ConnectionString $ConnectionString -SessionId $sid -Log $Log)) {
        & $Log "support session $sid was closed - a closed session is final: it opens nothing again (only a new sessionId does)$(if (-not $FromInvardia) { ' (Invardia not read: the stored session was checked)' })"
        return $null
    }
    $Until
}

function ConvertTo-EpsSupportJitText {
    # PURE. Free text for a marker (ticket, who opened it): safe characters only, at most -Max characters.
    param([AllowNull()][string]$Text, [int]$Max = 120)
    $t = (("$Text" -replace '[^A-Za-z0-9 ._@:#/()+,-]', ' ') -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max).Trim() }
    $t
}

function Get-EpsSupportJitGrantSql {
    <#
      PURE. SECAUDIT-1a 4c: the admin grant WITH its marker, in ONE transaction - the role add and its marker row commit
      together or not at all. Parameters: @until (the end, UTC), @grant (a new grant id), @ticket, @by, @adopt (1 = a db_owner
      the job gave BEFORE markers existed (2.1.88 and older) is recorded as ADDED, so it is removed at its end - only on the
      first run after the update, see Invoke-EpsSupportAccess). An open marker is EXTENDED (or shortened) to @until - a session
      Invardia RENEWED within its 8 h is the same marker - but NEVER past 8 h after it was FIRST added (review J B2, the hard
      max); @at = the plan's time (one clock); @level = the session's level (SupportSessions). A role already held when the
      first marker is written is PreExisting = 1 and never removed. Returns one row: PreExisting, ExpiresUtc, Added.
      Scoped read F S2: ONE lock order with eps.SupportJitSweep - the open marker is locked through the filtered index
      UX_SupportJitMarker_Open first (both statements), so the two never deadlock; and the 8 h run from the FIRST marker of this
      session (its ticket|openedBy, within the last 16 h) - a grant that lost a race and is written again never restarts the clock.
      2.1.90 SESSION KEY: @session (the consent's sessionId) and @cap (its openedUtc + 8 h) - when given, the cap is @cap for the
      open marker AND a new one (a NEW sessionId = a new window: the open marker takes the new id), stored on the marker
      (SessionId); without them the ticket|openedBy fallback above.
    #>
    $u = $script:EpsSupportUser
    @"
SET XACT_ABORT ON;
DECLARE @sid VARBINARY(85) = (SELECT sid FROM sys.database_principals WHERE name = N'$u'), @pre BIT, @added BIT = 0, @now DATETIME2(0) = ISNULL(@at, SYSUTCDATETIME());
-- review J B2: ONE clock - @at is the time the job's plan used (within 5 minutes of the database's own), so a session that ends
-- exactly 8 h ahead never fails the check below after the user statements ran
IF ABS(DATEDIFF(SECOND, @now, SYSUTCDATETIME())) > 300 SET @now = SYSUTCDATETIME();
IF @sid IS NULL THROW 51201, N'the Support app''s database user is not there - no admin is given', 1;
IF @until IS NULL OR @until <= @now OR @until > DATEADD(HOUR, $($script:EpsSupportMaxHours), @now) THROW 51202, N'the end of the admin grant must lie in the future and at most $($script:EpsSupportMaxHours) h ahead', 1;
-- 2.1.90: a session cap only WITH its id, never more than 8 h ahead (openedUtc is never in the future)
IF @cap IS NOT NULL AND (@session IS NULL OR @cap > DATEADD(HOUR, $($script:EpsSupportMaxHours), @now)) SET @cap = NULL;
IF @cap IS NOT NULL AND @until > @cap SET @until = @cap;
IF @until <= @now THROW 51203, N'the 8-hour limit of this support session is reached - Invardia support opens a new session if still needed', 1;
BEGIN TRANSACTION;
DECLARE @first DATETIME2(0);
IF EXISTS (SELECT 1 FROM eps.SupportJitMarker WITH (UPDLOCK, HOLDLOCK, INDEX(UX_SupportJitMarker_Open)) WHERE UserSid = @sid AND RoleName = N'db_owner' AND RevokedUtc IS NULL)
BEGIN
    UPDATE eps.SupportJitMarker SET ExpiresUtc = CASE WHEN @cap IS NOT NULL THEN @until WHEN @until > DATEADD(HOUR, $($script:EpsSupportMaxHours), AddedUtc) THEN DATEADD(HOUR, $($script:EpsSupportMaxHours), AddedUtc) ELSE @until END,
           SessionLevel = ISNULL(@level, SessionLevel), SessionId = ISNULL(@session, SessionId)
     WHERE UserSid = @sid AND RoleName = N'db_owner' AND RevokedUtc IS NULL;
    SELECT @pre = PreExisting FROM eps.SupportJitMarker WHERE UserSid = @sid AND RoleName = N'db_owner' AND RevokedUtc IS NULL;
    IF @pre = 0 AND ISNULL(IS_ROLEMEMBER(N'db_owner', N'$u'), 0) = 0 BEGIN ALTER ROLE [db_owner] ADD MEMBER [$u]; SET @added = 1; END
END
ELSE
BEGIN
    SET @pre = CASE WHEN @adopt = 1 THEN 0 WHEN ISNULL(IS_ROLEMEMBER(N'db_owner', N'$u'), 0) = 1 THEN 1 ELSE 0 END;
    -- scoped read F S2: the 8 h of THIS session run from its FIRST marker (same ticket|openedBy, added within the last 16 h)
    SET @first = (SELECT MIN(AddedUtc) FROM eps.SupportJitMarker WHERE UserSid = @sid AND RoleName = N'db_owner' AND PreExisting = 0 AND @adopt = 0 AND @cap IS NULL
                   AND ISNULL(Ticket, N'') = ISNULL(LEFT(@ticket, 40), N'') AND ISNULL(OpenedBy, N'') = ISNULL(LEFT(@by, 120), N'') AND AddedUtc >= DATEADD(HOUR, -2 * $($script:EpsSupportMaxHours), @now));
    IF @first IS NOT NULL AND @until > DATEADD(HOUR, $($script:EpsSupportMaxHours), @first) SET @until = DATEADD(HOUR, $($script:EpsSupportMaxHours), @first);
    IF @until <= @now BEGIN ROLLBACK TRANSACTION; THROW 51203, N'the 8-hour limit of this support session is reached - Invardia support opens a new session if still needed', 1; END
    INSERT INTO eps.SupportJitMarker (GrantId, UserSid, RoleName, AddedUtc, ExpiresUtc, PreExisting, Reason, Ticket, OpenedBy, SessionLevel, SessionId)
    VALUES (@grant, @sid, N'db_owner', @now, @until, @pre, N'support session (caj-eps-support)', LEFT(@ticket, 40), LEFT(@by, 120), @level, @session);
    IF @pre = 0 AND ISNULL(IS_ROLEMEMBER(N'db_owner', N'$u'), 0) = 0 BEGIN ALTER ROLE [db_owner] ADD MEMBER [$u]; SET @added = 1; END
END
COMMIT TRANSACTION;
SELECT @pre AS PreExisting, (SELECT MAX(ExpiresUtc) FROM eps.SupportJitMarker WHERE UserSid = @sid AND RevokedUtc IS NULL) AS ExpiresUtc, @added AS Added;
"@
}

function Get-EpsSupportJitCloseSql {
    <#
      PURE. SECAUDIT-1a 4c: a CLOSE (the session ended or was closed, the consent lowered, the Support app replaced): every
      open marker ends NOW, then the sweep revokes exactly what they added (never a pre-existing role) and ends the Support
      app's sessions. The same procedure every sweeper runs - one revoke rule.
    #>
    @"
UPDATE eps.SupportJitMarker SET ExpiresUtc = SYSUTCDATETIME(), ClosedUtc = SYSUTCDATETIME() WHERE RevokedUtc IS NULL AND ExpiresUtc > SYSUTCDATETIME();
EXEC eps.SupportJitSweep @Source = N'support-job';
"@
}

function Get-EpsSupportSessionKillSql {
    <#
      PURE. SECAUDIT-1a 4c "then ends the Support app's open sessions in that database": as the database OWNER (the support
      job - the sweep procedure may not be able to end sessions under its impersonation; then this does), every user session
      of the Support app's user (its SID), and of a user a marker named in the last 15 minutes, is ended. Returns one row:
      Ended, NotEnded, LastError.
    #>
    $u = $script:EpsSupportUser
    @"
DECLARE @sids TABLE (UserSid VARBINARY(85) PRIMARY KEY);
INSERT INTO @sids (UserSid) SELECT sid FROM sys.database_principals WHERE name = N'$u';
INSERT INTO @sids (UserSid) SELECT DISTINCT m.UserSid FROM eps.SupportJitMarker m WHERE m.RevokedUtc >= DATEADD(MINUTE, -15, SYSUTCDATETIME()) AND m.PreExisting = 0 AND NOT EXISTS (SELECT 1 FROM @sids x WHERE x.UserSid = m.UserSid);
DECLARE @spid INT, @s NVARCHAR(40), @ended INT = 0, @notEnded INT = 0, @err NVARCHAR(400) = NULL;
DECLARE k CURSOR LOCAL FAST_FORWARD FOR
    SELECT es.session_id FROM sys.dm_exec_sessions es
    WHERE es.session_id <> @@SPID AND es.is_user_process = 1 AND EXISTS (SELECT 1 FROM @sids x WHERE x.UserSid = es.original_security_id OR x.UserSid = es.security_id);
OPEN k; FETCH NEXT FROM k INTO @spid;
WHILE @@FETCH_STATUS = 0
BEGIN
    BEGIN TRY SET @s = N'KILL ' + CAST(@spid AS NVARCHAR(10)) + N';'; EXEC (@s); SET @ended = @ended + 1; END TRY
    BEGIN CATCH SET @notEnded = @notEnded + 1; SET @err = LEFT(ERROR_MESSAGE(), 400); END CATCH
    FETCH NEXT FROM k INTO @spid;
END
CLOSE k; DEALLOCATE k;
SELECT @ended AS Ended, @notEnded AS NotEnded, @err AS LastError;
"@
}

$script:EpsSupportCurrentSql = @"
SELECT CONVERT(VARCHAR(100), dp.sid, 1) AS Sid, IS_ROLEMEMBER(N'$script:EpsSupportRole', dp.name) AS InRead, IS_ROLEMEMBER(N'db_owner', dp.name) AS InOwner,
  (SELECT COUNT(*) FROM sys.database_permissions p WHERE p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$script:EpsSupportRole') AND p.state = 'D' AND p.permission_name = 'SELECT'
     AND (p.major_id = OBJECT_ID(N'eps.LicensePull') AND p.minor_id = 0 OR p.major_id = OBJECT_ID(N'eps.JobRequest') AND p.minor_id = COLUMNPROPERTY(OBJECT_ID(N'eps.JobRequest'), N'SignedToken', 'ColumnId'))) AS Denied,
  (CASE WHEN OBJECT_ID(N'eps.LicensePull') IS NULL THEN 0 ELSE 1 END + CASE WHEN COL_LENGTH(N'eps.JobRequest', N'SignedToken') IS NULL THEN 0 ELSE 1 END) AS DenyWanted,
  (SELECT COUNT(*) FROM eps.SupportJitMarker m WHERE m.RevokedUtc IS NULL AND m.UserSid = dp.sid) AS OpenMarkers,
  (SELECT COUNT(*) FROM eps.SupportJitMarker m WHERE m.RevokedUtc IS NULL AND m.UserSid = dp.sid AND m.PreExisting = 0) AS OpenAdded,
  (SELECT MAX(m.ExpiresUtc) FROM eps.SupportJitMarker m WHERE m.RevokedUtc IS NULL AND m.UserSid = dp.sid AND m.PreExisting = 0) AS JitUntil,
  (SELECT MIN(m.AddedUtc) FROM eps.SupportJitMarker m WHERE m.RevokedUtc IS NULL AND m.UserSid = dp.sid AND m.PreExisting = 0) AS JitAddedUtc,
  (SELECT TOP (1) CONCAT(ISNULL(m.Ticket, N''), N'|', ISNULL(m.OpenedBy, N'')) FROM eps.SupportJitMarker m WHERE m.UserSid = dp.sid AND m.PreExisting = 0 AND m.RevokedUtc IS NOT NULL
     AND m.RevokedUtc >= DATEADD(HOUR, -$($script:EpsSupportMaxHours), SYSUTCDATETIME()) AND m.ExpiresUtc >= DATEADD(MINUTE, -1, DATEADD(HOUR, $($script:EpsSupportMaxHours), m.AddedUtc)) ORDER BY m.AddedUtc DESC) AS CappedKey,
  (SELECT COUNT(*) FROM eps.SupportJitMarker) AS MarkersEver,
  (SELECT COUNT(*) FROM sys.database_permissions p WHERE p.grantee_principal_id = dp.principal_id AND p.class = 1 AND p.major_id = OBJECT_ID(N'eps.SupportPerfStats') AND p.state IN ('G', 'W') AND p.permission_name = 'EXECUTE') AS PerfView,
  CASE WHEN OBJECT_ID(N'eps.SupportPerfStats') IS NULL THEN 0 ELSE 1 END AS PerfProc,
  (SELECT MIN(m.AddedUtc) FROM eps.SupportJitMarker m WHERE m.UserSid = dp.sid AND m.RoleName = N'db_owner' AND m.PreExisting = 0
     AND ISNULL(m.Ticket, N'') = ISNULL(@tk, N'') AND ISNULL(m.OpenedBy, N'') = ISNULL(@ob, N'') AND m.AddedUtc >= DATEADD(HOUR, -2 * $($script:EpsSupportMaxHours), SYSUTCDATETIME())) AS KeyFirstUtc,
  (SELECT TOP (1) CAST(m.PreExisting AS INT) FROM eps.SupportJitMarker m WHERE m.UserSid = dp.sid ORDER BY m.AddedUtc DESC, m.MarkerId DESC) AS NewestPre,
  (SELECT COUNT(*) FROM eps.SupportJitMarker m CROSS JOIN eps.SupportAccess s WHERE s.Id = 1 AND s.SessionUntil IS NOT NULL AND m.UserSid = dp.sid
     AND m.AddedUtc <= s.SessionUntil AND ISNULL(m.RevokedUtc, m.ExpiresUtc) >= DATEADD(HOUR, -$($script:EpsSupportMaxHours), s.SessionUntil)) AS CoverMarkers
FROM sys.database_principals dp WHERE dp.name = N'$script:EpsSupportUser'
"@

function Test-EpsSupportJitAdopt {
    <#
      PURE. The ONE-TIME adoption after the update to 2.1.89: a db_owner the job itself gave before markers existed (2.1.88 and
      older wrote AdminNow = 1 and the session's end into eps.SupportAccess) is recorded as ADDED by a grant, so the marker
      rule removes it at its end - otherwise it would read as "held before" and stay for ever. Whenever NO marker is OPEN
      (review J S1: also after a rollback to 2.1.88 and a re-upgrade, when older markers exist), only when the job's own
      stored row says it gave admin (AdminNow with a SessionUntil). -> @{ Adopt; Until }.
      SECAUDIT-1a 4c "a revoke removes only what the grant added" (scoped read E): NEVER when a marker of this user covers the
      stored session (added before its end, ended inside its 8 h - a 2.1.89 job recorded THAT session: a role it held before
      stays held before), nor when the user's NEWEST marker says the role was held before (PreExisting = 1: the customer's own
      db_owner) - only a db_owner no 2.1.89 marker ever recorded for that session (the true 2.1.88 grant) is adopted.
    #>
    param([Parameter(Mandatory)]$Current, $Stored, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Current.Exists -or -not $Current.InOwner -or [int]"0$($Current.OpenMarkers)" -gt 0) { return @{ Adopt = $false } }
    if ([int]"0$($Current.CoverMarkers)" -gt 0 -or "$($Current.NewestPre)" -eq '1') { return @{ Adopt = $false } }
    if (-not $Stored -or $Stored.AdminNow -ne $true -or -not ($Stored.SessionUntil -is [datetime])) { return @{ Adopt = $false } }
    $su = [datetime]::SpecifyKind([datetime]$Stored.SessionUntil, 'Utc')
    # its end: the stored session's end when it is still ahead (at most 8 h), else one minute (the sweep removes it at once)
    $until = if ($su -gt $NowUtc -and $su -le $NowUtc.AddHours($script:EpsSupportMaxHours)) { $su } else { $NowUtc.AddMinutes(1) }
    @{ Adopt = $true; Until = $until }
}

function ConvertTo-EpsSupportJitStateJson {
    <# PURE. SECURITY-BASELINE-1 (2.1.89): the sweep procedure's state row -> the JSON the heartbeat reads from eps.UplinkState
       'support.jit' { userExists, readOnly, jitOpen, jitUntil, failed, expiredOpen, atUtc }; $null when the row has none of
       the procedure's state columns (an older database, a mock) - nothing is kept then (never a guess). #>
    param($Row, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not ($Row -and $Row.PSObject.Properties['UserExists'] -and $Row.PSObject.Properties['JitOpen'])) { return $null }
    $b = { param($v) $v -isnot [DBNull] -and $null -ne $v -and ($v -eq $true -or "$v" -eq '1' -or "$v" -eq 'True') }
    $iso = { param($d) if ($d -is [datetime]) { [datetime]::SpecifyKind($d, 'Utc').ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null } }
    [ordered]@{ userExists = (& $b $Row.UserExists); readOnly = (& $b $Row.ReadOnly); jitOpen = (& $b $Row.JitOpen); inOwner = $(if ($Row.PSObject.Properties['InOwner']) { & $b $Row.InOwner } else { $false })
        jitUntil = $(if ((& $b $Row.JitOpen) -and $Row.PSObject.Properties['JitUntil']) { & $iso $Row.JitUntil } else { $null })
        failed = [int]"0$(if ($Row.PSObject.Properties['Failed'] -and $Row.Failed -isnot [DBNull]) { $Row.Failed })"
        expiredOpen = [int]"0$(if ($Row.PSObject.Properties['ExpiredOpen'] -and $Row.ExpiredOpen -isnot [DBNull]) { $Row.ExpiredOpen })"
        atUtc = (& $iso $NowUtc) } | ConvertTo-Json -Compress
}

function ConvertTo-EpsSupportSessionsJson {
    <# PURE. SUPPORT-ACCESS-1 point 3 (review I, Invardia heartbeatstate.ts SupportSessions): the sessions this job opened - the
       grant markers it ADDED (newest first, at most 20, the last 30 days) -> [{ openedUtc, untilUtc, closedUtc, level, reason?,
       ticket?, openedBy? }] as JSON. level = the session's (troubleshoot | setup; an adopted 2.1.88 grant = setup); closedUtc =
       when it was closed BEFORE its end (null = open or ended by itself). Free texts only in Invardia's allowed shape. #>
    param([object[]]$Rows = @())
    $iso = { param($d) if ($d -is [datetime]) { [datetime]::SpecifyKind($d, 'Utc').ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { $null } }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Rows | Where-Object { $_ -and $_.PSObject.Properties['AddedUtc'] -and $_.AddedUtc -is [datetime] -and $_.ExpiresUtc -is [datetime] } | Sort-Object AddedUtc -Descending | Select-Object -First 20)) {
        $lv = "$($r.SessionLevel)".Trim().ToLowerInvariant(); if ($lv -notin 'troubleshoot', 'setup') { $lv = 'setup' }
        $o = [ordered]@{ openedUtc = (& $iso $r.AddedUtc); untilUtc = (& $iso $r.ExpiresUtc); closedUtc = $(if ($r.PSObject.Properties['ClosedUtc'] -and $r.ClosedUtc -is [datetime]) { & $iso $r.ClosedUtc } else { $null }); level = $lv }
        $rs = "$($r.Reason)".Trim(); if ($rs -and $rs.Length -le 500 -and $rs -notmatch '[\u0000-\u001f\u007f]') { $o.reason = $rs }
        $tk = "$($r.Ticket)".Trim(); if ($tk -match '^[A-Za-z0-9#-]{1,40}$') { $o.ticket = $tk }
        $ob = "$($r.OpenedBy)".Trim(); if ($ob -and $ob.Length -le 254 -and $ob -notmatch '[\u0000-\u001f\u007f]') { $o.openedBy = $ob }
        # 2.1.121 (Invardia 1.0.1798, SUPPORT-ACCESS-1 point 3, additive): the supportConsent.sessionId the session was opened for
        # (the marker's SessionId), lower case; no stored id = no key (never a made-up value)
        $si = if ($r.PSObject.Properties['SessionId'] -and $null -ne $r.SessionId -and $r.SessionId -isnot [DBNull]) { "$($r.SessionId)".Trim().ToLowerInvariant() } else { '' }
        if ($si -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $o.sessionId = $si }
        $out.Add($o)
    }
    ConvertTo-Json -InputObject @($out) -Depth 4 -Compress
}

function Set-EpsSupportJitState {
    # The support job (the database owner) keeps its sweep's state for the heartbeat - eps.UplinkState 'support.jit'.
    # Never throws (the job's own result does not depend on it).
    param([Parameter(Mandatory)][string]$ConnectionString, $Row, [datetime]$NowUtc = [datetime]::UtcNow)
    $j = ConvertTo-EpsSupportJitStateJson -Row $Row -NowUtc $NowUtc
    if (-not $j) { return }
    try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = 'support.jit'; v = $j } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);') } catch { }
}

# ---- 2.1.122 (Invardia telemetry fix request "report-failure: eps-run-0102 settings-unreachable in eps-supportaccess": ONE run at
# one install, 2026-12-12 10:31Z, clean runs right after): this job talks to the database every 5 minutes, so it is the first to
# meet a moment the database does not answer (an Azure SQL reconfiguration / failover, a dropped connection, a deadlock with
# another sweeper). Such a moment heals by itself - BLOCKERS-VS-ANOMALIES: an anomaly, not a failure. The run tries once more
# in the run; still no answer = exit 3, a plain line on the run ("did not answer this run - the next run tries again"), never
# reported as a failure; $script:EpsSupportUnreachableRuns runs in a row = a real failure (class sql -> settings-unreachable).
$script:EpsSupportUnreachableRuns = 3
$script:EpsSupportUnreachableText = 'the settings database did not answer this run'
# SQL Server / Azure SQL errors that say "not reachable for a moment": -2 timeout; 20, 53, 64, 121, 233, 10053, 10054, 10060
# connection / transport; 1205 deadlock victim; 4060 / 4221 database not open yet; 10928 / 10929 resource limit; 40143, 40197,
# 40501, 40540, 40613, 42108, 42109, 49918-49920 Azure SQL reconfiguration / busy / not available
$script:EpsSqlTransientNumbers = @(-2, 20, 53, 64, 121, 233, 1205, 4060, 4221, 10053, 10054, 10060, 10928, 10929, 40143, 40197, 40501, 40540, 40613, 42108, 42109, 49918, 49919, 49920)
function Test-EpsSqlTransientError {
    <# PURE. Is this error (an ErrorRecord, an exception or its text) a moment the database did not answer - one a later try heals?
       A SqlException anywhere in the chain is judged by its error number(s); else by the client's own words. A refused statement,
       a missing object or a permission is never transient. #>
    param([AllowNull()]$ErrorObject)
    if ($null -eq $ErrorObject) { return $false }
    $ex = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { $ErrorObject.Exception } elseif ($ErrorObject -is [Exception]) { $ErrorObject } else { $null }
    $msgs = [System.Collections.Generic.List[string]]::new()
    for ($e = $ex; $e; $e = $e.InnerException) {
        if ($e.GetType().Name -eq 'SqlException') {
            $nums = @(try { @($e.Errors | ForEach-Object { [int]$_.Number }) } catch { @() }); if (-not $nums.Count) { $nums = @([int]$e.Number) }
            return [bool](@($nums | Where-Object { $script:EpsSqlTransientNumbers -contains $_ }).Count)
        }
        $msgs.Add("$($e.Message)")
    }
    $t = if ($ex) { $msgs -join ' | ' } else { "$ErrorObject" }
    [bool]($t -match '(?i)a network-related or instance-specific error|a transport-level error has occurred|connection timeout expired|execution timeout expired|is not currently available\.\s+please retry|was deadlocked on lock|the service is currently busy|error: 40 - could not open a connection|the connection is broken and recovery is not possible')
}
function Get-EpsFirstErrorLine {
    # PURE. The first non-empty line of an error (an ErrorRecord, an exception or a text), trimmed, at most -Max characters
    param([AllowNull()]$ErrorObject, [int]$Max = 300)
    $t = if ($ErrorObject -is [System.Management.Automation.ErrorRecord]) { "$($ErrorObject.Exception.Message)" } elseif ($ErrorObject -is [Exception]) { "$($ErrorObject.Message)" } else { "$ErrorObject" }
    $l = @("$t" -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })[0]
    if (-not $l) { return '' }
    if ($l.Length -gt $Max) { $l = $l.Substring(0, $Max) }
    $l
}
function Get-EpsSupportAccessRunRow {
    <# PURE. The job's run row from its exit code: 0 = Succeeded; 1 = Failed "exit 1: <last line>"; 3 (the database did not answer
       this run, after the try in the run) = Succeeded with that line - an anomaly, not reported as a failure - unless the previous
       ($script:EpsSupportUnreachableRuns - 1) finished runs (-Previous, their texts newest first) did not reach it either: then
       Failed, class sql (settings-unreachable). 2.1.122 review Q6: -PreviousReadFailed (the previous runs could not be read - a
       full outage) = Failed too, never a Succeeded run nobody can tell from a good one. -> @{ Status; Text } #>
    param([int]$ExitCode, [AllowEmptyString()][string]$Last = '', [AllowNull()][string[]]$Previous = @(), [switch]$PreviousReadFailed)
    if ($ExitCode -eq 0) { return @{ Status = 'Succeeded'; Text = '' } }
    if ($ExitCode -ne 3) { return @{ Status = 'Failed'; Text = "exit $ExitCode`: $Last" } }
    if ($PreviousReadFailed) { return @{ Status = 'Failed'; Text = "exit 1: the settings database (SQL) did not answer, and its earlier runs could not be read: $("$Last" -replace ('^' + [regex]::Escape($script:EpsSupportUnreachableText) + ':?\s*'), '')" } }
    $need = $script:EpsSupportUnreachableRuns - 1
    $prev = @(@($Previous) | Select-Object -First $need)
    $rx = '^(' + [regex]::Escape($script:EpsSupportUnreachableText) + '|exit 1: ' + [regex]::Escape('the settings database (SQL) did not answer ') + ')'
    if ($prev.Count -ge $need -and -not @($prev | Where-Object { "$_" -notmatch $rx }).Count) {
        $why = "$Last" -replace ('^' + [regex]::Escape($script:EpsSupportUnreachableText) + ':?\s*'), ''
        return @{ Status = 'Failed'; Text = "exit 1: the settings database (SQL) did not answer $($script:EpsSupportUnreachableRuns) runs in a row: $why" }
    }
    @{ Status = 'Succeeded'; Text = "$Last" }
}

function Write-EpsSupportSessionEndAudit {
    <# SUPPORT-CLOSE-AUDIT-1 (2.1.139; found live 2026-12-15: an 8-hour access ended by itself with no audit row). Every END of a
       support access - its time ran out, it was closed, or the level was lowered - gets ONE audit row 'support.session.end': the
       ticket, who opened it, the level, when it opened, its planned end, when it really ended and which sweeper ended it. Any
       sweeper may have ended it (the support job, the engine check, the heartbeat, the web app); the support job writes the row on
       its next run (every 5 minutes), once per access (the row's target names it). The last 30 days only. Never throws.
       -> the number of rows written (-1 = could not be read) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l) })
    $iso = { param($d) if ($d -is [datetime]) { [datetime]::SpecifyKind($d, 'Utc').ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } }
    $n = 0
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) m.MarkerId, m.AddedUtc, m.ExpiresUtc, m.RevokedUtc, m.RevokedBy, m.ClosedUtc, m.SessionLevel, m.Ticket, m.OpenedBy FROM eps.SupportJitMarker m WHERE m.PreExisting = 0 AND m.RevokedUtc IS NOT NULL AND m.RevokedUtc >= DATEADD(DAY, -30, SYSUTCDATETIME()) AND NOT EXISTS (SELECT 1 FROM eps.AuditEvent a WHERE a.Action = N'support.session.end' AND a.Target = CONCAT(N'SupportSession|', m.MarkerId)) ORDER BY m.RevokedUtc")
        foreach ($e in @($rows | Where-Object { $_ -and $_.PSObject.Properties['MarkerId'] })) {
            $how = if ($e.ClosedUtc -is [datetime]) { 'closed before its end' } elseif ($e.RevokedUtc -is [datetime] -and $e.ExpiresUtc -is [datetime] -and $e.RevokedUtc -ge $e.ExpiresUtc) { 'its time ran out' } else { 'ended before its planned end' }
            $tk = "$($e.Ticket)".Trim(); $ob = "$($e.OpenedBy)".Trim()
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.end' -Actor 'caj-eps-support (support access job)' -ActorSource 'job' -Target "SupportSession|$($e.MarkerId)" `
                -Reason "the Invardia support access ended: $how" -Outcome 'ok' `
                -After ([ordered]@{ ticket = $(if ($tk) { $tk }); openedBy = $(if ($ob) { $ob }); level = "$($e.SessionLevel)"; openedUtc = (& $iso $e.AddedUtc); plannedEndUtc = (& $iso $e.ExpiresUtc); endedUtc = (& $iso $e.RevokedUtc); endedBy = "$($e.RevokedBy)"; how = $how }))
            $n++
        }
    } catch { & $Log "WARNING: the end of a support access could not be written to the audit trail: $((("$($_.Exception.Message)") -split "`n")[0]) - tried again at the next run"; return -1 }
    if ($n) { & $Log "$n ended support access(es) written to the audit trail" }
    $n
}

function Invoke-EpsSupportAccess {
    <#
      The job's run: Invoke-EpsSupportAccessOnce, tried ONCE more in the run when the database did not answer (2.1.122,
      -RetryDelaySeconds apart; the job converges from what it reads, so a second try is safe). Exit 0 / 1 as the run; 3 = the
      database did not answer this run either time - one plain line, the next run tries again (Get-EpsSupportAccessRunRow).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Log, [scriptblock]$Http, [AllowNull()][object]$Key = $null, [datetime]$NowUtc = [datetime]::UtcNow, [int]$RetryDelaySeconds = 20, [scriptblock]$Progress)   # -Progress: 2.1.146 JOB-PROGRESS { param($done, $total) }
    $fixedNow = $PSBoundParameters.ContainsKey('NowUtc')
    for ($try = 1; $try -le 2; $try++) {
        try { return (Invoke-EpsSupportAccessOnce -ConnectionString $ConnectionString -Log $Log -Http $Http -Key $Key -NowUtc $(if ($fixedNow) { $NowUtc } else { [datetime]::UtcNow }) -PassTransient -Progress $Progress) }
        catch {
            $line = Get-EpsFirstErrorLine $_
            if ($try -eq 1) { & $Log "the settings database did not answer ($line) - tried once more in $RetryDelaySeconds s"; if ($RetryDelaySeconds -gt 0) { Start-Sleep -Seconds $RetryDelaySeconds } }
            else { & $Log "$($script:EpsSupportUnreachableText): $line - the next run tries again"; return 3 }
        }
    }
}

function Invoke-EpsSupportAccessOnce {
    <#
      One try of the job's run. Returns the exit code (0 = applied and read back, 1 = failed). -Http / -Key: test seams.
      -PassTransient (2.1.122): a moment the database did not answer (Test-EpsSqlTransientError) is thrown to the caller, which
      tries once more - any other error is the run's failure, as before.
      Order: consent -> today -> (one-time adoption) -> CLOSE the open grants when admin is no longer wanted (only what they
      added; then the sessions end) -> the user / read role / DENY statements -> GRANT (marker + role in one transaction) ->
      the sweep (this job is a sweeper too) -> end the sessions of a revoke -> read back -> store -> audit.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Log, [scriptblock]$Http, [AllowNull()][object]$Key = $null, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$PassTransient, [scriptblock]$Progress)
    # 2.1.146 JOB-PROGRESS: the run's four parts - the consent read, the access set, the expired access ended, the read-back; never fails it
    $pg = { param($done) if ($Progress) { try { & $Progress $done 4 } catch { } } }
    $readCur = { $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsSupportCurrentSql -Parameters @{ tk = $(if ($ticket) { "$ticket" } else { $null }); ob = $(if ($by) { "$by" } else { $null }) })[0]; if ($r) { @{ Exists = $true; Sid = "$($r.Sid)"; InRead = ([int]"0$($r.InRead)" -eq 1); InOwner = ([int]"0$($r.InOwner)" -eq 1); PerfView = [bool]($r.PSObject.Properties['PerfView'] -and [int]"0$($r.PerfView)" -ge 1); PerfProc = [bool](-not $r.PSObject.Properties['PerfProc'] -or [int]"0$($r.PerfProc)" -ge 1); SecretsDenied = ([int]"0$($r.Denied)" -ge [int]"0$($r.DenyWanted)"); OpenMarkers = [int]"0$($r.OpenMarkers)"; OpenAdded = [int]"0$($r.OpenAdded)"; MarkersEver = [int]"0$($r.MarkersEver)"; NewestPre = $(if ($r.PSObject.Properties['NewestPre'] -and $r.NewestPre -isnot [DBNull] -and $null -ne $r.NewestPre) { [int]"0$($r.NewestPre)" } else { -1 }); CoverMarkers = $(if ($r.PSObject.Properties['CoverMarkers']) { [int]"0$($r.CoverMarkers)" } else { 0 }); JitUntil = $(if ($r.JitUntil -is [datetime]) { [datetime]::SpecifyKind($r.JitUntil, 'Utc') }); JitAddedUtc = $(if ($r.PSObject.Properties['JitAddedUtc'] -and $r.JitAddedUtc -is [datetime]) { [datetime]::SpecifyKind($r.JitAddedUtc, 'Utc') }); KeyFirstUtc = $(if ($r.PSObject.Properties['KeyFirstUtc'] -and $r.KeyFirstUtc -is [datetime]) { [datetime]::SpecifyKind($r.KeyFirstUtc, 'Utc') }); CappedKey = $(if ($r.PSObject.Properties['CappedKey'] -and $r.CappedKey -isnot [DBNull]) { "$($r.CappedKey)" } else { '' }) } } else { @{ Exists = $false; Sid = ''; InRead = $false; InOwner = $false; OpenMarkers = 0; OpenAdded = 0; MarkersEver = 0 } } }
    $sweep = { param($q) $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $q)[0]; if ($row -and $row.PSObject.Properties['Found']) { @{ Found = [int]"0$($row.Found)"; Revoked = [int]"0$($row.Revoked)"; Failed = [int]"0$($row.Failed)"; LastError = "$($row.LastError)" } } else { @{ Found = 0; Revoked = 0; Failed = 0; LastError = '' } } }
    try {
        $stored = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Level, AppId, SessionUntil, AdminNow FROM eps.SupportAccess WHERE Id = 1')[0]
        if ($null -eq $Key) { $k = Get-EpsUplinkKey; $Key = "$($k.Key)" }
        $c = Get-EpsSupportConsentFromInvardia -Key "$Key" -Http $Http -NowUtc $NowUtc
        $ticket = ''; $by = ''; $sessId = ''; $sessOpened = $null
        # SUPPORT-ACCESS-1: an answer without an appId keeps the Support app already recorded for this install (never '' = no user)
        if ($c.Ok -and -not $c.AppId -and $stored -and "$($stored.AppId)" -match '^[0-9a-fA-F-]{36}$') { $c.AppId = "$($stored.AppId)".ToLowerInvariant(); & $Log "the consent names no Support app id - the one recorded for this install ($($c.AppId)) is kept" }
        if ($c.Ok) { $level = $c.Level; $app = $c.AppId; $until = if ($c.Session) { $c.Session.Until } else { $null }; if ($c.Session) { $ticket = ConvertTo-EpsSupportJitText $c.Session.Ticket 40; $by = ConvertTo-EpsSupportJitText $c.Session.OpenedBy 120; $sessId = "$($c.Session.SessionId)"; $sessOpened = $c.Session.OpenedUtc }; & $Log "consent from Invardia: $level$(if ($app) { " (Support app $app)" })$(if ($until) { "; an open session until $($until.ToString('u'))" })" }
        elseif ($stored) { $level = "$($stored.Level)"; $app = "$($stored.AppId)"; $until = if ($stored.SessionUntil -is [datetime]) { [datetime]::SpecifyKind($stored.SessionUntil, 'Utc') } else { $null }; & $Log "Invardia not read ($($c.Reason)): the last level ($level) keeps applying" }
        else { $level = 'none'; $app = ''; $until = $null; & $Log "Invardia not read ($($c.Reason)) and no level was ever stored: none" }
        # 2.1.121 (Invardia ruling, SUPPORT-CHANGE-SIGNED-1): a support-session close is FINAL per sessionId - a session whose
        # sessionId has a closed support event (the Support app closed it, or Invardia did) grants nothing again: no admin window.
        # Invardia not read (the stored state applies): the STORED session's sessionId is checked the same way
        $until = Resolve-EpsSupportSessionUntil -ConnectionString $ConnectionString -Until $until -FromInvardia:([bool]$c.Ok) -SessionId $sessId -Log $Log
        # 2.1.119 (PRIVATE-SUPPORT-READ-1 v2 point 10): the support query job's own scope values, kept in eps.SupportQueryInstall
        # (only this identity and the database setup job write it): the environment id Invardia names in its consent answer, and
        # the install id Invardia binds a request to - the licence pull's GUID (eps.LicensePull, X-Invardia-Install-Id; NULL until
        # the update job's first licence request made it - never guessed). Never fails the run
        try {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ e = $(if ($c.Ok -and $c.EnvironmentId) { "$($c.EnvironmentId)" } else { $null }) } -Query "IF OBJECT_ID(N'eps.SupportQueryInstall') IS NOT NULL AND OBJECT_ID(N'eps.LicensePull') IS NOT NULL BEGIN $($script:EpsSupportQueryInstallIdSql) MERGE eps.SupportQueryInstall AS t USING (SELECT 1 AS Id) AS s ON t.Id = s.Id WHEN MATCHED AND (ISNULL(t.EnvironmentId, N'') <> ISNULL(@e, ISNULL(t.EnvironmentId, N'')) OR ISNULL(t.InstallId, N'') <> ISNULL(@sq_iid, N'')) THEN UPDATE SET EnvironmentId = ISNULL(@e, t.EnvironmentId), InstallId = @sq_iid, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Id, EnvironmentId, InstallId) VALUES (1, @e, @sq_iid); END")
        } catch { & $Log "the support query's install values could not be kept: $((("$($_.Exception.Message)") -split "`n")[0])" }
        & $pg 1
        $cur = & $readCur
        $jit = [System.Collections.Generic.List[string]]::new()
        # the one-time adoption (2.1.88 and older gave db_owner without a marker)
        $ad = Test-EpsSupportJitAdopt -Current $cur -Stored $stored -NowUtc $NowUtc
        if ($ad.Adopt) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -Query (Get-EpsSupportJitGrantSql) -Parameters @{ until = $ad.Until; grant = [guid]::NewGuid(); ticket = $null; by = 'adopted at the update to 2.1.89'; adopt = 1; session = $null; cap = $null; at = $NowUtc; level = $(if ($level -in 'troubleshoot', 'setup') { $level } else { 'setup' }) })
            $jit.Add("the db_owner this job gave before 2.1.89 is now marked as a grant (ends $($ad.Until.ToString('u')))")
            $cur = & $readCur
        }
        $p = Get-EpsSupportAccessPlan -Level $level -AppId $app -SessionUntil $until -Current $cur -NowUtc $NowUtc -SessionId $sessId -OpenedUtc $sessOpened -SessionKey "$(ConvertTo-EpsSupportJitText $ticket 40)|$(ConvertTo-EpsSupportJitText $by 120)"
        $revoked = 0; $failedRevoke = 0; $revokeErr = ''
        # 2.1.143 (SECAUDIT-1a 4c): the one-time step read back at this install, every run (said below, and it decides the grant path)
        $sgState = Get-EpsSupportSignedGrantState -ConnectionString $ConnectionString
        $kill = {
            $k0 = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query (Get-EpsSupportSessionKillSql))[0]
            if ($k0 -and [int]"0$($k0.Ended)") { $jit.Add("$([int]$k0.Ended) open session(s) of the Support app ended") }
            if ($k0 -and [int]"0$($k0.NotEnded)") { $jit.Add("$([int]$k0.NotEnded) session(s) could NOT be ended: $($k0.LastError)") }
        }
        $killed = $false
        # review H N12: the sessions end only when a role was actually REMOVED - closing a marker whose role was held before
        # (PreExisting) removes nothing, so nothing is killed
        $roleRemoved = $false
        if ($p.Close) { $ownBefore = [bool]$cur.InOwner; $s = & $sweep (Get-EpsSupportJitCloseSql); $revoked += $s.Revoked; $failedRevoke += $s.Failed; if ($s.LastError) { $revokeErr = $s.LastError }; if ($s.Revoked -and $ownBefore -and -not [bool](& $readCur).InOwner) { $roleRemoved = $true } }
        # after a revoke - and before the user is dropped (consent none / another Support app) - its open sessions END
        if ($roleRemoved -or ($cur.Exists -and $p.Sql -contains "DROP USER [$($script:EpsSupportUser)];")) { & $kill; $killed = $true }
        foreach ($s in $p.Sql) { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query $s) }
        # gate 13: the grant SQL's 8-hour refusal (the backstop) turns this run's decision into READ - no admin claimed, the read-back
        # compares with read, exit 0
        $capRefused = { $p.Want = 'read'; $p.AdminUntil = $null; $p.Grant = $false; $p.Lines = @(@($p.Lines) | Where-Object { "$_" -notmatch ' is db_owner until ' }); $jit.Add('the 8-hour limit of this support grant is reached - Invardia support opens a new session if still needed'); $null }
        if ($p.Grant) {
            # scoped read F S2: the grant itself refuses a session past its 8 h (counted from its FIRST marker) - a plain line, exit 0
            # (review Q nit: the signed procedure's 51214 "the end must lie in the future" at the cap is the same cap)
            $isCap = { param($e) "$e" -match '8-hour limit of this support session is reached|must lie in the future' }   # 51203 / 51214 / review S: 51202 at the cap
            $ownGrant = { try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query (Get-EpsSupportJitGrantSql) -Parameters @{ until = $p.AdminUntil; grant = [guid]::NewGuid(); ticket = $(if ($ticket) { $ticket } else { $null }); by = $(if ($by) { $by } else { $null }); adopt = 0; session = $(if ($sessId -and $p.SessionCap) { $sessId } else { $null }); cap = $(if ($sessId -and $p.SessionCap) { $p.SessionCap } else { $null }); at = $NowUtc; level = $level })[0] }
                          catch { if (& $isCap $_.Exception.Message) { & $capRefused } else { throw } } }
            # 2.1.143 review B (4): 'unread' (one dropped read) is no proof the step is missing - the procedure is TRIED first; only a real
            # error from it falls back to the job's own grant, with its WARNING
            if ((Test-EpsSupportSignedGrantOn) -and $sgState -notin 'current', 'unread') {
                # 2.1.143: switched on, but the one-time step is not done (or not at this version) at this install - the job's own
                # grant, said as a WARNING; a consenting customer is never left without support (SECAUDIT-1a 4b)
                $jit.Add("WARNING: the signed grant is switched on, but its procedure is $(switch ($sgState) { 'older' { 'an older version' } 'missing' { 'not' } 'changed' { 'there but changed after the one-time step' } 'extra-signature' { 'there but carries a signature that does not belong on it' } default { 'not readable' } }) on this database - the job's own grant was used; $(if ($sgState -eq 'extra-signature') { 'that signature must be removed from eps.SupportJitGrant first (the one-time step alone does not repair this), then the one-time support-session step is run again' } else { 'the one-time support-session step is needed here' })")
                $g = & $ownGrant
            } elseif (Test-EpsSupportSignedGrantOn) {
                # (e) the procedure (no principal parameter; it reads the Support app and the session end from eps.SupportAccess)
                # the procedure trusts only eps.SupportAccess: this run's consent is written there first (by this job, the owner)
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ l = $level; a = $app } -Query 'UPDATE eps.SupportAccess SET Level = @l, AppId = @a WHERE Id = 1')
                # scoped read F N1: the session's labels go to the marker as the job's own grant writes them (the cap keys on them);
                # review Q nit: the plan's time (@AtUtc, within 300 s) is the procedure's clock for the 8-h check
                $g = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'EXEC eps.SupportJitGrant @UntilUtc = @until, @Ticket = @ticket, @OpenedBy = @by, @AtUtc = @at, @SessionId = @session, @OpenedUtc = @opened' -Parameters @{ until = $p.AdminUntil; session = $(if ($sessId -and $p.SessionCap) { $sessId } else { $null }); opened = $(if ($sessId -and $p.SessionCap) { $sessOpened } else { $null }); ticket = $(if ($ticket) { ConvertTo-EpsSupportJitText $ticket 40 } else { $null }); by = $(if ($by) { ConvertTo-EpsSupportJitText $by 120 } else { $null }); at = $NowUtc })[0] }
                     catch {
                         $em = "$($_.Exception.Message)"
                         if (& $isCap $em) { & $capRefused }
                         # review Q nit: a v1 procedure still deployed (it takes only @UntilUtc) = the job's own grant, with a warning - never exit 1
                         elseif ($em -match 'too many arguments|is not a parameter for procedure') { $jit.Add('WARNING: the signed grant procedure on this database is an older version - the job''s own grant was used; run the one-time support-session step again'); & $ownGrant }
                         elseif ($sgState -eq 'unread') { $jit.Add("WARNING: the signed grant is switched on, its procedure could not be read back this run and calling it failed ($((($em -split "`n")[0]).Trim())) - the job's own grant was used; the one-time support-session step is needed here if this stays"); & $ownGrant }
                         else { throw }
                     }
            } else { $g = & $ownGrant }
            if ($g -and "$($g.PreExisting)" -in '1', 'True') { $jit.Add('db_owner was held before this grant - recorded as pre-existing, never removed by it') }
        }
        & $pg 2
        # this job is a sweeper too: an expired marker (also one an earlier run could not close) is revoked here
        $ownBeforeSweep = [bool](& $readCur).InOwner
        $sRow = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'EXEC eps.SupportJitSweep @Source = N''support-job''')[0]
        $s = if ($sRow -and $sRow.PSObject.Properties['Found']) { @{ Found = [int]"0$($sRow.Found)"; Revoked = [int]"0$($sRow.Revoked)"; Failed = [int]"0$($sRow.Failed)"; LastError = "$($sRow.LastError)" } } else { @{ Found = 0; Revoked = 0; Failed = 0; LastError = '' } }
        # SECURITY-BASELINE-1 (2.1.89, a full SQL audit): the heartbeat sweeps too, and falls back to
        # what THIS job's sweep read, kept in eps.UplinkState 'support.jit' (the engine may only read that table). Only a row
        # with the procedure's state columns is kept; never fails the job
        Set-EpsSupportJitState -ConnectionString $ConnectionString -Row $sRow -NowUtc $NowUtc
        # SUPPORT-ACCESS-1 point 3 (review I): the sessions this job opened, kept for the heartbeat's SupportSessions (never fails the job)
        try {
            $ssRows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (20) AddedUtc, ExpiresUtc, ClosedUtc, SessionLevel, Reason, Ticket, OpenedBy, SessionId FROM eps.SupportJitMarker WHERE PreExisting = 0 AND AddedUtc >= DATEADD(DAY, -30, SYSUTCDATETIME()) ORDER BY AddedUtc DESC")
            $ssJ = ConvertTo-EpsSupportSessionsJson -Rows $ssRows
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = 'support.sessions'; v = $ssJ } -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);')
        } catch { }
        # SUPPORT-CLOSE-AUDIT-1 (2.1.139): every end of a support access is in the audit trail (never fails the job)
        # support fix a58693ac (2.1.140): the job's own $Log is passed as it is - a wrapper { & $Log } inside a function whose parameter is
        # also named $Log calls ITSELF (PowerShell finds $Log in the callee's scope first): call depth overflow, the job failed
        [void](Write-EpsSupportSessionEndAudit -ConnectionString $ConnectionString -Log $Log)
        $revoked += $s.Revoked; $failedRevoke += $s.Failed; if ($s.LastError) { $revokeErr = $s.LastError }
        if ($s.Revoked -and -not $killed -and $ownBeforeSweep -and -not [bool](& $readCur).InOwner) { & $kill; $killed = $true }   # N12: only after a role was removed
        if ($revoked -and $p.Want -ne 'none') { $jit.Add("$revoked just-in-time grant(s) closed") }
        if ($failedRevoke) { $jit.Add("$failedRevoke grant(s) could NOT be closed ($revokeErr) - every sweeper tries again") }
        & $pg 3
        $after = & $readCur
        & $pg 4
        # 4c: a db_owner no grant added (held before) is never removed - it does not fail the read-back of 'read'
        $preOwner = $after.InOwner -and -not $after.OpenAdded
        # 2.1.110: EXECUTE on eps.SupportPerfStats is read back too - held at troubleshoot / setup (once the schema has it), not at read
        $perfOk = [bool]$after.PerfView -eq [bool]((Test-EpsSupportLevelGetsPerfView $level) -and $after.PerfProc -ne $false)
        $ok = switch ($p.Want) {
            'none' { -not $after.Exists }
            'read' { $after.Exists -and $after.InRead -and (-not $after.InOwner -or $preOwner) -and $after.SecretsDenied -and -not $failedRevoke -and $perfOk }
            'admin' { $after.Exists -and $after.InRead -and $after.InOwner -and $after.SecretsDenied -and ($after.OpenMarkers -gt 0) -and $perfOk }
        }
        $allLines = @($p.Lines) + @($jit)
        $applied = "$($p.Want)$(if ($p.AdminUntil) { " until $($p.AdminUntil.ToString('u'))" }): $(if ($allLines.Count) { $allLines -join '; ' } else { 'no change' })"
        if ($applied.Length -gt 400) { $applied = $applied.Substring(0, 400) }
        $storeUntil = if ($p.Want -eq 'admin' -and $after.JitUntil) { $after.JitUntil } elseif ($p.Want -eq 'admin') { $p.AdminUntil } else { $null }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ l = $level; a = $(if ($app) { $app } else { $null }); u = $storeUntil; p = $applied; r = [bool]($after.Exists -and $after.InRead); o = [bool]($after.Exists -and $after.InOwner) } -Query @'
MERGE eps.SupportAccess AS t USING (SELECT 1 AS Id) AS s ON t.Id = s.Id
WHEN MATCHED THEN UPDATE SET Level = @l, AppId = @a, SessionUntil = @u, Applied = @p, ReadUser = @r, AdminNow = @o, CheckedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Id, Level, AppId, SessionUntil, Applied, ReadUser, AdminNow) VALUES (1, @l, @a, @u, @p, @r, @o);
'@ | Out-Null
        $changed = $p.Grant -or $revoked -or $failedRevoke -or $ad.Adopt -or ($p.Sql.Count -and @($p.Sql | Where-Object { $_ -notlike 'IF DATABASE_PRINCIPAL_ID*' -and $_ -notlike 'GRANT SELECT ON SCHEMA*' -and $script:EpsSupportDenySql -notcontains $_ }).Count)
        # an unchanged open grant (the same session, checked again every 5 minutes) is not audited again
        if ($p.Grant -and -not $revoked -and -not $ad.Adopt -and $cur.OpenAdded -and $cur.InOwner -and -not @($p.Sql | Where-Object { $_ -notlike 'IF DATABASE_PRINCIPAL_ID*' -and $_ -notlike 'GRANT SELECT ON SCHEMA*' -and $script:EpsSupportDenySql -notcontains $_ }).Count) { $changed = $false }
        if ($changed) {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.access.change' -Actor 'caj-eps-support (consent from Invardia)' -ActorSource 'job' -Target "DatabaseUser|$($script:EpsSupportUser)" `
                -Reason "framework SUPPORT ACCESS / SECAUDIT-1a 4c: level $level$(if ($c.Ok) { '' } else { ' (the last stored level)' })" -Outcome $(if ($ok) { 'ok' } else { 'error' }) -Before @{ exists = $cur.Exists; read = $cur.InRead; owner = $cur.InOwner; openGrants = $cur.OpenMarkers } -After @{ exists = $after.Exists; read = $after.InRead; owner = $after.InOwner; openGrants = $after.OpenMarkers; revoked = $revoked })
        }
        # gate gate2190a: a WARNING is always its own line - the applied summary is cut at 400 characters and must never swallow it
        foreach ($w in @($jit | Where-Object { "$_" -like 'WARNING*' })) { & $Log $w }
        & $Log "the signed grant procedure at this install: $sgState (the switch is $(if (Test-EpsSupportSignedGrantOn) { 'on' } else { 'off' }))"
        & $Log "applied: $applied; read back $(if ($ok) { 'ok' } else { 'NOT as wanted' })"
        return $(if ($ok) { 0 } else { 1 })
    } catch { if ($PassTransient -and (Test-EpsSqlTransientError $_)) { throw }; & $Log "failed: $($_.Exception.Message)"; return 1 }
}
