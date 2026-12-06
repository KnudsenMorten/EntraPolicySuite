# EntraPolicySuite -- the Invardia uplink (UPLINK-1; framework DOCS/REQUIREMENTS.md §8.4 Schema 2, §8.16, §8.17
# HEARTBEAT-FIELDS, §8.19 ALERT, SECAUDIT-1a). Owner 2026-11-01: "Yes, identified only" + "Install's Key Vault".
#
#   IDENTIFIED ONLY: EPS reports only with the per-install key Invardia issued. The key is the secret `uplink-key` in the
#   install's own Key Vault; only the engine identity may read THAT secret (Key Vault Secrets User on the secret). It is
#   read at send time, kept in memory, never logged, never stored, never in a job's env / config. No key = the uplink is
#   DISABLED: no call to Invardia at all (never anonymous, never the community code).
#
#   One cycle (the Uplink job, every 4 h from its own queue - not the tick, not a work job):
#     1. the heartbeat (liveness + the §8.17 fields EPS fills honestly; a field it cannot fill is omitted), due every 4 h;
#        an interval counts as sent only after a 2xx; a 4xx refusal is resent ONCE without the newer fields (§8.17);
#        the answer's support state (SECAUDIT-1a) is RECORDED and SHOWN - nothing is granted from it yet;
#     2. the alert records (Kind 'alert', §8.19) behind Uplink.Alerts.Enabled (default ON since 2.0.51: Invardia takes all six EPS alert ids,
#        2026-11-04 - OPEN-17) - one per AlertId per 24 h while open, at most 10 per cycle;
#     3. the run records of finished runs, one watermark per job, oldest first.
#   At most 20 POSTs per cycle, ~2.5 s apart; the cycle STOPS at the first non-ok answer; what was not sent is sent next
#   cycle (a watermark / an episode moves only after a 2xx). Never throws: a failure is ONE plain line.
#
# The rules of sync/_AitUplink.ps1 (redaction, the closed lists) are COPIED here on purpose (isolation beats DRY: sync/
# ships to every customer with no review step). Dot-source EPS-SqlStore, EPS-Graph (Get-EpsToken, $script:EpsHttp),
# EPS-Scheduler (Get-EpsSetting), EPS-Audit and EPS-Mail (Get-EpsEnvironmentName) first.

Set-StrictMode -Off

$script:EpsUplinkEndpoint   = 'https://invardia.com/api/uplink/v1/report'
$script:EpsUplinkProduct    = 'entrapolicysuite'
$script:EpsUplinkSecretName = 'uplink-key'
$script:EpsUplinkKvApi      = '7.4'
# framework §8.4 "The contract for every product" (Invardia 2026-11-05, UPLINK-BACKLOG): ~20 POSTs is a RATE guard (30 / min
# per client IP, shared behind a NAT), not a cap - rounds of 20, 2.5 s apart, >= 65 s between rounds, up to 5 rounds (100)
# per cycle, stopping at the first non-ok answer. One round per cycle left internal's run records ~43 h behind.
$script:EpsUplinkRoundPosts = 20
$script:EpsUplinkMaxRounds  = 5
$script:EpsUplinkRoundWaitMs = 65000
$script:EpsUplinkMaxPosts   = $script:EpsUplinkRoundPosts * $script:EpsUplinkMaxRounds
# §8.4 (4) UplinkBacklog on the heartbeat: ON since 2.0.80 - Invardia 2026-11-05 ~11:10Z: "DEPLOYED (f0f2403b, deploy
# 42014508678 success). Switch it on in your next release" (2.0.79 built it OFF until then)
$script:EpsUplinkSendBacklog = $true
$script:EpsUplinkPauseMs    = 2500
$script:EpsUplinkHeartbeatHours = 1       # a product constant, not a setting: owner 2026-10-10 "make it every 4 hr"; 2.1.89 hourly (the Uplink job's default schedule 'every 1h')
function Set-EpsUplinkHeartbeatSlotMirror {
    # 2.1.82 HEARTBEAT-CLOCK-1: the last regular heartbeat's time into eps.Setting 'uplink.heartbeat-slot' (the tick's
    # Test-EpsUplinkHeartbeatDue reads it). Never throws: a failed write leaves the schedule counting from the last start.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][datetime]$SlotUtc)
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = 'uplink.heartbeat-slot'; v = $SlotUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (support link)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Uplink', @v, N'engine (support link)');")
    } catch { }
}
$script:EpsUplinkAlertMax   = 10
$script:EpsUplinkAlertRepeatHours = 24
$script:EpsUplinkWorkerSilentMinutes = 60
$script:EpsUplinkFirstRunsHours = 24      # a job without a watermark: its runs of the last 24 h (no history dump)
$script:EpsRunWarningCodes = [ordered]@{ 'eps-src-0101' = 'no-data-source'; 'eps-rule-0101' = 'query-defect'; 'eps-rule-0102' = 'no-data-source'; 'eps-src-0102' = 'no-data-source'; 'eps-src-0103' = 'permission'; 'eps-rule-0103' = 'query-defect' }   # TRUST-1 point 3: code -> CauseClass (framework closed list); the catalogue is internal/errors/errors.json
$script:EpsHungErrorCode = 'eps-run-0103'    # ROLL-HUNG-1 (2.1.60): a hung execution the update stopped (internal/errors/errors.json)
$script:EpsStallErrorCode = 'eps-run-0101'   # STALL-1: the run-stalled code in internal/errors/errors.json (handed over, never shipped) (Invardia 2026-11-10, prefix eps-)
$script:EpsUplinkSleep ={ param([int]$Ms) if ($Ms -gt 0) { Start-Sleep -Milliseconds $Ms } }   # a test counts the pauses

# ---- the closed lists (Invardia packages/core/src/uplink.ts + heartbeatstate.ts; framework §8.17 / §8.19) ----
$script:EpsUplinkLists = @{
    Kind            = @('heartbeat', 'run', 'alert')
    Outcome         = @('ok', 'warning', 'failed')
    Edition         = @('community', 'pro', 'trial')
    Hosting         = @('container', 'vm', 'arc')
    RuntimeIdentity = @('mi-container', 'mi-vm', 'mi-arc', 'spn-certificate', 'spn-secret')
    FixKind         = @('customer-config', 'product-defect')
    ErrorClass      = @('held-guard', 'partly-failed', 'queue-start-timeout', 'run-limit', 'permission', 'throttled', 'sql', 'timeout', 'upstream-error', 'unclassified', 'repeat-failure', 'run-stalled', 'force-cancelled')
    JobResult       = @('succeeded', 'failed', 'stopped', 'running')
    UpdaterResult   = @('succeeded', 'failed', 'nothing-to-do')
    MailJob         = @('present', 'missing')
    MailMode = @('graph', 'smtp')   # 2.1.74 (Invardia 2026-11-26, soft): sharedMailbox goes as graph
    MailErrorCode = @('denied', 'not-found', 'throttled', 'server', 'auth', 'network', 'other')   # 2.1.74, soft
    MailRestriction = @('verified', 'pending', 'not-verified', 'failed')   # 'pending': ONE-SENDER-1 D on the wire (Invardia 4bf16e37, 2026-11-26)
    SignInLayer     = @('signin-front', 'easyauth', 'none')
    # gaps (a) / (b) of the deterministic-failure lesson (Invardia 2026-11-08): eps.job.repeat-failure, eps.uplink.refused -
    # the same words must be in Invardia's ALERT_CATALOG.entrapolicysuite (packages/core/src/uplinkalert.ts)
    AlertId         = @('eps.tamper.foreign-change', 'eps.tamper.high', 'eps.ca.drift', 'eps.ca.policy-deleted', 'eps.ca.breakglass-exclusion-missing', 'eps.worker.silent', 'eps.job.repeat-failure', 'eps.uplink.refused', 'eps.update.stopped', 'eps.update.blocked')   # eps.update.blocked: STALE-RUN-1 (2.1.89, in Invardia's catalogue)
    Severity        = @('critical', 'warning')
    Area            = @('tamper', 'ca', 'worker', 'job', 'uplink', 'update')
    AlertJob        = @('tampermonitor', 'caanalyzer', 'tick', 'usertagging', 'devicetagging', 'identityreport', 'namedlocations', 'capolicyanalyzer', 'config', 'update', 'backup', 'caoptions', 'supportread', 'supportaccess', 'dbinit', 'engine', 'uplink')
    MeasuredKey     = @('events', 'high', 'policies', 'accounts', 'minutesSilent', 'runs', 'records', 'minutesWaited')
    SetupState      = @('ok', 'missing', 'n/a', 'unknown')       # FLEET-STEPS (owner 2026-11-03 via Invardia, the field shared by SI, PIM and EPS)
    SetupHow        = @('updater', 'support-app', 'customer')
    EndpointKind    = @('webapp', 'api')                         # DELIVERY-CONTRACT A (framework §0.1 / §8.9): every address a person or Invardia opens
    LongRunState    = @('ok', 'long', 'stuck', 'stalled')        # STALL-1 (framework 8.18): stalled = no progress / > 2x, caught
    LongRunAction   = @('none', 'cancel-update-restart', 'cancel-restart')   # cancel-restart: stopped and started once more
}
# the fields each kind may carry - anything else is dropped before the send (Invardia refuses a whole record on one)
$script:EpsUplinkEnvelope = @('Schema', 'Kind', 'Product', 'Version', 'Edition', 'Hosting', 'RuntimeIdentity', 'ClaimedTenantId', 'LastSeenUtc')
$script:EpsUplinkFields = @{
    heartbeat = $script:EpsUplinkEnvelope + @('Ring', 'Outcome', 'Counts', 'EnvironmentName', 'Jobs', 'Update', 'Mail', 'SignIn', 'Database', 'SetupSteps', 'Endpoints', 'Pipeline', 'SupportAccess', 'SupportSqlAccess', 'SupportLevels', 'SupportSessions', 'BuildPool', 'UplinkBacklog', 'LicenceState', 'LicenceId', 'docsVersion', 'Worker', 'OptionalComponents', 'LicenceUsage', 'LastRun', 'Published', 'Sizing', 'Collections')
    # TRANSIENT-RETRY-1 (2.1.46): 'Retry' - Invardia's contract accepts it since 2026-11-15 (2d6b8a8c, invardia.com
    # 1.0.1093; server-first: an unknown key would refuse the whole record)
    # RUN-MONITOR-STALE-1 (2.1.47): 'EndedUtc' - accepted since 2026-11-15 (07a001b4, invardia.com 1.0.1094)
    run      = $script:EpsUplinkEnvelope + @('Job', 'Outcome', 'DurationMs', 'FailedStep', 'ErrorClass', 'FixKind', 'ErrorText', 'Counts', 'Reports', 'Retry', 'EndedUtc')
    # an alert carries Invardia's ALERT_FIELDS only (packages/core/src/uplinkalert.ts): NOT Hosting / RuntimeIdentity - a record with
    # them was refused 422 (internal, 2026-11-03 06:51, eps.tamper.foreign-change) and retried every run
    alert     = @($script:EpsUplinkEnvelope | Where-Object { $_ -notin 'Hosting', 'RuntimeIdentity' }) + @('AlertId', 'Severity', 'Measured', 'FirstSeenUtc', 'Count', 'Area', 'Job', 'ActionText', 'Link')
}
# the heartbeat fields newer than the liveness record (§8.17): left out on the one resend after a 4xx refusal
$script:EpsUplinkNewHeartbeatFields = @('EnvironmentName', 'Jobs', 'Update', 'Mail', 'SignIn', 'Database', 'SetupSteps', 'Endpoints', 'Pipeline', 'SupportAccess', 'SupportSqlAccess', 'SupportLevels', 'SupportSessions', 'BuildPool', 'UplinkBacklog', 'LicenceState', 'LicenceId', 'docsVersion', 'Worker', 'OptionalComponents', 'LicenceUsage', 'LastRun', 'Published', 'Sizing', 'Collections')
# 2.1.76 (framework RIGHTS-LIVE-1 point 4 + the users-in-scope cap; Invardia live f4b054bc 2026-11-26): OptionalComponents
# [{ key, state: off | report-only | on }] (max 20, unique keys) and LicenceUsage { usersInScope, cap, percent, state,
# countedUtc } - a CLOSED block (an unknown key drops it whole). Identified PRO heartbeats only: never on Community.
$script:EpsUplinkOptionalStates = @('off', 'report-only', 'on')
$script:EpsUplinkUsageStates = @('none', 'ok', 'warn', 'at', 'over')

function ConvertTo-EpsUplinkOptionalComponents {
    # PURE. The Optional components page's rows -> [{ key; state }]: only on / off (a component EPS cannot read - 'not
    # readable' - is left out, never guessed), each key once, at most 20; $null when none
    param($Rows)
    $seen = @{}
    $o = @(@(foreach ($r in @($Rows)) {
        $k = "$($r.key)"; $st = "$($r.state)"
        if ($k -cnotmatch '^[a-zA-Z][a-zA-Z0-9._-]{0,39}$' -or $st -notin $script:EpsUplinkOptionalStates -or $seen[$k]) { continue }
        $seen[$k] = $true; [ordered]@{ key = $k; state = $st }
    }) | Select-Object -First 20)
    if ($o.Count) { , $o } else { $null }
}

# 2.1.76 TELEMETRY-SAME-1 (owner 2026-11-26 "same with install telemetry" / "must be consistent"; mapping decided by Invardia
# 2026-11-26): SI's LastRun + Published. EPS's data collection is the identity report: LastRun = the last FINISHED
# IdentityReport run (one step, eps-identityreport); Published = the newest COMPLETE (Succeeded) one - what customers see
# (collectionId = its start in unix seconds; no copy step, so no copiedUtc). Every EPS heartbeat.
function ConvertTo-EpsUplinkLastRun {
    # PURE. The last finished IdentityReport eps.Run row (RunId, StartedAtUtc, EndedAtUtc, Status, Manual) -> LastRun; $null
    param($Row)
    if (-not $Row -or $Row.StartedAtUtc -is [DBNull] -or $Row.EndedAtUtc -is [DBNull] -or -not $Row.StartedAtUtc -or -not $Row.EndedAtUtc) { return $null }
    $res = switch ("$($Row.Status)") { 'Succeeded' { 'complete' } 'PartlyFailed' { 'partial' } 'Failed' { 'failed' } 'Held' { 'cancelled' } 'Cancelled' { 'cancelled' } default { $null } }
    if (-not $res) { return $null }
    $st = ([datetime]$Row.StartedAtUtc); $en = ([datetime]$Row.EndedAtUtc)
    $sec = [int][math]::Max(0, [math]::Min(2147483646, [math]::Round(($en - $st).TotalSeconds)))
    $stepRes = switch ($res) { 'complete' { 'ok' } 'partial' { 'failed' } 'failed' { 'failed' } 'cancelled' { 'cancelled' } }
    $id = "$($Row.RunId)"
    $o = [ordered]@{}
    if ($id -match '^[A-Za-z0-9._:-]{1,80}$') { $o.runId = $id.ToLowerInvariant() }
    $o.kind = if ("$($Row.Manual)" -eq '1') { 'manual' } else { 'scheduled' }
    $o.startedUtc = ConvertTo-EpsUplinkIso $st; $o.endedUtc = ConvertTo-EpsUplinkIso $en; $o.totalSec = $sec; $o.result = $res; $o.collectionUtc = ConvertTo-EpsUplinkIso $st
    # 2.1.89 (FLEET-TELEMETRY-1, heartbeat contract LastRun.version): the product version the run ran on - the identity
    # report job writes it into its own SummaryJson ($.Version); a run from before 2.1.89 has none and the key is left out
    $ver = if ($Row.PSObject.Properties['Version'] -or ($Row -is [System.Collections.IDictionary] -and $Row.Contains('Version'))) { $Row.Version } else { $null }
    # 2.1.90 (Invardia 2026-12-05, TELEMETRY-SAME-1 / PERF-REGRESS-1: "a run record without a version sends null"): the
    # key is always sent - null for a run from before 2.1.89 or a bad value, never the version installed afterwards
    $o.version = if ($null -ne $ver -and $ver -isnot [DBNull] -and "$ver".Trim() -match '^\d+\.\d+\.\d+(\.\d+)?$') { "$ver".Trim() } else { $null }
    $o.steps = @([ordered]@{ step = 'eps-identityreport'; startedUtc = (ConvertTo-EpsUplinkIso $st); sec = $sec; result = $stepRes })
    $o
}

function ConvertTo-EpsUplinkPublished {
    # PURE. The newest COMPLETE IdentityReport run (StartedAtUtc, EndedAtUtc) -> Published { collectionId, collectionUtc,
    # publishedUtc, newestCompleteUtc }; $null when none completed yet (not sent = nothing published yet)
    param($Row)
    if (-not $Row -or $Row.StartedAtUtc -is [DBNull] -or $Row.EndedAtUtc -is [DBNull] -or -not $Row.StartedAtUtc -or -not $Row.EndedAtUtc) { return $null }
    $st = [datetime]::SpecifyKind([datetime]$Row.StartedAtUtc, [DateTimeKind]::Utc); $en = [datetime]$Row.EndedAtUtc
    [ordered]@{ collectionId = [int]([DateTimeOffset]$st).ToUnixTimeSeconds(); collectionUtc = (ConvertTo-EpsUplinkIso $st); publishedUtc = (ConvertTo-EpsUplinkIso $en); newestCompleteUtc = (ConvertTo-EpsUplinkIso $en) }
}

function ConvertTo-EpsUplinkCollections {
    <#
      PURE. TELEMETRY-SAME-1 (2.1.92; framework §8.17 HEARTBEAT-FIELDS): Collections for EPS's ONE collection, the identity
      report - kind 'identity' (the framework's closed list). -Latest: the newest IdentityReport eps.Run row (StartedAtUtc,
      EndedAtUtc, Status), 'none' = no run recorded, $null / $false = not read; -Complete: the newest Succeeded one (its end =
      lastCompleteUtc). state: running (no end yet) | complete (Succeeded) | partial (PartlyFailed / Held / Cancelled) |
      failed | never (no run). expected / collected / note: null (EPS has no per-kind counts or note). Not read = $null.
    #>
    param($Latest, $Complete)
    if ($null -eq $Latest -or $Latest -is [bool]) { return $null }
    $lc = if ($Complete -and $Complete.EndedAtUtc -isnot [DBNull] -and $Complete.EndedAtUtc) { ConvertTo-EpsUplinkIso ([datetime]::SpecifyKind([datetime]$Complete.EndedAtUtc, [DateTimeKind]::Utc)) } else { $null }
    if ("$Latest" -eq 'none') { $state = 'never'; $la = $null }
    else {
        $la = if ($Latest.StartedAtUtc -isnot [DBNull] -and $Latest.StartedAtUtc) { ConvertTo-EpsUplinkIso ([datetime]::SpecifyKind([datetime]$Latest.StartedAtUtc, [DateTimeKind]::Utc)) } else { $null }
        $ended = $Latest.EndedAtUtc -isnot [DBNull] -and $Latest.EndedAtUtc
        $state = if ("$($Latest.Status)" -eq 'Running' -or -not $ended) { 'running' } else {
            switch ("$($Latest.Status)") { 'Succeeded' { 'complete' } 'PartlyFailed' { 'partial' } 'Held' { 'partial' } 'Cancelled' { 'partial' } 'Failed' { 'failed' } default { 'failed' } } }
    }
    , @([ordered]@{ kind = 'identity'; state = $state; lastCompleteUtc = $lc; lastAttemptUtc = $la; expected = $null; collected = $null; note = $null })
}

function ConvertTo-EpsUplinkLicenceUsage {
    # PURE. Get-EpsLicenceUsage + the count's time -> exactly { usersInScope, cap, percent, state, countedUtc } (never
    # edition / editionText / message - the block is closed); $null when nothing is known
    param($Usage, $CountedUtc)
    if (-not $Usage) { return $null }
    $n = { param($v, $max) if ($null -ne $v -and "$v" -match '^\d+$' -and [int64]"$v" -le $max) { [int]"$v" } else { $null } }
    $st = "$($Usage.state)"; if ($st -notin $script:EpsUplinkUsageStates) { $st = 'none' }
    $cnt = & $n $Usage.count 10000000; $cap = & $n $Usage.cap 10000000; if ($cap -eq 0) { $cap = $null }
    [ordered]@{ usersInScope = $cnt; cap = $cap; percent = $(if ($null -ne $cnt -and $null -ne $cap) { & $n $Usage.percent 100000 } else { $null })
                state = $st; countedUtc = $(if ($CountedUtc) { ConvertTo-EpsUplinkIso $CountedUtc } else { $null }) }
}
# DOCS-FRESH (framework ALIGN-AUTO-ALL item 3, Invardia 2026-11-15): the version the shipped docs/REQUIREMENTS.md §0 names
# live, on its "Live version:" line. The packages leave docs/ out, so engine/docs-version.txt carries it; the release
# refuses to tag unless that file, the §0 line and VERSION are the same version. No file / not a version = left out.
$script:EpsDocsVersionFile = Join-Path (Split-Path $PSScriptRoot -Parent) 'docs-version.txt'
function Get-EpsDocsVersion {
    param([string]$Path = $script:EpsDocsVersionFile)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    $v = try { ([IO.File]::ReadAllText($Path)).Trim() } catch { '' }
    if ($v -match '^\d+\.\d+\.\d+(\.\d+)?$') { $v } else { $null }
}

function Test-EpsUplinkVersionUnreported {
    <#
      PURE. UPLINK-SLOT-1 (framework §8.4, 2.1.48): does the install run a version its last SENT heartbeat did not report?
      -State = eps.UplinkState ('heartbeat' = when the last one went, 'heartbeat.version' = the version it carried). False
      when no heartbeat was ever sent (no key yet: nothing to hurry) or the version is not one.
    #>
    param([hashtable]$State = @{}, [string]$Version)
    if ("$Version" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or -not "$($State['heartbeat'])") { return $false }
    "$($State['heartbeat.version'])" -ne "$Version"
}

function Get-EpsUplinkLists { $script:EpsUplinkLists }
function Get-EpsUplinkAllowedFields { param([Parameter(Mandatory)][string]$Kind) @($script:EpsUplinkFields[$Kind]) }

function Select-EpsUplinkEnum {
    # PURE. The value if it is in the closed list (case-insensitive, returned lower-case), else $null: never sent.
    param($Value, [Parameter(Mandatory)][string]$List)
    $v = "$Value".Trim()
    if (-not $v) { return $null }
    foreach ($x in $script:EpsUplinkLists[$List]) { if ($x -eq $v) { return $x } }
    $null
}

function ConvertTo-EpsUplinkRedacted {
    <# PURE. Secrets out of free text (the rules of sync/_AitUplink.ps1 ConvertTo-AitUplinkRedacted, copied) PLUS what
       names a person or an object: mail addresses / UPNs, GUIDs, quoted text, SIDs - the uplink carries numbers, not who.
       -Key: the install key, removed wherever it appears. -Max: the length kept. #>
    param([AllowNull()][string]$Text, [AllowNull()][string]$Key, [int]$Max = 500)
    $t = "$Text"
    if (-not $t) { return '' }
    if ("$Key".Trim().Length -ge 6) { $t = $t.Replace("$Key".Trim(), '[install-key]') }
    $t = [regex]::Replace($t, 'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*', '[jwt]')
    $t = [regex]::Replace($t, '(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]{10,}', '$1 [redacted]')
    $t = [regex]::Replace($t, '(?i)\b(client_secret|password|pwd|secret|apikey|api_key|accountkey|sharedaccesskey)\s*[=:]\s*("[^"]*"|''[^'']*''|[^\s;&,]+)', '$1=[redacted]')
    $t = [regex]::Replace($t, '(?i)([?&](sig|se|sv|sp|skoid|sktid)=)[^&\s]+', '$1[redacted]')
    $t = [regex]::Replace($t, '-----BEGIN [A-Z ]+-----[\s\S]*?-----END [A-Z ]+-----', '[pem]')
    $t = [regex]::Replace($t, 'inv-[A-Za-z0-9_-]{20,}', '[install-key]')
    $t = [regex]::Replace($t, '(?i)\bX-Ait-Uplink-Code\s*[:=]\s*\S+', 'X-Ait-Uplink-Code: [install-key]')
    # who / what: never sent
    $t = [regex]::Replace($t, '[A-Za-z0-9._%+''-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '[name]')
    $t = [regex]::Replace($t, '(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', '[id]')
    $t = [regex]::Replace($t, '\bS-1-5-[0-9-]{6,}\b', '[sid]')
    $t = [regex]::Replace($t, '"[^"\r\n]{1,200}"|''[^''\r\n]{1,200}''', '[text]')
    $t = [regex]::Replace($t, '[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f<>]', ' ')
    $t = $t.Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) }
    $t
}

function ConvertTo-EpsUplinkIso {
    # PURE. A time as ISO-8601 UTC ('2026-11-01T10:00:00Z'), or $null
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    try {
        $d = if ($Value -is [datetime]) { $Value } else { [datetime]::Parse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) }
        if ($d.Kind -eq 'Local') { $d = $d.ToUniversalTime() }
        [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    } catch { $null }
}

function Get-EpsUplinkJobId {
    # PURE. 'UserTagging' -> 'eps-usertagging' (stable, lower-case, the server's id shape). The scheduler ('Tick') reports
    # as eps-engine - the role word of framework §5.5 (Invardia 2026-11-07, SUP-2026-00438: "tick" is a word the owner
    # rejected; these labels reach his tickets). Azure job names at old installs are not touched.
    param([Parameter(Mandatory)][string]$Job)
    $s = ($Job.Trim().ToLowerInvariant() -replace '[^a-z0-9-]', '-').Trim('-')
    if ($s -eq 'tick') { $s = 'engine' }
    if ($s.Length -gt 56) { $s = $s.Substring(0, 56) }
    "eps-$s"
}

function Limit-EpsUplinkCounts {
    # PURE. Counts: safe camelCase keys, whole numbers >= 0, AT MOST 40 keys (more refuses the whole record) - kept in
    # the caller's priority order; a key whose value is unknown ($null) is OMITTED, never sent as 0.
    param([System.Collections.IDictionary]$Counts, [int]$Max = 40)
    $o = [ordered]@{}
    if (-not $Counts) { return $o }
    foreach ($k in @($Counts.Keys)) {
        if ($o.Count -ge $Max) { break }
        if ("$k" -cnotmatch '^[a-z][A-Za-z0-9]{0,30}$') { continue }
        $v = $Counts[$k]; if ($null -eq $v -or $v -is [DBNull]) { continue }
        $n = 0.0; if (-not [double]::TryParse("$v", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -or $n -lt 0 -or [double]::IsNaN($n)) { continue }
        $o["$k"] = [int64][math]::Floor($n)
    }
    $o
}

function Get-EpsUplinkVaultName {
    # The install's Key Vault: EPS_KEY_VAULT (set by the install on the Uplink job), else the install's own name rule
    # (kv-eps-<suffix of subscription + resource group>, as Get-EpsInstallNames) - a job made before 2.0.16 has no env.
    $v = "$env:EPS_KEY_VAULT".Trim()
    if ($v) { return $v }
    if (-not $env:EPS_SUBSCRIPTION_ID -or -not $env:EPS_RESOURCE_GROUP) { return '' }
    $h = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$($env:EPS_SUBSCRIPTION_ID)|$($env:EPS_RESOURCE_GROUP)".ToLowerInvariant()))
    "kv-eps-$(-join ($h[0..3] | ForEach-Object { $_.ToString('x2') }))"
}

function Get-EpsUplinkKey {
    <#
      The per-install key from the install's Key Vault: GET https://<vault>.vault.azure.net/secrets/uplink-key with the
      ENGINE identity's Key Vault token - that one secret, nothing else in the vault. Never throws, never logs the value.
      @{ Key ('' = none); Reason }: 404 / 403 = no key (Invardia has not written it, or the engine was not granted it) ->
      the uplink stays disabled.
    #>
    param([string]$VaultName = (Get-EpsUplinkVaultName))
    if ($VaultName -notmatch '^[A-Za-z0-9-]{3,24}$') { return @{ Key = ''; Reason = 'the install''s Key Vault is not known to this job' } }
    $uri = "https://$($VaultName.ToLowerInvariant()).vault.azure.net/secrets/$($script:EpsUplinkSecretName)?api-version=$($script:EpsUplinkKvApi)"
    try {
        $tok = Get-EpsToken -Resource 'https://vault.azure.net'
        $r = & $script:EpsHttp 'GET' $uri @{ Authorization = "Bearer $tok" } $null
    } catch { return @{ Key = ''; Reason = "the Key Vault could not be read: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Max 200)" } }
    if ($r.Status -eq 404) { return @{ Key = ''; Reason = "no Invardia key: the secret $($script:EpsUplinkSecretName) is not in the install's Key Vault" } }
    if ($r.Status -in 401, 403) { return @{ Key = ''; Reason = "no Invardia key: the engine may not read $($script:EpsUplinkSecretName) (HTTP $($r.Status)) - run the install again once the key is there" } }
    if ($r.Status -ge 300) { return @{ Key = ''; Reason = "the Key Vault answered HTTP $($r.Status)" } }
    $k = try { "$(($r.Body | ConvertFrom-Json).value)".Trim() } catch { '' }
    if ($k.Length -lt 10 -or $k.Length -gt 500 -or $k -match '[\s\u0000-\u001f]') { return @{ Key = ''; Reason = "the secret $($script:EpsUplinkSecretName) is not a key" } }
    @{ Key = $k; Reason = 'the install key' }
}

function New-EpsUplinkEnvelope {
    # PURE. Schema 2, identified: the fields every record carries
    param([Parameter(Mandatory)][string]$Kind, [string]$Version, [string]$TenantId, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Ring = $env:EPS_RING)
    $o = [ordered]@{ Schema = 2; Kind = (Select-EpsUplinkEnum $Kind 'Kind'); Product = $script:EpsUplinkProduct }
    if ("$Version" -match '^[0-9A-Za-z.+-]{1,50}$') { $o.Version = "$Version" }
    # TEL-01 (framework §8.4 / §8.17): the update ring as an INTEGER 0-10 - left out when the install has none (never null
    # or text: Invardia refuses the whole report). Only the heartbeat carries it (Select-EpsUplinkRecord drops it elsewhere).
    if ("$Ring".Trim() -match '^([0-9]|10)$') { $o.Ring = [int]"$Ring".Trim() }
    # INSTALL-PRO (2.0.86): the edition from the VERIFIED licence (Get-EpsLicenceUplinkFields, read once per cycle) -
    # community without one; the heartbeat also carries LicenceState + LicenceId (Select-EpsUplinkRecord keeps them there only)
    $lf = $script:EpsUplinkLicenceFields
    $o.Edition = if ($lf -and $lf.Edition) { Select-EpsUplinkEnum $lf.Edition 'Edition' } else { 'community' }
    $o.Hosting = 'container'
    $o.RuntimeIdentity = 'mi-container'
    if ("$TenantId" -match '^[0-9a-fA-F-]{36}$') { $o.ClaimedTenantId = "$TenantId".ToLowerInvariant() }
    $o.LastSeenUtc = ConvertTo-EpsUplinkIso $NowUtc
    if ($lf -and $lf.LicenceState) { $o.LicenceState = "$($lf.LicenceState)" }
    if ($lf -and $lf.LicenceId) { $o.LicenceId = "$($lf.LicenceId)" }
    $o
}

function Select-EpsUplinkRecord {
    # PURE. Only the fields the kind may carry, none empty - the last gate before a record leaves the install
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Record)
    $allowed = @($script:EpsUplinkFields["$($Record.Kind)"])
    $o = [ordered]@{}
    foreach ($k in @($Record.Keys)) {
        if ($allowed -cnotcontains $k) { continue }
        $v = $Record[$k]
        # PSBase.Count = the number of entries: a plain .Count reads a KEY named 'count' first (BuildPool { count: 0 } was
        # taken for an empty dictionary and dropped - found by Test-EpsUplink 2026-11-05)
        if ($null -eq $v -or ($v -is [string] -and -not $v) -or ($v -is [System.Collections.IDictionary] -and -not $v.PSBase.Count)) { continue }
        $o[$k] = $v
    }
    $o
}

# ---------------------------------------------------------------------------------------------------- the heartbeat
function ConvertFrom-EpsUplinkBuildPool {
    <#
      PURE. The stored build-pool fact (eps.UplinkState 'buildpool', JSON) -> [ordered]@{ tier; count; building; checkedUtc }
      exactly, or $null (empty / not JSON / not this shape = the field is left out). Read with System.Text.Json, which keeps
      the time as the text it is (ConvertFrom-Json would turn it into a DateTime).
    #>
    param([AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim()) { return $null }
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse("$Text")
        try {
            $r = $doc.RootElement
            $tier = $r.GetProperty('tier').GetString(); $count = $r.GetProperty('count').GetInt32()
            $building = $r.GetProperty('building').GetBoolean(); $at = $r.GetProperty('checkedUtc').GetString()
        } finally { $doc.Dispose() }
        if ("$tier" -notmatch '^[A-Za-z0-9]{1,10}$' -or $count -lt 0 -or $count -gt 100 -or "$at" -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $null }
        return [ordered]@{ tier = "$tier"; count = [int]$count; building = [bool]$building; checkedUtc = "$at" }
    } catch { return $null }
}

function ConvertFrom-EpsUplinkRevisions {
    <#
      PURE. SEC-PATCH-PIPELINE-1 point 6: the stored revision read-back (eps.UplinkState 'update.revisions', JSON written by
      the update job) -> Invardia's soft Update.revisions EXACTLY: { single: bool; activeRevisions: int (the highest on any
      one app); apps: int; readUtc: ISO UTC } - nothing else, no names. Any part missing or not in its type = $null (the
      field is left out, never a guess). Read with System.Text.Json.
    #>
    param([AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim()) { return $null }
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse("$Text")
        try {
            $r = $doc.RootElement
            if ($r.ValueKind -ne 'Object') { return $null }
            $v = [System.Text.Json.JsonElement]::new()
            if (-not $r.TryGetProperty('single', [ref]$v) -or $v.ValueKind -notin 'True', 'False') { return $null }; $single = $v.GetBoolean()
            $ar = 0; if (-not $r.TryGetProperty('activeRevisions', [ref]$v) -or $v.ValueKind -ne 'Number' -or -not $v.TryGetInt32([ref]$ar) -or $ar -lt 0 -or $ar -gt 1000) { return $null }
            $ap = 0; if (-not $r.TryGetProperty('apps', [ref]$v) -or $v.ValueKind -ne 'Number' -or -not $v.TryGetInt32([ref]$ap) -or $ap -lt 0 -or $ap -gt 1000) { return $null }
            if (-not $r.TryGetProperty('readUtc', [ref]$v) -or $v.ValueKind -ne 'String' -or $v.GetString() -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $null }
            return [ordered]@{ single = $single; activeRevisions = $ar; apps = $ap; readUtc = $v.GetString() }
        } finally { $doc.Dispose() }
    } catch { return $null }
}

function ConvertFrom-EpsUplinkRingCheck {
    <# PURE. RING-AUTHORITY-1 (2.1.83): eps.Setting 'update-head-check' (the update job's JSON) -> @{ Ring (0-3); Source
       ('record' | 'own' | '' for a row from before 2.1.83) } or $null when absent / unreadable / no 0-3 ring. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not "$Text".Trim()) { return $null }
    $j = try { "$Text" | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ("$($j.ring)" -notmatch '^[0-3]$') { return $null }
    @{ Ring = [int]"$($j.ring)"; Source = $(if ("$($j.ringSource)" -in 'record', 'own') { "$($j.ringSource)" } else { '' }) }
}

function ConvertFrom-EpsUplinkImagePrune {
    <#
      PURE. TELEMETRY-SAME-1 / IMAGE-PRUNE CONTRACT point 5 (2.1.92): the stored last clean-up (eps.UplinkState
      'update.imagePrune', written by the update job - Save-EpsImagePruneState) -> Invardia's Update.imagePrune EXACTLY these
      keys (as PIM's ConvertTo-PimUplinkImagePrune): { done: bool; deleted: int; atUtc: ISO UTC; version; repos: [ { repo;
      before; kept; children; deleted; left; failed } ] } - a repo with a count that is not a whole number >= 0 is left out,
      at most 20 repos; no time, no version or no deleted count = $null (the field is left out, never a guessed record).
    #>
    param([AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim().StartsWith('{')) { return $null }
    $v = try { $Text | ConvertFrom-Json } catch { $null }
    if (-not $v) { return $null }
    $at = if ($v.atUtc -is [datetime]) { $v.atUtc.ToUniversalTime() } else { ConvertFrom-EpsUplinkTime "$($v.atUtc)" }
    if (-not $at) { return $null }
    $ver = "$($v.version)".Trim()
    if ($ver -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return $null }
    $num = { param($x) $i = 0L; if ($null -eq $x -or -not [long]::TryParse("$x", [ref]$i) -or $i -lt 0 -or $i -gt [int]::MaxValue) { $null } else { [int]$i } }
    $del = & $num $v.deleted; if ($null -eq $del) { return $null }
    $repos = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($v.repos)) {
        if ($null -eq $r -or $repos.Count -ge 20) { continue }
        $name = "$($r.repo)".Trim().ToLowerInvariant()
        if ($name -notmatch '^[a-z0-9._/-]{1,80}$') { continue }
        $vals = [ordered]@{ before = (& $num $r.before); kept = (& $num $r.kept); children = (& $num $r.children); deleted = (& $num $r.deleted); left = (& $num $r.left); failed = (& $num $r.failed) }
        if (@($vals.Values | Where-Object { $null -eq $_ }).Count) { continue }
        $it = [ordered]@{ repo = $name }; foreach ($k in $vals.Keys) { $it[$k] = $vals[$k] }
        $repos.Add($it)
    }
    [ordered]@{ done = ($v.done -eq $true); deleted = $del; atUtc = (ConvertTo-EpsUplinkIso $at); version = $ver; repos = @($repos) }
}

function ConvertFrom-EpsUplinkRunningImages {
    <#
      PURE. SEC-LANE-1 point 9: the stored running images (eps.UplinkState 'update.runningImages', JSON written by the update
      job) -> Invardia's Update.runningImages items EXACTLY in its closed shape (component req; repo; digest sha256:<64 hex>;
      dotnet a version; readUtc) - a part that does not fit is left out of its item, an item without a component is left out,
      at most 40, one per component; nothing readable = $null (the field is left out). Read with System.Text.Json (the time
      stays the text it is).
    #>
    param([AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim()) { return $null }
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse("$Text")
        try {
            if ($doc.RootElement.ValueKind -ne 'Array') { return $null }
            $out = [System.Collections.Generic.List[object]]::new(); $seen = @{}
            foreach ($e in $doc.RootElement.EnumerateArray()) {
                if ($out.Count -ge 40 -or $e.ValueKind -ne 'Object') { continue }
                $get = { param($k) $v = [System.Text.Json.JsonElement]::new(); if ($e.TryGetProperty($k, [ref]$v) -and $v.ValueKind -eq 'String') { $v.GetString() } else { '' } }
                $c = & $get 'component'
                if ($c -cnotmatch '^[a-z0-9][a-z0-9._-]{0,79}$' -or $seen.ContainsKey($c)) { continue }
                $seen[$c] = $true
                $it = [ordered]@{ component = $c }
                $r = & $get 'repo'; if ($r -cmatch '^[a-z0-9][a-z0-9._/-]{0,79}$') { $it.repo = $r }
                $d = & $get 'digest'; if ($d -cmatch '^sha256:[0-9a-f]{64}$') { $it.digest = $d }
                $dn = & $get 'dotnet'; if ($dn -match '^\d+\.\d+\.\d+$') { $it.dotnet = $dn }
                $at = & $get 'readUtc'; if ($at -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { $it.readUtc = $at }
                $out.Add($it)
            }
            if (-not $out.Count) { return $null }
            return @($out)
        } finally { $doc.Dispose() }
    } catch { return $null }
}

function ConvertTo-EpsUplinkUpdateWaited {
    <#
      PURE. The update run's give-up line ("update to 2.0.74 waited 45 min for running jobs (UserTagging, ...), retries next
      night") + when that run ended -> [ordered]@{ version; atUtc; minutes; job } (job = the FIRST job it waited for, as a
      slug: a-z 0-9 -, at most 60, 'eps-' + the job, e.g. eps-usertagging / eps-tamper). Anything else -> $null (left out).
    #>
    param([AllowEmptyString()][string]$Text, $AtUtc)
    $m = [regex]::Match("$Text", 'update to ([0-9A-Za-z.+-]{1,50}) waited (\d{1,4}) min for running jobs \(([^)]*?)(?:\)|$)')
    if (-not $m.Success -or $null -eq $AtUtc -or $AtUtc -is [DBNull]) { return $null }
    $first = ("$($m.Groups[3].Value)" -split ',')[0].Trim() -replace '\s*\(.*$', ''
    $slug = ($first.ToLowerInvariant() -replace '^caj-', '' -replace '[^a-z0-9-]', '-' -replace '-{2,}', '-').Trim('-')
    if (-not $slug) { return $null }
    if ($slug -notlike 'eps-*') { $slug = "eps-$slug" }
    if ($slug.Length -gt 60) { $slug = $slug.Substring(0, 60).TrimEnd('-') }
    $at = ([datetime]$AtUtc); if ($at.Kind -ne 'Utc') { $at = [datetime]::SpecifyKind($at, 'Utc') }
    [ordered]@{ version = $m.Groups[1].Value; atUtc = $at.ToString('yyyy-MM-ddTHH:mm:ssZ'); minutes = [int]$m.Groups[2].Value; job = $slug }
}

function ConvertTo-EpsUplinkWorkerUpdateCode {
    <#
      PURE. WORKER-ACL-4 (Invardia's closed list): a worker's stored update result (eps.WorkerHeartbeat.UpdateResult, the
      text every updater since 2.0.102 writes) -> lock-failed | selftest-failed | download-failed | verify-failed | other.
        lock-failed      the new self-test could not lock its folder (Invoke-EpsWorkerSelfTestLock: "... the folder could not
                         be locked"), or the 2.1.74+ updater's own lock after the switch failed ("the switch to <v> failed:
                         permissions: ...")
        selftest-failed  any other "<v> failed its self-test (...)"
        download-failed  the archive did not arrive (InvardiaUpdate.verify.ps1: "download failed:", "the download produced
                         no file", "the downloaded file is not a zip"; EPS-WorkerUpdate.ps1: "could not be unpacked")
        verify-failed    the signed manifest or the archive did not check out ("the signed release did not verify", the
                         archive's size / SHA-256 against the signed manifest, "no signed archive size", "the release holds
                         version '<x>', the signed manifest says ...")
        other            anything else
      The full text stays on the customer's own Hybrid worker page; only the code leaves the install.
    #>
    param([AllowEmptyString()][string]$Text)
    $t = "$Text"
    if ($t -match 'the folder could not be locked|the switch to \S+ failed: permissions:') { return 'lock-failed' }
    if ($t -match 'failed its self-test') { return 'selftest-failed' }
    if ($t -match 'download failed:|the download produced no file|the downloaded file is not a zip|could not be unpacked') { return 'download-failed' }
    if ($t -match 'the signed release did not verify|SHA-256 \(.*\) is not the one the signed manifest names|bytes, the signed manifest says|no signed archive size|the release holds version') { return 'verify-failed' }
    'other'
}

function ConvertTo-EpsUplinkWorkerRollback {
    <#
      PURE. WORKER-ACL-3/4 (2.1.74, Invardia: a switch-back must be VISIBLE, not a version-lag row nobody can explain; the
      EXACT shape Invardia fixed - any other key or value drops Worker alone): the workers' heartbeat rows
      (eps.WorkerHeartbeat WorkerName, Version, UpdateResult, UpdateAtUtc) -> [ordered]@{ updateRolledBack = <workers whose
      LAST update did not land: switched back, failed or refused> (at most 1000); rolledBack = at most 10 x [ordered]@{
      index 1..n; version (what it runs); triedVersion; atUtc; reason (ConvertTo-EpsUplinkWorkerUpdateCode) } }, in the
      order of WorkerName - the NAME is never sent. A later good update writes a new UpdateResult, so it clears by itself
      (0, no list). No worker rows = $null (left out).
    #>
    param([object[]]$Rows = @())
    $rows = @($Rows | Where-Object { $_ } | Sort-Object { "$($_.WorkerName)" })
    if (-not $rows.Count) { return $null }
    $list = [System.Collections.Generic.List[object]]::new(); $n = 0
    # WORKER-ACL-5 (Invardia): version / triedVersion numeric dotted only - ^\d+(\.\d+){1,3}$, ASCII digits (-cmatch with
    # [0-9]: .NET's \d also takes other scripts' digits); anything else = the key is left out
    $ver = '^[0-9]+(\.[0-9]+){1,3}$'
    foreach ($w in $rows) {
        $ur = if ($w.UpdateResult -is [DBNull]) { '' } else { "$($w.UpdateResult)".Trim() }
        if ($ur -notmatch '^(switched back|failed|refused):\s*(.*)$') { continue }
        $n++
        if ($list.Count -ge 10) { continue }
        $why = $Matches[2]
        $it = [ordered]@{ index = $list.Count + 1 }
        $wv = "$($w.Version)".Trim(); if ($wv -cmatch $ver) { $it.version = $wv }
        $tv = [regex]::Match($why, '^(\S+) failed its self-test|^the switch to (\S+) failed')
        $tvv = if ($tv.Success) { if ($tv.Groups[1].Success) { $tv.Groups[1].Value } else { $tv.Groups[2].Value } } else { '' }
        if ($tvv -cmatch $ver) { $it.triedVersion = $tvv }
        $at = ConvertTo-EpsUplinkIso $(if ($w.UpdateAtUtc -is [DBNull]) { $null } else { $w.UpdateAtUtc }); if ($at) { $it.atUtc = $at }
        $it.reason = ConvertTo-EpsUplinkWorkerUpdateCode -Text $why
        $list.Add($it)
    }
    $o = [ordered]@{ updateRolledBack = [Math]::Min(1000, $n) }
    if ($list.Count) { $o.rolledBack = @($list) }
    $o
}

function Get-EpsUplinkUpdaterRun {
    # PURE. UPD-07: the last finished eps.Run of the update job -> @{ At (ISO, Z); Result succeeded | nothing-to-do | failed } or $null
    param($Run)
    if (-not $Run -or -not $Run.EndedAtUtc -or $Run.EndedAtUtc -is [DBNull]) { return $null }
    $res = switch ("$($Run.Status)") { 'Succeeded' { if ([int]("0$($Run.Applied)" -replace '\D', '') -gt 0) { 'succeeded' } else { 'nothing-to-do' } } { $_ -in 'Failed', 'PartlyFailed' } { 'failed' } default { $null } }
    if (-not $res) { return $null }
    @{ At = ([datetime]$Run.EndedAtUtc).ToString('yyyy-MM-ddTHH:mm:ssZ'); Result = (Select-EpsUplinkEnum $res 'UpdaterResult') }
}

function ConvertFrom-EpsUplinkSupportSessions {
    <# PURE. eps.UplinkState 'support.sessions' (the support job's list) -> the heartbeat's SupportSessions items (at most 20,
       only the allowed fields, a required one missing = the item left out); $null when nothing is kept. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not "$Text".Trim().StartsWith('[')) { return $null }
    $a = try { ConvertFrom-Json -InputObject $Text -NoEnumerate -DateKind String } catch { try { ConvertFrom-Json -InputObject $Text -NoEnumerate } catch { $null } }
    if ($null -eq $a) { return $null }
    $isoT = { param($v) if ($v -is [datetime]) { [datetime]::SpecifyKind($v.ToUniversalTime(), 'Utc').ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } elseif ("$v" -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$') { "$v" } else { $null } }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($s in @($a) | Select-Object -First 20) {
        $op = & $isoT $s.openedUtc; $un = & $isoT $s.untilUtc; $lv = "$($s.level)"
        if (-not $op -or -not $un -or $lv -notin 'troubleshoot', 'setup') { continue }
        $o = [ordered]@{ openedUtc = $op; untilUtc = $un; level = $lv }; $cu = & $isoT $s.closedUtc; if ($cu) { $o.closedUtc = $cu }   # closedUtc only when closed early (never null on the wire)
        foreach ($k in 'reason', 'ticket', 'openedBy') { if ("$($s.$k)".Trim()) { $o[$k] = "$($s.$k)".Trim() } }
        $out.Add($o)
    }
    , $out.ToArray()
}

function Get-EpsUplinkSupportLevels {
    <# PURE. SUPPORT-ACCESS-1 wire rule (review H B2, as PIM's Get-PimUplinkSupportLevels / ScheduleIT's $SitSupportLevels):
       the consent levels this install's support job understands and applies (EPS-SupportAccess.ps1). Invardia sends 'read'
       only to an install that lists it - without the list a Read-only customer would arrive as 'troubleshoot'. #>
    return @('none', 'read', 'troubleshoot', 'setup')
}

function ConvertFrom-EpsUplinkSupportJitState {
    <# PURE. SECURITY-BASELINE-1 (2.1.89): eps.UplinkState 'support.jit' (the support job's own sweep state, written by
       caj-eps-support: { userExists, readOnly, jitOpen, jitUntil, failed, expiredOpen, atUtc }) -> the heartbeat's SupportJit
       fact @{ Read; UserExists; ReadOnly; JitOpen; JitUntil; At }; $null when nothing (or nothing readable) is kept. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not "$Text".Trim().StartsWith('{')) { return $null }
    $s = try { $Text | ConvertFrom-Json } catch { $null }
    if (-not $s -or $null -eq $s.jitOpen -or $null -eq $s.userExists) { return $null }
    # (ConvertFrom-Json may already have made the ISO texts dates)
    $tm = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime() } elseif ("$v".Trim()) { ConvertFrom-EpsUplinkTime "$v" } else { $null } }
    $at = & $tm $s.atUtc
    if (-not $at) { return $null }
    @{ Read = $true; UserExists = [bool]$s.userExists; ReadOnly = [bool]$s.readOnly; JitOpen = [bool]$s.jitOpen; InOwner = [bool]$s.inOwner
       JitUntil = $(if ($s.jitUntil) { & $tm $s.jitUntil } else { $null }); At = $at }
}

function ConvertFrom-EpsUplinkSupportSqlAdmin {
    <# PURE. SUPPORT-SQL-JIT-1 (2.1.89): eps.UplinkState 'health.support-sqladmin' (the engine's daily read of the Support app's
       PIM-for-Groups schedules on the SQL admin group: { checked, hits[], checkedUtc, reason }) -> @{ InGroup; Hits; At };
       $null when nothing is kept or the last check could NOT read it (never a guessed "not in the group"). #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    if (-not "$Text".Trim().StartsWith('{')) { return $null }
    $s = try { $Text | ConvertFrom-Json } catch { $null }
    if (-not $s -or $s.checked -ne $true) { return $null }
    $at = if ($s.checkedUtc -is [datetime]) { $s.checkedUtc.ToUniversalTime() } else { ConvertFrom-EpsUplinkTime "$($s.checkedUtc)" }
    if (-not $at) { return $null }
    $h = @(@($s.hits) | Where-Object { "$_" })
    @{ InGroup = [bool]$h.Count; Hits = $h; At = $at }
}

function New-EpsUplinkHeartbeat {
    <#
      PURE. The heartbeat from the facts Get-EpsUplinkHeartbeatFacts read. -WithoutNewFields: the liveness record only
      (envelope, Outcome, Counts) - the one resend after a 4xx refusal (§8.17).
      Facts: @{ Counts; EnvironmentName; Jobs = @(@{ Job; LastStart; LastEnd; Status; DurationMin; PrevDurationMin; TimeoutHours });
               Update = @{ Installed }; Mail = @{ Mode; LastSentUtc; Sender; Check; Notices = @{ GivenUp; OldestUtc }; AlertsGivenUp = @{ GivenUp; OldestUtc }; IdentityReportFailedUtc }; SignIn = @{ Layer; Version }; Database = @{ Tier; Stats = @{ StatsTotal; StatsStale; AsyncOn }; StatsRefreshedUtc } }
    #>
    param([Parameter(Mandatory)]$Facts, [string]$Version, [string]$TenantId, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WithoutNewFields, [string[]]$Drop = @())
    # RING-AUTHORITY-1 (2.1.83, framework point 4(d)): Ring = the EFFECTIVE ring (the one the update job last took its update
    # from, Invardia's record or the own fallback) and Update.ringSource; no stored check yet = the install's own ring as before
    $rc = ConvertFrom-EpsUplinkRingCheck -Text "$($Facts.Update.RingCheck)"
    $o = if ($rc) { New-EpsUplinkEnvelope -Kind 'heartbeat' -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Ring "$($rc.Ring)" } else { New-EpsUplinkEnvelope -Kind 'heartbeat' -Version $Version -TenantId $TenantId -NowUtc $NowUtc }
    if ($WithoutNewFields) { $o.Remove('Ring') }   # the liveness-only resend carries the oldest field set
    $o.Outcome = 'ok'
    $c = Limit-EpsUplinkCounts $Facts.Counts
    if ($c.Count) { $o.Counts = $c }
    if (-not $WithoutNewFields) {
        $en = ConvertTo-EpsUplinkRedacted -Text "$($Facts.EnvironmentName)" -Max 120
        if ($en) { $o.EnvironmentName = $en }
        $jobs = [System.Collections.Generic.List[object]]::new()
        foreach ($j in @($Facts.Jobs)) {
            if (-not $j -or $jobs.Count -ge 30) { continue }
            $res = Select-EpsUplinkEnum (ConvertTo-EpsUplinkJobResult $j.Status) 'JobResult'
            if (-not $res) { continue }   # its result is not in the closed list: the item is left out
            $it = [ordered]@{ name = (Get-EpsUplinkJobId $j.Job) }
            $ls = ConvertTo-EpsUplinkIso $j.LastStart; if ($ls) { $it.lastStartUtc = $ls }
            $le = ConvertTo-EpsUplinkIso $j.LastEnd; if ($le) { $it.lastEndUtc = $le }
            $it.lastResult = $res
            foreach ($p in @(@('durationMin', $j.DurationMin), @('prevDurationMin', $j.PrevDurationMin))) { if ($null -ne $p[1] -and [int64]$p[1] -ge 0) { $it[$p[0]] = [int64]$p[1] } }
            if ($null -ne $j.TimeoutHours -and [double]$j.TimeoutHours -ge 0) { $it.timeoutHours = [double]$j.TimeoutHours }
            $jobs.Add($it)
        }
        if ($jobs.Count) { $o.Jobs = @($jobs) }
        if ("$($Facts.Update.Installed)" -match '^[0-9A-Za-z.+-]{1,50}$') {
            $o.Update = [ordered]@{ installed = "$($Facts.Update.Installed)" }
            if ($rc -and $rc.Source) { $o.Update.ringSource = $rc.Source }
            # UPD-07: lastUpdaterRunUtc + lastUpdaterResult (succeeded = it installed a release, nothing-to-do = current, failed)
            $lr = Get-EpsUplinkUpdaterRun -Run $Facts.Update.LastRun
            if ($lr) { $o.Update.lastUpdaterRunUtc = $lr.At; $o.Update.lastUpdaterResult = $lr.Result }
            # UPD-HOLD: the last update gave up waiting for running jobs (< 26 h) -> waited { version, atUtc, minutes, job } -
            # STRUCTURED (Invardia's contract takes no free text; Invardia writes the sentence). Else left out.
            $wv = ConvertTo-EpsUplinkUpdateWaited -Text "$($Facts.Update.Waited.Text)" -AtUtc $Facts.Update.Waited.AtUtc
            if ($wv) { $o.Update.waited = $wv }
            # SEC-LANE-1 point 9: the images each job and the web app RUN, as the update job last read them (left out when never read)
            $rix = ConvertFrom-EpsUplinkRunningImages -Text "$($Facts.Update.RunningImages)"
            if ($rix) { $o.Update.runningImages = @($rix) }
            # TELEMETRY-SAME-1 + IMAGE-PRUNE CONTRACT point 5 (2.1.92): the last clean-up's totals, Invardia's shape (as PIM / SI);
            # never pruned / not this shape = left out
            $ipx = ConvertFrom-EpsUplinkImagePrune -Text "$($Facts.Update.ImagePrune)"
            if ($ipx) { $o.Update.imagePrune = $ipx }
            # SEC-PATCH-PIPELINE-1 point 6 (owner: "will an attacker see the new or old image"): the revision read-back of
            # the last swap - Invardia's soft shape { single; activeRevisions; apps; readUtc }; never read = left out
            $rvx = ConvertFrom-EpsUplinkRevisions -Text "$($Facts.Update.Revisions)"
            if ($rvx) { $o.Update.revisions = $rvx }
        }
        if ($Facts.Mail) {
            # mailJob + restriction are required by the contract. ONE-SENDER-1 D (2.1.72): restriction = the engine's own
            # last check of its send right - 'verified' only when that check said so FOR THE CURRENT SENDER (Get-EpsMailDrift),
            # 'failed' when it failed, else 'not-verified' (never checked, pending - Exchange's lag - or an SMTP relay)
            $chk = $Facts.Mail.Check
            $dr = if (Get-Command Get-EpsMailDrift -ErrorAction SilentlyContinue) { Get-EpsMailDrift -Check $chk -Sender "$($Facts.Mail.Sender)" -Mode "$($Facts.Mail.Mode)" -ProvenFrom "$($Facts.Mail.ProvenFrom)" } else { @{ Drift = $true } }
            # 2.1.73 (Invardia 4bf16e37): 'pending' goes as pending (Exchange's lag, up to 2 h), plus the one sender and the
            # drift flag (soft fields: a bad value drops that field alone)
            $same = $chk -and "$($chk.Sender)" -eq "$($Facts.Mail.Sender)"
            $rs = if ($same -and "$($chk.State)" -eq 'verified' -and -not $dr.Drift) { 'verified' } elseif ($chk -and "$($chk.State)" -eq 'failed') { 'failed' } elseif ($same -and "$($chk.State)" -eq 'pending') { 'pending' } else { 'not-verified' }
            $m = [ordered]@{ mailJob = $(if ("$($Facts.Mail.Mode)" -and "$($Facts.Mail.Mode)" -ne 'none') { 'present' } else { 'missing' }); restriction = (Select-EpsUplinkEnum $rs 'MailRestriction') }
            if ("$($Facts.Mail.Sender)" -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { $m.sender = "$($Facts.Mail.Sender)" }
            # drift: sharedMailbox = the last check is for another sender, or it did not confirm the right; smtp (ONE-SENDER-1 A1) = the
            # relay's proven From differs from the sender key (the proven From stays the From). The same bool in both modes.
            if ("$($Facts.Mail.Mode)" -in 'sharedMailbox', 'smtp') { $m.drift = [bool]$dr.Drift }
            $ms = ConvertTo-EpsUplinkIso $Facts.Mail.LastSentUtc; if ($ms) { $m.lastSentUtc = $ms }
            # MAIL-RETRY (2.1.74, Invardia 2026-11-26) - soft fields, each left out when there is nothing to say or its value
            # does not fit: the Support fix notices given up after 7 days unsent (count + the oldest one's time), and the last
            # failed identity report mail (cleared by the next sent one)
            $ng = $Facts.Mail.Notices
            if ($ng -and $null -ne $ng.GivenUp -and "$($ng.GivenUp)" -match '^\d{1,9}$' -and [int]$ng.GivenUp -gt 0) {
                $m.noticesGivenUp = [int]$ng.GivenUp
                $no = ConvertTo-EpsUplinkIso $ng.OldestUtc; if ($no) { $m.noticesGivenUpOldestUtc = $no }
            }
            # 2.1.75 review L2: the CA analyzer impact alerts given up in the last 7 days (unsent for 7 days; an ad-hoc run 24 h) -
            # the same family as the notices: count + the oldest give-up's time, left out when none
            $ag = $Facts.Mail.AlertsGivenUp
            if ($ag -and $null -ne $ag.GivenUp -and "$($ag.GivenUp)" -match '^\d{1,9}$' -and [int]$ag.GivenUp -gt 0) {
                $m.alertsGivenUp = [int]$ag.GivenUp
                $ao = ConvertTo-EpsUplinkIso $ag.OldestUtc; if ($ao) { $m.alertsGivenUpOldestUtc = $ao }
            }
            $irf = ConvertTo-EpsUplinkIso $Facts.Mail.IdentityReportFailedUtc; if ($irf) { $m.identityReportFailedUtc = $irf }
            # 2.1.74 (Invardia 2026-11-26, soft fields): the mode, and the last FAILED send with its closed code
            $mm = Select-EpsUplinkEnum $(switch ("$($Facts.Mail.Mode)") { 'sharedMailbox' { 'graph' } 'smtp' { 'smtp' } default { '' } }) 'MailMode'; if ($mm) { $m.mode = $mm }
            $mf = ConvertTo-EpsUplinkIso $Facts.Mail.LastFailedUtc; if ($mf) { $m.lastFailedUtc = $mf; $mc = Select-EpsUplinkEnum "$($Facts.Mail.LastErrorCode)" 'MailErrorCode'; if ($mc) { $m.lastErrorCode = $mc } }
            $o.Mail = $m
        }
        $layer = if ($Facts.SignIn) { Select-EpsUplinkEnum $Facts.SignIn.Layer 'SignInLayer' }
        if ($layer) {
            $s = [ordered]@{ layer = $layer }
            if ($layer -eq 'signin-front' -and "$($Facts.SignIn.Version)" -match '^[0-9A-Za-z.+-]{1,50}$') { $s.version = "$($Facts.SignIn.Version)" }
            $o.SignIn = $s
        }
        $db = [ordered]@{}
        if ("$($Facts.Database.Tier)" -match '^[A-Za-z0-9._-]{1,20}$') { $db.tier = "$($Facts.Database.Tier)" }
        # SQL-STATS-PROOF: exactly the three keys Invardia takes (statsAsync, statsStalePct, statsRefreshedUtc) - each only when read
        $sf = $Facts.Database.Stats
        if ($sf -and $sf.AsyncOn -isnot [DBNull] -and $null -ne $sf.AsyncOn) { $db.statsAsync = ([int]$sf.AsyncOn -eq 1) }
        if ($sf -and $sf.StatsTotal -isnot [DBNull] -and [int]$sf.StatsTotal -gt 0) { $db.statsStalePct = [math]::Min(100, [math]::Max(0, [int][math]::Round(100.0 * [int]$sf.StatsStale / [int]$sf.StatsTotal, [MidpointRounding]::AwayFromZero))) }
        $sr = [datetime]::MinValue
        if ([datetime]::TryParse("$($Facts.Database.StatsRefreshedUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$sr)) { $db.statsRefreshedUtc = $sr.ToString('yyyy-MM-ddTHH:mm:ssZ') }
        if ($db.Count) { $o.Database = $db }
        # OPEN-01 auto-check #4 (Invardia 2026-11-05): what the support-access job APPLIED and read back - level none |
        # troubleshoot (read) | setup; adminUntil = the end of the open session it gave admin for (null = no admin now; the job
        # never gives more than 8 h); readUser = the read user exists (read back); checkedUtc = its last run. Left out when
        # the job never ran (no row) - never a guessed value.
        $sa = $Facts.SupportAccess
        if ($sa -and "$($sa.Level)" -in 'none', 'read', 'troubleshoot', 'setup') {
            $au = if ($sa.AdminNow -eq $true) { ConvertTo-EpsUplinkIso $sa.SessionUntil } else { $null }
            $x = [ordered]@{ level = "$($sa.Level)"; adminUntil = $au; readUser = ($sa.ReadUser -eq $true) }
            $ck = ConvertTo-EpsUplinkIso $sa.CheckedAtUtc; if ($ck) { $x.checkedUtc = $ck }
            $o.SupportAccess = $x
        }
        # SECAUDIT-1a 4c (2.1.89; agreed with Invardia 2026-11-01, heartbeatstate.ts SUPPORT_STATE_CONTRACT): SupportSqlAccess -
        # dbUser = the Support app's database user exists, readOnly = it is in the read-only role, jitOpen = a just-in-time
        # admin grant is open (a marker of a role the grant ADDED, not yet expired), jitUntil = its end, checkedUtc = when the
        # sweep read it (eps.SupportJitSweep: an expired grant was revoked first - the heartbeat's own sweep, else what the support
        # job's sweep kept; every sweeper goes through that ONE audited procedure). Left out when nothing was read - never a guessed value.
        $sj = $Facts.SupportJit
        $sjAt = if ($Facts.SupportJitAt) { $Facts.SupportJitAt } elseif ($sj) { $sj.At } else { $null }
        if ($sj -and $sj.Read -eq $true -and (ConvertTo-EpsUplinkIso $sjAt)) {
            $o.SupportSqlAccess = [ordered]@{ dbUser = [bool]$sj.UserExists; readOnly = [bool]$sj.ReadOnly; jitOpen = [bool]$sj.JitOpen
                jitUntil = $(if ($sj.JitOpen) { ConvertTo-EpsUplinkIso $sj.JitUntil } else { $null }); checkedUtc = (ConvertTo-EpsUplinkIso $sjAt) }
        }
        # SUPPORT-ACCESS-1 (review H B2): the levels this install understands - Invardia sends 'read' only to an install that lists it
        $o.SupportLevels = [object[]]@(Get-EpsUplinkSupportLevels)
        # SUPPORT-ACCESS-1 point 3 (review I): the sessions the support job opened (newest first, at most 20), as it kept them
        $ssl = ConvertFrom-EpsUplinkSupportSessions -Text "$($Facts.SupportSessions)"
        if ($null -ne $ssl) { $o.SupportSessions = [object[]]@($ssl) }
        # SUPPORT-SQL-JIT-1 (2.1.89): group = the Invardia Support app holds standing access to the SQL admin group through PIM
        # for Groups (member / owner, active / eligible), as the engine's daily check last READ it (eps.UplinkState
        # health.support-sqladmin); left out when that check could not read it - never a guessed false
        # review J N3 (Invardia's contract: SupportSqlAccess has no owner field): a STANDING db_owner of the Support app - held
        # while no just-in-time grant is open - is a group hit too (any standing membership or ownership counts)
        $sg = ConvertFrom-EpsUplinkSupportSqlAdmin -Text "$($Facts.SupportSqlAdmin)"
        $standing = [bool]($sj -and $sj.Read -eq $true -and $sj.InOwner -and -not $sj.JitOpen)
        if ($sg -or $standing) {
            if (-not $o.Contains('SupportSqlAccess')) { $o.SupportSqlAccess = [ordered]@{ checkedUtc = (ConvertTo-EpsUplinkIso $(if ($sg) { $sg.At } else { $sjAt })) } }
            $o.SupportSqlAccess.group = [bool](($sg -and $sg.InGroup) -or $standing)
        }
        # framework rule 11g (5): BuildPool { tier, count, building, checkedUtc } as the update job last READ it (stored in
        # eps.UplinkState 'buildpool'). No pool / never read / not this shape = LEFT OUT (absent = "no pool, shared builders")
        $bpx = ConvertFrom-EpsUplinkBuildPool -Text "$($Facts.BuildPool)"
        if ($bpx) { $o.BuildPool = $bpx }
        # framework §8.4 (4) (Invardia 2026-11-05): UplinkBacklog { pending, oldestUtc, checkedUtc } - the run records not
        # sent yet as checked before this cycle sends; caught up = 0 and null. Left out only when it could not be read.
        $bl = $Facts.UplinkBacklog
        if ($bl -and $null -ne $bl.Pending -and [int]$bl.Pending -ge 0 -and (ConvertTo-EpsUplinkIso $bl.CheckedUtc)) {
            $o.UplinkBacklog = [ordered]@{ pending = [int]$bl.Pending; oldestUtc = $(if ([int]$bl.Pending -gt 0) { ConvertTo-EpsUplinkIso $bl.OldestUtc } else { $null }); checkedUtc = (ConvertTo-EpsUplinkIso $bl.CheckedUtc) }
        }        # FLEET-STEPS: each one-time step of this install with its state from a real check (at most 40, closed lists)
        $steps = [System.Collections.Generic.List[object]]::new()
        foreach ($s in @($Facts.SetupSteps)) {
            if (-not $s -or $steps.Count -ge 40 -or "$($s.key)" -notmatch '^[a-z0-9-]{1,60}$') { continue }
            $st = Select-EpsUplinkEnum "$($s.state)" 'SetupState'; $how = Select-EpsUplinkEnum "$($s.how)" 'SetupHow'
            if (-not $st -or -not $how) { continue }
            $it = [ordered]@{ key = "$($s.key)"; title = (ConvertTo-EpsUplinkRedacted -Text "$($s.title)" -Max 120); state = $st }
            if ("$($s.since)" -match '^[0-9A-Za-z.+-]{1,50}$') { $it.since = "$($s.since)" }
            $it.how = $how
            $ca = ConvertTo-EpsUplinkIso $s.checkedAt; if ($ca) { $it.checkedAt = $ca }
            $dt = ConvertTo-EpsUplinkRedacted -Text "$($s.detail)" -Max 200; if ($dt) { $it.detail = $dt }
            $steps.Add($it)
        }
        if ($steps.Count) { $o.SetupSteps = @($steps) }
        # DELIVERY-CONTRACT A: the install's addresses - kind + url only (Invardia refuses the WHOLE list on an unknown key)
        $eps = [System.Collections.Generic.List[object]]::new()
        foreach ($e in @($Facts.Endpoints)) {
            if (-not $e -or $eps.Count -ge 12) { continue }
            $k = Select-EpsUplinkEnum "$($e.kind)" 'EndpointKind'
            if ($k -and "$($e.url)" -match '^https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?$') { $eps.Add([ordered]@{ kind = $k; url = "$($e.url)" }) }
        }
        if ($eps.Count) { $o.Endpoints = @($eps) }
        # DELIVERY-CONTRACT A: a run that goes now, against its usual length (Invardia alerts at 2x)
        $lr = $Facts.LongRun
        if ($lr -and ($st = Select-EpsUplinkEnum "$($lr.state)" 'LongRunState')) {
            # OPEN-13 (framework §8.8, Invardia's Pipeline contract): state 'running' (Invardia reads a Pipeline only then),
            # the run's start, the job as its step; longRun.newerWaiting is a VERSION or left out (EPS's updater applies
            # nothing yet, so it is left out), longRun.at = when this was judged
            $l = [ordered]@{ usualMin = [double]$lr.usualMin; ageMin = [double]$lr.ageMin; ratio = [Math]::Round([double]$lr.ratio, 2); state = $st
                             action = $(if ($a = Select-EpsUplinkEnum "$($lr.action)" 'LongRunAction') { $a } else { 'none' }) }
            if ("$($lr.newerWaiting)" -match '^\d+\.\d+\.\d+(\.\d+)?$') { $l.newerWaiting = "$($lr.newerWaiting)" }
            $l.at = ConvertTo-EpsUplinkIso $(if ($lr.at) { $lr.at } else { $NowUtc })
            $p = [ordered]@{ state = 'running'; step = (Get-EpsUplinkJobId "$($lr.job)") }
            $su = if ($lr.startedUtc) { ConvertTo-EpsUplinkIso $lr.startedUtc }
            if ($su) { $p.startedUtc = $su; $p.stepSinceUtc = $su }
            $p.longRun = $l
            $o.Pipeline = $p
        }
        # DOCS-FRESH: docsVersion = what the shipped §0 names live (Get-EpsDocsVersion); left out when not a version
        if ("$($Facts.DocsVersion)" -match '^\d+\.\d+\.\d+(\.\d+)?$') { $o.docsVersion = "$($Facts.DocsVersion)" }
        # WORKER-ACL-3/4: Worker { updateRolledBack, rolledBack[] { index, version, triedVersion, atUtc, reason code } } - a soft field: one of the newer fields, so a 422 naming it
        # leaves out only it; no worker = left out
        $wk = ConvertTo-EpsUplinkWorkerRollback -Rows @($Facts.Workers)
        if ($wk) { $o.Worker = $wk }
        # 2.1.76 TELEMETRY-SAME-1: every EPS heartbeat (soft at Invardia - a bad value drops the one block)
        $lrb = ConvertTo-EpsUplinkLastRun -Row $Facts.LastRunRow; if ($lrb) { $o.LastRun = $lrb }
        $pub = ConvertTo-EpsUplinkPublished -Row $Facts.PublishedRow; if ($pub) { $o.Published = $pub }
        # 2.1.92 TELEMETRY-SAME-1: Collections (framework §8.17 HEARTBEAT-FIELDS, live at Invardia 1.0.498) - EPS collects one
        # kind, the identity report ('identity'); EPS_UPLINK_COLLECTIONS=0/off leaves it out (the rollback switch)
        if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_COLLECTIONS'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            $col = ConvertTo-EpsUplinkCollections -Latest $Facts.CollectionRow -Complete $Facts.PublishedRow
            if ($col) { $o.Collections = [object[]]@($col) }
        }
        # 2.1.89 WEBAPP-ONDEMAND-1 point 4 (SIZING-TELEMETRY-1): the soft Sizing block on every heartbeat - now hourly, so
        # Invardia sees it well within its 24 h; a block over 12,000 bytes is never sent (Invardia drops it whole)
        if ($Facts.Sizing -is [System.Collections.IDictionary] -and $Facts.Sizing.PSBase.Count) {
            $szj = $Facts.Sizing | ConvertTo-Json -Depth 6 -Compress
            if ([Text.Encoding]::UTF8.GetByteCount($szj) -le 12000) { $o.Sizing = $Facts.Sizing }
        }
        # 2.1.76: identified PRO heartbeats only (Invardia: Community must not carry these two)
        if ("$($o.Edition)" -ne 'community') {
            $oc = ConvertTo-EpsUplinkOptionalComponents -Rows @($Facts.OptionalComponents)
            if ($oc) { $o.OptionalComponents = $oc }
            $lu = if ($Facts.LicenceUsage) { ConvertTo-EpsUplinkLicenceUsage -Usage $Facts.LicenceUsage.Usage -CountedUtc $(if ($Facts.LicenceUsage.CountedUtc -isnot [DBNull]) { $Facts.LicenceUsage.CountedUtc }) }
            if ($lu) { $o.LicenceUsage = $lu }
        }
    }
    # a field Invardia named in its refusal (422 { fields }) is left out of the one resend - the rest still goes
    foreach ($d in @($Drop)) { if ("$d" -and $o.Contains("$d")) { $o.Remove("$d") } }
    Select-EpsUplinkRecord $o
}

function ConvertTo-EpsUplinkJobResult {
    # PURE. eps.Run.Status -> the §8.17 lastResult (a Held run stopped on purpose; partly failed = failed)
    param([string]$Status)
    switch ($Status) { 'Succeeded' { 'succeeded' } 'Failed' { 'failed' } 'PartlyFailed' { 'failed' } 'Held' { 'stopped' } 'Cancelled' { 'stopped' } 'Running' { 'running' } default { '' } }
}

# IDENTITY-MOVE-1 rule 13 (owner 2026-11-09: "things must also work with the customers when they have time"): the AD
# delegation is checked by the worker itself, whenever the customer's AD admin has done the step. The engine asks on its
# heartbeat (the attributes the rules write in AD), the worker answers read only; no person watches and nothing else changes.
function Request-EpsAdDelegationCheck {
    # one package per AD environment with a live worker, when none is pending: every heartbeat while waiting, daily once ok. Returns how many.
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $environments = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $NowUtc.AddDays(-7) } -Query "SELECT DISTINCT ISNULL(Environment, '') AS E FROM eps.WorkerHeartbeat WHERE LastSeenUtc >= @s")
    if (-not $environments.Count) { return 0 }
    $attributes = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT t.Attribute FROM eps.TagType t JOIN eps.UserTagRule r ON r.TagType = t.Name WHERE t.ObjectType = 'User' AND t.Enabled = 1 AND r.Enabled = 1 AND ISNULL(r.TagValueAD, '') <> ''" | ForEach-Object { "$($_.Attribute)" } | Sort-Object)
    if (-not $attributes.Count) { return 0 }
    $queued = 0
    foreach ($row in $environments) {
        $environment = "$($row.E)"
        $last = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ e = $environment } -Query "SELECT TOP (1) Status, QueuedAtUtc, JSON_VALUE(Result, '$.state') AS State FROM eps.WorkPackage WHERE Kind = 'AdDelegationCheck' AND ISNULL(Environment, '') = @e ORDER BY PackageId DESC")[0]
        if ($last) {
            if ("$($last.Status)" -in 'Queued', 'Claimed') { continue }
            $everyHours = if ("$($last.State)" -eq 'ok') { 24 } else { 4 }
            if (([datetime]$last.QueuedAtUtc).AddHours($everyHours).AddMinutes(-10) -gt $NowUtc) { continue }
        }
        $payload = @{ attributes = $attributes } | ConvertTo-Json -Compress
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = $payload; e = $(if ($environment) { $environment } else { [DBNull]::Value }) } -Query "INSERT INTO eps.WorkPackage (Kind, Payload, Status, Environment, RequestedBy) VALUES ('AdDelegationCheck', @p, 'Queued', @e, 'engine')")
        $queued++
    }
    $queued
}

function Get-EpsAdDelegationCheckState {
    # the newest answer per AD environment -> @{ State = ok | missing | unknown; Detail }, $null = nothing asked yet (no worker, or no rule writes AD)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "WITH a AS (SELECT Status, Result, Error, ISNULL(Environment, '') AS E, ROW_NUMBER() OVER (PARTITION BY ISNULL(Environment, '') ORDER BY PackageId DESC) AS n FROM eps.WorkPackage WHERE Kind = 'AdDelegationCheck' AND Status IN ('Done', 'Failed')) SELECT Status, Result, Error, E FROM a WHERE n = 1")
    if (-not $rows.Count) {
        $pending = [int]@(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS n FROM eps.WorkPackage WHERE Kind = 'AdDelegationCheck'")[0].n
        if ($pending) { return @{ State = 'unknown'; Detail = 'asked; the hybrid worker has not answered yet' } }
        return $null
    }
    $waiting = [System.Collections.Generic.List[string]]::new(); $failed = [System.Collections.Generic.List[string]]::new()
    foreach ($row in $rows) {
        $where = if ("$($row.E)") { "AD environment $($row.E): " } else { '' }
        if ("$($row.Status)" -eq 'Failed') { $failed.Add("$where$($row.Error)"); continue }
        $answer = "$($row.Result)" | ConvertFrom-Json
        if ("$($answer.state)" -eq 'ok') { continue }
        $parts = @(); if (@($answer.missing).Count) { $parts += "missing: $(@($answer.missing) -join '; ')" }
        if ([int]$answer.oldOuCount) { $parts += "old rights still on $($answer.oldOuCount) OU(s), remove them: $(@($answer.oldOu) -join '; ')" }
        $waiting.Add("$where$($parts -join '. '). Your AD admin runs: $($answer.command)")
    }
    if ($waiting.Count) { return @{ State = 'missing'; Detail = "waiting for the customer's AD admin - $($waiting -join ' | '). It finishes by itself once done." } }
    if ($failed.Count) { return @{ State = 'unknown'; Detail = "the check could not be made: $($failed -join ' | ')" } }
    @{ State = 'ok'; Detail = 'read back by the hybrid worker: every right at the domain root, no old right on an OU' }
}

function Get-EpsUplinkLongRun {
    <#
      DELIVERY-CONTRACT A (framework §0.1, Pipeline.longRun): the run that goes NOW with the largest ratio of its age to
      its usual length (the median of the job's last 10 finished runs; at least 1 minute). state: ok < 2x, long >= 2x,
      stuck >= 4x. newerWaiting / action: EPS's updater is not built yet - false / none. $null when nothing runs.
      STALL-1 (framework 8.18): stalled (Get-EpsStallVerdict: no progress for 60 min, or > 2x its usual) wins over any
      other state - a running run the engine never stops (the update: action none), or the run the engine stopped in the
      last 4 h (one heartbeat interval; action cancel-restart when it was started once more, else none).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $hasVerdict = [bool](Get-Command Get-EpsStallVerdict -ErrorAction SilentlyContinue)
        $run = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Job, Mode, StartedAtUtc, ProgressAtUtc FROM eps.Run WHERE Status = 'Running' AND Job <> 'Tick'")
        # review S/P (2.1.90): a run of a job WITHOUT a run-row watchdog (a tamper restore, the configuration job's runs, an
        # undo) is REPORTED by its length only - never "stalled" (the tick never closes it by the stall rule, review J S2)
        $reportOnly = @(if ($script:EpsNoRunRowWatchdogJobs) { $script:EpsNoRunRowWatchdogJobs } else { @('TamperRestore', 'Config', 'DbInit', 'SupportAccess', 'SupportRead', 'Wake', 'MailProbe') })
        $best = $null
        foreach ($r in $run) {
            $d = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = [string]$r.Job } -Query "SELECT TOP 10 DATEDIFF(second, StartedAtUtc, EndedAtUtc) / 60.0 AS M FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND Status IN ('Succeeded', 'PartlyFailed') ORDER BY StartedAtUtc DESC" | ForEach-Object { [double]$_.M } | Sort-Object)
            $usual = if ($d.Count) { [Math]::Max(1.0, $d[[int][Math]::Floor(($d.Count - 1) / 2)]) } else { 1.0 }
            $age = [Math]::Round(($NowUtc - [datetime]::SpecifyKind([datetime]$r.StartedAtUtc, 'Utc')).TotalMinutes, 1)
            $ratio = $age / $usual
            $noStall = "$($r.Mode)" -eq 'Undo' -or "$($r.Job)" -in $reportOnly
            $stalled = $hasVerdict -and -not $noStall -and (Get-EpsStallVerdict -StartedUtc $r.StartedAtUtc -ProgressAtUtc $r.ProgressAtUtc -Durations $d -NowUtc $NowUtc).Stalled
            $st = if ($stalled) { 'stalled' } elseif ($ratio -ge 4) { 'stuck' } elseif ($ratio -ge 2) { 'long' } else { 'ok' }
            $c = @{ job = [string]$r.Job; startedUtc = [datetime]::SpecifyKind([datetime]$r.StartedAtUtc, 'Utc'); usualMin = [Math]::Round($usual, 1); ageMin = $age; ratio = $ratio; state = $st; newerWaiting = $false; action = 'none'; at = $NowUtc }
            if (-not $best -or ($st -eq 'stalled' -and $best.state -ne 'stalled') -or (($st -eq 'stalled') -eq ($best.state -eq 'stalled') -and $ratio -gt $best.ratio)) { $best = $c }
        }
        if ($best -and $best.state -eq 'stalled') { return $best }
        # a run the engine stopped as stalled since the last heartbeat
        $s = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $NowUtc.AddHours(-4) } -Query "SELECT TOP (1) Job, StartedAtUtc, EndedAtUtc, HeldReason FROM eps.Run WHERE Status = 'Failed' AND HeldReason LIKE 'stalled%' AND EndedAtUtc > @t ORDER BY EndedAtUtc DESC")[0]
        if ($s) {
            $su = [datetime]::SpecifyKind([datetime]$s.StartedAtUtc, 'Utc'); $age = [Math]::Round(([datetime]::SpecifyKind([datetime]$s.EndedAtUtc, 'Utc') - $su).TotalMinutes, 1)
            $d = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = [string]$s.Job } -Query "SELECT TOP 10 DATEDIFF(second, StartedAtUtc, EndedAtUtc) / 60.0 AS M FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND Status IN ('Succeeded', 'PartlyFailed') ORDER BY StartedAtUtc DESC" | ForEach-Object { [double]$_.M } | Sort-Object)
            $usual = if ($d.Count) { [Math]::Max(1.0, $d[[int][Math]::Floor(($d.Count - 1) / 2)]) } else { 1.0 }
            # ROLL-HUNG-1: a run the update stopped as hung = the pipeline is STUCK (Invardia's word for it)
            return @{ job = [string]$s.Job; startedUtc = $su; usualMin = [Math]::Round($usual, 1); ageMin = $age; ratio = $age / $usual; state = $(if ("$($s.HeldReason)" -match '^stalled: hung') { 'stuck' } else { 'stalled' }); newerWaiting = $false
                      action = $(if ("$($s.HeldReason)" -match 'started once more') { 'cancel-restart' } else { 'none' }); at = $NowUtc }
        }
        $best
    } catch { $null }
}

function Get-EpsUplinkSignInLayer {
    <#
      §8.17 SignIn, read from the RUNNING web app (never a config file): the container app ca-eps-web through ARM - a
      container named signin-front = 'signin-front' + its image tag up to the first '-'; else Easy Auth on = 'easyauth';
      else 'none'. $null (the field omitted) when the read is refused or fails. The install grants the engine Reader on
      that one container app (owner 6479e15b 2026-11-06); before that install run the database fallback answers.
    #>
    param([string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$WebApp = 'ca-eps-web')
    if (-not $SubscriptionId -or -not $ResourceGroup) { return $null }
    $base = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$WebApp"
    try {
        $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" }
        $r = & $script:EpsHttp 'GET' "$base`?api-version=2024-03-01" $h $null
        if ($r.Status -ne 200) { return $null }
        $app = $r.Body | ConvertFrom-Json -Depth 30
        $front = @($app.properties.template.containers | Where-Object { "$($_.name)" -eq 'signin-front' })[0]
        if ($front) { $tag = ("$($front.image)" -split ':')[-1]; return @{ Layer = 'signin-front'; Version = ($tag -split '-')[0] } }
        $a = & $script:EpsHttp 'GET' "$base/authConfigs/current?api-version=2024-03-01" $h $null
        if ($a.Status -eq 200 -and (($a.Body | ConvertFrom-Json -Depth 20).properties.platform.enabled -eq $true)) { return @{ Layer = 'easyauth'; Version = $null } }
        if ($a.Status -in 200, 404) { return @{ Layer = 'none'; Version = $null } }
        $null
    } catch { $null }
}

function Get-EpsUplinkSignIn {
    # OPEN-15 (§12.11g): the running web app through ARM (Get-EpsUplinkSignInLayer) when the engine may read it; else the
    # front version the install read back from the running app at its last deploy (eps.UplinkState 'signin.front').
    # -Query: { param($sql) <scalar> }. $null when neither is known (the field is left out, never guessed).
    param([scriptblock]$Query)
    $si = Get-EpsUplinkSignInLayer
    if ($si -or -not $Query) { return $si }
    $fv = try { & $Query "SELECT Value FROM eps.UplinkState WHERE Name = N'signin.front'" } catch { $null }
    if ("$fv" -match '^[0-9A-Za-z.+]{1,50}$') { return @{ Layer = 'signin-front'; Version = "$fv" } }
    $null
}

# ---- 2.1.89 WEBAPP-ONDEMAND-1 point 4 + SIZING-TELEMETRY-1 (Invardia packages/core/src/heartbeatstate.ts SIZING, the block
# shared by SI, PIM, EPS and ScheduleIT; owner via Invardia 2026-12-04 "make sure all solutions report it daily"): the soft
# Sizing block on every heartbeat - countedUtc, webAppAlwaysOn (the SETTING) and the web app item ca-eps-web (kind app) with
# its minReplicas (what RUNS) and its reserved cpu / memory. The engine reads the app with the Reader it holds on that ONE
# container app (OPEN-15) - no new right. Its jobs and the database are not read (no right on them): not in the block.
function ConvertTo-EpsUplinkSizing {
    <# PURE. -App: ca-eps-web as ARM answered ($null = not readable: no item); -AlwaysOn: the setting's text ('true' /
       'false'; anything else = not said). $null when there is nothing to say. Every value within Invardia's limits
       (name ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$, cpu <= 64, memory <= 512 GiB, minReplicas 0-30, sku "cpu/GiB"). #>
    param($App, [AllowNull()][AllowEmptyString()][string]$AlwaysOn, [string]$Name = 'ca-eps-web', [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ countedUtc = (ConvertTo-EpsUplinkIso $NowUtc) }
    $ao = "$AlwaysOn".Trim().ToLowerInvariant()
    if ($ao -in 'true', 'false') { $o.webAppAlwaysOn = ($ao -eq 'true') }
    $items = [System.Collections.Generic.List[object]]::new()
    if ($App -and $App.properties -and $Name -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') {
        $it = [ordered]@{ name = $Name; kind = 'app' }
        $ci = [Globalization.CultureInfo]::InvariantCulture
        $cpu = 0.0; $mem = 0.0
        foreach ($c in @($App.properties.template.containers)) {
            if (-not $c -or -not $c.resources) { continue }
            $x = 0.0; if ([double]::TryParse("$($c.resources.cpu)", [Globalization.NumberStyles]::Float, $ci, [ref]$x) -and $x -gt 0) { $cpu += $x }
            if ("$($c.resources.memory)" -match '^\s*(\d+(?:\.\d+)?)\s*(Gi|Mi)\s*$') { $v = [double]::Parse($Matches[1], $ci); $mem += $(if ($Matches[2] -eq 'Mi') { $v / 1024 } else { $v }) }
        }
        if ($cpu -gt 0 -and $cpu -le 64) { $it.reservedCpu = [math]::Round($cpu, 3) }
        if ($mem -gt 0 -and $mem -le 512) { $it.reservedMemGi = [math]::Round($mem, 3) }
        if ($it.Contains('reservedCpu') -and $it.Contains('reservedMemGi')) {
            $sku = "$($it.reservedCpu.ToString($ci))/$($it.reservedMemGi.ToString($ci))"
            if ($sku -match '^\d{1,2}(\.\d{1,3})?/\d{1,3}(\.\d{1,3})?$') { $it.sku = $sku }
        }
        # a minReplicas the platform leaves out is 0 (the Container Apps default)
        $sc = $App.properties.template.scale
        $mr = if ($sc -and $null -ne $sc.minReplicas) { "$($sc.minReplicas)" } else { '0' }
        if ($mr -match '^\d{1,2}$' -and [int]$mr -le 30) { $it.minReplicas = [int]$mr }
        $items.Add($it)
    }
    if (-not $o.Contains('webAppAlwaysOn') -and -not $items.Count) { return $null }
    $o.items = @($items)
    $o
}

function Get-EpsUplinkSizing {
    # The Sizing block's facts: the setting (eps.Setting) + ca-eps-web through ARM (the engine's Reader on that app). Never
    # throws: a part that cannot be read is left out.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$WebApp = 'ca-eps-web', [datetime]$NowUtc = [datetime]::UtcNow)
    $ao = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.WebAppAlwaysOn' -Default 'false')" } catch { '' }
    $app = $null
    if ($SubscriptionId -and $ResourceGroup) {
        try {
            $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" }
            $r = & $script:EpsHttp 'GET' "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$WebApp`?api-version=2024-03-01" $h $null
            if ([int]$r.Status -eq 200) { $app = $r.Body | ConvertFrom-Json -Depth 30 }
        } catch { $app = $null }
    }
    try { ConvertTo-EpsUplinkSizing -App $app -AlwaysOn $ao -Name $WebApp -NowUtc $NowUtc } catch { $null }
}

function Get-EpsUplinkHeartbeatFacts {
    # What the heartbeat says, read from the product's own database (and the running web app). Each part on its own:
    # a part that cannot be read is left out, never guessed.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version)
    $q = { param($sql) try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $sql } catch { $null } }
    $users = & $q "SELECT TOP (1) Objects FROM eps.Run WHERE Job = 'UserTagging' AND Scope IS NULL AND Status IN ('Succeeded', 'PartlyFailed', 'Held') ORDER BY StartedAtUtc DESC"
    $devices = & $q "SELECT TOP (1) Objects FROM eps.Run WHERE Job = 'DeviceTagging' AND Scope IS NULL AND Status IN ('Succeeded', 'PartlyFailed', 'Held') ORDER BY StartedAtUtc DESC"
    $ur = & $q 'SELECT COUNT(*) FROM eps.UserTagRule WHERE Enabled = 1'
    $dr = & $q 'SELECT COUNT(*) FROM eps.DeviceTagRule WHERE Enabled = 1'
    # the order is the priority (at most 40 keys)
    $counts = [ordered]@{
        users = $users; devices = $devices
        rules = $(if ($null -ne $ur -and $null -ne $dr) { [int]$ur + [int]$dr }); userRules = $ur; deviceRules = $dr
        tamperOpen = (& $q "SELECT COUNT(*) FROM eps.TamperEvent WHERE Status = 'Open'")
        tamperOpenHigh = (& $q "SELECT COUNT(*) FROM eps.TamperEvent WHERE Status = 'Open' AND Severity = 'High'")
        caFindingsOpen = (& $q "SELECT COUNT(*) FROM eps.CaFinding WHERE Status = 'Open'")
        caPoliciesAdopted = (& $q "SELECT COUNT(*) FROM eps.CaAdoption WHERE Status = 'Adopted'")
        workPackagesQueued = (& $q "SELECT COUNT(*) FROM eps.WorkPackage WHERE Status IN ('Queued', 'Claimed') AND Kind <> 'AdDelegationCheck'")
        workers = (& $q 'SELECT COUNT(*) FROM eps.WorkerHeartbeat')
        sqlUsedMb = (& $q "SELECT CAST(SUM(CAST(FILEPROPERTY(name, 'SpaceUsed') AS BIGINT)) * 8 / 1024 AS BIGINT) FROM sys.database_files WHERE type = 0")
        sqlMaxMb = (& $q "SELECT CAST(CAST(DATABASEPROPERTYEX(DB_NAME(), 'MaxSizeInBytes') AS BIGINT) / 1048576 AS BIGINT)")
    }
    # the jobs: the last two runs of each (durations), the work jobs' 7-day limit, the tick's 30 minutes (the install's)
    $jobs = [System.Collections.Generic.List[object]]::new()
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Job, Status, StartedAtUtc, EndedAtUtc, rn FROM (SELECT Job, Status, StartedAtUtc, EndedAtUtc, ROW_NUMBER() OVER (PARTITION BY Job ORDER BY StartedAtUtc DESC) AS rn FROM eps.Run) x WHERE rn <= 2 ORDER BY Job, rn')
        foreach ($g in ($rows | Group-Object Job)) {
            $a = @($g.Group | Where-Object rn -eq 1)[0]; $b = @($g.Group | Where-Object rn -eq 2)[0]
            $min = { param($r) if ($r -and $r.EndedAtUtc -isnot [DBNull] -and $r.EndedAtUtc) { [int64][math]::Round(([datetime]$r.EndedAtUtc - [datetime]$r.StartedAtUtc).TotalMinutes) } }
            $jobs.Add(@{ Job = $g.Name; LastStart = $a.StartedAtUtc; LastEnd = $(if ($a.EndedAtUtc -isnot [DBNull]) { $a.EndedAtUtc }); Status = $a.Status
                         DurationMin = (& $min $a); PrevDurationMin = (& $min $b); TimeoutHours = $(if ($g.Name -eq 'Tick') { 0.5 } else { 168 }) })
        }
    } catch { }
    $mailMode = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Mail.Mode' -Default 'none')" } catch { $null }
    # 2.1.74: the last send of ANY mail (Save-EpsMailOutcome), else - an install before 2.1.74's first send - the last alert
    $lastMail = & $q "SELECT MAX(t) FROM (SELECT MAX(AlertedAtUtc) AS t FROM eps.TamperEvent UNION ALL SELECT MAX(AlertedAtUtc) FROM eps.CaFinding UNION ALL SELECT TRY_CONVERT(DATETIME2, Value, 127) FROM eps.UplinkState WHERE Name = N'mail.lastSent') x"
    $lastFail = try { $j = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'mail.lastFailed'")"; if ($j) { $j | ConvertFrom-Json } } catch { $null }
    @{
        Counts = $counts
        DocsVersion = (Get-EpsDocsVersion)
        EnvironmentName = (Get-EpsEnvironmentName -ConnectionString $ConnectionString)
        Jobs = @($jobs)
        # UPD-HOLD: the last update run's give-up line ("... waited 45 min for running jobs ..., retries next night"), only
        # while it is the LATEST update run and under 26 h old - so it shows in Invardia's fleet view, never fails silently
        # UPD-07 (2.1.2): the updater's LAST run (time + outcome) - the alignment check "the updater reaches every install"
        Update = @{ Installed = $Version; LastRun = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) Status, Applied, EndedAtUtc FROM eps.Run WHERE Job = N'Update' AND Status <> N'Running' AND EndedAtUtc IS NOT NULL AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY StartedAtUtc DESC")[0] } catch { $null }); Waited = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) CASE WHEN HeldReason LIKE N'%waited % min for running jobs%' AND StartedAtUtc > DATEADD(HOUR, -26, SYSUTCDATETIME()) THEN HeldReason END AS Text, EndedAtUtc AS AtUtc FROM eps.Run WHERE Job = N'Update' AND Status <> N'Running' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY StartedAtUtc DESC")[0] } catch { $null }); RunningImages = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.runningImages'")" } catch { '' }); ImagePrune = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.imagePrune'")" } catch { '' }); Revisions =$(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.revisions'")" } catch { '' })
                   # RING-AUTHORITY-1 (2.1.83): the ring the update job last took its update from + where it came from
                   RingCheck = $(try { "$(& $q "SELECT Value FROM eps.Setting WHERE Name = N'update-head-check'")" } catch { '' }) }
        # ONE-SENDER-1 D: the engine's last check of its send right (eps.UplinkState 'mail.restriction', the Backup job and
        # the first send of a process) and the one key it must match
        Mail = $(if ($null -ne $mailMode) { @{ Mode = $mailMode; LastSentUtc = $(if ($lastMail -isnot [DBNull]) { $lastMail })
                    Sender = $(try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Mail.Sender' -Default '')" } catch { '' })
                    # ONE-SENDER-1 A1: the relay's proven From (smtp mode) - while it differs from Mail.Sender it stays the From (drift)
                    ProvenFrom = $(try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Mail.SmtpFrom' -Default '')" } catch { '' })
                    Check = $(try { $j = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'mail.restriction'")"; if ($j) { $j | ConvertFrom-Json } } catch { $null })
                    # MAIL-RETRY (2.1.74): the given-up Support fix notices and the last failed identity report mail
                    Notices = $(if (Get-Command Get-EpsSupportNoticeState -ErrorAction SilentlyContinue) { Get-EpsSupportNoticeState -ConnectionString $ConnectionString })
                    AlertsGivenUp = $(if (Get-Command Get-EpsCaAlertGivenUp -ErrorAction SilentlyContinue) { Get-EpsCaAlertGivenUp -ConnectionString $ConnectionString })
                    IdentityReportFailedUtc = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'mail.identityReport.failedUtc'")" } catch { '' })
                    LastFailedUtc = $(if ($lastFail) { "$($lastFail.at)" }); LastErrorCode = $(if ($lastFail) { "$($lastFail.code)" }) } })
        # OPEN-15: the running web app through ARM when the engine may read it; else what the install read back from the
        # running app at its last deploy (eps.UplinkState signin.front) - the engine holds no Azure right by default
        SignIn = (Get-EpsUplinkSignIn -Query $q)
        BuildPool = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'buildpool'")" } catch { '' })   # rule 11g (5): as the update job last read it
        SupportAccess = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Level, SessionUntil, ReadUser, AdminNow, CheckedAtUtc FROM eps.SupportAccess WHERE Id = 1')[0] } catch { $null })   # OPEN-01 #4: what caj-eps-support applied (read only)
        # SECAUDIT-1a 4c (2.1.89): the heartbeat is an independent sweeper too (an expired grant is revoked; Invardia 2026-12-05:
        # the SQL audit leaves nothing out, so this sweep is audited) and reports what its own sweep read; when its sweep cannot
        # be read, the state the SUPPORT JOB's sweep kept (eps.UplinkState 'support.jit'; checkedUtc = when the job read it)
        SupportJit = $(
            $hbSw = if (Get-Command Invoke-EpsSupportJitSweep -ErrorAction SilentlyContinue) { Invoke-EpsSupportJitSweep -ConnectionString $ConnectionString -Source 'heartbeat' }
            if ($hbSw -and $hbSw.Read) { $hbSw.At = [datetime]::UtcNow; $hbSw }
            else { try { ConvertFrom-EpsUplinkSupportJitState -Text "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'support.jit'")" } catch { $null } })
        SupportSessions = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'support.sessions'")" } catch { '' })   # SUPPORT-ACCESS-1 pt 3: as the support job kept them
        SupportSqlAdmin = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'health.support-sqladmin'")" } catch { '' })   # SUPPORT-SQL-JIT-1: the engine's daily PIM-for-Groups read
        # SQL-STATS-PROOF (framework §12.27 point 5): the async setting + the stale share (eps.RefreshChangedStats @ReportOnly,
        # EXECUTE AS OWNER - no new grant) and the last clean post-write refresh (eps.UplinkState stats.refreshed)
        Database = @{ Tier = "$(& $q "SELECT CAST(DATABASEPROPERTYEX(DB_NAME(), 'ServiceObjective') AS NVARCHAR(40))")"
                      Stats = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'EXEC eps.RefreshChangedStats @ReportOnly = 1')[0] } catch { $null })
                      StatsRefreshedUtc = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'stats.refreshed'")" } catch { '' }) }
        # WORKER-ACL-3: each worker's last update result (the update task writes it), for Worker.updateRolledBack
        Workers = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1001) WorkerName, Version, LEFT(ISNULL(UpdateResult, N''''), 1000) AS UpdateResult, UpdateAtUtc FROM eps.WorkerHeartbeat ORDER BY WorkerName') } catch { @() })
        Endpoints = $(if ("$env:EPS_WEB_URL" -match '^https://') { $u = "$env:EPS_WEB_URL".TrimEnd('/'); @(@{ kind = 'webapp'; url = $u }, @{ kind = 'api'; url = "$u/api" }) })
        LongRun = (Get-EpsUplinkLongRun -ConnectionString $ConnectionString)
        # 2.1.76 TELEMETRY-SAME-1: the identity report's last finished run and its newest complete one
        LastRunRow = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) r.RunId, r.StartedAtUtc, r.EndedAtUtc, r.Status, CASE WHEN EXISTS (SELECT 1 FROM eps.JobRequest q WHERE q.RunId = r.RunId) THEN 1 ELSE 0 END AS Manual, CASE WHEN ISJSON(r.SummaryJson) = 1 THEN JSON_VALUE(r.SummaryJson, '$.Version') END AS Version FROM eps.Run r WHERE r.Job = N'IdentityReport' AND r.Status <> N'Running' AND r.EndedAtUtc IS NOT NULL ORDER BY r.StartedAtUtc DESC")[0] } catch { $null })
        PublishedRow = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) StartedAtUtc, EndedAtUtc FROM eps.Run WHERE Job = N'IdentityReport' AND Status = N'Succeeded' AND EndedAtUtc IS NOT NULL ORDER BY StartedAtUtc DESC")[0] } catch { $null })
        # TELEMETRY-SAME-1 Collections (2.1.92): the NEWEST identity report run, running or not (its attempt + state); a read
        # that fails = $false (the block is left out, never 'never')
        CollectionRow = $(try { $cr0 = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) StartedAtUtc, EndedAtUtc, Status FROM eps.Run WHERE Job = N'IdentityReport' ORDER BY StartedAtUtc DESC")[0]; if ($cr0) { $cr0 } else { 'none' } } catch { $false })
        # 2.1.89 WEBAPP-ONDEMAND-1 point 4: the shared Sizing block (the setting + what ca-eps-web runs)
        Sizing = (Get-EpsUplinkSizing -ConnectionString $ConnectionString)
        # 2.1.76: the Optional components page's own states (RIGHTS-LIVE-1 point 4) and the Business cap's users in scope
        OptionalComponents = $(if (Get-Command Get-EpsOptionalComponents -ErrorAction SilentlyContinue) { try { @((Get-EpsOptionalComponents -ConnectionString $ConnectionString).components) } catch { $null } })
        LicenceUsage = $(if (Get-Command Get-EpsLicenceUsage -ErrorAction SilentlyContinue) { try {
            $lic = Get-EpsLicence -ConnectionString $ConnectionString; $sl = Get-EpsStoredLicence -ConnectionString $ConnectionString
            @{ Usage = (Get-EpsLicenceUsage -License $lic.License -TenantId $lic.TenantId -UsersInScope $(if ($sl) { $sl.UsersInScope }))
               CountedUtc = $(& $q "SELECT TOP (1) EndedAtUtc FROM eps.Run WHERE Job = 'UserTagging' AND Objects IS NOT NULL AND Scope IS NULL AND EndedAtUtc IS NOT NULL ORDER BY StartedAtUtc DESC") } } catch { $null } })
        # FLEET-STEPS: the engine's rights read back now (its own app role assignments), never a remembered value
        # OPEN-09: whether the Exchange role is needed at all, from the features that are on
        SetupSteps = $(if (Get-Command Get-EpsSetupSteps -ErrorAction SilentlyContinue) { try {
            $xn = if (Get-Command Get-EpsExchangeNeed -ErrorAction SilentlyContinue) { try { Get-EpsExchangeNeed -Row @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsExchangeNeedSql)[0] } catch { $null } }
            # TEL-03 (SEC-08 / UPDATER-1): the database setup job's last record (it writes setup.dbjob) and what the last
            # update run said about its updater identity - both real records, never a remembered value
            $dbj = try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'setup.dbjob'")" } catch { $null }
            $upd = try { "$(& $q "SELECT TOP (1) HeldReason FROM eps.Run WHERE Job = N'Update' AND HeldReason IS NOT NULL AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY StartedAtUtc DESC")" } catch { $null }
            # SEC-02-GRAPH (2.0.99): whether the Graph write rights are needed, from the features that are on
            $gwn = if (Get-Command Get-EpsGraphWriteNeed -ErrorAction SilentlyContinue) { try { Get-EpsGraphWriteNeed -Row @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsGraphWriteNeedSql)[0] } catch { $null } }
            # IDENTITY-MOVE-1 rule 13: the AD delegation, asked of the worker on this heartbeat and read from its last answer
            $adCheck = if (Get-Command Request-EpsAdDelegationCheck -ErrorAction SilentlyContinue) { try { [void](Request-EpsAdDelegationCheck -ConnectionString $ConnectionString); Get-EpsAdDelegationCheckState -ConnectionString $ConnectionString } catch { $null } }
            # SEC-10 (2.1.2): the Key Vault steps as the update job last read them (eps.UplinkState setup.keyvault)
            $kvs = try { $kt = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'setup.keyvault'")"; if ($kt.Trim()) { $kt | ConvertFrom-Json } } catch { $null }
            # 2.1.76 RIGHTS-1.8: every identity's live rights as the update job last read them (eps.UplinkState setup.rights)
            $lrs = try { $lt = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'setup.rights'")"; if ($lt.Trim()) { $lt | ConvertFrom-Json } } catch { $null }
            @(Get-EpsSetupSteps -Rights (Get-EpsEngineRightsState) -MailMode $mailMode -ExchangeNeed $xn -DbJob $dbj -UpdateRun $upd -GraphWriteNeed $gwn -AdDelegation $adCheck -KeyVault $kvs -LiveRights $lrs) } catch { @() } })
    }
}

# ---------------------------------------------------------------------------------------------------- repeat failures
# framework lesson 2026-11-08 (SI #1155, Invardia: approved for 2.0.104): a job that does not complete EpsRepeatFailureRuns
# runs in a row is a deterministic failure - its run record says so (ErrorClass repeat-failure, FixKind product-defect: a
# fix-request cause on Invardia) and an alert eps.job.repeat-failure is raised, until a run completes again.
$script:EpsRepeatFailureRuns = 3
function Test-EpsRunIncomplete {
    <# PURE. Did this run NOT complete? Failed / PartlyFailed; and an Update run that gave up for the night (it ends
       Succeeded with its reason - "... retries next night" / "the next night tries again"). A Held run (the guard did its
       job) and a Running one are not incomplete. #>
    param([string]$Job, [string]$Status, [string]$HeldReason, [string]$PartialKind = '')
    # 2.1.16 (review): a CA Policy Analyzer run partial ONLY by its sign-in cap is the monitor's setting (customer-config) -
    # it completed for what it was told to read, so it is not "incomplete" in a failure streak
    if ($Job -eq 'CAPolicyAnalyzer' -and $Status -eq 'PartlyFailed' -and ($PartialKind -eq 'cap' -or (-not $PartialKind -and "$HeldReason" -match 'sign-in cap was reached' -and "$HeldReason" -notmatch 'could not be evaluated'))) { return $false }
    if ($Status -in 'Failed', 'PartlyFailed') { return $true }
    if ($Job -eq 'Update' -and $Status -eq 'Succeeded' -and "$HeldReason" -match '(?i)retries next night|the next night tries again|tries again within the hour') { return $true }
    $false
}
function Get-EpsRunStreak {
    <# PURE. Runs of ONE job, NEWEST FIRST -> how many in a row (from the newest) did not complete. #>
    param([object[]]$Runs = @())
    $n = 0
    # UPDATE-NOW-FORCE-1 review round 4 N L2: a run a forced update CANCELLED says nothing about the job - it neither counts nor
    # breaks the streak (skipped)
    foreach ($r in $Runs) { if ("$($r.Status)" -eq 'Cancelled') { continue }; if (Test-EpsRunIncomplete -Job "$($r.Job)" -Status "$($r.Status)" -HeldReason "$($r.HeldReason)" -PartialKind "$($r.PartialKind)") { $n++ } else { break } }
    $n
}
function Get-EpsJobRunStreak {
    <# The streak of -Job up to and including the run that ended at -EndedAtUtc (the last 10 finished runs read). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][datetime]$EndedAtUtc)
    try { Get-EpsRunStreak -Runs @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $Job; e = $EndedAtUtc } -Query "SELECT TOP (10) Job, Status, HeldReason, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.PartialKind') END AS PartialKind FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND EndedAtUtc <= @e AND Status <> 'Running' ORDER BY EndedAtUtc DESC") } catch { 0 }
}

# ---------------------------------------------------------------------------------------------------- run records
# UPDATE-NOW-FORCE-1 round 4: Invardia's force-cancelled run-record shape (framework UPDATE-NOW point 7) - $false until Invardia
# confirms core takes it live; then this ONE line is $true (ErrorClass + CauseClass 'force-cancelled', Outcome stays warning)
$script:EpsForceCancelledLive = $true   # 2.1.82: LIVE at Invardia (site 1.0.1477, follow-up 1.0.1479)
function Get-EpsUplinkErrorClass {
    # PURE. eps.Run -> @{ Outcome; ErrorClass; FixKind } (closed lists). A held run is a warning (the guard did its job).
    param([string]$Status, [string]$Text, [string]$Job, [string]$PartialKind = '')
    # STALL-1 (framework 8.18, Invardia 2026-11-10 "same as PIM"): a run the engine stopped as stalled = ONE run report,
    # warning / run-stalled (its catalogue entry opens the ticket; a later OK of the job resolves it)
    if ("$Text" -match '^stalled') { return @{ Outcome = 'warning'; ErrorClass = 'run-stalled'; FixKind = '' } }
    switch ($Status) {
        'Succeeded'    { return @{ Outcome = 'ok'; ErrorClass = ''; FixKind = '' } }
        'Held'         { return @{ Outcome = 'warning'; ErrorClass = 'held-guard'; FixKind = '' } }
        # UPDATE-NOW-FORCE-1 (2.1.81, Invardia: "report a cancelled run as CANCELLED, never Failed"): a run a forced update
        # cancelled - a warning with its text ("cancelled by a forced update ..."), no error class, never a failure streak
        'Cancelled'    { return @{ Outcome = 'warning'; ErrorClass = $(if ($script:EpsForceCancelledLive) { 'force-cancelled' } else { 'held-guard' })   <# round 5 S L5: off = the shape a held warning has today #>; FixKind = '' } }
        'PartlyFailed' {
            # SUP-2026-00438 (Invardia 2026-11-07): a tick whose ONLY failures are job starts through the queue that timed
            # out = queue-start-timeout (a transient: the next tick starts the job); anything else stays partly-failed
            $parts = @("$Text" -split ';\s*' | Where-Object { "$_".Trim() })
            $qto = '^[A-Za-z][^:]{0,80}: queue eps-[a-z0-9-]{1,60}: .*(?i:time(d)? ?out)'
            $c = if ($Job -eq 'Tick' -and $parts.Count -and -not @($parts | Where-Object { $_.Trim() -notmatch $qto }).Count) { 'queue-start-timeout' } else { 'partly-failed' }
            # TRUST-1 (2.1.15): a CA Policy Analyzer run that is partial ONLY because the sign-in cap was reached is the
            # monitor's own setting (MaxSignIns), not a product defect - customer-config, so a streak never opens a defect
            $fk = if ($Job -eq 'CAPolicyAnalyzer' -and ($PartialKind -eq 'cap' -or (-not $PartialKind -and "$Text" -match 'sign-in cap was reached' -and "$Text" -notmatch 'could not be evaluated'))) { 'customer-config' } else { '' }   # 2.1.16: the structured PartialKind; the words only for an older run
            return @{ Outcome = 'warning'; ErrorClass = $c; FixKind = $fk }
        }
    }
    $c = switch -Regex ("$Text") {
        '(?i)run limit'                                          { 'run-limit'; break }
        '(?i)\b(401|403)\b|forbidden|authoriz|insufficient privileges|access is denied|permission' { 'permission'; break }
        '(?i)\b429\b|throttl|too many requests'                  { 'throttled'; break }
        '(?i)\bsql\b|login failed|18456|deadlock|40613|40501'    { 'sql'; break }
        '(?i)time(d)? ?out'                                      { 'timeout'; break }
        '(?i)\b(500|502|503|504)\b|service unavailable|bad gateway' { 'upstream-error'; break }
        default                                                  { 'unclassified' }
    }
    # backlog d review (2026-11-14): a scoped run stopped on the admin's own input (a scope group that is not one group; the
    # rules changed after the test it goes live on) is the customer's to fix - customer-config, so a streak never opens a defect
    $own = "$Text" -match '^group scope: the members of .+ are unknown' -or "$Text" -match '^the rules changed after the test run '
    @{ Outcome = 'failed'; ErrorClass = $c; FixKind = $(if ($c -eq 'permission' -or $own) { 'customer-config' } else { '' }) }
}

$script:EpsRunFallbackCodes = [ordered]@{ 'eps-upd-0101' = 'download / verify'; 'eps-upd-0102' = 'build'; 'eps-upd-0103' = 'migrate'; 'eps-upd-0104' = 'apply / health'; 'eps-rule-0104' = 'the analyzer cap'; 'eps-run-0102' = 'any other job' }
function Get-EpsRunFallbackCode {
    <# PURE. The catalogue code (internal/errors/errors.json) of a run that is not ok and carries no code of its own: an update
       stop by its step, a CA Policy Analyzer run partial only from its sign-in cap, else the general run code. CauseClass
       from the run's ErrorClass (framework §8.16 list); a cause not known = 'unclassified' (Invardia escalates it to a person). #>
    param([string]$Job, [string]$Text, [string]$ErrorClass, [string]$PartialKind = '')
    $cc = switch ($ErrorClass) {
        'permission' { 'permission' } 'throttled' { 'throttled' } 'upstream-error' { 'upstream-error' } 'sql' { 'settings-unreachable' }
        { $_ -in 'timeout', 'run-limit', 'queue-start-timeout' } { 'platform-timeout' } 'held-guard' { 'held-for-approval' }
        default { 'unclassified' }
    }
    $act = if ($cc -eq 'permission') { 'customer' } elseif ($cc -eq 'held-for-approval') { 'none' } else { 'support' }
    if ($Job -eq 'Update' -and "$Text" -match "stopped at '(download|verify|build|migrate|apply|health)'") {
        $code = switch ($Matches[1]) { 'download' { 'eps-upd-0101' } 'verify' { 'eps-upd-0101' } 'build' { 'eps-upd-0102' } 'migrate' { 'eps-upd-0103' } default { 'eps-upd-0104' } }
        # a stop the run text does not explain further: the update did not reach the release (not-converged), never a guess
        if ($cc -eq 'unclassified') { $cc = 'not-converged' }
        return @{ Code = $code; CauseClass = $cc; Action = $act }
    }
    if ($Job -eq 'CAPolicyAnalyzer' -and ($PartialKind -eq 'cap' -or (-not $PartialKind -and "$Text" -match 'sign-in cap was reached' -and "$Text" -notmatch 'could not be evaluated'))) {
        return @{ Code = 'eps-rule-0104'; CauseClass = 'customer-config'; Action = 'customer' }
    }
    @{ Code = 'eps-run-0102'; CauseClass = $cc; Action = $act }
}

function New-EpsUplinkRunRecord {
    # PURE. One finished eps.Run as a run record (job id eps-<job>; the counts; the reason redacted, only when not ok)
    # -Streak (2.0.104): how many runs of this job in a row did not complete, this one included (Get-EpsJobRunStreak)
    param([Parameter(Mandatory)]$Run, [string]$Version, [string]$TenantId, [string]$Key, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Streak = 0)
    $o = New-EpsUplinkEnvelope -Kind 'run' -Version $Version -TenantId $TenantId -NowUtc $NowUtc
    $o.Job = Get-EpsUplinkJobId "$($Run.Job)"
    $cls = Get-EpsUplinkErrorClass -Status "$($Run.Status)" -Text "$($Run.HeldReason)" -Job "$($Run.Job)" -PartialKind "$($Run.PartialKind)"
    $o.Outcome = Select-EpsUplinkEnum $cls.Outcome 'Outcome'
    if ($Run.StartedAtUtc -and $Run.EndedAtUtc -and $Run.EndedAtUtc -isnot [DBNull]) {
        $ms = [int64](([datetime]$Run.EndedAtUtc - [datetime]$Run.StartedAtUtc).TotalMilliseconds)
        if ($ms -ge 0) { $o.DurationMs = [int][math]::Min($ms, 2147483646) }
    }
    $o.ErrorClass = Select-EpsUplinkEnum $cls.ErrorClass 'ErrorClass'
    if ($cls.ErrorClass -eq 'run-stalled') {
        $o.FailedStep = $o.Job   # the step that stalled = the job (EPS's jobs are one step each)
        # framework §8.16: the item carries the catalogue code (internal/errors/errors.json, eps-run-0101, opensTicket true)
        # ROLL-HUNG-1 (2.1.60): a run the UPDATE stopped as hung (no log line, 10x its usual) has its own code
        $o.Reports = @([ordered]@{ Report = $o.Job; Code = $(if ("$($Run.HeldReason)" -match '^stalled: hung') { $script:EpsHungErrorCode } else { $script:EpsStallErrorCode }); CauseClass = 'run-stalled'; Action = 'support' })
    }
    # TRUST-1 point 3: a whole run that left something UNKNOWN (a source not read, a condition that failed) is a warning
    # with its catalogue code(s) - never 'unknown' on Invardia's run monitor; the run's other data stays trusted
    $rc = $Run.Codes   # a DataRow / object from SQL or a hashtable (tests); StrictMode is off
    $codes = @(if ($rc -and $rc -isnot [DBNull]) { try { @("$rc" | ConvertFrom-Json) } catch { @() } })
    $codes = @($codes | Where-Object { $script:EpsRunWarningCodes.Contains("$_") } | Select-Object -Unique)
    if ($codes.Count) {
        if ($o.Outcome -eq 'ok') { $o.Outcome = 'warning' }
        # framework §8.16: one item per code AND missing name (Invardia's signature = product + CauseClass + MissingName):
        # the source that was not read, the condition that failed, the CA check - so two causes never merge into one
        $list = { param($v) @(if ($v -and $v -isnot [DBNull]) { try { @("$v" | ConvertFrom-Json) | Where-Object { "$_" -match '^[A-Za-z0-9_.-]{1,60}$' } } catch { } }) }
        $names = @{ 'eps-src-0101' = @(& $list $Run.Sources); 'eps-rule-0101' = @(& $list $Run.FailedConditions); 'eps-rule-0102' = @('ca-policy-check'); 'eps-src-0102' = @(& $list $Run.Sources); 'eps-src-0103' = @(& $list $Run.Sources); 'eps-rule-0103' = @('ca-user-evaluation') }
        $o.Reports = @(@($o.Reports | Where-Object { $_ }) + @(foreach ($cd in $codes) {
            $ms = @($names["$cd"]); if (-not $ms.Count) { $ms = @('') }
            foreach ($mn in $ms) { $it = [ordered]@{ Report = $o.Job; Code = "$cd"; CauseClass = $script:EpsRunWarningCodes["$cd"]; Action = 'support' }; if ($mn) { $it.MissingName = "$mn" }; $it }
        }))
    }
    # framework §8.16 (owner 2026-10-15 "across all solutions"): EVERY run that is not ok carries at least Code + CauseClass -
    # a run with no catalogue code of its own gets the fallback code of its kind (Invardia tasks 2026-11-15: "a run report
    # with no stable error code - eps-update / eps-capolicyanalyzer")
    if ($o.Outcome -ne 'ok' -and -not @($o.Reports | Where-Object { $_ }).Count) {
        $fb = Get-EpsRunFallbackCode -Job "$($Run.Job)" -Text "$($Run.HeldReason)" -ErrorClass "$($cls.ErrorClass)" -PartialKind "$($Run.PartialKind)"
        # UPDATE-NOW-FORCE-1 review round 2 R5: a run a forced update CANCELLED is the owner's order, never a support item - the
        # existing non-escalating cause (held-for-approval, action none), its text says "cancelled by a forced update"
        # round 4 (Invardia, framework UPDATE-NOW point 7 - gated by core, NOT live yet): the force-cancelled shape is built behind
        # $script:EpsForceCancelledLive; until Invardia confirms it is live the existing held-for-approval goes (a one-line switch)
        if ("$($Run.Status)" -eq 'Cancelled') { $fb = @{ Code = 'eps-run-0102'; CauseClass = $(if ($script:EpsForceCancelledLive) { 'force-cancelled' } else { 'held-for-approval' }); Action = 'none' } }
        $o.Reports = @([ordered]@{ Report = $o.Job; Code = $fb.Code; CauseClass = $fb.CauseClass; Action = $fb.Action })
    }
    $o.FixKind = Select-EpsUplinkEnum $cls.FixKind 'FixKind'
    # framework lesson 2026-11-08: N runs in a row not complete = deterministic - a fix-request cause (product-defect),
    # never for a permission the customer must give (customer-config stays)
    if ($Streak -ge $script:EpsRepeatFailureRuns -and $cls.FixKind -ne 'customer-config') {
        $last = if ($cls.ErrorClass) { $cls.ErrorClass } else { 'gave up' }
        if ($o.Outcome -eq 'ok') { $o.Outcome = 'warning' }   # an update that gave up for the night N times
        $o.ErrorClass = 'repeat-failure'; $o.FixKind = 'product-defect'
        $o.ErrorText = ConvertTo-EpsUplinkRedacted -Text "failed $Streak runs in a row (job $($o.Job), last class $last): $($Run.HeldReason)" -Key $Key -Max 2000
    } elseif ($o.Outcome -ne 'ok') { $o.ErrorText = ConvertTo-EpsUplinkRedacted -Text "$($Run.HeldReason)" -Key $Key -Max 2000 }
    $c = Limit-EpsUplinkCounts ([ordered]@{ objects = $Run.Objects; planned = $Run.Planned; overwrites = $Run.Overwrites; applied = $Run.Applied; failed = $Run.Failed; skipped = $Run.Skipped })
    if ($c.Count) { $o.Counts = $c }
    # TRANSIENT-RETRY-1: the Update run's own Retry (SummaryJson, Get-EpsUpdateRetry) on a run that did not succeed - exactly
    # Invardia's keys, each checked; the closed field list keeps it off the wire until Invardia accepts it (server-first)
    $rt = ConvertTo-EpsUplinkRetry -Json $Run.RetryJson
    if ($rt -and $o.Outcome -ne 'ok' -and "$($Run.Job)" -eq 'Update') { $o.Retry = $rt }
    # RUN-MONITOR-STALE-1 (Invardia 2026-11-15): EndedUtc = the run's OWN end (eps.Run.EndedAtUtc), never the send time -
    # a replayed old run is then stored, not ticketed (LastSeenUtc stays the envelope's send clock on every kind). The
    # closed field list carries it once Invardia's contract accepts it (server-first)
    $eu = ConvertTo-EpsUplinkIso $Run.EndedAtUtc
    if ($eu) { $o.EndedUtc = $eu }
    Select-EpsUplinkRecord $o
}
$script:EpsUplinkRetryCauses = @('arm-409', 'image-pull-timeout', 'queue-start-timeout', 'request-timeout', 'throttled', 'server-error', 'other')
function ConvertTo-EpsUplinkRetry {
    # PURE. SummaryJson.Retry -> Invardia's Retry { transient, priorVersion, priorHealthy, willRetry, cause } or $null when
    # any part is not the contract's (never a partial object: Invardia refuses the whole record on one bad value)
    param($Json)
    if (-not $Json -or $Json -is [DBNull]) { return $null }
    $r = try { "$Json" | ConvertFrom-Json } catch { $null }
    if (-not $r -or $r.transient -ne $true -or $r.priorHealthy -isnot [bool] -or $r.willRetry -isnot [bool]) { return $null }
    if ("$($r.priorVersion)" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or $script:EpsUplinkRetryCauses -notcontains "$($r.cause)") { return $null }
    [ordered]@{ transient = $true; priorVersion = "$($r.priorVersion)"; priorHealthy = [bool]$r.priorHealthy; willRetry = [bool]$r.willRetry; cause = "$($r.cause)" }
}

function Get-EpsUplinkRunPlan {
    <#
      PURE. The finished runs due, oldest first: a run counts when it ended after ITS job's watermark (-Watermarks
      @{ 'eps-<job>' = <datetime> }), else after -DefaultSinceUtc. One watermark PER JOB: a cycle cut short by the rate
      limit or a refusal sends some jobs' runs and not others' - nothing is skipped, nothing sent twice. The successful
      runs of the two every-5-minutes jobs (the tick, and the support access job since gap (6)) and the uplink job's own
      runs are not reported (the heartbeat says them); their failures are.
    #>
    param([object[]]$Runs, [hashtable]$Watermarks = @{}, [Parameter(Mandatory)][datetime]$DefaultSinceUtc)
    # 2.1.45 (Invardia 2026-11-15, after 2.1.44 sent week-old records and each failed one opened a ticket): a run that ended
    # before -DefaultSinceUtc (now - 24 h) is never sent, whatever its job's watermark says - an old run is not a new incident
    $due = @($Runs | Where-Object {
        $_ -and $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] -and "$($_.Status)" -ne 'Running' -and "$($_.Job)" -ne 'Uplink' -and
        -not ("$($_.Job)" -in 'Tick', 'SupportAccess' -and "$($_.Status)" -eq 'Succeeded') -and
        ([datetime]$_.EndedAtUtc) -gt $DefaultSinceUtc -and
        ([datetime]$_.EndedAtUtc) -gt $(if ($Watermarks.ContainsKey((Get-EpsUplinkJobId "$($_.Job)"))) { [datetime]$Watermarks[(Get-EpsUplinkJobId "$($_.Job)")] } else { $DefaultSinceUtc })
    } | Sort-Object { [datetime]$_.EndedAtUtc })
    # framework §8.4 (Invardia 2026-11-05): a job that holds an Update run or a run that did not succeed goes FIRST -
    # that job's runs oldest-first from its own watermark (never the newest first: the watermark would pass runs not sent
    # yet); then every other job's runs, oldest-first as before
    $first = @($due | Where-Object { "$($_.Job)" -eq 'Update' -or "$($_.Status)" -ne 'Succeeded' } | ForEach-Object { Get-EpsUplinkJobId "$($_.Job)" } | Select-Object -Unique)
    @(@($due | Where-Object { $first -contains (Get-EpsUplinkJobId "$($_.Job)") } | Sort-Object { [array]::IndexOf($first, (Get-EpsUplinkJobId "$($_.Job)")) }, { [datetime]$_.EndedAtUtc }) +
      @($due | Where-Object { $first -notcontains (Get-EpsUplinkJobId "$($_.Job)") }))
}
function Get-EpsUplinkDueRuns {
    # the finished runs not reported yet (per job from its watermark in -State; a job without one: the last 24 h), in the
    # order they go (Get-EpsUplinkRunPlan). -Top bounds the read.
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$State = @{}, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Top = 500)
    $wm = @{}; foreach ($name in @($State.Keys | Where-Object { $_ -like 'watermark:*' })) { $t = ConvertFrom-EpsUplinkTime $State[$name]; if ($t) { $wm[$name.Substring(10)] = $t } }
    # 2.0.93: the scheduler's runs were eps-tick, now eps-engine - the old watermark carries on (nothing sent twice)
    if (-not $wm.ContainsKey('eps-engine') -and $wm.ContainsKey('eps-tick')) { $wm['eps-engine'] = $wm['eps-tick'] }
    $default = $NowUtc.AddHours(-$script:EpsUplinkFirstRunsHours)
    # 2.1.45: never before now - 24 h (a run older than that is not sent - Get-EpsUplinkRunPlan)
    $since = @(@(@($wm.Values) + $default | Sort-Object)[0], $default | Sort-Object)[-1]
    # 2.1.44 (internal 2026-11-15: no run record sent since 2026-11-08 13:50Z, the backlog read 0): the read starts at the
    # OLDEST watermark, and one that never moves (eps-tick: the renamed scheduler's, moved only by a failed tick) pinned it.
    # The TOP window then held only runs already sent, the plan was empty every cycle - for a week. Now (1) the rows that
    # are never reported (the uplink's own, the tick's and the support access job's successes) are not read at all, and
    # (2) a FULL window with nothing due moves the read on past it (at most $pages windows per call), never stuck again.
    $pages = 40
    for ($pg = 0; $pg -lt $pages; $pg++) {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $since } -Query "SELECT TOP ($([int]$Top)) RunId, Job, Status, StartedAtUtc, EndedAtUtc, HeldReason, Objects, Planned, Overwrites, Applied, Failed, Skipped, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Codes') END AS Codes, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Sources') END AS Sources, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.FailedConditions') END AS FailedConditions, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.PartialKind') END AS PartialKind, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Retry') END AS RetryJson FROM eps.Run WHERE EndedAtUtc IS NOT NULL AND EndedAtUtc $(if ($pg) { '>=' } else { '>' }) @s AND Status <> 'Running' AND Job <> N'Uplink' AND NOT (Job IN (N'Tick', N'SupportAccess') AND Status = N'Succeeded') AND (HeldReason IS NULL OR HeldReason NOT LIKE 'stalled (stopping)%') ORDER BY EndedAtUtc")   # STALL-1: reported once its outcome (started once more or not) is written
        $plan = @(Get-EpsUplinkRunPlan -Runs $rows -Watermarks $wm -DefaultSinceUtc $default)
        if ($plan.Count -or $rows.Count -lt $Top) { return $plan }
        $last = [datetime]$rows[-1].EndedAtUtc
        if ($last -le $since -and $pg) { return $plan }   # a whole window at one instant: nothing more to learn this call
        $since = $last
    }
    @()
}
function Get-EpsUplinkBacklog {
    # §8.4 (4): the run records not sent yet, as checked now - @{ Pending; OldestUtc; CheckedUtc }; $null when unreadable
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$State = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $due = @(Get-EpsUplinkDueRuns -ConnectionString $ConnectionString -State $State -NowUtc $NowUtc -Top 5000)
        $old = @($due | ForEach-Object { [datetime]$_.EndedAtUtc } | Sort-Object)[0]
        @{ Pending = $due.Count; OldestUtc = $(if ($due.Count) { [datetime]::SpecifyKind($old, 'Utc') }); CheckedUtc = $NowUtc }
    } catch { $null }
}

# ---------------------------------------------------------------------------------------------------- alert records
function Get-EpsUplinkAlerts {
    <#
      The findings that are OPEN now, each as the §8.19 alert facts - numbers only, never a name or an id:
        eps.tamper.foreign-change (warning)  open tamper events            Measured events (+ high)
        eps.tamper.high (critical)           of them with a HIGH value     Measured events, high
        eps.ca.drift (warning)               adopted policies changed      Measured policies
        eps.ca.policy-deleted (warning)      adopted policies gone         Measured policies
        eps.ca.breakglass-exclusion-missing (critical) break glass not excluded  Measured policies
        eps.worker.silent (warning)          a worker that reported before, silent > 60 min   Measured minutesSilent
        eps.job.repeat-failure (warning)     a job whose last 3+ runs did not complete         Measured runs
        eps.uplink.refused (warning)         uplink records skipped after 3 refusals (24 h)    Measured records
        eps.update.stopped (critical)        the newest update stopped before the roll (download / verify / build /
                                             migrate) - at once, not after 3 runs                Measured runs
        eps.update.blocked (warning)         the newest update gave up waiting for running jobs (STALE-RUN-1) - the
                                             blocking run(s) named in the action text             Measured minutesWaited
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [System.Collections.Generic.List[object]]::new()
    # gap (b): the worst job whose last runs did not complete, 3+ in a row (each job's last 10 finished runs, 14 days)
    try {
        $rf = Get-EpsRepeatFailureAlert -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT Job, Status, HeldReason, EndedAtUtc, PartialKind FROM (
  SELECT Job, Status, HeldReason, EndedAtUtc, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.PartialKind') END AS PartialKind, ROW_NUMBER() OVER (PARTITION BY Job ORDER BY EndedAtUtc DESC) AS rn
  FROM eps.Run WHERE EndedAtUtc IS NOT NULL AND Status <> 'Running' AND Job <> 'Uplink' AND EndedAtUtc > DATEADD(DAY, -14, SYSUTCDATETIME())) x
WHERE rn <= 10 ORDER BY Job, EndedAtUtc DESC
'@)
        if ($rf) { $out.Add($rf) }
    } catch { }
    # BUILD-STOP-ALERT: an update that stopped before the roll alerts at ONCE (not after 3 runs)
    try {
        $us = Get-EpsUpdateStopAlert -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) Status, HeldReason, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND Status <> 'Running' AND EndedAtUtc IS NOT NULL AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY EndedAtUtc DESC")
        if ($us) { $out.Add($us) }
    } catch { }
    # STALE-RUN-1 (2.1.89): the newest update gave up waiting for running jobs - open until an update run is no longer a give-up
    try {
        $ub = Get-EpsUpdateBlockedAlert -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) Status, HeldReason, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND Status <> 'Running' AND EndedAtUtc IS NOT NULL ORDER BY EndedAtUtc DESC")
        if ($ub) { $out.Add($ub) }
    } catch { }
    # gap (a): records skipped after 3 refusals in a row - open for 24 h after the last skip
    try {
        $sk = Get-EpsUplinkSkippedAlert -Value "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'uplink.skipped'")" -NowUtc $NowUtc
        if ($sk) { $out.Add($sk) }
    } catch { }
    $t = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS N, SUM(CASE WHEN Severity = 'High' THEN 1 ELSE 0 END) AS H, MIN(FoundAtUtc) AS F, MIN(CASE WHEN Severity = 'High' THEN FoundAtUtc END) AS FH FROM eps.TamperEvent WHERE Status = 'Open'")[0]
    $n = [int]$t.N; $h = if ($t.H -is [DBNull] -or $null -eq $t.H) { 0 } else { [int]$t.H }
    if ($n -gt 0) {
        $out.Add(@{ AlertId = 'eps.tamper.foreign-change'; Severity = 'warning'; Area = 'tamper'; Job = 'tampermonitor'; Measured = [ordered]@{ events = $n; high = $h }; FirstSeenUtc = $t.F; Page = 'tamper'
            ActionText = "$n change(s) to watched tag attributes were not made by Entra Policy Suite and are still open. Review them on the Tamper page: accept or restore each." })
    }
    if ($h -gt 0) {
        $out.Add(@{ AlertId = 'eps.tamper.high'; Severity = 'critical'; Area = 'tamper'; Job = 'tampermonitor'; Measured = [ordered]@{ events = $n; high = $h }; FirstSeenUtc = $t.FH; Page = 'tamper'
            ActionText = "$h open foreign change(s) set a high-severity tag value, which can change who Conditional Access applies to. Review them at once on the Tamper page." })
    }
    $text = @{
        Drift      = @('eps.ca.drift', 'warning', 'adopted Conditional Access policy(ies) changed in the tenant since they were adopted. Review the change on the Conditional Access page.')
        Missing    = @('eps.ca.policy-deleted', 'warning', 'adopted Conditional Access policy(ies) no longer exist in the tenant. Review on the Conditional Access page.')
        BreakGlass = @('eps.ca.breakglass-exclusion-missing', 'critical', 'Conditional Access policy(ies) do not exclude the break-glass accounts or group. Add the exclusion in the tenant.')
    }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Kind, COUNT(DISTINCT PolicyId) AS N, MIN(FirstSeenUtc) AS F FROM eps.CaFinding WHERE Status = 'Open' GROUP BY Kind")) {
        $x = $text["$($r.Kind)"]; if (-not $x -or [int]$r.N -lt 1) { continue }
        $out.Add(@{ AlertId = $x[0]; Severity = $x[1]; Area = 'ca'; Job = 'caanalyzer'; Measured = [ordered]@{ policies = [int]$r.N }; FirstSeenUtc = $r.F; Page = 'ca'; ActionText = "$([int]$r.N) $($x[2])" })
    }
    $seen = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MAX(LastSeenUtc) FROM eps.WorkerHeartbeat'
    if ($seen -and $seen -isnot [DBNull]) {
        $mins = [int][math]::Floor(($NowUtc - [datetime]::SpecifyKind([datetime]$seen, 'Utc')).TotalMinutes)
        if ($mins -gt $script:EpsUplinkWorkerSilentMinutes) {
            $out.Add(@{ AlertId = 'eps.worker.silent'; Severity = 'warning'; Area = 'worker'; Job = 'tick'; Measured = [ordered]@{ minutesSilent = $mins }; FirstSeenUtc = ([datetime]$seen).AddMinutes($script:EpsUplinkWorkerSilentMinutes); Page = 'overview'
                ActionText = "The hybrid worker has not reported for $mins minutes. Changes for AD-synced users wait until it runs again; check the worker's scheduled task on its server." })
        }
    }
    @($out)
}

function Get-EpsRepeatFailureAlert {
    <# PURE. Each job's last finished runs (newest first per job: Job, Status, HeldReason, EndedAtUtc) -> ONE alert for the
       job with the longest streak of runs that did not complete, when it is EpsRepeatFailureRuns or more; $null otherwise.
       A permission the customer must give (customer-config) is a setup step, never this alert. #>
    param([object[]]$Rows = @())
    $worst = $null
    foreach ($g in @($Rows | Where-Object { $_ } | Group-Object { "$($_.Job)" })) {
        $runs = @($g.Group | Sort-Object { [datetime]$_.EndedAtUtc } -Descending)
        $n = Get-EpsRunStreak -Runs $runs
        if ($n -lt $script:EpsRepeatFailureRuns) { continue }
        $cls = Get-EpsUplinkErrorClass -Status "$($runs[0].Status)" -Text "$($runs[0].HeldReason)" -Job "$($g.Name)" -PartialKind "$($runs[0].PartialKind)"
        if ($cls.FixKind -eq 'customer-config') { continue }
        if (-not $worst -or $n -gt $worst.N) { $worst = @{ Job = "$($g.Name)"; N = $n; First = $runs[$n - 1].EndedAtUtc; Class = $(if ($cls.ErrorClass) { $cls.ErrorClass } else { 'gave up' }) } }
    }
    if (-not $worst) { return $null }
    $jid = (Get-EpsUplinkJobId $worst.Job) -replace '^eps-', ''
    if ($script:EpsUplinkLists.AlertJob -notcontains $jid) { $jid = 'engine' }
    @{ AlertId = 'eps.job.repeat-failure'; Severity = 'warning'; Area = 'job'; Job = $jid; Measured = [ordered]@{ runs = [int]$worst.N }; FirstSeenUtc = $worst.First; Page = 'runs'
       ActionText = "The $($worst.Job) job did not complete its last $($worst.N) runs (last: $($worst.Class)). Invardia treats this as a product fault; open Jobs & runs for the log. The alert ends when a run completes." }
}
function Get-EpsUpdateStopAlert {
    <# PURE. BUILD-STOP-ALERT (Invardia 2026-11-13, after every Pro update to 2.1.24 / 2.1.25 stopped at the image build and
       nothing said so for hours: "it should never stay silent"): the update job's last finished runs (newest first: Status,
       HeldReason, EndedAtUtc) -> eps.update.stopped (critical) when the NEWEST stopped before the roll (download / verify /
       build / migrate) - the install keeps its version and a retry of the same version fails the same way. Measured = the
       stops of that version in a row. $null when the newest run is anything else (updated, up to date, waited, a stopped roll). #>
    param([object[]]$Rows = @())
    $runs = @($Rows | Where-Object { $_ -and $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] })
    if (-not $runs.Count) { return $null }
    $rx = "update to ([0-9A-Za-z.+-]{1,40}) on ring \d stopped at '(download|verify|build|migrate)'"
    # review: a run that only WAITED or could not ask (a give-up, a stale read, Invardia not reached, available but not
    # installed) changes nothing - it neither closes the alert nor breaks the count (no close / reopen flap)
    $neutral = "waited \d{1,4} min for running jobs|not installed: the release read again after the hold|the check did not complete|is available on ring \d \(running [^)]*\); not installed"
    $real = @($runs | Where-Object { "$($_.HeldReason)" -notmatch $neutral })
    if (-not $real.Count) { return $null }
    $m = [regex]::Match("$($real[0].HeldReason)", $rx)
    if (-not $m.Success) { return $null }
    $ver = $m.Groups[1].Value; $n = 0
    foreach ($r in $real) { $x = [regex]::Match("$($r.HeldReason)", $rx); if ($x.Success -and $x.Groups[1].Value -eq $ver) { $n++ } else { break } }
    @{ AlertId = 'eps.update.stopped'; Severity = 'critical'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ runs = $n }; FirstSeenUtc = $real[$n - 1].EndedAtUtc; Page = 'runs'
       ActionText = "The update to $ver stopped while preparing the new version ($($m.Groups[2].Value)), so this installation keeps running its current version. Invardia support has been told; no action is needed on your side unless support asks." }
}
function Send-EpsUpdateStopAlertNow {
    <#
      BUILD-STOP-ALERT "at once" (Invardia 2026-11-14, after the 2.1.28.1 build stop at internal waited for the 4-hourly
      uplink: "An alert that waits up to 4 h is not at once"): the UPDATE JOB sends eps.update.stopped itself, through the
      uplink path (the same record, key and closed lists), right after its update stopped before the roll. -Stop = this run's
      own result as a run row (Status, HeldReason, EndedAtUtc); the update job's earlier finished runs are read for the count.
      The uplink cycle keeps the episode afterwards (alert:<id> state: not sent again inside its repeat window; closed when an
      update succeeds). Off with Uplink.Alerts.Enabled = false; no install key (no yes to Invardia) = nothing sent.
      Never throws: @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Stop, [string]$Version, [string]$Key, [string]$TenantId = "$env:EPS_TENANT_ID", [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        # review: the uplink switch first (an owner who turned the uplink off sends NOTHING, key or not), then the alerts switch
        $set = { param($nm) if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $nm -Default 'true')" } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $nm } -Query "SELECT ISNULL((SELECT Value FROM eps.Setting WHERE Name = @n), N'true')")" } }
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install (Uplink.Enabled)' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install (Uplink.Alerts.Enabled)' } }
        if (-not "$Key".Trim()) { return @{ Sent = $false; Reason = 'no install key - nothing is sent to Invardia' } }
        $prev = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) Status, HeldReason, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND Status <> 'Running' AND EndedAtUtc IS NOT NULL AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY EndedAtUtc DESC")
        $a = Get-EpsUpdateStopAlert -Rows (@($Stop) + $prev)
        if (-not $a) { return @{ Sent = $false; Reason = 'not a stop before the roll' } }
        $stName = "alert:$($a.AlertId)"
        $ep = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $stName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
        $last = if ($ep) { ConvertFrom-EpsUplinkTime "$($ep.sentUtc)" }
        # review: a real update that did NOT stop, finished after that send, ended the episode even if no uplink run closed it -
        # this stop is a NEW episode and goes now (never silent for the rest of the repeat window)
        $rxStop = "stopped at '(download|verify|build|migrate)'"; $rxNeutral = "waited \d{1,4} min for running jobs|not installed: the release read again after the hold|the check did not complete|is available on ring \d \(running [^)]*\); not installed"
        $healed = $last -and @($prev | Where-Object { $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] -and [datetime]::SpecifyKind([datetime]$_.EndedAtUtc, 'Utc') -gt $last -and "$($_.HeldReason)" -notmatch $rxStop -and "$($_.HeldReason)" -notmatch $rxNeutral }).Count
        if ($last -and -not $healed -and ($NowUtc - $last).TotalHours -lt $script:EpsUplinkAlertRepeatHours) { return @{ Sent = $false; Reason = "already sent at $($ep.sentUtc) - the uplink keeps the episode" } }
        $rec = New-EpsUplinkAlertRecord -Alert $a -Count 1 -Version $Version -TenantId $TenantId -Key $Key -NowUtc $NowUtc
        if (-not $rec) { return @{ Sent = $false; Reason = 'the alert is not in the closed lists' } }
        $r = Send-EpsUplinkRecord -Record $rec -Key $Key
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "not sent ($($r.Reason)) - the next uplink run sends it" } }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name $stName -Value (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc); seen = 0 } | ConvertTo-Json -Compress)
        @{ Sent = $true; Reason = "eps.update.stopped sent to Invardia at once ($($r.Reason))" }
    } catch { @{ Sent = $false; Reason = "not sent ($((("$($_.Exception.Message)") -split "`n")[0])) - the next uplink run sends it" } }
}
$script:EpsUpdateBlockedRx = 'update to ([0-9A-Za-z.+-]{1,40}) waited (\d{1,4}) min for running jobs \(([^)]*)\)(?:; blocked by (.*?); tries again| tries again|; tries again)?'
function Get-EpsUpdateBlockedAlert {
    <# PURE. STALE-RUN-1 updater part (2.1.89, Invardia: the alert id eps.update.blocked in its closed catalogue; measured =
       minutesWaited; ActionText names the blocking run(s)): the update job's last finished runs (newest first: Status,
       HeldReason, EndedAtUtc) -> eps.update.blocked (warning) when the NEWEST one gave up waiting for running jobs (the
       hold's wait, 30 min). Measured minutesWaited = the minutes the update has waited in the give-ups in a row; FirstSeenUtc
       = the first give-up of that row. A run that could not ask (the check did not complete) neither opens nor closes it.
       $null when the newest run is anything else (installed, up to date, stopped, a stale re-read). #>
    param([object[]]$Rows = @())
    $runs = @($Rows | Where-Object { $_ -and $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] -and "$($_.HeldReason)" -notmatch 'the check did not complete' })
    if (-not $runs.Count) { return $null }
    $m = [regex]::Match("$($runs[0].HeldReason)", $script:EpsUpdateBlockedRx)
    if (-not $m.Success) { return $null }
    $ver = $m.Groups[1].Value; $mins = 0; $n = 0
    foreach ($r in $runs) { $x = [regex]::Match("$($r.HeldReason)", $script:EpsUpdateBlockedRx); if ($x.Success -and $x.Groups[1].Value -eq $ver) { $mins += [int]$x.Groups[2].Value; $n++ } else { break } }
    $who = if ($m.Groups[4].Success -and $m.Groups[4].Value.Trim()) { $m.Groups[4].Value.Trim() } elseif ($m.Groups[3].Value.Trim()) { "the running job(s) $($m.Groups[3].Value.Trim())" } else { 'a running job' }
    @{ AlertId = 'eps.update.blocked'; Severity = 'warning'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ minutesWaited = $mins }; FirstSeenUtc = $runs[$n - 1].EndedAtUtc; Page = 'runs'
       ActionText = "The update to $ver was not installed: it waited $mins min for running jobs ($n time(s) in a row). Blocked by $who. It tries again within the hour (at most 24 h); open Jobs & runs for the blocking run's log. The alert ends when the update installs." }
}
function Send-EpsUpdateBlockedAlertNow {
    <#
      STALE-RUN-1 updater part "at once" (the BUILD-STOP-ALERT pattern, Send-EpsUpdateStopAlertNow): the UPDATE JOB sends
      eps.update.blocked itself, through the uplink path (the same record, key and closed lists), right after its hold gave
      up waiting. -GaveUp = this run's own result as a run row (Status, HeldReason, EndedAtUtc); the update job's earlier
      finished runs are read for the minutes in a row. The uplink cycle keeps the episode afterwards (alert:<id> state: not
      sent again inside its repeat window; closed when the newest update run is no longer a give-up). Off with
      Uplink.Enabled / Uplink.Alerts.Enabled = false; no install key = nothing sent. Never throws: @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$GaveUp, [string]$Version, [string]$Key, [string]$TenantId = "$env:EPS_TENANT_ID", [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $set = { param($nm) if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $nm -Default 'true')" } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $nm } -Query "SELECT ISNULL((SELECT Value FROM eps.Setting WHERE Name = @n), N'true')")" } }
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install (Uplink.Enabled)' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install (Uplink.Alerts.Enabled)' } }
        if (-not "$Key".Trim()) { return @{ Sent = $false; Reason = 'no install key - nothing is sent to Invardia' } }
        $prev = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) Status, HeldReason, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND Status <> 'Running' AND EndedAtUtc IS NOT NULL ORDER BY EndedAtUtc DESC")
        $a = Get-EpsUpdateBlockedAlert -Rows (@($GaveUp) + $prev)
        if (-not $a) { return @{ Sent = $false; Reason = 'not a give-up of the update hold' } }
        $stName = "alert:$($a.AlertId)"
        $ep = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $stName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
        $last = if ($ep) { ConvertFrom-EpsUplinkTime "$($ep.sentUtc)" }
        # an update run that was NOT a give-up, finished after that send, ended the episode: this give-up is a NEW one and goes now
        $healed = $last -and @($prev | Where-Object { $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] -and [datetime]::SpecifyKind([datetime]$_.EndedAtUtc, 'Utc') -gt $last -and "$($_.HeldReason)" -notmatch $script:EpsUpdateBlockedRx -and "$($_.HeldReason)" -notmatch 'the check did not complete' }).Count
        if ($last -and -not $healed -and ($NowUtc - $last).TotalHours -lt $script:EpsUplinkAlertRepeatHours) { return @{ Sent = $false; Reason = "already sent at $($ep.sentUtc) - the uplink keeps the episode" } }
        $rec = New-EpsUplinkAlertRecord -Alert $a -Count 1 -Version $Version -TenantId $TenantId -Key $Key -NowUtc $NowUtc
        if (-not $rec) { return @{ Sent = $false; Reason = 'the alert is not in the closed lists' } }
        $r = Send-EpsUplinkRecord -Record $rec -Key $Key
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "not sent ($($r.Reason)) - the next uplink run sends it" } }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name $stName -Value (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc); seen = 0 } | ConvertTo-Json -Compress)
        @{ Sent = $true; Reason = "eps.update.blocked sent to Invardia at once ($($r.Reason))" }
    } catch { @{ Sent = $false; Reason = "not sent ($((("$($_.Exception.Message)") -split "`n")[0])) - the next uplink run sends it" } }
}
function Get-EpsUplinkSkippedAlert {
    <# PURE. The 'uplink.skipped' state ({ n; firstUtc; lastUtc }) -> the alert while the last skip is under 24 h old. #>
    param([string]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Value) { return $null }
    $s = try { $Value | ConvertFrom-Json } catch { $null }
    $last = if ($s) { ConvertFrom-EpsUplinkTime "$($s.lastUtc)" }
    if (-not $last -or ($NowUtc - $last).TotalHours -ge 24 -or [int]$s.n -lt 1) { return $null }
    @{ AlertId = 'eps.uplink.refused'; Severity = 'warning'; Area = 'uplink'; Job = 'uplink'; Measured = [ordered]@{ records = [int]$s.n }; FirstSeenUtc = (ConvertFrom-EpsUplinkTime "$($s.firstUtc)"); Page = 'runs'
       ActionText = "Invardia refused $([int]$s.n) record(s) from this install $($script:EpsUplinkRefusedMax) times in a row, so they were skipped and the records after them went on. Invardia uses this alert to find the cause." }
}
function Add-EpsUplinkSkip {
    <# One more skipped record: the episode count (a skip more than 24 h after the last one starts a new episode). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$State = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    $s = if ($State['uplink.skipped']) { try { $State['uplink.skipped'] | ConvertFrom-Json } catch { $null } }
    $last = if ($s) { ConvertFrom-EpsUplinkTime "$($s.lastUtc)" }
    $now = ConvertTo-EpsUplinkIso $NowUtc
    $v = if ($last -and ($NowUtc - $last).TotalHours -lt 24) { @{ n = [int]$s.n + 1; firstUtc = "$($s.firstUtc)"; lastUtc = $now } } else { @{ n = 1; firstUtc = $now; lastUtc = $now } }
    $j = $v | ConvertTo-Json -Compress
    Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'uplink.skipped' -Value $j; $State['uplink.skipped'] = $j
}

function New-EpsUplinkAlertRecord {
    # PURE. One alert (§8.19, the shape Invardia accepted 2026-11-01) - closed lists only, numbers only, the action text
    # redacted and at most 500 characters, the link https to the install's own page (left out when not known)
    param([Parameter(Mandatory)]$Alert, [int]$Count = 1, [string]$WebUrl, [string]$Version, [string]$TenantId, [string]$Key, [datetime]$NowUtc = [datetime]::UtcNow)
    $id = Select-EpsUplinkEnum $Alert.AlertId 'AlertId'; $sev = Select-EpsUplinkEnum $Alert.Severity 'Severity'
    if (-not $id -or -not $sev) { return $null }   # an id or severity outside the lists is never sent
    $o = New-EpsUplinkEnvelope -Kind 'alert' -Version $Version -TenantId $TenantId -NowUtc $NowUtc
    $o.AlertId = $id; $o.Severity = $sev
    $m = [ordered]@{}
    foreach ($k in @($Alert.Measured.Keys)) {
        if ($script:EpsUplinkLists.MeasuredKey -cnotcontains $k -or $m.Count -ge 10) { continue }
        $v = $Alert.Measured[$k]; if ($null -ne $v -and "$v" -match '^\d{1,9}$') { $m[$k] = [int64]$v }
    }
    if ($m.Count) { $o.Measured = $m }
    $o.FirstSeenUtc = ConvertTo-EpsUplinkIso $Alert.FirstSeenUtc
    $o.Count = [math]::Max(1, $Count)
    $o.Area = Select-EpsUplinkEnum $Alert.Area 'Area'
    $o.Job = Select-EpsUplinkEnum $Alert.Job 'AlertJob'
    $o.ActionText = ConvertTo-EpsUplinkRedacted -Text "$($Alert.ActionText)" -Key $Key -Max 500
    if ("$WebUrl" -match '^https://[A-Za-z0-9.-]+(:\d+)?/?$' -and "$($Alert.Page)" -match '^[a-z]{2,20}$') { $o.Link = "$("$WebUrl".TrimEnd('/'))/#$($Alert.Page)" }
    Select-EpsUplinkRecord $o
}

# ---------------------------------------------------------------------------------------------------- the send
function Invoke-EpsUplinkInvardiaCall {
    <#
      ONE call from the support link to Invardia through $script:EpsHttp. UPDATE-RETRY-AFTER-1 (framework, 2.1.89): a 503 /
      429 is asked again after Retry-After (Invoke-EpsInvardiaRetry - the updater's part, always loaded in the engine), and
      inside a heartbeat cycle (Invoke-EpsUplinkCycle) a call that met a 503 / 429 it gave up on stops the rest of that beat:
      the next Invardia call answers 503 without asking. -> @{ Status; Headers; Body; retryGaveUp? }; throws as $script:EpsHttp
      does (no answer at all).
    #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Uri, [hashtable]$Headers = @{}, $Body)
    if (-not (Get-Command Invoke-EpsInvardiaRetry -ErrorAction SilentlyContinue)) { return (& $script:EpsHttp $Method $Uri $Headers $Body) }
    $epsUl = @{ M = $Method; U = $Uri; H = $Headers; B = $Body }
    Invoke-EpsInvardiaRetry -Call { & $script:EpsHttp $epsUl.M $epsUl.U $epsUl.H $epsUl.B }
}

function Send-EpsUplinkRecord {
    <#
      ONE POST of one record: https only, the key in X-Ait-Uplink-Code, never throws. @{ Ok (2xx); Status; Body (the
      parsed answer or $null); Reason (one plain line, the key never in it); Fields (what a refusal names) }.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Record, [Parameter(Mandatory)][string]$Key, [string]$Endpoint = $script:EpsUplinkEndpoint)
    if ("$Endpoint" -notmatch '^https://') { return @{ Ok = $false; Status = 0; Body = $null; Reason = 'refused: the uplink endpoint must be https'; Fields = @() } }
    if (-not "$Key".Trim()) { return @{ Ok = $false; Status = 0; Body = $null; Reason = 'refused: no install key (there is no anonymous path)'; Fields = @() } }
    $max = if ($Record.Kind -eq 'heartbeat') { 48KB } else { 16KB }
    $json = $Record | ConvertTo-Json -Depth 8 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($json) -gt $max) { return @{ Ok = $false; Status = 0; Body = $null; Reason = "refused: the $($Record.Kind) record is over $($max / 1KB) KB"; Fields = @() } }
    try {
        # MAIL-UTF8-1: the record goes as UTF-8 bytes with charset=utf-8 (Get-EpsHttpRequestBody); UPDATE-RETRY-AFTER-1: a 503 /
        # 429 is asked again after Retry-After
        $r = Invoke-EpsUplinkInvardiaCall -Method 'POST' -Uri $Endpoint -Headers @{ 'X-Ait-Uplink-Code' = "$Key".Trim(); 'Content-Type' = 'application/json; charset=utf-8' } -Body $json
    } catch { return @{ Ok = $false; Status = 0; Body = $null; Reason = "failed: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Key $Key -Max 200)"; Fields = @() } }
    $status = [int]$r.Status
    $body = $null; if ("$($r.Body)".Trim().StartsWith('{')) { $body = try { $r.Body | ConvertFrom-Json -Depth 10 } catch { $null } }
    if ($status -ge 200 -and $status -lt 300) { return @{ Ok = $true; Status = $status; Body = $body; Reason = "HTTP $status"; Fields = @() } }
    $fields = @(if ($body -and $body.fields) { @($body.fields) | ForEach-Object { ConvertTo-EpsUplinkRedacted -Text "$_" -Key $Key -Max 60 } | Where-Object { $_ } })
    $gave = if ($r -is [System.Collections.IDictionary] -and "$($r['retryGaveUp'])") { " - $($r['retryGaveUp'])" } else { '' }
    @{ Ok = $false; Status = $status; Body = $body; Reason = "HTTP $status$(if ($fields) { " (fields: $($fields -join ', '))" })$gave"; Fields = $fields }
}

function Get-EpsInvardiaEnvironment {
    <#
      NAM-02: Invardia is master of the environment name. GET https://<uplink host>/api/enrollments/environment with the
      install key in the header x-invardia-install-key (Invardia 2026-11-04: this route does NOT read the uplink's
      x-ait-uplink-code - the same key under that header answered 401 live) -> { environmentId, environmentName, kind, handle, tenantId, customer,
      managedBy, displayName }. Returns @{ Ok; Value (the fields EPS keeps, or $null); Reason }. Never throws; the key is
      never in Reason.
    #>
    param([Parameter(Mandatory)][string]$Key, [string]$Endpoint = $script:EpsUplinkEndpoint)
    if ("$Endpoint" -notmatch '^https://') { return @{ Ok = $false; Value = $null; Reason = 'refused: the uplink endpoint must be https' } }
    $url = "https://$(([uri]$Endpoint).Authority)/api/enrollments/environment"
    try { $r = Invoke-EpsUplinkInvardiaCall -Method 'GET' -Uri $url -Headers @{ 'X-Invardia-Install-Key' = "$Key".Trim(); Accept = 'application/json' } -Body $null }
    catch { return @{ Ok = $false; Value = $null; Reason = "failed: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Key $Key -Max 200)" } }
    $status = [int]$r.Status
    if ($status -lt 200 -or $status -ge 300) { return @{ Ok = $false; Value = $null; Reason = "HTTP $status" } }
    $b = try { "$($r.Body)" | ConvertFrom-Json } catch { $null }
    $name = if ($b) { ConvertTo-EpsUplinkRedacted -Text "$($b.displayName)" -Key $Key -Max 120 } else { '' }
    if (-not "$name".Trim()) { return @{ Ok = $false; Value = $null; Reason = "HTTP $status without a displayName" } }
    @{ Ok = $true; Reason = "HTTP $status"; Value = [ordered]@{ displayName = "$name".Trim(); environmentName = (ConvertTo-EpsUplinkRedacted -Text "$($b.environmentName)" -Key $Key -Max 120)
        handle = (ConvertTo-EpsUplinkRedacted -Text "$($b.handle)" -Key $Key -Max 80); kind = (ConvertTo-EpsUplinkRedacted -Text "$($b.kind)" -Key $Key -Max 40) } }
}

# ---------------------------------------------------------------------------------------------------- SECIMG-1
# The Security image release overview (owner 2026-11-25: "it must also go into each solutions, so we have a Baseline Image
# Security Update release log menu item" / "both shown in invardia + solutions"; the read path agreed with Invardia
# 2026-11-26). GET /api/updates/entrapolicysuite/security-image-releases needs the install key, and only the engine may
# read it (the web identity holds no Key Vault right): the ENGINE reads the list right after each heartbeat (every 4 h)
# and once after an image-only update (the update job's mark eps.Setting 'update.secimg-refresh' - that job never reads
# the key), and keeps it in eps.SecurityImageRelease; the web app only reads that table. A good answer replaces the rows in
# one transaction; a refused (401) or failed read keeps the last good rows and sets only the status (eps.UplinkState
# 'secimg.status': ok | key | unreachable, checkedAt, fetchedAt + generatedAt of the last good read). TELEMETRY-SAME-1:
# the rows are Invardia's values as given - nothing is computed here.
$script:EpsSecImgStatusName = 'secimg.status'
$script:EpsSecImgRefreshName = 'update.secimg-refresh'
$script:EpsSecImgMaxRows = 1000

function ConvertTo-EpsSecImgRows {
    <# PURE. Invardia's answer { generatedAt, days, rows: [ { product, version, detectedAt, startedAt, rings: [{ ring, at }],
       hoursToNewestRing, newestRing, inProgress, replaced, what } ] } -> @{ Ok; Rows; GeneratedAt; Reason }. Every value
       checked, none invented: a time ISO UTC or $null, version $null = detected (no release yet), a ring 0..3 (one entry per
       ring), a number or $null, true / false or $null; another product's row is left out; at most 1000 rows. -Key: the
       install key - a text that carries it is never kept. #>
    param([AllowNull()]$Body, [AllowEmptyString()][string]$Key = '')
    $no = { param($r) @{ Ok = $false; Rows = @(); GeneratedAt = $null; Reason = $r } }
    $b = $Body
    if ($b -is [string]) { if (-not $b.Trim().StartsWith('{')) { return (& $no 'the answer is not JSON') }; $b = try { $b | ConvertFrom-Json -Depth 10 } catch { $null } }
    if ($null -eq $b -or -not $b.PSObject.Properties['rows']) { return (& $no 'the answer carries no rows') }
    $k = "$Key".Trim()
    $txt = { param($v, [int]$max) if ($null -eq $v -or $v -is [bool] -or "$v".Trim() -eq '') { return $null }; $s = "$v".Trim(); if ($k -and $s.Contains($k)) { $s = $s.Replace($k, '***') }; if ($s.Length -gt $max) { $s = $s.Substring(0, $max) }; $s }
    $num = { param($v) if ($null -eq $v -or $v -is [bool]) { return $null }; $d = 0.0; if ([double]::TryParse("$v", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d) -and -not [double]::IsNaN($d) -and -not [double]::IsInfinity($d)) { $d } else { $null } }
    $ring = { param($v) if ($null -eq $v -or $v -is [bool]) { return $null }; $n = 0; if ([int]::TryParse("$v", [ref]$n) -and $n -ge 0 -and $n -le 3) { $n } else { $null } }
    $flag = { param($v) if ($v -is [bool]) { $v } else { $null } }
    $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($b.rows)) {
        if ($null -eq $r -or $r -is [string] -or $r -is [ValueType]) { continue }
        if ($rows.Count -ge $script:EpsSecImgMaxRows) { break }
        $prod = "$($r.product)".Trim().ToLowerInvariant()
        if ($prod -and $prod -ne $script:EpsUplinkProduct) { continue }
        $seen = @{}
        $rings = @(foreach ($g in @($r.rings)) {
            if ($null -eq $g -or $g -is [string] -or $g -is [ValueType]) { continue }
            $n = & $ring $g.ring
            if ($null -eq $n -or $seen.ContainsKey($n)) { continue }
            $seen[$n] = $true
            [ordered]@{ ring = $n; at = (ConvertTo-EpsUplinkIso $g.at) }
        })
        $rows.Add([ordered]@{
            product = $script:EpsUplinkProduct; version = (& $txt $r.version 50)
            detectedAt = (ConvertTo-EpsUplinkIso $r.detectedAt); startedAt = (ConvertTo-EpsUplinkIso $r.startedAt)
            rings = @($rings | Sort-Object { $_.ring })
            hoursToNewestRing = (& $num $r.hoursToNewestRing); newestRing = (& $ring $r.newestRing)
            inProgress = (& $flag $r.inProgress); replaced = (& $flag $r.replaced); what = (& $txt $r.what 400) })
    }
    @{ Ok = $true; Rows = @($rows); GeneratedAt = (ConvertTo-EpsUplinkIso $b.generatedAt); Reason = "$($rows.Count) row(s)" }
}

function Get-EpsSecImgReleasesFromInvardia {
    <# GET https://<uplink host>/api/updates/entrapolicysuite/security-image-releases?days=365 with the install key in
       X-Invardia-Install-Key (as Get-EpsInvardiaEnvironment). -> @{ Status (ok | key | unreachable); Rows; GeneratedAt;
       Reason }: 401 = key (the key was not accepted), any other answer or no answer = unreachable. Never throws; the key
       is never in Reason or a row. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Key, [string]$Endpoint = $script:EpsUplinkEndpoint, [int]$Days = 365)
    $no = { param($s, $r) @{ Status = $s; Rows = @(); GeneratedAt = $null; Reason = $r } }
    if (-not "$Key".Trim()) { return (& $no 'key' 'no install key') }
    if ("$Endpoint" -notmatch '^https://') { return (& $no 'unreachable' 'refused: the uplink endpoint must be https') }
    $d = if ($Days -in 7, 30, 90, 365) { $Days } else { 365 }
    $url = "https://$(([uri]$Endpoint).Authority)/api/updates/$($script:EpsUplinkProduct)/security-image-releases?days=$d"
    try { $r = Invoke-EpsUplinkInvardiaCall -Method 'GET' -Uri $url -Headers @{ 'X-Invardia-Install-Key' = "$Key".Trim(); Accept = 'application/json' } -Body $null }
    catch { return (& $no 'unreachable' "not reachable: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Key $Key -Max 200)") }
    $status = [int]$r.Status
    if ($status -eq 401) { return (& $no 'key' 'HTTP 401: the install key was not accepted') }
    if ($status -ne 200) { return (& $no 'unreachable' "HTTP $status") }
    $c = ConvertTo-EpsSecImgRows -Body $r.Body -Key $Key
    if (-not $c.Ok) { return (& $no 'unreachable' "HTTP 200 but $($c.Reason)") }
    @{ Status = 'ok'; Rows = @($c.Rows); GeneratedAt = $c.GeneratedAt; Reason = "HTTP 200: $(@($c.Rows).Count) release(s)" }
}

function Save-EpsSecImgReleases {
    <# A good read -> eps.SecurityImageRelease replaced and the status 'ok' written, in ONE transaction (all or nothing). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Result, [datetime]$NowUtc = [datetime]::UtcNow)
    $sqlTime = { param($iso) if ($iso) { "$iso".TrimEnd('Z') } else { $null } }   # 'yyyy-MM-ddTHH:mm:ss' (UTC) for DATETIME2
    $items = @(foreach ($r in @($Result.Rows)) {
        [ordered]@{ p = "$($r.product)"; v = $r.version; d = (& $sqlTime $r.detectedAt); s = (& $sqlTime $r.startedAt)
            g = (ConvertTo-Json -InputObject @($r.rings) -Depth 3 -Compress); h = $r.hoursToNewestRing; n = $r.newestRing; i = $r.inProgress; x = $r.replaced; w = $r.what } })
    $j = ConvertTo-Json -InputObject $items -Depth 4 -Compress
    $at = ConvertTo-EpsUplinkIso $NowUtc
    $st = ConvertTo-Json -Compress -InputObject ([ordered]@{ status = 'ok'; checkedAt = $at; fetchedAt = $at; generatedAt = $Result.GeneratedAt })
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $j; f = $NowUtc; st = $st; n = $script:EpsSecImgStatusName } -Query @'
SET XACT_ABORT ON; SET NOCOUNT ON; BEGIN TRAN;
DELETE FROM eps.SecurityImageRelease;
INSERT INTO eps.SecurityImageRelease (Product, Version, DetectedAtUtc, StartedAtUtc, RingsJson, HoursToNewestRing, NewestRing, InProgress, Replaced, What, FetchedAtUtc)
SELECT x.p, x.v, x.d, x.s, x.g, x.h, x.n, x.i, x.x, x.w, @f FROM OPENJSON(@j) WITH (p NVARCHAR(60) '$.p', v NVARCHAR(50) '$.v', d DATETIME2 '$.d', s DATETIME2 '$.s', g NVARCHAR(1000) '$.g', h DECIMAL(12, 2) '$.h', n INT '$.n', i BIT '$.i', x BIT '$.x', w NVARCHAR(400) '$.w') AS x;
MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @st, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @st);
COMMIT;
'@ | Out-Null
}

function Set-EpsSecImgStatus {
    <# A read that did not give a list: ONLY the status (key | unreachable) and the time of the try - the last good rows,
       their fetchedAt and generatedAt stay as they were. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('key', 'unreachable')][string]$Status, [datetime]$NowUtc = [datetime]::UtcNow)
    $old = try { $t = "$((Get-EpsUplinkState -ConnectionString $ConnectionString)[$script:EpsSecImgStatusName])"; if ($t.Trim()) { $t | ConvertFrom-Json } } catch { $null }
    $keep = { param($v) if ($v -is [datetime]) { ConvertTo-EpsUplinkIso $v } elseif ("$v".Trim()) { ConvertTo-EpsUplinkIso "$v" } else { $null } }
    Set-EpsUplinkState -ConnectionString $ConnectionString -Name $script:EpsSecImgStatusName -Value (ConvertTo-Json -Compress -InputObject ([ordered]@{
        status = $Status; checkedAt = (ConvertTo-EpsUplinkIso $NowUtc); fetchedAt = $(if ($old) { & $keep $old.fetchedAt }); generatedAt = $(if ($old) { & $keep $old.generatedAt }) }))
}

function Invoke-EpsSecImgRefresh {
    <# One read of this install's security image releases, kept for the page. -> @{ Status (ok | key | unreachable |
       error); Rows (the count kept); Reason }. Never throws; the key is never in Reason. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][AllowEmptyString()][string]$Key, [string]$Endpoint = $script:EpsUplinkEndpoint, [datetime]$NowUtc = [datetime]::UtcNow)
    $f = Get-EpsSecImgReleasesFromInvardia -Key $Key -Endpoint $Endpoint
    try {
        if ($f.Status -eq 'ok') { Save-EpsSecImgReleases -ConnectionString $ConnectionString -Result $f -NowUtc $NowUtc; return @{ Status = 'ok'; Rows = @($f.Rows).Count; Reason = $f.Reason } }
        Set-EpsSecImgStatus -ConnectionString $ConnectionString -Status $f.Status -NowUtc $NowUtc
        @{ Status = $f.Status; Rows = 0; Reason = "$($f.Reason) - the last good list is kept" }
    } catch { @{ Status = 'error'; Rows = 0; Reason = "not stored: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Key $Key -Max 200)" } }
}

function Read-EpsSecImgRefreshMark {
    <# The update job's mark after an image-only update (eps.Setting 'update.secimg-refresh'), taken: read and cleared at
       once, so ONE support link run reads the list for it (a run that cannot read it does not make the mark loop). '' = none. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $m = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsSecImgRefreshName } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim() } catch { '' }
    if ($m) { try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsSecImgRefreshName } -Query "UPDATE eps.Setting SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (support link)' WHERE Name = @n AND Value <> N''" | Out-Null } catch { } }
    $m
}

# ---------------------------------------------------------------------------------------------------- the support state
function ConvertFrom-EpsUplinkSupportAnswer {
    <#
      PURE. SECAUDIT-1a: the support state in the heartbeat ANSWER. Invardia's answer (apps/front/src/uplink.ts, 2026-11-01)
      carries `support: { state: 'open', level, maxUntil, reason, ticketNumber?, openedBy } | { state: 'closed' }` next to
      `environmentId`; the framework's event shape `{ environmentId, product, reason, ticketNumber?, openedBy, maxUntil }`
      is read too (as `supportEvents`, another product's skipped). Every value checked; maxUntil never more than 24 h
      ahead (Invardia's own ceiling). $null = the answer says nothing about support (keep what is recorded).
    #>
    param($Body, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Body) { return $null }
    try { if ($Body -is [string]) { if (-not $Body.Trim().StartsWith('{')) { return $null }; $Body = $Body | ConvertFrom-Json -Depth 10 } } catch { return $null }
    $plain = { param($v, $n) $s = "$v".Trim() -replace '[\u0000-\u001f\u007f<>]', ' '; if ($s.Length -gt $n) { $s = $s.Substring(0, $n) }; $s }
    $env = "$($Body.environmentId)".Trim().ToLowerInvariant(); if ($env -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $env = '' }
    $src = $Body.support
    if (-not $src -and $Body.supportEvents) {
        $mine = @(@($Body.supportEvents) | Where-Object { $_ -and (-not "$($_.product)" -or "$($_.product)".Trim().ToLowerInvariant() -eq $script:EpsUplinkProduct) })
        $src = @($mine | Sort-Object { if ($_.maxUntil -is [datetime]) { $_.maxUntil.ToUniversalTime().ToString('o') } else { "$($_.maxUntil)" } } -Descending)[0]
        if ($src -and -not $src.state) { $src | Add-Member -NotePropertyName state -NotePropertyValue 'open' -Force }
        if ($src -and -not $env -and "$($src.environmentId)" -match '^[0-9a-fA-F-]{36}$') { $env = "$($src.environmentId)".ToLowerInvariant() }
    }
    if (-not $src) { return $null }
    $state = "$($src.state)".Trim().ToLowerInvariant()
    if ($state -notin 'open', 'closed') { return $null }
    if ($state -eq 'closed') { return @{ State = 'closed'; EnvironmentId = $env; Level = ''; Reason = ''; TicketNumber = ''; OpenedBy = ''; MaxUntilUtc = $null } }
    # ConvertFrom-Json (PowerShell 7) already turns an ISO text into a [datetime] - take either, nothing else
    $mu = $null; $rawMu = $src.maxUntil
    if ($rawMu -is [datetime]) { $mu = if ($rawMu.Kind -eq 'Local') { $rawMu.ToUniversalTime() } else { [datetime]::SpecifyKind($rawMu, 'Utc') } }
    elseif ("$rawMu" -match '^\d{4}-\d{2}-\d{2}T') { try { $mu = [datetime]::Parse("$rawMu", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { } }
    if (-not $mu) { return $null }   # an open without a valid maxUntil is not an open
    $ceil = $NowUtc.AddHours(24); if ($mu -gt $ceil) { $mu = $ceil }
    $lvl = "$($src.level)".Trim().ToLowerInvariant(); if ($lvl -notmatch '^[a-z][a-z0-9-]{1,49}$') { $lvl = '' }
    $tn = "$($src.ticketNumber)".Trim(); if ($tn -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,39}$') { $tn = '' }
    @{ State = 'open'; EnvironmentId = $env; Level = $lvl; Reason = (& $plain $src.reason 300); TicketNumber = $tn; OpenedBy = (& $plain $src.openedBy 200); MaxUntilUtc = [datetime]::SpecifyKind($mu, 'Utc') }
}

function ConvertFrom-EpsUplinkConsent {
    <#
      PURE. framework SUPPORT ACCESS point 2 (owner 2026-11-04 "none, read, troubleshoot/setup"): `supportConsent: { level,
      appId? }` in the heartbeat answer. level 'setup' -> 'setup' (read + admin only during an open
      session); 'troubleshoot', 'read' and 'none' as sent (read stays read); an unknown word -> 'none'; a missing / empty level -> $null (doubt - keep the last). appId only as a
      lower-case GUID. $null = the answer carries no consent (keep the last one).
    #>
    param($Body)
    if ($null -eq $Body) { return $null }
    try { if ($Body -is [string]) { if (-not $Body.Trim().StartsWith('{')) { return $null }; $Body = $Body | ConvertFrom-Json -Depth 10 } } catch { return $null }
    $c = $Body.supportConsent
    if ($null -eq $c) { return $null }
    $l = "$($c.level)".Trim().ToLowerInvariant()
    # SUPPORT-ACCESS-1 pt 2 (as PIM, review I): 'read' stays read (never admin); a MISSING or EMPTY level is doubt - nothing is
    # kept from this answer (the last consent stays); an UNKNOWN level word is 'none'
    if (-not $l) { return $null }
    $level = if ($l -in 'setup', 'troubleshoot', 'read', 'none') { $l } else { 'none' }
    $app = "$($c.appId)".Trim().ToLowerInvariant(); if ($app -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $app = '' }
    @{ Level = $level; AppId = $app }
}

function Test-EpsSupportWithinConsent {
    <#
      PURE. A session can never exceed the consent (SUPPORT ACCESS point 2): an OPEN session is kept only while the kept
      consent ('<level>|<appId>') gives admin in a session - troubleshoot or setup, THE one rule the support job applies too
      (Test-EpsSupportLevelGivesAdmin, framework SECAUDIT-1a 2b); read / none / no consent = recorded as a refused open.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Consent)
    if ($State.State -ne 'open') { return $State }
    $lvl = ("$Consent".Split('|'))[0]
    if (Test-EpsSupportLevelGivesAdmin $lvl) { return $State }
    # treated as CLOSED (an earlier open one closes too), with the refusal audited by Save-EpsSupportState
    $why = "the customer's support consent is '$(if ($lvl) { $lvl } else { 'not received yet' })', not troubleshoot or setup"
    @{ State = 'closed'; EnvironmentId = $State.EnvironmentId; Level = ''; Reason = ''; TicketNumber = ''; OpenedBy = ''; MaxUntilUtc = $null
       Refused = @{ Why = $why; TicketNumber = $State.TicketNumber; OpenedBy = $State.OpenedBy; Level = $State.Level } }
}

function Save-EpsSupportState {
    <#
      Records the support state (eps.SupportEvent): a change of state = a new row + an audit row (support.state.change);
      the same state again = only LastSeenUtc / MaxUntilUtc move. A 'closed' with nothing open before records nothing.
      It records only - it grants no access. Returns the plain line.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$State, [datetime]$NowUtc = [datetime]::UtcNow)
    $refusedLine = ''
    if ($State.Refused) {
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.refused' -Actor 'Invardia (heartbeat answer)' -ActorSource 'job' -Target 'SupportEvent' `
            -Reason "framework SUPPORT ACCESS: $($State.Refused.Why)" -Outcome 'refused' -After @{ ticket = $State.Refused.TicketNumber; openedBy = $State.Refused.OpenedBy; level = $State.Refused.Level })
        $refusedLine = "support: an open session was REFUSED ($($State.Refused.Why)); "
    }
    $last =@(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) SupportEventId, State, AccessLevel, Reason, TicketNumber, OpenedBy, MaxUntilUtc FROM eps.SupportEvent ORDER BY SupportEventId DESC')[0]
    $same = $last -and "$($last.State)" -eq $State.State -and ($State.State -eq 'closed' -or ("$($last.TicketNumber)" -eq "$($State.TicketNumber)" -and "$($last.OpenedBy)" -eq "$($State.OpenedBy)" -and "$($last.AccessLevel)" -eq "$($State.Level)"))
    $nul = { param($s) if ("$s") { "$s" } else { $null } }
    if ($same) {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $last.SupportEventId; t = $NowUtc; m = $State.MaxUntilUtc } -Query 'UPDATE eps.SupportEvent SET LastSeenUtc = @t, MaxUntilUtc = @m WHERE SupportEventId = @id' | Out-Null
    } elseif ($State.State -eq 'closed' -and (-not $last -or "$($last.State)" -eq 'closed')) {
        return "$($refusedLine)support: closed (nothing was open)"
    } else {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $NowUtc; s = $State.State; l = (& $nul $State.Level); r = (& $nul $State.Reason); n = (& $nul $State.TicketNumber); o = (& $nul $State.OpenedBy); m = $State.MaxUntilUtc; e = $(if ($State.EnvironmentId) { [guid]$State.EnvironmentId }) } `
            -Query 'INSERT INTO eps.SupportEvent (ReceivedAtUtc, LastSeenUtc, State, AccessLevel, Reason, TicketNumber, OpenedBy, MaxUntilUtc, EnvironmentId) VALUES (@t, @t, @s, @l, @r, @n, @o, @m, @e)' | Out-Null
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.state.change' -Actor 'Invardia (heartbeat answer)' -ActorSource 'job' -Target 'SupportEvent' `
            -Reason 'framework SECAUDIT-1a: recorded only - no access is granted from it yet' -Outcome 'ok' `
            -Before $(if ($last) { @{ state = "$($last.State)"; ticket = "$($last.TicketNumber)" } }) -After @{ state = $State.State; level = $State.Level; ticket = $State.TicketNumber; openedBy = $State.OpenedBy; maxUntilUtc = (ConvertTo-EpsUplinkIso $State.MaxUntilUtc) })
    }
    if ($State.State -eq 'open') { "support: OPEN until $(ConvertTo-EpsUplinkIso $State.MaxUntilUtc)$(if ($State.TicketNumber) { " (ticket $($State.TicketNumber))" })$(if ($State.Level) { ", level $($State.Level)" }) - recorded only, nothing granted" }
    else { "$($refusedLine)support: closed - recorded" }
}

# ---------------------------------------------------------------------------------------------------- state
function Get-EpsUplinkState {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $h = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Value FROM eps.UplinkState')) { if ($r.Value -isnot [DBNull]) { $h["$($r.Name)"] = "$($r.Value)" } }
    $h
}
$script:EpsSupportLinkAmberAfter = 3   # SUPPORT-LINK-1: amber only after this many undelivered cycles in a row
function Get-EpsSupportLinkCycleStatus {
    <# PURE. SUPPORT-LINK-1 (owner 2026-11-10, relayed by PIM: "must go into all solutions"): the run status of one
       Invardia support link cycle. A cycle that could not deliver (-Stopped: anything but 'budget', which is the rate
       budget and not a failure) counts; a delivered cycle resets the count. Amber (PartlyFailed) only from the 3rd
       undelivered cycle in a row; before that the run is Succeeded with an info line. The customer is never mailed
       about it - Invardia sees a missing heartbeat itself.
       -> @{ Status; Failed (the count to keep); Text (the run's line, $null = none) } #>
    param([AllowEmptyString()][string]$Stopped, [int]$FailedBefore = 0)
    if (-not $Stopped) { return @{ Status = 'Succeeded'; Failed = 0; Text = $null } }
    if ($Stopped -eq 'budget') { return @{ Status = 'Succeeded'; Failed = 0; Text = 'stopped: budget' } }
    $n = [math]::Max(0, $FailedBefore) + 1
    if ($n -ge $script:EpsSupportLinkAmberAfter) {
        return @{ Status = 'PartlyFailed'; Failed = $n; Text = "$n cycles in a row could not be delivered to Invardia support; retried next cycle (last: $Stopped)" }
    }
    @{ Status = 'Succeeded'; Failed = $n; Text = "$(if ($n -eq 1) { '1 report could not be delivered' } else { "$n cycles in a row could not be delivered" }); it is retried next cycle ($Stopped)" }
}
function Set-EpsUplinkState {
    # $Value untyped on purpose: a [string] parameter turns $null into '' - $null clears the row's value (NULL)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [AllowNull()]$Value)
    if ($null -ne $Value) { $Value = "$Value"; if ($Value.Length -gt 4000) { $Value = $Value.Substring(0, 4000) } }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $Name; v = $Value } `
        -Query 'MERGE eps.UplinkState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null
}
function ConvertFrom-EpsUplinkTime { param([string]$Text) try { [datetime]::Parse($Text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } }

# ---------------------------------------------------------------------------------------------------- refused records
# framework lesson 2026-11-08 (SI #1155): "a failure that repeats on the SAME input every run is deterministic - after the
# retries change the input or escalate, never retry forever". A record Invardia refuses for what it IS (400 / 409 / 413 /
# 422) is resent on the next cycles; after EpsUplinkRefusedMax refusals in a row it is skipped. A refusal of the CALL (401 /
# 403 the key, 429 the rate, 5xx / network) is never counted: those stop the cycle and the record goes next time.
$script:EpsUplinkRefusedMax = 3
function Test-EpsUplinkRecordRefusal {
    <# PURE. Is this answer a refusal of the record itself (the same record will be refused again)? #>
    param($Result)
    [bool]($Result -and -not $Result.Ok -and -not $Result.Budget -and [int]$Result.Status -in 400, 409, 413, 422)
}
function Step-EpsUplinkRefusal {
    <# Counts one more refusal of the record -Name (kept in eps.UplinkState); $true = refused EpsUplinkRefusedMax times in
       a row: skip it (the count stays at the limit until a success clears it). A refusal of the call (not of the record) counts nothing: $false. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$State = @{}, [Parameter(Mandatory)][string]$Name, $Result)
    if (-not (Test-EpsUplinkRecordRefusal $Result)) { return $false }
    $n = 0; [void][int]::TryParse("$($State[$Name])", [ref]$n); $n++
    # at the limit it STAYS at the limit (every further refused record of this job is skipped at once) until a success clears it
    if ($n -ge $script:EpsUplinkRefusedMax) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name $Name -Value "$($script:EpsUplinkRefusedMax)"; $State[$Name] = "$($script:EpsUplinkRefusedMax)"; return $true }
    Set-EpsUplinkState -ConnectionString $ConnectionString -Name $Name -Value "$n"; $State[$Name] = "$n"
    $false
}
function Clear-EpsUplinkRefusal {
    <# A record that went through: its refusal count (if any) is cleared. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$State = @{}, [Parameter(Mandatory)][string]$Name)
    if ($State.ContainsKey($Name)) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name $Name -Value $null; $State.Remove($Name) }
}

# ---------------------------------------------------------------------------------------------------- the cycle
function ConvertFrom-EpsUplinkSupersededBy {
    <# PURE. The heartbeat answer's `supersededBy` (a licence id: letters, digits, . _ -), or '' (none / not a plain id). #>
    param([AllowNull()]$Body)
    try { if ($Body -is [string]) { if (-not $Body.Trim().StartsWith('{')) { return '' }; $Body = $Body | ConvertFrom-Json -Depth 10 } } catch { return '' }
    if ($null -eq $Body) { return '' }
    $v = $Body.PSObject.Properties['supersededBy']; if (-not $v -or $v.Value -isnot [string]) { return '' }
    $s = $v.Value.Trim(); if ($s -match '^[A-Za-z0-9._-]{1,100}$') { return $s }
    ''
}

function Invoke-EpsUplinkCycle {
    <#
    .SYNOPSIS
        One uplink cycle (the Uplink job). Returns @{ Mode ('disabled' | 'identified'); Posts; Heartbeat; Runs; Alerts;
        Support; Stopped; Lines }. Never throws. -Log { param($level, $msg) } gets every line.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$TenantId = $env:EPS_TENANT_ID, [datetime]$NowUtc = [datetime]::UtcNow,
          [int]$PauseMs = $script:EpsUplinkPauseMs, [int]$RoundWaitMs = $script:EpsUplinkRoundWaitMs, [string]$WebUrl = $env:EPS_WEB_URL, [string]$Endpoint = $script:EpsUplinkEndpoint, [scriptblock]$Log = { param($l, $m) })
    $res = @{ Mode = 'disabled'; Posts = 0; Rounds = 1; Heartbeat = ''; Environment = ''; Runs = 0; Alerts = 0; Skipped = 0; Refused = 0; Support = ''; Stopped = ''; SecImg = ''; Lines = [System.Collections.Generic.List[string]]::new() }
    $say = { param($l, $m) $res.Lines.Add($m); & $Log $l $m }
    $finish = { param($line) try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'last' -Value "$(ConvertTo-EpsUplinkIso $NowUtc) $line" } catch { }; $res }
    # UPDATE-RETRY-AFTER-1: this cycle is one heartbeat "beat" - once an Invardia call in it met a 503 / 429 it gave up on,
    # no further Invardia call is asked in this beat (Invoke-EpsInvardiaRetry answers 503 at once); cleared when the cycle ends
    $script:EpsInvardiaBeat = @{ Met = '' }
    try {
        # SECIMG-1: an image-only update asked for ONE read of the security image releases - taken (cleared) first, so a
        # run that stops early (switched off, no key) never leaves it for the next start
        $secMark = Read-EpsSecImgRefreshMark -ConnectionString $ConnectionString
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Enabled' -Default 'true')" -ne 'true') { & $say 'Info' 'uplink: switched off (Uplink.Enabled) - nothing sent'; return (& $finish 'disabled: switched off (Uplink.Enabled)') }
        $k = Get-EpsUplinkKey
        if (-not $k.Key) { & $say 'Info' "Invardia support link: disabled - $($k.Reason); nothing sent (identified only, never anonymous)"; return (& $finish "disabled: $($k.Reason)") }
        $key = $k.Key; $res.Mode = 'identified'
        # SECIMG-1: the read itself (after the heartbeat, or once for the update's mark) - never more than once per cycle
        $secRead = {
            param($why)
            if ($res.SecImg) { return }
            $si = Invoke-EpsSecImgRefresh -ConnectionString $ConnectionString -Key $key -Endpoint $Endpoint -NowUtc $NowUtc
            $res.SecImg = "$($si.Status)"
            & $say $(if ($si.Status -eq 'ok') { 'Info' } else { 'Warning' }) "Invardia support link: security image releases ($why): $($si.Status) - $($si.Reason)"
        }
        # INSTALL-PRO: the licence fields once per cycle (a read failure = community, never a stop)
        $script:EpsUplinkLicenceFields = $null
        if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { $lv = Get-EpsLicence -ConnectionString $ConnectionString -TenantId "$TenantId".ToLowerInvariant() -Refresh; $script:EpsUplinkLicenceFields = Get-EpsLicenceUplinkFields -License $lv.License -TenantId "$TenantId".ToLowerInvariant() } catch { $script:EpsUplinkLicenceFields = $null } }
        $host_ = ([uri]$Endpoint).Host
        $st = Get-EpsUplinkState -ConnectionString $ConnectionString
        $post = {
            param([System.Collections.IDictionary]$rec)
            if ($res.Posts -ge $script:EpsUplinkMaxPosts) { return @{ Ok = $false; Status = 0; Reason = 'budget'; Budget = $true } }
            # a new round waits >= 65 s (the 30 / min limit has passed); inside a round 2.5 s apart
            if ($res.Posts -gt 0 -and ($res.Posts % $script:EpsUplinkRoundPosts) -eq 0) { & $script:EpsUplinkSleep $RoundWaitMs; $res.Rounds++ }
            elseif ($res.Posts -gt 0) { & $script:EpsUplinkSleep $PauseMs }
            $res.Posts++
            Send-EpsUplinkRecord -Record $rec -Key $key -Endpoint $Endpoint
        }
        $fail = { param($what, $r) $res.Stopped = "$what $($r.Reason)"; & $say 'Warning' "Invardia support link: $what to $host_ (identified) failed: $($r.Reason) - the cycle stops; the rest goes next cycle" }

        # 1. the heartbeat (every 4 h; an interval is sent only on a 2xx) - UPLINK-SLOT-1 (2.1.48): and at once when the
        # install runs a version the last heartbeat did not report (the ring proof and the fleet view wait on it)
        $lastHb = if ($st.heartbeat) { ConvertFrom-EpsUplinkTime $st.heartbeat }
        # SUP-2026-00663 (2026-11-20, 2.1.58): the 4 h clock runs from the last REGULAR heartbeat ('heartbeat.slot'), never
        # from the at-once heartbeat of a new version - that one (06:12Z after the 2.1.57 update) moved the clock, the
        # 10:01Z cycle found it 1 minute short ("not due") and internal sent no heartbeat for ~8 h. No slot kept yet
        # (before 2.1.58) = the last heartbeat, as before; a slot newer than the last heartbeat (the state set back by hand) =
        # the last heartbeat (the older of the two).
        $lastSlot = if ($st['heartbeat.slot']) { ConvertFrom-EpsUplinkTime $st['heartbeat.slot'] }
        if (-not $lastSlot -or ($lastHb -and $lastHb -lt $lastSlot)) { $lastSlot = $lastHb }
        $newVer = Test-EpsUplinkVersionUnreported -State $st -Version $Version
        $hbDue = -not $lastSlot -or ($NowUtc - $lastSlot).TotalMinutes -ge ($script:EpsUplinkHeartbeatHours * 60 - 10)
        if ($hbDue -or $newVer) {
            $facts = Get-EpsUplinkHeartbeatFacts -ConnectionString $ConnectionString -Version $Version
            if ($script:EpsUplinkSendBacklog) { $facts.UplinkBacklog = Get-EpsUplinkBacklog -ConnectionString $ConnectionString -State $st -NowUtc $NowUtc }
            $r = & $post (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc)
            if (-not $r.Ok -and $r.Status -in 400, 413, 422) {
                # Invardia names the refused fields (422 { error, fields }): only THOSE are left out of the one resend; a
                # refusal that names none (or names something else) - the liveness record only, as before (§8.17)
                $named = @(@($r.Fields) | ForEach-Object { "$_" } | Where-Object { $_ -match '^[A-Za-z]{1,40}$' })
                if ($named.Count -and -not @($named | Where-Object { $script:EpsUplinkNewHeartbeatFields -notcontains $_ }).Count) {
                    & $say 'Warning' "Invardia support link: heartbeat refused ($($r.Reason)) - sent once more without $($named -join ', ') (Invardia named them)"
                    $r = & $post (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Drop $named)
                    if ($r.Ok) { $res.Heartbeat = "ok (without $($named -join ', '))" }
                } else {
                    & $say 'Warning' "Invardia support link: heartbeat refused ($($r.Reason)) - sent once more without the newer fields (§8.17)"
                    $r = & $post (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -WithoutNewFields)
                    if ($r.Ok) { $res.Heartbeat = 'ok (without the newer fields)' }
                }
            } elseif ($r.Ok) { $res.Heartbeat = 'ok' }
            if (-not $r.Ok) { $res.Heartbeat = 'failed'; & $fail 'heartbeat' $r; if ($secMark) { & $secRead 'after the image-only update' }; return (& $finish "identified: heartbeat FAILED ($($r.Reason))") }
            Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat' -Value (ConvertTo-EpsUplinkIso $NowUtc)
            # 2.1.59: the at-once heartbeat runs OUTSIDE the 4 h schedule (the update starts the link), so it never sets the
            # slot, due or not - 2.1.58 let a due one set it (internal 12:55Z), and the schedule's 14:00Z cycle was then
            # 1 h 05 min after it: next heartbeat 18:00Z. With no slot kept yet, the regular clock stays where it was (the
            # heartbeat before this one).
            if ($hbDue -and -not $newVer) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat.slot' -Value (ConvertTo-EpsUplinkIso $NowUtc) }
            elseif ($newVer -and -not $st['heartbeat.slot'] -and $lastHb) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat.slot' -Value (ConvertTo-EpsUplinkIso $lastHb) }
            # 2.1.82 HEARTBEAT-CLOCK-1: the regular heartbeat's time is mirrored where the TICK can read it (eps.Setting - it
            # holds no right on eps.UplinkState): the schedule then counts its 4 h from the last SENT heartbeat, never from a
            # link run that sent none
            $slotNow = if ($hbDue -and -not $newVer) { $NowUtc } elseif ($newVer -and -not $st['heartbeat.slot'] -and $lastHb) { $lastHb } else { $null }
            if ($slotNow) { Set-EpsUplinkHeartbeatSlotMirror -ConnectionString $ConnectionString -SlotUtc $slotNow }
            if ("$Version" -match '^\d+\.\d+\.\d+(\.\d+)?$') { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat.version' -Value "$Version" }
            & $say 'Info' "Invardia support link: heartbeat sent ($($res.Heartbeat))$(if ($newVer) { " - at once: the install runs $Version, the last heartbeat did not say it" })"
            # framework SUPPORT ACCESS point 2: the customer's consent level from THIS identified heartbeat's answer only
            # (TLS + the install key) - kept in eps.UplinkState (the web app may only read it); absent = the last one kept
            $con = ConvertFrom-EpsUplinkConsent -Body $r.Body
            if ($con) { try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'support.consent' -Value "$($con.Level)|$($con.AppId)"; & $say 'Info' "Invardia support link: support consent $($con.Level)$(if ($con.AppId) { " (Support app $($con.AppId))" }) - kept" } catch { & $say 'Warning' "Invardia support link: the support consent could not be kept: $($_.Exception.Message)" } }
            $sup = ConvertFrom-EpsUplinkSupportAnswer -Body $r.Body -NowUtc $NowUtc
            # a session can never exceed the consent: with 'none' (or no consent ever received) an open session is recorded as refused
            if ($sup -and $sup.State -eq 'open') { $kept = try { "$((Get-EpsUplinkState -ConnectionString $ConnectionString)['support.consent'])" } catch { '' }; $sup = Test-EpsSupportWithinConsent -State $sup -Consent $kept }
            if ($sup) { try { $res.Support = Save-EpsSupportState -ConnectionString $ConnectionString -State $sup -NowUtc $NowUtc; & $say 'Info' $res.Support } catch { & $say 'Warning' "Invardia support link: the support state could not be recorded: $($_.Exception.Message)" } }
            # INSTALL-PRO (§100.39 / framework §12.6b, as PIM-Uplink): Invardia re-issued the licence -> `supersededBy: <licence id>`
            # in the answer; kept for the update job, which knocks for the successor (verified like any delivery)
            $sb = ConvertFrom-EpsUplinkSupersededBy -Body $r.Body
            if ($sb -and (Get-Command Set-EpsLicenceSupersededBy -ErrorAction SilentlyContinue)) { try { Set-EpsLicenceSupersededBy -ConnectionString $ConnectionString -LicenceId $sb; & $say 'Info' "Invardia support link: Invardia says the licence is superseded by $sb - the update job asks for it" } catch { & $say 'Warning' "Invardia support link: supersededBy not kept: $($_.Exception.Message)" } }
            # NAM-02: Invardia's environment name, read with each heartbeat; only a good answer replaces the kept one
            # (offline / refused = the last good name stays). Not a POST: outside the POST budget.
            $envr = Get-EpsInvardiaEnvironment -Key $key -Endpoint $Endpoint
            if ($envr.Ok) {
                $v = $envr.Value; $v.at = ConvertTo-EpsUplinkIso $NowUtc
                Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'environment' -Value ($v | ConvertTo-Json -Compress)
                $res.Environment = $v.displayName; & $say 'Info' "Invardia support link: environment name from Invardia: $($v.displayName)"
            } else { & $say 'Info' "Invardia support link: environment name not read ($($envr.Reason)) - the last one kept" }
            # SECIMG-1: this install's security image releases, read with each heartbeat (not a POST: outside the POST budget)
            & $secRead 'with the heartbeat'
        } else { $res.Heartbeat = 'not due'; & $say 'Info' "Invardia support link: heartbeat not due (last regular $(ConvertTo-EpsUplinkIso $lastSlot))" }
        # SECIMG-1: an image-only update's mark and no heartbeat in this cycle - the one read for it
        if ($secMark) { & $secRead 'after the image-only update' }

        # 2. the alerts (§8.19) - OFF by default: Invardia does not take the kind yet
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Alerts.Enabled' -Default 'true')" -eq 'true') {
            $open = @(Get-EpsUplinkAlerts -ConnectionString $ConnectionString -NowUtc $NowUtc)
            $openIds = @($open | ForEach-Object { $_.AlertId })
            # review (2.1.30): an update run going NOW may have sent eps.update.stopped itself before its own row is written - its episode
            # is never closed under it (else the next cycle would send it a second time)
            $updNow = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -3, SYSUTCDATETIME())") } catch { 0 }
            foreach ($name in @($st.Keys | Where-Object { $_ -like 'alert:*' })) { if ($openIds -notcontains $name.Substring(6) -and -not ($updNow -and $name -in 'alert:eps.update.stopped', 'alert:eps.update.blocked')) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name $name -Value $null } }   # closed: a new episode alerts at once
            $sentNow = 0
            foreach ($a in $open) {
                $ep = if ($st["alert:$($a.AlertId)"]) { try { $st["alert:$($a.AlertId)"] | ConvertFrom-Json } catch { $null } }
                $seen = if ($ep) { [int]$ep.seen + 1 } else { 1 }
                $lastSent = if ($ep) { ConvertFrom-EpsUplinkTime "$($ep.sentUtc)" }
                if ($lastSent -and ($NowUtc - $lastSent).TotalHours -lt $script:EpsUplinkAlertRepeatHours) {
                    Set-EpsUplinkState -ConnectionString $ConnectionString -Name "alert:$($a.AlertId)" -Value (@{ sentUtc = $ep.sentUtc; seen = $seen } | ConvertTo-Json -Compress); continue
                }
                if ($sentNow -ge $script:EpsUplinkAlertMax) { break }
                $rec = New-EpsUplinkAlertRecord -Alert $a -Count $seen -WebUrl $WebUrl -Version $Version -TenantId $TenantId -Key $key -NowUtc $NowUtc
                if (-not $rec) { continue }
                $r = & $post $rec
                if (-not $r.Ok -and -not $r.Budget -and (Step-EpsUplinkRefusal -ConnectionString $ConnectionString -State $st -Name "refused:alert:$($a.AlertId)" -Result $r)) {
                    # refused the same way $script:EpsUplinkRefusedMax cycles in a row: treated as sent for this repeat window
                    # (never resent every cycle), and the run records after it still go
                    Set-EpsUplinkState -ConnectionString $ConnectionString -Name "alert:$($a.AlertId)" -Value (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc); seen = 0; refused = $true } | ConvertTo-Json -Compress)
                    $res.Skipped++; Add-EpsUplinkSkip -ConnectionString $ConnectionString -State $st -NowUtc $NowUtc
                    & $say 'Warning' "Invardia support link: alert $($a.AlertId) refused $($script:EpsUplinkRefusedMax) cycles in a row ($($r.Reason)) - SKIPPED until it is due again"
                    continue
                }
                if (-not $r.Ok -and (Test-EpsUplinkRecordRefusal $r)) {
                    # refused for what it IS: resent next cycle, but it never stops the cycle - the run records still go
                    $res.Refused++
                    & $say 'Warning' "Invardia support link: alert $($a.AlertId) refused ($($r.Reason)) - refusal $($st["refused:alert:$($a.AlertId)"]) of $($script:EpsUplinkRefusedMax) in a row; the run records still go"
                    continue
                }
                if (-not $r.Ok) { if ($r.Budget) { $res.Stopped = 'budget' } else { & $fail "alert $($a.AlertId)" $r }; return (& $finish "identified: heartbeat $($res.Heartbeat), $($res.Alerts) alert(s), stopped ($($res.Stopped))") }
                Clear-EpsUplinkRefusal -ConnectionString $ConnectionString -State $st -Name "refused:alert:$($a.AlertId)"
                Set-EpsUplinkState -ConnectionString $ConnectionString -Name "alert:$($a.AlertId)" -Value (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc); seen = 0 } | ConvertTo-Json -Compress)
                $sentNow++; $res.Alerts++
            }
            if ($res.Alerts) { & $say 'Info' "Invardia support link: $($res.Alerts) alert record(s) sent" }
        }

        # 3. the run records, one watermark per job
        $held = @{}   # jobs whose oldest due record was refused this cycle: their later records wait (the watermark is per job)
        foreach ($run in (Get-EpsUplinkDueRuns -ConnectionString $ConnectionString -State $st -NowUtc $NowUtc)) {
            $jid = Get-EpsUplinkJobId $run.Job
            if ($held.ContainsKey($jid)) { continue }
            $endIso = [datetime]::SpecifyKind([datetime]$run.EndedAtUtc, 'Utc').ToString('o', [Globalization.CultureInfo]::InvariantCulture)
            $streak = if (Test-EpsRunIncomplete -Job "$($run.Job)" -Status "$($run.Status)" -HeldReason "$($run.HeldReason)") { Get-EpsJobRunStreak -ConnectionString $ConnectionString -Job "$($run.Job)" -EndedAtUtc ([datetime]$run.EndedAtUtc) } else { 0 }
            $r = & $post (New-EpsUplinkRunRecord -Run $run -Version $Version -TenantId $TenantId -Key $key -NowUtc $NowUtc -Streak $streak)
            if (-not $r.Ok) {
                if ($r.Budget) { $res.Stopped = 'budget'; & $say 'Info' "Invardia support link: $($script:EpsUplinkMaxPosts) POSTs this cycle ($($script:EpsUplinkMaxRounds) rounds) - the rest of the runs go next cycle"; break }
                if (-not (Test-EpsUplinkRecordRefusal $r)) { & $fail "run record $jid" $r; break }   # the CALL failed (key, rate, 5xx, network): stop, all go next cycle
                # framework lesson (2026-11-08, SI #1155): a refusal of the RECORD repeats on the same input every cycle. It never
                # blocks another job (the cycle goes on); its own job waits. After EpsUplinkRefusedMax cycles in a row of
                # refusals for that job, a refused record is SKIPPED (the watermark moves on) - never resent forever.
                if (Step-EpsUplinkRefusal -ConnectionString $ConnectionString -State $st -Name "refused:run:$jid" -Result $r) {
                    $res.Skipped++; Add-EpsUplinkSkip -ConnectionString $ConnectionString -State $st -NowUtc $NowUtc
                    & $say 'Warning' "Invardia support link: run record $jid ($($run.Status), ended $(ConvertTo-EpsUplinkIso $run.EndedAtUtc)) refused ($($r.Reason)) - $($script:EpsUplinkRefusedMax) cycles in a row for this job: SKIPPED, the runs after it go on"
                    Set-EpsUplinkState -ConnectionString $ConnectionString -Name "watermark:$jid" -Value $endIso
                    continue
                }
                $held[$jid] = $true; $res.Refused++
                & $say 'Warning' "Invardia support link: run record $jid refused ($($r.Reason)) - refusal $($st["refused:run:$jid"]) of $($script:EpsUplinkRefusedMax) in a row; its job's runs wait, every other job goes on"
                continue
            }
            Set-EpsUplinkState -ConnectionString $ConnectionString -Name "watermark:$jid" -Value $endIso
            $res.Runs++
            Clear-EpsUplinkRefusal -ConnectionString $ConnectionString -State $st -Name "refused:run:$jid"
        }
        if (($res.Skipped -or $res.Refused) -and -not $res.Stopped) { $res.Stopped = "refused by Invardia: $($res.Refused) record(s) waiting, $($res.Skipped) skipped after $($script:EpsUplinkRefusedMax) cycles in a row" }
        if ($res.Runs) { & $say 'Info' "Invardia support link: $($res.Runs) run record(s) sent in $($res.Rounds) round(s)" }
        & $finish "identified: heartbeat $($res.Heartbeat), $($res.Alerts) alert(s), $($res.Runs) run(s)$(if ($res.Stopped) { ", stopped ($($res.Stopped))" })"
    } catch {
        $res.Stopped = 'error'
        & $say 'Warning' "Invardia support link: the cycle failed: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Key $key -Max 300)"
        & $finish 'error: the cycle failed - see the job log'
    } finally { $script:EpsInvardiaBeat = $null }
}
