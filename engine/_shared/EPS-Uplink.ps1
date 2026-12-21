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
# 2.1.149 IU-STATE-HOURLY (owner 2026-12-17: "security must be visible at once, every install" - two installs applied the
# Microsoft image at 16:09Z / 16:24Z, Invardia showed "update ready - waiting" for hours because only the DAILY update run read
# the shared image-update job's state). The support link's identity (the engine) holds no ARM read on that job, and no right
# is added: every REGULAR heartbeat asks the update job (the identity that already reads it, id-eps-updater) for ONE fresh read
# through its own queue (the engine's existing Sender on eps-update; action 'image-state'). That short run stores the state
# ('update.runningImages' + 'update.imageUpdate', the same Save-EpsRunningImagesState as the daily run) and, when it CHANGED,
# starts the support link (the updater's existing start right, as after an update) - whose heartbeat then goes at once.
$script:EpsUplinkIuRefreshAfterMinutes = 30   # a stored state younger than this is not asked again
$script:EpsUplinkIuStaleMinutes = 150         # a state older than this (two hourly reads missed) says its age in imageUpdateWarning
$script:EpsUplinkImageStateSender = {
    param([string]$AcaJobName)
    if (-not (Get-Command Send-EpsJobMessage -ErrorAction SilentlyContinue)) { return @{ Ok = $false; Reason = 'the queue sender is not loaded' } }
    if (-not "$env:EPS_STORAGE_ACCOUNT") { return @{ Ok = $false; Reason = 'no storage account (EPS_STORAGE_ACCOUNT)' } }
    Send-EpsJobMessage -StorageAccount "$env:EPS_STORAGE_ACCOUNT" -AcaJobName $AcaJobName -Env @{ EPS_UPDATE_MODE = 'ImageState' }
}
function Set-EpsUplinkHeartbeatSlotMirror {
    # 2.1.82 HEARTBEAT-CLOCK-1: the last regular heartbeat's time into eps.Setting 'uplink.heartbeat-slot' (the tick's
    # Test-EpsUplinkHeartbeatDue reads it). Never throws: a failed write leaves the schedule counting from the last start.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][datetime]$SlotUtc)
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = 'uplink.heartbeat-slot'; v = $SlotUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (support link)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Uplink', @v, N'engine (support link)');")
    } catch { }
}
function Set-EpsUplinkOptOutBeatMark {
    # 2.1.125: the last report after a switch-off is handled - "<changedUtc>|<handledUtc>|<sent|refused|no-key>" into eps.Setting
    # 'uplink.optout-beat' (the tick reads it; the same write right as the heartbeat-slot mirror above). Never throws.
    # 2.1.125 review 16(b): read back - $true only when the mark reads back as written (the caller warns otherwise)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][datetime]$ChangedUtc, [Parameter(Mandatory)][datetime]$HandledUtc, [ValidateSet('sent', 'refused', 'no-key')][string]$Result = 'sent')
    $iso = { param([datetime]$t) $t.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    try {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsUplinkOptOutBeatSetting; v = "$(& $iso ([datetime]::SpecifyKind($ChangedUtc, 'Utc')))|$(& $iso ([datetime]::SpecifyKind($HandledUtc, 'Utc')))|$Result" } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (support link)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Uplink', @v, N'engine (support link)');")
        $want = "$(& $iso ([datetime]::SpecifyKind($ChangedUtc, 'Utc')))|$(& $iso ([datetime]::SpecifyKind($HandledUtc, 'Utc')))|$Result"
        "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsUplinkOptOutBeatSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim() -ceq $want
    } catch { $false }
}
$script:EpsUplinkAlertMax   = 10
$script:EpsUplinkAlertRepeatHours = 24
$script:EpsUplinkWorkerSilentMinutes = 60
$script:EpsUplinkFirstRunsHours = 24      # a job without a watermark: its runs of the last 24 h (no history dump)
$script:EpsRunWarningCodes = [ordered]@{ 'eps-src-0101' = 'no-data-source'; 'eps-rule-0101' = 'query-defect'; 'eps-rule-0102' = 'no-data-source'; 'eps-src-0102' = 'no-data-source'; 'eps-src-0103' = 'permission'; 'eps-rule-0103' = 'query-defect'; 'eps-src-0104' = 'permission'; 'eps-src-0106' = 'no-data-source'; 'eps-rule-0105' = 'customer-config' }   # 2.1.108 eps-rule-0105: a tagging rule names an Entra group that does not exist - the customer's rule (GROUP-MISSING-RULE-1). 2.1.105: eps-src-0104 = the identity report's partial run on an Exchange 401/403 - permission, the customer acts (as eps-src-0103 and the 401/403 run-failure mapping). TRUST-1 point 3: code -> CauseClass (framework closed list); the catalogue is internal/errors/errors.json
# 2.1.160: the words of a run that came to its end and left something out: such a run has no reason of its own, so its warning arrived with no class and no text
$script:EpsRunWarningWords = @{ 'eps-src-0101' = 'a source was not read, so the tags that need it were left as they are'; 'eps-rule-0101' = 'a rule condition failed, so the tags that need it were left as they are'; 'eps-rule-0102' = 'a Conditional Access policy could not be checked'
    'eps-src-0102' = 'a part of the identity report could not be read'; 'eps-src-0103' = 'the Intune devices could not be read'; 'eps-src-0104' = 'the Exchange recipients could not be read'; 'eps-src-0106' = 'a part of the identity report has not been read for 7 days'
    'eps-rule-0103' = 'some users could not be evaluated'; 'eps-rule-0105' = 'a tagging rule names a group that does not exist' }
$script:EpsRunWarningActions = @{ 'eps-src-0103' = 'customer'; 'eps-src-0104' = 'customer'; 'eps-rule-0105' = 'customer' }   # 2.1.105 review: a missing right is the customer's to grant (the catalogue's action); every other warning code: support
$script:EpsHungErrorCode = 'eps-run-0103'    # ROLL-HUNG-1 (2.1.60): a hung execution the update stopped (internal/errors/errors.json)
$script:EpsStoppedErrorCode = 'eps-run-0106'   # 2.1.160: ended-unknown (the one name of all products, Invardia 2026-12-19): the process ended in the middle, Azure gave no reason
$script:EpsTimeLimitErrorCode = 'eps-run-0109'   # 2.1.160: job-time-limit: the job's own watchdog ended it. (too-large is only for an end that Azure itself calls out of memory: EPS does not read that)
$script:EpsStallErrorCode = 'eps-run-0101'   # STALL-1: the run-stalled code in internal/errors/errors.json (handed over, never shipped) (Invardia 2026-11-10, prefix eps-)
$script:EpsUplinkSleep ={ param([int]$Ms) if ($Ms -gt 0) { Start-Sleep -Milliseconds $Ms } }   # a test counts the pauses

# ---- the closed lists (Invardia packages/core/src/uplink.ts + heartbeatstate.ts; framework §8.17 / §8.19) ----
$script:EpsUplinkLists = @{
    Kind            = @('heartbeat', 'run', 'alert', 'setup', 'health')   # 2.1.104: setup (UPLINK-SETUP) + health (HEALTH), each behind its own switch (EPS-UplinkKinds.ps1, EPS-Health.ps1)
    Outcome         = @('ok', 'warning', 'failed')
    Edition         = @('community', 'pro', 'trial')
    Hosting         = @('container', 'vm', 'arc')
    RuntimeIdentity = @('mi-container', 'mi-vm', 'mi-arc', 'spn-certificate', 'spn-secret')
    FixKind         = @('customer-config', 'product-defect')
    ErrorClass      = @('held-guard', 'partly-failed', 'queue-start-timeout', 'run-limit', 'permission', 'throttled', 'sql', 'timeout', 'upstream-error', 'unclassified', 'repeat-failure', 'run-stalled', 'force-cancelled', 'ended-unknown', 'job-time-limit', 'query-defect', 'no-data-source', 'customer-config', 'request-failed', 'not-converged')
    JobResult       = @('succeeded', 'failed', 'stopped', 'running')
    UpdaterResult   = @('succeeded', 'failed', 'nothing-to-do', 'waiting-for-grant')   # 2.1.99 JOBS-GRANT-REPORT-1: + waiting-for-grant (Invardia UPDATER_RESULTS, live 1.0.1635, 2026-12-07)
    MailJob         = @('present', 'missing')
    MailMode = @('graph', 'smtp')   # 2.1.74 (Invardia 2026-11-26, soft): sharedMailbox goes as graph
    MailErrorCode = @('denied', 'not-found', 'throttled', 'server', 'auth', 'network', 'other')   # 2.1.74, soft
    MailRestriction = @('verified', 'pending', 'not-verified', 'failed')   # 'pending': ONE-SENDER-1 D on the wire (Invardia 4bf16e37, 2026-11-26)
    SignInLayer     = @('signin-front', 'easyauth', 'none')
    # gaps (a) / (b) of the deterministic-failure lesson (Invardia 2026-11-08): eps.job.repeat-failure, eps.uplink.refused -
    # the same words must be in Invardia's ALERT_CATALOG.entrapolicysuite (packages/core/src/uplinkalert.ts)
    AlertId         = @('eps.tamper.foreign-change', 'eps.tamper.high', 'eps.ca.drift', 'eps.ca.policy-deleted', 'eps.ca.breakglass-exclusion-missing', 'eps.worker.silent', 'eps.job.repeat-failure', 'eps.uplink.refused', 'eps.update.stopped', 'eps.update.blocked', 'eps.job.throttle-stuck', 'eps.job.failed-daily', 'eps.job.silent-run', 'eps.licence.refused')   # eps.licence.refused: in Invardia's catalogue since 2026-12-07, taken here in 2.1.160; eps.update.blocked: STALE-RUN-1 (2.1.89, in Invardia's catalogue); the three eps.job.* : THROTTLE-IS-NORMAL / ALERT-QUIET-1 (2.1.103, live in Invardia's catalogue 1.0.1649)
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
    heartbeat = $script:EpsUplinkEnvelope + @('Ring', 'Outcome', 'Counts', 'EnvironmentName', 'Jobs', 'Update', 'Mail', 'SignIn', 'Database', 'SetupSteps', 'Endpoints', 'Pipeline', 'SupportAccess', 'SupportSqlAccess', 'SupportLevels', 'SupportSessions', 'BuildPool', 'UplinkBacklog', 'LicenceState', 'GraceUntil', 'LicenceId', 'docsVersion', 'Worker', 'OptionalComponents', 'LicenceUsage', 'LastRun', 'Published', 'Sizing', 'Alerts', 'Capabilities', 'Licences', 'ScopedDirectory')   # 'ScopedDirectory': 2.1.104 HEARTBEAT-FIELDS (any product, soft); 'Alerts': 2.1.103 ALERT-MAIL-1 pt 4 (accepted 2026-12-05, soft)
    # TRANSIENT-RETRY-1 (2.1.46): 'Retry' - Invardia's contract accepts it since 2026-11-15 (2d6b8a8c, invardia.com
    # 1.0.1093; server-first: an unknown key would refuse the whole record)
    # RUN-MONITOR-STALE-1 (2.1.47): 'EndedUtc' - accepted since 2026-11-15 (07a001b4, invardia.com 1.0.1094)
    run      = $script:EpsUplinkEnvelope + @('Job', 'Outcome', 'DurationMs', 'FailedStep', 'ErrorClass', 'FixKind', 'ErrorText', 'Counts', 'Reports', 'Retry', 'EndedUtc')
    # an alert carries Invardia's ALERT_FIELDS only (packages/core/src/uplinkalert.ts): NOT Hosting / RuntimeIdentity - a record with
    # them was refused 422 (internal, 2026-11-03 06:51, eps.tamper.foreign-change) and retried every run
    alert     = @($script:EpsUplinkEnvelope | Where-Object { $_ -notin 'Hosting', 'RuntimeIdentity' }) + @('AlertId', 'Severity', 'Measured', 'FirstSeenUtc', 'Count', 'Area', 'Job', 'ActionText', 'Link')
}
# the heartbeat fields newer than the liveness record (§8.17): left out on the one resend after a 4xx refusal
$script:EpsUplinkNewHeartbeatFields = @('EnvironmentName', 'Jobs', 'Update', 'Mail', 'SignIn', 'Database', 'SetupSteps', 'Endpoints', 'Pipeline', 'SupportAccess', 'SupportSqlAccess', 'SupportLevels', 'SupportSessions', 'BuildPool', 'UplinkBacklog', 'LicenceState', 'GraceUntil', 'LicenceId', 'docsVersion', 'Worker', 'OptionalComponents', 'LicenceUsage', 'LastRun', 'Published', 'Sizing', 'Alerts', 'Capabilities', 'Licences', 'ScopedDirectory')
# 2.1.104 GUARD-1 / GUARD-STRICT pt 5 / RELEASE-CONTROL pt 4 (EPS-Guard.ps1): the identified heartbeat's ActiveGuards (the list IS
# the state, uplink.ts 086), GuardMode, Wave and ReleaseMode - all in Invardia's known heartbeat fields (uplink.ts), newer fields
# (left out of the liveness resend; a refusal that names one leaves out only it). Kind 'guard' (GUARD-1.3): built, sent only
# with Uplink.Guard.Enabled (ON by default since 2.1.107, owner 2026-12-08; a stored 'false' row still wins); while Invardia
# refuses the kind it is tried at most once a day (Test-EpsUplinkKindWaiting).
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('GuardMode', 'ActiveGuards', 'Wave', 'ReleaseMode')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('GuardMode', 'ActiveGuards', 'Wave', 'ReleaseMode')
# 2.1.108 WEBAPP-HEALTH-SIGNAL-1 (framework HEARTBEAT-FIELDS WebApp, Invardia heartbeatstate.ts WEBAPP_STATE_CONTRACT): the web
# app's restarts as the update job last read them (eps.UplinkState 'webapp.health'); a newer field, soft at Invardia
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('WebApp')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('WebApp')
# 2.1.111 CUSTOMER-TRUST-LAYER-1 (framework HEARTBEAT-FIELDS TrustLayer; Invardia's uplink accepts it since back office
# 1.0.1726): the customer trust layer as the update job last read it (eps.UplinkState 'trust.layer') - never the PEM; soft
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('TrustLayer')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('TrustLayer')
# 2.1.116 FRAMEWORK-RELEASE-1 point 5 (framework HEARTBEAT-FIELDS, optional and SOFT, identified heartbeats; Invardia's uplink
# reads both, core uplink.ts): FrameworkRelease = the framework release this build is built to (engine/framework-release.txt,
# "YYYY.MM.DD[.N]"), SharedComponents = { "<component>": "<version>" } of the shared components the image carries (the vendored
# helpers' VERSION files). A bad value is dropped alone at Invardia; newer fields (left out of the liveness resend)
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('FrameworkRelease', 'SharedComponents')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('FrameworkRelease', 'SharedComponents')
# 2.1.119 RELEASE-CONTROL pt 3: ReleaseComponents (shape named by Invardia 2026-12-11) - sent only while
# $script:EpsHeartbeatComponentsLive is on; a newer field (left out of the liveness resend)
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('ReleaseComponents')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('ReleaseComponents')
# 2.1.120 owner decision 1ae9f825 (the hybrid worker drain switch): WorkerDrain (shape agreed with Invardia + PIM 2026-12-11) -
# sent only while $script:EpsHeartbeatWorkerDrainLive is on; a newer field (left out of the liveness resend)
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('WorkerDrain')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('WorkerDrain')
# 2.1.122 HEARTBEAT-FIELDS v4 (LIVE at Invardia 1.0.1805): WorkerMetadataBlock - each hybrid worker's VM-token block as its
# hourly update wrote it (SHARED-WORKER-NO-GUEST-EXEMPT-1); sent while $script:EpsHeartbeatWorkerMetadataBlockLive is on; a
# newer field (left out of the liveness resend)
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('WorkerMetadataBlock')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('WorkerMetadataBlock')
# 2.1.123 HEARTBEAT-FIELDS v5 (LIVE at Invardia 1.0.1810, "send in the release after 2.1.122"): Telemetry { enabled, changedUtc }
# - the install's own telemetry switch (top level, soft); sent while $script:EpsHeartbeatTelemetryLive is on; a newer field
# (left out of the liveness resend). Mail.senders rides inside Mail (no new top-level field).
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('Telemetry')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('Telemetry')
# 2.1.142 ENDPOINTS (framework §8.9) + HEARTBEAT-FIELDS v14 (LIVE at Invardia 2026-12-16, migration 284): ResourceGroup - the
# install's own resource group name, on the identified heartbeat and the setup report, beside Endpoints; SOFT at Invardia (a bad
# value is dropped alone). Sent while $script:EpsHeartbeatResourceGroupLive is on; a newer field (left out of the liveness resend)
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('ResourceGroup')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('ResourceGroup')
$script:EpsHeartbeatResourceGroupLive = $true
# 2.1.160 HEARTBEAT-FIELDS v17 (LIVE at Invardia 1.0.2004): Backup { lastGoodUtc, lastTriedUtc, result, what } and SettingsChanged { count24h, lastUtc }. SOFT at Invardia
# (a bad value drops that field alone); newer fields: an older server that refuses them gets the heartbeat without them (-Drop / the liveness resend)
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('Backup', 'SettingsChanged')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('Backup', 'SettingsChanged')
$script:EpsHeartbeatBackupLive = $true
$script:EpsBackupWhat = 'Conditional Access policies and configuration'
function ConvertTo-EpsUplinkBackup {
    # PURE. The Backup job's runs (LastStatus of the newest finished run, LastTriedUtc, LastGoodUtc) -> Backup; $null = not read (left out, never "none")
    param([AllowNull()]$Row)
    if ($null -eq $Row) { return $null }
    $g = { param($n) $v = if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $Row.$n }; if ($v -is [DBNull]) { $null } else { $v } }
    $st = "$(& $g 'LastStatus')"
    $o = [ordered]@{ result = $(if ($st -eq 'Succeeded') { 'ok' } elseif ($st -in 'Failed', 'PartlyFailed') { 'failed' } else { 'none' }); what = $script:EpsBackupWhat }
    $lg = ConvertTo-EpsUplinkIso (& $g 'LastGoodUtc'); if ($lg) { $o.lastGoodUtc = $lg }
    $lt = ConvertTo-EpsUplinkIso (& $g 'LastTriedUtc'); if ($lt) { $o.lastTriedUtc = $lt }
    if ($o.result -eq 'none' -and $lg) { $o.result = 'ok' }   # only a run that is still going is newer than the last good one
    $o
}
function ConvertTo-EpsUplinkSettingsChanged {
    # PURE. The settings journal (N in the last 24 hours, LastUtc) -> SettingsChanged; $null = not read
    param([AllowNull()]$Row)
    if ($null -eq $Row) { return $null }
    $n = if ($Row -is [System.Collections.IDictionary]) { $Row['N'] } else { $Row.N }; $l = if ($Row -is [System.Collections.IDictionary]) { $Row['LastUtc'] } else { $Row.LastUtc }
    $c = 0; if (-not [int]::TryParse("$n", [ref]$c) -or $c -lt 0) { return $null }
    $o = [ordered]@{ count24h = [math]::Min($c, 1000000) }
    $li = if ($l -is [DBNull]) { $null } else { ConvertTo-EpsUplinkIso $l }; if ($li) { $o.lastUtc = $li }
    $o
}

function ConvertTo-EpsUplinkResourceGroup {
    <# PURE. 2.1.142 ENDPOINTS: the install's resource group as Invardia takes it (packages/core endpoints.ts checkResourceGroup:
       1..90 of letters, digits, '.', '_', '-', '(' and ')', never ending in '.') - else '' (left out, never a guess). #>
    param([AllowNull()][AllowEmptyString()][string]$Name)
    $s = "$Name".Trim()
    if ($s -cmatch '^[A-Za-z0-9._()-]{1,90}$' -and -not $s.EndsWith('.')) { $s } else { '' }
}

function ConvertTo-EpsUplinkEndpoints {
    <# PURE. DELIVERY-CONTRACT A / ENDPOINTS: the install's addresses -> [{ kind; url }] (closed kinds, https only, no query string,
       at most 12) - ONE shape for the heartbeat and (2.1.142) the setup report; none = @(). Invardia refuses the WHOLE list on an
       unknown key, so nothing else is ever added. #>
    param([object[]]$Endpoints = @())
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($e in @($Endpoints)) {
        if (-not $e -or $out.Count -ge 12) { continue }
        $k = Select-EpsUplinkEnum "$($e.kind)" 'EndpointKind'
        if ($k -and "$($e.url)" -match '^https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/-]*)?$' -and -not @($out | Where-Object { $_.kind -eq $k }).Count) { $out.Add([ordered]@{ kind = $k; url = "$($e.url)" }) }
    }
    $out.ToArray()   # (each item on the pipeline: callers wrap it in @())
}

function Get-EpsUplinkOwnEndpoints {
    <# PURE. The install's own addresses from its web address (EPS_WEB_URL): the web app and its API; none = @(). #>
    param([string]$WebUrl = $env:EPS_WEB_URL)
    if ("$WebUrl" -notmatch '^https://') { return }
    $u = "$WebUrl".TrimEnd('/')
    @{ kind = 'webapp'; url = $u }; @{ kind = 'api'; url = "$u/api" }   # (callers wrap it in @())
}
$script:EpsUplinkFields.guard = $script:EpsUplinkEnvelope + @('Ring', 'GuardId', 'GuardOutcome', 'Severity', 'Area', 'Job', 'Measured', 'Thresholds', 'HeldCount', 'TripCount', 'FirstSeenUtc', 'ActionText', 'Link', 'Strict', 'ConfiguredLimit', 'EffectiveLimit', 'ClearedBy', 'ClearedUtc')
$script:EpsUplinkLists.Kind = @($script:EpsUplinkLists.Kind) + @('guard')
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
    # PURE. The last finished IdentityReport eps.Run row (RunId, StartedAtUtc, EndedAtUtc, Status, Manual) -> LastRun; $null.
    # -StepRows (2.1.142): the other step jobs' newest runs on its version (LastRunStepRows) - more steps of the same run
    param($Row, [object[]]$StepRows = @())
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
    $step = [ordered]@{ step = 'eps-identityreport'; startedUtc = (ConvertTo-EpsUplinkIso $st); sec = $sec; result = $stepRes }
    # 2.1.103 LASTRUN-STEP-CODE-1 (framework 2026-12-06, soft, server-first): a FAILED step carries the product's own error
    # code (internal/errors/errors.json) and its cause class (§8.16) - the same pair its run record's Reports[] carries
    if ($stepRes -eq 'failed') {
        $hr = if ($Row -is [System.Collections.IDictionary]) { "$($Row['HeldReason'])" } else { "$($Row.HeldReason)" }
        $cls = Get-EpsUplinkErrorClass -Status "$($Row.Status)" -Text $hr -Job 'IdentityReport'
        $fb = Get-EpsRunFallbackCode -Job 'IdentityReport' -Text $hr -ErrorClass "$($cls.ErrorClass)"
        if ("$($fb.Code)" -match '^eps-[a-z]+-\d{4}$') { $step.code = "$($fb.Code)" }
        if ("$($fb.CauseClass)" -match '^[a-z][a-z-]{1,40}$') { $step.class = "$($fb.CauseClass)" }
    }
    $o.steps = @($step)
    # 2.1.142 PERF-REGRESS-1 point 1 (the conformance row: "the run record the speed gate compares holds one step"): the other
    # measured work - user tagging, device tagging, the targeting groups - rides as more steps of the same LastRun: per job its
    # newest finished whole-tenant run ON THE SAME VERSION as the identity report run (-StepRows, read by that version; each run
    # writes the version it ran on). totalSec stays the identity report's (the comparison with earlier runs is unchanged); a job
    # that is off or has no run on that version is simply not a step. At most 12 steps (Invardia's steps list).
    if ($o.version) {
        $seenJob = @{ 'eps-identityreport' = $true }
        foreach ($sr in @($StepRows | Where-Object { $_ })) {
            if ($o.steps.Count -ge 12) { break }
            $sj = "$($sr.Job)".Trim(); if ($sj -notin $script:EpsUplinkLastRunStepJobs) { continue }
            $sid = Get-EpsUplinkJobId $sj; if ($seenJob.ContainsKey($sid)) { continue }
            $sv = if ($sr.PSObject.Properties['Version'] -or ($sr -is [System.Collections.IDictionary] -and $sr.Contains('Version'))) { "$($sr.Version)".Trim() } else { '' }
            if ($sv -ne $o.version -or $sr.StartedAtUtc -is [DBNull] -or $sr.EndedAtUtc -is [DBNull] -or -not $sr.StartedAtUtc -or -not $sr.EndedAtUtc) { continue }
            $sres = switch ("$($sr.Status)") { 'Succeeded' { 'ok' } 'PartlyFailed' { 'failed' } 'Failed' { 'failed' } 'Held' { 'cancelled' } 'Cancelled' { 'cancelled' } default { $null } }
            if (-not $sres) { continue }
            $s1 = [datetime]$sr.StartedAtUtc; $e1 = [datetime]$sr.EndedAtUtc
            $seenJob[$sid] = $true
            $o.steps += [ordered]@{ step = $sid; startedUtc = (ConvertTo-EpsUplinkIso $s1); sec = [int][math]::Max(0, [math]::Min(2147483646, [math]::Round(($e1 - $s1).TotalSeconds))); result = $sres }
        }
    }
    $o
}
# 2.1.142 PERF-REGRESS-1 point 1: the jobs whose newest run on the LastRun's version rides as a step (the proof run asks for the
# identity report, user and device tagging; the targeting groups follow the cycle's tagging)
$script:EpsUplinkLastRunStepJobs = @('UserTagging', 'DeviceTagging', 'TargetingMembership')
# SQL READ: per step job its newest finished whole-tenant run, not a test run, on the version the identity report's newest
# finished run ran on (both read from SummaryJson's $.Version) - LastRunStepRows: Job, StartedAtUtc, EndedAtUtc, Status, Version
$script:EpsUplinkLastRunStepSql = @'
SELECT j.Job, r.StartedAtUtc, r.EndedAtUtc, r.Status, r.Version
FROM (VALUES (N'UserTagging'), (N'DeviceTagging'), (N'TargetingMembership')) AS j(Job)
CROSS APPLY (SELECT TOP (1) x.StartedAtUtc, x.EndedAtUtc, x.Status, CASE WHEN ISJSON(x.SummaryJson) = 1 THEN JSON_VALUE(x.SummaryJson, '$.Version') END AS Version
    FROM eps.Run x
    WHERE x.Job = j.Job AND x.Scope IS NULL AND x.Status <> N'Running' AND x.EndedAtUtc IS NOT NULL
      AND ISNULL(CASE WHEN ISJSON(x.SummaryJson) = 1 THEN JSON_VALUE(x.SummaryJson, '$.Test') END, N'false') <> N'true'
      AND CASE WHEN ISJSON(x.SummaryJson) = 1 THEN JSON_VALUE(x.SummaryJson, '$.Version') END = (SELECT TOP (1) CASE WHEN ISJSON(i.SummaryJson) = 1 THEN JSON_VALUE(i.SummaryJson, '$.Version') END
          FROM eps.Run i WHERE i.Job = N'IdentityReport' AND i.Status <> N'Running' AND i.EndedAtUtc IS NOT NULL ORDER BY i.StartedAtUtc DESC)
    ORDER BY x.StartedAtUtc DESC) AS r
'@

# 2.1.110 HEARTBEAT-FIELDS LastRunByVersion (framework 2026-12-08, every product, SOFT; built at Invardia, NOT live yet): per
# recorded version the newest finished run of the identity report (LastRun's job) that ended in the last 24 h - LastRun's shape
# WITHOUT steps (the 48 KB heartbeat budget), at most 5, newest version first, one per version; left out when empty. Read and
# sent ONLY with Uplink.LastRunByVersion.Enabled - 2.1.123 (CONFORMANCE-SELF-CHECK-1 v2 pt 6; Invardia 2026-12-12: the field is LIVE in its
# heartbeat contract, LAST_RUN_BY_VERSION_CONTRACT, soft) default ON; a SuperAdmin can switch it off.
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('LastRunByVersion')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('LastRunByVersion')
# 2.1.139 SIGNED-MODE-VISIBLE-1 (Invardia heartbeatstate.ts SignedRequests, live 2026-12-15): the mode of signed requests that counts,
# when it was set and what was checked and refused since - a newer field (a refusal that names it leaves out only it)
$script:EpsUplinkFields.heartbeat = @($script:EpsUplinkFields.heartbeat) + @('SignedRequests')
$script:EpsUplinkNewHeartbeatFields = @($script:EpsUplinkNewHeartbeatFields) + @('SignedRequests')
function ConvertTo-EpsUplinkSignedRequests {
    <# PURE. -Row @{ Stored ($null = no row; the raw value); SinceUtc; Checked; Refused } -> Invardia's block EXACTLY
       { mode: observe | enforce; checked; wouldRefuse; refused (whole numbers); sinceUtc: ISO UTC or "" }, or $null:
       no row = enforce (the default that counts); a value that is neither word = $null (the field is left out until Invardia has
       a word for it). wouldRefuse is 0: since 2.1.138 a change whose proof does not verify is refused in BOTH modes, so observe
       lets nothing through that enforce would refuse. #>
    param($Row)
    if ($null -eq $Row) { return $null }
    $raw = $Row.Stored
    $m = if ($null -eq $raw -or "$raw".Trim() -eq '') { 'enforce' } else { "$raw".Trim().Trim('"').ToLowerInvariant() }
    if ($m -notin 'observe', 'enforce') { return $null }
    $n = { param($v) $x = 0; if ([int]::TryParse("$v", [ref]$x) -and $x -ge 0) { $x } else { 0 } }
    $since = if ($Row.SinceUtc -is [datetime]) { [datetime]::SpecifyKind($Row.SinceUtc, 'Utc').ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { '' }
    [ordered]@{ mode = $m; checked = (& $n $Row.Checked); wouldRefuse = 0; refused = (& $n $Row.Refused); sinceUtc = $since }
}
function Get-EpsUplinkSignedRequestsRow {
    # SQL READ. The stored mode (none = $null), when it was set, the change requests the engine took and refused for a failed proof
    # since then (the last 30 days when nothing is stored), and how often the product itself stored 'observe' (its journal)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $s = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Value, UpdatedAtUtc FROM eps.Setting WHERE Name = N'Security.SignedRequests'")[0]
    $since = if ($s -and $s.UpdatedAtUtc -is [datetime]) { [datetime]$s.UpdatedAtUtc } else { $null }
    $from = if ($since) { $since } else { [datetime]::UtcNow.AddDays(-30) }
    $c = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ f = $from } -Query "SELECT SUM(CASE WHEN Mode <> N'Preview' AND Status IN (N'Running', N'Done', N'Failed', N'Refused') THEN 1 ELSE 0 END) AS Checked, SUM(CASE WHEN Status = N'Refused' AND StatusText LIKE N'REFUSED%' THEN 1 ELSE 0 END) AS Refused FROM eps.JobRequest WHERE UpdatedAtUtc >= @f")[0]
    $j = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.ConfigChange WHERE Entity = N'Setting' AND EntityKey = N'Security.SignedRequests' AND AfterJson LIKE N'%observe%'")
    @{ Stored = $(if ($s) { if ($s.Value -is [DBNull]) { '' } else { "$($s.Value)" } } else { $null }); SinceUtc = $since
       Checked = $(if ($c -and $c.Checked -isnot [DBNull]) { [int]$c.Checked } else { 0 }); Refused = $(if ($c -and $c.Refused -isnot [DBNull]) { [int]$c.Refused } else { 0 }); JournalObserve = $j }
}
function Get-EpsSignedModeOutsideAlert {
    <# PURE. SIGNED-MODE-VISIBLE-1: 'observe' stored while the product itself never stored it (no journal row of a person's save)
       = it was changed outside the product (straight in the database). -> the alert, or $null. The id is PROPOSED to Invardia: it
       is raised only once it is in the closed list ($script:EpsUplinkLists.AlertId), never before. #>
    param($Row)
    if (-not $Row -or "$($Row.Stored)".Trim().Trim('"').ToLowerInvariant() -ne 'observe' -or [int]"0$($Row.JournalObserve)" -gt 0) { return $null }
    @{ AlertId = 'eps.security.mode-changed-outside'; Severity = 'critical'; Area = 'security'; Job = 'engine'; Measured = [ordered]@{ mode = 'observe'; savedInProduct = 0 }
       FirstSeenUtc = $(if ($Row.SinceUtc -is [datetime]) { $Row.SinceUtc } else { [datetime]::UtcNow }); Page = 'settings'; Object = 'Security.SignedRequests' }
}

function ConvertTo-EpsUplinkLastRunByVersion {
    # PURE. Finished IdentityReport eps.Run rows (as LastRunRow: RunId, StartedAtUtc, EndedAtUtc, Status, Manual, HeldReason,
    # Version) -> [<= 5 items, newest version first] each LastRun WITHOUT steps; a row with no version, not ended within 24 h of
    # -NowUtc or not a finished result is left out; per version only its newest run. $null when none.
    param([object[]]$Rows = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $cut = [datetime]::SpecifyKind($NowUtc, 'Utc').AddHours(-24)
    $best = @{}
    foreach ($r in @($Rows | Where-Object { $_ })) {
        if ($r.EndedAtUtc -is [DBNull] -or -not $r.EndedAtUtc -or [datetime]::SpecifyKind([datetime]$r.EndedAtUtc, 'Utc') -lt $cut) { continue }
        $lr = ConvertTo-EpsUplinkLastRun -Row $r
        if (-not $lr -or -not "$($lr.version)") { continue }
        $v = "$($lr.version)"
        if (-not $best.ContainsKey($v) -or "$($lr.startedUtc)" -gt "$($best[$v].startedUtc)") { $best[$v] = $lr }
    }
    if (-not $best.Count) { return $null }
    $items = @(foreach ($v in @($best.Keys | Sort-Object { [version]$_ } -Descending | Select-Object -First 5)) {
        $o = [ordered]@{}; foreach ($k in $best[$v].Keys) { if ($k -ne 'steps') { $o[$k] = $best[$v][$k] } }; $o
    })
    , [object[]]$items
}

function ConvertTo-EpsUplinkPublished {
    # PURE. The newest COMPLETE IdentityReport run (StartedAtUtc, EndedAtUtc) -> Published { collectionId, collectionUtc,
    # publishedUtc, newestCompleteUtc }; $null when none completed yet (not sent = nothing published yet)
    param($Row)
    if (-not $Row -or $Row.StartedAtUtc -is [DBNull] -or $Row.EndedAtUtc -is [DBNull] -or -not $Row.StartedAtUtc -or -not $Row.EndedAtUtc) { return $null }
    $st = [datetime]::SpecifyKind([datetime]$Row.StartedAtUtc, [DateTimeKind]::Utc); $en = [datetime]$Row.EndedAtUtc
    [ordered]@{ collectionId = [int]([DateTimeOffset]$st).ToUnixTimeSeconds(); collectionUtc = (ConvertTo-EpsUplinkIso $st); publishedUtc = (ConvertTo-EpsUplinkIso $en); newestCompleteUtc = (ConvertTo-EpsUplinkIso $en) }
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

# 2.1.103 ALERT-MAIL-1 point 4 / HEARTBEAT-FIELDS 'Alerts' (accepted by Invardia 2026-12-05, soft, server-first): the open alerts
# (one item per open problem, type + object), the ones resolved in the last 24 h and the install's alert level - so a lower
# level filters MAILS, never the record. EPS_UPLINK_ALERTS=0/off leaves the block out (the rollback switch).
$script:EpsUplinkAlertSeverities = @('critical', 'warning', 'info')
$script:EpsUplinkAlertsMaxBytes = 8000
# 2.1.138 ALERTS-READ-1 (decided by Invardia 2026-12-15): Alerts.complete = every source was read without an error and nothing was cut off.
# LIVE at Invardia since 2026-12-15 16:02Z; $false sends the block exactly as before, without it
$script:EpsUplinkAlertsCompleteLive = $true
function ConvertTo-EpsUplinkAlertObject {
    # PURE. An alert's object as Invardia's allow-list takes it: Unicode letters, digits, spaces and . , : ; - _ / ( ) [ ] ' # @ + = %
    # (anything else removed), at most 120 characters; empty = 'install'
    param([string]$Text)
    $t = ([regex]::Replace("$Text", "[^\p{L}\p{Nd} .,:;\-_/()\[\]'#@+=%]", ' ') -replace ' {2,}', ' ').Trim()
    if ($t.Length -gt 120) { $t = $t.Substring(0, 120).TrimEnd() }
    if ($t) { $t } else { 'install' }
}
function ConvertTo-EpsUplinkAlerts {
    <#
      PURE. -Open = the open alerts (Get-EpsReportMailAlerts: AlertId, Severity, FirstSeenUtc, Object / Job); -Track = what the
      last heartbeat kept (eps.UplinkState alerts.track: { open = { key = { f = first; n = count } }; resolved = [iso] }); -Mailed = the
      alert ids an alert subscription mailed (their State); -Level = the install's level. Returns @{ Block; Track } - Block
      exactly Invardia's shape { open [<= 20, the most severe then the newest] { type, object, severity, firstUtc, lastUtc,
      count, mailed }, resolved24h, level }, $null when it would be over 8000 bytes; Track = what to keep for the next one.
      2.1.138: -Failed = the sources that could not be read (Get-EpsReportMailAlerts -Failed): what the track holds of them stays
      exactly as it was - not resolved, the same first time and count. Complete = no -Failed and nothing cut off; with
      $script:EpsUplinkAlertsCompleteLive the block also carries it (complete), and a block that would be too long is cut, the
      least severe first, instead of left out.
    #>
    param([object[]]$Open = @(), [System.Collections.IDictionary]$Track = @{}, [string[]]$Mailed = @(), [string]$Level = 'standard', [datetime]$NowUtc = [datetime]::UtcNow, [string[]]$Failed = @())
    $now = $NowUtc.ToUniversalTime(); $nowIso = ConvertTo-EpsUplinkIso $now
    $prev = if ($Track -and $Track['open'] -is [System.Collections.IDictionary]) { $Track['open'] } else { @{} }
    $items = [System.Collections.Generic.List[object]]::new(); $seen = @{}; $newOpen = [ordered]@{}; $left = 0   # $left: an open alert the block cannot carry - the list is not complete then
    foreach ($a in @($Open)) {
        if (-not $a) { continue }
        $type = "$($a.AlertId)".ToLowerInvariant()
        if ($type -notmatch '^[a-z0-9._-]{1,48}$') { $left++; continue }
        $sev = "$($a.Severity)".ToLowerInvariant(); if ($sev -notin $script:EpsUplinkAlertSeverities) { $left++; continue }
        $obj = ConvertTo-EpsUplinkAlertObject -Text $(if ("$($a.Object)") { "$($a.Object)" } elseif ("$($a.Job)") { "$($a.Job)" } else { "$($a.Area)" })
        $k = "$type|$obj"; if ($seen[$k]) { continue }; $seen[$k] = $true
        $p = $prev[$k]
        $first = ConvertTo-EpsUplinkIso $a.FirstSeenUtc
        # the kept keys are 'f' / 'n' - never 'count' / 'keys', which a dictionary's own properties would shadow
        $pf = if ($p -is [System.Collections.IDictionary]) { "$($p['f'])" } else { '' }
        $pn = if ($p -is [System.Collections.IDictionary]) { "$($p['n'])" } else { '' }
        if (-not $first -and $pf) { $first = ConvertTo-EpsUplinkIso $pf }
        if (-not $first) { $first = $nowIso }
        if ($first -gt $nowIso) { $first = $nowIso }   # never firstUtc after lastUtc
        $cnt = if ($pn -match '^\d{1,7}$') { [math]::Min(1000000, [int]$pn + 1) } else { 1 }
        $newOpen[$k] = [ordered]@{ f = $first; n = $cnt }
        $items.Add([ordered]@{ type = $type; object = $obj; severity = $sev; firstUtc = $first; lastUtc = $nowIso; count = $cnt; mailed = [bool]($Mailed -contains "$($a.AlertId)" -or ("$($a.Key)" -and $Mailed -contains "$($a.Key)")) })
    }
    # resolved: what was open at the last heartbeat and is not now; kept 24 h
    $res = [System.Collections.Generic.List[string]]::new()
    foreach ($r in @(if ($Track -and $Track['resolved']) { $Track['resolved'] })) { $t = ConvertFrom-EpsUplinkTime "$r"; if ($t -and ($now - $t).TotalHours -lt 24) { $res.Add((ConvertTo-EpsUplinkIso $t)) } }
    foreach ($k in @($prev.Keys)) {
        if ($newOpen.Contains("$k")) { continue }
        if (@($Failed).Count -and (Test-EpsAlertPartFailed -AlertId (("$k" -split '\|', 2)[0]) -Failed $Failed)) { $newOpen["$k"] = $prev[$k]; continue }   # its source was not read: not resolved, kept as it was
        $res.Add($nowIso)
    }
    $rank = @{ critical = 0; warning = 1; info = 2 }
    $top = @($items | Sort-Object @{ Expression = { $rank[$_.severity] } }, @{ Expression = { $_.firstUtc }; Descending = $true } | Select-Object -First 20)
    $lvl = if ("$Level" -in 'critical', 'standard', 'everything') { "$Level" } else { 'standard' }
    $block = [ordered]@{ open = [object[]]@($top); resolved24h = [math]::Min(100000, $res.Count); level = $lvl }
    $complete = -not @($Failed | Where-Object { $_ }).Count -and $items.Count -le 20 -and -not $left
    $size = { [Text.Encoding]::UTF8.GetByteCount(($block | ConvertTo-Json -Depth 5 -Compress)) }
    if ($script:EpsUplinkAlertsCompleteLive) {
        $block.complete = $complete
        while ((& $size) -gt $script:EpsUplinkAlertsMaxBytes -and @($block.open).Count) { $complete = $false; $block.complete = $false; $block.open = [object[]]@($block.open | Select-Object -First (@($block.open).Count - 1)) }
    } elseif ((& $size) -gt $script:EpsUplinkAlertsMaxBytes) { $block = $null; $complete = $false }
    @{ Block = $block; Complete = $complete; Track = [ordered]@{ open = $newOpen; resolved = @($res | Select-Object -Last 100) } }
}
# 2.1.103 UPLINK-CAUSES (framework §8.16; Invardia's audit 2026-12-07): the identified heartbeat's Capabilities (CLOSED keys,
# booleans - Invardia refuses the WHOLE record on an unknown key or a non-boolean) and Licences (SKU part numbers, at most 60,
# [A-Za-z0-9][A-Za-z0-9._-]{0,59}), read from Graph subscribedSkus with the engine's existing Organization.Read.All (no new
# right). Only what EPS can measure is sent; a key it cannot tell is LEFT OUT, never false. EPS_UPLINK_CAPABILITIES=0/off = out.
$script:EpsUplinkCapabilityPlans = [ordered]@{
    intune         = '^INTUNE_A$|^INTUNE_A_VL$|^INTUNE_P2$|^INTUNE_EDU$|^INTUNE_SMBIZ$'
    entraP2Pim     = '^AAD_PREMIUM_P2$'
    exchangeOnline = '^EXCHANGE_S_(STANDARD|ENTERPRISE|DESKLESS|FOUNDATION|ESSENTIALS)$'
    mdi            = '^ATA$'
}
function ConvertTo-EpsUplinkCapabilities {
    <# PURE. Graph subscribedSkus rows (skuPartNumber, capabilityStatus, servicePlans [{ servicePlanName, provisioningStatus }])
       -> @{ Capabilities = [ordered]@{ <closed key> = bool }; Licences = @(part numbers) }; $null when nothing was read. A SKU
       counts when its capabilityStatus is Enabled (or Warning - still usable); a plan when its provisioningStatus is Success. #>
    param([object[]]$Skus)
    if ($null -eq $Skus) { return $null }
    $live = @($Skus | Where-Object { $_ -and "$($_.capabilityStatus)" -in 'Enabled', 'Warning' })
    $lic = @($live | ForEach-Object { "$($_.skuPartNumber)" } | Where-Object { $_ -cmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,59}$' } | Sort-Object -Unique | Select-Object -First 60)
    $plans = @($live | ForEach-Object { @($_.servicePlans) } | Where-Object { $_ -and "$($_.provisioningStatus)" -eq 'Success' } | ForEach-Object { "$($_.servicePlanName)" })
    $cap = [ordered]@{}
    foreach ($k in $script:EpsUplinkCapabilityPlans.Keys) { $cap[$k] = [bool](@($plans | Where-Object { $_ -match $script:EpsUplinkCapabilityPlans[$k] }).Count) }
    @{ Capabilities = $cap; Licences = [object[]]@($lic) }
}

function Get-EpsUplinkAlertLevel {
    # PURE. The install's alert level for the heartbeat: the WIDEST level among the enabled alert subscriptions (everything >
    # standard > critical) - each subscription keeps its own; none = 'standard' (the default)
    # 2.1.142 ALERT-MAIL-1 pt 3: the install's ONE alert level (Settings > Alert mail > Alert level, Mail.AlertLevel) once it is saved
    # wins - every alert subscription mails at it; not saved = as before
    param([object[]]$Rows = @(), [string]$InstallLevel = '')
    $il = "$InstallLevel".Trim().ToLowerInvariant(); if ($il -in 'critical', 'standard', 'everything') { return $il }
    $lv = @($Rows | Where-Object { $_ -and "$($_.Kind)" -eq 'alerts' } | ForEach-Object { $x = "$($_.AlertLevel)".ToLowerInvariant(); if ($x -in 'critical', 'standard', 'everything') { $x } else { 'standard' } })
    if ($lv -contains 'everything') { 'everything' } elseif (-not $lv.Count -or $lv -contains 'standard') { 'standard' } else { 'critical' }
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

# 2.1.116 FRAMEWORK-RELEASE-1 point 5: the framework release this build is built to - engine/framework-release.txt, beside
# docs-version.txt (the packages carry engine/); set per product release, checked by the release tool before the tag
$script:EpsFrameworkReleaseFile = Join-Path (Split-Path $PSScriptRoot -Parent) 'framework-release.txt'
function Test-EpsFrameworkReleaseText {
    <# PURE. Invardia's rule (core frameworkversion.ts isFrameworkRelease): "YYYY.MM.DD" or "YYYY.MM.DD.N" (N 1..999) on a real
       calendar day, 2020-2100. #>
    param([AllowEmptyString()][string]$Text)
    if ("$Text" -cnotmatch '^(\d{4})\.(\d{2})\.(\d{2})(\.[1-9]\d{0,2})?$') { return $false }
    $y = [int]$Matches[1]; if ($y -lt 2020 -or $y -gt 2100) { return $false }
    $d = [datetime]::MinValue
    [datetime]::TryParseExact("$($Matches[1])-$($Matches[2])-$($Matches[3])", 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)
}
function Get-EpsFrameworkRelease {
    param([string]$Path = $script:EpsFrameworkReleaseFile)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    $v = try { ([IO.File]::ReadAllText($Path)).Trim() } catch { '' }
    if (Test-EpsFrameworkReleaseText -Text $v) { $v } else { $null }
}
# the shared components the image carries: each vendored helper folder engine/_shared/vendor/<component>/VERSION (today the
# customer trust helper). Names lower-case kebab, versions plain strings, at most 10 - anything else is left out
$script:EpsVendorRoot = Join-Path $PSScriptRoot 'vendor'
function Get-EpsSharedComponents {
    param([string]$Root = $script:EpsVendorRoot)
    $out = [ordered]@{}
    if (-not $Root -or -not (Test-Path -LiteralPath $Root -PathType Container)) { return $out }
    foreach ($d in @(Get-ChildItem -LiteralPath $Root -Directory -ErrorAction SilentlyContinue | Sort-Object Name)) {
        if ($out.Count -ge 10) { break }
        $vf = Join-Path $d.FullName 'VERSION'
        if ($d.Name -cnotmatch '^[a-z][a-z0-9-]{1,49}$' -or -not (Test-Path -LiteralPath $vf)) { continue }
        $v = try { ([IO.File]::ReadAllText($vf)).Trim() } catch { '' }
        if ($v -match '^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$') { $out[$d.Name] = $v }
    }
    $out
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
    # as eps-engine - the role word of framework §5.5 (Invardia 2026-11-07: "tick" is a word the owner
    # rejected; these labels reach his tickets). Azure job names at old installs are not touched.
    param([Parameter(Mandatory)][string]$Job)
    $s = ($Job.Trim().ToLowerInvariant() -replace '[^a-z0-9-]', '-').Trim('-')
    if ($s -eq 'tick') { $s = 'engine' }
    if ($s.Length -gt 56) { $s = $s.Substring(0, 56) }
    "eps-$s"
}

function Limit-EpsUplinkCounts {
    # PURE. Counts: safe camelCase keys, whole numbers >= 0, AT MOST 40 keys (Invardia takes 60 since 2026-12-19; 40 stays, so an older server never refuses it) - kept in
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
    if ($lf -and "$($lf.GraceUntil)" -match '^\d{4}-\d{2}-\d{2}$') { $o.GraceUntil = "$($lf.GraceUntil)" }   # HEARTBEAT-FIELDS 2026-12-07: SOFT, only with a grace date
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

function ConvertFrom-EpsUplinkWebApp {
    <#
      PURE. 2.1.108 WEBAPP-HEALTH-SIGNAL-1: the stored web app read (eps.UplinkState 'webapp.health', JSON written by the update
      job) -> Invardia's WebApp block EXACTLY: { restarts1h; restarts24h; probeFailures1h (whole 0..10000); lastRestartUtc (ISO
      UTC or null); lastRestartReason (probe-failed|oom|crash|deploy|scale|unknown or null); readUtc (ISO UTC) }. A part out of
      its range, restarts24h below restarts1h, or a read older than 6 h (Invardia counts it as not sent) = $null (left out).
    #>
    param([AllowEmptyString()][string]$Text, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Text".Trim()) { return $null }
    try {
        # read with System.Text.Json: ConvertFrom-Json would turn the ISO dates into local-format dates
        $doc = [System.Text.Json.JsonDocument]::Parse("$Text")
        try {
            $r = $doc.RootElement
            if ($r.ValueKind -ne 'Object') { return $null }
            $isoRx = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
            $o = [ordered]@{}
            $v = [System.Text.Json.JsonElement]::new()
            foreach ($k in 'restarts1h', 'restarts24h', 'probeFailures1h') {
                $n = 0
                if (-not $r.TryGetProperty($k, [ref]$v) -or $v.ValueKind -ne 'Number' -or -not $v.TryGetInt32([ref]$n) -or $n -lt 0 -or $n -gt 10000) { return $null }
                $o[$k] = $n
            }
            $s = @{}
            foreach ($k in 'lastRestartUtc', 'lastRestartReason', 'readUtc') {
                if (-not $r.TryGetProperty($k, [ref]$v) -or $v.ValueKind -eq 'Null') { $s[$k] = $null }
                elseif ($v.ValueKind -eq 'String') { $s[$k] = $v.GetString() }
                else { return $null }
            }
            $lr = $s.lastRestartUtc; $rr = $s.lastRestartReason; $rd = $s.readUtc
        } finally { $doc.Dispose() }
        if ($o.restarts24h -lt $o.restarts1h) { return $null }
        if ($null -ne $lr -and "$lr" -notmatch $isoRx) { return $null }
        if ($null -ne $rr -and "$rr" -cnotin 'probe-failed', 'oom', 'crash', 'deploy', 'scale', 'unknown') { return $null }
        $o.lastRestartUtc = $(if ($null -ne $lr) { "$lr" } else { $null })
        $o.lastRestartReason = $(if ($null -ne $rr) { "$rr" } else { $null })
        if ("$rd" -notmatch $isoRx) { return $null }
        $rdt = [datetime]::ParseExact($rd, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
        if (($NowUtc.ToUniversalTime() - $rdt).TotalHours -gt 6) { return $null }
        $o.readUtc = $rd
        $o
    } catch { return $null }
}

function ConvertFrom-EpsUplinkTrustLayer {
    <#
      PURE. 2.1.111 CUSTOMER-TRUST-LAYER-1: the stored block (eps.UplinkState 'trust.layer', JSON written by the update job from
      the shared helper's Get-CustomerTrustHeartbeat) -> Invardia's TrustLayer block EXACTLY: { enabled (bool); certs [<= 10,
      unique thumbprint] { subject (1..256); thumbprint (64 lower-case hex); notAfter (ISO UTC) }; notMounted [<= 40, unique,
      [a-z0-9][a-z0-9-]{0,62}]; invalidBlocks (0..100); readUtc (ISO UTC) }. Off = { enabled false; readUtc } (nothing listed).
      Anything out of shape, a read older than 24 h or more than 10 min ahead = $null (left out; Invardia says not known).
      NEVER a PEM: a value with a BEGIN / END marker anywhere is refused whole.
    #>
    param([AllowEmptyString()][string]$Text, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Text".Trim() -or "$Text" -match '-----(BEGIN|END) ') { return $null }
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse("$Text")
        try {
            $r = $doc.RootElement
            if ($r.ValueKind -ne 'Object') { return $null }
            # 2.1.115 (framework v4 point 6): optional state ('ok' | 'unreadable') and reason (<= 200, no control character)
            foreach ($p in $r.EnumerateObject()) { if ($p.Name -cnotin 'enabled', 'certs', 'notMounted', 'invalidBlocks', 'state', 'reason', 'readUtc') { return $null } }
            $isoRx = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$'
            $v = [System.Text.Json.JsonElement]::new()
            $state = ''; $reason = ''
            if ($r.TryGetProperty('state', [ref]$v) -and $v.ValueKind -ne 'Null') { if ($v.ValueKind -ne 'String' -or $v.GetString() -cnotin 'ok', 'unreadable') { return $null }; $state = $v.GetString() }
            if ($r.TryGetProperty('reason', [ref]$v) -and $v.ValueKind -ne 'Null') { if ($v.ValueKind -ne 'String' -or $v.GetString().Length -gt 200 -or $v.GetString() -match '\p{Cc}') { return $null }; $reason = $v.GetString() }
            if (-not $r.TryGetProperty('enabled', [ref]$v) -or $v.ValueKind -notin 'True', 'False') { return $null }
            $enabled = $v.GetBoolean()
            if (-not $r.TryGetProperty('readUtc', [ref]$v) -or $v.ValueKind -ne 'String' -or $v.GetString() -notmatch $isoRx) { return $null }
            $rd = $v.GetString()
            $certs = [System.Collections.Generic.List[object]]::new(); $seen = @{}
            if ($r.TryGetProperty('certs', [ref]$v) -and $v.ValueKind -ne 'Null') {
                if ($v.ValueKind -ne 'Array' -or $v.GetArrayLength() -gt 10) { return $null }
                foreach ($c in $v.EnumerateArray()) {
                    if ($c.ValueKind -ne 'Object') { return $null }
                    $x = @{}
                    foreach ($p in $c.EnumerateObject()) { if ($p.Name -cnotin 'subject', 'thumbprint', 'notAfter' -or $p.Value.ValueKind -ne 'String') { return $null }; $x[$p.Name] = $p.Value.GetString() }
                    if ("$($x.subject)".Length -lt 1 -or "$($x.subject)".Length -gt 256 -or "$($x.thumbprint)" -cnotmatch '^[0-9a-f]{64}$' -or "$($x.notAfter)" -notmatch $isoRx -or $seen.ContainsKey($x.thumbprint)) { return $null }
                    $seen[$x.thumbprint] = $true
                    $certs.Add([ordered]@{ subject = $x.subject; thumbprint = $x.thumbprint; notAfter = $x.notAfter })
                }
            }
            $nm = [System.Collections.Generic.List[string]]::new()
            if ($r.TryGetProperty('notMounted', [ref]$v) -and $v.ValueKind -ne 'Null') {
                if ($v.ValueKind -ne 'Array' -or $v.GetArrayLength() -gt 40) { return $null }
                foreach ($s in $v.EnumerateArray()) { if ($s.ValueKind -ne 'String' -or $s.GetString() -cnotmatch '^[a-z0-9][a-z0-9-]{0,62}$' -or $nm.Contains($s.GetString())) { return $null }; $nm.Add($s.GetString()) }
            }
            $inv = 0
            if ($r.TryGetProperty('invalidBlocks', [ref]$v) -and $v.ValueKind -ne 'Null') { if ($v.ValueKind -ne 'Number' -or -not $v.TryGetInt32([ref]$inv) -or $inv -lt 0 -or $inv -gt 100) { return $null } }
        } finally { $doc.Dispose() }
        $rdt = [datetime]::ParseExact($rd, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
        $age = ($NowUtc.ToUniversalTime() - $rdt)
        if ($age.TotalHours -gt 24 -or $age.TotalMinutes -lt -10) { return $null }
        # (2.1.115: state 'unreadable' = nothing listed; it and its reason are sent, 'ok' is left out - framework v4 point 6)
        $un = $state -ceq 'unreadable'
        if ($un -and ($certs.Count -or $nm.Count -or $inv)) { return $null }
        if (-not $enabled) {
            if ($certs.Count -or $nm.Count -or $inv) { return $null }
            $o = [ordered]@{ enabled = $false }
            if ($un) { $o.state = 'unreadable'; if ($reason) { $o.reason = $reason } }
            $o.readUtc = $rd
            return $o
        }
        $o = [ordered]@{ enabled = $true; certs = @($certs); notMounted = @($nm); invalidBlocks = $inv }
        if ($un) { $o.state = 'unreadable'; if ($reason) { $o.reason = $reason } }
        $o.readUtc = $rd
        $o
    } catch { return $null }
}

function Update-EpsUplinkTrustLayer {
    <#
      2.1.111 CUSTOMER-TRUST-LAYER-1 (reviewer B M3): EPS's update job runs once a night, so the HOURLY support link refreshes the
      stored block (eps.UplinkState 'trust.layer') from ITS OWN mount: on = the certificates read again (the shared helper's
      Get-CustomerTrustHeartbeat, never the PEM), the not-mounted list kept from the update job's last read (this job cannot read
      the apps / jobs); off = the time renewed while this job carries no bundle either. Anything else = the stored block as it
      is (never a guess). Returns the block's JSON text (what the heartbeat and the alerts read); never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PemPath = '/mnt/customer-trust/customer-trust-ca', [datetime]$NowUtc = [datetime]::UtcNow)
    $stored = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'trust.layer'")" } catch { '' }
    try {
        if (-not "$stored".Trim() -or -not (Get-Command Get-CustomerTrustHeartbeat -ErrorAction SilentlyContinue)) { return $stored }
        $o = "$stored" | ConvertFrom-Json -AsHashtable
        if ($o -isnot [System.Collections.IDictionary]) { return $stored }
        # 2.1.115 (framework v4 points 6 / 13): the update job could not read the layer ('unreadable') - only ITS next read clears
        # that; this job's own mount never turns it back to a readable block
        if ("$($o['state'])" -ceq 'unreadable') { return $stored }
        # reviewer A re-check (a): the not-mounted list is the update job's; its own read time is kept apart (trust.layer.converge).
        # An update job that has not read the apps / jobs for 26 h is never hidden behind a fresh hourly time - the block ages out
        $cv = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'trust.layer.converge'")" } catch { '' }
        $cvt = [datetime]::MinValue
        if (-not [datetime]::TryParseExact($cv, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$cvt) -or ($NowUtc.ToUniversalTime() - $cvt).TotalHours -gt 26) { return $stored }
        $has = $PemPath -and (Test-Path -LiteralPath $PemPath -PathType Leaf)
        $new = $null
        if ($o['enabled'] -eq $true -and $has) {
            $new = Get-CustomerTrustHeartbeat -Pem ([IO.File]::ReadAllText($PemPath)) -Now ([DateTimeOffset]$NowUtc)
            $new['notMounted'] = @(@($o['notMounted']) | Where-Object { "$_" -cmatch '^[a-z0-9][a-z0-9-]{0,62}$' } | Select-Object -First 40)
        } elseif ($o['enabled'] -eq $false -and -not $has) {
            $new = Get-CustomerTrustHeartbeat -Pem $null -Now ([DateTimeOffset]$NowUtc)
        }
        if (-not $new) { return $stored }
        $t = ConvertTo-Json -InputObject $new -Depth 6 -Compress
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'trust.layer' -Value $t
        $t
    } catch { $stored }
}

function Get-EpsTrustLayerAlerts {
    <#
      PURE. 2.1.111 CUSTOMER-TRUST-LAYER-1 (owner: "we must also get warnings when the cert expire"; reviewer B: one problem, one id):
      the stored TrustLayer block (ConvertFrom-EpsUplinkTrustLayer's shape) -> the open alerts, in Get-EpsUplinkAlerts' shape, for the
      app, the heartbeat's Alerts and the alert mails:
        eps.trust.cert-expiry  - the soonest certificate expires within 30 days or has expired. ONE id; the stage (30 / 14 / 7 /
                                 expired) is its Stage (+ Measured.days): the mail plan sends a new mail ONLY when the stage
                                 changes - never a daily reminder - and "resolved" only when it is gone (renewed or removed).
                                 Severity: warning at 30 / 14, critical at 7 and expired.
        eps.trust.not-mounted  - set, but a job / the web app does not carry it
        eps.trust.unreadable   - set, but no readable CA certificate / blocks that are not one: the shared CT-MAIL-5 title + text
      Days left: Get-EpsTrustLayerStage (EPS-Mail.ps1) - the same rule as the app's view. Off / not read = none. Never the PEM.
    #>
    param($Block, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Block) { return @() }
    $out = [System.Collections.Generic.List[object]]::new()
    $iso = "yyyy-MM-dd'T'HH:mm:ss'Z'"; $ci = [Globalization.CultureInfo]::InvariantCulture; $ds = [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal'
    # 2.1.115 (framework v4 points 6 / 13): the update job could not read the layer (state 'unreadable') - it kept everything as it
    # was; the shared CT-MAIL-5 alert, enabled or not (a layer taken off after its secret was deleted outside setup stays here)
    if ("$($Block.state)" -ceq 'unreadable') {
        return @(@{ AlertId = 'eps.trust.unreadable'; Severity = 'warning'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ invalidBlocks = 0 }; FirstSeenUtc = [datetime]::ParseExact("$($Block.readUtc)", $iso, $ci, $ds); Page = 'settings'
            Title = $script:EpsCtMail5.Title; ActionText = $script:EpsCtMail5.Text })
    }
    if (-not $Block.enabled) { return @() }
    $first = [datetime]::ParseExact("$($Block.readUtc)", $iso, $ci, $ds)
    $soon = $null
    foreach ($c in @($Block.certs)) {
        $na = [datetime]::ParseExact("$($c.notAfter)", $iso, $ci, $ds)
        if (-not $soon -or $na -lt $soon.At) { $soon = @{ At = $na; Subject = "$($c.subject)"; Thumb = "$($c.thumbprint)" } }
    }
    if ($soon) {
        $st = Get-EpsTrustLayerStage -NotAfterUtc $soon.At -NowUtc $NowUtc
        if ($st.Stage -ne 'ok') {
            $sev = if ($st.Stage -in 'expired', '7') { 'critical' } else { 'warning' }
            # 2.1.115: the shared text set word for word - CT-MAIL-3 (expired) / CT-MAIL-4 (expires in {days} = the stage 30 / 14 / 7)
            $vals = @{ subject = $soon.Subject; date = $soon.At.ToString('yyyy-MM-dd', $ci); days = $st.Stage }
            $ml = Get-EpsCtMail -N $(if ($st.Stage -eq 'expired') { 3 } else { 4 }) -Values $vals
            $out.Add(@{ AlertId = 'eps.trust.cert-expiry'; Stage = $st.Stage; Severity = $sev; Area = 'update'; Job = 'update'; Measured = [ordered]@{ days = $st.Days }; FirstSeenUtc = $first; Page = 'settings'
                Title = $ml.Title; ActionText = $ml.Text })
        }
    }
    $nm = @($Block.notMounted); $inv = [int]"0$($Block.invalidBlocks)"
    # 2.1.114 / 2.1.115 (the shared text set, word for word): blocks in the stored file that are not a readable CA certificate =
    # CT-MAIL-2 ({n} parts); no readable certificate at all = CT-MAIL-5 (cannot be read) - one alert id, its title the mail's subject
    if ($inv -gt 0 -or -not @($Block.certs).Count) {
        $ml = if ($inv -gt 0) { Get-EpsCtMail -N 2 -Values @{ n = $inv } } else { Get-EpsCtMail -N 5 }
        $out.Add(@{ AlertId = 'eps.trust.unreadable'; Severity = 'warning'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ invalidBlocks = $inv }; FirstSeenUtc = $first; Page = 'settings'
            Title = $ml.Title; ActionText = $ml.Text })
    }
    if ($nm.Count) {
        $ml = Get-EpsCtMail -N 1 -Values @{ names = (@($nm) -join ', ') }
        $out.Add(@{ AlertId = 'eps.trust.not-mounted'; Severity = 'warning'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ notMounted = $nm.Count }; FirstSeenUtc = $first; Page = 'settings'
            Title = $ml.Title; ActionText = $ml.Text })
    }
    @($out)
}

# 2.1.108 review (framework HEARTBEAT-FIELDS WebApp: "read ... from its own app through ARM (the replicas' restart counts ...)
# with the read right it already holds on its app"): EPS's update job runs once a night, so the support link job (hourly, the
# engine identity's Reader on ca-eps-web) reads the replicas' restart counts through ARM on every run and keeps the counts and
# the last 24 h of increases in eps.UplinkState 'webapp.arm'. The update job's system-log read ('webapp.health') stays; the
# heartbeat sends whichever of the two was read last.
$script:EpsWebAppArmName = 'webapp.arm'
function Step-EpsWebAppArmState {
    <#
      PURE. -Replicas: @{ revision; name; createdUtc; containers = @(@{ name; restartCount; ready; runningState; details }) } of
      the active revisions; -Prior: the kept state { atUtc; counts { "<rev>/<replica>/<container>" = n }; ev [[minute, n, why]];
      pf [[minute, n]] } or $null. A restart = a container's restartCount above the kept one (a replica made after the last
      read counts from 0; one seen for the first time otherwise is the baseline - never a guess). A failed probe = a running
      container that is not ready at the read (2.1.138: not in the first 60 s of its replica - the app is still starting). Returns @{ State; Block } - Block $null on the first read or when the last read
      is older than 2 h (the hour is not covered).
    #>
    param([object[]]$Replicas = @(), $Prior, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $epoch = [datetime]::SpecifyKind([datetime]'2026-01-01', 'Utc')
    $min = [int][math]::Floor(($now - $epoch).TotalMinutes)
    $pAt = $null; $pc = @{}; $ev = [System.Collections.Generic.List[object]]::new(); $pf = [System.Collections.Generic.List[object]]::new()
    if ($Prior) {
        $t = [datetime]::MinValue
        # ConvertFrom-Json may have turned the kept ISO time into a DateTime already
        if ($Prior.atUtc -is [datetime]) { $pAt = $Prior.atUtc.ToUniversalTime(); if ($pAt -gt $now) { $pAt = $null } }
        elseif ([datetime]::TryParseExact("$($Prior.atUtc)", "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t) -and $t -le $now) { $pAt = $t }
        if ($pAt) {
            if ($Prior.counts) { foreach ($p in $Prior.counts.PSObject.Properties) { $n = 0; if ([int]::TryParse("$($p.Value)", [ref]$n)) { $pc[$p.Name] = $n } } }
            foreach ($e in @($Prior.ev)) { if (@($e).Count -eq 3 -and $min - [int]$e[0] -le 1440) { $ev.Add(@([int]$e[0], [int]$e[1], "$($e[2])")) } }
            foreach ($e in @($Prior.pf)) { if (@($e).Count -eq 2 -and $min - [int]$e[0] -le 1440) { $pf.Add(@([int]$e[0], [int]$e[1])) } }
        }
    }
    $counts = [ordered]@{}; $inc = 0; $why = $null; $notReady = 0
    foreach ($r in @($Replicas)) {
        if (-not $r) { continue }
        $made = [datetime]::MinValue; $new = $false; $fresh = $false
        if ([datetime]::TryParse("$($r.createdUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$made)) {
            $new = [bool]($pAt -and $made -gt $pAt); $upS = ($now - $made).TotalSeconds; $fresh = $upS -ge 0 -and $upS -le 60
        }
        foreach ($c in @($r.containers)) {
            if (-not $c) { continue }
            $k = "$($r.revision)/$($r.name)/$($c.name)"; $cur = 0; [void][int]::TryParse("$($c.restartCount)", [ref]$cur)
            if ($counts.Count -lt 60) { $counts[$k] = $cur }
            $prev = if ($pc.ContainsKey($k)) { $pc[$k] } elseif ($new) { 0 } else { $cur }
            if ($cur -gt $prev) {
                $inc += ($cur - $prev)
                $d = "$($c.details)"
                $why = if ($d -match '(?i)probe') { 'probe-failed' } elseif ($d -match '(?i)OOM|out of memory') { 'oom' } elseif (-not $why) { 'unknown' } else { $why }
            }
            if ("$($c.runningState)" -eq 'Running' -and $c.ready -eq $false -and -not $fresh) { $notReady++ }
        }
    }
    if ($inc -gt 0) { $ev.Add(@($min, [int][math]::Min($inc, 10000), "$why")) }
    if ($notReady -gt 0) { $pf.Add(@($min, [int][math]::Min($notReady, 10000))) }
    while ($ev.Count -gt 60) { $ev.RemoveAt(0) }; while ($pf.Count -gt 60) { $pf.RemoveAt(0) }
    $iso = $now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $state = [ordered]@{ atUtc = $iso; counts = $counts; ev = @($ev); pf = @($pf) }
    $block = $null
    if ($pAt -and ($now - $pAt).TotalHours -le 2) {
        $r1 = 0; $r24 = 0; $p1 = 0; $last = $null
        foreach ($e in $ev) { $r24 += $e[1]; if ($min - $e[0] -lt 60) { $r1 += $e[1] }; if (-not $last -or $e[0] -ge $last[0]) { $last = $e } }
        foreach ($e in $pf) { if ($min - $e[0] -lt 60) { $p1 += $e[1] } }
        $block = [ordered]@{ restarts1h = [math]::Min($r1, 10000); restarts24h = [math]::Min($r24, 10000); probeFailures1h = [math]::Min($p1, 10000)
            lastRestartUtc = $(if ($last) { $epoch.AddMinutes($last[0]).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { $null })
            lastRestartReason = $(if ($last) { "$($last[2])" } else { $null }); readUtc = $iso }
    }
    @{ State = $state; Block = $block }
}

function Update-EpsUplinkWebAppArm {
    <# 2.1.108 review: ONCE per support link run - the heartbeat facts are read up to 3 times in one run (the heartbeat, the
       setup record, its steps); a second ARM read in the same run would count a not-ready container again. The first read's
       answer is kept in the run (this process) for 30 minutes and returned as it was. NEVER throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$WebApp = 'ca-eps-web', [datetime]$NowUtc = [datetime]::UtcNow)
    $c = $script:EpsWebAppArmRunRead
    if ($c -and $c.At -is [datetime] -and [math]::Abs(($NowUtc - $c.At).TotalMinutes) -lt 30) { return "$($c.Text)" }
    $txt = Read-EpsUplinkWebAppArmOnce -ConnectionString $ConnectionString -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -WebApp $WebApp -NowUtc $NowUtc
    $script:EpsWebAppArmRunRead = @{ At = $NowUtc; Text = "$txt" }
    "$txt"
}

function Read-EpsUplinkWebAppArmOnce {
    <# The support link job's read (engine identity, its Reader on ca-eps-web): the app's latest revisions' replicas through ARM
       -> Step-EpsWebAppArmState -> the kept state written back. NEVER throws: the block as JSON text, or '' (not read). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$WebApp = 'ca-eps-web', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not $SubscriptionId -or -not $ResourceGroup -or $WebApp -notmatch '^[a-z0-9-]{1,32}$') { return '' }
        $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" }
        $base = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$WebApp"
        # 2.1.123: every page of the revisions list (ARM pages it; an active revision may sit past the first page) - a page not read = '';
        # review fix round 2: a next page on another host = '' (unknown) like a non-200 page, never a quietly complete list
        $revs = [System.Collections.Generic.List[object]]::new(); $nx = "$base/revisions?api-version=2025-01-01"; $pg = 0
        while ($nx) { if (++$pg -gt 20) { return '' }; $rv = & $script:EpsHttp 'GET' $nx $h $null; if ([int]$rv.Status -ne 200) { return '' }; $pb = $rv.Body | ConvertFrom-Json -Depth 20; foreach ($x in @($pb.value)) { if ($x) { $revs.Add($x) } }; $nl = "$($pb.nextLink)"; if ($nl -and $nl -notmatch '^https://management\.azure\.com/') { return '' }; $nx = $nl }
        $reps = [System.Collections.Generic.List[object]]::new()
        foreach ($v in @($revs | Where-Object { $_.properties.active -eq $true } | Select-Object -First 5)) {
            $rp = & $script:EpsHttp 'GET' "$base/revisions/$($v.name)/replicas?api-version=2025-01-01" $h $null
            if ([int]$rp.Status -ne 200) { return '' }
            foreach ($x in @(($rp.Body | ConvertFrom-Json -Depth 20).value)) {
                $reps.Add(@{ revision = "$($v.name)"; name = "$($x.name)"; createdUtc = "$($x.properties.createdTime)"
                    containers = @(@($x.properties.containers) | ForEach-Object { @{ name = "$($_.name)"; restartCount = $_.restartCount; ready = $_.ready; runningState = "$($_.runningState)"; details = "$($_.runningStateDetails)" } }) })
            }
        }
        $prior = try { $t = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsWebAppArmName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"; if ($t.Trim()) { $t | ConvertFrom-Json } } catch { $null }
        $s = Step-EpsWebAppArmState -Replicas @($reps) -Prior $prior -NowUtc $NowUtc
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name $script:EpsWebAppArmName -Value ($s.State | ConvertTo-Json -Compress -Depth 6)
        if ($s.Block) { $s.Block | ConvertTo-Json -Compress } else { '' }
    } catch { '' }
}

function Select-EpsUplinkWebAppText {
    <# PURE. The two reads of the web app - the update job's system log ('webapp.health', nightly) and the support link's ARM read
       (hourly): restarts1h / probeFailures1h / readUtc from the NEWER read; restarts24h and the last restart (time, reason) the
       HIGHER of the two while the log read is under 24 h old (2.1.108 review: with scale to zero a replica that scaled in
       before the hourly read takes its restarts with it - the log still saw them). Either one alone = that one. #>
    param([AllowEmptyString()][string]$Stored, [AllowEmptyString()][string]$Arm, [datetime]$NowUtc = [datetime]::UtcNow)
    $rd = { param($x) if (-not "$x".Trim()) { return $null }; try { $o = [System.Text.Json.JsonDocument]::Parse("$x"); try { $r = $o.RootElement; $v = [System.Text.Json.JsonElement]::new()
                if ($r.ValueKind -ne 'Object' -or -not $r.TryGetProperty('readUtc', [ref]$v) -or $v.ValueKind -ne 'String' -or $v.GetString() -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return $null }
                $h = [ordered]@{}; foreach ($p in $r.EnumerateObject()) { $h[$p.Name] = $(switch ($p.Value.ValueKind) { 'Number' { $n = 0; if ($p.Value.TryGetInt32([ref]$n)) { $n } else { $null } } 'String' { $p.Value.GetString() } default { $null } }) }; $h } finally { $o.Dispose() } } catch { $null } }
    $s = & $rd $Stored; $a = & $rd $Arm
    if (-not $a) { return "$Stored" }; if (-not $s) { return "$Arm" }
    $newer = if ([string]::CompareOrdinal("$($a.readUtc)", "$($s.readUtc)") -ge 0) { $a } else { $s }; $older = if ($newer -eq $a) { $s } else { $a }
    $o = [ordered]@{ restarts1h = $newer.restarts1h; restarts24h = $newer.restarts24h; probeFailures1h = $newer.probeFailures1h; lastRestartUtc = $newer.lastRestartUtc; lastRestartReason = $newer.lastRestartReason; readUtc = $newer.readUtc }
    $logAge = ($NowUtc.ToUniversalTime() - [datetime]::ParseExact("$($s.readUtc)", "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')).TotalHours
    if ($logAge -lt 24) {
        if ($older.restarts24h -is [int] -and ($o.restarts24h -isnot [int] -or $older.restarts24h -gt $o.restarts24h)) { $o.restarts24h = $older.restarts24h }
        if ("$($older.lastRestartUtc)" -and [string]::CompareOrdinal("$($older.lastRestartUtc)", "$($o.lastRestartUtc)") -gt 0) { $o.lastRestartUtc = $older.lastRestartUtc; $o.lastRestartReason = $older.lastRestartReason }
    }
    if ($o.restarts24h -is [int] -and $o.restarts1h -is [int] -and $o.restarts24h -lt $o.restarts1h) { $o.restarts24h = $o.restarts1h }
    $o | ConvertTo-Json -Compress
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
    param([AllowEmptyString()][string]$Text,
          # SHARED-IMAGE-JOB-MERGE-1 (d) (2.1.123): digest -> @{ r = baseRepo; d = baseDigest } (ConvertFrom-EpsUplinkImageUpdate) -
          # added to the entry of that digest only; a key the entry already has is never replaced
          [hashtable]$Bases = @{},
          # 2.1.131 HEARTBEAT-FIELDS v10: digest -> source commit (ConvertFrom-EpsUplinkRunningCommits) - `commit` on the entry of
          # that digest only, in Invardia's shape (7..40 lower-case hex); none = the key left out
          [hashtable]$Commits = @{})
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
                if ($it.Contains('digest') -and $Bases.ContainsKey($it.digest)) {
                    $b = $Bases[$it.digest]
                    if (-not $it.Contains('baseRepo') -and "$($b.r)" -cmatch '^mcr\.microsoft\.com/[a-z0-9][a-z0-9._/-]{0,79}$') { $it.baseRepo = "$($b.r)" }
                    if (-not $it.Contains('baseDigest') -and "$($b.d)" -cmatch '^sha256:[0-9a-f]{64}$') { $it.baseDigest = "$($b.d)" }
                    # 2.1.138: a base KEPT after a failed read (the same image digest) goes with the time it was really read
                    if ($b.k -and "$($b.a)" -cmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { $it.readUtc = "$($b.a)" }
                }
                if ($it.Contains('digest') -and $Commits -and $Commits.ContainsKey($it.digest) -and "$($Commits[$it.digest])" -cmatch '^[0-9a-f]{7,40}$') { $it.commit = "$($Commits[$it.digest])" }
                $out.Add($it)
            }
            if (-not $out.Count) { return $null }
            return @($out)
        } finally { $doc.Dispose() }
    } catch { return $null }
}

function ConvertFrom-EpsUplinkRunningCommits {
    <# PURE. 2.1.131 HEARTBEAT-FIELDS v10: the stored digest -> commit map (eps.UplinkState 'update.runningCommits', written by
       the update job from each running image's OCI label org.opencontainers.image.revision) -> a hashtable of the pairs in
       shape (digest sha256:<64 hex>, commit 7..40 lower-case hex); anything else = left out; nothing readable = @{}. #>
    param([AllowEmptyString()][string]$Text)
    $o = @{}
    if (-not "$Text".Trim()) { return $o }
    try {
        $doc = [System.Text.Json.JsonDocument]::Parse("$Text")
        try {
            if ($doc.RootElement.ValueKind -ne 'Object') { return $o }
            foreach ($pr in $doc.RootElement.EnumerateObject()) {
                if ($o.Count -ge 40) { break }
                if ($pr.Name -cmatch '^sha256:[0-9a-f]{64}$' -and $pr.Value.ValueKind -eq 'String' -and $pr.Value.GetString() -cmatch '^[0-9a-f]{7,40}$') { $o[$pr.Name] = $pr.Value.GetString() }
            }
        } finally { $doc.Dispose() }
    } catch { }
    $o
}

function ConvertFrom-EpsUplinkImageUpdate {
    <#
      PURE. SHARED-IMAGE-JOB-MERGE-1 (d) (2.1.123): the stored shared image-update state (eps.UplinkState 'update.imageUpdate', JSON
      written by the update job from Invardia's Get-IuHeartbeat) -> @{ Bases (digest -> @{ r; d }); Fields (imageUpdatePhase,
      imageUpdateResult, imageUpdateSequence, imageUpdateError, imageUpdateWarning, imageUpdateTool - each only in Invardia's
      vocabulary / shape: a phase or result outside its list, a text with markup or over 200 characters = left out) } or $null.
    #>
    # 2.1.149 IU-STATE-HOURLY: -NowUtc given = a state whose imageUpdate* fields were last read more than
    # $script:EpsUplinkIuStaleMinutes ago (stateUtc - no newer read stored them: failed, found no fields or was not asked) says its age in imageUpdateWarning
    param([AllowEmptyString()][string]$Text, [Nullable[datetime]]$NowUtc = $null)
    if (-not "$Text".Trim()) { return $null }
    try { $o = "$Text" | ConvertFrom-Json -AsHashtable -Depth 6 -DateKind String } catch { return $null }
    if ($o -isnot [System.Collections.IDictionary]) { return $null }
    if ($null -ne $NowUtc) {
        $age = Get-EpsUplinkIuStateAgeText -StateUtc "$($o['stateUtc'])" -NowUtc ([datetime]$NowUtc)
        if ($age) { $w0 = "$($o['imageUpdateWarning'])"; $o['imageUpdateWarning'] = $(if ($w0) { $age + ' | ' + $w0 } else { $age }); if ($o['imageUpdateWarning'].Length -gt 200) { $o['imageUpdateWarning'] = $o['imageUpdateWarning'].Substring(0, 197) + '...' } }
    }
    $bases = @{}
    if ($o['bases'] -is [System.Collections.IDictionary]) {
        foreach ($k in @($o['bases'].Keys)) { $b = $o['bases'][$k]; if ("$k" -cmatch '^sha256:[0-9a-f]{64}$' -and $b -is [System.Collections.IDictionary] -and "$($b['r'])" -cmatch '^mcr\.microsoft\.com/[a-z0-9][a-z0-9._/-]{0,79}$' -and "$($b['d'])" -cmatch '^sha256:[0-9a-f]{64}$') { $bases["$k"] = @{ r = "$($b['r'])"; d = "$($b['d'])"; a = "$($b['a'])"; k = ("$($b['k'])" -eq '1') } } }
    }
    $f = [ordered]@{}
    if ("$($o['imageUpdatePhase'])" -cin 'building', 'swapping', 'proving', 'rollingback', 'done') { $f.imageUpdatePhase = "$($o['imageUpdatePhase'])" }
    if ("$($o['imageUpdateResult'])" -cin 'applied', 'building', 'waiting', 'nothing-new', 'nothing-to-move', 'rolled-back', 'dropped', 'retry', 'failed', 'auth-failed', 'not-listed') { $f.imageUpdateResult = "$($o['imageUpdateResult'])" }
    $sq = 0; if ([int]::TryParse("$($o['imageUpdateSequence'])", [ref]$sq) -and $sq -ge 1) { $f.imageUpdateSequence = $sq }
    foreach ($k in 'imageUpdateError', 'imageUpdateWarning') { $v = "$($o[$k])"; if ($v -and $v.Length -le 200 -and $v -notmatch '[<>\u0000-\u001f\u007f]') { $f[$k] = $v } }
    if ("$($o['imageUpdateTool'])" -match '^\d+\.\d+\.\d+$') { $f.imageUpdateTool = "$($o['imageUpdateTool'])" }
    # 2.1.145 IMAGE-PRUNE CONTRACT point 5: the shared tool's last clean-up (its Update.imagePrune, with swapUtc) - Invardia's shape
    $ip = ConvertFrom-EpsUplinkIuImagePrune -Value $o['imagePrune']
    if (-not $bases.Count -and -not $f.Count -and -not $ip) { return $null }
    @{ Bases = $bases; Fields = $f; ImagePrune = $ip }
}

function Get-EpsUplinkIuStateAgeText {
    <# PURE. 2.1.149 IU-STATE-HOURLY: the stored image-update state's read time (stateUtc, yyyy-MM-ddTHH:mm:ssZ) -> '' while it is
       younger than $script:EpsUplinkIuStaleMinutes (or not known), else the one warning text that says how old it is. #>
    param([AllowEmptyString()][string]$StateUtc = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$StateUtc" -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { return '' }
    $t = [datetime]::ParseExact("$StateUtc", "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
    $min = ($NowUtc.ToUniversalTime() - $t).TotalMinutes
    if ($min -lt $script:EpsUplinkIuStaleMinutes) { return '' }
    $ago = if ($min -ge 2880) { "$([int][math]::Floor($min / 1440)) days" } else { "$([int][math]::Floor($min / 60)) h" }
    "image update state as last read $($t.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC ($ago ago) - no newer read of it is stored"   # 2.1.150 (review minor): never says why (a read that found no fields or was not asked is no failure)
}

function Get-EpsUplinkIuFingerprint {
    <# PURE. 2.1.149 IU-STATE-HOURLY: what Invardia's view of the image update turns on - the stored image-update state's phase,
       result, set sequence, error and bases, and the running images (component = digest) - as one short hash; '' = nothing
       stored. The support link keeps the hash of what its last heartbeat SENT ('heartbeat.iu'); a different one = the image
       state changed, and the heartbeat goes at once. Times, warnings and the tool version are not part of it (no resend for them). #>
    param([AllowEmptyString()][AllowNull()][string]$ImageUpdate = '', [AllowEmptyString()][AllowNull()][string]$RunningImages = '')
    $parts = [System.Collections.Generic.List[string]]::new()
    $iu = ConvertFrom-EpsUplinkImageUpdate -Text "$ImageUpdate"
    if ($iu) {
        foreach ($k in 'imageUpdatePhase', 'imageUpdateResult', 'imageUpdateSequence', 'imageUpdateError') { if ($iu.Fields.Contains($k)) { $parts.Add("$k=$($iu.Fields[$k])") } }
        foreach ($d in @($iu.Bases.Keys | Sort-Object)) { $parts.Add("b:$d=$($iu.Bases[$d].d)") }
    }
    foreach ($e in @(ConvertFrom-EpsUplinkRunningImages -Text "$RunningImages")) { if ($e) { $parts.Add("r:$($e.component)=$($e['digest'])") } }
    if (-not $parts.Count) { return '' }
    $h = [System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($parts -join "`n")))
    ([Convert]::ToHexString($h)).Substring(0, 16).ToLowerInvariant()
}

function Get-EpsUplinkIuStored {
    <# 2.1.149 IU-STATE-HOURLY: the stored image-update state and running images (eps.UplinkState) with the image state's write
       time -> @{ ImageUpdate; RunningImages; AtUtc ([datetime] or $null); Fingerprint } or $null when the read failed. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value, UpdatedAtUtc FROM eps.UplinkState WHERE Name IN (N'update.imageUpdate', N'update.runningImages')")
        $iu = @($rows | Where-Object { "$($_.Name)" -eq 'update.imageUpdate' })[0]; $ri = @($rows | Where-Object { "$($_.Name)" -eq 'update.runningImages' })[0]
        $iuText = if ($iu -and $iu.Value -isnot [DBNull]) { "$($iu.Value)" } else { '' }
        $riText = if ($ri -and $ri.Value -isnot [DBNull]) { "$($ri.Value)" } else { '' }
        $at = if ($iu -and $iu.UpdatedAtUtc -isnot [DBNull] -and $iu.UpdatedAtUtc) { [datetime]::SpecifyKind([datetime]$iu.UpdatedAtUtc, 'Utc') } else { $null }
        @{ ImageUpdate = $iuText; RunningImages = $riText; AtUtc = $at; Fingerprint = (Get-EpsUplinkIuFingerprint -ImageUpdate $iuText -RunningImages $riText) }
    } catch { $null }
}

function Test-EpsUplinkIuRefreshWanted {
    <# PURE. 2.1.149 IU-STATE-HOURLY: does this regular heartbeat ask the update job for a fresh read of the shared image-update
       job? Only where a state is stored (an install without the job - a Community install without its yes - has none: never
       asked, nothing changes there) and it is older than $script:EpsUplinkIuRefreshAfterMinutes. -> @{ Ask; Why } #>
    param($Stored, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Stored) { return @{ Ask = $false; Why = 'the stored image state could not be read' } }
    if (-not "$($Stored.ImageUpdate)".Trim()) { return @{ Ask = $false; Why = 'no image-update job state stored at this install' } }
    if ($Stored.AtUtc -and ($NowUtc.ToUniversalTime() - $Stored.AtUtc).TotalMinutes -lt $script:EpsUplinkIuRefreshAfterMinutes) { return @{ Ask = $false; Why = "the image state was read $([int]($NowUtc.ToUniversalTime() - $Stored.AtUtc).TotalMinutes) min ago" } }
    @{ Ask = $true; Why = '' }
}

function Request-EpsUplinkIuRefresh {
    <# 2.1.149 IU-STATE-HOURLY: asks the update job (its queue, the engine's existing Sender right) for ONE fresh read of the shared
       image-update job ('image-state'). The job name from the schedule (as the engine check starts it). Never throws: -> the
       one log line. #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Stored, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $w = Test-EpsUplinkIuRefreshWanted -Stored $Stored -NowUtc $NowUtc
        if (-not $w.Ask) { return "image update state: not asked ($($w.Why))" }
        $aca = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT TOP (1) AcaJobName FROM eps.JobSchedule WHERE Job = N'Update'")" } catch { '' }
        # 2.1.150 (review minor): only the update job is ever asked here (its key, or its Azure name on a new install), whatever the row says
        if ($aca -cnotin 'caj-eps-update', 'caj-eps-updater') { $aca = 'caj-eps-update' }
        $r = & $script:EpsUplinkImageStateSender $aca
        if ($r -and $r.Ok) { "image update state: a fresh read asked of the update job ($aca) - its state goes at once when it changed" }
        else { "image update state: the fresh read could not be asked ($(if ($r) { $r.Reason } else { 'no answer' })) - the state read $(if ($Stored.AtUtc) { ConvertTo-EpsUplinkIso $Stored.AtUtc } else { 'last' }) is sent" }
    } catch { "image update state: the fresh read could not be asked ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

function Select-EpsUplinkImagePrune {
    # PURE. 2.1.145: which clean-up is sent as Update.imagePrune - the updater's own (-Own) unless the shared tool's (-Tool) is newer
    param($Own, $Tool)
    if (-not $Tool) { return $Own }
    if (-not $Own) { return $Tool }
    $a = ConvertFrom-EpsUplinkTime "$($Own.atUtc)"; $b = ConvertFrom-EpsUplinkTime "$($Tool.atUtc)"
    if ($a -and $b -and $b -gt $a) { $Tool } else { $Own }
}

function ConvertFrom-EpsUplinkIuImagePrune {
    <#
      PURE. 2.1.145 (IMAGE-PRUNE CONTRACT point 5, SHARED-METHOD-1 1.0.0): the shared tool's clean-up as stored (Get-IuHeartbeat's
      imagePrune) -> Invardia's Update.imagePrune: { done; deleted; atUtc; repos [<= 20] { repo; before; kept; deleted; left;
      failed }; swapUtc (optional: the applied swap the clean-up follows) } - the tool knows no children and no version, they are
      left out. A count that is not a whole number >= 0 drops its repo; no time or no deleted count = $null (left out).
    #>
    param($Value)
    if ($Value -isnot [System.Collections.IDictionary]) { return $null }
    $at = ConvertFrom-EpsUplinkTime "$($Value['atUtc'])"; if (-not $at) { return $null }
    $num = { param($x) $i = 0L; if ($null -eq $x -or $x -is [bool] -or -not [long]::TryParse("$x", [ref]$i) -or $i -lt 0 -or $i -gt [int]::MaxValue) { $null } else { [int]$i } }
    $del = & $num $Value['deleted']; if ($null -eq $del) { return $null }
    $repos = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Value['repos'])) {
        if ($r -isnot [System.Collections.IDictionary] -or $repos.Count -ge 20) { continue }
        $name = "$($r['repo'])".Trim().ToLowerInvariant()
        if ($name -notmatch '^[a-z0-9._/-]{1,80}$') { continue }
        $vals = [ordered]@{ before = (& $num $r['before']); kept = (& $num $r['kept']); deleted = (& $num $r['deleted']); left = (& $num $r['left']); failed = (& $num $r['failed']) }
        if (@($vals.Values | Where-Object { $null -eq $_ }).Count) { continue }
        $it = [ordered]@{ repo = $name }; foreach ($k in $vals.Keys) { $it[$k] = $vals[$k] }
        $repos.Add($it)
    }
    $o = [ordered]@{ done = ($Value['done'] -eq $true); deleted = $del; atUtc = (ConvertTo-EpsUplinkIso $at); repos = @($repos) }
    $sw = ConvertFrom-EpsUplinkTime "$($Value['swapUtc'])"; if ($sw) { $o.swapUtc = (ConvertTo-EpsUplinkIso $sw) }
    $o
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
    # 2.1.99 JOBS-GRANT-REPORT-1: a run that installed nothing while a work job of this version waits is NEVER "nothing-to-do" -
    # the summary's token (Get-EpsJobsWaitReport; the 2.1.96 N3 wording of older runs too) wins: waiting-for-grant, or failed
    # when the jobs could not be made
    if ($res -eq 'nothing-to-do') {
        $hr = if ($Run -is [System.Collections.IDictionary]) { "$($Run['HeldReason'])" } else { "$($Run.HeldReason)" }
        if ($hr -match '(^|[|:;.] )waiting-for-grant: ' -or $hr -match '^waiting for a one-time permission grant' -or $hr -match '^waiting: the work jobs of this version are not all there \(refused\)') { $res = 'waiting-for-grant' }
        elseif ($hr -match '(^|[|:;.] )waiting-for-jobs: ' -or $hr -match '^waiting: the work jobs of this version are not all there') { $res = 'failed' }
    }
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
        # 2.1.121 (Invardia 1.0.1798, SUPPORT-ACCESS-1 point 3): sessionId = the supportConsent.sessionId the session was opened
        # for, lower case; left out when unknown (never a made-up value)
        $si = "$($s.sessionId)".Trim().ToLowerInvariant(); if ($si -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $o.sessionId = $si }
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

# 2.1.119: ON - Invardia confirmed Update.pinned / Update.pinnedVersion are LIVE in its heartbeat contract (Invardia 1.0.1773);
# $false turns them off again without other change (the Update field then keeps its old shape)
$script:EpsHeartbeatPinnedLive = $true
function ConvertTo-EpsUplinkUpdatePinned {
    <# PURE. 2.1.118 (Invardia 2026-12-10): the heartbeat's Update.pinned - an install held on purpose ('Install new versions',
       Update.Enabled, off: the setup report's update-pinned control) is readable without a SQL read. -Enabled = the setting's
       text ($null = it could not be read). -> @{ pinned; pinnedVersion } (pinnedVersion only when pinned: the installed
       version it is held on), or $null when the setting could not be read (left out, never a guessed "not pinned"). #>
    param([AllowNull()][AllowEmptyString()][string]$Enabled, [AllowNull()][AllowEmptyString()][string]$Installed)
    if ($null -eq $Enabled -or -not "$Enabled".Trim()) { return $null }
    $held = "$Enabled".Trim() -ne 'true'
    $o = [ordered]@{ pinned = [bool]$held }
    if ($held -and "$Installed" -match '^[0-9A-Za-z.+-]{1,50}$') { $o.pinnedVersion = "$Installed" }
    $o
}

# 2.1.119 RELEASE-CONTROL pt 3 (Invardia 2026-12-11 named the shape; LIVE at Invardia 1.0.1776): ReleaseComponents on the
# identified heartbeat = Testing / Stable per component (EPS-Guard.ps1 Get-EpsComponentStates). OFF until Invardia takes it
# (an unknown field there is dropped); $script:EpsHeartbeatComponentsLive turns it on, as the pinned switch above was.
$script:EpsHeartbeatComponentsLive = $true
$script:EpsUplinkReleaseComponentsMax = 90
function ConvertTo-EpsUplinkReleaseComponents {
    <# PURE. The component states -> Invardia's ReleaseComponents: [ { id, state, since, sinceUtc, goodDays } ] - id
       ^[A-Za-z0-9._-]{1,80}$ (required), state Testing | Stable | Unknown (required), since a version or null, sinceUtc ISO or
       null, goodDays 0-3; at most 90 items, unique ids. An item that does not fit is left out; -Items $null (the states could
       not be read) = $null (the field is left out, never a guess). #>
    param([AllowNull()][object[]]$Items)
    if ($null -eq $Items) { return $null }
    $seen = @{}; $out = [System.Collections.Generic.List[object]]::new()
    foreach ($c in @($Items | Where-Object { $_ })) {
        if ($out.Count -ge $script:EpsUplinkReleaseComponentsMax) { break }
        $id = "$($c.Id)"; $st = "$($c.State)"
        if ($id -cnotmatch '^[A-Za-z0-9._-]{1,80}$' -or $seen.ContainsKey($id) -or $st -cnotin 'Testing', 'Stable', 'Unknown') { continue }
        $seen[$id] = $true
        $gd = 0; [void][int]::TryParse("$($c.GoodDays)", [ref]$gd)
        $out.Add([ordered]@{ id = $id; state = $st
            since = $(if ("$($c.Since)" -match '^\d+\.\d+\.\d+(\.\d{1,4})?$') { "$($c.Since)" } else { $null })
            sinceUtc = (ConvertTo-EpsUplinkIso $c.SinceUtc)
            goodDays = [int][math]::Min(3, [math]::Max(0, $gd)) })
    }
    , [object[]]@($out)
}

# 2.1.120 owner decision 1ae9f825 (2026-12-11, "PIM and EPS build a drain switch"): WorkerDrain on the identified heartbeat - each
# hybrid worker's drain state, so a patch flow can drain first and never patch over running jobs. The shape is agreed with
# Invardia + PIM (2026-12-11). 2.1.122: live at Invardia since 2026-12-11 (HEARTBEAT-FIELDS v2, Invardia main 5f0128015) - ON;
# $script:EpsHeartbeatWorkerDrainLive = $false turns it off again without a release of anything else.
$script:EpsHeartbeatWorkerDrainLive = $true
$script:EpsUplinkWorkerDrainMax = 20
function ConvertTo-EpsUplinkWorkerDrain {
    <# PURE. The workers' drain views (Get-EpsWorkerDrainViews, EPS-WorkerPage.ps1: name -> view or $null) -> Invardia's
       WorkerDrain: [ { worker, state, sinceUtc, running, deadlineUtc } ] - CLOSED and soft at Invardia:
         worker       ^[A-Za-z0-9._-]{1,63}$ (unique)
         state        active | draining | drained | timed-out
         sinceUtc     ISO (required)
         running      0-999; drained ALWAYS 0; timed-out ALWAYS > 0 (the count left)
         deadlineUtc  ISO or null: the END OF THE HOLD = when the drain clears itself (wait + hold; Invardia 2026-12-11), from the
                      view's holdUntilUtc; null = active or no hold recorded. A timed-out item keeps running > 0; its wait-end time
                      stays in the web view only
       At most 20 items. A worker whose state was not read ($null view) or that does not fit is left out - never a guessed
       "active". -Views $null (the read failed) = $null: the field is left out (absent = not read). #>
    param([AllowNull()]$Views)
    if ($null -eq $Views) { return $null }
    $items = if ($Views -is [System.Collections.IDictionary]) { @($Views.Values) } else { @($Views) }
    $seen = @{}; $out = [System.Collections.Generic.List[object]]::new()
    foreach ($v in @($items | Where-Object { $_ })) {
        if ($out.Count -ge $script:EpsUplinkWorkerDrainMax) { break }
        $get = { param($n) if ($v -is [System.Collections.IDictionary]) { $v[$n] } else { $v.$n } }
        $w = "$(& $get 'worker')"; $st = "$(& $get 'state')"
        if ($w -cnotmatch '^[A-Za-z0-9._-]{1,63}$' -or $seen.ContainsKey($w.ToLowerInvariant()) -or $st -cnotin 'active', 'draining', 'drained', 'timed-out') { continue }
        $since = ConvertTo-EpsUplinkIso (& $get 'sinceUtc')
        if (-not $since) { continue }
        $rn = -1; if (-not [int]::TryParse("$(& $get 'running')", [ref]$rn) -or $rn -lt 0 -or $rn -gt 999) { continue }
        $dl = ConvertTo-EpsUplinkIso (& $get 'holdUntilUtc')
        if ($st -eq 'drained' -and $rn -ne 0) { continue }
        if ($st -eq 'timed-out' -and $rn -lt 1) { continue }
        if ($st -eq 'active') { $dl = $null }
        $seen[$w.ToLowerInvariant()] = $true
        $out.Add([ordered]@{ worker = $w; state = $st; sinceUtc = $since; running = [int]$rn; deadlineUtc = $dl })
    }
    , [object[]]@($out)
}

# 2.1.122 HEARTBEAT-FIELDS v4 (Invardia 2026-12-12, LIVE at Invardia 1.0.1805): WorkerMetadataBlock on the identified heartbeat -
# each hybrid worker server's VM-token endpoint block (SHARED-WORKER-NO-GUEST-EXEMPT-1, 2.1.121), as the worker's hourly update
# wrote it to eps.WorkerHeartbeat (Write-EpsWorkerMetadataBlockBeat). Live at Invardia, so ON; $false turns it off again.
$script:EpsHeartbeatWorkerMetadataBlockLive = $true
$script:EpsUplinkWorkerMetadataBlockMax = 20
function ConvertTo-EpsUplinkMetadataBlockReason {
    <# PURE. A stored reason -> the framework's Alerts.object allow-list (Unicode letters, digits, spaces and . , : ; - _ / ( ) [ ]
       ' # @ + = %): any other character becomes a space, runs of spaces collapse, trimmed, at most 200 characters; '' = $null.
       2.1.123 (Invardia read-back 2026-12-12): a longer reason is cut on a word, never mid-word - an opening ( or [ left without
       its close goes with the words after it - and ends with '...' (dots are in the allow-list).
       2.1.123 fix round: an account's SID (S-1-...; old rows and workers not yet updated wrote one) becomes "an account". #>
    param([AllowNull()]$Text)
    if ($null -eq $Text -or $Text -is [DBNull]) { return $null }
    $s = "$Text".Normalize([Text.NormalizationForm]::FormC)
    $s = [regex]::Replace($s, '(?i)\bS-1-\d+(-\d+)+', 'an account')
    $s = [regex]::Replace($s, "[^\p{L}\p{Nd} .,:;\-_/()\[\]'#@+=%]", ' ')
    $s = [regex]::Replace($s, ' {2,}', ' ').Trim()
    if ($s.Length -gt 200) {
        $cut = $s.Substring(0, 197)
        if ($s[197] -ne ' ') { $sp = $cut.LastIndexOf(' '); if ($sp -gt 0) { $cut = $cut.Substring(0, $sp) } }
        foreach ($pair in @(@('(', ')'), @('[', ']'))) {
            if (([regex]::Matches($cut, [regex]::Escape($pair[0]))).Count -gt ([regex]::Matches($cut, [regex]::Escape($pair[1]))).Count) { $o = $cut.LastIndexOf($pair[0]); if ($o -gt 0) { $cut = $cut.Substring(0, $o) } }
        }
        $tail = [char[]]@(' ', ',', ';', ':', '-', [char]40, [char]91)
        $s = $cut.TrimEnd($tail) + '...'
    }
    if ($s) { $s } else { $null }
}
function ConvertTo-EpsUplinkWorkerMetadataBlock {
    <# PURE. The eps.WorkerHeartbeat rows (WorkerName, MetadataBlock, MetadataBlockReason, MetadataBlockAtUtc) -> Invardia's
       WorkerMetadataBlock: [ { worker, state, reason, atUtc } ] - SOFT per item at Invardia:
         worker  ^[A-Za-z0-9._-]{1,63}$ (unique, as WorkerDrain)
         state   applied | missing | failed as stored; a NULL state WITH a time = not-used (e.g. an Azure Arc server, the reason
                 says why); a NULL state with NO time = a worker older than 2.1.121: left out (never a guess)
         reason  the Alerts.object allow-list (ConvertTo-EpsUplinkMetadataBlockReason), <= 200, or null
         atUtc   ISO UTC (required: when the worker's update read it)
       At most 20 items. A row that does not fit (bad name, unknown state, no time, a repeated worker) is left out alone.
       -Rows $null (the read failed) = $null; no item to send (no worker, or none reported yet) = $null too: the field is
       left out (absent = not reported), never an empty list. #>
    param([AllowNull()][object[]]$Rows)
    if ($null -eq $Rows) { return $null }
    $seen = @{}; $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Rows | Where-Object { $_ })) {
        if ($out.Count -ge $script:EpsUplinkWorkerMetadataBlockMax) { break }
        $get = { param($n) $v = if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $r.$n }; if ($v -is [DBNull]) { $null } else { $v } }
        $w = "$(& $get 'WorkerName')"
        if ($w -cnotmatch '^[A-Za-z0-9._-]{1,63}$' -or $seen.ContainsKey($w.ToLowerInvariant())) { continue }
        $at = ConvertTo-EpsUplinkIso (& $get 'MetadataBlockAtUtc')
        if (-not $at) { continue }
        $st = "$(& $get 'MetadataBlock')".Trim()
        if (-not $st) { $st = 'not-used' } elseif ($st -cnotin 'applied', 'missing', 'failed') { continue }
        $seen[$w.ToLowerInvariant()] = $true
        $out.Add([ordered]@{ worker = $w; state = $st; reason = (ConvertTo-EpsUplinkMetadataBlockReason (& $get 'MetadataBlockReason')); atUtc = $at })
    }
    if (-not $out.Count) { return $null }
    , [object[]]@($out)
}

# 2.1.123 HEARTBEAT-FIELDS v5 (Invardia heartbeatstate.ts TELEMETRY_STATE_CONTRACT + MAIL_SENDERS, LIVE at 1.0.1810). Both from
# facts EPS already has, both soft at Invardia; what EPS cannot know is left out (absent = not reported), never guessed.
$script:EpsHeartbeatTelemetryLive = $true
$script:EpsHeartbeatMailSendersLive = $true
$script:EpsUplinkMailSendersMax = 10
$script:EpsUplinkMailSenderRestrictions = @('restricted', 'unrestricted', 'unknown')
# the ONE identity that sends EPS's mail through Graph (sharedMailbox mode): the engine's managed identity, by the naming
# standard's name (Get-EpsNames EngineIdentity) - an identity name, never a mailbox or a person's address
$script:EpsUplinkMailSenderIdentity = 'id-eps-engine'
# 2.1.123 (Invardia: which installs wait for the Support app's one-time Message Sender grant; shape agreed with Invardia 2026-12-12):
# Update.supportQuery { job: present | waiting-grant | off; reason? } (soft) from the update job's eps.UplinkState
# 'update.supportQuery'. Sent ONLY while the setting Uplink.SupportQuery.Enabled is on. The update job stores the state either way.
# 2.1.123 fix round: the send is ALSO gated in code, like $script:EpsHeartbeatPinnedLive - the setting alone can never put the key in
# Invardia's closed Update block.
# 2.1.126 (Invardia tasks "turn on Update.supportQuery" + "make it provable"; HEARTBEAT-FIELDS v8, HEARTBEAT-UPDATE-SUPPORTQUERY-1
# live at invardia.com 1.0.1826 since 2026-12-13): the gate is ON and the setting defaults ON; the update job stores 'off' at support
# level none (Get-EpsSupportQueryJobState), so a waiting-grant gap at Invardia closes; the send is proved by the setup report's
# feature key 'supportQuery' in Permissions.features (Get-EpsSupportQueryFeatureOn, CONFORMANCE-SELF-CHECK-1 v2 point 6).
$script:EpsHeartbeatSupportQueryLive = $true
$script:EpsSupportQueryFeatureKey = 'supportQuery'
$script:EpsSupportQueryMaxAgeHours = 72
function Get-EpsSupportQueryFeatureOn {
    <# PURE. Whether the Update.supportQuery send is ON at this install - the code gate AND the setting Uplink.SupportQuery.Enabled
       (its stored value; '' / not read = the default, ON since 2.1.126). The setup report names it as the feature key
       'supportQuery' in Permissions.features (the WAIT switch's proof, framework CONFORMANCE-SELF-CHECK-1 v2 point 6). #>
    param([AllowEmptyString()][AllowNull()][string]$Enabled)
    $v = "$Enabled".Trim(); if (-not $v) { $v = 'true' }
    ($script:EpsHeartbeatSupportQueryLive -eq $true) -and $v -eq 'true'
}
function ConvertTo-EpsUplinkSupportQuery {
    <# PURE. The stored state -> { job; reason? }: job present | waiting-grant | off; reason (optional) in the heartbeat's
       allow-list, cut on a word at 200 with '...' (ConvertTo-EpsUplinkMetadataBlockReason); not stored / not JSON / another job =
       $null (left out). #>
    # 2.1.126 (build (2) reviews): sent ONLY when (a) the row carries a version - written by 2.1.126 or newer
    # (Save-EpsSupportQueryJobState); a row of 2.1.123-2.1.125 has none and is stale; any 2.1.126+ row stays valid across later
    # updates; (b) its atUtc is within $script:EpsSupportQueryMaxAgeHours (72 h) - an install whose converge stops running (a
    # pinned one: Invoke-EpsUpdateReportOnly never converges) stops sending after 3 days instead of a stale state for ever; (c) the
    # running version is known (-Version) - unknown = nothing (fail closed). An emptied row ('clear') = nothing.
    param([AllowEmptyString()][AllowNull()][string]$Text, [AllowEmptyString()][AllowNull()][string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Version".Trim()) { return $null }
    if (-not "$Text".Trim()) { return $null }
    $p = try { "$Text" | ConvertFrom-Json -AsHashtable } catch { $null }
    if ($p -isnot [System.Collections.IDictionary]) { return $null }
    if ("$($p['version'])".Trim() -notmatch '^\d+\.\d+\.\d+') { return $null }
    $atRaw = $p['atUtc']; $at = [datetime]::MinValue
    $atOk = if ($atRaw -is [datetime]) { $at = $atRaw.ToUniversalTime(); $true } else { [datetime]::TryParse("$atRaw", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at) }
    if (-not $atOk) { return $null }
    $age = ($NowUtc.ToUniversalTime() - $at).TotalHours
    if ($age -gt $script:EpsSupportQueryMaxAgeHours -or $age -lt -1) { return $null }
    $job = "$($p['job'])"
    if ($job -cnotin 'present', 'waiting-grant', 'off') { return $null }
    $o = [ordered]@{ job = $job }
    $r = ConvertTo-EpsUplinkMetadataBlockReason $p['reason']
    if ($r) { $o.reason = $r }
    $o
}
function ConvertTo-EpsUplinkSetupSteps {
    <# PURE. 2.1.160 (Invardia task 6d03e609 "setupSteps dropped"): the steps in Invardia's exact shape, so that their server drops none - at most 50; a key once
       (lower-case words a-z0-9 joined by '-', at most 60); title plain, one line, at most 120; state ok | missing | n/a | unknown (another = the item is left out, as Invardia would); since a
       version; how updater | support-app | customer (another = left out); checkedAt ISO with zone; detail plain, one line, at most 200 and never like a command
       line: the text before the first such part is kept, else none. #>
    param([object[]]$Steps = @())
    $cmd = '(?i)\.ps1\b|\bpwsh\b|\baz\s|\b(Invoke|Set|New|Grant)-[A-Za-z]'
    $line = { param($t, [int]$max) $x = (("$t" -replace '[\r\n\t]+', ' ') -replace '\s{2,}', ' ').Trim(); if ($x.Length -gt $max) { $x = $x.Substring(0, $max - 3).TrimEnd() + '...' }; $x }
    $seen = @{}; $out = [System.Collections.Generic.List[object]]::new()
    foreach ($s in @($Steps)) {
        if (-not $s -or $out.Count -ge 50) { continue }
        $k = "$($s.key)"; if ($k -cnotmatch '^[a-z0-9]+(-[a-z0-9]+)*$' -or $k.Length -gt 60 -or $seen.ContainsKey($k)) { continue }
        $title = & $line (ConvertTo-EpsUplinkRedacted -Text "$($s.title)" -Max 400) 120; if (-not $title) { continue }
        $st = "$($s.state)"; if ($st -cnotin 'ok', 'missing', 'n/a', 'unknown') { continue }
        $seen[$k] = 1
        $it = [ordered]@{ key = $k; title = $title; state = $st }
        if ("$($s.since)" -match '^\d+\.\d+(\.\d+){0,2}$') { $it.since = "$($s.since)" }
        if ("$($s.how)" -cin 'updater', 'support-app', 'customer') { $it.how = "$($s.how)" }
        $ca = ConvertTo-EpsUplinkIso $s.checkedAt; if ($ca) { $it.checkedAt = $ca }
        $dt = ConvertTo-EpsUplinkRedacted -Text "$($s.detail)" -Max 2000
        $m = [regex]::Match("$dt", $cmd); if ($m.Success) { $dt = "$dt".Substring(0, $m.Index) -replace '[\s:,(-]+$', '' }
        $dt = & $line $dt 200; if ($dt) { $it.detail = $dt }
        $out.Add($it)
    }
    @($out)
}
function ConvertTo-EpsUplinkTelemetry {
    <# PURE. The install's own telemetry switch - the eps.Setting row 'Uplink.Enabled' (Value, UpdatedAtUtc) -> Telemetry
       { enabled, changedUtc } (both required by the contract). enabled = the stored value 'true' / 'false'; changedUtc = when that
       row last changed (ISO UTC). No row (the default, never set), a value that is not true / false, or no time = $null (left
       out). #>
    param([AllowNull()]$Row)
    if ($null -eq $Row) { return $null }
    $get = { param($n) $v = if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $Row.$n }; if ($v -is [DBNull]) { $null } else { $v } }
    $v = "$(& $get 'Value')".Trim().ToLowerInvariant()
    if ($v -notin 'true', 'false') { return $null }
    $at = ConvertTo-EpsUplinkIso (& $get 'UpdatedAtUtc')
    if (-not $at) { return $null }
    [ordered]@{ enabled = ($v -eq 'true'); changedUtc = $at }
}
function Get-EpsUplinkMailSenderItems {
    <# PURE. ONE-SENDER-1 D per sending identity, from the check EPS already runs (Invoke-EpsMailRestrictionCheck, stored as
       eps.UplinkState 'mail.restriction'): in sharedMailbox mode the engine's identity sends, and its last probe says
         restricted    the probe verified the scoped right FOR THE CURRENT SENDER (allowed as the sender, refused as the probe
                       mailbox, no tenant-wide Mail.Send)
         unrestricted  the probe found it NOT restricted (it could send as the probe mailbox, or holds the tenant-wide Mail.Send)
         unknown       any other result (pending, the sender is no mailbox, a probe that said nothing, a probe of another sender)
       checkedUtc = the probe's own time. SMTP / no mail (no sending identity), or no stored probe time = no item. #>
    param([AllowNull()]$Mail, [string]$Identity = $script:EpsUplinkMailSenderIdentity)
    if (-not $Mail -or "$($Mail.Mode)" -ne 'sharedMailbox') { return @() }
    $chk = $Mail.Check
    if (-not $chk) { return @() }
    $at = ConvertTo-EpsUplinkIso $chk.CheckedUtc
    if (-not $at) { return @() }
    $same = [string]::Equals("$($chk.Sender)".Trim(), "$($Mail.Sender)".Trim(), [StringComparison]::OrdinalIgnoreCase) -and "$($chk.Sender)".Trim()
    $r = if ("$($chk.State)" -eq 'verified' -and $same) { 'restricted' }
         elseif ("$($chk.State)" -eq 'failed' -and "$($chk.Detail)" -cmatch '^NOT restricted') { 'unrestricted' }
         else { 'unknown' }
    @([ordered]@{ identity = $Identity; restriction = $r; checkedUtc = $at })
}
function ConvertTo-EpsUplinkMailSenders {
    <# PURE. The items -> Mail.senders exactly as the contract takes it: [ { identity, restriction, checkedUtc } ], identity
       ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$ (no '@'), restriction restricted | unrestricted | unknown, checkedUtc ISO UTC (all
       required), identity unique case-insensitively, at most 10. As at Invardia, ONE bad item, a repeated identity or more than 10
       items = the whole list left out ($null); no item = $null too (absent, never an empty list). #>
    param([AllowNull()][object[]]$Items)
    $it = @($Items | Where-Object { $null -ne $_ })
    if (-not $it.Count -or $it.Count -gt $script:EpsUplinkMailSendersMax) { return $null }
    $seen = @{}; $out = [System.Collections.Generic.List[object]]::new()
    foreach ($x in $it) {
        $g = { param($n) if ($x -is [System.Collections.IDictionary]) { $x[$n] } else { $x.$n } }
        $id = "$(& $g 'identity')"; $rs = "$(& $g 'restriction')"; $at = ConvertTo-EpsUplinkIso (& $g 'checkedUtc')
        if ($id -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\z' -or $rs -cnotin $script:EpsUplinkMailSenderRestrictions -or -not $at) { return $null }
        if ($seen.ContainsKey($id.ToLowerInvariant())) { return $null }
        $seen[$id.ToLowerInvariant()] = $true
        $out.Add([ordered]@{ identity = $id; restriction = $rs; checkedUtc = $at })
    }
    , [object[]]@($out)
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
            # 2.1.145 (Invardia 2026-12-17): a job switched off is left out (Invardia's lastResult has no 'off') - never its last
            # real run's 'failed'; a run that still runs is said as it is
            if ($j.Off -and "$($j.Status)" -ne 'Running') { continue }
            # 2.1.151 JOB-NOWORK-1: a job with nothing to do (no rules) and no run in the last 24 h is left out too - its last run's
            # 'failed' of days ago says nothing about now, and would show the install as failing for nothing
            if ($j.NoWork -and "$($j.Status)" -ne 'Running') { $ls0 = $j.LastStart -as [datetime]; if (-not $ls0 -or $ls0 -lt $NowUtc.AddHours(-24)) { continue } }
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
            # SHARED-IMAGE-JOB-MERGE-1 (d) (2.1.123): + the shared image-update job's baseRepo / baseDigest on the entry of the same
            # digest (never replacing a value) and its imageUpdate* fields (Invardia's names; a value outside its shape = left out)
            $iux = ConvertFrom-EpsUplinkImageUpdate -Text "$($Facts.Update.ImageUpdate)" -NowUtc $NowUtc   # 2.1.149: an old state says its age
            # 2.1.131 HEARTBEAT-FIELDS v10: + commit (the image's OCI revision label, read by the update job) on the entry of that digest
            $rix = ConvertFrom-EpsUplinkRunningImages -Text "$($Facts.Update.RunningImages)" -Bases $(if ($iux) { $iux.Bases } else { @{} }) -Commits (ConvertFrom-EpsUplinkRunningCommits -Text "$($Facts.Update.RunningCommits)")
            if ($rix) { $o.Update.runningImages = @($rix) }
            if ($iux) { foreach ($k in @($iux.Fields.Keys)) { $o.Update[$k] = $iux.Fields[$k] } }
            # TELEMETRY-SAME-1 + IMAGE-PRUNE CONTRACT point 5 (2.1.92): the last clean-up's totals, Invardia's shape (as PIM / SI);
            # never pruned / not this shape = left out
            $ipx = ConvertFrom-EpsUplinkImagePrune -Text "$($Facts.Update.ImagePrune)"
            # 2.1.145 IMAGE-PRUNE CONTRACT point 5: the shared tool's clean-up (with swapUtc) when it is NEWER than the updater's own
            # record (as the tool's -ExistingPrune: the updater's own stays when it is as new or newer) - never two mixed
            $ipt = Select-EpsUplinkImagePrune -Own $ipx -Tool $(if ($iux) { $iux.ImagePrune })
            if ($ipt) { $o.Update.imagePrune = $ipt }
            # SEC-PATCH-PIPELINE-1 point 6 (owner: "will an attacker see the new or old image"): the revision read-back of
            # the last swap - Invardia's soft shape { single; activeRevisions; apps; readUtc }; never read = left out
            $rvx = ConvertFrom-EpsUplinkRevisions -Text "$($Facts.Update.Revisions)"
            if ($rvx) { $o.Update.revisions = $rvx }
            # 2.1.118 (Invardia 2026-12-10): pinned = held on purpose ('Install new versions' off, as the setup report's
            # update-pinned control) + the version it is held on; a setting that could not be read = left out
            $pn = ConvertTo-EpsUplinkUpdatePinned -Enabled $Facts.Update.Enabled -Installed "$($Facts.Update.Installed)"
            # sent while $script:EpsHeartbeatPinnedLive is on - ON since 2.1.119 (Invardia 1.0.1773 takes pinned / pinnedVersion in
            # its Update shape; before that an unknown key dropped the whole Update field there - Invardia 2026-12-10)
            if ($pn -and $script:EpsHeartbeatPinnedLive) { $o.Update.pinned = $pn.pinned; if ($pn.pinned) { $o.Update.pinnedVersion = $pn.pinnedVersion } }
            # 2.1.123: the support query job's state (present | waiting-grant | off, why) - only while the setting
            # Uplink.SupportQuery.Enabled is on (default ON since 2.1.126) AND the code gate $script:EpsHeartbeatSupportQueryLive is
            # on (ON since 2.1.126: HEARTBEAT-UPDATE-SUPPORTQUERY-1 live at Invardia 1.0.1826); not stored = left out
            if ($script:EpsHeartbeatSupportQueryLive -eq $true -and "$($Facts.Update.SupportQueryEnabled)".Trim() -eq 'true') { $sqj = ConvertTo-EpsUplinkSupportQuery -Text "$($Facts.Update.SupportQuery)" -Version "$(if ("$Version".Trim()) { $Version } else { $Facts.Update.Installed })" -NowUtc $NowUtc; if ($sqj) { $o.Update.supportQuery = $sqj } }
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
            # 2.1.123 HEARTBEAT-FIELDS v5: senders - ONE-SENDER-1 D per sending identity, from the stored probe (soft; none = left out)
            if ($script:EpsHeartbeatMailSendersLive) { $snd = ConvertTo-EpsUplinkMailSenders -Items @(Get-EpsUplinkMailSenderItems -Mail $Facts.Mail); if ($null -ne $snd) { $m.senders = $snd } }
            $o.Mail = $m
        }
        $layer = if ($Facts.SignIn) { Select-EpsUplinkEnum $Facts.SignIn.Layer 'SignInLayer' }
        if ($layer) {
            # 2.1.122 (Invardia heartbeatstate.ts SIGNIN_STATE_CONTRACT): exactly { layer, version } - Invardia dropped the whole
            # block while it carried a third key (accessTokenVersion, 2.1.115-2.1.121). The version: the front's image tag, or
            # Easy Auth's runtimeVersion ('~1'); never for 'none'; a value out of the contract's shape is left out, the layer kept
            $s = [ordered]@{ layer = $layer }
            if ($layer -in 'signin-front', 'easyauth' -and "$($Facts.SignIn.Version)" -cmatch '^~?[0-9A-Za-z][0-9A-Za-z.+-]{0,49}$') { $s.version = "$($Facts.SignIn.Version)" }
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
        $steps = @(ConvertTo-EpsUplinkSetupSteps -Steps @($Facts.SetupSteps))
        if ($steps.Count) { $o.SetupSteps = @($steps) }
        # DELIVERY-CONTRACT A: the install's addresses - kind + url only (Invardia refuses the WHOLE list on an unknown key)
        $eps = @(ConvertTo-EpsUplinkEndpoints -Endpoints @($Facts.Endpoints))
        if ($eps.Count) { $o.Endpoints = @($eps) }
        # 2.1.142 ENDPOINTS / HEARTBEAT-FIELDS v14: the install's own resource group beside its addresses (not a valid name = left out)
        if ($script:EpsHeartbeatResourceGroupLive) { $rgn = ConvertTo-EpsUplinkResourceGroup -Name "$($Facts.ResourceGroup)"; if ($rgn) { $o.ResourceGroup = $rgn } }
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
            # 2.1.142 TELEMETRY-SAME-1 (Pipeline: state, step, progress, ESTIMATED END - the shared Pipeline keys, SI's contract):
            # estimatedEndUtc + estimateConfidence of the run going now
            $est = Get-EpsUplinkPipelineEstimate -LongRun $lr -NowUtc $NowUtc
            if ($est) { $p.estimatedEndUtc = $est.estimatedEndUtc; $p.estimateConfidence = $est.estimateConfidence }
            $p.longRun = $l
            $o.Pipeline = $p
        }
        # 2.1.146 JOB-PROGRESS point 3: no work run goes, but a service job does (saved changes, the database setup, support access -
        # eps.ServiceRun): the Pipeline says running with that job as its step and its expected end; its runningSteps follow below. No
        # longRun: a service job is never judged a long or stuck run. EPS_UPLINK_RUNNING_STEPS=0/off leaves it out
        if (-not $o.Contains('Pipeline') -and -not $lr -and "$([Environment]::GetEnvironmentVariable('EPS_UPLINK_RUNNING_STEPS'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            $sr = @(@($Facts.RunningRows) | Where-Object { $_ -and "$($_.Job)" -in $script:EpsServiceRunJobs -and (ConvertTo-EpsUplinkIso $_.StartedAtUtc) })[0]
            if ($sr) {
                $su = ConvertTo-EpsUplinkIso $sr.StartedAtUtc
                $o.Pipeline = [ordered]@{ state = 'running'; step = (Get-EpsUplinkJobId "$($sr.Job)"); startedUtc = $su; stepSinceUtc = $su }
                $um = if ("$($sr.PrevMin)" -match '^\d+(\.\d+)?$') { [double]$sr.PrevMin } else { 0 }
                $est = Get-EpsUplinkPipelineEstimate -LongRun @{ usualKnown = ($um -gt 0); usualMin = [Math]::Max(1.0, $um); startedUtc = $sr.StartedAtUtc } -NowUtc $NowUtc
                if ($est) { $o.Pipeline.estimatedEndUtc = $est.estimatedEndUtc; $o.Pipeline.estimateConfidence = $est.estimateConfidence }
            }
            # the last heartbeat said "running" and nothing goes now: say idle once (Invardia keeps the last Pipeline it got)
            elseif ("$($Facts.PipelineWasRunning)" -eq '1') { $o.Pipeline = [ordered]@{ state = 'idle' } }
        }
        # 2.1.103 RUN-WATCHDOG-1 (Invardia 2026-12-06: "send ... Pipeline.nextStartUtc"): when the identity report - EPS's data
        # collection, the run LastRun carries - starts next on its schedule; with no run going the Pipeline is 'idle' with its
        # last end. Off / manual / unreadable = left out (never guessed). EPS_UPLINK_PIPELINE_NEXT=0/off = the rollback switch
        if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_PIPELINE_NEXT'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            $nx = ConvertTo-EpsUplinkIso $Facts.NextStartUtc
            if ($o.Contains('Pipeline') -and "$($o.Pipeline.state)" -eq 'running') { if ($nx) { $o.Pipeline.nextStartUtc = $nx } }
            elseif ($nx) {
                $p = [ordered]@{ state = 'idle' }
                $le = if ($Facts.LastRunRow) { ConvertTo-EpsUplinkIso $Facts.LastRunRow.EndedAtUtc }; if ($le) { $p.lastEndedUtc = $le }
                $p.nextStartUtc = $nx
                $o.Pipeline = $p
            }
        }
        # 2.1.104 PROGRESS-TICK-1 (framework UPDATE-SAFETY-1): every running run's step with the watchdog's last progress
        # (lastProgressUtc + its words) - Invardia's stall clock counts from it; only on a running Pipeline. EPS_UPLINK_RUNNING_STEPS=0/off = left out
        if ($o.Contains('Pipeline') -and "$($o.Pipeline.state)" -eq 'running' -and (Get-Command ConvertTo-EpsUplinkRunningSteps -ErrorAction SilentlyContinue) -and "$([Environment]::GetEnvironmentVariable('EPS_UPLINK_RUNNING_STEPS'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            $rsx = ConvertTo-EpsUplinkRunningSteps -Rows @($Facts.RunningRows) -NowUtc $NowUtc
            if ($rsx) { $o.Pipeline.runningSteps = @($rsx) }
        }
        # 2.1.104 HEARTBEAT-FIELDS ScopedDirectory (PEOPLE-SEARCH-1 store state, soft at Invardia); not read = left out
        if ($Facts.ScopedDirectory -is [System.Collections.IDictionary] -and "$([Environment]::GetEnvironmentVariable('EPS_UPLINK_SCOPED_DIRECTORY'))".Trim() -notmatch '^(?i)(0|off|false|no)$') { $o.ScopedDirectory = $Facts.ScopedDirectory }
        # DOCS-FRESH: docsVersion = what the shipped §0 names live (Get-EpsDocsVersion); left out when not a version
        if ("$($Facts.DocsVersion)" -match '^\d+\.\d+\.\d+(\.\d+)?$') { $o.docsVersion = "$($Facts.DocsVersion)" }
        # 2.1.116 FRAMEWORK-RELEASE-1 point 5: FrameworkRelease + SharedComponents (soft); not valid = left out; EPS_UPLINK_FRAMEWORK=0/off leaves both out
        if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_FRAMEWORK'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            if (Test-EpsFrameworkReleaseText -Text "$($Facts.FrameworkRelease)") { $o.FrameworkRelease = "$($Facts.FrameworkRelease)" }
            if ($Facts.SharedComponents -is [System.Collections.IDictionary] -and $Facts.SharedComponents.Count -ge 1 -and $Facts.SharedComponents.Count -le 10 -and
                -not @($Facts.SharedComponents.Keys | Where-Object { "$_" -cnotmatch '^[a-z][a-z0-9-]{1,49}$' -or "$($Facts.SharedComponents[$_])" -notmatch '^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$' }).Count) {
                $sc = [ordered]@{}; foreach ($k in @($Facts.SharedComponents.Keys | Sort-Object)) { $sc["$k"] = "$($Facts.SharedComponents[$k])" }
                $o.SharedComponents = $sc
            }
        }
        # WORKER-ACL-3/4: Worker { updateRolledBack, rolledBack[] { index, version, triedVersion, atUtc, reason code } } - a soft field: one of the newer fields, so a 422 naming it
        # leaves out only it; no worker = left out
        $wk = ConvertTo-EpsUplinkWorkerRollback -Rows @($Facts.Workers)
        if ($wk) { $o.Worker = $wk }
        # 2.1.76 TELEMETRY-SAME-1: every EPS heartbeat (soft at Invardia - a bad value drops the one block)
        $lrb = ConvertTo-EpsUplinkLastRun -Row $Facts.LastRunRow -StepRows @($Facts.LastRunStepRows); if ($lrb) { $o.LastRun = $lrb }
        # 2.1.110 LastRunByVersion: only when the facts carry its rows (read only with Uplink.LastRunByVersion.Enabled)
        if ($Facts.LastRunByVersionRows) { $lbv = ConvertTo-EpsUplinkLastRunByVersion -Rows @($Facts.LastRunByVersionRows) -NowUtc $NowUtc; if ($lbv) { $o.LastRunByVersion = $lbv } }
        $pub = ConvertTo-EpsUplinkPublished -Row $Facts.PublishedRow; if ($pub) { $o.Published = $pub }
        # 2.1.139 SIGNED-MODE-VISIBLE-1: the mode of signed requests that counts (a damaged stored value = the field left out)
        $srq = ConvertTo-EpsUplinkSignedRequests -Row $Facts.SignedRequestsRow; if ($srq) { $o.SignedRequests = $srq }
        # 2.1.130: NO Collections - Invardia refuses Collections from EPS (422) and option (a) was agreed: the identity report's
        # runs reach Invardia as LastRun / LastRunByVersion / Published only (the 2.1.92 block and its rollback
        # switch are gone)
        # 2.1.89 WEBAPP-ONDEMAND-1 point 4 (SIZING-TELEMETRY-1): the soft Sizing block on every heartbeat - now hourly, so
        # Invardia sees it well within its 24 h; a block over 12,000 bytes is never sent (Invardia drops it whole)
        if ($Facts.Sizing -is [System.Collections.IDictionary] -and $Facts.Sizing.PSBase.Count) {
            $szj = $Facts.Sizing | ConvertTo-Json -Depth 6 -Compress
            if ([Text.Encoding]::UTF8.GetByteCount($szj) -le 12000) { $o.Sizing = $Facts.Sizing }
        }
        # 2.1.108 WEBAPP-HEALTH-SIGNAL-1: the WebApp block as the update job last read it (soft at Invardia, which drops a
        # Community record's unread, like Sizing); not read in the last 6 h = left out; EPS_UPLINK_WEBAPP=0/off leaves it out
        if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_WEBAPP'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            $wab = ConvertFrom-EpsUplinkWebApp -Text "$($Facts.WebApp)" -NowUtc $NowUtc
            if ($wab) { $o.WebApp = $wab }
        }
        # 2.1.111 CUSTOMER-TRUST-LAYER-1: the TrustLayer block as the update job last read it (never the PEM; soft at Invardia, a
        # Community record's dropped unread); not read in the last 24 h = left out; EPS_UPLINK_TRUSTLAYER=0/off leaves it out
        if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_TRUSTLAYER'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            $tlb = ConvertFrom-EpsUplinkTrustLayer -Text "$($Facts.TrustLayer)" -NowUtc $NowUtc
            if ($tlb) { $o.TrustLayer = $tlb }
        }
        # 2.1.104 GUARD-1 / GUARD-STRICT pt 5 / RELEASE-CONTROL pt 4: built by Get-EpsUplinkGuardFacts (EPS-Guard.ps1) - GuardMode
        # always, ActiveGuards always when read ([] = none active), Wave only while the install runs a wave's version, ReleaseMode
        # only in the 24 h after an engine-changing release. EPS_UPLINK_GUARDS=0/off leaves all four out (the rollback switch)
        $gf = $Facts.GuardState
        if ($gf -is [System.Collections.IDictionary] -and "$([Environment]::GetEnvironmentVariable('EPS_UPLINK_GUARDS'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
            if ($gf.GuardMode -is [System.Collections.IDictionary] -and "$($gf.GuardMode.mode)" -in 'Normal', 'Strict') { $o.GuardMode = $gf.GuardMode }
            if ($null -ne $gf.ActiveGuards) { $o.ActiveGuards = [object[]]@($gf.ActiveGuards) }
            if ($gf.Wave -is [System.Collections.IDictionary]) { $o.Wave = $gf.Wave }
            if ($gf.ReleaseMode -is [System.Collections.IDictionary]) { $o.ReleaseMode = $gf.ReleaseMode }
        }
        # 2.1.119 RELEASE-CONTROL pt 3: ReleaseComponents - only while $script:EpsHeartbeatComponentsLive is on (off until
        # Invardia takes the field); states that could not be read = left out
        if ($script:EpsHeartbeatComponentsLive) { $rcs = ConvertTo-EpsUplinkReleaseComponents -Items $Facts.ReleaseComponents; if ($null -ne $rcs) { $o.ReleaseComponents = $rcs } }
        # 2.1.120 owner decision 1ae9f825: WorkerDrain - only while $script:EpsHeartbeatWorkerDrainLive is on (live at Invardia
        # since 2026-12-11, on from 2.1.122); not read = left out
        if ($script:EpsHeartbeatWorkerDrainLive) { $wdr = ConvertTo-EpsUplinkWorkerDrain -Views $Facts.WorkerDrain; if ($null -ne $wdr) { $o.WorkerDrain = $wdr } }
        # 2.1.122 HEARTBEAT-FIELDS v4: WorkerMetadataBlock - only while $script:EpsHeartbeatWorkerMetadataBlockLive is on; not read,
        # no worker or none reported yet = left out
        if ($script:EpsHeartbeatWorkerMetadataBlockLive) { $wmb = ConvertTo-EpsUplinkWorkerMetadataBlock -Rows $Facts.WorkerMetadataBlock; if ($null -ne $wmb) { $o.WorkerMetadataBlock = $wmb } }
        # 2.1.123 HEARTBEAT-FIELDS v5: Telemetry { enabled, changedUtc } - the install's own switch (Uplink.Enabled); never set /
        # not read = left out
        if ($script:EpsHeartbeatTelemetryLive) { $tel = ConvertTo-EpsUplinkTelemetry -Row $Facts.Telemetry; if ($null -ne $tel) { $o.Telemetry = $tel } }
        # 2.1.160 HEARTBEAT-FIELDS v17: not read = left out
        if ($script:EpsHeartbeatBackupLive) { $bk = ConvertTo-EpsUplinkBackup -Row $Facts.Backup; if ($null -ne $bk) { $o.Backup = $bk }; $sc = ConvertTo-EpsUplinkSettingsChanged -Row $Facts.SettingsChanged; if ($null -ne $sc) { $o.SettingsChanged = $sc } }
        # 2.1.76: identified PRO heartbeats only (Invardia: Community must not carry these two)
        if ("$($o.Edition)" -ne 'community') {
            $oc = ConvertTo-EpsUplinkOptionalComponents -Rows @($Facts.OptionalComponents)
            if ($oc) { $o.OptionalComponents = $oc }
            $lu = if ($Facts.LicenceUsage) { ConvertTo-EpsUplinkLicenceUsage -Usage $Facts.LicenceUsage.Usage -CountedUtc $(if ($Facts.LicenceUsage.CountedUtc -isnot [DBNull]) { $Facts.LicenceUsage.CountedUtc }) }
            if ($lu) { $o.LicenceUsage = $lu }
            # 2.1.103 ALERT-MAIL-1 point 4: the Alerts block (built by ConvertTo-EpsUplinkAlerts; a Community record's is
            # dropped unread at Invardia, so only on identified Pro / trial heartbeats); EPS_UPLINK_ALERTS=0/off leaves it out
            if ($Facts.Alerts -is [System.Collections.IDictionary] -and "$([Environment]::GetEnvironmentVariable('EPS_UPLINK_ALERTS'))".Trim() -notmatch '^(?i)(0|off|false|no)$') { $o.Alerts = $Facts.Alerts }            # 2.1.103 UPLINK-CAUSES: Capabilities + Licences (identified installs only; Invardia drops a Community record's unread)
            if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_CAPABILITIES'))".Trim() -notmatch '^(?i)(0|off|false|no)$') {
                $cl = if ($null -ne $Facts.Skus) { ConvertTo-EpsUplinkCapabilities -Skus @($Facts.Skus) }
                if ($cl) { $o.Capabilities = $cl.Capabilities; $o.Licences = $cl.Licences }
            }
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
    # 2.1.96 (owner 2026-12-06: "it must include perm on all ext in eps"): EVERY extension attribute a user tag type in EPS uses -
    # also one with no rules yet or switched off - so a new rule never waits for a second AD grant (before: only attributes an
    # enabled rule wrote; internal's extensionAttribute9 was missed). Device tags are written in Entra, never in AD.
    $attributes = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT t.Attribute FROM eps.TagType t WHERE t.ObjectType = 'User' AND t.Attribute LIKE 'extensionAttribute%'" | ForEach-Object { "$($_.Attribute)" } | Where-Object { $_ -match '^extensionAttribute([1-9]|1[0-5])$' } | Sort-Object)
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

$script:EpsUpdateUsualFloorMin = 30.0   # 2.1.102 UPDATE-USUAL-1: an update run's usual length, at least (minutes)

function Get-EpsUplinkPipelineEstimate {
    <# PURE. 2.1.142 TELEMETRY-SAME-1: the estimated end of the run going now, in the shared Pipeline keys (Invardia
       pipelineprogress.ts): estimatedEndUtc + estimateConfidence. The end = the run's start + its USUAL length (the median of
       the job's last finished runs, Get-EpsUplinkLongRun). Still ahead = 'known'; already passed = 'overdue' with the end
       "at least now" (Invardia reads overdue as "at least"). No usual length from finished runs (a first run), a run the
       engine already stopped, or no start = $null (left out, never a guess). #>
    param($LongRun, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $LongRun -or $LongRun.usualKnown -ne $true -or -not $LongRun.startedUtc) { return $null }
    $usual = [double]$LongRun.usualMin; if ($usual -le 0) { return $null }
    $st = [datetime]::SpecifyKind([datetime]$LongRun.startedUtc, 'Utc')
    $end = $st.AddMinutes($usual); $now = $NowUtc.ToUniversalTime()
    if ($end -gt $now) { return [ordered]@{ estimatedEndUtc = (ConvertTo-EpsUplinkIso $end); estimateConfidence = 'known' } }
    [ordered]@{ estimatedEndUtc = (ConvertTo-EpsUplinkIso $now); estimateConfidence = 'overdue' }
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
            # 2.1.102 UPDATE-USUAL-1 (Invardia 2026-12-07: four false "[Internal] RED ... running 12 min" mails): the Update job's
            # history is mostly 1-minute nightly CHECKS, but a run that INSTALLS a version takes 10-15 minutes - an update run's
            # usual length is at least $script:EpsUpdateUsualFloorMin, so a normal install is never "long" / "stuck" / "stalled"
            # by its length (a real hang is still caught: no progress for 60 min, the watchdog)
            if ("$($r.Job)" -eq 'Update') { $d = @(@($d | ForEach-Object { [Math]::Max($script:EpsUpdateUsualFloorMin, $_) }) + @(if (-not $d.Count) { $script:EpsUpdateUsualFloorMin }) | Sort-Object) }
            $usual = if ($d.Count) { [Math]::Max(1.0, $d[[int][Math]::Floor(($d.Count - 1) / 2)]) } else { 1.0 }
            $age = [Math]::Round(($NowUtc - [datetime]::SpecifyKind([datetime]$r.StartedAtUtc, 'Utc')).TotalMinutes, 1)
            $ratio = $age / $usual
            # 2.1.160: the minutes without progress as they are now (no progress row = since the start)
            $quietMin = if ($r.ProgressAtUtc -and $r.ProgressAtUtc -isnot [DBNull]) { [Math]::Max(0, [Math]::Round(($NowUtc - [datetime]::SpecifyKind([datetime]$r.ProgressAtUtc, 'Utc')).TotalMinutes, 1)) } else { $age }
            $noStall = "$($r.Mode)" -eq 'Undo' -or "$($r.Job)" -in $reportOnly
            $stalled = $hasVerdict -and -not $noStall -and (Get-EpsStallVerdict -StartedUtc $r.StartedAtUtc -ProgressAtUtc $r.ProgressAtUtc -Durations $d -NowUtc $NowUtc).Stalled
            $st = if ($stalled) { 'stalled' } elseif ($ratio -ge 4) { 'stuck' } elseif ($ratio -ge 2) { 'long' } else { 'ok' }
            # 2.1.142 TELEMETRY-SAME-1: usualKnown = the usual length comes from finished runs (no history = no estimated end)
            $c = @{ job = [string]$r.Job; startedUtc = [datetime]::SpecifyKind([datetime]$r.StartedAtUtc, 'Utc'); running = $true; silentMin = $quietMin; usualMin = [Math]::Round($usual, 1); ageMin = $age; ratio = $ratio; state = $st; newerWaiting = $false; action = 'none'; at = $NowUtc; usualKnown = [bool]$d.Count }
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
    # 2.1.122: Easy Auth's version = its platform.runtimeVersion when the config carries one (Invardia SIGNIN_STATE_CONTRACT, SI
    # #1654). A read that fails leaves its status in $script:EpsUplinkSignInReadFail (the heartbeat says it in ONE line)
    param([string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$WebApp = 'ca-eps-web')
    $script:EpsUplinkSignInReadFail = ''
    if (-not $SubscriptionId -or -not $ResourceGroup) { $script:EpsUplinkSignInReadFail = 'no subscription / resource group known'; return $null }
    $base = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$WebApp"
    try {
        $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" }
        $r = & $script:EpsHttp 'GET' "$base`?api-version=2025-01-01" $h $null
        if ($r.Status -ne 200) { $script:EpsUplinkSignInReadFail = "HTTP $([int]$r.Status)"; return $null }
        $app = $r.Body | ConvertFrom-Json -Depth 30
        $front = @($app.properties.template.containers | Where-Object { "$($_.name)" -eq 'signin-front' })[0]
        if ($front) { $tag = ("$($front.image)" -split ':')[-1]; return @{ Layer = 'signin-front'; Version = ($tag -split '-')[0] } }
        $a = & $script:EpsHttp 'GET' "$base/authConfigs/current?api-version=2025-01-01" $h $null
        if ($a.Status -eq 200) {
            $pl = ($a.Body | ConvertFrom-Json -Depth 20).properties.platform
            if ($pl.enabled -eq $true) { return @{ Layer = 'easyauth'; Version = $(if ("$($pl.runtimeVersion)".Trim()) { "$($pl.runtimeVersion)".Trim() } else { $null }) } }
        }
        if ($a.Status -in 200, 404) { return @{ Layer = 'none'; Version = $null } }
        $script:EpsUplinkSignInReadFail = "HTTP $([int]$a.Status) on its sign-in config"
        $null
    } catch { $script:EpsUplinkSignInReadFail = ConvertTo-EpsUplinkRedacted -Text ((("$($_.Exception.Message)") -split "`n")[0]) -Max 120; $null }
}

function Get-EpsUplinkSignIn {
    # OPEN-15 (§12.11g): the running web app through ARM (Get-EpsUplinkSignInLayer) when the engine may read it; else the
    # front version the install read back from the running app at its last deploy (eps.UplinkState 'signin.front').
    # -Query: { param($sql) <scalar> }. $null when neither is known (the field is left out, never guessed).
    # 2.1.122: nothing to send = $script:EpsUplinkSignInNote holds the ONE run-log line "SignIn not sent: could not read the web
    # app (<status>)" (Get-EpsUplinkHeartbeatFacts hands it on as SignInNote; the cycle logs it); '' when SignIn is sent
    param([scriptblock]$Query)
    $script:EpsUplinkSignInNote = ''
    $si = Get-EpsUplinkSignInLayer
    if ($si) { return $si }
    $fv = if ($Query) { try { & $Query "SELECT Value FROM eps.UplinkState WHERE Name = N'signin.front'" } catch { $null } }
    if ("$fv" -match '^[0-9A-Za-z.+]{1,50}$') { return @{ Layer = 'signin-front'; Version = "$fv" } }
    $script:EpsUplinkSignInNote = "SignIn not sent: could not read the web app ($(if ("$script:EpsUplinkSignInReadFail") { "$script:EpsUplinkSignInReadFail" } else { 'no answer' }))"
    $null
}

# ---- 2.1.89 WEBAPP-ONDEMAND-1 point 4 + SIZING-TELEMETRY-1 (Invardia packages/core/src/heartbeatstate.ts SIZING, the block
# shared by SI, PIM, EPS and ScheduleIT; owner via Invardia 2026-12-04 "make sure all solutions report it daily"): the soft
# Sizing block on every heartbeat - countedUtc, webAppAlwaysOn (the SETTING) and the web app item ca-eps-web (kind app) with
# its minReplicas (what RUNS) and its reserved cpu / memory. The engine reads the app with the Reader it holds on that ONE
# container app (OPEN-15) - no new right. Its jobs and the database are not read (no right on them): not in the block.
# ---- 2.1.130 HEARTBEAT-FIELDS v9 / WEBAPP-ONDEMAND-1 v3 point 9: where the 24x7 / on-demand choice came from + the idle proof
$script:EpsUplinkAlwaysOnSources = @('default', 'install', 'settings', 'support')
function Get-EpsUplinkAlwaysOnSource {
    <#
      PURE. Where Platform.WebAppAlwaysOn came from -> 'default' | 'install' | 'settings' | 'support', or $null (not known: left
      out, never guessed). -Row: the setting's row with what was written beside it (Value, UpdatedAtUtc, UpdatedBy, ChangeSource
      and ChangeActor = the eps.ConfigChange row of the same save, SetupHits = the setup audit rows of the same save); 'none' =
      no row; $null = not read.
        no row / an empty value ................................. default (the product's default: on demand)
        the save, its journal row or its actor names support ....... support (the Support app, with a yes)
        the save came from a setup (install / setup script audit) .. install (the -WebAppAlwaysOn install parameter)
        the save came from the GUI (eps.ConfigChange Source gui) .... settings (the settings page / Get Started)
    #>
    param($Row)
    if ($null -eq $Row) { return $null }
    if ("$Row" -eq 'none') { return 'default' }
    $g = { param($n) $v = if ($Row -is [System.Collections.IDictionary]) { $Row[$n] } else { $Row.$n }; if ($v -is [DBNull]) { $null } else { $v } }
    $val = "$(& $g 'Value')".Trim().ToLowerInvariant()
    if (-not $val) { return 'default' }
    if ($val -notin 'true', 'false') { return $null }
    $src = "$(& $g 'ChangeSource')".Trim(); $act = "$(& $g 'ChangeActor')".Trim(); $by = "$(& $g 'UpdatedBy')".Trim()
    # (a person's address such as support@contoso.com is NOT the Support app: only the journal's source or the app's own name)
    if ($src -eq 'support' -or "$act|$by" -match '(?i)invardia support|support app') { return 'support' }
    $hits = 0; [void][int]::TryParse("$(& $g 'SetupHits')", [ref]$hits)
    if ($hits -gt 0) { return 'install' }
    if ($src -in 'gui', 'import') { return 'settings' }
    if (-not $src -and $by -in 'setup script', 'the install') { return 'install' }
    $null
}

function Get-EpsUplinkIdleHours {
    <#
      PURE. Sizing.webAppIdleHours24h from the update job's stored reading (eps.UplinkState 'sizing.webAppIdle', JSON
      { state; idleHours; readUtc }) -> a whole 0..24, or $null (left out). The omission rules WIN over the repeat: only an 'ok'
      reading; under 26 h old; taken at least 24 h after the last change of Platform.WebAppAlwaysOn (-SettingChangedUtc) and
      after the install began (-InstallUtc) - a reading from before an install or a change is never repeated, and a failed
      read (stored as failed) stops the repeat. Never 0 for a read that failed.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Text, $SettingChangedUtc = $null, $InstallUtc = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Text".Trim()) { return $null }
    try { $s = "$Text" | ConvertFrom-Json } catch { return $null }
    if (-not $s -or "$($s.state)" -ne 'ok' -or "$($s.idleHours)" -notmatch '^\d{1,2}$' -or [int]"$($s.idleHours)" -gt 24) { return $null }
    $at = [datetime]::MinValue
    if (-not [datetime]::TryParse("$($s.readUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at)) { return $null }
    $age = ($NowUtc - $at).TotalHours
    if ($age -lt 0 -or $age -ge 26) { return $null }
    foreach ($c in @($SettingChangedUtc, $InstallUtc)) {
        if ($c -is [datetime] -and $at -lt [datetime]::SpecifyKind($c, 'Utc').AddHours(24)) { return $null }
    }
    [int]"$($s.idleHours)"
}

function ConvertTo-EpsUplinkSizing {
    <# PURE. -App: ca-eps-web as ARM answered ($null = not readable: no item); -AlwaysOn: the setting's text ('true' /
       'false'; anything else = not said). $null when there is nothing to say. Every value within Invardia's limits
       (name ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$, cpu <= 64, memory <= 512 GiB, minReplicas 0-30, sku "cpu/GiB"). #>
    # -Measured (2.1.104 SIZING-1 point 1): the update job's job / sql items ('sizing.facts') - only Invardia's keys are kept
    # 2.1.130 HEARTBEAT-FIELDS v9 (WEBAPP-ONDEMAND-1 v3 point 9): -AlwaysOnSource (Get-EpsUplinkAlwaysOnSource: default |
    # install | settings | support; anything else = left out) and -IdleHours (Get-EpsUplinkIdleHours: a whole 0..24; $null =
    # left out, never 0) - sent next to webAppAlwaysOn on every heartbeat that carries Sizing
    param($App, [AllowNull()][AllowEmptyString()][string]$AlwaysOn, [string]$Name = 'ca-eps-web', [datetime]$NowUtc = [datetime]::UtcNow, [object[]]$Measured = @(),
          [AllowNull()][AllowEmptyString()][string]$AlwaysOnSource = '', $IdleHours = $null)
    $o = [ordered]@{ countedUtc = (ConvertTo-EpsUplinkIso $NowUtc) }
    $ao = "$AlwaysOn".Trim().ToLowerInvariant()
    if ($ao -in 'true', 'false') { $o.webAppAlwaysOn = ($ao -eq 'true') }
    if ($o.Contains('webAppAlwaysOn') -and "$AlwaysOnSource" -cin $script:EpsUplinkAlwaysOnSources) { $o.webAppAlwaysOnSource = "$AlwaysOnSource" }
    if ($null -ne $IdleHours -and "$IdleHours" -match '^\d{1,2}$' -and [int]"$IdleHours" -le 24) { $o.webAppIdleHours24h = [int]"$IdleHours" }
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
    $items2 = @(ConvertTo-EpsUplinkSizingItems -Items @($Measured) -Max (20 - $items.Count))
    foreach ($x in $items2) { $items.Add($x) }
    if (-not $o.Contains('webAppAlwaysOn') -and -not $items.Count) { return $null }
    $o.items = @($items)
    $o
}

function ConvertTo-EpsUplinkSizingItems {
    <# PURE. 2.1.104 SIZING-1: the measured job / sql items cut to Invardia's closed Sizing shape (heartbeatstate.ts sizingItem):
       name / kind / reservedCpu / reservedMemGi / sku / peakCpu7d / peakMemGi7d / overridePinned / autoRaises (<= 3, app and
       job only) and, on sql items only, dtuAvgPct7d / dtuP95Pct7d / dtuMaxPct7d / cpuAvgPct7d / cpuMaxPct7d. A bad item is
       dropped alone; at most -Max items. #>
    param([object[]]$Items = @(), [int]$Max = 20)
    $out = [System.Collections.Generic.List[object]]::new()
    $num = { param($v, [double]$hi) $d = 0.0; if ($null -ne $v -and [double]::TryParse("$v", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d) -and $d -ge 0 -and $d -le $hi) { [math]::Round($d, 3) } else { $null } }
    $size = '^(\d{1,2}(\.\d{1,3})?/\d{1,3}(\.\d{1,3})?|[A-Za-z][A-Za-z0-9_]{0,19})$'
    foreach ($x in @($Items)) {
        if ($out.Count -ge $Max) { break }
        if (-not $x -or "$($x.name)" -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$' -or "$($x.kind)" -notin 'job', 'sql', 'app') { continue }
        $it = [ordered]@{ name = "$($x.name)"; kind = "$($x.kind)" }
        foreach ($k in 'reservedCpu', 'peakCpu7d') { $v = & $num $x.$k 64; if ($null -ne $v) { $it[$k] = $v } }
        foreach ($k in 'reservedMemGi', 'peakMemGi7d') { $v = & $num $x.$k 512; if ($null -ne $v) { $it[$k] = $v } }
        if ("$($x.sku)" -match $size) { $it.sku = "$($x.sku)" }
        if ($it.kind -eq 'sql') { foreach ($k in 'dtuAvgPct7d', 'dtuP95Pct7d', 'dtuMaxPct7d', 'cpuAvgPct7d', 'cpuMaxPct7d') { $v = & $num $x.$k 100; if ($null -ne $v) { $it[$k] = $v } } }
        else {
            $ar = @(@($x.autoRaises) | Where-Object { $_ -and "$($_.from)" -match $size -and "$($_.to)" -match $size -and "$($_.reason)" -in 'oom-restart', 'cpu-sustained', 'other' -and "$($_.atUtc)" } | Select-Object -Last 3 | ForEach-Object { [ordered]@{ atUtc = "$($_.atUtc)"; from = "$($_.from)"; to = "$($_.to)"; reason = "$($_.reason)" } })
            if ($ar.Count) { $it.autoRaises = @($ar) }
        }
        if ($null -ne $x.overridePinned) { $it.overridePinned = [bool]$x.overridePinned }
        $out.Add($it)
    }
    $out.ToArray()   # (each item on the pipeline: callers wrap it in @())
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
            $r = & $script:EpsHttp 'GET' "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$WebApp`?api-version=2025-01-01" $h $null
            if ([int]$r.Status -eq 200) { $app = $r.Body | ConvertFrom-Json -Depth 30 }
        } catch { $app = $null }
    }
    # SIZING-1 point 1 (2.1.104): the jobs and the database as the UPDATE job measured them (eps.UplinkState 'sizing.facts',
    # written by its updater identity - the engine holds no right on them); older than 48 h = left out, never guessed
    $extra = @()
    try {
        $sf = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'sizing.facts'")"
        if ($sf.Trim()) { $so = $sf | ConvertFrom-Json; $at = [datetime]::MinValue; if ([datetime]::TryParse("$($so.countedUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$at) -and ($NowUtc - $at).TotalHours -le 48) { $extra = @($so.items) } }
    } catch { $extra = @() }
    # 2.1.130 HEARTBEAT-FIELDS v9: the source of the choice (the setting's row + the journal / setup audit row of the SAME save,
    # within 2 minutes of it) and the update job's idle reading; each read on its own - a failed read leaves that key out
    $srcRow = try {
        $sr = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT s.Value, s.UpdatedAtUtc, s.UpdatedBy,
  (SELECT TOP (1) c.Source FROM eps.ConfigChange c WHERE c.Entity = N'Setting' AND c.EntityKey = s.Name AND c.AtUtc BETWEEN DATEADD(SECOND, -120, s.UpdatedAtUtc) AND DATEADD(SECOND, 120, s.UpdatedAtUtc) ORDER BY c.AtUtc DESC) AS ChangeSource,
  (SELECT TOP (1) c.Actor FROM eps.ConfigChange c WHERE c.Entity = N'Setting' AND c.EntityKey = s.Name AND c.AtUtc BETWEEN DATEADD(SECOND, -120, s.UpdatedAtUtc) AND DATEADD(SECOND, 120, s.UpdatedAtUtc) ORDER BY c.AtUtc DESC) AS ChangeActor,
  (SELECT COUNT(*) FROM eps.AuditEvent a WHERE a.TsUtc BETWEEN DATEADD(SECOND, -120, s.UpdatedAtUtc) AND DATEADD(SECOND, 120, s.UpdatedAtUtc) AND a.Action = N'setting.change' AND a.ActorSource = N'setup' AND a.Target LIKE N'Setting|%Platform.WebAppAlwaysOn%') AS SetupHits
FROM eps.Setting s WHERE s.Name = N'Platform.WebAppAlwaysOn'
"@)
        if ($sr.Count) { $sr[0] } else { 'none' }
    } catch { $null }
    $chgUtc = if ($srcRow -and "$srcRow" -ne 'none' -and $srcRow.UpdatedAtUtc -is [datetime]) { $srcRow.UpdatedAtUtc } else { $null }
    $idle = $null
    try {
        $insUtc = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MIN(TsUtc) FROM eps.AuditEvent'
        $idT = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'sizing.webAppIdle'")"
        # a setting row that could not be read = no idle reading (the change rule cannot be checked)
        if ($null -ne $srcRow) { $idle = Get-EpsUplinkIdleHours -Text $idT -SettingChangedUtc $chgUtc -InstallUtc $(if ($insUtc -is [datetime]) { $insUtc }) -NowUtc $NowUtc }
    } catch { $idle = $null }
    try { ConvertTo-EpsUplinkSizing -App $app -AlwaysOn $ao -Name $WebApp -NowUtc $NowUtc -Measured $extra -AlwaysOnSource "$(Get-EpsUplinkAlwaysOnSource -Row $srcRow)" -IdleHours $idle } catch { $null }
}

function Get-EpsUplinkJobsNoWork {
    <# PURE. 2.1.151 JOB-NOWORK-1: the jobs that have nothing to do - UserTagging with no user tagging rule switched on, DeviceTagging
       with no device tagging rule switched on. A count that could not be read ($null) marks nothing. #>
    param($UserRules, $DeviceRules)
    $n = { param($v) $null -ne $v -and $v -isnot [DBNull] -and "$v" -match '^\d+$' -and [int64]"$v" -eq 0 }
    @($(if (& $n $UserRules) { 'UserTagging' }), $(if (& $n $DeviceRules) { 'DeviceTagging' }) | Where-Object { $_ })
}

function Get-EpsUplinkJobsOff {
    <# 2.1.145 (Invardia 2026-12-17): the jobs switched off at this install - the Jobs page switch (eps.JobSchedule.Enabled = 0)
       or the feature's own switch <Job>.Enabled (as the scheduler reads it, with the job's default). 'Update' is never off here:
       Update.Enabled only holds new versions back, the job still runs. Nor is an AlwaysOn job (Config, Wake): the scheduler starts
       it before it looks at any switch. Never throws; a read that fails = @() (nothing left out). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Job, Enabled FROM eps.JobSchedule')
        $def = @{}; $always = @{}; if (Get-Command Get-EpsDefaultJobSchedule -ErrorAction SilentlyContinue) { foreach ($d in @(Get-EpsDefaultJobSchedule)) { $def["$($d.Job)"] = [bool]$d.EnabledDefault; $always["$($d.Job)"] = [bool]$d.AlwaysOn } }
        @(foreach ($r in $rows) {
            $jn = "$($r.Job)"
            if (-not $jn -or $jn -in 'Update', 'TargetingSwitch' -or $always[$jn]) { continue }
            if ($r.Enabled -isnot [DBNull] -and -not [bool]$r.Enabled) { $jn; continue }
            if (-not $def.ContainsKey($jn)) { continue }   # a row the product does not schedule (a marker row): only its own switch counts
            $v = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "$jn.Enabled" -Default $(if ($def[$jn]) { 'true' } else { 'false' }))".Trim() } catch { 'true' }
            if ($v -ne 'true') { $jn }
        })
    } catch { @() }
}

function Get-EpsUplinkHeartbeatFacts {
    # What the heartbeat says, read from the product's own database (and the running web app). Each part on its own:
    # a part that cannot be read is left out, never guessed.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version)
    $q = { param($sql) try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $sql } catch { $null } }
    # 2.1.142 ASSET-COUNTS + TELEMETRY-SAME-1 (the same meaning in every product): from the SAME row of the last whole-tenant user
    # tagging run (no new scan) - usersTotal = every user object it read (guests and disabled ones included), users = the ENABLED
    # MEMBER users of that read, guests = the guest users of it (SummaryJson.AssetCounts, written by the run from the same read).
    # A run from before 2.1.142 has no AssetCounts: users / guests are left out (never the old meaning, never 0)
    $uRun = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) Objects, TRY_CONVERT(BIGINT, JSON_VALUE(SummaryJson, '`$.AssetCounts.users')) AS Members, TRY_CONVERT(BIGINT, JSON_VALUE(SummaryJson, '`$.AssetCounts.guests')) AS Guests FROM eps.Run WHERE Job = 'UserTagging' AND Scope IS NULL AND Status IN ('Succeeded', 'PartlyFailed', 'Held') ORDER BY StartedAtUtc DESC")[0] } catch { $null }
    $usersTotal = if ($uRun) { $uRun.Objects }; $users = if ($uRun) { $uRun.Members }; $guests = if ($uRun) { $uRun.Guests }
    $devices = & $q "SELECT TOP (1) Objects FROM eps.Run WHERE Job = 'DeviceTagging' AND Scope IS NULL AND Status IN ('Succeeded', 'PartlyFailed', 'Held') ORDER BY StartedAtUtc DESC"
    $ur = & $q 'SELECT COUNT(*) FROM eps.UserTagRule WHERE Enabled = 1'
    $dr = & $q 'SELECT COUNT(*) FROM eps.DeviceTagRule WHERE Enabled = 1'
    # the order is the priority (at most 40 keys)
    $counts = [ordered]@{
        users = $users; usersTotal = $usersTotal; guests = $guests; devices = $devices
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
        # 2.1.145 (Invardia 2026-12-17): a job the customer switched OFF (its Jobs page switch, or its feature in Settings, e.g. user
        # tagging off) is marked Off - the heartbeat leaves it out, never its last real run's 'failed'. A read that fails marks nothing
        $offJobs = @(Get-EpsUplinkJobsOff -ConnectionString $ConnectionString)
        foreach ($j in $jobs) { if ($offJobs -contains "$($j.Job)") { $j.Off = $true } }
        # 2.1.151 JOB-NOWORK-1: a tagging job with no rule switched on has nothing to do (the heartbeat leaves it out after 24 h without a run)
        $noWork = @(Get-EpsUplinkJobsNoWork -UserRules $ur -DeviceRules $dr)
        foreach ($j in $jobs) { if ($noWork -contains "$($j.Job)") { $j.NoWork = $true } }
    } catch { }
    $mailMode = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Mail.Mode' -Default 'none')" } catch { $null }
    # 2.1.74: the last send of ANY mail (Save-EpsMailOutcome), else - an install before 2.1.74's first send - the last alert
    $lastMail = & $q "SELECT MAX(t) FROM (SELECT MAX(AlertedAtUtc) AS t FROM eps.TamperEvent UNION ALL SELECT MAX(AlertedAtUtc) FROM eps.CaFinding UNION ALL SELECT TRY_CONVERT(DATETIME2, Value, 127) FROM eps.UplinkState WHERE Name = N'mail.lastSent') x"
    $lastFail = try { $j = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'mail.lastFailed'")"; if ($j) { $j | ConvertFrom-Json } } catch { $null }
    @{
        Counts = $counts
        DocsVersion = (Get-EpsDocsVersion)
        FrameworkRelease = (Get-EpsFrameworkRelease)   # 2.1.116 FRAMEWORK-RELEASE-1 point 5
        SharedComponents = (Get-EpsSharedComponents)
        EnvironmentName = (Get-EpsEnvironmentName -ConnectionString $ConnectionString)
        Jobs = @($jobs)
        # UPD-HOLD: the last update run's give-up line ("... waited 45 min for running jobs ..., retries next night"), only
        # while it is the LATEST update run and under 26 h old - so it shows in Invardia's fleet view, never fails silently
        # UPD-07 (2.1.2): the updater's LAST run (time + outcome) - the alignment check "the updater reaches every install"
        Update = @{ Installed = $Version; LastRun = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) Status, Applied, EndedAtUtc, HeldReason FROM eps.Run WHERE Job = N'Update' AND Status <> N'Running' AND EndedAtUtc IS NOT NULL AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY StartedAtUtc DESC")[0] } catch { $null }); Waited = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) CASE WHEN HeldReason LIKE N'%waited % min for running jobs%' AND StartedAtUtc > DATEADD(HOUR, -26, SYSUTCDATETIME()) THEN HeldReason END AS Text, EndedAtUtc AS AtUtc FROM eps.Run WHERE Job = N'Update' AND Status <> N'Running' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY StartedAtUtc DESC")[0] } catch { $null }); RunningImages = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.runningImages'")" } catch { '' }); RunningCommits = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.runningCommits'")" } catch { '' }); ImageUpdate = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.imageUpdate'")" } catch { '' }); ImagePrune = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.imagePrune'")" } catch { '' }); Revisions =$(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.revisions'")" } catch { '' })
                   # RING-AUTHORITY-1 (2.1.83): the ring the update job last took its update from + where it came from
                   RingCheck = $(try { "$(& $q "SELECT Value FROM eps.Setting WHERE Name = N'update-head-check'")" } catch { '' })
                   # 2.1.123: the support query job's state as the update job stored it (Save-EpsSupportQueryJobState)
                   SupportQuery = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.supportQuery'")" } catch { '' })
                   SupportQueryEnabled = $(try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.SupportQuery.Enabled' -Default 'true')".Trim() } catch { 'false' })
                   # 2.1.118 (Invardia 2026-12-10): held on purpose = 'Install new versions' (Update.Enabled) off - the same
                   # read as the setup report's update-pinned control; a failed read = $null (left out, never guessed)
                   Enabled = $(try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Update.Enabled' -Default 'true')".Trim() } catch { $null }) }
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
        SignInNote = "$script:EpsUplinkSignInNote"   # 2.1.122: the one line when SignIn is not sent (the cycle logs it)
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
        Endpoints = @(Get-EpsUplinkOwnEndpoints)
        ResourceGroup = "$env:EPS_RESOURCE_GROUP"   # 2.1.142 ENDPOINTS: the install's own resource group (set by the install on every job)
        LongRun = (Get-EpsUplinkLongRun -ConnectionString $ConnectionString)
        # 2.1.104 PROGRESS-TICK-1 + HEARTBEAT-FIELDS ScopedDirectory (EPS-UplinkKinds.ps1; not loaded = left out)
        # 2.1.142 JOB-PROGRESS point 3: + the service jobs running now (eps.ServiceRun - Config, DbInit, SupportAccess), same shape
        RunningRows = $(if (Get-Command Get-EpsUplinkRunningRows -ErrorAction SilentlyContinue) { @(Get-EpsUplinkRunningRows -ConnectionString $ConnectionString) + @(Get-EpsUplinkServiceRunRows -ConnectionString $ConnectionString) })
        PipelineWasRunning = $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'pipeline.running'")" } catch { '' })   # 2.1.146: did the last heartbeat say a run goes
        ScopedDirectory = $(if (Get-Command Get-EpsUplinkScopedDirectory -ErrorAction SilentlyContinue) { Get-EpsUplinkScopedDirectory -ConnectionString $ConnectionString })
        # 2.1.108 WEBAPP-HEALTH-SIGNAL-1: the web app's restarts as the update job last read them (its own read right)
        # (2.1.108 review: or the support link's own ARM read of the replicas on this run, whichever was read last)
        WebApp = (Select-EpsUplinkWebAppText -Stored $(try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'webapp.health'")" } catch { '' }) -Arm $(if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_WEBAPP'))".Trim() -notmatch '^(?i)(0|off|false|no)$') { Update-EpsUplinkWebAppArm -ConnectionString $ConnectionString } else { '' }))
        # 2.1.111 CUSTOMER-TRUST-LAYER-1: the customer trust layer (never the PEM) - the update job's read, refreshed hourly here from
        # this job's own mount (Update-EpsUplinkTrustLayer)
        TrustLayer = $(try { Update-EpsUplinkTrustLayer -ConnectionString $ConnectionString } catch { '' })
        # 2.1.103 RUN-WATCHDOG-1: the identity report's next scheduled start (the Jobs page's own Next run: its schedule row, on,
        # in the install's time zone); off / manual / unreadable = $null
        NextStartUtc = $(try {
            $js = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) Schedule, Enabled, LastStartedUtc FROM eps.JobSchedule WHERE Job = N'IdentityReport'")[0]
            if ($js -and [bool]$js.Enabled -and (Get-Command Get-EpsNextRunUtc -ErrorAction SilentlyContinue)) {
                $tzn = if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.TimeZone' -Default 'UTC')" } else { 'UTC' }
                Get-EpsNextRunUtc -Schedule "$($js.Schedule)" -NowUtc ([datetime]::UtcNow) -LastStartedUtc $(if ($js.LastStartedUtc -and $js.LastStartedUtc -isnot [DBNull]) { [datetime]$js.LastStartedUtc }) -TimeZone $tzn
            } } catch { $null })
        # 2.1.103 UPLINK-CAUSES: the tenant's licences (Graph subscribedSkus, the engine's Organization.Read.All); a failed read =
        # $null (Capabilities / Licences left out, never guessed)
        Skus = $(if (Get-Command Invoke-EpsGraph -ErrorAction SilentlyContinue) { try { , @(Invoke-EpsGraph -Path 'subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans' -All) } catch { $null } })
        # 2.1.103 ALERT-MAIL-1 point 4: the open alerts as the app and the mails see them (Get-EpsReportMailAlerts), the alert
        # subscriptions' levels and what they mailed, and the last heartbeat's track (eps.UplinkState alerts.track, kept here)
        Alerts = $(try {
            $alertsFailed = [ordered]@{}   # 2.1.138 ALERTS-READ-1: every source that was not read, with why
            $al = if (Get-Command Get-EpsReportMailAlerts -ErrorAction SilentlyContinue) { @(Get-EpsReportMailAlerts -ConnectionString $ConnectionString -Failed $alertsFailed -PerJob) } else { @(Get-EpsUplinkAlerts -ConnectionString $ConnectionString -Failed $alertsFailed) }
            $subs = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Kind, AlertLevel, State FROM eps.ReportMail WHERE Enabled = 1 AND Kind = N'alerts'" } catch { $alertsFailed['alert subscriptions'] = (("$($_.Exception.Message)") -split "`n")[0]; @() })
            $mailed = @(foreach ($s in $subs) { try { $h = "$($s.State)" | ConvertFrom-Json -AsHashtable; if ($h -is [System.Collections.IDictionary]) { @($h.Keys) } } catch { } })
            $trk = try { $tt = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'alerts.track'")"; if ($tt.Trim()) { $tt | ConvertFrom-Json -AsHashtable } else { @{} } } catch { $alertsFailed['what the last heartbeat sent'] = (("$($_.Exception.Message)") -split "`n")[0]; @{} }
            if ($trk -isnot [System.Collections.IDictionary]) { $trk = @{} }
            $ax = ConvertTo-EpsUplinkAlerts -Open $al -Track $trk -Mailed $mailed -Level (Get-EpsUplinkAlertLevel -Rows $subs -InstallLevel $(if (Get-Command Get-EpsInstallAlertLevel -ErrorAction SilentlyContinue) { Get-EpsInstallAlertLevel -ConnectionString $ConnectionString })) -Failed @($alertsFailed.Keys)
            # a track that could not be read is never written over (its first times and counts would be lost)
            if (-not $alertsFailed.Contains('what the last heartbeat sent')) { try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'alerts.track' -Value ($ax.Track | ConvertTo-Json -Depth 5 -Compress) } catch { } }
            $ax.Block } catch { $null })
        AlertsFailed = $alertsFailed   # 2.1.138: for the run log only - never sent
        # 2.1.76 TELEMETRY-SAME-1: the identity report's last finished run and its newest complete one
        LastRunRow = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) r.RunId, r.StartedAtUtc, r.EndedAtUtc, r.Status, r.HeldReason, CASE WHEN EXISTS (SELECT 1 FROM eps.JobRequest q WHERE q.RunId = r.RunId) THEN 1 ELSE 0 END AS Manual, CASE WHEN ISJSON(r.SummaryJson) = 1 THEN JSON_VALUE(r.SummaryJson, '$.Version') END AS Version FROM eps.Run r WHERE r.Job = N'IdentityReport' AND r.Status <> N'Running' AND r.EndedAtUtc IS NOT NULL ORDER BY r.StartedAtUtc DESC")[0] } catch { $null })
        # 2.1.142 PERF-REGRESS-1 point 1: the step jobs' newest runs on that run's version (more steps of LastRun); a failed read = none
        LastRunStepRows = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsUplinkLastRunStepSql) } catch { @() })
        # 2.1.110 LastRunByVersion (behind Uplink.LastRunByVersion.Enabled, default ON since 2.1.123 - Invardia's field is live): the identity
        # report's finished runs of the last 24 h, as LastRunRow; off or a failed read = $null (the field is left out)
        LastRunByVersionRows = $(try { if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.LastRunByVersion.Enabled' -Default 'true')" -eq 'true') { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (50) r.RunId, r.StartedAtUtc, r.EndedAtUtc, r.Status, r.HeldReason, CASE WHEN EXISTS (SELECT 1 FROM eps.JobRequest q WHERE q.RunId = r.RunId) THEN 1 ELSE 0 END AS Manual, CASE WHEN ISJSON(r.SummaryJson) = 1 THEN JSON_VALUE(r.SummaryJson, '$.Version') END AS Version FROM eps.Run r WHERE r.Job = N'IdentityReport' AND r.Status <> N'Running' AND r.EndedAtUtc IS NOT NULL AND r.EndedAtUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME()) ORDER BY r.StartedAtUtc DESC") } else { $null } } catch { $null })
        SignedRequestsRow = $(try { Get-EpsUplinkSignedRequestsRow -ConnectionString $ConnectionString } catch { $null })   # 2.1.139 SIGNED-MODE-VISIBLE-1
        PublishedRow = $(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) StartedAtUtc, EndedAtUtc FROM eps.Run WHERE Job = N'IdentityReport' AND Status = N'Succeeded' AND EndedAtUtc IS NOT NULL ORDER BY StartedAtUtc DESC")[0] } catch { $null })
        # 2.1.89 WEBAPP-ONDEMAND-1 point 4: the shared Sizing block (the setting + what ca-eps-web runs)
        Sizing = (Get-EpsUplinkSizing -ConnectionString $ConnectionString)
        # 2.1.104 GUARD-1 / GUARD-STRICT / RELEASE-CONTROL: the guards active now, the guard mode (the engine hash synced first),
        # the wave and the release mode (EPS-Guard.ps1); unreadable = left out
        GuardState = $(if (Get-Command Get-EpsUplinkGuardFacts -ErrorAction SilentlyContinue) { try { Get-EpsUplinkGuardFacts -ConnectionString $ConnectionString -Version $Version } catch { $null } })
        # 2.1.119 RELEASE-CONTROL pt 3: Testing / Stable per component - read only while the field is switched on; unreadable = $null
        ReleaseComponents = $(if ($script:EpsHeartbeatComponentsLive -and (Get-Command Get-EpsComponentStates -ErrorAction SilentlyContinue)) { try { , [object[]]@(Get-EpsComponentStates -ConnectionString $ConnectionString) } catch { $null } })
        # 2.1.120 owner decision 1ae9f825: each hybrid worker's drain state (EPS-WorkerPage.ps1) - read only while the field is
        # switched on; unreadable = $null (the field is left out)
        WorkerDrain = $(if ($script:EpsHeartbeatWorkerDrainLive -and (Get-Command Get-EpsWorkerDrainViews -ErrorAction SilentlyContinue)) { try { Get-EpsWorkerDrainViews -ConnectionString $ConnectionString } catch { $null } })
        # 2.1.122 HEARTBEAT-FIELDS v4: each hybrid worker's metadata-service block from the same table (eps.WorkerHeartbeat, the
        # columns the worker's hourly update writes) - read only while the field is switched on; unreadable = $null (left out)
        WorkerMetadataBlock = $(if ($script:EpsHeartbeatWorkerMetadataBlockLive) { try { , [object[]]@(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT WorkerName, MetadataBlock, MetadataBlockReason, MetadataBlockAtUtc FROM eps.WorkerHeartbeat ORDER BY WorkerName') } catch { $null } })
        # 2.1.123 HEARTBEAT-FIELDS v5: the install's own telemetry switch (the Uplink.Enabled row and when it last changed) - read
        # only while the field is switched on; no row / unreadable = $null (left out)
        Telemetry = $(if ($script:EpsHeartbeatTelemetryLive) { try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) Value, UpdatedAtUtc FROM (SELECT Value, UpdatedAtUtc, 0 AS o FROM eps.Setting WHERE Name = N'Uplink.Enabled' UNION ALL SELECT N'true', MIN(AppliedAtUtc), 1 FROM eps.SchemaVersion) x WHERE UpdatedAtUtc IS NOT NULL ORDER BY o")[0] } catch { $null } })   # 2.1.160 (audit E7): never set = on since the install
        Backup = $(if ($script:EpsHeartbeatBackupLive) { try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT (SELECT TOP (1) Status FROM eps.Run WHERE Job = N'Backup' AND EndedAtUtc IS NOT NULL AND Status <> N'Running' ORDER BY EndedAtUtc DESC) AS LastStatus, (SELECT MAX(StartedAtUtc) FROM eps.Run WHERE Job = N'Backup') AS LastTriedUtc, (SELECT MAX(EndedAtUtc) FROM eps.Run WHERE Job = N'Backup' AND Status = N'Succeeded') AS LastGoodUtc")[0] } catch { $null } })
        SettingsChanged = $(if ($script:EpsHeartbeatBackupLive) { try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT COUNT(CASE WHEN AtUtc > DATEADD(HOUR, -24, SYSUTCDATETIME()) THEN 1 END) AS N, MAX(AtUtc) AS LastUtc FROM eps.ConfigChange WHERE Entity = N'Setting'")[0] } catch { $null } })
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
            # 2.1.99 JOBS-GRANT-REPORT-1: the work jobs' state as the update job last wrote it (health.jobs-converge) -> jobs-grant
            $jcs = try { $jt = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'health.jobs-converge'")"; if ($jt.Trim()) { $jt | ConvertFrom-Json } } catch { $null }
            # 2.1.119 (PRIVATE-SUPPORT-READ-1 v2): the support query's proof, as the database setup job recorded it -> the retired identity (info)
            $sqp = try { "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'supportquery.proven'")" } catch { '' }
            # 2.1.120 (owner decision d9d532f5): who reads the update job's own queue, as the update job last wrote it -> update-queue-reader
            $uqr = try { $ut = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.queueRead'")"; if ($ut.Trim()) { $ut | ConvertFrom-Json } } catch { $null }
            # 2.1.122 (PRIVATE-SUPPORT-READ-1 v3 point 13): the support query identity's registration, as the update job last wrote it
            $sqi = try { $sqiT = "$(& $q "SELECT Value FROM eps.UplinkState WHERE Name = N'supportquery.identity'")"; if ($sqiT.Trim()) { $sqiT | ConvertFrom-Json } } catch { $null }
            @(Get-EpsSetupSteps -Rights (Get-EpsEngineRightsState) -MailMode $mailMode -ExchangeNeed $xn -DbJob $dbj -UpdateRun $upd -GraphWriteNeed $gwn -AdDelegation $adCheck -KeyVault $kvs -LiveRights $lrs -JobsConverge $jcs -SupportQueryProven $sqp -SupportQueryIdentity $sqi -PerChangeKept @(if (Get-Command Get-EpsTgtPerChangeKept -ErrorAction SilentlyContinue) { Get-EpsTgtPerChangeKept -ConnectionString $ConnectionString }) -UpdateQueueRead $uqr) } catch { @() } })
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

# ---------------------------------------------------------------------------------------------------- throttling (2.1.103)
# THROTTLE-IS-NORMAL (owner 2026-10-10: "it is not to alert me about, except if you cannot handle it, but this is normal"):
# ONE rule for every job - a run that FAILED only because Microsoft throttled it (429), or because a Microsoft service did not answer
# (5xx, a timeout), is amber ("it retries automatically"), never failed, never a repeat-failure alert or fix request. ONE alert only
# (v2, 2026-12-15, 2.1.138: the words are true - "Microsoft throttled this run" only for a 429 / rate limit; "a Microsoft service did not
# answer" for the rest; Entra Policy Suite's OWN database or storage timing out is a FAILURE with its real text, its mail as
# ALERT-QUIET-1 - Get-EpsServiceFaultKind in EPS-SqlStore.ps1 is the one rule of which is which). The alert comes
# when the product cannot handle it: the same job has not completed for Mail.ThrottleStuckHours (default 6) because of it -
# the mail says the job is STUCK, not failed; the next completed run clears it.
$script:EpsThrottleClasses = @('throttled', 'upstream-error', 'timeout')
$script:EpsThrottleStuckHoursDefault = 6
function Test-EpsThrottleClass {
    # PURE. A class a throttled or unanswered run can have (429, 5xx, a timeout) - amber only together with Outcome 'warning': the own
    # database or storage timing out has such a class too, with Outcome 'failed'
    param([string]$ErrorClass)
    "$ErrorClass" -in $script:EpsThrottleClasses
}
function Test-EpsThrottledRun {
    # PURE. A finished eps.Run row (Job, Status, HeldReason) that failed ONLY because Microsoft throttled it or a Microsoft service did not
    # answer (it applied nothing) - the amber runs
    param($Run)
    if (-not $Run -or "$($Run.Status)" -ne 'Failed') { return $false }
    $c = Get-EpsUplinkErrorClass -Status 'Failed' -Text "$($Run.HeldReason)" -Job "$($Run.Job)"
    [bool]((Test-EpsThrottleClass -ErrorClass $c.ErrorClass) -and $c.Outcome -eq 'warning')
}
function Get-EpsThrottleStuckAlert {
    <# PURE. Each job's last finished runs (Job, Status, HeldReason, EndedAtUtc; any order) -> ONE alert eps.job.throttle-stuck
       for the job whose newest runs ALL failed by throttling for -Hours or longer (from the oldest of them), else $null.
       A run a forced update cancelled neither counts nor breaks the stretch (as Get-EpsRunStreak). #>
    param([object[]]$Rows = @(), [datetime]$NowUtc = [datetime]::UtcNow, [double]$Hours = $script:EpsThrottleStuckHoursDefault)
    if ($Hours -le 0) { $Hours = $script:EpsThrottleStuckHoursDefault }
    $worst = $null
    foreach ($g in @($Rows | Where-Object { $_ -and $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] } | Group-Object { "$($_.Job)" })) {
        $runs = @($g.Group | Where-Object { "$($_.Status)" -ne 'Cancelled' } | Sort-Object { [datetime]$_.EndedAtUtc } -Descending)
        $n = 0; $n429 = 0; foreach ($r in $runs) { if (Test-EpsThrottledRun $r) { $n++; if ((Get-EpsServiceFaultKind -Text "$($r.HeldReason)") -eq 'throttled') { $n429++ } } else { break } }
        if (-not $n) { continue }
        $e0 = [datetime]$runs[$n - 1].EndedAtUtc
        $since = if ($e0.Kind -eq 'Local') { $e0.ToUniversalTime() } else { [datetime]::SpecifyKind($e0, 'Utc') }   # SQL gives Unspecified = UTC
        $nowU = if ($NowUtc.Kind -eq 'Local') { $NowUtc.ToUniversalTime() } else { [datetime]::SpecifyKind($NowUtc, 'Utc') }
        $h = ($nowU - $since).TotalHours
        if ($h -lt $Hours) { continue }
        if (-not $worst -or $h -gt $worst.H) { $worst = @{ Job = "$($g.Name)"; N = $n; N429 = $n429; Since = $since; H = $h } }
    }
    if (-not $worst) { return $null }
    $jid = (Get-EpsUplinkJobId $worst.Job) -replace '^eps-', ''
    $hrs = [int][math]::Floor($worst.H)
    $cause = if ($worst.N429 -eq $worst.N) { "Microsoft has throttled it for $hrs hours ($($worst.N) runs in a row)" } elseif (-not $worst.N429) { "a Microsoft service has not answered it for $hrs hours ($($worst.N) runs in a row)" } else { "for $hrs hours Microsoft has throttled it ($($worst.N429) runs) or a Microsoft service did not answer it ($($worst.N - $worst.N429) runs)" }
    $help = if ($worst.N429) { 'If it goes on, check what else calls Microsoft Graph in your tenant at the same time, or move the job''s schedule on the Jobs page.' } else { 'If it goes on, check the Microsoft 365 and Azure service health for your tenant.' }
    @{ AlertId = 'eps.job.throttle-stuck'; Severity = 'warning'; Area = 'job'; Job = $jid; Measured = [ordered]@{ runs = [int]$worst.N }; FirstSeenUtc = $worst.Since; Page = 'runs'; Object = "$($worst.Job)"
       ActionText = "The $($worst.Job) job is STUCK, not failed: $cause, and it has not completed since. Entra Policy Suite retries it by itself. $help The next completed run clears this." }
}

# ALERT-QUIET-1 (owner 2026-12-06 "I only want to have mail with 3-5 recurring failed events"; 2.1.103): a job that runs once a
# day or less mails on its FIRST failed run (3 in a row is days of silence); a SILENT run (no progress) mails after 60 min.
function Test-EpsScheduleDailyOrRarer {
    # PURE. 'daily HH:mm' / 'weekly ...' / 'monthly ...' / 'every <N>h' with N >= 24 = once a day or less; manual / shorter = no
    param([string]$Schedule)
    $s = "$Schedule".Trim().ToLowerInvariant()
    if ($s -match '^(daily|weekly|monthly)\s') { return $true }
    if ($s -match '^every\s+(\d{1,3})h$') { return ([int]$Matches[1] -ge 24) }
    $false
}
function Get-EpsDailyFailureAlert {
    <# PURE. ALERT-QUIET-1 "a job that runs once a day or less mails on the first": -Rows = each job's last finished runs
       (Job, Status, HeldReason, EndedAtUtc, PartialKind), -DailyJobs = the jobs scheduled once a day or less. ONE alert
       eps.job.failed-daily naming every such job whose NEWEST run did not complete - not a throttled run (THROTTLE-IS-NORMAL),
       not a permission the customer must give (a setup step), not a job already in the 3-in-a-row alert (-Skip). $null = none. #>
    param([object[]]$Rows = @(), [string[]]$DailyJobs = @(), [string[]]$Skip = @())
    $hit = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @($Rows | Where-Object { $_ -and $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] } | Group-Object { "$($_.Job)" })) {
        if ($DailyJobs -notcontains "$($g.Name)" -or $Skip -contains "$($g.Name)") { continue }
        $r = @($g.Group | Where-Object { "$($_.Status)" -ne 'Cancelled' } | Sort-Object { [datetime]$_.EndedAtUtc } -Descending)[0]
        if (-not $r -or -not (Test-EpsRunIncomplete -Job "$($r.Job)" -Status "$($r.Status)" -HeldReason "$($r.HeldReason)" -PartialKind "$($r.PartialKind)")) { continue }
        if (Test-EpsThrottledRun $r) { continue }
        $cls = Get-EpsUplinkErrorClass -Status "$($r.Status)" -Text "$($r.HeldReason)" -Job "$($r.Job)" -PartialKind "$($r.PartialKind)"
        if ($cls.FixKind -eq 'customer-config') { continue }
        $hit.Add(@{ Job = "$($g.Name)"; At = [datetime]$r.EndedAtUtc; Class = $(if ($cls.ErrorClass) { $cls.ErrorClass } else { 'did not complete' }) })
    }
    if (-not $hit.Count) { return $null }
    $first = @($hit | Sort-Object { $_.At })[0]
    @{ AlertId = 'eps.job.failed-daily'; Severity = 'warning'; Area = 'job'; Job = 'engine'; Measured = [ordered]@{ runs = [int]$hit.Count }; FirstSeenUtc = $first.At; Page = 'runs'; Object = (@($hit | ForEach-Object { $_.Job }) -join ', ')
       ActionText = "$(@($hit | ForEach-Object { "$($_.Job) ($($_.Class))" }) -join ', ') did not complete its last run. These jobs run once a day or less, so this is mailed at the first failure. Open Jobs & runs for the log and use Run now once the cause is fixed; the next completed run clears this." }
}
function Get-EpsSilentRunAlert {
    <# PURE. ALERT-QUIET-1 "a SILENT run mails only after 60 min": the run Get-EpsUplinkLongRun judged 'stalled' -> eps.job.silent-run; $null
       otherwise. 2.1.160: only a run that RUNS NOW (running) and has shown no progress for 60 minutes (silentMin) - a run the engine already
       stopped, perhaps repaired since, is no silent run, and a run that is only long is not silent. #>
    param($LongRun)
    if (-not $LongRun -or "$($LongRun.state)" -ne 'stalled' -or $LongRun.running -ne $true -or [double]$LongRun.silentMin -lt 60) { return $null }
    $m = [int][math]::Floor([double]$LongRun.silentMin)
    $then = if ("$($LongRun.job)" -eq 'Update') { 'An update is not stopped by itself. Open Jobs & runs for its log.' } else { 'Entra Policy Suite stops a run that stays silent and normally starts the job once more. Open Jobs & runs for its log.' }
    @{ AlertId = 'eps.job.silent-run'; Severity = 'warning'; Area = 'job'; Job = 'engine'; Measured = [ordered]@{ minutesSilent = $m }; FirstSeenUtc = $LongRun.startedUtc; Page = 'runs'; Object = "$($LongRun.job)"
       ActionText = "The $($LongRun.job) run has shown no progress for $m minutes. It has been running since $(([datetime]$LongRun.startedUtc).ToString('yyyy-MM-dd HH:mm')) UTC. $then" }
}

# ---------------------------------------------------------------------------------------------------- run records
# UPDATE-NOW-FORCE-1 round 4: Invardia's force-cancelled run-record shape (framework UPDATE-NOW point 7) - $false until Invardia
# confirms core takes it live; then this ONE line is $true (ErrorClass + CauseClass 'force-cancelled', Outcome stays warning)
$script:EpsForceCancelledLive = $true   # 2.1.82: LIVE at Invardia (site 1.0.1477, follow-up 1.0.1479)
$script:EpsDbInitRefusedCode = 'eps-run-0104'   # 2.1.97: a database setup step SQL refused (internal/errors/errors.json)
function Test-EpsDbInitSqlRefusal {
    # PURE. Is this the run of the database setup job (DbInit) that ended on a step SQL refused? Its run text is
    # "exit <n>: failed: SQL refused the step '<step>' (SQL error <n>): ..." (EPS-DbInit.ps1 Get-EpsDbInitRefusalText)
    # 2.1.97 review A-7: SQL's PERMISSION refusals (-PermissionOnly) stay the customer's permission class, never eps-run-0104
    param([string]$Job, [string]$Text, [switch]$PermissionOnly)
    # (a step name may hold an apostrophe: "the Support app's starting level ...")
    if ("$Job" -ne 'DbInit' -or "$Text" -notmatch '(?i)\bfailed: SQL refused (the step ''.{1,300}?''|a step) \(SQL error (\d{1,9})\)') { return $false }
    $perm = [int]$Matches[2] -in $script:EpsSqlPermissionErrors
    if ($PermissionOnly) { $perm } else { -not $perm }
}
# SQL Server's permission / access refusals: 229 / 230 (object / column permission denied), 262 (CREATE ... permission denied),
# 297 / 300 (no permission / VIEW permission), 916 (cannot access the database), 15247 (no permission for the action),
# 33130 / 33134 (Entra principal not allowed / not found), 37353 (contained-user permission)
$script:EpsSqlPermissionErrors = @(229, 230, 262, 297, 300, 916, 15247, 33130, 33134, 37353)
function Test-EpsConfigClaimRefused {
    <# PURE. 2.1.136 (the 2.1.135 fault: no saved change was applied and nobody was told): is this a Config run that could not take a
       saved change because SQL refused the engine's own statement? The database grants are the PRODUCT's (sql/eps-grants.json), never
       something the customer gives - so this one text is a product fault and alerts at its first run. No other permission failure. #>
    param([string]$Job, [string]$Status, [string]$Text)
    $Job -eq 'Config' -and $Status -in 'Failed', 'PartlyFailed' -and "$Text" -match '^saved changes could not be taken from the queue: (?:(?!; also \d).)*\bThe [A-Z]+ permission was denied on the (object|column) '
}
function Get-EpsUplinkErrorClass {
    # PURE. eps.Run -> @{ Outcome; ErrorClass; FixKind } (closed lists). A held run is a warning (the guard did its job).
    param([string]$Status, [string]$Text, [string]$Job, [string]$PartialKind = '')
    # STALL-1 (framework 8.18, Invardia 2026-11-10 "same as PIM"): a run the engine stopped as stalled = ONE run report,
    # warning / run-stalled (its catalogue entry opens the ticket; a later OK of the job resolves it)
    if ("$Text" -match '^stalled') { return @{ Outcome = 'warning'; ErrorClass = 'run-stalled'; FixKind = '' } }
    if ("$Text" -match '^stopped from outside') { return @{ Outcome = 'warning'; ErrorClass = 'ended-unknown'; FixKind = '' } }   # 2.1.160: it did not fail by itself; a later good run of the job ends it
    if ("$Text" -match '^ended by its own time limit') { return @{ Outcome = 'warning'; ErrorClass = 'job-time-limit'; FixKind = '' } }
    # 2.1.97 (review A-4): a held tagging run the v1 order restore's dry run closed as superseded ("replaced by run <id>: ...")
    # is no failure and no forced cancel - ok, no error class
    if ("$Status" -eq 'Cancelled' -and "$Text" -match '^replaced by run [0-9a-fA-F-]{36}: ') { return @{ Outcome = 'ok'; ErrorClass = ''; FixKind = '' } }
    if (Test-EpsConfigClaimRefused -Job $Job -Status $Status -Text $Text) { return @{ Outcome = 'failed'; ErrorClass = 'sql'; FixKind = 'product-defect' } }   # 2.1.136
    switch ($Status) {
        # 2.1.108 TICK-QUEUE-RETRY-1: a tick whose queue post timed out / got a 5xx (retried by the next tick)
        # ended Succeeded with 'queue retry:' - a warning, queue-start-timeout = platform-timeout; never a failure streak
        'Succeeded'    { if ($Job -eq 'Tick' -and "$Text" -match '^queue retry: ') { return @{ Outcome = 'warning'; ErrorClass = 'queue-start-timeout'; FixKind = '' } }; return @{ Outcome = 'ok'; ErrorClass = ''; FixKind = '' } }
        'Held'         { return @{ Outcome = 'warning'; ErrorClass = 'held-guard'; FixKind = '' } }
        # UPDATE-NOW-FORCE-1 (2.1.81, Invardia: "report a cancelled run as CANCELLED, never Failed"): a run a forced update
        # cancelled - a warning with its text ("cancelled by a forced update ..."), no error class, never a failure streak
        'Cancelled'    { return @{ Outcome = 'warning'; ErrorClass = $(if ($script:EpsForceCancelledLive) { 'force-cancelled' } else { 'held-guard' })   <# round 5 S L5: off = the shape a held warning has today #>; FixKind = '' } }
        'PartlyFailed' {
            # (Invardia 2026-11-07): a tick whose ONLY failures are job starts through the queue that timed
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
    # 2.1.97 (fix requests 596a967e / fbdc2667): a database setup step SQL REFUSED (Get-EpsDbInitRefusalText:
    # "SQL refused the step '<step>' (SQL error <n>)") is class sql - whatever words the message has ("permission", ...)
    if (Test-EpsDbInitSqlRefusal -Job $Job -Text $Text) { return @{ Outcome = 'failed'; ErrorClass = 'sql'; FixKind = '' } }
    if (Test-EpsDbInitSqlRefusal -Job $Job -Text $Text -PermissionOnly) { return @{ Outcome = 'failed'; ErrorClass = 'permission'; FixKind = 'customer-config' } }
    $fault = Get-EpsServiceFaultKind -Text $Text   # THROTTLE-IS-NORMAL v2 (2.1.138)
    $c = switch -Regex ("$Text") {
        '(?i)run limit'                                          { 'run-limit'; break }
        '(?i)\b(401|403)\b|forbidden|authoriz|insufficient privileges|access is denied|permission' { 'permission'; break }
        { $fault -eq 'own-database' }                            { 'sql'; break }        # its own database: a failure, whatever words the text has
        { $fault -eq 'throttled' }                               { 'throttled'; break }
        '(?i)\bsql\b|login failed|18456|deadlock|40613|40501'    { 'sql'; break }
        '(?i)time(d)? ?out'                                      { 'timeout'; break }
        '(?i)\b(500|502|503|504)\b|service unavailable|bad gateway' { 'upstream-error'; break }
        { $fault -eq 'no-answer' }                               { 'upstream-error'; break }   # no answer at all (a connection that was refused, a TLS error)
        default                                                  { 'unclassified' }
    }
    if ($c -eq 'unclassified' -and $Job -eq 'Config' -and "$Text" -match '^\d+ of \d+ request\(s\) failed') { $c = 'query-defect' }   # 2.1.160: what a person asked for failed in the product
    # backlog d review (2026-11-14): a scoped run stopped on the admin's own input (a scope group that is not one group; the
    # rules changed after the test it goes live on) is the customer's to fix - customer-config, so a streak never opens a defect
    $own = "$Text" -match '^group scope: the members of .+ are unknown' -or "$Text" -match '^the rules changed after the test run '
    # THROTTLE-IS-NORMAL (owner 2026-10-10, 2.1.103): a FAILED run (it applied nothing - a partial apply is PartlyFailed above)
    # whose cause is Microsoft throttling it or a Microsoft service not answering is Outcome 'warning', never 'failed' - no fix
    # request, no failed count; Invardia shows it as information. Real failures (permission, SQL, bad data, bugs) stay failed - and (v2)
    # so do its own storage and a timeout whose text does not name a Microsoft service: the same class, Outcome 'failed'.
    if ((Test-EpsThrottleClass -ErrorClass $c) -and $fault -in 'throttled', 'no-answer' -and "$Status" -eq 'Failed') { return @{ Outcome = 'warning'; ErrorClass = $c; FixKind = '' } }
    @{ Outcome = 'failed'; ErrorClass = $c; FixKind = $(if ($c -eq 'permission' -or $own) { 'customer-config' } else { '' }) }
}

$script:EpsRunFallbackCodes = [ordered]@{ 'eps-upd-0101' = 'download / verify'; 'eps-upd-0102' = 'build'; 'eps-upd-0103' = 'migrate'; 'eps-upd-0104' = 'apply / health'; 'eps-rule-0104' = 'the analyzer cap'; 'eps-src-0104' = 'the Exchange recipients read'; 'eps-run-0104' = 'a database setup step SQL refused'; 'eps-src-0105' = 'the Azure service tags read (NamedLocations)'; 'eps-rule-0106' = 'a service-tag named location Entra did not take (NamedLocations)'; 'eps-rule-0103' = 'CA Policy Analyzer users that could not be evaluated'; 'eps-run-0105' = 'the engine could not start a job (Tick)'; 'eps-run-0106' = 'ended without a reason from Azure'; 'eps-run-0109' = 'ended by its own time limit'; 'eps-run-0107' = 'held by a safety limit'; 'eps-run-0108' = 'finished only partly'; 'eps-src-0107' = 'Microsoft slowed it down or did not answer'; 'eps-req-0101' = 'Microsoft refused a change a person asked for'; 'eps-req-0102' = 'a change a person asked for, partly done'; 'eps-req-0103' = 'accepted by Microsoft, not shown yet'; 'eps-req-0104' = 'a change a person asked for failed in the product'; 'eps-req-0105' = 'Microsoft refused a call the product sent wrong'; 'eps-run-0102' = 'any other job' }
function Get-EpsEndedStepKey {
    # PURE. 2.1.160: the same job at the same step = the same cause at Invardia, however often it happens: "<job>.<step>" without the counts and the times (their field
    # MissingName: 60 characters, letters, digits, . _ -)
    param([string]$Job, [string]$Text)
    $st = if ("$Text" -match 'while it was at: (.{1,120}?)(?: \(\d+ of \d+\))?\. It began') { $Matches[1] } else { 'unknown step' }
    $k = "$(Get-EpsUplinkJobId $Job).$((($st.ToLowerInvariant()) -replace '[^a-z0-9]+', '-').Trim('-'))"
    if ($k.Length -gt 60) { $k.Substring(0, 60).TrimEnd('-', '.') } else { $k }
}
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
    if ("$Text" -match '^stopped from outside') { return @{ Code = $script:EpsStoppedErrorCode; CauseClass = 'ended-unknown'; Action = 'support'; MissingName = (Get-EpsEndedStepKey -Job $Job -Text $Text) } }   # 2.1.160 (the product acts: whoActs in the catalogue - the record's Action has no word "product")
    if ("$Text" -match '^ended by its own time limit') { return @{ Code = $script:EpsTimeLimitErrorCode; CauseClass = 'job-time-limit'; Action = 'support'; MissingName = (Get-EpsEndedStepKey -Job $Job -Text $Text) } }
    if ($Job -eq 'Config' -and $cc -eq 'unclassified' -and "$Text" -match '^\d+ of \d+ request\(s\) failed') { return @{ Code = 'eps-req-0104'; CauseClass = 'query-defect'; Action = 'support' } }
    if ($Job -eq 'Update' -and "$Text" -match "stopped at '(download|verify|build|migrate|apply|health)'") {
        $code = switch ($Matches[1]) { 'download' { 'eps-upd-0101' } 'verify' { 'eps-upd-0101' } 'build' { 'eps-upd-0102' } 'migrate' { 'eps-upd-0103' } default { 'eps-upd-0104' } }
        # a stop the run text does not explain further: the update did not reach the release (not-converged), never a guess
        if ($cc -eq 'unclassified') { $cc = 'not-converged' }
        return @{ Code = $code; CauseClass = $cc; Action = $act }
    }
    if ($Job -eq 'CAPolicyAnalyzer' -and ($PartialKind -eq 'cap' -or (-not $PartialKind -and "$Text" -match 'sign-in cap was reached' -and "$Text" -notmatch 'could not be evaluated'))) {
        return @{ Code = 'eps-rule-0104'; CauseClass = 'customer-config'; Action = 'customer' }
    }
    # 2.1.97: a database setup step SQL refused = its own code (a statement the product sent that this SQL
    # server does not take - support sends it to the EntraPolicySuite team), never the generic unclassified one
    if (Test-EpsDbInitSqlRefusal -Job $Job -Text $Text) { return @{ Code = $script:EpsDbInitRefusedCode; CauseClass = 'query-defect'; Action = 'support' } }
    # 2.1.93: the Exchange recipients read failed (Invoke-EpsExchangeCommand: "Exchange Get-Recipient -> <status> (page <n>): ...")
    # = its own code: 401/403 the engine lacks its Exchange role (the customer grants it); 429/5xx throttled / upstream; any
    # other status (a 400 on a later page) a query the product sent wrong
    if ("$Text" -match 'Exchange Get-Recipient -> (\d{3})') {
        $xs = [int]$Matches[1]
        if ($xs -in 401, 403) { return @{ Code = 'eps-src-0104'; CauseClass = 'permission'; Action = 'customer' } }
        return @{ Code = 'eps-src-0104'; CauseClass = $(if ($cc -in 'throttled', 'upstream-error', 'platform-timeout') { $cc } else { 'query-defect' }); Action = 'support' }
    }
    # 2.1.106: the NamedLocations job could read NO service-tag source (the API nor Microsoft's published file) -
    # its own code: no-data-source, support (nothing was written); never the generic unclassified one
    if ($Job -eq 'NamedLocations' -and "$Text" -match '\beps-src-0105\b') { return @{ Code = 'eps-src-0105'; CauseClass = 'no-data-source'; Action = 'support' } }
    # 2.1.109 (fix requests ef6bc60b / ac286129): a service-tag named location Entra did not take - its own code, the class
    # from the kinds the job names ("[kinds: too-large,permission]", Format-EpsNamedLocationFailReason): the engine's right
    # (permission, the customer), the customer's own list (a tag over Entra's limits, not in the service tags, its name
    # taken), Microsoft throttling / 5xx / a timeout, else a write the product sent wrong (query-defect, support)
    if ($Job -eq 'NamedLocations' -and "$Text" -match '\beps-rule-0106\b') {
        $k = @(if ("$Text" -match '\[kinds: ([a-z,-]*)\]') { $Matches[1] -split ',' | Where-Object { $_ } })
        if ($k -contains 'permission') { return @{ Code = 'eps-rule-0106'; CauseClass = 'permission'; Action = 'customer' } }
        if ($k.Count -and -not @($k | Where-Object { $_ -notin 'too-large', 'too-wide', 'not-found', 'name-taken' }).Count) { return @{ Code = 'eps-rule-0106'; CauseClass = 'customer-config'; Action = 'customer' } }
        $c6 = if ($k -contains 'throttled') { 'throttled' } elseif ($k -contains 'upstream') { 'upstream-error' } elseif ($k -contains 'timeout') { 'platform-timeout' } else { 'query-defect' }
        return @{ Code = 'eps-rule-0106'; CauseClass = $c6; Action = 'support' }
    }
    # 2.1.109 (fix request 71c62c62): a CA Policy Analyzer run that is partial because users could not be evaluated is
    # eps-rule-0103 also when the run carries no code list (an older run) - never the generic one
    if ($Job -eq 'CAPolicyAnalyzer' -and "$Text" -match 'could not be evaluated') { return @{ Code = 'eps-rule-0103'; CauseClass = 'query-defect'; Action = 'support' } }
    # 2.1.109 (fix request 9eb76a2b): an engine check (Tick) that could not start a job ("<job>: queue eps-<q>: HTTP <n>" or
    # the job start's error) - its own code; the class from the status: 401/403 the engine identity lacks the queue / job
    # right (the update or a person with Owner grants it), 404 the queue or job is missing (the update did not make it),
    # 429 / 5xx / a timeout transient - a timeout on ONE check is already a warning (TICK-QUEUE-RETRY-1, 2.1.108)
    # every job start is a queue post since 2.0.9 (Send-EpsJobMessage: "queue eps-<q>: HTTP <n>" / "queue eps-<q>: <error>"),
    # so only that shape is this code - a tick that failed otherwise (SQL, ...) keeps the general code and its class
    if ($Job -eq 'Tick' -and "$Text" -match '(^|;\s*)[A-Za-z][^:;]{0,80}: queue eps-[a-z0-9-]{1,60}: ') {
        $c5 = switch -Regex ("$Text") {
            '\b(401|403)\b|AuthorizationPermissionMismatch|forbidden' { 'permission'; break }
            '\b404\b|NotFound' { 'not-converged'; break }
            '\b429\b|throttl' { 'throttled'; break }
            '\b5\d\d\b' { 'upstream-error'; break }
            '(?i)time(d)? ?out' { 'platform-timeout'; break }
            default { 'unclassified' }
        }
        return @{ Code = 'eps-run-0105'; CauseClass = $c5; Action = 'support' }   # 2.1.109 review A L3: the catalogue's whoActs - Invardia support grants the queue role (RELEASE-GRANT-STEP-1), never the customer
    }
    # 2.1.135 (support fix e5d532d1, eps-run-0102 "unclassified"): a tagging run that failed on an object without a valid id (an empty
    # list read as one $null object, a planned change with an empty id, [guid]"") is a defect in the product's own data handling -
    # query-defect, support; never unclassified (the run itself no longer fails on it - such a row is left out with a warning)
    if ($cc -eq 'unclassified' -and $Job -in 'UserTagging', 'DeviceTagging' -and "$Text" -match '(?i)System\.Guid|Guid should contain|Unrecognized Guid format|without a valid object id') { return @{ Code = 'eps-run-0102'; CauseClass = 'query-defect'; Action = 'support' } }
    # 2.1.160: a run a safety limit holds, and one that did a part of its work, have a name of their own - never "unclassified"
    if ($cc -eq 'held-for-approval') { return @{ Code = 'eps-run-0107'; CauseClass = $cc; Action = $act } }
    if ($ErrorClass -eq 'partly-failed') { return @{ Code = 'eps-run-0108'; CauseClass = 'not-converged'; Action = 'support' } }
    @{ Code = 'eps-run-0102'; CauseClass = $cc; Action = $act }
}

function ConvertTo-EpsRequestEndItems {
    <# PURE. 2.1.160: how the changes a Config run applied ended (SummaryJson.Ends, Invoke-EpsConfigQueue) -> @{ Items (the report items); Counts; Warning }.
       What Microsoft refused, a part that is not done and a change Microsoft has not shown yet are not failures of the run: each has its code and class
       (New-EpsUplinkRunRecord), says who acts, and none counts in a streak. $null = nothing to say. #>
    param($Json, [string]$Report = 'eps-config', [string]$Key)
    if (-not $Json -or $Json -is [DBNull]) { return $null }
    $e = try { "$Json" | ConvertFrom-Json } catch { $null }; if (-not $e) { return $null }
    $n = @{}; foreach ($k in 'msRefused', 'msRight', 'msBad', 'msPause', 'partly', 'notShown') { $v = 0; [void][int]::TryParse("$($e.$k)", [ref]$v); $n[$k] = [math]::Max(0, $v) }
    $items = [System.Collections.Generic.List[object]]::new()
    $add = { param($code, $cause, $act) $it = [ordered]@{ Report = $Report; Code = $code; CauseClass = $cause; Action = $act }
        $s = Get-EpsUplinkErrorSample -Text "$($e.last)" -Key $Key; if ($s -and $code -in 'eps-req-0101', 'eps-req-0105', 'eps-src-0107') { $it.Detail = $s }; $items.Add($it) }
    # request-failed (the one name of all products): Microsoft refused a person's change - the customer solves it (a name, a right), except a call we sent wrong
    if ($n.msRight + $n.msRefused) { & $add 'eps-req-0101' 'request-failed' 'customer' }
    if ($n.msBad) { & $add 'eps-req-0105' 'request-failed' 'support' }
    if ($n.msPause) { & $add 'eps-src-0107' 'throttled' 'none' }
    if ($n.partly) { & $add 'eps-req-0102' 'not-converged' 'customer' }
    if ($n.notShown) { & $add 'eps-req-0103' 'replication-delay' 'customer' }
    if (-not $items.Count) { return $null }
    $c = [ordered]@{}; if ($n.msRefused + $n.msRight + $n.msBad) { $c.refusedByMicrosoft = $n.msRefused + $n.msRight + $n.msBad }; if ($n.msPause) { $c.pausedByMicrosoft = $n.msPause }; if ($n.partly) { $c.partlyDone = $n.partly }; if ($n.notShown) { $c.notShownYet = $n.notShown }
    @{ Items = @($items); Counts = $c; Warning = [bool]($n.msRefused + $n.msRight + $n.msBad + $n.msPause + $n.partly) }
}

$script:EpsVersionHistoryName = 'version.history'
function Get-EpsVersionHistoryStep {
    <# PURE. 2.1.160: the stored list of "this version runs since" ([{ v; at }], oldest first) when -Version starts a job now -> the new list as JSON, or $null =
       nothing to write. The first list starts with the version before (-Previous), so a failure from just before the update has its own version too. A job that still
       starts from the older image while the update moves the jobs (within an hour) does not turn the list back; a version that was put back does. #>
    param([AllowNull()][AllowEmptyString()][string]$Json, [Parameter(Mandatory)][string]$Version, [string]$Previous = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $rx = '^\d+\.\d+\.\d+(\.\d+)?$'; if ($Version -notmatch $rx) { return $null }
    $f = { param($d) ([datetime]$d).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $l = @(ConvertFrom-EpsVersionHistory -Json $Json)
    if ($l.Count) {
        if ("$($l[-1].v)" -eq $Version) { return $null }
        if (@($l | Where-Object { "$($_.v)" -eq $Version }).Count -and ($NowUtc - $l[-1].at).TotalMinutes -lt 60) { return $null }
    }
    elseif ($Previous -match $rx -and $Previous -ne $Version) { $l = @(@{ v = $Previous; at = [datetime]::new(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Utc) }) }
    $l = @($l) + @(@{ v = $Version; at = $NowUtc })
    ConvertTo-Json -Compress -InputObject @($l | Select-Object -Last 10 | ForEach-Object { [ordered]@{ v = "$($_.v)"; at = (& $f $_.at) } })
}
function ConvertFrom-EpsVersionHistory {
    # PURE. The stored list -> @{ v; at (UTC) } each, oldest first; a text that is not that list = empty
    param([AllowNull()][AllowEmptyString()][string]$Json)
    @([regex]::Matches("$Json", '\{"v":"(\d+\.\d+\.\d+(?:\.\d+)?)","at":"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)"\}') | ForEach-Object { @{ v = $_.Groups[1].Value; at = (ConvertFrom-EpsUplinkTime $_.Groups[2].Value) } })
}
function Update-EpsVersionHistory {
    # ENGINE (the start of every job). Writes only when another version starts. Never throws
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $was = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsVersionHistoryName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')"
        $prev = if (-not $was.Trim() -and (Get-Command Get-EpsGuardStrictRow -ErrorAction SilentlyContinue)) { "$((Get-EpsGuardStrictRow -ConnectionString $ConnectionString).version)" } else { '' }
        $new = Get-EpsVersionHistoryStep -Json $was -Version $Version -Previous $prev -NowUtc $NowUtc
        if ($new) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name $script:EpsVersionHistoryName -Value $new }
    } catch { }
}
function Get-EpsRunVersion {
    <# PURE. 2.1.160: the version a finished run ran on: what the run itself kept (SummaryJson.Version), else the version that ran when it started (the stored list);
       -Default (the version of the job that sends) only when neither is there. A failure from just before an update is never told as one of the new version. #>
    param([Parameter(Mandatory)]$Run, [AllowNull()][AllowEmptyString()][string]$HistoryJson, [string]$Default = '')
    if ("$($Run.Job)" -ne 'Update' -and "$($Run.RunVersion)" -match '^\d+\.\d+\.\d+(\.\d+)?$') { return "$($Run.RunVersion)" }
    $l = @(ConvertFrom-EpsVersionHistory -Json $HistoryJson); if (-not $l.Count -or -not $Run.StartedAtUtc -or $Run.StartedAtUtc -is [DBNull]) { return $Default }
    $at = [datetime]::SpecifyKind([datetime]$Run.StartedAtUtc, 'Utc')
    $hit = @($l | Where-Object { $_.at -le $at })
    if ($hit.Count) { "$($hit[-1].v)" } else { "$($l[0].v)" }
}

function ConvertTo-EpsRunItemCounts {
    # PURE (2.1.116 RUN-ITEMS-1). SummaryJson.Items (JSON, Get-EpsRunItemsJson) -> the run record's counts: items = the total, then
    # items<Kind> per kind (at most 10); an empty list when none or not this shape (never a guess)
    param($Json)
    $o = [ordered]@{}
    if (-not $Json -or $Json -is [DBNull]) { return $o }
    $j = try { "$Json" | ConvertFrom-Json } catch { $null }
    $t = 0; if (-not $j -or -not [int]::TryParse("$($j.total)", [ref]$t) -or $t -lt 0) { return $o }
    $o['items'] = $t
    if ($j.kinds) { foreach ($p in @($j.kinds.PSObject.Properties | Select-Object -First 10)) { $v = 0; if ("$($p.Name)" -cmatch '^[a-z][A-Za-z0-9]{0,25}$' -and [int]::TryParse("$($p.Value)", [ref]$v) -and $v -ge 0) { $o["items$("$($p.Name)".Substring(0, 1).ToUpperInvariant())$("$($p.Name)".Substring(1))"] = $v } } }
    $o
}

$script:EpsUplinkReportDetailMax = 500   # Invardia packages/core/src/reportcauses.ts REPORT_DETAIL_MAX
function Get-EpsUplinkErrorSample {
    # PURE. 2.1.122: a run's error sample - its first non-empty line, redacted (ConvertTo-EpsUplinkRedacted: no key, token,
    # secret, address, id or quoted name), plain, at most $script:EpsUplinkReportDetailMax characters; '' when there is none
    param([AllowNull()][string]$Text, [AllowNull()][string]$Key)
    $l = @("$Text" -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })[0]
    if (-not $l) { return '' }
    ConvertTo-EpsUplinkRedacted -Text $l -Key $Key -Max $script:EpsUplinkReportDetailMax
}

function New-EpsUplinkRunRecord {
    # PURE. One finished eps.Run as a run record (job id eps-<job>; the counts; the reason redacted, only when not ok)
    # -Streak (2.0.104): how many runs of this job in a row did not complete, this one included (Get-EpsJobRunStreak)
    param([Parameter(Mandatory)]$Run, [string]$Version, [string]$TenantId, [string]$Key, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Streak = 0)
    $o = New-EpsUplinkEnvelope -Kind 'run' -Version $Version -TenantId $TenantId -NowUtc $NowUtc
    $o.Job = Get-EpsUplinkJobId "$($Run.Job)"
    $cls = Get-EpsUplinkErrorClass -Status "$($Run.Status)" -Text "$($Run.HeldReason)" -Job "$($Run.Job)" -PartialKind "$($Run.PartialKind)"
    $o.Outcome = Select-EpsUplinkEnum $cls.Outcome 'Outcome'
    # 2.1.161 (a partly failed tagging run reached Invardia with no text): a run with no text of its own says what failed -
    # its first failed change's error (SummaryJson.FirstError). Only the words sent; the class still comes from the run's own text
    $fe = $Run.FirstError
    $runText = if ("$($Run.HeldReason)".Trim()) { "$($Run.HeldReason)" } elseif ($null -ne $fe -and $fe -isnot [DBNull] -and "$fe".Trim()) { "$(if ("$($Run.Failed)" -match '^\d+$' -and [int]"$($Run.Failed)" -gt 0) { "$($Run.Failed) change(s) failed" } else { 'a change failed' }); the first: $("$fe".Trim())" } else { '' }
    if ($Run.StartedAtUtc -and $Run.EndedAtUtc -and $Run.EndedAtUtc -isnot [DBNull]) {
        $ms = [int64](([datetime]$Run.EndedAtUtc - [datetime]$Run.StartedAtUtc).TotalMilliseconds)
        if ($ms -ge 0) { $o.DurationMs = [int][math]::Min($ms, 2147483646) }
    }
    $o.ErrorClass = Select-EpsUplinkEnum $cls.ErrorClass 'ErrorClass'
    # 2.1.160: what Microsoft made a run wait for (a 429, no answer, a 5xx) is ONE thing for Invardia: throttled - the run's own text says which. Only a run that is a
    # warning because of it (THROTTLE-IS-NORMAL); the product's own database or storage stays a failure with its class
    $pause = (Test-EpsThrottleClass -ErrorClass $cls.ErrorClass) -and $cls.Outcome -eq 'warning' -and "$($Run.Status)" -eq 'Failed'
    if ($pause) { $o.ErrorClass = 'throttled'; $o.Reports = @([ordered]@{ Report = $o.Job; Code = 'eps-src-0107'; CauseClass = 'throttled'; Action = 'none' }) }
    # 2.1.160 (Invardia LIVE 1.0.2004): such a run IS tried again by the job itself - Retry { transient, willRetry, cause, attempt } (the runs in a row it is)
    if ($pause) { $fk = Get-EpsServiceFaultKind -Text "$($Run.HeldReason)"; $o.Retry = [ordered]@{ transient = $true; willRetry = $true; cause = $(if ($fk -eq 'throttled') { 'throttled' } elseif ("$($Run.HeldReason)" -match '(?i)time(d)? ?out') { 'request-timeout' } else { 'server-error' }); attempt = [math]::Max(1, [math]::Min(1000, $Streak)) } }
    $ends = ConvertTo-EpsRequestEndItems -Json $Run.EndsJson -Report $o.Job -Key $Key
    if ($ends) { if ($ends.Warning -and $o.Outcome -eq 'ok') { $o.Outcome = 'warning' }; $o.Reports = @(@($o.Reports | Where-Object { $_ }) + $ends.Items) }
    if ($cls.ErrorClass -eq 'run-stalled') {
        # 2.1.160: no FailedStep - EPS sends no list of good steps, so a ticket on a step could never be proven solved; on the whole run it
        # closes with the job's next good run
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
        $names = @{ 'eps-src-0101' = @(& $list $Run.Sources); 'eps-rule-0101' = @(& $list $Run.FailedConditions); 'eps-rule-0102' = @('ca-policy-check'); 'eps-src-0102' = @(& $list $Run.Sources); 'eps-src-0103' = @(& $list $Run.Sources); 'eps-src-0104' = @(& $list $Run.Sources); 'eps-src-0106' = @(& $list $Run.StaleParts); 'eps-rule-0103' = @('ca-user-evaluation'); 'eps-rule-0105' = @(& $list $Run.MissingRules) }
        $o.Reports = @(@($o.Reports | Where-Object { $_ }) + @(foreach ($cd in $codes) {
            $ms = @($names["$cd"]); if (-not $ms.Count) { $ms = @('') }
            foreach ($mn in $ms) { $it = [ordered]@{ Report = $o.Job; Code = "$cd"; CauseClass = $script:EpsRunWarningCodes["$cd"]; Action = $(if ($script:EpsRunWarningActions.ContainsKey("$cd")) { $script:EpsRunWarningActions["$cd"] } else { 'support' }) }; if ($mn) { $it.MissingName = "$mn" }; $it }
        }))
    }
    # framework §8.16 (owner 2026-10-15 "across all solutions"): EVERY run that is not ok carries at least Code + CauseClass -
    # a run with no catalogue code of its own gets the fallback code of its kind (Invardia tasks 2026-11-15: "a run report
    # with no stable error code - eps-update / eps-capolicyanalyzer")
    if ($o.Outcome -ne 'ok' -and (-not @($o.Reports | Where-Object { $_ }).Count -or ($ends -and $cls.Outcome -ne 'ok' -and -not $pause))) {
        $fb = Get-EpsRunFallbackCode -Job "$($Run.Job)" -Text "$($Run.HeldReason)" -ErrorClass "$($cls.ErrorClass)" -PartialKind "$($Run.PartialKind)"
        # UPDATE-NOW-FORCE-1 review round 2 R5: a run a forced update CANCELLED is the owner's order, never a support item - the
        # existing non-escalating cause (held-for-approval, action none), its text says "cancelled by a forced update"
        # round 4 (Invardia, framework UPDATE-NOW point 7 - gated by core, NOT live yet): the force-cancelled shape is built behind
        # $script:EpsForceCancelledLive; until Invardia confirms it is live the existing held-for-approval goes (a one-line switch)
        if ("$($Run.Status)" -eq 'Cancelled') { $fb = @{ Code = 'eps-run-0102'; CauseClass = $(if ($script:EpsForceCancelledLive) { 'force-cancelled' } else { 'held-for-approval' }); Action = 'none' } }
        $o.Reports = @(@([ordered]@{ Report = $o.Job; Code = $fb.Code; CauseClass = $fb.CauseClass; Action = $fb.Action }) + @($o.Reports | Where-Object { $_ }))
        if ($fb.MissingName) { $o.Reports[0].MissingName = "$($fb.MissingName)" }
    }
    # 2.1.122 (Invardia telemetry: "report-failure eps-run-0102 ... sent no error sample"): every report item of a run that is not
    # ok carries the run's FIRST error line as its Detail (Invardia's report field, at most $script:EpsUplinkReportDetailMax) -
    # redacted as every free text the uplink sends; an item that already has one keeps it; no text = no Detail
    if ($o.Outcome -ne 'ok') {
        $smp = Get-EpsUplinkErrorSample -Text $runText -Key $Key
        if ($smp) { foreach ($it in @($o.Reports | Where-Object { $_ -is [System.Collections.IDictionary] })) { if (-not $it.Contains('Detail')) { $it.Detail = $smp } } }
    }
    # 2.1.160 (Invardia 2026-12-19: 146 warnings in 14 days, all eps-usertagging, with no class): a run that ended well and left something out had its codes only in
    # Reports. EVERY warning has a class: that of its first item somebody at support or in the product must look at, else of its first item - and when only the
    # customer can solve it, it says so
    $fixk = "$($cls.FixKind)"; $codeText = ''
    if ($o.Outcome -ne 'ok' -and -not $o.ErrorClass) {
        $its = @($o.Reports | Where-Object { $_ -is [System.Collections.IDictionary] }); $main = @(@($its | Where-Object { $_.Action -eq 'support' }) + $its)[0]
        if ($main) { $o.ErrorClass = Select-EpsUplinkEnum "$($main.CauseClass)" 'ErrorClass'; if (-not $fixk -and "$($main.Action)" -eq 'customer') { $fixk = 'customer-config' } }
    }
    if ($codes.Count -and -not "$($Run.HeldReason)".Trim()) {
        $codeText = @(foreach ($g in @($o.Reports | Where-Object { $_ -is [System.Collections.IDictionary] -and $codes -contains "$($_.Code)" } | Group-Object { "$($_.Code)" })) { $nm = @($g.Group | ForEach-Object { "$($_.MissingName)" } | Where-Object { $_ } | Select-Object -Unique -First 5); "$($g.Name): $($script:EpsRunWarningWords[$g.Name])$(if ($nm.Count) { " ($($nm -join ', '))" })" }) -join '; '
        foreach ($it in @($o.Reports | Where-Object { $_ -is [System.Collections.IDictionary] -and $codes -contains "$($_.Code)" })) { if (-not $it.Contains('Detail')) { $it.Detail = "$($script:EpsRunWarningWords["$($it.Code)"])$(if ($it.MissingName) { ": $($it.MissingName)" })" } }
    }
    $o.FixKind = Select-EpsUplinkEnum $fixk 'FixKind'
    # framework lesson 2026-11-08: N runs in a row not complete = deterministic - a fix-request cause (product-defect),
    # never for a permission the customer must give (customer-config stays)
    # THROTTLE-IS-NORMAL (2.1.103): a throttled run (Outcome warning) never becomes a repeat-failure / product-defect
    $thrRun = (Test-EpsThrottleClass -ErrorClass $cls.ErrorClass) -and $cls.Outcome -eq 'warning'
    if ($Streak -ge $script:EpsRepeatFailureRuns -and $cls.FixKind -ne 'customer-config' -and -not $thrRun -and $cls.ErrorClass -notin 'ended-unknown', 'job-time-limit') {   # 2.1.160: a run that ended in the middle keeps its ONE cause, also the third time in a row
        $last = if ($cls.ErrorClass) { $cls.ErrorClass } else { 'gave up' }
        if ($o.Outcome -eq 'ok') { $o.Outcome = 'warning' }   # an update that gave up for the night N times
        $o.ErrorClass = 'repeat-failure'; $o.FixKind = 'product-defect'
        $o.ErrorText = ConvertTo-EpsUplinkRedacted -Text "failed $Streak runs in a row (job $($o.Job), last class $last): $runText" -Key $Key -Max 2000
    } elseif ($o.Outcome -ne 'ok') { $o.ErrorText = ConvertTo-EpsUplinkRedacted -Text $(if ($codeText) { $codeText } else { $runText }) -Key $Key -Max 2000 }
    # 2.1.116 RUN-ITEMS-1: the items the run handled (SummaryJson.Items: items = the total, items<Kind> per kind) after the run's own
    # counts - a long run is read against its work (time per item); Counts is a free list of whole numbers (at most 40 keys)
    $cc = [ordered]@{ objects = $Run.Objects; planned = $Run.Planned; overwrites = $Run.Overwrites; applied = $Run.Applied; failed = $Run.Failed; skipped = $Run.Skipped }
    $ic = ConvertTo-EpsRunItemCounts -Json $Run.ItemsJson; foreach ($k in $ic.Keys) { if (-not $cc.Contains($k)) { $cc[$k] = $ic[$k] } }
    if ($ends) { foreach ($k in $ends.Counts.Keys) { $cc[$k] = $ends.Counts[$k] } }
    $c = Limit-EpsUplinkCounts $cc
    if ($c.Count) { $o.Counts = $c }
    # TRANSIENT-RETRY-1: the Update run's own Retry (SummaryJson, Get-EpsUpdateRetry) on a run that did not succeed - exactly
    # Invardia's keys, each checked; the closed field list keeps it off the wire until Invardia accepts it (server-first)
    $rt = ConvertTo-EpsUplinkRetry -Json $Run.RetryJson -NowUtc $NowUtc
    if ($rt -and $o.Outcome -ne 'ok' -and "$($Run.Job)" -eq 'Update') { $o.Retry = $rt; if ($Streak -ge 1) { $o.Retry.attempt = [math]::Min(1000, $Streak) } }
    # RUN-MONITOR-STALE-1 (Invardia 2026-11-15): EndedUtc = the run's OWN end (eps.Run.EndedAtUtc), never the send time -
    # a replayed old run is then stored, not ticketed (LastSeenUtc stays the envelope's send clock on every kind). The
    # closed field list carries it once Invardia's contract accepts it (server-first)
    $eu = ConvertTo-EpsUplinkIso $Run.EndedAtUtc
    if ($eu) { $o.EndedUtc = $eu }
    Select-EpsUplinkRecord $o
}
function ConvertTo-EpsRetryNextTry {
    <# PURE. 2.1.136 RETRY-NEXTTRY-1: a time -> 'yyyy-MM-ddTHH:mm:ssZ' (UTC) when it is not more than 7 days after -NowUtc; else
       $null. Here (EPS-Uplink, loaded by every job) so the update job (Get-EpsUpdateRetry) and the record builder share it. A string must already be ISO 8601 UTC ending in Z (a run's stored value read back). #>
    param($Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    $d = $null
    if ($Value -is [datetime]) { $d = if ($Value.Kind -eq 'Local') { $Value.ToUniversalTime() } else { [datetime]::SpecifyKind($Value, 'Utc') } }
    elseif ("$Value" -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$') { $x = [datetime]::MinValue; if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$x)) { $d = [datetime]::SpecifyKind($x, 'Utc') } }
    if (-not $d) { return $null }
    $now = if ($NowUtc.Kind -eq 'Local') { $NowUtc.ToUniversalTime() } else { [datetime]::SpecifyKind($NowUtc, 'Utc') }
    if (($d - $now).TotalDays -gt 7) { return $null }
    $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

$script:EpsUplinkRetryCauses = @('arm-409', 'image-pull-timeout', 'queue-start-timeout', 'request-timeout', 'throttled', 'server-error', 'other')
function ConvertTo-EpsUplinkRetry {
    # PURE. SummaryJson.Retry -> Invardia's Retry { transient, priorVersion, priorHealthy, willRetry, cause } or $null when
    # any part is not the contract's (never a partial object: Invardia refuses the whole record on one bad value)
    # 2.1.136 RETRY-NEXTTRY-1: the optional nextTryUtc (ISO 8601 UTC, Z, at most 7 days ahead) - a bad one is dropped alone
    param($Json, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Json -or $Json -is [DBNull]) { return $null }
    $r = try { "$Json" | ConvertFrom-Json } catch { $null }
    if (-not $r -or $r.transient -ne $true -or $r.priorHealthy -isnot [bool] -or $r.willRetry -isnot [bool]) { return $null }
    if ("$($r.priorVersion)" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or $script:EpsUplinkRetryCauses -notcontains "$($r.cause)") { return $null }
    $o = [ordered]@{ transient = $true; priorVersion = "$($r.priorVersion)"; priorHealthy = [bool]$r.priorHealthy; willRetry = [bool]$r.willRetry; cause = "$($r.cause)" }
    if ($r.PSObject.Properties['nextTryUtc']) { $nt = ConvertTo-EpsRetryNextTry -Value $(if ($r.nextTryUtc -is [datetime]) { $r.nextTryUtc } else { "$($r.nextTryUtc)" }) -NowUtc $NowUtc; if ($nt) { $o.nextTryUtc = $nt } }
    $o
}

# the jobs that run every few minutes: a good run of theirs is never sent (the heartbeat says them); a failure, a warning (PartlyFailed)
# and the first good run after one are. SIGNIN-WATCH-1: + SignInWatch (every 5 minutes)
$script:EpsUplinkQuietJobs = @('Tick', 'SupportAccess', 'SignInWatch')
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
        -not ("$($_.Job)" -in $script:EpsUplinkQuietJobs -and "$($_.Status)" -eq 'Succeeded' -and "$($_.AfterBad)" -ne '1') -and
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
    # 2.1.160: the good runs of the two jobs that run every few minutes are not sent - but the FIRST good one after a run that was told is: it ends that problem
    $afterBad = "EXISTS (SELECT 1 FROM (SELECT TOP (1) b.Status, b.HeldReason FROM eps.Run b WHERE b.Job = eps.Run.Job AND b.Status <> N'Running' AND b.EndedAtUtc < eps.Run.EndedAtUtc AND b.StartedAtUtc > DATEADD(DAY, -2, eps.Run.StartedAtUtc) ORDER BY b.EndedAtUtc DESC) z WHERE z.Status IN (N'Failed', N'PartlyFailed') OR z.HeldReason LIKE N'queue retry:%')"
    for ($pg = 0; $pg -lt $pages; $pg++) {
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $since } -Query "SELECT TOP ($([int]$Top)) RunId, Job, Status, StartedAtUtc, EndedAtUtc, HeldReason, Objects, Planned, Overwrites, Applied, Failed, Skipped, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Codes') END AS Codes, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Sources') END AS Sources, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.StaleParts') END AS StaleParts, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.MissingRules') END AS MissingRules,CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.FailedConditions') END AS FailedConditions, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.PartialKind') END AS PartialKind, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Retry') END AS RetryJson, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Items') END AS ItemsJson, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_QUERY(SummaryJson, '$.Ends') END AS EndsJson, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.Version') END AS RunVersion, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.FirstError') END AS FirstError,CASE WHEN Job IN (N'Tick', N'SupportAccess', N'SignInWatch') AND Status = N'Succeeded' AND $afterBad THEN 1 ELSE 0 END AS AfterBad FROM eps.Run WHERE EndedAtUtc IS NOT NULL AND EndedAtUtc $(if ($pg) { '>=' } else { '>' }) @s AND Status <> 'Running' AND Job <> N'Uplink' AND NOT (Job IN (N'Tick', N'SupportAccess', N'SignInWatch') AND Status = N'Succeeded' AND ISNULL(HeldReason, N'') NOT LIKE N'queue retry:%' AND NOT $afterBad) AND (HeldReason IS NULL OR (HeldReason NOT LIKE 'stalled (stopping)%' AND HeldReason NOT LIKE 'stopped from outside (closing)%')) ORDER BY EndedAtUtc")   # STALL-1: reported once its outcome (started once more or not) is written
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
    # -Failed (2.1.138 ALERTS-READ-1): a dictionary that gets <source> = <why> for every source that could not be read
    # ($script:EpsAlertParts, EPS-Mail.ps1) - a source that was not read is never "nothing open"
    # -PerJob (2.1.138 ALERT-MAIL-1, the alert mails only): one alert PER failing job, each with its own Key (<alert id>|<job>), so a second
    # failing job is a problem of its own; the heartbeat's Alerts list too (one item per type + object: a list that names only the worst
    # job is not complete). Without it one alert per id - the separate alert records to Invardia stay as they are
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [System.Collections.IDictionary]$Failed = @{}, [switch]$PerJob)
    $out = [System.Collections.Generic.List[object]]::new()
    $miss = { param($part, $err) $Failed["$part"] = (("$($err.Exception.Message)") -split "`n")[0] }
    # gap (b): the worst job whose last runs did not complete, 3+ in a row (each job's last 10 finished runs, 14 days)
    try {
        $rfRows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @'
SELECT Job, Status, HeldReason, EndedAtUtc, PartialKind FROM (
  SELECT Job, Status, HeldReason, EndedAtUtc, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.PartialKind') END AS PartialKind, ROW_NUMBER() OVER (PARTITION BY Job ORDER BY EndedAtUtc DESC) AS rn
  FROM eps.Run WHERE EndedAtUtc IS NOT NULL AND Status <> 'Running' AND Job <> 'Uplink' AND EndedAtUtc > DATEADD(DAY, -14, SYSUTCDATETIME())) x
WHERE rn <= 10 ORDER BY Job, EndedAtUtc DESC
'@)
        $rf = if (-not $PerJob) { Get-EpsRepeatFailureAlert -Rows $rfRows }
        if ($rf) { $out.Add($rf) }
        # THROTTLE-IS-NORMAL (2.1.103): the one alert for throttling - the job is STUCK (Mail.ThrottleStuckHours, default 6).
        # Not in Invardia's alert catalogue (New-EpsUplinkAlertRecord leaves it out): mailed, on the app's alert list and in
        # the heartbeat's Alerts block
        $tsh = $script:EpsThrottleStuckHoursDefault
        if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { try { $v = 0.0; if ([double]::TryParse("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Mail.ThrottleStuckHours' -Default '6')", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$v) -and $v -ge 1) { $tsh = $v } } catch { & $miss 'stuck threshold' $_ } }
        $ts = if (-not $PerJob) { Get-EpsThrottleStuckAlert -Rows $rfRows -NowUtc $NowUtc -Hours $tsh }
        if ($ts) { $out.Add($ts) }
        # ALERT-QUIET-1 (2.1.103): a job scheduled once a day or less is open at its FIRST failed run (app + mail + heartbeat;
        # not in Invardia's alert catalogue, so its own alert record is never sent)
        $daily = @(@(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Job, Schedule FROM eps.JobSchedule' } catch { & $miss 'job schedules' $_; @() }) | Where-Object { $_ -and (Test-EpsScheduleDailyOrRarer -Schedule "$($_.Schedule)") } | ForEach-Object { "$($_.Job)" })
        if ($PerJob) { foreach ($ja in @(Get-EpsJobAlertsEach -Rows $rfRows -DailyJobs $daily -NowUtc $NowUtc -ThrottleHours $tsh)) { $out.Add($ja) } }
        $df = if (-not $PerJob) { Get-EpsDailyFailureAlert -Rows $rfRows -DailyJobs $daily -Skip @(if ($rf) { @($rfRows | Where-Object { ((Get-EpsUplinkJobId "$($_.Job)") -replace '^eps-', '') -eq "$($rf.Job)" } | ForEach-Object { "$($_.Job)" } | Select-Object -Unique) }) }
        if ($df) { $out.Add($df) }
        # 2.1.160: a job that runs often and was stopped from outside: its next run is good, so none of the rules above ever says it - the mails and the app do
        if ($PerJob) {
            $so = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Job, HeldReason, EndedAtUtc FROM eps.Run WHERE Status = N'Failed' AND EndedAtUtc > DATEADD(DAY, -1, SYSUTCDATETIME()) AND ((HeldReason LIKE N'stopped from outside%' AND HeldReason NOT LIKE N'stopped from outside (closing)%') OR HeldReason LIKE N'ended by its own time limit%')")
            foreach ($sa in @(Get-EpsStoppedOutsideAlerts -Rows $so -Skip @($out | ForEach-Object { "$($_.Object)" }))) { if ($sa) { $out.Add($sa) } }
        }
    } catch { & $miss 'job runs' $_ }
    # ALERT-QUIET-1: a SILENT run (no progress for 60 min) - the run the long-run check judged stalled
    try { $sr = Get-EpsSilentRunAlert -LongRun (Get-EpsUplinkLongRun -ConnectionString $ConnectionString -NowUtc $NowUtc); if ($sr) { if ($PerJob) { $sr.Key = "$($sr.AlertId)|$($sr.Object)" }; $out.Add($sr) } } catch { & $miss 'running jobs' $_ }
    # BUILD-STOP-ALERT: an update that stopped before the roll alerts at ONCE (not after 3 runs)
    try {
        $us = Get-EpsUpdateStopAlert -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) Status, HeldReason, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND Status <> 'Running' AND EndedAtUtc IS NOT NULL AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY EndedAtUtc DESC")
        if ($us) { $out.Add($us) }
    } catch { & $miss 'update stops' $_ }
    # STALE-RUN-1 (2.1.89): the newest update gave up waiting for running jobs - open until an update run is no longer a give-up
    try {
        $ub = Get-EpsUpdateBlockedAlert -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) Status, HeldReason, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND Status <> 'Running' AND EndedAtUtc IS NOT NULL ORDER BY EndedAtUtc DESC")
        if ($ub) { $out.Add($ub) }
    } catch { & $miss 'update waits' $_ }
    # 2.1.104 LICENCE-REFUSED-ALERT-1: a licence refused here (EPS-Licence Get-EpsLicenceRefused) - the id eps.licence.refused is
    # in Invardia's catalogue, so it is raised (2.1.160; before, the id was missing in the list above and nobody was told)
    if ($script:EpsUplinkLists.AlertId -contains 'eps.licence.refused' -and (Get-Command Get-EpsLicenceRefused -ErrorAction SilentlyContinue)) {
        try { [void](Get-EpsStoredLicence -ConnectionString $ConnectionString)   # (Get-EpsLicenceRefused never throws: the read that can fail, first)
              $lr = Get-EpsLicenceRefusedAlert -Refused (Get-EpsLicenceRefused -ConnectionString $ConnectionString) -NowUtc $NowUtc; if ($lr) { $out.Add($lr) } } catch { & $miss 'licence' $_ }
    }
    # 2.1.160: a licence near its end - told once at 30, 7 and 1 day(s) (its Stage), read from the licence stored now
    if (Get-Command Get-EpsLicenceEndAlert -ErrorAction SilentlyContinue) {
        try { $le = Get-EpsLicenceEndAlert -Licence (Get-EpsLicenceNow -ConnectionString $ConnectionString) -NowUtc $NowUtc; if ($le) { $out.Add($le) } } catch { & $miss 'licence' $_ }
    }
    # 2.1.139 SIGNED-MODE-VISIBLE-1: the mode of signed requests changed outside the product - PROPOSED id, raised only once it is in
    # Invardia's closed list (as eps.licence.refused)
    if ($script:EpsUplinkLists.AlertId -contains 'eps.security.mode-changed-outside') {
        try { $smo = Get-EpsSignedModeOutsideAlert -Row (Get-EpsUplinkSignedRequestsRow -ConnectionString $ConnectionString); if ($smo) { $out.Add($smo) } } catch { & $miss 'signed requests' $_ }
    }
    # 2.1.111 CUSTOMER-TRUST-LAYER-1: the customer's own root certificates - expiry at 30 / 14 / 7 / 0 days, and set but not
    # carried (the update job's stored block; not in Invardia's alert catalogue - Invardia reads the heartbeat's TrustLayer)
    try {
        $tlb = ConvertFrom-EpsUplinkTrustLayer -Text "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'trust.layer'")" -NowUtc $NowUtc
        foreach ($ta in @(Get-EpsTrustLayerAlerts -Block $tlb -NowUtc $NowUtc)) { if ($ta) { $out.Add($ta) } }
    } catch { & $miss 'root certificates' $_ }
    # gap (a): records skipped after 3 refusals in a row - open for 24 h after the last skip
    try {
        $sk = Get-EpsUplinkSkippedAlert -Value "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'uplink.skipped'")" -NowUtc $NowUtc
        if ($sk) { $out.Add($sk) }
    } catch { & $miss 'support link' $_ }
    try {
    $t = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT COUNT(*) AS N, SUM(CASE WHEN Severity = 'High' THEN 1 ELSE 0 END) AS H, MIN(FoundAtUtc) AS F, MIN(CASE WHEN Severity = 'High' THEN FoundAtUtc END) AS FH, SUM(CASE WHEN Attribute = N'breakGlassGone' THEN 1 ELSE 0 END) AS G FROM eps.TamperEvent WHERE Status = 'Open'")[0]
    $n = [int]$t.N; $h = if ($t.H -is [DBNull] -or $null -eq $t.H) { 0 } else { [int]$t.H }
    # 2.1.147 BG-GONE-1: of them the break-glass accounts deleted or disabled in Entra - no changed tag, said in their own words
    $g = if ($t.G -is [DBNull] -or $null -eq $t.G) { 0 } else { [int]$t.G }; $n -= $g; $h -= $g
    if ($n -gt 0) {
        $out.Add(@{ AlertId = 'eps.tamper.foreign-change'; Severity = 'warning'; Area = 'tamper'; Job = 'tampermonitor'; Measured = [ordered]@{ events = $n; high = $h }; FirstSeenUtc = $t.F; Page = 'tamper'
            ActionText = "$n change(s) to watched tag attributes were not made by Entra Policy Suite and are still open. Review them on the Tamper page: accept or restore each." })
    }
    if ($h + $g -gt 0) {
        $gt = if ($g) { "$g break-glass account(s) on your list are deleted or disabled in Entra. Restore or enable them in Entra, or take them off the list - the Tamper page says which." }
        $ht = if ($h) { "$h open foreign change(s) set a high-severity tag value, which can change who Conditional Access applies to. Review them at once on the Tamper page." }
        $out.Add(@{ AlertId = 'eps.tamper.high'; Severity = 'critical'; Area = 'tamper'; Job = 'tampermonitor'; Measured = [ordered]@{ events = $n + $g; high = $h + $g }; FirstSeenUtc = $t.FH; Page = 'tamper'
            ActionText = (@($gt, $ht) | Where-Object { $_ }) -join ' ' })
    }
    } catch { & $miss 'tamper events' $_ }
    $text = @{
        Drift      = @('eps.ca.drift', 'warning', 'adopted Conditional Access policy(ies) changed in the tenant since they were adopted. Review the change on the Conditional Access page.')
        Missing    = @('eps.ca.policy-deleted', 'warning', 'adopted Conditional Access policy(ies) no longer exist in the tenant. Review on the Conditional Access page.')
        BreakGlass = @('eps.ca.breakglass-exclusion-missing', 'critical', 'Conditional Access policy(ies) do not exclude the break-glass accounts or group. Add the exclusion in the tenant.')
    }
    try {
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Kind, COUNT(DISTINCT PolicyId) AS N, MIN(FirstSeenUtc) AS F FROM eps.CaFinding WHERE Status = 'Open' GROUP BY Kind")) {
        $x = $text["$($r.Kind)"]; if (-not $x -or [int]$r.N -lt 1) { continue }
        $out.Add(@{ AlertId = $x[0]; Severity = $x[1]; Area = 'ca'; Job = 'caanalyzer'; Measured = [ordered]@{ policies = [int]$r.N }; FirstSeenUtc = $r.F; Page = 'ca'; ActionText = "$([int]$r.N) $($x[2])" })
    }
    } catch { & $miss 'Conditional Access findings' $_ }
    try {
    $seen = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT MAX(LastSeenUtc) FROM eps.WorkerHeartbeat'
    if ($seen -and $seen -isnot [DBNull]) {
        $mins = [int][math]::Floor(($NowUtc - [datetime]::SpecifyKind([datetime]$seen, 'Utc')).TotalMinutes)
        if ($mins -gt $script:EpsUplinkWorkerSilentMinutes) {
            $out.Add(@{ AlertId = 'eps.worker.silent'; Severity = 'warning'; Area = 'worker'; Job = 'tick'; Measured = [ordered]@{ minutesSilent = $mins }; FirstSeenUtc = ([datetime]$seen).AddMinutes($script:EpsUplinkWorkerSilentMinutes); Page = 'overview'
                ActionText = "The hybrid worker has not reported for $mins minutes. Changes for AD-synced users wait until it runs again; check the worker's scheduled task on its server." })
        }
    }
    } catch { & $miss 'hybrid worker' $_ }
    @($out)
}

function Get-EpsJobAlertsEach {
    <# PURE. 2.1.138 ALERT-MAIL-1 point 2 (Invardia's audit: "a second failing job gets its own mail while the first is still open"): the same three
       job rules (3 runs in a row, stuck by throttling, a daily job's first failure), asked for EACH job on its own -> one alert per failing job,
       Key = <alert id>|<job>. A job in the 3-in-a-row alert is not also in the daily one. #>
    param([object[]]$Rows = @(), [string[]]$DailyJobs = @(), [datetime]$NowUtc = [datetime]::UtcNow, [double]$ThrottleHours = $script:EpsThrottleStuckHoursDefault)
    foreach ($g in @($Rows | Where-Object { $_ } | Group-Object { "$($_.Job)" })) {
        $rep = Get-EpsRepeatFailureAlert -Rows @($g.Group)
        foreach ($a in @($rep, (Get-EpsThrottleStuckAlert -Rows @($g.Group) -NowUtc $NowUtc -Hours $ThrottleHours), $(if (-not $rep) { Get-EpsDailyFailureAlert -Rows @($g.Group) -DailyJobs $DailyJobs }))) {
            if (-not $a) { continue }
            $a.Key = "$($a.AlertId)|$($g.Name)"; $a.Object = "$($g.Name)"; $a
        }
    }
}

function Get-EpsStoppedOutsideAlerts {
    <# PURE. 2.1.160: the runs of the last 24 hours that were stopped from outside (Job, HeldReason, EndedAtUtc) -> one alert per job (-Skip = the jobs that have an alert
       already). Open until a day went by without one. The id is only for the mails, the app and the open list: Invardia gets each run with its code. #>
    param([object[]]$Rows = @(), [string[]]$Skip = @())
    foreach ($g in @($Rows | Where-Object { $_ -and $_.Job } | Group-Object { "$($_.Job)" })) {
        if ($Skip -contains $g.Name) { continue }
        $r = @($g.Group | Sort-Object { [datetime]$_.EndedAtUtc }); $l = $r[-1]
        $step = if ("$($l.HeldReason)" -match 'while it was at: (.{1,120}?)\. It began') { ", while it was at: $($Matches[1])" }
        $sign = if ("$($l.HeldReason)" -match 'gave its last sign at (\d{4}-\d\d-\d\d \d\d:\d\d UTC)') { ", the last sign at $($Matches[1])" } elseif ("$($l.HeldReason)" -match 'It began at (\d{4}-\d\d-\d\d \d\d:\d\d UTC)') { ", the last one began at $($Matches[1])" }
        $who = if ($g.Name -eq 'Tick') { 'engine check' } else { "$($g.Name) job" }
        $jid = (Get-EpsUplinkJobId $g.Name) -replace '^eps-', ''; if ($script:EpsUplinkLists.AlertJob -notcontains $jid) { $jid = 'engine' }
        $own = "$($l.HeldReason)" -match '^ended by its own time limit'; $how = if ($own) { 'ended by its own time limit' } else { 'stopped from outside' }; $n = @($r | Where-Object { ("$($_.HeldReason)" -match '^ended by its own time limit') -eq $own }).Count
        @{ AlertId = 'eps.job.stopped-outside'; Key = "eps.job.stopped-outside|$($g.Name)"; Object = $g.Name; Severity = 'warning'; Area = 'job'; Job = $jid; Measured = [ordered]@{ runs = $r.Count }; FirstSeenUtc = $r[0].EndedAtUtc; Page = 'runs'; Title = "The $who was $how"
           ActionText = "The $who was $how $(if ($n -eq 1) { 'once' } else { "$n times" }) in the last 24 hours$step$sign. $(if ($own) { 'It waited on one step that did not answer.' } else { 'It left no error, so the cause is not known; most often the memory ran out.' }) Its next run goes on by itself." }
    }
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
        # 2.1.136: saved changes that cannot be taken are alerted at the FIRST such run, before every other streak (nothing the admin
        # saves is applied until it is fixed)
        if ($n -ge 1 -and (Test-EpsConfigClaimRefused -Job "$($g.Name)" -Status "$($runs[0].Status)" -Text "$($runs[0].HeldReason)")) { $worst = @{ Job = "$($g.Name)"; N = $n; First = $runs[$n - 1].EndedAtUtc; Class = 'sql'; Claim = $true }; break }
        if ($n -lt $script:EpsRepeatFailureRuns) { continue }
        # THROTTLE-IS-NORMAL (2.1.103): a streak of runs that ALL failed by throttling is never this alert - only the stuck one
        $nc = @($runs | Where-Object { "$($_.Status)" -ne 'Cancelled' } | Select-Object -First $n)
        if (-not @($nc | Where-Object { -not (Test-EpsThrottledRun $_) }).Count) { continue }
        $cls =Get-EpsUplinkErrorClass -Status "$($runs[0].Status)" -Text "$($runs[0].HeldReason)" -Job "$($g.Name)" -PartialKind "$($runs[0].PartialKind)"
        if ($cls.FixKind -eq 'customer-config') { continue }
        if (-not $worst -or $n -gt $worst.N) { $worst = @{ Job = "$($g.Name)"; N = $n; First = $runs[$n - 1].EndedAtUtc; Class = $(if ($cls.ErrorClass) { $cls.ErrorClass } else { 'gave up' }) } }
    }
    if (-not $worst) { return $null }
    $jid = (Get-EpsUplinkJobId $worst.Job) -replace '^eps-', ''
    if ($script:EpsUplinkLists.AlertJob -notcontains $jid) { $jid = 'engine' }
    @{ AlertId = 'eps.job.repeat-failure'; Severity = 'warning'; Area = 'job'; Job = $jid; Measured = [ordered]@{ runs = [int]$worst.N }; FirstSeenUtc = $worst.First; Page = 'runs'
       ActionText = $(if ($worst.Claim) { 'Changes saved in the web app are not applied: the Config job could not take them from the queue. Open Jobs & runs for the log. The alert ends when a run completes.' }
                      else { "The $($worst.Job) job did not complete its last $($worst.N) runs (last: $($worst.Class)). Open Jobs & runs for the log. The alert ends when a run completes." }) }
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
    # (Invardia ruling 2026-12-18: a stop that WAITS for the database setup identity is eps.update.blocked, sent at once by the
    # update job - never also eps.update.stopped; it neither opens nor closes this alert)
    $neutral = "waited \d{1,4} min for running jobs|not installed: the release read again after the hold|the check did not complete|is available on ring \d \(running [^)]*\); not installed|update waits for the database setup identity: |^stopped from outside|the download link expired"
    $real = @($runs | Where-Object { "$($_.HeldReason)" -notmatch $neutral })
    if (-not $real.Count) { return $null }
    $m = [regex]::Match("$($real[0].HeldReason)", $rx)
    if (-not $m.Success) { return $null }
    $ver = $m.Groups[1].Value; $n = 0
    foreach ($r in $real) { $x = [regex]::Match("$($r.HeldReason)", $rx); if ($x.Success -and $x.Groups[1].Value -eq $ver) { $n++ } else { break } }
    @{ AlertId = 'eps.update.stopped'; Severity = 'critical'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ runs = $n }; FirstSeenUtc = $real[$n - 1].EndedAtUtc; Page = 'runs'
       ActionText = "The update to $ver stopped while preparing the new version ($($m.Groups[2].Value)), so this installation keeps running its current version." }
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
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install' } }
        if (-not "$Key".Trim()) { return @{ Sent = $false; Reason = 'no install key - nothing is sent to Invardia' } }
        $prev = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (10) Status, HeldReason, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND Status <> 'Running' AND EndedAtUtc IS NOT NULL AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY EndedAtUtc DESC")
        $a = Get-EpsUpdateStopAlert -Rows (@($Stop) + $prev)
        if (-not $a) { return @{ Sent = $false; Reason = 'not a stop before the roll' } }
        $stName = "alert:$($a.AlertId)"
        $ep = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $stName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
        $last = if ($ep) { ConvertFrom-EpsUplinkTime "$($ep.sentUtc)" }
        # review: a real update that did NOT stop, finished after that send, ended the episode even if no uplink run closed it -
        # this stop is a NEW episode and goes now (never silent for the rest of the repeat window)
        $rxStop = "stopped at '(download|verify|build|migrate)'"; $rxNeutral = "waited \d{1,4} min for running jobs|not installed: the release read again after the hold|the check did not complete|is available on ring \d \(running [^)]*\); not installed|update waits for the database setup identity: |^stopped from outside|the download link expired"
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
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install' } }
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
function Get-EpsRightsHoldAlert {
    <# PURE. CHANGE-PREREQ-1 point 6 (d) (Invardia rulings 2026-12-11; 2.1.121): the ONE alert for a feature update held 24 h by
       the rights gate - in the closed catalogue as eps.update.blocked (warning, area update, job update; the update was not
       installed), Measured minutesWaited = the minutes held; the action text says what holds it and the Support-app step
       (never an identity's grant detail beyond the roles named). -HeldSinceUtc = the first held run. #>
    param([string]$ToVersion, $HeldSinceUtc, [string[]]$Roles = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $since = $null
    if ($HeldSinceUtc -is [datetime]) { $since = $HeldSinceUtc.ToUniversalTime() }
    else { $d0 = [datetime]::MinValue; if ("$HeldSinceUtc".Trim() -and [datetime]::TryParse("$HeldSinceUtc", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d0)) { $since = $d0 } }
    if ($null -eq $since) { $since = $NowUtc.ToUniversalTime() }
    $mins = [int][math]::Max(0, [math]::Floor(($NowUtc.ToUniversalTime() - $since).TotalMinutes))
    $rl = @($Roles | Where-Object { "$_" -match '^[a-z][a-zA-Z-]{0,30}$' } | Sort-Object -Unique)
    @{ AlertId = 'eps.update.blocked'; Severity = 'warning'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ minutesWaited = $mins }; FirstSeenUtc = $since; Page = 'runs'
       # RIGHTS-WARN-1 (owner 2026-12-18): a warning - the update was NOT stopped; the alert id stays (Invardia's closed catalogue)
       ActionText = "A right that version $(if ("$ToVersion" -match '^\d+\.\d+\.\d+$') { $ToVersion } else { 'the new version' }) needs has been missing or could not be read for $([int][math]::Floor($mins / 60)) hours$(if ($rl.Count) { " (setup step$(if ($rl.Count -gt 1) { 's' }) $(@($rl | ForEach-Object { "live-rights-$_" }) -join ', '))" }). Updates were not stopped; a step that needs the right waits for it. Invardia support grants it with the Support app." }
}
$script:EpsUpdateDbWaitRx = '^update waits for the database setup identity: '
function Get-EpsUpdateDbWaitAlert {
    <# PURE. Invardia ruling 2026-12-18 (RIGHTS-WARN-1 follow-up; the alert id eps.update.blocked kept, its text says what really
       happened): a CODE update that stops because the database setup identity is missing or not in the SQL admin group -> ONE
       eps.update.blocked (warning) with the plain reason: "Update to X waits: <reason>". -Reason = the apply's own reason (it
       starts with "update waits for the database setup identity: "); anything else -> $null. #>
    param([string]$ToVersion, [string]$Reason, [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$Reason" -notmatch $script:EpsUpdateDbWaitRx) { return $null }
    $why = ("$Reason" -replace $script:EpsUpdateDbWaitRx, 'the database setup identity ').Trim()
    if ($why.Length -gt 600) { $why = $why.Substring(0, 597) + '...' }
    @{ AlertId = 'eps.update.blocked'; Severity = 'warning'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ minutesWaited = 0 }; FirstSeenUtc = $NowUtc.ToUniversalTime(); Page = 'runs'
       ActionText = "Update to $(if ("$ToVersion" -match '^\d+\.\d+\.\d+$') { $ToVersion } else { 'the new version' }) waits: $why. The installation keeps running its current version; image updates are not stopped by this. The update installs by itself at its next run once this is fixed." }
}
function Send-EpsUpdateDbWaitAlertNow {
    <#
      Invardia ruling 2026-12-18: the database-setup stop of a code update is sent AT ONCE (never after 24 h, never silent) by the
      update job, through the uplink path (the same record, key and closed lists) as eps.update.blocked with the plain reason. Sent
      again only when the version or the reason changed, or after the uplink's repeat window (24 h) - never on every hourly run.
      Off with Uplink.Enabled / Uplink.Alerts.Enabled = false; no install key = nothing sent. Never throws: @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$ToVersion, [string]$Reason, [string]$Key, [string]$TenantId = "$env:EPS_TENANT_ID", [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $a = Get-EpsUpdateDbWaitAlert -ToVersion $ToVersion -Reason $Reason -NowUtc $NowUtc
        if (-not $a) { return @{ Sent = $false; Reason = 'not a database-setup wait' } }
        $set = { param($nm) if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $nm -Default 'true')" } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $nm } -Query "SELECT ISNULL((SELECT Value FROM eps.Setting WHERE Name = @n), N'true')")" } }
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install' } }
        if (-not "$Key".Trim()) { return @{ Sent = $false; Reason = 'no install key - nothing is sent to Invardia' } }
        $stName = 'alert:eps.update.blocked:dbsetup'; $what = "$ToVersion|$($a.ActionText)"
        $ep = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $stName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
        $last = if ($ep) { ConvertFrom-EpsUplinkTime "$($ep.sentUtc)" }
        if ($last -and "$($ep.what)" -ceq $what -and ($NowUtc - $last).TotalHours -lt $script:EpsUplinkAlertRepeatHours) { return @{ Sent = $false; Reason = "already sent at $($ep.sentUtc) for this version and reason" } }
        $rec = New-EpsUplinkAlertRecord -Alert $a -Count 1 -Version $Version -TenantId $TenantId -Key $Key -NowUtc $NowUtc
        if (-not $rec) { return @{ Sent = $false; Reason = 'the alert is not in the closed lists' } }
        $r = Send-EpsUplinkRecord -Record $rec -Key $Key
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "not sent ($($r.Reason)) - the next update run tries again" } }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name $stName -Value (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc); what = $what } | ConvertTo-Json -Compress)
        @{ Sent = $true; Reason = "eps.update.blocked (database setup identity) sent to Invardia at once ($($r.Reason))" }
    } catch { @{ Sent = $false; Reason = "not sent ($((("$($_.Exception.Message)") -split "`n")[0])) - the next update run tries again" } }
}
function Send-EpsImageFallbackStopAlertNow {
    <#
      2.1.155 review A (2): the updater put the released image back on caj-eps-image-patch twice and the job broke again - the
      converge stopped (no third write, FallbackStopped). ONE alert per released image through the uplink path (the same record,
      key and closed lists): eps.job.repeat-failure, warning, the plain reason. Never sent again for the same image. Off with
      Uplink.Enabled / Uplink.Alerts.Enabled = false; no install key = nothing sent. Never throws: @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$Reason, [string]$Image, [string]$Key, [string]$TenantId = "$env:EPS_TENANT_ID", [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not "$Reason".Trim()) { return @{ Sent = $false; Reason = 'nothing stopped' } }
        $set = { param($nm) if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $nm -Default 'true')" } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $nm } -Query "SELECT ISNULL((SELECT Value FROM eps.Setting WHERE Name = @n), N'true')")" } }
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install' } }
        if (-not "$Key".Trim()) { return @{ Sent = $false; Reason = 'no install key - nothing is sent to Invardia' } }
        $stName = 'alert:eps.job.repeat-failure:image-fallback'
        $ep = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $stName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
        if ($ep -and "$($ep.what)" -ceq "$Image") { return @{ Sent = $false; Reason = "already sent at $($ep.sentUtc) for this image" } }
        $txt = "$Reason".Trim(); if ($txt.Length -gt 600) { $txt = $txt.Substring(0, 597) + '...' }
        $a = @{ AlertId = 'eps.job.repeat-failure'; Severity = 'warning'; Area = 'update'; Job = 'update'; Measured = [ordered]@{ runs = 2 }; FirstSeenUtc = $NowUtc.ToUniversalTime(); Page = 'runs'; ActionText = $txt }
        $rec = New-EpsUplinkAlertRecord -Alert $a -Count 1 -Version $Version -TenantId $TenantId -Key $Key -NowUtc $NowUtc
        if (-not $rec) { return @{ Sent = $false; Reason = 'the alert is not in the closed lists' } }
        $r = Send-EpsUplinkRecord -Record $rec -Key $Key
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "not sent ($($r.Reason)) - the next update run tries again" } }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name $stName -Value (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc); what = "$Image" } | ConvertTo-Json -Compress)
        @{ Sent = $true; Reason = "eps.job.repeat-failure (the image update job's fallback stopped) sent to Invardia ($($r.Reason))" }
    } catch { @{ Sent = $false; Reason = "not sent ($((("$($_.Exception.Message)") -split "`n")[0])) - the next update run tries again" } }
}
function Send-EpsRightsHoldAlertNow {
    <#
      CHANGE-PREREQ-1 point 6 (d) "at once" (the BUILD-STOP-ALERT pattern, Send-EpsUpdateBlockedAlertNow): the UPDATE JOB sends the
      one alert itself through the uplink path (the same record, key and closed lists) when its rights hold has lasted 24 h. ONE
      per hold: the caller (Step-EpsRightsHoldAlert) asks only while no alert was sent for this hold and marks it sent - never per
      run. Off with Uplink.Enabled / Uplink.Alerts.Enabled = false; no install key = nothing sent. Never throws: @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$ToVersion, $HeldSinceUtc, [string[]]$Roles = @(), [string]$Key, [string]$TenantId = "$env:EPS_TENANT_ID", [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $set = { param($nm) if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $nm -Default 'true')" } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $nm } -Query "SELECT ISNULL((SELECT Value FROM eps.Setting WHERE Name = @n), N'true')")" } }
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install' } }
        if (-not "$Key".Trim()) { return @{ Sent = $false; Reason = 'no install key - nothing is sent to Invardia' } }
        $a = Get-EpsRightsHoldAlert -ToVersion $ToVersion -HeldSinceUtc $HeldSinceUtc -Roles $Roles -NowUtc $NowUtc
        $rec = New-EpsUplinkAlertRecord -Alert $a -Count 1 -Version $Version -TenantId $TenantId -Key $Key -NowUtc $NowUtc
        if (-not $rec) { return @{ Sent = $false; Reason = 'the alert is not in the closed lists' } }
        $r = Send-EpsUplinkRecord -Record $rec -Key $Key
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "not sent ($($r.Reason)) - the next update run tries again" } }
        @{ Sent = $true; Reason = "eps.update.blocked (rights hold, $($a.Measured.minutesWaited) min) sent to Invardia once ($($r.Reason))" }
    } catch { @{ Sent = $false; Reason = "not sent ($((("$($_.Exception.Message)") -split "`n")[0])) - the next update run tries again" } }
}
function Send-EpsLicenceRefusedAlertNow {
    <#
      LICENCE-REFUSED-ALERT-1 (2.1.104) "at once" (the BUILD-STOP-ALERT pattern, Send-EpsUpdateStopAlertNow): the UPDATE JOB sends
      eps.licence.refused itself, right after its licence step refused a licence (-Refused = Get-EpsLicenceRefusedState), through
      the uplink path (the same record, key and closed lists). While the id is not in the closed list (proposed to Invardia, not in
      its catalogue yet) nothing is sent and that is said. Once per episode: not again inside the repeat window. Off with
      Uplink.Enabled / Uplink.Alerts.Enabled = false; no install key = nothing sent. Never throws: @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Refused, [string]$Version, [string]$Key, [string]$TenantId = "$env:EPS_TENANT_ID", [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $a = if (Get-Command Get-EpsLicenceRefusedAlert -ErrorAction SilentlyContinue) { Get-EpsLicenceRefusedAlert -Refused $Refused -NowUtc $NowUtc }
        if (-not $a) { return @{ Sent = $false; Reason = 'no licence was refused' } }
        if ($script:EpsUplinkLists.AlertId -notcontains $a.AlertId) { return @{ Sent = $false; Reason = "$($a.AlertId) is proposed to Invardia and not in its alert catalogue yet - not sent (the License page shows it)" } }
        $set = { param($nm) if (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue) { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $nm -Default 'true')" } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $nm } -Query "SELECT ISNULL((SELECT Value FROM eps.Setting WHERE Name = @n), N'true')")" } }
        if ((& $set 'Uplink.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'the uplink is off on this install' } }
        if ((& $set 'Uplink.Alerts.Enabled') -ne 'true') { return @{ Sent = $false; Reason = 'alerts are off on this install' } }
        if (-not "$Key".Trim()) { return @{ Sent = $false; Reason = 'no install key - nothing is sent to Invardia' } }
        $stName = "alert:$($a.AlertId)"
        $ep = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $stName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" | ConvertFrom-Json } catch { $null }
        $last = if ($ep) { ConvertFrom-EpsUplinkTime "$($ep.sentUtc)" }
        if ($last -and ($NowUtc - $last).TotalHours -lt $script:EpsUplinkAlertRepeatHours) { return @{ Sent = $false; Reason = "already sent at $($ep.sentUtc) - the uplink keeps the episode" } }
        $rec = New-EpsUplinkAlertRecord -Alert $a -Count 1 -Version $Version -TenantId $TenantId -Key $Key -NowUtc $NowUtc
        if (-not $rec) { return @{ Sent = $false; Reason = 'the alert is not in the closed lists' } }
        $r = Send-EpsUplinkRecord -Record $rec -Key $Key
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "not sent ($($r.Reason)) - the next uplink run sends it" } }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name $stName -Value (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc); seen = 0 } | ConvertTo-Json -Compress)
        @{ Sent = $true; Reason = "$($a.AlertId) sent to Invardia at once ($($r.Reason))" }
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
       hoursToNewestRing, newestRing, inProgress, replaced, what, imageLabel } ] } -> @{ Ok; Rows; GeneratedAt; Reason }. Every value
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
            inProgress = (& $flag $r.inProgress); replaced = (& $flag $r.replaced); what = (& $txt $r.what 400)
            imageLabel = (& $txt $r.imageLabel 200) })   # 2.1.119: the Microsoft image name + version as Invardia gives it ($null when absent)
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
            g = (ConvertTo-Json -InputObject @($r.rings) -Depth 3 -Compress); h = $r.hoursToNewestRing; n = $r.newestRing; i = $r.inProgress; x = $r.replaced; w = $r.what; l = $r.imageLabel } })
    $j = ConvertTo-Json -InputObject $items -Depth 4 -Compress
    $at = ConvertTo-EpsUplinkIso $NowUtc
    $st = ConvertTo-Json -Compress -InputObject ([ordered]@{ status = 'ok'; checkedAt = $at; fetchedAt = $at; generatedAt = $Result.GeneratedAt })
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $j; f = $NowUtc; st = $st; n = $script:EpsSecImgStatusName } -Query @'
SET XACT_ABORT ON; SET NOCOUNT ON; BEGIN TRAN;
DELETE FROM eps.SecurityImageRelease;
INSERT INTO eps.SecurityImageRelease (Product, Version, DetectedAtUtc, StartedAtUtc, RingsJson, HoursToNewestRing, NewestRing, InProgress, Replaced, What, ImageLabel, FetchedAtUtc)
SELECT x.p, x.v, x.d, x.s, x.g, x.h, x.n, x.i, x.x, x.w, x.l, @f FROM OPENJSON(@j) WITH (p NVARCHAR(60) '$.p', v NVARCHAR(50) '$.v', d DATETIME2 '$.d', s DATETIME2 '$.s', g NVARCHAR(1000) '$.g', h DECIMAL(12, 2) '$.h', n INT '$.n', i BIT '$.i', x BIT '$.x', w NVARCHAR(400) '$.w', l NVARCHAR(200) '$.l') AS x;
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
    # 2.1.121 (Invardia ruling, SUPPORT-CHANGE-SIGNED-1: a close is final per sessionId): the session's id - the support block's
    # sessionId, else the supportConsent's (Invardia sends it there) - a lower-case GUID, else '' (not known)
    $mem = { param($o, $n) if ($o -is [System.Collections.IDictionary]) { $o[$n] } elseif ($null -ne $o -and $o.PSObject.Properties[$n]) { $o.$n } }
    $sid = "$(if ("$(& $mem $src 'sessionId')".Trim()) { & $mem $src 'sessionId' } else { & $mem (& $mem $Body 'supportConsent') 'sessionId' })".Trim().ToLowerInvariant()
    if ($sid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $sid = '' }
    if ($state -eq 'closed') { return @{ State = 'closed'; EnvironmentId = $env; Level = ''; Reason = ''; TicketNumber = ''; OpenedBy = ''; MaxUntilUtc = $null; SessionId = $sid } }
    # ConvertFrom-Json (PowerShell 7) already turns an ISO text into a [datetime] - take either, nothing else
    $mu = $null; $rawMu = $src.maxUntil
    if ($rawMu -is [datetime]) { $mu = if ($rawMu.Kind -eq 'Local') { $rawMu.ToUniversalTime() } else { [datetime]::SpecifyKind($rawMu, 'Utc') } }
    elseif ("$rawMu" -match '^\d{4}-\d{2}-\d{2}T') { try { $mu = [datetime]::Parse("$rawMu", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { } }
    if (-not $mu) { return $null }   # an open without a valid maxUntil is not an open
    $ceil = $NowUtc.AddHours(24); if ($mu -gt $ceil) { $mu = $ceil }
    $lvl = "$($src.level)".Trim().ToLowerInvariant(); if ($lvl -notmatch '^[a-z][a-z0-9-]{1,49}$') { $lvl = '' }
    $tn = "$($src.ticketNumber)".Trim(); if ($tn -notmatch '^[A-Za-z0-9][A-Za-z0-9-]{0,39}$') { $tn = '' }
    @{ State = 'open'; EnvironmentId = $env; Level = $lvl; Reason = (& $plain $src.reason 300); TicketNumber = $tn; OpenedBy = (& $plain $src.openedBy 200); MaxUntilUtc = [datetime]::SpecifyKind($mu, 'Utc'); SessionId = $sid }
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
      consent ('<level>|<appId>') allows a session - troubleshoot (read-only) or setup (Test-EpsSupportLevelAllowsSession,
      EPS-Scheduler.ps1); read / none / no consent = recorded as a refused open.
    #>
    param([Parameter(Mandatory)]$State, [AllowEmptyString()][string]$Consent)
    if ($State.State -ne 'open') { return $State }
    $lvl = ("$Consent".Split('|'))[0]
    # 2.1.110: a troubleshoot session stays open (read-only since SHARED-METHOD-1 pick 6); admin is a separate rule
    if (Test-EpsSupportLevelAllowsSession $lvl) { return $State }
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
    $last =@(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) SupportEventId, State, AccessLevel, Reason, TicketNumber, OpenedBy, MaxUntilUtc, SessionId, EnvironmentId, ClosedBy FROM eps.SupportEvent ORDER BY SupportEventId DESC')[0]
    $sid = "$($State.SessionId)".Trim().ToLowerInvariant()
    $lastSid = if ($last -and $last.SessionId -and $last.SessionId -isnot [DBNull]) { "$($last.SessionId)".ToLowerInvariant() } else { '' }
    $nul = { param($s) if ("$s") { "$s" } else { $null } }
    # 2.1.122: the refusal of an open for a closed session is audited ONCE per session (Invardia's answer may keep saying "open"
    # for it until its own record closes - every heartbeat logs it, the audit gets one row). Never throws: an unread audit = write.
    $refuseOnce = { param([string]$key, [string]$why)
        $seen = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = "SupportEvent|$key" } -Query "SELECT COUNT(*) FROM eps.AuditEvent WHERE Action = N'support.session.refused' AND Target = @t") } catch { 0 }
        if ($seen -eq 0) {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.refused' -Actor 'Invardia (heartbeat answer)' -ActorSource 'job' -Target "SupportEvent|$key" `
                -Reason "SUPPORT-CHANGE-SIGNED-1: $why" -Outcome 'refused' -After @{ sessionId = $sid; ticket = "$($State.TicketNumber)"; openedBy = "$($State.OpenedBy)" })
        } }
    # 2.1.121 (Invardia ruling, SUPPORT-CHANGE-SIGNED-1): a support-session close is FINAL per sessionId. An open for a sessionId
    # that has a closed support event - or, after such a close, an open that names no sessionId (it cannot be shown to be new) -
    # is ignored: the session stays closed, said in the log and the audit. Only a NEW sessionId from Invardia opens a session.
    # 2.1.122: also after the Support app closed a session that had NO sessionId (its closed row carries ClosedBy 'support-app'):
    # an open without a sessionId is ignored until an answer names a new sessionId.
    if ($State.State -eq 'open') {
        $appClosed = $last -and "$($last.State)" -eq 'closed' -and "$($last.ClosedBy)" -eq 'support-app'
        $closedBefore = if ($sid) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $sid } -Query "SELECT COUNT(*) FROM eps.SupportEvent WHERE SessionId = @s AND State = N'closed'") -gt 0 }
                        else { $last -and "$($last.State)" -eq 'closed' -and ($lastSid -or $appClosed) }
        if ($closedBefore) {
            $why = if ($sid) { "support session $sid was closed - a closed session is final; only a new sessionId opens one" }
                   elseif ($lastSid) { "the open names no sessionId after session $lastSid was closed - only a new sessionId opens one" }
                   else { 'the open names no sessionId after the Invardia Support app closed the session - only a new sessionId opens one' }
            & $refuseOnce $(if ($sid) { $sid } elseif ($lastSid) { "$lastSid|no-session-id" } else { "closed-$($last.SupportEventId)|no-session-id" }) $why
            return "$($refusedLine)support: an open was IGNORED ($why) - stays closed"
        }
        # 2.1.122: a NEW sessionId replacing an open session that was never closed - the old one is recorded closed first (its own
        # row, its sessionId), so it can never open again
        if ($sid -and $last -and "$($last.State)" -eq 'open' -and $lastSid -and $lastSid -ne $sid) {
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $NowUtc; e = $(if ($last.EnvironmentId -and $last.EnvironmentId -isnot [DBNull]) { [guid]"$($last.EnvironmentId)" }); sid = $lastSid; r = "replaced by support session $sid" } `
                -Query "INSERT INTO eps.SupportEvent (ReceivedAtUtc, LastSeenUtc, State, Reason, EnvironmentId, SessionId) VALUES (@t, @t, N'closed', @r, @e, @sid)" | Out-Null
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.state.change' -Actor 'Invardia (heartbeat answer)' -ActorSource 'job' -Target "SupportEvent|$lastSid" `
                -Reason "SUPPORT-CHANGE-SIGNED-1: support session $lastSid was replaced by $sid without a close - recorded closed (final)" -Outcome 'ok' `
                -Before @{ state = 'open'; sessionId = $lastSid; ticket = "$($last.TicketNumber)" } -After @{ state = 'closed'; sessionId = $lastSid; replacedBy = $sid })
        }
    }
    # 2.1.122: a closed answer naming sessionId X while ANOTHER session Y is open closes X only (X recorded closed - it never opens
    # again) and Y stays open, said in the log
    if ($State.State -eq 'closed' -and $sid -and $last -and "$($last.State)" -eq 'open' -and $lastSid -and $lastSid -ne $sid) {
        $xClosed = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $sid } -Query "SELECT COUNT(*) FROM eps.SupportEvent WHERE SessionId = @s AND State = N'closed'") -gt 0
        if (-not $xClosed) {
            # X's closed row, then Y's open row again as the newest (the current state stays Y open) - one batch, one transaction
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $NowUtc; e = $(if ($State.EnvironmentId) { [guid]$State.EnvironmentId }); sid = $sid; y = $last.SupportEventId } -Query @'
SET XACT_ABORT ON;
BEGIN TRAN;
INSERT INTO eps.SupportEvent (ReceivedAtUtc, LastSeenUtc, State, EnvironmentId, SessionId) VALUES (@t, @t, N'closed', @e, @sid);
INSERT INTO eps.SupportEvent (ReceivedAtUtc, LastSeenUtc, State, AccessLevel, Reason, TicketNumber, OpenedBy, MaxUntilUtc, EnvironmentId, SessionId)
    SELECT ReceivedAtUtc, @t, State, AccessLevel, Reason, TicketNumber, OpenedBy, MaxUntilUtc, EnvironmentId, SessionId FROM eps.SupportEvent WHERE SupportEventId = @y AND State = N'open';
COMMIT;
'@ | Out-Null
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.state.change' -Actor 'Invardia (heartbeat answer)' -ActorSource 'job' -Target "SupportEvent|$sid" `
                -Reason "SUPPORT-CHANGE-SIGNED-1: the closed answer names support session $sid - recorded closed; session $lastSid is still open" -Outcome 'ok' -After @{ state = 'closed'; sessionId = $sid; stillOpen = $lastSid })
        }
        return "$($refusedLine)support: session $sid closed$(if ($xClosed) { ' (already recorded)' } else { ' - recorded' }); session $lastSid is still open"
    }
    # a closed state carries the session it ends (the answer's, else the open one's), so that session can never open again
    if ($State.State -eq 'closed' -and -not $sid -and $last -and "$($last.State)" -eq 'open') { $sid = $lastSid }
    $same = $last -and "$($last.State)" -eq $State.State -and ($State.State -eq 'closed' -or ("$($last.TicketNumber)" -eq "$($State.TicketNumber)" -and "$($last.OpenedBy)" -eq "$($State.OpenedBy)" -and "$($last.AccessLevel)" -eq "$($State.Level)" -and (-not $sid -or $lastSid -eq $sid)))
    if ($same) {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $last.SupportEventId; t = $NowUtc; m = $State.MaxUntilUtc } -Query 'UPDATE eps.SupportEvent SET LastSeenUtc = @t, MaxUntilUtc = @m WHERE SupportEventId = @id' | Out-Null
    } elseif ($State.State -eq 'closed' -and (-not $last -or "$($last.State)" -eq 'closed')) {
        return "$($refusedLine)support: closed (nothing was open)"
    } else {
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $NowUtc; s = $State.State; l = (& $nul $State.Level); r = (& $nul $State.Reason); n = (& $nul $State.TicketNumber); o = (& $nul $State.OpenedBy); m = $State.MaxUntilUtc; e = $(if ($State.EnvironmentId) { [guid]$State.EnvironmentId }); sid = (& $nul $sid) } `
            -Query 'INSERT INTO eps.SupportEvent (ReceivedAtUtc, LastSeenUtc, State, AccessLevel, Reason, TicketNumber, OpenedBy, MaxUntilUtc, EnvironmentId, SessionId) VALUES (@t, @t, @s, @l, @r, @n, @o, @m, @e, @sid)' | Out-Null
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.state.change' -Actor 'Invardia (heartbeat answer)' -ActorSource 'job' -Target 'SupportEvent' `
            -Reason 'framework SECAUDIT-1a: the support state Invardia reported, recorded - the support access job gives and takes the database access your support level allows' -Outcome 'ok' `
            -Before $(if ($last) { @{ state = "$($last.State)"; ticket = "$($last.TicketNumber)" } }) -After @{ state = $State.State; level = $State.Level; ticket = $State.TicketNumber; openedBy = $State.OpenedBy; maxUntilUtc = (ConvertTo-EpsUplinkIso $State.MaxUntilUtc) })
    }
    if ($State.State -eq 'open') { "support: OPEN until $(ConvertTo-EpsUplinkIso $State.MaxUntilUtc)$(if ($State.TicketNumber) { " (ticket $($State.TicketNumber))" })$(if ($State.Level) { ", level $($State.Level)" }) - recorded; the support access job gives what the support level allows" }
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
# WRITE-CALLS point 3 (b) (framework; 2.1.139): a heartbeat field Invardia refused (422 naming it) is held back for 24 hours, not only
# for the one resend - eps.UplinkState 'heartbeat.refused' = { "<Field>": "<UTC time it was refused>" }
$script:EpsUplinkHoldHours = 24
function ConvertTo-EpsUplinkHeldTime {
    # PURE. A stored time (a string, or the DateTime ConvertFrom-Json makes of it) -> UTC, or $null
    param($Value)
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $t = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t)) { return $t }
    $null
}
function Get-EpsUplinkHeldFields {
    # PURE. The heartbeat fields refused less than 24 hours ago (only fields of the newer list; a value that cannot be read = none)
    param([string]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Value".Trim()) { return @() }
    $o = try { $Value | ConvertFrom-Json -AsHashtable } catch { $null }
    if ($o -isnot [System.Collections.IDictionary]) { return @() }
    @(foreach ($k in @($o.Keys | Sort-Object)) { $t = ConvertTo-EpsUplinkHeldTime $o[$k]; if ($t -and ($NowUtc - $t).TotalHours -lt $script:EpsUplinkHoldHours -and $script:EpsUplinkNewHeartbeatFields -contains "$k") { "$k" } })
}
function New-EpsUplinkHeldValue {
    # PURE. The stored value after a refusal: the fields still held, plus -Fields refused now
    param([string]$Value, [string[]]$Fields = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{}
    $old = if ("$Value".Trim()) { try { $Value | ConvertFrom-Json -AsHashtable } catch { $null } }
    if ($old -is [System.Collections.IDictionary]) { foreach ($k in @(Get-EpsUplinkHeldFields -Value $Value -NowUtc $NowUtc)) { $o[$k] = ConvertTo-EpsUplinkIso (ConvertTo-EpsUplinkHeldTime $old[$k]) } }
    foreach ($f in @($Fields)) { $o["$f"] = ConvertTo-EpsUplinkIso $NowUtc }
    ConvertTo-Json -InputObject $o -Compress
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

# 2.1.107 (Invardia, review of f7c7e212a): the kinds 'health' and 'guard' are ON by default (owner 2026-12-08), but Invardia's
# validator does not take them from EPS yet ('health' only from HEALTH_PRODUCTS, 'guard' not in EPS_KINDS). When Invardia
# refuses such a record (Test-EpsUplinkRecordRefusal: 400 / 409 / 413 / 422), that KIND is tried at most once a day:
# eps.UplinkState 'kindwait:<kind>' = the refusal time. No error state, no ticket - one Info line. A record that goes through
# clears it. 'setup' is not behind this (Invardia takes it).
$script:EpsUplinkKindWaitHours = 24
function Test-EpsUplinkKindWaiting {
    <# PURE. @{ Waiting = the kind was refused less than EpsUplinkKindWaitHours ago; Since (ISO) } #>
    param([hashtable]$State = @{}, [Parameter(Mandatory)][string]$Kind, [datetime]$NowUtc = [datetime]::UtcNow)
    $v = "$($State["kindwait:$Kind"])".Trim()
    if (-not $v) { return @{ Waiting = $false; Since = '' } }
    $t = ConvertFrom-EpsUplinkTime $v
    if (-not $t) { return @{ Waiting = $false; Since = '' } }
    @{ Waiting = (($NowUtc - $t).TotalHours -lt $script:EpsUplinkKindWaitHours); Since = $v }
}
function Set-EpsUplinkKindWait {
    # the kind was refused now (Since = $NowUtc) - or, with -Clear, it went through (the row is cleared when there was one)
    param([Parameter(Mandatory)][string]$ConnectionString, [hashtable]$State = @{}, [Parameter(Mandatory)][string]$Kind, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$Clear)
    $n = "kindwait:$Kind"
    if ($Clear) { if ("$($State[$n])".Trim()) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name $n -Value $null; $State.Remove($n) }; return }
    $v = ConvertTo-EpsUplinkIso $NowUtc
    Set-EpsUplinkState -ConnectionString $ConnectionString -Name $n -Value $v; $State[$n] = $v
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

function Send-EpsUplinkOptOutBeat {
    <#
      2.1.125 HEARTBEAT-FIELDS Telemetry (framework UPDATE-1.4; the row: "an opt-out: the last heartbeat before the uplink stops
      carries enabled: false"): the support link is switched off -> ONE last identified heartbeat with Telemetry { enabled:
      false, changedUtc } when Test-EpsUplinkOptOutBeatDue says it is due, then nothing more while it stays off. Handled (the
      mark, never sent again for this switch-off) = sent, refused for what it is (400 / 413 / 422 - one resend without fields
      Invardia named, never without Telemetry), or no install key. Not handled = a call that failed (network, 401 / 403, 429,
      5xx): the next run tries again, at most EpsUplinkOptOutBeatHours after the switch-off. Never throws.
      -> @{ Sent; Posts; Level; Line ($null = nothing to say) }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$TenantId = $env:EPS_TENANT_ID, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Endpoint = $script:EpsUplinkEndpoint)
    $out = @{ Sent = $false; Posts = 0; Level = 'Info'; Line = $null }
    try {
        if (-not (Get-Command Test-EpsUplinkOptOutBeatDue -ErrorAction SilentlyContinue)) { return $out }
        $of = Get-EpsUplinkOptOutBeatFacts -ConnectionString $ConnectionString
        $d = Test-EpsUplinkOptOutBeatDue -Value $of.Value -ChangedUtc $of.ChangedUtc -Mark $of.Mark -HeartbeatSlotUtc $of.Slot -NowUtc $NowUtc -IgnoreRetryGap
        if (-not $d.Due) { return $out }
        $chIso = ConvertTo-EpsUplinkIso $d.ChangedUtc
        $k = Get-EpsUplinkKey
        if (-not $k.Key) { $mk = Set-EpsUplinkOptOutBeatMark -ConnectionString $ConnectionString -ChangedUtc $d.ChangedUtc -HandledUtc $NowUtc -Result 'no-key'; $out.Line = "support link: switched off at $chIso - no last report ($($k.Reason))$(if (-not $mk) { ' - its record did not save (eps.Setting uplink.optout-beat), so the next run may report the switch-off again' })"; if (-not $mk) { $out.Level = 'Warning' }; return $out }
        $facts = Get-EpsUplinkHeartbeatFacts -ConnectionString $ConnectionString -Version $Version
        # the switch exactly as this decision read it (enabled false, its time) - never a second read that could differ
        $facts.Telemetry = @{ Value = 'false'; UpdatedAtUtc = $d.ChangedUtc }
        $r = Send-EpsUplinkRecord -Record (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc) -Key $k.Key -Endpoint $Endpoint
        $out.Posts = 1
        if (-not $r.Ok -and $r.Status -in 400, 413, 422) {
            $named = @(@($r.Fields) | ForEach-Object { "$_" } | Where-Object { $_ -match '^[A-Za-z]{1,40}$' -and $_ -cne 'Telemetry' })
            if ($named.Count -and -not @($named | Where-Object { $script:EpsUplinkNewHeartbeatFields -notcontains $_ }).Count) {
                $r = Send-EpsUplinkRecord -Record (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Drop $named) -Key $k.Key -Endpoint $Endpoint
                $out.Posts = 2
            }
            if (-not $r.Ok -and $r.Status -in 400, 413, 422) {
                $mk = Set-EpsUplinkOptOutBeatMark -ConnectionString $ConnectionString -ChangedUtc $d.ChangedUtc -HandledUtc $NowUtc -Result 'refused'
                $out.Level = 'Warning'; $out.Line = "support link: the last report after the switch-off at $chIso was refused ($($r.Reason)) - not sent again$(if (-not $mk) { ' - its record did not save (eps.Setting uplink.optout-beat), so the next run may report the switch-off again' })"; return $out
            }
        }
        if (-not $r.Ok) { $out.Level = 'Warning'; $out.Line = "support link: the last report after the switch-off at $chIso was not sent ($($r.Reason)) - tried again on the next run"; return $out }
        $mk = Set-EpsUplinkOptOutBeatMark -ConnectionString $ConnectionString -ChangedUtc $d.ChangedUtc -HandledUtc $NowUtc -Result 'sent'
        try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat' -Value (ConvertTo-EpsUplinkIso $NowUtc) } catch { }
        $out.Sent = $true; $out.Line = "support link: switched off at $chIso - the last report sent (Telemetry enabled false); nothing more is sent while it is off$(if (-not $mk) { ' - its record did not save (eps.Setting uplink.optout-beat), so the next run may report the switch-off again' })"; if (-not $mk) { $out.Level = 'Warning' }
        $out
    } catch { $out.Level = 'Warning'; $out.Line = "support link: the last report after the switch-off was not sent ($((("$($_.Exception.Message)") -split "`n")[0]))"; $out }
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
    $script:EpsUplinkCycleSetupSteps = $null
    try {
        # SECIMG-1: an image-only update asked for ONE read of the security image releases - taken (cleared) first, so a
        # run that stops early (switched off, no key) never leaves it for the next start
        $secMark = Read-EpsSecImgRefreshMark -ConnectionString $ConnectionString
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Enabled' -Default 'true')" -ne 'true') { & $say 'Info' 'uplink: switched off'
            # 2.1.125 HEARTBEAT-FIELDS Telemetry: ONE last report after the switch-off (Telemetry enabled false), then nothing
            $ob = Send-EpsUplinkOptOutBeat -ConnectionString $ConnectionString -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Endpoint $Endpoint
            $res.Posts += [int]$ob.Posts
            if ($ob.Line) { & $say $ob.Level $ob.Line }
            if ($ob.Sent) { $res.Heartbeat = 'ok (the last report after the switch-off)'; return (& $finish 'disabled: switched off - the last report sent') }
            & $say 'Info' 'uplink: nothing sent while it is off'; return (& $finish 'disabled: switched off')
        }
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
        if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { $lv = Get-EpsLicence -ConnectionString $ConnectionString -TenantId "$TenantId".ToLowerInvariant() -Refresh; $script:EpsUplinkLicenceFields = Get-EpsLicenceUplinkFields -License $lv.License -TenantId "$TenantId".ToLowerInvariant() -RequestState $(try { Get-EpsLicenceRequestState -ConnectionString $ConnectionString } catch { $null }) } catch { $script:EpsUplinkLicenceFields = $null } }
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
        # (2026-11-20, 2.1.58): the 4 h clock runs from the last REGULAR heartbeat ('heartbeat.slot'), never
        # from the at-once heartbeat of a new version - that one (06:12Z after the 2.1.57 update) moved the clock, the
        # 10:01Z cycle found it 1 minute short ("not due") and internal sent no heartbeat for ~8 h. No slot kept yet
        # (before 2.1.58) = the last heartbeat, as before; a slot newer than the last heartbeat (the state set back by hand) =
        # the last heartbeat (the older of the two).
        $lastSlot = if ($st['heartbeat.slot']) { ConvertFrom-EpsUplinkTime $st['heartbeat.slot'] }
        if (-not $lastSlot -or ($lastHb -and $lastHb -lt $lastSlot)) { $lastSlot = $lastHb }
        $newVer = Test-EpsUplinkVersionUnreported -State $st -Version $Version
        # RELEASE-CONTROL pt 3: in release mode (24 h after a release that changed engine code) the heartbeat is due every 15
        # minutes - the everyMinutes its ReleaseMode block says (EPS-Guard.ps1); a failed read = hourly as normal
        $hbMin = [int]($script:EpsUplinkHeartbeatHours * 60)
        try { if (Get-Command Get-EpsHeartbeatEveryMinutes -ErrorAction SilentlyContinue) { $hbMin = Get-EpsHeartbeatEveryMinutes -State (Get-EpsGuardStrictNow -ConnectionString $ConnectionString -NowUtc $NowUtc) -NormalMinutes $hbMin } } catch { }
        $hbDue = -not $lastSlot -or ($NowUtc - $lastSlot).TotalMinutes -ge ($hbMin - [math]::Min(10, [math]::Floor($hbMin / 5)))
        # 2.1.149 IU-STATE-HOURLY: the image update state stored now differs from what the last heartbeat SENT ('heartbeat.iu' - the
        # update job's fresh read changed it, e.g. the shared job applied a Microsoft image) = the heartbeat goes at once, outside
        # the hourly clock (never moving it, like a new version's). No hash kept yet (the first cycle on 2.1.149) = the regular one
        $iuStored = Get-EpsUplinkIuStored -ConnectionString $ConnectionString
        $iuNow = [bool](-not $hbDue -and -not $newVer -and $iuStored -and "$($iuStored.Fingerprint)" -and "$($st['heartbeat.iu'])" -and "$($iuStored.Fingerprint)" -cne "$($st['heartbeat.iu'])")
        if ($hbDue -or $newVer -or $iuNow) {
            $facts = Get-EpsUplinkHeartbeatFacts -ConnectionString $ConnectionString -Version $Version
            $script:EpsUplinkCycleSetupSteps = @($facts.SetupSteps)   # 2.1.104 UPLINK-SETUP: the setup record reuses this cycle's read
            foreach ($p in @(if ($facts.AlertsFailed -is [System.Collections.IDictionary]) { $facts.AlertsFailed.Keys })) { & $say 'Warning' "Invardia support link: the open alerts' $p could not be read ($($facts.AlertsFailed[$p])) - nothing of it counts as resolved" }   # 2.1.138 ALERTS-READ-1
            if ("$($facts.SignInNote)") { & $say 'Info' "$($facts.SignInNote)" }   # 2.1.122: ONE line when SignIn is not sent
            if ($script:EpsUplinkSendBacklog) { $facts.UplinkBacklog = Get-EpsUplinkBacklog -ConnectionString $ConnectionString -State $st -NowUtc $NowUtc }
            # WRITE-CALLS 3 (b): what Invardia refused in the last 24 hours stays out
            $held = @(Get-EpsUplinkHeldFields -Value "$($st['heartbeat.refused'])" -NowUtc $NowUtc)
            if ($held.Count) { & $say 'Info' "Invardia support link: $($held -join ', ') held back (Invardia refused $(if ($held.Count -eq 1) { 'it' } else { 'them' }) less than $script:EpsUplinkHoldHours hours ago)" }
            $hbRec = New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Drop $held
            $r = & $post $hbRec
            $hbRun = "$([int]("$($hbRec.Pipeline.state)" -eq 'running'))"
            if (-not $r.Ok -and $r.Status -in 400, 413, 422) {
                # Invardia names the refused fields (422 { error, fields }): only THOSE are left out of the one resend; a
                # refusal that names none (or names something else) - the liveness record only, as before (§8.17)
                $named = @(@($r.Fields) | ForEach-Object { "$_" } | Where-Object { $_ -match '^[A-Za-z]{1,40}$' })
                if ($named.Count -and -not @($named | Where-Object { $script:EpsUplinkNewHeartbeatFields -notcontains $_ }).Count) {
                    & $say 'Warning' "Invardia support link: heartbeat refused ($($r.Reason)) - sent once more without $($named -join ', ') (Invardia named them), and held back for $script:EpsUplinkHoldHours hours"
                    try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat.refused' -Value (New-EpsUplinkHeldValue -Value "$($st['heartbeat.refused'])" -Fields $named -NowUtc $NowUtc) } catch { & $say 'Warning' "Invardia support link: the refused fields could not be stored: $((("$($_.Exception.Message)") -split "`n")[0])" }
                    $r = & $post (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Drop @(@($held) + @($named) | Select-Object -Unique))
                    if ($r.Ok) { $res.Heartbeat = "ok (without $($named -join ', '))" }
                } else {
                    & $say 'Warning' "Invardia support link: heartbeat refused ($($r.Reason)) - sent once more without the newer fields (§8.17)"
                    $r = & $post (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -WithoutNewFields)
                    if ($r.Ok) { $res.Heartbeat = 'ok (without the newer fields)' }
                }
            } elseif ($r.Ok) { $res.Heartbeat = 'ok' }
            if (-not $r.Ok) { $res.Heartbeat = 'failed'; & $fail 'heartbeat' $r; if ($secMark) { & $secRead 'after the image-only update' }; return (& $finish "identified: heartbeat FAILED ($($r.Reason))") }
            Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat' -Value (ConvertTo-EpsUplinkIso $NowUtc)
            # 2.1.149 IU-STATE-HOURLY: the hash of the image state this heartbeat carried (the at-once check above compares with it)
            try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat.iu' -Value (Get-EpsUplinkIuFingerprint -ImageUpdate "$($facts.Update.ImageUpdate)" -RunningImages "$($facts.Update.RunningImages)") } catch { }
            if ("0$($facts.PipelineWasRunning)" -ne "0$hbRun" -and ($hbRun -eq '1' -or "$($facts.PipelineWasRunning)" -eq '1')) { try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'pipeline.running' -Value $hbRun } catch { } }   # 2.1.146: the next heartbeat says idle once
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
            & $say 'Info' "Invardia support link: heartbeat sent ($($res.Heartbeat))$(if ($newVer) { " - at once: the install runs $Version, the last heartbeat did not say it" } elseif ($iuNow) { ' - at once: the image update state changed (the update job read it fresh)' })"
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
            # 2.1.149 IU-STATE-HOURLY: every REGULAR heartbeat asks the update job for one fresh read of the shared image-update job
            # (the identity that already reads it); a changed state comes back as an at-once heartbeat within minutes
            if ($hbDue) { & $say 'Info' (Request-EpsUplinkIuRefresh -ConnectionString $ConnectionString -Stored $iuStored -NowUtc $NowUtc) }
        } else { $res.Heartbeat = 'not due'; & $say 'Info' "Invardia support link: heartbeat not due (last regular $(ConvertTo-EpsUplinkIso $lastSlot))" }
        # SECIMG-1: an image-only update's mark and no heartbeat in this cycle - the one read for it
        if ($secMark) { & $secRead 'after the image-only update' }

        # 1b. 2.1.104 GUARD-1.2 pt 2 / GUARD-1.3: the Kind 'guard' records (an active guard once per 24 h, 'cleared' when it is not
        # active any more) - ON by default since 2.1.107 (Uplink.Guard.Enabled; owner 2026-12-08 "these must be on by default").
        # Invardia takes Kind guard from EPS only once it is in its EPS_KINDS: a refusal of the record = the kind waits a day
        # (Test-EpsUplinkKindWaiting, one Info line); the heartbeat's ActiveGuards carries the state. Never stops the cycle.
        $gOn = (Get-Command Get-EpsUplinkGuardRecords -ErrorAction SilentlyContinue) -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Guard.Enabled' -Default 'true')" -eq 'true'
        $gw = Test-EpsUplinkKindWaiting -State $st -Kind 'guard' -NowUtc $NowUtc
        if ($gOn -and $gw.Waiting) { & $say 'Info' "Invardia support link: guard records not sent - Invardia did not take them at $($gw.Since); tried again once a day" }
        elseif ($gOn) {
            $res.Guards = 0
            foreach ($gr in @(Get-EpsUplinkGuardRecords -ConnectionString $ConnectionString -State $st -Version $Version -TenantId $TenantId -NowUtc $NowUtc)) {
                $r = & $post $gr.Record
                if (-not $r.Ok -and (Test-EpsUplinkRecordRefusal $r)) { Set-EpsUplinkKindWait -ConnectionString $ConnectionString -State $st -Kind 'guard' -NowUtc $NowUtc; & $say 'Info' "Invardia support link: guard records not taken by Invardia yet ($($r.Reason)) - tried again once a day"; break }
                if (-not $r.Ok) { & $say 'Warning' "Invardia support link: guard record $($gr.Id) not taken ($($r.Reason)) - the guard records wait for the next cycle"; break }
                Set-EpsUplinkKindWait -ConnectionString $ConnectionString -State $st -Kind 'guard' -Clear
                Set-EpsUplinkState -ConnectionString $ConnectionString -Name $gr.StateName -Value $gr.StateValue
                $res.Guards++
            }
            if ($res.Guards) { & $say 'Info' "Invardia support link: $($res.Guards) guard record(s) sent" }
        }

        # 2. the alerts (§8.19) - Uplink.Alerts.Enabled, on by default
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Alerts.Enabled' -Default 'true')" -eq 'true') {
            $openFailed = [ordered]@{}   # 2.1.138 ALERTS-READ-1: an alert whose source was not read keeps its episode (else it is sent again as new)
            $open = @(Get-EpsUplinkAlerts -ConnectionString $ConnectionString -NowUtc $NowUtc -Failed $openFailed)
            $openIds = @($open | ForEach-Object { $_.AlertId }) + @($st.Keys | Where-Object { $_ -like 'alert:*' } | ForEach-Object { $_.Substring(6) } | Where-Object { $openFailed.Count -and (Test-EpsAlertPartFailed -AlertId $_ -Failed @($openFailed.Keys)) })
            # review (2.1.30): an update run going NOW may have sent eps.update.stopped itself before its own row is written - its episode
            # is never closed under it (else the next cycle would send it a second time)
            $updNow = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND StartedAtUtc > DATEADD(HOUR, -3, SYSUTCDATETIME())") } catch { 0 }
            # 2.1.160: a mark with a second part (alert:<id>:<what>) belongs to the job that sends it at once and knows its own repeat time -
            # cleared here it was sent again at every update run
            foreach ($name in @($st.Keys | Where-Object { $_ -like 'alert:*' -and $_ -notlike 'alert:*:*' })) { if ($openIds -notcontains $name.Substring(6) -and -not ($updNow -and $name -in 'alert:eps.update.stopped', 'alert:eps.update.blocked')) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name $name -Value $null } }   # closed: a new episode alerts at once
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

        # 2b. 2.1.104 UPLINK-SETUP (Kind 'setup', once a day + on a change) and HEALTH (Kind 'health', once per daily cycle + on a
        # state change) - each behind its own switch, ON by default since 2.1.107 (owner 2026-12-08). Invardia takes 'setup' from
        # EPS; 'health' waits a day after each refusal until Invardia takes it (Test-EpsUplinkKindWaiting). Never stops the cycle
        if (Get-Command Invoke-EpsUplinkSetupSend -ErrorAction SilentlyContinue) { $sx = Invoke-EpsUplinkSetupSend -ConnectionString $ConnectionString -Post $post -Version $Version -State $st -NowUtc $NowUtc; & $say 'Info' "Invardia support link: $($sx.Reason)" }
        if (Get-Command Invoke-EpsUplinkHealthSend -ErrorAction SilentlyContinue) { $hx = Invoke-EpsUplinkHealthSend -ConnectionString $ConnectionString -Post $post -Version $Version -TenantId $TenantId -State $st -NowUtc $NowUtc; & $say 'Info' "Invardia support link: $($hx.Reason)" }

        # 3. the run records, one watermark per job
        $held = @{}   # jobs whose oldest due record was refused this cycle: their later records wait (the watermark is per job)
        $vh = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsVersionHistoryName } -Query 'SELECT Value FROM eps.UplinkState WHERE Name = @n')" } catch { '' }   # 2.1.160: which version ran when
        foreach ($run in (Get-EpsUplinkDueRuns -ConnectionString $ConnectionString -State $st -NowUtc $NowUtc)) {
            $jid = Get-EpsUplinkJobId $run.Job
            if ($held.ContainsKey($jid)) { continue }
            $endIso = [datetime]::SpecifyKind([datetime]$run.EndedAtUtc, 'Utc').ToString('o', [Globalization.CultureInfo]::InvariantCulture)
            $streak = if (Test-EpsRunIncomplete -Job "$($run.Job)" -Status "$($run.Status)" -HeldReason "$($run.HeldReason)") { Get-EpsJobRunStreak -ConnectionString $ConnectionString -Job "$($run.Job)" -EndedAtUtc ([datetime]$run.EndedAtUtc) } else { 0 }
            $r = & $post (New-EpsUplinkRunRecord -Run $run -Version (Get-EpsRunVersion -Run $run -HistoryJson $vh -Default $Version) -TenantId $TenantId -Key $key -NowUtc $NowUtc -Streak $streak)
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

$script:EpsServiceRunJobs = @('Config', 'DbInit', 'SupportAccess')   # 2.1.142 JOB-PROGRESS: the jobs that write eps.ServiceRun (job-entry.ps1)
function Get-EpsUplinkServiceRunRows {
    <# 2.1.142 JOB-PROGRESS point 3 (framework 12.20; Invardia's ruling 2026-12-16): the service jobs running now - eps.ServiceRun
       (Config, DbInit, SupportAccess; never a Running eps.Run row) - in the shape of Get-EpsUplinkRunningRows (Job, StartedAtUtc,
       Progress, ProgressAtUtc, Phase, PhaseDone, PhaseTotal, PrevMin), so the heartbeat's runningSteps carry them as every other
       running job. A row not ended within 6 hours is an execution that died: left out. Never throws: @() (also before schema v57). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        @(@(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT TOP (6) s.Job, s.StartedAtUtc, CAST(NULL AS BIGINT) AS Progress, s.PhaseAtUtc AS ProgressAtUtc, s.Phase, s.PhaseDone, s.PhaseTotal,
       (SELECT TOP (1) DATEDIFF(second, p.StartedAtUtc, p.EndedAtUtc) / 60.0 FROM eps.Run p WHERE p.Job = s.Job AND p.EndedAtUtc IS NOT NULL AND p.Status IN ('Succeeded', 'PartlyFailed') ORDER BY p.StartedAtUtc DESC) AS PrevMin
FROM eps.ServiceRun s WHERE s.Job IN (N'Config', N'DbInit', N'SupportAccess') AND s.EndedAtUtc IS NULL AND s.StartedAtUtc > DATEADD(HOUR, -6, SYSUTCDATETIME()) ORDER BY s.StartedAtUtc
"@) | Where-Object { $_ -and $_.PSObject.Properties['Job'] -and "$($_.Job)" -in $script:EpsServiceRunJobs })
    } catch { @() }
}