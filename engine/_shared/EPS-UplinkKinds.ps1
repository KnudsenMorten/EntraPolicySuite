# EntraPolicySuite -- the uplink parts added in 2.1.104 (part C), next to EPS-Uplink.ps1 (which calls them, each behind
# Get-Command, so a loader without this file sends what it sent before):
#   * HEARTBEAT-FIELDS ScopedDirectory (framework PEOPLE-SEARCH-1 store state; Invardia heartbeatstate.ts
#     SCOPED_DIRECTORY_STATE_CONTRACT, any product, soft)
#   * PROGRESS-TICK-1 Pipeline.runningSteps[] (step, sinceUtc, prevMin, endUtc, estimate, lastProgressUtc, progress) from the
#     watchdog's progress counter (eps.Run.Progress / ProgressAtUtc, EPS-Watchdog.ps1)
#   * HB-EDGE-1: one heartbeat at the identity report run's start and one at its end (Send-EpsUplinkEdgeHeartbeat)
#   * UPLINK-SETUP (framework 8.7): the record Kind 'setup' - GetStarted, Findings, Permissions, MissingIds, Controls - ids
#     only from engine/uplink/setup-catalog.json; sent once a day and on every change, behind Uplink.Setup.Enabled
#     (default false: Invardia validates it against data/setup/<product>.json, which holds no EPS list until it imports
#     the hand-over setup-catalog.json)
# Dot-source EPS-SqlStore, EPS-Scheduler, EPS-Uplink (and EPS-Wizard / EPS-Onboarding for the setup facts) first.

Set-StrictMode -Off
# 2.1.117: ON - Invardia's data/setup/entrapolicysuite.json holds the run-limits control (1.0.1755, f1d1313, Invardia 2026-12-10)
$script:EpsSetupRunLimitsLive = $true
$script:EpsSetupCatalogPath =if ($PSScriptRoot) { Join-Path (Split-Path -Parent $PSScriptRoot) 'uplink\setup-catalog.json' } else { '' }
$script:EpsRunningStepsMax = 12          # Invardia pipelineprogress.ts RUNNING_STEPS_MAX
$script:EpsSetupRepeatHours = 24         # framework 8.7: once a day and on every change of state
# framework UPLINK-SETUP 2026-12-08 (packages/core/src/setup.ts SETUP_REASON_CLASSES): the closed list of why a control is unknown
$script:EpsSetupReasonClasses = @('no-access', 'not-applicable', 'not-run-yet', 'read-failed', 'not-measured')
$script:EpsScopedFreshHours = 26         # the people store collects once a day (EPS-DirectoryEngine.ps1: >= 20 h apart)

# ---------------------------------------------------------------------------------------------------- PROGRESS-TICK-1
function ConvertTo-EpsUplinkRunningSteps {
    <#
      PURE. The running runs (eps.Run rows: Job, StartedAtUtc, Progress, ProgressAtUtc, PrevMin = the job's last finished
      run in minutes) -> Pipeline.runningSteps[] in Invardia's shape: step eps-<job>, sinceUtc, prevMin when the last run's
      length is known, endUtc only while that end is still ahead, estimate known | overdue | unknown (required), lastProgressUtc = when the watchdog last saw
      progress, progress = what it has done ("1234 reads and writes done" - a loop with no known total says what it did).
      At most 12, the tick ('Tick') left out. Empty list = $null.
    #>
    param([object[]]$Rows = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Rows | Where-Object { $_ })) {
        if ($out.Count -ge $script:EpsRunningStepsMax -or "$($r.Job)" -eq 'Tick' -or -not "$($r.Job)".Trim()) { continue }
        $since = ConvertTo-EpsUplinkIso $r.StartedAtUtc
        if (-not $since) { continue }
        $it = [ordered]@{ step = (Get-EpsUplinkJobId "$($r.Job)"); sinceUtc = $since }
        $prev = $null; if ($null -ne $r.PrevMin -and $r.PrevMin -isnot [DBNull] -and "$($r.PrevMin)" -match '^\d+(\.\d+)?$') { $prev = [int][math]::Ceiling([double]$r.PrevMin) }
        if ($null -ne $prev -and $prev -ge 0) {
            $it.prevMin = $prev
            $end = ([datetime]::SpecifyKind([datetime]$r.StartedAtUtc, 'Utc')).AddMinutes([math]::Max(1, $prev))
            # 2.1.146 (Invardia pipelineprogress.ts: "endUtc null unless known" - one overdue step with an end drops the WHOLE list)
            $it.estimate = if ($NowUtc -gt $end) { 'overdue' } else { 'known' }
            if ($it.estimate -eq 'known') { $it.endUtc = ConvertTo-EpsUplinkIso $end }
        } else { $it.estimate = 'unknown' }
        $lp = if ($r.ProgressAtUtc -and $r.ProgressAtUtc -isnot [DBNull]) { ConvertTo-EpsUplinkIso $r.ProgressAtUtc }
        if ($lp) { $it.lastProgressUtc = $lp }
        $pt = ConvertTo-EpsUplinkStepProgress -Job "$($r.Job)" -Phase $r.Phase -Done $r.PhaseDone -Total $r.PhaseTotal -Reads $r.Progress
        if ($pt) { $it.progress = $pt }
        $out.Add($it)
    }
    if (-not $out.Count) { return $null }
    , @($out)
}

function ConvertTo-EpsUplinkStepProgress {
    <#
      PURE. 2.1.136 JOB-PROGRESS point 3 (framework 12.20: "the same record feeds the run report and the uplink"): the running
      step's words for Pipeline.runningSteps[].progress - its phase, done of total and stage x of n (Set-EpsJobStep), then the
      watchdog's reads and writes. Invardia's contract has no separate phase / done / total keys on a running step (an unknown key
      drops the whole runningSteps list), so they ride in this one field: at most 80 characters of [A-Za-z0-9 .,:%()/_-].
      "reading sign-in methods: 250 of 1000, stage 2 of 3, 1234 reads and writes". No phase = the reads only, as before
      ("1234 reads and writes done"); nothing known = $null.
    #>
    param([string]$Job, $Phase, $Done, $Total, $Reads)
    $num = { param($x) if ($null -ne $x -and $x -isnot [DBNull] -and "$x" -match '^\d{1,15}$') { [int64]"$x" } else { $null } }
    $rd = & $num $Reads; $d = & $num $Done; $t = & $num $Total
    $ph = if ($null -ne $Phase -and $Phase -isnot [DBNull]) { (("$Phase" -replace '[^A-Za-z0-9 .,:%()/_-]', ' ') -replace '\s+', ' ').Trim() } else { '' }
    if (-not $ph) { if ($null -ne $rd) { return "$rd reads and writes done" }; return $null }
    $tail = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $d -and $null -ne $t) { $tail.Add("$d of $t") }
    $sg = if (Get-Command Get-EpsJobStage -ErrorAction SilentlyContinue) { Get-EpsJobStage -Job $Job -Phase "$Phase" }
    if ($sg) { $tail.Add("stage $($sg.stage) of $($sg.stages)") }
    if ($null -ne $rd) { $tail.Add("$rd reads and writes") }
    $rest = if ($tail.Count) { ': ' + ($tail -join ', ') } else { '' }
    # the phase gives way (never the numbers): at most 80 characters in all
    $room = 80 - $rest.Length
    if ($room -lt 8) { $rest = ''; $room = 80 }
    if ($ph.Length -gt $room) { $ph = $ph.Substring(0, $room).TrimEnd() }
    "$ph$rest"
}

function Get-EpsUplinkRunningRows {
    # The running runs with the watchdog's progress and each job's last finished length (one read each). Never throws: @().
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT TOP (12) r.Job, r.StartedAtUtc, r.Progress, r.ProgressAtUtc, r.Phase, r.PhaseDone, r.PhaseTotal,
       (SELECT TOP (1) DATEDIFF(second, p.StartedAtUtc, p.EndedAtUtc) / 60.0 FROM eps.Run p WHERE p.Job = r.Job AND p.EndedAtUtc IS NOT NULL AND p.Status IN ('Succeeded', 'PartlyFailed') ORDER BY p.StartedAtUtc DESC) AS PrevMin
FROM eps.Run r WHERE r.Status = 'Running' AND r.Job <> 'Tick' ORDER BY r.StartedAtUtc
"@)
    } catch { @() }
}

# ---------------------------------------------------------------------------------------------------- ScopedDirectory
function ConvertTo-EpsUplinkScopedDirectory {
    <#
      PURE. HEARTBEAT-FIELDS ScopedDirectory (PEOPLE-SEARCH-1 store): -Collect = eps.UplinkState 'directory.collect.result'
      ({ atUtc; keys; failed; groups }) of the last scoped collect ($null = never ran), -LastCompleteUtc = the last collect
      with no failed read, -GroupsFresh = group rows the store read within the freshness window. complete = the last collect
      read every key; appState fresh (collected < 26 h) | stale | unknown (never); graphLookup = the targeted lookup through
      the engine is there (EPS answers the web app's lookups, PEOPLE-SEARCH-1). checkedUtc required.
    #>
    param($Collect, $LastCompleteUtc, [int]$GroupsFresh = 0, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ complete = $false }
    $at = if ($Collect) { ConvertFrom-EpsUplinkTime "$($Collect.atUtc)" }
    if ($Collect -and $at) {
        $o.complete = ([int]$Collect.failed -eq 0)
        if ("$($Collect.groups)" -match '^\d{1,5}$') { $o.groupsNamed = [int]$Collect.groups; $o.groupsFresh = [math]::Min([int]$Collect.groups, [math]::Max(0, $GroupsFresh)) }
        $o.appState = if (($NowUtc - $at).TotalHours -lt $script:EpsScopedFreshHours) { 'fresh' } else { 'stale' }
    } else { $o.appState = 'unknown' }
    $lc = ConvertTo-EpsUplinkIso $LastCompleteUtc
    $o.oldestCompleteUtc = $lc
    $o.graphLookup = $true
    $o.checkedUtc = ConvertTo-EpsUplinkIso $NowUtc
    $o
}

function Get-EpsUplinkScopedDirectory {
    # The ScopedDirectory facts from the store's own rows (SELECT only). Never throws: $null = left out.
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $st = Get-EpsUplinkState -ConnectionString $ConnectionString
        $c = if ("$($st['directory.collect.result'])".Trim()) { try { "$($st['directory.collect.result'])" | ConvertFrom-Json } catch { $null } }
        $lc = "$($st['directory.collect.complete'])"
        $fresh = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ t = $NowUtc.AddHours(-$script:EpsScopedFreshHours) } -Query "SELECT COUNT(*) FROM eps.DirectoryObject WHERE Kind = 'group' AND Source = 'collect' AND SeenAtUtc >= @t")
        ConvertTo-EpsUplinkScopedDirectory -Collect $c -LastCompleteUtc $(if ($lc.Trim()) { $lc }) -GroupsFresh $fresh -NowUtc $NowUtc
    } catch { $null }
}

# ---------------------------------------------------------------------------------------------------- HB-EDGE-1
$script:EpsEdgeHeartbeatGapMinutes = 15   # framework HB-EDGE-1 (ScheduleIT 2026-12-08): at most ONE edge heartbeat per 15 min per install
function Get-EpsEdgeHeartbeatGate {
    <#
      PURE. 2.1.136 HB-EDGE-1 (framework 8.17, ScheduleIT 2026-12-08: "edges only ... at most ONE edge heartbeat per 15 min per
      install; a run that starts and ends within 15 min sends only its end"). -> @{ Send; Reason }.
      'start': only once the run has run 15 min (-RunStartedUtc; the job asks again while it runs) - a shorter run sends no
      start, only its end. Either edge: not within 15 min of the last edge heartbeat this install sent (-LastEdgeUtc).
    #>
    param([ValidateSet('start', 'end')][string]$Edge = 'start', [datetime]$NowUtc = [datetime]::UtcNow, $RunStartedUtc, $LastEdgeUtc, [int]$GapMinutes = $script:EpsEdgeHeartbeatGapMinutes)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    if ($Edge -eq 'start' -and $RunStartedUtc -and $RunStartedUtc -isnot [DBNull]) {
        $age = ($now - [datetime]::SpecifyKind([datetime]$RunStartedUtc, 'Utc')).TotalMinutes
        if ($age -lt $GapMinutes) { return @{ Send = $false; Reason = "the start heartbeat waits: the run has run $([int][math]::Floor([math]::Max(0, $age))) of $GapMinutes min (a run that ends sooner sends only its end)" } }
    }
    if ($LastEdgeUtc -and $LastEdgeUtc -isnot [DBNull]) {
        $last = [datetime]::SpecifyKind([datetime]$LastEdgeUtc, 'Utc')
        $since = ($now - $last).TotalMinutes
        if ($since -ge 0 -and $since -lt $GapMinutes) { return @{ Send = $false; Reason = "no $Edge heartbeat: one went $([int][math]::Floor($since)) min ago (at most one per $GapMinutes min)" } }
    }
    @{ Send = $true; Reason = '' }
}

function Send-EpsUplinkEdgeHeartbeat {
    <#
      HB-EDGE-1 (framework 8.17, Invardia 2026-11-22): one heartbeat when the identity report run starts and one when it
      ends, through the same uplink (the same key, fields and 2xx rule; a 4xx naming fields is sent once more without them).
      It never moves the 1-hour clock (the regular slot): only 'heartbeat' is recorded. Off with Uplink.Enabled = false or
      EPS_UPLINK_HB_EDGE = 0/off; no key = nothing. Never throws: @{ Sent; Reason }.
      2.1.136: at most one edge heartbeat per 15 min per install, and a start only once the run has run 15 min
      (Get-EpsEdgeHeartbeatGate; -RunStartedUtc, the last edge in eps.UplinkState 'heartbeat.edge'). Held = @{ Sent = $false; Held = $true }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('start', 'end')][string]$Edge = 'start', [string]$Version, [string]$TenantId = $env:EPS_TENANT_ID,
          [string]$Endpoint = $script:EpsUplinkEndpoint, [datetime]$NowUtc = [datetime]::UtcNow, $RunStartedUtc)
    try {
        if ("$([Environment]::GetEnvironmentVariable('EPS_UPLINK_HB_EDGE'))".Trim() -match '^(?i)(0|off|false|no)$') { return @{ Sent = $false; Reason = 'edge heartbeat switched off (EPS_UPLINK_HB_EDGE)' } }
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Enabled' -Default 'true')" -ne 'true') { return @{ Sent = $false; Reason = 'the support link is off' } }
        # HB-EDGE-1 limits (a failed read of the last edge = none known: the 2xx rule and Invardia's rate limit still hold)
        $lastEdge = try { ConvertFrom-EpsUplinkTime "$((Get-EpsUplinkState -ConnectionString $ConnectionString)['heartbeat.edge'])" } catch { $null }
        $gate = Get-EpsEdgeHeartbeatGate -Edge $Edge -NowUtc $NowUtc -RunStartedUtc $RunStartedUtc -LastEdgeUtc $lastEdge
        if (-not $gate.Send) { return @{ Sent = $false; Held = $true; Reason = $gate.Reason } }
        $k = Get-EpsUplinkKey
        if (-not $k.Key) { return @{ Sent = $false; Reason = "no install key: $($k.Reason)" } }
        $script:EpsUplinkLicenceFields = $null
        if (Get-Command Get-EpsLicence -ErrorAction SilentlyContinue) { try { $lv = Get-EpsLicence -ConnectionString $ConnectionString -TenantId "$TenantId".ToLowerInvariant(); $script:EpsUplinkLicenceFields = Get-EpsLicenceUplinkFields -License $lv.License -TenantId "$TenantId".ToLowerInvariant() -RequestState $(try { Get-EpsLicenceRequestState -ConnectionString $ConnectionString } catch { $null }) } catch { $script:EpsUplinkLicenceFields = $null } }
        $facts = Get-EpsUplinkHeartbeatFacts -ConnectionString $ConnectionString -Version $Version
        $r = Send-EpsUplinkRecord -Record (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc) -Key $k.Key -Endpoint $Endpoint
        if (-not $r.Ok -and [int]$r.Status -in 400, 413, 422) {
            $named = @(@($r.Fields) | ForEach-Object { "$_" } | Where-Object { $_ -match '^[A-Za-z]{1,40}$' })
            $r = if ($named.Count) { Send-EpsUplinkRecord -Record (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Drop $named) -Key $k.Key -Endpoint $Endpoint }
                 else { Send-EpsUplinkRecord -Record (New-EpsUplinkHeartbeat -Facts $facts -Version $Version -TenantId $TenantId -NowUtc $NowUtc -WithoutNewFields) -Key $k.Key -Endpoint $Endpoint }
        }
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "the $Edge heartbeat was not taken: $($r.Reason)" } }
        try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat' -Value (ConvertTo-EpsUplinkIso $NowUtc) } catch { }
        try { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'heartbeat.edge' -Value (ConvertTo-EpsUplinkIso $NowUtc) } catch { }   # 2.1.136: the 15-min edge limit
        @{ Sent = $true; Reason = "heartbeat at the run's $Edge sent ($($r.Reason))" }
    } catch { @{ Sent = $false; Reason = "the $Edge heartbeat failed: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Max 200)" } }
}

# ---------------------------------------------------------------------------------------------------- UPLINK-SETUP
function Get-EpsSetupCatalog {
    # The closed lists (engine/uplink/setup-catalog.json); $null when the file cannot be read (nothing is then sent).
    param([string]$Path = $script:EpsSetupCatalogPath)
    try { if ($Path -and (Test-Path -LiteralPath $Path)) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -Depth 10 } } catch { $null }
}

# setup step key -> the finding it is (closed list); live-rights-<role> and graph-<permission> are mapped by their prefix
$script:EpsSetupFindingOf = [ordered]@{
    'exchange-recipient-admin' = @{ id = 'exchange-role-missing'; area = 'permissions'; severity = 'warning' }
    'mail-sender'              = @{ id = 'mail-sender-missing'; area = 'mail'; severity = 'warning' }
    'ad-delegation'            = @{ id = 'ad-delegation-missing'; area = 'permissions'; severity = 'warning' }
    'db-job'                   = @{ id = 'db-job-missing'; area = 'update'; severity = 'error' }
    'updater'                  = @{ id = 'updater-identity-missing'; area = 'update'; severity = 'error' }
    'keyvault-purge-protection' = @{ id = 'keyvault-purge-protection-off'; area = 'config'; severity = 'warning' }
    'keyvault-secrets-only'    = @{ id = 'keyvault-secret-outside'; area = 'config'; severity = 'error' }
    'identity-names'           = @{ id = 'identity-names-cleanup'; area = 'identity'; severity = 'warning' }
    'jobs-grant'               = @{ id = 'jobs-grant-missing'; area = 'update'; severity = 'error' }
}

function ConvertTo-EpsSetupCount {
    # PURE. A cut list of the live-rights fact ('a', 'b', '+ 3 more' or '4 missing') -> how many it names
    param([object[]]$List = @())
    $n = 0
    foreach ($x in @($List | Where-Object { "$_".Trim() })) { if ("$x" -match '^\+ (\d+) more$') { $n += [int]$Matches[1] } elseif ("$x" -match '^(\d+) (missing|extra|not read)$') { $n += [int]$Matches[1] } else { $n++ } }
    $n
}

function Get-EpsSetupFeatureKeys {
    <# PURE. 2.1.122: the Optional components' rows (Get-EpsOptionalComponents: key, state, rightsNeed) -> the feature keys that
       are ON, judged as the rights check judges them (EPS-Updater.ps1: on, and its rights not "not needed"), in Invardia's
       shape (^[a-z][A-Za-z0-9.-]{0,63}$), unique, sorted, at most 50. $null rows = @().
       2.1.126 (Invardia task "make Update.supportQuery provable - report it as a feature key"; CONFORMANCE-SELF-CHECK-1 v2
       point 6): -SupportQueryOn adds the feature key 'supportQuery' - the heartbeat's Update.supportQuery send is on at this
       install (Get-EpsSupportQueryFeatureOn). It names no rights row (eps-rights.json has no featureKey supportQuery), so the
       rights check judges nothing new by it. #>
    param([AllowNull()][object[]]$Features, [switch]$SupportQueryOn)
    $keys = @(foreach ($oc in @($Features | Where-Object { $_ })) {
        if ("$($oc.state)" -ne 'on' -or "$($oc.rightsNeed)" -like 'not needed*') { continue }
        $fkey = "$($oc.key)"; if ($fkey -cmatch '^[a-z][A-Za-z0-9.-]{0,63}$') { $fkey }
    })
    # 2.1.126 review A: the component keys keep their own cap (49 when supportQuery is on), so supportQuery never cuts a real one
    $comp = @(@($keys | Where-Object { $_ -cne 'supportQuery' }) | Sort-Object -Unique -CaseSensitive | Select-Object -First $(if ($SupportQueryOn) { 49 } else { 50 }))
    @(@($comp) + @(if ($SupportQueryOn) { 'supportQuery' }) | Sort-Object -Unique -CaseSensitive)
}

function New-EpsUplinkSetupRecord {
    <#
      PURE. UPLINK-SETUP (framework 8.7): the record Kind 'setup' in Invardia's strict shape (packages/core/src/setup.ts:
      SETUP_FIELDS; every id from the closed lists; an unknown field refuses the whole record). -Facts:
        WizardSteps   Get-EpsWizardSteps rows (key, required, state done | open | na)
        SetupSteps    Get-EpsSetupSteps rows (key, state ok | missing | n/a | unknown, checkedAt)
        LiveRights    eps.UplinkState setup.rights ({ identities: [{ role; state; missing; extra; security }] })
        ExpectedRights the number of rights on the approved list (engine/rights/eps-rights.json)
        Controls      @{ <control id> = @{ state; value } } (Get-EpsUplinkSetupControls)
      Never a name, UPN, object id or free text: ids, enums, counts and times only. Every control is reported (unknown =
      could not check, never omitted). $null without a catalog.
    #>
    param([Parameter(Mandatory)]$Facts, $Catalog, [string]$Version, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Ring = $env:EPS_RING)
    if (-not $Catalog) { return $null }
    $stepIds = @($Catalog.steps | ForEach-Object { "$($_.id)" }); $findIds = @($Catalog.findings | ForEach-Object { "$($_.id)" })
    $env0 = New-EpsUplinkEnvelope -Kind 'setup' -Version $Version -NowUtc $NowUtc -Ring $Ring
    $o = [ordered]@{ Schema = 2; Kind = 'setup'; Product = $env0.Product }
    foreach ($f in 'Version', 'Ring', 'Edition', 'LastSeenUtc', 'LicenceId') { if ($env0.Contains($f)) { $o[$f] = $env0[$f] } }
    $gs = [System.Collections.Generic.List[object]]::new()
    foreach ($w in @($Facts.WizardSteps | Where-Object { $_ })) {
        if ($stepIds -cnotcontains "$($w.key)" -or $gs.Count -ge 100) { continue }
        $state = switch ("$($w.state)") { 'done' { 'done' } 'na' { 'skipped' } default { 'open' } }
        $gs.Add([ordered]@{ step = "$($w.key)"; required = [bool]$w.required; state = $state; sinceUtc = $null; reasonClass = $null })
    }
    $o.GetStarted = @($gs)
    $find = [ordered]@{}
    $addF = { param($id, $sev, $area, $since) if ($findIds -cnotcontains $id) { return }
        if ($find.Contains($id)) { $find[$id].count++; return }
        $find[$id] = [ordered]@{ id = $id; severity = $sev; area = $area; sinceUtc = (ConvertTo-EpsUplinkIso $since); count = 1 } }
    foreach ($s in @($Facts.SetupSteps | Where-Object { $_ })) {
        if ("$($s.state)" -ne 'missing') { continue }
        $key = "$($s.key)"
        if ($key -like 'graph-*') { & $addF 'engine-graph-permission' 'error' 'permissions' $s.checkedAt; continue }
        if ($key -like 'live-rights-*') {
            if ("$($s.detail)" -match '^SECURITY finding') { & $addF 'identity-never-right' 'error' 'identity' $s.checkedAt }
            else { & $addF 'identity-rights-missing' 'error' 'permissions' $s.checkedAt }
            continue
        }
        $m = $script:EpsSetupFindingOf[$key]
        if ($m) { & $addF $m.id $m.severity $m.area $s.checkedAt }
    }
    $o.Findings = @($find.Values)
    # Permissions: counts from the update job's live read of every identity; MissingIds only names that are permission ids
    # (Graph permission names); an Azure role name with spaces is counted, never sent
    $lr = $Facts.LiveRights
    if ($lr -and @($lr.identities).Count) {
        $miss = 0; $extra = 0; $ids = [System.Collections.Generic.List[string]]::new()
        foreach ($i in @($lr.identities)) {
            $miss += ConvertTo-EpsSetupCount -List @($i.missing); $extra += ConvertTo-EpsSetupCount -List @($i.extra)
            foreach ($x in @($i.missing)) { $t = ("$x" -split '\s')[0]; if ($t -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' -and $t -match '\.' -and $ids -notcontains $t -and $ids.Count -lt 200) { $ids.Add($t) } }
        }
        $exp = [math]::Max([int]$Facts.ExpectedRights, $miss)
        $o.Permissions = [ordered]@{ expected = [math]::Min(10000, $exp); missing = [math]::Min(10000, $miss); extra = [math]::Min(10000, $extra) }
        # 2.1.122 PERMISSIONS-NAMES-FEATURES (Invardia 2026-12-11, HEARTBEAT-FIELDS v3): the feature keys that are ON (eps-rights.json
        # featureKey, as the rights check judges them) - Invardia's daily rights check judges the when=feature rights only when this
        # is sent. Only keys in Invardia's shape, at most 50; none known = the key is left out (never an empty guess)
        $fk = @(Get-EpsSetupFeatureKeys -Features $Facts.Features -SupportQueryOn:([bool]$Facts.SupportQueryOn))
        if ($null -ne $Facts.Features) { $o.Permissions.features = $fk }
        # 2.1.157 (framework RIGHTS-1 point 10, live at Invardia 2026-12-18): the rights recorded for ONE change that is in progress - the
        # engine's name, the right, until when. Left out when there is none; only rights on EPS's own fixed list, a window of at most 24 h
        $pcg = [System.Collections.Generic.List[object]]::new()
        foreach ($g in @($Facts.PerChange | Where-Object { $_ })) {
            $u = ConvertFrom-EpsUplinkTime "$(if ($g.UntilUtc -is [datetime]) { $g.UntilUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { $g.UntilUtc })"
            if (@($Facts.PerChangeAllowed) -cnotcontains "$($g.RightName)" -or -not $u -or $u -le $NowUtc -or $u -gt $NowUtc.AddHours(24) -or $pcg.Count -ge 20) { continue }
            $pcg.Add([ordered]@{ identity = 'id-eps-engine'; right = "$($g.RightName)"; untilUtc = (ConvertTo-EpsUplinkIso $u) })
        }
        if ($pcg.Count) { $o.Permissions.perChangeGrants = @($pcg) }
        $o.MissingIds = @($ids)
    }
    $ctl = [System.Collections.Generic.List[object]]::new()
    foreach ($c in @($Catalog.controls)) {
        # 2.1.117 (Invardia 2026-12-10): run-limits only once Invardia's closed list holds it (an unknown control id refuses the
        # whole record) - $script:EpsSetupRunLimitsLive is flipped when Invardia confirms the entry is live
        if ("$($c.id)" -eq 'run-limits' -and -not $script:EpsSetupRunLimitsLive) { continue }
        $f = $Facts.Controls["$($c.id)"]
        $state = if ($f -and "$($f.state)" -in 'ok', 'missing', 'wrong', 'unknown') { "$($f.state)" } else { 'unknown' }
        $val = if ($f -and $null -ne $f.value -and @($c.enum) -ccontains "$($f.value)") { "$($f.value)" } else { $null }
        $row = [ordered]@{ id = "$($c.id)"; state = $state; value = $val; sinceUtc = $null }
        # 2.1.108 UPLINK-SETUP reasonClass (framework 2026-12-08): WHY a control is unknown, from the CLOSED list, ONLY with
        # state unknown (any other state or value refuses the whole record); a control with no fact = not-measured
        if ($state -eq 'unknown') {
            $rcl = if (-not $f) { 'not-measured' } else { "$($f.reasonClass)" }
            if ($script:EpsSetupReasonClasses -ccontains $rcl) { $row.reasonClass = $rcl }
        }
        $ctl.Add($row)
    }
    $o.Controls = @($ctl)
    # 2.1.142 ENDPOINTS (framework §8.9) + HEARTBEAT-FIELDS v14 (LIVE at Invardia 2026-12-16): the setup report carries the
    # install's addresses (Invardia's SETUP_FIELDS 'Endpoints', the heartbeat's shape - added to the stored ones) and its own
    # resource group ('ResourceGroup'); none / not valid = left out
    if (Get-Command ConvertTo-EpsUplinkEndpoints -ErrorAction SilentlyContinue) {
        $sep = @(ConvertTo-EpsUplinkEndpoints -Endpoints @($Facts.Endpoints))
        if ($sep.Count) { $o.Endpoints = @($sep) }
        $srg = ConvertTo-EpsUplinkResourceGroup -Name "$($Facts.ResourceGroup)"
        if ($srg) { $o.ResourceGroup = $srg }
    }
    $o
}

function Get-EpsIdentityPermissionsControl {
    <# PURE. The control 'identity-permissions' from the live-rights-* setup steps -> @{ state; reasonClass }: missing when one
       is missing, unknown when one is not ok, ok when all are ok, unknown (not-run-yet) when none was read.
       2.1.120 (Invardia task af12e3e3): a step that is n/a (an approved identity waiting for Invardia's grant step) does not
       count - the control is derived from the other identities' steps. #>
    param([object[]]$SetupSteps = @())
    $lrs = @($SetupSteps | Where-Object { $_ -and "$($_.key)" -like 'live-rights*' -and "$($_.state)" -ne 'n/a' })
    @{ state = $(if (-not $lrs.Count) { 'unknown' } elseif (@($lrs | Where-Object { "$($_.state)" -eq 'missing' }).Count) { 'missing' } elseif (@($lrs | Where-Object { "$($_.state)" -ne 'ok' }).Count) { 'unknown' } else { 'ok' }); reasonClass = $(if (-not $lrs.Count) { 'not-run-yet' } else { 'read-failed' }) }
}

function Get-EpsUplinkSetupControls {
    <#
      The control list's states from the install's own data (SELECT only; framework 8.7 minimum set + EPS's two). Never
      throws: a control it cannot read is 'unknown'. -Edition / -LicenceState from the verified licence (the cycle's).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Edition = 'community', [string]$LicenceState = '', $SetupSteps = @(), [datetime]$NowUtc = [datetime]::UtcNow, [string]$Ring = $env:EPS_RING)
    $q = { param($sql) try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $sql; if ($v -is [DBNull]) { $null } else { $v } } catch { 'ERR' } }
    $set = { param($n, $d) try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $n -Default $d)" } catch { $null } }
    $c = [ordered]@{}
    $ageH = { param($v) if ($v -and $v -ne 'ERR') { ($NowUtc - [datetime]::SpecifyKind([datetime]$v, 'Utc')).TotalHours } }
    $upd = & $q "SELECT MAX(StartedAtUtc) FROM eps.Run WHERE Job = N'Update'"
    $c['updater-deployed'] = @{ state = $(if ($upd -eq 'ERR') { 'unknown' } elseif (-not $upd) { 'missing' } elseif ((& $ageH $upd) -le 48) { 'ok' } else { 'wrong' }); reasonClass = 'read-failed' }
    $ue = & $set 'Update.Enabled' 'true'
    $c['updater-schedule'] = @{ state = $(if ($null -eq $ue) { 'unknown' } elseif ($ue -eq 'true') { 'ok' } else { 'wrong' }); value = $(if ($null -eq $ue) { $null } elseif ($ue -eq 'true') { 'enabled' } else { 'disabled' }); reasonClass = 'read-failed' }
    $c['update-pinned'] = @{ state = $(if ($null -eq $ue) { 'unknown' } else { 'ok' }); value = $(if ($null -eq $ue) { $null } elseif ($ue -eq 'true') { 'no' } else { 'yes' }); reasonClass = 'read-failed' }
    $c['update-ring'] = $(if ("$Ring".Trim() -match '^[0-3]$') { @{ state = 'ok'; value = "$Ring".Trim() } } else { @{ state = 'missing' } })
    $c['uplink-key'] = @{ state = 'ok' }   # this record is only built with the key in hand
    $c['licence-valid'] = @{ state = $(if ("$Edition" -eq 'community') { 'ok' } elseif ("$LicenceState" -in 'valid', 'grace') { 'ok' } elseif ("$LicenceState" -in 'expired', 'unreadable') { 'wrong' } elseif ("$LicenceState" -in 'none', 'waiting') { 'missing' } else { 'unknown' }); reasonClass = 'read-failed' }
    $mm = & $set 'Mail.Mode' 'none'
    $mr = & $q "SELECT Value FROM eps.UplinkState WHERE Name = N'mail.restriction'"
    $mrs = if ($mr -and $mr -ne 'ERR') { try { "$(($mr | ConvertFrom-Json).State)" } catch { '' } } else { '' }
    # 2.1.105 UPLINK-SETUP (framework UNKNOWN-NOT-GREEN, Invardia 2026-12-07): "mail-sender may carry the value off (no mail on
    # purpose / mail not set up) for every product, whatever its closed list's enum: neutral, never counted" - so Mail.Mode
    # none = state ok + value off (the catalog declares enum ["off"]); never 'missing', never a guessed ok for a real sender
    if ($mm -eq 'none') { $c['mail-sender'] = @{ state = 'ok'; value = 'off' } }
    else { $c['mail-sender'] = @{ state = $(if ($null -eq $mm) { 'unknown' } elseif ($mrs -eq 'failed') { 'wrong' } elseif ($mrs -in 'verified', 'pending' -or $mm -eq 'smtp') { 'ok' } else { 'unknown' }); reasonClass = $(if ($null -eq $mm -or $mr -eq 'ERR') { 'read-failed' } else { 'not-run-yet' }) } }
    $rc =& $set 'Mail.Recipients' '[]'
    $rcn = if ($null -ne $rc) { try { @(@("$rc" | ConvertFrom-Json -NoEnumerate) | Where-Object { "$_".Trim() }).Count } catch { 0 } }
    $c['alert-recipients'] = @{ state = $(if ($null -eq $rc) { 'unknown' } elseif ($rcn -gt 0) { 'ok' } else { 'missing' }); reasonClass = 'read-failed' }
    $c['identity-permissions'] = Get-EpsIdentityPermissionsControl -SetupSteps $SetupSteps
    $lr = & $q "SELECT MAX(EndedAtUtc) FROM eps.Run WHERE Status IN (N'Succeeded', N'PartlyFailed') AND Job NOT IN (N'Tick', N'Wake', N'Uplink', N'Update', N'Backup', N'DbInit', N'Config', N'SupportAccess', N'SupportRead', N'MailProbe')"
    $c['last-run-24h'] = @{ state = $(if ($lr -eq 'ERR') { 'unknown' } elseif (-not $lr) { 'missing' } elseif ((& $ageH $lr) -le 24) { 'ok' } else { 'wrong' }); reasonClass = 'read-failed' }
    $bk = & $q "SELECT MAX(EndedAtUtc) FROM eps.Run WHERE Job = N'Backup' AND Status = N'Succeeded'"
    $c['backup-configured'] = @{ state = $(if ($bk -eq 'ERR') { 'unknown' } elseif (-not $bk) { 'missing' } elseif ((& $ageH $bk) -le 48) { 'ok' } else { 'wrong' }); reasonClass = 'read-failed' }
    $bg = & $q "SELECT COUNT(*) FROM eps.BreakGlassAccount WHERE Directory = 'Entra' AND Enabled = 1"
    $c['breakglass-listed'] = @{ state = $(if ($bg -eq 'ERR' -or $null -eq $bg) { 'unknown' } elseif ([int]$bg -gt 0) { 'ok' } else { 'missing' }); reasonClass = 'read-failed' }
    # JOB-RUN-LIMIT (2.1.116): the control that names the timer job (caj-eps-support) in the closed list. The run limits are
    # written by the install and every update's roll. 2.1.118 (review D Low): MEASURED from what the update job last read of
    # the jobs (eps.UplinkState 'update.runLimits', written from the job list it already reads for the running images) - this
    # record still reads SQL only; nothing read yet or too old = unknown, never a guessed ok (UNKNOWN-NOT-GREEN)
    $rlt = & $q "SELECT Value FROM eps.UplinkState WHERE Name = N'update.runLimits'"
    $c['run-limits'] = ConvertTo-EpsRunLimitsControl -Text $(if ($rlt -eq 'ERR') { $null } else { "$rlt" }) -ReadFailed ($rlt -eq 'ERR') -NowUtc $NowUtc
    $c
}

function ConvertTo-EpsRunLimitsControl {
    <# PURE. 2.1.118 (review D Low, JOB-RUN-LIMIT): the setup record's run-limits control from eps.UplinkState 'update.runLimits'
       ({ "<timer job>": replicaTimeout seconds, readUtc } - the update job's read of its own jobs). Every timer job of
       $script:EpsTimerJobRunLimits must be read on its limit: all on it = ok; one on another limit = wrong; nothing stored /
       a job not read = unknown not-run-yet; the read older than 48 h (the update job runs nightly) or unreadable = unknown
       read-failed. -> @{ state; reasonClass } #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [bool]$ReadFailed = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($ReadFailed) { return @{ state = 'unknown'; reasonClass = 'read-failed' } }
    if (-not "$Text".Trim()) { return @{ state = 'unknown'; reasonClass = 'not-run-yet' } }
    $o = try { $Text | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { $null }
    if (-not $o) { return @{ state = 'unknown'; reasonClass = 'read-failed' } }
    $at = [datetime]::MinValue
    $atOk = if ($o['readUtc'] -is [datetime]) { $at = $o['readUtc'].ToUniversalTime(); $true } else { [datetime]::TryParse("$($o['readUtc'])", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at) }
    if (-not $atOk -or ($NowUtc.ToUniversalTime() - $at).TotalHours -gt 48) { return @{ state = 'unknown'; reasonClass = 'read-failed' } }
    $want = if ($script:EpsTimerJobRunLimits) { $script:EpsTimerJobRunLimits } else { [ordered]@{ 'caj-eps-support' = 270 } }
    foreach ($k in @($want.Keys)) {
        if (-not $o.ContainsKey("$k") -or "$($o["$k"])" -notmatch '^\d{1,7}$') { return @{ state = 'unknown'; reasonClass = 'not-run-yet' } }
        if ([int]"$($o["$k"])" -ne [int]$want[$k]) { return @{ state = 'wrong'; reasonClass = 'read-failed' } }
    }
    @{ state = 'ok'; reasonClass = 'read-failed' }
}

function Get-EpsSetupRecordHash {
    # PURE. What "a change of state" means for the setup record: every id with its state / value / count (times left out)
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Record)
    $parts = @(@($Record.GetStarted) | ForEach-Object { "s:$($_.step)=$($_.state)" }) + @(@($Record.Findings) | ForEach-Object { "f:$($_.id)=$($_.severity)/$($_.count)" }) +
             @(@($Record.Controls) | ForEach-Object { "c:$($_.id)=$($_.state)/$($_.value)" }) + @(if ($Record.Permissions) { "p:$($Record.Permissions.expected)/$($Record.Permissions.missing)/$($Record.Permissions.extra)" }) + @(if ($Record.Permissions) { @($Record.Permissions.perChangeGrants) | Where-Object { $_ } | ForEach-Object { "g:$($_.right)=$($_.untilUtc)" } }) + @(@($Record.MissingIds) | ForEach-Object { "m:$_" }) +
             @(@($Record.Endpoints) | Where-Object { $_ } | ForEach-Object { "e:$($_.kind)=$($_.url)" }) + @(if ($Record.ResourceGroup) { "rg:$($Record.ResourceGroup)" })   # 2.1.142: a new address / group = a change
    $b = [Text.Encoding]::UTF8.GetBytes(($parts | Sort-Object) -join '|')
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($b)).Substring(0, 16).ToLowerInvariant()
}

function Test-EpsSetupDue {
    # PURE. Send when the state changed, or once a day
    param([string]$Hash, $Last, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Last -or "$($Last.hash)" -ne $Hash) { return $true }
    $at = ConvertFrom-EpsUplinkTime "$($Last.sentUtc)"
    -not $at -or ($NowUtc - $at).TotalHours -ge ($script:EpsSetupRepeatHours - 0.25)
}

function Get-EpsUplinkPerChangeGrants {
    <# SQL READ. 2.1.157, exact since 2.1.158: the rights recorded for ONE change, each while its grant is valid AND the change still waits or
       runs. A change that ended in any way (made, failed, refused, cancelled, expired, sent but not confirmed) takes its grant out; the same
       right granted for another change that goes on stays, until THAT grant ends. A database without these tables = none. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { @(Get-EpsPerChangeGrantsNow -ConnectionString $ConnectionString) } catch { @() }   # (EPS-TgtSwitch.ps1, loaded by every engine job: the one rule, also for a right left behind)
}

function Get-EpsUplinkSetupFacts {
    # The setup record's facts (SELECT only, the same reads as the heartbeat's SetupSteps and the Get Started page)
    param([Parameter(Mandatory)][string]$ConnectionString, $SetupSteps, [string]$Edition, [string]$LicenceState, [datetime]$NowUtc = [datetime]::UtcNow)
    $ws = if (Get-Command Get-EpsWizardFacts -ErrorAction SilentlyContinue) { try { @(Get-EpsWizardSteps -Facts (Get-EpsWizardFacts -ConnectionString $ConnectionString)) } catch { @() } } else { @() }
    $lrs = try { $lt = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'setup.rights'")"; if ($lt.Trim()) { $lt | ConvertFrom-Json } } catch { $null }
    $exp = try { $rp = Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json'; @((Get-Content -LiteralPath $rp -Raw | ConvertFrom-Json -Depth 30).identities | ForEach-Object { @($_.rights) }).Count } catch { 0 }
    # 2.1.122: the Optional components' states (the rights check's own read) for Permissions.features; unreadable = $null (left out)
    $feat = if (Get-Command Get-EpsOptionalComponents -ErrorAction SilentlyContinue) { try { , @((Get-EpsOptionalComponents -ConnectionString $ConnectionString).components) } catch { $null } } else { $null }
    # 2.1.126: whether the heartbeat's Update.supportQuery send is on (the code gate + Uplink.SupportQuery.Enabled) - the feature key
    # 'supportQuery' that proves the switch to Invardia; a failed read = off (never claimed)
    $sqOn = if (Get-Command Get-EpsSupportQueryFeatureOn -ErrorAction SilentlyContinue) { try { [bool](Get-EpsSupportQueryFeatureOn -Enabled "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.SupportQuery.Enabled' -Default 'true')") } catch { $false } } else { $false }
    # 2.1.142 ENDPOINTS: the same addresses and resource group as the heartbeat's (EPS_WEB_URL / EPS_RESOURCE_GROUP of the job)
    # (the names come from the rights list itself - perChangeRights - as the count above: the job that sends this loads no install code)
    $pca = try { @((Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'rights\eps-rights.json') -Raw | ConvertFrom-Json -Depth 30).perChangeRights.rights | ForEach-Object { "$($_.right)" } | Where-Object { $_ }) } catch { @() }
    $pch = Get-EpsUplinkPerChangeGrants -ConnectionString $ConnectionString
    @{ WizardSteps = $ws; SetupSteps = @($SetupSteps); LiveRights = $lrs; ExpectedRights = $exp; Features = $feat; SupportQueryOn = $sqOn; PerChange = $pch; PerChangeAllowed = $pca
       Endpoints = $(if (Get-Command Get-EpsUplinkOwnEndpoints -ErrorAction SilentlyContinue) { @(Get-EpsUplinkOwnEndpoints) } else { @() }); ResourceGroup = "$env:EPS_RESOURCE_GROUP"
       Controls =(Get-EpsUplinkSetupControls -ConnectionString $ConnectionString -Edition $Edition -LicenceState $LicenceState -SetupSteps @($SetupSteps) -NowUtc $NowUtc) }
}

function Invoke-EpsUplinkSetupSend {
    <#
      One step of the uplink cycle (after the alerts): the setup record when due (a change, or 24 h) and switched on
      (Uplink.Setup.Enabled, default true since 2.1.107 - owner 2026-12-08 "these must be on by default"; before: default false - Invardia refuses Kind 'setup' from EPS until it imported the hand-over
      setup-catalog.json). -Post = the cycle's own poster (its budget and pauses). Never throws, never stops the cycle:
      @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Post, [string]$Version, [hashtable]$State = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Setup.Enabled' -Default 'true')" -ne 'true') { return @{ Sent = $false; Reason = 'the setup report is switched off' } }
        $cat = Get-EpsSetupCatalog
        if (-not $cat) { return @{ Sent = $false; Reason = 'setup report: the closed lists (engine/uplink/setup-catalog.json) are not readable - nothing sent' } }
        # the cycle's own heartbeat read of the setup steps when it sent one; else read now
        $steps0 = if ($null -ne $script:EpsUplinkCycleSetupSteps) { @($script:EpsUplinkCycleSetupSteps) } else { @((Get-EpsUplinkHeartbeatFacts -ConnectionString $ConnectionString -Version $Version).SetupSteps) }
        $lf = $script:EpsUplinkLicenceFields
        $f = Get-EpsUplinkSetupFacts -ConnectionString $ConnectionString -SetupSteps $steps0 -Edition $(if ($lf -and $lf.Edition) { "$($lf.Edition)" } else { 'community' }) -LicenceState $(if ($lf) { "$($lf.LicenceState)" }) -NowUtc $NowUtc
        $rec = New-EpsUplinkSetupRecord -Facts $f -Catalog $cat -Version $Version -NowUtc $NowUtc
        if (-not $rec) { return @{ Sent = $false; Reason = 'setup report: not built' } }
        $hash = Get-EpsSetupRecordHash -Record $rec
        $last = if ("$($State['setup.sent'])".Trim()) { try { "$($State['setup.sent'])" | ConvertFrom-Json } catch { $null } }
        if (-not (Test-EpsSetupDue -Hash $hash -Last $last -NowUtc $NowUtc)) { return @{ Sent = $false; Reason = 'setup report: no change since the last one (sent once a day)' } }
        $r = & $Post $rec
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "setup report not taken: $($r.Reason) - sent again next cycle" } }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'setup.sent' -Value (@{ hash = $hash; sentUtc = (ConvertTo-EpsUplinkIso $NowUtc) } | ConvertTo-Json -Compress)
        @{ Sent = $true; Reason = "setup report sent ($(@($rec.GetStarted).Count) steps, $(@($rec.Findings).Count) findings, $(@($rec.Controls).Count) controls)" }
    } catch { @{ Sent = $false; Reason = "setup report failed: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Max 200)" } }
}
