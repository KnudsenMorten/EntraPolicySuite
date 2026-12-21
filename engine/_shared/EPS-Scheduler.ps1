# EntraPolicySuite -- the scheduler: the engine check (started by a WAKE when work waits, and by the engine job's timer -
# every 5 min while the directory check is on, else every 15 min; ENGINE-ONDEMAND-1, 2.1.103) works out which recurring job is due
# and STARTS that job's own Container Apps Job (DESIGN §2, §4). The tick runs no job itself, so a long user tagging run
# never delays the tamper monitor.
#
#   converge the schedule rows -> requests ("Run now", previews, approved re-runs) -> due scheduled jobs
#   each start: enabled? implemented? not still running (overlap guard)? -> claim atomically -> ARM start
#
# Every tick is an eps.Run (Job = 'Tick') with its decisions, so "why did my job not run at 01:00?" has an answer.
# Dot-source EPS-SqlStore.ps1 and EPS-Graph.ps1 (Get-EpsToken, $script:EpsHttp) first.

Set-StrictMode -Off
# ENGINE-ONDEMAND-1 (2.1.103): an 'every <N>' schedule is due N minus this slack after its last start / end / heartbeat - a
# check that starts some seconds earlier than the last one (the container start varies) never slips a whole timer step
$script:EpsEveryDueSlackSeconds = 120
$script:EpsAcaApi = '2025-01-01'   # pinned, as PIM: a floating api-version turns a platform change into a broken tick

function Get-EpsDefaultJobSchedule {
    # DESIGN §4: today's VisualCron jobs, de-duplicated. Implemented = this release has the job's code; the tick never
    # starts a job that is not (it says so in its run record).
    # JOB-RUN-LIMIT (framework 12.24, owner 2026-10-15: "job limit must be ... 7 days ... we can not limit cap session
    # runtime"; large tenants run long): EVERY job's replicaTimeout is Azure's maximum, 604,800 s (7 days) - no product-
    # chosen run-time cap (2.1.89 dropped lane A's per-job limits). A HANG is caught by the product: the watchdog's
    # no-progress rule (60 min, EPS-Watchdog.ps1; the jobs without a run row end themselves) + STALE-RUN-1. The install
    # writes it; every update raises an existing job to it (Get-EpsJobTimeoutPatch).
    @(
        [pscustomobject]@{ Job = 'UserTagging';    Schedule = 'daily 01:00'; AcaJobName = 'caj-eps-usertag';   Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'DeviceTagging';  Schedule = 'daily 01:30'; AcaJobName = 'caj-eps-devicetag'; Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'IdentityReport'; Schedule = 'daily 02:00'; AcaJobName = 'caj-eps-idreport';  Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        # the per-user sign-in methods, cached per user and re-read on change (SecurityInsight's design; owner 2026-11-09
        # "Both, as SI" / "remember to do the cachin"): 8 minutes per run at most, the next run carries on (EPS-SignInMethods)
        # FAST-START (owner 2026-11-09: "why is it not starting automatically if not running" -> "Web may send a wake-up" /
        # "just make it like fx pim does it with delta"): the web app puts a message on eps-wake right after it writes a
        # request; this job then runs ONE normal engine check (Invoke-EpsTick, the same claims and guards) - the work starts
        # within seconds instead of at the next 5-minute check. The web identity may only SEND to this one queue.
        [pscustomobject]@{ Job = 'Wake';           Schedule = 'manual';      AcaJobName = 'caj-eps-wake';      Implemented = $true; AlwaysOn = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'SignInMethods';  Schedule = 'every 15m';   AcaJobName = 'caj-eps-signinmethods'; Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'NamedLocations'; Schedule = 'daily 06:00'; AcaJobName = 'caj-eps-namedloc';  Implemented = $true; TimeoutSeconds = 604800 }   # V1-PARITY P8 (2.0.82): v1's service-tag job
        [pscustomobject]@{ Job = 'TamperMonitor';  Schedule = 'every 15m';   AcaJobName = 'caj-eps-tamper';    Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }   # UPD-STUCK-RUN: a 30-s job, never 7 days
        [pscustomobject]@{ Job = 'PolicyDeploy';   Schedule = 'manual';      AcaJobName = 'caj-eps-policy';    Implemented = $false; TimeoutSeconds = 604800 }
        # the CA Policy Analyzer (DESIGN §5.7): manual - its MONITORS have their own schedules (eps.CaMonitor); Parallel =
        # several executions side by side, one per request / monitor (owner 2026-10-30), the overlap guard per monitor
        [pscustomobject]@{ Job = 'CAPolicyAnalyzer'; Schedule = 'manual';    AcaJobName = 'caj-eps-caanalyzer'; Implemented = $true; EnabledDefault = $true; Parallel = $true; TimeoutSeconds = 604800 }
        # SEC-AUDIT-1 S1: the engine applies every configuration change (signed requests from the web app); always on
        [pscustomobject]@{ Job = 'Config';         Schedule = 'manual';      AcaJobName = 'caj-eps-config';    Implemented = $true; AlwaysOn = $true; TimeoutSeconds = 604800 }
        # UPLINK-1 (owner 2026-11-01 "Yes, identified only"): the Invardia heartbeat (framework §8.4) + run and alert records,
        # from its OWN job and queue - not the tick, not a work job. Uplink.Enabled is ON by default but INERT without the
        # per-install key in the install's Key Vault (the job then sends nothing and says why). 2.1.89: HOURLY (was every 4 h;
        # an existing install's untouched 'every 4h' row is moved by the update job - Sync-EpsUplinkHourly, EPS-Updater.ps1)
        [pscustomobject]@{ Job = 'Uplink';         Schedule = 'every 1h';    AcaJobName = 'caj-eps-uplink';    Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        # UPDATER-1 phase 1 (owner 2026-11-04 "Yes, build it now"): every night, which release is approved for this install's
        # ring - CHECK ONLY: it reports, it installs nothing (EPS-Updater.ps1)
        [pscustomobject]@{ Job = 'Update';         Schedule = 'daily 03:00'; AcaJobName = 'caj-eps-update';    Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        # UNDO-BACKUP (owner 2026-11-05: "ok go with daily keep 30"): every CA policy, named location and authentication
        # strength, and the tagging configuration, stored once a day (the newest 30 kept); reads the tenant only
        [pscustomobject]@{ Job = 'Backup';         Schedule = 'daily 00:30'; AcaJobName = 'caj-eps-backup';    Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        # CA-EDIT-PICKERS (owner 2026-11-05: "consider a discovery process monthly to get available options per field via
        # graph"): Graph beta's $metadata + the tenant's lists -> the Edit form's options (EPS-CaOptions.ps1); reads only
        [pscustomobject]@{ Job = 'CaOptions';      Schedule = 'monthly 1 04:00'; AcaJobName = 'caj-eps-caoptions'; Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
        # 2.1.103 DEFAULTS-ON-1 (owner 2026-12-07 "eps have become useless, since everything is turned off my default
        # everywhere"): EnabledDefault = on unless a person switched it off - the tagging jobs (their modes stay Preview), the
        # tamper monitor, the analyzer, the identity report, the sign-in methods and the three targeting jobs (the membership
        # engine only COMPUTES while 'EPS fills groups' is off). A switch a person set keeps its value (no row = the default).
        # (the older "off until switched on" notes below are kept as history - SUPERSEDED by this line)
        # TARGETING PACKAGES (2.1.94, internal/TARGETING-ADJUSTMENTS.md items 37-41): the read job (delta + snapshot, read only;
        # off until switched on, as every feature - only the uplink and the backup start on their own) and the membership engine (off by default; dry-run per package). Both in the 'Targeting' AREA: never
        # two runs of one job, never a delta and a scheduled run of the area side by side, and the membership waits for the
        # cycle's tagging (After). SCHED-1 as PIM: FinishBased = the next run is due the interval after the last run ENDED
        # (Test-EpsFinishJobDue); a slot missed while the area was busy runs ONCE when it is free (one schedule row, no pile-up).
        [pscustomobject]@{ Job = 'TargetingSync';       Schedule = 'every 1h'; AcaJobName = 'caj-eps-tgtsync';   Implemented = $true; EnabledDefault = $true; Area = 'Targeting'; FinishBased = $true; TimeoutSeconds = 604800 }
        # the operator's switch / rollback / Intune link (Principle 0: request only, never scheduled) and the targeting reports
        # (each report's own schedule, Off by default, checked hourly; "Send now" = a request) - both off until switched on
        [pscustomobject]@{ Job = 'TargetingSwitch';     Schedule = 'manual';   AcaJobName = 'caj-eps-tgtswitch'; Implemented = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'TargetingReports';    Schedule = 'every 1h'; AcaJobName = 'caj-eps-tgtreports'; Implemented = $true; EnabledDefault = $true; FinishBased = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'TargetingMembership'; Schedule = 'every 1h'; AcaJobName = 'caj-eps-tgtmember'; Implemented = $true; EnabledDefault = $true; Area = 'Targeting'; FinishBased = $true; After = @('UserTagging', 'DeviceTagging'); TimeoutSeconds = 604800 }
    )
}

function Test-EpsFinishJobDue {
    <#
      PURE. SCHED-1 (PIM's scheduler, internal/TARGETING-ADJUSTMENTS.md item 38): an 'every <N>' job is due N after its last
      run ENDED (-LastEndedUtc), never while it runs (-Running) - a long run never makes the next one start right behind it,
      and a slot missed while it ran or its area was busy is run ONCE when it is free (the due stays true; one row, no
      pile-up). Never ended (first run) = from the last start, as Test-EpsJobDue. Any other schedule = Test-EpsJobDue.
      -> @{ Due; Reason; OccurrenceUtc }
    #>
    param([Parameter(Mandatory)][string]$Schedule, [Parameter(Mandatory)][datetime]$NowUtc, $LastStartedUtc, $LastEndedUtc, [bool]$Running = $false, [string]$TimeZone = 'UTC')
    $p = ConvertFrom-EpsSchedule $Schedule
    if ($p.Kind -ne 'every') { return (Test-EpsJobDue -Schedule $Schedule -NowUtc $NowUtc -LastStartedUtc $LastStartedUtc -TimeZone $TimeZone) }
    if ($Running) { return @{ Due = $false; Reason = 'its previous run is still running - the next is due the interval after it ends' } }
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $ls = if ($LastStartedUtc -and $LastStartedUtc -isnot [DBNull]) { [datetime]::SpecifyKind([datetime]$LastStartedUtc, 'Utc') }
    $le = if ($LastEndedUtc -and $LastEndedUtc -isnot [DBNull]) { [datetime]::SpecifyKind([datetime]$LastEndedUtc, 'Utc') }
    # a start after the last end = that run has not written its end yet (starting): not due
    if ($ls -and (-not $le -or $ls -gt $le) -and ($now - $ls).TotalMinutes -lt 15) { return @{ Due = $false; Reason = "started $([math]::Round(($now - $ls).TotalMinutes)) min ago - waits for that run" } }
    $base = if ($le) { $le } else { $ls }
    if (-not $base -or ($now - $base).TotalSeconds -ge ($p.Every * 60 - $script:EpsEveryDueSlackSeconds)) { return @{ Due = $true; Reason = "every $($p.Every)m after the last run ended$(if ($le) { " ($($le.ToString('HH:mm'))Z)" })"; OccurrenceUtc = $now } }
    @{ Due = $false; Reason = "every $($p.Every)m after the last run ended: $([math]::Round(($now - $base).TotalMinutes)) min ago" }
}

function Test-EpsFinishBasedSchedule {
    <#
      PURE. SCHED-1 (2.1.104, every product, owner 2026-10-04 "its cadence starts x min when job finishes"): EVERY job whose
      schedule is 'every <N>' follows finish + N (Test-EpsFinishJobDue) - the default interval jobs (SignInMethods,
      TamperMonitor, the Targeting jobs) and any job a person set to an interval. A fixed time of day keeps its clock and
      never overlaps (the overlap guard). The one exception: the support link (Uplink) - its clock is the last SENT heartbeat
      (HEARTBEAT-CLOCK-1, Test-EpsUplinkHeartbeatDue), which already counts from the end of the send. A schedule it cannot
      read = $false (the old rule, never a stop).
    #>
    param([Parameter(Mandatory)][string]$Job, [string]$Schedule, [bool]$DefaultFinishBased = $false)
    if ($Job -eq 'Uplink') { return $false }
    if ($DefaultFinishBased) { return $true }
    $p = try { ConvertFrom-EpsSchedule "$Schedule" } catch { $null }
    [bool]($p -and $p.Kind -eq 'every')
}

function Get-EpsJobAreaBusy {
    <#
      The AREA LOCK (item 38): which other job of -Job's area runs, is dispatched, or was started in the last 15 minutes and
      has not ended - and which of its -After jobs (the cycle's tagging) runs now. $null = free, else the reason. Read on the
      scheduler's own tables (eps.Run, eps.JobRequest, eps.JobSchedule); a failed read = busy (never two writers on a doubt).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job, [string[]]$AreaJobs = @(), [string[]]$After = @(), [string[]]$StartedNow = @())
    $others = @($AreaJobs | Where-Object { $_ -and $_ -ne $Job })
    foreach ($o in $others) { if ($StartedNow -contains $o) { return "$o was started in this engine check" } }
    try {
        foreach ($o in $others) {
            $busy = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $o } -Query "SELECT (SELECT COUNT(*) FROM eps.Run WHERE Job = @j AND Status = 'Running') + (SELECT COUNT(*) FROM eps.JobRequest WHERE Job = @j AND Status IN ('Dispatched', 'Running')) + (SELECT COUNT(*) FROM eps.JobSchedule s WHERE s.Job = @j AND s.LastStartedUtc > DATEADD(MINUTE, -15, SYSUTCDATETIME()) AND NOT EXISTS (SELECT 1 FROM eps.Run r WHERE r.Job = @j AND r.EndedAtUtc IS NOT NULL AND r.StartedAtUtc >= DATEADD(SECOND, -5, s.LastStartedUtc)))")
            if ($busy -gt 0) { return "$o runs in the same area" }
        }
        foreach ($a in @($After | Where-Object { $_ })) {
            $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $a } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = @j AND Status = 'Running'")
            if ($n -gt 0) { return "waits for $a to finish (the cycle's tagging first)" }
        }
    } catch { return "the area could not be checked ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    $null
}

function ConvertFrom-EpsSchedule {
    # 'daily 01:00' | 'weekly sun 19:00' | 'monthly 1 04:00' | 'every 15m' | 'every 3h' | 'manual' -> @{ Kind; Hour; Minute;
    # Day (weekly: the weekday; monthly: the day of the month, 1-28 so every month has it); Every }
    # (Every in minutes). Throws on anything else, so a typo is refused when the setting is saved, not discovered at 01:00.
    param([Parameter(Mandatory)][string]$Schedule)
    $s = $Schedule.Trim().ToLowerInvariant()
    if ($s -eq 'manual') { return @{ Kind = 'manual' } }
    if ($s -match '^every\s+(\d{1,3})h$') { $n = [int]$Matches[1]; if ($n -lt 1 -or $n -gt 168) { throw "'$Schedule': every 1h to every 168h" }; return @{ Kind = 'every'; Every = $n * 60 } }
    if ($s -match '^every\s+(\d{1,4})m$') { $n = [int]$Matches[1]; if ($n -lt 5) { throw "'$Schedule': the engine checks schedules every 5 minutes - at least 'every 5m'" }; return @{ Kind = 'every'; Every = $n } }
    if ($s -match '^daily\s+([01]\d|2[0-3]):([0-5]\d)$') { return @{ Kind = 'daily'; Hour = [int]$Matches[1]; Minute = [int]$Matches[2] } }
    if ($s -match '^weekly\s+(mon|tue|wed|thu|fri|sat|sun)\s+([01]\d|2[0-3]):([0-5]\d)$') {
        $d = @{ sun = 0; mon = 1; tue = 2; wed = 3; thu = 4; fri = 5; sat = 6 }[$Matches[1]]
        return @{ Kind = 'weekly'; Day = [DayOfWeek]$d; Hour = [int]$Matches[2]; Minute = [int]$Matches[3] }
    }
    if ($s -match '^monthly\s+(\d{1,2})\s+([01]\d|2[0-3]):([0-5]\d)$') {
        $d = [int]$Matches[1]; if ($d -lt 1 -or $d -gt 28) { throw "'$Schedule': a monthly day is 1 to 28 (every month has it)" }
        return @{ Kind = 'monthly'; Day = $d; Hour = [int]$Matches[2]; Minute = [int]$Matches[3] }
    }
    throw "'$Schedule' is not a schedule: use 'daily HH:mm', 'weekly <mon..sun> HH:mm', 'monthly <1-28> HH:mm', 'every <N>m', 'every <N>h' or 'manual'"
}

# ---- CA-DAILY-ANALYSIS-1 (2.1.138, DESIGN §15.9; owner decision 32416eb5, 2026-12-15): the daily analysis of every policy that is
# On or Report-only - one run of the CA Policy Analyzer job. Monitor = the mark on its analyses, never a valid monitor name.
$script:EpsCaDaily = @{ Monitor = '(daily)'; Schedule = 'daily 05:00'; Setting = 'CAPolicyAnalyzer.Daily.Enabled'; Scope = '{"monitor":null,"request":null,"daily":true}'
                        RetryMinutes = 60; MaxTries = 3; SeenHours = 24; MaxSignIns = 500000 }
function Get-EpsCaDailyDue {
    <# PURE. Is the daily analysis due at -NowUtc? -Rows: its own runs of the last two days (Status, StartedAtUtc, EndedAtUtc). Due once
       per 05:00 in the install's time zone (caught up within 6 h, as every daily job); never while one runs; a run that FAILED is
       started again after 60 min, at most 3 tries for the same day. -> @{ Due; Reason } #>
    param([object[]]$Rows = @(), [Parameter(Mandatory)][datetime]$NowUtc, [string]$TimeZone = 'UTC')
    $rows0 = @($Rows | Where-Object { $_ -and $_.StartedAtUtc -and $_.StartedAtUtc -isnot [DBNull] } | Sort-Object { [datetime]$_.StartedAtUtc } -Descending)
    if (@($rows0 | Where-Object { "$($_.Status)" -eq 'Running' }).Count) { return @{ Due = $false; Reason = 'its previous run is still running' } }
    $d = Test-EpsJobDue -Schedule $script:EpsCaDaily.Schedule -NowUtc $NowUtc -LastStartedUtc $null -TimeZone $TimeZone
    if (-not $d.Due) { return @{ Due = $false; Reason = $d.Reason } }
    $today = @($rows0 | Where-Object { [datetime]::SpecifyKind([datetime]$_.StartedAtUtc, 'Utc') -ge $d.OccurrenceUtc })
    if (-not $today.Count) { return @{ Due = $true; Reason = $d.Reason } }
    if ("$($today[0].Status)" -ne 'Failed') { return @{ Due = $false; Reason = "already run for today ($($today[0].Status))" } }
    if ($today.Count -ge $script:EpsCaDaily.MaxTries) { return @{ Due = $false; Reason = "failed $($today.Count) times today - tomorrow's run is the next" } }
    $end = if ($today[0].EndedAtUtc -and $today[0].EndedAtUtc -isnot [DBNull]) { [datetime]$today[0].EndedAtUtc } else { [datetime]$today[0].StartedAtUtc }
    $wait = [math]::Ceiling($script:EpsCaDaily.RetryMinutes - ($NowUtc - [datetime]::SpecifyKind($end, 'Utc')).TotalMinutes)
    if ($wait -gt 0) { return @{ Due = $false; Reason = "the last try failed - tried again in $wait min" } }
    @{ Due = $true; Reason = "$($d.Reason) - try $($today.Count + 1) of $($script:EpsCaDaily.MaxTries) after a failed run" }
}
function Get-EpsCaDailyRunInsertSql {
    # PURE. The daily run's own row, written only when none runs and none finished in the last 12 h (a second start ends at once)
    "INSERT INTO eps.Run (RunId, Job, Mode, Scope) SELECT @id, N'CAPolicyAnalyzer', N'Preview', @s WHERE NOT EXISTS (SELECT 1 FROM eps.Run WHERE Job = N'CAPolicyAnalyzer' AND Scope = @s AND (Status = N'Running' OR (Status IN (N'Succeeded', N'PartlyFailed') AND StartedAtUtc > DATEADD(HOUR, -12, SYSUTCDATETIME()))))"
}

function Test-EpsJobDue {
    <#
    .SYNOPSIS
        Is a job due at -NowUtc? Returns @{ Due; Reason; OccurrenceUtc }.
        A daily / weekly job is due once per occurrence, when it has not started since that occurrence and the
        occurrence is at most -CatchUpHours old (a tick that was down at 01:00 still runs it at 01:20, not two days later).
    #>
    param([Parameter(Mandatory)][string]$Schedule, [Parameter(Mandatory)][datetime]$NowUtc, $LastStartedUtc,
          [string]$TimeZone = 'UTC', [int]$CatchUpHours = 6)
    $p = ConvertFrom-EpsSchedule $Schedule
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $last = if ($LastStartedUtc) { [datetime]::SpecifyKind([datetime]$LastStartedUtc, 'Utc') }
    switch ($p.Kind) {
        'manual' { return @{ Due = $false; Reason = 'manual (Run now only)' } }
        'every' {
            # slack (2 min since 2.1.103 ENGINE-ONDEMAND-1, 30 s before): a check that starts a little early must not push an
            # every-15m job to the next timer step
            if (-not $last -or ($now - $last).TotalSeconds -ge ($p.Every * 60 - $script:EpsEveryDueSlackSeconds)) { return @{ Due = $true; Reason = "every $($p.Every)m"; OccurrenceUtc = $now } }
            return @{ Due = $false; Reason = "every $($p.Every)m: last start $([math]::Round(($now - $last).TotalMinutes)) min ago" }
        }
    }
    $tz = [TimeZoneInfo]::FindSystemTimeZoneById($TimeZone)
    $local = [TimeZoneInfo]::ConvertTimeFromUtc($now, $tz)
    $occ = [datetime]::new($local.Year, $local.Month, $local.Day, $p.Hour, $p.Minute, 0, [DateTimeKind]::Unspecified)
    if ($p.Kind -eq 'weekly') { while ($occ.DayOfWeek -ne $p.Day -or $occ -gt $local) { $occ = $occ.AddDays(-1) } }
    elseif ($p.Kind -eq 'monthly') { $occ = [datetime]::new($local.Year, $local.Month, $p.Day, $p.Hour, $p.Minute, 0, [DateTimeKind]::Unspecified); if ($occ -gt $local) { $occ = $occ.AddMonths(-1) } }
    elseif ($occ -gt $local) { $occ = $occ.AddDays(-1) }
    $occUtc = [TimeZoneInfo]::ConvertTimeToUtc($occ, $tz)
    if ($last -and $last -ge $occUtc) { return @{ Due = $false; Reason = "already started for $($occ.ToString('yyyy-MM-dd HH:mm')) $TimeZone"; OccurrenceUtc = $occUtc } }
    if (($now - $occUtc).TotalHours -gt $CatchUpHours) { return @{ Due = $false; Reason = "missed $($occ.ToString('yyyy-MM-dd HH:mm')) by more than $CatchUpHours h - waits for the next"; OccurrenceUtc = $occUtc } }
    @{ Due = $true; Reason = "$Schedule ($($occ.ToString('yyyy-MM-dd HH:mm')) $TimeZone)"; OccurrenceUtc = $occUtc }
}

function Test-EpsUplinkHeartbeatDue {
    <#
      PURE. HEARTBEAT-CLOCK-1 (2.1.82, Invardia; 4 h = the owner's decision): the support link's 'every <N>h' schedule counts
      from the last SENT regular heartbeat (-HeartbeatSlotUtc - the link mirrors its 'heartbeat.slot' into eps.Setting
      'uplink.heartbeat-slot', which the tick may read), never from the link's last START: a link run that sent no heartbeat
      (a report-only run, the at-once run after an update) no longer pushes the next heartbeat out (internal 2026-11-30: 04:25
      heartbeat, 04:55 start, the next one ~08:56). Due = N h since that heartbeat (30 s slack) and the link has not started
      in the last -MinGapMinutes (a heartbeat that keeps failing is tried again hourly, never every engine check). No slot
      readable = the schedule as before (from the last start). -> @{ Due; Reason; OccurrenceUtc }
    #>
    param([Parameter(Mandatory)][string]$Schedule, [Parameter(Mandatory)][datetime]$NowUtc, $LastStartedUtc, $HeartbeatSlotUtc, [int]$MinGapMinutes = 60)
    $p = try { ConvertFrom-EpsSchedule $Schedule } catch { $null }
    $slot = $null
    if ($HeartbeatSlotUtc -and $HeartbeatSlotUtc -isnot [DBNull]) { try { $slot = [datetime]::Parse("$HeartbeatSlotUtc", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $slot = $null } }
    if (-not $p -or $p.Kind -ne 'every' -or -not $slot) { return (Test-EpsJobDue -Schedule $Schedule -NowUtc $NowUtc -LastStartedUtc $LastStartedUtc) }
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $since = ($now - $slot).TotalSeconds
    if ($since -lt ($p.Every * 60 - $script:EpsEveryDueSlackSeconds)) { return @{ Due = $false; Reason = "every $($p.Every)m from the last heartbeat sent ($($slot.ToString('yyyy-MM-dd HH:mm'))Z): $([math]::Round($since / 60)) min ago" } }
    # 2.1.89 (hourly heartbeat): the gap is never longer than the schedule allows - 'every 1h' waits at most 50 min after the
    # link's last start (a 60-min gap would push every hourly heartbeat to the 65th minute)
    $gap = [math]::Min($MinGapMinutes, [math]::Max(5, $p.Every - 10))
    if ($LastStartedUtc -and $LastStartedUtc -isnot [DBNull]) {
        $ls = [datetime]::SpecifyKind([datetime]$LastStartedUtc, 'Utc')
        if (($now - $ls).TotalMinutes -lt $gap) { return @{ Due = $false; Reason = "the heartbeat is due (last sent $($slot.ToString('yyyy-MM-dd HH:mm'))Z) - the link started $([math]::Round(($now - $ls).TotalMinutes)) min ago, tried again after $gap min" } }
    }
    @{ Due = $true; Reason = "every $($p.Every)m from the last heartbeat sent ($($slot.ToString('yyyy-MM-dd HH:mm'))Z)"; OccurrenceUtc = $now }
}

function Get-EpsReleaseModeSchedule {
    <# PURE. RELEASE-CONTROL pt 3: the support link's schedule while release mode asks for a report every -EveryMinutes: 'every
       <N>m' when that is SHORTER than the schedule as set ('every 1h' -> 'every 15m'); a daily / cron / shorter schedule, or
       no release mode (-EveryMinutes 60 or more than the schedule), stays as it is. #>
    param([string]$Schedule, [int]$EveryMinutes = 60)
    $p = try { ConvertFrom-EpsSchedule $Schedule } catch { $null }
    if ($EveryMinutes -ge 1 -and $p -and $p.Kind -eq 'every' -and [int]$p.Every -gt $EveryMinutes) { return "every ${EveryMinutes}m" }
    $Schedule
}

# 2.1.125 HEARTBEAT-FIELDS Telemetry, the final opt-out beat (framework UPDATE-1.4 "opt-out / opt-in are reported once"; the
# HEARTBEAT-FIELDS row: "an opt-out: the last heartbeat before the uplink stops carries enabled: false"). When a SuperAdmin
# switches the support link off (Uplink.Enabled -> false), ONE last heartbeat carries Telemetry { enabled: false, changedUtc }
# and then nothing leaves. The setting save is never touched: the tick starts the link once for it (the feature check is
# skipped for this one start only), or the link's next run sends it. Recorded in eps.Setting 'uplink.optout-beat' (the tick
# may read eps.Setting, never eps.UplinkState) as "<changedUtc>|<handledUtc>|<sent|refused|no-key>".
$script:EpsUplinkOptOutBeatSetting = 'uplink.optout-beat'
$script:EpsUplinkOptOutBeatHours = 24           # a switch-off older than this is never reported late (nothing leaves) - 2.1.125 security review 9(d): 24 h (was 7 days)
$script:EpsUplinkOptOutBeatRetryMinutes = 60    # a beat that could not be sent is tried again by the tick at most hourly
function ConvertFrom-EpsOptOutBeatTime {
    # PURE. A [datetime] / ISO text -> UTC [datetime]; $null / DBNull / not a time -> $null
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [datetime]) { return $(if ($Value.Kind -eq 'Local') { $Value.ToUniversalTime() } else { [datetime]::SpecifyKind($Value, 'Utc') }) }
    $t = "$Value".Trim(); if (-not $t) { return $null }
    try { [datetime]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null }
}
function Test-EpsUplinkOptOutBeatDue {
    <#
      PURE. Is the ONE last heartbeat after a switch-off due? -Value / -ChangedUtc = the Uplink.Enabled row (Value, UpdatedAtUtc);
      -Mark = eps.Setting 'uplink.optout-beat'; -HeartbeatSlotUtc = the last REGULAR heartbeat sent ('uplink.heartbeat-slot').
      Due only when: the link is off ('false'), the switch time is known and at most EpsUplinkOptOutBeatHours old, a regular
      heartbeat was sent before (the link was running), and this switch-off is not handled yet. "Not handled yet" = no mark,
      or a mark for an EARLIER switch-off with a regular heartbeat after it (the link was on again in between) - a re-save of
      the setting while it stays off moves its time but sends nothing more. The tick (no -IgnoreRetryGap) also waits
      EpsUplinkOptOutBeatRetryMinutes after the link's last start since the switch-off (a send that failed is retried hourly).
      -> @{ Due; Reason; ChangedUtc }
    #>
    param([AllowNull()]$Value, [AllowNull()]$ChangedUtc, [AllowNull()]$Mark, [AllowNull()]$HeartbeatSlotUtc, [Parameter(Mandatory)][datetime]$NowUtc, [AllowNull()]$LastStartedUtc, [switch]$IgnoreRetryGap)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    if ("$Value".Trim().ToLowerInvariant() -ne 'false') { return @{ Due = $false; Reason = 'the support link is on'; ChangedUtc = $null } }
    $ch = ConvertFrom-EpsOptOutBeatTime $ChangedUtc
    if (-not $ch) { return @{ Due = $false; Reason = 'when the support link was switched off is not known - nothing is sent'; ChangedUtc = $null } }
    $chIso = $ch.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    if (($now - $ch).TotalHours -gt $script:EpsUplinkOptOutBeatHours) { return @{ Due = $false; Reason = "switched off at $chIso, more than $($script:EpsUplinkOptOutBeatHours) h ago - nothing is sent"; ChangedUtc = $ch } }
    $slot = ConvertFrom-EpsOptOutBeatTime $HeartbeatSlotUtc
    if (-not $slot) { return @{ Due = $false; Reason = 'no regular report was sent before the switch-off - nothing is sent'; ChangedUtc = $ch } }
    $mk = "$Mark".Trim()
    if ($mk) {
        $p = $mk -split '\|'
        $mCh = ConvertFrom-EpsOptOutBeatTime $p[0]; $mAt = if ($p.Count -gt 1) { ConvertFrom-EpsOptOutBeatTime $p[1] } else { $null }
        # compared to the second (the mark keeps whole seconds; the setting's time has fractions)
        if ($mCh -and $mCh.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) -eq $chIso) { return @{ Due = $false; Reason = "the last report for the switch-off at $chIso was already handled ($(if ($p.Count -gt 2) { $p[2] } else { 'sent' }))"; ChangedUtc = $ch } }
        if (-not $mAt -or $slot -le $mAt) { return @{ Due = $false; Reason = 'the last report for this switch-off was already handled (no regular report since)'; ChangedUtc = $ch } }
    }
    if (-not $IgnoreRetryGap) {
        $ls = ConvertFrom-EpsOptOutBeatTime $LastStartedUtc
        if ($ls -and $ls -ge $ch -and ($now - $ls).TotalMinutes -lt $script:EpsUplinkOptOutBeatRetryMinutes) { return @{ Due = $false; Reason = "the last report after the switch-off at $chIso was tried at $($ls.ToString('HH:mm'))Z - again after $($script:EpsUplinkOptOutBeatRetryMinutes) min"; ChangedUtc = $ch } }
    }
    @{ Due = $true; Reason = "the support link was switched off at $chIso - one last report, then nothing more"; ChangedUtc = $ch }
}
function Get-EpsUplinkOptOutBeatFacts {
    # The rows Test-EpsUplinkOptOutBeatDue reads, in ONE read of eps.Setting (the tick and the link may both read it).
    # -> @{ Value; ChangedUtc; Slot; Mark }
    param([Parameter(Mandatory)][string]$ConnectionString)
    $o = @{ Value = $null; ChangedUtc = $null; Slot = $null; Mark = $null }
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ m = $script:EpsUplinkOptOutBeatSetting } -Query "SELECT Name, Value, UpdatedAtUtc FROM eps.Setting WHERE Name IN (N'Uplink.Enabled', N'uplink.heartbeat-slot', @m)")) {
        if (-not $r) { continue }
        $v = if ($r.Value -is [DBNull]) { $null } else { "$($r.Value)" }
        switch ("$($r.Name)") {
            'Uplink.Enabled' { $o.Value = $v; $o.ChangedUtc = $r.UpdatedAtUtc }
            'uplink.heartbeat-slot' { $o.Slot = $v }
            default { $o.Mark = $v }
        }
    }
    $o
}

function Test-EpsUplinkAfterUpdate {
    <#
      PURE. 2.1.78 (Invardia 2026-11-28, found on internal: the 02:05Z heartbeat left 52 s before the 02:06Z update run
      ended, so the update's result and its live-rights steps waited ~4 h for the next heartbeat): start ONE heartbeat
      (Uplink) when an update run ENDED after the heartbeat's last start - within -WithinMinutes (an older one waits for the
      schedule). -> @{ Due; Reason }
    #>
    param($UpdateEndedUtc, $UplinkLastStartedUtc, [Parameter(Mandatory)][datetime]$NowUtc, [int]$WithinMinutes = 60)
    if (-not $UpdateEndedUtc) { return @{ Due = $false; Reason = 'no finished update run' } }
    $end = [datetime]::SpecifyKind([datetime]$UpdateEndedUtc, 'Utc'); $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    if (($now - $end).TotalMinutes -gt $WithinMinutes) { return @{ Due = $false; Reason = "the last update run ended $([math]::Round(($now - $end).TotalMinutes)) min ago - the schedule reports it" } }
    if ($UplinkLastStartedUtc -and [datetime]::SpecifyKind([datetime]$UplinkLastStartedUtc, 'Utc') -ge $end) { return @{ Due = $false; Reason = 'the heartbeat already started after the last update run ended' } }
    @{ Due = $true; Reason = "the update run that ended $($end.ToString('HH:mm')) UTC is reported now (its result and live-rights steps)" }
}

function Get-EpsUpdateNextTryUtc {
    <# 2.1.136 RETRY-NEXTTRY-1: when the update job is started next - its schedule row in the install's time zone (the Jobs page's
       own Next run, Get-EpsNextRunUtc). Off / manual / unreadable = $null. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $js = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) Schedule, Enabled, LastStartedUtc FROM eps.JobSchedule WHERE Job = N'Update'")[0]
        if (-not $js -or -not [bool]$js.Enabled -or -not (Get-Command Get-EpsNextRunUtc -ErrorAction SilentlyContinue)) { return $null }
        $tzn = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.TimeZone' -Default 'UTC')"
        Get-EpsNextRunUtc -Schedule "$($js.Schedule)" -NowUtc $NowUtc -LastStartedUtc $(if ($js.LastStartedUtc -and $js.LastStartedUtc -isnot [DBNull]) { [datetime]$js.LastStartedUtc }) -TimeZone $tzn
    } catch { $null }
}

function Get-EpsNextRunUtc {
    # ADMIN-WALK (2026-11-05): when the schedule starts the job next (the Jobs page's Next run). $null = manual / off / a
    # schedule it cannot read. An every-N job: the last start + N (now when it never ran or is overdue).
    # SCHED-1 (2.1.104): -LastEndedUtc given = the finish rule (Test-EpsFinishJobDue): the last run's END + N when it ended
    # after its last start; a run going now (started after the last end) = no next time yet ($null, the page says "after it finishes")
    param([string]$Schedule, [Parameter(Mandatory)][datetime]$NowUtc, $LastStartedUtc, [string]$TimeZone = 'UTC', $LastEndedUtc, [switch]$FinishBased)
    $p = try { ConvertFrom-EpsSchedule $Schedule } catch { return $null }
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    if ($p.Kind -eq 'manual') { return $null }
    if ($p.Kind -eq 'every') {
        $ls = if ($LastStartedUtc -and $LastStartedUtc -isnot [DBNull]) { [datetime]::SpecifyKind([datetime]$LastStartedUtc, 'Utc') }
        $le = if ($LastEndedUtc -and $LastEndedUtc -isnot [DBNull]) { [datetime]::SpecifyKind([datetime]$LastEndedUtc, 'Utc') }
        if ($FinishBased -and $ls -and (-not $le -or $ls -gt $le) -and ($now - $ls).TotalDays -lt 7) { return $null }
        $base = if ($FinishBased -and $le) { $le } else { $ls }
        if (-not $base) { return $now }
        $n = $base.AddMinutes($p.Every); if ($n -lt $now) { return $now }; return $n
    }
    $tz = try { [TimeZoneInfo]::FindSystemTimeZoneById($TimeZone) } catch { [TimeZoneInfo]::Utc }
    $local = [TimeZoneInfo]::ConvertTimeFromUtc($now, $tz)
    $occ = [datetime]::new($local.Year, $local.Month, $local.Day, $p.Hour, $p.Minute, 0, [DateTimeKind]::Unspecified)
    if ($p.Kind -eq 'weekly') { while ($occ.DayOfWeek -ne $p.Day -or $occ -le $local) { $occ = $occ.AddDays(1) } }
    elseif ($p.Kind -eq 'monthly') { $occ = [datetime]::new($local.Year, $local.Month, $p.Day, $p.Hour, $p.Minute, 0, [DateTimeKind]::Unspecified); if ($occ -le $local) { $occ = $occ.AddMonths(1) } }
    elseif ($occ -le $local) { $occ = $occ.AddDays(1) }
    [TimeZoneInfo]::ConvertTimeToUtc($occ, $tz)
}

$script:EpsRunPhaseLast = @{}   # JOB-PROGRESS: per run id, the last phase written and when (the 15-s cadence)
function Set-EpsRunPhase {
    <#
      JOB-PROGRESS (framework 12.20 point 1, 2.1.104): the running job's phase record on its own eps.Run row - phase, done,
      total (when known), since when the phase runs. Written at every phase change and at most every -EverySeconds (15) in
      between. Point 4: best-effort - never throws, never fails or slows a run (a failed write is dropped). -> $true written.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$RunId, [Parameter(Mandatory)][string]$Phase,
          [Nullable[int]]$Done = $null, [Nullable[int]]$Total = $null, [datetime]$NowUtc = [datetime]::UtcNow, [int]$EverySeconds = 15)
    try {
        $k = "$RunId"; $ph = ($Phase -replace '[\x00-\x1F]', ' ').Trim(); if ($ph.Length -gt 80) { $ph = $ph.Substring(0, 80) }
        $last = $script:EpsRunPhaseLast[$k]
        $changed = -not $last -or $last.Phase -ne $ph
        if (-not $changed -and ($NowUtc - $last.At).TotalSeconds -lt $EverySeconds) { return $false }
        $since = if ($changed) { $NowUtc } else { $last.Since }
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $k; p = $ph; d = $(if ($null -ne $Done) { [int]$Done } else { [DBNull]::Value }); t = $(if ($null -ne $Total) { [int]$Total } else { [DBNull]::Value }); s = $since; a = $NowUtc } `
            -Query "UPDATE eps.Run SET Phase = @p, PhaseDone = @d, PhaseTotal = @t, PhaseSinceUtc = @s, PhaseAtUtc = @a WHERE RunId = @r AND Status = 'Running'")
        $script:EpsRunPhaseLast[$k] = @{ Phase = $ph; At = $NowUtc; Since = $since }
        $true
    } catch { $false }
}

# 2.1.136 JOB-PROGRESS point 1 (framework 12.20): every job's steps, in order - the phase names its run writes (Set-EpsJobStep),
# so the Jobs page, the run report and the uplink say "stage x of n". Every job starts with 'starting' and ends with 'finishing';
# the work in between is named in plain words. A job not listed has one work step ('working').
$script:EpsJobWorkSteps = [ordered]@{
    UserTagging         = @('reading the users and the rules', 'writing the tags')
    DeviceTagging       = @('reading the devices and the rules', 'writing the tags')
    IdentityReport      = @('building the identity report')
    SignInMethods       = @('reading sign-in methods')
    CAPolicyAnalyzer    = @('analysing the policies')
    TamperMonitor       = @('checking the tags for changes made outside')
    Uplink              = @('sending to Invardia support')
    Update              = @('checking for a new version')
    Backup              = @('backing up the policies and the configuration')
    CaOptions           = @('reading the Conditional Access options')
    TargetingSync       = @('reading the groups, policies and Intune objects')
    TargetingMembership = @('working out the group members')
    TargetingSwitch     = @('switching the groups')
    TargetingReports    = @('making the reports')
    SignInWatch         = @('reading the sign-ins and finding the issues')   # SIGNIN-WATCH-1: its runs (an execution of the analyzer job)
    NamedLocations      = @('updating the named locations')
    # 2.1.160: the engine's check, by the timer or woken by a click - what it does after it started the jobs
    Tick                = @('cleaning up and the hourly mails', 'the numbers for Home')
    Wake                = @('applying the saved changes', 'the numbers for Home')
}
function Get-EpsJobSteps {
    # PURE. The job's steps in order: 'starting', its work step(s), 'finishing'.
    param([string]$Job)
    $w = if ($Job -and $script:EpsJobWorkSteps.Contains($Job)) { @($script:EpsJobWorkSteps[$Job]) } else { @('working') }
    , @(@('starting') + $w + @('finishing'))
}
function Get-EpsJobStage {
    # PURE. A phase of the job -> @{ stage; stages } (1-based), $null when the phase is not one of its steps.
    param([string]$Job, [string]$Phase)
    if (-not "$Phase".Trim()) { return $null }
    $s = Get-EpsJobSteps -Job $Job
    $i = [array]::IndexOf([string[]]$s, "$Phase".Trim())
    if ($i -lt 0) { return $null }
    @{ stage = $i + 1; stages = $s.Count }
}
function Set-EpsJobStep {
    <#
      2.1.136 JOB-PROGRESS point 1: the run's step N of the job's steps (Get-EpsJobSteps) as its phase record (Set-EpsRunPhase,
      with done / total when the step counts items). Best-effort (point 4): never throws, never fails a run. -> $true written.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$RunId, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][int]$Step,
          [Nullable[int]]$Done = $null, [Nullable[int]]$Total = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $s = Get-EpsJobSteps -Job $Job
        if ($Step -lt 1 -or $Step -gt $s.Count) { return $false }
        Set-EpsRunPhase -ConnectionString $ConnectionString -RunId $RunId -Phase $s[$Step - 1] -Done $Done -Total $Total -NowUtc $NowUtc
    } catch { $false }
}

function Get-EpsJobUsualMinutes {
    # JOB-PROGRESS: the job's last 10 completed runs' lengths in minutes (the watchdog's Get-EpsJobDurations rule, here so the
    # web app needs no watchdog). A failed read = none (the page then shows 'running' only).
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job)
    try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $Job } -Query "SELECT TOP 10 DATEDIFF(second, StartedAtUtc, EndedAtUtc) / 60.0 AS M FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND Status IN ('Succeeded', 'PartlyFailed') ORDER BY StartedAtUtc DESC" | ForEach-Object { [double]$_.M }) } catch { @() }
}

function Get-EpsRunProgressView {
    <#
      PURE. JOB-PROGRESS points 1-2 (2.1.104): what the Jobs page, the run report and the uplink show for a RUNNING run.
      The whole run: elapsed vs the job's usual length (the median of its last completed runs, -UsualMinutes) -> percent
      (at most 99 while it runs) and the expected end. The step: the phase, done of total, and its ETA from the observed rate
      (remaining x seconds per item since the phase began); no total = no step ETA (the whole-run one still shows). No
      usual length and no total = 'running' only (point 4: as today, never a failure signal).
      -> @{ phase; done; total; stepPercent; stepEtaUtc; runPercent; runEtaUtc; basis ('items' | 'usual' | 'none'); stage; stages }
      2.1.136 JOB-PROGRESS point 2: -Job names the job - a phase that is one of its steps gives stage x of n (null otherwise).
    #>
    param([Parameter(Mandatory)][datetime]$StartedUtc, [Parameter(Mandatory)][datetime]$NowUtc, [string]$Phase, $Done, $Total, $PhaseSinceUtc, [double[]]$UsualMinutes = @(), [string]$Job)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc'); $st = [datetime]::SpecifyKind($StartedUtc, 'Utc')
    $v = [ordered]@{ phase = $(if ("$Phase".Trim()) { "$Phase".Trim() } else { $null }); done = $null; total = $null; stepPercent = $null; stepEtaUtc = $null; runPercent = $null; runEtaUtc = $null; basis = 'none'; stage = $null; stages = $null }
    $sg = if ($Job) { Get-EpsJobStage -Job $Job -Phase $Phase }
    if ($sg) { $v.stage = $sg.stage; $v.stages = $sg.stages }
    $d = if ($null -ne $Done -and $Done -isnot [DBNull]) { [int]$Done }; $t = if ($null -ne $Total -and $Total -isnot [DBNull]) { [int]$Total }
    $v.done = $d; $v.total = $t
    if ($null -ne $d -and $t -gt 0) {
        $v.stepPercent = [int][math]::Min(100, [math]::Floor(100.0 * $d / $t)); $v.basis = 'items'
        $ps = if ($PhaseSinceUtc -and $PhaseSinceUtc -isnot [DBNull]) { [datetime]::SpecifyKind([datetime]$PhaseSinceUtc, 'Utc') }
        if ($ps -and $d -gt 0 -and $d -lt $t) { $secPer = ($now - $ps).TotalSeconds / $d; if ($secPer -ge 0) { $v.stepEtaUtc = $now.AddSeconds($secPer * ($t - $d)).ToString('o') } }
    }
    $u = @($UsualMinutes | Where-Object { $_ -gt 0 } | Sort-Object)
    if ($u.Count) {
        $med = if ($u.Count % 2) { $u[[int][math]::Floor($u.Count / 2)] } else { ($u[$u.Count / 2 - 1] + $u[$u.Count / 2]) / 2 }
        $el = ($now - $st).TotalMinutes
        $v.runPercent = [int][math]::Max(0, [math]::Min(99, [math]::Floor(100.0 * $el / $med)))
        $v.runEtaUtc = $(if ($el -lt $med) { $st.AddMinutes($med) } else { $now }).ToString('o')
        if ($v.basis -eq 'none') { $v.basis = 'usual' }
    }
    $v
}

function Sync-EpsJobSchedule {
    # Adds the missing default rows (install, and after an update that brings a new job); never changes a row the
    # customer has (framework CONVERGE-DEFAULTS).
    param([Parameter(Mandatory)][string]$ConnectionString)
    $added = 0
    foreach ($d in Get-EpsDefaultJobSchedule) {
        $added += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $d.Job; s = $d.Schedule; a = $d.AcaJobName } `
            -Query 'IF NOT EXISTS (SELECT 1 FROM eps.JobSchedule WHERE Job = @j) INSERT INTO eps.JobSchedule (Job, Schedule, AcaJobName) VALUES (@j, @s, @a)')
    }
    [math]::Max(0, $added)
}

function Start-EpsAcaJob {
    # ARM POST .../jobs/<name>/start. 409 = the job is still provisioning: a short wait, not a failure. Never throws:
    # returns @{ Ok; Execution; Reason } - a start that failed is recorded and retried by the next tick.
    # -Env: extra environment for THIS execution only (the CA Policy Analyzer: EPS_CA_MONITOR / EPS_REQUEST_ID, so several
    # executions of one job run side by side, each with its own parameters - owner 2026-10-30). The start API replaces the
    # container list, so the job's own containers are read first and the variables added to them.
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Name,
          [int[]]$Waits = @(0, 10, 20), [hashtable]$Env)
    $base = "https://management.azure.com/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$Name"
    $uri = "$base/start?api-version=$script:EpsAcaApi"
    $auth = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://management.azure.com/')" }
    $body = '{}'
    if ($Env -and $Env.Count) {
        $job = try { & $script:EpsHttp 'GET' "$base`?api-version=$script:EpsAcaApi" $auth $null } catch { $null }
        if (-not $job -or $job.Status -ge 300) { return @{ Ok = $false; Execution = ''; Reason = "could not read job $Name to start it with its parameters: $(if ($job) { "ARM $($job.Status)" } else { 'no answer' })" } }
        $containers = @(($job.Body | ConvertFrom-Json -Depth 20).properties.template.containers)
        foreach ($c in $containers) {
            $e = [System.Collections.Generic.List[object]]::new(); foreach ($x in @($c.env)) { if ($x -and -not $Env.ContainsKey([string]$x.name)) { $e.Add($x) } }
            foreach ($k in $Env.Keys) { $e.Add([pscustomobject]@{ name = $k; value = [string]$Env[$k] }) }
            $c | Add-Member -NotePropertyName env -NotePropertyValue @($e) -Force
        }
        $body = @{ containers = $containers } | ConvertTo-Json -Depth 20 -Compress
    }
    $last = ''
    foreach ($w in $Waits) {
        if ($w) { Start-Sleep -Seconds $w }
        try {
            $r = & $script:EpsHttp 'POST' $uri $auth $body
        } catch { $last = "$($_.Exception.Message)"; continue }
        if ($r.Status -lt 300) { $e = try { ($r.Body | ConvertFrom-Json).name } catch { '' }; return @{ Ok = $true; Execution = "$e"; Reason = 'started' } }
        $last = "ARM $($r.Status): $(try { ($r.Body | ConvertFrom-Json).error.message } catch { $r.Body })"
        if ($r.Status -ne 409) { break }
    }
    @{ Ok = $false; Execution = ''; Reason = $last }
}

function Get-EpsJobQueueName {
    # caj-eps-usertag -> eps-usertag: one storage queue per work job (SEC-AUDIT-1 S4); a queue name is 3-63 lower-case
    param([Parameter(Mandatory)][string]$AcaJobName)
    $q = ($AcaJobName -replace '^caj-', '').ToLowerInvariant()
    if ($q -notmatch '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$') { throw "no queue name for job '$AcaJobName'" }
    $q
}

# APPLY-FOLLOW-1 / SAVE-APPLIES-NOW-1 (owner 2026-12-07: "why do we still run things with a scheduler - we redeisnged
# everything to delta"): how often KEDA looks at a queue-started job's queue. The two jobs a saved change waits for - the
# wake-up (caj-eps-wake: the engine check the web app wakes) and the configuration job (caj-eps-config: applies the save) -
# look every 10 s; every other job keeps 30 s. The install (Get-EpsJobBodies) and every update's roll
# (Get-EpsJobTimeoutPatch) use this ONE value. Not taken: the web app starting the job itself through the Container Apps
# start action - a new right for the web identity.
# JOB-RUN-LIMIT timer-job exception (framework 12.24, Invardia 2026-12-08): a job on a fixed short timer (<= 1 h) that
# processes NO customer data keeps a run limit just under its interval, so a stuck run ends before the next tick and runs never
# pile up. EPS has one: caj-eps-support (OPEN-01, every 5 minutes: applies the support consent to the Support app's database
# user - no tenant or customer data). It is named as a timer job in engine/uplink/setup-catalog.json (control run-limits).
# Every other job: 604,800 s. The install (Get-EpsSupportJobBody) and every update's roll (Get-EpsJobTimeoutPatch) read THIS
# value, so an existing install converges at its next update.
$script:EpsJobDefaultRunLimitSeconds = 604800
$script:EpsTimerJobRunLimits = [ordered]@{ 'caj-eps-support' = 270 }   # every 5 min (300 s): 270 s, 30 s for the platform to stop it
# framework PRIVATE-SUPPORT-READ-1 v2 point 1 (2.1.118): the support query job's HARD job timeout - 120 s for an inline query (EPS
# ships no export query, so never the 15 min of an export). Not a timer job: a framework-fixed limit of its own.
$script:EpsFrameworkJobRunLimits = [ordered]@{ 'caj-eps-support-query' = 120 }
# 2.1.138, kind timer job that BUILDS (framework 12.24, "a timer job that itself builds and applies an image-only security patch keeps a limit
# long enough for the build"): the shared image update job, every 15 minutes, no customer data. 3600 s as SI - above the tool's own hard
# stop (55 min), so a patch is never cut; runs never pile up, because each one steps aside while an earlier one runs. Why not 7 days: the
# tool counts an execution Azure never gave a start time until hard stop + 10 min + THIS limit - with 7 days it blocked image updates
# for a week, with 3600 s for about 2 hours. An existing install gets it at its next update's roll (Get-EpsJobTimeoutPatch)
$script:EpsBuildTimerJobRunLimits = [ordered]@{ 'caj-eps-image-patch' = 3600 }

function Get-EpsJobRunLimitSeconds {
    # PURE. -Key = the job's key / resource name (e.g. caj-eps-support) -> its replicaTimeout in seconds
    param([string]$Key)
    $k = "$Key".Trim().ToLowerInvariant()
    if ($script:EpsTimerJobRunLimits.Contains($k)) { return [int]$script:EpsTimerJobRunLimits[$k] }
    if ($script:EpsFrameworkJobRunLimits.Contains($k)) { return [int]$script:EpsFrameworkJobRunLimits[$k] }
    if ($script:EpsBuildTimerJobRunLimits.Contains($k)) { return [int]$script:EpsBuildTimerJobRunLimits[$k] }
    $script:EpsJobDefaultRunLimitSeconds
}

function Get-EpsJobPollingInterval {
    # PURE. -Key = the job's key (its AcaJobName, e.g. caj-eps-wake) -> seconds
    param([string]$Key)
    if ("$Key".ToLowerInvariant() -in @('caj-eps-wake', 'caj-eps-config')) { return 10 }
    30
}

# ---- ENGINE-ONDEMAND-1 (2.1.103; owner 2026-12-05: "we also need an ondemand engine trigger instead of timer. read logic in
# pim"; owner 2026-12-07: "why do we still run things with a scheduler - we redeisnged everything to delta"). Framework
# EVENTS-WAKE-1 (wake only when work waits; a flood of events = one wake; a peek before a send; the queue rule counts VISIBLE
# messages only). The engine's work is started by a WAKE (eps-wake -> caj-eps-wake -> one engine check) at every event that
# creates work: a signed request (a commit, Run now, a setting saved), a directory lookup (the web app), and a work job that
# ENDS while a request waits behind it (Send-EpsEngineWake, as the engine identity - it already holds Sender + Processor +
# Reader on every job queue, eps-wake included: no new right). The engine job's TIMER stays only for what no event can
# announce: the directory delta check (DELTA-TAG-DEFAULT-1 - Graph pushes nothing to an install, the check must ask) and a
# scheduled start at its due time. So the timer is every 5 minutes WHILE the directory check is on (or a schedule needs a
# 5-minute step), and every 15 minutes (the slow fallback: daily / hourly times on the quarter hour, the every-15-minute
# jobs, a request whose wake was lost) when it is not (Get-EpsEngineTimerCron; the install writes it, every updater run
# converges it - Invoke-EpsEngineTimerConverge). Not taken: a self-scheduled delayed wake per due time - the wake job refuses
# a message older than 15 minutes (WEB-NO-JOB-RIGHTS) and an invisible message cannot be peeked, so the timer is the
# honest and cheaper shape for the directory check.
$script:EpsEngineTimerFastCron = '*/5 * * * *'
$script:EpsEngineTimerSlowCron = '*/15 * * * *'
$script:EpsWakeQueue = 'eps-wake'

function Get-EpsEngineTimerCron {
    <#
      PURE. ENGINE-ONDEMAND-1: the engine timer's cron. -DirectoryCheck = the directory delta check is on for user or device
      tagging (<Job>.RunOnDirectoryChange not 'false' - the default since 2.1.102), -Schedules = the schedules the engine
      starts on time (eps.JobSchedule rows that are enabled, the CA analyzer's monitors). Every 5 minutes when the directory
      check is on or a schedule's time is not on the quarter hour ('daily 01:10', 'every 5m', 'every 10m' - an unreadable
      one counts too, never a late start on a doubt); else every 15 minutes. -> @{ Cron; Minutes; Reason }
    #>
    param([bool]$DirectoryCheck = $true, [string[]]$Schedules = @())
    if ($DirectoryCheck) { return @{ Cron = $script:EpsEngineTimerFastCron; Minutes = 5; Reason = 'the directory check is on (new and changed users and devices are tagged within minutes)' } }
    foreach ($s in @($Schedules | Where-Object { "$_".Trim() })) {
        $p = try { ConvertFrom-EpsSchedule "$s" } catch { $null }
        if (-not $p) { return @{ Cron = $script:EpsEngineTimerFastCron; Minutes = 5; Reason = "the schedule '$s' cannot be read - every 5 minutes (never a late start on a doubt)" } }
        if ($p.Kind -eq 'manual') { continue }
        if ($p.Kind -eq 'every' -and ($p.Every % 15) -ne 0) { return @{ Cron = $script:EpsEngineTimerFastCron; Minutes = 5; Reason = "the schedule '$s' needs a 5-minute step" } }
        if ($p.Kind -in 'daily', 'weekly', 'monthly' -and ($p.Minute % 15) -ne 0) { return @{ Cron = $script:EpsEngineTimerFastCron; Minutes = 5; Reason = "the schedule '$s' is not on the quarter hour" } }
    }
    @{ Cron = $script:EpsEngineTimerSlowCron; Minutes = 15; Reason = 'the directory check is off and every schedule is on the quarter hour - the timer is the slow fallback; requests start by their wake' }
}

function Test-EpsWakeAfterJob {
    <#
      PURE. ENGINE-ONDEMAND-1 (EVENTS-WAKE-1 "wake only when work waits"): does a job that ENDS send a wake? Only a work job
      (the checks themselves - Tick, Wake - never: no wake loop; nor the web app, the database setup, the support jobs or the
      mail probe), and only while a request waits (-PendingRequests > 0: a request held behind the run that just ended - the
      overlap guard, the update hold - can start now instead of at the next timer).
    #>
    param([string]$Job, [int]$PendingRequests = 0)
    # 2.1.103 review A: nor Update, Uplink and Backup - their identities may hold no Sender right on eps-wake (a request held
    # behind the update starts at the next timer check)
    if ("$Job" -in 'Tick', 'Wake', 'Web', 'DbInit', 'SupportAccess', 'SupportRead', 'MailProbe', 'Update', 'Uplink', 'Backup' -or -not "$Job".Trim()) { return $false }
    $PendingRequests -gt 0
}

function Test-EpsWakeAfterConfigApply {
    <#
      PURE. 2.1.161 TAG-FILL-1 (owner 2026-12-20: "it must work instantly so when an oeprator defines it it must start"): the WAKE job applies the saved
      changes AFTER its own engine check (Invoke-EpsConfigQueue), so a run a commit asked for (a tag rule saved -> the tagging run, whose writes fill the
      groups at once) would wait for the next timer check. It sends ONE more wake when the apply created a work request (-NewRequests: Pending requests
      written since the apply began). No loop: the next check dispatches them and creates none itself; the peek in Send-EpsEngineWake keeps it one doorbell.
    #>
    param([int]$NewRequests = 0, [bool]$CheckFailed = $false)
    (-not $CheckFailed) -and $NewRequests -gt 0
}

function Send-EpsEngineWake {
    <#
      ENGINE-ONDEMAND-1: the ENGINE's wake (the web app's is Send-EpsWake in EPS-WebApi.ps1). As the engine identity (Sender +
      Reader on eps-wake, held since 2.0.9 like on every job queue): EVENTS-WAKE-1's peek first - a wake that is still
      waiting (visible) = none sent (one doorbell is enough); else ONE message, the same text the web app sends ({"job":
      "caj-eps-wake"} - the wake job's reader accepts nothing else), alive 10 minutes. Never throws: @{ Ok; Sent; Reason }.
      -Http { param($method, $uri, $headers, $body) -> @{ Status; Body } } and -Token are seams (default $script:EpsHttp and
      Get-EpsToken).
    #>
    param([string]$StorageAccount = $env:EPS_STORAGE_ACCOUNT, [scriptblock]$Http, [scriptblock]$Token, [string]$Why = '')
    if ("$StorageAccount" -notmatch '^[a-z0-9]{3,24}$') { return @{ Ok = $false; Sent = $false; Reason = 'no storage account (EPS_STORAGE_ACCOUNT) - the next timer check takes the work' } }
    try {
        if (-not $Http) { $Http = $script:EpsHttp }
        $tok = if ($Token) { "$(& $Token)" } else { "$(Get-EpsToken -Resource 'https://storage.azure.com/')" }
        $h = @{ Authorization = "Bearer $($tok.Trim())"; 'x-ms-version' = '2021-08-06' }
        $base = "https://$StorageAccount.queue.core.windows.net/$($script:EpsWakeQueue)/messages"
        $pk = & $Http 'GET' "$base`?peekonly=true&numofmessages=1" $h $null
        if ($pk -and [int]$pk.Status -lt 300 -and "$($pk.Body)" -match '<MessageId>') { return @{ Ok = $true; Sent = $false; Reason = 'a wake-up is already waiting - none sent' } }
        $text = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((@{ job = 'caj-eps-wake'; env = @{} } | ConvertTo-Json -Compress)))
        $h2 = @{} + $h; $h2['Content-Type'] = 'application/xml'
        $r = & $Http 'POST' "$base`?messagettl=600" $h2 "<QueueMessage><MessageText>$text</MessageText></QueueMessage>"
        if ($r -and [int]$r.Status -lt 300) { return @{ Ok = $true; Sent = $true; Reason = "wake-up sent$(if ($Why) { " ($Why)" })" } }
        @{ Ok = $false; Sent = $false; Reason = "wake queue: HTTP $(if ($r) { $r.Status } else { 'no answer' }) - the next timer check takes the work" }
    } catch { @{ Ok = $false; Sent = $false; Reason = "wake queue: $((("$($_.Exception.Message)") -split "`n")[0]) - the next timer check takes the work" } }
}

function Clear-EpsWakeQueue {
    <#
      ENGINE-ONDEMAND-1 (EVENTS-WAKE-1 "consume at the start of every execution ... repeat the GET until it returns no
      message"): the wake job, after it took its own message, takes and deletes every OTHER wake-up waiting - a flood of
      requests is ONE engine check (each wake-up only says "look"; this check sees all the work they announced). Only the
      wake queue (a work job's message carries its own parameters - never drained). At most -MaxRounds x 32. Never throws:
      the number removed (-1 = the queue could not be read; the check runs anyway). -Http / -Token seams as above.
    #>
    # -Proofs (PROOF-START-1, 2.1.104): a list that receives the proof part of every drained wake-up that carries one
    # (ConvertFrom-EpsWakeProofMessage) with its insertion time, so a drained proof request is checked, never lost unseen
    param([string]$StorageAccount = $env:EPS_STORAGE_ACCOUNT, [scriptblock]$Http, [scriptblock]$Token, [int]$MaxRounds = 5, [System.Collections.Generic.List[object]]$Proofs)
    if ("$StorageAccount" -notmatch '^[a-z0-9]{3,24}$') { return 0 }
    $n = 0
    try {
        if (-not $Http) { $Http = $script:EpsHttp }
        $tok = if ($Token) { "$(& $Token)" } else { "$(Get-EpsToken -Resource 'https://storage.azure.com/')" }
        $h = @{ Authorization = "Bearer $($tok.Trim())"; 'x-ms-version' = '2021-08-06' }
        $base = "https://$StorageAccount.queue.core.windows.net/$($script:EpsWakeQueue)/messages"
        for ($i = 0; $i -lt [Math]::Max(1, $MaxRounds); $i++) {
            $r = & $Http 'GET' "$base`?numofmessages=32&visibilitytimeout=60" $h $null
            if (-not $r -or [int]$r.Status -ge 300) { if ($i -eq 0) { return -1 }; break }
            $ms = [regex]::Matches("$($r.Body)", '(?s)<QueueMessage>.*?<MessageId>([^<]+)</MessageId>.*?<PopReceipt>([^<]+)</PopReceipt>.*?</QueueMessage>')
            if (-not $ms.Count) { break }
            foreach ($m in $ms) {
                if ($null -ne $Proofs -and (Get-Command ConvertFrom-EpsWakeProofMessage -ErrorAction SilentlyContinue)) {
                    $mt = if ($m.Value -match '<MessageText>([^<]*)</MessageText>') { $Matches[1] } else { '' }
                    $pf = ConvertFrom-EpsWakeProofMessage -MessageText $mt
                    if ($null -ne $pf) { $Proofs.Add(@{ Proof = $pf; Inserted = $(if ($m.Value -match '<InsertionTime>([^<]+)</InsertionTime>') { $Matches[1].Trim() } else { '' }) }) }
                }
                $d = & $Http 'DELETE' "$base/$($m.Groups[1].Value)?popreceipt=$([uri]::EscapeDataString([System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)))" $h $null
                if ($d -and ([int]$d.Status -lt 300 -or [int]$d.Status -eq 404)) { $n++ }
            }
        }
    } catch { if (-not $n) { return -1 } }
    $n
}

function Test-EpsTransientQueueFailure {
    # PURE. 2.1.108 TICK-QUEUE-RETRY-1: a queue post that failed on a timeout or a 5xx (a platform transient the next tick
    # retries) - never a 4xx (a missing right or queue stays a failed start at once)
    param([string]$Reason)
    "$Reason" -match '^queue eps-[a-z0-9-]{1,60}: ' -and "$Reason" -match '(?i)time(d)? ?out|HttpClient\.Timeout|HTTP 5\d\d'
}

function Get-EpsTickQueueStreak {
    # PURE. How many of the previous ticks (newest first, their SummaryJson = the decisions) failed the SAME queue post in a
    # row (StartRetry or StartFailed of that decision); a tick without it ends the streak
    param([string[]]$PreviousSummaries = @(), [Parameter(Mandatory)][string]$Job)
    $n = 0
    foreach ($s in $PreviousSummaries) {
        $ds = @(try { @("$s" | ConvertFrom-Json) } catch { })
        if (@($ds | Where-Object { "$($_.Job)" -eq $Job -and "$($_.Action)" -in 'StartRetry', 'StartFailed' }).Count) { $n++ } else { break }
    }
    $n
}

function Send-EpsJobMessage {
    <#
      SEC-AUDIT-1 S4 (2.0.9): the tick no longer STARTS a job through ARM - the start API takes a container override, so
      the start right let the tick identity run any command as the engine identity (proven live 2026-11-01). The tick
      puts one message on the job's own storage queue (Storage Queue Data Message Sender, nothing else); the job is
      event-triggered by that queue and reads the message itself. A message can only carry the per-run parameters the
      job accepts and checks (Read-EpsJobMessage). Never throws: @{ Ok; Execution; Reason } as Start-EpsAcaJob.
    #>
    param([Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][string]$AcaJobName, [hashtable]$Env)
    $q = Get-EpsJobQueueName $AcaJobName
    $payload = [ordered]@{ job = $AcaJobName; env = [ordered]@{} }
    if ($Env) { foreach ($k in $Env.Keys | Sort-Object) { $payload.env[$k] = [string]$Env[$k] } }
    $text = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Compress)))
    $uri = "https://$StorageAccount.queue.core.windows.net/$q/messages?messagettl=86400"
    try {
        $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://storage.azure.com/')"; 'x-ms-version' = '2021-08-06'; 'Content-Type' = 'application/xml' }
        $r = & $script:EpsHttp 'POST' $uri $h "<QueueMessage><MessageText>$text</MessageText></QueueMessage>"
    } catch { return @{ Ok = $false; Execution = ''; Reason = "queue $q`: $($_.Exception.Message)" } }
    if ($r.Status -lt 300) { $id = if ("$($r.Body)" -match '<MessageId>([^<]+)</MessageId>') { "msg $($Matches[1])" } else { 'queued' }; return @{ Ok = $true; Execution = $id; Reason = 'queued' } }
    @{ Ok = $false; Execution = ''; Reason = "queue $q`: HTTP $($r.Status)" }
}

# 2.1.120 (owner decision d9d532f5 "A) Queue start - the existing wake pattern"; framework RIGHTS-1 point 7b): the update job's
# ALLOWED ACTIONS - exactly what the engine (the scheduler and its wake-up check, the only senders on eps-update) puts on the
# update job's queue: 'run' (the daily schedule, "update now", a person's run request - no parameter), 'image-only' (the
# 15-minute check's short security-image swap, SEC-PATCH-PIPELINE-1) and 'force' (Invardia's forced update, UPDATE-NOW-FORCE-1:
# the mode + the version + raisedAt, all three). The web app never sends here (it may only send to eps-wake).
$script:EpsUpdateMessageActions = [ordered]@{
    'run'        = [ordered]@{}
    # ~~'image-only' = EPS_UPDATE_MODE ImageOnly (the short security-image swap)~~ DROPPED 2.1.141 (SHARED-METHOD-1 v2): the shared
    # image-update job swaps images; a message asking for that mode is refused and not run
    'force'      = [ordered]@{ EPS_UPDATE_MODE = '^Force$'; EPS_FORCE_VERSION = '^\d{1,4}\.\d{1,4}\.\d{1,6}(\.\d{1,6})?$'; EPS_FORCE_RAISED_AT = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$' }
    # 2.1.127 (agreed with Invardia 2026-12-13): the tick's once-per-newly-installed-version run that installs nothing
    'converge'   = [ordered]@{ EPS_UPDATE_MODE = '^Converge$' }
    # 2.1.139 UPDATE-NOW (Invardia 2026-12-15, every use in the audit trail): the 15-minute check's start on Invardia's update signal
    # names the version, so the update job writes the audit row update.now (the engine check holds no audit right)
    # (~~'update-now-image', its image-only form~~ dropped 2.1.141, SHARED-METHOD-1 v2)
    'update-now'       = [ordered]@{ EPS_UPDATE_NOW = '^\d{1,4}\.\d{1,4}\.\d{1,6}(\.\d{1,6})?$' }
    # 2.1.149 IU-STATE-HOURLY (owner 2026-12-17: security visible at once): the support link's regular heartbeat asks for ONE fresh
    # read of the shared image-update job's state - a READ only (Invoke-EpsImageStateRefresh): no update, no run row, no write to Azure
    'image-state'      = [ordered]@{ EPS_UPDATE_MODE = '^ImageState$' }
}
$script:EpsUpdateMessageMaxText = 2048   # the base64 message text; the largest allowed action is ~250 characters

function Test-EpsUpdateMessageAction {
    <#
      PURE. One decoded message for the update job (-Message: the JSON as a hashtable, $null when it was not base64 JSON;
      -Text: the raw message text, for its length) -> @{ Ok; Action; Env; Reason }. Ok only when the message is an object with
      exactly 'job' = caj-eps-update and 'env' (an object, may be empty), and env's names are EXACTLY one allowed action's
      names, each value in its shape. Anything else is refused: malformed, too long, another job, an unknown or missing
      parameter, an extra field. Reason never carries a value from the message (only a parameter NAME of the plain form).
    #>
    param($Message, [AllowEmptyString()][string]$Text = '')
    $no = { param($why) @{ Ok = $false; Action = ''; Env = @{}; Reason = $why } }
    if ("$Text".Length -gt $script:EpsUpdateMessageMaxText) { return (& $no "the message is longer than $($script:EpsUpdateMessageMaxText) characters") }
    if ($Message -isnot [System.Collections.IDictionary]) { return (& $no 'the message is not a JSON object (malformed)') }
    $extra = @($Message.Keys | Where-Object { "$_" -cnotin 'job', 'env' })
    if ($extra.Count) { return (& $no "the message carries $($extra.Count) field(s) besides job and env") }
    if ("$($Message['job'])" -cne 'caj-eps-update') { return (& $no 'the message is not for the update job') }
    $env0 = $Message['env']
    if ($null -eq $env0) { $env0 = @{} }
    if ($env0 -isnot [System.Collections.IDictionary]) { return (& $no 'its env is not an object (malformed)') }
    $vals = @{}
    foreach ($k in @($env0.Keys)) {
        $v = $env0[$k]
        # UPDATE-NOW-FORCE-1: ConvertFrom-Json turns an ISO time (raisedAt) into a DateTime - back to the plain UTC text the
        # scheduler sent, never a culture's date text
        if ($v -is [datetime]) { $v = ([datetime]$v).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        elseif ($v -is [datetimeoffset]) { $v = ([datetimeoffset]$v).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        elseif ($v -isnot [string]) { return (& $no "a parameter is not a text value ($(if ("$k" -match '^[A-Z][A-Z_]{0,39}$') { $k } else { 'an unnamed parameter' }))") }
        $vals["$k"] = "$v"
    }
    $names = @($vals.Keys | Sort-Object)
    # 2.1.127: two actions may take the same names (force and converge both carry EPS_UPDATE_MODE; ~~image-only~~ dropped
    # 2026-12-16, SHARED-METHOD-1, 2.1.141) - a value out of one action's shape tries the next one with those names; refused
    # only when none takes it (EPS_UPDATE_MODE=ImageOnly is refused this way)
    $outOfShape = ''
    foreach ($a in $script:EpsUpdateMessageActions.Keys) {
        $want = $script:EpsUpdateMessageActions[$a]
        if (($names -join ',') -cne (@($want.Keys | Sort-Object) -join ',')) { continue }
        $bad = @($want.Keys | Where-Object { $vals[$_] -notmatch $want[$_] })
        if ($bad.Count) { if (-not $outOfShape) { $outOfShape = "action $a with a value out of shape ($($bad -join ', '))" }; continue }
        $e = @{}; foreach ($k in $want.Keys) { $e[$k] = $vals[$k] }
        return @{ Ok = $true; Action = $a; Env = $e; Reason = '' }
    }
    if ($outOfShape) { return (& $no $outOfShape) }
    $shown = @($names | ForEach-Object { if ("$_" -match '^[A-Z][A-Z_]{0,39}$') { $_ } else { '(an unnamed parameter)' } } | Select-Object -First 5)
    & $no "not an allowed action ($($script:EpsUpdateMessageActions.Keys -join ', ')): parameters $(if ($shown.Count) { $shown -join ', ' } else { 'none' })"
}

function Test-EpsRollHeldReason {
    # PURE. 2.1.127 review A HIGH: does an update run's summary say the roll is held (a give-up, a stop in the roll, a stale read) -
    # the same patterns Get-EpsRollRetryDecision retries ($script:EpsRollRetry, EPS-Updater.ps1)
    param([AllowEmptyString()][string]$HeldReason = '')
    if (-not $script:EpsRollRetry) { return $true }   # (build (2) review A LOW: fail closed - the patterns not loaded = held, Converge waits)
    "$HeldReason" -match "$($script:EpsRollRetry.GiveUp)|$($script:EpsRollRetry.Stopped)|$($script:EpsRollRetry.StaleRead)"
}

function Get-EpsConvergeReasonPrefix {
    # PURE. 2.1.127: the start reason's fixed head - the once-per-version guard reads it in earlier engine checks' run records
    param([Parameter(Mandatory)][string]$Version)
    "converge for $($Version.Trim()):"
}

function Get-EpsConvergeStartDecision {
    <#
      PURE. 2.1.127 (agreed with Invardia 2026-12-13): whether the tick starts the update job's Converge mode now ->
      @{ Start; Say; Reason }. Start only when an update run INSTALLED the version this check runs (-Installed), no earlier
      engine check started a Converge run for it (-AlreadyStarted) and no update run runs now (-UpdateRunning: never beside
      another update run - the next check decides again). Say = a NotDue line worth recording (only the wait for a running
      update); a version that was not installed by an update run, or was already converged, adds no line.
    #>
    param([string]$RunningVersion = '', [bool]$Installed = $false, [bool]$AlreadyStarted = $false, [bool]$UpdateRunning = $false,
          # 2.1.127 review A HIGH (b): the newest finished normal update run gave up / stopped in the roll (ROLL-RETRY-1 retries it first)
          [bool]$RollHeld = $false)
    $v = "$RunningVersion".Trim()
    if (-not $v) { return @{ Start = $false; Say = $false; Reason = 'the running version is not known' } }
    if (-not $Installed) { return @{ Start = $false; Say = $false; Reason = "$v was not installed by an update run - the daily update run converges" } }
    if ($AlreadyStarted) { return @{ Start = $false; Say = $false; Reason = "the converge run for $v was already started (once per version)" } }
    if ($UpdateRunning) { return @{ Start = $false; Say = $true; Reason = "the converge run for $v waits: an update run runs now (the next engine check decides again)" } }
    if ($RollHeld) { return @{ Start = $false; Say = $true; Reason = "the converge run for $v waits: a held roll is retried first" } }
    @{ Start = $true; Say = $true; Reason = "$(Get-EpsConvergeReasonPrefix -Version $v) the first update run on the newly installed version installs nothing and converges the jobs, the support query state and the database setup definition" }
}

function Get-EpsQueueReaderToken {
    # A storage token as ANOTHER user-assigned identity of the same job (-ClientId; the update job's id-eps-updater, 2.1.120).
    # A test or live check that set $global:EPS_TokenProvider gets the client id as the provider's second argument.
    param([Parameter(Mandatory)][string]$ClientId, [string]$Resource = 'https://storage.azure.com/')
    if ($global:EPS_TokenProvider) { return (& $global:EPS_TokenProvider $Resource $ClientId) }
    Get-EpsManagedIdentityToken -Resource $Resource -ClientId $ClientId
}

function Read-EpsJobMessage {
    <#
      The job's side (2.0.9): take ONE message from its own queue and delete it at once (KEDA starts an execution per
      message; a message left behind would start another). Returns $null when there is none (an execution KEDA started
      for a message another execution took - nothing to do), else the per-run parameters, CHECKED: only the names this
      job takes, each in its own shape (a tick identity that is not ours can at most ask for a normal run).
      -MaxAgeMinutes (WEB-NO-JOB-RIGHTS, framework §12.11f point 1, 2.1.32): a message the queue says was inserted longer
      ago than this - or whose insertion time cannot be read - is refused. The sender's messagettl is the SENDER's choice,
      so the reader checks the age itself. Used for the web's wake queue (an internet-facing sender). 0 = no age check.
      An accepted message's id and age come back as Note (not a parameter; the caller logs it).
    #>
    # -ReaderClientId (2.1.120, owner decision d9d532f5 "A) Queue start - the existing wake pattern", RIGHTS-1 point 7b): the
    # update job reads its own queue as ITS OWN identity id-eps-updater (EPS_UPDATER_CLIENT_ID). During the per-install swap
    # (Invardia grants the updater's two rights, reads back, THEN removes the engine's two) the updater may not hold them yet:
    # a refused read (HTTP 403) or no token as the reader = the same read once more as the job's identity, said in Note - so
    # "update now" works in both states. Any other failure is not retried.
    param([Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][string]$AcaJobName, [int]$MaxAgeMinutes = 0, [Nullable[datetime]]$NowUtc = $null, [string]$ReaderClientId = '')
    $q = Get-EpsJobQueueName $AcaJobName
    $base = "https://$StorageAccount.queue.core.windows.net/$q/messages"
    $as = ''
    $r = $null
    if ("$ReaderClientId".Trim()) {
        $rt = try { Get-EpsQueueReaderToken -ClientId "$ReaderClientId".Trim() } catch { '' }
        if ($rt) {
            $h = @{ Authorization = "Bearer $rt"; 'x-ms-version' = '2021-08-06' }
            $r = & $script:EpsHttp 'GET' "$base`?numofmessages=1&visibilitytimeout=300" $h $null
            if ($r.Status -eq 403) { $r = $null; $as = ' (read as the job identity: the update identity holds no read right on its queue yet)' } else { $as = ' (read as the update identity)' }
        } else { $as = ' (read as the job identity: no token for the update identity)' }
    }
    if (-not $r) {
        $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://storage.azure.com/')"; 'x-ms-version' = '2021-08-06' }
        $r = & $script:EpsHttp 'GET' "$base`?numofmessages=1&visibilitytimeout=300" $h $null
    }
    if ($r.Status -ge 300) { throw "queue $q`: HTTP $($r.Status)" }
    $x = "$($r.Body)"
    if ($x -notmatch '<MessageId>([^<]+)</MessageId>') { return $null }
    $id = $Matches[1]
    $pop = if ($x -match '<PopReceipt>([^<]+)</PopReceipt>') { $Matches[1] } else { '' }
    $txt = if ($x -match '<MessageText>([^<]*)</MessageText>') { $Matches[1] } else { '' }
    $d = & $script:EpsHttp 'DELETE' "$base/$id`?popreceipt=$([uri]::EscapeDataString([System.Net.WebUtility]::HtmlDecode($pop)))" $h $null
    if ($d.Status -ge 300 -and $d.Status -ne 404) { throw "queue $q`: delete HTTP $($d.Status)" }
    $ageText = ''
    if ($MaxAgeMinutes -gt 0) {
        $now = if ($NowUtc) { [datetime]::SpecifyKind([datetime]$NowUtc, [DateTimeKind]::Utc) } else { [datetime]::UtcNow }
        $ins = [datetimeoffset]::MinValue
        $insText = if ($x -match '<InsertionTime>([^<]+)</InsertionTime>') { $Matches[1].Trim() } else { '' }
        # the queue service writes RFC 1123 ("Sat, 14 Nov 2026 17:50:00 GMT"): parsed exactly, culture-independent
        if (-not $insText -or -not [datetimeoffset]::TryParseExact($insText, 'r', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$ins)) {
            return @{ Refused = "message $id has no readable insertion time - refused (older than $MaxAgeMinutes min cannot be ruled out)" }
        }
        $age = $now - $ins.UtcDateTime
        if ($age.TotalMinutes -gt $MaxAgeMinutes) { return @{ Refused = "message $id is $([int][Math]::Ceiling($age.TotalMinutes)) min old (inserted $($ins.UtcDateTime.ToString('u'))) - older than $MaxAgeMinutes min, refused" } }
        # a clock that runs behind would widen the window: an insertion time more than 5 min in the future is refused too
        if ($age.TotalMinutes -lt -5) { return @{ Refused = "message $id has an insertion time $([int][Math]::Ceiling(-$age.TotalMinutes)) min in the future ($($ins.UtcDateTime.ToString('u'))) - this job's clock or the message cannot be trusted, refused" } }
        $ageText = ", $([int][Math]::Max(0, $age.TotalSeconds)) s old"
    }
    $allowed = @{
        EPS_REQUEST_ID  = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
        EPS_CA_MONITOR  = '^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$'
        EPS_TAG_TRIGGER = '^directory$'
        EPS_CA_DAILY    = '^1$'   # 2.1.138 CA-DAILY-ANALYSIS-1
        EPS_SIGNIN_WATCH = '^1$'  # SIGNIN-WATCH-1: "Watch sign-ins", every 5 minutes
        EPS_TGT_TRIGGER = '^(changes|fill)$'   # SCALE-OUT-1: the check for changes | a large change a check handed over (a normal full run)
    }
    # (the update job's own parameters - its image-only and forced modes - are checked as WHOLE actions by
    # Test-EpsUpdateMessageAction, 2.1.120; never this per-name list)
    $out = @{}
    $m = try { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($txt)) | ConvertFrom-Json -AsHashtable } catch { $null }
    # 2.1.120 (owner decision d9d532f5, RIGHTS-1 point 7b): the update job checks EVERY message against its allowed action
    # list (Test-EpsUpdateMessageAction) - anything else was already deleted above, is refused with one log line (no value
    # from the message) and is never run
    if ($AcaJobName -eq 'caj-eps-update') {
        $ua = Test-EpsUpdateMessageAction -Message $m -Text $txt
        if (-not $ua.Ok) { return @{ Refused = "message $id refused - not run: $($ua.Reason)$as" } }
        foreach ($k in @($ua.Env.Keys)) { $out[$k] = $ua.Env[$k] }
        $out.Note = "message $id accepted: action $($ua.Action)$ageText$as"
        return $out
    }
    if (-not $m -or "$($m.job)" -ne $AcaJobName) { return @{ Refused = "message $id is not a message for $AcaJobName - ignored, a normal run" } }
    foreach ($k in @($m.env.Keys)) {
        $v = [string]$m.env[$k]
        # UPDATE-NOW-FORCE-1: ConvertFrom-Json turns an ISO time (the forced update's raisedAt) into a DateTime - back to
        # the one plain UTC text the tick sent (yyyy-MM-ddTHH:mm:ssZ), never a culture's date text
        if ($m.env[$k] -is [datetime]) { $v = ([datetime]$m.env[$k]).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        elseif ($m.env[$k] -is [datetimeoffset]) { $v = ([datetimeoffset]$m.env[$k]).UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        if (-not $allowed.ContainsKey($k) -or $v -notmatch $allowed[$k]) { return @{ Refused = "message $id carries a parameter this job does not take ($k) - refused" } }
        $out[$k] = $v
    }
    # PROOF-START-1 (2.1.104, OFF until the owner's yes): a wake-up may carry ONE proof part (the publisher's signed proof
    # request, internal only) - handed back as Proof, never as a parameter; the wake job checks it (Invoke-EpsProofStart)
    if ($AcaJobName -eq 'caj-eps-wake' -and $m.ContainsKey('proof')) { $out.Proof = $m['proof'] }
    $out.Note = "message $id accepted$ageText"
    $out
}

function Get-EpsSecImgRefreshDecision {
    <# PURE. SECIMG-1: start the support link once for an image-only update's mark? -Mark: eps.Setting
       'update.secimg-refresh' (the update's UTC time); -StartedSince: the support link runs started since the mark (in the
       last 30 minutes) - one of them takes the mark. -> @{ Start; Reason }. A mark older than 24 h starts nothing (the next
       heartbeat reads the list anyway); an unreadable mark is started for once (the link clears it). #>
    param([AllowEmptyString()][string]$Mark, [int]$StartedSince = 0, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Mark".Trim()) { return @{ Start = $false; Reason = 'no security image read is waiting' } }
    $at = try { [datetime]::Parse("$Mark".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null }
    if ($at -and ($NowUtc - $at).TotalHours -gt 24) { return @{ Start = $false; Reason = "the security image read marked at $("$Mark".Trim()) is older than 24 h - the next heartbeat reads the list" } }
    if ($StartedSince -gt 0) { return @{ Start = $false; Reason = 'the support link already started after the image-only update - it reads the list' } }
    @{ Start = $true; Reason = "security image releases: read once after the image-only update ($("$Mark".Trim()))" }
}

function Test-EpsSupportLevelGivesAdmin {
    <# PURE. THE one rule (framework SECAUDIT-1a 2b; 2.1.110 SHARED-METHOD-1 pick 6): which consent level gives the
       Support app admin DURING an open support session - setup only (troubleshoot was admin in a session 2.1.89-2.1.109);
       troubleshoot, read and none never. Used by the support job's plan (EPS-SupportAccess.ps1) AND the heartbeat's session
       check (Test-EpsSupportWithinConsent, EPS-Uplink.ps1), so the two can never differ. #>
    param([AllowEmptyString()][AllowNull()][string]$Level)
    # 2.1.110 SHARED-METHOD-1 pick 6 (Invardia settled 2026-12-08, least privilege): TROUBLESHOOT is READ-ONLY - read + the
    # database performance summary eps.SupportPerfStats (owner decision 6ac8f69b), never db_owner; only SETUP (the "fix" level) gets admin in a session
    "$Level".Trim().ToLowerInvariant() -eq 'setup'
}

function Test-EpsSupportLevelAllowsSession {
    <# PURE. 2.1.110: which consent level keeps an OPEN support session (the heartbeat's Test-EpsSupportWithinConsent) -
       troubleshoot (read-only) and setup; read and none never. Admin inside the session is Test-EpsSupportLevelGivesAdmin. #>
    param([AllowEmptyString()][AllowNull()][string]$Level)
    "$Level".Trim().ToLowerInvariant() -in 'troubleshoot', 'setup'
}

function Test-EpsSupportLevelGetsPerfView {
    <# PURE. 2.1.110 (owner decision 6ac8f69b "A) Yes"): the Support app's database user may EXECUTE eps.SupportPerfStats
       (aggregate wait / query statistics only, read-only) at troubleshoot and setup; read and none never. #>
    param([AllowEmptyString()][AllowNull()][string]$Level)
    "$Level".Trim().ToLowerInvariant() -in 'troubleshoot', 'setup'
}

function ConvertFrom-EpsSupportJitSweepRow {
    <# PURE. SECAUDIT-1a 4c (2.1.89): the sweep procedure's one row -> @{ Read; Found; Revoked; Failed; SessionsEnded;
       SessionsNotEnded; UserExists; ReadOnly; InOwner; JitOpen; JitUntil (UTC or $null); ExpiredOpen; LastError; Decision }.
       Decision ($null = nothing to say): what the sweeper did, for the tick's run record. Read = $false when the row has
       none of the procedure's columns (an older database, a mock). #>
    param($Row, [string]$Source = 'tick')
    $has = { param($n) $Row -and $Row.PSObject.Properties[$n] -and $Row.$n -isnot [DBNull] -and $null -ne $Row.$n }
    if (-not (& $has 'Found')) { return @{ Read = $false; Decision = $null } }
    $i = { param($n) if (& $has $n) { [int]$Row.$n } else { 0 } }
    $b = { param($n) (& $has $n) -and ([int]$Row.$n -eq 1 -or $Row.$n -eq $true) }
    $u = if (& $has 'JitUntil') { $x = $Row.JitUntil; if ($x -is [datetime]) { [datetime]::SpecifyKind($x, 'Utc') } else { try { [datetime]::Parse("$x", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } } }
    $r = @{ Read = $true; Found = (& $i 'Found'); Revoked = (& $i 'Revoked'); Failed = (& $i 'Failed'); SessionsEnded = (& $i 'SessionsEnded'); SessionsNotEnded = (& $i 'SessionsNotEnded')
            UserExists = (& $b 'UserExists'); ReadOnly = (& $b 'ReadOnly'); InOwner = (& $b 'InOwner'); JitOpen = (& $b 'JitOpen'); JitUntil = $u; ExpiredOpen = (& $i 'ExpiredOpen')
            LastError = $(if (& $has 'LastError') { "$($Row.LastError)" } else { '' }); Decision = $null }
    if ($r.Found -or $r.Failed -or $r.SessionsNotEnded) {
        $t = "the Support app's just-in-time database admin: $($r.Revoked) expired grant(s) closed$(if ($r.SessionsEnded) { ", $($r.SessionsEnded) open session(s) ended" })"
        if ($r.Failed) { $t += "; $($r.Failed) could NOT be closed ($($r.LastError)) - every sweeper tries again" }
        if ($r.SessionsNotEnded) { $t += "; $($r.SessionsNotEnded) session(s) could not be ended here - the support job ends them" }
        $r.Decision = @{ Job = 'SupportJit'; Action = $(if ($r.Failed) { 'Failed' } else { 'Revoked' }); Reason = "$t (sweeper: $Source)" }
    }
    $r
}

function Invoke-EpsSupportJitSweep {
    <#
      SECAUDIT-1a 4c (2.1.89, framework "the sweep"): one call of eps.SupportJitSweep (EXECUTE AS OWNER - the caller holds
      EXECUTE on it, nothing else; it revokes ONLY what an expired marker says the grant added, then ends the Support app's
      sessions). Called by the engine check (-Source tick) and the heartbeat (-Source heartbeat); the web app and the support
      job call the same procedure themselves. NEVER throws: a call that fails returns Read = $false with the reason and no
      decision (a database before schema v45 has no procedure yet; the support job, every 5 minutes, sweeps and reports too).
      A revoke that fails INSIDE the procedure is a decision (Failed) - every sweeper tries it again.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('tick', 'heartbeat')][string]$Source = 'tick')
    try { $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $Source } -Query 'EXEC eps.SupportJitSweep @Source = @s')[0] }
    catch { return @{ Read = $false; Decision = $null; Reason = "the support access sweep could not run: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    ConvertFrom-EpsSupportJitSweepRow -Row $row -Source $Source
}

# 2.1.147 PERF-TGT-PACKAGES-1: GET /api/targeting/packages read some 20 settings per package, one statement each. The route reads them
# ONCE, at the start of EACH request, and drops them at its end (try / finally) - nothing is kept between requests, so a saved setting
# shows at the next call. What outlives the request (Get-EpsTgtContent) is never built from it. Only a route that reads and never writes may use it. A read that fails keeps nothing: every setting is
# then read by itself, with its own rule for a store that does not answer.
$script:EpsSettingBatch = $null   # @{ Cs; Map (Name -> Value); Memo }
function Test-EpsSettingBatched { param([string]$Name) ($Name -match '^Targeting\.' -and $Name -notmatch '^Targeting\.(Fill\.Paused|Move)\.') -or $Name -in 'CA.GroupType', 'Names.Chosen' }
function Start-EpsSettingBatch {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $script:EpsSettingBatch = $null
    try {
        $map = @{}
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Name, Value FROM eps.Setting WHERE (Name LIKE N'Targeting.%' AND Name NOT LIKE N'Targeting.Fill.Paused.%' AND Name NOT LIKE N'Targeting.Move.%') OR Name IN (N'CA.GroupType', N'Names.Chosen')")) { $map["$($r.Name)"] = $r.Value }
        $script:EpsSettingBatch = @{ Cs = $ConnectionString; Map = $map; Memo = @{} }
    } catch { }
}
function Stop-EpsSettingBatch { $script:EpsSettingBatch = $null }

function Get-EpsSetting {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, $Default)
    $b = $script:EpsSettingBatch   # one request's settings, read in one statement (Start-EpsSettingBatch); anything else = its own read
    $v = if ($b -and $b.Cs -ceq $ConnectionString -and (Test-EpsSettingBatched $Name)) { $b.Map[$Name] } else { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $Name } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' }
    if ($null -eq $v -or "$v" -eq '') {
        # 2.1.103 reviews A/B: a default that WRITES in the tenant is decided at READ time, fail closed (Get-EpsInstallAwareDefault)
        $ia = Get-EpsInstallAwareDefault -ConnectionString $ConnectionString -Name $Name
        if ($null -ne $ia) { return $ia }
        $Default
    } else { $v }
}

# ---- 2.1.103 DEFAULTS-ON-1 at existing installs (Invardia 2026-12-07, review A): a default that writes in the customer's tenant
# never switches on at an existing install by itself - decided where the setting is READ (no wait for the next update cycle):
#   TamperMonitor.AutoRestore, no row: an install that existed before 2.1.103 = 'false'; a new install = the catalog default
#   (User|Device)Tagging.Enabled, no row: a person chose Mode = Apply before (a *.Mode row 'Apply') = 'false' - the default only
#     turns tagging on where nobody chose Apply (Preview)
# A row always means its value. A read that fails = 'false' (fail closed). "Existed before 2.1.103" = an eps.Run row started
# before the cutoff (the day after the 2.1.103 build; eps.Run rows carry no version, and the engine never deletes them).
$script:EpsInstallAwareCutoffUtc = [datetime]::new(2026, 12, 8, 0, 0, 0, [DateTimeKind]::Utc)
$script:EpsInstallBeforeCache = @{}
function Test-EpsInstallExistedBefore2103 {
    # $true when an eps.Run row is older than the cutoff; a failed read = $true (fail closed); a read answer is kept per database
    param([Parameter(Mandatory)][string]$ConnectionString)
    if ($script:EpsInstallBeforeCache.ContainsKey($ConnectionString)) { return $script:EpsInstallBeforeCache[$ConnectionString] }
    try {
        $x = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ cut = $script:EpsInstallAwareCutoffUtc } -Query 'SELECT CASE WHEN EXISTS (SELECT 1 FROM eps.Run WHERE StartedAtUtc < @cut) THEN 1 ELSE 0 END')
        $script:EpsInstallBeforeCache[$ConnectionString] = ($x -eq 1); $x -eq 1
    } catch { $true }
}
function Get-EpsInstallAwareDefault {
    # -> 'false' (the install-aware default) or $null (the caller's / the catalog's default applies). -Stored: the eps.Setting
    # rows already read (Name -> row with .Value), so a page that read them all asks SQL nothing more for the Mode check
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [hashtable]$Stored)
    try {
        if ($Name -ceq 'TamperMonitor.AutoRestore') { if (Test-EpsInstallExistedBefore2103 -ConnectionString $ConnectionString) { return 'false' }; return $null }
        if ($Name -cmatch '^(User|Device)Tagging\.Enabled$') {
            $mk = "$($Matches[1])Tagging.Mode"
            $mode = if ($Stored) { if ($Stored[$mk]) { "$($Stored[$mk].Value)" } else { '' } } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $mk } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" }
            if ($mode.Trim() -eq 'Apply') { return 'false' }
        }
        $null
    } catch { 'false' }
}

# ---- UPDATE-NOW-FORCE-1 (2.1.81, framework §8.18; owner 2026-11-29): the tick's part of a forced update. The words below
# are the guard's text: a STARTED forced update is recorded in the tick's run as "forced update for <v> (raised <r>):", a
# started full run as "full run after the forced update to <v> (raised <r>)" - one of each per raisedAt.
$script:EpsForceTick = @{ StartText = 'urgent update for'; FullRunText = 'full run after the urgent update to'; HoldMinutes = 30; MarkHours = 24
    # never part of the full run: the update itself, the support link (started right after the update run), the checks and
    # the request-only jobs (a manual schedule)
    GaveUpText = 'urgent update gave up for'; DoneText = 'urgent update done for'
    NotInFullRun = @('Update', 'Uplink', 'Wake', 'Config', 'Tick')
    # the queued requests the forced update cancels: every work job's, never the update's, the support link's or a configuration change
    KeepRequests = @('Update', 'Uplink', 'Wake', 'Config', 'Tick', 'DbInit', 'SupportAccess', 'SupportRead', 'Support') }

function Get-EpsForceLikeText {
    # PURE. The LIKE pattern of a guard text in the tick's SummaryJson ([ % _ of the values removed - they are a version and a time)
    param([Parameter(Mandatory)][string]$Prefix, [string]$Version, [string]$RaisedAt)
    '%"Reason":"' + $Prefix + ' ' + ("$Version" -replace '[\[\]%_]', '') + ' (raised ' + ("$RaisedAt" -replace '[\[\]%_]', '') + ')%'
}

# ---- UPDATE-NOW-FORCE-1 review rounds 5 + 6 (U1 / U4 / U5 / V1): the forced order's STATE ROW - one reserved eps.JobSchedule row
# ('UpdateNowForce', Schedule manual, no job, disabled) that only the tick and the engine can write (the support-read identity
# may only SELECT eps.JobSchedule; it can INSERT any eps.Run row, so no run-record text is trusted for an order). It is THE
# ARBITER of who reports an order - the tick's starts, the run's claim and every final live on this one row, each change a
# compare-and-set from the value read, so one order can never get two finals:
#   LastStartResult = 'force-open:<v>|<raisedAt>|<starts>|<firstSeenUtc>'    the tick saw / started it (starts counted here)
#                     'force-claimed:<v>|<raisedAt>|<runId>|<firstSeenUtc>'   an update run took it - from now on the RUN reports
#                     'force-final:<v>|<raisedAt>|<kind>|<sent>|<words>'      the ONE final (kind updated | not-updated | done |
#                                                                            given-up; sent pending | retry | sent | lost | off)
#   LastStartedUtc  = the tick's last forced start (the lost-message rule, the hold before the claim)
# The tick writes a final only from 'open', or from 'claimed' when the claiming run is dead (Test-EpsForceClaimAlive); the run
# writes its own final from 'claimed'.
$script:EpsForceRow = 'UpdateNowForce'
function Get-EpsForceState {
    <# The state row as stored. @{ Read; Exists; Raw; Kind ('open' | 'claimed' | 'final' | ''); Version; RaisedAt; Starts;
       FirstSeenUtc; ClaimRunId; LastStartUtc; FinalKind; Sent; Text }. Read = $false when it could not be read. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = $null
    try { $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $script:EpsForceRow } -Query 'SELECT LastStartedUtc, LastStartResult FROM eps.JobSchedule WHERE Job = @k')[0] } catch { return @{ Read = $false } }
    $st = @{ Read = $true; Exists = [bool]$r; Raw = ''; Kind = ''; Version = ''; RaisedAt = ''; Starts = 0; FirstSeenUtc = $null; ClaimRunId = ''; StartRunId = ''; LastStartUtc = $null; FinalKind = ''; Sent = ''; Text = '' }
    if (-not $r) { return $st }
    $st.Raw = if ($r.LastStartResult -is [DBNull]) { '' } else { "$($r.LastStartResult)" }
    $st.LastStartUtc = if ($r.LastStartedUtc -is [DBNull]) { $null } else { $r.LastStartedUtc }
    # (round 7 AA L1: (?s) - a value written before the newline rule below still reads as what it is, never as "no order")
    $m = [regex]::Match($st.Raw, '(?s)^force-(open|claimed|final):([^|]*)\|([^|]*)\|(.*)$')
    if ($m.Success) {
        $st.Kind = $m.Groups[1].Value; $st.Version = $m.Groups[2].Value; $st.RaisedAt = $m.Groups[3].Value
        $rest = $m.Groups[4].Value
        $asUtc = { param($x) if ("$x".Trim()) { try { [datetime]::Parse("$x", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } } else { $null } }
        if ($st.Kind -eq 'open') { $f = $rest -split '\|', 3; $n = 0; [void][int]::TryParse($f[0], [ref]$n); $st.Starts = $n; if ($f.Count -gt 1) { $st.FirstSeenUtc = & $asUtc $f[1] }; if ($f.Count -gt 2) { $st.StartRunId = "$($f[2])".Trim() } }   # (round 10 AH L2: |<the forced run's own RunId>, written by that run)
        elseif ($st.Kind -eq 'claimed') { $f = $rest -split '\|', 2; $st.ClaimRunId = $f[0]; if ($f.Count -gt 1) { $st.FirstSeenUtc = & $asUtc $f[1] } }
        else { $f = $rest -split '\|', 3; $st.FinalKind = $f[0]; $st.Sent = $(if ($f.Count -gt 1) { $f[1] } else { 'sent' }); $st.Text = $(if ($f.Count -gt 2) { $f[2] } else { '' }) }
    }
    $st
}
function Set-EpsForceState {
    <# Compare-and-set the state row from -Old (the raw value read; -Exists = the row was there) to -New; -StartedUtc also sets
       LastStartedUtc (a forced start). $true = this caller won (exactly one row changed). Never throws (a failed write = lost). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Old = '', [Parameter(Mandatory)][string]$New, [bool]$Exists, $StartedUtc = $null,
          # 2.1.82 AL2 L7: a NEW order starts with no forced start of its own (the previous order's start time never holds it)
          [switch]$ClearStart)
    # round 7 AA L1: one line always - a final's words with a line break (an exception text) never make the row unreadable
    $New = ($New -replace '[\r\n]+', ' ')
    $v = if ($New.Length -gt 400) { $New.Substring(0, 397) + '...' } else { $New }
    try {
        $n = if (-not $Exists) {
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ k = $script:EpsForceRow; n = $v; t = $(if ($StartedUtc) { $StartedUtc } else { [DBNull]::Value }) } -Query "INSERT INTO eps.JobSchedule (Job, Schedule, AcaJobName, Enabled, LastStartResult, LastStartedUtc) SELECT @k, N'manual', N'', 0, @n, @t WHERE NOT EXISTS (SELECT 1 FROM eps.JobSchedule WITH (UPDLOCK, HOLDLOCK) WHERE Job = @k)"
        } else {
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ k = $script:EpsForceRow; n = $v; o = "$Old"; t = $(if ($StartedUtc) { $StartedUtc } else { [DBNull]::Value }) } -Query $(if ($ClearStart) { 'UPDATE eps.JobSchedule SET LastStartResult = @n, LastStartedUtc = NULL, UpdatedAtUtc = SYSUTCDATETIME() WHERE Job = @k AND ISNULL(LastStartResult, N'''') = @o' } else { 'UPDATE eps.JobSchedule SET LastStartResult = @n, LastStartedUtc = COALESCE(@t, LastStartedUtc), UpdatedAtUtc = SYSUTCDATETIME() WHERE Job = @k AND ISNULL(LastStartResult, N'''') = @o' })
        }
        return ("$n" -eq '1')
    } catch { return $false }
}
function ConvertTo-EpsForceUtcText {
    # PURE. A DateTime as the state row's plain UTC text (yyyy-MM-ddTHH:mm:ssZ)
    param($Value)
    if (-not $Value -or $Value -is [DBNull]) { return '' }
    ([datetime]$Value).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}
function Test-EpsForceFinal {
    # Has this order (version + raisedAt) its FINAL in the state row? @{ Final; Kind; Text; Sent }
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [string]$RaisedAt)
    $st = Get-EpsForceState -ConnectionString $ConnectionString
    if ($st.Read -and $st.Kind -eq 'final' -and $st.Version -eq "$Version" -and $st.RaisedAt -eq "$RaisedAt") { return @{ Final = $true; Kind = $st.FinalKind; Text = $st.Text; Sent = $st.Sent } }
    @{ Final = $false; Kind = ''; Text = ''; Sent = '' }
}

function Get-EpsForceClaimMark {
    <# round 6 V1: the claim as the liveness rule reads it - the run id from the STATE ROW (the arbiter), its beat / claim time /
       outcome / cancelled from the engine's order mark (eps.Setting update.force-order) when that mark is for the same order. #>
    param([Parameter(Mandatory)][string]$ConnectionString, $State)
    $mk = if (Get-Command Get-EpsForceOrderMark -ErrorAction SilentlyContinue) { Get-EpsForceOrderMark -ConnectionString $ConnectionString } else { @{ Read = $false } }
    $same = $mk.Read -and "$($mk.Version)" -eq "$($State.Version)" -and "$($mk.RaisedAt)" -eq "$($State.RaisedAt)"
    # round 7 AA L5: a mark that could not be read is passed on as unread - the liveness rule then never gives up on a doubt
    $mkRead = if (Get-Command Get-EpsForceOrderMark -ErrorAction SilentlyContinue) { [bool]$mk.Read } else { $true }
    @{ Read = $mkRead; Version = $State.Version; RaisedAt = $State.RaisedAt; RunId = $State.ClaimRunId
       BeatUtc = $(if ($same) { $mk.BeatUtc }); ClaimedUtc = $(if ($same -and $mk.ClaimedUtc) { $mk.ClaimedUtc } else { ConvertTo-EpsForceUtcText $State.FirstSeenUtc })
       Outcome = $(if ($same) { $mk.Outcome }); Cancelled = $(if ($same) { [bool]$mk.Cancelled } else { $false }) }
}

function Test-EpsForceClaimAlive {
    <#
      UPDATE-NOW-FORCE-1 review round 4 T1: is the update run that CLAIMED this order (-Mark: Get-EpsForceOrderMark) still alive?
      Alive = its eps.Run row reads Running AND it showed progress within the last 45 min: the mark's beatUtc (the run beats it
      with its log lines), else its claimedUtc, or the watchdog's ProgressAtUtc on its row. A row that no longer reads Running,
      or no sign of life for 45 min = dead. A mark that cannot be read = alive (never a give-up on a doubt). Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Mark, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Mark -or -not $Mark.Read) { return $true }
    $rg = [guid]::Empty
    if (-not [guid]::TryParse("$($Mark.RunId)", [ref]$rg)) { return $false }
    $mins = if ($script:EpsForce -and $script:EpsForce.AliveMinutes) { [int]$script:EpsForce.AliveMinutes } else { 45 }
    $since = $NowUtc.AddMinutes(-$mins)
    $seen = $null
    foreach ($v in "$($Mark.BeatUtc)", "$($Mark.ClaimedUtc)") {
        if (-not $v.Trim()) { continue }
        try { $seen = [datetime]::Parse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal); break } catch { $seen = $null }
    }
    try {
        $row = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $rg } -Query "SELECT Status, EndedAtUtc, ProgressAtUtc FROM eps.Run WHERE RunId = @id")[0]
        if (-not $row -or "$($row.Status)" -ne 'Running' -or ($row.EndedAtUtc -and $row.EndedAtUtc -isnot [DBNull])) { return $false }
        if ($seen -and $seen -gt $since) { return $true }
        # (round 8 AD L1: a progress dated in the future is no sign of life)
        if ($row.ProgressAtUtc -and $row.ProgressAtUtc -isnot [DBNull] -and [datetime]::SpecifyKind([datetime]$row.ProgressAtUtc, 'Utc') -gt $since -and [datetime]::SpecifyKind([datetime]$row.ProgressAtUtc, 'Utc') -le $NowUtc) { return $true }
        return $false
    } catch { return $true }
}

function Format-EpsUpdateSignalReason {
    <# PURE. 2.1.134 / 2.1.135 (2.1.134 review A LOW): the words of the tick's UpdateSignal decision - "update signal read (HTTP <s>):
       <words>" for an answer, "update signal not read: <why>" when there was none (status 0), never "read (HTTP 0)". #>
    param($Signal)
    $st = [int]$Signal.Status
    if ($st -ne 0) { return "update signal read (HTTP $st): $($Signal.Text)" }
    $why = ("$($Signal.Text)" -replace '^not read:\s*', '').Trim()
    "update signal not read: $(if ($why) { $why } else { 'no answer' })"
}

function Test-EpsForceHold {
    <#
      UPDATE-NOW-FORCE-1: a forced update's run holds the order (claimed and alive), or the tick STARTED it in the last 10 minutes and the run the order names has not ended -> nothing new
      starts (the update job's own hold takes over once it runs; framework: "HOLDS new run starts until its update is in").
      Never throws: a failed read = no hold (the update job's own hold and its cancel still act).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    # review round 4 N L5 / M L2: (a) the ORDER MARK - a claimed order with no outcome whose run is alive (Test-EpsForceClaimAlive);
    # (b) the short window before the update job claims it: the tick's own schedule claim of the update job (eps.JobSchedule,
    # which the support-read identity cannot write) within 10 min AND that check's record of a forced start, and no update run
    # ended since. A row a support read could insert alone never holds the dispatch.
    try {
        # (a) round 6 V1: the state row says CLAIMED and the claiming run is alive
        $st = Get-EpsForceState -ConnectionString $ConnectionString
        if ($st.Read -and $st.Kind -eq 'claimed' -and (Test-EpsForceClaimAlive -ConnectionString $ConnectionString -Mark (Get-EpsForceClaimMark -ConnectionString $ConnectionString -State $st) -NowUtc $NowUtc)) { return $true }
        # (b) round 5 U5: the tick's own forced start in the order's state row (eps.JobSchedule - the support-read identity cannot
        # write it) within 10 min, and no update run ended since
        if (-not $st.Read -or $st.Kind -ne 'open' -or -not $st.LastStartUtc -or [datetime]$st.LastStartUtc -le $NowUtc.AddMinutes(-10)) { return $false }
        # round 7 AB L2: only an update run the order itself names (its mark's runId) ends the hold early - an ended Update row a
        # support read inserted never does (no run named = the hold keeps its 10 min)
        $mk = if (Get-Command Get-EpsForceOrderMark -ErrorAction SilentlyContinue) { Get-EpsForceOrderMark -ConnectionString $ConnectionString } else { @{ Read = $false } }
        $rg = [guid]::Empty
        if (-not ($mk.Read -and "$($mk.Version)" -eq "$($st.Version)" -and "$($mk.RaisedAt)" -eq "$($st.RaisedAt)" -and [guid]::TryParse("$($mk.RunId)", [ref]$rg))) { return $true }
        $ended = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ a = [datetime]$st.LastStartUtc; id = $rg } -Query "SELECT COUNT(*) FROM eps.Run WHERE RunId = @id AND Job = N'Update' AND Status <> N'Running' AND EndedAtUtc IS NOT NULL AND EndedAtUtc >= @a")
        return ($ended -eq 0)
    } catch { return $false }
}

function Invoke-EpsForceHeldExit {
    <#
      UPDATE-NOW-FORCE-1 review rounds 2 R4 + 3 S2: a WORK job that a queue message started while a FORCED update holds the
      dispatch (Test-EpsForceHold - never the normal or the image-only update hold, which keep today's behaviour) ends at once:
      it never runs on the old image beside the forced update. What it puts back is only its OWN start: its request
      (-RequestId) back to Pending, else a monitor's own schedule (eps.CaMonitor), else - when this execution was its
      schedule's own start (no request, no monitor, not the directory-change trigger) - its schedule (due again). Only the
      update itself, the support link and the wake check go on. Never throws: @{ Exit; Lines }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Job, [string]$AcaJobName, [string]$RequestId, [string]$Monitor, [string]$TagTrigger, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($Job -in 'Update', 'Uplink', 'Wake') { return @{ Exit = $false; Lines = @() } }
    $held = try { [bool](Test-EpsForceHold -ConnectionString $ConnectionString -NowUtc $NowUtc) } catch { $false }
    if (-not $held) { return @{ Exit = $false; Lines = @() } }
    $lines = [System.Collections.Generic.List[string]]::new()
    $lines.Add('an urgent update from Invardia support is being installed - this run does not start now')
    $since = $NowUtc.AddMinutes(-30); $rg = [guid]::Empty
    try {
        $isParallel = [bool](@(Get-EpsDefaultJobSchedule | Where-Object { $_.Job -eq $Job -and $_.Parallel }).Count)
        $back = 0
        if ([guid]::TryParse("$RequestId", [ref]$rg)) {
            $back = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $rg } -Query "UPDATE eps.JobRequest SET Status = 'Pending', UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND Status = 'Dispatched'")
            $lines.Add($(if ($back -gt 0) { "its request $rg waits again (Pending) - it starts after the update" } else { "its request $rg is no longer waiting for it (the urgent update's cancel closed it)" }))
        } elseif (-not $isParallel) {
            # review round 4 T5: a job that takes its OLDEST dispatched request (Config, tagging, backup ...) puts that one back -
            # a configuration change is never left Dispatched for the 60-min sweep to fail
            $back = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $Job } -Query "UPDATE q SET Status = 'Pending', UpdatedAtUtc = SYSUTCDATETIME() FROM eps.JobRequest q WHERE q.RequestId = (SELECT TOP (1) r.RequestId FROM eps.JobRequest r WITH (UPDLOCK, READPAST) WHERE r.Job = @j AND r.Status = 'Dispatched' ORDER BY r.RequestedAtUtc) AND q.Status = 'Dispatched'")
            if ($back -gt 0) { $lines.Add('its waiting request goes back to Pending - it starts after the update') }
        }
        # (its own request went back: nothing more to put back - round 8 AD L3)
        if ($back -le 0 -and "$Monitor".Trim()) {
            $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ m = "$Monitor"; t = $since } -Query 'UPDATE eps.CaMonitor SET LastStartedUtc = NULL WHERE Name = @m AND LastStartedUtc > @t')
            if ($n -gt 0) { $lines.Add("monitor $Monitor is due again - it starts after the update") }
        } elseif ($back -le 0 -and -not "$TagTrigger".Trim() -and "$AcaJobName".Trim()) {
            $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ a = "$AcaJobName"; t = $since } -Query 'UPDATE eps.JobSchedule SET LastStartedUtc = NULL WHERE AcaJobName = @a AND LastStartedUtc > @t')
            if ($n -gt 0) { $lines.Add('its schedule is due again - the full run after the update starts it') }
        }
    } catch { $lines.Add("what it started could not be put back: $((("$($_.Exception.Message)") -split "`n")[0]) - its schedule runs it at the next time") }
    @{ Exit = $true; Lines = @($lines) }
}

# The requests a job took (or was sent) but never finished, 60 minutes without a sign, while no run of that job is running: closed.
# 2.1.138 BIG-BATCH-1 (owner on internal 2026-12-15: 35 policies in one click, about 85 minutes one after the other): the Config job
# writes its run row only at its END, so a change still WAITING its turn looked dead after 60 minutes and was closed. A waiting
# (Dispatched) Config request is left alone while the queue moves: another Config request was taken or answered within the last 15
# minutes (Failed is no sign of life: this statement writes it itself; only columns the scheduler's role may read). A request that was TAKEN and went
# silent for 60 minutes is closed as before, and so are the waiting ones once nothing has moved for 15 minutes.
$script:EpsDeadRequestSql = @'
UPDATE q SET Status = 'Failed', StatusText = 'the job ended without finishing this request - closed by the engine', SignedToken = NULL, UpdatedAtUtc = SYSUTCDATETIME() FROM eps.JobRequest q WHERE q.Status IN ('Dispatched', 'Running') AND q.UpdatedAtUtc < DATEADD(MINUTE, -60, SYSUTCDATETIME()) AND NOT EXISTS (SELECT 1 FROM eps.Run r WHERE r.Job = q.Job AND r.Status = 'Running')
  AND NOT (q.Job = N'Config' AND q.Status = 'Dispatched' AND EXISTS (SELECT 1 FROM eps.JobRequest m WHERE m.Job = N'Config' AND m.RequestId <> q.RequestId
      AND m.Status IN ('Running', 'Done', 'Refused') AND m.UpdatedAtUtc > DATEADD(MINUTE, -15, SYSUTCDATETIME())))
'@

function Get-EpsForceFullRunDecision {
    <#
      PURE. UPDATE-NOW-FORCE-1 (c): after a forced update that read back, the update job marks eps.Setting
      'update.force-fullrun' { version; raisedAt; atUtc }; the tick then starts every scheduled work job ONCE (the full run).
      Start only when the mark is readable, its version is the one this tick runs (the new image), it is younger than 24 h,
      no update holds the dispatch, and no full run was started for that raisedAt (-AlreadyStarted). @{ Start; Version;
      RaisedAt; Reason }.
    #>
    param([AllowEmptyString()][string]$Mark, [string]$RunningVersion = '', [bool]$AlreadyStarted = $false, [bool]$Held = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($w) @{ Start = $false; Version = ''; RaisedAt = ''; Reason = $w } }
    if (-not "$Mark".Trim()) { return (& $no 'no urgent update waits for its full run') }
    $m = try { "$Mark" | ConvertFrom-Json } catch { $null }
    $at = [regex]::Match("$Mark", '"atUtc"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"')
    if (-not $m -or "$($m.version)" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or -not $at.Success) { return (& $no 'the urgent update''s full-run mark cannot be read - no full run') }
    $atUtc = [datetime]::ParseExact($at.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
    # (the raisedAt is taken from the TEXT as well - ConvertFrom-Json would turn it into a local DateTime)
    $rm = [regex]::Match("$Mark", '"raisedAt"\s*:\s*"([^"]{0,40})"'); $ra = if ($rm.Success) { $rm.Groups[1].Value } else { '' }
    $r = @{ Start = $false; Version = "$($m.version)"; RaisedAt = $ra; Reason = '' }
    if (($NowUtc.ToUniversalTime() - $atUtc).TotalHours -ge [int]$script:EpsForceTick.MarkHours) { $r.Reason = "the urgent update to $($r.Version) was marked more than $($script:EpsForceTick.MarkHours) h ago - the schedules run the jobs"; return $r }
    if ($AlreadyStarted) { $r.Reason = "the full run after the urgent update to $($r.Version) was already started"; return $r }
    if ("$RunningVersion" -ne $r.Version) { $r.Reason = "the full run after the urgent update to $($r.Version) waits for the engine check on that version (this one runs $RunningVersion)"; return $r }
    if ($Held) { $r.Reason = "the full run after the urgent update to $($r.Version) waits: an update holds the dispatch"; return $r }
    $r.Start = $true; $r.Reason = "$($script:EpsForceTick.FullRunText) $($r.Version) (raised $ra)"
    $r
}

# ~~the image-only gate (2.1.92 SEC-AUTO-UPDATE-1: what held the short image-only swap)~~ DROPPED 2.1.141
# (SHARED-METHOD-1 v2): the shared image-update job swaps images, on its own 15-minute check

function Test-EpsExpediteCheckOn {
    <#
      PURE. 2.1.118 (Invardia 2026-12-10, update-now e55bd8b6): does this engine check ask the 15-minute "update now" check
      (Invoke-EpsUpdateExpediteCheck)? Yes whenever updates are on (Update.Enabled) - never tied to the update job's schedule
      row. With updates off it still asks while the update job has its row: a security (image-only) release and an urgent
      update's outcome need the answer (SEC-AUTO-UPDATE-1, UPDATE-NOW-FORCE-1). -> [bool]
    #>
    param([bool]$UpdatesOn, [bool]$HasUpdateRow)
    [bool]($UpdatesOn -or $HasUpdateRow)
}

function Invoke-EpsTick {
    <#
    .SYNOPSIS
        One tick. Returns the tick's run record with one decision per job / request.
    .PARAMETER Starter
        { param($AcaJobName) -> @{ Ok; Execution; Reason } }. Default: Send-EpsJobMessage to the job's queue (2.0.9; the
        tick holds no start right since 2.0.10 - Start-EpsAcaJob is only the INSTALLER's, for its verify run). Before:
        Start-EpsAcaJob in the install's subscription and
        resource group (EPS_SUBSCRIPTION_ID / EPS_RESOURCE_GROUP). A test passes its own.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Starter, [int]$RunLimitDays = 7,
          # UPD-03 (2.0.97): { param($AlreadyStarted) } -> the "update now" check (Invoke-EpsUpdateExpediteCheck); a test passes its own
          [scriptblock]$UpdateNow,
          # UPDATE-NOW-FORCE-1: the version this tick runs (default: the VERSION file) - a test passes its own
          [string]$RunningVersion,
          # UPDATE-NOW-FORCE-1 round 6 V2: { param($final) } -> @{ Ok; Reason } sends a forced order's final (default Send-EpsForceFinalReport); a test passes its own
          [scriptblock]$ForceReport,
          # 2.1.135 D10 item 4: the wake job's check (EPS_JOB = Wake) - the directory checks start only when no check started them
          # in the last 10 minutes (the timer runs them; a save's wake-up never needs them)
          [switch]$Wake)
    if (-not $Starter) {
        # 2.0.9 (SEC-AUDIT-1 S4): a message on the job's queue, never an ARM start (2.0.10: the tick has no start right)
        $sa = $env:EPS_STORAGE_ACCOUNT
        if (-not $sa) { throw 'the tick needs EPS_STORAGE_ACCOUNT (the job queues) - set by the install on the job' }
        $Starter = { param($name, $envs) Send-EpsJobMessage -StorageAccount $sa -AcaJobName $name -Env $envs }.GetNewClosure()
    }
    $runId = [guid]::NewGuid()
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; t = $NowUtc } -Query "INSERT INTO eps.Run (RunId, Job, Mode, StartedAtUtc) VALUES (@id, 'Tick', 'Apply', @t)" | Out-Null
    $decisions = [System.Collections.Generic.List[object]]::new()
    try {
        [void](Sync-EpsJobSchedule -ConnectionString $ConnectionString)
        $impl = @{}; $parallel = @{}; $alwaysOn = @{}; $enDef = @{}; foreach ($d in Get-EpsDefaultJobSchedule) { $impl[$d.Job] = $d.Implemented; $parallel[$d.Job] = [bool]$d.Parallel; $alwaysOn[$d.Job] = [bool]$d.AlwaysOn; $enDef[$d.Job] = [bool]$d.EnabledDefault }
        # item 38 (2.1.94): the jobs of one AREA never run side by side; FinishBased jobs are due the interval after their last END
        $areaOf = @{}; $areaJobs = @{}; $afterOf = @{}; $finishBased = @{}; foreach ($d in Get-EpsDefaultJobSchedule) { if ($d.Area) { $areaOf[$d.Job] = "$($d.Area)"; if (-not $areaJobs["$($d.Area)"]) { $areaJobs["$($d.Area)"] = [System.Collections.Generic.List[string]]::new() }; $areaJobs["$($d.Area)"].Add($d.Job) }; if ($d.After) { $afterOf[$d.Job] = @($d.After) }; if ($d.FinishBased) { $finishBased[$d.Job] = $true } }
        $tz = [string](Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.TimeZone' -Default 'UTC')
        $master = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.JobsEnabled' -Default 'true')" -eq 'true'
        $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $script:EpsForceRow } -Query 'SELECT * FROM eps.JobSchedule WHERE Job <> @k')
        $byJob = @{}; foreach ($r in $rows) { $byJob[$r.Job] = $r }
        # UPD-HOLD (framework §8.18): an update waiting to install or installing goes FIRST - nothing new starts (requests wait,
        # never refused); it never blocks the update itself. Read once per check; a failed read = no hold (EPS-Updater.ps1).
        $updateHold = [bool]((Get-Command Test-EpsUpdateHold -ErrorAction SilentlyContinue) -and (Test-EpsUpdateHold -ConnectionString $ConnectionString))
        # UPDATE-NOW-FORCE-1: a forced update started in the last 30 min whose update run has not ended holds the dispatch too
        if (-not $updateHold -and (Test-EpsForceHold -ConnectionString $ConnectionString -NowUtc $NowUtc)) { $updateHold = $true }
        if (-not $RunningVersion) { try { $vfr = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'; if (Test-Path -LiteralPath $vfr) { $RunningVersion = (Get-Content -LiteralPath $vfr -Raw).Trim() } } catch { $RunningVersion = '' } }

        # a run still marked Running after the run limit is dead (framework JOB-RUN-LIMIT): closed, so it stops blocking
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $NowUtc.AddDays(-$RunLimitDays) } `
            -Query "UPDATE eps.Run SET Status = 'Failed', EndedAtUtc = SYSUTCDATETIME(), HeldReason = 'exceeded the run limit - closed by the engine' WHERE Status = 'Running' AND Job <> 'Tick' AND StartedAtUtc < @t" | Out-Null
        # a request the job took but never finished (the job crashed), while no run of that job is running: closed, so it
        # stops blocking the job (found live 2026-10-31: a crashed test mail held the tamper monitor back)
        # (the database's own clock: UpdatedAtUtc is written by it)
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery `
            -Query $script:EpsDeadRequestSql | Out-Null
        # 2.1.96 review A-M4: a request nobody started within 24 hours is EXPIRED - closed (Refused) and its token cleared, so no
        # token stays readable in a request that will never run (the closing paths above and in the jobs clear it too)
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery `
            -Query "UPDATE eps.JobRequest SET Status = 'Refused', StatusText = 'not started within 24 hours - expired; ask again', SignedToken = NULL, UpdatedAtUtc = SYSUTCDATETIME() WHERE Status = 'Pending' AND Job <> N'Config' AND RequestedAtUtc < DATEADD(HOUR, -24, SYSUTCDATETIME())" | Out-Null   # (a configuration change is never refused - 2.1.81 AJ L1)
        # 2.1.118 (review C Low): the sign-in proof records older than 2 days go on the engine's own schedule too - once per check
        # (one indexed COUNT while there is nothing to remove), not only when a change request runs. Never fails the check:
        # Clear-EpsOldTokenClaims never throws (-1 = it could not run, said in the log; the next check tries again), and a throw
        # would be caught here all the same.
        if (Get-Command Clear-EpsOldTokenClaims -ErrorAction SilentlyContinue) {
            $oldClaims = try { [int](Clear-EpsOldTokenClaims -ConnectionString $ConnectionString) } catch { -1 }
            if ($oldClaims -lt 0) { Write-Host '  [auth] the old sign-in proof records could not be cleared in this check - the next check tries again' }
            elseif ($oldClaims -gt 0) { Write-Host "  [auth] $oldClaims sign-in proof record(s) older than 2 days removed" }
        }

        # PREVIEW-WHEN-OFF (2.1.88, reviews A + C): while <Job>.Enabled is off a REQUEST runs ONLY from this ALLOW-LIST - a
        # tagging Preview (UserTagging / DeviceTagging, Mode exactly 'Preview': a preview or a test run writes nothing), Back
        # up now (the catalog: "Back up now still works") and the CA analyzer's read of the policy list (listOnly). Every other
        # job ignores Mode (NamedLocations writes, TamperMonitor's test mail runs its cycle, Update / Uplink act) - refused as
        # in 2.1.87. The schedule itself still needs the feature on.
        $writesNothing = { param($job, $mode)
            if ("$job" -ceq 'Backup') { return $true }
            if ("$job" -ceq 'CAPolicyAnalyzer') { return "$mode" -ceq 'Preview' }   # gate 2: the tick may not read Scope - the analyzer job refuses all but listOnly itself (job-entry.ps1)
            if ("$job" -cin 'UserTagging', 'DeviceTagging') { return "$mode" -ceq 'Preview' }
            $false }
        $blocked = {
            param($job, [bool]$NoFeatureCheck = $false, [bool]$NoAreaCheck = $false)
            $r = $byJob[$job]
            if (-not $r) { return 'no schedule row' }
            if (-not $impl[$job]) { return 'not in this release' }
            # UPLINK-SLOT-1 (framework §8.4, 2.1.48): the Invardia support link is never held by an update - it reads, sends
            # and writes only its own state, and a new version must be reported at once (the ring proof waits on it)
            if ($updateHold -and $job -notin 'Update', 'Uplink') { return 'an update is being installed (update hold) - starts when it is done' }
            if ($alwaysOn[$job]) { return $null }   # the Config job: configuration changes always get applied (SEC-AUDIT-1 S1)
            if (-not $master) { return (Get-EpsSwitchedOffText -Key 'Platform.JobsEnabled') }   # 2.1.90 UX-C: plain words, no setting key
            if (-not $r.Enabled) { return 'the job is switched off' }
            # every feature is off until the customer switches it on - except a job whose default is on (the uplink, inert without its key)
            # (2.1.148: the switch job runs what a person asked for and confirmed - it has no switch of its own)
            if (-not $NoFeatureCheck -and $job -ne 'TargetingSwitch' -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "$job.Enabled" -Default $(if ($enDef[$job]) { 'true' } else { 'false' }))" -ne 'true') { return (Get-EpsSwitchedOffText -Key "$job.Enabled") }
            if ($parallel[$job]) { return $null }   # several executions side by side: the guard is per monitor (below)
            $running = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $job } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = @j AND Status = 'Running'"
            $dispatched = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $job } -Query "SELECT COUNT(RequestId) FROM eps.JobRequest WHERE Job = @j AND Status IN ('Dispatched', 'Running')"
            if ($running -or $dispatched) { return 'the previous run is still running (overlap guard)' }
            if ($areaOf[$job] -and -not $NoAreaCheck) { $ab = Get-EpsJobAreaBusy -ConnectionString $ConnectionString -Job $job -AreaJobs @($areaJobs[$areaOf[$job]]) -After @($afterOf[$job]) -StartedNow @($startedNow.Keys); if ($ab) { return "$ab - starts once the $($areaOf[$job]) area is free (overlap guard)" } }
            $null
        }
        $startedNow = @{}
        $start = {
            param($job, $why, [bool]$fromRequest, [hashtable]$envs)
            $r = $byJob[$job]
            if ($parallel[$job]) {
                # a parallel job: no schedule-row claim (the request's own Pending -> Dispatched claim, or the monitor's,
                # decides); this execution gets its own parameters
                $res = & $Starter $r.AcaJobName $envs
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $job; s = "$(if ($res.Ok) { "started $($res.Execution)" } else { "start failed: $($res.Reason)" })" } -Query 'UPDATE eps.JobSchedule SET LastStartResult = @s WHERE Job = @j' | Out-Null
                return @{ Job = $job; Action = $(if ($res.Ok) { 'Started' } else { 'StartFailed' }); Reason = $(if ($res.Ok) { $why } else { $res.Reason }); Execution = $res.Execution }
            }
            # the claim: only one tick can move LastStartedUtc from the value it read
            $areaOthers = if ($areaOf[$job]) { @($areaJobs[$areaOf[$job]] | Where-Object { $_ -and $_ -ne $job }) } else { @() }
            if ($areaOthers.Count) {
                # item 38 (review M): the AREA claim is one compare-and-set - under an application lock for the area (held to the
                # end of this transaction), the row moves only while no other job of the area runs, is dispatched or was started
                # in the last 15 minutes without an end - so two engine checks can never start two jobs of one area (the read in
                # Get-EpsJobAreaBusy alone was read-then-start)
                $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $job; now = $NowUtc; old = $r.LastStartedUtc; a = (ConvertTo-Json -InputObject @($areaOthers) -Compress); lk = "eps-area-$($areaOf[$job])" } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @rc INT; EXEC @rc = sp_getapplock @Resource = @lk, @LockMode = 'Exclusive', @LockOwner = 'Transaction', @LockTimeout = 15000;
IF @rc >= 0
UPDATE eps.JobSchedule SET LastStartedUtc = @now
WHERE Job = @j AND ((LastStartedUtc IS NULL AND @old IS NULL) OR LastStartedUtc = @old)
  AND NOT EXISTS (SELECT 1 FROM eps.Run r WHERE r.Job IN (SELECT value FROM OPENJSON(@a)) AND r.Status = 'Running')
  AND NOT EXISTS (SELECT 1 FROM eps.JobRequest q WHERE q.Job IN (SELECT value FROM OPENJSON(@a)) AND q.Status IN ('Dispatched', 'Running'))
  AND NOT EXISTS (SELECT 1 FROM eps.JobSchedule s WHERE s.Job IN (SELECT value FROM OPENJSON(@a)) AND s.LastStartedUtc > DATEADD(MINUTE, -15, SYSUTCDATETIME())
                  AND NOT EXISTS (SELECT 1 FROM eps.Run r2 WHERE r2.Job = s.Job AND r2.EndedAtUtc IS NOT NULL AND r2.StartedAtUtc >= DATEADD(SECOND, -5, s.LastStartedUtc)));
COMMIT;
'@
                if ($won -ne 1) { return @{ Job = $job; Action = 'Skipped'; Reason = "another engine check claimed it, or another job of the $($areaOf[$job]) area started first (area lock)" } }
            } else {
                $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $job; now = $NowUtc; old = $r.LastStartedUtc } `
                    -Query 'UPDATE eps.JobSchedule SET LastStartedUtc = @now WHERE Job = @j AND ((LastStartedUtc IS NULL AND @old IS NULL) OR LastStartedUtc = @old)'
                if ($won -ne 1) { return @{ Job = $job; Action = 'Skipped'; Reason = 'another engine check claimed it' } }
            }
            # (the per-run parameters ride on the message - e.g. the update job's EPS_UPDATE_MODE=Force, UPDATE-NOW-FORCE-1)
            $res = if ($envs) { & $Starter $r.AcaJobName $envs } else { & $Starter $r.AcaJobName }
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $job; s = "$(if ($res.Ok) { "started $($res.Execution)" } else { "start failed: $($res.Reason)" })"; old = $r.LastStartedUtc; ok = [bool]$res.Ok } `
                -Query 'UPDATE eps.JobSchedule SET LastStartResult = @s, LastStartedUtc = CASE WHEN @ok = 1 THEN LastStartedUtc ELSE @old END WHERE Job = @j' | Out-Null
            @{ Job = $job; Action = $(if ($res.Ok) { 'Started' } else { 'StartFailed' }); Reason = $(if ($res.Ok) { $why } else { $res.Reason }); Execution = $res.Execution }
        }
        # ONE waiting request (step 1's body; 2.1.135 D10: a scriptblock, so the Config requests go first - step 1-config below)
        $takeRequest = {
            param($q)
            if ($startedNow[$q.Job] -and -not $parallel[$q.Job]) {
                if ($alwaysOn[$q.Job]) {
                    # BULK-1 (owner 2026-11-02, 234 adopts at once - "the engine applies them, usually within a minute or
                    # two" was wrong: one request per 5-minute check = ~19 h): the Config job takes EVERY dispatched request
                    # in one execution (job-entry.ps1 loops until none is left), so the rest go with the run just started
                    $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId } -Query "UPDATE eps.JobRequest SET Status = 'Dispatched', UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND Status = 'Pending'"
                    $decisions.Add(@{ Job = $q.Job; Action = $(if ($won -eq 1) { 'Dispatched' } else { 'Skipped' }); Reason = $(if ($won -eq 1) { 'with the run started in this engine check' } else { 'another engine check took this request' }); RequestId = $q.RequestId })
                    return
                }
                $decisions.Add(@{ Job = $q.Job; Action = 'Waiting'; Reason = 'an earlier request for this job was started in this engine check'; RequestId = $q.RequestId }); return
            }
            $why = & $blocked $q.Job (& $writesNothing $q.Job $q.Mode)
            if ($why -and $why -notmatch 'overlap|update hold') {
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId; t = $why } -Query "UPDATE eps.JobRequest SET Status = 'Refused', StatusText = @t, SignedToken = NULL, UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id" | Out-Null   # 2.1.96 A-M4: a closed request keeps no token
                $decisions.Add(@{ Job = $q.Job; Action = 'Refused'; Reason = $why; RequestId = $q.RequestId }); return
            }
            if ($why) {
                # 2.1.135 (owner 2026-12-14: "it newer shows as started or succeedd"): the waiting reason is on the request too - the Runs
                # and Jobs pages show "Waiting - waits: an update is being installed ..." at once (only while it is still Pending)
                try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId; t = "waits: $why" } -Query "UPDATE eps.JobRequest SET StatusText = @t WHERE RequestId = @id AND Status = 'Pending'" | Out-Null } catch { }   # (the tick's role may set StatusText, not read it; UpdatedAtUtc is left as it is)
                $decisions.Add(@{ Job = $q.Job; Action = 'Waiting'; Reason = $why; RequestId = $q.RequestId }); return
            }
            # the claim: Pending -> Dispatched only once, whichever tick gets there first
            $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId } -Query "UPDATE eps.JobRequest SET Status = 'Dispatched', UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND Status = 'Pending'"
            if ($won -ne 1) { $decisions.Add(@{ Job = $q.Job; Action = 'Skipped'; Reason = 'another engine check took this request'; RequestId = $q.RequestId }); return }
            $d = & $start $q.Job "request by $($q.RequestedBy) ($($q.Mode))" $true $(if ($parallel[$q.Job]) { @{ EPS_REQUEST_ID = "$($q.RequestId)" } })
            # 2.1.96 (review A low): back to Pending ONLY while it is still Dispatched - a job that already took it (Running) or a
            # cancel that closed it is never put back
            if ($d.Action -ne 'Started') { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId } -Query "UPDATE eps.JobRequest SET Status = 'Pending', UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND Status = 'Dispatched'" | Out-Null }
            else { $startedNow[$q.Job] = $true; $byJob[$q.Job].LastStartedUtc = $NowUtc }
            $d.RequestId = $q.RequestId; $decisions.Add($d)
        }

        # 0b. The 15-minute check (UPD-03 "update now", IMAGE-30MIN-1, and UPDATE-NOW-FORCE-1) is ASKED here, before any start:
        # a forced update holds this check's starts too (review round 1 B L2 - work it would start now would only be cancelled
        # minutes later). "update now" itself is still decided in step 4. Never fails the tick.
        $un = $null; $forceStarted = $false
        # 2.1.118 (Invardia 2026-12-10, update-now e55bd8b6): the check runs on EVERY engine check while updates are on - it is
        # never tied to the update job's schedule row; its own 15-minute window (Invoke-EpsUpdateExpediteCheck) still applies
        # a failed read never fails the tick: the check then still asks (harmless - Invardia answers "not now")
        $updatesOn = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Update.Enabled' -Default 'true')".Trim() -eq 'true' } catch { $true }
        $expediteOn = Test-EpsExpediteCheckOn -UpdatesOn $updatesOn -HasUpdateRow ([bool]$byJob['Update'])
        if ($expediteOn) {
            $already = {
                param($v)
                # only a STARTED update-now decision carries this text (a skipped one says "... (update now waits)")
                $p = '%"Reason":"update now for ' + ($v -replace '[\[\]%_]', '') + ':%'
                # 2.1.75 review L3 + M1: an IMAGE PATCH counts as started by its OUTCOME (Get-EpsUpdateNowAlreadyDecision): a
                # failed, stopped ("a normal update is rolling") or refused / lost try is started again, at most 3 times
                $sr = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $p } -Query "SELECT COUNT(*) AS N, MAX(StartedAtUtc) AS LastAt FROM eps.Run WHERE Job = 'Tick' AND SummaryJson LIKE @p")[0]
                $ns = if ($sr) { [int]$sr.N } else { 0 }
                if (-not (Get-Command Get-EpsUpdateNowAlreadyDecision -ErrorAction SilentlyContinue) -or $ns -lt 1) { return ($ns -gt 0) }
                $runsSince = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $sr.LastAt } -Query "SELECT TOP (5) Status, HeldReason FROM eps.Run WHERE Job = 'Update' AND StartedAtUtc >= @t ORDER BY StartedAtUtc DESC")
                $updRun = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = 'Update' AND Status = 'Running' AND StartedAtUtc > DATEADD(HOUR, -6, SYSUTCDATETIME())") -gt 0
                [bool](Get-EpsUpdateNowAlreadyDecision -Version $v -Starts $ns -LastStartUtc $sr.LastAt -Runs $runsSince -UpdateRunning $updRun -NowUtc $NowUtc -LaneOff:([bool](-not $updatesOn -and $script:EpsSecurityLaneLive))).Already
            }
            # UPDATE-NOW-FORCE-1 (review rounds 1 H1 + 5 U1/U4/U5 + 6 V1): the ORDER'S STATE ROW is the arbiter. Open = the tick
            # saw / started it (the starts counted there); claimed = an update run took it (from then on the RUN reports, while it
            # is alive); final = its ONE outcome. The tick never reads run records for an order's state.
            $fbox = @{ GaveUp = $false; Reason = ''; Starts = 0; Claimed = $false; ClaimAlive = $true; ClaimMark = $null; Outcome = ''; Final = $false; State = $null }
            $alreadyForced = {
                param($v, $r)
                $st = Get-EpsForceState -ConnectionString $ConnectionString; $fbox.State = $st
                $mine = $st.Read -and $st.Version -eq "$v" -and $st.RaisedAt -eq "$r"; $fbox.Mine = [bool]$mine
                if (-not $st.Read) { $fbox.Final = $true; $fbox.Reason = 'the order''s state could not be read - nothing done on a doubt'; return $true }
                # a FINAL = used: never acted on or reported again (round 5 U1)
                if ($mine -and $st.Kind -eq 'final') { $fbox.Final = $true; $fbox.Reason = "its final outcome was already reported ($($st.FinalKind))"; return $true }
                $claimed = $mine -and $st.Kind -eq 'claimed'
                $alive = $true; $runFinal = $false; $mk = $null
                if ($claimed) {
                    $mk = Get-EpsForceClaimMark -ConnectionString $ConnectionString -State $st; $fbox.ClaimMark = $mk
                    # the run stored its own outcome (its final write on the row failed): a final exists - nothing more from the tick
                    if ("$($mk.Outcome)".Trim()) { $fbox.Final = $true; $fbox.Reason = "the update run that took it reported its outcome ($($mk.Outcome))"; return $true }
                    $alive = Test-EpsForceClaimAlive -ConnectionString $ConnectionString -Mark $mk -NowUtc $NowUtc
                    # round 5 S L2: a claiming run that ENDED with its own final (in its run record) is not "ended without an outcome"
                    $rg = [guid]::Empty
                    if (-not $alive -and [guid]::TryParse("$($mk.RunId)", [ref]$rg)) {
                        $hr0 = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $rg } -Query "SELECT Status, HeldReason FROM eps.Run WHERE RunId = @id")[0]
                        if ($hr0 -and "$($hr0.Status)" -ne 'Running' -and "$($hr0.HeldReason)" -match '^(forced|urgent) update to \S+ \(raised [^)]+\): (updated|NOT updated: )') { $runFinal = $true }
                    }
                }
                $open = $mine -and $st.Kind -eq 'open'
                $ns = if ($open) { [int]$st.Starts } else { 0 }
                $last = if ($open -and $st.LastStartUtc -and $ns -gt 0) { $st.LastStartUtc } else { $null }
                # (round 3 S5: with their start; round 6 V4: never a row dated in the future)
                $runs = if ($ns -gt 0 -and $last) { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $last; n = $NowUtc } -Query "SELECT TOP (5) RunId, Status, HeldReason, StartedAtUtc FROM eps.Run WHERE Job = N'Update' AND StartedAtUtc >= @t AND StartedAtUtc <= @n ORDER BY StartedAtUtc DESC") } else { @() }
                # round 7 AB L2: the give-up's WORDS quote only an update run the order names (the state row's claim, or the order
                # mark's runId) - a row a support read inserted never puts its text into a final
                $named = @("$($st.ClaimRunId)")
                if (Get-Command Get-EpsForceOrderMark -ErrorAction SilentlyContinue) { $om = Get-EpsForceOrderMark -ConnectionString $ConnectionString; if ($om.Read -and "$($om.Version)" -eq "$v" -and "$($om.RaisedAt)" -eq "$r") { $named += "$($om.RunId)" } }
                $named = @($named | Where-Object { "$_".Trim() })
                $wordRuns = @($runs | Where-Object { $_ -and $named -contains "$($_.RunId)" })
                $ad = Get-EpsForceAlreadyDecision -Claimed $claimed -ClaimOutcome '' -ClaimRunAlive $alive -ClaimRunFinal $runFinal -Starts $ns -LastStartUtc $last -RunsSince $runs -WordRuns $wordRuns -NowUtc $NowUtc
                $fbox.GaveUp = [bool]$ad.GaveUp; $fbox.Reason = "$($ad.Reason)"; $fbox.Starts = $ns; $fbox.Claimed = [bool]$claimed; $fbox.ClaimAlive = [bool]$alive
                [bool]$ad.Already
            }
            # (review rounds 4 T4 + 6 V4: alive = it started within the hold's 120 min, or the watchdog saw progress within 45 min;
            # never a row dated in the future, never a request)
            # (round 9 AF L3 + round 10 AH L2 / AG L4: while the order is OPEN - the tick started it and no claim followed - the
            # forced run's OWN row (its RunId, which that run writes on the state row) is left out: the order's lost-start rules judge
            # it (Get-EpsForceAlreadyDecision), so a forced run that crashed before its claim never holds the order as "an update
            # run runs now"; any other Update row - a live normal run that began after the start too - still counts as running)
            $updRunning = {
                $fs = $fbox.State; $ex = ''
                $pq = @{ t = $NowUtc.AddMinutes(-120); p = $NowUtc.AddMinutes(-45); n = $NowUtc }
                $rgO = [guid]::Empty; if ($fbox.Mine -and $fs -and $fs.Read -and $fs.Kind -eq 'open' -and [int]$fs.Starts -gt 0 -and [guid]::TryParse("$($fs.StartRunId)", [ref]$rgO)) { $pq.own = $rgO; $ex = ' AND RunId <> @own' }
                [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $pq -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND EndedAtUtc IS NULL AND StartedAtUtc <= @n AND (StartedAtUtc > @t OR (ProgressAtUtc > @p AND ProgressAtUtc <= @n))$ex") -gt 0 }   # (round 8 AD L1: never a progress dated in the future)
            try {
                if ($UpdateNow) { $un = & $UpdateNow $already $alreadyForced $updRunning }
                elseif (Get-Command Invoke-EpsUpdateExpediteCheck -ErrorAction SilentlyContinue) {
                    $vf = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'
                    $iv = if (Test-Path -LiteralPath $vf) { (Get-Content -LiteralPath $vf -Raw).Trim() } else { '' }
                    # a Pro install's check sends its licence: the tick reads only its text (eps_schedule: SELECT(Id, LicenceText), 2.0.98)
                    $licRead = { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT LicenceText FROM eps.License WHERE Id = 1' }
                    # 2.1.150 SEC-15MIN-1: a version an earlier check found is no security release is not read again (its release waits for the
                    # nightly window; the check's own words in the tick's record, the last 2 days)
                    $featSeen = { param($v) $p = '%' + ($v -replace '[\[\]%_]', '') + ' is not a security release: the nightly run takes it%'; [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $p } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = 'Tick' AND StartedAtUtc > DATEADD(DAY, -2, SYSUTCDATETIME()) AND SummaryJson LIKE @p") -gt 0 }
                    # 2.1.158 SECURITY-LANE-1: with 'Install new versions' off the judgement is another one, so its words are too
                    if (-not $updatesOn -and $script:EpsSecurityLaneLive) { $featSeen = { param($v) $p = '%' + ($v -replace '[\[\]%_]', '') + ' is no signed security release: not installed while%'; [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $p } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = 'Tick' AND StartedAtUtc > DATEADD(DAY, -2, SYSUTCDATETIME()) AND SummaryJson LIKE @p") -gt 0 } }
                    $un = Invoke-EpsUpdateExpediteCheck -UpdatesOff:(-not $updatesOn) -ConnectionString $ConnectionString -InstalledVersion $iv -NowUtc $NowUtc -AlreadyStarted $already -GetLicence $licRead -AlreadyForced $alreadyForced -UpdateRunning $updRunning -FeatureSeen $featSeen
                }
            } catch { $un = $null }
            # 2.1.135: every due check that read Invardia's update signal says so in Runs - one UpdateSignal decision with the HTTP
            # status and "no urgent update" / "urgent update for <v>" (a check that is not due reads nothing and records nothing)
            # 2.1.135 (2.1.134 review A LOW): status 0 = no answer at all - "update signal not read: <why>", never "read (HTTP 0)"
            if ($un -and $un.Signal) { $decisions.Add(@{ Job = 'UpdateSignal'; Action = 'Checked'; Reason = (Format-EpsUpdateSignalReason $un.Signal) }) }
            # UPDATE-NOW-FORCE-1 (framework §8.18, owner 2026-11-29): the owner's forced update - the update job's Force mode
            # (its message: EPS_UPDATE_MODE=Force + the version + raisedAt; it confirms the order with Invardia itself, claims
            # it on the state row, and only then cancels the running work and the queue), and nothing else starts in this check
            $fd = if ($un) { $un.Force } else { $null }
            # 2.1.158 SECURITY-LANE-1 (framework UPDATE-NOW point 6 as clarified 2026-12-19): a release with the signed security lane passes the
            # 'Install new versions' switch, and only that switch - all jobs off and the Update job off still stop it ($blocked)
            $laneNow = [bool]($script:EpsSecurityLaneLive -and $un -and $un.SecurityLane -is [bool] -and $un.SecurityLane)
            # (an urgent update passes it only when the signed release is at least the version it names: ForceLane)
            $forceLane = [bool]($script:EpsSecurityLaneLive -and $un -and $un.ForceLane -is [bool] -and $un.ForceLane)
            # review round 3 E L7: nothing in this step may fail the tick
            try {
                # round 6 V2 / V3: a FINAL goes out as an update run to Invardia (the same path the update job reports on) - the
                # state row keeps its words and whether it went out: one that did not is sent again ONCE by a later check
                $sendFinal = {
                    param($st)
                    if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Enabled' -Default 'true')" -ne 'true') { [void](Set-EpsForceState -ConnectionString $ConnectionString -Old $st.Raw -New "force-final:$($st.Version)|$($st.RaisedAt)|$($st.FinalKind)|off|$($st.Text)" -Exists $true); return ' (the Invardia support link is switched off at this install - nothing leaves, by the customer''s choice)' }
                    $sr = try { if ($ForceReport) { & $ForceReport @{ Version = $st.Version; RaisedAt = $st.RaisedAt; Kind = $st.FinalKind; Words = $st.Text; Installed = $RunningVersion } } else { Send-EpsForceFinalReport -ConnectionString $ConnectionString -Version $st.Version -RaisedAt $st.RaisedAt -Kind $st.FinalKind -Words $st.Text -InstalledVersion $RunningVersion } } catch { @{ Ok = $false; Reason = "$($_.Exception.Message)" } }
                    $next = if ($sr.Ok) { 'sent' } elseif ($st.Sent -eq 'pending') { 'retry' } else { 'lost' }
                    [void](Set-EpsForceState -ConnectionString $ConnectionString -Old $st.Raw -New "force-final:$($st.Version)|$($st.RaisedAt)|$($st.FinalKind)|$next|$($st.Text)" -Exists $true)
                    if ($sr.Ok) { ' (reported to Invardia now)' } elseif ($next -eq 'retry') { " (it could not be sent: $($sr.Reason) - the next check sends it once more)" } else { " (it could not be sent again: $($sr.Reason))" }
                }
                if ($fd -and $fd.Force) {
                    $handled = $false
                    $st0 = if ($fbox.State) { $fbox.State } else { Get-EpsForceState -ConnectionString $ConnectionString }
                    # round 6 V3: a final of THIS order that did not go out is sent once more
                    if ($fbox.Final -and $st0.Read -and $st0.Kind -eq 'final' -and $st0.Version -eq "$($fd.Version)" -and $st0.RaisedAt -eq "$($fd.RaisedAt)" -and $st0.Sent -in 'pending', 'retry') {
                        $sfx = & $sendFinal $st0
                        $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'NotDue'; Reason = "the final of the urgent update to $($fd.Version) (raised $($fd.RaisedAt)) is sent again: $($st0.Text)$sfx" }); $handled = $true
                    }
                    elseif ($fbox.Final) { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'NotDue'; Reason = "$($fbox.Reason) - one outcome per raisedAt" }); $handled = $true }
                    # round 6 V4: first sight of the order is kept on the state row (open, 0 starts) - the order's own clock
                    $mine0 = $st0.Read -and $st0.Version -eq "$($fd.Version)" -and $st0.RaisedAt -eq "$($fd.RaisedAt)"
                    # round 7 AA L4: ANOTHER order's claim whose run is alive is never overwritten - that run reports its own order,
                    # and this one waits (nothing started, nothing given up) until it ends
                    $otherLive = $false
                    if (-not $handled -and $st0.Read -and -not $mine0 -and $st0.Kind -eq 'claimed') {
                        $otherLive = [bool](Test-EpsForceClaimAlive -ConnectionString $ConnectionString -Mark (Get-EpsForceClaimMark -ConnectionString $ConnectionString -State $st0) -NowUtc $NowUtc)
                        if ($otherLive) { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'Skipped'; Reason = "the urgent update to $($st0.Version) (raised $($st0.RaisedAt)) is being installed by its update run - the order for $($fd.Version) (raised $($fd.RaisedAt)) waits" }); $handled = $true }
                    }
                    # round 10 AH L5: a NEW order never drops the previous order's final that has not gone out yet - it is sent first
                    if (-not $handled -and $st0.Read -and -not $mine0 -and $st0.Kind -eq 'final' -and $st0.Sent -in 'pending', 'retry') {
                        $sfxP = & $sendFinal $st0
                        $decisions.Add(@{ Job = 'ForcePrevFinal'; Action = 'NotDue'; Reason = "the final of the previous urgent update to $($st0.Version) (raised $($st0.RaisedAt)) is sent before the new order is taken: $($st0.Text)$sfxP" })
                        $st0 = Get-EpsForceState -ConnectionString $ConnectionString; $fbox.State = $st0
                    }
                    if (-not $handled -and $st0.Read -and -not $mine0) {
                        if (Set-EpsForceState -ConnectionString $ConnectionString -Old $st0.Raw -New "force-open:$($fd.Version)|$($fd.RaisedAt)|0|$(ConvertTo-EpsForceUtcText $NowUtc)" -Exists $st0.Exists -ClearStart) { $st0 = Get-EpsForceState -ConnectionString $ConnectionString; $fbox.State = $st0 }
                    }
                    # the final, by compare-and-set on the state row - from OPEN, or from CLAIMED only when the claiming run is dead;
                    # a run that took the order and is alive reports its own (round 6 V1 / W H1)
                    $finalNow = {
                        param($kind, $words, $startedUtc = $null)
                        $st = Get-EpsForceState -ConnectionString $ConnectionString
                        if (-not $st.Read) { return $null }
                        $isMine = $st.Version -eq "$($fd.Version)" -and $st.RaisedAt -eq "$($fd.RaisedAt)"
                        if ($isMine -and $st.Kind -eq 'final') { return $null }
                        if ($isMine -and $st.Kind -eq 'claimed' -and $fbox.ClaimAlive) { return $null }
                        # round 7 AA L4: never over another order's claim that is alive (or that came after this check read the row)
                        if (-not $isMine -and $st.Kind -eq 'claimed' -and ($otherLive -or $st.Raw -ne $st0.Raw)) { return $null }
                        $new = "force-final:$($fd.Version)|$($fd.RaisedAt)|$kind|pending|$words"
                        if (-not (Set-EpsForceState -ConnectionString $ConnectionString -Old $st.Raw -New $new -Exists $st.Exists -StartedUtc $startedUtc)) { return $null }
                        & $sendFinal (Get-EpsForceState -ConnectionString $ConnectionString)
                    }
                    # round 6 V4: an order nothing could act on for 2 h (whatever reads as running) is given up
                    $blockedLong = (-not $handled) -and $st0.Kind -eq 'open' -and $st0.FirstSeenUtc -and [datetime]$st0.FirstSeenUtc -lt $NowUtc.AddHours(-2) -and -not $fbox.Final
                    if ($blockedLong -and -not $fd.Done) {
                        # (2.1.82 AL2 L5: the words quote what really blocks it now - the guard's own reason when the order could start, else the signal's)
                        $realBlock = if ($fd.Start) { "$(& $blocked 'Update' $forceLane)" } else { '' }
                        if (-not "$realBlock".Trim()) { $realBlock = "$($fd.Reason)" }
                        $fbox.GaveUp = $true; $fbox.Reason = "blocked since $((ConvertTo-EpsForceUtcText $st0.FirstSeenUtc)) by: $realBlock"
                    }
                    elseif (-not $handled -and $fd.Start) {
                        $why = & $blocked 'Update' $forceLane
                        # 2.1.158: the signed release could not be read and only 'Install new versions' stands in the way: the order is not closed on
                        # that - the next check judges it again (the 2 hours an order may wait still hold)
                        $judgeLater = [bool]($script:EpsSecurityLaneLive -and $why -and -not $updatesOn -and $un.LaneUnread -is [bool] -and $un.LaneUnread -and -not (& $blocked 'Update' $true))
                        if ("$why" -match 'overlap guard') {
                            # round 6 V4: for the force only a RUN counts as running (never a request), and never one dated in the future
                            $runRows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $NowUtc } -Query "SELECT TOP (5) RunId, StartedAtUtc FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND EndedAtUtc IS NULL AND StartedAtUtc <= @n ORDER BY StartedAtUtc")
                            if (-not $runRows.Count) { $why = $null }
                            elseif (-not (& $updRunning)) {
                                # round 8 X1 (a) (AC + AD M1): the tick NEVER closes an Update row - a quiet one may be a LIVE normal run in
                                # a long build. A row that only LOOKS dead does not hold the start: the forced run asks ARM itself whether
                                # another update execution is active, and only then closes a dead row and takes the order (else it waits:
                                # the 2-h bound decides)
                                $why = $null
                            }
                        }
                        # review rounds 2 R2 + 3 E L3 (Invardia, framework UPDATE-NOW point 6, "build A" 2026-11-30): a force NEVER overrides
                        # the customer's own updates-off switch, nor runs a job this install cannot run - one final; only a temporary
                        # block (a live update run) waits
                        if ($judgeLater) { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'Skipped'; Reason = "the signed release could not be read now - the urgent update to $($fd.Version) is judged again at the next check" }); $handled = $true }
                        elseif ($why -and "$why" -match 'no schedule row|not in this release') { $fbox.GaveUp = $true; $fbox.Reason = "this install cannot run the update job ($why)" }
                        elseif ($why -and "$why" -notmatch 'overlap guard|update hold') { $fbox.GaveUp = $true; $fbox.Reason = "updates are switched off at this install ($why)" }
                        elseif ($why) { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'Skipped'; Reason = "$why (the urgent update to $($fd.Version) waits)" }); $handled = $true }
                        else {
                            # rounds 5 U4 / U5: the start is counted on the state row by compare-and-set BEFORE it is sent
                            $st = Get-EpsForceState -ConnectionString $ConnectionString
                            $isOpen = $st.Kind -eq 'open' -and $st.Version -eq "$($fd.Version)" -and $st.RaisedAt -eq "$($fd.RaisedAt)"
                            $n = if ($isOpen) { [int]$st.Starts + 1 } else { 1 }
                            $first = if ($isOpen -and $st.FirstSeenUtc) { ConvertTo-EpsForceUtcText $st.FirstSeenUtc } else { ConvertTo-EpsForceUtcText $NowUtc }
                            if (-not $st.Read -or ($st.Kind -in 'claimed', 'final' -and $st.Version -eq "$($fd.Version)" -and $st.RaisedAt -eq "$($fd.RaisedAt)") -or ($st.Kind -eq 'claimed' -and ($otherLive -or $st.Raw -ne $st0.Raw)) -or -not (Set-EpsForceState -ConnectionString $ConnectionString -Old $st.Raw -New "force-open:$($fd.Version)|$($fd.RaisedAt)|$n|$first" -Exists $st.Exists -StartedUtc $NowUtc)) {
                                $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'Skipped'; Reason = "another engine check or update run has the urgent update to $($fd.Version)" }); $handled = $true
                            } else {
                                $fwhy = "$($script:EpsForceTick.StartText) $($fd.Version) (raised $($fd.RaisedAt)): $(if ("$($fd.ForceReason)") { $fd.ForceReason } else { 'no reason given' })"
                                $d = & $start 'Update' $fwhy $false @{ EPS_UPDATE_MODE = 'Force'; EPS_FORCE_VERSION = "$($fd.Version)"; EPS_FORCE_RAISED_AT = "$($fd.RaisedAt)" }
                                $d.Job = 'ForceUpdate'; $d.Mode = 'Force'
                                if ($d.Action -eq 'Started') { $forceStarted = $true; $updateHold = $true; $d.Reason = $fwhy; $startedNow['Update'] = $true }
                                $decisions.Add($d); $handled = $true
                            }
                        }
                    }
                    # (round 4 T2: DONE wins - an install that runs the ordered version is 'updated' - but never over a live claim: the
                    # run that took the order reports its own, round 6 W H1)
                    if (-not $handled -and $fd.Done -and -not ($fbox.Claimed -and $fbox.ClaimAlive)) {
                        $sfx = & $finalNow 'done' "updated - this install runs $($fd.Installed)"
                        if ($null -ne $sfx) { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'NotDue'; Reason = "$($script:EpsForceTick.DoneText) $($fd.Version) (raised $($fd.RaisedAt)): updated - this install runs $($fd.Installed)$sfx" }) }
                        else { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'NotDue'; Reason = "$($fd.Reason)" }) }
                    }
                    elseif (-not $handled -and $fbox.GaveUp) {
                        # round 6 X L5 + round 10 AH L3: a claiming run that died after its cancel stopped work - the final says so
                        # ('given-up+fullrun', stamped with this check's time): the full-run step starts every stopped job once, as soon
                        # as no update holds the dispatch (in this check or a later one - the tick never writes eps.Setting)
                        $fr = $fbox.Claimed -and $fbox.ClaimMark -and $fbox.ClaimMark.Cancelled
                        $sfx = & $finalNow $(if ($fr) { 'given-up+fullrun' } else { 'given-up' }) "NOT updated: $($fbox.Reason)" $(if ($fr) { $NowUtc } else { $null })
                        if ($null -ne $sfx) {
                            # (round 7 AA L7: the final goes out as an update run - a give-up never also makes this check PartlyFailed)
                            $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'Skipped'; Reason = "$($script:EpsForceTick.GaveUpText) $($fd.Version) (raised $($fd.RaisedAt)): NOT updated: $($fbox.Reason)$sfx" })
                        }
                        else { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'NotDue'; Reason = "$($fbox.Reason) - reported" }) }
                    }
                    elseif (-not $handled) { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'NotDue'; Reason = "$($fd.Reason)" }) }
                }
            } catch { $decisions.Add(@{ Job = 'ForceUpdate'; Action = 'Skipped'; Reason = "the urgent update check failed: $((("$($_.Exception.Message)") -split "`n")[0]) - the next check decides again" }) }
        }

        # 1-config. 2.1.135 D10 item 4 (DESIGN §15.3): the Config message is posted FIRST of the starts - right after the forced
        # update is decided (0b: a forced update holds every start of this check, review round 1 B L2 / M2) and before the stall
        # check, the sweeps, the other requests and the schedules - so the Config job's cold start runs beside the rest of this
        # check. The same claim, guards and update hold as step 1; step 1 then takes every other request.
        $configSeen = @{}
        try {
            foreach ($q in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RequestId, Job, Mode, RequestedBy FROM eps.JobRequest WHERE Status = 'Pending' ORDER BY RequestedAtUtc" | Where-Object { "$($_.Job)" -ceq 'Config' })) {
                $configSeen["$($q.RequestId)"] = $true; & $takeRequest $q
            }
        } catch { $decisions.Add(@{ Job = 'Config'; Action = 'Skipped'; Reason = "the early configuration dispatch failed: $((("$($_.Exception.Message)") -split "`n")[0]) - step 1 of this check takes the requests" }); $configSeen = @{} }

        # 0. STALL-1 (framework 8.18): a run that keeps going without progress is marked, its execution ends itself, and it
        # is started once more (EPS-Watchdog.ps1). Never fails the tick.
        if (Get-Command Invoke-EpsStallWatch -ErrorAction SilentlyContinue) {
            try { foreach ($d in @(Invoke-EpsStallWatch -ConnectionString $ConnectionString -NowUtc $NowUtc -Start $start -Blocked $blocked)) { $decisions.Add($d); if ($d.Action -eq 'Restarted') { $startedNow[$d.Job] = $true } } }
            catch { $decisions.Add(@{ Job = 'StallWatch'; Action = 'Skipped'; Reason = "the stall check failed: $($_.Exception.Message)" }) }
        }
        # SECAUDIT-1a 4c (2.1.89): the engine check is one of the independent sweepers of the Support app's just-in-time
        # database admin - an expired grant marker is revoked here too, never only by the support job (Invardia 2026-12-05: the SQL audit leaves nothing out, so this sweep is audited). Never fails the tick.
        $jit = Invoke-EpsSupportJitSweep -ConnectionString $ConnectionString -Source 'tick'
        if ($jit.Decision) { $decisions.Add($jit.Decision) }
        # WORKER-UPD-2 (2.1.1): the install's version for the hybrid worker's update = the version this tick runs on
        if (Get-Command Sync-EpsUpdateHeadVersion -ErrorAction SilentlyContinue) {
            try { $vfh = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'; if (Test-Path -LiteralPath $vfh) { [void](Sync-EpsUpdateHeadVersion -ConnectionString $ConnectionString -Version (Get-Content -LiteralPath $vfh -Raw).Trim()) } } catch { }
        }

        # 1. requests first: an admin is waiting for them
        # (2.1.135 D10: the body is $takeRequest above; a Config request step 1-config already handled is not handled twice)
        foreach ($q in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RequestId, Job, Mode, RequestedBy FROM eps.JobRequest WHERE Status = 'Pending' ORDER BY RequestedAtUtc")) {
            if ($configSeen["$($q.RequestId)"]) { continue }
            & $takeRequest $q
        }
        # 2. the scheduled jobs
        # (2.1.82 HEARTBEAT-CLOCK-1: the support link's clock = its last SENT heartbeat - read once, a failed read = as before)
        $hbSlot = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'uplink.heartbeat-slot' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { $null }
        # RELEASE-CONTROL pt 3: in release mode (24 h after a release that changed engine code) the support link reports every
        # 15 minutes - its schedule is shortened for that window only (never lengthened); a failed read = the schedule as set
        $uplEvery = try { if (Get-Command Get-EpsHeartbeatEveryMinutes -ErrorAction SilentlyContinue) { Get-EpsHeartbeatEveryMinutes -State (Get-EpsGuardStrictNow -ConnectionString $ConnectionString -NowUtc $NowUtc) -NormalMinutes 60 } else { 60 } } catch { 60 }
        # 2.1.125 HEARTBEAT-FIELDS Telemetry: the ONE last report after a switch-off (Test-EpsUplinkOptOutBeatDue) - read once; a
        # failed read = nothing extra (the link stays off as before)
        $optOutBeat = $null
        if ($byJob['Uplink'] -and -not $startedNow['Uplink']) { $optOutBeat = try { $of = Get-EpsUplinkOptOutBeatFacts -ConnectionString $ConnectionString; Test-EpsUplinkOptOutBeatDue -Value $of.Value -ChangedUtc $of.ChangedUtc -Mark $of.Mark -HeartbeatSlotUtc $of.Slot -NowUtc $NowUtc -LastStartedUtc $byJob['Uplink'].LastStartedUtc } catch { $null } }
        foreach ($r in $rows | Sort-Object Job) {
            if ($startedNow[$r.Job]) { continue }
            if ($r.Job -eq 'Uplink' -and $optOutBeat -and $optOutBeat.Due) { continue }   # started below, once, for the last report
            $due = try { if ($r.Job -eq 'Uplink') { Test-EpsUplinkHeartbeatDue -Schedule (Get-EpsReleaseModeSchedule -Schedule "$($r.Schedule)" -EveryMinutes $uplEvery) -NowUtc $NowUtc -LastStartedUtc $r.LastStartedUtc -HeartbeatSlotUtc $hbSlot }
                # SCHED-1 (2.1.104): every interval job, not only the Targeting ones; a 'Running' row older than 7 days (Azure's
                # replicaTimeout - that execution is gone) never holds the schedule
                elseif (Test-EpsFinishBasedSchedule -Job $r.Job -Schedule "$($r.Schedule)" -DefaultFinishBased ([bool]$finishBased[$r.Job])) { $fe = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $r.Job } -Query "SELECT MAX(EndedAtUtc) AS LastEnded, SUM(CASE WHEN Status = 'Running' AND StartedAtUtc > DATEADD(DAY, -7, SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS Running FROM eps.Run WHERE Job = @j")[0]; Test-EpsFinishJobDue -Schedule $r.Schedule -NowUtc $NowUtc -LastStartedUtc $r.LastStartedUtc -LastEndedUtc $fe.LastEnded -Running ([int]"0$($fe.Running)" -gt 0) -TimeZone $tz }
                else { Test-EpsJobDue -Schedule $r.Schedule -NowUtc $NowUtc -LastStartedUtc $r.LastStartedUtc -TimeZone $tz } } catch { @{ Due = $false; Reason = "schedule error: $($_.Exception.Message)" } }
            if (-not $due.Due) { $decisions.Add(@{ Job = $r.Job; Action = 'NotDue'; Reason = $due.Reason }); continue }
            # UPDATE-1 1.6(g) (2.1.104): the SCHEDULED update run is not stopped by 'Install new versions' (Update.Enabled) off - it
            # runs and only reports what it would do (job-entry -> Invoke-EpsUpdateReportOnly). The job's own on / off and
            # Platform.JobsEnabled still stop it; "update now", roll retry, clean-up and Run now keep the old guard (nothing to report)
            $updOff = $r.Job -eq 'Update' -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Update.Enabled' -Default 'true')".Trim() -ne 'true'
            $why = & $blocked $r.Job $updOff
            if ($why) { $decisions.Add(@{ Job = $r.Job; Action = 'Skipped'; Reason = $why }); continue }
            $decisions.Add((& $start $r.Job $(if ($updOff) { "$($due.Reason) - report only: updates are switched off" } else { $due.Reason }) $false))
        }
        # 2-opt-out. 2.1.125: the support link switched off -> its job starts ONCE for the last report (Telemetry enabled false);
        # only the feature check is skipped - the master switch, the job's own switch and the overlap guard still hold it
        if ($optOutBeat -and $optOutBeat.Due -and -not $startedNow['Uplink']) {
            $whyO = & $blocked 'Uplink' $true
            if ($whyO) { $decisions.Add(@{ Job = 'Uplink'; Action = 'Skipped'; Reason = "$($optOutBeat.Reason) - not started: $whyO" }) }
            else { $dO = & $start 'Uplink' "$($optOutBeat.Reason)" $false; if ($dO.Action -eq 'Started') { $startedNow['Uplink'] = $true }; $decisions.Add($dO) }
        }
        # 2-force. UPDATE-NOW-FORCE-1 (c): the FULL run after a forced update that read back - every scheduled work job started
        # once, through the schedule's own start path and guards (a job switched off stays off), as soon as the tick runs on
        # the new version and no update holds the dispatch. Never fails the tick. Review round 2 R9: "started once" is each
        # job's OWN schedule claim (eps.JobSchedule.LastStartedUtc, compare-and-set in the start path) - a job that started
        # after the mark was written is done; no run-record scan, so a failed write of this check's record never starts it again.
        try {
            $fmk = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'update.force-fullrun' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')"
            # round 10 AH L3: the tick's own give-up of a claimed run that had stopped work ('given-up+fullrun' on the state row, stamped
            # with the give-up's time) is a full-run mark too - on the version this install runs (nothing was installed); the newer
            # of the two marks is used
            $stFr = Get-EpsForceState -ConnectionString $ConnectionString
            if ($stFr.Read -and $stFr.Kind -eq 'final' -and "$($stFr.FinalKind)" -eq 'given-up+fullrun' -and $stFr.LastStartUtc -and "$RunningVersion".Trim()) {
                $frAt = ConvertTo-EpsForceUtcText $stFr.LastStartUtc
                $mAt = [regex]::Match($fmk, '"atUtc"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"')
                if (-not $mAt.Success -or [string]::CompareOrdinal($mAt.Groups[1].Value, $frAt) -lt 0) { $fmk = ([ordered]@{ version = "$RunningVersion"; raisedAt = "$($stFr.RaisedAt)"; atUtc = $frAt } | ConvertTo-Json -Compress) }
            }
            if ($fmk.Trim()) {
                $fp = Get-EpsForceFullRunDecision -Mark $fmk -RunningVersion $RunningVersion -Held $updateHold -NowUtc $NowUtc
                if ($fp.Start) {
                    $fat = [regex]::Match($fmk, '"atUtc"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z"').Groups[1].Value
                    $markAt = [datetime]::SpecifyKind([datetime]::ParseExact($fat, "yyyy-MM-dd'T'HH:mm:ss", [Globalization.CultureInfo]::InvariantCulture), 'Utc')
                    $n = 0; $held = @()
                    foreach ($r in $rows | Sort-Object Job) {
                        if ($r.Job -in $script:EpsForceTick.NotInFullRun -or $startedNow[$r.Job] -or "$($r.Schedule)".Trim().ToLowerInvariant() -eq 'manual') { continue }
                        if ($r.LastStartedUtc -and $r.LastStartedUtc -isnot [DBNull] -and [datetime]::SpecifyKind([datetime]$r.LastStartedUtc, 'Utc') -ge $markAt) { continue }   # started after the update: done
                        if (@($decisions | Where-Object { $_.Job -eq $r.Job -and $_.Action -eq 'Started' }).Count) { $n++; continue }   # started by its schedule in this check
                        $why = & $blocked $r.Job
                        if ($why) { $held += "$($r.Job) ($why)"; continue }
                        $d = & $start $r.Job "$($fp.Reason)" $false
                        if ($d.Action -eq 'Started') { $n++; $startedNow[$r.Job] = $true }
                        $decisions.Add($d)
                    }
                    if ($n -gt 0) {
                        $decisions.Add(@{ Job = 'ForceFullRun'; Action = 'Started'; Reason = "$($fp.Reason): $n job(s) started$(if ($held.Count) { "; not started: $($held -join '; ')" })" })
                        # review round 1 A L1: the support link reports the REAL start now (its heartbeat carries each job's state)
                        if ($byJob['Uplink'] -and -not $startedNow['Uplink'] -and -not @($decisions | Where-Object { $_.Job -eq 'Uplink' -and $_.Action -eq 'Started' }).Count) {
                            $whyU = & $blocked 'Uplink'
                            if (-not $whyU) { $dU = & $start 'Uplink' "report the full run after the urgent update to $($fp.Version)" $false; if ($dU.Action -eq 'Started') { $startedNow['Uplink'] = $true }; $decisions.Add($dU) }
                        }
                    }
                } elseif ($fp.Reason -match 'waits') { $decisions.Add(@{ Job = 'ForceFullRun'; Action = 'NotDue'; Reason = "$($fp.Reason)" }) }
            }
        } catch { $decisions.Add(@{ Job = 'ForceFullRun'; Action = 'Skipped'; Reason = "the full-run check failed: $($_.Exception.Message)" }) }
        # 2a. 2.1.78: the heartbeat right after an update run ends (Test-EpsUplinkAfterUpdate) - the schedule's start path,
        # so the 4-hour schedule counts from this start; never a second one in the same engine check
        $upl = @($rows | Where-Object { $_.Job -eq 'Uplink' })[0]
        # 2.1.79 (2.1.78 reviews A L1 / B L3): not when step 2 already decided the heartbeat in this check - started, blocked
        # (a second Skipped row) or a failed start (a second send) - only a 'NotDue' leaves it to this step
        if ($upl -and -not $startedNow['Uplink'] -and -not @($decisions | Where-Object { $_.Job -eq 'Uplink' -and $_.Action -in 'Started', 'Skipped', 'StartFailed' }).Count) {
            $updEnd = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT TOP (1) EndedAtUtc FROM eps.Run WHERE Job = N'Update' AND Status <> N'Running' AND EndedAtUtc IS NOT NULL ORDER BY EndedAtUtc DESC" } catch { $null }
            $ua = Test-EpsUplinkAfterUpdate -UpdateEndedUtc $(if ($updEnd -is [DBNull]) { $null } else { $updEnd }) -UplinkLastStartedUtc $upl.LastStartedUtc -NowUtc $NowUtc
            if ($ua.Due) {
                $why = & $blocked 'Uplink'
                if ($why) { $decisions.Add(@{ Job = 'Uplink'; Action = 'Skipped'; Reason = $why }) } else { $decisions.Add((& $start 'Uplink' $ua.Reason $false)) }
            }
        }
        # 2b. tag a new / changed user / device within minutes - ON BY DEFAULT since 2.1.102 (owner 2026-12-07: "if 2 new users
        # or 2 new devices were added it should startthe tagging as delta" / "and then have a full run daily"; replaces the
        # 2026-10-31 opt-in - the daily full run stays). The job reads a Graph delta of the rule properties and tags only
        # what changed; a check that finds nothing records no run. Never moves the schedule's LastStartedUtc.
        # 2.1.135 D10 item 4: a WAKE-UP check (a save, a lookup) starts them only when no engine check started them in the last
        # 10 minutes - the timer runs them every 5 minutes; a wake-up check no longer starts two more cold starts beside a save.
        # A failed read = started as before.
        $dirRecent = $false
        if ($Wake) { $dirRecent = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ id = $runId; s = $NowUtc.AddMinutes(-10) } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Tick' AND RunId <> @id AND StartedAtUtc > @s AND SummaryJson LIKE N'%directory changes (RunOnDirectoryChange)%'") -gt 0 } catch { $false } }   # (the check's own clock: a check's StartedAtUtc is its NowUtc)
        foreach ($job in 'UserTagging', 'DeviceTagging') {
            if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "$job.RunOnDirectoryChange" -Default 'true')" -eq 'false') { continue }
            $label = "${job}:directory"
            if ($dirRecent) { $decisions.Add(@{ Job = $label; Action = 'NotDue'; Reason = 'a wake-up check - an engine check started the directory check within the last 10 minutes (the timer runs it)' }); continue }
            if (@($decisions | Where-Object { $_.Job -eq $job -and $_.Action -eq 'Started' }).Count) { $decisions.Add(@{ Job = $label; Action = 'NotDue'; Reason = 'a full run of the job started in this engine check' }); continue }
            $why = & $blocked $job
            if ($why) { $decisions.Add(@{ Job = $label; Action = 'Skipped'; Reason = $why }); continue }
            $res = & $Starter $byJob[$job].AcaJobName @{ EPS_TAG_TRIGGER = 'directory' }
            $decisions.Add(@{ Job = $label; Action = $(if ($res.Ok) { 'Started' } else { 'StartFailed' }); Reason = $(if ($res.Ok) { 'directory changes (RunOnDirectoryChange)' } else { $res.Reason }); Execution = $res.Execution })
        }
        # 2c. SCALE-OUT-1 (DESIGN 20.10, off in the product): the check for changes runs inside the directory checks above. Neither was started (tagging off, held,
        # its full run going): the membership job is started for it - it may run beside the sync and the full runs (a lease, one check at a time)
        if (-not $dirRecent -and -not @($decisions | Where-Object { $_.Job -like '*:directory' -and $_.Action -eq 'Started' }).Count -and $byJob['TargetingMembership'] -and
            ((Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Membership') -or (Test-EpsScaleOut -ConnectionString $ConnectionString -Job 'Registration'))) {
            $why = if (@($decisions | Where-Object { $_.Job -eq 'TargetingMembership' -and $_.Action -eq 'Started' }).Count) { 'its full run was started in this check' } else { & $blocked 'TargetingMembership' $false $true }
            if (-not $why -and [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT APPLOCK_TEST('public', 'eps:tgt-change-check', 'Exclusive', 'Session')") -ne 1) { $why = 'the check before is still at work' }
            if ($why) { $decisions.Add(@{ Job = 'TargetingMembership:changes'; Action = 'Skipped'; Reason = $why }) }
            else {
                $res = & $Starter $byJob['TargetingMembership'].AcaJobName @{ EPS_TGT_TRIGGER = 'changes' }
                $decisions.Add(@{ Job = 'TargetingMembership:changes'; Action = $(if ($res.Ok) { 'Started' } else { 'StartFailed' }); Reason = $(if ($res.Ok) { 'the check for changes: no tagging check could carry it' } else { $res.Reason }); Execution = $res.Execution })
            }
        }
        # 3. the CA Policy Analyzer's monitors: each its own schedule and its own execution (owner 2026-10-30: several, in
        # parallel, each with its own parameters); a monitor whose previous run is still running waits (guard per monitor)
        foreach ($mon in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, Schedule, Enabled, LastStartedUtc FROM eps.CaMonitor WHERE Enabled = 1 ORDER BY Name')) {
            $label = "CAPolicyAnalyzer:$($mon.Name)"
            $due = try { Test-EpsJobDue -Schedule $mon.Schedule -NowUtc $NowUtc -LastStartedUtc $mon.LastStartedUtc -TimeZone $tz } catch { @{ Due = $false; Reason = "schedule error: $($_.Exception.Message)" } }
            if (-not $due.Due) { $decisions.Add(@{ Job = $label; Action = 'NotDue'; Reason = $due.Reason }); continue }
            $why = & $blocked 'CAPolicyAnalyzer'
            if (-not $why) {
                $scope = ([ordered]@{ monitor = [string]$mon.Name; request = $null } | ConvertTo-Json -Compress)   # the same text the job writes (job-entry)
                if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $scope } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = 'CAPolicyAnalyzer' AND Status = 'Running' AND Scope = @s")) { $why = 'its previous run is still running (overlap guard per monitor)' }
            }
            if ($why) { $decisions.Add(@{ Job = $label; Action = 'Skipped'; Reason = $why }); continue }
            $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $mon.Name; now = $NowUtc; old = $mon.LastStartedUtc } `
                -Query 'UPDATE eps.CaMonitor SET LastStartedUtc = @now WHERE Name = @n AND ((LastStartedUtc IS NULL AND @old IS NULL) OR LastStartedUtc = @old)'
            if ($won -ne 1) { $decisions.Add(@{ Job = $label; Action = 'Skipped'; Reason = 'another engine check claimed it' }); continue }
            $d = & $start 'CAPolicyAnalyzer' "monitor $($mon.Name): $($due.Reason)" $false @{ EPS_CA_MONITOR = [string]$mon.Name }
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $mon.Name; s = "$($d.Action): $($d.Reason)"; old = $mon.LastStartedUtc; ok = ($d.Action -eq 'Started') } `
                -Query 'UPDATE eps.CaMonitor SET LastStartResult = @s, LastStartedUtc = CASE WHEN @ok = 1 THEN LastStartedUtc ELSE @old END WHERE Name = @n' | Out-Null
            $d.Job = $label; $decisions.Add($d)
        }
        # 3b. CA-DAILY-ANALYSIS-1 (2.1.138, owner decision 32416eb5): every policy that is On or Report-only, analyzed once a day - one
        # run, no mail. Its runs' own rows say whether it ran today (no state row); a failed read = the next check decides.
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'CAPolicyAnalyzer.Daily.Enabled' -Default 'true')" -eq 'true') {
            $label = 'CAPolicyAnalyzer:daily'
            $due = try { Get-EpsCaDailyDue -NowUtc $NowUtc -TimeZone $tz -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $script:EpsCaDaily.Scope; f = $NowUtc.AddDays(-2) } -Query "SELECT TOP (10) Status, StartedAtUtc, EndedAtUtc FROM eps.Run WHERE Job = 'CAPolicyAnalyzer' AND Scope = @s AND StartedAtUtc > @f ORDER BY StartedAtUtc DESC") }
                   catch { @{ Due = $false; Reason = "its runs could not be read: $($_.Exception.Message)" } }
            if (-not $due.Due) { $decisions.Add(@{ Job = $label; Action = 'NotDue'; Reason = $due.Reason }) }
            else {
                $why = & $blocked 'CAPolicyAnalyzer'
                if ($why) { $decisions.Add(@{ Job = $label; Action = 'Skipped'; Reason = $why }) }
                else { $d = & $start 'CAPolicyAnalyzer' "the daily analysis: $($due.Reason)" $false @{ EPS_CA_DAILY = '1' }; $d.Job = $label; $decisions.Add($d) }
            }
        }
        # 3c. SIGNIN-WATCH-1 (DESIGN 24.9): "Watch sign-ins" every 5 minutes - an execution of the analyzer job (its switch decides),
        # read only what is new. Its runs' own rows say when it last started; a failed read = the next check decides.
        if (Get-Command Get-EpsSignInWatchDue -ErrorAction SilentlyContinue) {
            $label = 'CAPolicyAnalyzer:watch'
            $due = try { Get-EpsSignInWatchDue -NowUtc $NowUtc -Rows @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $script:EpsSiw.Scope; f = $NowUtc.AddHours(-2) } -Query "SELECT TOP (5) Status, StartedAtUtc FROM eps.Run WHERE Job = N'SignInWatch' AND StartedAtUtc > @f ORDER BY StartedAtUtc DESC") }
                   catch { @{ Due = $false; Reason = "its runs could not be read: $($_.Exception.Message)" } }
            if (-not $due.Due) { $decisions.Add(@{ Job = $label; Action = 'NotDue'; Reason = $due.Reason }) }
            else {
                $why = & $blocked 'CAPolicyAnalyzer'
                if ($why) { $decisions.Add(@{ Job = $label; Action = 'Skipped'; Reason = $why }) }
                else { $d = & $start 'CAPolicyAnalyzer' "Watch sign-ins: $($due.Reason)" $false @{ EPS_SIGNIN_WATCH = '1' }; $d.Job = $label; $decisions.Add($d) }
            }
        }
        # 4. UPD-03 (2.0.97, framework §8.18 "update now"): every 15 minutes Invardia is asked whether this install should
        # update NOW; yes = the update job starts at once (its own queue message, as the nightly start), ONCE per version -
        # an earlier tick's record of it (UpdateNow, "update now for <version>:") is the guard. Off when the update job is off or held
        # back by the usual reasons - EXCEPT an image-only security release (2.1.92 SEC-AUTO-UPDATE-1: no switch holds it); never
        # fails the tick.
        if (-not (@($decisions | Where-Object { $_.Job -eq 'Update' -and $_.Action -eq 'Started' }).Count) -and $expediteOn) {
            # 2.1.118: a check that ran but could not ask (no update-head-check, no install key, no licence, ...) says why in the
            # run record - only the 15-minute window itself stays silent
            if ($un -and -not $un.Checked -and "$($un.Reason)".Trim() -and "$($un.Reason)" -notmatch '^not due') { $decisions.Add(@{ Job = 'UpdateNow'; Action = 'NotDue'; Reason = "update now could not be asked: $($un.Reason)" }) }
            if ($un -and $un.Checked -and -not $forceStarted) {
                if (-not $un.Start) { $decisions.Add(@{ Job = 'UpdateNow'; Action = 'NotDue'; Reason = "$($un.Reason)" }) }
                else {
                    $why = & $blocked 'Update' $laneNow
                    # ~~SEC-PATCH-PIPELINE-1 G3/G5 + 2.1.92 SEC-AUTO-UPDATE-1: an IMAGE-ONLY head started the update job's SHORT mode
                    # (EPS_UPDATE_MODE=ImageOnly), past the switches~~ DROPPED 2.1.141 (SHARED-METHOD-1 v2, re-walk 2026-12-14 point 1):
                    # the shared image-update job swaps images on its own 15-minute check; update now starts the normal update only
                    # 2.1.136 UPDATE-NOW-SIGNAL-1: a plain (no force) environment signal only waits for the run to end - started at the
                    # first check where no work run is running; nothing is cancelled (only a force does that)
                    if (-not $why -and $un.PlainSignal) { $busyN = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query (Get-EpsPlainSignalBusySql)) } catch { 1 }; if ($busyN -gt 0) { $why = "$busyN run(s) running now - the plain update signal waits for them to end" } }
                    if ($why) { $decisions.Add(@{ Job = 'UpdateNow'; Action = 'Skipped'; Reason = "$why ($($un.Version): update now waits)" }) }
                    else {
                        # 2.1.139 UPDATE-NOW (Invardia 2026-12-15: every use in the audit trail): the update job writes the row (update.now, the
                        # same name as PIM) - the engine check holds no audit right
                        $unEnv = @{ EPS_UPDATE_NOW = "$($un.Version)" }
                        $d = & $start 'Update' "update now for $($un.Version): $($un.Reason)" $false $unEnv
                        $d.Job = 'UpdateNow'
                        if ($d.Action -eq 'Started') { $d.Reason = "update now for $($un.Version): $($un.Reason)" }
                        $decisions.Add($d)
                    }
                }
            }
        }
        # 5. ROLL-RETRY-1 (2.1.3, framework §3.6): an update that gave up because jobs were running is started again by the
        # tick, at most once an hour, until an update run installs or says up to date (Get-EpsRollRetryDecision); never fails the tick
        if (-not (@($decisions | Where-Object { $_.Job -in 'Update', 'UpdateNow', 'ForceUpdate' -and $_.Action -eq 'Started' }).Count) -and $byJob['Update'] -and (Get-Command Get-EpsRollRetryDecision -ErrorAction SilentlyContinue)) {
            try {
                $ur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (30) Status, HeldReason, StartedAtUtc, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND ISNULL(HeldReason, N'') NOT LIKE N'%converge run on ring %' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY StartedAtUtc DESC")
                $rr = Get-EpsRollRetryDecision -Runs $ur -NowUtc $NowUtc
                if ($rr.Start) {
                    # 2.1.158: a security release that waited while 'Install new versions' is off is tried again as any other (the run checks the lane again)
                    $why = & $blocked 'Update' ([bool](-not $updatesOn -and $script:EpsSecurityLaneLive -and $script:EpsLaneOffMark -and "$($ur[0].HeldReason)".Contains($script:EpsLaneOffMark)))
                    if ($why) { $decisions.Add(@{ Job = 'RollRetry'; Action = 'Skipped'; Reason = "$why (the held update waits)" }) }
                    else { $d = & $start 'Update' "roll retry: $($rr.Reason)" $false; $d.Job = 'RollRetry'; $decisions.Add($d) }
                } elseif ("$($rr.Reason)" -match 'next one from|repeat failure') { $decisions.Add(@{ Job = 'RollRetry'; Action = 'NotDue'; Reason = "$($rr.Reason)" }) }
            } catch { $decisions.Add(@{ Job = 'RollRetry'; Action = 'Skipped'; Reason = "the roll retry check failed: $($_.Exception.Message)" }) }
        }
        # SEC-LANE-1 (owner via Invardia 2026-11-14: "when swap works we remove old"): an image-only swap waits for a job to
        # SUCCEED on the new image; once one did, the update job is started to remove the previous images (Get-EpsPruneProofDecision)
        if (-not (@($decisions | Where-Object { $_.Job -in 'Update', 'UpdateNow', 'ForceUpdate', 'RollRetry' -and $_.Action -eq 'Started' }).Count) -and $byJob['Update'] -and (Get-Command Get-EpsPruneProofDecision -ErrorAction SilentlyContinue)) {
            try {
                $pend = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'update.prune-pending'")"
                if ($pend.Trim()) {
                    $sw = Get-EpsPruneSwappedUtc -Pending $pend
                    $proof = if ($sw) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $sw } -Query $script:EpsPruneProofSql) } else { 0 }
                    $oldRun = if ($sw) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $sw } -Query $script:EpsPruneOldRunningSql) } else { 0 }
                    # at most one start per 30 minutes (a clean-up that cannot finish never loops the tick)
                    $updBusy = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND (Status = N'Running' OR StartedAtUtc > DATEADD(MINUTE, -30, SYSUTCDATETIME()))") -gt 0
                    # a stale / expired mark is cleared by the update job's own check (the tick's identity only reads eps.Setting):
                    # started once for it, then the 30-minute guard holds
                    # the version check is the update job's own (it knows what it runs); the tick starts it for an unreadable or expired mark
                    $pd = Get-EpsPruneProofDecision -Pending $pend -ProofRuns $proof -UpdateRunning $updBusy -OldRunning $oldRun
                    if ($pd.Stale -and -not $updBusy) { $pd = @{ Start = $true; Reason = "clear the waiting mark: $($pd.Reason)" } }
                    if ($pd.Start) {
                        $why = & $blocked 'Update'
                        if ($why) { $decisions.Add(@{ Job = 'ImageCleanup'; Action = 'Skipped'; Reason = "$why" }) }
                        else { $d = & $start 'Update' "image clean-up: $($pd.Reason)" $false; $d.Job = 'ImageCleanup'; $decisions.Add($d) }
                    }
                }
            } catch { $decisions.Add(@{ Job = 'ImageCleanup'; Action = 'Skipped'; Reason = "the image clean-up check failed: $($_.Exception.Message)" }) }
        }
        # 2.1.127 CONVERGE-ON-NEW-VERSION (agreed with Invardia 2026-12-13): the per-cycle converges (the support query state,
        # JOBS-CONVERGE-1, the database setup definition, the image-update job, ...) run only on an update run that installs
        # nothing - the daily one; at a fast release pace that run did not come for 72 h. So the tick starts ONE update run in
        # Converge mode (EPS_UPDATE_MODE=Converge: installs nothing, even when a newer version is available) once per newly
        # installed version: an update run that installed the version this check runs, and no earlier engine check's record of
        # a Converge start for it ("converge for <version>:", this run record's own decision = the once-per-version guard). Never
        # beside another update run (the overlap guard, and the job's own direct-start row guard), never in a check that started
        # the update job already. Never fails the tick.
        if (-not (@($decisions | Where-Object { $_.Job -in 'Update', 'UpdateNow', 'ForceUpdate', 'RollRetry', 'ImageCleanup', 'ForceFullRun' -and $_.Action -eq 'Started' }).Count) -and -not $forceStarted -and $byJob['Update'] -and "$RunningVersion".Trim()) {
            try {
                $cv = "$RunningVersion".Trim() -replace '[\[\]%_]', ''
                # (review A LOW: the install run's end bounds the later reads; the tick's own records are read only once one exists)
                $cvAt = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = "%updated % -> $cv on ring %" } -Query "SELECT TOP (1) EndedAtUtc FROM eps.Run WHERE Job = N'Update' AND Status = N'Succeeded' AND EndedAtUtc IS NOT NULL AND HeldReason LIKE @p ORDER BY EndedAtUtc DESC"
                $cvInstalled = [bool]($cvAt -and $cvAt -isnot [DBNull])
                $cvStarted = 0; $cvUpdRunning = $false; $cvRollHeld = $false
                if ($cvInstalled) {
                    $cvStarted = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = ('%"Reason":"' + (Get-EpsConvergeReasonPrefix -Version $cv) + '%'); e = $cvAt } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Tick' AND StartedAtUtc > @e AND SummaryJson LIKE @p")
                    $cvUpdRunning = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND EndedAtUtc IS NULL AND StartedAtUtc > DATEADD(HOUR, -$([int]$script:EpsUpdateGuardHours), SYSUTCDATETIME())") -gt 0
                    # review A HIGH (b): never while a roll is HELD - the newest finished normal update run (not a Converge one) gave up
                    # waiting, stopped in the roll or read a stale release: ROLL-RETRY-1 tries it again first
                    $cvLast = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ e = $cvAt } -Query "SELECT TOP (1) HeldReason FROM eps.Run WHERE Job = N'Update' AND Status <> N'Running' AND EndedAtUtc IS NOT NULL AND StartedAtUtc > @e AND ISNULL(HeldReason, N'') NOT LIKE N'%converge run on ring %' ORDER BY StartedAtUtc DESC")[0]
                    $cvRollHeld = [bool]($cvLast -and (Test-EpsRollHeldReason -HeldReason "$($cvLast.HeldReason)"))
                }
                $cd = Get-EpsConvergeStartDecision -RunningVersion $cv -Installed $cvInstalled -AlreadyStarted ($cvStarted -gt 0) -UpdateRunning $cvUpdRunning -RollHeld $cvRollHeld
                if ($cd.Start) {
                    # 2.1.158: a version the signed lane brought in while 'Install new versions' is off gets its one Converge run too
                    $cvLane = $false
                    if (-not $updatesOn -and $script:EpsSecurityLaneLive -and $script:EpsLaneOffMark) { $cvLane = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = "%updated % -> $cv on ring %" } -Query "SELECT TOP (1) HeldReason FROM eps.Run WHERE Job = N'Update' AND Status = N'Succeeded' AND EndedAtUtc IS NOT NULL AND HeldReason LIKE @p ORDER BY EndedAtUtc DESC")".Contains($script:EpsLaneOffMark) }
                    $why = & $blocked 'Update' $cvLane
                    if ($why) { $decisions.Add(@{ Job = 'Converge'; Action = 'Skipped'; Reason = "$why (the converge run for $cv waits)" }) }
                    else { $d = & $start 'Update' $cd.Reason $false @{ EPS_UPDATE_MODE = 'Converge' }; $d.Job = 'Converge'; $d.Mode = 'Converge'; $decisions.Add($d) }
                } elseif ($cd.Say) { $decisions.Add(@{ Job = 'Converge'; Action = 'NotDue'; Reason = "$($cd.Reason)" }) }
            } catch { $decisions.Add(@{ Job = 'Converge'; Action = 'Skipped'; Reason = "the converge check failed: $((("$($_.Exception.Message)") -split "`n")[0])" }) }
        }
        # SECIMG-1 (2.1.74, agreed with Invardia 2026-11-26): an image-only update marks eps.Setting 'update.secimg-refresh';
        # the support link then reads this install's security image releases from Invardia ONCE (it holds the install key -
        # this check does not read it) and clears the mark. The update starts the link itself; this is the fallback when
        # that run came before the mark: the link's own queue, WITHOUT moving its 4-hour schedule, never while it runs, at
        # most once per 30 minutes (Get-EpsSecImgRefreshDecision). Never fails the check.
        if ($byJob['Uplink'] -and -not $startedNow['Uplink'] -and -not (@($decisions | Where-Object { $_.Job -eq 'Uplink' -and $_.Action -eq 'Started' }).Count)) {
            try {
                $sim = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'update.secimg-refresh'")".Trim()
                if ($sim) {
                    $simAt = try { [datetime]::Parse($sim, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null }
                    $since = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ m = $(if ($simAt) { $simAt } else { $NowUtc.AddMinutes(-30) }) } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Uplink' AND StartedAtUtc >= @m AND StartedAtUtc > DATEADD(MINUTE, -30, SYSUTCDATETIME())")
                    $sd = Get-EpsSecImgRefreshDecision -Mark $sim -StartedSince $since -NowUtc $NowUtc
                    if ($sd.Start) {
                        $why = & $blocked 'Uplink'
                        if ($why) { $decisions.Add(@{ Job = 'SecurityImages'; Action = 'Skipped'; Reason = "$why" }) }
                        else { $res = & $Starter $byJob['Uplink'].AcaJobName; $decisions.Add(@{ Job = 'SecurityImages'; Action = $(if ($res.Ok) { 'Started' } else { 'StartFailed' }); Reason = $(if ($res.Ok) { $sd.Reason } else { $res.Reason }); Execution = $res.Execution }) }
                    } else { $decisions.Add(@{ Job = 'SecurityImages'; Action = 'NotDue'; Reason = $sd.Reason }) }
                }
            } catch { $decisions.Add(@{ Job = 'SecurityImages'; Action = 'Skipped'; Reason = "the security image check failed: $($_.Exception.Message)" }) }
        }
        # 2.1.108 TICK-QUEUE-RETRY-1: a queue post that timed out or got a 5xx is retried by the next tick -
        # a warning ('queue retry:' in the run's text, platform-timeout at Invardia), the tick Succeeded; only the SAME queue
        # post failing on 3 ticks in a row is a failed start (PartlyFailed, the queue named)
        $retry = @()
        if (@($decisions | Where-Object { $_.Action -eq 'StartFailed' -and (Test-EpsTransientQueueFailure "$($_.Reason)") }).Count) {
            $prev = @(try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $runId } -Query "SELECT TOP (2) SummaryJson FROM eps.Run WHERE Job = N'Tick' AND RunId <> @id AND EndedAtUtc IS NOT NULL ORDER BY StartedAtUtc DESC") | ForEach-Object { "$($_.SummaryJson)" } } catch { })
            foreach ($d in @($decisions | Where-Object { $_.Action -eq 'StartFailed' -and (Test-EpsTransientQueueFailure "$($_.Reason)") })) {
                $n = Get-EpsTickQueueStreak -PreviousSummaries $prev -Job "$($d.Job)"
                if ($n -lt 2) { $d.Action = 'StartRetry'; $d.Reason = "$($d.Reason) - retried by the next engine check ($($n + 1) of 3)"; $retry += $d }
                else { $d.Reason = "$($d.Reason) - the queue post failed on 3 engine checks in a row" }
            }
        }
        $failed = @($decisions | Where-Object { $_.Action -eq 'StartFailed' }).Count
        $status = if ($failed) { 'PartlyFailed' } else { 'Succeeded' }
        # (Invardia 2026-11-07): the failed starts in words ("<job>: <reason>; ...") - the run record's
        # ErrorText, and its class (only queue-start timeouts = queue-start-timeout, a transient the next tick heals)
        $why = @($decisions | Where-Object { $_.Action -eq 'StartFailed' } | ForEach-Object { "$($_.Job): $($_.Reason)" }) -join '; '
        if (-not $why -and $retry.Count) { $why = 'queue retry: ' + (@($retry | ForEach-Object { "$($_.Job): $($_.Reason)" }) -join '; ') }
        if ($why.Length -gt 1000) { $why = $why.Substring(0, 1000) }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; s = $status; j = ($decisions | ConvertTo-Json -Compress -Depth 4); n = @($decisions | Where-Object { $_.Action -eq 'Started' }).Count; f = $failed; h = $(if ($why) { $why } else { $null }) } `
            -Query 'UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = @s, SummaryJson = @j, Applied = @n, Failed = @f, HeldReason = @h WHERE RunId = @id' | Out-Null
        [pscustomobject]@{ RunId = $runId; Status = $status; Decisions = @($decisions) }
    } catch {
        $e = "$($_.Exception.Message)"
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; e = $e } -Query "UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = 'Failed', HeldReason = @e WHERE RunId = @id" | Out-Null
        throw
    }
}
