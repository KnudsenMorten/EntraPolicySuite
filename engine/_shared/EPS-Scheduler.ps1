# EntraPolicySuite -- the scheduler: the tick job (Container Apps Job, every 5 min) works out which recurring job is due
# and STARTS that job's own Container Apps Job (DESIGN §2, §4). The tick runs no job itself, so a long user tagging run
# never delays the tamper monitor.
#
#   converge the schedule rows -> requests ("Run now", previews, approved re-runs) -> due scheduled jobs
#   each start: enabled? implemented? not still running (overlap guard)? -> claim atomically -> ARM start
#
# Every tick is an eps.Run (Job = 'Tick') with its decisions, so "why did my job not run at 01:00?" has an answer.
# Dot-source EPS-SqlStore.ps1 and EPS-Graph.ps1 (Get-EpsToken, $script:EpsHttp) first.

Set-StrictMode -Off
$script:EpsAcaApi = '2024-03-01'   # pinned, as PIM: a floating api-version turns a platform change into a broken tick

function Get-EpsDefaultJobSchedule {
    # DESIGN §4: today's VisualCron jobs, de-duplicated. Implemented = this release has the job's code; the tick never
    # starts a job that is not (it says so in its run record).
    # JOB-RUN-LIMIT (framework 12.24, owner 2026-10-15: "job limit must be ... 7 days ... we can not limit cap session
    # runtime"; large tenants run long): EVERY job's replicaTimeout is Azure's maximum, 604,800 s (7 days) - no product-
    # chosen run-time cap (2.1.89 dropped lane A's per-job limits). A HANG is caught by the product: the watchdog's
    # no-progress rule (60 min, EPS-Watchdog.ps1; the jobs without a run row end themselves) + STALE-RUN-1. The install
    # writes it; every update raises an existing job to it (Get-EpsJobTimeoutPatch).
    @(
        [pscustomobject]@{ Job = 'UserTagging';    Schedule = 'daily 01:00'; AcaJobName = 'caj-eps-usertag';   Implemented = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'DeviceTagging';  Schedule = 'daily 01:30'; AcaJobName = 'caj-eps-devicetag'; Implemented = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'IdentityReport'; Schedule = 'daily 02:00'; AcaJobName = 'caj-eps-idreport';  Implemented = $true; TimeoutSeconds = 604800 }
        # the per-user sign-in methods, cached per user and re-read on change (SecurityInsight's design; owner 2026-11-09
        # "Both, as SI" / "remember to do the cachin"): 8 minutes per run at most, the next run carries on (EPS-SignInMethods)
        # FAST-START (owner 2026-11-09: "why is it not starting automatically if not running" -> "Web may send a wake-up" /
        # "just make it like fx pim does it with delta"): the web app puts a message on eps-wake right after it writes a
        # request; this job then runs ONE normal engine check (Invoke-EpsTick, the same claims and guards) - the work starts
        # within seconds instead of at the next 5-minute check. The web identity may only SEND to this one queue.
        [pscustomobject]@{ Job = 'Wake';           Schedule = 'manual';      AcaJobName = 'caj-eps-wake';      Implemented = $true; AlwaysOn = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'SignInMethods';  Schedule = 'every 15m';   AcaJobName = 'caj-eps-signinmethods'; Implemented = $true; TimeoutSeconds = 604800 }
        [pscustomobject]@{ Job = 'NamedLocations'; Schedule = 'daily 06:00'; AcaJobName = 'caj-eps-namedloc';  Implemented = $true; TimeoutSeconds = 604800 }   # V1-PARITY P8 (2.0.82): v1's service-tag job
        [pscustomobject]@{ Job = 'TamperMonitor';  Schedule = 'every 15m';   AcaJobName = 'caj-eps-tamper';    Implemented = $true; TimeoutSeconds = 604800 }   # UPD-STUCK-RUN: a 30-s job, never 7 days
        [pscustomobject]@{ Job = 'PolicyDeploy';   Schedule = 'manual';      AcaJobName = 'caj-eps-policy';    Implemented = $false; TimeoutSeconds = 604800 }
        # the CA Policy Analyzer (DESIGN §5.7): manual - its MONITORS have their own schedules (eps.CaMonitor); Parallel =
        # several executions side by side, one per request / monitor (owner 2026-10-30), the overlap guard per monitor
        [pscustomobject]@{ Job = 'CAPolicyAnalyzer'; Schedule = 'manual';    AcaJobName = 'caj-eps-caanalyzer'; Implemented = $true; Parallel = $true; TimeoutSeconds = 604800 }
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
        # graph"): Graph v1.0's $metadata + the tenant's lists -> the Edit form's options (EPS-CaOptions.ps1); reads only
        [pscustomobject]@{ Job = 'CaOptions';      Schedule = 'monthly 1 04:00'; AcaJobName = 'caj-eps-caoptions'; Implemented = $true; EnabledDefault = $true; TimeoutSeconds = 604800 }
    )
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
            # 30 s of slack: a tick that fires a few seconds early must not push an every-15m job to 20 minutes
            if (-not $last -or ($now - $last).TotalSeconds -ge ($p.Every * 60 - 30)) { return @{ Due = $true; Reason = "every $($p.Every)m"; OccurrenceUtc = $now } }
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
    if ($since -lt ($p.Every * 60 - 30)) { return @{ Due = $false; Reason = "every $($p.Every)m from the last heartbeat sent ($($slot.ToString('yyyy-MM-dd HH:mm'))Z): $([math]::Round($since / 60)) min ago" } }
    # 2.1.89 (hourly heartbeat): the gap is never longer than the schedule allows - 'every 1h' waits at most 50 min after the
    # link's last start (a 60-min gap would push every hourly heartbeat to the 65th minute)
    $gap = [math]::Min($MinGapMinutes, [math]::Max(5, $p.Every - 10))
    if ($LastStartedUtc -and $LastStartedUtc -isnot [DBNull]) {
        $ls = [datetime]::SpecifyKind([datetime]$LastStartedUtc, 'Utc')
        if (($now - $ls).TotalMinutes -lt $gap) { return @{ Due = $false; Reason = "the heartbeat is due (last sent $($slot.ToString('yyyy-MM-dd HH:mm'))Z) - the link started $([math]::Round(($now - $ls).TotalMinutes)) min ago, tried again after $gap min" } }
    }
    @{ Due = $true; Reason = "every $($p.Every)m from the last heartbeat sent ($($slot.ToString('yyyy-MM-dd HH:mm'))Z)"; OccurrenceUtc = $now }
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

function Get-EpsNextRunUtc {
    # ADMIN-WALK (2026-11-05): when the schedule starts the job next (the Jobs page's Next run). $null = manual / off / a
    # schedule it cannot read. An every-N job: the last start + N (now when it never ran or is overdue).
    param([string]$Schedule, [Parameter(Mandatory)][datetime]$NowUtc, $LastStartedUtc, [string]$TimeZone = 'UTC')
    $p = try { ConvertFrom-EpsSchedule $Schedule } catch { return $null }
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    if ($p.Kind -eq 'manual') { return $null }
    if ($p.Kind -eq 'every') {
        if (-not $LastStartedUtc -or $LastStartedUtc -is [DBNull]) { return $now }
        $n = ([datetime]::SpecifyKind([datetime]$LastStartedUtc, 'Utc')).AddMinutes($p.Every); if ($n -lt $now) { return $now }; return $n
    }
    $tz = try { [TimeZoneInfo]::FindSystemTimeZoneById($TimeZone) } catch { [TimeZoneInfo]::Utc }
    $local = [TimeZoneInfo]::ConvertTimeFromUtc($now, $tz)
    $occ = [datetime]::new($local.Year, $local.Month, $local.Day, $p.Hour, $p.Minute, 0, [DateTimeKind]::Unspecified)
    if ($p.Kind -eq 'weekly') { while ($occ.DayOfWeek -ne $p.Day -or $occ -le $local) { $occ = $occ.AddDays(1) } }
    elseif ($p.Kind -eq 'monthly') { $occ = [datetime]::new($local.Year, $local.Month, $p.Day, $p.Hour, $p.Minute, 0, [DateTimeKind]::Unspecified); if ($occ -le $local) { $occ = $occ.AddMonths(1) } }
    elseif ($occ -le $local) { $occ = $occ.AddDays(1) }
    [TimeZoneInfo]::ConvertTimeToUtc($occ, $tz)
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
    param([Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][string]$AcaJobName, [int]$MaxAgeMinutes = 0, [Nullable[datetime]]$NowUtc = $null)
    $q = Get-EpsJobQueueName $AcaJobName
    $base = "https://$StorageAccount.queue.core.windows.net/$q/messages"
    $h = @{ Authorization = "Bearer $(Get-EpsToken -Resource 'https://storage.azure.com/')"; 'x-ms-version' = '2021-08-06' }
    $r = & $script:EpsHttp 'GET' "$base`?numofmessages=1&visibilitytimeout=300" $h $null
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
    }
    # SEC-PATCH-PIPELINE-1 G3/G5: the update job's short image-only mode - only on the update job's own queue, one value.
    # Safe to ask for: the short mode still verifies the signed release, its image-only name and the package's marker.
    if ($AcaJobName -eq 'caj-eps-update') {
        $allowed['EPS_UPDATE_MODE'] = '^(ImageOnly|Force)$'
        # UPDATE-NOW-FORCE-1 (2.1.81): the forced update's version + raisedAt - only plain shapes; the job reads Invardia's
        # signal itself and acts only when it still orders exactly this (a message alone never cancels a run)
        $allowed['EPS_FORCE_VERSION'] = '^\d{1,4}\.\d{1,4}\.\d{1,6}(\.\d{1,6})?$'
        $allowed['EPS_FORCE_RAISED_AT'] = '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?Z$'
    }
    $out = @{}
    $m = try { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($txt)) | ConvertFrom-Json -AsHashtable } catch { $null }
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
    <# PURE. THE one rule (framework SECAUDIT-1a 2b, Invardia's ruling confirmed 2026-12-04): which consent level gives the
       Support app admin DURING an open support session - troubleshoot and setup (troubleshoot = admin during an open session,
       like setup); read and none never. Used by the support job's plan (EPS-SupportAccess.ps1) AND the heartbeat's session
       check (Test-EpsSupportWithinConsent, EPS-Uplink.ps1), so the two can never differ. #>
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

function Get-EpsSetting {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, $Default)
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $Name } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
    if ($null -eq $v -or "$v" -eq '') { $Default } else { $v }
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

function Get-EpsImageOnlyGate {
    <#
      PURE. 2.1.92 SEC-AUTO-UPDATE-1 (Invardia code audit 2026-12-05; SEC-LANE-1 G5, IMAGE-30MIN-1 point 3): what
      holds an IMAGE-ONLY security update the 15-minute check found. -Why: the update job's usual guard ($blocked 'Update').
      Only two things hold it: an install that cannot run the update job ('no schedule row' / 'not in this release') and an
      image-only swap that runs now (-SwapRunning { } -> count; a failed read counts as running). The master switch
      (Platform.JobsEnabled), the update job's own switch and Update.Enabled NEVER hold it - their words come back as OffNote so
      the start says what it ran over. A running NORMAL update never holds it (G3). -> @{ Why; OffNote }
    #>
    param([AllowNull()][AllowEmptyString()][string]$Why, [scriptblock]$SwapRunning)
    if ("$Why" -match 'no schedule row|not in this release') { return @{ Why = "$Why"; OffNote = '' } }
    $off = if ("$Why".Trim() -and "$Why" -notmatch 'overlap guard|update hold') { "$Why".Trim() } else { '' }
    $busy = if ($SwapRunning) { try { [int](& $SwapRunning) } catch { 1 } } else { 0 }
    @{ Why = $(if ($busy -gt 0) { 'an image-only swap runs now' } else { $null }); OffNote = $off }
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
          [scriptblock]$ForceReport)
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
            -Query "UPDATE q SET Status = 'Failed', StatusText = 'the job ended without finishing this request - closed by the engine', UpdatedAtUtc = SYSUTCDATETIME() FROM eps.JobRequest q WHERE q.Status IN ('Dispatched', 'Running') AND q.UpdatedAtUtc < DATEADD(MINUTE, -60, SYSUTCDATETIME()) AND NOT EXISTS (SELECT 1 FROM eps.Run r WHERE r.Job = q.Job AND r.Status = 'Running')" | Out-Null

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
            param($job, [bool]$NoFeatureCheck = $false)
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
            if (-not $NoFeatureCheck -and "$(Get-EpsSetting -ConnectionString $ConnectionString -Name "$job.Enabled" -Default $(if ($enDef[$job]) { 'true' } else { 'false' }))" -ne 'true') { return (Get-EpsSwitchedOffText -Key "$job.Enabled") }
            if ($parallel[$job]) { return $null }   # several executions side by side: the guard is per monitor (below)
            $running = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $job } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = @j AND Status = 'Running'"
            $dispatched = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $job } -Query "SELECT COUNT(RequestId) FROM eps.JobRequest WHERE Job = @j AND Status IN ('Dispatched', 'Running')"
            if ($running -or $dispatched) { return 'the previous run is still running (overlap guard)' }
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
            $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $job; now = $NowUtc; old = $r.LastStartedUtc } `
                -Query 'UPDATE eps.JobSchedule SET LastStartedUtc = @now WHERE Job = @j AND ((LastStartedUtc IS NULL AND @old IS NULL) OR LastStartedUtc = @old)'
            if ($won -ne 1) { return @{ Job = $job; Action = 'Skipped'; Reason = 'another engine check claimed it' } }
            # (the per-run parameters ride on the message - e.g. the update job's EPS_UPDATE_MODE=ImageOnly, SEC-PATCH-PIPELINE-1)
            $res = if ($envs) { & $Starter $r.AcaJobName $envs } else { & $Starter $r.AcaJobName }
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $job; s = "$(if ($res.Ok) { "started $($res.Execution)" } else { "start failed: $($res.Reason)" })"; old = $r.LastStartedUtc; ok = [bool]$res.Ok } `
                -Query 'UPDATE eps.JobSchedule SET LastStartResult = @s, LastStartedUtc = CASE WHEN @ok = 1 THEN LastStartedUtc ELSE @old END WHERE Job = @j' | Out-Null
            @{ Job = $job; Action = $(if ($res.Ok) { 'Started' } else { 'StartFailed' }); Reason = $(if ($res.Ok) { $why } else { $res.Reason }); Execution = $res.Execution }
        }

        # 0b. The 15-minute check (UPD-03 "update now", IMAGE-30MIN-1, and UPDATE-NOW-FORCE-1) is ASKED here, before any start:
        # a forced update holds this check's starts too (review round 1 B L2 - work it would start now would only be cancelled
        # minutes later). "update now" itself is still decided in step 4. Never fails the tick.
        $un = $null; $forceStarted = $false
        if ($byJob['Update']) {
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
                [bool](Get-EpsUpdateNowAlreadyDecision -Version $v -Starts $ns -LastStartUtc $sr.LastAt -Runs $runsSince -UpdateRunning $updRun -NowUtc $NowUtc).Already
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
                    $un = Invoke-EpsUpdateExpediteCheck -ConnectionString $ConnectionString -InstalledVersion $iv -NowUtc $NowUtc -AlreadyStarted $already -GetLicence $licRead -AlreadyForced $alreadyForced -UpdateRunning $updRunning
                }
            } catch { $un = $null }
            # UPDATE-NOW-FORCE-1 (framework §8.18, owner 2026-11-29): the owner's forced update - the update job's Force mode
            # (its message: EPS_UPDATE_MODE=Force + the version + raisedAt; it confirms the order with Invardia itself, claims
            # it on the state row, and only then cancels the running work and the queue), and nothing else starts in this check
            $fd = if ($un) { $un.Force } else { $null }
            # review round 3 E L7: nothing in this step may fail the tick
            try {
                # round 6 V2 / V3: a FINAL goes out as an update run to Invardia (the same path the update job reports on) - the
                # state row keeps its words and whether it went out: one that did not is sent again ONCE by a later check
                $sendFinal = {
                    param($st)
                    if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Enabled' -Default 'true')" -ne 'true') { [void](Set-EpsForceState -ConnectionString $ConnectionString -Old $st.Raw -New "force-final:$($st.Version)|$($st.RaisedAt)|$($st.FinalKind)|off|$($st.Text)" -Exists $true); return ' (the Invardia support link is switched off at this install (Uplink.Enabled) - nothing leaves, by the customer''s choice)' }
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
                        $realBlock = if ($fd.Start) { "$(& $blocked 'Update')" } else { '' }
                        if (-not "$realBlock".Trim()) { $realBlock = "$($fd.Reason)" }
                        $fbox.GaveUp = $true; $fbox.Reason = "blocked since $((ConvertTo-EpsForceUtcText $st0.FirstSeenUtc)) by: $realBlock"
                    }
                    elseif (-not $handled -and $fd.Start) {
                        $why = & $blocked 'Update'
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
                        if ($why -and "$why" -match 'no schedule row|not in this release') { $fbox.GaveUp = $true; $fbox.Reason = "this install cannot run the update job ($why)" }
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
        foreach ($q in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RequestId, Job, Mode, RequestedBy FROM eps.JobRequest WHERE Status = 'Pending' ORDER BY RequestedAtUtc")) {
            if ($startedNow[$q.Job] -and -not $parallel[$q.Job]) {
                if ($alwaysOn[$q.Job]) {
                    # BULK-1 (owner 2026-11-02, 234 adopts at once - "the engine applies them, usually within a minute or
                    # two" was wrong: one request per 5-minute check = ~19 h): the Config job takes EVERY dispatched request
                    # in one execution (job-entry.ps1 loops until none is left), so the rest go with the run just started
                    $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId } -Query "UPDATE eps.JobRequest SET Status = 'Dispatched', UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND Status = 'Pending'"
                    $decisions.Add(@{ Job = $q.Job; Action = $(if ($won -eq 1) { 'Dispatched' } else { 'Skipped' }); Reason = $(if ($won -eq 1) { 'with the run started in this engine check' } else { 'another engine check took this request' }); RequestId = $q.RequestId })
                    continue
                }
                $decisions.Add(@{ Job = $q.Job; Action = 'Waiting'; Reason = 'an earlier request for this job was started in this engine check'; RequestId = $q.RequestId }); continue
            }
            $why = & $blocked $q.Job (& $writesNothing $q.Job $q.Mode)
            if ($why -and $why -notmatch 'overlap|update hold') {
                Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId; t = $why } -Query "UPDATE eps.JobRequest SET Status = 'Refused', StatusText = @t, UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id" | Out-Null
                $decisions.Add(@{ Job = $q.Job; Action = 'Refused'; Reason = $why; RequestId = $q.RequestId }); continue
            }
            if ($why) { $decisions.Add(@{ Job = $q.Job; Action = 'Waiting'; Reason = $why; RequestId = $q.RequestId }); continue }
            # the claim: Pending -> Dispatched only once, whichever tick gets there first
            $won = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId } -Query "UPDATE eps.JobRequest SET Status = 'Dispatched', UpdatedAtUtc = SYSUTCDATETIME() WHERE RequestId = @id AND Status = 'Pending'"
            if ($won -ne 1) { $decisions.Add(@{ Job = $q.Job; Action = 'Skipped'; Reason = 'another engine check took this request'; RequestId = $q.RequestId }); continue }
            $d = & $start $q.Job "request by $($q.RequestedBy) ($($q.Mode))" $true $(if ($parallel[$q.Job]) { @{ EPS_REQUEST_ID = "$($q.RequestId)" } })
            if ($d.Action -ne 'Started') { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId } -Query "UPDATE eps.JobRequest SET Status = 'Pending' WHERE RequestId = @id" | Out-Null }
            else { $startedNow[$q.Job] = $true; $byJob[$q.Job].LastStartedUtc = $NowUtc }
            $d.RequestId = $q.RequestId; $decisions.Add($d)
        }
        # 2. the scheduled jobs
        # (2.1.82 HEARTBEAT-CLOCK-1: the support link's clock = its last SENT heartbeat - read once, a failed read = as before)
        $hbSlot = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'uplink.heartbeat-slot' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } catch { $null }
        foreach ($r in $rows | Sort-Object Job) {
            if ($startedNow[$r.Job]) { continue }
            $due = try { if ($r.Job -eq 'Uplink') { Test-EpsUplinkHeartbeatDue -Schedule $r.Schedule -NowUtc $NowUtc -LastStartedUtc $r.LastStartedUtc -HeartbeatSlotUtc $hbSlot } else { Test-EpsJobDue -Schedule $r.Schedule -NowUtc $NowUtc -LastStartedUtc $r.LastStartedUtc -TimeZone $tz } } catch { @{ Due = $false; Reason = "schedule error: $($_.Exception.Message)" } }
            if (-not $due.Due) { $decisions.Add(@{ Job = $r.Job; Action = 'NotDue'; Reason = $due.Reason }); continue }
            $why = & $blocked $r.Job
            if ($why) { $decisions.Add(@{ Job = $r.Job; Action = 'Skipped'; Reason = $why }); continue }
            $decisions.Add((& $start $r.Job $due.Reason $false))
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
        # 2b. tag a changed user / device within minutes - OPT-IN (owner 2026-10-31: "chg in directory must not by default
        # trigger a run, as there are millions of chg"). The job reads a Graph delta of the rule properties and tags only
        # what changed; a check that finds nothing records no run. Never moves the schedule's LastStartedUtc.
        foreach ($job in 'UserTagging', 'DeviceTagging') {
            if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "$job.RunOnDirectoryChange" -Default 'false')" -ne 'true') { continue }
            $label = "${job}:directory"
            if (@($decisions | Where-Object { $_.Job -eq $job -and $_.Action -eq 'Started' }).Count) { $decisions.Add(@{ Job = $label; Action = 'NotDue'; Reason = 'a full run of the job started in this engine check' }); continue }
            $why = & $blocked $job
            if ($why) { $decisions.Add(@{ Job = $label; Action = 'Skipped'; Reason = $why }); continue }
            $res = & $Starter $byJob[$job].AcaJobName @{ EPS_TAG_TRIGGER = 'directory' }
            $decisions.Add(@{ Job = $label; Action = $(if ($res.Ok) { 'Started' } else { 'StartFailed' }); Reason = $(if ($res.Ok) { 'directory changes (RunOnDirectoryChange)' } else { $res.Reason }); Execution = $res.Execution })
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
        # 4. UPD-03 (2.0.97, framework §8.18 "update now"): every 15 minutes Invardia is asked whether this install should
        # update NOW; yes = the update job starts at once (its own queue message, as the nightly start), ONCE per version -
        # an earlier tick's record of it (UpdateNow, "update now for <version>:") is the guard. Off when the update job is off or held
        # back by the usual reasons - EXCEPT an image-only security release (2.1.92 SEC-AUTO-UPDATE-1: no switch holds it); never
        # fails the tick.
        if (-not (@($decisions | Where-Object { $_.Job -eq 'Update' -and $_.Action -eq 'Started' }).Count) -and $byJob['Update']) {
            if ($un -and $un.Checked -and -not $forceStarted) {
                if (-not $un.Start) { $decisions.Add(@{ Job = 'UpdateNow'; Action = 'NotDue'; Reason = "$($un.Reason)" }) }
                else {
                    $why = & $blocked 'Update'
                    # SEC-PATCH-PIPELINE-1 G3/G5 (owner 2026-11-26: "all installs upd separately to normal updater"): an IMAGE-ONLY
                    # head starts the update job's SHORT mode (EPS_UPDATE_MODE=ImageOnly) at once - a running NORMAL update
                    # never holds it back (the overlap guard is for normal runs); a running image-only swap does
                    $img = [bool]$un.ImageOnly
                    # 2.1.92 SEC-AUTO-UPDATE-1 (Invardia code audit 2026-12-05; SEC-LANE-1 G5): a SECURITY
                    # (image-only) release is applied at EVERY install at once - it is NOT held by the master switch
                    # (Platform.JobsEnabled), the update job's own switch or Update.Enabled (Get-EpsImageOnlyGate); only an
                    # install that cannot run the update job, or an image-only swap that runs now, holds it
                    $imgOff = ''
                    if ($img) {
                        $ig = Get-EpsImageOnlyGate -Why $why -SwapRunning { try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query (Get-EpsImageOnlyRunningSql)) } catch { 1 } }
                        $why = $ig.Why; $imgOff = "$($ig.OffNote)"
                    }
                    if ($why) { $decisions.Add(@{ Job = 'UpdateNow'; Action = 'Skipped'; Reason = "$why ($($un.Version): update now waits)" }) }
                    else {
                        $d = & $start 'Update' "update now for $($un.Version): $($un.Reason)" $false $(if ($img) { @{ EPS_UPDATE_MODE = 'ImageOnly' } })
                        $d.Job = 'UpdateNow'
                        if ($img) { $d.Mode = 'ImageOnly' }
                        if ($d.Action -eq 'Started') { $d.Reason = "update now for $($un.Version): $($un.Reason)$(if ($imgOff) { " (a security update - applied although $imgOff, SEC-AUTO-UPDATE-1)" })" }
                        $decisions.Add($d)
                    }
                }
            }
        }
        # 5. ROLL-RETRY-1 (2.1.3, framework §3.6): an update that gave up because jobs were running is started again by the
        # tick, at most once an hour, until an update run installs or says up to date (Get-EpsRollRetryDecision); never fails the tick
        if (-not (@($decisions | Where-Object { $_.Job -in 'Update', 'UpdateNow', 'ForceUpdate' -and $_.Action -eq 'Started' }).Count) -and $byJob['Update'] -and (Get-Command Get-EpsRollRetryDecision -ErrorAction SilentlyContinue)) {
            try {
                $ur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (30) Status, HeldReason, StartedAtUtc, EndedAtUtc FROM eps.Run WHERE Job = 'Update' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for an urgent update from Invardia support%' AND ISNULL(HeldReason, N'') NOT LIKE N'stalled: died with no progress - closed for the forced update%' AND ISNULL(HeldReason, N'') NOT LIKE N'urgent update: NOT acted on by this run%' AND ISNULL(HeldReason, N'') NOT LIKE N'forced update: NOT acted on by this run%' ORDER BY StartedAtUtc DESC")
                $rr = Get-EpsRollRetryDecision -Runs $ur -NowUtc $NowUtc
                if ($rr.Start) {
                    $why = & $blocked 'Update'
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
        $failed = @($decisions | Where-Object { $_.Action -eq 'StartFailed' }).Count
        $status = if ($failed) { 'PartlyFailed' } else { 'Succeeded' }
        # SUP-2026-00438 (Invardia 2026-11-07): the failed starts in words ("<job>: <reason>; ...") - the run record's
        # ErrorText, and its class (only queue-start timeouts = queue-start-timeout, a transient the next tick heals)
        $why = @($decisions | Where-Object { $_.Action -eq 'StartFailed' } | ForEach-Object { "$($_.Job): $($_.Reason)" }) -join '; '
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
