# EntraPolicySuite -- HEALTH (framework 12.11d, CR2): the uplink kind 'health', the product's verdict on its own data.
#   Sources (counts only, never a name or id): entra-users (the user tagging run), devices (the device tagging run),
#   identity-report (the identity report run) - each the newest COMPLETE run against the complete run before it: sampled =
#   the earlier count, found = what the newer run still read, missing = the drop. A source is anomalous when the drop is
#   over its margin (percent of sampled AND at least `minimum` records). A source without two complete runs (or whose newest
#   is over 36 h old) is left out and counted in cycle.notChecked - unless it is switched off (the master switch, its schedule
#   row or its feature switch: not-used, named, never counted; 2.1.141). The record carries installId (2.1.141).
#   State: Unhealthy -> Healthy after ONE good cycle; Healthy -> Unhealthy after THREE anomalous cycles in a row (one cycle
#   per UTC day). Sent once per cycle and at once on a change of state.
#   Behind Uplink.Health.Enabled (default true since 2.1.107, owner 2026-12-08 "these must be on by default"). Invardia's
#   validator takes kind 'health' only from HEALTH_PRODUCTS (securityinsight today): while it refuses the record, the kind is
#   tried at most once a day (Test-EpsUplinkKindWaiting, EPS-Uplink.ps1) - one Info line, no error state.
# Dot-source EPS-SqlStore, EPS-Scheduler and EPS-Uplink first.

Set-StrictMode -Off
$script:EpsHealthRedCycles = 3            # Invardia datahealth.ts HEALTH_RED_CYCLES
$script:EpsHealthMinimum = 5              # framework: at least 5 records
$script:EpsHealthSourceMaxAgeHours = 36
# source -> the job whose run counts it, and the margin setting (framework defaults: Entra 1 %, devices 2 %)
$script:EpsHealthSources = [ordered]@{
    'entra-users'     = @{ Job = 'UserTagging'; MarginKey = 'Uplink.Health.MarginEntraPercent'; Default = 1 }
    'devices'         = @{ Job = 'DeviceTagging'; MarginKey = 'Uplink.Health.MarginDevicesPercent'; Default = 2 }
    'identity-report' = @{ Job = 'IdentityReport'; MarginKey = 'Uplink.Health.MarginEntraPercent'; Default = 1 }
}

function Get-EpsHealthSourceVerdict {
    <# PURE. One source: -Previous / -Current = the two complete runs' counts; -Percent / -Minimum = its margin. #>
    param([Parameter(Mandatory)][string]$Source, [int64]$Previous, [int64]$Current, [double]$Percent = 1, [int]$Minimum = $script:EpsHealthMinimum)
    $missing = [math]::Max(0, $Previous - $Current)
    $anom = $Previous -gt 0 -and $missing -ge $Minimum -and (100.0 * $missing / $Previous) -gt $Percent
    [ordered]@{ source = $Source; sampled = [int64]$Previous; found = [int64][math]::Min($Previous, $Current); missing = [int64]$missing; fieldMismatches = 0
                margin = [ordered]@{ percent = [double]$Percent; minimum = $Minimum }; verdict = $(if ($anom) { 'anomalous' } else { 'ok' }) }
}

function Step-EpsHealthState {
    <#
      PURE. The state machine. -Prior = the kept state ({ state; since; consecutive; cycleId }, $null = none yet: Healthy
      from now); -CycleId / -Anomalous = this cycle. The same cycle twice changes nothing. Returns the new state + Changed.
    #>
    param($Prior, [Parameter(Mandatory)][string]$CycleId, [bool]$Anomalous, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = ConvertTo-EpsUplinkIso $NowUtc
    # 2.1.108 (Invardia field check): the kept state's since goes back through ConvertFrom-Json as a DateTime - always
    # re-written as ISO text (yyyy-MM-ddTHH:mm:ssZ), so the second cycle's record and the stored state stay ISO
    $p = if ($Prior -and "$($Prior.state)" -in 'Healthy', 'Unhealthy') { @{ state = "$($Prior.state)"; since = $(if ($ps = ConvertTo-EpsUplinkIso $Prior.since) { $ps } else { $now }); consecutive = [int]$Prior.consecutive; cycleId = "$($Prior.cycleId)" } } else { @{ state = 'Healthy'; since = $now; consecutive = 0; cycleId = '' } }
    if ($p.cycleId -eq $CycleId) { $p.Changed = $false; return $p }
    $old = $p.state
    $p.consecutive = if ($Anomalous) { $p.consecutive + 1 } else { 0 }
    if ($old -eq 'Unhealthy' -and -not $Anomalous) { $p.state = 'Healthy'; $p.since = $now }
    elseif ($old -eq 'Healthy' -and $p.consecutive -ge $script:EpsHealthRedCycles) { $p.state = 'Unhealthy'; $p.since = $now }
    $p.cycleId = $CycleId
    $p.Changed = $p.state -ne $old
    $p
}

function New-EpsUplinkHealthRecord {
    <#
      PURE. The record (Invardia datahealth.ts parseDataHealth): state, since, cycle { id, startedUtc, finishedUtc,
      anomalous, consecutiveAnomalous, complete, notChecked }, sources[], reports[] (EPS has no Risk Analysis: empty),
      dataOut { held: false - EPS holds no data-out channel, overrides: [] }. Counts and verdicts only.
      2.1.141 (HEALTH v2, framework 12.11d: "kind: health, product, version, installId, tenantId, sentUtc"): -InstallId = the
      install id Invardia binds this install to (eps.LicensePull.InstallId, the GUID the licence pull and the support query send
      as X-Invardia-Install-Id) - sent as installId; left out when it is not a GUID (never a made-up one).
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$CycleId, [object[]]$Sources = @(), [int]$NotChecked = 0, [object[]]$NotCheckedSources = @(), [string]$Version, [string]$TenantId, [string]$InstallId = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $env0 = New-EpsUplinkEnvelope -Kind 'health' -Version $Version -TenantId $TenantId -NowUtc $NowUtc
    $o = [ordered]@{ Schema = 2; Kind = 'health'; Product = $env0.Product }
    foreach ($f in 'Version', 'Edition', 'LastSeenUtc', 'LicenceId') { if ($env0.Contains($f)) { $o[$f] = $env0[$f] } }
    if ("$InstallId".Trim() -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { $o.installId = "$InstallId".Trim().ToLowerInvariant() }
    if ("$TenantId" -match '^[0-9a-fA-F-]{36}$') { $o.tenantId = "$TenantId".ToLowerInvariant() }
    $now = ConvertTo-EpsUplinkIso $NowUtc
    $anom = [bool](@($Sources | Where-Object { $_.verdict -eq 'anomalous' }).Count)
    $o.sentUtc = $now; $o.state = "$($State.state)"; $o.since = $(if ($ss = ConvertTo-EpsUplinkIso $State.since) { $ss } else { $now })
    $o.cycle = [ordered]@{ id = $CycleId; startedUtc = $now; finishedUtc = $now; anomalous = $anom; consecutiveAnomalous = [int]$State.consecutive; complete = ($NotChecked -eq 0); notChecked = $NotChecked }
    # 2.1.136 DATAHEALTH-NAMED-1 (Invardia agreed): the optional cycle.notCheckedSources [{ source, reason }] - why each source was not
    # read; left out when every source was read
    $ncs = @($NotCheckedSources | Where-Object { $_ -and "$($_.source)" -and "$($_.reason)" } | ForEach-Object { [ordered]@{ source = "$($_.source)"; reason = "$($_.reason)" } })
    if ($ncs.Count) { $o.cycle.notCheckedSources = $ncs }
    $o.sources = @($Sources | Select-Object -First 50)
    $o.reports = @()
    $o.dataOut = [ordered]@{ held = $false; overrides = @() }
    $o
}

# 2.1.141 HEALTH v2: the schedule rows of the health sources' jobs (the engine role reads eps.JobSchedule; no new right)
$script:EpsHealthScheduleSql = "SELECT Job, Enabled FROM eps.JobSchedule WHERE Job IN (N'UserTagging', N'DeviceTagging', N'IdentityReport')"
$script:EpsHealthInstallIdSql = 'SELECT TOP (1) LOWER(LTRIM(RTRIM(InstallId))) FROM eps.LicensePull WHERE Id = 1'

function Test-EpsHealthSourceOn {
    <# PURE. 2.1.141 (HEALTH v2): is a health source's job switched ON? -> 'on' | 'off' | 'no-row'. -MasterOn =
       Platform.JobsEnabled; -Schedule = job -> its schedule row's Enabled ($null = the rows could not be read: not judged by
       them); -FeatureOn = <Job>.Enabled. 'off' (a person switched it off: the master switch, the feature switch or the
       schedule row's Enabled = 0) = not-used. 'no-row' (review B 2.1.141): a health job WITHOUT a schedule row is a broken
       install, not a switch - a real unknown, read-error. ~~A job without a schedule row runs never - off.~~ #>
    param([Parameter(Mandatory)][string]$Job, [bool]$MasterOn = $true, $Schedule = $null, [bool]$FeatureOn = $true)
    if (-not $MasterOn -or -not $FeatureOn) { return 'off' }
    if ($null -ne $Schedule) { if (-not $Schedule.ContainsKey($Job)) { return 'no-row' }; if (-not [bool]$Schedule[$Job]) { return 'off' } }
    'on'
}

function Get-EpsHealthSources {
    # The sources from the install's own run rows (SELECT only). Never throws: @{ Sources; NotChecked; NotCheckedSources }.
    # 2.1.136 DATAHEALTH-NAMED-1 (Invardia agreed): every source that is not read carries its reason - not-used (its job is
    # switched off, or its newest complete run read 0 objects with nothing before it to compare: nothing to watch), run-failed
    # (its newest finished run failed), not-enough-runs (fewer than two complete runs), newest-over-36h, read-error.
    # NotChecked counts the REAL unknowns only: a not-used source is named, never counted.
    # 2.1.141 (HEALTH v2, conformance NO of 2026-12-15): "switched off" is every switch the scheduler obeys (the same reasons its
    # guard names): the master switch Platform.JobsEnabled, the job's schedule row (eps.JobSchedule Enabled = 0) and the feature
    # switch <Job>.Enabled - each makes the source not-used (named, never counted, the cycle stays complete). A job with NO
    # schedule row (a broken install) is read-error - a real unknown, counted (review B, 2.1.141).
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $src = [System.Collections.Generic.List[object]]::new(); $nc = 0; $ncs = [System.Collections.Generic.List[object]]::new()
    $miss = { param($s, $r) $ncs.Add([ordered]@{ source = $s; reason = $r }); if ($r -ne 'not-used') { $script:EpsHealthNc++ } }
    $script:EpsHealthNc = 0
    # read once per cycle; a failed read = $null (then only the feature switch decides, as before - never a source left out by a guess)
    $master = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Platform.JobsEnabled' -Default 'true')" -eq 'true' } catch { $true }
    $sched = try { $m = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query $script:EpsHealthScheduleSql | Where-Object { $_ -and "$($_.Job)" })) { $m["$($r.Job)"] = [bool]$r.Enabled }; if ($m.Count) { $m } else { $null } } catch { $null }   # no row read at all = not judged by the rows
    foreach ($name in $script:EpsHealthSources.Keys) {
        $d = $script:EpsHealthSources[$name]
        try {
            $on = Test-EpsHealthSourceOn -Job $d.Job -MasterOn $master -Schedule $sched -FeatureOn ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "$($d.Job).Enabled" -Default 'true')" -eq 'true')
            if ($on -eq 'off') { & $miss $name 'not-used'; continue }
            if ($on -eq 'no-row') { & $miss $name 'read-error'; continue }   # a missing schedule row = a broken install: a real unknown
            $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $d.Job } -Query "SELECT TOP (2) Objects, EndedAtUtc FROM eps.Run WHERE Job = @j AND Scope IS NULL AND Status = N'Succeeded' AND Objects IS NOT NULL AND EndedAtUtc IS NOT NULL ORDER BY StartedAtUtc DESC")
            $fresh = $rows.Count -ge 1 -and ($NowUtc - [datetime]::SpecifyKind([datetime]$rows[0].EndedAtUtc, 'Utc')).TotalHours -le $script:EpsHealthSourceMaxAgeHours
            if ($rows.Count -ge 1 -and [int64]$rows[0].Objects -eq 0 -and ($rows.Count -lt 2 -or [int64]$rows[1].Objects -eq 0)) { & $miss $name 'not-used'; continue }
            if ($rows.Count -lt 2 -or -not $fresh) {
                $last = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $d.Job } -Query "SELECT TOP (1) Status FROM eps.Run WHERE Job = @j AND Scope IS NULL AND EndedAtUtc IS NOT NULL ORDER BY StartedAtUtc DESC"
                & $miss $name $(if ("$last" -in 'Failed', 'PartlyFailed') { 'run-failed' } elseif ($rows.Count -lt 2) { 'not-enough-runs' } else { 'newest-over-36h' })
                continue
            }
            $pct = $d.Default; $x = 0.0
            $sv = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $d.MarginKey -Default "$($d.Default)")" } catch { '' }
            if ([double]::TryParse($sv, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$x) -and $x -ge 0 -and $x -le 100) { $pct = $x }
            $src.Add((Get-EpsHealthSourceVerdict -Source $name -Previous ([int64]$rows[1].Objects) -Current ([int64]$rows[0].Objects) -Percent $pct))
        } catch { & $miss $name 'read-error' }
    }
    @{ Sources = @($src); NotChecked = [int]$script:EpsHealthNc; NotCheckedSources = @($ncs) }
}

function Invoke-EpsUplinkHealthSend {
    <#
      One step of the uplink cycle: once per UTC day the cycle is judged and the state machine moved (eps.UplinkState
      'health.state'); the record is sent when this cycle was not sent yet or the state changed. Only with
      Uplink.Health.Enabled = true. -Post = the cycle's poster. Never throws, never stops the cycle: @{ Sent; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Post, [string]$Version, [string]$TenantId = $env:EPS_TENANT_ID, [hashtable]$State = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Uplink.Health.Enabled' -Default 'true')" -ne 'true') { return @{ Sent = $false; Reason = 'health report off (Uplink.Health.Enabled)' } }
        # 2.1.107: a kind Invardia refused waits a day (no error, no ticket)
        $kw = Test-EpsUplinkKindWaiting -State $State -Kind 'health' -NowUtc $NowUtc
        if ($kw.Waiting) { return @{ Sent = $false; Reason = "health report not sent - Invardia did not take it at $($kw.Since); tried again once a day" } }
        $cycleId = "eps-$($NowUtc.ToString('yyyy-MM-dd'))"
        $prior = if ("$($State['health.state'])".Trim()) { try { "$($State['health.state'])" | ConvertFrom-Json } catch { $null } }
        $s = Get-EpsHealthSources -ConnectionString $ConnectionString -NowUtc $NowUtc
        $anom = [bool](@($s.Sources | Where-Object { $_.verdict -eq 'anomalous' }).Count)
        $st = Step-EpsHealthState -Prior $prior -CycleId $cycleId -Anomalous $anom -NowUtc $NowUtc
        $sent = if ($prior) { "$($prior.sentCycleId)" } else { '' }
        $keep = @{ state = $st.state; since = $st.since; consecutive = $st.consecutive; cycleId = $st.cycleId; sentCycleId = $sent }
        if ($sent -eq $cycleId -and -not $st.Changed) { Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'health.state' -Value ($keep | ConvertTo-Json -Compress); return @{ Sent = $false; Reason = "health report: cycle $cycleId already sent ($($st.state))" } }
        # 2.1.141 HEALTH v2: the record's installId (eps.LicensePull.InstallId; a failed read = left out, never a made-up one)
        $iid = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $script:EpsHealthInstallIdSql)".Trim() } catch { '' }
        $r = & $Post (New-EpsUplinkHealthRecord -State $st -CycleId $cycleId -Sources @($s.Sources) -NotChecked $s.NotChecked -NotCheckedSources @($s.NotCheckedSources) -Version $Version -TenantId $TenantId -InstallId $iid -NowUtc $NowUtc)
        if ($r.Ok) { $keep.sentCycleId = $cycleId }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'health.state' -Value ($keep | ConvertTo-Json -Compress)
        if (-not $r.Ok -and (Test-EpsUplinkRecordRefusal $r)) { Set-EpsUplinkKindWait -ConnectionString $ConnectionString -State $State -Kind 'health' -NowUtc $NowUtc; return @{ Sent = $false; Reason = "health report not taken by Invardia yet ($($r.Reason)) - tried again once a day" } }
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "health report not taken: $($r.Reason) - sent again next cycle" } }
        Set-EpsUplinkKindWait -ConnectionString $ConnectionString -State $State -Kind 'health' -Clear
        @{ Sent = $true; Reason = "health report sent: $($st.state) ($(@($s.Sources).Count) source(s), $($s.NotChecked) without a reading)" }
    } catch { @{ Sent = $false; Reason = "health report failed: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Max 200)" } }
}
