# EntraPolicySuite -- HEALTH (framework 12.11d, CR2): the uplink kind 'health', the product's verdict on its own data.
#   Sources (counts only, never a name or id): entra-users (the user tagging run), devices (the device tagging run),
#   identity-report (the identity report run) - each the newest COMPLETE run against the complete run before it: sampled =
#   the earlier count, found = what the newer run still read, missing = the drop. A source is anomalous when the drop is
#   over its margin (percent of sampled AND at least `minimum` records). A source without two complete runs (or whose newest
#   is over 36 h old) is left out and counted in cycle.notChecked.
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
    #>
    param([Parameter(Mandatory)]$State, [Parameter(Mandatory)][string]$CycleId, [object[]]$Sources = @(), [int]$NotChecked = 0, [string]$Version, [string]$TenantId, [datetime]$NowUtc = [datetime]::UtcNow)
    $env0 = New-EpsUplinkEnvelope -Kind 'health' -Version $Version -TenantId $TenantId -NowUtc $NowUtc
    $o = [ordered]@{ Schema = 2; Kind = 'health'; Product = $env0.Product }
    foreach ($f in 'Version', 'Edition', 'LastSeenUtc', 'LicenceId') { if ($env0.Contains($f)) { $o[$f] = $env0[$f] } }
    if ("$TenantId" -match '^[0-9a-fA-F-]{36}$') { $o.tenantId = "$TenantId".ToLowerInvariant() }
    $now = ConvertTo-EpsUplinkIso $NowUtc
    $anom = [bool](@($Sources | Where-Object { $_.verdict -eq 'anomalous' }).Count)
    $o.sentUtc = $now; $o.state = "$($State.state)"; $o.since = $(if ($ss = ConvertTo-EpsUplinkIso $State.since) { $ss } else { $now })
    $o.cycle = [ordered]@{ id = $CycleId; startedUtc = $now; finishedUtc = $now; anomalous = $anom; consecutiveAnomalous = [int]$State.consecutive; complete = ($NotChecked -eq 0); notChecked = $NotChecked }
    $o.sources = @($Sources | Select-Object -First 50)
    $o.reports = @()
    $o.dataOut = [ordered]@{ held = $false; overrides = @() }
    $o
}

function Get-EpsHealthSources {
    # The sources from the install's own run rows (SELECT only). Never throws: @{ Sources; NotChecked }.
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $src = [System.Collections.Generic.List[object]]::new(); $nc = 0
    foreach ($name in $script:EpsHealthSources.Keys) {
        $d = $script:EpsHealthSources[$name]
        try {
            $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $d.Job } -Query "SELECT TOP (2) Objects, EndedAtUtc FROM eps.Run WHERE Job = @j AND Scope IS NULL AND Status = N'Succeeded' AND Objects IS NOT NULL AND EndedAtUtc IS NOT NULL ORDER BY StartedAtUtc DESC")
            if ($rows.Count -lt 2 -or ($NowUtc - [datetime]::SpecifyKind([datetime]$rows[0].EndedAtUtc, 'Utc')).TotalHours -gt $script:EpsHealthSourceMaxAgeHours) { $nc++; continue }
            $pct = $d.Default; $x = 0.0
            $sv = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name $d.MarginKey -Default "$($d.Default)")" } catch { '' }
            if ([double]::TryParse($sv, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$x) -and $x -ge 0 -and $x -le 100) { $pct = $x }
            $src.Add((Get-EpsHealthSourceVerdict -Source $name -Previous ([int64]$rows[1].Objects) -Current ([int64]$rows[0].Objects) -Percent $pct))
        } catch { $nc++ }
    }
    @{ Sources = @($src); NotChecked = $nc }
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
        $r = & $Post (New-EpsUplinkHealthRecord -State $st -CycleId $cycleId -Sources @($s.Sources) -NotChecked $s.NotChecked -Version $Version -TenantId $TenantId -NowUtc $NowUtc)
        if ($r.Ok) { $keep.sentCycleId = $cycleId }
        Set-EpsUplinkState -ConnectionString $ConnectionString -Name 'health.state' -Value ($keep | ConvertTo-Json -Compress)
        if (-not $r.Ok -and (Test-EpsUplinkRecordRefusal $r)) { Set-EpsUplinkKindWait -ConnectionString $ConnectionString -State $State -Kind 'health' -NowUtc $NowUtc; return @{ Sent = $false; Reason = "health report not taken by Invardia yet ($($r.Reason)) - tried again once a day" } }
        if (-not $r.Ok) { return @{ Sent = $false; Reason = "health report not taken: $($r.Reason) - sent again next cycle" } }
        Set-EpsUplinkKindWait -ConnectionString $ConnectionString -State $State -Kind 'health' -Clear
        @{ Sent = $true; Reason = "health report sent: $($st.state) ($(@($s.Sources).Count) source(s), $($s.NotChecked) without a reading)" }
    } catch { @{ Sent = $false; Reason = "health report failed: $(ConvertTo-EpsUplinkRedacted -Text "$($_.Exception.Message)" -Max 200)" } }
}
