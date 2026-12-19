# EntraPolicySuite -- the Hybrid worker page (WORKER-GUI, 2.0.82 - owner 2026-11-05: "i didnt see the ad hybrid worker
# anywhere in the gui or where to configure it or see the services" / "is that not built") and the AD environments
# (V1-PARITY P14). Loaded by the web app (reads SQL only: Get-EpsWorkerPage, Get-EpsWorkerSetup) and the engine (the
# two Admin actions it applies from a signed request: New-EpsWorkerTestPackage, Invoke-EpsWorkPackageRetry) - never by
# the worker (EPS-HybridWorker.ps1), which has no right to queue work.
# Dot-source EPS-SqlStore and EPS-Scheduler (Get-EpsSetting) first.

Set-StrictMode -Off
function ConvertFrom-EpsEnvironmentMap {
    <#
      V1-PARITY P14 (several AD environments - v1 ran its scripts once per environment: Internal_Prod, DMZ_Prod,
      Internal_Dev, Internal_Test, each with its own domain): the setting HybridWorker.EnvironmentByUpnSuffix, one line
      per environment "<upn suffix>=<environment>" (e.g. "dmz.contoso.com=DMZ_Prod"). Returns the entries, longest suffix
      first (so a sub-domain wins over its parent) - @{ Suffix; Environment } - and the lines it could not read.
    #>
    param($Value)
    $lines = @(if ($Value -is [string]) { $t = "$Value".Trim(); if ($t.StartsWith('[')) { try { @($t | ConvertFrom-Json) } catch { @($t -split "`n") } } else { @($t -split "`n") } } else { @($Value) })
    $ok = [System.Collections.Generic.List[object]]::new(); $bad = [System.Collections.Generic.List[string]]::new()
    foreach ($l in $lines) {
        $s = "$l".Trim(); if (-not $s) { continue }
        if ($s -match '^@?(?<suffix>[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*=\s*(?<env>[A-Za-z0-9_-]{1,50})$') { $ok.Add([pscustomobject]@{ Suffix = $Matches.suffix.ToLowerInvariant(); Environment = $Matches.env }) } else { $bad.Add($s) }
    }
    @{ Entries = @($ok | Sort-Object { $_.Suffix.Length } -Descending); Bad = @($bad) }
}

function Get-EpsWorkEnvironment {
    # The AD environment of an AD-synced user: the entry whose suffix ends the user's on-premises UPN (longest first);
    # none = $null (the package goes to any worker - one environment, as before P14).
    param([string]$Upn, [object[]]$Entries = @())
    $u = "$Upn".ToLowerInvariant(); if (-not $u.Contains('@')) { return $null }
    $dom = $u.Substring($u.IndexOf('@') + 1)
    foreach ($e in $Entries) { if ($dom -eq $e.Suffix -or $dom.EndsWith(".$($e.Suffix)")) { return $e.Environment } }
    $null
}

function Get-EpsWorkersHung {
    # 2.1.96 (item 3): the hung workers of this install for the Overview and Jobs & runs alerts: [@{ name; sinceUtc }]. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        @(foreach ($w in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT WorkerName, TaskState, TaskLastRunUtc, LastSeenUtc FROM eps.WorkerHeartbeat')) {
            $h = Get-EpsWorkerHung -Worker $w -NowUtc $NowUtc
            if ($h.Hung) { [ordered]@{ name = "$($w.WorkerName)"; sinceUtc = ([datetime]$h.SinceUtc).ToString('o') } }
        })
    } catch { @() }
}

function Get-EpsWorkersDrained {
    # 2.1.120 (admin walk-through): the workers a drain is asked for, for Home, Jobs & schedule and the warnings list:
    # [Get-EpsWorkerDrainLine]. Never throws (a read that fails = none listed).
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $asked = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT WorkerName, DrainRequestedUtc, DrainHoldUntilUtc, Environment FROM eps.WorkerHeartbeat WHERE DrainRequestedUtc IS NOT NULL ORDER BY WorkerName')
        if (-not $asked.Count) { return @() }
        $views = Get-EpsWorkerDrainViews -ConnectionString $ConnectionString -NowUtc $NowUtc
        $q = @{}; foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT ISNULL(Environment, N'') AS Environment, COUNT(*) AS N FROM eps.WorkPackage WHERE Status = N'Queued' AND Kind = N'AdSetAttribute' GROUP BY ISNULL(Environment, N'')")) { $q["$($r.Environment)"] = [int]$r.N }
        @(foreach ($w in $asked) {
            $env = if ($w.Environment -is [DBNull]) { '' } else { "$($w.Environment)" }
            $n = [int]$q['']; if ($env) { $n += [int]$q[$env] }
            Get-EpsWorkerDrainLine -Name "$($w.WorkerName)" -RequestedUtc ([datetime]$w.DrainRequestedUtc) -View $views["$($w.WorkerName)"] -Waiting $n -HoldUntilUtc $(if ($w.DrainHoldUntilUtc -is [datetime]) { $w.DrainHoldUntilUtc }) -NowUtc $NowUtc })
    } catch { @() }
}

function Get-EpsWorkerHung {
    <# PURE (2.1.96 item 3): is a worker's scheduled task hung? The task was Running, its last start (TaskLastRunUtc) is older
       than -LimitMinutes, and the worker has not reported within that time - a cycle that ran that long and never reported
       again (internal 2026-11-30: Running from 03:24 for 6 days). Used by the web pages (from the heartbeat) and by the
       worker's hourly update task (from the task itself). -> @{ Hung; SinceUtc } (SinceUtc = the start of the hung cycle) #>
    param([Parameter(Mandatory)]$Worker, [int]$LimitMinutes = 35, [datetime]$NowUtc = [datetime]::UtcNow)
    $get = { param($n) if ($Worker -is [System.Collections.IDictionary]) { $Worker[$n] } else { $Worker.$n } }
    $st = "$(& $get 'TaskState')"; $lr = & $get 'TaskLastRunUtc'; $seen = & $get 'LastSeenUtc'
    if ($st -ne 'Running' -or -not ($lr -is [datetime])) { return @{ Hung = $false; SinceUtc = $null } }
    $old = $lr -lt $NowUtc.AddMinutes(-$LimitMinutes)
    $silent = -not ($seen -is [datetime]) -or $seen -lt $NowUtc.AddMinutes(-$LimitMinutes)
    @{ Hung = [bool]($old -and $silent); SinceUtc = $(if ($old -and $silent) { $lr }) }
}

function Get-EpsWorkerUpdateView {
    <#
      PURE. WORKER-UPDATE-TEXT-1 (2.1.103; owner 2026-12-07 on the Hybrid worker page: "version 2.1.100 is behind" / "must i
      do something, self healing"). A worker that runs an older version than the install is NOT a fault while its own update
      can still fix it: the worker's update task (as SYSTEM) runs every hour (WORKER-UPD-2, 2.1.1; 10 minutes after a check
      that waited for the install's own update, WORKER-RECHECK-1) and follows the version the install runs, only from
      Invardia's signed release. -> [ordered]@{ behind; missed; failed; nextUpdateUtc; text }:
        behind  the worker's version is older than -Release, compared on the three-part release (a four-part image patch
                2.1.95.1 runs the worker code of 2.1.95 - the worker update matches it the same way)
        failed  behind, and its last update REFUSED / switched back / failed (UpdateResult)
        missed  behind, and its update did not run when it should: no update reported at all, or the last one is older than
                the hour plus -GraceMinutes (the task is not running) - the only case beside failed that needs a person
        text    the line the page shows: "updates itself at about HH:mm (its hourly update)" while it can still heal, else
                what went wrong and what to do
      -Worker: the heartbeat row (Version, UpdateResult, UpdateAtUtc). The time is UTC; the page shows it in the reader's zone.
    #>
    param([Parameter(Mandatory)]$Worker, [string]$Release = '', [datetime]$NowUtc = [datetime]::UtcNow, [int]$GraceMinutes = 15)
    $get = { param($n) if ($Worker -is [System.Collections.IDictionary]) { $Worker[$n] } else { $Worker.$n } }
    $base = { param($v) $m = [regex]::Match("$v", '^\s*(\d+)\.(\d+)\.(\d+)'); if ($m.Success) { [version]"$($m.Groups[1].Value).$($m.Groups[2].Value).$($m.Groups[3].Value)" } else { $null } }
    $wv = & $base (& $get 'Version'); $rv = & $base $Release
    $o = [ordered]@{ behind = $false; missed = $false; failed = $false; nextUpdateUtc = $null; text = '' }
    if (-not $wv -or -not $rv -or $wv -ge $rv) { return $o }
    $o.behind = $true
    $res = "$(& $get 'UpdateResult')".Trim()
    $at = & $get 'UpdateAtUtc'; if ($at -is [DBNull]) { $at = $null }
    if ($at -and $at -isnot [datetime]) { try { $at = [datetime]::Parse("$at", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $at = $null } }
    if ($res -match '^(refused|switched back|failed)\b') {
        $o.failed = $true; $o.missed = $true
        $o.text = "version $(& $get 'Version') is behind $Release - its last update did not install ($res); see the worker's update log ($(Get-EpsWorkerLogPlace -Worker $Worker)) and run Install-EpsHybridWorker.ps1 again on the worker if it repeats"
        return $o
    }
    if (-not $at) {
        $o.missed = $true
        $o.text = "version $(& $get 'Version') is behind $Release - this worker has no update task that reports (a worker installed before its update existed): run Install-EpsHybridWorker.ps1 once on the worker"
        return $o
    }
    $at = [datetime]::SpecifyKind($at, 'Utc')
    # the hour is the bound (a check that waited for the install's own update may look again after 10 minutes - sooner, never
    # later; the heartbeat cannot tell the two waits apart, so the page never calls a 10-minute step missed)
    $next = $at.AddMinutes(60)
    if ($next -lt $NowUtc) {
        # the hourly task repeats from its own start: when its time passed, the next is the next step after now
        $late = ($NowUtc - $next).TotalMinutes
        if ($late -gt $GraceMinutes) {
            $o.missed = $true
            $o.text = "version $(& $get 'Version') is behind $Release - it missed its hourly update (the last one ran $($at.ToString('yyyy-MM-dd HH:mm'))Z): check the scheduled task 'EntraPolicySuite Hybrid Worker Update' on the worker"
            return $o
        }
        $next = $NowUtc
    }
    $o.nextUpdateUtc = $next.ToString('o')
    $o.text = if ($res -match '^waiting\b') { "version $(& $get 'Version') - $Release is installed here; the worker's last update check waited ($(($res -replace '^waiting:\s*', ''))) - it checks again at about $($next.ToString('HH:mm'))Z (its hourly update)" }
              else { "version $(& $get 'Version') - $Release is installed here; the worker updates itself at about $($next.ToString('HH:mm'))Z (its hourly update) - nothing to do" }
    $o
}

function Get-EpsWorkerLogPlace {
    <#
      PURE. Where the worker's update log is: <Root>\system-logs of the worker's install folder. The worker does not report its
      install folder, so the page names the default folders (2.1.122 walk-through S9): C:\EntraPolicySuite, or C:\EPS for a worker
      installed beside PIM (Install-EpsHybridWorker.ps1 -AsGuestOf pim), and says another -Root moves it. -Worker / -Root are kept
      for the callers and not read.
    #>
    param($Worker = $null, [string]$Root = '')
    'C:\EntraPolicySuite\system-logs by default; C:\EPS\system-logs for a worker installed beside PIM; under the -Root folder if it was installed with one'
}

function Get-EpsWorkerMetadataBlockView {
    <#
      PURE. SHARED-WORKER / HYBRID-WORKER-1 (no guest exemption, PIM 3.1.90) (2.1.121): the worker server's metadata-service block as its hourly update reported
      it (eps.WorkerHeartbeat MetadataBlock / MetadataBlockReason / MetadataBlockAtUtc) -> [ordered]@{ state; label; warn; text }:
        applied   in place and read back (warn = $false)
        missing   not on this server (warn)
        failed    not applied, or in place but Windows Firewall does not apply it (warn) - the reason says which
        ''        not reported: a worker older than 2.1.121 (no time), or not used here (an Azure Arc server: a time + why)
    #>
    param([Parameter(Mandatory)]$Worker, [string]$Root = '')
    $get = { param($n) $v = if ($Worker -is [System.Collections.IDictionary]) { $Worker[$n] } else { $Worker.$n }; if ($v -is [DBNull]) { $null } else { $v } }
    $st = "$(& $get 'MetadataBlock')".Trim().ToLowerInvariant(); $why = "$(& $get 'MetadataBlockReason')".Trim(); $at = & $get 'MetadataBlockAtUtc'
    # 2.1.123 fix round: an account's SID (old rows, workers not yet updated) is shown as "an account", never the SID
    $why = [regex]::Replace($why, '(?i)\bS-1-\d+(-\d+)+', 'an account')
    # 2.1.122 (2.1.121 build 5 review): 'missing' = not Entra Policy Suite's own worker server (shared with another product, or a
    # guest) - the hourly update cannot put the block in place there, so the text gives ONE true next step; the worker's own
    # reason is shown without its own next-step words (never two next steps)
    $whyM = (($why -replace '(?i)\s*[-;,]?\s*(the block is applied only on a server of its own;?\s*)?install the (Entra Policy Suite )?worker on a server of its own\.?\s*$', '') -replace '[\s;,-]+$', '').Trim()
    switch ($st) {
        'applied' { return [ordered]@{ state = 'applied'; label = 'In place'; warn = $false; text = $(if ($why) { $why } else { 'only SYSTEM and the worker''s gMSA reach the metadata service' }) } }
        'missing' { return [ordered]@{ state = 'missing'; label = 'Missing'; warn = $true; text = "token protection is not on this worker's server$(if ($whyM) { ": $whyM" }). With token protection, only the worker's own accounts can get this server's sign-in token; the hourly update puts it in place only on a server the worker has to itself, not on one shared with another product. Next step: install the worker on a server of its own (Add a worker below), then remove it from this server with Install-EpsHybridWorker.ps1 -Remove (with the -Root or -AsGuestOf it was installed with)" } }
        'failed'  { return [ordered]@{ state = 'failed'; label = 'Failed'; warn = $true; text = "token protection failed: $why - see the worker's update log ($(Get-EpsWorkerLogPlace -Worker $Worker -Root $Root)); the worker's hourly update tries again" } }
    }
    if ($at) { return [ordered]@{ state = ''; label = 'Not used here'; warn = $false; text = $(if ($why) { $why } else { 'not used on this server' }) } }
    [ordered]@{ state = ''; label = 'Not reported yet'; warn = $false; text = 'not reported yet - the worker reports it from version 2.1.121 on, at its next hourly update' }
}

$script:EpsWorkerIdentityRefusedMin = @{ Count = 2; Minutes = 30 }
function Test-EpsWorkerIdentityRefusedShown {
    <# PURE. 2.1.123 (2.1.122 security review L2): is the "this worker name belongs to another identity" banner shown? Only when
       the refused identity has reported for a while: at least 2 refusals, the first and the newest at least 30 minutes apart,
       both after the worker's own last report. One refusal, or a burst within 30 minutes, shows nothing. #>
    param([int]$Count, $FirstUtc, $LastUtc, $LastSeenUtc)
    if ($Count -lt $script:EpsWorkerIdentityRefusedMin.Count -or $FirstUtc -isnot [datetime] -or $LastUtc -isnot [datetime]) { return $false }
    if ($LastSeenUtc -is [datetime] -and ([datetime]$FirstUtc) -le ([datetime]$LastSeenUtc)) { return $false }
    (([datetime]$LastUtc) - ([datetime]$FirstUtc)).TotalMinutes -ge $script:EpsWorkerIdentityRefusedMin.Minutes
}

# ---------------- the cloud side: the Hybrid worker page (WORKER-GUI, 2.0.82) ----------------
function Get-EpsWorkerPage {
    <#
      Everything the Administration > Hybrid worker page shows, from SQL only (the web app reads, never writes): each
      worker with its scheduled task, AD domain, environment, version against the release (Behind) and last seen against
      HybridWorker.StaleMinutes (Stale); the queue by state and environment; packages per day (14 days); the failed and
      waiting packages with what they were for; the last connection tests; the AD environments set up (P14) and the
      environments that wait for a worker of their own.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$ReleaseVersion = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $sql = { param($q, $p = @{}) @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query $q) }
    $stale = [int](Get-EpsSetting -ConnectionString $ConnectionString -Name 'HybridWorker.StaleMinutes' -Default '15'); if ($stale -lt 5) { $stale = 15 }
    $map = ConvertFrom-EpsEnvironmentMap (Get-EpsSetting -ConnectionString $ConnectionString -Name 'HybridWorker.EnvironmentByUpnSuffix' -Default '[]')
    $rel = $null; try { $rel = [version]("$ReleaseVersion" -replace '[^0-9.].*$', '') } catch { $rel = $null }
    # 2.1.120 DRAIN: each worker's drain state (Get-EpsWorkerDrainView); a read that fails leaves it unknown on the page
    $drains = try { Get-EpsWorkerDrainViews -ConnectionString $ConnectionString -NowUtc $NowUtc } catch { @{} }
    $iso = { param($v) if ($v -is [datetime]) { ([datetime]::SpecifyKind($v, 'Utc')).ToString('o') } else { $null } }
    # 2.1.122 review Q10: a worker re-registered under a NEW identity with the same name is refused on every heartbeat (the row is
    # bound to the old identity, eps.SetWorkerHeartbeatFromWorker audits each refusal) - the newest such refusal per worker of the
    # last day; a read that fails shows nothing
    # 2.1.123 (2.1.122 security review L2): the banner shows only once the refused identity has reported for a while - at least
    # 2 refusals over at least 30 minutes since the worker's own last report (Test-EpsWorkerIdentityRefusedShown), never on one
    $idRefused = @{}
    try { foreach ($r in & $sql "SELECT a.Target, MIN(a.TsUtc) AS FirstAt, MAX(a.TsUtc) AS At, COUNT(*) AS N FROM eps.AuditEvent AS a JOIN eps.WorkerHeartbeat AS w ON a.Target = N'HybridWorker|' + w.WorkerName WHERE a.Action = N'worker.heartbeat' AND a.Outcome = N'refused' AND a.OutcomeText LIKE N'%is not the identity of worker%' AND a.TsUtc > DATEADD(DAY, -1, SYSUTCDATETIME()) AND a.TsUtc > w.LastSeenUtc GROUP BY a.Target") { if ("$($r.Target)" -like 'HybridWorker|*' -and $r.At -is [datetime] -and $r.FirstAt -is [datetime]) { $idRefused["$($r.Target)".Substring(13)] = @{ First = [datetime]$r.FirstAt; Last = [datetime]$r.At; Count = [int]$r.N } } } } catch { }
    $workers = @(foreach ($w in & $sql 'SELECT * FROM eps.WorkerHeartbeat ORDER BY WorkerName') {
        $dv = $drains["$($w.WorkerName)"]; $dReq = ($w.DrainRequestedUtc -is [datetime])
        # 2.1.120 admin walk-through: the cell in words and whether this worker can honour a drain (Get-EpsWorkerDrainCell)
        $cell = Get-EpsWorkerDrainCell -Worker @{ version = "$($w.Version)"; stale = (([datetime]$w.LastSeenUtc) -lt $NowUtc.AddMinutes(-$stale)); drainRequested = $dReq } -View $dv
        $seen = [datetime]$w.LastSeenUtc
        $v = $null; try { $v = [version]("$($w.Version)" -replace '[^0-9.].*$', '') } catch { $v = $null }
        $uv = Get-EpsWorkerUpdateView -Worker $w -Release $ReleaseVersion -NowUtc $NowUtc
        # 2.1.121 SHARED-WORKER / HYBRID-WORKER-1 (no guest exemption, PIM 3.1.90): the worker server's metadata-service block (its hourly update's report)
        $mbv = Get-EpsWorkerMetadataBlockView -Worker $w
        $irx = $idRefused["$($w.WorkerName)"]; $irAt = if ($irx) { $irx.Last } else { $null }
        $ir = [bool]($irx -and (Test-EpsWorkerIdentityRefusedShown -Count $irx.Count -FirstUtc $irx.First -LastUtc $irx.Last -LastSeenUtc $seen))
        [ordered]@{ identityRefused = $ir; identityRefusedUtc = $(if ($ir) { & $iso $irAt } else { $null })
            identityRefusedText = $(if ($ir) { 'A new installation of this worker (a new identity) is refused, because this name still belongs to the old installation. Remove the old worker on this page once it has stopped reporting; then the new one registers.' } else { '' })
            metadataBlock = "$($mbv.state)"; metadataBlockLabel = "$($mbv.label)"; metadataBlockWarn = [bool]$mbv.warn; metadataBlockText = "$($mbv.text)"
            metadataBlockAtUtc = (& $iso $w.MetadataBlockAtUtc)
            name = "$($w.WorkerName)"; machine = "$($w.Machine)"; runAs = "$($w.RunAs)"; version = "$($w.Version)"; lastSeenUtc = $seen.ToString('o'); lastResult = "$($w.LastResult)"
            adDomain = "$($w.AdDomain)"; adServer = "$($w.AdServer)"; environment = "$($w.Environment)"; hostType = "$($w.HostType)"
            taskState = "$($w.TaskState)"; taskEnabled = $(if ($w.TaskEnabled -is [DBNull] -or $null -eq $w.TaskEnabled) { $null } else { [bool]$w.TaskEnabled })
            taskLastRunUtc = $(if ($w.TaskLastRunUtc -is [DBNull] -or $null -eq $w.TaskLastRunUtc) { $null } else { ([datetime]$w.TaskLastRunUtc).ToString('o') }); taskLastResult = "$($w.TaskLastResult)"
            taskNextRunUtc = $(if ($w.TaskNextRunUtc -is [DBNull] -or $null -eq $w.TaskNextRunUtc) { $null } else { ([datetime]$w.TaskNextRunUtc).ToString('o') })
            # WORKER-UPD (2.0.102): the worker's last daily update (Update-EpsHybridWorker.ps1, as SYSTEM)
            updateResult = "$($w.UpdateResult)"; updateAtUtc = $(if ($w.UpdateAtUtc -is [DBNull] -or $null -eq $w.UpdateAtUtc) { $null } else { ([datetime]$w.UpdateAtUtc).ToString('o') })
            stale = ($seen -lt $NowUtc.AddMinutes(-$stale)); minutesSinceSeen = [int][math]::Floor(($NowUtc - $seen).TotalMinutes)
            # 2.1.96 (item 3): "worker task hung since <start>" - not only late
            hung = [bool](Get-EpsWorkerHung -Worker $w -NowUtc $NowUtc).Hung; hungSinceUtc = $(if ((Get-EpsWorkerHung -Worker $w -NowUtc $NowUtc).Hung) { ([datetime]$w.TaskLastRunUtc).ToString('o') } else { $null })
            # WORKER-UPDATE-TEXT-1 (2.1.103): behind on the three-part release; yellow only when its update missed or failed
            behind = [bool]$uv.behind; ahead = [bool]($rel -and $v -and $v -gt $rel)
            updateMissed = [bool]$uv.missed; updateFailed = [bool]$uv.failed; nextUpdateUtc = $uv.nextUpdateUtc; updateText = "$($uv.text)"
            taskProblem = ("$($w.TaskState)" -in 'Disabled', 'Missing' -or ($w.TaskEnabled -isnot [DBNull] -and $null -ne $w.TaskEnabled -and -not [bool]$w.TaskEnabled))
            # 2.1.120 DRAIN: active | draining | drained | timed-out, or not read (the cell says why, never a bare "unknown")
            drainRequested = $dReq; drainState = $(if ($dv) { "$($dv.state)" } else { 'unknown' }); drainLabel = "$($cell.label)"; canDrain = [bool]$cell.canDrain; drainNeeds = "$($cell.needs)"
            drainRunning = $(if ($dv) { [int]$dv.running } else { $null })
            drainSinceUtc = $(if ($dv) { & $iso $dv.sinceUtc } elseif ($dReq) { & $iso $w.DrainRequestedUtc }); drainDeadlineUtc = $(if ($dv) { & $iso $dv.deadlineUtc } elseif ($dReq) { & $iso $w.DrainDeadlineUtc })
            drainRequestedUtc = (& $iso $w.DrainRequestedUtc)   # reviewer C: sent back with Undrain - only THIS drain is cleared
            drainHoldUntilUtc = (& $iso $w.DrainHoldUntilUtc); drainSource = $(if ($w.DrainSource -is [DBNull]) { '' } else { "$($w.DrainSource)" })
            drainChangedBy = $(if ($w.DrainChangedBy -is [DBNull]) { '' } else { "$($w.DrainChangedBy)" })
            drainClearedUtc = (& $iso $w.DrainClearedUtc); drainClearedReason = $(if ($w.DrainClearedReason -is [DBNull]) { '' } else { "$($w.DrainClearedReason)" })
            drainText = $(if ($dv) { "$($dv.text)" } elseif ($dReq) { 'drain asked, but the worker did not confirm it within the wait - it may be stopped, or run a version without the drain switch. Check the server before you patch.' } else { 'not reported yet - the worker reports its drain state from version 2.1.120 on, at its next cycle' }) } })
    $counts = @(foreach ($r in & $sql "SELECT Status, ISNULL(Environment, '') AS Environment, COUNT(*) AS N FROM eps.WorkPackage WHERE Kind = 'AdSetAttribute' GROUP BY Status, ISNULL(Environment, '')") { [ordered]@{ status = "$($r.Status)"; environment = "$($r.Environment)"; count = [int]$r.N } })
    # 2.1.120 admin walk-through: the AD changes a worker would take (waiting: its environment's and the ones for any worker)
    foreach ($wk in $workers) { $wk.drainWaiting = [int](@($counts | Where-Object { $_.status -eq 'Queued' -and (-not $_.environment -or $_.environment -eq $wk.environment) } | ForEach-Object { $_.count }) | Measure-Object -Sum).Sum }
    $perDay = @(foreach ($r in & $sql "SELECT CAST(QueuedAtUtc AS DATE) AS Day, SUM(1) AS Queued, SUM(CASE WHEN Status = 'Done' AND ISNULL(Result, N'') NOT LIKE N'superseded%' THEN 1 ELSE 0 END) AS Done, SUM(CASE WHEN Status = 'Done' AND ISNULL(Result, N'') LIKE N'superseded%' THEN 1 ELSE 0 END) AS Superseded, SUM(CASE WHEN Status = 'Failed' THEN 1 ELSE 0 END) AS Failed FROM eps.WorkPackage WHERE Kind = 'AdSetAttribute' AND QueuedAtUtc >= @f GROUP BY CAST(QueuedAtUtc AS DATE) ORDER BY Day DESC" @{ f = $NowUtc.Date.AddDays(-13) }) { [ordered]@{ day = ([datetime]$r.Day).ToString('yyyy-MM-dd'); queued = [int]$r.Queued; done = [int]$r.Done; superseded = [int]$r.Superseded; failed = [int]$r.Failed } })
    $pkgCols = "PackageId, Kind, Status, Attempts, ClaimedBy, Error, ISNULL(Environment, '') AS Environment, QueuedAtUtc, ClaimedAtUtc, DoneAtUtc, ChangeId, RequestedBy, JSON_VALUE(Payload, '$.upn') AS Upn, JSON_VALUE(Payload, '$.attribute') AS Attribute, JSON_VALUE(Payload, '$.value') AS Value, JSON_VALUE(Payload, '$.retryOf') AS RetryOf, HandledAtUtc, HandledBy, HandledReason"
    $retried = @{}; foreach ($r in & $sql "SELECT JSON_VALUE(Payload, '$.retryOf') AS R FROM eps.WorkPackage WHERE Kind = 'AdSetAttribute' AND JSON_VALUE(Payload, '$.retryOf') IS NOT NULL") { $retried["$($r.R)"] = $true }
    $shape = { param($r) [ordered]@{ packageId = [long]$r.PackageId; status = "$($r.Status)"; attempts = [int]$r.Attempts; claimedBy = "$($r.ClaimedBy)"; error = "$($r.Error)"; environment = "$($r.Environment)"
        queuedAtUtc = ([datetime]$r.QueuedAtUtc).ToString('o'); doneAtUtc = $(if ($r.DoneAtUtc -is [DBNull] -or $null -eq $r.DoneAtUtc) { $null } else { ([datetime]$r.DoneAtUtc).ToString('o') })
        upn = "$($r.Upn)"; attribute = "$($r.Attribute)"; value = "$($r.Value)"; retryOf = "$($r.RetryOf)"; requestedBy = "$($r.RequestedBy)"
        retried = [bool]$retried["$($r.PackageId)"]; canRetry = ("$($r.Status)" -eq 'Failed' -and -not $retried["$($r.PackageId)"] -and (Test-EpsWorkPackageRetryable -ErrorText "$($r.Error)"))
        # 2.1.99 WORKER-FAILED-CARD-1: marked as handled (by whom, why) - it no longer counts as failed
        handledAtUtc = $(if ($r.HandledAtUtc -is [DBNull] -or $null -eq $r.HandledAtUtc) { $null } else { ([datetime]$r.HandledAtUtc).ToString('o') }); handledBy = "$($r.HandledBy)"; handledReason = "$($r.HandledReason)" } }
    # 2.1.99 WORKER-FAILED-CARD-1 (internal 2026-12-07: the card showed 3 failures from 2026-10-31 while 51 were written
    # since): "failed" = the failures of the last $failedDays days not marked as handled - the card, the Overview and the
    # Operations badge count exactly these (Get-EpsWorkerFailedFilter); older or handled ones = failedOlder ("Show older")
    $failedDays = 7
    $fRecent = Get-EpsWorkerFailedFilter -Days $failedDays
    $failed = @(foreach ($r in & $sql "SELECT TOP (200) $pkgCols FROM eps.WorkPackage WHERE $fRecent ORDER BY DoneAtUtc DESC, PackageId DESC") { & $shape $r })
    $failedRecentCount = [int](@(& $sql "SELECT COUNT(*) AS N FROM eps.WorkPackage WHERE $fRecent")[0].N)
    $failedOlder = @(foreach ($r in & $sql "SELECT TOP (200) $pkgCols FROM eps.WorkPackage WHERE Kind = 'AdSetAttribute' AND Status = 'Failed' AND (HandledAtUtc IS NOT NULL OR DoneAtUtc IS NULL OR DoneAtUtc < DATEADD(DAY, -$failedDays, SYSUTCDATETIME()) OR ChangeId IN (SELECT sc.ChangeId FROM eps.TagChange sc WHERE sc.Status = 'Superseded')) ORDER BY DoneAtUtc DESC, PackageId DESC") { & $shape $r })   # 2.1.103: + superseded (retried once / a newer value)
    $waiting = @(foreach ($r in & $sql "SELECT TOP (200) $pkgCols FROM eps.WorkPackage WHERE Kind = 'AdSetAttribute' AND Status IN ('Queued', 'Claimed') ORDER BY QueuedAtUtc") { & $shape $r })
    $tests = @(foreach ($r in & $sql "SELECT TOP (10) PackageId, Status, Error, Result, ISNULL(Environment, '') AS Environment, ClaimedBy, RequestedBy, QueuedAtUtc, DoneAtUtc FROM eps.WorkPackage WHERE Kind = 'AdPing' ORDER BY PackageId DESC") {
        [ordered]@{ packageId = [long]$r.PackageId; status = "$($r.Status)"; answer = $(if ("$($r.Result)") { "$($r.Result)" } else { "$($r.Error)" }); environment = "$($r.Environment)"; worker = "$($r.ClaimedBy)"; requestedBy = "$($r.RequestedBy)"
            queuedAtUtc = ([datetime]$r.QueuedAtUtc).ToString('o'); doneAtUtc = $(if ($r.DoneAtUtc -is [DBNull] -or $null -eq $r.DoneAtUtc) { $null } else { ([datetime]$r.DoneAtUtc).ToString('o') }) } })
    $envs = @($map.Entries | ForEach-Object Environment | Select-Object -Unique)
    $served = @($workers | Where-Object { -not $_.stale } | ForEach-Object { $_.environment })
    $noWorker = @(@($envs) + @($counts | Where-Object { $_.status -in 'Queued', 'Claimed' -and $_.environment } | ForEach-Object environment) | Select-Object -Unique | Where-Object { $_ -and $served -notcontains $_ })
    [ordered]@{ workers = $workers; staleMinutes = $stale; release = "$ReleaseVersion"; counts = $counts; perDay = $perDay; failed = $failed; waiting = $waiting; tests = $tests
        failedDays = $failedDays; failedRecent = $failedRecentCount; failedOlder = $failedOlder
        environments = @($map.Entries | ForEach-Object { [ordered]@{ suffix = $_.Suffix; environment = $_.Environment } }); environmentErrors = @($map.Bad); environmentsWithoutWorker = $noWorker
        anyWorkerForUnrouted = [bool](@($workers | Where-Object { -not $_.stale -and -not $_.environment }).Count) }
}

function Test-EpsWorkPackageRetryable {
    # A failed package may be tried again unless the worker refused it because it did not match the engine's own record
    # (SEC-AUDIT-1 S3: a package rewritten in the queue is never written - a retry must not give it a second chance)
    param([string]$ErrorText)
    $ErrorText -notmatch '^refused: (the package|change \d+|the package has no change record)'
}

function New-EpsWorkerTestPackage {
    # "Test connection" (Admin, applied by the engine): ONE read-only package; the next cycle of a worker of -Environment
    # (none = any) answers what it is connected to. Returns the package id.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Actor, [string]$Environment = '')
    if ($Environment -and $Environment -notmatch '^[A-Za-z0-9_-]{1,50}$') { throw "'$Environment' is not an AD environment name" }
    [long](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ e = $(if ($Environment) { $Environment } else { [DBNull]::Value }); a = $Actor; p = (@{ test = $true; environment = $Environment } | ConvertTo-Json -Compress) } -Query "INSERT INTO eps.WorkPackage (Kind, Payload, Status, Environment, RequestedBy) OUTPUT INSERTED.PackageId VALUES ('AdPing', @p, 'Queued', @e, @a)")
}

function Invoke-EpsWorkPackageRetry {
    <#
      "Try again" on a failed AD tag change (Admin, a reason, applied by the engine). Never edits the failed rows: a NEW
      change record (Reason 'Retry', the same user / attribute / value, Queued) and a NEW package pointing at it
      (payload retryOf = the failed package), so the worker's match check passes on the engine's own record and the
      history keeps both. Refused: not a failed tag package, already tried again, or refused by the worker as not
      matching the engine's record. Returns @{ Ok; Status; Reason; PackageId; ChangeId }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$PackageId, [Parameter(Mandatory)][string]$Actor)
    $p = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $PackageId } -Query 'SELECT PackageId, Kind, Status, Error, ChangeId, RunId, Payload, Environment FROM eps.WorkPackage WHERE PackageId = @id')[0]
    if (-not $p) { return @{ Ok = $false; Status = 404; Reason = "no work package $PackageId" } }
    if ("$($p.Kind)" -ne 'AdSetAttribute' -or "$($p.Status)" -ne 'Failed') { return @{ Ok = $false; Status = 409; Reason = "package $PackageId is $($p.Kind) / $($p.Status) - only a FAILED tag change can be tried again" } }
    if (-not (Test-EpsWorkPackageRetryable -ErrorText "$($p.Error)")) { return @{ Ok = $false; Status = 409; Reason = "package $PackageId was refused because it did not match the engine's own record - it is never tried again (the next tagging run queues the change anew)" } }
    if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = "$PackageId" } -Query "SELECT COUNT(*) FROM eps.WorkPackage WHERE JSON_VALUE(Payload, '$.retryOf') = @r") -gt 0) { return @{ Ok = $false; Status = 409; Reason = "package $PackageId was tried again already" } }
    if ($p.ChangeId -is [DBNull] -or -not $p.ChangeId) { return @{ Ok = $false; Status = 409; Reason = "package $PackageId has no change record - it cannot be tried again" } }
    $ch = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ c = [long]$p.ChangeId } -Query 'SELECT RunId, ObjectType, ObjectId, ObjectName, Directory, TagType, Attribute, OldValue, NewValue, Persona, RuleIds, ObjectSid FROM eps.TagChange WHERE ChangeId = @c')[0]
    if (-not $ch) { return @{ Ok = $false; Status = 409; Reason = "change $($p.ChangeId) does not exist" } }
    # Invardia 2026-11-13 (order): a NEWER value for the same user + attribute is written or waiting - the old value is never
    # queued again (as a new, higher change it would win over the newer one in the worker)
    $newer = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ c = [long]$p.ChangeId; o = $ch.ObjectId; a = "$($ch.Attribute)" } -Query "SELECT TOP (1) c.ChangeId FROM eps.TagChange c WHERE c.ObjectId = @o AND c.Attribute = @a AND c.ChangeId > @c AND (c.Status = 'Applied' OR (c.Status = 'Queued' AND EXISTS (SELECT 1 FROM eps.WorkPackage w WHERE w.ChangeId = c.ChangeId AND w.Status IN ('Queued', 'Claimed')))) ORDER BY c.ChangeId DESC"
    if ($newer) { return @{ Ok = $false; Status = 409; Reason = "a newer value for this user and attribute (change $newer) is already written or waiting for the worker - the old value is not tried again" } }
    # 2.1.129 fix round 1 (review A MEDIUM 1, BG-TAG-GUARD-1): a user's tag change goes through the break-glass guard first - the
    # break-glass accounts read live (refused when they cannot be read); a change the guard would skip or hold is not queued again
    if ("$($ch.ObjectType)" -eq 'User') {
        $bgIds = try { Get-EpsTagBreakGlassIds -ConnectionString $ConnectionString } catch { return @{ Ok = $false; Status = 409; Reason = "the break-glass accounts could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing was queued; try again shortly" } }
        $bgAttrs = Get-EpsTagBreakGlassAttributes -ConnectionString $ConnectionString
        $bgSel = Select-EpsTagBreakGlassSafe -Changes @([pscustomobject]@{ ObjectId = "$($ch.ObjectId)"; ObjectName = "$($ch.ObjectName)"; Attribute = "$($ch.Attribute)"; OldValue = $(if ($ch.OldValue -is [string]) { $ch.OldValue } else { '' }); NewValue = $(if ($ch.NewValue -is [string]) { $ch.NewValue } else { '' }) }) -BreakGlassIds $bgIds -Attribute $bgAttrs.Classification -AuthAttribute $bgAttrs.Authentication
        if (@($bgSel.Rows).Count) { return @{ Ok = $false; Status = 409; Reason = "not queued again - $((@($bgSel.Rows)[0].Error) -replace '^held: ', '' -replace 'to stop this line, ', 'to stop it coming back, ')" } }
    }
    $pl = $p.Payload | ConvertFrom-Json -AsHashtable; $pl.retryOf = "$PackageId"
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ run = $ch.RunId; ot = $ch.ObjectType; oid = $ch.ObjectId; on = $ch.ObjectName; d = $ch.Directory; tt = $ch.TagType; at = $ch.Attribute; ov = $ch.OldValue; nv = $ch.NewValue; pe = $ch.Persona; ri = $ch.RuleIds; os = $ch.ObjectSid
            pl = ($pl | ConvertTo-Json -Compress); env = $p.Environment; a = $Actor } -Query @'
SET XACT_ABORT ON; BEGIN TRAN;
DECLARE @c TABLE (ChangeId BIGINT);
INSERT INTO eps.TagChange (RunId, ObjectType, ObjectId, ObjectName, Directory, TagType, Attribute, OldValue, NewValue, Reason, Persona, RuleIds, Status, ObjectSid)
OUTPUT INSERTED.ChangeId INTO @c VALUES (@run, @ot, @oid, @on, @d, @tt, @at, @ov, @nv, 'Retry', @pe, @ri, 'Queued', @os);
DECLARE @k TABLE (PackageId BIGINT);
INSERT INTO eps.WorkPackage (Kind, ChangeId, RunId, Payload, Status, Environment, RequestedBy) OUTPUT INSERTED.PackageId INTO @k
SELECT 'AdSetAttribute', ChangeId, @run, @pl, 'Queued', @env, @a FROM @c;
COMMIT;
SELECT (SELECT TOP 1 ChangeId FROM @c) AS ChangeId, (SELECT TOP 1 PackageId FROM @k) AS PackageId;
'@)[0]
    @{ Ok = $true; Status = 200; PackageId = [long]$r.PackageId; ChangeId = [long]$r.ChangeId; Reason = "queued again as package $($r.PackageId) (change $($r.ChangeId)); a worker takes it on its next cycle (every 5 minutes)" }
}

function Get-EpsWorkerFailedFilter {
    # PURE (2.1.99 WORKER-FAILED-CARD-1): the ONE SQL filter of "an AD change that failed and needs a look" - a failed tag
    # change of the last -Days days that nobody marked as handled. The page's card, the Overview count and the Operations
    # badge (Get-EpsAttentionCounts) all use it, so they always agree.
    param([int]$Days = 7)
    if ($Days -lt 1) { $Days = 7 }
    # 2.1.103 AD-RETRY-AFTER-CAUSE-1: a failed write the engine retried once or a newer value superseded (its change is
    # Superseded) no longer needs a look - the retry (or the newer change) is what counts now
    "Kind = 'AdSetAttribute' AND Status = 'Failed' AND HandledAtUtc IS NULL AND DoneAtUtc >= DATEADD(DAY, -$Days, SYSUTCDATETIME()) AND (ChangeId IS NULL OR ChangeId NOT IN (SELECT sc.ChangeId FROM eps.TagChange sc WHERE sc.Status = 'Superseded'))"
}

function Test-EpsWorkerRemovable {
    <# PURE (2.1.99 WORKER-REMOVE-1, owner 2026-12-07): may a worker row be removed? Only one that
       has not reported for MORE than -StaleMinutes (HybridWorker.StaleMinutes) - a worker that reports is never removed
       (its next cycle would add the row again, and the page would lie in between). -> @{ Ok; Reason; MinutesSinceSeen } #>
    param([Parameter(Mandatory)]$Worker, [int]$StaleMinutes = 15, [datetime]$NowUtc = [datetime]::UtcNow)
    $get = { param($n) if ($Worker -is [System.Collections.IDictionary]) { $Worker[$n] } else { $Worker.$n } }
    if ($StaleMinutes -lt 5) { $StaleMinutes = 15 }
    $seen = & $get 'LastSeenUtc'
    if (-not ($seen -is [datetime])) { return @{ Ok = $true; Reason = 'it has never reported'; MinutesSinceSeen = $null } }
    $min = [int][math]::Floor(($NowUtc - $seen).TotalMinutes)
    if ($seen -ge $NowUtc.AddMinutes(-$StaleMinutes)) { return @{ Ok = $false; Reason = "worker '$(& $get 'WorkerName')' reported $min min ago - only a worker that has not reported for more than $StaleMinutes min can be removed"; MinutesSinceSeen = $min } }
    @{ Ok = $true; Reason = "no report for $min min (late after $StaleMinutes)"; MinutesSinceSeen = $min }
}

function Remove-EpsWorker {
    <#
      2.1.99 WORKER-REMOVE-1: "Remove worker" on the Hybrid worker page (Admin, a reason, applied by the ENGINE from the
      signed request; the web identity only reads eps.WorkerHeartbeat). Deletes ONE heartbeat row of a worker that no longer
      reports (Test-EpsWorkerRemovable; the DELETE re-checks the time itself, so a worker that reported in between stays) and
      journals it (eps.ConfigChange Entity HybridWorker, Action Delete, the row as it was + the reason). Work packages that
      worker claimed or wrote are NOT touched - they stay as history. A worker that runs again later reports a new row.
      Returns @{ Ok; Status; Reason; Before }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WorkerName, [Parameter(Mandatory)][string]$Actor, [string]$Reason = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $w = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $WorkerName } -Query 'SELECT WorkerName, Machine, RunAs, Version, LastSeenUtc, LastResult, AdDomain, Environment, HostType, TaskState FROM eps.WorkerHeartbeat WHERE WorkerName = @n')[0]
    if (-not $w) { return @{ Ok = $false; Status = 404; Reason = "no worker '$WorkerName'" } }
    $stale = [int](Get-EpsSetting -ConnectionString $ConnectionString -Name 'HybridWorker.StaleMinutes' -Default '15'); if ($stale -lt 5) { $stale = 15 }
    $t = Test-EpsWorkerRemovable -Worker $w -StaleMinutes $stale -NowUtc $NowUtc
    if (-not $t.Ok) { return @{ Ok = $false; Status = 409; Reason = $t.Reason } }
    $before = [ordered]@{ workerName = "$($w.WorkerName)"; machine = "$($w.Machine)"; runAs = "$($w.RunAs)"; version = "$($w.Version)"; lastSeenUtc = $(if ($w.LastSeenUtc -is [datetime]) { ([datetime]$w.LastSeenUtc).ToString('o') }); lastResult = "$($w.LastResult)"; adDomain = "$($w.AdDomain)"; environment = "$($w.Environment)"; hostType = "$($w.HostType)"; taskState = "$($w.TaskState)" }
    $p = @{ n = $WorkerName; cut = $NowUtc.AddMinutes(-$stale) } + (New-EpsJournalParameters -Actor $Actor -Entity 'HybridWorker' -Key $WorkerName -Action 'Delete' -Before ($before | ConvertTo-Json -Compress) -After (@{ removed = $true; reason = "$Reason" } | ConvertTo-Json -Compress))
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query @"
SET XACT_ABORT ON; BEGIN TRAN;
DELETE FROM eps.WorkerHeartbeat WHERE WorkerName = @n AND (LastSeenUtc IS NULL OR LastSeenUtc < @cut);
DECLARE @gone INT = @@ROWCOUNT;
IF @gone = 1 BEGIN $(Get-EpsJournalSql) END
COMMIT;
SELECT @gone;
"@)
    # 2.1.99 (engine review 4): a never-reported worker (LastSeenUtc NULL) is removable (Test-EpsWorkerRemovable) and the DELETE
    # matches it too; 0 rows then means it reported for the first time in between, or was removed meanwhile
    if ($n -ne 1) { return @{ Ok = $false; Status = 409; Reason = $(if ($w.LastSeenUtc -is [datetime]) { "worker '$WorkerName' reported again just now - it is not removed" } else { "worker '$WorkerName' reported for the first time just now, or was removed meanwhile - it is not removed" }) } }
    @{ Ok = $true; Status = 200; Before = $before; Reason = "worker '$WorkerName' removed ($($t.Reason)); the AD changes it took stay in the history. If it runs again, it reports as a new row." }
}

# ---- 2.1.120 the hybrid worker DRAIN switch: the state (Get-EpsWorkerDrainView / Get-EpsWorkerDrainViews) lives in
# EPS-WorkerDrain.ps1 - shared with the worker and its patch-flow command (Invoke-EpsWorkerDrain.ps1); loaded here.
. (Join-Path $PSScriptRoot 'EPS-WorkerDrain.ps1')

function Set-EpsWorkerDrain {
    <#
      2.1.120 "Drain" / "Undrain" on the Hybrid worker page (Admin, applied by the ENGINE from the signed request; the web identity
      only reads eps.WorkerHeartbeat). -Drain $true: the worker stops taking new work at its next check (at the latest its next
      cycle) and the wait ends at now + -WaitMinutes (1-240, default 15); refused when it drains already (undrain first). -Drain
      $false: it takes work again at its next cycle; refused when it does not drain. Every drain clears itself (EPS-WorkerDrain.ps1): -HoldMinutes (0-480, default 60) after the wait. Sets ONLY the drain-request columns
      (the column grant), re-checks the state IN the UPDATE (two clicks never both win) and journals it in the same
      transaction (eps.ConfigChange Entity HybridWorker, Action Update). Returns @{ Ok; Status; Reason; Before; After }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$WorkerName, [Parameter(Mandatory)][bool]$Drain, [Parameter(Mandatory)][string]$Actor,
          [int]$WaitMinutes = $script:EpsWorkerDrainWaitDefault, [int]$HoldMinutes = $script:EpsWorkerDrainHoldDefault, [string]$Reason = '',
          # reviewer C (2.1.120): undrain clears ONLY the drain the page showed (its DrainRequestedUtc, ISO) - never a newer one
          [string]$Expect = '')
    if ($WaitMinutes -lt 1 -or $WaitMinutes -gt $script:EpsWorkerDrainWaitMax) { return @{ Ok = $false; Status = 400; Reason = "waitMinutes: 1 to $($script:EpsWorkerDrainWaitMax) (how long the drain waits for running jobs; default $($script:EpsWorkerDrainWaitDefault))" } }
    if ($HoldMinutes -lt 0 -or $HoldMinutes -gt $script:EpsWorkerDrainHoldMax) { return @{ Ok = $false; Status = 400; Reason = "holdMinutes: 0 to $($script:EpsWorkerDrainHoldMax) (how long the drain stays after the wait before it clears itself; default $($script:EpsWorkerDrainHoldDefault))" } }
    $w = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $WorkerName } -Query 'SELECT WorkerName, DrainRequestedUtc, DrainDeadlineUtc, DrainChangedUtc, DrainChangedBy FROM eps.WorkerHeartbeat WHERE WorkerName = @n')[0]
    if (-not $w) { return @{ Ok = $false; Status = 404; Reason = "no worker '$WorkerName'" } }
    $iso = { param($v) if ($v -is [datetime]) { ([datetime]::SpecifyKind($v, 'Utc')).ToString('o') } else { $null } }
    $before = [ordered]@{ drain = [bool]($w.DrainRequestedUtc -is [datetime]); requestedUtc = (& $iso $w.DrainRequestedUtc); deadlineUtc = (& $iso $w.DrainDeadlineUtc); changedBy = $(if ($w.DrainChangedBy -is [DBNull]) { $null } else { "$($w.DrainChangedBy)" }) }
    if ($Drain -and $before.drain) { return @{ Ok = $false; Status = 409; Reason = "worker '$WorkerName' is draining already (since $($before.requestedUtc), waits until $($before.deadlineUtc)) - undrain it first to start a new wait" } }
    if (-not $Drain -and -not $before.drain) { return @{ Ok = $false; Status = 409; Reason = "worker '$WorkerName' is not draining - nothing to undrain" } }
    $exp = $null
    if (-not $Drain) {
        if (-not "$Expect".Trim()) { return @{ Ok = $false; Status = 400; Reason = 'expect: the drain the page showed (its requested time) - reload the page and undrain again' } }
        try { $exp = [datetime]::Parse("$Expect".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { return @{ Ok = $false; Status = 400; Reason = 'expect: not a time - reload the page and undrain again' } }
        $exp = [datetime]::SpecifyKind($exp, 'Utc')
        if ($exp -ne [datetime]::SpecifyKind([datetime]$w.DrainRequestedUtc, 'Utc')) { return @{ Ok = $false; Status = 409; Reason = "a newer drain was asked for worker '$WorkerName' (at $($before.requestedUtc)$(if ($before.changedBy) { ", by $($before.changedBy)" })) - reload the page before you undrain" } }
    }
    # 2.1.121 (Invardia clock note): the drain, deadline and hold times are stamped with SQL's own clock (SYSUTCDATETIME()) in the
    # statement - the same clock the worker's checks, the auto-clear and the patch flow's procedure use - never the engine's;
    # the journal's after-image gets the stamped times (JSON_MODIFY in the same transaction)
    $after = if ($Drain) { [ordered]@{ drain = $true; requestedUtc = $null; deadlineUtc = $null; waitMinutes = $WaitMinutes; holdUntilUtc = $null; source = 'admin'; changedBy = $Actor; reason = "$Reason" } } else { [ordered]@{ drain = $false; requestedUtc = $null; deadlineUtc = $null; changedBy = $Actor; reason = "$Reason" } }
    $p = @{ n = $WorkerName; wm = $WaitMinutes; hm = $HoldMinutes; a = $Actor; x = $(if ($exp) { $exp } else { [DBNull]::Value }); r = "undrained by $Actor$(if ("$Reason".Trim()) { ": $("$Reason".Trim())" })".Substring(0, [math]::Min(400, "undrained by $Actor$(if ("$Reason".Trim()) { ": $("$Reason".Trim())" })".Length)) } + (New-EpsJournalParameters -Actor $Actor -Entity 'HybridWorker' -Key $WorkerName -Action 'Update' -Before ($before | ConvertTo-Json -Compress) -After ($after | ConvertTo-Json -Compress))
    $set = if ($Drain) { 'UPDATE eps.WorkerHeartbeat SET DrainRequestedUtc = @st, DrainDeadlineUtc = @sd, DrainHoldUntilUtc = @sh, DrainChangedUtc = @st, DrainChangedBy = @a, DrainSource = N''admin'' WHERE WorkerName = @n AND DrainRequestedUtc IS NULL;' }
            else { 'UPDATE eps.WorkerHeartbeat SET DrainRequestedUtc = NULL, DrainDeadlineUtc = NULL, DrainHoldUntilUtc = NULL, DrainSource = NULL, DrainChangedUtc = @st, DrainChangedBy = @a, DrainClearedUtc = @st, DrainClearedReason = @r WHERE WorkerName = @n AND DrainRequestedUtc = @x;' }
    # (a local NVARCHAR(MAX): the @jaf parameter is sized to the text it was sent with - a longer value would be cut)
    $stamp = "DECLARE @jafx NVARCHAR(MAX) = @jaf;" + $(if ($Drain) { " SET @jafx = JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(@jafx, '$.requestedUtc', CONVERT(NVARCHAR(33), @st, 127) + N'Z'), '$.deadlineUtc', CONVERT(NVARCHAR(33), @sd, 127) + N'Z'), '$.holdUntilUtc', CONVERT(NVARCHAR(33), @sh, 127) + N'Z');" } else { '' })
    $res = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query @"
SET XACT_ABORT ON;
DECLARE @st DATETIME2 = SYSUTCDATETIME();
DECLARE @sd DATETIME2 = DATEADD(MINUTE, @wm, @st);
DECLARE @sh DATETIME2 = DATEADD(MINUTE, @wm + @hm, @st);
$stamp
BEGIN TRAN;
$set
DECLARE @done INT = @@ROWCOUNT;
IF @done = 1 BEGIN $((Get-EpsJournalSql).Replace('@jaf,', '@jafx,')) END
COMMIT;
SELECT @done AS Done, @st AS StampUtc, @sd AS DeadlineUtc, @sh AS HoldUntilUtc;
"@)[0]
    $n = [int]$res.Done
    $t = [datetime]::SpecifyKind([datetime]$res.StampUtc, 'Utc'); $dl = [datetime]::SpecifyKind([datetime]$res.DeadlineUtc, 'Utc'); $hu = [datetime]::SpecifyKind([datetime]$res.HoldUntilUtc, 'Utc')
    if ($Drain) { $after.requestedUtc = $t.ToString('o'); $after.deadlineUtc = $dl.ToString('o'); $after.holdUntilUtc = $hu.ToString('o') }
    if ($n -ne 1) { return @{ Ok = $false; Status = 409; Reason = $(if ($Drain) { "worker '$WorkerName' changed just now (drained, undrained or removed) - reload the page" } else { "a newer drain was asked for worker '$WorkerName' just now (or it was undrained or removed) - reload the page before you undrain" }) } }
    $text = if ($Drain) { "worker '$WorkerName' drains: it takes no new work from its next check (at the latest its next cycle, every 5 minutes) and waits up to $WaitMinutes min (until $($dl.ToString('yyyy-MM-dd HH:mm'))Z) for running jobs. Patch the server only when the page says drained. The drain clears itself at the worker's first cycle after the server restarts, or at $($hu.ToString('yyyy-MM-dd HH:mm'))Z." }
            else { "worker '$WorkerName' undrained: it takes work again from its next cycle (every 5 minutes); the work that waited runs then." }
    @{ Ok = $true; Status = 200; Reason = $text; Before = $before; After = $after }
}

function Set-EpsWorkPackageHandled {
    <#
      2.1.99 WORKER-FAILED-CARD-1: "Mark as handled" on a failed AD tag change (Admin, a reason, applied by the ENGINE from the
      signed request). Sets only HandledAtUtc / HandledBy / HandledReason (the column-level grant); the package stays Failed
      in the history. A handled package leaves the "failed" card, the Operations badge and the Overview count. Refused:
      not a failed tag change, or handled already. Returns @{ Ok; Status; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$PackageId, [Parameter(Mandatory)][string]$Actor, [string]$Reason = '')
    $p = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ id = $PackageId } -Query 'SELECT PackageId, Kind, Status, HandledAtUtc FROM eps.WorkPackage WHERE PackageId = @id')[0]
    if (-not $p) { return @{ Ok = $false; Status = 404; Reason = "no work package $PackageId" } }
    if ("$($p.Kind)" -ne 'AdSetAttribute' -or "$($p.Status)" -ne 'Failed') { return @{ Ok = $false; Status = 409; Reason = "package $PackageId is $($p.Kind) / $($p.Status) - only a FAILED tag change can be marked as handled" } }
    if (-not ($p.HandledAtUtc -is [DBNull]) -and $null -ne $p.HandledAtUtc) { return @{ Ok = $false; Status = 409; Reason = "package $PackageId was marked as handled already" } }
    $r = "$Reason".Trim(); if ($r.Length -gt 1000) { $r = $r.Substring(0, 1000) }
    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $PackageId; by = $Actor; r = $r } -Query "UPDATE eps.WorkPackage SET HandledAtUtc = SYSUTCDATETIME(), HandledBy = @by, HandledReason = @r WHERE PackageId = @id AND Status = 'Failed' AND HandledAtUtc IS NULL")
    if ($n -ne 1) { return @{ Ok = $false; Status = 409; Reason = "package $PackageId was not marked (it changed just now)" } }
    @{ Ok = $true; Status = 200; Reason = "package $PackageId marked as handled - it no longer counts as failed on this page, the Overview or the Operations badge (it stays in the history)" }
}

function Get-EpsOnboardFixCommands {
    <#
      ADMIN-WALK-2 N6: Get started's "Fix it" commands for THIS install - runnable, with this install's values filled in
      (as the Hybrid worker page's), never "-?". What the web app cannot know (the sender mailbox, the recipients when
      not set) stays a <placeholder>. @{ <step key> = @{ script; command; who } }
    #>
    # 2.1.90 UX-B (owner 2026-12-05 "... or cmdlets on how t fix"): also -Sender (Mail.Sender, filled in when set) and
    # -ConnectionString (the hybrid worker's three commands, as the Hybrid worker page builds them); new keys: graph (one
    # Graph permission - the page puts the row's permission in place of <permission>), exchange (Grant-EpsEnginePermissions
    # -Exchange covers the Exchange right: Exchange.ManageAsApp + the role), aus (AdministrativeUnit.ReadWrite.All), hybrid
    # 2.1.135 D14a: -InstallPlace (Get-EpsInstallPlace) fills the subscription id and resource group the web app does not hold
    param([string]$TenantId = '', [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$Recipients = '', [string]$Sender = '', [string]$ConnectionString = '', $InstallPlace = $null)
    if ($InstallPlace) { if (-not $SubscriptionId) { $SubscriptionId = "$($InstallPlace.SubscriptionId)" }; if (-not $ResourceGroup) { $ResourceGroup = "$($InstallPlace.ResourceGroup)" } }
    $base = 'https://invardia.com/support/eps'
    $line = { param($script, $args0) "Invoke-WebRequest $base/$script.ps1 -OutFile .\$script.ps1; .\$script.ps1 $args0" }
    $t = if ($TenantId) { $TenantId } else { '<tenant id>' }; $s = if ($SubscriptionId) { $SubscriptionId } else { '<subscription id>' }
    $rg = if ($ResourceGroup) { " -ResourceGroup $ResourceGroup" } else { '' }
    if ($Recipients -match '^\s*\[') { $Recipients = try { @($Recipients | ConvertFrom-Json) -join ',' } catch { '' } }
    # 2.1.91 (review Y of 2.1.90): -Recipients is [string[]] and each entry must be ONE address - one quoted item per
    # address ('a@x','b@y'), never one string "a@x,b@y" (Initialize-EpsMailSender refused that as not a mail address)
    # 2.1.91 (review Z1 of 2.1.91): a value goes into a command a Global Administrator copies and runs - ONLY a plain address
    # (ASCII letters, digits, . _ % + - and one @) is written in; anything else (a quote of ANY kind - PowerShell also reads
    # the typographic quotes U+2018-U+201B as single quotes - spaces, $, parentheses) is left out and the placeholder stands
    $plain = '^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
    $rcList = @("$Recipients" -split '[,;\s]+' | Where-Object { $_ -cmatch $plain })
    $rc = if ($rcList.Count) { (@($rcList | ForEach-Object { "'$_'" })) -join ',' } else { "'<alerts@contoso.com>'" }
    $sd = if ("$Sender".Trim() -cmatch $plain) { "'$("$Sender".Trim())'" } else { "'<eps-alerts@contoso.com>'" }
    $grantWho = 'a Global Administrator (or Privileged Role Administrator)'
    [ordered]@{
        rights = [ordered]@{ script = 'Grant-EpsEnginePermissions'; who = $grantWho
            command = & $line 'Grant-EpsEnginePermissions' "-TenantId $t -SubscriptionId $s$rg" }
        graph = [ordered]@{ script = 'Grant-EpsEnginePermissions'; who = $grantWho
            command = & $line 'Grant-EpsEnginePermissions' "-TenantId $t -SubscriptionId $s$rg -GraphPermission <permission>"
            # 2.1.158: the grant window's command - the same, but it prints the downloaded script's version before it runs it
            grantCommand = "Invoke-WebRequest $base/Grant-EpsEnginePermissions.ps1 -OutFile .\Grant-EpsEnginePermissions.ps1; 'Script version:'; (Select-String -Path .\Grant-EpsEnginePermissions.ps1 -Pattern 'EpsStandaloneVersion =' -List).Line; .\Grant-EpsEnginePermissions.ps1 -TenantId $t -SubscriptionId $s$rg -GraphPermission <permission>" }
        apps = [ordered]@{ script = 'Grant-EpsEnginePermissions'; who = 'a Global Administrator (or Cloud Application Administrator)'
            command = & $line 'Grant-EpsEnginePermissions' "-TenantId $t -SubscriptionId $s$rg -TemplateApps" }
        exchange = [ordered]@{ script = 'Grant-EpsEnginePermissions'; who = $grantWho
            command = & $line 'Grant-EpsEnginePermissions' "-TenantId $t -SubscriptionId $s$rg -Exchange" }
        aus = [ordered]@{ script = 'Grant-EpsEnginePermissions'; who = $grantWho
            command = & $line 'Grant-EpsEnginePermissions' "-TenantId $t -SubscriptionId $s$rg -GraphPermission AdministrativeUnit.ReadWrite.All" }
        # 2.1.135 D14a (owner 2026-12-14 "why do i need to apply a azure sub to create a mailbox"): the resource group only when it
        # is not the default rg-eps (the script finds rg-eps by itself), and one line on what the subscription is for
        mail = [ordered]@{ script = 'Initialize-EpsMailSender'; who = 'an Exchange administrator'
            command = & $line 'Initialize-EpsMailSender' "-TenantId $t -SubscriptionId $s -Sender $sd -Recipients $rc$(if ($ResourceGroup -and $ResourceGroup -ne 'rg-eps') { " -ResourceGroup $ResourceGroup" })"
            note = $script:EpsMailSubscriptionNote }
        hybrid = [ordered]@{ script = 'Install-EpsHybridWorker'; who = 'an AD admin, then a server admin on the worker, then anyone allowed to start a job in the install''s resource group'
            steps = @(Get-EpsWorkerSetup -ConnectionString $ConnectionString -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) }
    }
}

$script:EpsMailSubscriptionNote = 'The subscription (and resource group) is where Entra Policy Suite is installed: the script finds its engine identity there and lets it send from the mailbox. The mailbox itself is made in Exchange Online.'

function Get-EpsInstallPlace {
    <#
      2.1.135 D14a (owner 2026-12-14: "why do i need to apply a azure sub to create a mailbox"): where this install lives - its
      subscription id and resource group - for the script commands the pages show. The engine jobs hold them in their
      environment (EPS_SUBSCRIPTION_ID / EPS_RESOURCE_GROUP); the web app does not, so it reads them from the newest System
      Documentation the update job stored (eps.SystemDoc, its summary - SELECT only, a table the web role already reads).
      Never throws: @{ SubscriptionId; ResourceGroup } - '' = not known (the command then keeps its <placeholder>).
    #>
    param([string]$ConnectionString = '')
    $s = "$env:EPS_SUBSCRIPTION_ID"; $g = "$env:EPS_RESOURCE_GROUP"
    if ((-not $s -or -not $g) -and $ConnectionString) {
        try {
            $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT TOP (1) JSON_VALUE(DocJson, ''$.parts.summary.subscription'') AS Sub, JSON_VALUE(DocJson, ''$.parts.summary.resourceGroup'') AS Rg FROM eps.SystemDoc WHERE ISJSON(DocJson) = 1 ORDER BY Id DESC')[0]
            if ($r) {
                if (-not $s -and "$($r.Sub)" -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})') { $s = $Matches[1] }
                if (-not $g) { $g = "$($r.Rg)" }
            }
        } catch { }
    }
    # only a plain id and a plain resource group name are ever written into a command a person copies and runs
    @{ SubscriptionId = $(if ($s -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { $s.ToLowerInvariant() } else { '' })
       ResourceGroup = $(if ($g -match '^[A-Za-z0-9._-]{1,90}$' -and $g -notmatch '\.$') { $g } else { '' }) }
}

function Get-EpsWorkerSetup {
    <#
      "Add a worker": the three commands for THIS install, in order, with this install's values filled in (the database,
      the tenant, the subscription and resource group where the web app knows them) - each a self-contained script at
      invardia.com/support/eps/. What is not known here stays a <placeholder> the person fills in.
    #>
    param([string]$ConnectionString = '', [string]$TenantId = '', [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$Environment = '')
    $sqlServer = if ($ConnectionString -match '(?i)Server\s*=\s*(tcp:)?(?<s>[a-z0-9-]+\.database\.windows\.net)') { $Matches.s } else { '<name>.database.windows.net' }
    # DB-NAME-1 (2.1.92): a new install's database is sqldb-eps - the worker command names it; 'eps' (every older install)
    # is the worker script's default and stays out of the command
    $dbArg = if ($ConnectionString -match '(?i)(^|;)\s*(Database|Initial Catalog)\s*=\s*(?<d>[A-Za-z0-9_-]{1,128})\s*(;|$)' -and $Matches.d -ne 'eps') { " -Database $($Matches.d)" } else { '' }
    $base = 'https://invardia.com/support/eps'
    # download the one self-contained file, then run it (a file keeps its #Requires lines - Install needs an elevated shell)
    $line = { param($script, $args0) "Invoke-WebRequest $base/$script.ps1 -OutFile .\$script.ps1; .\$script.ps1 $args0" }
    $t = if ($TenantId) { $TenantId } else { '<tenant id>' }; $s = if ($SubscriptionId) { $SubscriptionId } else { '<subscription id>' }
    @(
        [ordered]@{ step = 1; script = 'Initialize-EpsHybridWorkerAd'; where = 'An AD admin, on any domain-joined machine'
            what = 'Gives the worker the right to write EXACTLY the tag attributes you choose on user (and, for device tags, computer) objects, at the domain root - through the group <gMSA>-PermissionGroup (the gMSA its only member), nothing else. Without -Apply it only shows the plan.'
            needs = 'A gMSA your AD admin created for the worker computer (the domain needs a KDS root key); the tag attributes you use.'
            command = & $line 'Initialize-EpsHybridWorkerAd' "-Gmsa 'gmsa-eps' -Attributes <extensionAttribute6, extensionAttribute7> -Apply" }
        [ordered]@{ step = 2; script = 'Install-EpsHybridWorker'; where = 'On the worker: a domain-joined Windows server (an Azure VM or an Azure Arc-enabled server), elevated'
            what = 'Copies the worker, locks its folder down, writes worker.json (the database and the worker''s name - no secret) and registers the scheduled task ''EntraPolicySuite Hybrid Worker'' (every 5 minutes, as the gMSA). -WhatIf shows every step.'
            needs = 'PowerShell 7; the machine''s managed identity (a VM: Identity on; Arc: built in); the gMSA from step 1.'
            command = & $line 'Install-EpsHybridWorker' "-GmsaName '<DOMAIN>\gmsa-eps`$' -SqlServer $sqlServer$dbArg$(if ($Environment) { " -Environment $Environment" })" }
        [ordered]@{ step = 3; script = 'Grant-EpsHybridWorkerAccess'; where = 'Anyone allowed to start a job in the install''s resource group (a browser sign-in)'
            what = 'Gives the worker machine''s managed identity access to the database, in the worker role only (the work packages, its heartbeat, the AD group snapshots).'
            needs = 'The client id of the worker machine''s managed identity (a VM: Identity in the portal; Arc: the server''s enterprise application).'
            command = & $line 'Grant-EpsHybridWorkerAccess' "-TenantId $t -SubscriptionId $s -WorkerClientId <client id>$(if ($ResourceGroup) { " -ResourceGroup $ResourceGroup" })" }
    )
}

