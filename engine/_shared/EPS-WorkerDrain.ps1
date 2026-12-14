# EntraPolicySuite -- the hybrid worker DRAIN state (2.1.120; owner decision 1ae9f825, 2026-12-11: "Patch tonight; jobs restart
# by themselves within a minute; PIM and EPS build a drain switch"; framework HYBRID-WORKER-1 "drain", Invardia's ruling agreed
# with PIM). Two ways in: the PATCH FLOW on the worker server drains before it patches (Invoke-EpsWorkerDrain.ps1 -Wait, the
# worker's own identity through eps.SetWorkerDrainFromWorker), or an Admin drains by hand (Home > Jobs & schedule > Hybrid worker,
# worker.drain, applied by the engine). The worker takes no new work package (its claim refuses itself in SQL), lets the one it
# writes finish and puts the claimed-but-not-started ones back in the queue; work queued meanwhile waits and runs after the
# drain ends. Every drain CLEARS ITSELF: at the worker's first cycle after its server restarted (the patch), or when its hold
# passes (DrainHoldUntilUtc: the wait + the hold, default 15 + 60 min) - each recorded with the reason; Undrain by hand stays.
# The state (the page, the heartbeat's WorkerDrain, the patch flow's wait): active | draining | drained (running ALWAYS 0) |
# timed-out (the wait ended with running > 0: the count left, the deadline passed). Not read (an older worker, or one that never
# answered within the wait) = $null - never a guessed "active" or "drained".
# Loaded by EPS-WorkerPage.ps1 (web app, engine) and EPS-HybridWorker.ps1 (the worker, its patch-flow command). SQL: SELECT only.

Set-StrictMode -Off
$script:EpsWorkerDrainWaitDefault = 15
$script:EpsWorkerDrainWaitMax = 240
$script:EpsWorkerDrainHoldDefault = 60
$script:EpsWorkerDrainHoldMax = 480
# a claim the worker has not renewed for this long is not "running" (the worker's own -StaleMinutes: such a claim is taken again)
$script:EpsWorkerClaimStaleMinutes = 30
# a drain that lasts longer than this is a warning on Home and Jobs (the auto-clear covers most cases - say it when it does not)
$script:EpsWorkerDrainLongHours = 3

function Get-EpsWorkerDrainView {
    <# PURE. One worker's drain state from its heartbeat row - the request (DrainRequestedUtc / DrainDeadlineUtc /
       DrainHoldUntilUtc / DrainSource / DrainChangedUtc / DrainChangedBy, the engine's or the patch flow's), the last clear
       (DrainClearedUtc / DrainClearedReason) and the worker's own report of its last check (DrainSeenState / DrainSeenSinceUtc /
       DrainSeenRequestUtc = the request it SAW) - and the LIVE work: -Running = its claims not older than the claim stale time,
       -LastDoneUtc = the newest package it finished.
       -> [ordered]@{ worker; state; sinceUtc; running; deadlineUtc; requestedUtc; holdUntilUtc; source; changedBy; clearedUtc;
          clearedReason; text } or $null.
       active     no drain asked. Since: the worker's own report, or the last clear / undrain. Never reported by the worker and
                  never drained = $null (an older worker: not read).
       draining   asked; running > 0 before the deadline - or running 0 but the worker has not confirmed THIS request yet.
       drained    asked, running 0 AND the worker's last check saw exactly this request (DrainSeenRequestUtc =
                  DrainRequestedUtc - no clock compared, so a drain / undrain / drain race never counts an old answer).
       timed-out  asked, the deadline passed with running > 0 (the count left; deadlineUtc = the passed deadline).
       Asked, the deadline passed, running 0 and never confirmed: $null (the worker did not answer - not read). #>
    param([Parameter(Mandatory)]$Worker, [int]$Running = 0, $LastDoneUtc = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $get = { param($n) $v = if ($Worker -is [System.Collections.IDictionary]) { $Worker[$n] } else { $Worker.$n }; if ($v -is [DBNull]) { $null } else { $v } }
    $dt = { param($v) if ($v -is [datetime]) { [datetime]::SpecifyKind($v, 'Utc') } else { $null } }
    $req = & $dt (& $get 'DrainRequestedUtc'); $dl = & $dt (& $get 'DrainDeadlineUtc'); $chg = & $dt (& $get 'DrainChangedUtc')
    $hold = & $dt (& $get 'DrainHoldUntilUtc'); $clr = & $dt (& $get 'DrainClearedUtc')
    $seen = "$(& $get 'DrainSeenState')"; $seenSince = & $dt (& $get 'DrainSeenSinceUtc'); $seenReq = & $dt (& $get 'DrainSeenRequestUtc')
    $last = & $dt $(if ($LastDoneUtc -is [DBNull]) { $null } else { $LastDoneUtc })
    $run = [int][math]::Min(999, [math]::Max(0, $Running))
    $o = [ordered]@{ worker = "$(& $get 'WorkerName')"; state = $null; sinceUtc = $null; running = $run; deadlineUtc = $null; requestedUtc = $req; holdUntilUtc = $hold
        source = "$(& $get 'DrainSource')"; changedBy = "$(& $get 'DrainChangedBy')"; clearedUtc = $clr; clearedReason = "$(& $get 'DrainClearedReason')"; text = '' }
    $hm = { param($t) "$($t.ToString('yyyy-MM-dd HH:mm'))Z" }
    if (-not $req) {
        $o.state = 'active'
        $o.sinceUtc = if ($seen -eq 'active' -and $seenSince -and (-not $chg -or $seenSince -ge $chg)) { $seenSince } elseif ($chg) { $chg } elseif ($seen -eq 'active' -and $seenSince) { $seenSince } else { $null }
        if (-not $o.sinceUtc) { return $null }
        # the last change was the drain clearing itself (the worker's own identity) - said until the next drain
        $o.text = if ($clr -and $chg -and $clr -eq $chg -and $o.changedBy -like 'worker:*') { "takes new work again - the drain cleared itself $(& $hm $clr) ($($o.clearedReason))" }
                  elseif ($chg -and $o.sinceUtc -eq $chg) { "takes new work again (undrained $(& $hm $chg) by $($o.changedBy)) - from its next cycle (every 5 minutes)" }
                  else { 'takes new work' }
        return $o
    }
    if (-not $dl) { $dl = $req.AddMinutes($script:EpsWorkerDrainWaitDefault) }
    $o.deadlineUtc = $dl
    $by = if ($o.source -eq 'patch-flow') { 'the patch flow on the worker server' } else { "$($o.changedBy)" }
    $clears = if ($hold) { " It clears itself at the worker's first cycle after the server restarts, or at $(& $hm $hold)." } else { '' }
    $ack = ($seen -eq 'draining' -and $seenReq -and $seenReq -eq $req)
    if ($run -gt 0) {
        if ($NowUtc -lt $dl) {
            $o.state = 'draining'; $o.sinceUtc = $req
            $o.text = "draining (asked by $by): takes no new work, $run job(s) still running - waits for them until $(& $hm $dl). Do not patch yet."
        } else {
            $o.state = 'timed-out'; $o.sinceUtc = $dl
            $o.text = "timed out at $(& $hm $dl) with $run job(s) still running - do NOT patch the server now: wait until they finish (it then says drained), or undrain.$clears"
        }
        return $o
    }
    if ($ack) {
        $since = $req
        foreach ($t in @($seenSince, $last)) { if ($t -and $t -gt $since) { $since = $t } }
        $o.state = 'drained'; $o.sinceUtc = $since
        $o.text = "drained (asked by $by): nothing running and no new work taken - safe to patch or restart the server.$clears"
        return $o
    }
    if ($NowUtc -lt $dl) {
        $o.state = 'draining'; $o.sinceUtc = $req
        $o.text = "draining (asked by $by): waits for the worker to confirm at its next cycle (every 5 minutes; at the latest $(& $hm $dl)). Do not patch yet."
        return $o
    }
    $null
}

function Get-EpsWorkerDrainViews {
    <# The drain state of every worker (-WorkerName: only that one) - web app: the page; engine: the heartbeat's WorkerDrain; the
       worker: its patch-flow wait. ONE query, seekable per worker (IX_WorkPackage_ClaimedBy: its live claims and its newest
       finished package - reviewer D, never a scan of the queue); SQL's own clock is the read's "now" unless -NowUtc is given.
       -> [ordered]@{ <WorkerName> = view or $null } in name order. Throws when SQL cannot be read (the caller leaves the field
       out). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$WorkerName = '', [Nullable[datetime]]$NowUtc = $null)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ w = $(if ($WorkerName) { $WorkerName } else { [DBNull]::Value }); m = $script:EpsWorkerClaimStaleMinutes } -Query @'
SELECT h.WorkerName, h.DrainRequestedUtc, h.DrainDeadlineUtc, h.DrainHoldUntilUtc, h.DrainSource, h.DrainChangedUtc, h.DrainChangedBy, h.DrainClearedUtc, h.DrainClearedReason,
       h.DrainSeenState, h.DrainSeenSinceUtc, h.DrainSeenUtc, h.DrainSeenRequestUtc, ISNULL(r.Running, 0) AS Running, d.LastDoneUtc, SYSUTCDATETIME() AS SqlNowUtc
FROM eps.WorkerHeartbeat h
OUTER APPLY (SELECT COUNT(*) AS Running FROM eps.WorkPackage p WHERE p.ClaimedBy = h.WorkerName AND p.Status = N'Claimed' AND p.ClaimedAtUtc >= DATEADD(MINUTE, -@m, SYSUTCDATETIME())) r
OUTER APPLY (SELECT MAX(x.DoneAtUtc) AS LastDoneUtc FROM (SELECT MAX(p.DoneAtUtc) AS DoneAtUtc FROM eps.WorkPackage p WHERE p.ClaimedBy = h.WorkerName AND p.Status = N'Done'
             UNION ALL SELECT MAX(p.DoneAtUtc) FROM eps.WorkPackage p WHERE p.ClaimedBy = h.WorkerName AND p.Status = N'Failed') x) d
WHERE @w IS NULL OR h.WorkerName = @w
ORDER BY h.WorkerName
'@)
    $out = [ordered]@{}
    foreach ($w in $rows) {
        $now = if ($null -ne $NowUtc) { [datetime]$NowUtc } else { [datetime]::SpecifyKind([datetime]$w.SqlNowUtc, 'Utc') }
        $out["$($w.WorkerName)"] = Get-EpsWorkerDrainView -Worker $w -Running ([int]$w.Running) -LastDoneUtc $w.LastDoneUtc -NowUtc $now
    }
    $out
}

function Get-EpsWorkerDrainCell {
    <# PURE. What the Hybrid worker page shows in a worker's Drain cell and whether its Drain button works (admin walk-through,
       2.1.120): the state in words ("not reported yet" - never a bare "unknown") and, when the worker cannot honour a drain,
       why the button is greyed: an older worker (the refusal is in the worker's own claim, from 2.1.120 on) or one that does
       not report. -Worker: the page row (version, stale, drainRequested); -View: Get-EpsWorkerDrainView or $null.
       -> [ordered]@{ label; canDrain; needs } #>
    param([Parameter(Mandatory)]$Worker, $View = $null)
    $get = { param($n) if ($Worker -is [System.Collections.IDictionary]) { $Worker[$n] } else { $Worker.$n } }
    $label = if ($View) { if ("$($View.state)" -eq 'timed-out') { 'timed out' } else { "$($View.state)" } } elseif (& $get 'drainRequested') { 'asked - not confirmed' } else { 'not reported yet' }
    $vm = [regex]::Match("$(& $get 'version')", '^\s*(\d+)\.(\d+)\.(\d+)')
    $old = -not $vm.Success -or ([version]"$($vm.Groups[1].Value).$($vm.Groups[2].Value).$($vm.Groups[3].Value)") -lt [version]'2.1.120'
    $needs = if (& $get 'drainRequested') { '' } elseif ($old) { 'needs: worker 2.1.120 (updates itself hourly)' } elseif (& $get 'stale') { 'needs: the worker reporting' } else { '' }
    [ordered]@{ label = $label; canDrain = (-not $needs); needs = $needs }
}

function Get-EpsWorkerDrainLine {
    <# PURE. A drained / draining worker in one line for Home, Jobs & schedule and the warnings list (admin walk-through
       2.1.120): "drained since <time> - <n> AD changes waiting - Undrain on the Hybrid worker page", and long = the drain has
       lasted more than $script:EpsWorkerDrainLongHours hours (the auto-clear covers most cases - say it when it did not).
       -RequestedUtc: when the drain was asked; -View: Get-EpsWorkerDrainView or $null; -Waiting: the AD changes waiting.
       -> [ordered]@{ name; state; sinceUtc; waiting; long; title; text } #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][datetime]$RequestedUtc, $View = $null, [int]$Waiting = 0, $HoldUntilUtc = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $req = [datetime]::SpecifyKind($RequestedUtc, 'Utc')
    $st = if ($View) { "$($View.state)" } else { 'not confirmed' }
    $since = if ($View -and $View.sinceUtc -is [datetime]) { [datetime]::SpecifyKind($View.sinceUtc, 'Utc') } else { $req }
    $long = ($NowUtc - $req).TotalHours -gt $script:EpsWorkerDrainLongHours
    $what = switch ($st) { 'drained' { 'drained' } 'draining' { 'draining' } 'timed-out' { "timed out with $([int]$View.running) job(s) running" } default { 'drain asked, not confirmed by the worker' } }
    $title = "The hybrid worker $Name is $(if ($st -eq 'drained') { 'drained' } elseif ($st -eq 'timed-out') { 'drain timed out' } elseif ($st -eq 'draining') { 'draining' } else { 'asked to drain' })$(if ($long) { " - for more than $($script:EpsWorkerDrainLongHours) hours" })"
    $text = "$what since $($since.ToString('yyyy-MM-dd HH:mm'))Z - $Waiting AD change(s) waiting - Undrain on the Hybrid worker page."
    if ($long) {
        $hold = if ($HoldUntilUtc -is [datetime]) { " or at $(([datetime]::SpecifyKind($HoldUntilUtc, 'Utc')).ToString('yyyy-MM-dd HH:mm'))Z" } else { '' }
        $text += " It has lasted more than $($script:EpsWorkerDrainLongHours) hours: a drain clears itself after the worker server restarts$hold - if the patch is done, undrain it."
    }
    [ordered]@{ name = $Name; state = $st; sinceUtc = $since.ToString('o'); waiting = $Waiting; long = [bool]$long; title = $title; text = $text }
}