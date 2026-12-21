# EntraPolicySuite -- the ENGINE's side of configuration (SEC-AUDIT-1 S1): the web app never writes configuration; it queues
# the requester's signed request (Job = Config) and the engine applies it here, through the web route's own handler, as
# the requester. Loaded by the engine (job-entry) only - never by the web app (it calls Graph).
# Dot-source EPS-SqlStore, EPS-Graph, EPS-WebAuth, EPS-Audit, EPS-Settings, EPS-Rules and EPS-WebApi first.

Set-StrictMode -Off
# 2.1.104 WRITE-RIGHT-BEFORE-SAVE-1: the settings PUT this file runs checks the write right (Get-EpsSettingWriteRightCheck,
# EPS-Onboarding.ps1) - loaded here when the caller has not loaded it, so the handler never fails on a missing library
if (-not (Get-Command Get-EpsSettingWriteRightCheck -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'EPS-Onboarding.ps1') }

# the person's object id for an access grant (the engine reads Entra; a test sets its own): $null = no such user
$script:EpsResolveUserObjectId = { param($upn) try { [string](Invoke-EpsGraph -Path "users/$([uri]::EscapeDataString($upn))?`$select=id").id } catch { if ("$_" -match '-> 404') { $null } else { throw } } }

function Update-EpsWebAccessObjectIds {
    # the engine binds every grant that has no object id yet (grants from before 2.0.8, Set-EpsWebAccess without one) to
    # the person's object id - the web app no longer pins a name to the first token that carries it. Returns the count.
    param([Parameter(Mandatory)][string]$ConnectionString)
    $n = 0
    foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Principal FROM eps.WebAccess WHERE ObjectId IS NULL')) {
        $oid = & $script:EpsResolveUserObjectId ([string]$r.Principal)
        if ($oid) { $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ p = [string]$r.Principal; o = [guid]$oid } -Query 'UPDATE eps.WebAccess SET ObjectId = @o WHERE Principal = @p AND ObjectId IS NULL') }
    }
    $n
}

# ---- 2.1.135 D10 (DESIGN §15.3, owner 2026-12-14 "creating a few groups in delta mode should take max 1 min"; Invardia as framework
# owner 2026-12-14): THE ONE Config apply loop - run by the Config job (caj-eps-config) AND by the wake job (caj-eps-wake) after
# its engine check, so a save no longer waits for a second cold start. Both are the engine identity (id-eps-engine): no new right.
$script:EpsConfigLinger = @{ Seconds = 25; PollSeconds = 2; WakeMaxSeconds = 60; WaitingMaxSeconds = 720 }
# the claim of the next Config request (2.1.135 D10): the OLDEST first; a Dispatched one always (as before), a Pending one only
# when @p = 1 (the caller checked the update hold itself); never one of a person whose earlier request another execution is
# applying right now (one person's clicks stay in order with two executions - READCOMMITTEDLOCK: the committed row, never a
# snapshot from before the other execution's claim); the request names this run (RunId).
# 2.1.135 (2.1.134 review A LOW): never a person's request while an EARLIER one of theirs still waits (Pending / Dispatched) -
# with READPAST a row another execution is claiming is skipped, so without this the later click could overtake it. A waiting
# row older than a day no longer blocks (a stranded row never stops a person for good).
# 2.1.136 (owner 2026-12-15, "4 changes in the background" stayed on Applying): the UPDATE names eps.JobRequest itself, never a CTE.
# The engine holds UPDATE on named columns only (sql/eps-grants.json): 2.1.135's UPDATE through a CTE is denied with those grants,
# this form is not (tests/Test-EpsSaveSpeed.ps1 runs both as eps_engine). Likely why: the CTE exposed columns the engine may not
# update (Mode, Scope - denied in sql/eps-schema.sql).
# (2.1.138) the earlier-waiting rule stands in BOTH places: in x (else one person's blocked newest row, picked as the oldest, would stop
# everybody's claims) and on the updated row (the committed state). It also closes the update-hold flip: a run without Pending rights
# leaves a person's newer Dispatched request while an older Pending one waits.
$script:EpsConfigClaimSql = @'
UPDATE TOP (1) q SET Status = N'Running', RunId = @r, UpdatedAtUtc = SYSUTCDATETIME(), SignedToken = NULL
OUTPUT INSERTED.RequestId, INSERTED.Mode, INSERTED.Scope, INSERTED.RequestedBy, DELETED.SignedToken, INSERTED.SignedVerifiedAtUtc, INSERTED.CorrelationId
FROM eps.JobRequest q WITH (READPAST, UPDLOCK, ROWLOCK)
WHERE q.Job = N'Config' AND (q.Status = N'Dispatched' OR (@p = 1 AND q.Status = N'Pending'))
  AND q.RequestId = (SELECT TOP (1) x.RequestId FROM eps.JobRequest x
      WHERE x.Job = N'Config' AND (x.Status = N'Dispatched' OR (@p = 1 AND x.Status = N'Pending'))
        AND NOT EXISTS (SELECT 1 FROM eps.JobRequest o WHERE o.Job = N'Config' AND o.Status = N'Running' AND o.RequestedBy = x.RequestedBy AND o.UpdatedAtUtc > DATEADD(MINUTE, -10, SYSUTCDATETIME()))
        AND NOT EXISTS (SELECT 1 FROM eps.JobRequest e WHERE e.Job = N'Config' AND e.Status IN (N'Pending', N'Dispatched') AND e.RequestedBy = x.RequestedBy AND e.RequestId <> x.RequestId AND e.RequestedAtUtc < x.RequestedAtUtc AND e.RequestedAtUtc > DATEADD(DAY, -1, SYSUTCDATETIME()))
      ORDER BY x.RequestedAtUtc, x.RequestId)
  AND NOT EXISTS (SELECT 1 FROM eps.JobRequest o WITH (READCOMMITTEDLOCK) WHERE o.Job = N'Config' AND o.Status = N'Running' AND o.RequestedBy = q.RequestedBy AND o.UpdatedAtUtc > DATEADD(MINUTE, -10, SYSUTCDATETIME()))
  AND NOT EXISTS (SELECT 1 FROM eps.JobRequest e WITH (READCOMMITTEDLOCK) WHERE e.Job = N'Config' AND e.Status IN (N'Pending', N'Dispatched') AND e.RequestedBy = q.RequestedBy AND e.RequestId <> q.RequestId AND e.RequestedAtUtc < q.RequestedAtUtc AND e.RequestedAtUtc > DATEADD(DAY, -1, SYSUTCDATETIME()));
'@

# 2.1.136: how the text of a run that could not take a saved change starts (EPS-Uplink.ps1 Test-EpsConfigClaimRefused reads it)
$script:EpsConfigClaimFailText = 'saved changes could not be taken from the queue: '
# 2.1.136: the dispatched Config requests nobody has taken yet (the Config job does not end while there are any)
$script:EpsConfigWaitingSql = "SELECT COUNT(*) FROM eps.JobRequest WHERE Job = N'Config' AND Status = N'Dispatched'"

function Test-EpsConfigPendingAllowed {
    # 2.1.135 D10 item 3: may a Config apply take a PENDING request itself (one the engine check has not dispatched)? Only while no
    # update holds the dispatch - the normal / image-only hold (Test-EpsUpdateHold) and the forced one (Test-EpsForceHold), the
    # same two the engine check reads before it dispatches. Never throws: a failed read = not now (the engine check decides).
    # 2.1.135 (2.1.134 review A LOW): it FAILS CLOSED as this comment says - Test-EpsUpdateHold and Test-EpsForceHold answer "no hold"
    # on a failed read (right for the engine check, which must never stop on it), so this reads the update hold itself (a throw =
    # not now), refuses when the forced-update state row cannot be read, and a missing library is "not now" too.
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        foreach ($c in 'Get-EpsUpdateHoldSql', 'Get-EpsForceState', 'Test-EpsForceHold') { if (-not (Get-Command $c -ErrorAction SilentlyContinue)) { return $false } }
        if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query (Get-EpsUpdateHoldSql)) -gt 0) { return $false }
        if (-not (Get-EpsForceState -ConnectionString $ConnectionString).Read) { return $false }
        if (Test-EpsForceHold -ConnectionString $ConnectionString) { return $false }
        $true
    } catch { $false }
}

function Test-EpsPendingRedoAfter {
    <# PURE. 2.1.151 PENDING-QUEUE-1: does this applied change carry the held work on? A setting change, a commit (approval) of the
       commit queue, an approval on Pending changes or of a targeting proposal / Intune change. Never a read. #>
    param([string]$Method, [string]$Path)
    if ("$Method" -notin 'POST', 'PUT', 'PATCH') { return $false }
    "$Path" -match '^/api/(settings(/|$)|targeting/settings|queue/commit$|pending/approve$|targeting/.*/(approve|grant)$)'
}
function Get-EpsConfigPublicText {
    # PURE. A request's answer as the run (open to Readers) and the container's log may carry it. 2.1.157: the answer of a request about a
    # Temporary Access Pass names people - there only a general text; the answer itself stays with the request, and in the audit
    param([string]$Path, [string]$Status, [string]$Text)
    if ("$Path" -notmatch '^/api/(authreg|breakglass)/tap(/|$)') { return $Text }
    if ($Status -eq 'Done') { return 'a Temporary Access Pass request was completed - the person who asked sees the result on the page' }
    'a Temporary Access Pass request was not completed - the person who asked sees why on the page'
}
function Limit-EpsRequestText {
    # PURE. A request's answer cut to -Max characters. 2.1.157 (API review B): the sentence about a right that is still granted, with the
    # command that takes it away, is never cut - the text before it gives way
    param([string]$Text, [int]$Max = 1000)
    if ($Text.Length -le $Max) { return $Text }
    $i = $Text.LastIndexOf(' The right granted for this change ('); $tail = if ($i -ge 0) { $Text.Substring($i) } else { '' }
    if ($tail.Length -gt $Max - 100) { $tail = '' }
    $Text.Substring(0, $Max - 3 - $tail.Length) + '...' + $tail
}

function Get-EpsRequestEndJson {
    # PURE. 2.1.160: how a request ended, as data (eps.JobRequest.EndJson), from the route's answer: partial, notShown, state (unsure | different), why (what is
    # not done) and end (the parts of a move, the count of a renaming). '' = nothing more to say than its status. A request about a Temporary Access Pass
    # names people: only its state is kept
    param([string]$Path, $Body)
    if ($null -eq $Body) { return '' }
    $o = [ordered]@{}; $st = "$($Body.state)"
    if ($Body.partial -eq $true) { $o.state = 'partial' } elseif ($st -in 'unsure', 'different') { $o.state = $st } elseif ($Body.notShown -eq $true) { $o.state = 'notShown' }
    if ($st -in 'unsure', 'different') { $o.stop = $st }
    if ($Body.notShown -eq $true) { $o.notShown = $true }
    if ("$Path" -notmatch '^/api/(authreg|breakglass)/tap(/|$)') {
        if (($o.state -or $Body.end -is [System.Collections.IDictionary]) -and "$($Body.why)") { $o.why = "$($Body.why)" }
        if ($Body.end -is [System.Collections.IDictionary]) { foreach ($k in 'done', 'total', 'parts', 'short') { if ($null -ne $Body.end[$k] -and ($k -ne 'short' -or "$($Body.end[$k])")) { $o[$k] = $Body.end[$k] } } }
        # 2.1.161 STRENGTH-IN-PLACE-1: the strength's "Create it" goes on in its own dialog - the change it prepared (switchId), and what the run made and read back
        # (made: name, id, result) - only for these two answers
        if ("$Path" -in '/api/onboarding/strengths', '/api/targeting/intune/grant') {
            $sw0 = if ("$($Body.switchId)" -match '^\d{1,18}$') { "$($Body.switchId)" } elseif ($Body.end -is [System.Collections.IDictionary] -and "$($Body.end['switchId'])" -match '^\d{1,18}$') { "$($Body.end['switchId'])" } else { '' }
            if ($sw0) { $o.switchId = $sw0 }
            if ($Body.end -is [System.Collections.IDictionary] -and $null -ne $Body.end['made']) { $o.made = @($Body.end['made']) }
        }
    }
    if ($o.Count) { $o | ConvertTo-Json -Depth 5 -Compress } else { '' }
}

function Get-EpsRequestEndKind {
    <# PURE. 2.1.160: how ONE change a person asked for ended, for the run and for Invardia:
         done | partly | notShown            it was applied (partly: a part is not done; notShown: Microsoft took it, but does not show it yet)
         refused                             Entra Policy Suite refused it (a role, a limit, a value): the check did its job
         msRefused | msRight | msPause       Microsoft refused it (it exists, it is used, a value) | the engine lacks a right there | Microsoft slowed it down or did not answer
         msBad                               Microsoft refused a call it could not read (400 ...): not the person's fault and not a failed job - the product's to correct
         failed                              it failed in Entra Policy Suite
       -EndJson (eps.JobRequest.EndJson, when the engine writes it) wins over the words for partly / notShown. #>
    param([Parameter(Mandatory)][string]$Status, [AllowEmptyString()][string]$Text = '', [string]$EndJson = '')
    if ($Status -eq 'Refused') { return 'refused' }
    if ($Status -eq 'Done') { $e = if (Get-Command Get-EpsSupportActionEnd -ErrorAction SilentlyContinue) { Get-EpsSupportActionEnd -Result "Done - $Text" -EndJson $EndJson } else { 'done' }; return $(if ($e -in 'partly', 'notShown') { $e } else { 'done' }) }
    if ((Get-Command Get-EpsServiceFaultKind -ErrorAction SilentlyContinue) -and (Get-EpsServiceFaultKind -Text $Text) -in 'throttled', 'no-answer') { return 'msPause' }
    $m = [regex]::Match($Text, '(?i)\b(?:Graph|Exchange)\b[^\r\n]{0,400}?->\s*(4\d\d)\b')
    if (-not $m.Success) { return 'failed' }
    switch ([int]$m.Groups[1].Value) { { $_ -in 401, 403 } { return 'msRight' } { $_ -in 404, 405, 409, 412, 422, 423 } { return 'msRefused' } }
    'msBad'
}
function Invoke-EpsConfigQueue {
    <#
    .SYNOPSIS
        2.1.135 D10: THE Config apply loop (SEC-AUDIT-1 S1) - every waiting Config request, one after another, each verified
        (Confirm-EpsJobRequest) and applied by Invoke-EpsEngineConfigRequest as the requester, with its own status, audit row,
        Support mail and run item; then ONE finished run row (Job Config) that names the job that applied it (SummaryJson
        AppliedBy) and that every applied request names (JobRequest.RunId). The Config job and the wake job both run THIS.
    .PARAMETER AppliedBy
        'Config' (caj-eps-config) or 'Wake' (caj-eps-wake, after its engine check).
    .PARAMETER TakePending
        Also take a Pending request the engine check has not dispatched yet - only while Test-EpsConfigPendingAllowed (no hold).
    .PARAMETER LingerSeconds
        Stay this long after the last request for new ones (the Config job: 25 s), polling every $script:EpsConfigLinger.PollSeconds.
    .PARAMETER Sleep / Now / PendingAllowed
        A test's own clock and hold answer.
    .OUTPUTS
        @{ Taken; Done; Failed; Refused; RunId; Status }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('Config', 'Wake')][string]$AppliedBy, [string]$Version,
          [datetime]$StartedUtc = [datetime]::UtcNow, [switch]$TakePending, [double]$LingerSeconds = 0, [switch]$BindAtStart, [double]$MaxSeconds = 0,
          [scriptblock]$Say = { param($m) Write-Host $m }, [scriptblock]$Sleep = { param($s) Start-Sleep -Milliseconds ([int]($s * 1000)) },
          [scriptblock]$Now = { [datetime]::UtcNow }, [scriptblock]$PendingAllowed,
          # 2.1.146 JOB-PROGRESS: { param($done, $total) } - the requests applied of those known now (applied + waiting), at most every 15 s
          [scriptblock]$Progress)
    $pgSt = @{ At = $null }
    $pg = { param($done, $taken)
        if (-not $Progress -or ($pgSt.At -and ((& $Now) - $pgSt.At).TotalSeconds -lt 15)) { return }
        $pgSt.At = & $Now
        try { $more = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $script:EpsConfigWaitingSql); & $Progress $done ($taken + $more) } catch { } }
    $runId = [guid]::NewGuid()
    $ends = [ordered]@{}; $msLast = ''   # 2.1.160: how the changes ended (Get-EpsRequestEndKind), for the run record
    $n = 0; $cDone = 0; $cFailed = 0; $cRefused = 0; $cLast = ''; $claimErr = ''; $claimBad = 0; $once = @{ Bound = $false }
    Reset-EpsRunItems   # 2.1.116 RUN-ITEMS-1: the requests and what they made (groups created ...) are the run's items
    # the access grants without an object id are bound once per run - at the start (the Config job, as before) or before the
    # first request the wake job takes (a wake with no Config request reads nothing more)
    $bind = { if ($once.Bound) { return }; $once.Bound = $true
        try { $b = Update-EpsWebAccessObjectIds -ConnectionString $ConnectionString; if ($b) { & $Say "bound $b access grant(s) to the person's object id" } } catch { & $Say "could not bind access grants to object ids: $($_.Exception.Message)" } }
    if ($BindAtStart) { & $bind }
    $lastWork = & $Now; $began = $lastWork
    while ($true) {
        # -MaxSeconds (the wake job: 60 s): no NEW request is taken after it - the wake job runs one execution at a time, so a long
        # batch would hold the next wake-up (a lookup, a proof part) back; the Config job, whose message the check posted, takes the rest
        if ($MaxSeconds -gt 0 -and ((& $Now) - $began).TotalSeconds -ge $MaxSeconds) { & $Say "configuration: the $($AppliedBy.ToLowerInvariant()) job's $([int]$MaxSeconds) s are used - the Config job takes the requests still waiting"; break }
        $p = 0
        if ($TakePending) { $p = [int][bool]$(if ($PendingAllowed) { & $PendingAllowed } else { Test-EpsConfigPendingAllowed -ConnectionString $ConnectionString }) }
        $q = try { @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ r = $runId; p = $p } -Query $script:EpsConfigClaimSql)[0]; $claimErr = ''; $claimBad = 0 }
             catch { $claimBad++; $claimErr = ("$($_.Exception.Message)" -split "`n")[0]; & $Say "configuration: the next request could not be taken now ($((("$($_.Exception.Message)") -split "`n")[0]))"; $null }
        if (-not $q) {
            if ($n) { & $pg $n $n }
            # 2.1.136: ONE failed try is tried again after a short wait (a deadlock, a dropped connection) - also in the wake job,
            # which does not linger; only a second failure in a row counts
            if ($claimBad -eq 1) { & $Sleep ([double]$script:EpsConfigLinger.PollSeconds); continue }
            # 2.1.135 D10 item 3: the Config job stays ~25 s after its last request for the ones saved meanwhile (no new wake hop)
            if ($LingerSeconds -gt 0 -and ((& $Now) - $lastWork).TotalSeconds -lt $LingerSeconds) { & $Sleep ([double]$script:EpsConfigLinger.PollSeconds); continue }
            # 2.1.136: dispatched requests still wait (another execution applies one of the same person's, so this one may not take
            # the next) - the Config job stays for them instead of leaving them to the 60-min sweep; at most 12 min after its last
            # work, so a run that died while applying (its row blocks 10 min) is outlasted and this never waits for ever
            if ($LingerSeconds -gt 0 -and -not $claimErr -and ((& $Now) - $lastWork).TotalSeconds -lt $script:EpsConfigLinger.WaitingMaxSeconds) {
                $wait = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query $script:EpsConfigWaitingSql) } catch { 0 }
                if ($wait -gt 0) { & $Sleep ([double]$script:EpsConfigLinger.PollSeconds); continue }
            }
            break
        }
        & $bind
        $n++; & $pg ($n - 1) $n; $sm = $null; $claimed = $false; $sc = $null; $end = ''
        $gate = Confirm-EpsJobRequest -Request $q -ConnectionString $ConnectionString -ChangesOutside
        $st = 'Refused'; $txt = $gate.Text
        if ($gate.Verified) {
            $sc = $q.Scope | ConvertFrom-Json
            if ("$($sc.path)" -notlike '/api/targeting/move/*') { $script:EpsTgtBgLive = $null }   # 2.1.138: any other change may touch the break-glass setup - read it again
            Start-EpsRequestProgress -ConnectionString $ConnectionString -RequestId "$($q.RequestId)"   # 2.1.148: its step and count, read by the page
            try { $r = Invoke-EpsEngineConfigRequest -ConnectionString $ConnectionString -Scope $sc -Identity $gate.Identity -ObjectId $gate.ObjectId -Token $q.SignedToken -CorrelationId $q.CorrelationId -SupportUse $gate.SupportUse -RequestId "$($q.RequestId)" }
            finally { Stop-EpsRequestProgress }
            $st = if ($r.Status -lt 400) { 'Done' } elseif ($r.Status -in 400, 403, 404, 409) { 'Refused' } else { 'Failed' }
            # 2.1.90 (owner 2026-12-05 "messages is not customer fiendly"): the person sees the answer only; the route
            # stays in the run log and the Support mail (What)
            $txt = "$($r.Text)"; if (-not $txt.Trim()) { $txt = $(if ($st -eq 'Done') { 'Done.' } else { "Not done ($st)." }) }
            $end = try { Get-EpsRequestEndJson -Path "$($sc.path)" -Body $r.Body } catch { '' }   # (the change is made: its status is written whatever this says)
            & $Say "request $($q.RequestId): $($sc.method) $($sc.path)"
        } else { $txt = "REFUSED (a configuration change must carry a verified signature): $($gate.Text)" }
        if ($txt.Length -gt 1000) {
            # 2.1.140 review A1: a SUPPORT-CHANGE line (the answer Invardia's tool reads) is never cut - the text around it is
            $scl = @("$txt" -split '\r?\n' | Where-Object { $_ -like 'SUPPORT-CHANGE *' })[0]
            $txt = if ($scl -and $scl.Length -le 996) { $rest = ("$txt".Replace($scl, '') -replace '\r?\n', ' ').Trim(); $room = 1000 - $scl.Length - 1; "$(if ($rest.Length -gt $room) { $rest.Substring(0, $room - 3) + '...' } else { $rest })`n$scl" } else { Limit-EpsRequestText -Text $txt }
        }
        # the signed path decides (read from the row also when the signature was refused)
        $rqPath = if ($sc) { "$($sc.path)" } else { try { "$(("$($q.Scope)" | ConvertFrom-Json).path)" } catch { '' } }
        $pub = Get-EpsConfigPublicText -Path $rqPath -Status $st -Text $txt
        & $Say "request $($q.RequestId)$(if ($pub -ceq $txt) { " by $($q.RequestedBy)" }): $st - $pub"
        # §12.30 / §12.32: a change by the Invardia Support app is mailed to the install's admins (never fails the request)
        if ("$($q.RequestedBy)" -like 'app:*') {
            $sc0 = try { $q.Scope | ConvertFrom-Json } catch { $null }
            # 2.1.75 review L3: claim, send, then mark - the claim holds the row against a resend until the status and the mark
            # are written TOGETHER below (one UPDATE: never a final status without its mark)
            $claimed = try { Request-EpsSupportNoticeClaim -ConnectionString $ConnectionString -RequestId $q.RequestId } catch { $false }
            $sm = Send-EpsSupportActionMail -ConnectionString $ConnectionString -RequestedBy "$($q.RequestedBy)" -What "$(if ($sc0) { "$($sc0.method) $($sc0.path)" })" -Reason "$(if ($sc0.body) { $sc0.body.reason })" -Result "$st - $txt" -Version $Version -OldValue "$(if ($sc0.body) { $sc0.body.expected })" -NewValue "$(if ($sc0.body) { $sc0.body.value })"
            if ($sm.Reason -ne 'not the Support app') { & $Say "Support action mail: $(if ($sm.Sent) { 'sent' } else { 'NOT sent' }) ($($sm.Reason))" }
        }
        # 2.1.160: what MICROSOFT refused or made wait is the answer to this person, not a failed job: it never makes the run failed and never counts in a streak
        $kind = try { Get-EpsRequestEndKind -Status $st -Text $txt } catch { '' }
        if ($kind -in 'partly', 'notShown', 'msRefused', 'msRight', 'msBad', 'msPause') { $ends[$kind] = [int]$ends[$kind] + 1 }
        switch ($st) { 'Done' { $cDone++ } 'Failed' { if ($kind -like 'ms*') { $msLast = $pub } else { $cFailed++; $cLast = $pub } } default { $cRefused++ } }
        # 2.1.151 PENDING-QUEUE-1 (owner 2026-12-18: "and then it redo the queue"): after an approval or a setting change a person made
        # (verified), the held work goes on by itself - the same go-on as after a guard release, inside the stops (never throws)
        if ($st -eq 'Done' -and $gate.Verified -and $sc -and (Test-EpsPendingRedoAfter -Method "$($sc.method)" -Path "$($sc.path)") -and (Get-Command Start-EpsTgtHeldAgain -ErrorAction SilentlyContinue)) {
            try { if ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.JobRequest WHERE Job = N'TargetingMembership' AND Status = N'Held'")) { & $Say "pending: $(Start-EpsTgtHeldAgain -ConnectionString $ConnectionString -Actor "$($q.RequestedBy)")" } } catch { & $Say "pending: the held work goes on at the next run ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        }
        # (the route with its ids and names replaced - ConvertTo-EpsWebRouteLabel - never a person's name)
        Add-EpsRunItem -Kind 'request' -Name "$(if ($gate.Verified -and $sc) { "$($sc.method) $(try { ConvertTo-EpsWebRouteLabel -Path "$($sc.path)" } catch { 'a route' })" } else { "$($q.RequestId)" })"
        # MAIL-RETRY (2.1.74; 2.1.75 review L3): the status and the notice's sent-mark in ONE statement - an unsent notice is
        # left unmarked with its claim cleared, so the tick sends it again (hourly, and at once after a passed mail probe)
        # for 7 days, then it is reported as given up (heartbeat Mail, Overview)
        # 2.1.138 (review A of 2.1.136): this UPDATE and another execution's claim can meet the other way round (a deadlock) - the change IS
        # applied, so its answer is written again (3 tries), never left Running for the sweep to call it failed
        foreach ($try in 1..3) { try {
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $q.RequestId; s = $st; t = $txt; e = "$end"; ns = [int][bool]($sm -and $sm.Sent) } -Query 'UPDATE eps.JobRequest SET Status = @s, StatusText = @t, EndJson = NULLIF(@e, N''''), UpdatedAtUtc = SYSUTCDATETIME(), NoticeSentAtUtc = CASE WHEN @ns = 1 THEN SYSUTCDATETIME() ELSE NoticeSentAtUtc END, NoticeClaimAtUtc = NULL WHERE RequestId = @id' | Out-Null
            break } catch { if ($try -eq 3 -or "$($_.Exception.Message)" -notmatch '(?i)deadlock') { throw }; & $Say "request $($q.RequestId): its answer met a deadlock - written again"; & $Sleep 1 } }
        $lastWork = & $Now
    }
    if ($n) { [void](Invoke-EpsStatsRefresh -ConnectionString $ConnectionString -Log { param($m) & $Say $m }) }   # framework §12.27 SQL-STATS (an import, many rules), warn-only
    # 2.1.101 OFFSWITCH-STORED-1: a configuration change can switch something on or off - the web app's stored list follows at once
    if ($n) { Save-EpsOffSwitchesStored -ConnectionString $ConnectionString -Log { param($l, $m) & $Say "$l $m" } }
    & $Say "configuration: $n request(s)$(if ($n) { " (applied by the $($AppliedBy.ToLowerInvariant()) job, run $runId)" })"
    # gap (6): a run that took requests is recorded (none taken = another execution had them: nothing to report). A
    # refused request (a wrong signature, a 4xx answer) is the check doing its job - counted, never a failure.
    # 2.1.136: a run whose LAST try to take a request failed (a denied right, the database away) is a FAILED run - it is recorded
    # and alerted; before, it ended as if nothing waited while the saved changes stayed on "Applying"
    $cst = $null
    if ($claimBad -lt 2) { $claimErr = '' }   # one failed try, no second one (the wake job's time was used): not a failure
    if ($n -or $claimErr) {
        $cst = if (-not $cFailed -and -not $claimErr) { 'Succeeded' } elseif ($cDone) { 'PartlyFailed' } else { 'Failed' }
        $text = if ($claimErr) { "$($script:EpsConfigClaimFailText)$claimErr$(if ($cFailed) { "; also $cFailed of $n request(s) failed; last: $cLast" })" } elseif ($cFailed) { "$cFailed of $n request(s) failed; last: $cLast" } elseif ($msLast) { "$([int]$ends['msRefused'] + [int]$ends['msRight'] + [int]$ends['msBad'] + [int]$ends['msPause']) of $n request(s) not done by Microsoft; last: $msLast" } else { $null }
        if ($text -and $text.Length -gt 1000) { $text = $text.Substring(0, 997) + '...' }
        $ij = Get-EpsRunItemsJson
        # 2.1.135 D10: the run row has the RunId every request it applied names, and says which job applied them (AppliedBy)
        $sj = '{"AppliedBy":"' + $AppliedBy + '"' + $(if ($ij) { ',"Items":' + $ij } else { '' }) + $(if ($ends.Count) { if ($msLast) { $ends['last'] = $(if ($msLast.Length -gt 400) { $msLast.Substring(0, 400) } else { $msLast }) }; ',"Ends":' + (ConvertTo-Json -InputObject $ends -Compress) } else { '' }) + '}'
        try {
            Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; j = 'Config'; t = $StartedUtc; s = $cst; h = $(if ($text) { $text } else { $null }); a = $cDone; f = $cFailed + [int]$ends['msRefused'] + [int]$ends['msRight'] + [int]$ends['msBad'] + [int]$ends['msPause']; k = $cRefused; sj = $sj } `
                -Query "INSERT INTO eps.Run (RunId, Job, Mode, StartedAtUtc, EndedAtUtc, Status, HeldReason, Applied, Failed, Skipped, SummaryJson) VALUES (@id, @j, 'Apply', @t, SYSUTCDATETIME(), @s, @h, @a, @f, @k, @sj)" | Out-Null
        } catch { & $Say "could not record the run: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
    # 2.1.150 GO-ON-1: what an applied request asked the engine to go on with (the groups it made are filled, the holds a SuperAdmin released
    # are written) runs now, in this process - never a request row (a person's path, REQ-SIGNED-1)
    if ($script:EpsTgtGoOn -and (Get-Command Invoke-EpsTgtGoOnNow -ErrorAction SilentlyContinue)) {
        $go = $script:EpsTgtGoOn; $script:EpsTgtGoOn = $null
        $gr = Invoke-EpsTgtGoOnNow -ConnectionString $ConnectionString -Why @($go.Why) -Actor "$($go.Actor)" -CreateTwins:([bool]$go.CreateTwins) -Log { param($l, $m) & $Say "$l $m" }
        & $Say "go on ($(@($go.Why) -join '; ')): $($gr.Reason)"
    }
    @{ Taken = $n; Done = $cDone; Failed = $cFailed; Refused = $cRefused; RunId = $runId; Status = $cst }
}

function Invoke-EpsEngineConfigRequest {
    <#
    .SYNOPSIS
        THE ENGINE applies one Config request (SEC-AUDIT-1 S1): the route the requester called, run with the requester's
        VERIFIED identity (the engine checked the signature) and the role they hold NOW - the same handler, validation,
        journal and audit as when the web app wrote it. Returns @{ Status; Text }.
    #>
    # -SupportUse (2.1.121 SUPPORT-CHANGE-SIGNED-1 point 6 d): the one use of an Invardia-signed support change (Confirm-EpsJobRequest's
    # SupportUse) - recorded in eps.SupportChangeUse IN THE SAME TRANSACTION as the change's own writes (Invoke-EpsSupportChangeApply)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Scope, [Parameter(Mandatory)][string]$Identity, [string]$ObjectId, [string]$Token, $CorrelationId, [System.Collections.IDictionary]$SupportUse, [string]$RequestId = '')
    $method = "$($Scope.method)".ToUpperInvariant(); $path = "$($Scope.path)"
    # the audit row of a signed support change names the Invardia request, who asked and the ticket - not only app:<appId>
    $scInfo = if ($SupportUse) { [ordered]@{ requestId = "$($SupportUse['RequestId'])"; requestedBy = "$($SupportUse['RequestedBy'])"; ticket = "$($SupportUse['Ticket'])" } } else { $null }
    $scText = if ($scInfo) { "Invardia support change request $($scInfo.requestId), requested by $($scInfo.requestedBy), ticket $($scInfo.ticket)" } else { '' }
    $scOutcome = { param($t) if (-not $scText) { $t } elseif ("$t".Trim()) { "$t ($scText)" } else { $scText } }
    $scAfter = { param($a) if (-not $scInfo) { return $a }; $h = [ordered]@{}; if ($a -is [System.Collections.IDictionary]) { foreach ($k in $a.Keys) { $h[$k] = $a[$k] } } elseif ($null -ne $a) { $h.value = $a }; $h.supportChange = $scInfo; $h }
    $isSigned = "$Identity" -like 'app:*' -and (Get-Command ConvertFrom-EpsSupportChangeEvidence -ErrorAction SilentlyContinue) -and "$((ConvertFrom-EpsSupportChangeEvidence $Token).kind)" -ceq 'invardia.support-change'
    # fail closed: a signed support change is never applied without its one use (it would be usable again)
    if ($isSigned -and -not $SupportUse) {
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $(if ($path -ceq $script:EpsSupportSessionPath) { 'support.session.close' } else { 'setting.change' }) -Actor $Identity -ActorSource 'job' -Target "$method $path" -Reason "$($Scope.body.reason)" -Outcome 'refused' -OutcomeText 'a signed support change came without its one-use record - not applied' -CorrelationId $CorrelationId)
        return @{ Status = 403; Text = 'refused: the signed support change has no one-use record - nothing is changed' }
    }
    # 2.1.121 security review (SUPPORT-CHANGE-SIGNED-1 point 1): the close evidence (support-session-close) authorises the close of the support
    # session and NOTHING else - checked here again, beside the gate (Test-EpsSupportChangeEvidence)
    $isCloseEv = "$Identity" -like 'app:*' -and (Get-Command ConvertFrom-EpsSupportChangeEvidence -ErrorAction SilentlyContinue) -and "$((ConvertFrom-EpsSupportChangeEvidence $Token).kind)" -ceq 'support-session-close'
    if ($isCloseEv -and ($method -cne 'POST' -or $path -cne $script:EpsSupportSessionPath)) {
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.close' -Actor $Identity -ActorSource 'job' -Target "$method $path" -Reason "$($Scope.body.reason)" -Outcome 'refused' -OutcomeText 'a close of the support session authorises only the close - not applied' -CorrelationId $CorrelationId)
        return @{ Status = 403; Text = 'refused: a close of the support session authorises only the close - nothing is changed' }
    }
    # the refusal of a signed support change by the one-use record (a replay that raced past the gate's check; the journal unread)
    $useRefused = { param($u, $action, $target)
        $replay = $u.Use -eq 'replay'
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $action -Actor $Identity -ActorSource 'job' -Target $target -Reason "$($Scope.body.reason)" -Outcome 'refused' `
            -OutcomeText (& $scOutcome "$(if ($replay) { 'replay' } else { 'not applied' }): $($u.Reason)") -After (& $scAfter $null) -CorrelationId $CorrelationId)
        if ($replay) { @{ Status = 409; Text = 'refused: this signed support change was used already (replay) - nothing is changed' } }
        else { @{ Status = 503; Text = "not applied: $($u.Reason)" } } }
    # 2.1.121 SUPPORT-CHANGE-SIGNED-1: the Support app's close of the open support session (it only ends access) - checked by the
    # job's gate (Test-EpsSupportChangeEvidence), ended here and audited; a SIGNED close records its one use in the close's transaction
    if ("$Identity" -like 'app:*' -and $method -eq 'POST' -and $path -ceq $script:EpsSupportSessionPath) {
        if (-not $SupportUse) { return (Invoke-EpsSupportSessionClose -ConnectionString $ConnectionString -Identity $Identity -Body $Scope.body -CorrelationId $CorrelationId) }
        $u = Invoke-EpsSupportChangeApply -ConnectionString $ConnectionString -SupportUse $SupportUse -Apply { Invoke-EpsSupportSessionClose -ConnectionString $ConnectionString -Identity $Identity -Body $Scope.body -CorrelationId $CorrelationId -SupportChange $scInfo }
        if ($u.Use -eq 'applied') { return $u.Result }
        if ($u.Use -in 'replay', 'unread') { return (& $useRefused $u 'support.session.close' 'SupportEvent') }
        [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.session.close' -Actor $Identity -ActorSource 'job' -Target 'SupportEvent' -Reason "$($Scope.body.reason)" -Outcome $(if ($u.Use -eq 'failed') { 'error' } else { 'refused' }) -OutcomeText (& $scOutcome $u.Reason) -After (& $scAfter $null) -CorrelationId $CorrelationId)
        return $(if ($u.Result -and $u.Use -ne 'failed') { $u.Result } else { @{ Status = 500; Text = "not applied: $($u.Reason)" } })
    }
    # 2.1.140 SUPPORT-ADD-PERSON-1: Invardia support adds a person - ONLY an application's request whose signed change is an
    # access-add (its one use from the gate); the engine checks level, session, ticket and the person again and writes with the
    # Access page's own statement in the change's one transaction (Invoke-EpsSupportAccessAdd)
    if ("$Identity" -like 'app:*' -and $method -eq 'POST' -and $path -ceq $script:EpsSupportAccessPath) {
        return (Invoke-EpsSupportAccessAdd -ConnectionString $ConnectionString -Identity $Identity -Body $Scope.body -SupportUse $SupportUse -CorrelationId $CorrelationId)
    }
    $route = $null; $m = $null
    foreach ($r in Get-EpsWebRoutes) { if ($r.Method -eq $method -and $path -match $r.Pattern) { $route = $r; $m = $Matches; break } }
    # §12.30: a Support fix (the catalog's own route, e.g. Run now of a job that reads the tenant) comes here too, so the
    # engine checks every fix again and mails the admins - only for an application, only a catalogued fix's route
    $isFix = "$Identity" -like 'app:*' -and $route -and @($script:EpsSupportFixCatalog.Values | Where-Object { $_.Action -eq $route.Action -and $_.Method -eq $method }).Count
    if (-not $route -or ($route.Apply -ne 'Engine' -and -not $isFix)) { return @{ Status = 400; Text = "not a configuration change: $method $path" } }
    $role = Get-EpsWebRole -ConnectionString $ConnectionString -Identity $Identity -ObjectId $ObjectId
    $body = if ($Scope.body) { $Scope.body } else { [pscustomobject]@{} }
    $cor = if ($CorrelationId) { [guid]"$CorrelationId" } else { [guid]::NewGuid() }
    $audit = { param($res, $outcome, $text) [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action $(if ($res.Audit.Guard) { 'guard.event.trip' } elseif ($res.Audit.Action) { $res.Audit.Action } else { $route.Action }) -Actor $Identity -ActorSource 'job' `
        -Target $(if ($res.Audit.Target) { $res.Audit.Target } else { "$method $path" }) -Reason "$($body.reason)" -Outcome $outcome -OutcomeText (& $scOutcome $text) -Before $res.Audit.Before -After (& $scAfter $res.Audit.After) -CorrelationId $cor) }
    if (-not (Test-EpsWebRole -Have $role -Need $route.Role)) { & $audit @{} 'refused' "needs $($route.Role), is $role now"; return @{ Status = 403; Text = "refused: this needs the $($route.Role) role ($Identity is $role now)" } }
    # D-1 (2.1.96): the Conditional Access / Intune area role again, as it is NOW (min(app role, package role); a package
    # nobody is named in narrows nothing) - the handler runs with the narrowed role
    if ((Get-Command Get-EpsWebRouteArea -ErrorAction SilentlyContinue) -and ($area = Get-EpsWebRouteArea -Path $path -Body $body) -and "$Identity" -notlike 'app:*') {
        $areaRole = Get-EpsWebAreaRole -Context @{ Ctx = @{ ConnectionString = $ConnectionString }; Caller = @{ identity = $Identity; objectId = $ObjectId }; Role = $role } -Area $area
        # fail closed (2.1.96 review): who is named could not be read and there is no last good read = refused, never "nobody named"
        if (-not $areaRole -and $script:EpsWebNamedReadFailed) { & $audit @{} 'refused' "the $area package's named people could not be read"; return @{ Status = 503; Text = "refused for now: who may use the $area package could not be read - the request is not applied" } }
        if (-not $areaRole -or -not (Test-EpsWebRole -Have $areaRole -Need $route.Role)) { & $audit @{} 'refused' "needs $($route.Role) in the $area package, is $(if ($areaRole) { $areaRole } else { 'not named' }) there now"; return @{ Status = 403; Text = "refused: this needs the $($route.Role) role for $(if ($area -eq 'CA') { 'Conditional Access' } else { $area }) ($Identity $(if ($areaRole) { "has the $areaRole role" } else { 'has no access' }) there now)" } }
        $role = $areaRole
    }
    # §12.31, checked again here: an APPLICATION's request reaches the engine only for a tier 1 change (a setting that is
    # not person-only; a Support fix's route) - a grant waits for a person in the commit queue, tier 3 never comes
    if ("$Identity" -like 'app:*') {
        $sk = if ($route.Action -eq 'setting.change' -and $m['key']) { "$($m['key'])" } else { '' }
        # 2.1.110 SUPPORT-SETTABLE-1: a setting saved by the enrolled Invardia Support app is allowed ONLY for a key on the closed
        # list, with the customer's support level and an open session checked again NOW (any other key refused); such a key is
        # saved with the role its catalog entry needs - for that one key only (the owner approved the list, decision 371072cf)
        $isSupport = $sk -and ((Get-EpsApiAppRole -ConnectionString $ConnectionString -AppId "$Identity".Substring(4)) -eq 'Support')
        if ($isSupport) {
            $ss = Get-EpsSupportSettableState -ConnectionString $ConnectionString
            # the value as saved (Log.Level.* never Off, the alert thresholds capped), the consent's app id = this caller's
            $sw = Test-EpsSupportSettable -Key $sk -Value "$($body.value)" -ConsentLevel "$($ss.ConsentLevel)" -ConsentAppId "$($ss.ConsentAppId)" -CallerAppId "$Identity".Substring(4) -Session $ss.Session -Reason "$($body.reason)"
            if ($sw) { & $audit @{} 'refused' "support setting refused: $sw"; return @{ Status = 403; Text = "refused: $sw" } }
            $er = "$((Get-EpsSettingEntry $sk).role)"; if ($er -and -not (Test-EpsWebRole -Have $role -Need $er)) { $role = $er }
        } else {
            $tier = Get-EpsApiTier -Action $route.Action -SettingKey $sk -Method $method
            if ($tier -ne 'setting') { & $audit @{} 'refused' "an application may not do this ($tier)"; return @{ Status = 403; Text = "refused: an application may not do this (tier $tier)" } }
        }
    }
    # a reason is optional since 2.0.19 (owner 2026-11-02) - a request without one is applied
    $c = @{ Ctx = @{ ConnectionString = $ConnectionString; Engine = $true }; Caller = @{ identity = $Identity; objectId = $ObjectId; evidence = $Token; verifiedAtUtc = [datetime]::UtcNow; requestId = $RequestId }; Role = $role; Query = @{}; Body = $body; Correlation = $cor }
    # 2.1.104 CONFIG-1.1: the journal rows this request writes carry its commit id (= this request's audit CorrelationId) and,
    # for an undo, the commit it reverses (Get-EpsJournalSql)
    $run = {
        # 2.1.131 (2.1.130 review low): a change on the support path (an Invardia-signed support change, or a setting the enrolled
        # Support app sets) is journaled with its own Source 'support' - never the generic 'gui'
        $script:EpsJournalContext = @{ CommitId = "$cor"; ApprovedBy = ''; UndoOf = (Get-EpsJournalUndoOf -Reason "$($body.reason)"); Source = $(if ($SupportUse -or $isSupport) { 'support' } else { Get-EpsJournalSource -Reason "$($body.reason)" }) }
        try { & $route.Handler $c $m } catch { $cid = [guid]::NewGuid(); Write-Host "  [config] ERROR $method $path ($cid): $(Get-EpsConfigPublicText -Path $path -Status 'Failed' -Text "$($_.Exception.Message)")"; @{ Status = 500; Body = @{ error = "internal error (reference $cid - see the engine log)" }; Audit = @{ Outcome = 'error'; OutcomeText = "$($_.Exception.Message) ($cid)" } } }
        finally { $script:EpsJournalContext = $null }
    }
    if ($SupportUse) {
        # 2.1.121 SUPPORT-CHANGE-SIGNED-1 point 6(d): the one-use row and the change's own SQL writes in ONE transaction - both or
        # neither; a replay that raced past the gate's read-only check is refused here and changes nothing
        $u = Invoke-EpsSupportChangeApply -ConnectionString $ConnectionString -SupportUse $SupportUse -Apply $run
        if ($u.Use -in 'replay', 'unread') { return (& $useRefused $u $route.Action "$method $path") }
        $res = $u.Result
        if ($u.Use -eq 'failed') { $res = @{ Status = 500; Body = @{ error = "not applied: $($u.Reason)" }; Audit = @{ Outcome = 'error'; OutcomeText = $u.Reason } } }
    } else { $res = & $run }
    $a = if ($res.Audit) { $res.Audit } else { @{} }
    $outcome = if ($a.Outcome) { $a.Outcome } elseif ($res.Status -ge 400) { 'error' } else { 'ok' }
    & $audit $res $outcome $a.OutcomeText
    # 2.1.138 CONFIG-1.2 / 1.4: an undo / a restore is also audited as such (a commit of staged changes does it per change, Invoke-EpsCommitQueue)
    if ($outcome -eq 'ok' -and -not $SupportUse -and -not $isSupport -and $path -notmatch '^/api/queue/') { Write-EpsConfigUndoAudit -ConnectionString $ConnectionString -Reason "$($body.reason)" -Actor $Identity -What "$method $path" -CorrelationId $cor }
    @{ Status = [int]$res.Status; Body = $res.Body; Text = "$(if ($res.Body.text) { $res.Body.text } elseif ($res.Body.error) { $res.Body.error } else { "HTTP $($res.Status)" })" }
}
