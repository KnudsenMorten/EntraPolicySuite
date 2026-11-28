# Entra Policy Suite -- the updater, phase 1: CHECK ONLY (REQUIREMENTS UPDATER-1, owner 2026-11-04 "Yes, build it now";
# Invardia's approved plan 2026-11-03: the Community channel, the same signer as SI / PIM, stage tracking from day one,
# "build order: check-only first").
#
# Every night the update job asks Invardia which release is approved for this install's ring, VERIFIES the answer with
# the shared verifier (InvardiaUpdate.verify.ps1, byte-identical to PIM's and SI's: embedded keys, product, kind, ring,
# version, SHA-256, sequence, size, https), asks the head call for "update now", reads the run gate, and reports what it
# would install - as an update run to Invardia (framework §8.8) and in its own run record. PHASE 2 (EPS-UpdateApply.ps1)
# then APPLIES it as the update job's own identity id-eps-updater - see that file.
# Dot-source EPS-SqlStore.ps1, EPS-Uplink.ps1 (the install key) and InvardiaUpdate.verify.ps1 first.

Set-StrictMode -Off
$script:EpsUpdateProduct = 'entrapolicysuite'
$script:EpsUpdateBase    = 'https://invardia.com'
$script:EpsUpdateKind    = 'community'
$script:EpsUpdateRunSteps = [ordered]@{ check = 'Check for a new version'; verify = 'Verify the release'; apply = 'Install the release' }

function Get-EpsUpdateRing {
    <# PURE. The ring this install takes updates from: EPS_RING (0-3, set by the install) - none = ring 3, the general
       Community release. A value outside 0-3 is never sent (Invardia answers 422): ring 3. #>
    param([AllowEmptyString()][AllowNull()][string]$Ring = $env:EPS_RING)
    $r = "$Ring".Trim()
    if ($r -match '^[0-3]$') { return [int]$r }
    return 3
}

function Invoke-EpsUpdateHttp {
    <# One request, never throws: @{ status; body; error }. 0 = not reached. The install key is never in 'error'. #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Url, $Body, [hashtable]$Headers = @{}, [int]$TimeoutSec = 30)
    $a = @{ Method = $Method; Uri = $Url; Headers = $Headers; TimeoutSec = $TimeoutSec; UseBasicParsing = $true; ContentType = 'application/json' }
    if ($null -ne $Body) { $a['Body'] = ($Body | ConvertTo-Json -Depth 6 -Compress) }
    try {
        $r = Invoke-WebRequest @a -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $b = $null; try { $t = "$($_.ErrorDetails.Message)".Trim(); if ($t.StartsWith('{')) { $b = $t | ConvertFrom-Json } } catch { $b = $null }
        $err = ((("$($_.Exception.Message)") -split "`n")[0])
        $k = "$($Headers['X-Invardia-Install-Key'])"; if ($k -and $err.Contains($k)) { $err = 'the request failed' }
        return @{ status = $code; body = $b; error = $err }
    }
}

function Get-EpsUpdateTarget {
    <#
      The check (no install key needed: the Community channel is anonymous). GET <base>/api/updates/entrapolicysuite/
      community/<ring>, then Test-InvardiaManifest (kind community, this ring, this product). Returns
      @{ State; Version; Sequence; Reason; Size; Sha256 } - State:
        current     nothing newer is approved for this ring (or nothing is released to it yet)
        available   a verified release newer than the running version
        held        verified, but it asks for a manual step or a newer starting version
        ahead       this install runs a newer version than the ring approves (a test install) - nothing to fetch
        refused     the answer did not verify - nothing moves
        unreachable Invardia could not be asked (network, 5xx, 429) - the next run asks again
    #>
    param([Parameter(Mandatory)][string]$RunningVersion, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [scriptblock]$Http,
          [string]$BaseUrl = $script:EpsUpdateBase, [int]$AppliedSequence = 0, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $res = @{ State = 'unreachable'; Version = ''; Sequence = 0; Reason = ''; Size = 0; Sha256 = ''; DownloadUrl = '' }
    $base = "$BaseUrl".Trim().TrimEnd('/')
    if ($base -notmatch '^(?i)https://') { $res.State = 'refused'; $res.Reason = 'the update address is not https'; return $res }
    $url = "$base/api/updates/$($script:EpsUpdateProduct)/$($script:EpsUpdateKind)/$Ring"
    $r = if ($Http) { & $Http 'GET' $url $null @{} } else { Invoke-EpsUpdateHttp -Method GET -Url $url }
    $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
    if ($st -eq 204) { $res.State = 'current'; $res.Reason = "nothing is released to ring $Ring yet"; return $res }
    if ($st -ne 200) { $res.Reason = Get-InvardiaPullReason -Status $st -Body $r.body -ErrorText "$($r.error)"; if ($st -in 401, 403, 404, 422) { $res.State = 'refused' }; return $res }
    $v = Test-InvardiaManifest -Response $r.body -TrustedKeys $TrustedKeys -Kind $script:EpsUpdateKind -AppliedSequence $AppliedSequence -RunningVersion $RunningVersion -Product $script:EpsUpdateProduct -Ring $Ring
    if (-not $v.ok) { $res.State = 'refused'; $res.Reason = $v.reason; return $res }
    $res.Version = "$($v.version)"; $res.Sequence = [int]$v.sequence; $res.Reason = $v.reason; $res.Size = [int64]$v.size; $res.Sha256 = "$($v.sha256)"; $res.DownloadUrl = "$($v.downloadUrl)"
    if ($v.hold) { $res.State = 'held'; return $res }
    $cmp = Compare-InvardiaReleaseVersion $v.version $RunningVersion
    if ($cmp -gt 0) { $res.State = 'available'; $res.Reason = "$($v.reason) - newer than $RunningVersion" }
    elseif ($cmp -lt 0) { $res.State = 'ahead'; $res.Reason = "$($v.reason) - this install runs $RunningVersion, newer than ring $Ring approves: nothing to fetch" }
    else { $res.State = 'current'; $res.Reason = "$($v.reason) - this install runs it" }
    return $res
}

function Get-EpsUpdateHead {
    <#
      "Update now" (framework §8.18): POST <base>/api/updates/entrapolicysuite/head { ring, kind: 'community' } with the
      per-install key. Read only on Invardia's side. No key = no call. @{ Status; Version; Expedite (apply/until/reason or
      $null); Reason }. Never throws; never returns the key.
    #>
    param([AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase,
          # INSTALL-PRO: a Pro install asks for its Pro channel (kind 'code') with the licence in the body (PIM / SI's head)
          [AllowEmptyString()][string]$LicenceText = '',
          # UPD-03 (2.0.97): the tick asks without the licence, for its channel ('code' / 'community') as PIM's tick does
          [ValidateSet('', 'code', 'community')][string]$Kind = '')
    if (-not "$InstallKey".Trim()) { return @{ Status = 0; Version = ''; Expedite = $null; Reason = 'no install key: "update now" is not asked' } }
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return @{ Status = 0; Version = ''; Expedite = $null; Reason = 'the install key is not in the expected format: "update now" is not asked' } }
    $url = "$("$BaseUrl".Trim().TrimEnd('/'))/api/updates/$($script:EpsUpdateProduct)/head"
    $h = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    $b = if ("$LicenceText".Trim()) { [ordered]@{ ring = $Ring; kind = 'code'; licence = "$LicenceText" } } else { [ordered]@{ ring = $Ring; kind = $(if ($Kind) { $Kind } else { $script:EpsUpdateKind }) } }
    $r = if ($Http) { & $Http 'POST' $url $b $h } else { Invoke-EpsUpdateHttp -Method POST -Url $url -Body $b -Headers $h }
    $st = 0; try { $st = [int]$r.status } catch { $st = 0 }
    if ($st -ne 200) { return @{ Status = $st; Version = ''; Expedite = $null; Reason = $(if ($st -eq 403 -and $r.body.ringOnRecord -ne $null) { "Invardia has this install on ring $($r.body.ringOnRecord), not ring $Ring" } else { Get-InvardiaPullReason -Status $st -Body $r.body -ErrorText "$($r.error)" }) } }
    $ex = $null
    if ($r.body.expedite -and "$($r.body.expedite.apply)" -in 'now', 'window') { $ex = @{ Apply = "$($r.body.expedite.apply)"; Until = "$($r.body.expedite.until)"; Reason = "$($r.body.expedite.reason)" } }
    return @{ Status = 200; Version = "$($r.body.version)"; Expedite = $ex; Reason = $(if ($ex) { "update now asked ($($ex.Apply)): $($ex.Reason)" } else { 'no "update now" for this install' }) }
}

$script:EpsUpdateHeadSetting = 'update-head-check'   # written by the update job, read by the tick (UPD-03)

$script:EpsUpdateRereadSeconds = 15   # 2.1.25: the one resend of the release read after the hold (tests set 0)
$script:EpsRollRetry = @{ EveryMinutes = 60; MaxHours = 24; GiveUp = 'waited \d{1,4} min for running jobs'
    StaleRead = 'not installed: the release read again after the hold was not the one planned'   # 2.1.25: retried hourly, as a give-up
    # 2.1.17 (Invardia 2026-11-13): an update that STOPPED in the roll ('apply' / 'health') may leave the install mixed -
    # the tick re-runs it within minutes (the first 3 tries 10 min apart, then hourly), never waiting for a release / the nightly
    Stopped = "stopped at '(apply|health|wait)'"; StoppedEveryMinutes = 10; StoppedFastTries = 3 }   # 2.1.75 re-review L-a: + 'wait' (a normal update that waited out an image-only swap)
function Get-EpsRollRetryDecision {
    <#
      PURE. ROLL-RETRY-1 (framework §3.6, Invardia 2026-11-11: "PIM lost a day at 5 installs"): an update that gave up
      because jobs were running is retried by the TICK, at most once an hour, until an update run installs or says up to
      date - never "the nightly covers it". -Runs: the update job's eps.Run rows, NEWEST FIRST (Status, HeldReason,
      StartedAtUtc, EndedAtUtc). @{ Start; Reason }:
        start  the newest finished update run gave up waiting for running jobs, the give-ups in a row began < 24 h ago,
               no update runs now and the last one started >= 60 min ago
        no     anything else (said why)
    #>
    param([object[]]$Runs = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($w) @{ Start = $false; Reason = $w } }
    $rs = @($Runs | Where-Object { $_ })
    if (@($rs | Where-Object { "$($_.Status)" -eq 'Running' -and $_.StartedAtUtc -and [datetime]$_.StartedAtUtc -gt $NowUtc.AddHours(-3) }).Count) { return (& $no 'an update runs now') }
    $fin = @($rs | Where-Object { "$($_.Status)" -ne 'Running' -and $_.EndedAtUtc -and $_.EndedAtUtc -isnot [DBNull] })
    if (-not $fin.Count) { return (& $no 'no update run yet') }
    $rx = "$($script:EpsRollRetry.GiveUp)|$($script:EpsRollRetry.Stopped)|$($script:EpsRollRetry.StaleRead)"
    if ("$($fin[0].HeldReason)" -notmatch $rx) { return (& $no 'the last update run did not give up waiting for running jobs, nor stop in the roll') }
    $stopped = "$($fin[0].HeldReason)" -match $script:EpsRollRetry.Stopped
    $streak = @(); foreach ($r in $fin) { if ("$($r.HeldReason)" -match $rx) { $streak += $r } else { break } }
    $first = [datetime]$streak[-1].EndedAtUtc
    if ($first -lt $NowUtc.AddHours(-$script:EpsRollRetry.MaxHours)) { return (& $no "it has given up $($streak.Count) time(s) in a row since $($first.ToString('yyyy-MM-dd HH:mm'))Z - more than $($script:EpsRollRetry.MaxHours) h; Invardia has the repeat failure (run record + alert eps.job.repeat-failure from the 3rd give-up in a row), the nightly run tries again") }
    $lastStart = [datetime]$(if ($fin[0].StartedAtUtc) { $fin[0].StartedAtUtc } else { $fin[0].EndedAtUtc })
    $every = if ($stopped -and $streak.Count -le [int]$script:EpsRollRetry.StoppedFastTries) { [int]$script:EpsRollRetry.StoppedEveryMinutes } else { [int]$script:EpsRollRetry.EveryMinutes }
    if ($lastStart -gt $NowUtc.AddMinutes(-$every)) { return (& $no "the last try started at $($lastStart.ToString('HH:mm'))Z - the next one from $($lastStart.AddMinutes($every).ToString('HH:mm'))Z") }
    if ($stopped) { return @{ Start = $true; Reason = "the update stopped in the roll ($(("$($fin[0].HeldReason)" -split ': ')[0] -replace '^update to ', ''); $($streak.Count) time(s) in a row, first $($first.ToString('HH:mm'))Z) - the roll is run again" } }
    if ("$($fin[0].HeldReason)" -match $script:EpsRollRetry.StaleRead) { return @{ Start = $true; Reason = "the release read after the hold differed from the one planned ($($streak.Count) time(s) in a row, first $($first.ToString('HH:mm'))Z) - tried again" } }
    @{ Start = $true; Reason = "the update gave up waiting for running jobs $($streak.Count) time(s) in a row (first $($first.ToString('HH:mm'))Z) - tried again" }
}

$script:EpsPrunePendingName = 'update.prune-pending'   # SEC-LANE-1: an image-only swap waiting for its proof run
function Get-EpsPruneProofDecision {
    <#
      PURE. SEC-LANE-1 (owner via Invardia 2026-11-14: "when swap works we remove old" = a job has SUCCEEDED on the new image;
      the config read-back is not enough): -Pending = the stored 'update.prune-pending' ({ version; fromVersion; swappedUtc })
      or empty; -ProofRuns = how many runs of any job SUCCEEDED, started after the swap; -UpdateRunning. @{ Start; Reason }:
      start when a swap waits, at least one run proved the new image and no update runs now.
    #>
    param([AllowEmptyString()][string]$Pending, [int]$ProofRuns = 0, [bool]$UpdateRunning = $false,
          # review: the version this install RUNS (a newer update since the swap = the mark is stale: cleared, nothing deleted),
          # runs that started BEFORE the swap and still run (their image must stay), and now (the mark ends after 24 h)
          [string]$RunningVersion = '', [int]$OldRunning = 0, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Pending".Trim()) { return @{ Start = $false; Reason = 'no image-only swap waits for its proof' } }
    $p = try { "$Pending" | ConvertFrom-Json } catch { $null }
    $sw = Get-EpsPruneSwappedUtc -Pending $Pending
    if (-not $p -or -not "$($p.version)" -or -not $sw) { return @{ Start = $false; Stale = $true; Reason = 'the waiting swap cannot be read - cleared' } }
    if ($RunningVersion -and "$($p.version)" -ne $RunningVersion) { return @{ Start = $false; Stale = $true; Reason = "the waiting swap is to $($p.version), this install runs $RunningVersion - cleared, nothing deleted (its update keeps its own previous images)" } }
    if (($NowUtc.ToUniversalTime() - $sw).TotalHours -ge 24) { return @{ Start = $false; Stale = $true; Reason = "no proof within 24 h of the swap to $($p.version) - cleared; the old images stay until a later update's clean-up after that update's own proof run" } }
    if ($UpdateRunning) { return @{ Start = $false; Reason = 'an update runs now' } }
    if ($OldRunning -gt 0) { return @{ Start = $false; Reason = "$OldRunning run(s) that started before the swap still run on the previous image - it stays until they end" } }
    if ($ProofRuns -lt 1) { return @{ Start = $false; Reason = "the swap to $($p.version) waits for a job to succeed on the new image" } }
    @{ Start = $true; Reason = "$ProofRuns run(s) succeeded on $($p.version) since the swap - the previous images ($($p.fromVersion)) can go" }
}

function Get-EpsPruneSwappedUtc {
    # PURE. The mark's swappedUtc as UTC, read from the JSON TEXT (ConvertFrom-Json would turn it into a local DateTime); $null
    param([AllowEmptyString()][string]$Pending)
    $m = [regex]::Match("$Pending", '"swappedUtc"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"')
    if (-not $m.Success) { return $null }
    [datetime]::ParseExact($m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
}
# the runs that PROVE an image (real work - not the tick or the support jobs, which succeed on almost anything) and the runs
# from before the swap that still run (both read by the tick and by the update job)
$script:EpsPruneProofSql = "SELECT COUNT(*) FROM eps.Run WHERE Job NOT IN (N'Update', N'Tick', N'Support', N'SupportRead', N'DbInit') AND Status = N'Succeeded' AND StartedAtUtc > @s"
$script:EpsPruneOldRunningSql = "SELECT COUNT(*) FROM eps.Run WHERE Job NOT IN (N'Update', N'Tick') AND Status = N'Running' AND StartedAtUtc <= @s AND StartedAtUtc > DATEADD(HOUR, -24, SYSUTCDATETIME())"

function Save-EpsReleaseRecord {
    <#
      IMAGE-PRUNE CONTRACT point 2 + 5 (2.1.12): the durable release record - what the current release runs and what the
      previous one ran - in eps.Setting 'update.release-record', written BEFORE the first image is deleted and READ BACK.
      Throws when it is not stored (the clean-up then deletes nothing).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Record)
    $v = $Record | ConvertTo-Json -Depth 6 -Compress
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsReleaseRecordSetting; v = $v } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');
'@ | Out-Null
    $back = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsReleaseRecordSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
    if ("$back" -ne $v) { throw 'the release record did not read back' }
}

function Sync-EpsUpdateHeadVersion {
    <#
      WORKER-UPD-2 (2.1.1): the version in update-head-check = the version that RUNS. The update job writes the version it
      started on, i.e. from BEFORE its apply, so after every night with an update the hybrid worker saw "the signed release
      of ring 0 is <new>, the install runs <old>" and waited another day - internal's worker stayed on 2.0.105 from
      2026-11-08 and never answered the AD delegation check (alignment gap, 2026-11-10). The TICK runs on the install's
      image every 5 minutes, so it corrects the version field when it differs (one UPDATE that matches nothing otherwise).
      Never fails the tick. Returns $true when it ran.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version)
    if ("$Version".Trim() -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return $false }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsUpdateHeadSetting; v = "$Version".Trim() } -Query @'
UPDATE eps.Setting SET Value = JSON_MODIFY(Value, '$.version', @v), UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (tick)'
WHERE Name = @n AND ISJSON(Value) = 1 AND ISNULL(JSON_VALUE(Value, '$.version'), N'') <> @v
'@ | Out-Null
    $true
}

function Test-EpsImageOnlyVersion {
    <#
      PURE. IMAGE-30MIN-1 by its name (as PIM's Get-PimImageOnlyUpdateDecision): -Version is a 4-part version on the SAME
      code (first three parts) as -InstalledVersion, newer than it. The package's own marker (Test-EpsImageOnlyMarker) is
      proven on the download - this only says which path to start.
    #>
    param([AllowEmptyString()][string]$Version, [AllowEmptyString()][string]$InstalledVersion)
    $a = $null; $b = $null
    if (-not ([version]::TryParse("$Version".Trim(), [ref]$a) -and [version]::TryParse("$InstalledVersion".Trim(), [ref]$b))) { return $false }
    $a.Revision -ge 1 -and $a.Major -eq $b.Major -and $a.Minor -eq $b.Minor -and $a.Build -eq $b.Build -and $a -gt $b
}

# ---- SEC-PATCH-PIPELINE-1 G3/G5 (owner 2026-11-26: "it should auto update all installs in any solution chk every 15 min" /
# "all installs upd separately to normal updater"): the SHORT image-only path - a MODE of the existing update job
# (EPS_UPDATE_MODE=ImageOnly on the tick's queue message), so no new job, identity or right. It never waits on a normal
# update; two image-only swaps never run at once: the ONE claim below (eps.Run Mode 'ImageOnly' on this run's own row,
# set only while no other Update run holds it) serialises the short mode AND a normal run that takes the image-only path.
$script:EpsImageOnlyMode = 'ImageOnly'
$script:EpsImageOnlyClaimHours = 3   # a crashed short run never blocks the next one longer than this
$script:EpsUpdateGuardHours = 6      # a crashed normal run never blocks the job-side guard longer than this (the tick's overlap guard is unchanged)

function Get-EpsImageOnlyRunningSql {
    <# PURE. How many image-only swaps run now (the tick's read; its role reads eps.Run). #>
    "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Mode = N'$($script:EpsImageOnlyMode)' AND Status = N'Running' AND EndedAtUtc IS NULL AND StartedAtUtc > DATEADD(HOUR, -$([int]$script:EpsImageOnlyClaimHours), SYSUTCDATETIME())"
}

function Get-EpsImageOnlyClaimSql {
    <# PURE. The claim: ONE statement - this run's own Running row becomes Mode 'ImageOnly' only while no OTHER Update run
       holds that mode (range-locked: UPDLOCK + HOLDLOCK, so two claims at the same moment are serialised; the second sees
       the first and changes nothing). 1 row = claimed. #>
    $m = $script:EpsImageOnlyMode; $h = [int]$script:EpsImageOnlyClaimHours
    @"
UPDATE r SET Mode = N'$m' FROM eps.Run r
WHERE r.RunId = @id AND r.Job = N'Update' AND r.Status = N'Running'
  AND NOT EXISTS (SELECT 1 FROM eps.Run o WITH (UPDLOCK, HOLDLOCK) WHERE o.Job = N'Update' AND o.Mode = N'$m' AND o.Status = N'Running' AND o.EndedAtUtc IS NULL AND o.RunId <> @id AND o.StartedAtUtc > DATEADD(HOUR, -$h, SYSUTCDATETIME()))
"@
}

function Request-EpsImageOnlyClaim {
    <# The claim on this update run's row (Get-EpsImageOnlyClaimSql). Never throws: a failed or lost claim = NOT claimed
       (nothing is swapped by this run). @{ Claimed; Reason }. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId)
    try {
        $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $RunId } -Query (Get-EpsImageOnlyClaimSql))
        if ($n -eq 1) { return @{ Claimed = $true; Reason = 'claimed: no other image-only swap runs' } }
        @{ Claimed = $false; Reason = 'another image-only swap runs now (it installs this one)' }
    } catch { @{ Claimed = $false; Reason = "the image-only claim could not be made ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

$script:EpsShortRunScope = '{"imageOnly":true}'   # 2.1.75 review L1: a short-mode run row is marked AT INSERT (eps.Run Scope)
function Get-EpsUpdateRunInsertSql {
    <#
      PURE. The update job's own run row, written only when it may run (2.1.74, the update job runs up to 2 executions so
      an image-only swap never waits for a normal update): @img = 1 (the short mode) always gets its row - its claim
      decides; a normal run gets its row only while no other NORMAL update run runs; a direct start without a queue
      message (@direct = 1, e.g. a duplicate start) only while NO update run runs at all. 0 rows = this execution ends.
      2.1.75 (review L1): "normal" is the ROW's kind, set AT INSERT - a short-mode row carries Scope '{"imageOnly":true}'
      from its first moment; every other update row is normal for its whole life, also when it later takes the image-only
      claim (Mode ImageOnly) or the update hold (Scope '{"updateHold":true}'). Mode is never used for this guard.
    #>
    $sc = $script:EpsShortRunScope; $h = [int]$script:EpsUpdateGuardHours
    @"
INSERT INTO eps.Run (RunId, Job, Mode, Scope) SELECT @id, N'Update', N'Preview', CASE WHEN @img = 1 THEN N'$sc' ELSE NULL END
WHERE @img = 1 OR NOT EXISTS (SELECT 1 FROM eps.Run o WITH (UPDLOCK, HOLDLOCK) WHERE o.Job = N'Update' AND o.Status = N'Running' AND o.EndedAtUtc IS NULL AND o.StartedAtUtc > DATEADD(HOUR, -$h, SYSUTCDATETIME()) AND (@direct = 1 OR ISNULL(o.Scope, N'') <> N'$sc'))
"@
}

# ---- 2.1.75 review M1: the short swap never undoes a concurrent normal update, provably. Two marks in eps.Setting (the
# engine identity, as the other update marks): 'update.rolling' = a NORMAL update is changing components (from before its
# database step to its last read-back), 'update.swapping' = a short swap is PATCHing (refreshed before each PATCH). Each
# side WRITES its own mark first and THEN reads the other's (one committed statement each): so the two can never both see
# "free" - a normal update that finds the swap mark WAITS until it is gone (the short roll takes minutes), and a short
# swap that finds the rolling mark (before its first PATCH or before ANY later one) STOPS, said "a normal update is
# rolling" - the next 15-minute check starts it again. A mark older than its bound is a crashed run's and ignored.
$script:EpsRollMarks = @{ normal = 'update.rolling'; short = 'update.swapping'; StaleMinutes = @{ normal = 120; short = 10 }; WaitSeconds = 900; PollSeconds = 5 }
$script:EpsNormalRollingText = 'a normal update is rolling'   # the stop's words - the tick's retry matches them (EPS-Scheduler)

function Test-EpsRollMarkFresh {
    <# PURE. A roll mark's value { runId; atUtc } is fresh = set and its atUtc within -StaleMinutes of -NowUtc. #>
    param([AllowEmptyString()][AllowNull()][string]$Value, [int]$StaleMinutes = 10, [datetime]$NowUtc = [datetime]::UtcNow)
    $m = [regex]::Match("$Value", '"atUtc"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"')
    if (-not $m.Success) { return $false }
    $at = [datetime]::ParseExact($m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal')
    $age = ($NowUtc.ToUniversalTime() - $at).TotalMinutes
    $age -lt $StaleMinutes -and $age -gt -5
}

function New-EpsRollGuard {
    <#
      The roll guard Invoke-EpsUpdateApply -RollGuard takes: @{ Role; SetMine { param([bool]$on) }; OtherActive { } -> bool }.
      -Role normal (a normal update) or short (an image-only swap - the short mode, or a normal run's own image-only path).
      A failed read: the SHORT side counts the other as active (it stops - safe), the NORMAL side as not (it goes on; its
      final read-back re-rolls anything not on its version). SetMine throws on a failure (the caller decides).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('normal', 'short')][string]$Role, $RunId)
    $cs = $ConnectionString; $mine = $script:EpsRollMarks[$Role]; $otherRole = if ($Role -eq 'normal') { 'short' } else { 'normal' }
    $other = $script:EpsRollMarks[$otherRole]; $stale = [int]$script:EpsRollMarks.StaleMinutes[$otherRole]; $rid = "$RunId"; $isShort = ($Role -eq 'short')
    @{ Role = $Role
       SetMine = { param([bool]$on)
            $v = if ($on) { [ordered]@{ runId = $rid; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress } else { '' }
            [void](Invoke-EpsSql -ConnectionString $cs -NonQuery -Parameters @{ n = $mine; v = $v } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');") }.GetNewClosure()
       OtherActive = {
            try { Test-EpsRollMarkFresh -Value "$(Invoke-EpsSql -ConnectionString $cs -Scalar -Parameters @{ n = $other } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" -StaleMinutes $stale }
            catch { $isShort } }.GetNewClosure() }
}

function Get-EpsImageOnlyLicence {
    <# READ ONLY. The stored licence for the short mode's channel (a Pro install asks its Pro channel): no knock, no pull, no
       store, no claim - the normal update's licence step does those. Never throws: @{ Text; Edition } ('community' on doubt). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        if (-not (Get-Command Get-EpsStoredLicence -ErrorAction SilentlyContinue) -or -not (Get-Command Resolve-EpsLicenceStatus -ErrorAction SilentlyContinue)) { return @{ Text = ''; Edition = 'community' } }
        $row = Get-EpsStoredLicence -ConnectionString $ConnectionString
        $text = if ($row) { "$($row.Text)" } else { '' }
        if (-not $text.Trim()) { return @{ Text = ''; Edition = 'community' } }
        $ed = Get-EpsLicenceEdition -License (Resolve-EpsLicenceStatus -Document $text) -TenantId (Get-EpsLicenceTenantId)
        @{ Text = $(if ($ed -ne 'community') { $text } else { '' }); Edition = "$ed" }
    } catch { @{ Text = ''; Edition = 'community' } }
}

function Save-EpsRunningImagesState {
    <# SEC-LANE-1 point 9: one read of what every job and the web app RUN now -> eps.UplinkState 'update.runningImages' (the
       uplink's closed shape is built from it, unchanged). As the updater identity (-TokenProvider). Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$TokenProvider, [scriptblock]$Log = { param($l, $m) })
    if (-not (Get-Command Get-EpsRunningImagesFact -ErrorAction SilentlyContinue)) { return }
    $s = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $TokenProvider
    try { $ri = Get-EpsRunningImagesFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $s }
    & $Log $(if ($ri.Ok) { 'Info' } else { 'Warning' }) "running images (SEC-LANE-1): $($ri.Reason)"
    if (-not $ri.Ok) { return }
    try {
        # eps.UplinkState.Value holds 4000 characters: the items that fit (in order) - never a cut-off JSON
        $its = @($ri.Items); $js = ConvertTo-Json -InputObject $its -Depth 4 -Compress
        while ($its.Count -gt 1 -and $js.Length -gt 4000) { $its = @($its[0..($its.Count - 2)]); $js = ConvertTo-Json -InputObject $its -Depth 4 -Compress }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $js } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.runningImages' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.runningImages', @v);" | Out-Null
    } catch { & $Log 'Warning' "running images: not stored: $($_.Exception.Message)" }
}

function Complete-EpsSwapRevisions {
    <#
      SEC-PATCH-PIPELINE-1 point 6 (owner: "will an attacker see the new or old image if they try to attack?"): the LAST step
      of BOTH paths after a swap was tried (the roll began: -Applied.Step apply / health / wait / done): Invoke-EpsRevisionConverge
      as the updater identity (-TokenProvider), its read-back stored as eps.UplinkState 'update.revisions' (the heartbeat's
      soft Update.revisions; a failed read stores nothing). Not proven = the update is FAILED at 'health' with the reason
      (never an old image answering silently; ROLL-RETRY-1 runs the roll again). Returns the (possibly changed) result.
      2.1.75 re-review N1 + B M2: a step 'wait' (a short swap stopped because a normal update is rolling, or a normal
      update that waited one out) and a stop before the roll read and change nothing. Every other result converges - also a
      re-run that PATCHed nothing (its components already on the image, but the first run's revision may never have become
      ready). The marks keep another roll out meanwhile. The latest revision must run the
      swap's image (-Applied.Image). -Converge { param($image) } is the test seam.
      2.1.76 (2.1.75 re-review A L1): -RollGuard = the guard the apply ran with (Hold = $true): the step runs INSIDE this
      run's roll mark (the apply leaves it set, Held), the mark's time is refreshed at every wait for a new revision, and it
      is cleared here at the end - whatever the result. So no other roll PATCHes an app while this run checks its revisions
      (before, both marks were cleared in the apply's finally and the check ran outside them: a normal update could move
      the web app meanwhile and the short run reported a false failure at 'health'). What keeps ANOTHER run's new revision
      safe is still the verdict rule (Get-EpsRevisionVerdict: nothing while the latest revision is not ready; only
      revisions older than a ready latest one are deactivated, never the latest).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$TokenProvider, $Applied, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Converge,
          [hashtable]$RollGuard = $null, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    try { Complete-EpsSwapRevisionsCore -ConnectionString $ConnectionString -TokenProvider $TokenProvider -Applied $Applied -Log $Log -Converge $Converge -RollGuard $RollGuard -Sleep $Sleep }
    finally { Clear-EpsHeldRollMark -RollGuard $RollGuard -Log $Log }
}

function Clear-EpsHeldRollMark {
    <# 2.1.76 (re-review A L1): clears a roll mark the apply left set for the revision step (-RollGuard Held) - once: Held
       goes off first. A guard not held = nothing. Never throws (a mark not cleared runs out on its own). #>
    param([hashtable]$RollGuard, [scriptblock]$Log = { param($l, $m) })
    if (-not ($RollGuard -and $RollGuard.Held)) { return }
    $RollGuard.Held = $false
    try { & $RollGuard.SetMine $false } catch { & $Log 'Warning' "roll guard: the mark could not be cleared ($((("$($_.Exception.Message)") -split "`n")[0])) - it runs out on its own" }
}

function Complete-EpsSwapRevisionsCore {
    <# The body of Complete-EpsSwapRevisions (above); the caller clears the roll mark after it. -Sleep = the wait (test seam). #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$TokenProvider, $Applied, [scriptblock]$Log = { param($l, $m) }, [scriptblock]$Converge,
          [hashtable]$RollGuard = $null, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    # 2.1.75 re-review B M2: EVERY result that reached the roll converges - also a ROLL-RETRY re-run that PATCHed nothing
    # because every component already reads back on the new image (the first run's new revision may never have become
    # ready, so the OLD one still answers). Only 'wait' (stopped by the other kind's mark) and a stop before the roll skip
    # it; the two marks keep a second roll from running meanwhile. No image to check against = the result is not proven
    if (-not $Applied -or "$($Applied.Step)" -notin 'apply', 'health', 'done') { return $Applied }
    if (-not "$($Applied.Image)") {
        $r0 = @{}; foreach ($k in @($Applied.Keys)) { $r0[$k] = $Applied[$k] }
        if ($r0.Ok) { $r0.Ok = $false; $r0.Step = 'health'; $r0.Reason = 'the swap is in, but the image it swapped to is not known - the revisions could not be checked' }
        return $r0
    }
    if (-not $Converge -and -not (Get-Command Invoke-EpsRevisionConverge -ErrorAction SilentlyContinue)) { return $Applied }
    # reviewer T L1: before the check starts, the mark's time is refreshed once (the update job's own PATCH may have waited
    # minutes since its last refresh), then after every wait below
    if ($RollGuard -and $RollGuard.Held) { try { & $RollGuard.SetMine $true } catch { } }
    $s = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $TokenProvider
    # A L1: while a new revision is waited for (at most 10 min), this run's mark is kept fresh (the short mark's bound is 10 min)
    $g = $RollGuard; $sl = $Sleep
    $markedWait = { param($sec) & $sl $sec; if ($g -and $g.Held) { try { & $g.SetMine $true } catch { } } }.GetNewClosure()
    try { $rv = if ($Converge) { & $Converge "$($Applied.Image)" } else { Invoke-EpsRevisionConverge -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Log $Log -Image "$($Applied.Image)" -Sleep $markedWait } } finally { $global:EPS_TokenProvider = $s }
    & $Log $(if ($rv.Ok) { 'Info' } else { 'Warning' }) "revisions (nothing old answers): $($rv.Reason)"
    if ($rv.Fact) {
        try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = ($rv.Fact | ConvertTo-Json -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'update.revisions' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.revisions', @v);" | Out-Null }
        catch { & $Log 'Warning' "revisions: the read-back was not stored: $($_.Exception.Message)" }
    }
    if ($rv.Ok) { return $Applied }
    $r = @{}; foreach ($k in @($Applied.Keys)) { $r[$k] = $Applied[$k] }
    if ($r.Ok) { $r.Ok = $false; $r.Step = 'health'; $r.Reason = "the swap is in, but $($rv.Reason)" }
    else { $r.Reason = "$($r.Reason); and $($rv.Reason)" }
    $r
}

function Set-EpsSecImgRefreshMark {
    <# SECIMG-1 (2.1.75 review M2): after an image-only update the Security image release overview is read once - the mark
       eps.Setting 'update.secimg-refresh' (the update's UTC time), as the normal cycle writes it. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) })
    try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = 'update.secimg-refresh'; v = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null; & $Log 'Info' 'security image releases: marked to be read again from Invardia once now' }
    catch { & $Log 'Warning' "security image releases: the read could not be marked ($($_.Exception.Message)) - the next heartbeat reads them" }
}

function Invoke-EpsImageOnlyUpdate {
    <#
      SEC-PATCH-PIPELINE-1 G3/G5: the update job's SHORT image-only mode (EPS_UPDATE_MODE=ImageOnly, set by the tick's 15-min
      check). ONLY: the signed release read (the ring's channel, verified) -> its name is image-only on the code this install
      runs -> the claim (never two at once) -> download + SHA-256 + size + VERSION -> the package's image-only marker
      (SEC-LANE-1) -> the build with ACR Tasks -> the jobs and the web app swapped (Invoke-EpsUpdateApply -ImageOnly) ->
      the prune mark (the old images go only after a job SUCCEEDED on the new one - the existing rule) -> runningImages.
      SKIPS: the run gate, the update hold, every job wait (a running execution keeps its image; Container Apps gives new
      executions the new template), the licence step, the database (schema / DbInit), every settings / converge step
      (vault shape, SQL admin group, build pool, web registration, built-in sign-in, update-head-check) and the
      registry clean-up. Returns the shape of Invoke-EpsUpdateCheck (+ Mode). Seams: -Http, -InstallKey, -TrustedKeys,
      -UpdaterClientId, -ApplyTokenProvider, -Fetch, -LicenceReader { } -> @{ Text; Edition }, -Claim { } -> @{ Claimed; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [scriptblock]$Log = { param($l, $m) },
          [scriptblock]$Http, [AllowNull()][object]$InstallKey = $null, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys,
          [AllowEmptyString()][AllowNull()][string]$Ring = $env:EPS_RING, [AllowNull()][object]$UpdaterClientId = $null,
          [scriptblock]$ApplyTokenProvider, [scriptblock]$Fetch, [int]$PollSeconds = 15, [AllowNull()][object]$RunId = $null,
          [scriptblock]$LicenceReader, [scriptblock]$Claim,
          # 2.1.75 review M1: the roll guard (New-EpsRollGuard -Role short); a test passes its own
          [hashtable]$RollGuard)
    $ringN = Get-EpsUpdateRing -Ring $Ring
    $gate = @{ Go = $true; Running = @(); Reason = 'image-only: no run gate (running executions keep their image)' }
    $out = { param($state, $ver, $sum, $applied, $track) & $Log $(if ($applied -and -not $applied.Ok) { 'Warning' } else { 'Info' }) $sum
             @{ State = "$state"; Version = "$ver"; Ring = $ringN; Gate = $gate; Head = $null; Track = $track; Applied = $applied; Summary = "$sum"; Mode = $script:EpsImageOnlyMode } }
    & $Log 'Info' "update cycle (EPS_UPDATE_MODE=$($script:EpsImageOnlyMode), SEC-PATCH-PIPELINE-1): running $Version, ring $ringN - the short path: no run gate, no job wait, no database or settings step"
    $updater = if ($null -ne $UpdaterClientId) { "$UpdaterClientId" } else { "$env:EPS_UPDATER_CLIENT_ID" }
    if (-not $updater) { return (& $out 'current' '' "image-only: this install has no updater identity (id-eps-updater) - nothing swapped; one install run adds it" $null $null) }
    if (-not $ApplyTokenProvider) { $ApplyTokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
    if ($null -eq $InstallKey) { $k = Get-EpsUplinkKey; $InstallKey = "$($k.Key)" }
    # the ring's signed release, as the normal update reads it (a Pro install: its Pro channel with the STORED licence)
    $lic = if ($LicenceReader) { & $LicenceReader } else { Get-EpsImageOnlyLicence -ConnectionString $ConnectionString }
    $t = $null
    if ("$($lic.Edition)" -and "$($lic.Edition)" -ne 'community' -and (Get-Command Get-EpsProUpdateTarget -ErrorAction SilentlyContinue)) {
        $licHttp = if ($Http) { $Http } else { { param($m, $u, $b, $hd) Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $hd } }
        $pt = Get-EpsProUpdateTarget -RunningVersion $Version -Ring $ringN -Http $licHttp -InstallKey "$InstallKey" -LicenceText "$($lic.Text)" -Edition "$($lic.Edition)" -TrustedKeys $TrustedKeys
        if ($pt.State -ne 'community') { $t = $pt }
    }
    if (-not $t) { $t = Get-EpsUpdateTarget -RunningVersion $Version -Ring $ringN -Http $Http -TrustedKeys $TrustedKeys }
    & $Log $(if ($t.State -in 'refused', 'unreachable') { 'Warning' } else { 'Info' }) "release for ring $ringN`: $($t.State) - $($t.Reason)"
    if ($t.State -ne 'available') { return (& $out $t.State $t.Version "image-only: nothing to swap on ring $ringN ($($t.State): $($t.Reason))" $null $null) }
    if (-not (Test-EpsImageOnlyVersion -Version $t.Version -InstalledVersion $Version)) {
        return (& $out $t.State $t.Version "image-only: $($t.Version) is not an image-only release on $Version (other code) - nothing swapped; the normal update installs it" $null $null)
    }
    $cl = if ($Claim) { & $Claim } elseif ($RunId) { Request-EpsImageOnlyClaim -ConnectionString $ConnectionString -RunId ([guid]"$RunId") } else { @{ Claimed = $false; Reason = 'no run row to claim on' } }
    & $Log 'Info' "image-only claim: $($cl.Reason)"
    if (-not $cl.Claimed) { return (& $out $t.State $t.Version "image-only: $($t.Version) not swapped by this run - $($cl.Reason)" $null $null) }
    $tr = Open-EpsUpdateRunTrack -InstallKey "$InstallKey" -Ring $ringN -FromVersion $Version -ToVersion $t.Version -Http $Http
    & $Log 'Info' "update run to Invardia: $($tr.Reason)"
    & $tr.Emit 'check' 'ok' "$($t.Version) is approved for ring $ringN (image-only)"
    $saved = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
    if (-not $RollGuard) { $RollGuard = New-EpsRollGuard -ConnectionString $ConnectionString -Role short -RunId $RunId }
    $RollGuard.Hold = $true   # 2.1.76 (re-review A L1): the mark stays set through the revision step, which clears it
    # the apply proves the marker on the package IT downloads, before anything is built or moved; no -Prune: the previous
    # images stay until a job succeeded on the new image (the mark below; the tick starts the clean-up then)
    try { $applied = Invoke-EpsUpdateApply -Target @{ Version = $t.Version; Sha256 = $t.Sha256; Size = $t.Size; DownloadUrl = $t.DownloadUrl } -RunningVersion $Version `
            -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Emit $tr.Emit -Log $Log -Fetch $Fetch -PollSeconds $PollSeconds -Prune $null -ImageOnly -RollGuard $RollGuard }
    catch { Clear-EpsHeldRollMark -RollGuard $RollGuard -Log $Log; throw }   # reviewer S L3: a throw out of the apply never leaves the mark held
    finally { $global:EPS_TokenProvider = $saved }
    # SEC-PATCH-PIPELINE-1 point 6: the LAST step of the swap - nothing old answers from the internet (read back, put right)
    $applied = Complete-EpsSwapRevisions -ConnectionString $ConnectionString -TokenProvider $ApplyTokenProvider -Applied $applied -Log $Log -RollGuard $RollGuard
    if ($applied.Ok) {
        try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsPrunePendingName; v = ([ordered]@{ version = "$($t.Version)"; fromVersion = "$Version"; swappedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress) } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null; & $Log 'Info' 'image clean-up: the previous images stay until a job succeeds on the new image' }
        catch { & $Log 'Warning' "image clean-up: the wait for the proof could not be marked ($($_.Exception.Message)) - the old images stay until a later update" }
        # 2.1.75 review M2 (SECIMG-1): the Security image release overview is read again once after an image-only update -
        # the same mark the normal cycle writes after its image-only swap (the support link takes it and reads the list)
        Set-EpsSecImgRefreshMark -ConnectionString $ConnectionString -Log $Log
    } elseif ("$($applied.Step)" -in 'download', 'verify', 'build', 'migrate' -and (Get-Command Send-EpsUpdateStopAlertNow -ErrorAction SilentlyContinue)) {
        $stopRow = [pscustomobject]@{ Status = 'PartlyFailed'; HeldReason = "update to $($t.Version) on ring $ringN stopped at '$($applied.Step)': $($applied.Reason)"; EndedAtUtc = [datetime]::UtcNow }
        $sa = Send-EpsUpdateStopAlertNow -ConnectionString $ConnectionString -Stop $stopRow -Version $Version -Key "$InstallKey"
        & $Log $(if ($sa.Sent) { 'Info' } else { 'Warning' }) "alert: $($sa.Reason)"
    }
    # AUD-01: the install changed (or stopped part way) - in the audit trail; the job is the actor
    if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) {
        try {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'update.apply' -Actor 'caj-eps-updater (image-only)' -ActorSource 'job' `
                -Target "Release|$Version -> $($t.Version)" -Reason "image-only on ring $ringN (SEC-PATCH-PIPELINE-1)" -Outcome $(if ($applied.Ok) { 'ok' } else { 'error' }) `
                -OutcomeText $(if ($applied.Ok) { "$(@($applied.Rolled).Count) component(s) swapped" } else { "stopped at '$($applied.Step)': $($applied.Reason)" }) `
                -Before @{ version = $Version } -After @{ version = $t.Version; ring = $ringN; rolled = @($applied.Rolled); step = "$($applied.Step)"; mixed = [bool]$applied.Mixed; imageOnly = $true })
        } catch { & $Log 'Warning' "audit: update.apply could not be written: $($_.Exception.Message)" }
    }
    # SEC-LANE-1 point 9: what RUNS now, after the swap (the uplink sends it as Update.runningImages)
    Save-EpsRunningImagesState -ConnectionString $ConnectionString -TokenProvider $ApplyTokenProvider -Log $Log
    $sum = if ($applied.Ok) { "updated $Version -> $($t.Version) on ring $ringN (image-only swap, short path; $(@($applied.Rolled).Count) components rolled)$(if (@($applied.Resent).Count) { "; $(@($applied.Resent).Count) call(s) did not answer and were sent once more" })" }
           else { "update to $($t.Version) on ring $ringN stopped at '$($applied.Step)': $($applied.Reason)" }
    # 2.1.75 review M1: a stop because a NORMAL update is rolling is no fault - the normal update installs the install
    # whole, and the next 15-minute check starts this swap again (EPS-Scheduler: a stop with these words is retried)
    if (-not $applied.Ok -and "$($applied.Step)" -eq 'wait') {
        return (& $out 'available' $t.Version "image-only: update to $($t.Version) on ring $ringN stopped: $($script:EpsNormalRollingText) ($($applied.Reason)) - the next 15-minute check starts it again" $null @{ Ok = $tr.Ok; Reason = $tr.Reason })
    }
    & $out 'available' $t.Version $sum $applied @{ Ok = $tr.Ok; Reason = $tr.Reason }
}

$script:EpsImageRetry = @{ MaxStarts = 3; LostMinutes = 30 }
function Get-EpsUpdateNowAlreadyDecision {
    <#
      PURE. 2.1.75 review L3 + M1: "already started" for an IMAGE PATCH (a 4-part version) by its OUTCOME, not by the start
      alone - so a short swap that failed, was stopped by a normal update, or whose message was refused / lost (an older
      update job that does not take EPS_UPDATE_MODE) is started again by the next 15-minute check, at most
      $script:EpsImageRetry.MaxStarts times per version. -Starts: the tick's starts of "update now for <v>"; -LastStartUtc:
      the newest one; -Runs: the update runs that started since it, NEWEST FIRST (Status, HeldReason); -UpdateRunning: an
      update runs now (a queued message waits behind it). A 3-part (code) version keeps the old rule: started once = done.
      @{ Already; Reason }.
    #>
    param([string]$Version, [int]$Starts = 0, $LastStartUtc, [object[]]$Runs = @(), [bool]$UpdateRunning = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $yes = { param($w) @{ Already = $true; Reason = $w } }; $no = { param($w) @{ Already = $false; Reason = $w } }
    if ($Starts -lt 1) { return (& $no 'not started yet') }
    $pv = $null
    if (-not ([version]::TryParse("$Version", [ref]$pv)) -or $pv.Revision -lt 1) { return (& $yes 'started (a code release: once)') }
    if ($Starts -ge [int]$script:EpsImageRetry.MaxStarts) { return (& $yes "started $Starts times - the nightly run takes it now") }
    $rs = @($Runs | Where-Object { $_ })
    if (@($rs | Where-Object { "$($_.Status)" -eq 'Running' }).Count -or ($UpdateRunning -and -not $rs.Count)) { return (& $yes 'started - an update runs now') }
    if ($rs.Count) {
        $h = "$($rs[0].HeldReason)"; $st = "$($rs[0].Status)"
        $rolling = if ($script:EpsNormalRollingText) { $script:EpsNormalRollingText } else { 'a normal update is rolling' }
        if ($h -like "*$rolling*") { return (& $no "the last try stopped because $rolling - started again") }
        if ($st -in 'Failed', 'PartlyFailed') { return (& $no "the last try did not install it ($st) - started again") }
        return (& $yes 'started - its run ended')
    }
    $last = if ($LastStartUtc -and $LastStartUtc -isnot [DBNull]) { [datetime]$LastStartUtc } else { $NowUtc }
    if (($NowUtc - $last).TotalMinutes -ge [int]$script:EpsImageRetry.LostMinutes) { return (& $no "no update run came of the start at $($last.ToString('HH:mm'))Z (its message was refused or lost) - started again") }
    & $yes 'started - its run has not begun yet'
}

function Get-EpsUpdateExpediteDecision {
    <#
      PURE (UPD-03, 2.0.97; PIM's 15-minute expedite check). Invardia's head answer (Get-EpsUpdateHead) -> @{ Start;
      Version; Reason }. Start only when: HTTP 200, expedite.apply = 'now', the head's version is NEWER than the installed
      one, 'until' has not passed, and no "update now" start was made for that version before (-AlreadyStarted).
      'window' = the nightly run takes it. IMAGE-30MIN-1: an image-only head (a 4-part version on the installed code) starts
      without a mark, once per version.
    #>
    param([AllowNull()][object]$Head, [string]$InstalledVersion = '', [bool]$AlreadyStarted = $false, [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($why, $v) @{ Start = $false; Version = "$v"; Reason = "$why" } }
    if (-not $Head -or [int]$Head.Status -ne 200) { return (& $no "no answer to read$(if ($Head -and $Head.Reason) { ": $($Head.Reason)" })" '') }
    $v = "$($Head.Version)".Trim()
    # IMAGE-30MIN-1 (owner 2026-11-24, via Invardia: "goal is to get img upd faster when security cve detected in img"): an
    # IMAGE-ONLY release on this install's ring starts at once, with or without an "update now" mark. Image-only by its
    # name (as PIM's Get-PimImageOnlyUpdateDecision): a 4-part version on the SAME code (first three parts) as the one this
    # install runs, newer than it. The update run then proves the package's image-only marker (SEC-LANE-1) before it swaps.
    $a = $null; $b = $null
    $readable = [version]::TryParse($v, [ref]$a) -and [version]::TryParse("$InstalledVersion".Trim(), [ref]$b)
    $imageOnly = Test-EpsImageOnlyVersion -Version $v -InstalledVersion $InstalledVersion
    if ($imageOnly) {
        if ($AlreadyStarted) { return (& $no "an update was already started for $v by update now" $v) }
        # SEC-PATCH-PIPELINE-1 G3/G5: ImageOnly = the tick starts the SHORT image-only path (EPS_UPDATE_MODE=ImageOnly)
        return @{ Start = $true; Version = $v; ImageOnly = $true; Reason = "image-only security update on this ring (IMAGE-30MIN-1): $InstalledVersion -> $v" }
    }
    if (-not $Head.Expedite) { return (& $no 'no "update now" for this install' $v) }
    if ("$($Head.Expedite.Apply)" -eq 'window') { return (& $no '"update now" within the agreed hours: the nightly run takes it' $v) }
    if ("$($Head.Expedite.Apply)" -ne 'now') { return (& $no 'an "update now" mark that cannot be read' $v) }
    if (-not $readable) { return (& $no 'a version that cannot be read' $v) }
    if ($a -le $b) { return (& $no "this install runs $InstalledVersion (the head is $v)" $v) }
    $u = "$($Head.Expedite.Until)".Trim()
    if ($u) {
        $until = [datetimeoffset]::MinValue
        if (-not [datetimeoffset]::TryParse($u, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$until)) { return (& $no "the mark's end ('$u') cannot be read" $v) }
        if ($NowUtc.ToUniversalTime() -gt $until.UtcDateTime) { return (& $no 'the "update now" mark has run out' $v) }
    }
    if ($AlreadyStarted) { return (& $no "an update was already started for $v by update now" $v) }
    $why = ("$($Head.Expedite.Reason)" -replace '\s+', ' ').Trim(); if ($why.Length -gt 200) { $why = $why.Substring(0, 197) + '...' }
    @{ Start = $true; Version = $v; Reason = $(if ($why) { $why } else { 'no reason given' }) }
}

function Invoke-EpsUpdateExpediteCheck {
    <#
      UPD-03 (Invardia review 2026-11-07, framework §8.18 "update now"): the TICK asks Invardia's head call once every 15
      minutes (the tick that runs in minutes 0-4, 15-19, 30-34, 45-49) and says whether the update job should start now.
      The ring, the channel and the Key Vault come from the setting the update job writes on every run (update-head-check);
      the install key from the Key Vault as the uplink reads it. Read only - never writes; the caller starts the job and
      records it in its run. Off (Checked = $false) when not due, without the setting, the key or a readable version.
      Never throws. -Http / -GetKey / -AlreadyStarted { param($v) } are seams. @{ Checked; Start; Version; Reason; ImageOnly }
      (ImageOnly: the tick starts the short image-only mode, SEC-PATCH-PIPELINE-1).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$InstalledVersion, [datetime]$NowUtc = [datetime]::UtcNow,
          [scriptblock]$Http, [scriptblock]$GetKey, [scriptblock]$AlreadyStarted,
          # { } -> the stored licence text (the tick passes its own reader - its role reads only that column)
          [scriptblock]$GetLicence)
    $off = { param($why) @{ Checked = $false; Start = $false; Version = ''; Reason = "$why" } }
    try {
        if (($NowUtc.ToUniversalTime().Minute % 15) -ge 5) { return (& $off 'not due (every 15 minutes)') }
        $raw = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsUpdateHeadSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
        if (-not "$raw".Trim()) { return (& $off 'the update job has not run on this release yet (no update-head-check)') }
        $hc = "$raw" | ConvertFrom-Json
        $ring = "$($hc.ring)"; $kind = "$($hc.kind)"
        if ($ring -notmatch '^[0-3]$' -or $kind -notin 'code', 'community') { return (& $off 'update-head-check cannot be read') }
        $k = if ($GetKey) { & $GetKey "$($hc.vault)" } else { Get-EpsUplinkKey -VaultName $(if ("$($hc.vault)" -match '^[A-Za-z0-9-]{3,24}$') { "$($hc.vault)" } else { Get-EpsUplinkVaultName }) }
        if (-not "$($k.Key)") { return (& $off "no install key ($($k.Reason))") }
        # a Pro install's head needs its licence (found live 2026-11-07 22:15Z: kind 'code' without it = "Invardia refused the
        # licence (unreadable)"); the tick reads only the licence TEXT (2.0.98 grant: SELECT(Id, LicenceText) on eps.License)
        $lic = ''
        if ($kind -eq 'code') {
            $lic = if ($GetLicence) { "$(& $GetLicence)".Trim() } else { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query 'SELECT LicenceText FROM eps.License WHERE Id = 1')".Trim() }
            if (-not $lic) { return (& $off 'a Pro install without a stored licence (the update job asks for it)') }
        }
        $h = if ($lic) { Get-EpsUpdateHead -InstallKey "$($k.Key)" -Ring ([int]$ring) -LicenceText $lic -Http $Http } else { Get-EpsUpdateHead -InstallKey "$($k.Key)" -Ring ([int]$ring) -Kind $kind -Http $Http }
        $done = $false
        if ($h.Status -eq 200 -and "$($h.Version)" -and $AlreadyStarted) { $done = [bool](& $AlreadyStarted "$($h.Version)") }
        $d = Get-EpsUpdateExpediteDecision -Head $h -InstalledVersion $InstalledVersion -AlreadyStarted $done -NowUtc $NowUtc
        @{ Checked = $true; Start = [bool]$d.Start; Version = "$($d.Version)"; Reason = "$($d.Reason)"; ImageOnly = [bool]$d.ImageOnly }
    } catch { return (& $off "the check failed: $((("$($_.Exception.Message)") -split "`n")[0])") }
}

function Get-EpsUpdateRunGate {
    <# Read only in phase 1: would an update have to wait? Go when no work job is running (the tick and the update job
       itself do not count). @{ Go; Running (job names); Reason }. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT DISTINCT Job FROM eps.Run WHERE Status = 'Running' AND Job NOT IN ('Tick', 'Update')")
    $jobs = @($rows | ForEach-Object { "$($_.Job)" } | Where-Object { $_ })
    if ($jobs.Count) { return @{ Go = $false; Running = $jobs; Reason = "an update would wait for: $($jobs -join ', ')" } }
    return @{ Go = $true; Running = @(); Reason = 'no job is running: an update could start' }
}

# ---- UPD-HOLD (framework §8.18, owner 2026-11-05 "it can destroy schema"): an update never changes the database under a
# running run. It is installed BETWEEN runs and a waiting update goes FIRST: the update run marks itself as the hold
# (eps.Run Scope '{"updateHold":true}' on its own Running row - JSON, as the column is) -> the scheduler dispatches nothing new; the update then waits until
# no work job runs (eps.Run AND the Container Apps executions), at most 45 minutes, else it gives up until the next night.
# The hold ends with the run (Status leaves Running), is lifted in a finally, and expires on its own after 120 minutes (a
# crashed update never blocks the product). Nothing is ever cancelled.
$script:EpsUpdateHold = @{ Scope = '{"updateHold":true}'; ExpireMinutes = 120; WaitMinutes = 45; PollSeconds = 30; StuckMinutes = 120
    # always running or part of the update itself - never waited for: the scheduler (dispatches nothing while held), the
    # support-access job (no schema use beyond its own row), the setup job (the update's own migrate) and the update job
    # UPLINK-SLOT-1 (2.1.48): nor the Invardia support link (it reads, sends and writes only its own state)
    NotWaitedFor = @('caj-eps-tick', 'caj-eps-engine', 'caj-eps-support', 'caj-eps-dbinit', 'caj-eps-update', 'caj-eps-updater', 'caj-eps-uplink') }

function Get-EpsUpdateHoldSql {
    <# PURE. The scheduler's read: is an update holding? (its own Running row, marked, not past the expiry). #>
    "SELECT COUNT(*) FROM eps.Run WHERE Job = N'Update' AND Status = N'Running' AND EndedAtUtc IS NULL AND Scope = N'$($script:EpsUpdateHold.Scope)' AND StartedAtUtc > DATEADD(MINUTE, -$([int]$script:EpsUpdateHold.ExpireMinutes), SYSUTCDATETIME())"
}

function Test-EpsUpdateHold {
    <# Is an update holding the dispatch? Never throws: a failed read = no hold (the product never stops on it). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { return ([int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query (Get-EpsUpdateHoldSql)) -gt 0) } catch { return $false }
}

function Set-EpsUpdateHold {
    <# Marks (-On) or unmarks this update run as the hold. Never throws; returns $true when the row changed. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [switch]$On)
    try {
        $n = Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $RunId; s = $(if ($On) { $script:EpsUpdateHold.Scope } else { [DBNull]::Value }) } `
            -Query "UPDATE eps.Run SET Scope = @s WHERE RunId = @id AND Job = N'Update'"
        return ([int]$n -eq 1)
    } catch { return $false }
}

# ---- ROLL-HUNG-1 (framework/REQUIREMENTS.md, Invardia 2026-11-20, all products; PIM found a publish execution "Running"
# 333 min with ZERO log lines that held the roll twice): an execution that blocks the roll is HUNG only when ALL hold - it
# runs more than 10x its usual length (the median of the job's last finished runs, at least 3), at least 120 min, and its
# run has written NO log line since it started (none in eps.RunLog; an execution with no run row at all wrote none). Then
# the updater stops that one execution, reads back Stopped, records it (the run "stalled: hung ...", code eps-run-0103 -
# the run report is Invardia's ONE fix request; the heartbeat's Pipeline says stuck) and rolls. A run that writes log
# lines is NEVER stopped, however long it takes (the owner's long-run rule). EPS also keeps a run whose engine watchdog
# moved its progress in the last 60 min (alive, only silent at log level Off).
$script:EpsRollHung = @{ Factor = 10; MinMinutes = 120; MinRuns = 3; AliveProgressMinutes = 60; ReadBackTries = 12; ReadBackSeconds = 5 }

function Get-EpsHungExecutionVerdict {
    <# PURE. One Running execution that blocks the roll -> @{ Hung; Reason; AgeMin; UsualMin }. -Durations: the job's last
       finished runs in minutes; -LogLines: its run's log lines since it started (0 when it has no run row); -ProgressAtUtc:
       its run's last watchdog progress ($null = none). #>
    param([Parameter(Mandatory)][datetime]$StartedUtc, [double[]]$Durations = @(), [int]$LogLines = 0, $ProgressAtUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $age = [Math]::Round(($now - [datetime]::SpecifyKind($StartedUtc, 'Utc')).TotalMinutes, 1)
    $d = @($Durations | Where-Object { $null -ne $_ } | Sort-Object)
    $usual = if ($d.Count -ge $script:EpsRollHung.MinRuns) { [Math]::Max(1.0, [double]$d[[int][Math]::Floor(($d.Count - 1) / 2)]) } else { $null }
    $v = @{ Hung = $false; Reason = ''; AgeMin = $age; UsualMin = $usual }
    if ($LogLines -gt 0) { $v.Reason = "it has written $LogLines log line(s) - a run that logs is never stopped"; return $v }
    if (-not $usual) { $v.Reason = "no usual length (fewer than $($script:EpsRollHung.MinRuns) finished runs) - not judged"; return $v }
    if ($age -lt $script:EpsRollHung.MinMinutes -or $age -le $script:EpsRollHung.Factor * $usual) { $v.Reason = "running $([int]$age) min, usual $([Math]::Round($usual, 1)) min - inside the bound"; return $v }
    if ($ProgressAtUtc -and $ProgressAtUtc -isnot [DBNull]) {
        $quiet = ($now - [datetime]::SpecifyKind([datetime]$ProgressAtUtc, 'Utc')).TotalMinutes
        if ($quiet -lt $script:EpsRollHung.AliveProgressMinutes) { $v.Reason = "its progress moved $([int]$quiet) min ago - alive, not hung"; return $v }
    }
    $v.Hung = $true
    $v.Reason = "running $([int]$age) min, more than $($script:EpsRollHung.Factor)x its usual $([Math]::Round($usual, 1)) min, with no log line since it started"
    $v
}

# Stop-EpsHungExecution (the stop, its read-back and the record) lives in EPS-UpdateApply.ps1 with the other ARM writes

function Get-EpsUpdateRunningWork {
    <#
      Which work jobs run now? eps.Run (Running, not Tick / Update) AND - with -Arm - the Container Apps executions in state
      Running of every job not in NotWaitedFor (an execution that started but has not written its run row yet). A job read
      that fails counts as RUNNING (never migrate on doubt). -Arm { param($path) } returns the ARM JSON; -Jobs the job names.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Arm, [string[]]$Jobs = @(),
          # UPD-STUCK-RUN (found live 2026-11-06 at internal: caj-eps-tamper 4w76v "Running" for 4.5 h with no run row held the
          # 2.0.90 update; framework UPD-06): an execution Running longer than -StuckMinutes while NO run row is Running at
          # all is STUCK - handed to -OnStuck { param($job, $execution, $startUtc) } (the updater stops it) and not waited for.
          # A long but real run always has its Running row, so it is still waited for.
          [int]$StuckMinutes = $script:EpsUpdateHold.StuckMinutes, [scriptblock]$OnStuck, [datetime]$NowUtc = [datetime]::UtcNow,
          # ROLL-HUNG-1: -OnHung { param($job, $execution, $startUtc, $verdict, $epsJob, $runId) -> $true when it was stopped
          # and read back Stopped } - a HUNG execution (Get-EpsHungExecutionVerdict) is then not waited for, nor its run row
          [scriptblock]$OnHung)
    $out = [System.Collections.Generic.List[string]]::new()
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT RunId, Job, StartedAtUtc FROM eps.Run WHERE Status = 'Running' AND Job NOT IN ('Tick', 'Update')")
    $resolved = [System.Collections.Generic.HashSet[string]]::new()
    # ROLL-HUNG-1: the eps.Run job name of each Container Apps job (the schedule's AcaJobName)
    $epsJobOf = @{}
    if ($OnHung -and (Get-Command Get-EpsDefaultJobSchedule -ErrorAction SilentlyContinue)) { foreach ($s in @(Get-EpsDefaultJobSchedule)) { if ($s.AcaJobName) { $epsJobOf["$($s.AcaJobName)"] = "$($s.Job)" } } }
    if ($Arm) {
        foreach ($j in @($Jobs | Where-Object { $_ -and $_ -notin $script:EpsUpdateHold.NotWaitedFor })) {
            try {
                $ex = & $Arm $j
                $running = @(@($ex.value) | Where-Object { "$($_.properties.status)" -eq 'Running' })
                $live = 0
                foreach ($e in $running) {
                    $st = [datetime]::MinValue
                    $hasStart = [datetime]::TryParse("$($e.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st)
                    if ($StuckMinutes -gt 0 -and $hasStart -and -not $rows.Count -and ($NowUtc - $st).TotalMinutes -ge $StuckMinutes) {
                        if ($OnStuck) { try { & $OnStuck $j "$($e.name)" $st } catch { } }
                        continue
                    }
                    # ROLL-HUNG-1: judged only past the 120-min floor (no SQL read for a young run); any doubt = waited for
                    if ($OnHung -and $hasStart -and $epsJobOf.Contains($j) -and ($NowUtc - $st).TotalMinutes -ge $script:EpsRollHung.MinMinutes) {
                        try {
                            $ej = $epsJobOf[$j]
                            # its run row = the job's run that started with it (the watchdog's own match: from 2 min before)
                            $rr = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $ej; s = $st.AddMinutes(-2) } -Query "SELECT TOP (1) RunId, ProgressAtUtc FROM eps.Run WHERE Job = @j AND StartedAtUtc >= @s ORDER BY StartedAtUtc")[0]
                            $lines = if ($rr) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ r = $rr.RunId } -Query 'SELECT COUNT(*) FROM eps.RunLog WHERE RunId = @r') } else { 0 }
                            $dur = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $ej } -Query "SELECT TOP 10 DATEDIFF(second, StartedAtUtc, EndedAtUtc) / 60.0 AS M FROM eps.Run WHERE Job = @j AND EndedAtUtc IS NOT NULL AND Status IN ('Succeeded', 'PartlyFailed') ORDER BY StartedAtUtc DESC" | ForEach-Object { [double]$_.M })
                            $hv = Get-EpsHungExecutionVerdict -StartedUtc $st -Durations $dur -LogLines $lines -ProgressAtUtc $(if ($rr) { $rr.ProgressAtUtc }) -NowUtc $NowUtc
                            if ($hv.Hung -and (& $OnHung $j "$($e.name)" $st $hv $ej $(if ($rr) { $rr.RunId }))) {
                                if ($rr) { [void]$resolved.Add("$($rr.RunId)") }
                                continue
                            }
                        } catch { }
                    }
                    $live++
                }
                if ($live) { $out.Add($j) }
            } catch { $out.Add("$j (its executions could not be read: $((("$($_.Exception.Message)") -split "`n")[0].Substring(0, [Math]::Min(120, (("$($_.Exception.Message)") -split "`n")[0].Length))))") }
        }
    }
    # the running run rows - but not one whose hung execution was just stopped and recorded (ROLL-HUNG-1)
    foreach ($r in $rows) { if ("$($r.Job)" -and -not $resolved.Contains("$($r.RunId)") -and -not $out.Contains("$($r.Job)")) { $out.Add("$($r.Job)") } }
    return @($out | Select-Object -Unique)
}

function Wait-EpsUpdateQuiet {
    <#
      Waits until no work job runs: -Probe { } -> the running job names (Get-EpsUpdateRunningWork). Checks at once, then every
      -PollSeconds, at most -WaitMinutes. @{ Go; Waited (minutes); Running (the last names) }. -Sleep / -Now are seams.
    #>
    param([Parameter(Mandatory)][scriptblock]$Probe, [int]$WaitMinutes = $script:EpsUpdateHold.WaitMinutes, [int]$PollSeconds = $script:EpsUpdateHold.PollSeconds,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow }, [scriptblock]$Log = { param($l, $m) })
    $start = & $Now; $last = @(); $said = ''
    while ($true) {
        $last = @(& $Probe)
        $mins = [math]::Round(((& $Now) - $start).TotalMinutes, 1)
        if (-not $last.Count) { return @{ Go = $true; Waited = $mins; Running = @() } }
        $txt = $last -join ', '
        if ($txt -ne $said) { & $Log 'Info' "update hold: waiting for $txt (the database is changed only between runs)"; $said = $txt }
        if (((& $Now) - $start).TotalMinutes -ge $WaitMinutes) { return @{ Go = $false; Waited = $mins; Running = $last } }
        & $Sleep $PollSeconds
    }
}

function Send-EpsUpdateRunTrack {
    <#
      Framework §8.8: an update run to Invardia (POST /api/install/runs kind 'update', then its events). Phase 1 reports the
      check and the verification as done and the install step as WAITING - this release only checks. Best effort, 10 s,
      never throws. @{ Ok; RunId; Reason }.
    #>
    param([AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][int]$Ring, [Parameter(Mandatory)][string]$FromVersion,
          [Parameter(Mandatory)][string]$ToVersion, [string]$WaitReason = 'this release of the updater only checks: the install step comes with the next updater release',
          [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase)
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return @{ Ok = $false; RunId = ''; Reason = 'no install key: the update run is not reported' } }
    $base = "$BaseUrl".Trim().TrimEnd('/')
    $send = { param($m, $u, $b, $h) if ($Http) { & $Http $m $u $b $h } else { Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $h -TimeoutSec 10 } }
    $o = & $send 'POST' "$base/api/install/runs" ([ordered]@{ productId = $script:EpsUpdateProduct; kind = 'update'; ring = $Ring; fromVersion = $FromVersion; toVersion = $ToVersion }) @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    if ([int]$o.status -ne 201 -or -not "$($o.body.token)") { return @{ Ok = $false; RunId = ''; Reason = "Invardia did not open the update run (HTTP $([int]$o.status))" } }
    $hdr = if ("$($o.body.tokenHeader)" -match '^X-Invardia-[A-Za-z-]+$') { "$($o.body.tokenHeader)" } else { 'X-Invardia-Install-Token' }
    $ev = if ("$($o.body.eventsUrl)" -match '^https://') { "$($o.body.eventsUrl)" } else { "$base/api/install/events" }
    $now = [datetime]::UtcNow.ToString('o'); $seq = 0; $bad = 0
    foreach ($e in @(@{ id = 'check'; state = 'ok'; message = "$ToVersion is approved for ring $Ring" }, @{ id = 'verify'; state = 'ok'; message = 'the release information is genuine and complete' }, @{ id = 'apply'; state = 'waiting'; message = $WaitReason })) {
        $seq++
        $r = & $send 'POST' $ev ([ordered]@{ seq = $seq; step = @{ id = $e.id; title = $script:EpsUpdateRunSteps[$e.id] }; state = $e.state; at = $now; message = $e.message }) @{ $hdr = "$($o.body.token)" }
        if ([int]$r.status -notin 200, 201, 202, 204) { $bad++ }
    }
    return @{ Ok = ($bad -eq 0); RunId = "$($o.body.runId)"; Reason = $(if ($bad) { "$bad event(s) not taken" } else { 'reported' }) }
}

function Open-EpsUpdateRunTrack {
    <#
      Framework §8.8 for an APPLY: opens the update run (POST /api/install/runs kind 'update') and returns an emitter
      { param($step, $state, $message) } that posts each stage as it happens (SI's step ids: check, download, verify,
      build, migrate, apply, health, done, failed). Best effort, 10 s; the first refused event stops the tracking (SI's
      rule) - the update itself never waits on Invardia. @{ Ok; RunId; Emit; Reason }.
    #>
    param([AllowEmptyString()][string]$InstallKey, [Parameter(Mandatory)][int]$Ring, [Parameter(Mandatory)][string]$FromVersion, [Parameter(Mandatory)][string]$ToVersion,
          [scriptblock]$Http, [string]$BaseUrl = $script:EpsUpdateBase)
    $none = { param($s, $st, $m) }
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { return @{ Ok = $false; RunId = ''; Emit = $none; Reason = 'no install key: the update run is not reported' } }
    $base = "$BaseUrl".Trim().TrimEnd('/')
    $send = { param($m, $u, $b, $h) if ($Http) { & $Http $m $u $b $h } else { Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $h -TimeoutSec 10 } }.GetNewClosure()
    $o = & $send 'POST' "$base/api/install/runs" ([ordered]@{ productId = $script:EpsUpdateProduct; kind = 'update'; ring = $Ring; fromVersion = $FromVersion; toVersion = $ToVersion }) @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }
    if ([int]$o.status -ne 201 -or -not "$($o.body.token)") { return @{ Ok = $false; RunId = ''; Emit = $none; Reason = "Invardia did not open the update run (HTTP $([int]$o.status))" } }
    $st = @{ Seq = 0; Stopped = $false; Hdr = $(if ("$($o.body.tokenHeader)" -match '^X-Invardia-[A-Za-z-]+$') { "$($o.body.tokenHeader)" } else { 'X-Invardia-Install-Token' })
             Url = $(if ("$($o.body.eventsUrl)" -match '^https://') { "$($o.body.eventsUrl)" } else { "$base/api/install/events" }); Token = "$($o.body.token)"; Titles = $script:EpsUpdateApplySteps }
    $emit = {
        param($step, $state, $message)
        if ($st.Stopped) { return }
        $st.Seq++
        $r = & $send 'POST' $st.Url ([ordered]@{ seq = $st.Seq; step = @{ id = $step; title = $(if ($st.Titles -and $st.Titles.Contains($step)) { $st.Titles[$step] } else { $step }) }; state = $state; at = [datetime]::UtcNow.ToString('o'); message = "$message" }) @{ $st.Hdr = $st.Token }
        if ([int]$r.status -notin 200, 201, 202, 204) { $st.Stopped = $true }
    }.GetNewClosure()
    @{ Ok = $true; RunId = "$($o.body.runId)"; Emit = $emit; Reason = 'opened' }
}

function Invoke-EpsUpdateCheck {
    <#
      The update job's whole cycle: check, verify, "update now", the run gate - and (phase 2) the APPLY of an available
      release when the job has its updater identity and no work job runs (else it waits for the next night: owner "Give
      up, retry next night"). -Log { param($level, $msg) }. Seams: -Http, -InstallKey (else read from the Key Vault as the
      uplink does), -TrustedKeys, -UpdaterClientId (else EPS_UPDATER_CLIENT_ID), -ApplyTokenProvider, -Fetch, -CheckOnly.
      Returns @{ State; Version; Ring; Gate; Head; Track; Applied; Summary }. A version that is only reported (no apply)
      is reported to Invardia ONCE per version (the previous run's summary says it was).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [scriptblock]$Log = { param($l, $m) },
          [scriptblock]$Http, [AllowNull()][object]$InstallKey = $null, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys,
          [AllowEmptyString()][AllowNull()][string]$Ring = $env:EPS_RING, [AllowNull()][object]$UpdaterClientId = $null, [switch]$CheckOnly,
          [scriptblock]$ApplyTokenProvider, [scriptblock]$Fetch, [int]$PollSeconds = 15,
          # UPD-HOLD: this update run's eps.Run row (the hold is marked on it; none = no hold, the apply waits as before),
          # -QuietProbe { } -> running work job names (default: eps.Run + the ARM executions), -WaitSleep { param($s) }
          [AllowNull()][object]$RunId = $null, [scriptblock]$QuietProbe, [scriptblock]$WaitSleep, [scriptblock]$WaitNow,
          # 2.1.75 review M1: the roll guard for the apply (default New-EpsRollGuard, normal or short by the release); a test passes its own
          [hashtable]$RollGuard)
    $ringN = Get-EpsUpdateRing -Ring $Ring
    & $Log 'Info' "update cycle: running $Version, ring $ringN"
    $t = Get-EpsUpdateTarget -RunningVersion $Version -Ring $ringN -Http $Http -TrustedKeys $TrustedKeys
    & $Log $(if ($t.State -in 'refused', 'unreachable') { 'Warning' } else { 'Info' }) "release for ring $ringN`: $($t.State) - $($t.Reason)"
    # [object], not [string]: a [string] parameter turns $null into '' and the vault was never read (found live 2026-11-04)
    if ($null -eq $InstallKey) { $k = Get-EpsUplinkKey; $InstallKey = "$($k.Key)"; if (-not $InstallKey) { & $Log 'Info' "no install key ($($k.Reason)): update now and the update run report are skipped" } }
    $updater = if ($null -ne $UpdaterClientId) { "$UpdaterClientId" } else { "$env:EPS_UPDATER_CLIENT_ID" }
    if (-not $ApplyTokenProvider -and $updater) { $ApplyTokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
    # INSTALL-PRO (2.0.86; SI / PIM's licence path): knock -> pull -> verify -> store (the install's Key Vault, as the
    # updater identity, framework §12.25) -> claim the install key (LIC-01) -> the SIGNED Pro channel (kind 'code', the
    # same verifier, the same sequence guard) instead of the Community channel. No licence = Community, exactly as before;
    # a Community install never knocks.
    $proLicence = ''; $proEdition = 'community'; $fromPro = $false; $licHttp = $Http
    if (Get-Command Invoke-EpsLicenceCycle -ErrorAction SilentlyContinue) {
        $licHttp = if ($Http) { $Http } else { { param($m, $u, $b, $hd) Invoke-EpsUpdateHttp -Method $m -Url $u -Body $b -Headers $hd } }
        $write = if ($CheckOnly -or -not $ApplyTokenProvider) { { param($n, $v) @{ Ok = $false; Reason = 'this run has no updater identity (id-eps-updater) to write the Key Vault' } } }
                 else { { param($n, $v) $s0 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider; try { Set-EpsInstallSecret -Name $n -Value $v } finally { $global:EPS_TokenProvider = $s0 } } }
        $lc = Invoke-EpsLicenceCycle -ConnectionString $ConnectionString -Version $Version -Http $licHttp -InstallKey "$InstallKey" -WriteSecret $write -Log $Log
        if ($lc.InstallKey) { $InstallKey = "$($lc.InstallKey)" }
        $proLicence = "$($lc.LicenceText)"; $proEdition = "$($lc.Edition)"
        if ($proEdition -ne 'community') {
            $pt = Get-EpsProUpdateTarget -RunningVersion $Version -Ring $ringN -Http $licHttp -InstallKey $InstallKey -LicenceText $proLicence -Edition $proEdition -TrustedKeys $TrustedKeys
            & $Log $(if ($pt.State -in 'refused', 'unreachable') { 'Warning' } else { 'Info' }) "Pro channel for ring $ringN`: $($pt.State) - $($pt.Reason)"
            if ($pt.State -ne 'community') { $t = $pt; $fromPro = $true }
        }
    }
    $h = Get-EpsUpdateHead -InstallKey $InstallKey -Ring $ringN -Http $Http -LicenceText $proLicence
    # UPD-03 (2.0.97): what the tick needs to ask "update now" every 15 minutes - the ring, the channel, the vault (no key,
    # no licence: the tick reads the key from the vault itself). Never fails the update.
    # WORKER-UPD (2.0.102, framework §5.5): + the version this install RUNS - the hybrid worker's daily update follows it
    try {
        $hcv = [ordered]@{ ring = $ringN; kind = $(if ($proEdition -ne 'community') { 'code' } else { 'community' }); vault = "$(Get-EpsUplinkVaultName)"; version = "$Version" } | ConvertTo-Json -Compress
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsUpdateHeadSetting; v = $hcv } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');
'@ | Out-Null
    } catch { & $Log 'Warning' "update now: the tick's check could not be prepared ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    # always said (found live 2026-11-04: a silent skip hid why no head call was made)
    & $Log $(if ($InstallKey -and $h.Status -ne 200) { 'Warning' } else { 'Info' }) "update now: $($h.Reason)$(if ($h.Status) { " (HTTP $($h.Status))" })"
    $g = Get-EpsUpdateRunGate -ConnectionString $ConnectionString
    & $Log 'Info' "run gate: $($g.Reason)"
    $track = $null; $applied = $null
    # PHASE 2 (UPDATER-1 apply): the update job has its own identity id-eps-updater (EPS_UPDATER_CLIENT_ID); without it
    # (an install made before it) the job only checks and reports, as phase 1 did
    # framework installer rule 11: EVERY run with the updater identity re-enforces + reads back a private install's vault shape
    $vault = $null
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsVaultShapeCheck -ErrorAction SilentlyContinue)) {
        $saved0 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try { $vault = Invoke-EpsVaultShapeCheck -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved0 }
        & $Log $(if ($vault.State -eq 'failed') { 'Warning' } else { 'Info' }) "key vault shape (rule 11): $($vault.State) - $($vault.Reason)"
    }
    # framework §4.5 SQL-ADMIN-GROUP G2/G4/G5 (the owner: "both setup and upd"): EVERY run with the updater identity
    # converges the database setup identity's membership of the SQL admin group and renews a time-limited one ending
    # within 30 days; reports its own Graph roles and a non-role-assignable group (a finding). Never fails the run here:
    # a refusal is a warning (an update's apply converges again and does not start the database job without it).
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsSqlAdminGroupConverge -ErrorAction SilentlyContinue)) {
        $saved2 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try {
            $cv = Invoke-EpsSqlAdminGroupConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
            foreach ($l in $cv.Lines) { & $Log $(if ($l -match '^(WARNING|FINDING)|WARNING:') { 'Warning' } else { 'Info' }) "SQL admin group: $l" }
        } catch { & $Log 'Warning' "SQL admin group: $((("$($_.Exception.Message)") -split "`n")[0])" }
        finally { $global:EPS_TokenProvider = $saved2 }
    }
    # SEC-10 (2.1.2): the Key Vault setup steps as read now -> eps.UplinkState 'setup.keyvault' (the heartbeat's setupSteps
    # keyvault-purge-protection / keyvault-secrets-only, how updater); a failed read leaves the last stored value
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsKeyVaultSetupFact -ErrorAction SilentlyContinue)) {
        $saved3 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try { $kvf = Get-EpsKeyVaultSetupFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved3 }
        & $Log 'Info' "Key Vault (SEC-10): $($kvf.Reason)"
        if ($kvf.Fact) {
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = ($kvf.Fact | ConvertTo-Json -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'setup.keyvault' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'setup.keyvault', @v);" | Out-Null }
            catch { & $Log 'Warning' "Key Vault (SEC-10): not stored: $($_.Exception.Message)" }
        }
    }
    # 2.1.76 RIGHTS-1.8 (framework, Invardia 2026-11-10): every identity's LIVE Azure + Graph rights against eps-rights.json,
    # read only, as the updater -> eps.UplinkState 'setup.rights' (the heartbeat's setup steps live-rights-<role>); a missing right
    # names Invardia's Support-app step (EPS grants nothing, RIGHTS-1); an extra one is reported only. A failed read leaves
    # the last stored value; the feature rows are judged from the optional components' state (RIGHTS-1.7)
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsRightsLiveFact -ErrorAction SilentlyContinue)) {
        $feat = @{}
        if (Get-Command Get-EpsOptionalComponents -ErrorAction SilentlyContinue) { try { foreach ($oc in @((Get-EpsOptionalComponents -ConnectionString $ConnectionString).components)) { if ($oc) { $feat["$($oc.key)"] = "$($oc.state)" } } } catch { $feat = @{} } }
        $saved9 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $rlf = Get-EpsRightsLiveFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Features $feat } finally { $global:EPS_TokenProvider = $saved9 }
        & $Log $(if ($rlf.Fact -and @($rlf.Fact.identities | Where-Object { $_.state -eq 'missing' }).Count) { 'Warning' } else { 'Info' }) "rights (RIGHTS-1.8): $($rlf.Reason)"
        if ($rlf.Fact) {
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = (ConvertTo-Json -InputObject $rlf.Fact -Depth 6 -Compress) } -Query "MERGE eps.UplinkState AS d USING (SELECT N'setup.rights' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'setup.rights', @v);" | Out-Null }
            catch { & $Log 'Warning' "rights (RIGHTS-1.8): not stored: $($_.Exception.Message)" }
        }
    }
    # framework rule 11g (5): the build pool as read now -> eps.UplinkState 'buildpool' (the uplink sends it); no pool = ''
    # (the heartbeat field is then left out); a failed read leaves the last stored value as it was
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsBuildPoolFact -ErrorAction SilentlyContinue)) {
        $saved1 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $ApplyTokenProvider
        try { $bp = Get-EpsBuildPoolFact -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved1 }
        & $Log 'Info' "build pool (rule 11g): $($bp.Reason)"
        if ($null -ne $bp.None) {
            $bv = if ($bp.None) { '' } else { ($bp.Fact | ConvertTo-Json -Compress) }
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $bv } -Query "MERGE eps.UplinkState AS d USING (SELECT N'buildpool' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'buildpool', @v);" | Out-Null }
            catch { & $Log 'Warning' "build pool: not stored: $($_.Exception.Message)" }
        }
    }
    # SECAUDIT-1a (Invardia ruling 2026-11-07): the web app registration's own settings, as its OWNER (the updater identity) -
    # every run, never fails the cycle; the install run hands the ownership over
    if ($updater -and -not $CheckOnly -and (Get-Command Sync-EpsWebRegistrationAsOwner -ErrorAction SilentlyContinue)) {
        $saved2 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try {
            $wr = Sync-EpsWebRegistrationAsOwner -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
            # §12.30: the Invardia Support app found by its tag, enrolled in EPS's own list, its Entra assignment read back
            if (Get-Command Sync-EpsSupportAppEnrolment -ErrorAction SilentlyContinue) { $wr.Lines = @($wr.Lines) + @((Sync-EpsSupportAppEnrolment -ConnectionString $ConnectionString -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP").Lines) }
        } finally { $global:EPS_TokenProvider = $saved2 }
        foreach ($l in $wr.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
    }
    # 2.1.35 (owner 2026-11-14, Microsoft's built-in sign-in): a CURRENT install still behind the sign-in front is switched -
    # only when every precondition reads true (else it says what is missing and changes nothing); as the updater identity,
    # never fails the cycle. The front converge below then finds no front and has nothing to do.
    $bia = $null
    if ($t.State -eq 'current' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsBuiltInAuthConverge -ErrorAction SilentlyContinue)) {
        $saved6 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $bia = Invoke-EpsBuiltInAuthConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -PollSeconds $PollSeconds } finally { $global:EPS_TokenProvider = $saved6 }
        foreach ($l in $bia.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } elseif ($bia.State -eq 'switched') { 'Notice' } else { 'Info' }) $l }
    }
    # 2.1.76 (2.1.75 review LOW): the update job keeps 2 executions at once on EVERY normal run whose release check finds
    # nothing to install (up to date, ahead, held, unreachable, refused - reviewers S L2 / T; a run that finds a version
    # and then installs nothing - the hold wait gave up, the claim was busy - leaves it to the next run; a roll sets it in
    # its own PATCH,
    # Get-EpsUpdateJobScalePatch); settings only, never an image; as the updater identity, never fails the cycle
    if ($t.State -ne 'available' -and $updater -and -not $CheckOnly -and (Get-Command Invoke-EpsUpdateJobScaleConverge -ErrorAction SilentlyContinue)) {
        $saved8 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try { $usc = Invoke-EpsUpdateJobScaleConverge -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" } finally { $global:EPS_TokenProvider = $saved8 }
        foreach ($l in $usc.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
    }
    # 2.1.36 framework SECURE-WEB-1 ONE STANDARD + NO LEFTOVERS: every run READS the web app against the standard and
    # reports DIFF / LEFTOVERS (nothing changed); as the updater identity, never fails the cycle
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsBuiltInAuthCheck -ErrorAction SilentlyContinue)) {
        $saved7 = $global:EPS_TokenProvider; if ($ApplyTokenProvider) { $global:EPS_TokenProvider = $ApplyTokenProvider } else { $global:EPS_TokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        try {
            $bic = Invoke-EpsBuiltInAuthCheck -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
            # 2.1.41: the retired sign-in front's stored images, cleared by the product itself once no front runs (SECURE-WEB-1
            # "who deletes what"); only while the check read the web app on Microsoft's built-in sign-in
            if ("$($bic.State)" -in 'ok', 'diff' -and (Get-Command Remove-EpsRetiredFrontImages -ErrorAction SilentlyContinue)) {
                $nm = Resolve-EpsInstallNames -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
                $rf = Remove-EpsRetiredFrontImages -LoginServer "$($nm.Registry).azurecr.io" -TenantId "$env:EPS_TENANT_ID" -FrontRuns $false
                $bic.Lines = @($bic.Lines) + @($rf.Lines)
            }
        } finally { $global:EPS_TokenProvider = $saved7 }
        foreach ($l in $bic.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
    }
    # SEC-LANE-1: the previous images of an image-only swap go once a job SUCCEEDED on the new image (the tick starts this
    # job when that run is there) - here, as the updater, before anything else moves; the waiting mark is cleared after
    if ($updater -and -not $CheckOnly -and (Get-Command Invoke-EpsImagePruneAfterUpdate -ErrorAction SilentlyContinue)) {
        try {
            $pend = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsPrunePendingName } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')"
            if ($pend.Trim()) {
                $pj = try { $pend | ConvertFrom-Json } catch { $null }   # an unreadable mark = Stale below (cleared), never a loop
                $swp = Get-EpsPruneSwappedUtc -Pending $pend
                $proof = if ($swp) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $swp } -Query $script:EpsPruneProofSql) } else { 0 }
                $oldRun = if ($swp) { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ s = $swp } -Query $script:EpsPruneOldRunningSql) } else { 0 }
                $pd = Get-EpsPruneProofDecision -Pending $pend -ProofRuns $proof -RunningVersion $Version -OldRunning $oldRun
                & $Log 'Info' "image clean-up after the swap: $($pd.Reason)"
                if ($pd.Stale) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsPrunePendingName } -Query "UPDATE eps.Setting SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHERE Name = @n" | Out-Null }
                if ($pd.Start) {
                    $saved5 = $global:EPS_TokenProvider; $global:EPS_TokenProvider = if ($ApplyTokenProvider) { $ApplyTokenProvider } else { { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
                    try {
                        $now0 = Get-EpsInstallRunningImages -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP"
                        $pcs = $ConnectionString
                        $pp = Invoke-EpsImagePruneAfterUpdate -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Version "$($pj.version)" -FromVersion "$($pj.fromVersion)" `
                            -RanBefore @(if ($now0.Ok) { $now0.Images }) -RanBeforeReason "$($now0.Reason)" -Switch "$([Environment]::GetEnvironmentVariable('EPS_Updater_ImagePrune'))" `
                            -SaveRecord { param($record) Save-EpsReleaseRecord -ConnectionString $pcs -Record $record } -ReadRecord { $null } -Log $Log -OnlyCurrent
                        & $Log $(if ($pp.Ok) { 'Notice' } else { 'Warning' }) "image clean-up after the proven swap: $($pp.Summary)"
                        if ($pp.Ok) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsPrunePendingName } -Query "UPDATE eps.Setting SET Value = N'', UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHERE Name = @n" | Out-Null }
                    } finally { $global:EPS_TokenProvider = $saved5 }
                }
            }
        } catch { & $Log 'Warning' "image clean-up after the swap: $((("$($_.Exception.Message)") -split "`n")[0]) - tried again next run" }
    }
    $quiet = $null
    if ($t.State -eq 'available' -and $updater -and -not $CheckOnly) {
        $saved = $global:EPS_TokenProvider
        # Azure as the UPDATER identity for the apply only (the engine identity holds no Azure right)
        if (-not $ApplyTokenProvider) { $ApplyTokenProvider = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() }
        $global:EPS_TokenProvider = $ApplyTokenProvider
        $held = $false
        try {
            # UPD-HOLD: hold the dispatch FIRST (a waiting update goes first), then wait until no work job runs
            if ($RunId) { $held = Set-EpsUpdateHold -ConnectionString $ConnectionString -RunId ([guid]"$RunId") -On; & $Log 'Info' "update hold: $(if ($held) { 'on - no new job starts until the update is done' } else { 'could not be set - the apply waits for running jobs only' })" }
            if (-not $QuietProbe) {
                $cs = $ConnectionString; $rgp = "/subscriptions/$env:EPS_SUBSCRIPTION_ID/resourceGroups/$env:EPS_RESOURCE_GROUP/providers/Microsoft.App/jobs"
                # the API version as a LOCAL value: a GetNewClosure() scriptblock does not see $script: variables (found live
                # 2026-11-05 at internal: "ApiVersion ... is an empty string" - the update stopped, nothing changed)
                $acaApi = if ($script:EpsApi -and "$($script:EpsApi.acajob)") { "$($script:EpsApi.acajob)" } else { '2024-03-01' }
                $holdLog = $Log; $stuckTold = @{}; $stuck = $null
                $QuietProbe = {
                    $names = @(); $arm = $null
                    if (Get-Command Invoke-EpsArm -ErrorAction SilentlyContinue) {
                        # EPS's own jobs only (another product's job in the same resource group never holds an EPS update)
                        $names = @(@((Invoke-EpsArm -Path $rgp -ApiVersion $acaApi).value) | ForEach-Object { "$($_.name)" } | Where-Object { $_ -like 'caj-eps-*' })
                        # copied to LOCALS first: a closure made inside this closure captures only local variables
                        $p0 = "$rgp"; $v0 = "$acaApi"
                        $arm = { param($j) Invoke-EpsArm -Path "$p0/$j/executions" -ApiVersion $v0 }.GetNewClosure()
                        # UPD-STUCK-RUN: a stuck execution is stopped (the updater holds Contributor on the resource group),
                        # said once in the run log (which reaches Invardia), and not waited for
                        $lg = $holdLog; $told = $stuckTold
                        $stuck = { param($j, $en, $st)
                            if ($told.ContainsKey("$j/$en")) { return }; $told["$j/$en"] = $true
                            try { Stop-EpsStuckJobExecution -JobsPath $p0 -Job $j -Execution $en -ApiVersion $v0; & $lg 'Warning' "update hold: $j execution $en has run since $($st.ToString('yyyy-MM-dd HH:mm'))Z with no run row - STUCK: stopped, not waited for (framework UPD-06)" }
                            catch { & $lg 'Warning' "update hold: $j execution $en has run since $($st.ToString('yyyy-MM-dd HH:mm'))Z with no run row - STUCK, not waited for; stopping it failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }.GetNewClosure()
                        # ROLL-HUNG-1: a hung execution (10x its usual, >= 120 min, no log line since it started) is stopped,
                        # read back Stopped and recorded (its run "stalled: hung", the run report Invardia's one fix request);
                        # the roll goes on. Tried once per execution; a failed stop or read-back is still waited for.
                        $c1 = "$cs"
                        $hung = { param($j, $en, $st, $hv, $ej, $rid)
                            if ($told.ContainsKey("hung/$j/$en")) { return $false }; $told["hung/$j/$en"] = $true
                            $r = Stop-EpsHungExecution -ConnectionString $c1 -JobsPath $p0 -Job $j -Execution $en -ApiVersion $v0 -EpsJob $ej -RunId $rid -StartedUtc $st -Why $hv.Reason
                            & $lg 'Warning' "update hold: $j execution $en (since $($st.ToString('yyyy-MM-dd HH:mm'))Z) is HUNG - $($hv.Reason). $(if ($r.Stopped) { 'Stopped, read back Stopped, recorded; not waited for (framework ROLL-HUNG-1)' } else { $r.Reason })"
                            [bool]$r.Stopped }.GetNewClosure()
                    }
                    Get-EpsUpdateRunningWork -ConnectionString $cs -Arm $arm -Jobs $names -OnStuck $stuck -OnHung $hung
                }.GetNewClosure()
            }
            # SEC-LANE-1 (owner 2026-11-14: "no wait for ms approved security patches or updates. just do it"): the signed
            # package is read FIRST; its image-only marker bound to THIS release and to the version this install runs = the short
            # path - no job wait (running executions keep their image), the hold only for the roll's minutes, no database step
            $isImageOnly = $false
            if (Get-Command Test-EpsImageOnlyMarker -ErrorAction SilentlyContinue) {
                $pre = Save-EpsReleaseArchive -Url $t.DownloadUrl -Sha256 $t.Sha256 -Size $t.Size -Version $t.Version -Fetch $Fetch
                # review: one brief download failure must not send a security fix down the slow path - read it once more
                if (-not $pre.Ok) { if ($pre.WorkDir) { Remove-Item -LiteralPath $pre.WorkDir -Recurse -Force -ErrorAction SilentlyContinue }; Start-Sleep -Seconds $script:EpsUpdateRereadSeconds; $pre = Save-EpsReleaseArchive -Url $t.DownloadUrl -Sha256 $t.Sha256 -Size $t.Size -Version $t.Version -Fetch $Fetch }
                try {
                    $mk = if ($pre.Ok) { Test-EpsImageOnlyMarker -Root $pre.Root -Version $t.Version -RunningVersion $Version } else { @{ ImageOnly = $false; Reason = "the package could not be read first ($($pre.Reason)) - the full update" } }
                    $sm = if ($pre.Ok -and (Get-Command Test-EpsSecurityReleaseMarker -ErrorAction SilentlyContinue)) { Test-EpsSecurityReleaseMarker -Root $pre.Root -Version $t.Version } else { @{ Security = $false; Reason = 'not read' } }
                }
                finally { if ($pre.WorkDir) { Remove-Item -LiteralPath $pre.WorkDir -Recurse -Force -ErrorAction SilentlyContinue } }
                $isImageOnly = [bool]$mk.ImageOnly
                & $Log 'Info' "update: $(if ($isImageOnly) { 'IMAGE-ONLY - the short path (no job wait, no database step): ' } else { 'the full update: ' })$($mk.Reason)"
            }
            # SEC-PATCH-PIPELINE-1: the image-only swap takes the ONE image-only claim on this run's row - a short-mode run
            # (EPS_UPDATE_MODE=ImageOnly) swapping now holds it, so this run installs nothing (never two swaps at once)
            $imgBusy = $false
            if ($isImageOnly -and $RunId) {
                $ic = Request-EpsImageOnlyClaim -ConnectionString $ConnectionString -RunId ([guid]"$RunId")
                if (-not $ic.Claimed) { $imgBusy = $true; & $Log 'Info' "update: $($ic.Reason) - nothing installed by this run"; $g = @{ Go = $false; Running = @(); Reason = "image-only: $($ic.Reason)" } }
            }
            $wq = @{ Probe = $QuietProbe; Log = $Log }; if ($WaitSleep) { $wq.Sleep = $WaitSleep }; if ($WaitNow) { $wq.Now = $WaitNow }
            # 2.1.38 SECURE-WEB-1 point 6c: a SECURITY release stops the running work and goes at once (no wait, no owner click)
            $isSecurity = [bool]$sm.Security
            if ($isSecurity -and -not $isImageOnly) {
                & $Log 'Notice' "update: $($sm.Reason)"
                $acaApiS = if ($script:EpsApi -and "$($script:EpsApi.acajob)") { "$($script:EpsApi.acajob)" } else { '2024-03-01' }
                $so = Stop-EpsRunningWorkForSecurity -JobsPath "/subscriptions/$env:EPS_SUBSCRIPTION_ID/resourceGroups/$env:EPS_RESOURCE_GROUP/providers/Microsoft.App/jobs" -ApiVersion $acaApiS
                foreach ($l in $so.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) "update: $l" }
            }
            $quiet = if ($imgBusy) { $null } elseif ($isImageOnly -or ($isSecurity -and -not $so.Failed)) { @{ Go = $true; Waited = 0; Running = @() } } else { Wait-EpsUpdateQuiet @wq }
            if ($quiet.Go -and $quiet.Waited -gt 0) {
                # UPD-STALE-LINK (found live 2026-11-06 at internal, 2.0.89 -> 2.0.90): the signed download link is short-lived -
                # after a 21-min wait the Pro package answered 401. After ANY wait the release is read again for a fresh link;
                # the same version + SHA-256 = go on, anything else = nothing installed, the next run decides again
                $reRead = { if ($fromPro) { Get-EpsProUpdateTarget -RunningVersion $Version -Ring $ringN -Http $licHttp -InstallKey $InstallKey -LicenceText $proLicence -Edition $proEdition -TrustedKeys $TrustedKeys }
                            else { Get-EpsUpdateTarget -RunningVersion $Version -Ring $ringN -Http $Http -TrustedKeys $TrustedKeys } }
                $t2 = & $reRead
                # 2.1.25 (internal 2026-11-13 10:02Z: the re-read landed in Invardia's slot swap and timed out): a read that got NO
                # answer is asked once more after a short wait - a read only, nothing is installed on a guess
                if ("$($t2.State)" -eq 'unreachable') {
                    & $Log 'Info' "update: Invardia did not answer the read after the wait ($($t2.Reason)) - asked once more"
                    Start-Sleep -Seconds $script:EpsUpdateRereadSeconds
                    $t2 = & $reRead
                }
                if ($t2.State -eq 'available' -and "$($t2.Version)" -eq "$($t.Version)" -and "$($t2.Sha256)" -eq "$($t.Sha256)" -and "$($t2.DownloadUrl)") {
                    $t = $t2; & $Log 'Info' "update: the release read again after the wait (a fresh download link) - $($t2.Reason)"
                } else {
                    $staleWhy = "$($t2.State) - $($t2.Reason)"; if ($staleWhy.Length -gt 300) { $staleWhy = $staleWhy.Substring(0, 297) + '...' }
                    & $Log 'Warning' "update: the release read again after the wait is not the one this run planned ($staleWhy) - nothing installed, the next run decides again"
                    $quiet = @{ Go = $false; Waited = $quiet.Waited; Running = @(); Stale = $true; StaleWhy = $staleWhy }
                }
            }
            if ($quiet.Go) {
                & $Log 'Info' "update hold: no work job runs$(if ($quiet.Waited -gt 0) { " (waited $($quiet.Waited) min)" }) - installing"
                $tr = Open-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion $t.Version -Http $Http
                & $Log 'Info' "update run to Invardia: $($tr.Reason)"
                & $tr.Emit 'check' 'ok' "$($t.Version) is approved for ring $ringN"
                # IMAGE-PRUNE CONTRACT (framework, 2.1.12): the clean-up runs INSIDE the apply, only after the update read back
                # healthy and while the hold is on; the switch is the update job's EPS_Updater_ImagePrune (default on); the release
                # record goes to eps.Setting before the first delete (as the engine identity); each line is logged at once
                $pruneCs = $ConnectionString
                $prune = @{ Switch = "$([Environment]::GetEnvironmentVariable('EPS_Updater_ImagePrune'))"
                            SaveRecord = { param($record) Save-EpsReleaseRecord -ConnectionString $pruneCs -Record $record }
                            ReadRecord = { Invoke-EpsSql -ConnectionString $pruneCs -Scalar -Parameters @{ n = 'update.release-record' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n' } }
                # 2.1.76 (re-review A L1): Hold = the mark stays set through the revision step, which clears it
                $guard = if ($RollGuard) { $RollGuard } else { New-EpsRollGuard -ConnectionString $ConnectionString -Role $(if ($isImageOnly) { 'short' } else { 'normal' }) -RunId $RunId }
                $guard.Hold = $true
                try {
                $applied = Invoke-EpsUpdateApply -Target @{ Version = $t.Version; Sha256 = $t.Sha256; Size = $t.Size; DownloadUrl = $t.DownloadUrl } -RunningVersion $Version `
                    -TenantId "$env:EPS_TENANT_ID" -SubscriptionId "$env:EPS_SUBSCRIPTION_ID" -ResourceGroup "$env:EPS_RESOURCE_GROUP" -Emit $tr.Emit -Log $Log -Fetch $Fetch -PollSeconds $PollSeconds `
                    -Prune $(if (Get-Command Invoke-EpsImagePruneAfterUpdate -ErrorAction SilentlyContinue) { $prune } else { $null }) -ImageOnly:$isImageOnly `
                    -RollGuard $guard
                } catch { Clear-EpsHeldRollMark -RollGuard $guard -Log $Log; throw }   # reviewer S L3: a throw out of the apply never leaves the mark held
                # SEC-PATCH-PIPELINE-1 point 6: the LAST step of the swap - nothing old answers from the internet (read back, put right)
                $applied = Complete-EpsSwapRevisions -ConnectionString $ConnectionString -TokenProvider $ApplyTokenProvider -Applied $applied -Log $Log -RollGuard $guard
            }
        } finally {
            $global:EPS_TokenProvider = $saved
            if ($held) { [void](Set-EpsUpdateHold -ConnectionString $ConnectionString -RunId ([guid]"$RunId")); & $Log 'Info' 'update hold: lifted' }
        }
    }
    if ($quiet -and -not $quiet.Go) {
        # gave up: nothing changed; said in the run, to Invardia (the update run waits) and on the heartbeat (Update.waited)
        # 2.1.25: the stale re-read is its OWN reason (it said "waited 45 min for running jobs ()" before, with no job running)
        $why = if ($quiet.Stale) { "update to $($t.Version) not installed: the release read again after the hold was not the one planned ($($quiet.StaleWhy)); tries again within the hour until it installs (ROLL-RETRY-1, at most 24 h)" }
               else { "update to $($t.Version) waited $([int]$script:EpsUpdateHold.WaitMinutes) min for running jobs ($(@($quiet.Running) -join ', ')); tries again within the hour until it installs (ROLL-RETRY-1, at most 24 h)" }
        & $Log 'Warning' $why
        $track = Send-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion $t.Version -Http $Http -WaitReason $why
        $g = @{ Go = $false; Running = @($quiet.Running); Reason = $why }
    } elseif ($applied) {
        $track = @{ Ok = $tr.Ok; Reason = $tr.Reason }
        # SEC-LANE-1: an image-only swap that read back healthy waits for its PROOF (a job succeeding on the new image) before
        # its previous images go - marked here; the tick starts this job when the proof run is there
        # review: a NORMAL update since a waiting swap makes that mark stale - [2.1.76: REPLACED - it now writes its OWN mark]
        # 2.1.76 (owner FINAL 2026-11-16 "current only, no previous, ever"; 2.1.76 review B M1): a NORMAL update waits for the
        # same proof - its own clean-up keeps current + previous, and the previous release's images go only once a job
        # SUCCEEDED on the new image and no run from before the roll still runs (the proven clean-up, -OnlyCurrent). Its mark
        # replaces a waiting swap's (that swap's version no longer runs - the proof decision would clear it anyway).
        if ($applied.Ok) {
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsPrunePendingName; v = ([ordered]@{ version = "$($t.Version)"; fromVersion = "$Version"; swappedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress) } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null; & $Log 'Info' 'image clean-up: the previous images stay until a job succeeds on the new image' }
            catch { & $Log 'Warning' "image clean-up: the wait for the proof could not be marked ($($_.Exception.Message)) - the old images stay until a later update" }
        }
        if ($applied.Ok -and $applied.ImageOnly) {
            # SECIMG-1 (2.1.74, agreed with Invardia 2026-11-26): the Security image release overview is read again once now.
            # The read itself is not done here: this job only marks eps.Setting 'update.secimg-refresh' (as the engine
            # identity, like the mark above); the support link takes the mark and reads the list (the engine's next check
            # starts the link if the run this update started came before the mark). (2.1.75 review L5: the update job DOES
            # read the support link's key from the Key Vault, as the engine identity, for its own update reports - the mark
            # needs no key.) The short mode writes the same mark (Set-EpsSecImgRefreshMark).
            try { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = 'update.secimg-refresh'; v = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');" | Out-Null; & $Log 'Info' 'security image releases: marked to be read again from Invardia once now' }
            catch { & $Log 'Warning' "security image releases: the read could not be marked ($($_.Exception.Message)) - the next heartbeat reads them" }
        }
        # BUILD-STOP-ALERT "at once" (Invardia 2026-11-14): a stop BEFORE the roll is sent to Invardia by this job now, not
        # at the next 4-hourly uplink run; never fails the cycle
        if (-not $applied.Ok -and "$($applied.Step)" -in 'download', 'verify', 'build', 'migrate' -and (Get-Command Send-EpsUpdateStopAlertNow -ErrorAction SilentlyContinue)) {
            $stopRow = [pscustomobject]@{ Status = 'PartlyFailed'; HeldReason = "update to $($t.Version) on ring $ringN stopped at '$($applied.Step)': $($applied.Reason)"; EndedAtUtc = [datetime]::UtcNow }
            $sa = Send-EpsUpdateStopAlertNow -ConnectionString $ConnectionString -Stop $stopRow -Version $Version -Key "$InstallKey"
            & $Log $(if ($sa.Sent) { 'Info' } else { 'Warning' }) "alert: $($sa.Reason)"
        }
        # AUD-01: the install changed (or stopped part way) - in the audit trail, not only in the run's log. A change no
        # person asked for: the job is the actor (AUDIT-1.1). Never fails the cycle.
        try {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'update.apply' -Actor 'caj-eps-updater (ring approval)' -ActorSource 'job' `
                -Target "Release|$Version -> $($t.Version)" -Reason "approved for ring $ringN" -Outcome $(if ($applied.Ok) { 'ok' } else { 'error' }) `
                -OutcomeText $(if ($applied.Ok) { "$(@($applied.Rolled).Count) component(s) rolled" } else { "stopped at '$($applied.Step)': $($applied.Reason)" }) `
                -Before @{ version = $Version } -After @{ version = $t.Version; ring = $ringN; rolled = @($applied.Rolled); step = "$($applied.Step)"; mixed = [bool]$applied.Mixed })
        } catch { & $Log 'Warning' "audit: update.apply could not be written: $($_.Exception.Message)" }
        if ($applied.Prune) {
            try {
                [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'update.image-prune' -Actor 'caj-eps-updater (IMAGE-PRUNE)' -ActorSource 'job' `
                    -Target "Registry|$($t.Version)" -Reason 'keep what the install runs and ran before the update (owner 2026-11-12, framework IMAGE-PRUNE CONTRACT)' -Outcome $(if ($applied.Prune.Ok) { 'ok' } else { 'error' }) `
                    -OutcomeText "images: $($applied.Prune.Summary)" -Before @{ version = $Version } `
                    -After @{ off = [bool]$applied.Prune.Off; deleted = [int]$applied.Prune.Deleted; left = [int]$applied.Prune.Left; repositories = @($applied.Prune.Table) })
            } catch { & $Log 'Warning' "audit: update.image-prune could not be written: $($_.Exception.Message)" }
        }
    } elseif ($t.State -eq 'available') {
        $prev =@(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1) HeldReason FROM eps.Run WHERE Job = 'Update' AND Status = 'Succeeded' AND HeldReason IS NOT NULL ORDER BY StartedAtUtc DESC")[0]
        if ("$($prev.HeldReason)" -like "*reported $($t.Version) *") { & $Log 'Info' "update run for $($t.Version) already reported to Invardia" ; $track = @{ Ok = $true; Reason = 'already reported' } }
        else {
            $why = if (-not $updater) { 'this install has no updater identity yet (id-eps-updater): one install run with this release adds it' } elseif (-not $g.Go) { "$($g.Reason) - the next night tries again" } else { 'check only' }
            $track = Send-EpsUpdateRunTrack -InstallKey $InstallKey -Ring $ringN -FromVersion $Version -ToVersion $t.Version -Http $Http -WaitReason $why
            & $Log $(if ($track.Ok) { 'Info' } else { 'Warning' }) "update run to Invardia: $($track.Reason)"
        }
    }
    # SEC-LANE-1 point 9 (owner 2026-11-14: "patched" = what RUNS): every run with the updater identity reads the image digest
    # (and .NET) each job and the web app run NOW, AFTER any apply -> eps.UplinkState 'update.runningImages'; the uplink sends
    # it as heartbeat Update.runningImages. A failed read leaves the last stored value; never fails the cycle.
    if ($updater -and -not $CheckOnly -and (Get-Command Get-EpsRunningImagesFact -ErrorAction SilentlyContinue)) {
        # (Save-EpsRunningImagesState: the same read + store as the short image-only mode)
        Save-EpsRunningImagesState -ConnectionString $ConnectionString -Log $Log -TokenProvider $(if ($ApplyTokenProvider) { $ApplyTokenProvider } else { { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $updater }.GetNewClosure() })
    }
    $sum = switch ($t.State) {
        'available' {
            if ($applied -and $applied.Ok) { "updated $Version -> $($t.Version) on ring $ringN ($(if ($applied.ImageOnly) { 'image-only swap; ' })$(@($applied.Rolled).Count) components rolled$(if ($applied.Resumed) { '; the roll of a stopped update finished - nothing built or migrated again' }))$(if (@($applied.Resent).Count) { "; $(@($applied.Resent).Count) call(s) did not answer and were sent once more" })$(if ($applied.Prune) { "; images: $($applied.Prune.Summary)" })" }
            elseif ($applied) { "update to $($t.Version) on ring $ringN stopped at '$($applied.Step)': $($applied.Reason)$(if (@($applied.Resent).Count -and "$($applied.Reason)" -notmatch 'sent once more') { " ($(@($applied.Resent).Count) call(s) did not answer and were sent once more)" })" }
            else { "$($t.Version) is available on ring $ringN (running $Version); not installed$(if ($track.Ok) { " - reported $($t.Version) to Invardia" })" + $(if ($h.Expedite) { "; update now asked" }) + "; $($g.Reason)" }
        }
        'held'      { "$($t.Version) on ring $ringN is held: $($t.Reason)" }
        'current'   { "up to date on ring $ringN ($Version)" }
        'ahead'     { "running $Version, newer than ring $ringN approves ($($t.Version))" }
        default     { "the check did not complete: $($t.Reason)" }
    }
    # TEL-03: the heartbeat's setup step 'updater' reads this from the run's summary
    if (-not $updater) { $sum += ' - no updater identity (id-eps-updater): one install run with 2.0.60 or later adds it' }
    & $Log $(if ($applied -and -not $applied.Ok) { 'Warning' } else { 'Info' }) $sum
    return @{ State = $t.State; Version = $t.Version; Ring = $ringN; Gate = $g; Head = $h; Track = $track; Applied = $applied; Summary = $sum }
}
