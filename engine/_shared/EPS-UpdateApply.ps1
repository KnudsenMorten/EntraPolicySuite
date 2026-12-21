# Entra Policy Suite -- the updater, phase 2: APPLY (UPDATER-1, OPEN-10 / UPD-07; owner 2026-11-03 "Build it now",
# 2026-11-04 "Yes, build it now" as alignment work; Invardia's approved plan). PIM's order (update-job-entry.ps1):
#   download + SHA-256 + size + VERSION -> the image built in the install's OWN registry (ACR Tasks; a private registry on
#   its build pool) -> the database through the setup job caj-eps-dbinit on the NEW image (SEC-08: schema, roles, users,
#   every principal read back; a failed job stops the update before any container moves) -> every job and the web app
#   rolled to the new image (only the image of the container 'eps' changes) -> the update job itself LAST -> read back.
#   2.1.142 (DEPLOY-3 v2): "LAST" = after the start proof of the new version too; a failed proof leaves it on its old image.
# Azure is reached as the update job's OWN identity id-eps-updater (Contributor on the resource group + AcrPull - owner
# 2026-11-03 "Contributor, like SI/PIM"); the job's SQL run record stays with the engine identity (role eps_engine), so
# this file touches no SQL at all. The updater never grants Graph rights (owner: "Support app, else customer"); it holds
# three PIM-for-Groups roles + GroupMember.Read.All the INSTALL grants (framework §4.5 G5) to converge and renew the database setup identity's
# membership of the SQL admin group (G2-G4, Invoke-EpsSqlAdminGroupConverge in EPS-DbInit.ps1).
# A release that changes more than images (a new job, a new right, new settings on a resource) carries 'hold' in its
# signed manifest - it waits for an install run; the updater only moves images.
# Dot-source EPS-SqlStore, EPS-Graph, EPS-Arm, EPS-Scheduler, EPS-Install (+ EPS-DbInit) first.

Set-StrictMode -Off
. (Join-Path $PSScriptRoot 'EPS-ArmList.ps1')   # 2.1.125: Get-EpsArmList - every page of an ARM list
# 2.1.75 review M1: the roll guard's bounds and words (EPS-Updater.ps1 defines them; kept here when it is not loaded first)
if (-not $script:EpsRollMarks) { $script:EpsRollMarks = @{ normal = 'update.rolling'; short = 'update.swapping'; StaleMinutes = @{ normal = 120; short = 10 }; WaitSeconds = 900; PollSeconds = 5 } }
if (-not $script:EpsNormalRollingText) { $script:EpsNormalRollingText = 'a normal update is rolling' }
$script:EpsUpdateApplySteps = [ordered]@{
    check = 'Check for an update'; download = 'Download the release'; verify = 'Verify the release'; build = 'Build the images'
    migrate = 'Update the database'; apply = 'Roll out the new version'; health = 'Check the new version'; done = 'Done'; failed = 'Failed'
}

# UPLINK-ENROL (2.1.92): the job secret's removal is an ARM WRITE - it lives here with the other writes of the update job (the
# update cycle in EPS-Updater.ps1 only reads ARM); job-entry loads this file for EPS_JOB = Update before the cycle runs
function Remove-EpsEnrollmentJobSecret {
    <# UPLINK-ENROL (2.1.92): the update job's enrollment secret removed - as the updater identity (Contributor on the
       install's resource group, a right it holds), one PATCH, read back. Never throws, never logs a value: @{ Ok; Reason }. #>
    param([string]$TenantId = $env:EPS_TENANT_ID, [string]$SubscriptionId = $env:EPS_SUBSCRIPTION_ID, [string]$ResourceGroup = $env:EPS_RESOURCE_GROUP, [string]$SelfKey = 'caj-eps-update')
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key $SelfKey)"
        $job = Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
        $names = @(@($job.properties.configuration.secrets) | Where-Object { $_ } | ForEach-Object { "$($_.name)" })
        $others = if (@($names | Where-Object { $_ -ne $script:EpsEnrollmentSecretName }).Count) { @((Invoke-EpsArm -Method POST -Path "$path/listSecrets" -ApiVersion $script:EpsApi.acajob -Body @{}).value) } else { @() }
        $rm = Get-EpsEnrollmentSecretRemoval -Job $job -SecretName $script:EpsEnrollmentSecretName -OtherSecrets $others
        if (-not $rm) { return @{ Ok = -not ($names -contains $script:EpsEnrollmentSecretName); Reason = $(if ($names -contains $script:EpsEnrollmentSecretName) { 'the job''s other secrets could not be read - the enrollment secret is left; the next run tries again' } else { 'no enrollment secret on the update job' }) } }
        [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsApi.acajob -Body $rm.Body -TimeoutRetry 1)
        $back = Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
        if (@(@($back.properties.configuration.secrets) | Where-Object { "$($_.name)" -eq $script:EpsEnrollmentSecretName }).Count) { return @{ Ok = $false; Reason = 'the enrollment secret still reads back on the update job - the next run tries again' } }
        @{ Ok = $true; Reason = 'the enrollment secret was removed from the update job (read back)' }
    } catch { @{ Ok = $false; Reason = "the enrollment secret could not be removed ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again" } }
}

function Stop-EpsStuckJobExecution {
    <#
      UPD-STUCK-RUN (found live 2026-11-06 at internal; framework UPD-06): stops ONE Container Apps job execution the update
      hold found stuck (Running for hours with no run row). As the updater identity (Contributor on the resource group).
      Throws on a refusal - the caller says so and does not wait for it either way.
    #>
    param([Parameter(Mandatory)][string]$JobsPath, [Parameter(Mandatory)][ValidatePattern('^caj-eps-[a-z0-9-]{1,40}$')][string]$Job,
          [Parameter(Mandatory)][ValidatePattern('^caj-eps-[a-z0-9-]{1,60}$')][string]$Execution, [Parameter(Mandatory)][string]$ApiVersion)
    # review T (ACA-STUCK-RUN-1 pt 2, as PIM's Stop-PimUpdaterHungExecution): the stop POST carries an EMPTY JSON body - without
    # one Azure answers 415 Unsupported Media Type and NOTHING is stopped
    [void](Invoke-EpsArm -Method POST -Path "$JobsPath/$Job/executions/$Execution/stop" -ApiVersion $ApiVersion -Body @{})
}

# ROLL-HUNG-1 (framework, Invardia 2026-11-20): the updater's stop of a HUNG execution (Get-EpsHungExecutionVerdict and the
# bounds $script:EpsRollHung live in EPS-Updater.ps1)
function Stop-EpsHungExecution {
    <#
      ROLL-HUNG-1: stops ONE hung execution as the updater identity, reads back Stopped, and records it. The record: the
      execution's own run row (-RunId) ends Failed "stalled: hung (stopped by the update): <why>"; with no run row, one is
      written for the job. Never throws: @{ Stopped; State; Reason }. -Arm { param($method, $path) } and -Sleep are seams.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$JobsPath, [Parameter(Mandatory)][ValidatePattern('^caj-eps-[a-z0-9-]{1,40}$')][string]$Job,
          [Parameter(Mandatory)][ValidatePattern('^caj-eps-[a-z0-9-]{1,60}$')][string]$Execution, [Parameter(Mandatory)][string]$ApiVersion,
          [string]$EpsJob, $RunId, [datetime]$StartedUtc, [string]$Why, [scriptblock]$Arm, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    if (-not $Arm) { $Arm = { param($m, $p, $b) Invoke-EpsArm -Method $m -Path $p -ApiVersion $ApiVersion -Body $b }.GetNewClosure() }
    try { [void](& $Arm 'POST' "$JobsPath/$Job/executions/$Execution/stop" @{}) }   # review T: an EMPTY JSON body (without one: 415, nothing stopped)
    catch { return @{ Stopped = $false; State = ''; Reason = "stopping it failed: $((("$($_.Exception.Message)") -split "`n")[0]) - still waited for" } }
    $state = ''
    for ($i = 0; $i -lt $script:EpsRollHung.ReadBackTries; $i++) {
        try { $state = "$(@(@(Get-EpsArmPaged -Arm { param($m, $p) & $Arm $m $p $null }.GetNewClosure() -Path "$JobsPath/$Job/executions") | Where-Object { "$($_.name)" -eq $Execution })[0].properties.status)" } catch { $state = '' }
        if ($state -and $state -ne 'Running') { break }
        & $Sleep $script:EpsRollHung.ReadBackSeconds
    }
    if ($state -ne 'Stopped') { return @{ Stopped = $false; State = $state; Reason = "asked to stop, but it reads back '$(if ($state) { $state } else { 'unknown' })' - still waited for" } }
    $text = "stalled: hung (stopped by the update): $Why. Execution $Execution read back Stopped; the update rolled on (framework ROLL-HUNG-1)."
    if ($text.Length -gt 1000) { $text = $text.Substring(0, 997) + '...' }
    try {
        $n = 0
        if ($RunId -and $RunId -isnot [DBNull]) { $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = [guid]"$RunId"; h = $text } -Query "UPDATE eps.Run SET Status = 'Failed', EndedAtUtc = SYSUTCDATETIME(), HeldReason = @h WHERE RunId = @r AND Status = 'Running'") }
        if (-not $n -and $EpsJob) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = [guid]::NewGuid(); j = $EpsJob; s = $StartedUtc.ToUniversalTime(); h = $text } -Query "INSERT INTO eps.Run (RunId, Job, Mode, StartedAtUtc, EndedAtUtc, Status, HeldReason) VALUES (@r, @j, 'Apply', @s, SYSUTCDATETIME(), 'Failed', @h)")
        }
    } catch { return @{ Stopped = $true; State = $state; Reason = "stopped (read back Stopped), but the run record could not be written: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    @{ Stopped = $true; State = $state; Reason = $text }
}

# ---- ACA-STUCK-RUN-1 (2.1.90; PIM's STUCK-RUN-TELEMETRY-1 (3), Invoke-PimNeverStartedScan): a run the PLATFORM never started -
# Container Apps gave an execution a place to run (AssigningReplica) but never created or started its container; no EPS code
# runs in it and it stays Running / Processing until Azure suspends it. EVERY updater run reads the executions of
# every EPS job (one ARM read per job; the system log only for an execution past the bound) and STOPS such a run (read back),
# records it (its run row "stalled: hung (stopped by the update): NEVER STARTED ...") and says it in the run log - never
# silently (NO-SILENT-ACTION-1). FAIL SAFE as PIM (ACA-STUCK-RUN-1 pt 3, review U): a log that cannot be read, or one with no
# scheduling line, NEVER stops a run - only a positive read of "scheduled, never started" does; the database setup job included,
# no exception (an unfinished database setup that does not read as never-started is presumed hung after 24 h by its busy check
# - EPS-DbInit.ps1, as PIM's Get-PimSchemaQuiesceStaleRunHours - and then no longer blocks; it is never stopped for it).
$script:EpsNeverStarted = @{ Minutes = 10 }

function ConvertTo-EpsNeverStartedLog {
    <# PURE (PIM's ConvertTo-PimNeverStartedLog). What -ReadStart answered -> @{ readable; scheduled; started; error }: readable
       ONLY with whole, non-negative counts scheduled (AssigningReplica lines), started (container created / started / ended -
       a pulled image alone is NOT a start) and console (its console lines; started = started + console). #>
    param([AllowNull()][object]$Answer)
    $bad = { param($e) [pscustomobject]@{ readable = $false; scheduled = $null; started = $null; error = $e } }
    if ($null -eq $Answer) { return (& $bad 'no answer') }
    $get = { param($k) if ($Answer -is [System.Collections.IDictionary]) { if ($Answer.Contains($k)) { $Answer[$k] } else { $null } } elseif ($Answer.PSObject.Properties[$k]) { $Answer.$k } else { $null } }
    if ((& $get 'readable') -eq $false) { $e = "$(& $get 'error')".Trim(); return (& $bad $(if ($e) { (($e -split "`n")[0]).Trim() } else { 'not readable' })) }
    $n = @{}
    foreach ($k in 'scheduled', 'started', 'console') {
        $v = & $get $k; $x = [long]-1
        if ($null -eq $v -or -not [long]::TryParse("$v", [ref]$x) -or $x -lt 0) { return (& $bad "the answer holds no $k count") }
        $n[$k] = $x
    }
    [pscustomobject]@{ readable = $true; scheduled = $n.scheduled; started = ($n.started + $n.console); error = '' }
}

function Get-EpsNeverStartedVerdict {
    <# PURE. THE decision for ONE execution: @{ neverStarted; state; line; ranMinutes }. state = not-candidate | unreadable |
       not-scheduled | started | never-started. -Run @{ job; execution; status; startUtc }; -Log as above. #>
    param([Parameter(Mandatory)]$Run, [AllowNull()][object]$Log, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Minutes = $script:EpsNeverStarted.Minutes)
    $out = [ordered]@{ neverStarted = $false; state = 'not-candidate'; line = ''; ranMinutes = $null }
    if ("$($Run.status)".Trim() -notmatch '^(?i)(Running|Processing)$') { return [pscustomobject]$out }
    $st = [datetime]::MinValue
    if ($Run.startUtc -is [datetime]) { $st = $Run.startUtc.ToUniversalTime() }
    elseif (-not [datetime]::TryParse("$($Run.startUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$st)) { return [pscustomobject]$out }
    $ran = ($NowUtc.ToUniversalTime() - $st).TotalMinutes; $out.ranMinutes = [math]::Round($ran, 1)
    if ($ran -lt $Minutes) { return [pscustomobject]$out }
    $what = '{0} ({1}) has been {2} {3} min' -f $Run.job, $Run.execution, "$($Run.status)", [math]::Round($ran)
    $lg = if ($null -eq $Log) { ConvertTo-EpsNeverStartedLog $null } else { $Log }
    if (-not $lg.readable) {
        $out.state = 'unreadable'; $out.line = "never-started check: $what; its system log could not be read ($($lg.error)), so it is NOT called never-started and is NOT stopped"; return [pscustomobject]$out
    }
    if ([long]$lg.started -gt 0) { $out.state = 'started'; return [pscustomobject]$out }
    if ([long]$lg.scheduled -le 0) {
        $out.state = 'not-scheduled'; $out.line = "never-started check: $what with no container start, but the system log holds no scheduling line for it either, so it is NOT called never-started and is NOT stopped"; return [pscustomobject]$out
    }
    $out.neverStarted = $true; $out.state = 'never-started'
    $out.line = "never-started check: $what; the platform scheduled it onto a node but never created or started its container, so no EPS code runs in it - the updater stops this one run"
    [pscustomobject]$out
}

function Invoke-EpsNeverStartedScan {
    <# The scan over every EPS job (never the update job itself). Seams: -ReadExecutions { param($job) } -> the ARM executions
       answer (a throw = that job skipped); -ReadStart { param($job, $execution) } -> @{ scheduled; started; console } (a throw =
       unreadable); -StopExecution { param($job, $execution, $why, $startUtc) } -> @{ Stopped; Reason }. The log is read ONLY for an
       execution past the bound. Returns @{ Checked; Found; Stopped; StopFailed; Lines }. NEVER throws. #>
    param([AllowNull()][string[]]$Jobs, [Parameter(Mandatory)][scriptblock]$ReadExecutions, [Parameter(Mandatory)][scriptblock]$ReadStart,
          [Parameter(Mandatory)][scriptblock]$StopExecution, [datetime]$NowUtc = [datetime]::UtcNow)
    $res = @{ Checked = 0; Found = 0; Stopped = 0; StopFailed = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    foreach ($j in @($Jobs | Where-Object { "$_".Trim() -and "$_" -notin 'caj-eps-update', 'caj-eps-updater' })) {
        $ex = $null
        try { $ex = & $ReadExecutions "$j" } catch { $ex = $null }
        if ($null -eq $ex) { continue }
        foreach ($e in @(@($ex.value) | Where-Object { $_ })) {
            $run = [pscustomobject]@{ job = "$j"; execution = "$($e.name)"; status = "$($e.properties.status)"; startUtc = $e.properties.startTime }
            $pre = Get-EpsNeverStartedVerdict -Run $run -Log ([pscustomobject]@{ readable = $true; scheduled = 1; started = 0; error = '' }) -NowUtc $NowUtc
            if ($pre.state -eq 'not-candidate') { continue }
            $res.Checked++
            $ans = $null; try { $ans = & $ReadStart "$j" "$($e.name)" } catch { $ans = [pscustomobject]@{ readable = $false; error = "$($_.Exception.Message)" } }
            $v = Get-EpsNeverStartedVerdict -Run $run -Log (ConvertTo-EpsNeverStartedLog $ans) -NowUtc $NowUtc
            if ($v.line) { $res.Lines.Add($v.line) }
            if (-not $v.neverStarted) { continue }
            $res.Found++
            $sr = try { & $StopExecution "$j" "$($e.name)" $v.line $e.properties.startTime } catch { @{ Stopped = $false; Reason = ((("$($_.Exception.Message)") -split "`n")[0]) } }
            if ($sr -and $sr.Stopped) { $res.Stopped++; $res.Lines.Add("never-started check: $j ($($e.name)) stopped, read back Stopped, its run closed (ACA-STUCK-RUN-1)") }
            else { $res.StopFailed++; $res.Lines.Add("never-started check: $j ($($e.name)) could NOT be stopped ($(if ($sr) { $sr.Reason } else { 'no answer' })) - the next updater run tries again") }
        }
    }
    @{ Checked = $res.Checked; Found = $res.Found; Stopped = $res.Stopped; StopFailed = $res.StopFailed; Lines = @($res.Lines) }
}

function Get-EpsReplicaStartCounts {
    <# The start evidence of ONE execution from the job environment's Log Analytics workspace (READ ONLY, as the updater - its
       Contributor on the resource group reads the workspace): AssigningReplica lines, container created / started / ended lines,
       console lines. THROWS when the log cannot be read, so "could not read" is never taken for "never started". #>
    param([Parameter(Mandatory)][string]$JobsPath, [Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Execution, [Parameter(Mandatory)][string]$ApiVersion)
    if (-not $script:EpsNsLogCid) {
        $jo = Invoke-EpsArm -Path "$JobsPath/$Job" -ApiVersion $ApiVersion
        $en = Invoke-EpsArm -Path "$($jo.properties.environmentId)" -ApiVersion $ApiVersion
        $script:EpsNsLogCid = "$($en.properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim()
    }
    if (-not $script:EpsNsLogCid) { throw 'the job environment sends its logs to no Log Analytics workspace' }
    $x = "$Execution".Replace("'", "''")
    $q = "let x = '$x'; let sys = ContainerAppSystemLogs_CL | where TimeGenerated > ago(2d) and ReplicaName_s startswith strcat(x, '-'); " +
         "print scheduled = toscalar(sys | where Reason_s =~ 'AssigningReplica' | count), " +
         "started = toscalar(sys | where Reason_s in~ ('ContainerCreated', 'ContainerStarted', 'ContainerTerminated', 'ProcessExited') | count), " +
         "console = toscalar(ContainerAppConsoleLogs_CL | where TimeGenerated > ago(2d) and ContainerGroupName_s startswith x | count)"
    $r = Invoke-EpsLaQuery -WorkspaceId $script:EpsNsLogCid -Query $q -Timespan 'P2D'
    if (-not $r.Ok) { throw "the log could not be read: $($r.Error)" }
    $row = @($r.Rows)[0]
    if (-not $row) { throw 'the log query returned no row' }
    @{ scheduled = $row.scheduled; started = $row.started; console = $row.console }
}

function Invoke-EpsUpdaterNeverStartedScan {
    <# ACA-STUCK-RUN-1: the scan as the updater (the caller set its token), every updater run. EPS's own jobs only; the stop =
       Stop-EpsHungExecution (read back Stopped; the run closed "stalled: hung (stopped by the update)"). NEVER throws; @{ Lines }. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($script:EpsNeverStartedScanOff) { return @{ Lines = @(); Found = 0; Stopped = 0 } }   # the test seam (the update-flow suites; the scan has its own tests)
    try {
        $api = if ($script:EpsApi -and "$($script:EpsApi.acajob)") { "$($script:EpsApi.acajob)" } else { '2025-01-01' }
        $jp = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs"
        $jobs = @(@(Get-EpsArmAll -Path $jp -ApiVersion $api) | ForEach-Object { "$($_.name)" } | Where-Object { $_ -like 'caj-eps-*' })   # every page (2.1.123)
        $epsJobOf = @{}; if (Get-Command Get-EpsDefaultJobSchedule -ErrorAction SilentlyContinue) { foreach ($s in @(Get-EpsDefaultJobSchedule)) { if ($s.AcaJobName) { $epsJobOf["$($s.AcaJobName)"] = "$($s.Job)" } } }
        if (-not $epsJobOf.Contains('caj-eps-dbinit')) { $epsJobOf['caj-eps-dbinit'] = 'DbInit' }
        $cs = $ConnectionString
        $r = Invoke-EpsNeverStartedScan -Jobs $jobs -NowUtc $NowUtc `
            -ReadExecutions { param($j) [pscustomobject]@{ value = @(Get-EpsArmAll -Path "$jp/$j/executions" -ApiVersion $api) } } `
            -ReadStart { param($j, $x) Get-EpsReplicaStartCounts -JobsPath $jp -Job $j -Execution $x -ApiVersion $api } `
            -StopExecution { param($j, $x, $why, $stu) Stop-EpsHungExecution -ConnectionString $cs -JobsPath $jp -Job $j -Execution $x -ApiVersion $api -EpsJob $(if ($epsJobOf.Contains($j)) { $epsJobOf[$j] } else { '' }) -StartedUtc $($sd = [datetime]::MinValue; if ($stu -is [datetime]) { $stu.ToUniversalTime() } elseif ([datetime]::TryParse("$stu", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$sd)) { $sd } else { $NowUtc }) -Why "NEVER STARTED - $why" }
        @{ Lines = @($r.Lines); Found = $r.Found; Stopped = $r.Stopped }
    } catch { @{ Lines = @("never-started check: not run ($((("$($_.Exception.Message)") -split "`n")[0]))"); Found = 0; Stopped = 0 } }
}
function Save-EpsReleaseArchive {
    <#
      The release zip from the signed manifest's link: https only, the size and SHA-256 the signature names, then the zip's
      own VERSION must be the version the manifest names. Extracted with .NET (no module). Returns @{ Ok; Root; Reason }.
      -Fetch { param($url, $outFile) } is the test seam.
    #>
    # -RanVersion (2.1.119 review D M2): the version the install ran before this update - the component list counts only when
    # it was made against that version (Read-EpsChangedComponents); not given = unknown = every component changed
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$Sha256, [int64]$Size = 0, [Parameter(Mandatory)][string]$Version, [scriptblock]$Fetch,
          [string]$WorkDir = (Join-Path ([IO.Path]::GetTempPath()) "eps-update-$([guid]::NewGuid().ToString('N').Substring(0, 8))"), [string]$RanVersion,
          # 2.1.160: { param($version, $sha256) } -> a NEW link of the same release ('' = none) when the link expired (410 linkExpired, a link lives 2 hours)
          [scriptblock]$Relink = $script:EpsReleaseRelink)
    if ($Url -notmatch '^https://') { return @{ Ok = $false; Reason = 'the download link is not https' } }
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    $zip = Join-Path $WorkDir 'release.zip'
    # UPDATE-RETRY-AFTER-1 (2.1.89, the install-package call): a 503 / 429 is asked again after Retry-After (Invoke-EpsInvardiaRetry,
    # EPS-Updater.ps1 - 3 attempts, 30 s without the header, over 120 s = given up at once); any other failure as before
    $epsDl = @{ Url = $Url; Zip = $zip; Fetch = $Fetch }
    $dlOnce = {
        try { if ($epsDl.Fetch) { $null = & $epsDl.Fetch $epsDl.Url $epsDl.Zip } else { $null = Invoke-WebRequest -Uri $epsDl.Url -OutFile $epsDl.Zip -TimeoutSec 600 -UseBasicParsing }; @{ status = 200; error = '' } }
        catch {
            $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
            if (-not $code -and "$($_.Exception.Message)" -match '\b410\b|linkExpired') { $code = 410 }
            $ra = -1; try { if ($_.Exception.Response -and (Get-Command Get-EpsResponseRetryAfter -ErrorAction SilentlyContinue)) { $ra = Get-EpsResponseRetryAfter -Response $_.Exception.Response } } catch { $ra = -1 }
            @{ status = $(if ($code) { $code } else { -1 }); error = ((("$($_.Exception.Message)") -split "`n")[0]); retryAfter = $ra }
        }
    }
    $dl = if (Get-Command Invoke-EpsInvardiaRetry -ErrorAction SilentlyContinue) { Invoke-EpsInvardiaRetry -Call $dlOnce } else { & $dlOnce }
    if ([int]$dl.status -eq 410) {
        # 2.1.160: the link expired (it lives 2 hours) - not a failure: a new link of the same release, once
        $nu = if ($Relink) { try { "$(& $Relink $Version $Sha256)" } catch { '' } } else { '' }
        if ($nu -notmatch '^https://') { return @{ Ok = $false; Expired = $true; Reason = 'the download link expired and no new link was given now - the download link expired, asked for again at the next run' } }
        $epsDl.Url = $nu
        $dl = if (Get-Command Invoke-EpsInvardiaRetry -ErrorAction SilentlyContinue) { Invoke-EpsInvardiaRetry -Call $dlOnce } else { & $dlOnce }
        if ([int]$dl.status -eq 410) { return @{ Ok = $false; Expired = $true; Reason = 'the new download link expired too - the download link expired, asked for again at the next run' } }
    }
    if ([int]$dl.status -ne 200) { return @{ Ok = $false; Reason = "the download failed: $($dl.error)$(if ("$($dl.retryGaveUp)") { " - $($dl.retryGaveUp)" })" } }
    $len = (Get-Item -LiteralPath $zip).Length
    if ($Size -gt 0 -and $len -ne $Size) { Remove-Item -LiteralPath $zip -Force; return @{ Ok = $false; Reason = "the download is $len bytes, the signed release says $Size" } }
    $h = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    if ($h -ne "$Sha256".ToUpperInvariant()) { Remove-Item -LiteralPath $zip -Force; return @{ Ok = $false; Reason = 'the download does not match the signed SHA-256 - deleted, nothing installed' } }
    $root = Join-Path $WorkDir 'release'
    try { [IO.Compression.ZipFile]::ExtractToDirectory($zip, $root) } catch { return @{ Ok = $false; Reason = "the release could not be unpacked: $($_.Exception.Message)" } }
    $vf = Join-Path $root 'VERSION'
    $v = if (Test-Path -LiteralPath $vf) { (Get-Content -LiteralPath $vf -Raw).Trim() } else { '' }
    if ($v -ne $Version) { return @{ Ok = $false; Reason = "the release's VERSION is '$v', the signed manifest says $Version - refused" } }
    foreach ($need in 'tools\eps-engine\Dockerfile', 'sql\eps-schema.sql', 'sql\eps-grants.json') { if (-not (Test-Path -LiteralPath (Join-Path $root $need))) { return @{ Ok = $false; Reason = "the release has no $need - refused" } } }
    # 2.1.119 RELEASE-CONTROL pt 3: the components this release changed, from the VERIFIED package (covered by the signed SHA-256)
    $cc = Read-EpsChangedComponents -Root $root -Version $Version -RanVersion $RanVersion
    @{ Ok = $true; Root = $root; WorkDir = $WorkDir; Reason = "$Version downloaded, $len bytes, SHA-256 as signed"; ChangedScopes = $cc.Scopes; ChangedScopesReason = $cc.Reason }
}

function Read-EpsChangedComponents {
    <#
      PURE (reads one file). 2.1.119 RELEASE-CONTROL pt 3 (Invardia 2026-12-11: the signed manifest does not carry changedScopes;
      the list rides INSIDE the release archive, covered by the manifest's signed SHA-256 of the zip): changed-components.json at
      the package root = { "version": "<v>", "fromVersion": "<prev>", "components": ["engine", "engine.scheduler", ...] } with the
      ids of internal\tools\_EpsReleaseControl.ps1 (^[A-Za-z0-9._-]{1,80}$, 1 to 90 of them, or exactly ["*"]). -> @{ Scopes;
      Reason }: Scopes $null = the file is missing, unreadable, names another version or a list not in that shape = EVERY
      component changed (fail safe - never a guess of "none"); else the ids.
      2.1.119 review D M2: the list says what changed since its fromVersion - it is right only for an install that RAN that
      version. -RanVersion = the version the install ran before this update (its code: the first three parts, so an image-only
      x.y.z.N runs the code of x.y.z); a fromVersion that differs, or either one unknown = every component changed (an install
      that skipped versions, 2.1.112 -> 2.1.119 with a list from 2.1.118, also got every change in between).
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Version, [AllowEmptyString()][string]$RanVersion)
    $all = { param($why) @{ Scopes = $null; Reason = "changed-components.json $why - every component counts as changed" } }
    $p = Join-Path $Root 'changed-components.json'
    if (-not (Test-Path -LiteralPath $p)) { return (& $all 'is not in the release') }
    $j = try { Get-Content -LiteralPath $p -Raw | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if ($null -eq $j) { return (& $all 'cannot be read') }
    if ("$($j.version)" -cne $Version) { return (& $all "names $($j.version), not this release ($Version)") }
    $code = { param($v) if ("$v".Trim() -match '^(\d+\.\d+\.\d+)(\.\d{1,4})?$') { $Matches[1] } else { '' } }
    $fromC = & $code $j.fromVersion; $ranC = & $code $RanVersion
    if (-not $fromC) { return (& $all 'names no version it was made from') }
    if (-not $ranC) { return (& $all "is from $fromC, and the version this install ran before is not known") }
    if ($fromC -ne $ranC) { return (& $all "is from $fromC, this install ran $ranC before") }
    $raw = $j.components
    if ($null -eq $raw -or $raw -is [string]) { return (& $all 'has no list of components') }
    $s = @($raw | ForEach-Object { "$_" })
    if (-not $s.Count -or $s.Count -gt 90) { return (& $all "lists $($s.Count) components (1 to 90)") }
    if ($s -contains '*') { if ($s.Count -eq 1) { return @{ Scopes = [string[]]@('*'); Reason = 'every component changed (*)' } } else { return (& $all 'mixes * with names') } }
    if (@($s | Where-Object { $_ -cnotmatch '^[A-Za-z0-9._-]{1,80}$' }).Count) { return (& $all 'names a component that is not an id') }
    $ids = [string[]]@($s | Select-Object -Unique)
    @{ Scopes = $ids; Reason = "$($ids.Count) component(s) changed since ${fromC}: $($ids -join ', ')" }
}

# ---- 2.1.122 VENDOR-ONLY-PART-1 (framework v1, owner decision 050436a7: "A: a separate signed vendor part, only for our own
# installs"). A release can carry a second, separately signed part built from the solution's vendor/ folder, which is never in
# the customer package. The updater asks Invardia for the part of the version it is installing - Invardia alone decides who gets
# it (its own installs only; every other install gets 404 = nothing to do, never an error, never asked again in this run) -
# verifies the signed vendor-part/1 manifest (the update key, the domain line, product, version, SHA-256, size) and the zip's
# SHA-256 and size, and only then unpacks it as vendor/ into the verified release BEFORE the image is built, so the install's
# image carries it. 503 notSignedYet = asked again after Retry-After (Invoke-EpsInvardiaRetry); still waiting after that = this update
# goes on without it. Nothing here ever stops an update.
$script:EpsVendorPart = @{
    Prefix = "invardia-vendor-part/1`n"; Schema = 'vendor-part/1'; Part = 'vendor'; Product = 'entrapolicysuite'; Base = 'https://invardia.com'
    Fields = @('schema', 'product', 'part', 'version', 'archive', 'sha256', 'size', 'publishedAt')
}

function Test-EpsVendorManifest {
    <#
      PURE (given the trusted keys). Invardia's 200 answer to the vendor pull -> @{ ok; reason; sha256; size; archive;
      downloadUrl }. Only the SIGNED bytes are read: RS256 by an embedded update key (Test-InvardiaManifestSignature), the bytes
      start with the domain line 'invardia-vendor-part/1', then the vendor-part/1 JSON with exactly its closed field list, part
      'vendor', THIS product and THIS version, a SHA-256 and a size; the download link is https.
    #>
    param([AllowNull()]$Response, [Parameter(Mandatory)][string]$Product, [Parameter(Mandatory)][string]$Version, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $no = { param($why) @{ ok = $false; reason = $why; sha256 = ''; size = 0; archive = ''; downloadUrl = '' } }
    if ($null -eq $Response) { return (& $no 'the answer carries no manifest') }
    $g = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { $o[$k] } else { $pp = $o.PSObject.Properties[$k]; if ($pp) { $pp.Value } } }
    $b64 = "$(& $g $Response 'manifestB64')".Trim()
    if (-not $b64) { return (& $no 'the answer carries no manifest') }
    $sv = Test-InvardiaManifestSignature -ManifestB64 $b64 -Signature "$(& $g $Response 'signature')" -KeyId "$(& $g $Response 'keyId')" -TrustedKeys $TrustedKeys
    if (-not $sv.ok) { return (& $no $sv.reason) }
    $text = try { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) } catch { return (& $no 'the signed manifest cannot be read') }
    if (-not $text.StartsWith($script:EpsVendorPart.Prefix, [StringComparison]::Ordinal)) { return (& $no 'the signed manifest is not a vendor part manifest (no invardia-vendor-part/1 line)') }
    $m = try { $text.Substring($script:EpsVendorPart.Prefix.Length) | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if ($null -eq $m -or $m -isnot [System.Management.Automation.PSCustomObject]) { return (& $no 'the signed vendor manifest is not JSON') }
    $names = @($m.PSObject.Properties | ForEach-Object Name)
    if ($names.Count -ne $script:EpsVendorPart.Fields.Count -or @($names | Where-Object { $script:EpsVendorPart.Fields -cnotcontains $_ }).Count) { return (& $no 'the signed vendor manifest does not have the vendor-part/1 fields') }
    if ("$($m.schema)" -cne $script:EpsVendorPart.Schema -or "$($m.part)" -cne $script:EpsVendorPart.Part) { return (& $no "the signed manifest is '$($m.schema)' / '$($m.part)', not vendor-part/1 / vendor") }
    if ("$($m.product)" -cne $Product) { return (& $no "the vendor part is for '$($m.product)', not $Product") }
    if ("$($m.version)" -cne $Version) { return (& $no "the vendor part is for version '$($m.version)', not $Version") }
    $sha = "$($m.sha256)"; if ($sha -cnotmatch '^[0-9a-f]{64}$') { return (& $no 'the signed vendor manifest carries no SHA-256') }
    $size = [int64]0; if (-not [int64]::TryParse("$($m.size)", [ref]$size) -or $size -lt 1) { return (& $no 'the signed vendor manifest carries no size') }
    $url = "$(& $g $Response 'downloadUrl')".Trim()
    if ($url -notmatch '^https://') { return (& $no 'the vendor part download link is not https') }
    @{ ok = $true; reason = "signed vendor part of $Product $Version ($size bytes)"; sha256 = $sha; size = $size; archive = "$($m.archive)"; downloadUrl = $url }
}

function Test-EpsVendorZipEntries {
    <# PURE (reads the zip). Every entry is a plain relative path (no drive, no leading slash, no '..' part). '' = fine. #>
    param([Parameter(Mandatory)][string]$Path)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $z = try { [IO.Compression.ZipFile]::OpenRead($Path) } catch { return 'the vendor zip cannot be opened' }
    try {
        foreach ($e in $z.Entries) {
            $fn = "$($e.FullName)" -replace '\\', '/'
            if (-not $fn -or $fn.StartsWith('/') -or $fn -match '^[A-Za-z]:' -or @($fn -split '/' | Where-Object { $_ -eq '..' }).Count) { return "the vendor zip has an entry outside its folder ($fn)" }
        }
    } finally { $z.Dispose() }
    ''
}

function Invoke-EpsVendorPartPull {
    <#
      The vendor part of -Version for this install, unpacked as <Root>\vendor. Never throws: @{ State; Reason; RetryAfter;
      Files }. State: skipped (no install key) | none (404: no vendor part for this install - every customer install) |
      notSignedYet / notConfigured (503 after the retries; $script:EpsVendorPendingStates) | refused (did not verify - nothing unpacked) | unreachable | unpacked.
      -Http { param($Method, $Url, $Body, $Headers) } -> @{ status; body; error; retryAfter } and -Fetch { param($url, $outFile) }
      are the test seams.
    #>
    param([Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Root, [AllowEmptyString()][AllowNull()][string]$InstallKey,
          [scriptblock]$Http, [scriptblock]$Fetch, [string]$BaseUrl = $script:EpsVendorPart.Base, [string]$Product = $script:EpsVendorPart.Product,
          [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys, [scriptblock]$Log = { param($l, $m) })
    $res = @{ State = 'skipped'; Reason = ''; RetryAfter = -1; Files = 0 }
    if ("$InstallKey".Trim() -notmatch '^inv-[A-Za-z0-9_-]{20,100}$') { $res.Reason = 'no install key: the vendor part is not asked for'; return $res }
    if ("$Version" -notmatch '^\d+\.\d+\.\d+(\.\d{1,4})?$') { $res.State = 'refused'; $res.Reason = "'$Version' is not a release version"; return $res }
    $base = "$BaseUrl".Trim().TrimEnd('/'); if ($base -notmatch '^(?i)https://') { $res.State = 'refused'; $res.Reason = 'the vendor address is not https'; return $res }
    $vpCall = @{ Url = "$base/api/updates/$Product/vendor"; Body = [ordered]@{ version = "$Version" }; Headers = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim() }; Http = $Http }
    $vpOnce = { if ($vpCall.Http) { & $vpCall.Http 'POST' $vpCall.Url $vpCall.Body $vpCall.Headers } else { Invoke-EpsUpdateHttpOnce -Method POST -Url $vpCall.Url -Body $vpCall.Body -Headers $vpCall.Headers } }
    $vpAns = if (Get-Command Invoke-EpsInvardiaRetry -ErrorAction SilentlyContinue) { Invoke-EpsInvardiaRetry -Call $vpOnce } else { & $vpOnce }
    $vpStatus = 0; try { $vpStatus = [int]$vpAns.status } catch { $vpStatus = 0 }
    if ($vpStatus -eq 404) { $res.State = 'none'; $res.Reason = "no vendor part for this install ($Version) - nothing to do"; return $res }
    if ($vpStatus -eq 503) {
        # 2.1.125: 503 notConfigured (Invardia's signer not set up for this product yet) is the same as notSignedYet - pending, asked again
        $res.State = $(if ("$($vpAns.body.error)" -cin $script:EpsVendorPendingStates) { "$($vpAns.body.error)" } else { 'unreachable' })
        $res.RetryAfter = $(if (Get-Command Get-EpsInvardiaAnswerRetryAfter -ErrorAction SilentlyContinue) { Get-EpsInvardiaAnswerRetryAfter $vpAns } else { -1 })
        $res.Reason = "Invardia answered 503 $("$($vpAns.body.error)".Trim())$(if ("$($vpAns.retryGaveUp)") { " - $($vpAns.retryGaveUp)" }) - this update goes on without the vendor part; it is asked again at the next update"
        return $res
    }
    if ($vpStatus -ne 200) { $res.State = $(if ($vpStatus -in 401, 403, 422) { 'refused' } else { 'unreachable' }); $res.Reason = "Invardia answered HTTP $vpStatus$(if ("$($vpAns.error)") { " ($($vpAns.error))" }) - no vendor part"; return $res }
    $v = Test-EpsVendorManifest -Response $vpAns.body -Product $Product -Version $Version -TrustedKeys $TrustedKeys
    if (-not $v.ok) { $res.State = 'refused'; $res.Reason = "the vendor part is refused: $($v.reason) - nothing unpacked"; return $res }
    $vpWork = Join-Path ([IO.Path]::GetTempPath()) "eps-vendor-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    try {
        New-Item -ItemType Directory -Force -Path $vpWork | Out-Null
        $zip = Join-Path $vpWork 'vendor.zip'
        try { if ($Fetch) { $null = & $Fetch $v.downloadUrl $zip } else { $null = Invoke-WebRequest -Uri $v.downloadUrl -OutFile $zip -TimeoutSec 300 -UseBasicParsing -ErrorAction Stop } }
        catch { $res.State = 'unreachable'; $res.Reason = "the vendor part download failed: $((("$($_.Exception.Message)") -split "`n")[0] -replace '\?t=[^\s''"]+', '?t=***')"; return $res }
        $chk = Test-InvardiaArchiveFile -Path $zip -ExpectedSha256 $v.sha256 -ExpectedSize $v.size
        if (-not $chk.ok) { $res.State = 'refused'; $res.Reason = "the vendor part is refused: $($chk.reason) - nothing unpacked"; return $res }
        $ent = Test-EpsVendorZipEntries -Path $zip
        if ($ent) { $res.State = 'refused'; $res.Reason = "the vendor part is refused: $ent - nothing unpacked"; return $res }
        $dest = Join-Path $Root 'vendor'
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
        [IO.Compression.ZipFile]::ExtractToDirectory($zip, $dest)
        $res.Files = @(Get-ChildItem -LiteralPath $dest -Recurse -File -Force).Count
        $res.State = 'unpacked'; $res.Reason = "$($v.reason) verified (signature, SHA-256, size) and unpacked: $($res.Files) file(s) in vendor/"
        $res
    } catch { $res.State = 'refused'; $res.Reason = "the vendor part could not be unpacked: $((("$($_.Exception.Message)") -split "`n")[0])"; $res }
    finally { Remove-Item -LiteralPath $vpWork -Recurse -Force -ErrorAction SilentlyContinue }
}

# ---- 2.1.123 VENDOR-PART PENDING (Invardia ruling A 2026-12-12): ONLY a part Invardia has stored and is still signing (503
# notSignedYet) when the update built the image is REMEMBERED (eps.Setting 'update.vendor-pending') and asked for again on every later update run while the install still runs that version. A late serve is VERIFIED exactly as the
# build-time pull verifies it (signature, vendor-part/1, product, version, SHA-256, size) and RECORDED - one update-log line, the
# pending record cleared - and NOTHING is built or moved: a version's image tag is never built again (Invardia ruling A
# 2026-12-12: a mutable version tag would undermine the digest the proofs, runningImages and the ring rule read). The next image
# build carries the part. Asking stops when it is served, when the install leaves that version, or after
# $script:EpsVendorPendingMaxHours. A 404 (no part for this install - every customer install), a refused part and an unreachable
# Invardia at build time (2.1.123 review: not proof that a part exists) are a clean end: never remembered, never asked again; a
# part already pending that is not reached on a later run stays pending (not re-saved). Each step is said in the update log.
$script:EpsVendorPendingName = 'update.vendor-pending'
$script:EpsVendorPendingMaxHours = 48
$script:EpsVendorPendingStates = @('notSignedYet', 'notConfigured')   # 2.1.123 review: 'unreachable' is never remembered; 2.1.125: 503 notConfigured = pending too

function ConvertTo-EpsVendorPending {
    <# PURE. The pull's outcome for -Version -> the record to keep (@{ version; sinceUtc; lastAskUtc; asks; lastState; lastReason })
       or $null = nothing pending (served, none, refused, skipped). -Existing = the record kept so far (its sinceUtc and asks
       carry over for the SAME version). #>
    param([Parameter(Mandatory)][string]$Version, [AllowNull()]$Result, [AllowNull()]$Existing = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Result -or "$($Result.State)" -notin $script:EpsVendorPendingStates) { return $null }
    $iso = { param([datetime]$d) [datetime]::SpecifyKind($d, 'Utc').ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $same = ($null -ne $Existing -and "$($Existing.version)" -eq $Version -and "$($Existing.sinceUtc)")
    [ordered]@{
        version = $Version; sinceUtc = $(if ($same) { "$($Existing.sinceUtc)" } else { & $iso $NowUtc }); lastAskUtc = (& $iso $NowUtc)
        asks = $(if ($same) { [int]$Existing.asks + 1 } else { 1 }); lastState = "$($Result.State)"; lastReason = "$($Result.Reason)"
    }
}

function Get-EpsVendorPendingDecision {
    <# PURE. -> @{ Ask; Clear; Reason }. Ask = the install still runs the pending version and the bound is not reached; Clear =
       the record is stale (another version runs now, the bound is reached, or it cannot be read). #>
    param([AllowNull()]$Pending, [Parameter(Mandatory)][string]$RunningVersion, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxHours = $script:EpsVendorPendingMaxHours)
    if ($null -eq $Pending -or -not "$($Pending.version)") { return @{ Ask = $false; Clear = $false; Reason = 'no vendor part pending' } }
    $v = "$($Pending.version)"
    if ($v -ne $RunningVersion) { return @{ Ask = $false; Clear = $true; Reason = "the vendor part of $v was pending, but this install runs $RunningVersion now - no longer asked for" } }
    $since = [datetime]::MinValue
    if (-not [datetime]::TryParse("$($Pending.sinceUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$since)) { return @{ Ask = $false; Clear = $true; Reason = "the pending record of $v has no readable start time - cleared" } }
    $age = [datetime]::SpecifyKind($NowUtc, 'Utc') - $since
    if ($age.TotalHours -ge $MaxHours) { return @{ Ask = $false; Clear = $true; Reason = "the vendor part of $v was not served within $MaxHours h ($([int]$Pending.asks) ask(s), last: $($Pending.lastState)) - no longer asked for; the next version's update asks again" } }
    @{ Ask = $true; Clear = $false; Reason = "the vendor part of $v is pending since $($Pending.sinceUtc) ($([int]$Pending.asks) ask(s), last: $($Pending.lastState)) - asked again" }
}

function Invoke-EpsVendorPendingStep {
    <#
      One later update run's turn for a pending vendor part. Never throws: @{ State; Reason } - State: none (nothing pending) |
      cleared (stale, a 404, a refused part: never asked again) | pending (still not served: kept, asked again next run) |
      served (served and verified: one update-log line, the record cleared - no image is built, no tag or job / app changes;
      the next image build carries the part).
      Seams: -Read { } -> the kept record or $null; -Save { param($record) }; -Clear { }; -Pull { param($root) } -> Invoke-EpsVendorPartPull's
      answer (default: the real pull with -InstallKey -Http -Fetch -TrustedKeys - the same verification as at build time).
    #>
    param([Parameter(Mandatory)][string]$RunningVersion, [Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$Save, [Parameter(Mandatory)][scriptblock]$Clear,
          [scriptblock]$Pull, [AllowEmptyString()][AllowNull()][string]$InstallKey, [scriptblock]$Http, [scriptblock]$Fetch,
          [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys, [scriptblock]$Log = { param($l, $m) }, [datetime]$NowUtc = [datetime]::UtcNow)
    $say = { param($lvl, $st, $why) & $Log $lvl "vendor part pending (VENDOR-ONLY-PART-1): $why"; @{ State = $st; Reason = $why } }
    $p = try { & $Read } catch { return (& $say 'Warning' 'none' "the pending state could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - asked again next run") }
    $d = Get-EpsVendorPendingDecision -Pending $p -RunningVersion $RunningVersion -NowUtc $NowUtc
    if (-not $d.Ask) {
        if ($d.Clear) { try { & $Clear } catch { }; return (& $say 'Info' 'cleared' $d.Reason) }
        return @{ State = 'none'; Reason = $d.Reason }
    }
    & $Log 'Info' "vendor part pending (VENDOR-ONLY-PART-1): $($d.Reason)"
    $root = Join-Path ([IO.Path]::GetTempPath()) "eps-vendor-pending-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    try {
        New-Item -ItemType Directory -Force -Path $root | Out-Null
        $vp = if ($Pull) { & $Pull $root } else {
            $pa = @{ Version = $RunningVersion; Root = $root; InstallKey = "$InstallKey"; TrustedKeys = $TrustedKeys; Log = $Log }
            if ($Http) { $pa.Http = $Http }; if ($Fetch) { $pa.Fetch = $Fetch }
            Invoke-EpsVendorPartPull @pa }
        $st = "$($vp.State)"
        if ($st -eq 'skipped') { return (& $say 'Warning' 'pending' "not asked this run ($($vp.Reason)) - kept") }
        if ($st -eq 'unreachable') { return (& $say 'Warning' 'pending' "not reached this run ($($vp.Reason)) - the pending record is kept as it was, asked again at the next update run") }
        if ($st -in $script:EpsVendorPendingStates) {
            try { & $Save (ConvertTo-EpsVendorPending -Version $RunningVersion -Result $vp -Existing $p -NowUtc $NowUtc) } catch { }
            return (& $say 'Warning' 'pending' "still not served ($($vp.Reason)) - kept, asked again at the next update run")
        }
        if ($st -ne 'unpacked') { try { & $Clear } catch { }; return (& $say $(if ($st -eq 'refused') { 'Warning' } else { 'Info' }) 'cleared' "$($vp.Reason) - no longer asked for") }
        # served and verified: recorded, nothing built or moved (the unpacked copy is only the verification's - removed below)
        try { & $Clear } catch { }
        $line = "vendor part for ${RunningVersion}: served and verified - recorded; no image change"
        & $Log 'Notice' $line
        @{ State = 'served'; Reason = $line }
    } finally { Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
}

function Remove-EpsTemplateRevisionSuffix {
    <# PURE. 2.1.125 security review 9(c): a copy of a template (a hashtable or as ARM read it) without revisionSuffix - for a roll
       write whose template is unchanged (only the tags differ). A template without one is returned as it is. #>
    param($Template)
    if ($null -eq $Template) { return $Template }
    $has = if ($Template -is [System.Collections.IDictionary]) { $Template.Contains('revisionSuffix') } else { [bool]$Template.PSObject.Properties['revisionSuffix'] }
    if (-not $has) { return $Template }
    $c = $Template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable
    $c.Remove('revisionSuffix')
    $c
}

function Set-EpsEpsContainerImage {
    <#
      PURE. A copy of a job's / app's template with ONLY the container 'eps' on -Image (everything else untouched).
      2.1.56 (FRONT-CODE-REMOVE, SECURE-WEB-1): no sign-in front is ever moved - the web app runs Microsoft's built-in
      sign-in. Returns @{ Template; From; Changed }.
    #>
    param([Parameter(Mandatory)]$Template, [Parameter(Mandatory)][string]$Image)
    $t = $Template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $from = ''; $changed = $false
    foreach ($c in @($t.containers)) {
        if ("$($c.name)" -eq 'eps') {
            $from = "$($c.image)"
            if ($from -ne $Image) {
                $c.image = $Image; $changed = $true
                # 2.1.125 fix round 4 (UPDATE-NOTICE-1 pt 2): IU_IMAGE_DIGEST in the SAME write as the image - set to its digest when the
                # image is named by one, else REMOVED (the roll's eps-engine:<version> tag) - never a stale one (Update-EpsIuDigestEnv)
                if (Get-Command Update-EpsIuDigestEnv -ErrorAction SilentlyContinue) { [void](Update-EpsIuDigestEnv -Container $c -Image $Image) }
                elseif ($c.env) { $c.env = @(@($c.env) | Where-Object { $_ -and "$($_.name)" -cne 'IU_IMAGE_DIGEST' }) }
            }
        }
    }
    @{ Template = $t; From = $from; Changed = $changed }
}

function Get-EpsJobTimeoutPatch {
    <#
      PURE. JOB-RUN-LIMIT (framework 12.24, owner 2026-10-15: "job limit must be ... 7 days ... we can not limit cap session
      runtime"): EVERY job of the install - the tick, the support jobs, the database setup job and every work job - is raised
      to Azure's maximum run limit, 604,800 s (7 days), in the update's roll (2.1.89: also undoes the lower limits 2.1.88 and
      the 2.1.89 candidate set). -Key names the job (kept for the callers). The job's configuration with replicaTimeout 604800,
      or $null when it already has it. Without 'secrets' (an ARM read carries no values; PATCH keeps what is there).
      Returns @{ Configuration; From; To } or $null.
      APPLY-FOLLOW-1 / SAVE-APPLIES-NOW-1 (2.1.102): the same configuration PATCH also brings a queue-started job's KEDA
      pollingInterval to Get-EpsJobPollingInterval -Key (10 s for caj-eps-wake and caj-eps-config, the jobs a saved change
      waits for; 30 s for the rest, which already have it) - an existing install gets it at its next update's roll. Then
      .Text names both changes. No new right: the updater already PATCHes its jobs' configuration.
      JOB-RUN-LIMIT timer-job exception (framework 12.24, Invardia 2026-12-08): a timer job with no customer data (caj-eps-support,
      every 5 minutes) converges to its limit just under its interval instead (the job's run limit from
      Get-EpsJobRunLimitSeconds in EPS-Scheduler.ps1: the same value the install writes); every other job stays 604,800 s.
    #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)][string]$Key)
    $to = if (Get-Command Get-EpsJobRunLimitSeconds -ErrorAction SilentlyContinue) { [int](Get-EpsJobRunLimitSeconds -Key $Key) } else { 604800 }
    if (-not $Job.properties.configuration) { return $null }
    $c0 = $Job.properties.configuration
    $from = [int]"0$($c0.replicaTimeout)"
    $pp = Get-EpsJobPollingPatch -Job $Job -Key $Key
    $pollTo = if ($pp) { $pp.To } else { 0 }; $pollFrom = if ($pp) { $pp.From } else { 0 }
    if ($from -eq $to -and -not $pp) { return $null }
    # (2.1.103: the scale patch's configuration is the base - it carries the pollingInterval AND the visible-only count)
    $c = if ($pp) { $pp.Configuration } else { $c0 | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable }
    $c.Remove('secrets'); $c.replicaTimeout = $to
    $r = @{ Configuration = $c; From = $from; To = $to }
    if ($pp) {
        $r.PollFrom = $pollFrom; $r.PollTo = $pollTo
        $r.Text = "$(if ($from -ne $to) { "replicaTimeout $from -> $to s; " })$($pp.Text)"
    }
    $r
}

function Get-EpsJobPollingPatch {
    <#
      PURE. APPLY-FOLLOW-1 / SAVE-APPLIES-NOW-1 (2.1.102): a queue-started job whose KEDA pollingInterval is not
      Get-EpsJobPollingInterval -Key -> its configuration with that value (without 'secrets'); $null when it has it, when
      it is not queue-started, or when it is not one of the two fast jobs (caj-eps-wake, caj-eps-config - every other job is
      left exactly as it is). Used by the update's roll (Get-EpsJobTimeoutPatch) AND by the jobs converge on every updater
      run (Invoke-EpsMissingJobsConverge), so an existing install gets 10 s on the first updater run of this version.
      @{ Configuration; From; To; Text } or $null.
    #>
    # ENGINE-ONDEMAND-1 (2.1.103, framework EVENTS-WAKE-1 / SEC-PATCH-PIPELINE-1 2026-11-30): the SAME patch also sets
    # queueLengthStrategy 'visibleonly' on every azure-queue rule of a queue-started job (an expired message left in the
    # approximate count started an empty run every poll - ScheduleIT 2026-11-30; caj-eps-wake polls every 10 s). The
    # pollingInterval of a job that is not one of the two fast ones is never touched. From / To = the pollingInterval (To =
    # From when only the strategy changes); Strategy = $true when it set the strategy.
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)][string]$Key)
    $to = Get-EpsJobPollingInterval -Key $Key
    $c0 = $Job.properties.configuration
    if (-not $c0 -or "$($c0.triggerType)" -ne 'Event' -or -not $c0.eventTriggerConfig -or -not $c0.eventTriggerConfig.scale) { return $null }
    $from = [int]"0$($c0.eventTriggerConfig.scale.pollingInterval)"
    $pollChange = ($to -ne 30 -and $from -ne $to)
    $rules0 = @($c0.eventTriggerConfig.scale.rules | Where-Object { $_ -and "$($_.type)" -eq 'azure-queue' })
    $strategyChange = [bool]@($rules0 | Where-Object { "$($_.metadata.queueLengthStrategy)" -ne 'visibleonly' }).Count
    if (-not $pollChange -and -not $strategyChange) { return $null }
    $c = $c0 | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $c.Remove('secrets')
    $text = @()
    if ($pollChange) { $c.eventTriggerConfig.scale.pollingInterval = $to; $text += "pollingInterval $from -> $to s" }
    if ($strategyChange) {
        foreach ($r in @($c.eventTriggerConfig.scale.rules)) {
            if (-not $r -or "$($r.type)" -ne 'azure-queue') { continue }
            if (-not $r.metadata) { $r.metadata = @{} }
            $r.metadata.queueLengthStrategy = 'visibleonly'
        }
        $text += 'queue count visible messages only'
    }
    @{ Configuration = $c; From = $from; To = $(if ($pollChange) { $to } else { $from }); Strategy = $strategyChange; Text = ($text -join '; ') }
}

function Get-EpsEngineTimerPatch {
    <#
      PURE. ENGINE-ONDEMAND-1 (2.1.103): the engine job's (caj-eps-engine / caj-eps-tick on an older install) configuration
      with its timer on -Cron (Get-EpsEngineTimerCron) - without 'secrets'; $null when the job is not schedule-started or
      already has it. @{ Configuration; From; To; Text }. No new right: the updater already PATCHes its jobs' configuration.
    #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)][string]$Cron)
    $c0 = $Job.properties.configuration
    if (-not $c0 -or "$($c0.triggerType)" -ne 'Schedule' -or -not $c0.scheduleTriggerConfig) { return $null }
    $from = "$($c0.scheduleTriggerConfig.cronExpression)".Trim()
    if ($from -eq "$Cron".Trim()) { return $null }
    $c = $c0 | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $c.Remove('secrets'); $c.scheduleTriggerConfig.cronExpression = "$Cron".Trim()
    @{ Configuration = $c; From = $from; To = "$Cron".Trim(); Text = "timer '$from' -> '$("$Cron".Trim())'" }
}

function Get-EpsEngineTimerInputs {
    <#
      ENGINE-ONDEMAND-1: what the engine timer depends on, READ from the store (never written): the directory check of user
      and device tagging (<Job>.RunOnDirectoryChange; missing = on, the 2.1.102 default) and the schedules the engine starts
      on time (eps.JobSchedule rows that are enabled; the CA analyzer's enabled monitors). A read that fails THROWS - the
      caller then changes nothing (never a guess). -> @{ DirectoryCheck; Schedules }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $dir = $false
    foreach ($j in 'UserTagging', 'DeviceTagging') { if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name "$j.RunOnDirectoryChange" -Default 'true')".Trim().ToLowerInvariant() -ne 'false') { $dir = $true } }
    $sch = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Schedule FROM eps.JobSchedule WHERE Enabled = 1' | ForEach-Object { "$($_.Schedule)" })
    $mon = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Schedule FROM eps.CaMonitor WHERE Enabled = 1' | ForEach-Object { "$($_.Schedule)" })
    @{ DirectoryCheck = $dir; Schedules = @($sch + $mon) }
}

function Invoke-EpsEngineTimerConverge {
    <#
      ENGINE-ONDEMAND-1 (2.1.103): the engine job's timer follows what needs it (Get-EpsEngineTimerCron: every 5 minutes while
      the directory check is on or a schedule needs a 5-minute step, else every 15 minutes) - on EVERY updater run that
      installs nothing, as the updater identity: the settings READ (a failed read = nothing changed), one read of the job,
      one configuration PATCH (no template = no new revision, no secrets), one read back. Never throws:
      @{ State (ok | converged | error); Lines; Cron }. -Inputs (a test) instead of the store read.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$ConnectionString = '', $Inputs = $null)
    try {
        $in = if ($Inputs) { $Inputs } else { Get-EpsEngineTimerInputs -ConnectionString $ConnectionString }
        $want = Get-EpsEngineTimerCron -DirectoryCheck ([bool]$in.DirectoryCheck) -Schedules @($in.Schedules)
    } catch { return @{ State = 'error'; Cron = ''; Lines = @("WARNING engine timer: the settings could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the timer is left as it is") } }
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$($n.TickJob)"
        $tp = Get-EpsEngineTimerPatch -Job (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1) -Cron $want.Cron
        if (-not $tp) { return @{ State = 'ok'; Cron = $want.Cron; Lines = @("engine timer: '$($want.Cron)' as set ($($want.Reason))") } }
        [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ configuration = $tp.Configuration } } -TimeoutRetry 1)
        $bc = (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1).properties.configuration
        if ("$($bc.triggerType)" -ne 'Schedule' -or "$($bc.scheduleTriggerConfig.cronExpression)".Trim() -ne $want.Cron) { return @{ State = 'error'; Cron = $want.Cron; Lines = @("WARNING engine timer: $($tp.Text) written, but it reads back '$($bc.scheduleTriggerConfig.cronExpression)' - the next run tries again") } }
        @{ State = 'converged'; Cron = $want.Cron; Lines = @("engine timer: $($tp.Text) - $($want.Reason); put right and read back") }
    } catch {
        @{ State = 'error'; Cron = "$($want.Cron)"; Lines = @("WARNING engine timer: the engine job could not be read or written ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
    }
}

function Get-EpsUpdateJobScalePatch {
    <#
      PURE. 2.1.74 (SEC-PATCH-PIPELINE-1 G3/G5): the update job's configuration with its queue scale at
      $script:EpsUpdateJobMaxExecutions (2) executions at once - a forced run may then start while a normal update runs (~~the image-only mode~~, gone 2.1.141)
      (the job side decides who may run: Get-EpsUpdateRunInsertSql + the image-only claim). $null when the job is not
      queue-started or already has it. Without 'secrets' (an ARM read carries no values; PATCH keeps what is there).
      @{ Configuration; From; To; Text } or $null. No new right: the updater already PATCHes its jobs.
    #>
    param($Job)
    $to = if ($script:EpsUpdateJobMaxExecutions) { [int]$script:EpsUpdateJobMaxExecutions } else { 2 }
    $c0 = $Job.properties.configuration
    if (-not $c0 -or "$($c0.triggerType)" -ne 'Event' -or -not $c0.eventTriggerConfig -or -not $c0.eventTriggerConfig.scale) { return $null }
    $from = [int]"0$($c0.eventTriggerConfig.scale.maxExecutions)"
    if ($from -eq $to) { return $null }
    $c = $c0 | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $c.Remove('secrets'); $c.eventTriggerConfig.scale.maxExecutions = $to
    @{ Configuration = $c; From = $from; To = $to; Text = "executions at once $from -> $to (an image-only swap never waits behind a normal update)" }
}

function Get-EpsUpdateJobSelfPatch {
    <#
      PURE. ACA-STUCK-RUN-1 (2.1.89): the update job's OWN configuration change in its roll - the queue scale
      (Get-EpsUpdateJobScalePatch) AND its own time limit (Get-EpsJobTimeoutPatch by its schedule KEY -Key, caj-eps-update:
      the resource may be named caj-eps-updater) in ONE configuration. $null when neither changes. @{ Configuration; Text }.
    #>
    param($Job, [string]$Key = 'caj-eps-update')
    $sp = Get-EpsUpdateJobScalePatch -Job $Job
    $tp = Get-EpsJobTimeoutPatch -Job $Job -Key $Key
    # (2.1.103: the timeout patch may also carry the visible-only queue count - its configuration is the base then, and its
    # own words are kept)
    if (-not $sp) { if ($tp -and -not $tp.Text) { $tp.Text = "replicaTimeout $($tp.From) -> $($tp.To) s" }; return $tp }
    if ($tp) {
        $tp.Configuration.eventTriggerConfig.scale.maxExecutions = $sp.To
        return @{ Configuration = $tp.Configuration; From = $sp.From; To = $sp.To; Text = "$($sp.Text); $(if ($tp.Text) { $tp.Text } else { "replicaTimeout $($tp.From) -> $($tp.To) s" })" }
    }
    $sp
}

function Invoke-EpsUpdateJobScaleConverge {
    <#
      2.1.76 (2.1.75 review LOW): the update job's executions at once (Get-EpsUpdateJobScalePatch, 2) converge on EVERY
      normal run whose release check finds nothing to install (up to date, ahead, held, unreachable, refused) - before, only a code update's own roll set it, so an install whose job
      was set back to 1 (by hand, or an older install run) kept 1 until the next code release, and an image-only swap then
      waited in the queue behind a normal update. As the updater identity (the caller's token provider): one read of the
      job, one configuration PATCH (no secrets, no template = no new revision, a running execution is untouched), one read
      back. No new right: the updater already PATCHes its jobs. Never throws: @{ State (ok | converged | error); Lines }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update')
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key $SelfKey)"
        $sp = Get-EpsUpdateJobScalePatch -Job (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1)
        if (-not $sp) { return @{ State = 'ok'; Lines = @('update job: executions at once as set - nothing to change') } }
        [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ configuration = $sp.Configuration } } -TimeoutRetry 1)
        # reviewer T L3: the read-back names what it needs - still queue-started (Event) AND the executions at the target;
        # "no patch needed" alone would also be true for a job that lost its trigger
        $bc = (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1).properties.configuration
        $bx = [int]"0$($bc.eventTriggerConfig.scale.maxExecutions)"
        if ("$($bc.triggerType)" -ne 'Event' -or $bx -ne [int]$sp.To) { return @{ State = 'error'; Lines = @("WARNING update job: $($sp.Text) - written, but it reads back trigger '$($bc.triggerType)', $bx at once - the next run tries again") } }
        [void](Set-EpsTriggerMark -JobPath $path -Value (New-EpsTriggerMarkValue))   # 2.1.146 ACA-WRITE-API-1 point 3: its trigger changed - the next update check looks for a start
        @{ State = 'converged'; Lines = @("update job: $($sp.Text) - put right and read back; the next update check looks for its first start") }
    } catch {
        @{ State = 'error'; Lines = @("WARNING update job: executions at once could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
    }
}

# ---- RING-ENV-ALIGN-1 (2.1.104; RING-AUTHORITY-1 follow-up): when Invardia's /head answered with its RECORD of this install's
# ring (Resolve-EpsUpdateRing Source 'record'), the jobs that carry EPS_RING (the support link - the heartbeat's Ring - and the
# update job - the own ring a fallback uses) are set to that ring, so neither says another ring than the record. Only the
# env value EPS_RING of the container 'eps' changes (added when missing); everything else in the template is kept as read.
$script:EpsRingEnvJobs = @('Uplink', 'Update')

function Get-EpsRingEnvPatch {
    <# PURE. A job as ARM read it + the record's ring (0-3) -> @{ Template (a copy, EPS_RING set on the container 'eps'); From; To }
       or $null when it already says that ring (or has no container 'eps'). #>
    param([Parameter(Mandatory)]$Job, [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring)
    $t0 = $Job.properties.template
    if (-not $t0 -or -not @($t0.containers | Where-Object { "$($_.name)" -eq 'eps' }).Count) { return $null }
    $t = $t0 | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $c = @($t.containers | Where-Object { "$($_.name)" -eq 'eps' })[0]
    $env = [System.Collections.Generic.List[object]]::new(); foreach ($e in @($c.env)) { if ($e) { $env.Add($e) } }
    $cur = @($env | Where-Object { "$($_.name)" -eq 'EPS_RING' })[0]
    $from = if ($cur) { "$($cur.value)" } else { '' }
    if ($from -eq "$Ring") { return $null }
    if ($cur) { $cur.value = "$Ring"; if ($cur.Contains('secretRef')) { $cur.Remove('secretRef') } } else { $env.Add([ordered]@{ name = 'EPS_RING'; value = "$Ring" }) }
    $c.env = @($env)
    @{ Template = $t; From = $from; To = "$Ring" }
}

function Invoke-EpsRingEnvConverge {
    <#
      RING-ENV-ALIGN-1: as the updater identity (the caller's token provider - it already PATCHes its jobs, no new right): for each
      job of $script:EpsRingEnvJobs one read, one template PATCH only when EPS_RING differs from -Ring, one read back. A running
      execution keeps its env; the next one runs with the record's ring. Never throws: @{ State (ok | converged | error); Lines }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring, [int]$PollSeconds = 15)
    if ($script:EpsRingEnvConvergeOff) { return @{ State = 'ok'; Lines = @() } }   # the test seam (the update-flow suites; it has its own asserts in Test-EpsUpdateApply)
    $lines = [System.Collections.Generic.List[string]]::new(); $state = 'ok'
    try { $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
    catch { return @{ State = 'error'; Lines = @("WARNING update ring: the install's names could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - EPS_RING is left as it is") } }
    foreach ($job in $script:EpsRingEnvJobs) {
        try {
            $key = "$(@(Get-EpsDefaultJobSchedule | Where-Object Job -eq $job)[0].AcaJobName)"
            $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key $key)"
            $p = Get-EpsRingEnvPatch -Job (Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1) -Ring $Ring
            if (-not $p) { $lines.Add("update ring: the $job job says ring $Ring, as Invardia's record"); continue }
            [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ template = $p.Template } } -PollSeconds $PollSeconds -TimeoutRetry 1)
            $back = Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
            # 2.1.104 gate: the value as a plain read (the one-line form left '[0])' in the text and never matched the ring)
            $bc = @(@($back.properties.template.containers) | Where-Object { "$($_.name)" -eq 'eps' })[0]
            $bv = "$(@(@($bc.env) | Where-Object { "$($_.name)" -eq 'EPS_RING' } | ForEach-Object { $_.value })[0])"
            if ($bv -ne "$Ring") { $state = 'error'; $lines.Add("WARNING update ring: the $job job's EPS_RING was written ($(if ($p.From) { $p.From } else { 'none' }) -> $Ring) but reads back '$bv' - the next run tries again"); continue }
            if ($state -ne 'error') { $state = 'converged' }
            $lines.Add("update ring: the $job job's EPS_RING $(if ($p.From) { $p.From } else { '(none)' }) -> $Ring, as Invardia's record of this install; written and read back")
        } catch { $state = 'error'; $lines.Add("WARNING update ring: the $job job could not be read or written ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
    }
    @{ State = $state; Lines = @($lines) }
}

# ---- JOBS-CONVERGE-1 (2.1.95, Invardia: 2.1.94 needed a manual converge for caj-eps-tgtsync / tgtmember / tgtswitch / tgtreports):
# the update job CREATES the work jobs this version has and the install does not - each with its own queue and the queue's
# role assignments (the engine identity, which is also the scheduler: Storage Queue Data Message Sender + Processor + Reader;
# the web identity: Sender on the wake queue), exactly as the install's 'queues' and 'jobs' steps make them (Get-EpsJobBodies).
# It runs on EVERY updater run, as the updater identity, on the version it runs - so the first run after a roll creates what
# that version added. Only with the rights the updater identity HOLDS (read from Azure's own answer first, never tried and
# half undone): a missing right is said by name and nothing of that job is made; no right is ever added. Idempotent (a job
# that is there is never touched), journaled (every create is a run-log line) and read back.
$script:EpsJobsConvergeRoles = [ordered]@{ QueueSender = 'Storage Queue Data Message Sender'; QueueProcessor = 'Storage Queue Data Message Processor'; QueueReader = 'Storage Queue Data Reader' }

function Test-EpsArmActionAllowed {
    # PURE: does Azure's permissions answer (GET <scope>/providers/Microsoft.Authorization/permissions -> value[] { actions;
    # notActions }) allow -Action? Wildcards as Azure writes them ('*', 'Microsoft.App/*'), case-insensitive
    param([object[]]$Permissions = @(), [Parameter(Mandatory)][string]$Action)
    foreach ($p in @($Permissions | Where-Object { $_ })) {
        if (@(@($p.actions) | Where-Object { $_ -and $Action -like "$_" }).Count -and -not @(@($p.notActions) | Where-Object { $_ -and $Action -like "$_" }).Count) { return $true }
    }
    $false
}

function Get-EpsMissingJobPlan {
    <#
      PURE. -Schedule (Get-EpsDefaultJobSchedule), -Existing (the job resource names there), -NameOf { param($key) <resource name> },
      -Permissions (Azure's answer for the updater on the resource group) -> @{ Missing = @(@{ Job; Key; Name; Queue });
      Refused = @() (the rights the updater lacks, by name: nothing is created then); CanAssign }. The update job itself is never
      in the plan (it runs this).
    #>
    param([object[]]$Schedule = @(), [string[]]$Existing = @(), [Parameter(Mandatory)][scriptblock]$NameOf, [object[]]$Permissions = @(), [string]$ResourceGroup = 'the resource group')
    $have = @($Existing | ForEach-Object { "$_".ToLowerInvariant() })
    $miss = @(foreach ($d in @($Schedule | Where-Object { $_.Implemented -and "$($_.Job)" -ne 'Update' })) {
        $nm = "$(& $NameOf "$($d.AcaJobName)")"
        if ($have -notcontains $nm.ToLowerInvariant()) { [ordered]@{ Job = "$($d.Job)"; Key = "$($d.AcaJobName)"; Name = $nm; Queue = (Get-EpsJobQueueName "$($d.AcaJobName)") } }
    })
    # 2.1.96 (review C H2, agreed per queue): the updater holds Contributor - it makes the queue; the queue's role assignments
    # (roleAssignments/write, which Contributor never holds and the updater is never given) are a one-time grant a person runs
    # (Get-EpsJobGrantAdvice). The JOB is never made before its queue rights read back.
    $need = [ordered]@{ 'Microsoft.App/jobs/write' = 'create a Container Apps job'; 'Microsoft.Storage/storageAccounts/queueServices/queues/write' = 'create a storage queue' }
    $refused = @(if ($miss.Count) { foreach ($a in $need.Keys) { if (-not (Test-EpsArmActionAllowed -Permissions $Permissions -Action $a)) { "$a on $ResourceGroup ($($need[$a]))" } } })
    @{ Missing = $miss; Refused = $refused; CanAssign = (Test-EpsArmActionAllowed -Permissions $Permissions -Action 'Microsoft.Authorization/roleAssignments/write') }
}

function Test-EpsJobScaleIdentity {
    <# PURE (2.1.96 item 4): does a job (a body to PUT, or the job as ARM read it) carry its queue scale rule WITH the identity
       KEDA counts the queue as - the engine identity's RESOURCE id? A schedule / manual job has no rule = $true.
       -> @{ Ok; Reason } #>
    param([Parameter(Mandatory)]$Job, [string]$IdentityId)
    $cfg = $Job.properties.configuration
    if ("$($cfg.triggerType)" -ne 'Event') { return @{ Ok = $true; Reason = '' } }
    $rules = @($cfg.eventTriggerConfig.scale.rules | Where-Object { $_ })
    if (-not $rules.Count) { return @{ Ok = $false; Reason = 'an event job without a queue scale rule' } }
    foreach ($r in $rules) {
        $id = "$($r.identity)"
        if ($id -notmatch '^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/[^/]+$') { return @{ Ok = $false; Reason = "scale rule '$($r.name)' has no identity (KEDA cannot count the queue: ""no connection setting given"")" } }
        if ($IdentityId -and -not [string]::Equals($id, $IdentityId, [StringComparison]::OrdinalIgnoreCase)) { return @{ Ok = $false; Reason = "scale rule '$($r.name)' counts as $id, not the engine identity" } }
    }
    @{ Ok = $true; Reason = '' }
}

function Get-EpsJobGrantAdvice {
    # PURE (2.1.96, review C H2): the plain line for a job whose queue rights the updater could not give (it never holds that right)
    param([Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Queue, [string[]]$Rights = @())
    "WARNING work job $Job is waiting for a one-time permission grant: $($Rights -join ', ') on its queue $Queue. A person with Owner (or User Access Administrator) on the install's resource group runs Grant-EpsEnginePermissions.ps1 -TenantId <tenant> -SubscriptionId <subscription> -JobQueues (it gives exactly these rights and nothing else), or Invardia support does it through the Support app. The update creates the job on its next run after that and does not report this version as done until then."
}

function Get-EpsReleaseJobKeys {
    # PURE (2.1.96, review C H2 "check missing jobs BEFORE the DB migration"): the implemented work jobs of a DOWNLOADED release,
    # read from its EPS-Scheduler.ps1 text (the updater runs the OLD code; the new version's job list is in the new files)
    param([string]$SchedulerText)
    @(foreach ($m in [regex]::Matches("$SchedulerText", "(?m)Job\s*=\s*'([A-Za-z]+)'[^\r\n]*?AcaJobName\s*=\s*'(caj-eps-[a-z0-9-]+)'[^\r\n]*?Implemented\s*=\s*\`$true")) {
        if ($m.Groups[1].Value -ne 'Update') { @{ Job = $m.Groups[1].Value; Key = $m.Groups[2].Value } } })
}

function Test-EpsNewJobGrants {
    <# 2.1.96 (review C H2): BEFORE the database moves - the jobs the new release adds (Get-EpsReleaseJobKeys) that this install
       lacks: their queue is made (the updater may) and its rights read; when a right is missing and the updater may not give
       it, the update STOPS here (nothing migrated or moved) and says which queue waits for the one-time grant. An updater
       that may give rights goes on (the converge after the roll gives them). Never throws: @{ Ok; Waiting; Lines } #>
    param([Parameter(Mandatory)]$Facts, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SchedulerText)
    $lines = [System.Collections.Generic.List[string]]::new(); $waiting = [System.Collections.Generic.List[string]]::new()
    try {
        $n = $Facts.Names; $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $have = @(@($Facts.Jobs) | ForEach-Object { "$($_.name)".ToLowerInvariant() })
        $new = @(Get-EpsReleaseJobKeys -SchedulerText $SchedulerText | Where-Object { $have -notcontains "$(Get-EpsAcaJobResourceName -Names $n -Key $_.Key)".ToLowerInvariant() })
        if (-not $new.Count) { return @{ Ok = $true; Waiting = @(); Lines = @() } }
        $perm = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/permissions" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1))
        if (Test-EpsArmActionAllowed -Permissions $perm -Action 'Microsoft.Authorization/roleAssignments/write') { return @{ Ok = $true; Waiting = @(); Lines = @("work jobs: the new version adds $(@($new | ForEach-Object Key) -join ', ') - made with their queue rights after the roll") } }
        $st = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)"
        foreach ($j in $new) {
            $q = Get-EpsJobQueueName $j.Key; $qp = "$st/queueServices/default/queues/$q"
            if (-not (Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)) { [void](Invoke-EpsArm -Method PUT -Path $qp -ApiVersion $script:EpsApi.st -Body @{ properties = @{} } -TimeoutRetry 1); $lines.Add("work job $($j.Key): its queue $q made (before the database step)") }
            $ra = @(@(Get-EpsArmList -Path "$qp/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1) | ForEach-Object { "$($_.properties.principalId)|$((("$($_.properties.roleDefinitionId)") -split '/')[-1])".ToLowerInvariant() })
            $want = @(Get-EpsJobQueueGrants -Job $j.Job -Principals @{ EngineIdentity = "$($Facts.Identities.EngineIdentity.PrincipalId)"; TickIdentity = "$($Facts.Identities.TickIdentity.PrincipalId)"; WebIdentity = "$($Facts.Identities.WebIdentity.PrincipalId)" })
            $left = @($want | Where-Object { $ra -notcontains "$($_.Principal)|$($script:EpsRole[$_.Role])".ToLowerInvariant() })
            if ($left.Count) { $waiting.Add($j.Key); $lines.Add((Get-EpsJobGrantAdvice -Job $j.Key -Queue $q -Rights @($left | ForEach-Object { "$($script:EpsJobsConvergeRoles[$_.Role]) for $($n[$_.Who])" }))) }
        }
        @{ Ok = -not $waiting.Count; Waiting = @($waiting); Lines = @($lines) }
    } catch { @{ Ok = $true; Waiting = @(); Lines = @("work jobs: the new version's jobs could not be checked before the database step ($((("$($_.Exception.Message)") -split "`n")[0])) - the converge after the roll checks again") } }
}

function Invoke-EpsMissingJobsConverge {
    <#
      JOBS-CONVERGE-1: as the updater identity (the caller's token provider). Reads the jobs, the updater's own rights on the
      resource group (Azure's permissions answer) and, for every work job this version has and the install lacks: makes its
      queue (when missing), the queue's role assignments (when missing - read at and above the queue), then the job from
      Get-EpsJobBodies on the image the update job itself runs, and reads each back. A right the updater does not hold =
      that right named, nothing of the job made (the next run tries again once someone with the right gave it). Never throws:
      @{ State (ok | converged | refused | error); Created; Lines }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update')
    $lines = [System.Collections.Generic.List[string]]::new(); $created = [System.Collections.Generic.List[string]]::new(); $needGrant = [System.Collections.Generic.List[string]]::new()
    # 2.1.99 JOBS-GRANT-REPORT-1: the queues of the jobs that wait (named in the heartbeat's jobs-grant step and the update report)
    $needQueue = [System.Collections.Generic.List[string]]::new()
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $n = $f.Names; $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $all = @(@(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1) | ForEach-Object { "$($_.name)" })   # every page (2.1.123)
        $perm = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/permissions" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1))
        $plan = Get-EpsMissingJobPlan -Schedule @(Get-EpsDefaultJobSchedule) -Existing $all -NameOf { param($k) Get-EpsAcaJobResourceName -Names $n -Key $k } -Permissions $perm -ResourceGroup $ResourceGroup
        # 2.1.146 ACA-WRITE-API-1 point 3: a trigger changed by setup, a roll or an earlier run and not proven then is looked at again
        foreach ($l in @(Invoke-EpsTriggerFollowUp -Jobs @($f.Jobs) -JobsPath "$rg/providers/Microsoft.App/jobs")) { $lines.Add($l) }
        # 2.1.96 item 4: a work job that is there but lost its scale rule's identity (made with 2024-03-01) is repaired
        $engId = "$($f.Identities.EngineIdentity.Id)"
        if ($engId) {
            foreach ($j in @($f.Jobs)) {
                if ("$($j.name)" -eq "$($f.SelfName)") { continue }
                $chk = Test-EpsJobScaleIdentity -Job $j -IdentityId $engId
                if ($chk.Ok -or "$($j.properties.configuration.triggerType)" -ne 'Event') { continue }
                $jp = "$rg/providers/Microsoft.App/jobs/$($j.name)"
                $full = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
                $cfg = $full.properties.configuration
                foreach ($r in @($cfg.eventTriggerConfig.scale.rules)) { if ($r.PSObject.Properties['identity']) { $r.identity = $engId } else { $r | Add-Member -NotePropertyName identity -NotePropertyValue $engId } }
                $chgAt = [datetime]::UtcNow
                [void](Invoke-EpsArm -Method PATCH -Path $jp -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ configuration = $cfg } } -TimeoutRetry 1)
                $back = Test-EpsJobScaleIdentity -Job (Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1) -IdentityId $engId
                $lines.Add($(if ($back.Ok) { "work job $($j.name): its queue scale rule had no identity ($($chk.Reason)) - set to the engine identity, read back" } else { "WARNING work job $($j.name): its queue scale rule has no identity and the repair did not read back ($($back.Reason))" }))
                # 2.1.142 ACA-WRITE-API-1 point 3: + a waiting message seen to start a run
                if ($back.Ok) { $tp = Confirm-EpsTriggerChange -JobPath $jp -IdentityId $engId -ChangedUtc $chgAt; $lines.Add("$(if ($tp.Started -eq $false -or -not $tp.IdentityOk) { 'WARNING ' })work job trigger change proof (ACA-WRITE-API-1): $($tp.Text)") }
            }
        }
        # APPLY-FOLLOW-1 / SAVE-APPLIES-NOW-1 (2.1.102): the two jobs a saved change waits for (caj-eps-wake, caj-eps-config)
        # look at their queue every 10 s on an EXISTING install too - on the first updater run of this version, not at the
        # next roll. One configuration PATCH (no template = no new revision, no secrets), read back; every other job untouched
        # 2.1.103 ENGINE-ONDEMAND-1: the same PATCH sets every queue-started job's rule to count VISIBLE messages only
        # (framework EVENTS-WAKE-1); a job that has both right is not written
        foreach ($j in @($f.Jobs)) {
            if ("$($j.name)" -eq "$($f.SelfName)") { continue }
            if (-not (Get-EpsJobPollingPatch -Job $j -Key "$($j.name)")) { continue }
            $jp = "$rg/providers/Microsoft.App/jobs/$($j.name)"
            $pp = Get-EpsJobPollingPatch -Job (Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1) -Key "$($j.name)"
            if (-not $pp) { continue }
            $chgAt = [datetime]::UtcNow
            [void](Invoke-EpsArm -Method PATCH -Path $jp -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ configuration = $pp.Configuration } } -TimeoutRetry 1)
            # (2.1.103 ENGINE-ONDEMAND-1: the read-back names both - the pollingInterval and every queue rule counting visible only)
            $bj = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
            $bp = [int]"0$($bj.properties.configuration.eventTriggerConfig.scale.pollingInterval)"
            $bs = -not @(@($bj.properties.configuration.eventTriggerConfig.scale.rules) | Where-Object { $_ -and "$($_.type)" -eq 'azure-queue' -and "$($_.metadata.queueLengthStrategy)" -ne 'visibleonly' }).Count
            $lines.Add($(if ($bp -eq $pp.To -and $bs) { "work job $($j.name): $($pp.Text) - put right and read back" } else { "WARNING work job $($j.name): $($pp.Text) written, but it reads back $bp s$(if (-not $bs) { ', a queue rule not counting visible messages only' }) - the next run tries again" }))
            # 2.1.142 ACA-WRITE-API-1 point 3: a trigger change is done only when the rule's identity reads back AND a waiting message
            # starts a run (Confirm-EpsTriggerChange; 2.1.146: until then the job carries the mark and the next run looks again)
            $tp = Confirm-EpsTriggerChange -JobPath $jp -IdentityId $engId -ChangedUtc $chgAt
            $lines.Add("$(if ($tp.Started -eq $false -or -not $tp.IdentityOk) { 'WARNING ' })work job trigger change proof (ACA-WRITE-API-1): $($tp.Text)")
        }
        if (-not $plan.Missing.Count) { return @{ State = 'ok'; Created = @(); NeedsGrant = @(); Lines = @(@($lines) + 'work jobs: every job of this version is there - nothing to create') } }
        $names = ($plan.Missing | ForEach-Object { $_.Name }) -join ', '
        if ($plan.Refused.Count) { return @{ State = 'refused'; Created = @(); NeedsGrant = @(); Waiting = @($plan.Missing | ForEach-Object { "$($_.Name)" }); WaitingQueues = @($plan.Missing | ForEach-Object { "$($_.Queue)" } | Where-Object { $_ }); Lines = @(@($lines) + "WARNING work jobs: $names missing and NOT created - the update identity $($n.UpdaterIdentity) does not hold: $($plan.Refused -join '; '). Nothing was made; the next run tries again once the right is there (or run the install again).") } }
        $eng = $f.Identities.EngineIdentity
        if (-not "$($eng.PrincipalId)" -or -not "$($eng.Id)") { return @{ State = 'error'; Created = @(); Lines = @("WARNING work jobs: $names missing - the engine identity $($n.EngineIdentity) could not be read, nothing was made") } }
        # the image and the web sign-in pin the running jobs have (the update job runs this version; every engine job pins the same client id)
        $image = "$(@($f.Self.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
        $wc = @(@($f.Jobs | ForEach-Object { $_.properties.template.containers } | Where-Object { "$($_.name)" -eq 'eps' } | ForEach-Object { $_.env }) | Where-Object { "$($_.name)" -eq 'EPS_WEB_CLIENT_ID' -and "$($_.value)" -match '^[0-9a-fA-F-]{36}$' } | ForEach-Object { "$($_.value)" })[0]
        if (-not $image -or -not $wc) { return @{ State = 'error'; Created = @(); Lines = @("WARNING work jobs: $names missing - $(if (-not $image) { 'the update job''s image' } else { 'the web sign-in client id of the engine jobs' }) could not be read, nothing was made") } }
        # 2.1.96 (review C L4): the full context the install gives Get-EpsJobBodies - the web address and the ring the update
        # job itself carries (a job made here is the same as the install's)
        $selfEnv = @{}; foreach ($e in @(@($f.Self.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].env)) { if ($e.name) { $selfEnv["$($e.name)"] = "$($e.value)" } }
        $ctx = @{ TenantId = $TenantId; SubscriptionId = $SubscriptionId; Location = $f.Location; Names = $n; Identities = $f.Identities; Web = @{ ClientId = $wc }; WebUrl = $selfEnv['EPS_WEB_URL']; Ring = $selfEnv['EPS_RING'] }
        $bodies = @{}; foreach ($b in @(Get-EpsJobBodies -Ctx $ctx -Image $image)) { $bodies["$($b.Name)".ToLowerInvariant()] = $b }
        $st = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)"
        $roleId = { param($k) "/subscriptions/$SubscriptionId/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole[$k])" }
        foreach ($m in $plan.Missing) {
            $body = $bodies["$($m.Name)".ToLowerInvariant()]
            if (-not $body) { $lines.Add("WARNING work job $($m.Name): this version has no job body for it - not made"); continue }
            $qp = "$st/queueServices/default/queues/$($m.Queue)"
            if (-not (Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)) {
                [void](Invoke-EpsArm -Method PUT -Path $qp -ApiVersion $script:EpsApi.st -Body @{ properties = @{} } -TimeoutRetry 1)
                if (-not (Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)) { $lines.Add("WARNING work job $($m.Name): its queue $($m.Queue) does not read back after it was made - the job is not made"); continue }
                $lines.Add("work job $($m.Name): queue $($m.Queue) made and read back")
            }
            # 2.1.96 (review C H2): the queue's rights exactly as the install's queues step (Get-EpsJobQueueGrants - the scheduler too)
            $want = @(Get-EpsJobQueueGrants -Job "$($m.Job)" -Principals @{ EngineIdentity = "$($eng.PrincipalId)"; TickIdentity = "$($f.Identities.TickIdentity.PrincipalId)"; WebIdentity = "$($f.Identities.WebIdentity.PrincipalId)" })
            foreach ($w in $want) { $w.Who = "$($n[$w.Who])" }
            # role assignments that apply to the queue: at the queue AND above it (atScope() reads only the queue itself)
            $hasRa = { @(@(Get-EpsArmList -Path "$qp/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1) | ForEach-Object { "$($_.properties.principalId)|$((("$($_.properties.roleDefinitionId)") -split '/')[-1])".ToLowerInvariant() }) }
            $ra = & $hasRa
            $todo = @($want | Where-Object { $ra -notcontains "$($_.Principal)|$($script:EpsRole[$_.Role])".ToLowerInvariant() })
            $left = @()
            if ($todo.Count -and $plan.CanAssign) {
                foreach ($w in $todo) { Add-EpsRoleAssignment -Scope $qp -RoleDefinitionId (& $roleId $w.Role) -PrincipalId $w.Principal; $lines.Add("work job $($m.Name): $($script:EpsJobsConvergeRoles[$w.Role]) on $($m.Queue) for $($w.Who)") }
                # Azure's role assignments read back eventually: a few tries
                $left = $todo; for ($i = 0; $i -lt 6 -and $left.Count; $i++) { if ($i) { Start-Sleep -Seconds 5 }; $ra = & $hasRa; $left = @($todo | Where-Object { $ra -notcontains "$($_.Principal)|$($script:EpsRole[$_.Role])".ToLowerInvariant() }) }
            } elseif ($todo.Count) { $left = $todo }
            # NEVER a job before its queue rights read back (reviewers 2026-12-06): it waits for the one-time grant, named plainly
            if ($left.Count) { $needGrant.Add($m.Name); $needQueue.Add("$($m.Queue)"); $lines.Add((Get-EpsJobGrantAdvice -Job $m.Name -Queue $m.Queue -Rights @($left | ForEach-Object { "$($script:EpsJobsConvergeRoles[$_.Role]) for $($_.Who)" }))); continue }
            # the job exactly as the installer makes it: 2025-01-01 and the queue scale rule WITH the engine identity (item 4)
            $bchk = Test-EpsJobScaleIdentity -Job $body.Body -IdentityId "$($eng.Id)"
            if (-not $bchk.Ok) { $lines.Add("WARNING work job $($m.Name): its job body is not as the installer makes it ($($bchk.Reason)) - not made"); continue }
            # 2.1.146 ACA-WRITE-API-1 point 3: a new queue trigger carries the unproven mark from its first write; the next run looks for its first start
            if ("$($body.Body.properties.configuration.triggerType)" -eq 'Event' -and $body.Body.tags -is [System.Collections.IDictionary]) { $body.Body.tags[$script:EpsTriggerMark.Tag] = New-EpsTriggerMarkValue }
            [void](Invoke-EpsArm -Method PUT -Path "$rg/providers/Microsoft.App/jobs/$($m.Name)" -ApiVersion $script:EpsApi.acajob -Body $body.Body -TimeoutRetry 1)
            $back = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($m.Name)" -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
            $bImg = "$(@($back.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
            $bQ = "$(@($back.properties.configuration.eventTriggerConfig.scale.rules)[0].metadata.queueName)"
            $bId = if ($back) { Test-EpsJobScaleIdentity -Job $back -IdentityId "$($eng.Id)" } else { @{ Ok = $false; Reason = 'missing' } }
            if (-not $back -or $bImg -ne $image -or ("$($back.properties.configuration.triggerType)" -eq 'Event' -and $bQ -ne $m.Queue) -or -not $bId.Ok) { $lines.Add("WARNING work job $($m.Name): made, but it reads back $(if (-not $back) { 'missing' } elseif (-not $bId.Ok) { $bId.Reason } else { "image '$bImg', queue '$bQ'" }) - the next run tries again"); continue }
            $created.Add($m.Name); $lines.Add("work job $($m.Name) ($($m.Job)) made on $image, started from its queue $($m.Queue) - read back")
        }
        # never "done" while a job is missing or waits for its grant: converged only when every missing job is made
        $st2 = if ($needGrant.Count -and $created.Count + $needGrant.Count -eq $plan.Missing.Count) { 'needsgrant' } elseif ($created.Count -ne $plan.Missing.Count) { 'error' } else { 'converged' }
        if ($created.Count) { $lines.Insert(0, "work jobs: $($created.Count) of $($plan.Missing.Count) missing job(s) made: $($created -join ', ')$(if ($needGrant.Count) { " - $($needGrant.Count) wait for a one-time permission grant: $($needGrant -join ', ')" })") }
        elseif ($needGrant.Count) { $lines.Insert(0, "work jobs: $($needGrant.Count) missing job(s) wait for a one-time permission grant before they are made: $($needGrant -join ', ')") }
        @{ State = $st2; Created = @($created); NeedsGrant = @($needGrant); Waiting = @($plan.Missing | ForEach-Object { "$($_.Name)" } | Where-Object { $created -notcontains $_ }); WaitingQueues = @($needQueue); Lines = @($lines) }
    } catch {
        $lines.Add("WARNING work jobs: the missing jobs could not be made ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again")
        @{ State = 'error'; Created = @($created); NeedsGrant = @($needGrant); Waiting = @($needGrant); WaitingQueues = @($needQueue); Lines = @($lines) }
    }
}

# ---- PRIVATE-SUPPORT-READ-1 v2 (2.1.118, owner decision 15f4b90b "Approve all as listed"; RIGHTS-1: every install gets the same)
function Get-EpsSupportQueryGrantPlan {
    <# PURE. The queue / registry rights the support query needs, against what is there. -Held = "<principalId>|<role def guid>"
       (lower case) of the role assignments at and above the queue; -AcrHeld the same for the registry; -SupportAppPrincipal = the
       Support app's principal that held Message Sender on SUP-02's old queue ('' = none, nothing is given to it).
       -> @(@{ Scope = queue | acr; Role; Principal; Who }) of what is MISSING #>
    param([Parameter(Mandatory)][string]$ReaderPrincipal, [string]$SupportAppPrincipal = '', [string[]]$Held = @(), [string[]]$AcrHeld = @())
    $want = @(
        @{ Scope = 'queue'; Role = 'QueueProcessor'; Principal = $ReaderPrincipal; Who = 'id-eps-support-read' }
        @{ Scope = 'queue'; Role = 'QueueReader'; Principal = $ReaderPrincipal; Who = 'id-eps-support-read' }
        @{ Scope = 'acr'; Role = 'AcrPull'; Principal = $ReaderPrincipal; Who = 'id-eps-support-read' }
    ) + @(if ($SupportAppPrincipal) { @{ Scope = 'queue'; Role = 'QueueSender'; Principal = $SupportAppPrincipal; Who = 'the Invardia Support app' } })
    @($want | Where-Object { $have = if ($_.Scope -eq 'acr') { $AcrHeld } else { $Held }; $have -notcontains "$($_.Principal)|$($script:EpsRole[$_.Role])".ToLowerInvariant() })
}

# 2.1.123 (Invardia: which installs wait for the Support app's one-time Message Sender grant on eps-support-query - it had to guess
# from the fleet; shape agreed with Invardia 2026-12-12): the support query job's state as the update job's converge found it,
# kept as eps.UplinkState 'update.supportQuery' { job; reason } (the heartbeat's soft Update.supportQuery). job = present (the job
# and its rights are in place) | waiting-grant (Invoke-EpsSupportQueryConverge stopped at a one-time permission grant); reason =
# the converge's own warning for a waiting grant (the heartbeat sanitises and cuts it). A converge that did not run or ended in an
# error writes nothing (the stored state is kept, never guessed). Stored on every run; only the SENDING is switched
# (Uplink.SupportQuery.Enabled).
# 2.1.126 (Invardia's review point, HEARTBEAT-FIELDS v8: off = "the install's support level allows no read"; build (2) + (3)
# reviews: ONE design). Get-EpsSupportQueryJobState decides from the converge's answer AND the row stored before:
#   1. SenderWanted $false (the customer's level is none) = off - the Support app's Sender is taken off, so Invardia is never asked
#      to grant it. Three reasons, each only when its facts hold (build (4) reviews): PLAIN only when the removal was confirmed AND
#      the Support app was identified (RemovalChecked true); STUCK only when the converge logged that the update identity may not
#      remove it (no roleAssignments/delete); UNCONFIRMED in every other case (RemovalChecked not true: only N of M removals
#      confirmed, the converge ended before its removal step, or the Support app not identified while a Message Sender holder
#      is on the queue); 2.1.140 SUPPORT-NONE-QUEUE-1: TWO reasons now - PLAIN when the queue read back gone, else UNCONFIRMED;
#   2. SenderWanted $null (Invardia's consent not readable) = nothing (the stored row is kept, never a guessed present);
#   3. the read identity missing and not creatable by the updater (IdentityMissing) = nothing (kept) - never waiting-grant;
#   4. the Support app not found while the level allows reads (SenderUnknown: its Sender could not be confirmed) = nothing - never present;
#   5. needsgrant = waiting-grant with the converge's own warning;
#   6. ok / converged = present - unless the database side did not converge this run (DbPending) = nothing;
#   7. error = nothing (the row is kept) - EXCEPT a stored 'off' while the level is no longer none ($true): 'clear' (the row is
#      emptied, so the field is absent - "not reported" - until a converge that does not err writes the real state). An error
#      never writes waiting-grant (one passing ARM error must never open Invardia's SUP-07 gap at a fully granted install).
# 2.1.140 SUPPORT-NONE-QUEUE-1 (agreed with Invardia 2026-12-16: "yes, delete the support-query queue at 'none' and make it again
# at 'read' or higher, in 2.1.140, read back"): at none the update job DELETES the queue eps-support-query (its Contributor on the
# resource group may; it may not delete role assignments), so the Support app has nothing to send to. 'off' is now decided by the
# queue: PLAIN = the queue read back gone this run (RemovalChecked true); UNCONFIRMED = it did not. The STUCK reason (the Sender
# the update identity may not remove) is gone: the run never tries what it cannot do.
$script:EpsUpdateSupportQueryStateName = 'update.supportQuery'
$script:EpsSupportQueryOffReason = 'the support level is none - no support query queue, so nothing can be sent to the support query job'
$script:EpsSupportQueryOffUnconfirmedReason = 'the support level is none - this run could not confirm that the support query queue is gone; the next update run checks again'
# build (4) review: the waiting-grant reason names the Azure roles (never the internal keys)
$script:EpsSupportQueryRoleNames = @{ QueueSender = 'Storage Queue Data Message Sender'; QueueProcessor = 'Storage Queue Data Message Processor'; QueueReader = 'Storage Queue Data Reader'; AcrPull = 'AcrPull' }
$script:EpsSupportQueryGrantWaitSeconds = 5   # the wait between the read-backs of the update identity's own grants (6 reads); a test sets 0
function Get-EpsSupportQueryGrantReason {
    <# PURE. The grant plan's missing rights (Get-EpsSupportQueryGrantPlan) -> the waiting-grant reason, by Azure role name and
       grouped per principal, short enough for the heartbeat's 200 characters ('' = nothing missing). #>
    param([object[]]$Todo = @())
    $parts = @(@($Todo | Where-Object { $_ }) | Group-Object { "$($_.Who)" } | ForEach-Object {
        "$(@($_.Group | ForEach-Object { $r = "$($_.Role)"; if ($script:EpsSupportQueryRoleNames.ContainsKey($r)) { $script:EpsSupportQueryRoleNames[$r] } else { $r } }) -join ', ') for $($_.Name)"
    })
    if (-not $parts.Count) { return '' }
    "waits for a one-time grant: $($parts -join '; ')"
}
function Get-EpsSupportQueryJobState {
    <# PURE. -Converge: Invoke-EpsSupportQueryConverge's answer; -Previous: the stored row (its JSON text, or $null) ->
       [ordered]@{ job; reason? } to store, [ordered]@{ clear = $true } to empty the row, or $null (keep the row as it is). #>
    param($Converge, [AllowNull()][AllowEmptyString()][string]$Previous = '')
    if (-not $Converge) { return $null }
    $sw = $Converge.SenderWanted
    if ($null -ne $sw -and $sw -eq $false) {
        # 2.1.140 SUPPORT-NONE-QUEUE-1: RemovalChecked = the queue read back gone this run
        $why = if ($Converge.RemovalChecked -eq $true) { $script:EpsSupportQueryOffReason } else { $script:EpsSupportQueryOffUnconfirmedReason }
        return [ordered]@{ job = 'off'; reason = $why }
    }
    if ($null -eq $sw) { return $null }
    if ($Converge.IdentityMissing -eq $true -or $Converge.SenderUnknown -eq $true) { return $null }
    $st = "$($Converge.State)"
    if ($st -eq 'needsgrant') {
        $o = [ordered]@{ job = 'waiting-grant' }
        $w = @(@($Converge.Lines) | Where-Object { "$_" -like 'WARNING support query:*' })
        if ("$($Converge.GrantReason)".Trim()) { $o.reason = "$($Converge.GrantReason)".Trim() }
        elseif ($w.Count) { $o.reason = ("$($w[-1])" -replace '^WARNING support query:\s*', '').Trim() }
        return $o
    }
    if ($st -in 'ok', 'converged') { if ($Converge.DbPending -eq $true) { return $null }; return [ordered]@{ job = 'present' } }
    if ($st -eq 'error' -and $sw -eq $true) {
        $prev = if ("$Previous".Trim()) { try { "$Previous" | ConvertFrom-Json -AsHashtable } catch { $null } } else { $null }
        if ($prev -is [System.Collections.IDictionary] -and "$($prev['job'])" -ceq 'off') { return [ordered]@{ clear = $true } }
    }
    $null
}
function Save-EpsSupportQueryJobState {
    <# The update job's step after the converge: Get-EpsSupportQueryJobState (with the row stored before, read once) written to
       eps.UplinkState 'update.supportQuery' as { job; reason?; version; atUtc } - the same MERGE as update.imagePrune /
       update.revisions, no other right. 'clear' empties the row's value with that same MERGE (the update job holds no DELETE on
       eps.UplinkState): the heartbeat then reports nothing. Nothing to store = nothing written. Never throws.
       -Version: the running code's version (the heartbeat sends only a row a 2.1.126+ version wrote). -NowUtc: the row's atUtc
       (the heartbeat sends it only within 72 h, so an install whose converge stops running - a pinned one - stops reporting).
       Seams (tests): -Sql { param($q, $p) } the write; -Read { } the stored row's text. -> the state written, or $null #>
    param([string]$ConnectionString, $Converge, [scriptblock]$Sql, [scriptblock]$Read, [string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Read) { $Read = if ($Sql) { { '' } } else { { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'update.supportQuery'")" }.GetNewClosure() } }
    if (-not $Sql) { $Sql = { param($q, $p) Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $p -Query $q }.GetNewClosure() }
    try {
        $prev = try { "$(& $Read)" } catch { '' }
        $s = Get-EpsSupportQueryJobState -Converge $Converge -Previous $prev
        if (-not $s) { return $null }
        $merge = "MERGE eps.UplinkState AS d USING (SELECT N'update.supportQuery' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (N'update.supportQuery', @v);"
        if ($s.Contains('clear')) { [void](& $Sql $merge @{ v = '' }); return $s }
        if ("$Version".Trim()) { $s.version = "$Version".Trim() }
        $s.atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        [void](& $Sql $merge @{ v = (ConvertTo-Json -InputObject $s -Compress) })
        $s
    } catch { $null }
}
function Invoke-EpsSupportQueryConverge {
    <#
      As the updater identity, on every run that installs nothing (like JOBS-CONVERGE-1): an install made before 2.1.118 gets
      the support query exactly as a new install - 1. the identity id-eps-support-read (made when missing); 2. its queue
      eps-support-query; 3. its rights there (Message Processor + Reader), AcrPull, and the Invardia Support app's Message Sender
      on that queue from the customer's read support level up, taken off at none (v4, 2.1.122) - role assignments the updater may give only when it holds
      roleAssignments/write; otherwise the one-time grant is named and NOTHING further is made; 4. the job caj-eps-support-query
      (Get-EpsJobBodies) once those rights read back; 5. the database side (the database setup job, EPS_DBINIT_SUPPORT_QUERY) when
      the setup job does not carry it yet; 6. SUP-02's job caj-eps-supportread and its queue eps-supportread removed ONLY once the
      support query PROVED itself - the database setup job found a trusted completed journal row, retired SUP-02's role and user
      and recorded it (eps.UplinkState 'supportquery.proven', read with -ConnectionString); until then both paths exist
      (Invardia's plan for 2.1.119). Any doubt reading the proof = kept. Never throws: @{ State (ok | converged | needsgrant |
      error); NeedsGrant; Lines; Proven }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update',
          [string]$SolutionRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), [scriptblock]$StartDbInit,
          [string]$ConnectionString, [scriptblock]$ReadProven,
          # 2.1.122 (PRIVATE-SUPPORT-READ-1 v4): the install key, to read the customer's support consent from Invardia itself
          # (Get-EpsSupportConsentFromInvardia, as the support access job does); -Consent = that answer (a test seam)
          [string]$InstallKey, $Consent,
          # 2.1.125 fix round 2 (D): this update run's id - the database side goes through the dbinit-definition converge (its keep,
          # its start plan, the update hold for a full setup)
          [AllowNull()][object]$RunId = $null,
          # fix round 3 (item 5): the cycle's log reaches the dbinit converge's own lines (the hold, the wait)
          [scriptblock]$Log = { param($l, $m) })
    # 2.1.122 (PRIVATE-SUPPORT-READ-1 v3 point 13): + ObjectId (the read identity's principal id) and Remade, for the
    # registration with Invardia the updater runs right after (Invoke-EpsSupportQueryIdentityRegistration)
    # 2.1.126 (Invardia review of HEARTBEAT-UPDATE-SUPPORTQUERY-1): + SenderWanted on every answer - Test-EpsSupportQuerySenderWanted
    # of the customer's support level as Invardia answers it ($false = level none: the Support app's Sender is taken off and the
    # job may read nothing; $null = not read / not reached yet). Get-EpsSupportQueryJobState stores 'off' on $false.
    $lines = [System.Collections.Generic.List[string]]::new(); $made = $false; $remade = $false; $rd = $null; $sendWant = $null; $senderUnknown = $false; $removalChecked = $false; $dbPending = $false; $ownGrantLate = $false
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $n = $f.Names; $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"; $sub = "/subscriptions/$SubscriptionId"
        $perm = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/permissions" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1))
        $canAssign = Test-EpsArmActionAllowed -Permissions $perm -Action 'Microsoft.Authorization/roleAssignments/write'
        # PRIVATE-SUPPORT-READ-1 v4 (2.1.122, point 1): the Support app's Message Sender on eps-support-query follows the
        # customer's support level - given from read (the helper's 'metadata') up, not only at troubleshoot / setup; taken off
        # at none. The level is Invardia's own answer (never anything the engine wrote); not reached / no level = doubt: the
        # Sender is left exactly as it is. 2.1.126: read before step 1, so every answer below carries it (SenderWanted).
        if (-not $Consent -and "$InstallKey".Trim() -and (Get-Command Get-EpsSupportConsentFromInvardia -ErrorAction SilentlyContinue)) { $Consent = Get-EpsSupportConsentFromInvardia -Key "$InstallKey".Trim() }
        $sendWant = if ($Consent -and $Consent.Ok) { Test-EpsSupportQuerySenderWanted -Level "$($Consent.Level)" } else { $null }
        # 1. the identity
        $miPath = "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.SupportReadIdentity)"
        if (-not $f.Identities.SupportReadIdentity) {
            if (-not (Test-EpsArmActionAllowed -Permissions $perm -Action 'Microsoft.ManagedIdentity/userAssignedIdentities/write')) { return @{ State = 'needsgrant'; IdentityMissing = $true; NeedsGrant = @($n.SupportReadIdentity); SenderWanted = $sendWant; RemovalChecked = $false; Lines = @("WARNING support query: the identity $($n.SupportReadIdentity) is missing and the update identity may not create it - run the install again (or Invardia support does it)") } }
            [void](Invoke-EpsArm -Method PUT -Path $miPath -ApiVersion $script:EpsApi.mi -Body @{ location = $f.Location; tags = @{ product = 'EntraPolicySuite' } } -TimeoutRetry 1)
            $m = Invoke-EpsArm -Path $miPath -ApiVersion $script:EpsApi.mi -AllowNotFound -TimeoutRetry 1
            if (-not $m) { return @{ State = 'error'; NeedsGrant = @(); SenderWanted = $sendWant; RemovalChecked = $false; Lines = @("WARNING support query: $($n.SupportReadIdentity) does not read back after it was made - the next run tries again") } }
            $f.Identities.SupportReadIdentity = @{ Id = $m.id; ClientId = "$($m.properties.clientId)"; PrincipalId = "$($m.properties.principalId)" }
            $lines.Add("support query: the identity $($n.SupportReadIdentity) made and read back"); $made = $true; $remade = $true
        }
        $rd = $f.Identities.SupportReadIdentity
        # 2. the queue
        $st = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)"
        $q = Get-EpsJobQueueName $n.SupportReadJob; $qp = "$st/queueServices/default/queues/$q"
        # 2.1.140 SUPPORT-NONE-QUEUE-1: the queue follows the customer's support level - made (and read back) from read up, deleted
        # at none (below, after the grants), left exactly as it is when the level was not read (never made on doubt)
        $qHave = [bool](Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1); $qMade = $false
        if ($null -eq $sendWant -and -not $qHave) { return @{ State = 'ok'; SenderWanted = $sendWant; SenderUnknown = $false; RemovalChecked = $false; NeedsGrant = @(); ObjectId = "$($rd.PrincipalId)"; Remade = $remade; Lines = @(@($lines) + "support query: the customer's support consent could not be read from Invardia and its queue $q is not there - left as it is (never made on doubt); the next update run checks again") } }
        if ($sendWant -eq $true -and -not $qHave) {
            [void](Invoke-EpsArm -Method PUT -Path $qp -ApiVersion $script:EpsApi.st -Body @{ properties = @{} } -TimeoutRetry 1)
            if (-not (Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)) { return @{ State = 'error'; SenderWanted = $sendWant; RemovalChecked = $true; NeedsGrant = @(); Lines = @(@($lines) + "WARNING support query: its queue $q does not read back after it was made - the next run tries again") } }
            $qHave = $true; $qMade = $true; $lines.Add("support query: its queue $q made and read back"); $made = $true
        }
        # 3. the rights (the Support app: the principal that held Message Sender on SUP-02's queue, never another one)
        $raOf = { param($p) @(@(@(Get-EpsArmList -Path "$p/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1)) | ForEach-Object { "$($_.properties.principalId)|$((("$($_.properties.roleDefinitionId)") -split '/')[-1])".ToLowerInvariant() }) }
        $oldQp = "$st/queueServices/default/queues/$(Get-EpsJobQueueName $n.LegacySupportReadJob)"
        $sapp = if (Invoke-EpsArm -Path $oldQp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1) { @(& $raOf $oldQp | Where-Object { $_ -like "*|$($script:EpsRole.QueueSender)".ToLowerInvariant() } | ForEach-Object { ($_ -split '\|')[0] })[0] } else { '' }
        $acrId = "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)"
        # The Support app: the consent's app id (Graph), else the holder on SUP-02's queue ($sendWant: read before step 1)
        $appSp = ''
        # 2.1.127 (2.1.126 review follow-up b): a FAILED Graph lookup of the consent's app id is counted ($appRead) - with a valid app
        # id that was not read, the Support app is NOT identified this run (the SUP-02 holder is never taken for it then)
        $appRead = $true
        if ($Consent -and "$($Consent.AppId)" -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $appSp = try { "$(@(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$($Consent.AppId)'&`$select=id" -All)[0].id)" } catch { $appRead = $false; '' } }
        if (-not $appSp -and $appRead) { $appSp = "$sapp" }
        $senderFor = if ($sendWant -eq $true -and $appRead) { $appSp } else { '' }
        # 2.1.126 review A (fail-open present): the level allows reads but the Support app cannot be found (Graph failed, no app id,
        # no service principal, SUP-02's queue gone) - its Sender cannot be confirmed, so the state is never "present" (SenderUnknown)
        if ($sendWant -eq $true -and (-not "$appSp".Trim() -or -not $appRead)) { $senderUnknown = $true; $lines.Add("support query: the Invardia Support app could not be found$(if (-not $appRead) { ' (the directory did not answer its lookup)' }) - its Message Sender on $q could not be confirmed this run") }
        # 2.1.140 SUPPORT-NONE-QUEUE-1: no queue rights are given at none (the queue goes below), and a queue that is not there is
        # never read for its role assignments - only the registry's AcrPull is planned then
        $planOf = { $qHeld = if ($qHave -and $sendWant -ne $false) { @(& $raOf $qp) } else { @() }
            @(@(Get-EpsSupportQueryGrantPlan -ReaderPrincipal "$($rd.PrincipalId)" -SupportAppPrincipal "$senderFor" -Held $qHeld -AcrHeld (& $raOf $acrId)) | Where-Object { $_ -and ($_.Scope -eq 'acr' -or ($qHave -and $sendWant -ne $false)) }) }
        $todo = @(& $planOf)
        # 2.1.140 SUPPORT-NONE-QUEUE-1 point 2: a queue made again - its earlier role assignments are READ, never assumed to carry over
        $carried = if ($qMade -and "$senderFor") { -not @($todo | Where-Object { $_.Role -eq 'QueueSender' }).Count } else { $null }
        if ($qMade -and "$senderFor") { $lines.Add($(if ($carried) { "support query: its queue $q was made again - the Invardia Support app's Message Sender on it reads back (the earlier assignment carried over)" } else { "support query: its queue $q was made again - the Invardia Support app's Message Sender on it does NOT read back (the earlier assignment did not carry over to the new queue)" })) }
        if ($todo.Count -and $canAssign) {
            foreach ($w in $todo) { Add-EpsRoleAssignment -Scope $(if ($w.Scope -eq 'acr') { $acrId } else { $qp }) -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole[$w.Role])" -PrincipalId $w.Principal; $lines.Add("support query: $($w.Role) for $($w.Who) given") }
            for ($i = 0; $i -lt 6; $i++) { if ($i) { Start-Sleep -Seconds $script:EpsSupportQueryGrantWaitSeconds }; $todo = @(& $planOf); if (-not $todo.Count) { break } }
            # 2.1.127 (2.1.126 review follow-up c): the update identity MAY assign roles and gave them itself - grants that do not read
            # back within the wait are an ERROR (the stored row is kept), never "waits for a one-time grant" (nobody else must act)
            # (build (1) review A MEDIUM: flagged here, answered only AFTER the consent-none removal below - a withdrawn consent never
            # waits a day for a slow grant)
            if ($todo.Count) { $ownGrantLate = $true }
        }
        if ($sendWant -eq $false) {
            # 2.1.140 SUPPORT-NONE-QUEUE-1 (agreed with Invardia 2026-12-16): at none the QUEUE goes - the update identity's
            # Contributor on the resource group may delete it, so the Support app has nothing to send to, whatever role
            # assignment it still holds. Read back: gone = confirmed (RemovalChecked). No queue = nothing to do.
            # The old removal of the Support app's Message Sender is kept ONLY where the update identity may delete role
            # assignments (Contributor may not, so most installs never try it); it runs before the queue goes, best effort - the
            # queue read back gone is what confirms "none". Only the Support app's (the consent's app, the app tagged
            # InvardiaSupport, or SUP-02's holder; never another principal).
            if ($qHave -and (Test-EpsArmActionAllowed -Permissions $perm -Action 'Microsoft.Authorization/roleAssignments/delete')) {
                $offIds = @(@($appSp) + @(try { @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=tags/any(t:t eq 'InvardiaSupport')&`$select=id" -All) | ForEach-Object { "$($_.id)" } } catch { @() }) | Where-Object { "$_" } | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)
                $heldBy = @(try { @(& $raOf $qp | Where-Object { $_ -like "*|$($script:EpsRole.QueueSender)".ToLowerInvariant() } | ForEach-Object { ($_ -split '\|')[0] }) } catch { @() })
                $offIds = @($offIds | Where-Object { $heldBy -contains $_ })
                if ($offIds.Count) {
                    $gone = 0; foreach ($p0 in $offIds) { $gone += [int](Remove-EpsSupportQuerySender -Scope $qp -PrincipalId $p0) }
                    $lines.Add("support query: the customer's support consent is none - the Invardia Support app's Message Sender on $q removed ($gone)"); $made = $true
                }
            }
            if ($qHave) {
                if (-not (Test-EpsArmActionAllowed -Permissions $perm -Action 'Microsoft.Storage/storageAccounts/queueServices/queues/delete')) {
                    $lines.Add("WARNING support query: the customer's support level is none, but the update identity may not delete its queue $q - the next update run checks again")
                } else {
                    [void](Invoke-EpsArm -Method DELETE -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)
                    $qHave = [bool](Invoke-EpsArm -Path $qp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)
                    if ($qHave) { $lines.Add("WARNING support query: the customer's support level is none, but its queue $q still reads back after the delete - the next update run checks again") }
                    else { $lines.Add("support query: the customer's support level is none - its queue $q deleted and read back gone: no support query queue, nothing can be sent to $($n.SupportReadJob)"); $made = $true }
                }
            } else { $lines.Add("support query: the customer's support level is none - no support query queue (nothing to do)") }
            # 2.1.140 review B (blocking): SUP-02's old read path (its queue, its job, the Support app's Sender on that queue) stays
            # until the support query proved itself - which never happens at none. At none its QUEUE goes too (Contributor may),
            # read back gone; it is NEVER made again at a higher level (the retired path - nothing in this converge makes it). Its
            # job is left as it is: with no queue it is never started (and a run started by hand finds no queue: outcome none).
            $oldHave = [bool](Invoke-EpsArm -Path $oldQp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)
            if ($oldHave) {
                $oldQn = Get-EpsJobQueueName $n.LegacySupportReadJob
                if (-not (Test-EpsArmActionAllowed -Permissions $perm -Action 'Microsoft.Storage/storageAccounts/queueServices/queues/delete')) {
                    $lines.Add("WARNING support query: the customer's support level is none, but the update identity may not delete SUP-02's old queue $oldQn - the next update run checks again")
                } else {
                    [void](Invoke-EpsArm -Method DELETE -Path $oldQp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)
                    $oldHave = [bool](Invoke-EpsArm -Path $oldQp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1)
                    if ($oldHave) { $lines.Add("WARNING support query: the customer's support level is none, but SUP-02's old queue $oldQn still reads back after the delete - the next update run checks again") }
                    else { $lines.Add("support query: the customer's support level is none - SUP-02's old queue $oldQn deleted and read back gone (never made again: the retired path)"); $made = $true }
                }
            }
            $removalOk = -not $qHave -and -not $oldHave
        } elseif ($null -eq $sendWant) { $lines.Add("support query: the customer's support consent could not be read from Invardia - its queue $q and the Support app's Message Sender on it are left as they are") }
        $removalChecked = if ($sendWant -eq $false) { [bool]$removalOk } else { $true }
        if ($ownGrantLate) { return @{ State = 'error'; SenderWanted = $sendWant; SenderUnknown = $senderUnknown; RemovalChecked = $removalChecked; ObjectId = "$($rd.PrincipalId)"; Remade = $remade; NeedsGrant = @(); Lines = @(@($lines) + "WARNING support query: the update identity gave $($todo.Count) right(s) on $q / $($n.Registry) itself, but they do not read back yet - the next update run checks again") } }
        if ($todo.Count) { return @{ State = 'needsgrant'; SenderWanted = $sendWant; SenderUnknown = $senderUnknown; RemovalChecked = $removalChecked; GrantReason = $(if ($carried -eq $false) { "queue made again, grants not carried over: $((Get-EpsSupportQueryGrantReason -Todo $todo) -replace '^waits for a one-time grant: ', '')" } else { Get-EpsSupportQueryGrantReason -Todo $todo }); ObjectId = "$($rd.PrincipalId)"; Remade = $remade; NeedsGrant = @($n.SupportReadJob); Lines = @(@($lines) + "WARNING support query: $($n.SupportReadJob) waits for a one-time permission grant: $(@($todo | ForEach-Object { "$($script:EpsSupportQueryRoleNames["$($_.Role)"]) on $(if ($_.Scope -eq 'acr') { $n.Registry } else { $q }) for $($_.Who)" }) -join '; '). A person with Owner (or User Access Administrator) on the resource group runs the install again, or Invardia support gives exactly these rights through the Support app; the next update run makes the job after that.") } }
        # 4. the job, exactly as the installer makes it
        $jp = "$rg/providers/Microsoft.App/jobs/$($n.SupportReadJob)"
        # 2.1.140 SUPPORT-NONE-QUEUE-1: a job that is there is left as it is at none (its queue rule finds no queue = it is never
        # started); a MISSING job is made only while its queue is there (from read up)
        if ($qHave -and -not (Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1)) {
            $image = "$(@($f.Self.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
            if (-not $image) { return @{ State = 'error'; SenderWanted = $sendWant; RemovalChecked = $removalChecked; NeedsGrant = @(); Lines = @(@($lines) + "WARNING support query: the update job's image could not be read - $($n.SupportReadJob) not made") } }
            $ctx = @{ TenantId = $TenantId; SubscriptionId = $SubscriptionId; Location = $f.Location; Names = $n; Identities = $f.Identities; Web = @{ ClientId = '' } }
            $body = @(Get-EpsJobBodies -Ctx $ctx -Image $image | Where-Object { "$($_.Name)" -eq $n.SupportReadJob })[0]
            if (-not $body) { return @{ State = 'error'; SenderWanted = $sendWant; RemovalChecked = $removalChecked; NeedsGrant = @(); Lines = @(@($lines) + "WARNING support query: this version has no body for $($n.SupportReadJob)") } }
            $body.Body.tags[$script:EpsTriggerMark.Tag] = New-EpsTriggerMarkValue   # 2.1.146 ACA-WRITE-API-1 point 3: a new queue trigger, unproven until a start is seen
            [void](Invoke-EpsArm -Method PUT -Path $jp -ApiVersion $script:EpsApi.acajob -Body $body.Body -TimeoutRetry 1)
            $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
            $bq = "$(@($back.properties.configuration.eventTriggerConfig.scale.rules)[0].metadata.queueName)"
            if (-not $back -or $bq -ne $q) { return @{ State = 'error'; SenderWanted = $sendWant; RemovalChecked = $removalChecked; NeedsGrant = @(); Lines = @(@($lines) + "WARNING support query: $($n.SupportReadJob) made, but it reads back $(if (-not $back) { 'missing' } else { "on queue '$bq'" }) - the next run tries again") } }
            $lines.Add("support query: the job $($n.SupportReadJob) made on $image, started only from its queue $q - read back"); $made = $true
        }
        # 5. the database side: the setup job carries the read identity, else it is started once with it
        $dbj = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$($n.DbInitJob)" -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
        $dbEnv = @(@($dbj.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].env | Where-Object { "$($_.name)" -eq 'EPS_DBINIT_SUPPORT_QUERY' } | ForEach-Object { "$($_.value)" })[0]
        if ("$dbEnv" -ne "$($rd.ClientId)" -and "$dbEnv" -notlike "$($rd.ClientId)|*") {
            # 2.1.125 fix round 2 (D): never a bare re-put of the job - the dbinit-definition converge writes it (the other layers on
            # it kept, under the roll marker) and starts it on its plan (a full setup only under the update hold, else pending for
            # the converge's own step later in this cycle)
            if ($StartDbInit) { & $StartDbInit $f; $lines.Add("support query: the database setup job deployed the journal, the views and the exact rights of $($n.SupportReadIdentity) (read back)") } else {
                $dc = Invoke-EpsDbInitDefinitionConverge -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey -SolutionRoot $SolutionRoot -ConnectionString "$ConnectionString" -RunId $RunId -Log $Log
                foreach ($l in @($dc.Lines)) { $lines.Add("support query: $l") }
                # 2.1.126 review A: the database side not deployed this run = the state is kept (DbPending), never present
                if ($dc.State -ne 'converged') { $dbPending = $true }
                if ($dc.State -eq 'converged') { $lines.Add("support query: the database setup job deployed the journal, the views and the exact rights of $($n.SupportReadIdentity) (read back)") }
            }
            $made = $true
        }
        # 6. SUP-02's job and queue go ONLY once the support query proved itself (Invardia's plan, 2.1.119)
        if (-not $ReadProven) { $ReadProven = { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.UplinkState WHERE Name = N'$($script:EpsSupportQueryProvenName)'")" }.GetNewClosure() }
        $proven = try { [bool]("$(& $ReadProven)".Trim()) } catch { $false }
        $oldJp = "$rg/providers/Microsoft.App/jobs/$($n.LegacySupportReadJob)"; $oldQp = "$st/queueServices/default/queues/$(Get-EpsJobQueueName $n.LegacySupportReadJob)"
        $oldJ = Invoke-EpsArm -Path $oldJp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
        $oldQ = Invoke-EpsArm -Path $oldQp -ApiVersion $script:EpsApi.st -AllowNotFound -TimeoutRetry 1
        if ($proven) {
            # 2.1.160: each removal is read back - "removed" only when the read finds it gone; else it is said, and the next run tries again
            $gone = { param($p, $api) try { -not (Invoke-EpsArm -Path $p -ApiVersion $api -AllowNotFound -TimeoutRetry 1) } catch { $false } }
            foreach ($o in @(@($oldJ, $oldJp, $script:EpsApi.acajob, "SUP-02's job $($n.LegacySupportReadJob)"), @($oldQ, $oldQp, $script:EpsApi.st, "SUP-02's queue $($n.LegacySupportReadJob -replace '^caj-', '')"))) {
                if (-not $o[0]) { continue }
                $err = try { [void](Invoke-EpsArm -Method DELETE -Path $o[1] -ApiVersion $o[2] -AllowNotFound -TimeoutRetry 1); '' } catch { (("$($_.Exception.Message)") -split "`n")[0] }
                if (& $gone $o[1] $o[2]) { $lines.Add("support query: it proved itself - $($o[3]) removed (read back: gone)"); $made = $true }
                else { $lines.Add("WARNING support query: $($o[3]) is still there after its removal$(if ($err) { " ($err)" }) - the next run tries again") }
            }
        } elseif ($sendWant -eq $false -and $oldJ -and -not $oldQ) { $lines.Add("support query: SUP-02's job $($n.LegacySupportReadJob) is kept until $($n.SupportReadJob) has completed a trusted run; its queue is gone at support level none, so it is never started") }
        elseif ($oldJ -or $oldQ) { $lines.Add("support query: SUP-02's read path is KEPT beside it until $($n.SupportReadJob) has completed a trusted run") }
        if (-not $made -and $sendWant -ne $false) { $lines.Add("support query: $($n.SupportReadJob), its identity, queue and rights are there - nothing to do") }
        @{ State = $(if ($made) { 'converged' } else { 'ok' }); SenderWanted = $sendWant; SenderUnknown = $senderUnknown; RemovalChecked = $removalChecked; DbPending = $dbPending; NeedsGrant = @(); Lines = @($lines); Proven = $proven; ObjectId = "$($rd.PrincipalId)"; Remade = $remade }
    } catch {
        @{ State = 'error'; SenderWanted = $sendWant; RemovalChecked = $removalChecked; NeedsGrant = @(); Lines = @(@($lines) + "WARNING support query: could not be converged ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
    }
}

# ---- 2.1.125 DBINIT-DEFINITION-CONVERGE (Invardia fleet check 2026-12-13, PIM's finding): on a version change the database
# setup job caj-eps-dbinit is re-put by the OUTGOING code (the update job still runs the old image while it installs the new one),
# so its env inputs and principal list (Get-EpsDbInitJobBody) are the OLD code's: a new setup input or database principal of the
# new release would wait one more release. On EVERY update-job run that installs nothing (the first one after the roll runs the
# new code) the inputs and identities the RUNNING code builds are compared with the job (what other layers add - the customer-
# trust layer - is no difference and is kept as read); when they differ the definition is written under the roll marker (the
# job's tags, image, location, environment and other layers kept as read), read back, and the job is run: the SQL admin group
# converge first (as the migrate step), then grants only when only the principal list changed (it may run beside a pipeline
# run), else the full setup only while no pipeline run is active. A pending marker keeps the run until an execution Succeeds
# (at most 6 starts / 48 h). Never while an execution of it runs; never on doubt (an identity not readable = nothing written).
# As the updater identity - the job write the update already makes; no new right. Modelled on the support query's step 5.
function Get-EpsDbInitEnvMap {
    # PURE. The 'eps' container's env of a job (a body or as ARM read it) -> name -> value (a secretRef reads as '@<ref>')
    param($Job)
    $m = [ordered]@{}
    $c = @(@($Job.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0]
    foreach ($e in @($c.env | Where-Object { $_ })) { $m["$($e.name)"] = $(if ("$($e.secretRef)") { "@$($e.secretRef)" } else { "$($e.value)" }) }
    $m
}

function Compare-EpsDbInitDefinition {
    <# PURE. The database setup job as read (-Job) against the body the running code builds (-Want) -> the parts that differ:
       'env:<NAME>' per input the running code builds that is missing or different on the job, and 'identity' when an identity
       the body names is not on the job (ids without case). 2.1.125 correctness review: ONLY what the running code builds is
       compared - an env value, secret, volume or identity another layer adds (the customer-trust layer's SSL_CERT_DIR /
       NODE_EXTRA_CA_CERTS, a converge's input) is no difference, so the converge never strips it. Empty = the running code's.
       2.1.125 fix round 2 (security I): the product's own inputs (EPS_*) are compared BOTH ways - an EPS_* input the running code
       no longer builds is a difference too (and the write removes it); only names outside the prefix are kept as read. #>
    param($Job, [Parameter(Mandatory)]$Want)
    $diff = [System.Collections.Generic.List[string]]::new()
    $a = Get-EpsDbInitEnvMap -Job $Job; $w = Get-EpsDbInitEnvMap -Job $Want
    foreach ($k in @($w.Keys | Sort-Object -Unique)) { if (-not $a.Contains($k) -or "$($a[$k])" -cne "$($w[$k])") { $diff.Add("env:$k") } }
    foreach ($k in @($a.Keys | Where-Object { "$_" -clike 'EPS_*' -and -not $w.Contains("$_") } | Sort-Object -Unique)) { $diff.Add("env:$k") }
    $ids = { param($j) $u = $j.identity.userAssignedIdentities; @(if ($u -is [System.Collections.IDictionary]) { $u.Keys } elseif ($u) { $u.PSObject.Properties.Name }) | ForEach-Object { "$_".ToLowerInvariant() } }
    $have = @(& $ids $Job)
    if (@(& $ids $Want | Where-Object { $have -notcontains $_ }).Count) { $diff.Add('identity') }
    @($diff)
}

function Merge-EpsDbInitKeptLayer {
    <# PURE. 2.1.125 correctness review: the converge's body keeps what OTHER layers put on the job as read - the 'eps' container's
       env values the running code does not build (the customer-trust layer's, appended after the body's own), its volumeMounts,
       the template's volumes, the configuration's secrets (a Key Vault reference: no value travels) and every identity the job
       has beside the body's. -Body is changed in place and returned. #>
    param([Parameter(Mandatory)]$Body, $Existing)
    if (-not $Existing) { return $Body }
    $get = { param($o, $k) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$k] } else { $o.$k } }
    $exProps = & $get $Existing 'properties'
    $exTpl = & $get $exProps 'template'; $exCfg = & $get $exProps 'configuration'
    $exC = @(@(& $get $exTpl 'containers') | Where-Object { $_ -and "$(& $get $_ 'name')" -eq 'eps' })[0]
    $bC = @(@($Body.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0]
    if ($bC -and $exC) {
        $own = @(@($bC.env) | ForEach-Object { "$($_.name)" })
        # (fix round 2, security I: an EPS_* name the running code no longer builds is NOT kept - only the other layers' names)
        $extra = @(@(& $get $exC 'env') | Where-Object { $_ -and $own -notcontains "$(& $get $_ 'name')" -and "$(& $get $_ 'name')" -cnotlike 'EPS_*' })
        if ($extra.Count) { $bC.env = @(@($bC.env) + $extra) }
        $vm = & $get $exC 'volumeMounts'; if (@($vm).Count -and $null -ne $vm) { $bC.volumeMounts = @($vm) }
    }
    $vol = & $get $exTpl 'volumes'; if (@($vol).Count -and $null -ne $vol) { $Body.properties.template.volumes = @($vol) }
    $sec = & $get $exCfg 'secrets'; if (@($sec).Count -and $null -ne $sec) { $Body.properties.configuration.secrets = @($sec) }
    $exU = & $get (& $get $Existing 'identity') 'userAssignedIdentities'
    if ($exU -and $Body.identity -and $Body.identity.userAssignedIdentities) {
        $bu = $Body.identity.userAssignedIdentities; $bKeys = @($bu.Keys | ForEach-Object { "$_".ToLowerInvariant() })
        foreach ($k in @(if ($exU -is [System.Collections.IDictionary]) { $exU.Keys } else { $exU.PSObject.Properties.Name })) { if ($bKeys -notcontains "$k".ToLowerInvariant()) { $bu["$k"] = @{} } }
    }
    $Body
}

# 2.1.125 correctness review (BLOCKER 10, HIGH 11 / 12) and security review (MEDIUM 8, LOW 9a): what the converge keeps between runs
$script:EpsDbInitDefMark = @{ Pending = 'update.dbinit-def-pending'; Failed = 'update.dbinit-def-converge'; MaxTries = 6; MaxHours = 48; MaxReadBackFails = 3
    # fix round 3 (item 9): the full setup starts only with this much of the update hold left (its wait, 30 min, + the setup job, 30 min)
    HoldNeedMinutes = 60 }
# only the principal list and the web user changed = the grants-only run (DBINIT-GRANTS-ONLY, framework §8.18: roles, grants and
# users - may run beside a pipeline run); any other input = the full setup, only while no pipeline run is active
$script:EpsDbInitGrantsOnlyInputs = @('env:EPS_DBINIT_PRINCIPALS', 'env:EPS_DBINIT_WEB_USER', 'env:EPS_DBINIT_IMAGE_REPORT')   # 2.1.159: + the update identity's user (a role, a grant and a user: nothing else)

function Get-EpsDbInitDefHash {
    # PURE. The difference as one short hash: the parts and the values the running code wants for them
    param([string[]]$Diff, $Want)
    $w = Get-EpsDbInitEnvMap -Job $Want
    $t = (@($Diff | Sort-Object) | ForEach-Object { "$_=$(if ($_ -like 'env:*') { $w[$_.Substring(4)] })" }) -join "`n"
    ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($t)))).Substring(0, 16).ToLowerInvariant()
}

function Get-EpsDbInitDefStartPlan {
    <# PURE. What the converge may start: -Diff = the parts written (or pending), -Running = the work jobs that run now ($null = not
       known). -> @{ Start; Steps ('grants' | 'all'); Reason }. Grants only beside a pipeline run; the full setup only when none
       runs (the migrate step's precondition: the update waits for the running work first) - on doubt never. #>
    param([string[]]$Diff = @(), [AllowNull()][string[]]$Running)
    $grants = @($Diff).Count -and -not @($Diff | Where-Object { $script:EpsDbInitGrantsOnlyInputs -notcontains $_ }).Count
    if ($grants) { return @{ Start = $true; Steps = 'grants'; Reason = 'only the principal list changed: the grants-only run (roles, grants and users; it may run beside a pipeline run)' } }
    if ($null -eq $Running) { return @{ Start = $false; Steps = 'all'; Reason = 'the running work could not be read - the full setup is not started on that doubt' } }
    if (@($Running).Count) { return @{ Start = $false; Steps = 'all'; Reason = "a pipeline run is active ($(@($Running) -join ', ')) - the full setup starts only between runs" } }
    @{ Start = $true; Steps = 'all'; Reason = 'no pipeline run is active: the full setup' }
}

function Invoke-EpsDbInitDefinitionConverge {
    <#
      See the block above. Never throws: @{ State (ok | converged | busy | waiting | error); Lines; Changed }.
      2.1.125 reviews: the compare and the write keep the customer-trust layer (and any other layer) as read; the write happens under
      the roll marker (Set-EpsIuUpdaterPhase rolling -> idle, as the roll) with the job's image read again just before it; three
      identical failed read-backs stop the writes (warned once, eps.Setting 'update.dbinit-def-converge'); the start follows the
      migrate step's order - the SQL admin group converge (G2-G4) first, then the job: grants only when only the principal list
      changed, else the full setup only while no pipeline run is active; a pending marker (eps.Setting 'update.dbinit-def-pending')
      is set with the write and cleared only by a Succeeded execution - the next runs start the job again (at most 6 tries / 48 h,
      then one warning).
      2.1.125 fix round 2 (A): the FULL setup takes the migrate step's own hold and probe - Set-EpsUpdateHold -On on this update
      run's row (-RunId), Wait-EpsUpdateQuiet with New-EpsUpdateQuietProbe (eps.Run AND the executions without a run row), the
      hold lifted in finally; a hold that cannot be set, or a wait that ends with work still running = not started (pending).
      Seams: -StartDbInit { param($ctx, $steps) } (default: Invoke-EpsDbInitJob -UseExisting -Steps), -SetHold { param($on) } ->
      $true when set / lifted (default: Set-EpsUpdateHold on -RunId), -WaitQuiet { } -> Wait-EpsUpdateQuiet's answer (default:
      Wait-EpsUpdateQuiet -Probe (New-EpsUpdateQuietProbe)), -SqlAdmin { } -> Invoke-EpsSqlAdminGroupConverge's answer,
      -GetMark { param($name) } / -SetMark { param($name, $value) } (default: eps.Setting with -ConnectionString; none = off).
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update',
          [string]$SolutionRoot = (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), [string]$ConnectionString = '', [AllowNull()][object]$RunId = $null, [scriptblock]$StartDbInit, [scriptblock]$SetHold, [scriptblock]$WaitQuiet, [scriptblock]$HoldMinutesLeft, [scriptblock]$SqlAdmin,
          [scriptblock]$GetMark, [scriptblock]$SetMark, [scriptblock]$Log = { param($l, $m) }, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($script:EpsDbInitDefConvergeOff) { return @{ State = 'ok'; Changed = @(); Lines = @() } }   # the update-flow suites' seam (its own asserts: Test-EpsDbInitConverge in Test-EpsUpdateApply)
    $lines = [System.Collections.Generic.List[string]]::new()
    $M = $script:EpsDbInitDefMark
    if (-not $GetMark) { $GetMark = if ($ConnectionString) { { param($nm) "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $nm } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim() }.GetNewClosure() } else { { param($nm) '' } } }
    if (-not $SetMark) {
        $SetMark = if ($ConnectionString) { { param($nm, $v)
            if ("$v") { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $nm; v = "$v" } -Query "MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');") }
            else { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $nm } -Query 'DELETE FROM eps.Setting WHERE Name = @n') } }.GetNewClosure() } else { { param($nm, $v) } } }
    # A: the migrate step's hold (Set-EpsUpdateHold on this update run's row) and its wait (Wait-EpsUpdateQuiet + New-EpsUpdateQuietProbe)
    if (-not $SetHold) { $SetHold = if ($ConnectionString -and "$RunId" -match '^[0-9a-fA-F-]{36}$' -and (Get-Command Set-EpsUpdateHold -ErrorAction SilentlyContinue)) { $hc = $ConnectionString; $hr = [guid]"$RunId"; { param($on) [bool](Set-EpsUpdateHold -ConnectionString $hc -RunId $hr -On:$on) }.GetNewClosure() } else { { param($on) $false } } }
    # fix round 3 (item 9): the minutes the update hold has left - it expires $script:EpsUpdateHold.ExpireMinutes after the update
    # run's StartedAtUtc (Get-EpsUpdateHoldSql, counted the same way); $null = not known (no start on that doubt)
    if (-not $HoldMinutesLeft) { $HoldMinutesLeft = if ($ConnectionString -and "$RunId" -match '^[0-9a-fA-F-]{36}$') { $lc = $ConnectionString; $lr = [guid]"$RunId"; $le = [int]$(if ($script:EpsUpdateHold -and $script:EpsUpdateHold.ExpireMinutes) { $script:EpsUpdateHold.ExpireMinutes } else { 120 }); { $m = Invoke-EpsSql -ConnectionString $lc -Scalar -Parameters @{ r = $lr } -Query "SELECT DATEDIFF(MINUTE, StartedAtUtc, SYSUTCDATETIME()) FROM eps.Run WHERE RunId = @r AND Job = N'Update'"; if ($null -eq $m -or $m -is [DBNull]) { $null } else { $le - [int]$m } }.GetNewClosure() } else { { 120 } } }
    if (-not $WaitQuiet) { $WaitQuiet = if ($ConnectionString -and (Get-Command Wait-EpsUpdateQuiet -ErrorAction SilentlyContinue) -and (Get-Command New-EpsUpdateQuietProbe -ErrorAction SilentlyContinue)) { $wc = $ConnectionString; $wl = $Log; { Wait-EpsUpdateQuiet -Probe (New-EpsUpdateQuietProbe -ConnectionString $wc -Log $wl) -Log $wl }.GetNewClosure() } else { { @{ Go = $false; Running = @('the running work could not be read') } } } }
    if (-not $SqlAdmin) { $SqlAdmin = { Invoke-EpsSqlAdminGroupConverge -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }.GetNewClosure() }
    $mark = { param($nm) try { "$(& $GetMark $nm)".Trim() } catch { '' } }
    $setMk = { param($nm, $v) try { & $SetMark $nm $v; $true } catch { $lines.Add("WARNING database setup job: the marker $nm could not be written ($((("$($_.Exception.Message)") -split "`n")[0]))"); $false } }
    $iuPath = ''; $holdOn = $false
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $n = $f.Names; $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"; $jp = "$rg/providers/Microsoft.App/jobs/$($n.DbInitJob)"
        $dbj = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
        if (-not $dbj) { return @{ State = 'ok'; Changed = @(); Lines = @("database setup job: $($n.DbInitJob) is not there - the install makes it; nothing to compare") } }
        # the identities the body names must all be read - a body built on a missing one would write a placeholder
        foreach ($k in 'EngineIdentity', 'WebIdentity', 'DbInitIdentity') { if (-not $f.Identities[$k] -or -not "$($f.Identities[$k].ClientId)" -or -not "$($f.Identities[$k].Id)") { return @{ State = 'error'; Changed = @(); Lines = @("WARNING database setup job: $($n[$k]) could not be read - its definition is not compared (nothing written); the next run tries again") } } }
        $image = "$(@(@($dbj.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
        if (-not $image) { return @{ State = 'error'; Changed = @(); Lines = @("WARNING database setup job: $($n.DbInitJob)'s image could not be read - nothing written") } }
        $ctx = @{ TenantId = $TenantId; SubscriptionId = $SubscriptionId; Location = "$($dbj.location)"; Names = $n; Identities = $f.Identities; SolutionRoot = $SolutionRoot; PollSeconds = 15 }
        $want = Get-EpsDbInitJobBody -Ctx $ctx -Image $image -GrantList (Get-EpsGrantList -SolutionRoot $SolutionRoot)
        $diff = @(Compare-EpsDbInitDefinition -Job $dbj -Want $want.Body)
        $pend = & $mark $M.Pending
        if (-not $diff.Count -and -not $pend) {
            if (& $mark $M.Failed) { [void](& $setMk $M.Failed '') }
            return @{ State = 'ok'; Changed = @(); Lines = @("database setup job: $($n.DbInitJob)'s definition is this version's - nothing to do") }
        }
        # never beside a running execution (the same rule as the setup's own busy check: not ended and started within the stale bound)
        $ex = try { @(@(Get-EpsArmAll -Path "$jp/executions" -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1) | Where-Object { $_ }) } catch { $null }
        if ($null -eq $ex) { return @{ State = 'error'; Changed = $diff; Lines = @("WARNING database setup job: its executions could not be read - nothing is written or started on that doubt; the next run tries again") } }
        $stale = if ($script:EpsDbInitStaleRunHours) { [int]$script:EpsDbInitStaleRunHours } else { 6 }
        $toUtc = { param($s) $d = [datetime]::MinValue; if ([datetime]::TryParse("$s", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $d } else { $null } }
        $run = @($ex | Where-Object {
            if ("$($_.properties.status)" -in 'Succeeded', 'Failed', 'Stopped', 'Degraded') { return $false }
            $sd = & $toUtc $_.properties.startTime
            if (-not $sd) { return ("$($_.properties.status)" -ne 'Unknown') }
            ($NowUtc.ToUniversalTime() - $sd).TotalHours -lt $stale })
        if ($run.Count) { return @{ State = 'busy'; Changed = $diff; Lines = @("database setup job: an execution runs ($($run[0].name)) - $(if ($diff.Count) { "its definition ($($diff -join ', ')) is written" } else { 'the pending run starts' }) at the next run") } }
        # the pending marker: '<hash>|<parts>|<set at>|<tries>|<gave up>' - cleared by a Succeeded execution that started after it was set
        $pp = if ($pend) { $pend -split '\|' } else { @() }
        $pSet = if ($pp.Count -ge 3) { & $toUtc $pp[2] } else { $null }
        if ($pend -and $pSet -and @($ex | Where-Object { "$($_.properties.status)" -eq 'Succeeded' -and ($sx = & $toUtc $_.properties.startTime) -and $sx -ge $pSet.AddMinutes(-1) }).Count) {
            [void](& $setMk $M.Pending ''); $lines.Add("database setup job: the run on the new definition succeeded - nothing pending"); $pend = ''; $pp = @()
            if (-not $diff.Count) { return @{ State = 'ok'; Changed = @(); Lines = @($lines) } }
        }
        if ($diff.Count) {
            $hash = Get-EpsDbInitDefHash -Diff $diff -Want $want.Body
            # 9(a): the same difference failed its read-back three times = no more writes (warned once); a new difference starts again
            $fp = (& $mark $M.Failed) -split '\|'
            if ($fp.Count -ge 2 -and $fp[0] -ceq $hash -and [int]"0$($fp[1])" -ge $M.MaxReadBackFails) {
                if ($fp.Count -lt 3 -or $fp[2] -ne 'warned') { [void](& $setMk $M.Failed "$hash|$($fp[1])|warned"); return @{ State = 'error'; Changed = $diff; Lines = @("WARNING database setup job: its definition ($($diff -join ', ')) did not read back $($M.MaxReadBackFails) times - it is no longer written; Invardia support looks at the job") } }
                return @{ State = 'error'; Changed = $diff; Lines = @("database setup job: its definition ($($diff -join ', ')) is not written again (it did not read back $($M.MaxReadBackFails) times; said once)") }
            }
            # the write: the running code's body, with the job's own location, environment, workload profile and image as read, every
            # tag it has (Merge-EpsKeptJobBody) and every other layer as read (Merge-EpsDbInitKeptLayer: the customer-trust layer)
            $body = $want.Body
            if ("$($dbj.properties.environmentId)") { $body.properties.environmentId = "$($dbj.properties.environmentId)" }
            if ("$($dbj.properties.workloadProfileName)") { $body.properties.workloadProfileName = "$($dbj.properties.workloadProfileName)" }
            $body = Merge-EpsKeptJobBody -Body $body -Existing $dbj
            $body = Merge-EpsDbInitKeptLayer -Body $body -Existing $dbj
            # 8: under the roll marker (the shared image-update job never swaps while it says rolling), the image read AGAIN just
            # before the PUT - one the shared job moved meanwhile is never put back (skipped, said; the next run compares again)
            if (Get-Command Set-EpsIuUpdaterPhase -ErrorAction SilentlyContinue) {
                $iuPath = "$rg/providers/Microsoft.App/jobs/$($f.SelfName)"
                $iuPh = Set-EpsIuUpdaterPhase -JobPath $iuPath -Phase 'rolling'; if ($iuPh.Line) { $lines.Add($iuPh.Line) }
                # fix round 2 (E): a marker that did not take = no write (the shared job could swap meanwhile); the next run tries again
                if (-not $iuPh.Ok) { return @{ State = 'busy'; Changed = $diff; Lines = @(@($lines) + "database setup job: the roll marker could not be set - its definition ($($diff -join ', ')) is not written now; the next run tries again") } }
            }
            $now = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
            $nowImg = "$(@(@($now.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
            if ($nowImg -ne $image) { return @{ State = 'busy'; Changed = $diff; Lines = @(@($lines) + "database setup job: its image moved while this run read it ($(("$image" -replace '^.*/', '')) -> $(("$nowImg" -replace '^.*/', ''))) - nothing written; the next run compares again") } }
            # fix round 2 (H): a PUT that throws counts under the same strike counter as a read-back that fails (3 strikes stop)
            $strike = { $c0 = if ($fp.Count -ge 2 -and $fp[0] -ceq $hash) { [int]"0$($fp[1])" + 1 } else { 1 }; [void](& $setMk $M.Failed "$hash|$c0"); $c0 }
            try { [void](Invoke-EpsArm -Method PUT -Path $jp -ApiVersion $script:EpsApi.acajob -Body $body -TimeoutRetry 1) }
            catch { $cnt = & $strike; return @{ State = 'error'; Changed = $diff; Lines = @(@($lines) + "WARNING database setup job: its definition ($($diff -join ', ')) could not be written ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again ($cnt of $($M.MaxReadBackFails))") } }
            $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
            $left = if ($back) { @(Compare-EpsDbInitDefinition -Job $back -Want $want.Body) } else { @('the job') }
            $bImg = "$(@(@($back.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -eq 'eps' })[0].image)"
            # the marker goes back to idle once the write is read back (the job's own run below moves no image)
            if ($iuPath) { $iuPh2 = Set-EpsIuUpdaterPhase -JobPath $iuPath -Phase 'idle'; if ($iuPh2.Line) { $lines.Add($iuPh2.Line) }; $iuPath = '' }
            if ($left.Count -or $bImg -ne $image) {
                $cnt = & $strike
                return @{ State = 'error'; Changed = $diff; Lines = @(@($lines) + "WARNING database setup job: its definition ($($diff -join ', ')) was written but does not read back$(if ($left.Count) { " ($($left -join ', '))" })$(if ($bImg -ne $image) { " (image $($bImg -replace '^.*/', ''))" }) - the job is not run; the next run tries again ($cnt of $($M.MaxReadBackFails))") }
            }
            if (& $mark $M.Failed) { [void](& $setMk $M.Failed '') }
            $lines.Add("database setup job: $($n.DbInitJob)'s definition put on this version's ($($diff -join ', ')) - read back, the other layers on it kept")
            # 12: pending until a dbinit execution Succeeds (the parts of an earlier pending run stay with it)
            $parts = @(@($diff) + @(if ($pp.Count -ge 2) { $pp[1] -split ',' | Where-Object { $_ } }) | Sort-Object -Unique)
            $pend = "$hash|$($parts -join ',')|$($NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))|0|"
            if (& $setMk $M.Pending $pend) {
                # 16(b): the marker read back - a write that did not take is said (the run below still goes)
                if ((& $mark $M.Pending) -cne $pend) { $lines.Add("WARNING database setup job: the pending marker does not read back - a failed run below is not retried by itself") }
            }
            $pp = $pend -split '\|'
        }
        # the start (12: also a pending run of an earlier cycle), bounded: at most MaxTries starts or MaxHours after the write
        $parts = @(if ($pp.Count -ge 2) { $pp[1] -split ',' | Where-Object { $_ } } else { $diff })
        $tries = if ($pp.Count -ge 4) { [int]"0$($pp[3])" } else { 0 }
        $pSet = if ($pp.Count -ge 3) { & $toUtc $pp[2] } else { $NowUtc }
        if ($pend -and ($tries -ge $M.MaxTries -or ($pSet -and ($NowUtc.ToUniversalTime() - $pSet).TotalHours -ge $M.MaxHours))) {
            if ($pp.Count -lt 5 -or $pp[4] -ne 'gaveup') { [void](& $setMk $M.Pending "$($pp[0])|$($pp[1])|$($pp[2])|$tries|gaveup"); $lines.Add("WARNING database setup job: the run on the new definition ($($parts -join ', ')) did not succeed after $tries start(s) in $([int](($NowUtc.ToUniversalTime() - $pSet).TotalHours)) h - it is no longer started by itself; Invardia support looks at the job") }
            return @{ State = 'error'; Changed = $diff; Lines = @($lines) }
        }
        # grants only = beside pipeline runs (framework §8.18); the full setup = the migrate step's hold + wait (A), lifted in finally
        $plan = Get-EpsDbInitDefStartPlan -Diff $parts -Running @()
        if ($plan.Steps -eq 'all') {
            # fix round 3 (items 5 / 8): at most ONE full-setup wait per update cycle - a wait that ended with work still running in
            # this cycle (step 5, the support query) is not repeated by step 17
            if ("$RunId" -and "$script:EpsDbInitFullWaitedRun" -eq "$RunId") { $lines.Add('database setup job: not started now - this update run already waited for running work once; the next run tries again'); return @{ State = 'waiting'; Changed = $diff; Lines = @($lines) } }
            # fix round 3 (item 9): enough update-hold time left for the wait and the setup, else pending
            $holdLeft = $null; try { $holdLeft = & $HoldMinutesLeft } catch { $holdLeft = $null }
            if ($null -eq $holdLeft -or [int]$holdLeft -lt [int]$M.HoldNeedMinutes) { $lines.Add("database setup job: not started now - the update hold has $(if ($null -eq $holdLeft) { 'an unknown time' } else { "$holdLeft min" }) left (at least $($M.HoldNeedMinutes) min needed for the wait and the setup); the next run tries again"); return @{ State = 'waiting'; Changed = $diff; Lines = @($lines) } }
            $held = $false; try { $held = [bool](& $SetHold $true) } catch { $held = $false }
            if (-not $held) { $lines.Add('database setup job: not started now - the update hold could not be set (the full setup runs only while no new job starts); the next run tries again'); return @{ State = 'waiting'; Changed = $diff; Lines = @($lines) } }
            $holdOn = $true
            # fix round 4 (item 3): the one wait of this update run is counted the moment it returns, whatever its answer
            $q = try { & $WaitQuiet } catch { @{ Go = $false; Running = @("the running work could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))") } }
            if ("$RunId") { $script:EpsDbInitFullWaitedRun = "$RunId" }
            if (-not $q.Go) { $lines.Add("database setup job: not started now - a pipeline run is active ($(@($q.Running) -join ', ')); the full setup starts only between runs; the next run tries again"); return @{ State = 'waiting'; Changed = $diff; Lines = @($lines) } }
            $plan.Reason = 'the update hold set and no pipeline run active: the full setup'
        }
        # 11: the migrate step's order (EPS-UpdateApply.ps1, step 'migrate'): the SQL admin group converge (framework §4.5 G2-G4)
        # BEFORE the job starts; refused, or a membership drift (G5a) = the job is NOT started
        $cv = try { & $SqlAdmin } catch { $lines.Add("WARNING database setup job: not started - the SQL admin group could not be converged ($((("$($_.Exception.Message)") -split "`n")[0])); the next run tries again"); return @{ State = 'waiting'; Changed = $diff; Lines = @($lines) } }
        foreach ($l in @($cv.Lines)) { $lines.Add("SQL admin group: $l") }
        if ($cv -and $cv.Drift) { $lines.Add('WARNING database setup job: not started - the database setup identity is no longer in the SQL admin group - Invardia support puts it back with the Support app'); return @{ State = 'waiting'; Changed = $diff; Lines = @($lines) } }
        if ($pend) { [void](& $setMk $M.Pending "$($pp[0])|$($pp[1])|$($pp[2])|$($tries + 1)|") }
        $r = try { if ($StartDbInit) { & $StartDbInit $ctx $plan.Steps } else { Invoke-EpsDbInitJob -Ctx $ctx -UseExisting -Steps $plan.Steps -Log $Log } } catch {
            $lines.Add("WARNING database setup job: the run on the new definition did not succeed ($((("$($_.Exception.Message)") -split "`n")[0])) - start $($tries + 1) of $($M.MaxTries); the next run starts it again"); return @{ State = 'error'; Changed = $diff; Lines = @($lines) } }
        if ($pend) { [void](& $setMk $M.Pending '') }
        $lines.Add("database setup job: run on the new definition ($($plan.Reason))$(if ($r -and "$($r.Execution)") { " ($($r.Execution))" }) - every principal read back")
        @{ State = 'converged'; Changed = $diff; Lines = @($lines) }
    } catch {
        @{ State = 'error'; Changed = @(); Lines = @(@($lines) + "WARNING database setup job: its definition could not be converged ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
    } finally {
        if ($iuPath) { $iuPh2 = Set-EpsIuUpdaterPhase -JobPath $iuPath -Phase 'idle'; if (-not $iuPh2.Ok) { & $Log 'Warning' $iuPh2.Line } }
        if ($holdOn) { $lifted = $false; try { $lifted = [bool](& $SetHold $false) } catch { $lifted = $false }; & $Log $(if ($lifted) { 'Info' } else { 'Warning' }) "update hold: $(if ($lifted) { 'lifted (the database setup job''s run is done)' } else { 'could not be lifted - it expires by itself' })" }
    }
}

# ---- 2.1.120 (owner decision d9d532f5 "A) Queue start - the existing wake pattern"; framework RIGHTS-1 point 7b) ----------
# The update job reads its OWN queue eps-update as its own identity id-eps-updater (Storage Queue Data Message Processor +
# Reader on that one queue); the engine keeps only Message Sender there. The per-install swap is Invardia's (task 23ce95c6):
# the updater's two granted + read back, THEN the engine's two removed. This converge keeps "update now" working in BOTH states:
# the queue scale rule counts as id-eps-updater only once it holds both rights there (read from Azure's own answer), else as
# the engine identity while that still holds its Reader. The updater gives the two rights itself ONLY where it holds
# roleAssignments/write (it never does by default - Contributor) - otherwise it names the one-time grant and changes nothing else.
function Get-EpsUpdateQueueScalePatch {
    <# PURE. The update job (as ARM read it) + the identity its queue scale rule should count as (-IdentityId, a user-assigned
       identity's resource id) -> @{ Configuration (a copy without secrets, every azure-queue rule's identity set); From; To } or
       $null when the job is not queue-started, has no queue rule, or every queue rule already counts as -IdentityId. #>
    param($Job, [Parameter(Mandatory)][string]$IdentityId)
    $c0 = $Job.properties.configuration
    if (-not $c0 -or "$($c0.triggerType)" -ne 'Event' -or -not $c0.eventTriggerConfig -or -not $c0.eventTriggerConfig.scale) { return $null }
    $rules0 = @(@($c0.eventTriggerConfig.scale.rules) | Where-Object { $_ -and "$($_.type)" -eq 'azure-queue' })
    if (-not $rules0.Count) { return $null }
    $from = "$($rules0[0].identity)"
    if (-not @($rules0 | Where-Object { -not [string]::Equals("$($_.identity)", $IdentityId, [StringComparison]::OrdinalIgnoreCase) }).Count) { return $null }
    $c = $c0 | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    $c.Remove('secrets')
    foreach ($r in @($c.eventTriggerConfig.scale.rules)) { if ($r -and "$($r.type)" -eq 'azure-queue') { $r.identity = $IdentityId } }
    @{ Configuration = $c; From = $from; To = $IdentityId }
}

function Get-EpsUpdateQueueReaderPlan {
    <# PURE. Who should count / read the update job's queue. -Held = "<principalId>|<role definition guid>" (lower case) of the
       role assignments at and above the queue; -UpdaterPrincipal / -EnginePrincipal; -UpdaterOnJob = id-eps-updater is one of
       the update job's identities. -> @{ Missing = @(@{ Role; Principal; Who }) (the updater's rights not held); Reader =
       updater | engine | none; Text }. The updater counts only when it holds BOTH rights and is on the job. #>
    param([string[]]$Held = @(), [Parameter(Mandatory)][string]$UpdaterPrincipal, [string]$EnginePrincipal = '', [bool]$UpdaterOnJob = $true)
    $has = { param($p, $role) $Held -contains "$p|$($script:EpsRole[$role])".ToLowerInvariant() }
    $want = @(Get-EpsJobQueueGrants -Job 'Update' -Principals @{ UpdaterIdentity = $UpdaterPrincipal } | Where-Object { $_.Who -eq 'UpdaterIdentity' })
    $miss = @($want | Where-Object { -not (& $has $_.Principal $_.Role) })
    $engReads = [bool]$EnginePrincipal -and (& $has $EnginePrincipal 'QueueReader') -and (& $has $EnginePrincipal 'QueueProcessor')
    $reader = if (-not $miss.Count -and $UpdaterOnJob) { 'updater' } elseif ($engReads) { 'engine' } else { 'none' }
    $text = switch ($reader) {
        'updater' { 'the update identity holds Message Processor + Reader on its queue - the queue is read and counted as the update identity' }
        'engine'  { "the update identity does not hold $(if ($miss.Count) { ($miss | ForEach-Object { $script:EpsJobsConvergeRoles[$_.Role] }) -join ' + ' } else { 'its rights' }) on its queue yet$(if (-not $UpdaterOnJob) { ' (and is not on the update job)' }) - the queue is read and counted as the engine identity until Invardia's grant step" }
        default   { 'neither the update identity nor the engine identity holds the read rights on the update job''s queue' }
    }
    @{ Missing = $miss; Reader = $reader; Text = $text }
}

function ConvertTo-EpsUpdateQueueReadFact {
    <# PURE (2.1.120, reviewer D M). The converge's answer -> what the update run stores as eps.UplinkState 'update.queueRead':
       { state: converged (the update identity reads and counts its queue) | waiting (the engine still does - the updater's
       rights not there yet) | none (neither can read it) | error (not read); reader: updater | engine | none | ''; readUtc;
       line (the run's own words, at most 300 characters) }. #>
    param($Converge, [datetime]$NowUtc = [datetime]::UtcNow)
    $rd = "$($Converge.Reader)"
    $st = if (-not $Converge -or "$($Converge.State)" -eq 'error' -and $rd -ne 'none') { 'error' } elseif ($rd -eq 'updater') { 'converged' } elseif ($rd -eq 'engine') { 'waiting' } elseif ($rd -eq 'none') { 'none' } else { 'error' }
    $ln = "$(@(@($Converge.Lines) | Where-Object { "$_" -like 'WARNING*' })[0])"; if (-not $ln) { $ln = "$(@($Converge.Lines)[-1])" }
    [ordered]@{ state = $st; reader = $(if ($rd -in 'updater', 'engine', 'none') { $rd } else { '' }); readUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); line = $(if ($ln.Length -gt 300) { $ln.Substring(0, 300) } else { $ln }) }
}

function Invoke-EpsUpdateQueueReadConverge {
    <#
      As the updater identity (the caller's token provider), on every run that installs nothing: reads the update job's queue
      role assignments (at and above the queue) and the update job; gives id-eps-updater its two rights there ONLY when the
      updater holds roleAssignments/write; then sets the queue scale rule to the identity that can read it
      (Get-EpsUpdateQueueReaderPlan: the updater once it holds both, else the engine) - one configuration PATCH (no secrets,
      no template, a running execution untouched), read back. Never throws: @{ State (ok | converged | waiting | error);
      Reader; Lines }. 'waiting' = the updater's rights are not there yet (the update keeps working as the engine).
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update', [int]$ReadBackTries = 6)
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"; $sub = "/subscriptions/$SubscriptionId"
        $updMi = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.UpdaterIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound -TimeoutRetry 1
        $engMi = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.EngineIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound -TimeoutRetry 1
        if (-not "$($updMi.properties.principalId)" -or -not "$($updMi.id)") { return @{ State = 'error'; Reader = ''; Lines = @("WARNING update queue: the update identity $($n.UpdaterIdentity) could not be read - the queue scale rule is left as it is") } }
        $q = Get-EpsJobQueueName $SelfKey
        $qp = "$rg/providers/Microsoft.Storage/storageAccounts/$($n.Storage)/queueServices/default/queues/$q"
        $raOf = { @(@(@(Get-EpsArmList -Path "$qp/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1)) | ForEach-Object { "$($_.properties.principalId)|$((("$($_.properties.roleDefinitionId)") -split '/')[-1])".ToLowerInvariant() }) }
        $jp = "$rg/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key $SelfKey)"
        $job = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
        $onJob = @(@($job.identity.userAssignedIdentities.PSObject.Properties.Name) + @(if ($job.identity.userAssignedIdentities -is [System.Collections.IDictionary]) { $job.identity.userAssignedIdentities.Keys }) | Where-Object { [string]::Equals("$_", "$($updMi.id)", [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0
        $plan = Get-EpsUpdateQueueReaderPlan -Held (& $raOf) -UpdaterPrincipal "$($updMi.properties.principalId)" -EnginePrincipal "$($engMi.properties.principalId)" -UpdaterOnJob $onJob
        if ($plan.Missing.Count) {
            $perm = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/permissions" -ApiVersion $script:EpsApi.rbac -TimeoutRetry 1))
            if (Test-EpsArmActionAllowed -Permissions $perm -Action 'Microsoft.Authorization/roleAssignments/write') {
                foreach ($w in $plan.Missing) { Add-EpsRoleAssignment -Scope $qp -RoleDefinitionId "$sub/providers/Microsoft.Authorization/roleDefinitions/$($script:EpsRole[$w.Role])" -PrincipalId $w.Principal; $lines.Add("update queue: $($script:EpsJobsConvergeRoles[$w.Role]) on $q for $($n.UpdaterIdentity) given") }
                for ($i = 0; $i -lt $ReadBackTries; $i++) { if ($i) { Start-Sleep -Seconds 5 }; $plan = Get-EpsUpdateQueueReaderPlan -Held (& $raOf) -UpdaterPrincipal "$($updMi.properties.principalId)" -EnginePrincipal "$($engMi.properties.principalId)" -UpdaterOnJob $onJob; if (-not $plan.Missing.Count) { break } }
            } else {
                $lines.Add("update queue: $($n.UpdaterIdentity) waits for a one-time grant on $q`: $(@($plan.Missing | ForEach-Object { $script:EpsJobsConvergeRoles[$_.Role] }) -join ' + ') (Invardia's grant step; the update job reads its queue as the engine identity until then)")
            }
        }
        $target = switch ($plan.Reader) { 'updater' { "$($updMi.id)" } 'engine' { "$($engMi.id)" } default { '' } }
        if (-not $target) { return @{ State = 'error'; Reader = 'none'; Lines = @(@($lines) + "WARNING update queue: $($plan.Text) - the queue scale rule is left as it is; Invardia support grants $($n.UpdaterIdentity) Message Processor + Reader on $q") } }
        $p = Get-EpsUpdateQueueScalePatch -Job $job -IdentityId $target
        if (-not $p) {
            $lines.Add("update queue: $($plan.Text); the scale rule already counts as the $($plan.Reader) identity")
            return @{ State = $(if ($plan.Reader -eq 'updater') { 'ok' } else { 'waiting' }); Reader = $plan.Reader; Lines = @($lines) }
        }
        [void](Invoke-EpsArm -Method PATCH -Path $jp -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ configuration = $p.Configuration } } -TimeoutRetry 1)
        $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
        if (Get-EpsUpdateQueueScalePatch -Job $back -IdentityId $target) { return @{ State = 'error'; Reader = $plan.Reader; Lines = @(@($lines) + "WARNING update queue: the scale rule was set to the $($plan.Reader) identity but does not read back - the next run tries again") } }
        [void](Set-EpsTriggerMark -JobPath $jp -Value (New-EpsTriggerMarkValue))   # 2.1.146 ACA-WRITE-API-1 point 3: the next update check looks for a start
        $lines.Add("update queue: $($plan.Text); the queue scale rule now counts as the $($plan.Reader) identity - written and read back")
        @{ State = $(if ($plan.Reader -eq 'updater') { 'converged' } else { 'waiting' }); Reader = $plan.Reader; Lines = @($lines) }
    } catch {
        @{ State = 'error'; Reader = ''; Lines = @(@($lines) + "WARNING update queue: could not be checked ($((("$($_.Exception.Message)") -split "`n")[0])) - the queue scale rule is left as it is; the next run tries again") }
    }
}

# ---- SIZING-1 / LEARNED-SIZES-1 / CONVERGE-DEFAULTS (2.1.104) ------------------------------------------------------------
# The update job measures its install's sizes (SIZING-1 point 1: each job's reserved vCPU / GiB, its 7-day peak cores and
# memory, the pin; the SQL database's tier and 7-day DTU / CPU load) as the updater identity - Contributor on the install's
# resource group already covers the reads (Microsoft.Insights metrics are */read): NO new right. The facts go to
# eps.UplinkState 'sizing.facts'; the support link sends them in the shared Sizing block. Two size CHANGES are decided here,
# both raise-only, a valid invardia-sizing-override pin always wins (SIZING-1 method b):
#   * CONVERGE-DEFAULTS / LEARNED-SIZES-1: a job below the release's starting size (Get-EpsJobDefaultSize) is raised to it;
#   * SIZING-1 point 2 / method e: the auto-raise guard - a job whose 7-day memory peak reached 95 % of its reservation, or
#     whose CPU stayed at 95 % of it for 3 hours or more, goes ONE step up (+0.5 vCPU / +1 GiB, at most 4 / 8) and gets the
#     pin tag with the new size so it sticks (reported in autoRaises). SQL is NEVER changed (method e), only measured.
# A raise changes the customer's Azure cost = the owner's yes: both are applied ONLY with Platform.AutoRaiseSizes = true
# (default false); off = every decision is a plain "would raise" line and a fact, nothing written.
$script:EpsSizing = @{ Step = @{ Cpu = 0.5; MemGi = 1.0 }; MaxCpu = 4.0; MaxMemGi = 8.0; AtLimitPct = 0.95; CpuHours = 3; MetricsApi = '2023-10-01'; FactsName = 'sizing.facts'; MaxRaises = 3 }

function Get-EpsSizeCode {
    # PURE. "<vCPU>/<GiB>" as Invardia's Sizing block writes a size (SIZING_SIZE), e.g. "2/4", "0.25/0.5"
    param([double]$Cpu, [double]$MemGi)
    $ci = [Globalization.CultureInfo]::InvariantCulture
    "$([math]::Round($Cpu, 3).ToString($ci))/$([math]::Round($MemGi, 3).ToString($ci))"
}

function Get-EpsJobSizePlan {
    <#
      PURE. One job's size decision. -Reserved @{ cpu; memory } as the job has it ($null = not read: never written over),
      -Default the release's starting size, -PinValue the invardia-sizing-override tag, -PeakCpu / -PeakMemGi the 7-day
      peaks, -CpuHoursAtLimit the hours the CPU stayed at 95 % or more. -> @{ Action (none | raise-default | auto-raise |
      pinned | bad-pin | unread); From; To (@{ cpu; memory }); Reason (oom-restart | cpu-sustained | other | ''); Pinned; Text }
    #>
    param([Parameter(Mandatory)][string]$Name, $Reserved, [Parameter(Mandatory)]$Default, [string]$PinValue = '', $PeakCpu = $null, $PeakMemGi = $null, [int]$CpuHoursAtLimit = 0, [bool]$OomSeen = $false)
    $pin = Get-EpsSizingOverride -Value $PinValue
    $rc = 0.0; $rm = $null
    if ($Reserved) { [void][double]::TryParse("$($Reserved.cpu)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$rc); $rm = ConvertTo-EpsGiB $Reserved.memory }
    if (-not $Reserved -or $rc -le 0 -or $null -eq $rm) { return @{ Action = 'unread'; Pinned = [bool]$pin.Valid; Reason = ''; Text = "$Name`: its size could not be read - never written over" } }
    $from = Get-EpsSizeCode -Cpu $rc -MemGi $rm
    if ($pin.Valid) { return @{ Action = 'pinned'; Pinned = $true; From = $from; Reason = ''; Text = "$Name`: pinned at $from (invardia-sizing-override) - the updater never changes it" } }
    $badPin = $pin.Set -and -not $pin.Valid
    $dc = [double]$Default.cpu; $dm = ConvertTo-EpsGiB $Default.memory
    # auto-raise guard first (a measured need), then the starting size
    $oom = $OomSeen -or ($null -ne $PeakMemGi -and [double]$PeakMemGi -ge $script:EpsSizing.AtLimitPct * $rm)
    $cpuHot = $CpuHoursAtLimit -ge $script:EpsSizing.CpuHours
    if (($oom -or $cpuHot) -and ($rc -lt $script:EpsSizing.MaxCpu -or $rm -lt $script:EpsSizing.MaxMemGi)) {
        $nc = [math]::Min($script:EpsSizing.MaxCpu, [math]::Max($rc + $script:EpsSizing.Step.Cpu, $dc)); $nm = [math]::Min($script:EpsSizing.MaxMemGi, [math]::Max($rm + $script:EpsSizing.Step.MemGi, $dm))
        $why = if ($OomSeen) { 'oom-restart' } elseif ($cpuHot) { 'cpu-sustained' } else { 'other' }
        return @{ Action = 'auto-raise'; Pinned = $false; BadPin = $badPin; From = $from; To = [ordered]@{ cpu = $nc; memory = "$($nm.ToString([Globalization.CultureInfo]::InvariantCulture))Gi" }; ToCode = (Get-EpsSizeCode -Cpu $nc -MemGi $nm); Reason = $why
            Text = "$Name`: $(if ($oom) { "memory peak $([math]::Round([double]$PeakMemGi, 2)) GiB of $rm" } else { "CPU at its reservation for $CpuHoursAtLimit h" }) in 7 days - one step up $from -> $(Get-EpsSizeCode -Cpu $nc -MemGi $nm)" }
    }
    if ($rc -lt $dc -or $rm -lt $dm) {
        $nc = [math]::Max($rc, $dc); $nm = [math]::Max($rm, $dm)
        return @{ Action = 'raise-default'; Pinned = $false; BadPin = $badPin; From = $from; To = [ordered]@{ cpu = $nc; memory = "$($nm.ToString([Globalization.CultureInfo]::InvariantCulture))Gi" }; ToCode = (Get-EpsSizeCode -Cpu $nc -MemGi $nm); Reason = ''
            Text = "$Name`: $from is below this release's starting size $(Get-EpsSizeCode -Cpu $dc -MemGi $dm) - raised to $(Get-EpsSizeCode -Cpu $nc -MemGi $nm)$(if ($badPin) { ' (its invardia-sizing-override is malformed: ignored)' })" }
    }
    @{ Action = 'none'; Pinned = $false; BadPin = $badPin; From = $from; Reason = ''; Text = "$Name`: $from - at or above its starting size$(if ($badPin) { '; its invardia-sizing-override is malformed and ignored' })" }
}

function Get-EpsMetricSeries {
    <# READ ONLY. One Microsoft.Insights metric of -ResourceId over the last 7 days, hourly, -Aggregation (Maximum | Average)
       -> the numbers (empty when not readable: the caller leaves the peak out, never fails). #>
    param([Parameter(Mandatory)][string]$ResourceId, [Parameter(Mandatory)][string]$Metric, [string]$Aggregation = 'Maximum', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $ci = [Globalization.CultureInfo]::InvariantCulture
        $span = "$($NowUtc.AddDays(-7).ToString('yyyy-MM-ddTHH:mm:ssZ', $ci))/$($NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', $ci))"
        $r = Invoke-EpsArm -Path "$ResourceId/providers/Microsoft.Insights/metrics?metricnames=$Metric&timespan=$span&interval=PT1H&aggregation=$Aggregation" -ApiVersion $script:EpsSizing.MetricsApi -TimeoutRetry 1
        $key = $Aggregation.ToLowerInvariant()
        @(@($r.value)[0].timeseries | ForEach-Object { @($_.data) } | ForEach-Object { $_.$key } | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
    } catch { @() }
}

function Get-EpsJobSizingItem {
    <# The Sizing item of one job as ARM read it (+ its 7-day metrics): @{ Item (the shared block's item); Plan } #>
    param([Parameter(Mandatory)]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Metrics)
    if (-not $Metrics) { $Metrics = { param($id, $m, $a) Get-EpsMetricSeries -ResourceId $id -Metric $m -Aggregation $a -NowUtc $NowUtc } }
    $c = @($Job.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0]
    $tags = $Job.tags; $pinv = if ($tags) { "$($tags.'invardia-sizing-override')" } else { '' }
    $cores = @(& $Metrics "$($Job.id)" 'UsageNanoCores' 'Maximum' | ForEach-Object { $_ / 1e9 })
    $mem = @(& $Metrics "$($Job.id)" 'WorkingSetBytes' 'Maximum' | ForEach-Object { $_ / 1GB })
    $rc = 0.0; if ($c) { [void][double]::TryParse("$($c.resources.cpu)", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$rc) }
    $peakC = if ($cores.Count) { ($cores | Measure-Object -Maximum).Maximum } else { $null }
    $peakM = if ($mem.Count) { ($mem | Measure-Object -Maximum).Maximum } else { $null }
    $hot = if ($rc -gt 0) { @($cores | Where-Object { $_ -ge $script:EpsSizing.AtLimitPct * $rc }).Count } else { 0 }
    $jobKey = "$($tags.job)"; if (-not $jobKey) { $jobKey = "$($Job.name)" }   # (not $job: PowerShell names are case-insensitive)
    $plan = Get-EpsJobSizePlan -Name "$($Job.name)" -Reserved $(if ($c) { $c.resources }) -Default (Get-EpsJobDefaultSize -Job $jobKey) -PinValue $pinv -PeakCpu $peakC -PeakMemGi $peakM -CpuHoursAtLimit $hot
    $it = [ordered]@{ name = "$($Job.name)"; kind = 'job' }
    $rm = if ($c) { ConvertTo-EpsGiB $c.resources.memory }
    if ($rc -gt 0 -and $rc -le 64) { $it.reservedCpu = [math]::Round($rc, 3) }
    if ($null -ne $rm -and $rm -gt 0 -and $rm -le 512) { $it.reservedMemGi = [math]::Round($rm, 3) }
    if ($it.Contains('reservedCpu') -and $it.Contains('reservedMemGi')) { $it.sku = Get-EpsSizeCode -Cpu $rc -MemGi $rm }
    if ($null -ne $peakC -and $peakC -le 64) { $it.peakCpu7d = [math]::Round($peakC, 3) }
    if ($null -ne $peakM -and $peakM -le 512) { $it.peakMemGi7d = [math]::Round($peakM, 3) }
    $it.overridePinned = [bool]$plan.Pinned
    @{ Item = $it; Plan = $plan }
}

function Get-EpsSqlSizingItem {
    <# READ ONLY. SIZING-1 point 1 for SQL: the tier (sku) and its 7-day load - DTU tiers dtuAvgPct7d / dtuP95Pct7d / dtuMaxPct7d,
       vCore tiers cpuAvgPct7d / cpuMaxPct7d; the pin tag reported as overridePinned. SQL is never changed here. $null = not read. #>
    param([Parameter(Mandatory)][string]$DatabaseId, [scriptblock]$Metrics, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Metrics) { $Metrics = { param($id, $m, $a) Get-EpsMetricSeries -ResourceId $id -Metric $m -Aggregation $a -NowUtc $NowUtc } }
    try { $db = Invoke-EpsArm -Path $DatabaseId -ApiVersion $script:EpsApi.sql -AllowNotFound -TimeoutRetry 1 } catch { return $null }
    if (-not $db) { return $null }
    $name = "$($db.name)"; if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$') { return $null }
    $it = [ordered]@{ name = $name; kind = 'sql' }
    $sku = "$($db.sku.name)"; if ($sku -match '^[A-Za-z][A-Za-z0-9_]{0,19}$') { $it.sku = $sku }
    $vcore = "$($db.sku.tier)" -match '^(GeneralPurpose|BusinessCritical|Hyperscale)$'
    $avg = @(& $Metrics $DatabaseId $(if ($vcore) { 'cpu_percent' } else { 'dtu_consumption_percent' }) 'Average')
    $max = @(& $Metrics $DatabaseId $(if ($vcore) { 'cpu_percent' } else { 'dtu_consumption_percent' }) 'Maximum')
    # 100.0 / 0.0, not 100 / 0: with an [int] first argument PowerShell picks Min(int, int) and 37.5 became 38 (2.1.104 gate)
    $pct = { param($v) [math]::Round([math]::Min(100.0, [math]::Max(0.0, [double]$v)), 2) }
    if ($avg.Count) {
        $a = ($avg | Measure-Object -Average).Average
        if ($vcore) { $it.cpuAvgPct7d = & $pct $a } else { $it.dtuAvgPct7d = & $pct $a; $s = @($avg | Sort-Object); $it.dtuP95Pct7d = & $pct $s[[int][math]::Min($s.Count - 1, [math]::Ceiling(0.95 * $s.Count) - 1)] }
    }
    if ($max.Count) { $m = ($max | Measure-Object -Maximum).Maximum; if ($vcore) { $it.cpuMaxPct7d = & $pct $m } else { $it.dtuMaxPct7d = & $pct $m } }
    $it.overridePinned = [bool]"$($db.tags.'invardia-sql-tier-pin')".Trim()
    $it
}

function Invoke-EpsJobSizeConverge {
    <#
      The update job's sizing step (as the updater identity, every run that installs nothing). Reads every job of the product
      and the SQL database, measures, decides per job (Get-EpsJobSizePlan) and - ONLY with -Apply (Platform.AutoRaiseSizes =
      true, the owner's yes on the cost) - raises: one PATCH of the job's template container resources (+ the pin tag on an
      auto-raise, so the size sticks), read back. Never throws. -> @{ Items (the shared Sizing block's items); Raises; Lines }
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [bool]$Apply = $false, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Metrics, [hashtable]$PriorRaises = @{})
    $lines = [System.Collections.Generic.List[string]]::new(); $items = [System.Collections.Generic.List[object]]::new(); $raises = [System.Collections.Generic.List[object]]::new()
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey 'caj-eps-update'
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        foreach ($j in @($f.Jobs | Sort-Object { "$($_.name)" })) {
            if ($items.Count -ge 19) { break }   # Invardia's 20 items, one kept for SQL
            $ji = Get-EpsJobSizingItem -Job $j -NowUtc $NowUtc -Metrics $Metrics
            $p = $ji.Plan; $it = $ji.Item
            $prior = @($PriorRaises["$($j.name)"] | Where-Object { $_ })
            if ($p.Action -in 'raise-default', 'auto-raise') {
                if (-not $Apply) { $lines.Add("sizing: would raise $($p.Text) - NOT applied: Platform.AutoRaiseSizes is off (a size raise changes the Azure cost; the owner decides)") }
                else {
                    $jp = "$rg/providers/Microsoft.App/jobs/$($j.name)"
                    $full = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
                    $tpl = $full.properties.template
                    foreach ($c in @($tpl.containers)) { if ("$($c.name)" -eq 'eps') { $c.resources = [ordered]@{ cpu = [double]$p.To.cpu; memory = "$($p.To.memory)" } } }
                    $body = @{ properties = @{ template = $tpl } }
                    if ($p.Action -eq 'auto-raise') {
                        $tg = [ordered]@{}; foreach ($k in @($full.tags.PSObject.Properties.Name)) { $tg[$k] = "$($full.tags.$k)" }
                        $tg[$script:EpsSizingOverrideTag] = "Cpu:$(([double]$p.To.cpu).ToString([Globalization.CultureInfo]::InvariantCulture))+Memory:$("$($p.To.memory)")"
                        $body.tags = $tg
                    }
                    [void](Invoke-EpsArm -Method PATCH -Path $jp -ApiVersion $script:EpsApi.acajob -Body $body -TimeoutRetry 1)
                    $back = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
                    $bc = @($back.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0]
                    $ok = $bc -and [double]$bc.resources.cpu -eq [double]$p.To.cpu -and (ConvertTo-EpsGiB $bc.resources.memory) -eq (ConvertTo-EpsGiB $p.To.memory)
                    $lines.Add($(if ($ok) { "sizing: $($p.Text) - applied and read back" } else { "WARNING sizing: $($p.Text) - written, but it reads back $(if ($bc) { "$($bc.resources.cpu) / $($bc.resources.memory)" } else { 'nothing' }) - the next run tries again" }))
                    if ($ok) {
                        $it.reservedCpu = [math]::Round([double]$p.To.cpu, 3); $it.reservedMemGi = [math]::Round((ConvertTo-EpsGiB $p.To.memory), 3); $it.sku = $p.ToCode
                        if ($p.Action -eq 'auto-raise') { $it.overridePinned = $true; $raises.Add([ordered]@{ name = "$($j.name)"; atUtc = $NowUtc.ToString('o'); from = $p.From; to = $p.ToCode; reason = $p.Reason }); $prior = @($prior) + [ordered]@{ atUtc = $NowUtc.ToString('o'); from = $p.From; to = $p.ToCode; reason = $p.Reason } }
                    }
                }
            } elseif ($p.Action -ne 'none') { $lines.Add("sizing: $($p.Text)") }
            if ($prior.Count) { $it.autoRaises = @($prior | Select-Object -Last $script:EpsSizing.MaxRaises) }
            $items.Add($it)
        }
        $sqlId = "$rg/providers/Microsoft.Sql/servers/$($f.Names.SqlServer)/databases/$($f.Names.Database)"
        $si = Get-EpsSqlSizingItem -DatabaseId $sqlId -Metrics $Metrics -NowUtc $NowUtc
        if ($si) { $items.Add($si); $lines.Add("sizing: SQL $($si.name) $($si.sku)$(if ($si.Contains('dtuMaxPct7d')) { ", 7-day DTU max $($si.dtuMaxPct7d) %" }) - measured only (SQL is never raised by the updater)") }
        if (-not $lines.Count) { $lines.Add("sizing: $($items.Count) item(s) measured - every job at or above its starting size") }
    } catch { $lines.Add("WARNING sizing: not measured ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
    @{ Items = @($items); Raises = @($raises); Lines = @($lines) }
}

# ---- WEBAPP-ONDEMAND-1 v3 point 9 / HEARTBEAT-FIELDS v9 (2.1.130): the web app's idle proof ------------------------------
# Once a day the update job reads its OWN web app's ARM metric Replicas (PT1H, Minimum) over the 24 whole hours before the
# read and counts the hours whose minimum was 0 (Sizing.webAppIdleHours24h). As the updater identity: Contributor on the
# install's resource group covers Microsoft.Insights/metrics/read - the same metric read SIZING-1 makes on the jobs and the
# database (Get-EpsMetricSeries) - NO new right. The reading goes to eps.UplinkState 'sizing.webAppIdle' as
# { state ok | failed | skipped; idleHours; readUtc; reason }; the heartbeat repeats an 'ok' reading while it is under 26 h
# old (Get-EpsUplinkIdleHours). No reading is taken in the 24 h after the install or a change of Platform.WebAppAlwaysOn,
# and a failed read is stored as failed (the repeat stops: never a 0 for a read that failed).
$script:EpsWebAppIdle = @{ StateName = 'sizing.webAppIdle'; EveryHours = 23; RetryHours = 1; Metric = 'Replicas'; WebApp = 'ca-eps-web' }

function ConvertTo-EpsWebAppIdleHours {
    <# PURE. -Data: the metric answer's hourly points ({ timeStamp; minimum }) and the window -FromUtc..-ToUtc (24 whole
       hours). -> the number of hours in the window whose minimum is 0 (0..24), or $null when not one hour in the window has
       a value (nothing measured: left out, never 0). An hour without a value is not counted as idle - never guessed. #>
    param([object[]]$Data = @(), [Parameter(Mandatory)][datetime]$FromUtc, [Parameter(Mandatory)][datetime]$ToUtc)
    $ci = [Globalization.CultureInfo]::InvariantCulture
    $seen = @{}; $idle = @{}
    foreach ($d in @($Data)) {
        if (-not $d -or $null -eq $d.minimum) { continue }
        $ts = [datetime]::MinValue
        if (-not [datetime]::TryParse("$($d.timeStamp)", $ci, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$ts)) { continue }
        if ($ts -lt $FromUtc -or $ts -ge $ToUtc) { continue }
        $v = 0.0; if (-not [double]::TryParse("$($d.minimum)", [Globalization.NumberStyles]::Float, $ci, [ref]$v)) { continue }
        $k = $ts.ToString('yyyyMMddHH', $ci)
        $seen[$k] = $true
        if ($v -le 0) { $idle[$k] = $true }
    }
    if (-not $seen.Count) { return $null }
    [math]::Min(24, $idle.Count)
}

function Get-EpsWebAppIdlePlan {
    <# PURE. Whether this update run takes the daily idle reading. -Stored: the stored reading (eps.UplinkState
       'sizing.webAppIdle' as text); -SettingChangedUtc: Platform.WebAppAlwaysOn's last save ($null = never saved: the
       default); -InstallUtc: when the install began (its first audit event). -> @{ Read (bool); Skip (a reason: store a
       'skipped' state now); Text }. Daily: an 'ok' reading under 23 h old and taken after the last change is kept; a failed or
       skipped one is tried again after 1 h. Within 24 h after the install or a change nothing is read (Skip). #>
    param([AllowEmptyString()][AllowNull()][string]$Stored, $SettingChangedUtc = $null, $InstallUtc = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $ci = [Globalization.CultureInfo]::InvariantCulture
    $st = $null; try { if ("$Stored".Trim()) { $st = "$Stored" | ConvertFrom-Json } } catch { $st = $null }
    $at = [datetime]::MinValue; $hasAt = $st -and [datetime]::TryParse("$($st.readUtc)", $ci, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at)
    $chg = if ($SettingChangedUtc -is [datetime]) { [datetime]::SpecifyKind($SettingChangedUtc, 'Utc') } else { $null }
    $ins = if ($InstallUtc -is [datetime]) { [datetime]::SpecifyKind($InstallUtc, 'Utc') } else { $null }
    if ($hasAt) {
        $age = ($NowUtc - $at).TotalHours
        $afterChange = -not $chg -or $at -ge $chg
        if ("$($st.state)" -eq 'ok' -and $afterChange -and $age -ge 0 -and $age -lt $script:EpsWebAppIdle.EveryHours) { return @{ Read = $false; Skip = ''; Text = '' } }
        if ("$($st.state)" -ne 'ok' -and $afterChange -and $age -ge 0 -and $age -lt $script:EpsWebAppIdle.RetryHours) { return @{ Read = $false; Skip = ''; Text = '' } }
    }
    if ($ins -and ($NowUtc - $ins).TotalHours -lt 24) { return @{ Read = $false; Skip = 'install'; Text = "web app idle hours: not read - the install began $($ins.ToString('yyyy-MM-dd HH:mm', $ci))Z, under 24 h ago (the first reading comes 24 h after it)" } }
    if ($chg -and ($NowUtc - $chg).TotalHours -lt 24) { return @{ Read = $false; Skip = 'setting-changed'; Text = "web app idle hours: not read - Platform.WebAppAlwaysOn was changed $($chg.ToString('yyyy-MM-dd HH:mm', $ci))Z, under 24 h ago (the first reading comes 24 h after the change)" } }
    @{ Read = $true; Skip = ''; Text = '' }
}

function Get-EpsWebAppIdleReading {
    <# READ ONLY (the updater identity, -Arm injectable for the tests). The 24 whole hours before -NowUtc of the web app's
       metric Replicas, PT1H Minimum -> @{ State ok | failed; IdleHours; ReadUtc; Reason }. Never throws. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$WebApp = $script:EpsWebAppIdle.WebApp, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Arm)
    $ci = [Globalization.CultureInfo]::InvariantCulture
    $to = [datetime]::new($NowUtc.Year, $NowUtc.Month, $NowUtc.Day, $NowUtc.Hour, 0, 0, [DateTimeKind]::Utc); $from = $to.AddHours(-24)
    $readUtc = $NowUtc.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $ci)
    if (-not $Arm) { $Arm = { param($p) Invoke-EpsArm -Path $p -ApiVersion $script:EpsSizing.MetricsApi -TimeoutRetry 1 } }
    try {
        $span = "$($from.ToString('yyyy-MM-ddTHH:mm:ssZ', $ci))/$($to.ToString('yyyy-MM-ddTHH:mm:ssZ', $ci))"
        $r = & $Arm "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$WebApp/providers/Microsoft.Insights/metrics?metricnames=$($script:EpsWebAppIdle.Metric)&timespan=$span&interval=PT1H&aggregation=Minimum"
        $pts = @(@(@($r.value)[0].timeseries) | Where-Object { $_ } | ForEach-Object { @($_.data) })
        $n = ConvertTo-EpsWebAppIdleHours -Data $pts -FromUtc $from -ToUtc $to
        if ($null -eq $n) { return @{ State = 'failed'; IdleHours = $null; ReadUtc = $readUtc; Reason = 'the metric Replicas had no value in the 24 hours' } }
        @{ State = 'ok'; IdleHours = [int]$n; ReadUtc = $readUtc; Reason = "$n of the 24 hours $($from.ToString('yyyy-MM-dd HH:mm', $ci))Z-$($to.ToString('HH:mm', $ci))Z with no replica" }
    } catch { @{ State = 'failed'; IdleHours = $null; ReadUtc = $readUtc; Reason = "the metric could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function ConvertTo-EpsWebAppIdleState {
    # PURE. The stored reading (eps.UplinkState 'sizing.webAppIdle'): ok carries idleHours; failed / skipped never do
    param([Parameter(Mandatory)][ValidateSet('ok', 'failed', 'skipped')][string]$State, $IdleHours = $null, [Parameter(Mandatory)][string]$ReadUtc, [string]$Reason = '')
    $o = [ordered]@{ state = $State }
    if ($State -eq 'ok' -and $null -ne $IdleHours -and [int]$IdleHours -ge 0 -and [int]$IdleHours -le 24) { $o.idleHours = [int]$IdleHours }
    elseif ($State -eq 'ok') { $o.state = 'failed' }
    $o.readUtc = $ReadUtc
    $o.reason = $(if ($Reason.Length -gt 300) { $Reason.Substring(0, 300) } else { $Reason })
    $o | ConvertTo-Json -Compress
}

# ---- WEBAPP-ONDEMAND-1 + WEBAPP-ALWAYSON-APPLY-1 (framework §12.4e, owner 2026-11-29 / 2026-12-04): the customer's setting
# Platform.WebAppAlwaysOn (default false = on demand) is APPLIED by the update job - its own identity id-eps-updater
# (Contributor on the install's resource group, a right it already holds) - to ca-eps-web: min replicas 1 (24x7) or 0 (on
# demand) and the tag invardia-webapp-alwayson = true | false, then read back. The updater only READS the setting, never
# writes it; the web identity holds no Azure right and never changes its own app (the web process only serves pages and
# queues requests - see internal/webapp-ondemand-proof.md).
$script:EpsWebAppAlwaysOnTagName = 'invardia-webapp-alwayson'

function Get-EpsWebAppAlwaysOnPatch {
    <#
      PURE. -App: ca-eps-web as ARM read it; -AlwaysOn: the setting. $null when the app already matches (on demand: min
      replicas 0; 24x7: at least 1 - a higher number someone set is kept) AND carries the tag with the setting's value. Else
      @{ Template (the read template with scale.minReplicas set - $null when only the tag is off); Tags (every tag kept, the
      one set); From; To; Text }. A template change makes one new revision; a tag-only change does not.
    #>
    param([Parameter(Mandatory)]$App, [Parameter(Mandatory)][bool]$AlwaysOn)
    $tagName = $script:EpsWebAppAlwaysOnTagName
    $sc = $App.properties.template.scale
    $from = 0; if ($sc -and $null -ne $sc.minReplicas -and "$($sc.minReplicas)" -match '^\d{1,3}$') { $from = [int]$sc.minReplicas }
    $minOk = if ($AlwaysOn) { $from -ge 1 } else { $from -eq 0 }
    $want = if ($AlwaysOn) { 'true' } else { 'false' }
    $tags = [ordered]@{}
    $et = $App.tags
    if ($et) { foreach ($p in @(if ($et -is [System.Collections.IDictionary]) { $et.Keys } else { $et.PSObject.Properties.Name })) { $tags["$p"] = "$(if ($et -is [System.Collections.IDictionary]) { $et[$p] } else { $et.$p })" } }
    $tagFrom = if ($tags.Contains($tagName)) { "$($tags[$tagName])" } else { '' }
    if ($minOk -and $tagFrom -ceq $want) { return $null }
    $tags[$tagName] = $want
    $to = if ($minOk) { $from } elseif ($AlwaysOn) { 1 } else { 0 }
    $tpl = $null
    if (-not $minOk) {
        $tpl = $App.properties.template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
        if (-not $tpl.scale) { $tpl.scale = @{} }
        $tpl.scale.minReplicas = $to
        if ([int]"0$($tpl.scale.maxReplicas)" -lt [math]::Max(1, $to)) { $tpl.scale.maxReplicas = [math]::Max(1, $to) }
    }
    $mode = if ($AlwaysOn) { '24x7' } else { 'on demand' }
    @{ Template = $tpl; Tags = $tags; From = $from; To = $to; Text = "web app $mode (Platform.WebAppAlwaysOn = $want): $(if ($minOk) { "min replicas $from as set" } else { "min replicas $from -> $to" }), tag $tagName $(if ($tagFrom) { "'$tagFrom'" } else { 'none' }) -> '$want'" }
}

function Set-EpsWebProbeValues {
    <#
      PURE. 2.1.107 PROBE-TOLERANCE (the owner hit it on internal 2026-12-08: a 3 s probe timeout x 3 misses restarted the web
      app while the Home page's calls ran - ProbeFailure, "The app is restarting"). A copy of ca-eps-web's -Template with the
      'eps' container's Liveness and Readiness probes on the values of Get-EpsWebProbes (EPS-InstallWeb.ps1 - the ONE source
      the install uses too): start delay, period, timeout, misses and the path '/healthz'. Each probe keeps its port and scheme;
      a missing one is added at the other's port. Any other probe type and every other container stay as they are.
      ROLLBACK-SAFE (Invardia 2026-12-08): the path and port are those of every earlier version, so an image rolled back to any
      older version still answers the probes; only the timing changes. A web app already patched to timeout 10 / 6 misses by
      hand (internal 2026-12-08 09:00Z, start delay 3) gets only its start delay 3 -> 5.
      @{ Template; Changed; Text } - Changed $false when the probes already match (or the values are not loaded here).
    #>
    param([Parameter(Mandatory)]$Template)
    $t = $Template | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
    if (-not (Get-Command Get-EpsWebProbes -ErrorAction SilentlyContinue)) { return @{ Template = $t; Changed = $false; Text = '' } }
    $keys = 'initialDelaySeconds', 'periodSeconds', 'timeoutSeconds', 'failureThreshold'
    $changed = $false; $text = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($t.containers)) {
        if (-not $c -or "$($c.name)" -ne 'eps') { continue }
        $probes = [System.Collections.Generic.List[object]]::new(); foreach ($x in @($c.probes)) { if ($x) { $probes.Add($x) } }
        $port0 = @($probes | Where-Object { $_.httpGet -and $_.httpGet.port } | ForEach-Object { [int]$_.httpGet.port })[0]
        foreach ($w in @(Get-EpsWebProbes -Port $(if ($port0) { $port0 } else { 8080 }))) {
            $cur = @($probes | Where-Object { "$($_.type)" -eq "$($w.type)" })[0]
            if (-not $cur) {
                $probes.Add(($w | ConvertTo-Json -Depth 5 | ConvertFrom-Json -Depth 5 -AsHashtable)); $changed = $true
                $text.Add("$($w.type) probe added (timeout $($w.timeoutSeconds) s, $($w.failureThreshold) misses)"); continue
            }
            $diff = @($keys | Where-Object { "$($cur[$_])" -ne "$($w[$_])" })
            $pathFrom = if ($cur.httpGet) { "$($cur.httpGet.path)" } else { '' }
            $pathOff = $cur.httpGet -and $pathFrom -cne "$($w.httpGet.path)"
            if ($diff.Count -or $pathOff) {
                $parts = @($diff | ForEach-Object { "$_ $(if ("$($cur[$_])") { $cur[$_] } else { 'none' }) -> $($w[$_])" }) + @(if ($pathOff) { "path $pathFrom -> $($w.httpGet.path)" })
                $text.Add("$($w.type) probe $($parts -join ', ')")
                foreach ($k in $diff) { $cur[$k] = $w[$k] }
                if ($pathOff) { $cur.httpGet.path = "$($w.httpGet.path)" }
                $changed = $true
            }
        }
        $c.probes = @($probes)
    }
    @{ Template = $t; Changed = $changed; Text = ($text -join '; ') }
}

function Start-EpsSupportSweepJob {
    <#
      SECURITY-BASELINE-1 (Invardia 2026-12-04, framework "the support sweep belongs in the updater"): the sweep of the Support
      app's just-in-time database admin runs through ONE audited procedure (eps.SupportJitSweep) - from the engine's tick, the
      heartbeat, the web app and the support job caj-eps-support (every 5 minutes). The update job's run STARTS that job once more (a right the updater holds on its
      resource group - it starts jobs already), so a support job whose schedule stopped still sweeps at least on every
      update run. An install without the support job (no SQL setup job) = nothing to start. Never throws: @{ State
      (started | none | error); Lines }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$JobName = 'caj-eps-support')
    try {
        $jp = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName"
        $job = Invoke-EpsArm -Path $jp -ApiVersion $script:EpsApi.acajob -AllowNotFound -TimeoutRetry 1
        if (-not $job) { return @{ State = 'none'; Lines = @("support access sweep: this install has no $JobName - nothing to start") } }
        $x = Invoke-EpsArm -Method POST -Path "$jp/start" -ApiVersion $script:EpsApi.acajob -Body @{} -WaitSeconds 60
        @{ State = 'started'; Lines = @("support access sweep: $JobName started ($(if ($x.name) { $x.name } else { 'execution' })) - it revokes every expired just-in-time grant as the audited support identity") }
    } catch {
        @{ State = 'error'; Lines = @("WARNING support access sweep: $JobName not started ($((("$($_.Exception.Message)") -split "`n")[0])) - its own 5-minute schedule still sweeps") }
    }
}

# 2.1.107 review (Invardia): a probe write that does not read back as written is NOT written again on the next run (each
# template PATCH is a new revision = a web app restart). The update job keeps ONE marker, eps.UplinkState 'web.probes.mismatch'
# = { want (the wanted values, Get-EpsWebProbeWantKey); atUtc } - written and read by EPS-Updater.ps1 (this file has no SQL);
# while it names the SAME wanted values (and is less than a day old) the probes are skipped with a WARNING line; new wanted
# values (a later version) or a marker a day old write again; probes that match clear it.
$script:EpsWebProbeMarkName = 'web.probes.mismatch'
function Get-EpsWebProbeWantKey {
    <# PURE. The wanted probe values as one text (type, path, start delay / period / timeout / misses); '' when not loaded. #>
    if (-not (Get-Command Get-EpsWebProbes -ErrorAction SilentlyContinue)) { return '' }
    @(Get-EpsWebProbes | ForEach-Object { "$($_.type) $($_.httpGet.path) $($_.initialDelaySeconds)/$($_.periodSeconds)/$($_.timeoutSeconds)/$($_.failureThreshold)" }) -join '; '
}
$script:EpsWebProbeMarkHours = 24   # 2.1.107 review: the marker holds at most a day - a passing ARM error never freezes the probes
function Test-EpsWebProbeHeld {
    <# PURE. -Marker: the stored 'web.probes.mismatch' value ('' / $null = none). @{ Held = it names the SAME -Want and is
       younger than EpsWebProbeMarkHours (so a write is retried at most once a day); Since } #>
    param([AllowNull()][AllowEmptyString()][string]$Marker, [AllowEmptyString()][string]$Want, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Marker".Trim() -or -not $Want) { return @{ Held = $false; Since = '' } }
    $m = try { $Marker | ConvertFrom-Json -ErrorAction Stop } catch { $null }
    if (-not $m -or "$($m.want)" -cne $Want) { return @{ Held = $false; Since = '' } }
    # the date as stored (ISO, UTC) - ConvertFrom-Json would turn it into a local-format date
    $since = [regex]::Match($Marker, '"atUtc"\s*:\s*"([^"]*)"').Groups[1].Value
    $at = [datetime]::MinValue
    if (-not [datetime]::TryParse($since, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$at)) { return @{ Held = $false; Since = $since } }
    if (($NowUtc.ToUniversalTime() - $at).TotalHours -ge $script:EpsWebProbeMarkHours) { return @{ Held = $false; Since = $since } }
    @{ Held = $true; Since = $since }
}

function Invoke-EpsWebAppAlwaysOnConverge {
    <#
      WEBAPP-ALWAYSON-APPLY-1: the update job applies -AlwaysOn (Platform.WebAppAlwaysOn as stored; the caller reads it) to
      ca-eps-web as the updater identity (the caller's token provider): one read, one PATCH (only when it differs), one read
      back of min replicas + the tag. Never changes the setting. Never throws: @{ State (ok | converged | error | none);
      AlwaysOn; MinReplicas; Lines; ProbeMark }. 2.1.107: also the probes (Set-EpsWebProbeValues); -ProbeMismatch = the stored
      'web.probes.mismatch' marker; ProbeMark = what the caller stores there: $null = leave it, '' = clear it, JSON = store it.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][bool]$AlwaysOn,
          # review H B7 (WEBAPP-ONDEMAND-1 pts 2 + 5, as ScheduleIT's Resolve-SitWebAppAlwaysOn): the setting is MISSING - the web
          # app's own invardia-webapp-alwayson tag decides (a recorded 24x7 choice is never turned off); no tag = -AlwaysOn
          [switch]$SettingMissing, [AllowNull()][AllowEmptyString()][string]$ProbeMismatch, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$($n.WebApp)"
        $app = Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.aca -AllowNotFound -TimeoutRetry 1
        if (-not $app) { return @{ State = 'none'; AlwaysOn = $AlwaysOn; MinReplicas = $null; Lines = @('web app 24x7 / on demand: this install has no web app - nothing to apply') } }
        if ($SettingMissing) {
            $tg = "$(if ($app.tags -is [System.Collections.IDictionary]) { $app.tags[$script:EpsWebAppAlwaysOnTagName] } elseif ($app.tags) { $app.tags.$($script:EpsWebAppAlwaysOnTagName) })".Trim().ToLowerInvariant()
            if ($tg -in 'true', 'false') { $AlwaysOn = ($tg -eq 'true') }
        }
        $p = Get-EpsWebAppAlwaysOnPatch -App $app -AlwaysOn $AlwaysOn
        $minNow = if ($null -ne $app.properties.template.scale.minReplicas) { [int]$app.properties.template.scale.minReplicas } else { 0 }
        # 2.1.107 PROBE-TOLERANCE: the 'eps' container's probes go to Get-EpsWebProbes' values in the SAME template PATCH (only
        # when they differ, read back) - every update run, so an install updated by an older updater gets them on the next run
        $pv = if ($app.properties.template) { Set-EpsWebProbeValues -Template $(if ($p -and $p.Template) { $p.Template } else { $app.properties.template }) } else { $null }
        $probeDiff = [bool]($pv -and $pv.Changed)
        # 2.1.107 review: a write of the SAME wanted values that did not read back is not repeated (no restart every run)
        $want = Get-EpsWebProbeWantKey; $held = Test-EpsWebProbeHeld -Marker $ProbeMismatch -Want $want -NowUtc $NowUtc
        $probeChange = $probeDiff -and -not $held.Held
        $heldLines = @(if ($probeDiff -and $held.Held) { "WARNING web app health probes: not written again - on $($held.Since) they did not read back as written ($want); tried again once a day, or at once when this version's probe values change (each write restarts the web app)" })
        $mark = if ("$ProbeMismatch".Trim() -and -not ($probeDiff -and $held.Held)) { '' } else { $null }   # matching probes or new wanted values: the marker goes
        if (-not $p -and -not $probeChange) { return @{ State = 'ok'; AlwaysOn = $AlwaysOn; MinReplicas = $minNow; ProbeMark = $mark; Lines = @(@("web app: $(if ($AlwaysOn) { '24x7' } else { 'on demand' }) as the setting says (min replicas $minNow, tag set)$(if (-not $probeDiff) { ', health probes as this version sets them' }) - nothing to change") + $heldLines) } }
        $body = @{}
        if ($p) { $body.tags = $p.Tags }
        $tpl = if ($probeChange) { $pv.Template } elseif ($p) { $p.Template } else { $null }
        if ($tpl) { $body.properties = @{ template = $tpl } }
        [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsApi.aca -Body $body -TimeoutRetry 1)
        $back = Invoke-EpsArm -Path $path -ApiVersion $script:EpsApi.aca -TimeoutRetry 1
        $bm = if ($null -ne $back.properties.template.scale.minReplicas) { [int]$back.properties.template.scale.minReplicas } else { 0 }
        $bt = "$(if ($back.tags -is [System.Collections.IDictionary]) { $back.tags[$script:EpsWebAppAlwaysOnTagName] } elseif ($back.tags) { $back.tags.$($script:EpsWebAppAlwaysOnTagName) })"
        $ok = $(if ($AlwaysOn) { $bm -ge 1 } else { $bm -eq 0 }) -and $bt -ceq $(if ($AlwaysOn) { 'true' } else { 'false' })
        $probeOk = (-not $probeChange) -or ($back.properties.template -and -not (Set-EpsWebProbeValues -Template $back.properties.template).Changed)
        $what = @(@(if ($p) { $p.Text }) + @(if ($probeChange) { "web app health probes: $($pv.Text)" })) -join '; '
        if (-not $probeOk) { $mark = [ordered]@{ want = $want; atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress }
        if (-not $ok -or -not $probeOk) { return @{ State = 'error'; AlwaysOn = $AlwaysOn; MinReplicas = $bm; ProbeMark = $mark; Lines = @(@("WARNING $what - written, but it reads back min replicas $bm, tag '$bt'$(if (-not $probeOk) { ', probes not on this version''s values (they are not written again for a day, or until this version''s probe values change)' })$(if (-not $ok) { ' - the next run tries again' })") + $heldLines) } }
        @{ State = 'converged'; AlwaysOn = $AlwaysOn; MinReplicas = $bm; ProbeMark = $mark; Lines = @(@("$what - applied and read back") + $heldLines) }
    } catch {
        @{ State = 'error'; AlwaysOn = $AlwaysOn; MinReplicas = $null; Lines = @("WARNING web app 24x7 / on demand could not be applied ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again") }
    }
}

# ~~the foreign-code image check (the short path's check that a component was not moved to other code)~~ DROPPED 2.1.141
# (SHARED-METHOD-1 v2: the apply's image-only mode is retired)

function Get-EpsRevisionVerdict {
    <#
      PURE. SEC-PATCH-PIPELINE-1 point 6 (owner: "will an attacker see the new or old image if they try to attack?"): one
      container app as read (-App, its ARM body) and its revisions (-Revisions) -> @{ Ok; Mode; Active; LatestOnly; Latest;
      FixConfig; Deactivate; Pending; ImageOk }. 2.1.75 re-review N1: Ok = activeRevisionsMode 'Single' AND the ingress
      traffic is exactly ONE entry { latestRevision: true, weight: 100 } AND the LATEST revision (latestRevisionName) is the
      latest READY one AND it runs -Image (its container 'eps') AND it is the ONLY active revision. Pending = the latest
      revision is not ready yet (right after a swap Single mode keeps the old one active until then - the normal in-between
      state: wait, never act). Deactivate = ONLY active revisions OLDER than the latest one (by createdTime), and only when
      the latest one is ready - never the latest, never one not ready, never on a guess (a time that cannot be read = kept).
    #>
    param([Parameter(Mandatory)]$App, [object[]]$Revisions = @(), [string]$Image = '')
    $c = $App.properties.configuration
    $mode = "$($c.activeRevisionsMode)"
    $tr = @($c.ingress.traffic | Where-Object { $_ })
    $latestOnly = ($tr.Count -eq 1 -and $tr[0].latestRevision -eq $true -and [int]"0$($tr[0].weight)" -eq 100)
    $act = @($Revisions | Where-Object { $_ -and $_.properties.active -eq $true })
    $latest = "$($App.properties.latestRevisionName)"; $ready = "$($App.properties.latestReadyRevisionName)"
    $pending = [bool]($latest -and $latest -ne $ready)
    $lr = @($Revisions | Where-Object { $_ -and "$($_.name)" -eq $latest })[0]
    $lrImage = if ($lr) { "$(@($lr.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)" } else { '' }
    $imageOk = [bool]($lr -and (-not $Image -or $lrImage -eq $Image))
    $at = { param($x) $d = [datetime]::MinValue; if ([datetime]::TryParse("$($x.properties.createdTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $d } else { $null } }
    $lrAt = if ($lr) { & $at $lr } else { $null }
    $deact = if ($latest -and -not $pending -and $lrAt) { @($act | Where-Object { "$($_.name)" -ne $latest -and ($t0 = & $at $_) -and $t0 -lt $lrAt } | ForEach-Object { "$($_.name)" }) } else { @() }
    $onlyLatest = ($act.Count -eq 1 -and "$($act[0].name)" -eq $latest)
    @{ Ok = ($mode -eq 'Single' -and $latestOnly -and $latest -and -not $pending -and $imageOk -and $onlyLatest); Mode = $mode; Active = $act.Count; LatestOnly = $latestOnly
       Latest = $latest; Ready = $ready; Pending = $pending; ImageOk = $imageOk; LatestImage = $lrImage
       FixConfig = ($mode -ne 'Single' -or -not $latestOnly); Deactivate = @($deact) }
}

function Invoke-EpsRevisionConverge {
    <#
      SEC-PATCH-PIPELINE-1 point 6: the LAST step after every swap (the normal update and the image-only path) - nothing old
      may answer from the internet. For every container app of the product in the group (today ca-eps-web): read the mode,
      the traffic and the revisions (Get-EpsRevisionVerdict); an app Entra Policy Suite did not make is left (Test-EpsOwnApp); wrong = put right with the updater's existing right (PATCH
      activeRevisionsMode Single + the traffic block - the configuration as read, without secrets; POST .../revisions/<name>/
      deactivate for every other active revision) and read back again. Never throws: @{ Ok; Apps; Single; MaxActive;
      Fact (Invardia's soft Update.revisions); Lines; Reason }. A read that fails = Ok $false and NO Fact (never a guess).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [scriptblock]$Log = { param($l, $m) }, [datetime]$NowUtc = [datetime]::UtcNow,
          # 2.1.75 re-review N1: the image the swap put on the container 'eps' (the latest revision must run it); while the
          # latest revision is not ready it is waited for (-PollSeconds, at most -WaitSeconds), never deactivated
          [string]$Image = '', [int]$PollSeconds = 15, [int]$WaitSeconds = 600, [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        $apps = @(@(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/containerApps" -ApiVersion $script:EpsApi.aca) | Where-Object { $_ -and "$($_.name)" -like 'ca-eps-*' })
        # OWN-RESOURCE-1 (2.1.139): a container app that only has such a name is somebody else's - named, never changed or counted
        foreach ($x in @($apps | Where-Object { -not (Test-EpsOwnApp -App $_) })) { $lines.Add("$($x.name): not made by Entra Policy Suite (no product tag) - left as it is") }
        $apps = @($apps | Where-Object { Test-EpsOwnApp -App $_ })
        $bad = [System.Collections.Generic.List[string]]::new(); $maxAct = 0; $allSingle = $true
        foreach ($a in $apps) {
            $ap = "$rg/providers/Microsoft.App/containerApps/$($a.name)"
            $read = { param($p) $app = Invoke-EpsArm -Path $p -ApiVersion $script:EpsApi.aca -TimeoutRetry 1; @{ App = $app; V = (Get-EpsRevisionVerdict -App $app -Revisions @(Get-EpsArmAll -Path "$p/revisions" -ApiVersion $script:EpsApi.aca) -Image $Image) } }
            $r = & $read $ap
            # N1: the new revision is not ready yet - wait for it (the old one keeps answering meanwhile, as Single mode does)
            $waited = 0
            while ($r.V.Pending -and $waited -lt $WaitSeconds) { & $Sleep $PollSeconds; if (Get-Command Invoke-EpsWaitBeat -ErrorAction SilentlyContinue) { Invoke-EpsWaitBeat }; $waited += [Math]::Max(1, $PollSeconds); $r = & $read $ap }
            if ($r.V.Pending) {
                if ($r.V.Active -gt $maxAct) { $maxAct = $r.V.Active }
                $allSingle = $false; $bad.Add("$($a.name) (its new revision $($r.V.Latest) is not ready after $([int]($waited / 60)) min - nothing deactivated)"); continue
            }
            if (-not $r.V.Ok) {
                $lines.Add("$($a.name): mode $($r.V.Mode), $($r.V.Active) active revision(s), latest only $($r.V.LatestOnly) - put right")
                if ($r.V.FixConfig) {
                    $cfg = $r.App.properties.configuration | ConvertTo-Json -Depth 30 | ConvertFrom-Json -Depth 30 -AsHashtable
                    $cfg.Remove('secrets'); $cfg.activeRevisionsMode = 'Single'
                    if ($cfg.ingress) { $cfg.ingress.traffic = @(@{ latestRevision = $true; weight = 100 }) }
                    [void](Invoke-EpsArm -Method PATCH -Path $ap -ApiVersion $script:EpsApi.aca -Body @{ properties = @{ configuration = $cfg } } -TimeoutRetry 1)
                }
                foreach ($rv in @($r.V.Deactivate)) { [void](Invoke-EpsArm -Method POST -Path "$ap/revisions/$rv/deactivate" -ApiVersion $script:EpsApi.aca -Body @{} -TimeoutRetry 1); $lines.Add("$($a.name): revision $rv deactivated") }
                $r = & $read $ap
            }
            if ($r.V.Active -gt $maxAct) { $maxAct = $r.V.Active }
            if (-not $r.V.Ok) { $allSingle = $false; $bad.Add("$($a.name) (mode $($r.V.Mode), $($r.V.Active) active revision(s), latest only $($r.V.LatestOnly)$(if (-not $r.V.ImageOk) { ", its latest revision $($r.V.Latest) runs '$($r.V.LatestImage)', not $Image" }))") }
        }
        $fact = [ordered]@{ single = [bool]($allSingle); activeRevisions = [int]$maxAct; apps = [int]$apps.Count; readUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        foreach ($l in $lines) { & $Log 'Info' "revisions: $l" }
        if ($bad.Count) { return @{ Ok = $false; Apps = $apps.Count; Single = $false; MaxActive = $maxAct; Fact = $fact; Lines = @($lines); Reason = "an old revision may still answer: $($bad -join '; ') - read back after the fix" } }
        @{ Ok = $true; Apps = $apps.Count; Single = $true; MaxActive = $maxAct; Fact = $fact; Lines = @($lines); Reason = "$($apps.Count) app(s): Single, the latest revision at 100 %, one active revision" }
    } catch {
        @{ Ok = $false; Apps = 0; Single = $false; MaxActive = 0; Fact = $null; Lines = @($lines); Reason = "the revisions could not be read or put right: $((("$($_.Exception.Message)") -split "`n")[0])" }
    }
}

function Sync-EpsWebRegistrationAsOwner {
    <#
      2.1.35 (review G point 2, Invardia 2026-11-14): READ ONLY. The updater no longer writes the web app registration
      (Application.ReadWrite.OwnedBy is dropped with Microsoft's built-in sign-in): each update run READS the registration
      and says what differs from what the built-in sign-in needs - its address api://<appId>, the sign-in address
      https://<fqdn>/.auth/login/aad/callback, ID-token issuance ON (Microsoft's sign-in starts with code + id_token -
      never turned off again), access-token issuance OFF, the web identity's federated credential. The install run makes
      them. Never throws: @{ State (ok | drift | none | error); Lines }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $a = Find-EpsWebAppRegistration -Tag "eps-install-$($n.Suffix)"
        if (-not $a) { return @{ State = 'none'; Lines = @('web registration: none (this install has no web app registration)') } }
        $web = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -ApiVersion $script:EpsApi.aca -AllowNotFound
        $fqdn = "$($web.properties.configuration.ingress.fqdn)".Trim().ToLowerInvariant()
        $wi = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.WebIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound
        $fic = if ($wi) { Get-EpsFicSpec -TenantId $TenantId -PrincipalId "$($wi.properties.principalId)" }
        $todo = [System.Collections.Generic.List[string]]::new()
        if (@($a.identifierUris) -notcontains "api://$($a.appId)") { $todo.Add("address api://$($a.appId)") }
        if ($fqdn) { $ru = Get-EpsWebRedirectUris -Fqdn $fqdn -Existing @($a.web.redirectUris); if ($ru.Missing.Count) { $todo.Add("sign-in address $($ru.Missing -join ' + ')") } }
        if ($a.web.implicitGrantSettings.enableIdTokenIssuance -ne $true) { $todo.Add('ID-token issuance ON') }
        if ($a.web.implicitGrantSettings.enableAccessTokenIssuance -eq $true) { $todo.Add('access-token issuance OFF') }
        # §12.30 / §12.31 layer 1: the API for applications (the app role, the idtyp claim, v2 tokens)
        # (CLOSED, §12.35: not a to-do while the API for applications is off)
        if ($script:EpsAppApiOpen -eq $true) { foreach ($x in @((Get-EpsWebApiAuthPatch -App $a).Missing)) { $todo.Add($x) } }
        if ($fic) {
            $fics = @(Invoke-EpsGraph -Path "applications/$($a.id)/federatedIdentityCredentials" -All)
            if (-not @($fics | Where-Object { $_.issuer -eq $fic.issuer -and $_.subject -eq $fic.subject }).Count) { $todo.Add("the web identity's federated credential") }
        }
        if (-not $todo.Count) { return @{ State = 'ok'; Lines = @('web registration: read; as the built-in sign-in needs it - nothing to change (the updater no longer writes it)') } }
        @{ State = 'drift'; Lines = @("WARNING web registration: read; not yet as the built-in sign-in needs it: $($todo -join ', ') - one install run sets it (the updater no longer writes the registration)") }
    } catch {
        @{ State = 'error'; Lines = @("WARNING web registration: $((("$($_.Exception.Message)") -split "`n")[0]) - nothing else in the update depends on it; the next run reads it again") }
    }
}

# ---- §12.30 SUPPORT-FIX-API-1: the Support app's enrolment, every update -------------------------------------------------
# Layer 2 only: the update FINDS the Invardia Support app of this tenant by its InvardiaSupport tag and writes its app id to
# Security.SupportApp (the API for applications then gives it the Support role) - exactly one, else none (more than one is
# refused and said). Layer 1, the Entra app role, is the customer admin's step, ON REQUEST ONLY (owner 2026-11-16):
# Set-EpsApiAuth.ps1 -SupportApp. The update only READS it back (Application.Read.All, held already) and says it as
# information - never a to-do, never self-granted (no product identity holds AppRoleAssignment.ReadWrite.All).

function Get-EpsSupportEnrolPlan {
    <# PURE. -Tagged: the service principals carrying the tag (@{ appId; id; displayName }); -Current: Security.SupportApp
       now; -Assigned: is the tagged one assigned EPS.Api.Call ($null = not read). -> @{ Value; Changed; Level; Line } #>
    param([object[]]$Tagged = @(), [string]$Current = '', $Assigned)
    $cur = "$Current".Trim().ToLowerInvariant()
    $t = @($Tagged | Where-Object { "$($_.appId)" -match '^[0-9a-fA-F-]{36}$' } | Sort-Object { "$($_.appId)".ToLowerInvariant() } -Unique)
    if ($t.Count -gt 1) {
        return @{ Value = ''; Changed = [bool]$cur; Level = 'Warning'; Line = "WARNING support fixes: $($t.Count) applications carry the InvardiaSupport tag ($(@($t | ForEach-Object { $_.appId }) -join ', ')) - none is enrolled until exactly one does (a support step: remove the tag from the one that is not Invardia's)" }
    }
    if (-not $t.Count) { return @{ Value = ''; Changed = [bool]$cur; Level = 'Info'; Line = 'support fixes: not enabled (on request) - no application of this tenant carries the InvardiaSupport tag' } }
    $id = "$($t[0].appId)".ToLowerInvariant()
    $line = if ($Assigned -eq $true) { "support fixes: enabled - the Invardia Support app $id is enrolled and assigned $script:EpsApiAppRoleValue" }
            elseif ($Assigned -eq $false) { "support fixes: not enabled (on request) - the Invardia Support app $id is enrolled here; your administrator switches it on when you ask for it (Set-EpsApiAuth.ps1 -SupportApp)" }
            else { "support fixes: the Invardia Support app $id is enrolled; its Entra assignment could not be read this run" }
    @{ Value = $id; Changed = ($cur -ne $id); Level = 'Info'; Line = $line }
}

function Sync-EpsSupportAppEnrolment {
    <# Every update run, as the updater identity (Graph READ) + the engine's database connection. Never throws: @{ State; Lines }. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    # CLOSED (owner 2026-11-16, §12.35): no enrolment while the API for applications is off - nothing read, nothing written
    if ($script:EpsAppApiOpen -ne $true) { return @{ State = 'closed'; Lines = @('API for applications: closed in this release (support fixes and settings by code are off)') } }
    try {
        $sel = '$select=id,appId,displayName,tags'
        $tagged = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=tags/any(t:t eq 'InvardiaSupport')&$sel" -All)
        if (-not $tagged.Count) {
            foreach ($a in @(Invoke-EpsGraph -Path "applications?`$filter=tags/any(t:t eq 'InvardiaSupport')&`$select=appId" -All)) {
                $tagged += @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$($a.appId)'&$sel" -All)
            }
        }
        $assigned = $null
        if (@($tagged).Count -eq 1) {
            $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
            $web = Find-EpsWebAppRegistration -Tag "eps-install-$($n.Suffix)"
            $roleId = "$(@(@($web.appRoles) | Where-Object { "$($_.value)" -eq $script:EpsApiAppRoleValue })[0].id)"
            if ($web -and $roleId) {
                $sp = @(Invoke-EpsGraph -Path "servicePrincipals?`$filter=appId eq '$($web.appId)'&`$select=id" -All)[0]
                $assigned = [bool]@(Invoke-EpsGraph -Path "servicePrincipals/$($sp.id)/appRoleAssignedTo" -All | Where-Object { "$($_.principalId)" -eq "$($tagged[0].id)" -and "$($_.appRoleId)" -eq $roleId }).Count
            } elseif ($web) { $assigned = $false }
        }
        $cur = "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Security.SupportApp' -Default '')"
        $p = Get-EpsSupportEnrolPlan -Tagged $tagged -Current $cur -Assigned $assigned
        $lines = [System.Collections.Generic.List[string]]::new(); $lines.Add($p.Line)
        if ($p.Changed) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ v = $p.Value } -Query "MERGE eps.Setting AS d USING (SELECT N'Security.SupportApp' AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'update' WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (N'Security.SupportApp', N'Security', @v, N'update');")
            $rb = "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT Value FROM eps.Setting WHERE Name = N'Security.SupportApp'")"
            $ok = $rb -eq $p.Value
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'support.enrol' -Actor 'update' -ActorSource 'job' -Target 'Setting|Security.SupportApp' -Outcome $(if ($ok) { 'ok' } else { 'error' }) -Before @{ value = $cur } -After @{ value = $p.Value; assigned = $assigned })
            $lines.Add($(if ($ok) { "support enrolment: Security.SupportApp '$cur' -> '$($p.Value)', read back" } else { "WARNING support enrolment: written, but reads back '$rb'" }))
        }
        @{ State = $(if ($p.Level -eq 'Warning') { 'refused' } elseif ($p.Value) { 'enrolled' } else { 'none' }); Lines = @($lines) }
    } catch {
        @{ State = 'error'; Lines = @("WARNING support enrolment: $((("$($_.Exception.Message)") -split "`n")[0]) - the enrolment stays as it was; the next run reads it again") }
    }
}


function Sync-EpsSqlAuditOnCheck {
    <#
      2.1.91 SQL-AUDIT-EVERY-RUN (found at internal 2026-12-05: the converge ran only inside an update APPLY, so a fixed
      converge waited for the NEXT release - and 2.1.89's own converge was refused by Azure, empty predicate): every update
      run that installs nothing converges the SQL server's auditing exactly as the apply does (Invoke-EpsSqlAuditConverge:
      plan first, writes only what differs, retention raised only, read back; framework SECURITY-BASELINE-1). As the
      updater (no new right). Never throws: the lines it logged.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$SelfKey = 'caj-eps-update', [scriptblock]$Log = { param($l, $m) }, [int]$PollSeconds = 10)
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $n = $f.Names
        $lawU = try { Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)" -ApiVersion $script:EpsApi.law -AllowNotFound } catch { $null }
        $sqlAu = Invoke-EpsSqlAuditConverge -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ServerName $n.SqlServer -TenantId $TenantId -WorkspaceId "$($lawU.id)" -ExcludeClientIds @("$($f.Identities.EngineIdentity.ClientId)", "$($f.Identities.WebIdentity.ClientId)" | Where-Object { $_ }) -KeepClientIds @("$($f.Identities.UpdaterIdentity.ClientId)", "$($f.Identities.DbInitIdentity.ClientId)" | Where-Object { $_ }) -PollSeconds $PollSeconds
        foreach ($l in $sqlAu.Lines) { & $Log $(if ($l -match 'WARNING') { 'Warning' } else { 'Info' }) $l }
        @($sqlAu.Lines)
    } catch {
        $w = "SQL audit: WARNING - the check on this run could not complete: $((("$($_.Exception.Message)") -split "`n")[0]) - the next run tries again"
        & $Log 'Warning' $w; @($w)
    }
}

function Get-EpsUpdateFacts {
    <#
      What the apply needs, read from Azure as the updater: the names (an older install keeps its names), the update job
      itself (its location and environment - a private install's environment is cae-eps-vnet), the identities' client ids
      (for the setup job's principals), whether the registry is private (then the build runs on its pool), every job and
      the web app of the product. Reads only.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SelfKey)
    $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $selfName = Get-EpsAcaJobResourceName -Names $n -Key $SelfKey
    $self = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$selfName" -ApiVersion $script:EpsApi.acajob
    $n.Environment = ("$($self.properties.environmentId)" -split '/')[-1]
    $ids = @{}
    # 2.1.118 (PRIVATE-SUPPORT-READ-1 v2): + the support query's read identity, when the install has it (the database setup job
    # then deploys its user and exact rights - EPS_DBINIT_SUPPORT_QUERY)
    foreach ($k in 'EngineIdentity', 'WebIdentity', 'DbInitIdentity', 'SupportReadIdentity', 'LegacySupportReadIdentity') {
        $m = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n[$k])" -ApiVersion $script:EpsApi.mi -AllowNotFound
        if ($m) { $ids[$k] = @{ Id = $m.id; ClientId = "$($m.properties.clientId)"; PrincipalId = "$($m.properties.principalId)" } }
    }
    $ids.TickIdentity = $ids.EngineIdentity
    # 2.1.159: the update identity reads the support link's switch for the image-update job - only where the install has that job
    # (the database setup job then makes its user: EPS_DBINIT_IMAGE_REPORT)
    $selfEnv = Get-EpsIuJobEnv -Job $self
    if (Test-EpsImageUpdateWanted -Edition $selfEnv['EPS_INSTALL_EDITION'] -ConnectInvardia $selfEnv['EPS_CONNECT_INVARDIA']) {
        $um = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.UpdaterIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound
        if ($um) { $ids.ImageReportIdentity = @{ Id = $um.id; ClientId = "$($um.properties.clientId)"; PrincipalId = "$($um.properties.principalId)" } }
    }
    $acr =Invoke-EpsArm -Path "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" -ApiVersion $script:EpsApi.acr
    $jobs = @(@(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob) | Where-Object {   # every page (2.1.123)
        "$($_.tags.product)" -eq 'EntraPolicySuite' -and @($_.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' }).Count })
    $web = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" -ApiVersion $script:EpsApi.aca -AllowNotFound
    @{ Names = $n; Self = $self; SelfName = $selfName; Location = "$($self.location)"; Identities = $ids
       PrivateRegistry = ("$($acr.properties.publicNetworkAccess)" -eq 'Disabled'); RegistryId = "$($acr.id)"; Jobs = $jobs; Web = $web }
}

function Get-EpsMigratedImage {
    <# 2.1.18 (Invardia 2026-11-13 (1)): is THIS version's migration already applied? = the database setup job runs -Image
       AND its newest execution RAN -Image and Succeeded (review H: the job is PUT to the new image BEFORE it is started -
       a run that stopped between the two leaves the job on the new image with only an OLD execution). Any doubt = not
       done (the update then builds and migrates, as before): a read that fails, an execution without a start time or
       without its image, more than one page of executions. @{ Done; Execution; Reason }. #>
    param([object[]]$Jobs = @(), [string]$DbInitJob, [string]$Image, [string]$SubscriptionId, [string]$ResourceGroup)
    try {
        # read the setup job itself (it may not be in the update's job list - that one keeps only jobs tagged with the product)
        $j = @($Jobs | Where-Object { "$($_.name)" -eq $DbInitJob })[0]
        if (-not $j -and $SubscriptionId) { $j = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$DbInitJob" -ApiVersion $script:EpsApi.acajob -AllowNotFound }
        $no = { param($why) @{ Done = $false; Execution = ''; Reason = $why } }
        if (-not $j) { return (& $no 'no setup job') }
        $epsDbJobImage = "$(@($j.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
        if ($epsDbJobImage -ne $Image) { return (& $no 'the setup job runs another image') }
        $page = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$DbInitJob/executions" -ApiVersion $script:EpsApi.acajob
        if ("$($page.nextLink)") { return (& $no 'more than one page of executions') }
        $ex = @(@($page.value) | Where-Object { $_ })
        if (-not $ex.Count) { return (& $no 'no execution') }
        $epsDbStart = { param($x) $d = [datetime]::MinValue; if ([datetime]::TryParse("$($x.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$d)) { $d } else { $null } }
        if (@($ex | Where-Object { $null -eq (& $epsDbStart $_) }).Count) { return (& $no 'an execution without a start time (just scheduled)') }
        $newest = @($ex | Sort-Object { & $epsDbStart $_ } -Descending)[0]
        $ranImage = "$(@($newest.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
        if ($ranImage -ne $Image) { return (& $no "the newest execution $($newest.name) ran $(if ($ranImage) { $ranImage } else { 'an unknown image' })") }
        if ("$($newest.properties.status)" -ne 'Succeeded') { return (& $no "the newest execution $($newest.name) is $($newest.properties.status)") }
        @{ Done = $true; Execution = "$($newest.name)"; Reason = 'ran this image and Succeeded' }
    } catch { @{ Done = $false; Execution = ''; Reason = "a read failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-EpsMixedRollText {
    <# PURE. 2.1.17 (Invardia 2026-11-13): while a stopped roll leaves the install mixed, the run record says which
       components are on which version, and that the tick finishes the roll within minutes (ROLL-RETRY-1). #>
    # -Unknown: the component whose call did not answer - its change may or may not have been taken (live 2026-11-13: the
    # PATCH was Accepted, the read-back never came), so it is neither "on the new" nor "on the old" version
    param([string[]]$Rolled = @(), [string[]]$All = @(), [string]$Version, [string]$From, [string]$Unknown = '')
    $on = @($Rolled | Where-Object { $_ })
    $rest = @($All | Where-Object { $_ -and $_ -notin $on -and $_ -ne $Unknown })
    $unk = if ($Unknown) { ", $Unknown not known (its call did not answer)" } else { '' }
    if (-not $on.Count -and -not $Unknown) { return "nothing was moved (all on $From); the tick tries again within minutes (ROLL-RETRY-1)" }
    "mixed: $($on.Count) on $Version$(if ($on.Count) { " ($($on -join ', '))" })$unk, $($rest.Count) on $From ($($rest -join ', ')); the tick finishes the roll within minutes (ROLL-RETRY-1)"
}

function Get-EpsUpdateRetry {
    <#
      PURE. TRANSIENT-RETRY-1 (Invardia 2026-11-15): an update that stopped BEFORE the roll (download / verify / build -
      nothing in the install moved) on a cause a retry fixes -> @{ transient; priorVersion; priorHealthy; willRetry; cause }
      for the run record; anything else -> $null. A CLOSED list of causes, matched on the stop's own text. A failed image
      build as such is NEVER one (2.1.24 / 2.1.25: "exit status 1" was a real defect - a retry never fixed it); an 'apply'
      / 'health' / 'migrate' stop never is either (the install may be mixed, or the database moved). priorHealthy stays
      false: the stop does not read the components back (Invardia treats it as not proven). willRetry: the tick starts
      the update again.
    #>
    # 2.1.136 RETRY-NEXTTRY-1 (framework TRANSIENT-RETRY-1): -NextTryUtc = when the update is started again, when EPS knows it
    # (the Update job's next scheduled start, Get-EpsUpdateNextTryUtc) - nextTryUtc in ISO 8601 UTC (Z), at most 7 days ahead of
    # -NowUtc; not known or out of range = left out (never a guess)
    param([string]$Step, [string]$Reason, [string]$RunningVersion, $NextTryUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$Step" -notin 'download', 'verify', 'build') { return $null }
    if ("$RunningVersion" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return $null }
    $t = "$Reason"
    $cause = if ($t -match '(?i)mcr\.microsoft\.com' -and $t -match '(?i)time(d)? ?out|deadline exceeded|TLS handshake') { 'image-pull-timeout' }
             elseif ($t -match '(?i)HttpClient\.Timeout|request timed out|operation timed out|\btimeout of \d+ seconds') { 'request-timeout' }
             elseif ($t -match '-> 409\b|\b409: ') { 'arm-409' }
             elseif ($t -match '-> 429\b|\b429: |TooManyRequests') { 'throttled' }
             elseif ($t -match '-> 5\d\d\b|\b5\d\d: ') { 'server-error' }
             else { $null }
    if (-not $cause) { return $null }
    $r = [ordered]@{ transient = $true; priorVersion = "$RunningVersion"; priorHealthy = $false; willRetry = $true; cause = $cause }
    $nt = if (Get-Command ConvertTo-EpsRetryNextTry -ErrorAction SilentlyContinue) { ConvertTo-EpsRetryNextTry -Value $NextTryUtc -NowUtc $NowUtc }   # (EPS-Uplink.ps1)
    if ($nt) { $r.nextTryUtc = $nt }
    $r
}

# ---- 2.1.96 (review C M4): the health of a roll is PROVEN, not only read - the new version must start and report; a roll that
# does not come up is rolled back to the previous image ONLY when the release's database step is add-only (old code still
# fits the database), otherwise the update is HELD with an alert (never old code on a database a newer release changed).
# The previous images stay until a job succeeded on the new image (the proven clean-up, 2.1.76) - so a roll back has them.
function Test-EpsMigrationAddOnly {
    <# PURE. -OldSchema / -NewSchema: the text of sql/eps-schema.sql the install runs and the release brings. Add-only = no
       line the release ADDS drops, renames, changes a column, truncates or deletes. -> @{ AddOnly; Reason }
       2.1.122 (review Q1, UPDATE-SAFETY-1): -OldGrants / -NewGrants = the text of sql/eps-grants.json the install runs and the
       release brings. The grant step REVOKES what the new list does not name, so a NARROWED grant (a right - a table / procedure
       permission, or a column of a column-level one - that a role holds in the old list and not in the new) is NOT add-only:
       the old code may need it, so a failed roll is held, never rolled back onto a database that refuses the old code.
       The grants are compared only when -OldGrants is given; then an unreadable new list is not add-only. #>
    param([string]$OldSchema, [string]$NewSchema, [string]$OldGrants, [string]$NewGrants)
    if (-not "$NewSchema".Trim()) { return @{ AddOnly = $false; Reason = 'the release''s schema could not be read' } }
    $old = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); foreach ($l in ("$OldSchema" -split "`r?`n")) { [void]$old.Add($l.Trim()) }
    $bad = @(foreach ($l in ("$NewSchema" -split "`r?`n")) { $x = $l.Trim(); if ($x -and -not $x.StartsWith('--') -and -not $old.Contains($x) -and $x -match '(?i)\bDROP\s+(TABLE|COLUMN|INDEX|CONSTRAINT|PROCEDURE|PROC|VIEW|TRIGGER|FUNCTION|SCHEMA)\b|\bsp_rename\b|\bALTER\s+COLUMN\b|\bTRUNCATE\b|\bDELETE\s+FROM\b') { $x } })
    if ($bad.Count) { return @{ AddOnly = $false; Reason = "the release's database step changes or removes: $(@($bad | Select-Object -First 3) -join ' | ')" } }
    if ("$OldGrants".Trim()) {
        $atoms = {
            param([string]$Json)
            $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $gl = $Json | ConvertFrom-Json -AsHashtable
            foreach ($r in @($gl.roles.Keys)) {
                $gr = $gl.roles[$r].grants; if (-not $gr) { continue }
                foreach ($t in @($gr.Keys)) {
                    foreach ($p in @($gr[$t])) {
                        if ("$p" -match '^\s*([A-Za-z]+)\s*\(([^)]*)\)\s*$') { foreach ($c in ($Matches[2] -split ',')) { [void]$set.Add("$r|$t|$($Matches[1].ToUpperInvariant())|$($c.Trim())") } }
                        else { [void]$set.Add("$r|$t|$("$p".Trim().ToUpperInvariant())|") }
                    }
                }
            }
            , $set
        }
        $oa = try { & $atoms $OldGrants } catch { $null }
        $na = try { if ("$NewGrants".Trim()) { & $atoms $NewGrants } else { $null } } catch { $null }
        if ($null -eq $na) { return @{ AddOnly = $false; Reason = 'the release''s SQL grant list could not be read' } }
        if ($null -ne $oa) {
            $gone = @($oa | Where-Object { -not $na.Contains($_) } | Sort-Object)
            if ($gone.Count) { return @{ AddOnly = $false; Reason = "the release's grant step narrows a right the running version may use: $(@($gone | Select-Object -First 3 | ForEach-Object { $_.TrimEnd('|') }) -join ' | ')" } }
        }
    }
    @{ AddOnly = $true; Reason = 'the release''s database step only adds' }
}

function Get-EpsRollProof {
    <# PURE. Did the new version come up? -Web: @{ App; Revisions } of the web app (or $null), -Executions: the support-link
       job's executions started since the roll (newest first; $null = not read), -Image. -> @{ State = proven | failed |
       pending | unknown; Reason }. unknown = nothing could be read (the read-back stands, as before 2.1.96). #>
    param($Web, [AllowNull()][object[]]$Executions, [string]$Image)
    $why = [System.Collections.Generic.List[string]]::new(); $pending = $false; $proof = $false
    if ($Web -and $Web.App) {
        $v = Get-EpsRevisionVerdict -App $Web.App -Revisions @($Web.Revisions) -Image $Image
        $lr = @(@($Web.Revisions) | Where-Object { $_ -and "$($_.name)" -eq $v.Latest })[0]
        $runState = "$($lr.properties.runningState)"; $health = "$($lr.properties.healthState)"
        if ($runState -match '(?i)^(Failed|Degraded)$' -or $health -match '(?i)^Unhealthy$') { $why.Add("the web app's new revision $($v.Latest) is $runState / $health") }
        elseif ($v.Pending) { $pending = $true }
        elseif ($v.ImageOk) { $proof = $true }
    }
    if ($null -ne $Executions) {
        $e = @($Executions | Where-Object { $_ })[0]
        $st = "$($e.properties.status)"
        if ($st -eq 'Succeeded') { $proof = $true } elseif ($st -match '(?i)^(Failed|Stopped|Degraded)$') { $why.Add("the support link's first run on the new version ended $st") } else { $pending = $true }
    }
    if ($why.Count) { return @{ State = 'failed'; Reason = ($why -join '; ') } }
    if ($pending) { return @{ State = 'pending'; Reason = 'the new version is still starting' } }
    if ($proof) { return @{ State = 'proven'; Reason = 'the new version started and answered' } }
    @{ State = 'unknown'; Reason = 'nothing could be read to prove the start' }
}

function Invoke-EpsUpdateApply {
    <#
      The apply. -Target = the verified manifest (Version, Sha256, Size, DownloadUrl). -Emit { param($step, $state, $message) }
      reports a stage (framework §8.8); -Log { param($level, $msg) }. Never throws: @{ Ok; Step; Reason; Rolled }.
      Stops BEFORE any container moves when the download, the build or the database fails; once rolling starts, a
      component that does not take the new image fails the run (the next run tries again - images are idempotent).
    #>
    param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)][string]$RunningVersion, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update', [scriptblock]$Emit = { param($s, $st, $m) }, [scriptblock]$Log = { param($l, $m) },
          [scriptblock]$Fetch, [int]$PollSeconds = 15, [hashtable]$Prune = $null,
          # ~~SEC-LANE-1 short path: the ImageOnly switch - the caller proved the release IMAGE-ONLY against what this install runs
          # (the image-only marker check on the signed package) - no database step; the setup job's image is swapped too ...~~
          # DROPPED 2.1.141 (SHARED-METHOD-1 v2, re-walk 2026-12-14 point 1: "every product adopts the shared image-update job ...
          # and retires its own image path"): the security image swap is the shared image-update job's alone (EPS-ImageUpdate.ps1,
          # vendor/image-update). Every apply is the full update of a released version.
          # 2.1.75 review M1: @{ SetMine { param([bool]$on) }; OtherActive { } -> bool; Sleep { param($s) } (optional) } -
          # New-EpsRollGuard (EPS-Updater.ps1). A normal update holds 'rolling' from before its database step to its last
          # read-back and waits while a short swap holds 'swapping'; a short swap holds 'swapping' and stops before ANY PATCH
          # while 'rolling' is set. $null = no guard (as before 2.1.75). 2.1.76 (re-review A L1): Hold = $true keeps the
          # mark set at the end (Held = $true) for the caller's revision step, which clears it
          [hashtable]$RollGuard = $null,
          # 2.1.96 (review C M4): how long the new version has to prove it started; the update cycle passes 10 (EPS-Updater),
          # 0 = the read-back only (as before 2.1.96 - the seam the offline suites use)
          [int]$ProofMinutes = 0,
          # 2.1.122 VENDOR-ONLY-PART-1: @{ InstallKey; Http (optional); Fetch (optional); BaseUrl (optional); TrustedKeys (optional);
          # 2.1.123 OnResult (optional) { param($result, $version) } - told the pull's outcome (the pending state, Invoke-EpsVendorPendingStep) }
          # - the vendor part of this version asked for and unpacked into the verified release before the build (Invoke-EpsVendorPartPull);
          # $null = not asked (as before 2.1.122). Never stops the update.
          [hashtable]$VendorPull = $null)
    # -Prune (IMAGE-PRUNE CONTRACT, 2.1.12): @{ Switch = <EPS_Updater_ImagePrune>; SaveRecord = { param($record) } } - the
    # clean-up after 'health' and before 'done' (its totals go to Invardia with the run); $null = no clean-up
    $step = 'download'; $script:EpsApplyJobsWaitingGrant = @()   # 2.1.155 review A (4): set by the new-job grant check below
    $guardHeld = $false; $ulProofStarted = $false; $iuRolling = ''
    $startedUtc = [datetime]::UtcNow
    $fail = { param($s, $why) & $Emit $s 'failed' $why; & $Log 'Warning' "update to $($Target.Version) stopped at '$s': $why"; @{ Ok = $false; Step = $s; Reason = $why; Rolled = @(); Resent = @($resent) } }
    $work = $null
    # 2.1.18 (Invardia 2026-11-13 (3)): a call sent once more (Invoke-EpsArm -TimeoutRetry) is said in the run log and the run
    # record, not only on stdout
    $resent = [System.Collections.Generic.List[string]]::new()
    $savedNotice = $script:EpsArmNotice
    $script:EpsArmNotice = { param($line) if ("$line" -match 'sent once more') { $resent.Add($line) }; & $Log 'Warning' $line }.GetNewClosure()
    try {
        & $Emit 'download' 'running' "downloading $($Target.Version)"
        $a = Save-EpsReleaseArchive -Url $Target.DownloadUrl -Sha256 $Target.Sha256 -Size $Target.Size -Version $Target.Version -Fetch $Fetch -RanVersion $RunningVersion   # 2.1.119 review D M2
        $work = $a.WorkDir
        if (-not $a.Ok) { return (& $fail 'verify' $a.Reason) }
        & $Emit 'download' 'ok' $a.Reason; & $Emit 'verify' 'ok' 'the size, SHA-256 and VERSION are as signed'
        $step = 'build'
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $n = $f.Names
        # Invardia ruling 2026-12-18 (RIGHTS-WARN-1 follow-up): the two database-setup stops stay for a CODE update only (this apply;
        # the shared image-update job never comes here - an image changes no schema). Each says "update waits for the database setup
        # identity: ..." - the update job sends eps.update.blocked AT ONCE with that plain reason (Send-EpsUpdateDbWaitAlertNow)
        if (-not $f.Identities.DbInitIdentity) { return (& $fail 'migrate' "update waits for the database setup identity: $($n.DbInitIdentity) is not there yet - run setup once with 2.0.59 or later (Invardia support can run it with the Support app); nothing was changed") }
        # INSTALL-PROVIDERS-1 point 4 (2.1.92): the updater runs the install's provider check before its own creates (a release
        # that adds a resource type never 409s on an existing install) - registered and waited for where the updater may;
        # one it may not register stops HERE, named, before anything is built or moved. A state the updater cannot read is
        # said and left to Invoke-EpsArm's register-and-retry-once on a refused create.
        # support fix a58693ac (2.1.140): the wrapper calls the updater's log under ANOTHER name - Wait-EpsProvidersRegistered's own -Log
        # parameter would otherwise be the $Log the wrapper finds, and the wrapper would call itself (call depth overflow)
        $updLog = $Log
        $pv = Wait-EpsProvidersRegistered -SubscriptionId $SubscriptionId -Providers @(Get-EpsRequiredProviders) -Log ({ param($l) & $updLog 'Info' "resource providers: $l" }.GetNewClosure())
        if (@($pv.Unknown).Count) { & $Log 'Info' "resource providers: the state of $(@($pv.Unknown) -join ', ') could not be read as the updater - a create Azure refuses as not registered is registered and sent once more then" }
        if (-not $pv.Ok) { return (& $fail 'build' "$($pv.Why) - nothing was built or moved") }
        # IMAGE-PRUNE CONTRACT point 2: what ran BEFORE the roll, read now (before anything is built or moved)
        $ranBefore = if ($Prune) { Get-EpsInstallRunningImages -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } else { $null }
        $image = "$($n.Registry).azurecr.io/$($n.Image):$($Target.Version)"
        # 2.1.18 (Invardia 2026-11-13 (1)): the RE-RUN of a stopped roll never builds or migrates again - the database setup
        # job already runs this version's image (so the image is in the registry) and its newest execution Succeeded (so the
        # migration of this version is applied). Only apply + health run. The signed release is still downloaded and
        # verified: what is rolled comes from it, never from what the install happens to run.
        $resume = Get-EpsMigratedImage -Jobs @($f.Jobs) -DbInitJob $n.DbInitJob -Image $image -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        if ($resume.Done) {
            & $Log 'Info' "update: $($Target.Version) is already built and its database setup ran ($($resume.Execution)) - the roll is finished, nothing is built or migrated again"
            & $Emit 'build' 'ok' "already built ($($n.Image):$($Target.Version) runs in $($n.DbInitJob)) - the roll of a stopped update is finished"
        } else {
        & $Emit 'build' 'running' "building $($n.Image):$($Target.Version) in $($n.Registry)$(if ($f.PrivateRegistry) { " on its build pool $($n.AgentPool)" })"
        # 2.1.122 VENDOR-ONLY-PART-1: the vendor part (Invardia's own installs only; 404 elsewhere) into the verified release, so
        # this install's image carries it - verified first, never a stop
        if ($VendorPull) {
            try {
                $vpArgs = @{ Version = "$($Target.Version)"; Root = $a.Root; InstallKey = "$($VendorPull.InstallKey)"; Log = $Log }
                foreach ($k in 'Http', 'Fetch', 'BaseUrl', 'TrustedKeys') { if ($null -ne $VendorPull[$k]) { $vpArgs[$k] = $VendorPull[$k] } }
                $vp = Invoke-EpsVendorPartPull @vpArgs
                & $Log $(if ($vp.State -in @('refused', 'unreachable') + $script:EpsVendorPendingStates) { 'Warning' } else { 'Info' }) "vendor part (VENDOR-ONLY-PART-1): $($vp.Reason)"
                # 2.1.123: the caller remembers a part still to come (503 notSignedYet only - never 'unreachable') and asks again on its later
                # runs on this version (Invoke-EpsVendorPendingStep); any other outcome clears what it remembered
                if ($VendorPull.OnResult) { try { & $VendorPull.OnResult $vp "$($Target.Version)" } catch { & $Log 'Warning' "vendor part (VENDOR-ONLY-PART-1): the pending state could not be kept ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
            } catch { & $Log 'Warning' "vendor part (VENDOR-ONLY-PART-1): not taken ($((("$($_.Exception.Message)") -split "`n")[0])) - the update goes on without it" }
        }
        # 2.1.142 rule 11g.3 (DELIVERY-CONTRACT-1): a private registry's build pool is converged FIRST - a missing one is made, a
        # recreate a run began is finished, an S1 one is made again at S2 when no build runs on it; no pool to build on = stop here
        if ($f.PrivateRegistry) {
            $pc = Invoke-EpsBuildPoolConverge -RegistryId $f.RegistryId -PoolName $n.AgentPool -ResourceGroupId "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup" -NeedBuild -PollSeconds $PollSeconds
            foreach ($l in @($pc.Lines)) { & $Log $(if ("$l" -like 'WARNING*') { 'Warning' } else { 'Info' }) "$l" }
            if (-not $pc.Ready) { return (& $fail 'build' "the build pool $($n.AgentPool) is not ready ($($pc.State)) - nothing was built or moved; the roll retry runs it again") }
        }
        $ctxFile = New-EpsBuildContext -SolutionRoot $a.Root
        try { $b = Invoke-EpsAcrBuild -RegistryId $f.RegistryId -ContextPath $ctxFile -DockerFile 'SOLUTIONS/EntraPolicySuite/tools/eps-engine/Dockerfile' -ImageName "$($n.Image):$($Target.Version)" -BuildArgs (Get-EpsImageBuildArgs -Root $a.Root -Version "$($Target.Version)") -PollSeconds $PollSeconds -AgentPoolName $(if ($f.PrivateRegistry) { $n.AgentPool } else { '' }) }
        finally { Remove-Item -LiteralPath $ctxFile -ErrorAction SilentlyContinue }
        & $Emit 'build' 'ok' "built ($($b.Digest))"
        }
        # UPDATE-1.6 (h) (2.1.142): a setup run by a person marks itself on the update job while it changes anything - the install of
        # this version defers while the mark is there (read FRESH here, after the build and before the database step: nothing of the
        # install has moved). A mark older than its stale time was left behind by a setup that died: said, and the update goes on.
        if (Get-Command Get-EpsDeployMarkState -ErrorAction SilentlyContinue) {
            $selfNow = try { Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$($f.SelfName)" -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1 } catch { $f.Self }
            $dm = Get-EpsDeployMarkState -Tags $selfNow.tags
            if ($dm.Active) { return (& $fail 'wait' "a setup run by a person is changing this install now (marked $($dm.Since.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC) - nothing was migrated or moved; the roll retry installs $($Target.Version) when setup has ended (UPDATE-1.6 h)") }
            if ($dm.Stale) { & $Log 'Warning' "a setup mark on the update job is left behind ('$($dm.Value)', older than $($script:EpsDeployMark.StaleHours) h or not readable) - the update goes on (UPDATE-1.6 h)" }
        }
        # 2.1.56 (FRONT-CODE-REMOVE, SECURE-WEB-1): no sign-in front is built or moved (IMAGE-PATCH-1 step 2 is retired)
        # 2.1.75 review M1 (normal side): OUR mark first, THEN theirs - from here (before the setup job is put on the new
        # image) to the last read-back no short swap PATCHes: one that already holds its mark is waited for (minutes)
        if ($RollGuard) {
            try { & $RollGuard.SetMine $true; $guardHeld = $true } catch { & $Log 'Warning' "roll guard: the rolling mark could not be set ($((("$($_.Exception.Message)") -split "`n")[0])) - the final read-back re-rolls anything not on $($Target.Version)" }
            $gWait = 0; $gMax = [int]$(if ($RollGuard.WaitSeconds) { $RollGuard.WaitSeconds } else { $script:EpsRollMarks.WaitSeconds }); $gPoll = [int]$(if ($null -ne $RollGuard.PollSeconds) { $RollGuard.PollSeconds } else { $script:EpsRollMarks.PollSeconds })
            $gSleep = if ($RollGuard.Sleep) { $RollGuard.Sleep } else { { param($s) Start-Sleep -Seconds $s } }
            while ((& $RollGuard.OtherActive) -and $gWait -lt $gMax) {
                if (-not $gWait) { & $Log 'Info' 'roll guard: an image-only swap is moving images now - waiting for it to end before anything of this update moves' }
                & $gSleep $gPoll; if (Get-Command Invoke-EpsWaitBeat -ErrorAction SilentlyContinue) { Invoke-EpsWaitBeat }; $gWait += [Math]::Max(1, $gPoll)
            }
            # 2.1.75 re-review L-a: the swap still holds its mark after the wait = FAIL here (nothing of this update moved;
            # the roll retry runs it again) - never go on next to a swap
            if ($gWait -ge $gMax -and (& $RollGuard.OtherActive)) { return (& $fail 'wait' "an image-only swap still holds its mark after $([int]($gMax / 60)) min - nothing of this update moved; the roll retry runs it again") }
        }
        # 2.1.75 re-review L-b: the rolling mark's time is refreshed at every step (after the database step and before every
        # PATCH), so a long migration never lets it read as a crashed run's (its bound is 120 min; the setup job's limit 30)
        # -NoTag: right before the PATCH of the update job ITSELF no tag is written on it (that write would make the PATCH a 409)
        $refreshMark = { param([switch]$NoTag) if ($guardHeld) { try { & $RollGuard.SetMine $true } catch { } }; if ($script:EpsIuMark -and -not $NoTag) { [void](Update-EpsIuUpdaterMark) } }
        # SQL-AUDIT (2.1.89, framework SECURITY-BASELINE-1): every normal update converges the SQL server's auditing - the 10 groups
        # to the install's own workspace, the engine and the web app (their client ids read now, per install) left out - and
        # reads it back. As the updater (Contributor on the resource group - no new right); a failure is a warning, never a stop.
        $lawU = try { Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.OperationalInsights/workspaces/$($n.Logs)" -ApiVersion $script:EpsApi.law -AllowNotFound } catch { $null }
        $sqlAu = Invoke-EpsSqlAuditConverge -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ServerName $n.SqlServer -TenantId $TenantId -WorkspaceId "$($lawU.id)" -ExcludeClientIds @("$($f.Identities.EngineIdentity.ClientId)", "$($f.Identities.WebIdentity.ClientId)" | Where-Object { $_ }) -KeepClientIds @("$($f.Identities.UpdaterIdentity.ClientId)", "$($f.Identities.DbInitIdentity.ClientId)" | Where-Object { $_ }) -PollSeconds $PollSeconds
        foreach ($l in $sqlAu.Lines) { & $Log $(if ($l -match 'WARNING') { 'Warning' } else { 'Info' }) $l }
        $step = 'migrate'
        # 2.1.96 (review C H2): a job the new version adds that cannot start without a one-time grant stops the update HERE -
        # before the database moves (never a migrated database waiting on a grant)
        if (-not $resume.Done) {
            $sf = Join-Path $a.Root 'SOLUTIONS/EntraPolicySuite/engine/_shared/EPS-Scheduler.ps1'
            $ng = Test-EpsNewJobGrants -Facts $f -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SchedulerText $(if (Test-Path -LiteralPath $sf) { Get-Content -LiteralPath $sf -Raw } else { '' })
            foreach ($l in $ng.Lines) { & $Log $(if ($l -like 'WARNING*') { 'Warning' } else { 'Info' }) $l }
            # RIGHTS-WARN-1 (owner 2026-12-18, relayed by Invardia: "it is blocking rollouts more than it protects"): ~~a missing grant
            # stopped the update here~~ - a rights check WARNS and never blocks: the version installs; only the named new job(s) wait
            # for their one-time grant (the converge after the roll makes / reports them, Invoke-EpsMissingJobsConverge)
            if (-not $ng.Ok) {
                $ngW = "WARNING work jobs: $($ng.Waiting -join ', ') wait(s) for a one-time permission grant (Grant-EpsEnginePermissions -JobQueues) - the update goes on; only that job waits for the grant"
                & $Log 'Warning' $ngW; & $Emit 'migrate' 'running' $ngW
                # 2.1.155 review A (4): the jobs that wait go on the heartbeat (the caller writes health.jobs-converge from this)
                $script:EpsApplyJobsWaitingGrant = @($ng.Waiting | Where-Object { $_ })
            }
        }
        # SHARED-IMAGE-JOB-MERGE-1 (b) (2.1.123): the roll marker - the shared image-update job builds and swaps nothing while the
        # update job says 'rolling' (from before the database step to the end of this apply; the finally below says 'idle')
        if (Get-Command Set-EpsIuUpdaterPhase -ErrorAction SilentlyContinue) {
            $iuJobs = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs"
            $iuRolling = "$iuJobs/$($f.SelfName)"
            $iuPh = Enter-EpsIuRoll -JobPath $iuRolling -ImageJobPath "$iuJobs/$($script:EpsIu.Job)" -RunSeenHours $(if ($RollGuard) { $RollGuard.RunSeenHours })
            if ($iuPh.Line) { & $Log $(if ($iuPh.Ok -and $iuPh.Line -notlike 'WARNING*') { 'Info' } else { 'Warning' }) $iuPh.Line }
            # 2.1.138: no mark AND an image update that runs now = nothing is moved, the next try goes on when it has ended; no mark and none
            # running = the update goes on (Enter-EpsIuRoll) - it is never held for good by the mark
            if (-not $iuPh.Ok) { return (& $fail 'wait' 'an image update runs now and the mark that keeps it away could not be set - nothing was migrated or moved; the roll retry runs it again when it has ended') }
        }
        if ($resume.Done) { & $Emit 'migrate' 'ok' "already applied ($($n.DbInitJob) $($resume.Execution) Succeeded on $($Target.Version))" } else {
        # framework §4.5 SQL-ADMIN-GROUP G2-G4 (the owner: "both setup and upd"): the database setup identity's membership of
        # the SQL admin group converged and renewed BEFORE its job starts; refused both ways = the job is NOT started
        try { $cv = Invoke-EpsSqlAdminGroupConverge -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup; foreach ($l in $cv.Lines) { & $Log $(if ($l -match '^(WARNING|FINDING)|WARNING:') { 'Warning' } else { 'Info' }) "SQL admin group: $l" } }
        catch { return (& $fail 'migrate' "$((("$($_.Exception.Message)") -split "`n")[0]) - nothing was moved") }
        # 2.1.38 G5a: the updater no longer adds the member - a membership drift stops the update BEFORE anything moves
        if ($cv -and $cv.Drift) { return (& $fail 'migrate' "update waits for the database setup identity: $($n.DbInitIdentity) is no longer in the SQL admin group - Invardia support puts it back with the Support app; nothing was moved") }
        & $Emit 'migrate' 'running' "the database setup job $($n.DbInitJob) on $($Target.Version)"
        $ctx = @{ TenantId = $TenantId; SubscriptionId = $SubscriptionId; Location = $f.Location; Names = $n; Version = $Target.Version; SolutionRoot = $a.Root; Identities = $f.Identities; PollSeconds = $PollSeconds }
        # 2.1.40: the web app runs no sign-in front (Microsoft's built-in sign-in) = its old schema signin is dropped
        $noFront = $f.Web -and -not @($f.Web.properties.template.containers | Where-Object { "$($_.name)" -eq 'signin-front' }).Count
        $j = Invoke-EpsDbInitJob -Ctx $ctx -DropSignin:([bool]$noFront) -Log $Log
        & $Emit 'migrate' 'ok' "$($n.DbInitJob) ($($j.Execution)) read every principal back"
        }
        & $refreshMark
        $step = 'apply'
        & $Emit 'apply' 'running' "rolling the jobs and the web app to $($Target.Version)"
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $rolled = [System.Collections.Generic.List[string]]::new(); $left = [System.Collections.Generic.List[string]]::new()
        $patched = [System.Collections.Generic.List[string]]::new()   # 2.1.75 re-review N1: the components THIS run PATCHed
        # ~~2.1.75 review M1 (short side) and the short path's fresh read before each swap (SEC-PATCH-PIPELINE-1)~~ DROPPED 2.1.141
        # (SHARED-METHOD-1): the apply has no image-only mode any more - the shared image-update job swaps images
        $roll = {
            param($path, $api, $template, $label, $cfg)
            $s = Set-EpsEpsContainerImage -Template $template -Image $image
            # 2.1.107 PROBE-TOLERANCE: a NORMAL update also brings the web app's health probes to this version's values, in the
            # SAME template PATCH as its image (only when they differ; read back below). The short image-only path changes no setting.
            $probeSet = $null
            if ("$label" -eq "$($n.WebApp)") {
                $probeSet = Set-EpsWebProbeValues -Template $s.Template
                if ($probeSet.Changed) { $s.Template = $probeSet.Template; $s.Changed = $true; & $Log 'Info' "$label`: health probes $($probeSet.Text)" }
            }
            # 2.1.125 (internal 2026-12-13 02:00Z: caj-eps-dbinit read mid-roll on the new image with the old invardia-code-version ->
            # the shared job said "not-listed"): the tags the shared image-update job groups by ride the SAME write as the image -
            # every roll write carries the template (the image) AND the full tag set (every tag the resource has, read fresh just
            # before the write, + invardia-image / invardia-code-version = this version); never one without the other. Both are
            # read back together below. The image-update job itself is not mapped (no tags).
            $rt = $null; $live = $null
            if ((Get-Command Get-EpsIuRollTags -ErrorAction SilentlyContinue) -and "$label" -ne "$($script:EpsIu.Job)") {
                $live = Invoke-EpsArm -Path $path -ApiVersion $api -TimeoutRetry 1; $tagsNow = $live.tags
                $rt = Get-EpsIuRollTags -Existing $tagsNow -Code "$($Target.Version)"
            }
            $props = @{}; if ($s.Changed -or ($rt -and $rt.Changed)) { $props.template = $s.Template }
            # JOB-RUN-LIMIT: a job an older release capped is raised to 7 days here too - in the same PATCH as its image
            if ($cfg) { $props.configuration = $cfg.Configuration; & $Log 'Info' "$label`: $(if ($cfg.Text) { $cfg.Text } else { "replicaTimeout $($cfg.From) -> $($cfg.To) s" })" }
            if ($props.Count) { & $refreshMark -NoTag:("$label" -eq "$($f.SelfName)") }
            if ($props.Count) {
                $rollBody = @{ properties = $props }
                if ($rt) { $props.template = $s.Template; $rollBody.tags = $rt.Tags }   # the image and its code tag: one write
                # 2.1.146 ACA-WRITE-API-1 point 3: this write also changes what starts the job = the unproven mark rides in it; the next run proves it
                $trigChanged = $cfg -is [System.Collections.IDictionary] -and "$($cfg.Configuration.triggerType)" -eq 'Event' -and $(if ($live) { (Get-EpsTriggerShape -Job $live) -cne (Get-EpsTriggerShape -Job @{ properties = @{ configuration = $cfg.Configuration } }) } else { $cfg.Contains('PollTo') })
                if ($trigChanged -and $rollBody.tags -is [System.Collections.IDictionary]) { $rollBody.tags[$script:EpsTriggerMark.Tag] = New-EpsTriggerMarkValue; $trigChanged = $false }
                # 2.1.125 security review 9(c): only the tags differ (the template as read) = a fixed revisionSuffix is left out of the
                # PATCH, so the same template never asks for a revision name that already exists
                if ($props.template -and -not $s.Changed -and $rt -and $rt.Changed) { $props.template = Remove-EpsTemplateRevisionSuffix -Template $props.template }
                [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $api -Body $rollBody -PollSeconds $PollSeconds -TimeoutRetry 1); $patched.Add($label)
                if ($trigChanged) { [void](Set-EpsTriggerMark -JobPath $path -Value (New-EpsTriggerMarkValue)) }
            }
            $back = Invoke-EpsArm -Path $path -ApiVersion $api -TimeoutRetry 1
            $now = "$(@($back.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
            if ($probeSet -and $probeSet.Changed -and $back.properties.template -and (Set-EpsWebProbeValues -Template $back.properties.template).Changed) { & $Log 'Warning' "$label`: the health probes do not read back on this version's values - the update job's web app converge sets them again on its next run" }
            if ($now -eq $image) {
                $rolled.Add($label)
                # 2.1.125: the code tag is read back TOGETHER with the image (one read); one that did not take is said - the image-update
                # converge right after the roll (and every run that installs nothing) puts the tags on the image the resource runs
                if ($rt -and -not (Test-EpsIuRollTagsRead -Resource $back -Code "$($Target.Version)")) { & $Log 'Warning' "$label`: on $($Target.Version), but its image-update tags do not read back on it - the image-update converge after the roll puts them right" }
            } else { $left.Add("$label ($now)") }
        }
        # 2.1.17: a component whose call fails is NAMED in the stop (found live 2026-11-13: "stopped at 'apply': The request
        # was canceled ..." named no job; only the activity log showed which)
        $rollAt = ''
        # 2.1.158 (DEPLOY-3 as clarified 2026-12-19): the image-update job is NOT in this list. It carries the product's tag, so this loop moved it too:
        # under a running execution, without its version tag, and a failed write on it alone stopped the whole update. Its own converge (below) moves it
        $others = @($f.Jobs | Where-Object { "$($_.name)" -notin $f.SelfName, $n.DbInitJob, $n.InsideCheckJob, $(if ($script:EpsIu) { "$($script:EpsIu.Job)" }) })
        $allLabels = @(@($others | ForEach-Object { "$($_.name)" }) + @(if ($f.Web) { $n.WebApp }) + @($f.SelfName))
        foreach ($x in $others) { $rollAt = "$($x.name)"; & $roll "$rg/providers/Microsoft.App/jobs/$($x.name)" $script:EpsApi.acajob $x.properties.template $x.name (Get-EpsJobTimeoutPatch -Job $x -Key "$($x.name)") }
        if ($f.Web) { $rollAt = "$($n.WebApp)"; & $roll "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)" $script:EpsApi.aca $f.Web.properties.template $n.WebApp $null }
        # the update job itself LAST: this execution goes on in the old image; the next run is the new one. 2.1.17
        # (ROLL-RETRY-1): only when EVERY other component read back on the new image - an updater on the new version with
        # others left behind would say "up to date" and never finish the roll
        # 2.1.74 (SEC-PATCH-PIPELINE-1): a NORMAL update also converges the update job's own executions to 2 at once (an
        # image-only swap then never waits in the queue behind a normal update); the short path changes no setting
        # 2.1.75 review M1 (b): a NORMAL update ends with ONE more read-back of every component it rolled, and rolls again any
        # that is not on its version (whatever moved it) - so a normal update never ends "done" on a mixed install
        if (-not $left.Count) {
            $sweep = @(@($others | ForEach-Object { @{ Path = "$rg/providers/Microsoft.App/jobs/$($_.name)"; Api = $script:EpsApi.acajob; Label = "$($_.name)" } }) + @(if ($f.Web) { @{ Path = "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)"; Api = $script:EpsApi.aca; Label = "$($n.WebApp)" } }))
            foreach ($c in $sweep) {
                $rollAt = $c.Label
                $cur = Invoke-EpsArm -Path $c.Path -ApiVersion $c.Api -TimeoutRetry 1
                $curImg = "$(@($cur.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
                if ($curImg -ne $image) { & $Log 'Warning' "final read-back: $($c.Label) runs $curImg, not $image - rolled again"; [void]$rolled.Remove($c.Label); & $roll $c.Path $c.Api $cur.properties.template $c.Label $null }
            }
        }
        # ~~the update job's own image was set HERE, before the start proof~~ MOVED 2.1.142 (framework DEPLOY-3 v2): it is set
        # only after the start proof below passed (Invoke-EpsUpdateSelfRoll); a failed proof leaves it on its previous image
        $rollAt = ''
        $step = 'health'
        if ($left.Count) {
            $r = & $fail 'health' "not on $($Target.Version): $($left -join ', ') - $(Get-EpsMixedRollText -Rolled @($rolled) -All $allLabels -Version $Target.Version -From $RunningVersion)"
            $r.Rolled = @($rolled); $r.Patched = @($patched); $r.Image = $image; $r.Mixed = $true; return $r
        }
        & $Emit 'apply' 'ok' "$($rolled.Count) rolled: $($rolled -join ', ')"
        # 2.1.96 (review C M4): the start proof - the support link started on the new image must finish, and the web app's new
        # revision must run (at most -ProofMinutes); a roll that does not come up is rolled back (add-only database step) or HELD
        if ($ProofMinutes -gt 0) {
            $proofAt = [datetime]::UtcNow
            $ulJob = @(@($f.Jobs) | ForEach-Object { "$($_.name)" } | Where-Object { $_ -eq 'caj-eps-uplink' })[0]
            if ($ulJob) { try { [void](Invoke-EpsArm -Method POST -Path "$rg/providers/Microsoft.App/jobs/$ulJob/start" -ApiVersion $script:EpsApi.acajob -Body @{} -WaitSeconds 60); $ulProofStarted = $true } catch { $ulJob = $null } }
            $pf = @{ State = 'unknown'; Reason = '' }; $waited = 0
            do {
                if ($waited) { Start-Sleep -Seconds ([Math]::Max(1, $PollSeconds)); if (Get-Command Invoke-EpsWaitBeat -ErrorAction SilentlyContinue) { Invoke-EpsWaitBeat } }
                $web = try { if ($f.Web) { $wp = "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)"; @{ App = (Invoke-EpsArm -Path $wp -ApiVersion $script:EpsApi.aca -TimeoutRetry 1); Revisions = @(Get-EpsArmAll -Path "$wp/revisions" -ApiVersion $script:EpsApi.aca) } } } catch { $null }
                $ex = try { if ($ulJob) { @(Select-EpsExecutionsSince -SinceUtc $proofAt.AddMinutes(-1) -Executions @(@(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/jobs/$ulJob/executions" -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1))) } else { $null } } catch { $null }
                $pf = Get-EpsRollProof -Web $web -Executions $ex -Image $image
                $waited += [Math]::Max(1, $PollSeconds)
            } while ($pf.State -eq 'pending' -and $waited -lt ($ProofMinutes * 60))
            if ($pf.State -eq 'pending') { $pf = @{ State = 'failed'; Reason = "the new version did not finish starting within $ProofMinutes min" } }
            & $Log $(if ($pf.State -eq 'failed') { 'Warning' } else { 'Info' }) "start proof of $($Target.Version): $($pf.State) - $($pf.Reason)"
            if ($pf.State -eq 'failed') {
                $sOld = try { Get-Content -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'sql/eps-schema.sql') -Raw } catch { '' }
                $sNew = try { Get-Content -LiteralPath (Join-Path $a.Root 'SOLUTIONS/EntraPolicySuite/sql/eps-schema.sql') -Raw } catch { '' }
                # 2.1.122 review Q1: the grant lists too - a narrowed right is not add-only (the grant step revokes it)
                $gOld = try { Get-Content -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'sql/eps-grants.json') -Raw } catch { '' }
                $gNew = try { Get-Content -LiteralPath (Join-Path $a.Root 'SOLUTIONS/EntraPolicySuite/sql/eps-grants.json') -Raw } catch { '' }
                $ao = if ($resume.Done) { @{ AddOnly = $false; Reason = 'the database step of this version ran in an earlier run' } } else { Test-EpsMigrationAddOnly -OldSchema $sOld -NewSchema $sNew -OldGrants $gOld -NewGrants $gNew }
                $prevImage = "$($n.Registry).azurecr.io/$($n.Image):$RunningVersion"
                if ($ao.AddOnly) {
                    $back = [System.Collections.Generic.List[string]]::new()
                    foreach ($x in @($others) + @(if ($f.Web) { @{ name = $n.WebApp; web = $true } })) {
                        $pp = if ($x.web) { "$rg/providers/Microsoft.App/containerApps/$($x.name)" } else { "$rg/providers/Microsoft.App/jobs/$($x.name)" }; $api = if ($x.web) { $script:EpsApi.aca } else { $script:EpsApi.acajob }
                        # 2.1.125: the roll back moves the image AND its code tag (the previous version) in the same write
                        # 2.1.142 UPDATE-1.6 (h) compare-and-restore: only what THIS update set (the component runs $image) is put back -
                        # an image someone else set meanwhile is left as it is and said
                        try { $cur = Invoke-EpsArm -Path $pp -ApiVersion $api -TimeoutRetry 1
                            $curImg = "$(@($cur.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
                            if ($curImg -ne $image) { & $Log 'Warning' "roll back: $($x.name) runs $curImg, not what this update set ($image) - left as it is (UPDATE-1.6 h)"; continue }
                            $s = Set-EpsEpsContainerImage -Template $cur.properties.template -Image $prevImage
                            $rbt = if (Get-Command Get-EpsIuRollTags -ErrorAction SilentlyContinue) { Get-EpsIuRollTags -Existing $cur.tags -Code "$RunningVersion" } else { $null }
                            if ($s.Changed -or ($rbt -and $rbt.Changed)) { $rbBody = @{ properties = @{ template = $s.Template } }; if ($rbt) { $rbBody.tags = $rbt.Tags }; [void](Invoke-EpsArm -Method PATCH -Path $pp -ApiVersion $api -Body $rbBody -PollSeconds $PollSeconds -TimeoutRetry 1) }; $back.Add("$($x.name)") } catch { & $Log 'Warning' "roll back: $($x.name) could not be put back ($((("$($_.Exception.Message)") -split "`n")[0]))" }
                    }
                    $r = & $fail 'health' "ROLLED BACK to ${RunningVersion}: $($pf.Reason) ($($ao.Reason); $($back.Count) component(s) back on $prevImage; the update job stays on its version)"
                    $r.Rolled = @($rolled); $r.Patched = @($patched); $r.Image = $image; $r.RolledBack = @($back); return $r
                }
                & $Log 'Error' "ALERT update HELD: $($Target.Version) did not come up ($($pf.Reason)) and its database step is not add-only ($($ao.Reason)) - the old code is NOT put back on the changed database; Invardia support looks at it"
                $r = & $fail 'health' "HELD: $($Target.Version) did not come up ($($pf.Reason)); not rolled back - $($ao.Reason)"
                $r.Rolled = @($rolled); $r.Patched = @($patched); $r.Image = $image; $r.Held = $true; return $r
            }
        }
        # 2.1.145 DEPLOY-3 (Invardia ruling 2026-12-17): the shared image-update job runs the release image, so it is a component of
        # the release - its converge (image = THIS release's image, settings, the tags it groups by) and its read-back run HERE,
        # before the update job's own move; the update job stays last. Its own ring (no -Stage), the roll marker left to the
        # finally below (-NoPhase).
        # 2.1.158 (DEPLOY-3 as clarified 2026-12-19; REPLACES the 2.1.145 stop at 'health'): the image-update job ALONE not moved - busy (an
        # execution runs, its image is never moved under it), unreadable executions, a write that does not read back, a throw - does NOT
        # hold the update job's own move. The run names the job and never says that everything was moved; the updater's next run that
        # installs nothing moves it (Invoke-EpsImageUpdateConverge: Test-EpsIuJobBehind, with its limits). Every OTHER component left
        # behind holds the update as before (above).
        $iuWhy = ''; $iuLeft = $false
        if (Get-Command Invoke-EpsImageUpdateConverge -ErrorAction SilentlyContinue) {
            try {
                $iuDone = Invoke-EpsImageUpdateConverge -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey -NoPhase -Image $image
                foreach ($l in @($iuDone.Lines)) { if ("$l") { & $Log $(if ("$l" -like 'WARNING*') { 'Warning' } else { 'Info' }) "$l" } }
                if ("$($iuDone.State)" -in 'error', 'busy') {
                    $iuLeft = -not $iuDone.ImageOk
                    $iuWhy = if ("$($iuDone.State)" -eq 'busy') { "the image-update job is busy, its image was not moved: $(@(@($iuDone.Lines) | Where-Object { "$_" -match 'is running' })[0])" }
                             elseif ($iuLeft) { "the image-update job did not read back on this release: $(@(@($iuDone.Lines) | Where-Object { "$_" -like 'WARNING*' })[0])" }
                             else { "the image-update job is on this release, but a setting beside its image is not right: $(@(@($iuDone.Lines) | Where-Object { "$_" -like 'WARNING*' })[0])" }
                }
            } catch { $iuLeft = $true; $iuWhy = "the image-update job's converge could not run ($((("$($_.Exception.Message)") -split "`n")[0]))" }
            if (-not $iuLeft -and $iuDone.ImageOk -and "$($iuDone.State)" -ne 'off' -and -not $rolled.Contains("$($script:EpsIu.Job)")) { $rolled.Add("$($script:EpsIu.Job)") }
            if ($iuLeft) { $iuWhy = "$($script:EpsIu.Job) is not on $($Target.Version) yet ($iuWhy)" }
            if ($iuWhy) { $iuWhy = "$iuWhy - the update job's next run $(if ($iuLeft) { 'moves it' } else { 'tries again' }) (DEPLOY-3)"; try { & $Log 'Warning' $iuWhy } catch { } }
        }
        # DEPLOY-3 v2 (2.1.142; framework DEPLOY-3 "never rolls itself"): the update job's OWN image is set for its NEXT execution as
        # the LAST step - only now, after every other component was rolled, read back and its start proof passed. This execution
        # goes on in the old image. A self-move that does not take keeps the previous image and is REPORTED (the 'health' and
        # 'done' lines to Invardia); this update stays done - the next run (its VERSION still the old one) moves it again.
        $selfPath = "$rg/providers/Microsoft.App/jobs/$($f.SelfName)"
        $selfBefore = "$(@($f.Self.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
        $selfLeftN = $left.Count; $selfWhy = ''
        try { & $roll $selfPath $script:EpsApi.acajob $f.Self.properties.template $f.SelfName (Get-EpsUpdateJobSelfPatch -Job $f.Self -Key $SelfKey) }
        catch { $selfWhy = "the write failed ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        if (-not $selfWhy -and $left.Count -gt $selfLeftN) { $selfWhy = "it reads back $($left[$selfLeftN])" }
        while ($left.Count -gt $selfLeftN) { $left.RemoveAt($selfLeftN) }   # the update job is never a component left behind
        if ($selfWhy) {
            # a failed self-update keeps the PREVIOUS image: read back; on the new image after all = done; on anything else than
            # the image it had before this run = put back to that image (one write, read back by the next run)
            try {
                $sb = Invoke-EpsArm -Path $selfPath -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
                $sbImg = "$(@($sb.properties.template.containers | Where-Object { "$($_.name)" -eq 'eps' })[0].image)"
                if ($sbImg -eq $image) { $selfWhy = ''; if (-not $rolled.Contains("$($f.SelfName)")) { $rolled.Add("$($f.SelfName)") } }
                elseif ($selfBefore -and $sbImg -ne $selfBefore) { $pb = Set-EpsEpsContainerImage -Template $sb.properties.template -Image $selfBefore; [void](Invoke-EpsArm -Method PATCH -Path $selfPath -ApiVersion $script:EpsApi.acajob -Body @{ properties = @{ template = $pb.Template } } -PollSeconds $PollSeconds -TimeoutRetry 1) }
            } catch { & $Log 'Warning' "$($f.SelfName): the read-back after its own move failed ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        }
        $rollAt = ''
        if ($selfWhy) { $selfWhy = "the update job stays on its previous image $selfBefore - its own move to $($Target.Version) did not take: $selfWhy; its next run moves it (DEPLOY-3)"; & $Log 'Warning' $selfWhy }
        & $Emit 'health' 'ok' "every $(if ($iuLeft) { 'other ' })job and the web app read back on $image$(if ($iuWhy) { "; $iuWhy" })$(if ($selfWhy) { "; $selfWhy" })"
        & $Log 'Info' "updated $RunningVersion -> $($Target.Version): $($rolled.Count) components on the new image"
        # IMAGE-PRUNE (contract point 1): only here - the update read back healthy; never fails the update (point 6)
        # 2.1.76 (owner FINAL 2026-11-16, framework IMAGE-PATCH-1: "current only, no previous, ever"): this clean-up keeps
        # current + previous; the previous release's images go in the PROVEN clean-up (-OnlyCurrent) once a job succeeded on
        # the new image and no run from before the roll still runs (EPS-Updater: the update.prune-pending mark, also for a
        # normal update since 2.1.76; review B M1 - deleting at the health read-back could strand a run still on the old image)
        $pr = $null
        if ($Prune) {
            $pr = try {
                Invoke-EpsImagePruneAfterUpdate -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Version $Target.Version -FromVersion $RunningVersion `
                    -RanBefore @(if ($ranBefore.Ok) { $ranBefore.Images }) -RanBeforeReason "$($ranBefore.Reason)" -NotBefore $startedUtc -Switch "$($Prune.Switch)" -SaveRecord $Prune.SaveRecord -ReadRecord $Prune.ReadRecord -Log $Log
            } catch { @{ Ok = $false; Off = $false; Deleted = 0; Left = 0; Lines = @("image prune: $((("$($_.Exception.Message)") -split "`n")[0])"); Table = @(); Summary = 'nothing deleted' } }
        }
        # the clean-up's totals ride on 'done' (one event per stage: a repeated stage Invardia might refuse would stop the
        # run's tracking before 'done'); an incomplete clean-up says so in the text - the update itself IS healthy
        & $Emit 'done' 'ok' "$RunningVersion -> $($Target.Version)$(if ($pr) { "; image clean-up: $($pr.Summary)" })$(if ($iuLeft) { "; $($script:EpsIu.Job) is not on this release yet, the update job's next run moves it (DEPLOY-3)" } elseif ($iuWhy) { "; a setting of the image-update job is not right yet (DEPLOY-3)" })$(if ($selfWhy) { "; the update job stays on its previous image (DEPLOY-3)" })"
        # ~~2.1.124: the image-update converge ran HERE, after 'done' and after the update job's own move~~ MOVED 2.1.145
        # (framework DEPLOY-3, Invardia 2026-12-17): it runs before the update job's own move, above
        # UPLINK-SLOT-1 (framework §8.4, 2.1.48): the support link is started NOW on the new image (as this identity - the
        # tick may not), so its heartbeat reports the new version within minutes, not at the next 4-hourly slot. Never fails
        # the update: a start that does not go = the next normal run reports it.
        $ulName = @(@($f.Jobs) | ForEach-Object { "$($_.name)" } | Where-Object { $_ -eq 'caj-eps-uplink' })[0]
        if ($ulName -and -not $ulProofStarted) {
            try { [void](Invoke-EpsArm -Method POST -Path "$rg/providers/Microsoft.App/jobs/$ulName/start" -ApiVersion $script:EpsApi.acajob -Body @{} -WaitSeconds 60); & $Log 'Info' "support link: started now on $($Target.Version) - the new version goes to Invardia within minutes (UPLINK-SLOT-1)" }
            catch { & $Log 'Warning' "support link: not started now ($((("$($_.Exception.Message)") -split "`n")[0])) - its next run reports $($Target.Version)" }
        }
        return @{ Ok = $true; Step = 'done'; Reason = "updated to $($Target.Version)"; Rolled = @($rolled); Patched = @($patched); Image = $image; Prune = $pr; Resent = @($resent); SelfUpdate = $(if ($selfWhy) { $selfWhy } else { 'ok' }); ImageUpdateJob = $(if ($iuWhy) { $iuWhy } else { 'ok' }); ImageUpdateLeft = [bool]$iuLeft; Resumed = [bool]$resume.Done; ChangedScopes = $a.ChangedScopes }
    } catch {
        $msg = "$((("$($_.Exception.Message)") -split "`n")[0])"
        if ($step -eq 'apply' -and $rollAt) {
            # 2.1.17: which component, and which are on which version while the install is mixed (the run record says it)
            $r = & $fail 'apply' "$rollAt`: $msg$(if ($resent.Count) { " (after $($resent.Count) call(s) sent once more)" }) - $(Get-EpsMixedRollText -Rolled @($rolled) -All $allLabels -Version $Target.Version -From $RunningVersion -Unknown $rollAt)"
            $r.Rolled = @($rolled); $r.Patched = @($patched); $r.Image = $image; $r.Mixed = $true; return $r
        }
        return (& $fail $step $msg)
    } finally {
        # 2.1.76 (2.1.75 re-review A L1): a guard with Hold set is NOT cleared here - the caller's revision step
        # (Complete-EpsSwapRevisions -RollGuard) runs inside the mark and clears it after (Held tells it the mark is ours)
        if ($guardHeld -and $RollGuard.Hold) { $RollGuard.Held = $true }
        elseif ($guardHeld) { try { & $RollGuard.SetMine $false } catch { & $Log 'Warning' "roll guard: the mark could not be cleared ($((("$($_.Exception.Message)") -split "`n")[0])) - it runs out on its own" } }
        # SHARED-IMAGE-JOB-MERGE-1 (b): the roll marker back to idle on every way out (a run that dies here is set idle by the
        # update job's next run that installs nothing - Invoke-EpsImageUpdateConverge)
        if ($iuRolling) { $iuPh = Set-EpsIuUpdaterPhase -JobPath $iuRolling -Phase 'idle'; if (-not $iuPh.Ok) { & $Log 'Warning' $iuPh.Line } }
        $script:EpsArmNotice = $savedNotice; if ($work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue } }
}

# ---------------------------------------------------------------------------------------------------- IMAGE-PRUNE
# OWNER DECISION 2026-11-12 (framework IMAGE-PATCH-1 "IMAGE-PRUNE"; "why woud we need to keep old images" -> "agreed"):
# each install's OWN registry keeps only the current release + 1 previous image. [REPLACED 2.1.76 by the owner's FINAL
# 2026-11-16 decision "current only, no previous, ever": only what runs now is kept, after a normal update too] Defender scans every STORED image, so old
# ones keep listing old CVEs; the rollback moves down one version (an older one rebuilds from its release).
# 2.1.12 = the framework IMAGE-PRUNE CONTRACT (Invardia 3bc5e5bf; owner 2026-11-12: "prune images must be part of the
# framework" / "we cannot loose a single row of data. stability + data quality is prio 1"):
#   1 only after an update read back healthy, inside the update hold; the switch EPS_Updater_ImagePrune on the update job
#     (default on; 'off' = nothing deleted, said) - set by Invardia through the Support app, kept by an install run
#   2 kept = what the install RECORDS: every image a job / the web app / an active revision ran BEFORE the roll and runs
#     AFTER it, written as the release record (eps.Setting update.release-record) BEFORE the first delete; every child
#     manifest of a kept index; every referrer of a kept image (subject = it: Defender's scan attestations and their
#     signatures, found live 2026-11-12 - 2.1.13); every image whose layers prefix a kept image (a base). Not recorded = delete NOTHING; any
#     image that cannot be read = kept with its (unknowable) bases, i.e. nothing deleted in that repository
#   3 only the install's own registry, only eps-engine + signin-front, REST only
#   4 every registry call is watchdog progress (STALL-1 Step), so the run's progress moves at least once a minute
#   5 per repository a BEFORE line ("N images, K kept, D to delete") and an AFTER line ("d deleted, L left"), each logged
#     at once; the totals go to the run summary, the audit trail and the update run to Invardia
#   6 never fails the update; at most $script:EpsPruneMaxPerRepo deletes per repository per update (the rest: the next one)
$script:EpsPruneRepos = @('eps-engine', 'signin-front')   # the ONLY repositories ever pruned (the install's own images)
$script:EpsPruneMaxPerRepo = 100                           # a large backlog spans updates (contract point 6)
$script:EpsPruneSwitch = 'EPS_Updater_ImagePrune'          # the switch's name: an env var on the update job
$script:EpsReleaseRecordSetting = 'update.release-record'  # eps.Setting: the durable release record (contract point 2)
$script:EpsManifestAccept = 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'

function Step-EpsPruneProgress {
    # contract point 4: a registry call is progress for this run's watchdog (EPS-Watchdog.ps1); never throws
    if ($script:EpsWatchOn) { try { [EpsRunWatchdog]::Step() } catch { } }
}

function Get-EpsShortDigest {
    # PURE. 'sha256:<hex>' -> 'sha256:<first 12>' (-Bare: '<first 12>') for a log line; never throws on a short or odd value
    param([AllowEmptyString()][string]$Digest, [switch]$Bare)
    $d = "$Digest"; $h = if ($d.StartsWith('sha256:')) { $d.Substring(7) } else { $d }
    $h = $h.Substring(0, [Math]::Min(12, $h.Length))
    if ($Bare) { $h } else { "sha256:$h" }
}

function ConvertTo-EpsImageVersion {
    # PURE. A version tag (2.1.10, 2.1.5.1) -> [version]; anything else $null.
    param([string]$Tag)
    if ("$Tag" -match '^\d+(\.\d+){2,3}$') { try { return [version]$Tag } catch { } }   # 3 or 4 parts only - a release
    $null
}

function Get-EpsPruneSwitch {
    # PURE. The switch's value -> 'on' | 'off'. Only an explicit off / false / 0 / no turns it off (framework default on).
    param([AllowEmptyString()][string]$Value)
    if ("$Value".Trim() -match '^(?i:off|false|0|no|disabled)$') { 'off' } else { 'on' }
}

function ConvertFrom-EpsImageRef {
    # PURE. '<login>/<repo>:<tag>' or '<login>/<repo>@sha256:<hex>' on THIS registry -> @{ Repo; Tag; Digest }; else $null.
    param([AllowEmptyString()][string]$Ref, [Parameter(Mandatory)][string]$LoginServer)
    $r = "$Ref".Trim()
    $p = "$LoginServer".ToLowerInvariant() + '/'
    if (-not $r.ToLowerInvariant().StartsWith($p)) { return $null }
    $rest = $r.Substring($p.Length)
    if ($rest -match '^([a-z0-9][a-z0-9._/-]*)@(sha256:[0-9a-f]{64})$') { return @{ Repo = $Matches[1]; Tag = ''; Digest = $Matches[2] } }
    if ($rest -match '^([a-z0-9][a-z0-9._/-]*):([A-Za-z0-9_][A-Za-z0-9._-]{0,127})$') { return @{ Repo = $Matches[1]; Tag = $Matches[2]; Digest = '' } }
    $null
}

function Get-EpsTemplateImages {
    # PURE. Every container image of the given ARM objects (jobs, apps, revisions: properties.template.containers).
    param([object[]]$Items = @())
    @(foreach ($i in @($Items)) { foreach ($c in @($i.properties.template.containers) + @($i.properties.template.initContainers)) { if ($c -and "$($c.image)") { "$($c.image)" } } }) | Select-Object -Unique
}

function Get-EpsInstallRunningImages {
    <#
      What the install RUNS now (contract point 2), read from Azure as the updater: every container image of every job of
      the product in its resource group, of the web app, and of each ACTIVE revision of the web app. Reads only. Never
      throws: @{ Ok; Images; Reason } - not Ok = the caller deletes nothing.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    try {
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        # EVERY job and container app in the group (any product tag: an image of this registry counts wherever it runs),
        # every page; each app's ACTIVE revisions (every page)
        $jobs = @(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob)
        $apps = @(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/containerApps" -ApiVersion $script:EpsApi.aca)
        $items = [System.Collections.Generic.List[object]]::new(); foreach ($j in $jobs + $apps) { if ($j) { $items.Add($j) } }
        $revs = 0
        foreach ($a in $apps) {
            if (-not "$($a.name)") { continue }
            foreach ($r in @(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/containerApps/$($a.name)/revisions" -ApiVersion $script:EpsApi.aca)) { if ($r -and $r.properties.active) { $items.Add($r); $revs++ } }
        }
        $img = @(Get-EpsTemplateImages -Items @($items))
        if (-not $img.Count) { return @{ Ok = $false; Images = @(); Reason = 'no job or app image could be read' } }
        @{ Ok = $true; Images = $img; Reason = "$($jobs.Count) job(s), $($apps.Count) app(s), $revs active revision(s)" }
    } catch { @{ Ok = $false; Images = @(); Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}

function Get-EpsArmAll {
    # Every item of an ARM list, following nextLink (its own api-version is dropped - Invoke-EpsArm adds it). Throws when a
    # page fails or the list does not end (an incomplete list never drives a delete). -TimeoutRetry: passed to every page's
    # Invoke-EpsArm (2.1.123 review: the reads that had -TimeoutRetry 1 before the paging keep it).
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ApiVersion, [int]$TimeoutRetry = 0)
    $out = [System.Collections.Generic.List[object]]::new(); $p = $Path; $pages = 0
    $tr = if ($TimeoutRetry -gt 0) { @{ TimeoutRetry = $TimeoutRetry } } else { @{} }
    while ($p) {
        if (++$pages -gt 50) { throw "the list $Path did not end after 50 pages" }
        $b = Invoke-EpsArm -Path $p -ApiVersion $ApiVersion @tr
        foreach ($x in @($b.value)) { if ($x) { $out.Add($x) } }
        $nl = "$($b.nextLink)".Trim()   # 2.1.123 review: only ARM itself - a nextLink to any other host THROWS (never followed, never read as the end)
        $p = if (-not $nl) { $null } elseif ($nl -match '^https://management\.azure\.com/') { [regex]::Replace($nl, '([?&])api-version=[^&]*&?', '$1').TrimEnd('?', '&') } else { throw "the list $($Path) gave a next page on another host - refused" }
    }
    @($out)
}

function ConvertFrom-EpsHttpBody {
    # PURE. A response body as text: Invoke-WebRequest hands back a non-text media type (application/vnd.oci...+json) as
    # bytes, which [string] turns into '123 34 ...'; that is decoded as UTF-8
    param($Body)
    if ($Body -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($Body) }
    $s = "$Body"
    if ($s -match '^\d{1,3}( \d{1,3})+$') { try { return [Text.Encoding]::UTF8.GetString([byte[]]@($s -split ' ' | ForEach-Object { [byte]$_ })) } catch { } }
    $s
}

function Select-EpsImagePrune {
    <#
      PURE (contract point 2). One repository's manifests (@{ digest; tags; createdTime; mediaType; layers; children;
      readOk }) + what the install RECORDS for it (-Recorded: @(@{ Tag; Digest })) -> what is kept (each with WHY) and
      what is deleted. Kept: the recorded images, any tag that is not a release version, any version newer than
      -CurrentVersion, anything created at or after -NotBefore (built during this update) or without a creation time - and
      then, until stable, every child manifest of a kept index, every index holding a kept child, every image whose layer
      list is a prefix of a kept image's (a base). Nothing recorded, a recorded image missing from the registry or ANY image
      that cannot be read (its bases unknown) = Ok $false and NOTHING deleted. At most -Max deletes (oldest first); the
      rest = Deferred.
      Returns @{ Ok; Reason; Keep (@{ digest; tags; why }); Delete (@{ digest; tags; createdTime }); Deferred; Counts }.
    #>
    param([object[]]$Manifests = @(), [object[]]$Recorded = @(), [object[]]$KeepIfPresent = @(), [string]$CurrentVersion = '', $NotBefore = $null, [int]$Max = 100)
    $none = { param($why) @{ Ok = $false; Reason = $why; Keep = @($Manifests | ForEach-Object { @{ digest = "$($_.digest)"; tags = @($_.tags); why = 'nothing pruned' } }); Delete = @(); Deferred = 0
                             Counts = @{ Images = @($Manifests).Count; Kept = @($Manifests).Count; Recorded = 0; Children = 0; Referrers = 0; Bases = 0; Extra = 0; ToDelete = 0 } } }
    $ms = @($Manifests | Where-Object { $_ -and "$($_.digest)" })
    $rec = @($Recorded | Where-Object { $_ -and ("$($_.Tag)" -or "$($_.Digest)") })
    if (-not $rec.Count) { return (& $none 'the install records no image in this repository - nothing deleted') }
    $byD = @{}; foreach ($m in $ms) { $byD["$($m.digest)"] = $m }
    $why = [ordered]@{}
    foreach ($r in $rec) {
        $m = if ("$($r.Digest)") { $byD["$($r.Digest)"] } else { @($ms | Where-Object { @($_.tags) -ccontains "$($r.Tag)" })[0] }   # registry tags are case-sensitive
        if (-not $m) { return (& $none "the recorded image $(if ("$($r.Tag)") { ":$($r.Tag)" } else { (Get-EpsShortDigest $r.Digest) }) is not in the registry - nothing deleted (never a guess)") }
        if (-not $why.Contains("$($m.digest)")) { $why["$($m.digest)"] = 'recorded (runs now or ran before this update)' }
    }
    # -KeepIfPresent: the last release record's images - kept when they are there, never a reason to stop when gone
    foreach ($r in @($KeepIfPresent | Where-Object { $_ -and ("$($_.Tag)" -or "$($_.Digest)") })) {
        $m = if ("$($r.Digest)") { $byD["$($r.Digest)"] } else { @($ms | Where-Object { @($_.tags) -ccontains "$($r.Tag)" })[0] }
        if ($m -and -not $why.Contains("$($m.digest)")) { $why["$($m.digest)"] = 'recorded (in the last release record)' }
    }
    $nRec = $why.Count
    # an image that cannot be read: it is kept, and so are its bases - which cannot be known, so nothing in this
    # repository is deleted (contract point 2; the next update reads it again)
    $unread = @($ms | Where-Object { -not $_.readOk })
    if ($unread.Count) { return (& $none "$($unread.Count) image(s) could not be read ($(@($unread | Select-Object -First 3 | ForEach-Object { (Get-EpsShortDigest $_.digest) }) -join ', ')) - their bases are unknown, nothing deleted") }
    $cv = ConvertTo-EpsImageVersion $CurrentVersion
    $nb = if ($NotBefore) { try { [datetimeoffset]$NotBefore } catch { $null } } else { $null }
    # kept on their own: a tag that is not a release version, a newer version, built during this update, no creation time
    $nExtra = 0
    foreach ($m in $ms) {
        $d = "$($m.digest)"; if ($why.Contains($d)) { continue }
        $tags = @($m.tags | Where-Object { "$_" })
        $ct = try { [datetimeoffset]"$($m.createdTime)" } catch { $null }
        $w = if (@($tags | Where-Object { -not (ConvertTo-EpsImageVersion $_) }).Count) { "tag $(@($tags | Where-Object { -not (ConvertTo-EpsImageVersion $_) })[0]) is not a release version" }
             elseif ($cv -and @($tags | Where-Object { (ConvertTo-EpsImageVersion $_) -gt $cv }).Count) { "newer than the current $CurrentVersion" }
             elseif (-not $ct) { 'its creation time is not known' }
             elseif ($nb -and $ct -ge $nb) { 'built during this update' }
             else { '' }
        if ($w) { $why[$d] = $w; $nExtra++ }
    }
    $nChild = 0; $nBase = 0; $nRef = 0
    # the kept set grows until it is stable: children of kept indexes, indexes of kept children, bases of kept images
    do {
        $grew = $false
        foreach ($d in @($why.Keys)) {
            $k = $byD[$d]
            foreach ($c in @($k.children)) { if ("$c" -and -not $why.Contains("$c") -and $byD.ContainsKey("$c")) { $why["$c"] = "child manifest of the kept $(Get-EpsShortDigest $d)"; $nChild++; $grew = $true } }
        }
        $keptLayers = @(foreach ($d in @($why.Keys)) { $k = $byD[$d]; if ($k -and @($k.layers).Count) { , @{ D = $d; L = @($k.layers) } } })
        foreach ($m in $ms) {
            $d = "$($m.digest)"; if ($why.Contains($d)) { continue }
            # a referrer (an OCI manifest whose subject is a kept image: Defender's scan attestation, a signature) stays with it
            if ("$($m.subject)" -and $why.Contains("$($m.subject)")) { $why[$d] = "a referrer (signature / scan) of the kept $(Get-EpsShortDigest $m.subject)"; $nRef++; $grew = $true; continue }
            $kc = @(@($m.children) | Where-Object { $why.Contains("$_") })
            if ($kc.Count) { $why[$d] = "an index of the kept $(Get-EpsShortDigest $kc[0])"; $nChild++; $grew = $true; continue }
            $L = @($m.layers)
            if ($L.Count) {
                foreach ($k in $keptLayers) {
                    if ($k.L.Count -ge $L.Count) { $same = $true; for ($i = 0; $i -lt $L.Count; $i++) { if ("$($L[$i])" -ne "$($k.L[$i])") { $same = $false; break } }
                        if ($same) { $why[$d] = "a base of the kept $(Get-EpsShortDigest $k.D)"; $nBase++; $grew = $true; break } }
                }
            }
        }
    } while ($grew)
    $cand = [System.Collections.Generic.List[object]]::new()
    foreach ($m in $ms) {
        $d = "$($m.digest)"; if ($why.Contains($d)) { continue }
        $ct = try { [datetimeoffset]"$($m.createdTime)" } catch { $null }
        $cand.Add(@{ digest = $d; tags = @($m.tags | Where-Object { "$_" }); createdTime = "$($m.createdTime)"; At = $ct })
    }
    $sorted = @($cand | Sort-Object { if ($_.At) { $_.At.UtcDateTime } else { [datetime]::MaxValue } })
    $del = @($sorted | Select-Object -First ([Math]::Max(0, $Max)) | ForEach-Object { @{ digest = $_.digest; tags = $_.tags; createdTime = $_.createdTime } })
    $keep = @(foreach ($d in $why.Keys) { @{ digest = $d; tags = @($byD[$d].tags); why = $why[$d] } })
    @{ Ok = $true; Reason = "keeps $nRec recorded image(s) + $nChild child/index + $nRef referrer(s) + $nBase base(s) + $nExtra other"; Keep = $keep; Delete = $del; Deferred = [Math]::Max(0, $sorted.Count - $del.Count)
       Counts = @{ Images = $ms.Count; Kept = $keep.Count; Recorded = $nRec; Children = $nChild; Referrers = $nRef; Bases = $nBase; Extra = $nExtra; ToDelete = $sorted.Count } }
}

function Select-EpsExecutionsSince {
    # PURE. Of a job's executions those started at or after -SinceUtc, the newest first. The time is read the same in every culture; one that cannot be read is left out
    param([object[]]$Executions = @(), [Parameter(Mandatory)][datetime]$SinceUtc)
    $at = { param($x) $d = [datetime]::MinValue; if ([datetime]::TryParse("$($x.properties.startTime)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$d)) { $d } }
    @($Executions | Where-Object { $_ -and ($s = & $at $_) -and $s -ge $SinceUtc.ToUniversalTime() } | Sort-Object { & $at $_ } -Descending)
}

function Test-EpsSecurityReleaseMarker {
    <#
      PURE (reads one file). 2.1.38, framework SECURE-WEB-1 point 6c (owner 2026-11-14: "stop and update the moment each
      release passes ring 0"; Invardia 2026-11-15): the signed package's tools/eps-engine/security-release.json
      { security: true, version } marks a SECURITY release - the update then rolls at once (24x7, no owner click) instead of
      waiting for running work; 2.1.150 RUN-ON-1: it stops nothing (running work finishes on its image), and only when its database
      step only adds (else it waits between runs like every update). Bound to THIS release; anything else = the normal wait.
      @{ Security; Reason }.
    #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Version)
    $p = Join-Path $Root 'tools\eps-engine\security-release.json'
    if (-not (Test-Path -LiteralPath $p)) { return @{ Security = $false; Reason = 'not marked as a security release' } }
    $j = try { Get-Content -LiteralPath $p -Raw | ConvertFrom-Json } catch { $null }
    if (-not $j -or $j.security -isnot [bool] -or -not $j.security) { return @{ Security = $false; Reason = 'the security marker cannot be read' } }
    if ("$($j.version)" -ne $Version) { return @{ Security = $false; Reason = "the security marker names $($j.version), not this release ($Version)" } }
    @{ Security = $true; Reason = "a SECURITY release ($Version): no wait, nothing stopped - running work finishes on its image (SECURE-WEB-1 point 6c, RUN-ON-1)" }
}

# ~~Stop-EpsRunningWorkForSecurity (2.1.38: a security release stopped every running work execution)~~ REMOVED 2.1.150 RUN-ON-1 (owner:
# "running jobs will continue to run, as we rip and replace the image") - an update never cancels or restarts running work

function Test-EpsExecutionRecent {
    # PURE. An execution's startTime (text / DateTime / empty) is within the last 7 days (the jobs' longest timeout); none = $true
    param($StartTime, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Days = 7)
    if (-not "$StartTime".Trim()) { return $true }
    $st = [datetimeoffset]::MinValue
    if ($StartTime -is [datetime]) { return (([datetime]$StartTime).ToUniversalTime() -gt $NowUtc.ToUniversalTime().AddDays(-$Days)) }
    if (-not [datetimeoffset]::TryParse("$StartTime", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$st)) { return $true }
    $st.UtcDateTime -gt $NowUtc.ToUniversalTime().AddDays(-$Days)
}
function Get-EpsArmPaged {
    # Every item of an ARM list through an -Arm { param($method, $path) } seam, following nextLink (Get-EpsArmAll's rule: its
    # api-version is dropped - the seam adds it). Throws when a page fails or the list does not end after 50 pages.
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$Path)
    $out = [System.Collections.Generic.List[object]]::new(); $p = $Path; $pages = 0
    while ($p) {
        if (++$pages -gt 50) { throw "the list $Path did not end after 50 pages" }
        $b = & $Arm 'GET' $p
        foreach ($x in @($b.value)) { if ($x) { $out.Add($x) } }
        $nl = "$($b.nextLink)".Trim()   # 2.1.123 review: only ARM itself - a nextLink to any other host THROWS (never followed, never read as the end)
        $p = if (-not $nl) { $null } elseif ($nl -match '^https://management\.azure\.com/') { [regex]::Replace($nl, '([?&])api-version=[^&]*&?', '$1').TrimEnd('?', '&') } else { throw "the list $($Path) gave a next page on another host - refused" }
    }
    $out.ToArray()   # (enumerated: the callers collect it with @())
}

function Get-EpsForceOtherUpdateRuns {
    <#
      UPDATE-NOW-FORCE-1 review round 8 X1 (b): before a forced run takes the order it asks ARM - as the updater identity, the
      list read IN FULL - whether ANOTHER execution of the update job is active (any status but Stopped / Succeeded / Failed,
      no endTime, started within 7 days). -Self = this execution's own name ($env:CONTAINER_APP_JOB_EXECUTION_NAME); not known
      = not read (it cannot tell itself from another). Never throws: @{ Read; Active (names); Reason }.
    #>
    param([Parameter(Mandatory)][string]$JobsPath, [Parameter(Mandatory)][string]$ApiVersion, [string]$Self = "$env:CONTAINER_APP_JOB_EXECUTION_NAME",
          [Parameter(Mandatory)][string[]]$UpdateJob, [scriptblock]$Arm, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not "$Self".Trim()) { return @{ Read = $false; Active = @(); Reason = 'this execution''s own name is not known (CONTAINER_APP_JOB_EXECUTION_NAME)' } }
    if (-not $Arm) { $Arm = { param($m, $p, $b) Invoke-EpsArm -Method $m -Path $p -ApiVersion $ApiVersion -Body $b }.GetNewClosure() }
    $ended = @('Stopped', 'Succeeded', 'Failed')
    # round 10 AG L1: every name given (the standard AND the legacy update job - a half-renamed install has both) is read and the
    # executions merged; a job that is not there (404 / not found) is skipped. Not read = a list failed, or no name exists at all.
    $ex = [System.Collections.Generic.List[object]]::new(); $found = @()
    foreach ($uj in @($UpdateJob | Where-Object { "$_".Trim() } | Select-Object -Unique)) {
        try { foreach ($x in @(Get-EpsArmPaged -Arm $Arm -Path "$JobsPath/$uj/executions")) { $ex.Add($x) }; $found += $uj }
        catch {
            $em = (("$($_.Exception.Message)") -split "`n")[0]
            if ($em -match '(?i)\b404\b|ResourceNotFound|NotFound') { continue }
            return @{ Read = $false; Active = @(); Reason = "the executions of $uj could not be read in full: $em" }
        }
    }
    if (-not $found.Count) { return @{ Read = $false; Active = @(); Reason = "no update job was found ($(@($UpdateJob) -join ', '))" } }
    $act = @($ex | Where-Object { $_ -and "$($_.name)" -ne "$Self" -and "$($_.properties.status)" -notin $ended -and -not "$($_.properties.endTime)".Trim() -and (Test-EpsExecutionRecent -StartTime $_.properties.startTime -NowUtc $NowUtc) } | ForEach-Object { "$($_.name) ($($_.properties.status))" })
    @{ Read = $true; Active = $act; Reason = $(if ($act.Count) { "another update execution is active: $($act -join ', ')" } else { "no other update execution is active ($($ex.Count) read from $($found -join ' + '))" }) }
}

function Get-EpsForceUpdateExecutions {
    <#
      Round 9 AF H1: the forced run's ARM read at its REAL call site - the update job's Azure resource name resolved per install
      exactly as every other updater ARM call does (Get-EpsAcaJobResourceName -Key 'caj-eps-update' over Resolve-EpsInstallNames:
      'caj-eps-updater' since 2.0.55, the legacy name on older installs); 'caj-eps-update' is the queue key only. -Names / -Arm
      are seams. Never throws: Get-EpsForceOtherUpdateRuns's answer, or Read = $false when the names cannot be resolved.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, $Names, [scriptblock]$Arm, [string]$Self = "$env:CONTAINER_APP_JOB_EXECUTION_NAME")
    try { $n = if ($Names) { $Names } else { Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } }
    catch { return @{ Read = $false; Active = @(); Reason = "the update job's name could not be resolved: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    $api = if ($script:EpsApi -and "$($script:EpsApi.acajob)") { "$($script:EpsApi.acajob)" } else { '2025-01-01' }
    $p = @{ JobsPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs"; ApiVersion = $api; UpdateJob = @((Get-EpsAcaJobResourceName -Names $n -Key 'caj-eps-update'), 'caj-eps-updater', 'caj-eps-update'); Self = $Self }
    if ($Arm) { $p.Arm = $Arm }
    Get-EpsForceOtherUpdateRuns @p
}

function Close-EpsForceDeadUpdateRuns {
    <#
      Round 8 X1 (b) + AC L1 + AD L2: ONLY after ARM showed no other active update execution - the Update rows that still read
      Running and show no life (started 120 min or more ago, no progress for 45 min or more, never this run's own) are closed
      by their RunId, each a compare-and-set that re-checks all of that. They end 'Cancelled' with the words
      $script:EpsForce.DeadRunText: never counted as a failed update run (the roll retry, the uplink's update LastRun and the
      stop alert leave that text out; a Cancelled run never counts in a failure streak). @{ Closed; Lines }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, $Self, [datetime]$NowUtc = [datetime]::UtcNow)
    $lines = [System.Collections.Generic.List[string]]::new(); $closed = 0
    $h = if ($script:EpsForce -and $script:EpsForce.DeadRunText) { "$($script:EpsForce.DeadRunText)" } else { 'stalled: died with no progress - closed for an urgent update from Invardia support' }
    $sg = [guid]::Empty; [void][guid]::TryParse("$Self", [ref]$sg)
    $p = @{ me = $sg; t = $NowUtc.AddMinutes(-120); q = $NowUtc.AddMinutes(-45); n = $NowUtc }
    $cond = "Job = N'Update' AND Status = N'Running' AND EndedAtUtc IS NULL AND RunId <> @me AND StartedAtUtc <= @t AND (ProgressAtUtc IS NULL OR ProgressAtUtc <= @q OR ProgressAtUtc > @n)"
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT TOP (5) RunId, StartedAtUtc FROM eps.Run WHERE $cond ORDER BY StartedAtUtc")) {
            $pp = $p.Clone(); $pp.id = $r.RunId; $pp.h = $h
            $c = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $pp -Query "UPDATE eps.Run SET Status = N'Cancelled', EndedAtUtc = @n, HeldReason = @h WHERE RunId = @id AND $cond") } catch { 0 }
            if ($c -eq 1) { $closed++; $lines.Add("update run $($r.RunId) read Running since $(([datetime]$r.StartedAtUtc).ToString('yyyy-MM-dd HH:mm'))Z with no update execution behind it and no progress - closed ($h)") }
        }
    } catch { $lines.Add("WARNING the dead update runs could not be read: $((("$($_.Exception.Message)") -split "`n")[0])") }
    @{ Closed = $closed; Lines = @($lines) }
}

function Invoke-EpsForceCancel {
    <#
      UPDATE-NOW-FORCE-1 (framework §8.18 "a forced update is DONE only when ..."): the owner's "stop the run and update",
      through EPS's own cancel path, as the updater identity (Contributor on the resource group - no new right). Called only
      after the order is confirmed with Invardia and the ring's release checked. Each round:
        1. every queued request of a work job (Pending / Dispatched) is closed 'Refused' "cancelled by a forced update" - a
           queued run would start the moment the running one is stopped (a configuration change's queued request is kept);
        2. every ACTIVE execution of a work job is stopped once (Stop-EpsStuckJobExecution's call). Active = any status
           but Stopped, Succeeded or Failed (Running, Processing, Degraded, Unknown ... still run - as ROLL-HUNG-1);
        3. the executions are READ BACK; a job whose executions all read back ended gets its Running eps.Run rows closed
           'Cancelled' "cancelled by a forced update" (2.1.81, Invardia: reported as cancelled, never failed);
        4. once EVERY work execution reads back ended (and the job list was read), every Running run row of a non-kept job
           is closed 'Cancelled' too (rows without a job of their own: TamperRestore from caj-eps-tamper, Undo, orphans),
           and every Running request of a stopped job (the Config job's included) is closed at once with that text;
      until no work execution and no work run row runs, at most -WaitMinutes. The update hold (set before this) keeps the
      engine from starting anything new. Kept, as for every update: the update job itself, the database setup job, the
      tick / wake, the support jobs and the Invardia support link (framework UPLINK-SLOT-1).
      Never throws: @{ Ok; Stopped; Requests; Rows; Running (what still runs); Lines }. -Arm { param($method, $path) },
      -Sleep, -Now are seams.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$JobsPath, [Parameter(Mandatory)][string]$ApiVersion,
          [string]$Why = '', [scriptblock]$Arm, [int]$WaitMinutes = $(if ($script:EpsForce) { [int]$script:EpsForce.CancelWaitMinutes } else { 10 }),
          [int]$PollSeconds = $(if ($script:EpsForce) { [int]$script:EpsForce.CancelPollSeconds } else { 15 }),
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [scriptblock]$Now = { [datetime]::UtcNow }, [scriptblock]$Log = { param($l, $m) },
          # review round 4 M L5: the order's raisedAt - only the CURRENT work's rows (started within 12 h before it, or after) are
          # closed Cancelled and waited for; an older dead row keeps the existing dead-row handling (the stall watch, the run limit)
          [string]$RaisedAt = '')
    if (-not $Arm) { $Arm = { param($m, $p, $b) Invoke-EpsArm -Method $m -Path $p -ApiVersion $ApiVersion -Body $b }.GetNewClosure() }
    # round 7 W2 (AB M2; framework §8.18 point 8 - ARM pages job lists at 20): every list is read IN FULL, following nextLink
    # (Get-EpsArmAll's rule, through the -Arm seam). A page that fails, or a list that does not end, throws - the caller then
    # counts the list as not read: nothing is closed Cancelled on it and "nothing runs" is never said
    $armAll = { param($p0) Get-EpsArmPaged -Arm $Arm -Path $p0 }
    # N L3 (Invardia accepted, round 4): the hybrid worker's QUEUED AD writes (eps.WorkPackage) of a cancelled tagging run are left
    # as they are - the engine holds no UPDATE on eps.WorkPackage and no new right is added; they were decided before the
    # cancel, and the worker applies them as EPS's own writes (the tamper monitor reads them as such)
    $rowFrom = try { [datetime]::Parse("$RaisedAt", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal).AddHours(-12) } catch { (& $Now).AddHours(-12) }
    $keepAca = @('caj-eps-updater', 'caj-eps-update', 'caj-eps-dbinit', 'caj-eps-uplink', 'caj-eps-tick', 'caj-eps-wake', 'caj-eps-engine', 'caj-eps-support', 'caj-eps-supportread', 'caj-eps-support-query')
    $keepJob = @('Update', 'Tick', 'Wake', 'Uplink', 'DbInit', 'SupportAccess', 'SupportRead', 'Support')
    $ended = @('Stopped', 'Succeeded', 'Failed')
    $base = if ($script:EpsForce) { "$($script:EpsForce.Text)" } else { 'cancelled by an urgent update from Invardia support' }
    $text = "$base$(if ("$Why".Trim()) { ": $("$Why".Trim())" })"; if ($text.Length -gt 900) { $text = $text.Substring(0, 897) + '...' }
    $lines = [System.Collections.Generic.List[string]]::new(); $stopped = 0; $requests = 0; $rows = 0; $told = @{}
    $byAca = @{}; foreach ($d in @(Get-EpsDefaultJobSchedule)) { $byAca["$($d.AcaJobName)"] = "$($d.Job)" }
    $kj = ($keepJob | ForEach-Object { "N'$_'" }) -join ', '
    $start = & $Now; $running = @(); $lastDispatched = $null; $cfgStopped = $false
    while ($true) {
        $running = [System.Collections.Generic.List[string]]::new(); $execActive = $false; $listed = $true
        # 1. the queue first - a DISPATCHED request's message is on its job's queue already: the job-entry hold rule ends the run it
        # starts, and this cancel keeps reading the executions for 2 queue polls (60 s) after it (review round 2 R4)
        try {
            $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = "$text - ask again after the update" } -Query "UPDATE eps.JobRequest SET Status = 'Refused', StatusText = @t, SignedToken = NULL, UpdatedAtUtc = SYSUTCDATETIME() WHERE Status = 'Pending' AND Job NOT IN ($kj, N'Config')")
            $nd = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = "$text - ask again after the update" } -Query "UPDATE eps.JobRequest SET Status = 'Refused', StatusText = @t, SignedToken = NULL, UpdatedAtUtc = SYSUTCDATETIME() WHERE Status = 'Dispatched' AND Job NOT IN ($kj, N'Config')")
            if ($nd -gt 0) { $lastDispatched = & $Now }
            if (($n + $nd) -gt 0) { $requests += ($n + $nd); $lines.Add("$($n + $nd) queued request(s) cancelled$(if ($nd -gt 0) { " ($nd already handed to their job's queue)" })") }
        } catch { $lines.Add("WARNING the queued requests could not be cancelled: $((("$($_.Exception.Message)") -split "`n")[0])") }
        # 2 + 3. the executions, read back per job
        $jobs = @()
        try { $jobs = @(@(& $armAll $JobsPath) | ForEach-Object { "$($_.name)" } | Where-Object { $_ -like 'caj-eps-*' -and $keepAca -notcontains $_ }) }
        catch { $listed = $false; $lines.Add("WARNING the jobs could not be listed: $((("$($_.Exception.Message)") -split "`n")[0])"); $running.Add('(the jobs could not be listed)') }
        foreach ($j in $jobs) {
            $ex = $null
            # review round 2 D L1: active = not ended by its status, no endTime, started within the jobs' longest timeout (7 days) -
            # an old Unknown / Degraded entry in the history never fails a force
            try { $ex = @(@(& $armAll "$JobsPath/$j/executions") | Where-Object { $_ -and "$($_.properties.status)" -notin $ended -and -not "$($_.properties.endTime)".Trim() -and (Test-EpsExecutionRecent -StartTime $_.properties.startTime -NowUtc (& $Now)) }) }
            catch { $listed = $false; $running.Add("$j (its executions could not be read)"); continue }
            foreach ($e in $ex) {
                $en = "$($e.name)"; $execActive = $true
                $running.Add("$j/$en ($("$($e.properties.status)"))")
                if ($told.ContainsKey("$j/$en")) { continue }
                $told["$j/$en"] = $true
                # review round 2 C L1: a refused stop is sent once more
                $sent = $false; $err = ''
                foreach ($try in 1, 2) { try { [void](& $Arm 'POST' "$JobsPath/$j/executions/$en/stop" @{}); $sent = $true; break } catch { $err = (("$($_.Exception.Message)") -split "`n")[0] } }
                if ($sent -and $j -eq 'caj-eps-config') { $cfgStopped = $true }
                if ($sent) { $stopped++; $lines.Add("stopped $j execution $en") } else { $lines.Add("WARNING could not stop $j execution $en (2 tries): $err") }
            }
            # the job's run rows only once NONE of its executions is active (read back, not assumed)
            if (-not $ex.Count -and $byAca.ContainsKey($j) -and $keepJob -notcontains $byAca[$j]) {
                try {
                    $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $byAca[$j]; t = $text; f = $rowFrom } -Query "UPDATE eps.Run SET Status = 'Cancelled', EndedAtUtc = SYSUTCDATETIME(), HeldReason = @t WHERE Job = @j AND Status = 'Running' AND EndedAtUtc IS NULL AND StartedAtUtc >= @f")
                    if ($n -gt 0) { $rows += $n; $lines.Add("$($byAca[$j]): $n run(s) cancelled - its executions read back ended") }
                } catch { $lines.Add("WARNING the runs of $($byAca[$j]) could not be closed: $((("$($_.Exception.Message)") -split "`n")[0])") }
            }
        }
        # 4. every work execution read back ended: the rows no job of their own stands behind, and the stopped jobs' requests
        if ($listed -and -not $execActive) {
            try {
                $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = $text; f = $rowFrom } -Query "UPDATE eps.Run SET Status = 'Cancelled', EndedAtUtc = SYSUTCDATETIME(), HeldReason = @t WHERE Status = 'Running' AND EndedAtUtc IS NULL AND Job NOT IN ($kj) AND StartedAtUtc >= @f")
                if ($n -gt 0) { $rows += $n; $lines.Add("$n other run(s) cancelled (no execution of theirs runs)") }
                # round 6 X L4 + round 7 AB L3: the configuration changes a stopped Config execution had taken (Running) or not taken
                # yet (Dispatched) go back to Pending - applied after the update, never refused
                if ($cfgStopped) { $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Query "UPDATE eps.JobRequest SET Status = 'Pending', UpdatedAtUtc = SYSUTCDATETIME() WHERE Job = N'Config' AND Status IN ('Dispatched', 'Running')"); if ($n -gt 0) { $lines.Add("$n configuration change(s) of the stopped Config run wait again (Pending)") }; $cfgStopped = $false }
                $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ t = "$text - ask again after the update" } -Query "UPDATE eps.JobRequest SET Status = 'Refused', StatusText = @t, SignedToken = NULL, UpdatedAtUtc = SYSUTCDATETIME() WHERE Status = 'Running' AND Job NOT IN ($kj, N'Config')")   # (2.1.81 AJ L1: a configuration change is kept - never refused)   # review round 3 E L1: cancelled (Refused with the cancel text), never Failed
                if ($n -gt 0) { $lines.Add("$n running request(s) of the stopped executions closed") }
            } catch { $lines.Add("WARNING the remaining runs could not be closed: $((("$($_.Exception.Message)") -split "`n")[0])") }
        }
        # a run row of a work job that still reads Running
        try {
            foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ f = $rowFrom } -Query "SELECT DISTINCT Job FROM eps.Run WHERE Status = 'Running' AND EndedAtUtc IS NULL AND Job NOT IN ($kj) AND StartedAtUtc >= @f")) {
                if ("$($r.Job)") { $running.Add("$($r.Job) (run record)") }
            }
        } catch { $running.Add('(the run records could not be read)') }
        if (-not $running.Count -and $lastDispatched -and ((& $Now) - $lastDispatched).TotalSeconds -lt 60) { $running.Add('(a cancelled request''s message may still start its job - read again after the queue''s next poll)') }
        if (-not $running.Count) {
            $lines.Add("nothing runs any more ($stopped execution(s) stopped, $rows run(s) and $requests request(s) cancelled)")
            return @{ Ok = $true; Stopped = $stopped; Requests = $requests; Rows = $rows; Running = @(); Lines = @($lines) }
        }
        if (((& $Now) - $start).TotalMinutes -ge $WaitMinutes) {
            $lines.Add("WARNING still running after $WaitMinutes min: $(@($running | Select-Object -Unique) -join ', ')")
            return @{ Ok = $false; Stopped = $stopped; Requests = $requests; Rows = $rows; Running = @($running | Select-Object -Unique); Lines = @($lines) }
        }
        & $Sleep $PollSeconds
    }
}

# ~~the image-only marker check (SEC-LANE-1 point 7: the package's tools/eps-engine/image-only.json allowed the short path)~~
# DROPPED 2.1.141 (SHARED-METHOD-1 v2): EPS's own image-only update path is retired - the shared image-update job swaps images

function ConvertTo-EpsRunningImageItems {
    <#
      PURE. SEC-LANE-1 (owner 2026-11-14: "patched" = what RUNS, read back per install; Invardia heartbeat Update.runningImages):
      -Containers @(@{ Component; Image }) + -Resolved @{ '<repo>:<tag>' = @{ Digest; Dotnet } } -> the heartbeat items
      [ordered]@{ component; repo; digest; dotnet; readUtc }, in Invardia's closed shape (component / repo slug, digest
      sha256:<64 hex>, dotnet a version); a part that does not fit is LEFT OUT of that item (never guessed); at most 40, one
      per component.
    #>
    param([object[]]$Containers = @(), [hashtable]$Resolved = @{}, [Parameter(Mandatory)][string]$LoginServer, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [System.Collections.Generic.List[object]]::new(); $seen = @{}
    foreach ($c in @($Containers)) {
        if (-not $c -or $out.Count -ge 40) { continue }
        $comp = "$($c.Component)".ToLowerInvariant()
        if ($comp -notmatch '^[a-z0-9][a-z0-9._-]{0,79}$' -or $seen.ContainsKey($comp)) { continue }
        $seen[$comp] = $true
        $it = [ordered]@{ component = $comp }
        $ref = ConvertFrom-EpsImageRef -Ref "$($c.Image)" -LoginServer $LoginServer
        if ($ref -and $ref.Repo -match '^[a-z0-9][a-z0-9._/-]{0,79}$') { $it.repo = $ref.Repo }
        $dg = if ($ref -and $ref.Digest) { $ref.Digest } elseif ($ref) { "$($Resolved["$($ref.Repo):$($ref.Tag)"].Digest)" } else { '' }
        if ($dg -match '^sha256:[0-9a-f]{64}$') { $it.digest = $dg }
        $dn = if ($ref) { "$($Resolved["$($ref.Repo):$($ref.Tag)"].Dotnet)" } else { '' }
        if ($ref -and $ref.Digest) { $dn = "$($Resolved["$($ref.Repo)@$($ref.Digest)"].Dotnet)" }
        if ($dn -match '^\d+\.\d+\.\d+$') { $it.dotnet = $dn }
        $it.readUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $out.Add($it)
    }
    @($out)
}

function Get-EpsImageRevisionLabel {
    <# PURE. 2.1.131 HEARTBEAT-FIELDS v10: an image config blob (the registry's config JSON, as read for DOTNET_VERSION) -> its OCI
       label org.opencontainers.image.revision when it is a git SHA (7..40 lower-case hex, Invardia's shape), else '' (an image
       built before the label, or with an empty one, names no commit - never guessed). #>
    param($Config)
    try {
        $l = $Config.config.Labels
        if ($null -eq $l) { return '' }
        $v = if ($l -is [System.Collections.IDictionary]) { $l['org.opencontainers.image.revision'] } else { $l.PSObject.Properties['org.opencontainers.image.revision'].Value }
        $v = "$v".Trim()
        if ($v -cmatch '^[0-9a-f]{7,40}$') { $v } else { '' }
    } catch { '' }
}

function ConvertTo-EpsRunningImageCommits {
    <# PURE. 2.1.131 HEARTBEAT-FIELDS v10: Get-EpsRunningImagesFact's resolved images -> [ordered] digest -> commit, only for a
       digest sha256:<64 hex> with a commit in Invardia's shape; at most 40. #>
    param([hashtable]$Resolved = @{})
    $o = [ordered]@{}
    foreach ($k in @($Resolved.Keys | Sort-Object)) {
        $r = $Resolved[$k]; if (-not $r -or $o.Count -ge 40) { continue }
        $d = "$($r.Digest)"; $c = "$($r.Commit)"
        if ($d -cmatch '^sha256:[0-9a-f]{64}$' -and $c -cmatch '^[0-9a-f]{7,40}$' -and -not $o.Contains($d)) { $o[$d] = $c }
    }
    $o
}

function Get-EpsRunningImagesFact {
    <#
      SEC-LANE-1: what EVERY EPS job and the web app RUN now, each container's image resolved in the install's OWN registry
      to its digest (GET /v2/<repo>/manifests/<tag>, Docker-Content-Digest) and its .NET runtime (the config's DOTNET_VERSION).
      As the updater identity; reads only. Component = the job / app name, '<app>.signin-front' for the web app's front.
      Never throws: @{ Ok; Items; Reason }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $regs = @(@(Get-EpsArmList -Path "$rg/providers/Microsoft.ContainerRegistry/registries" -ApiVersion '2023-07-01'))
        $login = "$(@($regs | Where-Object { "$($_.name)" -like 'acreps*' })[0].properties.loginServer)"
        if (-not $login) { $login = "$(@($regs)[0].properties.loginServer)" }
        if (-not $login) { return @{ Ok = $false; Items = @(); Reason = 'no registry in the resource group' } }
        $cont = [System.Collections.Generic.List[object]]::new()
        # the web app FIRST (review): the most exposed component is never the one the 4000-character store cuts
        foreach ($a in @(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/containerApps" -ApiVersion $script:EpsApi.aca) | Where-Object { "$($_.name)" -like 'ca-eps-*' }) {
            foreach ($c in @($a.properties.template.containers)) { if ($c -and "$($c.image)") { $cont.Add(@{ Component = $(if ("$($c.name)" -in 'eps', '') { "$($a.name)" } else { "$($a.name).$($c.name)" }); Image = "$($c.image)" }) } }
        }
        # 2.1.118 (review D Low, JOB-RUN-LIMIT): the SAME job list also carries each timer job's run limit (replicaTimeout) - kept
        # for the setup record's run-limits control; no other read, no new right
        $runLimits = [ordered]@{}
        foreach ($j in @(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob) | Where-Object { "$($_.name)" -like 'caj-eps-*' }) {
            foreach ($c in @($j.properties.template.containers)) { if ($c -and "$($c.image)") { $cont.Add(@{ Component = $(if ("$($c.name)" -in 'eps', '') { "$($j.name)" } else { "$($j.name).$($c.name)" }); Image = "$($c.image)" }) } }
            if ($script:EpsTimerJobRunLimits -and $script:EpsTimerJobRunLimits.Contains("$($j.name)".ToLowerInvariant()) -and "$($j.properties.configuration.replicaTimeout)" -match '^\d{1,7}$') { $runLimits["$($j.name)".ToLowerInvariant()] = [int]"$($j.properties.configuration.replicaTimeout)" }
        }
        $res = @{}; $tok = @{}; $failed = 0
        foreach ($c in $cont) {
            $ref = ConvertFrom-EpsImageRef -Ref $c.Image -LoginServer $login
            if (-not $ref) { continue }
            $key = if ($ref.Digest) { "$($ref.Repo)@$($ref.Digest)" } else { "$($ref.Repo):$($ref.Tag)" }
            if ($res.ContainsKey($key)) { continue }
            try {
                if (-not $tok.ContainsKey($ref.Repo)) { $tok[$ref.Repo] = Get-EpsAcrDataToken -LoginServer $login -TenantId $TenantId -Repo $ref.Repo -Actions 'pull' }
                $h = @{ Authorization = "Bearer $($tok[$ref.Repo])"; Accept = $script:EpsManifestAccept }
                $m = Invoke-EpsAcrCall 'GET' "https://$login/v2/$($ref.Repo)/manifests/$(if ($ref.Digest) { $ref.Digest } else { $ref.Tag })" $h $null
                if ([int]$m.Status -ne 200) { $failed++; $res[$key] = @{ Digest = ''; Dotnet = '' }; continue }
                $dg = if ($ref.Digest) { $ref.Digest } else { "$(@($m.Headers['Docker-Content-Digest'])[0])" }
                $b = (ConvertFrom-EpsHttpBody $m.Body) | ConvertFrom-Json
                if ($b.manifests) {   # an index: the linux/amd64 image's config
                    $sub = "$(@(@($b.manifests) | Where-Object { $_.platform.os -eq 'linux' -and $_.platform.architecture -eq 'amd64' })[0].digest)"
                    if ($sub) { $m2 = Invoke-EpsAcrCall 'GET' "https://$login/v2/$($ref.Repo)/manifests/$sub" $h $null; if ([int]$m2.Status -eq 200) { $b = (ConvertFrom-EpsHttpBody $m2.Body) | ConvertFrom-Json } }
                }
                $dn = ''; $cm = ''
                if ("$($b.config.digest)") {
                    $cf = Invoke-EpsAcrCall 'GET' "https://$login/v2/$($ref.Repo)/blobs/$($b.config.digest)" @{ Authorization = "Bearer $($tok[$ref.Repo])" } $null
                    if ([int]$cf.Status -eq 200) {
                        $cfg = (ConvertFrom-EpsHttpBody $cf.Body) | ConvertFrom-Json
                        $dn = "$(@(@($cfg.config.Env) | Where-Object { "$_" -like 'DOTNET_VERSION=*' })[0])" -replace '^DOTNET_VERSION=', ''
                        # 2.1.131 HEARTBEAT-FIELDS v10: the source commit from the SAME config (the OCI revision label the build sets)
                        $cm = Get-EpsImageRevisionLabel -Config $cfg
                    }
                }
                $res[$key] = @{ Digest = $dg; Dotnet = $dn; Commit = $cm }
            } catch { $failed++; $res[$key] = @{ Digest = ''; Dotnet = '' } }
        }
        $items = @(ConvertTo-EpsRunningImageItems -Containers @($cont) -Resolved $res -LoginServer $login -NowUtc $NowUtc)
        if (-not $items.Count) { return @{ Ok = $false; Items = @(); RunLimits = $runLimits; Reason = 'no job or app image could be read' } }
        # 2.1.131 HEARTBEAT-FIELDS v10: digest -> source commit, stored on its own (eps.UplinkState 'update.runningCommits') so the
        # 4000-character item list keeps every component it holds today
        $commits = ConvertTo-EpsRunningImageCommits -Resolved $res
        @{ Ok = $true; Items = $items; Commits = $commits; RunLimits = $runLimits; Reason = "$($items.Count) component(s), $(@($items | Where-Object { $_.digest }).Count) with a digest, $($commits.Count) image(s) with a source commit$(if ($failed) { "; $failed image(s) could not be read in the registry" })" }
    } catch { @{ Ok = $false; Items = @(); Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}

function Invoke-EpsAcrCall {
    # one registry data-plane call: watchdog progress before and after (contract point 4)
    param([string]$Method, [string]$Uri, [hashtable]$Headers, $Body)
    Step-EpsPruneProgress
    try { & $script:EpsHttp $Method $Uri $Headers $Body } finally { Step-EpsPruneProgress }
}

function Get-EpsAcrDataToken {
    # The registry's data-plane token for one repository, from the caller's Entra token (ARM audience) through the
    # registry's own exchange: POST /oauth2/exchange -> refresh token, POST /oauth2/token -> access token. Throws on refusal.
    # pull: a manifest's own read (GET /v2/<repo>/manifests/<digest>) needs it - metadata_read covers only the /acr/v1 listing
    param([Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$Repo, [string]$Actions = 'pull,metadata_read,delete')
    $aad = Get-EpsToken -Resource 'https://management.azure.com'
    $form = @{ 'Content-Type' = 'application/x-www-form-urlencoded' }
    $e = Invoke-EpsAcrCall 'POST' "https://$LoginServer/oauth2/exchange" $form ("grant_type=access_token&service=$LoginServer&tenant=$TenantId&access_token=$([uri]::EscapeDataString($aad))")
    if ([int]$e.Status -ne 200) { throw "the registry refused the token exchange (HTTP $($e.Status))" }
    $rt = ("$($e.Body)" | ConvertFrom-Json).refresh_token
    $k = Invoke-EpsAcrCall 'POST' "https://$LoginServer/oauth2/token" $form ("grant_type=refresh_token&service=$LoginServer&scope=$([uri]::EscapeDataString("repository:$($Repo):$Actions"))&refresh_token=$([uri]::EscapeDataString($rt))")
    if ([int]$k.Status -ne 200) { throw "the registry refused a token for $Repo (HTTP $($k.Status))" }
    ("$($k.Body)" | ConvertFrom-Json).access_token
}

function Get-EpsAcrManifests {
    # Every manifest of one repository (digest, tags, createdTime), paged by the Link header. Throws on an error.
    param([Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Token)
    $out = [System.Collections.Generic.List[object]]::new(); $uri = "https://$LoginServer/acr/v1/$Repo/_manifests?n=500"; $pages = 0
    while ($uri -and $pages -lt 40) {
        $pages++
        $r = Invoke-EpsAcrCall 'GET' $uri @{ Authorization = "Bearer $Token" } $null
        if ([int]$r.Status -eq 404) { $uri = $null; break }   # 2.1.42: no repository (ACR removes an emptied one) = EMPTY, never "did not end"
        if ([int]$r.Status -ne 200) { throw "listing $Repo answered HTTP $($r.Status)" }
        foreach ($m in @(("$($r.Body)" | ConvertFrom-Json).manifests)) { if ($m) { $out.Add([pscustomobject]@{ digest = "$($m.digest)"; tags = @($m.tags | Where-Object { "$_" }); createdTime = "$($m.createdTime)" }) } }
        $link = "$(@($r.Headers['Link'])[0])"
        $uri = if ($link -match '<([^>]+)>;\s*rel="next"') { "https://$LoginServer$($Matches[1])" } else { $null }
    }
    if ($uri) { throw "listing $Repo did not end after $pages pages" }   # an incomplete list never drives a delete
    @($out)
}

function Get-EpsAcrManifestDetail {
    # One manifest's kind, layers and children (GET /v2/<repo>/manifests/<digest>). Never throws: @{ readOk; mediaType; layers; children }.
    param([Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)][string]$Digest)
    try {
        $r = Invoke-EpsAcrCall 'GET' "https://$LoginServer/v2/$Repo/manifests/$Digest" @{ Authorization = "Bearer $Token"; Accept = $script:EpsManifestAccept } $null
        if ([int]$r.Status -ne 200) { return @{ readOk = $false; mediaType = ''; layers = @(); children = @(); subject = '' } }
        $b = (ConvertFrom-EpsHttpBody $r.Body) | ConvertFrom-Json
        @{ readOk = $true; mediaType = "$($b.mediaType)"; layers = @(@($b.layers) | ForEach-Object { "$($_.digest)" } | Where-Object { $_ }); children = @(@($b.manifests) | ForEach-Object { "$($_.digest)" } | Where-Object { $_ }); subject = "$($b.subject.digest)" }
    } catch { @{ readOk = $false; mediaType = ''; layers = @(); children = @(); subject = '' } }
}

function Unlock-EpsAcrImage {
    <#
      IMAGE-PRUNE amended 2026-12-08 pt 3: one image the prune selected but the registry refused to delete (405 = locked).
      Sets deleteEnabled / writeEnabled true on its manifest and on each of its tags (PATCH /acr/v1/<repo>/_manifests/<digest>,
      /acr/v1/<repo>/_tags/<tag>), as the same identity (the update job's Contributor on its resource group covers
      registries/metadata/write - no new right). Only an image the prune already chose to delete. Never throws: @{ Ok; Reason }.
    #>
    param([Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Digest, [string[]]$Tags = @())
    try {
        $wt = Get-EpsAcrDataToken -LoginServer $LoginServer -TenantId $TenantId -Repo $Repo -Actions 'metadata_read,metadata_write'
        $h = @{ Authorization = "Bearer $wt"; 'Content-Type' = 'application/json' }
        $body = '{"deleteEnabled":true,"writeEnabled":true}'
        $paths = @("_manifests/$Digest") + @(@($Tags) | Where-Object { "$_" } | ForEach-Object { "_tags/$_" })
        foreach ($p in $paths) {
            $r = Invoke-EpsAcrCall 'PATCH' "https://$LoginServer/acr/v1/$Repo/$p" $h $body
            if ([int]$r.Status -notin 200, 204) { return @{ Ok = $false; Reason = "$p answered HTTP $($r.Status)" } }
        }
        @{ Ok = $true; Reason = "unlocked $($paths.Count) item(s)" }
    } catch { @{ Ok = $false; Reason = (("$($_.Exception.Message)") -split "`n")[0] } }
}

function Invoke-EpsImagePrune {
    <#
      IMAGE-PRUNE (contract points 2-6) for the install's own repositories (eps-engine, signin-front) in ITS registry: per
      repository list + read every manifest, select (Select-EpsImagePrune with what the install records), say the BEFORE
      line, delete (DELETE /v2/<repo>/manifests/<digest>, oldest first, at most -Max), read back, say the AFTER line. Each
      line goes to -Log AT ONCE (a failing log write never stops it). -Recorded: the image references the install records.
      Touches no other registry, repository or resource. Never throws: @{ Ok; Deleted; Left; Lines; Table }.
    #>
    param([Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$TenantId, [string[]]$Recorded = @(), [string[]]$KeepIfPresent = @(), [string]$CurrentVersion = '',
          $NotBefore = $null, [int]$Max = $script:EpsPruneMaxPerRepo, [scriptblock]$Log = { param($l, $m) })
    $lines = [System.Collections.Generic.List[string]]::new(); $table = [System.Collections.Generic.List[object]]::new(); $deleted = 0; $left = 0; $ok = $true
    $say = { param($lvl, $msg) $lines.Add($msg); try { & $Log $lvl $msg } catch { } }
    $refs = @(foreach ($r in $Recorded) { ConvertFrom-EpsImageRef -Ref $r -LoginServer $LoginServer })
    # a reference ON THIS registry that cannot be read (e.g. repo:tag@sha256:... pinned by hand) names an image nothing here
    # can match - so nothing is deleted anywhere (it could be the one a job runs)
    $keepRefs = @(foreach ($r in $KeepIfPresent) { ConvertFrom-EpsImageRef -Ref $r -LoginServer $LoginServer })
    $odd = @(@($Recorded) + @($KeepIfPresent) | Where-Object { "$_".Trim().ToLowerInvariant().StartsWith("$LoginServer".ToLowerInvariant() + '/') -and -not (ConvertFrom-EpsImageRef -Ref $_ -LoginServer $LoginServer) })
    if ($odd.Count) {
        & $say 'Warning' "image prune: $($odd.Count) image reference(s) on this registry could not be read ($(@($odd | Select-Object -First 3) -join ', ')) - nothing deleted"
        return @{ Ok = $false; Deleted = 0; Left = 0; Lines = @($lines); Table = @() }
    }
    foreach ($repo in $script:EpsPruneRepos) {
        $mine = @($refs | Where-Object { $_.Repo -eq $repo })
        if (-not $mine.Count) { & $say 'Notice' "image prune $repo`: the install records no image in it - left as it is"; continue }
        $row = [ordered]@{ repo = $repo; before = 0; kept = 0; recorded = 0; children = 0; referrers = 0; bases = 0; extra = 0; toDelete = 0; deleted = 0; left = 0; deferred = 0; failed = 0; unlocked = 0; why = @() }
        try {
            $tok = Get-EpsAcrDataToken -LoginServer $LoginServer -TenantId $TenantId -Repo $repo
            $ms = @(Get-EpsAcrManifests -LoginServer $LoginServer -Repo $repo -Token $tok)
            $row.before = $ms.Count
            if (-not $ms.Count) { & $say 'Warning' "image prune $repo`: no images listed - nothing deleted"; $ok = $false; $table.Add($row); continue }
            $full = @(foreach ($m in $ms) { $x = Get-EpsAcrManifestDetail -LoginServer $LoginServer -Repo $repo -Token $tok -Digest $m.digest
                [pscustomobject]@{ digest = $m.digest; tags = @($m.tags); createdTime = $m.createdTime; mediaType = $x.mediaType; layers = @($x.layers); children = @($x.children); subject = "$($x.subject)"; readOk = $x.readOk } })
            $sel = Select-EpsImagePrune -Manifests $full -Recorded @($mine | ForEach-Object { @{ Tag = $_.Tag; Digest = $_.Digest } }) -KeepIfPresent @($keepRefs | Where-Object { $_.Repo -eq $repo } | ForEach-Object { @{ Tag = $_.Tag; Digest = $_.Digest } }) -CurrentVersion $CurrentVersion -NotBefore $NotBefore -Max $Max
            $c = $sel.Counts
            $row.kept = $c.Kept; $row.recorded = $c.Recorded; $row.children = $c.Children; $row.referrers = $c.Referrers; $row.bases = $c.Bases; $row.extra = $c.Extra; $row.toDelete = $c.ToDelete; $row.deferred = $sel.Deferred
            $row.why = @($sel.Keep | Where-Object { $_.why -notlike 'recorded*' } | Select-Object -First 30 | ForEach-Object { "$(Get-EpsShortDigest $_.digest -Bare)$(if (@($_.tags).Count) { " ($(@($_.tags) -join ','))" }): $($_.why)" })
            if (-not $sel.Ok) { & $say 'Warning' "image prune $repo`: $($ms.Count) images - $($sel.Reason)"; $ok = $false; $row.kept = $ms.Count; $row.left = $ms.Count; $left += $ms.Count; $table.Add($row); continue }
            & $say 'Notice' "image prune $repo`: $($ms.Count) images, $($c.Kept) kept ($($c.Recorded) recorded, $($c.Children) child/index manifests, $($c.Referrers) referrers, $($c.Bases) bases, $($c.Extra) other), $($c.ToDelete) to delete$(if ($sel.Deferred) { " - $(@($sel.Delete).Count) in this update, $($sel.Deferred) at the next (a large backlog spans updates)" })"
            foreach ($w in $row.why) { & $say 'Notice' "image prune $repo kept: $w" }
            $gone = 0; $unlocked = 0; $failed = [System.Collections.Generic.List[string]]::new()
            foreach ($d in $sel.Delete) {
                $r = Invoke-EpsAcrCall 'DELETE' "https://$LoginServer/v2/$repo/manifests/$($d.digest)" @{ Authorization = "Bearer $tok" } $null
                # IMAGE-PRUNE amended 2026-12-08 pt 3: a LOCKED image (405) is unlocked by the same identity (its manifest and
                # each of its tags: deleteEnabled / writeEnabled true), then deleted; the unlock is said per repository
                if ([int]$r.Status -eq 405) {
                    $ul = Unlock-EpsAcrImage -LoginServer $LoginServer -TenantId $TenantId -Repo $repo -Digest "$($d.digest)" -Tags @($d.tags)
                    if ($ul.Ok) { $unlocked++; $r = Invoke-EpsAcrCall 'DELETE' "https://$LoginServer/v2/$repo/manifests/$($d.digest)" @{ Authorization = "Bearer $tok" } $null }
                    else { & $say 'Warning' "image prune $repo`: $(if (@($d.tags).Count) { @($d.tags) -join ',' } else { (Get-EpsShortDigest $d.digest) }) is locked and could not be unlocked ($($ul.Reason))" }
                }
                if ([int]$r.Status -in 200, 202, 404) { $gone++ } else { $failed.Add("$(if (@($d.tags).Count) { @($d.tags) -join ',' } else { (Get-EpsShortDigest $d.digest) }) (HTTP $($r.Status)$(if ([int]$r.Status -eq 405) { ', locked' }))") }
            }
            $after = @(Get-EpsAcrManifests -LoginServer $LoginServer -Repo $repo -Token $tok)
            $afterD = @($after | ForEach-Object { "$($_.digest)" })
            $missing = @($sel.Keep | Where-Object { $afterD -notcontains "$($_.digest)" })
            $row.deleted = $gone; $row.left = $after.Count; $row.failed = $failed.Count; $row.unlocked = $unlocked
            $deleted += $gone; $left += $after.Count
            if ($failed.Count -or $missing.Count) { $ok = $false }
            & $say $(if ($failed.Count -or $missing.Count) { 'Warning' } else { 'Notice' }) "image prune $repo`: $gone deleted, $($after.Count) left (read back)$(if ($unlocked) { "; $unlocked unlocked first" })$(if ($failed.Count) { "; NOT deleted: $($failed -join ', ')" })$(if ($missing.Count) { "; WARNING $($missing.Count) kept image(s) missing in the read-back: $(@($missing | ForEach-Object { (Get-EpsShortDigest $_.digest) }) -join ', ')" })"
        } catch {
            $ok = $false
            & $say 'Warning' "image prune $repo`: $((("$($_.Exception.Message)") -split "`n")[0]) - nothing more deleted (the next update tries again)"
        }
        $table.Add($row)
    }
    @{ Ok = $ok; Deleted = $deleted; Left = $left; Lines = @($lines); Table = @($table) }
}

function Invoke-EpsImagePruneAfterUpdate {
    <#
      IMAGE-PRUNE after an update that READ BACK healthy (called by Invoke-EpsUpdateApply after 'health', inside the update
      hold): the switch (-Switch, the update job's EPS_Updater_ImagePrune); what ran BEFORE the roll (-RanBefore, read by
      the apply) and what runs NOW (read here); the release record written through -SaveRecord BEFORE the first delete;
      then Invoke-EpsImagePrune. Nothing recorded / the record not written = nothing deleted. Never throws:
      @{ Ok; Off; Deleted; Left; Lines; Table; Summary }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Version,
          [string]$FromVersion = '', [string[]]$RanBefore = @(), [string]$RanBeforeReason = '', $NotBefore = $null, [AllowEmptyString()][string]$Switch = '',
          [scriptblock]$SaveRecord, [scriptblock]$ReadRecord, [scriptblock]$Log = { param($l, $m) }, [int]$Max = $script:EpsPruneMaxPerRepo,
          # SEC-LANE-1 (owner 2026-11-14: "i prefer we dont leave any old version out there as it makes noise in defender" /
          # "when swap works we remove old"): ONLY what runs now is kept - NOT used by the short path yet (review 2026-11-14: a
          # read-back of the configuration never RAN the new image; the removal waits for a proven run - the follow-up);
          # the previous images (and the last record's) go. The record and every other guard stay as they are.
          [switch]$OnlyCurrent)
    # -ReadRecord { -> the stored record or $null }: the record the LAST update wrote - its images are kept too (contract
    # point 2, "a durable release record of the previous release"); a read that fails = nothing deleted
    $stop = { param($why, [bool]$off = $false)
        try { & $Log $(if ($off) { 'Notice' } else { 'Warning' }) "image prune: $why" } catch { }
        @{ Ok = $off; Off = $off; Deleted = 0; Left = 0; Lines = @("image prune: $why"); Table = @(); Summary = $(if ($off) { 'off' } else { 'nothing deleted' }) } }
    try {
        if ((Get-EpsPruneSwitch $Switch) -eq 'off') { return (& $stop "off ($script:EpsPruneSwitch = $Switch on the update job) - nothing deleted" $true) }
        $before = @($RanBefore | Where-Object { "$_" })
        if (-not $before.Count) { return (& $stop "the previous release is not recorded (what ran before the update could not be read$(if ($RanBeforeReason) { ": $RanBeforeReason" })) - nothing deleted") }
        $now = Get-EpsInstallRunningImages -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        if (-not $now.Ok) { return (& $stop "what runs now could not be read ($($now.Reason)) - nothing deleted") }
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $acr = Invoke-EpsArm -Path "$rg/providers/Microsoft.ContainerRegistry/registries/$($n.Registry)" -ApiVersion $script:EpsApi.acr
        $login = "$($acr.properties.loginServer)"
        if ($login -notmatch '^[a-z0-9]{5,50}\.azurecr\.io$' -or "$($acr.id)" -notlike "$rg/*") { return (& $stop "the install's registry $($n.Registry) is not readable in its own resource group - nothing deleted") }
        $record = [ordered]@{ atUtc = [datetime]::UtcNow.ToString('o'); registry = $login
            current = [ordered]@{ version = $Version; images = @($now.Images) }; previous = [ordered]@{ version = $FromVersion; images = @($before) } }
        if (-not $SaveRecord) { return (& $stop 'no release record writer - nothing deleted') }
        $stored = @()
        if ($ReadRecord) {
            $old = try { & $ReadRecord } catch { return (& $stop "the stored release record could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing deleted") }
            if ($old) {
                $o = if ($old -is [string]) { try { $old | ConvertFrom-Json } catch { $null } } else { $old }
                if (-not $o) { return (& $stop 'the stored release record is not readable - nothing deleted') }
                $stored = @(@($o.current.images) + @($o.previous.images) | Where-Object { "$_" })
            }
        }
        try { & $SaveRecord $record } catch { return (& $stop "the release record could not be written ($((("$($_.Exception.Message)") -split "`n")[0])) - nothing deleted") }
        try { & $Log 'Notice' "image prune: release record written ($Version runs: $(@($now.Images).Count) image(s); $FromVersion ran: $($before.Count); the last record kept: $($stored.Count)) - $($now.Reason)" } catch { }
        $keepRec = if ($OnlyCurrent) { @($now.Images) } else { @(@($now.Images) + $before | Select-Object -Unique) }; $keepOld = if ($OnlyCurrent) { @() } else { $stored }
        if ($OnlyCurrent) { try { & $Log 'Notice' "image prune: image-only swap read back healthy - only what runs now is kept, the previous images go (owner: when swap works we remove old)" } catch { } }
        # IMAGE-PRUNE amended 2026-12-08 pt 2: anything younger than 24 h is kept too - the earlier of the update's start and now - 24 h
        $keepFrom = [datetimeoffset]::UtcNow.AddHours(-24)
        if ($NotBefore) { try { $nb0 = [datetimeoffset]$NotBefore; if ($nb0 -lt $keepFrom) { $keepFrom = $nb0 } } catch { } }
        $p = Invoke-EpsImagePrune -LoginServer $login -TenantId $TenantId -Recorded $keepRec -KeepIfPresent $keepOld -CurrentVersion $Version -NotBefore $keepFrom -Max $Max -Log $Log
        $deferred = 0; foreach ($row in @($p.Table)) { $deferred += [int]$row.deferred }
        $p.Off = $false
        $p.Summary = "$($p.Deleted) old deleted, $($p.Left) left$(if ($deferred) { ", $deferred at the next update" })$(if (-not $p.Ok) { ' (prune incomplete)' })"
        $p
    } catch { & $stop "$((("$($_.Exception.Message)") -split "`n")[0]) - nothing more deleted (the next update tries again)" }
}

function Test-EpsVaultPrivateShape {
    # PURE. framework installer rule 11: a PRIVATE install's vault = public access off, Deny, bypass AzureServices, no IP /
    # network rule. Returns @{ Ok; Drift (plain words) }.
    param([Parameter(Mandatory)]$Vault)
    $p = $Vault.properties; $a = $p.networkAcls; $d = [System.Collections.Generic.List[string]]::new()
    if ("$($p.publicNetworkAccess)" -ne 'Disabled') { $d.Add("public access $($p.publicNetworkAccess)") }
    if ("$($a.defaultAction)" -ne 'Deny') { $d.Add("default action $(if ($a.defaultAction) { $a.defaultAction } else { 'none' })") }
    if ("$($a.bypass)" -ne 'AzureServices') { $d.Add("bypass $(if ($a.bypass) { $a.bypass } else { 'none' })") }
    # OWN-RESOURCE-1 (2.1.139): a network rule on the vault is the customer's (Entra Policy Suite sets none) - reported, no drift:
    # with public access off it opens nothing, and it is never cleared
    @{ Ok = -not $d.Count; Drift = @($d); Rules = @(Get-EpsVaultUnknownRules -Resource $Vault) }
}

function Invoke-EpsVaultShapeCheck {
    <#
      framework installer rule 11 (Invardia 2026-11-04, 2f1d6534): on EVERY update run the updater enforces and READS BACK the
      private Key Vault shape - a recovered vault loses its networkAcls. Only a private install (its environment is
      cae-eps-vnet); a public install: n/a. OWN-RESOURCE-1 (2.1.139): only on a vault that is PROVEN to be this install's own -
      the calculated name, the product's mark (on every vault Entra Policy Suite ever made) and the install's own jobs that use it.
      Not proven = nothing is written, the update goes on ('unproven'). An IP / network rule on it is kept and reported.
      Never throws: @{ State (n/a | ok | fixed | unproven | failed); Reason; Note } - Note: one short line without names or
      addresses for the heartbeat's existing setup step (keyvault-purge-protection), '' when there is nothing to say.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update')
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        if ($f.Names.Environment -ne 'cae-eps-vnet') { return @{ State = 'n/a'; Reason = 'a public install (rule 11 applies to private installs)' } }
        $path = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults/$($f.Names.KeyVault)"
        $v = Invoke-EpsArm -Path $path -ApiVersion $script:EpsWeb.KvApi
        $t = Test-EpsVaultPrivateShape -Vault $v
        $own = Get-EpsOwnProof -Resource $v -ExpectedId $path -InstallKey "$($f.Names.Suffix)" -UsedBy @(Get-EpsVaultUsers -Jobs @($f.Jobs) -VaultName $f.Names.KeyVault)
        if (-not $own.Own) {
            $dr = if ($t.Ok) { 'its network setting is private' } else { "its network setting is not private ($($t.Drift -join ', '))" }
            return @{ State = 'unproven'; Reason = "$($f.Names.KeyVault) $($script:EpsOwnStopText): $($own.Why) - nothing was changed on it; $dr. Run setup once at a prompt to confirm it"
                      Note = "the Key Vault is not proven to be this install's own: its network setting is only reported, not changed" }
        }
        $rt = if ($t.Rules.Count) { "; $($t.Rules.Count) network rule(s) on it that Entra Policy Suite did not set, kept: $($t.Rules -join ', ')" } else { '' }
        $note = if ($t.Rules.Count) { "$($t.Rules.Count) network rule(s) on the Key Vault that Entra Policy Suite did not set (kept)" } else { '' }
        if ($t.Ok) { return @{ State = 'ok'; Reason = "$($f.Names.KeyVault): private shape read back$rt"; Note = $note } }
        [void](Invoke-EpsArm -Method PATCH -Path $path -ApiVersion $script:EpsWeb.KvApi -Body (Get-EpsPrivateNetworkPatch -Resource $v))
        $t2 = Test-EpsVaultPrivateShape -Vault (Invoke-EpsArm -Path $path -ApiVersion $script:EpsWeb.KvApi)
        if ($t2.Ok) { return @{ State = 'fixed'; Reason = "$($f.Names.KeyVault) had drifted ($($t.Drift -join ', ')): the private shape set again and read back$rt"; Note = $note } }
        @{ State = 'failed'; Reason = "$($f.Names.KeyVault) still not private after the fix: $($t2.Drift -join ', ')"; Note = $note }
    } catch { @{ State = 'failed'; Reason = "not checked: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Measure-EpsPlainSecrets {
    <#
      PURE. SEC-10 keyvault-secrets-only (framework ALIGN-AUTO-ALL, 2026-11-10): how many secrets sit OUTSIDE Key Vault in
      the Container Apps / jobs' definitions - a container secret without a keyVaultUrl, or an env var with a plain value
      that is a secret by its name (secret / password / token / api key) or by its content (a password or account key in a
      connection string, a SAS signature, a bearer token). Never returns a name or a value: the count only.
    #>
    param([object[]]$Resources = @())
    # 2.1.49 (internal 2026-11-15: keyvault-secrets-only 'missing', plain 1): Microsoft's built-in Container Apps sign-in
    # needs the web identity's CLIENT ID in a container secret of exactly this name (the secretless federated credential,
    # 2.1.35) - a public id, not a secret. A Key Vault reference would need a Key Vault right on the web identity, which
    # the product removed on purpose. Only this one name, only on a container app; any other plain secret still counts.
    $notSecret = @('override-use-mi-fic-assertion-client-id')
    $n = 0
    foreach ($r in @($Resources | Where-Object { $_ })) {
        $isApp = "$($r.type)" -eq 'Microsoft.App/containerApps' -or "$($r.id)" -match '/providers/Microsoft\.App/containerApps/'
        # 2.1.111 CUSTOMER-TRUST-LAYER-1 (reviewers A/B, Invardia's value-route ruling 2026-12-09): the web app's customer-trust-ca holds
        # the customer's PUBLIC CA certificates only (checked by the shared helper; never a key) as a value - a Key Vault reference
        # would need a Key Vault right on the internet-facing web identity (SECURITY-BASELINE-1: never). Pinned: only on the app
        # named ca-eps-web, and only while a container says which bundle it holds (EPS_CUSTOMER_TRUST_SHA256); anywhere else it counts.
        $rName = if ("$($r.name)") { "$($r.name)" } else { ("$($r.id)" -split '/')[-1] }
        # (2.1.115, framework v4 point 13: the UPDATE job holds it the same way - only a job tagged job = Update, with the same marker)
        # (2.1.143, framework v6 point 10: the shared IMAGE-UPDATE job too - only the job caj-eps-image-patch tagged job = ImagePatch, same marker)
        $ctOk = (($isApp -and $rName -ceq 'ca-eps-web') -or (-not $isApp -and "$($r.tags.job)" -ceq 'Update' -and "$($r.id)$($r.type)" -match 'Microsoft\.App/jobs') -or (-not $isApp -and "$($r.tags.job)" -ceq 'ImagePatch' -and $rName -ceq 'caj-eps-image-patch' -and "$($r.id)$($r.type)" -match 'Microsoft\.App/jobs')) -and [bool]@(@($r.properties.template.containers | Where-Object { $_ }) | ForEach-Object { @($_.env) } | Where-Object { $_ -and "$($_.name)" -ceq 'EPS_CUSTOMER_TRUST_SHA256' -and "$($_.value)" }).Count
        foreach ($s in @($r.properties.configuration.secrets | Where-Object { $_ })) { if (-not "$($s.keyVaultUrl)" -and -not ($isApp -and $notSecret -contains "$($s.name)") -and -not ($ctOk -and "$($s.name)" -ceq 'customer-trust-ca')) { $n++ } }
        foreach ($c in @($r.properties.template.containers | Where-Object { $_ })) {
            foreach ($e in @($c.env | Where-Object { $_ })) {
                if ($e.secretRef -or -not "$($e.value)") { continue }
                if ("$($e.name)" -match '(?i)secret|passw(or)?d|\bpwd\b|token|api_?key' -or "$($e.value)" -match '(?i)(^|;)\s*(password|pwd|accountkey|sharedaccesskey)\s*=|[?&]sig=|^eyJ[A-Za-z0-9_-]{10,}\.|client_secret') { $n++ }
            }
        }
    }
    $n
}

function Get-EpsKeyVaultSetupFact {
    <#
      SEC-10 (framework ALIGN-AUTO-ALL, Invardia 2026-11-10): the two setup steps the updater reads on each run, as
      id-eps-updater (Contributor on the resource group): keyvault-purge-protection (the install's vault has purge
      protection on) and keyvault-secrets-only (Measure-EpsPlainSecrets over every job and the web app = 0). Never throws:
      @{ Fact = [ordered]@{ purge; secrets; plain; checkedUtc } | $null; Reason }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $v = Invoke-EpsArm -Path "$rg/providers/Microsoft.KeyVault/vaults/$($f.Names.KeyVault)" -ApiVersion $script:EpsWeb.KvApi
        $purge = if ($v.properties.enablePurgeProtection -eq $true) { 'ok' } else { 'missing' }
        $res = @(@(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/jobs" -ApiVersion $script:EpsApi.acajob)) + @(Invoke-EpsArm -Path "$rg/providers/Microsoft.App/containerApps/$($f.Names.WebApp)" -ApiVersion $script:EpsApi.aca -AllowNotFound)
        $plain = Measure-EpsPlainSecrets -Resources $res
        $fact = [ordered]@{ purge = $purge; secrets = $(if ($plain -eq 0) { 'ok' } else { 'missing' }); plain = $plain; resources = @($res | Where-Object { $_ }).Count; checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        @{ Fact = $fact; Reason = "$($f.Names.KeyVault): purge protection $purge; $plain secret(s) outside Key Vault in $($fact.resources) job(s) / app(s)" }
    } catch { @{ Fact = $null; Reason = "not read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

# ---- 2.1.142 DELIVERY-CONTRACT-1 / INSTALL-STANDARD rule 11g.3 + 11d (the updater's half) ------------------------------------
# 11g.3: the updater recreates an existing S1 pool at S2 only when no build runs, and reads it back; the recreate is ONE intent
# kept across runs (a registry tag eps-pool-recreate = the pool's subnet id): delete -> wait until it is really gone -> create (at
# count 1, Azure refuses 0) -> scale to 0. A run that finds the pool missing while the intent is there FINISHES it; an update that
# needs a build while the pool is missing makes it first (the subnet from the intent, else the registry's private endpoint). Never
# an install left without a pool: a pool whose subnet is outside the install's resource group (the updater has Contributor there
# only - no new right) is never deleted, only reported. The pool is SHARED with the image-update job (POOL-SHARED): a run on it
# (queued / running) = nothing deleted.
$script:EpsPoolRecreateTag = 'eps-pool-recreate'

function Invoke-EpsBuildPoolConverge {
    <# -> @{ Ready (a build can run on the pool now); State (ok | recreating | made | missing | kept | unknown); Lines }. -NeedBuild:
       this run builds next - waits for a delete and a create (the apply); without it each run does the step that is due and
       goes on (the every-run check). Never throws. #>
    param([Parameter(Mandatory)][string]$RegistryId, [Parameter(Mandatory)][string]$PoolName, [Parameter(Mandatory)][string]$ResourceGroupId,
          [switch]$NeedBuild, [int]$PollSeconds = 10)
    $api = $script:EpsBuildPool.ApiVersion; $pp = "$RegistryId/agentPools/$PoolName"; $lines = [System.Collections.Generic.List[string]]::new()
    $out = { param($ready, $state) @{ Ready = [bool]$ready; State = $state; Lines = @($lines) } }
    $ownRg = { param($id) "$id".StartsWith("$ResourceGroupId/providers/Microsoft.Network/", [StringComparison]::OrdinalIgnoreCase) }
    $setIntent = { param($v) [void](Invoke-EpsArm -Method PATCH -Path "$RegistryId/providers/Microsoft.Resources/tags/default" -ApiVersion '2021-04-01' -Body @{ operation = $(if ($v) { 'Merge' } else { 'Delete' }); properties = @{ tags = @{ $script:EpsPoolRecreateTag = $(if ($v) { $v } else { "$intent" }) } } }) }
    try {
        $reg = Invoke-EpsArm -Path $RegistryId -ApiVersion $script:EpsApi.acr
        $intent = if ($reg.tags -is [System.Collections.IDictionary]) { "$($reg.tags[$script:EpsPoolRecreateTag])" } elseif ($reg.tags) { "$($reg.tags.$($script:EpsPoolRecreateTag))" } else { '' }
        $p = Invoke-EpsArm -Path $pp -ApiVersion $api -AllowNotFound
        # a delete that is still going on: the apply waits for it (rule 11g.3: ~15 min), the every-run check goes on
        if ($p -and "$($p.properties.provisioningState)" -eq 'Deleting') {
            if (-not $NeedBuild) { $lines.Add("build pool ${PoolName}: being deleted to be made again at $($script:EpsBuildPool.Tier) - the next run finishes it"); return (& $out $false 'recreating') }
            $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($p -and "$($p.properties.provisioningState)" -eq 'Deleting' -and $sw.Elapsed.TotalMinutes -lt $script:EpsBuildPool.WaitMinutes) { Start-Sleep -Seconds ([Math]::Max(1, $PollSeconds)); Invoke-EpsWaitBeat; $p = Invoke-EpsArm -Path $pp -ApiVersion $api -AllowNotFound }
            if ($p) { $lines.Add("WARNING build pool ${PoolName}: still being deleted after $($script:EpsBuildPool.WaitMinutes) min - the next run finishes making it again"); return (& $out $false 'recreating') }
        }
        if ($p) {
            if ("$($p.properties.tier)" -eq $script:EpsBuildPool.Tier) {
                if ($intent) { try { & $setIntent '' } catch { } }
                return (& $out ("$($p.properties.provisioningState)" -eq 'Succeeded') 'ok')
            }
            # an S1 (or other tier) pool: made again at S2 only when that is safe (rule 11g.3)
            $sub = "$($p.properties.virtualNetworkSubnetResourceId)"
            if (-not (& $ownRg $sub)) { $lines.Add("build pool ${PoolName}: $($p.properties.tier), not $($script:EpsBuildPool.Tier) - kept as it is: its subnet is outside the install's resource group, where the updater may not make it again (run setup again to make it at $($script:EpsBuildPool.Tier))"); return (& $out $true 'kept') }
            if ("$($p.properties.provisioningState)" -ne 'Succeeded') { $lines.Add("build pool ${PoolName}: $($p.properties.tier), '$($p.properties.provisioningState)' - not made again now"); return (& $out $false 'kept') }
            $act = Get-EpsBuildPoolActiveRuns -RegistryId $RegistryId -PoolName $PoolName
            if ($null -eq $act -or @($act).Count) { $lines.Add("build pool ${PoolName}: $($p.properties.tier), not $($script:EpsBuildPool.Tier) - not made again now: $(if ($null -eq $act) { "the registry's build runs could not be read" } else { "$(@($act).Count) build run(s) on it" }); a later run does it"); return (& $out $true 'kept') }
            # review 2.1.142: the image-update job shares the pool (POOL-SHARED) - right before the delete, a pool someone raised (count
            # above 0) or an image-update run going on now (its executions; one that cannot be read counts as running) = kept
            if ([int]"0$($p.properties.count)" -gt 0) { $lines.Add("build pool ${PoolName}: $($p.properties.tier), not $($script:EpsBuildPool.Tier) - not made again now: it is raised to $($p.properties.count) (a build on it); a later run does it"); return (& $out $true 'kept') }
            $iuName = if ($script:EpsIu -and "$($script:EpsIu.Job)") { "$($script:EpsIu.Job)" } else { 'caj-eps-image-patch' }
            $iuEx = try { @(Get-EpsArmList -Path "$ResourceGroupId/providers/Microsoft.App/jobs/$iuName/executions" -ApiVersion $script:EpsApi.acajob -AllowNotFound) } catch { $null }
            $iuBusy = if ($null -eq $iuEx) { 'its runs could not be read' } elseif (Get-Command Test-EpsIuJobBusy -ErrorAction SilentlyContinue) { "$(Test-EpsIuJobBusy -Executions $iuEx)" } elseif (Get-Command Get-EpsRunningExecution -ErrorAction SilentlyContinue) { "$(Get-EpsRunningExecution -Executions $iuEx)" } else { '' }
            if ($iuBusy) { $lines.Add("build pool ${PoolName}: $($p.properties.tier), not $($script:EpsBuildPool.Tier) - not made again now: the image-update job runs ($iuBusy); a later run does it"); return (& $out $true 'kept') }
            if ($sub.Length -gt 256) { $lines.Add("build pool ${PoolName}: $($p.properties.tier) - kept: its subnet id is too long to keep the intent across runs"); return (& $out $true 'kept') }
            & $setIntent $sub; $intent = $sub
            $lines.Add("build pool ${PoolName}: $($p.properties.tier) -> made again at $($script:EpsBuildPool.Tier) (no build runs on it; the intent kept on the registry until it is done)")
            try { [void](Invoke-EpsArm -Method DELETE -Path $pp -ApiVersion $api -PollSeconds ([Math]::Max(1, $PollSeconds)) -WaitSeconds $(if ($NeedBuild) { $script:EpsBuildPool.WaitMinutes * 60 } else { 60 })) }
            catch { if ("$($_.Exception.Message)" -match 'still running after') { $lines.Add("build pool ${PoolName}: the delete goes on - the next run finishes making it again"); return (& $out $false 'recreating') } else { throw } }
            $p = Invoke-EpsArm -Path $pp -ApiVersion $api -AllowNotFound
            if ($p) { $lines.Add("build pool ${PoolName}: the delete goes on - the next run finishes making it again"); return (& $out $false 'recreating') }
        }
        # no pool: made when the intent says so, or when this run must build (the subnet from the registry's private endpoint)
        $sub = $intent
        if (-not $sub -and $NeedBuild) {
            $pe = @(@($reg.properties.privateEndpointConnections) | ForEach-Object { "$($_.properties.privateEndpoint.id)" } | Where-Object { $_ })[0]
            if ($pe) { $sub = "$((Invoke-EpsArm -Path $pe -ApiVersion '2023-11-01').properties.subnet.id)" }
        }
        if (-not $sub) { $lines.Add("WARNING build pool ${PoolName}: there is none on this private registry$(if ($NeedBuild) { ' and its subnet could not be found' }) - the next update that builds makes it"); return (& $out $false 'missing') }
        if (-not (& $ownRg $sub)) { $lines.Add("WARNING build pool ${PoolName}: there is none, and its subnet is outside the install's resource group - the updater may not make it there; run setup again"); return (& $out $false 'missing') }
        $mk = "$($script:EpsBuildPool.CreateCount)|$([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))Z"
        try { $p = Invoke-EpsArm -Method PUT -Path $pp -ApiVersion $api -Body @{ location = "$($reg.location)"; tags = @{ product = 'EntraPolicySuite'; ($script:EpsBuildPool.MarkerTag) = $mk }; properties = @{ count = $script:EpsBuildPool.CreateCount; tier = $script:EpsBuildPool.Tier; os = 'Linux'; virtualNetworkSubnetResourceId = $sub } } -PollSeconds ([Math]::Max(1, $PollSeconds)) -WaitSeconds $(if ($NeedBuild) { [int]$script:EpsBuildPool.CreateWaitMinutes * 60 } else { 60 }) }
        catch { if ("$($_.Exception.Message)" -match 'still running after') { $lines.Add("build pool ${PoolName}: being made at $($script:EpsBuildPool.Tier) - the next run finishes it"); return (& $out $false 'recreating') } else { throw } }
        if ("$($p.properties.provisioningState)" -ne 'Succeeded') { $lines.Add("build pool ${PoolName}: being made at $($script:EpsBuildPool.Tier) ('$($p.properties.provisioningState)') - the next run finishes it"); return (& $out $false 'recreating') }
        # made: back to 0 between builds (it was made at 1 - the marker says EPS raised it), read back; then the intent is done
        $down = Invoke-EpsBuildPoolDown -PoolPath $pp -PollSeconds $PollSeconds
        $lines.Add("build pool ${PoolName}: made at $($script:EpsBuildPool.Tier) in its subnet and read back; $($down.Reason)")
        if ($intent) { try { & $setIntent '' } catch { $lines.Add("WARNING build pool ${PoolName}: the recreate intent could not be cleared - the next run clears it") } }
        & $out $true 'made'
    } catch { $lines.Add("WARNING build pool ${PoolName}: not converged ($((("$($_.Exception.Message)") -split "`n")[0])) - the next run tries again"); & $out $null 'unknown' }
}

function Get-EpsUpdateJobDeployMark {
    <# 2.1.142 UPDATE-1.6 (h): setup's mark on the update job (eps-deploy-running, Get-EpsDeployMarkState) as read NOW, for the
       start of the update cycle - while it is active the cycle writes nothing in Azure. Reads only; a read that fails = no
       mark (never a hold on a guess; the install step reads it again before anything moves). -> Get-EpsDeployMarkState's answer
       + Read ($false when not read). #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $self = Invoke-EpsArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$(Get-EpsAcaJobResourceName -Names $n -Key $SelfKey)" -ApiVersion $script:EpsApi.acajob -TimeoutRetry 1
        $s = Get-EpsDeployMarkState -Tags $self.tags -NowUtc $NowUtc; $s.Read = $true; $s
    } catch { @{ Active = $false; Stale = $false; Since = $null; Value = ''; Read = $false } }
}

function Get-EpsReturnRouteFact {
    <# rule 11d (the updater's half): a private install whose network is peered (hub and spoke) needs a return route on its apps
       subnet - the updater only REPORTS one that is missing, never makes one (the next hop is the customer's value). Reads
       only. -> @{ State = none (public / not peered) | ok | missing | unknown; Line }. Never throws. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$SelfJobName)
    try {
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $self = Invoke-EpsArm -Path "$rg/providers/Microsoft.App/jobs/$SelfJobName" -ApiVersion $script:EpsApi.acajob
        $cae = Invoke-EpsArm -Path "$($self.properties.environmentId)" -ApiVersion $script:EpsApi.aca
        $sid = "$($cae.properties.vnetConfiguration.infrastructureSubnetId)"
        if (-not $sid) { return @{ State = 'none'; Line = 'return route (rule 11d): not a private network install' } }
        $vid = $sid -replace '/subnets/[^/]+$', ''; $api = '2023-11-01'
        $vnet = try { Invoke-EpsArm -Path $vid -ApiVersion $api } catch { $null }
        $sub = try { Invoke-EpsArm -Path $sid -ApiVersion $api } catch { $null }
        if (-not $vnet -or -not $sub) { return @{ State = 'unknown'; Line = "return route (rule 11d): the apps subnet $(($sid -split '/')[-1]) could not be read (it is outside the install's resource group) - left out of this run's report" } }
        if (-not @(@($vnet.properties.virtualNetworkPeerings) | Where-Object { $_ }).Count) { return @{ State = 'none'; Line = 'return route (rule 11d): the network is not peered to a hub - none needed' } }
        if ("$($sub.properties.routeTable.id)") { return @{ State = 'ok'; Line = "return route (rule 11d): the apps subnet $(($sid -split '/')[-1]) has the route table $(("$($sub.properties.routeTable.id)" -split '/')[-1])" } }
        @{ State = 'missing'; Line = "WARNING return route (rule 11d): the apps subnet $(($sid -split '/')[-1]) of this hub-and-spoke network has NO route table - replies to the customer's own network take Azure's default route and time out; the customer adds the route (their internal ranges -> their hub firewall), or setup runs again with them. The updater never makes it." }
    } catch { @{ State = 'unknown'; Line = "return route (rule 11d): not read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function Get-EpsBuildPoolFact {
    <#
      framework rule 11g (5): the registry build pool AS READ NOW, for the heartbeat's BuildPool { tier, count, building,
      checkedUtc } - the engine identity holds no Azure right, so the update job (as id-eps-updater) reads it on each run and
      the uplink sends what it stored. No pool (a public install) = @{ None = $true } (the field is then LEFT OUT - absent
      means "no pool, shared builders"; count 0 would claim a pool). Never throws: @{ None; Fact; Reason }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$SelfKey = 'caj-eps-update', [datetime]$NowUtc = [datetime]::UtcNow,
          # POOL-SHARED (shared image-update 0.2.21 rule, Invardia 2026-12-15): a pool EPS raised (its marker) and an earlier
          # build had to leave up (a run was still on it) is lowered here, behind the same checks (Invoke-EpsBuildPoolDown)
          [switch]$LowerEpsRaise,
          # 2.1.142 rule 11g.3 + 11d: on a private registry the pool is converged first (Invoke-EpsBuildPoolConverge: the step that
          # is due - an S1 pool made again at S2, a recreate finished; no long waits) and a missing return route is REPORTED
          [switch]$Converge)
    try {
        $f = Get-EpsUpdateFacts -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfKey $SelfKey
        $pp = "$($f.RegistryId)/agentPools/$($f.Names.AgentPool)"
        $conv = ''
        if ($Converge -and $f.PrivateRegistry) {
            $pc = Invoke-EpsBuildPoolConverge -RegistryId $f.RegistryId -PoolName $f.Names.AgentPool -ResourceGroupId "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
            if (@($pc.Lines).Count) { $conv = "; $(@($pc.Lines) -join '; ')" }
            $rr = Get-EpsReturnRouteFact -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SelfJobName $f.SelfName
            $conv += "; $($rr.Line)"
        }
        $p = Invoke-EpsArm -Path $pp -ApiVersion $script:EpsBuildPool.ApiVersion -AllowNotFound
        if (-not $p) { return @{ None = $true; Fact = $null; Reason = "$(if ($f.PrivateRegistry) { 'WARNING no build pool on this private registry - the next update that builds makes it' } else { 'no build pool (a public install builds on shared builders)' })$conv" } }
        $lowered = ''
        if ($LowerEpsRaise -and [int]$p.properties.count -gt 0 -and (Get-EpsBuildPoolMarker -Pool $p)) {
            $d = Invoke-EpsBuildPoolDown -PoolPath $pp -PollSeconds 10; $lowered = "; $($d.Reason)"
            if ($d.Down) { $p = Invoke-EpsArm -Path $pp -ApiVersion $script:EpsBuildPool.ApiVersion -AllowNotFound; if (-not $p) { return @{ None = $true; Fact = $null; Reason = "no build pool$lowered" } } }
        }
        $n = [int]$p.properties.count
        $fact = [ordered]@{ tier = "$($p.properties.tier)"; count = $n; building = ($n -gt 0); checkedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        @{ None = $false; Fact = $fact; Reason = "$($f.Names.AgentPool): $($fact.tier), $n instance(s)$lowered$conv" }
    } catch { @{ None = $null; Fact = $null; Reason = "not read: $((("$($_.Exception.Message)") -split "`n")[0])" } }
}

# ======================================================================================================================
# 2.1.36 - framework SECURE-WEB-1 "ONE STANDARD + NO LEFTOVERS" (owner via PIM 2026-11-14: "make sure all installs are
# config the same" / "security, including leftovers"; Invardia runs the same check daily - SEC-SECOND-CHECK-1). The
# UPDATER reads, on every run, whether the web app is exactly the standard (DIFF) and what the sign-in front era left
# behind (LEFTOVERS) - and only REPORTS (removal on the owner's / Invardia's word, or an install run). PIM's reference
# check (ops/builtin-auth-consistency.ps1) copied in EPS's own terms, not shared.
# ======================================================================================================================
function Get-EpsBuiltInAuthConsistency {
    <#
      PURE. -Facts @{ App; AuthConfig; SecretNames; Registration (incl. passwordCredentials / keyCredentials); Fics;
      WebPrincipalId; WebClientId; WebRoles (every role assignment of the web identity in the resource group: id,
      properties.scope, properties.roleDefinitionId); FrontKey (the vault's signin-front key or $null); FrontKeyRoles;
      FrontManifests (count, or -1 = not read); TenantId; Storage } -> @{ Diff = @(...); Leftovers = @(...) }.
    #>
    param([Parameter(Mandatory)]$Facts)
    $f = $Facts; $d = [System.Collections.Generic.List[string]]::new(); $l = [System.Collections.Generic.List[string]]::new()
    $app = $f.App; $a = $f.AuthConfig.properties; $aad = $a.identityProviders.azureActiveDirectory
    $ctr = @($app.properties.template.containers); $eps = @($ctr | Where-Object { "$($_.name)" -eq 'eps' })[0]
    $ev = @{}; foreach ($x in @($eps.env)) { $ev["$($x.name)"] = "$($x.value)" }
    $fqdn = "$($app.properties.configuration.ingress.fqdn)".ToLowerInvariant()
    $appId = "$($f.Registration.appId)"
    # ---- the standard
    if ($ctr.Count -ne 1 -or -not $eps) { $d.Add("containers $(@($ctr | ForEach-Object name) -join '+') (want only eps)") }
    if ("$($app.properties.configuration.ingress.targetPort)" -ne "$($script:EpsWeb.AppPort)" -or $ev.EPS_WEB_PORT -ne "$($script:EpsWeb.AppPort)") { $d.Add("port: ingress $($app.properties.configuration.ingress.targetPort), EPS_WEB_PORT $($ev.EPS_WEB_PORT) (want $($script:EpsWeb.AppPort))") }
    if ($ev.EPS_WEB_LISTEN -ne 'all') { $d.Add("EPS_WEB_LISTEN=$($ev.EPS_WEB_LISTEN)") }
    if ($ev.EPS_TENANT_ID -ne $f.TenantId -or $ev.EPS_WEB_CLIENT_ID -ne $appId) { $d.Add('the app''s pins (EPS_TENANT_ID / EPS_WEB_CLIENT_ID) are not this tenant / registration') }
    if (@($f.SecretNames) -cnotcontains $script:EpsWeb.FicSecretName) { $d.Add("setting $($script:EpsWeb.FicSecretName) missing") }
    if ($a.platform.enabled -ne $true) { $d.Add('platform sign-in OFF') }
    if ("$($a.globalValidation.unauthenticatedClientAction)" -ne 'RedirectToLoginPage') { $d.Add("unauthenticatedClientAction=$($a.globalValidation.unauthenticatedClientAction)") }
    if (@($a.globalValidation.excludedPaths | Where-Object { $_ }).Count) { $d.Add("excluded paths $(@($a.globalValidation.excludedPaths) -join ',') (none allowed)") }
    if ("$($aad.registration.clientId)" -ne $appId) { $d.Add("sign-in clientId $($aad.registration.clientId) is not the registration") }
    if ("$($aad.registration.clientSecretSettingName)" -cne $script:EpsWeb.FicSecretName) { $d.Add("clientSecretSettingName=$($aad.registration.clientSecretSettingName)") }
    if ("$($aad.registration.openIdIssuer)" -ne "https://login.microsoftonline.com/$($f.TenantId)/v2.0") { $d.Add("openIdIssuer=$($aad.registration.openIdIssuer)") }
    # 2.1.115 (SECURITY-BASELINE-1 v2 point 2): the registration's access token version READ first - null / 1 = api://<id> only,
    # 2 = the bare client id kept too (a v2 access token's aud) and said (Notes)
    $aud = Get-EpsWebAllowedAudiences -ClientId $appId -AccessTokenVersion $f.Registration.api.requestedAccessTokenVersion
    # framework SECURITY-BASELINE-1 point 2: allowedAudiences is set by setup AND the updater - null / 1 = the bare id removed
    # (Invoke-EpsWebAudienceConverge does it before this read); only v2 keeps it. Anything else left here is a DIFF.
    $have = @($aad.validation.allowedAudiences) -join ','; $notes = @($aud.Line)
    if ($have -ne (@($aud.Audiences) -join ',')) { $d.Add("allowedAudiences=$have (want $(@($aud.Audiences) -join ','))") }
    if (@($aad.login.loginParameters) -notcontains 'prompt=select_account') { $d.Add('account picker (prompt=select_account) missing') }
    if ("$(@($aad.login.loginParameters))" -notmatch [regex]::Escape("api://$appId/$($script:EpsWeb.Scope)")) { $d.Add('the app''s own scope is not asked at sign-in') }
    if ($a.login.tokenStore.enabled -ne $true) { $d.Add('session store OFF') }
    if ("$($a.login.tokenStore.azureBlobStorage.blobContainerUri)" -notmatch "^https://$([regex]::Escape("$($f.Storage)"))\.blob\.[^/]+/$([regex]::Escape($script:EpsWeb.TokenContainer))$") { $d.Add("session store container=$($a.login.tokenStore.azureBlobStorage.blobContainerUri)") }
    if ("$($a.login.tokenStore.azureBlobStorage.managedIdentityResourceId)" -notmatch '(?i)/id-eps-web$') { $d.Add('the session store is not reached through id-eps-web') }
    if ("$($a.login.tokenStore.azureBlobStorage.sasUrlSettingName)") { $d.Add('the session store uses a SAS setting') }
    if ("$($a.login.cookieExpiration.convention)" -ne 'FixedTime' -or "$($a.login.cookieExpiration.timeToExpiration)" -ne ('{0:00}:00:00' -f [int]$script:EpsWeb.SessionHours)) { $d.Add("session $($a.login.cookieExpiration.convention) $($a.login.cookieExpiration.timeToExpiration) (want FixedTime 08:00:00)") }
    $kvR = @(@($f.WebRoles) | Where-Object { "$($_.properties.scope)" -match '(?i)/Microsoft\.KeyVault/' })
    if ($kvR.Count) { $d.Add("id-eps-web holds $($kvR.Count) Key Vault role(s)") }
    $blob = @(@($f.WebRoles) | Where-Object { "$($_.properties.roleDefinitionId)" -like "*/$($script:EpsWeb.BlobDataRole)" })
    if (-not @($blob | Where-Object { "$($_.properties.scope)" -match "/containers/$([regex]::Escape($script:EpsWeb.TokenContainer))$" }).Count) { $d.Add("no Storage Blob Data Contributor on $($script:EpsWeb.TokenContainer)") }
    if (@($blob | Where-Object { "$($_.properties.scope)" -notmatch "/containers/$([regex]::Escape($script:EpsWeb.TokenContainer))$" }).Count) { $d.Add('Storage Blob Data Contributor ALSO on another scope') }
    $w = $f.Registration.web
    if ($w.implicitGrantSettings.enableIdTokenIssuance -ne $true) { $d.Add('ID-token issuance OFF') }
    if ($w.implicitGrantSettings.enableAccessTokenIssuance -eq $true) { $d.Add('access-token issuance ON') }
    if (@($w.redirectUris) -notcontains "https://$fqdn/.auth/login/aad/callback") { $d.Add('the sign-in address /.auth/login/aad/callback missing') }
    if (-not @(@($f.Fics) | Where-Object { "$($_.subject)" -eq "$($f.WebPrincipalId)" -and @($_.audiences) -contains 'api://AzureADTokenExchange' }).Count) { $d.Add('no federated credential for id-eps-web') }
    # 2.1.37 (owner 2026-11-15 "anything having public exposure like api mcp must be protected with similar"): EVERY
    # external ingress of the install's resource group stands behind Microsoft's sign-in - none open, none anonymous
    foreach ($ig in @($f.Ingresses)) {
        if (-not $ig) { continue }
        if (-not $ig.AuthOn) { $d.Add("external ingress $($ig.Name) has NO Microsoft sign-in") }
        elseif ("$($ig.Action)" -eq 'AllowAnonymous') { $d.Add("external ingress $($ig.Name) lets requests through without a sign-in (AllowAnonymous)") }
        elseif (@($ig.Excluded | Where-Object { $_ }).Count) { $d.Add("external ingress $($ig.Name) has paths without a sign-in: $(@($ig.Excluded | Where-Object { $_ }) -join ',')") }
    }
    # ---- the leftovers
    foreach ($pc in @($f.Registration.passwordCredentials)) { if ($pc) { $l.Add("app registration client secret '$($pc.displayName)'") } }
    foreach ($kc in @($f.Registration.keyCredentials)) { if ($kc) { $l.Add("app registration certificate '$($kc.displayName)'") } }
    foreach ($ru in @($w.redirectUris | Where-Object { $_ -and $_ -notmatch '/\.auth/login/aad/callback$' })) { $l.Add("sign-in address $ru (not the built-in sign-in)") }
    # (2.1.111 CUSTOMER-TRUST-LAYER-1: customer-trust-ca = the customer's own CA certificates, set by the update job - not a leftover;
    # only on the web app ca-eps-web and only while its container says which bundle it holds - EPS_CUSTOMER_TRUST_SHA256)
    $ctOk = "$($app.name)" -ceq 'ca-eps-web' -and [bool]$ev.ContainsKey('EPS_CUSTOMER_TRUST_SHA256')
    foreach ($sn in @($f.SecretNames | Where-Object { $_ -cne $script:EpsWeb.FicSecretName -and -not ($ctOk -and $_ -ceq 'customer-trust-ca') })) { $l.Add("container app setting '$sn'") }
    foreach ($c in @($ctr | Where-Object { "$($_.name)" -ne 'eps' })) { $l.Add("container '$($c.name)'") }
    foreach ($k in @($ev.Keys | Where-Object { $_ -match '^SIGNIN_' })) { $l.Add("app setting $k") }
    if ($f.FrontKey) { $l.Add("Key Vault key $($script:EpsWeb.KeyName) still exists") }
    if (@($f.FrontKeyRoles).Count) { $l.Add("$(@($f.FrontKeyRoles).Count) role assignment(s) on that key") }
    if ([int]$f.FrontManifests -gt 0) { $l.Add("$($f.FrontManifests) signin-front image(s) still stored in the registry") }
    elseif ([int]$f.FrontManifests -lt 0) { $l.Add('the stored signin-front images could not be read') }
    @{ Diff = @($d); Leftovers = @($l); Notes = $notes }
}

function Get-EpsAccessTokenVersionFact {
    <# PURE. 2.1.115 (Invardia, heartbeat SignIn.accessTokenVersion): the registration's api.requestedAccessTokenVersion as the
       heartbeat says it - 2 = 2; null / not set / 1 = 1; no registration read ($null) = $null (the field is left out, never
       guessed). #>
    param($Registration)
    if ($null -eq $Registration) { return $null }
    if ("$($Registration.api.requestedAccessTokenVersion)".Trim() -eq '2') { 2 } else { 1 }
}

function Invoke-EpsWebAudienceConverge {
    <#
      2.1.115, framework SECURITY-BASELINE-1 point 2 ("allowedAudiences ... set by setup AND the updater and read back ... null /
      1 = remove the bare id; 2 = keep it, report it"). The UPDATER, every run, before its sign-in read: a registration that
      issues v1 access tokens (api.requestedAccessTokenVersion null / 1) whose sign-in config still allows the bare client id
      (every install set up before 2.1.115) gets allowedAudiences = api://<client id> ONLY - the config as read, only that list
      changed, PUT as the updater identity (its Contributor on the resource group, the same write as the sign-in switch,
      Invoke-EpsBuiltInAuthConverge), then READ BACK. v2, or the list already right, or anything else = nothing written.
      Why removing it breaks no caller (code survey 2.1.115, every caller that sends EPS a bearer asks for api://<client id>,
      so on a v1 registration its token's aud is api://<client id>, never the bare id):
        browser sign-in (scope api://<id>/user_impersonation)       -> v1 aud api://<id>   v2 aud <id>
        scripts / config export-import (EPS-ConfigIoClient)          -> v1 aud api://<id>   v2 aud <id>
        MCP / script API (az ... --scope api://<id>/user_impersonation) -> v1 aud api://<id> v2 aud <id>
        API-for-applications example (api://<id>/.default, MI resource=api://<id>) -> v1 aud api://<id> v2 aud <id>
        publisher proof (client credentials api://<id>/.default)     -> v1 aud api://<id>   v2 aud <id>
        Invardia Support app / API review (api://<id>/.default)      -> v1 aud api://<id>   v2 aud <id>
      Never throws: @{ State (none | converged | error); Line }.
    #>
    param([Parameter(Mandatory)][string]$AuthPath, $AuthConfig, [Parameter(Mandatory)][string]$ClientId, [AllowNull()]$AccessTokenVersion)
    $have = @($AuthConfig.properties.identityProviders.azureActiveDirectory.validation.allowedAudiences) -join ','
    if ("$AccessTokenVersion".Trim() -eq '2' -or $have -ne "api://$ClientId,$ClientId") { return @{ State = 'none'; Line = '' } }
    $want = @((Get-EpsWebAllowedAudiences -ClientId $ClientId -AccessTokenVersion $AccessTokenVersion).Audiences)
    try {
        $body = $AuthConfig | ConvertTo-Json -Depth 30 | ConvertFrom-Json -AsHashtable -Depth 30
        foreach ($k in 'id', 'name', 'type', 'systemData') { [void]$body.Remove($k) }
        $body.properties.identityProviders.azureActiveDirectory.validation.allowedAudiences = $want
        [void](Invoke-EpsArmOn409 { Invoke-EpsArm -Method PUT -Path $AuthPath -ApiVersion $script:EpsWeb.AuthApi -Body $body })
        # WEBAPP-ONDEMAND-1 point 7 (2.1.138): as the install does - the new replicas run before the read back and the checks after it
        $rdy = Wait-EpsWebAfterSigninWrite -AppPath ($AuthPath -replace '/authConfigs/current$', '')
        $back = Invoke-EpsArm -Path $AuthPath -ApiVersion $script:EpsWeb.AuthApi -AllowNotFound
        $b = @($back.properties.identityProviders.azureActiveDirectory.validation.allowedAudiences) -join ','
        if ($b -eq ($want -join ',')) { return @{ State = 'converged'; Line = "sign-in: allowedAudiences set to api://<client id> only (version 1 access tokens, framework SECURITY-BASELINE-1 point 2) - read back$(if ($rdy.Ok) { '; the web app runs with it' } else { " (the web app's new replica: $($rdy.State) - the next check judges it)" })" } }
        @{ State = 'error'; Line = "WARNING sign-in: allowedAudiences was set to api://<client id> only but reads back '$b' - the next update run tries again" }
    } catch { @{ State = 'error'; Line = "WARNING sign-in: allowedAudiences could not be set to api://<client id> only ($((("$($_.Exception.Message)") -split "`n")[0])) - the next update run tries again" } }
}

function Invoke-EpsBuiltInAuthCheck {
    <#
      2.1.36, the UPDATER, every run: READS the facts (Contributor on the resource group, Application.Read.All, AcrPull)
      and returns the lines - "sign-in standard: OK" or "WARNING sign-in standard: DIFF ...", and "WARNING sign-in
      leftovers: ..." when there are any. Changes nothing but the ONE convergence the framework gives the updater
      (2.1.115: allowedAudiences on a v1 registration, Invoke-EpsWebAudienceConverge). Skipped while the install still runs
      the sign-in front (the switch says what it waits for). Never throws: @{ State (ok | diff | front | none | error); Diff;
      Leftovers; Lines }.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    try {
        $n = Resolve-EpsInstallNames -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
        $rg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"; $appPath = "$rg/providers/Microsoft.App/containerApps/$($n.WebApp)"
        $app = Invoke-EpsArm -Path $appPath -ApiVersion $script:EpsApi.aca -AllowNotFound
        if (-not $app) { return @{ State = 'none'; Diff = @(); Leftovers = @(); Lines = @('sign-in standard: this install has no web app') } }
        $ac = Invoke-EpsArm -Path "$appPath/authConfigs/current" -ApiVersion $script:EpsWeb.AuthApi -AllowNotFound
        if ((Get-EpsWebSigninMode -App $app -AuthConfig $ac) -eq 'front') { return @{ State = 'front'; Diff = @(); Leftovers = @(); Lines = @('sign-in standard: still the sign-in front - checked after the switch') } }
        $sec = @(@((Invoke-EpsArm -Method POST -Path "$appPath/listSecrets" -ApiVersion $script:EpsApi.aca -Body @{}).value) | ForEach-Object { "$($_.name)" })
        $reg = @(Invoke-EpsGraph -Path "applications?`$filter=tags/any(t:t eq 'eps-install-$($n.Suffix)')&`$select=id,appId,api,web,passwordCredentials,keyCredentials" -All)[0]
        $fics = if ($reg) { @(Invoke-EpsGraph -Path "applications/$($reg.id)/federatedIdentityCredentials" -All) } else { @() }
        # framework SECURITY-BASELINE-1 point 2: the updater converges allowedAudiences on a v1 registration, read back
        $conv = if ($reg -and $ac) { Invoke-EpsWebAudienceConverge -AuthPath "$appPath/authConfigs/current" -AuthConfig $ac -ClientId "$($reg.appId)" -AccessTokenVersion $reg.api.requestedAccessTokenVersion } else { @{ State = 'none'; Line = '' } }
        if ($conv.State -eq 'converged') { $ac = Invoke-EpsArm -Path "$appPath/authConfigs/current" -ApiVersion $script:EpsWeb.AuthApi -AllowNotFound }
        $wi = Invoke-EpsArm -Path "$rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.WebIdentity)" -ApiVersion $script:EpsApi.mi -AllowNotFound
        $wp = "$($wi.properties.principalId)"
        $roles = @(@(@(Get-EpsArmList -Path "$rg/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId eq '$wp'" -ApiVersion $script:EpsApi.rbac)) | Where-Object { "$($_.properties.principalId)" -eq $wp })
        $keyPath = "$rg/providers/Microsoft.KeyVault/vaults/$($n.KeyVault)/keys/$($script:EpsWeb.KeyName)"
        $key = try { Invoke-EpsArm -Path $keyPath -ApiVersion $script:EpsWeb.KvApi -AllowNotFound } catch { $null }
        $keyRoles = if ($key) { @(@(@(Get-EpsArmList -Path "$keyPath/providers/Microsoft.Authorization/roleAssignments" -ApiVersion $script:EpsApi.rbac)) | Where-Object { "$($_.properties.scope)" -like "*/keys/$($script:EpsWeb.KeyName)" }) } else { @() }
        $ms = try { $login = "$($n.Registry).azurecr.io"; @(Get-EpsAcrManifests -LoginServer $login -Repo 'signin-front' -Token (Get-EpsAcrDataToken -LoginServer $login -TenantId $TenantId -Repo 'signin-front' -Actions 'metadata_read')).Count } catch { -1 }
        # every container app of the resource group with an EXTERNAL ingress, and its sign-in
        $ings = foreach ($ca in @(Get-EpsArmAll -Path "$rg/providers/Microsoft.App/containerApps" -ApiVersion $script:EpsApi.aca)) {
            if ($ca.properties.configuration.ingress.external -ne $true) { continue }
            $cac = Invoke-EpsArm -Path "$($ca.id)/authConfigs/current" -ApiVersion $script:EpsWeb.AuthApi -AllowNotFound
            [pscustomobject]@{ Name = "$($ca.name)"; AuthOn = ($cac.properties.platform.enabled -eq $true); Action = "$($cac.properties.globalValidation.unauthenticatedClientAction)"; Excluded = @($cac.properties.globalValidation.excludedPaths) }
        }
        $r = Get-EpsBuiltInAuthConsistency -Facts @{ Ingresses = @($ings); App = $app; AuthConfig = $ac; SecretNames = $sec; Registration = $reg; Fics = $fics; WebPrincipalId = $wp; WebClientId = "$($wi.properties.clientId)"
                                                     WebRoles = $roles; FrontKey = $key; FrontKeyRoles = $keyRoles; FrontManifests = $ms; TenantId = $TenantId; Storage = $n.Storage }
        $lines = @(if ($r.Diff.Count) { "WARNING sign-in standard: DIFF - $($r.Diff -join ' | ')" } else { "sign-in standard: OK (Microsoft's built-in sign-in exactly as the standard)" })
        if ($r.Leftovers.Count) { $lines += "WARNING sign-in leftovers (reported, nothing removed): $($r.Leftovers -join ' | ')" }
        foreach ($nt in @($r.Notes | Where-Object { $_ })) { $lines += "sign-in: $nt" }
        if ($conv.Line) { $lines += $conv.Line }
        @{ State = $(if ($r.Diff.Count) { 'diff' } else { 'ok' }); Diff = $r.Diff; Leftovers = $r.Leftovers; Lines = $lines; AccessTokenVersion = (Get-EpsAccessTokenVersionFact -Registration $reg) }
    } catch { @{ State = 'error'; Diff = @(); Leftovers = @(); Lines = @("WARNING sign-in standard: not read - $((("$($_.Exception.Message)") -split "`n")[0])") } }
}

function Remove-EpsRetiredFrontImages {
    <#
      2.1.41 (framework SECURE-WEB-1 "LEFTOVER CLEANUP - WHO DELETES WHAT", Invardia 2026-11-15: the PRODUCT clears its own
      data plane): once the web app runs NO sign-in front and the release pins none, every image still stored in the
      install's OWN repository 'signin-front' is deleted by the updater (the same data-plane right as IMAGE-PRUNE) and read
      back. Touches no other repository and no other registry. Never throws: @{ State (removed | none | kept | error); Lines }.
    #>
    param([Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][bool]$FrontRuns, [string]$Pin = '', [int]$Passes = 3)
    if ($FrontRuns -or $Pin) { return @{ State = 'kept'; Lines = @("retired sign-in front images: kept - $(if ($FrontRuns) { 'the web app still runs the sign-in front' } else { "this release pins signin-front $Pin" })") } }
    try {
        $repo = 'signin-front'
        $tok = Get-EpsAcrDataToken -LoginServer $LoginServer -TenantId $TenantId -Repo $repo
        $before = @(Get-EpsAcrManifests -LoginServer $LoginServer -Repo $repo -Token $tok)
        if (-not $before.Count) { return @{ State = 'none'; Lines = @('retired sign-in front images: none stored') } }
        $failed = [System.Collections.Generic.List[string]]::new()
        for ($k = 0; $k -lt $Passes; $k++) {
            $now = @(Get-EpsAcrManifests -LoginServer $LoginServer -Repo $repo -Token $tok)
            if (-not $now.Count) { break }
            $failed.Clear()
            # an index first, then what is left (a child that an index still names answers 4xx until its index is gone)
            foreach ($m in @($now | Sort-Object { -(@($_.tags).Count) })) {
                $r = Invoke-EpsAcrCall 'DELETE' "https://$LoginServer/v2/$repo/manifests/$($m.digest)" @{ Authorization = "Bearer $tok" } $null
                if ([int]$r.Status -notin 200, 202, 404) { $failed.Add("$(Get-EpsShortDigest $m.digest) (HTTP $($r.Status))") }
            }
        }
        $after = @(Get-EpsAcrManifests -LoginServer $LoginServer -Repo $repo -Token $tok)
        if ($after.Count) { return @{ State = 'error'; Lines = @("WARNING retired sign-in front images: $($before.Count) stored, $($after.Count) still there after the clean-up (read back)$(if ($failed.Count) { "; not deleted: $($failed -join ', ')" }) - the next update run tries again") } }
        @{ State = 'removed'; Lines = @("retired sign-in front images: $($before.Count) removed from $LoginServer/$repo (read back: none left)") }
    } catch { @{ State = 'error'; Lines = @("WARNING retired sign-in front images: $((("$($_.Exception.Message)") -split "`n")[0]) - the next update run tries again") } }
}

function Invoke-EpsImageStateRefresh {
    <#
      2.1.149 IU-STATE-HOURLY (owner 2026-12-17: "security must be visible at once, every install"): the update job's SHORT
      'image-state' run (EPS_UPDATE_MODE=ImageState, asked by the support link's regular heartbeat through this job's own queue).
      A READ only, as the identity that already reads the shared image-update job (id-eps-updater, -UpdaterClientId): the same
      Save-EpsRunningImagesState as every update run (what each job runs + the shared job's state, merged over EPS's own entries,
      never replacing them) - no update check, no install, no run row, no write to Azure. When the stored state CHANGED (the
      support link's hash: phase, result, set, error, bases, running digests), the support link job is started now (the updater's
      existing start right, as after an update - UPLINK-SLOT-1), so its heartbeat carries it within minutes. A read that fails
      keeps the last stored state with its time (Add-EpsIuStateKept). Never throws: -> @{ Changed; Started; Lines }.
      -Save / -StartUplink: the store and the start (tests give their own; the defaults are the real ones).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Log = { param($l, $m) },
          [AllowEmptyString()][AllowNull()][string]$UpdaterClientId = "$env:EPS_UPDATER_CLIENT_ID", [AllowNull()][object]$InstallKey = $null,
          [scriptblock]$Save = $null, [scriptblock]$StartUplink = $null)
    $out = @{ Changed = $false; Started = $false; Lines = [System.Collections.Generic.List[string]]::new() }
    $say = { param($l, $m) $out.Lines.Add($m); try { & $Log $l $m } catch { } }
    try {
        if (-not "$UpdaterClientId".Trim()) { & $say 'Warning' 'image update state: not read - this update job has no updater identity (EPS_UPDATER_CLIENT_ID); the daily update run reads it'; return $out }
        $before = Get-EpsUplinkIuStored -ConnectionString $ConnectionString
        if ($null -eq $InstallKey) { $k = try { Get-EpsUplinkKey } catch { $null }; $InstallKey = "$($k.Key)" }
        $uid = "$UpdaterClientId".Trim()
        $tp = { param($r) Get-EpsManagedIdentityToken -Resource $r -ClientId $uid }.GetNewClosure()
        if (-not $Save) { $Save = { param($cs, $tok, $key, $lg) Save-EpsRunningImagesState -ConnectionString $cs -TokenProvider $tok -InstallKey "$key" -Log $lg } }
        & $Save $ConnectionString $tp "$InstallKey" $Log
        $after = Get-EpsUplinkIuStored -ConnectionString $ConnectionString
        $out.Changed = [bool]($after -and "$($after.Fingerprint)" -and "$($after.Fingerprint)" -cne "$(if ($before) { $before.Fingerprint })")
        if (-not $out.Changed) { & $say 'Info' "image update state: read fresh - unchanged$(if ($after -and $after.AtUtc) { " (stored $(ConvertTo-EpsUplinkIso $after.AtUtc))" }); the next regular heartbeat carries it"; return $out }
        if (-not $StartUplink) {
            $StartUplink = {
                $ul = try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT TOP (1) AcaJobName FROM eps.JobSchedule WHERE Job = N'Uplink'")" } catch { '' }
                # 2.1.150 (review minor): only the support link is ever started here, whatever the schedule row says
                if ($ul -cne 'caj-eps-uplink') { $ul = 'caj-eps-uplink' }
                $s = $global:EPS_TokenProvider; $global:EPS_TokenProvider = $tp
                try { [void](Invoke-EpsArm -Method POST -Path "/subscriptions/$env:EPS_SUBSCRIPTION_ID/resourceGroups/$env:EPS_RESOURCE_GROUP/providers/Microsoft.App/jobs/$ul/start" -ApiVersion $script:EpsApi.acajob -Body @{} -WaitSeconds 60) }
                finally { $global:EPS_TokenProvider = $s }
                $ul
            }
        }
        try { $ulName = & $StartUplink; $out.Started = $true; & $say 'Info' "image update state: CHANGED - the support link ($ulName) started now, its heartbeat carries it within minutes" }
        catch { & $say 'Warning' "image update state: changed, but the support link could not be started now ($((("$($_.Exception.Message)") -split "`n")[0])) - its next hourly run sends it" }
    } catch { & $say 'Warning' "image update state: not read ($((("$($_.Exception.Message)") -split "`n")[0])) - the state stored before stays, with its time" }
    $out
}
