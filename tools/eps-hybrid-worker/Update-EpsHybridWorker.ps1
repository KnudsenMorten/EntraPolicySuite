<#
.SYNOPSIS
    The Entra Policy Suite hybrid worker's update - what the scheduled task 'EntraPolicySuite Hybrid Worker Update'
    runs every hour AS SYSTEM on the worker (framework §5.5; Install-EpsHybridWorker.ps1 registers it).
.DESCRIPTION
    Moves the worker to the version the Entra Policy Suite install runs, and only to a release Invardia signed: reads the
    install's version and ring from its database (the machine's managed identity), asks Invardia for the signed release of
    that ring, checks the signature, the sequence, the archive's SHA-256 and size and the VERSION inside, unpacks it next
    to the running version, switches <Root>\app to it, sets the folder permissions again and runs the new version's
    self-test - and switches back to the previous version when the test fails. The outcome is written to the worker's
    heartbeat (the Hybrid worker page) and to <Root>\system-logs\update-<yyyyMMdd>.log.
    On every run it also applies the worker server's metadata-service block on Entra Policy Suite's own worker server (an
    outbound Windows Firewall rule: only SYSTEM and the worker's gMSA reach the instance metadata service), reads it back
    and reports its state (applied, missing or failed, with the reason) on the worker's heartbeat.
    Exit 0 = updated, already current or waiting; 1 = refused, switched back or failed; 2 = misconfigured.
.PARAMETER Root
    The worker's folder (Install-EpsHybridWorker.ps1 -Root; C:\EntraPolicySuite by default).
.PARAMETER SelfTest
    Only the self-test of the code this script belongs to (the update runs the NEW version's script with it).
.LINK
    https://invardia.com/docs/eps/scripts/Install-EpsHybridWorker
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows Server (the hybrid worker), PowerShell 7 in Program Files); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Run by: nobody by hand - the scheduled task 'EntraPolicySuite Hybrid Worker Update' runs it as SYSTEM (Install-EpsHybridWorker.ps1 registers it).
      - Hosts it calls: https://invardia.com (the signed release of the install's ring) and the release download it names, <server>.database.windows.net.
#>
[CmdletBinding()] param([string]$Root = 'C:\EntraPolicySuite', [switch]$SelfTest, [string]$Version = '')
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
$tree = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
foreach ($f in 'EPS-SqlStore', 'InvardiaUpdate.verify', 'EPS-Updater', 'EPS-WorkerUpdate', 'EPS-WorkerPage') { . (Join-Path $tree "engine\_shared\$f.ps1") }
if ($SelfTest) {
    # WORKER-ACL-2 (2.1.74): FIRST lock this version's folder (as SYSTEM - the updater that switched to it, old or new,
    # runs this self-test as its own task identity) so the worker's next start finds it locked; not locked = the test fails
    # and the updater switches back to the version that ran
    $lockR = Invoke-EpsWorkerSelfTestLock -Tree $tree
    $r = if (-not $lockR.Ok) { @{ Ok = $false; Reason = $lockR.Reason } } else { Test-EpsWorkerSelfTest -AppPath $tree -Version $Version }
    Write-Output "EPS-WORKER-SELFTEST $(@{ ok = [bool]$r.Ok; reason = "$($r.Reason)" } | ConvertTo-Json -Compress)"
    exit $(if ($r.Ok) { 0 } else { 1 })
}
# This runs as SYSTEM: its log lives in <Root>\system-logs, locked like <Root>. The worker's account writes only <Root>\logs.
$logDir = Join-Path $Root 'system-logs'
if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir | Out-Null }
$ldi = Get-Item -LiteralPath $logDir -Force
if (($ldi.LinkType -and $ldi.LinkType -ne 'HardLink') -or ($ldi.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$logDir is a link - the update refuses to write its log through it" }
# review X round 6: and only a system-logs owned by SYSTEM / Administrators (one another account made before the lock is refused)
$ldo = "$(([System.IO.FileSystemAclExtensions]::GetAccessControl([System.IO.DirectoryInfo]$ldi)).GetOwner([System.Security.Principal.SecurityIdentifier]).Value)"
if ($ldo -notin 'S-1-5-18', 'S-1-5-32-544') { throw "$logDir is owned by $ldo, not SYSTEM or Administrators - the update refuses to write its log there (reinstall the worker)" }
$log = Join-Path $logDir "update-$([datetime]::UtcNow.ToString('yyyyMMdd')).log"
function Say($m) { $l = "[$([datetime]::UtcNow.ToString('u'))] $m"; Add-Content -LiteralPath $log -Value $l; Write-Host $l }
Get-ChildItem -LiteralPath $logDir -Filter 'update-*.log' | Where-Object LastWriteTimeUtc -lt ([datetime]::UtcNow.AddDays(-90)) | Remove-Item -ErrorAction SilentlyContinue
$cfgFile = Join-Path $Root 'worker.json'
if (-not (Test-Path -LiteralPath $cfgFile)) { Say "no $cfgFile - run Install-EpsHybridWorker.ps1"; exit 2 }
$cfg = Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json
if ($cfg.ManagedIdentityClientId) { $env:EPS_ManagedIdentityClientId = $cfg.ManagedIdentityClientId }
# the gMSA the worker task runs as: worker.json (2.0.102+), else the task's own principal (an older install)
$gmsa = "$($cfg.Gmsa)".Trim()
if (-not $gmsa) { $t = @(Get-ScheduledTask -TaskName 'EntraPolicySuite Hybrid Worker' -ErrorAction SilentlyContinue)[0]; if ($t) { $gmsa = "$($t.Principal.UserId)".Trim() } }
# WORKER-ACL-1 (2.1.74): Set-EpsWorkerFolderAcl - icacls by well-known SIDs, inheritance off, every exit code checked, read
# back; a failure THROWS (Invoke-EpsWorkerUpdate then switches back)
$acl = {
    param($r)
    if (-not $gmsa) { throw 'permissions: the gMSA is not known (worker.json has no Gmsa and the worker task has no principal) - run Install-EpsHybridWorker.ps1 again' }
    $sid = ([Security.Principal.NTAccount]$gmsa).Translate([Security.Principal.SecurityIdentifier]).Value
    $a = Set-EpsWorkerFolderAcl -Root $r -WorkerSid $sid
    if (-not $a.Ok) { throw "permissions: $($a.Reason)" }
}
# every run: the folder's permissions are read back; anything but SYSTEM + Administrators able to write is set right again
# (an install from before 2.1.74, or a change by hand) - the worker refuses to run until it is
# 2.1.121 security review L2: whether the folder (and so worker.json) was locked down when this run STARTED - the metadata-service
# block trusts nothing from worker.json otherwise (Invoke-EpsMetadataBlockUpdate -FolderLock)
$mbLock = @{ Ok = $false; Reason = 'the permissions could not be checked' }
try {
    # review AC round 8: logs exists, protected and the gMSA's (made again when it is gone; an older one moved aside)
    if ($gmsa) {
        try {
            $lgs = Initialize-EpsWorkerLogs -Root $Root -WorkerSid (([Security.Principal.NTAccount]$gmsa).Translate([Security.Principal.SecurityIdentifier]).Value)
            if (-not $lgs.Ok -or $lgs.Retired) { Say "logs: $($lgs.Reason)" }
        } catch { Say "logs: could not be checked ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    $lk = Test-EpsWorkerFolderLocked -Root $Root
    $mbLock = @{ Ok = [bool]$lk.Ok; Reason = "$($lk.Reason)" }
    if (-not $lk.Ok) { Say "permissions: not locked down ($($lk.Reason)) - set again"; & $acl $Root; Say 'permissions: locked down (read back)' }
} catch { Say "permissions: could not be set ($($_.Exception.Message)) - the worker refuses to run until they are" }
# SHARED-WORKER / HYBRID-WORKER-1 (no guest exemption, PIM 3.1.90) (2.1.121): Entra Policy Suite's own metadata-service block on its own worker server, applied on
# EVERY run (as SYSTEM) with the install's function (Set-EpsMetadataBlock): only SYSTEM and the worker's gMSA reach the
# instance metadata service. Its state (applied | missing | failed + why) goes to the worker's heartbeat row - the Hybrid
# worker page shows it. It never stops the rest of this run (Invoke-EpsMetadataBlockUpdate never throws).
# 2.1.121 security review L2: Azure Arc is decided from the Arc agent's service (himds) on this server ONLY - never from worker.json;
# the gMSA exempted is worker.json's Gmsa, else the worker task's own principal ($gmsa above, an install older than 2.0.102)
$mbHostType = if (Get-Service -Name himds -ErrorAction SilentlyContinue) { 'Arc' } else { 'AzureVm' }
[void](Invoke-EpsMetadataBlockUpdate -Config $cfg -HostType $mbHostType -FolderLock $mbLock -FallbackGmsa $(if (-not "$($cfg.Gmsa)".Trim()) { "$gmsa" } else { '' }) -Say { param($m) Say $m } -Beat { param($s, $x) if ($cfg.ConnectionString -and "$($cfg.WorkerName)") { Write-EpsWorkerMetadataBlockBeat -ConnectionString $cfg.ConnectionString -WorkerName "$($cfg.WorkerName)" -State $s -Reason $x } })
$runSelfTest = {
    param($a, $v)
    # the NEW version's own self-test, in its own process (nothing of it loads here)
    $s = Join-Path $a 'tools\eps-hybrid-worker\Update-EpsHybridWorker.ps1'
    # HYBRID-WORKER-1 review R 2: the pwsh.exe THIS SYSTEM process runs (the installer's pinned, trusted one) - never a PATH lookup
    $px = [Environment]::ProcessPath
    # 2.1.96 (review C L2): the self-test has 3 minutes - one that does not answer is ended and counts as failed (switch back)
    $so = Join-Path ([IO.Path]::GetTempPath()) "eps-selftest-$([guid]::NewGuid().ToString('N').Substring(0, 8)).txt"
    $sp = Start-Process -FilePath $px -ArgumentList @('-NoProfile', '-NonInteractive', '-File', $s, '-SelfTest', '-Version', $v) -RedirectStandardOutput $so -RedirectStandardError "$so.err" -NoNewWindow -PassThru
    if (-not $sp.WaitForExit(180000)) { try { $sp.Kill($true) } catch { }; Remove-Item -LiteralPath $so, "$so.err" -Force -ErrorAction SilentlyContinue; return @{ Ok = $false; Reason = 'the self-test did not answer within 3 minutes - ended' } }
    $out = @(@(Get-Content -LiteralPath $so -ErrorAction SilentlyContinue) + @(Get-Content -LiteralPath "$so.err" -ErrorAction SilentlyContinue) | ForEach-Object { "$_" }); $ec = $sp.ExitCode
    Remove-Item -LiteralPath $so, "$so.err" -Force -ErrorAction SilentlyContinue
    $line = @($out | Where-Object { $_ -like 'EPS-WORKER-SELFTEST *' } | Select-Object -Last 1)
    if (-not $line.Count) { return @{ Ok = $false; Reason = "no answer (exit $ec): $((@($out | Select-Object -Last 2)) -join ' ')" } }
    $j = $line[0].Substring(20) | ConvertFrom-Json
    @{ Ok = [bool]$j.ok; Reason = "$($j.reason)" }
}
# WORKER-UPD-2 (2.1.1): this task runs every hour, not daily 05:30 - a worker installed before 2.1.1 switches its own
# trigger here (as SYSTEM, the task's own principal; nothing else of the task changes)
try {
    $ut = @(Get-ScheduledTask -TaskName $script:EpsWorkerUpdateTask -ErrorAction SilentlyContinue)[0]
    if ($ut -and -not @($ut.Triggers | Where-Object { "$($_.Repetition.Interval)" -eq 'PT1H' }).Count) {
        Set-ScheduledTask -TaskName $ut.TaskName -TaskPath $ut.TaskPath -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) -RepetitionInterval (New-TimeSpan -Hours 1)) | Out-Null
        Say "schedule: the update task now runs every hour (it ran once a day)"
    }
} catch { Say "schedule: the update task could not be moved to every hour ($($_.Exception.Message)) - it keeps its schedule" }
# 2.1.96 (item 3 / review C H1, internal's worker task "Running" for 6 days): the times are aligned - the cycle stops taking new
# work at 25 minutes, its watchdog ends it at 35, this hourly task (as SYSTEM) stops a worker task that has run longer than 35
# minutes and records it on the worker's heartbeat ("worker task hung since <start> - stopped by the update task"), and it sets
# the task's run-time limit (40 minutes, Windows ends a cycle by itself) again on EVERY run
# 2.1.96 review N4: the hang check comes FIRST, in its own try - a failing Set-ScheduledTask -Settings (below) never skips the
# hourly stop of a hung worker task
$wt = $null
try {
    $wt = @(Get-ScheduledTask -TaskName 'EntraPolicySuite Hybrid Worker' -ErrorAction SilentlyContinue)[0]
    if ($wt) {
        $wi = Get-ScheduledTaskInfo -TaskName $wt.TaskName -TaskPath $wt.TaskPath
        $hung = Get-EpsWorkerHung -Worker @{ TaskState = "$($wt.State)"; TaskLastRunUtc = $(if ($wi.LastRunTime) { ([datetime]$wi.LastRunTime).ToUniversalTime() }); LastSeenUtc = $null } -LimitMinutes 35
        if ($hung.Hung) {
            Stop-ScheduledTask -TaskName $wt.TaskName -TaskPath $wt.TaskPath
            $why = "worker task hung since $($hung.SinceUtc.ToString('u')) - stopped by the update task; the next scheduled start runs a new cycle"
            Say $why
            try { Invoke-EpsSql -ConnectionString $cfg.ConnectionString -NonQuery -Parameters @{ w = "$($cfg.WorkerName)"; x = $why } -Query 'EXEC eps.SetWorkerTaskStoppedFromWorker @WorkerName = @w, @Result = @x' | Out-Null }   # 2.1.122: its own row only (WorkerIdentity = USER_NAME())
            catch { Say "the stop could not be recorded on the heartbeat ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        }
    }
} catch { Say "the worker task could not be checked for a hang ($((("$($_.Exception.Message)") -split "`n")[0]))" }
try {
    if ($wt) {
        $ws = $wt.Settings; $ws.ExecutionTimeLimit = 'PT40M'
        Set-ScheduledTask -TaskName $wt.TaskName -TaskPath $wt.TaskPath -Settings $ws | Out-Null
    }
} catch { Say "the worker task's run-time limit (40 minutes) could not be set ($((("$($_.Exception.Message)") -split "`n")[0])) - the hang check above still ran" }
try {
    $r = Invoke-EpsWorkerUpdate -Root $Root -ConnectionString $cfg.ConnectionString -WorkerName $cfg.WorkerName -SelfTest $runSelfTest -ApplyAcl $acl -Say { param($m) Say $m }
    # WORKER-RECHECK-1 (Invardia 2026-11-13): the install is updating - check again in 10 minutes (one extra run next to the
    # hourly one); otherwise the hourly check alone. Never ahead of the install: the decision above still decides.
    try {
        $plan = Get-EpsWorkerUpdateTriggerPlan -Minutes $(if ($r.RecheckMinutes) { [int]$r.RecheckMinutes } else { 60 })
        $ut = @(Get-ScheduledTask -TaskName $script:EpsWorkerUpdateTask -ErrorAction SilentlyContinue)[0]
        $hourly = if ($ut) { @($ut.Triggers | Where-Object { "$($_.Repetition.Interval)" -eq 'PT1H' })[0] }
        # at most ONE extra check per hourly check (review): the extra run is added only when the task has its hourly trigger
        # alone; the extra run itself (two triggers) resets to hourly - never a 10-minute loop while the install stays behind
        $addOnce = $plan.Once -and @($ut.Triggers).Count -eq 1
        if (-not $addOnce) { $plan.Once = $null }
        if ($hourly -and ($addOnce -or @($ut.Triggers).Count -gt 1)) {
            $trig = @($hourly) + @(if ($addOnce) { New-ScheduledTaskTrigger -Once -At $plan.Once })
            Set-ScheduledTask -TaskName $ut.TaskName -TaskPath $ut.TaskPath -Trigger $trig | Out-Null
            Say $(if ($plan.Once) { "schedule: the install is updating - the next check is at $($plan.Once.ToString('HH:mm')) (10 minutes), then every hour" } else { 'schedule: back to the hourly check only' })
        }
    } catch { Say "schedule: the extra check could not be set ($($_.Exception.Message)) - the hourly check stays" }
    exit $(if ($r.Outcome -in 'updated', 'current', 'waiting') { 0 } else { 1 })
} catch {
    Say "FAILED: $($_.Exception.Message)"
    exit 1
}
