<#
.SYNOPSIS
    Drain this Entra Policy Suite hybrid worker before its server is patched - the patch flow's step (framework HYBRID-WORKER-1
    "drain"; owner decision 1ae9f825, 2026-12-11: "PIM and EPS build a drain switch").
.DESCRIPTION
    Run on the worker server by the patch automation, BEFORE it patches. It asks the drain for THIS worker (worker.json), with
    the worker's own identity (the server's managed identity, as the worker's scheduled task signs in to SQL): the worker
    takes no new work, the job it runs finishes. With -Wait it waits until the worker is drained and exits 0 - patch now; it
    exits non-zero when jobs still run at the end of the wait, so the patch step never patches over running jobs.
    The drain clears itself: at the worker's first cycle after the server restarted (the patch), or when its hold passes
    (-HoldMinutes after the wait). -Clear ends it at once (after a patch without a restart). Every drain and clear is recorded
    in the install's audit log. Nothing inbound, no password, no module. Every run writes a local log and prints its path
    (no secret in it).
    Exit codes: 0 drained (or cleared with -Clear), 1 still draining when -Wait ended, 2 misconfigured / refused,
    3 timed out (jobs still run - do NOT patch), 4 the worker did not confirm (it may be stopped or older than 2.1.120).
.PARAMETER Wait
    Wait until the worker is drained (or the wait ends), then exit with the code above. Without it the drain is asked and the
    command returns at once (exit 0 when asked or already asked).
.PARAMETER WaitMinutes
    How long the drain waits for running jobs (1-240, default 15). A drain already asked keeps its own wait.
.PARAMETER HoldMinutes
    How long the drain stays after the wait before it clears itself, if the server does not restart (0-480, default 60).
.PARAMETER Clear
    End this worker's drain now (the patch is done and the server did not restart).
.PARAMETER Root
    The worker's folder (default C:\EntraPolicySuite, as Install-EpsHybridWorker.ps1).
.EXAMPLE
    & 'C:\EntraPolicySuite\app\tools\eps-hybrid-worker\Invoke-EpsWorkerDrain.ps1' -Wait
    if ($LASTEXITCODE -ne 0) { throw 'the Entra Policy Suite worker is not drained - not patching' }
.LINK
    https://invardia.com/docs/eps/scripts/Invoke-EpsWorkerDrain
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (PowerShell 7 in Program Files) on the worker server. No PowerShell module to install.
      - Run by: the patch automation on the worker server, as a local administrator or SYSTEM (both may use the server's
        managed identity; on an Azure Arc-enabled server only they may).
      - Hosts it calls: <server>.database.windows.net (the worker's database, with the machine's managed identity).
#>
[CmdletBinding()] param([string]$Root = 'C:\EntraPolicySuite', [switch]$Wait, [ValidateRange(1, 240)][int]$WaitMinutes = 15,
    [ValidateRange(0, 480)][int]$HoldMinutes = 60, [switch]$Clear, [ValidateRange(5, 300)][int]$PollSeconds = 15)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Invoke-EpsWorkerDrain'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Invoke-EpsWorkerDrain' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.147): a local log of this run, its path printed
$app = Join-Path $Root 'app'
function Say($m) { Write-Host "[$([datetime]::UtcNow.ToString('u'))] $m" }
foreach ($f in 'EPS-SqlStore', 'EPS-HybridWorker') { $p = Join-Path $app "engine\_shared\$f.ps1"; if (-not (Test-Path -LiteralPath $p)) { Say "no $p - is this the worker server (Install-EpsHybridWorker.ps1)?"; exit 2 }; . $p }
$cfgFile = Join-Path $Root 'worker.json'
if (-not (Test-Path -LiteralPath $cfgFile)) { Say "no $cfgFile - run Install-EpsHybridWorker.ps1"; exit 2 }
$cfg = Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json
if ($cfg.ManagedIdentityClientId) { $env:EPS_ManagedIdentityClientId = $cfg.ManagedIdentityClientId }
$cs = "$($cfg.ConnectionString)"; $name = "$($cfg.WorkerName)"
if (-not $cs -or -not $name) { Say "$cfgFile has no ConnectionString / WorkerName - run Install-EpsHybridWorker.ps1"; exit 2 }

try {
    if ($Clear) {
        $row = @(Invoke-EpsSql -ConnectionString $cs -Parameters @{ w = $name } -Query 'SELECT DrainRequestedUtc FROM eps.WorkerHeartbeat WHERE WorkerName = @w')[0]
        if (-not $row) { Say "worker '$name' has not reported yet - nothing to clear"; exit 0 }
        if ($row.DrainRequestedUtc -isnot [datetime]) { Say "worker '$name' is not draining - nothing to clear"; exit 0 }
        $r = Invoke-EpsWorkerDrainSelf -ConnectionString $cs -WorkerName $name -Action clear -Source patch-flow -Expect $row.DrainRequestedUtc -Reason 'cleared by the patch flow after the patch'
        Say "worker '$name': drain $("$($r.Result)" -replace '^nothing$', 'changed just now - run again')"
        exit $(if ("$($r.Result)" -eq 'cleared') { 0 } else { 1 })
    }
    $r = Invoke-EpsWorkerDrainSelf -ConnectionString $cs -WorkerName $name -Action drain -Source patch-flow -WaitMinutes $WaitMinutes -HoldMinutes $HoldMinutes -Reason 'asked by the patch flow before patching'
    switch ("$($r.Result)") {
        'drain'   { Say "worker '$name': drain asked - no new work from its next check; waits up to $WaitMinutes min for running jobs, clears itself after the server restarts or at $(([datetime]$r.DrainHoldUntilUtc).ToString('yyyy-MM-dd HH:mm'))Z" }
        'already' { Say "worker '$name': a drain is asked already (since $(([datetime]$r.DrainRequestedUtc).ToString('yyyy-MM-dd HH:mm'))Z) - waiting on it" }
        'unknown' { Say "worker '$name' has not reported yet - its first cycle must run before it can drain"; exit 2 }
        default   { Say "worker '$name': the drain was refused ($($r.Result))"; exit 2 }
    }
    # this command runs the worker's own code (the same version): its check is the worker's - the claim refuses itself in SQL
    [void](Update-EpsWorkerDrainSeen -ConnectionString $cs -WorkerName $name)
    if (-not $Wait) { exit 0 }
    $stop = [datetime]::UtcNow.AddMinutes($WaitMinutes + 1)
    while ($true) {
        $v = (Get-EpsWorkerDrainViews -ConnectionString $cs -WorkerName $name)[$name]
        $code = Get-EpsWorkerDrainExitCode -View $v
        if ($code -ne 1 -or [datetime]::UtcNow -ge $stop) {
            Say "worker '$name': $(if ($v) { $v.text } else { 'its drain state was not read - the worker did not confirm (stopped, or older than 2.1.120)' })"
            Say $(switch ($code) { 0 { 'DRAINED - patch now.' } 3 { "TIMED OUT - $($v.running) job(s) still run: do NOT patch now." } 1 { 'still draining at the end of the wait: do NOT patch now.' } default { 'NOT CONFIRMED - check the worker before you patch.' } })
            exit $code
        }
        Start-Sleep -Seconds $PollSeconds
        [void](Update-EpsWorkerDrainSeen -ConnectionString $cs -WorkerName $name)
    }
} catch {
    Say "FAILED: $($_.Exception.Message)"
    exit 2
}
