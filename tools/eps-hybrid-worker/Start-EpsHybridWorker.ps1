<#
.SYNOPSIS
    One Entra Policy Suite hybrid worker cycle - what the scheduled task 'EntraPolicySuite Hybrid Worker' runs every 5
    minutes, AS THE gMSA, on the domain-joined worker (DESIGN §6).
.DESCRIPTION
    Reads <Root>\worker.json (written by Install-EpsHybridWorker.ps1), signs in to SQL with the MACHINE's managed identity
    (an Azure VM: IMDS; an Azure Arc-enabled server: the Arc agent), heartbeats, refreshes the AD groups the tagging job
    asked for, and applies the queued AD tag changes - each written, read back and recorded on its change. Nothing
    inbound, no password, no module: AD through .NET System.DirectoryServices. Refuses to run as SYSTEM.
    Log: <Root>\logs\worker-<yyyyMMdd>.log (kept 30 days). Exit 0 = the cycle ran, 1 = it failed, 2 = misconfigured.
.LINK
    https://invardia.com/docs/eps/scripts/Install-EpsHybridWorker
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows Server (the hybrid worker), PowerShell 7 in Program Files); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Run by: nobody by hand - the scheduled task 'EntraPolicySuite Hybrid Worker' runs it as the worker's gMSA (Install-EpsHybridWorker.ps1 registers it).
      - Hosts it calls: <server>.database.windows.net (the worker's database, with the machine's managed identity), the domain controllers (LDAP).
#>
[CmdletBinding()] param([string]$Root = 'C:\EntraPolicySuite', [switch]$Once)
#Requires -Version 7.2

$ErrorActionPreference = 'Stop'
$app = Join-Path $Root 'app'
$logDir = Join-Path $Root 'logs'; New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log = Join-Path $logDir "worker-$([datetime]::UtcNow.ToString('yyyyMMdd')).log"
function Say($m) { $l = "[$([datetime]::UtcNow.ToString('u'))] $m"; Add-Content -LiteralPath $log -Value $l; Write-Host $l }
Get-ChildItem -LiteralPath $logDir -Filter 'worker-*.log' | Where-Object LastWriteTimeUtc -lt ([datetime]::UtcNow.AddDays(-30)) | Remove-Item -ErrorAction SilentlyContinue
# WORKER-ACL-1 (2.1.74): the worker runs only from a folder that only SYSTEM and Administrators can write - checked before
# any other library is loaded; refused with the reason. WORKER-ACL-2: the update locks the folder in the new version's
# SYSTEM self-test right after its switch - a start in that moment waits (up to 2 minutes) for it, never refuses for it
. (Join-Path $app 'engine\_shared\EPS-WorkerUpdate.ps1')
$lock = Wait-EpsWorkerFolderLocked -Root $Root -Seconds 120
if ($lock.Ok -and $lock.Waited) { Say "permissions: locked after $($lock.Waited) s (the update set them)" }
if (-not $lock.Ok) { Say "REFUSED to run: the worker's folder can be written by others than SYSTEM and Administrators - $($lock.Reason). Run Install-EpsHybridWorker.ps1 again (or wait for the update task, which sets the permissions again)."; exit 2 }
foreach ($f in 'EPS-SqlStore', 'EPS-AdDirectory', 'EPS-AdDelegation', 'EPS-HybridWorker', 'EPS-ScriptVersion') { . (Join-Path $app "engine\_shared\$f.ps1") }

$cfgFile = Join-Path $Root 'worker.json'
if (-not (Test-Path -LiteralPath $cfgFile)) { Say "no $cfgFile - run Install-EpsHybridWorker.ps1"; exit 2 }
$cfg = Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json
try { $runAs = Assert-EpsAdWriter } catch { Say "$($_.Exception.Message)"; exit 2 }
if ($cfg.ManagedIdentityClientId) { $env:EPS_ManagedIdentityClientId = $cfg.ManagedIdentityClientId }
$version = (Get-Content -LiteralPath (Join-Path $app 'VERSION') -Raw).Trim()
# 2.1.146: an installation older than this worker works with is refused in plain words (the installer cannot read the version). A
# version that cannot be read yet stops nothing - the cycle below says itself what is wrong with the database
$inst = try { Read-EpsWorkerInstallState -ConnectionString $cfg.ConnectionString } catch { $null }
if ($inst -and $inst.Ok) { $sv = Test-EpsScriptInstallVersion -Script 'Install-EpsHybridWorker' -ScriptVersion $version -InstallVersion $inst.Version; if (-not $sv.Ok) { Say "REFUSED to run: $($sv.Reason)"; exit 2 } }
# 2.1.96 (item 3, internal's task "Running" for 6 days): a cycle that runs longer than 35 minutes is ended by a watchdog - a
# second pwsh started here that ends THIS process and writes why in the log. The cycle itself stops taking new work at 25
# minutes (Invoke-EpsHybridWorkerCycle -DeadlineMinutes); the watchdog is for a call that never returns (AD, SQL).
$watchdog = $null
try {
    $me = Get-Process -Id $PID
    $wd = Get-EpsWorkerWatchdogCommand -WorkerPid $PID -StartTicks $me.StartTime.ToUniversalTime().Ticks -LogFile $log -Minutes 35
    $watchdog = Start-Process -FilePath $me.Path -ArgumentList @('-NoProfile', '-NonInteractive', '-EncodedCommand', [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wd))) -WindowStyle Hidden -PassThru
} catch { Say "the watchdog could not start ($($_.Exception.Message)) - the cycle runs with its own 25-minute limit only" }
$stopWatchdog = { if ($watchdog) { try { if (-not $watchdog.HasExited) { $watchdog.Kill() } } catch { } } }
try {
    $ad = New-EpsAdDirectory -Server $cfg.AdServer
    # WORKER-GUI (2.0.82): the page shows this worker's scheduled task, AD environment (P14) and host type
    $taskFacts = Get-EpsWorkerTaskFacts
    $r = Invoke-EpsHybridWorkerCycle -ConnectionString $cfg.ConnectionString -Ad $ad -WorkerName $cfg.WorkerName -RunAs $runAs -Version $version `
         -Environment "$($cfg.Environment)" -HostType "$($cfg.HostType)" -TaskFacts $taskFacts -DelegationDirectory (New-EpsAdDelegationDirectory -Server $cfg.AdServer) -DeadlineMinutes 25
    Say "cycle as $runAs`: groups $($r.Groups) (errors $($r.GroupErrors)), packages $($r.Claimed): done $($r.Done), failed $($r.Failed)$(if ($r.AdUsers) { ", AD users read $(if ($r.AdUsers -lt 0) { 'FAILED' } else { $r.AdUsers })" })$(if ($r.Deadline) { " - stopped at the 25-minute cycle limit, $($r.Released) package(s) back in the queue" })$(if ($r.Drain) { " - DRAINED (Operations > Jobs > Hybrid worker): no new work taken$(if ($r.Released -and -not $r.Deadline) { ", $($r.Released) package(s) back in the queue" })" })$(if ($r.DrainCleared) { " - $($r.DrainCleared)" })"
    & $stopWatchdog
    exit 0
} catch {
    Say "FAILED: $($_.Exception.Message)"
    & $stopWatchdog
    exit 1
}
