<#
.SYNOPSIS
    Installs the Entra Policy Suite hybrid worker on a domain-joined Windows server (an Azure VM or an Azure Arc-enabled
    on-premises server) - run ON the worker, elevated (DESIGN §6; one worker per product, D5).
.DESCRIPTION
    The worker writes the tags of AD-synced users in on-premises AD and reads AD group membership for the rules. It
    talks to Entra Policy Suite only through its SQL database, with the MACHINE's managed identity; nothing inbound, no
    password, no certificate, no gallery module (the in-box Windows ScheduledTasks module and icacls / secedit are used -
    owner-approved for the hybrid worker). AD is written AS THE gMSA you give (create it and delegate it first:
    Initialize-EpsHybridWorkerAd.ps1), and the worker's identity is given access to the database with
    Grant-EpsHybridWorkerAccess.ps1.
    It: copies the worker's code to <Root>\versions\<version> and points the junction <Root>\app at it (2.0.102); locks <Root> down (only SYSTEM and Administrators write the code the gMSA runs,
    the gMSA reads it and writes only <Root>\logs); writes <Root>\worker.json (the database, the worker's name - no
    secret); on an Arc server adds the gMSA to the local group 'Hybrid agent extension applications' (it reads the Arc
    agent's identity key); grants the gMSA 'Log on as a batch job'; registers the task 'EntraPolicySuite Hybrid Worker'
    (every 5 minutes, as the gMSA) and runs it once; registers the task 'EntraPolicySuite Hybrid Worker Update' (every hour, as
    SYSTEM: Update-EpsHybridWorker.ps1 - the worker follows the version the install runs, only from Invardia's signed
    release, switched back automatically when the new version fails its self-test).
    On an Azure VM it adds the outbound Windows Firewall rule 'Entra Policy Suite Hybrid Worker - metadata service block':
    only SYSTEM and the gMSA reach the instance metadata service (the server's managed identity), every other account is
    blocked; the rule is read back, and the hourly update applies and reads it back again on every run and shows its state on
    the Hybrid worker page. An account that does not resolve stops the install before anything is changed.
    -WhatIf: every step it would take, nothing changed. -Remove: the two tasks, the metadata-service block rule, the group membership, <Root>\app, <Root>\versions, <Root>\host and <Root>\worker.json go
    (the logs stay; the gMSA, the machine and its domain membership are not touched).
    Sharing a server with another product's worker is not available: install the Entra Policy Suite worker on a server of
    its own. -Remove always works; on a server that already holds another product's registration it refuses until that one is
    removed, and it deletes the worker's own marker C:\ProgramData\HybridWorkerHost\host.json after. -Guests lists such
    registrations (read only).
    -Network Auto|Public|Private (HYBRID-WORKER-1 G3): before anything changes, the database name is resolved and TCP 1433 is
    tried from this server; Private also requires the private endpoint's address (the zone link and the DCs' forwarder:
    Grant-EpsHybridWorkerAccess.ps1 -PrivateDnsLinkVnetId). A worker outside Azure with a public database needs its egress
    IP in the SQL firewall (Grant-EpsHybridWorkerAccess.ps1 -SqlAllowedPublicIp -WorkerName).
.EXAMPLE
    .\Install-EpsHybridWorker.ps1 -GmsaName 'CORP\gmsa-eps$' -SqlServer example.database.windows.net -WhatIf
.LINK
    https://invardia.com/docs/eps/scripts/Install-EpsHybridWorker
.NOTES
    Requirements (HOST-2):
      - PowerShell 7.2 or later (Windows Server, PowerShell 7 in Program Files); Windows PowerShell 5.1 is not supported. No PowerShell module to install.
      - Run elevated (as Administrator).
      - Rights of the person running it: local Administrator on the worker (the worker machine).
      - Hosts it calls: <server>.database.windows.net (the worker, every cycle), the domain controllers (LDAP, the worker), https://invardia.com and the release download it names (the update check every hour, HTTPS outbound).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidatePattern('^$|^([^\\]+\\)?[^\\]+\$$|^[A-Za-z0-9._-]{1,15}$')][string]$GmsaName = '',   # required, except for the read-only -Guests; with -Setup the name alone is enough
    [string]$SqlServer,
    [string]$Database = 'eps',
    [string]$WorkerName = $env:COMPUTERNAME,
    [string]$AdServer = '',
    [string]$ManagedIdentityClientId = '',
    [ValidateSet('Auto', 'AzureVm', 'Arc')][string]$HostType = 'Auto',
    # HYBRID-WORKER-1 G3: Private = the database must resolve to its private endpoint from here; Public / Auto = any address
    [ValidateSet('Auto', 'Public', 'Private')][string]$Network = 'Auto',
    [string]$Root = 'C:\EntraPolicySuite',
    [ValidateSet('', 'pim')][string]$AsGuestOf = '',
    # V1-PARITY P14 (v1: Internal_Prod / DMZ_Prod / Internal_Dev / Internal_Test): the AD environment this worker serves -
    # it then takes only the changes of users in that environment (setting HybridWorker.EnvironmentByUpnSuffix). Empty =
    # the only AD (every change without an environment).
    [ValidatePattern('^$|^[A-Za-z0-9_-]{1,50}$')][string]$Environment = '',
    [string]$SourcePath = '',   # empty = the files this script came with
    [switch]$Remove,
    # HYBRID-WORKER-1 G5: READ ONLY - the guests registered on this host (PIM's -Phase Guests line format)
    [switch]$Guests,
    # 2.1.147 SCRIPT-PLUS-PREFILLED-COMMAND (framework §12.19): the guided setup - the plan first, -Apply does it, exit code 10
    # where another team must act, -Resume goes on (EPS-WorkerSetup.ps1)
    # 2.1.147: not offered yet - left out of the help, the examples and the tab completion until it is proven on a real domain
    [Parameter(DontShow)][switch]$Setup,
    [Parameter(DontShow)][switch]$Apply,
    [Parameter(DontShow)][switch]$Resume,
    # for the commands of the other teams: the tag attributes the worker writes, and where Entra Policy Suite is installed
    [Parameter(DontShow)][ValidatePattern('^extensionAttribute([1-9]|1[0-5])$')][string[]]$Attributes,
    [Parameter(DontShow)][string]$TenantId = '',
    [Parameter(DontShow)][string]$SubscriptionId = '',
    [Parameter(DontShow)][string]$ResourceGroup = ''
)
#Requires -Version 7.2
#Requires -RunAsAdministrator

$ErrorActionPreference = 'Stop'
Write-Host 'Documentation: https://invardia.com/docs/eps/scripts/Install-EpsHybridWorker'   # SCRIPT-DOC-1: its documentation page (the docUrl of its .doc.json)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptLog.ps1'); [void](Start-EpsScriptLog -Name 'Install-EpsHybridWorker' -Parameters $PSBoundParameters)   # SECURITY-PACK-1 (2.1.142): a local log of this run, its path printed
$task = 'EntraPolicySuite Hybrid Worker'; $taskPath = '\EPS\'   # its own task folder (§12.26: never the host's names)
$guestFile = 'C:\ProgramData\HybridWorkerHost\guests\eps.json'
# HYBRID-WORKER-1 G5: the shared host registry (the same path and format as PIM's and the shared host scripts)
$hostFile = 'C:\ProgramData\HybridWorkerHost\host.json'; $guestDir = 'C:\ProgramData\HybridWorkerHost\guests'
if ($AsGuestOf -and -not $PSBoundParameters.ContainsKey('Root')) { $Root = 'C:\EPS' }   # a sibling of C:\PIM, never inside it
# 2.1.80: a shared server is not offered - a guest install or re-run is refused (a test environment variable enables it for
# testing only); -Remove and the read-only -Guests always work
if ($AsGuestOf -and -not $Remove -and -not $Guests -and "$env:EPS_HYBRIDWORKER_LAB" -ne '1') {
    throw 'Sharing a server with another product''s hybrid worker is not supported yet - install the Entra Policy Suite worker on a server of its own. Nothing was changed.'
}
$arcGroup = 'Hybrid agent extension applications'
$isArc = if ($HostType -eq 'Auto') { [bool](Get-Service -Name himds -ErrorAction SilentlyContinue) } else { $HostType -eq 'Arc' }
$what = [bool]$WhatIfPreference; $WhatIfPreference = $false
# WORKER-ACL-1 (2.1.74): a step that fails stops the install - 'Installed' is printed only when every step succeeded
$script:stepFailed = $false
function Step($text, [scriptblock]$do) {
    if ($what) { Write-Host "  WhatIf: $text"; return }
    Write-Host "  $text"
    try { & $do } catch { $script:stepFailed = $true; Write-Host "  FAILED: $text - $($_.Exception.Message)" -ForegroundColor Red; throw }
}
function Get-EpsInstallAccountSid([string]$Account) {
    try { ([Security.Principal.NTAccount]$Account).Translate([Security.Principal.SecurityIdentifier]).Value }
    catch { throw "$Account could not be resolved to a SID - create it first (Initialize-EpsHybridWorkerAd.ps1) and check this server can read it" }
}

# ---------------------------------------------------------------------------- HYBRID-WORKER-1 - what this script TRUSTS on a host
# Reviews O/P 2026-11-29: C:\ProgramData lets every user create files and folders and C:\ lets them create folders. A
# host.json, a guests\*.json, PIM's C:\PIM\bin script and the folder SYSTEM writes into are used ONLY when they read back
# owned by SYSTEM / Administrators / TrustedInstaller, no link, no other writer (Test-EpsAdminOnlyPath; PIM checks its guest
# files the same way). Anything else is reported and never read, run, deleted under or written into.
function Get-EpsTrustFolders([string]$Path) {
    # review R 1: a file is only as safe as the folders that hold it (an owner of the folder can delete, rename or swap the
    # file) - C:\ProgramData\HybridWorkerHost (+ guests\) for the registry, the file's own folder otherwise
    $reg = Split-Path -Parent $hostFile
    if ($script:EpsRegistryPending -and $Path.StartsWith("$reg\", [StringComparison]::OrdinalIgnoreCase)) { return @() }   # -WhatIf: not locked yet
    if ($Path.StartsWith("$reg\", [StringComparison]::OrdinalIgnoreCase)) { @($reg) + @(if ($Path.StartsWith("$guestDir\", [StringComparison]::OrdinalIgnoreCase)) { $guestDir }) }
    else { $p1 = Split-Path -Parent $Path; @($p1) + @(if ((Split-Path -Parent $p1) -match '^[A-Za-z]:\\.+') { Split-Path -Parent $p1 }) }
}
function Stop-EpsCheck([string]$Message) {
    # review U 4: a refusal BEFORE any change - under -WhatIf it is listed and the dry run goes on, else it stops the run
    if ($what) { Write-Warning "WhatIf: the run would stop here - $Message"; $script:EpsWhatIfStops++ } else { throw $Message }
}
function Test-EpsRootShape([string]$Path) {
    # review U 1: an Entra Policy Suite worker folder - its worker.json names a gMSA and a database, or its app is a junction
    # into its own versions\; never PIM's folder
    if ("$Path" -like 'C:\PIM*') { return $false }
    $wj = Join-Path $Path 'worker.json'
    if (Test-Path -LiteralPath $wj) { try { $w = Get-Content -LiteralPath $wj -Raw | ConvertFrom-Json; if ("$($w.Gmsa)" -and "$($w.ConnectionString)" -match 'database\.windows\.net') { return $true } } catch { } }
    $t = Get-EpsWorkerAppTarget -Root $Path
    [bool]($t.Kind -eq 'junction' -and "$($t.Path)".StartsWith((Join-Path $Path 'versions') + '\', [StringComparison]::OrdinalIgnoreCase))
}
function Get-EpsUntrustedAdvice([string]$Path) {
    # what an administrator does with a file / folder that is not trusted (reviews S 4 / T 3: often an admin's own file,
    # owned by the admin user when "default owner = object creator" - then its owner is set to Administrators)
    "look at who made $Path - if an administrator did, give it to Administrators (icacls `"$Path`" /setowner *S-1-5-32-544) and run this again; if not, delete it"
}
function Read-EpsHostRegistryFile([string]$Path, [switch]$NoDelete) {
    # -> @{ State = 'missing' | 'untrusted' | 'ok'; Value; Reason } - the file AND the folders that hold it must be trusted
    if (-not (Test-Path -LiteralPath $Path)) { return @{ State = 'missing'; Value = $null; Reason = "$Path does not exist" } }
    # framework HYBRID-WORKER-1 "host.json trust" (PIM's host review, Invardia 2026-11-29): an untrusted FOLDER = nothing read,
    # nothing taken over, reported; an untrusted FILE in the trusted registry folders = deleted (its name only), never read
    $folders = @(Get-EpsTrustFolders $Path)
    if ($folders.Count) { $tf = Test-EpsAdminOnlyPath -Path $folders; if (-not $tf.Ok) { return @{ State = 'untrusted'; Value = $null; Reason = "the folder of $Path is not trusted: $($tf.Reason)" } } }
    $t = Test-EpsAdminOnlyPath -Path @($Path)
    if (-not $t.Ok) {
        $reg = Split-Path -Parent $hostFile
        # only on a real verdict (an owner, a writer, a link) - never on a read error (review AH round 10 L2)
        $real = "$($t.Reason)" -notmatch '(?i)cannot be read|could not be read|does not exist'
        if ($folders.Count -and -not $what -and -not $NoDelete -and $Path.StartsWith("$reg\", [StringComparison]::OrdinalIgnoreCase) -and $real) {
            try { [IO.File]::Delete($Path) } catch { return @{ State = 'untrusted'; Value = $null; Reason = "$Path is not trusted ($($t.Reason)) and could not be deleted: $((("$($_.Exception.Message)") -split "`n")[0])" } }   # a file (or a link to one): the name only
            $why = "$Path was not trusted ($($t.Reason)) - deleted, never read"
            Write-Warning $why
            return @{ State = 'missing'; Value = $null; Deleted = $true; Reason = $why }
        }
        return @{ State = 'untrusted'; Value = $null; Real = [bool]($real -and $folders.Count); Reason = "$Path is not trusted: $($t.Reason)" }
    }
    try { @{ State = 'ok'; Value = (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json); Reason = '' } } catch { @{ State = 'untrusted'; Value = $null; Reason = "$Path cannot be read" } }
}
function Test-EpsRootPath([string]$Path) {
    # a plain local folder below a drive's root: no quote (ASCII or typographic), no line break, not the drive itself
    $p = "$Path".TrimEnd('\')
    $p -match '^[A-Za-z]:\\[^\\''"\u2018-\u201F\r\n][^''"\u2018-\u201F\r\n]*$' -and $p -notmatch '\\\\' -and $p -notmatch '(^|\\)\.\.?(\\|$)'   # no . / .. segment (review Q 7)
}
function Write-EpsTrustedJson([string]$Path, $Object) {
    # reviews Q 2 / 3, R 3: a file this script writes is made FRESH (a file another user made in the meantime keeps its owner
    # when overwritten in place), given Administrators as owner (the default owner can be the admin user) and read back trusted
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $Object | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $Path -Encoding utf8
    $e = Invoke-EpsIcaclsPlan -Plan @(,[string[]]@($Path, '/setowner', '*S-1-5-32-544')); if ($e) { throw $e }
    $rb = Read-EpsHostRegistryFile $Path
    if ($rb.State -ne 'ok') { throw "$Path did not read back trusted after writing it: $($rb.Reason)" }
}
function Initialize-EpsHostRegistry([switch]$ExistingOnly) {
    <# HYBRID-WORKER-1 (reviews P 1, R 1 / 3): C:\ProgramData\HybridWorkerHost and its guests\ - created and LOCKED (SYSTEM +
       Administrators write, Users read, Administrators the owner), read back, in BOTH roles and BEFORE any other change. A folder
       another account can still write after the lock (an explicit entry of its own) stops the install with what to do. #>
    foreach ($rd in (Split-Path -Parent $hostFile), $guestDir) {
        $made = $false
        if (-not (Test-Path -LiteralPath $rd)) {
            if ($ExistingOnly) { continue }
            # review W round 6: created locked in one call (no moment in which Users can make it first), read back as ours
            New-EpsLockedDirectory -Path $rd; $made = $true
        }
        $it = Get-Item -LiteralPath $rd -Force
        if ($it.LinkType -or ($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$rd is a link - refused. Delete the link (it is not the registry), then run this again. Nothing else was changed." }
        # review T 4: a folder another account made can keep a handle with the right to change its ACL - it is never re-owned
        # in place (only its owner is checked here; the lock below replaces the entries)
        # review U 2: one made in THIS run is ours (its owner may be the admin user where "default owner = object creator")
        $own = "$((Get-EpsWorkerAclFacts -Path $rd).Owner)"
        if (-not $made -and (Get-EpsAcceptedOwnerSids) -notcontains $own) { throw "the host registry folder $rd is owned by $own, not Administrators - $(Get-EpsUntrustedAdvice $rd). Nothing else was changed." }
        $e = Invoke-EpsIcaclsPlan -Plan @(Get-EpsHostRegistryAclPlan -Folder $rd); if ($e) { throw "$e - nothing else was changed" }
        $rt = Test-EpsAdminOnlyPath -Path $rd
        if (-not $rt.Ok) { throw "the host registry folder $rd did not read back locked ($($rt.Reason)) - remove that account's entry (icacls `"$rd`" /remove:g <its SID>) or, when no product uses it, the folder, then run this again. Nothing else was changed." }
    }
}
function Get-EpsHostGuests {
    # the OTHER products registered as guests here (eps.json is this product's own registration as a guest). A file that is
    # not trusted (another user wrote it) is IGNORED and reported, never counted - as PIM's -Phase Guests / its IMDS plan
    @(if (Test-Path -LiteralPath $guestDir) { Get-ChildItem -LiteralPath $guestDir -Filter '*.json' -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'eps.json' } | Sort-Object Name | ForEach-Object {
        $rf = Read-EpsHostRegistryFile $_.FullName
        if ($rf.State -ne 'ok') { Write-Warning "ignored guests\$($_.Name): $($rf.Reason)"; return }
        $gp = "$($rf.Value.product)".Trim(); $gt = "$($rf.Value.taskPath)".Trim()
        [pscustomobject]@{ File = $_.Name; Product = $(if ($gp) { $gp } else { $_.BaseName }); TaskPath = $(if ($gt) { $gt } else { '-' }) }
    } })
}
function Initialize-EpsHostDir {
    <# <Root>\host: the ONLY place SYSTEM's one-shot host step writes. It must be admin-owned, no link, only admins write
       (review P 3: a folder a user created before the install keeps that user as owner - and with it the right to change its
       ACL). One that is not is moved aside (never deleted, never followed) and a fresh one made. -> its path #>
    $hd = Join-Path $Root 'host'
    # review U 3: one that is not trusted is REFUSED (a copy moved aside inside the root would stay its maker's)
    if ((Test-Path -LiteralPath $hd) -and -not ($ht = Test-EpsAdminOnlyPath -Path $hd).Ok) { throw "refused to run anything as SYSTEM here: $hd is not trusted ($($ht.Reason)) - $(Get-EpsUntrustedAdvice $hd)" }
    if (-not (Test-Path -LiteralPath $hd)) { New-Item -ItemType Directory -Path $hd | Out-Null; $e = Invoke-EpsIcaclsPlan -Plan @(,[string[]]@($hd, '/setowner', '*S-1-5-32-544')); if ($e) { throw $e } }
    $t = Test-EpsAdminOnlyPath -Path $hd
    if (-not $t.Ok) { throw "refused to run anything as SYSTEM here: $hd - $($t.Reason)" }
    $hd
}
function Test-EpsPimHostScript {
    # PIM's script that runs as SYSTEM, and the folders that hold it: admin-owned, no link, only admins write (review P 1)
    Test-EpsAdminOnlyPath -Path @('C:\PIM', 'C:\PIM\bin', $script:EpsHostMetadataRule.HostScript)
}

function Invoke-EpsHostMetadataAccess {
    <# HYBRID-WORKER-1 G1 (framework §12.26): PIM's -Phase MetadataAccess as SYSTEM (a one-shot task, removed after), then the
       rule read back - after registering the guest's gMSA must be exempt from PIM's metadata-service block, after leaving not.
       Only a TRUSTED PIM script is run (review P 1); SYSTEM writes only into <Root>\host (Initialize-EpsHostDir) of a root
       that reads back locked. -Sid: the gMSA's SID, resolved by the caller BEFORE anything changed ('' = the account is gone). #>
    param([ValidateSet('Present', 'Absent')][string]$Expect, [string]$Sid)
    $hs = $script:EpsHostMetadataRule.HostScript
    if (Test-Path -LiteralPath $hs) {
        $pt = Test-EpsPimHostScript
        if (-not $pt.Ok) { throw "refused to run PIM's $hs as SYSTEM - it is not trusted: $($pt.Reason)" }
        $lk = Test-EpsWorkerFolderLocked -Root $Root
        if (-not $lk.Ok) { throw "refused to run anything as SYSTEM here: $Root is not locked ($($lk.Reason))" }
        $hd = Initialize-EpsHostDir
        $log = Join-Path $hd 'host-metadataaccess.log'
        Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
        $tn = $script:EpsHostMetadataRule.TaskName
        $action = New-ScheduledTaskAction -Execute $pwsh -Argument (Get-EpsHostMetadataAccessArgument -HostScript $hs -LogFile $log)
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
        Register-ScheduledTask -TaskName $tn -TaskPath $taskPath -Action $action -Principal $principal -Settings $settings -Description 'Entra Policy Suite: runs PIM''s -Phase MetadataAccess once (as SYSTEM) after the guest registered or left; removed right after' -Force | Out-Null
        $st = $null; $info = $null; $timedOut = $false
        try {
            $t0 = Get-Date
            Start-ScheduledTask -TaskName $tn -TaskPath $taskPath
            $deadline = (Get-Date).AddMinutes(4)
            do { Start-Sleep -Seconds 3; $st = Get-ScheduledTask -TaskName $tn -TaskPath $taskPath; $info = Get-ScheduledTaskInfo -TaskName $tn -TaskPath $taskPath }
            while (((Get-Date) -lt $deadline) -and ("$($st.State)" -in 'Running', 'Queued' -or $info.LastRunTime -lt $t0.AddSeconds(-5)))
            $timedOut = "$($st.State)" -in 'Running', 'Queued' -or $info.LastRunTime -lt $t0.AddSeconds(-5)
            if ($timedOut) { Stop-ScheduledTask -TaskName $tn -TaskPath $taskPath -ErrorAction SilentlyContinue }
        } finally {
            Unregister-ScheduledTask -TaskName $tn -TaskPath $taskPath -Confirm:$false -ErrorAction SilentlyContinue
            if (Get-ScheduledTask -TaskName $tn -TaskPath $taskPath -ErrorAction SilentlyContinue) { Write-Warning "the one-shot task $taskPath$tn could not be removed - delete it by hand (Task Scheduler > $taskPath)" }
        }
        $tail = if (Test-Path -LiteralPath $log) { (Get-Content -LiteralPath $log -Tail 15) -join "`n" } else { '(no output)' }
        Write-Host $tail -ForegroundColor DarkGray
        if ($timedOut) { throw "PIM's -Phase MetadataAccess did not $(if ($info -and $info.LastRunTime -ge $t0.AddSeconds(-5)) { 'finish' } else { 'start' }) within 4 minutes (stopped; log: $log)" }
        $res = [uint32]$info.LastTaskResult
        if ($res -ne 0) { throw "PIM's -Phase MetadataAccess ended with $res (0x$($res.ToString('X8')); 1 = it threw, 2 = a non-zero exit; log: $log)" }
    } elseif ($Expect -eq 'Present') { throw "PIM's $hs is missing - a guest needs PIM's worker on this host" }
    else { Write-Host "  PIM's worker is no longer on this machine ($hs) - the rule is read back as it is (review P 5)" }
    # 2.1.117 (review C L3): the removal names the gMSA it works with ($gmsaUse - the guest's registered one), the install -GmsaName
    if (-not $Sid) { Write-Host "  $(if ("$gmsaUse") { $gmsaUse } else { $GmsaName }) does not resolve any more (deleted in AD) - PIM's rule cannot name it; nothing to read back"; return }
    $rule = Get-NetFirewallRule -Name $script:EpsHostMetadataRule.RuleName -ErrorAction SilentlyContinue
    $sddl = if ($rule) { "$(($rule | Get-NetFirewallSecurityFilter).LocalUser)" } else { '' }
    $chk = Test-EpsHostMetadataRule -Sddl $sddl -Sid $Sid -Expect $Expect
    if (-not $chk.Ok) { throw $chk.Reason }
    Write-Host "  read back: $($chk.Reason)"
}

$updTask = 'EntraPolicySuite Hybrid Worker Update'   # WORKER-UPD (2.0.102): every hour (WORKER-UPD-2, 2.1.1), as SYSTEM
# review R 2: the pwsh.exe the SYSTEM tasks run is PowerShell 7's own install (never the first one on the PATH), and it must
# read back trusted (admin-owned, no link, no other writer) - checked below before anything is changed
$pwsh = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'PowerShell\7\pwsh.exe'   # review V 6: never $env:ProgramFiles
if (-not (Test-Path -LiteralPath $pwsh)) { $pwsh = '' }
if (-not $SourcePath) { $SourcePath = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
# 2.1.146: the script says its version and what it works with. It cannot read the installation's version here (this server gets its
# database access only in the next step, Grant-EpsHybridWorkerAccess.ps1) - so the worker itself checks it at the start of every
# cycle and refuses an older installation in its log, with both versions (Start-EpsHybridWorker.ps1)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\EPS-ScriptVersion.ps1')
Write-Host "Install-EpsHybridWorker - Entra Policy Suite $(Get-EpsScriptOwnVersion -Root $SourcePath) (the worker works with installations from $($script:EpsScriptMinInstall) on; it checks the version of yours when it runs)"
$wu = Join-Path $SourcePath 'engine\_shared\EPS-WorkerUpdate.ps1'
if (Test-Path -LiteralPath $wu) { . $wu }
if (-not (Get-Command Test-EpsAdminOnlyPath -ErrorAction SilentlyContinue)) { throw "-SourcePath $SourcePath has no engine\_shared\EPS-WorkerUpdate.ps1 (point it at the Entra Policy Suite release folder) - nothing was changed" }
if ($Guests) {
    $script:EpsRegistryPending = $true   # read only: each guest file is judged by itself (the folders are not locked here)
    $gl = @(Get-EpsHostGuests)
    foreach ($g in $gl) { Write-Output ("EPS-HW-GUEST {0} {1} {2}" -f $g.File, ($g.Product -replace '\s', '_'), ($g.TaskPath -replace '\s', '_')) }
    Write-Output "EPS-HW-GUESTS $($gl.Count)"
    return
}
if (($Setup -or $Resume) -and ($Remove -or $AsGuestOf)) { throw '-Setup and -Resume install a worker - they do not go with -Remove or -AsGuestOf. Nothing was changed.' }
if ($Apply -and -not ($Setup -or $Resume)) { throw '-Apply is not needed: this script installs the worker at once (-WhatIf shows the plan). Nothing was changed.' }
if ($Setup -or $Resume) {
    foreach ($f in 'EPS-SqlStore', 'EPS-AdDelegation', 'EPS-WorkerSetup') { . (Join-Path $SourcePath "engine\_shared\$f.ps1") }
    $given = @{}; foreach ($k in $script:EpsWorkerSetupKeys) { if ($PSBoundParameters.ContainsKey($k)) { $given[$k] = $PSBoundParameters[$k] } }
    # the third step is this script itself, without -Setup
    $install = { param($Parameters, $Plan) & (Join-Path $PSScriptRoot 'Install-EpsHybridWorker.ps1') @Parameters -WhatIf:$Plan }
    exit (Invoke-EpsWorkerSetup -Given $given -Apply:(($Apply -or $Resume) -and -not $what) -Resume:$Resume -Install $install -Installed (Test-Path -LiteralPath (Join-Path $Root 'worker.json')))
}
function Test-EpsPwshTrusted {
    if (-not $pwsh) { return @{ Ok = $false; Reason = "PowerShell 7 is not installed in $([Environment]::GetFolderPath('ProgramFiles'))\PowerShell\7" } }
    # review X round 6: every file of PowerShell 7 that SYSTEM loads (its DLLs too), not only pwsh.exe
    $d7 = Split-Path -Parent $pwsh
    # review AB nit: a sub-folder that cannot be read is NOT skipped - not trusted
    $all = $null; $why = ''
    try { $all = @(Get-ChildItem -LiteralPath $d7 -Recurse -Force -ErrorAction Stop | ForEach-Object { $_.FullName }) } catch { $why = "a part of $d7 cannot be read: $((("$($_.Exception.Message)") -split "`n")[0])" }
    if ($why) { return @{ Ok = $false; Reason = $why } }
    Test-EpsAdminOnlyPath -Path (@($d7) + $all)
}
if ($GmsaName -notmatch '^[^\\]+\\[^\\]+\$$') { throw '-GmsaName is required (DOMAIN\name$ - the gMSA the worker runs as). Nothing was changed.' }
# ---- the parameters and the root, BEFORE anything is changed - also before the registry is locked (review S 3)
if (-not $Remove) {
    if (-not (Test-EpsRootPath $Root)) { throw "-Root '$Root' is not a plain local folder below a drive's root. Nothing was changed." }
    if (-not $SqlServer) { throw '-SqlServer is required (the Entra Policy Suite SQL server: <name>.database.windows.net). Nothing was changed.' }
    if ($SqlServer -notmatch '^[a-z0-9-]{1,63}\.database\.windows\.net$') { throw "-SqlServer '$SqlServer': give <name>.database.windows.net. Nothing was changed." }
    if ($AsGuestOf -and $ManagedIdentityClientId -notmatch '^[0-9a-fA-F-]{36}$') { throw 'as a guest, -ManagedIdentityClientId is required: Entra Policy Suite''s OWN user-assigned identity (id-eps-worker), attached to this VM - never the VM''s system identity. Nothing was changed.' }
    # review R 2: the PowerShell 7 the SYSTEM tasks run, trusted
    $pw = Test-EpsPwshTrusted
    if (-not $pw.Ok) { $m = "PowerShell 7 ($([Environment]::GetFolderPath('ProgramFiles'))\PowerShell\7\pwsh.exe) is required on the worker and must be trusted: $($pw.Reason)"; if ($what) { Write-Warning "WhatIf: the install would stop here - $m" } else { throw "$m. Nothing was changed." } }
    # review T 4: an existing root another account made (and may hold open with the right to change its ACL) is never re-owned
    # in place - refused; an Entra Policy Suite root is owned by Administrators since its first lock
    if (Test-Path -LiteralPath $Root) {
        $ri = Get-Item -LiteralPath $Root -Force
        if ($ri.LinkType -or ($ri.Attributes -band [IO.FileAttributes]::ReparsePoint)) { Stop-EpsCheck "$Root is a link - refused. Nothing was changed." }
        else {
            $ro = "$((Get-EpsWorkerAclFacts -Path $Root).Owner)"
            if ((Get-EpsAcceptedOwnerSids) -notcontains $ro) { Stop-EpsCheck "$Root exists and is owned by $ro, not Administrators - $(Get-EpsUntrustedAdvice $Root). Nothing was changed." }
            # review AB round 7: an existing root nobody but SYSTEM / Administrators can write (else something planted in it would
            # have its target's entries rewritten by the lock) - a root this script made always is
            $rw = Test-EpsAdminOnlyFacts -Items @(@{ Path = $Root; Owner = $script:EpsWorkerAclAdminsSid; Link = $false; Rules = @((Get-EpsWorkerAclFacts -Path $Root).Rules) })
            if (-not $rw.Ok) { Stop-EpsCheck "$Root exists and others can write it ($($rw.Reason)) - remove $Root and let this script create it (it makes it locked). Nothing was changed." }
            # reviews U 3 / V 1: and nothing under it another account made (it keeps the right to change its own ACL)
            $fo = @(Get-EpsForeignOwnedItems -Root $Root)
            if ($fo.Count) { Stop-EpsCheck "$($fo.Count) item(s) under $Root are owned by another account or are links ($(@($fo | Select-Object -First 3 | ForEach-Object { "$($_.Path) - $($_.Owner)" }) -join '; ')) - look at who made them: delete them, or remove $Root and let this script create it; then run this again. Nothing was changed." }
        }
    }
} elseif ($PSBoundParameters.ContainsKey('Root')) {
    # review T 6: a -Root typed for -Remove must be an Entra Policy Suite worker folder (its app / versions are deleted)
    if (-not (Test-EpsRootPath $Root) -or -not (Test-EpsRootShape $Root)) { throw "-Root '$Root' is not an Entra Policy Suite worker folder (no worker.json, app, versions or host in it). Nothing was changed." }
}
# HYBRID-WORKER-1 (reviews P 1, R 1 / 3): the shared host registry is locked and read back FIRST - before any host file in it is
# read (a registry folder Users can still create in is never trusted) and before any other change, in both roles.
# -Remove only locks what is there; -WhatIf only says it would, and then judges each file by itself.
if ($what) { $script:EpsRegistryPending = $true; Write-Host "  WhatIf: lock and read back $(Split-Path -Parent $hostFile) and $guestDir (SYSTEM + Administrators write, Users read)" } else { Initialize-EpsHostRegistry -ExistingOnly:$Remove }
if ($Remove) {
    # ---- what this server is to Entra Policy Suite, decided BEFORE anything changes (reviews M/N/O/P)
    # a guest's root comes from its OWN guest file - only when that file is trusted (review O 4 / P 2: anyone can plant one)
    # reviews AI + AJ round 11 M1: read WITHOUT deleting - an untrusted guest file is still the only record that this server
    # was a guest; it is kept (never read) until this guest's leave record is written, then deleted as a Step below
    $gf = Read-EpsHostRegistryFile $guestFile -NoDelete
    $gfUntrusted = $gf.State -eq 'untrusted' -and $gf.Real
    if ($gf.State -eq 'untrusted' -and -not $gfUntrusted) { Stop-EpsCheck "$($gf.Reason) - $(Get-EpsUntrustedAdvice $guestFile). Nothing was changed." }
    $gj = $gf.Value
    if ($gfUntrusted -and -not $PSBoundParameters.ContainsKey('Root') -and -not $AsGuestOf) { Stop-EpsCheck "$($gf.Reason) - it is not read, and kept: this server was Entra Policy Suite's guest host. Run -Remove again with -Root <its folder, e.g. C:\EPS> (or -AsGuestOf pim for C:\EPS) so PIM's metadata-service rule is set back; the file is deleted unread once the guest's leave record is written. Nothing was changed." }
    # review R 1: the file must be THIS product's, and its root never PIM's folder
    if ($gj -and "$($gj.product)" -ne 'entrapolicysuite') { Stop-EpsCheck "$guestFile names the product '$($gj.product)', not entrapolicysuite - look at it. Nothing was changed." }
    if ($gj -and "$($gj.root)" -and -not $PSBoundParameters.ContainsKey('Root')) {
        if (-not (Test-EpsRootPath "$($gj.root)") -or "$($gj.root)" -like 'C:\PIM*') { Stop-EpsCheck "the guest file names the root '$($gj.root)' - not a plain local folder of Entra Policy Suite's; give -Root. Nothing was changed." }
        $Root = "$($gj.root)".TrimEnd('\')
    }
    # a guest that left half-way (its guest file gone, the rule step failed): <Root>\host\left.json - also found at the guest
    # root C:\EPS when -Root / -AsGuestOf is not repeated (review O 2)
    # reviews Q 4 / R 4: only a TRUSTED C:\EPS\host\left.json, and never on a server whose trusted host.json names entrapolicysuite
    # (then this is Entra Policy Suite's own worker - its host rule must hold)
    if (-not $gj -and -not $PSBoundParameters.ContainsKey('Root') -and -not $AsGuestOf -and -not (Test-Path -LiteralPath (Join-Path $Root 'host\left.json'))) {
        $hf0 = Read-EpsHostRegistryFile $hostFile
        if (-not ($hf0.State -eq 'ok' -and "$($hf0.Value.product)" -eq 'entrapolicysuite') -and (Read-EpsHostRegistryFile 'C:\EPS\host\left.json').State -eq 'ok') { $Root = 'C:\EPS' }
    }
    $leftFlag = Join-Path $Root 'host\left.json'
    $lf = Read-EpsHostRegistryFile $leftFlag
    if ($lf.State -eq 'untrusted') { Stop-EpsCheck "$($lf.Reason) - $(Get-EpsUntrustedAdvice $leftFlag). Nothing was changed." }
    $wasGuest = [bool]$gj -or $lf.State -eq 'ok' -or $gfUntrusted
    if (-not $wasGuest) {
        # HYBRID-WORKER-1 G5: Entra Policy Suite's OWN worker is a host - never removed while another product is its guest
        $og = @(Get-EpsHostGuests)
        if ($og.Count) { Stop-EpsCheck "this server hosts $($og.Count) other product(s) as guests ($(@($og | ForEach-Object { "$($_.Product) (guests\$($_.File))" }) -join ', ')) - remove each guest first (its own -Remove), then run this again. Nothing was changed." }
    }
    $needRule = $wasGuest -and -not $isArc
    $gSid = ''
    # 2.1.117 PARAM-REASSIGN guard: the gMSA this removal works with is a local - -GmsaName carries a ValidatePattern
    $gmsaUse = $GmsaName
    if ($needRule) {
        # everything the rule step needs is checked BEFORE the guest file goes (reviews M B2 / O 3: a failure after it is never stuck)
        $pw = Test-EpsPwshTrusted
        if (-not $pw.Ok) { Stop-EpsCheck "the PowerShell 7 the SYSTEM step would run is not trusted ($($pw.Reason)) - reinstall PowerShell 7. Nothing was changed." }
        # review Q nit: the gMSA the guest registered with (its eps.json / left.json), not only what was typed
        $regGmsa = "$(if ($gj) { $gj.gmsa } elseif ($lf.State -eq 'ok') { $lf.Value.gmsa })".Trim()
        if ($regGmsa -and $regGmsa -notmatch '^[^\\]+\\[^\\]+\$$') { throw "the guest's record names the gMSA '$regGmsa' - not DOMAIN\name`$; look at $guestFile / $leftFlag. Nothing was changed." }
        if ($regGmsa -and $regGmsa -ne $GmsaName) { Write-Warning "the guest registered with $regGmsa, not $GmsaName - the rule is read back for $regGmsa"; $gmsaUse = $regGmsa }
        $lk = Test-EpsWorkerFolderLocked -Root $Root
        $fo = @(Get-EpsForeignOwnedItems -Root $Root)
        if ($fo.Count) { Stop-EpsCheck "$($fo.Count) item(s) under $Root are owned by another account or are links ($(@($fo | Select-Object -First 3 | ForEach-Object { "$($_.Path) - $($_.Owner)" }) -join '; ')) - $(Get-EpsUntrustedAdvice $Root) Nothing was changed." }
        if (-not $lk.Ok) { Stop-EpsCheck "$Root is not locked ($($lk.Reason)) - the rule step would be refused; fix the folder (reinstall), or run C:\PIM\bin\Install-PimHybridWorker.ps1 -Phase MetadataAccess as SYSTEM by hand and delete $guestFile. Nothing was changed." }
        if (Test-Path -LiteralPath $script:EpsHostMetadataRule.HostScript) { $pt = Test-EpsPimHostScript; if (-not $pt.Ok) { Stop-EpsCheck "PIM's script is not trusted ($($pt.Reason)) - nothing is run as SYSTEM. Only the registry folders' permissions were set." } }
        try { $gSid = ([Security.Principal.NTAccount]$gmsaUse).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $gSid = '' }
    }
    Step "unregister the scheduled task '$taskPath$task'" { Unregister-ScheduledTask -TaskName $task -TaskPath $taskPath -Confirm:$false -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false -ErrorAction SilentlyContinue }
    Step "unregister the scheduled task '$taskPath$updTask'" { Unregister-ScheduledTask -TaskName $updTask -TaskPath $taskPath -Confirm:$false -ErrorAction SilentlyContinue }
    # SHARED-WORKER / HYBRID-WORKER-1 (no guest exemption, PIM 3.1.90) (2.1.121): Entra Policy Suite's own metadata-service block goes with the worker (read back gone);
    # another product's rule is never touched here
    Step "remove the metadata-service block '$($script:EpsMetadataBlockRule.DisplayName)' (read back gone)" {
        $rm = Remove-EpsMetadataBlock
        if (-not $rm.Ok) { throw $rm.Reason }
        Write-Host "  $($rm.Reason)"
    }
    if ($needRule) { Step "record that this guest is leaving ($leftFlag - a failed rule step is finished by the next -Remove)" { $hd = Initialize-EpsHostDir; Write-EpsTrustedJson (Join-Path $hd 'left.json') ([ordered]@{ product = 'entrapolicysuite'; gmsa = $gmsaUse; leftUtc = [datetime]::UtcNow.ToString('o') }) } }
    if ($gj -or $gfUntrusted) { Step "delete the guest registration $guestFile$(if ($gfUntrusted) { ' (untrusted - never read)' }) (the host may then be removed)" { [IO.File]::Delete($guestFile) } }
    # HYBRID-WORKER-1 G1: PIM's metadata-service rule drops this gMSA again (framework §12.26)
    if ($needRule) {
        Step "re-apply PIM's metadata-service rule (-Phase MetadataAccess as SYSTEM) and read back that $gmsaUse is no longer exempt" { Invoke-EpsHostMetadataAccess -Expect Absent -Sid $gSid }
        Step "the guest has left: delete $leftFlag" { Remove-Item -LiteralPath $leftFlag -Force -ErrorAction SilentlyContinue }
    }
    if ($isArc) { Step "remove $gmsaUse from the local group '$arcGroup'" { Remove-LocalGroupMember -Group $arcGroup -Member $gmsaUse -ErrorAction SilentlyContinue } }
    # (2.1.82 HWLAB-2-2: everything but the logs goes - also <Root>\host and worker.json)
    Step "delete $Root\app, $Root\versions, $Root\host and $Root\worker.json (the logs stay)" {
        if (-not (Test-Path -LiteralPath $Root)) { Write-Host "  $Root is not there - nothing to delete"; return }
        if (-not (Test-EpsRootShape $Root)) { Write-Warning "$Root is not an Entra Policy Suite worker folder - its app and versions are NOT deleted"; return }
        $a = Join-Path $Root 'app'
        if (Test-Path -LiteralPath $a) { $i = Get-Item -LiteralPath $a -Force; if ($i.LinkType -and $i.LinkType -ne 'HardLink') { $i.Delete() } else { Remove-Item -LiteralPath $a -Recurse -Force -ErrorAction SilentlyContinue } }
        Remove-Item -LiteralPath (Join-Path $Root 'versions') -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $Root 'host') -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath (Join-Path $Root 'worker.json') -Force -ErrorAction SilentlyContinue
    }
    if (-not $wasGuest) {
        $hf = Read-EpsHostRegistryFile $hostFile
        if ($hf.State -eq 'ok' -and "$($hf.Value.product)" -eq 'entrapolicysuite') { Step "delete the host marker $hostFile (no guest is registered)" { Remove-Item -LiteralPath $hostFile -Force } }
        elseif ($hf.State -eq 'untrusted') { Write-Warning "$($hf.Reason) - left as it is" }
    }
    Write-Host 'Removed. The gMSA, its AD delegation and the database user are not touched (Initialize-EpsHybridWorkerAd.ps1 -Remove, Grant-EpsHybridWorkerAccess.ps1 -Remove).'
    return
}
# ---- the host checks, BEFORE any step (reviews O 1 / P 4: a refusal after the tasks were registered left them running)
$hf = Read-EpsHostRegistryFile $hostFile
if ($hf.State -eq 'untrusted') { Stop-EpsCheck "$($hf.Reason) - $(Get-EpsUntrustedAdvice $hostFile). Nothing else was changed." }
$hostProduct = if ($hf.State -eq 'ok') { "$($hf.Value.product)".Trim() } else { '' }
# review Q 5: PIM counts as installed only by a TRUSTED worker.json (any user can create C:\PIM\bin\worker.json)
$pimHere = $false; $pimFile = Test-Path -LiteralPath 'C:\PIM\bin\worker.json'; $pimT = $null
if ($pimFile) {
    $pimT = Test-EpsAdminOnlyPath -Path @('C:\PIM', 'C:\PIM\bin', 'C:\PIM\bin\worker.json')
    if ($pimT.Ok) { $pimHere = $true } else { Write-Warning "C:\PIM\bin\worker.json is not trusted ($($pimT.Reason)) - not taken as PIM's worker" }
}
if ($AsGuestOf -eq 'pim') {
    # HYBRID-WORKER-1 (owner 2026-11-29): ONE product per Azure Arc server - an Arc server has only its system identity, and
    # that belongs to the product installed on it. A guest needs an Azure VM (its own user-assigned identity).
    if ($isArc) { throw 'a guest on an Azure Arc server is not supported: one product per Arc server (an Arc server has only its system identity, which belongs to the product installed on it - framework §12.26). Install Entra Policy Suite''s own worker on another server, or use an Azure VM host' }
    # the host marker (Invardia 2026-11-29, one way for every product): a trusted host.json naming PIM; until PIM writes it, a
    # trusted C:\PIM\bin\worker.json
    if ($hostProduct -and $hostProduct -notin 'pim', 'pim4entraps') { Stop-EpsCheck "$hostFile names the host product '$hostProduct', not PIM - Entra Policy Suite cannot be PIM's guest here" }
    $hostOk = $hostProduct -in 'pim', 'pim4entraps'
    if (-not $hostOk -and $pimHere) { $hostOk = $true }
    # review V 4: PIM's files are never taken over on this script's advice - PIM's own installer sets their permissions
    if (-not $hostOk -and $pimFile) { Stop-EpsCheck "PIM's worker files are there but not trusted ($($pimT.Reason)) - reinstall PIM's hybrid worker (its installer sets the permissions of C:\PIM), then run this again. Nothing else was changed." }
    if (-not $hostOk) { Stop-EpsCheck "PIM's hybrid worker is not installed on this machine (no trusted $hostFile naming PIM, no C:\PIM\bin\worker.json) - install it first, or install Entra Policy Suite's own worker. Nothing else was changed." }
    $pt = Test-EpsPimHostScript
    if (-not $pt.Ok) { Stop-EpsCheck "PIM's $($script:EpsHostMetadataRule.HostScript) is not trusted ($($pt.Reason)) - nothing is run as SYSTEM" }
    $gfx = Read-EpsHostRegistryFile $guestFile
    if ($gfx.State -eq 'untrusted') { Stop-EpsCheck "$($gfx.Reason) - $(Get-EpsUntrustedAdvice $guestFile). Nothing else was changed." }
    if ($ManagedIdentityClientId -notmatch '^[0-9a-fA-F-]{36}$') { throw 'as a guest, -ManagedIdentityClientId is required: Entra Policy Suite''s OWN user-assigned identity (id-eps-worker), attached to this VM - never the VM''s system identity' }
    if ($Root -like 'C:\PIM*') { throw "-Root $Root is inside PIM's folder - a guest has its own root beside it (C:\EPS)" }
} else {
    # Entra Policy Suite's OWN worker: this server must not already be another product's host
    if ($hostProduct -and $hostProduct -ne 'entrapolicysuite') { Stop-EpsCheck "$hostFile names the host product '$hostProduct' - this server already hosts another product's worker - install the Entra Policy Suite worker on a server of its own. Nothing else was changed." }
    # review W round 6: an own worker installed here BEFORE (its worker.json in an EPS root) is still upgraded / repaired
    if ($pimFile -and $hostProduct -ne 'entrapolicysuite' -and -not ((Test-Path -LiteralPath $Root) -and (Test-EpsRootShape $Root))) { Stop-EpsCheck "PIM's hybrid worker is on this server (C:\PIM\bin\worker.json) - install the Entra Policy Suite worker on a server of its own. Nothing else was changed." }
    # SHARED-WORKER / HYBRID-WORKER-1 (no guest exemption, PIM 3.1.90) (2.1.121): every account the metadata-service block exempts resolves BEFORE anything
    # changes - one that does not is never exempted, and the install stops (fail closed)
    if (-not $isArc) {
        $mbPlan = Get-EpsMetadataBlockPlan -Config @{ Gmsa = $GmsaName }
        if (-not $mbPlan.Ok) { Stop-EpsCheck "the metadata-service block cannot be set: $($mbPlan.Problems -join '; ') - an account that does not resolve is never exempted. Create the gMSA first (Initialize-EpsHybridWorkerAd.ps1) and check that this server can read it in AD, then run this again. Nothing else was changed." }
    }
}
if (-not (Test-EpsRootPath $Root)) { throw "-Root '$Root' is not a plain local folder below a drive's root" }
if (-not $SqlServer) { throw '-SqlServer is required (the Entra Policy Suite SQL server: <name>.database.windows.net)' }
if ($SqlServer -notmatch '^[a-z0-9-]{1,63}\.database\.windows\.net$') { throw "-SqlServer '$SqlServer': give <name>.database.windows.net" }

if (-not (Test-Path -LiteralPath $wu)) { throw "-SourcePath $SourcePath has no engine\_shared\EPS-WorkerUpdate.ps1 (point it at the Entra Policy Suite release folder)" }
# the worker's parts only, every required file there, nothing under pro\ (framework §5.5: the worker runs the Community files)
$fl = Test-EpsWorkerFileList -Names @(Get-EpsWorkerFileList -Tree $SourcePath)
if (-not $fl.Ok) { throw "-SourcePath $SourcePath`: $($fl.Reason)" }
$srcVersion = (Get-Content -LiteralPath (Join-Path $SourcePath 'VERSION') -Raw).Trim()
Write-Host "Entra Policy Suite hybrid worker '$WorkerName' on $env:COMPUTERNAME ($(if ($isArc) { 'Azure Arc' } else { 'Azure VM' })), AD as $GmsaName, SQL $SqlServer/$Database" -ForegroundColor Cyan

# HYBRID-WORKER-1 G3: the way to the database, read back from THIS server before anything is changed - the name resolves
# (Private: to the private endpoint only) and TCP 1433 answers
# (read only, so it runs under -WhatIf too - review M 12; there a failure is a warning)
Write-Host "  read back the way to the database from this server: $SqlServer resolves$(if ($Network -eq 'Private') { ' to its private endpoint' }) and TCP 1433 answers"
$addr = @(try { [System.Net.Dns]::GetHostAddresses($SqlServer) | ForEach-Object { $_.IPAddressToString } } catch { })
$tcp = $false
if ($addr.Count) { $c = [System.Net.Sockets.TcpClient]::new(); try { $tcp = $c.ConnectAsync($SqlServer, 1433).Wait(10000) -and $c.Connected } catch { $tcp = $false } finally { $c.Dispose() } }
$v = Get-EpsWorkerSqlPathVerdict -Addresses $addr -Connected $tcp -Network $Network -SqlServer $SqlServer
if (-not $v.Ok) { if ($what) { Write-Warning "WhatIf: the install would stop here - $($v.Reason)" } else { Write-Host "  FAILED: $($v.Reason)" -ForegroundColor Red; throw $v.Reason } }
else { Write-Host "  read back: $($v.Reason)"; if ($v.Warning) { Write-Warning $v.Warning } }
$appDir = Join-Path $Root 'app'
$verDir = Join-Path $Root "versions\$srcVersion"
# WORKER-ACL-1 (2.1.74): locked down BEFORE any code is copied in, by well-known SIDs (SYSTEM S-1-5-18, Administrators
# S-1-5-32-544 - every Windows language), inheritance off, every icacls exit code checked, read back
Step "lock $Root down: inheritance off; SYSTEM + Administrators full control; $GmsaName read + execute, modify only on logs; no write for anyone else (read back)" {
    # review V 1: a NEW root is created locked in the same call (and read back as ours - review X round 6)
    if (-not (Test-Path -LiteralPath $Root)) { New-EpsLockedDirectory -Path $Root }
    else {
        # review X round 6: an EXISTING root - its entries made right FIRST (nobody else can add anything after this), THEN the
        # scan for items another account made, THEN the re-own (never the other way round)
        # review AB round 7: logs first - protected and ours (an older one moved out of $Root unchanged), so the root's entries
        # set next are never pushed into it
        $lg = Initialize-EpsWorkerLogs -Root $Root -WorkerSid (Get-EpsInstallAccountSid $GmsaName)
        if (-not $lg.Ok) { throw "$($lg.Reason) - run this again (stop the worker task first if a log stays in use)" }
        if ($lg.Retired) { Write-Warning "the old $Root\logs was moved into $($lg.Retired) (nothing runs from there) - delete it with the worker task stopped, and without changing its permissions first" }
        $lgi = try { Get-Item -LiteralPath (Join-Path $Root 'logs') -Force -ErrorAction Stop } catch { $null }
        if (-not $lgi) { throw "$Root\logs was removed in the moment after it was made - run this again (stop the worker task first)" }
        if ($lgi.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$Root\logs became a link - refused, nothing else was changed" }
        # HYBRID-WORKER-LOCK-1 point 4 (2.1.138): read first, written only on a difference, then read back
        $re = Set-EpsWorkerRootEntries -Root $Root -WorkerSid (Get-EpsInstallAccountSid $GmsaName); if (-not $re.Ok) { throw $re.Reason }
        $fo2 = @(Get-EpsForeignOwnedItems -Root $Root)
        if ($fo2.Count) { throw "$($fo2.Count) item(s) under $Root are owned by another account or are links ($(@($fo2 | Select-Object -First 3 | ForEach-Object { "$($_.Path) - $($_.Owner)" }) -join '; ')) - look at who made them: delete them, or remove $Root and let this script create it; then run this again" }
    }
    # logs is made (protected, the gMSA modify) by Set-EpsWorkerFolderAcl's first step - never with New-Item (review AB round 7)
    $acl = Set-EpsWorkerFolderAcl -Root $Root -WorkerSid (Get-EpsInstallAccountSid $GmsaName)
    if (-not $acl.Ok) { throw "the folder permissions were not set: $($acl.Reason)" }
}
Step "copy the worker code $srcVersion to $verDir and point $appDir at it (a junction; an older install's $appDir folder is kept as the previous version)" {
    if ((Test-Path -LiteralPath $verDir) -and (Get-EpsWorkerAppTarget -Root $Root).Path.TrimEnd('\') -ne $verDir) { Remove-Item -LiteralPath $verDir -Recurse -Force }
    Copy-EpsWorkerParts -Tree $SourcePath -Destination $verDir
    if ((Get-EpsWorkerAppTarget -Root $Root).Path.TrimEnd('\') -ne $verDir) { [void](Set-EpsWorkerAppLink -Root $Root -Target $verDir) }
}
Step "set and read back the permissions of $Root and the code now in it: only SYSTEM and Administrators can write" {
    $acl = Set-EpsWorkerFolderAcl -Root $Root -WorkerSid (Get-EpsInstallAccountSid $GmsaName)
    if (-not $acl.Ok) { throw "refused: others can write the worker's code - $($acl.Reason)" }
}
$cfg = [ordered]@{ WorkerName = $WorkerName; Gmsa = $GmsaName; AdServer = $AdServer; ManagedIdentityClientId = $ManagedIdentityClientId; Environment = $Environment; HostType = $(if ($isArc) { 'Arc' } else { 'AzureVm' })
                   ConnectionString = "Server=tcp:$SqlServer,1433;Database=$Database;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30" }
Step "write $Root\worker.json fresh (the database and the worker's name - no secret; Administrators the owner)" {
    $wjf = Join-Path $Root 'worker.json'
    if (Test-Path -LiteralPath $wjf) { Remove-Item -LiteralPath $wjf -Force }   # review V 1: a file made by another account keeps its owner when overwritten
    $cfg | ConvertTo-Json | Set-Content -LiteralPath $wjf -Encoding utf8
    $e = Invoke-EpsIcaclsPlan -Plan @(,[string[]]@($wjf, '/setowner', '*S-1-5-32-544')); if ($e) { throw $e }
}
if ($isArc) { Step "add $GmsaName to the local group '$arcGroup' (it reads the Arc agent's identity key)" { if (-not (Get-LocalGroupMember -Group $arcGroup -ErrorAction SilentlyContinue | Where-Object Name -eq $GmsaName)) { Add-LocalGroupMember -Group $arcGroup -Member $GmsaName } } }
Step "grant $GmsaName 'Log on as a batch job' (the task runs as it)" {
    $sid = Get-EpsInstallAccountSid $GmsaName
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "eps-secpol-$([guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $tmp | Out-Null
    # WORKER-ACL-1 (2.1.74): every secedit exit code checked; the right is read back after the change
    $export = {
        param($cfgFile)
        $o = @(& secedit /export /cfg $cfgFile /areas USER_RIGHTS 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -ne 0) { throw "secedit /export failed (exit $LASTEXITCODE): $(@($o | Where-Object { $_.Trim() }) -join ' ')" }
        (Get-Content -LiteralPath $cfgFile | Where-Object { $_ -match '^SeBatchLogonRight' }) -replace '^SeBatchLogonRight\s*=\s*', ''
    }
    try {
        $line = & $export "$tmp\cur.inf"
        if ($line -notmatch [regex]::Escape("*$sid")) {
            $new = @($(if ($line) { $line }), "*$sid") -join ','
            Set-Content -LiteralPath "$tmp\new.inf" -Encoding Unicode -Value "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n[Privilege Rights]`r`nSeBatchLogonRight = $new"
            $o = @(& secedit /configure /db "$tmp\sec.sdb" /cfg "$tmp\new.inf" /areas USER_RIGHTS 2>&1 | ForEach-Object { "$_" })
            $code = $LASTEXITCODE
            $after = & $export "$tmp\after.inf"
            if ($after -notmatch [regex]::Escape("*$sid")) { throw "secedit /configure did not grant 'Log on as a batch job' to $GmsaName (exit $code): $(@($o | Where-Object { $_.Trim() }) -join ' ')" }
            # secedit can end with a warning code for an unrelated setting - the right itself is read back above
            if ($code -ne 0) { Write-Warning "secedit /configure ended with exit $code, but the right is granted (read back)" }
        }
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
# SHARED-WORKER / HYBRID-WORKER-1 (no guest exemption, PIM 3.1.90) (2.1.121): on Entra Policy Suite's OWN worker server, its own metadata-service block - only
# SYSTEM and the worker's gMSA reach the instance metadata service - BEFORE the worker task exists. The same function the
# hourly update applies on every run (Set-EpsMetadataBlock); the accounts were resolved before any change (fail closed).
if (-not $AsGuestOf) {
    Step "apply the metadata-service block '$($script:EpsMetadataBlockRule.DisplayName)': only SYSTEM and $GmsaName reach $($script:EpsMetadataBlockRule.RemoteAddress) (read back)" {
        $mb = Set-EpsMetadataBlock -Config $cfg -Role 'host' -HostType $(if ($isArc) { 'Arc' } else { 'AzureVm' }) -Say { param($m) Write-Host "  $m" }
        if ($mb.State -eq 'failed' -and $mb.RuleOk) { Write-Warning "metadata service block: $($mb.Reason)" }
        elseif ($mb.State -eq 'failed' -or $mb.State -eq 'missing') { throw "the metadata-service block: $($mb.Reason)" }
    }
}
# HYBRID-WORKER-1 G1 (reviews M/N B1): a guest registers and is exempt from PIM's metadata-service block BEFORE its worker
# task exists at all - no trigger can start the gMSA while its managed identity token is still blocked
if ($AsGuestOf) {
    Step "register as a guest of $AsGuestOf's worker host: $guestFile" {
        Write-EpsTrustedJson $guestFile ([ordered]@{ product = 'entrapolicysuite'; root = $Root; taskPath = $taskPath; tasks = @($task, $updTask); gmsa = $GmsaName; uamiClientId = $ManagedIdentityClientId
                    version = $srcVersion; installedUtc = [datetime]::UtcNow.ToString('o') })
    }
    # framework §12.26; PIM Install-PimHybridWorker.ps1:41-46: without this PIM's rule blocks this gMSA's token until PIM's next daily Update
    Step "re-apply PIM's metadata-service rule (-Phase MetadataAccess as SYSTEM) and read back that $GmsaName is exempt" { Invoke-EpsHostMetadataAccess -Expect Present -Sid (Get-EpsInstallAccountSid $GmsaName) }
}
Step "register the task '$task': every 5 minutes as $GmsaName" {
    $action = New-ScheduledTaskAction -Execute $pwsh -Argument "-NoProfile -NonInteractive -File `"$appDir\tools\eps-hybrid-worker\Start-EpsHybridWorker.ps1`" -Root `"$Root`" -Once"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 5)
    $principal = New-ScheduledTaskPrincipal -UserId $GmsaName -LogonType Password -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 40) -StartWhenAvailable
    Register-ScheduledTask -TaskName $task -TaskPath $taskPath -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Entra Policy Suite hybrid worker (DESIGN §6): AD tags + AD group snapshots, through SQL' -Force | Out-Null
}
Step "register the task '$updTask': every hour as SYSTEM (the worker follows the install's version, only from Invardia's signed release)" {
    $action = New-ScheduledTaskAction -Execute $pwsh -Argument "-NoProfile -NonInteractive -File `"$appDir\tools\eps-hybrid-worker\Update-EpsHybridWorker.ps1`" -Root `"$Root`""
    # WORKER-UPD-2 (2.1.1): every hour, not daily 05:30 - with several releases a day a daily check almost never met the
    # moment the ring's signed release IS the install's version, and the worker stayed behind
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10) -RepetitionInterval (New-TimeSpan -Hours 1)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1) -StartWhenAvailable
    Register-ScheduledTask -TaskName $updTask -TaskPath $taskPath -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'Entra Policy Suite hybrid worker update, every hour (framework 5.5): the version the install runs, from Invardia''s signed release; switched back when it fails its self-test' -Force | Out-Null
}
# HYBRID-WORKER-1 G5 (Invardia 2026-11-29, one way for every product): Entra Policy Suite's OWN worker is a host - the
# neutral host marker and the guests registry, where another product (PIM's guest mode) registers; a guest checks host.json
if (-not $AsGuestOf) {
    # the registry folders were locked and read back before any change (Initialize-EpsHostRegistry); host.json is written FRESH
    Step "mark this server as a hybrid worker host: $hostFile (product entrapolicysuite; Administrators the owner, read back)" {
        Write-EpsTrustedJson $hostFile ([ordered]@{ product = 'entrapolicysuite'; root = $Root; hostType = $(if ($isArc) { 'Arc' } else { 'AzureVm' }); version = $srcVersion; installedUtc = [datetime]::UtcNow.ToString('o') })
    }
}
Step "run the task once and show its result" {
    Start-ScheduledTask -TaskName $task -TaskPath $taskPath
    Start-Sleep -Seconds 45
    # review AB nit: never a link the worker's account made (it would show another file)
    $last = Get-ChildItem -LiteralPath (Join-Path $Root 'logs') -Filter 'worker-*.log' -File -ErrorAction SilentlyContinue | Where-Object { -not $_.LinkType -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Sort-Object LastWriteTimeUtc | Select-Object -Last 1
    if ($last) { Get-Content -LiteralPath $last.FullName -Tail 3 } else { Write-Warning "no log yet in $Root\logs - check the task's history" }
}
if ($what) { Write-Host "`nWhatIf: nothing was changed.$(if ($script:EpsWhatIfStops) { " The real run would stop at $($script:EpsWhatIfStops) check(s) - see the warnings above." })" -ForegroundColor $(if ($script:EpsWhatIfStops) { 'Yellow' } else { 'Green' }) }
elseif ($script:stepFailed) { throw 'the install did not finish - a step failed (see FAILED above)' }
else { Write-Host "`nInstalled. The worker heartbeats every 5 minutes; Entra Policy Suite queues AD-synced tags for it." -ForegroundColor Green }
