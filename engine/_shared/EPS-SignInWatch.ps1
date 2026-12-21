# EntraPolicySuite -- the sign-in issue monitor, "Watch sign-ins" (SIGNIN-WATCH-1, DESIGN 24.9; owner 2026-12-20 ~14:30Z:
# "can we also include a way to monitor the sign-in logs every 5 min. goal is to detect users who is having sign-in issues to notify
# people, a default ca + intune notification, but also moe detailed (overide) per persona" / "so fx service account or intune security
# policies issues can be escalated" / "lets say we enable a plicy and some people start to get issues, we want notification, maybe an
# easy way to setup monitoring but where we scope is shorter ike last 15 min" / "problem with the current analyzer is that worst case it
# is 24 hr old data").
#
#   read     = every 5 minutes, only what is new: the sign-in logs since a stored cursor (a short overlap for Microsoft's own delay, a
#              sign-in is never stored twice) and the Intune devices that synced since the last read. Each Graph page goes to SQL as it
#              comes (Read-EpsGraphPages) - never a tenant in memory. Rights already held: AuditLog.Read.All,
#              DeviceManagementManagedDevices.Read.All (and DeviceManagementConfiguration.Read.All for the device's failing policies).
#   store    = eps.SignInEvent (one failed sign-in per policy that failed it; a device that fell out of compliance), eps.SignInPolicyOk
#              (per person and policy the newest sign-in it let through - the CA Policy Analyzer reads both instead of a day of sign-ins)
#   issues   = SQL queries over the store: repeats per person and reason (default 3 in 15 minutes), a spike per policy against its
#              normal rate, any failure of a workload (and of the ServiceAccounts persona), a device out of compliance. ONE issue per
#              person and reason - never one per sign-in; it closes by itself when the failures stop.
#   who      = eps.SignInRule: a default for Conditional Access issues and one for Intune issues (none = the alert recipients), and an
#              override per persona (threshold, window, target, escalation after N minutes without an acknowledgement).
#   watch it = after a policy change (enable, stage, deploy, move to EPS-assigned groups) one policy over a rolling 15 minutes against
#              the hour before the change; the person who made the change is told within one cycle; it ends by itself after 24 hours.
# It runs as an execution of the CA Policy Analyzer job (EPS_SIGNIN_WATCH=1 on its checked queue message), as the daily analysis does:
# no new job, no new queue, no new right; the analyzer's switch (CAPolicyAnalyzer.Enabled) switches it.

$script:EpsSiw = @{
    # its runs are eps.Run rows of their OWN job name, SignInWatch (a background check: hidden on the Runs page unless shown, a good run never
    # sent to Invardia - only a failure or a warning; the CA Policy Analyzer's own runs and its daily analysis stay as they are)
    Job = 'SignInWatch'
    Scope = '{"monitor":null,"request":null,"watch":true}'
    EveryMinutes = 5
    OverlapMinutes = 30          # a read starts this much before its cursor: Microsoft's sign-in log arrives minutes late, sometimes over 10 (2.1.162 review A/B L5; duplicates are skipped by sign-in id)
    FirstMinutes = 60            # the first read ever looks back this far
    MaxCatchUpHours = 24         # after a pause, never more than a day back (the store then covers from there)
    RepeatCount = 3; RepeatMinutes = 15
    SpikeFactor = 3; SpikeMinPeople = 5; SpikeMinBaseMinutes = 60; SpikeBaseHours = 24
    QuietMinutes = 60            # an issue with no new failure for an hour closes by itself
    KeepHours = 72               # the store keeps three days (the analyzer's day + room)
    IssueKeepDays = 90
    WatchWindowMinutes = 15; WatchHours = 24; WatchBeforeMinutes = 60
    MailRows = 50
    DevicePolicyReads = 25
    StoreFreshMinutes = 30       # the analyzer uses the store only when it was read this recently
}
# built-in persona defaults (an override row on the persona wins): a service account's failure is told at once
$script:EpsSiwPersonaDefaults = @{ 'ServiceAccounts' = @{ Threshold = 1 } }
$script:EpsSiwDefaultCa = '_CA'; $script:EpsSiwDefaultIntune = '_Intune'
$script:EpsSiwPersonaPath = if ($PSScriptRoot) { Join-Path (Split-Path -Parent $PSScriptRoot) 'targeting\packages.json' } else { '' }
$script:EpsSiwPersonaCache = $null

# ---- PURE: what failed, in plain words -----------------------------------------------------------------------------------------
# The sign-in error codes that are a Conditional Access / device / MFA failure (an MFA prompt itself - 50074, 50076, 50079 - is an
# interrupt of a normal sign-in, never counted). Anything else counts only when Conditional Access said 'failure'.
$script:EpsSiwCodes = @{
    53000 = 'device-not-compliant'; 53001 = 'device-not-managed'; 50097 = 'device-not-managed'; 50129 = 'device-not-managed'
    53002 = 'blocked'; 53003 = 'blocked'; 53009 = 'blocked'; 53010 = 'blocked'; 53011 = 'blocked'; 530032 = 'blocked'; 530034 = 'blocked'; 530035 = 'blocked'
    53004 = 'mfa'; 500121 = 'mfa'; 50158 = 'mfa'; 50072 = 'mfa'
}
$script:EpsSiwReasonText = [ordered]@{
    'blocked'              = 'blocked by a Conditional Access policy'
    'device-not-compliant' = 'the device is not compliant'
    'device-not-managed'   = 'the device is not managed (not joined or not registered)'
    'mfa'                  = 'multifactor authentication was not done'
    'strength'             = 'the required authentication strength was not met'
    'other'                = 'the sign-in failed'
    'device-noncompliant'  = 'the device fell out of compliance with an Intune policy'
}
function Get-EpsSignInReasonText {
    # PURE. A reason key -> the words the pages and the mails show
    param([string]$Reason)
    $k = "$Reason".Trim().ToLowerInvariant()
    if ($script:EpsSiwReasonText.Contains($k)) { return $script:EpsSiwReasonText[$k] }
    'the sign-in failed'
}
function Get-EpsSignInReason {
    <# PURE. One failed sign-in (and the policy that failed it) -> its reason key. -Controls: the failing policy's enforced grant controls
       (they name what was asked); -ErrorCode: the sign-in's status code. #>
    param([int]$ErrorCode, [string[]]$Controls = @())
    $c = (@($Controls) -join ' ')
    if ($c -match '(?i)block') { return 'blocked' }
    if ($script:EpsSiwCodes.ContainsKey($ErrorCode)) {
        $r = $script:EpsSiwCodes[$ErrorCode]
        if ($r -eq 'mfa' -and $c -match '(?i)strength') { return 'strength' }
        return $r
    }
    if ($c -match '(?i)strength') { return 'strength' }
    if ($c -match '(?i)compliant') { return 'device-not-compliant' }
    if ($c -match '(?i)domainjoined|hybrid') { return 'device-not-managed' }
    if ($c -match '(?i)mfa') { return 'mfa' }
    if ($ErrorCode -in 53003, 53002) { return 'blocked' }
    'other'
}

function ConvertTo-EpsSignInRows {
    <#
      PURE. One Graph page of sign-ins -> what the store keeps: Events (one per failed sign-in and policy that failed it, or one with no
      policy for a failure no policy decided; report-only failures too - the analyzer needs them) and Oks (per person and policy the
      newest sign-in the policy let through, this page only). -Kind user | spn. A sign-in that neither failed nor was decided by a policy
      leaves nothing. -> @{ Events; Oks; NewestUtc }
    #>
    param([object[]]$SignIns = @(), [ValidateSet('user', 'spn')][string]$Kind = 'user')
    $ev = [System.Collections.Generic.List[object]]::new(); $okMap = @{}; $newest = [datetime]::MinValue; $seen = [System.Collections.Generic.HashSet[string]]::new()
    $inv = [Globalization.CultureInfo]::InvariantCulture
    foreach ($si in @($SignIns)) {
        if ($null -eq $si -or -not "$($si.id)") { continue }
        $d0 = $si.createdDateTime
        $at = if ($d0 -is [datetime]) { $d0.ToUniversalTime() } elseif ($d0 -is [datetimeoffset]) { $d0.UtcDateTime } else { try { [datetimeoffset]::Parse("$d0", $inv).UtcDateTime } catch { continue } }
        if ($at -gt $newest) { $newest = $at }
        $sid = if ($Kind -eq 'spn') { "$($si.servicePrincipalId)" } else { "$($si.userId)" }
        if (-not $sid) { continue }
        $name = if ($Kind -eq 'spn') { "$($si.servicePrincipalName)" } else { "$($si.userPrincipalName)" }
        $disp = if ($Kind -eq 'spn') { "$($si.servicePrincipalName)" } else { "$($si.userDisplayName)" }
        $app = if ("$($si.appDisplayName)") { "$($si.appDisplayName)" } else { "$($si.resourceDisplayName)" }
        $code = 0; [void][int]::TryParse("$($si.status.errorCode)", [ref]$code)
        $ftext = "$($si.status.failureReason)"; if ($ftext.Length -gt 400) { $ftext = $ftext.Substring(0, 397) + '...' }
        $base = [ordered]@{ si = "$($si.id)"; at = $at.ToString('o'); k = $Kind; s = $sid; n = $name; d = $disp; a = $app; ec = $code; ft = $ftext
            ip = "$($si.ipAddress)"; co = "$($si.location.countryOrRegion)"; os = "$($si.deviceDetail.operatingSystem)" }
        $caFail = "$($si.conditionalAccessStatus)" -eq 'failure'
        $failed = $code -ne 0 -and ($caFail -or $script:EpsSiwCodes.ContainsKey($code) -or $Kind -eq 'spn')
        $anyPolicyFail = $false
        foreach ($ap in @($si.appliedConditionalAccessPolicies)) {
            if ($null -eq $ap -or -not "$($ap.id)") { continue }
            $res = "$($ap.result)"; $pk = "$($ap.id)".ToLowerInvariant()
            if ($res -in 'failure', 'reportOnlyFailure', 'reportOnlyInterrupted') {
                if ($res -eq 'failure') { $anyPolicyFail = $true }
                if (-not $seen.Add("$($si.id)|$pk")) { continue }
                $e = [ordered]@{}; foreach ($k0 in $base.Keys) { $e[$k0] = $base[$k0] }
                $e.pk = $pk; $e.pr = $res; $e.r = Get-EpsSignInReason -ErrorCode $code -Controls @($ap.enforcedGrantControls | ForEach-Object { "$_" })
                $ev.Add([pscustomobject]$e)
            } elseif ($res -in 'success', 'reportOnlySuccess') {
                $ro = [int]($res -eq 'reportOnlySuccess'); $key = "$pk|$sid|$ro"
                $was = $okMap[$key]
                if (-not $was -or [datetime]$was.atd -lt $at) { $okMap[$key] = [pscustomobject]@{ p = $pk; s = $sid; ro = $ro; at = $at.ToString('o'); atd = $at; n = $name; d = $disp; a = $app } }
            }
        }
        # a failure no policy decided (or a workload's failure): one row with no policy
        if ($failed -and -not $anyPolicyFail -and $seen.Add("$($si.id)|")) {
            $e = [ordered]@{}; foreach ($k0 in $base.Keys) { $e[$k0] = $base[$k0] }
            $e.pk = ''; $e.pr = $null; $e.r = Get-EpsSignInReason -ErrorCode $code
            $ev.Add([pscustomobject]$e)
        }
    }
    @{ Events = @($ev); Oks = @($okMap.Values | ForEach-Object { [pscustomobject]@{ p = $_.p; s = $_.s; ro = $_.ro; at = $_.at; n = $_.n; d = $_.d; a = $_.a } }); NewestUtc = $(if ($newest -gt [datetime]::MinValue) { $newest } else { $null }) }
}

function Get-EpsSignInReadWindow {
    <# PURE. Where a read starts and ends. -CursorUtc: where the last read ended ($null = never read); the read starts OverlapMinutes
       before it (Microsoft's delay), never more than MaxCatchUpHours back; the first read looks FirstMinutes back. Gap = the last read
       is older than the catch-up: the store covers from the new start only. -> @{ Start; End; First; Gap } #>
    param($CursorUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    if ($null -eq $CursorUtc -or $CursorUtc -is [DBNull]) { return @{ Start = $now.AddMinutes(-$script:EpsSiw.FirstMinutes); End = $now; First = $true; Gap = $false } }
    $c = [datetime]::SpecifyKind([datetime]$CursorUtc, 'Utc')
    $s = $c.AddMinutes(-$script:EpsSiw.OverlapMinutes); $floor = $now.AddHours(-$script:EpsSiw.MaxCatchUpHours)
    $gap = $s -lt $floor; if ($gap) { $s = $floor }
    @{ Start = $s; End = $now; First = $false; Gap = $gap }
}

function Get-EpsSignInWatchDue {
    <# PURE. Is "Watch sign-ins" due? -Rows: its own newest runs (Status, StartedAtUtc). Every 5 minutes by its START (the engine's check
       comes every 5 minutes; a finish-based clock would make it every 10); never while one runs (a run older than 30 minutes is the
       watchdog's to close). -> @{ Due; Reason } #>
    param([object[]]$Rows = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $r0 = @($Rows | Where-Object { $_ -and $_.StartedAtUtc -and $_.StartedAtUtc -isnot [DBNull] } | Sort-Object { [datetime]$_.StartedAtUtc } -Descending)
    $run = @($r0 | Where-Object { "$($_.Status)" -eq 'Running' -and ($now - [datetime]::SpecifyKind([datetime]$_.StartedAtUtc, 'Utc')).TotalMinutes -lt 30 })
    if ($run.Count) { return @{ Due = $false; Reason = 'its previous run is still running' } }
    if (-not $r0.Count) { return @{ Due = $true; Reason = 'every 5 minutes: the first run' } }
    $ago = ($now - [datetime]::SpecifyKind([datetime]$r0[0].StartedAtUtc, 'Utc')).TotalMinutes
    if ($ago -ge ($script:EpsSiw.EveryMinutes - 0.75)) { return @{ Due = $true; Reason = "every 5 minutes: the last started $([math]::Round($ago)) min ago" } }
    @{ Due = $false; Reason = "every 5 minutes: the last started $([math]::Round($ago, 1)) min ago" }
}
function Get-EpsSignInWatchRunInsertSql {
    # PURE. Its run row, written only when no run of it is running (a second start ends at once)
    "INSERT INTO eps.Run (RunId, Job, Mode, Scope) SELECT @id, N'SignInWatch', N'Preview', @s WHERE NOT EXISTS (SELECT 1 FROM eps.Run WHERE Job = N'SignInWatch' AND Status = N'Running' AND StartedAtUtc > DATEADD(MINUTE, -30, SYSUTCDATETIME()))"
}

# ---- PURE: personas and who is told -------------------------------------------------------------------------------------------
function Get-EpsSignInPersonas {
    <# The Tagging personas (engine/targeting/packages.json, the Conditional Access package's Persona dimension): id -> its Classification
       tag values. Read once. A file that cannot be read = none (every issue then follows the defaults). #>
    param([string]$Path = $script:EpsSiwPersonaPath)
    if ($null -ne $script:EpsSiwPersonaCache) { return $script:EpsSiwPersonaCache }
    $map = [ordered]@{}
    try {
        $ca = @((Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -Depth 30).packages | Where-Object { $_.id -eq 'CA' })[0]
        foreach ($p in @(@($ca.dimensions | Where-Object { $_.id -eq 'Persona' })[0].values)) { if ("$($p.id)" -and @($p.matchValues).Count) { $map["$($p.id)"] = @($p.matchValues | ForEach-Object { "$_" }) } }
    } catch { }
    $script:EpsSiwPersonaCache = $map
    $map
}
function Resolve-EpsSignInPersona {
    <# PURE. A person's Classification tag value -> the personas it belongs to, the most specific first (the one with the fewest tag
       values: Users-Internal before Users). The older form with where the account comes from (Service_Account_AD_Synced) counts as
       its value. -> @(persona ids) #>
    param([string]$Classification, [System.Collections.IDictionary]$Personas)
    $v = "$Classification".Trim(); if (-not $v) { return @() }
    $v = $v -replace '_(AD_Synced|Cloud)$', ''
    @($Personas.Keys | Where-Object { @($Personas[$_]) -contains $v } | Sort-Object { @($Personas[$_]).Count }, { "$_" })
}
function Resolve-EpsSignInRule {
    <#
      PURE. Who is told about one issue, and when. -Area CA | Intune; -Personas: the person's personas, most specific first; -Rules: the
      stored rows (eps.SignInRule) by persona. The first persona with an override (or a built-in default) gives the values it sets; every
      value it leaves empty comes from the area's default; the area's default leaves empty = the product default (3 in 15 minutes, the
      alert recipients, no escalation). -> @{ Persona; Threshold; WindowMinutes; Target (addresses, empty = the alert recipients);
      EscalateMinutes; EscalateTo; From ('persona' | 'default') }
    #>
    param([ValidateSet('CA', 'Intune')][string]$Area = 'CA', [string[]]$Personas = @(), [System.Collections.IDictionary]$Rules = @{})
    $def = $Rules[$(if ($Area -eq 'Intune') { $script:EpsSiwDefaultIntune } else { $script:EpsSiwDefaultCa })]
    $o = [ordered]@{ Persona = ''; Threshold = $script:EpsSiw.RepeatCount; WindowMinutes = $script:EpsSiw.RepeatMinutes; Target = @(); EscalateMinutes = 0; EscalateTo = @(); From = 'default' }
    $take = { param($r)
        if ($null -eq $r) { return }
        if ($null -ne $r.Threshold -and $r.Threshold -isnot [DBNull] -and [int]$r.Threshold -ge 1) { $o.Threshold = [int]$r.Threshold }
        if ($null -ne $r.WindowMinutes -and $r.WindowMinutes -isnot [DBNull] -and [int]$r.WindowMinutes -ge 5) { $o.WindowMinutes = [int]$r.WindowMinutes }
        $t = @(ConvertFrom-EpsSignInAddressJson $r.TargetJson); if ($t.Count) { $o.Target = $t }
        if ($null -ne $r.EscalateMinutes -and $r.EscalateMinutes -isnot [DBNull]) { $o.EscalateMinutes = [math]::Max(0, [int]$r.EscalateMinutes) }
        $x = @(ConvertFrom-EpsSignInAddressJson $r.EscalateJson); if ($x.Count) { $o.EscalateTo = $x } }
    & $take $def
    foreach ($p in @($Personas | Where-Object { $_ })) {
        $own = $Rules[$p]; $bi = $script:EpsSiwPersonaDefaults[$p]
        if ($null -eq $own -and $null -eq $bi) { continue }
        if ($bi) { & $take ([pscustomobject]@{ Threshold = $bi.Threshold }) }
        & $take $own
        $o.Persona = $p; $o.From = 'persona'
        break
    }
    if (-not $o.Persona -and @($Personas).Count) { $o.Persona = @($Personas)[0] }
    $o
}
function ConvertFrom-EpsSignInAddressJson {
    # PURE. A stored JSON list of mail addresses -> the plain addresses (anything that is not an address is left out)
    param($Json)
    if ($null -eq $Json -or $Json -is [DBNull] -or -not "$Json".Trim()) { return @() }
    @(@(try { "$Json" | ConvertFrom-Json } catch { @() }) | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[^@\s]+@[^@\s]+\.[^@\s]+$' } | Select-Object -Unique)
}
function Test-EpsSignInAddressList {
    # PURE. A list of addresses from a request: every one a mail address, at most 20 -> @{ Ok; List; Reason }
    param($Value)
    $l = @(@($Value) | ForEach-Object { "$_" -split '[,;\s]+' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($l.Count -gt 20) { return @{ Ok = $false; List = @(); Reason = 'at most 20 addresses' } }
    $bad = @($l | Where-Object { $_ -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$' -or $_.Length -gt 320 })
    if ($bad.Count) { return @{ Ok = $false; List = @(); Reason = "not a mail address: $($bad[0])" } }
    @{ Ok = $true; List = @($l | Select-Object -Unique); Reason = '' }
}

function Test-EpsSignInRuleBody {
    <# The checks of "who is told" - at the click (the route's Precheck, in the web app) and again in the engine. A known default or a
       Tagging persona; threshold 1-100, window 5-240 minutes, escalation 0-1440 minutes, mail addresses only. -> $null (fine) or the
       400 answer. #>
    param($Body, [Parameter(Mandatory)][string]$Persona)
    $no = { param($t) New-EpsWebResponse -Status 400 -Body @{ error = $t } -Audit @{ Target = "SignInRule|$Persona"; Outcome = 'refused'; OutcomeText = $t } }
    if ($Persona -notin $script:EpsSiwDefaultCa, $script:EpsSiwDefaultIntune -and -not (Get-EpsSignInPersonas).Contains($Persona)) { return (& $no "no persona '$Persona' (the personas of Tagging)") }
    if ($Body.clear -eq $true) { return $null }
    $num = { param($v, $lo, $hi, $what) if ($null -eq $v -or "$v" -eq '') { return $null }; $n = 0; if (-not [int]::TryParse("$v", [ref]$n) -or $n -lt $lo -or $n -gt $hi) { return "$what`: $lo to $hi" }; $null }
    foreach ($e in @((& $num $Body.threshold 1 100 'threshold'), (& $num $Body.windowMinutes 5 240 'windowMinutes'), (& $num $Body.escalateMinutes 0 1440 'escalateMinutes'))) { if ($e) { return (& $no $e) } }
    foreach ($k in 'target', 'escalateTo') { $l = Test-EpsSignInAddressList $Body.$k; if (-not $l.Ok) { return (& $no "$k`: $($l.Reason)") } }
    $null
}

function Test-EpsSignInSpike {
    <# PURE. A policy's failures in the last window against its normal rate. -RecentPeople / -RecentEvents: in the window; -BaseEvents:
       in the base period before it, -BaseMinutes long (what the store holds, at most a day). Too little history (under an hour) = no
       spike yet. Spike = at least SpikeMinPeople people AND at least SpikeFactor times the normal failures of a window.
       -> @{ Spike; Normal (failures in a normal window); Why } #>
    param([int]$RecentPeople, [int]$RecentEvents, [int]$BaseEvents, [double]$BaseMinutes, [int]$WindowMinutes = 15)
    if ($BaseMinutes -lt $script:EpsSiw.SpikeMinBaseMinutes) { return @{ Spike = $false; Normal = 0; Why = 'too little history to know the normal rate yet' } }
    $normal = [double]$BaseEvents * $WindowMinutes / $BaseMinutes
    $limit = [math]::Max(1.0, $normal) * $script:EpsSiw.SpikeFactor
    $sp = $RecentPeople -ge $script:EpsSiw.SpikeMinPeople -and $RecentEvents -ge $limit
    @{ Spike = $sp; Normal = [math]::Round($normal, 1); Why = "$RecentEvents failure(s) of $RecentPeople people in $WindowMinutes min; normally $([math]::Round($normal, 1))" }
}

function Test-EpsSignInWatchDefault {
    <# PURE. "Watch it" after a change: the person's tick when the request carries one (true / false), else on for a policy that is On
       after the change (On / Production), off otherwise. #>
    param($Asked, [string]$StateAfter)
    if ($Asked -is [bool]) { return $Asked }
    if ("$Asked" -in 'true', 'false') { return "$Asked" -eq 'true' }
    "$StateAfter" -eq 'enabled'
}
function Get-EpsSignInWatchWindow {
    <# PURE. One watch at -NowUtc: ended (its 24 hours are over), and the window it looks at now - the last WindowMinutes, never before
       the change - and the hour before the change it compares with. -> @{ Ended; From; To; BaseFrom; BaseTo } #>
    param([Parameter(Mandatory)][datetime]$ChangedAtUtc, [Parameter(Mandatory)][datetime]$EndsAtUtc, [int]$WindowMinutes = 15, [Parameter(Mandatory)][datetime]$NowUtc)
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc'); $ch = [datetime]::SpecifyKind($ChangedAtUtc, 'Utc'); $end = [datetime]::SpecifyKind($EndsAtUtc, 'Utc')
    $w = [math]::Max(5, [math]::Min(240, $WindowMinutes))
    $from = $now.AddMinutes(-$w); if ($from -lt $ch) { $from = $ch }
    @{ Ended = $now -ge $end; From = $from; To = $now; BaseFrom = $ch.AddMinutes(-$script:EpsSiw.WatchBeforeMinutes); BaseTo = $ch }
}
function Get-EpsSignInAgeText {
    # PURE. "as of 14:05 UTC (3 min ago)" for a page; never read = 'not read yet'
    param($AsOfUtc, [Parameter(Mandatory)][datetime]$NowUtc)
    if ($null -eq $AsOfUtc -or $AsOfUtc -is [DBNull]) { return 'not read yet' }
    $a = [datetime]::SpecifyKind([datetime]$AsOfUtc, 'Utc'); $m = [math]::Max(0, [int][math]::Floor(([datetime]::SpecifyKind($NowUtc, 'Utc') - $a).TotalMinutes))
    "as of $($a.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC ($(if ($m -lt 1) { 'just now' } elseif ($m -lt 120) { "$m min ago" } else { "$([math]::Floor($m / 60)) h ago" }))"
}

# ---- ENGINE: the reads -------------------------------------------------------------------------------------------------------
function Save-EpsSignInPage {
    # ENGINE. One converted page into the store: the failures (a sign-in already stored is skipped) and the newest success per person and
    # policy (kept only when newer). -> the rows written
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Events = @(), [object[]]$Oks = @())
    $n = 0
    if (@($Events).Count) {
        $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($Events) -Depth 4 -Compress) } -Query @'
INSERT INTO eps.SignInEvent (SignInId, PolicyKey, AtUtc, Kind, SubjectId, SubjectName, DisplayName, AppName, PolicyResult, Reason, ErrorCode, FailureText, Ip, Country, DeviceOs)
SELECT x.si, x.pk, x.at, x.k, x.s, LEFT(x.n, 320), LEFT(x.d, 400), LEFT(x.a, 256), x.pr, x.r, x.ec, LEFT(x.ft, 400), LEFT(x.ip, 64), LEFT(x.co, 8), LEFT(x.os, 100)
FROM OPENJSON(@j) WITH (si NVARCHAR(100) '$.si', pk NVARCHAR(64) '$.pk', at DATETIME2 '$.at', k NVARCHAR(10) '$.k', s NVARCHAR(64) '$.s', n NVARCHAR(400) '$.n', d NVARCHAR(400) '$.d', a NVARCHAR(400) '$.a',
     pr NVARCHAR(30) '$.pr', r NVARCHAR(30) '$.r', ec INT '$.ec', ft NVARCHAR(400) '$.ft', ip NVARCHAR(64) '$.ip', co NVARCHAR(8) '$.co', os NVARCHAR(100) '$.os') AS x
WHERE NOT EXISTS (SELECT 1 FROM eps.SignInEvent e WHERE e.SignInId = x.si AND e.PolicyKey = x.pk)
'@)
    }
    if (@($Oks).Count) {
        $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($Oks) -Depth 4 -Compress) } -Query @'
MERGE eps.SignInPolicyOk WITH (HOLDLOCK) AS t
USING (SELECT x.p, x.s, CAST(x.ro AS BIT) AS ro, MAX(x.at) AS at, MAX(LEFT(x.n, 320)) AS n, MAX(LEFT(x.d, 400)) AS d, MAX(LEFT(x.a, 256)) AS a
       FROM OPENJSON(@j) WITH (p NVARCHAR(64) '$.p', s NVARCHAR(64) '$.s', ro INT '$.ro', at DATETIME2 '$.at', n NVARCHAR(400) '$.n', d NVARCHAR(400) '$.d', a NVARCHAR(400) '$.a') AS x
       GROUP BY x.p, x.s, x.ro) AS x
ON t.PolicyId = x.p AND t.SubjectId = x.s AND t.ReportOnly = x.ro
WHEN MATCHED AND x.at > t.LastOkUtc THEN UPDATE SET LastOkUtc = x.at, SubjectName = x.n, DisplayName = x.d, AppName = x.a
WHEN NOT MATCHED THEN INSERT (PolicyId, SubjectId, ReportOnly, LastOkUtc, SubjectName, DisplayName, AppName) VALUES (x.p, x.s, x.ro, x.at, x.n, x.d, x.a);
'@)
    }
    $n
}

function Set-EpsSignInCursor {
    # ENGINE. A read's end: where it stands (a failed read keeps its cursor, so the next one reads the same time again, and says why)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, $CursorUtc, $StartUtc, [bool]$Gap = $false, [int]$ReadCount = 0, [int]$PageCount = 0, [string]$ErrorText)
    $e = if ($ErrorText) { if ($ErrorText.Length -gt 1000) { $ErrorText.Substring(0, 997) + '...' } else { $ErrorText } } else { $null }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $Name; c = $CursorUtc; s = $StartUtc; g = [int]$Gap; r = $ReadCount; p = $PageCount; e = $e } -Query @'
MERGE eps.SignInCursor WITH (HOLDLOCK) AS t USING (SELECT @n AS Name) AS x ON t.Name = x.Name
WHEN MATCHED THEN UPDATE SET CursorUtc = CASE WHEN @e IS NULL THEN @c ELSE t.CursorUtc END, AsOfUtc = CASE WHEN @e IS NULL THEN @c ELSE t.AsOfUtc END,
     FirstUtc = CASE WHEN @e IS NULL AND (t.FirstUtc IS NULL OR @g = 1) THEN @s ELSE t.FirstUtc END, ReadRows = CASE WHEN @e IS NULL THEN @r ELSE t.ReadRows END,
     Pages = CASE WHEN @e IS NULL THEN @p ELSE t.Pages END, LastError = @e, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Name, CursorUtc, FirstUtc, AsOfUtc, ReadRows, Pages, LastError) VALUES (@n, CASE WHEN @e IS NULL THEN @c END, CASE WHEN @e IS NULL THEN @s END, CASE WHEN @e IS NULL THEN @c END, @r, @p, @e);
'@)
}

function Read-EpsSignInLog {
    <#
      ENGINE. One kind of sign-ins since its cursor, page by page into the store (never the list in memory). -Kind user (interactive
      users) | spn (service principals, workloads). -> @{ Ok; Rows; Pages; Stored; Start; End; Error }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [ValidateSet('user', 'spn')][string]$Kind = 'user', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Log = { param($l, $m) })
    $name = if ($Kind -eq 'spn') { 'spn' } else { 'user-interactive' }
    $cur = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $name } -Query 'SELECT CursorUtc FROM eps.SignInCursor WHERE Name = @n'
    $w = Get-EpsSignInReadWindow -CursorUtc $cur -NowUtc $NowUtc
    $type = if ($Kind -eq 'spn') { 'servicePrincipal' } else { 'interactiveUser' }
    $f = "createdDateTime ge $($w.Start.ToString('yyyy-MM-ddTHH:mm:ssZ')) and createdDateTime le $($w.End.ToString('yyyy-MM-ddTHH:mm:ssZ')) and signInEventTypes/any(t:t eq '$type')"
    $sel = if ($Kind -eq 'user') { '&$select=id,createdDateTime,userId,userPrincipalName,userDisplayName,appDisplayName,resourceDisplayName,ipAddress,conditionalAccessStatus,appliedConditionalAccessPolicies,location,deviceDetail,status' } else { '' }
    $path = "auditLogs/signIns?`$filter=$([uri]::EscapeDataString($f))&`$top=1000$sel"
    $script:EpsSiwRead = @{ Stored = 0; Kind = $Kind; Cs = $ConnectionString }
    try {
        $rd = Read-EpsGraphPages -Path $path -OnPage { param($pageRows)
            $cv = ConvertTo-EpsSignInRows -SignIns $pageRows -Kind $script:EpsSiwRead.Kind
            $script:EpsSiwRead.Stored += Save-EpsSignInPage -ConnectionString $script:EpsSiwRead.Cs -Events $cv.Events -Oks $cv.Oks }
    } catch {
        $msg = (("$($_.Exception.Message)") -split "`n")[0]
        Set-EpsSignInCursor -ConnectionString $ConnectionString -Name $name -ErrorText "the read of $($w.Start.ToString('u')) .. $($w.End.ToString('u')) failed: $msg"
        & $Log 'Warning' "sign-ins ($name): not read - $msg (the next run reads the same time again)"
        return @{ Ok = $false; Rows = 0; Pages = 0; Stored = 0; Start = $w.Start; End = $w.End; Error = $msg }
    }
    Set-EpsSignInCursor -ConnectionString $ConnectionString -Name $name -CursorUtc $w.End -StartUtc $w.Start -Gap ([bool]($w.Gap -or $w.First)) -ReadCount ([int]$rd.Rows) -PageCount ([int]$rd.Pages)
    & $Log 'Info' "sign-ins ($name) $($w.Start.ToString('u')) .. $($w.End.ToString('u')): $($rd.Rows) read in $($rd.Pages) page(s), $($script:EpsSiwRead.Stored) row(s) stored$(if ($w.Gap) { ' (a gap: more than a day since the last read)' })"
    @{ Ok = $true; Rows = [int]$rd.Rows; Pages = [int]$rd.Pages; Stored = [int]$script:EpsSiwRead.Stored; Start = $w.Start; End = $w.End; Error = '' }
}

function Read-EpsSignInDevices {
    <#
      ENGINE. The Intune devices that synced since the cursor, page by page: a device now not compliant that was not stored as such =
      an event (it fell out of compliance); a stored one that is compliant again leaves the store. The FIRST read stores the devices that
      are not compliant now (no event: that is how it is, not a change). The failing policies of up to DevicePolicyReads new ones are read.
      -> @{ Ok; Rows; Turned; Baseline; Error }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Log = { param($l, $m) })
    $cur = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT CursorUtc FROM eps.SignInCursor WHERE Name = N'devices'"
    $w = Get-EpsSignInReadWindow -CursorUtc $cur -NowUtc $NowUtc
    $base = [bool]$w.First
    $sel = '$select=id,deviceName,complianceState,lastSyncDateTime,userId,userPrincipalName,operatingSystem'
    $path = if ($base) { "deviceManagement/managedDevices?`$filter=$([uri]::EscapeDataString("complianceState eq 'noncompliant'"))&$sel&`$top=999" }
            else { "deviceManagement/managedDevices?`$filter=$([uri]::EscapeDataString("lastSyncDateTime ge $($w.Start.ToString('yyyy-MM-ddTHH:mm:ssZ'))"))&$sel&`$top=999" }
    $script:EpsSiwDev = @{ Cs = $ConnectionString; Base = [int]$base; Turned = [System.Collections.Generic.List[string]]::new() }
    try {
        $rd = Read-EpsGraphPages -Path $path -OnPage { param($pageRows)
            $j = ConvertTo-Json -Depth 3 -Compress -InputObject @(@($pageRows) | Where-Object { $_ -and "$($_.id)" } | ForEach-Object {
                $ls = $_.lastSyncDateTime; $lsT = if ($ls -is [datetime]) { $ls.ToUniversalTime().ToString('o') } elseif ("$ls") { "$ls" } else { $null }
                [ordered]@{ id = "$($_.id)"; nm = "$($_.deviceName)"; c = "$($_.complianceState)"; ls = $lsT; u = "$($_.userId)"; upn = "$($_.userPrincipalName)"; os = "$($_.operatingSystem)" } })
            foreach ($t in @(Invoke-EpsSql -ConnectionString $script:EpsSiwDev.Cs -Parameters @{ j = $j; b = $script:EpsSiwDev.Base } -Query @'
SET NOCOUNT ON;
DECLARE @n TABLE (id NVARCHAR(64) PRIMARY KEY, nm NVARCHAR(256), c NVARCHAR(30), ls DATETIME2, u NVARCHAR(64), upn NVARCHAR(320), os NVARCHAR(100), turned BIT);
INSERT INTO @n (id, nm, c, ls, u, upn, os, turned)
SELECT x.id, MAX(LEFT(x.nm, 256)), MAX(x.c), MAX(x.ls), MAX(x.u), MAX(LEFT(x.upn, 320)), MAX(LEFT(x.os, 100)), 0
FROM OPENJSON(@j) WITH (id NVARCHAR(64) '$.id', nm NVARCHAR(400) '$.nm', c NVARCHAR(30) '$.c', ls DATETIME2 '$.ls', u NVARCHAR(64) '$.u', upn NVARCHAR(400) '$.upn', os NVARCHAR(200) '$.os') AS x GROUP BY x.id;
UPDATE n SET turned = 1 FROM @n n WHERE n.c = N'noncompliant' AND NOT EXISTS (SELECT 1 FROM eps.SignInDevice d WHERE d.DeviceId = n.id);
INSERT INTO eps.SignInDevice (DeviceId, DeviceName, UserId, Upn, Os, Compliance, LastSyncUtc, ChangedAtUtc)
SELECT n.id, n.nm, n.u, n.upn, n.os, n.c, n.ls, SYSUTCDATETIME() FROM @n n WHERE n.turned = 1;
UPDATE d SET LastSyncUtc = n.ls FROM eps.SignInDevice d JOIN @n n ON n.id = d.DeviceId WHERE n.c = N'noncompliant' AND n.turned = 0;
DELETE d FROM eps.SignInDevice d JOIN @n n ON n.id = d.DeviceId WHERE n.c <> N'noncompliant';
INSERT INTO eps.SignInEvent (SignInId, PolicyKey, AtUtc, Kind, SubjectId, SubjectName, DisplayName, AppName, PolicyResult, Reason, DeviceOs)
SELECT N'dev:' + n.id + N':' + CONVERT(NVARCHAR(33), ISNULL(n.ls, SYSUTCDATETIME()), 126), N'', ISNULL(n.ls, SYSUTCDATETIME()), N'device', n.id, n.nm, n.upn, NULL, NULL, N'device-noncompliant', n.os
FROM @n n WHERE n.turned = 1 AND @b = 0 AND NOT EXISTS (SELECT 1 FROM eps.SignInEvent e WHERE e.SignInId = N'dev:' + n.id + N':' + CONVERT(NVARCHAR(33), ISNULL(n.ls, SYSUTCDATETIME()), 126) AND e.PolicyKey = N'');
SELECT n.id AS DeviceId, N'dev:' + n.id + N':' + CONVERT(NVARCHAR(33), ISNULL(n.ls, SYSUTCDATETIME()), 126) AS SignInId FROM @n n WHERE n.turned = 1 AND @b = 0;
'@)) { if ($t -and $t.DeviceId) { $script:EpsSiwDev.Turned.Add("$($t.DeviceId)|$($t.SignInId)") } }
        }
    } catch {
        $msg = (("$($_.Exception.Message)") -split "`n")[0]
        Set-EpsSignInCursor -ConnectionString $ConnectionString -Name 'devices' -ErrorText "the read of the Intune devices failed: $msg"
        & $Log 'Warning' "Intune devices: not read - $msg (the next run reads the same time again)"
        return @{ Ok = $false; Rows = 0; Turned = 0; Baseline = $base; Error = $msg }
    }
    Set-EpsSignInCursor -ConnectionString $ConnectionString -Name 'devices' -CursorUtc $w.End -StartUtc $w.Start -Gap ([bool]($w.Gap -or $w.First)) -ReadCount ([int]$rd.Rows) -PageCount ([int]$rd.Pages)
    # which Intune policy each new one fails (a few per run; the rest say "policy not read")
    $named = 0
    foreach ($t in @($script:EpsSiwDev.Turned | Select-Object -First $script:EpsSiw.DevicePolicyReads)) {
        $p = $t -split '\|', 2
        try {
            $st = @(Invoke-EpsGraph -Path "deviceManagement/managedDevices/$([uri]::EscapeDataString($p[0]))/deviceCompliancePolicyStates" -All | Where-Object { "$($_.state)" -in 'nonCompliant', 'error', 'conflict' } | ForEach-Object { "$($_.displayName)" } | Where-Object { $_ } | Select-Object -Unique)
            if ($st.Count) { $txt = "not compliant with: $($st -join ', ')"; if ($txt.Length -gt 400) { $txt = $txt.Substring(0, 397) + '...' }; [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ s = $p[1]; t = $txt } -Query "UPDATE eps.SignInEvent SET FailureText = @t WHERE SignInId = @s AND PolicyKey = N''"); $named++ }
        } catch { & $Log 'Verbose' "Intune device $($p[0]): its policies could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    }
    & $Log 'Info' "Intune devices $(if ($base) { 'not compliant now (the first read: kept as they are, no alert)' } else { "synced since $($w.Start.ToString('u'))" }): $($rd.Rows) read, $($script:EpsSiwDev.Turned.Count) fell out of compliance$(if ($named) { " ($named with the policy named)" })"
    @{ Ok = $true; Rows = [int]$rd.Rows; Turned = $script:EpsSiwDev.Turned.Count; Baseline = $base; Error = '' }
}

# ---- ENGINE: the issues ------------------------------------------------------------------------------------------------------
function Get-EpsSignInRules {
    # The stored rules by persona ('_CA', '_Intune' = the defaults). A table that cannot be read = none (the defaults then hold).
    param([Parameter(Mandatory)][string]$ConnectionString)
    $r = @{}
    try { foreach ($x in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Persona, Threshold, WindowMinutes, TargetJson, EscalateMinutes, EscalateJson, UpdatedBy, UpdatedAtUtc FROM eps.SignInRule')) { if ($x -and "$($x.Persona)") { $r["$($x.Persona)"] = $x } } } catch { }
    $r
}

function Get-EpsSignInRecentChange {
    # ENGINE. The newest change Entra Policy Suite made to a policy in the last 24 hours, in words ("CA100 moved Pilot1 -> Prod 12 minutes
    # ago"; a move to EPS-assigned groups from its watch), '' when none. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$PolicyId, [datetime]$NowUtc = [datetime]::UtcNow)
    $g = [guid]::Empty; if (-not [guid]::TryParse("$PolicyId", [ref]$g)) { return '' }
    try {
        $m = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $g; t = $NowUtc.AddHours(-24) } -Query 'SELECT TOP (1) DisplayName, FromStage, ToStage, MovedAtUtc FROM eps.CaStageMove WHERE PolicyId = @p AND MovedAtUtc > @t ORDER BY MovedAtUtc DESC')[0]
        $w = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = "$g"; t = $NowUtc.AddHours(-24) } -Query "SELECT TOP (1) PolicyName, ChangeText, ChangedAtUtc FROM eps.SignInWatch WHERE PolicyId = @p AND Change = N'move' AND ChangedAtUtc > @t ORDER BY ChangedAtUtc DESC")[0]
        $ago = { param($t) $mm = [int][math]::Max(0, ($NowUtc - [datetime]::SpecifyKind([datetime]$t, 'Utc')).TotalMinutes); if ($mm -lt 120) { "$mm minutes ago" } else { "$([math]::Floor($mm / 60)) hours ago" } }
        if ($w -and (-not $m -or [datetime]$w.ChangedAtUtc -gt [datetime]$m.MovedAtUtc)) { return "$($w.PolicyName) $($w.ChangeText) $(& $ago $w.ChangedAtUtc)" }
        if ($m) { return "$($m.DisplayName) moved $($m.FromStage) -> $($m.ToStage) $(& $ago $m.MovedAtUtc)" }
    } catch { }
    ''
}

function Set-EpsSignInIssue {
    <# ENGINE. One issue found now: the open (or acknowledged) one of the same kind, subject, reason and policy gets its last time and
       count; none = a new one (told at the end of this run). -> @{ New; IssueId } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Area, [Parameter(Mandatory)][string]$SubjectId, [string]$SubjectName, [string]$DisplayName,
          [string]$PolicyKey = '', [string]$PolicyName, [Parameter(Mandatory)][string]$Reason, [string]$Persona, $WatchId, [Parameter(Mandatory)][datetime]$FirstUtc, [Parameter(Mandatory)][datetime]$LastUtc, [int]$Hits, [string]$Detail, [string]$RecentChange)
    $cut = { param($s, $n) if ($null -eq $s) { $null } elseif ("$s".Length -gt $n) { "$s".Substring(0, $n) } else { "$s" } }
    $r = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ k = $Kind; a = $Area; s = $SubjectId; sn = (& $cut $SubjectName 320); dn = (& $cut $DisplayName 400); pk = "$PolicyKey"; pn = (& $cut $PolicyName 256); r = $Reason; pe = (& $cut $Persona 100)
        w = $(if ($null -ne $WatchId) { [long]$WatchId } else { $null }); f = $FirstUtc; l = $LastUtc; h = $Hits; dt = (& $cut $Detail 1000); rc = (& $cut $RecentChange 400) } -Query @'
SET NOCOUNT ON;
DECLARE @id BIGINT = (SELECT TOP (1) IssueId FROM eps.SignInIssue WITH (UPDLOCK, HOLDLOCK) WHERE Kind = @k AND SubjectId = @s AND Reason = @r AND (@k IN (N'repeat', N'workload', N'device') OR PolicyKey = @pk) AND State IN (N'open', N'acked') ORDER BY IssueId DESC);
IF @id IS NOT NULL
BEGIN
    UPDATE eps.SignInIssue SET LastUtc = CASE WHEN @l > LastUtc THEN @l ELSE LastUtc END, Hits = CASE WHEN @h > Hits THEN @h ELSE Hits END, Detail = ISNULL(@dt, Detail), UpdatedAtUtc = SYSUTCDATETIME() WHERE IssueId = @id;
    SELECT @id AS IssueId, CAST(0 AS BIT) AS IsNew;
END
ELSE
BEGIN
    INSERT INTO eps.SignInIssue (Kind, Area, SubjectId, SubjectName, DisplayName, PolicyKey, PolicyName, Reason, Persona, WatchId, FirstUtc, LastUtc, Hits, Detail, RecentChange)
    VALUES (@k, @a, @s, @sn, @dn, @pk, @pn, @r, @pe, @w, @f, @l, @h, @dt, @rc);
    SELECT CAST(SCOPE_IDENTITY() AS BIGINT) AS IssueId, CAST(1 AS BIT) AS IsNew;
END
'@)[0]
    @{ New = [bool]$r.IsNew; IssueId = [long]$r.IssueId }
}

function Update-EpsSignInIssues {
    <#
      ENGINE. The checks over the store, each one SQL query (never the store in memory): repeats per person and reason (each persona's
      own threshold and window), workloads (any failure), the ServiceAccounts persona (any failure), a spike per policy, devices out of
      compliance. -> @{ New; Updated; Lines }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [System.Collections.IDictionary]$Rules, [scriptblock]$Log = { param($l, $m) })
    if (-not $Rules) { $Rules = Get-EpsSignInRules -ConnectionString $ConnectionString }
    $personas = Get-EpsSignInPersonas
    $out = @{ New = 0; Updated = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    $count = { param($x) if ($x.New) { $out.New++ } else { $out.Updated++ } }
    $names = @{}; try { foreach ($p in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT CONVERT(NVARCHAR(36), PolicyId) AS Id, DisplayName FROM eps.CaPolicy')) { $names["$($p.Id)".ToLowerInvariant()] = "$($p.DisplayName)" } } catch { }
    # the windows the rules use (the default's and every override's): one query per window, the lowest threshold of that window
    $ruleSet = @(@(Resolve-EpsSignInRule -Area CA -Rules $Rules) + @(foreach ($k in @($Rules.Keys) + @($script:EpsSiwPersonaDefaults.Keys)) { if ($k -notlike '_*') { Resolve-EpsSignInRule -Area CA -Personas @($k) -Rules $Rules } }))
    $windows = @($ruleSet | ForEach-Object { [int]$_.WindowMinutes } | Select-Object -Unique)
    $done = @{}
    foreach ($win in $windows) {
        $min = [int](@($ruleSet | Where-Object { [int]$_.WindowMinutes -eq $win } | ForEach-Object { [int]$_.Threshold } | Measure-Object -Minimum).Minimum)
        $cands = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ since = $NowUtc.AddMinutes(-$win); m = [math]::Max(1, $min) } -Query @'
DECLARE @run UNIQUEIDENTIFIER = (SELECT TOP (1) RunId FROM eps.IdentitySnapshot ORDER BY CreatedAtUtc DESC);
SELECT TOP (2000) g.SubjectId, g.Reason, g.N, g.D, g.F, g.L, g.C, g.Pk,
       (SELECT JSON_VALUE(r.Data, '$.UserClassification') FROM eps.IdentityRow r WHERE r.RunId = @run AND r.Kind = N'User' AND r.ObjectId = g.SubjectId) AS Cls
FROM (SELECT e.SubjectId, e.Reason, MAX(e.SubjectName) AS N, MAX(e.DisplayName) AS D, MIN(e.AtUtc) AS F, MAX(e.AtUtc) AS L, COUNT(*) AS C, MAX(e.PolicyKey) AS Pk
      FROM eps.SignInEvent e WHERE e.Kind = N'user' AND e.AtUtc > @since AND (e.PolicyResult IS NULL OR e.PolicyResult = N'failure')
      GROUP BY e.SubjectId, e.Reason HAVING COUNT(*) >= @m) AS g
ORDER BY g.C DESC
'@)
        foreach ($c in $cands) {
            $key = "$($c.SubjectId)|$($c.Reason)"; if ($done[$key]) { continue }
            $ps = @(Resolve-EpsSignInPersona -Classification "$($c.Cls)" -Personas $personas)
            $rule = Resolve-EpsSignInRule -Area CA -Personas $ps -Rules $Rules
            if ([int]$rule.WindowMinutes -ne $win -or [int]$c.C -lt [int]$rule.Threshold) { continue }
            $done[$key] = $true
            $svc = $rule.Persona -eq 'ServiceAccounts'
            $pk = "$($c.Pk)"
            $x = Set-EpsSignInIssue -ConnectionString $ConnectionString -Kind $(if ($svc) { 'workload' } else { 'repeat' }) -Area CA -SubjectId "$($c.SubjectId)" -SubjectName "$($c.N)" -DisplayName "$($c.D)" -PolicyKey $pk -PolicyName $names[$pk] -Reason "$($c.Reason)" -Persona $rule.Persona `
                -FirstUtc ([datetime]$c.F) -LastUtc ([datetime]$c.L) -Hits ([int]$c.C) -Detail "$([int]$c.C) failure(s) in $win minutes: $(Get-EpsSignInReasonText $c.Reason)" -RecentChange $(if ($pk) { Get-EpsSignInRecentChange -ConnectionString $ConnectionString -PolicyId $pk -NowUtc $NowUtc })
            & $count $x
        }
    }
    # workloads (service principals): any failure in the last 15 minutes
    foreach ($c in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ since = $NowUtc.AddMinutes(-$script:EpsSiw.RepeatMinutes) } -Query @'
SELECT TOP (500) e.SubjectId, e.Reason, MAX(e.SubjectName) AS N, MIN(e.AtUtc) AS F, MAX(e.AtUtc) AS L, COUNT(*) AS C, MAX(e.PolicyKey) AS Pk, MAX(e.AppName) AS App
FROM eps.SignInEvent e WHERE e.Kind = N'spn' AND e.AtUtc > @since AND (e.PolicyResult IS NULL OR e.PolicyResult = N'failure')
GROUP BY e.SubjectId, e.Reason ORDER BY COUNT(*) DESC
'@)) {
        $pk = "$($c.Pk)"
        $x = Set-EpsSignInIssue -ConnectionString $ConnectionString -Kind workload -Area CA -SubjectId "$($c.SubjectId)" -SubjectName "$($c.N)" -DisplayName "$($c.N) (workload)" -PolicyKey $pk -PolicyName $names[$pk] -Reason "$($c.Reason)" -Persona 'Workloads' `
            -FirstUtc ([datetime]$c.F) -LastUtc ([datetime]$c.L) -Hits ([int]$c.C) -Detail "$([int]$c.C) failed sign-in(s) of the workload$(if ("$($c.App)") { " to $($c.App)" })"
        & $count $x
    }
    # a spike per policy against its normal rate (the store's history, at most a day)
    $first = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT FirstUtc FROM eps.SignInCursor WHERE Name = N'user-interactive'"
    $win0 = $script:EpsSiw.RepeatMinutes; $wFrom = $NowUtc.AddMinutes(-$win0)
    $bFrom = $NowUtc.AddHours(-$script:EpsSiw.SpikeBaseHours); if ($first -and $first -isnot [DBNull] -and [datetime]$first -gt $bFrom) { $bFrom = [datetime]::SpecifyKind([datetime]$first, 'Utc') }
    $bMin = [math]::Max(0, ($wFrom - $bFrom).TotalMinutes)
    foreach ($c in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ w = $wFrom; b = $bFrom; m = $script:EpsSiw.SpikeMinPeople } -Query @'
SELECT TOP (200) r.PolicyKey, r.People, r.Events, r.F, r.L, (SELECT COUNT(*) FROM eps.SignInEvent b WHERE b.PolicyKey = r.PolicyKey AND b.Kind = N'user' AND b.PolicyResult = N'failure' AND b.AtUtc > @b AND b.AtUtc <= @w) AS Base
FROM (SELECT e.PolicyKey, COUNT(DISTINCT e.SubjectId) AS People, COUNT(*) AS Events, MIN(e.AtUtc) AS F, MAX(e.AtUtc) AS L
      FROM eps.SignInEvent e WHERE e.Kind = N'user' AND e.PolicyKey <> N'' AND e.PolicyResult = N'failure' AND e.AtUtc > @w GROUP BY e.PolicyKey HAVING COUNT(DISTINCT e.SubjectId) >= @m) AS r
ORDER BY r.People DESC
'@)) {
        $sp = Test-EpsSignInSpike -RecentPeople ([int]$c.People) -RecentEvents ([int]$c.Events) -BaseEvents ([int]$c.Base) -BaseMinutes $bMin -WindowMinutes $win0
        if (-not $sp.Spike) { continue }
        $pk = "$($c.PolicyKey)"; $pn = if ($names[$pk]) { $names[$pk] } else { $pk }
        $x = Set-EpsSignInIssue -ConnectionString $ConnectionString -Kind spike -Area CA -SubjectId $pk -SubjectName $pn -DisplayName $pn -PolicyKey $pk -PolicyName $pn -Reason 'spike' `
            -FirstUtc ([datetime]$c.F) -LastUtc ([datetime]$c.L) -Hits ([int]$c.People) -Detail "$($sp.Why): this policy suddenly fails many people" -RecentChange (Get-EpsSignInRecentChange -ConnectionString $ConnectionString -PolicyId $pk -NowUtc $NowUtc)
        & $count $x
        $out.Lines.Add("spike: $pn - $($sp.Why)")
    }
    # devices that fell out of compliance (the Intune default decides who is told)
    foreach ($c in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ since = $NowUtc.AddMinutes(-$script:EpsSiw.RepeatMinutes) } -Query @'
SELECT TOP (500) e.SubjectId, MAX(e.SubjectName) AS N, MAX(e.DisplayName) AS D, MIN(e.AtUtc) AS F, MAX(e.AtUtc) AS L, COUNT(*) AS C, MAX(e.FailureText) AS T
FROM eps.SignInEvent e WHERE e.Kind = N'device' AND e.AtUtc > @since GROUP BY e.SubjectId
'@)) {
        $x = Set-EpsSignInIssue -ConnectionString $ConnectionString -Kind device -Area Intune -SubjectId "$($c.SubjectId)" -SubjectName "$($c.N)" -DisplayName "$($c.N)$(if ("$($c.D)") { " ($($c.D))" })" -Reason 'device-noncompliant' `
            -FirstUtc ([datetime]$c.F) -LastUtc ([datetime]$c.L) -Hits ([int]$c.C) -Detail $(if ("$($c.T)") { "$($c.T)" } else { 'the device fell out of compliance (its policy was not read)' })
        & $count $x
    }
    & $Log 'Info' "issues: $($out.New) new, $($out.Updated) still going"
    $out
}

function Update-EpsSignInWatches {
    <#
      ENGINE. Every active watch: ended after its 24 hours (or the admin's end); else the people newly failing because of its policy in
      the last window, against the hour before the change - the issue of the watch holds how many, the person who made the change is
      told when there are more than he was told about. -> @{ Active; Ended; Told; Lines }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, $MailConfig, [string]$Version = '2.0.0', [scriptblock]$Log = { param($l, $m) })
    $out = @{ Active = 0; Ended = 0; Told = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    foreach ($w in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (200) WatchId, PolicyId, PolicyName, Change, ChangeText, ChangedBy, ChangedAtUtc, WindowMinutes, EndsAtUtc, NotifiedPeople FROM eps.SignInWatch WHERE State = N'active' ORDER BY WatchId")) {
        $win = Get-EpsSignInWatchWindow -ChangedAtUtc ([datetime]$w.ChangedAtUtc) -EndsAtUtc ([datetime]$w.EndsAtUtc) -WindowMinutes ([int]$w.WindowMinutes) -NowUtc $NowUtc
        if ($win.Ended) {
            $n = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$w.WatchId } -Query "UPDATE eps.SignInWatch SET State = N'ended', EndedBy = N'Entra Policy Suite (its time is over)', EndedAtUtc = SYSUTCDATETIME() WHERE WatchId = @id AND State = N'active'")
            if ($n -eq 1) {
                $out.Ended++
                [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$w.WatchId } -Query "UPDATE eps.SignInIssue SET State = N'closed', CloseText = N'the watch ended', UpdatedAtUtc = SYSUTCDATETIME() WHERE Kind = N'watch' AND WatchId = @id AND State IN (N'open', N'acked')")
                try { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'signin.watch.end' -Actor 'Watch sign-ins' -ActorSource 'job' -Target "SignInWatch|$($w.WatchId) ($($w.PolicyName))" -After ([ordered]@{ ended = 'its time is over'; endsAtUtc = ([datetime]$w.EndsAtUtc).ToString('o') })) } catch { }
            }
            continue
        }
        $out.Active++
        $q = @'
SELECT COUNT(DISTINCT e.SubjectId) FROM eps.SignInEvent e
WHERE e.PolicyKey = @p AND e.Kind IN (N'user', N'spn') AND e.AtUtc >= @f AND e.AtUtc <= @t
  AND NOT EXISTS (SELECT 1 FROM eps.SignInEvent b WHERE b.PolicyKey = @p AND b.SubjectId = e.SubjectId AND b.AtUtc >= @bf AND b.AtUtc < @bt)
'@
        $pk = "$($w.PolicyId)".ToLowerInvariant()
        $now = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $pk; f = $win.From; t = $win.To; bf = $win.BaseFrom; bt = $win.BaseTo } -Query $q)
        $since = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $pk; f = $win.BaseTo; t = $win.To; bf = $win.BaseFrom; bt = $win.BaseTo } -Query $q)
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$w.WatchId; n = $now } -Query 'UPDATE eps.SignInWatch SET LastCheckUtc = SYSUTCDATETIME(), LastPeople = @n WHERE WatchId = @id')
        if ($since -le [int]$w.NotifiedPeople) { continue }
        $iss = Set-EpsSignInIssue -ConnectionString $ConnectionString -Kind watch -Area CA -SubjectId "$($w.WatchId)" -SubjectName "$($w.PolicyName)" -DisplayName "$($w.PolicyName)" -PolicyKey $pk -PolicyName "$($w.PolicyName)" -Reason 'watch' -WatchId ([long]$w.WatchId) `
            -FirstUtc ([datetime]$w.ChangedAtUtc) -LastUtc $NowUtc -Hits $since -Detail "$since person(s) newly failing because of this policy since the change ($now in the last $([int]$w.WindowMinutes) minutes)" -RecentChange "$($w.PolicyName) $($w.ChangeText) by $($w.ChangedBy)"
        # 2.1.162 review A M3 (ALERT-MAIL-1 point 2, one mail per problem): the issue follows every cycle, but the person is mailed the first time and then only
        # when the count has at least doubled since the last mail - a policy that blocks people slowly all day never mails every 5 minutes
        $was = [int]$w.NotifiedPeople
        if ($was -gt 0 -and $since -lt 2 * $was) { $out.Lines.Add("watch $($w.WatchId) ($($w.PolicyName)): $since person(s) newly failing since the change - mailed at $was, mailed again at $(2 * $was)"); continue }
        $told = Send-EpsSignInWatchNotice -ConnectionString $ConnectionString -Watch $w -People $since -InWindow $now -IssueId $iss.IssueId -MailConfig $MailConfig -Version $Version -NowUtc $NowUtc
        if ($told.Done) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = [long]$w.WatchId; n = $since } -Query 'UPDATE eps.SignInWatch SET NotifiedPeople = @n WHERE WatchId = @id')
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $iss.IssueId; to = "$($told.To)" } -Query 'UPDATE eps.SignInIssue SET NotifiedAtUtc = SYSUTCDATETIME(), NotifiedTo = @to WHERE IssueId = @i')
            $out.Told++
        }
        $out.Lines.Add("watch $($w.WatchId) ($($w.PolicyName)): $since person(s) newly failing since the change - $($told.Text)")
    }
    foreach ($l in $out.Lines) { & $Log 'Info' $l }
    if ($out.Active -or $out.Ended) { & $Log 'Info' "watches: $($out.Active) active, $($out.Ended) ended now, $($out.Told) told" }
    $out
}

function Get-EpsSignInMailConfig {
    # ENGINE. The mail settings with other recipients (a copy - the shared settings are never changed)
    param([Parameter(Mandatory)]$MailConfig, [string[]]$To = @())
    $h = [ordered]@{}; foreach ($p in $MailConfig.PSObject.Properties) { $h[$p.Name] = $p.Value }
    $c = [pscustomobject]$h
    if (@($To).Count) { $c.Recipients = @($To) }
    $c
}

function Send-EpsSignInWatchNotice {
    # ENGINE. "Watch it" told: the person who made the change (an address; else the Conditional Access default), the people newly failing
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Watch, [int]$People, [int]$InWindow, [long]$IssueId, $MailConfig, [string]$Version, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $MailConfig) { return @{ Done = $false; Text = 'no mail settings'; To = '' } }
    $to = @(if ("$($Watch.ChangedBy)" -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { "$($Watch.ChangedBy)" })
    if (-not $to.Count) { $to = @((Resolve-EpsSignInRule -Area CA -Rules (Get-EpsSignInRules -ConnectionString $ConnectionString)).Target) }
    # the people NEWLY failing since the change (one who failed it in the hour before is not new)
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = "$($Watch.PolicyId)".ToLowerInvariant(); c = [datetime]$Watch.ChangedAtUtc; bf = ([datetime]$Watch.ChangedAtUtc).AddMinutes(-$script:EpsSiw.WatchBeforeMinutes); n = $script:EpsSiw.MailRows } -Query @'
SELECT TOP (@n) MAX(e.SubjectName) AS Who, e.Reason, COUNT(*) AS Times, MIN(e.AtUtc) AS Since, MAX(e.AppName) AS App
FROM eps.SignInEvent e WHERE e.PolicyKey = @p AND e.AtUtc >= @c
  AND NOT EXISTS (SELECT 1 FROM eps.SignInEvent b WHERE b.PolicyKey = @p AND b.SubjectId = e.SubjectId AND b.AtUtc >= @bf AND b.AtUtc < @c)
GROUP BY e.SubjectId, e.Reason ORDER BY MIN(e.AtUtc)
'@ | ForEach-Object { [pscustomobject]@{ Who = "$($_.Who)"; 'What failed' = (Get-EpsSignInReasonText $_.Reason); App = "$($_.App)"; Since = (Format-EpsMailTime -Utc $_.Since -TimeZone "$($MailConfig.TimeZone)"); Times = "$($_.Times)" } })
    $cfg = Get-EpsSignInMailConfig -MailConfig $MailConfig -To $to
    $html = New-EpsMailBody -Summary "$People person(s) have sign-in issues with $($Watch.PolicyName) since you $($Watch.ChangeText) ($(Format-EpsMailTime -Utc $Watch.ChangedAtUtc -TimeZone "$($MailConfig.TimeZone)")); $InWindow in the last $([int]$Watch.WindowMinutes) minutes. Entra Policy Suite watches this policy until $(Format-EpsMailTime -Utc $Watch.EndsAtUtc -TimeZone "$($MailConfig.TimeZone)")." `
        -Rows $rows -Columns @('Who', 'What failed', 'App', 'Since', 'Times') -WhatToDo 'Open the watch: it lists who has issues since the change, and Roll back puts the policy back as it was.' `
        -Footer @{ Environment = $MailConfig.Environment; TenantName = $MailConfig.TenantName; TenantId = $MailConfig.TenantId; Version = $Version } -ButtonText 'Open the watch' -ButtonPage "signins/watch-$($Watch.WatchId)" -WebUrl "$($MailConfig.WebUrl)"
    $subj = New-EpsMailSubject -Environment $MailConfig.Environment -What "Watch it: $People person(s) with sign-in issues after the change of $($Watch.PolicyName)" -Severity 'Warning'
    $r = Send-EpsMail -Config $cfg -Subject $subj -Html $html -Importance 'high' -PrefType 'ca' -Severity 'warning'
    $off = "$($MailConfig.Mode)" -in '', 'none'
    @{ Done = [bool]($r.Sent -or $off); Text = $(if ($r.Skipped) { "$($r.Reason)" } elseif ($r.Sent) { "mailed to $($to -join ', ')" } elseif ($off) { 'mail is off - on the page only' } else { "NOT mailed - $($r.Reason); tried again next run" }); To = ($to -join ', ') }
}

function Send-EpsSignInNotices {
    <#
      ENGINE. The issues not told yet, grouped by who is told (the persona's override, else the area's default, else the alert recipients):
      ONE mail per target per run, never one per sign-in. Then the escalations: an issue nobody acknowledged within its persona's minutes
      goes to the escalation addresses (or the same target), once. Mail off = marked as on the page only.
      -> @{ Told; Escalated; Mails; Lines }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$MailConfig, [string]$Version = '2.0.0', [datetime]$NowUtc = [datetime]::UtcNow, [System.Collections.IDictionary]$Rules, [scriptblock]$Log = { param($l, $m) })
    if (-not $Rules) { $Rules = Get-EpsSignInRules -ConnectionString $ConnectionString }
    $out = @{ Told = 0; Escalated = 0; Mails = 0; Lines = [System.Collections.Generic.List[string]]::new() }
    $off = "$($MailConfig.Mode)" -in '', 'none'
    $tz = "$($MailConfig.TimeZone)"
    $groups = [ordered]@{}
    $rowOf = { param($i) [pscustomobject]@{ Who = $(if ("$($i.SubjectName)") { "$($i.SubjectName)" } else { "$($i.DisplayName)" }); 'What failed' = $(if ($i.Kind -eq 'spike') { "$($i.Detail)" } elseif ($i.Kind -eq 'device' -and "$($i.Detail)") { "$(Get-EpsSignInReasonText $i.Reason): $($i.Detail)" } else { Get-EpsSignInReasonText $i.Reason }); Policy = "$($i.PolicyName)"; Since = (Format-EpsMailTime -Utc $i.FirstUtc -TimeZone $tz); Times = "$($i.Hits)"; 'Recent change' = "$($i.RecentChange)" } }
    foreach ($i in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (1000) IssueId, Kind, Area, SubjectId, SubjectName, DisplayName, PolicyName, Reason, Persona, FirstUtc, LastUtc, Hits, Detail, RecentChange FROM eps.SignInIssue WHERE State = N'open' AND NotifiedAtUtc IS NULL AND Kind <> N'watch' ORDER BY IssueId")) {
        $rule = Resolve-EpsSignInRule -Area $(if ($i.Area -eq 'Intune') { 'Intune' } else { 'CA' }) -Personas @(if ("$($i.Persona)") { "$($i.Persona)" }) -Rules $Rules
        $to = @($rule.Target); $key = if ($to.Count) { ($to | Sort-Object) -join ';' } else { '' }
        $gk = "$($i.Area)|$key"
        if (-not $groups.Contains($gk)) { $groups[$gk] = @{ Area = "$($i.Area)"; To = $to; Items = [System.Collections.Generic.List[object]]::new() } }
        $groups[$gk].Items.Add($i)
    }
    foreach ($gk in $groups.Keys) {
        $g = $groups[$gk]; $ids = @($g.Items | ForEach-Object { [long]$_.IssueId })
        $rows = @($g.Items | Select-Object -First $script:EpsSiw.MailRows | ForEach-Object { & $rowOf $_ })
        $what = if ($g.Area -eq 'Intune') { "$($ids.Count) device(s) fell out of compliance" } else { "$($ids.Count) sign-in issue(s)" }
        $cfg = Get-EpsSignInMailConfig -MailConfig $MailConfig -To @($g.To)
        $html = New-EpsMailBody -Summary "$what - people (or devices) that failed again and again, a workload that failed, or a policy that suddenly fails many people. One line per person and reason.$(if ($ids.Count -gt $rows.Count) { " The first $($rows.Count) are listed; the page has them all." })" `
            -Rows $rows -Columns @('Who', 'What failed', 'Policy', 'Since', 'Times', 'Recent change') -WhatToDo 'Open Sign-in issues: acknowledge the ones you take, mark them resolved when they are fixed. An issue that stops by itself is closed with a line.' `
            -Footer @{ Environment = $MailConfig.Environment; TenantName = $MailConfig.TenantName; TenantId = $MailConfig.TenantId; Version = $Version } -ButtonText 'Open Sign-in issues' -ButtonPage 'signins' -WebUrl "$($MailConfig.WebUrl)"
        $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $MailConfig.Environment -What $what -Severity 'Warning') -Html $html -PrefType 'ca' -Severity 'warning'
        $toText = if (@($g.To).Count) { @($g.To) -join ', ' } else { 'the alert recipients' }
        if ($r.Sent -or $off) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = (ConvertTo-Json -InputObject @($ids) -Compress); to = $(if ($r.Sent -and -not $r.Skipped) { $toText } elseif ($r.Skipped) { "not mailed: $($r.Reason)" } else { 'mail is off - on the page only' }) } -Query 'UPDATE eps.SignInIssue SET NotifiedAtUtc = SYSUTCDATETIME(), NotifiedTo = LEFT(@to, 1000) WHERE IssueId IN (SELECT CAST(value AS BIGINT) FROM OPENJSON(@j))')
            $out.Told += $ids.Count; if ($r.Sent -and -not $r.Skipped) { $out.Mails++ }
        }
        $out.Lines.Add("told: $what -> $(if ($r.Sent -and -not $r.Skipped) { $toText } elseif ($r.Skipped) { $r.Reason } elseif ($off) { 'mail is off, on the page only' } else { "NOT mailed ($($r.Reason)); tried again next run" })")
    }
    # escalations: told, nobody acknowledged it, its persona's minutes are over
    foreach ($i in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (500) IssueId, Kind, Area, SubjectName, DisplayName, PolicyName, Reason, Persona, FirstUtc, Hits, Detail, RecentChange, NotifiedAtUtc FROM eps.SignInIssue WHERE State = N'open' AND NotifiedAtUtc IS NOT NULL AND EscalatedAtUtc IS NULL AND Kind <> N'watch' ORDER BY IssueId")) {
        $rule = Resolve-EpsSignInRule -Area $(if ($i.Area -eq 'Intune') { 'Intune' } else { 'CA' }) -Personas @(if ("$($i.Persona)") { "$($i.Persona)" }) -Rules $Rules
        if ([int]$rule.EscalateMinutes -le 0) { continue }
        if (($NowUtc - [datetime]::SpecifyKind([datetime]$i.NotifiedAtUtc, 'Utc')).TotalMinutes -lt [int]$rule.EscalateMinutes) { continue }
        $to = if (@($rule.EscalateTo).Count) { @($rule.EscalateTo) } else { @($rule.Target) }
        $cfg = Get-EpsSignInMailConfig -MailConfig $MailConfig -To $to
        $html = New-EpsMailBody -Summary "Not acknowledged after $($rule.EscalateMinutes) minutes: $(if ("$($i.SubjectName)") { $i.SubjectName } else { $i.DisplayName }) - $(Get-EpsSignInReasonText $i.Reason)$(if ("$($i.PolicyName)") { " ($($i.PolicyName))" }). $($i.Detail)" `
            -WhatToDo 'Open Sign-in issues and acknowledge it, or fix it and mark it resolved.' -Footer @{ Environment = $MailConfig.Environment; TenantName = $MailConfig.TenantName; TenantId = $MailConfig.TenantId; Version = $Version } -ButtonText 'Open Sign-in issues' -ButtonPage 'signins' -WebUrl "$($MailConfig.WebUrl)"
        $r = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $MailConfig.Environment -What "Escalated: sign-in issue of $(if ("$($i.SubjectName)") { $i.SubjectName } else { $i.DisplayName }) not acknowledged" -Severity 'Action needed') -Html $html -Importance 'high' -PrefType 'ca' -Severity 'critical'
        if ($r.Sent -or $off) {
            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = [long]$i.IssueId } -Query 'UPDATE eps.SignInIssue SET EscalatedAtUtc = SYSUTCDATETIME() WHERE IssueId = @i AND EscalatedAtUtc IS NULL')
            $out.Escalated++
            try { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'signin.issue.escalate' -Actor 'Watch sign-ins' -ActorSource 'job' -Target "SignInIssue|$($i.IssueId)" -After ([ordered]@{ to = $(if ($to.Count) { $to -join ', ' } else { 'the alert recipients' }); afterMinutes = [int]$rule.EscalateMinutes; mailed = [bool]($r.Sent -and -not $r.Skipped) })) } catch { }
        }
    }
    foreach ($l in $out.Lines) { & $Log 'Info' $l }
    if ($out.Escalated) { & $Log 'Info' "escalated: $($out.Escalated) issue(s) nobody acknowledged in time" }
    $out
}

function Close-EpsSignInQuiet {
    # ENGINE. An issue whose failures stopped (none for QuietMinutes) closes by itself, with a line; one audit row for the run. -> the count
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $ids = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ q = $NowUtc.AddMinutes(-$script:EpsSiw.QuietMinutes) } -Query @'
UPDATE eps.SignInIssue SET State = N'closed', CloseText = N'stopped by itself: no failure since ' + CONVERT(NVARCHAR(16), LastUtc, 120) + N' UTC', UpdatedAtUtc = SYSUTCDATETIME()
OUTPUT INSERTED.IssueId
WHERE State IN (N'open', N'acked') AND Kind <> N'watch' AND LastUtc < @q
'@ | ForEach-Object { [long]$_.IssueId })
    if ($ids.Count) { try { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'signin.issue.close' -Actor 'Watch sign-ins' -ActorSource 'job' -Target "SignInIssue|$($ids.Count) issue(s)" -After ([ordered]@{ closed = @($ids | Select-Object -First 200); why = "no failure for $($script:EpsSiw.QuietMinutes) minutes" })) } catch { } }
    $ids.Count
}

function Remove-EpsSignInOld {
    # ENGINE. The store keeps three days (in steps, never one long delete); finished issues 90 days. -> rows removed
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $k = $NowUtc.AddHours(-$script:EpsSiw.KeepHours); $n = 0
    for ($i = 0; $i -lt 20; $i++) { $d = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ k = $k } -Query 'DELETE TOP (20000) FROM eps.SignInEvent WHERE AtUtc < @k'); $n += [math]::Max(0, $d); if ($d -lt 20000) { break } }
    for ($i = 0; $i -lt 20; $i++) { $d = [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ k = $k } -Query 'DELETE TOP (20000) FROM eps.SignInPolicyOk WHERE LastOkUtc < @k'); $n += [math]::Max(0, $d); if ($d -lt 20000) { break } }
    $n += [math]::Max(0, [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ k = $NowUtc.AddDays(-$script:EpsSiw.IssueKeepDays) } -Query "DELETE TOP (5000) FROM eps.SignInIssue WHERE State IN (N'resolved', N'closed') AND UpdatedAtUtc < @k"))
    $n
}

function Invoke-EpsSignInWatch {
    <#
      ENGINE. One "Watch sign-ins" run: read (interactive users, workloads, Intune devices), the issues, the watches, who is told,
      closed by themselves, the old rows. A read that fails never stops the others; the run says which. -> @{ Ok; Partial; Why; Summary }
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '2.0.0', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Log = { param($l, $m) Write-Host "[$l] $m" })
    $bad = [System.Collections.Generic.List[string]]::new()
    $u = Read-EpsSignInLog -ConnectionString $ConnectionString -Kind user -NowUtc $NowUtc -Log $Log; if (-not $u.Ok) { $bad.Add("user sign-ins: $($u.Error)") }
    $s = Read-EpsSignInLog -ConnectionString $ConnectionString -Kind spn -NowUtc $NowUtc -Log $Log; if (-not $s.Ok) { $bad.Add("workload sign-ins: $($s.Error)") }
    $d = Read-EpsSignInDevices -ConnectionString $ConnectionString -NowUtc $NowUtc -Log $Log; if (-not $d.Ok) { $bad.Add("Intune devices: $($d.Error)") }
    $rules = Get-EpsSignInRules -ConnectionString $ConnectionString
    $iss = Update-EpsSignInIssues -ConnectionString $ConnectionString -NowUtc $NowUtc -Rules $rules -Log $Log
    $mc = Get-EpsMailConfig -ConnectionString $ConnectionString
    $wt = Update-EpsSignInWatches -ConnectionString $ConnectionString -NowUtc $NowUtc -MailConfig $mc -Version $Version -Log $Log
    $nt = Send-EpsSignInNotices -ConnectionString $ConnectionString -MailConfig $mc -Version $Version -NowUtc $NowUtc -Rules $rules -Log $Log
    $cl = Close-EpsSignInQuiet -ConnectionString $ConnectionString -NowUtc $NowUtc; if ($cl) { & $Log 'Info' "closed by themselves: $cl issue(s) whose failures stopped" }
    $old = try { Remove-EpsSignInOld -ConnectionString $ConnectionString -NowUtc $NowUtc } catch { & $Log 'Warning' "the old rows could not be removed (tried again next run): $($_.Exception.Message)"; 0 }
    $sum = [ordered]@{ signIns = [int]$u.Rows; workloads = [int]$s.Rows; devices = [int]$d.Rows; turned = [int]$d.Turned; newIssues = [int]$iss.New; told = [int]$nt.Told; escalated = [int]$nt.Escalated; watches = [int]$wt.Active; closed = [int]$cl; removed = [int]$old }
    & $Log 'Info' "Watch sign-ins done: $($u.Rows) sign-in(s), $($s.Rows) workload sign-in(s), $($d.Rows) device(s) read; $($iss.New) new issue(s), $($nt.Told) told, $($nt.Escalated) escalated, $($wt.Active) watch(es)"
    @{ Ok = $bad.Count -lt 3; Partial = [bool]$bad.Count; Why = ($bad -join '; '); Summary = $sum; Issues = $iss.New + $wt.Told }
}

# ---- ENGINE: "Watch it" after a change (called by the change routes the engine applies) ------------------------------------------
function Start-EpsSignInWatchAfterChange {
    <#
      ENGINE. A policy change went through (stage, edit, deploy, a move to EPS-assigned groups): with the tick (-Asked; none = on when the
      policy is On after it) a watch of that policy starts now, for 24 hours, told to -By. A watch of the same policy that runs is ended
      (the new change is what is watched). Never throws, never fails the change. -> '' or the sentence for the change's answer
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$PolicyId, [string]$PolicyName, [ValidateSet('stage', 'edit', 'deploy', 'move')][string]$Change, [string]$ChangeText, [string]$By, $Asked, [string]$StateAfter, $RollbackJson, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not (Test-EpsSignInWatchDefault -Asked $Asked -StateAfter $StateAfter)) { return '' }
        $g = [guid]::Empty; if (-not [guid]::TryParse("$PolicyId", [ref]$g)) { return '' }
        $undo = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = $g } -Query 'SELECT TOP (1) MoveId FROM eps.CaStageMove WHERE PolicyId = @p ORDER BY MoveId DESC'
        $rb = if ($null -eq $RollbackJson) { $null } elseif ($RollbackJson -is [string]) { $RollbackJson } else { $RollbackJson | ConvertTo-Json -Depth 5 -Compress }
        $txt = if ($ChangeText) { $ChangeText } else { switch ($Change) { 'stage' { 'moved it to another stage' } 'edit' { 'changed it' } 'deploy' { 'deployed it' } default { 'moved it to EPS-assigned groups' } } }
        $id = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ p = "$g"; n = "$PolicyName"; c = $Change; t = $(if ($txt.Length -gt 400) { $txt.Substring(0, 400) } else { $txt }); b = $(if ("$By") { "$By" } else { 'unknown' }); at = $NowUtc; e = $NowUtc.AddHours($script:EpsSiw.WatchHours); w = $script:EpsSiw.WatchWindowMinutes
            u = $(if ($null -ne $undo -and $undo -isnot [DBNull] -and $Change -ne 'move') { [long]$undo } else { $null }); r = $rb } -Query @'
SET NOCOUNT ON;
UPDATE eps.SignInWatch SET State = N'ended', EndedBy = N'a newer change of the policy', EndedAtUtc = SYSUTCDATETIME() WHERE PolicyId = @p AND State = N'active';
INSERT INTO eps.SignInWatch (PolicyId, PolicyName, Change, ChangeText, ChangedBy, ChangedAtUtc, WindowMinutes, EndsAtUtc, UndoMoveId, RollbackJson) VALUES (@p, LEFT(@n, 256), @c, @t, LEFT(@b, 320), @at, @w, @e, @u, @r);
SELECT CAST(SCOPE_IDENTITY() AS BIGINT);
'@
        try { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'signin.watch.start' -Actor $(if ("$By") { "$By" } else { 'unknown' }) -ActorSource 'job' -Target "SignInWatch|$id ($PolicyName)" -After ([ordered]@{ policyId = "$g"; change = $Change; windowMinutes = $script:EpsSiw.WatchWindowMinutes; hours = $script:EpsSiw.WatchHours })) } catch { }
        " Watching its sign-ins for $($script:EpsSiw.WatchHours) hours: you are told when people start to fail because of it."
    } catch { " (The watch of its sign-ins could not be started: $((("$($_.Exception.Message)") -split "`n")[0]).)" }
}

function Start-EpsSignInWatchAfterMove {
    <# ENGINE (POST /api/targeting/move/migrate, applied by the engine). A Conditional Access policy moved to EPS-assigned groups (the answer
       is a success): its watch starts (the tick, else on for a policy that is On), with the groups to move back for the Roll back. The
       answer is handed back with one sentence added. Never throws. #>
    param([Parameter(Mandatory)]$Context, $Response)
    try {
        $b = $Context.Body
        if ("$($b.targetKind)" -ne 'CA' -or -not $Response -or [int]$Response.Status -ge 300) { return $Response }
        $g = [guid]::Empty; if (-not [guid]::TryParse("$($b.policyId)", [ref]$g)) { return $Response }
        $pol = @(Invoke-EpsSql -ConnectionString $Context.Ctx.ConnectionString -Parameters @{ p = $g } -Query 'SELECT DisplayName, State FROM eps.CaPolicy WHERE PolicyId = @p')[0]
        $ids = @(@($b.groupObjectIds) | ForEach-Object { "$_" } | Where-Object { $_ -match '^[0-9a-fA-F-]{36}$' })
        $t = Start-EpsSignInWatchAfterChange -ConnectionString $Context.Ctx.ConnectionString -PolicyId "$g" -PolicyName "$(if ($pol) { $pol.DisplayName } else { "$g" })" -Change move -ChangeText 'moved it to EPS-assigned groups' -By $Context.Caller.identity -Asked $b.watch -StateAfter "$(if ($pol) { $pol.State })" `
            -RollbackJson ([ordered]@{ kind = 'moveback'; policyId = "$g"; targetKind = 'CA'; groupObjectIds = $ids })
        if ($t -and $Response.Body -is [System.Collections.IDictionary]) { $Response.Body['watch'] = $true; if ($Response.Body.Contains('text')) { $Response.Body['text'] = "$($Response.Body['text'])$t" } }
    } catch { }
    $Response
}

function Save-EpsSignInRule {
    <# ENGINE (PUT /api/signins/rules/<persona>, from an Admin's signed request). One default or one persona override; -Clear = every value
       back to the default (the row stays, its values empty). -> @{ Before; After } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Persona, $Threshold, $WindowMinutes, [string[]]$Target = @(), $EscalateMinutes, [string[]]$EscalateTo = @(), [switch]$Clear, [Parameter(Mandatory)][string]$By)
    $before = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ p = $Persona } -Query 'SELECT Threshold, WindowMinutes, TargetJson, EscalateMinutes, EscalateJson FROM eps.SignInRule WHERE Persona = @p')[0]
    $v = @{ p = $Persona; by = $By
        t = $(if ($Clear -or $null -eq $Threshold -or "$Threshold" -eq '') { $null } else { [int]$Threshold }); w = $(if ($Clear -or $null -eq $WindowMinutes -or "$WindowMinutes" -eq '') { $null } else { [int]$WindowMinutes })
        tj = $(if ($Clear -or -not @($Target).Count) { $null } else { ConvertTo-Json -InputObject @($Target) -Compress }); e = $(if ($Clear -or $null -eq $EscalateMinutes -or "$EscalateMinutes" -eq '') { $null } else { [int]$EscalateMinutes })
        ej = $(if ($Clear -or -not @($EscalateTo).Count) { $null } else { ConvertTo-Json -InputObject @($EscalateTo) -Compress }) }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $v -Query @'
MERGE eps.SignInRule WITH (HOLDLOCK) AS t USING (SELECT @p AS Persona) AS x ON t.Persona = x.Persona
WHEN MATCHED THEN UPDATE SET Threshold = @t, WindowMinutes = @w, TargetJson = @tj, EscalateMinutes = @e, EscalateJson = @ej, UpdatedBy = @by, UpdatedAtUtc = SYSUTCDATETIME()
WHEN NOT MATCHED THEN INSERT (Persona, Threshold, WindowMinutes, TargetJson, EscalateMinutes, EscalateJson, UpdatedBy) VALUES (@p, @t, @w, @tj, @e, @ej, @by);
'@)
    @{ Before = $before; After = [ordered]@{ threshold = $v.t; windowMinutes = $v.w; target = @(ConvertFrom-EpsSignInAddressJson $v.tj); escalateMinutes = $v.e; escalateTo = @(ConvertFrom-EpsSignInAddressJson $v.ej) } }
}

# ---- the CA Policy Analyzer on the store -------------------------------------------------------------------------------------
function Get-EpsCaStoreState {
    <# ENGINE. Does the 5-minute store cover the analyzer's window for these kinds (read from the window's start on, read in the last
       StoreFreshMinutes, the last read not failed)? -> @{ Covers; AsOfUtc; Why } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string[]]$Kinds = @('user-interactive'), [Parameter(Mandatory)][datetime]$StartUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $asOf = $null
    foreach ($k in @($Kinds | ForEach-Object { if ($_ -eq 'spn') { 'spn' } else { 'user-interactive' } } | Select-Object -Unique)) {
        $c = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $k } -Query 'SELECT FirstUtc, AsOfUtc, LastError FROM eps.SignInCursor WHERE Name = @n' } catch { })[0]
        if (-not $c -or $null -eq $c.AsOfUtc -or $c.AsOfUtc -is [DBNull]) { return @{ Covers = $false; AsOfUtc = $null; Why = "the 5-minute store has not read the $k sign-ins yet" } }
        if ("$($c.LastError)") { return @{ Covers = $false; AsOfUtc = $null; Why = "the 5-minute store's last read of the $k sign-ins failed" } }
        $a = [datetime]::SpecifyKind([datetime]$c.AsOfUtc, 'Utc')
        if (($NowUtc - $a).TotalMinutes -gt $script:EpsSiw.StoreFreshMinutes) { return @{ Covers = $false; AsOfUtc = $a; Why = "the 5-minute store was last read $([int]($NowUtc - $a).TotalMinutes) minutes ago" } }
        if ($null -eq $c.FirstUtc -or $c.FirstUtc -is [DBNull] -or [datetime]::SpecifyKind([datetime]$c.FirstUtc, 'Utc') -gt $StartUtc) { return @{ Covers = $false; AsOfUtc = $a; Why = "the 5-minute store holds the $k sign-ins only from $(if ($c.FirstUtc) { ([datetime]$c.FirstUtc).ToString('u') } else { 'now' }) (it fills a day first)" } }
        if ($null -eq $asOf -or $a -lt $asOf) { $asOf = $a }
    }
    @{ Covers = $true; AsOfUtc = $asOf; Why = '' }
}

function Get-EpsCaSignInsFromStore {
    <#
      ENGINE. The analyzer's sign-ins of -PolicyIds in the window, from the store, in the shape Get-EpsCaSignIns -Slim gives
      (@{ ByPolicy = @{ kind -> @{ policy id -> list } }; Scanned }): each stored failure as a sign-in the policy failed, each person's newest
      success as one the policy let through. Read per policy by the caller, so one policy's people are in memory at a time.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string[]]$PolicyIds, [Parameter(Mandatory)][datetime]$StartUtc, [Parameter(Mandatory)][datetime]$EndUtc)
    $by = @{ 'user-interactive' = @{}; 'spn' = @{} }; $n = 0
    $j = ConvertTo-Json -InputObject @($PolicyIds | ForEach-Object { "$_".ToLowerInvariant() }) -Compress
    $add = { param($kind, $pk, $o) $t = $by[$kind]; if (-not $t.ContainsKey($pk)) { $t[$pk] = [System.Collections.Generic.List[object]]::new() }; $t[$pk].Add($o) }
    foreach ($e in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j; s = $StartUtc; e = $EndUtc } -Query @'
SELECT e.PolicyKey, e.Kind, e.SubjectId, e.SubjectName, e.DisplayName, e.AppName, e.PolicyResult, e.AtUtc, e.Ip, e.Country, e.DeviceOs, e.FailureText
FROM eps.SignInEvent e WHERE e.PolicyKey IN (SELECT value FROM OPENJSON(@j)) AND e.AtUtc >= @s AND e.AtUtc <= @e AND e.PolicyResult IS NOT NULL AND e.Kind IN (N'user', N'spn')
'@)) {
        $n++; $spn = "$($e.Kind)" -eq 'spn'
        $o = [pscustomobject]@{ createdDateTime = [datetime]::SpecifyKind([datetime]$e.AtUtc, 'Utc'); userId = $(if (-not $spn) { "$($e.SubjectId)" }); userPrincipalName = "$($e.SubjectName)"; userDisplayName = "$($e.DisplayName)"
            servicePrincipalId = $(if ($spn) { "$($e.SubjectId)" }); servicePrincipalName = $(if ($spn) { "$($e.SubjectName)" }); appDisplayName = "$($e.AppName)"; resourceDisplayName = ''; ipAddress = "$($e.Ip)"; clientAppUsed = ''; riskLevelDuringSignIn = ''; riskState = ''
            location = [pscustomobject]@{ countryOrRegion = "$($e.Country)"; city = '' }; deviceDetail = [pscustomobject]@{ operatingSystem = "$($e.DeviceOs)"; browser = '' }; status = [pscustomobject]@{ failureReason = "$($e.FailureText)" }
            appliedConditionalAccessPolicies = @([pscustomobject]@{ id = "$($e.PolicyKey)"; result = "$($e.PolicyResult)"; enforcedGrantControls = @() }) }
        & $add $(if ($spn) { 'spn' } else { 'user-interactive' }) "$($e.PolicyKey)" $o
    }
    foreach ($k in @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $j; s = $StartUtc; e = $EndUtc } -Query @'
SELECT k.PolicyId, k.SubjectId, k.ReportOnly, k.LastOkUtc, k.SubjectName, k.DisplayName, k.AppName
FROM eps.SignInPolicyOk k WHERE k.PolicyId IN (SELECT value FROM OPENJSON(@j)) AND k.LastOkUtc >= @s AND k.LastOkUtc <= @e
'@)) {
        $n++
        $o = [pscustomobject]@{ createdDateTime = [datetime]::SpecifyKind([datetime]$k.LastOkUtc, 'Utc'); userId = "$($k.SubjectId)"; userPrincipalName = "$($k.SubjectName)"; userDisplayName = "$($k.DisplayName)"; servicePrincipalId = "$($k.SubjectId)"; servicePrincipalName = "$($k.SubjectName)"
            appDisplayName = "$($k.AppName)"; resourceDisplayName = ''; ipAddress = ''; clientAppUsed = ''; riskLevelDuringSignIn = ''; riskState = ''; location = [pscustomobject]@{ countryOrRegion = ''; city = '' }; deviceDetail = [pscustomobject]@{ operatingSystem = ''; browser = '' }; status = [pscustomobject]@{ failureReason = '' }
            appliedConditionalAccessPolicies = @([pscustomobject]@{ id = "$($k.PolicyId)"; result = $(if ([bool]$k.ReportOnly) { 'reportOnlySuccess' } else { 'success' }); enforcedGrantControls = @() }) }
        # a success is stored per person, kind not known: it is offered to both lists (the analyzer looks a user up among the users only)
        & $add 'user-interactive' "$($k.PolicyId)" $o; & $add 'spn' "$($k.PolicyId)" $o
    }
    @{ ByPolicy = $by; Rows = @{}; Scanned = $n; Capped = $false }
}

# ---- WEB: what the pages read and the two writes of the issue page ----------------------------------------------------------------
function Get-EpsSignInOverview {
    <# WEB. The page's head: each read's age, the open issues by kind, the active watches. -> ordered #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $reads = @(foreach ($c in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT Name, CursorUtc, FirstUtc, AsOfUtc, ReadRows, Pages, LastError, UpdatedAtUtc FROM eps.SignInCursor ORDER BY Name')) {
        [ordered]@{ name = "$($c.Name)"; asOfUtc = $c.AsOfUtc; age = (Get-EpsSignInAgeText -AsOfUtc $c.AsOfUtc -NowUtc $NowUtc); coversFromUtc = $c.FirstUtc; rows = [int]$c.ReadRows; error = "$($c.LastError)" } })
    $open = @{}; foreach ($k in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Kind, State, COUNT(*) AS N FROM eps.SignInIssue WHERE State IN (N'open', N'acked') GROUP BY Kind, State")) { $open["$($k.Kind)/$($k.State)"] = [int]$k.N }
    $w = @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT TOP (100) WatchId, PolicyId, PolicyName, Change, ChangeText, ChangedBy, ChangedAtUtc, WindowMinutes, EndsAtUtc, State, LastCheckUtc, LastPeople, NotifiedPeople FROM eps.SignInWatch WHERE State = N'active' OR EndedAtUtc > DATEADD(DAY, -2, SYSUTCDATETIME()) ORDER BY WatchId DESC")
    [ordered]@{ reads = $reads; open = $open; watches = $w; every = $script:EpsSiw.EveryMinutes; repeat = [ordered]@{ count = $script:EpsSiw.RepeatCount; minutes = $script:EpsSiw.RepeatMinutes } }
}

function Get-EpsSignInIssueList {
    <# WEB. One page of issues, newest first: -State open (open + acknowledged, the default) | all | resolved | closed; -Q searches who and
       policy. -> @{ total; rows } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$State = 'open', [string]$Q = '', [int]$Page = 1, [int]$PageSize = 50)
    $st = switch ("$State") { 'all' { @('open', 'acked', 'resolved', 'closed') } 'resolved' { @('resolved') } 'closed' { @('closed') } default { @('open', 'acked') } }
    $p = @{ s = (ConvertTo-Json -InputObject @($st) -Compress); q = $(if ("$Q".Trim()) { '%' + ("$Q".Trim() -replace '([%_\[])', '[$1]') + '%' } else { $null }); o = [math]::Max(0, ($Page - 1) * $PageSize); n = [math]::Max(1, [math]::Min(500, $PageSize)) }
    $w = "WHERE i.State IN (SELECT value FROM OPENJSON(@s)) AND (@q IS NULL OR i.SubjectName LIKE @q OR i.DisplayName LIKE @q OR i.PolicyName LIKE @q)"
    $total = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query "SELECT COUNT(*) FROM eps.SignInIssue i $w")
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query "SELECT i.IssueId, i.Kind, i.Area, i.SubjectId, i.SubjectName, i.DisplayName, i.PolicyKey, i.PolicyName, i.Reason, i.Persona, i.WatchId, i.FirstUtc, i.LastUtc, i.Hits, i.State, i.Detail, i.RecentChange, i.NotifiedAtUtc, i.NotifiedTo, i.EscalatedAtUtc, i.AckBy, i.AckAtUtc, i.ResolvedBy, i.ResolvedAtUtc, i.CloseText FROM eps.SignInIssue i $w ORDER BY i.LastUtc DESC, i.IssueId DESC OFFSET @o ROWS FETCH NEXT @n ROWS ONLY" |
        ForEach-Object { $_ | Add-Member -NotePropertyName ReasonText -NotePropertyValue (Get-EpsSignInReasonText $_.Reason) -PassThru })
    @{ total = $total; rows = $rows }
}

function Set-EpsSignInIssueState {
    <# WEB (an Admin on the issue page). Acknowledge (open -> acked) or resolve (open / acked -> resolved). -> @{ Ok; Before; Reason } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$IssueId, [ValidateSet('ack', 'resolve')][string]$To, [Parameter(Mandatory)][string]$By)
    $b = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $IssueId } -Query 'SELECT IssueId, State, SubjectName, DisplayName, Reason, PolicyName FROM eps.SignInIssue WHERE IssueId = @i')[0]
    if (-not $b) { return @{ Ok = $false; Status = 404; Reason = 'no such issue' } }
    $n = if ($To -eq 'ack') { [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $IssueId; by = $By } -Query "UPDATE eps.SignInIssue SET State = N'acked', AckBy = @by, AckAtUtc = SYSUTCDATETIME(), UpdatedAtUtc = SYSUTCDATETIME() WHERE IssueId = @i AND State = N'open'") }
         else { [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $IssueId; by = $By } -Query "UPDATE eps.SignInIssue SET State = N'resolved', ResolvedBy = @by, ResolvedAtUtc = SYSUTCDATETIME(), UpdatedAtUtc = SYSUTCDATETIME() WHERE IssueId = @i AND State IN (N'open', N'acked')") }
    if ($n -ne 1) { return @{ Ok = $false; Status = 409; Reason = "it is $($b.State) already"; Before = $b } }
    @{ Ok = $true; Status = 200; Before = $b; Reason = '' }
}

function Get-EpsSignInWatchView {
    <# WEB. One watch and one page of the people with issues since the change (who, the reason, how often, since when). -> ordered or $null #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$WatchId, [int]$Page = 1, [int]$PageSize = 100, [datetime]$NowUtc = [datetime]::UtcNow)
    $w = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $WatchId } -Query 'SELECT WatchId, PolicyId, PolicyName, Change, ChangeText, ChangedBy, ChangedAtUtc, WindowMinutes, EndsAtUtc, State, UndoMoveId, RollbackJson, LastCheckUtc, LastPeople, NotifiedPeople, EndedBy, EndedAtUtc FROM eps.SignInWatch WHERE WatchId = @i')[0]
    if (-not $w) { return $null }
    $p = @{ p = "$($w.PolicyId)".ToLowerInvariant(); c = [datetime]$w.ChangedAtUtc; bf = ([datetime]$w.ChangedAtUtc).AddMinutes(-$script:EpsSiw.WatchBeforeMinutes); o = [math]::Max(0, ($Page - 1) * $PageSize); n = [math]::Max(1, [math]::Min(500, $PageSize)) }
    $total = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters $p -Query 'SELECT COUNT(*) FROM (SELECT e.SubjectId, e.Reason FROM eps.SignInEvent e WHERE e.PolicyKey = @p AND e.AtUtc >= @c GROUP BY e.SubjectId, e.Reason) AS x')
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters $p -Query @'
SELECT e.SubjectId, MAX(e.SubjectName) AS SubjectName, MAX(e.DisplayName) AS DisplayName, e.Reason, MAX(e.PolicyResult) AS PolicyResult, COUNT(*) AS Times, MIN(e.AtUtc) AS FirstUtc, MAX(e.AtUtc) AS LastUtc, MAX(e.AppName) AS AppName,
       CASE WHEN EXISTS (SELECT 1 FROM eps.SignInEvent b WHERE b.PolicyKey = @p AND b.SubjectId = e.SubjectId AND b.AtUtc >= @bf AND b.AtUtc < @c) THEN 0 ELSE 1 END AS IsNew
FROM eps.SignInEvent e WHERE e.PolicyKey = @p AND e.AtUtc >= @c
GROUP BY e.SubjectId, e.Reason ORDER BY MIN(e.AtUtc) OFFSET @o ROWS FETCH NEXT @n ROWS ONLY
'@ | ForEach-Object { $_ | Add-Member -NotePropertyName ReasonText -NotePropertyValue (Get-EpsSignInReasonText $_.Reason) -PassThru })
    $rb = if ("$($w.RollbackJson)") { try { "$($w.RollbackJson)" | ConvertFrom-Json } catch { $null } }
    [ordered]@{ watch = $w; rollback = $rb; asOf = (Get-EpsSignInAgeText -AsOfUtc (Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT AsOfUtc FROM eps.SignInCursor WHERE Name = N'user-interactive'") -NowUtc $NowUtc); total = $total; rows = $rows }
}

function Set-EpsSignInWatchWeb {
    <# WEB (an Admin on the watch). End it now, or change its window (5-240 minutes) or its length (1-168 hours from the change). -> @{ Ok; Status; Reason; Before; After } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][long]$WatchId, [switch]$End, $WindowMinutes, $Hours, [Parameter(Mandatory)][string]$By)
    $b = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ i = $WatchId } -Query 'SELECT WatchId, PolicyName, State, WindowMinutes, ChangedAtUtc, EndsAtUtc FROM eps.SignInWatch WHERE WatchId = @i')[0]
    if (-not $b) { return @{ Ok = $false; Status = 404; Reason = 'no such watch' } }
    if ("$($b.State)" -ne 'active') { return @{ Ok = $false; Status = 409; Reason = 'the watch has ended'; Before = $b } }
    if ($End) {
        [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $WatchId; by = $By } -Query "UPDATE eps.SignInWatch SET State = N'ended', EndedBy = @by, EndedAtUtc = SYSUTCDATETIME() WHERE WatchId = @i AND State = N'active'")
        return @{ Ok = $true; Status = 200; Before = $b; After = [ordered]@{ state = 'ended' } }
    }
    $wm = if ($null -ne $WindowMinutes -and "$WindowMinutes" -ne '') { [int]$WindowMinutes } else { [int]$b.WindowMinutes }
    if ($wm -lt 5 -or $wm -gt 240) { return @{ Ok = $false; Status = 400; Reason = 'windowMinutes: 5 to 240' } }
    $ends = [datetime]$b.EndsAtUtc
    if ($null -ne $Hours -and "$Hours" -ne '') { $h = [int]$Hours; if ($h -lt 1 -or $h -gt 168) { return @{ Ok = $false; Status = 400; Reason = 'hours: 1 to 168' } }; $ends = ([datetime]$b.ChangedAtUtc).AddHours($h) }
    [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ i = $WatchId; w = $wm; e = $ends } -Query "UPDATE eps.SignInWatch SET WindowMinutes = @w, EndsAtUtc = @e WHERE WatchId = @i AND State = N'active'")
    @{ Ok = $true; Status = 200; Before = $b; After = [ordered]@{ windowMinutes = $wm; endsAtUtc = $ends.ToString('o') } }
}

function Get-EpsSignInRuleView {
    <# WEB. Who is told: the two defaults and every persona, each with its own values and what it takes from the default (shown together). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    $rules = Get-EpsSignInRules -ConnectionString $ConnectionString
    $row = { param($key, $label, $area, [string[]]$ps)
        $own = $rules[$key]; $eff = if ($key -like '_*') { Resolve-EpsSignInRule -Area $area -Rules $rules } else { Resolve-EpsSignInRule -Area $area -Personas $ps -Rules $rules }
        [ordered]@{ persona = $key; label = $label; area = $area; builtIn = [bool]$script:EpsSiwPersonaDefaults[$key]
            own = $(if ($own) { [ordered]@{ threshold = $own.Threshold; windowMinutes = $own.WindowMinutes; target = @(ConvertFrom-EpsSignInAddressJson $own.TargetJson); escalateMinutes = $own.EscalateMinutes; escalateTo = @(ConvertFrom-EpsSignInAddressJson $own.EscalateJson); updatedBy = "$($own.UpdatedBy)"; updatedAtUtc = $own.UpdatedAtUtc } })
            effective = [ordered]@{ threshold = $eff.Threshold; windowMinutes = $eff.WindowMinutes; target = @($eff.Target); escalateMinutes = $eff.EscalateMinutes; escalateTo = @($eff.EscalateTo) } } }
    $list = [System.Collections.Generic.List[object]]::new()
    $list.Add((& $row $script:EpsSiwDefaultCa 'Default: Conditional Access issues' 'CA' @()))
    $list.Add((& $row $script:EpsSiwDefaultIntune 'Default: Intune issues' 'Intune' @()))
    foreach ($p in @((Get-EpsSignInPersonas).Keys)) { $list.Add((& $row "$p" "$p" 'CA' @("$p"))) }
    [ordered]@{ rows = @($list); productDefault = [ordered]@{ threshold = $script:EpsSiw.RepeatCount; windowMinutes = $script:EpsSiw.RepeatMinutes; target = 'the alert recipients' } }
}
