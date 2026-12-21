# EntraPolicySuite -- the guard step of the pipeline (DESIGN §2a: ... -> decide (plan) -> GUARD -> apply ...).
# Only THREE guards block (DESIGN §5.9); this file holds the one that looks at a run's plan: the MASS-CHANGE guard.
# (Broken reference = the schema's constraints + the save check; break-glass excluded = the CA deploy step.)
#
# A run whose plan changes far more objects than the last run is measured here. OVERWRITING an existing tag counts with a lower
# limit than filling an empty one: an overwrite moves a user between Conditional Access policies (owner's example 2026-10-29:
# 60,000 Classification overwrites vs ~40 last run).
# 2.1.119 BLOCKERS-VS-ANOMALIES v2 (owner GUARD-BUSINESS-1 2026-12-09; framework 12.21's closed hold list): SUPERSEDES "HELD for
# an admin's approval" - a tagging mass change is a WARNING (Get-EpsTagMassChangeWarning: the run goes on, one line in Data
# quality and the daily mail) WHILE EPS FILLS THE GROUPS. Only a person's run over MaxChanges objects without the SuperAdmin role
# still waits (a right, 2.1.96 review A-H1), with the framework GUARD-1 record (mail, telemetry - sent by the job, failure-safe).
# 2.1.119 review D M1: while EPS does NOT fill the groups (Targeting.Membership.EpsFillsGroups off, the default), Entra's dynamic
# groups follow the tags and no Targeting stop holds a removal - the overwrites and clears beyond the overwrite limit are blocker
# (a) of the closed list and wait for a SuperAdmin (Get-EpsTagOverwriteHold, EPS-TagJob.ps1); first-time tags are written.

Set-StrictMode -Off

function Get-EpsGuardDefaults {
    # Every limit is a setting (DESIGN §5.8); these are the defaults. A limit = the larger of the count and the percent
    # of the objects in scope, so a small tenant is not held for normal churn and a large one is not let through 5,000.
    # (2.1.96 review A-H1: a person's Apply or undo that changes more OBJECTS than MaxChanges needs a SuperAdmin - the same
    # number, no setting of its own)
    [ordered]@{ MaxChanges = 500; MaxChangesPercent = 5; MaxOverwrites = 100; MaxOverwritesPercent = 1 }
}

function Test-EpsMassChangeGuard {
    <#
    .SYNOPSIS
        Decides whether a run's plan may be applied. Returns @{ Held; Reason; Measured; Thresholds; Record }.
    .PARAMETER Summary
        Get-EpsPlanSummary of the plan.
    .PARAMETER Previous
        The last applied run of the same job: @{ Planned; Overwrites }. None = a first run, measured against 0.
    .PARAMETER ApprovedBy
        An admin approved this held run: it passes, and the approval is in the record.
    .PARAMETER Scoped
        2.1.96 review A-H1: a SCOPED run (a filter, a group, a list, a directory trigger) or an undo is measured against the
        last FULL Apply (-Previous) AND against the absolute limits - never against itself. -TenantObjects (the objects the
        last full run looked at) sets the percent limits, so a small scope cannot shrink them.
    .PARAMETER Role
        2.1.96 review A-H1: the role of the person who asked for this run NOW (the signed request). A run that changes more
        objects than SuperAdminOver needs a SuperAdmin - also when an Admin approves it. No -Role = a scheduled run.
    #>
    param(
        [Parameter(Mandatory)]$Summary,
        $Previous,
        [hashtable]$Settings = @{},
        [Parameter(Mandatory)][string]$Job,
        [string]$ApprovedBy,
        [string]$Version = '2.0.0',
        [switch]$Scoped,
        [int]$TenantObjects = 0,
        [string]$Role
    )
    $s = Get-EpsGuardDefaults
    foreach ($k in @($s.Keys)) { if ($null -ne $Settings[$k]) { $s[$k] = [double]$Settings[$k] } }
    $objects = [int]$Summary.Objects
    # a scoped run's percent limits come from the TENANT (the last full run), never from the scope's own size
    $base = if ($Scoped) { [math]::Max($objects, $TenantObjects) } else { $objects }
    # (2.1.148 LIMITS-OFF-1: 100 percent = off, whatever the number)
    $limitChanges = if ($s.MaxChangesPercent -ge 100) { [double][int]::MaxValue } else { [math]::Max([double]$s.MaxChanges, [math]::Ceiling($base * $s.MaxChangesPercent / 100)) }
    $limitOverwrites = if ($s.MaxOverwritesPercent -ge 100) { [double][int]::MaxValue } else { [math]::Max([double]$s.MaxOverwrites, [math]::Ceiling($base * $s.MaxOverwritesPercent / 100)) }
    $prevChanges = if ($Previous) { [int]$Previous.Planned } else { 0 }
    $prevOverwrites = if ($Previous) { [int]$Previous.Overwrites } else { 0 }
    $changes = [int]$Summary.Changes; $overwrites = [int]$Summary.Overwrites
    $growChanges = $changes - $prevChanges; $growOverwrites = $overwrites - $prevOverwrites

    $why = @()
    if ($growOverwrites -gt $limitOverwrites) { $why += "$overwrites tag overwrites (last run $prevOverwrites) - more than $limitOverwrites over the last run" }
    if ($growChanges -gt $limitChanges) { $why += "$changes tag changes (last run $prevChanges) - more than $limitChanges over the last run" }
    if ($Scoped) {
        # the absolute limits: a scoped run (or an undo) is never let through by a large last full run
        if ($overwrites -gt $limitOverwrites -and $growOverwrites -le $limitOverwrites) { $why += "$overwrites tag overwrites in a scoped run - more than the limit of $limitOverwrites" }
        if ($changes -gt $limitChanges -and $growChanges -le $limitChanges) { $why += "$changes tag changes in a scoped run - more than the limit of $limitChanges" }
    }
    $tripped = $why.Count -gt 0
    $held = $tripped -and -not $ApprovedBy
    # A-H1: a person's run over SuperAdminOver objects needs a SuperAdmin (the requester, or the one who approves it)
    $changedObjects = if ($null -ne $Summary.ObjectsChanged) { [int]$Summary.ObjectsChanged } else { [int]$Summary.Objects }
    $saOver = [double]$s.MaxChanges
    $needSa = $PSBoundParameters.ContainsKey('Role') -and $changes -gt 0 -and $changedObjects -gt $saOver -and "$Role" -ne 'SuperAdmin'
    if ($needSa) {
        $why += "$changedObjects object(s) would change - more than $([int]$saOver) needs a SuperAdmin (asked by a$(if ("$Role" -match '^[AEIOU]') { 'n' }) $(if ($Role) { $Role } else { 'person without a role' }))"
        $tripped = $true; $held = $true
    }
    # the rules behind the most changes, so the admin sees WHICH rule moves the users
    $top = @($Summary.ByRule.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 5 | ForEach-Object { "$($_.Key): $($_.Value)" })
    $reason = if ($tripped) { ($why -join '; ') + $(if ($top) { ". Rules behind them: $($top -join ', ')" }) + $(if ($ApprovedBy) { ". Approved by $ApprovedBy." }) }

    $measured = [ordered]@{ objects = $objects; changes = $changes; overwrites = $overwrites; previousChanges = $prevChanges; previousOverwrites = $prevOverwrites }
    $thresholds = [ordered]@{ maxChanges = $limitChanges; maxOverwrites = $limitOverwrites; superAdminOver = $saOver }
    $record = if ($tripped) {
        # framework GUARD-1.3, Kind guard: held = warning severity (nothing lost, an admin decides)
        [ordered]@{ Schema = 2; Kind = 'guard'; GuardId = "eps.$($Job.ToLowerInvariant()).mass-change"; GuardOutcome = $(if ($held) { 'held' } else { 'warning' })
                    # 2.1.104: Area is a lower-case id on Invardia's side (^[a-z0-9][a-z0-9.-]{0,59}$) - 'EntraPolicySuite' was refused
                    Severity = 'warning'; Area = 'tagging'; Job = "eps-$($Job.ToLowerInvariant())"; Version = $Version
                    Measured = $measured; Thresholds = $thresholds; HeldCount = $(if ($held) { $changes } else { 0 }); TripCount = 1
                    FirstSeenUtc = [datetime]::UtcNow.ToString('o')
                    ActionText = $(if ($held) { 'Review the plan on the run page, then approve or change the rules.' } else { "Approved by $ApprovedBy." }) }
    }
    # 2.1.119 BLOCKERS-VS-ANOMALIES v2: SuperAdminNeeded = the hold is the A-H1 RIGHT (a person asked for more than MaxChanges
    # objects without being a SuperAdmin) - the only part of this check a tagging run still waits for; Held without it is the
    # mass-change number, which the tagging run takes as a WARNING (Invoke-EpsTagJob)
    [pscustomobject]@{ Held = $held; Tripped = $tripped; Reason = $reason; Measured = $measured; Thresholds = $thresholds; Record = $record; SuperAdminNeeded = [bool]$needSa }
}

function Get-EpsTagMassChangeWarning {
    <# PURE. 2.1.119 BLOCKERS-VS-ANOMALIES v2 (owner GUARD-BUSINESS-1 2026-12-09: "Kill these guards that block my business"; the
       closed hold list has no tag mass change): a tagging run over the mass-change limits RUNS and gets ONE plain line - what moved,
       how much, against the usual number (the last run), the limit - and what to check. Kept on the run (SummaryJson.GuardWarning),
       shown in the Data quality part of the Guards view and in the daily Data quality alert mail - never a hold, never a mail of
       its own. -Guard: Test-EpsMassChangeGuard of the run. -> @{ Line; Check; Text } or $null (nothing over a limit) #>
    param([Parameter(Mandatory)]$Guard, [Parameter(Mandatory)][string]$Job, $Summary)
    if (-not $Guard -or -not $Guard.Tripped) { return $null }
    $m = $Guard.Measured; $t = $Guard.Thresholds
    $n = { param($x) ([math]::Round([double]$x)).ToString('N0', [Globalization.CultureInfo]::InvariantCulture) }
    $who = if ("$Job" -match '^Device') { 'Device tagging' } else { 'User tagging' }
    $parts = [System.Collections.Generic.List[string]]::new()
    if (([double]$m.overwrites - [double]$m.previousOverwrites) -gt [double]$t.maxOverwrites -or [double]$m.overwrites -gt [double]$t.maxOverwrites) {
        $parts.Add("$(& $n $m.overwrites) tag overwrites against a usual $(& $n $m.previousOverwrites) (the last run), limit $(& $n $t.maxOverwrites)") }
    if (([double]$m.changes - [double]$m.previousChanges) -gt [double]$t.maxChanges -or [double]$m.changes -gt [double]$t.maxChanges) {
        $parts.Add("$(& $n $m.changes) tag changes against a usual $(& $n $m.previousChanges) (the last run), limit $(& $n $t.maxChanges)") }
    if (-not $parts.Count) { $parts.Add("$(& $n $m.changes) tag changes against a usual $(& $n $m.previousChanges) (the last run)") }
    $line = "${who}: $($parts -join '; ') - much more than usual; the run went on and wrote them."
    $top = @(if ($Summary -and $Summary.ByRule) { $Summary.ByRule.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Key): $($_.Value)" } })
    $chk = "$(if ($top.Count) { "the rules behind most of them ($($top -join ', '))" } else { 'the tag rules' }), and the settings and rules changed before the run."
    $text = "$line$($script:EpsStrictCheckMark)$chk"
    if ($text.Length -gt 1000) { $text = $text.Substring(0, 997) + '...' }
    @{ Line = $line; Check = $chk; Text = $text }
}

# ============================================================================================================== 2.1.104
# GUARD-1 (framework GUARD-1.2-1.6): every trip -> a mail (opt-out Guard.Mail.Enabled), the audit (guard.event.trip; guard.trip before 2.1.145), the Guards
# view, ActiveGuards on the heartbeat and the Kind 'guard' record (Uplink.Guard.Enabled, ON by default since 2.1.107 - owner
# 2026-12-08); a SuperAdmin releases ONE held run's exact plan (the plan hash),
# a SuperAdmin's, always (decision 6dc8f69b, AUTO-DECIDE-1 "release a held run, yes"; 2.1.148: no setting of its own).
# GUARD-STRICT v2 (§12.11b, rewritten 2026-12-09 on the owner's words "Kill these guards that block my business"): the engine
# hash of the code that RUNS; for 24 h after a release whose engine hash changed, Strict only WARNS - every guard keeps the
# CONFIGURED limit, and a change that reaches half of it (max(1, floor(configured x 0.5))) is an ANOMALY: one plain line (what
# moved, how much, against what usual number, "after release <version>") + what to check, kept on the run (eps.Run.StrictNote),
# shown in the Data quality part of the Guards view and in the daily Data quality alert mail - never a mail of its own, never
# "Action needed", never a hold. A SuperAdmin ends it early (audited). Never touches an update (pt 6).
# RELEASE-CONTROL (§12.11e pts 2-4): Wave (from the ring's signed manifest) and ReleaseMode (24 h after an engine change) on
# the heartbeat, reporting every 15 minutes while it lasts (pt 3); the "Ring <N> - Pre-release (<name>)" header text.
# BLOCKERS-VS-ANOMALIES (§12.21): each run's key numbers against the median of its last 3 runs - a warning that NEVER
# blocks, with the likely cause from the settings journal, and ONE daily "Data quality alert" mail when something is off.

$script:EpsGuardSolRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:EpsStrictSetting = 'guard.strict'           # eps.Setting row (engine): the running version's engine hash + the strict window
$script:EpsStrictHours = 24                         # GUARD-STRICT pt 3
$script:EpsReleaseModeEveryMinutes = 15             # RELEASE-CONTROL pt 3: in release mode (24 h after an engine change) the support link reports every 15 min (normal: hourly)
$script:EpsStrictCheckMark = ' What to check: '     # GUARD-STRICT v2 pt 2: eps.Run.StrictNote = "<the plain line> What to check: <what to check>"
$script:EpsGuardTripPrefix = 'guard.trip.'          # eps.Setting rows (engine): one per guard id - the last trip, its count, plan hash, mail time
$script:EpsUpdateWaveSetting = 'update.wave'        # eps.Setting row (update job): the wave the ring's signed manifest named
$script:EpsAnomalyMailMark = 'anomaly.mail-day'     # eps.Setting row (engine): the day the Data quality alert mail went
$script:EpsAnomalyMailRuns = 'anomaly.mail-runs'   # 2.1.160: the runs that mail has named (the newest 100) - a run is named once
$script:EpsEngineHashFolders = @('engine', 'tools/eps-engine', 'pro/engine')
$script:EpsStrictTagKeys = @('MaxChanges', 'MaxChangesPercent', 'MaxOverwrites', 'MaxOverwritesPercent')
$script:EpsStrictTgtKeys = @('StopPercent', 'StopAbsolute', 'ExcludeAddPercent', 'ExcludeAddAbsolute', 'MassWipePercent')
# GUARD-1.6 / BLOCKERS-VS-ANOMALIES "change rule": the guards no release ever opens (shown on the Guards view)
$script:EpsNeverReleasable = @(
    'The break-glass exclusion of a Conditional Access policy (the deploy step refuses a policy without it).',
    'Removing the last SuperAdmin of the app.',
    'Two tag types on one attribute (the rules refuse the second one).')
# BLOCKERS-VS-ANOMALIES: EPS's guards as BLOCK + APPROVE / WARNING / NOT-A-GUARD - the list the owner approves before a guard
# is changed (framework "change rule"); shown on the Guards view and handed to Invardia
# 2.1.119 BLOCKERS-VS-ANOMALIES v2 (framework 12.21's CLOSED hold list; owner GUARD-BUSINESS-1 2026-12-09) SUPERSEDES the 2.1.104
# list ('Tagging mass change' and 'a large add, a first fill' as BLOCK + APPROVE; 'mass wipe holds the membership writes'): only a
# run that would empty a group a policy uses (2.1.148: a large removal holds nothing any more), a mass tag overwrite, break-glass
# and the last SuperAdmin hold; each holds only the dangerous part. Everything else warns.
$script:EpsGuardClasses = @(
    [ordered]@{ guard = 'Targeting: a run that would empty a group a policy uses'; class = 'BLOCK + APPROVE'; why = 'People fall out of a Conditional Access policy or an Intune assignment at once - damage that does not heal by itself. Only the removals wait; additions and every other write go on.' }
    # 2.1.119 review D M1: blocker (a) while Entra's dynamic groups follow the tags (EPS fills groups off, the default)
    [ordered]@{ guard = 'Mass tag overwrite (user / device tagging) while Entra fills the groups from tags (EPS fills groups is off, the default) - more tags changed or cleared than the overwrite limit (by default the larger of 100 and 1 % of the objects, over the last run)'; class = 'BLOCK + APPROVE'; why = 'Entra''s dynamic groups follow the tags, so people fall out of the groups Conditional Access and Intune use at once. Only the changed and cleared tags wait until a SuperAdmin lets the run through once; tags set where there was none are written.' }
    [ordered]@{ guard = 'Break-glass: a change to the break-glass group'; class = 'BLOCK + APPROVE'; why = 'A change there can lock every administrator out. It waits until a SuperAdmin lets it through.' }
    [ordered]@{ guard = 'The break-glass exclusion of a Conditional Access policy, removing the last SuperAdmin'; class = 'BLOCK (never released)'; why = 'A lock-out cannot be undone safely.' }
    [ordered]@{ guard = 'Mass tag overwrite (user / device tagging) while EPS fills the groups; and, either way, a run with many more tag changes than usual (for example many first-time tags)'; class = 'WARNING'; why = 'The run goes on and writes its tags; one line in Data quality and the daily Data quality alert mail. While EPS fills the groups, a group removal a tag change causes is held by the Targeting removal stops above; tags set where there was none take no one out of a group.' }
    [ordered]@{ guard = 'Targeting: a large removal, a large addition, a first fill, an addition to an exclude group'; class = 'WARNING'; why = 'Written, audited and can be undone; a line on the run page. A first fill waits only when Hold the first fill of a group for a review is switched on.' }
    [ordered]@{ guard = 'A run''s key numbers off the median of its last 3 runs; strict mode after an engine release'; class = 'WARNING'; why = 'Anomaly detection: never blocks; one daily Data quality alert mail.' }
    [ordered]@{ guard = 'A person''s Apply or undo that changes more objects than the mass-change limit (500 by default)'; class = 'NOT A GUARD'; why = 'A right: it needs a SuperAdmin. Scheduled runs never wait for it.' }
    [ordered]@{ guard = 'Database, update, licence, mail, uplink failures'; class = 'NOT A GUARD'; why = 'Telemetry alerts and the Jobs page - never a hold.' })

function Get-EpsStrictLimit {
    <# PURE. GUARD-STRICT v2 pt 2: the WARNING point while Strict - half of the configured limit, max(1, floor(configured x 0.5)).
       It is never applied as a limit (the guards keep the configured one); a limit of 0 or 1 stays as it is (0 means "the
       percent alone decides" for the counts, so a warning point of 1 would warn at every change). #>
    param([Parameter(Mandatory)][double]$Configured)
    if ($Configured -le 1) { return $Configured }
    [math]::Max(1, [math]::Floor($Configured * 0.5))
}

function Get-EpsStrictGuardSettings {
    <# PURE. The mass-change guard's WARNING points while Strict (GUARD-STRICT v2: never applied as limits): every key from the
       CONFIGURED value (the setting, else the default the install runs with), at half. -> @{ Settings (all keys, the warning
       points); Rows (key, configured, effective = the warning point); Text } #>
    param([System.Collections.IDictionary]$Configured = @{}, [System.Collections.IDictionary]$Defaults = (Get-EpsGuardDefaults))
    $eff = @{}; $rows = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @($Defaults.Keys)) {
        $c = if ($null -ne $Configured[$k]) { [double]$Configured[$k] } else { [double]$Defaults[$k] }
        $e = if ("$k" -like '*Percent' -and $c -ge 100) { $c } else { Get-EpsStrictLimit -Configured $c }   # 100 = off stays off
        $eff[$k] = $e; $rows.Add([ordered]@{ key = "$k"; configured = $c; effective = $e })
    }
    @{ Settings = $eff; Rows = @($rows); Text = (@($rows | ForEach-Object { "$($_.key) $($_.configured) -> $($_.effective)" }) -join ', ') }
}

function New-EpsStrictAnomaly {
    <# PURE. GUARD-STRICT v2 pt 2: ONE plain line - what moved, how much, against what usual number, "after release <version>" -
       and what to check. -What: what moved and how much ("User tagging: 300 tag changes"); -Against: the usual number ("a usual
       40 (the last run)"); -Limit: the configured limit; -Check: what drove it (the release notes are always added).
       -> @{ Line; Check; Text } (Text = what eps.Run.StrictNote keeps, at most 1000 characters) #>
    param([Parameter(Mandatory)][string]$What, [Parameter(Mandatory)][string]$Against, [double]$Limit, [string]$Release, [string]$Check)
    $num = { param($x) ([math]::Round([double]$x)).ToString('N0', [Globalization.CultureInfo]::InvariantCulture) }
    $rel = if ("$Release" -match '^\d+\.\d+\.\d+(\.\d+)?$') { "release $Release" } else { 'the release that changed engine code' }
    $line = "$What against $Against - half of the limit of $(& $num $Limit) reached after $rel."
    $chk = "$(if ("$Check".Trim()) { "$("$Check".Trim()), " })the settings changed before the run and the release notes of $rel."
    $text = "$line$($script:EpsStrictCheckMark)$chk"
    if ($text.Length -gt 1000) { $text = $text.Substring(0, 997) + '...' }
    @{ Line = $line; Check = $chk; Text = $text }
}

function ConvertFrom-EpsStrictNote {
    <# PURE. eps.Run.StrictNote -> @{ Line; Check } (a note written before GUARD-STRICT v2 has no "What to check" part: Line only) #>
    param([string]$Note)
    $i = "$Note".IndexOf($script:EpsStrictCheckMark)
    if ($i -lt 0) { return @{ Line = "$Note"; Check = '' } }
    @{ Line = "$Note".Substring(0, $i); Check = "$Note".Substring($i + $script:EpsStrictCheckMark.Length) }
}

function Get-EpsTagStrictAnomaly {
    <# PURE. GUARD-STRICT v2 pt 2 for the tagging mass-change guard. -Strict: Test-EpsMassChangeGuard with the warning points
       (half of each limit); -Normal: the same run under the limits as set. Only a run the warning points stop and the limits
       as set let through is an anomaly (the run goes on). -Summary: the plan summary (its ByRule names what drove it).
       -> New-EpsStrictAnomaly or $null #>
    param([Parameter(Mandatory)]$Strict, [Parameter(Mandatory)]$Normal, [Parameter(Mandatory)][string]$Job, [string]$Release, $Summary)
    if (-not $Strict.Held -or $Normal.Held) { return $null }
    $m = $Strict.Measured; $who = if ("$Job" -match '^Device') { 'Device tagging' } else { 'User tagging' }
    # the overwrites when they reached their warning point (over the last run, or - a scoped run - in absolute numbers while the
    # changes did not); else the changes
    $gO = ([double]$m.overwrites - [double]$m.previousOverwrites) -gt [double]$Strict.Thresholds.maxOverwrites
    $gC = ([double]$m.changes - [double]$m.previousChanges) -gt [double]$Strict.Thresholds.maxChanges
    $ow = $gO -or ((-not $gC) -and ([double]$m.overwrites -gt [double]$Strict.Thresholds.maxOverwrites))
    $n = { param($x) ([math]::Round([double]$x)).ToString('N0', [Globalization.CultureInfo]::InvariantCulture) }
    $what = if ($ow) { "${who}: $(& $n $m.overwrites) tag overwrites" } else { "${who}: $(& $n $m.changes) tag changes" }
    $usual = if ($ow) { $m.previousOverwrites } else { $m.previousChanges }
    $limit = if ($ow) { $Normal.Thresholds.maxOverwrites } else { $Normal.Thresholds.maxChanges }
    $top = @(if ($Summary -and $Summary.ByRule) { $Summary.ByRule.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Key): $($_.Value)" } })
    New-EpsStrictAnomaly -What $what -Against "a usual $(& $n $usual) (the last run)" -Limit ([double]$limit) -Release $Release `
        -Check $(if ($top.Count) { "the rules behind most of them ($($top -join ', '))" } else { 'the tag rules' })
}

function Get-EpsTgtStrictAnomaly {
    <# PURE. GUARD-STRICT v2 pt 2 for a Targeting group a policy uses: removals (this run + last 24 h + lower rings) that reach
       half of the removal limit the group's stop has as set (the run writes them). -> New-EpsStrictAnomaly #>
    param([Parameter(Mandatory)][string]$Group, [int]$Removals, [int]$Members, [double]$Limit, [string]$Release)
    $n = { param($x) ([math]::Round([double]$x)).ToString('N0', [Globalization.CultureInfo]::InvariantCulture) }
    New-EpsStrictAnomaly -What "Targeting group '$Group': $(& $n $Removals) removal(s) in 24 h" -Against "its usual $(& $n $Members) member(s)" -Limit $Limit -Release $Release `
        -Check 'the Conditional Access policy or Intune assignment that uses the group, the rules that fill it'
}

function Join-EpsStrictAnomalies {
    <# PURE. Several anomalies of ONE run -> ONE note for eps.Run.StrictNote: the first 3 lines (+ "N more") and the first
       "what to check". -> @{ Line; Check; Text } or $null #>
    param([object[]]$Items = @())
    $a = @($Items | Where-Object { $_ -and $_.Line })
    if (-not $a.Count) { return $null }
    if ($a.Count -eq 1) { return $a[0] }
    $line = "$(@($a | Select-Object -First 3 | ForEach-Object { $_.Line }) -join ' ')$(if ($a.Count -gt 3) { " ($($a.Count - 3) more.)" })"
    $text = "$line$($script:EpsStrictCheckMark)$($a[0].Check)"
    if ($text.Length -gt 1000) { $text = $text.Substring(0, 997) + '...' }
    @{ Line = $line; Check = $a[0].Check; Text = $text }
}

function Get-EpsEngineHash {
    <# GUARD-STRICT pt 1: SHA-256 over the engine CODE that runs (*.ps1 / *.psm1 under engine/, tools/eps-engine/, pro/engine/):
       each file's relative path (lower case, '/') and its own SHA-256, sorted ordinally - a text, template or GUI-only release
       keeps the hash. -> 64 lower-case hex, or '' when no engine file is there. #>
    param([string]$Root = $script:EpsGuardSolRoot)
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($d in $script:EpsEngineHashFolders) {
        $p = Join-Path $Root $d
        if (-not (Test-Path -LiteralPath $p)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $p -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' })) {
            $rel = [IO.Path]::GetRelativePath($Root, $f.FullName).Replace('\', '/').ToLowerInvariant()
            $lines.Add("$rel $([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes($f.FullName))).ToLowerInvariant())")
        }
    }
    if (-not $lines.Count) { return '' }
    $a = $lines.ToArray(); [Array]::Sort($a, [StringComparer]::Ordinal)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($a -join "`n")))).ToLowerInvariant()
}

function Get-EpsEngineHashStep {
    <# PURE. GUARD-STRICT pt 1-3: the stored row (or $null) + the running version and its engine hash -> the row to store.
       First row = Normal (no earlier hash to compare); another hash = engineChanged: Strict from now for 24 h (an early end of an
       older window is cleared); the same hash (a text / GUI release) keeps the window an earlier engine release started. #>
    param($Stored, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Hash, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Hours = $script:EpsStrictHours)
    $iso = { param($d) [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $row = [ordered]@{ version = $Version; hash = $Hash; previousVersion = $null; engineChanged = $false; strictSinceUtc = $null; strictUntilUtc = $null; startedBy = $null; endedEarlyAt = $null; endedBy = $null; endedReason = $null; checkedUtc = (& $iso $NowUtc) }
    if (-not $Stored -or -not "$($Stored.hash)") { return $row }
    $row.previousVersion = "$($Stored.version)"
    if ("$($Stored.hash)" -ne $Hash) {
        $row.engineChanged = $true; $row.strictSinceUtc = & $iso $NowUtc; $row.strictUntilUtc = & $iso $NowUtc.AddHours($Hours); $row.startedBy = $Version
        return $row
    }
    foreach ($k in 'engineChanged', 'strictSinceUtc', 'strictUntilUtc', 'startedBy', 'endedEarlyAt', 'endedBy', 'endedReason') { if ($null -ne $Stored.$k) { $row[$k] = $Stored.$k } }
    if ($Stored.previousVersion) { $row.previousVersion = "$($Stored.previousVersion)" }
    $row
}

function ConvertTo-EpsGuardStrictState {
    <# PURE. The stored row -> @{ Mode Normal | Strict; Strict; Until; Since; StartedBy; EndedEarlyAt; EndedBy; EndedReason; Version;
       EngineChanged; InWindow (the 24 h after the engine change, ended early or not) } #>
    param($Row, [datetime]$NowUtc = [datetime]::UtcNow)
    $p = { param($v) if (-not "$v") { return $null }; if ($v -is [datetime]) { return $(if ($v.Kind -eq 'Local') { $v.ToUniversalTime() } else { [datetime]::SpecifyKind($v, 'Utc') }) }; try { [datetime]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } }
    $until = if ($Row) { & $p $Row.strictUntilUtc }; $since = if ($Row) { & $p $Row.strictSinceUtc }; $ended = if ($Row) { & $p $Row.endedEarlyAt }
    $now = [datetime]::SpecifyKind($NowUtc, 'Utc')
    $inWin = [bool]($until -and $since -and $now -lt $until)
    $strict = $inWin -and -not $ended
    @{ Mode = $(if ($strict) { 'Strict' } else { 'Normal' }); Strict = $strict; InWindow = $inWin; Until = $until; Since = $since; EndedEarlyAt = $ended
       StartedBy = $(if ($Row -and $Row.startedBy) { "$($Row.startedBy)" }); EndedBy = $(if ($Row -and $Row.endedBy) { "$($Row.endedBy)" }); EndedReason = $(if ($Row -and $Row.endedReason) { "$($Row.endedReason)" })
       Version = $(if ($Row) { "$($Row.version)" }); EngineChanged = [bool]($Row -and $Row.engineChanged) }
}

function Get-EpsGuardStrictRow {
    # the stored row (eps.Setting guard.strict, JSON) or $null - never throws
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsStrictSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'; if ("$v".Trim()) { "$v" | ConvertFrom-Json } } catch { $null }
}

function Get-EpsGuardStrictNow {
    # READ ONLY (the web app too): the strict state as stored now
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    ConvertTo-EpsGuardStrictState -Row (Get-EpsGuardStrictRow -ConnectionString $ConnectionString) -NowUtc $NowUtc
}

function Save-EpsGuardStrictRow {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Row, [string]$By = 'engine (guard mode)')
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsStrictSetting; v = ($Row | ConvertTo-Json -Compress -Depth 4); b = $By } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = @b
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Guard', @v, @b);
'@ | Out-Null
}

function Sync-EpsEngineHash {
    <# ENGINE (the tick, the tagging runs, the support link): when the running version is not the stored one, the engine hash is
       computed and the row moved on (Get-EpsEngineHashStep). Cheap when nothing changed (one SELECT). Never throws: a failure
       keeps the stored state. -> the state (ConvertTo-EpsGuardStrictState) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [string]$Root = $script:EpsGuardSolRoot, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Hash)
    $cur = Get-EpsGuardStrictRow -ConnectionString $ConnectionString
    if ($cur -and "$($cur.version)" -eq $Version -and "$($cur.hash)") { return (ConvertTo-EpsGuardStrictState -Row $cur -NowUtc $NowUtc) }
    try {
        if (-not $Hash) { $Hash = Get-EpsEngineHash -Root $Root }
        if (-not $Hash) { return (ConvertTo-EpsGuardStrictState -Row $cur -NowUtc $NowUtc) }
        $next = Get-EpsEngineHashStep -Stored $cur -Version $Version -Hash $Hash -NowUtc $NowUtc
        Save-EpsGuardStrictRow -ConnectionString $ConnectionString -Row $next
        ConvertTo-EpsGuardStrictState -Row ([pscustomobject]$next) -NowUtc $NowUtc
    } catch { ConvertTo-EpsGuardStrictState -Row $cur -NowUtc $NowUtc }
}

function Stop-EpsGuardStrict {
    <# ENGINE (the route POST /api/guards/strict/end, Apply = Engine): a SuperAdmin ends the stricter period early, with a reason.
       The ROLE is stored (the header shows who ended it - a role, never a person's name on the uplink); the person is in the audit.
       -> @{ Status; Text } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Reason, [string]$Role = 'SuperAdmin', [datetime]$NowUtc = [datetime]::UtcNow)
    $cur = Get-EpsGuardStrictRow -ConnectionString $ConnectionString
    $st = ConvertTo-EpsGuardStrictState -Row $cur -NowUtc $NowUtc
    if (-not $st.Strict) { return @{ Status = 409; Text = 'There are no strict-mode warnings to end.' } }
    $row = [ordered]@{}; foreach ($p in $cur.PSObject.Properties) { $row[$p.Name] = $p.Value }
    $row.endedEarlyAt = [datetime]::SpecifyKind($NowUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); $row.endedBy = $Role
    $row.endedReason = $(if ($Reason.Length -gt 300) { $Reason.Substring(0, 300) } else { $Reason })
    Save-EpsGuardStrictRow -ConnectionString $ConnectionString -Row $row -By 'engine (a SuperAdmin ended the stricter guards)'
    @{ Status = 200; Text = "The strict-mode warnings end now (they ran until $($st.Until.ToString('yyyy-MM-dd HH:mm'))Z after release $($st.StartedBy)); no extra warnings any more - the limits never changed." }   # GUARD-STRICT v2
}

function Get-EpsPlanHash {
    <# PURE. GUARD-1.6: the plan a release approves - SHA-256 over every planned change (object, tag type, old -> new value), sorted
       ordinally; a changed plan has another hash and needs a new release. -> 64 hex ('' for no change) #>
    param([object[]]$Changes = @())
    $l = @(foreach ($c in @($Changes | Where-Object { $_ })) { "$(if ($c.ObjectId) { $c.ObjectId } else { $c.ObjectName })|$($c.TagType)|$($c.OldValue)|$($c.NewValue)".ToLowerInvariant() })
    if (-not $l.Count) { return '' }
    $a = [string[]]$l; [Array]::Sort($a, [StringComparer]::Ordinal)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($a -join "`n")))).ToLowerInvariant()
}

function Test-EpsGuardReleaseRequest {
    <# PURE. GUARD-1.6 on the ENGINE side: a release request is honoured only when it asks an Apply, the signer
       is a SuperAdmin NOW and it names a run and a 64-hex plan hash. -> '' (ok) or the refusal text #>
    param($Scope, [string]$Mode, [string]$Role)
    $gr = if ($Scope -is [System.Collections.IDictionary]) { $Scope['GuardRelease'] } else { $Scope.GuardRelease }
    if (-not $gr) { return 'not a guard release' }
    if ($Mode -ne 'Apply') { return 'a guard release is an Apply run' }
    if ($Role -ne 'SuperAdmin') { return "only a SuperAdmin releases a guard (the signer is $(if ($Role) { $Role } else { 'no role' }) now)" }
    $h = if ($gr -is [System.Collections.IDictionary]) { "$($gr['PlanHash'])" } else { "$($gr.PlanHash)" }
    $r = if ($gr -is [System.Collections.IDictionary]) { "$($gr['RunId'])" } else { "$($gr.RunId)" }
    if ($h -notmatch '^[0-9a-f]{64}$' -or $r -notmatch '^[0-9a-fA-F-]{36}$') { return 'the release names no held run and plan' }
    ''
}

function Get-EpsGuardTripRow {
    # -Strict (2.1.110 mail rate limit fail closed): a read or a stored row that cannot be read THROWS instead of $null, so the
    # caller never takes "cannot read when it last mailed" for "never mailed" (which would mail at every trip)
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$GuardId, [switch]$Strict)
    try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = "$($script:EpsGuardTripPrefix)$GuardId" } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'; if ("$v".Trim()) { "$v" | ConvertFrom-Json } } catch { if ($Strict) { throw }; $null }
}

function Get-EpsGuardTripStep {
    <# PURE. GUARD-1.2 pt 1: the trip row after one more trip, and whether a mail goes now: the first trip, or the first after
       24 h (then with "still tripping (N times)"); within 24 h the count only. -> @{ Row; Mail; Repeat } #>
    param($Stored, [Parameter(Mandatory)]$Record, [string]$PlanHash, [string]$RunId, [datetime]$NowUtc = [datetime]::UtcNow)
    $iso = { param($d) [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $p = { param($v) if (-not "$v") { return $null }; if ($v -is [datetime]) { return $(if ($v.Kind -eq 'Local') { $v.ToUniversalTime() } else { [datetime]::SpecifyKind($v, 'Utc') }) }; try { [datetime]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } }
    $mailed = if ($Stored) { & $p $Stored.mailedUtc }
    # trips = the trips since the last mail (this one included); a mail goes at the first trip and again 24 h after the last mail
    $trips = if ($Stored -and "$($Stored.trips)" -match '^\d{1,9}$') { [int]$Stored.trips + 1 } else { 1 }
    $mail = -not $mailed -or ($NowUtc - $mailed).TotalHours -ge 24
    $repeat = [bool]($mail -and $mailed)
    $row = [ordered]@{ guardId = "$($Record.GuardId)"; runId = $RunId; planHash = $PlanHash; trips = $trips
        firstUtc = $(if ($Stored -and $Stored.firstUtc) { "$($Stored.firstUtc)" } else { & $iso $NowUtc }); lastUtc = (& $iso $NowUtc); mailedUtc = $(if ($mailed) { & $iso $mailed })
        record = $Record }
    @{ Row = $row; Mail = [bool]$mail; Repeat = $repeat }
}

function Invoke-EpsGuardTripActions {
    <# ENGINE. GUARD-1.2: one trip of a guard - kept (eps.Setting guard.trip.<id>, for the Guards view, the release and the uplink),
       audited (guard.event.trip; guard.trip before 2.1.145) and mailed (Guard.Mail.Enabled, ON by default - owner decision 72c8f69b 2026-12-08 "B) Both on"; one mail per guard per 24 h, then "still tripping (N
       times)"). Each step failure-safe: never throws, never fails the job. -> @{ Lines } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Record, [string]$PlanHash, [string]$RunId, $Strict, [datetime]$NowUtc = [datetime]::UtcNow, [string]$Version)
    $lines = [System.Collections.Generic.List[string]]::new()
    $gid = "$($Record.GuardId)"
    if ($gid -notmatch '^[a-z0-9][a-z0-9.-]{0,99}$') { $lines.Add("guard trip: the guard id '$gid' is not a guard id - not recorded"); return @{ Lines = @($lines) } }
    $step = $null; $recorded = $false
    try {
        # 2.1.110 mail rate limit FAIL CLOSED: the trip row is the guard mail's limit (one mail per guard per 24 h) - a row that
        # cannot be read stops here (no step = no mail), said below
        $step = Get-EpsGuardTripStep -Stored (Get-EpsGuardTripRow -ConnectionString $ConnectionString -GuardId $gid -Strict) -Record $Record -PlanHash $PlanHash -RunId $RunId -NowUtc $NowUtc
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "$($script:EpsGuardTripPrefix)$gid"; v = ($step.Row | ConvertTo-Json -Compress -Depth 6) } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (guard trip)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Guard', @v, N'engine (guard trip)');
'@ | Out-Null
        $recorded = $true
        $lines.Add("guard trip $gid recorded ($($step.Row.trips) in the last 24 h)")
    } catch { $lines.Add("guard trip $gid could not be recorded: $((("$($_.Exception.Message)") -split "`n")[0])$(if (-not $step) { ' - its mail limit could not be read, so NO mail is sent (fail closed); the Guards view shows the hold' })") }
    try {
        if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'guard.event.trip' -Actor 'engine' -ActorSource 'job' -Target "Guard|$gid" -Outcome 'held' `
                -OutcomeText "$($Record.GuardOutcome): $($Record.ActionText)" -After ([ordered]@{ measured = $Record.Measured; thresholds = $Record.Thresholds; strict = [bool]($Strict -and $Strict.Strict); planHash = $PlanHash }) -RunId $RunId)
        }
    } catch { $lines.Add("guard trip ${gid}: the audit row could not be written") }
    # 2.1.110 fail closed: a trip whose row could not be WRITTEN would mail again at every trip (the limit never moves) - no mail
    if ($step -and $step.Mail -and -not $recorded) { $lines.Add("guard trip ${gid}: NO mail - its mail limit could not be kept (fail closed); the Guards view shows the hold") }
    elseif ($step -and $step.Mail) {
        $on = try { "$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Guard.Mail.Enabled' -Default 'true')" -ne 'false' } catch { $true }   # 2.1.109: ON by default (owner decision 72c8f69b, 2026-12-08 "B) Both on"); was off since 2.1.104
        if (-not $on) { $lines.Add("guard trip ${gid}: no mail (guard mails are switched off)") }
        else {
            $m = Send-EpsGuardTripMail -ConnectionString $ConnectionString -Record $Record -Trips ([int]$step.Row.trips) -Repeat $step.Repeat -Strict $Strict
            $lines.Add("guard trip ${gid}: mail $(if ($m.Sent) { 'sent' } else { "not sent ($($m.Reason))" })")
            if ($m.Sent) {
                try {
                    $step.Row.mailedUtc = [datetime]::SpecifyKind($NowUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); $step.Row.trips = 1
                    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "$($script:EpsGuardTripPrefix)$gid"; v = ($step.Row | ConvertTo-Json -Compress -Depth 6) } -Query "UPDATE eps.Setting SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (guard trip)' WHERE Name = @n" | Out-Null
                } catch { }
            }
        }
    }
    @{ Lines = @($lines) }
}

function Invoke-EpsLastGuardTrip {
    <# 2.1.138 GUARD-1.2 (Invardia's audit): the ONE place that acts on the guard record a tagging run handed over ($script:EpsLastGuardRecord,
       Invoke-EpsTagJob) - recorded, audited and mailed the same way whoever started the run: the schedule, a person, or a directory
       change. The record is taken once. -> the lines for the run's console; nothing held = nothing. Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$RunId, [string]$Version)
    $gr = $script:EpsLastGuardRecord
    if (-not $gr) { return }
    $script:EpsLastGuardRecord = $null
    # 2.1.111 GUARD-STRICT-WARN-1: a trip is always under the limits as set - no "strict" limit on the record any more
    try { @((Invoke-EpsGuardTripActions -ConnectionString $ConnectionString -Record $gr -PlanHash "$($gr.PlanHash)" -RunId $RunId -Strict $null -Version $Version).Lines) }
    catch { "guard trip: not recorded ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

function Send-EpsGuardTripMail {
    <# GUARD-1.2 pt 1: plain words - what was protected + "action needed"; what happened, measured vs the limit, what was held
       (nothing lost), what to do, the link to the Guards view. Only a real hold under the limits AS SET mails (GUARD-STRICT v2
       pt 2/5: Strict never halves a limit and never mails - -Strict is kept for the callers and not read). Never throws. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)]$Record, [int]$Trips = 1, [bool]$Repeat, $Strict)
    try {
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        $what = switch -Regex ("$($Record.GuardId)") { 'usertagging' { 'User tagging' } 'devicetagging' { 'Device tagging' } 'targeting' { 'Targeting groups' } default { 'A change' } }
        $rows = @(foreach ($k in @($Record.Measured.Keys)) { [pscustomobject]@{ Number = "$k"; Value = "$($Record.Measured[$k])" } }) + @(foreach ($k in @($Record.Thresholds.Keys)) { [pscustomobject]@{ Number = "limit: $k"; Value = "$($Record.Thresholds[$k])" } })
        # 2.1.119 review D M1: a partly held tagging run wrote its first-time tags; only the overwrites and clears wait
        $summary = if ($Record.PartlyHeld) { "$what was partly held by a guard: the run would change or clear many more tags than usual, and Entra's dynamic groups follow the tags. Those $($Record.HeldCount) change(s) wait and nothing is lost; tags set where there was none were written." }
                   else { "$what was held by a guard: the run would change much more than usual, so nothing was written and nothing is lost." }
        $summary += "$(if ($Repeat) { " Still tripping ($Trips times since the last mail)." })"
        $html = New-EpsMailBody -Summary $summary -Rows $rows -Columns 'Number', 'Value' `
            -WhatToDo "Open the Guards view, look at what the run would change, then change the rules, or have a SuperAdmin release this one run." -ButtonText 'Open Guards' -ButtonPage 'guards' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId; PortalEnvironmentId = "$($cfg.InvardiaEnvironmentId)" }   # 2.1.122 UPLINK-CAUSES: the portal line
        # 2.1.142 MAIL-2 pts 1 + 2: each recipient's Notifications settings (Runs needing attention; a hold is critical)
        $gm = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What "$what held by a guard" -Severity 'Action needed') -Html $html -Importance 'high' -PrefType 'runs' -Severity 'critical'
        # review 2.1.142 (MAIL-2): every recipient switched this mail off = nobody was told - NOT counted as sent, so the hold stays
        # untold and is mailed again at its next trip (reaching whoever switches it back on); the person's choice is kept (not pinned)
        if ($gm.Skipped) { return @{ Sent = $false; Skipped = $true; Reason = "$($gm.Reason) - the hold is not counted as told" } }
        $gm
    } catch { @{ Sent = $false; Reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-EpsActiveGuards {
    <# READ ONLY (engine and web). GUARD-1.6 / heartbeat ActiveGuards: the guards that hold something NOW -
       * a tagging job whose newest Apply run is Held by the mass-change guard (eps.<job>.mass-change), with its plan hash;
       * Targeting stops not released, one per kind (eps.targeting.<kind>) - a mass wipe holds every removal (critical; 2.1.119).
       -> list of @{ Id; Kind; Job; Outcome; Severity; SinceUtc; Text; Count; RunId; PlanHash; Releasable; Scoped }
       -Strict (2.1.108, the Home facts): a read that fails THROWS instead of leaving its part out, so the caller can say unknown #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Strict)
    $out = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($r in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT j.Job, x.RunId, x.Status, x.StartedAtUtc, x.HeldReason, CASE WHEN x.Scope IS NULL THEN 0 ELSE 1 END AS Scoped, x.Scope AS RunScope
FROM (VALUES (N'UserTagging'), (N'DeviceTagging')) AS j(Job)
CROSS APPLY (SELECT TOP (1) RunId, Status, StartedAtUtc, HeldReason, Scope FROM eps.Run WHERE Job = j.Job AND Mode = N'Apply' AND Status IN (N'Succeeded', N'PartlyFailed', N'Held') ORDER BY StartedAtUtc DESC) AS x
WHERE x.Status = N'Held'
"@)) {
            $gid = "eps.$("$($r.Job)".ToLowerInvariant()).mass-change"
            $tr = Get-EpsGuardTripRow -ConnectionString $ConnectionString -GuardId $gid
            $ph = if ($tr -and "$($tr.runId)" -eq "$($r.RunId)" -and "$($tr.planHash)" -match '^[0-9a-f]{64}$') { "$($tr.planHash)" } else { '' }
            $out.Add(@{ Id = $gid; Kind = 'tagging'; Job = "$($r.Job)"; Outcome = 'held'; Severity = 'warning'; SinceUtc = $r.StartedAtUtc; Text = "$($r.HeldReason)"; Count = 1
                        RunId = "$($r.RunId)"; PlanHash = $ph; Scoped = [bool][int]$r.Scoped; Scope = $(if ($r.RunScope -is [string]) { "$($r.RunScope)" } else { '' }); Releasable = [bool]$ph })   # 2.1.148: a run on some people is let through as it was held - the same people, the same plan
        }
    } catch { if ($Strict) { throw } }
    try {
        foreach ($s in @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Kind, COUNT(*) AS N, MIN(RaisedAtUtc) AS SinceUtc, MAX(Reason) AS Reason FROM eps.TgtStop WHERE ReleasedAtUtc IS NULL AND Status = N'Open' AND (Kind = N'BreakGlass' OR (Scope = N'Group' AND Kind = N'group' AND Reason LIKE N'%leave it empty%')) GROUP BY Kind")) {
            $k = ("$($s.Kind)".ToLowerInvariant() -replace '[^a-z0-9-]', '')
            if (-not $k) { continue }
            # 2.1.148 LIMITS-GONE-1: only the two holds there are; one an earlier version left open is closed by the update and never shown
            $out.Add(@{ Id = "eps.targeting.$k"; Kind = 'targeting'; Job = 'TargetingMembership'; Outcome = 'held'; Severity = 'warning'
                        SinceUtc = $s.SinceUtc; Text = "$($s.Reason)"; Count = [int]$s.N; RunId = ''; PlanHash = ''; Scoped = $false; Releasable = $false })
        }
    } catch { if ($Strict) { throw } }
    @($out)
}

function ConvertTo-EpsUplinkActiveGuards {
    <# PURE. Invardia's ActiveGuards (uplink.ts 086): [{ id, outcome, severity, sinceUtc }], at most 50, unique ids - the list IS
       the state ([] = none active). A guard that does not fit the shape is left out. #>
    param([object[]]$Guards = @())
    $seen = @{}; $out = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @($Guards | Where-Object { $_ })) {
        if ($out.Count -ge 50) { break }
        $id = "$($g.Id)"
        if ($id -notmatch '^[a-z0-9][a-z0-9.-]{0,99}$' -or $seen.ContainsKey($id) -or "$($g.Outcome)" -notin 'halted', 'refused', 'held', 'skipped', 'warning', 'taken' -or "$($g.Severity)" -notin 'critical', 'warning') { continue }
        $seen[$id] = 1
        $it = [ordered]@{ id = $id; outcome = "$($g.Outcome)"; severity = "$($g.Severity)" }
        if ($g.SinceUtc -is [datetime]) { $it.sinceUtc = [datetime]::SpecifyKind($g.SinceUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        $out.Add($it)
    }
    , [object[]]@($out)
}

function ConvertTo-EpsUplinkGuardMode {
    <# PURE. GUARD-STRICT pt 5: { mode Normal | Strict, until, startedBy } while strict; after an early end in the window
       { mode Normal, until, startedBy, endedEarlyAt, endedBy (a role) }; else { mode Normal }. #>
    param($State)
    $iso = { param($d) if ($d -is [datetime]) { [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } }
    if (-not $State) { return [ordered]@{ mode = 'Normal' } }
    $o = [ordered]@{ mode = $(if ($State.Strict) { 'Strict' } else { 'Normal' }) }
    if ($State.InWindow) {
        $o.until = & $iso $State.Until
        if ("$($State.StartedBy)" -match '^[0-9A-Za-z.+-]{1,50}$') { $o.startedBy = "$($State.StartedBy)" }
        if ($State.EndedEarlyAt) { $o.endedEarlyAt = & $iso $State.EndedEarlyAt; if ("$($State.EndedBy)" -match '^[A-Za-z][A-Za-z0-9 ._-]{0,39}$') { $o.endedBy = "$($State.EndedBy)" } }
    }
    $o
}

function ConvertTo-EpsUplinkReleaseMode {
    <# PURE. RELEASE-CONTROL pt 3/4: { version, sinceUtc, untilUtc, everyMinutes } for 24 h after a release that changed engine
       code (the same window as GUARD-STRICT, an early end of the stricter guards does not end it); else $null (not sent). #>
    param($State)
    if (-not $State -or -not $State.InWindow -or -not $State.EngineChanged -or "$($State.StartedBy)" -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return $null }
    $iso = { param($d) [datetime]::SpecifyKind($d, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    [ordered]@{ version = "$($State.StartedBy)"; sinceUtc = (& $iso $State.Since); untilUtc = (& $iso $State.Until); everyMinutes = $script:EpsReleaseModeEveryMinutes }
}

function Get-EpsHeartbeatEveryMinutes {
    <# PURE. RELEASE-CONTROL pt 3: how often the support link reports - every $script:EpsReleaseModeEveryMinutes (15) minutes
       while release mode is on (ConvertTo-EpsUplinkReleaseMode: the 24 h after a release that changed engine code), else
       -NormalMinutes (the hourly heartbeat). Never longer than normal. Read by the engine check (when the link is due) and by
       the link itself (when its heartbeat is due), so the everyMinutes it sends is what it does. #>
    param($State, [int]$NormalMinutes = 60)
    if (ConvertTo-EpsUplinkReleaseMode -State $State) { return [int][math]::Min($NormalMinutes, $script:EpsReleaseModeEveryMinutes) }
    $NormalMinutes
}

function ConvertTo-EpsUplinkWave {
    <# PURE. RELEASE-CONTROL pt 2/4: the wave the ring's signed manifest named { name, version, ring } - sent only while the
       install RUNS that version (a heartbeat that claims a wave it was never served is a mismatch at Invardia); else $null. #>
    param($Stored, [string]$RunningVersion)
    if (-not $Stored) { return $null }
    $n = "$($Stored.name)".Trim(); $v = "$($Stored.version)"; $r = $Stored.ring
    if (-not $n -or $n.Length -gt 60 -or $n -notmatch '^[A-Za-z0-9 ._()-]+$' -or $v -notmatch '^\d+\.\d+\.\d+(\.\d+)?$' -or $v -ne $RunningVersion) { return $null }
    if ($null -eq $r -or "$r" -notmatch '^[0-3]$') { return $null }
    [ordered]@{ name = $n; version = $v; ring = [int]"$r" }
}

function Save-EpsUpdateWave {
    # THE UPDATE JOB: the wave this ring's signed answer named ($null = none) - kept for the heartbeat and the header. Never throws.
    param([Parameter(Mandatory)][string]$ConnectionString, $Wave)
    try {
        $v = if ($Wave -and "$($Wave.name)") { [ordered]@{ name = "$($Wave.name)"; version = "$($Wave.version)"; ring = $Wave.ring } | ConvertTo-Json -Compress } else { 'null' }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsUpdateWaveSetting; v = $v } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');
'@ | Out-Null
    } catch { }
}

function Get-EpsStoredWave {
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsUpdateWaveSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'; if ("$v".Trim() -and "$v".Trim() -ne 'null') { "$v" | ConvertFrom-Json } } catch { $null }
}

function Get-EpsWebRingHeader {
    <# PURE. §12.11e pt 2 (the same text as internal\tools\_EpsReleaseControl.ps1, kept here: shipped code never loads the
       release tooling): "Ring <N> - Pre-release (<wave name>)" while the install runs a wave's version, else '' (no header). #>
    param($Ring, $Wave)
    if ($null -eq $Ring -or "$Ring" -notmatch '^[0-3]$' -or -not $Wave) { return '' }
    $n = "$($Wave.name)".Trim()
    if (-not $n -or "$($Wave.ring)" -notin '', "$Ring") { return '' }
    "Ring $Ring - Pre-release ($n)"
}

function Get-EpsUplinkGuardFacts {
    <# ENGINE (the support link's heartbeat): the guard mode (the engine hash synced first - the link runs at once after an
       update), the guards active now, the wave and the release mode. A part that cannot be read is left out. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version, [datetime]$NowUtc = [datetime]::UtcNow)
    $st = if ("$Version" -match '^\d+\.\d+\.\d+(\.\d+)?$') { Sync-EpsEngineHash -ConnectionString $ConnectionString -Version $Version -NowUtc $NowUtc } else { Get-EpsGuardStrictNow -ConnectionString $ConnectionString -NowUtc $NowUtc }
    $f = [ordered]@{ GuardMode = (ConvertTo-EpsUplinkGuardMode -State $st) }
    $f.ActiveGuards = ConvertTo-EpsUplinkActiveGuards -Guards @(Get-EpsActiveGuards -ConnectionString $ConnectionString)
    $w = ConvertTo-EpsUplinkWave -Stored (Get-EpsStoredWave -ConnectionString $ConnectionString) -RunningVersion "$Version"
    if ($w) { $f.Wave = $w }
    $rm = ConvertTo-EpsUplinkReleaseMode -State $st
    if ($rm) { $f.ReleaseMode = $rm }
    $f
}

function New-EpsUplinkGuardRecord {
    <# PURE. GUARD-1.3: one Kind 'guard' record from a trip row (or a cleared one: -Cleared with -ClearedBy released | passed).
       Only Invardia's fields (Select-EpsUplinkRecord); free text redacted. -> the record or $null #>
    param([Parameter(Mandatory)][string]$GuardId, $Trip, $Active, [switch]$Cleared, [string]$ClearedBy = 'passed', [string]$Version, [string]$TenantId, [string]$WebUrl = $env:EPS_WEB_URL, [datetime]$NowUtc = [datetime]::UtcNow, $Strict)
    if ($GuardId -notmatch '^[a-z0-9][a-z0-9.-]{0,99}$') { return $null }
    $o = New-EpsUplinkEnvelope -Kind 'guard' -Version $Version -TenantId $TenantId -NowUtc $NowUtc
    $o.GuardId = $GuardId
    if ($Cleared) {
        $o.GuardOutcome = 'cleared'; $o.ClearedBy = $(if ($ClearedBy -in 'released', 'undone', 'passed') { $ClearedBy } else { 'passed' }); $o.ClearedUtc = ConvertTo-EpsUplinkIso $NowUtc
        return (Select-EpsUplinkRecord $o)
    }
    $rec = if ($Trip -and $Trip.record) { $Trip.record } else { $null }
    $o.GuardOutcome = $(if ($Active -and "$($Active.Outcome)") { "$($Active.Outcome)" } elseif ($rec) { "$($rec.GuardOutcome)" } else { 'held' })
    if ($o.GuardOutcome -notin 'halted', 'refused', 'held', 'skipped', 'warning', 'taken') { return $null }
    $o.Severity = $(if ($Active -and "$($Active.Severity)") { "$($Active.Severity)" } elseif ($o.GuardOutcome -in 'halted', 'refused') { 'critical' } else { 'warning' })
    $o.Area = $(if ($Active -and $Active.Kind -eq 'targeting') { 'targeting' } else { 'tagging' })
    $o.Job = $(if ($rec -and "$($rec.Job)" -match '^[a-z0-9][a-z0-9.-]{0,59}$') { "$($rec.Job)" } elseif ($Active) { Get-EpsUplinkJobId "$($Active.Job)" } else { 'eps-engine' })
    $num = { param($h) $x = [ordered]@{}; if ($h) { foreach ($p in @(if ($h -is [System.Collections.IDictionary]) { $h.GetEnumerator() } else { $h.PSObject.Properties })) { if ($x.Count -ge 10) { break }; $k = "$($p.Name)"; if (-not $k) { $k = "$($p.Key)" }; $v = $p.Value; $d = 0.0; if ($k -cmatch '^[a-z][A-Za-z0-9]{0,30}$' -and [double]::TryParse("$v", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { $x[$k] = $d } } }; $x }
    if ($rec) { $m = & $num $rec.Measured; if ($m.Count) { $o.Measured = $m }; $t = & $num $rec.Thresholds; if ($t.Count) { $o.Thresholds = $t } }
    if ($rec -and $null -ne $rec.HeldCount -and "$($rec.HeldCount)" -match '^\d{1,9}$') { $o.HeldCount = [int]$rec.HeldCount }
    $o.TripCount = [int]$(if ($Trip -and "$($Trip.trips)" -match '^\d{1,9}$') { $Trip.trips } elseif ($Active -and $Active.Count) { $Active.Count } else { 1 })
    $fs = if ($Trip -and $Trip.firstUtc) { ConvertTo-EpsUplinkIso $Trip.firstUtc } elseif ($Active) { ConvertTo-EpsUplinkIso $Active.SinceUtc }; if ($fs) { $o.FirstSeenUtc = $fs }
    $at = ConvertTo-EpsUplinkRedacted -Text $(if ($rec) { "$($rec.ActionText)" } elseif ($Active) { "$($Active.Text)" }) -Max 500; if ($at) { $o.ActionText = $at }
    if ("$WebUrl" -match '^https://[A-Za-z0-9.-]+(:\d+)?/?$') { $o.Link = "$("$WebUrl".TrimEnd('/'))/#guards" }
    if ($Strict -and $Strict.Strict) { $o.Strict = $true }
    Select-EpsUplinkRecord $o
}

function Get-EpsUplinkGuardRecords {
    <# ENGINE (the support link, only with Uplink.Guard.Enabled): the guard records due this cycle - an active guard not sent in
       the last 24 h, and a 'cleared' record for a guard sent before that is no longer active. -> list of
       @{ Id; Record; StateName; StateValue } ($null StateValue = remove the state row after a 2xx) #>
    param([Parameter(Mandatory)][string]$ConnectionString, [System.Collections.IDictionary]$State = @{}, [string]$Version, [string]$TenantId, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [System.Collections.Generic.List[object]]::new()
    $st = Get-EpsGuardStrictNow -ConnectionString $ConnectionString -NowUtc $NowUtc
    $active = @(Get-EpsActiveGuards -ConnectionString $ConnectionString)
    $ids = @($active | ForEach-Object { "$($_.Id)" })
    foreach ($g in $active) {
        $name = "guard:$($g.Id)"
        $last = if ($State[$name]) { try { ConvertFrom-EpsUplinkTime "$(("$($State[$name])" | ConvertFrom-Json).sentUtc)" } catch { $null } }
        if ($last -and ($NowUtc - $last).TotalHours -lt 24) { continue }
        $rec = New-EpsUplinkGuardRecord -GuardId "$($g.Id)" -Trip (Get-EpsGuardTripRow -ConnectionString $ConnectionString -GuardId "$($g.Id)") -Active $g -Version $Version -TenantId $TenantId -NowUtc $NowUtc -Strict $st
        if ($rec) { $out.Add(@{ Id = "$($g.Id)"; Record = $rec; StateName = $name; StateValue = (@{ sentUtc = (ConvertTo-EpsUplinkIso $NowUtc) } | ConvertTo-Json -Compress) }) }
    }
    foreach ($name in @($State.Keys | Where-Object { "$_" -like 'guard:*' })) {
        $id = "$name".Substring(6)
        if ($ids -contains $id) { continue }
        $rel = try { [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ a = "Guard|$id" } -Query "SELECT COUNT(*) FROM eps.AuditEvent WHERE Action IN (N'guard.release.approve', N'guard.release') AND Target = @a AND TsUtc > DATEADD(DAY, -2, SYSUTCDATETIME())") } catch { 0 }
        $rec = New-EpsUplinkGuardRecord -GuardId $id -Cleared -ClearedBy $(if ($rel) { 'released' } else { 'passed' }) -Version $Version -TenantId $TenantId -NowUtc $NowUtc
        if ($rec) { $out.Add(@{ Id = $id; Record = $rec; StateName = $name; StateValue = $null }) }
    }
    @($out)
}

# ---- BLOCKERS-VS-ANOMALIES: anomaly detection (never blocks) ---------------------------------------------------------------
$script:EpsAnomalyJobs = @('UserTagging', 'DeviceTagging', 'IdentityReport', 'NamedLocations', 'TargetingMembership')
# 2.1.114 (owner: "I dont see why these numbers are a warning ?????"): only the numbers that MEAN bad data are
# judged. Objects = what EPS read from the directory (a big drop or jump = an incomplete read or a changed scope); Failed = writes
# that did not land (judged only when they RISE - fewer failures is good news). Planned / Applied are the work a run did: they
# follow rule and tag changes (a usual 0, then 267 after a change is normal), are never bad data on their own, and a dangerous
# volume is already held by the mass-change / Targeting guards (BLOCK + APPROVE). So they are never a data quality warning.
$script:EpsAnomalyKeys = @('Objects', 'Failed')
$script:EpsAnomalyRiseOnly = @('Failed')

function Get-EpsMedian { param([double[]]$Values) $a = @($Values | Sort-Object); if (-not $a.Count) { return $null }; $m = [int][math]::Floor($a.Count / 2); if ($a.Count % 2) { [double]$a[$m] } else { ([double]$a[$m - 1] + [double]$a[$m]) / 2 } }

function Get-EpsAnomalyWhy {
    <# PURE. 2.1.114: the plain words the Data quality alert mail and the Guards view show for ONE number: why it is a warning
       and what to do. -> @{ Why; WhatToDo } #>
    param([Parameter(Mandatory)][string]$Key, [double]$Value, [double]$Median)
    $n = [math]::Round($Value); $m = [math]::Round($Median)
    switch ($Key) {
        'Objects' {
            if ($Value -lt $Median) { @{ Why = "EPS read $n objects from the directory; the last 3 runs read about $m. A drop this big usually means the read was incomplete (a Graph or Active Directory error, a lost right) or a scope or filter was narrowed - the run then works on too few objects."
                                         WhatToDo = 'Open the run and check its errors and the rights; if a scope or filter was changed on purpose, nothing to do - the next runs set the new normal.' } }
            else { @{ Why = "EPS read $n objects from the directory; the last 3 runs read about $m. A jump this big usually means a scope or filter was widened, or many objects were added at once - the run then works on objects it did not touch before."
                      WhatToDo = 'Check that the new objects are meant to be in scope; if the change was on purpose, nothing to do - the next runs set the new normal.' } }
        }
        'Failed' { @{ Why = "$n writes failed in the newest run; the last 3 runs had about $m. Failed writes mean tags or group members are not what the rules say."
                      WhatToDo = 'Open the run, read the failed items and their error, fix the cause (often a right or a deleted object) and run the job again.' } }
        default { @{ Why = "$Key is $n; the last 3 runs had about $m."; WhatToDo = 'Open the run and check it.' } }
    }
}

function Get-EpsRunAnomalies {
    <# PURE. §12.21: per job, the NEWEST finished full run's key numbers against the median of the 3 runs before it. Off = the
       difference is over -Percent of the median AND over -Minimum (small numbers never alarm). A job with fewer than 4 runs
       is not judged. 2.1.114: only Objects (both ways) and Failed (a rise only) are judged - Planned / Applied
       are a run's work, not bad data. -Rows: eps.Run rows (Job, RunId, StartedAtUtc, Objects, Planned, Applied, Failed),
       newest first per job. -> list of @{ Job; RunId; StartedAtUtc; Key; Value; Median; DeltaPercent; Low; High; Why; WhatToDo } #>
    param([object[]]$Rows = @(), [double]$Percent = 50, [double]$Minimum = 20)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @($Rows | Where-Object { $_ } | Group-Object Job)) {
        $runs = @($g.Group | Sort-Object { [datetime]$_.StartedAtUtc } -Descending | Select-Object -First 4)
        if ($runs.Count -lt 4) { continue }
        $now = $runs[0]; $prev = @($runs[1..3])
        foreach ($k in $script:EpsAnomalyKeys) {
            if ($null -eq $now.$k -or $now.$k -is [DBNull]) { continue }
            $vals = @($prev | Where-Object { $null -ne $_.$k -and $_.$k -isnot [DBNull] } | ForEach-Object { [double]$_.$k })
            if ($vals.Count -lt 3) { continue }
            $med = Get-EpsMedian -Values $vals; $v = [double]$now.$k
            $band = [math]::Max($Minimum, [math]::Abs($med) * $Percent / 100)
            if ([math]::Abs($v - $med) -le $band) { continue }
            if ($script:EpsAnomalyRiseOnly -contains $k -and $v -le $med) { continue }   # 2.1.114: fewer failures is never a warning
            $why = Get-EpsAnomalyWhy -Key $k -Value $v -Median $med
            $out.Add([ordered]@{ Job = "$($g.Name)"; RunId = "$($now.RunId)"; StartedAtUtc = $now.StartedAtUtc; Key = $k; Value = $v; Median = $med
                DeltaPercent = $(if ($med) { [math]::Round(100 * ($v - $med) / [math]::Abs($med)) } else { $null }); Low = [math]::Max(0, $med - $band); High = $med + $band
                Why = $why.Why; WhatToDo = $why.WhatToDo })
        }
    }
    @($out)
}

function Get-EpsAnomalyReport {
    <# READ ONLY (engine and web). The anomalies of the newest runs (Get-EpsRunAnomalies) and, for each job that has one, the
       likely cause: the settings / rule changes made between the run before and the newest run (eps.ConfigChange - who changed
       what, when; at most 5). GUARD-STRICT v2 pt 2: also the strict-mode anomalies of the last -StrictHours (the runs whose
       eps.Run.StrictNote says what reached half of a limit after an engine release, with what to check) - the Data quality part
       of the Guards view and the daily Data quality alert mail show them; never a hold, never a mail of their own.
       -> @{ Anomalies; Causes (job -> rows); Percent; Minimum; StrictAnomalies (RunId, Job, StartedAtUtc, Line, Check) } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [int]$StrictHours = 48)
    $pct = 50.0; $min = 20.0
    try { $pct = [double](Get-EpsSetting -ConnectionString $ConnectionString -Name 'Anomaly.Percent' -Default '50'); $min = [double](Get-EpsSetting -ConnectionString $ConnectionString -Name 'Anomaly.Minimum' -Default '20') } catch { }
    $rows = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Query @"
SELECT Job, RunId, StartedAtUtc, Objects, Planned, Applied, Failed FROM (
  SELECT Job, RunId, StartedAtUtc, Objects, Planned, Applied, Failed, ROW_NUMBER() OVER (PARTITION BY Job ORDER BY StartedAtUtc DESC) AS rn
  FROM eps.Run WHERE Job IN (N'UserTagging', N'DeviceTagging', N'IdentityReport', N'NamedLocations', N'TargetingMembership') AND Scope IS NULL AND Status IN (N'Succeeded', N'PartlyFailed') AND EndedAtUtc IS NOT NULL
) x WHERE rn <= 4
"@ } catch { @() })
    $an = @(Get-EpsRunAnomalies -Rows $rows -Percent $pct -Minimum $min)
    $causes = @{}
    foreach ($j in @($an | ForEach-Object { $_.Job } | Select-Object -Unique)) {
        $r = @($rows | Where-Object { "$($_.Job)" -eq $j } | Sort-Object { [datetime]$_.StartedAtUtc } -Descending)
        if ($r.Count -lt 2) { continue }
        $causes[$j] = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ a = [datetime]$r[1].StartedAtUtc; b = [datetime]$r[0].StartedAtUtc } -Query "SELECT TOP (5) AtUtc, Actor, Entity, EntityKey, Action FROM eps.ConfigChange WHERE AtUtc > @a AND AtUtc <= @b ORDER BY AtUtc DESC" } catch { @() })
    }
    $strict = @(foreach ($r in @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ h = [int](0 - [math]::Abs($StrictHours)) } -Query "SELECT TOP (50) RunId, Job, StartedAtUtc, StrictNote FROM eps.Run WHERE StrictNote IS NOT NULL AND StartedAtUtc > DATEADD(hour, @h, SYSUTCDATETIME()) ORDER BY StartedAtUtc DESC" } catch { @() })) {
        if (-not $r -or -not "$($r.StrictNote)".Trim()) { continue }
        $p = ConvertFrom-EpsStrictNote -Note "$($r.StrictNote)"
        [ordered]@{ RunId = "$($r.RunId)"; Job = "$($r.Job)"; StartedAtUtc = $r.StartedAtUtc; Line = $p.Line; Check = $p.Check }
    })
    # 2.1.119 BLOCKERS-VS-ANOMALIES v2: the tagging runs of the same window that went on over a mass-change limit (their warning
    # line is in eps.Run.SummaryJson.GuardWarning, Get-EpsTagMassChangeWarning)
    $gw = @(foreach ($r in @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ h = [int](0 - [math]::Abs($StrictHours)) } -Query @"
SELECT TOP (50) RunId, Job, StartedAtUtc, GuardWarning FROM (
  SELECT RunId, Job, StartedAtUtc, CASE WHEN ISJSON(SummaryJson) = 1 THEN JSON_VALUE(SummaryJson, '$.GuardWarning') END AS GuardWarning
  FROM eps.Run WHERE Job IN (N'UserTagging', N'DeviceTagging', N'TargetingMembership') AND Mode = N'Apply' AND StartedAtUtc > DATEADD(hour, @h, SYSUTCDATETIME())
) x WHERE x.GuardWarning IS NOT NULL ORDER BY StartedAtUtc DESC
"@ } catch { @() })) {
        if (-not $r -or -not "$($r.GuardWarning)".Trim()) { continue }
        $p = ConvertFrom-EpsStrictNote -Note "$($r.GuardWarning)"
        [ordered]@{ RunId = "$($r.RunId)"; Job = "$($r.Job)"; StartedAtUtc = $r.StartedAtUtc; Line = $p.Line; Check = $p.Check }
    })
    @{ Anomalies = $an; Causes = $causes; Percent = $pct; Minimum = $min; StrictAnomalies = $strict; GuardWarnings = $gw }
}

function Send-EpsDataQualityMail {
    <# ENGINE (the first engine check of each hour; at most ONE mail a day): §12.21 "Data quality alert" - only when something is
       off: the headline, the delta against the expected range, the most significant changes (the likely cause), the details.
       Anomaly.Mail.Enabled (ON by default - owner decision 72c8f69b, 2026-12-08). Never throws. -> @{ Sent; Lines } #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        if ("$(Get-EpsSetting -ConnectionString $ConnectionString -Name 'Anomaly.Mail.Enabled' -Default 'true')" -eq 'false') { return @{ Sent = $false; Lines = @() } }   # 2.1.109: ON by default (owner decision 72c8f69b "B) Both on")
        $day = $NowUtc.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $last = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsAnomalyMailMark } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
        if ("$last" -eq $day) { return @{ Sent = $false; Lines = @() } }
        # GUARD-STRICT v2 pt 2: the strict-mode anomalies of the last day ride on this ONE daily mail - never a mail of their own
        $rep = Get-EpsAnomalyReport -ConnectionString $ConnectionString -StrictHours 24
        # 2.1.160: a run is named ONCE - a job that stands still keeps its newest run, and the same numbers came every day
        $told = @(try { "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsAnomalyMailRuns } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')" -split ',' | Where-Object { $_ } } catch { @() })
        $rep.Anomalies = @($rep.Anomalies | Where-Object { $_ -and $told -notcontains "$($_.RunId)" })
        $sa = @($rep.StrictAnomalies | Where-Object { $_ -and $told -notcontains "$($_.RunId)" })
        $gw = @($rep.GuardWarnings | Where-Object { $_ -and $told -notcontains "$($_.RunId)" })   # 2.1.119: the tagging mass-change warnings of the last day ride on this mail too
        if (-not @($rep.Anomalies).Count -and -not $sa.Count -and -not $gw.Count) { return @{ Sent = $false; Lines = @() } }
        $cfg = Get-EpsMailConfig -ConnectionString $ConnectionString
        $rows = @(foreach ($a in $rep.Anomalies) { [pscustomobject]@{ Job = "$($a.Job)"; Number = "$($a.Key)"; Now = "$($a.Value)"; Expected = "$([math]::Round($a.Low)) - $([math]::Round($a.High))"; Change = $(if ($null -ne $a.DeltaPercent) { "$($a.DeltaPercent) %" } else { 'new' }); Why = "$($a.Why)"; 'What to do' = "$($a.WhatToDo)" } })   # 2.1.114: WHY each number is a warning + what to do
        $rows += @(foreach ($a in $sa) { [pscustomobject]@{ Job = "$($a.Job)"; Number = 'After a release (strict mode)'; Now = ''; Expected = ''; Change = ''; Why = "$($a.Line)"; 'What to do' = "Check $($a.Check)" } })
        $rows += @(foreach ($a in $gw) { [pscustomobject]@{ Job = "$($a.Job)"; Number = 'Mass change (the run went on)'; Now = ''; Expected = ''; Change = ''; Why = "$($a.Line)"; 'What to do' = "Check $($a.Check)" } })
        $cause = @(foreach ($j in @($rep.Causes.Keys | Where-Object { $_ -in @($rep.Anomalies | ForEach-Object { "$($_.Job)" }) })) { foreach ($c in @($rep.Causes[$j])) { "$j`: $($c.Entity) $($c.EntityKey) ($($c.Action)) by $($c.Actor) at $(([datetime]$c.AtUtc).ToString('yyyy-MM-dd HH:mm'))Z" } }) | Select-Object -First 5
        # 2.1.160: "nothing was held" only when it is so: the runs of these jobs that a guard holds now are counted
        $jn = @(@($rep.Anomalies) + $sa + $gw | ForEach-Object { "$($_.Job)" } | Where-Object { $_ -match '^[A-Za-z]+$' } | Select-Object -Unique)
        $heldN = try { $hv = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Query "SELECT COUNT(*) FROM eps.Run WHERE Status = N'Held' AND StartedAtUtc > DATEADD(DAY, -1, SYSUTCDATETIME()) AND Job IN ($(@($jn | ForEach-Object { "N'$_'" }) -join ', '))"; if ($null -eq $hv -or $hv -is [DBNull]) { 0 } else { [int]$hv } } catch { -1 }
        $heldT = if ($heldN -gt 0) { "This mail is a check and held nothing itself, but a safety limit holds $heldN run(s) of these jobs from the last day: see the Guards page." } elseif ($heldN -lt 0) { 'This mail is a check, not a guard: it held nothing itself.' } else { 'Nothing was held - this is a check, not a guard.' }
        $sum = "$(if (@($rep.Anomalies).Count) { "$(@($rep.Anomalies).Count) number(s) of the newest runs are outside the range of the last 3 runs. " })$(if ($sa.Count) { "$($sa.Count) run(s) reached half of a limit after a release that changed engine code (strict mode: extra warnings only, limits unchanged). " })$(if ($gw.Count) { "$($gw.Count) run(s) changed much more than usual and went on. " })$heldT$(if ($cause.Count) { ' Most significant changes before the run: ' + ($cause -join '; ') + '.' } elseif (@($rep.Anomalies).Count) { ' No setting or rule was changed between the runs.' })"
        $html = New-EpsMailBody -Summary $sum -Rows $rows -Columns 'Job', 'Number', 'Now', 'Expected', 'Change', 'Why', 'What to do' -WhatToDo 'Each row says why the number points to bad data and what to do. Open the Guards view to see the run and the changes named.' -ButtonText 'Open Guards' -ButtonPage 'guards' `
            -Footer @{ Environment = $cfg.Environment; TenantName = $cfg.TenantName; TenantId = $cfg.TenantId }
        $m = Send-EpsMail -Config $cfg -Subject (New-EpsMailSubject -Environment $cfg.Environment -What 'Data quality alert' -Severity 'Warning') -Html $html -PrefType 'runs' -Severity 'warning'   # 2.1.142 MAIL-2
        $mailed = [bool]$m.Sent -and -not $m.Skipped   # 2.1.145: held by the alert level or switched off by everyone = not mailed, no mark of the day
        if ($mailed) {
            $named = @(@(@($rep.Anomalies) + $sa + $gw | ForEach-Object { "$($_.RunId)" } | Where-Object { $_ }) + $told | Select-Object -Unique -First 100)
            foreach ($mk in @(@{ n = $script:EpsAnomalyMailMark; v = $day }, @{ n = $script:EpsAnomalyMailRuns; v = ($named -join ',') })) { Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters $mk -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (data quality)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Guard', @v, N'engine (data quality)');
'@ | Out-Null }
        }
        $lines.Add("data quality alert: $(@($rep.Anomalies).Count) number(s) off, $($sa.Count) strict-mode warning(s), $($gw.Count) mass-change warning(s) - mail $(if ($mailed) { 'sent' } else { "not sent ($($m.Reason))" })")
        @{ Sent = $mailed; Lines = @($lines) }
    } catch { @{ Sent = $false; Lines = @("data quality alert: $((("$($_.Exception.Message)") -split "`n")[0])") } }
}

# ---- RELEASE-CONTROL pt 3: Testing / Stable per component (2.1.119; install side only - no heartbeat or uplink field) -----------
# Framework 12.11e pt 3: "The components the release touched become Testing; a component is Stable after 3 good daily runs with
# no code change. Each product names its components in its own docs (the manifest carries changedScopes[])." EPS's components
# are the ids of internal\tools\_EpsReleaseControl.ps1 $script:EpsComponents (the release tooling sends them as changedScopes;
# shipped code never loads the tooling, so the ids are kept here too - tests\Test-EpsGuard.ps1 proves both lists match). The
# update job keeps the applied release's changed components (Invardia 2026-12-11: not in the signed manifest - the verified
# package's changed-components.json, Read-EpsChangedComponents in EPS-UpdateApply.ps1; Save-EpsAppliedUpdate ->
# Save-EpsComponentRelease); a missing or unreadable file = every component changed; an image-only update changes none. A component is Stable once the job(s) that run its
# code had 3 good days in a row (a day with a succeeded run and no failed or partly failed run; a bad day starts the count again -
# 2.1.119 review D L5) after the day it became Testing; a component no package record has named yet is Unknown. A part with no job of
# its own (the web app, the database, setup, the Pro features) counts the engine check, which runs every few minutes.
$script:EpsComponentSetting = 'release.components'   # eps.Setting row (update job): { version; components: { <id>: { since; sinceUtc } } }
$script:EpsComponentStableDays = 3
$script:EpsComponentWindowDays = 60                  # the good days are counted in at most the last 60 days
$script:EpsComponentJobs = [ordered]@{
    'sql-schema'               = @('Tick')
    'pro.web'                  = @('Tick')
    'pro.engine'               = @('Tick')
    'pro.licence-optimization' = @('Tick')
    'pro.mcp'                  = @('Tick')
    'pro.passkey'              = @('Tick')
    'pro.policy-as-code'       = @('Tick')
    'pro.stale-identities'     = @('Tick')
    'worker'                   = @('UserTagging')
    'setup'                    = @('Update')
    'web'                      = @('Tick')
    'engine.updater'           = @('Update')
    'engine.uplink'            = @('Uplink')
    'engine.licence'           = @('Update', 'Uplink')
    'engine.ca'                = @('Backup', 'CaOptions', 'CAPolicyAnalyzer')
    'engine.tagging'           = @('UserTagging', 'DeviceTagging')
    'engine.identity-report'   = @('IdentityReport')
    'engine.tamper'            = @('TamperMonitor')
    'engine.scheduler'         = @('Tick')
    'engine'                   = @('Tick', 'TargetingMembership')
}
# the plain names the Guards view shows (docs\public\docs\jobs-and-runs.md names the same parts)
$script:EpsComponentNames = @{
    'sql-schema' = 'Database'; 'pro.web' = 'Pro web pages'; 'pro.engine' = 'Pro features (common part)'; 'pro.licence-optimization' = 'Pro: license optimization'
    'pro.mcp' = 'Pro: MCP server'; 'pro.passkey' = 'Pro: passkeys'; 'pro.policy-as-code' = 'Pro: policy as code'; 'pro.stale-identities' = 'Pro: stale identities'
    'worker' = 'Hybrid worker'; 'setup' = 'Install and setup'; 'web' = 'Web app'; 'engine.updater' = 'Update'; 'engine.uplink' = 'Invardia support link'
    'engine.licence' = 'License'; 'engine.ca' = 'Conditional Access'; 'engine.tagging' = 'User and device tagging'; 'engine.identity-report' = 'Identity report'
    'engine.tamper' = 'Tamper monitor'; 'engine.scheduler' = 'Engine check and schedules'; 'engine' = 'Engine (everything else, Targeting included)'
}

function Get-EpsComponentReleaseStep {
    <# PURE. The stored row (or $null) + one applied update -> the row to store. -ChangedScopes: $null or ['*'] = every component
       changed; a list = those components (an id EPS does not know = every component, fail safe); -ImageOnly = an image-only update:
       no EPS code changed, the row is kept as it is (only the version moves on). Each changed component becomes Testing since
       -Version at -NowUtc; the others keep what they had. #>
    param($Stored, [Parameter(Mandatory)][string]$Version, [AllowNull()][object]$ChangedScopes, [switch]$ImageOnly, [datetime]$NowUtc = [datetime]::UtcNow)
    $iso = [datetime]::SpecifyKind($NowUtc, 'Utc').ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
    $comp = [ordered]@{}
    if ($Stored -and $Stored.components) {
        foreach ($p in @(if ($Stored.components -is [System.Collections.IDictionary]) { $Stored.components.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Name = "$($_.Key)"; Value = $_.Value } } } else { $Stored.components.PSObject.Properties })) {
            if ($script:EpsComponentJobs.Contains("$($p.Name)") -and $p.Value) { $su = $p.Value.sinceUtc; if ($su -is [datetime]) { $su = $(if ($su.Kind -eq 'Local') { $su.ToUniversalTime() } else { [datetime]::SpecifyKind($su, 'Utc') }).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }; $comp["$($p.Name)"] = [ordered]@{ since = "$($p.Value.since)"; sinceUtc = "$su" } }   # (ConvertFrom-Json reads an ISO time as a DateTime: kept as ISO text)
        }
    }
    $row = [ordered]@{ version = $Version; atUtc = $iso; components = $comp; recordedSince = $(if ($Stored -and "$($Stored.recordedSince)") { "$($Stored.recordedSince)" } else { $Version }) }
    # an image-only update, or the same version applied again (a re-run of the update), changes no component
    if ($ImageOnly -or ($Stored -and "$($Stored.version)" -eq $Version)) { return $row }
    $all = @($script:EpsComponentJobs.Keys)
    $list = @(if ($null -eq $ChangedScopes) { $all } else { @($ChangedScopes | ForEach-Object { "$_" }) })
    if ($list -contains '*' -or @($list | Where-Object { $all -notcontains $_ }).Count) { $list = $all }
    foreach ($id in $list) { $comp[$id] = [ordered]@{ since = $Version; sinceUtc = $iso } }
    $row
}

function Get-EpsComponentStatesFrom {
    <# PURE. The stored row + the good / failed runs per job and day (-Days: Job, D (the UTC date), Good, Bad) -> one entry per
       component: @{ Id; Name; State Testing | Stable | Unknown; Since (version); SinceUtc; GoodDays; Need; Jobs }. No row at
       all, or a component no package record has named yet = Unknown (2.1.119 review D L5: never seen is not Stable). A good
       day = a UTC date AFTER the date it became Testing on which its jobs had a succeeded run and no failed or partly failed
       run; a bad day starts the count again (consecutive good days, like PIM). #>
    param($Row, [object[]]$Days = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $p = { param($v) if (-not "$v") { return $null }; if ($v -is [datetime]) { return $(if ($v.Kind -eq 'Local') { $v.ToUniversalTime() } else { [datetime]::SpecifyKind($v, 'Utc') }) }; try { [datetime]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } }
    $comp = $null; if ($Row -and $Row.components) { $comp = $Row.components }
    $get = { param($id) if ($null -eq $comp) { return $null }; if ($comp -is [System.Collections.IDictionary]) { $comp[$id] } elseif ($comp.PSObject.Properties[$id]) { $comp.$id } else { $null } }
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($id in @($script:EpsComponentJobs.Keys)) {
        $jobs = @($script:EpsComponentJobs[$id])
        $e = [ordered]@{ Id = $id; Name = "$($script:EpsComponentNames[$id])"; State = 'Unknown'; Since = ''; SinceUtc = $null; GoodDays = 0; Need = $script:EpsComponentStableDays; Jobs = $jobs }
        if (-not $Row) { $out.Add($e); continue }
        $c = & $get $id
        $since = if ($c) { & $p $c.sinceUtc } else { $null }
        # 2.1.119 review D L5: a component no package record has named yet is Unknown (never seen), not Stable
        if (-not $c -or -not $since) { $out.Add($e); continue }
        $e.Since = "$($c.since)"; $e.SinceUtc = $since
        $day0 = $since.Date
        $byDay = @{}
        foreach ($d in @($Days | Where-Object { $_ -and $jobs -contains "$($_.Job)" })) {
            $dt = & $p $d.D; if (-not $dt -or $dt.Date -le $day0 -or $dt.Date -gt $NowUtc.Date) { continue }
            $k = $dt.Date.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
            if (-not $byDay.ContainsKey($k)) { $byDay[$k] = @{ Good = 0; Bad = 0 } }
            $byDay[$k].Good += [int]$d.Good; $byDay[$k].Bad += [int]$d.Bad
        }
        # 2.1.119 review D L5 (consecutive, like PIM's ScopeStability): day by day from the oldest - a bad day (a failed or partly
        # failed run) starts the count again at 0, a good day adds one, a day without a run changes nothing; 3 = Stable, and it stays so
        $n = 0; $stable = $false
        foreach ($k in @($byDay.Keys | Sort-Object)) {
            $x = $byDay[$k]
            if ($x.Bad -gt 0) { $n = 0 } elseif ($x.Good -gt 0) { $n++ }
            if ($n -ge $script:EpsComponentStableDays) { $stable = $true; break }
        }
        $e.GoodDays = $n
        $e.State = if ($stable) { 'Stable' } else { 'Testing' }
        $out.Add($e)
    }
    @($out)
}

function Get-EpsComponentRow {
    # the stored row (eps.Setting release.components, JSON) or $null - never throws
    param([Parameter(Mandatory)][string]$ConnectionString)
    try { $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsComponentSetting } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'; if ("$v".Trim()) { "$v" | ConvertFrom-Json } } catch { $null }
}

function Save-EpsComponentRelease {
    <# THE UPDATE JOB (Save-EpsAppliedUpdate, after an update read back healthy): the applied manifest's changedScopes onto the
       component row (Get-EpsComponentReleaseStep). Never throws: a failure is logged and the row stays as it was. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Version, [AllowNull()][object]$ChangedScopes, [switch]$ImageOnly, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Log = { param($l, $m) })
    try {
        $row = Get-EpsComponentReleaseStep -Stored (Get-EpsComponentRow -ConnectionString $ConnectionString) -Version $Version -ChangedScopes $ChangedScopes -ImageOnly:$ImageOnly -NowUtc $NowUtc
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsComponentSetting; v = ($row | ConvertTo-Json -Compress -Depth 5) } -Query @'
MERGE eps.Setting AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME(), UpdatedBy = N'engine (update job)'
WHEN NOT MATCHED THEN INSERT (Name, Feature, Value, UpdatedBy) VALUES (@n, 'Update', @v, N'engine (update job)');
'@ | Out-Null
        $n = if ($ImageOnly) { 0 } else { @($row.components.Values | Where-Object { "$($_.since)" -eq $Version }).Count }
        & $Log 'Info' "components: $(if ($ImageOnly) { 'an image-only update - no part changed' } elseif ($null -eq $ChangedScopes) { "the release names no changed parts - every part ($n) is Testing since $Version" } else { "$n part(s) Testing since $Version" })"
        $true
    } catch { & $Log 'Warning' "components: not recorded ($((("$($_.Exception.Message)") -split "`n")[0])) - the Guards view keeps the last state"; $false }
}

function Get-EpsComponentStates {
    # READ ONLY (engine and web): Testing / Stable per component now - the stored row + the runs of the components' jobs per day
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow)
    $row = Get-EpsComponentRow -ConnectionString $ConnectionString
    $days = @()
    if ($row) {
        $jobs = @($script:EpsComponentJobs.Values | ForEach-Object { $_ } | Select-Object -Unique)
        $from = $NowUtc.Date.AddDays(-$script:EpsComponentWindowDays)
        $days = @(try { Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $from } -Query @"
SELECT Job, CAST(StartedAtUtc AS date) AS D, SUM(CASE WHEN Status = N'Succeeded' THEN 1 ELSE 0 END) AS Good, SUM(CASE WHEN Status IN (N'Failed', N'PartlyFailed') THEN 1 ELSE 0 END) AS Bad
FROM eps.Run WHERE StartedAtUtc >= @s AND Scope IS NULL AND Job IN ($((@($jobs | ForEach-Object { "N'$_'" })) -join ', '))
GROUP BY Job, CAST(StartedAtUtc AS date)
"@ } catch { @() })
    }
    Get-EpsComponentStatesFrom -Row $row -Days $days -NowUtc $NowUtc
}
