# EntraPolicySuite -- the tagging job: the whole pipeline for user or device tagging (DESIGN §2a, §4, §5.2, §5.3, §5.8):
#   scope -> collect (Graph) -> evaluate + decide (EPS-TagEngine) -> guard (EPS-Guard) -> apply -> record -> report
# Preview = the same run without apply. Every change of a run is recorded in eps.TagChange with its old value, which is
# what the troubleshooting view, the tamper monitor ("the engine's own change") and undo read.
# Dot-source EPS-Conditions, EPS-TagEngine, EPS-Guard, EPS-SqlStore, EPS-Graph and EPS-Exchange first.

Set-StrictMode -Off

# 2.1.142 PERF-REGRESS-1 point 1: the release this engine runs (VERSION at the release root) - written into every tagging run's
# SummaryJson ($.Version), so the heartbeat sends the run as a step of LastRun on that version; unreadable = not written
$script:EpsTagJobVersion = try { $tvf = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION'; if (Test-Path -LiteralPath $tvf -PathType Leaf) { "$([IO.File]::ReadAllText((Resolve-Path -LiteralPath $tvf).ProviderPath))".Trim() } else { '' } } catch { '' }
. (Join-Path $PSScriptRoot 'EPS-TagWords.ps1')   # 2.1.147: a run in words (the log and the run's page say the same)

function Get-EpsTagRunOffRefusal {
    # PURE. PREVIEW-WHEN-OFF (2.1.88, review D): the tick lets a tagging Preview REQUEST run while <Job>.Enabled is off. A
    # tagging execution therefore checks itself before anything runs: a Preview request (Mode exactly 'Preview') runs; a run
    # WITHOUT a request (it lost its request, or a late start) and any Apply need <Job>.Enabled and Platform.JobsEnabled on.
    # Returns the reason it does not run, or $null.
    param([Parameter(Mandatory)][string]$Job, [string]$Mode, [bool]$HasRequest, [bool]$FeatureOn, [bool]$JobsOn = $true)
    if ($HasRequest -and "$Mode" -ceq 'Preview') { return $null }
    if (-not $JobsOn) { return (Get-EpsSwitchedOffText -Key 'Platform.JobsEnabled') }   # 2.1.90 UX-C: plain words, no setting key
    if (-not $FeatureOn) { return (Get-EpsSwitchedOffText -Key "$Job.Enabled") }
    $null
}

function Read-EpsTagTypes {
    param([Parameter(Mandatory)][string]$ConnectionString)
    $out = @{}
    foreach ($r in Invoke-EpsSql -ConnectionString $ConnectionString -Query 'SELECT * FROM eps.TagType') {
        $out["$($r.ObjectType):$($r.Name)"] = @{ Name = $r.Name; ObjectType = $r.ObjectType; Attribute = $r.Attribute; ValueMode = $r.ValueMode
            AllowMultiple = [bool]$r.AllowMultiple; FallbackAD = $r.FallbackAD; FallbackCloud = $r.FallbackCloud
            FallbackFromProperty = $r.FallbackFromProperty; Enabled = [bool]$r.Enabled }
    }
    $out
}

function Read-EpsTagRules {
    # The rule cards of one object type, in Order, with their conditions in Seq.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [string]$RuleSet = 'default')
    $t = if ($ObjectType -eq 'User') { 'UserTagRule' } else { 'DeviceTagRule' }
    $val = if ($ObjectType -eq 'User') { 'r.TagValueAD, r.TagValueCloud, r.Persona' } else { 'r.TagValue AS TagValueAD, r.TagValue AS TagValueCloud, r.TagType AS Persona' }
    $rows = Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ s = $RuleSet } -Query @"
SELECT r.RuleId, r.[Order], r.TagType, r.Enabled, $val, c.Seq, c.ConditionType, c.Target
FROM eps.$t r LEFT JOIN eps.${t}Condition c ON c.RuleId = r.RuleId
WHERE r.RuleSet = @s ORDER BY r.[Order], r.RuleId, c.Seq
"@
    $cards = [ordered]@{}
    foreach ($r in $rows) {
        if (-not $cards.Contains([string]$r.RuleId)) {
            $cards[[string]$r.RuleId] = @{ RuleId = [string]$r.RuleId; Order = [int]$r.Order; Persona = $r.Persona; TagType = $r.TagType
                TagValueAD = $r.TagValueAD; TagValueCloud = $r.TagValueCloud; Enabled = [bool]$r.Enabled; Conditions = [System.Collections.Generic.List[object]]::new() }
        }
        if ($r.ConditionType) { $cards[[string]$r.RuleId].Conditions.Add(@{ ConditionType = $r.ConditionType; Target = $r.Target }) }
    }
    @($cards.Values)
}

if (-not $script:EpsTagTestTraceMax) { $script:EpsTagTestTraceMax = 200 }   # TAG-TEST (set in EPS-Rules.ps1; here for a caller that loads only the job)
# item 37: the directory trigger reads its changed objects by id (15 per filter) up to this many; above it, one paged read of
# everyone filtered to those ids is cheaper. A READ strategy only - never a limit on what is read or evaluated.
$script:EpsTagByIdReadMax = 1000

function Get-EpsScopedObjects {
    # The scope (DESIGN §5.8): everyone, or a list of ids / UPNs / names, or a filter on the collected objects, or (TAG-TEST)
    # the users in an OU (their onPremisesDistinguishedName). A group scope is turned into ids by Invoke-EpsTagJob first.
    # A scoped run says so in its record.
    param([object[]]$Objects, $Scope)
    # 2.1.135 (support fix e5d532d1): an EMPTY device list came here as one $null object - it became a planned change with an empty id
    # (and [guid]""). Never a $null object out of here.
    if (-not $Scope -or $Scope.Kind -eq 'Everyone') { return @($Objects | Where-Object { $_ }) }
    switch ($Scope.Kind) {
        'OU' {
            $ous = @($Scope.Values | Where-Object { $_ } | ForEach-Object { "$_" })
            @($Objects | Where-Object { $dn = [string](Get-EpsValue $_ 'onPremisesDistinguishedName'); $dn -and @($ous | Where-Object { $dn.EndsWith(",$_", [StringComparison]::OrdinalIgnoreCase) -or $dn.Equals($_, [StringComparison]::OrdinalIgnoreCase) }).Count })
        }
        'Objects' {
            $set = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Scope.Values), [StringComparer]::OrdinalIgnoreCase)
            # SEC-AUDIT-1 S13: a display name is not unique - it counts only when it names exactly one object (ids / UPNs always)
            $names = @{}; foreach ($x in $Objects) { $k = ([string]$x.displayName).ToLowerInvariant(); $names[$k] = 1 + [int]$names[$k] }
            @($Objects | Where-Object { $set.Contains([string]$_.id) -or $set.Contains([string]$_.userPrincipalName) -or ($set.Contains([string]$_.displayName) -and $names[([string]$_.displayName).ToLowerInvariant()] -eq 1) })
        }
        'Filter' {
            $w = Get-EpsWildcard ([string]$Scope.Pattern)
            @($Objects | Where-Object { $w.IsMatch([string](Get-EpsValue $_ $Scope.Property)) })
        }
        default { throw "scope kind '$($Scope.Kind)' is not supported here (a Group scope is resolved to Objects first)" }
    }
}

function Get-EpsNotExcludedObjects {
    # leaves out every object whose UPN, display name or id matches one of the patterns (wildcards as -like)
    param([object[]]$Objects, [string[]]$Patterns = @())
    $w = @($Patterns | Where-Object { $_ } | ForEach-Object { Get-EpsWildcard ([string]$_) })
    if (-not $w.Count) { return $Objects }
    @($Objects | Where-Object { $o = $_; -not @($w | Where-Object { $_.IsMatch([string]$o.userPrincipalName) -or $_.IsMatch([string]$o.displayName) -or $_.IsMatch([string]$o.id) }).Count })
}

function Update-EpsTagChangeStatus {
    # TRUST-1 Q4 (2.1.15): each change's outcome (Status, Error, Via) onto the row Write-EpsTagChanges wrote as Planned. Only
    # Planned rows move; AtUtc becomes the time of the WRITE (the tamper monitor compares it with when it last saw the value).
    # In chunks of 5,000 (a first apply can have hundreds of thousands), each with a generous timeout. Throws on a SQL error
    # (the run then fails, its remaining rows stay Planned). Returns the rows updated.
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [object[]]$Changes = @())
    if (-not $Changes.Count) { return 0 }
    $n = 0
    for ($i0 = 0; $i0 -lt $Changes.Count; $i0 += 5000) {
        $chunk = $Changes[$i0..([Math]::Min($i0 + 4999, $Changes.Count - 1))]
        $j = ConvertTo-Json -Compress -Depth 3 -InputObject @(foreach ($c in $chunk) { [ordered]@{ o = "$($c.ObjectId)"; a = "$($c.Attribute)"; s = "$($c.Status)"; e = $(if ($c.Error) { "$($c.Error)".Substring(0, [Math]::Min(2000, "$($c.Error)".Length)) }); v = $(if ($c.Via) { "$($c.Via)" }) } })
        $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Timeout 600 -Parameters @{ r = $RunId; j = $j } -Query @'
UPDATE c SET Status = x.s, Error = x.e, Via = COALESCE(x.v, c.Via), AtUtc = SYSUTCDATETIME()
FROM eps.TagChange c
JOIN OPENJSON(@j) WITH (o UNIQUEIDENTIFIER '$.o', a NVARCHAR(60) '$.a', s NVARCHAR(20) '$.s', e NVARCHAR(2000) '$.e', v NVARCHAR(40) '$.v') AS x
  ON c.ObjectId = x.o AND c.Attribute = x.a
WHERE c.RunId = @r AND c.Status = 'Planned';
'@)
    }
    $n
}

function Write-EpsTagChanges {
    # The plan's changes -> eps.TagChange in one bulk copy (a 60,000-user run is one round-trip, not 60,000).
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [object[]]$Changes = @(), [scriptblock]$Log = { param($l, $m) Write-Warning $m })
    if (-not $Changes.Count) { return 0 }
    $dt = [System.Data.DataTable]::new()
    foreach ($c in 'RunId', 'ObjectType', 'ObjectId', 'ObjectName', 'Directory', 'TagType', 'Attribute', 'OldValue', 'NewValue', 'Reason', 'Persona', 'RuleIds', 'Status', 'Error', 'Via') {
        $col = $dt.Columns.Add($c); if ($c -in 'RunId', 'ObjectId') { $col.DataType = [guid] }
    }
    $bad = 0
    foreach ($c in $Changes) {
        # 2.1.135 (support fix e5d532d1): a row whose object id is not an id is left out with a Warning - it never fails the whole run
        $oid = [guid]::Empty
        if ($null -eq $c -or -not [guid]::TryParse("$($c.ObjectId)", [ref]$oid) -or $oid -eq [guid]::Empty) { $bad++; continue }
        $row = $dt.NewRow()
        $row.RunId = $RunId; $row.ObjectType = $c.ObjectType; $row.ObjectId = $oid; $row.ObjectName = $c.ObjectName
        $row.Directory = $c.Directory; $row.TagType = $c.TagType; $row.Attribute = $c.Attribute
        $row.OldValue = if ([string]::IsNullOrEmpty($c.OldValue)) { [DBNull]::Value } else { $c.OldValue }
        $row.NewValue = if ([string]::IsNullOrEmpty($c.NewValue)) { [DBNull]::Value } else { $c.NewValue }
        $row.Reason = $c.Reason; $row.Persona = if ($c.Persona) { $c.Persona } else { [DBNull]::Value }
        $row.RuleIds = (@($c.RuleIds) -join ','); $row.Status = if ($c.Status) { $c.Status } else { 'Planned' }
        $row.Error = if ($c.Error) { $c.Error } else { [DBNull]::Value }
        $row.Via = if ($c.Via) { $c.Via } else { [DBNull]::Value }
        $dt.Rows.Add($row)
    }
    if ($bad) { & $Log 'Warning' "$bad planned change(s) without a valid object id left out of the run's record" }
    if (-not $dt.Rows.Count) { return 0 }
    $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
    try {
        Open-EpsSqlConnection $conn
        $bcType = ($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]
        $bc = $bcType::new($conn); $bc.DestinationTableName = 'eps.TagChange'; $bc.BatchSize = (Get-EpsShrunkSize -Base 5000 -Min 100); $bc.BulkCopyTimeout = 600
        foreach ($col in $dt.Columns) { [void]$bc.ColumnMappings.Add($col.ColumnName, $col.ColumnName) }
        $bc.WriteToServer($dt)
    } finally { $conn.Dispose() }
    $dt.Rows.Count
}

$script:EpsRuleHitMax = 10000    # RULES-MATCHED: who each rule decided, kept per rule and run up to this many
$script:EpsRuleHitRunsKept = 5   # the hit lists of the newest runs of a job are kept (+ always its newest run on everyone)

function Write-EpsRuleHits {
    <#
      RULES-MATCHED (owner 2026-11-03: "maybe give more context here which users are in scope like a list" / "a button with
      more context"): the plan's Hits (rule id -> the objects that rule decided, at most $script:EpsRuleHitMax each) ->
      eps.TagRuleHit in one bulk copy; then the lists of older runs of the same job are dropped (the newest
      $script:EpsRuleHitRunsKept runs and the newest run on everyone stay). Returns the rows written.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][guid]$RunId, [Parameter(Mandatory)][string]$Job,
          [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [hashtable]$Hits = @{})
    $dt = [System.Data.DataTable]::new()
    foreach ($c in 'RunId', 'ObjectType', 'RuleId', 'ObjectId', 'ObjectName', 'TagType', 'Value', 'CurrentValue', 'Changed') {
        $col = $dt.Columns.Add($c)
        if ($c -in 'RunId', 'ObjectId') { $col.DataType = [guid] } elseif ($c -eq 'RuleId') { $col.DataType = [int] } elseif ($c -eq 'Changed') { $col.DataType = [bool] }
    }
    foreach ($rid in $Hits.Keys) {
        $ri = 0; if (-not [int]::TryParse("$rid", [ref]$ri)) { continue }
        foreach ($h in $Hits[$rid]) {
            $g = [guid]::Empty; if (-not [guid]::TryParse("$($h[0])", [ref]$g)) { continue }
            $row = $dt.NewRow()
            $row.RunId = $RunId; $row.ObjectType = $ObjectType; $row.RuleId = $ri; $row.ObjectId = $g
            $row.ObjectName = if ($h[1]) { "$($h[1])" } else { [DBNull]::Value }; $row.TagType = "$($h[2])"
            $row.Value = if ([string]::IsNullOrEmpty($h[3])) { [DBNull]::Value } else { "$($h[3])" }
            $row.CurrentValue = if ([string]::IsNullOrEmpty($h[4])) { [DBNull]::Value } else { "$($h[4])" }
            $row.Changed = [bool]$h[5]
            $dt.Rows.Add($row)
        }
    }
    if ($dt.Rows.Count) {
        $conn = New-EpsSqlConnection -ConnectionString $ConnectionString
        try {
            Open-EpsSqlConnection $conn
            $bcType = ($conn.GetType().FullName -replace 'SqlConnection$', 'SqlBulkCopy') -as [type]
            $bc = $bcType::new($conn); $bc.DestinationTableName = 'eps.TagRuleHit'; $bc.BatchSize = (Get-EpsShrunkSize -Base 5000 -Min 100); $bc.BulkCopyTimeout = 600
            foreach ($col in $dt.Columns) { [void]$bc.ColumnMappings.Add($col.ColumnName, $col.ColumnName) }
            $bc.WriteToServer($dt)
        } finally { $conn.Dispose() }
    }
    # the newest @k runs THAT KEPT A LIST stay (2026-11-14, backlog d): counting every run let a failed or empty run push a
    # kept list out, so its rule page lost its rows
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ j = $Job; k = $script:EpsRuleHitRunsKept } -Query @'
DELETE FROM eps.TagRuleHit WHERE RunId IN (SELECT r.RunId FROM eps.Run r WHERE r.Job = @j
  AND r.RunId NOT IN (SELECT TOP (@k) k.RunId FROM eps.Run k WHERE k.Job = @j AND EXISTS (SELECT 1 FROM eps.TagRuleHit kh WHERE kh.RunId = k.RunId) ORDER BY k.StartedAtUtc DESC)
  AND r.RunId NOT IN (SELECT TOP (1) RunId FROM eps.Run WHERE Job = @j AND Scope IS NULL AND Status IN ('Succeeded', 'PartlyFailed', 'Held') ORDER BY StartedAtUtc DESC))
'@ | Out-Null
    $dt.Rows.Count
}

function Invoke-EpsApplyChanges {
    # The apply step: writes each planned change and marks it Applied (with the path, Via) or Failed (with the error).
    # A cloud user goes through Graph; when Graph refuses a mail-enabled user's attribute, v1's fallback writes it in
    # Exchange (Set-Mailbox / Set-MailUser). A device goes through Graph. An AD-synced user is the hybrid worker's.
    # Used by the tagging job and, unchanged, by the live write proof.
    param([Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [object[]]$Changes = @(), [hashtable]$Context = @{}, [string]$TenantId)
    $applied = 0; $failed = 0; $queued = 0; $notApplicable = 0
    foreach ($c in $Changes) {
        # an AD-synced user: AD is the source of truth, so the hybrid worker writes it (a work package, DESIGN §6)
        if ($c.Directory -eq 'AD') { $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Queued' -Force; $c | Add-Member -NotePropertyName Via -NotePropertyValue 'Worker' -Force; $queued++; continue }
        try {
            $via = 'Graph'
            if ($ObjectType -eq 'User') {
                try { Set-EpsUserAttribute -UserId $c.ObjectId -Attribute $c.Attribute -Value $c.NewValue }
                catch {
                    $rtd = if ($Context.Mailboxes) { $Context.Mailboxes[[string]$c.ObjectId] }
                    if (-not $rtd -or -not $TenantId) { throw }
                    $via = "Exchange $(Set-EpsExchangeCustomAttribute -TenantId $TenantId -ObjectId $c.ObjectId -RecipientTypeDetails $rtd -Attribute $c.Attribute -Value $c.NewValue)"
                }
            }
            else { Set-EpsDeviceAttribute -DeviceObjectId $c.ObjectId -Attribute $c.Attribute -Value $c.NewValue }
            $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Applied' -Force; $applied++
            $c | Add-Member -NotePropertyName Via -NotePropertyValue $via -Force
        } catch {
            $em = "$($_.Exception.Message)"
            # 2.1.161: Microsoft does not allow extension attributes on this kind of account (an agent user) - Skipped, never Failed
            if (Test-EpsTagNotApplicableError -Message $em) {
                $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Skipped' -Force
                $c | Add-Member -NotePropertyName Error -NotePropertyValue $script:EpsTagNotApplicableText -Force
                $c | Add-Member -NotePropertyName NotApplicable -NotePropertyValue $true -Force; $notApplicable++
                continue
            }
            $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Failed' -Force
            $c | Add-Member -NotePropertyName Error -NotePropertyValue $em -Force; $failed++
        }
    }
    [pscustomobject]@{ Applied = $applied; Failed = $failed; Queued = $queued; NotApplicable = $notApplicable }
}

# ---- 2.1.161: an account that cannot carry tags - that cannot carry tags ------------------------------------
# Graph refuses an extension attribute on some accounts (a Microsoft Security Copilot agent user) with 400 "Property is not
# applicable and cannot be set". Such a change is Skipped with its own code (eps-run-0110, internal/errors/errors.json), the run
# is not failed by it, and the account is remembered (eps.MonitorState tagNotApplicable:<User|Device>: { id: last try UTC }) so
# the next runs leave it out without a try - once a week it is tried again.
$script:EpsTagNotApplicableCode = 'eps-run-0110'
$script:EpsTagNotApplicableText = 'eps-run-0110: This account cannot carry tags: Microsoft does not allow extension attributes on this kind of account (for example an agent account). It is left out.'
$script:EpsTagNotApplicableRetryDays = 7
function Get-EpsTagFirstError {
    # PURE. 2.1.161: the first FAILED change's error as one line (the tag type, then the error; at most 400 characters) - the run's text when
    # it has none of its own, so the run record to Invardia says what failed; '' when no change failed
    param([object[]]$Changes = @())
    $c = @($Changes | Where-Object { $_ -and "$($_.Status)" -eq 'Failed' -and "$($_.Error)".Trim() })[0]
    if (-not $c) { return '' }
    $l = (@("$($c.Error)" -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ }) -join ' ')
    $t = "$(if ($c.TagType) { "$($c.TagType): " })$l"
    if ($t.Length -gt 400) { $t.Substring(0, 400) } else { $t }
}
function Test-EpsTagNotApplicableError {
    # PURE. Graph's answer that this kind of object cannot have the attribute
    param([AllowNull()][string]$Message)
    "$Message" -match '(?i)Property is not applicable and cannot be set'
}
function ConvertFrom-EpsTagNotApplicableState {
    # PURE. The stored state -> @{ <object id lower> = [datetime] UTC }; anything not that shape = empty
    param([AllowNull()]$Json)
    $m = @{}
    if ($null -eq $Json -or $Json -is [DBNull] -or -not "$Json".Trim()) { return $m }
    $o = try { "$Json" | ConvertFrom-Json } catch { $null }
    if (-not $o) { return $m }
    foreach ($p in @($o.PSObject.Properties)) {
        $g = [guid]::Empty; $t = [datetime]::MinValue
        if ([guid]::TryParse("$($p.Name)", [ref]$g) -and [datetime]::TryParse("$($p.Value)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t)) { $m["$g".ToLowerInvariant()] = [datetime]::SpecifyKind($t, 'Utc') }
    }
    $m
}
function Select-EpsTagNotApplicable {
    <# PURE. The changes to write -> @{ Write; Left } : a change on an account remembered as one that cannot carry tags, tried less than
       -Days ago, is left out (Skipped with the code's text, not written); the rest are written. An AD change is the hybrid worker's - never left out here. #>
    param([object[]]$Changes = @(), [hashtable]$State = @{}, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Days = $script:EpsTagNotApplicableRetryDays)
    $write = [System.Collections.Generic.List[object]]::new(); $left = [System.Collections.Generic.List[object]]::new()
    foreach ($c in @($Changes)) {
        if (-not $c) { continue }
        $k = "$($c.ObjectId)".ToLowerInvariant()
        if ($c.Directory -ne 'AD' -and $State.ContainsKey($k) -and ($NowUtc - $State[$k]).TotalDays -lt $Days) {
            $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Skipped' -Force
            $c | Add-Member -NotePropertyName Error -NotePropertyValue $script:EpsTagNotApplicableText -Force
            $left.Add($c)
        } else { $write.Add($c) }
    }
    @{ Write = @($write); Left = @($left) }
}
function Get-EpsTagNotApplicableStateJson {
    <# PURE. The new state after a run: the accounts Graph refused now get -NowUtc; an account whose last try is -Days old or more is
       dropped (it is tried again; refused again = back in); an account written this run is dropped. -> JSON, or $null = nothing to store #>
    param([hashtable]$State = @{}, [object[]]$Refused = @(), [object[]]$Written = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$Days = $script:EpsTagNotApplicableRetryDays)
    $m = [ordered]@{}
    foreach ($k in @($State.Keys | Sort-Object)) { if (($NowUtc - $State[$k]).TotalDays -lt $Days) { $m[$k] = $State[$k] } }
    foreach ($c in @($Written)) { if ($c) { $m.Remove("$($c.ObjectId)".ToLowerInvariant()) } }
    foreach ($c in @($Refused)) { $g = [guid]::Empty; if ($c -and [guid]::TryParse("$($c.ObjectId)", [ref]$g)) { $m["$g".ToLowerInvariant()] = $NowUtc } }
    $f = { param($d) ([datetime]$d).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $o = [ordered]@{}; foreach ($k in @($m.Keys | Sort-Object)) { $o[$k] = & $f $m[$k] }
    $w = [ordered]@{}; foreach ($k in @($State.Keys | Sort-Object)) { $w[$k] = & $f $State[$k] }
    $j = ConvertTo-Json -Compress -InputObject $o
    if ($j -eq (ConvertTo-Json -Compress -InputObject $w)) { return $null }
    $j
}

function Get-EpsMissingGroupRules {
    <# PURE. 2.1.108 GROUP-MISSING-RULE-1: the enabled rules whose MemberOfGroup condition names a group in -Gone (no Entra
       group has that name, or its pinned group is gone) -> @(@{ RuleId; TagType; Group }), one per rule and group. #>
    param([object[]]$Rules = @(), $Gone)
    if ($null -eq $Gone -or -not $Gone.Count) { return }
    foreach ($r in @($Rules)) {
        if (-not $r -or $r.Enabled -eq $false) { continue }
        foreach ($g in @(@($r.Conditions) | Where-Object { $_ -and "$($_.ConditionType)" -eq 'MemberOfGroup' -and $Gone.Contains("$($_.Target)") } | ForEach-Object { "$($_.Target)" } | Select-Object -Unique)) {
            [pscustomobject]@{ RuleId = "$($r.RuleId)"; TagType = "$($r.TagType)"; Group = $g; Label = (Get-EpsTagRuleLabel -Rule $r) }
        }
    }
}

function Test-EpsTagGroupsFilledByEps {
    <# 2.1.119 review D M1: whether 'EPS fills groups' (Targeting.Membership.EpsFillsGroups) is on. On = the Targeting engine writes
       the group members, under its own removal stop. Off (the default) = Entra's dynamic groups follow the tags and nothing in EPS
       holds a removal they cause. Unreadable = off (fail closed: the tagging guard then holds the overwrites and clears). #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        if (Get-Command Get-EpsTgtFillsGroups -ErrorAction SilentlyContinue) { return [bool](Get-EpsTgtFillsGroups -ConnectionString $ConnectionString) }
        "$(Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = 'Targeting.Membership.EpsFillsGroups' } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n')".Trim().ToLowerInvariant() -eq 'true'
    } catch { $false }
}

function Get-EpsTagOverwriteHold {
    <# PURE. 2.1.119 review D M1 (BLOCKERS-VS-ANOMALIES v2 blocker (a), "a mass removal from a group a policy uses"): while EPS does
       NOT fill the groups, Entra's dynamic groups follow EPS's tags - a run that overwrites or clears tags beyond the overwrite
       limit takes people out of those groups with no other hold. Then the overwrites and clears (a tag that changes or is removed:
       Change.Overwrite) wait for a SuperAdmin; first-time tags (a tag where there was none) are written. While EPS fills the
       groups the Targeting removal stop holds the removals, so the tagging mass change stays a warning ($null).
       -Guard: Test-EpsMassChangeGuard of the run; -Scoped: a scoped run (the absolute overwrite limit counts too).
       -> $null (a warning: everything is written) or @{ Hold; Write; Text } #>
    param($Guard, [bool]$FillsGroups, [object[]]$Changes = @(), [switch]$Scoped)
    # (not Held = let through once by a SuperAdmin's release of this plan, or under the limits)
    if ($FillsGroups -or -not $Guard -or -not $Guard.Held -or $Guard.SuperAdminNeeded) { return $null }
    $m = $Guard.Measured; $t = $Guard.Thresholds
    $over = (([double]$m.overwrites - [double]$m.previousOverwrites) -gt [double]$t.maxOverwrites) -or ($Scoped -and [double]$m.overwrites -gt [double]$t.maxOverwrites)
    if (-not $over) { return $null }   # over the changes limit by first-time tags only: no one leaves a group - a warning
    $hold = @($Changes | Where-Object { $_ -and $_.Overwrite }); $write = @($Changes | Where-Object { $_ -and -not $_.Overwrite })
    if (-not $hold.Count) { return $null }
    $txt = "partly held: $($hold.Count) tag overwrite(s) or clear(s) wait for a SuperAdmin - Entra's dynamic groups follow the tags (EPS fills groups is off), so they would take people out of groups; $($write.Count) first-time tag(s) are written. $($Guard.Reason)"
    @{ Hold = $hold; Write = $write; Text = $txt }
}

# ---- 2.1.129 BG-TAG-GUARD-1: a break-glass account's break-glass tag is given, never removed or changed -----------------------
# Since 2.0.115 the Classification tag (extensionAttribute6) of a break-glass account could be overwritten by its fallback
# (NonManaged_User_*) or an earlier-Order rule once its own rule stopped matching (a rename) - the account then left the
# break-glass dynamic group (Entra-CA-BreakGlassAccounts-All-Dynamic: extensionAttribute6 = Break_Glass_Account), which every
# policy excludes. BLOCKERS-VS-ANOMALIES v2 (b): a lock-out no undo heals is a blocker. Before ANY user tag write (the tagging
# run, Preview included, and an undo) the break-glass accounts are read LIVE (Get-EpsTgtMemberBreakGlassIds, the 2.1.128
# membership guard: live id + stored id + a user whose name is a break-glass account's; an account not found = '*unresolved:<key>').
# 2.1.131 BG-REUSE-1: when the name now belongs to ANOTHER user, only the STORED id is a break-glass id - the new user is never given
# the break-glass value (it is "a user that is not a break-glass account" below) until a SuperAdmin picks "Use the new account instead".
$script:EpsBreakGlassTagValue = 'Break_Glass_Account'

function Get-EpsTagBreakGlassKey {
    # PURE. The account key the break-glass messages name (never the user principal name): the first 16 hex of SHA-256 over the
    # lower-case name - the same key as Get-EpsBreakGlassUpnKey (EPS-CaManage.ps1). No name = the key of the object id.
    param([string]$Name, [string]$ObjectId)
    $s = if ("$Name".Trim()) { "$Name" } else { "$ObjectId" }
    $b = [Text.Encoding]::UTF8.GetBytes($s.Trim().ToLowerInvariant())
    (-join ([Security.Cryptography.SHA256]::HashData($b) | ForEach-Object { $_.ToString('x2') })).Substring(0, 16)
}

function Get-EpsTagBreakGlassIds {
    <# ENGINE. The break-glass ids for the tag write guard, read LIVE through the membership guard's Get-EpsTgtMemberBreakGlassIds
       (-Objects: the users of the run - a user whose name is a break-glass account's is caught too). THROWS when they cannot be
       read (the guard not loaded, a read error): the caller refuses its writes (fail closed). -> the ids (lower case) and any
       '*unresolved:<key>' marker. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [object[]]$Objects = @())
    if (-not (Get-Command Get-EpsTgtMemberBreakGlassIds -ErrorAction SilentlyContinue)) { throw 'the break-glass accounts cannot be read here (the membership guard is not loaded)' }
    $tobj = @(foreach ($o in @($Objects)) { if (-not $o) { continue }; $u = [string](Get-EpsValue $o 'userPrincipalName'); if ($u) { @{ Type = 'user'; Id = [string](Get-EpsValue $o 'id'); Attr = @{ userPrincipalName = $u } } } })
    $raw = Get-EpsTgtMemberBreakGlassIds -ConnectionString $ConnectionString -Objects $tobj   # (assigned: it returns ONE array)
    , @($raw)
}

function Get-EpsTagBreakGlassAttributes {
    <# 2.1.129 fix round 1: the attributes that carry a break-glass value, as THIS install's tag types name them - Classification
       (break-glass value Break_Glass_Account) and Authentication (Break_Glass_Account_*, e.g. Break_Glass_Account_Cloud_FIDO).
       -TagTypes: Read-EpsTagTypes (else read with -ConnectionString). Not named / not readable = extensionAttribute6 / 7.
       -> @{ Classification; Authentication } #>
    param($TagTypes, [string]$ConnectionString)
    if ($null -eq $TagTypes -and $ConnectionString) { try { $TagTypes = Read-EpsTagTypes -ConnectionString $ConnectionString } catch { $TagTypes = $null } }
    $pick = { param($n, $d) $a = @(@(if ($TagTypes -is [System.Collections.IDictionary]) { $TagTypes.Values } else { @($TagTypes) }) | Where-Object { $_ -and "$($_.ObjectType)" -eq 'User' -and "$($_.Name)" -eq $n -and "$($_.Attribute)" } | ForEach-Object { "$($_.Attribute)" })[0]; if ($a) { $a } else { $d } }
    @{ Classification = (& $pick 'Classification' 'extensionAttribute6'); Authentication = (& $pick 'Authentication' 'extensionAttribute7') }
}

function Test-EpsTagBreakGlassValue {
    # PURE. $true = -Value is a break-glass value of -Attribute: Classification = Break_Glass_Account; Authentication =
    # Break_Glass_Account_<method>. Any other attribute has no break-glass value.
    param([string]$Attribute, [string]$Value, [hashtable]$Attributes = @{ Classification = 'extensionAttribute6'; Authentication = 'extensionAttribute7' }, [string]$BreakGlassValue = $script:EpsBreakGlassTagValue)
    if (-not $BreakGlassValue) { $BreakGlassValue = 'Break_Glass_Account' }
    if (-not "$Value") { return $false }
    if ("$Attribute" -ieq "$($Attributes.Classification)") { return "$Value" -ieq $BreakGlassValue }
    if ($Attributes.Authentication -and "$Attribute" -ieq "$($Attributes.Authentication)") { return "$Value" -like "${BreakGlassValue}_*" }
    $false
}

function Select-EpsTagBreakGlassSafe {
    <# PURE. 2.1.129 BG-TAG-GUARD-1. -Changes: user tag changes (ObjectId, ObjectName, Attribute, OldValue, NewValue);
       -BreakGlassIds: Get-EpsTagBreakGlassIds (live ids + '*unresolved:<key>' markers). A break-glass value = Test-EpsTagBreakGlassValue
       (Classification Break_Glass_Account, Authentication Break_Glass_Account_<method>).
       On a break-glass id:
         - KEPT: a change that GIVES the account its break-glass value where it has none - a new account in the list (resolved
           live by its name), a recreated one, or one that lost it (fix round 1, both reviews' BLOCKER: the tag engine is the
           only writer of that value)
         - SKIPPED: every other change - away from a break-glass value, from one break-glass value to another, any change of
           another attribute (Status Skipped, the reason in Error, the account by its key)
       On any other id (fix round 2, review A HIGH):
         - SKIPPED: a change that GIVES a break-glass value - the user is not a break-glass account (it would be excluded from
           every policy, and a tamper Restore would loop against the next run); also while an account is unresolved
         - HELD while a break-glass account is unresolved: a change AWAY from a break-glass value (Classification or
           Authentication) - EPS cannot tell which user the missing account is
         - every other change is kept
       -> @{ Keep; Rows (the skipped / held changes, to record); Lines (one log line per account, by key; one for the others,
             one for the hold); Skipped; Held; Given; NotBreakGlass }
       2.1.130 (2.1.129 review A MEDIUM): -ReadError (the break-glass accounts could not be read) = EVERY account is unresolved: every
       change that GIVES a break-glass value and every change AWAY from one is held this run (no id is known, so none is trusted);
       every other change goes on - the user Apply is no longer stopped whole. #>
    param([object[]]$Changes = @(), $BreakGlassIds, [string]$Attribute = 'extensionAttribute6', [string]$AuthAttribute = 'extensionAttribute7', [string]$Value = $script:EpsBreakGlassTagValue, [string]$ReadError = '')
    if (-not $Value) { $Value = 'Break_Glass_Account' }
    if ($ReadError) { $BreakGlassIds = @() }
    $attrs = @{ Classification = $Attribute; Authentication = $AuthAttribute }
    $isBg = { param($c, $v) Test-EpsTagBreakGlassValue -Attribute "$($c.Attribute)" -Value "$v" -Attributes $attrs -BreakGlassValue $Value }
    $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $unres = [System.Collections.Generic.List[string]]::new()
    $reusedIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    # 2.1.131 BG-REUSE-1 (build (1) review A LOW): '*reused:<id>' = the new user of a reused break-glass sign-in name - never given a
    # break-glass value (it is no break-glass account), and a break-glass value it has is never taken away until the finding is answered
    foreach ($x in @($BreakGlassIds)) { $s = "$x"; if ($s -like '[*]reused:*') { [void]$reusedIds.Add($s.Substring(8)) } }
    foreach ($x in @($BreakGlassIds)) { $s = "$x"; if (-not $s -or $s -like '[*]reused:*') { continue }; if ($s -like '*unresolved:*') { $unres.Add($s.Substring($s.IndexOf('unresolved:') + 11)) } else { [void]$ids.Add($s.ToLowerInvariant()) } }
    $keep = [System.Collections.Generic.List[object]]::new(); $rows = [System.Collections.Generic.List[object]]::new()
    $perKey = [ordered]@{}; $held = 0; $skipped = 0; $given = 0; $notBg = 0; $heldR = 0; $notOf = [ordered]@{}
    $skip = { param($c, $why) $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Skipped' -Force; $c | Add-Member -NotePropertyName Error -NotePropertyValue $why -Force; $rows.Add($c) }
    foreach ($c in @($Changes)) {
        if (-not $c) { continue }
        $newBg = & $isBg $c $c.NewValue; $oldBg = & $isBg $c $c.OldValue
        $k = Get-EpsTagBreakGlassKey -Name "$($c.ObjectName)" -ObjectId "$($c.ObjectId)"
        if ($ReadError -and ($newBg -or $oldBg)) {
            & $skip $c "held: the break-glass accounts could not be read - no break-glass value is given or taken away this run; tried again on the next run"
            $held++; continue
        }
        if ($ids.Contains("$($c.ObjectId)".ToLowerInvariant())) {
            if ($newBg -and -not $oldBg) { $keep.Add($c); $given++; continue }
            & $skip $c "a break-glass account (key $k): Entra Policy Suite never changes or removes a tag on a break-glass account - it only gives it its break-glass value. Left as it is. If the tag is wrong, correct it in Entra (in AD for a synced account); to stop this line, change the tag rule that wants to change it (Rules)."
            $perKey[$k] = 1 + [int]$perKey[$k]; $skipped++; continue
        }
        if ($reusedIds.Contains("$($c.ObjectId)") -and $oldBg -and -not $newBg) {
            & $skip $c "held: this user now has the sign-in name of a break-glass account - its break-glass value is not taken away until the finding on Tamper Detection is answered"
            $held++; $heldR++; continue
        }
        if ($newBg -and -not $oldBg) {
            & $skip $c "a user (key $k) that is not a break-glass account: Entra Policy Suite never gives it a break-glass value. If it is a break-glass account, add it in Get Started > Break-glass accounts; if not, change the tag rule that gives it this value (Rules)."
            $notBg++; $skipped++
            $nk = "$($c.ObjectId)"; if (-not $notOf.Contains($nk)) { $notOf[$nk] = @{ Name = "$($c.ObjectName)"; Values = [System.Collections.Generic.List[string]]::new(); Reused = $reusedIds.Contains($nk) } }
            if (-not $notOf[$nk].Values.Contains("$($c.NewValue)")) { $notOf[$nk].Values.Add("$($c.NewValue)") }
            continue
        }
        if ($unres.Count -and $oldBg -and -not $newBg) {
            & $skip $c $(if (-not @($unres | Where-Object { "$_" -notlike 'ad:*' }).Count) { "held: the synced user of an AD break-glass account could not be read - no tag is changed away from its break-glass value this run; tried again on the next run" } else { "held: a break-glass account could not be found in Entra - no tag is changed away from its break-glass value until it is fixed: open Get Started > Break-glass accounts and fix the account shown as not in the tenant" })
            $held++; continue
        }
        $keep.Add($c)
    }
    $lines = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $perKey.Keys) { $lines.Add("break-glass account (key $k): $($perKey[$k]) tag change(s) skipped - Entra Policy Suite never changes or removes a tag on a break-glass account - it only gives it its break-glass value") }
    # 2.1.147 (owner 2026-12-17: "i dont understand this logs"): who, which tag and the one next step - this log stays in the install
    $nn = 0
    foreach ($x in $notOf.Values) {
        if (++$nn -gt 20) { $lines.Add("$($notOf.Count - 20) more users were not tagged for the same reason: the run's tag changes name them."); break }
        $lines.Add((Get-EpsNotBreakGlassText -Name $x.Name -Values @($x.Values) -Reused:$x.Reused -Unresolved:([bool]$unres.Count)))
    }
    if ($held -and $ReadError) { $lines.Add("$held change(s) that give or take away a break-glass value (Classification $Value, or an Authentication value that starts with ${Value}_) held this run: the break-glass accounts could not be read ($ReadError); every other change is written; tried again on the next run") }
    if ($heldR -and -not $ReadError) { $lines.Add("$heldR change(s) away from a break-glass value held: the user now has the sign-in name of a break-glass account - it waits for an answer on Tamper Detection") }
    if ($ReadError) { } elseif ($held - $heldR) { $lines.Add("$($held - $heldR) change(s) away from a break-glass value (Classification $Value, or an Authentication value that starts with ${Value}_) held this run: $(if (-not @($unres | Where-Object { "$_" -notlike 'ad:*' }).Count) { 'the synced user of an AD break-glass account could not be read; tried again on the next run' } else { 'a break-glass account could not be found in Entra - open Get Started > Break-glass accounts and fix the account shown as not in the tenant' }) (key $($unres[0]))") }
    @{ Keep = @($keep); Rows = @($rows); Lines = @($lines); Skipped = $skipped; Held = $held; Given = $given; NotBreakGlass = $notBg }
}

function Set-EpsTagBreakGlassQueuedSuperseded {
    <# ENGINE (2.1.129 fix round 1, review LOW): an AD tag change already QUEUED for the hybrid worker (written before 2.1.129, or by
       a person's Try again) that the guard would skip on a break-glass id is marked Superseded - the worker refuses a package whose
       change is not Queued, so it is never written. -BreakGlassIds: Get-EpsTagBreakGlassIds. Returns the changes marked. #>
    param([Parameter(Mandatory)][string]$ConnectionString, $BreakGlassIds, [hashtable]$Attributes)
    $ids = @(@($BreakGlassIds) | Where-Object { "$_" -and "$_" -notlike '*unresolved:*' -and "$_" -notlike '[*]reused:*' } | ForEach-Object { "$_".ToLowerInvariant() })
    # 2.1.131 BG-REUSE-1 (build (2) review A LOW): the new user of a reused break-glass sign-in name ('*reused:<id>') too - a queued AD change
    # that would take its break-glass value away (or give it one) is held here as well, never written by the worker
    $reusedM = @(@($BreakGlassIds) | Where-Object { "$_" -like '[*]reused:*' } | ForEach-Object { "$_".ToLowerInvariant() })
    $qIds = @(@($ids) + @($reusedM | ForEach-Object { $_.Substring(8) }))
    if (-not $qIds.Count) { return 0 }
    if (-not $Attributes) { $Attributes = Get-EpsTagBreakGlassAttributes -ConnectionString $ConnectionString }
    $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = (ConvertTo-Json -InputObject @($qIds) -Compress) } -Query @'
SELECT c.ChangeId, CONVERT(NVARCHAR(40), c.ObjectId) AS ObjectId, c.ObjectName, c.Attribute, c.OldValue, c.NewValue FROM eps.TagChange c
WHERE c.Status = 'Queued' AND c.ObjectId IN (SELECT TRY_CONVERT(UNIQUEIDENTIFIER, value) FROM OPENJSON(@j))
  AND EXISTS (SELECT 1 FROM eps.WorkPackage w WHERE w.ChangeId = c.ChangeId AND w.Status IN ('Queued', 'Claimed'))
'@)
    if (-not $rows.Count) { return 0 }
    $sel = Select-EpsTagBreakGlassSafe -Changes @($rows | ForEach-Object { [pscustomobject]@{ ChangeId = $_.ChangeId; ObjectId = "$($_.ObjectId)"; ObjectName = "$($_.ObjectName)"; Attribute = "$($_.Attribute)"; OldValue = $(if ($_.OldValue -is [string]) { $_.OldValue } else { '' }); NewValue = $(if ($_.NewValue -is [string]) { $_.NewValue } else { '' }) } }) -BreakGlassIds @(@($ids) + @($reusedM)) -Attribute $Attributes.Classification -AuthAttribute $Attributes.Authentication
    $n = 0
    foreach ($c in @($sel.Rows)) { $n += [int](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ c = [long]$c.ChangeId; e = "superseded: $($c.Error)".Substring(0, [Math]::Min(2000, "superseded: $($c.Error)".Length)) } -Query "UPDATE eps.TagChange SET Status = N'Superseded', Error = @e WHERE ChangeId = @c AND Status = N'Queued'") }
    $n
}

function Invoke-EpsTagJob {
    <#
    .SYNOPSIS
        One tagging run. -Mode Preview builds and records the plan and writes nothing to the tenant; -Mode Apply also
        applies it (2.1.119: a mass change is a warning on the run while EPS fills the groups; while Entra's dynamic groups follow
        the tags (EPS fills groups off, the default) the overwrites and clears beyond the limit wait for a SuperAdmin and the
        first-time tags are written - the run is partly held; a person's Apply over MaxChanges objects without the SuperAdmin role
        waits whole). Returns the run record.
    .PARAMETER Objects
        Pre-collected objects (a test, a re-evaluation of one object). Default: collected from Graph with exactly the
        fields the rules need.
    .PARAMETER ApprovedBy
        An admin approved a held run (re-run with the approval).
    #>
    param(
        [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType,
        [Parameter(Mandatory)][ValidateSet('Preview', 'Apply')][string]$Mode,
        [Parameter(Mandatory)][string]$ConnectionString,
        $Scope,
        [object[]]$Objects,
        [hashtable]$Context,
        [string]$ApprovedBy,
        [hashtable]$GuardSettings = @{},
        [string]$TenantId = $env:EPS_TENANT_ID,
        [guid]$RunId = [guid]::NewGuid(),
        [AllowNull()][AllowEmptyString()][string]$RequesterRole,  # 2.1.96 A-H1: the signer's role NOW (a person's request); not given = a scheduled run
        [string[]]$LeadLines = @(),  # 2.1.97 V1-ORDER-RESTORE: lines the caller has to say first in this run's log (the restore, the dry run)
        # 2.1.104 GUARD-1.6: a SuperAdmin's release (job-entry checked the signed request and Guard.Release.Enabled): the guard lets
        # THIS run through only when its plan hash IS the released one - a changed plan is held as usual
        [string]$ReleasePlanHash, [string]$ReleasedBy,
        # 2.1.111 GUARD-STRICT-WARN-1 / GUARD-STRICT v2: the strict-mode WARNING points (half of each limit) - a run that reaches
        # them is an anomaly on its run record (the plain line + what to check), never held; -StrictRelease names the release
        [hashtable]$StrictGuardSettings = @{}, [string]$StrictRelease
    )
    $job = "${ObjectType}Tagging"
    $runId = $RunId
    # TAG-TEST (owner 2026-11-05): a test run and a go live carry their meta in the scope - Test (a test run: the whole
    # decision of its first objects is recorded, the rule set hash with it), TagTypes (only those tag types), GoLive +
    # TestRunId + ExpectHash (ONE Apply on everyone with exactly the rules the test proved; refused when they changed).
    # Go live never touches the Mode setting or the schedule: scheduled tagging goes on as before.
    $sv = { param($k) if ($null -eq $Scope) { $null } elseif ($Scope -is [System.Collections.IDictionary]) { $Scope[$k] } else { $Scope.$k } }
    $isTest = [bool](& $sv 'Test'); $goLive = [bool](& $sv 'GoLive')
    # ADMIN-WALK: "Test these staged changes" - a TEST (never an Apply) on the rules as the commit queue would make them
    $staged = $isTest -and [bool](& $sv 'Staged') -and $Mode -eq 'Preview'
    $pickTypes = @(& $sv 'TagTypes' | Where-Object { $_ } | ForEach-Object { "$_" })
    $expectHash = [string](& $sv 'ExpectHash'); $testRunId = [string](& $sv 'TestRunId')
    if ($goLive) { $Scope = $null; $pickTypes = @() }   # everyone, every tag type: measured by the mass-change guard as any run on everyone
    $scopeJson = if ($Scope) { $Scope | ConvertTo-Json -Compress -Depth 5 }
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; j = $job; m = $Mode; s = $scopeJson; a = $ApprovedBy } -Query 'INSERT INTO eps.Run (RunId, Job, Mode, Scope, ApprovedBy) VALUES (@id, @j, @m, @s, @a)' | Out-Null
    # 2.1.136 JOB-PROGRESS point 1: the run's steps (EPS-Scheduler.ps1 Set-EpsJobStep: starting, reading, writing, finishing) - best-effort
    $jobStep = { param($n) if (Get-Command Set-EpsJobStep -ErrorAction SilentlyContinue) { [void](Set-EpsJobStep -ConnectionString $ConnectionString -RunId $runId -Job $job -Step $n) } }
    & $jobStep 1
    # V1-PARITY P16: Log.Level.<Job> - Off keeps warnings and errors, Verbose adds a line per planned change
    $__epsLogLevel = if (Get-Command Get-EpsLogLevel -ErrorAction SilentlyContinue) { Get-EpsLogLevel -ConnectionString $ConnectionString -Feature $job } else { 'Normal' }
    $log = { param($level, $msg) if ((Get-Command Test-EpsLogLine -ErrorAction SilentlyContinue) -and -not (Test-EpsLogLine -Level $__epsLogLevel -Line $level)) { return }; $script:__seq++; Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $runId; s = $script:__seq; l = $level; m = $msg } -Query 'INSERT INTO eps.RunLog (RunId, Seq, Level, Message) VALUES (@r, @s, @l, @m)' | Out-Null }
    $script:__seq = 0
    try {
        foreach ($ll in @($LeadLines | Where-Object { "$_".Trim() })) { & $log 'Info' "$ll" }
        $catalog = Import-EpsConditionCatalog -CustomConditions @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Id AS id, ObjectType AS objectType, Property AS property, Operator AS operator, Guard AS guard, Description AS description, CAST(1 AS bit) AS custom FROM eps.ConditionType WHERE Enabled = 1")
        $types = Read-EpsTagTypes -ConnectionString $ConnectionString
        $rules = Read-EpsTagRules -ConnectionString $ConnectionString -ObjectType $ObjectType
        $stagedInfo = $null
        if ($staged) {
            $st = Get-EpsStagedRuleCards -ConnectionString $ConnectionString -ObjectType $ObjectType
            $rules = @(ConvertTo-EpsTagJobCards -ObjectType $ObjectType -Cards $st.Cards)
            $stagedInfo = [ordered]@{ Waiting = $st.Count; Applied = @($st.Applied); Skipped = @($st.Skipped) }
            & $log 'Info' "the STAGED rules: $($st.Applied.Count) of $($st.Count) waiting change(s) applied in memory (nothing committed, nothing written)"
            foreach ($x in $st.Skipped) { & $log 'Warning' "  waiting change #$($x.id) left out - a commit would refuse it: $($x.why)" }
        }
        & $log 'Info' "$job ${Mode}: $($rules.Count) rule(s), $(@($types.Values | Where-Object { $_.ObjectType -eq $ObjectType -and $_.Enabled }).Count) enabled tag type(s)$(if ($Scope) { ", SCOPED: $scopeJson" })$(if ($isTest) { ' - a TEST RUN' })$(if ($goLive) { " - GO LIVE of test run $testRunId" })"
        & $jobStep 2
        # the rule set as it is now (TAG-TEST): recorded with every run; a go live runs only on the rules its test proved
        $ruleHash = if ($staged) { $st.Hash } elseif (Get-Command Get-EpsTagRuleSetHash -ErrorAction SilentlyContinue) { Get-EpsTagRuleSetHash -ConnectionString $ConnectionString -ObjectType $ObjectType } else { $null }
        if ($expectHash -and $ruleHash -ne $expectHash) { throw "the rules changed after the test run $testRunId (the rule set is no longer the one it tested) - nothing was written; test again, then go live" }
        if ($pickTypes.Count) {
            # a test run limited to some tag types: the rules of the others are left out, the others switched off for this run
            $rules = @($rules | Where-Object { $pickTypes -contains $_.TagType })
            foreach ($k in @($types.Keys)) { $tt0 = $types[$k]; if ($tt0.ObjectType -eq $ObjectType -and $pickTypes -notcontains $tt0.Name) { $cp = $tt0.Clone(); $cp.Enabled = $false; $types[$k] = $cp } }
            & $log 'Info' "only the tag type(s) $($pickTypes -join ', '): $($rules.Count) rule(s)"
        }
        # a group scope (TAG-TEST): the direct members of the named groups (v1's MemberOfGroup reads direct members too)
        $evalScope = $Scope; $noneInScope = $false
        if ("$(& $sv 'Kind')" -eq 'Group') {
            $gNotes = [System.Collections.Generic.List[string]]::new()
            # TRUST-1 Q2 (backlog d): a REFUSED scope group (not one unique group, or its pinned group gone) has UNKNOWN members -
            # never "not in the tenant" and never a quietly narrower scope: the scoped run stops before anything is read or written
            $gRefused = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            # (2.1.96: a scope group that is not in the tenant is said below - -Missing keeps it apart from a REFUSED one)
            $gMissing = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $gm = Get-EpsEntraGroupMembers -GroupNames @(& $sv 'Values') -ConnectionString $ConnectionString -Notes $gNotes -Refused $gRefused -Missing $gMissing
            foreach ($n in $gNotes) { & $log 'Warning' $n }
            if ($gRefused.Count) { throw "group scope: the members of $(@($gRefused | ForEach-Object { "'$_'" }) -join ', ') are unknown (see the warning above) - nothing was evaluated or written; give the group a unique name (or, when its pinned group was deleted, clear the pin), then run again" }
            foreach ($n in @(& $sv 'Values')) { if (-not $gm.ContainsKey("$n")) { & $log 'Warning' "group '$n' is not in the tenant - no members from it" } }
            $ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($set in $gm.Values) { foreach ($i in $set) { [void]$ids.Add([string]$i) } }
            & $log 'Info' "group scope: $($ids.Count) direct member(s) of $(@(& $sv 'Values') -join ', ')"
            $evalScope = @{ Kind = 'Objects'; Values = @($ids); ById = $true }
            if (-not $ids.Count) { $noneInScope = $true; $Objects = @() }
        }

        if (-not $Objects -and -not $noneInScope) {
            $select = Get-EpsConditionSelect -Catalog $catalog -ObjectType $ObjectType -Rules $rules -Base (Get-EpsTagBaseSelect -ObjectType $ObjectType)
            if ("$(& $sv 'Kind')" -eq 'OU') { $select = @(@($select) + 'onPremisesDistinguishedName' | Select-Object -Unique) }
            if ($evalScope -and $evalScope.ById) {
                # the directory trigger names the changed objects by id: read only those (15 ids per filter, Graph's limit)
                $ids = @($evalScope.Values); $byId = [System.Collections.Generic.List[object]]::new()
                for ($i = 0; $i -lt $ids.Count; $i += 15) {
                    $f = "id in ($((@($ids[$i..([math]::Min($i + 14, $ids.Count - 1))]) | ForEach-Object { "'$([guid]$_)'" }) -join ','))"
                    $page = if ($ObjectType -eq 'User') { Get-EpsUsers -Select $select -Filter $f } else { Get-EpsDevices -Select $select -Filter $f }
                    foreach ($o in @($page)) { if ($o) { $byId.Add($o) } }
                }
                $Objects = @($byId)
            } else { $Objects = if ($ObjectType -eq 'User') { Get-EpsUsers -Select $select } else { Get-EpsDevices -Select $select } }
            & $log 'Info' "collected $($Objects.Count) $($ObjectType.ToLower())(s) with $($select.Count) field(s)"
        }
        if (-not $Context) {
            $Context = @{}
            $needs = @($rules | ForEach-Object { $_.Conditions } | ForEach-Object { $catalog["${ObjectType}:$($_.ConditionType)"] } | Where-Object { $_ } | ForEach-Object { $_.Needs }) | Select-Object -Unique
            # TRUST-1 point 3: an enrichment source that cannot be read is ISOLATED - its context entry stays $null, the rules
            # that need it are UNKNOWN (left as they are, eps-src-0101), the run goes on. The objects themselves are DATA:
            # a failure to read them still fails the run (above)
            $isolate = { param($what, $err) & $log 'Warning' "$what not read: $((("$err") -split "`n")[0]) - the rules that need it leave their tags as they are this run" }
            if ($needs -contains 'SkuPartNumbers') { try { $Context.SkuPartNumbers = Get-EpsSkuPartNumbers } catch { $Context.SkuPartNumbers = $null; & $isolate 'the tenant licence list' $_.Exception.Message } }
            if ($needs -contains 'EntraGroupMembers') {
                $names = @($rules | ForEach-Object { $_.Conditions } | Where-Object { $_.ConditionType -eq 'MemberOfGroup' } | ForEach-Object { $_.Target })
                $gNotes = [System.Collections.Generic.List[string]]::new()
                $Context.EntraGroupsRefused = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                $Context.EntraGroupsGone = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                try { $Context.EntraGroupMembers = Get-EpsEntraGroupMembers -GroupNames $names -ConnectionString $ConnectionString -Notes $gNotes -Refused $Context.EntraGroupsRefused -Gone $Context.EntraGroupsGone }
                catch { $Context.EntraGroupMembers = $null; & $isolate 'Entra group membership' $_.Exception.Message }
                foreach ($n in $gNotes) { & $log 'Warning' $n }
            }
            if ($needs -contains 'Mailboxes') {
                if ($TenantId) {
                    # 2.1.93: one log line per Exchange page; a failed read is isolated (eps-src-0101 for the tags) and its log
                    # line names the read's own catalogue code eps-src-0104
                    try { $Context.Mailboxes = Get-EpsExchangeRecipients -TenantId $TenantId -Log $log; & $log 'Info' "read $($Context.Mailboxes.Count) Exchange recipient(s)" }
                    catch { $Context.Mailboxes = $null; & $isolate 'eps-src-0104: Exchange recipients' $_.Exception.Message }
                }
                else { & $log 'Warning' 'Exchange recipients not read: no tenant id (EPS_TENANT_ID)' }
            }
            # AD group members for AD-synced users come from the hybrid worker's snapshots. No live worker = left out,
            # and the rules that need them are reported Unavailable in the plan, never silently "no match".
            if ($needs -contains 'AdGroupMembers') {
                $ws = Get-EpsWorkerStatus -ConnectionString $ConnectionString
                if ($ws.Alive) {
                    $names = @($rules | ForEach-Object { $_.Conditions } | Where-Object { $_.ConditionType -eq 'MemberOfGroup' } | ForEach-Object { $_.Target })
                    $ag = Get-EpsAdGroupContext -ConnectionString $ConnectionString -Names $names
                    $Context.AdGroupMembers = $ag.Members
                    if ($ag.Missing.Count) { & $log 'Warning' "AD group(s) without a fresh snapshot yet (the hybrid worker reads them next): $($ag.Missing -join ', ')" }
                }   # 2.1.147: no worker = said after the plan, and only when an AD-synced user met such a rule (Get-EpsAdGroupUnreadLine)
            }
        }
        $scoped = @(Get-EpsScopedObjects -Objects $Objects -Scope $evalScope)
        # 2.1.135 (support fix e5d532d1): only objects with an id go into the plan - one without (a $null from an empty list, a broken
        # row) is left out and counted, never a change with an empty id
        $noId = @($scoped | Where-Object { -not $_ -or -not "$($_.id)".Trim() }).Count
        if ($noId) { $scoped = @($scoped | Where-Object { $_ -and "$($_.id)".Trim() }); & $log 'Warning' "$noId object(s) without an id left out of the plan" }
        if ($evalScope) { & $log 'Info' "in scope: $($scoped.Count) object(s)" }
        # objects the customer never wants tagged (owner 2026-10-30: "skip the sync account") - left out before the plan
        $exRaw = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = "$job.ExcludeObjects" } -Query 'SELECT Value FROM eps.Setting WHERE Name = @n'
        $ex = @(if ($exRaw) { try { @($exRaw | ConvertFrom-Json) } catch { & $log 'Warning' "$job.ExcludeObjects is not a JSON list - ignored" } })
        if ($ex.Count) {
            $before = $scoped.Count; $scoped = @(Get-EpsNotExcludedObjects -Objects $scoped -Patterns $ex)
            & $log 'Info' "excluded $($before - $scoped.Count) object(s) by $job.ExcludeObjects ($($ex -join ', '))"
        }
        # the whole decision per object (the test run's per-person trace, TAG-TEST): a test run records it for its first
        # $script:EpsTagTestTraceMax objects; a scope with Trace (a few objects at most) for each of them
        $traceIds = if ($isTest) { @($scoped | Select-Object -First $script:EpsTagTestTraceMax | ForEach-Object { [string]$_.id }) }
                    elseif ($Scope -and (& $sv 'Trace') -and $scoped.Count -le 5) { @($scoped | ForEach-Object { [string]$_.id }) } else { @() }
        $plan = Invoke-EpsTagPlan -ObjectType $ObjectType -Objects $scoped -Rules $rules -TagTypes $types -Catalog $catalog -Context $Context -Trace $traceIds
        # 2.1.129 BG-TAG-GUARD-1: before any user tag write, a break-glass account's changes come out of the plan (Skipped, named by
        # key - Preview shows them too); an unresolved account holds every change of Classification away from Break_Glass_Account;
        # an Apply whose break-glass accounts cannot be read writes nothing (fail closed). Measured and hashed without them.
        # fix round 1 (both reviews' BLOCKER): a change that GIVES a break-glass account its break-glass value is written (a new,
        # recreated or stripped account must get it); every change away from it, or of another attribute, is skipped
        $bgRows = @(); $bgIds = $null
        if ($ObjectType -eq 'User' -and @($plan.Changes).Count) {
            $bgErr = $null
            try { $bgIds = Get-EpsTagBreakGlassIds -ConnectionString $ConnectionString -Objects $scoped } catch { $bgErr = (("$($_.Exception.Message)") -split "`n")[0] }
            # 2.1.130 (2.1.129 review A MEDIUM): a read error no longer stops the whole user Apply - every account counts as unresolved:
            # every change that gives or takes away a break-glass value is held this run, every other change goes on
            if ($bgErr) { & $log 'Warning' "the break-glass accounts could not be read ($bgErr) - every change that gives or takes away a break-glass value is held this run; the other changes go on" }
            if ($bgErr -or $null -ne $bgIds) {
                $bgAttrs = Get-EpsTagBreakGlassAttributes -TagTypes $types
                $bgSel = Select-EpsTagBreakGlassSafe -Changes @($plan.Changes) -BreakGlassIds $bgIds -Attribute $bgAttrs.Classification -AuthAttribute $bgAttrs.Authentication -ReadError "$bgErr"
                if (@($bgSel.Rows).Count) {
                    $plan.Changes = [System.Collections.Generic.List[object]]::new(); foreach ($c in $bgSel.Keep) { $plan.Changes.Add($c) }
                    foreach ($c in $bgSel.Rows) { $plan.Skipped.Add([pscustomobject]@{ ObjectId = $c.ObjectId; ObjectName = $c.ObjectName; TagType = $c.TagType; Reason = "$($c.Error)"; Persona = $c.Persona }) }
                    $bgRows = @($bgSel.Rows)
                }
                foreach ($l in $bgSel.Lines) { & $log 'Warning' $l }
            }
        }
        # (review LOW; fix round 2, review A LOW 3) EVERY unscoped user Apply - also one with no change planned - marks an AD tag change
        # already queued for the hybrid worker on a break-glass id that the guard would skip as Superseded (the worker refuses it)
        if ($ObjectType -eq 'User' -and $Mode -eq 'Apply' -and $null -eq $Scope) {
            $sqIds = $bgIds
            if ($null -eq $sqIds) { try { $sqIds = Get-EpsTagBreakGlassIds -ConnectionString $ConnectionString -Objects $scoped } catch { $sqIds = $null; & $log 'Warning' "the break-glass accounts could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) - the tag changes still waiting are checked on the next run" } }
            if ($null -ne $sqIds) {
                try { $sq = Set-EpsTagBreakGlassQueuedSuperseded -ConnectionString $ConnectionString -BreakGlassIds $sqIds -Attributes (Get-EpsTagBreakGlassAttributes -TagTypes $types); if ($sq) { & $log 'Warning' "$sq AD tag change(s) already queued for the hybrid worker on a break-glass account marked Superseded - never written" } }
                catch { throw "the queued AD changes on break-glass accounts could not be checked ($((("$($_.Exception.Message)") -split "`n")[0])) - no tag was written this run; tried again on the next run" }
            }
        }
        $sum = Get-EpsPlanSummary $plan
        # 2.1.142 ASSET-COUNTS / TELEMETRY-SAME-1: a whole-tenant user run counts the enabled member users and the guests of the
        # SAME read (every user it read, before scope and exclusions - the tenant's numbers; no new scan) - kept on the run
        # (SummaryJson.AssetCounts), the heartbeat's Counts.users / guests; not countable = left out
        $assetCounts = if ($ObjectType -eq 'User' -and $null -eq $Scope -and (Get-Command Get-EpsUserAssetCounts -ErrorAction SilentlyContinue)) { Get-EpsUserAssetCounts -Objects @($Objects) } else { $null }
        # 2.1.108 GROUP-MISSING-RULE-1: a rule that names an Entra group which does not exist is a RULE finding the customer
        # fixes (eps-rule-0105, customer-config), named per rule and group - never a source not read (eps-src-0101)
        $missingRules = @(Get-EpsMissingGroupRules -Rules $rules -Gone $Context.EntraGroupsGone)
        foreach ($ml in @(Get-EpsMissingGroupLines -Missing $missingRules -Kept $Context.EntraGroupsRefused)) { & $log 'Warning' $ml }
        $adLine = Get-EpsAdGroupUnreadLine -Plan $plan -Rules $rules; if ($adLine) { & $log 'Warning' $adLine }
        foreach ($k in $plan.Unavailable.Keys) { if ($adLine -and "$k" -like 'AD group membership was not read*') { continue }; & $log 'Warning' "unavailable: $k ($($plan.Unavailable[$k]) condition check(s) skipped)" }
        # TRUST-1 point 3: what could not be decided is left as it is (never a fallback) - named, with its catalogue code;
        # the run itself stays whole (Succeeded), its other tags are applied
        if ($sum.UnknownTags) { & $log 'Warning' "$(@($sum.Codes) -join ', '): $($sum.UnknownTags) tag(s) left as they are - a source was not read or a condition failed, so the value is unknown (no change, no fallback); the run's changes page names each object" }
        foreach ($k in @($sum.FailedConditions.Keys)) { & $log 'Warning' "eps-rule-0101: the condition $k failed $($sum.FailedConditions[$k]) time(s)$(if ($sum.FailedSample[$k]) { " (first: $($sum.FailedSample[$k]))" }) - those rules were treated as unknown" }
        & $log 'Info' "plan: $($sum.Changes) change(s) on $($sum.ObjectsChanged) object(s), $($sum.Overwrites) overwrite(s), $($sum.Unchanged) already right, $($sum.Skipped) skipped"
        if ($__epsLogLevel -eq 'Verbose') {
            # v1's verbose output: one line per planned change (the first 2,000; every change is also on the run's changes page)
            $vn = 0
            foreach ($c in @($plan.Changes)) {
                if (++$vn -gt 2000) { & $log 'Verbose' "... and $(@($plan.Changes).Count - 2000) more change(s) - see the run's changes"; break }
                & $log 'Verbose' "$($c.ObjectName): $($c.TagType) '$($c.OldValue)' -> '$($c.NewValue)'$(if ($c.Reason) { " - $($c.Reason)" })"
            }
        }

        # TRUST-1 / Invardia 2026-11-12 Q4: the change rows are written FIRST (Planned; an unknown tag Skipped), then the tenant
        # is changed, then each row gets its outcome. A failed last write leaves Planned rows - EPS's own writes stay visible
        # (the tamper monitor reads a failed apply run's Planned rows as its own; undo takes only Applied rows)
        [void](Write-EpsTagChanges -ConnectionString $ConnectionString -RunId $runId -Changes (@($plan.Changes) + @(if ($plan.UnknownRows) { $plan.UnknownRows }) + @($bgRows)) -Log $log)
        $status = 'Succeeded'; $held = $null; $applied = 0; $failed = 0; $queuedAd = 0; $guardWarning = $null; $partHold = $null; $notApplicable = 0
        if ($Mode -eq 'Apply') {
            $prev = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $job; id = $runId } -Query "SELECT TOP 1 Planned, Overwrites, Objects FROM eps.Run WHERE Job = @j AND Mode = 'Apply' AND Status IN ('Succeeded', 'PartlyFailed') AND Scope IS NULL AND RunId <> @id ORDER BY StartedAtUtc DESC")[0]
            # 2.1.96 review A-H1: a SCOPED run (a filter, a group, a list, the directory trigger) is measured against the last FULL
            # Apply AND the absolute limits (percent of the tenant) - never against itself; a person's Apply over MaxChanges objects
            # needs a SuperAdmin (-RequesterRole: the signer's role now; a scheduled run has none)
            $gp = @{ Summary = $sum; Previous = $prev; Settings = $GuardSettings; Job = $job; ApprovedBy = $ApprovedBy }
            if ($Scope) { $gp.Scoped = $true; $gp.TenantObjects = [int]$(if ($prev) { $prev.Objects } else { 0 }) }
            if ($PSBoundParameters.ContainsKey('RequesterRole')) { $gp.Role = $RequesterRole }
            # 2.1.104 GUARD-1.6: the plan hash of this run (the record carries it; a release names it)
            $planHash = if (Get-Command Get-EpsPlanHash -ErrorAction SilentlyContinue) { Get-EpsPlanHash -Changes @($plan.Changes) } else { '' }
            # 2.1.119 review D M1: a partly held run's release names the plan of its HELD part (the overwrites and clears) - its
            # first-time tags were written, so the re-run's whole plan is not the one the run held
            $owHash = if (Get-Command Get-EpsPlanHash -ErrorAction SilentlyContinue) { Get-EpsPlanHash -Changes @($plan.Changes | Where-Object { $_.Overwrite }) } else { '' }
            if ($ReleasePlanHash) {
                if (($planHash -and $ReleasePlanHash -eq $planHash) -or ($owHash -and $ReleasePlanHash -eq $owHash)) { $gp.ApprovedBy = $ReleasedBy; & $log 'Info' "guard release by ${ReleasedBy}: this plan is the released one ($($ReleasePlanHash.Substring(0, 12))...) - the guard lets this one run through" }
                else { & $log 'Warning' "guard release by ${ReleasedBy}: the plan changed since the release - the guard decides as usual; release again from the Guards view" }
            }
            $g = Test-EpsMassChangeGuard @gp
            # 2.1.119 BLOCKERS-VS-ANOMALIES v2 (owner GUARD-BUSINESS-1 2026-12-09: "Kill these guards that block my business"; the
            # framework's closed hold list has no tag mass change) SUPERSEDES "the mass-change guard holds the whole run, every change
            # Skipped": a mass change is a WARNING - the run goes on; one line + what to check on the run (SummaryJson.GuardWarning),
            # shown in Guards > Data quality and the daily Data quality alert mail - WHILE EPS FILLS THE GROUPS (then the Targeting
            # removal stop holds the group removals a tag change causes). Only the RIGHT stays a whole-run hold: a person's Apply over
            # MaxChanges objects needs a SuperAdmin.
            # 2.1.119 review D M1: while EPS does NOT fill the groups (the default), Entra's dynamic groups follow the tags and the
            # Targeting engine writes nothing (EPS-TgtMembership.ps1), so nothing else holds a removal - tag overwrites and clears
            # beyond the overwrite limit are blocker (a) of the closed list: they wait for a SuperAdmin (let through once, the
            # at-most-one-a-day Action needed mail), first-time tags are written; the run is partly held (Get-EpsTagOverwriteHold).
            $partHold = $null
            if ($g.Held -and -not $g.SuperAdminNeeded) {
                $partHold = Get-EpsTagOverwriteHold -Guard $g -FillsGroups (Test-EpsTagGroupsFilledByEps -ConnectionString $ConnectionString) -Changes @($plan.Changes) -Scoped:([bool]$Scope)
                if ($partHold) {
                    & $log 'Warning' "mass change, $($partHold.Text)"
                    if ($g.Record) {
                        $g.Record.HeldCount = $partHold.Hold.Count; $g.Record.PartlyHeld = $true
                        $g.Record.ActionText = "$($partHold.Hold.Count) tag overwrite(s) or clear(s) wait; $($partHold.Write.Count) first-time tag(s) were written. Review the plan on the run page, then change the rules, or have a SuperAdmin let it through once."
                    }
                } else {
                    $guardWarning = Get-EpsTagMassChangeWarning -Guard $g -Job $job -Summary $sum
                    if ($guardWarning) { & $log 'Warning' "mass change (a warning, the run goes on): $($guardWarning.Line) What to check: $($guardWarning.Check)" }
                    $g = [pscustomobject]@{ Held = $false; Tripped = $true; Reason = $g.Reason; Measured = $g.Measured; Thresholds = $g.Thresholds; Record = $null; SuperAdminNeeded = $false }
                }
            }
            if ($g.Held -and -not $partHold) {
                $status = 'Held'; $held = $g.Reason
                & $log 'Warning' "waits for a SuperAdmin: $($g.Reason)"
                foreach ($c in $plan.Changes) { $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Skipped' -Force; $c | Add-Member -NotePropertyName Error -NotePropertyValue 'run waits for a SuperAdmin' -Force }
            } else {
                if ($StrictGuardSettings.Count -and -not $partHold) {
                    # 2.1.111 GUARD-STRICT-WARN-1 (owner 2026-12-09): strict mode is a WARNING - the run goes on under the limits as set.
                    # GUARD-STRICT v2 (framework 12.11b, owner 2026-12-09 "Kill these guards that block my business"): reaching half
                    # of a limit is an ANOMALY - one plain line (what moved, how much, against the usual number, after release <v>)
                    # and what to check, on the run record; the Guards view's Data quality part and the daily mail show it
                    try {
                        $gs = @{} + $gp; $gs.Settings = $StrictGuardSettings
                        $gs.Remove('Role')   # the SuperAdmin rule is not a limit: only the numbers reach a warning point
                        $gx = Test-EpsMassChangeGuard @gs
                        $sa = Get-EpsTagStrictAnomaly -Strict $gx -Normal $g -Job $job -Release $StrictRelease -Summary $sum
                        if ($sa) {
                            & $log 'Warning' "strict mode (extra warnings only, limits unchanged): $($sa.Line) What to check: $($sa.Check)"
                            [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; n = $sa.Text } -Query 'UPDATE eps.Run SET StrictNote = @n WHERE RunId = @id')
                        }
                    } catch { & $log 'Warning' "the strict-mode check could not be made: $((("$($_.Exception.Message)") -split "`n")[0])" }
                }
                $toWrite = @($plan.Changes)
                if ($partHold) {
                    # review D M1: the overwrites and clears wait (Skipped, named); only the first-time tags are written
                    foreach ($c in $partHold.Hold) { $c | Add-Member -NotePropertyName Status -NotePropertyValue 'Skipped' -Force; $c | Add-Member -NotePropertyName Error -NotePropertyValue 'held by the mass-change guard: waits for a SuperAdmin (Guards)' -Force }
                    $toWrite = @($partHold.Write)
                }
                & $jobStep 3
                # 2.1.161: an account Graph refused before as one that cannot carry tags is left out (tried again once a week)
                $naName = "tagNotApplicable:$ObjectType"; $naState = $null
                try { $naState = ConvertFrom-EpsTagNotApplicableState (Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $naName } -Query 'SELECT Value FROM eps.MonitorState WHERE Name = @n') }
                catch { & $log 'Warning' "the accounts that cannot carry tags were not read ($((("$($_.Exception.Message)") -split "`n")[0])) - every change is tried this run" }
                $naLeft = @()
                if ($naState -and $naState.Count) { $sel = Select-EpsTagNotApplicable -Changes $toWrite -State $naState; $toWrite = @($sel.Write); $naLeft = @($sel.Left) }
                $res = Invoke-EpsApplyChanges -ObjectType $ObjectType -Changes $toWrite -Context $Context -TenantId $TenantId
                $applied = $res.Applied; $failed = $res.Failed; $queuedAd = $res.Queued
                $naRefused = @($toWrite | Where-Object { $_.NotApplicable })
                $notApplicable = $naRefused.Count + $naLeft.Count
                if ($notApplicable) {
                    $naObjs = @(@($naRefused) + @($naLeft) | ForEach-Object { "$($_.ObjectId)" } | Select-Object -Unique).Count
                    & $log 'Info' "${script:EpsTagNotApplicableCode}: $naObjs account(s) cannot carry tags - Microsoft does not allow extension attributes on this kind of account (for example an agent account); $notApplicable change(s) left out, not a failure$(if ($naLeft.Count) { " ($($naLeft.Count) not tried again: refused less than $script:EpsTagNotApplicableRetryDays days ago)" })"
                }
                if ($null -ne $naState) {
                    $naJson = Get-EpsTagNotApplicableStateJson -State $naState -Refused $naRefused -Written @($toWrite | Where-Object { "$($_.Status)" -eq 'Applied' })
                    if ($naJson) { try { [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $naName; v = $naJson } -Query 'MERGE eps.MonitorState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);') } catch { & $log 'Warning' "the accounts that cannot carry tags were not stored ($((("$($_.Exception.Message)") -split "`n")[0])) - they are tried again next run" } }
                }
                if ($partHold) { $status = 'Held'; $held = $partHold.Text; if ($failed) { & $log 'Warning' "$failed change(s) failed - see the run's changes" } }
                elseif ($failed) { $status = 'PartlyFailed'; & $log 'Warning' "$failed change(s) failed - see the run's changes" }
            }
            # the job's caller records, audits and mails it (GUARD-1.2, job-entry); a partly held run's release names its held part
            if ($g.Record) { $g.Record.PlanHash = $(if ($partHold) { $owHash } else { $planHash }); $script:EpsLastGuardRecord = $g.Record }
        }
        & $jobStep 4
        # the outcome of each change (Applied / Failed / Queued / Skipped) onto its Planned row - before the work packages read Queued
        # (f) review E nit 4: the AD changes' work packages are queued EVEN WHEN the status write stops part way (its chunks
        # before the failure are Queued and need their packages; the rest stay Planned and get none) - in a finally
        $pkgErr = $null; $pkgs = $queuedAd
        try { [void](Update-EpsTagChangeStatus -ConnectionString $ConnectionString -RunId $runId -Changes @($plan.Changes | Where-Object { $_.Status -and "$($_.Status)" -ne 'Planned' })) }
        finally {
            if ($queuedAd) {
                try {
                    # V1-PARITY P14: each AD change goes to the worker of its user's AD environment (HybridWorker.EnvironmentByUpnSuffix)
                    # (EPS-WorkerPage.ps1 + EPS-Scheduler.ps1, both loaded by the engine; a test that loads neither queues without one)
                    $envMap = if ((Get-Command ConvertFrom-EpsEnvironmentMap -ErrorAction SilentlyContinue) -and (Get-Command Get-EpsSetting -ErrorAction SilentlyContinue)) { ConvertFrom-EpsEnvironmentMap (Get-EpsSetting -ConnectionString $ConnectionString -Name 'HybridWorker.EnvironmentByUpnSuffix' -Default '[]') } else { @{ Entries = @(); Bad = @() } }
                    if ($envMap.Bad.Count) { & $log 'Warning' "the AD environments setting has line(s) that are not '<upn suffix>=<environment>', left out: $($envMap.Bad -join '; ')" }
                    $pkgs = [int](Add-EpsWorkPackages -ConnectionString $ConnectionString -RunId $runId -Changes @($plan.Changes) -EnvironmentMap @($envMap.Entries))
                } catch { $pkgErr = $_; $pkgs = 0; try { & $log 'Error' "the AD changes' work packages could not be queued: $($_.Exception.Message)" } catch { } }
            }
        }
        # (review of (f)): a package write that FAILED is the run's failure (thrown, the run ends Failed with it) - never a
        # Succeeded run with AD changes nobody will write; fewer packages than queued changes = PartlyFailed, said
        if ($pkgErr) { throw "the AD changes' work packages could not be queued: $($pkgErr.Exception.Message)" }
        if ($pkgs -lt $queuedAd) { $status = 'PartlyFailed'; & $log 'Warning' "$pkgs of $queuedAd AD-synced change(s) were queued for the hybrid worker - the others have no package" }
        $queuedAd = $pkgs
        # 2.1.103 AD-RETRY-AFTER-CAUSE-1: a full Apply run of the users (after its own AD changes are queued, so its newer values
        # supersede) retries ONCE each failed AD write whose cause is gone (the AD check is ok now); never fails the run
        # (2.1.119 review D re-pass L: a PARTLY held run (Held, its first-time tags written or queued) retries too - only a run that
        # wrote nothing at all skips it)
        if ($Mode -eq 'Apply' -and $ObjectType -eq 'User' -and $null -eq $Scope -and ($status -ne 'Held' -or ($applied + $queuedAd) -gt 0) -and -not $isTest -and (Get-Command Invoke-EpsAdRetryAfterCause -ErrorAction SilentlyContinue)) {
            try { $rt = Invoke-EpsAdRetryAfterCause -ConnectionString $ConnectionString -RunId $runId -BreakGlassIds $bgIds; if ($rt.Text) { & $log 'Info' $rt.Text } }
            catch { & $log 'Warning' "the failed AD writes whose cause is gone could not be retried this run: $((("$($_.Exception.Message)") -split "`n")[0])" }
        }
        # RULES-MATCHED: who each rule decided (the Rules page's Matched button); a failure here never fails the run
        $hitsCapped = @(foreach ($k in @($plan.Hits.Keys)) { if ([int]$plan.Matched[$k] -gt $plan.Hits[$k].Count) { "$k" } })
        # (not for a test of the STAGED rules: their rules are not the committed ones, so their lists would mislead)
        if (-not $staged) { try { [void](Write-EpsRuleHits -ConnectionString $ConnectionString -RunId $runId -Job $job -ObjectType $ObjectType -Hits $plan.Hits) }
        catch { & $log 'Warning' "the list of who each rule decided was not stored: $($_.Exception.Message)" } }
        if ($queuedAd) {
            $ws = Get-EpsWorkerStatus -ConnectionString $ConnectionString
            & $log $(if ($ws.Alive) { 'Info' } else { 'Warning' }) "$queuedAd AD-synced change(s) queued for the hybrid worker$(if (-not $ws.Alive) { ' - NO worker heartbeat in 30 min: they wait until a worker runs' })"
        }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{
            id = $runId; st = $status; h = $held; o = $sum.Objects; p = $sum.Changes; ow = $sum.Overwrites; a = $applied; f = $failed; sk = ([int]$sum.Skipped + [int]$notApplicable)
            js = ([ordered]@{ ByValue = $sum.ByValue; ByRule = $sum.ByRule; Matched = $sum.Matched; Unavailable = $sum.Unavailable; Unchanged = $sum.Unchanged; ObjectsChanged = $sum.ObjectsChanged
                    UnknownTags = $sum.UnknownTags; Codes = @(@($sum.Codes) + @(if ($missingRules.Count) { 'eps-rule-0105' }) + @(if ($notApplicable) { $script:EpsTagNotApplicableCode })); Sources = @($sum.Sources); FailedConditions = @($sum.FailedConditions.Keys)
                    MissingRules = @($missingRules | ForEach-Object { "rule-$($_.RuleId)" } | Select-Object -Unique); MissingGroups = @($missingRules | ForEach-Object { [ordered]@{ rule = "$($_.RuleId)"; group = "$($_.Group)"; was = [bool]($null -ne $Context.EntraGroupsRefused -and $Context.EntraGroupsRefused.Contains("$($_.Group)")) } })
                    RuleSetHash = $ruleHash; Test = $isTest; TagTypes = @($pickTypes); TracedMax = $(if ($isTest) { $script:EpsTagTestTraceMax })
                    HitMax = $script:EpsRuleHitMax; HitsCapped = @($hitsCapped)
                    GoLive = $(if ($goLive) { [ordered]@{ TestRunId = $testRunId } }); Staged = $stagedInfo
                    GuardWarning = $(if ($guardWarning) { "$($guardWarning.Text)" })   # 2.1.119: the mass-change warning (Get-EpsAnomalyReport reads it)
                    PartlyHeld = $(if ($partHold) { [ordered]@{ Held = $partHold.Hold.Count; Written = $partHold.Write.Count } })   # 2.1.119 review D M1
                    NotApplicable = $(if ($notApplicable) { [int]$notApplicable })   # 2.1.161: changes left out on accounts that cannot carry tags (eps-run-0110)
                    FirstError = $(if ($failed) { Get-EpsTagFirstError -Changes @($plan.Changes) })   # 2.1.161: the first failed change's error - the run record to Invardia carries it
                    AssetCounts = $assetCounts   # 2.1.142 ASSET-COUNTS: { users (enabled members), guests } of this whole-tenant read
                    Version = $(if ("$script:EpsTagJobVersion" -match '^\d+\.\d+\.\d+(\.\d+)?$') { "$script:EpsTagJobVersion" })   # 2.1.142 PERF-REGRESS-1 point 1: the version this run ran on (the heartbeat's LastRun steps)
                    Traces = $(if ($traceIds.Count) { @($plan.Traces.Values) }) } | ConvertTo-Json -Compress -Depth 8)
        } -Query 'UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = @st, HeldReason = @h, Objects = @o, Planned = @p, Overwrites = @ow, Applied = @a, Failed = @f, Skipped = @sk, SummaryJson = @js WHERE RunId = @id' | Out-Null
        # INSTALL-PRO (2.0.86): the Pro Business cap - the users a whole-tenant user run looked at, noted on the licence and
        # (at 90 % or more) as ONE warning line on this run. A warning only: tagging never stops at the cap.
        if ($ObjectType -eq 'User' -and $null -eq $Scope -and (Get-Command Invoke-EpsLicenceUsageNote -ErrorAction SilentlyContinue)) { [void](Invoke-EpsLicenceUsageNote -ConnectionString $ConnectionString -UsersInScope $sum.Objects -Log $log) }
        [pscustomobject]@{ RunId = $runId; Job = $job; Mode = $Mode; Status = $status; HeldReason = $held; Summary = $sum; Applied = $applied; Failed = $failed; Queued = $queuedAd; Plan = $plan; RuleSetHash = $ruleHash; GuardWarning = $(if ($guardWarning) { "$($guardWarning.Text)" }) }
    } catch {
        $err = "$($_.Exception.Message)"
        try { & $log 'Error' $err } catch { }
        Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ id = $runId; e = $err } -Query "UPDATE eps.Run SET EndedAtUtc = SYSUTCDATETIME(), Status = 'Failed', HeldReason = @e WHERE RunId = @id" | Out-Null
        throw
    }
}

function Invoke-EpsTagDirectoryCheck {
    <#
    .SYNOPSIS
        The directory trigger (<Job>.RunOnDirectoryChange; ON by default since 2.1.102 - owner 2026-12-07: "if 2 new users or
        2 new devices were added it should startthe tagging as delta" / "and then have a full run daily"; opt-in from 2026-10-31): a Graph delta of EXACTLY the properties the rules read; the objects that changed are tagged, nothing else.
        The first check only notes "from now on" ($deltatoken=latest); a check that finds nothing records no run; the
        delta link moves on only after the run succeeded, so a failed run is tried again with the same changes.
        Returns @{ Action = Baseline | NoChange | Ran; Changed; Run }.
    #>
    param([Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [Parameter(Mandatory)][ValidateSet('Preview', 'Apply')][string]$Mode,
          [Parameter(Mandatory)][string]$ConnectionString, [hashtable]$GuardSettings = @{})
    $catalog = Import-EpsConditionCatalog -CustomConditions @(Invoke-EpsSql -ConnectionString $ConnectionString -Query "SELECT Id AS id, ObjectType AS objectType, Property AS property, Operator AS operator, Guard AS guard, Description AS description, CAST(1 AS bit) AS custom FROM eps.ConditionType WHERE Enabled = 1")
    $rules = Read-EpsTagRules -ConnectionString $ConnectionString -ObjectType $ObjectType
    # the properties the rules read - a delta of them. 2.1.161 TAG-FILL-1 (corrected note): the tag attributes are ALWAYS in it - the base select carries
    # onPremisesExtensionAttributes (users) / extensionAttributes (devices) - so a tag set outside EPS is a change this check sees, and its object goes to its
    # groups at once (Invoke-EpsTgtFillAfterTagging). The engine's own writes are then one extra no-change run, never a loop
    $select = @(Get-EpsConditionSelect -Catalog $catalog -ObjectType $ObjectType -Rules $rules -Base (Get-EpsTagBaseSelect -ObjectType $ObjectType) | Sort-Object -Unique)
    $name = "tagDelta:$ObjectType"; $sel = $select -join ','
    $state = try { Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $name } -Query 'SELECT Value FROM eps.MonitorState WHERE Name = @n' | ConvertFrom-Json } catch { $null }
    $save = { param($link) Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $name; v = (@{ link = $link; select = $sel } | ConvertTo-Json -Compress) } -Query 'MERGE eps.MonitorState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null }
    if (-not $state -or -not $state.link -or $state.select -ne $sel) {
        # a new baseline: on first use, and when the rules read other properties (the old link would miss them)
        $d = try { Invoke-EpsGraphDelta -ObjectType $ObjectType -Select $select -Latest } catch { Invoke-EpsGraphDelta -ObjectType $ObjectType -Select $select }
        & $save $d.DeltaLink
        return @{ Action = 'Baseline'; Changed = 0 }
    }
    $d = Invoke-EpsGraphDelta -ObjectType $ObjectType -Select $select -DeltaLink $state.link
    $ids = @($d.Items | ForEach-Object { [string]$_.id } | Where-Object { $_ } | Sort-Object -Unique)
    if (-not $ids.Count) { & $save $d.DeltaLink; return @{ Action = 'NoChange'; Changed = 0 } }
    # TARGETING-ADJUSTMENTS item 37 (owner 2026-12-06, "Delta by default" - "No count limit for READING and evaluating (the 1000
    # fallback is removed)"): the run is ALWAYS scoped to exactly the objects that changed, however many - never a run on
    # everyone instead. Only HOW they are read depends on the count: by id (15 per filter) for a few, else one paged read of
    # everyone filtered to these ids (Get-EpsScopedObjects) - the same objects are evaluated either way. The stops still apply to writes.
    $scope = @{ Kind = 'Objects'; Values = $ids; ById = ($ids.Count -le $script:EpsTagByIdReadMax); Trigger = 'directory' }
    $r = Invoke-EpsTagJob -ObjectType $ObjectType -Mode $Mode -ConnectionString $ConnectionString -Scope $scope -GuardSettings $GuardSettings
    & $save $d.DeltaLink
    @{ Action = 'Ran'; Changed = $ids.Count; Run = $r; Ids = @($ids) }   # 2.1.150: the changed objects go to their EPS-assigned groups at once (Invoke-EpsTgtFillAfterTagging)
}

# ---- V1-ORDER-RESTORE (2.1.97, owner 2026-12-06: "you can see my order and reorder as it was before" / "i just want it to
# clear the hold" / "it must clear when order is right" / "as none should be tagged in the new order") --------------------
# ONE time per install, after the update: the v1-imported rules of every rule set go back to their CSV order (first match
# wins from the top, as v1 ran them; Get-EpsV1OrderRestorePlan in EPS-Rules.ps1), through the rule store's own move
# (Move-EpsRuleCard -NewOrder: one transaction, a journal row per moved rule, Source 'engine') and an audit row per rule set.
# The marker (eps.MonitorState 'v1OrderRestore') makes it run once. Then the NEXT run on everyone of each object type whose
# rules moved (or that has held runs) is a DRY RUN: when it would change nothing beyond the mass-change guard's limits, every
# OLDER held run of that job is closed as superseded (Cancelled, "replaced by run <id>: ..."), nothing is written, audited
# (run.supersede); when it still shows a mass change the holds stay and say so - an operator releases a real mass change
# (Principle 0), never this step.
$script:EpsV1OrderMarker = 'v1OrderRestore'
$script:EpsV1OrderReason = 'imported rules restored to the CSV order'

function Get-EpsV1OrderRestoreState {
    # the marker as an object ($null = the restore has not run on this install)
    param([Parameter(Mandatory)][string]$ConnectionString)
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = $script:EpsV1OrderMarker } -Query 'SELECT Value FROM eps.MonitorState WHERE Name = @n'
    if ($null -eq $v -or $v -is [DBNull] -or -not "$v".Trim()) { return $null }
    try { "$v" | ConvertFrom-Json } catch { $null }
}

function Test-EpsV1OrderDryRunPending {
    # is the next run on everyone of -ObjectType the restore's dry run?
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType)
    $s = Get-EpsV1OrderRestoreState -ConnectionString $ConnectionString
    [bool]($s -and "$($s.state)" -eq 'done' -and $s.pending -and $s.pending.$ObjectType -eq $true)
}

# 2.1.135 (a customer install 2026-12-14): while the restore's dry run is pending, EVERY 5-minute directory trigger became a full Preview run
# on everyone (a loop). Now the directory trigger carries at most ONE such dry run per hour; the dry run that succeeds clears the
# flag (Complete-EpsV1OrderDryRun), and the triggers go back to the changed objects only.
$script:EpsV1DryRunEveryMinutes = 60
function Test-EpsV1DryRunTriggerDue {
    # PURE. -LastUtc: when the last dry run started ('' = never / unreadable). Due when never, or an hour ago or more.
    param([string]$LastUtc, [datetime]$NowUtc = [datetime]::UtcNow, [int]$EveryMinutes = $script:EpsV1DryRunEveryMinutes)
    if (-not "$LastUtc".Trim()) { return $true }
    $t = [datetime]::MinValue
    if (-not [datetime]::TryParse("$LastUtc", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$t)) { return $true }
    ($NowUtc.ToUniversalTime() - $t).TotalMinutes -ge $EveryMinutes
}
function Get-EpsV1DryRunLast {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType)
    $v = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ n = "v1OrderDryRunAt:$ObjectType" } -Query 'SELECT Value FROM eps.MonitorState WHERE Name = @n'
    if ($null -eq $v -or $v -is [DBNull]) { '' } else { "$v" }
}
function Set-EpsV1DryRunLast {
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [datetime]$NowUtc = [datetime]::UtcNow)
    Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = "v1OrderDryRunAt:$ObjectType"; v = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } -Query 'MERGE eps.MonitorState AS d USING (SELECT @n AS Name) AS s ON d.Name = s.Name WHEN MATCHED THEN UPDATE SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, Value) VALUES (@n, @v);' | Out-Null
}

function Invoke-EpsV1OrderRestore {
    <#
      The one-time restore (the tagging jobs call it before their run; idempotent: a second call finds the marker and does
      nothing). Returns @{ Ran; State; Moved = @{ User; Device }; Pending = @{ User; Device }; Lines }. A failure is recorded
      in the marker (state failed) and THROWN - the next tagging run tries again; a rule set changed while it was being
      restored is refused by the move (nothing half-written).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Version = '')
    $n = $script:EpsV1OrderMarker
    $start = [ordered]@{ state = 'running'; at = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); version = $Version } | ConvertTo-Json -Compress
    $c = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ n = $n; v = $start } -Query @'
SET NOCOUNT ON; SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @cur NVARCHAR(MAX) = NULL, @at DATETIME2 = NULL, @had BIT = 0, @claimed BIT = 0;
SELECT @cur = Value, @at = UpdatedAtUtc, @had = 1 FROM eps.MonitorState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n;
IF @had = 0
BEGIN
    INSERT INTO eps.MonitorState (Name, Value) VALUES (@n, @v);
    SET @claimed = 1;
END
ELSE IF ISJSON(@cur) = 1 AND (JSON_VALUE(@cur, '$.state') = N'failed' OR (JSON_VALUE(@cur, '$.state') = N'running' AND @at < DATEADD(HOUR, -1, SYSUTCDATETIME())))
BEGIN
    UPDATE eps.MonitorState SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n;
    SET @claimed = 1;
END
COMMIT;
SELECT @claimed AS Claimed, @cur AS Value;
'@)[0]
    if (-not [bool]$c.Claimed) { return @{ Ran = $false; State = (Get-EpsV1OrderRestoreState -ConnectionString $ConnectionString); Lines = @() } }
    # A-1 (2.1.97 review): a retry after a partial failure carries what the failed attempt already restored
    $prior = if ($c.Value -isnot [DBNull] -and "$($c.Value)".Trim()) { try { "$($c.Value)" | ConvertFrom-Json } catch { $null } }
    $moved = [ordered]@{ User = 0; Device = 0 }; $pending = [ordered]@{ User = $false; Device = $false }; $sets = [System.Collections.Generic.List[object]]::new()
    $eligible = [ordered]@{ User = 0; Device = 0 }
    if ($prior -and "$($prior.state)" -eq 'failed') {
        foreach ($k in 'User', 'Device') { if ($prior.moved -and $null -ne $prior.moved.$k) { $moved[$k] = [int]$prior.moved.$k } }
        foreach ($s0 in @($prior.sets | Where-Object { $_ })) { $sets.Add($s0); if ("$($s0.objectType)" -in 'User', 'Device' -and -not $s0.skipped) { $eligible["$($s0.objectType)"]++ } }
    }
    $lines = [System.Collections.Generic.List[string]]::new()
    $save = { param($obj) [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $n; v = ($obj | ConvertTo-Json -Compress -Depth 6) } -Query 'UPDATE eps.MonitorState SET Value = @v, UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n') }
    $audit = { param($target, $before, $after, $text) if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) { [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'rule.move' -Actor 'engine' -ActorSource 'job' -Target $target -Reason $script:EpsV1OrderReason -OutcomeText $text -Before $before -After $after) } }
    try {
        foreach ($ot in 'User', 'Device') {
            $t = Get-EpsRuleTable $ot
            # per rule: was an IMPORTED rule moved by hand (a gui Move journal row), and when was it created (its Create journal
            # row, else the v1 import's journal row, else its last change) - Principle 0: an order a person chose is kept
            $rows = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ t = $t } -Query @"
SELECT r.RuleId, r.RuleSet, r.Source, r.Notes,
       CASE WHEN r.Source = N'v1-import' AND EXISTS (SELECT 1 FROM eps.ConfigChange m WHERE m.Entity = @t AND m.EntityKey = CAST(r.RuleId AS NVARCHAR(400)) AND m.Action = N'Move' AND ISNULL(m.Source, N'') = N'gui') THEN 1 ELSE 0 END AS HandMoved,
       COALESCE((SELECT MIN(c.AtUtc) FROM eps.ConfigChange c WHERE c.Entity = @t AND c.EntityKey = CAST(r.RuleId AS NVARCHAR(400)) AND c.Action = N'Create'),
                (SELECT MAX(v.AtUtc) FROM eps.ConfigChange v WHERE v.Entity = N'V1Import' AND v.AtUtc <= DATEADD(MINUTE, 5, r.UpdatedAtUtc)),
                r.UpdatedAtUtc) AS CreatedAtUtc
FROM eps.$t r ORDER BY r.RuleSet, r.[Order], r.RuleId
"@)
            foreach ($g in @($rows | Group-Object { "$($_.RuleSet)" })) {
                if ($prior -and @($prior.sets | Where-Object { "$($_.objectType)" -eq $ot -and "$($_.ruleSet)" -eq $g.Name }).Count) { continue }   # done by the failed attempt
                $skip = Get-EpsV1OrderRestoreSkip -Rules @($g.Group)
                if ($skip -eq 'no imported rule') { continue }
                if ($skip) {
                    $sets.Add([ordered]@{ objectType = $ot; ruleSet = $g.Name; moved = 0; skipped = $skip })
                    $lines.Add("imported rule order restore: the $($ot.ToLowerInvariant()) rule set '$($g.Name)' is $skip - nothing moved")
                    & $audit "$t|$($g.Name)" $null @{ kept = $true; why = $skip; moved = 0 } $skip
                    continue
                }
                $eligible[$ot]++
                $plan = Get-EpsV1OrderRestorePlan -Rules @($g.Group)
                if (-not $plan.Changed) { $sets.Add([ordered]@{ objectType = $ot; ruleSet = $g.Name; moved = 0; imported = $plan.Imported; kept = $plan.Kept }); continue }
                $mv = Move-EpsRuleCard -ConnectionString $ConnectionString -ObjectType $ot -NewOrder $plan.Order -RuleSet $g.Name -Actor 'engine' -Reason $script:EpsV1OrderReason -JournalSource 'engine'
                if ("$($mv.Result)" -ne 'ok') { throw "the $($ot.ToLowerInvariant()) rules of rule set '$($g.Name)' changed while their imported order was restored ($($mv.Result)) - nothing was moved in that set; the next tagging run tries again" }
                $moved[$ot] += [int]$mv.Moved
                $sets.Add([ordered]@{ objectType = $ot; ruleSet = $g.Name; moved = [int]$mv.Moved; imported = $plan.Imported; kept = $plan.Kept })
                & $audit "$t|$($g.Name)" @{ order = @($g.Group | ForEach-Object { [int]$_.RuleId }) } @{ order = @($plan.Order); moved = [int]$mv.Moved; imported = $plan.Imported; kept = $plan.Kept; movedRules = @($mv.MovedIds) } $null
            }
            # the dry run (A-2: only where a v1-imported rule set was restored): where rules moved, or where runs the
            # mass-change guard held on everyone wait (their hold clears when the order is right)
            $job = "${ot}Tagging"
            $held = [int](Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $job } -Query "SELECT COUNT(*) FROM eps.Run WHERE Job = @j AND Status = N'Held' AND Mode = N'Apply' AND Scope IS NULL AND ISNULL(HeldReason, N'') NOT LIKE N'%needs a SuperAdmin%'")
            $pending[$ot] = ($eligible[$ot] -gt 0 -and ($moved[$ot] -gt 0 -or $held -gt 0))
            if ($eligible[$ot] -gt 0) { $lines.Add("$script:EpsV1OrderReason`: $($moved[$ot]) $($ot.ToLowerInvariant()) rule(s) moved$(if ($pending[$ot] -and $held) { "; $held held run(s) of $job wait for the dry run" })") }
        }
        & $save ([ordered]@{ state = 'done'; at = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); version = $Version; reason = $script:EpsV1OrderReason; moved = $moved; sets = @($sets); pending = $pending; result = [ordered]@{} })
    } catch {
        $err = (("$($_.Exception.Message)") -split "`n")[0]
        try { & $save ([ordered]@{ state = 'failed'; at = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); version = $Version; error = $err; moved = $moved; sets = @($sets) }) } catch { }
        throw "imported rule order restore: $err"
    }
    @{ Ran = $true; State = 'done'; Moved = $moved; Pending = $pending; Lines = @($lines) }
}

function Complete-EpsV1OrderDryRun {
    <#
      After the restore's dry run (-Run: the Preview run on everyone Invoke-EpsTagJob returned). Measured by the SAME
      mass-change guard as an Apply (against the last full Apply, the job's own limits). No mass change: every OLDER held run of
      the job is closed as superseded - Status Cancelled, HeldReason "replaced by run <id>: ..." - nothing written, one audit
      row per closed run (run.supersede), the attention item clears. A mass change: nothing changes, the holds stay and say so
      (a line in the dry run's log and in the newest held run's log). Either way the dry run is done (the marker).
      Returns @{ Outcome = cleared | held; Closed; Reason }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][ValidateSet('User', 'Device')][string]$ObjectType, [Parameter(Mandatory)]$Run, [hashtable]$GuardSettings = @{})
    $job = "${ObjectType}Tagging"; $runId = [guid]"$($Run.RunId)"
    $sum = $Run.Summary
    $prev = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $job; id = $runId } -Query "SELECT TOP 1 Planned, Overwrites, Objects FROM eps.Run WHERE Job = @j AND Mode = 'Apply' AND Status IN ('Succeeded', 'PartlyFailed') AND Scope IS NULL AND RunId <> @id ORDER BY StartedAtUtc DESC")[0]
    $g = Test-EpsMassChangeGuard -Summary $sum -Previous $prev -Settings $GuardSettings -Job $job
    $logLine = { param($rid, $level, $msg) [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ r = $rid; l = $level; m = $msg } -Query 'INSERT INTO eps.RunLog (RunId, Seq, Level, Message) SELECT @r, ISNULL(MAX(Seq), 0) + 1, @l, @m FROM eps.RunLog WHERE RunId = @r') }
    $mark = { param($res) [void](Invoke-EpsSql -ConnectionString $ConnectionString -NonQuery -Parameters @{ n = $script:EpsV1OrderMarker; res = ($res | ConvertTo-Json -Compress) } `
        -Query "UPDATE eps.MonitorState SET Value = JSON_MODIFY(JSON_MODIFY(Value, '`$.pending.$ObjectType', CAST(0 AS BIT)), '`$.result.$ObjectType', JSON_QUERY(@res)), UpdatedAtUtc = SYSUTCDATETIME() WHERE Name = @n AND ISJSON(Value) = 1") }
    if ($g.Tripped) {
        $why = "the dry run $runId after the imported rule order was restored still shows a mass change ($($g.Reason)) - the held run(s) stay held and nothing was written; an operator releases a real mass change (change the rules or the guard's limits)"
        & $logLine $runId 'Warning' $why
        $newest = Invoke-EpsSql -ConnectionString $ConnectionString -Scalar -Parameters @{ j = $job; id = $runId } -Query "SELECT TOP 1 RunId FROM eps.Run WHERE Job = @j AND Status = N'Held' AND Mode = N'Apply' AND Scope IS NULL AND RunId <> @id ORDER BY StartedAtUtc DESC"
        if ($newest -and $newest -isnot [DBNull]) { & $logLine ([guid]"$newest") 'Warning' $why }
        & $mark ([ordered]@{ run = "$runId"; outcome = 'held'; closed = 0; changes = [int]$sum.Changes; overwrites = [int]$sum.Overwrites })
        return @{ Outcome = 'held'; Closed = 0; Reason = $g.Reason }
    }
    $text = if ([int]$sum.Changes -eq 0) { "replaced by run ${runId}: with the rules in their imported order nothing needs writing" }
            else { "replaced by run ${runId}: with the rules in their imported order $([int]$sum.Changes) change(s) remain, within the mass-change guard's limits - the next run writes them" }
    $closed = @(Invoke-EpsSql -ConnectionString $ConnectionString -Parameters @{ j = $job; id = $runId; t = $text } -Query @'
SET NOCOUNT ON;
DECLARE @s DATETIME2 = (SELECT StartedAtUtc FROM eps.Run WHERE RunId = @id);
UPDATE eps.Run SET Status = N'Cancelled', HeldReason = @t
OUTPUT INSERTED.RunId, DELETED.HeldReason AS Was
WHERE Job = @j AND Status = N'Held' AND Mode = N'Apply' AND Scope IS NULL AND ISNULL(HeldReason, N'') NOT LIKE N'%needs a SuperAdmin%'
  AND RunId <> @id AND StartedAtUtc <= @s;
'@)
    foreach ($x in $closed) {
        if (Get-Command Write-EpsAuditEvent -ErrorAction SilentlyContinue) {
            [void](Write-EpsAuditEvent -ConnectionString $ConnectionString -Action 'run.supersede' -Actor 'engine' -ActorSource 'job' -Target "Run|$($x.RunId)" -Reason $script:EpsV1OrderReason `
                -Before @{ status = 'Held'; heldReason = $(if ($x.Was -is [DBNull]) { $null } else { "$($x.Was)" }) } -After @{ status = 'Cancelled'; replacedBy = "$runId"; text = $text } -RunId $runId)
        }
    }
    & $logLine $runId 'Info' "$($closed.Count) held run(s) of $job closed as superseded: $text"
    & $mark ([ordered]@{ run = "$runId"; outcome = 'cleared'; closed = $closed.Count; changes = [int]$sum.Changes; overwrites = [int]$sum.Overwrites })
    @{ Outcome = 'cleared'; Closed = $closed.Count; Reason = $text }
}
